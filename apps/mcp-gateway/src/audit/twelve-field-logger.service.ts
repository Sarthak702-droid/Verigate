import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from "@nestjs/common";
import { createHash, createHmac, randomUUID } from "node:crypto";
import type {
  AllowDeny,
  AuditEvent12Field,
  DelegationChain,
  ExecutionOutcome,
  NormalizedAction,
} from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";

/**
 * Immutable 12-Field Audit Logger with bounded O(1) ring-buffer batcher
 * decoupling synchronous MCP request latency (<150ms p95 target) from sink I/O.
 */
@Injectable()
export class TwelveFieldLoggerService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(TwelveFieldLoggerService.name);
  private readonly maxBuffer = 2048;
  private readonly ringBuffer: AuditEvent12Field[] = [];
  private flushTimer: NodeJS.Timeout | null = null;
  private flushing = false;
  private prevEventHash = "0".repeat(64);
  private droppedCount = 0;

  getDroppedCount(): number {
    return this.droppedCount;
  }

  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
  ) {}

  onModuleInit(): void {
    this.flushTimer = setInterval(() => {
      void this.flush();
    }, 250);
  }

  async onModuleDestroy(): Promise<void> {
    if (this.flushTimer) clearInterval(this.flushTimer);
    await this.flush();
  }

  async log(input: {
    agent_client_id: string;
    human_principal: string;
    delegation_chain: DelegationChain;
    tool_name: string;
    sanitized_param_hash: string;
    resource_id: string | null;
    normalized_action: NormalizedAction;
    policy_id_version: string;
    allow_deny: AllowDeny;
    decision_reason: string | null;
    execution_outcome: ExecutionOutcome;
    latency_ms: number;
    pii_redacted_count?: number;
    records_impacted_count?: number;
  }): Promise<AuditEvent12Field> {
    const event: AuditEvent12Field = {
      event_id: randomUUID(),
      request_correlation_id: input.delegation_chain.request_id,
      tenant_id: this.cfg.config.defaultTenantId,
      timestamp: new Date().toISOString(),
      agent_client_id: input.agent_client_id,
      human_principal: input.human_principal,
      delegation_chain: input.delegation_chain,
      tool_name: input.tool_name,
      sanitized_param_hash: input.sanitized_param_hash,
      resource_id: input.resource_id,
      normalized_action: input.normalized_action,
      policy_id_version: input.policy_id_version,
      allow_deny: input.allow_deny,
      decision_reason: input.decision_reason,
      execution_outcome: input.execution_outcome,
      latency_ms: Math.max(0, Math.round(input.latency_ms)),
      pii_redacted_count: input.pii_redacted_count ?? 0,
      records_impacted_count: input.records_impacted_count ?? 0,
    };

    // Write immediately to memory mirror so 2.0s audit visibility SLA is instantaneous
    if (this.cfg.config.storageMode === "memory") {
      await this.store.appendAuditEvent(event);
    } else {
      if (this.ringBuffer.length >= this.maxBuffer) {
        this.ringBuffer.shift();
        this.droppedCount += 1;
        this.logger.error(`Audit ring buffer overflow — total dropped events: ${this.droppedCount}`);
      }
      this.ringBuffer.push(event);
      void this.flush();
    }

    // Optional ClickHouse & SIEM forwarding (fire-and-forget async)
    if (this.cfg.config.clickhouseEnabled) {
      void this.pushToClickHouse(event);
    }
    if (this.cfg.config.siemWebhookUrl) {
      void this.pushToSiemWebhook(event);
    }

    return event;
  }

  private async flush(): Promise<void> {
    if (this.flushing || this.ringBuffer.length === 0) return;
    this.flushing = true;
    try {
      const batch = this.ringBuffer.splice(0, 50);
      for (const evt of batch) {
        await this.store.appendAuditEvent(evt);
      }
    } catch (err) {
      this.logger.warn(`Audit flush error: ${err instanceof Error ? err.message : err}`);
    } finally {
      this.flushing = false;
    }
  }

  private async pushToClickHouse(event: AuditEvent12Field): Promise<void> {
    try {
      const principalToken = createHmac("sha256", this.cfg.config.hitlHmacSecret)
        .update(`${event.tenant_id}:${event.human_principal}`)
        .digest("hex");
      const prevHash = this.prevEventHash;
      const eventHash = createHash("sha256")
        .update(`${prevHash}:${event.event_id}:${event.timestamp}:${event.tool_name}:${event.sanitized_param_hash}:${event.allow_deny}:${event.execution_outcome}`)
        .digest("hex");
      this.prevEventHash = eventHash;

      const row = {
        event_id: event.event_id,
        ingest_version: 1,
        tenant_id: event.tenant_id,
        tenant_tz: "UTC",
        timestamp: event.timestamp.replace("T", " ").replace("Z", ""),
        request_correlation_id: event.request_correlation_id && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(event.request_correlation_id) ? event.request_correlation_id : event.event_id,
        agent_client_id: event.agent_client_id,
        principal_token: principalToken,
        delegation_chain: JSON.stringify(event.delegation_chain),
        tool_name: event.tool_name,
        sanitized_param_hash: event.sanitized_param_hash,
        target_resource_id: event.resource_id || "",
        normalized_action: event.normalized_action,
        policy_id_version: event.policy_id_version,
        decision_state: event.allow_deny,
        decision_reason: event.decision_reason || "",
        execution_outcome: event.execution_outcome,
        records_impacted_count: event.records_impacted_count ?? 0,
        pii_redacted_count: event.pii_redacted_count,
        gateway_latency_ms: event.latency_ms,
        downstream_latency_ms: 0,
        prev_event_hash: prevHash,
        event_hash: eventHash,
      };
      const sql = `INSERT INTO ${this.cfg.config.clickhouseDatabase}.audit_logs_12field_ch FORMAT JSONEachRow\n${JSON.stringify(row)}`;
      const headers: Record<string, string> = {
        "Content-Type": "text/plain; charset=utf-8",
      };
      if (this.cfg.config.clickhouseUser) {
        headers["X-ClickHouse-User"] = this.cfg.config.clickhouseUser;
      }
      if (this.cfg.config.clickhousePassword) {
        headers["X-ClickHouse-Key"] = this.cfg.config.clickhousePassword;
      }
      const res = await fetch(this.cfg.config.clickhouseUrl, {
        method: "POST",
        headers,
        body: sql,
        signal: AbortSignal.timeout(2000),
      });
      if (!res.ok) {
        const body = await res.text().catch(() => "");
        this.logger.warn(`ClickHouse insert failed (${res.status}): ${body.slice(0, 200)}`);
      }
    } catch (err) {
      this.logger.warn(`ClickHouse push error: ${err instanceof Error ? err.message : err}`);
    }
  }

  private async pushToSiemWebhook(event: AuditEvent12Field): Promise<void> {
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (this.cfg.config.siemWebhookToken) {
        headers["Authorization"] = `Bearer ${this.cfg.config.siemWebhookToken}`;
      }
      await fetch(this.cfg.config.siemWebhookUrl, {
        method: "POST",
        headers,
        body: JSON.stringify(event),
        signal: AbortSignal.timeout(2000),
      });
    } catch {
      // Non-blocking SIEM export
    }
  }

  queryLogs(filters: {
    human_principal?: string;
    tool_name?: string;
    decision?: string;
    limit?: number;
    cursor?: string;
  }): { events: AuditEvent12Field[]; total: number; next_cursor: string | null } {
    let rows = this.store.auditLogs;
    if (filters.human_principal) {
      const p = filters.human_principal.toLowerCase();
      rows = rows.filter((e) => e.human_principal.toLowerCase().includes(p));
    }
    if (filters.tool_name) {
      const t = filters.tool_name.toLowerCase();
      rows = rows.filter((e) => e.tool_name.toLowerCase().includes(t));
    }
    if (filters.decision) {
      rows = rows.filter((e) => e.allow_deny === filters.decision);
    }

    const limit = Math.min(100, Math.max(1, filters.limit || 25));
    let offset = 0;
    if (filters.cursor) {
      const parsed = Number(Buffer.from(filters.cursor, "base64url").toString("utf8"));
      if (Number.isFinite(parsed) && parsed >= 0) offset = parsed;
    }

    const slice = rows.slice(offset, offset + limit);
    const nextOffset = offset + slice.length;
    return {
      events: slice,
      total: rows.length,
      next_cursor:
        nextOffset < rows.length
          ? Buffer.from(String(nextOffset), "utf8").toString("base64url")
          : null,
    };
  }
}
