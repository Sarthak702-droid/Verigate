import { Injectable, OnModuleDestroy, OnModuleInit, Logger } from "@nestjs/common";
import { Pool } from "pg";
import type { AuditEvent12Field, HitlApprovalRequest } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";

interface LockEntry {
  token: string;
  expiresAt: number;
}

@Injectable()
export class StateStoreService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(StateStoreService.name);
  private pool: Pool | null = null;
  private pgReady = false;

  // In-memory stores (used in standalone demo mode & as low-latency read mirror)
  readonly auditLogs: AuditEvent12Field[] = [];
  readonly hitlRequests = new Map<string, HitlApprovalRequest>();
  private readonly pkceStore = new Map<string, { value: string; expiresAt: number }>();
  private readonly authCodes = new Map<string, { value: string; expiresAt: number }>();
  private readonly locks = new Map<string, LockEntry>();
  private readonly rateWindowBuckets = new Map<string, number[]>();
  private readonly tokenBudgets = new Map<string, { tokens: number; dayKey: string }>();

  constructor(private readonly cfg: GatewayConfigService) {}

  async onModuleInit(): Promise<void> {
    if (this.cfg.config.storageMode === "postgres" && this.cfg.config.databaseUrl) {
      try {
        this.pool = new Pool({ connectionString: this.cfg.config.databaseUrl, max: 10 });
        await this.pool.query("SELECT 1");
        this.pgReady = true;
        this.logger.log("Connected to PostgreSQL 16+ transactional & append-only audit store.");
      } catch (err) {
        this.logger.warn(
          `PostgreSQL connection failed (${err instanceof Error ? err.message : err}); falling back to in-memory store.`,
        );
        this.pgReady = false;
      }
    } else {
      this.logger.log("Running in standalone MEMORY storage mode (zero external dependencies).");
    }
  }

  async onModuleDestroy(): Promise<void> {
    if (this.pool) {
      await this.pool.end().catch(() => {});
    }
  }

  isPostgresReady(): boolean {
    return this.pgReady;
  }

  async appendAuditEvent(event: AuditEvent12Field): Promise<void> {
    this.auditLogs.unshift(event);
    if (this.auditLogs.length > 10000) {
      this.auditLogs.length = 10000;
    }
    if (this.pgReady && this.pool) {
      await this.pool.query(
        `INSERT INTO audit_logs_12field (
          event_id, tenant_id, timestamp, agent_client_id, human_principal,
          delegation_chain, tool_name, sanitized_param_hash, resource_id,
          normalized_action, policy_id_version, allow_deny, decision_reason,
          execution_outcome, latency_ms, pii_redacted_count, records_impacted_count
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
        [
          event.event_id,
          event.tenant_id,
          event.timestamp,
          event.agent_client_id,
          event.human_principal,
          JSON.stringify(event.delegation_chain),
          event.tool_name,
          event.sanitized_param_hash,
          event.resource_id,
          event.normalized_action,
          event.policy_id_version,
          event.allow_deny,
          event.decision_reason,
          event.execution_outcome,
          event.latency_ms,
          event.pii_redacted_count,
          event.records_impacted_count,
        ],
      );
    }
  }

  async saveHitlRequest(req: HitlApprovalRequest): Promise<void> {
    this.hitlRequests.set(req.request_id, { ...req });
    if (this.pgReady && this.pool) {
      await this.pool.query(
        `INSERT INTO hitl_approval_requests (
          request_id, tenant_id, requester_principal, agent_client_id, tool_name,
          resource_id, policy_id_version, args_sanitized_json, args_encrypted_payload,
          diff_preview_json, blast_radius_summary, payload_hmac_sha256, status,
          channel, channel_message_ts, approver_principal, decision_reason,
          created_at, expires_at, decided_at, executed_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
        ON CONFLICT (request_id) DO UPDATE SET
          status = EXCLUDED.status,
          approver_principal = EXCLUDED.approver_principal,
          decision_reason = EXCLUDED.decision_reason,
          decided_at = EXCLUDED.decided_at,
          executed_at = EXCLUDED.executed_at,
          channel_message_ts = EXCLUDED.channel_message_ts`,
        [
          req.request_id,
          req.tenant_id,
          req.requester_principal,
          req.agent_client_id,
          req.tool_name,
          req.resource_id,
          req.policy_id_version,
          JSON.stringify(req.args_sanitized_json),
          Buffer.from(req.args_encrypted_payload, "base64"),
          JSON.stringify(req.diff_preview_json),
          req.blast_radius_summary,
          req.payload_hmac_sha256,
          req.status,
          req.channel,
          req.channel_message_ts,
          req.approver_principal,
          req.decision_reason,
          req.created_at,
          req.expires_at,
          req.decided_at,
          req.executed_at,
        ],
      );
    }
  }

  getHitlRequest(requestId: string): HitlApprovalRequest | undefined {
    const found = this.hitlRequests.get(requestId);
    return found ? { ...found } : undefined;
  }

  listHitlRequests(status?: string): HitlApprovalRequest[] {
    const all = Array.from(this.hitlRequests.values()).sort(
      (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at),
    );
    return status ? all.filter((r) => r.status === status) : all;
  }

  /** Sliding-window rate limiter (mirrors Valkey ZSET rl:user:{tenant}:{principal}:{window}) */
  checkSlidingWindowRateLimit(key: string, maxRequests: number, windowMs = 60_000): boolean {
    const now = Date.now();
    const cutoff = now - windowMs;
    const bucket = (this.rateWindowBuckets.get(key) || []).filter((ts) => ts > cutoff);
    if (bucket.length >= maxRequests) {
      this.rateWindowBuckets.set(key, bucket);
      return false;
    }
    bucket.push(now);
    this.rateWindowBuckets.set(key, bucket);
    return true;
  }

  /** Cumulative daily token spend guardrail */
  consumeTokenBudget(principal: string, estimatedTokens: number, dailyMax: number): boolean {
    const dayKey = new Date().toISOString().slice(0, 10);
    const current = this.tokenBudgets.get(principal);
    if (!current || current.dayKey !== dayKey) {
      if (estimatedTokens > dailyMax) return false;
      this.tokenBudgets.set(principal, { tokens: estimatedTokens, dayKey });
      return true;
    }
    if (current.tokens + estimatedTokens > dailyMax) {
      return false;
    }
    current.tokens += estimatedTokens;
    return true;
  }

  /** Distributed idempotency mutex (mirrors Valkey SET hitl:lock:{id} token NX EX ttl) */
  acquireLock(key: string, token: string, ttlSeconds = 60): boolean {
    const now = Date.now();
    const existing = this.locks.get(key);
    if (existing && existing.expiresAt > now) {
      return false;
    }
    this.locks.set(key, { token, expiresAt: now + ttlSeconds * 1000 });
    return true;
  }

  releaseLock(key: string, token: string): void {
    const existing = this.locks.get(key);
    if (existing && existing.token === token) {
      this.locks.delete(key);
    }
  }

  setPkceState(stateId: string, value: string, ttlSeconds = 300): void {
    this.pkceStore.set(stateId, { value, expiresAt: Date.now() + ttlSeconds * 1000 });
  }

  consumePkceState(stateId: string): string | null {
    const entry = this.pkceStore.get(stateId);
    this.pkceStore.delete(stateId);
    if (!entry || entry.expiresAt < Date.now()) return null;
    return entry.value;
  }

  setAuthCode(code: string, value: string, ttlSeconds = 300): void {
    this.authCodes.set(code, { value, expiresAt: Date.now() + ttlSeconds * 1000 });
  }

  consumeAuthCode(code: string): string | null {
    const entry = this.authCodes.get(code);
    this.authCodes.delete(code);
    if (!entry || entry.expiresAt < Date.now()) return null;
    return entry.value;
  }
}
