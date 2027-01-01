import { Injectable, OnModuleDestroy, OnModuleInit, Logger } from "@nestjs/common";
import { Pool } from "pg";
import Redis from "ioredis";
import type { AuditEvent12Field, HitlApprovalRequest } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";

interface LockEntry {
  token: string;
  expiresAt: number;
}

/**
 * Atomic Valkey 8 / Redis Lua sliding-window rate limiter script.
 * Returns 1 if allowed, 0 if limit exceeded.
 */
const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  return 0
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window + 1000)
return 1
`;

@Injectable()
export class StateStoreService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(StateStoreService.name);
  private pool: Pool | null = null;
  private pgReady = false;
  private valkey: Redis | null = null;
  private valkeyReady = false;

  // Low-latency in-memory mirror (also used standalone when VALKEY_URL / Postgres unset)
  readonly auditLogs: AuditEvent12Field[] = [];
  readonly hitlRequests = new Map<string, HitlApprovalRequest>();
  readonly siemCursors = new Map<string, { eventId: string | null; timestamp: string }>();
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
          `PostgreSQL unavailable (${err instanceof Error ? err.message : err}); falling back to memory store.`,
        );
        this.pgReady = false;
      }
    }

    if (this.cfg.config.valkeyUrl) {
      try {
        this.valkey = new Redis(this.cfg.config.valkeyUrl, {
          maxRetriesPerRequest: 1,
          lazyConnect: true,
          connectTimeout: 2000,
        });
        this.valkey.on("error", () => {
          this.valkeyReady = false;
        });
        await this.valkey.connect();
        await this.valkey.ping();
        this.valkeyReady = true;
        this.logger.log("Connected to Valkey 8 (rate-limit Lua, distributed locks, PKCE state).");
      } catch (err) {
        this.logger.warn(
          `Valkey unavailable (${err instanceof Error ? err.message : err}); falling back to memory primitives.`,
        );
        this.valkeyReady = false;
      }
    }
  }

  async onModuleDestroy(): Promise<void> {
    if (this.pool) await this.pool.end().catch(() => {});
    if (this.valkey) this.valkey.disconnect();
  }

  isPostgresReady(): boolean {
    return this.pgReady;
  }

  isValkeyReady(): boolean {
    return this.valkeyReady;
  }

  async appendAuditEvent(event: AuditEvent12Field): Promise<void> {
    this.auditLogs.unshift(event);
    if (this.auditLogs.length > 10000) this.auditLogs.length = 10000;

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

  async queryAuditLogsFromDb(filters: {
    human_principal?: string;
    tool_name?: string;
    decision?: string;
    limit: number;
    offset: number;
  }): Promise<{ events: AuditEvent12Field[]; total: number } | null> {
    if (!this.pgReady || !this.pool) return null;
    const conds: string[] = ["tenant_id = $1"];
    const params: unknown[] = [this.cfg.config.defaultTenantId];
    if (filters.human_principal) {
      params.push(`%${filters.human_principal}%`);
      conds.push(`human_principal ILIKE $${params.length}`);
    }
    if (filters.tool_name) {
      params.push(`%${filters.tool_name}%`);
      conds.push(`tool_name ILIKE $${params.length}`);
    }
    if (filters.decision) {
      params.push(filters.decision);
      conds.push(`allow_deny = $${params.length}`);
    }
    const where = conds.join(" AND ");
    const countRes = await this.pool.query(
      `SELECT COUNT(*)::int AS total FROM audit_logs_12field WHERE ${where}`,
      params,
    );
    params.push(filters.limit, filters.offset);
    const dataRes = await this.pool.query(
      `SELECT * FROM audit_logs_12field WHERE ${where}
       ORDER BY timestamp DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    return {
      events: dataRes.rows.map((r) => ({
        ...r,
        timestamp: new Date(r.timestamp).toISOString(),
        delegation_chain:
          typeof r.delegation_chain === "string"
            ? JSON.parse(r.delegation_chain)
            : r.delegation_chain,
      })) as AuditEvent12Field[],
      total: Number(countRes.rows[0]?.total || 0),
    };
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

  async listHitlRequestsFromDb(status?: string): Promise<HitlApprovalRequest[]> {
    if (!this.pgReady || !this.pool) return this.listHitlRequests(status);
    const params: unknown[] = [this.cfg.config.defaultTenantId];
    let sql = `SELECT * FROM hitl_approval_requests WHERE tenant_id = $1`;
    if (status) {
      params.push(status);
      sql += ` AND status = $2`;
    }
    sql += ` ORDER BY created_at DESC LIMIT 100`;
    const res = await this.pool.query(sql, params);
    return res.rows.map((r) => ({
      ...r,
      args_encrypted_payload: Buffer.isBuffer(r.args_encrypted_payload)
        ? r.args_encrypted_payload.toString("base64")
        : String(r.args_encrypted_payload),
      required_approver_group: r.required_approver_group || "finance-managers",
      created_at: new Date(r.created_at).toISOString(),
      expires_at: new Date(r.expires_at).toISOString(),
      decided_at: r.decided_at ? new Date(r.decided_at).toISOString() : null,
      executed_at: r.executed_at ? new Date(r.executed_at).toISOString() : null,
    })) as HitlApprovalRequest[];
  }

  async aggregateMonthlyRoiFromDb(targetMonth: string): Promise<{
    totalCalls: number;
    blocked: number;
    piiCount: number;
    reads: number;
    p95: number;
    avg: number;
    approved: number;
    rejected: number;
    pending: number;
  } | null> {
    if (!this.pgReady || !this.pool) return null;
    const [y, m] = targetMonth.split("-").map(Number);
    const startDate = new Date(0);
    startDate.setUTCFullYear(y, m - 1, 1);
    startDate.setUTCHours(0, 0, 0, 0);
    const endDate = new Date(0);
    endDate.setUTCFullYear(y, m, 1);
    endDate.setUTCHours(0, 0, 0, 0);
    const startIso = startDate.toISOString();
    const endIso = endDate.toISOString();
    const tenantId = this.cfg.config.defaultTenantId;

    try {
      const [auditAgg, hitlAgg] = await Promise.all([
        this.pool.query(
          `SELECT
             COUNT(*)::int AS total_calls,
             COUNT(*) FILTER (WHERE allow_deny = 'DENY')::int AS blocked,
             COALESCE(SUM(pii_redacted_count), 0)::int AS pii_count,
             COUNT(*) FILTER (WHERE normalized_action = 'READ')::int AS reads,
             COALESCE(ROUND(AVG(latency_ms)), 0)::int AS avg_latency,
             COALESCE((
               SELECT s.latency_ms
               FROM (
                 SELECT latency_ms, ROW_NUMBER() OVER (ORDER BY latency_ms) - 1 AS rn, COUNT(*) OVER () AS cnt
                 FROM audit_logs_12field
                 WHERE tenant_id = $1 AND timestamp >= $2 AND timestamp < $3
               ) s
               WHERE s.rn = LEAST(s.cnt - 1, FLOOR(s.cnt * 0.95)::int)
             ), 0)::int AS p95_latency
           FROM audit_logs_12field
           WHERE tenant_id = $1 AND timestamp >= $2 AND timestamp < $3`,
          [tenantId, startIso, endIso],
        ),
        this.pool.query(
          `SELECT
             COUNT(*) FILTER (WHERE status IN ('APPROVED', 'EXECUTED'))::int AS approved,
             COUNT(*) FILTER (WHERE status = 'REJECTED')::int AS rejected,
             COUNT(*) FILTER (WHERE status = 'PENDING')::int AS pending
           FROM hitl_approval_requests
           WHERE tenant_id = $1 AND created_at >= $2 AND created_at < $3`,
          [tenantId, startIso, endIso],
        ),
      ]);

      const a = auditAgg.rows[0] || {};
      const h = hitlAgg.rows[0] || {};
      return {
        totalCalls: Number(a.total_calls || 0),
        blocked: Number(a.blocked || 0),
        piiCount: Number(a.pii_count || 0),
        reads: Number(a.reads || 0),
        p95: Number(a.p95_latency || 0),
        avg: Number(a.avg_latency || 0),
        approved: Number(h.approved || 0),
        rejected: Number(h.rejected || 0),
        pending: Number(h.pending || 0),
      };
    } catch (err) {
      this.logger.warn(
        `Monthly ROI DB query failed, falling back to memory mirror: ${err instanceof Error ? err.message : String(err)}`,
      );
      return null;
    }
  }

  async upsertSiemCursor(targetSystem: string, eventId: string | null, timestamp: string): Promise<void> {
    this.siemCursors.set(targetSystem, { eventId, timestamp });
    if (this.pgReady && this.pool) {
      await this.pool.query(
        `INSERT INTO siem_export_cursors (tenant_id, target_system, last_exported_event_id, last_exported_timestamp, updated_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (tenant_id, target_system) DO UPDATE SET
           last_exported_event_id = EXCLUDED.last_exported_event_id,
           last_exported_timestamp = EXCLUDED.last_exported_timestamp,
           updated_at = NOW()`,
        [this.cfg.config.defaultTenantId, targetSystem, eventId, timestamp],
      );
    }
  }

  /** Atomic Valkey Lua sliding-window rate limiter (with seamless in-memory fallback) */
  async checkSlidingWindowRateLimitAsync(
    key: string,
    maxRequests: number,
    windowMs = 60_000,
  ): Promise<boolean> {
    if (this.valkeyReady && this.valkey) {
      try {
        const now = Date.now();
        const res = await this.valkey.eval(
          SLIDING_WINDOW_LUA,
          1,
          key,
          String(now),
          String(windowMs),
          String(maxRequests),
          `${now}-${Math.random().toString(36).slice(2, 8)}`,
        );
        return Number(res) === 1;
      } catch {
        this.valkeyReady = false;
      }
    }
    return this.checkSlidingWindowRateLimit(key, maxRequests, windowMs);
  }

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

  consumeTokenBudget(principal: string, estimatedTokens: number, dailyMax: number): boolean {
    const dayKey = new Date().toISOString().slice(0, 10);
    const current = this.tokenBudgets.get(principal);
    if (!current || current.dayKey !== dayKey) {
      if (estimatedTokens > dailyMax) return false;
      this.tokenBudgets.set(principal, { tokens: estimatedTokens, dayKey });
      return true;
    }
    if (current.tokens + estimatedTokens > dailyMax) return false;
    current.tokens += estimatedTokens;
    return true;
  }

  async acquireLockAsync(key: string, token: string, ttlSeconds = 60): Promise<boolean> {
    if (this.valkeyReady && this.valkey) {
      try {
        const ok = await this.valkey.set(key, token, "EX", ttlSeconds, "NX");
        return ok === "OK";
      } catch {
        this.valkeyReady = false;
      }
    }
    return this.acquireLock(key, token, ttlSeconds);
  }

  acquireLock(key: string, token: string, ttlSeconds = 60): boolean {
    const now = Date.now();
    const existing = this.locks.get(key);
    if (existing && existing.expiresAt > now) return false;
    this.locks.set(key, { token, expiresAt: now + ttlSeconds * 1000 });
    return true;
  }

  async releaseLockAsync(key: string, token: string): Promise<void> {
    if (this.valkeyReady && this.valkey) {
      try {
        const current = await this.valkey.get(key);
        if (current === token) await this.valkey.del(key);
        return;
      } catch {
        this.valkeyReady = false;
      }
    }
    this.releaseLock(key, token);
  }

  releaseLock(key: string, token: string): void {
    const existing = this.locks.get(key);
    if (existing && existing.token === token) this.locks.delete(key);
  }

  async setCircuitStateInValkey(key: string, state: Record<string, string | number>): Promise<void> {
    if (this.valkeyReady && this.valkey) {
      try {
        await this.valkey.hset(key, state);
        await this.valkey.expire(key, 300);
      } catch {
        // non-blocking
      }
    }
  }

  setPkceState(stateId: string, value: string, ttlSeconds = 300): void {
    this.pkceStore.set(stateId, { value, expiresAt: Date.now() + ttlSeconds * 1000 });
    if (this.valkeyReady && this.valkey) {
      void this.valkey.set(`oauth:pkce:${stateId}`, value, "EX", ttlSeconds).catch(() => {});
    }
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
