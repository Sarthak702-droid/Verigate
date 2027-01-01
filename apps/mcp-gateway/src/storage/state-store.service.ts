import { Injectable, OnModuleDestroy, OnModuleInit, Logger } from "@nestjs/common";
import { Pool, type PoolClient } from "pg";
import Redis from "ioredis";
import type {
  AuditEvent12Field,
  HitlApprovalRequest,
  HitlOutboxPayload,
  HitlOutboxRow,
  HitlOutboxStatus,
} from "@verigate/shared-types";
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
  readonly hitlOutbox = new Map<string, HitlOutboxRow>();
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

  /**
   * Executes a PostgreSQL transaction scoped to a single tenant via RLS
   * (`SET LOCAL app.current_tenant_id`).
   */
  private async withTenantTransaction<T>(
    tenantId: string,
    fn: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    if (!this.pool) {
      throw new Error("PostgreSQL pool is not initialized.");
    }
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tenantId]);
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  private mapHitlRow(r: Record<string, any>): HitlApprovalRequest {
    return {
      ...r,
      args_encrypted_payload: Buffer.isBuffer(r.args_encrypted_payload)
        ? r.args_encrypted_payload.toString("base64")
        : String(r.args_encrypted_payload),
      required_approver_group: r.required_approver_group || "finance-managers",
      created_at: new Date(r.created_at).toISOString(),
      expires_at: new Date(r.expires_at).toISOString(),
      decided_at: r.decided_at ? new Date(r.decided_at).toISOString() : null,
      executed_at: r.executed_at ? new Date(r.executed_at).toISOString() : null,
    } as HitlApprovalRequest;
  }

  private mapOutboxRow(r: Record<string, any>): HitlOutboxRow {
    const payload =
      typeof r.payload_json === "string"
        ? (JSON.parse(r.payload_json) as HitlOutboxPayload)
        : (r.payload_json as HitlOutboxPayload);
    return {
      outbox_id: String(r.outbox_id),
      tenant_id: String(r.tenant_id),
      request_id: String(r.request_id),
      payload_json: payload,
      status: r.status as HitlOutboxStatus,
      attempts: Number(r.attempts || 0),
      next_attempt_at: new Date(r.next_attempt_at).toISOString(),
      created_at: new Date(r.created_at).toISOString(),
    };
  }

  private async upsertHitlRequestWithClient(
    client: PoolClient,
    req: HitlApprovalRequest,
  ): Promise<void> {
    await client.query(
      `INSERT INTO hitl_approval_requests (
        request_id, tenant_id, idempotency_key, requester_principal, agent_client_id, tool_name,
        resource_id, policy_id_version, args_sanitized_json, args_encrypted_payload,
        diff_preview_json, expected_etag, blast_radius_summary, payload_hmac_sha256, hmac_key_id,
        status, channel, channel_message_ts, approver_principal, decision_reason,
        execution_attempts, last_error, created_at, expires_at, decided_at, executed_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26)
      ON CONFLICT (request_id) DO UPDATE SET
        idempotency_key = COALESCE(EXCLUDED.idempotency_key, hitl_approval_requests.idempotency_key),
        status = EXCLUDED.status,
        approver_principal = EXCLUDED.approver_principal,
        decision_reason = EXCLUDED.decision_reason,
        execution_attempts = EXCLUDED.execution_attempts,
        last_error = EXCLUDED.last_error,
        decided_at = EXCLUDED.decided_at,
        executed_at = EXCLUDED.executed_at,
        channel_message_ts = EXCLUDED.channel_message_ts`,
      [
        req.request_id,
        req.tenant_id,
        req.idempotency_key || null,
        req.requester_principal,
        req.agent_client_id,
        req.tool_name,
        req.resource_id,
        req.policy_id_version,
        JSON.stringify(req.args_sanitized_json),
        Buffer.from(req.args_encrypted_payload, "base64"),
        JSON.stringify(req.diff_preview_json),
        req.expected_etag || null,
        req.blast_radius_summary,
        req.payload_hmac_sha256,
        req.hmac_key_id || "k1",
        req.status,
        req.channel,
        req.channel_message_ts,
        req.approver_principal,
        req.decision_reason,
        req.execution_attempts ?? 0,
        req.last_error ?? null,
        req.created_at,
        req.expires_at,
        req.decided_at,
        req.executed_at,
      ],
    );
  }

  async appendAuditEvent(event: AuditEvent12Field): Promise<void> {
    this.auditLogs.unshift(event);
    if (this.auditLogs.length > 10000) this.auditLogs.length = 10000;

    if (this.pgReady && this.pool) {
      await this.withTenantTransaction(event.tenant_id, async (client) => {
        await client.query(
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
      });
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
    return this.withTenantTransaction(this.cfg.config.defaultTenantId, async (client) => {
      const countRes = await client.query(
        `SELECT COUNT(*)::int AS total FROM audit_logs_12field WHERE ${where}`,
        params,
      );
      params.push(filters.limit, filters.offset);
      const dataRes = await client.query(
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
    });
  }

  async saveHitlRequest(req: HitlApprovalRequest): Promise<void> {
    if (this.pgReady && this.pool) {
      await this.withTenantTransaction(req.tenant_id, async (client) => {
        await this.upsertHitlRequestWithClient(client, req);
      });
    }
    this.hitlRequests.set(req.request_id, { ...req });
  }

  /**
   * Single atomic transaction: sets hitl_approval_requests.status='EXECUTING'
   * and inserts a PENDING row into hitl_outbox for reliable at-least-once dispatch to n8n.
   */
  async transitionHitlToExecutingAndEnqueueOutbox(
    req: HitlApprovalRequest,
    outboxRow: HitlOutboxRow,
  ): Promise<void> {
    if (this.pgReady && this.pool) {
      await this.withTenantTransaction(req.tenant_id, async (client) => {
        await this.upsertHitlRequestWithClient(client, req);
        await client.query(
          `INSERT INTO hitl_outbox (
            outbox_id, tenant_id, request_id, payload_json, status, attempts, next_attempt_at, created_at
          ) VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$8)`,
          [
            outboxRow.outbox_id,
            outboxRow.tenant_id,
            outboxRow.request_id,
            JSON.stringify(outboxRow.payload_json),
            outboxRow.status,
            outboxRow.attempts,
            outboxRow.next_attempt_at,
            outboxRow.created_at,
          ],
        );
      });
    }
    this.hitlRequests.set(req.request_id, { ...req });
    this.hitlOutbox.set(outboxRow.outbox_id, { ...outboxRow });
  }

  /**
   * Claims due PENDING outbox rows with SKIP LOCKED (multi-replica safe) and increments
   * attempts + sets a lease timestamp so crashes never cause infinite retries.
   */
  async claimDueHitlOutbox(
    limit = 10,
    leaseMs = 30_000,
    maxAttempts = 5,
  ): Promise<HitlOutboxRow[]> {
    if (this.pgReady && this.pool) {
      const tenantId = this.cfg.config.defaultTenantId;
      const rows = await this.withTenantTransaction(tenantId, async (client) => {
        const res = await client.query(
          `WITH due AS (
            SELECT outbox_id
            FROM hitl_outbox
            WHERE status = 'PENDING'
              AND next_attempt_at <= NOW()
              AND attempts < $3
            ORDER BY next_attempt_at ASC, created_at ASC
            LIMIT $1
            FOR UPDATE SKIP LOCKED
          )
          UPDATE hitl_outbox o
          SET attempts = o.attempts + 1,
              next_attempt_at = NOW() + ($2::bigint * INTERVAL '1 millisecond')
          FROM due
          WHERE o.outbox_id = due.outbox_id
          RETURNING o.outbox_id, o.tenant_id, o.request_id, o.payload_json,
                    o.status, o.attempts, o.next_attempt_at, o.created_at`,
          [limit, leaseMs, maxAttempts],
        );
        return res.rows.map((r) => this.mapOutboxRow(r));
      });
      for (const row of rows) {
        this.hitlOutbox.set(row.outbox_id, { ...row });
      }
      return rows;
    }

    const now = Date.now();
    const due = Array.from(this.hitlOutbox.values())
      .filter(
        (r) =>
          r.status === "PENDING" &&
          Date.parse(r.next_attempt_at) <= now &&
          r.attempts < maxAttempts,
      )
      .sort((a, b) => Date.parse(a.next_attempt_at) - Date.parse(b.next_attempt_at))
      .slice(0, limit);

    const claimed: HitlOutboxRow[] = [];
    for (const row of due) {
      row.attempts += 1;
      row.next_attempt_at = new Date(now + leaseMs).toISOString();
      claimed.push({ ...row });
    }
    return claimed;
  }

  async markOutboxDispatched(
    tenantId: string,
    outboxId: string,
    requestId: string,
    attempts: number,
  ): Promise<void> {
    if (this.pgReady && this.pool) {
      await this.withTenantTransaction(tenantId, async (client) => {
        await client.query(
          `UPDATE hitl_outbox SET status = 'DISPATCHED' WHERE outbox_id = $1`,
          [outboxId],
        );
        await client.query(
          `UPDATE hitl_approval_requests SET execution_attempts = $1, last_error = NULL WHERE request_id = $2`,
          [attempts, requestId],
        );
      });
    }
    const existing = this.hitlOutbox.get(outboxId);
    if (existing) existing.status = "DISPATCHED";
    const req = this.hitlRequests.get(requestId);
    if (req) {
      req.execution_attempts = attempts;
      req.last_error = null;
    }
  }

  async markOutboxRetryOrDeadLetter(
    tenantId: string,
    outboxId: string,
    requestId: string,
    nextStatus: "PENDING" | "DEAD_LETTER",
    nextAttemptAt: string,
    errorMessage: string,
    attempts: number,
  ): Promise<HitlApprovalRequest | null> {
    const deadLetterReason = `Outbox dispatch exhausted after ${attempts} attempts (${errorMessage}); moved to DEAD_LETTER.`;
    let failedReq: HitlApprovalRequest | null = null;

    if (this.pgReady && this.pool) {
      failedReq = await this.withTenantTransaction(tenantId, async (client) => {
        await client.query(
          `UPDATE hitl_outbox
           SET status = $1, next_attempt_at = $2
           WHERE outbox_id = $3`,
          [nextStatus, nextAttemptAt, outboxId],
        );
        if (nextStatus === "DEAD_LETTER") {
          // Only return failedReq when status actually transitioned from EXECUTING -> FAILED
          // so a concurrent late callback that already set EXECUTED never triggers a spurious ERROR audit.
          const updated = await client.query(
            `UPDATE hitl_approval_requests
             SET execution_attempts = $1,
                 last_error = $2,
                 status = 'FAILED',
                 decision_reason = $3
             WHERE request_id = $4 AND status = 'EXECUTING'
             RETURNING *`,
            [attempts, errorMessage, deadLetterReason, requestId],
          );
          if (updated.rows[0]) {
            return this.mapHitlRow(updated.rows[0]);
          }
          await client.query(
            `UPDATE hitl_approval_requests
             SET execution_attempts = $1, last_error = $2
             WHERE request_id = $3 AND status <> 'EXECUTED'`,
            [attempts, errorMessage, requestId],
          );
          return null;
        }
        await client.query(
          `UPDATE hitl_approval_requests
           SET execution_attempts = $1, last_error = $2
           WHERE request_id = $3`,
          [attempts, errorMessage, requestId],
        );
        return null;
      });
    }

    const existing = this.hitlOutbox.get(outboxId);
    if (existing) {
      existing.status = nextStatus;
      existing.next_attempt_at = nextAttemptAt;
    }
    const req = this.hitlRequests.get(requestId);
    if (req) {
      req.execution_attempts = attempts;
      if (req.status !== "EXECUTED") {
        req.last_error = errorMessage;
      }
      if (nextStatus === "DEAD_LETTER" && req.status === "EXECUTING") {
        req.status = "FAILED";
        req.decision_reason = deadLetterReason;
        failedReq = { ...req };
      }
    } else if (failedReq) {
      this.hitlRequests.set(failedReq.request_id, { ...failedReq });
    }
    return failedReq;
  }

  listHitlOutbox(status?: HitlOutboxStatus): HitlOutboxRow[] {
    const all = Array.from(this.hitlOutbox.values())
      .map((r) => ({ ...r }))
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
    return status ? all.filter((r) => r.status === status) : all;
  }

  async getHitlOutboxStatsFromDb(): Promise<{
    pending: number;
    dispatched: number;
    dead_letter: number;
  }> {
    if (this.pgReady && this.pool) {
      const tenantId = this.cfg.config.defaultTenantId;
      return this.withTenantTransaction(tenantId, async (client) => {
        const res = await client.query(
          `SELECT status, COUNT(*)::int AS cnt FROM hitl_outbox WHERE tenant_id = $1 GROUP BY status`,
          [tenantId],
        );
        const out = { pending: 0, dispatched: 0, dead_letter: 0 };
        for (const r of res.rows) {
          if (r.status === "PENDING") out.pending = Number(r.cnt);
          else if (r.status === "DISPATCHED") out.dispatched = Number(r.cnt);
          else if (r.status === "DEAD_LETTER") out.dead_letter = Number(r.cnt);
        }
        return out;
      });
    }
    return this.getHitlOutboxStats();
  }

  getHitlOutboxStats(): { pending: number; dispatched: number; dead_letter: number } {
    let pending = 0;
    let dispatched = 0;
    let dead_letter = 0;
    for (const row of this.hitlOutbox.values()) {
      if (row.status === "PENDING") pending += 1;
      else if (row.status === "DISPATCHED") dispatched += 1;
      else if (row.status === "DEAD_LETTER") dead_letter += 1;
    }
    return { pending, dispatched, dead_letter };
  }

  getHitlRequest(requestId: string): HitlApprovalRequest | undefined {
    const found = this.hitlRequests.get(requestId);
    return found ? { ...found } : undefined;
  }

  async getHitlRequestFromDb(requestId: string): Promise<HitlApprovalRequest | undefined> {
    if (this.pgReady && this.pool) {
      const tenantId = this.cfg.config.defaultTenantId;
      const row = await this.withTenantTransaction(tenantId, async (client) => {
        const res = await client.query(
          `SELECT * FROM hitl_approval_requests WHERE request_id = $1`,
          [requestId],
        );
        return res.rows[0] ? this.mapHitlRow(res.rows[0]) : undefined;
      });
      if (row) {
        this.hitlRequests.set(row.request_id, { ...row });
        return { ...row };
      }
      return undefined;
    }
    return this.getHitlRequest(requestId);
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
    return this.withTenantTransaction(this.cfg.config.defaultTenantId, async (client) => {
      const res = await client.query(sql, params);
      return res.rows.map((r) => this.mapHitlRow(r));
    });
  }

  async upsertSiemCursor(targetSystem: string, eventId: string | null, timestamp: string): Promise<void> {
    this.siemCursors.set(targetSystem, { eventId, timestamp });
    if (this.pgReady && this.pool) {
      await this.withTenantTransaction(this.cfg.config.defaultTenantId, async (client) => {
        await client.query(
          `INSERT INTO siem_export_cursors (tenant_id, target_system, last_exported_event_id, last_exported_timestamp, updated_at)
           VALUES ($1, $2, $3, $4, NOW())
           ON CONFLICT (tenant_id, target_system) DO UPDATE SET
             last_exported_event_id = EXCLUDED.last_exported_event_id,
             last_exported_timestamp = EXCLUDED.last_exported_timestamp,
             updated_at = NOW()`,
          [this.cfg.config.defaultTenantId, targetSystem, eventId, timestamp],
        );
      });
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
