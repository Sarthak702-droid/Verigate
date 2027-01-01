import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from "@nestjs/common";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { HitlStateMachineService } from "./hitl-state-machine";

/**
 * Reliable Transactional Outbox Dispatcher for HITL Execution (n8n mode).
 *
 * Polls `hitl_outbox` for PENDING rows every 2-5s (default 2.5s), dispatches the
 * exact RFC 8785 canonical JSON v2 payload to N8N_HITL_EXECUTE_WEBHOOK_URL with
 * exponential backoff (max 5 attempts -> DEAD_LETTER).
 *
 * IMPORTANT: Receiving HTTP 2xx from the webhook marks the outbox row DISPATCHED,
 * NOT the HITL request EXECUTED. Only the authenticated callback to
 * `POST /api/v1/internal/n8n/execute` transitions EXECUTING -> EXECUTED | FAILED.
 */
@Injectable()
export class HitlOutboxDispatcherService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(HitlOutboxDispatcherService.name);
  private timer: NodeJS.Timeout | null = null;
  private running = false;

  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
    private readonly hitl: HitlStateMachineService,
  ) {}

  onModuleInit(): void {
    const intervalMs = this.cfg.config.hitlOutboxPollIntervalMs;
    this.timer = setInterval(() => {
      void this.dispatchDueBatch();
    }, intervalMs);
    this.timer.unref?.();
    this.logger.log(
      `Started hitl_outbox dispatcher (poll=${intervalMs}ms, maxAttempts=${this.cfg.config.hitlOutboxMaxAttempts}, baseBackoff=${this.cfg.config.hitlOutboxBaseBackoffMs}ms).`,
    );
  }

  onModuleDestroy(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  getStatus() {
    const stats = this.store.getHitlOutboxStats();
    return {
      mode: this.cfg.config.hitlExecutionMode,
      webhook_configured: Boolean(this.cfg.config.n8nHitlExecuteWebhookUrl),
      poll_interval_ms: this.cfg.config.hitlOutboxPollIntervalMs,
      base_backoff_ms: this.cfg.config.hitlOutboxBaseBackoffMs,
      max_attempts: this.cfg.config.hitlOutboxMaxAttempts,
      pending_count: stats.pending,
      dispatched_count: stats.dispatched,
      dead_letter_count: stats.dead_letter,
    };
  }

  async dispatchDueBatch(): Promise<number> {
    if (this.running) return 0;
    if (this.cfg.config.hitlExecutionMode !== "n8n") return 0;
    const webhookUrl = this.cfg.config.n8nHitlExecuteWebhookUrl;
    if (!webhookUrl) return 0;

    this.running = true;
    const maxAttempts = this.cfg.config.hitlOutboxMaxAttempts;
    const baseBackoffMs = this.cfg.config.hitlOutboxBaseBackoffMs;
    let dispatched = 0;

    try {
      const dueRows = await this.store.claimDueHitlOutbox(10, 30_000, maxAttempts);
      for (const row of dueRows) {
        try {
          const res = await fetch(webhookUrl, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Internal-Bridge-Secret": this.cfg.config.internalBridgeSecret,
              "X-Idempotency-Key": row.payload_json.idempotency_key,
            },
            body: JSON.stringify(row.payload_json),
            signal: AbortSignal.timeout(10_000),
          });

          if (res.ok) {
            await this.store.markOutboxDispatched(
              row.tenant_id,
              row.outbox_id,
              row.request_id,
              row.attempts,
            );
            dispatched += 1;
            continue;
          }

          const errText = await res.text().catch(() => "");
          throw new Error(
            `n8n webhook returned HTTP ${res.status}${errText ? `: ${errText.slice(0, 200)}` : ""}`,
          );
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : String(err);
          const exhausted = row.attempts >= maxAttempts;
          const nextStatus = exhausted ? "DEAD_LETTER" : "PENDING";
          const delayMs = exhausted ? 0 : baseBackoffMs * 2 ** Math.max(0, row.attempts - 1);
          const nextAttemptAt = new Date(Date.now() + delayMs).toISOString();

          const failedReq = await this.store.markOutboxRetryOrDeadLetter(
            row.tenant_id,
            row.outbox_id,
            row.request_id,
            nextStatus,
            nextAttemptAt,
            errMsg,
            row.attempts,
          );

          if (exhausted) {
            if (failedReq) {
              await this.hitl.notifyOutboxDeadLetter(failedReq, errMsg);
            }
          } else {
            this.logger.warn(
              `hitl_outbox dispatch failed for ${row.request_id} (attempt ${row.attempts}/${maxAttempts}); retrying in ${delayMs}ms: ${errMsg}`,
            );
          }
        }
      }
      return dispatched;
    } catch (err) {
      this.logger.error(
        `hitl_outbox poll tick failed: ${err instanceof Error ? err.message : err}`,
      );
      return dispatched;
    } finally {
      this.running = false;
    }
  }
}
