import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from "@nestjs/common";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";

/**
 * Watermarked Outbox SIEM Cursor Worker.
 * Streams immutable 12-field audit batches to Datadog, Splunk, Microsoft Sentinel,
 * or S3 webhook using an ordered high-watermark cursor (at-least-once delivery).
 */
@Injectable()
export class SiemWorkerService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(SiemWorkerService.name);
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private lastExportedTimestamp = "1970-01-01T00:00:00.000Z";
  private totalExported = 0;

  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
  ) {}

  onModuleInit(): void {
    if (!this.cfg.config.siemWebhookUrl) return;
    this.timer = setInterval(() => {
      void this.flushPendingBatch();
    }, 10_000);
    this.logger.log("Started watermarked SIEM outbox streaming worker (10s interval).");
  }

  onModuleDestroy(): void {
    if (this.timer) clearInterval(this.timer);
  }

  getStatus() {
    return {
      configured: Boolean(this.cfg.config.siemWebhookUrl),
      last_exported_timestamp: this.lastExportedTimestamp,
      total_exported: this.totalExported,
    };
  }

  async flushPendingBatch(): Promise<number> {
    if (this.running || !this.cfg.config.siemWebhookUrl) return 0;
    this.running = true;
    try {
      const pending = this.store.auditLogs
        .filter((e) => e.timestamp > this.lastExportedTimestamp)
        .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
        .slice(0, 100);
      if (pending.length === 0) return 0;

      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (this.cfg.config.siemWebhookToken) {
        headers.Authorization = `Bearer ${this.cfg.config.siemWebhookToken}`;
      }
      const res = await fetch(this.cfg.config.siemWebhookUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({ events: pending, count: pending.length }),
        signal: AbortSignal.timeout(4000),
      });
      if (res.ok) {
        const last = pending[pending.length - 1];
        this.lastExportedTimestamp = last.timestamp;
        this.totalExported += pending.length;
        await this.store.upsertSiemCursor("WEBHOOK_SIEM", last.event_id, last.timestamp);
        return pending.length;
      }
      return 0;
    } catch {
      return 0;
    } finally {
      this.running = false;
    }
  }
}
