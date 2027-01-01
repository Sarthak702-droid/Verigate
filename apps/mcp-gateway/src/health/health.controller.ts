import { Controller, Get, Res } from "@nestjs/common";
import type { Response } from "express";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { ToolPinVerifierService } from "../policy/tool-pin-verifier.service";
import { SiemWorkerService } from "../audit/siem-worker.service";
import { HitlOutboxDispatcherService } from "../hitl/hitl-outbox-dispatcher.service";
import { JwksVerifierService } from "../auth/jwks-verifier.service";
import { TwelveFieldLoggerService } from "../audit/twelve-field-logger.service";

@Controller("health")
export class HealthController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
    private readonly toolPins: ToolPinVerifierService,
    private readonly siemWorker: SiemWorkerService,
    private readonly hitlOutbox: HitlOutboxDispatcherService,
    private readonly jwks: JwksVerifierService,
    private readonly auditLogger: TwelveFieldLoggerService,
  ) {}

  @Get("live")
  live() {
    return {
      status: "ok",
      service: "verigate-mcp-gateway",
      residency_region: this.cfg.config.residencyRegion,
      timestamp: new Date().toISOString(),
    };
  }

  @Get("ready")
  async ready(@Res() res: Response) {
    const tools = this.toolPins.listTools();
    const tamperedCount = tools.filter((t) => t.tampered).length;
    const jwksStatus = this.jwks.getJwksStatus();
    const outboxStats = await this.store.getHitlOutboxStatsFromDb();

    const body = {
      status:
        tamperedCount > 0
          ? "unhealthy_tool_pin_mismatch"
          : jwksStatus.external_stale
            ? "degraded_jwks_cached"
            : "ready",
      storage_mode: this.cfg.config.storageMode,
      hitl_execution_mode: this.cfg.config.hitlExecutionMode,
      hitl_outbox: {
        ...this.hitlOutbox.getStatus(),
        pending_count: outboxStats.pending,
        dispatched_count: outboxStats.dispatched,
        dead_letter_count: outboxStats.dead_letter,
      },
      postgres_ready: this.store.isPostgresReady(),
      valkey_ready: this.store.isValkeyReady(),
      jwks_cached: jwksStatus.cached,
      jwks_external_stale: jwksStatus.external_stale,
      siem_worker: this.siemWorker.getStatus(),
      pinned_tools_count: tools.length,
      tampered_tools_count: tamperedCount,
      audit_log_count: this.store.auditLogs.length,
      audit_dropped_count: this.auditLogger.getDroppedCount(),
      pending_hitl_count: this.store.listHitlRequests("PENDING").length,
      timestamp: new Date().toISOString(),
    };

    // Fail readiness (503) on tampered tool pins; tolerate transient IdP JWKS blips when cache exists (Issue #8)
    const httpStatus = tamperedCount > 0 ? 503 : 200;
    return res.status(httpStatus).json(body);
  }
}
