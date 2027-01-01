import { Controller, Get } from "@nestjs/common";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { ToolPinVerifierService } from "../policy/tool-pin-verifier.service";
import { SiemWorkerService } from "../audit/siem-worker.service";

@Controller("health")
export class HealthController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
    private readonly toolPins: ToolPinVerifierService,
    private readonly siemWorker: SiemWorkerService,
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
  ready() {
    const tools = this.toolPins.listTools();
    const tamperedCount = tools.filter((t) => t.tampered).length;
    return {
      status: tamperedCount === 0 ? "ready" : "degraded_tool_pin_mismatch",
      storage_mode: this.cfg.config.storageMode,
      postgres_ready: this.store.isPostgresReady(),
      valkey_ready: this.store.isValkeyReady(),
      siem_worker: this.siemWorker.getStatus(),
      pinned_tools_count: tools.length,
      tampered_tools_count: tamperedCount,
      audit_log_count: this.store.auditLogs.length,
      pending_hitl_count: this.store.listHitlRequests("PENDING").length,
      timestamp: new Date().toISOString(),
    };
  }
}
