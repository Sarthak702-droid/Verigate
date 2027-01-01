import { Controller, Get, Header } from "@nestjs/common";
import { StateStoreService } from "../storage/state-store.service";
import { ToolPinVerifierService } from "../policy/tool-pin-verifier.service";
import { TwelveFieldLoggerService } from "../audit/twelve-field-logger.service";

/**
 * Prometheus / OpenTelemetry-compatible metrics endpoint (GET /metrics).
 */
@Controller()
export class MetricsController {
  constructor(
    private readonly store: StateStoreService,
    private readonly toolPins: ToolPinVerifierService,
    private readonly auditLogger: TwelveFieldLoggerService,
  ) {}

  @Get("metrics")
  @Header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
  getPrometheusMetrics(): string {
    const logs = this.store.auditLogs;
    const total = logs.length;
    const denied = logs.filter((e) => e.allow_deny === "DENY").length;
    const piiRedacted = logs.reduce((s, e) => s + (e.pii_redacted_count || 0), 0);
    const hitlPending = this.store.listHitlRequests("PENDING").length;
    const tampered = this.toolPins.listTools().filter((t) => t.tampered).length;
    const avgLatency =
      total > 0 ? logs.reduce((s, e) => s + e.latency_ms, 0) / total : 0;

    return [
      "# HELP verigate_mcp_requests_total Total governed MCP audit events processed.",
      "# TYPE verigate_mcp_requests_total counter",
      `verigate_mcp_requests_total ${total}`,
      "# HELP verigate_security_blocks_total Total unauthorized or tampered MCP calls blocked.",
      "# TYPE verigate_security_blocks_total counter",
      `verigate_security_blocks_total ${denied}`,
      "# HELP verigate_pii_redacted_total Total PII tokens scrubbed prior to LLM return.",
      "# TYPE verigate_pii_redacted_total counter",
      `verigate_pii_redacted_total ${piiRedacted}`,
      "# HELP verigate_hitl_pending Current pending HITL write approvals.",
      "# TYPE verigate_hitl_pending gauge",
      `verigate_hitl_pending ${hitlPending}`,
      "# HELP verigate_tool_tamper_alerts Active SHA-256 tool-pin mismatch alerts.",
      "# TYPE verigate_tool_tamper_alerts gauge",
      `verigate_tool_tamper_alerts ${tampered}`,
      "# HELP verigate_valkey_connected Valkey 8 connection health (1=connected, 0=memory fallback).",
      "# TYPE verigate_valkey_connected gauge",
      `verigate_valkey_connected ${this.store.isValkeyReady() ? 1 : 0}`,
      "# HELP verigate_postgres_connected PostgreSQL 16+ connection health (1=connected, 0=memory fallback).",
      "# TYPE verigate_postgres_connected gauge",
      `verigate_postgres_connected ${this.store.isPostgresReady() ? 1 : 0}`,
      "# HELP verigate_audit_dropped_total Total audit events dropped due to ring-buffer overflow.",
      "# TYPE verigate_audit_dropped_total counter",
      `verigate_audit_dropped_total ${this.auditLogger.getDroppedCount()}`,
      "# HELP verigate_avg_latency_ms Average gateway processing latency in milliseconds.",
      "# TYPE verigate_avg_latency_ms gauge",
      `verigate_avg_latency_ms ${avgLatency.toFixed(2)}`,
      "",
    ].join("\n");
  }
}
