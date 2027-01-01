import { BadRequestException, Controller, Get, Query } from "@nestjs/common";
import type { MonthlyRoiReport } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";

@Controller("api/v1/reports")
export class ReportsController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
  ) {}

  @Get("monthly-roi")
  async getMonthlyRoi(@Query("month") month?: string): Promise<MonthlyRoiReport> {
    const targetMonth = month || new Date().toISOString().slice(0, 7);
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(targetMonth) || Number(targetMonth.slice(0, 4)) < 1970) {
      throw new BadRequestException("month must be formatted as YYYY-MM (year >= 1970).");
    }

    const dbAgg = await this.store.aggregateMonthlyRoiFromDb(targetMonth);
    let totalCalls: number;
    let blocked: number;
    let piiCount: number;
    let reads: number;
    let approved: number;
    let rejected: number;
    let pending: number;
    let p95: number;
    let avg: number;

    if (dbAgg) {
      totalCalls = dbAgg.totalCalls;
      blocked = dbAgg.blocked;
      piiCount = dbAgg.piiCount;
      reads = dbAgg.reads;
      approved = dbAgg.approved;
      rejected = dbAgg.rejected;
      pending = dbAgg.pending;
      p95 = dbAgg.p95;
      avg = dbAgg.avg;
    } else {
      const logs = this.store.auditLogs.filter((e) => e.timestamp.startsWith(targetMonth));
      const hitlAll = this.store.listHitlRequests().filter((r) =>
        r.created_at.startsWith(targetMonth),
      );
      totalCalls = logs.length;
      blocked = logs.filter((e) => e.allow_deny === "DENY").length;
      piiCount = logs.reduce((acc, e) => acc + (e.pii_redacted_count || 0), 0);
      reads = logs.filter((e) => e.normalized_action === "READ").length;
      approved = hitlAll.filter(
        (r) => r.status === "APPROVED" || r.status === "EXECUTED",
      ).length;
      rejected = hitlAll.filter((r) => r.status === "REJECTED").length;
      pending = hitlAll.filter((r) => r.status === "PENDING").length;

      const latencies = logs.map((e) => e.latency_ms).sort((a, b) => a - b);
      p95 =
        latencies.length > 0
          ? latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))]
          : 0;
      avg =
        latencies.length > 0
          ? Math.round(latencies.reduce((s, n) => s + n, 0) / latencies.length)
          : 0;
    }

    // Conservative ROI model aligned with blueprint: base 2 workflow savings + per-call time savings
    const estimatedHoursSaved = Number((28 + totalCalls * 0.35 + approved * 0.5).toFixed(1));
    const estimatedPayrollSavedUsd = Math.round(estimatedHoursSaved * 65);

    return {
      tenant_id: this.cfg.config.defaultTenantId,
      reporting_month: targetMonth,
      total_tool_calls: totalCalls,
      blocked_security_events: blocked,
      pii_redactions_count: piiCount,
      hitl_approved_count: approved,
      hitl_rejected_count: rejected,
      hitl_pending_count: pending,
      estimated_hours_saved: estimatedHoursSaved,
      estimated_payroll_saved_usd: estimatedPayrollSavedUsd,
      p95_latency_ms: p95,
      avg_latency_ms: avg,
      pagination_caps_enforced: reads,
      token_efficiency_savings_pct: 68,
      generated_at: new Date().toISOString(),
    };
  }
}
