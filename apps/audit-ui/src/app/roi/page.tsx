"use client";

import { useMemo } from "react";
import { Printer } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useConsole } from "@/components/ConsoleStore";
import { BrandMark, PageHeader, StatusBadge } from "@/components/ui";
import {
  buildThirtyDaySeries,
  PLATFORM_MONTHLY_COST_USD,
} from "@/lib/seed-telemetry";
import { formatCurrency, formatInteger } from "@/lib/format";

export default function ExecutiveReportPage() {
  const {
    baselineRoi,
    roiSource,
    roiHourlyRate,
    sessionDelta,
    pendingHitlCount,
    gatewayOnline,
    theme,
  } = useConsole();

  const hasOfflineDelta =
    sessionDelta.extraCalls > 0 ||
    sessionDelta.extraBlocked > 0 ||
    sessionDelta.extraPii > 0 ||
    sessionDelta.extraApproved > 0 ||
    sessionDelta.extraRejected > 0;
  const isPureLive = roiSource === "live" && (gatewayOnline || !hasOfflineDelta);

  const metrics = useMemo(() => {
    const delta = roiSource === "live" && gatewayOnline
      ? { extraCalls: 0, extraBlocked: 0, extraPii: 0, extraApproved: 0, extraRejected: 0 }
      : sessionDelta;
    const totalCalls = baselineRoi.total_tool_calls + delta.extraCalls;
    const blocked =
      baselineRoi.blocked_security_events + delta.extraBlocked;
    const piiRedacted =
      baselineRoi.pii_redactions_count + delta.extraPii;
    const hitlApproved =
      baselineRoi.hitl_approved_count + delta.extraApproved;
    const hitlRejected =
      baselineRoi.hitl_rejected_count + delta.extraRejected;
    const deltaHours = delta.extraCalls * 0.03 + delta.extraApproved * 0.25;
    const hoursSaved = Number(
      (baselineRoi.estimated_hours_saved + deltaHours).toFixed(1),
    );
    const hourlyRate = roiHourlyRate;
    const avoidedCostUsd =
      baselineRoi.estimated_payroll_saved_usd + deltaHours * hourlyRate;
    const netValueUsd = avoidedCostUsd - PLATFORM_MONTHLY_COST_USD;
    const roiMultiple =
      Math.round((avoidedCostUsd / PLATFORM_MONTHLY_COST_USD) * 10) / 10;

    return {
      totalCalls,
      blocked,
      piiRedacted,
      hitlApproved,
      hitlRejected,
      hitlPending: isPureLive ? baselineRoi.hitl_pending_count : pendingHitlCount,
      hoursSaved,
      hourlyRate,
      avoidedCostUsd,
      netValueUsd,
      roiMultiple,
    };
  }, [baselineRoi, roiSource, isPureLive, roiHourlyRate, sessionDelta, pendingHitlCount, gatewayOnline]);

  const chartSeries = useMemo(
    () => buildThirtyDaySeries(baselineRoi.generated_at),
    [baselineRoi.generated_at],
  );
  const isDark = theme === "dark";
  const gridColor = isDark ? "#27272a" : "#e2e8f0";
  const axisColor = isDark ? "#a1a1aa" : "#64748b";
  const tooltipBg = isDark ? "#111114" : "#ffffff";
  const tooltipBorder = isDark ? "#27272a" : "#e2e8f0";
  const tooltipText = isDark ? "#f4f4f5" : "#0f172a";

  return (
    <div className="mx-auto max-w-[1160px] space-y-5 print:max-w-none">
      <div className="print:hidden">
        <PageHeader
          title="Executive Report"
          description="Monthly governance throughput, risk reduction telemetry, and cost avoidance summary."
          actions={
            <button
              type="button"
              onClick={() => window.print()}
              className="btn-secondary"
            >
              <Printer className="h-3.5 w-3.5" />
              Export PDF
            </button>
          }
        />
      </div>

      {/* Report Masthead */}
      <div className="vg-card flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <BrandMark size="md" />
          <div>
            <h2 className="text-[15px] font-semibold tracking-[-0.02em] text-ink">
              Verigate Monthly Governance Summary — {baselineRoi.reporting_month}
            </h2>
            <p className="mt-0.5 text-[12px] text-ink-muted">
              Satpathy Solutions · eu-central-1 · Blended ops rate{" "}
              {formatCurrency(metrics.hourlyRate)}/hr
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge label="SLA 99.9%" tone="emerald" mono />
          <StatusBadge
            label={
              isPureLive
                ? "LIVE TELEMETRY"
                : roiSource === "live"
                  ? "LIVE + LOCAL SIM"
                  : "DEMO BASELINE"
            }
            tone={isPureLive ? "emerald" : "amber"}
            mono
            dot={false}
          />
          <StatusBadge label="AUDIT CLEAN" tone="slate" mono dot={false} />
        </div>
      </div>

      {/* Primary KPI Strip */}
      <section className="print-avoid-break grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="vg-card p-4">
          <div className="text-[11.5px] text-ink-muted">Governed Calls</div>
          <div className="mt-1.5 text-[24px] font-semibold leading-none tracking-[-0.02em] text-ink tabular-nums">
            {formatInteger(metrics.totalCalls)}
          </div>
          <div className="mt-1.5 text-[11.5px] text-ink-subtle tabular-nums">
            p95 {baselineRoi.p95_latency_ms}ms · avg {baselineRoi.avg_latency_ms}ms
          </div>
        </div>

        <div className="vg-card p-4">
          <div className="text-[11.5px] text-ink-muted">Unauthorized Blocks</div>
          <div className="mt-1.5 text-[24px] font-semibold leading-none tracking-[-0.02em] text-rose-600 dark:text-rose-400 tabular-nums">
            {formatInteger(metrics.blocked)}
          </div>
          <div className="mt-1.5 text-[11.5px] text-ink-subtle">
            RBAC, SoD &amp; pin mismatch
          </div>
        </div>

        <div className="vg-card p-4">
          <div className="text-[11.5px] text-ink-muted">PII Tokens Scrubbed</div>
          <div className="mt-1.5 text-[24px] font-semibold leading-none tracking-[-0.02em] text-amber-600 dark:text-amber-400 tabular-nums">
            {formatInteger(metrics.piiRedacted)}
          </div>
          <div className="mt-1.5 text-[11.5px] text-ink-subtle">
            tax_id, IBAN, salary notes
          </div>
        </div>

        <div className="vg-card p-4">
          <div className="text-[11.5px] text-ink-muted">Net Monthly ROI</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-[24px] font-semibold leading-none tracking-[-0.02em] text-emerald-600 dark:text-emerald-400 tabular-nums">
              {metrics.roiMultiple.toFixed(1)}×
            </span>
            <span className="text-[11.5px] text-ink-subtle tabular-nums">
              +{formatCurrency(metrics.netValueUsd)}
            </span>
          </div>
          <div className="mt-1.5 text-[11.5px] text-ink-subtle tabular-nums">
            {metrics.hoursSaved.toFixed(1)} staff hrs saved
          </div>
        </div>
      </section>

      {/* 30-Day Recharts Stacked Bar Chart */}
      <section className="vg-card print-avoid-break p-4">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-[13px] font-semibold text-ink">
              30-Day Gateway Activity Breakdown
            </h3>
            <p className="text-[11.5px] text-ink-muted">
              {roiSource === "live"
                ? "Illustrative daily trend (monthly KPI totals above are live from gateway telemetry)."
                : "Sample demo baseline (gateway ROI report has not yet loaded)."}
            </p>
          </div>
          <StatusBadge
            label={`${baselineRoi.token_efficiency_savings_pct}% token reduction`}
            tone="cobalt"
            mono
            dot={false}
          />
        </div>

        <div className="h-[290px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={chartSeries}
              margin={{ top: 8, right: 8, left: -16, bottom: 0 }}
            >
              <CartesianGrid
                strokeDasharray="3 3"
                vertical={false}
                stroke={gridColor}
              />
              <XAxis
                dataKey="date"
                tick={{ fontSize: 10.5, fill: axisColor }}
                tickLine={false}
                axisLine={{ stroke: gridColor }}
                interval={4}
              />
              <YAxis
                tick={{ fontSize: 10.5, fill: axisColor }}
                tickLine={false}
                axisLine={false}
              />
              <Tooltip
                cursor={{
                  fill: isDark
                    ? "rgba(255,255,255,0.04)"
                    : "rgba(15,23,42,0.04)",
                }}
                contentStyle={{
                  backgroundColor: tooltipBg,
                  border: `1px solid ${tooltipBorder}`,
                  borderRadius: "6px",
                  fontSize: "12px",
                  color: tooltipText,
                  boxShadow: "none",
                }}
              />
              <Legend
                iconType="circle"
                iconSize={8}
                wrapperStyle={{ fontSize: "11.5px", paddingTop: "10px" }}
              />
              <Bar
                dataKey="reads"
                name="Governed Reads"
                stackId="a"
                fill="#10b981"
                radius={[0, 0, 2, 2]}
              />
              <Bar
                dataKey="writes"
                name="HITL Writes"
                stackId="a"
                fill="#f59e0b"
              />
              <Bar
                dataKey="blocked"
                name="Blocked Attempts"
                stackId="a"
                fill="#f43f5e"
                radius={[2, 2, 0, 0]}
              />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      {/* Operational Ledger & Approval Breakdown */}
      <div className="print-avoid-break grid gap-4 lg:grid-cols-2">
        <section className="vg-card p-4">
          <h3 className="mb-3 text-[13px] font-semibold text-ink">
            Governance Telemetry Ledger
          </h3>
          <table className="w-full text-left text-[12.5px]">
            <tbody className="divide-y divide-line">
              {[
                ["Governed tool calls", formatInteger(metrics.totalCalls)],
                ["Unauthorized attempts blocked", formatInteger(metrics.blocked)],
                ["PII tokens scrubbed", formatInteger(metrics.piiRedacted)],
                ["HITL writes approved", formatInteger(metrics.hitlApproved)],
                ["HITL writes rejected", formatInteger(metrics.hitlRejected)],
                ["HITL requests pending", formatInteger(metrics.hitlPending)],
                [
                  "Pagination cap efficiency",
                  `${baselineRoi.token_efficiency_savings_pct}%`,
                ],
                ["Gateway p95 latency", `${baselineRoi.p95_latency_ms} ms`],
              ].map(([label, value]) => (
                <tr key={label}>
                  <td className="py-2 text-ink-muted">{label}</td>
                  <td className="py-2 text-right font-mono text-[12px] font-medium text-ink tabular-nums">
                    {value}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        {/* Clean Bordered Cost Avoidance Summary Card (replaces harsh black banner) */}
        <section className="vg-card flex flex-col justify-between p-4">
          <div className="space-y-3">
            <h3 className="text-[13px] font-semibold text-ink">
              Monthly Cost Avoidance Summary
            </h3>
            <p className="text-[12.5px] leading-relaxed text-ink-muted">
              Derived directly from governed telemetry assuming automated
              reconciliation and dual-control review save{" "}
              <span className="font-mono font-medium text-ink tabular-nums">
                {metrics.hoursSaved.toFixed(1)} hrs
              </span>{" "}
              of analyst and finance-controller effort at a blended rate of{" "}
              <span className="font-mono font-medium text-ink tabular-nums">
                {formatCurrency(metrics.hourlyRate)}/hr
              </span>
              .
            </p>
            <div className="space-y-2 border-t border-line pt-3 text-[12.5px]">
              <div className="flex items-center justify-between">
                <span className="text-ink-muted">
                  Gross labor cost avoided
                </span>
                <span className="font-mono font-medium text-ink tabular-nums">
                  {formatCurrency(metrics.avoidedCostUsd)}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-ink-muted">
                  Platform operating cost
                </span>
                <span className="font-mono text-ink-muted tabular-nums">
                  −{formatCurrency(PLATFORM_MONTHLY_COST_USD)}
                </span>
              </div>
              <div className="flex items-center justify-between border-t border-line pt-2.5 text-[13.5px] font-semibold">
                <span className="text-ink">Net monthly value</span>
                <span className="font-mono text-emerald-600 dark:text-emerald-400 tabular-nums">
                  {formatCurrency(metrics.netValueUsd)} ({metrics.roiMultiple.toFixed(1)}×)
                </span>
              </div>
            </div>
          </div>

          <div className="mt-4 flex items-center justify-between rounded-md border border-line bg-elevated/50 px-3 py-2 text-[11.5px] text-ink-muted">
            <span>Residency: eu-central-1 (Frankfurt)</span>
            <span className="font-mono">
              Zero critical findings
            </span>
          </div>
        </section>
      </div>
    </div>
  );
}
