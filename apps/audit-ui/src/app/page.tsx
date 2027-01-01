"use client";

import Link from "next/link";
import { useState } from "react";
import { ArrowRight, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { useConsole } from "@/components/ConsoleStore";
import {
  CopyButton,
  HashDisplay,
  InspectorDrawer,
  PageHeader,
  StatusBadge,
  toneForStatus,
} from "@/components/ui";
import { CONNECTED_SYSTEMS } from "@/lib/seed-telemetry";
import { formatRelativeTime, formatUtcTime } from "@/lib/format";
import type { AuditEvent } from "@/lib/api";

export default function OverviewPage() {
  const {
    gatewayOnline,
    storageMode,
    auditEvents,
    hitlRequests,
    tools,
    pendingHitlCount,
    tamperedToolsCount,
    refreshAll,
  } = useConsole();
  const [refreshing, setRefreshing] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);

  const recentEvents = auditEvents.slice(0, 8);
  const pendingApprovals = hitlRequests
    .filter((r) => r.status === "PENDING")
    .slice(0, 4);
  const deniedCount = auditEvents.filter((e) => e.allow_deny === "DENY").length;
  const verifiedCount = tools.length - tamperedToolsCount;

  async function handleRefresh() {
    setRefreshing(true);
    await refreshAll();
    setRefreshing(false);
  }

  return (
    <div className="mx-auto max-w-[1360px] space-y-5">
      <PageHeader
        title="Overview"
        description="Real-time gateway telemetry, pending write approvals, and downstream circuit breakers."
        actions={
          <>
            <StatusBadge
              label={
                gatewayOnline
                  ? `READY · ${storageMode.toUpperCase()}`
                  : "READY · EU-CENTRAL-1"
              }
              tone="emerald"
              mono
              pulse
            />
            <button
              type="button"
              onClick={() => void handleRefresh()}
              disabled={refreshing}
              className="btn-secondary"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
              />
              Refresh
            </button>
          </>
        }
      />

      {/* Compact KPI Row */}
      <section
        aria-label="Operational metrics"
        className="grid grid-cols-2 gap-3 lg:grid-cols-4"
      >
        <div className="vg-card p-4">
          <div className="flex items-center justify-between text-[11.5px] font-medium text-ink-muted">
            <span>Pinned tools</span>
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-[22px] font-semibold leading-none tracking-[-0.02em] text-ink tabular-nums">
              {verifiedCount}/{tools.length}
            </span>
            <span className="text-[11.5px] text-emerald-600 dark:text-emerald-400">
              verified
            </span>
          </div>
        </div>

        <Link
          href="/approvals"
          className="vg-card p-4 transition-colors hover:border-line-strong"
        >
          <div className="flex items-center justify-between text-[11.5px] font-medium text-ink-muted">
            <span>Pending approvals</span>
            <span
              className={`h-2 w-2 rounded-full ${
                pendingHitlCount > 0 ? "bg-amber-500" : "bg-emerald-500"
              }`}
            />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-[22px] font-semibold leading-none tracking-[-0.02em] text-ink tabular-nums">
              {pendingHitlCount}
            </span>
            <span className="text-[11.5px] text-ink-subtle">
              dual-control queue
            </span>
          </div>
        </Link>

        <Link
          href="/audit-logs"
          className="vg-card p-4 transition-colors hover:border-line-strong"
        >
          <div className="flex items-center justify-between text-[11.5px] font-medium text-ink-muted">
            <span>Audit events</span>
            <span className="font-mono text-[10.5px] text-ink-subtle">12-field</span>
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-[22px] font-semibold leading-none tracking-[-0.02em] text-ink tabular-nums">
              {auditEvents.length}
            </span>
            <span className="text-[11.5px] text-ink-subtle">
              {deniedCount} blocked
            </span>
          </div>
        </Link>

        <Link
          href="/tools"
          className="vg-card p-4 transition-colors hover:border-line-strong"
        >
          <div className="flex items-center justify-between text-[11.5px] font-medium text-ink-muted">
            <span>Pin tamper alerts</span>
            <ShieldAlert
              className={`h-3.5 w-3.5 ${
                tamperedToolsCount > 0 ? "text-rose-500" : "text-ink-subtle"
              }`}
            />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span
              className={`text-[22px] font-semibold leading-none tracking-[-0.02em] tabular-nums ${
                tamperedToolsCount > 0
                  ? "text-rose-600 dark:text-rose-400"
                  : "text-ink"
              }`}
            >
              {tamperedToolsCount}
            </span>
            <span className="text-[11.5px] text-ink-subtle">
              {tamperedToolsCount > 0 ? "active block" : "all pins clean"}
            </span>
          </div>
        </Link>
      </section>

      {/* Main Operational Split: Live Activity + Pending HITL Preview */}
      <div className="grid gap-4 xl:grid-cols-3">
        {/* (1) Recent Gateway Activity */}
        <section className="vg-card flex min-w-0 flex-col xl:col-span-2">
          <div className="flex items-center justify-between border-b border-line px-4 py-3">
            <div className="flex items-center gap-2">
              <h2 className="text-[13px] font-semibold text-ink">
                Recent Gateway Activity
              </h2>
              <span className="font-mono text-[11px] text-ink-subtle">
                last {recentEvents.length} events
              </span>
            </div>
            <Link
              href="/audit-logs"
              className="inline-flex items-center gap-1 text-[12px] font-medium text-blue-600 hover:text-blue-500 dark:text-blue-400"
            >
              View audit log
              <ArrowRight className="h-3 w-3" />
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12px]">
              <thead className="border-b border-line bg-elevated/40 text-[11px] font-medium text-ink-muted">
                <tr>
                  <th className="whitespace-nowrap px-4 py-2 font-medium">
                    Time (UTC)
                  </th>
                  <th className="whitespace-nowrap px-3 py-2 font-medium">
                    Principal
                  </th>
                  <th className="whitespace-nowrap px-3 py-2 font-medium">
                    Tool
                  </th>
                  <th className="whitespace-nowrap px-3 py-2 font-medium">
                    Decision
                  </th>
                  <th className="whitespace-nowrap px-3 py-2 text-right font-medium">
                    PII
                  </th>
                  <th className="whitespace-nowrap px-4 py-2 text-right font-medium">
                    Latency
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {recentEvents.map((ev) => (
                  <tr
                    key={ev.event_id}
                    tabIndex={0}
                    onClick={() => setSelectedEvent(ev)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setSelectedEvent(ev);
                      }
                    }}
                    className="h-9 cursor-pointer transition-colors hover:bg-elevated/60"
                  >
                    <td className="whitespace-nowrap px-4 font-mono text-[11px] text-ink-muted tabular-nums">
                      {formatUtcTime(ev.timestamp)}
                    </td>
                    <td className="max-w-[160px] truncate px-3 font-mono text-[11.5px] text-ink">
                      {ev.human_principal}
                    </td>
                    <td className="whitespace-nowrap px-3 font-mono text-[11.5px] font-medium text-ink">
                      {ev.tool_name}
                    </td>
                    <td className="whitespace-nowrap px-3">
                      <StatusBadge
                        label={ev.allow_deny}
                        tone={toneForStatus(ev.allow_deny)}
                        mono
                      />
                    </td>
                    <td className="whitespace-nowrap px-3 text-right font-mono text-[11.5px] text-ink-muted tabular-nums">
                      {ev.pii_redacted_count}
                    </td>
                    <td className="whitespace-nowrap px-4 text-right font-mono text-[11.5px] text-ink-muted tabular-nums">
                      {ev.latency_ms}ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* (2) Pending HITL Approvals Preview */}
        <section className="vg-card flex min-w-0 flex-col">
          <div className="flex items-center justify-between border-b border-line px-4 py-3">
            <div className="flex items-center gap-2">
              <h2 className="text-[13px] font-semibold text-ink">
                Pending HITL Approvals
              </h2>
              {pendingHitlCount > 0 && (
                <StatusBadge
                  label={`${pendingHitlCount} open`}
                  tone="amber"
                  dot={false}
                />
              )}
            </div>
            <Link
              href="/approvals"
              className="inline-flex items-center gap-1 text-[12px] font-medium text-blue-600 hover:text-blue-500 dark:text-blue-400"
            >
              Queue
              <ArrowRight className="h-3 w-3" />
            </Link>
          </div>

          {pendingApprovals.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center p-6 text-center">
              <ShieldCheck className="h-5 w-5 text-emerald-500" />
              <div className="mt-2 text-[13px] font-medium text-ink">
                Queue clear
              </div>
              <p className="mt-0.5 text-[12px] text-ink-muted">
                No pending dual-control write requests.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-line">
              {pendingApprovals.map((req) => (
                <Link
                  key={req.request_id}
                  href={`/approvals?id=${encodeURIComponent(req.request_id)}`}
                  className="block p-4 transition-colors hover:bg-elevated/50"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11.5px] font-semibold text-ink">
                      #{req.request_id}
                    </span>
                    <StatusBadge label="PENDING" tone="amber" mono />
                  </div>
                  <div className="mt-1.5 font-mono text-[11.5px] text-blue-600 dark:text-blue-400">
                    {req.tool_name}
                  </div>
                  <p className="mt-1 line-clamp-2 text-[12px] leading-snug text-ink-muted">
                    {req.blast_radius_summary}
                  </p>
                  <div className="mt-2.5 flex items-center justify-between text-[11px] text-ink-subtle">
                    <span className="truncate font-mono">
                      {req.requester_principal}
                    </span>
                    <span className="shrink-0 tabular-nums" suppressHydrationWarning>
                      {formatRelativeTime(req.created_at)}
                    </span>
                  </div>
                </Link>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* (3) Connected Systems & Circuit Breakers Status Strip */}
      <section className="vg-card p-4">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-[13px] font-semibold text-ink">
            Connected Systems &amp; Circuit Breakers
          </h2>
          <span className="font-mono text-[11px] text-ink-subtle">
            failure_threshold=3 · cooldown=30s
          </span>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {CONNECTED_SYSTEMS.map((sys) => (
            <div
              key={sys.name}
              className="flex flex-col gap-2 rounded-md border border-line bg-canvas px-3.5 py-3"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-medium text-ink">
                  {sys.name}
                </span>
                <StatusBadge
                  label={sys.breaker}
                  tone={toneForStatus(sys.breaker)}
                  mono
                />
              </div>
              <div className="flex items-center justify-between text-[11.5px] text-ink-muted">
                <span className="truncate">{sys.role}</span>
                <span className="font-mono tabular-nums text-ink">
                  {sys.latencyMs}ms
                </span>
              </div>
              <div className="flex items-center justify-between border-t border-line pt-2 font-mono text-[10.5px] text-ink-subtle">
                <span>{sys.region}</span>
                <span className="tabular-nums">{sys.uptimePct}</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      <InspectorDrawer
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        title={selectedEvent?.event_id || ""}
        subtitle="12-field audit record and delegation chain"
      >
        {selectedEvent && (
          <div className="space-y-4 text-[12.5px]">
            <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-line pb-4">
              <div>
                <dt className="text-[11px] text-ink-subtle">Decision</dt>
                <dd className="mt-1">
                  <StatusBadge
                    label={selectedEvent.allow_deny}
                    tone={toneForStatus(selectedEvent.allow_deny)}
                    mono
                  />
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Outcome</dt>
                <dd className="mt-1 font-mono text-[11.5px] text-ink">
                  {selectedEvent.execution_outcome}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Principal</dt>
                <dd className="mt-1 break-all font-mono text-[11.5px] text-ink">
                  {selectedEvent.human_principal}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Tool</dt>
                <dd className="mt-1 font-mono text-[11.5px] text-ink">
                  {selectedEvent.tool_name}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-[11px] text-ink-subtle">Parameter Hash</dt>
                <dd className="mt-1">
                  <HashDisplay hash={selectedEvent.sanitized_param_hash} />
                </dd>
              </div>
              {selectedEvent.decision_reason && (
                <div className="col-span-2">
                  <dt className="text-[11px] text-ink-subtle">Reason</dt>
                  <dd className="mt-1 text-ink-muted">
                    {selectedEvent.decision_reason}
                  </dd>
                </div>
              )}
            </dl>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11.5px] font-medium text-ink-muted">
                  Raw 12-Field JSON
                </span>
                <CopyButton
                  value={JSON.stringify(selectedEvent, null, 2)}
                  toastMessage="Audit JSON copied"
                />
              </div>
              <pre className="overflow-x-auto rounded-md border border-line bg-[var(--vg-code-bg)] p-3 font-mono text-[11px] leading-relaxed text-ink">
                {JSON.stringify(selectedEvent, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </InspectorDrawer>
    </div>
  );
}
