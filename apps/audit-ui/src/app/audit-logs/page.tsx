"use client";

import { useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { ArrowUpDown, Download, RefreshCw, Search } from "lucide-react";
import { toast } from "sonner";
import { GATEWAY_URL, type AuditEvent } from "@/lib/api";
import { useConsole } from "@/components/ConsoleStore";
import {
  CopyButton,
  EmptyState,
  HashDisplay,
  InspectorDrawer,
  PageHeader,
  SegmentedTabs,
  StatusBadge,
  toneForStatus,
} from "@/components/ui";
import { formatShortDateTime, formatUtcTime } from "@/lib/format";

export default function AuditLogsPage() {
  const { auditEvents, newEventIds, gatewayOnline, refreshAll } = useConsole();
  const [decisionFilter, setDecisionFilter] = useState<
    "ALL" | "ALLOW" | "DENY" | "PENDING_HITL"
  >("ALL");
  const [query, setQuery] = useState("");
  const [sorting, setSorting] = useState<SortingState>([
    { id: "timestamp", desc: true },
  ]);
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  async function handleRefresh() {
    setRefreshing(true);
    await refreshAll();
    setRefreshing(false);
  }

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return auditEvents.filter((e) => {
      if (decisionFilter !== "ALL" && e.allow_deny !== decisionFilter) {
        return false;
      }
      if (!q) return true;
      return (
        e.human_principal.toLowerCase().includes(q) ||
        e.agent_client_id.toLowerCase().includes(q) ||
        e.tool_name.toLowerCase().includes(q) ||
        e.normalized_action.toLowerCase().includes(q) ||
        e.policy_id_version.toLowerCase().includes(q) ||
        e.sanitized_param_hash.toLowerCase().includes(q) ||
        e.event_id.toLowerCase().includes(q)
      );
    });
  }, [auditEvents, decisionFilter, query]);

  const counts = useMemo(
    () => ({
      all: auditEvents.length,
      allow: auditEvents.filter((e) => e.allow_deny === "ALLOW").length,
      deny: auditEvents.filter((e) => e.allow_deny === "DENY").length,
      pending: auditEvents.filter((e) => e.allow_deny === "PENDING_HITL")
        .length,
    }),
    [auditEvents],
  );

  function exportEvents(format: "csv" | "ndjson") {
    if (gatewayOnline) {
      window.location.href = `${GATEWAY_URL}/api/v1/audit/logs/export?format=${format}`;
      return;
    }
    const content =
      format === "ndjson"
        ? filteredEvents.map((e) => JSON.stringify(e)).join("\n")
        : [
            "event_id,timestamp,human_principal,agent_client_id,tool_name,normalized_action,policy_id_version,allow_deny,pii_redacted_count,latency_ms,sanitized_param_hash",
            ...filteredEvents.map((e) =>
              [
                e.event_id,
                e.timestamp,
                e.human_principal,
                e.agent_client_id,
                e.tool_name,
                e.normalized_action,
                e.policy_id_version,
                e.allow_deny,
                e.pii_redacted_count,
                e.latency_ms,
                e.sanitized_param_hash,
              ].join(","),
            ),
          ].join("\n");
    const blob = new Blob([content], {
      type: format === "ndjson" ? "application/x-ndjson" : "text/csv",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `verigate-audit-log.${format}`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success(`Exported ${filteredEvents.length} events as ${format.toUpperCase()}`);
  }

  const columns = useMemo<ColumnDef<AuditEvent>[]>(
    () => [
      {
        accessorKey: "timestamp",
        header: "Time (UTC)",
        cell: (info) => (
          <span className="font-mono text-[11px] text-ink-muted tabular-nums">
            {formatUtcTime(info.getValue<string>())}
          </span>
        ),
      },
      {
        accessorKey: "human_principal",
        header: "Principal",
        cell: (info) => (
          <span className="font-mono text-[11.5px] text-ink">
            {info.getValue<string>()}
          </span>
        ),
      },
      {
        accessorKey: "tool_name",
        header: "Tool",
        cell: (info) => (
          <span className="font-mono text-[11.5px] font-medium text-ink">
            {info.getValue<string>()}
          </span>
        ),
      },
      {
        accessorKey: "normalized_action",
        header: "Action",
        cell: (info) => (
          <span className="font-mono text-[11px] text-ink-muted">
            {info.getValue<string>()}
          </span>
        ),
      },
      {
        accessorKey: "policy_id_version",
        header: "Policy",
        cell: (info) => (
          <span className="font-mono text-[11px] text-ink-subtle">
            {info.getValue<string>()}
          </span>
        ),
      },
      {
        accessorKey: "allow_deny",
        header: "Decision",
        cell: (info) => {
          const val = info.getValue<string>();
          return <StatusBadge label={val} tone={toneForStatus(val)} mono />;
        },
      },
      {
        accessorKey: "pii_redacted_count",
        header: () => <span className="block text-right">PII</span>,
        cell: (info) => {
          const val = info.getValue<number>();
          return (
            <span
              className={`block text-right font-mono text-[11.5px] tabular-nums ${
                val > 0 ? "text-amber-600 dark:text-amber-400" : "text-ink-subtle"
              }`}
            >
              {val}
            </span>
          );
        },
      },
      {
        accessorKey: "latency_ms",
        header: () => <span className="block text-right">Latency</span>,
        cell: (info) => (
          <span className="block text-right font-mono text-[11.5px] text-ink-muted tabular-nums">
            {info.getValue<number>()}ms
          </span>
        ),
      },
      {
        accessorKey: "sanitized_param_hash",
        header: "Param Hash",
        enableSorting: false,
        cell: (info) => <HashDisplay hash={info.getValue<string>()} />,
      },
    ],
    [],
  );

  const table = useReactTable({
    data: filteredEvents,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  return (
    <div className="mx-auto max-w-[1360px] space-y-4">
      <PageHeader
        title="Audit Log"
        description={`Immutable 12-field telemetry stream · ${auditEvents.length} events loaded.`}
        actions={
          <>
            <button
              type="button"
              onClick={() => exportEvents("csv")}
              className="btn-secondary"
            >
              <Download className="h-3.5 w-3.5" />
              CSV
            </button>
            <button
              type="button"
              onClick={() => exportEvents("ndjson")}
              className="btn-secondary"
            >
              <Download className="h-3.5 w-3.5" />
              NDJSON
            </button>
            <button
              type="button"
              disabled={refreshing}
              onClick={() => void handleRefresh()}
              className="btn-secondary"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
              />
              Sync
            </button>
          </>
        }
      />

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <SegmentedTabs
          value={decisionFilter}
          onChange={setDecisionFilter}
          layoutGroup="audit-decision-tabs"
          ariaLabel="Filter audit events by decision"
          items={[
            { value: "ALL", label: `All (${counts.all})` },
            { value: "ALLOW", label: `ALLOW (${counts.allow})` },
            { value: "DENY", label: `DENY (${counts.deny})` },
            { value: "PENDING_HITL", label: `PENDING_HITL (${counts.pending})` },
          ]}
        />

        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-subtle" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Filter audit events"
            placeholder="Filter principal, tool, policy, hash…"
            className="input-clean pl-8"
          />
        </div>
      </div>

      {filteredEvents.length === 0 ? (
        <EmptyState
          title="No matching audit events"
          description="Clear your search filter or switch to All decisions."
        />
      ) : (
        <div className="vg-card overflow-hidden">
          <div className="max-h-[640px] overflow-auto">
            <table className="w-full text-left text-[12px]">
              <thead className="sticky top-0 z-10 border-b border-line bg-surface text-[11px] font-medium text-ink-muted">
                {table.getHeaderGroups().map((hg) => (
                  <tr key={hg.id}>
                    {hg.headers.map((header) => {
                      const canSort = header.column.getCanSort();
                      const isRight =
                        header.id === "pii_redacted_count" ||
                        header.id === "latency_ms";
                      return (
                        <th
                          key={header.id}
                          className="whitespace-nowrap px-3.5 py-2.5 font-medium"
                        >
                          {canSort ? (
                            <button
                              type="button"
                              onClick={header.column.getToggleSortingHandler()}
                              className={`inline-flex items-center gap-1 transition-colors hover:text-ink ${
                                isRight ? "ml-auto flex" : ""
                              }`}
                            >
                              {flexRender(
                                header.column.columnDef.header,
                                header.getContext(),
                              )}
                              <ArrowUpDown className="h-3 w-3 opacity-50" />
                            </button>
                          ) : (
                            flexRender(
                              header.column.columnDef.header,
                              header.getContext(),
                            )
                          )}
                        </th>
                      );
                    })}
                  </tr>
                ))}
              </thead>
              <tbody className="divide-y divide-line">
                <AnimatePresence initial={false}>
                  {table.getRowModel().rows.map((row) => {
                    const ev = row.original;
                    const isSelected = selected?.event_id === ev.event_id;
                    const isNew = newEventIds.has(ev.event_id);
                    const flashClass = isNew
                      ? ev.allow_deny === "ALLOW"
                        ? "row-flash-allow"
                        : ev.allow_deny === "DENY"
                          ? "row-flash-deny"
                          : "row-flash-pending"
                      : "";
                    return (
                      <motion.tr
                        key={ev.event_id}
                        layout
                        initial={{ opacity: 0, y: -6 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={{ opacity: 0 }}
                        transition={{ duration: 0.16, ease: "easeOut" }}
                        tabIndex={0}
                        onClick={() => setSelected(ev)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setSelected(ev);
                          }
                        }}
                        className={`h-10 cursor-pointer transition-colors ${flashClass} ${
                          isSelected
                            ? "bg-[var(--vg-row-selected)]"
                            : "hover:bg-[var(--vg-row-hover)]"
                        }`}
                      >
                        {row.getVisibleCells().map((cell) => (
                          <td
                            key={cell.id}
                            className="whitespace-nowrap px-3.5 py-2"
                          >
                            {flexRender(
                              cell.column.columnDef.cell,
                              cell.getContext(),
                            )}
                          </td>
                        ))}
                      </motion.tr>
                    );
                  })}
                </AnimatePresence>
              </tbody>
            </table>
          </div>
        </div>
      )}

      <InspectorDrawer
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected?.event_id || ""}
        subtitle="12-field record and RFC 8693 OBO delegation chain"
      >
        {selected && (
          <div className="space-y-4 text-[12.5px]">
            <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-line pb-4">
              <div>
                <dt className="text-[11px] text-ink-subtle">Decision</dt>
                <dd className="mt-1">
                  <StatusBadge
                    label={selected.allow_deny}
                    tone={toneForStatus(selected.allow_deny)}
                    mono
                  />
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Outcome</dt>
                <dd className="mt-1 font-mono text-[11.5px] text-ink">
                  {selected.execution_outcome}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Timestamp</dt>
                <dd className="mt-1 font-mono text-[11.5px] text-ink tabular-nums">
                  {formatShortDateTime(selected.timestamp)}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Agent Client</dt>
                <dd className="mt-1 font-mono text-[11.5px] text-ink">
                  {selected.agent_client_id}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Principal</dt>
                <dd className="mt-1 break-all font-mono text-[11.5px] text-ink">
                  {selected.human_principal}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Tool / Policy</dt>
                <dd className="mt-1 font-mono text-[11.5px] text-ink">
                  {selected.tool_name} ({selected.policy_id_version})
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Latency / PII</dt>
                <dd className="mt-1 font-mono text-[11.5px] text-ink tabular-nums">
                  {selected.latency_ms}ms · {selected.pii_redacted_count}{" "}
                  scrubbed
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Resource</dt>
                <dd className="mt-1 font-mono text-[11.5px] text-ink">
                  {selected.resource_id || "—"}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-[11px] text-ink-subtle">
                  Sanitized Parameter Hash
                </dt>
                <dd className="mt-1">
                  <HashDisplay hash={selected.sanitized_param_hash} />
                </dd>
              </div>
              {selected.decision_reason && (
                <div className="col-span-2">
                  <dt className="text-[11px] text-ink-subtle">Reason</dt>
                  <dd className="mt-1 text-ink-muted">
                    {selected.decision_reason}
                  </dd>
                </div>
              )}
            </dl>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11.5px] font-medium text-ink-muted">
                  Delegation Chain
                </span>
                <CopyButton
                  value={JSON.stringify(selected.delegation_chain, null, 2)}
                  toastMessage="Delegation chain copied"
                />
              </div>
              <pre className="overflow-x-auto rounded-md border border-line bg-[var(--vg-code-bg)] p-3 font-mono text-[11px] leading-relaxed text-ink">
                {JSON.stringify(selected.delegation_chain, null, 2)}
              </pre>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11.5px] font-medium text-ink-muted">
                  Full 12-Field Record
                </span>
                <CopyButton
                  value={JSON.stringify(selected, null, 2)}
                  toastMessage="Audit JSON copied"
                />
              </div>
              <pre className="overflow-x-auto rounded-md border border-line bg-[var(--vg-code-bg)] p-3 font-mono text-[11px] leading-relaxed text-ink">
                {JSON.stringify(selected, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </InspectorDrawer>
    </div>
  );
}
