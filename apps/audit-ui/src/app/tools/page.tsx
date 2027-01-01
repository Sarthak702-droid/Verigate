"use client";

import { useMemo, useState } from "react";
import { AlertTriangle, Loader2, RefreshCw, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { apiFetch } from "@/lib/api";
import { useConsole } from "@/components/ConsoleStore";
import {
  EmptyState,
  HashDisplay,
  PageHeader,
  SegmentedTabs,
  StatusBadge,
} from "@/components/ui";

type ToolFilter = "ALL" | "READ_ONLY" | "HITL_WRITE" | "TAMPERED";

export default function ToolsPage() {
  const { tools, gatewayOnline, refreshAll, toggleToolTamperLocal } =
    useConsole();
  const [filter, setFilter] = useState<ToolFilter>("ALL");
  const [togglingTool, setTogglingTool] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  async function handleRefresh() {
    setRefreshing(true);
    await refreshAll();
    setRefreshing(false);
  }

  async function toggleTamper(toolName: string, nextVal: boolean) {
    setTogglingTool(toolName);
    try {
      if (gatewayOnline) {
        const res = await apiFetch("/api/v1/governance/simulate-tamper", {
          method: "POST",
          body: JSON.stringify({ tool_name: toolName, tampered: nextVal }),
        });
        if (!res.ok) {
          toast.error(`Failed to update pin state (HTTP ${res.status})`);
          return;
        }
      }
      toggleToolTamperLocal(toolName, nextVal);
      if (nextVal) {
        toast.error(
          `SHA-256 mismatch detected on ${toolName} — execution blocked (HTTP 403)`,
        );
      } else {
        toast.success(`Canonical SHA-256 pin restored for ${toolName}`);
      }
    } finally {
      setTogglingTool(null);
    }
  }

  const stats = useMemo(() => {
    const tampered = tools.filter((t) => t.tampered).length;
    return {
      total: tools.length,
      verified: tools.length - tampered,
      tampered,
    };
  }, [tools]);

  const filteredTools = useMemo(() => {
    if (filter === "READ_ONLY")
      return tools.filter((t) => t.access_mode === "READ_ONLY");
    if (filter === "HITL_WRITE")
      return tools.filter((t) => t.access_mode === "HITL_WRITE");
    if (filter === "TAMPERED") return tools.filter((t) => t.tampered);
    return tools;
  }, [tools, filter]);

  return (
    <div className="mx-auto max-w-[1360px] space-y-4">
      <PageHeader
        title="Tool Registry"
        description={`Static RFC 8785 pinned tool manifests · ${stats.verified}/${stats.total} verified, ${stats.tampered} tampered.`}
        actions={
          <button
            type="button"
            disabled={refreshing}
            onClick={() => void handleRefresh()}
            className="btn-secondary"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
            />
            Refresh
          </button>
        }
      />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedTabs
          value={filter}
          onChange={setFilter}
          layoutGroup="tools-filter-tabs"
          ariaLabel="Filter tools"
          items={[
            { value: "ALL", label: `All (${stats.total})` },
            { value: "READ_ONLY", label: "READ_ONLY" },
            { value: "HITL_WRITE", label: "HITL_WRITE" },
            { value: "TAMPERED", label: `Tampered (${stats.tampered})` },
          ]}
        />
        <span className="hidden font-mono text-[11px] text-ink-subtle sm:inline">
          RFC 8785 + SHA-256 · dynamic registration disabled
        </span>
      </div>

      {filteredTools.length === 0 ? (
        <EmptyState
          title="No tools match this filter"
          description="Select All to inspect the complete pinned manifest registry."
        />
      ) : (
        <div className="vg-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12.5px]">
              <thead className="border-b border-line bg-surface text-[11px] font-medium text-ink-muted">
                <tr>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">
                    Tool
                  </th>
                  <th className="whitespace-nowrap px-3 py-2.5 font-medium">
                    Mode
                  </th>
                  <th className="whitespace-nowrap px-3 py-2.5 font-medium">
                    Policy / Cap
                  </th>
                  <th className="whitespace-nowrap px-3 py-2.5 font-medium">
                    SHA-256 Pin
                  </th>
                  <th className="whitespace-nowrap px-3 py-2.5 font-medium">
                    State
                  </th>
                  <th className="whitespace-nowrap px-4 py-2.5 text-right font-medium">
                    Action
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {filteredTools.map((t) => {
                  const busy = togglingTool === t.tool_name;
                  const hash = t.pin?.schema_sha256 || "";
                  return (
                    <tr
                      key={t.tool_name}
                      className={`transition-colors ${
                        t.tampered
                          ? "bg-rose-500/[0.05] hover:bg-rose-500/[0.08]"
                          : "hover:bg-[var(--vg-row-hover)]"
                      }`}
                    >
                      <td className="min-w-[260px] max-w-[380px] px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[12px] font-medium text-ink">
                            {t.tool_name}
                          </span>
                          <span className="font-mono text-[10.5px] text-ink-subtle">
                            {t.downstream_system}
                          </span>
                        </div>
                        <p className="mt-0.5 line-clamp-1 text-[11.5px] text-ink-muted">
                          {t.description}
                        </p>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <StatusBadge
                          label={t.access_mode}
                          tone={
                            t.access_mode === "HITL_WRITE" ? "amber" : "slate"
                          }
                          mono
                          dot={false}
                        />
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 font-mono text-[11px] text-ink-muted tabular-nums">
                        {t.policy_id_version} · {t.pagination_cap} rows
                      </td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <HashDisplay hash={hash} />
                      </td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <StatusBadge
                          label={t.tampered ? "Tampered (403)" : "Pin verified"}
                          tone={t.tampered ? "rose" : "emerald"}
                        />
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        {t.tampered ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void toggleTamper(t.tool_name, false)}
                            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-emerald-300 bg-emerald-50 px-2.5 text-[11.5px] font-medium text-emerald-700 transition-colors hover:bg-emerald-100 disabled:opacity-50 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-400 dark:hover:bg-emerald-500/20"
                          >
                            {busy ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <ShieldCheck className="h-3 w-3" />
                            )}
                            Restore pin
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void toggleTamper(t.tool_name, true)}
                            className="inline-flex h-7 items-center gap-1.5 rounded-md px-2 text-[11.5px] font-medium text-amber-700 transition-colors hover:bg-amber-50 hover:text-amber-800 disabled:opacity-50 dark:text-amber-400/90 dark:hover:bg-amber-500/10 dark:hover:text-amber-300"
                          >
                            {busy ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <AlertTriangle className="h-3 w-3" />
                            )}
                            Simulate Poisoning
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
