"use client";

import { useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Check, Loader2, RefreshCw, ShieldAlert, X } from "lucide-react";
import { toast } from "sonner";
import { apiFetch } from "@/lib/api";
import { useConsole } from "@/components/ConsoleStore";
import {
  CopyButton,
  EmptyState,
  HashDisplay,
  PageHeader,
  SegmentedTabs,
  StatusBadge,
  toneForStatus,
} from "@/components/ui";
import { formatRelativeTime } from "@/lib/format";

export default function ApprovalsPage() {
  const { hitlRequests, gatewayOnline, refreshAll, resolveHitlLocal } =
    useConsole();
  const [filter, setFilter] = useState<"ALL" | "PENDING" | "RESOLVED">(
    "PENDING",
  );
  const [busyId, setBusyId] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  async function handleRefresh() {
    setRefreshing(true);
    await refreshAll();
    setRefreshing(false);
  }

  async function decide(
    requestId: string,
    decision: "APPROVED" | "REJECTED",
    persona: string,
  ) {
    setBusyId(`${requestId}-${persona}-${decision}`);
    const approverEmail =
      persona === "sales-ops"
        ? "alex@company.com"
        : persona === "ops-admin"
          ? "sarah.ops@company.com"
          : "priya.cfo@company.com";

    try {
      if (gatewayOnline) {
        const res = await apiFetch<{
          ok: boolean;
          message: string;
          errorCode?: string;
          request?: { status?: string };
        }>(`/api/v1/hitl/requests/${requestId}/decide`, {
          method: "POST",
          body: JSON.stringify({ decision, approver_persona: persona }),
        });

        if (!res.ok) {
          toast.error(
            `${res.data.errorCode || "SOD_VIOLATION"}: ${
              res.data.message || "Self-approval denied."
            }`,
          );
          return;
        }
        const resolvedStatus = res.data.request?.status;
        const statusLabel =
          resolvedStatus === "EXECUTING"
            ? "approved & queued for n8n execution"
            : decision === "APPROVED"
              ? "approved & executed"
              : "rejected";
        toast.success(`#${requestId} ${statusLabel} by ${approverEmail}`);
        resolveHitlLocal(
          requestId,
          decision,
          approverEmail,
          res.data.message,
          resolvedStatus,
        );
        await refreshAll();
        return;
      }

      // Deterministic local enforcement matching gateway SoD rules
      await new Promise((r) => setTimeout(r, 150));
      const req = hitlRequests.find((r) => r.request_id === requestId);
      if (
        decision === "APPROVED" &&
        req &&
        req.requester_principal === approverEmail
      ) {
        toast.error(
          `SOD_VIOLATION: ${approverEmail} cannot self-approve #${requestId}.`,
        );
        return;
      }
      resolveHitlLocal(requestId, decision, approverEmail);
      if (decision === "APPROVED") {
        toast.success(
          `#${requestId} approved & executed by ${approverEmail}`,
        );
      } else {
        toast.warning(`#${requestId} rejected by ${approverEmail}`);
      }
    } finally {
      setBusyId(null);
    }
  }

  const counts = useMemo(() => {
    const pending = hitlRequests.filter((r) => r.status === "PENDING").length;
    return {
      all: hitlRequests.length,
      pending,
      resolved: hitlRequests.length - pending,
    };
  }, [hitlRequests]);

  const filtered = useMemo(() => {
    if (filter === "PENDING")
      return hitlRequests.filter((r) => r.status === "PENDING");
    if (filter === "RESOLVED")
      return hitlRequests.filter((r) => r.status !== "PENDING");
    return hitlRequests;
  }, [hitlRequests, filter]);

  return (
    <div className="mx-auto max-w-[1100px] space-y-4">
      <PageHeader
        title="Approval Queue"
        description="Dual-control sign-off queue for HITL write mutations signed with HMAC-SHA256."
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

      <div className="flex items-center justify-between gap-3">
        <SegmentedTabs
          value={filter}
          onChange={setFilter}
          layoutGroup="approvals-filter-tabs"
          ariaLabel="Filter approval requests"
          items={[
            { value: "PENDING", label: `Pending (${counts.pending})` },
            { value: "RESOLVED", label: `Resolved (${counts.resolved})` },
            { value: "ALL", label: `All (${counts.all})` },
          ]}
        />
        <span className="hidden font-mono text-[11px] text-ink-subtle sm:inline">
          SoD enforced · requester != approver
        </span>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No requests under this filter"
          description={
            filter === "PENDING"
              ? "All queued write actions have been resolved."
              : "No resolved approval requests recorded yet."
          }
        />
      ) : (
        <div className="space-y-3">
          <AnimatePresence initial={false}>
            {filtered.map((r) => {
              const isPending = r.status === "PENDING";
              const diffJson = JSON.stringify(r.diff_preview_json, null, 2);
              const rowBusy = busyId?.startsWith(r.request_id) ?? false;
              const approverPersona =
                r.required_approver_group === "ops-admins"
                  ? "ops-admin"
                  : "finance-manager";

              return (
                <motion.article
                  key={r.request_id}
                  layout
                  initial={{ opacity: 0, y: -6 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, scale: 0.98, height: 0, marginBottom: 0 }}
                  transition={{ duration: 0.16, ease: "easeOut" }}
                  className="vg-card overflow-hidden"
                >
                  <div className="space-y-3.5 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="font-mono text-[12.5px] font-semibold text-ink">
                          #{r.request_id}
                        </span>
                        <span className="font-mono text-[12px] text-blue-600 dark:text-blue-400">
                          {r.tool_name}
                        </span>
                        <span className="font-mono text-[11px] text-ink-subtle">
                          {r.policy_id_version}
                        </span>
                      </div>
                      <StatusBadge
                        label={r.status}
                        tone={toneForStatus(r.status)}
                        mono
                      />
                    </div>

                    <p className="text-[13px] leading-snug text-ink">
                      {r.blast_radius_summary}
                    </p>

                    <dl className="grid grid-cols-2 gap-x-5 gap-y-2 border-y border-line py-2.5 text-[11.5px] sm:grid-cols-4">
                      <div>
                        <dt className="text-ink-subtle">Requester</dt>
                        <dd className="mt-0.5 truncate font-mono text-ink">
                          {r.requester_principal}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-ink-subtle">Resource</dt>
                        <dd className="mt-0.5 font-mono text-ink">
                          {r.resource_id || "—"}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-ink-subtle">Approver Group</dt>
                        <dd className="mt-0.5 font-mono text-ink">
                          {r.required_approver_group || "ops-admins"}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-ink-subtle">Requested</dt>
                        <dd className="mt-0.5 font-mono text-ink-muted tabular-nums">
                          {formatRelativeTime(r.created_at)}
                        </dd>
                      </div>
                    </dl>

                    <div className="overflow-hidden rounded-md border border-line bg-[var(--vg-code-bg)]">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-elevated/40 px-3 py-1.5">
                        <div className="flex items-center gap-2">
                          <span className="text-[10.5px] font-semibold uppercase tracking-[0.04em] text-ink-subtle">
                            HMAC
                          </span>
                          <HashDisplay hash={r.payload_hmac_sha256} />
                        </div>
                        <CopyButton
                          value={diffJson}
                          label="Copy diff"
                          toastMessage="Payload diff copied"
                        />
                      </div>
                      <pre className="overflow-x-auto p-3 font-mono text-[11px] leading-relaxed text-ink">
                        {diffJson}
                      </pre>
                    </div>

                    {isPending ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={rowBusy}
                          onClick={() =>
                            void decide(
                              r.request_id,
                              "APPROVED",
                              approverPersona,
                            )
                          }
                          className="btn-primary"
                        >
                          {busyId ===
                          `${r.request_id}-${approverPersona}-APPROVED` ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Check className="h-3.5 w-3.5" />
                          )}
                          Approve &amp; Execute
                        </button>
                        <button
                          type="button"
                          disabled={rowBusy}
                          onClick={() =>
                            void decide(
                              r.request_id,
                              "REJECTED",
                              approverPersona,
                            )
                          }
                          className="btn-secondary hover:border-rose-300 hover:text-rose-600 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                        >
                          {busyId ===
                          `${r.request_id}-${approverPersona}-REJECTED` ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <X className="h-3.5 w-3.5" />
                          )}
                          Reject
                        </button>
                        <button
                          type="button"
                          disabled={rowBusy}
                          onClick={() =>
                            void decide(r.request_id, "APPROVED", "sales-ops")
                          }
                          className="btn-ghost text-amber-700 hover:bg-amber-50 hover:text-amber-800 dark:text-amber-400 dark:hover:bg-amber-500/10"
                        >
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Test SoD block
                        </button>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-ink-muted">
                        <span>
                          Resolved by{" "}
                          <span className="font-mono font-medium text-ink">
                            {r.approver_principal || "system"}
                          </span>
                          {r.decision_reason ? ` — ${r.decision_reason}` : ""}
                        </span>
                      </div>
                    )}
                  </div>
                </motion.article>
              );
            })}
          </AnimatePresence>
        </div>
      )}
    </div>
  );
}
