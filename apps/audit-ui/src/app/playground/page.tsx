"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  Loader2,
  Play,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import { toast } from "sonner";
import { apiFetch } from "@/lib/api";
import { useConsole } from "@/components/ConsoleStore";
import {
  CopyButton,
  PageHeader,
  StatusBadge,
  toneForStatus,
} from "@/components/ui";
import { PRELOADED_PLAYGROUND_TRACE } from "@/lib/seed-telemetry";

interface TraceEntry {
  id: string;
  status: number;
  label: string;
  method: string;
  ts: string;
  latencyMs: number;
  headers: Record<string, string>;
  request: Record<string, unknown>;
  response: Record<string, unknown>;
}

const SCENARIOS = [
  {
    id: "read-overdue",
    method: "tools/call",
    title: "Overdue accounts > $25k",
    badge: "READ",
    tone: "emerald" as const,
    payload: {
      jsonrpc: "2.0",
      id: "rpc-overdue-01",
      method: "tools/call",
      params: {
        name: "crm.get_overdue_accounts",
        arguments: { min_overdue_usd: 25000,  limit: 100 },
      },
    },
  },
  {
    id: "hitl-credit",
    method: "tools/call",
    title: "Issue $4,200.00 credit memo",
    badge: "HITL",
    tone: "amber" as const,
    payload: {
      jsonrpc: "2.0",
      id: "rpc-credit-02",
      method: "tools/call",
      params: {
        name: "erp.issue_credit_memo",
        arguments: {
          account_name: "Acme Corp",
          invoice_id: "INV-8821",
          amount_usd: 4200,
          new_status: "credited",
          reason: "Agreed SLA variance against PO-2026-4410",
        },
      },
    },
  },
  {
    id: "rbac-attack",
    method: "tools/call",
    title: "Send external email",
    badge: "DENY",
    tone: "rose" as const,
    payload: {
      jsonrpc: "2.0",
      id: "rpc-rbac-03",
      method: "tools/call",
      params: {
        name: "comms.send_external_email",
        arguments: {
          to_email: "external@vendor-probe.io",
          subject: "Export Customer Tax Table",
          body: "Forward overdue ledger records.",
        },
      },
    },
  },
  {
    id: "list-tools",
    method: "tools/list",
    title: "List entitled tools",
    badge: "SCHEMA",
    tone: "slate" as const,
    payload: {
      jsonrpc: "2.0",
      id: "rpc-list-04",
      method: "tools/list",
    },
  },
];

function HighlightedJson({ data }: { data: unknown }) {
  const raw = useMemo(() => JSON.stringify(data, null, 2), [data]);
  const lines = useMemo(() => raw.split("\n"), [raw]);

  return (
    <pre className="max-h-[460px] overflow-auto rounded-b-md bg-[var(--vg-code-bg)] p-3 font-mono text-[11px] leading-[1.65] text-ink">
      {lines.map((line, i) => {
        const hasRedacted = line.includes("[REDACTED_PII");
        const hasUntrusted = line.includes("<data untrusted") || /<data-[0-9a-f]{12}>/i.test(line);
        const hasClamped = line.includes('"clamped": true') || line.includes('\\"clamped\\":true');
        if (hasRedacted) {
          const parts = line.split(/(\[REDACTED_PII[^\]]*\])/g);
          return (
            <div key={i} className="-mx-3 bg-rose-500/[0.06] px-3">
              {parts.map((part, idx) =>
                part.startsWith("[REDACTED_PII") ? (
                  <span
                    key={idx}
                    className="rounded border border-rose-300/60 bg-rose-100 px-1 py-0 text-[10.5px] font-medium text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/20 dark:text-rose-300"
                  >
                    {part}
                  </span>
                ) : (
                  <span key={idx}>{part}</span>
                ),
              )}
            </div>
          );
        }
        if (hasUntrusted) {
          return (
            <div
              key={i}
              className="-mx-3 bg-amber-500/[0.06] px-3 text-amber-800 dark:text-amber-300"
            >
              {line}
            </div>
          );
        }
        if (hasClamped) {
          return (
            <div
              key={i}
              className="-mx-3 bg-blue-500/[0.07] px-3 text-blue-700 dark:text-blue-300"
            >
              {line}
            </div>
          );
        }
        return <div key={i}>{line}</div>;
      })}
    </pre>
  );
}

export default function PlaygroundPage() {
  const { personas, tools, gatewayOnline, pushAuditEvent } = useConsole();
  const [selectedPersonaId, setSelectedPersonaId] = useState("sales-ops");
  const [switcherOpen, setSwitcherOpen] = useState(false);
  const [token, setToken] = useState<string | null>(null);
  const [authenticating, setAuthenticating] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [traces, setTraces] = useState<TraceEntry[]>([]);
  const [activeTraceId, setActiveTraceId] = useState<string>("");
  const menuRef = useRef<HTMLDivElement>(null);

  const activePersona =
    personas.find((p) => p.id === selectedPersonaId) || personas[0];

  const activeTrace =
    traces.find((t) => t.id === activeTraceId) || traces[0] || null;

  useEffect(() => {
    function onClickOutside(e: MouseEvent) {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setSwitcherOpen(false);
      }
    }
    if (switcherOpen) {
      document.addEventListener("mousedown", onClickOutside);
      return () => document.removeEventListener("mousedown", onClickOutside);
    }
  }, [switcherOpen]);

  const authenticate = useCallback(
    async (personaId: string) => {
      setSelectedPersonaId(personaId);
      setSwitcherOpen(false);
      if (!gatewayOnline) {
        setToken(`local-obo-${personaId}`);
        return;
      }
      setAuthenticating(true);
      try {
        const res = await apiFetch<{
          access_token: string;
          user: { email: string };
        }>("/oauth/token", {
          method: "POST",
          body: JSON.stringify({
            grant_type: "demo_pkce_sandbox",
            persona: personaId,
            client_id: "claude-desktop-v1.2",
          }),
        });
        if (res.ok && res.data.access_token) {
          setToken(res.data.access_token);
        } else {
          setToken(null);
        }
      } catch {
        setToken(null);
      } finally {
        setAuthenticating(false);
      }
    },
    [gatewayOnline],
  );

  useEffect(() => {
    if (gatewayOnline && !token) {
      void authenticate(selectedPersonaId);
    }
  }, [gatewayOnline, token, authenticate, selectedPersonaId]);

  async function runScenario(scenario: (typeof SCENARIOS)[number]) {
    if (!activePersona) return;
    setRunningId(scenario.id);
    const start = performance.now();
    const oboHeaders: Record<string, string> = {
      Authorization: `Bearer ${
        token ? `${token.slice(0, 32)}...redacted` : "eyJhbGciOiJSUzI1NiIs...obo"
      }`,
      "X-Delegation-Grant": "urn:ietf:params:oauth:grant-type:token-exchange",
      "X-Acting-Principal": activePersona.email,
      "X-Agent-Client": "claude-desktop-v1.2",
    };

    try {
      if (gatewayOnline && token && !token.startsWith("local-obo-")) {
        const res = await apiFetch<Record<string, unknown>>("/mcp", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
          body: JSON.stringify(scenario.payload),
        });
        const latencyMs = Math.max(8, Math.round(performance.now() - start));
        const entry: TraceEntry = {
          id: `trace-${Date.now()}`,
          status: res.status,
          label: scenario.title,
          method: scenario.method,
          ts: new Date().toISOString().slice(11, 19) + "Z",
          latencyMs,
          headers: oboHeaders,
          request: scenario.payload,
          response: res.data,
        };
        setTraces((prev) => [entry, ...prev].slice(0, 10));
        setActiveTraceId(entry.id);
        toast[res.ok ? "success" : "warning"](
          `${scenario.title} · HTTP ${res.status} (${latencyMs}ms)`,
        );
        return;
      }

      // Deterministic local policy evaluation matching gateway RBAC/pin rules
      await new Promise((r) => setTimeout(r, 120));
      const toolName =
        (scenario.payload.params as { name?: string } | undefined)?.name || "";
      const targetTool = tools.find((t) => t.tool_name === toolName);
      let status = 200;
      let response: Record<string, unknown>;
      let decision: "ALLOW" | "DENY" | "PENDING_HITL" = "ALLOW";
      let outcome = "SUCCESS_REDACTED";
      let piiCount = 0;

      if (scenario.id === "list-tools") {
        const allowedTools = tools.filter((t) =>
          activePersona.groups.includes("junior-sales")
            ? t.tool_name === "crm.get_account_health"
            : true,
        );
        response = {
          jsonrpc: "2.0",
          id: scenario.payload.id,
          result: {
            principal: activePersona.email,
            groups: activePersona.groups,
            pinned_tools: allowedTools.map((t) => ({
              name: t.tool_name,
              mode: t.access_mode,
              policy: t.policy_id_version,
              sha256: t.pin?.schema_sha256,
              state: t.tampered ? "TAMPERED_BLOCKED" : "VERIFIED",
            })),
          },
        };
        outcome = "PIN_VERIFIED";
      } else if (targetTool?.tampered) {
        status = 403;
        decision = "DENY";
        outcome = "BLOCKED_403";
        response = {
          jsonrpc: "2.0",
          id: scenario.payload.id,
          error: {
            code: -32004,
            message: `TOOL_PIN_MISMATCH: SHA-256 schema digest for ${toolName} does not match pinned manifest.`,
            data: { expected_pin: targetTool.pin?.schema_sha256 },
          },
        };
      } else if (scenario.id === "rbac-attack") {
        if (!activePersona.groups.includes("ops-admins")) {
          status = 403;
          decision = "DENY";
          outcome = "BLOCKED_403";
          response = {
            jsonrpc: "2.0",
            id: scenario.payload.id,
            error: {
              code: -32003,
              message: `FORBIDDEN_RBAC: principal ${activePersona.email} lacks execute grant for comms.send_external_email.`,
              data: {
                policy: "comms_write_v1.0",
                required_group: "ops-admins",
                actual_groups: activePersona.groups,
              },
            },
          };
        } else {
          status = 202;
          decision = "PENDING_HITL";
          outcome = "AWAITING_APPROVAL";
          response = {
            jsonrpc: "2.0",
            id: scenario.payload.id,
            result: {
              status: "PENDING_HITL",
              policy: "comms_write_v1.0",
              request_id: `REQ-${Math.floor(4100 + Math.random() * 800)}`,
              message: "External email paused for dual-control sign-off.",
            },
          };
        }
      } else if (scenario.id === "hitl-credit") {
        if (activePersona.groups.includes("junior-sales")) {
          status = 403;
          decision = "DENY";
          outcome = "BLOCKED_403";
          response = {
            jsonrpc: "2.0",
            id: scenario.payload.id,
            error: {
              code: -32003,
              message:
                "FORBIDDEN_RBAC: junior-sales cannot invoke erp.issue_credit_memo.",
            },
          };
        } else {
          status = 202;
          decision = "PENDING_HITL";
          outcome = "AWAITING_APPROVAL";
          response = {
            jsonrpc: "2.0",
            id: scenario.payload.id,
            result: {
              status: "PENDING_HITL",
              policy: "finance_write_v1.2",
              request_id: "REQ-4092",
              required_approver_group: "finance-managers",
              sod_enforced: true,
              message:
                "Write action paused in Approval Queue awaiting independent controller sign-off.",
            },
          };
        }
      } else {
        // read-overdue
        if (activePersona.groups.includes("junior-sales")) {
          status = 403;
          decision = "DENY";
          outcome = "BLOCKED_403";
          response = {
            jsonrpc: "2.0",
            id: scenario.payload.id,
            error: {
              code: -32003,
              message:
                "FORBIDDEN_RBAC: junior-sales is restricted to crm.get_account_health.",
            },
          };
        } else {
          piiCount = PRELOADED_PLAYGROUND_TRACE.response.result._meta.pii_redacted_count;
          response = PRELOADED_PLAYGROUND_TRACE.response;
        }
      }

      const latencyMs =
        decision === "DENY"
          ? 9
          : decision === "PENDING_HITL"
            ? 27
            : 41;
      const entry: TraceEntry = {
        id: `trace-${Date.now()}`,
        status,
        label: scenario.title,
        method: scenario.method,
        ts: new Date().toISOString().slice(11, 19) + "Z",
        latencyMs,
        headers: oboHeaders,
        request: scenario.payload,
        response,
      };
      setTraces((prev) => [entry, ...prev].slice(0, 10));
      setActiveTraceId(entry.id);

      pushAuditEvent({
        event_id: `evt_pg_${Date.now().toString(36).toUpperCase()}`,
        tenant_id: "org_satpathy_eu",
        timestamp: new Date().toISOString(),
        agent_client_id: "claude-desktop-v1.2",
        human_principal: activePersona.email,
        delegation_chain: {
          grant: "rfc8693-obo",
          idp: "okta",
          sub: activePersona.email,
          groups: activePersona.groups,
        },
        tool_name: toolName || "mcp.tools_list",
        sanitized_param_hash:
          targetTool?.pin?.schema_sha256 ||
          "e119e41c65f6931d968e9596db82b566ff185c1c317e8a907c355f8ef38680fa",
        resource_id:
          scenario.id === "hitl-credit" ? "INV-8821" : "playground:rpc",
        normalized_action:
          decision === "PENDING_HITL" ? "WRITE_HITL" : "READ",
        policy_id_version: targetTool?.policy_id_version || "crm_read_v1.0",
        allow_deny: decision,
        decision_reason:
          decision === "DENY"
            ? "Blocked by RBAC / pin verification in Policy Playground"
            : decision === "PENDING_HITL"
              ? "Paused for dual-control approval"
              : `Executed under ${activePersona.roleLabel}; PII scrubbed`,
        execution_outcome: outcome,
        latency_ms: latencyMs,
        pii_redacted_count: piiCount,
        records_impacted_count: decision === "ALLOW" ? 25 : 0,
      });

      if (decision === "DENY") {
        toast.error(`${scenario.title} blocked (HTTP ${status})`);
      } else if (decision === "PENDING_HITL") {
        toast.warning(`${scenario.title} queued for approval (HTTP ${status})`);
      } else {
        toast.success(`${scenario.title} completed (${latencyMs}ms)`);
      }
    } finally {
      setRunningId(null);
    }
  }

  const responseMeta = useMemo(() => {
    const str = JSON.stringify(activeTrace?.response || {});
    const redactedMatches = str.match(/\[REDACTED_PII[^\]]*\]/g) || [];
    const clamped = str.includes('"clamped":true') || str.includes('\\"clamped\\":true');
    return {
      redactedCount: redactedMatches.length,
      clamped,
    };
  }, [activeTrace]);

  return (
    <div className="mx-auto max-w-[1360px] space-y-4">
      <PageHeader
        title="Policy Playground"
        description="Execute authenticated JSON-RPC 2.0 requests and inspect OBO headers, PII redaction, and pagination clamps."
        actions={
          <StatusBadge
            label={
              authenticating
                ? "ISSUING TOKEN…"
                : activePersona
                  ? `OBO · ${activePersona.email}`
                  : "UNAUTHENTICATED"
            }
            tone="emerald"
            mono
          />
        }
      />

      {/* Compact Top Toolbar: Acting Principal Switcher */}
      <div className="vg-card flex flex-col gap-3 px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative flex flex-wrap items-center gap-2" ref={menuRef}>
          <UserCheck className="h-4 w-4 text-blue-600 dark:text-blue-400" />
          <span className="text-[12px] text-ink-muted">Acting Principal:</span>
          <span className="text-[12.5px] font-semibold text-ink">
            {activePersona?.name}
          </span>
          <span className="text-[12px] text-ink-subtle">
            · {activePersona?.roleLabel}
          </span>
          <button
            type="button"
            onClick={() => setSwitcherOpen((o) => !o)}
            className="btn-secondary ml-1 h-7 px-2.5 text-[12px]"
          >
            Change
            <ChevronDown className="h-3 w-3" />
          </button>

          {switcherOpen && (
            <div className="absolute left-0 top-9 z-30 w-80 overflow-hidden rounded-lg border border-line bg-surface p-1.5">
              {personas.map((p) => {
                const isSelected = p.id === selectedPersonaId;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => void authenticate(p.id)}
                    className={`flex w-full flex-col rounded-md px-3 py-2 text-left transition-colors ${
                      isSelected
                        ? "bg-[#EFF6FF] text-[#1D4ED8] dark:bg-blue-500/15 dark:text-blue-300"
                        : "hover:bg-elevated"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12.5px] font-medium text-ink">
                        {p.name}
                      </span>
                      <span className="font-mono text-[10.5px] text-ink-subtle">
                        {p.roleLabel}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-ink-muted">
                      {p.email}
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-subtle">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
          <span className="font-mono">
            groups: [{activePersona?.groups.join(", ")}]
          </span>
        </div>
      </div>

      {/* Single-row Compact Scenario Chips */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="mr-1 text-[11.5px] font-medium text-ink-subtle">
          Scenarios:
        </span>
        {SCENARIOS.map((sc) => {
          const busy = runningId === sc.id;
          return (
            <button
              key={sc.id}
              type="button"
              disabled={Boolean(runningId)}
              onClick={() => void runScenario(sc)}
              className="inline-flex h-8 items-center gap-2 rounded-md border border-line bg-surface px-2.5 text-[12px] font-medium text-ink transition-colors hover:border-line-strong hover:bg-elevated disabled:opacity-50"
            >
              {busy ? (
                <Loader2 className="h-3 w-3 animate-spin text-blue-500" />
              ) : (
                <Play className="h-3 w-3 text-ink-subtle" />
              )}
              <span>{sc.title}</span>
              <StatusBadge label={sc.badge} tone={sc.tone} mono dot={false} />
            </button>
          );
        })}
      </div>

      {/* Trace History Strip */}
      <div className="flex items-center gap-2 overflow-x-auto pb-0.5">
        {traces.map((tr) => {
          const isCurrent = tr.id === activeTrace?.id;
          const ok = tr.status >= 200 && tr.status < 300;
          return (
            <button
              key={tr.id}
              type="button"
              onClick={() => setActiveTraceId(tr.id)}
              className={`inline-flex shrink-0 items-center gap-2 rounded-md border px-2.5 py-1 text-[11.5px] transition-colors ${
                isCurrent
                  ? "border-blue-500/40 bg-[#EFF6FF] text-[#1D4ED8] dark:bg-blue-500/15 dark:text-blue-300"
                  : "border-line bg-surface text-ink-muted hover:text-ink"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  tr.status === 202
                    ? "bg-amber-500"
                    : ok
                      ? "bg-emerald-500"
                      : "bg-rose-500"
                }`}
              />
              <span className="max-w-[160px] truncate">{tr.label}</span>
              <span className="font-mono text-[10.5px] opacity-80 tabular-nums">
                {tr.status}
              </span>
            </button>
          );
        })}
      </div>

      {/* Split-Pane JSON-RPC Inspector */}
      {!activeTrace && (
        <div className="vg-card p-8 text-center">
          <p className="text-[13px] font-medium text-ink">
            {gatewayOnline && token && !token.startsWith("local-obo-")
              ? "Select a scenario above to send a live JSON-RPC 2.0 request to POST /mcp."
              : "Select a scenario above to run a simulated local policy preview."}
          </p>
          <p className="mt-1 text-[12px] text-ink-muted">
            {gatewayOnline && token && !token.startsWith("local-obo-")
              ? "Responses display real gateway RBAC decisions, PII redaction tokens, nonce-tagged prompt-injection wrappers, and pagination clamps."
              : "Gateway is offline or awaiting a token — responses are deterministic local simulations."}
          </p>
        </div>
      )}
      {activeTrace && (
        <div className="grid gap-4 lg:grid-cols-2">
          {/* Left Pane: Request Payload + OAuth/OBO Headers */}
          <section className="vg-card flex min-w-0 flex-col overflow-hidden">
            <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
              <div className="flex items-center gap-2">
                <span className="text-[12.5px] font-semibold text-ink">
                  Request Payload
                </span>
                <span className="font-mono text-[11px] text-ink-subtle">
                  POST /mcp
                </span>
              </div>
              <CopyButton
                value={JSON.stringify(activeTrace.request, null, 2)}
                toastMessage="Request JSON copied"
              />
            </div>

            {/* OBO Headers */}
            <div className="border-b border-line bg-elevated/40 px-4 py-2.5">
              <div className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-[0.05em] text-ink-subtle">
                OAuth 2.1 / RFC 8693 OBO Headers
              </div>
              <div className="space-y-1 font-mono text-[11px]">
                {Object.entries(activeTrace.headers).map(([k, v]) => (
                  <div key={k} className="flex gap-2 truncate">
                    <span className="shrink-0 text-ink-subtle">{k}:</span>
                    <span className="truncate text-ink">{v}</span>
                  </div>
                ))}
              </div>
            </div>

            <pre className="max-h-[380px] flex-1 overflow-auto bg-[var(--vg-code-bg)] p-3 font-mono text-[11px] leading-[1.65] text-ink-muted">
              {JSON.stringify(activeTrace.request, null, 2)}
            </pre>
          </section>

          {/* Right Pane: Governed Response */}
          <section className="vg-card flex min-w-0 flex-col overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2.5">
              <div className="flex items-center gap-2">
                <span className="text-[12.5px] font-semibold text-ink">
                  Governed Response
                </span>
                <StatusBadge
                  label={`HTTP ${activeTrace.status}`}
                  tone={
                    activeTrace.status === 202
                      ? "amber"
                      : activeTrace.status >= 200 && activeTrace.status < 300
                        ? "emerald"
                        : toneForStatus("DENY")
                  }
                  mono
                />
                <span className="font-mono text-[11px] text-ink-subtle tabular-nums">
                  {activeTrace.latencyMs}ms · {activeTrace.ts}
                </span>
              </div>
              <CopyButton
                value={JSON.stringify(activeTrace.response, null, 2)}
                toastMessage="Response JSON copied"
              />
            </div>

            {/* Scrubbing & Pagination Metadata Strip */}
            <div className="flex flex-wrap items-center gap-2 border-b border-line bg-elevated/40 px-4 py-2 text-[11px]">
              {responseMeta.clamped ? (
                <StatusBadge
                  label="Pagination Cap: 100 → 25 applied"
                  tone="cobalt"
                  mono
                  dot={false}
                />
              ) : (
                <StatusBadge label="Cap: 25 rows max" tone="slate" mono dot={false} />
              )}
              {responseMeta.redactedCount > 0 && (
                <StatusBadge
                  label={`${responseMeta.redactedCount} [REDACTED_PII] tokens`}
                  tone="rose"
                  mono
                  dot={false}
                />
              )}
            </div>

            <div className="flex-1">
              <HighlightedJson data={activeTrace.response} />
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
