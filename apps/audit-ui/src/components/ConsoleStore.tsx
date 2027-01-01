"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  apiFetch,
  type AccountRow,
  type AuditEvent,
  type HealthData,
  type HitlRow,
  type InvoiceRow,
  type Persona,
  type RoiReport,
  type ToolRow,
} from "@/lib/api";
import {
  BASELINE_MONTHLY_ROI,
  BLENDED_HOURLY_RATE_USD,
  SEEDED_ACCOUNTS,
  SEEDED_AUDIT_EVENTS,
  SEEDED_HITL_REQUESTS,
  SEEDED_INVOICES,
  SEEDED_PERSONAS,
  SEEDED_TOOLS,
} from "@/lib/seed-telemetry";

export type ThemeMode = "dark" | "light";

interface ConsoleContextValue {
  theme: ThemeMode;
  toggleTheme: () => void;
  gatewayOnline: boolean;
  storageMode: string;
  lastSyncedAt: string | null;
  personas: Persona[];
  auditEvents: AuditEvent[];
  newEventIds: Set<string>;
  hitlRequests: HitlRow[];
  tools: ToolRow[];
  accounts: AccountRow[];
  invoices: InvoiceRow[];
  commandOpen: boolean;
  setCommandOpen: (open: boolean) => void;
  refreshAll: () => Promise<void>;
  pushAuditEvent: (event: AuditEvent) => void;
  resolveHitlLocal: (
    requestId: string,
    decision: "APPROVED" | "REJECTED",
    approverEmail: string,
    reason?: string,
  ) => void;
  toggleToolTamperLocal: (toolName: string, nextVal: boolean) => void;
  sessionDelta: {
    extraCalls: number;
    extraBlocked: number;
    extraPii: number;
    extraApproved: number;
    extraRejected: number;
  };
  pendingHitlCount: number;
  tamperedToolsCount: number;
  baselineRoi: typeof BASELINE_MONTHLY_ROI;
  roiSource: "demo" | "live";
  roiHourlyRate: number;
}

const ConsoleContext = createContext<ConsoleContextValue | null>(null);

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<ThemeMode>("dark");
  const [gatewayOnline, setGatewayOnline] = useState(false);
  const [storageMode, setStorageMode] = useState("postgres");
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);
  const [personas, setPersonas] = useState<Persona[]>(SEEDED_PERSONAS);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>(
    SEEDED_AUDIT_EVENTS,
  );
  const [newEventIds, setNewEventIds] = useState<Set<string>>(new Set());
  const [hitlRequests, setHitlRequests] = useState<HitlRow[]>(
    SEEDED_HITL_REQUESTS,
  );
  const [tools, setTools] = useState<ToolRow[]>(SEEDED_TOOLS);
  const [accounts, setAccounts] = useState<AccountRow[]>(SEEDED_ACCOUNTS);
  const [invoices, setInvoices] = useState<InvoiceRow[]>(SEEDED_INVOICES);
  const [baselineRoi, setBaselineRoi] = useState<RoiReport>(BASELINE_MONTHLY_ROI);
  const [roiSource, setRoiSource] = useState<"demo" | "live">("demo");
  const [roiHourlyRate, setRoiHourlyRate] = useState<number>(BLENDED_HOURLY_RATE_USD);
  const [commandOpen, setCommandOpen] = useState(false);
  const [sessionDelta, setSessionDelta] = useState({
    extraCalls: 0,
    extraBlocked: 0,
    extraPii: 0,
    extraApproved: 0,
    extraRejected: 0,
  });

  const knownAuditIdsRef = useRef<Set<string>>(
    new Set(SEEDED_AUDIT_EVENTS.map((e) => e.event_id)),
  );
  const localResolvedIdsRef = useRef<Set<string>>(new Set());
  const localTamperOverridesRef = useRef<Map<string, boolean>>(new Map());
  const refreshSeqRef = useRef(0);
  const batchCommittedSeqRef = useRef(0);
  const roiCommittedSeqRef = useRef(0);
  const gatewayOnlineRef = useRef(false);

  // Sync theme from localStorage (defaults to dark mode)
  useEffect(() => {
    try {
      const saved = window.localStorage.getItem("vg-theme");
      const initial: ThemeMode = saved === "light" ? "light" : "dark";
      setTheme(initial);
      document.documentElement.classList.toggle("dark", initial === "dark");
    } catch {
      document.documentElement.classList.add("dark");
    }
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === "dark" ? "light" : "dark";
      document.documentElement.classList.toggle("dark", next === "dark");
      try {
        window.localStorage.setItem("vg-theme", next);
      } catch {
        // ignore storage errors
      }
      return next;
    });
  }, []);

  // Global Cmd+K / Ctrl+K listener
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((open) => !open);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const markEventNew = useCallback((id: string) => {
    setNewEventIds((prev) => {
      const next = new Set(prev);
      next.add(id);
      return next;
    });
    setTimeout(() => {
      setNewEventIds((prev) => {
        if (!prev.has(id)) return prev;
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }, 1250);
  }, []);

  const pushAuditEvent = useCallback(
    (event: AuditEvent) => {
      if (!knownAuditIdsRef.current.has(event.event_id)) {
        knownAuditIdsRef.current.add(event.event_id);
        markEventNew(event.event_id);
      }
      setAuditEvents((prev) => {
        if (prev.some((e) => e.event_id === event.event_id)) return prev;
        return [event, ...prev];
      });
      if (!gatewayOnlineRef.current) {
        setSessionDelta((prev) => ({
          ...prev,
          extraCalls: prev.extraCalls + 1,
          extraBlocked: prev.extraBlocked + (event.allow_deny === "DENY" ? 1 : 0),
          extraPii: prev.extraPii + (event.pii_redacted_count || 0),
        }));
      }
    },
    [markEventNew],
  );

  const resolveHitlLocal = useCallback(
    (
      requestId: string,
      decision: "APPROVED" | "REJECTED",
      approverEmail: string,
      reason?: string,
    ) => {
      localResolvedIdsRef.current.add(requestId);
      const now = new Date().toISOString();
      const target = hitlRequests.find((r) => r.request_id === requestId);
      setHitlRequests((prev) =>
        prev.map((r) =>
          r.request_id === requestId
            ? {
                ...r,
                status: decision === "APPROVED" ? "EXECUTED" : "REJECTED",
                approver_principal: approverEmail,
                decision_reason:
                  reason ||
                  (decision === "APPROVED"
                    ? "Verified dual-control sign-off; payload executed via gateway."
                    : "Rejected during policy review."),
              }
            : r,
        ),
      );
      if (!gatewayOnlineRef.current) {
        setSessionDelta((prev) => ({
          ...prev,
          extraApproved: prev.extraApproved + (decision === "APPROVED" ? 1 : 0),
          extraRejected: prev.extraRejected + (decision === "REJECTED" ? 1 : 0),
        }));
      }
      if (target) {
        pushAuditEvent({
          event_id: `evt_hitl_${Date.now().toString(36).toUpperCase()}`,
          tenant_id: "org_satpathy_eu",
          timestamp: now,
          agent_client_id: "verigate-hitl-console",
          human_principal: approverEmail,
          delegation_chain: {
            grant: "hmac-sha256-approval",
            request_id: requestId,
            requester: target.requester_principal,
            approver: approverEmail,
          },
          tool_name: target.tool_name,
          sanitized_param_hash: target.payload_hmac_sha256,
          resource_id: target.resource_id,
          normalized_action: "APPROVE_HITL",
          policy_id_version: target.policy_id_version,
          allow_deny: decision === "APPROVED" ? "ALLOW" : "DENY",
          decision_reason:
            decision === "APPROVED"
              ? `Approved & executed ${requestId} by ${approverEmail}`
              : `Rejected ${requestId} by ${approverEmail}`,
          execution_outcome:
            decision === "APPROVED" ? "EXECUTED_HITL" : "REJECTED_HITL",
          latency_ms: decision === "APPROVED" ? 86 : 14,
          pii_redacted_count: 0,
          records_impacted_count: decision === "APPROVED" ? 1 : 0,
        });
      }
    },
    [hitlRequests, pushAuditEvent],
  );

  const toggleToolTamperLocal = useCallback(
    (toolName: string, nextVal: boolean) => {
      localTamperOverridesRef.current.set(toolName, nextVal);
      setTools((prev) =>
        prev.map((t) =>
          t.tool_name === toolName ? { ...t, tampered: nextVal } : t,
        ),
      );
      const tool = tools.find((t) => t.tool_name === toolName);
      pushAuditEvent({
        event_id: `evt_pin_${Date.now().toString(36).toUpperCase()}`,
        tenant_id: "org_satpathy_eu",
        timestamp: new Date().toISOString(),
        agent_client_id: "verigate-pin-guard",
        human_principal: "sarah.ops@company.com",
        delegation_chain: {
          grant: "rfc8785-pin-monitor",
          tool: toolName,
          action: nextVal ? "TAMPER_SIMULATED" : "PIN_RESTORED",
        },
        tool_name: toolName,
        sanitized_param_hash:
          tool?.pin?.schema_sha256 ||
          "0000000000000000000000000000000000000000000000000000000000000000",
        resource_id: `tool:${toolName}`,
        normalized_action: "VERIFY_PIN",
        policy_id_version: tool?.policy_id_version || "pin_guard_v1.0",
        allow_deny: nextVal ? "DENY" : "ALLOW",
        decision_reason: nextVal
          ? `TOOL_PIN_MISMATCH: SHA-256 schema digest diverged; blocked with HTTP 403`
          : `PIN_RESTORED: canonical RFC 8785 SHA-256 pin verified`,
        execution_outcome: nextVal ? "BLOCKED_403" : "PIN_VERIFIED",
        latency_ms: 4,
        pii_redacted_count: 0,
        records_impacted_count: 0,
      });
    },
    [pushAuditEvent, tools],
  );

  const refreshAll = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    try {
      const healthRes = await apiFetch<HealthData>("/health/ready");
      if (seq < batchCommittedSeqRef.current) return;
      if (!healthRes.ok) {
        gatewayOnlineRef.current = false;
        setGatewayOnline(false);
        return;
      }
      gatewayOnlineRef.current = true;
      setGatewayOnline(true);
      setStorageMode(healthRes.data.storage_mode || "postgres");
      setLastSyncedAt(new Date().toISOString());

      // Fetch ROI independently so a slow/hung report never blocks audit or HITL refreshes
      void apiFetch<RoiReport>("/api/v1/reports/monthly-roi")
        .then((roiRes) => {
          if (seq < roiCommittedSeqRef.current) return;
          if (roiRes.ok && typeof roiRes.data.total_tool_calls === "number") {
            roiCommittedSeqRef.current = seq;
            setBaselineRoi(roiRes.data);
            setRoiSource("live");
            setRoiHourlyRate(65);
            setSessionDelta({
              extraCalls: 0,
              extraBlocked: 0,
              extraPii: 0,
              extraApproved: 0,
              extraRejected: 0,
            });
          }
        })
        .catch(() => {
          // Non-fatal: keep last known ROI snapshot
        });

      const [audRes, hitlRes, toolRes, crmRes, personaRes] =
        await Promise.allSettled([
          apiFetch<{ events: AuditEvent[] }>("/api/v1/audit/logs?limit=50"),
          apiFetch<{ requests: HitlRow[] }>("/api/v1/hitl/requests"),
          apiFetch<{ tools: ToolRow[] }>("/api/v1/governance/tools"),
          apiFetch<{ accounts: AccountRow[]; invoices: InvoiceRow[] }>(
            "/api/v1/governance/crm-snapshot",
          ),
          apiFetch<{ personas: Persona[] }>("/oauth/personas"),
        ]);

      // Discard only snapshots older than the latest already-committed batch (never starves slow valid polls)
      if (seq < batchCommittedSeqRef.current) return;
      batchCommittedSeqRef.current = seq;

      if (
        audRes.status === "fulfilled" &&
        audRes.value.ok &&
        Array.isArray(audRes.value.data.events)
      ) {
        const live = [...audRes.value.data.events].sort(
          (a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp),
        );
        // Replace seeded rows completely once live gateway responds
        setAuditEvents(live);
        for (const ev of live) {
          if (!knownAuditIdsRef.current.has(ev.event_id)) {
            knownAuditIdsRef.current.add(ev.event_id);
            markEventNew(ev.event_id);
          }
        }
      }

      if (
        hitlRes.status === "fulfilled" &&
        hitlRes.value.ok &&
        Array.isArray(hitlRes.value.data.requests)
      ) {
        const live = [...hitlRes.value.data.requests].sort(
          (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at),
        );
        // Replace seeded cards (#REQ-4092 etc.) with real gateway requests so every button works
        setHitlRequests(live);
      }

      if (
        toolRes.status === "fulfilled" &&
        toolRes.value.ok &&
        Array.isArray(toolRes.value.data.tools) &&
        toolRes.value.data.tools.length > 0
      ) {
        setTools(
          toolRes.value.data.tools.map((t) => {
            const override = localTamperOverridesRef.current.get(t.tool_name);
            return override === undefined ? t : { ...t, tampered: override };
          }),
        );
      }

      if (crmRes.status === "fulfilled" && crmRes.value.ok) {
        if (
          Array.isArray(crmRes.value.data.accounts) &&
          crmRes.value.data.accounts.length > 0
        ) {
          setAccounts(crmRes.value.data.accounts);
        }
        if (
          Array.isArray(crmRes.value.data.invoices) &&
          crmRes.value.data.invoices.length > 0
        ) {
          setInvoices(crmRes.value.data.invoices);
        }
      }

      if (
        personaRes.status === "fulfilled" &&
        personaRes.value.ok &&
        Array.isArray(personaRes.value.data.personas) &&
        personaRes.value.data.personas.length > 0
      ) {
        setPersonas(
          personaRes.value.data.personas.map((p) => ({
            ...p,
            roleLabel: p.roleLabel.replace(/\s*\(.*?\)\s*/g, "").trim(),
          })),
        );
      }
    } catch {
      gatewayOnlineRef.current = false;
      setGatewayOnline(false);
    }
  }, [markEventNew]);

  useEffect(() => {
    void refreshAll();
    const interval = setInterval(() => void refreshAll(), 15000);
    return () => clearInterval(interval);
  }, [refreshAll]);

  const pendingHitlCount = hitlRequests.filter(
    (r) => r.status === "PENDING",
  ).length;
  const tamperedToolsCount = tools.filter((t) => t.tampered).length;

  return (
    <ConsoleContext.Provider
      value={{
        theme,
        toggleTheme,
        gatewayOnline,
        storageMode,
        lastSyncedAt,
        personas,
        auditEvents,
        newEventIds,
        hitlRequests,
        tools,
        accounts,
        invoices,
        commandOpen,
        setCommandOpen,
        refreshAll,
        pushAuditEvent,
        resolveHitlLocal,
        toggleToolTamperLocal,
        sessionDelta,
        pendingHitlCount,
        tamperedToolsCount,
        baselineRoi,
        roiSource,
        roiHourlyRate,
      }}
    >
      {children}
    </ConsoleContext.Provider>
  );
}

export function useConsole() {
  const ctx = useContext(ConsoleContext);
  if (!ctx) {
    throw new Error("useConsole must be used inside ConsoleProvider");
  }
  return ctx;
}
