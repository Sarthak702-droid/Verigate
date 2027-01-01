export const GATEWAY_URL =
  process.env.NEXT_PUBLIC_GATEWAY_URL || "http://localhost:3100";

export async function apiFetch<T>(
  path: string,
  init?: RequestInit,
): Promise<{ status: number; ok: boolean; data: T }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetch(`${GATEWAY_URL}${path}`, {
      ...init,
      cache: "no-store",
      signal: init?.signal || controller.signal,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers || {}),
      },
    });
    const data = (await res.json().catch(() => ({}))) as T;
    return { status: res.status, ok: res.ok, data };
  } finally {
    clearTimeout(timeout);
  }
}

export interface Persona {
  id: string;
  email: string;
  name: string;
  roleLabel: string;
  groups: string[];
  description: string;
}

export interface AuditEvent {
  event_id: string;
  tenant_id: string;
  timestamp: string;
  agent_client_id: string;
  human_principal: string;
  delegation_chain: Record<string, unknown>;
  tool_name: string;
  sanitized_param_hash: string;
  resource_id: string | null;
  normalized_action: string;
  policy_id_version: string;
  allow_deny: "ALLOW" | "DENY" | "PENDING_HITL";
  decision_reason: string | null;
  execution_outcome: string;
  latency_ms: number;
  pii_redacted_count: number;
  records_impacted_count: number;
}

export interface HitlRow {
  request_id: string;
  requester_principal: string;
  agent_client_id: string;
  tool_name: string;
  resource_id: string | null;
  policy_id_version: string;
  blast_radius_summary: string;
  diff_preview_json: Record<string, unknown>;
  payload_hmac_sha256: string;
  status: string;
  required_approver_group: string | null;
  approver_principal: string | null;
  decision_reason: string | null;
  created_at: string;
  expires_at: string;
}

export interface ToolRow {
  tool_name: string;
  downstream_system: string;
  access_mode: "READ_ONLY" | "HITL_WRITE";
  policy_id_version: string;
  pagination_cap: number;
  description: string;
  tampered: boolean;
  pin: { schema_sha256: string; version: string } | null;
}

export interface AccountRow {
  account_id: string;
  account_name: string;
  region: string;
  deal_stage: string;
  overdue_usd: number;
  ssn_tax_id: string;
  salary_notes: string;
  last_email_snippet: string;
}

export interface InvoiceRow {
  invoice_id: string;
  account_name: string;
  po_reference: string;
  amount_usd: number;
  po_amount_usd: number;
  credit_memo_usd: number;
  status: string;
}

export interface HealthData {
  status: string;
  storage_mode: string;
  pinned_tools_count: number;
  tampered_tools_count: number;
  audit_log_count: number;
  pending_hitl_count: number;
}

export interface RoiReport {
  reporting_month: string;
  total_tool_calls: number;
  blocked_security_events: number;
  pii_redactions_count: number;
  hitl_approved_count: number;
  hitl_rejected_count: number;
  hitl_pending_count: number;
  estimated_hours_saved: number;
  estimated_payroll_saved_usd: number;
  p95_latency_ms: number;
  avg_latency_ms: number;
  token_efficiency_savings_pct: number;
  generated_at: string;
}
