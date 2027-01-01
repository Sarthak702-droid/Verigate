import { z } from "zod";

export const AccessModeSchema = z.enum(["READ_ONLY", "HITL_WRITE"]);
export type AccessMode = z.infer<typeof AccessModeSchema>;

export const DownstreamSystemSchema = z.enum([
  "postgres_crm",
  "mock_erp",
  "hubspot",
  "salesforce",
  "netsuite",
  "xero",
  "qdrant_rag",
]);
export type DownstreamSystem = z.infer<typeof DownstreamSystemSchema>;

export const ToolManifestEntrySchema = z.object({
  tool_name: z.string().min(1).max(128),
  downstream_system: DownstreamSystemSchema,
  access_mode: AccessModeSchema,
  version: z.string().default("v1.0"),
  policy_id_version: z.string(),
  pagination_cap: z.number().int().min(1).max(50).default(25),
  description: z.string().min(1),
  input_schema: z.record(z.unknown()),
  pii_fields: z.array(z.string()).default([]),
  untrusted_text_fields: z.array(z.string()).default([]),
  required_approver_group: z.string().nullable().default(null),
  is_active: z.boolean().default(true),
});
export type ToolManifestEntry = z.infer<typeof ToolManifestEntrySchema>;

export const ToolPinRecordSchema = z.object({
  tool_name: z.string(),
  version: z.string(),
  access_mode: AccessModeSchema,
  schema_sha256: z.string().length(64),
  hmac_pin: z.string().length(64),
  pinned_at: z.string().datetime(),
});
export type ToolPinRecord = z.infer<typeof ToolPinRecordSchema>;

export const RbacPolicyRuleSchema = z.object({
  policy_version: z.string(),
  idp_group: z.string(),
  tool_name: z.string(),
  effect: z.enum(["ALLOW", "DENY"]),
  pii_redaction_rules: z.array(z.string()).default([]),
  hitl_approver_group: z.string().nullable().default(null),
  max_amount_threshold: z.number().nullable().default(null),
});
export type RbacPolicyRule = z.infer<typeof RbacPolicyRuleSchema>;

export const HitlStatusSchema = z.enum([
  "PENDING",
  "APPROVED",
  "EXECUTING",
  "REJECTED",
  "CANCELLED",
  "EXPIRED",
  "EXECUTED",
  "FAILED",
]);
export type HitlStatus = z.infer<typeof HitlStatusSchema>;

export interface HitlApprovalRequest {
  request_id: string;
  tenant_id: string;
  requester_principal: string;
  agent_client_id: string;
  tool_name: string;
  resource_id: string | null;
  policy_id_version: string;
  args_sanitized_json: Record<string, unknown>;
  args_encrypted_payload: string;
  diff_preview_json: Record<string, unknown>;
  blast_radius_summary: string;
  payload_hmac_sha256: string;
  status: HitlStatus;
  channel: "SLACK" | "TEAMS" | "MAGIC_LINK";
  hmac_key_id?: string;
  expected_etag?: string | null;
  channel_message_ts: string | null;
  approver_principal: string | null;
  decision_reason: string | null;
  required_approver_group: string | null;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  executed_at: string | null;
}

export interface MonthlyRoiReport {
  tenant_id: string;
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
  pagination_caps_enforced: number;
  token_efficiency_savings_pct: number;
  generated_at: string;
}
