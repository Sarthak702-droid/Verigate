import { z } from "zod";

export const NormalizedActionSchema = z.enum([
  "READ",
  "PROPOSE_WRITE",
  "EXECUTE_WRITE",
  "DENY",
]);
export type NormalizedAction = z.infer<typeof NormalizedActionSchema>;

export const AllowDenySchema = z.enum(["ALLOW", "DENY", "PENDING_HITL"]);
export type AllowDeny = z.infer<typeof AllowDenySchema>;

export const ExecutionOutcomeSchema = z.enum([
  "SUCCESS",
  "BLOCKED_RBAC",
  "BLOCKED_PII",
  "AWAITING_HITL",
  "ERROR",
]);
export type ExecutionOutcome = z.infer<typeof ExecutionOutcomeSchema>;

export const DelegationChainSchema = z.object({
  idp_provider: z.string(),
  issuer: z.string(),
  subject: z.string(),
  email: z.string(),
  groups: z.array(z.string()),
  token_mode: z.enum(["OBO_RFC8693", "SCOPED_GROUP_SERVICE_ACCOUNT"]),
  delegated_scope: z.string(),
  jti: z.string().optional(),
  request_id: z.string(),
});
export type DelegationChain = z.infer<typeof DelegationChainSchema>;

/**
 * Immutable 12-Field Audit Event aligned with Verigate PRD & DB Architecture DDL.
 */
export const AuditEvent12FieldSchema = z.object({
  event_id: z.string().uuid(),
  request_correlation_id: z.string().optional(),
  tenant_id: z.string().uuid(),
  timestamp: z.string().datetime(),
  agent_client_id: z.string().min(1).max(64),
  human_principal: z.string().min(1).max(255),
  delegation_chain: DelegationChainSchema,
  tool_name: z.string().min(1).max(128),
  sanitized_param_hash: z.string().length(64),
  resource_id: z.string().max(128).nullable(),
  normalized_action: NormalizedActionSchema,
  policy_id_version: z.string().min(1).max(64),
  allow_deny: AllowDenySchema,
  decision_reason: z.string().nullable(),
  execution_outcome: ExecutionOutcomeSchema,
  latency_ms: z.number().int().min(0),
  pii_redacted_count: z.number().int().min(0).default(0),
  records_impacted_count: z.number().int().min(0).default(0),
});
export type AuditEvent12Field = z.infer<typeof AuditEvent12FieldSchema>;

export const AuditLogQuerySchema = z.object({
  from: z.string().optional(),
  to: z.string().optional(),
  human_principal: z.string().optional(),
  tool_name: z.string().optional(),
  decision: AllowDenySchema.optional(),
  cursor: z.string().optional(),
  limit: z.coerce.number().int().min(1).max(100).default(25),
});
export type AuditLogQuery = z.infer<typeof AuditLogQuerySchema>;
