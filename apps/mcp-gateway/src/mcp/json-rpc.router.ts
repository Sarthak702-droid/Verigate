import { Injectable, ServiceUnavailableException } from "@nestjs/common";
import {
  canonicalizeJson,
  MCP_ERROR_CODES,
  sha256Hex,
} from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { RateLimitService } from "../edge/rate-limit.service";
import { CircuitBreakerService } from "../edge/circuit-breaker.service";
import type { AuthenticatedPrincipal } from "../auth/jwks-verifier.service";
import { OboDelegationService } from "../auth/obo-delegation.service";
import { RbacPolicyService } from "../auth/rbac-policy.service";
import { ToolPinVerifierService } from "../policy/tool-pin-verifier.service";
import { InputValidatorService } from "../policy/input-validator.service";
import { PaginationClamperService } from "../policy/pagination-clamper.service";
import { PiiRedactorService } from "../scrubber/regex-redactor.service";
import { PromptInjectionWrapperService } from "../scrubber/prompt-injection-wrapper";
import { HitlStateMachineService } from "../hitl/hitl-state-machine";
import { DemoCrmErpConnector } from "../connectors/demo-crm-erp.connector";
import { TwelveFieldLoggerService } from "../audit/twelve-field-logger.service";
import { SpecVersionAdapter } from "./spec-version.adapter";

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcHttpResult {
  httpStatus: number;
  body: Record<string, unknown>;
}

@Injectable()
export class JsonRpcRouterService {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly rateLimiter: RateLimitService,
    private readonly breaker: CircuitBreakerService,
    private readonly obo: OboDelegationService,
    private readonly rbac: RbacPolicyService,
    private readonly toolPins: ToolPinVerifierService,
    private readonly inputValidator: InputValidatorService,
    private readonly paginator: PaginationClamperService,
    private readonly redactor: PiiRedactorService,
    private readonly injectionWrapper: PromptInjectionWrapperService,
    private readonly hitl: HitlStateMachineService,
    private readonly connector: DemoCrmErpConnector,
    private readonly audit: TwelveFieldLoggerService,
    private readonly specAdapter: SpecVersionAdapter,
  ) {}

  private requiredScopeForMode(accessMode: string): string {
    return accessMode === "HITL_WRITE" ? "mcp:write:hitl" : "mcp:read";
  }

  private hasScope(principal: AuthenticatedPrincipal, requiredScope: string): boolean {
    const scopes = (principal.scope || "").split(/\s+/).filter(Boolean);
    return scopes.includes(requiredScope);
  }

  private rpcError(
    id: string | number | null | undefined,
    errKey: keyof typeof MCP_ERROR_CODES,
    message: string,
    extra?: Record<string, unknown>,
  ): JsonRpcHttpResult {
    const spec = MCP_ERROR_CODES[errKey];
    return {
      httpStatus: spec.httpStatus,
      body: {
        jsonrpc: "2.0",
        id: id ?? null,
        error: {
          code: spec.jsonRpcCode,
          message,
          data: { error_code: spec.code, ...extra },
        },
      },
    };
  }

  async handle(
    rpc: JsonRpcRequest,
    principal: AuthenticatedPrincipal,
    requestId: string,
  ): Promise<JsonRpcHttpResult> {
    const startMs = Date.now();
    const method = rpc.method || "";

    // Pipeline 1: Atomic Valkey Lua Rate Limit & Daily Token Spend Guardrail
    const rl = await this.rateLimiter.checkAndConsumeAsync(principal.email, 400);
    if (!rl.allowed) {
      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: this.obo.buildDelegationChain(principal, "postgres_crm", requestId),
        tool_name: method || "unknown",
        sanitized_param_hash: sha256Hex("{}"),
        resource_id: null,
        normalized_action: "DENY",
        policy_id_version: "rate_limit_v1",
        allow_deny: "DENY",
        decision_reason: rl.reason || "Rate limit exceeded",
        execution_outcome: "BLOCKED_RBAC",
        latency_ms: Date.now() - startMs,
      });
      return this.rpcError(rpc.id, "RATE_LIMIT_EXCEEDED", rl.reason || "Rate limit exceeded");
    }

    if (method === "ping") {
      return {
        httpStatus: 200,
        body: { jsonrpc: "2.0", id: rpc.id ?? null, result: {} },
      };
    }

    if (method === "initialize") {
      const requestedRev =
        typeof rpc.params?.protocolVersion === "string"
          ? rpc.params.protocolVersion
          : undefined;
      const protocolVersion = this.specAdapter.negotiate(requestedRev);
      return {
        httpStatus: 200,
        body: {
          jsonrpc: "2.0",
          id: rpc.id ?? null,
          result: {
            protocolVersion,
            serverInfo: {
              name: "verigate-zero-trust-mcp-gateway",
              version: "1.0.0",
              vendor: "Satpathy Solutions",
              residency_region: this.cfg.config.residencyRegion,
            },
            capabilities: {
              tools: { listChanged: false },
              logging: {},
            },
          },
        },
      };
    }

    if (method === "tools/list") {
      let blockedUnverifiedTools = 0;
      const entitledTools = this.toolPins
        .listTools()
        .filter((t) => {
          if (
            !t.is_active ||
            !this.hasScope(principal, this.requiredScopeForMode(t.access_mode)) ||
            !this.rbac.evaluate(principal.groups, t.tool_name).allowed
          ) {
            return false;
          }
          const pin = this.toolPins.verifyToolPin(t.tool_name);
          if (!pin.valid) {
            blockedUnverifiedTools += 1;
            return false;
          }
          return true;
        })
        .map((t) => ({
          name: t.tool_name,
          description: t.description,
          inputSchema: t.input_schema,
          annotations: {
            access_mode: t.access_mode,
            readOnlyHint: t.access_mode === "READ_ONLY",
            destructiveHint: t.access_mode === "HITL_WRITE",
            pagination_cap: t.pagination_cap,
            schema_sha256: t.pin?.schema_sha256 || null,
            policy_id_version: t.policy_id_version,
          },
        }));

      return {
        httpStatus: 200,
        body: {
          jsonrpc: "2.0",
          id: rpc.id ?? null,
          result: {
            tools: entitledTools,
            _meta: {
              filtered_for_principal: principal.email,
              idp_groups: principal.groups,
              dynamic_tool_registration: "BLOCKED",
              blocked_unverified_tools: blockedUnverifiedTools,
            },
          },
        },
      };
    }

    if (method !== "tools/call") {
      return this.rpcError(rpc.id, "TOOL_NOT_FOUND", `Unsupported JSON-RPC method: ${method}`);
    }

    const params = rpc.params || {};
    const toolName = String(params.name || "");
    const rawArgs =
      params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};
    const paramHash = sha256Hex(canonicalizeJson(rawArgs));
    const tool = this.toolPins.getTool(toolName);

    // Pipeline 2a: Cryptographic Tool-Pinning Check
    const pinCheck = this.toolPins.verifyToolPin(toolName);
    if (!tool || !pinCheck.valid) {
      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: this.obo.buildDelegationChain(
          principal,
          tool?.downstream_system || "postgres_crm",
          requestId,
        ),
        tool_name: toolName || "unknown",
        sanitized_param_hash: paramHash,
        resource_id: null,
        normalized_action: "DENY",
        policy_id_version: tool?.policy_id_version || "pin_guard_v1",
        allow_deny: "DENY",
        decision_reason: pinCheck.reason,
        execution_outcome: "BLOCKED_RBAC",
        latency_ms: Date.now() - startMs,
      });
      return this.rpcError(
        rpc.id,
        tool ? "TOOL_PIN_MISMATCH" : "TOOL_NOT_FOUND",
        pinCheck.reason,
        {
          computed_sha256: pinCheck.computedSha256,
          expected_sha256: pinCheck.expectedSha256,
        },
      );
    }

    const delegation = this.obo.buildDelegationChain(principal, tool.downstream_system, requestId);

    // Pipeline 2b: Default-Deny RBAC Check
    const amountArg = typeof rawArgs.amount_usd === "number" ? rawArgs.amount_usd : undefined;
    const rbacDecision = this.rbac.evaluate(principal.groups, toolName, amountArg);
    if (!rbacDecision.allowed) {
      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: delegation,
        tool_name: toolName,
        sanitized_param_hash: paramHash,
        resource_id: String(rawArgs.invoice_id || rawArgs.account_id || "") || null,
        normalized_action: "DENY",
        policy_id_version: rbacDecision.policyVersion,
        allow_deny: "DENY",
        decision_reason: rbacDecision.reason,
        execution_outcome: "BLOCKED_RBAC",
        latency_ms: Date.now() - startMs,
      });
      return this.rpcError(rpc.id, "FORBIDDEN_RBAC", rbacDecision.reason, {
        principal: principal.email,
        idp_groups: principal.groups,
      });
    }

    // Pipeline 2b.1: OAuth Scope Enforcement (independent of IdP group membership)
    const requiredScope = this.requiredScopeForMode(tool.access_mode);
    if (!this.hasScope(principal, requiredScope)) {
      const reason = `Missing required OAuth scope '${requiredScope}' for '${toolName}' (${tool.access_mode}).`;
      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: delegation,
        tool_name: toolName,
        sanitized_param_hash: paramHash,
        resource_id: String(rawArgs.invoice_id || rawArgs.account_id || "") || null,
        normalized_action: "DENY",
        policy_id_version: rbacDecision.policyVersion,
        allow_deny: "DENY",
        decision_reason: reason,
        execution_outcome: "BLOCKED_RBAC",
        latency_ms: Date.now() - startMs,
      });
      return this.rpcError(rpc.id, "FORBIDDEN_RBAC", reason, {
        principal: principal.email,
        idp_groups: principal.groups,
        required_scope: requiredScope,
        token_scope: principal.scope,
      });
    }

    // Pipeline 2c: Strict Runtime JSON-Schema Input Validation (Ajv + ajv-formats)
    const validation = this.inputValidator.validate(toolName, rawArgs);
    if (!validation.valid) {
      const reason = `Schema validation failed: ${validation.errors.join("; ")}`;
      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: delegation,
        tool_name: toolName,
        sanitized_param_hash: paramHash,
        resource_id: null,
        normalized_action: "DENY",
        policy_id_version: rbacDecision.policyVersion,
        allow_deny: "DENY",
        decision_reason: reason,
        execution_outcome: "ERROR",
        latency_ms: Date.now() - startMs,
      });
      return this.rpcError(rpc.id, "INVALID_PARAMS", reason, { errors: validation.errors });
    }

    // Circuit Breaker Check
    if (!this.breaker.canExecute(this.cfg.config.defaultTenantId, tool.downstream_system)) {
      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: delegation,
        tool_name: toolName,
        sanitized_param_hash: paramHash,
        resource_id: null,
        normalized_action: "DENY",
        policy_id_version: rbacDecision.policyVersion,
        allow_deny: "DENY",
        decision_reason: `Circuit breaker OPEN for downstream system ${tool.downstream_system}.`,
        execution_outcome: "ERROR",
        latency_ms: Date.now() - startMs,
      });
      return this.rpcError(
        rpc.id,
        "CIRCUIT_BREAKER_OPEN",
        `Downstream system '${tool.downstream_system}' circuit breaker is OPEN.`,
      );
    }

    // Pipeline 4: HITL_WRITE Mandatory Interception
    if (tool.access_mode === "HITL_WRITE") {
      const hitlPiiFields = new Set([
        ...tool.pii_fields,
        "ssn_tax_id",
        "tax_id",
        "salary_notes",
        "bank_iban",
      ]);
      let sanitizedArgsRes: { sanitized: Record<string, unknown>; redactedCount: number };
      try {
        sanitizedArgsRes = await this.redactor.redactObject(rawArgs, hitlPiiFields);
      } catch (err) {
        if (err instanceof ServiceUnavailableException) {
          await this.audit.log({
            agent_client_id: principal.client_id,
            human_principal: principal.email,
            delegation_chain: delegation,
            tool_name: toolName,
            sanitized_param_hash: paramHash,
            resource_id: null,
            normalized_action: "DENY",
            policy_id_version: rbacDecision.policyVersion,
            allow_deny: "DENY",
            decision_reason: err.message,
            execution_outcome: "BLOCKED_PII",
            latency_ms: Date.now() - startMs,
          });
          return {
            httpStatus: 503,
            body: {
              jsonrpc: "2.0",
              id: rpc.id ?? null,
              error: {
                code: -32005,
                message: err.message,
                data: { error_code: "PII_SCRUBBER_UNAVAILABLE" },
              },
            },
          };
        }
        throw err;
      }

      const proposed = await this.hitl.proposeWrite({
        principal,
        tool,
        args: rawArgs,
        sanitizedArgs: sanitizedArgsRes.sanitized,
        requestId,
        policyVersion: rbacDecision.policyVersion,
        requiredApproverGroup:
          tool.required_approver_group || rbacDecision.hitlApproverGroup || "ops-admins",
      });

      const latencyMs = Date.now() - startMs;
      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: delegation,
        tool_name: toolName,
        sanitized_param_hash: paramHash,
        resource_id: proposed.request.resource_id,
        normalized_action: "PROPOSE_WRITE",
        policy_id_version: rbacDecision.policyVersion,
        allow_deny: "PENDING_HITL",
        decision_reason: `Paused at HITL gate [${proposed.request.request_id}] awaiting ${proposed.request.required_approver_group} approval.`,
        execution_outcome: "AWAITING_HITL",
        latency_ms: latencyMs,
        pii_redacted_count: sanitizedArgsRes.redactedCount,
      });

      return {
        httpStatus: 200,
        body: {
          jsonrpc: "2.0",
          id: rpc.id ?? null,
          result: {
            content: [
              {
                type: "text",
                text: `Action paused — pending manager approval [Request ID: #${proposed.request.request_id}]. A signed Block Kit card has been dispatched to ${this.cfg.config.slackApprovalChannel}. Execution will resume only after independent cryptographic approval.`,
              },
            ],
            status: "PENDING_APPROVAL",
            request_id: proposed.request.request_id,
            policy_version: rbacDecision.policyVersion,
            blast_radius_summary: proposed.request.blast_radius_summary,
            required_approver_group: proposed.request.required_approver_group,
            expires_at: proposed.request.expires_at,
            payload_hmac_preview: `${proposed.request.payload_hmac_sha256.slice(0, 16)}...`,
            _meta: {
              execution_outcome: "AWAITING_HITL",
              latency_ms: latencyMs,
              slack_delivered_externally: proposed.deliveredExternally,
            },
          },
        },
      };
    }

    // Pipeline 3: READ_ONLY Execution + Pagination Clamp + PII Redaction + Injection Wrap
    try {
      let rawRows: Array<Record<string, unknown>> = [];
      let collectionKey = "records";

      if (toolName === "crm.get_overdue_accounts") {
        const minOverdue =
          typeof rawArgs.min_overdue_usd === "number" ? rawArgs.min_overdue_usd : 25000;
        const rows = await this.connector.getOverdueAccounts(minOverdue);
        rawRows = rows.map((a) => ({
          account_id: a.account_id,
          account_name: a.account_name,
          region: a.region,
          deal_stage: a.deal_stage,
          overdue_usd: a.overdue_usd,
          tax_id: a.ssn_tax_id,
          salary_notes: a.salary_notes,
          internal_notes: a.internal_notes,
          last_email_snippet: a.last_email_snippet,
        }));
        collectionKey = "accounts";
      } else if (toolName === "crm.get_account_health") {
        const rows = await this.connector.getAccountHealth(String(rawArgs.account_query || ""));
        rawRows = rows.map((a) => ({
          account_id: a.account_id,
          account_name: a.account_name,
          region: a.region,
          health_score: a.health_score,
          arr_usd: a.arr_usd,
          overdue_usd: a.overdue_usd,
          renewal_date: a.renewal_date,
          deal_stage: a.deal_stage,
          tax_id: a.ssn_tax_id,
          salary_notes: a.salary_notes,
          internal_notes: a.internal_notes,
          last_email_snippet: a.last_email_snippet,
        }));
        collectionKey = "accounts";
      } else if (toolName === "erp.get_open_invoices") {
        const rows = await this.connector.getOpenInvoices({
          account_name:
            typeof rawArgs.account_name === "string" ? rawArgs.account_name : undefined,
          status: typeof rawArgs.status === "string" ? rawArgs.status : undefined,
        });
        rawRows = rows as unknown as Array<Record<string, unknown>>;
        collectionKey = "invoices";
      } else if (toolName === "erp.draft_invoice_reconciliation") {
        rawRows = await this.connector.draftInvoiceReconciliation(
          String(rawArgs.account_name || ""),
        );
        collectionKey = "reconciliations";
      }

      this.breaker.recordSuccess(this.cfg.config.defaultTenantId, tool.downstream_system);

      const requestedLimit =
        typeof rawArgs.limit === "number" ? rawArgs.limit : undefined;
      const cursor = typeof rawArgs.cursor === "string" ? rawArgs.cursor : null;
      const paged = this.paginator.clampAndPaginate(
        rawRows,
        requestedLimit,
        tool.pagination_cap,
        cursor,
      );

      const piiFields = new Set([
        ...tool.pii_fields,
        "ssn_tax_id",
        "tax_id",
        "salary_notes",
        "bank_iban",
      ]);
      const scrubbed = await this.redactor.redactObject(paged.items, piiFields);
      const untrustedFields = new Set(tool.untrusted_text_fields);
      const wrapped = this.injectionWrapper.wrapObjectFields(scrubbed.sanitized, untrustedFields);

      const responsePayload = {
        [collectionKey]: wrapped.wrapped,
        pagination: paged.pagination,
      };
      const latencyMs = Date.now() - startMs;
      const resourceId =
        paged.items.length === 1
          ? String(paged.items[0].account_id || paged.items[0].invoice_id || "")
          : null;

      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: delegation,
        tool_name: toolName,
        sanitized_param_hash: paramHash,
        resource_id: resourceId || null,
        normalized_action: "READ",
        policy_id_version: rbacDecision.policyVersion,
        allow_deny: "ALLOW",
        decision_reason: `Scoped read executed (${paged.pagination.summary}).${
          scrubbed.redactedCount > 0 ? ` Scrubbed ${scrubbed.redactedCount} PII tokens.` : ""
        }${
          wrapped.injectionWarnings > 0
            ? ` Contained ${wrapped.injectionWarnings} prompt-injection attempt(s) inside nonce-tagged <data> boundaries.`
            : ""
        }`,
        execution_outcome: "SUCCESS",
        latency_ms: latencyMs,
        pii_redacted_count: scrubbed.redactedCount,
        records_impacted_count: paged.items.length,
      });

      return {
        httpStatus: 200,
        body: {
          jsonrpc: "2.0",
          id: rpc.id ?? null,
          result: {
            content: [{ type: "text", text: JSON.stringify(responsePayload) }],
            _meta: {
              execution_outcome: "SUCCESS",
              latency_ms: latencyMs,
              pii_redacted_count: scrubbed.redactedCount,
              prompt_injection_warnings: wrapped.injectionWarnings,
              policy_id_version: rbacDecision.policyVersion,
              delegation_mode: delegation.token_mode,
              pagination_summary: paged.pagination.summary,
              schema_sha256_verified: true,
              input_schema_validated: true,
            },
          },
        },
      };
    } catch (err) {
      if (err instanceof ServiceUnavailableException) {
        await this.audit.log({
          agent_client_id: principal.client_id,
          human_principal: principal.email,
          delegation_chain: delegation,
          tool_name: toolName,
          sanitized_param_hash: paramHash,
          resource_id: null,
          normalized_action: "DENY",
          policy_id_version: rbacDecision.policyVersion,
          allow_deny: "DENY",
          decision_reason: err.message,
          execution_outcome: "BLOCKED_PII",
          latency_ms: Date.now() - startMs,
        });
        return {
          httpStatus: 503,
          body: {
            jsonrpc: "2.0",
            id: rpc.id ?? null,
            error: {
              code: -32005,
              message: err.message,
              data: { error_code: "PII_SCRUBBER_UNAVAILABLE" },
            },
          },
        };
      }
      this.breaker.recordFailure(this.cfg.config.defaultTenantId, tool.downstream_system);
      const msg = err instanceof Error ? err.message : "Downstream read error";
      await this.audit.log({
        agent_client_id: principal.client_id,
        human_principal: principal.email,
        delegation_chain: delegation,
        tool_name: toolName,
        sanitized_param_hash: paramHash,
        resource_id: null,
        normalized_action: "READ",
        policy_id_version: rbacDecision.policyVersion,
        allow_deny: "ALLOW",
        decision_reason: msg,
        execution_outcome: "ERROR",
        latency_ms: Date.now() - startMs,
      });
      return this.rpcError(rpc.id, "CIRCUIT_BREAKER_OPEN", msg);
    }
  }
}
