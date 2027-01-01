import { Injectable, Logger } from "@nestjs/common";
import { randomBytes, randomUUID } from "node:crypto";
import {
  buildHitlCanonicalPayload,
  canonicalizeJson,
  constantTimeHexEqual,
  sha256Hex,
  type HitlApprovalRequest,
  type HitlOutboxPayload,
  type HitlOutboxRow,
  type ToolManifestEntry,
} from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { DemoCrmErpConnector } from "../connectors/demo-crm-erp.connector";
import { TwelveFieldLoggerService } from "../audit/twelve-field-logger.service";
import { OboDelegationService } from "../auth/obo-delegation.service";
import type { AuthenticatedPrincipal } from "../auth/jwks-verifier.service";
import { HmacSignerService } from "./hmac-signer.service";
import { SlackCardAdapter } from "./slack-card.adapter";

export interface DecisionOutcome {
  ok: boolean;
  httpStatus: number;
  errorCode?: string;
  message: string;
  request?: HitlApprovalRequest;
  outboxId?: string;
  executionResult?: Record<string, unknown>;
}

export interface N8nExecutionCallbackOutcome {
  ok: boolean;
  httpStatus: number;
  idempotent?: boolean;
  errorCode?: string;
  message?: string;
  request_id: string;
  status: string;
  workflow_run_id: string | null;
  executed_at?: string | null;
  execution_result?: Record<string, unknown>;
  verified_at: string;
}

@Injectable()
export class HitlStateMachineService {
  private readonly logger = new Logger(HitlStateMachineService.name);
  private readonly listeners = new Set<(req: HitlApprovalRequest) => void>();

  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
    private readonly signer: HmacSignerService,
    private readonly slack: SlackCardAdapter,
    private readonly connector: DemoCrmErpConnector,
    private readonly audit: TwelveFieldLoggerService,
    private readonly obo: OboDelegationService,
  ) {}

  onResolution(cb: (req: HitlApprovalRequest) => void): () => void {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }

  private emitResolution(req: HitlApprovalRequest): void {
    for (const cb of this.listeners) {
      try {
        cb(req);
      } catch {
        // Ignore disconnected listeners
      }
    }
  }

  private generateRequestId(): string {
    const day = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const suffix = randomBytes(4).toString("hex").toUpperCase();
    return `REQ-${day}-${suffix}`;
  }

  async proposeWrite(params: {
    principal: AuthenticatedPrincipal;
    tool: ToolManifestEntry;
    args: Record<string, unknown>;
    requestId: string;
    sanitizedArgs: Record<string, unknown>;
    policyVersion: string;
    requiredApproverGroup: string;
  }): Promise<{
    request: HitlApprovalRequest;
    slackCard: Record<string, unknown>;
    deliveredExternally: boolean;
  }> {
    const reqId = this.generateRequestId();
    const tenantId = this.cfg.config.defaultTenantId;
    const hmacKeyId = "k1";

    const preview = await this.connector.buildDiffPreview(params.tool.tool_name, params.args);
    const createdAt = new Date().toISOString();
    const expiresAt = new Date(
      Date.now() + this.cfg.config.hitlApprovalTtlMinutes * 60_000,
    ).toISOString();
    const canonicalArgsHash = sha256Hex(canonicalizeJson(params.args));

    const payloadHmac = this.signer.signPayload({
      tenantId,
      keyId: hmacKeyId,
      requestId: reqId,
      toolName: params.tool.tool_name,
      canonicalArgsHash,
      requesterPrincipal: params.principal.email,
      policyVersion: params.policyVersion,
      expiresAt,
    });

    const request: HitlApprovalRequest = {
      request_id: reqId,
      tenant_id: tenantId,
      idempotency_key: null,
      requester_principal: params.principal.email,
      agent_client_id: params.principal.client_id,
      tool_name: params.tool.tool_name,
      resource_id: preview.resourceId,
      policy_id_version: params.policyVersion,
      args_sanitized_json: params.sanitizedArgs,
      args_encrypted_payload: this.signer.encryptArgs(params.args),
      diff_preview_json: preview.diff,
      blast_radius_summary: preview.blastRadius,
      payload_hmac_sha256: payloadHmac,
      hmac_key_id: hmacKeyId,
      expected_etag: sha256Hex(canonicalizeJson(preview.diff)),
      status: "PENDING",
      channel: "SLACK",
      channel_message_ts: null,
      approver_principal: null,
      decision_reason: null,
      execution_attempts: 0,
      last_error: null,
      required_approver_group: params.requiredApproverGroup,
      created_at: createdAt,
      expires_at: expiresAt,
      decided_at: null,
      executed_at: null,
    };

    // Persist BEFORE dispatching external Slack/Teams card to prevent orphaned cards & 404 click races
    await this.store.saveHitlRequest(request);

    const dispatched = await this.slack.dispatchCard(request);
    request.channel_message_ts = dispatched.ts;
    await this.store.saveHitlRequest(request);
    this.emitResolution(request);

    return {
      request,
      slackCard: dispatched.card,
      deliveredExternally: dispatched.deliveredExternally,
    };
  }

  async resolveRequest(params: {
    requestId: string;
    decision: "APPROVED" | "REJECTED";
    approverPrincipal: string;
    approverGroups: string[];
    reason?: string;
    providedHmac?: string;
    requireProvidedHmac?: boolean;
  }): Promise<DecisionOutcome> {
    const start = Date.now();
    const lockKey = `hitl:lock:${params.requestId}`;
    const lockToken = randomUUID();

    if (!(await this.store.acquireLockAsync(lockKey, lockToken, 120))) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: "HITL_EXPIRED_OR_DECIDED",
        message: `Approval ${params.requestId} is currently being processed by another approver.`,
      };
    }

    try {
      const req = await this.store.getHitlRequestFromDb(params.requestId);
      if (!req) {
        return {
          ok: false,
          httpStatus: 404,
          errorCode: "HITL_EXPIRED_OR_DECIDED",
          message: `Approval request ${params.requestId} not found.`,
        };
      }

      if (req.status !== "PENDING") {
        return {
          ok: false,
          httpStatus: 409,
          errorCode: "HITL_EXPIRED_OR_DECIDED",
          message: `Approval request ${params.requestId} already transitioned to state ${req.status}.`,
          request: req,
        };
      }

      if (Date.now() > Date.parse(req.expires_at)) {
        req.status = "EXPIRED";
        req.decided_at = new Date().toISOString();
        req.decision_reason = "Approval TTL expired prior to decision.";
        await this.store.saveHitlRequest(req);
        this.emitResolution(req);
        return {
          ok: false,
          httpStatus: 409,
          errorCode: "HITL_EXPIRED_OR_DECIDED",
          message: `Approval request ${params.requestId} expired at ${req.expires_at}.`,
          request: req,
        };
      }

      if (params.requireProvidedHmac && !params.providedHmac) {
        return {
          ok: false,
          httpStatus: 401,
          errorCode: "INVALID_SIGNATURE",
          message: `Missing payload HMAC signature for ${params.requestId}.`,
        };
      }

      // Separation of Duties (SoD): requester can NEVER approve their own write action
      if (
        params.decision === "APPROVED" &&
        params.approverPrincipal.trim().toLowerCase() ===
          req.requester_principal.trim().toLowerCase()
      ) {
        await this.audit.log({
          agent_client_id: "hitl-callback",
          human_principal: params.approverPrincipal,
          delegation_chain: {
            idp_provider: this.cfg.config.idpProvider,
            issuer: this.cfg.config.oauthIssuer,
            subject: params.approverPrincipal,
            email: params.approverPrincipal,
            groups: params.approverGroups,
            token_mode: "OBO_RFC8693",
            delegated_scope: "hitl:decide",
            request_id: randomUUID(),
          },
          tool_name: req.tool_name,
          sanitized_param_hash: sha256Hex(canonicalizeJson(req.args_sanitized_json)),
          resource_id: req.resource_id,
          normalized_action: "DENY",
          policy_id_version: req.policy_id_version,
          allow_deny: "DENY",
          decision_reason: `Separation of Duties violation: ${params.approverPrincipal} attempted to self-approve ${req.request_id}.`,
          execution_outcome: "BLOCKED_RBAC",
          latency_ms: Date.now() - start,
        });
        return {
          ok: false,
          httpStatus: 403,
          errorCode: "SOD_VIOLATION",
          message: `Separation of Duties violation: requester '${req.requester_principal}' cannot self-approve their own mutating action.`,
          request: req,
        };
      }

      // Machine-to-machine service accounts (svc:*) can NEVER approve HITL write gates
      if (
        params.decision === "APPROVED" &&
        params.approverPrincipal.trim().toLowerCase().startsWith("svc:")
      ) {
        return {
          ok: false,
          httpStatus: 403,
          errorCode: "FORBIDDEN_RBAC",
          message: `Service account '${params.approverPrincipal}' is prohibited from approving HITL write requests.`,
          request: req,
        };
      }

      // Verify approver group membership when approving
      if (
        params.decision === "APPROVED" &&
        req.required_approver_group &&
        !params.approverGroups.includes(req.required_approver_group) &&
        !params.approverGroups.includes("ops-admins")
      ) {
        return {
          ok: false,
          httpStatus: 403,
          errorCode: "FORBIDDEN_RBAC",
          message: `Approver '${params.approverPrincipal}' lacks required group '${req.required_approver_group}'.`,
          request: req,
        };
      }

      // Decrypt & re-verify canonical JSON HMAC-SHA256 payload integrity
      const decryptedArgs = this.signer.decryptArgs(req.args_encrypted_payload);
      const canonicalArgsHash = sha256Hex(canonicalizeJson(decryptedArgs));
      const keyId = req.hmac_key_id || "k1";
      const hmacOk = this.signer.verifyPayload(
        {
          tenantId: req.tenant_id,
          keyId,
          requestId: req.request_id,
          toolName: req.tool_name,
          canonicalArgsHash,
          requesterPrincipal: req.requester_principal,
          policyVersion: req.policy_id_version,
          expiresAt: req.expires_at,
        },
        params.providedHmac || req.payload_hmac_sha256,
      );

      if (!hmacOk) {
        return {
          ok: false,
          httpStatus: 401,
          errorCode: "INVALID_SIGNATURE",
          message: `HMAC-SHA256 integrity verification failed for ${req.request_id}.`,
        };
      }

      req.approver_principal = params.approverPrincipal;
      req.decided_at = new Date().toISOString();
      req.decision_reason =
        params.reason ||
        (params.decision === "APPROVED"
          ? `Cryptographically approved by ${params.approverPrincipal}`
          : `Rejected by ${params.approverPrincipal}`);

      if (params.decision === "REJECTED") {
        req.status = "REJECTED";
        await this.store.saveHitlRequest(req);
        await this.audit.log({
          agent_client_id: req.agent_client_id,
          human_principal: params.approverPrincipal,
          delegation_chain: this.obo.buildDelegationChain(
            {
              sub: params.approverPrincipal,
              email: params.approverPrincipal,
              name: params.approverPrincipal,
              groups: params.approverGroups,
              client_id: "hitl-callback-card",
              scope: "hitl:reject",
              iss: this.cfg.config.oauthIssuer,
              aud: this.cfg.config.oauthAudience,
              jti: randomUUID(),
              idp_provider: this.cfg.config.idpProvider,
              exp: Math.floor(Date.now() / 1000) + 60,
              nbf: Math.floor(Date.now() / 1000),
            },
            "mock_erp",
            randomUUID(),
          ),
          tool_name: req.tool_name,
          sanitized_param_hash: canonicalArgsHash,
          resource_id: req.resource_id,
          normalized_action: "DENY",
          policy_id_version: req.policy_id_version,
          allow_deny: "DENY",
          decision_reason: `HITL ${req.request_id} rejected by ${params.approverPrincipal}: ${req.decision_reason}`,
          execution_outcome: "BLOCKED_RBAC",
          latency_ms: Date.now() - start,
        });
        this.emitResolution(req);
        return {
          ok: true,
          httpStatus: 200,
          message: `Request ${req.request_id} rejected; no downstream write executed.`,
          request: req,
        };
      }

      const idempotencyKey = `hitl:${req.request_id}:${req.payload_hmac_sha256.slice(0, 12)}`;
      req.idempotency_key = idempotencyKey;

      // Single-writer execution contract:
      // - HITL_EXECUTION_MODE=n8n -> persist EXECUTING + hitl_outbox(PENDING) in ONE DB transaction.
      //   Never call connector.executeApprovedWrite() here; n8n executes ERP write & calls back
      //   POST /api/v1/internal/n8n/execute to transition EXECUTING -> EXECUTED | FAILED.
      if (this.cfg.config.hitlExecutionMode === "n8n") {
        if (!this.cfg.config.n8nHitlExecuteWebhookUrl) {
          return {
            ok: false,
            httpStatus: 500,
            errorCode: "HITL_MISCONFIGURED",
            message:
              "HITL_EXECUTION_MODE=n8n requires N8N_HITL_EXECUTE_WEBHOOK_URL to be configured.",
          };
        }

        const canonicalPayload = buildHitlCanonicalPayload({
          tenantId: req.tenant_id,
          keyId,
          requestId: req.request_id,
          toolName: req.tool_name,
          canonicalArgsHash,
          requesterPrincipal: req.requester_principal,
          policyVersion: req.policy_id_version,
          expiresAt: req.expires_at,
        });

        const outboxPayload: HitlOutboxPayload = {
          request_id: req.request_id,
          tenant_id: req.tenant_id,
          key_id: keyId,
          tool_name: req.tool_name,
          policy_version: req.policy_id_version,
          requester_principal: req.requester_principal,
          approver_principal: params.approverPrincipal,
          expires_at: req.expires_at,
          args: decryptedArgs,
          canonical_args_hash: canonicalArgsHash,
          canonical_payload: canonicalPayload,
          payload_hmac_sha256: req.payload_hmac_sha256,
          idempotency_key: idempotencyKey,
        };

        const nowIso = new Date().toISOString();
        const outboxRow: HitlOutboxRow = {
          outbox_id: randomUUID(),
          tenant_id: req.tenant_id,
          request_id: req.request_id,
          payload_json: outboxPayload,
          status: "PENDING",
          attempts: 0,
          next_attempt_at: nowIso,
          created_at: nowIso,
        };

        req.status = "EXECUTING";
        req.execution_attempts = 0;
        req.last_error = null;

        await this.store.transitionHitlToExecutingAndEnqueueOutbox(req, outboxRow);
        this.emitResolution(req);
        this.logger.log(
          `HITL ${req.request_id} APPROVED by ${params.approverPrincipal} & queued in hitl_outbox (${outboxRow.outbox_id}) for n8n execution.`,
        );

        return {
          ok: true,
          httpStatus: 202,
          errorCode: "EXECUTION_QUEUED",
          message: `Request ${req.request_id} approved by ${params.approverPrincipal} and queued in hitl_outbox for single-writer n8n execution.`,
          request: { ...req },
          outboxId: outboxRow.outbox_id,
        };
      }

      // Standalone/demo mode: HITL_EXECUTION_MODE=in_process
      req.status = "APPROVED";
      await this.store.saveHitlRequest(req);
      req.status = "EXECUTING";
      await this.store.saveHitlRequest(req);

      let executionResult: Record<string, unknown>;
      try {
        executionResult = await this.connector.executeApprovedWrite(
          req.tool_name,
          decryptedArgs,
          idempotencyKey,
        );
        req.status = "EXECUTED";
        req.executed_at = new Date().toISOString();
        req.last_error = null;
        await this.store.saveHitlRequest(req);
      } catch (err) {
        req.status = "FAILED";
        req.last_error = err instanceof Error ? err.message : String(err);
        req.decision_reason = `Downstream write failed: ${req.last_error}`;
        await this.store.saveHitlRequest(req);
        this.emitResolution(req);
        return {
          ok: false,
          httpStatus: 500,
          message: req.decision_reason,
          request: req,
        };
      }

      await this.audit.log({
        agent_client_id: req.agent_client_id,
        human_principal: req.requester_principal,
        delegation_chain: {
          idp_provider: this.cfg.config.idpProvider,
          issuer: this.cfg.config.oauthIssuer,
          subject: req.requester_principal,
          email: req.requester_principal,
          groups: params.approverGroups,
          token_mode: req.requester_principal.startsWith("svc:") ? "SCOPED_GROUP_SERVICE_ACCOUNT" : "OBO_RFC8693",
            delegated_scope: `hitl_approved_by:${params.approverPrincipal}`,
          request_id: randomUUID(),
        },
        tool_name: req.tool_name,
        sanitized_param_hash: canonicalArgsHash,
        resource_id: req.resource_id,
        normalized_action: "EXECUTE_WRITE",
        policy_id_version: req.policy_id_version,
        allow_deny: "ALLOW",
        decision_reason: `HITL ${req.request_id} approved by ${params.approverPrincipal} (requester: ${req.requester_principal}) and executed.`,
        execution_outcome: "SUCCESS",
        latency_ms: Date.now() - start,
        records_impacted_count: 1,
      });

      this.emitResolution(req);
      this.logger.log(
        `HITL ${req.request_id} APPROVED by ${params.approverPrincipal} & EXECUTED on ${req.tool_name}.`,
      );
      return {
        ok: true,
        httpStatus: 200,
        message: `Request ${req.request_id} approved by ${params.approverPrincipal} and executed successfully.`,
        request: req,
        executionResult,
      };
    } finally {
      await this.store.releaseLockAsync(lockKey, lockToken);
    }
  }

  /**
   * Authoritative completion callback from n8n executor (POST /api/v1/internal/n8n/execute).
   * Verifies payload HMAC, transitions EXECUTING -> EXECUTED | FAILED idempotently,
   * emits SSE hitl_update, and records the 12-field EXECUTE_WRITE audit event once.
   */
  async completeN8nExecution(params: {
    requestId: string;
    payloadHmacSha256: string;
    workflowRunId?: string | null;
    outcome: "EXECUTED" | "FAILED";
    executionResult?: Record<string, unknown>;
    errorMessage?: string;
  }): Promise<N8nExecutionCallbackOutcome> {
    const verifiedAt = new Date().toISOString();
    const lockKey = `hitl:lock:${params.requestId}`;
    const lockToken = randomUUID();

    if (!(await this.store.acquireLockAsync(lockKey, lockToken, 60))) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: "HITL_LOCK_BUSY",
        message: `Approval ${params.requestId} is currently being updated; retry callback.`,
        request_id: params.requestId,
        status: "EXECUTING",
        workflow_run_id: params.workflowRunId || null,
        verified_at: verifiedAt,
      };
    }

    try {
      const req = await this.store.getHitlRequestFromDb(params.requestId);
      if (
        !req ||
        !params.payloadHmacSha256 ||
        !constantTimeHexEqual(req.payload_hmac_sha256, params.payloadHmacSha256)
      ) {
        return {
          ok: false,
          httpStatus: 401,
          errorCode: "INVALID_SIGNATURE",
          message: "HITL cryptographic HMAC verification failed.",
          request_id: params.requestId,
          status: req?.status || "UNKNOWN",
          workflow_run_id: params.workflowRunId || null,
          verified_at: verifiedAt,
        };
      }

      // Idempotent replay handling: already EXECUTED (or already FAILED with FAILED callback)
      if (req.status === "EXECUTED") {
        return {
          ok: true,
          httpStatus: 200,
          idempotent: true,
          request_id: req.request_id,
          status: req.status,
          workflow_run_id: params.workflowRunId || null,
          executed_at: req.executed_at,
          verified_at: verifiedAt,
        };
      }
      if (req.status === "FAILED" && params.outcome === "FAILED") {
        return {
          ok: true,
          httpStatus: 200,
          idempotent: true,
          request_id: req.request_id,
          status: req.status,
          workflow_run_id: params.workflowRunId || null,
          executed_at: req.executed_at,
          verified_at: verifiedAt,
        };
      }

      if (req.status !== "EXECUTING") {
        return {
          ok: false,
          httpStatus: 409,
          errorCode: "HITL_INVALID_STATE",
          message: `Cannot transition HITL request ${req.request_id} from ${req.status} to ${params.outcome}.`,
          request_id: req.request_id,
          status: req.status,
          workflow_run_id: params.workflowRunId || null,
          executed_at: req.executed_at,
          verified_at: verifiedAt,
        };
      }

      let canonicalArgsHash: string;
      try {
        const decryptedArgs = this.signer.decryptArgs(req.args_encrypted_payload);
        canonicalArgsHash = sha256Hex(canonicalizeJson(decryptedArgs));
      } catch {
        canonicalArgsHash = sha256Hex(canonicalizeJson(req.args_sanitized_json));
      }

      const runTag = params.workflowRunId ? ` (n8n run ${params.workflowRunId})` : "";
      const latencyMs = req.decided_at ? Math.max(0, Date.now() - Date.parse(req.decided_at)) : 0;

      if (params.outcome === "EXECUTED") {
        req.status = "EXECUTED";
        req.executed_at = verifiedAt;
        req.last_error = null;
        if (params.workflowRunId) {
          req.decision_reason = `${req.decision_reason || "Approved"} | Executed via n8n run ${params.workflowRunId}`;
        }
        await this.store.saveHitlRequest(req);

        await this.audit.log({
          agent_client_id: req.agent_client_id,
          human_principal: req.requester_principal,
          delegation_chain: {
            idp_provider: this.cfg.config.idpProvider,
            issuer: this.cfg.config.oauthIssuer,
            subject: req.requester_principal,
            email: req.requester_principal,
            groups: req.required_approver_group ? [req.required_approver_group] : [],
            token_mode: req.requester_principal.startsWith("svc:") ? "SCOPED_GROUP_SERVICE_ACCOUNT" : "OBO_RFC8693",
            delegated_scope: `hitl_approved_by:${req.approver_principal || "unknown"}`,
            request_id: params.workflowRunId || randomUUID(),
          },
          tool_name: req.tool_name,
          sanitized_param_hash: canonicalArgsHash,
          resource_id: req.resource_id,
          normalized_action: "EXECUTE_WRITE",
          policy_id_version: req.policy_id_version,
          allow_deny: "ALLOW",
          decision_reason: `HITL ${req.request_id} executed via n8n${runTag} after approval by ${req.approver_principal || "unknown"}.`,
          execution_outcome: "SUCCESS",
          latency_ms: latencyMs,
          records_impacted_count: 1,
        });

        this.emitResolution(req);
        this.logger.log(
          `HITL ${req.request_id} EXECUTED callback received from n8n${runTag} on ${req.tool_name}.`,
        );

        return {
          ok: true,
          httpStatus: 200,
          request_id: req.request_id,
          status: req.status,
          workflow_run_id: params.workflowRunId || null,
          executed_at: req.executed_at,
          ...(params.executionResult ? { execution_result: params.executionResult } : {}),
          verified_at: verifiedAt,
        };
      }

      // outcome === "FAILED"
      const errMsg = params.errorMessage || "n8n executor reported failure";
      req.status = "FAILED";
      req.last_error = errMsg;
      req.decision_reason = `HITL ${req.request_id} n8n execution failed${runTag}: ${errMsg}`;
      await this.store.saveHitlRequest(req);

      await this.audit.log({
        agent_client_id: req.agent_client_id,
        human_principal: req.requester_principal,
        delegation_chain: {
          idp_provider: this.cfg.config.idpProvider,
          issuer: this.cfg.config.oauthIssuer,
          subject: req.requester_principal,
          email: req.requester_principal,
          groups: req.required_approver_group ? [req.required_approver_group] : [],
          token_mode: req.requester_principal.startsWith("svc:") ? "SCOPED_GROUP_SERVICE_ACCOUNT" : "OBO_RFC8693",
            delegated_scope: `hitl_approved_by:${req.approver_principal || "unknown"}`,
          request_id: params.workflowRunId || randomUUID(),
        },
        tool_name: req.tool_name,
        sanitized_param_hash: canonicalArgsHash,
        resource_id: req.resource_id,
        normalized_action: "EXECUTE_WRITE",
        policy_id_version: req.policy_id_version,
        allow_deny: "ALLOW",
        decision_reason: req.decision_reason,
        execution_outcome: "ERROR",
        latency_ms: latencyMs,
        records_impacted_count: 0,
      });

      this.emitResolution(req);
      this.logger.warn(
        `HITL ${req.request_id} FAILED callback received from n8n${runTag}: ${errMsg}`,
      );

      return {
        ok: true,
        httpStatus: 200,
        request_id: req.request_id,
        status: req.status,
        workflow_run_id: params.workflowRunId || null,
        executed_at: req.executed_at,
        verified_at: verifiedAt,
      };
    } finally {
      await this.store.releaseLockAsync(lockKey, lockToken);
    }
  }

  /**
   * Called by HitlOutboxDispatcherService when an outbox row exhausts max attempts
   * and transitions to DEAD_LETTER (marking the HITL request FAILED).
   */
  async notifyOutboxDeadLetter(req: HitlApprovalRequest, errorMessage: string): Promise<void> {
    let canonicalArgsHash: string;
    try {
      const decryptedArgs = this.signer.decryptArgs(req.args_encrypted_payload);
      canonicalArgsHash = sha256Hex(canonicalizeJson(decryptedArgs));
    } catch {
      canonicalArgsHash = sha256Hex(canonicalizeJson(req.args_sanitized_json));
    }

    await this.audit.log({
      agent_client_id: req.agent_client_id,
      human_principal: req.requester_principal,
      delegation_chain: {
        idp_provider: this.cfg.config.idpProvider,
        issuer: this.cfg.config.oauthIssuer,
        subject: req.requester_principal,
        email: req.requester_principal,
        groups: req.required_approver_group ? [req.required_approver_group] : [],
        token_mode: req.requester_principal.startsWith("svc:") ? "SCOPED_GROUP_SERVICE_ACCOUNT" : "OBO_RFC8693",
            delegated_scope: `hitl_approved_by:${req.approver_principal || "unknown"}`,
        request_id: randomUUID(),
      },
      tool_name: req.tool_name,
      sanitized_param_hash: canonicalArgsHash,
      resource_id: req.resource_id,
      normalized_action: "EXECUTE_WRITE",
      policy_id_version: req.policy_id_version,
      allow_deny: "ALLOW",
      decision_reason:
        req.decision_reason || `HITL ${req.request_id} outbox moved to DEAD_LETTER: ${errorMessage}`,
      execution_outcome: "ERROR",
      latency_ms: req.decided_at ? Math.max(0, Date.now() - Date.parse(req.decided_at)) : 0,
      records_impacted_count: 0,
    });

    this.emitResolution(req);
    this.logger.error(
      `HITL ${req.request_id} outbox DEAD_LETTER after exhausting retries: ${errorMessage}`,
    );
  }
}
