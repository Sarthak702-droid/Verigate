import { Injectable, Logger } from "@nestjs/common";
import { randomInt, randomUUID } from "node:crypto";
import {
  canonicalizeJson,
  sha256Hex,
  type HitlApprovalRequest,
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
  executionResult?: Record<string, unknown>;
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
    // Generate memorable #REQ-XXXX ID
    let reqId = `REQ-${randomInt(1000, 9999)}`;
    if (this.store.getHitlRequest(reqId)) {
      reqId = `REQ-${randomInt(10000, 99999)}`;
    }

    const preview = await this.connector.buildDiffPreview(params.tool.tool_name, params.args);
    const createdAt = new Date().toISOString();
    const expiresAt = new Date(
      Date.now() + this.cfg.config.hitlApprovalTtlMinutes * 60_000,
    ).toISOString();
    const canonicalArgsHash = sha256Hex(canonicalizeJson(params.args));

    const payloadHmac = this.signer.signPayload({
      requestId: reqId,
      toolName: params.tool.tool_name,
      canonicalArgsHash,
      requesterPrincipal: params.principal.email,
      policyVersion: params.policyVersion,
      expiresAt,
    });

    const request: HitlApprovalRequest = {
      request_id: reqId,
      tenant_id: this.cfg.config.defaultTenantId,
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
      status: "PENDING",
      channel: "SLACK",
      channel_message_ts: null,
      approver_principal: null,
      decision_reason: null,
      required_approver_group: params.requiredApproverGroup,
      created_at: createdAt,
      expires_at: expiresAt,
      decided_at: null,
      executed_at: null,
    };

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
  }): Promise<DecisionOutcome> {
    const start = Date.now();
    const lockKey = `hitl:lock:${params.requestId}`;
    const lockToken = randomUUID();

    if (!this.store.acquireLock(lockKey, lockToken, 60)) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: "HITL_EXPIRED_OR_DECIDED",
        message: `Approval ${params.requestId} is currently being processed by another approver.`,
      };
    }

    try {
      const req = this.store.getHitlRequest(params.requestId);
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
          message: `Approval request ${params.requestId} already transitioned to terminal state ${req.status}.`,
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

      // Separation of Duties (SoD): requester can NEVER approve their own write action
      if (
        params.decision === "APPROVED" &&
        params.approverPrincipal.toLowerCase() === req.requester_principal.toLowerCase()
      ) {
        await this.audit.log({
          agent_client_id: "hitl-slack-callback",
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

      // Decrypt & re-verify HMAC-SHA256 payload integrity
      const decryptedArgs = this.signer.decryptArgs(req.args_encrypted_payload);
      const canonicalArgsHash = sha256Hex(canonicalizeJson(decryptedArgs));
      const hmacOk = this.signer.verifyPayload(
        {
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
              client_id: "slack-hitl-card",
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

      // Transition PENDING -> APPROVED -> EXECUTED (or FAILED)
      req.status = "APPROVED";
      await this.store.saveHitlRequest(req);

      let executionResult: Record<string, unknown>;
      try {
        // Optional n8n webhook dispatch for production workflows
        if (this.cfg.config.n8nHitlExecuteWebhookUrl) {
          void fetch(this.cfg.config.n8nHitlExecuteWebhookUrl, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Internal-Bridge-Secret": this.cfg.config.internalBridgeSecret,
            },
            body: JSON.stringify({
              request_id: req.request_id,
              tool_name: req.tool_name,
              payload_hmac_sha256: req.payload_hmac_sha256,
              approver_principal: params.approverPrincipal,
            }),
            signal: AbortSignal.timeout(2500),
          }).catch(() => {});
        }

        executionResult = await this.connector.executeApprovedWrite(
          req.tool_name,
          decryptedArgs,
          `hitl:${req.request_id}:${req.payload_hmac_sha256.slice(0, 12)}`,
        );
        req.status = "EXECUTED";
        req.executed_at = new Date().toISOString();
        await this.store.saveHitlRequest(req);
      } catch (err) {
        req.status = "FAILED";
        req.decision_reason = `Downstream write failed: ${err instanceof Error ? err.message : err}`;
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
          token_mode: "OBO_RFC8693",
          delegated_scope: `hitl_approved_by:${params.approverPrincipal}`,
          request_id: randomUUID(),
        },
        tool_name: req.tool_name,
        sanitized_param_hash: canonicalArgsHash,
        resource_id: req.resource_id,
        normalized_action: "EXECUTE_WRITE",
        policy_id_version: req.policy_id_version,
        allow_deny: "ALLOW",
        decision_reason: `HITL ${req.request_id} cryptographically approved by ${params.approverPrincipal} and executed.`,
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
      this.store.releaseLock(lockKey, lockToken);
    }
  }
}
