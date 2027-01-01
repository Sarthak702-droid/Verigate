import {
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  Param,
  Post,
  UnauthorizedException,
} from "@nestjs/common";
import { constantTimeHexEqual } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";

/**
 * VPC-Internal Orchestration Bridge (/api/v1/internal/*).
 * Called strictly by containerized n8n execution workers after verifying
 * the two-man rule cryptographic approval signature.
 */
@Controller("api/v1/internal")
export class InternalBridgeController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
  ) {}

  private assertBridgeAuth(secretHeader?: string): void {
    const provided = secretHeader || "";
    if (!provided || !constantTimeHexEqual(provided, this.cfg.config.internalBridgeSecret)) {
      throw new UnauthorizedException("Invalid X-Internal-Bridge-Secret header.");
    }
  }

  @Get("hitl/:requestId/verify")
  verifyHitlForWorker(
    @Param("requestId") requestId: string,
    @Headers("x-internal-bridge-secret") secret?: string,
  ) {
    this.assertBridgeAuth(secret);
    const req = this.store.getHitlRequest(requestId);
    if (!req) {
      return { verified: false, reason: `Request ${requestId} not found.` };
    }
    const approved = req.status === "APPROVED" || req.status === "EXECUTED";
    return {
      verified: approved,
      request_id: req.request_id,
      status: req.status,
      tool_name: req.tool_name,
      requester_principal: req.requester_principal,
      approver_principal: req.approver_principal,
      payload_hmac_sha256: req.payload_hmac_sha256,
    };
  }

  @Post("n8n/execute")
  @HttpCode(200)
  confirmN8nExecution(
    @Headers("x-internal-bridge-secret") secret: string | undefined,
    @Body()
    body: {
      request_id: string;
      payload_hmac_sha256: string;
      workflow_run_id?: string;
    },
  ) {
    this.assertBridgeAuth(secret);
    const req = this.store.getHitlRequest(body.request_id);
    if (!req || !constantTimeHexEqual(req.payload_hmac_sha256, body.payload_hmac_sha256 || "")) {
      throw new UnauthorizedException("HITL cryptographic HMAC verification failed.");
    }
    return {
      ok: true,
      request_id: req.request_id,
      status: req.status,
      workflow_run_id: body.workflow_run_id || null,
      verified_at: new Date().toISOString(),
    };
  }
}
