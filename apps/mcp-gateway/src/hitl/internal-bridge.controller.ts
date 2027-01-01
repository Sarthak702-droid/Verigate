import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  Param,
  Post,
  Res,
  UnauthorizedException,
} from "@nestjs/common";
import type { Response } from "express";
import { constantTimeHexEqual } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { HitlStateMachineService } from "./hitl-state-machine";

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
    private readonly hitl: HitlStateMachineService,
  ) {}

  private assertBridgeAuth(secretHeader?: string): void {
    const provided = secretHeader || "";
    if (!provided || !constantTimeHexEqual(provided, this.cfg.config.internalBridgeSecret)) {
      throw new UnauthorizedException("Invalid X-Internal-Bridge-Secret header.");
    }
  }

  @Get("hitl/:requestId/verify")
  async verifyHitlForWorker(
    @Param("requestId") requestId: string,
    @Headers("x-internal-bridge-secret") secret?: string,
  ) {
    this.assertBridgeAuth(secret);
    const req = await this.store.getHitlRequestFromDb(requestId);
    if (!req) {
      return { verified: false, reason: `Request ${requestId} not found.` };
    }
    const approved =
      req.status === "APPROVED" || req.status === "EXECUTING" || req.status === "EXECUTED";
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
  async confirmN8nExecution(
    @Headers("x-internal-bridge-secret") secret: string | undefined,
    @Body()
    body: {
      request_id: string;
      payload_hmac_sha256: string;
      workflow_run_id?: string;
      outcome?: "EXECUTED" | "FAILED";
      execution_result?: Record<string, unknown>;
      error_message?: string;
    },
    @Res() res: Response,
  ) {
    this.assertBridgeAuth(secret);

    if (!body?.request_id || !body?.payload_hmac_sha256) {
      throw new BadRequestException("request_id and payload_hmac_sha256 are required.");
    }

    const outcome = body.outcome ?? "EXECUTED";
    if (outcome !== "EXECUTED" && outcome !== "FAILED") {
      throw new BadRequestException("outcome must be either 'EXECUTED' or 'FAILED'.");
    }

    const result = await this.hitl.completeN8nExecution({
      requestId: body.request_id,
      payloadHmacSha256: body.payload_hmac_sha256,
      workflowRunId: body.workflow_run_id,
      outcome,
      executionResult: body.execution_result,
      errorMessage: body.error_message,
    });

    return res.status(result.httpStatus).json(result);
  }
}
