import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  Param,
  Post,
  Query,
  Res,
} from "@nestjs/common";
import type { Response } from "express";
import { constantTimeHexEqual, hmacSha256Hex } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { DEMO_PERSONAS } from "../auth/jwks-verifier.service";
import { HitlStateMachineService } from "./hitl-state-machine";
import { SlackCardAdapter } from "./slack-card.adapter";
import { TeamsCardAdapter } from "./teams-card.adapter";

@Controller("api/v1/hitl")
export class ApprovalWebhookController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
    private readonly hitl: HitlStateMachineService,
    private readonly slack: SlackCardAdapter,
    private readonly teams: TeamsCardAdapter,
  ) {}

  @Get("requests")
  async listRequests(@Query("status") status?: string) {
    const rows = await this.store.listHitlRequestsFromDb(status?.toUpperCase());
    return {
      total: rows.length,
      requests: rows.map((r) => ({
        ...r,
        slack_block_kit_card: this.slack.buildBlockKitCard(r),
        teams_adaptive_card: this.teams.buildAdaptiveCard(r),
      })),
    };
  }

  @Post("requests/:requestId/decide")
  @HttpCode(200)
  async decideFromUi(
    @Param("requestId") requestId: string,
    @Body()
    body: {
      decision: "APPROVED" | "REJECTED";
      approver_persona?: string;
      approver_principal?: string;
      approver_groups?: string[];
      reason?: string;
    },
    @Res() res: Response,
  ) {
    let approverPrincipal = body.approver_principal || "";
    let approverGroups = body.approver_groups || [];

    if (body.approver_persona) {
      const persona = DEMO_PERSONAS.find((p) => p.id === body.approver_persona);
      if (persona) {
        approverPrincipal = persona.email;
        approverGroups = persona.groups;
      }
    }

    if (!approverPrincipal) {
      throw new BadRequestException("approver_persona or approver_principal is required.");
    }

    const result = await this.hitl.resolveRequest({
      requestId,
      decision: body.decision,
      approverPrincipal,
      approverGroups,
      reason: body.reason,
    });
    return res.status(result.httpStatus).json(result);
  }

  @Post("slack/interactive")
  @HttpCode(200)
  async handleSlackInteractive(
    @Headers("x-slack-request-timestamp") tsHeader: string,
    @Headers("x-slack-signature") sigHeader: string,
    @Body() body: Record<string, unknown>,
    @Res() res: Response,
  ) {
    const timestamp = Number(tsHeader);
    const nowSec = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(timestamp) || Math.abs(nowSec - timestamp) > 300) {
      return res.status(400).json({
        error: "REPLAY_WINDOW_EXCEEDED",
        message: "X-Slack-Request-Timestamp missing or older than 300s.",
      });
    }

    const rawBody = typeof body.payload === "string" ? body.payload : JSON.stringify(body);
    const expectedSig = `v0=${hmacSha256Hex(
      `v0:${tsHeader}:${rawBody}`,
      this.cfg.config.slackSigningSecret,
    )}`;

    if (!sigHeader || !constantTimeHexEqual(expectedSig, sigHeader)) {
      return res.status(401).json({
        error: "INVALID_SIGNATURE",
        message: "Slack HMAC-SHA256 signature verification failed.",
      });
    }

    const payload =
      typeof body.payload === "string"
        ? (JSON.parse(body.payload) as Record<string, unknown>)
        : body;
    const actions = (payload.actions as Array<{ value?: string }>) || [];
    const parsedAction = JSON.parse(actions[0]?.value || "{}") as {
      request_id: string;
      decision: "APPROVED" | "REJECTED";
      hmac: string;
    };
    const user = (payload.user as { email?: string; username?: string }) || {};
    const approverEmail = user.email || user.username || "slack-approver@company.com";

    const outcome = await this.hitl.resolveRequest({
      requestId: parsedAction.request_id,
      decision: parsedAction.decision,
      approverPrincipal: approverEmail,
      approverGroups: ["finance-managers", "ops-admins"],
      providedHmac: parsedAction.hmac,
    });
    return res.status(outcome.httpStatus).json(outcome);
  }

  @Post("teams/callback")
  @HttpCode(200)
  async handleTeamsCallback(
    @Headers("authorization") authHeader: string | undefined,
    @Body()
    body: {
      request_id: string;
      decision: "APPROVED" | "REJECTED";
      approver_principal: string;
      approver_groups?: string[];
      hmac?: string;
    },
    @Res() res: Response,
  ) {
    if (authHeader && authHeader.startsWith("HMAC ")) {
      const ok = this.teams.verifyCallbackSignature(JSON.stringify(body), authHeader);
      if (!ok) {
        return res.status(401).json({
          error: "INVALID_SIGNATURE",
          message: "Microsoft Teams HMAC callback verification failed.",
        });
      }
    }
    const outcome = await this.hitl.resolveRequest({
      requestId: body.request_id,
      decision: body.decision,
      approverPrincipal: body.approver_principal,
      approverGroups: body.approver_groups || ["finance-managers"],
      providedHmac: body.hmac,
    });
    return res.status(outcome.httpStatus).json(outcome);
  }
}
