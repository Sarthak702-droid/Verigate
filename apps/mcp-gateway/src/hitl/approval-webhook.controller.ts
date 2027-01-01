import {
  BadRequestException,
  Body,
  Controller,
  ForbiddenException,
  Get,
  Headers,
  HttpCode,
  Param,
  Post,
  Query,
  Req,
  Res,
} from "@nestjs/common";
import type { Request, Response } from "express";
import { constantTimeHexEqual, hmacSha256Hex, sha256Hex } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { DEMO_PERSONAS } from "../auth/jwks-verifier.service";
import { HitlStateMachineService } from "./hitl-state-machine";
import { SlackCardAdapter } from "./slack-card.adapter";
import { TeamsCardAdapter } from "./teams-card.adapter";

@Controller("api/v1/hitl")
export class ApprovalWebhookController {
  // Replay-signature cache within the 300s timestamp window (back with Valkey SET NX EX in multi-replica prod)
  private readonly seenWebhookSigs = new Map<string, number>();

  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
    private readonly hitl: HitlStateMachineService,
    private readonly slack: SlackCardAdapter,
    private readonly teams: TeamsCardAdapter,
  ) {}

  private checkAndRecordReplay(sigHash: string, nowSec: number): boolean {
    for (const [k, exp] of this.seenWebhookSigs.entries()) {
      if (exp <= nowSec) this.seenWebhookSigs.delete(k);
    }
    if (this.seenWebhookSigs.has(sigHash)) {
      return false; // Replay detected within 300s window
    }
    this.seenWebhookSigs.set(sigHash, nowSec + 305);
    return true;
  }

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
    @Headers("x-internal-bridge-secret") bridgeSecret: string | undefined,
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
    const isProd = process.env.NODE_ENV === "production";
    const allowSim = process.env.ALLOW_UI_DECIDE_SIMULATOR === "true";
    const validInternal =
      Boolean(bridgeSecret) &&
      constantTimeHexEqual(bridgeSecret || "", this.cfg.config.internalBridgeSecret);
    if (isProd && !allowSim && !validInternal) {
      throw new ForbiddenException(
        "Unauthenticated UI decision simulator is disabled in production. Use signed Slack/Teams callbacks or internal bridge auth.",
      );
    }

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
    @Req() req: Request & { rawBody?: Buffer },
    @Body() body: Record<string, unknown>,
    @Res() res: Response,
  ) {
    const timestamp = Number(tsHeader);
    const nowSec = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(timestamp) || Math.abs(nowSec - timestamp) > 300) {
      return res.status(400).json({
        error: "REPLAY_WINDOW_EXCEEDED",
        message: "X-Slack-Request-Timestamp missing or outside +/-300s window.",
      });
    }

    const rawBody = req.rawBody
      ? req.rawBody.toString("utf8")
      : typeof body.payload === "string"
        ? body.payload
        : JSON.stringify(body);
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

    if (!this.checkAndRecordReplay(sha256Hex(`slack:${sigHeader}`), nowSec)) {
      return res.status(409).json({
        error: "REPLAY_DETECTED",
        message: "Duplicate Slack interactive callback signature detected.",
      });
    }

    let payload: Record<string, unknown>;
    try {
      payload =
        typeof body.payload === "string"
          ? (JSON.parse(body.payload) as Record<string, unknown>)
          : body;
    } catch {
      return res.status(400).json({
        error: "INVALID_PAYLOAD",
        message: "Malformed Slack payload JSON.",
      });
    }
    const actions = Array.isArray(payload.actions)
      ? (payload.actions as Array<{ value?: string }>)
      : [];
    let parsedAction: {
      request_id?: string;
      decision?: "APPROVED" | "REJECTED";
      hmac?: string;
    };
    try {
      parsedAction = JSON.parse(actions[0]?.value || "{}");
    } catch {
      return res.status(400).json({
        error: "INVALID_PAYLOAD",
        message: "Malformed Slack action value JSON.",
      });
    }
    if (
      !parsedAction.request_id ||
      (parsedAction.decision !== "APPROVED" && parsedAction.decision !== "REJECTED")
    ) {
      return res.status(400).json({
        error: "INVALID_PAYLOAD",
        message: "Slack action value must include request_id and decision (APPROVED|REJECTED).",
      });
    }
    const user = (payload.user as { id?: string; email?: string; username?: string }) || {};
    const approverEmail = user.email || user.username || user.id || "unknown-slack-user";

    // Do NOT grant hardcoded admin groups — resolve from trusted allowlist / directory mapping
    const trustedIds = (process.env.SLACK_TRUSTED_APPROVER_IDS || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const isTrustedApprover =
      (user.id && trustedIds.includes(user.id.toLowerCase())) ||
      trustedIds.includes(approverEmail.toLowerCase());
    const approverGroups = isTrustedApprover ? ["finance-managers", "ops-admins"] : [];

    const outcome = await this.hitl.resolveRequest({
      requestId: parsedAction.request_id,
      decision: parsedAction.decision,
      approverPrincipal: approverEmail,
      approverGroups,
      providedHmac: parsedAction.hmac,
      requireProvidedHmac: true,
    });
    return res.status(outcome.httpStatus).json(outcome);
  }

  /**
   * Microsoft Teams Adaptive Card callback.
   * Requires valid Authorization: HMAC <hex> header on ALL requests (no optional bypass).
   */
  @Post("teams/callback")
  @HttpCode(200)
  async handleTeamsCallback(
    @Headers("authorization") authHeader: string | undefined,
    @Req() req: Request & { rawBody?: Buffer },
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
    if (!authHeader || !/^HMAC\s+/i.test(authHeader)) {
      return res.status(401).json({
        error: "MISSING_SIGNATURE",
        message: "Microsoft Teams callback requires Authorization: HMAC <signature>.",
      });
    }
    const rawBody = req.rawBody ? req.rawBody.toString("utf8") : JSON.stringify(body);
    const ok = this.teams.verifyCallbackSignature(rawBody, authHeader);
    if (!ok) {
      return res.status(401).json({
        error: "INVALID_SIGNATURE",
        message: "Microsoft Teams HMAC callback verification failed.",
      });
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (!this.checkAndRecordReplay(sha256Hex(`teams:${authHeader}`), nowSec)) {
      return res.status(409).json({
        error: "REPLAY_DETECTED",
        message: "Duplicate Teams callback signature detected.",
      });
    }
    const outcome = await this.hitl.resolveRequest({
      requestId: body.request_id,
      decision: body.decision,
      approverPrincipal: body.approver_principal,
      approverGroups: body.approver_groups || [],
      providedHmac: body.hmac,
      requireProvidedHmac: true,
    });
    return res.status(outcome.httpStatus).json(outcome);
  }
}
