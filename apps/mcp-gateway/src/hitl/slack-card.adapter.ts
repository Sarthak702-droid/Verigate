import { Injectable, Logger } from "@nestjs/common";
import type { HitlApprovalRequest } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";

/**
 * Escapes Slack mrkdwn special syntax (&, <, >) and strips invisible/BiDi Unicode
 * control characters so untrusted values cannot spoof links, mentions (<!channel>),
 * or visual layout inside approval cards.
 */
export function escapeSlackMrkdwn(raw: unknown, maxLen = 1200): string {
  const s = raw === null || raw === undefined ? "" : String(raw);
  const cleaned = s
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/`/g, "'");
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned;
}

@Injectable()
export class SlackCardAdapter {
  private readonly logger = new Logger(SlackCardAdapter.name);

  constructor(private readonly cfg: GatewayConfigService) {}

  buildBlockKitCard(req: HitlApprovalRequest): Record<string, unknown> {
    const safeDiff = escapeSlackMrkdwn(JSON.stringify(req.diff_preview_json, null, 2), 1800);
    return {
      channel: this.cfg.config.slackApprovalChannel,
      text: `HITL Approval Required [${escapeSlackMrkdwn(req.request_id, 64)}]: ${escapeSlackMrkdwn(req.tool_name, 128)}`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: `Verigate HITL Gate — ${req.request_id}`.slice(0, 150),
          },
        },
        {
          type: "section",
          fields: [
            { type: "mrkdwn", text: `*Requester:*\n\`${escapeSlackMrkdwn(req.requester_principal, 160)}\`` },
            { type: "mrkdwn", text: `*Client:*\n\`${escapeSlackMrkdwn(req.agent_client_id, 80)}\`` },
            { type: "mrkdwn", text: `*Tool:*\n\`${escapeSlackMrkdwn(req.tool_name, 128)}\`` },
            { type: "mrkdwn", text: `*Resource:*\n\`${escapeSlackMrkdwn(req.resource_id || "N/A", 128)}\`` },
            { type: "mrkdwn", text: `*Policy:*\n\`${escapeSlackMrkdwn(req.policy_id_version, 64)}\`` },
            {
              type: "mrkdwn",
              text: `*Approver Group:*\n\`${escapeSlackMrkdwn(req.required_approver_group || "ops-admins", 64)}\``,
            },
          ],
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*Blast Radius:*\n${escapeSlackMrkdwn(req.blast_radius_summary, 400)}\n\`\`\`${safeDiff}\`\`\``,
          },
        },
        {
          type: "context",
          elements: [
            {
              type: "mrkdwn",
              text: `HMAC-SHA256: \`${req.payload_hmac_sha256.slice(0, 16)}...\` | Expires: ${escapeSlackMrkdwn(req.expires_at, 40)}`,
            },
          ],
        },
        {
          type: "actions",
          elements: [
            {
              type: "button",
              text: { type: "plain_text", text: "Approve" },
              style: "primary",
              action_id: "verigate_hitl_approve",
              value: JSON.stringify({
                request_id: req.request_id,
                decision: "APPROVED",
                hmac: req.payload_hmac_sha256,
              }),
            },
            {
              type: "button",
              text: { type: "plain_text", text: "Reject" },
              style: "danger",
              action_id: "verigate_hitl_reject",
              value: JSON.stringify({
                request_id: req.request_id,
                decision: "REJECTED",
                hmac: req.payload_hmac_sha256,
              }),
            },
          ],
        },
      ],
    };
  }

  async dispatchCard(req: HitlApprovalRequest): Promise<{
    ts: string;
    card: Record<string, unknown>;
    deliveredExternally: boolean;
  }> {
    const card = this.buildBlockKitCard(req);
    const ts = `${Math.floor(Date.now() / 1000)}.${String(Date.now() % 1000000).padStart(6, "0")}`;

    if (this.cfg.config.slackWebhookUrl) {
      try {
        const res = await fetch(this.cfg.config.slackWebhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(card),
          signal: AbortSignal.timeout(3000),
        });
        if (res.ok) {
          this.logger.log(`Dispatched Slack Block Kit card for ${req.request_id}`);
          return { ts, card, deliveredExternally: true };
        }
      } catch (err) {
        this.logger.warn(`Slack webhook failed: ${err instanceof Error ? err.message : err}`);
      }
    }

    return { ts, card, deliveredExternally: false };
  }
}
