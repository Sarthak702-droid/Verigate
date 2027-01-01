import { Injectable, Logger } from "@nestjs/common";
import type { HitlApprovalRequest } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";

@Injectable()
export class SlackCardAdapter {
  private readonly logger = new Logger(SlackCardAdapter.name);

  constructor(private readonly cfg: GatewayConfigService) {}

  buildBlockKitCard(req: HitlApprovalRequest): Record<string, unknown> {
    return {
      channel: this.cfg.config.slackApprovalChannel,
      text: `HITL Approval Required [${req.request_id}]: ${req.tool_name}`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: `Verigate HITL Gate — ${req.request_id}`,
          },
        },
        {
          type: "section",
          fields: [
            { type: "mrkdwn", text: `*Requester:*\n\`${req.requester_principal}\`` },
            { type: "mrkdwn", text: `*Client:*\n\`${req.agent_client_id}\`` },
            { type: "mrkdwn", text: `*Tool:*\n\`${req.tool_name}\`` },
            { type: "mrkdwn", text: `*Resource:*\n\`${req.resource_id || "N/A"}\`` },
            { type: "mrkdwn", text: `*Policy:*\n\`${req.policy_id_version}\`` },
            { type: "mrkdwn", text: `*Approver Group:*\n\`${req.required_approver_group || "ops-admins"}\`` },
          ],
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*Blast Radius:*\n${req.blast_radius_summary}\n\`\`\`${JSON.stringify(req.diff_preview_json, null, 2)}\`\`\``,
          },
        },
        {
          type: "context",
          elements: [
            {
              type: "mrkdwn",
              text: `HMAC-SHA256: \`${req.payload_hmac_sha256.slice(0, 16)}...\` | Expires: ${req.expires_at}`,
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
