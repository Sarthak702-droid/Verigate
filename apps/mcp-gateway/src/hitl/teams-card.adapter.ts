import { Injectable, Logger } from "@nestjs/common";
import {
  constantTimeHexEqual,
  hmacSha256Hex,
  type HitlApprovalRequest,
} from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";

/**
 * Microsoft Teams Adaptive Card v1.5 HITL Adapter.
 * Generates interactive Approve/Reject cards and verifies callback HMAC signatures.
 */
@Injectable()
export class TeamsCardAdapter {
  private readonly logger = new Logger(TeamsCardAdapter.name);

  constructor(private readonly cfg: GatewayConfigService) {}

  buildAdaptiveCard(req: HitlApprovalRequest): Record<string, unknown> {
    return {
      type: "message",
      attachments: [
        {
          contentType: "application/vnd.microsoft.card.adaptive",
          content: {
            $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
            type: "AdaptiveCard",
            version: "1.5",
            body: [
              {
                type: "TextBlock",
                text: `Verigate HITL Gate — #${req.request_id}`,
                weight: "Bolder",
                size: "Large",
              },
              {
                type: "FactSet",
                facts: [
                  { title: "Requester", value: req.requester_principal },
                  { title: "Client", value: req.agent_client_id },
                  { title: "Tool", value: req.tool_name },
                  { title: "Resource", value: req.resource_id || "N/A" },
                  { title: "Policy", value: req.policy_id_version },
                  { title: "Blast Radius", value: req.blast_radius_summary },
                  { title: "HMAC-SHA256", value: `${req.payload_hmac_sha256.slice(0, 16)}...` },
                ],
              },
              {
                type: "TextBlock",
                text: JSON.stringify(req.diff_preview_json, null, 2),
                fontType: "Monospace",
                wrap: true,
                size: "Small",
              },
            ],
            actions: [
              {
                type: "Action.Http",
                title: "Approve",
                method: "POST",
                url: `${this.cfg.config.publicBaseUrl}/api/v1/hitl/teams/callback`,
                body: JSON.stringify({
                  request_id: req.request_id,
                  decision: "APPROVED",
                  hmac: req.payload_hmac_sha256,
                }),
              },
              {
                type: "Action.Http",
                title: "Reject",
                method: "POST",
                url: `${this.cfg.config.publicBaseUrl}/api/v1/hitl/teams/callback`,
                body: JSON.stringify({
                  request_id: req.request_id,
                  decision: "REJECTED",
                  hmac: req.payload_hmac_sha256,
                }),
              },
            ],
          },
        },
      ],
    };
  }

  verifyCallbackSignature(rawBody: string, signatureHeader?: string): boolean {
    if (!signatureHeader) return false;
    const expected = hmacSha256Hex(rawBody, this.cfg.config.hitlHmacSecret);
    return constantTimeHexEqual(expected, signatureHeader.replace(/^HMAC\s+/i, "").trim());
  }

  async dispatchCard(req: HitlApprovalRequest): Promise<{
    card: Record<string, unknown>;
    deliveredExternally: boolean;
  }> {
    const card = this.buildAdaptiveCard(req);
    if (this.cfg.config.teamsWebhookUrl) {
      try {
        const res = await fetch(this.cfg.config.teamsWebhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(card),
          signal: AbortSignal.timeout(3000),
        });
        if (res.ok) {
          this.logger.log(`Dispatched MS Teams Adaptive Card for ${req.request_id}`);
          return { card, deliveredExternally: true };
        }
      } catch (err) {
        this.logger.warn(`Teams webhook failed: ${err instanceof Error ? err.message : err}`);
      }
    }
    return { card, deliveredExternally: false };
  }
}
