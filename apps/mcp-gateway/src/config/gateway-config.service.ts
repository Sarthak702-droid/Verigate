import { Injectable } from "@nestjs/common";
import { resolve } from "node:path";

export interface GatewayConfig {
  port: number;
  publicBaseUrl: string;
  mcpResourceUri: string;
  defaultTenantId: string;
  defaultCompanyName: string;
  residencyRegion: string;
  storageMode: "memory" | "postgres";
  databaseUrl: string;
  valkeyUrl: string;
  clickhouseEnabled: boolean;
  clickhouseUrl: string;
  clickhouseDatabase: string;
  clickhouseUser: string;
  clickhousePassword: string;
  oauthIssuer: string;
  oauthAudience: string;
  oauthJwtTtlSeconds: number;
  oauthM2mJwtTtlSeconds: number;
  oauthJwtPrivateKeyPem: string;
  oauthJwtKeyId: string;
  oauthM2mClientsJson: string;
  idpProvider: "OKTA" | "ENTRA_ID" | "GOOGLE_WORKSPACE";
  idpJwksUri: string;
  toolPinHmacSecret: string;
  hitlHmacSecret: string;
  hitlPayloadEncKey: string;
  internalBridgeSecret: string;
  slackWebhookUrl: string;
  slackSigningSecret: string;
  slackApprovalChannel: string;
  teamsWebhookUrl: string;
  n8nHitlExecuteWebhookUrl: string;
  hitlExecutionMode: "n8n" | "in_process";
  hitlOutboxPollIntervalMs: number;
  hitlOutboxBaseBackoffMs: number;
  hitlOutboxMaxAttempts: number;
  siemWebhookUrl: string;
  siemWebhookToken: string;
  presidioNerUrl: string;
  mockErpUrl: string;
  rateLimitRequestsPerMin: number;
  rateLimitDailyTokenBudget: number;
  paginationHardCap: number;
  maxCursorOffset: number;
  hitlApprovalTtlMinutes: number;
  allowedOrigins: string[];
  manifestsDir: string;
}

const DEV_DEFAULT_SECRETS = new Set([
  "verigate-dev-tool-pin-secret-change-in-prod-32bytes",
  "verigate-dev-hitl-hmac-secret-change-in-prod-32bytes",
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "verigate-dev-internal-bridge-secret-change-in-prod",
  "verigate-dev-slack-signing-secret-change-in-prod",
]);

@Injectable()
export class GatewayConfigService {
  readonly config: GatewayConfig;

  constructor() {
    const port = Number(process.env.PORT || 3100);
    const publicBaseUrl = process.env.PUBLIC_BASE_URL || `http://localhost:${port}`;
    const rawJwtTtl = Number(process.env.OAUTH_JWT_TTL_SECONDS || 900);
    const rawM2mTtl = Number(process.env.OAUTH_M2M_JWT_TTL_SECONDS || rawJwtTtl || 900);
    const clampedM2mTtl = Number.isFinite(rawM2mTtl)
      ? Math.min(900, Math.max(300, Math.round(rawM2mTtl)))
      : 900;

    this.config = {
      port,
      publicBaseUrl,
      mcpResourceUri: process.env.MCP_RESOURCE_URI || `${publicBaseUrl}/mcp`,
      defaultTenantId:
        process.env.DEFAULT_TENANT_ID || "11111111-2222-3333-4444-555555555555",
      defaultCompanyName:
        process.env.DEFAULT_COMPANY_NAME || "Acme Demo Corp (Verigate Sandbox)",
      residencyRegion: process.env.RESIDENCY_REGION || "eu-central-1",
      storageMode: process.env.STORAGE_MODE === "postgres" ? "postgres" : "memory",
      databaseUrl: process.env.DATABASE_URL || "",
      valkeyUrl: process.env.VALKEY_URL || "",
      clickhouseEnabled: process.env.CLICKHOUSE_ENABLED === "true",
      clickhouseUrl: process.env.CLICKHOUSE_URL || "http://localhost:8123",
      clickhouseDatabase: process.env.CLICKHOUSE_DATABASE || "mcp_analytics",
      clickhouseUser: process.env.CLICKHOUSE_USER || "default",
      clickhousePassword: process.env.CLICKHOUSE_PASSWORD || "",
      oauthIssuer: process.env.OAUTH_ISSUER || publicBaseUrl,
      oauthAudience: process.env.OAUTH_AUDIENCE || `${publicBaseUrl}/mcp`,
      oauthJwtTtlSeconds: Number.isFinite(rawJwtTtl) && rawJwtTtl > 0 ? rawJwtTtl : 900,
      oauthM2mJwtTtlSeconds: clampedM2mTtl,
      oauthJwtPrivateKeyPem: (process.env.OAUTH_JWT_PRIVATE_KEY_PEM || "")
        .trim()
        .replace(/\\n/g, "\n"),
      oauthJwtKeyId: (process.env.OAUTH_JWT_KEY_ID || "verigate-rs256-key-2026-12").trim(),
      oauthM2mClientsJson: process.env.OAUTH_M2M_CLIENTS_JSON || "",
      idpProvider: (process.env.IDP_PROVIDER as GatewayConfig["idpProvider"]) || "OKTA",
      idpJwksUri: process.env.IDP_JWKS_URI || "",
      toolPinHmacSecret:
        process.env.TOOL_PIN_HMAC_SECRET ||
        "verigate-dev-tool-pin-secret-change-in-prod-32bytes",
      hitlHmacSecret:
        process.env.HITL_HMAC_SECRET ||
        "verigate-dev-hitl-hmac-secret-change-in-prod-32bytes",
      hitlPayloadEncKey:
        process.env.HITL_PAYLOAD_ENC_KEY ||
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      internalBridgeSecret:
        process.env.INTERNAL_BRIDGE_SECRET ||
        "verigate-dev-internal-bridge-secret-change-in-prod",
      slackWebhookUrl: process.env.SLACK_WEBHOOK_URL || "",
      slackSigningSecret:
        process.env.SLACK_SIGNING_SECRET ||
        "verigate-dev-slack-signing-secret-change-in-prod",
      slackApprovalChannel: process.env.SLACK_APPROVAL_CHANNEL || "#ai-approvals",
      teamsWebhookUrl: process.env.TEAMS_WEBHOOK_URL || "",
      n8nHitlExecuteWebhookUrl: process.env.N8N_HITL_EXECUTE_WEBHOOK_URL || "",
      hitlExecutionMode:
        process.env.HITL_EXECUTION_MODE === "n8n"
          ? "n8n"
          : process.env.HITL_EXECUTION_MODE === "in_process"
            ? "in_process"
            : process.env.N8N_HITL_EXECUTE_WEBHOOK_URL
              ? "n8n"
              : "in_process",
      hitlOutboxPollIntervalMs: Math.max(
        50,
        Number(process.env.HITL_OUTBOX_POLL_INTERVAL_MS || 2500),
      ),
      hitlOutboxBaseBackoffMs: Math.max(
        10,
        Number(process.env.HITL_OUTBOX_BASE_BACKOFF_MS || 2000),
      ),
      hitlOutboxMaxAttempts: Math.max(1, Number(process.env.HITL_OUTBOX_MAX_ATTEMPTS || 5)),
      siemWebhookUrl: process.env.SIEM_WEBHOOK_URL || "",
      siemWebhookToken: process.env.SIEM_WEBHOOK_TOKEN || "",
      presidioNerUrl: process.env.PRESIDIO_NER_URL || "",
      mockErpUrl: process.env.MOCK_ERP_URL || "",
      rateLimitRequestsPerMin: Number(process.env.RATE_LIMIT_REQUESTS_PER_MIN || 60),
      rateLimitDailyTokenBudget: Number(process.env.RATE_LIMIT_DAILY_TOKEN_BUDGET || 500000),
      paginationHardCap: Math.min(50, Math.max(1, Number(process.env.PAGINATION_HARD_CAP || 25))),
      maxCursorOffset: Math.min(5000, Math.max(50, Number(process.env.MAX_CURSOR_OFFSET || 500))),
      hitlApprovalTtlMinutes: Number(process.env.HITL_APPROVAL_TTL_MINUTES || 60),
      allowedOrigins: (
        process.env.ALLOWED_ORIGINS || "http://localhost:3000,http://localhost:3100"
      )
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      manifestsDir:
        process.env.MANIFESTS_DIR || resolve(process.cwd(), "../../packages/tool-manifests"),
    };

    if (process.env.NODE_ENV === "production") {
      this.assertProductionSecrets();
    }
  }

  private assertProductionSecrets(): void {
    const required: Array<[string, string]> = [
      ["TOOL_PIN_HMAC_SECRET", this.config.toolPinHmacSecret],
      ["HITL_HMAC_SECRET", this.config.hitlHmacSecret],
      ["HITL_PAYLOAD_ENC_KEY", this.config.hitlPayloadEncKey],
      ["INTERNAL_BRIDGE_SECRET", this.config.internalBridgeSecret],
      ["SLACK_SIGNING_SECRET", this.config.slackSigningSecret],
      ["OAUTH_JWT_PRIVATE_KEY_PEM", this.config.oauthJwtPrivateKeyPem],
    ];
    const invalid = required
      .filter(([, val]) => !val || val.length < 24 || DEV_DEFAULT_SECRETS.has(val))
      .map(([name]) => name);

    if (!this.config.oauthJwtKeyId) {
      invalid.push("OAUTH_JWT_KEY_ID");
    }

    if (invalid.length > 0) {
      throw new Error(
        `Refusing to start in NODE_ENV=production with default/weak secrets: ${invalid.join(", ")}`,
      );
    }
  }
}
