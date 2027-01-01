import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  Post,
  Query,
} from "@nestjs/common";
import { createHash, randomBytes } from "node:crypto";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { DEMO_PERSONAS, JwksVerifierService } from "./jwks-verifier.service";

@Controller()
export class OAuth2PkceController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly jwks: JwksVerifierService,
    private readonly store: StateStoreService,
  ) {}

  @Get(".well-known/oauth-protected-resource")
  getProtectedResourceMetadata() {
    return {
      resource: this.cfg.config.mcpResourceUri,
      authorization_servers: [this.cfg.config.oauthIssuer],
      scopes_supported: ["mcp:read", "mcp:write:hitl", "audit:read"],
      bearer_methods_supported: ["header"],
      resource_documentation: "https://satpathysolutions.in/verigate/docs",
      idp_federation: {
        provider: this.cfg.config.idpProvider,
        obo_rfc8693_supported: true,
      },
    };
  }

  @Get(".well-known/oauth-authorization-server")
  getAuthorizationServerMetadata() {
    const base = this.cfg.config.oauthIssuer;
    return {
      issuer: base,
      authorization_endpoint: `${base}/oauth/authorize`,
      token_endpoint: `${base}/oauth/token`,
      jwks_uri: `${base}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      grant_types_supported: [
        "authorization_code",
        "urn:ietf:params:oauth:grant-type:token-exchange",
      ],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
      client_id_metadata_document_supported: true,
      scopes_supported: ["mcp:read", "mcp:write:hitl", "audit:read"],
    };
  }

  @Get(".well-known/jwks.json")
  getJwks() {
    return this.jwks.getJwksDocument();
  }

  @Get("oauth/personas")
  listDemoPersonas() {
    return { personas: DEMO_PERSONAS };
  }

  /**
   * Builds federated OAuth 2.1 + PKCE S256 authorize URL for Okta / Entra ID / Google Workspace.
   */
  @Get("oauth/federated/login")
  getFederatedLoginUrl(
    @Query("redirect_uri") redirectUri = "http://localhost:3000/playground",
    @Query("state") state?: string,
  ) {
    const idpAuthUrl = process.env.IDP_AUTHORIZE_URL || "";
    const clientId = process.env.IDP_CLIENT_ID || "";
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const stateId = state || randomBytes(16).toString("base64url");
    this.store.setPkceState(
      stateId,
      JSON.stringify({ verifier, redirectUri, provider: this.cfg.config.idpProvider }),
      300,
    );

    if (!idpAuthUrl || !clientId) {
      return {
        configured: false,
        provider: this.cfg.config.idpProvider,
        message: "Set IDP_AUTHORIZE_URL and IDP_CLIENT_ID to enable live enterprise SSO redirects.",
        state: stateId,
        code_challenge: challenge,
        code_challenge_method: "S256",
      };
    }

    const url = new URL(idpAuthUrl);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", "openid profile email groups");
    url.searchParams.set("state", stateId);
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");

    return {
      configured: true,
      provider: this.cfg.config.idpProvider,
      authorization_url: url.toString(),
      state: stateId,
    };
  }

  /**
   * Resolves MCP Client ID Metadata Documents (Nov 2025 spec default) when client_id is an HTTPS URL.
   */
  private async validateClientIdMetadata(clientId: string): Promise<boolean> {
    if (!clientId.startsWith("https://")) return true;
    try {
      const res = await fetch(clientId, { signal: AbortSignal.timeout(2000) });
      if (!res.ok) return false;
      const meta = (await res.json()) as { client_id?: string };
      return meta.client_id === clientId;
    } catch {
      return false;
    }
  }

  @Get("oauth/authorize")
  async authorize(
    @Query("client_id") clientId = "claude-desktop-v1.2",
    @Query("redirect_uri") redirectUri = "http://localhost:3000/playground",
    @Query("code_challenge") codeChallenge?: string,
    @Query("code_challenge_method") codeChallengeMethod = "S256",
    @Query("persona") personaId = "sales-ops",
    @Query("state") state?: string,
  ) {
    if (!codeChallenge || codeChallengeMethod !== "S256") {
      throw new BadRequestException(
        "OAuth 2.1 requires PKCE with code_challenge and code_challenge_method=S256.",
      );
    }
    const validClient = await this.validateClientIdMetadata(clientId);
    if (!validClient) {
      throw new BadRequestException(
        `Client ID Metadata Document validation failed for '${clientId}'.`,
      );
    }
    const persona = DEMO_PERSONAS.find((p) => p.id === personaId) || DEMO_PERSONAS[0];
    const code = randomBytes(24).toString("base64url");
    this.store.setAuthCode(
      code,
      JSON.stringify({
        clientId,
        redirectUri,
        codeChallenge,
        codeChallengeMethod,
        persona,
      }),
      300,
    );
    return {
      code,
      state: state || null,
      redirect_uri: redirectUri,
      persona: { id: persona.id, email: persona.email, groups: persona.groups },
      expires_in: 300,
    };
  }

  @Post("oauth/token")
  @HttpCode(200)
  token(@Body() body: Record<string, string>) {
    const grantType = body.grant_type || "";

    if (grantType === "authorization_code") {
      const code = body.code || "";
      const codeVerifier = body.code_verifier || "";
      if (!code || !codeVerifier) {
        throw new BadRequestException("Missing code or code_verifier.");
      }
      const raw = this.store.consumeAuthCode(code);
      if (!raw) {
        throw new BadRequestException("Authorization code invalid or expired.");
      }
      const stored = JSON.parse(raw) as {
        clientId: string;
        codeChallenge: string;
        persona: (typeof DEMO_PERSONAS)[number];
      };
      const computed = createHash("sha256").update(codeVerifier).digest("base64url");
      if (computed !== stored.codeChallenge) {
        throw new BadRequestException("PKCE S256 code_verifier mismatch.");
      }
      const issued = this.jwks.issueAccessToken({
        sub: stored.persona.email,
        email: stored.persona.email,
        name: stored.persona.name,
        groups: stored.persona.groups,
        clientId: body.client_id || stored.clientId,
      });
      return {
        ...issued,
        scope: "mcp:read mcp:write:hitl audit:read",
        user: {
          email: stored.persona.email,
          name: stored.persona.name,
          groups: stored.persona.groups,
        },
      };
    }

    if (grantType === "demo_pkce_sandbox") {
      const persona = DEMO_PERSONAS.find((p) => p.id === body.persona) || DEMO_PERSONAS[0];
      const issued = this.jwks.issueAccessToken({
        sub: persona.email,
        email: persona.email,
        name: persona.name,
        groups: persona.groups,
        clientId: body.client_id || "claude-desktop-v1.2",
      });
      return {
        ...issued,
        scope: "mcp:read mcp:write:hitl audit:read",
        user: {
          id: persona.id,
          email: persona.email,
          name: persona.name,
          groups: persona.groups,
          roleLabel: persona.roleLabel,
        },
      };
    }

    throw new BadRequestException(
      "Supported grant_types: authorization_code (PKCE S256), demo_pkce_sandbox.",
    );
  }
}
