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

  /** RFC 9470 — OAuth 2.0 Protected Resource Metadata */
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

  /** RFC 8414 — OAuth 2.0 Authorization Server Metadata + PKCE S256 + Client ID Metadata */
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

  /** OAuth 2.1 + PKCE Authorization Code issuance */
  @Get("oauth/authorize")
  authorize(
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

  /** OAuth 2.1 Token Endpoint (PKCE S256 verification + scoped RS256 JWT issuance) */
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

    // Convenience demo-token grant for interactive Playground / automated E2E verification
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
