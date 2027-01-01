import {
  BadRequestException,
  Body,
  Controller,
  ForbiddenException,
  Get,
  Headers,
  HttpCode,
  Post,
  Query,
  UnauthorizedException,
} from "@nestjs/common";
import { createHash, randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { constantTimeHexEqual } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";
import { DEMO_PERSONAS, JwksVerifierService } from "./jwks-verifier.service";
import {
  RFC7523_CLIENT_ASSERTION_TYPE,
  resolveM2mClient,
  validateM2mRequestedScope,
  verifyM2mClientSecret,
  verifyPrivateKeyJwtAssertion,
} from "./m2m-clients";

const MAX_CIMD_BYTES = 64 * 1024;

function decodeFormComponent(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch {
    return value;
  }
}

function parseBasicAuthHeader(authHeader?: string): { clientId: string; clientSecret: string } | null {
  if (!authHeader) return null;
  const match = /^Basic\s+(.+)$/i.exec(authHeader.trim());
  if (!match) return null;
  const decoded = Buffer.from(match[1].trim(), "base64").toString("utf8");
  const sep = decoded.indexOf(":");
  if (sep <= 0) {
    throw new UnauthorizedException("invalid_client: Malformed Basic Authorization header.");
  }
  return {
    clientId: decodeFormComponent(decoded.slice(0, sep)),
    clientSecret: decodeFormComponent(decoded.slice(sep + 1)),
  };
}

export function isBlockedSsrfIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  if (ip.startsWith("::ffff:")) {
    return isBlockedSsrfIp(ip.slice(7));
  }
  const version = isIP(ip);
  if (version === 4) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // Cloud IMDS link-local
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }
  if (version === 6) {
    if (ip === "::" || ip === "::1") return true;
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // Unique local
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) {
      return true; // Link-local
    }
    if (ip.startsWith("ff")) return true; // Multicast
    return false;
  }
  return true;
}

@Controller()
export class OAuth2PkceController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly jwks: JwksVerifierService,
    private readonly store: StateStoreService,
  ) {}

  /** RFC 9728 — OAuth 2.0 Protected Resource Metadata */
  @Get(".well-known/oauth-protected-resource")
  getProtectedResourceMetadata() {
    return {
      resource: this.cfg.config.mcpResourceUri,
      resource_name: "Verigate Zero-Trust MCP Gateway",
      authorization_servers: [this.cfg.config.oauthIssuer],
      scopes_supported: ["mcp:read", "mcp:write:hitl", "audit:read", "audit:export", "admin:policy"],
      bearer_methods_supported: ["header"],
      resource_documentation: "https://satpathysolutions.in/verigate/docs",
      idp_federation: {
        provider: this.cfg.config.idpProvider,
        rfc_standard: "RFC 9728",
        obo_rfc8693_supported: false,
        note: "Use connector capability matrix: RFC 8693 where natively supported, otherwise per-user vault or scoped read-only creds.",
      },
    };
  }

  /** RFC 8414 — OAuth 2.0 Authorization Server Metadata */
  @Get(".well-known/oauth-authorization-server")
  getAuthorizationServerMetadata() {
    const base = this.cfg.config.oauthIssuer;
    return {
      issuer: base,
      authorization_endpoint: `${base}/oauth/authorize`,
      token_endpoint: `${base}/oauth/token`,
      revocation_endpoint: `${base}/oauth/revoke`,
      jwks_uri: `${base}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      grant_types_supported: [
        "authorization_code",
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:token-exchange",
      ],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: [
        "none",
        "private_key_jwt",
        "client_secret_basic",
        "client_secret_post",
      ],
      client_id_metadata_document_supported: true,
      scopes_supported: ["mcp:read", "mcp:write:hitl", "audit:read", "audit:export", "admin:policy"],
    };
  }

  @Get(".well-known/jwks.json")
  getJwks() {
    return this.jwks.getJwksDocument();
  }

  @Get("oauth/personas")
  listDemoPersonas() {
    if (process.env.NODE_ENV === "production" && process.env.ALLOW_DEMO_SANDBOX_GRANT !== "true") {
      throw new ForbiddenException("Demo personas endpoint is disabled in production.");
    }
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
   * SSRF-hardened resolver for MCP Client ID Metadata Documents (CIMD).
   * Rejects non-HTTPS URLs, embedded credentials, non-public/IMDS IPs, redirects, and oversized bodies.
   */
  async validateClientIdMetadata(clientId: string): Promise<boolean> {
    if (!clientId.startsWith("https://")) return !clientId.startsWith("http://");
    let parsed: URL;
    try {
      parsed = new URL(clientId);
    } catch {
      return false;
    }
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
      return false;
    }
    const hostname = parsed.hostname.toLowerCase();
    if (hostname === "localhost" || hostname.endsWith(".local") || hostname.endsWith(".internal")) {
      return false;
    }
    if (isIP(hostname) && isBlockedSsrfIp(hostname)) {
      return false;
    }
    try {
      const addresses = await lookup(hostname, { all: true });
      if (!addresses.length || addresses.some((a) => isBlockedSsrfIp(a.address))) {
        return false;
      }
      const res = await fetch(parsed.toString(), {
        method: "GET",
        redirect: "error",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(2000),
      });
      if (!res.ok) return false;
      const contentLen = Number(res.headers.get("content-length") || 0);
      if (contentLen > MAX_CIMD_BYTES) return false;
      const text = await res.text();
      if (Buffer.byteLength(text, "utf8") > MAX_CIMD_BYTES) return false;
      const meta = JSON.parse(text) as { client_id?: string };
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
        `Client ID Metadata Document validation failed or blocked by SSRF policy for '${clientId}'.`,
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
  async token(
    @Body() body: Record<string, string>,
    @Headers("authorization") authHeader?: string,
  ) {
    const grantType = body.grant_type || "";

    if (grantType === "client_credentials") {
      return this.handleClientCredentialsGrant(body, authHeader);
    }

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
        redirectUri: string;
        codeChallenge: string;
        persona: (typeof DEMO_PERSONAS)[number];
      };
      if (body.redirect_uri && body.redirect_uri !== stored.redirectUri) {
        throw new BadRequestException("redirect_uri does not match authorization request.");
      }
      const computed = createHash("sha256").update(codeVerifier).digest("base64url");
      if (!constantTimeHexEqual(computed, stored.codeChallenge)) {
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
      if (process.env.NODE_ENV === "production" && process.env.ALLOW_DEMO_SANDBOX_GRANT !== "true") {
        throw new ForbiddenException(
          "demo_pkce_sandbox grant is disabled in production. Use OAuth 2.1 authorization_code + PKCE S256.",
        );
      }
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
      "Supported grant_types: authorization_code (PKCE S256), client_credentials (M2M).",
    );
  }

  private async handleClientCredentialsGrant(
    body: Record<string, string>,
    authHeader?: string,
  ) {
    const basic = parseBasicAuthHeader(authHeader);
    const bodyClientId = typeof body.client_id === "string" ? body.client_id.trim() : "";

    if (basic && bodyClientId && basic.clientId !== bodyClientId) {
      throw new BadRequestException(
        "invalid_request: client_id mismatch between Authorization header and request body.",
      );
    }

    const clientAssertionType = body.client_assertion_type || "";
    const clientAssertion = body.client_assertion || "";
    let assertionSub = "";
    if (!basic?.clientId && !bodyClientId && clientAssertion) {
      const parts = clientAssertion.split(".");
      if (parts.length === 3) {
        try {
          const pad = parts[1] + "=".repeat((4 - (parts[1].length % 4)) % 4);
          const payload = JSON.parse(
            Buffer.from(pad.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"),
          );
          if (typeof payload.sub === "string") assertionSub = payload.sub.trim();
        } catch {
          // Will be rejected by verifyPrivateKeyJwtAssertion / missing clientId check
        }
      }
    }
    const clientId = basic?.clientId || bodyClientId || assertionSub;

    if (!clientId) {
      throw new UnauthorizedException("invalid_client: Missing client_id.");
    }

    const client = resolveM2mClient(clientId, this.cfg.config.oauthM2mClientsJson);
    if (!client) {
      throw new UnauthorizedException(
        `invalid_client: Unknown or unauthorized M2M client '${clientId}'.`,
      );
    }

    // Method 1: RFC 7523 private_key_jwt
    if (clientAssertionType || clientAssertion) {
      if (clientAssertionType !== RFC7523_CLIENT_ASSERTION_TYPE || !clientAssertion) {
        throw new UnauthorizedException(
          `invalid_client: Expected client_assertion_type='${RFC7523_CLIENT_ASSERTION_TYPE}' with client_assertion.`,
        );
      }
      if (!client.public_key_pem) {
        throw new UnauthorizedException(
          `invalid_client: private_key_jwt is not configured for client '${client.client_id}'.`,
        );
      }
      let verified: { jti: string; ttlSeconds: number };
      try {
        verified = verifyPrivateKeyJwtAssertion({
          assertion: clientAssertion,
          expectedClientId: client.client_id,
          publicKeyPem: client.public_key_pem,
          allowedAudiences: [
            this.cfg.config.oauthIssuer,
            `${this.cfg.config.oauthIssuer.replace(/\/$/, "")}/oauth/token`,
            `${this.cfg.config.publicBaseUrl.replace(/\/$/, "")}/oauth/token`,
          ],
        });
      } catch (err) {
        throw new UnauthorizedException(
          `invalid_client: ${err instanceof Error ? err.message : "Invalid client_assertion."}`,
        );
      }
      const fresh = await this.store.acquireLockAsync(
        `oauth:m2m:jti:${client.client_id}:${verified.jti}`,
        "1",
        verified.ttlSeconds,
      );
      if (!fresh) {
        throw new UnauthorizedException(
          "invalid_client: Replayed private_key_jwt assertion (jti already consumed).",
        );
      }
    } else {
      // Method 2: client_secret_basic / client_secret_post with constant-time verification
      const providedSecret = basic?.clientSecret || body.client_secret || "";
      if (!client.secret || !verifyM2mClientSecret(providedSecret, client.secret)) {
        throw new UnauthorizedException(
          "invalid_client: Client authentication failed.",
        );
      }
    }

    const scopeCheck = validateM2mRequestedScope(client, body.scope);
    if (!scopeCheck.ok) {
      throw new BadRequestException(scopeCheck.error);
    }

    const ttlSeconds = Math.min(900, Math.max(300, this.cfg.config.oauthM2mJwtTtlSeconds));
    const servicePrincipal = `svc:${client.client_id}`;
    const issued = this.jwks.issueAccessToken({
      sub: servicePrincipal,
      email: servicePrincipal,
      name: `Service Account (${client.client_id})`,
      groups: client.groups,
      clientId: client.client_id,
      scope: scopeCheck.scope,
      ttlSeconds,
      tokenMode: "SCOPED_GROUP_SERVICE_ACCOUNT",
    });

    return {
      ...issued,
      scope: scopeCheck.scope,
      token_mode: "SCOPED_GROUP_SERVICE_ACCOUNT" as const,
      principal: servicePrincipal,
    };
  }
}
