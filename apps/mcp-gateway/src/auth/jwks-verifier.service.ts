import { Injectable, Logger } from "@nestjs/common";
import {
  generateKeyPairSync,
  createSign,
  createVerify,
  createPrivateKey,
  createPublicKey,
  randomUUID,
  type KeyObject,
} from "node:crypto";
import { GatewayConfigService } from "../config/gateway-config.service";

export interface AuthenticatedPrincipal {
  sub: string;
  email: string;
  name: string;
  groups: string[];
  client_id: string;
  scope: string;
  iss: string;
  aud: string;
  jti: string;
  idp_provider: string;
  exp: number;
  nbf: number;
  token_mode?: "OBO_RFC8693" | "SCOPED_GROUP_SERVICE_ACCOUNT";
}

export interface DemoPersona {
  id: string;
  email: string;
  name: string;
  roleLabel: string;
  groups: string[];
  description: string;
}

export const DEMO_PERSONAS: DemoPersona[] = [
  {
    id: "sales-ops",
    email: "alex@company.com",
    name: "Alex Rivera",
    roleLabel: "Sales Ops (Standard User)",
    groups: ["sales-ops"],
    description:
      "Can query overdue accounts & open invoices (PII redacted, 25-row cap) and propose credit memos — CANNOT self-approve or send external emails.",
  },
  {
    id: "finance-manager",
    email: "priya.cfo@company.com",
    name: "Priya Nair",
    roleLabel: "Finance Controller (HITL Approver)",
    groups: ["finance-managers"],
    description:
      "Independent approver for finance HITL write gates (erp.issue_credit_memo, billing.update_invoice). Enforces Separation of Duties.",
  },
  {
    id: "junior-sales",
    email: "jamie.rep@company.com",
    name: "Jamie Patel",
    roleLabel: "Junior Rep (Confused Deputy Test)",
    groups: ["junior-sales"],
    description:
      "Minimal privilege: only crm.get_account_health allowed. All other reads & writes blocked with HTTP 403 FORBIDDEN_RBAC.",
  },
  {
    id: "ops-admin",
    email: "sarah.ops@company.com",
    name: "Sarah Lindqvist",
    roleLabel: "VP Operations (Ops Admin)",
    groups: ["ops-admins", "finance-managers"],
    description:
      "Full read/propose access across all 8 pinned tools + approver for ops-admins & finance-managers HITL gates.",
  },
];

function b64urlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function b64urlDecode(input: string): Buffer {
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

@Injectable()
export class JwksVerifierService {
  private readonly logger = new Logger(JwksVerifierService.name);
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  private readonly kid: string;
  private readonly publicJwk: Record<string, unknown>;
  private externalJwksCache: { keys: Array<Record<string, unknown>>; fetchedAt: number } | null =
    null;

  constructor(private readonly cfg: GatewayConfigService) {
    this.kid = this.cfg.config.oauthJwtKeyId || "verigate-rs256-key-2026-12";
    const configuredPem = this.cfg.config.oauthJwtPrivateKeyPem;

    if (configuredPem) {
      const privateKey = createPrivateKey(configuredPem);
      if (privateKey.asymmetricKeyType !== "rsa") {
        throw new Error(
          `OAUTH_JWT_PRIVATE_KEY_PEM must be an RSA key for RS256 (got ${privateKey.asymmetricKeyType || "unknown"}).`,
        );
      }
      const modulusLength = privateKey.asymmetricKeyDetails?.modulusLength || 0;
      if (modulusLength < 2048) {
        throw new Error(
          `OAUTH_JWT_PRIVATE_KEY_PEM RSA key length must be >= 2048 bits (got ${modulusLength}).`,
        );
      }
      this.privateKey = privateKey;
      this.publicKey = createPublicKey(privateKey);
      this.logger.log(
        `Loaded persistent OAuth 2.1 RS256 signing key from env/Vault (kid=${this.kid}).`,
      );
    } else if (process.env.NODE_ENV === "production") {
      throw new Error(
        "Refusing to generate ephemeral RS256 signing key in NODE_ENV=production. Set OAUTH_JWT_PRIVATE_KEY_PEM and OAUTH_JWT_KEY_ID from Vault/KMS.",
      );
    } else {
      const { privateKey, publicKey } = generateKeyPairSync("rsa", {
        modulusLength: 2048,
      });
      this.privateKey = privateKey;
      this.publicKey = publicKey;
      this.logger.warn(
        `Generated ephemeral dev/test OAuth 2.1 RS256 signing keypair (kid=${this.kid}). Set OAUTH_JWT_PRIVATE_KEY_PEM for restart persistence.`,
      );
    }

    this.publicJwk = {
      ...(this.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
      kid: this.kid,
      use: "sig",
      alg: "RS256",
    };
  }

  getKeyId(): string {
    return this.kid;
  }

  getJwksStatus(): { cached: boolean; external_configured: boolean; external_stale: boolean } {
    const externalConfigured = Boolean(this.cfg.config.idpJwksUri);
    const hasLocalOrExternal = true; // RS256 local public key is always initialized on boot
    const ttlMs = 3600 * 1000;
    const externalStale =
      externalConfigured &&
      (!this.externalJwksCache || Date.now() - this.externalJwksCache.fetchedAt > ttlMs);
    return {
      cached: hasLocalOrExternal,
      external_configured: externalConfigured,
      external_stale: externalStale,
    };
  }

  getJwksDocument(): { keys: Array<Record<string, unknown>> } {
    return { keys: [this.publicJwk] };
  }

  issueAccessToken(params: {
    sub: string;
    email: string;
    name: string;
    groups: string[];
    clientId: string;
    scope?: string;
    ttlSeconds?: number;
    tokenMode?: "OBO_RFC8693" | "SCOPED_GROUP_SERVICE_ACCOUNT";
  }): { access_token: string; expires_in: number; token_type: "Bearer"; jti: string } {
    const now = Math.floor(Date.now() / 1000);
    const ttl = params.ttlSeconds ?? this.cfg.config.oauthJwtTtlSeconds;
    const jti = randomUUID();

    const header = { alg: "RS256", typ: "at+jwt", kid: this.kid };
    const payload: Record<string, unknown> = {
      iss: this.cfg.config.oauthIssuer,
      aud: this.cfg.config.oauthAudience,
      sub: params.sub,
      email: params.email,
      name: params.name,
      groups: params.groups,
      client_id: params.clientId,
      scope: params.scope || "mcp:read mcp:write:hitl audit:read",
      idp_provider: this.cfg.config.idpProvider,
      iat: now,
      nbf: now - 5,
      exp: now + ttl,
      jti,
    };
    if (params.tokenMode) {
      payload.token_mode = params.tokenMode;
    }

    const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(
      JSON.stringify(payload),
    )}`;
    const signer = createSign("RSA-SHA256");
    signer.update(signingInput);
    signer.end();
    const signature = b64urlEncode(signer.sign(this.privateKey));

    return {
      access_token: `${signingInput}.${signature}`,
      expires_in: ttl,
      token_type: "Bearer",
      jti,
    };
  }

  private async resolveExternalPublicKey(kid?: string): Promise<KeyObject | null> {
    if (!this.cfg.config.idpJwksUri) return null;
    try {
      const now = Date.now();
      if (!this.externalJwksCache || now - this.externalJwksCache.fetchedAt > 3600_000) {
        const res = await fetch(this.cfg.config.idpJwksUri);
        if (!res.ok) return null;
        const json = (await res.json()) as { keys?: Array<Record<string, unknown>> };
        this.externalJwksCache = { keys: json.keys || [], fetchedAt: now };
      }
      const match =
        this.externalJwksCache.keys.find((k) => !kid || k.kid === kid) ||
        this.externalJwksCache.keys[0];
      if (!match) return null;
      return createPublicKey({ key: match as import("node:crypto").JsonWebKey, format: "jwk" });
    } catch {
      return null;
    }
  }

  async verifyBearerToken(authHeader?: string): Promise<AuthenticatedPrincipal> {
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      throw new Error("Missing Bearer token in Authorization header");
    }
    const token = authHeader.slice(7).trim();
    const parts = token.split(".");
    if (parts.length !== 3) {
      throw new Error("Malformed JWT structure");
    }

    const [headerB64, payloadB64, sigB64] = parts;
    const header = JSON.parse(b64urlDecode(headerB64).toString("utf8")) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== "RS256") {
      throw new Error(`Unsupported JWT algorithm: ${header.alg || "none"}`);
    }

    const verifyKey =
      header.kid === this.kid
        ? this.publicKey
        : (await this.resolveExternalPublicKey(header.kid)) || this.publicKey;

    const verifier = createVerify("RSA-SHA256");
    verifier.update(`${headerB64}.${payloadB64}`);
    verifier.end();
    const valid = verifier.verify(verifyKey, b64urlDecode(sigB64));
    if (!valid) {
      throw new Error("JWT cryptographic signature verification failed");
    }

    const payload = JSON.parse(
      b64urlDecode(payloadB64).toString("utf8"),
    ) as Record<string, unknown>;
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || payload.exp < now) {
      throw new Error("JWT token expired");
    }
    if (typeof payload.nbf === "number" && payload.nbf > now + 30) {
      throw new Error("JWT token not yet valid (nbf)");
    }

    const tokenMode =
      payload.token_mode === "OBO_RFC8693" ||
      payload.token_mode === "SCOPED_GROUP_SERVICE_ACCOUNT"
        ? payload.token_mode
        : undefined;

    return {
      sub: String(payload.sub || ""),
      email: String(payload.email || payload.sub || ""),
      name: String(payload.name || payload.email || "Unknown User"),
      groups: Array.isArray(payload.groups) ? payload.groups.map(String) : [],
      client_id: String(payload.client_id || "unknown-mcp-client"),
      scope: String(payload.scope || "mcp:read"),
      iss: String(payload.iss || this.cfg.config.oauthIssuer),
      aud: String(payload.aud || this.cfg.config.oauthAudience),
      jti: String(payload.jti || randomUUID()),
      idp_provider: String(payload.idp_provider || this.cfg.config.idpProvider),
      exp: payload.exp,
      nbf: typeof payload.nbf === "number" ? payload.nbf : now,
      token_mode: tokenMode,
    };
  }
}
