import { createPublicKey, createVerify, type KeyObject } from "node:crypto";
import { constantTimeHexEqual, sha256Hex } from "@verigate/shared-types";

export const RFC7523_CLIENT_ASSERTION_TYPE =
  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

export interface M2mClientDefinition {
  client_id: string;
  groups: string[];
  allowed_scopes: string[];
  default_scope: string;
  secret_env: string;
  public_key_pem_env: string;
  description: string;
}

export interface M2mClientCredentialConfig {
  secret?: string;
  public_key_pem?: string;
}

export interface ResolvedM2mClient extends M2mClientDefinition {
  secret?: string;
  public_key_pem?: string;
}

/**
 * Canonical Verigate n8n M2M service accounts matching apps/audit-ui/src/lib/seed-telemetry.ts.
 *
 * NOTE: `n8n-sop-ingester` is intentionally excluded from MCP Gateway OAuth 2.1 M2M
 * credentials because it is a Tier 3 worker that uses a direct scoped Qdrant API key.
 */
export const M2M_WORKER_CLIENTS: readonly M2mClientDefinition[] = [
  {
    client_id: "n8n-hygiene-worker",
    groups: ["n8n-crm-read"],
    allowed_scopes: ["mcp:read"],
    default_scope: "mcp:read",
    secret_env: "OAUTH_M2M_SECRET_N8N_HYGIENE_WORKER",
    public_key_pem_env: "OAUTH_M2M_PUBKEY_N8N_HYGIENE_WORKER",
    description: "Daily CRM hygiene worker (read-only crm.get_overdue_accounts).",
  },
  {
    client_id: "n8n-recon-worker",
    groups: ["n8n-finance-recon"],
    allowed_scopes: ["mcp:read", "mcp:write:hitl"],
    default_scope: "mcp:read mcp:write:hitl",
    secret_env: "OAUTH_M2M_SECRET_N8N_RECON_WORKER",
    public_key_pem_env: "OAUTH_M2M_PUBKEY_N8N_RECON_WORKER",
    description:
      "Invoice-to-PO reconciliation worker (read + HITL-only erp.issue_credit_memo).",
  },
  {
    client_id: "n8n-inbox-orders",
    groups: ["n8n-order-intake"],
    allowed_scopes: ["mcp:read"],
    default_scope: "mcp:read",
    secret_env: "OAUTH_M2M_SECRET_N8N_INBOX_ORDERS",
    public_key_pem_env: "OAUTH_M2M_PUBKEY_N8N_INBOX_ORDERS",
    description:
      "Inbox-to-ERP order intake worker (read-only recon + crm.get_account_health).",
  },
];

function normalizePem(raw?: string): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim().replace(/\\n/g, "\n");
  return trimmed.length > 0 ? trimmed : undefined;
}

function parseClientsJson(rawJson: string): Map<string, M2mClientCredentialConfig> {
  const out = new Map<string, M2mClientCredentialConfig>();
  if (!rawJson || !rawJson.trim()) return out;
  try {
    const parsed = JSON.parse(rawJson) as Record<string, Record<string, unknown>>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return out;
    for (const [clientId, entry] of Object.entries(parsed)) {
      if (!entry || typeof entry !== "object") continue;
      out.set(clientId, {
        secret:
          typeof entry.secret === "string" && entry.secret.trim().length > 0
            ? entry.secret.trim()
            : typeof entry.client_secret === "string" && entry.client_secret.trim().length > 0
              ? entry.client_secret.trim()
              : undefined,
        public_key_pem: normalizePem(
          typeof entry.public_key_pem === "string" ? entry.public_key_pem : undefined,
        ),
      });
    }
  } catch {
    // Ignore malformed JSON here; caller sees unconfigured client and rejects with 401.
  }
  return out;
}

export function resolveM2mClient(
  clientId: string,
  clientsJson = process.env.OAUTH_M2M_CLIENTS_JSON || "",
  env: NodeJS.ProcessEnv = process.env,
): ResolvedM2mClient | null {
  const def = M2M_WORKER_CLIENTS.find((c) => c.client_id === clientId);
  if (!def) return null;

  const jsonMap = parseClientsJson(clientsJson);
  const fromJson = jsonMap.get(clientId);
  const envSecret = env[def.secret_env]?.trim();
  const envPubKey = normalizePem(env[def.public_key_pem_env]);

  return {
    ...def,
    secret: fromJson?.secret || envSecret || undefined,
    public_key_pem: fromJson?.public_key_pem || envPubKey || undefined,
  };
}

/**
 * Constant-time secret check using SHA-256 digests so secret length is never leaked.
 */
export function verifyM2mClientSecret(
  providedSecret: string,
  configuredSecret: string,
): boolean {
  if (!providedSecret || !configuredSecret) return false;
  return constantTimeHexEqual(sha256Hex(providedSecret), sha256Hex(configuredSecret));
}

export function validateM2mRequestedScope(
  client: M2mClientDefinition,
  requestedScope?: string,
): { ok: true; scope: string } | { ok: false; error: string } {
  const trimmed = (requestedScope || "").trim();
  if (!trimmed) {
    return { ok: true, scope: client.default_scope };
  }
  const tokens = Array.from(new Set(trimmed.split(/\s+/).filter(Boolean)));
  const disallowed = tokens.filter((s) => !client.allowed_scopes.includes(s));
  if (disallowed.length > 0) {
    return {
      ok: false,
      error: `invalid_scope: client '${client.client_id}' is not authorized for scope(s): ${disallowed.join(", ")}.`,
    };
  }
  return { ok: true, scope: tokens.join(" ") };
}

function b64urlDecode(input: string): Buffer {
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

export interface ClientAssertionVerificationResult {
  jti: string;
  ttlSeconds: number;
}

/**
 * RFC 7523 `private_key_jwt` assertion verification (RS256).
 * Validates header alg, signature against client's pinned public key PEM,
 * iss/sub === client_id, aud match, exp/nbf/iat lifetime <= 300s, and non-empty jti.
 */
export function verifyPrivateKeyJwtAssertion(params: {
  assertion: string;
  expectedClientId: string;
  publicKeyPem: string;
  allowedAudiences: string[];
}): ClientAssertionVerificationResult {
  const parts = params.assertion.split(".");
  if (parts.length !== 3) {
    throw new Error("Malformed client_assertion JWT structure.");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header: { alg?: string; kid?: string };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(b64urlDecode(headerB64).toString("utf8")) as {
      alg?: string;
      kid?: string;
    };
    payload = JSON.parse(b64urlDecode(payloadB64).toString("utf8")) as Record<string, unknown>;
  } catch {
    throw new Error("Invalid JSON encoding in client_assertion JWT.");
  }

  if (header.alg !== "RS256") {
    throw new Error(`Unsupported client_assertion alg '${header.alg || "none"}'; expected RS256.`);
  }

  let pubKey: KeyObject;
  try {
    pubKey = createPublicKey(params.publicKeyPem);
  } catch {
    throw new Error("Configured client public key PEM is invalid.");
  }

  const verifier = createVerify("RSA-SHA256");
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  if (!verifier.verify(pubKey, b64urlDecode(sigB64))) {
    throw new Error("client_assertion RS256 signature verification failed.");
  }

  if (payload.iss !== params.expectedClientId || payload.sub !== params.expectedClientId) {
    throw new Error("client_assertion iss and sub must both match client_id.");
  }

  const audClaim = payload.aud;
  const audList = Array.isArray(audClaim)
    ? audClaim.map(String)
    : typeof audClaim === "string"
      ? [audClaim]
      : [];
  if (!audList.some((a) => params.allowedAudiences.includes(a))) {
    throw new Error("client_assertion aud does not match authorization server issuer/token endpoint.");
  }

  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= now) {
    throw new Error("client_assertion has expired.");
  }
  if (typeof payload.nbf === "number" && payload.nbf > now + 30) {
    throw new Error("client_assertion is not yet valid (nbf).");
  }
  if (typeof payload.iat === "number" && payload.iat > now + 30) {
    throw new Error("client_assertion iat is in the future.");
  }
  const issuedAt = typeof payload.iat === "number" ? payload.iat : now;
  if (payload.exp - issuedAt > 300 || payload.exp - now > 300) {
    throw new Error("client_assertion lifetime exceeds maximum of 300 seconds.");
  }
  const jti = typeof payload.jti === "string" ? payload.jti.trim() : "";
  if (!jti) {
    throw new Error("client_assertion must include a non-empty jti claim.");
  }

  return {
    jti,
    ttlSeconds: Math.max(30, Math.min(300, payload.exp - now)),
  };
}
