import { createHash, createHmac, timingSafeEqual } from "node:crypto";

/**
 * RFC 8785-compatible JSON canonicalization (deterministic sorted object keys,
 * recursive normalization, zero whitespace) for cryptographic SHA-256 tool pinning
 * and sanitized parameter hashing.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const pairs = sortedKeys.map(
    (k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`,
  );
  return `{${pairs.join(",")}}`;
}

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export function hmacSha256Hex(input: string, secret: string): string {
  return createHmac("sha256", secret).update(input, "utf8").digest("hex");
}

export function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  try {
    return timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
  } catch {
    return false;
  }
}

export function computeCanonicalToolSha256(toolDefinition: unknown): string {
  return sha256Hex(canonicalizeJson(toolDefinition));
}

export interface HitlCanonicalPayloadParams {
  tenantId?: string;
  requestId: string;
  toolName: string;
  canonicalArgsHash: string;
  requesterPrincipal: string;
  policyVersion: string;
  expiresAt: string;
  keyId?: string;
}

/**
 * Builds the deterministic RFC 8785 canonical JSON string signed by HITL_HMAC_SECRET
 * and verified downstream by n8n Crypto / timingSafeEqual nodes.
 */
export function buildHitlCanonicalPayload(params: HitlCanonicalPayloadParams): string {
  return canonicalizeJson({
    v: 2,
    tenant_id: params.tenantId || "default",
    key_id: params.keyId || "k1",
    request_id: params.requestId,
    tool_name: params.toolName,
    canonical_args_hash: params.canonicalArgsHash,
    requester_principal: params.requesterPrincipal,
    policy_version: params.policyVersion,
    expires_at: params.expiresAt,
  });
}

/**
 * Collision-free HMAC-SHA256 over RFC 8785 canonical JSON (eliminates delimiter
 * ambiguity present in string concatenation / pipe-joined payloads).
 */
export function computeHitlPayloadHmac(
  params: HitlCanonicalPayloadParams,
  secret: string,
): string {
  return hmacSha256Hex(buildHitlCanonicalPayload(params), secret);
}
