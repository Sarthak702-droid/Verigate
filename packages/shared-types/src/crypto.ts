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

export function computeHitlPayloadHmac(
  params: {
    requestId: string;
    toolName: string;
    canonicalArgsHash: string;
    requesterPrincipal: string;
    policyVersion: string;
    expiresAt: string;
  },
  secret: string,
): string {
  const composite = [
    params.requestId,
    params.toolName,
    params.canonicalArgsHash,
    params.requesterPrincipal,
    params.policyVersion,
    params.expiresAt,
  ].join("|");
  return hmacSha256Hex(composite, secret);
}
