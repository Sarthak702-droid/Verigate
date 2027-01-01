import { Injectable } from "@nestjs/common";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { computeHitlPayloadHmac, constantTimeHexEqual } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";

@Injectable()
export class HmacSignerService {
  private readonly keyBytes: Buffer;

  constructor(private readonly cfg: GatewayConfigService) {
    const rawHex = this.cfg.config.hitlPayloadEncKey;
    const candidate = Buffer.from(rawHex, "hex");
    this.keyBytes =
      candidate.length === 32 ? candidate : Buffer.alloc(32, rawHex || "verigate-dev-key");
  }

  signPayload(params: {
    tenantId?: string;
    keyId?: string;
    requestId: string;
    toolName: string;
    canonicalArgsHash: string;
    requesterPrincipal: string;
    policyVersion: string;
    expiresAt: string;
  }): string {
    return computeHitlPayloadHmac(params, this.cfg.config.hitlHmacSecret);
  }

  verifyPayload(
    params: {
      tenantId?: string;
      keyId?: string;
      requestId: string;
      toolName: string;
      canonicalArgsHash: string;
      requesterPrincipal: string;
      policyVersion: string;
      expiresAt: string;
    },
    expectedHmac: string,
  ): boolean {
    const computed = this.signPayload(params);
    return constantTimeHexEqual(computed, expectedHmac);
  }

  encryptArgs(args: Record<string, unknown>): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.keyBytes, iv);
    const plaintext = Buffer.from(JSON.stringify(args), "utf8");
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([iv, tag, encrypted]).toString("base64");
  }

  decryptArgs(encoded: string): Record<string, unknown> {
    const buf = Buffer.from(encoded, "base64");
    const iv = buf.subarray(0, 12);
    const tag = buf.subarray(12, 28);
    const ciphertext = buf.subarray(28);
    const decipher = createDecipheriv("aes-256-gcm", this.keyBytes, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return JSON.parse(decrypted.toString("utf8")) as Record<string, unknown>;
  }
}
