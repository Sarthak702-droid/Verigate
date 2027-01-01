import { Injectable } from "@nestjs/common";
import { GatewayConfigService } from "../config/gateway-config.service";

const SSN_REGEX = /\b\d{3}-\d{2}-\d{4}\b/g;
const EIN_REGEX = /\b\d{2}-\d{7}\b/g;
const IBAN_REGEX = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g;
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_REGEX = /\+?\d[\d\s().-]{8,17}\d/g;
const CARD_CANDIDATE_REGEX = /\b(?:\d[ -]*?){13,19}\b/g;
const EU_TAX_REGEX = /\b(?:DE|FR|NL|GB)\d{9,12}\b/g;

function passesLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/**
 * Two-stage zero-egress in-VPC PII Redactor.
 * Stage 1: Deterministic compiled regex (SSN, EIN, EU Tax ID, IBAN, Luhn CC, email, phone) + field masking.
 * Stage 2: Optional local Microsoft Presidio ONNX NER container (when PRESIDIO_NER_URL is configured).
 */
@Injectable()
export class PiiRedactorService {
  constructor(private readonly cfg: GatewayConfigService) {}

  redactString(input: string): { text: string; count: number } {
    let count = 0;
    let text = input;

    text = text.replace(SSN_REGEX, () => {
      count += 1;
      return "[REDACTED_PII]";
    });
    text = text.replace(EIN_REGEX, () => {
      count += 1;
      return "[REDACTED_PII]";
    });
    text = text.replace(EU_TAX_REGEX, () => {
      count += 1;
      return "[REDACTED_PII]";
    });
    text = text.replace(IBAN_REGEX, () => {
      count += 1;
      return "[REDACTED_PII]";
    });
    text = text.replace(CARD_CANDIDATE_REGEX, (match) => {
      const digits = match.replace(/[\s-]/g, "");
      if (passesLuhn(digits)) {
        count += 1;
        return "[REDACTED_PII]";
      }
      return match;
    });
    text = text.replace(EMAIL_REGEX, () => {
      count += 1;
      return "[REDACTED_PII]";
    });
    text = text.replace(PHONE_REGEX, (match) => {
      if (match.replace(/\D/g, "").length >= 10) {
        count += 1;
        return "[REDACTED_PII]";
      }
      return match;
    });

    return { text, count };
  }

  async redactObject<T>(
    value: T,
    sensitiveFieldNames: Set<string>,
  ): Promise<{ sanitized: T; redactedCount: number }> {
    let redactedCount = 0;

    const walk = (node: unknown, key?: string): unknown => {
      if (node === null || node === undefined) return node;
      if (key && sensitiveFieldNames.has(key)) {
        if (typeof node === "string" && node.length > 0) {
          redactedCount += 1;
          return "[REDACTED_PII]";
        }
        if (typeof node === "number") {
          redactedCount += 1;
          return "[REDACTED_PII]";
        }
      }
      if (typeof node === "string") {
        const res = this.redactString(node);
        redactedCount += res.count;
        return res.text;
      }
      if (Array.isArray(node)) {
        return node.map((item) => walk(item));
      }
      if (typeof node === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          out[k] = walk(v, k);
        }
        return out;
      }
      return node;
    };

    let sanitized = walk(value) as T;

    // Optional Stage 2: Local in-VPC Microsoft Presidio ONNX NER container
    if (this.cfg.config.presidioNerUrl) {
      try {
        const res = await fetch(`${this.cfg.config.presidioNerUrl}/anonymize`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ payload: sanitized }),
          signal: AbortSignal.timeout(1200),
        });
        if (res.ok) {
          const data = (await res.json()) as { payload?: T; redacted_count?: number };
          if (data.payload) {
            sanitized = data.payload;
            redactedCount += data.redacted_count || 0;
          }
        }
      } catch {
        // Keep Stage 1 scrubbed result without leaking raw PII
      }
    }

    return { sanitized, redactedCount };
  }
}
