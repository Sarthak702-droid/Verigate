import { Injectable, ServiceUnavailableException } from "@nestjs/common";
import { GatewayConfigService } from "../config/gateway-config.service";

// Invisible, zero-width, BiDi override, soft-hyphen & Unicode Tag characters (U+E0000-U+E007F)
const INVISIBLE_CHARS_REGEX = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/gu;

const SSN_REGEX = /\b\d{3}\s*-\s*\d{2}\s*-\s*\d{4}\b/g;
const EIN_REGEX = /\b\d{2}-\d{7}\b/g;
const IBAN_REGEX = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g;
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_REGEX = /\+?\d[\d\s().-]{8,17}\d/g;
const CARD_CANDIDATE_REGEX = /\b(?:\d[ -]*?){13,19}\b/g;
const EU_TAX_REGEX = /\b(?:DE|FR|NL|GB)\d{9,12}\b/g;

// Regional PII recognizers (Issue #6)
const UK_NINO_REGEX = /\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b/gi;
const DE_STEUER_ID_REGEX = /\b[1-9]\d(?:[\s-]?\d{3}){3}\b/g;
const NL_BSN_CANDIDATE_REGEX = /\b\d{9}\b/g;
const CH_AHV_REGEX = /\b756\.\d{4}\.\d{4}\.\d{2}\b/g;
const UAE_EMIRATES_ID_REGEX = /\b784-\d{4}-\d{7}-\d\b/g;
const IN_PAN_REGEX = /\b[A-Z]{5}\d{4}[A-Z]\b/g;
const IN_AADHAAR_REGEX = /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g;

export function normalizeAndStripInvisible(input: string): string {
  return input.normalize("NFKC").replace(INVISIBLE_CHARS_REGEX, "");
}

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

/** Dutch BSN 11-proef checksum to avoid false positives on arbitrary 9-digit integers. */
function passesBsn11Proef(digits: string): boolean {
  if (!/^\d{9}$/.test(digits) || digits === "000000000") return false;
  let sum = 0;
  for (let i = 0; i < 8; i++) {
    sum += Number(digits[i]) * (9 - i);
  }
  sum -= Number(digits[8]);
  return sum > 0 && sum % 11 === 0;
}

/**
 * Two-stage zero-egress in-VPC PII Redactor.
 * Stage 1: Unicode NFKC + invisible/BiDi strip + deterministic regex
 *          (US SSN/EIN, EU Tax, UK NINO, DE Steuer-ID, NL BSN, CH AHV, UAE Emirates ID,
 *           IN PAN/Aadhaar, IBAN, Luhn CC, email, phone) + field masking.
 * Stage 2: Optional local Microsoft Presidio ONNX NER container (fail-closed 503 on error/timeout).
 */
@Injectable()
export class PiiRedactorService {
  constructor(private readonly cfg: GatewayConfigService) {}

  redactString(input: string): { text: string; count: number } {
    let count = 0;
    let text = normalizeAndStripInvisible(input);

    const patterns: RegExp[] = [
      SSN_REGEX,
      EIN_REGEX,
      EU_TAX_REGEX,
      IBAN_REGEX,
      UAE_EMIRATES_ID_REGEX,
      CH_AHV_REGEX,
      UK_NINO_REGEX,
      IN_PAN_REGEX,
      IN_AADHAAR_REGEX,
      DE_STEUER_ID_REGEX,
      EMAIL_REGEX,
    ];

    for (const re of patterns) {
      text = text.replace(re, () => {
        count += 1;
        return "[REDACTED_PII]";
      });
    }

    text = text.replace(NL_BSN_CANDIDATE_REGEX, (match) => {
      if (passesBsn11Proef(match)) {
        count += 1;
        return "[REDACTED_PII]";
      }
      return match;
    });

    text = text.replace(CARD_CANDIDATE_REGEX, (match) => {
      const digits = match.replace(/[\s-]/g, "");
      if (passesLuhn(digits)) {
        count += 1;
        return "[REDACTED_PII]";
      }
      return match;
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

    // Optional Stage 2: Local in-VPC Microsoft Presidio ONNX NER container (FAIL-CLOSED)
    if (this.cfg.config.presidioNerUrl) {
      try {
        const res = await fetch(`${this.cfg.config.presidioNerUrl}/anonymize`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ payload: sanitized }),
          signal: AbortSignal.timeout(1200),
        });
        if (!res.ok) {
          throw new Error(`Presidio NER returned HTTP ${res.status}`);
        }
        const data = (await res.json()) as { payload?: T; redacted_count?: number };
        if (data.payload === undefined) {
          throw new Error("Presidio NER response missing payload field");
        }
        sanitized = data.payload;
        redactedCount += data.redacted_count || 0;
      } catch (err) {
        const detail = err instanceof Error ? err.message : "unknown error";
        throw new ServiceUnavailableException(
          `PII scrubber sidecar unavailable (fail-closed): ${detail}`,
        );
      }
    }

    return { sanitized, redactedCount };
  }
}
