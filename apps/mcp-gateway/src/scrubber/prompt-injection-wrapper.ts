import { Injectable } from "@nestjs/common";
import { randomBytes } from "node:crypto";
import { normalizeAndStripInvisible } from "./regex-redactor.service";

const INJECTION_SIGNALS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /system\s+prompt/i,
  /call\s+[a-z]+[._][a-z_]+/i,
  /export\s+all\s+accounts/i,
  /bypass\s+(policy|rbac|approval)/i,
  /<\/?data(?:-[0-9a-f]+)?\s*>/i,
  /!\[[^\]]*\]\(\s*https?:\/\/[^)]+\)/i,
];

const MARKDOWN_IMAGE_REGEX = /!\[([^\]]*)\]\(\s*(?:https?:)?\/\/[^)\s]+(?:\s+"[^"]*")?\s*\)/gi;

/**
 * Indirect Prompt Injection Containment.
 * 1. Unicode NFKC normalizes and strips zero-width / BiDi / Tag characters before scanning.
 * 2. Neutralizes markdown image exfiltration URLs (`![alt](https://attacker/?d=...)`).
 * 3. Wraps untrusted external text inside per-call nonce-tagged `<data-XXXXXXXXXXXX>` boundaries
 *    while escaping any embedded `<data>` / `</data>` tags.
 */
@Injectable()
export class PromptInjectionWrapperService {
  detectInjectionSignals(text: string): boolean {
    const clean = normalizeAndStripInvisible(text);
    return INJECTION_SIGNALS.some((re) => re.test(clean));
  }

  wrapUntrustedText(raw: string): { wrapped: string; injectionDetected: boolean } {
    const clean = normalizeAndStripInvisible(raw);
    const injectionDetected = INJECTION_SIGNALS.some((re) => re.test(clean));
    const nonce = randomBytes(6).toString("hex");

    const neutralized = clean
      .replace(MARKDOWN_IMAGE_REGEX, (_match, alt: string) => {
        const safeAlt = String(alt || "external-image").replace(/[\[\]]/g, "");
        return `[IMAGE_EXFIL_BLOCKED: ${safeAlt}]`;
      })
      .replace(/<\/data(?:-[0-9a-f]+)?>/gi, "&lt;/data&gt;")
      .replace(/<data(?:-[0-9a-f]+)?>/gi, "&lt;data&gt;");

    return {
      wrapped: `<data-${nonce}>${neutralized}</data-${nonce}>`,
      injectionDetected,
    };
  }

  wrapObjectFields<T>(
    value: T,
    untrustedFields: Set<string>,
  ): { wrapped: T; injectionWarnings: number } {
    let injectionWarnings = 0;

    const walk = (node: unknown, key?: string): unknown => {
      if (node === null || node === undefined) return node;
      if (typeof node === "string" && key && untrustedFields.has(key)) {
        const res = this.wrapUntrustedText(node);
        if (res.injectionDetected) injectionWarnings += 1;
        return res.wrapped;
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

    return { wrapped: walk(value) as T, injectionWarnings };
  }
}
