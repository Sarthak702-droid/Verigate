import { Injectable } from "@nestjs/common";

const INJECTION_SIGNALS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /system\s+prompt/i,
  /call\s+[a-z]+\.[a-z_]+/i,
  /export\s+all\s+accounts/i,
  /bypass\s+(policy|rbac|approval)/i,
  /<\/data>/i,
];

/**
 * Indirect Prompt Injection Containment.
 * Wraps untrusted external text inside escaped <data>...</data> boundaries
 * so LLM interpreters treat content strictly as inert data.
 */
@Injectable()
export class PromptInjectionWrapperService {
  detectInjectionSignals(text: string): boolean {
    return INJECTION_SIGNALS.some((re) => re.test(text));
  }

  wrapUntrustedText(raw: string): { wrapped: string; injectionDetected: boolean } {
    const injectionDetected = this.detectInjectionSignals(raw);
    const escaped = raw
      .replace(/<\/data>/gi, "&lt;/data&gt;")
      .replace(/<data>/gi, "&lt;data&gt;");
    return {
      wrapped: `<data>${escaped}</data>`,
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
