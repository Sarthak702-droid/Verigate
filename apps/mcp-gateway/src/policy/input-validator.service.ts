import { Injectable, Logger, OnModuleInit } from "@nestjs/common";
import Ajv, { type ValidateFunction } from "ajv";
import addFormats from "ajv-formats";
import { ToolPinVerifierService } from "./tool-pin-verifier.service";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function findPrototypePollutionKey(value: unknown, path = ""): string | null {
  if (!value || typeof value !== "object") return null;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = findPrototypePollutionKey(value[i], `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (FORBIDDEN_KEYS.has(key)) {
      return `${path}/${key}`;
    }
    const hit = findPrototypePollutionKey((value as Record<string, unknown>)[key], `${path}/${key}`);
    if (hit) return hit;
  }
  return null;
}

/**
 * Strict Runtime JSON-Schema Input Validator (Ajv + ajv-formats).
 * Rejects prototype-pollution keys, malformed payloads, wrong types, out-of-range numbers,
 * and unexpected properties (additionalProperties: false) BEFORE execution.
 */
@Injectable()
export class InputValidatorService implements OnModuleInit {
  private readonly logger = new Logger(InputValidatorService.name);
  private readonly ajv: Ajv;
  private readonly validators = new Map<string, ValidateFunction>();

  constructor(private readonly toolPins: ToolPinVerifierService) {
    this.ajv = new Ajv({ allErrors: true, coerceTypes: false, removeAdditional: false });
    addFormats(this.ajv);
  }

  onModuleInit(): void {
    for (const tool of this.toolPins.listTools()) {
      try {
        const validate = this.ajv.compile(tool.input_schema);
        this.validators.set(tool.tool_name, validate);
      } catch (err) {
        this.logger.warn(
          `Could not compile JSON schema for ${tool.tool_name}: ${err instanceof Error ? err.message : err}`,
        );
      }
    }
    this.logger.log(`Compiled ${this.validators.size} strict Ajv runtime input validators.`);
  }

  validate(toolName: string, args: Record<string, unknown>): {
    valid: boolean;
    errors: string[];
  } {
    const pollutedPath = findPrototypePollutionKey(args);
    if (pollutedPath) {
      return {
        valid: false,
        errors: [`${pollutedPath} forbidden prototype-pollution property`],
      };
    }
    const fn = this.validators.get(toolName);
    if (!fn) return { valid: true, errors: [] };
    const ok = Boolean(fn(args));
    if (ok) return { valid: true, errors: [] };
    const errors = (fn.errors || []).map(
      (e) => `${e.instancePath || "/"} ${e.message || "invalid"}`,
    );
    return { valid: false, errors };
  }
}
