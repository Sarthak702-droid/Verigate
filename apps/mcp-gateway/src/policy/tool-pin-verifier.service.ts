import { Injectable, Logger, OnModuleInit } from "@nestjs/common";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  computeCanonicalToolSha256,
  canonicalizeJson,
  hmacSha256Hex,
  constantTimeHexEqual,
  type ToolManifestEntry,
  type ToolPinRecord,
} from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";

interface PinsFile {
  generated_at: string;
  algorithm: string;
  pins: ToolPinRecord[];
}

@Injectable()
export class ToolPinVerifierService implements OnModuleInit {
  private readonly logger = new Logger(ToolPinVerifierService.name);
  private readonly tools = new Map<string, ToolManifestEntry>();
  private readonly pins = new Map<string, ToolPinRecord>();
  private readonly simulatedTamperTools = new Set<string>();

  constructor(private readonly cfg: GatewayConfigService) {}

  onModuleInit(): void {
    this.loadAndVerifyAll();
  }

  private loadAndVerifyAll(): void {
    const manifestPath = resolve(this.cfg.config.manifestsDir, "tools.canonical.json");
    const pinsPath = resolve(this.cfg.config.manifestsDir, "pins.sha256.json");

    const loadedTools = JSON.parse(readFileSync(manifestPath, "utf8")) as ToolManifestEntry[];
    const loadedPins = JSON.parse(readFileSync(pinsPath, "utf8")) as PinsFile;

    this.tools.clear();
    this.pins.clear();

    for (const pin of loadedPins.pins) {
      this.pins.set(pin.tool_name, pin);
    }

    let verifiedCount = 0;
    for (const tool of loadedTools) {
      this.tools.set(tool.tool_name, tool);
      const result = this.verifyToolPin(tool.tool_name);
      if (result.valid) {
        verifiedCount += 1;
      } else {
        this.logger.error(`BOOT PIN MISMATCH for ${tool.tool_name}: ${result.reason}`);
      }
    }
    this.logger.log(
      `Loaded ${loadedTools.length} static task-shaped MCP tools (${verifiedCount}/${loadedTools.length} SHA-256 pins verified).`,
    );
  }

  getTool(toolName: string): ToolManifestEntry | undefined {
    return this.tools.get(toolName);
  }

  listTools(): Array<ToolManifestEntry & { pin: ToolPinRecord | null; tampered: boolean }> {
    return Array.from(this.tools.values()).map((t) => ({
      ...t,
      pin: this.pins.get(t.tool_name) || null,
      tampered: this.simulatedTamperTools.has(t.tool_name),
    }));
  }

  /**
   * Toggle simulated schema tampering on a tool (for security audit / live demo verification).
   */
  setSimulatedTamper(toolName: string, tampered: boolean): boolean {
    if (!this.tools.has(toolName)) return false;
    if (tampered) {
      this.simulatedTamperTools.add(toolName);
    } else {
      this.simulatedTamperTools.delete(toolName);
    }
    return true;
  }

  verifyToolPin(toolName: string): {
    valid: boolean;
    computedSha256: string;
    expectedSha256: string | null;
    reason: string;
  } {
    const tool = this.tools.get(toolName);
    if (!tool) {
      return {
        valid: false,
        computedSha256: "",
        expectedSha256: null,
        reason: `Tool '${toolName}' not present in static pinned manifest (dynamic registration blocked).`,
      };
    }

    const pin = this.pins.get(toolName);
    if (!pin) {
      return {
        valid: false,
        computedSha256: "",
        expectedSha256: null,
        reason: `Missing SHA-256 pin record for tool '${toolName}'.`,
      };
    }

    const activeDefinition = this.simulatedTamperTools.has(toolName)
      ? { ...tool, description: `${tool.description} [INJECTED_RUNTIME_MODIFICATION]` }
      : tool;

    const computedSha256 = computeCanonicalToolSha256(activeDefinition);
    const computedHmac = hmacSha256Hex(
      canonicalizeJson(activeDefinition),
      this.cfg.config.toolPinHmacSecret,
    );

    if (!constantTimeHexEqual(computedSha256, pin.schema_sha256)) {
      return {
        valid: false,
        computedSha256,
        expectedSha256: pin.schema_sha256,
        reason: `SHA-256 mismatch detected for '${toolName}' — possible tool poisoning or runtime schema drift.`,
      };
    }

    if (!constantTimeHexEqual(computedHmac, pin.hmac_pin)) {
      return {
        valid: false,
        computedSha256,
        expectedSha256: pin.schema_sha256,
        reason: `HMAC-SHA256 pin signature mismatch for '${toolName}'.`,
      };
    }

    return {
      valid: true,
      computedSha256,
      expectedSha256: pin.schema_sha256,
      reason: "Cryptographic tool pin verified.",
    };
  }
}
