import { Injectable, Logger, OnModuleInit } from "@nestjs/common";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import * as yaml from "js-yaml";
import type { RbacPolicyRule } from "@verigate/shared-types";
import { GatewayConfigService } from "../config/gateway-config.service";

interface PolicyFile {
  version: string;
  default_effect: "ALLOW" | "DENY";
  rules: RbacPolicyRule[];
}

export interface RbacDecision {
  allowed: boolean;
  policyVersion: string;
  matchedGroup: string | null;
  piiRedactionRules: string[];
  hitlApproverGroup: string | null;
  maxAmountThreshold: number | null;
  reason: string;
}

/**
 * Default-Deny RBAC Policy Engine backed by O(1) lookup map
 * keyed by `${idp_group}::${tool_name}`.
 */
@Injectable()
export class RbacPolicyService implements OnModuleInit {
  private readonly logger = new Logger(RbacPolicyService.name);
  private version = "unknown";
  private defaultEffect: "ALLOW" | "DENY" = "DENY";
  private rules: RbacPolicyRule[] = [];
  private ruleMap = new Map<string, RbacPolicyRule>();

  constructor(private readonly cfg: GatewayConfigService) {}

  onModuleInit(): void {
    this.loadPolicies();
  }

  private loadPolicies(): void {
    const filePath = resolve(this.cfg.config.manifestsDir, "policies.default.yaml");
    const parsed = yaml.load(readFileSync(filePath, "utf8")) as PolicyFile;
    this.version = parsed.version;
    this.defaultEffect = parsed.default_effect || "DENY";
    this.rules = parsed.rules || [];
    this.ruleMap.clear();
    for (const r of this.rules) {
      this.ruleMap.set(`${r.idp_group}::${r.tool_name}`, r);
    }
    this.logger.log(
      `Loaded ${this.rules.length} RBAC rules (version=${this.version}, default=${this.defaultEffect}).`,
    );
  }

  getAllPolicies(): { version: string; default_effect: string; rules: RbacPolicyRule[] } {
    return {
      version: this.version,
      default_effect: this.defaultEffect,
      rules: [...this.rules],
    };
  }

  evaluate(idpGroups: string[], toolName: string, amountUsd?: number): RbacDecision {
    // Reject non-positive, NaN, or Infinity financial amounts (credit-memo reversal exploit)
    if (amountUsd !== undefined) {
      if (typeof amountUsd !== "number" || !Number.isFinite(amountUsd) || amountUsd <= 0) {
        return {
          allowed: false,
          policyVersion: this.version,
          matchedGroup: null,
          piiRedactionRules: [],
          hitlApproverGroup: null,
          maxAmountThreshold: null,
          reason: `Invalid financial amount '${amountUsd}': must be a finite positive number.`,
        };
      }
    }

    // Explicit DENY always wins
    for (const group of idpGroups) {
      const rule = this.ruleMap.get(`${group}::${toolName}`);
      if (rule && rule.effect === "DENY") {
        return {
          allowed: false,
          policyVersion: rule.policy_version,
          matchedGroup: group,
          piiRedactionRules: rule.pii_redaction_rules || [],
          hitlApproverGroup: rule.hitl_approver_group || null,
          maxAmountThreshold: rule.max_amount_threshold ?? null,
          reason: `Explicit DENY rule for group '${group}' on tool '${toolName}'.`,
        };
      }
    }

    for (const group of idpGroups) {
      const rule = this.ruleMap.get(`${group}::${toolName}`);
      if (rule && rule.effect === "ALLOW") {
        if (
          typeof amountUsd === "number" &&
          typeof rule.max_amount_threshold === "number" &&
          amountUsd > rule.max_amount_threshold
        ) {
          return {
            allowed: false,
            policyVersion: rule.policy_version,
            matchedGroup: group,
            piiRedactionRules: rule.pii_redaction_rules || [],
            hitlApproverGroup: rule.hitl_approver_group || null,
            maxAmountThreshold: rule.max_amount_threshold,
            reason: `Amount $${amountUsd} exceeds policy threshold $${rule.max_amount_threshold} for group '${group}'.`,
          };
        }
        return {
          allowed: true,
          policyVersion: rule.policy_version,
          matchedGroup: group,
          piiRedactionRules: rule.pii_redaction_rules || [],
          hitlApproverGroup: rule.hitl_approver_group || null,
          maxAmountThreshold: rule.max_amount_threshold ?? null,
          reason: `Allowed via explicit rule for IdP group '${group}'.`,
        };
      }
    }

    return {
      allowed: false,
      policyVersion: this.version,
      matchedGroup: null,
      piiRedactionRules: ["SSN", "EIN", "IBAN", "CREDIT_CARD", "SALARY_NOTES", "EMAIL", "PHONE"],
      hitlApproverGroup: null,
      maxAmountThreshold: null,
      reason: `Default-Deny: IdP groups [${idpGroups.join(", ") || "none"}] lack entitlement for '${toolName}'.`,
    };
  }
}
