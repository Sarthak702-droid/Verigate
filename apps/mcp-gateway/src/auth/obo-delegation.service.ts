import { Injectable } from "@nestjs/common";
import type { DelegationChain } from "@verigate/shared-types";
import type { AuthenticatedPrincipal } from "./jwks-verifier.service";

const OBO_CAPABLE_SYSTEMS = new Set(["salesforce", "netsuite", "hubspot", "mock_erp"]);

/**
 * RFC 8693 On-Behalf-Of (OBO) Token Delegation Service.
 * Ensures downstream CRM/ERP calls carry verified human identity attribution
 * instead of a blind shared admin API key.
 */
@Injectable()
export class OboDelegationService {
  buildDelegationChain(
    principal: AuthenticatedPrincipal,
    downstreamSystem: string,
    requestId: string,
  ): DelegationChain {
    const supportsObo = OBO_CAPABLE_SYSTEMS.has(downstreamSystem);
    return {
      idp_provider: principal.idp_provider,
      issuer: principal.iss,
      subject: principal.sub,
      email: principal.email,
      groups: principal.groups,
      token_mode: supportsObo ? "OBO_RFC8693" : "SCOPED_GROUP_SERVICE_ACCOUNT",
      delegated_scope: supportsObo
        ? `obo:${downstreamSystem}:read_scoped`
        : `ro_sa:${principal.groups[0] || "none"}:${downstreamSystem}`,
      jti: principal.jti,
      request_id: requestId,
    };
  }
}
