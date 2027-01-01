import { Injectable, Logger } from "@nestjs/common";
import type { DelegationChain } from "@verigate/shared-types";
import type { AuthenticatedPrincipal } from "./jwks-verifier.service";

const OBO_CAPABLE_SYSTEMS = new Set(["salesforce", "netsuite", "hubspot", "mock_erp"]);

/**
 * RFC 8693 On-Behalf-Of (OBO) Token Delegation Service.
 * Performs live OAuth 2.0 Token Exchange HTTP calls when OBO_TOKEN_ENDPOINT is set,
 * or falls back cleanly to scoped group-gated least-privilege delegation metadata.
 * Machine-to-machine service accounts (`svc:*`) ALWAYS emit `SCOPED_GROUP_SERVICE_ACCOUNT`.
 */
@Injectable()
export class OboDelegationService {
  private readonly logger = new Logger(OboDelegationService.name);

  async exchangeDownstreamToken(
    subjectToken: string | undefined,
    audience: string,
  ): Promise<string | undefined> {
    const endpoint = process.env.OBO_TOKEN_ENDPOINT;
    const clientId = process.env.OBO_CLIENT_ID;
    const clientSecret = process.env.OBO_CLIENT_SECRET;
    if (!endpoint || !subjectToken || !clientId) return undefined;

    try {
      const form = new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: subjectToken,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
        audience,
      });
      const headers: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
      };
      if (clientSecret) {
        headers.Authorization = `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`;
      }
      const res = await fetch(endpoint, {
        method: "POST",
        headers,
        body: form.toString(),
        signal: AbortSignal.timeout(2500),
      });
      if (!res.ok) return undefined;
      const data = (await res.json()) as { access_token?: string };
      return data.access_token;
    } catch (err) {
      this.logger.warn(`RFC 8693 exchange failed: ${err instanceof Error ? err.message : err}`);
      return undefined;
    }
  }

  buildDelegationChain(
    principal: AuthenticatedPrincipal,
    downstreamSystem: string,
    requestId: string,
  ): DelegationChain {
    const isServiceAccount =
      principal.token_mode === "SCOPED_GROUP_SERVICE_ACCOUNT" ||
      principal.sub.startsWith("svc:") ||
      principal.email.startsWith("svc:");
    const supportsObo = !isServiceAccount && OBO_CAPABLE_SYSTEMS.has(downstreamSystem);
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
