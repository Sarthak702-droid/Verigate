import { Injectable } from "@nestjs/common";
import type {
  ConnectorReadContext,
  McpDownstreamConnector,
} from "./connector.interface";

/**
 * HubSpot CRM REST Adapter (v3 API) — Scoped read with OBO/service token.
 */
@Injectable()
export class HubSpotConnector implements McpDownstreamConnector {
  readonly systemName = "hubspot";
  readonly supportsOboRfc8693 = true;

  private get baseUrl() {
    return process.env.HUBSPOT_API_BASE_URL || "https://api.hubapi.com";
  }

  private getAuthHeader(ctx?: ConnectorReadContext): string | null {
    const token = ctx?.delegatedToken || process.env.HUBSPOT_READ_TOKEN;
    return token ? `Bearer ${token}` : null;
  }

  async healthCheck(): Promise<boolean> {
    const auth = this.getAuthHeader();
    if (!auth) return false;
    try {
      const res = await fetch(`${this.baseUrl}/crm/v3/objects/companies?limit=1`, {
        headers: { Authorization: auth },
        signal: AbortSignal.timeout(2000),
      });
      return res.ok;
    } catch {
      return false;
    }
  }

  async read(
    operation: string,
    args: Record<string, unknown>,
    ctx: ConnectorReadContext,
  ): Promise<Array<Record<string, unknown>>> {
    const auth = this.getAuthHeader(ctx);
    if (!auth) {
      throw new Error("HubSpot adapter not configured: set HUBSPOT_READ_TOKEN or OBO token.");
    }
    const capped = Math.min(50, Math.max(1, ctx.limit || 25));
    const url =
      operation === "deals"
        ? `${this.baseUrl}/crm/v3/objects/deals?limit=${capped}`
        : `${this.baseUrl}/crm/v3/objects/companies?limit=${capped}`;
    const res = await fetch(url, {
      headers: { Authorization: auth, "Content-Type": "application/json" },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`HubSpot API HTTP ${res.status}`);
    const body = (await res.json()) as { results?: Array<Record<string, unknown>> };
    return (body.results || []).slice(0, capped).map((r) => ({ ...r, query_filter: args }));
  }
}

/**
 * Salesforce REST Adapter (v61.0) — RFC 8693 OBO-ready SOQL runner with hard LIMIT.
 */
@Injectable()
export class SalesforceConnector implements McpDownstreamConnector {
  readonly systemName = "salesforce";
  readonly supportsOboRfc8693 = true;

  async healthCheck(): Promise<boolean> {
    return Boolean(process.env.SALESFORCE_INSTANCE_URL && process.env.SALESFORCE_ACCESS_TOKEN);
  }

  async read(
    _operation: string,
    _args: Record<string, unknown>,
    ctx: ConnectorReadContext,
  ): Promise<Array<Record<string, unknown>>> {
    const instanceUrl = process.env.SALESFORCE_INSTANCE_URL;
    const token = ctx.delegatedToken || process.env.SALESFORCE_ACCESS_TOKEN;
    if (!instanceUrl || !token) {
      throw new Error("Salesforce adapter not configured: set SALESFORCE_INSTANCE_URL & token.");
    }
    const capped = Math.min(50, Math.max(1, ctx.limit || 25));
    const soql = encodeURIComponent(
      `SELECT Id, Name, AnnualRevenue, Rating FROM Account ORDER BY LastModifiedDate DESC LIMIT ${capped}`,
    );
    const res = await fetch(`${instanceUrl}/services/data/v61.0/query/?q=${soql}`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`Salesforce API HTTP ${res.status}`);
    const json = (await res.json()) as { records?: Array<Record<string, unknown>> };
    return (json.records || []).slice(0, capped);
  }
}

/**
 * NetSuite SuiteQL REST Adapter — Read-only invoice & vendor queries.
 */
@Injectable()
export class NetSuiteConnector implements McpDownstreamConnector {
  readonly systemName = "netsuite";
  readonly supportsOboRfc8693 = true;

  async healthCheck(): Promise<boolean> {
    return Boolean(process.env.NETSUITE_REST_URL && process.env.NETSUITE_BEARER_TOKEN);
  }

  async read(
    _operation: string,
    _args: Record<string, unknown>,
    ctx: ConnectorReadContext,
  ): Promise<Array<Record<string, unknown>>> {
    const url = process.env.NETSUITE_REST_URL;
    const token = ctx.delegatedToken || process.env.NETSUITE_BEARER_TOKEN;
    if (!url || !token) {
      throw new Error("NetSuite adapter not configured: set NETSUITE_REST_URL & token.");
    }
    const capped = Math.min(50, Math.max(1, ctx.limit || 25));
    const res = await fetch(`${url}/services/rest/query/v1/suiteql?limit=${capped}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        Prefer: "transient",
      },
      body: JSON.stringify({
        q: "SELECT id, tranid, entity, total, status FROM transaction WHERE type = 'CustInvc' ORDER BY trandate DESC",
      }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`NetSuite SuiteQL HTTP ${res.status}`);
    const json = (await res.json()) as { items?: Array<Record<string, unknown>> };
    return (json.items || []).slice(0, capped);
  }
}

/**
 * Xero Accounting API Adapter — Scoped read-only invoices.
 */
@Injectable()
export class XeroConnector implements McpDownstreamConnector {
  readonly systemName = "xero";
  readonly supportsOboRfc8693 = false;

  async healthCheck(): Promise<boolean> {
    return Boolean(process.env.XERO_TENANT_ID && process.env.XERO_READ_TOKEN);
  }

  async read(
    _operation: string,
    _args: Record<string, unknown>,
    ctx: ConnectorReadContext,
  ): Promise<Array<Record<string, unknown>>> {
    const tenantId = process.env.XERO_TENANT_ID;
    const token = process.env.XERO_READ_TOKEN;
    if (!tenantId || !token) {
      throw new Error("Xero adapter not configured: set XERO_TENANT_ID & XERO_READ_TOKEN.");
    }
    const capped = Math.min(50, Math.max(1, ctx.limit || 25));
    const res = await fetch("https://api.xero.com/api.xro/2.0/Invoices?page=1", {
      headers: {
        Authorization: `Bearer ${token}`,
        "Xero-tenant-id": tenantId,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`Xero API HTTP ${res.status}`);
    const json = (await res.json()) as { Invoices?: Array<Record<string, unknown>> };
    return (json.Invoices || []).slice(0, capped);
  }
}

/**
 * Qdrant Tier 3 Private RAG Connector.
 * Enforces mandatory identity-scoped metadata filter BEFORE nearest-neighbor search.
 */
@Injectable()
export class QdrantRagConnector {
  buildIdentityScopedFilter(params: {
    tenantId: string;
    idpGroups: string[];
    classification?: string;
  }): Record<string, unknown> {
    const must: Array<Record<string, unknown>> = [
      { key: "tenant_id", match: { value: params.tenantId } },
      { key: "allowed_idp_groups", match: { any: params.idpGroups } },
    ];
    if (params.classification) {
      must.push({ key: "classification", match: { value: params.classification } });
    }
    return { must };
  }

  async search(params: {
    vector: number[];
    tenantId: string;
    idpGroups: string[];
    limit?: number;
    classification?: string;
  }): Promise<Array<Record<string, unknown>>> {
    const url = process.env.QDRANT_URL || "http://localhost:6333";
    const collection = process.env.QDRANT_COLLECTION || "client_sop_rag";
    const filter = this.buildIdentityScopedFilter({
      tenantId: params.tenantId,
      idpGroups: params.idpGroups,
      classification: params.classification,
    });
    const res = await fetch(`${url}/collections/${collection}/points/search`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        vector: params.vector,
        filter,
        limit: Math.min(25, Math.max(1, params.limit || 5)),
        with_payload: true,
      }),
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) throw new Error(`Qdrant search HTTP ${res.status}`);
    const json = (await res.json()) as { result?: Array<Record<string, unknown>> };
    return json.result || [];
  }
}
