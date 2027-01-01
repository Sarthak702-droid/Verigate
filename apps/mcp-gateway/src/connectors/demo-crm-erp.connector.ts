import { Injectable, Logger } from "@nestjs/common";
import {
  generateSeedDataset,
  type MockAccount,
  type MockInvoice,
} from "@verigate/demo-sandbox";
import { GatewayConfigService } from "../config/gateway-config.service";

@Injectable()
export class DemoCrmErpConnector {
  private readonly logger = new Logger(DemoCrmErpConnector.name);
  private readonly accounts: MockAccount[];
  private readonly invoices: MockInvoice[];
  private readonly processedKeys = new Map<string, Record<string, unknown>>();
  readonly sentEmailsLog: Array<{
    to_email: string;
    subject: string;
    body: string;
    sent_at: string;
    idempotency_key: string;
  }> = [];

  constructor(private readonly cfg: GatewayConfigService) {
    const seeded = generateSeedDataset();
    this.accounts = seeded.accounts;
    this.invoices = seeded.invoices;
  }

  private async tryFetchRemote<T>(path: string, init?: RequestInit): Promise<T | null> {
    if (!this.cfg.config.mockErpUrl) return null;
    try {
      const res = await fetch(`${this.cfg.config.mockErpUrl}${path}`, {
        ...init,
        signal: AbortSignal.timeout(1500),
      });
      if (!res.ok) return null;
      return (await res.json()) as T;
    } catch {
      return null;
    }
  }

  async getOverdueAccounts(minOverdueUsd = 25000): Promise<MockAccount[]> {
    const remote = await this.tryFetchRemote<{ accounts: MockAccount[] }>(
      `/api/accounts?min_overdue_usd=${encodeURIComponent(String(minOverdueUsd))}`,
    );
    if (remote) return remote.accounts;
    return this.accounts.filter((a) => a.overdue_usd >= minOverdueUsd);
  }

  async getAccountHealth(query: string): Promise<MockAccount[]> {
    const q = query.trim().toLowerCase();
    const remote = await this.tryFetchRemote<{ accounts: MockAccount[] }>(
      `/api/accounts?q=${encodeURIComponent(query)}`,
    );
    if (remote) return remote.accounts;
    return this.accounts.filter(
      (a) =>
        a.account_name.toLowerCase().includes(q) ||
        a.account_id.toLowerCase().includes(q),
    );
  }

  async getAllAccountsSnapshot(): Promise<{
    accounts: MockAccount[];
    invoices: MockInvoice[];
    sentEmails: Array<{ to_email: string; subject: string; body: string; sent_at: string; idempotency_key: string; }>;
  }> {
    const remoteAcc = await this.tryFetchRemote<{ accounts: MockAccount[] }>("/api/accounts");
    const remoteInv = await this.tryFetchRemote<{ invoices: MockInvoice[] }>("/api/invoices");
    return {
      accounts: remoteAcc ? remoteAcc.accounts : this.accounts,
      invoices: remoteInv ? remoteInv.invoices : this.invoices,
      sentEmails: this.sentEmailsLog,
    };
  }

  async getOpenInvoices(filters: {
    account_name?: string;
    status?: string;
  }): Promise<MockInvoice[]> {
    const params = new URLSearchParams();
    if (filters.account_name) params.set("account_name", filters.account_name);
    if (filters.status) params.set("status", filters.status);
    const remote = await this.tryFetchRemote<{ invoices: MockInvoice[] }>(
      `/api/invoices?${params.toString()}`,
    );
    if (remote) return remote.invoices;

    return this.invoices.filter((inv) => {
      if (
        filters.account_name &&
        !inv.account_name.toLowerCase().includes(filters.account_name.toLowerCase())
      ) {
        return false;
      }
      if (filters.status && inv.status !== filters.status.toUpperCase()) {
        return false;
      }
      return true;
    });
  }

  async draftInvoiceReconciliation(accountName: string): Promise<Array<Record<string, unknown>>> {
    const matched = await this.getOpenInvoices({ account_name: accountName });
    return matched.map((inv) => ({
      invoice_id: inv.invoice_id,
      account_name: inv.account_name,
      po_reference: inv.po_reference,
      invoice_amount_usd: inv.amount_usd,
      po_amount_usd: inv.po_amount_usd,
      variance_usd: Number((inv.amount_usd - inv.po_amount_usd).toFixed(2)),
      recommended_action:
        inv.amount_usd > inv.po_amount_usd
          ? `Propose credit memo of $${(inv.amount_usd - inv.po_amount_usd).toFixed(2)} via erp.issue_credit_memo (HITL required)`
          : "Matched to PO — safe to schedule payment.",
      status: inv.status,
      memo: inv.memo,
      customer_note: inv.customer_note,
      tax_id: inv.tax_id,
    }));
  }

  async buildDiffPreview(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<{ resourceId: string | null; diff: Record<string, unknown>; blastRadius: string }> {
    if (toolName === "erp.issue_credit_memo") {
      const invId = String(args.invoice_id || "");
      const amount = Number(args.amount_usd || 0);
      const accountName = String(args.account_name || "");
      const inv = (await this.getOpenInvoices({})).find((i) => i.invoice_id === invId);
      return {
        resourceId: invId || null,
        diff: {
          invoice_id: invId,
          account_name: accountName,
          before: {
            status: inv?.status || "OPEN",
            credit_memo_usd: inv?.credit_memo_usd ?? 0,
            open_balance_usd: inv?.amount_usd ?? null,
          },
          after: {
            status: String(args.new_status || "credited").toUpperCase(),
            credit_memo_usd: (inv?.credit_memo_usd ?? 0) + amount,
            open_balance_usd: inv ? Math.max(0, inv.amount_usd - amount) : null,
          },
        },
        blastRadius: `ERP credit memo issuance: $${amount.toLocaleString("en-US", { minimumFractionDigits: 2 })} on invoice ${invId} for ${accountName}.`,
      };
    }

    if (toolName === "crm.update_deal_stage") {
      const accountId = String(args.account_id || "");
      const acc = (await this.getAccountHealth(accountId))[0];
      return {
        resourceId: accountId || null,
        diff: {
          account_id: accountId,
          account_name: acc?.account_name || accountId,
          before: { deal_stage: acc?.deal_stage || "UNKNOWN" },
          after: { deal_stage: args.new_stage },
          reason: args.reason,
        },
        blastRadius: `CRM deal stage mutation for ${acc?.account_name || accountId}: ${acc?.deal_stage || "?"} -> ${String(args.new_stage)}.`,
      };
    }

    if (toolName === "billing.update_invoice") {
      const invId = String(args.invoice_id || "");
      const inv = (await this.getOpenInvoices({})).find((i) => i.invoice_id === invId);
      return {
        resourceId: invId || null,
        diff: {
          invoice_id: invId,
          before: { status: inv?.status || "OPEN" },
          after: { status: args.status },
          note: args.note || null,
        },
        blastRadius: `Invoice status update on ${invId}: ${inv?.status || "?"} -> ${String(args.status)}.`,
      };
    }

    return {
      resourceId: String(args.to_email || "external-comms"),
      diff: {
        to_email: args.to_email,
        subject: args.subject,
        body_preview: String(args.body || "").slice(0, 200),
      },
      blastRadius: `External customer email dispatch to ${String(args.to_email || "recipient")}.`,
    };
  }

  async executeApprovedWrite(
    toolName: string,
    args: Record<string, unknown>,
    idempotencyKey: string,
  ): Promise<Record<string, unknown>> {
    if (this.processedKeys.has(idempotencyKey)) {
      return this.processedKeys.get(idempotencyKey)!;
    }

    let result: Record<string, unknown>;

    if (toolName === "erp.issue_credit_memo") {
      const remote = await this.tryFetchRemote<Record<string, unknown>>("/api/credit-memo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Idempotency-Key": idempotencyKey,
        },
        body: JSON.stringify(args),
      });
      if (remote) {
        result = remote;
      } else {
        const inv = this.invoices.find((i) => i.invoice_id === args.invoice_id);
        const amount = Number(args.amount_usd || 0);
        if (!inv) {
          throw new Error(`Invoice ${String(args.invoice_id)} not found`);
        }
        inv.credit_memo_usd += amount;
        inv.status = "CREDITED";
        inv.updated_at = new Date().toISOString();
        const acc = this.accounts.find((a) => a.account_id === inv.account_id);
        if (acc) {
          acc.overdue_usd = Math.max(0, acc.overdue_usd - amount);
        }
        result = {
          ok: true,
          invoice_id: inv.invoice_id,
          account_name: inv.account_name,
          credit_memo_applied_usd: amount,
          new_status: inv.status,
          idempotency_key: idempotencyKey,
          updated_at: inv.updated_at,
        };
      }
    } else if (toolName === "crm.update_deal_stage") {
      const remote = await this.tryFetchRemote<Record<string, unknown>>("/api/accounts/stage", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(args),
      });
      if (remote) {
        result = remote;
      } else {
        const acc = this.accounts.find((a) => a.account_id === args.account_id);
        if (!acc) throw new Error(`Account ${String(args.account_id)} not found`);
        const prev = acc.deal_stage;
        acc.deal_stage = String(args.new_stage) as MockAccount["deal_stage"];
        result = {
          ok: true,
          account_id: acc.account_id,
          previous_stage: prev,
          new_stage: acc.deal_stage,
          idempotency_key: idempotencyKey,
        };
      }
    } else if (toolName === "billing.update_invoice") {
      const remote = await this.tryFetchRemote<Record<string, unknown>>("/api/invoices/status", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(args),
      });
      if (remote) {
        result = remote;
      } else {
        const inv = this.invoices.find((i) => i.invoice_id === args.invoice_id);
        if (!inv) throw new Error(`Invoice ${String(args.invoice_id)} not found`);
        const prev = inv.status;
        inv.status = String(args.status) as MockInvoice["status"];
        inv.updated_at = new Date().toISOString();
        result = {
          ok: true,
          invoice_id: inv.invoice_id,
          previous_status: prev,
          new_status: inv.status,
          idempotency_key: idempotencyKey,
        };
      }
    } else if (toolName === "comms.send_external_email") {
      const entry = {
        to_email: String(args.to_email),
        subject: String(args.subject),
        body: String(args.body),
        sent_at: new Date().toISOString(),
        idempotency_key: idempotencyKey,
      };
      this.sentEmailsLog.unshift(entry);
      result = { ok: true, dispatched: true, ...entry };
    } else {
      throw new Error(`Unsupported write tool: ${toolName}`);
    }

    this.processedKeys.set(idempotencyKey, result);
    this.logger.log(`Executed approved HITL write: ${toolName} (key=${idempotencyKey})`);
    return result;
  }
}
