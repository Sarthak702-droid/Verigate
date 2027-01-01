"use client";

import { useMemo, useState } from "react";
import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { ArrowUpDown, RefreshCw, Search, Shield } from "lucide-react";
import { useConsole } from "@/components/ConsoleStore";
import {
  CopyButton,
  EmptyState,
  InspectorDrawer,
  PageHeader,
  SegmentedTabs,
  StatusBadge,
  toneForStatus,
} from "@/components/ui";
import { formatCurrency } from "@/lib/format";
import type { AccountRow, InvoiceRow } from "@/lib/api";

export default function ConnectedDataPage() {
  const { accounts, invoices, refreshAll } = useConsole();
  const [view, setView] = useState<"accounts" | "invoices">("accounts");
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [accountSorting, setAccountSorting] = useState<SortingState>([
    { id: "overdue_usd", desc: true },
  ]);
  const [invoiceSorting, setInvoiceSorting] = useState<SortingState>([
    { id: "amount_usd", desc: true },
  ]);
  const [selectedAccount, setSelectedAccount] = useState<AccountRow | null>(
    null,
  );
  const [selectedInvoice, setSelectedInvoice] = useState<InvoiceRow | null>(
    null,
  );

  async function handleRefresh() {
    setRefreshing(true);
    await refreshAll();
    setRefreshing(false);
  }

  const filteredAccounts = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return accounts;
    return accounts.filter(
      (a) =>
        a.account_name.toLowerCase().includes(q) ||
        a.account_id.toLowerCase().includes(q) ||
        a.region.toLowerCase().includes(q) ||
        a.deal_stage.toLowerCase().includes(q),
    );
  }, [accounts, query]);

  const filteredInvoices = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return invoices;
    return invoices.filter(
      (i) =>
        i.invoice_id.toLowerCase().includes(q) ||
        i.account_name.toLowerCase().includes(q) ||
        i.po_reference.toLowerCase().includes(q) ||
        i.status.toLowerCase().includes(q),
    );
  }, [invoices, query]);

  const totalOverdue = useMemo(
    () => filteredAccounts.reduce((acc, row) => acc + (row.overdue_usd || 0), 0),
    [filteredAccounts],
  );

  const totalInvoiceAmount = useMemo(
    () => filteredInvoices.reduce((acc, row) => acc + (row.amount_usd || 0), 0),
    [filteredInvoices],
  );

  const accountColumns = useMemo<ColumnDef<AccountRow>[]>(
    () => [
      {
        accessorKey: "account_name",
        header: "Account",
        cell: (info) => (
          <div className="flex items-center gap-2">
            <span className="font-medium text-ink">
              {info.getValue<string>()}
            </span>
            <span className="font-mono text-[10.5px] text-ink-subtle">
              {info.row.original.account_id}
            </span>
          </div>
        ),
      },
      {
        accessorKey: "region",
        header: "Region",
        cell: (info) => (
          <span className="font-mono text-[11.5px] text-ink-muted">
            {info.getValue<string>()}
          </span>
        ),
      },
      {
        accessorKey: "deal_stage",
        header: "Stage",
        cell: (info) => {
          const val = info.getValue<string>();
          return (
            <StatusBadge
              label={val}
              tone={toneForStatus(val)}
              mono
              dot={false}
            />
          );
        },
      },
      {
        accessorKey: "overdue_usd",
        header: () => <span className="block text-right">Overdue</span>,
        cell: (info) => {
          const val = info.getValue<number>();
          return (
            <span
              className={`block text-right font-mono text-[12px] tabular-nums ${
                val > 0 ? "font-medium text-ink" : "text-ink-subtle"
              }`}
            >
              {formatCurrency(val)}
            </span>
          );
        },
      },
      {
        accessorKey: "ssn_tax_id",
        header: "ssn_tax_id",
        cell: (info) => (
          <span className="font-mono text-[11.5px] text-ink-muted">
            {info.getValue<string>()}
          </span>
        ),
      },
      {
        accessorKey: "salary_notes",
        header: "salary_notes",
        cell: (info) => (
          <span className="block max-w-[260px] truncate text-[12px] text-ink-muted">
            {info.getValue<string>()}
          </span>
        ),
      },
    ],
    [],
  );

  const invoiceColumns = useMemo<ColumnDef<InvoiceRow>[]>(
    () => [
      {
        accessorKey: "invoice_id",
        header: "Invoice",
        cell: (info) => (
          <span className="font-mono text-[12px] font-medium text-ink">
            {info.getValue<string>()}
          </span>
        ),
      },
      {
        accessorKey: "account_name",
        header: "Account",
        cell: (info) => (
          <span className="font-medium text-ink">{info.getValue<string>()}</span>
        ),
      },
      {
        accessorKey: "po_reference",
        header: "PO Reference",
        cell: (info) => (
          <span className="font-mono text-[11.5px] text-ink-muted">
            {info.getValue<string>()}
          </span>
        ),
      },
      {
        accessorKey: "amount_usd",
        header: () => <span className="block text-right">Amount</span>,
        cell: (info) => (
          <span className="block text-right font-mono text-[12px] font-medium text-ink tabular-nums">
            {formatCurrency(info.getValue<number>())}
          </span>
        ),
      },
      {
        accessorKey: "credit_memo_usd",
        header: () => <span className="block text-right">Credit Memo</span>,
        cell: (info) => (
          <span className="block text-right font-mono text-[12px] text-ink-muted tabular-nums">
            {formatCurrency(info.getValue<number>())}
          </span>
        ),
      },
      {
        accessorKey: "status",
        header: "Status",
        cell: (info) => {
          const val = info.getValue<string>();
          return (
            <StatusBadge label={val} tone={toneForStatus(val)} mono />
          );
        },
      },
    ],
    [],
  );

  const accountsTable = useReactTable({
    data: filteredAccounts,
    columns: accountColumns,
    state: { sorting: accountSorting },
    onSortingChange: setAccountSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const invoicesTable = useReactTable({
    data: filteredInvoices,
    columns: invoiceColumns,
    state: { sorting: invoiceSorting },
    onSortingChange: setInvoiceSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  return (
    <div className="mx-auto max-w-[1360px] space-y-4">
      <PageHeader
        title="Connected Data"
        description="Source CRM and ERP tables synchronized into the gateway policy plane."
        actions={
          <button
            type="button"
            disabled={refreshing}
            onClick={() => void handleRefresh()}
            className="btn-secondary"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
            />
            Refresh
          </button>
        }
      />

      {/* Slim 1-line inline notice bar */}
      <div className="flex items-center gap-2 rounded-md border border-amber-200/80 bg-amber-50/70 px-3 py-1.5 text-[12px] text-amber-800 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-300">
        <Shield className="h-3.5 w-3.5 shrink-0" />
        <span className="truncate">
          Source columns <code className="font-mono text-[11px]">ssn_tax_id</code>{" "}
          and <code className="font-mono text-[11px]">salary_notes</code> are
          automatically scrubbed before returning to MCP clients. Click any row
          to inspect raw vs. redacted output.
        </span>
      </div>

      {/* Controls Bar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <SegmentedTabs
          value={view}
          onChange={setView}
          layoutGroup="connected-data-tabs"
          ariaLabel="Connected data view"
          items={[
            { value: "accounts", label: `Accounts (${accounts.length})` },
            { value: "invoices", label: `Invoices (${invoices.length})` },
          ]}
        />

        <div className="flex flex-wrap items-center gap-3">
          <span className="font-mono text-[12px] text-ink-muted tabular-nums">
            {view === "accounts"
              ? `${formatCurrency(totalOverdue)} overdue`
              : `${formatCurrency(totalInvoiceAmount)} billed`}
          </span>
          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-subtle" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label={
                view === "accounts" ? "Search accounts" : "Search invoices"
              }
              placeholder="Filter records…"
              className="input-clean pl-8"
            />
          </div>
        </div>
      </div>

      {/* Table Surface */}
      {view === "accounts" ? (
        filteredAccounts.length === 0 ? (
          <EmptyState
            title="No matching accounts"
            description="Adjust your search filter to see connected CRM records."
          />
        ) : (
          <div className="vg-card overflow-hidden">
            <div className="max-h-[620px] overflow-auto">
              <table className="w-full text-left text-[12.5px]">
                <thead className="sticky top-0 z-10 border-b border-line bg-surface text-[11px] font-medium text-ink-muted">
                  {accountsTable.getHeaderGroups().map((hg) => (
                    <tr key={hg.id}>
                      {hg.headers.map((header) => {
                        const isRight = header.id === "overdue_usd";
                        return (
                          <th
                            key={header.id}
                            className="whitespace-nowrap px-4 py-2.5 font-medium"
                          >
                            <button
                              type="button"
                              onClick={header.column.getToggleSortingHandler()}
                              className={`inline-flex items-center gap-1 transition-colors hover:text-ink ${
                                isRight ? "ml-auto flex" : ""
                              }`}
                            >
                              {flexRender(
                                header.column.columnDef.header,
                                header.getContext(),
                              )}
                              <ArrowUpDown className="h-3 w-3 opacity-50" />
                            </button>
                          </th>
                        );
                      })}
                    </tr>
                  ))}
                </thead>
                <tbody className="divide-y divide-line">
                  {accountsTable.getRowModel().rows.map((row) => {
                    const selected =
                      selectedAccount?.account_id === row.original.account_id;
                    return (
                      <tr
                        key={row.id}
                        tabIndex={0}
                        onClick={() => {
                          setSelectedInvoice(null);
                          setSelectedAccount(row.original);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setSelectedInvoice(null);
                            setSelectedAccount(row.original);
                          }
                        }}
                        className={`h-10 cursor-pointer transition-colors ${
                          selected
                            ? "bg-[var(--vg-row-selected)]"
                            : "hover:bg-[var(--vg-row-hover)]"
                        }`}
                      >
                        {row.getVisibleCells().map((cell) => (
                          <td
                            key={cell.id}
                            className="whitespace-nowrap px-4 py-2"
                          >
                            {flexRender(
                              cell.column.columnDef.cell,
                              cell.getContext(),
                            )}
                          </td>
                        ))}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )
      ) : filteredInvoices.length === 0 ? (
        <EmptyState
          title="No matching invoices"
          description="Adjust your search filter to see connected ERP invoices."
        />
      ) : (
        <div className="vg-card overflow-hidden">
          <div className="max-h-[620px] overflow-auto">
            <table className="w-full text-left text-[12.5px]">
              <thead className="sticky top-0 z-10 border-b border-line bg-surface text-[11px] font-medium text-ink-muted">
                {invoicesTable.getHeaderGroups().map((hg) => (
                  <tr key={hg.id}>
                    {hg.headers.map((header) => {
                      const isRight =
                        header.id === "amount_usd" ||
                        header.id === "credit_memo_usd";
                      return (
                        <th
                          key={header.id}
                          className="whitespace-nowrap px-4 py-2.5 font-medium"
                        >
                          <button
                            type="button"
                            onClick={header.column.getToggleSortingHandler()}
                            className={`inline-flex items-center gap-1 transition-colors hover:text-ink ${
                              isRight ? "ml-auto flex" : ""
                            }`}
                          >
                            {flexRender(
                              header.column.columnDef.header,
                              header.getContext(),
                            )}
                            <ArrowUpDown className="h-3 w-3 opacity-50" />
                          </button>
                        </th>
                      );
                    })}
                  </tr>
                ))}
              </thead>
              <tbody className="divide-y divide-line">
                {invoicesTable.getRowModel().rows.map((row) => {
                  const selected =
                    selectedInvoice?.invoice_id === row.original.invoice_id;
                  return (
                    <tr
                      key={row.id}
                      tabIndex={0}
                      onClick={() => {
                        setSelectedAccount(null);
                        setSelectedInvoice(row.original);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelectedAccount(null);
                          setSelectedInvoice(row.original);
                        }
                      }}
                      className={`h-10 cursor-pointer transition-colors ${
                        selected
                          ? "bg-[var(--vg-row-selected)]"
                          : "hover:bg-[var(--vg-row-hover)]"
                      }`}
                    >
                      {row.getVisibleCells().map((cell) => (
                        <td
                          key={cell.id}
                          className="whitespace-nowrap px-4 py-2"
                        >
                          {flexRender(
                            cell.column.columnDef.cell,
                            cell.getContext(),
                          )}
                        </td>
                      ))}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Account Inspector Drawer with Raw vs Redacted PII diff */}
      <InspectorDrawer
        open={Boolean(selectedAccount)}
        onClose={() => setSelectedAccount(null)}
        title={selectedAccount?.account_name || ""}
        subtitle={`${selectedAccount?.account_id || ""} · Raw vs. gateway-redacted projection`}
        widthClass="max-w-lg"
      >
        {selectedAccount && (
          <div className="space-y-4 text-[12.5px]">
            <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-line pb-4">
              <div>
                <dt className="text-[11px] text-ink-subtle">Region</dt>
                <dd className="mt-0.5 font-mono text-ink">
                  {selectedAccount.region}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Deal Stage</dt>
                <dd className="mt-0.5">
                  <StatusBadge
                    label={selectedAccount.deal_stage}
                    tone={toneForStatus(selectedAccount.deal_stage)}
                    mono
                    dot={false}
                  />
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Overdue Balance</dt>
                <dd className="mt-0.5 font-mono font-semibold text-ink tabular-nums">
                  {formatCurrency(selectedAccount.overdue_usd)}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Tax ID Policy</dt>
                <dd className="mt-0.5">
                  <StatusBadge label="AUTO-REDACT" tone="rose" mono dot={false} />
                </dd>
              </div>
            </dl>

            <div className="space-y-2">
              <div className="text-[11.5px] font-semibold text-ink">
                Raw vs. Redacted PII Diff
              </div>
              <div className="overflow-hidden rounded-md border border-line font-mono text-[11px]">
                <div className="border-b border-line bg-rose-500/10 px-3 py-2 text-rose-700 dark:text-rose-300">
                  - ssn_tax_id: &quot;{selectedAccount.ssn_tax_id}&quot;
                </div>
                <div className="border-b border-line bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300">
                  + ssn_tax_id: &quot;[REDACTED_PII:TAX_ID]&quot;
                </div>
                <div className="border-b border-line bg-rose-500/10 px-3 py-2 text-rose-700 dark:text-rose-300">
                  - salary_notes: &quot;{selectedAccount.salary_notes}&quot;
                </div>
                <div className="bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300">
                  + salary_notes: &quot;[REDACTED_PII:COMPENSATION]&quot;
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11.5px] text-ink-muted">
                  last_email_snippet (wrapped in &lt;data&gt;)
                </span>
                <CopyButton value={selectedAccount.last_email_snippet || ""} />
              </div>
              <p className="rounded-md border border-line bg-[var(--vg-code-bg)] p-3 font-mono text-[11px] leading-relaxed text-ink-muted">
                &lt;data untrusted=&quot;true&quot;&gt;
                {selectedAccount.last_email_snippet || "No snippet recorded."}
                &lt;/data&gt;
              </p>
            </div>
          </div>
        )}
      </InspectorDrawer>

      {/* Invoice Inspector Drawer */}
      <InspectorDrawer
        open={Boolean(selectedInvoice)}
        onClose={() => setSelectedInvoice(null)}
        title={selectedInvoice?.invoice_id || ""}
        subtitle={`${selectedInvoice?.account_name || ""} · PO Reconciliation`}
        widthClass="max-w-md"
      >
        {selectedInvoice && (
          <div className="space-y-4 text-[12.5px]">
            <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-line pb-4">
              <div>
                <dt className="text-[11px] text-ink-subtle">Status</dt>
                <dd className="mt-0.5">
                  <StatusBadge
                    label={selectedInvoice.status}
                    tone={toneForStatus(selectedInvoice.status)}
                    mono
                  />
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">PO Reference</dt>
                <dd className="mt-0.5 font-mono text-ink">
                  {selectedInvoice.po_reference}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Invoice Amount</dt>
                <dd className="mt-0.5 font-mono font-semibold text-ink tabular-nums">
                  {formatCurrency(selectedInvoice.amount_usd)}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">PO Amount</dt>
                <dd className="mt-0.5 font-mono text-ink tabular-nums">
                  {formatCurrency(selectedInvoice.po_amount_usd)}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Credit Applied</dt>
                <dd className="mt-0.5 font-mono text-ink tabular-nums">
                  {formatCurrency(selectedInvoice.credit_memo_usd)}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-subtle">Variance</dt>
                <dd className="mt-0.5 font-mono font-medium text-ink tabular-nums">
                  {formatCurrency(
                    selectedInvoice.amount_usd -
                      selectedInvoice.po_amount_usd -
                      selectedInvoice.credit_memo_usd,
                  )}
                </dd>
              </div>
            </dl>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11.5px] font-medium text-ink-muted">
                  ERP Record JSON
                </span>
                <CopyButton
                  value={JSON.stringify(selectedInvoice, null, 2)}
                  toastMessage="Invoice JSON copied"
                />
              </div>
              <pre className="overflow-x-auto rounded-md border border-line bg-[var(--vg-code-bg)] p-3 font-mono text-[11px] leading-relaxed text-ink">
                {JSON.stringify(selectedInvoice, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </InspectorDrawer>
    </div>
  );
}
