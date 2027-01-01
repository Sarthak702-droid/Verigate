import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { generateSeedDataset, type MockAccount, type MockInvoice } from "./seed-data";

const PORT = Number(process.env.MOCK_ERP_PORT || 4100);
const dataset = generateSeedDataset();
const accounts: MockAccount[] = dataset.accounts;
const invoices: MockInvoice[] = dataset.invoices;
const processedIdempotencyKeys = new Map<string, unknown>();
let creditMemoWriteHits = 0;

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, X-Idempotency-Key, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
  });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

const server = createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, X-Idempotency-Key, Authorization",
      "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
    });
    res.end();
    return;
  }

  const url = new URL(req.url || "/", `http://localhost:${PORT}`);

  try {
    if (url.pathname === "/health" && req.method === "GET") {
      return sendJson(res, 200, {
        status: "ok",
        service: "verigate-mock-erp",
        accounts_count: accounts.length,
        invoices_count: invoices.length,
        credit_memo_hits: creditMemoWriteHits,
        credit_memo_unique_keys: processedIdempotencyKeys.size,
      });
    }

    if (url.pathname === "/api/accounts" && req.method === "GET") {
      const minOverdue = Number(url.searchParams.get("min_overdue_usd") || 0);
      const q = (url.searchParams.get("q") || "").toLowerCase();
      let filtered = accounts;
      if (minOverdue > 0) {
        filtered = filtered.filter((a) => a.overdue_usd >= minOverdue);
      }
      if (q) {
        filtered = filtered.filter(
          (a) =>
            a.account_name.toLowerCase().includes(q) ||
            a.account_id.toLowerCase().includes(q),
        );
      }
      return sendJson(res, 200, { total: filtered.length, accounts: filtered });
    }

    if (url.pathname === "/api/invoices" && req.method === "GET") {
      const accountName = (url.searchParams.get("account_name") || "").toLowerCase();
      const status = (url.searchParams.get("status") || "").toUpperCase();
      let filtered = invoices;
      if (accountName) {
        filtered = filtered.filter((i) =>
          i.account_name.toLowerCase().includes(accountName),
        );
      }
      if (status) {
        filtered = filtered.filter((i) => i.status === status);
      }
      return sendJson(res, 200, { total: filtered.length, invoices: filtered });
    }

    if (url.pathname === "/api/credit-memo" && req.method === "POST") {
      creditMemoWriteHits += 1;
      const idemKey = String(req.headers["x-idempotency-key"] || "");
      if (idemKey && processedIdempotencyKeys.has(idemKey)) {
        return sendJson(res, 200, processedIdempotencyKeys.get(idemKey));
      }
      const body = await readBody(req);
      const invoiceId = String(body.invoice_id || "");
      const amount = Number(body.amount_usd || 0);
      const newStatus = String(body.new_status || "credited").toUpperCase() ;
      const invoice = invoices.find((i) => i.invoice_id === invoiceId);
      if (!invoice) {
        return sendJson(res, 404, { error: `Invoice ${invoiceId} not found` });
      }
      invoice.credit_memo_usd += amount;
      invoice.status = newStatus === "CREDITED" || newStatus === "PARTIALLY_CREDITED" ? "CREDITED" : "OPEN";
      invoice.updated_at = new Date().toISOString();

      const account = accounts.find((a) => a.account_id === invoice.account_id);
      if (account) {
        account.overdue_usd = Math.max(0, account.overdue_usd - amount);
      }

      const result = {
        ok: true,
        invoice_id: invoice.invoice_id,
        account_name: invoice.account_name,
        credit_memo_applied_usd: amount,
        total_credit_memo_usd: invoice.credit_memo_usd,
        new_status: invoice.status,
        idempotent_key: idemKey || null,
        updated_at: invoice.updated_at,
      };
      if (idemKey) processedIdempotencyKeys.set(idemKey, result);
      return sendJson(res, 200, result);
    }

    if (url.pathname === "/api/accounts/stage" && req.method === "PATCH") {
      const body = await readBody(req);
      const accountId = String(body.account_id || "");
      const newStage = String(body.new_stage || "") as MockAccount["deal_stage"];
      const acc = accounts.find((a) => a.account_id === accountId);
      if (!acc) return sendJson(res, 404, { error: `Account ${accountId} not found` });
      const previousStage = acc.deal_stage;
      acc.deal_stage = newStage;
      return sendJson(res, 200, {
        ok: true,
        account_id: acc.account_id,
        account_name: acc.account_name,
        previous_stage: previousStage,
        new_stage: acc.deal_stage,
      });
    }

    if (url.pathname === "/api/invoices/status" && req.method === "PATCH") {
      const body = await readBody(req);
      const invoiceId = String(body.invoice_id || "");
      const status = String(body.status || "") ;
      const invoice = invoices.find((i) => i.invoice_id === invoiceId);
      if (!invoice) return sendJson(res, 404, { error: `Invoice ${invoiceId} not found` });
      const previousStatus = invoice.status;
      invoice.status = status as MockInvoice["status"];
      invoice.updated_at = new Date().toISOString();
      return sendJson(res, 200, {
        ok: true,
        invoice_id: invoice.invoice_id,
        previous_status: previousStatus,
        new_status: invoice.status,
      });
    }

    return sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    return sendJson(res, 500, {
      error: err instanceof Error ? err.message : "Internal mock ERP error",
    });
  }
});

server.listen(PORT, () => {
  console.log(
    `[verigate-mock-erp] Listening on http://localhost:${PORT} (${accounts.length} accounts, ${invoices.length} invoices)`,
  );
});

server.on("error", (error: NodeJS.ErrnoException) => {
  if (error.code !== "EADDRINUSE") {
    console.error(`[verigate-mock-erp] Failed to listen on port ${PORT}:`, error);
    process.exitCode = 1;
    return;
  }

  void fetch(`http://127.0.0.1:${PORT}/health`, {
    signal: AbortSignal.timeout(1000),
  })
    .then(async (response) => {
      if (!response.ok) return false;
      const body: unknown = await response.json();
      return (
        typeof body === "object" &&
        body !== null &&
        "service" in body &&
        body.service === "verigate-mock-erp"
      );
    })
    .then((isMockErpRunning) => {
      if (isMockErpRunning) {
        console.log(`[verigate-mock-erp] Already running on http://localhost:${PORT}`);
        return;
      }

      console.error(
        `[verigate-mock-erp] Port ${PORT} is already in use by another service. ` +
          `Stop that service or set MOCK_ERP_PORT to a free port.`,
      );
      process.exitCode = 1;
    })
    .catch((probeError: unknown) => {
      console.error(
        `[verigate-mock-erp] Port ${PORT} is already in use and the existing service could not be verified. ` +
          `Stop that service or set MOCK_ERP_PORT to a free port.`,
        probeError,
      );
      process.exitCode = 1;
    });
});
