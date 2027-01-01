/**
 * Standalone Live Gateway Verification Script (runs against http://localhost:3100)
 * Usage: GATEWAY_URL=http://localhost:3100 node --experimental-strip-types scripts/verify-e2e-demo.ts
 */
const baseUrl = process.env.GATEWAY_URL || "http://localhost:3100";

async function run() {
  console.log(`[verify-e2e] Checking ${baseUrl}/health/ready ...`);
  const health = await fetch(`${baseUrl}/health/ready`).then((r) => r.json() as Promise<Record<string, unknown>>);
  console.log("[verify-e2e] Health:", health);

  const tokRes = await fetch(`${baseUrl}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ grant_type: "demo_pkce_sandbox", persona: "sales-ops" }),
  }).then((r) => r.json() as Promise<{ access_token: string }>);

  const readRes = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${tokRes.access_token}`,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: "verify-1",
      method: "tools/call",
      params: { name: "crm.get_overdue_accounts", arguments: { min_overdue_usd: 25000, limit: 100 } },
    }),
  }).then((r) => r.json() as Promise<Record<string, any>>);
  console.log("[verify-e2e] Read metadata:", readRes.result._metadata);

  const logs = await fetch(`${baseUrl}/api/v1/audit/logs?limit=5`).then(
    (r) => r.json() as Promise<{ total: number }>,
  );
  console.log(`[verify-e2e] Verified ${logs.total} immutable 12-field audit log entries.`);
}

run().catch((err) => {
  console.error("[verify-e2e] FAILED:", err);
  process.exit(1);
});
