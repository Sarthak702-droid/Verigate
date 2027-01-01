# n8n Workflows — Credential Setup & Activation Runbook (`n8nio/n8n:2.50.23`)

All workflows in this directory run with `N8N_BLOCK_ENV_ACCESS_IN_NODE=true`. Zero `$env.*` or `process.env.*` references are used, and **no static `N8N_SCOPED_JWT` is permitted**.

## Required Credentials (Create Before Activating Workflows)

Create these encrypted credentials in the n8n UI (or via `n8n import:credentials`) before activating the workflows:

| Credential Name | n8n Type | Field(s) | Source Secret |
|---|---|---|---|
| `Verigate M2M — n8n-hygiene-worker` | `httpBasicAuth` | `User`: `n8n-hygiene-worker`, `Password`: `<secret>` | Vault `OAUTH_M2M_SECRET_N8N_HYGIENE_WORKER` (group `n8n-crm-read`) |
| `Verigate M2M — n8n-recon-worker` | `httpBasicAuth` | `User`: `n8n-recon-worker`, `Password`: `<secret>` | Vault `OAUTH_M2M_SECRET_N8N_RECON_WORKER` (group `n8n-finance-recon`) |
| `Verigate M2M — n8n-inbox-orders` | `httpBasicAuth` | `User`: `n8n-inbox-orders`, `Password`: `<secret>` | Vault `OAUTH_M2M_SECRET_N8N_INBOX_ORDERS` (group `n8n-order-intake`) |
| `Verigate Internal Bridge Secret` | `httpHeaderAuth` | `Name`: `X-Internal-Bridge-Secret`, `Value`: `<secret>` | Vault `INTERNAL_BRIDGE_SECRET` |
| `Verigate HITL HMAC Secret` | `crypto` | `Hmac Secret` | Vault `HITL_HMAC_SECRET` |

> **Tier 3 note:** `n8n-sop-ingester` is intentionally excluded from MCP Gateway OAuth 2.1 M2M auth — bind it to a direct scoped Qdrant API key credential instead.

## Least-Privilege Worker Matrix

| Worker `client_id` | IdP Group | Allowed Tools | Audit `human_principal` / `token_mode` |
|---|---|---|---|
| `n8n-hygiene-worker` | `n8n-crm-read` | `crm.get_overdue_accounts` | `svc:n8n-hygiene-worker` / `SCOPED_GROUP_SERVICE_ACCOUNT` |
| `n8n-recon-worker` | `n8n-finance-recon` | `erp.get_open_invoices`, `erp.draft_invoice_reconciliation`, `erp.issue_credit_memo` (**HITL-only**, `finance-managers`) | `svc:n8n-recon-worker` / `SCOPED_GROUP_SERVICE_ACCOUNT` |
| `n8n-inbox-orders` | `n8n-order-intake` | `erp.draft_invoice_reconciliation`, `crm.get_account_health` | `svc:n8n-inbox-orders` / `SCOPED_GROUP_SERVICE_ACCOUNT` |
| `n8n-sop-ingester` | *(Tier 3)* | Direct scoped Qdrant API key (no gateway access) | N/A |

## Rollout Order (Before Switching Traffic to `HITL_EXECUTION_MODE=n8n`)

1. Start the hardened stack with Vault secrets (`postgres-n8n`, `valkey-n8n`, `n8n-main`, `n8n-worker`, `n8n-runner`). On `mcp-gateway`, ensure `OAUTH_JWT_PRIVATE_KEY_PEM`, `OAUTH_JWT_KEY_ID`, and the per-worker `OAUTH_M2M_SECRET_*` secrets are injected from Vault/KMS so RS256 tokens survive gateway restarts.
2. Create the five encrypted credentials above in n8n UI.
3. Import `token-refresh-helper.json` first and bind each worker `POST /oauth/token (...)` node to its matching `httpBasicAuth` credential. Note the imported workflow ID.
4. Import the remaining workflow JSON files (`daily-crm-hygiene.json`, `invoice-to-po-recon.json`, `inbox-to-erp-orders.json`, `hitl-write-executor.json`). In the three scheduled worker workflows, replace `REPLACE_WITH_TOKEN_REFRESH_HELPER_WORKFLOW_ID` with the imported `token-refresh-helper` workflow ID.
5. Verify `token-refresh-helper` returns `{ access_token, expires_in }` (TTL `300–900s`, cached in workflow static data until `exp - 60s`, retries `3x` with `2s` backoff).
6. Verify `n8nio/n8n:2.50.23` Crypto v2 node + `crypto` credential execute cleanly on `hitl-write-executor.json` with a valid HMAC-signed approval payload.
7. Publish/activate `token-refresh-helper.json`, `hitl-write-executor.json`, and scheduled workflows, then run `./scripts/verify-n8n-hardening.sh --live`.
8. Set `HITL_EXECUTION_MODE=n8n` on `mcp-gateway` (default in `infra/docker/docker-compose.yml`).

## Migrating From Legacy SQLite (`database.sqlite`)

If upgrading an existing SQLite-backed `n8n_data` volume before switching `DB_TYPE=postgresdb`:
1. Export workflows and credentials from the old container (`n8n export:workflow --all --output=/tmp/wf.json` and `n8n export:credentials --all --decrypted --output=/tmp/creds.json`).
2. Keep the same `N8N_ENCRYPTION_KEY`, start the new Postgres-backed stack, and import credentials (`n8n import:credentials`) then workflows (`n8n import:workflow`), re-verifying credential bindings before enabling `HITL_EXECUTION_MODE=n8n`.
