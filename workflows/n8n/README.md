# n8n Workflows — Credential Setup & Activation Runbook (`n8nio/n8n:2.50.23`)

All workflows in this directory run with `N8N_BLOCK_ENV_ACCESS_IN_NODE=true`. Zero `$env.*` or `process.env.*` references are used.

## Required Credentials (Create Before Activating Workflows)

Create these encrypted credentials in the n8n UI (or via `n8n import:credentials`) before activating the workflows:

| Credential Name | n8n Type | Field(s) | Source Secret |
|---|---|---|---|
| `Verigate MCP Scoped JWT` | `httpBearerAuth` | `Token` | Scoped OAuth 2.1 JWT for n8n service principal |
| `Verigate Internal Bridge Secret` | `httpHeaderAuth` | `Name`: `X-Internal-Bridge-Secret`, `Value`: `<secret>` | Vault `INTERNAL_BRIDGE_SECRET` |
| `Verigate HITL HMAC Secret` | `crypto` | `Hmac Secret` | Vault `HITL_HMAC_SECRET` |

## Rollout Order (Before Switching Traffic to `HITL_EXECUTION_MODE=n8n`)

1. Start the hardened stack with Vault secrets (`postgres-n8n`, `valkey-n8n`, `n8n-main`, `n8n-worker`, `n8n-runner`). If workflows are not yet imported, start `mcp-gateway` with `HITL_EXECUTION_MODE=in_process` first.
2. Create the three credentials above in n8n UI.
3. Import each JSON file from `/workflows/*.json` and confirm each node binds to the matching credential ID (n8n exports match by credential name only and require binding on import).
4. Verify `n8nio/n8n:2.50.23` Crypto v2 node + `crypto` credential execute cleanly on `hitl-write-executor.json` with a valid HMAC-signed approval payload.
5. Publish/activate `hitl-write-executor.json` (and any scheduled workflows you want active), then run `./scripts/verify-n8n-hardening.sh --live`.
6. Set `HITL_EXECUTION_MODE=n8n` on `mcp-gateway` (default in `infra/docker/docker-compose.yml`).

## Migrating From Legacy SQLite (`database.sqlite`)

If upgrading an existing SQLite-backed `n8n_data` volume before switching `DB_TYPE=postgresdb`:
1. Export workflows and credentials from the old container (`n8n export:workflow --all --output=/tmp/wf.json` and `n8n export:credentials --all --decrypted --output=/tmp/creds.json`).
2. Keep the same `N8N_ENCRYPTION_KEY`, start the new Postgres-backed stack, and import credentials (`n8n import:credentials`) then workflows (`n8n import:workflow`), re-verifying credential bindings before enabling `HITL_EXECUTION_MODE=n8n`.
