# Verigate — 14-Day Fixed-Fee Delivery Runbook

## Days 1–2: Discovery & Threat Model (Scope Freeze)
- [ ] Kickoff call with CTO / InfoSec Lead / VP Ops.
- [ ] Catalogue up to 2 target systems (e.g., HubSpot/Salesforce + NetSuite/Postgres).
- [ ] Finalize 5–8 **task-shaped** tools (strictly `READ_ONLY` vs `HITL_WRITE`). **Freeze scope at end of Day 2.**
- [ ] Map corporate IdP groups (`sales-ops`, `finance-managers`, `ops-admins`, `junior-sales`) for Default-Deny RBAC.
- [ ] Complete `docs/threat-model-template.md` (STRIDE review).

## Days 3–10: Hardened Remote Gateway Build & Integration
- [ ] Provision Client-VPC (AWS `us-east-1` / EU `eu-central-1` Frankfurt / Hetzner Germany) via `infra/terraform/*` or `infra/docker/docker-compose.yml`.
- [ ] Wire OAuth 2.1 + PKCE (`S256`) federation to Okta / Entra ID / Google Workspace.
- [ ] Configure `packages/tool-manifests/tools.canonical.json` & `policies.default.yaml`.
- [ ] Run `scripts/generate-tool-pins.ts` to generate immutable RFC 8785 SHA-256 & HMAC-SHA256 pins.
- [ ] Configure PII redaction fields (`ssn_tax_id`, `salary_notes`, `bank_iban`) & hard pagination caps (`25–50`).
- [ ] Wire Slack `#ai-approvals` Block Kit interactive webhook (or Teams Adaptive Card) + Signing Secret.
- [ ] Inject production API secrets directly into client's AWS Secrets Manager / Azure Key Vault / HashiCorp Vault (zero access for Satpathy Solutions).

## Days 11–14: V-Model Security Verification & Handover
- [ ] Run automated test suite (`pnpm test`) + live verification against staging/prod:
  - [ ] Unauthenticated call → `401 UNAUTHENTICATED`
  - [ ] Non-admin Confused Deputy call → `403 FORBIDDEN_RBAC`
  - [ ] Tool-schema tamper simulation → `403 TOOL_PIN_MISMATCH`
  - [ ] Oversized read (`limit: 100`) → clamped to `25`, PII replaced with `[REDACTED_PII]`
  - [ ] Prompt-injection string wrapped & escaped inside `<data>...</data>`
  - [ ] `HITL_WRITE` pauses (`#REQ-XXXX`), blocks self-approval (`403 SOD_VIOLATION`), executes on independent manager approval
  - [ ] All 12-field audit rows appear within `<2.0s` and export cleanly to CSV/NDJSON
- [ ] Live test inside Claude Desktop/Web, ChatGPT, and Cursor.
- [ ] Train Finance/Ops approvers & sign off production acceptance.

## Monthly Retainer Engine ($3,500/mo)
- Monitoring (99.9% SLA) + Valkey circuit breakers + bi-annual MCP spec drift patches.
- **2 scoped n8n workflows/month** (max 15 eng hrs/mo): e.g., `inbox-to-erp-orders.json`, `daily-crm-hygiene.json`, `invoice-to-po-recon.json`.
- 1-page Executive Monthly Governance & ROI Report (`/roi` -> Print/PDF).
