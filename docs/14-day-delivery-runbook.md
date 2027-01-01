# Verigate — 14-Business-Day Fixed-Fee Delivery Runbook

> **Contract Alignment:** All Risk Reversal Guarantees and delivery milestones are measured in **14 business days** (not calendar days), matching `docs/sow-guardrails.md`.

## Days 1–2: Discovery & Threat Model (Scope Freeze)
- [ ] Kickoff call with CTO / InfoSec Lead / VP Ops.
- [ ] Catalogue up to 2 target systems (e.g., HubSpot/Salesforce + NetSuite/Postgres) and confirm connector delegation mode (native RFC 8693 OBO vs per-user encrypted OAuth vault vs PostgreSQL `SET LOCAL ROLE` + RLS).
- [ ] Finalize 5–8 **task-shaped** tools (strictly `READ_ONLY` vs `HITL_WRITE`, `additionalProperties: false`, no PII toggle params like `include_tax_id`). **Freeze scope at end of Day 2.**
- [ ] Map corporate IdP immutable `(iss, sub)` / group claims (`sales-ops`, `finance-managers`, `ops-admins`, `junior-sales`) for Default-Deny RBAC.
- [ ] Confirm client maintains an active **Zero Data Retention (ZDR)** agreement with their LLM vendor (Anthropic/OpenAI).
- [ ] Complete `docs/threat-model-template.md` (STRIDE review).

## Days 3–10: Hardened Remote Gateway Build & Integration
- [ ] Provision Client-VPC (AWS `us-east-1` / EU `eu-central-1` Frankfurt / Hetzner Germany) via `infra/terraform/*` (Multi-AZ RDS + PITR, no default passwords) or `infra/docker/docker-compose.yml` (Valkey `noeviction`; dedicated Valkey instance for n8n Queue Mode if enabled).
- [ ] Wire OAuth 2.1 + PKCE (`S256`) federation to Okta / Entra ID / Google Workspace with **RFC 9728** Protected Resource Metadata and **RFC 8414** Authorization Server Metadata.
- [ ] Configure `packages/tool-manifests/tools.canonical.json` & `policies.default.yaml`.
- [ ] Run `pnpm pins:generate` to generate immutable RFC 8785 SHA-256 & HMAC-SHA256 pins (verified on boot, `tools/list`, and `tools/call`).
- [ ] Configure 2-stage zero-egress PII redaction (US SSN/EIN, EU Tax, UK NINO, DE Steuer-ID, NL BSN, CH AHV, UAE Emirates ID, IN PAN/Aadhaar, IBAN, Luhn CC, email, phone) + fail-closed Presidio NER sidecar + hard pagination caps (`25–50`) with HMAC-signed cursors.
- [ ] If Tier 3 RAG is enabled, deploy local zero-egress `BAAI/bge-m3` (`1024`-dim) embeddings into Qdrant with `"is_tenant": true` payload isolation.
- [ ] Wire Slack `#ai-approvals` Block Kit interactive webhook (raw-body HMAC, `Math.abs(now - ts) <= 300`, 300s replay dedup) or MS Teams HMAC/Bot webhook.
- [ ] Inject production API secrets directly into client's AWS Secrets Manager / Azure Key Vault / HashiCorp Vault (zero custody by Satpathy Solutions).

## Days 11–14: V-Model Security Verification & Handover
- [ ] Run automated test suite (`pnpm build:core && pnpm test`) + live verification against staging/prod:
  - [ ] Unauthenticated `POST`/`GET`/`DELETE /mcp` → `401 UNAUTHENTICATED` + `WWW-Authenticate` (RFC 9728)
  - [ ] Cross-user session hijack / `DELETE /mcp` RL wipe → blocked (`403` / quotas preserved)
  - [ ] Non-admin Confused Deputy call → `403 FORBIDDEN_RBAC`
  - [ ] Tool-schema tamper simulation → excluded from `tools/list`, `403 TOOL_PIN_MISMATCH` on `tools/call`, `/health/ready` → `503`
  - [ ] Oversized read (`limit: 100`) → clamped to `25`, PII replaced with `[REDACTED_PII]`
  - [ ] Prompt-injection & markdown image exfil wrapped/neutralized inside nonce-tagged `<data-XXXXXXXXXXXX>` boundaries
  - [ ] `HITL_WRITE` pauses (`REQ-YYYYMMDD-XXXXXXXX`), blocks self-approval (`403 SOD_VIOLATION`), executes on independent manager approval with canonical RFC 8785 HMAC verification
  - [ ] Audit rows (with `request_correlation_id`, pseudonymized `principal_token` in analytics, and CSV formula escaping) appear `<2.0s`
- [ ] Live test inside Claude Desktop/Web, ChatGPT, and Cursor.
- [ ] Train Finance/Ops approvers & sign off production acceptance.

## Monthly Retainer Engine ($3,500/mo)
- Monitoring (99.9% SLA, `verigate_audit_dropped_total` alerts) + Valkey `HALF_OPEN` single-probe circuit breakers + bi-annual MCP spec drift patches.
- **2 scoped n8n workflows/month** (max 15 eng hrs/mo): e.g., `inbox-to-erp-orders.json`, `daily-crm-hygiene.json`, `invoice-to-po-recon.json`.
- 1-page Executive Monthly Governance & ROI Report (`/roi` -> Print/PDF).
