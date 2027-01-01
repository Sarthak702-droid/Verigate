<div align="center">

# Verigate

### Zero-Trust Model Context Protocol (MCP) Gateway & AI Ops Engine

**Connect Claude, ChatGPT & Cursor to live ERP, CRM, and PostgreSQL data — without giving AI the keys to the kingdom.**

![Protocol](https://img.shields.io/badge/MCP-Streamable_HTTP-0f172a?style=flat-square&logo=protocols.io)
![OAuth](https://img.shields.io/badge/OAuth_2.1-RFC_9728_%2B_PKCE_S256-1d4ed8?style=flat-square)
![Audit](https://img.shields.io/badge/Audit-12--Field_Immutable_%2B_RLS-059669?style=flat-square)
![Tests](https://img.shields.io/badge/E2E_Security_Suite-16%2F16_Passing-16a34a?style=flat-square)
![Security](https://img.shields.io/badge/Hardening-P0%2FP1%2FP2_Remediated-7c3aed?style=flat-square)
![Deployment](https://img.shields.io/badge/Residency-Client--VPC_Zero--Egress-0284c7?style=flat-square)

*Built by **Satpathy Solutions** · Deployable in a **14-business-day** sprint with full InfoSec & GDPR posture.*

[Architecture](#6-layer-zero-trust-architecture) · [Security Matrix](#security-controls-matrix-post-audit) · [Quick Start](#quick-start-zero-external-dependencies) · [Production Stack](#production-deployment-docker-compose) · [Audit Report](docs/security-audit-report.md)

</div>

---

## Why Verigate?

Most teams connect AI agents to internal APIs with a shared admin token and hope the prompt behaves. **Verigate** inserts a hardened, single-tenant **6-layer Zero-Trust boundary** between LLM hosts and your business systems — enforcing user-level identity, cryptographic tool pinning, fail-closed PII redaction, Human-in-the-Loop approvals, and tamper-evident audit logs inside **your own cloud VPC**.

### 4 Native MCP Traps We Neutralize

| Native MCP Failure Mode | Blast Radius | How Verigate Kills It |
|---|---|---|
| **Shared Static Admin Keys** | Every employee inherits root ERP/CRM write access (*Confused Deputy*) | **OAuth 2.1 + PKCE (`S256`)**, **RFC 9728** discovery, **RS256 JWKS**, `(tenant_id, sub)` session binding, and Default-Deny RBAC |
| **Tool Poisoning & Prompt Injection** | Malicious descriptions or ticket notes hijack tool execution or exfil data via markdown images | **RFC 8785 SHA-256 + HMAC** tool pinning (`boot` + `tools/list` + `tools/call`), invisible/BiDi char strip, image exfil blocker, and **nonce-tagged `<data-XXXXXXXXXXXX>`** wrappers |
| **Unbounded PII & Context Dumps** | 10,000-row dumps leak SSN/IBAN/tax IDs and burn LLM token budgets | Hard **25–50 row cap** with HMAC-signed cursors, strict `additionalProperties: false` (no `include_tax_id` toggle), and **fail-closed 2-stage PII redaction** (`[REDACTED_PII]`) |
| **Autonomous Writes & Zero Attribution** | AI silently issues refunds under `AI_Service_Account` | Mandatory **`HITL_WRITE` gate** (`EXECUTING`/`CANCELLED` FSM + `expected_etag`), canonical JSON HMAC Slack/Teams cards, **Separation of Duties**, and **immutable hash-chained audit logs** |

---

## 6-Layer Zero-Trust Architecture

```mermaid
flowchart LR
    Host["LLM Host\n(Claude · ChatGPT · Cursor)"] -->|"TLS 1.3 + Bearer JWT\nMcp-Session-Id · Origin"| L1["L1 · Edge Proxy\nCaddy v2 · 1MB Cap\nCSP · Rate Limit"]
    L1 --> L2["L2 · Identity & Auth\nOAuth 2.1 · RFC 9728\nPKCE S256 · CIMD SSRF Guard"]
    L2 --> L3["L3 · Policy & Integrity\nTool Pinning (boot/list/call)\nDefault-Deny RBAC · Ajv Strict"]
    L3 -->|"READ_ONLY"| L4["L4 · Data Hygiene\nSigned Pagination Cap\nFail-Closed PII · Nonce &lt;data&gt;"]
    L3 -->|"HITL_WRITE"| L5["L5 · HITL Gate\nCanonical HMAC · SoD\nSlack / Teams Approval FSM"]
    L4 --> Down["ERP · CRM · Postgres\nQdrant BGE-M3 1024-dim"]
    L5 -->|"Approved + ETag"| N8N["n8n Executor\nTiming-Safe HMAC Bridge"]
    N8N --> Down
    L2 & L3 & L4 & L5 --> L6["L6 · Immutable Audit\nPostgres 16 RLS + Hash Chain\nClickHouse WORM · SIEM"]
```

---

## Security Controls Matrix (Post-Audit)

All **12 findings** from our two-pass adversarial security & architecture audit (`P0` → `P1` → `P2`) have been fixed on dedicated branches, PR-reviewed, merged, and verified. Full traceability lives in [`docs/security-audit-report.md`](docs/security-audit-report.md).

- **Protocol & OAuth 2.1 (`#1`, `#2`)** — Corrected to **RFC 9728** + full **RFC 8414** metadata; `WWW-Authenticate` challenge on `401`; `Origin` & `MCP-Protocol-Version` checks; `(tenant_id, sub)` session binding blocking SSE eavesdropping & hijack; `DELETE /mcp` preserves rate-limit quotas; SSRF-hardened CIMD fetch (blocks RFC1918, loopback, link-local & cloud IMDS `169.254.169.254`).
- **HITL State Machine & Crypto (`#3`)** — Mandatory Teams `Authorization: HMAC`; Slack `rawBody` verification + 300s signature replay dedup; RFC 8785 canonical JSON HMAC (no delimiter collision, includes `tenant_id` & `key_id`); DB persist *before* Slack dispatch; `EXECUTING`/`CANCELLED` FSM + `expected_etag`; Slack `mrkdwn` injection escaping.
- **PostgreSQL 16+ & Immutable Audit (`#4`, `#9`)** — `ENABLE/FORCE ROW LEVEL SECURITY` across all 9 tenant tables; `ON DELETE RESTRICT`; append-only trigger; SHA-256 hash chain (`prev_event_hash` / `event_hash`); `signing_keys`, `tenant_user_mappings`, `hitl_outbox`; `request_correlation_id`; `audit_dropped_count` / `verigate_audit_dropped_total` alerts.
- **ClickHouse & Private Qdrant RAG (`#5`)** — `ReplacingMergeTree` dedup, **`AggregatingMergeTree()`** + `quantileState(0.95)`, `ZSTD` codecs, GDPR-safe pseudonymized `principal_token`, and 7-year warm/cold S3 WORM tiering; Qdrant defaults to local zero-egress **`BAAI/bge-m3` (`1024`-dim)** embeddings with `"is_tenant": true` HNSW isolation.
- **Fail-Closed PII & Prompt-Injection Defense (`#6`)** — NFKC normalization + zero-width/BiDi/Tag char (`U+E0000`–`U+E007F`) stripping; regional recognizers for **US SSN/EIN, EU Tax, UK NINO, DE Steuer-ID, NL BSN (11-proef), CH AHV, UAE Emirates ID, IN PAN/Aadhaar, IBAN, Luhn CC, email, phone**; fail-closed HTTP `503` on Presidio NER sidecar outage; markdown image exfil neutralization; per-call nonce `<data-XXXXXXXXXXXX>` tags.
- **API, Resilience & Infra Hardening (`#7`, `#8`, `#10`)** — Strict CORS allowlist, `1MB` body limits, prod secret fail-fast, HMAC-signed bounded cursors, CSV Formula Injection (CWE-1236) escaping, prototype-pollution key rejection, `HALF_OPEN` single-probe circuit breaker, JWKS-tolerant `/health/ready` (`503` on tampered pins), `tools/list` pin check, RBAC non-positive/`NaN`/`Infinity` amount guard, Valkey `noeviction`, Multi-AZ RDS + PITR (no literal passwords), and constant-time n8n webhook HMAC verification.

---

## Quick Start (Zero External Dependencies)

Run the entire gateway, mock ERP (50 synthetic B2B accounts + invoices), E2E security suite, and 4-tab Governance Console locally in under 60 seconds:

```bash
# 1. Build shared types, mock ERP, and NestJS MCP Gateway
pnpm build:core

# 2. Run the 16-test 6-Layer Zero-Trust E2E Security Suite
pnpm test

# 3. Start services (in separate terminals)
pnpm dev:mock-erp                           # http://localhost:4100 (50 fake B2B accounts + invoices)
pnpm --filter @verigate/mcp-gateway start   # http://localhost:3100 (Streamable HTTP /mcp)
pnpm dev:ui                                 # http://localhost:3000 (4-Tab Demo & Governance UI)
```

Starting the mock ERP when its healthy instance is already running reuses that service. If another service owns port 4100, stop it or choose a free `MOCK_ERP_PORT` and point `MOCK_ERP_URL` to that port.

---

## Production Deployment (Docker Compose)

```bash
cp .env.example .env
# Set strong unique secrets for TOOL_PIN_HMAC_SECRET, HITL_HMAC_SECRET,
# HITL_PAYLOAD_ENC_KEY, INTERNAL_BRIDGE_SECRET, and SLACK_SIGNING_SECRET.

# Core Sovereign Stack: Caddy TLS 1.3 + Gateway + Next.js 15 UI + Postgres 16 + Valkey 8 (noeviction) + n8n
pnpm docker:up

# Optional Tier 3 Analytics & Private RAG (adds ClickHouse + Qdrant BGE-M3 1024-dim):
docker compose -f infra/docker/docker-compose.yml --profile tier3 up --build -d

# Optional Local Zero-Egress NER Sidecar (adds Microsoft Presidio analyzer/anonymizer):
docker compose -f infra/docker/docker-compose.yml --profile pii-ner up --build -d
```

> **Production Note:** If running n8n in Queue Mode (BullMQ), deploy a **separate dedicated Valkey/Redis instance** so workflow spikes never share blast radius with gateway locks (`hitl:lock:*`), PKCE codes, or circuit breakers. Also ensure the client holds an active **Zero Data Retention (ZDR)** agreement with their LLM vendor (Anthropic/OpenAI).

---

## API Surface Reference

| Endpoint | Method | Purpose |
|---|---|---|
| `/.well-known/oauth-protected-resource` | `GET` | **RFC 9728** Protected Resource Metadata |
| `/.well-known/oauth-authorization-server` | `GET` | **RFC 8414** Authorization Server Metadata |
| `/oauth/authorize` · `/oauth/token` · `/.well-known/jwks.json` | `GET/POST` | OAuth 2.1 + PKCE `S256` & RS256 JWKS |
| `/mcp` | `POST/GET/DELETE` | Streamable HTTP JSON-RPC 2.0, owner-scoped SSE & session close (preserves RL quotas) |
| `/api/v1/hitl/requests` | `GET/POST` | Pending HITL approval queue & UI/webhook actions |
| `/api/v1/hitl/slack/interactive` · `/api/v1/hitl/teams/callback` | `POST` | HMAC-verified webhook callbacks with 300s replay dedup |
| `/api/v1/audit/logs` · `/audit/logs/export` | `GET` | Signed-cursor audit query & CWE-1236-safe CSV / NDJSON export |
| `/api/v1/governance/tools` · `/policies` | `GET` | Pinned tool manifest hashes, RBAC rules & circuit breakers |
| `/api/v1/reports/monthly-roi` | `GET` | Executive ROI & governance metrics rollup |
| `/health/live` · `/health/ready` · `/metrics` | `GET` | Liveness, JWKS-tolerant readiness (`503` on tamper), Prometheus scrape |

---

## Verified E2E Security Suite (`pnpm test`)

All **16 automated E2E tests** pass on every build:

- OAuth 2.1 **RFC 9728 / RFC 8414** metadata, **CIMD SSRF blocking** & prod demo-grant gate
- Unauthenticated `POST`/`GET`/`DELETE /mcp` blocking, `Origin` check, cross-user hijack & RL-wipe resistance
- PKCE `S256`, Ajv strict validation, 25-row pagination clamp, PII redaction & nonce `<data-XXXXXXXXXXXX>` wrapping
- Default-Deny RBAC (*Confused Deputy* `403`) & non-positive/`NaN`/`Infinity` amount rejection
- Runtime tool-schema tampering (`tools/list` exclusion, `403 TOOL_PIN_MISMATCH`, `/health/ready` → `503`)
- HITL write pause, SoD enforcement, canonical HMAC approval execution, replay block & internal n8n bridge
- Stale Slack timestamps (`400`), forged Slack HMAC (`401`), and Teams HMAC verification + Qdrant tenant filtering
- Circuit breaker `OPEN` (`503`) & `HALF_OPEN` single-probe lock; per-principal rate limiting (`429`)
- Regional PII (`UK/DE/NL/CH/UAE/IN`), invisible/BiDi stripping, markdown image exfil blocking & fail-closed NER outage
- Prod secret fail-fast, signed cursor forgery/scope/depth checks, CSV formula escaping & `simulate-tamper` prod gate
- Prototype-pollution key blocking, removed `include_tax_id` toggle rejection, `request_correlation_id` & `audit_dropped_count`

---

## Monorepo Map

```text
Verigate/
├── apps/
│   ├── mcp-gateway/        # NestJS 6-Layer Zero-Trust MCP Gateway + 16 E2E security tests
│   ├── audit-ui/           # Next.js 15 Governance Console & 4-Tab Demo (/playground, /crm, /approvals, /audit-logs, /tools, /roi)
│   └── demo-sandbox/       # Postgres 16+ RLS/hash-chain DDL, ClickHouse WORM DDL, Qdrant 1024-dim schema, Mock ERP
├── packages/
│   ├── shared-types/       # RFC 8785 canonical JSON, constant-time HMAC/SHA-256 crypto, Zod DTOs, MCP error codes
│   └── tool-manifests/     # 8 least-privilege static tools, regenerated SHA-256/HMAC pins, Default-Deny RBAC YAML
├── workflows/n8n/          # 4 ready-to-import orchestration templates (incl. timing-safe HMAC HITL executor)
├── infra/
│   ├── caddy/              # Hardened TLS 1.3 Caddyfile (1MB cap, CSP, Permissions-Policy)
│   ├── docker/             # Non-root Dockerfiles + Compose (core, tier3, pii-ner profiles)
│   ├── terraform/          # aws-vpc (Multi-AZ + PITR), eu-frankfurt-node, hetzner-de
│   └── helm/               # Kubernetes deployment chart
├── scripts/                # Tool pin generator (pnpm pins:generate)
└── docs/                   # Security Audit Report, 14-Business-Day Runbook, SOW, STRIDE Threat Model, GDPR DPA, Sales Playbook
```

## Documentation Index

- [`docs/security-audit-report.md`](docs/security-audit-report.md) — Full P0/P1/P2 audit findings, PDF corrections & PR traceability
- [`docs/14-day-delivery-runbook.md`](docs/14-day-delivery-runbook.md) — 14-business-day fixed-fee deployment checklist
- [`docs/sow-guardrails.md`](docs/sow-guardrails.md) — Pricing tiers, Risk Reversal Guarantee & LLM ZDR disclosure
- [`docs/threat-model-template.md`](docs/threat-model-template.md) — STRIDE control matrix & verification tests
- [`docs/gdpr-dpa-template.md`](docs/gdpr-dpa-template.md) — EU/DACH/UK Zero-Residency & GDPR Art. 17 summary
- [`docs/loom-demo-and-sales-playbook.md`](docs/loom-demo-and-sales-playbook.md) — 4-Tab Loom demo script & outbound playbook
