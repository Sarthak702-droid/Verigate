# Verigate — Zero-Trust MCP & AI Ops Engine

> Productized, 80%-reusable **6-Layer Zero-Trust Model Context Protocol (MCP) Gateway** + **Next.js 15 Live 4-Tab Demo & Governance Console** + **Self-Hosted n8n Workflows**, built by **Satpathy Solutions**.

## Quick Start (Zero External Dependencies — Instant Live Demo)

```bash
# 1. Build shared types, mock ERP, and NestJS MCP Gateway
pnpm build:core

# 2. Run the 8-test 6-Layer Zero-Trust E2E Security Suite
pnpm test

# 3. Start services (in separate terminals)
pnpm dev:mock-erp    # http://localhost:4100 (50 fake B2B accounts + invoices)
pnpm --filter @verigate/mcp-gateway start  # http://localhost:3100 (Streamable HTTP /mcp)
pnpm dev:ui          # http://localhost:3000 (4-Tab Demo & Governance UI)
```

## Full Production Stack (Docker Compose — Client-VPC / Sovereign EU Node)

```bash
cp .env.example .env
# Core stack: Caddy TLS 1.3 + NestJS Gateway + Next.js 15 UI + Mock ERP + Postgres 16 + Valkey 8 + n8n
pnpm docker:up

# Optional Tier 3 profile (adds ClickHouse + Qdrant private RAG):
docker compose -f infra/docker/docker-compose.yml --profile tier3 up --build -d
```

## Monorepo Architecture
- `packages/shared-types/` — RFC 8785 canonical JSON, SHA-256/HMAC crypto, Zod DTOs, 12-field audit schema, MCP error codes.
- `packages/tool-manifests/` — 8 static task-shaped MCP tools (`tools.canonical.json`), verified SHA-256 pins (`pins.sha256.json`), Default-Deny RBAC rules (`policies.default.yaml`).
- `apps/mcp-gateway/` — Core NestJS 6-Layer Zero-Trust MCP Gateway (OAuth 2.1 + PKCE S256, RS256 JWKS, RFC 8693 OBO, Tool-Pinning, Pagination Cap 25–50, Zero-Egress PII Redactor, `<data>` Prompt-Injection Wrapper, HITL Slack/Teams FSM with Separation of Duties, 12-field Immutable Audit Log, SIEM CSV/NDJSON Export, Monthly ROI Aggregator).
- `apps/demo-sandbox/` — PostgreSQL 16+ 7-table DDL, ClickHouse DDL, Qdrant RAG schema, 50-account SQL seed + standalone Mock ERP HTTP server.
- `apps/audit-ui/` — Next.js 15 Dark-Mode Governance Console & Live 4-Tab Loom Demo (`/playground`, `/crm`, `/approvals`, `/audit-logs`, `/tools`, `/roi`).
- `workflows/n8n/` — 4 ready-to-import orchestration templates.
- `infra/` — Caddy TLS 1.3, hardened non-root Dockerfiles, Docker Compose, Terraform (`aws-vpc`, `eu-frankfurt-node`, `hetzner-de`), Helm chart.
- `docs/` — SOW Guardrails, 14-Day Delivery Runbook, STRIDE Threat Model, GDPR DPA, Loom Script & Outbound Sales Playbook.
