# Verigate — Statement of Work (SOW) & Commercial Scope Guardrails

**Organization:** Satpathy Solutions  
**Product:** Verigate — Zero-Trust MCP & AI Ops Engine  

## Pricing Tiers

| Feature | Tier 1: Foundation Wedge | Tier 2: Core Growth (Flagship Anchor) | Tier 3: Enterprise VPC |
|---|---|---|---|
| **One-Time Setup (14–21 Business Days)** | $4,500 (€4,200) | **$4,500 (€4,200)** | $9,500 (€8,800) |
| **Monthly Retainer** | $2,000/mo (€1,850) | **$3,500/mo (€3,250)** | $6,000/mo (€5,600) |
| **Connected Systems** | 1 system (CRM or SQL DB) | Up to 2 systems (CRM + ERP/DB) | 3–5 systems + optional Qdrant RAG (`BAAI/bge-m3` 1024-dim local) |
| **Task-Shaped MCP Tools** | Up to 5 tools (RO + 1 HITL write) | Up to 8 tools (RO + HITL writes) | Up to 15 tools + custom policy rules |
| **Auth & Governance** | OAuth 2.1 (RFC 9728) + RBAC + Audit Log | OAuth 2.1 / Okta / Entra + Immutable Hash-Chained Log | OBO / Per-User Vault + ClickHouse WORM Archive + Live SIEM |
| **Deployment Perimeter** | Single-tenant US/EU cloud node | Client VPC or Single-tenant US/EU | Client VPC via PrivateLink (Multi-AZ HA + PITR) |
| **New AI Workflows / Month** | Maintenance & spec updates only | **2 n8n/agent workflows / mo** | 4 workflows / mo + priority backlog |
| **SLA & Minimum Term** | 48-hr async · 3-mo min | **99.9% uptime (12-hr) · 3-mo min** | 99.95% uptime · 6-mo min |

## Non-Negotiable Scope Guardrails
1. **Setup Cap:** Covers up to 2 connected systems with modern REST APIs or DB access and up to 8 task-shaped MCP tools. Legacy on-prem systems lacking APIs are quoted separately.
2. **Retainer Cap:** Covers 2 scoped n8n/AI workflows per month (hard ceiling **15 engineering hours/month**; unused hours do not roll over).
3. **Pass-Through Cost Firewall & LLM ZDR Disclosure:** Client directly funds their own LLM API (Anthropic/OpenAI) and cloud VPC hosting accounts. While Verigate performs in-VPC PII redaction prior to model egress, scrubbed prompt/tool payloads still transit to the client's chosen LLM vendor API; **client is responsible for maintaining an active Zero Data Retention (ZDR) / DPA agreement with their LLM provider.**
4. **Payment Terms:** Setup 100% upfront (or 50% upfront / 50% on Day 14 business-day handoff for first-time clients). Retainer billed monthly in advance via Wise Business, Stripe, or USD/EUR SWIFT wire.
5. **Indian Export Compliance:** Active **GST LUT** (0% IGST on service exports) + FIRC/e-BRC archival for every remittance.
6. **Risk Reversal Guarantee:** *"If your team cannot securely query live data from Claude or Cursor with full OAuth 2.1 (RFC 9728) and immutable audit logs in **14 business days**, Month-1 retainer is waived."*
7. **Delegation & Runtime Architecture Notes:** Native RFC 8693 OBO is applied where supported (Okta/Entra APIs); SaaS connectors without native OBO (HubSpot, Xero, NetSuite, SAP B1) use encrypted per-user OAuth vaults, and PostgreSQL uses `SET LOCAL ROLE` + RLS. Edge TLS 1.3 via Caddy (Go `crypto/tls`) enforces minimum TLS 1.3 version. *(Optional high-throughput Go gateways use Go's concurrent tri-color garbage collector.)*

## Design Partner Pilot (First 1–2 Clients Only)
- **$2,500 setup + $2,000/mo** for 3 months in strict exchange for a **named enterprise case study** and **2-minute video testimonial** upon production acceptance.
