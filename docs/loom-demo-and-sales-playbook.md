# Verigate — 3-Minute Loom Demo Script & International Sales Playbook

## 1. Pre-Recording Setup (4 Clean Tabs, Dark Mode, 1080p, Camera Bubble Bottom-Left)
- **Tab 1:** `/playground` (MCP Client connected as `alex@company.com`, Sales Ops)
- **Tab 2:** `/crm` (50 synthetic B2B accounts + `INV-8821` + raw `ssn_tax_id` & `salary_notes`)
- **Tab 3:** `/approvals` (Slack `#ai-approvals` channel ready for Block Kit card)
- **Tab 4:** `/audit-logs` (Immutable 12-field audit log explorer auto-syncing)

## 2. Verbatim 3-Minute Loom Script
- **[0:00–0:25] Hook (Tab 1):** *"Most mid-market teams are stuck between banning AI tools or risking a SOC 2 nightmare. Connecting Claude or Cursor to your CRM/ERP usually means dropping a shared admin API key into a script. Here is the exact Zero-Trust MCP Gateway we deploy inside our clients' VPC in 14 days."*
- **[0:25–1:10] OAuth + PII Redaction + Cap 25 (Tab 1 → Tab 2):** Click **"Overdue Accounts >$25k"**. Point out: (1) authenticated via OAuth 2.1 as Sales Ops, (2) raw `ssn_tax_id` & `salary_notes` scrubbed to `[REDACTED_PII]`, (3) `limit: 100` clamped to `25 rows`, and (4) indirect prompt injection wrapped in `<data>...</data>`.
- **[1:10–1:55] HITL Write Gate (Tab 1 → Tab 3):** Click **"$4,200 Credit Memo (INV-8821)"**. Switch to Tab 3, show the live Block Kit card (`alex@company.com`, `erp.issue_credit_memo`, `INV-8821`, `$4,200`, `finance_write_v1.2`). Optionally click **Test Self-Approve (SoD Block)** → `403`, then click **Approve (Finance Controller)**!
- **[1:55–2:30] 12-Field Immutable Audit Log (Tab 4):** Show every read, blocked PII attempt, SoD violation, and approved write landing in append-only telemetry — exportable to Datadog, Splunk, or Sentinel.
- **[2:30–3:00] Offer & CTA:** *"US agencies quote $20k–$35k and 2 months. We deploy this inside your VPC in 14 days for $4,500 flat + $3,500/mo (hosting, bi-annual MCP spec updates, and 2 new AI ops workflows/month). Grab a 15-minute slot below and I'll map your first 5 tools live."*

## 3. Outbound Storefront & Cadence
- **LinkedIn Headline:** *"Architecting Zero-Trust MCP Gateways & Production AI Ops for B2B Teams | Founder, Satpathy Solutions"*
- **Cold Email Infra (~$100–$150/mo):** Apollo.io + Sales Navigator · 2 secondary domains (`getsatpathysolutions.com`, `satpathyops.com`) · 4 warmed Google Workspace inboxes (SPF/DKIM/DMARC, 14-day warmup, 30–40 emails/inbox/day) · MillionVerifier (<2% bounce).
- **ICP (700–1,000 leads):** 20–250 employees, $3M–$50M revenue in US, UK, Netherlands, Nordics, DACH, UAE (skip 3-person dev startups & AI-native startups).
- **Cadence (25–30/day, <75 words, 0 links in Email #1):** Day 1 LinkedIn connect → Day 3 Cold Email #1 (buying signal + permission-based Loom ask) → Day 5 Loom link / 4-vulnerabilities breakdown → Day 10 Value-add breakup.
- **Daily Schedule:** 9:00 AM–2:00 PM IST (Build/Delivery) · 6:30 PM–10:30 PM IST (US/EU Discovery Calls & LinkedIn).

## 4. Objection Handling Cheat Sheet
1. *"Can't our engineers build this with Claude Code?"* → Prototyping takes a weekend; owning OAuth, MCP spec drift (2x/yr), security liability, and 2 workflows/mo pulls $160k engineers off core product.
2. *"No overseas access to production data."* → Everything deploys as hardened Docker/Terraform inside *your* AWS/GCP/Azure VPC. Secrets stay in your Vault; zero rows touch our servers.
3. *"$3,500/mo feels steep."* → Tier 1 Foundation is $2,000/mo (maintenance only). Most choose Tier 2 ($3,500/mo) because 2 monthly workflows replace 30–50 manual hrs/mo.
