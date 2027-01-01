# Verigate — Production Security & Architecture Audit Report

**Audit Scope:** 4 Architecture PDFs (*PRD*, *Tech Stack & Infra*, *Detailed API & DB Architecture*, *Business Logic / DSA / SDLC*) + Live Monorepo Codebase (`Sarthak702-droid/Verigate`)  
**Methodology:** Two-pass adversarial audit (Round 1: Spec Drift, Protocol, DB & Compliance Gaps · Round 2: Exploit Chains, Crypto/Webhook Bugs, PII Evasion & Runtime Traps)  
**Remediation Policy:** Priority-ordered (P0 → P1 → P2), one isolated branch & PR per GitHub issue.

---

## Executive Remediation Summary

| Issue | Severity | Domain | Finding Summary | PR | Status |
|---|---|---|---|---|---|
| [#1](https://github.com/Sarthak702-droid/Verigate/issues/1) | `P0-critical` | MCP / Auth | Unauth `GET`/`DELETE /mcp`, cross-user SSE eavesdropping, `DELETE /mcp` rate-limit wipe, missing `Origin` / `MCP-Protocol-Version` checks | [PR #13](https://github.com/Sarthak702-droid/Verigate/pull/13) | Merged & Closed |
| [#2](https://github.com/Sarthak702-droid/Verigate/issues/2) | `P0-critical` | OAuth 2.1 | RFC 9470 → **RFC 9728** metadata fix, full RFC 8414 contract, CIMD SSRF guard (RFC1918 / loopback / IMDS blocked), prod gate on demo grant | [PR #14](https://github.com/Sarthak702-droid/Verigate/pull/14) | Merged & Closed |
| [#3](https://github.com/Sarthak702-droid/Verigate/issues/3) | `P0-critical` | HITL / Crypto | Teams HMAC bypass, canonical RFC 8785 JSON HMAC (no delimiter collision), `rawBody` + 300s replay dedup, DB-before-Slack persist, `EXECUTING`/`CANCELLED` FSM + `expected_etag`, `mrkdwn` escape | [PR #15](https://github.com/Sarthak702-droid/Verigate/pull/15) | Merged & Closed |
| [#4](https://github.com/Sarthak702-droid/Verigate/issues/4) | `P0-critical` | PostgreSQL 16+ | `ENABLE/FORCE ROW LEVEL SECURITY` on all 9 tenant tables, `ON DELETE RESTRICT`, immutable trigger, hash chain (`prev_event_hash`/`event_hash`), pseudonymized `principal_token`, `signing_keys`, `tenant_user_mappings`, `hitl_outbox` | [PR #16](https://github.com/Sarthak702-droid/Verigate/pull/16) | Merged & Closed |
| [#5](https://github.com/Sarthak702-droid/Verigate/issues/5) | `P0-critical` | ClickHouse / Qdrant | `AggregatingMergeTree()` + `quantileState(0.95)`, `ReplacingMergeTree` dedup, `ZSTD` codecs, 7-yr S3 WORM tiering; Qdrant `1024`-dim local BGE-M3 zero-egress + `is_tenant: true` + lifecycle fields | [PR #17](https://github.com/Sarthak702-droid/Verigate/pull/17) | Merged & Closed |
| [#6](https://github.com/Sarthak702-droid/Verigate/issues/6) | `P0-critical` | PII / Injection | Fail-closed Presidio NER (`503`), NFKC + invisible/BiDi/Tag char stripping, UK/DE/NL/CH/UAE/IN PII recognizers, markdown image exfil block, per-call nonce `<data-XXXXXXXXXXXX>` boundaries | [PR #18](https://github.com/Sarthak702-droid/Verigate/pull/18) | Merged & Closed |
| [#7](https://github.com/Sarthak702-droid/Verigate/issues/7) | `P1-high` | API / Security | Strict CORS allowlist, `rawBody` + `1mb` caps, prod secret fail-fast, HMAC-signed bounded cursors, CSV Formula Injection (CWE-1236) escape, prod `simulate-tamper` gate | [PR #19](https://github.com/Sarthak702-droid/Verigate/pull/19) | Merged & Closed |
| [#8](https://github.com/Sarthak702-droid/Verigate/issues/8) | `P1-high` | Resilience / RBAC | Circuit breaker `HALF_OPEN` single-probe lock, JWKS-tolerant `/health/ready` (`503` on tamper), `tools/list` pin verification, RBAC non-positive/`NaN`/`Infinity` amount guard | [PR #20](https://github.com/Sarthak702-droid/Verigate/pull/20) | Merged & Closed |
| [#9](https://github.com/Sarthak702-droid/Verigate/issues/9) | `P1-high` | Manifest / Audit | Removed `include_tax_id` PII toggle, regenerated 8 pins, recursive prototype-pollution key rejection, `request_correlation_id` + `audit_dropped_count` / `verigate_audit_dropped_total` | [PR #21](https://github.com/Sarthak702-droid/Verigate/pull/21) | Merged & Closed |
| [#10](https://github.com/Sarthak702-droid/Verigate/issues/10) | `P1-high` | Infra / Ops | Caddy `1MB` limit, CSP, `Permissions-Policy`, Go TLS 1.3 note; Compose Valkey `noeviction` + healthchecks + n8n isolation; Terraform RDS password removal + Multi-AZ/PITR; n8n constant-time HMAC check | [PR #22](https://github.com/Sarthak702-droid/Verigate/pull/22) | Merged & Closed |
| [#11](https://github.com/Sarthak702-droid/Verigate/issues/11) | `P2-medium` | Docs / Spec | Aligned 14 *business* days SLA, RFC 9728, Go GC correction, regional PII list, client LLM ZDR disclosure & this audit report | Current PR | In Review |
| [#12](https://github.com/Sarthak702-droid/Verigate/issues/12) | `P2-medium` | DX / README | Engaging production-grade `README.md` with architecture diagram, security matrix, quickstart & E2E proof | Next PR | Planned |

---

## Key Technical Corrections to Original PDF Drafts

1. **OAuth Protected Resource Metadata RFC:** Corrected from RFC 9470 (*Step-Up Authentication*) to **RFC 9728**.
2. **Go 1.23 Runtime Description:** Corrected incorrect *"non-garbage-collected"* claim — Go uses a concurrent tri-color garbage collector (unlike Rust).
3. **Caddy v2 TLS 1.3 Cipher Pinning:** Go's `crypto/tls` enforces TLS 1.3 minimum version but does **not** expose per-cipher-suite selection for TLS 1.3. Cipher pinning applies only to TLS 1.2 or Envoy/OpenSSL termination.
4. **Valkey ZSET Rate-Limit Complexity:** Sliding-window `ZREMRANGEBYSCORE + ZADD + ZCARD` is **`O(log W + M)`**, not `O(1)`.
5. **SLA Consistency:** Standardized contract Risk Reversal Guarantee strictly on **14 business days** across PRD, SOW, and Runbook.
6. **RFC 8693 OBO Reality Matrix:** HubSpot, Xero, NetSuite, SAP Business One, and raw PostgreSQL do not natively support RFC 8693 OBO. Production deployments use native OBO where supported (Entra/Okta APIs), encrypted per-user OAuth refresh vaults for SaaS connectors, and `SET LOCAL ROLE` / RLS session context for PostgreSQL.
7. **Tool Name Compatibility:** Recommended `^[a-zA-Z0-9_-]{1,64}$` for cross-host LLM compatibility where dot-separated names may be rejected by upstream APIs.
8. **LLM Vendor Zero Data Retention (ZDR):** In-VPC PII scrubbing removes known entities, yet scrubbed payloads still leave the VPC toward the client's chosen LLM vendor API (Anthropic/OpenAI). Clients must maintain their own Enterprise ZDR agreement with their LLM provider.
9. **Node.js Regex Engine Note:** JavaScript's native `RegExp` uses backtracking NFA (not DFA); high-throughput untrusted inputs in production should use `node-re2` alongside strict `1mb` request body caps.
10. **Durable Audit Buffering:** In-memory ring buffers expose `audit_dropped_count` / `verigate_audit_dropped_total` and must be backed by a durable Valkey Stream / WAL spool in Tier 2/3 zero-loss deployments.
