# Verigate — STRIDE Threat Model Template

| STRIDE Threat | Standard MCP Failure | Verigate Mitigation Control | Verification Test |
|---|---|---|---|
| **Spoofing** | Shared static admin API key | OAuth 2.1 + PKCE (`S256`) + RS256 JWKS + RFC 8693 OBO | Missing/invalid JWT → `401` |
| **Tampering** | Runtime tool-schema poisoning / prompt injection | RFC 8785 canonical SHA-256 + HMAC-SHA256 Tool-Pinning; `<data>` delimiters | Tamper toggle → `403 TOOL_PIN_MISMATCH` |
| **Repudiation** | Downstream CRM shows `AI_Service_Account` | Immutable append-only 12-field audit log (`REVOKE UPDATE, DELETE`) | Audit row visible `<2.0s` |
| **Info Disclosure** | Junior rep reads payroll/SSN; 10,000-row dump | Default-Deny RBAC + 2-stage zero-egress PII scrubber + hard 25-row cap | Raw SSN/EIN absent, `[REDACTED_PII]` present |
| **Denial of Service** | Unbounded query / Denial-of-Wallet token spike | Valkey sliding-window rate limit + daily token budget + circuit breaker | `429 RATE_LIMIT_EXCEEDED` / `503` |
| **Elevation of Privilege** | AI auto-issues refunds/credits; self-approval | `HITL_WRITE` gate + HMAC signed Slack/Teams card + Separation of Duties | Self-approve → `403 SOD_VIOLATION` |
