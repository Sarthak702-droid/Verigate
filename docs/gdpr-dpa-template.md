# GDPR Data Processing Agreement (DPA) — Summary Template

> *Note: Have counsel review before executing with EU/DACH/UK enterprise customers.*

- **Processor:** Satpathy Solutions (Engineering & Software Delivery)
- **Controller:** Client Organization (Data Owner)
- **Zero-Residency Guarantee:** Verigate executes strictly within the Controller's sovereign cloud VPC (**AWS `eu-central-1` Frankfurt**, **Hetzner Falkenstein Germany**, or Client-owned AWS/GCP/Azure VPC). **No EU personal data ever transits or resides on India-region infrastructure.**
- **Sub-processors & LLM Vendor ZDR:** None operated by Satpathy Solutions for client operational payloads. Controller contracts directly with its own cloud provider and LLM API vendor and **must maintain an active Zero Data Retention (ZDR) / DPA agreement with its LLM provider** (scrubbed payloads still reach the LLM API).
- **Private RAG Zero-Egress:** Tier 3 Qdrant vector search uses local in-VPC **`BAAI/bge-m3` (`1024`-dim)** embeddings (no external OpenAI embedding calls) with `"is_tenant": true` HNSW isolation.
- **Regional PII Coverage:** In-VPC fail-closed scrubber normalizes Unicode (strips zero-width/BiDi/Tag chars) and masks US SSN/EIN, EU Tax ID, **UK NINO**, **DE Steuer-ID**, **NL BSN**, **CH AHV**, **UAE Emirates ID**, **IN PAN/Aadhaar**, IBAN, Luhn credit cards, emails, and phones.
- **Secrets Custody:** Production API keys, DB credentials, and HMAC signing secrets remain exclusively inside Controller's native Vault / Secrets Manager (no default literals in Terraform/Compose).
- **GDPR Art. 17 & Immutable Auditability:** PostgreSQL enforces `ENABLE/FORCE ROW LEVEL SECURITY`, `ON DELETE RESTRICT`, immutable triggers, and SHA-256 hash chaining. Analytical stores (ClickHouse `ReplacingMergeTree` / `AggregatingMergeTree`, 7-year warm/cold S3 WORM tiering) persist HMAC-pseudonymized **`principal_token`** values rather than raw emails, supporting erasure of identity mappings without breaking compliance immutability.
