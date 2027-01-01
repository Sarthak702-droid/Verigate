# GDPR Data Processing Agreement (DPA) — Summary Template

> *Note: Have counsel review before executing with EU/DACH/UK enterprise customers.*

- **Processor:** Satpathy Solutions (Engineering & Software Delivery)
- **Controller:** Client Organization (Data Owner)
- **Zero-Residency Guarantee:** Verigate executes strictly within the Controller's sovereign cloud VPC (**AWS `eu-central-1` Frankfurt**, **Hetzner Falkenstein Germany**, or Client-owned AWS/GCP/Azure VPC). **No EU personal data ever transits or resides on India-region infrastructure.**
- **Sub-processors:** None operated by Satpathy Solutions for client operational payloads. Controller contracts directly with its own cloud provider and LLM API vendor.
- **Secrets Custody:** Production API keys, DB credentials, and HMAC signing secrets remain exclusively inside Controller's native Vault / Secrets Manager.
- **Auditability:** Append-only 12-field decision telemetry retained inside Controller's database (default 365-day ClickHouse TTL) with zero raw PII stored in parameter hashes (`SHA-256`).
