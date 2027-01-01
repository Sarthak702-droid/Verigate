-- Verigate — Zero-Trust MCP & AI Ops Engine
-- PostgreSQL 16+ Hardened Production DDL
-- Includes: RLS tenant isolation, ON DELETE RESTRICT audit immutability,
--           tamper-evident hash-chain columns, DB-level SoD, transactional outbox,
--           Ed25519 tool signature metadata, and GDPR Art. 17 pseudonymization.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Shared updated_at trigger function
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Immutable append-only defense-in-depth trigger for audit logs
CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs_12field is strictly append-only; % is prohibited', TG_OP;
END;
$$ LANGUAGE plpgsql;

-- 1. Tenants Table
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    company_name VARCHAR(255) NOT NULL,
    tier VARCHAR(16) NOT NULL CHECK (tier IN ('TIER_1', 'TIER_2', 'TIER_3')),
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DECOMMISSIONED')),
    residency_region VARCHAR(64) NOT NULL DEFAULT 'eu-central-1'
        CHECK (residency_region IN ('eu-central-1', 'hetzner-de', 'us-east-1')),
    idp_provider VARCHAR(32) NOT NULL CHECK (idp_provider IN ('OKTA', 'ENTRA_ID', 'GOOGLE_WORKSPACE')),
    idp_issuer_url VARCHAR(512) NOT NULL,
    siem_target VARCHAR(32) DEFAULT 'NONE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS trg_tenants_updated_at ON tenants;
CREATE TRIGGER trg_tenants_updated_at
    BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 2. Signing Keys Registry (supports zero-downtime key rotation by kid)
CREATE TABLE IF NOT EXISTS signing_keys (
    key_id VARCHAR(64) PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    purpose VARCHAR(32) NOT NULL CHECK (purpose IN ('HITL_HMAC', 'HITL_DEK', 'TOOL_PIN_ED25519', 'CURSOR_HMAC')),
    public_key_pem TEXT,
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ROTATING', 'RETIRED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at TIMESTAMPTZ
);

-- 3. Tool Registry Pins Table (Cryptographic SHA-256 + Ed25519 Signature)
CREATE TABLE IF NOT EXISTS tool_registry_pins (
    tool_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    tool_name VARCHAR(128) NOT NULL,
    downstream_system VARCHAR(64) NOT NULL,
    access_mode VARCHAR(16) NOT NULL CHECK (access_mode IN ('READ_ONLY', 'HITL_WRITE')),
    pagination_cap INT NOT NULL CHECK (pagination_cap BETWEEN 1 AND 50),
    schema_json JSONB NOT NULL,
    schema_sha256 CHAR(64) NOT NULL,
    manifest_sig_ed25519 TEXT,
    signing_key_id VARCHAR(64),
    version VARCHAR(32) NOT NULL DEFAULT 'v1.0',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    pinned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tool_tenant_version UNIQUE (tenant_id, tool_name, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_tool_pin
    ON tool_registry_pins(tenant_id, tool_name) WHERE is_active = TRUE;
CREATE INDEX IF NOT EXISTS idx_tool_pins_lookup
    ON tool_registry_pins(tenant_id, tool_name, is_active);

-- 4. RBAC Policies Table (Default-Deny, deny-overrides, currency-aware thresholds)
CREATE TABLE IF NOT EXISTS rbac_policies (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    policy_version VARCHAR(64) NOT NULL,
    idp_group VARCHAR(128) NOT NULL,
    tool_name VARCHAR(128) NOT NULL,
    effect VARCHAR(8) NOT NULL CHECK (effect IN ('ALLOW', 'DENY')),
    pii_redaction_rules JSONB NOT NULL DEFAULT '[]'::jsonb,
    hitl_approver_group VARCHAR(128),
    max_amount_threshold NUMERIC(14,2) DEFAULT NULL CHECK (max_amount_threshold IS NULL OR max_amount_threshold > 0),
    currency CHAR(3) DEFAULT 'USD',
    effective_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    effective_until TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT uq_rbac_tuple UNIQUE (tenant_id, policy_version, idp_group, tool_name)
);
CREATE INDEX IF NOT EXISTS idx_rbac_lookup
    ON rbac_policies(tenant_id, idp_group, tool_name, is_active);

-- 5. Verified Chat <-> IdP Identity Mapping (eliminates mutable email SoD bypass)
CREATE TABLE IF NOT EXISTS tenant_user_mappings (
    mapping_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    idp_issuer VARCHAR(512) NOT NULL,
    idp_subject VARCHAR(255) NOT NULL,
    display_email VARCHAR(255),
    slack_user_id VARCHAR(64),
    teams_aad_object_id VARCHAR(64),
    idp_groups JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    revoked_after TIMESTAMPTZ,
    last_synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_idp_identity UNIQUE (tenant_id, idp_issuer, idp_subject)
);

-- 6. HITL Approval Requests Table (Hardened FSM + DB-level SoD & TTL guards)
CREATE TABLE IF NOT EXISTS hitl_approval_requests (
    request_id VARCHAR(32) PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    idempotency_key VARCHAR(128) UNIQUE,
    requester_principal VARCHAR(255) NOT NULL,
    agent_client_id VARCHAR(64) NOT NULL,
    tool_name VARCHAR(128) NOT NULL,
    resource_id VARCHAR(128),
    policy_id_version VARCHAR(64) NOT NULL,
    args_sanitized_json JSONB NOT NULL,
    args_encrypted_payload BYTEA NOT NULL,
    enc_key_id VARCHAR(64) DEFAULT 'k1',
    enc_nonce BYTEA,
    diff_preview_json JSONB NOT NULL,
    expected_etag VARCHAR(128),
    blast_radius_summary TEXT,
    payload_hmac_sha256 CHAR(64) NOT NULL,
    hmac_key_id VARCHAR(64) DEFAULT 'k1',
    status VARCHAR(24) NOT NULL CHECK (status IN (
        'PENDING', 'APPROVED', 'EXECUTING', 'REJECTED', 'EXPIRED', 'EXECUTED', 'FAILED', 'CANCELLED'
    )),
    channel VARCHAR(16) NOT NULL CHECK (channel IN ('SLACK', 'TEAMS', 'MAGIC_LINK')),
    channel_message_ts VARCHAR(64),
    approver_principal VARCHAR(255),
    decision_reason TEXT,
    execution_attempts INT NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    executed_at TIMESTAMPTZ,
    CONSTRAINT chk_hitl_ttl CHECK (expires_at > created_at),
    CONSTRAINT chk_hitl_sod CHECK (
        approver_principal IS NULL OR LOWER(approver_principal) <> LOWER(requester_principal)
    )
);
CREATE INDEX IF NOT EXISTS idx_hitl_pending
    ON hitl_approval_requests(tenant_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_hitl_tenant_req
    ON hitl_approval_requests(tenant_id, request_id);

-- 7. Transactional HITL Execution Outbox (at-least-once reliable n8n dispatch)
CREATE TABLE IF NOT EXISTS hitl_outbox (
    outbox_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    request_id VARCHAR(32) NOT NULL REFERENCES hitl_approval_requests(request_id) ON DELETE RESTRICT,
    payload_json JSONB NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'DISPATCHED', 'DEAD_LETTER')),
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_hitl_outbox_pending
    ON hitl_outbox(status, next_attempt_at);

-- 8. Immutable 12-Field Audit Log Table (ON DELETE RESTRICT + Trigger + Hash Chain + Keyset)
-- Note: For >10M rows/mo, convert to monthly RANGE partitioning on timestamp with PK (event_id, timestamp).
CREATE TABLE IF NOT EXISTS audit_logs_12field (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    seq_id BIGSERIAL NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    request_correlation_id UUID,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    agent_client_id VARCHAR(64) NOT NULL,
    human_principal VARCHAR(255) NOT NULL,
    principal_token CHAR(64), -- HMAC-pseudonymized subject for GDPR Art. 17 crypto-shredding
    delegation_chain JSONB NOT NULL,
    tool_name VARCHAR(128) NOT NULL,
    sanitized_param_hash CHAR(64) NOT NULL,
    resource_id VARCHAR(128),
    normalized_action VARCHAR(32) NOT NULL CHECK (normalized_action IN ('READ', 'PROPOSE_WRITE', 'EXECUTE_WRITE', 'DENY')),
    policy_id_version VARCHAR(64) NOT NULL,
    allow_deny VARCHAR(16) NOT NULL CHECK (allow_deny IN ('ALLOW', 'DENY', 'PENDING_HITL', 'EXPIRED')),
    decision_reason TEXT,
    execution_outcome VARCHAR(32) NOT NULL CHECK (execution_outcome IN ('SUCCESS', 'BLOCKED_RBAC', 'BLOCKED_PII', 'AWAITING_HITL', 'ERROR', 'ABORTED')),
    latency_ms INT NOT NULL CHECK (latency_ms >= 0),
    gateway_latency_ms INT CHECK (gateway_latency_ms IS NULL OR gateway_latency_ms >= 0),
    downstream_latency_ms INT CHECK (downstream_latency_ms IS NULL OR downstream_latency_ms >= 0),
    pii_redacted_count INT NOT NULL DEFAULT 0,
    records_impacted_count INT NOT NULL DEFAULT 0,
    prev_event_hash CHAR(64),
    event_hash CHAR(64)
);

-- Enforce strict append-only immutability (role privileges + trigger defense-in-depth)
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs_12field FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_immutable ON audit_logs_12field;
CREATE TRIGGER trg_audit_immutable
    BEFORE UPDATE OR DELETE ON audit_logs_12field
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

-- Deterministic keyset pagination indexes (tie-break by event_id DESC)
CREATE INDEX IF NOT EXISTS idx_audit_tenant_time
    ON audit_logs_12field(tenant_id, timestamp DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_principal_time
    ON audit_logs_12field(tenant_id, human_principal, timestamp DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_tool_decision
    ON audit_logs_12field(tenant_id, tool_name, allow_deny, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_seq_cursor
    ON audit_logs_12field(tenant_id, seq_id ASC);

-- 9. SIEM Export Cursors Table (monotonic seq watermark avoids out-of-order timestamp skips)
CREATE TABLE IF NOT EXISTS siem_export_cursors (
    cursor_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    target_system VARCHAR(32) NOT NULL,
    last_exported_seq_id BIGINT DEFAULT 0,
    last_exported_event_id UUID,
    last_exported_timestamp TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_siem_cursor UNIQUE (tenant_id, target_system)
);

-- 10. Monthly ROI Snapshots Table
CREATE TABLE IF NOT EXISTS monthly_roi_snapshots (
    snapshot_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    reporting_month CHAR(7) NOT NULL CHECK (reporting_month ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    total_tool_calls BIGINT NOT NULL DEFAULT 0,
    blocked_security_events BIGINT NOT NULL DEFAULT 0,
    pii_redactions_count BIGINT NOT NULL DEFAULT 0,
    hitl_approved_count BIGINT NOT NULL DEFAULT 0,
    hitl_rejected_count BIGINT NOT NULL DEFAULT 0,
    estimated_hours_saved NUMERIC(10,2) NOT NULL DEFAULT 0.00,
    p95_latency_ms INT NOT NULL DEFAULT 0,
    generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tenant_month UNIQUE (tenant_id, reporting_month)
);

-- Enforce strict PostgreSQL Row-Level Security (RLS) across all tenant-scoped tables
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'signing_keys',
        'tool_registry_pins',
        'rbac_policies',
        'tenant_user_mappings',
        'hitl_approval_requests',
        'hitl_outbox',
        'audit_logs_12field',
        'siem_export_cursors',
        'monthly_roi_snapshots'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_%I ON %I', tbl, tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id = app_current_tenant_id()) WITH CHECK (tenant_id = app_current_tenant_id())',
            tbl, tbl
        );
    END LOOP;
END $$;
