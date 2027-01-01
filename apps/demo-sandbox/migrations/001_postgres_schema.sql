-- Verigate — Zero-Trust MCP & AI Ops Engine
-- PostgreSQL 16+ Complete Production DDL (7 core tables + append-only RBAC)

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Tenants Table
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    company_name VARCHAR(255) NOT NULL,
    tier VARCHAR(16) NOT NULL CHECK (tier IN ('TIER_1', 'TIER_2', 'TIER_3')),
    residency_region VARCHAR(64) NOT NULL DEFAULT 'eu-central-1',
    idp_provider VARCHAR(32) NOT NULL CHECK (idp_provider IN ('OKTA', 'ENTRA_ID', 'GOOGLE_WORKSPACE')),
    idp_issuer_url VARCHAR(512) NOT NULL,
    siem_target VARCHAR(32) DEFAULT 'NONE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Tool Registry Pins Table (Cryptographic SHA-256 Tool-Pinning)
CREATE TABLE IF NOT EXISTS tool_registry_pins (
    tool_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    tool_name VARCHAR(128) NOT NULL,
    downstream_system VARCHAR(64) NOT NULL,
    access_mode VARCHAR(16) NOT NULL CHECK (access_mode IN ('READ_ONLY', 'HITL_WRITE')),
    pagination_cap INT NOT NULL CHECK (pagination_cap BETWEEN 1 AND 50),
    schema_json JSONB NOT NULL,
    schema_sha256 CHAR(64) NOT NULL,
    version VARCHAR(32) NOT NULL DEFAULT 'v1.0',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    pinned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tool_tenant_version UNIQUE (tenant_id, tool_name, version)
);
CREATE INDEX IF NOT EXISTS idx_tool_pins_lookup
    ON tool_registry_pins(tenant_id, tool_name, is_active);

-- 3. RBAC Policies Table (Default-Deny)
CREATE TABLE IF NOT EXISTS rbac_policies (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    policy_version VARCHAR(64) NOT NULL,
    idp_group VARCHAR(128) NOT NULL,
    tool_name VARCHAR(128) NOT NULL,
    effect VARCHAR(8) NOT NULL CHECK (effect IN ('ALLOW', 'DENY')),
    pii_redaction_rules JSONB NOT NULL DEFAULT '[]'::jsonb,
    hitl_approver_group VARCHAR(128),
    max_amount_threshold NUMERIC(14,2) DEFAULT NULL,
    effective_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS idx_rbac_lookup
    ON rbac_policies(tenant_id, idp_group, tool_name, is_active);

-- 4. HITL Approval Requests Table (FSM State Machine)
CREATE TABLE IF NOT EXISTS hitl_approval_requests (
    request_id VARCHAR(32) PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    requester_principal VARCHAR(255) NOT NULL,
    agent_client_id VARCHAR(64) NOT NULL,
    tool_name VARCHAR(128) NOT NULL,
    resource_id VARCHAR(128),
    policy_id_version VARCHAR(64) NOT NULL,
    args_sanitized_json JSONB NOT NULL,
    args_encrypted_payload BYTEA NOT NULL,
    diff_preview_json JSONB NOT NULL,
    blast_radius_summary TEXT,
    payload_hmac_sha256 CHAR(64) NOT NULL,
    status VARCHAR(24) NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'EXECUTED', 'FAILED')),
    channel VARCHAR(16) NOT NULL CHECK (channel IN ('SLACK', 'TEAMS')),
    channel_message_ts VARCHAR(64),
    approver_principal VARCHAR(255),
    decision_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    executed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_hitl_pending
    ON hitl_approval_requests(tenant_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_hitl_req_lookup
    ON hitl_approval_requests(request_id, tenant_id);

-- 5. Immutable 12-Field Audit Log Table (Append-Only)
CREATE TABLE IF NOT EXISTS audit_logs_12field (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    agent_client_id VARCHAR(64) NOT NULL,
    human_principal VARCHAR(255) NOT NULL,
    delegation_chain JSONB NOT NULL,
    tool_name VARCHAR(128) NOT NULL,
    sanitized_param_hash CHAR(64) NOT NULL,
    resource_id VARCHAR(128),
    normalized_action VARCHAR(32) NOT NULL CHECK (normalized_action IN ('READ', 'PROPOSE_WRITE', 'EXECUTE_WRITE', 'DENY')),
    policy_id_version VARCHAR(64) NOT NULL,
    allow_deny VARCHAR(16) NOT NULL CHECK (allow_deny IN ('ALLOW', 'DENY', 'PENDING_HITL')),
    decision_reason TEXT,
    execution_outcome VARCHAR(32) NOT NULL CHECK (execution_outcome IN ('SUCCESS', 'BLOCKED_RBAC', 'BLOCKED_PII', 'AWAITING_HITL', 'ERROR')),
    latency_ms INT NOT NULL CHECK (latency_ms >= 0),
    pii_redacted_count INT NOT NULL DEFAULT 0,
    records_impacted_count INT NOT NULL DEFAULT 0
);

-- Enforce strict append-only immutability
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs_12field FROM PUBLIC;

CREATE INDEX IF NOT EXISTS idx_audit_tenant_time
    ON audit_logs_12field(tenant_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_principal_time
    ON audit_logs_12field(tenant_id, human_principal, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_tool_decision
    ON audit_logs_12field(tenant_id, tool_name, allow_deny);

-- 6. SIEM Export Cursors Table
CREATE TABLE IF NOT EXISTS siem_export_cursors (
    cursor_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    target_system VARCHAR(32) NOT NULL,
    last_exported_event_id UUID,
    last_exported_timestamp TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_siem_cursor UNIQUE (tenant_id, target_system)
);

-- 7. Monthly ROI Snapshots Table
CREATE TABLE IF NOT EXISTS monthly_roi_snapshots (
    snapshot_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    reporting_month CHAR(7) NOT NULL,
    total_tool_calls BIGINT NOT NULL DEFAULT 0,
    blocked_security_events BIGINT NOT NULL DEFAULT 0,
    pii_redactions_count BIGINT NOT NULL DEFAULT 0,
    hitl_approved_count INT NOT NULL DEFAULT 0,
    hitl_rejected_count INT NOT NULL DEFAULT 0,
    estimated_hours_saved NUMERIC(10,2) NOT NULL DEFAULT 0.00,
    p95_latency_ms INT NOT NULL DEFAULT 0,
    generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tenant_month UNIQUE (tenant_id, reporting_month)
);

-- Least-privilege runtime role setup (when mcp_gateway_app exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_gateway_app') THEN
        GRANT SELECT, INSERT ON audit_logs_12field TO mcp_gateway_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs_12field FROM mcp_gateway_app;
        GRANT SELECT, INSERT, UPDATE ON hitl_approval_requests TO mcp_gateway_app;
        GRANT SELECT ON tenants, tool_registry_pins, rbac_policies TO mcp_gateway_app;
        GRANT SELECT, INSERT, UPDATE ON siem_export_cursors, monthly_roi_snapshots TO mcp_gateway_app;
    END IF;
END $$;
