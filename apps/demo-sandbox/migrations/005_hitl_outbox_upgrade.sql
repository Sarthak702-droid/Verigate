-- Verigate — Step 2 Idempotent Upgrade Migration: Single-Writer HITL Execution + hitl_outbox
-- Safe to run repeatedly on both existing pre-Step-2 PostgreSQL 16 volumes and fresh DBs.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Ensure fail-closed RLS helper exists (from 000_roles_and_rls.sql)
CREATE OR REPLACE FUNCTION app_current_tenant_id() RETURNS UUID AS $$
BEGIN
    RETURN NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
END;
$$ LANGUAGE plpgsql STABLE;

-- Upgrade hitl_approval_requests with Step 2 columns & FSM constraints
ALTER TABLE hitl_approval_requests
    ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR(128),
    ADD COLUMN IF NOT EXISTS enc_key_id VARCHAR(64) DEFAULT 'k1',
    ADD COLUMN IF NOT EXISTS enc_nonce BYTEA,
    ADD COLUMN IF NOT EXISTS expected_etag VARCHAR(128),
    ADD COLUMN IF NOT EXISTS hmac_key_id VARCHAR(64) DEFAULT 'k1',
    ADD COLUMN IF NOT EXISTS execution_attempts INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_error TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS uq_hitl_idempotency_key
    ON hitl_approval_requests(idempotency_key)
    WHERE idempotency_key IS NOT NULL;

ALTER TABLE hitl_approval_requests
    DROP CONSTRAINT IF EXISTS hitl_approval_requests_status_check;
ALTER TABLE hitl_approval_requests
    ADD CONSTRAINT hitl_approval_requests_status_check CHECK (status IN (
        'PENDING', 'APPROVED', 'EXECUTING', 'REJECTED', 'EXPIRED', 'EXECUTED', 'FAILED', 'CANCELLED'
    ));

ALTER TABLE hitl_approval_requests
    DROP CONSTRAINT IF EXISTS hitl_approval_requests_channel_check;
ALTER TABLE hitl_approval_requests
    ADD CONSTRAINT hitl_approval_requests_channel_check CHECK (channel IN (
        'SLACK', 'TEAMS', 'MAGIC_LINK'
    ));

-- Create transactional HITL outbox table (matches 001_postgres_schema.sql)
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

-- Enforce RLS tenant isolation on hitl_outbox
ALTER TABLE hitl_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_hitl_outbox ON hitl_outbox;
CREATE POLICY tenant_isolation_hitl_outbox ON hitl_outbox
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());

-- Ensure least-privilege grants for mcp_gateway_app when role exists
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_gateway_app') THEN
        GRANT SELECT, INSERT, UPDATE ON hitl_approval_requests, hitl_outbox TO mcp_gateway_app;
    END IF;
END $$;
