-- Verigate — Least-Privilege Database Role Setup (Zero-Trust)
-- NOTE: NEVER hardcode production passwords in SQL! Inject via Vault / KMS / init script env.
-- Example: psql -v app_password="$MCP_APP_DB_PASSWORD" -f 000_roles_and_rls.sql

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_gateway_app') THEN
        -- Role created WITHOUT default password literal; provisioning sets credential from Vault/KMS.
        CREATE ROLE mcp_gateway_app NOINHERIT LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_admin') THEN
        CREATE ROLE mcp_admin NOINHERIT NOLOGIN;
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO mcp_gateway_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC, mcp_gateway_app;

-- Helper function for fail-closed RLS tenant isolation.
-- Every transaction MUST run: SET LOCAL app.current_tenant_id = '<uuid>';
CREATE OR REPLACE FUNCTION app_current_tenant_id() RETURNS UUID AS $$
BEGIN
    RETURN NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
END;
$$ LANGUAGE plpgsql STABLE;
