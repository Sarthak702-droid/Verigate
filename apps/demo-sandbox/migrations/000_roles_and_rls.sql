-- Verigate — Least-Privilege Database Role Setup
-- Ensures application runtime user (mcp_gateway_app) can ONLY INSERT/SELECT audit logs
-- and CANNOT UPDATE, DELETE, or TRUNCATE audit history even if compromised.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_gateway_app') THEN
        CREATE ROLE mcp_gateway_app WITH LOGIN PASSWORD 'verigate_app_change_in_vault';
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO mcp_gateway_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO mcp_gateway_app;
