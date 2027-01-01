-- Verigate — Apply Least-Privilege Grants After Tables & Seeds Exist
REVOKE ALL ON audit_logs_12field FROM PUBLIC, mcp_gateway_app;
GRANT SELECT, INSERT ON audit_logs_12field TO mcp_gateway_app;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_12field_seq_id_seq TO mcp_gateway_app;

GRANT SELECT, INSERT, UPDATE ON hitl_approval_requests, hitl_outbox TO mcp_gateway_app;
GRANT SELECT ON tenants, signing_keys, tool_registry_pins, rbac_policies, tenant_user_mappings TO mcp_gateway_app;
GRANT SELECT, INSERT, UPDATE ON siem_export_cursors, monthly_roi_snapshots TO mcp_gateway_app;
