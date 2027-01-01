-- Verigate — Apply Least-Privilege Grants After Tables & Seeds Exist
GRANT SELECT, INSERT ON audit_logs_12field TO mcp_gateway_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs_12field FROM mcp_gateway_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs_12field FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON hitl_approval_requests TO mcp_gateway_app;
GRANT SELECT ON tenants, tool_registry_pins, rbac_policies TO mcp_gateway_app;
GRANT SELECT, INSERT, UPDATE ON siem_export_cursors, monthly_roi_snapshots TO mcp_gateway_app;
