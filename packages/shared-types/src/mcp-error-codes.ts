export const MCP_ERROR_CODES = {
  UNAUTHENTICATED: {
    httpStatus: 401,
    code: "UNAUTHENTICATED",
    jsonRpcCode: -32001,
    description: "Missing, malformed, or expired OAuth 2.1 JWT. Re-authenticate via IdP.",
  },
  FORBIDDEN_RBAC: {
    httpStatus: 403,
    code: "FORBIDDEN_RBAC",
    jsonRpcCode: -32003,
    description: "Human principal IdP groups lack entitlement for target tool schema.",
  },
  TOOL_PIN_MISMATCH: {
    httpStatus: 403,
    code: "TOOL_PIN_MISMATCH",
    jsonRpcCode: -32004,
    description: "Tool signature SHA-256 does not match database-pinned contract hash.",
  },
  HITL_EXPIRED_OR_DECIDED: {
    httpStatus: 409,
    code: "HITL_EXPIRED_OR_DECIDED",
    jsonRpcCode: -32009,
    description: "Approval request has already been acted upon or exceeded its TTL.",
  },
  RATE_LIMIT_EXCEEDED: {
    httpStatus: 429,
    code: "RATE_LIMIT_EXCEEDED",
    jsonRpcCode: -32029,
    description: "Sliding window threshold exceeded in Valkey. Back off and retry.",
  },
  CIRCUIT_BREAKER_OPEN: {
    httpStatus: 503,
    code: "CIRCUIT_BREAKER_OPEN",
    jsonRpcCode: -32053,
    description: "Downstream enterprise system (ERP/CRM) error rate > 50%; circuit tripped open.",
  },
  SOD_VIOLATION: {
    httpStatus: 403,
    code: "SOD_VIOLATION",
    jsonRpcCode: -32013,
    description: "Separation of Duties violation: requester cannot approve their own mutating action.",
  },
  INVALID_SIGNATURE: {
    httpStatus: 401,
    code: "INVALID_SIGNATURE",
    jsonRpcCode: -32014,
    description: "Cryptographic HMAC-SHA256 signature verification failed.",
  },
  REPLAY_WINDOW_EXCEEDED: {
    httpStatus: 400,
    code: "REPLAY_WINDOW_EXCEEDED",
    jsonRpcCode: -32015,
    description: "Webhook timestamp exceeds the 300-second replay protection window.",
  },
  TOOL_NOT_FOUND: {
    httpStatus: 404,
    code: "TOOL_NOT_FOUND",
    jsonRpcCode: -32601,
    description: "Requested MCP tool is not registered in the static pinned registry.",
  },
  INVALID_PARAMS: {
    httpStatus: 400,
    code: "INVALID_PARAMS",
    jsonRpcCode: -32602,
    description: "Tool arguments failed strict schema validation.",
  },
} as const;

export type McpErrorKey = keyof typeof MCP_ERROR_CODES;
