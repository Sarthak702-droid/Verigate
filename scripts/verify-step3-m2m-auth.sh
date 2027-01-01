#!/usr/bin/env bash
# Verigate — Step 3 Live Docker/n8n Verification (OAuth 2.1 M2M + Persistent RS256 + token-refresh-helper)
#
# Spins up an isolated ephemeral production-mode stack (-p verigate-step3-verify) on
# non-conflicting localhost ports (gateway:23100, mock-erp:24100, n8n:25678), then:
#   1. Re-signs a temporary production pins.sha256.json using TOOL_PIN_HMAC_SECRET
#      (without mutating the committed dev-signed packages/tool-manifests/pins.sha256.json).
#   2. Injects persistent OAUTH_JWT_PRIVATE_KEY_PEM, OAUTH_JWT_KEY_ID, and 3 per-worker
#      OAUTH_M2M_SECRET_* values into mcp-gateway ONLY (NODE_ENV=production).
#   3. Creates the 3 encrypted httpBasicAuth credentials in n8n, imports & activates
#      workflows/n8n/token-refresh-helper.json FIRST, and imports the 3 scheduled worker
#      workflows with REPLACE_WITH_TOKEN_REFRESH_HELPER_WORKFLOW_ID replaced by the real ID.
#   4. Verifies client_credentials tokens (TTL 300-900s), n8n-sop-ingester rejection (401),
#      full least-privilege RBAC matrix (including n8n-hygiene-worker -> erp.issue_credit_memo 403),
#      audit_logs_12field (human_principal=svc:<id>, token_mode=SCOPED_GROUP_SERVICE_ACCOUNT),
#      restart persistence of pre-restart JWTs, AND live n8n Execute Workflow -> token-refresh-helper
#      -> POST /mcp round-trip in queue mode + external JS runner.

set -euo pipefail

COMPOSE_FILE="infra/docker/docker-compose.yml"
PROJECT="verigate-step3-verify"
GW_PORT="${VERIFY_GW_PORT:-23100}"
ERP_PORT="${VERIFY_ERP_PORT:-24100}"
N8N_PORT="${VERIFY_N8N_PORT:-25678}"

GW_URL="http://127.0.0.1:${GW_PORT}"
ERP_URL="http://127.0.0.1:${ERP_PORT}"
N8N_URL="http://127.0.0.1:${N8N_PORT}"

OVERRIDE_FILE=""
COOKIE_JAR=""
PROD_MANIFESTS_DIR=""

compose() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" "$@"
}

cleanup() {
  echo "=== Cleaning up isolated stack ($PROJECT) ==="
  if [[ -n "$OVERRIDE_FILE" && -f "$OVERRIDE_FILE" ]]; then
    compose down -v >/dev/null 2>&1 || true
  fi
  rm -f "${COOKIE_JAR:-}" "${OVERRIDE_FILE:-}" 2>/dev/null || true
  if [[ -n "$PROD_MANIFESTS_DIR" && -d "$PROD_MANIFESTS_DIR" ]]; then
    rm -rf "$PROD_MANIFESTS_DIR" 2>/dev/null || true
  fi
}
trap cleanup EXIT

export VERIGATE_DOCKER_SUBNET="${VERIGATE_DOCKER_SUBNET:-10.245.0.0/24}"
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-$(openssl rand -hex 24)}"
export MCP_APP_DB_PASSWORD="${MCP_APP_DB_PASSWORD:-$(openssl rand -hex 24)}"
export TOOL_PIN_HMAC_SECRET="${TOOL_PIN_HMAC_SECRET:-$(openssl rand -hex 32)}"
export HITL_HMAC_SECRET="${HITL_HMAC_SECRET:-$(openssl rand -hex 32)}"
export HITL_PAYLOAD_ENC_KEY="${HITL_PAYLOAD_ENC_KEY:-$(openssl rand -hex 32)}"
export INTERNAL_BRIDGE_SECRET="${INTERNAL_BRIDGE_SECRET:-$(openssl rand -hex 32)}"
export SLACK_SIGNING_SECRET="${SLACK_SIGNING_SECRET:-$(openssl rand -hex 32)}"
export N8N_DB_PASSWORD="${N8N_DB_PASSWORD:-$(openssl rand -hex 24)}"
export N8N_VALKEY_PASSWORD="${N8N_VALKEY_PASSWORD:-$(openssl rand -hex 24)}"
export N8N_ENCRYPTION_KEY="${N8N_ENCRYPTION_KEY:-$(openssl rand -base64 32)}"
export N8N_RUNNERS_AUTH_TOKEN="${N8N_RUNNERS_AUTH_TOKEN:-$(openssl rand -hex 24)}"

export OAUTH_JWT_KEY_ID="${OAUTH_JWT_KEY_ID:-verigate-prod-rs256-$(date +%Y%m%d)}"
export OAUTH_JWT_PRIVATE_KEY_PEM="${OAUTH_JWT_PRIVATE_KEY_PEM:-$(openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null)}"
export OAUTH_M2M_JWT_TTL_SECONDS="${OAUTH_M2M_JWT_TTL_SECONDS:-900}"
export OAUTH_M2M_SECRET_N8N_HYGIENE_WORKER="${OAUTH_M2M_SECRET_N8N_HYGIENE_WORKER:-$(openssl rand -hex 32)}"
export OAUTH_M2M_SECRET_N8N_RECON_WORKER="${OAUTH_M2M_SECRET_N8N_RECON_WORKER:-$(openssl rand -hex 32)}"
export OAUTH_M2M_SECRET_N8N_INBOX_ORDERS="${OAUTH_M2M_SECRET_N8N_INBOX_ORDERS:-$(openssl rand -hex 32)}"

echo "=== [1/7] Re-signing temporary production pins.sha256.json with production TOOL_PIN_HMAC_SECRET ==="
PROD_MANIFESTS_DIR=$(mktemp -d)
chmod 755 "$PROD_MANIFESTS_DIR"
cp packages/tool-manifests/tools.canonical.json "$PROD_MANIFESTS_DIR/tools.canonical.json"
cp packages/tool-manifests/policies.default.yaml "$PROD_MANIFESTS_DIR/policies.default.yaml"
node -e '
const fs = require("node:fs");
const path = require("node:path");
const { createHash, createHmac } = require("node:crypto");
const dir = process.argv[1];
const secret = process.env.TOOL_PIN_HMAC_SECRET;
const canonicalize = (v) => {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalize).join(",") + "]";
  const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(v[k])).join(",") + "}";
};
const tools = JSON.parse(fs.readFileSync(path.join(dir, "tools.canonical.json"), "utf8"));
const now = new Date().toISOString();
const pins = tools.map((tool) => {
  const canonical = canonicalize(tool);
  return {
    tool_name: tool.tool_name,
    version: tool.version,
    access_mode: tool.access_mode,
    schema_sha256: createHash("sha256").update(canonical, "utf8").digest("hex"),
    hmac_pin: createHmac("sha256", secret).update(canonical, "utf8").digest("hex"),
    pinned_at: now,
  };
});
fs.writeFileSync(
  path.join(dir, "pins.sha256.json"),
  JSON.stringify({ generated_at: now, algorithm: "RFC8785+SHA256+HMAC-SHA256", pins }, null, 2) + "\n",
);
console.log(`Signed ${pins.length} pins into ${dir}/pins.sha256.json`);
' "$PROD_MANIFESTS_DIR"
chmod 644 "$PROD_MANIFESTS_DIR"/*

OVERRIDE_FILE=$(mktemp --suffix=.yml)
cat > "$OVERRIDE_FILE" <<YAML
services:
  mcp-gateway:
    ports: !override
      - "127.0.0.1:${GW_PORT}:3100"
    volumes:
      - "${PROD_MANIFESTS_DIR}:/manifests:ro"
    environment:
      NODE_ENV: "production"
      PUBLIC_BASE_URL: "http://mcp-gateway:3100"
      OAUTH_ISSUER: "http://mcp-gateway:3100"
      OAUTH_AUDIENCE: "http://mcp-gateway:3100/mcp"
      MANIFESTS_DIR: "/manifests"
      HITL_EXECUTION_MODE: "n8n"
      N8N_HITL_EXECUTE_WEBHOOK_URL: "http://n8n-main:5678/webhook/verigate-hitl-execute"
      DATABASE_URL: "postgresql://mcp_gateway_app:${MCP_APP_DB_PASSWORD}@postgres:5432/verigate"
      OAUTH_JWT_KEY_ID: "\${OAUTH_JWT_KEY_ID}"
      OAUTH_JWT_PRIVATE_KEY_PEM: "\${OAUTH_JWT_PRIVATE_KEY_PEM}"
      OAUTH_M2M_JWT_TTL_SECONDS: "\${OAUTH_M2M_JWT_TTL_SECONDS}"
      OAUTH_M2M_SECRET_N8N_HYGIENE_WORKER: "\${OAUTH_M2M_SECRET_N8N_HYGIENE_WORKER}"
      OAUTH_M2M_SECRET_N8N_RECON_WORKER: "\${OAUTH_M2M_SECRET_N8N_RECON_WORKER}"
      OAUTH_M2M_SECRET_N8N_INBOX_ORDERS: "\${OAUTH_M2M_SECRET_N8N_INBOX_ORDERS}"
  mock-erp:
    ports: !override
      - "127.0.0.1:${ERP_PORT}:4100"
  n8n-main:
    ports: !override
      - "127.0.0.1:${N8N_PORT}:5678"
YAML

echo "=== [2/7] Building fresh mcp-gateway & mock-erp images ==="
compose build mcp-gateway mock-erp

echo "=== [3/7] Starting isolated stack (postgres, valkey, mock-erp, n8n queue stack, prod mcp-gateway) ==="
compose up -d postgres valkey mock-erp postgres-n8n valkey-n8n n8n-main n8n-worker n8n-runner

for i in $(seq 1 24); do
  if compose exec -T postgres pg_isready -U postgres -d verigate >/dev/null 2>&1; then
    echo "postgres healthy ($i polls)"
    break
  fi
  sleep 2
done

compose exec -T postgres psql -U postgres -d verigate -v ON_ERROR_STOP=1 \
  -c "ALTER ROLE mcp_gateway_app WITH PASSWORD '${MCP_APP_DB_PASSWORD}';" >/dev/null
compose exec -T postgres psql -U postgres -d verigate -v ON_ERROR_STOP=1 < apps/demo-sandbox/migrations/005_hitl_outbox_upgrade.sql >/dev/null

compose up -d mcp-gateway

wait_services() {
  for i in $(seq 1 36); do
    if curl -sf "${GW_URL}/health/ready" >/dev/null 2>&1 && \
       curl -sf "${ERP_URL}/health" >/dev/null 2>&1 && \
       curl -sf "${N8N_URL}/healthz" >/dev/null 2>&1; then
      st=$(compose ps --format '{{.Service}}:{{.Health}}' | tr '\n' ' ')
      if [[ "$st" == *"n8n-worker:healthy"* && "$st" == *"n8n-runner:healthy"* && "$st" == *"n8n-main:healthy"* && "$st" == *"mcp-gateway:healthy"* ]]; then
        echo "All services ready ($i polls): $st"
        return 0
      fi
    fi
    sleep 3
  done
  echo "FAIL: Services timed out" >&2
  compose ps >&2
  compose logs --tail=40 mcp-gateway n8n-main n8n-worker n8n-runner >&2
  return 1
}
wait_services

READY=$(curl -sf "${GW_URL}/health/ready")
echo "Gateway /health/ready (NODE_ENV=production): $READY"
python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert d['status']=='ready', d; assert d['pinned_tools_count']==8, d; assert d['postgres_ready'] is True, d" "$READY"

# Verify secrets were NOT leaked into n8n-main or n8n-worker env
if compose exec -T n8n-main env | grep -qE '^(OAUTH_JWT_PRIVATE_KEY_PEM|OAUTH_M2M_SECRET_)'; then
  echo "FAIL: Gateway OAuth secrets leaked into n8n-main env!" >&2
  exit 1
fi
echo "OK: Zero gateway OAuth secrets in n8n-main env"

echo "=== [4/7] Creating 3 encrypted httpBasicAuth credentials in n8n & importing workflows ==="
COOKIE_JAR=$(mktemp)
OWNER_EMAIL="verify-step3@verigate.local"
OWNER_PASS="VerigateStep3_$(openssl rand -hex 8)!A"

curl -sf -c "$COOKIE_JAR" -X POST "${N8N_URL}/rest/owner/setup" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$OWNER_EMAIL\",\"firstName\":\"Verify\",\"lastName\":\"Step3\",\"password\":\"$OWNER_PASS\"}" >/dev/null

create_basic_cred() {
  local name="$1"
  local user="$2"
  local pass="$3"
  local payload
  payload=$(python3 -c "import json,sys; print(json.dumps({'name':sys.argv[1],'type':'httpBasicAuth','data':{'user':sys.argv[2],'password':sys.argv[3]}}))" "$name" "$user" "$pass")
  curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/credentials" \
    -H 'Content-Type: application/json' \
    -d "$payload" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])"
}

HYGIENE_CRED_ID=$(create_basic_cred "Verigate M2M — n8n-hygiene-worker" "n8n-hygiene-worker" "$OAUTH_M2M_SECRET_N8N_HYGIENE_WORKER")
RECON_CRED_ID=$(create_basic_cred "Verigate M2M — n8n-recon-worker" "n8n-recon-worker" "$OAUTH_M2M_SECRET_N8N_RECON_WORKER")
INBOX_CRED_ID=$(create_basic_cred "Verigate M2M — n8n-inbox-orders" "n8n-inbox-orders" "$OAUTH_M2M_SECRET_N8N_INBOX_ORDERS")
echo "OK: Created 3 encrypted httpBasicAuth credentials (hygiene=${HYGIENE_CRED_ID}, recon=${RECON_CRED_ID}, inbox=${INBOX_CRED_ID})"

activate_wf() {
  local wf_id="$1"
  local wf_ver="$2"
  if ! curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/workflows/${wf_id}/activate" \
    -H 'Content-Type: application/json' \
    -d "{\"versionId\":\"$wf_ver\"}" >/dev/null; then
    curl -sf -b "$COOKIE_JAR" -X PATCH "${N8N_URL}/rest/workflows/${wf_id}" \
      -H 'Content-Type: application/json' \
      -d '{"active":true}' >/dev/null
  fi
}

HELPER_PAYLOAD=$(python3 - "$HYGIENE_CRED_ID" "$RECON_CRED_ID" "$INBOX_CRED_ID" <<'PY'
import json, sys
h_id, r_id, i_id = sys.argv[1], sys.argv[2], sys.argv[3]
cred_map = {
    "Verigate M2M — n8n-hygiene-worker": h_id,
    "Verigate M2M — n8n-recon-worker": r_id,
    "Verigate M2M — n8n-inbox-orders": i_id,
}
with open("workflows/n8n/token-refresh-helper.json") as f:
    wf = json.load(f)
wf["active"] = False
for node in wf["nodes"]:
    cred = node.get("credentials", {}).get("httpBasicAuth")
    if cred and cred.get("name") in cred_map:
        cred["id"] = cred_map[cred["name"]]
print(json.dumps(wf))
PY
)
HELPER_RES=$(curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/workflows" \
  -H 'Content-Type: application/json' \
  -d "$HELPER_PAYLOAD")
HELPER_WF_ID=$(echo "$HELPER_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")
HELPER_WF_VER=$(echo "$HELPER_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data'].get('versionId',''))")
activate_wf "$HELPER_WF_ID" "$HELPER_WF_VER"
echo "OK: Imported & activated token-refresh-helper.json (id=${HELPER_WF_ID})"

import_worker_wf() {
  local file="$1"
  local payload
  payload=$(python3 - "$file" "$HELPER_WF_ID" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    raw = f.read()
assert "REPLACE_WITH_TOKEN_REFRESH_HELPER_WORKFLOW_ID" in raw, sys.argv[1]
raw = raw.replace("REPLACE_WITH_TOKEN_REFRESH_HELPER_WORKFLOW_ID", sys.argv[2])
assert "Verigate MCP Scoped JWT" not in raw, sys.argv[1]
wf = json.loads(raw)
wf["active"] = False
print(json.dumps(wf))
PY
)
  local res id
  res=$(curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/workflows" \
    -H 'Content-Type: application/json' \
    -d "$payload")
  id=$(echo "$res" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")
  echo "OK: Imported ${file} bound to helper id=${HELPER_WF_ID} (workflow id=${id})"
}

import_worker_wf "workflows/n8n/daily-crm-hygiene.json"
import_worker_wf "workflows/n8n/invoice-to-po-recon.json"
import_worker_wf "workflows/n8n/inbox-to-erp-orders.json"

echo "=== [5/7] Verifying OAuth 2.1 client_credentials, RBAC matrix & Postgres audit rows ==="
get_token() {
  local cid="$1" sec="$2" scope="$3"
  curl -sf -X POST "${GW_URL}/oauth/token" \
    -u "${cid}:${sec}" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    -d "grant_type=client_credentials&scope=${scope}"
}

SOP_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${GW_URL}/oauth/token" \
  -u "n8n-sop-ingester:fake-secret" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=client_credentials")
[[ "$SOP_CODE" == "401" ]] || { echo "FAIL: Expected 401 for n8n-sop-ingester, got $SOP_CODE" >&2; exit 1; }
echo "OK: n8n-sop-ingester rejected with HTTP 401"

H_JSON=$(get_token "n8n-hygiene-worker" "$OAUTH_M2M_SECRET_N8N_HYGIENE_WORKER" "mcp:read")
R_JSON=$(get_token "n8n-recon-worker" "$OAUTH_M2M_SECRET_N8N_RECON_WORKER" "mcp:read%20mcp:write:hitl")
I_JSON=$(get_token "n8n-inbox-orders" "$OAUTH_M2M_SECRET_N8N_INBOX_ORDERS" "mcp:read")

H_TOK=$(python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert 300<=d['expires_in']<=900; assert d['token_mode']=='SCOPED_GROUP_SERVICE_ACCOUNT'; assert d['principal']=='svc:n8n-hygiene-worker'; print(d['access_token'])" "$H_JSON")
R_TOK=$(python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert 300<=d['expires_in']<=900; assert d['principal']=='svc:n8n-recon-worker'; print(d['access_token'])" "$R_JSON")
I_TOK=$(python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert 300<=d['expires_in']<=900; assert d['principal']=='svc:n8n-inbox-orders'; print(d['access_token'])" "$I_JSON")

mcp_call() {
  local tok="$1" body="$2"
  curl -sS -w "\n%{http_code}" -X POST "${GW_URL}/mcp" \
    -H 'Content-Type: application/json' \
    -H "Authorization: Bearer ${tok}" \
    -d "$body"
}

H_ALLOW=$(mcp_call "$H_TOK" '{"jsonrpc":"2.0","id":"h1","method":"tools/call","params":{"name":"crm.get_overdue_accounts","arguments":{"min_overdue_usd":25000,"limit":5}}}')
[[ "$(echo "$H_ALLOW" | tail -n1)" == "200" ]] || { echo "FAIL: hygiene allow failed: $H_ALLOW" >&2; exit 1; }

H_DENY=$(mcp_call "$H_TOK" '{"jsonrpc":"2.0","id":"h2","method":"tools/call","params":{"name":"erp.issue_credit_memo","arguments":{"account_name":"Acme Corp","invoice_id":"INV-9910","amount_usd":100,"new_status":"credited"}}}')
[[ "$(echo "$H_DENY" | tail -n1)" == "403" ]] || { echo "FAIL: hygiene deny expected 403: $H_DENY" >&2; exit 1; }
grep -q 'FORBIDDEN_RBAC' <<< "$H_DENY" || { echo "FAIL: expected FORBIDDEN_RBAC: $H_DENY" >&2; exit 1; }

R_ALLOW=$(mcp_call "$R_TOK" '{"jsonrpc":"2.0","id":"r1","method":"tools/call","params":{"name":"erp.get_open_invoices","arguments":{"status":"OVERDUE","limit":5}}}')
[[ "$(echo "$R_ALLOW" | tail -n1)" == "200" ]] || { echo "FAIL: recon allow failed: $R_ALLOW" >&2; exit 1; }

R_HITL=$(mcp_call "$R_TOK" '{"jsonrpc":"2.0","id":"r2","method":"tools/call","params":{"name":"erp.issue_credit_memo","arguments":{"account_name":"Acme Corp","invoice_id":"INV-9911","amount_usd":500,"new_status":"credited","reason":"live step3"}}}')
[[ "$(echo "$R_HITL" | tail -n1)" == "200" ]] || { echo "FAIL: recon HITL propose failed: $R_HITL" >&2; exit 1; }
grep -q 'PENDING_APPROVAL' <<< "$R_HITL" || { echo "FAIL: expected PENDING_APPROVAL: $R_HITL" >&2; exit 1; }

I_ALLOW=$(mcp_call "$I_TOK" '{"jsonrpc":"2.0","id":"i1","method":"tools/call","params":{"name":"crm.get_account_health","arguments":{"account_query":"Acme"}}}')
[[ "$(echo "$I_ALLOW" | tail -n1)" == "200" ]] || { echo "FAIL: inbox allow failed: $I_ALLOW" >&2; exit 1; }

I_DENY=$(mcp_call "$I_TOK" '{"jsonrpc":"2.0","id":"i2","method":"tools/call","params":{"name":"erp.issue_credit_memo","arguments":{"account_name":"Acme Corp","invoice_id":"INV-9912","amount_usd":100,"new_status":"credited"}}}')
[[ "$(echo "$I_DENY" | tail -n1)" == "403" ]] || { echo "FAIL: inbox deny expected 403: $I_DENY" >&2; exit 1; }

sleep 1
AUDIT_SVC_CNT=$(compose exec -T postgres psql -U postgres -d verigate -tAc "SELECT count(*) FROM audit_logs_12field WHERE human_principal LIKE 'svc:n8n-%' AND delegation_chain->>'token_mode' = 'SCOPED_GROUP_SERVICE_ACCOUNT';" | tr -d '[:space:]')
echo "OK: RBAC matrix passed; Postgres svc:* SCOPED_GROUP_SERVICE_ACCOUNT audit rows = ${AUDIT_SVC_CNT}"
[[ "${AUDIT_SVC_CNT:-0}" -ge 6 ]] || { echo "FAIL: Expected >= 6 svc:* audit rows, got ${AUDIT_SVC_CNT}" >&2; exit 1; }

echo "=== [6/7] Verifying live n8n Execute Workflow -> token-refresh-helper -> /mcp round-trip ==="
SMOKE_PAYLOAD=$(python3 - "$HELPER_WF_ID" <<'PY'
import json, sys
helper_id = sys.argv[1]
wf = {
  "name": "Verigate Step 3 Live M2M Sub-Workflow Smoke Test",
  "active": False,
  "nodes": [
    {
      "id": "wh-step3",
      "name": "Webhook",
      "type": "n8n-nodes-base.webhook",
      "typeVersion": 2,
      "position": [160, 300],
      "webhookId": "verify-step3-m2m",
      "parameters": {
        "httpMethod": "POST",
        "path": "verify-step3-m2m",
        "responseMode": "lastNode",
        "options": {}
      }
    },
    {
      "id": "exec-helper",
      "name": "Call Token Refresh Helper",
      "type": "n8n-nodes-base.executeWorkflow",
      "typeVersion": 1.2,
      "position": [400, 300],
      "parameters": {
        "source": "database",
        "workflowId": {"__rl": True, "value": helper_id, "mode": "id"},
        "workflowInputs": {
          "mappingMode": "defineBelow",
          "value": {
            "client_id": "={{ $json.body.client_id }}",
            "scope": "={{ $json.body.scope }}"
          },
          "matchingColumns": [],
          "schema": [
            {"id": "client_id", "displayName": "client_id", "type": "string"},
            {"id": "scope", "displayName": "scope", "type": "string"}
          ]
        }
      }
    },
    {
      "id": "call-mcp",
      "name": "Call MCP Gateway",
      "type": "n8n-nodes-base.httpRequest",
      "typeVersion": 4.2,
      "position": [660, 300],
      "parameters": {
        "method": "POST",
        "url": "http://mcp-gateway:3100/mcp",
        "authentication": "none",
        "sendHeaders": True,
        "headerParameters": {
          "parameters": [
            {"name": "Content-Type", "value": "application/json"},
            {"name": "Authorization", "value": "={{ 'Bearer ' + $json.access_token }}"}
          ]
        },
        "sendBody": True,
        "specifyBody": "json",
        "jsonBody": "={{ JSON.stringify({ jsonrpc: '2.0', id: 'n8n-live-step3', method: 'tools/call', params: { name: $('Webhook').first().json.body.tool_name, ['arg' + 'uments']: $('Webhook').first().json.body.tool_args } }) }}"
      }
    }
  ],
  "connections": {
    "Webhook": {"main": [[{"node": "Call Token Refresh Helper", "type": "main", "index": 0}]]},
    "Call Token Refresh Helper": {"main": [[{"node": "Call MCP Gateway", "type": "main", "index": 0}]]}
  },
  "settings": {"executionOrder": "v1"}
}
print(json.dumps(wf))
PY
)
SMOKE_RES=$(curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/workflows" \
  -H 'Content-Type: application/json' \
  -d "$SMOKE_PAYLOAD")
SMOKE_ID=$(echo "$SMOKE_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")
SMOKE_VER=$(echo "$SMOKE_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data'].get('versionId',''))")
activate_wf "$SMOKE_ID" "$SMOKE_VER"
sleep 3

LIVE_N8N_RES=$(curl -sS -w "\n%{http_code}" -X POST "${N8N_URL}/webhook/verify-step3-m2m" \
  -H 'Content-Type: application/json' \
  -d '{"client_id":"n8n-hygiene-worker","scope":"mcp:read","tool_name":"crm.get_overdue_accounts","tool_args":{"min_overdue_usd":25000,"limit":2}}')
LIVE_N8N_CODE=$(echo "$LIVE_N8N_RES" | tail -n1)
if [[ "$LIVE_N8N_CODE" != "200" ]]; then
  echo "FAIL: Live n8n token-refresh-helper -> /mcp returned HTTP ${LIVE_N8N_CODE}: $LIVE_N8N_RES" >&2
  compose logs --tail=40 mcp-gateway n8n-main n8n-worker n8n-runner >&2
  exit 1
fi
grep -q 'SCOPED_GROUP_SERVICE_ACCOUNT' <<< "$LIVE_N8N_RES" || { echo "FAIL: Missing SCOPED_GROUP_SERVICE_ACCOUNT in response: $LIVE_N8N_RES" >&2; exit 1; }
echo "OK: Live n8n Execute Workflow -> token-refresh-helper -> httpBasicAuth -> /mcp succeeded!"

LIVE_N8N_RECON=$(curl -sS -w "\n%{http_code}" -X POST "${N8N_URL}/webhook/verify-step3-m2m" \
  -H 'Content-Type: application/json' \
  -d '{"client_id":"n8n-recon-worker","scope":"mcp:read mcp:write:hitl","tool_name":"erp.get_open_invoices","tool_args":{"status":"OVERDUE","limit":2}}')
[[ "$(echo "$LIVE_N8N_RECON" | tail -n1)" == "200" ]] || { echo "FAIL: Live recon helper call failed: $LIVE_N8N_RECON" >&2; exit 1; }
echo "OK: Live n8n token-refresh-helper succeeded for n8n-recon-worker!"

LIVE_N8N_INBOX=$(curl -sS -w "\n%{http_code}" -X POST "${N8N_URL}/webhook/verify-step3-m2m" \
  -H 'Content-Type: application/json' \
  -d '{"client_id":"n8n-inbox-orders","scope":"mcp:read","tool_name":"crm.get_account_health","tool_args":{"account_query":"Acme"}}')
[[ "$(echo "$LIVE_N8N_INBOX" | tail -n1)" == "200" ]] || { echo "FAIL: Live inbox helper call failed: $LIVE_N8N_INBOX" >&2; exit 1; }
echo "OK: Live n8n token-refresh-helper succeeded for n8n-inbox-orders!"

echo "=== [7/7] Restarting mcp-gateway & verifying pre-restart JWT stays valid ==="
compose restart mcp-gateway
wait_services

POST_RESTART_CALL=$(mcp_call "$H_TOK" '{"jsonrpc":"2.0","id":"post-restart","method":"tools/call","params":{"name":"crm.get_overdue_accounts","arguments":{"min_overdue_usd":25000,"limit":2}}}')
[[ "$(echo "$POST_RESTART_CALL" | tail -n1)" == "200" ]] || { echo "FAIL: Pre-restart JWT rejected after gateway restart: $POST_RESTART_CALL" >&2; exit 1; }
echo "OK: Pre-restart JWT still accepted (HTTP 200) after mcp-gateway restart!"

echo "=== ALL STEP 3 LIVE DOCKER/N8N CHECKS PASSED ==="
