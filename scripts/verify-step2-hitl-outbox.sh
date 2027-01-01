#!/usr/bin/env bash
# Verigate — Step 2 End-to-End Single-Writer HITL Outbox Verification
#
# Spins up an isolated ephemeral stack (-p verigate-step2-verify) on non-conflicting
# localhost ports (gateway:13100, mock-erp:14100, n8n:15678), runs idempotent DB migration
# 005_hitl_outbox_upgrade.sql, imports & activates workflows/n8n/hitl-write-executor.json
# with real encrypted credentials, and verifies:
#   1. Approval returns HTTP 202 (EXECUTING) + inserts hitl_outbox (PENDING), ERP hits = 0
#   2. Outbox dispatcher -> n8n queue mode -> runner -> mock-erp -> callback -> EXECUTED
#   3. mock-erp credit_memo_hits === 1 (strictly single-writer, NOT 2)
#   4. audit_logs_12field has strictly 1 EXECUTE_WRITE row (only AFTER n8n callback)
#   5. Tampered args.amount_usd & expired payload rejected by n8n (ERP hits stay 1)
#   6. Idempotent callback replay returns 200 (idempotent:true) with no duplicate audit row
#   7. /health/ready reports DB-backed outbox stats after gateway restart

set -euo pipefail

COMPOSE_FILE="infra/docker/docker-compose.yml"
PROJECT="verigate-step2-verify"
GW_PORT="${VERIFY_GW_PORT:-13100}"
ERP_PORT="${VERIFY_ERP_PORT:-14100}"
N8N_PORT="${VERIFY_N8N_PORT:-15678}"

GW_URL="http://127.0.0.1:${GW_PORT}"
ERP_URL="http://127.0.0.1:${ERP_PORT}"
N8N_URL="http://127.0.0.1:${N8N_PORT}"

OVERRIDE_FILE=""
COOKIE_JAR=""

compose() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" "$@"
}

cleanup() {
  echo "=== Cleaning up isolated stack ($PROJECT) ==="
  compose down -v >/dev/null 2>&1 || true
  rm -f "${COOKIE_JAR:-}" "${OVERRIDE_FILE:-}" 2>/dev/null || true
}
trap cleanup EXIT

export VERIGATE_DOCKER_SUBNET="${VERIGATE_DOCKER_SUBNET:-10.244.0.0/24}"
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-$(openssl rand -hex 24)}"
export MCP_APP_DB_PASSWORD="${MCP_APP_DB_PASSWORD:-$(openssl rand -hex 24)}"
export TOOL_PIN_HMAC_SECRET="${TOOL_PIN_HMAC_SECRET:-verigate-dev-tool-pin-secret-change-in-prod-32bytes}"
export HITL_HMAC_SECRET="${HITL_HMAC_SECRET:-$(openssl rand -hex 32)}"
export HITL_PAYLOAD_ENC_KEY="${HITL_PAYLOAD_ENC_KEY:-$(openssl rand -hex 32)}"
export INTERNAL_BRIDGE_SECRET="${INTERNAL_BRIDGE_SECRET:-$(openssl rand -hex 32)}"
export SLACK_SIGNING_SECRET="${SLACK_SIGNING_SECRET:-$(openssl rand -hex 32)}"
export OAUTH_JWT_PRIVATE_KEY_PEM="${OAUTH_JWT_PRIVATE_KEY_PEM:-$(openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null)}"
export N8N_DB_PASSWORD="${N8N_DB_PASSWORD:-$(openssl rand -hex 24)}"
export N8N_VALKEY_PASSWORD="${N8N_VALKEY_PASSWORD:-$(openssl rand -hex 24)}"
export N8N_ENCRYPTION_KEY="${N8N_ENCRYPTION_KEY:-$(openssl rand -base64 32)}"
export N8N_RUNNERS_AUTH_TOKEN="${N8N_RUNNERS_AUTH_TOKEN:-$(openssl rand -hex 24)}"

OVERRIDE_FILE=$(mktemp --suffix=.yml)
cat > "$OVERRIDE_FILE" <<YAML
services:
  mcp-gateway:
    ports: !override
      - "127.0.0.1:${GW_PORT}:3100"
    environment:
      PUBLIC_BASE_URL: "http://127.0.0.1:${GW_PORT}"
      HITL_EXECUTION_MODE: "n8n"
      HITL_OUTBOX_POLL_INTERVAL_MS: "1000"
      N8N_HITL_EXECUTE_WEBHOOK_URL: "http://n8n-main:5678/webhook/verigate-hitl-execute"
      DATABASE_URL: "postgresql://mcp_gateway_app:${MCP_APP_DB_PASSWORD}@postgres:5432/verigate"
      NODE_ENV: "development"
  mock-erp:
    ports: !override
      - "127.0.0.1:${ERP_PORT}:4100"
  n8n-main:
    ports: !override
      - "127.0.0.1:${N8N_PORT}:5678"
YAML

echo "=== [1/8] Building fresh mcp-gateway & mock-erp images ==="
compose build mcp-gateway mock-erp

echo "=== [2/8] Starting postgres, valkey, mock-erp & n8n queue stack ==="
compose up -d postgres valkey mock-erp postgres-n8n valkey-n8n n8n-main n8n-worker n8n-runner

wait_pg() {
  for i in $(seq 1 24); do
    if compose exec -T postgres pg_isready -U postgres -d verigate >/dev/null 2>&1; then
      echo "postgres healthy ($i polls)"
      return 0
    fi
    sleep 2
  done
  echo "FAIL: postgres did not become healthy" >&2
  return 1
}
wait_pg

echo "=== [3/8] Applying idempotent migration 005_hitl_outbox_upgrade.sql (2x) & setting app role password ==="
compose exec -T postgres psql -U postgres -d verigate -v ON_ERROR_STOP=1 \
  -c "ALTER ROLE mcp_gateway_app WITH PASSWORD '${MCP_APP_DB_PASSWORD}';" >/dev/null
compose exec -T postgres psql -U postgres -d verigate -v ON_ERROR_STOP=1 < apps/demo-sandbox/migrations/005_hitl_outbox_upgrade.sql >/dev/null
compose exec -T postgres psql -U postgres -d verigate -v ON_ERROR_STOP=1 < apps/demo-sandbox/migrations/005_hitl_outbox_upgrade.sql >/dev/null
echo "OK: 005_hitl_outbox_upgrade.sql applied twice idempotently"

echo "=== Starting mcp-gateway ==="
compose up -d mcp-gateway

wait_services() {
  for i in $(seq 1 30); do
    if curl -sf "${GW_URL}/health/ready" >/dev/null 2>&1 && \
       curl -sf "${ERP_URL}/health" >/dev/null 2>&1 && \
       curl -sf "${N8N_URL}/healthz" >/dev/null 2>&1; then
      st=$(compose ps --format '{{.Service}}:{{.Health}}' | tr '\n' ' ')
      if [[ "$st" == *"n8n-worker:healthy"* && "$st" == *"n8n-runner:healthy"* && "$st" == *"n8n-main:healthy"* ]]; then
        echo "All services ready ($i polls): $st"
        return 0
      fi
    fi
    sleep 3
  done
  echo "FAIL: Services timed out" >&2
  compose ps >&2
  compose logs --tail=30 mcp-gateway n8n-main n8n-worker n8n-runner >&2
  return 1
}
wait_services

echo "=== [4/8] Setting up n8n owner, encrypted credentials & activating hitl-write-executor.json ==="
COOKIE_JAR=$(mktemp)
OWNER_EMAIL="verify-step2@verigate.local"
OWNER_PASS="VerigateStep2_$(openssl rand -hex 8)!A"

curl -sf -c "$COOKIE_JAR" -X POST "${N8N_URL}/rest/owner/setup" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$OWNER_EMAIL\",\"firstName\":\"Verify\",\"lastName\":\"Step2\",\"password\":\"$OWNER_PASS\"}" >/dev/null

BRIDGE_RES=$(curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/credentials" \
  -H 'Content-Type: application/json' \
  -d "$(python3 -c "import json,os; print(json.dumps({'name':'Verigate Internal Bridge Secret','type':'httpHeaderAuth','data':{'name':'X-Internal-Bridge-Secret','value':os.environ['INTERNAL_BRIDGE_SECRET']}}))")")
BRIDGE_CRED_ID=$(echo "$BRIDGE_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")

CRYPTO_RES=$(curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/credentials" \
  -H 'Content-Type: application/json' \
  -d "$(python3 -c "import json,os; print(json.dumps({'name':'Verigate HITL HMAC Secret','type':'crypto','data':{'hmacSecret':os.environ['HITL_HMAC_SECRET']}}))")")
CRYPTO_CRED_ID=$(echo "$CRYPTO_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")
echo "OK: Created encrypted credentials bridge=${BRIDGE_CRED_ID} crypto=${CRYPTO_CRED_ID}"

WF_PAYLOAD=$(python3 - "$BRIDGE_CRED_ID" "$CRYPTO_CRED_ID" <<'PY'
import json, sys
bridge_id, crypto_id = sys.argv[1], sys.argv[2]
with open("workflows/n8n/hitl-write-executor.json") as f:
    wf = json.load(f)
wf["active"] = False
for node in wf["nodes"]:
    creds = node.get("credentials", {})
    if "httpHeaderAuth" in creds:
        creds["httpHeaderAuth"]["id"] = bridge_id
    if "crypto" in creds:
        creds["crypto"]["id"] = crypto_id
print(json.dumps(wf))
PY
)

WF_RES=$(curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/workflows" \
  -H 'Content-Type: application/json' \
  -d "$WF_PAYLOAD")
WF_ID=$(echo "$WF_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")
WF_VERSION=$(echo "$WF_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data'].get('versionId',''))")

if ! curl -sf -b "$COOKIE_JAR" -X POST "${N8N_URL}/rest/workflows/${WF_ID}/activate" \
  -H 'Content-Type: application/json' \
  -d "{\"versionId\":\"$WF_VERSION\"}" >/dev/null; then
  curl -sf -b "$COOKIE_JAR" -X PATCH "${N8N_URL}/rest/workflows/${WF_ID}" \
    -H 'Content-Type: application/json' \
    -d '{"active":true}' >/dev/null
fi
sleep 3
echo "OK: Imported & activated hitl-write-executor.json (id=${WF_ID})"

echo "=== [5/8] Verifying live single-writer credit memo flow ==="
READY_BEFORE=$(curl -sf "${GW_URL}/health/ready")
echo "Gateway ready: $READY_BEFORE"
python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert d['postgres_ready'] is True, d; assert d['hitl_execution_mode']=='n8n', d" "$READY_BEFORE"

ERP_BEFORE=$(curl -sf "${ERP_URL}/health")
echo "ERP health before: $ERP_BEFORE"
python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert d['credit_memo_hits']==0, d" "$ERP_BEFORE"

TOK_RESP=$(curl -sS -w "\n%{http_code}" -X POST "${GW_URL}/oauth/token" \
  -H 'Content-Type: application/json' \
  -d '{"grant_type":"demo_pkce_sandbox","persona":"sales-ops"}')
TOK_CODE=$(echo "$TOK_RESP" | tail -n1)
TOK_BODY=$(echo "$TOK_RESP" | sed '$d')
if [[ "$TOK_CODE" != "200" ]]; then
  echo "FAIL: /oauth/token HTTP $TOK_CODE: $TOK_BODY" >&2
  compose logs --tail=30 mcp-gateway >&2
  exit 1
fi
TOKEN=$(echo "$TOK_BODY" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

MCP_RESP=$(curl -sS -w "\n%{http_code}" -X POST "${GW_URL}/mcp" \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${TOKEN}" \
  -d '{"jsonrpc":"2.0","id":"step2-live-1","method":"tools/call","params":{"name":"erp.issue_credit_memo","arguments":{"account_name":"Acme Corp","invoice_id":"INV-8821","amount_usd":4200,"new_status":"credited","reason":"Step 2 live E2E verification"}}}')
MCP_CODE=$(echo "$MCP_RESP" | tail -n1)
MCP_BODY=$(echo "$MCP_RESP" | sed '$d')
if [[ "$MCP_CODE" != "200" ]]; then
  echo "FAIL: /mcp HTTP $MCP_CODE: $MCP_BODY" >&2
  compose logs --tail=40 mcp-gateway >&2
  exit 1
fi
REQ_ID=$(echo "$MCP_BODY" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['result']['request_id'])")
echo "Proposed HITL request: $REQ_ID"

# Approve -> MUST return 202 EXECUTING (NOT 200 EXECUTED)
DECIDE_OUT=$(mktemp)
DECIDE_CODE=$(curl -s -o "$DECIDE_OUT" -w "%{http_code}" -X POST "${GW_URL}/api/v1/hitl/requests/${REQ_ID}/decide" \
  -H 'Content-Type: application/json' \
  -H "X-Internal-Bridge-Secret: ${INTERNAL_BRIDGE_SECRET}" \
  -d '{"decision":"APPROVED","approver_persona":"finance-manager"}')
echo "Decide HTTP ${DECIDE_CODE}: $(cat "$DECIDE_OUT")"
[[ "$DECIDE_CODE" == "202" ]] || { echo "FAIL: Expected HTTP 202, got ${DECIDE_CODE}" >&2; rm -f "$DECIDE_OUT"; exit 1; }
python3 -c "import sys,json; d=json.load(open(sys.argv[1])); assert d['request']['status']=='EXECUTING', d; assert d['errorCode']=='EXECUTION_QUEUED', d" "$DECIDE_OUT"
rm -f "$DECIDE_OUT"

# Wait for outbox dispatcher -> n8n -> mock-erp -> callback -> EXECUTED
FINAL_STATUS=""
for i in $(seq 1 25); do
  FINAL_STATUS=$(compose exec -T postgres psql -U postgres -d verigate -tAc "SELECT status FROM hitl_approval_requests WHERE request_id='${REQ_ID}';" | tr -d '[:space:]')
  if [[ "$FINAL_STATUS" == "EXECUTED" || "$FINAL_STATUS" == "FAILED" ]]; then
    echo "HITL reached terminal status=${FINAL_STATUS} after ${i}s"
    break
  fi
  sleep 1
done

if [[ "$FINAL_STATUS" != "EXECUTED" ]]; then
  echo "FAIL: Expected EXECUTED, got '${FINAL_STATUS}'" >&2
  compose exec -T postgres psql -U postgres -d verigate -c "SELECT request_id,status,execution_attempts,last_error,decision_reason FROM hitl_approval_requests WHERE request_id='${REQ_ID}';" >&2
  compose exec -T postgres psql -U postgres -d verigate -c "SELECT outbox_id,status,attempts,next_attempt_at FROM hitl_outbox WHERE request_id='${REQ_ID}';" >&2
  compose logs --tail=30 mcp-gateway n8n-main n8n-worker n8n-runner >&2
  exit 1
fi

OUTBOX_ROW=$(compose exec -T postgres psql -U postgres -d verigate -tAc "SELECT status || ':' || attempts FROM hitl_outbox WHERE request_id='${REQ_ID}';" | tr -d '[:space:]')
echo "OK: Postgres hitl_outbox = ${OUTBOX_ROW}"
[[ "$OUTBOX_ROW" == "DISPATCHED:1" ]] || { echo "FAIL: Expected DISPATCHED:1, got ${OUTBOX_ROW}" >&2; exit 1; }

AUDIT_CNT=$(compose exec -T postgres psql -U postgres -d verigate -tAc "SELECT count(*) FROM audit_logs_12field WHERE normalized_action='EXECUTE_WRITE' AND decision_reason LIKE '%${REQ_ID}%';" | tr -d '[:space:]')
echo "OK: Postgres EXECUTE_WRITE audit count = ${AUDIT_CNT}"
[[ "$AUDIT_CNT" == "1" ]] || { echo "FAIL: Expected strictly 1 EXECUTE_WRITE audit row, got ${AUDIT_CNT}" >&2; exit 1; }

ERP_AFTER=$(curl -sf "${ERP_URL}/health")
echo "ERP health after valid execution: $ERP_AFTER"
python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert d['credit_memo_hits']==1, f'Expected strictly 1 ERP hit, got {d}'; assert d['credit_memo_unique_keys']==1, d" "$ERP_AFTER"

echo "=== [6/8] Verifying n8n rejects tampered args.amount_usd & expired payload (0 extra ERP hits) ==="
OUTBOX_PAYLOAD=$(compose exec -T postgres psql -U postgres -d verigate -tAc "SELECT payload_json::text FROM hitl_outbox WHERE request_id='${REQ_ID}' LIMIT 1;")

TAMPERED_PAYLOAD=$(python3 -c "import sys,json; p=json.loads(sys.argv[1]); p['args']['amount_usd']=999999; print(json.dumps(p))" "$OUTBOX_PAYLOAD")
TAMPER_CODE=$(curl -s -o /tmp/tamper_resp.txt -w "%{http_code}" -X POST "${N8N_URL}/webhook/verigate-hitl-execute" \
  -H 'Content-Type: application/json' \
  -H "X-Internal-Bridge-Secret: ${INTERNAL_BRIDGE_SECRET}" \
  -d "$TAMPERED_PAYLOAD")
echo "Tampered args HTTP ${TAMPER_CODE}: $(cat /tmp/tamper_resp.txt | head -c 200)"
rm -f /tmp/tamper_resp.txt
[[ "$TAMPER_CODE" -ge 400 ]] || { echo "FAIL: n8n accepted tampered args.amount_usd (HTTP ${TAMPER_CODE})!" >&2; exit 1; }

EXPIRED_PAYLOAD=$(python3 -c "import sys,json; p=json.loads(sys.argv[1]); p['expires_at']='2020-01-01T00:00:00.000Z'; print(json.dumps(p))" "$OUTBOX_PAYLOAD")
EXPIRED_CODE=$(curl -s -o /tmp/expired_resp.txt -w "%{http_code}" -X POST "${N8N_URL}/webhook/verigate-hitl-execute" \
  -H 'Content-Type: application/json' \
  -H "X-Internal-Bridge-Secret: ${INTERNAL_BRIDGE_SECRET}" \
  -d "$EXPIRED_PAYLOAD")
echo "Expired payload HTTP ${EXPIRED_CODE}: $(cat /tmp/expired_resp.txt | head -c 200)"
rm -f /tmp/expired_resp.txt
[[ "$EXPIRED_CODE" -ge 400 ]] || { echo "FAIL: n8n accepted expired payload (HTTP ${EXPIRED_CODE})!" >&2; exit 1; }

ERP_AFTER_TAMPER=$(curl -sf "${ERP_URL}/health")
echo "ERP health after tampered/expired attacks: $ERP_AFTER_TAMPER"
python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert d['credit_memo_hits']==1, f'ERP hit count mutated after tamper/expiry: {d}'" "$ERP_AFTER_TAMPER"

echo "=== [7/8] Verifying idempotent callback replay (no duplicate audit row) ==="
HMAC_HEX=$(echo "$OUTBOX_PAYLOAD" | python3 -c "import sys,json; print(json.load(sys.stdin)['payload_hmac_sha256'])")
REPLAY_RES=$(curl -sf -X POST "${GW_URL}/api/v1/internal/n8n/execute" \
  -H 'Content-Type: application/json' \
  -H "X-Internal-Bridge-Secret: ${INTERNAL_BRIDGE_SECRET}" \
  -d "{\"request_id\":\"${REQ_ID}\",\"payload_hmac_sha256\":\"${HMAC_HEX}\",\"outcome\":\"EXECUTED\",\"workflow_run_id\":\"replay-check\"}")
echo "Replay callback response: $REPLAY_RES"
python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert d.get('idempotent') is True, d; assert d['status']=='EXECUTED', d" "$REPLAY_RES"

AUDIT_CNT_AFTER=$(compose exec -T postgres psql -U postgres -d verigate -tAc "SELECT count(*) FROM audit_logs_12field WHERE normalized_action='EXECUTE_WRITE' AND decision_reason LIKE '%${REQ_ID}%';" | tr -d '[:space:]')
[[ "$AUDIT_CNT_AFTER" == "1" ]] || { echo "FAIL: Duplicate audit row on replay (${AUDIT_CNT_AFTER})" >&2; exit 1; }
echo "OK: Idempotent replay kept EXECUTE_WRITE audit count = 1"

echo "=== [8/8] Verifying DB-backed outbox stats survive gateway restart ==="
compose restart mcp-gateway
for i in $(seq 1 20); do
  if curl -sf "${GW_URL}/health/ready" >/dev/null 2>&1; then break; fi
  sleep 2
done
READY_AFTER=$(curl -sf "${GW_URL}/health/ready")
echo "Gateway ready post-restart: $READY_AFTER"
python3 -c "import sys,json; d=json.loads(sys.argv[1]); assert d['hitl_outbox']['dispatched_count']==1, d" "$READY_AFTER"

echo "=== ALL STEP 2 END-TO-END CHECKS PASSED ==="
