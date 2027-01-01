#!/usr/bin/env bash
# Verigate — Step 1 n8n Production Queue Mode & Runtime Hardening Verifier
#
# Usage:
#   ./scripts/verify-n8n-hardening.sh           # Ephemeral isolated stack (-p verigate-n8n-verify) on separate port + full E2E checks + teardown
#   ./scripts/verify-n8n-hardening.sh --live    # Non-destructive check against already-running default stack

set -euo pipefail

COMPOSE_FILE="infra/docker/docker-compose.yml"
MODE="isolated"
PROJECT="verigate-n8n-verify"
N8N_PORT=5678
OVERRIDE_FILE=""
COOKIE_JAR=""

if [[ "${1:-}" == "--live" ]]; then
  MODE="live"
  PROJECT="docker"
else
  N8N_PORT="${VERIFY_N8N_PORT:-15678}"
fi

BASE_URL="http://127.0.0.1:${N8N_PORT}"

compose() {
  if [[ -n "$OVERRIDE_FILE" ]]; then
    docker compose -p "$PROJECT" -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" "$@"
  else
    docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
  fi
}

cleanup() {
  if [[ "$MODE" == "isolated" ]]; then
    echo "=== Cleaning up isolated stack ($PROJECT) ==="
    compose down -v >/dev/null 2>&1 || true
    rm -f "${COOKIE_JAR:-}" "${OVERRIDE_FILE:-}" 2>/dev/null || true
  fi
}

if [[ "$MODE" == "isolated" ]]; then
  trap cleanup EXIT
  export VERIGATE_DOCKER_SUBNET="${VERIGATE_DOCKER_SUBNET:-10.243.0.0/24}"
  export TOOL_PIN_HMAC_SECRET="${TOOL_PIN_HMAC_SECRET:-$(openssl rand -hex 32)}"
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
  n8n-main:
    ports: !override
      - "127.0.0.1:${N8N_PORT}:5678"
YAML

  echo "=== [1/7] Starting isolated hardened n8n stack (host port ${N8N_PORT}) ==="
  compose up -d postgres-n8n valkey-n8n n8n-main n8n-worker n8n-runner
fi

wait_healthy() {
  for i in $(seq 1 24); do
    st=$(compose ps --format '{{.Service}}:{{.Health}}' | tr '\n' ' ')
    if [[ "$st" == *"postgres-n8n:healthy"* && \
          "$st" == *"valkey-n8n:healthy"* && \
          "$st" == *"n8n-main:healthy"* && \
          "$st" == *"n8n-worker:healthy"* && \
          "$st" == *"n8n-runner:healthy"* ]]; then
      echo "All 5 services healthy ($i polls): $st"
      return 0
    fi
    sleep 5
  done
  echo "ERROR: Timed out waiting for services to become healthy: $(compose ps)" >&2
  compose logs --tail=30 n8n-main n8n-worker n8n-runner >&2
  return 1
}

echo "=== [2/7] Checking service healthchecks ==="
wait_healthy

echo "=== [3/7] Checking network isolation & auth ==="
PORTS_JSON=$(compose ps --format '{{.Service}} {{.Ports}}')
echo "$PORTS_JSON"
MAIN_PORTS=$(echo "$PORTS_JSON" | awk '$1=="n8n-main"{$1=""; print}')
if [[ "$MAIN_PORTS" != *"127.0.0.1:${N8N_PORT}->5678/tcp"* ]]; then
  echo "FAIL: n8n-main must bind strictly to 127.0.0.1:${N8N_PORT}, got: $MAIN_PORTS" >&2
  exit 1
fi
if grep -q -- "5679->" <<< "$PORTS_JSON"; then
  echo "FAIL: Task broker port 5679 MUST NOT be published to host!" >&2
  exit 1
fi
if grep -E '^(n8n-worker|n8n-runner|postgres-n8n|valkey-n8n) ' <<< "$PORTS_JSON" | grep -q -- '->'; then
  echo "FAIL: Internal service unexpectedly publishes a host port!" >&2
  exit 1
fi

curl -sf "${BASE_URL}/healthz" | grep -q '"status":"ok"'
echo "OK: /healthz returned ok"

VALKEY_PING=$(compose exec -T valkey-n8n valkey-cli ping 2>&1 || true)
if [[ "$VALKEY_PING" != *"NOAUTH"* ]]; then
  echo "FAIL: valkey-n8n should reject unauthenticated PING, got: $VALKEY_PING" >&2
  exit 1
fi
echo "OK: valkey-n8n enforces auth ($VALKEY_PING)"

echo "=== [4/7] Checking DB isolation & runner registration ==="
TABLE_COUNT=$(compose exec -T postgres-n8n psql -U "${N8N_DB_USER:-n8n}" -d n8n -tAc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';")
echo "OK: postgres-n8n public tables = $TABLE_COUNT"
if [[ "${TABLE_COUNT:-0}" -lt 10 ]]; then
  echo "FAIL: Expected n8n migrations in postgres-n8n, got $TABLE_COUNT tables" >&2
  exit 1
fi

WORKER_LOGS=$(compose logs n8n-worker)
grep -q 'Registered runner "launcher-javascript"' <<< "$WORKER_LOGS" || { echo "FAIL: JS runner not registered" >&2; exit 1; }
grep -q 'Registered runner "launcher-python"' <<< "$WORKER_LOGS" || { echo "FAIL: Python runner not registered" >&2; exit 1; }
echo "OK: Both launcher-javascript and launcher-python registered on n8n-worker"

compose exec -T n8n-runner grep -q '"NODE_FUNCTION_ALLOW_BUILTIN": "crypto"' /etc/n8n-task-runners.json
echo "OK: Mounted /etc/n8n-task-runners.json allows built-in crypto"

if [[ "$MODE" == "live" ]]; then
  echo "=== Live non-destructive verification PASSED ==="
  echo "Note: Run without --live for destructive E2E owner/credential/webhook/restart check."
  exit 0
fi

echo "=== [5/7] E2E: Creating owner, encrypted credential & crypto Code workflow ==="
COOKIE_JAR=$(mktemp)
OWNER_EMAIL="verify@verigate.local"
OWNER_PASS="VerigateTest_$(openssl rand -hex 8)!A"
CRED_SECRET="verigate-cred-survives-restart-$(openssl rand -hex 8)"

curl -sf -c "$COOKIE_JAR" -X POST "${BASE_URL}/rest/owner/setup" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$OWNER_EMAIL\",\"firstName\":\"Verify\",\"lastName\":\"Bot\",\"password\":\"$OWNER_PASS\"}" >/dev/null

CRED_RES=$(curl -sf -b "$COOKIE_JAR" -X POST "${BASE_URL}/rest/credentials" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"verigate-restart-check\",\"type\":\"httpHeaderAuth\",\"data\":{\"name\":\"X-Verigate-Check\",\"value\":\"$CRED_SECRET\"}}")
CRED_ID=$(echo "$CRED_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")
echo "OK: Saved encrypted credential id=$CRED_ID"

WF_PAYLOAD=$(cat <<'JSON'
{
  "name": "Verigate Crypto Runner Smoke Test",
  "active": false,
  "nodes": [
    {
      "id": "wh-1",
      "name": "Webhook",
      "type": "n8n-nodes-base.webhook",
      "typeVersion": 2,
      "position": [240, 300],
      "webhookId": "verify-crypto",
      "parameters": {
        "httpMethod": "POST",
        "path": "verify-crypto",
        "responseMode": "lastNode",
        "options": {}
      }
    },
    {
      "id": "code-1",
      "name": "Verify Crypto",
      "type": "n8n-nodes-base.code",
      "typeVersion": 2,
      "position": [480, 300],
      "parameters": {
        "jsCode": "const crypto = require('crypto');\nconst sig = crypto.createHmac('sha256', 'verigate-key').update('step1-ok').digest('hex');\nconst ok = crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(sig));\nreturn [{ json: { ok, hmac_prefix: sig.slice(0, 12) } }];"
      }
    }
  ],
  "connections": {
    "Webhook": {
      "main": [[{ "node": "Verify Crypto", "type": "main", "index": 0 }]]
    }
  },
  "settings": { "executionOrder": "v1" }
}
JSON
)

WF_RES=$(curl -sf -b "$COOKIE_JAR" -X POST "${BASE_URL}/rest/workflows" \
  -H 'Content-Type: application/json' \
  -d "$WF_PAYLOAD")
WF_ID=$(echo "$WF_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")
WF_VERSION=$(echo "$WF_RES" | python3 -c "import sys,json; print(json.load(sys.stdin)['data'].get('versionId',''))")

# n8n 2.x activates workflows via /activate with versionId
if ! curl -sf -b "$COOKIE_JAR" -X POST "${BASE_URL}/rest/workflows/${WF_ID}/activate" \
  -H 'Content-Type: application/json' \
  -d "{\"versionId\":\"$WF_VERSION\"}" >/dev/null; then
  curl -sf -b "$COOKIE_JAR" -X PATCH "${BASE_URL}/rest/workflows/${WF_ID}" \
    -H 'Content-Type: application/json' \
    -d '{"active":true}' >/dev/null
fi
sleep 2

EXPECTED_PREFIX=$(python3 -c "import hmac,hashlib; print(hmac.new(b'verigate-key', b'step1-ok', hashlib.sha256).hexdigest()[:12])")
WH_OUT=$(curl -sf -X POST "${BASE_URL}/webhook/verify-crypto" -H 'Content-Type: application/json' -d '{}')
echo "Webhook response (pre-restart): $WH_OUT"
grep -q '"ok":true' <<< "$WH_OUT" || { echo "FAIL: require('crypto') check failed: $WH_OUT" >&2; exit 1; }
grep -q "$EXPECTED_PREFIX" <<< "$WH_OUT" || { echo "FAIL: HMAC prefix mismatch (expected $EXPECTED_PREFIX)" >&2; exit 1; }
echo "OK: Queue dispatch + external JS runner require('crypto') succeeded!"

ACTIVE_SUCCESS_ROWS=$(compose exec -T postgres-n8n psql -U "${N8N_DB_USER:-n8n}" -d n8n -tAc "SELECT count(*) FROM execution_entity WHERE status='success' AND \"deletedAt\" IS NULL;")
TOTAL_SUCCESS_ROWS=$(compose exec -T postgres-n8n psql -U "${N8N_DB_USER:-n8n}" -d n8n -tAc "SELECT count(*) FROM execution_entity WHERE status='success';")
echo "OK: active (non-deleted) success rows = $ACTIVE_SUCCESS_ROWS (total incl. soft-deleted awaiting hard-prune = $TOTAL_SUCCESS_ROWS)"
if [[ "${ACTIVE_SUCCESS_ROWS:-1}" != "0" ]]; then
  echo "FAIL: EXECUTIONS_DATA_SAVE_ON_SUCCESS=none violated (found $ACTIVE_SUCCESS_ROWS non-deleted success rows)" >&2
  exit 1
fi

echo "=== [6/7] Restarting n8n-main & n8n-worker ==="
compose restart n8n-main n8n-worker
wait_healthy
sleep 3

echo "=== [7/7] Verifying credential decryption & crypto webhook post-restart ==="
curl -sf -c "$COOKIE_JAR" -X POST "${BASE_URL}/rest/login" \
  -H 'Content-Type: application/json' \
  -d "{\"emailOrLdapLoginId\":\"$OWNER_EMAIL\",\"password\":\"$OWNER_PASS\"}" >/dev/null

curl -sf -b "$COOKIE_JAR" "${BASE_URL}/rest/credentials/${CRED_ID}" | grep -q 'verigate-restart-check'
echo "OK: Saved credential visible in n8n API after restart"

EXPORTED=$(compose exec -T n8n-main n8n export:credentials --id="$CRED_ID" --decrypted 2>/dev/null)
grep -q "$CRED_SECRET" <<< "$EXPORTED" || { echo "FAIL: Credential failed to decrypt with N8N_ENCRYPTION_KEY after restart" >&2; exit 1; }
echo "OK: Saved credential decrypted intact after restart"

WH_OUT_POST=$(curl -sf -X POST "${BASE_URL}/webhook/verify-crypto" -H 'Content-Type: application/json' -d '{}')
echo "Webhook response (post-restart): $WH_OUT_POST"
grep -q '"ok":true' <<< "$WH_OUT_POST" || { echo "FAIL: post-restart webhook failed: $WH_OUT_POST" >&2; exit 1; }
echo "OK: Post-restart queue dispatch + runner require('crypto') succeeded!"

echo "=== ALL STEP 1 CHECKS PASSED ==="
