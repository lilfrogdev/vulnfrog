#!/usr/bin/env bash
# End-to-end smoke test for the headless v0.7.0 CLI, REST discovery, OAuth 2.1 (PKCE + device flow),
# MCP (including client config generation), multi-workspace RBAC, and bootstrap commands.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HUB_BIN="${HUB_BIN:-$ROOT/bin/vulnfrog-hub}"
CLI_BIN="${CLI_BIN:-$ROOT/bin/vulnfrog}"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"

[ -x "$HUB_BIN" ] || fail "missing hub binary: $HUB_BIN (run make build)"
[ -x "$CLI_BIN" ] || fail "missing CLI binary: $CLI_BIN (run make build)"

WORK_DIR="$(mktemp -d)"
HUB_PID=""
BOOT_HUB_PID=""
cleanup() {
    for pid in "${HUB_PID}" "${BOOT_HUB_PID}"; do
        [ -n "${pid}" ] || continue
        if kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
            for _ in 1 2 3 4 5 6 7 8 9 10; do
                kill -0 "${pid}" 2>/dev/null || break
                sleep 0.1
            done
            if kill -0 "${pid}" 2>/dev/null; then
                kill -9 "${pid}" 2>/dev/null || true
            fi
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || true
}
PORT="$(free_port)"
[ -n "${PORT}" ] || PORT=18080
BOOT_PORT="$(free_port)"
attempts=0
while [ -z "${BOOT_PORT}" ] || [ "${BOOT_PORT}" = "${PORT}" ]; do
    attempts=$((attempts + 1))
    [ "${attempts}" -le 20 ] || fail "could not allocate a distinct bootstrap port"
    BOOT_PORT="$(free_port)"
done
BASE_URL="http://127.0.0.1:${PORT}"

"$HUB_BIN" --demo --listen "127.0.0.1:${PORT}" --base-url "${BASE_URL}" \
    --db "${WORK_DIR}/demo.db" --log-dir "${WORK_DIR}/logs" >"${WORK_DIR}/hub.log" 2>&1 &
HUB_PID=$!

ready=0
i=0
while [ "$i" -lt 75 ]; do
    if ! kill -0 "${HUB_PID}" 2>/dev/null; then
        break
    fi
    if curl -fsS --connect-timeout 2 --max-time 10 "${BASE_URL}/api/v1/health" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.2
    i=$((i + 1))
done
if [ "${ready}" -ne 1 ]; then
    printf '%s\n' "--- hub.log ---" >&2
    cat "${WORK_DIR}/hub.log" >&2 || true
    fail "hub did not become healthy at ${BASE_URL}"
fi

API_KEY="$(grep -Eo 'vfk_[A-Za-z0-9_-]+' "${WORK_DIR}/hub.log" | head -n 1 || true)"
if [ -z "${API_KEY}" ]; then
    cat "${WORK_DIR}/hub.log" >&2 || true
    fail "demo API key not found in hub.log"
fi

export XDG_CONFIG_HOME="${WORK_DIR}/xdg"
export NO_COLOR=1

EXPECT_FIPS=true
if [ "${GOFIPS140:-}" = "off" ]; then
    EXPECT_FIPS=false
fi

ROOT_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/root.json" -w '%{http_code}' "${BASE_URL}/")" \
    || fail "GET / request failed"
[ "${ROOT_CODE}" = "200" ] || fail "GET / returned HTTP ${ROOT_CODE}"
ROOT_VERSION="$(EXPECT_FIPS="${EXPECT_FIPS}" python3 - "${WORK_DIR}/root.json" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("name") == "vulnfrog-hub", d
assert d.get("mode") == "headless", d
expected_fips = os.environ["EXPECT_FIPS"] == "true"
assert d.get("fips_build") is expected_fips, d
endpoints = d.get("endpoints") or {}
for key in ("health", "api", "mcp", "install", "oauth"):
    assert key in endpoints, (key, endpoints)
print(d["version"])
PY
)" || fail "GET / discovery JSON invalid"
[ -n "${ROOT_VERSION}" ] || fail "GET / discovery JSON missing version"

NOTFOUND_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/notfound.json" -w '%{http_code}' "${BASE_URL}/not-a-page")" \
    || fail "GET /not-a-page request failed"
[ "${NOTFOUND_CODE}" = "404" ] || fail "GET /not-a-page returned HTTP ${NOTFOUND_CODE}"
python3 - "${WORK_DIR}/notfound.json" <<'PY' || fail "404 JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("error") == "not found", d
PY

HEALTH_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/health.json" -w '%{http_code}' "${BASE_URL}/api/v1/health")" \
    || fail "GET /api/v1/health request failed"
[ "${HEALTH_CODE}" = "200" ] || fail "GET /api/v1/health returned HTTP ${HEALTH_CODE}"
EXPECT_FIPS="${EXPECT_FIPS}" python3 - "${WORK_DIR}/health.json" <<'PY' || fail "health JSON invalid"
import json, os, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
expected_fips = os.environ["EXPECT_FIPS"] == "true"
assert d.get("mode") == "headless", d
assert d.get("fips_build") is expected_fips, d
PY

CLI_VERSION_OUT="$("$CLI_BIN" version 2>&1)" || fail "vulnfrog version failed"
printf '%s\n' "${CLI_VERSION_OUT}" | grep -q "fips=${EXPECT_FIPS}" || fail "vulnfrog version does not report fips=${EXPECT_FIPS}"
CLI_VERSION="$(printf '%s\n' "${CLI_VERSION_OUT}" | awk 'NR==1{print $2}')"
[ "${CLI_VERSION}" = "${ROOT_VERSION}" ] || fail "vulnfrog version ${CLI_VERSION} != hub discovery version ${ROOT_VERSION}"
HUB_VERSION_OUT="$("$HUB_BIN" version 2>&1)" || fail "vulnfrog-hub version failed"
HUB_VERSION="$(printf '%s\n' "${HUB_VERSION_OUT}" | awk 'NR==1{print $2}')"
[ "${HUB_VERSION}" = "${ROOT_VERSION}" ] || fail "vulnfrog-hub version ${HUB_VERSION} != hub discovery version ${ROOT_VERSION}"

"$CLI_BIN" login --url "${BASE_URL}" --key "${API_KEY}" >/dev/null || fail "vulnfrog login failed"
CONFIG_FILE="${XDG_CONFIG_HOME}/vulnfrog/config.yaml"
[ -f "${CONFIG_FILE}" ] || fail "login did not write ${CONFIG_FILE}"
PERM="$(python3 -c 'import os,sys; print("%o" % (os.stat(sys.argv[1]).st_mode & 0o777))' "${CONFIG_FILE}")" \
    || fail "could not stat ${CONFIG_FILE}"
[ "${PERM}" = "600" ] || fail "config permissions are ${PERM:-unknown}, want 600"

unset VULNFROG_HUB_URL VULNFROG_API_KEY

"$CLI_BIN" status >/dev/null || fail "vulnfrog status failed"
"$CLI_BIN" status --json >/dev/null || fail "vulnfrog status --json failed"
"$CLI_BIN" hosts >/dev/null || fail "vulnfrog hosts failed"
"$CLI_BIN" hosts --filter public >/dev/null || fail "vulnfrog hosts --filter public failed"
"$CLI_BIN" host prod-api-1 >/dev/null || fail "vulnfrog host prod-api-1 failed"
"$CLI_BIN" topology >/dev/null || fail "vulnfrog topology failed"

"$CLI_BIN" findings >/dev/null || fail "vulnfrog findings failed"
"$CLI_BIN" findings --json >"${WORK_DIR}/findings.json" || fail "vulnfrog findings --json failed"
read -r FINDING_ID FINDING_FP <<<"$(python3 - "${WORK_DIR}/findings.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
items = d.get("findings") if isinstance(d, dict) else d
if items is None and isinstance(d, dict):
    result = d.get("result")
    if isinstance(result, dict):
        items = result.get("findings")
if not items:
    raise SystemExit("no findings in JSON")
opened = [f for f in items if isinstance(f, dict) and f.get("status", "open") == "open"]
f = (opened or items)[0]
print(f.get("id", ""), f.get("fingerprint", ""))
PY
)"
[ -n "${FINDING_ID}" ] || fail "could not extract finding ID"
[ -n "${FINDING_FP}" ] || fail "could not extract finding fingerprint"
"$CLI_BIN" finding "${FINDING_ID:0:16}" >/dev/null || fail "vulnfrog finding prefix failed"

"$CLI_BIN" suppress "${FINDING_FP}" --reason "smoke test" --ttl 1h >/dev/null || fail "vulnfrog suppress failed"
"$CLI_BIN" unsuppress "${FINDING_FP}" >/dev/null || fail "vulnfrog unsuppress failed"

"$CLI_BIN" triage CVE-2024-6387 >/dev/null || fail "vulnfrog triage failed"
"$CLI_BIN" triage CVE-2024-6387 --json >"${WORK_DIR}/triage.json" || fail "vulnfrog triage --json failed"
grep -q 'exploitable_now' "${WORK_DIR}/triage.json" || fail "triage JSON missing exploitable_now"

"$CLI_BIN" inventory packages --q openssh >/dev/null || fail "vulnfrog inventory packages failed"
"$CLI_BIN" inventory containers >/dev/null || fail "vulnfrog inventory containers failed"
"$CLI_BIN" inventory services >/dev/null || fail "vulnfrog inventory services failed"

"$CLI_BIN" compliance >/dev/null || fail "vulnfrog compliance failed"
"$CLI_BIN" compliance poam --out "${WORK_DIR}/poam.csv" >/dev/null || fail "vulnfrog compliance poam failed"
[ -s "${WORK_DIR}/poam.csv" ] || fail "POA&M CSV is empty"
head -n 1 "${WORK_DIR}/poam.csv" | grep -q ',' || fail "POA&M CSV header is missing"
"$CLI_BIN" compliance oscal --out "${WORK_DIR}/oscal.json" >/dev/null || fail "vulnfrog compliance oscal failed"
python3 - "${WORK_DIR}/oscal.json" <<'PY' || fail "OSCAL JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "assessment-results" in d, d.keys()
PY

"$CLI_BIN" logs --limit 10 >/dev/null || fail "vulnfrog logs failed"
"$CLI_BIN" fim >/dev/null || fail "vulnfrog fim failed"
"$CLI_BIN" runtime >/dev/null || fail "vulnfrog runtime failed"

"$CLI_BIN" enroll create --label smoke-test --ttl 1h >/dev/null || fail "vulnfrog enroll create failed"
"$CLI_BIN" enroll list >/dev/null || fail "vulnfrog enroll list failed"

# --- v0.7.0 MCP client configuration: OAuth default + api-key fallback -----------------------
for client in claude codex opencode antigravity pi; do
    OAUTH_CFG="$("$CLI_BIN" mcp-config --client "${client}" --auth oauth 2>&1)" \
        || fail "vulnfrog mcp-config --client ${client} --auth oauth failed"
    printf '%s\n' "${OAUTH_CFG}" | grep -q '/mcp' || fail "mcp-config ${client} oauth output missing /mcp endpoint"
    if printf '%s\n' "${OAUTH_CFG}" | grep -qi 'authorization'; then
        fail "mcp-config ${client} --auth oauth leaked an Authorization header"
    fi
    if printf '%s\n' "${OAUTH_CFG}" | grep -Fq -- "${API_KEY}"; then
        fail "mcp-config ${client} --auth oauth leaked the API key secret"
    fi
    if printf '%s\n' "${OAUTH_CFG}" | grep -Fq 'YOUR_API_KEY' || printf '%s\n' "${OAUTH_CFG}" | grep -Fq 'vfk_'; then
        fail "mcp-config ${client} --auth oauth printed an API key placeholder/secret"
    fi

    APIKEY_CFG="$("$CLI_BIN" mcp-config --client "${client}" --auth api-key 2>&1)" \
        || fail "vulnfrog mcp-config --client ${client} --auth api-key failed"
    case "${client}" in
        claude|codex)
            printf '%s\n' "${APIKEY_CFG}" | grep -q 'VULNFROG_API_KEY' \
                || fail "mcp-config ${client} api-key output missing VULNFROG_API_KEY reference"
            ;;
        *)
            printf '%s\n' "${APIKEY_CFG}" | grep -qi 'authorization' \
                || fail "mcp-config ${client} api-key output missing Authorization header"
            printf '%s\n' "${APIKEY_CFG}" | grep -Fq -- "${API_KEY}" \
                || fail "mcp-config ${client} api-key output missing the configured API key"
            ;;
    esac
done

"$CLI_BIN" report --out "${WORK_DIR}/report.html" >/dev/null || fail "vulnfrog report failed"
python3 - "${WORK_DIR}/report.html" <<'PY' || fail "HTML report invalid"
import re, sys
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
assert html.strip(), "empty report"
assert "<!DOCTYPE html>" in html, "missing doctype"
assert "Vulnfrog" in html, "missing Vulnfrog branding"
assert not re.search(r'<script[^>]+src=["\']https?://', html, re.I), "external script reference"
assert not re.search(r'<link[^>]+href=["\']https?://', html, re.I), "external stylesheet reference"
PY

mcp_post() {
    local payload="$1" out="$2" label="$3" code
    code="$(curl -sS --connect-timeout 2 --max-time 10 -o "${out}" -w '%{http_code}' \
        -H "Authorization: Bearer ${API_KEY}" \
        -H "Content-Type: application/json" \
        -H "Accept: application/json, text/event-stream" \
        -d "${payload}" \
        "${BASE_URL}/mcp")" || fail "POST /mcp ${label} request failed"
    [ "${code}" = "200" ] || fail "POST /mcp ${label} returned HTTP ${code}"
}

mcp_post '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
    "${WORK_DIR}/mcp-initialize.json" "initialize"
python3 - "${WORK_DIR}/mcp-initialize.json" <<'PY' || fail "MCP initialize invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
result = d.get("result") or {}
assert result.get("protocolVersion"), d
assert (result.get("serverInfo") or {}).get("name") == "vulnfrog", d
PY

mcp_post '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' "${WORK_DIR}/mcp-tools.json" "tools/list"
python3 - "${WORK_DIR}/mcp-tools.json" <<'PY' || fail "MCP tools/list invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
tools = (d.get("result") or {}).get("tools")
assert tools is not None, "missing result.tools"
assert len(tools) == 23, f"expected 23 tools, got {len(tools)}"
names = {t.get("name") for t in tools}
for want in ("list_workspaces", "list_roles", "list_members"):
    assert want in names, f"missing tool {want}: {sorted(names)}"
PY

mcp_post '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}' \
    "${WORK_DIR}/mcp-call.json" "tools/call list_hosts"
python3 - "${WORK_DIR}/mcp-call.json" <<'PY' || fail "MCP tools/call list_hosts invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d["error"]
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert "hosts" in payload, payload.keys()
PY

# --- v0.7.0 unauthenticated MCP advertises OAuth discovery ---------------------------------
MCP_UNAUTH_CODE="$(curl -sS --connect-timeout 2 --max-time 10 \
    -o "${WORK_DIR}/mcp-unauth.json" -D "${WORK_DIR}/mcp-unauth.headers" -w '%{http_code}' \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
    "${BASE_URL}/mcp")" || fail "unauthenticated POST /mcp request failed"
[ "${MCP_UNAUTH_CODE}" = "401" ] || fail "unauthenticated POST /mcp returned HTTP ${MCP_UNAUTH_CODE}, want 401"
grep -Eiq '^www-authenticate:.*\.well-known/oauth-protected-resource' "${WORK_DIR}/mcp-unauth.headers" \
    || fail "unauthenticated POST /mcp missing WWW-Authenticate oauth-protected-resource header"

# --- v0.7.0 OAuth 2.1 discovery, dynamic registration, PKCE, refresh, revocation ------------
OAUTH_REDIRECT_URI="http://127.0.0.1:43210/callback"

PR_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-pr.json" -w '%{http_code}' \
    "${BASE_URL}/.well-known/oauth-protected-resource")" || fail "GET oauth-protected-resource failed"
[ "${PR_CODE}" = "200" ] || fail "GET /.well-known/oauth-protected-resource returned HTTP ${PR_CODE}"
python3 - "${WORK_DIR}/oauth-pr.json" <<'PY' || fail "oauth-protected-resource metadata invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert str(d.get("resource", "")).endswith("/mcp"), d
assert d.get("authorization_servers"), d
PY

AS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-as.json" -w '%{http_code}' \
    "${BASE_URL}/.well-known/oauth-authorization-server")" || fail "GET oauth-authorization-server failed"
[ "${AS_CODE}" = "200" ] || fail "GET /.well-known/oauth-authorization-server returned HTTP ${AS_CODE}"
python3 - "${WORK_DIR}/oauth-as.json" <<'PY' || fail "oauth-authorization-server metadata invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for key in ("authorization_endpoint", "token_endpoint", "registration_endpoint",
            "device_authorization_endpoint", "revocation_endpoint"):
    value = d.get(key)
    assert isinstance(value, str) and value, (key, d)
assert d.get("code_challenge_methods_supported") == ["S256"], d
assert "refresh_token" in (d.get("grant_types_supported") or []), d
PY

REG_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-register.json" -w '%{http_code}' \
    -X POST -H "Content-Type: application/json" \
    -d "{\"client_name\":\"Smoke MCP Client\",\"redirect_uris\":[\"${OAUTH_REDIRECT_URI}\"]}" \
    "${BASE_URL}/oauth/register")" || fail "POST /oauth/register failed"
[ "${REG_CODE}" = "201" ] || fail "POST /oauth/register returned HTTP ${REG_CODE}"
OAUTH_CLIENT_ID="$(python3 - "${WORK_DIR}/oauth-register.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
client_id = d.get("client_id") or ""
if not client_id:
    raise SystemExit("registration missing client_id")
print(client_id)
PY
)" || fail "dynamic client registration missing client_id"

PKCE="$(python3 - <<'PY'
import base64, hashlib, secrets
verifier = base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b"=").decode()
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
print(verifier, challenge)
PY
)"
read -r CODE_VERIFIER CODE_CHALLENGE <<<"${PKCE}"
[ -n "${CODE_VERIFIER}" ] && [ -n "${CODE_CHALLENGE}" ] || fail "could not generate PKCE verifier/challenge"

OAUTH_JAR="${WORK_DIR}/oauth-cookies.txt"
AUTH_GET_CODE="$(curl -sS --connect-timeout 2 --max-time 10 \
    -c "${OAUTH_JAR}" -b "${OAUTH_JAR}" -G "${BASE_URL}/oauth/authorize" \
    --data-urlencode "response_type=code" \
    --data-urlencode "client_id=${OAUTH_CLIENT_ID}" \
    --data-urlencode "redirect_uri=${OAUTH_REDIRECT_URI}" \
    --data-urlencode "scope=read" \
    --data-urlencode "state=smoke-state" \
    --data-urlencode "code_challenge=${CODE_CHALLENGE}" \
    --data-urlencode "code_challenge_method=S256" \
    -o "${WORK_DIR}/oauth-authorize.html" -w '%{http_code}')" || fail "GET /oauth/authorize failed"
[ "${AUTH_GET_CODE}" = "200" ] || fail "GET /oauth/authorize returned HTTP ${AUTH_GET_CODE}"
CSRF_TOKEN="$(python3 - "${WORK_DIR}/oauth-authorize.html" <<'PY'
import re, sys
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
match = re.search(r'name="csrf_token" value="([^"]+)"', html)
if not match:
    raise SystemExit("csrf token missing from authorize page")
print(match.group(1))
PY
)" || fail "could not extract authorize csrf_token"

AUTH_POST_CODE="$(curl -sS --connect-timeout 2 --max-time 10 \
    -c "${OAUTH_JAR}" -b "${OAUTH_JAR}" \
    -D "${WORK_DIR}/oauth-authorize-post.headers" \
    -o "${WORK_DIR}/oauth-authorize-post.html" -w '%{http_code}' \
    -X POST "${BASE_URL}/oauth/authorize" \
    --data-urlencode "response_type=code" \
    --data-urlencode "client_id=${OAUTH_CLIENT_ID}" \
    --data-urlencode "redirect_uri=${OAUTH_REDIRECT_URI}" \
    --data-urlencode "scope=read" \
    --data-urlencode "state=smoke-state" \
    --data-urlencode "code_challenge=${CODE_CHALLENGE}" \
    --data-urlencode "code_challenge_method=S256" \
    --data-urlencode "csrf_token=${CSRF_TOKEN}" \
    --data-urlencode "decision=approve" \
    --data-urlencode "email=admin@vulnfrog.local" \
    --data-urlencode "password=vulnfrog-demo" \
    --data-urlencode "workspace_id=")" || fail "POST /oauth/authorize failed"
[ "${AUTH_POST_CODE}" = "302" ] || fail "POST /oauth/authorize returned HTTP ${AUTH_POST_CODE}, want 302"
AUTH_CODE="$(python3 - "${WORK_DIR}/oauth-authorize-post.headers" <<'PY'
import sys
from urllib.parse import urlsplit, parse_qs
location = ""
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    if line.lower().startswith("location:"):
        location = line.split(":", 1)[1].strip()
if not location:
    raise SystemExit("authorize redirect missing Location header")
code = parse_qs(urlsplit(location).query).get("code", [""])[0]
if not code:
    raise SystemExit("authorize redirect missing code")
print(code)
PY
)" || fail "authorize redirect did not yield an authorization code"

TOKEN_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-token.json" -w '%{http_code}' \
    -X POST "${BASE_URL}/oauth/token" \
    --data-urlencode "grant_type=authorization_code" \
    --data-urlencode "code=${AUTH_CODE}" \
    --data-urlencode "redirect_uri=${OAUTH_REDIRECT_URI}" \
    --data-urlencode "client_id=${OAUTH_CLIENT_ID}" \
    --data-urlencode "code_verifier=${CODE_VERIFIER}")" || fail "POST /oauth/token (authorization_code) failed"
[ "${TOKEN_CODE}" = "200" ] || fail "POST /oauth/token (authorization_code) returned HTTP ${TOKEN_CODE}"
read -r OAUTH_ACCESS OAUTH_REFRESH <<<"$(python3 - "${WORK_DIR}/oauth-token.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("access_token", ""), d.get("refresh_token", ""))
PY
)" || fail "could not read authorization_code tokens"
printf '%s' "${OAUTH_ACCESS}" | grep -q '^vfo_' || fail "access token missing vfo_ prefix"
printf '%s' "${OAUTH_REFRESH}" | grep -q '^vfr_' || fail "refresh token missing vfr_ prefix"

OAUTH_MCP_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-mcp-workspaces.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${OAUTH_ACCESS}" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"list_workspaces","arguments":{}}}' \
    "${BASE_URL}/mcp")" || fail "POST /mcp (OAuth token) failed"
[ "${OAUTH_MCP_CODE}" = "200" ] || fail "POST /mcp with OAuth token returned HTTP ${OAUTH_MCP_CODE}"
python3 - "${WORK_DIR}/oauth-mcp-workspaces.json" <<'PY' || fail "OAuth MCP list_workspaces invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert "workspaces" in payload and payload["workspaces"], payload
PY

REFRESH_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-refresh.json" -w '%{http_code}' \
    -X POST "${BASE_URL}/oauth/token" \
    --data-urlencode "grant_type=refresh_token" \
    --data-urlencode "refresh_token=${OAUTH_REFRESH}" \
    --data-urlencode "client_id=${OAUTH_CLIENT_ID}")" || fail "POST /oauth/token (refresh_token) failed"
[ "${REFRESH_CODE}" = "200" ] || fail "POST /oauth/token (refresh_token) returned HTTP ${REFRESH_CODE}"
read -r ROTATED_ACCESS ROTATED_REFRESH <<<"$(python3 - "${WORK_DIR}/oauth-refresh.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("access_token", ""), d.get("refresh_token", ""))
PY
)" || fail "could not read rotated tokens"
[ "${ROTATED_ACCESS}" != "${OAUTH_ACCESS}" ] || fail "refresh rotation returned the same access token"
[ "${ROTATED_REFRESH}" != "${OAUTH_REFRESH}" ] || fail "refresh rotation returned the same refresh token"

ROTATED_HOSTS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-rotated-hosts.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${ROTATED_ACCESS}" "${BASE_URL}/api/v1/hosts")" || fail "GET /api/v1/hosts with rotated token failed"
[ "${ROTATED_HOSTS_CODE}" = "200" ] || fail "rotated access token returned HTTP ${ROTATED_HOSTS_CODE}, want 200"

OLD_REFRESH_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-old-refresh.json" -w '%{http_code}' \
    -X POST "${BASE_URL}/oauth/token" \
    --data-urlencode "grant_type=refresh_token" \
    --data-urlencode "refresh_token=${OAUTH_REFRESH}" \
    --data-urlencode "client_id=${OAUTH_CLIENT_ID}")" || fail "POST /oauth/token (old refresh) failed"
[ "${OLD_REFRESH_CODE}" = "400" ] || fail "old refresh token returned HTTP ${OLD_REFRESH_CODE}, want 400"

REVOKE_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-revoke.json" -w '%{http_code}' \
    -X POST "${BASE_URL}/oauth/revoke" \
    --data-urlencode "token=${ROTATED_ACCESS}")" || fail "POST /oauth/revoke failed"
[ "${REVOKE_CODE}" = "200" ] || fail "POST /oauth/revoke returned HTTP ${REVOKE_CODE}"

REVOKED_HOSTS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oauth-revoked-hosts.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${ROTATED_ACCESS}" "${BASE_URL}/api/v1/hosts")" || fail "GET /api/v1/hosts with revoked token failed"
[ "${REVOKED_HOSTS_CODE}" = "401" ] || fail "revoked access token returned HTTP ${REVOKED_HOSTS_CODE}, want 401"

# --- v0.7.0 bootstrap hub: multi-workspace, custom RBAC, device flow, isolation -------------
INIT_OUT="$("$HUB_BIN" init --db "${WORK_DIR}/bootstrap.db" --base-url "https://hub.example.test" --email "ops@example.test" 2>&1)" || fail "hub init failed"
BOOT_KEY="$(printf '%s\n' "${INIT_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${BOOT_KEY}" ] || fail "hub init did not print a vfk_ key"

READ_KEY_OUT="$("$HUB_BIN" key create --db "${WORK_DIR}/bootstrap.db" --name "ci-read" --scopes "read" 2>&1)" || fail "hub key create failed"
READ_KEY="$(printf '%s\n' "${READ_KEY_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${READ_KEY}" ] || fail "hub key create did not print a vfk_ key"

WS_CREATE_OUT="$("$HUB_BIN" workspace create --db "${WORK_DIR}/bootstrap.db" --name "Staging" --slug "staging" 2>&1)" \
    || fail "hub workspace create failed"
printf '%s\n' "${WS_CREATE_OUT}" | grep -q 'ws_staging' || fail "workspace create did not report ws_staging"
WS_LIST_OUT="$("$HUB_BIN" workspace list --db "${WORK_DIR}/bootstrap.db" 2>&1)" || fail "hub workspace list failed"
printf '%s\n' "${WS_LIST_OUT}" | grep -q 'ws_staging' || fail "workspace list missing ws_staging"
printf '%s\n' "${WS_LIST_OUT}" | grep -q 'Staging' || fail "workspace list missing Staging workspace"
printf '%s\n' "${WS_LIST_OUT}" | grep -q 'ws_default' || fail "workspace list missing ws_default"

STAGE_KEY_OUT="$("$HUB_BIN" key create --db "${WORK_DIR}/bootstrap.db" --workspace "Staging" \
    --name "staging-read" --scopes "hosts:read" 2>&1)" || fail "hub key create (Staging) failed"
STAGE_KEY="$(printf '%s\n' "${STAGE_KEY_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${STAGE_KEY}" ] || fail "hub key create (Staging) did not print a vfk_ key"
printf '%s\n' "${STAGE_KEY_OUT}" | grep -q 'workspace: ws_staging' || fail "staging key was not scoped to ws_staging"
printf '%s\n' "${STAGE_KEY_OUT}" | grep -q 'hosts:read' || fail "staging key missing hosts:read scope"

BOOT_URL="http://127.0.0.1:${BOOT_PORT}"
"$HUB_BIN" --listen "127.0.0.1:${BOOT_PORT}" --base-url "${BOOT_URL}" \
    --db "${WORK_DIR}/bootstrap.db" --log-dir "${WORK_DIR}/bootstrap-logs" >"${WORK_DIR}/bootstrap-hub.log" 2>&1 &
BOOT_HUB_PID=$!
boot_ready=0
i=0
while [ "$i" -lt 75 ]; do
    if ! kill -0 "${BOOT_HUB_PID}" 2>/dev/null; then
        break
    fi
    if curl -fsS --connect-timeout 2 --max-time 10 "${BOOT_URL}/api/v1/health" >/dev/null 2>&1; then
        boot_ready=1
        break
    fi
    sleep 0.2
    i=$((i + 1))
done
if [ "${boot_ready}" -ne 1 ]; then
    cat "${WORK_DIR}/bootstrap-hub.log" >&2 || true
    fail "bootstrap hub did not become healthy at ${BOOT_URL}"
fi

"$CLI_BIN" login --url "${BOOT_URL}" --key "${BOOT_KEY}" >/dev/null || fail "login with bootstrap key failed"
"$CLI_BIN" status --url "${BOOT_URL}" --key "${READ_KEY}" >/dev/null || fail "read-scoped key failed against bootstrap hub"

# Custom RBAC role with granular permissions.
"$CLI_BIN" role create --name "auditor" --permissions "hosts:read,compliance:export" >/dev/null \
    || fail "vulnfrog role create failed"
"$CLI_BIN" role list --json >"${WORK_DIR}/roles.json" || fail "vulnfrog role list --json failed"
python3 - "${WORK_DIR}/roles.json" <<'PY' || fail "custom auditor role not listed correctly"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
roles = d.get("roles", d if isinstance(d, list) else [])
matches = [r for r in roles if isinstance(r, dict) and r.get("name") == "auditor"]
assert matches, "auditor role missing"
perms = set(matches[0].get("permissions") or [])
assert {"hosts:read", "compliance:export"} <= perms, sorted(perms)
PY

# Invite + join creates the auditor account and membership.
"$CLI_BIN" invite create --email "auditor@example.test" --role "auditor" --json >"${WORK_DIR}/invite.json" \
    || fail "vulnfrog invite create failed"
INVITE_URL="$(python3 - "${WORK_DIR}/invite.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
url = d.get("invite_url") or ""
if not url:
    raise SystemExit("invite response missing invite_url")
print(url)
PY
)" || fail "invite response missing invite_url"
"$CLI_BIN" join "${INVITE_URL}" --password "auditor-secret-pass" >/dev/null || fail "vulnfrog join failed"

# Headless device flow for the invited user, approved with the hub binary (no browser).
DEVICE_CODE_HTTP="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/device.json" -w '%{http_code}' \
    -X POST "${BOOT_URL}/oauth/device" \
    --data-urlencode "client_id=vulnfrog-cli")" || fail "POST /oauth/device failed"
[ "${DEVICE_CODE_HTTP}" = "200" ] || fail "POST /oauth/device returned HTTP ${DEVICE_CODE_HTTP}"
read -r DEVICE_CODE USER_CODE <<<"$(python3 - "${WORK_DIR}/device.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("device_code", ""), d.get("user_code", ""))
PY
)" || fail "could not read device authorization response"
[ -n "${DEVICE_CODE}" ] || fail "device flow missing device_code"
[ -n "${USER_CODE}" ] || fail "device flow missing user_code"

"$HUB_BIN" auth approve "${USER_CODE}" --db "${WORK_DIR}/bootstrap.db" --email "auditor@example.test" >/dev/null \
    || fail "vulnfrog-hub auth approve failed"

DEVICE_TOKEN_HTTP="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/device-token.json" -w '%{http_code}' \
    -X POST "${BOOT_URL}/oauth/token" \
    --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
    --data-urlencode "device_code=${DEVICE_CODE}")" || fail "POST /oauth/token (device_code) failed"
[ "${DEVICE_TOKEN_HTTP}" = "200" ] || fail "POST /oauth/token (device_code) returned HTTP ${DEVICE_TOKEN_HTTP}"
AUDITOR_TOKEN="$(python3 - "${WORK_DIR}/device-token.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
token = d.get("access_token") or ""
if not token:
    raise SystemExit("device token response missing access_token")
print(token)
PY
)" || fail "device token response missing access_token"
printf '%s' "${AUDITOR_TOKEN}" | grep -q '^vfo_' || fail "device flow access token missing vfo_ prefix"

# The OAuth token works for REST reads.
AUDITOR_HOSTS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/auditor-hosts.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${AUDITOR_TOKEN}" "${BOOT_URL}/api/v1/hosts")" || fail "GET /api/v1/hosts (auditor) failed"
[ "${AUDITOR_HOSTS_CODE}" = "200" ] || fail "auditor GET /api/v1/hosts returned HTTP ${AUDITOR_HOSTS_CODE}, want 200"

# compliance:export is granted by the custom role.
AUDITOR_POAM_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/auditor-poam.csv" -w '%{http_code}' \
    -H "Authorization: Bearer ${AUDITOR_TOKEN}" "${BOOT_URL}/api/v1/compliance/poam.csv")" \
    || fail "GET /api/v1/compliance/poam.csv (auditor) failed"
[ "${AUDITOR_POAM_CODE}" = "200" ] || fail "auditor POA&M export returned HTTP ${AUDITOR_POAM_CODE}, want 200"
[ -s "${WORK_DIR}/auditor-poam.csv" ] || fail "auditor POA&M export is empty"

# findings:suppress is intentionally NOT granted.
AUDITOR_SUPPRESS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/auditor-suppress.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${AUDITOR_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"fingerprint":"smoke-auditor","reason":"smoke test","expires_hours":1}' \
    "${BOOT_URL}/api/v1/findings/suppress")" || fail "POST /api/v1/findings/suppress (auditor) failed"
[ "${AUDITOR_SUPPRESS_CODE}" = "403" ] || fail "auditor suppress returned HTTP ${AUDITOR_SUPPRESS_CODE}, want 403"

# Strict workspace isolation: the auditor is not a member of ws_staging.
AUDITOR_STAGING_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/auditor-staging.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${AUDITOR_TOKEN}" \
    -H "X-Workspace-ID: ws_staging" \
    "${BOOT_URL}/api/v1/hosts")" || fail "GET /api/v1/hosts (auditor, ws_staging) failed"
[ "${AUDITOR_STAGING_CODE}" = "403" ] || fail "auditor cross-workspace request returned HTTP ${AUDITOR_STAGING_CODE}, want 403"

# A workspace-scoped key works inside Staging but cannot cross into ws_default.
STAGE_HOSTS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/stage-hosts.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${STAGE_KEY}" "${BOOT_URL}/api/v1/hosts")" || fail "GET /api/v1/hosts (staging key) failed"
[ "${STAGE_HOSTS_CODE}" = "200" ] || fail "staging key GET /api/v1/hosts returned HTTP ${STAGE_HOSTS_CODE}, want 200"

STAGE_CROSS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/stage-cross.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${STAGE_KEY}" \
    -H "X-Workspace-ID: ws_default" \
    "${BOOT_URL}/api/v1/hosts")" || fail "GET /api/v1/hosts (staging key, ws_default) failed"
[ "${STAGE_CROSS_CODE}" = "403" ] || fail "staging key cross-workspace request returned HTTP ${STAGE_CROSS_CODE}, want 403"

kill "${BOOT_HUB_PID}" 2>/dev/null || true
wait "${BOOT_HUB_PID}" 2>/dev/null || true
BOOT_HUB_PID=""

printf '%s\n' "PASS: vulnfrog v${ROOT_VERSION} headless CLI, OAuth 2.1, MCP, and RBAC smoke checks passed"
