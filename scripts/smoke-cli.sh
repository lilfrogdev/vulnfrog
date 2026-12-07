#!/usr/bin/env bash
# End-to-end smoke test for the headless v0.6.0 CLI, REST discovery, MCP, and bootstrap commands.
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
for key in ("health", "api", "mcp", "install"):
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

for client in claude codex opencode antigravity; do
    "$CLI_BIN" mcp-config --client "${client}" >/dev/null || fail "vulnfrog mcp-config --client ${client} failed"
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
assert len(tools) == 20, f"expected 20 tools, got {len(tools)}"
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

INIT_OUT="$("$HUB_BIN" init --db "${WORK_DIR}/bootstrap.db" --base-url "https://hub.example.test" --email "ops@example.test" 2>&1)" || fail "hub init failed"
BOOT_KEY="$(printf '%s\n' "${INIT_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${BOOT_KEY}" ] || fail "hub init did not print a vfk_ key"

READ_KEY_OUT="$("$HUB_BIN" key create --db "${WORK_DIR}/bootstrap.db" --name "ci-read" --scopes "read" 2>&1)" || fail "hub key create failed"
READ_KEY="$(printf '%s\n' "${READ_KEY_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${READ_KEY}" ] || fail "hub key create did not print a vfk_ key"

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
kill "${BOOT_HUB_PID}" 2>/dev/null || true
wait "${BOOT_HUB_PID}" 2>/dev/null || true
BOOT_HUB_PID=""

printf '%s\n' "PASS: vulnfrog v${ROOT_VERSION} headless CLI & MCP smoke checks passed"
