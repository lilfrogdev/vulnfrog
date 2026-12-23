#!/usr/bin/env bash
# Zero-telemetry egress proof: traces connect/sendto/sendmsg for airgap server and bound agent workflows.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
INTERNAL_SCENARIO=0
if [ "${1:-}" = "__scenario__" ]; then
    INTERNAL_SCENARIO=1
    shift
fi

REQUIRE_ENFORCEMENT=0
OUT=""
if [ "${INTERNAL_SCENARIO}" -eq 0 ]; then
    while [ $# -gt 0 ]; do
        case "$1" in
            --require-enforcement) REQUIRE_ENFORCEMENT=1; shift ;;
            --out) OUT="${2:?--out requires a path}"; shift 2 ;;
            -h|--help)
                echo "usage: $0 [--require-enforcement] [--out FILE]"
                exit 0
                ;;
            *) echo "unknown argument: $1" >&2; exit 2 ;;
        esac
    done
fi

TMP="$(mktemp -d)"
NETNS_ISOLATED=false
TLS_ENABLED=false
BG_PIDS=""
cleanup() {
    for pid in ${BG_PIDS}; do
        kill -TERM "${pid}" 2>/dev/null || true
    done
    rm -rf "${TMP}"
}
trap cleanup EXIT

write_summary() {
    local status="$1" reason="$2" checks_json="$3"
    python3 - "${OUT}" "${status}" "${reason}" "${checks_json}" "${NETNS_ISOLATED}" "${TLS_ENABLED}" <<'PY'
import datetime, json, sys
out, status, reason, checks_json, netns, tls = sys.argv[1:7]
netns_bool = netns == "true"
doc = {
    "schema_version": 1,
    "kind": "egress-proof-result",
    "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "status": status,
    "reason": reason,
    "enforcement": {
        "method": "strace-network-syscalls+netns" if netns_bool else "strace-network-syscalls",
        "loopback_only": True,
        "netns_isolated": netns_bool,
        "trace_syscalls": ["socket", "close", "connect", "sendto", "sendmsg"],
        "allowlist": "designated loopback server endpoint only",
    },
    "tls": tls == "true",
    "deferred_to_pr2_routes": ["/api/v1/crypto/cbom", "/api/v1/scans/evaluate"],
    "checks": json.loads(checks_json),
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY
}

add_check() {
    local name="$1" status="$2" detail="$3"
    CHECKS="$(python3 - "${CHECKS}" "${name}" "${status}" "${detail}" <<'PY'
import json, sys
checks = json.loads(sys.argv[1])
checks.append({"name": sys.argv[2], "status": sys.argv[3], "detail": sys.argv[4]})
print(json.dumps(checks))
PY
)"
}

write_detector() {
    cat >"${TMP}/detect_egress.py" <<'PY'
import ipaddress, re, sys

if len(sys.argv) < 2:
    sys.exit(2)
log_path = sys.argv[1]
raw_allowed = sys.argv[2:]

def parse_endpoint(text):
    text = text.strip()
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or not text[end + 1:].startswith(":"):
            raise ValueError(text)
        host, port = text[1:end], text[end + 2:]
    else:
        if ":" not in text:
            raise ValueError(text)
        host, port = text.rsplit(":", 1)
    ip = ipaddress.ip_address(host)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    p = int(port)
    if not (1 <= p <= 65535):
        raise ValueError(text)
    return (str(ip), p)

try:
    allowed = {parse_endpoint(x) for x in raw_allowed}
except ValueError as exc:
    print(f"invalid allowed endpoint: {exc}", file=sys.stderr)
    sys.exit(2)

try:
    lines = open(log_path, encoding="utf-8", errors="replace").read().splitlines()
except OSError as exc:
    print(f"cannot read trace log: {exc}", file=sys.stderr)
    sys.exit(2)

pid_re = re.compile(r'^(?:\[pid\s+(\d+)\]\s*|(\d+)\s+)?(.*)$')
unfinished_re = re.compile(r'^(.*)<unfinished \.\.\.>\s*$')
resumed_re = re.compile(r'^<\.\.\.\s+([A-Za-z_][A-Za-z0-9_]*)\s+resumed>(.*)$')
syscall_re = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)\(')
socket_re = re.compile(r'^socket\(\s*([^,]+?)\s*,\s*([^,]+?)\s*,\s*[^)]*\)\s*=\s*(-?\d+)')
close_re = re.compile(r'^close\(\s*(\d+)\s*\)\s*=')
connect_re = re.compile(r'^connect\(\s*(\d+)\s*,')
struct_re = re.compile(r'\{[^{}]*sa_family=(AF_INET6|AF_INET)\b[^{}]*\}')
family_re = re.compile(r'\bsa_family=(AF_INET6|AF_INET)\b')
port_re = re.compile(r'(?:sin|sin6)_port=htons\((\d+)\)')
v4_re = re.compile(r'inet_addr\("([^"]+)"\)')
v6_re = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"')

violations = []
dgram_fds = {}
pending = {}

def scan(pid, syscall, fd, text):
    matches = list(struct_re.finditer(text))
    if not matches and family_re.search(text):
        violations.append("unparseable AF_INET destination in trace line")
        return
    for match in matches:
        frag = match.group(0)
        family = match.group(1)
        port_m = port_re.search(frag)
        addr_m = v4_re.search(frag) if family == "AF_INET" else v6_re.search(frag)
        if not port_m or not addr_m:
            violations.append(f"unparseable {family} destination in trace line")
            continue
        try:
            ip = ipaddress.ip_address(addr_m.group(1).split("%")[0])
        except ValueError:
            violations.append(f"invalid {family} address {addr_m.group(1)!r}")
            continue
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        port = int(port_m.group(1))
        endpoint = (str(ip), port)
        label = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
        if endpoint in allowed:
            continue
        if syscall == "connect" and ip.is_unspecified and fd in dgram_fds.get(pid, ()):
            continue
        violations.append(label)

def scan_unfinished(pid, prefix):
    prefix = prefix.lstrip()
    match = syscall_re.match(prefix)
    syscall = match.group(1) if match else None
    fd = None
    if syscall == "connect":
        cm = connect_re.match(prefix)
        if cm:
            fd = int(cm.group(1))
    scan(pid, syscall, fd, prefix)

def process(pid, body):
    body = body.lstrip()
    match = syscall_re.match(body)
    syscall = match.group(1) if match else None
    if syscall == "socket":
        sm = socket_re.match(body)
        if sm:
            domain = sm.group(1).strip()
            socktype = sm.group(2).strip()
            fd = int(sm.group(3))
            if fd >= 0:
                fds = dgram_fds.setdefault(pid, set())
                tokens = [t.strip() for t in socktype.split("|")]
                if domain in ("AF_INET", "AF_INET6") and "SOCK_DGRAM" in tokens:
                    fds.add(fd)
                else:
                    fds.discard(fd)
    elif syscall == "close":
        cm = close_re.match(body)
        if cm:
            fds = dgram_fds.get(pid)
            if fds is not None:
                fds.discard(int(cm.group(1)))
    elif syscall == "connect":
        cm = connect_re.match(body)
        fd = int(cm.group(1)) if cm else None
        scan(pid, syscall, fd, body)
    else:
        scan(pid, syscall, None, body)

for raw in lines:
    match = pid_re.match(raw)
    pid = (match.group(1) or match.group(2) or "0") if match else "0"
    body = match.group(3) if match else raw
    um = unfinished_re.match(body)
    if um:
        if pid in pending:
            scan_unfinished(pid, pending[pid])
        pending[pid] = um.group(1)
        continue
    rm = resumed_re.match(body)
    if rm:
        suffix = rm.group(2)
        prefix = pending.pop(pid, None)
        if prefix is not None:
            process(pid, prefix + suffix)
        else:
            scan(pid, rm.group(1), None, suffix)
        continue
    process(pid, body)

for pid, prefix in pending.items():
    scan_unfinished(pid, prefix)

if violations:
    for item in sorted(set(violations)):
        print(f"non-allowed inet destination: {item}")
    sys.exit(42)
sys.exit(0)
PY
}

write_probe() {
    cat >"${TMP}/probe_server.py" <<'PY'
import http.cookiejar, json, os, ssl, sys, time, urllib.error, urllib.request

def build_opener(ca_file):
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file not in ("", "-") else ssl._create_unverified_context()
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )

def request(opener, base, method, path, payload=None):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    with opener.open(req, timeout=5) as resp:
        body = resp.read()
        return resp.status, body

def wait_ready(opener, base):
    deadline = time.monotonic() + 25.0
    last_error = ""
    while time.monotonic() < deadline:
        try:
            status, body = request(opener, base, "GET", "/api/v1/health")
            health = json.loads(body)
            if status == 200 and health.get("airgap_mode") is True and health.get("ready") is True:
                if health.get("analysis_failed", 0) > 0:
                    sys.exit(f"server reported analysis_failed={health.get('analysis_failed')} during readiness")
                status, _ = request(opener, base, "GET", "/api/v1/ready")
                if status == 200:
                    status, _ = request(opener, base, "GET", "/")
                    if status == 200:
                        return
            last_error = f"health status={status}"
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
        except Exception as exc:
            last_error = str(exc)
        time.sleep(0.1)
    sys.exit(f"server did not become ready: {last_error}")

def login(opener, base, email, password):
    status, _ = request(opener, base, "POST", "/api/v1/auth/login", {"email": email, "password": password})
    if status != 200:
        sys.exit(f"login returned HTTP {status}")

phase, base, email, password, ca_file = sys.argv[1:6]
opener = build_opener(ca_file)
wait_ready(opener, base)

if phase == "bootstrap":
    token_out = sys.argv[6]
    login(opener, base, email, password)
    status, body = request(opener, base, "POST", "/api/v1/enrollment-tokens", {"label": "egress-proof", "ttl_minutes": 15})
    if status != 201:
        sys.exit(f"create enrollment token returned HTTP {status}")
    token = json.loads(body).get("raw_token")
    if not isinstance(token, str) or not token:
        sys.exit("enrollment token response missing raw_token")
    fd = os.open(token_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(token + "\n")
    sys.exit(0)

if phase == "verify":
    login(opener, base, email, password)
    deadline = time.monotonic() + 25.0
    hosts = []
    while time.monotonic() < deadline:
        status, body = request(opener, base, "GET", "/api/v1/hosts")
        if status != 200:
            sys.exit(f"/api/v1/hosts returned HTTP {status}")
        hosts = [h for h in (json.loads(body).get("hosts") or []) if h.get("latest_snapshot_id")]
        if hosts:
            break
        time.sleep(0.2)
    if not hosts:
        sys.exit("no enrolled host with a submitted snapshot visible after submission")
    while time.monotonic() < deadline:
        status, body = request(opener, base, "GET", "/api/v1/ready")
        if status != 200:
            sys.exit(f"/api/v1/ready returned HTTP {status}")
        health = json.loads(body)
        if health.get("analysis_failed", 0) > 0:
            sys.exit(f"server snapshot analysis failed: analysis_failed={health.get('analysis_failed')}")
        if health.get("analysis_pending", 0) == 0:
            break
        time.sleep(0.2)
    else:
        sys.exit("server snapshot analysis did not complete before timeout")
    for path in ("/api/v1/ready", "/api/v1/health", "/api/v1/hosts", "/api/v1/findings", "/api/v1/crypto"):
        status, body = request(opener, base, "GET", path)
        if status != 200:
            sys.exit(f"{path} returned HTTP {status}")
        json.loads(body)
    status, body = request(opener, base, "POST", "/api/v1/advisories/refresh", {})
    if status != 200:
        sys.exit(f"/api/v1/advisories/refresh returned HTTP {status}")
    json.loads(body)
    status, body = request(opener, base, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    if status != 200:
        sys.exit(f"/mcp initialize returned HTTP {status}")
    mcp = json.loads(body)
    if not isinstance(mcp, dict) or "result" not in mcp:
        sys.exit("MCP initialize returned no result")
    status, body = request(opener, base, "POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    if status != 200:
        sys.exit(f"/mcp tools/list returned HTTP {status}")
    tools = json.loads(body).get("result", {}).get("tools")
    if not isinstance(tools, list) or not tools:
        sys.exit("MCP tools/list returned no tools")
    sys.exit(0)

sys.exit(f"unknown probe phase: {phase}")
PY
}

write_netns_init() {
    cat >"${TMP}/netns-init.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
ip link set lo up
exec "$@"
SH
    chmod +x "${TMP}/netns-init.sh"
}

write_detector
write_probe
write_netns_init

if [ "${INTERNAL_SCENARIO}" -eq 1 ]; then
    # args: mode cli agent tmp tls_enabled cert key detect probe bundle pubkey
    MODE="$1"; CLI="$2"; AGENT="$3"; SCENARIO_TMP="$4"
    SCENARIO_TLS="$5"; CERT="$6"; KEY="$7"; DETECT="$8"; PROBE="$9"
    BUNDLE="${10}"; PUBKEY="${11}"
    if [ "${SCENARIO_TLS}" = "1" ]; then
        SCHEME="https"
        CA_ARG="${CERT}"
        TLS_VARS=("VULNFROG_TLS_MODE=manual" "VULNFROG_TLS_CERT_FILE=${CERT}" "VULNFROG_TLS_KEY_FILE=${KEY}")
    else
        SCHEME="http"
        CA_ARG="-"
        TLS_VARS=()
    fi
    PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
    BASE="${SCHEME}://127.0.0.1:${PORT}"
    if [ "${MODE}" = "strict" ]; then
        ENV_ARGS=(env -u VULNFROG_DEMO -u VULNFROG_TLS_ENDPOINTS -u VULNFROG_ENABLE_LOGS -u VULNFROG_ENABLE_EBPF -u VULNFROG_NODE_POSTURE -u VULNFROG_RUNTIME_INTERVAL -u VULNFROG_SERVER_URL -u VULNFROG_AGENT_TOKEN -u VULNFROG_ENROLL_TOKEN VULNFROG_DOCKER_SOCKET=/nonexistent/vulnfrog-disabled-docker.sock VULNFROG_PODMAN_SOCKET= GOFIPS140=v1.0.0 GODEBUG=fips140=only)
    else
        ENV_ARGS=(env -u GODEBUG -u VULNFROG_DEMO -u VULNFROG_TLS_ENDPOINTS -u VULNFROG_ENABLE_LOGS -u VULNFROG_ENABLE_EBPF -u VULNFROG_NODE_POSTURE -u VULNFROG_RUNTIME_INTERVAL -u VULNFROG_SERVER_URL -u VULNFROG_AGENT_TOKEN -u VULNFROG_ENROLL_TOKEN VULNFROG_DOCKER_SOCKET=/nonexistent/vulnfrog-disabled-docker.sock VULNFROG_PODMAN_SOCKET= GOFIPS140=v1.0.0)
    fi
    SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
    ADMIN_EMAIL="airgap-bench@example.invalid"
    ADMIN_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    SRV_LOG="${SCENARIO_TMP}/server-${MODE}.trace"
    SRV_OUT="${SCENARIO_TMP}/server-${MODE}.out"
    SRV_DB="${SCENARIO_TMP}/server-${MODE}.db"
    SRV_LOGS="${SCENARIO_TMP}/server-${MODE}-logs"
    TOKEN_FILE="${SCENARIO_TMP}/enroll-token-${MODE}"
    AGENT_LOG="${SCENARIO_TMP}/agent-${MODE}.trace"
    AGENT_OUT="${SCENARIO_TMP}/agent-${MODE}.out"
    AGENT_ERR="${SCENARIO_TMP}/agent-${MODE}.err"
    STATE_FILE="${SCENARIO_TMP}/agent-${MODE}.state"

    "${ENV_ARGS[@]}" ${TLS_VARS[@]+"${TLS_VARS[@]}"} VULNFROG_SESSION_SECRET="${SECRET}" \
        strace -f -e trace=socket,close,connect,sendto,sendmsg -o "${SRV_LOG}" \
        "${CLI}" serve --airgap-mode --listen "127.0.0.1:${PORT}" --base-url "${BASE}" \
        --db "${SRV_DB}" --log-dir "${SRV_LOGS}" \
        --offline-bundle "${BUNDLE}" --bundle-pubkey "${PUBKEY}" \
        --admin-email "${ADMIN_EMAIL}" --admin-password "${ADMIN_PASS}" \
        >"${SRV_OUT}" 2>&1 &
    TRACE_PID=$!
    BG_PIDS="${BG_PIDS} ${TRACE_PID}"
    CHILD=""
    for _ in $(seq 1 100); do
        CHILD="$(pgrep -P "${TRACE_PID}" 2>/dev/null | head -n 1 || true)"
        [ -n "${CHILD}" ] && break
        if ! kill -0 "${TRACE_PID}" 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    if [ -z "${CHILD}" ]; then
        cat "${SRV_OUT}" >&2 || true
        echo "FAIL: airgap server (${MODE}) failed to start under strace" >&2
        exit 1
    fi
    if ! python3 "${PROBE}" bootstrap "${BASE}" "${ADMIN_EMAIL}" "${ADMIN_PASS}" "${CA_ARG}" "${TOKEN_FILE}"; then
        cat "${SRV_OUT}" >&2 || true
        kill -TERM "${CHILD}" 2>/dev/null || true
        wait "${TRACE_PID}" 2>/dev/null || true
        echo "FAIL: airgap server (${MODE}) bootstrap API exercise failed" >&2
        exit 1
    fi

    AGENT_TLS_ENV=()
    if [ "${SCENARIO_TLS}" = "1" ]; then
        AGENT_TLS_ENV=("SSL_CERT_FILE=${CERT}")
    fi
    if ! "${ENV_ARGS[@]}" ${AGENT_TLS_ENV[@]+"${AGENT_TLS_ENV[@]}"} \
        strace -f -e trace=socket,close,connect,sendto,sendmsg -o "${AGENT_LOG}" \
        "${AGENT}" scan --submit --server "${BASE}" --docker-socket /nonexistent/vulnfrog-disabled-docker.sock --enroll-stdin --state-file "${STATE_FILE}" \
        <"${TOKEN_FILE}" >"${AGENT_OUT}" 2>"${AGENT_ERR}"; then
        cat "${AGENT_ERR}" >&2 || true
        cat "${AGENT_OUT}" >&2 || true
        cat "${SRV_OUT}" >&2 || true
        kill -TERM "${CHILD}" 2>/dev/null || true
        wait "${TRACE_PID}" 2>/dev/null || true
        echo "FAIL: agent enroll+snapshot submit (${MODE}) failed" >&2
        exit 1
    fi
    if ! grep -q "submitted (host " "${AGENT_OUT}"; then
        cat "${AGENT_OUT}" >&2 || true
        cat "${AGENT_ERR}" >&2 || true
        echo "FAIL: agent (${MODE}) did not report snapshot submission" >&2
        exit 1
    fi
    if ! python3 "${PROBE}" verify "${BASE}" "${ADMIN_EMAIL}" "${ADMIN_PASS}" "${CA_ARG}"; then
        cat "${SRV_OUT}" >&2 || true
        kill -TERM "${CHILD}" 2>/dev/null || true
        wait "${TRACE_PID}" 2>/dev/null || true
        echo "FAIL: airgap server (${MODE}) post-snapshot API exercise failed" >&2
        exit 1
    fi

    kill -TERM "${CHILD}" 2>/dev/null || true
    SHUT_OK=0
    for _ in $(seq 1 100); do
        if ! kill -0 "${TRACE_PID}" 2>/dev/null; then
            SHUT_OK=1
            break
        fi
        sleep 0.05
    done
    if [ "${SHUT_OK}" -ne 1 ]; then
        kill -KILL "${CHILD}" 2>/dev/null || true
        kill -KILL "${TRACE_PID}" 2>/dev/null || true
        cat "${SRV_OUT}" >&2 || true
        echo "FAIL: airgap server (${MODE}) did not shut down after SIGTERM" >&2
        exit 1
    fi
    SRV_RC=0
    wait "${TRACE_PID}" || SRV_RC=$?
    if [ "${SRV_RC}" -ne 0 ]; then
        cat "${SRV_OUT}" >&2 || true
        echo "FAIL: airgap server (${MODE}) exited with code ${SRV_RC}" >&2
        exit 1
    fi
    set +e
    SRV_DET_OUT="$(python3 "${DETECT}" "${SRV_LOG}" "127.0.0.1:${PORT}" "[::1]:${PORT}" 2>&1)"
    SRV_DET_RC=$?
    set -e
    if [ "${SRV_DET_RC}" -ne 0 ]; then
        cat "${SRV_OUT}" >&2 || true
        echo "${SRV_DET_OUT}" >&2
        echo "FAIL: airgap server (${MODE}) made non-allowed inet network syscalls (rc=${SRV_DET_RC})" >&2
        exit 1
    fi
    set +e
    AGENT_DET_OUT="$(python3 "${DETECT}" "${AGENT_LOG}" "127.0.0.1:${PORT}" "[::1]:${PORT}" 2>&1)"
    AGENT_DET_RC=$?
    set -e
    if [ "${AGENT_DET_RC}" -ne 0 ]; then
        echo "${AGENT_DET_OUT}" >&2
        echo "FAIL: agent (${MODE}) made non-allowed inet network syscalls (rc=${AGENT_DET_RC})" >&2
        exit 1
    fi
    printf '%s\n' "${SCHEME}" > "${SCENARIO_TMP}/scenario-${MODE}.scheme"
    exit 0
fi

skip_or_fail() {
    local reason="$1"
    write_summary "skipped" "${reason}" "[]"
    if [ "${REQUIRE_ENFORCEMENT}" -eq 1 ]; then
        echo "FAIL: egress enforcement unavailable: ${reason}" >&2
        exit 1
    fi
    echo "SKIP: egress enforcement unavailable (${reason}); pass --require-enforcement to make this fatal."
    exit 0
}

require_fail() {
    local reason="$1"
    write_summary "failed" "${reason}" "[]"
    echo "FAIL: ${reason}" >&2
    exit 1
}

if [ -z "${OUT}" ]; then
    OUT="${TMPDIR:-/tmp}/vulnfrog-egress-proof-$$.json"
fi

if [ "$(uname -s)" != "Linux" ]; then
    skip_or_fail "network syscall tracing requires Linux strace"
fi
if ! command -v strace >/dev/null 2>&1; then
    skip_or_fail "strace not installed"
fi
if ! strace -f -e trace=socket,close,connect,sendto,sendmsg -o "${TMP}/probe.log" true >/dev/null 2>&1; then
    skip_or_fail "strace cannot attach to processes in this environment"
fi
if command -v unshare >/dev/null 2>&1 && command -v ip >/dev/null 2>&1; then
    if unshare -rn "${TMP}/netns-init.sh" true >/dev/null 2>&1; then
        NETNS_ISOLATED=true
    fi
fi

if ! command -v openssl >/dev/null 2>&1; then
    if [ "${REQUIRE_ENFORCEMENT}" -eq 1 ]; then
        require_fail "HTTPS enforcement requires openssl but it is not installed"
    fi
else
    if openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "${TMP}/tls.key" -out "${TMP}/tls.crt" -days 2 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1; then
        TLS_ENABLED=true
    elif [ "${REQUIRE_ENFORCEMENT}" -eq 1 ]; then
        require_fail "HTTPS enforcement requires openssl to generate an ephemeral CA/localhost certificate"
    fi
fi
TLS_FLAG=0
if [ "${TLS_ENABLED}" = "true" ]; then TLS_FLAG=1; fi

if [ -x "${ROOT}/bin/vulnfrog" ] && [ -x "${ROOT}/bin/vulnfrog-agent" ]; then
    CLI="${ROOT}/bin/vulnfrog"
    AGENT="${ROOT}/bin/vulnfrog-agent"
else
    CLI="${TMP}/vulnfrog"
    AGENT="${TMP}/vulnfrog-agent"
    (cd "${ROOT}" && CGO_ENABLED=0 GOFIPS140=v1.0.0 go build -o "${CLI}" ./cmd/vulnfrog)
    (cd "${ROOT}" && CGO_ENABLED=0 GOFIPS140=v1.0.0 go build -o "${AGENT}" ./cmd/agent)
fi

mkdir -p "${TMP}/offline"
printf '%s\n' '{"generated_at":"2026-01-01T00:00:00Z","advisories":[],"kev_cves":{},"epss_scores":{}}' > "${TMP}/offline/bundle.json"
if ! GOFIPS140=v1.0.0 "${CLI}" bundle keygen --private-key "${TMP}/offline/key.pem" --bundle-pubkey "${TMP}/offline/pubkey.pem" >/dev/null 2>&1; then
    require_fail "failed to generate ephemeral offline bundle signing key"
fi
if ! GOFIPS140=v1.0.0 "${CLI}" bundle sign "${TMP}/offline/bundle.json" --private-key "${TMP}/offline/key.pem" >/dev/null 2>&1; then
    require_fail "failed to sign ephemeral offline advisory bundle"
fi

CHECKS="[]"

# Detector self-checks: allowlist semantics and positive control with exact sentinel exit 42.
cat >"${TMP}/synthetic-ok.log" <<'LOG'
1 connect(3, {sa_family=AF_UNIX, sun_path="/tmp/sock"}, 110) = 0
2 sendto(4, "x", 1, 0, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=0}, 12) = 1
3 connect(5, {sa_family=AF_INET, sin_port=htons(8443), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
LOG
cat >"${TMP}/synthetic-bad.log" <<'LOG'
1 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 ENETUNREACH (Network is unreachable)
LOG
set +e
python3 "${TMP}/detect_egress.py" "${TMP}/synthetic-ok.log" "127.0.0.1:8443" >/dev/null 2>&1
SYN_OK_RC=$?
python3 "${TMP}/detect_egress.py" "${TMP}/synthetic-bad.log" "127.0.0.1:8443" >/dev/null 2>&1
SYN_BAD_RC=$?
set -e
if [ "${SYN_OK_RC}" -ne 0 ] || [ "${SYN_BAD_RC}" -ne 42 ]; then
    echo "FAIL: detector allowlist self-check failed (ok_rc=${SYN_OK_RC}, bad_rc=${SYN_BAD_RC})" >&2
    write_summary "failed" "detector allowlist self-check failed" "${CHECKS}"
    exit 1
fi
add_check "detector_allowlist_semantics" "passed" "AF_UNIX/AF_NETLINK ignored; designated loopback endpoint allowed; other loopback/DNS ports flagged with rc=42"

cat >"${TMP}/synthetic-dgram-ok.log" <<'LOG'
10 socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 3
10 connect(3, {sa_family=AF_INET, sin_port=htons(22), sin_addr=inet_addr("0.0.0.0")}, 16) = 0
10 socket(AF_INET6, SOCK_DGRAM|SOCK_CLOEXEC, <unfinished ...>
11 close(99) = -1 EBADF (Bad file descriptor)
10 <... socket resumed>IPPROTO_UDP) = 4
10 connect(4, {sa_family=AF_INET6, sin6_port=htons(22), sin6_flowinfo=htonl(0), <unfinished ...>
11 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 1023
10 <... connect resumed>sin6_addr=inet_pton(AF_INET6, "::"), sin6_scope_id=0}, 28) = 0
LOG
cat >"${TMP}/synthetic-stream-unspec.log" <<'LOG'
1 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3
1 connect(3, {sa_family=AF_INET, sin_port=htons(22), sin_addr=inet_addr("0.0.0.0")}, 16) = -1 ENETUNREACH (Network is unreachable)
LOG
cat >"${TMP}/synthetic-dgram-sendto.log" <<'LOG'
1 socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 3
1 sendto(3, "x", 1, 0, {sa_family=AF_INET, sin_port=htons(22), sin_addr=inet_addr("0.0.0.0")}, 16) = 1
LOG
cat >"${TMP}/synthetic-dgram-loopback.log" <<'LOG'
1 socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 3
1 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
LOG
cat >"${TMP}/synthetic-closed-dgram.log" <<'LOG'
1 socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 3
1 close(3) = 0
1 connect(3, {sa_family=AF_INET, sin_port=htons(22), sin_addr=inet_addr("0.0.0.0")}, 16) = 0
LOG
cat >"${TMP}/synthetic-unfinished-payload.log" <<'LOG'
1 sendto(3, "<unfinished ...>", 16, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("8.8.8.8")}, 16) = 16
LOG
set +e
python3 "${TMP}/detect_egress.py" "${TMP}/synthetic-dgram-ok.log" "127.0.0.1:8443" >/dev/null 2>&1
DGRAM_OK_RC=$?
python3 "${TMP}/detect_egress.py" "${TMP}/synthetic-stream-unspec.log" "127.0.0.1:8443" >/dev/null 2>&1
STREAM_UNSPEC_RC=$?
python3 "${TMP}/detect_egress.py" "${TMP}/synthetic-dgram-sendto.log" "127.0.0.1:8443" >/dev/null 2>&1
DGRAM_SENDTO_RC=$?
python3 "${TMP}/detect_egress.py" "${TMP}/synthetic-dgram-loopback.log" "127.0.0.1:8443" >/dev/null 2>&1
DGRAM_LOOPBACK_RC=$?
python3 "${TMP}/detect_egress.py" "${TMP}/synthetic-closed-dgram.log" "127.0.0.1:8443" >/dev/null 2>&1
CLOSED_DGRAM_RC=$?
python3 "${TMP}/detect_egress.py" "${TMP}/synthetic-unfinished-payload.log" "127.0.0.1:8443" >/dev/null 2>&1
UNFINISHED_PAYLOAD_RC=$?
set -e
if [ "${DGRAM_OK_RC}" -ne 0 ] || [ "${STREAM_UNSPEC_RC}" -ne 42 ] || [ "${DGRAM_SENDTO_RC}" -ne 42 ] || [ "${DGRAM_LOOPBACK_RC}" -ne 42 ] || [ "${CLOSED_DGRAM_RC}" -ne 42 ] || [ "${UNFINISHED_PAYLOAD_RC}" -ne 42 ]; then
    echo "FAIL: detector socket-type self-check failed (dgram_ok=${DGRAM_OK_RC}, stream_unspec=${STREAM_UNSPEC_RC}, dgram_sendto=${DGRAM_SENDTO_RC}, dgram_loopback=${DGRAM_LOOPBACK_RC}, closed_dgram=${CLOSED_DGRAM_RC}, unfinished_payload=${UNFINISHED_PAYLOAD_RC})" >&2
    write_summary "failed" "detector socket-type self-check failed" "${CHECKS}"
    exit 1
fi
add_check "detector_socket_type_semantics" "passed" "SOCK_DGRAM unspecified connect allowed (incl. SOCK_DGRAM|SOCK_CLOEXEC and split lines); SOCK_STREAM unspecified connect, SOCK_DGRAM sendto, non-unspecified SOCK_DGRAM connect, and closed fd connect rejected with rc=42"

POS_LOG="${TMP}/positive.log"
set +e
strace -f -e trace=socket,close,connect,sendto,sendmsg -o "${POS_LOG}" python3 - <<'PY' >/dev/null 2>&1
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.25)
try:
    s.connect(("198.51.100.1", 443))
except OSError:
    pass
finally:
    s.close()
PY
set -e
if ! grep -q '198\.51\.100\.1' "${POS_LOG}"; then
    echo "FAIL: positive control did not record attempted non-loopback connect" >&2
    write_summary "failed" "positive control trace missing 198.51.100.1" "${CHECKS}"
    exit 1
fi
set +e
POS_OUT="$(python3 "${TMP}/detect_egress.py" "${POS_LOG}" 2>&1)"
POS_RC=$?
set -e
if [ "${POS_RC}" -ne 42 ]; then
    echo "FAIL: positive control detector exit code ${POS_RC}, expected 42 (${POS_OUT})" >&2
    write_summary "failed" "positive control detector did not return sentinel exit 42" "${CHECKS}"
    exit 1
fi
case "${POS_OUT}" in
    *"198.51.100.1:443"*) ;;
    *)
        echo "FAIL: positive control detector output missing 198.51.100.1:443 (${POS_OUT})" >&2
        write_summary "failed" "positive control detector missed 198.51.100.1:443" "${CHECKS}"
        exit 1
        ;;
esac
add_check "positive_control_non_loopback_detected" "passed" "198.51.100.1:443 flagged with sentinel exit 42"

MODES=("normal" "strict")
for mode in "${MODES[@]}"; do
    if [ "${NETNS_ISOLATED}" = "true" ]; then
        set +e
        unshare -rn "${TMP}/netns-init.sh" bash "${SCRIPT_PATH}" __scenario__ \
            "${mode}" "${CLI}" "${AGENT}" "${TMP}" "${TLS_FLAG}" "${TMP}/tls.crt" "${TMP}/tls.key" \
            "${TMP}/detect_egress.py" "${TMP}/probe_server.py" "${TMP}/offline/bundle.json" "${TMP}/offline/pubkey.pem"
        SCENARIO_RC=$?
        set -e
    else
        set +e
        bash "${SCRIPT_PATH}" __scenario__ \
            "${mode}" "${CLI}" "${AGENT}" "${TMP}" "${TLS_FLAG}" "${TMP}/tls.crt" "${TMP}/tls.key" \
            "${TMP}/detect_egress.py" "${TMP}/probe_server.py" "${TMP}/offline/bundle.json" "${TMP}/offline/pubkey.pem"
        SCENARIO_RC=$?
        set -e
    fi
    if [ "${SCENARIO_RC}" -ne 0 ]; then
        if [ -f "${TMP}/server-${mode}.out" ]; then
            cat "${TMP}/server-${mode}.out" >&2 || true
        fi
        write_summary "failed" "egress scenario ${mode} failed (rc=${SCENARIO_RC})" "${CHECKS}"
        exit 1
    fi
    SCHEME="http"
    if [ -f "${TMP}/scenario-${mode}.scheme" ]; then
        SCHEME="$(cat "${TMP}/scenario-${mode}.scheme")"
    fi
    if [ "${REQUIRE_ENFORCEMENT}" -eq 1 ] && [ "${SCHEME}" != "https" ]; then
        echo "FAIL: --require-enforcement scenario (${mode}) fell back to ${SCHEME}" >&2
        write_summary "failed" "required HTTPS scenario ${mode} fell back to ${SCHEME}" "${CHECKS}"
        exit 1
    fi
    ISOLATION="strace allowlist"
    if [ "${NETNS_ISOLATED}" = "true" ]; then
        ISOLATION="route-less netns + strace allowlist"
    fi
    add_check "server_airgap_${mode}" "passed" "airgap HTTPS/HTTP server with signed offline bundle + SQLite + local Parquet; ready/health/login/enrollment-token create + agent enroll/submit snapshot + hosts/findings/crypto/advisories-refresh/MCP initialize+tools/list + analysis_failed==0 + enrolled host visible over ${SCHEME} loopback + clean SIGTERM (${ISOLATION})"
    add_check "agent_enroll_submit_${mode}" "passed" "agent scan --submit enrolled and submitted a live snapshot over ${SCHEME} with zero non-allowed AF_INET/AF_INET6 destinations; logs/eBPF/runtime/TLS endpoints disabled (${ISOLATION})"
done

write_summary "passed" "all traced scenarios loopback-only; positive control detected" "${CHECKS}"
echo "PASS: zero-telemetry egress proof (summary: ${OUT})"
