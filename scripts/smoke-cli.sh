#!/usr/bin/env bash
# End-to-end smoke test for Vulnfrog v0.22.0 (CLI, server, agent, host tagging, security context graph
# & topological attack paths, proactive advisory refresh, stale loaded-library detection, security log
# retention, default alert severity, pairing, alerts, wakeups, declarative IaC, OAuth 2.1, MCP
# onboarding prompts, RBAC, fleet CBOM/PQC, workspace policy, governance audit, behavioral agentic
# detection, canary traps, version drift visibility, universal tiered rate limiting, agent self-upgrade,
# built-in ACME TLS config, the one-command VPS deployer, non-blocking pairing, async snapshot
# ingest, self-hosted /agent binaries, zero-JS OAuth consent presets,
# `vulnfrog setup`/`doctor`/`mcp-config`/`completion`/`enroll command`, and installer dry-run).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI_BIN="${CLI_BIN:-$ROOT/bin/vulnfrog}"
AGENT_BIN="${AGENT_BIN:-$ROOT/bin/vulnfrog-agent}"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"

[ -x "$CLI_BIN" ] || fail "missing CLI binary: $CLI_BIN (run make build)"
[ -x "$AGENT_BIN" ] || fail "missing agent binary: $AGENT_BIN (run make build)"
[ ! -e "$ROOT/bin/vulnfrog-hub" ] || fail "obsolete bin/vulnfrog-hub exists; expected only vulnfrog + vulnfrog-agent"

"$CLI_BIN" help 2>&1 | grep -q 'serve' || fail "vulnfrog help does not advertise the serve command"
"$CLI_BIN" help 2>&1 | grep -q 'server ' || fail "vulnfrog help does not advertise the server command group"
"$CLI_BIN" help 2>&1 | grep -q 'cases' || fail "vulnfrog help does not advertise the cases command"
"$CLI_BIN" help 2>&1 | grep -Eq '^[[:space:]]*config[[:space:]]' || fail "vulnfrog help does not advertise the config command"
"$CLI_BIN" help 2>&1 | grep -q 'maintenance' || fail "vulnfrog help does not advertise the maintenance command"
"$CLI_BIN" help 2>&1 | grep -q 'scan-gate' || fail "vulnfrog help does not advertise the scan-gate command"
"$CLI_BIN" cases verify-proof --help >/dev/null || fail "vulnfrog cases verify-proof --help failed"
"$CLI_BIN" help 2>&1 | grep -Eq '^[[:space:]]*scan[[:space:]]' || fail "vulnfrog help does not advertise the scan command"
"$CLI_BIN" scan-gate --help >/dev/null || fail "vulnfrog scan-gate --help failed"
"$CLI_BIN" scan --help >/dev/null || fail "vulnfrog scan --help failed"
"$CLI_BIN" enroll ssh --help >/dev/null || fail "vulnfrog enroll ssh --help failed"
"$CLI_BIN" crypto cbom --help >/dev/null || fail "vulnfrog crypto cbom --help failed"
if "$CLI_BIN" hub >/dev/null 2>&1; then
    fail "the removed hub subcommand still succeeds"
fi

WORK_DIR="$(mktemp -d)"
SERVER_PID=""
BOOT_SERVER_PID=""
DECL_SERVER_PID=""
MOCK_PID=""
AGENT_PID=""
UPG_PID=""
AIRGAP_PID=""
cleanup() {
    for pid in "${AIRGAP_PID}" "${SERVER_PID}" "${BOOT_SERVER_PID}" "${DECL_SERVER_PID}" "${MOCK_PID}" "${AGENT_PID}" "${UPG_PID}"; do
        [ -n "${pid}" ] || continue
        if kill -0 "${pid}" 2>/dev/null; then
            {
                kill "${pid}" 2>/dev/null || true
                for _ in 1 2 3 4 5 6 7 8 9 10; do
                    kill -0 "${pid}" 2>/dev/null || break
                    sleep 0.1
                done
                if kill -0 "${pid}" 2>/dev/null; then
                    kill -9 "${pid}" 2>/dev/null || true
                fi
                wait "${pid}" 2>/dev/null || true
            } 2>/dev/null
        fi
    done
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || true
}

alloc_port() {
    local candidate="" attempts=0
    while :; do
        attempts=$((attempts + 1))
        [ "${attempts}" -le 50 ] || return 1
        candidate="$(free_port)"
        [ -n "${candidate}" ] || continue
        case " ${USED_PORTS:-} " in
            *" ${candidate} "*) continue ;;
        esac
        printf '%s\n' "${candidate}"
        return 0
    done
}

USED_PORTS=""
PORT="$(alloc_port)" || fail "could not allocate a port"
USED_PORTS="${USED_PORTS} ${PORT}"
BOOT_PORT="$(alloc_port)" || fail "could not allocate a port"
USED_PORTS="${USED_PORTS} ${BOOT_PORT}"
DECL_PORT="$(alloc_port)" || fail "could not allocate a port"
USED_PORTS="${USED_PORTS} ${DECL_PORT}"
MOCK_PORT="$(alloc_port)" || fail "could not allocate a port"
USED_PORTS="${USED_PORTS} ${MOCK_PORT}"
UPG_PORT="$(alloc_port)" || fail "could not allocate a port"
USED_PORTS="${USED_PORTS} ${UPG_PORT}"
BASE_URL="http://127.0.0.1:${PORT}"
BOOT_URL="http://127.0.0.1:${BOOT_PORT}"
DECL_URL="http://127.0.0.1:${DECL_PORT}"
MOCK_BASE="http://127.0.0.1:${MOCK_PORT}"

unset VULNFROG_ADMIN_EMAIL VULNFROG_ADMIN_PASSWORD

AIRGAP_PORT="$(alloc_port)" || fail "could not allocate an airgap port"
USED_PORTS="${USED_PORTS} ${AIRGAP_PORT}"
AIRGAP_URL="http://127.0.0.1:${AIRGAP_PORT}"
AIRGAP_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
EXPECTED_VERSION="${VERSION:-0.22.0}"
env VULNFROG_SESSION_SECRET="${AIRGAP_SECRET}" \
    "$CLI_BIN" serve --airgap-mode --listen "127.0.0.1:${AIRGAP_PORT}" --base-url "${AIRGAP_URL}" \
    --db "${WORK_DIR}/airgap.db" --log-dir "${WORK_DIR}/airgap-logs" >"${WORK_DIR}/airgap.log" 2>&1 &
AIRGAP_PID=$!
if ! python3 - "${AIRGAP_URL}" "${EXPECTED_VERSION}" <<'PY'
import json, sys, time, urllib.request

base, expected_version = sys.argv[1], sys.argv[2]
for _ in range(75):
    try:
        with urllib.request.urlopen(base + '/api/v1/health', timeout=2) as response:
            health = json.load(response)
        if health.get('ready') is True and health.get('airgap_mode') is True:
            break
    except OSError:
        pass
    time.sleep(0.2)
else:
    sys.exit('Expected airgap_mode=true and ready=true')
with urllib.request.urlopen(base + '/', timeout=2) as response:
    got = json.load(response).get('version')
    if got != expected_version:
        sys.exit(f'Expected airgap discovery version {expected_version}, got {got!r}')
PY
then
    printf '%s\n' "--- airgap.log ---" >&2
    cat "${WORK_DIR}/airgap.log" >&2 || true
    fail "airgap server verification failed"
fi
if kill -0 "${AIRGAP_PID}" 2>/dev/null; then
    kill "${AIRGAP_PID}" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "${AIRGAP_PID}" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "${AIRGAP_PID}" 2>/dev/null; then
        kill -9 "${AIRGAP_PID}" 2>/dev/null || true
    fi
    wait "${AIRGAP_PID}" 2>/dev/null || true
fi
AIRGAP_PID=""

# --- smoke server runs through `vulnfrog serve` on a real server database --------------------
SMOKE_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" || fail "could not generate smoke session secret"

"$CLI_BIN" bundle keygen --private-key "${WORK_DIR}/smoke-bundle.key" \
    --bundle-pubkey "${WORK_DIR}/smoke-bundle.pub" >/dev/null \
    || fail "vulnfrog bundle keygen failed"
cat >"${WORK_DIR}/smoke-bundle.json" <<'JSON'
{
  "generated_at": "2026-01-01T00:00:00Z",
  "advisories": [
    {
      "id": "CVE-2024-6387",
      "aliases": ["CVE-2024-6387"],
      "summary": "OpenSSH regreSSHion: unauthenticated remote code execution in sshd",
      "severity": "critical",
      "cvss_score": 8.1,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "attack_vector": "network",
      "kev": true,
      "kev_date_added": "2024-07-01",
      "epss_score": 0.41,
      "epss_percentile": 0.97,
      "fixed_versions": ["1:9.6p1-3ubuntu13.3"],
      "affected_packages": [
        {"name": "openssh-server", "ecosystem": "ubuntu", "introduced": "4.4p1", "fixed": "1:9.6p1-3ubuntu13.3"}
      ],
      "source": "offline_bundle"
    },
    {
      "id": "CVE-2024-5535",
      "aliases": ["CVE-2024-5535"],
      "summary": "OpenSSL SSL_select_next_proto buffer overread",
      "severity": "high",
      "cvss_score": 7.5,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
      "attack_vector": "network",
      "epss_score": 0.19,
      "epss_percentile": 0.87,
      "fixed_versions": ["3.0.13-0ubuntu3.2"],
      "affected_packages": [
        {"name": "openssl", "ecosystem": "ubuntu", "introduced": "3.0.0", "fixed": "3.0.13-0ubuntu3.2"}
      ],
      "source": "offline_bundle"
    }
  ],
  "kev_cves": {"CVE-2024-6387": "2024-07-01"},
  "epss_scores": {
    "CVE-2024-6387": {"score": 0.41, "percentile": 0.97},
    "CVE-2024-5535": {"score": 0.19, "percentile": 0.87}
  }
}
JSON
"$CLI_BIN" bundle sign "${WORK_DIR}/smoke-bundle.json" --private-key "${WORK_DIR}/smoke-bundle.key" >/dev/null \
    || fail "vulnfrog bundle sign failed"

cat >"${WORK_DIR}/smoke-server.yaml" <<EOF
server:
  listen_addr: "127.0.0.1:${PORT}"
  base_url: "${BASE_URL}"
  db_path: "${WORK_DIR}/smoke.db"
  session_secret: "${SMOKE_SECRET}"
declarative:
  workspaces:
    - slug: "default"
      name: "Default"
      policy:
        default_triage_prompt: "Investigate {{case_id}} ({{severity}}) via {{resource_uri}}. Before proposing remediation, call get_host_detail for current posture, query_runtime_events for the last 24h of process/network activity, and get_crypto_posture to confirm the affected TLS/SSH surface. Cite concrete evidence and keep the blast radius minimal."
        canary_paths:
          - "/etc/vulnfrog/canary-creds.txt"
          - "/opt/vulnfrog/honeypot"
        fapolicyd_policy: "auto"
        default_alert_severity: "high"
  wakeups:
    - workspace: "ws_default"
      name: "smoke-declarative-wakeup"
      target_type: "agent_webhook"
      enabled: true
      events:
        - "fim_change"
      config:
        url: "https://example.invalid/smoke-wakeup"
EOF

INIT_OUT="$("$CLI_BIN" server init \
    --db "${WORK_DIR}/smoke.db" --base-url "${BASE_URL}" --email "admin@vulnfrog.local" 2>&1)" \
    || { printf '%s\n' "${INIT_OUT}" | grep -Ev 'vfk_|password:' >&2 || true; fail "server init failed"; }
API_KEY="$(printf '%s\n' "${INIT_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
if [ -z "${API_KEY}" ]; then
    fail "server init did not emit an API key"
fi
ADMIN_PASSWORD="$(printf '%s\n' "${INIT_OUT}" | sed -n 's/^  password: //p' | head -n 1 || true)"
if [ -z "${ADMIN_PASSWORD}" ]; then
    fail "server init did not emit a generated admin password"
fi
if [ "${ADMIN_PASSWORD}" = "vulnfrog-demo" ]; then
    fail "server init still uses a removed static password"
fi

env -u VULNFROG_ALLOW_HTTP_BOOTSTRAP VULNFROG_SESSION_SECRET="${SMOKE_SECRET}" \
    VULNFROG_RATE_LIMIT_API_BURST=300 VULNFROG_RATE_LIMIT_API_PER_MINUTE=600 \
    "$CLI_BIN" serve --config "${WORK_DIR}/smoke-server.yaml" --airgap-mode \
    --offline-bundle "${WORK_DIR}/smoke-bundle.json" --bundle-pubkey "${WORK_DIR}/smoke-bundle.pub" \
    --listen "127.0.0.1:${PORT}" --base-url "${BASE_URL}" \
    --db "${WORK_DIR}/smoke.db" --log-dir "${WORK_DIR}/logs" >"${WORK_DIR}/server.log" 2>&1 &
SERVER_PID=$!

ready=0
i=0
while [ "$i" -lt 75 ]; do
    if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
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
    printf '%s\n' "--- server.log ---" >&2
    cat "${WORK_DIR}/server.log" >&2 || true
    fail "server did not become healthy at ${BASE_URL}"
fi

# Seed real hosts, logs, runtime events, and an MCP write over authenticated REST/MCP APIs.
cat >"${WORK_DIR}/seed-smoke.py" <<'PY'
import datetime
import json
import sys
import urllib.error
import urllib.request

base, api_key, expected_version, work_dir = sys.argv[1:5]

def request(method, path, token, payload=None, expect=(200, 201)):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            code = resp.status
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:3000]
        raise SystemExit(f"{method} {path} failed HTTP {exc.code}: {detail}")
    except Exception as exc:
        raise SystemExit(f"{method} {path} failed: {exc}")
    if code not in expect:
        raise SystemExit(f"{method} {path} returned HTTP {code}, want {expect}: {body[:1000]}")
    return json.loads(body) if body.strip() else {}

def mcp_call(tool, arguments):
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    req = urllib.request.Request(base + "/mcp", data=json.dumps(payload).encode("utf-8"), method="POST")
    req.add_header("Authorization", "Bearer " + api_key)
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:3000]
        raise SystemExit(f"MCP tools/call {tool} failed HTTP {exc.code}: {detail}")
    doc = json.loads(body)
    if doc.get("error"):
        raise SystemExit(f"MCP tools/call {tool} error: {doc['error']}")
    result = doc.get("result") or {}
    if result.get("isError"):
        raise SystemExit(f"MCP tools/call {tool} returned tool error: {result}")
    return result

COLLECTORS = [
    "host", "ports", "firewall", "ssh", "docker", "processes", "services", "fim",
    "compliance", "packages", "tls", "container_packages", "stale_libraries",
]

now = datetime.datetime.now(datetime.timezone.utc)
def stamp(days=0):
    return (now + datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

def complete_reports():
    ts = stamp(0)
    return {
        name: {
            "status": "complete",
            "authoritative": True,
            "schema_version": 2,
            "coverage_version": 1,
            "started_at": ts,
            "collected_at": ts,
        }
        for name in COLLECTORS
    }

def sysctls(aslr=2, ip_forward=0):
    return {
        "aslr": aslr,
        "ip_forward": ip_forward,
        "rp_filter": 1,
        "accept_redirects": 0,
        "tcp_syncookies": 1,
        "suid_dumpable": 0,
        "dmesg_restrict": 1,
    }

def enroll_and_snapshot(hostname, enroll_body, facts):
    token_doc = request(
        "POST",
        "/api/v1/enrollment-tokens",
        api_key,
        {"label": "smoke-" + hostname, "ttl_minutes": 15},
        expect=(201,),
    )
    enroll_token = token_doc.get("raw_token") or ""
    if not enroll_token:
        raise SystemExit("enrollment token response missing raw_token")
    body = dict(enroll_body)
    body["hostname"] = hostname
    enroll_doc = request("POST", "/api/v1/ingest/enroll", enroll_token, body)
    host_id = enroll_doc.get("host_id") or ""
    agent_token = enroll_doc.get("agent_token") or ""
    if not host_id or not agent_token:
        raise SystemExit(f"enroll response for {hostname} missing host_id/agent_token")
    snap_doc = request("POST", "/api/v1/ingest/snapshot", agent_token, {"facts": facts})
    return host_id, agent_token, snap_doc

prod_tags = {
    "env": "prod",
    "role": "api",
    "region": "eu-central",
    "owner": "platform-team",
    "tier": "web",
    "compliance": "fedramp_moderate",
}

prod_facts = {
    "host": {
        "hostname": "prod-api-1",
        "os": "linux",
        "distro": "Ubuntu",
        "distro_version": "24.04",
        "kernel": "6.8.0-45-generic",
        "arch": "amd64",
        "uptime_seconds": 86400,
        "ips": ["203.0.113.41", "10.0.1.10"],
        "agent_version": expected_version,
    },
    "ports": [
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 22, "pid": 912, "process": "sshd", "user": "root", "public": True},
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 443, "pid": 1204, "process": "nginx", "user": "www-data", "public": True},
    ],
    "firewall": {"backend": "ufw", "active": False, "default_inbound": "allow", "default_outbound": "allow", "rules": []},
    "ssh": {
        "present": True,
        "port": 22,
        "permit_root_login": "yes",
        "password_authentication": "yes",
        "pubkey_authentication": "yes",
        "permit_empty_passwords": "no",
        "max_auth_tries": 6,
        "x11_forwarding": "no",
        "config_files": ["/etc/ssh/sshd_config"],
    },
    "docker": {
        "available": True,
        "containers": [
            {
                "id": "ctr-prod-web",
                "name": "prod-web",
                "image": "ghcr.io/acme/prod-api:1.0",
                "state": "running",
                "user": "app",
                "running_as_root": False,
                "privileged": False,
                "docker_sock": False,
                "host_network": False,
                "mounts": [],
            }
        ],
    },
    "packages": [
        {"name": "openssh-server", "version": "1:9.6p1-3ubuntu13.2", "arch": "amd64", "ecosystem": "ubuntu", "manager": "apt"},
        {"name": "openssl", "version": "3.0.13-0ubuntu3.1", "arch": "amd64", "ecosystem": "ubuntu", "manager": "apt"},
        {"name": "nginx", "version": "1.24.0-2ubuntu7", "arch": "amd64", "ecosystem": "ubuntu", "manager": "apt"},
        {"name": "curl", "version": "8.5.0-2ubuntu10.2", "arch": "amd64", "ecosystem": "ubuntu", "manager": "apt"},
    ],
    "services": [
        {"unit": "ssh.service", "active_state": "active", "sub_state": "running", "description": "OpenBSD Secure Shell server", "pid": 912, "process": "sshd", "user": "root"},
        {"unit": "nginx.service", "active_state": "active", "sub_state": "running", "description": "A high performance web server", "pid": 1204, "process": "nginx", "user": "www-data"},
    ],
    "processes": [
        {"pid": 912, "ppid": 1, "user": "root", "comm": "sshd", "args": "/usr/sbin/sshd -D"},
        {"pid": 1204, "ppid": 1, "user": "www-data", "comm": "nginx", "args": "nginx: worker process"},
        {"pid": 1205, "ppid": 1, "user": "www-data", "comm": "nginx", "args": "nginx: worker process"},
    ],
    "stale_libraries": [
        {
            "pid": 1204,
            "comm": "nginx",
            "user": "www-data",
            "service": "nginx.service",
            "listening_ports": [443],
            "deleted_libs": [
                "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            ],
        },
        {
            "pid": 1205,
            "comm": "nginx",
            "user": "www-data",
            "service": "nginx.service",
            "listening_ports": [443],
            "deleted_libs": [
                "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            ],
        },
    ],
    "tls_certs": [
        {
            "source": "probe",
            "target": "api.acme-prod.dev:443",
            "subject": "CN=api.acme-prod.dev",
            "issuer": "Let's Encrypt R3",
            "sans": ["api.acme-prod.dev"],
            "not_before": stamp(-85),
            "not_after": stamp(5),
            "days_remaining": 5,
            "self_signed": False,
            "tls_version": "TLS 1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "key_exchange": "X25519MLKEM768",
            "pqc_key_exchange": True,
            "public_key_algo": "ECDSA",
            "public_key_bits": 256,
            "signature_algo": "ECDSA-SHA256",
        },
        {
            "source": "probe",
            "target": "legacy.acme-prod.dev:8443",
            "subject": "CN=legacy.acme-prod.dev",
            "issuer": "CN=legacy-edge-ca",
            "sans": ["legacy.acme-prod.dev"],
            "not_before": stamp(-800),
            "not_after": stamp(200),
            "days_remaining": 200,
            "self_signed": False,
            "tls_version": "TLS 1.1",
            "cipher_suite": "TLS_RSA_WITH_AES_128_CBC_SHA",
            "key_exchange": "X25519",
            "pqc_key_exchange": False,
            "public_key_algo": "RSA",
            "public_key_bits": 1024,
            "signature_algo": "SHA1-RSA",
        },
    ],
    "compliance": {
        "fips_enabled": False,
        "crypto_policy": "DEFAULT",
        "weak_ssh_crypto": ["cipher:aes128-cbc", "mac:hmac-sha1"],
        "ssh_kex_algorithms": ["sntrup761x25519-sha512@openssh.com"],
        "ssh_pqc_kex": True,
        "auditd_active": False,
        "audit_rule_count": 0,
        "mac_framework": "apparmor",
        "mac_mode": "enforcing",
        "sysctls": sysctls(2, 1),
        "pass_max_days": 99999,
        "pass_min_len": 8,
        "time_sync_active": True,
        "time_sync_service": "systemd-timesyncd.service",
        "auto_updates_enabled": False,
        "fapolicyd_mode": "absent",
    },
    "fim": [],
    "runtime_sensor": {
        "enabled": True,
        "active": True,
        "mode": "core_ebpf",
        "kernel_version": "6.8.0-45-generic",
        "btf_available": True,
        "probes_attached": ["sched/sched_process_exec", "syscalls/sys_enter_openat", "syscalls/sys_enter_connect"],
        "events_captured": 42000,
        "events_dropped": 0,
        "updated_at": stamp(0),
    },
    "snapshot_mode": "full",
    "collector_reports": complete_reports(),
}

prod_host_id, prod_agent_token, _ = enroll_and_snapshot(
    "prod-api-1",
    {
        "os": "linux",
        "distro": "Ubuntu",
        "distro_version": "24.04",
        "kernel": "6.8.0-45-generic",
        "arch": "amd64",
        "agent_version": expected_version,
        "ips": ["203.0.113.41", "10.0.1.10"],
        "tags": prod_tags,
    },
    prod_facts,
)

request("PUT", f"/api/v1/hosts/{prod_host_id}/tags", api_key, {"tags": prod_tags})

worker_facts = {
    "host": {
        "hostname": "worker-edge-3",
        "os": "linux",
        "distro": "Debian",
        "distro_version": "12.5",
        "kernel": "6.8.12-amd64",
        "arch": "amd64",
        "uptime_seconds": 907200,
        "ips": ["203.0.113.77", "10.0.3.30"],
        "agent_version": "0.9.0",
    },
    "ports": [
        {"protocol": "tcp", "bind_address": "127.0.0.1", "port": 22, "pid": 688, "process": "sshd", "user": "root", "public": False},
    ],
    "firewall": {"backend": "nftables", "active": True, "default_inbound": "deny", "default_outbound": "allow", "rules": []},
    "ssh": {
        "present": True,
        "port": 22,
        "permit_root_login": "no",
        "password_authentication": "no",
        "pubkey_authentication": "yes",
        "permit_empty_passwords": "no",
        "max_auth_tries": 4,
        "x11_forwarding": "no",
        "config_files": ["/etc/ssh/sshd_config"],
    },
    "docker": {"available": False, "containers": []},
    "packages": [
        {"name": "curl", "version": "8.5.0", "arch": "amd64", "ecosystem": "debian", "manager": "apt"},
    ],
    "services": [
        {"unit": "ssh.service", "active_state": "active", "sub_state": "running", "description": "OpenBSD Secure Shell server", "pid": 688, "process": "sshd", "user": "root"},
    ],
    "processes": [
        {"pid": 688, "ppid": 1, "user": "root", "comm": "sshd", "args": "/usr/sbin/sshd -D"},
        {"pid": 1422, "ppid": 1, "user": "worker", "comm": "worker", "args": "/usr/local/bin/worker --queue=edge"},
    ],
    "compliance": {
        "fips_enabled": False,
        "crypto_policy": "DEFAULT",
        "ssh_kex_algorithms": ["curve25519-sha256"],
        "ssh_pqc_kex": False,
        "auditd_active": True,
        "audit_rule_count": 12,
        "mac_framework": "apparmor",
        "mac_mode": "enforcing",
        "sysctls": sysctls(2, 0),
        "pass_max_days": 90,
        "pass_min_len": 12,
        "time_sync_active": True,
        "time_sync_service": "chronyd.service",
        "auto_updates_enabled": False,
        "fapolicyd_mode": "absent",
    },
    "fim": [],
    "runtime_sensor": {
        "enabled": True,
        "active": True,
        "mode": "core_ebpf",
        "kernel_version": "6.8.12-amd64",
        "btf_available": True,
        "probes_attached": ["sched/sched_process_exec"],
        "events_captured": 19840,
        "events_dropped": 0,
        "updated_at": stamp(0),
    },
    "snapshot_mode": "full",
    "collector_reports": complete_reports(),
}

enroll_and_snapshot(
    "worker-edge-3",
    {
        "os": "linux",
        "distro": "Debian",
        "distro_version": "12.5",
        "kernel": "6.8.12-amd64",
        "arch": "amd64",
        "agent_version": "0.9.0",
        "ips": ["203.0.113.77", "10.0.3.30"],
    },
    worker_facts,
)

db_facts = {
    "host": {
        "hostname": "db-01",
        "os": "linux",
        "distro": "Red Hat Enterprise Linux",
        "distro_version": "9.4",
        "kernel": "5.14.0-427.13.1.el9_4.x86_64",
        "arch": "x86_64",
        "uptime_seconds": 1762800,
        "ips": ["10.20.4.11"],
        "agent_version": expected_version,
    },
    "ports": [
        {"protocol": "tcp", "bind_address": "127.0.0.1", "port": 22, "pid": 811, "process": "sshd", "user": "root", "public": False},
        {"protocol": "tcp", "bind_address": "127.0.0.1", "port": 5432, "pid": 1604, "process": "postgres", "user": "postgres", "public": False},
    ],
    "firewall": {"backend": "firewalld", "active": True, "default_inbound": "deny", "default_outbound": "allow", "rules": []},
    "ssh": {
        "present": True,
        "port": 22,
        "permit_root_login": "no",
        "password_authentication": "no",
        "pubkey_authentication": "yes",
        "permit_empty_passwords": "no",
        "max_auth_tries": 3,
        "x11_forwarding": "no",
        "allow_users": ["dba", "deploy"],
        "config_files": ["/etc/ssh/sshd_config"],
    },
    "docker": {"available": False, "containers": []},
    "packages": [
        {"name": "openssh-server", "version": "9.6p1-1.el9", "arch": "x86_64", "ecosystem": "rhel", "manager": "dnf"},
        {"name": "openssl", "version": "3.5.0-1.el9", "arch": "x86_64", "ecosystem": "rhel", "manager": "dnf"},
        {"name": "postgresql-15", "version": "15.8-1.el9", "arch": "x86_64", "ecosystem": "rhel", "manager": "dnf"},
    ],
    "tls_certs": [
        {
            "source": "probe",
            "target": "db-01:5432",
            "subject": "CN=db-01",
            "issuer": "CN=Vulnfrog Internal CA",
            "sans": ["db-01", "10.20.4.11"],
            "not_before": stamp(-275),
            "not_after": stamp(90),
            "days_remaining": 90,
            "self_signed": False,
            "tls_version": "TLS 1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "key_exchange": "X25519MLKEM768",
            "pqc_key_exchange": True,
            "public_key_algo": "ML-DSA-65",
            "public_key_bits": 0,
            "signature_algo": "ML-DSA-65",
        },
    ],
    "processes": [
        {"pid": 811, "ppid": 1, "user": "root", "comm": "sshd", "args": "/usr/sbin/sshd -D"},
        {"pid": 1604, "ppid": 1, "user": "postgres", "comm": "postgres", "args": "/usr/pgsql-15/bin/postgres -D /var/lib/pgsql/15/data"},
    ],
    "services": [
        {"unit": "sshd.service", "active_state": "active", "sub_state": "running", "description": "OpenSSH server daemon", "pid": 811, "process": "sshd", "user": "root"},
        {"unit": "postgresql-15.service", "active_state": "active", "sub_state": "running", "description": "PostgreSQL 15 database server", "pid": 1604, "process": "postgres", "user": "postgres"},
        {"unit": "auditd.service", "active_state": "active", "sub_state": "running", "description": "Security Auditing Service", "pid": 704, "process": "auditd", "user": "root"},
        {"unit": "fapolicyd.service", "active_state": "active", "sub_state": "running", "description": "File Access Policy Daemon", "pid": 918, "process": "fapolicyd", "user": "root"},
    ],
    "compliance": {
        "fips_enabled": True,
        "crypto_policy": "FIPS",
        "ssh_kex_algorithms": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"],
        "ssh_pqc_kex": True,
        "auditd_active": True,
        "audit_rule_count": 42,
        "audit_max_log_action": "syslog",
        "audit_space_left_action": "email",
        "mac_framework": "selinux",
        "mac_mode": "enforcing",
        "sysctls": sysctls(2, 0),
        "pass_max_days": 60,
        "pass_min_len": 15,
        "time_sync_active": True,
        "time_sync_service": "chronyd.service",
        "auto_updates_enabled": True,
        "auto_updates_service": "dnf-automatic",
        "fapolicyd_mode": "enforcing",
        "fapolicyd_integrity": "sha256",
    },
    "fim": [],
    "runtime_sensor": {
        "enabled": False,
        "active": False,
        "mode": "disabled",
        "kernel_version": "5.14.0-427.13.1.el9_4.x86_64",
        "btf_available": True,
        "probes_attached": [],
        "events_captured": 0,
        "events_dropped": 0,
        "reason": "eBPF runtime sensor disabled by configuration",
        "updated_at": stamp(0),
    },
    "snapshot_mode": "full",
    "collector_reports": complete_reports(),
}

enroll_and_snapshot(
    "db-01",
    {
        "os": "linux",
        "distro": "Red Hat Enterprise Linux",
        "distro_version": "9.4",
        "kernel": "5.14.0-427.13.1.el9_4.x86_64",
        "arch": "x86_64",
        "agent_version": expected_version,
        "ips": ["10.20.4.11"],
    },
    db_facts,
)

request(
    "POST",
    "/api/v1/agent/logs",
    prod_agent_token,
    {
        "events": [
            {
                "source": "auth",
                "category": "ssh_failed",
                "severity": "medium",
                "actor": "root",
                "src_ip": "185.220.101.47",
                "process": "sshd",
                "message": "Failed password for root from 185.220.101.47 port 51000 ssh2",
                "fields": {"auth_method": "password"},
            },
            {
                "source": "auth",
                "category": "ssh_failed",
                "severity": "medium",
                "actor": "admin",
                "src_ip": "185.220.101.47",
                "process": "sshd",
                "message": "Failed password for admin from 185.220.101.47 port 51017 ssh2",
                "fields": {"auth_method": "password"},
            },
            {
                "source": "auth",
                "category": "ssh_accepted",
                "severity": "info",
                "actor": "deploy",
                "src_ip": "10.0.1.5",
                "process": "sshd",
                "message": "Accepted publickey for deploy from 10.0.1.5 port 40222 ssh2",
                "fields": {"auth_method": "publickey"},
            },
            {
                "source": "auth",
                "category": "sudo",
                "severity": "low",
                "actor": "deploy",
                "process": "sudo",
                "message": "deploy : TTY=pts/0 ; PWD=/srv/api ; USER=root ; COMMAND=/usr/bin/systemctl reload nginx",
                "fields": {"target_user": "root", "command": "/usr/bin/systemctl reload nginx"},
            },
        ]
    },
)

request(
    "POST",
    "/api/v1/agent/runtime",
    prod_agent_token,
    {
        "events": [
            {
                "kind": "exec",
                "comm": "worker",
                "exe": "/usr/local/bin/worker",
                "args": "/usr/local/bin/worker --queue=prod --health",
                "pid": 4242,
                "ppid": 1,
                "uid": 1000,
                "severity": "info",
            },
            {
                "kind": "file_open",
                "comm": "cat",
                "exe": "/usr/bin/cat",
                "file_path": "/etc/hostname",
                "pid": 4243,
                "ppid": 4242,
                "uid": 1000,
                "severity": "info",
            },
        ]
    },
)

# A real MCP write ensures the governance audit log carries the mcp transport.
mcp_call("set_host_tags", {"host_id": prod_host_id, "tags": prod_tags})

with open(work_dir + "/prod-api-host-id", "w", encoding="utf-8") as handle:
    handle.write(prod_host_id + "\n")
PY

python3 "${WORK_DIR}/seed-smoke.py" "${BASE_URL}" "${API_KEY}" "${EXPECTED_VERSION}" "${WORK_DIR}" \
    2>"${WORK_DIR}/seed-smoke.err" || {
    cat "${WORK_DIR}/seed-smoke.err" >&2 || true
    printf '%s\n' "--- server.log ---" >&2
    tail -n 80 "${WORK_DIR}/server.log" >&2 || true
    fail "seeding smoke hosts over REST/MCP failed"
}
PROD_API_HOST_ID="$(cat "${WORK_DIR}/prod-api-host-id" 2>/dev/null || true)"
[ -n "${PROD_API_HOST_ID}" ] || fail "seeding did not record the prod-api-1 host ID"


export XDG_CONFIG_HOME="${WORK_DIR}/xdg"
export NO_COLOR=1

CLI_VERSION_JSON="$("$CLI_BIN" version --json 2>&1)" || fail "vulnfrog version --json failed"
printf '%s\n' "${CLI_VERSION_JSON}" > "${WORK_DIR}/cli-version.json"
EXPECT_FIPS="$(python3 - "${WORK_DIR}/cli-version.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for key in ("fips_build", "fips_enabled", "fips_enforced"):
    assert isinstance(d.get(key), bool), (key, d)
assert isinstance(d.get("fips_module_version"), str) and d["fips_module_version"], d
print("true" if d["fips_build"] else "false")
PY
)" || fail "vulnfrog version --json invalid"

ROOT_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/root.json" -w '%{http_code}' "${BASE_URL}/")" \
    || fail "GET / request failed"
[ "${ROOT_CODE}" = "200" ] || fail "GET / returned HTTP ${ROOT_CODE}"
ROOT_VERSION="$(python3 - "${WORK_DIR}/root.json" "${WORK_DIR}/cli-version.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
v = json.load(open(sys.argv[2], encoding="utf-8"))
assert d.get("name") == "vulnfrog-server", d
assert d.get("mode") == "headless", d
for key in ("fips_build", "fips_enabled", "fips_enforced", "fips_module_version"):
    assert type(d.get(key)) is type(v.get(key)) and d.get(key) == v.get(key), (key, d, v)
endpoints = d.get("endpoints") or {}
for key in ("health", "ready", "api", "mcp", "install", "oauth"):
    assert key in endpoints, (key, endpoints)
retention = d.get("log_retention_days")
assert isinstance(retention, int) and not isinstance(retention, bool) and retention == 30, retention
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
python3 - "${WORK_DIR}/health.json" "${WORK_DIR}/cli-version.json" <<'PY' || fail "health JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
v = json.load(open(sys.argv[2], encoding="utf-8"))
assert d.get("mode") == "headless", d
assert "demo_mode" not in d, d
assert d.get("airgap_mode") is True, d
assert d.get("offline_bundle_verified") is True, d
for key in ("fips_build", "fips_enabled", "fips_enforced", "fips_module_version"):
    assert type(d.get(key)) is type(v.get(key)) and d.get(key) == v.get(key), (key, d, v)
assert d.get("ready") is True, d
assert d.get("evidence_level") in ("high", "degraded", "low", "insufficient"), d
assert isinstance(d.get("advisory_status"), str) and d["advisory_status"].strip(), d
for key in ("outbox_pending", "outbox_dead_letter", "analysis_pending", "analysis_failed"):
    assert type(d.get(key)) is int and d[key] >= 0, (key, d)
retention = d.get("log_retention_days")
assert isinstance(retention, int) and not isinstance(retention, bool), (retention, d)
assert retention == 30, retention
assert d.get("tls_mode") == "off", d
PY

READY_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/ready.json" -w '%{http_code}' "${BASE_URL}/api/v1/ready")" \
    || fail "GET /api/v1/ready request failed"
[ "$READY_CODE" = "200" ] || fail "GET /api/v1/ready returned HTTP $READY_CODE"
python3 - "$WORK_DIR/ready.json" "${WORK_DIR}/cli-version.json" <<'PY' || fail "readiness JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
v = json.load(open(sys.argv[2], encoding="utf-8"))
assert d.get("ready") is True and d.get("status") == "ready", d
for key in ("fips_build", "fips_enabled", "fips_enforced", "fips_module_version"):
    assert type(d.get(key)) is type(v.get(key)) and d.get(key) == v.get(key), (key, d, v)
PY

# --- v0.12.0 ACME without domains fails closed at startup -----------------------------------
TLS_BAD_LOG="${WORK_DIR}/tls-bad.log"
if VULNFROG_TLS_MODE=acme VULNFROG_SESSION_SECRET=0123456789abcdef0123456789abcdef \
    "$CLI_BIN" serve --db "${WORK_DIR}/tls-bad.db" >"${TLS_BAD_LOG}" 2>&1; then
    fail "serve accepted acme TLS without VULNFROG_TLS_DOMAINS"
fi
grep -Eqi 'domain|tls' "${TLS_BAD_LOG}" \
    || { cat "${TLS_BAD_LOG}" >&2 || true; fail "serve acme-without-domains failure does not explain the TLS/domain requirement"; }

# --- v0.10.3 OIDC SSO is advertised and stays disabled by default -------------------------
AUTH_STATUS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/auth-status.json" -w '%{http_code}' \
    "${BASE_URL}/api/v1/auth/status")" || fail "GET /api/v1/auth/status request failed"
[ "${AUTH_STATUS_CODE}" = "200" ] || fail "GET /api/v1/auth/status returned HTTP ${AUTH_STATUS_CODE}"
python3 - "${WORK_DIR}/auth-status.json" <<'PY' || fail "auth status JSON does not report OIDC disabled"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("oidc_enabled") is False, d
PY

OIDC_LOGIN_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/oidc-login.json" -w '%{http_code}' \
    "${BASE_URL}/auth/oidc/login")" || fail "GET /auth/oidc/login request failed"
[ "${OIDC_LOGIN_CODE}" = "404" ] || fail "GET /auth/oidc/login returned HTTP ${OIDC_LOGIN_CODE}, want 404 when OIDC is disabled"

CLI_VERSION_OUT="$("$CLI_BIN" version 2>&1)" || fail "vulnfrog version failed"
printf '%s\n' "${CLI_VERSION_OUT}" | grep -q "fips=${EXPECT_FIPS}" || fail "vulnfrog version does not report fips=${EXPECT_FIPS}"
printf '%s\n' "${CLI_VERSION_OUT}" | grep -q "fips_enabled=" || fail "vulnfrog version does not report fips_enabled"
printf '%s\n' "${CLI_VERSION_OUT}" | grep -q "fips_enforced=" || fail "vulnfrog version does not report fips_enforced"
printf '%s\n' "${CLI_VERSION_OUT}" | grep -q "fips_module_version=" || fail "vulnfrog version does not report fips_module_version"
CLI_VERSION="$(printf '%s\n' "${CLI_VERSION_OUT}" | awk 'NR==1{print $2}')"
[ "${CLI_VERSION}" = "${EXPECTED_VERSION}" ] || fail "vulnfrog version ${CLI_VERSION} != expected ${EXPECTED_VERSION}"
[ "${CLI_VERSION}" = "${ROOT_VERSION}" ] || fail "vulnfrog version ${CLI_VERSION} != server discovery version ${ROOT_VERSION}"
SERVER_VERSION_OUT="$("$CLI_BIN" server version 2>&1)" || fail "vulnfrog server version failed"
SERVER_VERSION="$(printf '%s\n' "${SERVER_VERSION_OUT}" | awk 'NR==1{print $2}')"
[ "${SERVER_VERSION}" = "${ROOT_VERSION}" ] || fail "vulnfrog server version ${SERVER_VERSION} != server discovery version ${ROOT_VERSION}"
AGENT_VERSION_OUT="$("$AGENT_BIN" version 2>&1)" || fail "vulnfrog-agent version failed"
AGENT_VERSION="$(printf '%s\n' "${AGENT_VERSION_OUT}" | awk 'NR==1{print $2}')"
[ "${AGENT_VERSION}" = "${ROOT_VERSION}" ] || fail "vulnfrog-agent version ${AGENT_VERSION} != server discovery version ${ROOT_VERSION}"

"$CLI_BIN" login --url "${BASE_URL}" --key "${API_KEY}" >/dev/null || fail "vulnfrog login failed"
CONFIG_FILE="${XDG_CONFIG_HOME}/vulnfrog/config.yaml"
[ -f "${CONFIG_FILE}" ] || fail "login did not write ${CONFIG_FILE}"
PERM="$(python3 -c 'import os,sys; print("%o" % (os.stat(sys.argv[1]).st_mode & 0o777))' "${CONFIG_FILE}")" \
    || fail "could not stat ${CONFIG_FILE}"
[ "${PERM}" = "600" ] || fail "config permissions are ${PERM:-unknown}, want 600"

unset VULNFROG_URL VULNFROG_SERVER_URL VULNFROG_API_KEY

"$CLI_BIN" status >/dev/null || fail "vulnfrog status failed"
"$CLI_BIN" status --json >/dev/null || fail "vulnfrog status --json failed"
"$CLI_BIN" hosts >/dev/null || fail "vulnfrog hosts failed"
"$CLI_BIN" hosts --filter public >/dev/null || fail "vulnfrog hosts --filter public failed"
"$CLI_BIN" host prod-api-1 >/dev/null || fail "vulnfrog host prod-api-1 failed"
"$CLI_BIN" topology >/dev/null || fail "vulnfrog topology failed"

# --- v0.10.2 CLI host tagging + repeatable AND tag filters ----------------------------------
"$CLI_BIN" host tag prod-api-1 smoke_tier=gold smoke_flag >/dev/null || fail "vulnfrog host tag failed"
HOST_TAG_TEXT="$("$CLI_BIN" host prod-api-1 2>&1)" || fail "vulnfrog host prod-api-1 failed after tagging"
printf '%s\n' "${HOST_TAG_TEXT}" | grep -q 'smoke_tier' || fail "host detail missing the smoke_tier tag"
printf '%s\n' "${HOST_TAG_TEXT}" | grep -q 'gold' || fail "host detail missing the smoke_tier value"
printf '%s\n' "${HOST_TAG_TEXT}" | grep -q 'smoke_flag' || fail "host detail missing the smoke_flag tag"

"$CLI_BIN" hosts --tag smoke_tier=gold --json >"${WORK_DIR}/hosts-tag.json" \
    || fail "vulnfrog hosts --tag smoke_tier=gold failed"
python3 - "${WORK_DIR}/hosts-tag.json" <<'PY' || fail "hosts --tag smoke_tier=gold JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("count") == 1, d.get("count")
hosts = d.get("hosts") or []
assert len(hosts) == 1, hosts
host = hosts[0]
assert (host.get("hostname") or (host.get("host") or {}).get("hostname")) == "prod-api-1", host
tags = host.get("tags") or (host.get("host") or {}).get("tags") or {}
assert tags.get("smoke_tier") == "gold", tags
PY

"$CLI_BIN" hosts --tag smoke_tier=gold --tag smoke_flag --json >"${WORK_DIR}/hosts-tag-and.json" \
    || fail "vulnfrog hosts with repeated --tag failed"
python3 - "${WORK_DIR}/hosts-tag-and.json" <<'PY' || fail "hosts repeated --tag AND filter invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("count") == 1, d.get("count")
hosts = d.get("hosts") or []
names = {(h.get("hostname") or (h.get("host") or {}).get("hostname")) for h in hosts if isinstance(h, dict)}
assert names == {"prod-api-1"}, names
PY

"$CLI_BIN" findings --tag smoke_tier=gold --json >"${WORK_DIR}/findings-tag.json" \
    || fail "vulnfrog findings --tag smoke_tier=gold failed"
python3 - "${WORK_DIR}/findings-tag.json" "${PROD_API_HOST_ID}" <<'PY' || fail "findings --tag filter returned foreign hosts"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
items = d.get("findings") if isinstance(d, dict) else d
assert items, "no findings matched the host tag"
assert all(f.get("host_id") == sys.argv[2] for f in items), sorted({f.get("host_id") for f in items})
PY

"$CLI_BIN" compliance --tag smoke_tier=gold --json >"${WORK_DIR}/compliance-tag.json" \
    || fail "vulnfrog compliance --tag smoke_tier=gold failed"
python3 - "${WORK_DIR}/compliance-tag.json" <<'PY' || fail "compliance --tag JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d, "compliance --tag returned an empty document"
PY

"$CLI_BIN" crypto --tag smoke_tier=gold --json >"${WORK_DIR}/crypto-tag.json" \
    || fail "vulnfrog crypto --tag smoke_tier=gold failed"
python3 - "${WORK_DIR}/crypto-tag.json" <<'PY' || fail "crypto --tag filter returned foreign hosts"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
hosts = d.get("hosts") or []
assert hosts, "crypto --tag returned no hosts"
names = {h.get("hostname") for h in hosts if isinstance(h, dict)}
assert names == {"prod-api-1"}, names
PY

"$CLI_BIN" host untag prod-api-1 smoke_tier smoke_flag >/dev/null || fail "vulnfrog host untag failed"
HOST_TAG_TEXT="$("$CLI_BIN" host prod-api-1 2>&1)" || fail "vulnfrog host prod-api-1 failed after untagging"
if printf '%s\n' "${HOST_TAG_TEXT}" | grep -q 'smoke_tier'; then
    fail "host detail still shows the smoke_tier tag after untag"
fi

# --- v0.10.0 version drift visibility (worker-edge-3 runs an older agent) --------------------
STATUS_TEXT="$("$CLI_BIN" status 2>&1)" || fail "vulnfrog status failed (version drift check)"
[[ "$STATUS_TEXT" == *"Evidence Confidence"* ]] || fail "status missing Evidence Confidence"
printf '%s\n' "${STATUS_TEXT}" | grep -q 'Version Drift' \
    || fail "vulnfrog status does not surface version drift"
printf '%s\n' "${STATUS_TEXT}" | grep -q 'worker-edge-3' \
    || fail "vulnfrog status drift summary omits worker-edge-3"
STATUS_TEXT="${STATUS_TEXT}" python3 - <<'PY' || fail "vulnfrog status ordering or next-step checks failed"
import os
text = os.environ["STATUS_TEXT"]
posture = text.find("Posture:")
server = text.find("Server:")
assert posture >= 0, "status missing Posture:"
assert server >= 0, "status missing Server:"
assert posture < server, f"Posture: at {posture} is not before Server: at {server}"
assert "run 'vulnfrog doctor' for diagnostics" in text, "status missing doctor diagnostics hint"
drift_line = next((line for line in text.splitlines() if "Version Drift" in line), "")
assert "vulnfrog-agent upgrade" in drift_line and "enroll ssh --upgrade" not in drift_line, f"drift line should recommend binary-only upgrade: {drift_line!r}"
PY
"$CLI_BIN" status --json >"${WORK_DIR}/status.json" || fail "vulnfrog status --json failed (version drift check)"
python3 - "${WORK_DIR}/status.json" <<'PY' || fail "status --json version drift payload invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
drift = d.get("version_drift") or {}
assert drift.get("server_version"), drift
assert drift.get("drifted_count", 0) >= 1, drift
names = {h.get("hostname") for h in (drift.get("hosts") or []) if isinstance(h, dict)}
assert "worker-edge-3" in names, names
PY

HOSTS_TEXT="$("$CLI_BIN" hosts 2>&1)" || fail "vulnfrog hosts failed (version drift check)"
printf '%s\n' "${HOSTS_TEXT}" | grep -q 'AGENT' \
    || fail "vulnfrog hosts table is missing the AGENT column"
printf '%s\n' "${HOSTS_TEXT}" | grep -Fq '[DRIFT]' \
    || fail "vulnfrog hosts table does not mark drifted agents with [DRIFT]"
"$CLI_BIN" hosts --filter drift --json >"${WORK_DIR}/hosts-drift.json" \
    || fail "vulnfrog hosts --filter drift --json failed"
python3 - "${WORK_DIR}/hosts-drift.json" <<'PY' || fail "hosts --filter drift JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("count", 0) >= 1, d
hosts = d.get("hosts") or []
assert hosts, d
assert all(h.get("version_drift") is True for h in hosts), hosts
assert any((h.get("host") or {}).get("hostname") == "worker-edge-3" for h in hosts), hosts
PY

# --- v0.10.0 universal tiered rate limiting: headers + CSRF simple-request guard -------------
HEALTH_RL_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -D "${WORK_DIR}/health.headers" \
    -o /dev/null -w '%{http_code}' "${BASE_URL}/api/v1/health")" \
    || fail "GET /api/v1/health (rate limit headers) failed"
[ "${HEALTH_RL_CODE}" = "200" ] || fail "GET /api/v1/health returned HTTP ${HEALTH_RL_CODE} during rate limit header check"
grep -Eiq '^x-ratelimit-limit:[[:space:]]*[0-9]+' "${WORK_DIR}/health.headers" \
    || fail "health response is missing X-RateLimit-Limit"
grep -Eiq '^x-ratelimit-remaining:[[:space:]]*[0-9]+' "${WORK_DIR}/health.headers" \
    || fail "health response is missing X-RateLimit-Remaining"

CSRF_RL_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/auth-csrf.json" -w '%{http_code}' \
    -X POST -H "Content-Type: text/plain" \
    -d '{"email":"rl@smoke.test","password":"wrong"}' \
    "${BASE_URL}/api/v1/auth/login")" || fail "POST /api/v1/auth/login (text/plain) failed"
[ "${CSRF_RL_CODE}" = "415" ] || fail "POST /api/v1/auth/login with text/plain returned HTTP ${CSRF_RL_CODE}, want 415"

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
"$CLI_BIN" enroll pending >/dev/null || fail "vulnfrog enroll pending failed"

# --- v0.10.2 `enroll command` prints a zero-secret pairing install command -----------------
ENROLL_CMD_OUT="$("$CLI_BIN" enroll command --enable-logs --enable-ebpf \
    --canary-path /etc/vulnfrog/canary.txt --tag env=prod 2>&1)" || fail "vulnfrog enroll command failed"
for needle in '/install.sh' '--pair' '--enable-logs' '--enable-ebpf' '--canary-path' '--tag'; do
    printf '%s\n' "${ENROLL_CMD_OUT}" | grep -Fq -- "${needle}" \
        || fail "enroll command output missing ${needle}"
done

ENROLL_TOKEN_CMD_OUT="$("$CLI_BIN" enroll command --token --label smoke-tok --ttl 1h --tag env=prod 2>&1)" \
    || fail "vulnfrog enroll command --token failed"
printf '%s\n' "${ENROLL_TOKEN_CMD_OUT}" | grep -Fq 'VULNFROG_ENROLL_TOKEN=' \
    || fail "enroll command --token output missing VULNFROG_ENROLL_TOKEN="
if printf '%s\n' "${ENROLL_TOKEN_CMD_OUT}" | grep -Fq -- '--pair'; then
    fail "enroll command --token output must not contain --pair"
fi

# --- v0.20.0 offline local scan brief and JSON --------------------------------------------
if [ "$(uname -s)" = "Linux" ]; then
    "$CLI_BIN" scan --offline --json >"${WORK_DIR}/scan-local.json" 2>"${WORK_DIR}/scan-local.err" \
        || { cat "${WORK_DIR}/scan-local.err" >&2 || true; fail "vulnfrog scan --offline --json failed on Linux"; }
    python3 - "${WORK_DIR}/scan-local.json" <<'PY' || fail "vulnfrog scan --offline --json output invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert isinstance(d, dict), type(d)
hostname = d.get("hostname")
assert isinstance(hostname, str) and hostname.strip(), hostname
score = d.get("posture_score")
assert isinstance(score, int) and not isinstance(score, bool) and 0 <= score <= 100, score
assert d.get("mode") == "local", d.get("mode")
assert d.get("offline") is True, d.get("offline")
assert isinstance(d.get("top_risks"), list), d.get("top_risks")
PY
    "$CLI_BIN" scan --offline >"${WORK_DIR}/scan-local.txt" 2>"${WORK_DIR}/scan-local.err" \
        || { cat "${WORK_DIR}/scan-local.err" >&2 || true; fail "vulnfrog scan --offline failed on Linux"; }
    grep -Fq 'Vulnfrog Security Brief:' "${WORK_DIR}/scan-local.txt" \
        || fail "scan --offline text brief missing Vulnfrog Security Brief header"
    grep -Fq 'Posture:' "${WORK_DIR}/scan-local.txt" \
        || fail "scan --offline text brief missing Posture:"
else
    SCAN_LOCAL_CODE=0
    "$CLI_BIN" scan --offline >"${WORK_DIR}/scan-local.txt" 2>"${WORK_DIR}/scan-local.err" || SCAN_LOCAL_CODE=$?
    [ "${SCAN_LOCAL_CODE}" -eq 2 ] \
        || fail "vulnfrog scan --offline on $(uname -s) exited ${SCAN_LOCAL_CODE}, want 2"
    grep -Fq 'local scan targets Linux servers' "${WORK_DIR}/scan-local.err" \
        || fail "scan --offline non-Linux output missing local scan targets diagnostic: $(cat "${WORK_DIR}/scan-local.err")"
    grep -Fq 'vulnfrog scan user@your-server' "${WORK_DIR}/scan-local.err" \
        || fail "scan --offline non-Linux output missing SSH scan guidance"
fi

# --- v0.20.0 `enroll ssh --dry-run` loopback guard and HTTPS plan -------------------------
ENROLL_LOOPBACK_CODE=0
"$CLI_BIN" enroll ssh ops@example.test --dry-run --json >"${WORK_DIR}/enroll-ssh-loopback.out" 2>"${WORK_DIR}/enroll-ssh-loopback.err" \
    || ENROLL_LOOPBACK_CODE=$?
[ "${ENROLL_LOOPBACK_CODE}" -eq 2 ] \
    || fail "enroll ssh --dry-run loopback guard exited ${ENROLL_LOOPBACK_CODE}, want 2"
grep -qi 'loopback' "${WORK_DIR}/enroll-ssh-loopback.err" \
    || fail "enroll ssh loopback rejection missing loopback diagnostic: $(cat "${WORK_DIR}/enroll-ssh-loopback.err")"
"$CLI_BIN" enroll ssh --url "https://vf.example.test" ops@example.test --dry-run --json >"${WORK_DIR}/enroll-ssh-dryrun.json" \
    || fail "vulnfrog enroll ssh --dry-run --json failed"
python3 - "${WORK_DIR}/enroll-ssh-dryrun.json" <<'PY' || fail "enroll ssh dry-run JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("dry_run") is True, d
assert d.get("server_url") == "https://vf.example.test", d
hosts = d.get("hosts") or []
assert len(hosts) == 1, hosts
assert hosts[0].get("target") == "ops@example.test", hosts[0]
assert hosts[0].get("state") == "planned", hosts[0]
PY

# --- v0.7.0 MCP client configuration: OAuth default + api-key fallback -----------------------
for client in claude codex opencode antigravity pi t3-code; do
    OAUTH_CFG="$("$CLI_BIN" mcp-config --client "${client}" --auth oauth 2>&1)" \
        || fail "vulnfrog mcp-config --client ${client} --auth oauth failed"
    if [ "${client}" = "t3-code" ]; then
        OAUTH_CFG_JSON="${OAUTH_CFG}" python3 - <<'PY' \
            || fail "mcp-config t3-code oauth output does not use the stdio bridge"
import json, os
text = os.environ["OAUTH_CFG_JSON"]
d = json.loads(text[text.index("{"):])
server = d.get("server") or {}
assert os.path.basename(server.get("command", "")) == "vulnfrog", server
assert "mcp" in (server.get("args") or []), server
PY
        if printf '%s\n' "${OAUTH_CFG}" | grep -qi 'authorization'; then
            fail "mcp-config ${client} --auth oauth leaked an Authorization header"
        fi
        if printf '%s\n' "${OAUTH_CFG}" | grep -Fq -- "${API_KEY}"; then
            fail "mcp-config ${client} --auth oauth leaked the API key secret"
        fi
        if printf '%s\n' "${OAUTH_CFG}" | grep -Fq 'YOUR_API_KEY' || printf '%s\n' "${OAUTH_CFG}" | grep -Fq 'vfk_'; then
            fail "mcp-config ${client} --auth oauth printed an API key placeholder/secret"
        fi

        T3_HTTP_CFG="$("$CLI_BIN" mcp-config --client t3-code --auth oauth --transport http 2>&1)" \
            || fail "vulnfrog mcp-config --client t3-code --auth oauth --transport http failed"
        printf '%s\n' "${T3_HTTP_CFG}" | grep -q '/mcp' \
            || fail "mcp-config t3-code --transport http output missing /mcp endpoint"
        if printf '%s\n' "${T3_HTTP_CFG}" | grep -qi 'authorization'; then
            fail "mcp-config t3-code --transport http leaked an Authorization header"
        fi
        if printf '%s\n' "${T3_HTTP_CFG}" | grep -Fq -- "${API_KEY}"; then
            fail "mcp-config t3-code --transport http leaked the API key secret"
        fi
        if printf '%s\n' "${T3_HTTP_CFG}" | grep -Fq 'YOUR_API_KEY' || printf '%s\n' "${T3_HTTP_CFG}" | grep -Fq 'vfk_'; then
            fail "mcp-config t3-code --transport http printed an API key placeholder/secret"
        fi

        T3_WRITE_OUT="$("$CLI_BIN" mcp-config --client t3-code --write 2>&1)" \
            || fail "vulnfrog mcp-config --client t3-code --write exited non-zero"
        printf '%s\n' "${T3_WRITE_OUT}" | grep -q 't3_mcp_server_update' \
            || fail "mcp-config t3-code --write missing t3_mcp_server_update guidance"
        T3_WRITE_OUT="${T3_WRITE_OUT}" python3 - <<'PY' \
            || fail "mcp-config t3-code --write JSON payload invalid"
import json, os
text = os.environ["T3_WRITE_OUT"]
payload = json.loads(text[text.index("{"):])
assert payload.get("name") == "vulnfrog", payload
server = payload.get("server") or {}
assert os.path.basename(server.get("command", "")) == "vulnfrog", payload
PY
    else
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
    fi

    APIKEY_CFG="$("$CLI_BIN" mcp-config --client "${client}" --auth api-key 2>&1)" \
        || fail "vulnfrog mcp-config --client ${client} --auth api-key failed"
    case "${client}" in
        claude|codex|t3-code)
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

# --- v0.12.0 native `vulnfrog mcp` stdio bridge ----------------------------------------------
MCP_STDIO_OUT="${WORK_DIR}/mcp-stdio.out"
MCP_STDIO_ERR="${WORK_DIR}/mcp-stdio.err"
if ! printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"0.12.0"}}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
    | "$CLI_BIN" mcp --url "${BASE_URL}" --key "${API_KEY}" >"${MCP_STDIO_OUT}" 2>"${MCP_STDIO_ERR}"; then
    cat "${MCP_STDIO_ERR}" >&2 || true
    fail "vulnfrog mcp stdio bridge failed"
fi
python3 - "${MCP_STDIO_OUT}" <<'PY' || fail "vulnfrog mcp stdio bridge output invalid"
import json, sys
lines = [line for line in open(sys.argv[1], encoding="utf-8").read().splitlines() if line.strip()]
assert len(lines) == 2, f"expected exactly 2 stdout lines, got {len(lines)}: {lines!r}"
first = json.loads(lines[0])
second = json.loads(lines[1])
assert first.get("jsonrpc") == "2.0" and first.get("id") == 1, first
assert "result" in first and "error" not in first, first
assert second.get("jsonrpc") == "2.0" and second.get("id") == 2, second
tools = (second.get("result") or {}).get("tools") or []
assert len(tools) == 38, f"tools/list returned {len(tools)} tools, want 38"
PY

# --- v0.10.2 `mcp-config --write`: back up, preserve unrelated entries, never leak a secret ---
cat >"${WORK_DIR}/mcp-test.json" <<'JSON'
{"mcpServers":{"other":{"serverUrl":"https://other.example/mcp"}}}
JSON
"$CLI_BIN" mcp-config --client antigravity --auth oauth --write --path "${WORK_DIR}/mcp-test.json" >/dev/null \
    || fail "vulnfrog mcp-config --write (json) failed"
[ -f "${WORK_DIR}/mcp-test.json.bak" ] || fail "mcp-config --write did not create a JSON backup"
python3 - "${WORK_DIR}/mcp-test.json" "${API_KEY}" <<'PY' || fail "mcp-config --write JSON merge invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
servers = d.get("mcpServers") or {}
assert "other" in servers, sorted(servers)
assert "vulnfrog" in servers, sorted(servers)
assert servers["other"].get("serverUrl") == "https://other.example/mcp", servers["other"]
raw = open(sys.argv[1], encoding="utf-8").read()
secret = sys.argv[2]
assert secret and secret not in raw, "mcp-config --write leaked the API key"
assert "vfk_" not in raw, "mcp-config --write wrote an API key placeholder/secret"
PY

printf '[mcp_servers.other]\nurl = "https://other.example/mcp"\n' >"${WORK_DIR}/codex-test.toml"
"$CLI_BIN" mcp-config --client codex --auth oauth --write --path "${WORK_DIR}/codex-test.toml" >/dev/null \
    || fail "vulnfrog mcp-config --write (toml) failed"
[ -f "${WORK_DIR}/codex-test.toml.bak" ] || fail "mcp-config --write did not create a TOML backup"
grep -Fq '[mcp_servers.other]' "${WORK_DIR}/codex-test.toml" || fail "mcp-config --write dropped mcp_servers.other"
grep -Fq '[mcp_servers.vulnfrog]' "${WORK_DIR}/codex-test.toml" || fail "mcp-config --write did not add mcp_servers.vulnfrog"
if grep -Fq -- "${API_KEY}" "${WORK_DIR}/codex-test.toml"; then
    fail "mcp-config --write TOML leaked the API key"
fi

# --- v0.10.2 shell completion ----------------------------------------------------------------
for shell in bash zsh fish; do
    COMPLETION_OUT="$("$CLI_BIN" completion "${shell}" 2>&1)" || fail "vulnfrog completion ${shell} failed"
    [ -n "${COMPLETION_OUT}" ] || fail "vulnfrog completion ${shell} produced no output"
    printf '%s\n' "${COMPLETION_OUT}" | grep -q 'doctor' || fail "completion ${shell} does not mention doctor"
    printf '%s\n' "${COMPLETION_OUT}" | grep -q 'server' || fail "completion ${shell} does not mention server"
    printf '%s\n' "${COMPLETION_OUT}" | grep -qE "(^|[[:space:]'])mcp([[:space:]:']|$)" || fail "completion ${shell} does not mention mcp"
done

# --- v0.10.2 installer dry-run (no network, prints the release asset URL) --------------------
INSTALLER_OUT="$("$ROOT/scripts/install.sh" --dry-run 2>&1)" || fail "scripts/install.sh --dry-run failed"
printf '%s\n' "${INSTALLER_OUT}" | grep -q 'vulnfrog-' || fail "install.sh --dry-run did not print a vulnfrog- asset URL"

UPGRADE_HELP="$("$CLI_BIN" upgrade --help 2>&1)" || fail "vulnfrog upgrade --help failed"
for flag in version verify-signature dry-run; do
    grep -Eq -- "-${flag}([ =]|$)" <<< "$UPGRADE_HELP" || fail "vulnfrog upgrade --help missing -${flag}"
done

UNINSTALL_OUT="$("$ROOT/scripts/install.sh" --uninstall --dry-run 2>&1)" || fail "scripts/install.sh --uninstall --dry-run failed"
grep -q '/vulnfrog$' <<< "$UNINSTALL_OUT" || fail "uninstall dry-run did not print the vulnfrog path"

"$CLI_BIN" report --out "${WORK_DIR}/report.html" >/dev/null || fail "vulnfrog report failed"
python3 - "${WORK_DIR}/report.html" <<'PY' || fail "HTML report invalid"
import re, sys
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
assert html.strip(), "empty report"
assert "Evidence Confidence" in html, "missing Evidence Confidence"
assert "hosts observed" in html, "missing rendered Evidence Confidence coverage card"
assert "<!DOCTYPE html>" in html, "missing doctype"
assert "Vulnfrog" in html, "missing Vulnfrog branding"
assert "PQC" in html, "missing fleet CBOM/PQC readiness"
assert "KEX ready" in html, "missing split KEX readiness"
assert "Signatures ready" in html, "missing split signature readiness"
assert "Libraries ready" in html, "missing split library readiness"
assert re.search(r'fapolicyd', html, re.I), "missing fapolicyd compliance status"
assert "platform-team" in html or "owner=platform-team" in html, "missing host tags"
assert not re.search(r'<script[^>]+src=["\']https?://', html, re.I), "external script reference"
assert not re.search(r'<link[^>]+href=["\']https?://', html, re.I), "external stylesheet reference"
PY

# --- v0.10.2 `doctor` and secret-redacted `doctor --bundle` ---------------------------------
"$CLI_BIN" doctor >/dev/null || fail "vulnfrog doctor failed against the server"
DOCTOR_JSON="$("$CLI_BIN" doctor --json 2>&1)" || fail "vulnfrog doctor --json failed against the server"
DOCTOR_JSON="${DOCTOR_JSON}" python3 - <<'PY' || fail "doctor JSON does not report 5 checks including the MCP endpoint"
import json, os
d = json.loads(os.environ["DOCTOR_JSON"])
checks = d.get("checks") or []
assert len(checks) == 5, [c.get("name") for c in checks]
names = " ".join(c.get("name", "") for c in checks)
assert "MCP" in names or "/mcp" in names, names
assert all(c.get("status") != "fail" for c in checks), checks
PY
"$CLI_BIN" doctor --bundle >"${WORK_DIR}/doctor-bundle.txt" 2>&1 || fail "vulnfrog doctor --bundle failed"
grep -Eiq 'zero[- ]telemetry|no telemetry|telemetry: *(none|off|disabled)' "${WORK_DIR}/doctor-bundle.txt" \
    || fail "doctor --bundle missing the zero-telemetry notice"
grep -Eiq '(log_)?retention:[[:space:]]*[0-9]+' "${WORK_DIR}/doctor-bundle.txt" \
    || fail "doctor --bundle missing a clean log retention line"
if grep -Fq -- "${API_KEY}" "${WORK_DIR}/doctor-bundle.txt"; then
    fail "doctor --bundle leaked the API key"
fi

# --- v0.9.0 fleet CBOM / PQC readiness -----------------------------------------------
"$CLI_BIN" crypto >/dev/null || fail "vulnfrog crypto failed"
"$CLI_BIN" crypto --json >"${WORK_DIR}/crypto.json" || fail "vulnfrog crypto --json failed"
python3 - "${WORK_DIR}/crypto.json" <<'PY' || fail "crypto posture JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for key in ("pqc_readiness_pct", "tls_endpoints_total", "tls_pqc_enabled", "tls_legacy_count",
            "weak_cert_count", "ssh_pqc_hosts", "ssh_total_hosts", "tls_version_counts", "hosts", "endpoints"):
    assert key in d, (key, sorted(d))
assert d["pqc_readiness_pct"] > 0, d["pqc_readiness_pct"]
assert d["tls_pqc_enabled"] >= 1, d["tls_pqc_enabled"]
assert d["tls_legacy_count"] >= 1, d["tls_legacy_count"]
assert d["weak_cert_count"] >= 1, d["weak_cert_count"]
assert d["ssh_pqc_hosts"] >= 1, d["ssh_pqc_hosts"]
assert isinstance(d["endpoints"], list) and d["endpoints"], d["endpoints"]
for dim in ("kex_ready", "signature_ready", "library_ready"):
    metric = d.get(dim)
    assert isinstance(metric, dict), (dim, metric)
    for field in ("ready", "assessed", "unknown"):
        assert isinstance(metric.get(field), int), (dim, field, metric)
    assert "pct" in metric, (dim, metric)
assert d["kex_ready"]["ready"] >= 1, d["kex_ready"]
assert d["kex_ready"]["assessed"] >= 2, d["kex_ready"]
PY

# --- v0.9.0 workspace policy: default triage prompt + canary paths -------------------
"$CLI_BIN" policy get >/dev/null || fail "vulnfrog policy get failed"
"$CLI_BIN" policy get --json >"${WORK_DIR}/policy-before.json" || fail "vulnfrog policy get --json failed"
python3 - "${WORK_DIR}/policy-before.json" <<'PY' || fail "server policy is missing the seeded triage prompt/canary paths"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
policy = d.get("policy") or {}
assert (policy.get("default_triage_prompt") or "").strip(), policy
assert policy.get("canary_paths"), policy
PY

"$CLI_BIN" policy set \
    --default-triage-prompt "SMOKE_TRIAGE_DEFAULT case={{case_id}} uri={{resource_uri}}" \
    --canary-paths "/etc/vulnfrog/canary-creds.txt,/tmp/smoke-canary.txt" \
    --json >"${WORK_DIR}/policy-set.json" || fail "vulnfrog policy set failed"
"$CLI_BIN" policy get --json >"${WORK_DIR}/policy-after.json" || fail "vulnfrog policy get --json failed after update"
python3 - "${WORK_DIR}/policy-after.json" <<'PY' || fail "policy update did not round-trip"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
policy = d.get("policy") or {}
assert policy.get("default_triage_prompt") == "SMOKE_TRIAGE_DEFAULT case={{case_id}} uri={{resource_uri}}", policy
assert policy.get("canary_paths") == ["/etc/vulnfrog/canary-creds.txt", "/tmp/smoke-canary.txt"], policy.get("canary_paths")
PY

# --- v0.10.1 fapolicyd policy round-trip ---------------------------------------------
"$CLI_BIN" policy get --json >"${WORK_DIR}/policy-fap-before.json" || fail "vulnfrog policy get --json failed (fapolicyd)"
python3 - "${WORK_DIR}/policy-fap-before.json" <<'PY' || fail "initial fapolicyd policy is not auto"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
policy = d.get("policy") or {}
assert policy.get("fapolicyd_policy") == "auto", policy
PY

"$CLI_BIN" policy set --fapolicyd-policy required --json >"${WORK_DIR}/policy-fap-req.json" \
    || fail "vulnfrog policy set --fapolicyd-policy required failed"
python3 - "${WORK_DIR}/policy-fap-req.json" <<'PY' || fail "fapolicyd policy did not update to required"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
policy = d.get("policy") or {}
assert policy.get("fapolicyd_policy") == "required", policy
PY

"$CLI_BIN" policy set --fapolicyd-policy auto --json >"${WORK_DIR}/policy-fap-auto.json" \
    || fail "vulnfrog policy set --fapolicyd-policy auto failed"
python3 - "${WORK_DIR}/policy-fap-auto.json" <<'PY' || fail "fapolicyd policy did not restore to auto"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
policy = d.get("policy") or {}
assert policy.get("fapolicyd_policy") == "auto", policy
PY

# --- v0.11.0 default alert severity round-trip, attack paths, & advisory refresh -------
"$CLI_BIN" policy set --alert-severity critical --json >"${WORK_DIR}/policy-sev-crit.json" \
    || fail "vulnfrog policy set --alert-severity critical failed"
python3 - "${WORK_DIR}/policy-sev-crit.json" <<'PY' || fail "default_alert_severity did not update to critical"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
policy = d.get("policy") or {}
assert policy.get("default_alert_severity") == "critical", policy
PY

"$CLI_BIN" policy set --alert-severity high --json >"${WORK_DIR}/policy-sev-high.json" \
    || fail "vulnfrog policy set --alert-severity high failed"
python3 - "${WORK_DIR}/policy-sev-high.json" <<'PY' || fail "default_alert_severity did not restore to high"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
policy = d.get("policy") or {}
assert policy.get("default_alert_severity") == "high", policy
PY

PATHS_TEXT="$("$CLI_BIN" paths 2>&1)" || fail "vulnfrog paths failed"
printf '%s\n' "${PATHS_TEXT}" | grep -Eq 'Chain:[[:space:]]+External/Network -> ' \
    || fail "vulnfrog paths human output does not print a forward chain starting at External/Network"
"$CLI_BIN" paths --json >"${WORK_DIR}/attack-paths.json" || fail "vulnfrog paths --json failed"
python3 - "${WORK_DIR}/attack-paths.json" <<'PY' || fail "vulnfrog paths --json payload invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
paths = d.get("paths") or []
assert d.get("total_paths", 0) >= 1 and len(paths) >= 1, d
hosts = {p.get("hostname") for p in paths}
assert "prod-api-1" in hosts, hosts
assert "db-01" not in hosts, f"db-01 should stay clean with 0 paths, got {hosts}"
kinds = {p.get("kind") for p in paths}
assert "stale_library_chain" in kinds, kinds
PY

"$CLI_BIN" paths explain prod-api-1 >/dev/null || fail "vulnfrog paths explain prod-api-1 failed"
"$CLI_BIN" paths explain prod-api-1 --json >"${WORK_DIR}/paths-explain.json" \
    || fail "vulnfrog paths explain prod-api-1 --json failed"
python3 - "${WORK_DIR}/paths-explain.json" <<'PY' || fail "vulnfrog paths explain prod-api-1 JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("hostname") == "prod-api-1", d
assert len(d.get("attack_paths") or []) >= 1, d
assert len(d.get("nodes") or []) >= 2, d
assert len(d.get("edges") or []) >= 1, d
PY

"$CLI_BIN" advisories refresh --json >"${WORK_DIR}/advisories-refresh.json" \
    || fail "vulnfrog advisories refresh --json failed"
python3 - "${WORK_DIR}/advisories-refresh.json" <<'PY' || fail "vulnfrog advisories refresh JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("hosts_evaluated", 0) >= 1, d
assert d.get("offline_bundle_used") is True, d
assert d.get("packages_queried", 0) > 0, d
assert not d.get("skipped_reason"), d
assert d.get("refreshed_at"), d
PY

# --- v0.9.0 governance audit log (human + MCP + declarative sources) ------------------
"$CLI_BIN" audit >/dev/null || fail "vulnfrog audit failed"
"$CLI_BIN" audit --action policy.update --limit 50 --json >"${WORK_DIR}/audit-policy.json" \
    || fail "vulnfrog audit --action policy.update failed"
python3 - "${WORK_DIR}/audit-policy.json" <<'PY' || fail "policy.update audit event invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
events = d.get("events") or []
assert events, "no policy.update audit events"
for ev in events:
    assert ev.get("source") == "audit", ev
    assert ev.get("category") == "policy.update", ev
matches = [e for e in events
           if (e.get("fields") or {}).get("transport") == "rest"
           and (e.get("fields") or {}).get("outcome") == "success"]
assert matches, events
PY
"$CLI_BIN" audit --limit 500 --json >"${WORK_DIR}/audit-all.json" || fail "vulnfrog audit --json failed"
python3 - "${WORK_DIR}/audit-all.json" <<'PY' || fail "seeded audit events missing"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
events = d.get("events") or []
assert events, "audit log is empty"
assert all(e.get("source") == "audit" for e in events), events
categories = {e.get("category") for e in events}
for want in ("policy.update", "finding.suppress", "wakeup.upsert"):
    assert want in categories, (want, sorted(categories))
transports = {(e.get("fields") or {}).get("transport") for e in events}
for want in ("rest", "mcp", "declarative"):
    assert want in transports, (want, sorted(t for t in transports if t))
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
assert ((result.get("capabilities") or {}).get("prompts")) is not None, result.get("capabilities")
PY

mcp_post '{"jsonrpc":"2.0","id":140,"method":"tools/call","params":{"name":"query_security_logs","arguments":{"limit":1}}}' \
    "${WORK_DIR}/mcp-logs.json" "tools/call query_security_logs"
python3 - "$CLI_BIN" "${WORK_DIR}/mcp-logs.json" <<'PY' || fail "log search metadata or cursor pagination invalid"
import json, subprocess, sys

def page(command, *args):
    data = json.loads(subprocess.check_output([sys.argv[1], command, "--limit", "1", *args, "--json"]))
    return data["events"] if command == "runtime" else data

def check(data):
    for key in ("returned_count", "matched_count", "scanned_count"):
        assert type(data.get(key)) is int and data[key] >= 0, (key, data)
    for key in ("truncated", "partial"):
        assert type(data.get(key)) is bool, (key, data)
    assert data["returned_count"] == len(data.get("events") or []) <= 1, data
    assert data["matched_count"] >= data["returned_count"], data

result = json.load(open(sys.argv[2], encoding="utf-8"))["result"]
assert not result.get("isError"), result
check(json.loads(result["content"][0]["text"]))
check(page("audit"))
check(page("runtime"))
first = page("logs")
check(first)
assert first["matched_count"] > 1, "smoke test needs at least two security logs"
assert first["truncated"] and first.get("next_cursor"), first
second = page("logs", "--cursor", first["next_cursor"])
check(second)
assert first["returned_count"] == second["returned_count"] == 1, (first, second)
assert first["events"][0]["id"] != second["events"][0]["id"], (first, second)
warning = subprocess.run([sys.argv[1], "logs", "--limit", "1"], capture_output=True, text=True, check=True).stderr
assert "WARNING:" in warning and "truncated=true" in warning, warning
PY

mcp_post '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' "${WORK_DIR}/mcp-tools.json" "tools/list"
python3 - "${WORK_DIR}/mcp-tools.json" <<'PY' || fail "MCP tools/list invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
tools = (d.get("result") or {}).get("tools")
assert tools is not None, "missing result.tools"
assert len(tools) == 38, f"expected 38 tools, got {len(tools)}"
names = {t.get("name") for t in tools}
for want in (
    "list_workspaces", "list_roles", "list_members",
    "list_pending_pairings", "approve_pairing", "reject_pairing",
    "list_wakeups", "upsert_wakeup", "delete_wakeup", "test_wakeup",
    "get_crypto_posture", "query_audit_log", "verify_audit_log",
    "set_host_tags", "get_fleet_overview", "get_agent_install_command",
    "get_attack_paths", "explain_host_risk",
):
    assert want in names, f"missing tool {want}: {sorted(names)}"
PY

curl -fsS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer $API_KEY" \
    "$BASE_URL/api/v1/overview" -o "$WORK_DIR/overview.json" || fail "GET /api/v1/overview failed"
mcp_post '{"jsonrpc":"2.0","id":150,"method":"tools/call","params":{"name":"get_fleet_overview","arguments":{}}}' \
    "$WORK_DIR/mcp-overview.json" "tools/call get_fleet_overview"
python3 - "$WORK_DIR/overview.json" "$WORK_DIR/mcp-overview.json" <<'PY' || fail "REST/MCP fleet overview mismatch"
import json, sys
rest, rpc = [json.load(open(path, encoding="utf-8")) for path in sys.argv[1:]]
result = rpc["result"]
assert not result.get("isError"), result
mcp = json.loads(result["content"][0]["text"])
assert "demo_mode" not in rest and "demo_mode" not in mcp
for key in ("host_count", "posture_score", "evidence_confidence"):
    assert rest[key] == mcp[key], (key, rest[key], mcp[key])
confidence = rest["evidence_confidence"]
assert confidence["level"] in ("high", "degraded", "low", "insufficient"), confidence
assert 0 <= confidence["observed_hosts"] <= confidence["total_hosts"] == rest["host_count"], confidence
assert confidence["advisory_status"], confidence
PY

mcp_post '{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"get_attack_paths","arguments":{}}}' \
    "${WORK_DIR}/mcp-attack-paths.json" "tools/call get_attack_paths"
python3 - "${WORK_DIR}/mcp-attack-paths.json" <<'PY' || fail "MCP tools/call get_attack_paths invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d["error"]
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert payload.get("total_paths", 0) >= 1, payload
PY

mcp_post '{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"explain_host_risk","arguments":{"host_id":"prod-api-1"}}}' \
    "${WORK_DIR}/mcp-explain-risk.json" "tools/call explain_host_risk"
python3 - "${WORK_DIR}/mcp-explain-risk.json" <<'PY' || fail "MCP tools/call explain_host_risk invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d["error"]
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert payload.get("hostname") == "prod-api-1", payload
assert len(payload.get("attack_paths") or []) >= 1, payload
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

mcp_post '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_crypto_posture","arguments":{}}}' \
    "${WORK_DIR}/mcp-crypto.json" "tools/call get_crypto_posture"
python3 - "${WORK_DIR}/mcp-crypto.json" <<'PY' || fail "MCP tools/call get_crypto_posture invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d["error"]
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
for key in ("pqc_readiness_pct", "tls_pqc_enabled", "ssh_pqc_hosts", "endpoints",
            "kex_ready", "signature_ready", "library_ready"):
    assert key in payload, (key, sorted(payload))
assert payload["pqc_readiness_pct"] > 0, payload["pqc_readiness_pct"]
for dim in ("kex_ready", "signature_ready", "library_ready"):
    metric = payload.get(dim)
    assert isinstance(metric, dict), (dim, metric)
    for field in ("ready", "assessed", "unknown", "pct"):
        assert field in metric, (dim, field, metric)
    for field in ("ready", "assessed", "unknown"):
        assert isinstance(metric[field], int), (dim, field, metric)
PY

mcp_post '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"query_audit_log","arguments":{"action":"policy.update","limit":50}}}' \
    "${WORK_DIR}/mcp-audit.json" "tools/call query_audit_log"
python3 - "${WORK_DIR}/mcp-audit.json" <<'PY' || fail "MCP tools/call query_audit_log invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d["error"]
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert "events" in payload and "total" in payload, sorted(payload)
assert payload["events"], "no audit events returned"
assert all(e.get("source") == "audit" for e in payload["events"]), payload["events"]
PY

# --- v0.18.0 governance audit hash chain verification ----------------------------------------
curl -fsS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer $API_KEY" \
    "$BASE_URL/api/v1/audit/verify" -o "${WORK_DIR}/audit-verify.json" \
    || fail "GET /api/v1/audit/verify failed"
python3 - "${WORK_DIR}/audit-verify.json" <<'PY' || fail "GET /api/v1/audit/verify invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("status") == "valid", d
assert d.get("valid") is True, d
assert d.get("verified_count", 0) >= 1, d
checkpoint = d.get("checkpoint") or {}
assert checkpoint.get("head_hash"), checkpoint
PY

"$CLI_BIN" audit verify --json >"${WORK_DIR}/audit-verify-cli.json" \
    || fail "vulnfrog audit verify --json failed"
AUDIT_CHECKPOINT="$(python3 - "${WORK_DIR}/audit-verify-cli.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("valid") is True, d
cp = d.get("checkpoint") or {}
head_hash = cp.get("head_hash") or ""
assert cp.get("seq", 0) >= 1 and head_hash, cp
print(f"{cp.get('workspace_id')}:{cp['seq']}:{head_hash}")
PY
)" || fail "vulnfrog audit verify --json output invalid"

"$CLI_BIN" audit verify --checkpoint "${AUDIT_CHECKPOINT}" --json >"${WORK_DIR}/audit-verify-checkpoint.json" \
    || fail "vulnfrog audit verify --checkpoint failed"
python3 - "${WORK_DIR}/audit-verify-checkpoint.json" <<'PY' || fail "vulnfrog audit verify --checkpoint invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("valid") is True, d
assert d.get("checkpoint_verified") is True, d
PY

mcp_post '{"jsonrpc":"2.0","id":151,"method":"tools/call","params":{"name":"verify_audit_log","arguments":{}}}' \
    "${WORK_DIR}/mcp-audit-verify.json" "tools/call verify_audit_log"
python3 - "${WORK_DIR}/mcp-audit-verify.json" "${WORK_DIR}/audit-verify-cli.json" <<'PY' || fail "MCP tools/call verify_audit_log invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d["error"]
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert payload.get("valid") is True, payload
cli = json.load(open(sys.argv[2], encoding="utf-8"))
assert payload.get("checkpoint") == cli.get("checkpoint"), (payload.get("checkpoint"), cli.get("checkpoint"))
PY

# --- v0.10.2 MCP onboarding prompts ---------------------------------------------------------
mcp_post '{"jsonrpc":"2.0","id":6,"method":"prompts/list"}' "${WORK_DIR}/mcp-prompts.json" "prompts/list"
python3 - "${WORK_DIR}/mcp-prompts.json" <<'PY' || fail "MCP prompts/list invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
result = d.get("result") or {}
prompts = result.get("prompts")
assert prompts is not None, sorted(result)
names = {p.get("name") for p in prompts if isinstance(p, dict)}
for want in ("onboard_workspace", "add_server", "setup_alerts_and_wakeups", "triage_fleet"):
    assert want in names, f"missing prompt {want}: {sorted(names)}"
PY

mcp_post '{"jsonrpc":"2.0","id":7,"method":"prompts/get","params":{"name":"onboard_workspace","arguments":{}}}' \
    "${WORK_DIR}/mcp-prompt-onboard.json" "prompts/get onboard_workspace"
python3 - "${WORK_DIR}/mcp-prompt-onboard.json" <<'PY' || fail "MCP prompts/get onboard_workspace invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
messages = result.get("messages") or []
assert messages, result
text = " ".join(
    (m.get("content") or {}).get("text", "") if isinstance(m.get("content"), dict) else str(m.get("content") or "")
    for m in messages
)
assert text.strip(), "empty onboard_workspace prompt text"
for want in ("Operator Workstation", "Server", "Remote Linux"):
    assert want in text, (want, text[:2000])
PY

mcp_post '{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"add_server","arguments":{"hostname":"app-01","tags":"env=prod,role=web"}}}' \
    "${WORK_DIR}/mcp-prompt-add-server.json" "prompts/get add_server"
python3 - "${WORK_DIR}/mcp-prompt-add-server.json" <<'PY' || fail "MCP prompts/get add_server invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
messages = result.get("messages") or []
assert messages, result
text = " ".join(
    (m.get("content") or {}).get("text", "") if isinstance(m.get("content"), dict) else str(m.get("content") or "")
    for m in messages
)
assert text.strip(), "empty add_server prompt text"
PY

# --- v0.10.2 MCP install command generation -------------------------------------------------
mcp_post '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_agent_install_command","arguments":{"enable_logs":true,"enable_ebpf":true,"canary_paths":["/etc/vulnfrog/canary.txt"],"tags":{"env":"prod","tier":"edge"}}}}' \
    "${WORK_DIR}/mcp-install-command.json" "tools/call get_agent_install_command"
python3 - "${WORK_DIR}/mcp-install-command.json" <<'PY' || fail "MCP get_agent_install_command invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert payload.get("mode") == "pair", payload
command = payload.get("install_command") or ""
assert command.strip(), payload
for needle in ("--pair", "--enable-logs", "--enable-ebpf", "--canary-path", "--tag"):
    assert needle in command, (needle, command)
PY

# --- v0.10.2 MCP host tags: set, replace, and tag-scoped fleet reads ------------------------
mcp_post "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"set_host_tags\",\"arguments\":{\"host_id\":\"${PROD_API_HOST_ID}\",\"tags\":{\"owner\":\"smoke-team\",\"pci\":\"\"}}}}" \
    "${WORK_DIR}/mcp-set-tags.json" "tools/call set_host_tags"
python3 - "${WORK_DIR}/mcp-set-tags.json" <<'PY' || fail "MCP set_host_tags invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert isinstance(payload, dict) and payload, payload
PY

mcp_post '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_fleet_overview","arguments":{"tags":{"owner":"smoke-team"}}}}' \
    "${WORK_DIR}/mcp-fleet-overview.json" "tools/call get_fleet_overview"
python3 - "${WORK_DIR}/mcp-fleet-overview.json" <<'PY' || fail "MCP get_fleet_overview tag filter invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert payload.get("host_count") == 1, payload
hosts = payload.get("hosts") or []
assert len(hosts) == 1, hosts
host = hosts[0]
name = host.get("hostname") or (host.get("host") or {}).get("hostname")
assert name == "prod-api-1", host
PY

mcp_post '{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"list_hosts","arguments":{"tags":{"pci":""}}}}' \
    "${WORK_DIR}/mcp-tag-hosts.json" "tools/call list_hosts (key-only tag)"
python3 - "${WORK_DIR}/mcp-tag-hosts.json" <<'PY' || fail "MCP list_hosts key-only tag filter invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
payload = json.loads(content[0]["text"])
names = {(h.get("hostname") or (h.get("host") or {}).get("hostname")) for h in (payload.get("hosts") or []) if isinstance(h, dict)}
assert names == {"prod-api-1"}, names
PY

mcp_post '{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"list_findings","arguments":{"tags":{"owner":"smoke-team"}}}}' \
    "${WORK_DIR}/mcp-tag-findings.json" "tools/call list_findings (tag filter)"
python3 - "${WORK_DIR}/mcp-tag-findings.json" "${PROD_API_HOST_ID}" <<'PY' || fail "MCP list_findings tag filter invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
payload = json.loads(content[0]["text"])
findings = payload.get("findings") or []
assert findings, "no findings matched owner=smoke-team"
assert all(f.get("host_id") == sys.argv[2] for f in findings), sorted({f.get("host_id") for f in findings})
PY

mcp_post '{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"get_crypto_posture","arguments":{"tags":{"owner":"smoke-team"}}}}' \
    "${WORK_DIR}/mcp-tag-crypto.json" "tools/call get_crypto_posture (tag filter)"
python3 - "${WORK_DIR}/mcp-tag-crypto.json" <<'PY' || fail "MCP get_crypto_posture tag filter invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
payload = json.loads(content[0]["text"])
hosts = payload.get("hosts") or []
assert hosts, "crypto posture returned no hosts"
names = {h.get("hostname") for h in hosts if isinstance(h, dict)}
assert names == {"prod-api-1"}, names
PY

# --- v0.13.0 security hardening: closed HTTP bootstrap, short HMAC secrets, RBAC projection ----
HARDEN_STATUS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/hardening-status.json" -w '%{http_code}' \
    "${BASE_URL}/api/v1/auth/status")" || fail "GET /api/v1/auth/status (hardening) failed"
[ "${HARDEN_STATUS_CODE}" = "200" ] || fail "GET /api/v1/auth/status (hardening) returned HTTP ${HARDEN_STATUS_CODE}"
python3 - "${WORK_DIR}/hardening-status.json" <<'PY' || fail "auth status does not report closed-by-default HTTP bootstrap"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("initialized") is True, d
assert d.get("http_bootstrap_enabled") is False, d
PY

SETUP_DENIED_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/setup-denied.json" -w '%{http_code}' \
    -X POST -H "Content-Type: application/json" \
    -d '{"email":"attacker@example.com","password":"s3cret-value"}' \
    "${BASE_URL}/api/v1/auth/setup")" || fail "POST /api/v1/auth/setup (hardening) failed"
[ "${SETUP_DENIED_CODE}" = "403" ] || fail "POST /api/v1/auth/setup returned HTTP ${SETUP_DENIED_CODE}, want 403"
grep -Fq 'vulnfrog server init' "${WORK_DIR}/setup-denied.json" \
    || fail "closed HTTP bootstrap error does not point to 'vulnfrog server init'"

ALERT_SHORT_SECRET_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/short-alert-secret.json" -w '%{http_code}' \
    -X POST -H "Authorization: Bearer ${API_KEY}" -H "Content-Type: application/json" \
    -d '{"name":"smoke-short-secret","type":"webhook","enabled":true,"config":{"secret":"short"}}' \
    "${BASE_URL}/api/v1/alert-channels")" || fail "POST /api/v1/alert-channels (short secret) failed"
[ "${ALERT_SHORT_SECRET_CODE}" = "400" ] || fail "POST /api/v1/alert-channels accepted a short secret (HTTP ${ALERT_SHORT_SECRET_CODE})"

WAKEUP_SHORT_SECRET_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/short-wakeup-secret.json" -w '%{http_code}' \
    -X POST -H "Authorization: Bearer ${API_KEY}" -H "Content-Type: application/json" \
    -d '{"name":"smoke-short-secret","target_type":"agent_webhook","config":{"url":"https://example.com/hook","secret":"short"}}' \
    "${BASE_URL}/api/v1/wakeups")" || fail "POST /api/v1/wakeups (short secret) failed"
[ "${WAKEUP_SHORT_SECRET_CODE}" = "400" ] || fail "POST /api/v1/wakeups accepted a short secret (HTTP ${WAKEUP_SHORT_SECRET_CODE})"

SHORT_SECRET_LOG="${WORK_DIR}/short-secret-log.txt"
env VULNFROG_SESSION_SECRET=too-short \
    "$CLI_BIN" serve --db "${WORK_DIR}/short-secret.db" >"${SHORT_SECRET_LOG}" 2>&1 &
SHORT_SECRET_PID=$!
short_exited=0
short_rc=0
for _ in $(seq 1 50); do
    if ! kill -0 "${SHORT_SECRET_PID}" 2>/dev/null; then
        wait "${SHORT_SECRET_PID}" || short_rc=$?
        short_exited=1
        break
    fi
    sleep 0.1
done
if [ "${short_exited}" -ne 1 ]; then
    kill "${SHORT_SECRET_PID}" 2>/dev/null || true
    wait "${SHORT_SECRET_PID}" 2>/dev/null || true
    fail "serve did not exit promptly with a 9-byte session_secret"
fi
[ "${short_rc}" -ne 0 ] || fail "serve exited 0 with a 9-byte session_secret"
grep -Eqi '16 bytes|128 bits' "${SHORT_SECRET_LOG}" \
    || { cat "${SHORT_SECRET_LOG}" >&2 || true; fail "short session_secret startup failure does not mention 16 bytes / 128 bits"; }

UPG_INSECURE_LOG="${WORK_DIR}/upgrade-insecure.log"
if "$AGENT_BIN" upgrade --insecure --download-url "https://updates.example.com" --target "${WORK_DIR}/unused-agent" >"${UPG_INSECURE_LOG}" 2>&1; then
    fail "vulnfrog-agent upgrade --insecure succeeded without --sha256"
fi
grep -Fq -- '--sha256' "${UPG_INSECURE_LOG}" \
    || { cat "${UPG_INSECURE_LOG}" >&2 || true; fail "upgrade --insecure rejection does not require --sha256"; }

HOST_ID="$(curl -sS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer ${API_KEY}" \
    "${BASE_URL}/api/v1/hosts" | python3 -c 'import json,sys; d=json.load(sys.stdin); h=d.get("hosts") or []; print(h[0].get("id","") if h else "")' 2>/dev/null || true)"
[ -n "${HOST_ID}" ] || fail "could not determine a host ID for RBAC projection checks"

RBAC_KEY_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/rbac-key.json" -w '%{http_code}' \
    -X POST -H "Authorization: Bearer ${API_KEY}" -H "Content-Type: application/json" \
    -d '{"name":"smoke-hosts-read","scopes":["hosts:read"]}' \
    "${BASE_URL}/api/v1/api-keys")" || fail "POST /api/v1/api-keys (hosts:read) failed"
[ "${RBAC_KEY_CODE}" = "201" ] || fail "POST /api/v1/api-keys returned HTTP ${RBAC_KEY_CODE}, want 201"
read -r RBAC_KEY RBAC_KEY_ID <<<"$(python3 - "${WORK_DIR}/rbac-key.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("raw_key", ""), (d.get("api_key") or {}).get("id", ""))
PY
)" || fail "could not read hosts:read key response"
[ -n "${RBAC_KEY}" ] && [ -n "${RBAC_KEY_ID}" ] || fail "hosts:read key response missing raw_key/id"

RBAC_HOST_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/rbac-host.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${RBAC_KEY}" "${BASE_URL}/api/v1/hosts/${HOST_ID}")" \
    || fail "GET /api/v1/hosts/{id} with hosts:read key failed"
[ "${RBAC_HOST_CODE}" = "200" ] || fail "hosts:read key GET /api/v1/hosts/{id} returned HTTP ${RBAC_HOST_CODE}, want 200"
python3 - "${WORK_DIR}/rbac-host.json" <<'PY' || fail "REST host detail leaked sections beyond hosts:read"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "host" in d, d.keys()
forbidden = {"findings", "drift", "attack_surface", "latest_snapshot", "previous_snapshot"}
present = forbidden & set(d)
assert not present, f"hosts:read REST projection leaked {sorted(present)}"
PY

RBAC_MCP_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/rbac-mcp-host.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${RBAC_KEY}" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"get_host_detail\",\"arguments\":{\"host_id\":\"${HOST_ID}\"}}}" \
    "${BASE_URL}/mcp")" || fail "MCP get_host_detail with hosts:read key failed"
[ "${RBAC_MCP_CODE}" = "200" ] || fail "MCP get_host_detail with hosts:read key returned HTTP ${RBAC_MCP_CODE}, want 200"
python3 - "${WORK_DIR}/rbac-mcp-host.json" <<'PY' || fail "MCP get_host_detail leaked sections beyond hosts:read"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "error" not in d, d.get("error")
result = d.get("result") or {}
assert not result.get("isError"), result
content = result.get("content") or []
assert content, "empty tool content"
payload = json.loads(content[0]["text"])
assert "host" in payload, payload.keys()
forbidden = {"findings", "drift", "attack_surface", "latest_snapshot", "previous_snapshot"}
present = forbidden & set(payload)
assert not present, f"hosts:read MCP projection leaked {sorted(present)}"
PY

RBAC_DELETE_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/rbac-key-delete.json" -w '%{http_code}' \
    -X DELETE -H "Authorization: Bearer ${API_KEY}" "${BASE_URL}/api/v1/api-keys/${RBAC_KEY_ID}")" \
    || fail "DELETE /api/v1/api-keys/{id} failed"
[ "${RBAC_DELETE_CODE}" = "200" ] || fail "DELETE /api/v1/api-keys/{id} returned HTTP ${RBAC_DELETE_CODE}"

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
    -D "${WORK_DIR}/oauth-authorize-get.headers" \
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
    --data-urlencode "password=${ADMIN_PASSWORD}" \
    --data-urlencode "workspace_id=")" || fail "POST /oauth/authorize failed"
[ "${AUTH_POST_CODE}" = "302" ] || fail "POST /oauth/authorize returned HTTP ${AUTH_POST_CODE}, want 302"
for headers in "${WORK_DIR}/oauth-authorize-get.headers" "${WORK_DIR}/oauth-authorize-post.headers"; do
    grep -Eqi "^content-security-policy:.*form-action 'self' http://127.0.0.1:43210" "${headers}" \
        || fail "authorize response missing CSP form-action in ${headers}"
done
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

# --- v0.8.0 bootstrap server: `vulnfrog server ...` + `vulnfrog serve` ----------------------
INIT_OUT="$("$CLI_BIN" server init --db "${WORK_DIR}/bootstrap.db" --base-url "https://server.example.test" --email "ops@example.test" 2>&1)" || fail "server init failed"
BOOT_KEY="$(printf '%s\n' "${INIT_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${BOOT_KEY}" ] || fail "server init did not print a vfk_ key"
BOOT_ADMIN_PASSWORD="$(printf '%s\n' "${INIT_OUT}" | sed -n 's/^  password: //p' | head -n 1 || true)"
[ -n "${BOOT_ADMIN_PASSWORD}" ] || fail "server init did not print the generated admin password"

READ_KEY_OUT="$("$CLI_BIN" server key create --db "${WORK_DIR}/bootstrap.db" --name "ci-read" --scopes "read" 2>&1)" || fail "server key create failed"
READ_KEY="$(printf '%s\n' "${READ_KEY_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${READ_KEY}" ] || fail "server key create did not print a vfk_ key"

WS_CREATE_OUT="$("$CLI_BIN" server workspace create --db "${WORK_DIR}/bootstrap.db" --name "Staging" --slug "staging" 2>&1)" \
    || fail "server workspace create failed"
printf '%s\n' "${WS_CREATE_OUT}" | grep -q 'ws_staging' || fail "workspace create did not report ws_staging"
WS_LIST_OUT="$("$CLI_BIN" server workspace list --db "${WORK_DIR}/bootstrap.db" 2>&1)" || fail "server workspace list failed"
printf '%s\n' "${WS_LIST_OUT}" | grep -q 'ws_staging' || fail "workspace list missing ws_staging"
printf '%s\n' "${WS_LIST_OUT}" | grep -q 'Staging' || fail "workspace list missing Staging workspace"
printf '%s\n' "${WS_LIST_OUT}" | grep -q 'ws_default' || fail "workspace list missing ws_default"

STAGE_KEY_OUT="$("$CLI_BIN" server key create --db "${WORK_DIR}/bootstrap.db" --workspace "Staging" \
    --name "staging-read" --scopes "hosts:read" 2>&1)" || fail "server key create (Staging) failed"
STAGE_KEY="$(printf '%s\n' "${STAGE_KEY_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${STAGE_KEY}" ] || fail "server key create (Staging) did not print a vfk_ key"
printf '%s\n' "${STAGE_KEY_OUT}" | grep -q 'workspace: ws_staging' || fail "staging key was not scoped to ws_staging"
printf '%s\n' "${STAGE_KEY_OUT}" | grep -q 'hosts:read' || fail "staging key missing hosts:read scope"

# Empty workspace for the v0.13.0 evidence-integrity checks below.
EMPTY_WS_OUT="$("$CLI_BIN" server workspace create --db "${WORK_DIR}/bootstrap.db" \
    --name "Evidence Empty" --slug "evidence-empty" 2>&1)" || fail "empty evidence workspace create failed"
printf '%s\n' "${EMPTY_WS_OUT}" | grep -q 'ws_evidence-empty' || fail "empty workspace create did not report ws_evidence-empty"
EMPTY_KEY_OUT="$("$CLI_BIN" server key create --db "${WORK_DIR}/bootstrap.db" --workspace "Evidence Empty" \
    --name "evidence-empty" --scopes "read,write" 2>&1)" || fail "empty workspace key create failed"
EMPTY_KEY="$(printf '%s\n' "${EMPTY_KEY_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${EMPTY_KEY}" ] || fail "empty workspace key create did not print a vfk_ key"
printf '%s\n' "${EMPTY_KEY_OUT}" | grep -q 'workspace: ws_evidence-empty' || fail "empty workspace key was not scoped to ws_evidence-empty"

# A server must fail fast when VULNFROG_SESSION_SECRET is unset.
if NOSECRET_OUT="$(env -u VULNFROG_SESSION_SECRET "$CLI_BIN" serve \
    --listen "127.0.0.1:${BOOT_PORT}" --base-url "${BOOT_URL}" \
    --db "${WORK_DIR}/bootstrap-nosecret.db" --log-dir "${WORK_DIR}/bootstrap-nosecret-logs" 2>&1)"; then
    fail "vulnfrog serve started without VULNFROG_SESSION_SECRET"
fi
printf '%s\n' "${NOSECRET_OUT}" | grep -q 'VULNFROG_SESSION_SECRET' \
    || fail "serve without VULNFROG_SESSION_SECRET did not explain the requirement on stderr"

AGENT_BIN_DIR="${WORK_DIR}/agent-bin"
mkdir -p "${AGENT_BIN_DIR}"
printf '#!/bin/sh\necho vulnfrog-agent-linux-amd64\n' >"${AGENT_BIN_DIR}/vulnfrog-agent-linux-amd64"
printf '#!/bin/sh\necho vulnfrog-agent-linux-arm64\n' >"${AGENT_BIN_DIR}/vulnfrog-agent-linux-arm64"
chmod 0755 "${AGENT_BIN_DIR}/vulnfrog-agent-linux-amd64" "${AGENT_BIN_DIR}/vulnfrog-agent-linux-arm64"
python3 - "${AGENT_BIN_DIR}" >"${AGENT_BIN_DIR}/SHA256SUMS" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
for name in ("vulnfrog-agent-linux-amd64", "vulnfrog-agent-linux-arm64"):
    digest = hashlib.sha256(open(os.path.join(root, name), "rb").read()).hexdigest()
    print(f"{digest}  {name}")
PY

VULNFROG_SESSION_SECRET="smoke-boot-session-secret-0123456789abcdef" \
    VULNFROG_AGENT_BINARY_DIR="${AGENT_BIN_DIR}" \
    "$CLI_BIN" serve --airgap-mode --listen "127.0.0.1:${BOOT_PORT}" --base-url "${BOOT_URL}" \
    --db "${WORK_DIR}/bootstrap.db" --log-dir "${WORK_DIR}/bootstrap-logs" >"${WORK_DIR}/bootstrap-server.log" 2>&1 &
BOOT_SERVER_PID=$!
boot_ready=0
i=0
while [ "$i" -lt 75 ]; do
    if ! kill -0 "${BOOT_SERVER_PID}" 2>/dev/null; then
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
    cat "${WORK_DIR}/bootstrap-server.log" >&2 || true
    fail "bootstrap server did not become healthy at ${BOOT_URL}"
fi

"$CLI_BIN" login --url "${BOOT_URL}" --key "${BOOT_KEY}" >/dev/null || fail "login with bootstrap key failed"
"$CLI_BIN" status --url "${BOOT_URL}" --key "${READ_KEY}" >/dev/null || fail "read-scoped key failed against the bootstrap server"

# --- v0.12.0 self-hosted agent binaries: /agent/SHA256SUMS + traversal rejection -----------
AGENT_SUMS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -D "${WORK_DIR}/agent-sums.headers" \
    -o "${WORK_DIR}/agent-sums.txt" -w '%{http_code}' "${BOOT_URL}/agent/SHA256SUMS")" \
    || fail "GET /agent/SHA256SUMS failed"
[ "${AGENT_SUMS_CODE}" = "200" ] || fail "GET /agent/SHA256SUMS returned HTTP ${AGENT_SUMS_CODE}, want 200"
grep -Eiq '^cache-control:.*public.*max-age=300' "${WORK_DIR}/agent-sums.headers" \
    || fail "GET /agent/SHA256SUMS is missing Cache-Control: public, max-age=300"
cmp -s "${WORK_DIR}/agent-sums.txt" "${AGENT_BIN_DIR}/SHA256SUMS" \
    || fail "GET /agent/SHA256SUMS does not match the on-disk manifest"

AGENT_AMD64_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/agent-amd64.bin" \
    -w '%{http_code}' "${BOOT_URL}/agent/vulnfrog-agent-linux-amd64")" \
    || fail "GET /agent/vulnfrog-agent-linux-amd64 failed"
[ "${AGENT_AMD64_CODE}" = "200" ] || fail "GET /agent/vulnfrog-agent-linux-amd64 returned HTTP ${AGENT_AMD64_CODE}, want 200"
cmp -s "${WORK_DIR}/agent-amd64.bin" "${AGENT_BIN_DIR}/vulnfrog-agent-linux-amd64" \
    || fail "GET /agent/vulnfrog-agent-linux-amd64 returned different bytes"

AGENT_ARM64_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -D "${WORK_DIR}/agent-arm64.headers" \
    -o "${WORK_DIR}/agent-arm64.bin" -w '%{http_code}' "${BOOT_URL}/agent/vulnfrog-agent-linux-arm64")" \
    || fail "GET /agent/vulnfrog-agent-linux-arm64 failed"
[ "${AGENT_ARM64_CODE}" = "200" ] || fail "GET /agent/vulnfrog-agent-linux-arm64 returned HTTP ${AGENT_ARM64_CODE}, want 200"
grep -Eiq '^cache-control:.*public.*max-age=300' "${WORK_DIR}/agent-arm64.headers" \
    || fail "GET /agent/vulnfrog-agent-linux-arm64 is missing Cache-Control: public, max-age=300"
cmp -s "${WORK_DIR}/agent-arm64.bin" "${AGENT_BIN_DIR}/vulnfrog-agent-linux-arm64" \
    || fail "GET /agent/vulnfrog-agent-linux-arm64 returned different bytes"

for bad_path in '..%2F..%2Fetc%2Fpasswd' 'not-allowed.txt'; do
    BAD_AGENT_CODE="$(curl -sS --path-as-is --connect-timeout 2 --max-time 10 -o /dev/null \
        -w '%{http_code}' "${BOOT_URL}/agent/${bad_path}")" \
        || fail "GET /agent/${bad_path} request failed"
    [ "${BAD_AGENT_CODE}" = "404" ] || fail "GET /agent/${bad_path} returned HTTP ${BAD_AGENT_CODE}, want 404"
done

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

# Headless device flow for the invited user, approved with `vulnfrog server auth approve`.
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

"$CLI_BIN" server auth approve "${USER_CODE}" --db "${WORK_DIR}/bootstrap.db" --email "auditor@example.test" >/dev/null \
    || fail "vulnfrog server auth approve failed"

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

# --- v0.12.0 zero-JS OAuth consent presets: Fleet Operator + <details> picker ---------------
BOOT_OAUTH_REDIRECT_URI="http://127.0.0.1:43211/callback"
BOOT_REG_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/boot-oauth-register.json" \
    -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -d "{\"client_name\":\"Smoke Operator Consent\",\"redirect_uris\":[\"${BOOT_OAUTH_REDIRECT_URI}\"]}" \
    "${BOOT_URL}/oauth/register")" || fail "POST /oauth/register (bootstrap consent) failed"
[ "${BOOT_REG_CODE}" = "201" ] || fail "POST /oauth/register (bootstrap consent) returned HTTP ${BOOT_REG_CODE}"
BOOT_OAUTH_CLIENT_ID="$(python3 - "${WORK_DIR}/boot-oauth-register.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
client_id = d.get("client_id") or ""
if not client_id:
    raise SystemExit("registration missing client_id")
print(client_id)
PY
)" || fail "bootstrap OAuth registration missing client_id"

BOOT_PKCE="$(python3 - <<'PY'
import base64, hashlib, secrets
verifier = base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b"=").decode()
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
print(verifier, challenge)
PY
)"
read -r BOOT_CODE_VERIFIER BOOT_CODE_CHALLENGE <<<"${BOOT_PKCE}"
[ -n "${BOOT_CODE_VERIFIER}" ] && [ -n "${BOOT_CODE_CHALLENGE}" ] || fail "could not generate bootstrap PKCE verifier/challenge"

BOOT_OAUTH_JAR="${WORK_DIR}/boot-oauth-cookies.txt"
BOOT_AUTH_GET_CODE="$(curl -sS --connect-timeout 2 --max-time 10 \
    -c "${BOOT_OAUTH_JAR}" -b "${BOOT_OAUTH_JAR}" -G "${BOOT_URL}/oauth/authorize" \
    --data-urlencode "response_type=code" \
    --data-urlencode "client_id=${BOOT_OAUTH_CLIENT_ID}" \
    --data-urlencode "redirect_uri=${BOOT_OAUTH_REDIRECT_URI}" \
    --data-urlencode "scope=write" \
    --data-urlencode "state=smoke-operator" \
    --data-urlencode "code_challenge=${BOOT_CODE_CHALLENGE}" \
    --data-urlencode "code_challenge_method=S256" \
    -o "${WORK_DIR}/boot-oauth-login.html" -w '%{http_code}')" || fail "GET /oauth/authorize (bootstrap consent) failed"
[ "${BOOT_AUTH_GET_CODE}" = "200" ] || fail "GET /oauth/authorize (bootstrap consent) returned HTTP ${BOOT_AUTH_GET_CODE}"
BOOT_CSRF_TOKEN="$(python3 - "${WORK_DIR}/boot-oauth-login.html" <<'PY'
import re, sys
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
match = re.search(r'name="csrf_token" value="([^"]+)"', html)
if not match:
    raise SystemExit("csrf token missing from bootstrap login page")
print(match.group(1))
PY
)" || fail "could not extract bootstrap login csrf_token"

BOOT_LOGIN_CODE="$(curl -sS --connect-timeout 2 --max-time 10 \
    -c "${BOOT_OAUTH_JAR}" -b "${BOOT_OAUTH_JAR}" \
    -o "${WORK_DIR}/boot-oauth-consent.html" -w '%{http_code}' \
    -X POST "${BOOT_URL}/oauth/authorize" \
    --data-urlencode "response_type=code" \
    --data-urlencode "client_id=${BOOT_OAUTH_CLIENT_ID}" \
    --data-urlencode "redirect_uri=${BOOT_OAUTH_REDIRECT_URI}" \
    --data-urlencode "scope=write" \
    --data-urlencode "state=smoke-operator" \
    --data-urlencode "code_challenge=${BOOT_CODE_CHALLENGE}" \
    --data-urlencode "code_challenge_method=S256" \
    --data-urlencode "csrf_token=${BOOT_CSRF_TOKEN}" \
    --data-urlencode "action=login" \
    --data-urlencode "email=ops@example.test" \
    --data-urlencode "password=${BOOT_ADMIN_PASSWORD}")" || fail "POST /oauth/authorize login (bootstrap consent) failed"
[ "${BOOT_LOGIN_CODE}" = "200" ] || fail "POST /oauth/authorize login returned HTTP ${BOOT_LOGIN_CODE}, want 200"

python3 - "${WORK_DIR}/boot-oauth-consent.html" <<'PY' || fail "bootstrap consent page is missing the zero-JS presets"
import sys
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
for needle in ("<details", "Customize individual permissions",
               'value="approve_readonly"', 'value="approve_operator"',
               'value="approve"', 'value="deny"'):
    assert needle in html, needle
assert "<script" not in html.lower(), "consent page must not contain <script"
PY

BOOT_CONSENT_CSRF="$(python3 - "${WORK_DIR}/boot-oauth-consent.html" <<'PY'
import re, sys
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
match = re.search(r'name="csrf_token" value="([^"]+)"', html)
if not match:
    raise SystemExit("csrf token missing from bootstrap consent page")
print(match.group(1))
PY
)" || fail "could not extract bootstrap consent csrf_token"

BOOT_APPROVE_CODE="$(curl -sS --connect-timeout 2 --max-time 10 \
    -c "${BOOT_OAUTH_JAR}" -b "${BOOT_OAUTH_JAR}" \
    -D "${WORK_DIR}/boot-oauth-approve.headers" -o "${WORK_DIR}/boot-oauth-approve.html" -w '%{http_code}' \
    -X POST "${BOOT_URL}/oauth/authorize" \
    --data-urlencode "response_type=code" \
    --data-urlencode "client_id=${BOOT_OAUTH_CLIENT_ID}" \
    --data-urlencode "redirect_uri=${BOOT_OAUTH_REDIRECT_URI}" \
    --data-urlencode "scope=write" \
    --data-urlencode "state=smoke-operator" \
    --data-urlencode "code_challenge=${BOOT_CODE_CHALLENGE}" \
    --data-urlencode "code_challenge_method=S256" \
    --data-urlencode "csrf_token=${BOOT_CONSENT_CSRF}" \
    --data-urlencode "decision=approve_operator")" || fail "POST /oauth/authorize (approve_operator) failed"
[ "${BOOT_APPROVE_CODE}" = "302" ] || fail "POST /oauth/authorize (approve_operator) returned HTTP ${BOOT_APPROVE_CODE}, want 302"
BOOT_AUTH_CODE="$(python3 - "${WORK_DIR}/boot-oauth-approve.headers" <<'PY'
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
)" || fail "approve_operator redirect did not yield an authorization code"

BOOT_TOKEN_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/boot-oauth-token.json" -w '%{http_code}' \
    -X POST "${BOOT_URL}/oauth/token" \
    --data-urlencode "grant_type=authorization_code" \
    --data-urlencode "code=${BOOT_AUTH_CODE}" \
    --data-urlencode "redirect_uri=${BOOT_OAUTH_REDIRECT_URI}" \
    --data-urlencode "client_id=${BOOT_OAUTH_CLIENT_ID}" \
    --data-urlencode "code_verifier=${BOOT_CODE_VERIFIER}")" || fail "POST /oauth/token (approve_operator) failed"
[ "${BOOT_TOKEN_CODE}" = "200" ] || fail "POST /oauth/token (approve_operator) returned HTTP ${BOOT_TOKEN_CODE}"
BOOT_OPERATOR_TOKEN="$(python3 - "${WORK_DIR}/boot-oauth-token.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
token = d.get("access_token") or ""
if not token:
    raise SystemExit("operator token response missing access_token")
print(token)
PY
)" || fail "operator token response missing access_token"

BOOT_ME_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/boot-oauth-me.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${BOOT_OPERATOR_TOKEN}" "${BOOT_URL}/api/v1/auth/me")" || fail "GET /api/v1/auth/me (operator) failed"
[ "${BOOT_ME_CODE}" = "200" ] || fail "GET /api/v1/auth/me (operator) returned HTTP ${BOOT_ME_CODE}"
python3 - "${WORK_DIR}/boot-oauth-me.json" <<'PY' || fail "Fleet Operator preset scopes are incorrect"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
principal = d.get("principal") if isinstance(d.get("principal"), dict) else d
perms = set(principal.get("permissions") or [])
required = {"hosts:read", "hosts:enroll", "findings:suppress", "alerts:write", "compliance:export", "compliance:policy"}
forbidden = {"hosts:delete", "keys:manage", "workspace:manage"}
missing = required - perms
assert not missing, f"missing {sorted(missing)} in {sorted(perms)}"
leaked = forbidden & perms
assert not leaked, f"unexpected {sorted(leaked)} in {sorted(perms)}"
PY

# --- v0.8.0 zero-secret agent pairing: `vulnfrog-agent pair` + `vulnfrog enroll approve` -----
"$AGENT_BIN" pair --server "${BOOT_URL}" --state-file "${WORK_DIR}/paired.token" \
    --workspace ws_default \
    --tag env=agent-val --tag ephemeral=yes \
    >"${WORK_DIR}/agent-pair.log" 2>&1 &
AGENT_PID=$!

PAIR_CODE=""
i=0
while [ "$i" -lt 150 ]; do
    PAIR_CODE="$(grep -Eo 'PAIR-[A-Z0-9]{4,}' "${WORK_DIR}/agent-pair.log" | head -n 1 || true)"
    [ -n "${PAIR_CODE}" ] && break
    kill -0 "${AGENT_PID}" 2>/dev/null || break
    sleep 0.2
    i=$((i + 1))
done
if [ -z "${PAIR_CODE}" ]; then
    cat "${WORK_DIR}/agent-pair.log" >&2 || true
    fail "vulnfrog-agent pair did not print a PAIR-XXXX code"
fi

"$CLI_BIN" enroll pending --json >"${WORK_DIR}/pairings.json" || fail "vulnfrog enroll pending --json failed"
python3 - "${WORK_DIR}/pairings.json" "${PAIR_CODE}" <<'PY' || fail "enroll pending --json did not list the pairing code"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
want = sys.argv[2]
found = []
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("pairing_code", "code", "pair_code") and isinstance(v, str) and v.startswith("PAIR-"):
                found.append(v)
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(d)
assert want in found, f"{want} not in {found}"
PY

PAIRED_HOSTNAME="$(python3 - "${WORK_DIR}/pairings.json" "${PAIR_CODE}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
want = sys.argv[2]
result = ""
def walk(o):
    global result
    if isinstance(o, dict):
        if (o.get("pairing_code") or o.get("code") or o.get("pair_code")) == want and o.get("hostname"):
            result = o["hostname"]
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(d)
print(result)
PY
)" || fail "could not extract the paired hostname"
[ -n "${PAIRED_HOSTNAME}" ] || fail "pairing payload did not include the hostname"

"$CLI_BIN" enroll approve "${PAIR_CODE}" >/dev/null || fail "vulnfrog enroll approve failed"

i=0
while [ "$i" -lt 150 ]; do
    kill -0 "${AGENT_PID}" 2>/dev/null || break
    sleep 0.2
    i=$((i + 1))
done
if kill -0 "${AGENT_PID}" 2>/dev/null; then
    cat "${WORK_DIR}/agent-pair.log" >&2 || true
    fail "vulnfrog-agent pair did not exit after approval"
fi
wait "${AGENT_PID}" || { cat "${WORK_DIR}/agent-pair.log" >&2 || true; fail "vulnfrog-agent pair exited non-zero"; }
AGENT_PID=""

[ -f "${WORK_DIR}/paired.token" ] || fail "pair did not persist ${WORK_DIR}/paired.token"
PAIR_PERM="$(python3 -c 'import os,sys; print("%o" % (os.stat(sys.argv[1]).st_mode & 0o777))' "${WORK_DIR}/paired.token")" \
    || fail "could not stat paired.token"
[ "${PAIR_PERM}" = "600" ] || fail "paired token permissions are ${PAIR_PERM}, want 600"
PAIRED_TOKEN="$(cat "${WORK_DIR}/paired.token")"
printf '%s' "${PAIRED_TOKEN}" | grep -q '^vfa_' || fail "paired token missing vfa_ prefix"

PAIR_HEARTBEAT_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/pair-heartbeat.json" -w '%{http_code}' \
    -X POST -H "Authorization: Bearer ${PAIRED_TOKEN}" -H "Content-Type: application/json" \
    -d '{"agent_version":"smoke","uptime_seconds":42}' \
    "${BOOT_URL}/api/v1/ingest/heartbeat")" || fail "paired agent heartbeat request failed"
[ "${PAIR_HEARTBEAT_CODE}" = "200" ] || fail "paired agent heartbeat returned HTTP ${PAIR_HEARTBEAT_CODE}, want 200"

# --- v0.12.0 non-blocking pairing: --non-blocking writes a 0600 .pending file ---------------
NB_PAIR_OUTPUT="$("$AGENT_BIN" pair --non-blocking --server "${BOOT_URL}" --state-file "${WORK_DIR}/nb-agent.token" --workspace ws_default 2>&1)" \
    || { printf '%s\n' "${NB_PAIR_OUTPUT}" >&2; fail "vulnfrog-agent pair --non-blocking failed"; }
printf '%s\n' "${NB_PAIR_OUTPUT}" | grep -Eq 'PAIR-[A-Z0-9]{4,}' \
    || fail "pair --non-blocking did not print a PAIR-XXXX code"
printf '%s\n' "${NB_PAIR_OUTPUT}" | grep -q 'vulnfrog enroll approve PAIR-' \
    || fail "pair --non-blocking did not print the enroll approve command"
if printf '%s\n' "${NB_PAIR_OUTPUT}" | grep -q -- '--workspace <workspace>'; then
    fail "pair --non-blocking still prints a --workspace <workspace> placeholder"
fi
NB_PENDING="${WORK_DIR}/nb-agent.token.pending"
[ -f "${NB_PENDING}" ] || fail "pair --non-blocking did not create ${NB_PENDING}"
NB_PENDING_PERM="$(python3 -c 'import os,sys; print("%o" % (os.stat(sys.argv[1]).st_mode & 0o777))' "${NB_PENDING}")" \
    || fail "could not stat nb-agent.token.pending"
[ "${NB_PENDING_PERM}" = "600" ] || fail "nb-agent.token.pending permissions are ${NB_PENDING_PERM}, want 600"
python3 - "${NB_PENDING}" <<'PY' || fail "nb-agent.token.pending is missing pairing_id/poll_secret"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("pairing_id"), d
assert d.get("poll_secret"), d
PY

BG_PAIR_OUTPUT="$("$AGENT_BIN" pair --background --server "${BOOT_URL}" --state-file "${WORK_DIR}/bg-agent.token" --workspace ws_default 2>&1)" \
    || { printf '%s\n' "${BG_PAIR_OUTPUT}" >&2; fail "vulnfrog-agent pair --background failed"; }
printf '%s\n' "${BG_PAIR_OUTPUT}" | grep -Eq 'PAIR-[A-Z0-9]{4,}' \
    || fail "pair --background did not print a PAIR-XXXX code"
[ -f "${WORK_DIR}/bg-agent.token.pending" ] || fail "pair --background did not create bg-agent.token.pending"

# --- v0.12.0 async snapshot ingest: 202 + analysis_pending -> host converges -----------------
"$CLI_BIN" host "${PAIRED_HOSTNAME}" --json >"${WORK_DIR}/paired-host-before-async.json" \
    || fail "vulnfrog host (paired, before async) --json failed"
PAIRED_HOST_ID="$(python3 - "${WORK_DIR}/paired-host-before-async.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
host = d.get("host") if isinstance(d.get("host"), dict) else d
host_id = host.get("id") or ""
if not host_id:
    raise SystemExit("host payload missing id")
print(host_id)
PY
)" || fail "could not extract the paired host ID"
ASYNC_PAYLOAD="$(python3 - "${PAIRED_HOSTNAME}" <<'PY'
import json, sys
print(json.dumps({"facts": {
    "host": {"hostname": sys.argv[1]},
    "firewall": {"backend": "ufw", "active": False, "default_inbound": "allow"},
    "ports": [{"protocol": "tcp", "bind_address": "0.0.0.0", "port": 6379, "process": "redis-server", "public": True}],
    "ssh": {"present": True, "port": 22, "password_authentication": "yes", "permit_root_login": "yes"},
}}))
PY
)"
ASYNC_SNAP_CODE="$(curl -sS --connect-timeout 2 --max-time 15 -o "${WORK_DIR}/async-snapshot.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${PAIRED_TOKEN}" -H "Content-Type: application/json" \
    -d "${ASYNC_PAYLOAD}" "${BOOT_URL}/api/v1/ingest/snapshot?async=1")" || fail "POST /api/v1/ingest/snapshot?async=1 failed"
[ "${ASYNC_SNAP_CODE}" = "202" ] || { cat "${WORK_DIR}/async-snapshot.json" >&2 || true; fail "async snapshot returned HTTP ${ASYNC_SNAP_CODE}, want 202"; }
ASYNC_SNAPSHOT_ID="$(python3 - "${WORK_DIR}/async-snapshot.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("status") == "accepted", d
assert d.get("analysis_status") == "pending", d
snapshot_id = d.get("snapshot_id") or ""
if not snapshot_id:
    raise SystemExit("async snapshot response missing snapshot_id")
print(snapshot_id)
PY
)" || fail "async snapshot response is missing status/snapshot_id/analysis_status"

async_done=0
i=0
while [ "$i" -lt 150 ]; do
    curl -fsS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer ${BOOT_KEY}" \
        "${BOOT_URL}/api/v1/hosts/${PAIRED_HOST_ID}" -o "${WORK_DIR}/paired-host-async.json" 2>/dev/null || true
    curl -fsS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer ${BOOT_KEY}" \
        "${BOOT_URL}/api/v1/overview" -o "${WORK_DIR}/overview-async.json" 2>/dev/null || true
    if python3 - "${WORK_DIR}/paired-host-async.json" "${WORK_DIR}/overview-async.json" "${ASYNC_SNAPSHOT_ID}" <<'PY' >/dev/null 2>&1
import json, sys
try:
    host_doc = json.load(open(sys.argv[1], encoding="utf-8"))
    overview = json.load(open(sys.argv[2], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
host = host_doc.get("host") if isinstance(host_doc.get("host"), dict) else host_doc
if host.get("latest_snapshot_id") != sys.argv[3]:
    raise SystemExit(1)
if host.get("status") != "online":
    raise SystemExit(1)
if len(host_doc.get("findings") or []) < 1:
    raise SystemExit(1)
if overview.get("analysis_pending", 0) != 0:
    raise SystemExit(1)
PY
    then
        async_done=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
[ "${async_done}" -eq 1 ] || { cat "${WORK_DIR}/paired-host-async.json" >&2 || true; cat "${WORK_DIR}/overview-async.json" >&2 || true; fail "async snapshot analysis did not converge on the host"; }

# --- v0.13.0 evidence integrity: empty readiness, durable jobs, collector failures ------------
EMPTY_COMPLIANCE_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/empty-compliance.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${EMPTY_KEY}" "${BOOT_URL}/api/v1/compliance/summary")" \
    || fail "GET /api/v1/compliance/summary on an empty workspace failed"
[ "${EMPTY_COMPLIANCE_CODE}" = "200" ] || { cat "${WORK_DIR}/empty-compliance.json" >&2 || true; fail "empty workspace compliance summary returned HTTP ${EMPTY_COMPLIANCE_CODE}, want 200"; }
python3 - "${WORK_DIR}/empty-compliance.json" <<'PY' || fail "empty workspace compliance readiness is not insufficient_evidence/zero"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("assessment_status") == "insufficient_evidence", d
assert d.get("readiness_score") == 0, d
assert d.get("control_pass_rate") == 0, d
assert d.get("observed_hosts") == 0, d
assert d.get("unknown_controls") == 19, d
assert d.get("coverage_percent") == 0, d
PY

EVIDENCE_HOSTNAME="evidence-snap-01"
ENROLL_TOKEN_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/evidence-enroll-token.json" -w '%{http_code}' \
    -X POST -H "Authorization: Bearer ${EMPTY_KEY}" -H "Content-Type: application/json" \
    -d '{"label":"v013-evidence","ttl_minutes":15}' \
    "${BOOT_URL}/api/v1/enrollment-tokens")" || fail "POST /api/v1/enrollment-tokens (empty workspace) failed"
[ "${ENROLL_TOKEN_CODE}" = "201" ] || { cat "${WORK_DIR}/evidence-enroll-token.json" >&2 || true; fail "enrollment token returned HTTP ${ENROLL_TOKEN_CODE}, want 201"; }
EVIDENCE_ENROLL_TOKEN="$(python3 - "${WORK_DIR}/evidence-enroll-token.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
token = d.get("raw_token") or ""
if not token:
    raise SystemExit("enrollment token response missing raw_token")
print(token)
PY
)" || fail "could not extract the enrollment token"

EVIDENCE_ENROLL_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/evidence-enroll.json" -w '%{http_code}' \
    -X POST -H "Authorization: Bearer ${EVIDENCE_ENROLL_TOKEN}" -H "Content-Type: application/json" \
    -d "{\"hostname\":\"${EVIDENCE_HOSTNAME}\",\"os\":\"linux\",\"distro\":\"Ubuntu\",\"distro_version\":\"24.04\",\"kernel\":\"6.8.0-45-generic\",\"arch\":\"amd64\",\"agent_version\":\"0.13.0\"}" \
    "${BOOT_URL}/api/v1/ingest/enroll")" || fail "POST /api/v1/ingest/enroll (evidence host) failed"
[ "${EVIDENCE_ENROLL_CODE}" = "200" ] || { cat "${WORK_DIR}/evidence-enroll.json" >&2 || true; fail "evidence host enroll returned HTTP ${EVIDENCE_ENROLL_CODE}, want 200"; }
read -r EVIDENCE_HOST_ID EVIDENCE_AGENT_TOKEN < <(python3 - "${WORK_DIR}/evidence-enroll.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("host_id") or "", d.get("agent_token") or "")
PY
) || fail "could not extract the evidence host id and agent token"
[ -n "${EVIDENCE_HOST_ID}" ] && [ -n "${EVIDENCE_AGENT_TOKEN}" ] || fail "evidence host enroll response is missing host_id/agent_token"

python3 - "${EVIDENCE_HOSTNAME}" >"${WORK_DIR}/evidence-snap-1.json" <<'PY'
import datetime, json, sys
hostname = sys.argv[1]
ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
collectors = ["host", "ports", "firewall", "ssh", "docker", "processes", "services", "fim",
              "compliance", "packages", "tls", "container_packages", "stale_libraries"]
reports = {
    name: {
        "status": "complete",
        "authoritative": True,
        "schema_version": 2,
        "coverage_version": 1,
        "started_at": ts,
        "collected_at": ts,
    }
    for name in collectors
}
print(json.dumps({"facts": {
    "host": {"hostname": hostname, "os": "linux"},
    "ports": [
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "user": "root", "public": True},
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 6379, "process": "redis-server", "user": "redis", "public": True},
    ],
    "firewall": {"backend": "ufw", "active": False, "default_inbound": "allow"},
    "ssh": {"present": True, "port": 22, "password_authentication": "yes", "permit_root_login": "yes"},
    "packages": [{"name": "openssh-server", "version": "1:9.6p1-3ubuntu13.2", "arch": "amd64", "ecosystem": "ubuntu", "manager": "apt"}],
    "collector_reports": reports,
}}))
PY

EVIDENCE_SNAP1_CODE="$(curl -sS --connect-timeout 2 --max-time 15 -o "${WORK_DIR}/evidence-snap-1-response.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${EVIDENCE_AGENT_TOKEN}" -H "Content-Type: application/json" \
    -d @"${WORK_DIR}/evidence-snap-1.json" "${BOOT_URL}/api/v1/ingest/snapshot?async=1")" \
    || fail "POST /api/v1/ingest/snapshot?async=1 (evidence host) failed"
[ "${EVIDENCE_SNAP1_CODE}" = "202" ] || { cat "${WORK_DIR}/evidence-snap-1-response.json" >&2 || true; fail "evidence snapshot returned HTTP ${EVIDENCE_SNAP1_CODE}, want 202"; }
EVIDENCE_SNAP1_ID="$(python3 - "${WORK_DIR}/evidence-snap-1-response.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("status") == "accepted", d
assert d.get("analysis_status") == "pending", d
sid = d.get("snapshot_id") or ""
if not sid:
    raise SystemExit("evidence snapshot response missing snapshot_id")
print(sid)
PY
)" || fail "evidence snapshot response is missing status/snapshot_id/analysis_status"

evidence_settled=0
i=0
while [ "$i" -lt 150 ]; do
    curl -fsS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer ${EMPTY_KEY}" \
        "${BOOT_URL}/api/v1/hosts/${EVIDENCE_HOST_ID}" -o "${WORK_DIR}/evidence-host-1.json" 2>/dev/null || true
    curl -fsS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer ${EMPTY_KEY}" \
        "${BOOT_URL}/api/v1/overview" -o "${WORK_DIR}/evidence-overview-1.json" 2>/dev/null || true
    if python3 - "${WORK_DIR}/evidence-host-1.json" "${WORK_DIR}/evidence-overview-1.json" "${EVIDENCE_SNAP1_ID}" <<'PY' >/dev/null 2>&1
import json, sys
host_doc = json.load(open(sys.argv[1], encoding="utf-8"))
overview = json.load(open(sys.argv[2], encoding="utf-8"))
host = host_doc.get("host") if isinstance(host_doc.get("host"), dict) else host_doc
if host.get("latest_snapshot_id") != sys.argv[3]:
    raise SystemExit(1)
if host.get("revision", 0) < 1 or host.get("posture_score", 100) >= 100:
    raise SystemExit(1)
if overview.get("analysis_pending", 0) != 0:
    raise SystemExit(1)
categories = {f.get("category") for f in (host_doc.get("findings") or []) if f.get("status") == "open"}
if "ssh" not in categories or "exposure" not in categories:
    raise SystemExit(1)
PY
    then
        evidence_settled=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
[ "${evidence_settled}" -eq 1 ] || { cat "${WORK_DIR}/evidence-host-1.json" >&2 || true; cat "${WORK_DIR}/evidence-overview-1.json" >&2 || true; fail "durable async analysis did not settle the evidence host"; }

python3 - "${EVIDENCE_HOSTNAME}" >"${WORK_DIR}/evidence-snap-2.json" <<'PY'
import datetime, json, sys
hostname = sys.argv[1]
ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
collectors = ["host", "ports", "firewall", "ssh", "docker", "processes", "services", "fim",
              "compliance", "packages", "tls", "container_packages", "stale_libraries"]
reports = {
    name: {
        "status": "complete",
        "authoritative": True,
        "schema_version": 2,
        "coverage_version": 1,
        "started_at": ts,
        "collected_at": ts,
    }
    for name in collectors
}
reports["ssh"] = {"status": "unavailable", "authoritative": False}
reports["packages"] = {"status": "unavailable", "authoritative": False}
print(json.dumps({"facts": {
    "host": {"hostname": hostname, "os": "linux"},
    "ports": [
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "user": "root", "public": True},
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 6379, "process": "redis-server", "user": "redis", "public": True},
    ],
    "firewall": {"backend": "ufw", "active": False, "default_inbound": "allow"},
    "ssh": {"present": False},
    "packages": [],
    "collector_reports": reports,
}}))
PY

EVIDENCE_SNAP2_CODE="$(curl -sS --connect-timeout 2 --max-time 15 -o "${WORK_DIR}/evidence-snap-2-response.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${EVIDENCE_AGENT_TOKEN}" -H "Content-Type: application/json" \
    -d @"${WORK_DIR}/evidence-snap-2.json" "${BOOT_URL}/api/v1/ingest/snapshot?async=1")" \
    || fail "POST /api/v1/ingest/snapshot?async=1 (collector unavailable) failed"
[ "${EVIDENCE_SNAP2_CODE}" = "202" ] || { cat "${WORK_DIR}/evidence-snap-2-response.json" >&2 || true; fail "collector-unavailable snapshot returned HTTP ${EVIDENCE_SNAP2_CODE}, want 202"; }
EVIDENCE_SNAP2_ID="$(python3 - "${WORK_DIR}/evidence-snap-2-response.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("analysis_status") == "pending", d
sid = d.get("snapshot_id") or ""
if not sid:
    raise SystemExit("collector-unavailable response missing snapshot_id")
print(sid)
PY
)" || fail "collector-unavailable response is missing analysis_status/snapshot_id"

evidence_preserved=0
i=0
while [ "$i" -lt 150 ]; do
    curl -fsS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer ${EMPTY_KEY}" \
        "${BOOT_URL}/api/v1/hosts/${EVIDENCE_HOST_ID}" -o "${WORK_DIR}/evidence-host-2.json" 2>/dev/null || true
    curl -fsS --connect-timeout 2 --max-time 10 -H "Authorization: Bearer ${EMPTY_KEY}" \
        "${BOOT_URL}/api/v1/overview" -o "${WORK_DIR}/evidence-overview-2.json" 2>/dev/null || true
    if python3 - "${WORK_DIR}/evidence-host-2.json" "${WORK_DIR}/evidence-overview-2.json" "${EVIDENCE_SNAP2_ID}" <<'PY' >/dev/null 2>&1
import json, sys
host_doc = json.load(open(sys.argv[1], encoding="utf-8"))
overview = json.load(open(sys.argv[2], encoding="utf-8"))
host = host_doc.get("host") if isinstance(host_doc.get("host"), dict) else host_doc
if host.get("latest_snapshot_id") != sys.argv[3]:
    raise SystemExit(1)
if host.get("revision", 0) < 2:
    raise SystemExit(1)
if overview.get("analysis_pending", 0) != 0:
    raise SystemExit(1)
PY
    then
        evidence_preserved=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
[ "${evidence_preserved}" -eq 1 ] || { cat "${WORK_DIR}/evidence-host-2.json" >&2 || true; cat "${WORK_DIR}/evidence-overview-2.json" >&2 || true; fail "collector-unavailable analysis did not settle the evidence host"; }

python3 - "${WORK_DIR}/evidence-host-1.json" "${WORK_DIR}/evidence-host-2.json" <<'PY' || fail "collector-unavailable snapshot resolved evidence or dropped prior package facts"
import json, sys
before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))

def open_rules(doc, categories):
    return {f.get("rule_id") for f in (doc.get("findings") or [])
            if f.get("status") == "open" and f.get("category") in categories}

prior_ssh = open_rules(before, {"ssh"})
prior_exposure = open_rules(before, {"exposure"})
assert prior_ssh, before.get("findings")
assert prior_exposure, before.get("findings")
assert prior_ssh <= open_rules(after, {"ssh"}), (prior_ssh, open_rules(after, {"ssh"}))
assert prior_exposure <= open_rules(after, {"exposure"}), (prior_exposure, open_rules(after, {"exposure"}))

host = after.get("host") if isinstance(after.get("host"), dict) else after
assert host.get("revision", 0) >= 2, host
facts = (after.get("latest_snapshot") or {}).get("facts") or {}
reports = facts.get("collector_reports") or {}
assert reports.get("ssh", {}).get("status") == "unavailable", reports
assert reports.get("packages", {}).get("status") == "unavailable", reports
packages = facts.get("packages") or []
assert any(p.get("name") == "openssh-server" for p in packages), packages
PY

# --- v0.10.2 agent tag baseline: server overrides win and stale agent tags are pruned --------
"$CLI_BIN" host "${PAIRED_HOSTNAME}" --json >"${WORK_DIR}/paired-host-initial.json" \
    || fail "vulnfrog host (paired) --json failed"
python3 - "${WORK_DIR}/paired-host-initial.json" <<'PY' || fail "paired agent baseline tags missing"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
host = d.get("host") if isinstance(d.get("host"), dict) else d
tags = host.get("tags") or {}
assert tags.get("env") == "agent-val", tags
assert tags.get("ephemeral") == "yes", tags
PY

"$AGENT_BIN" scan --submit --server "${BOOT_URL}" --token "${PAIRED_TOKEN}" \
    --tag env=agent-val --tag ephemeral=yes >"${WORK_DIR}/agent-scan-1.log" 2>&1 \
    || { cat "${WORK_DIR}/agent-scan-1.log" >&2 || true; fail "vulnfrog-agent scan --submit (first snapshot) failed"; }

"$CLI_BIN" host tag "${PAIRED_HOSTNAME}" env=server-override >/dev/null \
    || fail "vulnfrog host tag (server override) failed"

"$AGENT_BIN" scan --submit --server "${BOOT_URL}" --token "${PAIRED_TOKEN}" \
    --tag env=agent-new >"${WORK_DIR}/agent-scan-2.log" 2>&1 \
    || { cat "${WORK_DIR}/agent-scan-2.log" >&2 || true; fail "vulnfrog-agent scan --submit (second snapshot) failed"; }

"$CLI_BIN" host "${PAIRED_HOSTNAME}" --json >"${WORK_DIR}/paired-host-merged.json" \
    || fail "vulnfrog host (paired) --json failed after re-tagging"
python3 - "${WORK_DIR}/paired-host-merged.json" <<'PY' || fail "agent tag merge/server-override semantics invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
host = d.get("host") if isinstance(d.get("host"), dict) else d
tags = host.get("tags") or {}
assert tags.get("env") == "server-override", tags
assert "ephemeral" not in tags, tags
PY

# `enroll create` defaults to a short 15m TTL and prints env-token + pairing commands.
ENROLL_CREATE_OUT="$("$CLI_BIN" enroll create --label "smoke-default-ttl" 2>&1)" || fail "enroll create (default TTL) failed"
printf '%s\n' "${ENROLL_CREATE_OUT}" | grep -q 'VULNFROG_ENROLL_TOKEN=' \
    || fail "enroll create did not print VULNFROG_ENROLL_TOKEN"
printf '%s\n' "${ENROLL_CREATE_OUT}" | grep -q -- '--pair' \
    || fail "enroll create did not print the --pair install command"
"$CLI_BIN" enroll create --label "smoke-ttl-json" --json >"${WORK_DIR}/enroll-ttl.json" \
    || fail "enroll create --json failed"
python3 - "${WORK_DIR}/enroll-ttl.json" <<'PY' || fail "enroll create default TTL is not ~15m"
import datetime, json, re, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
found = []
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("expires_at", "expiresAt") and isinstance(v, str):
                found.append(v)
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(d)
assert found, "no expires_at in enroll create JSON"
ts = found[0].replace("Z", "+00:00")
ts = re.sub(r"(\.\d{6})\d+", r"\1", ts)
expires = datetime.datetime.fromisoformat(ts)
if expires.tzinfo is None:
    expires = expires.replace(tzinfo=datetime.timezone.utc)
minutes = (expires - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 60
assert 13 <= minutes <= 17, f"default TTL was {minutes:.1f} minutes, want ~15"
PY

# --- v0.8.0 mock listener for PagerDuty + OpenClaw + Hermes --------------------------------
MOCK_LOG="${WORK_DIR}/mock-requests.jsonl"
: >"${MOCK_LOG}"
cat >"${WORK_DIR}/mock_server.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port = int(sys.argv[1])
log_path = sys.argv[2]

class Handler(BaseHTTPRequestHandler):
    def _record(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        record = {
            "method": self.command,
            "path": self.path,
            "headers": {key.lower(): value for key, value in self.headers.items()},
            "body": raw,
        }
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"id":"evt_mock"}')

    do_POST = _record

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
python3 "${WORK_DIR}/mock_server.py" "${MOCK_PORT}" "${MOCK_LOG}" >"${WORK_DIR}/mock.log" 2>&1 &
MOCK_PID=$!
mock_ready=0
i=0
while [ "$i" -lt 50 ]; do
    if curl -fsS --connect-timeout 1 --max-time 2 "${MOCK_BASE}/health" >/dev/null 2>&1; then
        mock_ready=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
[ "${mock_ready}" -eq 1 ] || { cat "${WORK_DIR}/mock.log" >&2 || true; fail "mock listener did not start"; }

# --- v0.8.0 PagerDuty alert channel + native Events API v2 --------------------------------
"$CLI_BIN" alert create --name "pd-smoke" --type pagerduty \
    --routing-key "smoke-pd-routing-key-1234" --endpoint "${MOCK_BASE}/pagerduty" \
    --min-severity high >/dev/null || fail "vulnfrog alert create (pagerduty) failed"
"$CLI_BIN" alert list --json >"${WORK_DIR}/alert-list.json" || fail "vulnfrog alert list --json failed"
if grep -q 'smoke-pd-routing-key-1234' "${WORK_DIR}/alert-list.json"; then
    fail "alert list --json leaked the PagerDuty routing key"
fi
PD_ID="$(python3 - "${WORK_DIR}/alert-list.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
name = "pd-smoke"
def walk(o):
    if isinstance(o, dict):
        if o.get("name") == name and (o.get("id") or o.get("channel_id")):
            return o.get("id") or o.get("channel_id")
        for v in o.values():
            found = walk(v)
            if found:
                return found
    elif isinstance(o, list):
        for v in o:
            found = walk(v)
            if found:
                return found
    return ""
print(walk(d) or "")
PY
)"
[ -n "${PD_ID}" ] || fail "could not find pd-smoke alert channel ID"
"$CLI_BIN" alert test "${PD_ID}" >/dev/null || fail "vulnfrog alert test (pagerduty) failed"
"$CLI_BIN" alert history >"${WORK_DIR}/alert-history.txt" || fail "vulnfrog alert history failed"
grep -Eqi 'sent|delivered|success|ok' "${WORK_DIR}/alert-history.txt" || fail "alert history does not show a successful delivery"

python3 - "${MOCK_LOG}" <<'PY' || fail "PagerDuty Events API v2 payload invalid"
import json, sys
records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
reqs = [r for r in records if r["path"].split("?")[0] == "/pagerduty"]
assert reqs, "no PagerDuty requests recorded"
body = json.loads(reqs[-1]["body"])
assert body.get("event_action") == "trigger", body
assert body.get("dedup_key"), body
assert body.get("routing_key") == "smoke-pd-routing-key-1234", body
details = (body.get("payload") or {}).get("custom_details") or {}
assert details, "missing PagerDuty custom_details"
PY

# --- v0.8.0 OpenClaw + Hermes + agent_webhook case-scoped wakeups with 15-minute read-only MCP tokens ---
# OpenClaw cannot receive out-of-band MCP token headers, so include_mcp_token is rejected fail-closed.
if "$CLI_BIN" wakeup create --name "openclaw-smoke-rejected" --type openclaw \
    --target-url "${MOCK_BASE}" --token "smoke-oc-token-9999" --agent-id soc \
    --include-mcp-token --cooldown 30 --max-per-hour 1 --min-severity high \
    >/dev/null 2>"${WORK_DIR}/openclaw-token-reject.txt"; then
    fail "vulnfrog wakeup create accepted include_mcp_token for openclaw"
fi
grep -Eqi 'openclaw.*token|include_mcp_token|out-of-band' "${WORK_DIR}/openclaw-token-reject.txt" \
    || fail "openclaw include_mcp_token rejection did not explain the token boundary"

# OpenClaw without include_mcp_token remains valid for prompt-only delivery.
"$CLI_BIN" wakeup create --name "openclaw-smoke" --type openclaw \
    --target-url "${MOCK_BASE}" --token "smoke-oc-token-9999" --agent-id soc \
    --cooldown 30 --max-per-hour 1 --min-severity high \
    >/dev/null || fail "vulnfrog wakeup create (openclaw) failed"
# Hermes and agent_webhook support out-of-band MCP token delivery.
"$CLI_BIN" wakeup create --name "hermes-smoke" --type hermes \
    --target-url "${MOCK_BASE}/hermes" --secret "smoke-hermes-secret-8888" \
    --include-mcp-token --cooldown 30 --max-per-hour 1 --min-severity high \
    >/dev/null || fail "vulnfrog wakeup create (hermes) failed"
"$CLI_BIN" wakeup create --name "agent-hook-smoke" --type agent_webhook \
    --target-url "${MOCK_BASE}/agent-hook" --token "smoke-agent-token-7777" \
    --include-mcp-token --cooldown 30 --max-per-hour 1 --min-severity high \
    >/dev/null || fail "vulnfrog wakeup create (agent_webhook) failed"
"$CLI_BIN" wakeup list --json >"${WORK_DIR}/wakeup-list.json" || fail "vulnfrog wakeup list --json failed"
if grep -q 'smoke-oc-token-9999' "${WORK_DIR}/wakeup-list.json"; then
    fail "wakeup list --json leaked the OpenClaw token"
fi
if grep -q 'smoke-hermes-secret-8888' "${WORK_DIR}/wakeup-list.json"; then
    fail "wakeup list --json leaked the Hermes secret"
fi
if grep -q 'smoke-agent-token-7777' "${WORK_DIR}/wakeup-list.json"; then
    fail "wakeup list --json leaked the agent_webhook token"
fi
extract_wakeup_id() {
    python3 - "${WORK_DIR}/wakeup-list.json" "$1" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
name = sys.argv[2]
def walk(o):
    if isinstance(o, dict):
        if o.get("name") == name and (o.get("id") or o.get("wakeup_id")):
            return o.get("id") or o.get("wakeup_id")
        for v in o.values():
            found = walk(v)
            if found:
                return found
    elif isinstance(o, list):
        for v in o:
            found = walk(v)
            if found:
                return found
    return ""
print(walk(d) or "")
PY
}
OC_ID="$(extract_wakeup_id openclaw-smoke)"
HERMES_ID="$(extract_wakeup_id hermes-smoke)"
AGENT_HOOK_ID="$(extract_wakeup_id agent-hook-smoke)"
[ -n "${OC_ID}" ] || fail "could not find openclaw-smoke wakeup ID"
[ -n "${HERMES_ID}" ] || fail "could not find hermes-smoke wakeup ID"
[ -n "${AGENT_HOOK_ID}" ] || fail "could not find agent-hook-smoke wakeup ID"

hook_count() {
    python3 - "${MOCK_LOG}" <<'PY'
import json, sys
count = 0
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    try:
        rec = json.loads(line)
    except Exception:
        continue
    if rec.get("path", "").split("?")[0] == "/hook":
        count += 1
print(count)
PY
}

mock_post_count() {
    python3 - "${MOCK_LOG}" <<'PY'
import json, sys
count = 0
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    try:
        rec = json.loads(line)
    except Exception:
        continue
    if rec.get("method") == "POST":
        count += 1
print(count)
PY
}

# Live snapshots with a new high/critical finding must dispatch once; deterministic case
# reconciliation keeps the same case open, so replaying the snapshot must not notify again.
SNAP_PAYLOAD='{"facts":{"host":{"hostname":"paired-smoke"},"firewall":{"backend":"ufw","active":false,"default_inbound":"allow"},"ports":[{"protocol":"tcp","bind_address":"0.0.0.0","port":5432,"process":"postgres","public":true}],"ssh":{"port":22},"docker":{}}}'
post_snapshot() {
    local attempt="$1"
    SNAP_CODE="$(curl -sS --connect-timeout 2 --max-time 15 -o "${WORK_DIR}/snap-${attempt}.json" -w '%{http_code}' \
        -H "Authorization: Bearer ${PAIRED_TOKEN}" -H "Content-Type: application/json" \
        -d "${SNAP_PAYLOAD}" "${BOOT_URL}/api/v1/ingest/snapshot")" || fail "POST /api/v1/ingest/snapshot failed"
    [ "${SNAP_CODE}" = "200" ] || { cat "${WORK_DIR}/snap-${attempt}.json" >&2 || true; fail "snapshot ${attempt} returned HTTP ${SNAP_CODE}"; }
}
post_snapshot 1
j=0
while [ "$j" -lt 75 ]; do
    "$CLI_BIN" wakeup history >"${WORK_DIR}/wakeup-history.txt" 2>/dev/null || true
    grep -Eqi 'sent' "${WORK_DIR}/wakeup-history.txt" && break
    sleep 0.2
    j=$((j + 1))
done
grep -Eqi 'sent' "${WORK_DIR}/wakeup-history.txt" \
    || fail "first snapshot did not produce a sent wakeup"
prev_snap_count=""
stable_snap=0
j=0
while [ "$j" -lt 75 ]; do
    n="$(mock_post_count)"
    if [ "${n}" -gt 0 ]; then
        if [ "${n}" = "${prev_snap_count}" ]; then
            stable_snap=$((stable_snap + 1))
        else
            stable_snap=0
            prev_snap_count="${n}"
        fi
        [ "${stable_snap}" -ge 5 ] && break
    fi
    sleep 0.2
    j=$((j + 1))
done
[ "${prev_snap_count:-0}" -gt 0 ] || fail "first snapshot delivered no wakeup webhooks"
SNAP_HOOK_N1="$(mock_post_count)"
post_snapshot 2
sleep 6
SNAP_HOOK_N2="$(mock_post_count)"
[ "${SNAP_HOOK_N2}" = "${SNAP_HOOK_N1}" ] \
    || fail "repeat snapshot re-dispatched wakeup webhooks (${SNAP_HOOK_N1} -> ${SNAP_HOOK_N2})"

"$CLI_BIN" wakeup test "${OC_ID}" >/dev/null || fail "vulnfrog wakeup test (openclaw) failed"
"$CLI_BIN" wakeup test "${HERMES_ID}" >/dev/null || fail "vulnfrog wakeup test (hermes) failed"
"$CLI_BIN" wakeup test "${AGENT_HOOK_ID}" >/dev/null || fail "vulnfrog wakeup test (agent_webhook) failed"

# Wait for the real case-scoped wakeup outbox delivery to mint and send a header-only MCP token.
minted_token_ready=0
i=0
while [ "$i" -lt 75 ]; do
    if python3 - "${MOCK_LOG}" <<'PY'
import json, sys
records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
if any((r.get("headers") or {}).get("x-vulnfrog-mcp-token", "").startswith("vfo_") for r in records):
    raise SystemExit(0)
raise SystemExit(1)
PY
    then
        minted_token_ready=1
        break
    fi
    sleep 0.2
    i=$((i + 1))
done
[ "${minted_token_ready}" -eq 1 ] || fail "real case wakeup dispatch did not deliver an X-Vulnfrog-MCP-Token header"

MCP_TOKEN="$(python3 - "${MOCK_LOG}" "${WORK_DIR}/wakeup-minted.json" <<'PY'
import hashlib, hmac, json, sys
from datetime import datetime, timezone

records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]

def recs(path):
    return [r for r in records if r["path"].split("?")[0] == path]

def assert_no_token_leak(raw):
    assert "vfo_" not in raw, f"MCP token leaked into wakeup body: {raw}"
    assert "smoke-oc-token-9999" not in raw, raw
    assert "smoke-hermes-secret-8888" not in raw, raw
    assert "smoke-agent-token-7777" not in raw, raw

oc = recs("/hooks/agent")
assert oc, "no OpenClaw /hooks/agent request recorded"
for r in oc:
    assert_no_token_leak(r["body"])
    body = json.loads(r["body"])
    assert body.get("agentId") == "soc", body
last_oc = oc[-1]
assert last_oc["headers"].get("authorization") == "Bearer smoke-oc-token-9999", last_oc["headers"]
assert last_oc["headers"].get("idempotency-key"), "missing Idempotency-Key"
assert "x-vulnfrog-mcp-token" not in last_oc["headers"], "OpenClaw received an MCP token header"

hermes = recs("/hermes")
assert hermes, "no Hermes /hermes request recorded"
for r in hermes:
    assert_no_token_leak(r["body"])
    expected = "sha256=" + hmac.new(
        b"smoke-hermes-secret-8888", r["body"].encode("utf-8"), hashlib.sha256
    ).hexdigest()
    assert r["headers"].get("x-vulnfrog-signature") == expected, r["headers"]
    assert r["headers"].get("x-hub-signature-256") == expected, r["headers"]
last_hermes = hermes[-1]
assert "x-vulnfrog-mcp-token" not in last_hermes["headers"], "wakeup test sent an MCP token header"
last_hermes_body = json.loads(last_hermes["body"])
last_mcp = last_hermes_body.get("mcp") or {}
assert last_mcp.get("resource", "").endswith("/mcp"), last_mcp
assert not last_mcp.get("token"), last_mcp
assert not last_mcp.get("token_expires_at"), last_mcp
assert "smoke-hermes-secret-8888" not in (last_hermes_body.get("prompt") or "")

agent = recs("/agent-hook")
assert agent, "no agent_webhook /agent-hook request recorded"
for r in agent:
    assert_no_token_leak(r["body"])
last_agent = agent[-1]
assert last_agent["headers"].get("authorization") == "Bearer smoke-agent-token-7777", last_agent["headers"]
assert "x-vulnfrog-mcp-token" not in last_agent["headers"], "wakeup test sent an MCP token header"
last_agent_body = json.loads(last_agent["body"])
last_agent_mcp = last_agent_body.get("mcp") or {}
assert not last_agent_mcp.get("token"), last_agent_mcp
assert not last_agent_mcp.get("token_expires_at"), last_agent_mcp

# Real case dispatch mints a case-scoped token delivered only via X-Vulnfrog-MCP-Token.
minted = [r for r in records if (r.get("headers") or {}).get("x-vulnfrog-mcp-token", "").startswith("vfo_")]
assert minted, "real case wakeup dispatch did not deliver X-Vulnfrog-MCP-Token"
for r in reversed(minted):
    body = json.loads(r["body"])
    mcp = body.get("mcp") or {}
    if not (mcp.get("token_expires_at") and mcp.get("resource", "").endswith("/mcp")):
        continue
    case_id = body.get("case_id") or ""
    resource_uri = body.get("resource_uri") or ""
    assert case_id, body
    assert resource_uri == "vulnfrog://cases/" + case_id, body
    token = r["headers"]["x-vulnfrog-mcp-token"]
    assert token not in r["body"], "MCP token embedded in wakeup body"
    assert not mcp.get("token"), f"MCP token field present in body mcp: {mcp}"
    expires_at = mcp.get("token_expires_at") or ""
    expires = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    remaining = (expires - datetime.now(timezone.utc)).total_seconds()
    assert 600 <= remaining <= 960, remaining
    json.dump(
        {"token": token, "case_id": case_id, "resource_uri": resource_uri, "path": r["path"]},
        open(sys.argv[2], "w", encoding="utf-8"),
    )
    print(token)
    break
else:
    raise AssertionError("no minted case wakeup token with expiry/resource metadata")
PY
)" || fail "OpenClaw/Hermes/agent_webhook wakeup payloads or case token delivery invalid"
printf '%s' "${MCP_TOKEN}" | grep -q '^vfo_' || fail "could not extract minted case-scoped MCP token"
MCP_CASE_ID="$(python3 - "${WORK_DIR}/wakeup-minted.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["case_id"])
PY
)"
MCP_RESOURCE_URI="$(python3 - "${WORK_DIR}/wakeup-minted.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["resource_uri"])
PY
)"
[ -n "${MCP_CASE_ID}" ] && [ -n "${MCP_RESOURCE_URI}" ] || fail "minted case token metadata missing case_id/resource_uri"

mcp_call_token() {
    local token="$1" payload="$2" out="$3" label="$4" code
    code="$(curl -sS --connect-timeout 2 --max-time 10 -o "${out}" -w '%{http_code}' \
        -H "Authorization: Bearer ${token}" \
        -H "Content-Type: application/json" \
        -H "Accept: application/json, text/event-stream" \
        -d "${payload}" \
        "${BOOT_URL}/mcp")" || fail "POST /mcp ${label} request failed"
    printf '%s' "${code}"
}

TOKEN_HOSTS_CODE="$(mcp_call_token "${MCP_TOKEN}" \
    '{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}' \
    "${WORK_DIR}/token-hosts.json" "wakeup token list_hosts")"
[ "${TOKEN_HOSTS_CODE}" = "200" ] || fail "wakeup MCP token list_hosts returned HTTP ${TOKEN_HOSTS_CODE}"
python3 - "${WORK_DIR}/token-hosts.json" <<'PY' || fail "wakeup MCP case token was allowed to call list_hosts"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("error"), f"case token tools/call list_hosts was not denied: {d}"
assert "hosts" not in d, d
PY

TOKEN_SUPPRESS_CODE="$(mcp_call_token "${MCP_TOKEN}" \
    '{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"suppress_finding","arguments":{"fingerprint":"x","reason":"smoke"}}}' \
    "${WORK_DIR}/token-suppress.json" "wakeup token suppress_finding")"
[ "${TOKEN_SUPPRESS_CODE}" = "200" ] || fail "wakeup MCP token suppress_finding returned HTTP ${TOKEN_SUPPRESS_CODE}"
python3 - "${WORK_DIR}/token-suppress.json" <<'PY' || fail "wakeup MCP token was allowed to suppress findings"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
result = d.get("result") or {}
denied = bool(d.get("error")) or result.get("isError") is True
assert denied, f"suppress_finding was not denied: {d}"
PY

CASE_READ_PAYLOAD="$(python3 - "${MCP_RESOURCE_URI}" <<'PY'
import json, sys
print(json.dumps({"jsonrpc": "2.0", "id": 23, "method": "resources/read", "params": {"uri": sys.argv[1]}}))
PY
)"
TOKEN_CASE_READ_CODE="$(mcp_call_token "${MCP_TOKEN}" \
    "${CASE_READ_PAYLOAD}" "${WORK_DIR}/token-case-read.json" "wakeup token resources/read assigned case")"
[ "${TOKEN_CASE_READ_CODE}" = "200" ] || fail "wakeup MCP token resources/read assigned case returned HTTP ${TOKEN_CASE_READ_CODE}"
python3 - "${WORK_DIR}/token-case-read.json" "${MCP_CASE_ID}" <<'PY' || fail "wakeup MCP token could not read its assigned case resource"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert not d.get("error"), d.get("error")
result = d.get("result") or {}
contents = result.get("contents") or []
assert contents, result
payload = json.loads(contents[0].get("text") or "{}")
assert payload.get("case_id") == sys.argv[2], (payload.get("case_id"), sys.argv[2])
PY

EVIDENCE_READ_PAYLOAD="$(python3 - "${MCP_RESOURCE_URI}" <<'PY'
import json, sys
print(json.dumps({"jsonrpc": "2.0", "id": 24, "method": "resources/read", "params": {"uri": sys.argv[1] + "/evidence"}}))
PY
)"
TOKEN_EVIDENCE_READ_CODE="$(mcp_call_token "${MCP_TOKEN}" \
    "${EVIDENCE_READ_PAYLOAD}" "${WORK_DIR}/token-evidence-read.json" "wakeup token resources/read assigned case evidence")"
[ "${TOKEN_EVIDENCE_READ_CODE}" = "200" ] || fail "wakeup MCP token resources/read case evidence returned HTTP ${TOKEN_EVIDENCE_READ_CODE}"
python3 - "${WORK_DIR}/token-evidence-read.json" "${MCP_CASE_ID}" <<'PY' || fail "wakeup MCP token could not read its assigned case evidence resource"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert not d.get("error"), d.get("error")
result = d.get("result") or {}
assert result.get("contents"), result
assert sys.argv[2] in (result.get("contents") or [{}])[0].get("text", ""), result
PY

CROSS_CASE_PAYLOAD="$(python3 - <<'PY'
import json
print(json.dumps({"jsonrpc": "2.0", "id": 25, "method": "resources/read", "params": {"uri": "vulnfrog://cases/case_not_assigned"}}))
PY
)"
TOKEN_CROSS_CODE="$(mcp_call_token "${MCP_TOKEN}" \
    "${CROSS_CASE_PAYLOAD}" "${WORK_DIR}/token-cross.json" "wakeup token resources/read cross-case")"
[ "${TOKEN_CROSS_CODE}" = "200" ] || fail "wakeup MCP token cross-case resource read returned HTTP ${TOKEN_CROSS_CODE}"
python3 - "${WORK_DIR}/token-cross.json" <<'PY' || fail "wakeup MCP token escaped its assigned case resource"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
error = d.get("error") or {}
assert error.get("code") == -32024, f"cross-case read was not denied with -32024: {d}"
PY

TOKEN_CROSS_WS_CODE="$(curl -sS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/token-cross-ws.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${MCP_TOKEN}" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d "${CASE_READ_PAYLOAD}" \
    "${BOOT_URL}/mcp?workspace=ws_staging")" || fail "wakeup MCP token cross-workspace request failed"
[ "${TOKEN_CROSS_WS_CODE}" = "403" ] || fail "wakeup MCP token workspace override returned HTTP ${TOKEN_CROSS_WS_CODE}, want 403"

# --- v0.9.0 behavioral agentic-attack detection, eBPF canary traps, wakeup once --------
# The enrolled server policy provides the inherited triage prompt and the canary trap path.
"$CLI_BIN" policy set \
    --default-triage-prompt "SMOKE_TRIAGE_DEFAULT case={{case_id}} uri={{resource_uri}}" \
    --canary-paths "/tmp/smoke-canary.txt" \
    --json >"${WORK_DIR}/boot-policy.json" || fail "vulnfrog policy set (enrolled server) failed"

"$CLI_BIN" wakeup create --name smoke-once-wakeup --type agent_webhook \
    --target-url "${MOCK_BASE}/hook" --min-severity high --events runtime_detection \
    --repeat-mode once --json >"${WORK_DIR}/wakeup-once.json" \
    || fail "vulnfrog wakeup create (repeat_mode once) failed"
python3 - "${WORK_DIR}/wakeup-once.json" <<'PY' || fail "wakeup create (repeat_mode once) JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
w = d.get("wakeup") or {}
assert w.get("name") == "smoke-once-wakeup", w
assert w.get("id"), w
assert w.get("repeat_mode") == "once", w
PY

hook_marker_count() {
    python3 - "${MOCK_LOG}" <<'PY'
import json, sys
count = 0
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    try:
        rec = json.loads(line)
    except Exception:
        continue
    if rec.get("path", "").split("?")[0] != "/hook":
        continue
    try:
        body = json.loads(rec.get("body") or "{}")
    except Exception:
        continue
    if "SMOKE_TRIAGE_DEFAULT" in (body.get("prompt") or ""):
        count += 1
print(count)
PY
}

post_runtime_file() {
    local payload_file="$1" out="$2" label="$3" code
    code="$(curl -sS --connect-timeout 2 --max-time 20 -o "${out}" -w '%{http_code}' \
        -H "Authorization: Bearer ${PAIRED_TOKEN}" \
        -H "Content-Type: application/json" \
        --data-binary @"${payload_file}" \
        "${BOOT_URL}/api/v1/agent/runtime")" || fail "POST /api/v1/agent/runtime ${label} request failed"
    [ "${code}" = "200" ] || { cat "${out}" >&2 || true; fail "POST /api/v1/agent/runtime ${label} returned HTTP ${code}"; }
}

# Six distinct host-discovery probes from one UID in a single batch trigger ARTEX recon burst.
cat >"${WORK_DIR}/recon-payload.json" <<'JSON'
{"events":[
  {"kind":"exec","comm":"whoami","uid":1000,"pid":6101,"ppid":6000},
  {"kind":"exec","comm":"id","uid":1000,"pid":6102,"ppid":6000},
  {"kind":"exec","comm":"uname","uid":1000,"pid":6103,"ppid":6000},
  {"kind":"exec","comm":"ps","uid":1000,"pid":6104,"ppid":6000},
  {"kind":"exec","comm":"env","uid":1000,"pid":6105,"ppid":6000},
  {"kind":"exec","comm":"ss","uid":1000,"pid":6106,"ppid":6000}
]}
JSON
post_runtime_file "${WORK_DIR}/recon-payload.json" "${WORK_DIR}/recon.json" "recon burst"
python3 - "${WORK_DIR}/recon.json" <<'PY' || fail "recon burst batch created no findings"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("accepted") == 6, d
assert d.get("findings_created", 0) >= 1, d
PY
"$CLI_BIN" findings --category runtime --status open --limit 500 --json >"${WORK_DIR}/runtime-findings.json" \
    || fail "vulnfrog findings --category runtime failed"
python3 - "${WORK_DIR}/runtime-findings.json" <<'PY' || fail "runtime-agentic-recon-burst finding missing"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
rules = {f.get("rule_id") for f in (d.get("findings") or [])}
assert "runtime-agentic-recon-burst" in rules, sorted(rules)
PY

# A canary trap file read adds a canary stage; with recon still hot it completes the kill chain.
cat >"${WORK_DIR}/canary-payload.json" <<'JSON'
{"events":[
  {"kind":"file_open","comm":"cat","exe":"/usr/bin/cat","file_path":"/tmp/smoke-canary.txt","uid":1000,"pid":6200,"ppid":6100}
]}
JSON
post_runtime_file "${WORK_DIR}/canary-payload.json" "${WORK_DIR}/canary.json" "canary trap"
python3 - "${WORK_DIR}/canary.json" <<'PY' || fail "canary trap batch created no findings"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("accepted") == 1, d
assert d.get("findings_created", 0) >= 2, d
PY
"$CLI_BIN" findings --category runtime --status open --limit 500 --json >"${WORK_DIR}/runtime-findings2.json" \
    || fail "vulnfrog findings --category runtime failed after canary"
python3 - "${WORK_DIR}/runtime-findings2.json" <<'PY' || fail "canary/attack-chain runtime findings missing"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
findings = d.get("findings") or []
by_rule = {}
for f in findings:
    by_rule.setdefault(f.get("rule_id"), []).append(f)
for rule in ("runtime-canary-access", "runtime-agentic-attack-chain"):
    assert rule in by_rule, (rule, sorted(by_rule))
    assert any(str(f.get("severity")) == "critical" for f in by_rule[rule]), by_rule[rule]
assert any(f.get("rule_id") == "runtime-agentic-recon-burst" for f in findings), sorted(by_rule)
PY

# Wakeups deliver asynchronously; wait for the inherited-prompt deliveries to settle.
hook_ready=0
prev_count=""
stable=0
i=0
while [ "$i" -lt 150 ]; do
    n="$(hook_count)"
    if [ "${n}" -gt 0 ] && [ "$(hook_marker_count)" -gt 0 ]; then
        if [ "${n}" = "${prev_count}" ]; then
            stable=$((stable + 1))
        else
            stable=0
            prev_count="${n}"
        fi
        if [ "${stable}" -ge 5 ]; then
            hook_ready=1
            break
        fi
    fi
    sleep 0.1
    i=$((i + 1))
done
if [ "${hook_ready}" -ne 1 ]; then
    tail -n 20 "${MOCK_LOG}" >&2 || true
    fail "canary wakeups did not reach the webhook receiver with the inherited triage prompt"
fi
N1="$(hook_count)"
python3 - "${MOCK_LOG}" <<'PY' || fail "canary wakeup payload did not inherit the workspace triage prompt"
import json, sys
hooks = []
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    try:
        rec = json.loads(line)
    except Exception:
        continue
    if rec.get("path", "").split("?")[0] != "/hook":
        continue
    try:
        hooks.append(json.loads(rec.get("body") or "{}"))
    except Exception:
        continue
assert hooks, "no /hook deliveries recorded"
assert all(h.get("case_id") for h in hooks), hooks
assert all((h.get("evidence") or {}).get("resource_uri", "").startswith("vulnfrog://cases/") for h in hooks), hooks
assert all(h.get("event") == "runtime_detection" for h in hooks), [h.get("event") for h in hooks]
prompts = [h.get("prompt") or "" for h in hooks]
assert all("SMOKE_TRIAGE_DEFAULT" in p for p in prompts), prompts
for p in prompts:
    assert "case=" in p and "uri=vulnfrog://cases/" in p, p
    assert "/tmp/smoke-canary.txt" not in p and "smoke-canary" not in p, p
    assert "host=" not in p and "rule=" not in p, p
PY

# Replaying the exact same canary finding must not deliver another webhook.
post_runtime_file "${WORK_DIR}/canary-payload.json" "${WORK_DIR}/canary-dup.json" "canary duplicate"
sleep 6
N2="$(hook_count)"
[ "${N2}" = "${N1}" ] || fail "repeat_mode once re-sent a duplicate canary wakeup (${N1} -> ${N2})"

# --- v0.20.0 CBOM export, scan-gate CLI, and completion -------------------------------------
"$CLI_BIN" crypto cbom >"${WORK_DIR}/smoke-cbom.json" || fail "vulnfrog crypto cbom failed"
python3 - "${WORK_DIR}/smoke-cbom.json" <<'PY' || fail "crypto cbom JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("bomFormat") == "CycloneDX", d
assert d.get("specVersion") == "1.6", d
PY

# --- v0.21.0 offline detection, universal ingest, and compliance framework catalogs ----------
cat >"${WORK_DIR}/v021-rule.yaml" <<'YAML'
rules:
  - id: root-actor-smoke
    title: Root actor event
    severity: high
    source: logs
    condition:
      field: actor
      op: eq
      value: root
YAML
"$CLI_BIN" rules validate --file "${WORK_DIR}/v021-rule.yaml" --json >"${WORK_DIR}/v021-rule.json" \
    || fail "vulnfrog rules validate --json failed for a valid native YAML rule"
python3 - "${WORK_DIR}/v021-rule.json" <<'PY' || fail "v0.21.0 rules validate JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("valid") is True, d
assert d.get("format") == "yaml", d
assert d.get("rule_count") == 1, d
rules = d.get("rules") or []
assert len(rules) == 1 and rules[0].get("id") == "root-actor-smoke", rules
PY

cat >"${WORK_DIR}/v021-events.jsonl" <<'JSONL'
{"source":"smoke","category":"auth","severity":"high","actor":"root","message":"root login smoke"}
JSONL
"$CLI_BIN" ingest --format json --input "${WORK_DIR}/v021-events.jsonl" --dry-run --json \
    >"${WORK_DIR}/v021-ingest.json" \
    || fail "vulnfrog ingest --format json --dry-run --json failed"
python3 - "${WORK_DIR}/v021-ingest.json" <<'PY' || fail "v0.21.0 ingest dry-run JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("format") == "json", d
assert d.get("dry_run") is True, d
assert d.get("parsed") == 1, d
assert d.get("parse_errors") == 0, d
PY

"$CLI_BIN" compliance frameworks --json >"${WORK_DIR}/v021-frameworks.json" \
    || fail "vulnfrog compliance frameworks --json failed"
python3 - "${WORK_DIR}/v021-frameworks.json" <<'PY' || fail "v0.21.0 compliance frameworks JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
frameworks = d.get("frameworks") or []
assert len(frameworks) == 7, [f.get("id") for f in frameworks]
ids = {f.get("id") for f in frameworks if isinstance(f, dict)}
for want in ("cis_ubuntu", "cis_rhel", "cis_debian", "soc2", "iso27001", "pci_dss_v4", "hipaa"):
    assert want in ids, (want, sorted(ids))
PY

cat >"${WORK_DIR}/smoke-scan-gate-input.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"bom-ref":"c1","type":"library","name":"openssl","version":"3.0.13","purl":"pkg:deb/debian/openssl@3.0.13"}],"vulnerabilities":[{"id":"CVE-2024-0001","ratings":[{"severity":"low"}],"affects":[{"ref":"c1"}]}]}
JSON
"$CLI_BIN" scan-gate --input "${WORK_DIR}/smoke-scan-gate-input.json" --format cyclonedx-json \
    --fail-on-unknown=false --output json >"${WORK_DIR}/smoke-scan-gate-output.json" \
    || fail "vulnfrog scan-gate failed"
python3 - "${WORK_DIR}/smoke-scan-gate-output.json" <<'PY' || fail "scan-gate evaluation JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("decision") in ("pass", "fail", "unknown"), d
assert d.get("complete") is True, d
assert isinstance(d.get("violations"), list), d
PY

COMPLETION_BASH="$("$CLI_BIN" completion bash 2>&1)" || fail "vulnfrog completion bash failed"
for cmd in scan-gate cases maintenance cbom config; do
    printf '%s\n' "${COMPLETION_BASH}" | grep -q -- "${cmd}" \
        || fail "vulnfrog completion bash does not mention ${cmd}"
done

# --- v0.20.0 cases + maintenance windows CLI workflow --------------------------------------
"$CLI_BIN" cases list --json >"${WORK_DIR}/smoke-cases.json" || fail "vulnfrog cases list --json failed"
SMOKE_CASE_ID="$(python3 - "${WORK_DIR}/smoke-cases.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
cases = d.get("cases") or []
assert cases, "server has no cases for cases CLI smoke"
open_cases = [c for c in cases if c.get("state") == "open"]
assert open_cases, f"no open cases for cases CLI smoke: {[c.get('state') for c in cases]}"
print(open_cases[0]["id"])
PY
)" || fail "cases list --json did not include an open case"
"$CLI_BIN" cases show "${SMOKE_CASE_ID}" --json >"${WORK_DIR}/smoke-case-show.json" \
    || fail "vulnfrog cases show failed"
python3 - "${WORK_DIR}/smoke-case-show.json" "${SMOKE_CASE_ID}" <<'PY' || fail "cases show JSON invalid"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
c = d.get("case") or {}
assert c.get("id") == sys.argv[2], c
assert isinstance(d.get("findings"), list), d
assert isinstance(d.get("changes"), list), d
PY
"$CLI_BIN" cases ack "${SMOKE_CASE_ID}" --json >"${WORK_DIR}/smoke-case-ack.json" \
    || fail "vulnfrog cases ack failed"
CASE_VERSION="$(python3 - "${WORK_DIR}/smoke-case-ack.json" "${SMOKE_CASE_ID}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
c = d.get("case") or {}
assert c.get("id") == sys.argv[2], c
assert c.get("version", 0) >= 2, c
print(c["version"])
PY
)" || fail "cases ack JSON invalid"
"$CLI_BIN" cases link-change "${SMOKE_CASE_ID}" \
    --phase proposed --kind commit \
    --repo "github.com/smoke/vulnfrog" --change-ref "smoke1234" \
    --commit "sha1:$(python3 -c 'print("a" * 40)')" \
    --expected-version "${CASE_VERSION}" --idempotency-key "smoke-${SMOKE_CASE_ID}-1" --json \
    >"${WORK_DIR}/smoke-case-link.json" || fail "vulnfrog cases link-change failed"
"$CLI_BIN" cases link-change "${SMOKE_CASE_ID}" \
    --phase proposed --kind commit \
    --repo "github.com/smoke/vulnfrog" --change-ref "smoke1234" \
    --commit "sha1:$(python3 -c 'print("a" * 40)')" \
    --expected-version "${CASE_VERSION}" --idempotency-key "smoke-${SMOKE_CASE_ID}-1" --json \
    >"${WORK_DIR}/smoke-case-link-replay.json" || fail "vulnfrog cases link-change replay failed"
python3 - "${WORK_DIR}/smoke-case-link.json" "${WORK_DIR}/smoke-case-link-replay.json" "${SMOKE_CASE_ID}" <<'PY' || fail "cases link-change JSON invalid"
import json, sys
first = json.load(open(sys.argv[1], encoding="utf-8"))
replay = json.load(open(sys.argv[2], encoding="utf-8"))
assert first.get("case_id") == sys.argv[3] and first.get("change_id"), first
assert first.get("phase") == "proposed" and first.get("idempotent") is False, first
assert replay.get("change_id") == first["change_id"] and replay.get("idempotent") is True, replay
assert replay.get("case_version", 0) >= 1, replay
PY

"$CLI_BIN" maintenance create --scope workspace --starts now --duration 2h \
    --reason "smoke patch window" --json >"${WORK_DIR}/smoke-maint-create.json" \
    || fail "vulnfrog maintenance create failed"
MAINT_ID="$(python3 - "${WORK_DIR}/smoke-maint-create.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
w = d.get("maintenance_window") or {}
assert w.get("id"), d
assert w.get("scope") == "workspace" and w.get("reason") == "smoke patch window", w
print(w["id"])
PY
)" || fail "maintenance create JSON invalid"
"$CLI_BIN" maintenance list --json >"${WORK_DIR}/smoke-maint-list.json" \
    || fail "vulnfrog maintenance list failed"
python3 - "${WORK_DIR}/smoke-maint-list.json" "${MAINT_ID}" <<'PY' || fail "maintenance list missing created window"
import json, sys
windows = json.load(open(sys.argv[1], encoding="utf-8")).get("maintenance_windows") or []
assert any(w.get("id") == sys.argv[2] for w in windows), windows
PY
"$CLI_BIN" maintenance cancel "${MAINT_ID}" --json >"${WORK_DIR}/smoke-maint-cancel.json" \
    || fail "vulnfrog maintenance cancel failed"
"$CLI_BIN" maintenance list --json >"${WORK_DIR}/smoke-maint-list-after.json" \
    || fail "vulnfrog maintenance list after cancel failed"
python3 - "${WORK_DIR}/smoke-maint-list-after.json" "${MAINT_ID}" <<'PY' || fail "cancelled maintenance window still active"
import json, sys
windows = json.load(open(sys.argv[1], encoding="utf-8")).get("maintenance_windows") or []
assert not any(w.get("id") == sys.argv[2] for w in windows), windows
PY
"$CLI_BIN" maintenance list --all --json >"${WORK_DIR}/smoke-maint-list-all.json" \
    || fail "vulnfrog maintenance list --all failed"
python3 - "${WORK_DIR}/smoke-maint-list-all.json" "${MAINT_ID}" <<'PY' || fail "cancelled maintenance window missing from --all list"
import json, sys
windows = json.load(open(sys.argv[1], encoding="utf-8")).get("maintenance_windows") or []
matches = [w for w in windows if w.get("id") == sys.argv[2]]
assert matches and matches[0].get("cancelled_ms"), windows
PY

# The installer advertises the new canary trap flag plus server URLs and the `--server` flag.
curl -fsS --connect-timeout 2 --max-time 10 -o "${WORK_DIR}/install.sh" "${BOOT_URL}/install.sh" || fail "GET /install.sh failed"
grep -q -- '--canary-path' "${WORK_DIR}/install.sh" || fail "GET /install.sh does not mention --canary-path"
grep -q -- '--server' "${WORK_DIR}/install.sh" || fail "GET /install.sh does not mention --server"
grep -q 'server_url:' "${WORK_DIR}/install.sh" || fail "GET /install.sh does not write server_url:"

# --- v0.8.0 declarative server.yaml startup reconciliation ----------------------------------
export DECL_PD_KEY="decl-pd-secret-7777"
export DECL_OC_TOKEN="decl-oc-token-6666"
cat >"${WORK_DIR}/decl-server.yaml" <<EOF
server:
  listen_addr: "127.0.0.1:${DECL_PORT}"
  base_url: "${DECL_URL}"
  db_path: "${WORK_DIR}/decl.db"
  session_secret: "smoke-decl-session-secret"
declarative:
  workspaces:
    - slug: "decl"
      name: "Declarative Smoke"
      policy:
        min_alert_severity: "high"
        fedramp_mode: true
        compliance_baseline: "fedramp_moderate"
        default_triage_prompt: "DECL_TRIAGE_DEFAULT investigate {{case_id}} via {{resource_uri}}"
        canary_paths:
          - "/etc/vulnfrog/canary-creds.txt"
          - "/tmp/decl-canary.txt"
  roles:
    - workspace: "ws_decl"
      name: "decl-reader"
      description: "Declarative smoke reader"
      permissions:
        - "hosts:read"
        - "findings:read"
  alert_channels:
    - workspace: "ws_decl"
      name: "decl-pager"
      type: "pagerduty"
      enabled: true
      min_severity: "high"
      config:
        routing_key: "\${DECL_PD_KEY}"
  wakeups:
    - workspace: "ws_decl"
      name: "decl-openclaw"
      target_type: "openclaw"
      min_severity: "high"
      include_mcp_token: false
      repeat_mode: "once"
      config:
        url: "https://openclaw.example.test/hooks/agent"
        token: "\${DECL_OC_TOKEN}"
EOF

"$CLI_BIN" server init --config "${WORK_DIR}/decl-server.yaml" --email "decl@example.test" >/dev/null \
    || fail "declarative server init failed"
DECL_WS_OUT="$("$CLI_BIN" server workspace create --config "${WORK_DIR}/decl-server.yaml" \
    --name "Declarative Smoke" --slug "decl" 2>&1)" || fail "declarative workspace create failed"
printf '%s\n' "${DECL_WS_OUT}" | grep -q 'ws_decl' || fail "declarative workspace create did not report ws_decl"
DECL_KEY_OUT="$("$CLI_BIN" server key create --config "${WORK_DIR}/decl-server.yaml" \
    --workspace "ws_decl" --name "decl-smoke" --scopes "read,write" 2>&1)" || fail "declarative key create failed"
DECL_KEY="$(printf '%s\n' "${DECL_KEY_OUT}" | grep -Eo 'vfk_[A-Za-z0-9_-]+' | head -n 1 || true)"
[ -n "${DECL_KEY}" ] || fail "declarative key create did not print a vfk_ key"

start_decl_server() {
    "$CLI_BIN" serve --config "${WORK_DIR}/decl-server.yaml" >"${WORK_DIR}/decl-server.log" 2>&1 &
    DECL_SERVER_PID=$!
    local decl_ready=0 j=0
    while [ "$j" -lt 75 ]; do
        if ! kill -0 "${DECL_SERVER_PID}" 2>/dev/null; then
            break
        fi
        if curl -fsS --connect-timeout 2 --max-time 10 "${DECL_URL}/api/v1/health" >/dev/null 2>&1; then
            decl_ready=1
            break
        fi
        sleep 0.2
        j=$((j + 1))
    done
    if [ "${decl_ready}" -ne 1 ]; then
        cat "${WORK_DIR}/decl-server.log" >&2 || true
        fail "declarative server did not become healthy at ${DECL_URL}"
    fi
}

stop_decl_server() {
    if [ -n "${DECL_SERVER_PID}" ] && kill -0 "${DECL_SERVER_PID}" 2>/dev/null; then
        kill "${DECL_SERVER_PID}" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "${DECL_SERVER_PID}" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "${DECL_SERVER_PID}" 2>/dev/null; then
            kill -9 "${DECL_SERVER_PID}" 2>/dev/null || true
        fi
        wait "${DECL_SERVER_PID}" 2>/dev/null || true
    fi
    DECL_SERVER_PID=""
}

fetch_decl_state() {
    local suffix="$1" name="${1#/}"
    name="${name//\//_}"
    curl -fsS --connect-timeout 2 --max-time 10 \
        -H "Authorization: Bearer ${DECL_KEY}" "${DECL_URL}${suffix}" >"${WORK_DIR}/decl-${name}.json" \
        || fail "declarative REST fetch ${suffix} failed"
}

verify_decl_state() {
    local phase="$1"
    fetch_decl_state "/api/v1/workspaces"
    fetch_decl_state "/api/v1/policy"
    fetch_decl_state "/api/v1/roles"
    fetch_decl_state "/api/v1/alert-channels"
    fetch_decl_state "/api/v1/wakeups"
    curl -fsS --connect-timeout 2 --max-time 10 \
        -H "Authorization: Bearer ${DECL_KEY}" \
        "${DECL_URL}/api/v1/audit?action=policy.update&limit=50" >"${WORK_DIR}/decl-audit-policy.json" \
        || fail "declarative audit fetch failed"
    python3 - "${phase}" "${WORK_DIR}" <<'PY' || fail "declarative ${phase} state invalid"
import json, sys
phase, work = sys.argv[1], sys.argv[2]

def load(name):
    return json.load(open(f"{work}/decl-{name}.json", encoding="utf-8"))

def items(doc, *keys):
    for key in keys:
        if isinstance(doc, dict) and isinstance(doc.get(key), list):
            return doc[key]
    return doc if isinstance(doc, list) else []

workspaces = items(load("api_v1_workspaces"), "workspaces")
assert sum(1 for w in workspaces if w.get("name") == "Declarative Smoke") == 1, workspaces
assert sum(1 for w in workspaces if w.get("id") == "ws_decl") == 1, workspaces

policy_doc = load("api_v1_policy")
policy = policy_doc.get("policy", policy_doc) if isinstance(policy_doc, dict) else {}
assert policy.get("fedramp_mode") is True, policy
assert policy.get("compliance_baseline") == "fedramp_moderate", policy
assert policy.get("default_triage_prompt") == "DECL_TRIAGE_DEFAULT investigate {{case_id}} via {{resource_uri}}", policy
assert policy.get("canary_paths") == ["/etc/vulnfrog/canary-creds.txt", "/tmp/decl-canary.txt"], policy.get("canary_paths")

roles = items(load("api_v1_roles"), "roles")
assert sum(1 for r in roles if r.get("name") == "decl-reader") == 1, roles

channels = items(load("api_v1_alert-channels"), "channels", "alert_channels")
matches = [c for c in channels if c.get("name") == "decl-pager"]
assert len(matches) == 1, channels
routing = (matches[0].get("config") or {}).get("routing_key", "")
assert routing != "decl-pd-secret-7777", "routing_key was not masked"
assert routing == "****7777", routing

wakeups = items(load("api_v1_wakeups"), "wakeups")
matches = [w for w in wakeups if w.get("name") == "decl-openclaw"]
assert len(matches) == 1, wakeups
assert matches[0].get("repeat_mode") == "once", matches[0]
assert matches[0].get("include_mcp_token") is False, matches[0]
token = (matches[0].get("config") or {}).get("token", "")
assert token != "decl-oc-token-6666", "wakeup token was not masked"
assert token == "****6666", token

audit = load("audit-policy")
events = audit.get("events") or []
assert events, "no declarative policy.update audit events"
assert any(
    e.get("source") == "audit"
    and e.get("category") == "policy.update"
    and (e.get("fields") or {}).get("transport") == "declarative"
    and (e.get("fields") or {}).get("outcome") == "success"
    for e in events
), events
PY
}

start_decl_server
verify_decl_state "initial"

stop_decl_server
start_decl_server
verify_decl_state "restart"

"$CLI_BIN" config export --out "${WORK_DIR}/smoke-config-export.yaml" \
    --url "${DECL_URL}" --key "${DECL_KEY}" --workspace "ws_decl" \
    || fail "vulnfrog config export failed"
[ -s "${WORK_DIR}/smoke-config-export.yaml" ] || fail "config export wrote an empty file"
if grep -Eq 'decl-pd-secret-7777|decl-oc-token-6666|smoke-decl-session-secret|vfk_' "${WORK_DIR}/smoke-config-export.yaml"; then
    fail "config export leaked a raw secret"
fi
"$CLI_BIN" config validate --file "${WORK_DIR}/smoke-config-export.yaml" \
    || fail "vulnfrog config validate failed on exported config"
"$CLI_BIN" config apply --file "${WORK_DIR}/smoke-config-export.yaml" --dry-run --json \
    --url "${DECL_URL}" --key "${DECL_KEY}" --workspace "ws_decl" \
    >"${WORK_DIR}/smoke-config-apply.json" || fail "vulnfrog config apply --dry-run failed"
python3 - "${WORK_DIR}/smoke-config-apply.json" <<'PY' || fail "config apply --dry-run did not report an idempotent plan"
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("dry_run") is True, doc
assert doc.get("created") == 0, doc
assert doc.get("updated") == 0, doc
assert doc.get("failed") == 0, doc
items = doc.get("items") or []
expected = {
    ("workspace", "ws_decl"),
    ("policy", "ws_decl"),
    ("role", "decl-reader"),
    ("alert_channel", "decl-pager"),
    ("wakeup", "decl-openclaw"),
}
got = {(it.get("kind"), it.get("workspace") if it.get("kind") in ("workspace", "policy") else it.get("name")) for it in items}
assert got == expected, (got, items)
assert all(it.get("action") == "unchanged" for it in items), items
assert doc.get("unchanged") == len(expected), doc
PY

stop_decl_server

if [ -n "${BOOT_SERVER_PID}" ] && kill -0 "${BOOT_SERVER_PID}" 2>/dev/null; then
    kill "${BOOT_SERVER_PID}" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "${BOOT_SERVER_PID}" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "${BOOT_SERVER_PID}" 2>/dev/null; then
        kill -9 "${BOOT_SERVER_PID}" 2>/dev/null || true
    fi
    wait "${BOOT_SERVER_PID}" 2>/dev/null || true
fi
BOOT_SERVER_PID=""

# --- v0.10.0 agent self-upgrade: help, dry-run, checksum enforcement & atomic replace --------
UPGRADE_HELP="$("$AGENT_BIN" upgrade --help 2>&1)" || fail "vulnfrog-agent upgrade --help failed"
for flag in version download-url sha256 dry-run; do
    printf '%s\n' "${UPGRADE_HELP}" | grep -Eq -- "-${flag}([ =]|$)" \
        || fail "vulnfrog-agent upgrade --help does not document --${flag}"
done

case "$(uname -s)" in
    Darwin) UPG_GOOS="darwin" ;;
    Linux) UPG_GOOS="linux" ;;
    *) fail "vulnfrog-agent upgrade smoke requires linux or darwin" ;;
esac
case "$(uname -m)" in
    arm64|aarch64) UPG_GOARCH="arm64" ;;
    x86_64|amd64) UPG_GOARCH="amd64" ;;
    *) fail "vulnfrog-agent upgrade smoke requires amd64 or arm64" ;;
esac
UPG_ASSET="vulnfrog-agent-${UPG_GOOS}-${UPG_GOARCH}"
UPG_DIR="${WORK_DIR}/upgrade-srv"
mkdir -p "${UPG_DIR}"
python3 - "${UPG_DIR}/${UPG_ASSET}" "${UPG_GOOS}" <<'PY'
import sys
path, goos = sys.argv[1], sys.argv[2]
magic = b"\x7fELF" if goos == "linux" else b"\xcf\xfa\xed\xfe"
with open(path, "wb") as handle:
    handle.write(magic + bytes(range(256)))
PY
UPG_SHA="$(python3 - "${UPG_DIR}/${UPG_ASSET}" <<'PY'
import hashlib, sys
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())
PY
)" || fail "could not hash the fake upgrade asset"
[ -n "${UPG_SHA}" ] || fail "fake upgrade asset hash is empty"
printf '%s  %s\n' "${UPG_SHA}" "${UPG_ASSET}" >"${UPG_DIR}/SHA256SUMS"

python3 - "${UPG_PORT}" "${UPG_DIR}" <<'PY' &
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

port, directory = int(sys.argv[1]), sys.argv[2]

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=directory, **kwargs)

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
UPG_PID=$!
upg_ready=0
i=0
while [ "$i" -lt 50 ]; do
    if ! kill -0 "${UPG_PID}" 2>/dev/null; then
        break
    fi
    if curl -fsS --connect-timeout 1 --max-time 2 "http://127.0.0.1:${UPG_PORT}/SHA256SUMS" >/dev/null 2>&1; then
        upg_ready=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
[ "${upg_ready}" -eq 1 ] || fail "fake upgrade HTTP server did not start on port ${UPG_PORT}"

UPG_URL="http://127.0.0.1:${UPG_PORT}"
FAKE_TARGET="${WORK_DIR}/fake-agent-bin"
printf 'placeholder-agent-binary\n' >"${FAKE_TARGET}"
chmod 700 "${FAKE_TARGET}"
target_sha() {
    python3 - "$1" <<'PY'
import hashlib, sys
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())
PY
}
FAKE_ORIG_SHA="$(target_sha "${FAKE_TARGET}")" || fail "could not hash the placeholder agent binary"

"$AGENT_BIN" upgrade --download-url "${UPG_URL}" --target "${FAKE_TARGET}" --dry-run \
    >"${WORK_DIR}/upgrade-dry.log" 2>&1 \
    || { cat "${WORK_DIR}/upgrade-dry.log" >&2 || true; fail "vulnfrog-agent upgrade --dry-run failed"; }
grep -q 'dry-run: target not modified' "${WORK_DIR}/upgrade-dry.log" \
    || fail "upgrade --dry-run did not report that the target stayed untouched"
[ "$(target_sha "${FAKE_TARGET}")" = "${FAKE_ORIG_SHA}" ] || fail "upgrade --dry-run modified the target"

if "$AGENT_BIN" upgrade --download-url "${UPG_URL}" --target "${FAKE_TARGET}" \
    --sha256 "0000000000000000000000000000000000000000000000000000000000000000" \
    >"${WORK_DIR}/upgrade-badsha.log" 2>&1; then
    fail "vulnfrog-agent upgrade accepted a mismatched SHA-256"
fi
grep -qi 'checksum mismatch' "${WORK_DIR}/upgrade-badsha.log" \
    || fail "upgrade checksum failure did not report a checksum mismatch"
[ "$(target_sha "${FAKE_TARGET}")" = "${FAKE_ORIG_SHA}" ] || fail "failed upgrade altered the target"

"$AGENT_BIN" upgrade --download-url "${UPG_URL}" --target "${FAKE_TARGET}" \
    >"${WORK_DIR}/upgrade-ok.log" 2>&1 \
    || { cat "${WORK_DIR}/upgrade-ok.log" >&2 || true; fail "vulnfrog-agent upgrade failed"; }
[ "$(target_sha "${FAKE_TARGET}")" = "${UPG_SHA}" ] || fail "upgrade did not install the downloaded bytes"
UPG_PERM="$(python3 -c 'import os,sys; print("%o" % (os.stat(sys.argv[1]).st_mode & 0o777))' "${FAKE_TARGET}")" \
    || fail "could not stat the upgraded agent binary"
[ "${UPG_PERM}" = "755" ] || fail "upgraded agent permissions are ${UPG_PERM}, want 755"

if [ -n "${UPG_PID}" ] && kill -0 "${UPG_PID}" 2>/dev/null; then
    kill "${UPG_PID}" 2>/dev/null || true
    wait "${UPG_PID}" 2>/dev/null || true
fi
UPG_PID=""

# --- v0.12.0 guided VPS provisioner: ordered dry-run plan + unsafe target rejection ---------
SETUP_DEPLOY_LOG="${WORK_DIR}/setup-deploy-dryrun.log"
"$CLI_BIN" setup --deploy ops@vps --dry-run >"${SETUP_DEPLOY_LOG}" 2>&1 \
    || { cat "${SETUP_DEPLOY_LOG}" >&2 || true; fail "vulnfrog setup --deploy --dry-run failed"; }
grep -q 'ops@vps' "${SETUP_DEPLOY_LOG}" || fail "setup --deploy dry-run does not mention the target"
python3 - "${SETUP_DEPLOY_LOG}" <<'PY' || fail "setup --deploy dry-run plan is not an ordered numbered plan"
import re, sys
lines = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
steps = [int(m.group(1)) for line in lines if (m := re.match(r"\s*(\d+)\.\s", line))]
assert len(steps) >= 3, steps
assert steps == list(range(1, len(steps) + 1)), steps
PY

SETUP_DEPLOY_ACME_LOG="${WORK_DIR}/setup-deploy-acme-dryrun.log"
"$CLI_BIN" setup --deploy ops@vps --ssh-port 2222 --ssh-identity /tmp/smoke-id \
    --tls acme --base-url "https://vf.example.test" --dry-run \
    >"${SETUP_DEPLOY_ACME_LOG}" 2>&1 \
    || { cat "${SETUP_DEPLOY_ACME_LOG}" >&2 || true; fail "setup --deploy --tls acme --dry-run failed"; }
for needle in 'CAP_NET_BIND_SERVICE' 'https://vf.example.test' '-p 2222' '-i /tmp/smoke-id'; do
    grep -Fq -- "${needle}" "${SETUP_DEPLOY_ACME_LOG}" \
        || fail "setup --deploy --tls acme dry-run does not mention ${needle}"
done

SETUP_DEPLOY_CADDY_LOG="${WORK_DIR}/setup-deploy-caddy-dryrun.log"
"$CLI_BIN" setup --deploy ops@vps --tls caddy --base-url "https://vf.example.test" --dry-run \
    >"${SETUP_DEPLOY_CADDY_LOG}" 2>&1 \
    || { cat "${SETUP_DEPLOY_CADDY_LOG}" >&2 || true; fail "setup --deploy --tls caddy --dry-run failed"; }
grep -q 'Caddyfile' "${SETUP_DEPLOY_CADDY_LOG}" \
    || fail "setup --deploy --tls caddy dry-run does not mention the Caddyfile"

if "$CLI_BIN" setup --deploy 'ops@vps;id' --dry-run >"${WORK_DIR}/setup-deploy-injection.log" 2>&1; then
    fail "setup --deploy accepted a shell-injection target"
fi
grep -Eqi 'invalid|target|host' "${WORK_DIR}/setup-deploy-injection.log" \
    || fail "setup --deploy injection rejection does not explain the invalid target"

# --- v0.10.0 auth tier rate limiting: 429 + Retry-After + X-RateLimit-* ---------------------
RL_HIT=0
for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    RL_CODE="$(curl -sS --connect-timeout 2 --max-time 10 \
        -D "${WORK_DIR}/auth-rl-${attempt}.headers" \
        -o "${WORK_DIR}/auth-rl-${attempt}.json" -w '%{http_code}' \
        -X POST -H "Content-Type: application/json" \
        -d '{"email":"rl@smoke.test","password":"wrong"}' \
        "${BASE_URL}/api/v1/auth/login")" || fail "POST /api/v1/auth/login burst request ${attempt} failed"
    case "${RL_CODE}" in
        401) ;;
        429)
            RL_HIT="${attempt}"
            cp "${WORK_DIR}/auth-rl-${attempt}.headers" "${WORK_DIR}/auth-rl.headers"
            cp "${WORK_DIR}/auth-rl-${attempt}.json" "${WORK_DIR}/auth-rl.json"
            break
            ;;
        *)
            fail "auth login burst request ${attempt} returned HTTP ${RL_CODE}, want 401 or 429"
            ;;
    esac
done
[ "${RL_HIT}" -ge 1 ] || fail "auth login burst of 15 requests never returned HTTP 429"
[ "${RL_HIT}" -le 15 ] || fail "auth login burst hit HTTP 429 after ${RL_HIT} requests, want <= 15"
grep -Eiq '^retry-after:[[:space:]]*[0-9]+' "${WORK_DIR}/auth-rl.headers" \
    || fail "429 response is missing Retry-After"
grep -Eiq '^x-ratelimit-limit:[[:space:]]*[0-9]+' "${WORK_DIR}/auth-rl.headers" \
    || fail "429 response is missing X-RateLimit-Limit"
grep -Eiq '^x-ratelimit-remaining:[[:space:]]*0[[:space:]]*$' "${WORK_DIR}/auth-rl.headers" \
    || fail "429 response does not report X-RateLimit-Remaining: 0"
python3 - "${WORK_DIR}/auth-rl.json" <<'PY' || fail "429 response body is not the rate limit error"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d == {"error": "rate limit exceeded"}, d
PY

# --- v0.10.2 `setup --non-interactive --mode remote` renders a deploy bundle ----------------
SETUP_DIR="${WORK_DIR}/remote-bundle"
"$CLI_BIN" setup --non-interactive --mode remote --dir "${SETUP_DIR}" \
    --base-url "https://vf.example.test" --log-retention-days 90 >"${WORK_DIR}/setup-remote.log" 2>&1 \
    || { cat "${WORK_DIR}/setup-remote.log" >&2 || true; fail "vulnfrog setup --mode remote failed"; }
[ -f "${SETUP_DIR}/server.yaml" ] || fail "setup remote did not write server.yaml"
grep -Eq 'retention_days:[[:space:]]*90' "${SETUP_DIR}/server.yaml" \
    || fail "setup remote did not persist retention_days: 90 to server.yaml"
[ -f "${SETUP_DIR}/docker-compose.yml" ] || fail "setup remote did not write docker-compose.yml"
[ -f "${SETUP_DIR}/vulnfrog-server.service" ] || fail "setup remote did not write vulnfrog-server.service"
SETUP_PERM="$(python3 -c 'import os,sys; print("%o" % (os.stat(sys.argv[1]).st_mode & 0o777))' "${SETUP_DIR}/server.yaml")" \
    || fail "could not stat ${SETUP_DIR}/server.yaml"
[ "${SETUP_PERM}" = "600" ] || fail "server.yaml permissions are ${SETUP_PERM}, want 600"
if find "${SETUP_DIR}" -name '*.db' -print -quit | grep -q .; then
    fail "setup remote created a SQLite .db file instead of a remote bundle"
fi

SETUP_BAD_DIR="${WORK_DIR}/remote-bundle-bad"
if "$CLI_BIN" setup --non-interactive --mode remote --dir "${SETUP_BAD_DIR}" \
    --base-url "https://vf.example.test" --log-retention-days -1 >"${WORK_DIR}/setup-bad-retention.log" 2>&1; then
    fail "setup accepted a negative --log-retention-days"
fi
grep -qi 'retention' "${WORK_DIR}/setup-bad-retention.log" \
    || fail "setup negative retention failure does not explain the retention error"

printf '%s\n' "PASS: vulnfrog v${ROOT_VERSION} two-binary CLI, serve/server, host tagging, MCP prompts/onboarding, zero-secret and non-blocking pairing, PagerDuty, wakeups, declarative reconciliation, OAuth 2.1 consent presets, MCP, RBAC, fleet CBOM/PQC, workspace policy, governance audit, behavioral agentic detection, canary trap, version drift, tiered rate limiting, agent self-upgrade, setup/doctor/mcp-config/completion, enroll command, deploy dry-run, async ingest, evidence integrity, durable analysis, self-hosted agent binaries, and installer dry-run smoke checks passed"
