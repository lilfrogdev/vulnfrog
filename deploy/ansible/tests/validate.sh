#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANSIBLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROLE_DIR="${ANSIBLE_DIR}/roles/vulnfrog_agent"

fail() {
  echo "validate: $*" >&2
  exit 1
}

# Parse every YAML file under deploy/ansible.
if command -v ruby >/dev/null 2>&1; then
  while IFS= read -r file; do
    ruby -ryaml -e 'YAML.respond_to?(:safe_load_file) ? YAML.safe_load_file(ARGV[0]) : YAML.safe_load(File.read(ARGV[0]))' "$file" >/dev/null \
      || fail "invalid YAML: ${file}"
  done < <(find "$ANSIBLE_DIR" -type f \( -name '*.yml' -o -name '*.yaml' \) | sort)
elif command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then
  while IFS= read -r file; do
    python3 -c 'import sys, yaml; yaml.safe_load(open(sys.argv[1], encoding="utf-8"))' "$file" >/dev/null \
      || fail "invalid YAML: ${file}"
  done < <(find "$ANSIBLE_DIR" -type f \( -name '*.yml' -o -name '*.yaml' \) | sort)
else
  fail "need ruby (with yaml) or python3 with PyYAML to parse YAML"
fi

# Security invariants across all role files.
if grep -rInE 'validate_certs:[[:space:]]*(false|no)' "$ROLE_DIR"; then
  fail "validate_certs disabled in role"
fi
if grep -rInE -- '--insecure|curl[^#]*[[:space:]]-k([[:space:]]|$)' "$ROLE_DIR"; then
  fail "TLS verification disabled in role"
fi
if grep -rInF -- '--enroll ' "$ROLE_DIR"; then
  fail "enrollment token passed via CLI flag"
fi
if grep -rInE 'CAP_SYS_ADMIN|privileged' "$ROLE_DIR"; then
  fail "forbidden capability or privileged mode in role"
fi
if grep -rInE 'curl[^|]*\|[[:space:]]*(ba)?sh' "$ROLE_DIR"; then
  fail "curl pipe to shell in role"
fi
if grep -rIn -- '--proto-redir' "$ROLE_DIR/tasks/main.yml" >/dev/null; then
  :
else
  fail "downloads must enforce HTTPS across redirects"
fi
if grep -rIn 'no_log: true' "${ROLE_DIR}/tasks/enroll.yml" >/dev/null; then
  :
else
  fail "enrollment task must set no_log: true"
fi
if grep -rIn -- '--enroll-stdin' "${ROLE_DIR}/tasks/enroll.yml" >/dev/null; then
  :
else
  fail "enrollment task must use --enroll-stdin"
fi

# Asset filename patterns must match .github/workflows/release.yml.
VARS_FILE="${ROLE_DIR}/vars/main.yml"
for pattern in \
  'vulnfrog-agent_{{ vulnfrog_agent_normalized_version }}_linux_{{ vulnfrog_agent_arch }}.deb' \
  'vulnfrog-agent_{{ vulnfrog_agent_normalized_version }}_linux_{{ vulnfrog_agent_arch }}.rpm' \
  'vulnfrog-agent-linux-{{ vulnfrog_agent_arch }}'; do
  grep -Fq "$pattern" "$VARS_FILE" || fail "missing release asset pattern: ${pattern}"
done

if command -v ansible-playbook >/dev/null 2>&1; then
  ANSIBLE_ROLES_PATH="${ANSIBLE_DIR}/roles" ansible-playbook --syntax-check \
    -i "${SCRIPT_DIR}/inventory.ini" "${SCRIPT_DIR}/test-playbook.yml"

  if ! command -v python3 >/dev/null 2>&1; then
    fail "python3 is required for local Ansible end-to-end tests"
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    fail "openssl is required for local Ansible end-to-end tests"
  fi

  TEST_ROOT="$(mktemp -d)"
  SERVER_PID=""
  cleanup() {
    if [ -n "${SERVER_PID}" ]; then
      kill "${SERVER_PID}" 2>/dev/null || true
      wait "${SERVER_PID}" 2>/dev/null || true
    fi
    if [ -n "${TEST_ROOT:-}" ] && [ -d "${TEST_ROOT}" ]; then
      rm -rf "${TEST_ROOT}"
    fi
  }
  trap cleanup EXIT

  mkdir -p "${TEST_ROOT}/tmp" "${TEST_ROOT}/ansible-local" "${TEST_ROOT}/www/v1.2.3" "${TEST_ROOT}/fakebin"
  case "$(uname -m)" in
    x86_64|amd64) TEST_ARCH="amd64" ;;
    aarch64|arm64) TEST_ARCH="arm64" ;;
    *) fail "unsupported test architecture: $(uname -m)" ;;
  esac

  cat > "${TEST_ROOT}/fakebin/dpkg-query" <<'SH'
#!/bin/sh
printf 'install ok installed %s\n' "${VULNFROG_TEST_DPKG_VERSION:-1.2.3}"
SH
  cat > "${TEST_ROOT}/fakebin/getent" <<'SH'
#!/bin/sh
exit 2
SH
  chmod +x "${TEST_ROOT}/fakebin/dpkg-query" "${TEST_ROOT}/fakebin/getent"

  ASSET="vulnfrog-agent-linux-${TEST_ARCH}"
  cat > "${TEST_ROOT}/www/v1.2.3/${ASSET}" <<'SH'
#!/bin/sh
if [ "${1:-}" = "enroll" ]; then
  state=""
  prev=""
  for arg in "$@"; do
    if [ "$prev" = "--state-file" ]; then
      state="$arg"
    fi
    prev="$arg"
  done
  token="$(cat)"
  if [ -n "${VULNFROG_TEST_ENROLL_LOG:-}" ]; then
    printf 'enroll-invoked\n' >> "${VULNFROG_TEST_ENROLL_LOG}"
  fi
  mkdir -p "$(dirname "${state}")"
  printf '%s\n' "${token}" > "${state}"
  chmod 600 "${state}"
  exit 0
fi
echo vulnfrog-agent-test
SH
  python3 - "${TEST_ROOT}/www/v1.2.3/${ASSET}" "${TEST_ROOT}/www/v1.2.3/SHA256SUMS" <<'PY'
import hashlib, sys
path, sums_path = sys.argv[1], sys.argv[2]
digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
with open(sums_path, "w", encoding="utf-8") as f:
    f.write(f"{digest}  {path.rsplit('/', 1)[-1]}\n")
PY
  ASSET_SHA256="$(python3 -c 'import sys; print(open(sys.argv[1], encoding="utf-8").read().split()[0])' "${TEST_ROOT}/www/v1.2.3/SHA256SUMS")"
  printf 'dummy-deb-package\n' > "${TEST_ROOT}/www/v1.2.3/vulnfrog-agent_1.2.3_linux_${TEST_ARCH}.deb"

  cat > "${TEST_ROOT}/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_req
prompt = no
[dn]
CN = 127.0.0.1
[v3_req]
basicConstraints = critical,CA:TRUE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
IP.1 = 127.0.0.1
DNS.1 = localhost
EOF
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 \
    -keyout "${TEST_ROOT}/server.key" -out "${TEST_ROOT}/server.crt" \
    -config "${TEST_ROOT}/openssl.cnf" >/dev/null 2>&1 \
    || fail "failed to generate self-signed test certificate"

  cat > "${TEST_ROOT}/server.py" <<'PY'
import http.server, os, ssl, sys, threading
root, cert, key, port_file, plain_port_file, plain_log = sys.argv[1:7]
os.chdir(root)

class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        if self.path.startswith('/downgrade'):
            with open(plain_port_file, encoding='utf-8') as f:
                plain_port = f.read().strip()
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{plain_port}/downgrade-target{self.path}')
            self.end_headers()
            return
        super().do_GET()

class PlainHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        with open(plain_log, 'a', encoding='utf-8') as f:
            f.write(self.path + '\n')
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'plaintext')

plain = http.server.ThreadingHTTPServer(('127.0.0.1', 0), PlainHandler)
with open(plain_port_file, 'w', encoding='utf-8') as f:
    f.write(str(plain.server_address[1]))
threading.Thread(target=plain.serve_forever, daemon=True).start()

httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
with open(port_file, 'w', encoding='utf-8') as f:
    f.write(str(httpd.server_address[1]))
httpd.serve_forever()
PY

  : > "${TEST_ROOT}/plain-requests.log"
  python3 "${TEST_ROOT}/server.py" "${TEST_ROOT}/www" \
    "${TEST_ROOT}/server.crt" "${TEST_ROOT}/server.key" \
    "${TEST_ROOT}/port" "${TEST_ROOT}/plain-port" "${TEST_ROOT}/plain-requests.log" &
  SERVER_PID=$!
  i=0
  while [ ! -s "${TEST_ROOT}/port" ] || [ ! -s "${TEST_ROOT}/plain-port" ]; do
    i=$((i + 1))
    [ "$i" -le 100 ] || fail "local HTTPS server failed to start"
    sleep 0.1
  done
  PORT="$(cat "${TEST_ROOT}/port")"

  ARGS=()
  make_args() {
    local prefix="$1" ebpf="$2" method="${3:-binary}"
    ARGS=(
      -e "ansible_python_interpreter=$(command -v python3)"
      -e "vulnfrog_agent_version=1.2.3"
      -e "vulnfrog_agent_install_method=${method}"
      -e "vulnfrog_agent_release_base_url=https://127.0.0.1:${PORT}"
      -e "vulnfrog_agent_ca_bundle=${TEST_ROOT}/server.crt"
      -e "vulnfrog_agent_server_url=https://vulnfrog.example.com"
      -e "vulnfrog_agent_bin_dir=${prefix}/bin"
      -e "vulnfrog_agent_config_dir=${prefix}/etc"
      -e "vulnfrog_agent_state_dir=${prefix}/state"
      -e "vulnfrog_agent_systemd_dir=${prefix}/systemd"
      -e "vulnfrog_agent_manage_service=false"
      -e "vulnfrog_agent_owner=$(id -un)"
      -e "vulnfrog_agent_group=$(id -gn)"
    )
    if [ "${ebpf}" != default ]; then
      ARGS+=( -e "vulnfrog_agent_ebpf_enabled=${ebpf}" )
    fi
  }

  run_playbook() {
    local log="$1"
    shift
    PATH="${TEST_ROOT}/fakebin:${PATH}" \
    ANSIBLE_ROLES_PATH="${ANSIBLE_DIR}/roles" \
    ANSIBLE_LOCAL_TEMP="${TEST_ROOT}/ansible-local" \
    SSL_CERT_FILE="${TEST_ROOT}/server.crt" \
    TMPDIR="${TEST_ROOT}/tmp" \
    ansible-playbook -i "${SCRIPT_DIR}/inventory.ini" "${SCRIPT_DIR}/e2e-playbook.yml" \
      "${ARGS[@]}" "$@" >"$log" 2>&1
  }

  expect_failure() {
    local name="$1" log="$2"
    shift 2
    if run_playbook "$log" "$@"; then
      fail "expected failure: ${name}"
    fi
  }

  assert_no_vulnfrog_tmpdirs() {
    if find "${TEST_ROOT}/tmp" -type d -name '*vulnfrog-agent*' 2>/dev/null | grep -q .; then
      fail "$1: temporary staging directory leaked"
    fi
  }

  file_mode() {
    python3 -c 'import os, stat, sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode))[2:].zfill(4))' "$1"
  }

  # Check mode succeeds without creating target files or leaking staging directories.
  CHECK_PREFIX="${TEST_ROOT}/check"
  make_args "${CHECK_PREFIX}" false
  run_playbook "${TEST_ROOT}/run-check.log" --check --diff \
    || { cat "${TEST_ROOT}/run-check.log" >&2; fail "check mode run failed"; }
  if [ -e "${CHECK_PREFIX}" ]; then
    fail "check mode created files under ${CHECK_PREFIX}"
  fi
  assert_no_vulnfrog_tmpdirs "check mode"

  assert_sensor_config() {
    local enabled="$1"
    grep -A1 '^runtime:$' "${MAIN_PREFIX}/etc/agent.yaml" | grep -Fxq "  enabled: ${enabled}" \
      || fail "runtime.enabled should be ${enabled}"
    if grep -q '^ebpf_enabled:' "${MAIN_PREFIX}/etc/agent.yaml"; then
      fail "unexpected legacy ebpf_enabled setting"
    fi
    if [ "${enabled}" = true ]; then
      [ ! -e "${POSTURE}" ] || fail "stale posture-only.conf"
    else
      [ ! -e "${DROPIN}" ] || fail "stale ebpf.conf"
      [ ! -e "${SENSORS}" ] || fail "stale sensors.conf"
      [ "$(file_mode "${POSTURE}")" = "0644" ] || fail "posture-only.conf mode is not 0644"
      grep -Fxq 'Environment=VULNFROG_ENABLE_EBPF=false' "${POSTURE}" || fail "missing eBPF opt-out"
      [ "$(grep '^CapabilityBoundingSet=' "${POSTURE}")" = $'CapabilityBoundingSet=\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN' ] \
        || fail "incorrect posture-only capabilities"
      if grep -Eq 'CAP_BPF|CAP_PERFMON|CAP_SYS_ADMIN' "${POSTURE}"; then
        fail "posture-only.conf must not grant eBPF or SYS_ADMIN capabilities"
      fi
    fi
  }

  MAIN_PREFIX="${TEST_ROOT}/main"
  DROPIN="${MAIN_PREFIX}/systemd/vulnfrog-agent.service.d/ebpf.conf"
  SENSORS="${MAIN_PREFIX}/systemd/vulnfrog-agent.service.d/sensors.conf"
  POSTURE="${MAIN_PREFIX}/systemd/vulnfrog-agent.service.d/posture-only.conf"
  make_args "${MAIN_PREFIX}" false
  run_playbook "${TEST_ROOT}/run-first.log" \
    || { cat "${TEST_ROOT}/run-first.log" >&2; fail "first real run failed"; }
  [ -x "${MAIN_PREFIX}/bin/vulnfrog-agent" ] || fail "binary was not installed"
  [ "$(file_mode "${MAIN_PREFIX}/bin/vulnfrog-agent")" = "0755" ] || fail "binary mode is not 0755"
  [ "$(file_mode "${MAIN_PREFIX}/etc/agent.yaml")" = "0600" ] || fail "agent.yaml mode is not 0600"
  assert_sensor_config false
  assert_no_vulnfrog_tmpdirs "first real run"

  # Second real run with identical vars must be strictly idempotent.
  make_args "${MAIN_PREFIX}" false
  run_playbook "${TEST_ROOT}/run-idem.log" \
    || { cat "${TEST_ROOT}/run-idem.log" >&2; fail "idempotence run failed"; }
  grep -Eq 'changed=0[[:space:]]+unreachable=0[[:space:]]+failed=0' "${TEST_ROOT}/run-idem.log" \
    || { cat "${TEST_ROOT}/run-idem.log" >&2; fail "second real run was not idempotent (expected changed=0)"; }

  # Permission drift on the installed binary must be repaired and reported as changed.
  chmod 0644 "${MAIN_PREFIX}/bin/vulnfrog-agent"
  make_args "${MAIN_PREFIX}" false
  run_playbook "${TEST_ROOT}/run-perm-drift.log" \
    || { cat "${TEST_ROOT}/run-perm-drift.log" >&2; fail "permission drift repair run failed"; }
  [ "$(file_mode "${MAIN_PREFIX}/bin/vulnfrog-agent")" = "0755" ] || fail "permission drift was not repaired to 0755"
  grep -Eq 'changed=[1-9][0-9]*[[:space:]]+unreachable=0[[:space:]]+failed=0' "${TEST_ROOT}/run-perm-drift.log" \
    || { cat "${TEST_ROOT}/run-perm-drift.log" >&2; fail "permission drift repair did not report changed > 0"; }
  make_args "${MAIN_PREFIX}" false
  run_playbook "${TEST_ROOT}/run-perm-idem.log" \
    || { cat "${TEST_ROOT}/run-perm-idem.log" >&2; fail "post-drift idempotence run failed"; }
  grep -Eq 'changed=0[[:space:]]+unreachable=0[[:space:]]+failed=0' "${TEST_ROOT}/run-perm-idem.log" \
    || { cat "${TEST_ROOT}/run-perm-idem.log" >&2; fail "post-drift rerun was not idempotent"; }

  # Enabling eBPF creates the drop-in with only the expected capabilities and env toggle.
  make_args "${MAIN_PREFIX}" default
  run_playbook "${TEST_ROOT}/run-ebpf-on.log" \
    || { cat "${TEST_ROOT}/run-ebpf-on.log" >&2; fail "eBPF-enabled run failed"; }
  assert_sensor_config true
  [ -f "${DROPIN}" ] || fail "ebpf.conf was not created when eBPF is enabled"
  [ "$(file_mode "${DROPIN}")" = "0644" ] || fail "ebpf.conf mode is not 0644"
  grep -Fxq 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON' "${DROPIN}" || fail "incorrect eBPF capabilities"
  grep -Fq 'VULNFROG_ENABLE_EBPF=true' "${DROPIN}" || fail "ebpf.conf missing VULNFROG_ENABLE_EBPF=true"
  if grep -Eq 'CAP_SYS_ADMIN' "${DROPIN}"; then
    fail "ebpf.conf must not grant CAP_SYS_ADMIN"
  fi
  make_args "${MAIN_PREFIX}" default
  run_playbook "${TEST_ROOT}/run-ebpf-on-idem.log" \
    || { cat "${TEST_ROOT}/run-ebpf-on-idem.log" >&2; fail "eBPF-enabled idempotence run failed"; }
  grep -Eq 'changed=0[[:space:]]+unreachable=0[[:space:]]+failed=0' "${TEST_ROOT}/run-ebpf-on-idem.log" \
    || { cat "${TEST_ROOT}/run-ebpf-on-idem.log" >&2; fail "eBPF-enabled rerun was not idempotent"; }

  # Disabling eBPF again must remove both ebpf.conf and legacy sensors.conf cleanly.
  printf '[Service]\nEnvironment=VULNFROG_ENABLE_EBPF=true\n' > "${SENSORS}"
  make_args "${MAIN_PREFIX}" false
  run_playbook "${TEST_ROOT}/run-ebpf-off.log" \
    || { cat "${TEST_ROOT}/run-ebpf-off.log" >&2; fail "eBPF-disable run failed"; }
  assert_sensor_config false

  # Static token must never leak through normal or --check --diff output.
  SECRET_PREFIX="${TEST_ROOT}/secret"
  make_args "${SECRET_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_token=DEMO_PREVIOUS_KEY" )
  run_playbook "${TEST_ROOT}/run-secret-first.log" \
    || { cat "${TEST_ROOT}/run-secret-first.log" >&2; fail "static token run failed"; }
  grep -Fq 'DEMO_PREVIOUS_KEY' "${SECRET_PREFIX}/etc/agent.yaml" || fail "static token was not rendered into agent.yaml"
  if grep -Fq 'DEMO_PREVIOUS_KEY' "${TEST_ROOT}/run-secret-first.log"; then
    fail "static token leaked in first run output"
  fi
  make_args "${SECRET_PREFIX}" false
  run_playbook "${TEST_ROOT}/run-secret-diff.log" --check --diff \
    || { cat "${TEST_ROOT}/run-secret-diff.log" >&2; fail "static token --check --diff run failed"; }
  if grep -Fq 'DEMO_PREVIOUS_KEY' "${TEST_ROOT}/run-secret-diff.log"; then
    fail "previous static token leaked through --check --diff output"
  fi
  grep -Fq 'DEMO_PREVIOUS_KEY' "${SECRET_PREFIX}/etc/agent.yaml" || fail "check mode modified agent.yaml"

  # Empty agent.token must not count as enrollment or usable credentials.
  EMPTY_PREFIX="${TEST_ROOT}/empty-token"
  mkdir -p "${EMPTY_PREFIX}/state"
  : > "${EMPTY_PREFIX}/state/agent.token"
  make_args "${EMPTY_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_manage_service=true" )
  run_playbook "${TEST_ROOT}/run-empty-token.log" --check \
    || { cat "${TEST_ROOT}/run-empty-token.log" >&2; fail "empty token run failed"; }
  grep -Fq 'Skipping vulnfrog-agent service management' "${TEST_ROOT}/run-empty-token.log" \
    || { cat "${TEST_ROOT}/run-empty-token.log" >&2; fail "empty agent.token was treated as usable credentials"; }
  grep -Fq 'Agent is not enrolled' "${TEST_ROOT}/run-empty-token.log" \
    || { cat "${TEST_ROOT}/run-empty-token.log" >&2; fail "empty agent.token was treated as enrolled"; }

  # Symlinked agent.token must not count as enrollment or usable credentials.
  SYMLINK_PREFIX="${TEST_ROOT}/symlink-token"
  mkdir -p "${SYMLINK_PREFIX}/state" "${SYMLINK_PREFIX}/outside"
  printf 'not-a-real-token\n' > "${SYMLINK_PREFIX}/outside/token"
  ln -s "${SYMLINK_PREFIX}/outside/token" "${SYMLINK_PREFIX}/state/agent.token"
  make_args "${SYMLINK_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_manage_service=true" )
  run_playbook "${TEST_ROOT}/run-symlink-token.log" --check \
    || { cat "${TEST_ROOT}/run-symlink-token.log" >&2; fail "symlink token run failed"; }
  grep -Fq 'Skipping vulnfrog-agent service management' "${TEST_ROOT}/run-symlink-token.log" \
    || { cat "${TEST_ROOT}/run-symlink-token.log" >&2; fail "symlinked agent.token was treated as usable credentials"; }

  # Static and enrollment tokens together must fail fast before making changes.
  BOTH_PREFIX="${TEST_ROOT}/both-tokens"
  make_args "${BOTH_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_token=DEMO_STATIC_KEY" -e "vulnfrog_agent_enrollment_token=DEMO_ENROLL_KEY" )
  expect_failure "both static and enrollment tokens" "${TEST_ROOT}/run-both-tokens.log" --check
  grep -Fq 'Set either vulnfrog_agent_token or vulnfrog_agent_enrollment_token, not both' "${TEST_ROOT}/run-both-tokens.log" \
    || { cat "${TEST_ROOT}/run-both-tokens.log" >&2; fail "mutual exclusion failure message missing"; }
  if [ -e "${BOTH_PREFIX}" ]; then
    fail "mutual exclusion failure created files under ${BOTH_PREFIX}"
  fi

  # Negative: HTTPS-to-HTTP downgrade redirect on SHA256SUMS must fail closed.
  : > "${TEST_ROOT}/plain-requests.log"
  DOWNGRADE_PREFIX="${TEST_ROOT}/downgrade-sums"
  make_args "${DOWNGRADE_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_release_base_url=https://127.0.0.1:${PORT}/downgrade" )
  expect_failure "HTTPS to HTTP downgrade redirect on SHA256SUMS" "${TEST_ROOT}/run-downgrade-sums.log"
  if [ -s "${TEST_ROOT}/plain-requests.log" ]; then
    fail "plaintext downgrade redirect was followed during SHA256SUMS fetch"
  fi
  if [ -e "${DOWNGRADE_PREFIX}/bin/vulnfrog-agent" ]; then
    fail "binary was installed despite downgrade redirect on SHA256SUMS"
  fi
  assert_no_vulnfrog_tmpdirs "downgrade SHA256SUMS run"

  # Negative: HTTPS-to-HTTP downgrade redirect on asset download must fail closed.
  : > "${TEST_ROOT}/plain-requests.log"
  DOWNGRADE_ASSET_PREFIX="${TEST_ROOT}/downgrade-asset"
  make_args "${DOWNGRADE_ASSET_PREFIX}" false
  ARGS+=(
    -e "vulnfrog_agent_release_base_url=https://127.0.0.1:${PORT}/downgrade-asset"
    -e "vulnfrog_agent_sha256=${ASSET_SHA256}"
  )
  expect_failure "HTTPS to HTTP downgrade redirect on asset download" "${TEST_ROOT}/run-downgrade-asset.log"
  if [ -s "${TEST_ROOT}/plain-requests.log" ]; then
    fail "plaintext downgrade redirect was followed during asset download"
  fi
  if [ -e "${DOWNGRADE_ASSET_PREFIX}/bin/vulnfrog-agent" ]; then
    fail "binary was installed despite downgrade redirect on asset download"
  fi
  assert_no_vulnfrog_tmpdirs "downgrade asset run"

  # Negative: non-HTTPS non-loopback server URL must be rejected before any changes.
  NEG_PREFIX="${TEST_ROOT}/neg-url"
  make_args "${NEG_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_server_url=http://127.0.0.1.evil.com" )
  expect_failure "non-HTTPS server URL" "${TEST_ROOT}/run-neg-url.log" --check
  if [ -e "${NEG_PREFIX}" ]; then
    fail "rejected server URL still created files"
  fi

  # Negative: plain-HTTP release base URL must be rejected.
  NEG_RELEASE_PREFIX="${TEST_ROOT}/neg-release-url"
  make_args "${NEG_RELEASE_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_release_base_url=http://127.0.0.1:${PORT}" )
  expect_failure "non-HTTPS release URL" "${TEST_ROOT}/run-neg-release-url.log" --check

  # Negative: mismatched pinned SHA-256 fails verification and cleans its staging directory.
  NEG_SHA_PREFIX="${TEST_ROOT}/neg-sha"
  make_args "${NEG_SHA_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_sha256=$(printf '0%.0s' $(seq 1 64))" )
  expect_failure "mismatched SHA-256" "${TEST_ROOT}/run-neg-sha.log"
  if [ -e "${NEG_SHA_PREFIX}/bin/vulnfrog-agent" ]; then
    fail "binary was installed despite mismatched SHA-256"
  fi
  assert_no_vulnfrog_tmpdirs "mismatched SHA-256 run"

  # Positive existing token: recognized as credentials without invoking enrollment.
  EXISTING_PREFIX="${TEST_ROOT}/existing-token"
  mkdir -p "${EXISTING_PREFIX}/state"
  printf 'existing-agent-token\n' > "${EXISTING_PREFIX}/state/agent.token"
  chmod 0600 "${EXISTING_PREFIX}/state/agent.token"
  EXISTING_ENROLL_LOG="${TEST_ROOT}/existing-enroll.log"
  : > "${EXISTING_ENROLL_LOG}"
  export VULNFROG_TEST_ENROLL_LOG="${EXISTING_ENROLL_LOG}"
  make_args "${EXISTING_PREFIX}" false
  ARGS+=( -e "vulnfrog_test_expect_credentials=true" )
  run_playbook "${TEST_ROOT}/run-existing-token.log" \
    || { cat "${TEST_ROOT}/run-existing-token.log" >&2; fail "existing token run failed"; }
  if [ -s "${EXISTING_ENROLL_LOG}" ]; then
    fail "enrollment was invoked despite an existing valid agent token"
  fi
  make_args "${EXISTING_PREFIX}" false
  ARGS+=( -e "vulnfrog_test_expect_credentials=true" )
  run_playbook "${TEST_ROOT}/run-existing-token-idem.log" \
    || { cat "${TEST_ROOT}/run-existing-token-idem.log" >&2; fail "existing token idempotence run failed"; }
  grep -Eq 'changed=0[[:space:]]+unreachable=0[[:space:]]+failed=0' "${TEST_ROOT}/run-existing-token-idem.log" \
    || { cat "${TEST_ROOT}/run-existing-token-idem.log" >&2; fail "existing token rerun was not idempotent"; }
  unset VULNFROG_TEST_ENROLL_LOG

  # Positive enrollment: mock binary consumes stdin and writes a usable token file.
  ENROLL_PREFIX="${TEST_ROOT}/enroll"
  ENROLL_LOG="${TEST_ROOT}/enroll.log"
  : > "${ENROLL_LOG}"
  export VULNFROG_TEST_ENROLL_LOG="${ENROLL_LOG}"
  make_args "${ENROLL_PREFIX}" false
  ARGS+=(
    -e "vulnfrog_agent_enrollment_token=DEMO_ENROLL_KEY"
    -e "vulnfrog_test_expect_credentials=true"
  )
  run_playbook "${TEST_ROOT}/run-enroll-first.log" \
    || { cat "${TEST_ROOT}/run-enroll-first.log" >&2; fail "enrollment first run failed"; }
  [ -f "${ENROLL_PREFIX}/state/agent.token" ] || fail "enrollment did not create agent.token"
  [ "$(tr -d '[:space:]' < "${ENROLL_PREFIX}/state/agent.token")" = "DEMO_ENROLL_KEY" ] \
    || fail "enrollment token content mismatch"
  [ "$(wc -l < "${ENROLL_LOG}" | tr -d ' ')" = "1" ] || fail "enrollment was not invoked exactly once"
  make_args "${ENROLL_PREFIX}" false
  ARGS+=(
    -e "vulnfrog_agent_enrollment_token=DEMO_ENROLL_KEY"
    -e "vulnfrog_test_expect_credentials=true"
  )
  run_playbook "${TEST_ROOT}/run-enroll-idem.log" \
    || { cat "${TEST_ROOT}/run-enroll-idem.log" >&2; fail "enrollment idempotence run failed"; }
  [ "$(wc -l < "${ENROLL_LOG}" | tr -d ' ')" = "1" ] || fail "enrollment was re-invoked on second run"
  grep -Eq 'changed=0[[:space:]]+unreachable=0[[:space:]]+failed=0' "${TEST_ROOT}/run-enroll-idem.log" \
    || { cat "${TEST_ROOT}/run-enroll-idem.log" >&2; fail "enrollment rerun was not idempotent"; }
  unset VULNFROG_TEST_ENROLL_LOG

  # Negative: symlinked binary destination must fail closed without touching target mode.
  BIN_SYMLINK_PREFIX="${TEST_ROOT}/bin-symlink"
  mkdir -p "${BIN_SYMLINK_PREFIX}/bin"
  printf 'symlink-target\n' > "${BIN_SYMLINK_PREFIX}/bin/target"
  chmod 0600 "${BIN_SYMLINK_PREFIX}/bin/target"
  ln -s target "${BIN_SYMLINK_PREFIX}/bin/vulnfrog-agent"
  make_args "${BIN_SYMLINK_PREFIX}" false
  expect_failure "symlinked binary destination" "${TEST_ROOT}/run-bin-symlink.log"
  [ -L "${BIN_SYMLINK_PREFIX}/bin/vulnfrog-agent" ] || fail "binary symlink was modified"
  [ "$(file_mode "${BIN_SYMLINK_PREFIX}/bin/target")" = "0600" ] \
    || fail "symlink target permissions were modified"
  assert_no_vulnfrog_tmpdirs "symlinked binary destination"

  # Negative: mismatched binary with bad checksum must fail closed without touching mode.
  BIN_MISMATCH_PREFIX="${TEST_ROOT}/bin-mismatch"
  mkdir -p "${BIN_MISMATCH_PREFIX}/bin"
  printf 'old-binary\n' > "${BIN_MISMATCH_PREFIX}/bin/vulnfrog-agent"
  chmod 0644 "${BIN_MISMATCH_PREFIX}/bin/vulnfrog-agent"
  make_args "${BIN_MISMATCH_PREFIX}" false
  ARGS+=( -e "vulnfrog_agent_sha256=$(printf '0%.0s' $(seq 1 64))" )
  expect_failure "mismatched existing binary checksum" "${TEST_ROOT}/run-bin-mismatch.log"
  [ "$(file_mode "${BIN_MISMATCH_PREFIX}/bin/vulnfrog-agent")" = "0644" ] \
    || fail "mismatched binary permissions were modified before verification"
  grep -Fq 'old-binary' "${BIN_MISMATCH_PREFIX}/bin/vulnfrog-agent" \
    || fail "mismatched binary was overwritten before verification"
  assert_no_vulnfrog_tmpdirs "mismatched existing binary checksum"

  # Package install removes a stale role-managed unit only after package verification.
  PKG_PREFIX="${TEST_ROOT}/package-stale"
  mkdir -p "${PKG_PREFIX}/systemd"
  printf '# Managed by vulnfrog_agent Ansible role\n[Unit]\nDescription=stale\n' \
    > "${PKG_PREFIX}/systemd/vulnfrog-agent.service"
  make_args "${PKG_PREFIX}" false package
  ARGS+=(
    -e "ansible_os_family=Debian"
    -e "vulnfrog_agent_sha256=${ASSET_SHA256}"
  )
  run_playbook "${TEST_ROOT}/run-package-stale.log" \
    || { cat "${TEST_ROOT}/run-package-stale.log" >&2; fail "package stale unit run failed"; }
  if [ -e "${PKG_PREFIX}/systemd/vulnfrog-agent.service" ]; then
    fail "stale role-managed systemd unit was not removed for package install"
  fi
  grep -Eq 'changed=[1-9][0-9]*[[:space:]]+unreachable=0[[:space:]]+failed=0' "${TEST_ROOT}/run-package-stale.log" \
    || { cat "${TEST_ROOT}/run-package-stale.log" >&2; fail "stale unit removal did not report changed > 0"; }

  # Operator-managed systemd unit without the role marker must be preserved.
  PKG_OPERATOR_PREFIX="${TEST_ROOT}/package-operator"
  mkdir -p "${PKG_OPERATOR_PREFIX}/systemd"
  printf '[Unit]\nDescription=operator managed\n' \
    > "${PKG_OPERATOR_PREFIX}/systemd/vulnfrog-agent.service"
  make_args "${PKG_OPERATOR_PREFIX}" false package
  ARGS+=(
    -e "ansible_os_family=Debian"
    -e "vulnfrog_agent_sha256=${ASSET_SHA256}"
  )
  run_playbook "${TEST_ROOT}/run-package-operator.log" \
    || { cat "${TEST_ROOT}/run-package-operator.log" >&2; fail "package operator unit run failed"; }
  grep -Fq 'Description=operator managed' "${PKG_OPERATOR_PREFIX}/systemd/vulnfrog-agent.service" \
    || fail "operator-managed systemd unit was removed"

  # Role-managed unit must survive a failed package download/verification.
  PKG_FAIL_PREFIX="${TEST_ROOT}/package-fail"
  mkdir -p "${PKG_FAIL_PREFIX}/systemd"
  printf '# Managed by vulnfrog_agent Ansible role\n[Unit]\nDescription=stale\n' \
    > "${PKG_FAIL_PREFIX}/systemd/vulnfrog-agent.service"
  make_args "${PKG_FAIL_PREFIX}" false package
  ARGS+=(
    -e "ansible_os_family=Debian"
    -e "vulnfrog_agent_sha256=$(printf '0%.0s' $(seq 1 64))"
  )
  export VULNFROG_TEST_DPKG_VERSION=0.0.1
  expect_failure "package verification failure with role-managed unit" "${TEST_ROOT}/run-package-fail.log"
  unset VULNFROG_TEST_DPKG_VERSION
  grep -Fq '# Managed by vulnfrog_agent Ansible role' "${PKG_FAIL_PREFIX}/systemd/vulnfrog-agent.service" \
    || fail "role-managed unit was removed before package verification succeeded"
  assert_no_vulnfrog_tmpdirs "package verification failure"
fi

if command -v ansible-lint >/dev/null 2>&1; then
  ansible-lint "${ANSIBLE_DIR}/playbook.example.yml" "${ANSIBLE_DIR}/roles/vulnfrog_agent"
fi

echo "validate: ok"
