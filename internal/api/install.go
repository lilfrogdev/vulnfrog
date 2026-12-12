package api

import (
	"io"
	"net/http"
	"os"
	"strings"
)

const defaultAgentDownloadBase = "https://github.com/lilfrogdev/vulnfrog/releases/latest/download"

func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	serverURL := strings.TrimRight(strings.TrimSpace(s.baseURL), "/")
	if serverURL == "" {
		serverURL = s.requestScheme(r) + "://" + r.Host
	}

	downloadBase := strings.TrimRight(strings.TrimSpace(s.agentDownloadURL), "/")
	if downloadBase == "" {
		downloadBase = strings.TrimRight(strings.TrimSpace(os.Getenv("VULNFROG_AGENT_DOWNLOAD_URL")), "/")
	}
	if downloadBase == "" {
		downloadBase = defaultAgentDownloadBase
	}

	script := strings.ReplaceAll(installScriptTemplate, "@SERVER_URL@", shellSingleQuote(serverURL))
	script = strings.ReplaceAll(script, "@DOWNLOAD_BASE@", shellSingleQuote(downloadBase))

	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, script)
	}
}

// shellSingleQuote wraps a value in a POSIX shell single-quoted literal.
func shellSingleQuote(value string) string {
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, value)
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

const installScriptTemplate = `#!/bin/sh
# Vulnfrog one-command agent installer.
set -eu

DEFAULT_SERVER_URL=@SERVER_URL@
DEFAULT_DOWNLOAD_BASE=@DOWNLOAD_BASE@
CONFIG_DIR=/etc/vulnfrog
CONFIG_FILE=/etc/vulnfrog/agent.yaml
STATE_DIR=/var/lib/vulnfrog-agent
TOKEN_FILE=/var/lib/vulnfrog-agent/agent.token
BIN=/usr/local/bin/vulnfrog-agent
UNIT=/etc/systemd/system/vulnfrog-agent.service
DROPIN_DIR=/etc/systemd/system/vulnfrog-agent.service.d
SENSORS_UNIT=/etc/systemd/system/vulnfrog-agent.service.d/sensors.conf

NL=$(printf '\n_')
NL=${NL%_}
CR=$(printf '\r')
TMP_FILE=""
CHECKSUM_TMP=""

die() {
    printf 'vulnfrog-install: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$TMP_FILE" ]; then
        rm -f "$TMP_FILE"
    fi
    if [ -n "$CHECKSUM_TMP" ]; then
        rm -f "$CHECKSUM_TMP"
    fi
}
trap cleanup EXIT INT TERM

has_newline() {
    case "$1" in
        *"$NL"*|*"$CR"*) return 0 ;;
    esac
    return 1
}

yaml_quote() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' -e 's/^/"/' -e 's/$/"/'
}

download() {
    url=$1
    dest=$2
    try_download "$url" "$dest" || die "unable to download $url"
}

try_download() {
    url=$1
    dest=$2
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url" 2>/dev/null
    else
        die "curl or wget is required to download the agent"
    fi
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "sha256sum or shasum is required to verify the agent download"
    fi
}

verify_digest() {
    file=$1
    expected=$2
    actual=$(sha256_file "$file")
    expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
    actual=$(printf '%s' "$actual" | tr 'A-F' 'a-f')
    if [ "$actual" != "$expected" ]; then
        die "checksum mismatch for vulnfrog-agent-linux-${ARCH}: expected $expected got $actual"
    fi
}

verify_checksum() {
    file=$1
    checksums_url=${2:-$CHECKSUMS_URL}
    if [ "$SKIP_CHECKSUM" -eq 1 ]; then
        return 0
    fi
    if [ -n "$SHA256" ]; then
        expected=$SHA256
    else
        CHECKSUM_TMP=$(mktemp)
        download "$checksums_url" "$CHECKSUM_TMP" || die "unable to download checksums from $checksums_url"
        expected=$(awk -v f="vulnfrog-agent-linux-${ARCH}" '$2 == f || $2 == ("*" f) {print $1; exit}' "$CHECKSUM_TMP")
        rm -f "$CHECKSUM_TMP"
        CHECKSUM_TMP=""
        if [ -z "$expected" ]; then
            die "no checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url"
        fi
    fi
    verify_digest "$file" "$expected"
}

usage() {
    cat <<'EOF'
Vulnfrog agent installer

Usage:
  curl -fsSL <server>/install.sh | sudo sh -s -- --pair
  curl -fsSL <server>/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh
  curl -fsSL <server>/install.sh -o /tmp/install.sh && printf '%s\n' "$TOKEN" | sudo sh /tmp/install.sh --enroll-stdin && rm -f /tmp/install.sh

Modes:
  --pair                      Zero-secret pairing: runs "vulnfrog-agent pair" and
                              waits for an operator to approve the PAIR-XXXX code
                              in the server before the service starts. With systemd
                              this runs non-blocking and exits once approval is pending.
  VULNFROG_ENROLL_TOKEN=...   Enrollment token from the server, passed via env
                              (preferred; never written to agent.yaml).
  --enroll-stdin              Read the enrollment token from stdin.
  --enroll <token>            Legacy token flag; warns because the token leaks
                              into process listings and shell history.

Downloads:
  The installer first tries <server>/agent/ and transparently falls back to
  the GitHub release download base when the self-hosted binary is unavailable.

Options:
  --server <url>              Server base URL (default: @SERVER_URL@)
  --interval <duration>       Fast scan interval (default: 5m)
  --inventory-interval <d>    Full inventory interval (default: 60m)
  --tag <key[=value]>         Host tag (repeatable; key-only sets an empty value)
  --enable-logs              Enable the logs collector
  --enable-ebpf              Enable the eBPF sensor (adds CAP_BPF/CAP_PERFMON)
  --fim-path <path>          File integrity monitoring path (repeatable)
  --canary-path <path>       Canary trap file or directory to monitor (repeatable)
  --sha256 <hex>              Expected SHA-256 of the downloaded agent binary
  --checksums-url <url>       SHA256SUMS URL (default: <download-base>/SHA256SUMS)
  --skip-checksum             Skip SHA-256 verification (not recommended)
  -h, --help                  Show this help

Examples:
  # Mode A: zero-secret, operator-approved pairing
  curl -fsSL https://server.example.com/install.sh | sudo sh -s -- --pair --enable-ebpf

  # Mode B: enrollment token via environment, logs enabled
  export VULNFROG_ENROLL_TOKEN=...
  curl -fsSL https://server.example.com/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh
EOF
}

SERVER_URL=$DEFAULT_SERVER_URL
DOWNLOAD_BASE=$DEFAULT_DOWNLOAD_BASE
ENROLL_TOKEN=${VULNFROG_ENROLL_TOKEN:-${VULNFROG_ENROLLMENT_TOKEN:-}}
PAIR_MODE=0
ENABLE_LOGS=0
ENABLE_EBPF=0
FIM_BLOCK=""
CANARY_BLOCK=""
SHA256=""
CHECKSUMS_URL=""
CHECKSUMS_URL_SET=0
SKIP_CHECKSUM=0
INTERVAL="5m"
INVENTORY_INTERVAL="60m"
TAGS_BLOCK=""

while [ $# -gt 0 ]; do
    case "$1" in
        --pair)
            PAIR_MODE=1
            shift
            ;;
        --enroll)
            [ $# -ge 2 ] || die "--enroll requires a token"
            printf 'warning: --enroll exposes the token in process listings and shell history; prefer VULNFROG_ENROLL_TOKEN or --enroll-stdin\n' >&2
            ENROLL_TOKEN=$2
            shift 2
            ;;
        --enroll-stdin)
            ENROLL_TOKEN=$(cat)
            shift
            ;;
        --enable-logs)
            ENABLE_LOGS=1
            shift
            ;;
        --enable-ebpf)
            ENABLE_EBPF=1
            shift
            ;;
        --fim-path)
            [ $# -ge 2 ] || die "--fim-path requires a path"
            fim_path=$2
            [ -n "$fim_path" ] || die "--fim-path must not be empty"
            if has_newline "$fim_path"; then
                die "--fim-path must not contain newlines"
            fi
            FIM_BLOCK="${FIM_BLOCK}  - $(yaml_quote "$fim_path")
"
            shift 2
            ;;
        --canary-path)
            [ $# -ge 2 ] || die "--canary-path requires a path"
            canary_path=$2
            [ -n "$canary_path" ] || die "--canary-path must not be empty"
            if has_newline "$canary_path"; then
                die "--canary-path must not contain newlines"
            fi
            CANARY_BLOCK="${CANARY_BLOCK}  - $(yaml_quote "$canary_path")
"
            shift 2
            ;;
        --sha256)
            [ $# -ge 2 ] || die "--sha256 requires a hex digest"
            SHA256=$2
            shift 2
            ;;
        --checksums-url)
            [ $# -ge 2 ] || die "--checksums-url requires a URL"
            CHECKSUMS_URL=$2
            CHECKSUMS_URL_SET=1
            shift 2
            ;;
        --skip-checksum)
            SKIP_CHECKSUM=1
            shift
            ;;
        --server)
            [ $# -ge 2 ] || die "--server requires a URL"
            SERVER_URL=$2
            shift 2
            ;;
        --interval)
            [ $# -ge 2 ] || die "--interval requires a duration"
            INTERVAL=$2
            shift 2
            ;;
        --inventory-interval)
            [ $# -ge 2 ] || die "--inventory-interval requires a duration"
            INVENTORY_INTERVAL=$2
            shift 2
            ;;
        --tag)
            [ $# -ge 2 ] || die "--tag requires a key or key=value"
            tag_arg=$2
            case "$tag_arg" in
                *=*)
                    tag_key=${tag_arg%%=*}
                    tag_value=${tag_arg#*=}
                    ;;
                *)
                    tag_key=$tag_arg
                    tag_value=""
                    ;;
            esac
            [ -n "$tag_key" ] || die "--tag key must not be empty"
            if has_newline "$tag_key"; then
                die "--tag key must not contain newlines"
            fi
            if has_newline "$tag_value"; then
                die "--tag value must not contain newlines"
            fi
            TAGS_BLOCK="${TAGS_BLOCK}  $(yaml_quote "$tag_key"): $(yaml_quote "$tag_value")
"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown argument: $1"
            ;;
    esac
done

if [ -z "$CHECKSUMS_URL" ]; then
    CHECKSUMS_URL="${DOWNLOAD_BASE}/SHA256SUMS"
fi

if has_newline "$SERVER_URL"; then
    die "server URL must not contain newlines"
fi
if has_newline "$DOWNLOAD_BASE"; then
    die "download base URL must not contain newlines"
fi
if has_newline "$CHECKSUMS_URL"; then
    die "checksums URL must not contain newlines"
fi
if has_newline "$INTERVAL"; then
    die "interval must not contain newlines"
fi
if has_newline "$INVENTORY_INTERVAL"; then
    die "inventory interval must not contain newlines"
fi
if has_newline "$ENROLL_TOKEN"; then
    die "enrollment token must not contain newlines"
fi

SERVER_URL=${SERVER_URL%/}
[ -n "$SERVER_URL" ] || die "server URL must not be empty"
[ -n "$INTERVAL" ] || die "interval must not be empty"
[ -n "$INVENTORY_INTERVAL" ] || die "inventory interval must not be empty"

if [ "$(id -u)" -ne 0 ]; then
    die "must be run as root (try: sudo sh)"
fi

if [ "$PAIR_MODE" -eq 0 ] && [ -z "$ENROLL_TOKEN" ] && [ ! -f "$TOKEN_FILE" ]; then
    die "an enrollment token or --pair is required unless $TOKEN_FILE already exists"
fi

ARCH=""
case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
esac

install -d -m 0750 "$CONFIG_DIR"
install -d -m 0750 "$STATE_DIR"

if [ ! -x "$BIN" ]; then
    TMP_FILE=$(mktemp)
    SELF_HOSTED_AGENT=0
    if try_download "${SERVER_URL}/agent/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE"; then
        if [ -s "$TMP_FILE" ]; then
            SELF_HOSTED_AGENT=1
        fi
    fi
    if [ "$SELF_HOSTED_AGENT" -eq 1 ]; then
        if [ -n "$SHA256" ]; then
            verify_digest "$TMP_FILE" "$SHA256"
        elif [ "$SKIP_CHECKSUM" -eq 1 ]; then
            :
        elif [ "$CHECKSUMS_URL_SET" -eq 1 ]; then
            verify_checksum "$TMP_FILE" "$CHECKSUMS_URL"
        else
            SELF_CHECKSUMS_URL="${SERVER_URL}/agent/SHA256SUMS"
            CHECKSUM_TMP=$(mktemp)
            if ! try_download "$SELF_CHECKSUMS_URL" "$CHECKSUM_TMP"; then
                rm -f "$CHECKSUM_TMP"
                CHECKSUM_TMP=""
                die "unable to download checksums from $SELF_CHECKSUMS_URL"
            fi
            expected=$(awk -v f="vulnfrog-agent-linux-${ARCH}" '$2 == f || $2 == ("*" f) {print $1; exit}' "$CHECKSUM_TMP")
            rm -f "$CHECKSUM_TMP"
            CHECKSUM_TMP=""
            if [ -z "$expected" ]; then
                die "no checksum entry for vulnfrog-agent-linux-${ARCH} in $SELF_CHECKSUMS_URL"
            fi
            verify_digest "$TMP_FILE" "$expected"
        fi
    else
        download "${DOWNLOAD_BASE}/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE"
        if [ ! -s "$TMP_FILE" ]; then
            die "downloaded agent binary is empty"
        fi
        verify_checksum "$TMP_FILE"
    fi
    install -m 0755 "$TMP_FILE" "$BIN"
    rm -f "$TMP_FILE"
    TMP_FILE=""
fi

umask 077
{
    printf 'server_url: %s\n' "$(yaml_quote "$SERVER_URL")"
    printf 'interval: %s\n' "$(yaml_quote "$INTERVAL")"
    printf 'inventory_interval: %s\n' "$(yaml_quote "$INVENTORY_INTERVAL")"
    printf 'heartbeat: "60s"\n'
    if [ "$ENABLE_LOGS" -eq 1 ]; then
        printf 'logs_enabled: true\n'
    fi
    if [ "$ENABLE_EBPF" -eq 1 ]; then
        printf 'ebpf_enabled: true\n'
    fi
    if [ -n "$FIM_BLOCK" ]; then
        printf 'fim_paths:\n%s' "$FIM_BLOCK"
    fi
    if [ -n "$CANARY_BLOCK" ]; then
        printf 'canary_paths:\n%s' "$CANARY_BLOCK"
    fi
    if [ -n "$TAGS_BLOCK" ]; then
        printf 'tags:\n%s' "$TAGS_BLOCK"
    fi
} > "$CONFIG_FILE"
chmod 0600 "$CONFIG_FILE"

cat > "$UNIT" <<'UNIT'
[Unit]
Description=Vulnfrog agent
Documentation=https://github.com/lilfrogdev/vulnfrog
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/bin/vulnfrog-agent run --config /etc/vulnfrog/agent.yaml --state-file /var/lib/vulnfrog-agent/agent.token
Restart=always
RestartSec=10
TimeoutStopSec=20
StateDirectory=vulnfrog-agent
StateDirectoryMode=0750
ReadWritePaths=/var/lib/vulnfrog-agent
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RemoveIPC=true
UMask=0077
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$UNIT"

if [ "$ENABLE_EBPF" -eq 1 ]; then
    install -d -m 0755 "$DROPIN_DIR"
    {
        printf '[Service]\n'
        printf 'CapabilityBoundingSet=\n'
        printf 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON\n'
        printf 'Environment=VULNFROG_ENABLE_EBPF=true\n'
        if [ "$ENABLE_LOGS" -eq 1 ]; then
            printf 'Environment=VULNFROG_ENABLE_LOGS=true\n'
        fi
    } > "$SENSORS_UNIT"
    chmod 0644 "$SENSORS_UNIT"
fi

remove_enrollment_token() {
    if grep -q '^enrollment_token:' "$CONFIG_FILE" 2>/dev/null; then
        SECRET_TMP=$(mktemp "/etc/vulnfrog/.agent.yaml.XXXXXX")
        chmod 0600 "$SECRET_TMP"
        grep -v '^enrollment_token:' "$CONFIG_FILE" > "$SECRET_TMP" || true
        mv -f "$SECRET_TMP" "$CONFIG_FILE"
    fi
}
remove_enrollment_token

if [ ! -f "$TOKEN_FILE" ]; then
    if [ "$PAIR_MODE" -eq 1 ]; then
        if command -v systemctl >/dev/null 2>&1; then
            "$BIN" pair --non-blocking --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE"
        else
            "$BIN" pair --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE"
        fi
    elif [ -n "$ENROLL_TOKEN" ]; then
        VULNFROG_ENROLL_TOKEN="$ENROLL_TOKEN" "$BIN" enroll --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE"
    fi
    if [ -f "$TOKEN_FILE" ]; then
        chmod 0600 "$TOKEN_FILE"
    fi
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now vulnfrog-agent
else
    printf 'Install complete; systemd not active, run %s run --config %s --state-file %s\n' "$BIN" "$CONFIG_FILE" "$TOKEN_FILE"
    exit 0
fi

if [ "$PAIR_MODE" -eq 1 ] && [ -f "${TOKEN_FILE}.pending" ] && [ ! -f "$TOKEN_FILE" ]; then
    printf 'Vulnfrog agent service started; waiting in background for pairing approval.\n'
    exit 0
fi

if [ -f "$TOKEN_FILE" ]; then
    printf 'Vulnfrog agent is enrolled and running.\n'
    exit 0
fi

i=0
while [ "$i" -lt 10 ]; do
    if [ -f "$TOKEN_FILE" ]; then
        printf 'Vulnfrog agent is enrolled and running.\n'
        exit 0
    fi
    sleep 1
    i=$((i + 1))
done

printf 'warning: agent did not report an enrollment token within 10s; check systemctl status vulnfrog-agent\n' >&2
exit 0
`
