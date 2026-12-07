package api

import (
	"io"
	"net/http"
	"os"
	"strings"
)

const defaultAgentDownloadBase = "https://github.com/lilfrogdev/vulnfrog/releases/latest/download"

func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	hubURL := strings.TrimRight(strings.TrimSpace(s.baseURL), "/")
	if hubURL == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto == "http" || proto == "https" {
			scheme = proto
		}
		hubURL = scheme + "://" + r.Host
	}

	downloadBase := strings.TrimRight(strings.TrimSpace(s.agentDownloadURL), "/")
	if downloadBase == "" {
		downloadBase = strings.TrimRight(strings.TrimSpace(os.Getenv("VULNFROG_AGENT_DOWNLOAD_URL")), "/")
	}
	if downloadBase == "" {
		downloadBase = defaultAgentDownloadBase
	}

	script := strings.ReplaceAll(installScriptTemplate, "@HUB_URL@", shellSingleQuote(hubURL))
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

DEFAULT_HUB_URL=@HUB_URL@
DEFAULT_DOWNLOAD_BASE=@DOWNLOAD_BASE@
CONFIG_DIR=/etc/vulnfrog
CONFIG_FILE=/etc/vulnfrog/agent.yaml
STATE_DIR=/var/lib/vulnfrog-agent
TOKEN_FILE=/var/lib/vulnfrog-agent/agent.token
BIN=/usr/local/bin/vulnfrog-agent
UNIT=/etc/systemd/system/vulnfrog-agent.service

NL=$(printf '\n_')
NL=${NL%_}
TMP_FILE=""

die() {
    printf 'vulnfrog-install: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$TMP_FILE" ]; then
        rm -f "$TMP_FILE"
    fi
}
trap cleanup EXIT INT TERM

has_newline() {
    case "$1" in
        *"$NL"*) return 0 ;;
    esac
    return 1
}

yaml_quote() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' -e 's/^/"/' -e 's/$/"/'
}

download() {
    url=$1
    dest=$2
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        die "curl or wget is required to download the agent"
    fi
}

usage() {
    cat <<'EOF'
Vulnfrog agent installer

Usage:
  curl -fsSL <hub>/install.sh | sudo sh -s -- --enroll <token> [options]

Options:
  --enroll <token>            Enrollment token from the hub
  --hub <url>                 Hub base URL
  --interval <duration>       Fast scan interval (default: 5m)
  --inventory-interval <d>    Full inventory interval (default: 60m)
  --tag <key=value>           Host tag (repeatable)
  -h, --help                  Show this help
EOF
}

HUB_URL=$DEFAULT_HUB_URL
DOWNLOAD_BASE=$DEFAULT_DOWNLOAD_BASE
ENROLL_TOKEN=""
INTERVAL="5m"
INVENTORY_INTERVAL="60m"
TAGS_BLOCK=""

while [ $# -gt 0 ]; do
    case "$1" in
        --enroll)
            [ $# -ge 2 ] || die "--enroll requires a token"
            ENROLL_TOKEN=$2
            shift 2
            ;;
        --hub)
            [ $# -ge 2 ] || die "--hub requires a URL"
            HUB_URL=$2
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
            [ $# -ge 2 ] || die "--tag requires key=value"
            tag_arg=$2
            case "$tag_arg" in
                *=*) ;;
                *) die "--tag must be key=value" ;;
            esac
            tag_key=${tag_arg%%=*}
            tag_value=${tag_arg#*=}
            [ -n "$tag_key" ] || die "--tag key must not be empty"
            [ -n "$tag_value" ] || die "--tag value must not be empty"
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

if has_newline "$HUB_URL"; then
    die "hub URL must not contain newlines"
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

HUB_URL=${HUB_URL%/}
[ -n "$HUB_URL" ] || die "hub URL must not be empty"
[ -n "$INTERVAL" ] || die "interval must not be empty"
[ -n "$INVENTORY_INTERVAL" ] || die "inventory interval must not be empty"

if [ "$(id -u)" -ne 0 ]; then
    die "must be run as root (try: sudo sh)"
fi

if [ -z "$ENROLL_TOKEN" ] && [ ! -f "$TOKEN_FILE" ]; then
    die "--enroll is required unless $TOKEN_FILE already exists"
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
    download "${DOWNLOAD_BASE}/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE"
    if [ ! -s "$TMP_FILE" ]; then
        die "downloaded agent binary is empty"
    fi
    install -m 0755 "$TMP_FILE" "$BIN"
    rm -f "$TMP_FILE"
    TMP_FILE=""
fi

umask 077
{
    printf 'hub_url: %s\n' "$(yaml_quote "$HUB_URL")"
    if [ -n "$ENROLL_TOKEN" ]; then
        printf 'enrollment_token: %s\n' "$(yaml_quote "$ENROLL_TOKEN")"
    fi
    printf 'interval: %s\n' "$(yaml_quote "$INTERVAL")"
    printf 'inventory_interval: %s\n' "$(yaml_quote "$INVENTORY_INTERVAL")"
    printf 'heartbeat: "60s"\n'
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

systemctl daemon-reload
systemctl enable --now vulnfrog-agent

remove_enrollment_token() {
    if grep -q '^enrollment_token:' "$CONFIG_FILE" 2>/dev/null; then
        TMP_FILE=$(mktemp "/etc/vulnfrog/.agent.yaml.XXXXXX")
        chmod 0600 "$TMP_FILE"
        grep -v '^enrollment_token:' "$CONFIG_FILE" > "$TMP_FILE" || true
        mv -f "$TMP_FILE" "$CONFIG_FILE"
        TMP_FILE=""
    fi
}

if [ -f "$TOKEN_FILE" ]; then
    remove_enrollment_token
    printf 'Vulnfrog agent is enrolled and running.\n'
    exit 0
fi

i=0
while [ "$i" -lt 10 ]; do
    if [ -f "$TOKEN_FILE" ]; then
        remove_enrollment_token
        printf 'Vulnfrog agent is enrolled and running.\n'
        exit 0
    fi
    sleep 1
    i=$((i + 1))
done

printf 'warning: agent did not report an enrollment token within 10s; check systemctl status vulnfrog-agent\n' >&2
exit 0
`
