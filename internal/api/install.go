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
BUNDLE_TMP=""
STAGE_BIN=""
TMP_CFG=""
TMP_UNIT=""
TMP_DROPIN=""
HDR_TMP=""

die() {
    printf 'vulnfrog-install: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    for tmp in "$TMP_FILE" "$CHECKSUM_TMP" "$BUNDLE_TMP" "$STAGE_BIN" "$TMP_CFG" "$TMP_UNIT" "$TMP_DROPIN" "$HDR_TMP"; do
        if [ -n "$tmp" ]; then
            rm -f "$tmp"
        fi
    done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

has_newline() {
    case "$1" in
        *"$NL"*|*"$CR"*) return 0 ;;
    esac
    return 1
}

has_unsafe_chars() {
    case "$1" in
        *" "*|*"	"*|*"$NL"*|*"$CR"*) return 0 ;;
    esac
    cleaned=$(printf '%s' "$1" | LC_ALL=C tr -d '[:print:]')
    [ -n "$cleaned" ]
}

validate_http_url() {
    label=$1
    value=$2
    require_https=$3
    [ -n "$value" ] || die "$label must not be empty"
    if has_unsafe_chars "$value"; then
        die "$label must not contain whitespace or control characters"
    fi
    case "$value" in
        https://*) rest=${value#https://} ;;
        http://*)
            if [ "$require_https" -eq 1 ]; then
                die "$label must use https://"
            fi
            rest=${value#http://}
            ;;
        *) die "$label must use https:// (unsupported scheme)" ;;
    esac
    host=${rest%%/*}
    host=${host%%\?*}
    host=${host%%#*}
    [ -n "$host" ] || die "$label is missing a host"
    case "$host" in
        *@*) die "$label is missing a host" ;;
    esac
}

yaml_quote() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' -e 's/^/"/' -e 's/$/"/'
}

wget_supports_safe_redirects() {
    wget_help=$(wget --help 2>&1 || true)
    case "$wget_help" in
        *--https-only*) ;;
        *) return 1 ;;
    esac
    case "$wget_help" in
        *--max-redirect*) return 0 ;;
    esac
    return 1
}

normalize_url_path() {
    printf '%s' "$1" | awk '
    function normalize(path,    n, i, parts, out_n, out, seg, res, leading) {
        leading = (substr(path, 1, 1) == "/")
        n = split(path, parts, "/")
        out_n = 0
        for (i = 1; i <= n; i++) {
            seg = parts[i]
            if (i == 1 && seg == "" && leading) continue
            if (seg == ".") {
                if (i == n) out[++out_n] = ""
                continue
            }
            if (seg == "..") {
                if (out_n > 0) out_n--
                if (i == n) out[++out_n] = ""
                continue
            }
            out[++out_n] = seg
        }
        res = ""
        for (i = 1; i <= out_n; i++) {
            if (i > 1) res = res "/"
            res = res out[i]
        }
        if (leading) res = "/" res
        if (res == "") res = leading ? "/" : "."
        return res
    }
    {
        s = $0
        f = ""
        fi = index(s, "#")
        if (fi > 0) {
            f = substr(s, fi)
            s = substr(s, 1, fi - 1)
        }
        q = ""
        qi = index(s, "?")
        if (qi > 0) {
            q = substr(s, qi)
            s = substr(s, 1, qi - 1)
        }
        print normalize(s) q f
    }'
}

resolve_redirect_url() {
    __rr_cur=$1
    __rr_loc=$2
    __rr_allow_http=$3
    if has_unsafe_chars "$__rr_loc"; then
        die "refusing unsafe redirect target: $__rr_loc"
    fi
    [ -n "$__rr_loc" ] || die "refusing empty redirect target"
    __rr_cur_scheme=https
    case "$__rr_cur" in
        http://*) __rr_cur_scheme=http ;;
    esac
    if [ "$__rr_cur_scheme" = "http" ] && [ "$__rr_allow_http" -ne 1 ]; then
        die "refusing plaintext http download: $__rr_cur"
    fi
    __rr_nofrag=${__rr_cur%%#*}
    __rr_noquery=${__rr_nofrag%%\?*}
    __rr_rest=${__rr_noquery#*://}
    __rr_auth=${__rr_rest%%/*}
    __rr_origin="${__rr_cur_scheme}://${__rr_auth}"
    if [ "$__rr_noquery" = "$__rr_origin" ]; then
        __rr_cur_path="/"
    else
        __rr_cur_path="/${__rr_rest#*/}"
    fi
    __rr_cur_dir_path=${__rr_cur_path%/*}/
    case "$__rr_loc" in
        https://?*)
            __rr_next=$__rr_loc
            ;;
        http://?*)
            if [ "$__rr_cur_scheme" = "https" ] || [ "$__rr_allow_http" -ne 1 ]; then
                die "refusing protocol-downgrading redirect to $__rr_loc"
            fi
            __rr_next=$__rr_loc
            ;;
        //?*)
            __rr_next="${__rr_cur_scheme}:${__rr_loc}"
            ;;
        /*)
            __rr_next="${__rr_origin}${__rr_loc}"
            ;;
        \?*)
            __rr_next="${__rr_noquery}${__rr_loc}"
            ;;
        \#*)
            die "refusing fragment-only redirect target: $__rr_loc"
            ;;
        *)
            __rr_prefix=${__rr_loc%%/*}
            __rr_prefix=${__rr_prefix%%\?*}
            __rr_prefix=${__rr_prefix%%#*}
            case "$__rr_prefix" in
                *:*) die "refusing redirect to unsupported scheme: $__rr_loc" ;;
            esac
            __rr_next="${__rr_origin}${__rr_cur_dir_path}${__rr_loc}"
            ;;
    esac
    __rr_scheme=${__rr_next%%://*}
    __rr_tail_rest=${__rr_next#*://}
    __rr_authority=${__rr_tail_rest%%/*}
    __rr_authority=${__rr_authority%%\?*}
    __rr_authority=${__rr_authority%%\#*}
    __rr_path_tail=${__rr_tail_rest#"$__rr_authority"}
    case "$__rr_path_tail" in
        /*)
            __rr_normalized=$(normalize_url_path "$__rr_path_tail")
            __rr_next="${__rr_scheme}://${__rr_authority}${__rr_normalized}"
            ;;
    esac
    case "$__rr_next" in
        https://*)
            validate_http_url "redirect target" "$__rr_next" 1
            ;;
        http://*)
            if [ "$__rr_cur_scheme" = "https" ] || [ "$__rr_allow_http" -ne 1 ]; then
                die "refusing protocol-downgrading redirect to $__rr_loc"
            fi
            validate_http_url "redirect target" "$__rr_next" 0
            ;;
        *)
            die "refusing redirect to unsupported scheme: $__rr_loc"
            ;;
    esac
    RESOLVED_URL=$__rr_next
}

curl_pinned_http_download() {
    url=$1
    dest=$2
    cur_url=$url
    hops=0
    while [ "$hops" -le 10 ]; do
        case "$cur_url" in
            https://*)
                curl -fsSL --proto '=https' --proto-redir '=https' -o "$dest" -- "$cur_url" 2>/dev/null
                return $?
                ;;
        esac
        HDR_TMP=$(mktemp)
        if ! curl -fsS --proto '=http' --max-redirs 0 -D "$HDR_TMP" -o "$dest" -- "$cur_url" 2>/dev/null; then
            rm -f "$HDR_TMP"
            HDR_TMP=""
            return 1
        fi
        status=$(awk 'tolower($1) ~ /^http\// { code=$2 } END { print code }' "$HDR_TMP" | tr -d '\r')
        loc=$(awk '
            tolower($0) ~ /^[[:space:]]*location:/ {
                line=$0
                sub(/^[[:space:]]*[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[[:space:]]*/, "", line)
                sub(/\r$/, "", line)
                print line
                exit
            }' "$HDR_TMP")
        rm -f "$HDR_TMP"
        HDR_TMP=""
        case "$status" in
            2??)
                return 0
                ;;
            301|302|303|307|308) ;;
            *) return 1 ;;
        esac
        [ -n "$loc" ] || return 1
        : > "$dest"
        resolve_redirect_url "$cur_url" "$loc" 1
        hops=$((hops + 1))
        [ "$hops" -le 10 ] || die "too many redirects while downloading $url"
        cur_url=$RESOLVED_URL
    done
    return 1
}

wget_download() {
    url=$1
    dest=$2
    allow_http=$3
    cur_url=$url
    hops=0
    while [ "$hops" -le 10 ]; do
        cur_scheme=https
        case "$cur_url" in
            http://*) cur_scheme=http ;;
        esac
        HDR_TMP=$(mktemp)
        if [ "$cur_scheme" = "https" ]; then
            if wget -q --https-only --max-redirect=0 -S -O "$dest" -- "$cur_url" 2>"$HDR_TMP"; then
                rm -f "$HDR_TMP"
                HDR_TMP=""
                return 0
            fi
        else
            if wget -q --max-redirect=0 -S -O "$dest" -- "$cur_url" 2>"$HDR_TMP"; then
                rm -f "$HDR_TMP"
                HDR_TMP=""
                return 0
            fi
        fi
        status=$(awk 'tolower($1) ~ /^http\// { code=$2 } END { print code }' "$HDR_TMP" | tr -d '\r')
        loc=$(awk '
            tolower($0) ~ /^[[:space:]]*location:/ {
                line=$0
                sub(/^[[:space:]]*[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[[:space:]]*/, "", line)
                sub(/\r$/, "", line)
                print line
                exit
            }' "$HDR_TMP")
        rm -f "$HDR_TMP"
        HDR_TMP=""
        case "$status" in
            301|302|303|307|308) ;;
            *) return 1 ;;
        esac
        [ -n "$loc" ] || return 1
        resolve_redirect_url "$cur_url" "$loc" "$allow_http"
        next_url=$RESOLVED_URL
        hops=$((hops + 1))
        [ "$hops" -le 10 ] || die "too many redirects while downloading $url"
        cur_url=$next_url
    done
    return 1
}

download() {
    url=$1
    dest=$2
    allow_http=${3:-0}
    try_download "$url" "$dest" "$allow_http" || die "unable to download $url"
}

try_download() {
    url=$1
    dest=$2
    allow_http=${3:-0}
    if has_unsafe_chars "$url"; then
        die "download URL contains unsafe characters"
    fi
    case "$url" in
        https://*) use_http=0 ;;
        http://*)
            if [ "$allow_http" -ne 1 ]; then
                die "refusing plaintext http download: $url"
            fi
            use_http=1
            ;;
        *) die "unsupported download URL scheme: $url" ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        if [ "$use_http" -eq 1 ]; then
            curl_pinned_http_download "$url" "$dest"
        else
            curl -fsSL --proto '=https' --proto-redir '=https' -o "$dest" -- "$url" 2>/dev/null
        fi
    elif command -v wget >/dev/null 2>&1; then
        if ! wget_supports_safe_redirects; then
            die "installed wget cannot enforce safe redirect limits (missing --https-only/--max-redirect); install curl or GNU wget"
        fi
        wget_download "$url" "$dest" "$use_http"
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

sigstore_url() {
    case "$1" in
        *\?*) printf '%s.sigstore.json?%s' "${1%%\?*}" "${1#*\?}" ;;
        *) printf '%s.sigstore.json' "$1" ;;
    esac
}

read_checksums() {
    checksums_url=$1
    verify=$VERIFY_SIGNATURE
    case "$checksums_url" in
        https://github.com/lilfrogdev/vulnfrog/releases/*)
            if command -v cosign >/dev/null 2>&1; then verify=1; fi
            ;;
    esac
    if [ "$verify" -eq 1 ]; then
        if [ -z "$BUNDLE_TMP" ]; then BUNDLE_TMP=$(mktemp); fi
        download "$(sigstore_url "$checksums_url")" "$BUNDLE_TMP"
        cosign verify-blob --bundle "$BUNDLE_TMP" \
            --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' "$CHECKSUM_TMP" || die "signature verification failed"
    fi
    EXPECTED=$(awk -v f="vulnfrog-agent-linux-${ARCH}" '$2 == f || $2 == ("*" f) {print tolower($1); exit}' "$CHECKSUM_TMP")
    if [ -z "$EXPECTED" ]; then
        if [ "${2:-}" = probe ]; then return 0; fi
        die "no checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url"
    fi
    case "$EXPECTED" in
        *[!0-9a-f]*) die "malformed checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url" ;;
    esac
    [ "${#EXPECTED}" -eq 64 ] || die "malformed checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url"
    if [ "$EXPECTED" = "$INSTALLED_SHA" ]; then NEED_INSTALL=0; fi
}

reconcile() {
    if ! cmp -s "$1" "$2"; then
        chmod "$3" "$1"
        mv -f "$1" "$2"
        CHANGED=1
    else
        chmod "$3" "$2"
    fi
}

usage() {
    cat <<'EOF'
Vulnfrog agent installer

Usage:
  curl -fsSL --proto '=https' --proto-redir '=https' <server>/install.sh | sudo sh -s -- --pair
  curl -fsSL --proto '=https' --proto-redir '=https' <server>/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh
  curl -fsSL --proto '=https' --proto-redir '=https' <server>/install.sh -o /tmp/install.sh && printf '%s\n' "$TOKEN" | sudo sh /tmp/install.sh --enroll-stdin && rm -f /tmp/install.sh

Modes:
  --pair                      Zero-secret pairing: runs "vulnfrog-agent pair" and
                              waits for an operator to approve the PAIR-XXXX code
                              in the server before the service starts. With systemd
                              this runs non-blocking and exits once approval is pending.
  VULNFROG_ENROLL_TOKEN=...   Enrollment token from the server, passed via env
                              (preferred; no enrollment_token stored in agent.yaml).
  --enroll-stdin              Read the enrollment token from stdin.
  --enroll <token>            Legacy token flag; warns because the token leaks
                              into process listings and shell history.

Downloads:
  The installer first tries <server>/agent/ and transparently falls back to
  the GitHub release download base when the self-hosted binary is unavailable.

Options:
  --upgrade                   Refresh the binary even when checksums are disabled
  --version <ver>             Download a specific GitHub release directly
  --download-url <url>        Download directly from this base URL
  --verify-signature          Require Cosign verification of SHA256SUMS
  --uninstall                 Remove the service and binary, retaining config and state
  --purge                     Also remove config and state (requires --uninstall)
  --server <url>              Server base URL (default: @SERVER_URL@)
  --workspace <id>            Workspace ID for --pair (default: $VULNFROG_WORKSPACE)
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
  curl -fsSL --proto '=https' --proto-redir '=https' https://server.example.com/install.sh | sudo sh -s -- --pair --enable-ebpf

  # Mode B: enrollment token via environment, logs enabled
  export VULNFROG_ENROLL_TOKEN=...
  curl -fsSL --proto '=https' --proto-redir '=https' https://server.example.com/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh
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
VERIFY_SIGNATURE=0
EXPLICIT_DOWNLOAD=0
UPGRADE=0
UNINSTALL=0
PURGE=0
CHANGED=0
INTERVAL="5m"
INVENTORY_INTERVAL="60m"
TAGS_BLOCK=""
WORKSPACE_ID=${VULNFROG_WORKSPACE:-}
WORKSPACE_FLAG_SET=0

while [ $# -gt 0 ]; do
    case "$1" in
        --version=*|--download-url=*|--sha256=*|--checksums-url=*|--workspace=*)
            option=${1%%=*}
            value=${1#*=}
            shift
            set -- "$option" "$value" "$@"
            ;;
        --upgrade) UPGRADE=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge) PURGE=1; shift ;;
        --verify-signature) VERIFY_SIGNATURE=1; shift ;;
        --version)
            [ $# -ge 2 ] || die "--version requires a version"
            VER=${2#v}
            case "$VER" in
                ""|[!0-9A-Za-z]*|*[!0-9A-Za-z._-]*) die "invalid --version value" ;;
            esac
            DOWNLOAD_BASE="https://github.com/lilfrogdev/vulnfrog/releases/download/v${VER}"
            EXPLICIT_DOWNLOAD=1
            shift 2
            ;;
        --download-url)
            [ $# -ge 2 ] || die "--download-url requires a URL"
            DOWNLOAD_BASE=${2%/}
            [ -n "$DOWNLOAD_BASE" ] || die "--download-url must not be empty"
            if has_newline "$DOWNLOAD_BASE"; then die "--download-url must not contain newlines"; fi
            EXPLICIT_DOWNLOAD=1
            shift 2
            ;;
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
            case "$2" in
                ""|*[!0-9a-fA-F]*) die "invalid --sha256 digest" ;;
            esac
            [ "${#2}" -eq 64 ] || die "--sha256 requires 64 hex digits"
            SHA256=$(printf '%s' "$2" | tr 'A-F' 'a-f')
            shift 2
            ;;
        --checksums-url)
            [ $# -ge 2 ] || die "--checksums-url requires a URL"
            [ -n "$2" ] || die "--checksums-url must not be empty"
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
        --workspace)
            [ $# -ge 2 ] || die "--workspace requires a value"
            [ -n "$2" ] || die "--workspace must not be empty"
            WORKSPACE_ID=$2
            WORKSPACE_FLAG_SET=1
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

if [ "$PURGE" -eq 1 ] && [ "$UNINSTALL" -eq 0 ]; then
    die "--purge requires --uninstall"
fi
if [ "$VERIFY_SIGNATURE" -eq 1 ]; then
    [ "$SKIP_CHECKSUM" -eq 0 ] || die "--verify-signature cannot be combined with --skip-checksum"
    [ -z "$SHA256" ] || die "--verify-signature cannot be combined with --sha256"
    command -v cosign >/dev/null 2>&1 || die "--verify-signature requires cosign"
fi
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

if [ "$UNINSTALL" -eq 0 ] && { [ "$PAIR_MODE" -eq 1 ] || [ "$WORKSPACE_FLAG_SET" -eq 1 ]; }; then
    if [ -n "$WORKSPACE_ID" ]; then
        if has_unsafe_chars "$WORKSPACE_ID"; then
            die "--workspace must not contain whitespace or control characters"
        fi
        [ "${#WORKSPACE_ID}" -le 128 ] || die "--workspace is too long"
    fi
fi

if [ "$UNINSTALL" -eq 0 ]; then
    validate_http_url "--server" "$SERVER_URL" 0
    if [ "$CHECKSUMS_URL_SET" -eq 1 ]; then
        validate_http_url "--checksums-url" "$CHECKSUMS_URL" 1
    elif [ "$SKIP_CHECKSUM" -eq 0 ] && [ -z "$SHA256" ]; then
        validate_http_url "--checksums-url" "$CHECKSUMS_URL" 1
    fi
    if [ -n "$SHA256" ]; then
        validate_http_url "--download-url" "$DOWNLOAD_BASE" 0
    else
        validate_http_url "--download-url" "$DOWNLOAD_BASE" 1
    fi
fi

if [ "$(id -u)" -ne 0 ]; then
    die "must be run as root (try: sudo sh)"
fi

SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    SYSTEMD=1
fi
if [ "$UNINSTALL" -eq 1 ]; then
    if [ "$SYSTEMD" -eq 1 ]; then
        systemctl stop vulnfrog-agent 2>/dev/null || true
        systemctl disable vulnfrog-agent 2>/dev/null || true
    fi
    rm -f "$UNIT" "$SENSORS_UNIT"
    rmdir "$DROPIN_DIR" 2>/dev/null || true
    rm -f "$BIN" "${BIN}".tmp.*
    if [ "$SYSTEMD" -eq 1 ]; then systemctl daemon-reload 2>/dev/null || true; fi
    if [ "$PURGE" -eq 1 ]; then
        rm -f "$CONFIG_FILE"
        rm -rf "$STATE_DIR"
        rmdir "$CONFIG_DIR" 2>/dev/null || true
        printf 'Uninstalled vulnfrog-agent and purged configuration and state.\n'
    else
        printf 'Uninstalled vulnfrog-agent (kept %s and %s; pass --purge to remove them).\n' "$CONFIG_FILE" "$STATE_DIR"
    fi
    exit 0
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

NEED_INSTALL=1
INSTALLED_SHA=""
EXPECTED=$SHA256
if [ -x "$BIN" ]; then
    if [ "$SKIP_CHECKSUM" -eq 0 ] || [ -n "$SHA256" ]; then
        INSTALLED_SHA=$(sha256_file "$BIN" | tr 'A-F' 'a-f')
        if [ -n "$SHA256" ] && [ "$INSTALLED_SHA" = "$SHA256" ]; then NEED_INSTALL=0; fi
    elif [ "$UPGRADE" -eq 0 ]; then
        NEED_INSTALL=0
    fi
fi

USE_SELF_HOSTED=1
if [ "$EXPLICIT_DOWNLOAD" -eq 1 ] || [ "$CHECKSUMS_URL_SET" -eq 1 ] || [ "$VERIFY_SIGNATURE" -eq 1 ]; then
    USE_SELF_HOSTED=0
fi
if [ "$USE_SELF_HOSTED" -eq 1 ]; then
    case "$SERVER_URL" in
        https://*) ;;
        *)
            if [ -z "$SHA256" ]; then
                USE_SELF_HOSTED=0
            fi
            ;;
    esac
fi

BIN_ALLOW_HTTP=0
if [ -n "$SHA256" ]; then BIN_ALLOW_HTTP=1; fi

SELF_CHECKSUMS_URL="${SERVER_URL}/agent/SHA256SUMS"
SELF_CHECKSUMS_FOUND=0
if [ "$SKIP_CHECKSUM" -eq 0 ] && [ -z "$SHA256" ]; then
    CHECKSUM_TMP=$(mktemp)
    if [ "$USE_SELF_HOSTED" -eq 1 ]; then
        if try_download "$SELF_CHECKSUMS_URL" "$CHECKSUM_TMP" 0; then
            SELF_CHECKSUMS_FOUND=1
            read_checksums "$SELF_CHECKSUMS_URL" probe
        fi
    else
        try_download "$CHECKSUMS_URL" "$CHECKSUM_TMP" 0 || die "unable to download checksums from $CHECKSUMS_URL"
        read_checksums "$CHECKSUMS_URL"
    fi
fi

if [ "$NEED_INSTALL" -eq 1 ]; then
    TMP_FILE=$(mktemp)
    if [ "$USE_SELF_HOSTED" -eq 1 ] && try_download "${SERVER_URL}/agent/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE" "$BIN_ALLOW_HTTP"; then
        if [ -n "$CHECKSUM_TMP" ]; then
            [ "$SELF_CHECKSUMS_FOUND" -eq 1 ] || die "unable to download checksums from $SELF_CHECKSUMS_URL"
            [ -n "$EXPECTED" ] || die "no checksum entry for vulnfrog-agent-linux-${ARCH} in $SELF_CHECKSUMS_URL"
        fi
    else
        if [ -n "$CHECKSUM_TMP" ] && [ "$USE_SELF_HOSTED" -eq 1 ]; then
            try_download "$CHECKSUMS_URL" "$CHECKSUM_TMP" 0 || die "unable to download checksums from $CHECKSUMS_URL"
            read_checksums "$CHECKSUMS_URL"
        fi
        if [ "$NEED_INSTALL" -eq 1 ]; then
            download "${DOWNLOAD_BASE}/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE" "$BIN_ALLOW_HTTP"
        fi
    fi
fi
if [ "$NEED_INSTALL" -eq 1 ]; then
    [ -s "$TMP_FILE" ] || die "downloaded agent binary is empty"
    if [ -n "$EXPECTED" ]; then verify_digest "$TMP_FILE" "$EXPECTED"; fi
    STAGE_BIN="${BIN}.tmp.$$"
    install -m 0755 "$TMP_FILE" "$STAGE_BIN"
    mv -f "$STAGE_BIN" "$BIN"
    STAGE_BIN=""
    CHANGED=1
fi

umask 077
TMP_CFG=$(mktemp "$CONFIG_DIR/.agent.yaml.XXXXXX")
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
} > "$TMP_CFG"
reconcile "$TMP_CFG" "$CONFIG_FILE" 0600

if [ "$SYSTEMD" -eq 1 ] || [ -d /etc/systemd/system ]; then
    TMP_UNIT=$(mktemp "${UNIT}.XXXXXX")
    cat > "$TMP_UNIT" <<'UNIT'
[Unit]
Description=Vulnfrog agent
Documentation=https://github.com/lilfrogdev/vulnfrog
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/bin/vulnfrog-agent run --config /etc/vulnfrog/agent.yaml --state-file /var/lib/vulnfrog-agent/agent.token
ExecReload=/bin/kill -HUP $MAINPID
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
    reconcile "$TMP_UNIT" "$UNIT" 0644

    if [ "$ENABLE_EBPF" -eq 1 ]; then
        install -d -m 0755 "$DROPIN_DIR"
        TMP_DROPIN=$(mktemp "$DROPIN_DIR/.sensors.conf.XXXXXX")
        {
            printf '[Service]\n'
            printf 'CapabilityBoundingSet=\n'
            printf 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON\n'
            printf 'Environment=VULNFROG_ENABLE_EBPF=true\n'
            if [ "$ENABLE_LOGS" -eq 1 ]; then
                printf 'Environment=VULNFROG_ENABLE_LOGS=true\n'
            fi
        } > "$TMP_DROPIN"
        reconcile "$TMP_DROPIN" "$SENSORS_UNIT" 0644
    elif [ -f "$SENSORS_UNIT" ]; then
        rm -f "$SENSORS_UNIT"
        rmdir "$DROPIN_DIR" 2>/dev/null || true
        CHANGED=1
    fi
fi

if [ ! -f "$TOKEN_FILE" ]; then
    if [ "$PAIR_MODE" -eq 1 ]; then
        if [ -n "$WORKSPACE_ID" ]; then
            if [ "$SYSTEMD" -eq 1 ]; then
                "$BIN" pair --non-blocking --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE" --workspace "$WORKSPACE_ID"
            else
                "$BIN" pair --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE" --workspace "$WORKSPACE_ID"
            fi
        elif [ "$SYSTEMD" -eq 1 ]; then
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

if [ "$SYSTEMD" -eq 1 ]; then
    systemctl daemon-reload
    if systemctl is-active --quiet vulnfrog-agent; then
        if [ "$CHANGED" -eq 1 ]; then
            systemctl restart vulnfrog-agent
        fi
    else
        systemctl enable --now vulnfrog-agent
    fi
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
