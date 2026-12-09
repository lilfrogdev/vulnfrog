#!/bin/sh
# Install the prebuilt vulnfrog CLI from GitHub Releases.
#
# Usage: install.sh [--version <ver>] [--dir <dir>] [--sha256 <hex>] [--dry-run]
set -eu

REPO="lilfrogdev/vulnfrog"
PROG="vulnfrog"

VERSION="latest"
INSTALL_DIR=""
SHA256_EXPECTED=""
DRY_RUN=0

usage() {
	cat <<'EOF'
Install the vulnfrog CLI from GitHub Releases.

Usage:
  install.sh [options]

Options:
  --version <ver>   Release to install, e.g. 0.10.2 or v0.10.2 (default: latest)
  --dir <dir>       Install directory (default: /usr/local/bin when root or
                    writable, otherwise $HOME/.local/bin)
  --sha256 <hex>    Pinned SHA-256 of the binary. When set, SHA256SUMS is not
                    downloaded and the download is verified against this digest.
  --dry-run         Print resolved platform, asset, URLs, checksum and install
                    path, then exit. Makes no network calls and writes nothing.
  -h, --help        Show this help and exit.

Examples:
  install.sh
  install.sh --version 0.10.2
  install.sh --dir "$HOME/.local/bin"
  install.sh --sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
EOF
}

die() {
	printf 'install: error: %s\n' "$*" >&2
	exit 1
}

need_value() {
	[ "$2" -ge 2 ] || die "$1 requires a value"
}

# Reject newlines and control characters in user-supplied option values.
reject_unsafe() {
	_label="$1"
	_value="$2"
	case "$_value" in
	*'
'*)
		die "$_label must not contain newlines"
		;;
	esac
	if [ "$(printf '%s' "$_value" | LC_ALL=C tr -d '[:print:]' | LC_ALL=C wc -c | LC_ALL=C tr -d '[:space:]')" != "0" ]; then
		die "$_label must not contain control characters"
	fi
}

lower() {
	printf '%s' "$1" | tr 'A-F' 'a-f'
}

detect_platform() {
	_uname_s="$(uname -s)"
	case "$_uname_s" in
	Linux) OS="linux" ;;
	Darwin) OS="darwin" ;;
	*) die "unsupported operating system: $_uname_s (supported: Linux, Darwin)" ;;
	esac

	_uname_m="$(uname -m)"
	case "$_uname_m" in
	x86_64 | amd64) ARCH="amd64" ;;
	aarch64 | arm64) ARCH="arm64" ;;
	*) die "unsupported architecture: $_uname_m (supported: x86_64/amd64, aarch64/arm64)" ;;
	esac
}

default_dir() {
	if [ "$(id -u)" -eq 0 ]; then
		printf '%s\n' "/usr/local/bin"
	elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
		printf '%s\n' "/usr/local/bin"
	else
		[ -n "${HOME:-}" ] || die "HOME is not set; pass --dir <dir>"
		printf '%s\n' "${HOME}/.local/bin"
	fi
}

detect_downloader() {
	DOWNLOADER=""
	if command -v curl >/dev/null 2>&1; then
		DOWNLOADER="curl"
	elif command -v wget >/dev/null 2>&1; then
		DOWNLOADER="wget"
	fi
}

fetch() {
	_url="$1"
	_dest="$2"
	case "${DOWNLOADER:-}" in
	curl) curl -fsSL -o "$_dest" "$_url" ;;
	wget) wget -qO "$_dest" "$_url" ;;
	*) die "neither curl nor wget is available" ;;
	esac
}

detect_sha_tool() {
	SHA_TOOL=""
	if command -v sha256sum >/dev/null 2>&1; then
		SHA_TOOL="sha256sum"
	elif command -v shasum >/dev/null 2>&1; then
		SHA_TOOL="shasum"
	fi
}

sha256_of() {
	case "${SHA_TOOL:-}" in
	sha256sum) LC_ALL=C sha256sum "$1" | awk '{ print $1 }' ;;
	shasum) LC_ALL=C shasum -a 256 "$1" | awk '{ print $1 }' ;;
	*) die "no SHA-256 tool found (need sha256sum or shasum)" ;;
	esac
}

assert_digest() {
	case "$1" in
	*[!0-9a-fA-F]* | "") die "malformed SHA-256 digest: $1" ;;
	esac
	[ "${#1}" -eq 64 ] || die "malformed SHA-256 digest (expected 64 hex chars): $1"
}

# ---------------------------------------------------------------- arguments

while [ "$#" -gt 0 ]; do
	case "$1" in
	--version)
		need_value "--version" "$#"
		VERSION="$2"
		shift 2
		;;
	--version=*)
		VERSION="${1#*=}"
		shift
		;;
	--dir)
		need_value "--dir" "$#"
		INSTALL_DIR="$2"
		shift 2
		;;
	--dir=*)
		INSTALL_DIR="${1#*=}"
		shift
		;;
	--sha256)
		need_value "--sha256" "$#"
		SHA256_EXPECTED="$2"
		shift 2
		;;
	--sha256=*)
		SHA256_EXPECTED="${1#*=}"
		shift
		;;
	--dry-run)
		DRY_RUN=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		die "unknown option: $1 (try --help)"
		;;
	esac
done

reject_unsafe "--version" "$VERSION"
reject_unsafe "--dir" "$INSTALL_DIR"
reject_unsafe "--sha256" "$SHA256_EXPECTED"

if [ -n "$INSTALL_DIR" ]; then
	case "$INSTALL_DIR" in
	-*) die "invalid --dir value: $INSTALL_DIR" ;;
	esac
fi

VER=""
if [ "$VERSION" = "latest" ]; then
	VERSION_LABEL="latest"
else
	VER="${VERSION#v}"
	case "$VER" in
	"" | [!0-9A-Za-z]* | *[!0-9A-Za-z._-]*) die "invalid --version value: $VERSION" ;;
	esac
	VERSION_LABEL="$VER"
fi

if [ -n "$SHA256_EXPECTED" ]; then
	assert_digest "$SHA256_EXPECTED"
	SHA256_EXPECTED="$(lower "$SHA256_EXPECTED")"
fi

# ------------------------------------------------------------- resolution

detect_platform

if [ -z "$INSTALL_DIR" ]; then
	INSTALL_DIR="$(default_dir)"
fi
TARGET="${INSTALL_DIR}/${PROG}"
ASSET="${PROG}-${OS}-${ARCH}"

if [ "$VERSION" = "latest" ]; then
	BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
	BASE_URL="https://github.com/${REPO}/releases/download/v${VER}"
fi
ASSET_URL="${BASE_URL}/${ASSET}"
CHECKSUM_URL="${BASE_URL}/SHA256SUMS"

# ----------------------------------------------------------------- dry run

if [ "$DRY_RUN" -eq 1 ]; then
	detect_downloader
	if [ -n "$SHA256_EXPECTED" ]; then
		CHECKSUM_SOURCE="pinned --sha256 (SHA256SUMS not fetched)"
	else
		CHECKSUM_SOURCE="$CHECKSUM_URL"
	fi
	printf 'vulnfrog installer dry run (no network calls, no files written)\n'
	printf '  os:              %s\n' "$OS"
	printf '  arch:            %s\n' "$ARCH"
	printf '  version:         %s\n' "$VERSION_LABEL"
	printf '  asset:           %s\n' "$ASSET"
	printf '  download url:    %s\n' "$ASSET_URL"
	printf '  checksum url:    %s\n' "$CHECKSUM_SOURCE"
	if [ -n "$SHA256_EXPECTED" ]; then
		printf '  expected sha256: %s\n' "$SHA256_EXPECTED"
	fi
	printf '  downloader:      %s\n' "${DOWNLOADER:-none found}"
	printf '  install dir:     %s\n' "$INSTALL_DIR"
	printf '  install path:    %s\n' "$TARGET"
	exit 0
fi

# ------------------------------------------------------------------ install

detect_downloader
[ -n "$DOWNLOADER" ] || die "neither curl nor wget is available"
detect_sha_tool
[ -n "$SHA_TOOL" ] || die "no SHA-256 tool found (need sha256sum or shasum)"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vulnfrog-install.XXXXXX")" || die "cannot create temporary directory"

cleanup() {
	if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
		rm -rf "$TMP_DIR"
	fi
}
trap cleanup EXIT INT TERM

printf 'Downloading vulnfrog %s (%s)\n' "$VERSION_LABEL" "$ASSET_URL"
fetch "$ASSET_URL" "${TMP_DIR}/${ASSET}"
[ -s "${TMP_DIR}/${ASSET}" ] || die "downloaded file is empty: $ASSET_URL"

if [ -n "$SHA256_EXPECTED" ]; then
	EXPECTED="$SHA256_EXPECTED"
else
	fetch "$CHECKSUM_URL" "${TMP_DIR}/SHA256SUMS"
	EXPECTED="$(awk -v asset="$ASSET" '$2 == asset { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
	[ -n "$EXPECTED" ] || die "no checksum entry for ${ASSET} in SHA256SUMS"
	EXPECTED="$(lower "$EXPECTED")"
	assert_digest "$EXPECTED"
fi

ACTUAL="$(lower "$(sha256_of "${TMP_DIR}/${ASSET}")")"
if [ "$ACTUAL" != "$EXPECTED" ]; then
	printf 'install: error: SHA-256 mismatch, refusing to install\n  expected: %s\n  actual:   %s\n' "$EXPECTED" "$ACTUAL" >&2
	exit 1
fi
printf 'Verified SHA-256: %s\n' "$ACTUAL"

mkdir -p "$INSTALL_DIR" || die "cannot create install directory: $INSTALL_DIR"
if ! install -m 0755 "${TMP_DIR}/${ASSET}" "$TARGET" 2>/dev/null; then
	die "failed to install ${TARGET} (permission denied? use --dir \"\$HOME/.local/bin\" or re-run with sudo)"
fi

printf '\nInstalled vulnfrog %s -> %s\n' "$VERSION_LABEL" "$TARGET"

case ":${PATH:-}:" in
*":${INSTALL_DIR}:"*) ;;
*)
	printf '\nNote: %s is not on your PATH. Add it, e.g.:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
	;;
esac

printf '\nVerify:  %s version\n' "$PROG"
printf 'Next:    %s setup   # or: %s login\n' "$PROG" "$PROG"
