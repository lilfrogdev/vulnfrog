#!/bin/sh
# Install the prebuilt vulnfrog CLI from GitHub Releases.
#
# Usage: curl -fsSL https://vulnfrog.com/install.sh | sh
set -eu

REPO="lilfrogdev/vulnfrog"
PROG="vulnfrog"

VERSION="latest"
INSTALL_DIR=""
SHA256_EXPECTED=""
DRY_RUN=0
VERIFY_SIGNATURE=0
UNINSTALL=0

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
  --verify-signature Require Cosign verification of SHA256SUMS (automatic when
                    Cosign is available). Cannot be used with --sha256.
  --uninstall       Remove the binary from the selected directory.
  --dry-run         Print resolved platform, asset, URLs, checksum and install
                    path, then exit. Makes no network calls and writes nothing.
  -h, --help        Show this help and exit.

Examples:
  curl -fsSL https://vulnfrog.com/install.sh | sh
  install.sh --verify-signature
  install.sh --uninstall --dry-run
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

has_unsafe_url_chars() {
	_value="$1"
	case "$_value" in
	*' '* | *'	'*)
		return 0
		;;
	esac
	if [ "$(printf '%s' "$_value" | LC_ALL=C tr -d '[:print:]' | LC_ALL=C wc -c | LC_ALL=C tr -d '[:space:]')" != "0" ]; then
		return 0
	fi
	return 1
}

lower() {
	printf '%s' "$1" | tr 'A-F' 'a-f'
}

sh_quote() {
	_sq_in="$1"
	_sq_out="'"
	while [ -n "$_sq_in" ]; do
		case "$_sq_in" in
		*"'"*)
			_sq_prefix=${_sq_in%%\'*}
			_sq_out="${_sq_out}${_sq_prefix}'\\''"
			_sq_in=${_sq_in#*\'}
			;;
		*)
			_sq_out="${_sq_out}${_sq_in}"
			_sq_in=""
			;;
		esac
	done
	printf '%s' "${_sq_out}'"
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

wget_supports_https_only() {
	_help="$(wget --help 2>&1 || true)"
	case "$_help" in
	*--https-only*) ;;
	*) return 1 ;;
	esac
	case "$_help" in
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

wget_https_download() {
	_orig_url="$1"
	_wget_url="$1"
	_wget_dest="$2"
	_hops=0
	while [ "$_hops" -le 10 ]; do
		_cur_scheme=https
		case "$_wget_url" in
		http://*) _cur_scheme=http ;;
		esac
		_hdr="${TMP_DIR}/wget-headers.$$"
		if [ "$_cur_scheme" = "https" ]; then
			if wget -q --https-only --max-redirect=0 -S -O "$_wget_dest" -- "$_wget_url" 2>"$_hdr"; then
				rm -f "$_hdr"
				return 0
			fi
		else
			if wget -q --max-redirect=0 -S -O "$_wget_dest" -- "$_wget_url" 2>"$_hdr"; then
				rm -f "$_hdr"
				return 0
			fi
		fi
		_status="$(awk 'tolower($1) ~ /^http\// { code=$2 } END { print code }' "$_hdr" | tr -d '\r')"
		_loc="$(awk '
			tolower($0) ~ /^[[:space:]]*location:/ {
				line=$0
				sub(/^[[:space:]]*[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[[:space:]]*/, "", line)
				sub(/\r$/, "", line)
				print line
				exit
			}' "$_hdr")"
		rm -f "$_hdr"
		case "$_status" in
		301|302|303|307|308) ;;
		*) return 1 ;;
		esac
		[ -n "$_loc" ] || return 1
		if has_unsafe_url_chars "$_loc"; then
			die "refusing unsafe redirect target: $_loc"
		fi
		_cur_nofrag=${_wget_url%%#*}
		_cur_noquery=${_cur_nofrag%%\?*}
		_cur_rest=${_cur_noquery#*://}
		_cur_auth=${_cur_rest%%/*}
		_cur_origin="${_cur_scheme}://${_cur_auth}"
		if [ "$_cur_noquery" = "$_cur_origin" ]; then
			_cur_dir=$_cur_origin
		else
			_cur_dir=${_cur_noquery%/*}
		fi
		case "$_loc" in
		https://?*)
			_next="$_loc"
			;;
		http://?*)
			die "refusing protocol-downgrading redirect to $_loc"
			;;
		//?*)
			_next="${_cur_scheme}:${_loc}"
			;;
		/*)
			_next="${_cur_origin}${_loc}"
			;;
		\?*)
			_next="${_cur_noquery}${_loc}"
			;;
		\#*)
			die "refusing fragment-only redirect target: $_loc"
			;;
		*)
			_loc_prefix=${_loc%%/*}
			_loc_prefix=${_loc_prefix%%\?*}
			_loc_prefix=${_loc_prefix%%#*}
			case "$_loc_prefix" in
			*:*) die "refusing redirect to unsupported scheme: $_loc" ;;
			esac
			_next="${_cur_dir}/${_loc}"
			;;
		esac
		_next_scheme=${_next%%://*}
		_next_rest=${_next#*://}
		_next_auth=${_next_rest%%/*}
		_next_auth=${_next_auth%%\?*}
		_next_auth=${_next_auth%%\#*}
		_next_tail=${_next_rest#"$_next_auth"}
		case "$_next_tail" in
		/*)
			_next_norm="$(normalize_url_path "$_next_tail")"
			_next="${_next_scheme}://${_next_auth}${_next_norm}"
			;;
		esac
		_hops=$((_hops + 1))
		[ "$_hops" -le 10 ] || die "too many redirects while downloading $_orig_url"
		_wget_url="$_next"
	done
	return 1
}

fetch() {
	_url="$1"
	_dest="$2"
	case "$_url" in
	https://*) ;;
	*) die "refusing non-https download URL: $_url" ;;
	esac
	if has_unsafe_url_chars "$_url"; then
		die "download URL contains unsafe characters"
	fi
	case "${DOWNLOADER:-}" in
	curl) curl -fsSL --proto '=https' --proto-redir '=https' -o "$_dest" -- "$_url" || die "unable to download $_url" ;;
	wget)
		if ! wget_supports_https_only; then
			die "installed wget cannot prevent HTTPS-to-HTTP redirect downgrades (missing --https-only/--max-redirect); install curl or GNU wget"
		fi
		wget_https_download "$_url" "$_dest" || die "unable to download $_url"
		;;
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

lookup_checksum() {
	_file="$1"
	_asset="$2"
	_count="$(awk -v asset="$_asset" '($2 == asset) || ($2 == "*" asset) { count++ } END { print count + 0 }' "$_file")"
	case "$_count" in
	0) return 0 ;;
	1) ;;
	*) die "duplicate checksum entries for ${_asset} in SHA256SUMS" ;;
	esac
	_digest="$(awk -v asset="$_asset" '($2 == asset) || ($2 == "*" asset) { print $1; exit }' "$_file")"
	_digest="$(lower "$_digest")"
	assert_digest "$_digest"
	printf '%s' "$_digest"
}

verify_sha256() {
	_path="$1"
	_expected="$2"
	_actual="$(lower "$(sha256_of "$_path")")"
	if [ "$_actual" != "$_expected" ]; then
		printf 'install: error: SHA-256 mismatch, refusing to install\n  expected: %s\n  actual:   %s\n' "$_expected" "$_actual" >&2
		exit 1
	fi
	printf 'Verified SHA-256: %s\n' "$_actual"
}

tar_supports_gzip_extract() {
	command -v tar >/dev/null 2>&1 || return 1
	_probe="${TMP_DIR}/tar-probe.tar.gz"
	# Minimal valid gzip-compressed ustar archive with a single 1-byte regular file "p" ("x").
	printf '\037\213\010\000\000\000\000\000\002\377\355\316\313\011\200\100\014\004\320\224\142\011\273\040\333\217\035\210\037\260\174\243\047\361\256\040\276\167\231\060\227\311\030\317\053\251\365\375\231\351\236\251\136\356\243\157\265\266\350\312\013\277\305\072\057\303\224\223\361\117\133\000\000\000\000\000\000\000\000\000\360\105\073\363\214\352\117\000\050\000\000' >"$_probe" || return 1
	_p_list="$(tar -tzf "$_probe" 2>/dev/null)" || { rm -f "$_probe"; return 1; }
	[ "$_p_list" = "p" ] || { rm -f "$_probe"; return 1; }
	_p_verb="$(tar -tvzf "$_probe" 2>/dev/null)" || { rm -f "$_probe"; return 1; }
	case "$_p_verb" in
	-*) ;;
	*) rm -f "$_probe"; return 1 ;;
	esac
	if tar --no-same-owner --version >/dev/null 2>&1; then
		_p_out="$(tar --no-same-owner -xOzf "$_probe" -- p 2>/dev/null)" || { rm -f "$_probe"; return 1; }
	else
		_p_out="$(tar -xOozf "$_probe" -- p 2>/dev/null)" || { rm -f "$_probe"; return 1; }
	fi
	rm -f "$_probe"
	[ "$_p_out" = "x" ]
}

extract_verified_archive() {
	_archive="$1"
	_asset="$2"
	_dir="$3"
	_list_out="${TMP_DIR}/tar-list.out"
	_list_err="${TMP_DIR}/tar-list.err"
	_verb_out="${TMP_DIR}/tar-verbose.out"
	_verb_err="${TMP_DIR}/tar-verbose.err"
	_ext_err="${TMP_DIR}/tar-extract.err"
	if ! tar -tzf "$_archive" >"$_list_out" 2>"$_list_err"; then
		die "failed to list archive: $_archive"
	fi
	[ ! -s "$_list_err" ] || die "archive listing reported warnings: $_archive"
	_members="$(cat "$_list_out")"
	[ "$_members" = "$_asset" ] || die "archive member mismatch: expected ${_asset}"
	if ! tar -tvzf "$_archive" >"$_verb_out" 2>"$_verb_err"; then
		die "failed to inspect archive: $_archive"
	fi
	[ ! -s "$_verb_err" ] || die "archive inspection reported warnings: $_archive"
	_verbose="$(cat "$_verb_out")"
	case "$_verbose" in
	-*) ;;
	*) die "archive member is not a regular file: ${_asset}" ;;
	esac
	case "$_verbose" in
	*'
'*) die "archive contains multiple entries: $_archive" ;;
	esac
	case "$_verbose" in
	*' -> '* | *' link to '*) die "archive member is a link: ${_asset}" ;;
	esac
	case "$_verbose" in
	*" ${_asset}" | *"	${_asset}") ;;
	*) die "archive member mismatch: expected ${_asset}" ;;
	esac
	mkdir -p "$_dir" || die "cannot create extraction directory: $_dir"
	chmod 0700 "$_dir" || die "cannot restrict extraction directory: $_dir"
	rm -f "${_dir}/${_asset}"
	if tar --no-same-owner --version >/dev/null 2>&1; then
		if ! tar --no-same-owner -xOzf "$_archive" -- "$_asset" >"${_dir}/${_asset}" 2>"$_ext_err"; then
			die "failed to extract ${_asset} from archive"
		fi
	else
		if ! tar -xOozf "$_archive" -- "$_asset" >"${_dir}/${_asset}" 2>"$_ext_err"; then
			die "failed to extract ${_asset} from archive"
		fi
	fi
	[ ! -s "$_ext_err" ] || die "archive extraction reported warnings: $_archive"
	if [ -L "${_dir}/${_asset}" ] || [ ! -f "${_dir}/${_asset}" ] || [ ! -s "${_dir}/${_asset}" ]; then
		die "extracted binary is missing, empty, or not a regular file: ${_asset}"
	fi
	_entries="$(find "$_dir" -mindepth 1 | wc -l | tr -d '[:space:]')"
	[ "$_entries" = "1" ] || die "archive extraction produced unexpected files"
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
	--verify-signature)
		VERIFY_SIGNATURE=1
		shift
		;;
	--uninstall)
		UNINSTALL=1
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
	VER="${VERSION#[vV]}"
	case "$VER" in
	"" | [!0-9A-Za-z]* | *[!0-9A-Za-z._-]*) die "invalid --version value: $VERSION" ;;
	esac
	VERSION_LABEL="$VER"
fi

if [ -n "$SHA256_EXPECTED" ]; then
	[ "$VERIFY_SIGNATURE" -eq 0 ] || die "--verify-signature cannot be combined with --sha256"
	assert_digest "$SHA256_EXPECTED"
	SHA256_EXPECTED="$(lower "$SHA256_EXPECTED")"
fi

# ------------------------------------------------------------- resolution

if [ -z "$INSTALL_DIR" ]; then
	INSTALL_DIR="$(default_dir)"
fi
TARGET="${INSTALL_DIR}/${PROG}"
if [ "$UNINSTALL" -eq 1 ]; then
	if [ "$DRY_RUN" -eq 1 ]; then
		printf 'vulnfrog installer dry run\n  action: uninstall\n  install dir: %s\n  install path: %s\n' "$INSTALL_DIR" "$TARGET"
	elif [ -e "$TARGET" ] || [ -L "$TARGET" ]; then
		rm -f "$TARGET" || die "cannot remove $TARGET (check permissions or re-run with sudo)"
		printf 'Removed %s\n' "$TARGET"
	else
		printf '%s is not installed\n' "$TARGET"
	fi
	exit 0
fi

detect_platform
ASSET="${PROG}-${OS}-${ARCH}"

if [ "$VERSION" = "latest" ]; then
	BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
	BASE_URL="https://github.com/${REPO}/releases/download/v${VER}"
fi
ASSET_URL="${BASE_URL}/${ASSET}"
ARCHIVE_ASSET="${ASSET}.tar.gz"
ARCHIVE_URL="${BASE_URL}/${ARCHIVE_ASSET}"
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
	if [ -z "$SHA256_EXPECTED" ]; then
		printf '  archive url:     %s (preferred when listed in SHA256SUMS)\n' "$ARCHIVE_URL"
	fi
	printf '  checksum url:    %s\n' "$CHECKSUM_SOURCE"
	if [ -n "$SHA256_EXPECTED" ]; then
		printf '  expected sha256: %s\n' "$SHA256_EXPECTED"
	fi
	if [ "$VERIFY_SIGNATURE" -eq 1 ]; then
		POLICY="required (cosign)"
	elif [ -n "$SHA256_EXPECTED" ]; then
		POLICY="not applicable (pinned digest)"
	elif command -v cosign >/dev/null 2>&1; then
		POLICY="automatic (cosign found on PATH)"
	else
		POLICY="skipped (cosign not on PATH; pass --verify-signature to require)"
	fi
	printf '  signature:       %s\n' "$POLICY"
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

TMP_TARGET=""
cleanup() {
	if [ -n "$TMP_TARGET" ]; then
		rm -f "$TMP_TARGET"
	fi
	if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
		rm -rf "$TMP_DIR"
	fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ "$VERIFY_SIGNATURE" -eq 1 ]; then
	command -v cosign >/dev/null 2>&1 || die "--verify-signature requires cosign"
fi

if [ -n "$SHA256_EXPECTED" ]; then
	printf 'Downloading vulnfrog %s (%s)\n' "$VERSION_LABEL" "$ASSET_URL"
	fetch "$ASSET_URL" "${TMP_DIR}/${ASSET}"
	[ -s "${TMP_DIR}/${ASSET}" ] || die "downloaded file is empty: $ASSET_URL"
	verify_sha256 "${TMP_DIR}/${ASSET}" "$SHA256_EXPECTED"
	INSTALL_SRC="${TMP_DIR}/${ASSET}"
else
	CHECKSUMS="${TMP_DIR}/SHA256SUMS"
	fetch "$CHECKSUM_URL" "$CHECKSUMS"
	if [ "$VERIFY_SIGNATURE" -eq 1 ] || command -v cosign >/dev/null 2>&1; then
		BUNDLE="${TMP_DIR}/SHA256SUMS.sigstore.json"
		fetch "${CHECKSUM_URL}.sigstore.json" "$BUNDLE" || die "unable to download signature bundle"
		cosign verify-blob --bundle "$BUNDLE" \
			--certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
			--certificate-oidc-issuer 'https://token.actions.githubusercontent.com' "$CHECKSUMS" || die "signature verification failed"
	fi
	ARCHIVE_EXPECTED="$(lookup_checksum "$CHECKSUMS" "$ARCHIVE_ASSET")" || exit 1
	RAW_EXPECTED="$(lookup_checksum "$CHECKSUMS" "$ASSET")" || exit 1
	if [ -n "$ARCHIVE_EXPECTED" ] && tar_supports_gzip_extract; then
		printf 'Downloading vulnfrog %s (%s)\n' "$VERSION_LABEL" "$ARCHIVE_URL"
		fetch "$ARCHIVE_URL" "${TMP_DIR}/${ARCHIVE_ASSET}"
		ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_ASSET}"
		[ -s "$ARCHIVE_PATH" ] || die "downloaded file is empty: $ARCHIVE_URL"
		verify_sha256 "$ARCHIVE_PATH" "$ARCHIVE_EXPECTED"
		EXTRACT_DIR="${TMP_DIR}/extract"
		extract_verified_archive "$ARCHIVE_PATH" "$ASSET" "$EXTRACT_DIR"
		if [ -n "$RAW_EXPECTED" ]; then
			verify_sha256 "${EXTRACT_DIR}/${ASSET}" "$RAW_EXPECTED"
		fi
		INSTALL_SRC="${EXTRACT_DIR}/${ASSET}"
	else
		[ -n "$RAW_EXPECTED" ] || die "no checksum entry for ${ASSET} in SHA256SUMS"
		printf 'Downloading vulnfrog %s (%s)\n' "$VERSION_LABEL" "$ASSET_URL"
		fetch "$ASSET_URL" "${TMP_DIR}/${ASSET}"
		[ -s "${TMP_DIR}/${ASSET}" ] || die "downloaded file is empty: $ASSET_URL"
		verify_sha256 "${TMP_DIR}/${ASSET}" "$RAW_EXPECTED"
		INSTALL_SRC="${TMP_DIR}/${ASSET}"
	fi
fi

mkdir -p "$INSTALL_DIR" || die "cannot create install directory: $INSTALL_DIR"
TMP_TARGET="${INSTALL_DIR}/.${PROG}.tmp.$$"
if ! install -m 0755 "$INSTALL_SRC" "$TMP_TARGET" 2>/dev/null || ! mv -f "$TMP_TARGET" "$TARGET"; then
	die "failed to install ${TARGET} (permission denied? use --dir \"\$HOME/.local/bin\" or re-run with sudo)"
fi
TMP_TARGET=""

printf '\nInstalled vulnfrog %s -> %s\n' "$VERSION_LABEL" "$TARGET"

ABS_INSTALL_DIR="$(CDPATH= cd -P -- "$INSTALL_DIR" && pwd -P)"
ABS_TARGET="${ABS_INSTALL_DIR}/${PROG}"

RC_FILE="${HOME:-~}/.profile"
case "${SHELL:-}" in
*/zsh) RC_FILE="${HOME:-~}/.zshrc" ;;
*/bash) RC_FILE="${HOME:-~}/.bashrc" ;;
esac

HAS_COLON=0
case "$ABS_INSTALL_DIR" in
*:*) HAS_COLON=1 ;;
esac
ON_PATH=0
if [ "$HAS_COLON" -eq 0 ]; then
	case ":${PATH:-}:" in
	*":${ABS_INSTALL_DIR}:"*) ON_PATH=1 ;;
	esac
fi

if [ "$ON_PATH" -eq 1 ]; then
	CMD="$PROG"
else
	CMD="$(sh_quote "$ABS_TARGET")"
	if [ "$HAS_COLON" -eq 1 ]; then
		printf '\nNote: %s contains a colon, so POSIX PATH cannot contain it.\n' "$ABS_INSTALL_DIR"
	else
		printf '\nNote: %s is not on your PATH. Add it to %s:\n' "$ABS_INSTALL_DIR" "$RC_FILE"
		printf '  export PATH=%s:"$PATH"\n' "$(sh_quote "$ABS_INSTALL_DIR")"
	fi
	printf 'Run it directly instead:\n'
	printf '  %s version\n' "$CMD"
fi

printf '\nVerify:  %s version\n' "$CMD"
case "$OS" in
darwin)
	printf 'Next:    %s scan user@your-server\n' "$CMD"
	printf '         %s scan   # local scan targets Linux servers\n' "$CMD"
	;;
*)
	printf 'Next:    %s scan\n' "$CMD"
	printf '         %s scan user@your-server\n' "$CMD"
	;;
esac
