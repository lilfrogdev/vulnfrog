#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION=""
CHECKSUMS=""
TEMPLATE="${SCRIPT_DIR}/vulnfrog.rb.tmpl"
OUTPUT=""

usage() {
  echo "usage: $0 --version <ver> --checksums <SHA256SUMS> [--template <tmpl>] --output <vulnfrog.rb>" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) [ "$#" -ge 2 ] || usage; VERSION="$2"; shift 2 ;;
    --checksums) [ "$#" -ge 2 ] || usage; CHECKSUMS="$2"; shift 2 ;;
    --template) [ "$#" -ge 2 ] || usage; TEMPLATE="$2"; shift 2 ;;
    --output) [ "$#" -ge 2 ] || usage; OUTPUT="$2"; shift 2 ;;
    *) usage ;;
  esac
done

[ -n "$VERSION" ] && [ -n "$CHECKSUMS" ] && [ -n "$OUTPUT" ] || usage

# Reject control characters (including newlines) before any regex matching.
if [[ "$VERSION" == *[[:cntrl:]]* ]]; then
  echo "error: version must be a single printable line" >&2
  exit 1
fi

VERSION="${VERSION#v}"
# Strict SemVer 2.0.0: no leading zeros on numeric core or numeric prerelease identifiers.
NUM='(0|[1-9][0-9]*)'
PRE_ID='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
BUILD_ID='[0-9A-Za-z-]+'
SEMVER="^${NUM}\.${NUM}\.${NUM}(-${PRE_ID}(\.${PRE_ID})*)?(\+${BUILD_ID}(\.${BUILD_ID})*)?\$"
if ! [[ "$VERSION" =~ $SEMVER ]]; then
  echo "error: invalid semver version: ${VERSION}" >&2
  exit 1
fi

[ -f "$CHECKSUMS" ] || { echo "error: checksums file not found: ${CHECKSUMS}" >&2; exit 1; }
[ -f "$TEMPLATE" ] || { echo "error: template not found: ${TEMPLATE}" >&2; exit 1; }

extract_asset_hash() {
  local asset="$1" file="$2"
  local raw line count only
  raw="$(awk -v a="$asset" 'NF == 2 { n=$2; sub(/^\*/, "", n); if (n == a) print $1 }' "$file")"
  count=0
  only=""
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    count=$((count + 1))
    only="$line"
  done <<EOF
$raw
EOF
  if [ "$count" -ne 1 ]; then
    echo "error: expected exactly one checksum entry for ${asset}, found ${count}" >&2
    return 1
  fi
  if ! printf '%s' "$only" | grep -Eq '^[0-9a-fA-F]{64}$'; then
    echo "error: malformed SHA-256 for ${asset}: ${only}" >&2
    return 1
  fi
  printf '%s' "$only" | tr 'A-F' 'a-f'
}

SHA_DARWIN_ARM64="$(extract_asset_hash vulnfrog-darwin-arm64 "$CHECKSUMS")"
SHA_DARWIN_AMD64="$(extract_asset_hash vulnfrog-darwin-amd64 "$CHECKSUMS")"
SHA_LINUX_ARM64="$(extract_asset_hash vulnfrog-linux-arm64 "$CHECKSUMS")"
SHA_LINUX_AMD64="$(extract_asset_hash vulnfrog-linux-amd64 "$CHECKSUMS")"

OUTPUT_DIR="$(dirname "$OUTPUT")"
mkdir -p "$OUTPUT_DIR"
TMP_OUTPUT="$(mktemp "${OUTPUT_DIR}/.vulnfrog.rb.XXXXXX")"
trap 'rm -f "$TMP_OUTPUT"' EXIT

awk \
  -v version="$VERSION" \
  -v sha_darwin_arm64="$SHA_DARWIN_ARM64" \
  -v sha_darwin_amd64="$SHA_DARWIN_AMD64" \
  -v sha_linux_arm64="$SHA_LINUX_ARM64" \
  -v sha_linux_amd64="$SHA_LINUX_AMD64" \
  '{
    gsub(/\{\{VERSION\}\}/, version)
    gsub(/\{\{SHA256_DARWIN_ARM64\}\}/, sha_darwin_arm64)
    gsub(/\{\{SHA256_DARWIN_AMD64\}\}/, sha_darwin_amd64)
    gsub(/\{\{SHA256_LINUX_ARM64\}\}/, sha_linux_arm64)
    gsub(/\{\{SHA256_LINUX_AMD64\}\}/, sha_linux_amd64)
    print
  }' "$TEMPLATE" > "$TMP_OUTPUT"

if grep -Eq '\{\{[^}]*\}\}' "$TMP_OUTPUT"; then
  echo "error: unreplaced placeholders remain in generated formula" >&2
  exit 1
fi

chmod 0644 "$TMP_OUTPUT"
mv -f "$TMP_OUTPUT" "$OUTPUT"
trap - EXIT
