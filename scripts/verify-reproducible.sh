#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG="github.com/lilfrogdev/vulnfrog"

trim() {
	local s="${1-}"
	s="${s#"${s%%[![:space:]]*}"}"
	s="${s%"${s##*[![:space:]]}"}"
	printf '%s' "$s"
}

# Normalize overrides identically to the Makefile: empty/whitespace-only values fall back to defaults.
VERSION="$(trim "${VERSION-}")"
if [ -z "$VERSION" ]; then
	VERSION="$( (git -C "$REPO_ROOT" diff --quiet HEAD 2>/dev/null && git -C "$REPO_ROOT" describe --tags --abbrev=0 --exact-match 2>/dev/null | sed 's/^v//') || true )"
	VERSION="${VERSION:-0.19.1}"
fi

COMMIT="$(trim "${COMMIT-}")"
if [ -z "$COMMIT" ]; then
	COMMIT="$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo dev)"
fi

SOURCE_DATE_EPOCH="$(trim "${SOURCE_DATE_EPOCH-}")"
if [ -z "$SOURCE_DATE_EPOCH" ]; then
	SOURCE_DATE_EPOCH="$(git -C "$REPO_ROOT" show -s --format=%ct HEAD 2>/dev/null || echo 0)"
fi

# Match Makefile GOFIPS140 semantics: unset defaults to v1.0.0 while empty or "off" disables FIPS.
if [ -z "${GOFIPS140+x}" ]; then
	GOFIPS140="v1.0.0"
fi
GOFIPS140="$(trim "$GOFIPS140")"

TARGET_GOOS="${GOOS:-$(env -i PATH="$PATH" HOME="${HOME:-}" GOCACHEPROG="" GOWORK=off GOFLAGS="" GOENV=off go env GOOS)}"
TARGET_GOARCH="${GOARCH:-$(env -i PATH="$PATH" HOME="${HOME:-}" GOCACHEPROG="" GOWORK=off GOFLAGS="" GOENV=off go env GOARCH)}"

# Validate SOURCE_DATE_EPOCH strictly as ASCII digits BEFORE invoking date.
if [[ ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
	echo "verify-reproducible: invalid SOURCE_DATE_EPOCH: ${SOURCE_DATE_EPOCH}" >&2
	exit 1
fi
SOURCE_DATE_EPOCH="$(printf '%s' "$SOURCE_DATE_EPOCH" | sed 's/^0*\([0-9]\)/\1/')"

BUILD_DATE="$(trim "${BUILD_DATE-}")"
if [ -z "$BUILD_DATE" ]; then
	if date -u -d '@0' +%Y-%m-%dT%H:%M:%SZ >/dev/null 2>&1; then
		BUILD_DATE="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"
	elif date -u -r 0 +%Y-%m-%dT%H:%M:%SZ >/dev/null 2>&1; then
		BUILD_DATE="$(date -u -r "${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"
	else
		echo "verify-reproducible: unsupported date implementation" >&2
		exit 1
	fi
	if [ -z "$BUILD_DATE" ]; then
		echo "verify-reproducible: failed to convert SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} to UTC BUILD_DATE" >&2
		exit 1
	fi
fi

FIPS_BUILD=true
if [ -z "$GOFIPS140" ] || [ "$GOFIPS140" = "off" ]; then
	FIPS_BUILD=false
fi

LDFLAGS="-s -w -X ${PKG}/internal/version.Version=${VERSION} -X ${PKG}/internal/version.Commit=${COMMIT} -X ${PKG}/internal/version.BuildDate=${BUILD_DATE} -X ${PKG}/internal/version.FIPSBuild=${FIPS_BUILD}"

sha256_file() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

dir_a="$tmp/build-a/src"
dir_b="$tmp/build-b-repro-check-longer-path/src"

for dir in "$dir_a" "$dir_b"; do
	mkdir -p "$dir"
	cp -R "$REPO_ROOT/go.mod" "$REPO_ROOT/go.sum" "$REPO_ROOT/cmd" "$REPO_ROOT/internal" "$dir/"
done
mkdir -p "$tmp/cache-a" "$tmp/cache-b" "$tmp/tmp-a" "$tmp/tmp-b"

echo "target: ${TARGET_GOOS}/${TARGET_GOARCH}"
echo "VERSION=${VERSION}"
echo "COMMIT=${COMMIT}"
echo "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
echo "BUILD_DATE=${BUILD_DATE}"

declare -a targets=("vulnfrog:./cmd/vulnfrog")
if [ "$TARGET_GOOS" = "windows" ]; then
	declare -a outputs=("vulnfrog.exe")
else
	declare -a outputs=("vulnfrog")
	targets+=("vulnfrog-agent:./cmd/agent")
	outputs+=("vulnfrog-agent")
fi

for i in "${!targets[@]}"; do
	IFS=: read -r name pkg <<<"${targets[$i]}"
	out_name="${outputs[$i]}"
	out_a="$tmp/out-a/$out_name"
	out_b="$tmp/out-b/$out_name"
	mkdir -p "$tmp/out-a" "$tmp/out-b"

	(cd "$dir_a" && env -i PATH="$PATH" HOME="${HOME:-}" \
		GOCACHEPROG="" GOWORK=off GOFLAGS="" GOENV=off \
		CGO_ENABLED=0 GOFIPS140="$GOFIPS140" \
		GOOS="$TARGET_GOOS" GOARCH="$TARGET_GOARCH" \
		GOCACHE="$tmp/cache-a" GOTMPDIR="$tmp/tmp-a" \
		SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
		go build -trimpath -buildvcs=false -ldflags "$LDFLAGS" -o "$out_a" "$pkg")
	(cd "$dir_b" && env -i PATH="$PATH" HOME="${HOME:-}" \
		GOCACHEPROG="" GOWORK=off GOFLAGS="" GOENV=off \
		CGO_ENABLED=0 GOFIPS140="$GOFIPS140" \
		GOOS="$TARGET_GOOS" GOARCH="$TARGET_GOARCH" \
		GOCACHE="$tmp/cache-b" GOTMPDIR="$tmp/tmp-b" \
		SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
		go build -trimpath -buildvcs=false -ldflags "$LDFLAGS" -o "$out_b" "$pkg")

	hash_a="$(sha256_file "$out_a")"
	hash_b="$(sha256_file "$out_b")"
	if [ "$hash_a" != "$hash_b" ]; then
		echo "FAIL ${name}: build A ${hash_a} != build B ${hash_b}" >&2
		exit 1
	fi
	echo "OK ${name}: sha256=${hash_a}"
done

echo "reproducible: PASS"
