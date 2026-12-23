#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GENERATOR="${SCRIPT_DIR}/generate-formula.sh"
TEMPLATE="${SCRIPT_DIR}/vulnfrog.rb.tmpl"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

SHA_DA="$(printf 'a%.0s' $(seq 1 64))"
SHA_DX="$(printf 'b%.0s' $(seq 1 64))"
SHA_LA="$(printf 'c%.0s' $(seq 1 64))"
SHA_LX="$(printf 'd%.0s' $(seq 1 64))"

cat > "${TMPDIR}/SHA256SUMS" <<EOF
${SHA_DA}  vulnfrog-darwin-arm64
${SHA_DX}  vulnfrog-darwin-amd64
${SHA_LA}  vulnfrog-linux-arm64
${SHA_LX}  vulnfrog-linux-amd64
EOF

OUT="${TMPDIR}/vulnfrog.rb"
"${GENERATOR}" --version v1.2.3 --checksums "${TMPDIR}/SHA256SUMS" \
  --template "${TEMPLATE}" --output "${OUT}"

ruby -c "${OUT}" >/dev/null

grep -Fq 'version "1.2.3"' "${OUT}"
grep -Fq 'url "https://github.com/lilfrogdev/vulnfrog/releases/download/v1.2.3/vulnfrog-darwin-arm64"' "${OUT}"
grep -Fq 'url "https://github.com/lilfrogdev/vulnfrog/releases/download/v1.2.3/vulnfrog-darwin-amd64"' "${OUT}"
grep -Fq 'url "https://github.com/lilfrogdev/vulnfrog/releases/download/v1.2.3/vulnfrog-linux-arm64"' "${OUT}"
grep -Fq 'url "https://github.com/lilfrogdev/vulnfrog/releases/download/v1.2.3/vulnfrog-linux-amd64"' "${OUT}"
grep -Fq "sha256 \"${SHA_DA}\"" "${OUT}"
grep -Fq "sha256 \"${SHA_DX}\"" "${OUT}"
grep -Fq "sha256 \"${SHA_LA}\"" "${OUT}"
grep -Fq "sha256 \"${SHA_LX}\"" "${OUT}"
grep -Fq 'homepage "https://vulnfrog.com"' "${OUT}"
grep -Fq 'license "Apache-2.0"' "${OUT}"
grep -Fq 'on_macos do' "${OUT}"
grep -Fq 'on_linux do' "${OUT}"
grep -Fq 'on_arm do' "${OUT}"
grep -Fq 'on_intel do' "${OUT}"
grep -Fq 'bin.install "vulnfrog-darwin-arm64" => "vulnfrog"' "${OUT}"
grep -Fq 'assert_match version.to_s, shell_output("#{bin}/vulnfrog version")' "${OUT}"
if grep -Eq '\{\{[^}]*\}\}' "${OUT}"; then
  echo "test-formula: unreplaced placeholder found" >&2
  exit 1
fi

expect_failure() {
  local name="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "test-formula: expected failure for ${name}" >&2
    exit 1
  fi
}

# Missing asset.
grep -v 'vulnfrog-linux-arm64' "${TMPDIR}/SHA256SUMS" > "${TMPDIR}/missing"
expect_failure "missing asset" "${GENERATOR}" --version 1.2.3 \
  --checksums "${TMPDIR}/missing" --template "${TEMPLATE}" --output "${TMPDIR}/out-missing.rb"

# Duplicate asset.
cat "${TMPDIR}/SHA256SUMS" > "${TMPDIR}/duplicate"
printf '%s  %s\n' "${SHA_LX}" 'vulnfrog-linux-amd64' >> "${TMPDIR}/duplicate"
expect_failure "duplicate asset" "${GENERATOR}" --version 1.2.3 \
  --checksums "${TMPDIR}/duplicate" --template "${TEMPLATE}" --output "${TMPDIR}/out-dup.rb"

# Malformed checksum.
sed 's/^aaaaaaaaaa/zzzzzzzzzz/' "${TMPDIR}/SHA256SUMS" > "${TMPDIR}/badsha"
expect_failure "bad checksum" "${GENERATOR}" --version 1.2.3 \
  --checksums "${TMPDIR}/badsha" --template "${TEMPLATE}" --output "${TMPDIR}/out-badsha.rb"

# Invalid version.
expect_failure "invalid version" "${GENERATOR}" --version not-a-version \
  --checksums "${TMPDIR}/SHA256SUMS" --template "${TEMPLATE}" --output "${TMPDIR}/out-badver.rb"

# Strict semver: multiline, leading zeros, malformed prerelease, controls.
expect_failure "multiline version" "${GENERATOR}" --version $'0.20.0\ninjected' \
  --checksums "${TMPDIR}/SHA256SUMS" --template "${TEMPLATE}" --output "${TMPDIR}/out-multiline.rb"
expect_failure "leading-zero major/minor" "${GENERATOR}" --version 01.20.0 \
  --checksums "${TMPDIR}/SHA256SUMS" --template "${TEMPLATE}" --output "${TMPDIR}/out-leading-zero-a.rb"
expect_failure "leading-zero patch" "${GENERATOR}" --version 0.02.0 \
  --checksums "${TMPDIR}/SHA256SUMS" --template "${TEMPLATE}" --output "${TMPDIR}/out-leading-zero-b.rb"
expect_failure "leading-zero numeric prerelease" "${GENERATOR}" --version 0.20.0-01 \
  --checksums "${TMPDIR}/SHA256SUMS" --template "${TEMPLATE}" --output "${TMPDIR}/out-pre-zero.rb"
expect_failure "empty prerelease" "${GENERATOR}" --version 0.20.0- \
  --checksums "${TMPDIR}/SHA256SUMS" --template "${TEMPLATE}" --output "${TMPDIR}/out-pre-empty.rb"
expect_failure "empty prerelease identifier" "${GENERATOR}" --version 0.20.0-alpha..1 \
  --checksums "${TMPDIR}/SHA256SUMS" --template "${TEMPLATE}" --output "${TMPDIR}/out-pre-dots.rb"
expect_failure "control character version" "${GENERATOR}" --version $'0.20.0\t' \
  --checksums "${TMPDIR}/SHA256SUMS" --template "${TEMPLATE}" --output "${TMPDIR}/out-control.rb"

# Valid prerelease and build metadata are accepted.
OUT_PRE="${TMPDIR}/vulnfrog-pre.rb"
"${GENERATOR}" --version 1.2.3-alpha.1+build.5 --checksums "${TMPDIR}/SHA256SUMS" \
  --template "${TEMPLATE}" --output "${OUT_PRE}"
grep -Fq 'version "1.2.3-alpha.1+build.5"' "${OUT_PRE}"

echo "test-formula: ok"
