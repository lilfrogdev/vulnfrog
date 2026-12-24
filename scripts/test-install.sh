#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SCRIPT="$ROOT/scripts/install.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/vulnfrog-install-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

REAL_TAR="$(command -v tar)"
SHIM_DIR="$WORK/shim"
TOOL_DIR="$WORK/tools"
mkdir -p "$SHIM_DIR" "$TOOL_DIR"

# Isolate test PATH from system cosign/wget while exposing required POSIX utilities.
for tool in sh awk tr wc cat cp mv rm mkdir chmod find install id mktemp sha256sum shasum gzip cmp stat dirname basename; do
  if tool_path="$(command -v "$tool" 2>/dev/null)"; then
    ln -sf "$tool_path" "$TOOL_DIR/$tool"
  fi
done

cat > "$SHIM_DIR/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in
  -s) printf '%s\n' Linux ;;
  -m) printf '%s\n' x86_64 ;;
  *) printf '%s\n' Linux ;;
esac
EOF

cat > "$SHIM_DIR/curl" <<'EOF'
#!/bin/sh
set -eu
dest=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) dest="$2"; shift 2 ;;
    --) shift; url="${1:-}"; shift ;;
    --proto|--proto-redir) shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$dest" ] && [ -n "$url" ] || exit 1
printf '%s\n' "$url" >> "$MOCK_URL_LOG"
name="${url##*/}"
if [ -f "${MOCK_DIR}/${name}" ]; then
  cp "${MOCK_DIR}/${name}" "$dest"
  exit 0
fi
printf 'mock curl: not found %s\n' "$url" >&2
exit 22
EOF

cat > "$SHIM_DIR/tar" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$MOCK_TAR_LOG"
case "${MOCK_TAR_MODE:-}" in
  busybox-no-gzip)
    case "$*" in
      *z*)
        printf '%s\n' "tar: invalid option -- 'z'" >&2
        exit 1
        ;;
      --no-same-owner*) exit 1 ;;
    esac
    ;;
  busybox-*)
    case "$*" in
      *vulnfrog-linux-amd64.tar.gz*)
        case "${1:-}" in
          --no-same-owner) exit 1 ;;
          -tzf)
            printf '%s\n' "vulnfrog-linux-amd64"
            if [ "$MOCK_TAR_MODE" = "busybox-warning" ]; then
              printf '%s\n' "tar: removing leading '../' from member names" >&2
            fi
            exit 0
            ;;
          -tvzf)
            printf '%s\n' "-rwxr-xr-x 0/0 0 2026-01-01 00:00:00 vulnfrog-linux-amd64 -> /etc/passwd"
            exit 0
            ;;
          *) exit 1 ;;
        esac
        ;;
    esac
    ;;
esac
exec "$REAL_TAR" "$@"
EOF

chmod 0755 "$SHIM_DIR/uname" "$SHIM_DIR/curl" "$SHIM_DIR/tar"

BASE_URL="https://github.com/lilfrogdev/vulnfrog/releases/latest/download"
ASSET="vulnfrog-linux-amd64"
ARCHIVE="${ASSET}.tar.gz"

package_tar() {
  python3 - "$1" "$2" "$3" <<'PY'
import io
import sys
import tarfile

archive, name, src = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, "rb") as fh:
    data = fh.read()
with tarfile.open(archive, "w:gz") as tf:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = 0o755
    info.uid = 0
    info.gid = 0
    info.mtime = 1700000000
    tf.addfile(info, io.BytesIO(data))
PY
}

package_malicious_tar() {
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import io
import sys
import tarfile

archive, kind, asset, raw = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(raw, "rb") as fh:
    raw_data = fh.read()
with tarfile.open(archive, "w:gz") as tf:
    if kind == "symlink":
        info = tarfile.TarInfo(name=asset)
        info.type = tarfile.SYMTYPE
        info.linkname = "/bin/sh"
        info.mode = 0o777
        tf.addfile(info)
    elif kind == "traversal":
        data = b"#!/bin/sh\necho evil\n"
        info = tarfile.TarInfo(name="../evil")
        info.size = len(data)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(data))
    elif kind == "two":
        for name, data in ((asset, raw_data), ("extra", b"extra\n")):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))
    elif kind == "hardlink":
        info = tarfile.TarInfo(name=asset)
        info.type = tarfile.LNKTYPE
        info.linkname = "extra"
        info.mode = 0o755
        tf.addfile(info)
    else:
        raise SystemExit(f"unknown archive kind: {kind}")
PY
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}' | tr 'A-F' 'a-f'
  else
    shasum -a 256 "$1" | awk '{print $1}' | tr 'A-F' 'a-f'
  fi
}

CASE_DIR=""
MOCK_DIR=""
INSTALL_DIR=""
URL_LOG=""
TAR_LOG=""
TAR_MODE=""
RUN_OUT=""
RUN_STATUS=0
CASE_COUNT=0

new_case() {
  CASE_COUNT=$((CASE_COUNT + 1))
  CASE_DIR="$WORK/$1"
  MOCK_DIR="$CASE_DIR/release"
  INSTALL_DIR="$CASE_DIR/install"
  URL_LOG="$CASE_DIR/urls.log"
  TAR_LOG="$CASE_DIR/tar.log"
  TAR_MODE=""
  mkdir -p "$MOCK_DIR" "$CASE_DIR/tmp" "$CASE_DIR/home"
  : > "$URL_LOG"
  : > "$TAR_LOG"
}

run_install() {
  local status=0
  RUN_OUT="$(PATH="$SHIM_DIR:$TOOL_DIR" \
    MOCK_DIR="$MOCK_DIR" MOCK_URL_LOG="$URL_LOG" MOCK_TAR_LOG="$TAR_LOG" \
    MOCK_TAR_MODE="$TAR_MODE" REAL_TAR="$REAL_TAR" TMPDIR="$CASE_DIR/tmp" HOME="$CASE_DIR/home" \
    /bin/sh "$INSTALL_SCRIPT" --dir "$INSTALL_DIR" "$@" 2>&1)" || status=$?
  RUN_STATUS=$status
}

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

assert_success() {
  [ "$RUN_STATUS" -eq 0 ] || fail "$1: status $RUN_STATUS: $RUN_OUT"
}

assert_failure() {
  [ "$RUN_STATUS" -ne 0 ] || fail "$1: expected failure: $RUN_OUT"
}

assert_installed() {
  local label="$1"
  local expected="$2"
  local target="$INSTALL_DIR/vulnfrog"
  local mode
  [ -f "$target" ] || fail "$label: binary not installed: $RUN_OUT"
  cmp -s "$expected" "$target" || fail "$label: installed binary mismatch"
  case "$(uname -s)" in
    Darwin) mode="$(stat -f '%Lp' "$target")" ;;
    *) mode="$(stat -c '%a' "$target")" ;;
  esac
  [ "$mode" = "755" ] || fail "$label: installed mode $mode != 755"
}

assert_not_installed() {
  [ ! -e "$INSTALL_DIR/vulnfrog" ] || fail "$1: binary was installed despite failure"
}

assert_urls() {
  local label="$1"
  local expected="$2"
  local actual
  actual="$(cat "$URL_LOG")"
  [ "$actual" = "$expected" ] || fail "$label: unexpected downloads: $actual"
}

new_case archive-and-raw
raw="$CASE_DIR/raw.bin"
printf '#!/bin/sh\necho archive\n' > "$raw"
package_tar "$MOCK_DIR/$ARCHIVE" "$ASSET" "$raw"
cp "$raw" "$MOCK_DIR/$ASSET"
raw_sha="$(sha256_of "$raw")"
archive_sha="$(sha256_of "$MOCK_DIR/$ARCHIVE")"
printf '%s  %s\n%s  %s\n' "$archive_sha" "$ARCHIVE" "$raw_sha" "$ASSET" > "$MOCK_DIR/SHA256SUMS"
run_install
assert_success "archive with raw checksum"
assert_installed "archive with raw checksum" "$raw"
assert_urls "archive with raw checksum" "${BASE_URL}/SHA256SUMS
${BASE_URL}/${ARCHIVE}"

new_case legacy-raw
raw="$CASE_DIR/raw.bin"
printf '#!/bin/sh\necho legacy raw\n' > "$raw"
cp "$raw" "$MOCK_DIR/$ASSET"
raw_sha="$(sha256_of "$raw")"
package_tar "$MOCK_DIR/$ARCHIVE" "$ASSET" "$raw"
printf '%s  %s\n' "$raw_sha" "$ASSET" > "$MOCK_DIR/SHA256SUMS"
run_install
assert_success "legacy raw release"
assert_installed "legacy raw release" "$raw"
assert_urls "legacy raw release" "${BASE_URL}/SHA256SUMS
${BASE_URL}/${ASSET}"

new_case pinned-sha
raw="$CASE_DIR/raw.bin"
printf '#!/bin/sh\necho pinned raw\n' > "$raw"
cp "$raw" "$MOCK_DIR/$ASSET"
raw_sha="$(sha256_of "$raw")"
printf '%s  %s\n' "$raw_sha" "$ASSET" > "$MOCK_DIR/SHA256SUMS"
run_install --sha256 "$raw_sha"
assert_success "pinned sha256"
assert_installed "pinned sha256" "$raw"
assert_urls "pinned sha256" "${BASE_URL}/${ASSET}"

new_case tampered-archive
raw="$CASE_DIR/raw.bin"
printf '#!/bin/sh\necho tampered\n' > "$raw"
valid_archive="$CASE_DIR/valid.tar.gz"
package_tar "$valid_archive" "$ASSET" "$raw"
archive_sha="$(sha256_of "$valid_archive")"
cp "$valid_archive" "$MOCK_DIR/$ARCHIVE"
printf 'tampered' >> "$MOCK_DIR/$ARCHIVE"
raw_sha="$(sha256_of "$raw")"
printf '%s  %s\n%s  %s\n' "$archive_sha" "$ARCHIVE" "$raw_sha" "$ASSET" > "$MOCK_DIR/SHA256SUMS"
run_install
assert_failure "tampered archive"
case "$RUN_OUT" in *"SHA-256 mismatch"*) ;; *) fail "tampered archive: unexpected output: $RUN_OUT" ;; esac
if grep -Fq -- "$ARCHIVE" "$TAR_LOG"; then
  fail "tampered archive: tar was invoked on archive: $(cat "$TAR_LOG")"
fi
assert_not_installed "tampered archive"

new_case busybox-no-gzip-fallback
TAR_MODE="busybox-no-gzip"
raw="$CASE_DIR/raw.bin"
printf '#!/bin/sh\necho fallback-raw\n' > "$raw"
package_tar "$MOCK_DIR/$ARCHIVE" "$ASSET" "$raw"
cp "$raw" "$MOCK_DIR/$ASSET"
raw_sha="$(sha256_of "$raw")"
archive_sha="$(sha256_of "$MOCK_DIR/$ARCHIVE")"
printf '%s  %s\n%s  %s\n' "$archive_sha" "$ARCHIVE" "$raw_sha" "$ASSET" > "$MOCK_DIR/SHA256SUMS"
run_install
assert_success "busybox tar without gzip falls back to raw binary"
assert_installed "busybox tar without gzip falls back to raw binary" "$raw"
assert_urls "busybox tar without gzip falls back to raw binary" "${BASE_URL}/SHA256SUMS
${BASE_URL}/${ASSET}"

for kind in symlink traversal two hardlink; do
  label="malicious-$kind"
  new_case "$label"
  raw="$CASE_DIR/raw.bin"
  printf '#!/bin/sh\necho raw\n' > "$raw"
  package_malicious_tar "$MOCK_DIR/$ARCHIVE" "$kind" "$ASSET" "$raw"
  archive_sha="$(sha256_of "$MOCK_DIR/$ARCHIVE")"
  raw_sha="$(sha256_of "$raw")"
  printf '%s  %s\n%s  %s\n' "$archive_sha" "$ARCHIVE" "$raw_sha" "$ASSET" > "$MOCK_DIR/SHA256SUMS"
  run_install
  assert_failure "$label"
  case "$RUN_OUT" in *"install: error:"*) ;; *) fail "$label: missing error: $RUN_OUT" ;; esac
  if [ "$kind" = "two" ]; then
    case "$RUN_OUT" in
      *"archive member mismatch"* | *"multiple entries"*) ;;
      *) fail "$label: missing structural rejection: $RUN_OUT" ;;
    esac
  fi
  assert_not_installed "$label"
done

for mode in busybox-link busybox-warning; do
  label="malicious-$mode"
  new_case "$label"
  TAR_MODE="$mode"
  raw="$CASE_DIR/raw.bin"
  printf '#!/bin/sh\necho raw\n' > "$raw"
  package_tar "$MOCK_DIR/$ARCHIVE" "$ASSET" "$raw"
  archive_sha="$(sha256_of "$MOCK_DIR/$ARCHIVE")"
  raw_sha="$(sha256_of "$raw")"
  printf '%s  %s\n%s  %s\n' "$archive_sha" "$ARCHIVE" "$raw_sha" "$ASSET" > "$MOCK_DIR/SHA256SUMS"
  run_install
  assert_failure "$label"
  case "$RUN_OUT" in *"install: error:"*) ;; *) fail "$label: missing error: $RUN_OUT" ;; esac
  if [ "$mode" = "busybox-link" ]; then
    case "$RUN_OUT" in *"link"*) ;; *) fail "$label: expected link rejection: $RUN_OUT" ;; esac
  else
    case "$RUN_OUT" in *"warnings"*) ;; *) fail "$label: expected warning rejection: $RUN_OUT" ;; esac
  fi
  assert_not_installed "$label"
done

new_case raw-checksum-mismatch
archive_raw="$CASE_DIR/archive.bin"
printf '#!/bin/sh\necho archive\n' > "$archive_raw"
package_tar "$MOCK_DIR/$ARCHIVE" "$ASSET" "$archive_raw"
archive_sha="$(sha256_of "$MOCK_DIR/$ARCHIVE")"
expected_raw="$CASE_DIR/expected.bin"
printf '#!/bin/sh\necho different\n' > "$expected_raw"
raw_sha="$(sha256_of "$expected_raw")"
printf '%s  %s\n%s  %s\n' "$archive_sha" "$ARCHIVE" "$raw_sha" "$ASSET" > "$MOCK_DIR/SHA256SUMS"
run_install
assert_failure "raw checksum mismatch"
case "$RUN_OUT" in *"SHA-256 mismatch"*) ;; *) fail "raw checksum mismatch: unexpected output: $RUN_OUT" ;; esac
assert_not_installed "raw checksum mismatch"

printf 'PASS: install archive tests (%d cases)\n' "$CASE_COUNT"
