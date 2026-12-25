#!/usr/bin/env bash
set -euo pipefail

MODULE="github.com/lilfrogdev/vulnfrog"
SHARDS="api store cli core"
TMP_DIR=""

cleanup() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

die() {
  printf 'ci-race: %s\n' "$*" >&2
  exit 1
}

usage() {
  printf 'usage: %s verify\n' "$0" >&2
  printf '       %s [--list] <shard>\n' "$0" >&2
  printf '       %s <shard> [--list]\n' "$0" >&2
  printf 'shards: %s\n' "$SHARDS" >&2
}

if [ "$#" -eq 0 ]; then
  usage
  die "missing arguments"
fi

list=0
positional=0
cmd=""
for arg in "$@"; do
  case "$arg" in
    --list)
      if [ "$list" -eq 1 ]; then
        die "--list specified more than once"
      fi
      list=1
      ;;
    -*)
      die "unknown flag: $arg"
      ;;
    *)
      if [ "$positional" -eq 1 ]; then
        die "unexpected extra argument: $arg"
      fi
      positional=1
      cmd="$arg"
      ;;
  esac
done

if [ "$positional" -eq 0 ]; then
  die "missing shard or subcommand"
fi

mode=""
shard=""
if [ "$cmd" = "verify" ]; then
  if [ "$list" -eq 1 ]; then
    die "--list cannot be combined with verify"
  fi
  mode="verify"
elif [ "$cmd" = "api" ] || [ "$cmd" = "store" ] || [ "$cmd" = "cli" ] || [ "$cmd" = "core" ]; then
  mode="shard"
  shard="$cmd"
else
  die "unknown subcommand or shard: $cmd"
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ci-race.XXXXXX") || die "failed to create temporary directory"
raw="$TMP_DIR/discovered.raw"

if [ -n "${CI_RACE_PACKAGES_FILE:-}" ]; then
  if [ "$mode" != "verify" ]; then
    die "CI_RACE_PACKAGES_FILE is only allowed with verify"
  fi
  if [ ! -f "$CI_RACE_PACKAGES_FILE" ] || [ ! -r "$CI_RACE_PACKAGES_FILE" ]; then
    die "CI_RACE_PACKAGES_FILE is missing or unreadable: $CI_RACE_PACKAGES_FILE"
  fi
  cat -- "$CI_RACE_PACKAGES_FILE" > "$raw" || die "failed to read CI_RACE_PACKAGES_FILE: $CI_RACE_PACKAGES_FILE"
else
  if ! CGO_ENABLED=1 GOFIPS140=v1.0.0 go list -race ./... > "$raw"; then
    die "package discovery failed: go list -race ./..."
  fi
fi

if [ ! -s "$raw" ]; then
  die "discovered package list is empty"
fi

if grep -Eq '^[[:space:]]*$' "$raw"; then
  die "discovered package list contains an empty or whitespace-only line"
fi

if grep -Eq '[[:space:]]' "$raw"; then
  die "discovered package list contains whitespace"
fi

bad=$(grep -Ev '^github\.com/lilfrogdev/vulnfrog(/[A-Za-z0-9._-]+)*$' "$raw" || true)
if [ -n "$bad" ]; then
  die "discovered package outside module $MODULE: $(printf '%s' "$bad" | tr '\n' ' ')"
fi

if grep -Fq '...' "$raw"; then
  die "discovered package list contains wildcard"
fi

if grep -Eq '(^|/)\.\.?(/|$)' "$raw"; then
  die "discovered package list contains relative path segment"
fi

dup_pkgs=$(LC_ALL=C sort "$raw" | uniq -d)
if [ -n "$dup_pkgs" ]; then
  die "discovered package list contains duplicates: $(printf '%s' "$dup_pkgs" | tr '\n' ' ')"
fi

LC_ALL=C sort "$raw" > "$TMP_DIR/discovered.sorted"

for s in $SHARDS; do
  : > "$TMP_DIR/$s.raw"
done

while IFS= read -r pkg; do
  case "$pkg" in
    github.com/lilfrogdev/vulnfrog/internal/api|github.com/lilfrogdev/vulnfrog/internal/api/*)
      printf '%s\n' "$pkg" >> "$TMP_DIR/api.raw"
      ;;
    github.com/lilfrogdev/vulnfrog/internal/store|github.com/lilfrogdev/vulnfrog/internal/store/*)
      printf '%s\n' "$pkg" >> "$TMP_DIR/store.raw"
      ;;
    github.com/lilfrogdev/vulnfrog/cmd|github.com/lilfrogdev/vulnfrog/cmd/*)
      printf '%s\n' "$pkg" >> "$TMP_DIR/cli.raw"
      ;;
    *)
      printf '%s\n' "$pkg" >> "$TMP_DIR/core.raw"
      ;;
  esac
done < "$TMP_DIR/discovered.sorted"

for s in $SHARDS; do
  LC_ALL=C sort "$TMP_DIR/$s.raw" > "$TMP_DIR/$s"
done

for s in $SHARDS; do
  if [ ! -s "$TMP_DIR/$s" ]; then
    die "shard '$s' is empty"
  fi
done

combined_dups=$(cat "$TMP_DIR/api" "$TMP_DIR/store" "$TMP_DIR/cli" "$TMP_DIR/core" | LC_ALL=C sort | uniq -d)
if [ -n "$combined_dups" ]; then
  die "shards contain duplicate packages: $(printf '%s' "$combined_dups" | tr '\n' ' ')"
fi

cat "$TMP_DIR/api" "$TMP_DIR/store" "$TMP_DIR/cli" "$TMP_DIR/core" | LC_ALL=C sort > "$TMP_DIR/union.sorted"
if ! cmp -s "$TMP_DIR/union.sorted" "$TMP_DIR/discovered.sorted"; then
  die "shard partition does not match discovered package list"
fi

if [ "$mode" = "verify" ]; then
  if [ -n "${CI_RACE_PACKAGES_FILE:-}" ]; then
    if ! CGO_ENABLED=1 GOFIPS140=v1.0.0 go list -race ./... | LC_ALL=C sort > "$TMP_DIR/authoritative.sorted"; then
      die "authoritative package discovery failed: go list -race ./..."
    fi
    if ! cmp -s "$TMP_DIR/union.sorted" "$TMP_DIR/authoritative.sorted"; then
      die "package list does not match authoritative go list -race ./..."
    fi
  fi
  summary=""
  total=0
  for s in $SHARDS; do
    count=$(wc -l < "$TMP_DIR/$s" | tr -d '[:space:]')
    total=$((total + count))
    summary="$summary $s=$count"
  done
  printf 'ci-race: verified%s total=%d\n' "$summary" "$total"
  exit 0
fi

if [ "$list" -eq 1 ]; then
  cat "$TMP_DIR/$shard"
  exit 0
fi

pkgs=()
while IFS= read -r pkg; do
  pkgs+=("$pkg")
done < "$TMP_DIR/$shard"

CGO_ENABLED=1 GOFIPS140=v1.0.0 go test -race -timeout=15m -count=1 "${pkgs[@]}"
