#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
workdir="$PWD"
errfile="$(mktemp)"
trap 'rm -f "$errfile"' EXIT

cd "$repo_root"
set +e
VEXGEN_WORKDIR="$workdir" go run ./internal/vex/cmd/vexgen "$@" 2>"$errfile"
status=$?
set -e

if [ -s "$errfile" ]; then
  last="$(tail -n 1 "$errfile")"
  if [[ "$last" =~ ^exit\ status\ ([0-9]+)$ ]]; then
    sed '$d' "$errfile" >&2
    exit "${BASH_REMATCH[1]}"
  fi
  cat "$errfile" >&2
fi
exit "$status"
