#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE_DIR=""
CAND_DIR="${ROOT}"
MODE="all"
OUT="${ROOT}/bench/results/abba"
THRESHOLD="0.10"
METRICS="all"
MAX_LOAD="1.5"
SKIP_IDLE_CHECK=0
PIN_CPU=""

usage() {
    cat <<'EOF'
usage: bench/abba.sh --base-dir DIR [options]

Interleaved ABBA benchmark gate: base(A1) -> cand(B1) -> cand(B2) -> base(A2).

Options:
  --base-dir DIR       baseline repo/worktree directory (required)
  --cand-dir DIR       candidate repo/worktree directory (default current repo root)
  --mode MODE          all, agent, or server (default all)
  --out DIR            output directory (default <repo>/bench/results/abba)
  --threshold FLOAT    max fractional regression (default 0.10)
  --metrics MODE       all, deterministic, or latency (default all)
  --max-load FLOAT     1-minute loadavg idle limit (default 1.5)
  --skip-idle-check    bypass the idle host loadavg check
  --pin-cpu CPU        pin runs with taskset -c CPU
  -h, --help           show this help
EOF
}

die() {
    echo "ERROR: $*" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --base-dir)
            [ $# -ge 2 ] || die "--base-dir requires a directory"
            BASE_DIR="$2"; shift 2 ;;
        --cand-dir)
            [ $# -ge 2 ] || die "--cand-dir requires a directory"
            CAND_DIR="$2"; shift 2 ;;
        --mode)
            [ $# -ge 2 ] || die "--mode requires a value"
            MODE="$2"; shift 2 ;;
        --out)
            [ $# -ge 2 ] || die "--out requires a directory"
            OUT="$2"; shift 2 ;;
        --threshold)
            [ $# -ge 2 ] || die "--threshold requires a value"
            THRESHOLD="$2"; shift 2 ;;
        --metrics)
            [ $# -ge 2 ] || die "--metrics requires a value"
            METRICS="$2"; shift 2 ;;
        --max-load)
            [ $# -ge 2 ] || die "--max-load requires a value"
            MAX_LOAD="$2"; shift 2 ;;
        --skip-idle-check) SKIP_IDLE_CHECK=1; shift ;;
        --pin-cpu)
            [ $# -ge 2 ] || die "--pin-cpu requires a CPU"
            PIN_CPU="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

case "$MODE" in
    all|agent|server) ;;
    *) die "--mode must be all, agent, or server (got '$MODE')" ;;
esac
case "$METRICS" in
    all|deterministic|latency) ;;
    *) die "--metrics must be all, deterministic, or latency (got '$METRICS')" ;;
esac

[ -n "$BASE_DIR" ] || die "--base-dir is required"
[ -d "$BASE_DIR" ] || die "--base-dir not found: $BASE_DIR"
[ -d "$CAND_DIR" ] || die "--cand-dir not found: $CAND_DIR"
BASE_DIR="$(cd "$BASE_DIR" && pwd)"
CAND_DIR="$(cd "$CAND_DIR" && pwd)"
[ -x "${BASE_DIR}/bench/run.sh" ] || die "missing executable ${BASE_DIR}/bench/run.sh"
[ -x "${CAND_DIR}/bench/run.sh" ] || die "missing executable ${CAND_DIR}/bench/run.sh"

python3 - "$THRESHOLD" "$MAX_LOAD" <<'PY' || die "--threshold and --max-load must be finite numbers (threshold >= 0, max-load > 0)"
import math, sys
threshold = float(sys.argv[1])
max_load = float(sys.argv[2])
if not math.isfinite(threshold) or threshold < 0.0:
    raise SystemExit(1)
if not math.isfinite(max_load) or max_load <= 0.0:
    raise SystemExit(1)
PY

if [ -n "$PIN_CPU" ]; then
    command -v taskset >/dev/null 2>&1 || die "--pin-cpu requested but taskset is not available"
fi

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

check_idle() {
    if [ "$SKIP_IDLE_CHECK" -eq 1 ]; then
        return 0
    fi
    [ -r /proc/loadavg ] || die "cannot read /proc/loadavg for idle host check"
    local load1
    load1="$(awk '{print $1}' /proc/loadavg)"
    if ! python3 - "$load1" "$MAX_LOAD" <<'PY'
import math, sys
load1 = float(sys.argv[1])
max_load = float(sys.argv[2])
raise SystemExit(0 if math.isfinite(load1) and load1 < max_load else 1)
PY
    then
        echo "ERROR: host is busy (1-min loadavg ${load1} >= --max-load ${MAX_LOAD}); refusing to benchmark. Use --skip-idle-check to override." >&2
        exit 1
    fi
}

run_pass() {
    local label="$1"
    local dir="$2"
    local subdir="${OUT}/${label}"
    local args=(--out "$subdir")
    case "$MODE" in
        agent) args+=(--agent-only) ;;
        server) args+=(--server-only) ;;
    esac
    check_idle
    echo "==> ${label}: ${dir}"
    if [ -n "$PIN_CPU" ]; then
        taskset -c "$PIN_CPU" "${dir}/bench/run.sh" "${args[@]}"
    else
        "${dir}/bench/run.sh" "${args[@]}"
    fi
}

run_pass "a1" "$BASE_DIR"
run_pass "b1" "$CAND_DIR"
run_pass "b2" "$CAND_DIR"
run_pass "a2" "$BASE_DIR"

median_files() {
    local out_file="$1"
    local first="$2"
    local second="$3"
    local label="$4"
    python3 - "${ROOT}/bench" "$METRICS" "$out_file" "$first" "$second" "$label" <<'PY'
import datetime, json, statistics, sys

sys.dont_write_bytecode = True
bench_dir, metrics_mode, out_path, first_path, second_path, label = sys.argv[1:7]
sys.path.insert(0, bench_dir)
import compare

try:
    a = compare.load(first_path)
    b = compare.load(second_path)
except (OSError, ValueError, OverflowError, json.JSONDecodeError) as exc:
    print(f"ERROR: {label}: {exc}", file=sys.stderr)
    raise SystemExit(2)

errors = compare.compatible_errors(a, b, metrics_mode=metrics_mode)
if errors:
    print(f"ERROR: {label} runs are incompatible:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    raise SystemExit(2)

merged = json.loads(json.dumps(a))
merged["recorded_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

a_bench = {item["name"]: item for item in a["benchmarks"]}
b_bench = {item["name"]: item for item in b["benchmarks"]}
if set(a_bench) != set(b_bench):
    print(f"ERROR: {label} benchmark sets differ: {sorted(a_bench)} vs {sorted(b_bench)}", file=sys.stderr)
    raise SystemExit(2)

out_bench = []
for item in merged["benchmarks"]:
    other = b_bench[item["name"]]
    all_keys = set(item) | set(other)
    for key in sorted(all_keys):
        if key == "name":
            continue
        if key not in item or key not in other:
            print(f"ERROR: {label} benchmark {item['name']!r} mismatched metric key {key!r}", file=sys.stderr)
            raise SystemExit(2)
        value, other_value = item[key], other[key]
        if not compare._is_nonneg_finite(value) or not compare._is_nonneg_finite(other_value):
            print(f"ERROR: {label} benchmark {item['name']!r} invalid {key}: {value!r} vs {other_value!r}", file=sys.stderr)
            raise SystemExit(2)
        item[key] = statistics.median([value, other_value])
    out_bench.append(item)
merged["benchmarks"] = out_bench

a_proc = a["process"]
b_proc = b["process"]
if set(a_proc) != set(b_proc) or a_proc.get("available") != b_proc.get("available"):
    print(f"ERROR: {label} process keys/availability mismatch: {sorted(a_proc)} vs {sorted(b_proc)}", file=sys.stderr)
    raise SystemExit(2)
merged_proc = {"available": a_proc["available"]}
for key in compare.PROCESS_NUMERIC_METRICS:
    if key in a_proc:
        va, vb = a_proc[key], b_proc[key]
        if not compare._is_nonneg_finite(va) or not compare._is_nonneg_finite(vb):
            print(f"ERROR: {label} invalid process.{key}: {va!r} vs {vb!r}", file=sys.stderr)
            raise SystemExit(2)
        merged_proc[key] = statistics.median([va, vb])
merged["process"] = merged_proc

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(merged, f, indent=2, sort_keys=True)
    f.write("\n")
PY
}

median_for_workloads() {
    local first_dir="$1"
    local second_dir="$2"
    local prefix="$3"
    if [ "$MODE" = "all" ] || [ "$MODE" = "agent" ]; then
        median_files "${OUT}/${prefix}-median-agent.json" \
            "${first_dir}/agent-result.json" "${second_dir}/agent-result.json" "${prefix}-agent"
    fi
    if [ "$MODE" = "all" ] || [ "$MODE" = "server" ]; then
        median_files "${OUT}/${prefix}-median-server.json" \
            "${first_dir}/server-result.json" "${second_dir}/server-result.json" "${prefix}-server"
    fi
}

median_for_workloads "${OUT}/a1" "${OUT}/a2" "base"
median_for_workloads "${OUT}/b1" "${OUT}/b2" "cand"

compare_workload() {
    local workload="$1"
    echo "==> compare ${workload} (metrics=${METRICS}, threshold=${THRESHOLD})"
    python3 "${ROOT}/bench/compare.py" \
        --metrics "${METRICS}" --threshold "${THRESHOLD}" \
        "${OUT}/base-median-${workload}.json" "${OUT}/cand-median-${workload}.json"
}

status=0
record_failure() {
    local rc="$1"
    if [ "$rc" -eq 2 ]; then
        status=2
    elif [ "$rc" -ne 0 ] && [ "$status" -eq 0 ]; then
        status="$rc"
    fi
}

if [ "$MODE" = "all" ] || [ "$MODE" = "agent" ]; then
    set +e
    compare_workload "agent"
    rc=$?
    set -e
    record_failure "$rc"
fi
if [ "$MODE" = "all" ] || [ "$MODE" = "server" ]; then
    set +e
    compare_workload "server"
    rc=$?
    set -e
    record_failure "$rc"
fi

exit "$status"
