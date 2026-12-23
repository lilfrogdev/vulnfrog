#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-run}"

if [ "${MODE}" = "generate" ]; then
    shift
    exec go run "${ROOT}/bench/fixtures/generate.go" -profiles "${ROOT}/bench/fixtures/profiles.json" -out "${ROOT}/bench/fixtures/generated" "$@"
fi

if [ "${MODE}" != "run" ]; then
    echo "usage: $0 [run|generate]" >&2
    exit 2
fi

OUT="${OUT:-${ROOT}/bench/results}"
mkdir -p "${OUT}"
SEED="${SEED:-1002}"
PROFILE="${BENCH_PROFILE:-local-host}"
SAMPLES="${BENCH_SAMPLES:-5}"
BENCH_COUNT="${BENCH_COUNT:-5}"
BENCHTIME="${BENCH_BENCHTIME:-50ms}"

CPU_MODEL="$(awk -F': ' '/^model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null || uname -p 2>/dev/null || echo unknown)"
CPU_COUNT="$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1)"
MEM_BYTES="$(awk '/^MemTotal:/{print $2*1024; exit}' /proc/meminfo 2>/dev/null || echo 0)"
KERNEL="$(uname -sr)"
COMMIT="$(git -C "${ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
if git -C "${ROOT}" diff --quiet 2>/dev/null; then DIRTY=false; else DIRTY=true; fi
GO_VERSION="$(go env GOVERSION)"
GOOS="$(go env GOOS)"
GOARCH="$(go env GOARCH)"
GOFIPS="${GOFIPS140:-v1.0.0}"
GODEBUG_VAL="${GODEBUG:-}"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
AGENT_BIN="${TMP}/vulnfrog-agent"
(cd "${ROOT}" && CGO_ENABLED=0 GOFIPS140="${GOFIPS}" go build -o "${AGENT_BIN}" ./cmd/agent)

BENCH_LOG="${OUT}/agent-go-bench.txt"
(
    cd "${ROOT}"
    CGO_ENABLED=0 GOFIPS140="${GOFIPS}" go test -run='^$' \
        -bench='^(BenchmarkParseDpkgStatus|BenchmarkParseDeletedSharedLibs)$' \
        -benchtime="${BENCHTIME}" -benchmem -count="${BENCH_COUNT}" ./internal/collectors >"${BENCH_LOG}"
    CGO_ENABLED=0 GOFIPS140="${GOFIPS}" go test -run='^$' \
        -bench='^BenchmarkCollectLoadedLibraries$' \
        -benchtime="${BENCHTIME}" -benchmem -count="${BENCH_COUNT}" ./bench >>"${BENCH_LOG}"
)

RESULT_FILE="${OUT}/agent-result.json"
python3 - "${AGENT_BIN}" "${BENCH_LOG}" "${RESULT_FILE}" "${DATE}" "${COMMIT}" "${DIRTY}" \
    "${GO_VERSION}" "${GOFIPS}" "${GODEBUG_VAL}" "${GOOS}" "${GOARCH}" "${CPU_MODEL}" "${CPU_COUNT}" \
    "${MEM_BYTES}" "${KERNEL}" "${SEED}" "${PROFILE}" "${SAMPLES}" "${BENCH_COUNT}" <<'PY'
import json, os, re, resource, subprocess, sys, time

(agent_bin, log_path, out_path, date, commit, dirty, gover, gofips, godebug, goos, goarch,
 cpu_model, cpu_count, mem, kernel, seed, profile, samples, bench_count) = sys.argv[1:]

def percentile(values, p):
    vals = sorted(values)
    if not vals:
        raise ValueError("no samples")
    if len(vals) == 1:
        return vals[0]
    pos = (len(vals) - 1) * p
    lo = int(pos)
    hi = min(lo + 1, len(vals) - 1)
    frac = pos - lo
    return vals[lo] + (vals[hi] - vals[lo]) * frac

def summarize(name, ns_samples, allocs_samples, bytes_samples):
    return {
        "name": name,
        "ns_per_op": percentile(ns_samples, 0.50),
        "p50_ns": percentile(ns_samples, 0.50),
        "p95_ns": percentile(ns_samples, 0.95),
        "p99_ns": percentile(ns_samples, 0.99),
        "p95_ms": percentile(ns_samples, 0.95) / 1e6,
        "allocs_per_op": percentile(allocs_samples, 0.50) if allocs_samples else 0.0,
        "bytes_per_op": percentile(bytes_samples, 0.50) if bytes_samples else 0.0,
    }

line_re = re.compile(r'^(Benchmark\S+?)(?:-\d+)?\s+\d+\s+([0-9.]+)\s+ns/op\b(.*)$')
bytes_re = re.compile(r'([0-9.]+)\s+B/op')
allocs_re = re.compile(r'([0-9.]+)\s+allocs/op')
samples_by_name = {}
for line in open(log_path, encoding="utf-8"):
    m = line_re.match(line.strip())
    if not m:
        continue
    name = m.group(1)
    ns = float(m.group(2))
    rest = m.group(3)
    bm = bytes_re.search(rest)
    am = allocs_re.search(rest)
    entry = samples_by_name.setdefault(name, ([], [], []))
    entry[0].append(ns)
    entry[1].append(float(am.group(1)) if am else 0.0)
    entry[2].append(float(bm.group(1)) if bm else 0.0)

expected = ["BenchmarkParseDpkgStatus", "BenchmarkParseDeletedSharedLibs"]
if sys.platform.startswith("linux"):
    expected.append("BenchmarkCollectLoadedLibraries")
elif "BenchmarkCollectLoadedLibraries" in samples_by_name:
    expected.append("BenchmarkCollectLoadedLibraries")
missing = [name for name in expected if name not in samples_by_name]
if missing:
    sys.exit(f"missing collector benchmark samples: {', '.join(missing)}")
if any(len(samples_by_name[name][0]) < int(bench_count) for name in expected):
    sys.exit(f"expected {bench_count} samples per collector benchmark")

results = [summarize(name, *samples_by_name[name]) for name in expected]

def children_usage():
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    rss = ru.ru_maxrss if ru.ru_maxrss > 0 else None
    if rss is not None and sys.platform == "darwin":
        rss = rss / 1024.0
    return ru.ru_utime + ru.ru_stime, rss

scan_samples = []
cpu_seconds = 0.0
wall_seconds = 0.0
peak_rss_kb = None
scan_count = int(samples)
for i in range(scan_count):
    cpu_before, _ = children_usage()
    start = time.perf_counter_ns()
    proc = subprocess.run([agent_bin, "scan", "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    elapsed = time.perf_counter_ns() - start
    cpu_after, rss = children_usage()
    cpu_seconds += max(0.0, cpu_after - cpu_before)
    wall_seconds += elapsed / 1e9
    if rss is not None and (peak_rss_kb is None or rss > peak_rss_kb):
        peak_rss_kb = rss
    if proc.returncode != 0:
        sys.exit(f"agent scan sample {i + 1} failed (rc={proc.returncode}): {proc.stderr.decode(errors='replace')}")
    if not proc.stdout.strip():
        sys.exit(f"agent scan sample {i + 1} produced no output")
    try:
        json.loads(proc.stdout)
    except ValueError as exc:
        sys.exit(f"agent scan sample {i + 1} produced invalid JSON: {exc}")
    scan_samples.append(elapsed)

results.append({
    "name": "AgentScanJSON",
    "ns_per_op": percentile(scan_samples, 0.50),
    "p50_ns": percentile(scan_samples, 0.50),
    "p95_ns": percentile(scan_samples, 0.95),
    "p99_ns": percentile(scan_samples, 0.99),
    "p95_ms": percentile(scan_samples, 0.95) / 1e6,
    "allocs_per_op": 0.0,
    "bytes_per_op": 0.0,
})

cpu_pct = (cpu_seconds / wall_seconds * 100.0) if wall_seconds > 0 else None
process = {"available": peak_rss_kb is not None or cpu_pct is not None}
if peak_rss_kb is not None:
    process["peak_rss_kb"] = round(peak_rss_kb, 2)
if cpu_pct is not None:
    process["cpu_pct_one_core"] = round(cpu_pct, 2)

doc = {
    "schema_version": 1,
    "kind": "benchmark-result",
    "recorded_at": date,
    "status": "measured",
    "environment": {
        "git_commit": commit,
        "git_dirty": dirty == "true",
        "go_version": gover,
        "gofips140": gofips,
        "godebug": godebug,
        "goos": goos,
        "goarch": goarch,
        "cpu_model": cpu_model,
        "cpu_count": int(cpu_count),
        "memory_bytes": int(mem),
        "kernel": kernel,
    },
    "workload": {
        "name": "agent-bench",
        "seed": int(seed),
        "fixture_profile": profile,
        "dimensions": {
            "hosts": 1,
            "samples": scan_count,
            "benchmark_count": int(bench_count),
        },
    },
    "benchmarks": results,
    "process": process,
    "budgets": {"status": "measured", "notes": "Local measurement; compare only on compatible runners."},
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY
echo "wrote ${RESULT_FILE}"
