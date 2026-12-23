#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${OUT:-${ROOT}/bench/results}"
mkdir -p "${OUT}"
SEED="${SEED:-1003}"
PROFILE="${BENCH_PROFILE:-server-local}"
HTTP_SAMPLES="${BENCH_HTTP_SAMPLES:-20}"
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
CLI_BIN="${TMP}/vulnfrog"
(cd "${ROOT}" && CGO_ENABLED=0 GOFIPS140="${GOFIPS}" go build -o "${CLI_BIN}" ./cmd/vulnfrog)

BENCH_LOG="${OUT}/server-go-bench.txt"
(
    cd "${ROOT}"
    CGO_ENABLED=0 GOFIPS140="${GOFIPS}" go test -run='^$' \
        -bench='^(BenchmarkAnalyze|BenchmarkBuildAttackPaths10|BenchmarkBuildAttackPaths100)$' \
        -benchtime="${BENCHTIME}" -benchmem -count="${BENCH_COUNT}" ./internal/analyzer >"${BENCH_LOG}"
)

RESULT_FILE="${OUT}/server-result.json"
python3 - "${CLI_BIN}" "${BENCH_LOG}" "${RESULT_FILE}" "${DATE}" "${COMMIT}" "${DIRTY}" \
    "${GO_VERSION}" "${GOFIPS}" "${GODEBUG_VAL}" "${GOOS}" "${GOARCH}" "${CPU_MODEL}" "${CPU_COUNT}" \
    "${MEM_BYTES}" "${KERNEL}" "${SEED}" "${PROFILE}" "${HTTP_SAMPLES}" "${BENCH_COUNT}" <<'PY'
import json, os, re, resource, secrets, shutil, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request

(cli_bin, log_path, out_path, date, commit, dirty, gover, gofips, godebug, goos, goarch,
 cpu_model, cpu_count, mem, kernel, seed, profile, http_samples, bench_count) = sys.argv[1:]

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

expected = ["BenchmarkAnalyze", "BenchmarkBuildAttackPaths10", "BenchmarkBuildAttackPaths100"]
missing = [name for name in expected if name not in samples_by_name]
if missing:
    sys.exit(f"missing analyzer benchmark samples: {', '.join(missing)}")
if any(len(samples_by_name[name][0]) < int(bench_count) for name in expected):
    sys.exit(f"expected {bench_count} samples per analyzer benchmark")

results = [summarize(name, *samples_by_name[name]) for name in expected]

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port

def rss_kb(pid):
    try:
        with open(f"/proc/{pid}/statm", encoding="utf-8") as f:
            fields = f.read().split()
        if len(fields) >= 2:
            pages = int(fields[1])
            if pages > 0:
                return pages * os.sysconf("SC_PAGE_SIZE") / 1024.0
    except (OSError, ValueError):
        pass
    ps = shutil.which("ps")
    if ps:
        try:
            out = subprocess.check_output([ps, "-o", "rss=", "-p", str(pid)], text=True).strip()
            if out:
                return float(out.split()[0])
        except (OSError, subprocess.CalledProcessError, ValueError):
            pass
    return None

def proc_status_rss_peak(pid):
    rss = peak = None
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = float(line.split()[1])
                elif line.startswith("VmHWM:"):
                    peak = float(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return rss, peak

def proc_cpu_seconds(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            data = f.read()
        fields = data.rsplit(")", 1)[1].split()
        ticks = os.sysconf("SC_CLK_TCK")
        return (int(fields[11]) + int(fields[12])) / float(ticks)
    except (OSError, ValueError, IndexError):
        return None

def children_peak_rss_kb():
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    if ru.ru_maxrss <= 0:
        return None
    return ru.ru_maxrss if sys.platform != "darwin" else ru.ru_maxrss / 1024.0

work = tempfile.mkdtemp(prefix="vulnfrog-server-bench-")
log_file_path = os.path.join(work, "server.log")
log_handle = open(log_file_path, "w", encoding="utf-8")
proc = None
http_latencies = []
idle_rss_kb = None
peak_rss_kb = None
cpu_pct = None

def read_log():
    log_handle.flush()
    try:
        with open(log_file_path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""

try:
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    env = {k: v for k, v in os.environ.items() if not k.startswith("VULNFROG_")}
    env["VULNFROG_SESSION_SECRET"] = secrets.token_hex(32)
    admin_password = secrets.token_urlsafe(24)
    cmd = [
        cli_bin, "serve", "--airgap-mode", "--listen", f"127.0.0.1:{port}",
        "--base-url", base, "--db", os.path.join(work, "bench.db"),
        "--log-dir", os.path.join(work, "logs"),
        "--admin-email", "bench@example.invalid", "--admin-password", admin_password,
    ]
    server_started = time.monotonic()
    proc = subprocess.Popen(cmd, env=env, stdout=log_handle, stderr=subprocess.STDOUT)

    deadline = time.monotonic() + 20.0
    ready = False
    last_error = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited during startup with code {proc.returncode}: {read_log()}")
        try:
            with urllib.request.urlopen(base + "/api/v1/ready", timeout=1) as resp:
                resp.read()
                if resp.status == 200:
                    ready = True
                    break
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
        except Exception as exc:
            last_error = str(exc)
        time.sleep(0.1)
    if not ready:
        raise RuntimeError(f"server did not return HTTP 200 from /api/v1/ready ({last_error}): {read_log()}")

    time.sleep(0.2)
    idle_vm, peak_vm = proc_status_rss_peak(proc.pid)
    idle_rss_kb = idle_vm if idle_vm is not None and idle_vm > 0 else rss_kb(proc.pid)
    if peak_vm is not None and peak_vm > 0:
        peak_rss_kb = peak_vm
    cpu_start = proc_cpu_seconds(proc.pid)
    wall_start = time.monotonic()

    for _ in range(int(http_samples)):
        start = time.perf_counter_ns()
        with urllib.request.urlopen(base + "/api/v1/ready", timeout=2) as resp:
            resp.read()
            if resp.status != 200:
                raise RuntimeError(f"/api/v1/ready returned HTTP {resp.status}")
        http_latencies.append(time.perf_counter_ns() - start)

    wall_end = time.monotonic()
    cpu_end = proc_cpu_seconds(proc.pid)
    _, peak_after = proc_status_rss_peak(proc.pid)
    if peak_after is not None and peak_after > 0 and (peak_rss_kb is None or peak_after > peak_rss_kb):
        peak_rss_kb = peak_after
    if cpu_start is not None and cpu_end is not None and wall_end > wall_start:
        cpu_pct = ((cpu_end - cpu_start) / (wall_end - wall_start)) * 100.0

    proc.terminate()
    try:
        rc = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError("server did not shut down after SIGTERM")
    if rc not in (0, -15):
        raise RuntimeError(f"server exited with code {rc}: {read_log()}")
    ru_peak = children_peak_rss_kb()
    if ru_peak is not None and (peak_rss_kb is None or ru_peak > peak_rss_kb):
        peak_rss_kb = ru_peak
    if cpu_pct is None:
        ru = resource.getrusage(resource.RUSAGE_CHILDREN)
        total_wall = time.monotonic() - server_started
        if total_wall > 0:
            cpu_pct = ((ru.ru_utime + ru.ru_stime) / total_wall) * 100.0
except Exception as exc:
    if proc is not None and proc.poll() is None:
        proc.kill()
        proc.wait()
    sys.stderr.write(f"server benchmark failed: {exc}\n")
    sys.exit(1)
finally:
    log_handle.close()
    shutil.rmtree(work, ignore_errors=True)

results.append({
    "name": "HTTPReady",
    "ns_per_op": percentile(http_latencies, 0.50),
    "p50_ns": percentile(http_latencies, 0.50),
    "p95_ns": percentile(http_latencies, 0.95),
    "p99_ns": percentile(http_latencies, 0.99),
    "p95_ms": percentile(http_latencies, 0.95) / 1e6,
    "allocs_per_op": 0.0,
    "bytes_per_op": 0.0,
})

process = {"available": idle_rss_kb is not None or peak_rss_kb is not None or cpu_pct is not None}
if idle_rss_kb is not None and idle_rss_kb > 0:
    process["idle_rss_kb"] = round(idle_rss_kb, 2)
if peak_rss_kb is not None and peak_rss_kb > 0:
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
        "name": "server-bench",
        "seed": int(seed),
        "fixture_profile": profile,
        "dimensions": {
            "hosts": 0,
            "http_ready_hosts": 0,
            "http_samples": int(http_samples),
            "benchmark_count": int(bench_count),
            "benchmark_analyze_hosts": 1,
            "benchmark_analyze_packages": 500,
            "benchmark_attack_paths_10_hosts": 10,
            "benchmark_attack_paths_100_hosts": 100,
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
