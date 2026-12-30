#!/usr/bin/env python3
"""Compare a benchmark result against a compatible measured baseline.

Exit codes: 0 = compatible and within threshold, 1 = regression, 2 = incompatible/invalid.
"""
import argparse
import json
import math
import re
import sys

sys.dont_write_bytecode = True

REQUIRED_ENV = (
    "git_commit", "git_dirty", "go_version", "gofips140", "godebug",
    "goos", "goarch", "cpu_model", "cpu_count", "memory_bytes", "kernel",
)
TOP_LEVEL_KEYS = frozenset((
    "schema_version", "kind", "recorded_at", "status",
    "environment", "workload", "benchmarks", "process", "budgets",
))
WORKLOAD_KEYS = frozenset(("name", "seed", "fixture_profile", "dimensions"))
REQUIRED_BENCH_METRICS = ("ns_per_op", "p50_ns", "p95_ns", "p99_ns", "allocs_per_op", "bytes_per_op")
OPTIONAL_BENCH_METRICS = ("p95_ms",)
BENCH_KEYS = frozenset(("name",) + REQUIRED_BENCH_METRICS + OPTIONAL_BENCH_METRICS)
PROCESS_NUMERIC_METRICS = ("max_rss_kb", "idle_rss_kb", "peak_rss_kb", "cpu_pct_one_core", "cpu_percent")
PROCESS_KEYS = frozenset(("available",) + PROCESS_NUMERIC_METRICS)
BUDGET_KEYS = frozenset(("status", "notes", "targets"))
DETERMINISTIC_BENCH_METRICS = ("allocs_per_op", "bytes_per_op")
DETERMINISTIC_PROCESS_METRICS = ("idle_rss_kb", "peak_rss_kb")
LATENCY_BENCH_METRICS = ("ns_per_op", "p50_ns", "p95_ns", "p99_ns", "p95_ms")
METRICS = ("ns_per_op", "p50_ns", "p95_ns", "p99_ns", "p95_ms", "allocs_per_op", "bytes_per_op")


def go_minor(version):
    m = re.match(r"^go(\d+)\.(\d+)", str(version))
    return (int(m.group(1)), int(m.group(2))) if m else None


def _reject_json_constant(token):
    raise ValueError(f"non-finite JSON constant: {token}")


def _is_nonneg_finite(value):
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        f = float(value)
    except OverflowError:
        return False
    return math.isfinite(f) and f >= 0.0 and math.copysign(1.0, f) > 0


def load(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f, parse_constant=_reject_json_constant)
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: root must be an object")
    extra_top = set(doc) - TOP_LEVEL_KEYS
    if extra_top:
        raise ValueError(f"{path}: unexpected top-level keys: {sorted(extra_top)}")
    if type(doc.get("schema_version")) is not int or doc.get("schema_version") != 1 or doc.get("kind") != "benchmark-result":
        raise ValueError(f"{path}: not a schema_version 1 benchmark-result")
    if not isinstance(doc.get("recorded_at"), str) or not doc["recorded_at"]:
        raise ValueError(f"{path}: missing recorded_at")
    env = doc.get("environment")
    if not isinstance(env, dict):
        raise ValueError(f"{path}: missing environment")
    extra_env = set(env) - set(REQUIRED_ENV)
    if extra_env:
        raise ValueError(f"{path}: unexpected environment keys: {sorted(extra_env)}")
    for key in REQUIRED_ENV:
        if key not in env:
            raise ValueError(f"{path}: missing environment.{key}")
    for key in ("git_commit", "go_version", "goos", "goarch", "cpu_model", "kernel"):
        if not isinstance(env[key], str) or not env[key]:
            raise ValueError(f"{path}: invalid environment.{key}")
    for key in ("gofips140", "godebug"):
        if not isinstance(env[key], str):
            raise ValueError(f"{path}: invalid environment.{key}")
    if type(env["git_dirty"]) is not bool:
        raise ValueError(f"{path}: environment.git_dirty must be boolean")
    if type(env["cpu_count"]) is not int or env["cpu_count"] < 1:
        raise ValueError(f"{path}: environment.cpu_count must be integer >= 1")
    if type(env["memory_bytes"]) is not int or env["memory_bytes"] < 0:
        raise ValueError(f"{path}: environment.memory_bytes must be integer >= 0")
    workload = doc.get("workload")
    if not isinstance(workload, dict):
        raise ValueError(f"{path}: missing workload")
    extra_workload = set(workload) - WORKLOAD_KEYS
    if extra_workload:
        raise ValueError(f"{path}: unexpected workload keys: {sorted(extra_workload)}")
    if not isinstance(workload.get("name"), str) or not workload["name"]:
        raise ValueError(f"{path}: missing workload.name")
    seed = workload.get("seed")
    if type(seed) is not int:
        raise ValueError(f"{path}: missing integer workload.seed")
    profile = workload.get("fixture_profile")
    if not isinstance(profile, str) or not profile:
        raise ValueError(f"{path}: missing workload.fixture_profile")
    dims = workload.get("dimensions")
    if not isinstance(dims, dict):
        raise ValueError(f"{path}: missing workload.dimensions")
    for dk, dv in dims.items():
        if not isinstance(dk, str) or type(dv) is not int or dv < 0:
            raise ValueError(f"{path}: invalid workload.dimensions[{dk!r}]")
    if doc.get("status") != "measured":
        raise ValueError(f"{path}: status is {doc.get('status')!r}, not a measured result")
    process = doc.get("process")
    if not isinstance(process, dict) or type(process.get("available")) is not bool:
        raise ValueError(f"{path}: missing or malformed process")
    extra_proc = set(process) - PROCESS_KEYS
    if extra_proc:
        raise ValueError(f"{path}: unexpected process keys: {sorted(extra_proc)}")
    for key in PROCESS_NUMERIC_METRICS:
        if key in process and not _is_nonneg_finite(process[key]):
            raise ValueError(f"{path}: invalid process.{key}: {process[key]!r}")
    budgets = doc.get("budgets")
    if not isinstance(budgets, dict) or budgets.get("status") not in ("measured", "target") or not isinstance(budgets.get("notes"), str):
        raise ValueError(f"{path}: missing or malformed budgets")
    extra_budgets = set(budgets) - BUDGET_KEYS
    if extra_budgets:
        raise ValueError(f"{path}: unexpected budgets keys: {sorted(extra_budgets)}")
    if "targets" in budgets:
        targets = budgets["targets"]
        if not isinstance(targets, dict):
            raise ValueError(f"{path}: invalid budgets.targets")
        for tk, tv in targets.items():
            if not isinstance(tk, str) or not _is_nonneg_finite(tv):
                raise ValueError(f"{path}: invalid budgets.targets[{tk!r}]")
    benchmarks = doc.get("benchmarks")
    if not isinstance(benchmarks, list) or not benchmarks:
        raise ValueError(f"{path}: no benchmarks recorded")
    seen_names = set()
    for item in benchmarks:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise ValueError(f"{path}: malformed benchmark entry")
        extra_bench = set(item) - BENCH_KEYS
        if extra_bench:
            raise ValueError(f"{path}: benchmark {item['name']!r} has unexpected keys: {sorted(extra_bench)}")
        name = item["name"]
        if name in seen_names:
            raise ValueError(f"{path}: duplicate benchmark entry {name!r}")
        seen_names.add(name)
        for metric in REQUIRED_BENCH_METRICS:
            if metric not in item:
                raise ValueError(f"{path}: benchmark {name!r} missing required metric {metric}")
            if not _is_nonneg_finite(item[metric]):
                raise ValueError(f"{path}: benchmark {name!r} has invalid {metric}: {item[metric]!r}")
        for metric in OPTIONAL_BENCH_METRICS:
            if metric in item and not _is_nonneg_finite(item[metric]):
                raise ValueError(f"{path}: benchmark {name!r} has invalid {metric}: {item[metric]!r}")
    return doc


def compatible_errors(base, cand, metrics_mode="all"):
    errors = []
    be, ce = base["environment"], cand["environment"]
    for key in ("goos", "goarch"):
        if be.get(key) != ce.get(key):
            errors.append(f"environment.{key}: baseline={be.get(key)!r} candidate={ce.get(key)!r}")
    if metrics_mode in ("all", "latency"):
        for key in ("cpu_model", "cpu_count"):
            if be.get(key) != ce.get(key):
                errors.append(f"environment.{key}: baseline={be.get(key)!r} candidate={ce.get(key)!r}")
    bm, cm = go_minor(be.get("go_version")), go_minor(ce.get("go_version"))
    if bm is None or cm is None or bm != cm:
        errors.append(f"environment.go_version major.minor mismatch: {be.get('go_version')!r} vs {ce.get('go_version')!r}")
    for key in ("gofips140", "godebug"):
        if be.get(key) != ce.get(key):
            errors.append(f"environment.{key}: baseline={be.get(key)!r} candidate={ce.get(key)!r}")
    bw, cw = base["workload"], cand["workload"]
    if bw.get("name") != cw.get("name"):
        errors.append(f"workload.name: baseline={bw.get('name')!r} candidate={cw.get('name')!r}")
    if bw.get("seed") != cw.get("seed"):
        errors.append(f"workload.seed: baseline={bw.get('seed')!r} candidate={cw.get('seed')!r}")
    if bw.get("fixture_profile") != cw.get("fixture_profile"):
        errors.append(f"workload.fixture_profile: baseline={bw.get('fixture_profile')!r} candidate={cw.get('fixture_profile')!r}")
    if bw.get("dimensions") != cw.get("dimensions"):
        errors.append(f"workload.dimensions differ: {bw.get('dimensions')!r} vs {cw.get('dimensions')!r}")
    return errors


def selected_metrics(metrics_mode):
    if metrics_mode == "deterministic":
        return DETERMINISTIC_BENCH_METRICS, DETERMINISTIC_PROCESS_METRICS
    if metrics_mode == "latency":
        return LATENCY_BENCH_METRICS, ()
    return METRICS, DETERMINISTIC_PROCESS_METRICS


def pct_change(old, new):
    if old == 0:
        return 0.0 if new == 0 else 100.0
    return ((new - old) / old) * 100.0


def main():
    ap = argparse.ArgumentParser(description="Compare Vulnfrog benchmark results")
    ap.add_argument("baseline")
    ap.add_argument("candidate")
    ap.add_argument("--threshold", type=float, default=0.10, help="max allowed fractional regression (default 0.10)")
    ap.add_argument("--metrics", choices=("all", "deterministic", "latency"), default="all",
                    help="metric set to compare (default all)")
    args = ap.parse_args()

    if not math.isfinite(args.threshold) or args.threshold < 0.0:
        print(f"ERROR: --threshold must be finite and >= 0.0, got {args.threshold!r}", file=sys.stderr)
        return 2

    try:
        base = load(args.baseline)
        cand = load(args.candidate)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    errors = compatible_errors(base, cand, args.metrics)
    if errors:
        print("INCOMPATIBLE benchmark environments; refusing to compare:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    bench_metrics, process_metrics = selected_metrics(args.metrics)
    base_by_name = {b["name"]: b for b in base["benchmarks"]}
    cand_by_name = {b["name"]: b for b in cand["benchmarks"]}
    missing = [name for name in base_by_name if name not in cand_by_name]
    if missing:
        print("ERROR: candidate is missing baseline benchmark(s):", file=sys.stderr)
        for name in missing:
            print(f"  - {name}", file=sys.stderr)
        return 2

    regressions = []
    compared = 0
    compared_metrics = 0
    print(f"threshold: +{args.threshold * 100:.1f}% (lower is better, metrics={args.metrics})")
    for name, base_b in base_by_name.items():
        cand_b = cand_by_name[name]
        compared += 1
        for metric in bench_metrics:
            if metric not in base_b:
                continue
            if metric not in cand_b:
                print(f"ERROR: candidate benchmark {name} missing metric {metric}", file=sys.stderr)
                return 2
            old = base_b.get(metric, 0)
            new = cand_b.get(metric, 0)
            if old <= 0 and new <= 0:
                continue
            compared_metrics += 1
            change = pct_change(old, new)
            status = "OK"
            if change > args.threshold * 100.0:
                status = "REGRESSION"
                regressions.append((name, metric, change))
            print(f"{status:10} {name}.{metric}: {old} -> {new} ({change:+.1f}%)")
    if compared == 0:
        print("ERROR: no benchmark names overlap between baseline and candidate", file=sys.stderr)
        return 2

    if process_metrics:
        base_proc = base.get("process") if isinstance(base.get("process"), dict) else {}
        cand_proc = cand.get("process") if isinstance(cand.get("process"), dict) else {}
        for metric in process_metrics:
            old = base_proc.get(metric)
            if old is None:
                continue
            if not isinstance(old, (int, float)) or isinstance(old, bool):
                continue
            new = cand_proc.get(metric)
            if new is None or not isinstance(new, (int, float)) or isinstance(new, bool) or new <= 0:
                print(f"FAIL: missing required RSS measurement process.{metric} (baseline={old!r}, candidate={new!r})", file=sys.stderr)
                return 1
            if old <= 0 and new <= 0:
                continue
            compared_metrics += 1
            change = pct_change(old, new)
            status = "OK"
            if change > args.threshold * 100.0:
                status = "REGRESSION"
                regressions.append(("process", metric, change))
            print(f"{status:10} process.{metric}: {old} -> {new} ({change:+.1f}%)")
    if compared_metrics == 0:
        print("ERROR: no comparable metrics found in selected metric set", file=sys.stderr)
        return 2
    if regressions:
        print(f"FAIL: {len(regressions)} metric(s) regressed by more than {args.threshold * 100:.1f}%")
        return 1
    print(f"PASS: {compared} benchmark(s) within threshold on compatible environment")
    return 0


if __name__ == "__main__":
    sys.exit(main())
