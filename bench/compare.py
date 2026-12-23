#!/usr/bin/env python3
"""Compare a benchmark result against a compatible measured baseline.

Exit codes: 0 = compatible and within threshold, 1 = regression, 2 = incompatible/invalid.
"""
import argparse
import json
import re
import sys

REQUIRED_ENV = (
    "git_commit", "git_dirty", "go_version", "gofips140", "godebug",
    "goos", "goarch", "cpu_model", "cpu_count", "memory_bytes", "kernel",
)
METRICS = ("ns_per_op", "p50_ns", "p95_ns", "p99_ns", "p95_ms", "allocs_per_op", "bytes_per_op")


def go_minor(version):
    m = re.match(r"^go(\d+)\.(\d+)", str(version))
    return (int(m.group(1)), int(m.group(2))) if m else None


def load(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or doc.get("schema_version") != 1 or doc.get("kind") != "benchmark-result":
        raise ValueError(f"{path}: not a schema_version 1 benchmark-result")
    env = doc.get("environment")
    if not isinstance(env, dict):
        raise ValueError(f"{path}: missing environment")
    for key in REQUIRED_ENV:
        if key not in env:
            raise ValueError(f"{path}: missing environment.{key}")
    workload = doc.get("workload")
    if not isinstance(workload, dict):
        raise ValueError(f"{path}: missing workload")
    seed = workload.get("seed", workload.get("fixture_seed"))
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError(f"{path}: missing integer workload.seed")
    profile = workload.get("fixture_profile", workload.get("profile"))
    if not isinstance(profile, str) or not profile:
        raise ValueError(f"{path}: missing workload.fixture_profile")
    if not isinstance(workload.get("dimensions"), dict):
        raise ValueError(f"{path}: missing workload.dimensions")
    if doc.get("status") != "measured":
        raise ValueError(f"{path}: status is {doc.get('status')!r}, not a measured result")
    benchmarks = doc.get("benchmarks")
    if not isinstance(benchmarks, list) or not benchmarks:
        raise ValueError(f"{path}: no benchmarks recorded")
    for item in benchmarks:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise ValueError(f"{path}: malformed benchmark entry")
    return doc


def compatible_errors(base, cand):
    errors = []
    be, ce = base["environment"], cand["environment"]
    for key in ("goos", "goarch", "cpu_model"):
        if be.get(key) != ce.get(key):
            errors.append(f"environment.{key}: baseline={be.get(key)!r} candidate={ce.get(key)!r}")
    if be.get("cpu_count") != ce.get("cpu_count"):
        errors.append(f"environment.cpu_count: baseline={be.get('cpu_count')!r} candidate={ce.get('cpu_count')!r}")
    if go_minor(be.get("go_version")) != go_minor(ce.get("go_version")):
        errors.append(f"environment.go_version major.minor mismatch: {be.get('go_version')!r} vs {ce.get('go_version')!r}")
    for key in ("gofips140", "godebug"):
        if be.get(key) != ce.get(key):
            errors.append(f"environment.{key}: baseline={be.get(key)!r} candidate={ce.get(key)!r}")
    bw, cw = base["workload"], cand["workload"]
    bseed, cseed = bw.get("seed", bw.get("fixture_seed")), cw.get("seed", cw.get("fixture_seed"))
    if bseed != cseed:
        errors.append(f"workload.seed: baseline={bseed!r} candidate={cseed!r}")
    bprofile, cprofile = bw.get("fixture_profile", bw.get("profile")), cw.get("fixture_profile", cw.get("profile"))
    if bprofile != cprofile:
        errors.append(f"workload.fixture_profile: baseline={bprofile!r} candidate={cprofile!r}")
    if bw.get("dimensions") != cw.get("dimensions"):
        errors.append(f"workload.dimensions differ: {bw.get('dimensions')!r} vs {cw.get('dimensions')!r}")
    return errors


def pct_change(old, new):
    if old == 0:
        return 0.0 if new == 0 else 100.0
    return ((new - old) / old) * 100.0


def main():
    ap = argparse.ArgumentParser(description="Compare Vulnfrog benchmark results")
    ap.add_argument("baseline")
    ap.add_argument("candidate")
    ap.add_argument("--threshold", type=float, default=0.10, help="max allowed fractional regression (default 0.10)")
    args = ap.parse_args()

    try:
        base = load(args.baseline)
        cand = load(args.candidate)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    errors = compatible_errors(base, cand)
    if errors:
        print("INCOMPATIBLE benchmark environments; refusing to compare:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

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
    print(f"threshold: +{args.threshold * 100:.1f}% (lower is better)")
    for name, base_b in base_by_name.items():
        cand_b = cand_by_name[name]
        compared += 1
        for metric in METRICS:
            if metric not in base_b:
                continue
            if metric not in cand_b:
                print(f"ERROR: candidate benchmark {name} missing metric {metric}", file=sys.stderr)
                return 2
            old = base_b.get(metric, 0)
            new = cand_b.get(metric, 0)
            if old <= 0 and new <= 0:
                continue
            change = pct_change(old, new)
            status = "OK"
            if change > args.threshold * 100.0:
                status = "REGRESSION"
                regressions.append((name, metric, change))
            print(f"{status:10} {name}.{metric}: {old} -> {new} ({change:+.1f}%)")
    if compared == 0:
        print("ERROR: no benchmark names overlap between baseline and candidate", file=sys.stderr)
        return 2

    base_proc = base.get("process") if isinstance(base.get("process"), dict) else {}
    cand_proc = cand.get("process") if isinstance(cand.get("process"), dict) else {}
    for metric in ("idle_rss_kb", "peak_rss_kb"):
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
        change = pct_change(old, new)
        status = "OK"
        if change > args.threshold * 100.0:
            status = "REGRESSION"
            regressions.append(("process", metric, change))
        print(f"{status:10} process.{metric}: {old} -> {new} ({change:+.1f}%)")
    if regressions:
        print(f"FAIL: {len(regressions)} metric(s) regressed by more than {args.threshold * 100:.1f}%")
        return 1
    print(f"PASS: {compared} benchmark(s) within threshold on compatible environment")
    return 0


if __name__ == "__main__":
    sys.exit(main())
