#!/usr/bin/env python3
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compare  # noqa: E402

COMPARE = os.path.join(HERE, "compare.py")


def make_result(
    workload="server-bench",
    seed=1003,
    profile="server-local",
    cpu_model="CPU-A",
    cpu_count=8,
    kernel="Linux 1.0-test",
    go_version="go1.26.12",
    goos="linux",
    goarch="amd64",
    gofips140="v1.0.0",
    godebug="",
    status="measured",
):
    return {
        "schema_version": 1,
        "kind": "benchmark-result",
        "recorded_at": "2026-12-30T00:00:00Z",
        "status": status,
        "environment": {
            "git_commit": "b1bf5a270a9874086facef8f4eaed96eece57798",
            "git_dirty": False,
            "go_version": go_version,
            "gofips140": gofips140,
            "godebug": godebug,
            "goos": goos,
            "goarch": goarch,
            "cpu_model": cpu_model,
            "cpu_count": cpu_count,
            "memory_bytes": 16404307968,
            "kernel": kernel,
        },
        "workload": {
            "name": workload,
            "seed": seed,
            "fixture_profile": profile,
            "dimensions": {"hosts": 1, "samples": 5},
        },
        "benchmarks": [
            {
                "name": "BenchmarkAnalyze",
                "ns_per_op": 1000000.0,
                "p50_ns": 1000000.0,
                "p95_ns": 1100000.0,
                "p99_ns": 1200000.0,
                "p95_ms": 1.1,
                "allocs_per_op": 1000.0,
                "bytes_per_op": 100000.0,
            },
            {
                "name": "BenchmarkBuildAttackPaths10",
                "ns_per_op": 100000.0,
                "p50_ns": 100000.0,
                "p95_ns": 110000.0,
                "p99_ns": 120000.0,
                "p95_ms": 0.11,
                "allocs_per_op": 100.0,
                "bytes_per_op": 10000.0,
            },
            {
                "name": "HTTPReady",
                "ns_per_op": 500000.0,
                "p50_ns": 500000.0,
                "p95_ns": 550000.0,
                "p99_ns": 600000.0,
                "p95_ms": 0.55,
                "allocs_per_op": 0.0,
                "bytes_per_op": 0.0,
            },
        ],
        "process": {
            "available": True,
            "idle_rss_kb": 100000.0,
            "peak_rss_kb": 120000.0,
        },
        "budgets": {
            "status": "measured",
            "notes": "test fixture",
        },
    }


def scale_metric(doc, name, metric, factor):
    for item in doc["benchmarks"]:
        if item["name"] == name:
            item[metric] = item[metric] * factor
            return
    raise KeyError(name)


class CompareCLIMixin:
    def run_cli(self, base, cand, metrics=None, threshold=None, raw_threshold=None):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        base_path = os.path.join(td.name, "base.json")
        cand_path = os.path.join(td.name, "cand.json")
        with open(base_path, "w", encoding="utf-8") as f:
            json.dump(base, f)
        with open(cand_path, "w", encoding="utf-8") as f:
            json.dump(cand, f)
        cmd = [sys.executable, COMPARE]
        if metrics is not None:
            cmd += ["--metrics", metrics]
        if threshold is not None:
            cmd += ["--threshold", str(threshold)]
        if raw_threshold is not None:
            cmd += ["--threshold", raw_threshold]
        cmd += [base_path, cand_path]
        return subprocess.run(cmd, capture_output=True, text=True)


class UnitFunctionTests(unittest.TestCase):
    def test_selected_metrics(self):
        self.assertEqual(
            compare.selected_metrics("deterministic"),
            (("allocs_per_op", "bytes_per_op"), ("idle_rss_kb", "peak_rss_kb")),
        )
        self.assertEqual(
            compare.selected_metrics("latency"),
            (("ns_per_op", "p50_ns", "p95_ns", "p99_ns", "p95_ms"), ()),
        )
        bench, proc = compare.selected_metrics("all")
        self.assertEqual(bench, compare.METRICS)
        self.assertEqual(proc, ("idle_rss_kb", "peak_rss_kb"))

    def test_deterministic_constants(self):
        self.assertEqual(compare.DETERMINISTIC_BENCH_METRICS, ("allocs_per_op", "bytes_per_op"))
        self.assertEqual(compare.DETERMINISTIC_PROCESS_METRICS, ("idle_rss_kb", "peak_rss_kb"))
        self.assertEqual(compare.LATENCY_BENCH_METRICS, ("ns_per_op", "p50_ns", "p95_ns", "p99_ns", "p95_ms"))

    def test_compatible_errors_all_checks_cpu(self):
        base = make_result()
        cand = make_result(cpu_model="CPU-B", cpu_count=16, kernel="Linux 2.0-test")
        all_errors = compare.compatible_errors(base, cand, "all")
        self.assertTrue(any("cpu_model" in e for e in all_errors))
        self.assertTrue(any("cpu_count" in e for e in all_errors))
        latency_errors = compare.compatible_errors(base, cand, "latency")
        self.assertTrue(any("cpu_model" in e for e in latency_errors))
        self.assertEqual(compare.compatible_errors(base, cand, "deterministic"), [])

    def test_compatible_errors_deterministic_still_checks_core_fields(self):
        base = make_result()
        mutations = {
            "goos": {"goos": "darwin"},
            "goarch": {"goarch": "arm64"},
            "go_version": {"go_version": "go1.27.1"},
            "gofips140": {"gofips140": "v1.0.1"},
            "godebug": {"godebug": "fips140=only"},
            "seed": {"seed": 9999},
            "fixture_profile": {"profile": "other-profile"},
        }
        for label, kwargs in mutations.items():
            with self.subTest(label=label):
                cand = make_result(**kwargs)
                errors = compare.compatible_errors(base, cand, "deterministic")
                self.assertTrue(errors, label)

    def test_pct_change(self):
        self.assertEqual(compare.pct_change(100.0, 110.0), 10.0)
        self.assertEqual(compare.pct_change(0.0, 0.0), 0.0)
        self.assertEqual(compare.pct_change(0.0, 5.0), 100.0)

    def test_go_minor(self):
        self.assertEqual(compare.go_minor("go1.26.12"), (1, 26))
        self.assertIsNone(compare.go_minor("devel"))


class AllModeCLITests(CompareCLIMixin, unittest.TestCase):
    def test_passes_compatible_within_threshold(self):
        base = make_result()
        cand = make_result()
        res = self.run_cli(base, cand)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PASS:", res.stdout)

    def test_regressions_exit_1(self):
        cases = [
            ("latency_ns", lambda d: scale_metric(d, "BenchmarkAnalyze", "ns_per_op", 1.12)),
            ("latency_p95", lambda d: scale_metric(d, "BenchmarkAnalyze", "p95_ns", 1.12)),
            ("allocs", lambda d: scale_metric(d, "BenchmarkAnalyze", "allocs_per_op", 1.12)),
            ("bytes", lambda d: scale_metric(d, "BenchmarkAnalyze", "bytes_per_op", 1.12)),
            ("idle_rss", lambda d: d["process"].__setitem__("idle_rss_kb", 112000.0)),
            ("peak_rss", lambda d: d["process"].__setitem__("peak_rss_kb", 134400.0)),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                base = make_result()
                cand = make_result()
                mutate(cand)
                res = self.run_cli(base, cand)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("FAIL:", res.stdout)

    def test_cpu_mismatch_exits_2(self):
        base = make_result()
        for kwargs in ({"cpu_model": "CPU-B"}, {"cpu_count": 16}):
            with self.subTest(kwargs=kwargs):
                res = self.run_cli(base, make_result(**kwargs))
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("INCOMPATIBLE", res.stderr)

    def test_target_status_exits_2(self):
        base = make_result()
        cand = make_result(status="target")
        res = self.run_cli(base, cand)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("status is 'target'", res.stderr)

    def test_missing_rss_exits_1(self):
        base = make_result()
        cand = make_result()
        del cand["process"]["peak_rss_kb"]
        res = self.run_cli(base, cand)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("missing required RSS", res.stderr)


class DeterministicModeCLITests(CompareCLIMixin, unittest.TestCase):
    def test_cross_cpu_kernel_passes_ignoring_latency(self):
        base = make_result()
        cand = make_result(cpu_model="Different CPU", cpu_count=16, kernel="Linux 6.1-other")
        for metric in compare.LATENCY_BENCH_METRICS:
            scale_metric(cand, "BenchmarkAnalyze", metric, 6.0)
            scale_metric(cand, "BenchmarkBuildAttackPaths10", metric, 6.0)
            scale_metric(cand, "HTTPReady", metric, 6.0)
        scale_metric(cand, "BenchmarkAnalyze", "allocs_per_op", 1.09)
        scale_metric(cand, "BenchmarkAnalyze", "bytes_per_op", 1.09)
        cand["process"]["idle_rss_kb"] = 108000.0
        cand["process"]["peak_rss_kb"] = 129600.0
        res = self.run_cli(base, cand, metrics="deterministic")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("ns_per_op", res.stdout)
        self.assertNotIn("p95_ns", res.stdout)

    def test_deterministic_regressions_exit_1(self):
        cases = [
            ("allocs", lambda d: scale_metric(d, "BenchmarkAnalyze", "allocs_per_op", 1.12)),
            ("bytes", lambda d: scale_metric(d, "BenchmarkAnalyze", "bytes_per_op", 1.12)),
            ("peak_rss", lambda d: d["process"].__setitem__("peak_rss_kb", 134400.0)),
            ("idle_rss", lambda d: d["process"].__setitem__("idle_rss_kb", 112000.0)),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                base = make_result()
                cand = make_result()
                mutate(cand)
                res = self.run_cli(base, cand, metrics="deterministic")
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)

    def test_incompatible_core_fields_exit_2(self):
        mutations = {
            "goos": lambda d: d["environment"].__setitem__("goos", "darwin"),
            "goarch": lambda d: d["environment"].__setitem__("goarch", "arm64"),
            "go_version_minor": lambda d: d["environment"].__setitem__("go_version", "go1.27.12"),
            "gofips140": lambda d: d["environment"].__setitem__("gofips140", "v1.0.1"),
            "godebug": lambda d: d["environment"].__setitem__("godebug", "fips140=only"),
            "seed": lambda d: d["workload"].__setitem__("seed", 2003),
            "fixture_profile": lambda d: d["workload"].__setitem__("fixture_profile", "other-profile"),
            "dimensions": lambda d: d["workload"].__setitem__("dimensions", {"hosts": 2, "samples": 5}),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                base = make_result()
                cand = make_result()
                mutate(cand)
                res = self.run_cli(base, cand, metrics="deterministic")
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("INCOMPATIBLE", res.stderr)

    def test_matching_patch_version_passes(self):
        base = make_result(go_version="go1.26.12")
        cand = make_result(go_version="go1.26.13")
        res = self.run_cli(base, cand, metrics="deterministic")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_zero_alloc_pairs_skipped(self):
        base = make_result()
        cand = copy.deepcopy(base)
        for doc in (base, cand):
            for item in doc["benchmarks"]:
                item["allocs_per_op"] = 0.0
                item["bytes_per_op"] = 0.0
            doc["process"]["idle_rss_kb"] = 100000.0
            doc["process"]["peak_rss_kb"] = 120000.0
        res = self.run_cli(base, cand, metrics="deterministic")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("allocs_per_op", res.stdout)

    def test_no_comparable_metrics_exits_2(self):
        base = make_result()
        cand = copy.deepcopy(base)
        for doc in (base, cand):
            for item in doc["benchmarks"]:
                item["allocs_per_op"] = 0.0
                item["bytes_per_op"] = 0.0
            doc["process"] = {"available": False}
        res = self.run_cli(base, cand, metrics="deterministic")
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("no comparable metrics", res.stderr)


class LatencyModeCLITests(CompareCLIMixin, unittest.TestCase):
    def test_p95_regression_exits_1(self):
        base = make_result()
        cand = make_result()
        scale_metric(cand, "BenchmarkAnalyze", "p95_ns", 1.12)
        res = self.run_cli(base, cand, metrics="latency")
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)

    def test_ignores_allocs_and_rss(self):
        base = make_result()
        cand = make_result()
        scale_metric(cand, "BenchmarkAnalyze", "allocs_per_op", 1.5)
        scale_metric(cand, "BenchmarkAnalyze", "bytes_per_op", 1.5)
        cand["process"]["idle_rss_kb"] = 150000.0
        cand["process"]["peak_rss_kb"] = 180000.0
        res = self.run_cli(base, cand, metrics="latency")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("allocs_per_op", res.stdout)
        self.assertNotIn("peak_rss_kb", res.stdout)

    def test_cpu_mismatch_exits_2(self):
        base = make_result()
        cand = make_result(cpu_model="Different CPU")
        res = self.run_cli(base, cand, metrics="latency")
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_missing_process_rss_is_ignored_in_latency_mode(self):
        base = make_result()
        cand = make_result()
        cand["process"] = {"available": False}
        res = self.run_cli(base, cand, metrics="latency")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class StrictValidationTests(CompareCLIMixin, unittest.TestCase):
    def _run_raw_cand(self, base_doc, cand_raw, metrics="deterministic"):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        base_path = os.path.join(td.name, "base.json")
        cand_path = os.path.join(td.name, "cand.json")
        with open(base_path, "w", encoding="utf-8") as f:
            json.dump(base_doc, f)
        with open(cand_path, "w", encoding="utf-8") as f:
            f.write(cand_raw)
        cmd = [sys.executable, COMPARE, "--metrics", metrics, base_path, cand_path]
        return subprocess.run(cmd, capture_output=True, text=True)

    def test_negative_and_nonfinite_metrics_exit_2(self):
        base = make_result()
        for label, bad_val in (
            ("neg_allocs", "-1"),
            ("neg_zero_allocs", "-1e-400"),
            ("nan_allocs", "NaN"),
            ("neginf_allocs", "-Infinity"),
            ("huge_neg_int", str(-(10**309))),
        ):
            with self.subTest(label=label):
                raw = json.dumps(make_result()).replace('"allocs_per_op": 1000.0', f'"allocs_per_op": {bad_val}', 1)
                res = self._run_raw_cand(base, raw)
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        for label, bad_val in (("nan_rss", "NaN"), ("huge_neg_rss", str(-(10**309)))):
            with self.subTest(label=label):
                raw_rss = json.dumps(make_result()).replace('"peak_rss_kb": 120000.0', f'"peak_rss_kb": {bad_val}', 1)
                res = self._run_raw_cand(base, raw_rss)
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_strict_schema_v1_types_and_keys_exit_2(self):
        cases = [
            ("schema_version_bool", lambda d: d.__setitem__("schema_version", True)),
            ("git_dirty_str", lambda d: d["environment"].__setitem__("git_dirty", "false")),
            ("fixture_seed_alias", lambda d: (d["workload"].__setitem__("fixture_seed", d["workload"].pop("seed")))),
            ("profile_alias", lambda d: (d["workload"].__setitem__("profile", d["workload"].pop("fixture_profile")))),
            ("extra_process_key", lambda d: d["process"].__setitem__("elapsed_ms", 1)),
            ("workload_name_mismatch", lambda d: d["workload"].__setitem__("name", "other-bench")),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                base = make_result()
                cand = make_result()
                mutate(cand)
                res = self.run_cli(base, cand, metrics="deterministic")
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_missing_required_schema_fields_exit_2(self):
        cases = [
            ("recorded_at", lambda d: d.pop("recorded_at")),
            ("budgets", lambda d: d.pop("budgets")),
            ("process", lambda d: d.pop("process")),
            ("workload_name", lambda d: d["workload"].pop("name")),
            ("bench_allocs", lambda d: d["benchmarks"][0].pop("allocs_per_op")),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                base = make_result()
                cand = make_result()
                mutate(base)
                res = self.run_cli(base, cand, metrics="deterministic")
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_unparseable_devel_go_versions_exit_2(self):
        base = make_result(go_version="devel go1.26-abc")
        cand = make_result(go_version="devel go1.27-def")
        res = self.run_cli(base, cand, metrics="deterministic")
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_duplicate_benchmarks_exit_2_regardless_of_order(self):
        for order in ([14060.0, 7030.0], [7030.0, 14060.0]):
            with self.subTest(order=order):
                base = make_result()
                cand = make_result()
                dup = copy.deepcopy(cand["benchmarks"][0])
                cand["benchmarks"][0]["allocs_per_op"] = order[0]
                dup["allocs_per_op"] = order[1]
                cand["benchmarks"].insert(1, dup)
                res = self.run_cli(base, cand, metrics="deterministic")
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("duplicate benchmark", res.stderr)


class ThresholdValidationTests(CompareCLIMixin, unittest.TestCase):
    def test_negative_threshold_exits_2(self):
        res = self.run_cli(make_result(), make_result(), threshold=-0.01)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_nan_threshold_exits_2(self):
        res = self.run_cli(make_result(), make_result(), raw_threshold="nan")
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_inf_threshold_exits_2(self):
        res = self.run_cli(make_result(), make_result(), raw_threshold="inf")
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_zero_threshold_allows_equal_metrics(self):
        res = self.run_cli(make_result(), make_result(), threshold=0.0)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
