# Vulnfrog benchmark and egress harness

License: Apache-2.0 (see `LICENSE` in this directory).

This harness exists to make performance and zero-telemetry claims reproducible.
Every result records git commit, Go version, `GOFIPS140`, `GODEBUG`, `GOOS` /
`GOARCH`, CPU model/count, memory, kernel, seed, and workload dimensions.

**Honesty note:** checked-in budgets in `baselines/linux-amd64.json` are
*engineering targets pending dedicated-runner measurement*. They are not
measured results or performance guarantees. Replace them only with a committed
measurement from a compatible runner.

## Layout

- `fixtures/profiles.json` — deterministic profiles for 10/100/1000 hosts and
  100/1000/10000 scan components with fixed seeds.
- `fixtures/generate.go` — standalone `//go:build ignore` stdlib generator for
  synthetic hosts, snapshots, packages, certificates, and SBOM components. No
  real credentials or keys are generated.
- `agent.sh` — builds `vulnfrog-agent`, measures repeated `scan --json` samples
  and collector microbenchmarks (`ParseDpkgStatus`, `ParseDeletedSharedLibs`,
  `CollectLoadedLibraries`, which skips explicitly where unsupported) with per-sample p50/p95/p99, peak RSS, and
  one-core CPU utilization recorded against the actual measured dimensions
  (`hosts: 1`, `samples: N`).
- `server.sh` — builds `vulnfrog`, verifies airgap `/api/v1/ready` HTTP 200,
  measures idle RSS before load, separate peak RSS (`VmHWM` / `rusage`),
  one-core CPU utilization, repeated `/api/v1/ready` latency, and analyzer
  microbenchmarks (`BenchmarkAnalyze` with 500 packages,
  `BenchmarkBuildAttackPaths10` with 10 hosts,
  `BenchmarkBuildAttackPaths100` with 100 hosts).
- `run.sh` — orchestrates both scripts and optional baseline comparison; in
  default `all` mode both agent and server results are compared (pass
  `--baseline` twice or a directory containing both result files).
- `compare.py` — stdlib-only comparer; validates environment, seed, fixture
  profile, and dimensions, requires every baseline benchmark in the candidate,
  and fails on >10% latency, allocation, bytes, or process RSS regressions,
  including a candidate that omits a baseline RSS measurement
  (`missing required RSS measurement`; override threshold with `--threshold`).
- `schema/result.schema.json` — JSON Schema (draft 2020-12) for result records.
- `egress-proof.sh` — Linux `strace`-based zero-telemetry egress proof with
  optional route-less network namespace isolation.
- `cbomfixture/` and `validate-cbom-1.6.py` — deterministic CycloneDX 1.6 CBOM
  fixture generator and validator with reference-integrity/zero-private-key
  checks plus optional `--schema-dir` validation against the official
  checksum-pinned CycloneDX 1.6 JSON Schema via Python `jsonschema`.
- `baselines/linux-amd64.json` — schema-valid target template (unmeasured).

## Reproduce benchmarks

Prerequisites: Go 1.26.12 toolchain (module toolchain auto-select works), Linux
recommended for stable measurements, Python 3 for comparison.

```bash
chmod +x bench/*.sh
./bench/run.sh                         # writes bench/results/{agent,server}-result.json
./bench/run.sh --generate-fixtures     # materializes synthetic fixtures
./bench/compare.py bench/baselines/linux-amd64.json bench/results/agent-result.json
```

`compare.py` exits `2` for incompatible or target-only baselines, `1` for a
regression above the threshold (default 10%), and `0` only for compatible,
within-threshold measurements. Keep the same OS, architecture, CPU model/count,
Go major.minor, `GOFIPS140`, `GODEBUG`, and workload dimensions when comparing.

To create a real baseline:

1. Run on a dedicated, idle Linux amd64 runner with fixed CPU frequency and
   no noisy neighbors.
2. Copy the measured result JSON into `baselines/` and set `status: "measured"`.
3. Record runner hardware and kernel in the result `environment` block.

## Egress proof

```bash
./bench/egress-proof.sh                       # skips explicitly if strace unavailable
./bench/egress-proof.sh --require-enforcement # CI: fail if tracing unavailable
./bench/egress-proof.sh --out /tmp/egress.json
```

The script keeps the traced airgap server running while exercising the full
HTTPS workflow: health/ready, authenticated login, enrollment-token creation,
agent `scan --submit --enroll-stdin` (with `SSL_CERT_FILE` and disabled logs /
eBPF / runtime / TLS endpoints), hosts/findings/crypto queries, advisory
refresh, MCP `initialize` + `tools/list`, `analysis_failed == 0` polling with
the enrolled host visible in `/api/v1/hosts`, and clean SIGTERM shutdown, under
both `GOFIPS140=v1.0.0` and strict `GODEBUG=fips140=only`. It uses a temporary
local CA/certificate (`openssl`) and signed offline advisory bundle, and runs
inside a route-less network namespace when `unshare -rn` works (recorded in
`netns_isolated`). With `--require-enforcement`, `strace` and HTTPS are both
mandatory and HTTP fallback is fatal. The detector inspects
`connect`/`sendto`/`sendmsg` `AF_INET`/`AF_INET6` destinations, ignores
`AF_UNIX`/`AF_NETLINK`, and allows only the designated local server endpoint.
It includes a positive control that deliberately connects to
`198.51.100.1:443` and requires sentinel exit code `42` from the detector. A
sanitized JSON summary is written to `--out` (no host identifiers,
credentials, or artifact contents).

## Environment notes

- macOS lacks `strace`; the egress proof skips there unless enforcement is
  requested.
- Go microbenchmark p50/p95/p99 values are computed from multiple `-count`
  samples; agent scan latency is computed from repeated binary invocations.
- RSS and CPU are measured from real OS data (`/proc/<pid>/status` `VmRSS`
  and `VmHWM`, `/proc/<pid>/stat`, and `rusage`) and unmeasured fields are
  omitted rather than copied; `process.available` is `false` only when no
  process metric could be observed.
