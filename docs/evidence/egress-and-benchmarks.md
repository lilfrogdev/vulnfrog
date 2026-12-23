# Egress proof and benchmarks

## Zero-telemetry egress proof

`bench/egress-proof.sh` enforces the loopback-only / no-telemetry boundary on
Linux by tracing `connect`, `sendto`, and `sendmsg` with
`strace -f -e trace=connect,sendto,sendmsg`. The detector ignores
`AF_UNIX` and `AF_NETLINK` (passive netlink enumeration is not egress) and
inspects every `AF_INET`/`AF_INET6` destination IP and port. Only the
explicitly designated loopback server endpoint (`127.0.0.1:<port>` or
`[::1]:<port>`) is allowed; any other inet destination (external IP, DNS port
53, or an arbitrary loopback port) is flagged even when the kernel returns
`ENETUNREACH` or `ECONNREFUSED`.

When `unshare -rn` and `ip` are available, scenarios run inside a route-less
network namespace with only loopback brought up (`ip link set lo up`); the
summary records `enforcement.netns_isolated: true`. If unprivileged user
namespaces are restricted, the harness falls back to `strace` enforcement and
records `netns_isolated: false`.

Each scenario generates an ephemeral CA/localhost TLS certificate with
`openssl` (SAN `DNS:localhost,IP:127.0.0.1`), creates a signed offline advisory
bundle with `vulnfrog bundle keygen` and `vulnfrog bundle sign`, and starts
`vulnfrog serve --airgap-mode` on `127.0.0.1` with local SQLite, a local
Parquet log directory, the signed offline bundle and pinned P-256 public key,
a random 32-byte session secret, and bootstrap admin credentials. The HTTPS
server stays running while the full §8.2 workflow is exercised over
`https://127.0.0.1:<port>` using the ephemeral CA:

1. Readiness and health (`/api/v1/health`, `/api/v1/ready`, `/`) over HTTPS.
2. Admin login (`/api/v1/auth/login`) and enrollment token creation
   (`/api/v1/enrollment-tokens`).
3. Live agent enrollment and snapshot submission
   (`vulnfrog-agent scan --submit --server https://127.0.0.1:<port>
   --docker-socket /nonexistent/vulnfrog-disabled-docker.sock
   --enroll-stdin` with the token on stdin, `SSL_CERT_FILE` pointing at the
   ephemeral CA, no configured TLS endpoints, logs/eBPF/runtime sockets
   disabled, and no remote runtime socket). The environment also explicitly
   sets `VULNFROG_DOCKER_SOCKET=/nonexistent/vulnfrog-disabled-docker.sock`
   and `VULNFROG_PODMAN_SOCKET=""` so the agent never falls back to dialing
   `/var/run/docker.sock`.
4. Post-snapshot queries for `/api/v1/hosts` (verifying the enrolled host
   appears with its submitted snapshot), `/api/v1/findings`, and crypto
   posture (`/api/v1/crypto`), plus polling `/api/v1/ready` until
   `analysis_pending == 0` while failing immediately if `analysis_failed > 0`.
   This is followed by advisory reevaluation
   (`POST /api/v1/advisories/refresh`), live CBOM export
   (`GET /api/v1/crypto/cbom`, asserting CycloneDX 1.6 metadata),
   live scan evaluation (`POST /api/v1/scans/evaluate`, asserting a valid
   decision), and MCP `initialize` plus `tools/list` on `/mcp`.
5. Clean SIGTERM shutdown of the server.

`/api/v1/crypto/cbom` and `/api/v1/scans/evaluate` are exercised live in
`bench/egress-proof.sh`, and the summary records
`"deferred_to_pr2_routes": []`. The live workflow also covers
`/api/v1/ready`, `/api/v1/health`, `/api/v1/hosts`, `/api/v1/findings`,
`/api/v1/crypto`, `/api/v1/advisories/refresh`, MCP `initialize` plus
`tools/list`, and live HTTPS agent `scan --submit`.

The agent and server binaries are both traced end to end. The matrix runs
under both `GOFIPS140=v1.0.0` and strict `GOFIPS140=v1.0.0
GODEBUG=fips140=only`, plus the positive control: a deliberate connection
attempt to documentation address `198.51.100.1:443` that the detector must
flag with sentinel exit code `42` and output naming `198.51.100.1:443`. A
generic shell/runtime error is not accepted. A detector self-check also
verifies `AF_UNIX`/`AF_NETLINK` handling and that only the designated loopback
endpoint is allowlisted.

Under `--require-enforcement`, both `strace` and HTTPS are mandatory: a
missing/unattachable tracer or a missing/failing `openssl` CA/certificate
generation is a hard failure, and the script never silently falls back to
HTTP. Without `--require-enforcement`, off-Linux hosts or missing `strace`
skip explicitly and HTTP fallback is recorded via `tls` in the summary. CI on
Linux runs with `--require-enforcement`, so a missing tracer, TLS setup
failure, or non-HTTPS fallback is fatal.

Each run writes a sanitized JSON summary (no hostnames, IDs, credentials, or
artifact data) including `enforcement.netns_isolated`, `tls`, and
`deferred_to_pr2_routes`.

## Scope and limits

The proof covers the traced scenarios and processes, not arbitrary future code
paths or child processes spawned after tracing exits. It complements code
review and dependency isolation; it does not replace them.

## Benchmark harness

`bench/` runs reproducible measurements and enforces strict comparisons:

- `bench/fixtures/profiles.json` defines fixed-seed synthetic profiles for 10,
  100, and 1000 hosts and 100, 1000, and 10000 scan components.
- `bench/fixtures/generate.go` deterministically generates synthetic hosts,
  snapshots, packages, certificates, and SBOM components using documentation
  address ranges and `.invalid` names with zero real credentials.
- `bench/agent.sh` builds the actual `vulnfrog-agent` binary and runs repeated
  `scan --json` samples plus collector microbenchmarks (`ParseDpkgStatus`,
  `ParseDeletedSharedLibs`, `CollectLoadedLibraries`; the loaded-libraries
  benchmark skips explicitly where unsupported). It records honest
  measured dimensions (`hosts: 1`, `samples: N`, `benchmark_count: N`), genuine
  per-sample `p50`/`p95`/`p99` latencies, real peak RSS from `rusage`
  (`process.peak_rss_kb`), and genuine CPU utilization
  (`process.cpu_pct_one_core` = child user+sys CPU time / wall time).
- `bench/server.sh` builds the actual `vulnfrog` binary, starts an airgap
  server on an ephemeral loopback port with a valid session secret and admin
  credentials, fails immediately unless `/api/v1/ready` returns HTTP 200,
  measures `idle_rss_kb` before load and `peak_rss_kb` separately (Linux
  `/proc/<pid>/status` `VmRSS`/`VmHWM`, with `rusage` fallback; omitted rather
  than copied when unavailable), measures `cpu_pct_one_core` from
  `/proc/<pid>/stat` user+sys jiffies or `rusage` over wall time, measures
  repeated `/api/v1/ready` latencies, and runs `BenchmarkAnalyze`,
  `BenchmarkBuildAttackPaths10`, and `BenchmarkBuildAttackPaths100` with
  per-sample percentiles and `allocs/op` / `B/op`. Its recorded dimensions
  state the actual measured workloads (`hosts: 0` / `http_ready_hosts: 0` for
  the empty-DB readiness probe, `benchmark_analyze_hosts: 1` and
  `benchmark_analyze_packages: 500`, `benchmark_attack_paths_10_hosts: 10`,
  and `benchmark_attack_paths_100_hosts: 100`) instead of claiming a 1000-host
  fixture was loaded.
- `bench/compare.py` refuses to compare incompatible runners (OS/arch, CPU
  model/count, Go major.minor, FIPS/GODEBUG, workload seed, fixture profile,
  and dimensions), fails when any baseline benchmark is missing from the
  candidate, and exits non-zero on a >10% regression in latency, allocations,
  bytes, or process RSS (`idle_rss_kb` and `peak_rss_kb` whenever present in
  the baseline; a candidate that omits a baseline RSS measurement fails with
  `missing required RSS measurement`).
- `bench/run.sh` runs both scripts in default (`all`) mode and, when baselines
  are supplied, compares both `agent-result.json` and `server-result.json`.
  Pass `--baseline` twice (once per result kind), or pass a directory that
  contains both baseline files.
- `bench/cbomfixture` plus `bench/validate-cbom-1.6.py` generate and validate
  deterministic CycloneDX 1.6 CBOM fixtures. The validator always checks
  reference integrity and rejects all private-key material, and with
  `--schema-dir <dir>` additionally validates against the official
  checksum-pinned CycloneDX 1.6 JSON Schema (`bom-1.6.schema.json`,
  `spdx.schema.json`, `jsf-0.82.schema.json`) loaded from that local directory
  via Python `jsonschema` with network schema retrieval disabled. Per the
  official 1.6 schema, certificate property fields (including `subjectName`,
  `issuerName`, `notValidBefore`, `notValidAfter`, `signatureAlgorithmRef`,
  and `subjectPublicKeyRef`) are optional and validated only when present.
  CI verifies pinned SHA-256 checksums for the three schema files, validates
  both the `cbomfixture` output and the `TestCBOMValidateCycloneDX16Schema`
  fixture, and runs `go test ./internal/compliance -run TestCBOM`.
- CI's PR microbenchmark step enforces deterministic upper-bound `allocs/op`
  gates on `BenchmarkAnalyze`, `BenchmarkBuildAttackPaths10`, and
  `BenchmarkBuildAttackPaths100`.

### Target budgets are not results

`bench/baselines/linux-amd64.json` has `status: "target"` and is intentionally
unmeasured. Budgets there are engineering targets pending a dedicated
Linux amd64 runner measurement. Do not cite them as achieved performance.
