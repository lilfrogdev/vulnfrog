# Evidence and measurement

This directory documents Track 1.4 precision-evidence work. It is intentionally
narrow: each page states what is observed, what is only configured, and where the
evidence stops.

## Index

- [Reachability](reachability.md) — three-valued reachability model, bounds of
  `loaded_libraries`, and why `not_observed` is not "safe".
- [External scan ingestion](external-scan.md) — Trivy SARIF and CycloneDX
  evaluation, `scan-gate` exit codes, and the stateless boundary.
- [CBOM](cbom.md) — CycloneDX 1.6 CBOM mapping and PQC readiness, separating
  observed negotiation from configured capability.
- [Egress proof and benchmarks](egress-and-benchmarks.md) — zero-telemetry
  enforcement scope, benchmark harness, and target budgets (not measured claims).

## Boundaries

- No telemetry is emitted by server or agent; metrics are local loopback-only
  Prometheus text at `GET /metrics` on a dedicated listener.
- Evidence is derived from delivered host snapshots and operator-supplied scan
  artifacts. Absence of evidence is recorded as `unknown` or `not_observed`,
  never silently upgraded to safe or passing.
- Benchmark numbers in `bench/` are reproducible harness output. The checked-in
  `bench/baselines/linux-amd64.json` is a target template, not a measured claim.
