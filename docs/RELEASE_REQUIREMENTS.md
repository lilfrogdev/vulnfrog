# Release Requirements

These are the six hard release gates for Vulnfrog. Every release must satisfy all
six gates before a version is tagged or artifacts are published; a failure in any
gate blocks the release. Patch releases are held to the same gates as minor and
major releases.

## Gate 1: Semver Scope, Schema & Dependency Discipline

- **Patch scope is strict.** Patch releases ship zero SQLite migrations and zero
  eBPF bytecode changes. For `v0.21.x` this means schema `v25` stays unchanged and
  embedded eBPF programs are untouched.
- **Dependencies stay exact.** The root module maintains exactly 8 direct pure-Go
  dependencies: `github.com/cilium/ebpf`, `github.com/jackc/pgx/v5`,
  `github.com/parquet-go/parquet-go`, `golang.org/x/crypto`,
  `golang.org/x/sys`, `golang.org/x/term`, `gopkg.in/yaml.v3`, and
  `modernc.org/sqlite` (zero CGO), and all five standalone first-party plugins
  (`plugins/cloud-aws`, `plugins/cloud-azure`, `plugins/cloud-gcp`,
  `plugins/iac`, `plugins/migrate-wazuh`) maintain zero third-party Go
  dependencies. Adding, removing, or swapping a direct dependency requires a
  release plan that explicitly accounts for it.
- **MCP surface stays exact.** The server exposes exactly 48 built-in MCP tools
  (plus optional Hub-configured signed plugin `<plugin>_*` tools and authorized
  MCP resources). Tool additions, removals, or schema changes that affect clients
  require an explicit planned release rather than a patch surprise.
- **Frozen paths stay untouched when out of scope.** Files frozen by a release
  specification remain unchanged except where that specification explicitly
  authorizes a change.

## Gate 2: Mandatory Astra Fast (`max`) Design Sign-Off & Code Review `CLEAN`

- **Pre-implementation sign-off.** A written implementation specification must be
  explicitly signed off by Astra Fast (`max`) before implementation begins.
- **Iterative review to `CLEAN`.** Every implementation change is reviewed by
  Astra Fast (`max`) in a review loop that continues until the review verdict is
  `CLEAN`.
- **Zero unreviewed final commits.** No final commit may contain changes that were
  not covered by the signed-off specification and review loop. Fixes made after a
  review require re-review before release.

## Gate 3: Hard Product & Security Invariants

- **License and privacy.** The core is 100% Apache-2.0 with zero vendor telemetry
  and no SaaS phone-home.
- **Read-only agent.** `vulnfrog-agent` stays strictly read-only, outbound-only,
  and commandless. It takes no remote commands, opens no listening ports, and
  never modifies host configuration or workloads.
- **Passive-only collection.** No active network probing of local ports and no
  destructive collection behavior.
- **Fail-closed agent dependency isolation.** CI verifies both `amd64` and `arm64`
  agent dependency closures and fails closed if any forbidden server or SQLite
  package appears, or if the dependency listing or regex check itself fails.
- **Zero fingerprint churn.** Existing finding fingerprints remain stable for the
  same inputs; new evidence and annotations must not silently change identity.
- **Cloud-NAT score and severity parity.** Exposure scope annotations never alter
  finding eligibility, severity, score, or visibility between public-IP and
  cloud-NAT/private-IP hosts.
- **Evidence-integrity carry-forward.** Findings are never resolved or carried
  forward as verified from missing, partial, stale, truncated, legacy, or
  non-authoritative collector evidence.
- **Fail-closed behavior.** Error paths, incomplete scans, and unsupported inputs
  return explicit failures or `unknown` outcomes rather than silent passes.

## Gate 4: Verification Matrix

All required checks pass on the release commit:

- Formatting: `gofmt` produces no differences.
- Static analysis: `go vet` passes across the 5-OS CI matrix.
- Unit and integration tests: the full Go test suite passes, including the race
  detector (`-race`).
- FIPS build: pure-Go `GOFIPS140=v1.0.0` builds succeed and pass tests.
- Strict FIPS runtime: tests pass under `GODEBUG=fips140=only`.
- Installer: `scripts/install.sh` passes POSIX syntax validation (`sh -n`) and executes under `/bin/sh`, while the Bash test harness (`bash scripts/test-install.sh`) passes all cases.
- Standalone plugins gate: the `plugins` CI and Release job passes across all
  five standalone first-party plugins (`plugins/cloud-aws`, `plugins/cloud-gcp`,
  `plugins/cloud-azure`, `plugins/iac`, `plugins/migrate-wazuh`), verifying exact
  single-module zero-dependency closure, `go vet ./...`, strict FIPS
  (`GODEBUG=fips140=only`), and `-race`.
- eBPF kernel gate: whenever eBPF bytecode changes, the real Linux kernel eBPF
  verifier and probe load gate passes on both `amd64` and `arm64` hosts, not only
  in unit tests.
- Website and docs: from `site/`, `npm test`, `npm run check`, `npm run lint`, and
  `npm run build` pass, including docs split and docs link tests.

## Gate 5: Release Metadata & Supply-Chain Parity

- **Version consistency.** Version strings match across binaries, packages,
  Helm chart, Ansible role, README, and documentation.
- **Reproducible binaries.** Release binaries are built with `CGO_ENABLED=0` and
  reproduce byte-for-byte with the reproducible verification script.
- **SBOMs.** Every release binary ships a CycloneDX 1.6 SBOM.
- **Signatures.** Release artifacts and `SHA256SUMS` carry keyless Cosign
  signatures that verify against the release workflow identity and OIDC issuer.
- **Provenance.** Release artifacts include SLSA v1.0 Build L2 provenance
  attestations.
- **OpenVEX parity.** The release `security/vex.json` is reviewed, OpenVEX release
  output matches it, and workspace OpenVEX export/import behavior stays separate
  from release artifacts.
- **Distribution parity.** Helm chart values, README, and documentation align with
  the shipped version and artifacts.
- **Typography gate.** Zero em-dashes (U+2014) and zero en-dashes (U+2013) on all
  added or modified lines and in the full contents of every file touched or
  created, subject only to the documented 8-character/6-line baseline exception
  in out-of-scope frozen files (`internal/mcp/prompts.go:116,129,147,167`,
  `site/src/components/docs/docs-article.astro:28`, and
  `site/src/components/ui/xevrion-tab-bar.tsx:1`).

## Gate 6: Honesty & Trust Parity

- **No fabricated claims.** Exposure, reachability, attribution, symptom, and
  compliance claims are evidence-based and never invented to make output look
  stronger.
- **Explicit uncertainty.** Collector status, coverage, freshness, and truncation
  uncertainty is surfaced explicitly; absence of evidence is never presented as
  proof of safety or a passing control.
- **Upstream firewall caveat.** `public_host_ip` states that host addressing and
  host firewall rules alone cannot prove upstream cloud security groups or network
  routers permit inbound traffic.
- **Accurate FIPS disclosure.** Official builds use the CMVP-validated Go
  Cryptographic Module v1.0.0 (Certificate #5247) with FIPS 140-3 mode enabled by
  default; validation applies to the module under its Security Policy, not as an
  independent certification of Vulnfrog itself.
- **Honest scope wording.** "Internet" or "Internet-exposed" wording is used only
  for verified `public_host_ip` scope; all other scopes use conservative
  `External/Network` qualification.
- **Documentation parity.** Public claims in README and docs match shipped
  behavior, tests must keep docs link and split checks green, and release
  documentation is updated with the release.

Related references: [SECURITY_AUDIT.md](SECURITY_AUDIT.md),
[OPERATIONS.md](OPERATIONS.md), and
[DETECTION_AND_COMPLIANCE.md](DETECTION_AND_COMPLIANCE.md).
