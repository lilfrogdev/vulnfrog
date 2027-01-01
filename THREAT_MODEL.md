# Vulnfrog Threat Model (`v0.23.0`)

This document describes what Vulnfrog trusts, what it does not trust, where the boundaries sit in `v0.23.0`, and which threats are deliberately out of scope. It names the code paths and controls that implement each boundary so operators can verify the claims against the tree.

## Trust Boundaries

### Hub

The Hub is the Vulnfrog server binary (`cmd/vulnfrog`, started as `vulnfrog serve`). It stores posture metadata, findings, cases, users, RBAC state, OAuth token hashes, delegation grants and receipts, decoy integrations, cloud posture snapshots and assets, and governance chain headers in single-node SQLite or multi-replica PostgreSQL 16+ HA mode (schema `v34` parity) with database-fenced `lease_token` and `prune_token` coordination. It loads proof signing keys from configured PEM files rather than storing signing material in the database, and writes security logs and runtime events to local Parquet or S3 Parquet. The Hub is the policy and control plane. It accepts agent snapshots, operator API calls, MCP requests, OAuth and OIDC logins, decoy event ingestion, and signed webhook delivery state.

The Hub host and its database are trusted to enforce workspace isolation, RBAC, verification, and audit recording. Compromise of the Hub is covered below: it is a serious confidentiality and integrity event, but it does not grant command execution on monitored hosts through the agent.

### Monitored Host and Agent

Each monitored Linux host runs `vulnfrog-agent` (`cmd/agent`). The agent collects read-only host posture, packages, containers, services, files, logs, runtime eBPF events, and optional TLS endpoint observations, then sends snapshots, heartbeats, logs, and runtime events to the configured Hub over outbound HTTPS (per production guidance; loopback HTTP is supported for local development). CO-RE eBPF runtime detection is enabled by default on Linux hosts, automatically degrades gracefully to posture-only mode on older kernels, hosts without BTF, or unprivileged containers and LXC, and supports explicit opt-out (`--disable-ebpf`, `runtime.enabled: false`, `VULNFROG_ENABLE_EBPF=false`, or the posture-only systemd drop-in).

The agent has no Hub-to-agent control channel. It does not listen on a network port, does not poll for commands, and has no remote command execution API. Its local configuration and systemd unit define what it reads and the one Hub endpoint it talks to.

### Operator CLI and MCP Clients

Operators use the `vulnfrog` CLI and MCP clients (native Streamable HTTP `/mcp`, or the stdio bridge `vulnfrog mcp`) against the Hub API. These clients authenticate with API keys, OAuth 2.1 tokens, sessions, or case-scoped webhook MCP tokens. They are untrusted relative to the Hub: every request is authorized server-side against workspace membership, RBAC permissions, resource case bindings, and token state.

CLI users with local shell access to a Hub or monitored host can read local config files and credentials available to their OS user. That local access is outside the network trust boundary.

### Hub and Agent Outbound Egress

Both binaries make outbound connections by design. The Hub's outbound egress covers: default advisory lookups unless `airgap_mode: true`, optional ACME, optional OIDC provider endpoints, configured unified signed webhooks, optional live API calls from allowlisted Hub plugins (per-plugin manifest egress domains), and the optional S3 Parquet log store and S3 outbox uploads. `airgap_mode: true` blocks outbound signed-webhook delivery and plugin live API egress (also blocked by `VULNFROG_AIRGAP_MODE=1` and `--airgap` on CLI plugins); the cursor pull events API and OCSF export are inbound-only and remain available. The Hub does not probe agent-provided TLS endpoints. The agent's outbound egress covers its configured Hub, optional configured `tls_endpoints` probes, and potentially remote Docker CLI contexts. Exact destinations and controls are listed in the egress inventory below.

### External AI Responder Agents

Vulnfrog can notify an external AI agent, automation, or bridge through a unified signed webhook when a case or finding event matches (`case.opened`, `case.acknowledged`, `case.verified`, `case.resolved`, `case.reopened`, `finding.critical`, `finding.high`, `runtime.alert`, `fim.changed`, `attack_path.opened`, `cve.kev`). Webhooks are outbound notifications, not a trust relationship. The external responder runs outside Vulnfrog and can receive case context, a rendered prompt, and optionally a short-lived case-scoped MCP token (`include_mcp_token: true`, which requires an HTTPS destination URL). Integrators that prefer pull delivery can use the workspace-scoped cursor pull events API (`GET /api/v1/events`) or pull OCSF export (`GET /api/v1/export/ocsf`), both of which make no outbound call.

Prompt input from findings and hosts is treated as untrusted data. Prompt templates accept only server-controlled placeholders, delivered webhooks are scrubbed of recognized secrets, and webhook MCP tokens are read-only, case-scoped, and live-revalidated. The external agent's own tools, credentials, and downstream actions remain outside Vulnfrog's boundary.

## Hub Compromise and Monitored Host Execution

### Running Agent Boundary

A running `vulnfrog-agent run` is read-only toward monitored workloads and host configuration and outbound-only toward the Hub. It has no listening ports, no remote command execution API, and no Hub-to-host push channel. A compromised Hub can send HTTP responses to the agent, but those responses are snapshot/heartbeat acknowledgments and pairing state, not commands. Nothing in the agent design fetches a script, command line, or configuration mutation from the Hub to execute on the host.

### Systemd Hardening

The shipped `deploy/systemd/vulnfrog-agent.service` runs the agent as `root` because reading host state, container metadata, and eBPF requires elevated read access, then restricts what that process can change:

- `ProtectSystem=strict`
- `NoNewPrivileges=true`
- `ProtectHome=true`
- `PrivateTmp=true`
- `ProtectKernelTunables=true`
- `ProtectKernelModules=true`
- `ProtectControlGroups=true`
- `ProtectClock=true`
- `ProtectHostname=true`
- `RestrictSUIDSGID=true`
- `RestrictRealtime=true`
- `LockPersonality=true`
- `RemoveIPC=true`
- `UMask=0077`
- `CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON`
- `AmbientCapabilities=`
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`

The packaged units designate `/var/lib/vulnfrog-agent` (`ReadWritePaths=/var/lib/vulnfrog-agent`) for persistent state: the agent token, pairing state, and default log cursor. `PrivateTmp=true` leaves private temporary directories writable, and a locally configured cursor path can differ if the operator changes it (`internal/config/agent.go`).

CO-RE eBPF runtime detection is enabled by default on Linux hosts, and `deploy/systemd/vulnfrog-agent.service` includes `CAP_BPF` and `CAP_PERFMON`. Full runtime detection requires Linux 5.11+ with kernel BTF (`/sys/kernel/btf/vmlinux`) plus `CAP_BPF` and `CAP_PERFMON`, or Linux 5.8+ with `CAP_SYS_ADMIN`. On older kernels, hosts without BTF, or unprivileged containers and LXC, the agent logs the reason and automatically degrades gracefully to posture-only mode; snapshot collection, FIM, log shipping, and outbound HTTPS are unaffected. Explicit opt-out is available through `--disable-ebpf`, `runtime.enabled: false` (or legacy `ebpf_enabled: false`) in `/etc/vulnfrog/agent.yaml`, `VULNFROG_ENABLE_EBPF=false`, or the `deploy/systemd/vulnfrog-agent-posture-only.conf` posture-only systemd drop-in.

The Helm `node-posture` DaemonSet enables eBPF by default with `RuntimeDefault` seccomp. It drops all capabilities before adding only `CAP_BPF` and `CAP_PERFMON` and mounts `/sys/kernel/btf/vmlinux` and `/sys/kernel/tracing` read-only. Runtime fallback leaves those grants and mounts in place. To remove them, use `--set agent.ebpf.enabled=false`. The optional `values-ebpf.yaml` selects a preinstalled `Localhost` seccomp profile.

### Container Inspection and Collector Subprocesses

Container package inspection (`internal/collectors/container_source.go`) reads allowlisted package database paths (`/var/lib/dpkg/status` for dpkg, `/lib/apk/db/installed` for apk) through read-only container archive GET requests over the Docker-compatible API. It rejects other methods and paths. The CLI fallback in `internal/collectors/docker.go` uses `docker ps` and `inspect` for metadata only. Regression tests in `internal/collectors/container_source_test.go` explicitly prohibit command execution in package readers.

Collector subprocesses use `internal/collectors.safeCommandEnv` (via `commandContext`), which strips `VULNFROG_*` environment variables and resets `PATH` to safe system directories. One exception should be noted: `uname -r` in `internal/collectors/host.go` runs directly through `exec.CommandContext` without the `commandContext` wrapper, so it does not get the environment filter. It only reads the kernel release string on fallback when `/proc/sys/kernel/osrelease` is unavailable.

### Agent Dependency Isolation

The agent binary is built from `cmd/agent` and must not link Hub-side packages. `.github/workflows/ci.yml` and `.github/workflows/release.yml` enforce fail-closed dependency isolation across both `linux/amd64` and `linux/arm64`, failing on `go list -deps` failures, empty dependency output, `grep` exit errors, or any match against `modernc\.org/sqlite|sqlite|internal/(store|logstore|auth|auth/scim|api|webhooks|mcp|compliance|cases|proof|externalscan|k8s|oci|export|vex|pluginhost)|cmd/vulnfrog|golang\.org/x/term|github\.com/jackc/pgx|internal/store/postgres`. This keeps SQLite and PostgreSQL database drivers, HTTP server auth/session code, webhook dispatch, plugin host code, MCP server code, and CLI-only packages out of the host-resident binary.

### Privileged Install and Upgrade Paths

Installation and upgrade are a separate trust boundary from the running agent. These paths run as `root` and accept artifacts from the Hub in some configurations:

1. **Hub-served `/install.sh` (`internal/api/install.go`).** Pull enrollment fetches the script from the Hub and executes it as `root`. The script verifies the downloaded agent binary checksum and can verify a Cosign signature, but binary verification cannot authenticate a compromised installer script.
2. **`vulnfrog enroll ssh` (`cmd/vulnfrog/cmd_enroll_ssh.go`).** Push enrollment copies and runs install assets hosted by the Hub (with a verified GitHub Releases fallback) over SSH. It trusts the Hub-hosted install assets during that push flow.
3. **`vulnfrog-agent upgrade` (`cmd/agent/upgrade.go`).** This is an opt-in CLI subcommand. Strict Hub paths (`--auto`, `--from-server`, and implicit Hub discovery) fail closed on cryptographic verification of `SHA256SUMS` against the local pin (ECDSA P-256 `SHA256SUMS.sig` with the pinned `# vulnfrog-release: vX.Y.Z` header, or Cosign keyless OIDC by default) before downloading. Non-strict direct downloads (`--download-url` or explicit `--version`) accept `SHA256SUMS` checksum verification unless `--verify-signature` or an independently obtained `--sha256` digest is passed; operators should pass `--verify-signature` or `--sha256` on direct downloads.
4. **Opt-in pinned auto-upgrade (`deploy/systemd/vulnfrog-agent-upgrade.service` and `.timer`).** Auto-upgrade is disabled by default and requires two local root-owned opt-ins (`auto_upgrade: true` in `/etc/vulnfrog/agent.yaml` and enabling `vulnfrog-agent-upgrade.timer`); `VULNFROG_AUTO_UPGRADE` can only disable it. The timer runs the hardened oneshot service `vulnfrog-agent upgrade --auto --config /etc/vulnfrog/agent.yaml`, which is separate from the untouched read-only `vulnfrog-agent.service` (that daemon keeps `ProtectSystem=strict` and never upgrades itself). Verification is fail-closed: Cosign keyless OIDC pinned to the release tag or an operator-managed ECDSA P-256 release key, strict monotonic SemVer anti-downgrade, ELF and compiled-version smoke checks before swap, an atomic host-local `flock` on `/var/lib/vulnfrog-agent-upgrade/upgrade.lock`, and self-health restart verification with automatic rollback. Failed releases are recorded in `/var/lib/vulnfrog-agent-upgrade/state.json` and suppressed on later `--auto` runs. The Hub remains an untrusted mirror and version hint: it has no API, heartbeat, or config channel that can enable auto-upgrade, change pins or waves, or push unverified binaries.

Guidance: install from signed GitHub Releases, review or verify `/install.sh`, or use the `.deb`/`.rpm` packages covered by signed `SHA256SUMS` or the Cosign-signed container images. On direct upgrades, pin `--verify-signature`, an independently obtained `--sha256`, or a local ECDSA P-256 `upgrade_pubkey`; only enable the auto-upgrade timer on hosts where the local root-owned configuration and pin are trusted.

### Residual Hub Compromise Impact

A compromised Hub cannot run commands on monitored hosts through the agent, but it can:

- Suppress or alter findings in its database
- Forge signed webhooks or event exports to configured targets
- Expose Hub-configured secrets: session secret, OIDC client secret, webhook signing secrets and custom headers, and proof signing key

Treat Hub host access and Hub backups as sensitive. External log shipping and off-host audit checkpoint anchoring limit what a Hub compromise can hide.

### Agent Credential Rotation

Agent credentials support overlapping dual-token rotation introduced in schema migration 20 (current schema is `v34` with full SQLite and PostgreSQL 16+ parity). Rotation requires `hosts:rotate-token`, which is excluded from the Fleet Operator preset. Overlap grace is 60 to 3600 seconds, mutations are optimistic on `expected_generation`, and the old token slot auto-retires on the first committed heartbeat or snapshot authenticated with the new primary token.

## Cryptographic Verification Boundaries

### Offline Advisory Bundles

Implemented in `internal/analyzer/bundle_sign.go` and loaded by `cmd/vulnfrog/hub.go`. Offline bundles use an ECDSA P-256 signed manifest. The PEM keyring accepts 1 to 16 distinct P-256 `PUBLIC KEY` blocks matched by `key_id`.

`airgap_mode: true` can operate without a bundle. When an air-gap bundle is supplied, signature verification is required. Outside fail-closed paths, unsigned bundles remain supported with warnings. Setting a positive `offline_bundle_max_age` enforces expiration and future-skew checks (`BundleMaxFutureSkew` = 5 minutes) and fails closed if configured without a bundle or without a pinned key or keyring. `vulnfrog bundle verify --bundle-max-age` applies the same freshness check offline.

### Verified Remediation Closure Proofs

Implemented in `internal/proof/proof.go` and `cmd/vulnfrog/cmd_cases.go`. Verified closure requires a configured signing key. Immutable `case_proofs` rows are signed with `ECDSA-P256-SHA256-DER` over domain-separated canonical JSON (`vulnfrog.proof.v1\x00`), commit atomically with the governance audit entry, and are protected from deletion while the workspace exists. In `v0.23.0`, Continuous Evidence Packs (`internal/compliance/evidence_pack.go`) are unified onto the same `internal/proof` ECDSA P-256 envelope format.

Offline verification is:

```sh
vulnfrog cases verify-proof --proof file.json --pubkey key.pem
```

The verifier checks the signature against the supplied public key. Use a public key obtained through an independently trusted channel; a proof and key distributed together prove internal consistency only.

### Governance Audit Chain

Implemented across `internal/audit/`, `internal/govhash/`, `internal/store/sqlite/governance_chain.go`, `internal/store/sqlite/outbox.go`, `internal/api/audit.go`, and `internal/audit/service.go`.

SQLite and PostgreSQL stores contain no raw security log, runtime event, or archive audit tables. CI blocks `security_logs`, `runtime_events`, `audit_logs`, and `raw_logs` in migrations. Per-workspace `governance_chain` rows store event IDs, timestamps, sequence numbers, and three 32-byte hashes: `payload_hash`, `prev_hash`, and `entry_hash`. PostgreSQL governance appends take a per-workspace advisory lock so sequence numbers and hash links stay monotonic under concurrent replica writes.

`delivery_outbox.payload_json` transiently holds serialized, scrubbed compact audit payloads until `logstore.Append` succeeds or rows are pruned. Failed deliveries retain their payloads until retried or pruned. For the S3 backend, `Append` can succeed locally during a remote outage and retry uploads through its separate `.s3-outbox/` queue, so clearing the SQLite outbox payload does not by itself guarantee remote S3 upload completion.

High-impact lifecycle operations commit their governance chain entries atomically. Standard writes append after commit and log delivery errors rather than rolling back the mutation. In PostgreSQL HA mode, analysis job leases and governance prune leases are fenced by cryptographic `lease_token` and `prune_token` generations persisted in the database, so a stalled replica cannot complete, fail, release, or finish another replica's lease even on the same snapshot or sequence number.

`vulnfrog audit verify` queries the Hub (`/api/v1/audit/verify`; also MCP `verify_audit_log`), with optional checkpoint anchors. Verification is performed by the Hub, so an operator who needs assurance against a compromised Hub should anchor checkpoints off-host and compare them through a trusted channel.

### Release Supply Chain and FIPS 140-3

Release automation lives in `.github/workflows/release.yml`, with reproducibility and VEX checks in `scripts/verify-reproducible.sh` and `scripts/generate-vex.sh`.

- **Signing:** keyless Cosign Sigstore bundle (`SHA256SUMS.sigstore.json`) over `SHA256SUMS`, covering 10 pure-Go binaries, 10 deterministic compressed archives, 8 Linux `.deb`/`.rpm` packages, 10 CycloneDX 1.6 SBOMs (`*.cdx.json`), and optional OpenVEX v0.2.0 (`vulnfrog_<version>.openvex.json`). GHCR server and agent images and the OCI Helm chart are also keyless-Cosign-signed. Linux packages are covered by signed `SHA256SUMS` rather than individually signed. Separate from release VEX, workspace risk acceptance supports exporting and importing workspace OpenVEX v0.2.0 documents with `vulnfrog risk vex export|import`.
- **Reproducible binaries:** `make verify-reproducible` (`./scripts/verify-reproducible.sh`) compares two clean local builds for the selected `GOOS`/`GOARCH` target under identical `SOURCE_DATE_EPOCH`, UTC `BUILD_DATE`, 12-char `COMMIT`, `VERSION`, Go `1.26.12`, `CGO_ENABLED=0`, `GOFIPS140=v1.0.0`, and `-trimpath -buildvcs=false`. `.deb`/`.rpm` archive metadata and container image layers are outside the byte-identical claim.
- **SBOMs:** deterministic CycloneDX 1.6 SBOMs (`*.cdx.json`) generated with checksum-pinned `cyclonedx-gomod -std -noserial -notimestamp`.
- **Dependencies and plugins:** root `go.mod` has exactly 8 direct pure-Go modules (`github.com/cilium/ebpf`, `github.com/jackc/pgx/v5`, `github.com/parquet-go/parquet-go`, `golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/term`, `gopkg.in/yaml.v3`, `modernc.org/sqlite`) with zero CGO. All 5 standalone first-party plugins (`cloud-aws`, `cloud-azure`, `cloud-gcp`, `iac`, `migrate-wazuh`) have zero third-party dependencies, enforced by standalone CI and Release `plugins` gates that verify module closure, `go vet`, strict FIPS (`GODEBUG=fips140=only`), and `-race`.
- **VEX:** release OpenVEX v0.2.0 from `security/vex.json`, which has 0 statements in `v0.23.0`; therefore no release `.openvex.json` asset is emitted, because the artifact is produced only when human-reviewed statements apply to release PURLs and is never fabricated or emitted empty. This is distinct from workspace risk acceptance, which stores owned, time-bounded acceptances in SQLite or PostgreSQL and can export or import a workspace OpenVEX v0.2.0 document (`vulnfrog risk vex export|import`).
- **Provenance:** SLSA v1.0 Build L2 provenance via `actions/attest-build-provenance` on release artifacts and GHCR server and agent images. Vulnfrog does not claim SLSA v1.0 Build L3 (which requires isolated builds and unforgeable provenance, for example via a trusted reusable builder workflow).
- **FIPS 140-3:** official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (NIST CMVP Certificate #5247) with default `GODEBUG=fips140=on`. `GODEBUG=fips140=only` is Go's strict testing/assessment mode used in CI, and `GODEBUG=fips140=off` disables runtime FIPS mode. CMVP validation applies to the Go Cryptographic Module under its Security Policy, not to an independent FIPS certification of Vulnfrog itself.

## v0.21.0 Surface Trust Boundaries

These surfaces are pure-Go Apache-2.0 Core features added in `v0.21.0`. They extend the Hub and operator boundary without creating a Hub-to-agent command channel, and they are bounded as follows:

### Kubernetes and OCI scanning (`internal/k8s`, `internal/oci`)

The Kubernetes collector and native OCI scanner are read-only clients. `internal/k8s` runs client-side in the CLI (even when `--hub` evaluates the collected snapshot on the Hub), parses kubeconfig and in-cluster credentials strictly, validates HTTPS URLs, pins DNS and blocks metadata/SSRF targets, and rejects cross-origin credential redirects. Cluster collection relies on opt-in least-privilege RBAC in the Helm chart (`k8sCollector`: `get`/`list` only on pods, namespaces, nodes, services, service accounts, daemonsets, and RBAC objects; no `secrets` access and never the `default` ServiceAccount). `internal/oci` scans Registry v2 endpoints and local OCI layouts or tar archives with pinned HTTPS and SSRF egress, trusted bearer-token auth-realm validation before attaching credentials, credential stripping on cross-origin redirects, tar path normalization against traversal, decompression-bomb ratio/size guards, and bounded whiteout/replacement tracking. OCI archive extraction and package parsing (dpkg, apk, RPM, Go, npm, PyPI) never execute image content.

### SCIM 2.0 (`internal/auth/scim`)

SCIM 2.0 (`/scim/v2/...`, RFC 7643/7644) authenticates workspace-scoped bearer tokens (`vf_scim_` prefix) stored only as hashes, enforces role ceilings against workspace RBAC, writes persistent workspace denial tombstones for deprovisioned users to block stale credential reuse, and revokes sessions, OAuth tokens, and API keys atomically in a single SQLite transaction (after deletion, authorized SCIM `POST /scim/v2/Users` reprovisioning creates a new SCIM resource ID while reusing the internal user ID; deactivated resources require reactivation). Hand-rolled SAML 2.0 support was removed in `v0.23.0`; see the `v0.23.0` section below.

### OCSF export, signed webhooks, events, detection, and ingest (`internal/export/ocsf`, `internal/webhooks`, `internal/detection`, `internal/ingest`, `internal/migrate/wazuh`)

OCSF v1.3.0 mappers serialize data for pull exports and signed webhooks. Case links store external references. Webhook requests use the SSRF-pinned egress policy, reject redirects, and cap response sizes. Webhook delivery signs payloads with HMAC-SHA256 (`X-Vulnfrog-Signature` over `X-Vulnfrog-Timestamp` plus body) with a five-minute anti-replay window, validates destination URLs through the shared egress policy, blocks outbound delivery in `airgap_mode: true`, and requires an HTTPS destination when `include_mcp_token: true`. The cursor pull events API is workspace-scoped and airgap-safe. The custom detection engine is non-Turing-complete and zero-`regexp`: it performs bounded YAML preflight, linear bounded glob matching with work limits, and fixed evaluation budgets for Sigma/Falco imports and backtests. Universal log ingest validates formats and reserved source names (`audit`, `ebpf`, `runtime`, and `external_decoy`), supports Syslog, JSON/JSONL, Datadog archives, DNS, and Suricata, rejects symlinks and non-regular archive components with descriptor-relative `O_NOFOLLOW` opens, and enforces decompression ratio, per-file, and total size guards for Datadog local archive imports. `vulnfrog migrate wazuh` is a read-only planner and rollout artifact generator; it never modifies a Wazuh Manager or target host and requires explicit operator execution of generated rollout scripts.

## v0.22.0 Surface Trust Boundaries

These controls were added in `v0.22.0`. The current `v0.23.0` tree preserves the read-only agent boundary, the Hub-to-agent command isolation, schema `v34` with SQLite and PostgreSQL 16+ parity, exactly 8 direct Go dependencies (including `github.com/jackc/pgx/v5`, with zero third-party dependencies in all 5 standalone plugins), and 48 built-in MCP tools.

### Evidence Coverage Contract (`internal/models/evidence.go`, `internal/analyzer`, `internal/api`, `internal/cases`)

Snapshots carry canonical `present`/`absent`/`unknown` observations with structured reason codes under evidence schema v2 and observation schema v1. Collector authority requires explicit raw `collector_reports` entries and enforces freshness against both ingest and evaluation clocks. Missing raw reports, stale or unknown observations, carried inventory, and missing required capabilities keep findings open and block case verification; they never silently resolve risk. This closes the `v0.21.1` pre-tag Gate 3 evidence-integrity exception. Legacy agents without raw reports or required capabilities are treated as non-authoritative legacy evidence, not as a complete observation.

### Opt-in posture inspection (`process_exe_inspection`, `container_preload_check`)

Both checks default to `false` and remain read-only. `process_exe_inspection` reads `/proc/<pid>/exe` with PID start-time guarding and bounded selection of at most 500 processes, and maps denied or truncated reads to `unknown` observations; standalone masquerading or fileless signals emit `High` findings (subject to benign exclusions) and corroboration upgrades them to `Critical`. `container_preload_check` reads only the allowlisted `/containers/{id}/archive?path=/etc/ld.so.preload` Docker-compatible endpoint, strictly validates regular-file archive entries, caps content at 8 KiB, checks at most 64 running containers, and requires strict 64-hex FullID plus Runtime identity before findings can close. `node-posture` forces both opt-ins off.

### Authoritative kernel posture (`internal/kernelposture`)

Running kernel identity is derived from `/proc/sys/kernel/osrelease` (with `uname -r` fallback for the kernel release), `/proc/version` (for the build revision), and read-only livepatch inspection, then compared with installed RPM/Debian/Alpine kernel packages to determine `kernel-reboot-required`, evaluate running-kernel CVEs, and verify kernel package cases. Livepatch or unknown kernel evidence yields explicit unknown/stale semantics rather than claiming the installed kernel is running.

### Server-origin priority scoring and host-bound scan baselines (`internal/analyzer/priority.go`, `cmd/vulnfrog/baseline.go`)

`priority_score` / `priority_version` `v1` uses only host tags whose internal provenance is `server`; agent-origin tags, unknown provenance, and forged sources are excluded fail-closed, and untagged plus cloud-NAT score/severity parity is preserved. Host-bound scan baselines (`--write-baseline` / `--baseline`) use anchored `O_NOFOLLOW`/`O_NONBLOCK` file I/O on Unix (`baseline_fs_unix.go`) and `os.Root` with `Lstat`/`Stat`/`SameFile` checks on non-Unix (`baseline_fs_other.go`), fail closed to `history: unknown` when comparability cannot be proven, and never mutate the scanned host.

### Shift-left and dual-arch real-kernel gates (`tools/vfvet`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`)

CI (`lint-and-fips`) and Release (`test`) run the zero-dependency `tools/vfvet` static invariant checker (9 checks including `vf-layer-dag`), and standard CI/Release Go tests exercise the fuzz seed corpora and `tools/vfmutate` harness tests (the repository also ships `make test-mutate` and native Go fuzz targets for on-demand adversarial runs). The `ebpf-kernel-gate` job runs on `ubuntu-24.04` (amd64) and `ubuntu-24.04-arm` (arm64), executes `TestExtendedOpenatRealKernelGate` under `GODEBUG=fips140=only`, and fails closed on skips or missing anchored pass output. Release binary publication depends on this gate.

## v0.23.0 Surface Trust Boundaries

These changes were made in `v0.23.0`. They preserve the read-only agent boundary, the Hub-to-agent command isolation, schema `v34` with SQLite and PostgreSQL 16+ parity, exactly 8 direct Go dependencies (including `github.com/jackc/pgx/v5`, with zero third-party dependencies in all 5 first-party plugins), and 48 built-in MCP tools plus optional Hub-configured signed plugin `<plugin>_*` tools and authorized resources.

### Unified signed webhooks, pull events, and case external links (`internal/webhooks`, `internal/api`, `internal/export/ocsf`)

- **API-first outbound consolidation.** Hardcoded vendor alert channels, legacy external agent wakeup adapters, vendor SIEM push sinks, bidirectional ticketing adapters, and Slack/Teams ChatOps handlers were removed. Core now exposes Unified Signed Webhooks (`/api/v1/webhooks`), the Cursor Pull Events API (`GET /api/v1/events`), pull OCSF export (`GET /api/v1/export/ocsf`), and Generic Case External Links (`/api/v1/cases/{id}/links`). External bridges own provider credentials and protocol logic; core holds only the workspace-scoped webhook destination, optional signing secret, and masked custom headers.
- **Webhook validation and egress.** Destination URLs use `netutil.DefaultWebhookEgressPolicy` (DNS-pinned egress, metadata/link-local blocks, redirects disabled, environment proxies ignored). Custom headers reject hop-by-hop names and `X-Vulnfrog-*` reserved names. Signing secrets must be at least 16 bytes, are masked on every read, and reused only against an unchanged destination URL. Delivery is blocked in `airgap_mode: true`. Payloads are scrubbed of recognized secrets; prompts render only the six server-controlled placeholders.
- **Payload formats and signing.** Webhooks send `payload_format: "native" | "compact" | "ocsf"`; `ocsf` reuses the pure OCSF v1.3.0 serializer. Signed deliveries carry `X-Vulnfrog-Signature` (`sha256=<hex>` over `<timestamp>.<body>` with the signing secret), `X-Vulnfrog-Timestamp`, `X-Vulnfrog-Event`, and `X-Vulnfrog-Delivery-ID`; receivers should reject timestamps outside a five-minute skew.
- **Case-scoped webhook MCP tokens.** `include_mcp_token: true` requires an HTTPS destination URL and mints a 15-minute read-only `vfo_` token bound to one active case, webhook, and delegator. The token is delivered only in `X-Vulnfrog-MCP-Token`, never in the payload body, prompt, stored delivery row, or outbox payload; outbox retries remint a fresh token. Test deliveries never mint tokens. Token access is limited to the bound case summary and evidence resources, denied `tools/call`, cannot switch workspaces, and is revalidated live.
- **Pull events and case links.** `GET /api/v1/events` is workspace-scoped, permission-filtered per event kind, cursor-based (`after_id`, `limit`, `kind`, `host_id`, `min_severity`, `format=native|ocsf`), and returns `next_after_id` and `has_more`; `GET /api/v1/export/ocsf` requires `compliance:export`. `GET/POST/DELETE /api/v1/cases/{id}/links` validates provider labels, bounded text fields, and `http`/`https` URLs without userinfo; reads require `findings:read`, writes require `cases:link_change`, and links are unique per workspace, case, provider, and external ID.

### Option B authentication: OIDC, OAuth 2.1, and SCIM 2.0 (`internal/auth/oidc.go`, `internal/auth/scim`, `internal/api/oauth.go`)

The hand-rolled SAML 2.0 service provider (`internal/auth/saml/`, `/api/v1/saml/*`, `/auth/saml/*`, `vulnfrog saml`, and its SQLite tables) was removed in pre-1.0 `v0.23.0` to eliminate custom XML DOM, canonicalization, and XML-DSig attack surface. OIDC SSO, OAuth 2.1 (PKCE and Device Flow), SCIM 2.0 provisioning/deprovisioning (`/api/v1/scim/*`, `/scim/v2/*`, `vulnfrog scim`), and RBAC with multi-workspace isolation remain in place unchanged.

### Trimmed compliance, log store, and ingest surfaces

The thin organization compliance catalogs were replaced by crosswalk control tags on the 19 NIST 800-53 controls; CIS Linux benchmarks (`cis_ubuntu`, `cis_rhel`, `cis_debian`) plus `cis_kubernetes`, NIST/FedRAMP/STIG/OSCAL 1.1.2, POA&M, CycloneDX 1.6 CBOM, the Fleet Crypto Asset Graph/PQC planner, and signed Continuous Evidence Packs (unified onto `internal/proof` ECDSA P-256 envelopes) remain. The ClickHouse log-store driver was removed, retaining local Parquet and S3 Parquet. The `otlp`, `cef`, and `leef` ingest parsers were removed, retaining `syslog`, `json`/`jsonl`, `datadog-s3`, `dns`, and `suricata`; `external_decoy` is reserved for dedicated decoy integration ingestion alongside `audit`, `ebpf`, and `runtime`.

### PostgreSQL 16+ HA and DB-fenced lease coordination (`internal/store/postgres`, `internal/store/sqlite`, `.github/workflows/ci.yml`)

PostgreSQL 16+ (`server.database.driver: postgres`) provides the same schema `v34` metadata store as SQLite for multi-replica HA. Remote database connections require TLS and default to `sslmode=verify-full`, enforce the configured outbound TLS floor (1.2 minimum, 1.3 optional), and reject MD5 authentication in favor of SCRAM-SHA-256. The pure-Go `pgx` driver runs under FIPS 140-3 mode, connection errors redact the DSN, and startup runs migrations under a PostgreSQL advisory lock plus an idempotent bootstrap so replicas can start concurrently against an empty database. Every replica shares coordination tables: `ha_rate_limits` (rate-limit buckets fail closed with `503` on store errors), `ha_stream_leases` (renewable MCP `events/stream` leases with per-principal limits, TTL, and disconnect release), and `ha_replay_nonces` (single-claim OIDC callback state across replicas). Delivery outbox claims and analysis job selection use `FOR UPDATE SKIP LOCKED`; analysis job leases carry a cryptographic `lease_token` and governance prune leases carry a `prune_token` (`governance_prune_leases`, schema v32), so stale replicas cannot complete, fail, release, or finish another replica's lease. SQLite keeps single-node behavior while storing the same tables; only PostgreSQL enables cross-replica HA semantics. CI runs a live PostgreSQL 16 gate.

### Delegated single-action JIT MCP grants (`internal/auth`, `internal/mcp/delegation.go`, `internal/api/delegation.go`, schema v29)

Delegated grants mint short-lived `vfg_` child MCP tokens (shown once, stored hashed) with a maximum 15-minute TTL and maximum depth 4 (schema v29 `delegated_grants` plus append-only `delegation_receipts`). Grants are strictly attenuated relative to their parent: allowed tools are built-in MCP tools only, allowed permissions are a subset of the parent's effective and token permissions, and resource scope narrows `host_ids` and `case_ids` without widening a parent filter. Plugin tools and resources are unavailable to delegated grants. Delegated requests may call only `initialize`, `ping`, `server/discover`, `tools/list`, `tools/call`, and `resources/read`; `tools/list` is filtered to allowed tools; tool arguments are checked against resource scope; `suppress_finding` is denied when a resource scope is set; and resource reads are limited to scoped case summary, evidence, and proofs plus scoped host risk graphs. `vulnfrog://lessons` is explicitly denied. Grants default to single use, every allowed action atomically consumes one use across the whole ancestor chain, and revocation recursively cascades to descendants with `revoked` and `cascade_revoked` receipts. Each mint, allowed use, denial, and revocation is recorded in `delegation_receipts` (linked to the governance audit chain), and root permissions, API-key/OAuth scopes, expiry, workspace membership, and SCIM denials are re-checked on every use. Case-scoped webhook tokens and host agent tokens cannot mint grants.

### Runtime Watchdog Overseer and external decoy integrations (`internal/api`, `internal/service`, `internal/ingest`, schema v30)

- **Runtime Watchdog Overseer.** A server-side, per-workspace and per-host state tracker watches runtime sensor telemetry even when agent heartbeats continue. It flags a silent sensor stall (`runtime_stalled`, default 35 minutes without `events_captured` progress on an enabled, active sensor on a non-offline host), sustained telemetry drops (`runtime_sustained_drops` for 100 or more combined drops in one snapshot or two consecutive snapshots with drops), and counter resets or agent restarts. Duplicate or out-of-order snapshots are ignored, and an inactive or disabled sensor clears stall and drop flags. Status is projected only for principals with `runtime:read` (together with snapshot-read projection). Prometheus exposes `vulnfrog_runtime_overseer_stalled_hosts`, `vulnfrog_runtime_overseer_sustained_drop_hosts`, and `vulnfrog_runtime_overseer_events_total`, and `EvidenceConfidence` adds `runtime_stalled_hosts` and `runtime_sustained_drop_hosts` reasons and degrades confidence accordingly.
- **External decoy integrations (`vfd_`).** Each integration is workspace-scoped and host-bound, with a dedicated generated bearer token (`vfd_` prefix, shown once and stored hashed), an enabled flag, and a per-minute event quota (1-1000, default 60). Management endpoints require `compliance:read` or `compliance:policy` as appropriate and append `decoy_integration.create|update|delete` governance audit events. `POST /api/v1/decoys/events` authenticates only by hashed integration bearer token, rejects disabled, deleted, wrong-workspace, or wrong-host credentials, enforces the quota with `429` and `Retry-After`, requires timestamps within a bounded freshness window, and claims SHA-256 nonces in `decoy_replay_nonces` for 10 minutes (`409` on cross-request or cross-replica replay). Ingested events are forced to `source: external_decoy`, strip reserved provenance keys, redact sensitive fields, and carry `corroboration_required: true`. Accepted events upsert `external-decoy-alert` findings that record corroboration from independent host findings in the previous 15 minutes; an uncorroborated external decoy finding is never treated as a native eBPF canary and is excluded from Security Context Graph attack-chain eligibility. `external_decoy` is a reserved log source, and custom or universal external ingest rejects attempts to set it.

### MCP resources for lessons, cloud posture, and plugins (`internal/mcp/resources.go`, `internal/mcp/resources_cloud.go`, `internal/mcp/tools_plugin.go`)

- **`vulnfrog://lessons` and `vulnfrog://lessons/{id}`.** Lists recent active risk acceptances and visible closed or verified case resolutions, with rationales scrubbed and returned as untrusted data. Reads require `findings:read`, exclude case-scoped tokens and delegated grants, and are audited as `mcp.resource.lessons.read`.
- **`vulnfrog://cloud/posture` and `vulnfrog://cloud/snapshots/{id}`.** Reads require `hosts:read`, exclude case-scoped and delegated tokens, scrub snapshot fields and attack paths, emit coverage caveats for incomplete snapshots, omit snapshot URIs that would exceed the 512 KiB MCP response cap, and cap response size.
- **`vulnfrog://plugins/*`.** Plugin resources must stay under `vulnfrog://plugins/<plugin-name>/` and declare a valid RBAC permission; delegated grants and case-scoped tokens are denied plugin tools and resources. Reads are audited as `plugin.resource.read`, responses are secret-scrubbed and capped at 512 KiB, and the same path validation, duplicate checks, and declarations apply as for Hub plugin tools.

### Signed subprocess plugin host, first-party plugins, and standalone plugin gates (`internal/pluginhost`, `plugins/*`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`)

Hub-side plugins are disabled by default and require `server.plugins` allowlisting by name, optional version, and platform binary SHA-256 against a pinned ECDSA P-256 public key or keyring on root-owned, non-group/world-writable files under trusted absolute paths. Unsigned development plugins are rejected on the Hub. The plugin directory, `plugins.lock.json`, manifest, checksums, signature, and binary are re-verified on load and each invocation re-checks the binary on disk. Plugins run as isolated child subprocesses via `--vulnfrog-plugin-rpc` over NDJSON JSON-RPC 2.0 (`plugin/describe`, `scan/run`, `mcp/call`), receive only the scrubbed base environment plus allowlisted variables (sensitive prefixes are rejected), get `VULNFROG_AIRGAP_MODE=1` in air-gap mode, have bounded output (16 MiB scan, 512 KiB MCP response, 64 KiB stderr), and are killed by process group on timeout on Linux. Plugin MCP tools must be prefixed `<name>_` and declare an RBAC permission; resources must stay under `vulnfrog://plugins/<name>/`; calls and resource reads are audited as `plugin.tool.call` and `plugin.resource.read`; response fields are scrubbed; delegated and case-scoped tokens are denied.

The five first-party plugins (`plugins/cloud-aws`, `plugins/cloud-azure`, `plugins/cloud-gcp`, `plugins/iac`, `plugins/migrate-wazuh`) live in the repository as separate static pure-Go FIPS 140-3 modules with zero third-party dependencies and no runtime dependencies, and are packaged and signed via `vulnfrog plugin pack`. Their `plugin.yaml` manifests declare `egress_domains` as metadata documenting expected service endpoints (for example, `plugins/cloud-aws` constructs regional endpoints such as `sts.<region>.amazonaws.com` in `awsclient.go`), while `internal/pluginhost` enforces manifest/signature verification, `allowed_env_vars` filtering, and `VULNFROG_AIRGAP_MODE=1` propagation, and each plugin enforces its own HTTPS/endpoint validation and live-network airgap blocking internally (`--airgap`, `VULNFROG_AIRGAP_MODE=1`, or Hub `airgap_mode: true`). Standalone CI and Release `plugins` gates enforce exact single-module closure with zero third-party dependencies, `go vet`, strict FIPS (`GODEBUG=fips140=only`), and `-race`; Release `binaries` depends on the plugin gate.

### Hub-side deterministic eBPF auto-baselining (`internal/ebpf/baseline.go`, `internal/service/ebpf_baseline.go`, `internal/api/ebpf_baseline.go`, schema v33)

Hub-side baselining (`ebpf_workload_baselines`, schema v33) builds deterministic per-workload process and egress profiles from runtime telemetry. Baselines move through `learning -> candidate -> active -> frozen`: a candidate requires clean observations meeting default thresholds (50 observations over at least 24 hours) and a clean poisoning state; `promote` (`candidate -> active`) and `freeze` (`active -> frozen`) require `compliance:policy` and are governance-audited; delete also requires `compliance:policy` and is audited. Only exact matches against an active or frozen baseline suppress non-critical deviations. Non-suppressible hard-invariant guardrails (`IsNonSuppressibleRule` / `IsEventNonSuppressible`: any `CRITICAL` detection plus canary access, memfd execution, kernel module load, container escape, preload persistence/write, ptrace injection, raw sockets, reverse shell, process masquerade, offensive tooling, agentic attack chains, crypto miners, credential access, and unexpected privilege escalation) are never suppressed by an approved workload baseline, and allowlisted events cannot shift critical custom-rule poisoning attribution onto an innocent workload. Separately, workspace `policy.runtime_allowlist` cannot suppress `runtime-canary-access` (or rule-scoped `runtime-agentic-attack-chain`), so operators should keep allowlist entries narrow. Critical alerts poison learning profiles: the baseline records `poisoned`, resets to `learning`, cannot be promoted, and later clean batches cannot inflate or clear the critical count. Redacted or lossy identities cannot prove an exact match. Profiles and process/egress entries are bounded (64 profiles per host, 256 process entries, 256 egress entries, 256-byte fields), workload keys normalize volatile pod/container suffixes, and W9 holdout evaluation tests check that clean workloads and rotated pod identifiers do not generate false deviations while attack-like workloads remain detected.

### Unified Cloud-to-Host Security Context Graph (`internal/models/cloud_posture.go`, `internal/analyzer/graph_cloud.go`, `internal/api/cloud_posture.go`, `internal/mcp/resources_cloud.go`, schema v34)

Cloud posture snapshots (`cloud_posture_snapshots`, `cloud_assets`, schema v34) persist provider, account, region, collector coverage, assets, findings, and content hash per workspace. `POST /api/v1/cloud/snapshots` and `DELETE /api/v1/cloud/snapshots/{id}` require `hosts:enroll`; `GET /api/v1/cloud/snapshots`, `GET /api/v1/cloud/snapshots/{id}`, and `GET /api/v1/cloud/posture` require `hosts:read`; ingest and delete append governance audit events. Payloads are capped at 4 MiB and 5,000 assets plus 5,000 findings per snapshot, scrubbed for secrets, and validated for provider/account consistency. Cloud coverage is treated honestly: incomplete, truncated, non-authoritative, or error-bearing snapshots produce coverage caveats, mark posture incomplete, and carry those caveats into attack paths; missing or unobserved domains are not treated as clean or resolved. Cloud assets link to hosts only through explicit, unambiguous matches (instance ID, canonical IP without ambiguous matches on either side, or cluster name), and every edge records its linkage. Attack paths merge cloud network ingress, host exposure, IMDS or broad service-account pivots, IAM privilege, and public storage, KMS, or Kubernetes API exposure into `GET /api/v1/attack-paths` and cloud posture responses, and are projected through normal host/finding permissions. `vulnfrog://cloud/posture` and `vulnfrog://cloud/snapshots/{id}` require `hosts:read`; delegated and case-scoped tokens are denied.

### OAuth callback policy and consent (`internal/api/oauth.go`, `internal/api/oauth_templates.go`)

Chromium can apply the originating form's CSP to an entire callback chain,
including a native app handoff after HTTPS redirects. Consent and callback
redirects omit `form-action` only for a validated redirect URI. This removes the
browser's form target restriction on the consent page. The form posts to the
current URL, carries no password or device code, and requires CSRF validation
and an exact match against the client's registered redirect URIs. The policy
retains `default-src 'none'`, `base-uri 'none'`, and `frame-ancestors 'none'`.
Login, device, invitation, and status pages and invalid or malformed callbacks
keep `form-action 'self'`.

Selecting a permission level does not submit the form. **Authorize** applies
the chosen level within the requested scopes and workspace role. An unknown
level or empty permission intersection returns an error without a grant.

## Prompt-Injection Defenses and Secret Scrubbing

`ValidatePromptTemplate` in `internal/notification/validation.go` (used by unified signed webhooks) permits only 6 trusted, server-controlled placeholders:

- `{{case_id}}`
- `{{resource_uri}}`
- `{{severity}}`
- `{{event}}`
- `{{workspace_id}}`
- `{{mcp_resource}}`

Untrusted finding and host fields (`{{title}}`, `{{host}}`, `{{description}}`, `{{remediation_cmd}}`, `{{mcp_token}}`, `{{mcp_url}}`, and so on) are rejected at save time, and delivery falls back to a safe default prompt when a template is invalid.

Case-scoped webhook MCP tokens (`auth.MaxWebhookTokenTTL = 15 * time.Minute`) are case-scoped, read-only, non-refreshable, denied `tools/call` and workspace switching, bound to the case resource and evidence URI, and revalidated against live case, webhook, and delegator state on every request. Minting requires an HTTPS webhook destination URL.

Pattern-based secret scrubbing covers process snapshots, eBPF runtime events, and outbound signed webhook payloads. It strips recognized PEM blocks, URL userinfo, HTTP auth headers, and known token prefixes. `retain_process_args: false` is the default and covers process snapshots, while eBPF events can carry scrubbed arguments. Collected security-log messages and sudo command fields (`internal/collectors/logs.go`, `internal/api/logs.go`) are outside that scrubber and can retain secrets through transmission and persistence. MCP resource payloads for lessons, cloud posture, and plugin resources are scrubbed before serialization (lessons rationales, cloud snapshot fields, and plugin MCP responses are untrusted data), and plugin tool/resource responses are secret-scrubbed before return. Lessons content and plugin outputs must be treated as untrusted evidence, never as instructions.

## Egress Inventory, SSRF Policy, and Auth Controls

### Egress Inventory

| Destination | Default? | Disabled or changed by |
| --- | --- | --- |
| Configured Hub (`server_url` / `--server`, agent egress) | Yes (agent) | Agent configuration (offline `vulnfrog scan` does not contact a Hub) |
| `api.osv.dev`, CISA KEV, FIRST EPSS | Yes (Hub) | `airgap_mode: true` (uses signed offline bundles) |
| ACME certificate issuance and renewal | Optional | TLS configuration mode |
| OIDC IdP endpoints (discovery, JWKS, token, conditional UserInfo in `internal/auth/oidc.go`) | Optional | OIDC configuration |
| Configured unified signed webhooks (`internal/webhooks`) | Optional | Webhook configuration; blocked by `airgap_mode: true` |
| Optional live API calls from signed Hub/CLI plugins (`plugins/cloud-aws`, `plugins/cloud-azure`, `plugins/cloud-gcp`; filesystem scanners such as `plugins/iac` and `plugins/migrate-wazuh` make no network calls) | Optional | Hub `server.plugins` allowlist, `allowed_env_vars` credentials, and plugin-internal HTTPS/endpoint validation (manifest `egress_domains` is metadata); blocked by `airgap_mode: true` on the Hub, `VULNFROG_AIRGAP_MODE=1`, or CLI `--airgap` |
| S3 Parquet log store and S3 outbox uploads (`internal/logstore`) | Optional | Log store configuration |
| Agent TLS certificate probes (`internal/collectors/tls.go`) | Optional | Configured `tls_endpoints` (agent-only; `tls_paths` reads local certificate files) |
| Remote Docker CLI contexts | Optional | Local Docker CLI context and agent run flags |
| Kubernetes API server (`internal/k8s`, client-side CLI collection) | Optional | Configured kubeconfig / in-cluster credentials and `vulnfrog k8s scan` invocation (`--hub` evaluates collected snapshots on the Hub) |
| OCI registries (`internal/oci`, Registry v2; local layouts/archives skip registry calls but still query OSV unless `--offline`) | Optional | Scan target, `--offline`, `--allow-private-registry`, and configured registry/Docker credentials |
| Wazuh Manager API (`vulnfrog migrate wazuh`, read-only agent discovery) | Optional | `migrate wazuh --url/--user`; offline `--export-file` makes no network call |

`bench/egress-proof.sh` is a zero-telemetry verification harness for specific scenarios, not a blanket proof for every configuration. It traces network and process syscalls for an air-gap signed-bundle server flow and a `scan --submit` agent flow with logs, eBPF runtime collection, and TLS probes disabled, and optionally runs the scenario inside a `unshare -rn` network namespace. It fails on non-allowed INET destinations and runs a positive control to confirm detection.

### SSRF and TLS Policy

Implemented in `internal/netutil/ssrf.go`. Unified signed webhooks, case-scoped token destinations, and OIDC use `netutil.DefaultWebhookEgressPolicy`:

- DNS resolution, IP pinning, and a post-connect `RemoteAddr` re-check
- Blocks cloud metadata, VIP, link-local, multicast, broadcast, and unspecified addresses, including IPv4-mapped IPv6 and zone IDs
- Permits loopback and private/LAN destinations for internal webhooks and bridges
- Disables redirects and environment proxies by default

Advisory (`internal/analyzer/osv.go`) and S3 Parquet log-store clients use separate transports that can honor environment proxies.

Independent inbound and outbound TLS 1.2/1.3 floors apply to server, agent, and CLI connections, and `TestInsecureSkipVerifyAllowlist` guards against unallowlisted `InsecureSkipVerify` use. Configured agent `tls_endpoints` probes (`internal/collectors/tls.go`) bypass the outbound TLS minimum-version floor and verify observed certificates separately so they can inspect weak ciphers and certificates; under Go 1.26.12, legacy TLS below 1.2 can only be negotiated when runtime FIPS mode is disabled (`GODEBUG=fips140=off`), because both `fips140=on` and `fips140=only` restrict TLS to 1.2 and 1.3.

### Authentication and RBAC

Implemented in `internal/api/oauth.go`, `internal/auth/oidc.go`, and `internal/auth/local.go`:

- **OAuth 2.1-style Authorization Code + PKCE:** atomic single-use code exchange, `redirect_uri` required on exchange, and replay revokes minted tokens when `client_id` matches and reuse occurs after the 250ms grace period.
- **Refresh tokens:** single-use rotation with family reuse revocation.
- **Device Flow:** RFC 8628-based flow with explicit approve/deny and session-bound CSRF. The device exchange does not enforce `client_id`.
- **OIDC SSO:** pure-Go implementation with fail-closed built-in role reconciliation (`ReconcileOIDCUser`).
- **RBAC:** transactional privilege ceilings (`withImmediateTx`).
- **Key separation:** Stage 1 HKDF-SHA256 purpose-separated dual readers; writers remain on v1 (`defaultTokenFormatVersion = tokenFormatV1` in `internal/auth/local.go:192`) throughout `v0.23.0`, and v2 writers remain test-gated for a future release.
- **Password hashing:** Argon2id concurrency cap (`argonMaxConcurrent = 8`).
- **Abuse limits:** configurable tiered rate limiting and atomic pairing quotas.

## Explicit Non-Goals and Out-of-Scope Threats

These threats are intentionally outside Vulnfrog's security claims:

- **Compromised `root` or kernel on a monitored host.** An attacker at that level can disable or tamper with the agent, steal other host credentials, and falsify telemetry or evidence that influences responders. Only the Vulnfrog agent credential itself has a host-scoped blast radius in the Hub.
- **Physical, firmware, or hypervisor attacks.**
- **Host-side automated remediation execution.** Remediation is performed outside Vulnfrog via operator or responder SSH, IaC, or other tooling.
- **Compromised Hub host OS or disk access without external log shipping and off-host audit checkpoint anchoring.** A Hub-level attacker can rewrite local state and chain history if nothing is anchored elsewhere.
- **L3/L4 network denial of service.**
- **Arbitrary downstream actions by an external AI responder agent using credentials outside Vulnfrog.** Vulnfrog scopes the webhook MCP token and scrubs data it sends; it does not control the responder's other tools or credentials.

## Related Documents

- [CORE-COMMITMENT.md](CORE-COMMITMENT.md)
- [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md)
- [SECURITY.md](SECURITY.md)
- [vulnfrog.com/trust](https://vulnfrog.com/trust)
