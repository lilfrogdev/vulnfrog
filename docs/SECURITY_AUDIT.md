# Vulnfrog v0.23.1 Security Audit

**Audit date:** 2026-12-09 baseline; 2026-12-12 v0.15.0 and v0.16.0 deltas; 2026-12-23 v0.20.0 delta; 2026-12-28 v0.21.0 delta; 2026-12-29 v0.21.1 patch delta; 2026-12-30 v0.22.0 delta; 2026-12-31 v0.23.0 delta and v0.23.1 patch delta
**Audited release:** `v0.23.1`
**Security baseline:** `v0.10.0` invariant matrix and counterexample set, carried forward unless the v0.10.2 delta in I6 or the v0.10.3 delta in I7 says otherwise
**Origin baseline:** `v0.9.0`, commit [`850e50c`](https://github.com/lilfrogdev/vulnfrog/commit/850e50c)
**Toolchain:** Go `1.26.12`, `CGO_ENABLED=0`, `GOFIPS140=v1.0.0`
**Scope:** Vulnfrog Server (`cmd/vulnfrog`), Vulnfrog Agent (`cmd/agent`),
REST/MCP/OAuth, OIDC SSO, SCIM 2.0 provisioning, SQLite and PostgreSQL 16+ HA
metadata stores, signed subprocess plugins, unified signed
webhook and case-scoped token egress, collector and log-store boundaries,
custom detection and
universal log ingest, eBPF runtime baselines, cloud posture and Kubernetes/OCI
scanning, OCSF export, cursor pull
events, generic case external links, risk acceptance and OpenVEX, Wazuh
migration planning, opt-in pinned agent auto-upgrade, host-tag governance, CI
gates, and release provenance.

This document records what was verified in the code and test suite, the
counterexamples fixed for v0.10.0, the de-duplication work, the v0.10.2 host-tag,
MCP-prompt, and supply-chain delta, the v0.10.3 pure-Go OIDC SSO delta, the
v0.11.0 Security Context Graph delta, the v0.12.1 security-hardening delta that
resolves Findings 01, 02, 03, 08, 12, and 18, and the v0.13.0 evidence-integrity
delta that resolves Findings 04, 05, 06, 07, 11, and 17. It is intentionally
specific: every file, symbol, and test named here was checked against the tree,
the v0.10.2 additions are enumerated in I6 and §3.5, the v0.10.3 additions in I7
and §3.6, the v0.12.1 additions in §8, the v0.13.0 additions in §9, and the
v0.14.0 operational reliability changes in §10 and v0.15.0 architectural consolidation and evidence confidence changes in §11.
The v0.20.0 delta adds verified remediation cases, ECDSA P-256 signed closure
proofs, case-scoped 15-minute read-only webhook MCP tokens, overlapping dual-token agent
credential rotation (schema v20), HKDF-SHA256 Stage 1 purpose-separated dual
readers, independent inbound and outbound TLS 1.2/1.3 floors with an
`InsecureSkipVerify` AST guardrail, a 1 to 16 key offline bundle keyring with
`offline_bundle_max_age` freshness enforcement, transactional RBAC mutations,
origin-only `base_url`/`public_url` validation, startup validation of
`trusted_proxies`, and atomic pairing quotas.
These are summarized in §1, verified in I2/I3/I9 of §2, bounded in §5, and
indexed in §6. The v0.21.0 delta (schema v25, still exactly 7 direct Go
dependencies and 38 MCP tools at that release) adds custom rule validation and
Sigma/Falco import with shadow replay, universal log ingest and local Datadog
archive import, Wazuh 4.x read-only migration planning, multi-framework
compliance packs and signed Continuous Evidence Packs, the Fleet Crypto Asset
Graph and HNDL migration planner, read-only Kubernetes posture/audit scanning and
eBPF pod enrichment, the native OCI scanner, OCSF v1.3.0 export,
SCIM 2.0, owned risk acceptance with workspace OpenVEX export/import, and opt-in
cryptographically pinned agent auto-upgrade with Hub mirroring and version
drift. These are summarized in §1, verified in I10 of §2, bounded in §5, and
indexed in §6. The v0.21.1 patch delta keeps schema `v25` unchanged, makes zero
production eBPF changes (only the Helian `v0.21.x` regression test is added),
preserves exactly 7 direct Go dependencies and 38 MCP tools at that release, enforces fail-closed
`linux/amd64` + `linux/arm64` agent dependency isolation, adds 5-state
non-downgrading exposure scope honesty, and publishes `docs/RELEASE_REQUIREMENTS.md`.
It also records the acknowledged pre-tag Gate 3 evidence-integrity exception:
`internal/analyzer/analyzer.go` currently enforces strict raw `collector_reports`
presence and freshness only for library-linked `RuleToxicPublicService` findings,
while ordinary CVE and toxic findings still fall back to legacy-compatible
`CollectorAuthoritative` on missing reports; full raw-report remediation is tracked
separately before tagging `v0.21.1`.

The v0.22.0 delta (schema `v25`, exactly 7 direct Go dependencies, and exactly 38
MCP tools at that release) closes that `v0.21.1` pre-tag Gate 3
evidence-integrity exception: PR #88 enforces the unified Evidence Coverage
Contract (evidence schema v2 / observation schema v1), canonical
`present`/`absent`/`unknown` observations with structured reason codes, strict
raw-report authority, and dual-clock freshness across collectors, analyzer,
ingest, case verification, and fleet surface projections. It also adds opt-in
`process_exe_inspection` and `container_preload_check` (both disabled by default
and read-only), safe `/etc/rc.local` FIM migration with per-entry provenance
guards, authoritative running-vs-installed kernel posture
(`internal/kernelposture`), a shared `internal/purl` parser and OpenVEX/OCI VEX
hardening, server-origin priority scoring, host-bound scan baselines, eBPF
write-flag persistence and corroborated rules, an OCI digest-keyed cache,
detection rule health, DNS/Suricata ingest, the `vfvet`/`vfmutate` shift-left
gates and fuzz/property suites, and the automated dual-arch real-kernel
`ebpf-kernel-gate` CI and Release gate. These are verified in I11 of §2 and
summarized in the v0.22.0 architecture delta below.

The v0.23.0 delta (schema `v34`, exactly 8 direct Go dependencies, and exactly 48
built-in MCP tools) consolidates outbound integrations into three API-first primitives
(Unified Signed Webhooks, Cursor Pull Events API plus pull OCSF export, and
Generic Case External Links), removes the hand-rolled SAML 2.0 service provider,
and trims the thin organization compliance catalogs, the ClickHouse log-store
driver, and the `otlp`/`cef`/`leef` ingest parsers. It also adds the Wave 2 and
Wave 3 security surfaces: a pure-Go PostgreSQL 16+ HA store with schema v34 parity
and DB-fenced analysis job and governance prune lease tokens, cross-replica
rate-limit buckets, MCP stream leases, and OIDC replay nonces; delegated JIT MCP
grants; the Runtime Watchdog Overseer, external decoy integrations, and
`vulnfrog://lessons`; a signed subprocess plugin host plus five zero-dependency
first-party plugins gated by CI and Release `plugins` jobs; Hub-side deterministic
eBPF auto-baselining with W9 holdout gates; the Cloud-to-Host Security Context
Graph; unified `internal/proof` ECDSA P-256 digest envelopes for evidence packs;
deepened CIS Linux and `cis_kubernetes` catalogs; an OAuth multi-hop HTTPS callback
CSP fix; and default-on eBPF runtime detection with graceful posture-only fallback
and explicit opt-out. These changes are verified in I12 of §2 and summarized in
the v0.23.0 architecture delta below.

The v0.23.1 patch (#108) lets validated OAuth callback chains open native
apps, separates permission selection from approval, and limits scope discovery
to `read`, `write`, and `admin`. The OAuth tests in I12 cover callback policy,
preset validation, and role limits on fine-grained grants. Schema `v34` and
the Go dependencies are unchanged.

---

## 1. Executive summary and architecture baseline

The v0.23.1 tree preserves four non-negotiable architectural properties
introduced in the v0.10.0 two-binary refactor:

| Property | Verified evidence |
| --- | --- |
| **2-binary, pure-Go, headless server + agent** | `cmd/vulnfrog` is the CLI, and `vulnfrog serve` runs the Vulnfrog Server; `cmd/agent` is the host agent. `Makefile` and `.github/workflows/release.yml` build both with `CGO_ENABLED=0`; `Dockerfile` builds the Vulnfrog Server (`./cmd/vulnfrog`) into a non-root distroless image; `internal/store/sqlite` uses `modernc.org/sqlite` and `internal/store/postgres` uses pure-Go `github.com/jackc/pgx/v5`, not cgo. |
| **Unified FIPS 140-3 builds** | Official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (Certificate #5247), with FIPS 140-3 mode enabled by default. CMVP validation applies to the Go Cryptographic Module under its Security Policy, not an independent certification of the Vulnfrog application itself. `Makefile` (`GOFIPS140 ?= v1.0.0`, conditional `FIPS_BUILD` defaulting to `true`), `Dockerfile` (`ARG GOFIPS140=v1.0.0`), and `.github/workflows/release.yml` pass `CGO_ENABLED=0 GOFIPS140=v1.0.0` and set `-X .../internal/version.FIPSBuild=true`. `version.IsFIPS()` returns true when `FIPSBuild == "true"` or `crypto/fips140.Enabled()`; in the current tree (added post-v0.16.0), `version.FIPSEnabled()`, `version.FIPSEnforced()`, and `version.FIPSModuleVersion()` expose `fips_enabled` (true in default `on` and strict `only`), `fips_enforced` (true only in `only`), and `fips_module_version` (e.g. `v1.0.0`). Default production runtime mode is `GODEBUG=fips140=on`; `GODEBUG=fips140=only` is Go's best-effort strict testing/assessment mode retained in CI and release test gates; `GODEBUG=fips140=off` disables runtime FIPS mode. |
| **Strict `cmd/agent` dependency isolation** | `.github/workflows/ci.yml` and `.github/workflows/release.yml` verify `cmd/agent` dependency closure fail-closed on both `linux/amd64` and `linux/arm64`, failing on `go list -deps` errors, empty dependency output, `grep` exit errors, or any match against the forbidden package set (including SQLite, `internal/store`, `internal/store/postgres`, `internal/logstore`, `internal/auth`, `internal/auth/scim`, `internal/api`, `internal/webhooks`, `internal/mcp`, `internal/compliance`, `internal/cases`, `internal/proof`, `internal/externalscan`, `internal/k8s`, `internal/oci`, `internal/export`, `internal/vex`, `internal/pluginhost`, `cmd/vulnfrog`, `golang.org/x/term`, and `github.com/jackc/pgx`). |
| **Zero raw logs, runtime events, or audit streams in SQLite** | Schema v34 (`internal/store/sqlite/migrations.go`, `migrations_apifirst.go`, `migrations_k8s_oci.go`, `migrations_delegation.go`, `migrations_decoys.go`, `migrations_ha.go`, `migrations_ha_fencing.go`, `migrations_ebpf_baseline.go`, `migrations_cloud.go`) defines relational posture/control-plane tables only, with PostgreSQL 16+ schema v34 parity; migration 12 adds `hosts.revision` and the `analysis_jobs` queue, which stores job state and no raw event content; migration 20 adds the dual-token rotation slots (`previous_agent_token_hash`, `previous_agent_token_expires_at`, `agent_token_generation`) with strict CHECK constraints, a unique index, and cross-slot conflict triggers; migrations 21-23 add case/query indexes and content-addressed snapshot inventory blocks; migration 24 adds typed policy/routing option columns (`options_json`, `route_json`, `route_inputs_hash`); migration 25 adds SCIM and risk-acceptance control-plane metadata tables. Migration 26 adds `findings.kev`, FTS5 search, and query indexes. Migration 27 adds `webhooks`, `webhook_deliveries`, and `case_external_links` while dropping the removed SAML tables, still with zero raw log/runtime/audit tables in SQLite. Migration 28 adds Kubernetes posture snapshots and OCI scan reports. Migration 29 adds `delegated_grants` and append-only `delegation_receipts`; migration 30 adds `decoy_integrations` and `decoy_replay_nonces`; migration 31 adds HA coordination tables `ha_rate_limits`, `ha_stream_leases`, and `ha_replay_nonces`; migration 32 adds DB-fenced lease/prune tokens (`analysis_jobs.lease_token`, `governance_chain_meta.prune_token`, and `governance_prune_leases`); migration 33 adds `ebpf_workload_baselines`; migration 34 adds `cloud_posture_snapshots` and `cloud_assets`. `internal/api/audit.go` appends governance audit events to the external `logstore.LogStore` (`source: "audit"`), and agent log/runtime events are appended to local Parquet or S3 Parquet. `.github/workflows/ci.yml` fails on a `security_logs`, `runtime_events`, `audit_logs`, or `raw_logs` table in migrations. |

Governance audit events are SHA-256 hash-chained per workspace. SQLite's
`governance_chain` table stores only 32-byte `payload_hash`, `prev_hash`, and
`entry_hash` values plus chain metadata: zero raw audit payloads. Tamper-evident
verification is exposed via `GET /api/v1/audit/verify`, `vulnfrog audit verify`,
and MCP `verify_audit_log` (optional checkpoint anchors).

The v0.23.1 tree also records exactly 8 direct Go dependencies
(`github.com/cilium/ebpf`, `github.com/jackc/pgx/v5`,
`github.com/parquet-go/parquet-go`, `golang.org/x/crypto`, `golang.org/x/sys`,
`golang.org/x/term`, `gopkg.in/yaml.v3`, `modernc.org/sqlite`) and exactly 48
built-in MCP tools (plus allowlisted `<plugin>_*` plugin tools and authorized
resources). All five first-party plugins under `plugins/` are standalone pure-Go
modules with zero external dependencies. The detection, ingest, migrating,
PostgreSQL HA, plugin host, Kubernetes, OCI, SCIM, OCSF, webhook, cloud posture,
OpenVEX, and release-verification packages add no further module dependencies.

v0.10.3 added a fifth security boundary without changing those four: pure-Go OIDC
SSO. `internal/auth/oidc.go` performs discovery, JWKS handling, and ID-token
verification with only the Go standard library (`crypto/rsa`, `crypto/ecdsa`,
`crypto/ed25519`, `crypto/sha256`/`sha512`, `crypto/fips140`, `crypto/subtle`)
plus the shared `internal/netutil` egress and TLS policy, so `go.mod` gains no
dependencies and the agent's dependency isolation is untouched.

Configuration and deployment naming are part of the security boundary: the
server reads `/etc/vulnfrog/server.yaml` (top-level `server:` block), the
production unit is `deploy/systemd/vulnfrog-server.service` and runs
`/usr/local/bin/vulnfrog serve --config /etc/vulnfrog/server.yaml`, and the
agent reads `server_url` / `VULNFROG_SERVER_URL` from
`/etc/vulnfrog/agent.yaml`.

### v0.20.0 architecture delta

- **Overlapping dual-token agent credential rotation (schema v20).** A host
  carries one primary agent token hash plus one optional previous token hash with
  an explicit expiry, generation counter, strict CHECK constraints, a partial
  unique index, and cross-slot conflict triggers. `hosts:rotate-token` guards
  `GET /api/v1/hosts/{id}/token-status`, `POST /api/v1/hosts/{id}/rotate-token`,
  and `POST /api/v1/hosts/{id}/revoke-token`. Rotation is optimistic on
  `expected_generation`, overlap grace is 60 to 3600 seconds (default 15
  minutes), and every mutation records `host.token.rotate`, `host.token.confirm`,
  `host.token.revoke_previous`, or `host.token.revoke_all` governance audit
  events. A committed heartbeat or snapshot authenticated with the new primary
  token auto-retires the previous slot and writes `host.token.confirm` exactly
  once. Workspace moves clear expired secondary state.
- **HKDF-SHA256 Stage 1 purpose-separated dual readers.** `internal/auth/local.go`
  derives separate 32-byte keys with distinct HKDF-SHA256 info strings for
  session HMAC (`vulnfrog/v2/session-hmac-sha256`), OAuth CSRF HMAC
  (`vulnfrog/v2/oauth-csrf-hmac-sha256`), OIDC transaction AEAD
  (`vulnfrog/v2/oidc-tx-aes256-gcm`), and MCP event cursor AEAD
  (`vulnfrog/v2/mcp-event-cursor-aes256-gcm`). Stage 1 uses dual readers: v1
  tokens and cookies remain accepted while v1 writers stay unchanged and remain
  the default in v0.23.1 (`defaultTokenFormatVersion = tokenFormatV1` in
  `internal/auth/local.go:192`; v2 writers remain test-gated for a future
  release), and cross-purpose or cross-version inputs are rejected.
- **Independent inbound and outbound TLS 1.2/1.3 floors.** Server inbound
  (`server.tls.min_version`, `--tls-min-version`, `VULNFROG_TLS_MIN_VERSION`)
  and outbound (`server.tls.outbound_min_version`,
  `--tls-outbound-min-version`, `VULNFROG_TLS_OUTBOUND_MIN_VERSION`) floors,
  agent `agent.tls_min_version` (`--tls-min-version`,
  `VULNFROG_AGENT_TLS_MIN_VERSION`), and CLI `tls_min_version`
  (`--client-tls-min-version`, `VULNFROG_CLIENT_TLS_MIN_VERSION`) default to
  `1.2` and optionally `1.3`; invalid values fail validation. Outbound coverage
  includes OSV/KEV/EPSS, unified signed webhooks, OIDC, S3 Parquet, and
  outbox uploads. `netutil.TestInsecureSkipVerifyAllowlist` parses every non-test Go
  file and fails on any unallowlisted, duplicated, or stale `InsecureSkipVerify`
  use.
- **Multi-key ECDSA P-256 offline bundle keyring and freshness.**
  `offline_bundle_pubkey` (`--bundle-pubkey`, `VULNFROG_BUNDLE_PUBKEY`, alias
  `bundle_pubkey`) accepts a PEM keyring of 1 to 16 distinct P-256 `PUBLIC KEY`
  blocks; verification selects the key matching the manifest `key_id` for
  zero-downtime rotation. `offline_bundle_max_age` (`--bundle-max-age`,
  `VULNFROG_OFFLINE_BUNDLE_MAX_AGE`) rejects expired `signed_at` or timestamps
  more than 5 minutes in the future (`BundleMaxFutureSkew`) at startup and hot
  reload, and fails closed when configured without a bundle or without a pinned
  key/keyring. `vulnfrog bundle verify --bundle-max-age` applies the same check
  offline.
- **Transactional RBAC privilege hierarchy.** Authorized member, role, and
  invite mutations resolve caller permissions and target role state inside one
  `BEGIN IMMEDIATE` transaction (`withImmediateTx`), closing downgrade and role
  expansion races.
- **Origin-only URLs and startup proxy validation.** `base_url` and `public_url`
  accept only an origin (scheme, host, optional port; no path, query, fragment,
  or userinfo). `rate_limit.trusted_proxies` is parsed and validated at startup,
  so invalid IPs or CIDRs fail closed instead of being ignored.
- **Atomic pairing quotas.** Pairing creation prunes expired rows and checks both
  per-workspace and global pending counts inside one `BEGIN IMMEDIATE`
  transaction: 256 per workspace and 4096 global, with 64 per-workspace and 1024
  global reserved for authenticated `hosts:enroll` callers (leaving 192 and 3072
  for unauthenticated starts).
- **Verified remediation cases and signed closure proofs.** Cases have a
  deterministic target key, monotonic episode numbers, optimistic
  `expected_case_version`, CI/CD change links gated by `cases:link_change`, fresh
  authoritative-evidence verification, and immutable `case_proofs` signed with
  `ECDSA-P256-SHA256-DER` over domain-separated canonical JSON
  (`vulnfrog.proof.v1`). Proof, governance audit event, and governance chain
  entry commit atomically. `vulnfrog cases verify-proof` verifies a proof offline
  and distinguishes signature validity, governance checkpoint match, and
  governance receipt verification. Webhook MCP tokens are case-scoped,
  read-only, non-refreshable, capped at 15 minutes, require an HTTPS destination
  URL, are limited to the bound case resources, and are revalidated against live
  case, webhook, and delegator state on every request.

Operator workflow details for cases, change linking, proofs, closure exports,
and case-scoped webhook MCP tokens are in
[remediation/cases-and-verified-remediation.md](remediation/cases-and-verified-remediation.md).

### v0.21.0 architecture delta

- **Custom detection engine (`internal/detection`).** Non-Turing-complete,
  zero-`regexp` rule evaluation over runtime and log events with bounded YAML
  preflight, fixed operators, linear bounded glob matching with work-step limits,
  and Sigma/Falco importers with fail-closed diagnostics. `vulnfrog rules
  validate|import sigma|import falco|backtest`; Falco supports `--shadow --events`
  replay with noise delta and attack-graph context.
- **Universal log ingest and Datadog archives (`internal/ingest`,
  `internal/api/detection_ingest.go`).** Bounded parsers for Syslog (RFC 5424,
  RFC 3164, RFC 6587), JSON/JSONL, DNS, and Suricata EVE JSON; local JSONL/gzip
  Datadog archive import with descriptor-relative `O_NOFOLLOW` opens, symlink
  rejection, decompression ratio/size limits, file/event/parse-error budgets, and
  reserved-source protection. `POST /api/v1/ingest/logs` caps requests and batch
  size and rejects reserved sources.
- **Wazuh migration planner (`internal/migrate/wazuh`).** Read-only online or
  offline agent discovery with fail-closed security, Linux/Windows/macOS
  classification, 10-capability honest parity report, validated host-tag and
  target safety checks, and bounded-permission rollout artifacts (Ansible
  inventory and bounded-concurrency SSH script) with symlink-safe writes.
- **Multi-framework compliance and signed evidence packs
  (`internal/compliance/frameworks.go`, `frameworks_catalog.go`,
  `frameworks_eval.go`, `evidence_pack.go`).** Three CIS Linux catalogs
  (`cis_ubuntu`, `cis_rhel`, `cis_debian`) with explicit
  `automated`/`partial`/`manual` evidence modes and no silent passes, plus
  crosswalk control tags for SOC 2, ISO/IEC 27001, PCI DSS v4, and HIPAA
  mappings on the 19 NIST 800-53 controls. `v0.23.0` removed the thin
  organization-specific catalogs.
  Continuous Evidence Packs are bounded tar.gz archives with a canonical
  `manifest.json` optionally signed `ECDSA-P256-SHA256-DER` over a domain-
  separated manifest digest (Hub signing key or local `--sign-key`), with
  downgrade and tamper checks in `verify-pack`.
- **Fleet Crypto Asset Graph and HNDL planner (`internal/compliance/crypto_graph.go`).**
  Deterministic node/edge graph with strict collector authority/freshness, honest
  `unknown` semantics, and CNSA 2.0 / NIST IR 8547 / EU DORA ranked migration
  plans.
- **Kubernetes posture/audit and eBPF pod enrichment (`internal/k8s`,
  `internal/ebpf`).** Read-only API collection with strict kubeconfig parsing,
  HTTPS validation, redirect/SSRF/metadata defenses, and bounded pagination;
  K8S-001..010 posture rules and K8S-AUDIT-001..006 audit rules. Helm
  `k8sCollector` is opt-in read-only RBAC (`get`/`list` only, no `secrets`, never
  `default` SA). `agent.podEnrichment.enabled` injects Downward API pod metadata
  env vars only. Extended eBPF probes (`sys_enter_bind`, extra `openat` escape
  prefixes) and host-mode pod enrichment are opt-in/auto in host mode, and
  `node-posture` forces extended probes off and disables runtime pod enrichment.
- **Native OCI scanner (`internal/oci`).** Registry v2 and local layout/archive
  scanning with trusted auth-realm mappings, redirect credential stripping,
  digest checks, bounded extraction with traversal/decompression-bomb/whiteout
  defenses, and dpkg/apk/RPM/Go/npm/PyPI parsers with OSV/KEV/EPSS/OpenVEX
  evaluation (`POST /api/v1/oci/scan` returns image scan reports; Kubernetes
  workload graph correlation uses `POST /api/v1/k8s/evaluate` with `cluster`
  and `images`).
- **OCSF v1.3.0 export and unified signed webhooks (`internal/export/ocsf`,
  `internal/webhooks`).** Classes 2001-2005 with SSRF-pinned egress, disabled
  redirects, response caps, HMAC-SHA256 signing with anti-replay timestamps,
  payload formats `native`/`compact`/`ocsf`, airgap blocking, routing/storm
  controls, and scrubbed failure payloads; the cursor pull events API and pull
  OCSF export give airgap-safe pull delivery; generic case external links attach
  external references without vendor adapters. `v0.23.0` removed the previous
  vendor SIEM sink, ticketing, and ChatOps adapters.
- **SCIM 2.0 (`internal/auth/scim`).** SCIM RFC 7643/7644 with hashed workspace
  bearer tokens, role ceilings, persistent denial tombstones, and
  single-transaction revocation of sessions, OAuth tokens, and API keys. The
  hand-rolled SAML 2.0 SP was removed in `v0.23.0`.
- **Risk acceptance and workspace OpenVEX (`internal/vex`).** Mandatory bounded
  expiry (max 365 days or policy cap), owner/approver and justification
  validation, verified-proof-only `fixed`, non-destructive suppression union,
  and strict OpenVEX v0.2.0 import/export. Release `security/vex.json` still has 0
  statements in v0.23.1, so no release `.openvex.json` asset is emitted.
- **Opt-in pinned auto-upgrade (`internal/releaseverify`, `cmd/agent/upgrade.go`).**
  Separate `vulnfrog-agent-upgrade.service`/`.timer` disabled by default; Cosign
  keyless OIDC or operator-managed ECDSA P-256 verification over strict
  `SHA256SUMS`, `no-follow` bounded reads, rollout-wave gating, monotonic SemVer
  anti-downgrade, smoke checks, atomic host lock, and rollback with failed-release
  suppression. Hub remains an untrusted mirror. HKDF Stage 1 writers remain v1
  in v0.23.1.

### v0.22.0 architecture delta

- **Unified Evidence Coverage Contract (schema v2 / observation v1).** Snapshot
  facts carry canonical `present`/`absent`/`unknown` observations with structured
  reason codes (`internal/models/evidence.go`). Collector authority requires raw
  `collector_reports` entries and enforces freshness against both ingest and
  evaluation clocks; carried inventory, stale observations, missing capabilities,
  and unknown observations cannot resolve findings or verify closure. This closes
  the `v0.21.1` Gate 3 evidence-integrity exception across analyzer, ingest, case
  verification, SQLite transactions, and fleet surface projections.
- **Opt-in posture inspection.** `process_exe_inspection` (default `false`) reads
  `/proc/<pid>/exe` with PID start-time guarding and a 500-process bound;
  `container_preload_check` (default `false`) reads only the allowlisted
  `/containers/{id}/archive?path=/etc/ld.so.preload` archive path with an 8 KiB
  cap and strict FullID + Runtime identity. Both are read-only, disabled in
  `node-posture`, and require fresh authoritative observations to close findings.
- **Authoritative kernel posture (`internal/kernelposture`).** Running kernel
  identity is taken from `/proc/sys/kernel/osrelease` (with `uname -r` fallback
  for the kernel release), `/proc/version` (for the build revision), and
  livepatch inspection (sysfs, ksplice, kpatch), compared against installed
  Debian/RPM/Alpine kernel packages, and used for the `kernel-reboot-required`
  finding, running-kernel CVE evaluation, and case verification.
- **FIM migration and provenance.** Safe `/etc/rc.local` FIM migration and
  per-entry observation/provenance guards prevent untrusted or stale entries from
  closing or emitting transitions.
- **Shared PURL/VEX identity (`internal/purl`).** One parser canonicalizes package
  PURLs and distro/version identity for OpenVEX/OCI VEX matching and kernel
  package comparison.
- **Priority scoring and scan baselines.** `priority_score` / `priority_version`
  `v1` factors only server-origin host tags (agent-origin tags excluded fail
  closed), preserving untagged and cloud-NAT parity. Host-bound scan baselines use
  anchored no-follow file I/O and fail closed to `history: unknown` when
  comparability cannot be proven.
- **Runtime eBPF, OCI cache, detection, and ingest.** eBPF write-flag persistence
  on `sys_enter_openat`, corroborated rules, urgent runtime scheduling, 5-minute
  summary compaction, CLI canary traps, workspace-scoped auth bursts, and
  host/workspace behavioral reset; Hub digest-keyed OCI cache; detection rule
  health diagnostics; DNS/Suricata log ingest.
- **Shift-left and real-kernel gates.** `tools/vfvet` runs 9 zero-dependency
  static checks, including `vf-layer-dag`, in CI (`lint-and-fips`) and Release (`test`), `tools/vfmutate`
  provides a mutation harness (`make test-mutate`), and CI and Release run the
  dual-arch `ebpf-kernel-gate` (`ubuntu-24.04` amd64 + `ubuntu-24.04-arm` arm64)
  executing `TestExtendedOpenatRealKernelGate` under `GODEBUG=fips140=only` and
  failing closed on skips or missing anchored pass output; release binaries
  depend on that job.

### v0.23.0 architecture delta

- **API-first outbound consolidation.** Removed the hardcoded vendor alert
  channels, legacy external agent wakeup adapters, vendor SIEM push sinks,
  bidirectional ticketing adapters, and Slack/Teams ChatOps handlers. Core now
  ships three primitives:
  1. **Unified Signed Webhooks** (`internal/webhooks`, `/api/v1/webhooks`,
     `vulnfrog webhooks ...`, MCP `list_webhooks`, `upsert_webhook`,
     `delete_webhook`, `test_webhook`, `list_webhook_deliveries`). Supports
     `payload_format: "native" | "compact" | "ocsf"` (reusing the OCSF v1.3.0
     serializer), HMAC-SHA256 signing (`X-Vulnfrog-Signature` plus
     `X-Vulnfrog-Timestamp` anti-replay), DNS-pinned SSRF egress with redirects
     disabled, `airgap_mode` delivery blocking, cooldown and hourly
     `max_per_hour` limits, storm auto-pause, maintenance-window deferral,
     routing selectors, custom headers with reserved-name filtering, and an
     optional 15-minute case-scoped read-only `vfo_` MCP token
     (`include_mcp_token: true`, HTTPS destination required) with the six trusted
     prompt placeholders.
  2. **Cursor Pull Events API** (`GET /api/v1/events`, `vulnfrog events`):
     workspace-scoped, permission-filtered per event kind, airgap-safe cursor
     stream (`after_id`, `limit`, `kind`, `host_id`, `min_severity`,
     `format=native|ocsf`) plus pull OCSF export (`GET /api/v1/export/ocsf`,
     `vulnfrog export ocsf`).
  3. **Generic Case External Links** (`/api/v1/cases/{id}/links`,
     `vulnfrog cases links ...`): attach external ticket URLs, external IDs,
     provider labels, and statuses from any external bridge without vendor
     adapters in core.
- **MCP surface count.** The server exposes 48 tools. The release removes 6
  vendor alert/wakeup tools and the duplicate `create_enrollment_token`, adds
  5 webhook tools, and adds 12 tools for cases, Kubernetes, OCI, and risk acceptance.
- **Option B authentication.** Removed the hand-rolled SAML 2.0 service
  provider (`internal/auth/saml/`, `/api/v1/saml/*`, `/auth/saml/*`,
  `vulnfrog saml`, and the four `saml_*` SQLite tables) to eliminate custom XML
  DOM, C14N, and XML-DSig attack surface. Retained 100%: OIDC SSO, OAuth 2.1
  (PKCE and Device Flow), SCIM 2.0 provisioning/deprovisioning
  (`/api/v1/scim/*`, `/scim/v2/*`, `vulnfrog scim`), and RBAC with
  multi-workspace isolation.
- **Compliance, log store, and ingest trims.** Removed the thin organization
  compliance catalogs (`soc2`, `iso27001`, `pci_dss_v4`, `hipaa`) in favor of
  crosswalk control tags on the 19 NIST 800-53 controls; retained NIST 800-53,
  FedRAMP, STIG, OSCAL 1.1.2, POA&M, deepened CIS Linux benchmarks (`cis_ubuntu`,
  `cis_rhel`, `cis_debian`), the persisted-posture `cis_kubernetes` catalog,
  CycloneDX 1.6 CBOM, the Fleet Crypto Asset Graph and PQC planner (`cnsa_2_0`,
  `nist_ir_8547`, `eu_dora`), and signed Continuous Evidence Packs. Removed the
  ClickHouse log-store driver, retaining local Parquet and S3 Parquet. Removed
  the `otlp`, `cef`, and `leef` ingest parsers, retaining `syslog`,
  `json`/`jsonl`, `datadog-s3`, `dns`, and `suricata` (with `external_decoy`
  reserved alongside `audit`, `ebpf`, and `runtime`). Signed Continuous Evidence
  Packs now use the unified `internal/proof` digest-envelope primitives
  (`proof.SignDigest`/`proof.VerifyDigest`) shared with case closure proofs.
- **PostgreSQL 16+ HA backend and DB-fenced coordination (schema v34 parity).**
  `internal/store/postgres` implements the full v34 metadata store behind
  `server.database.driver: postgres`: remote PostgreSQL connections require TLS
  (`sslmode=verify-full` default, TLS 1.2+ minimum) and reject MD5 in favor of
  SCRAM-SHA-256; migrations run under a PostgreSQL advisory lock. Migration 31
  adds `ha_rate_limits`, `ha_stream_leases`, and `ha_replay_nonces`, which HA
  middleware uses for shared cross-replica rate-limit buckets (fail-closed `503`
  on store errors), renewable MCP `events/stream` leases, and single-claim OIDC
  callback replay nonces. Migration 32 adds DB-fenced cryptographic lease tokens
  (`analysis_jobs.lease_token`, `governance_chain_meta.prune_token`, and
  `governance_prune_leases`) so stalled replicas cannot complete, fail, release,
  or finish another replica's analysis job or governance prune.
- **Delegated JIT MCP grants (W14).** Migration 29 adds `delegated_grants` and
  append-only `delegation_receipts`. `vulnfrog grants` mints `vfg_` child tokens
  accepted only on `/mcp` and the delegation mint endpoint, strictly attenuated
  from the parent (tool allowlist, permission ceiling, host/case resource scope),
  depth-limited to 4, default single-use with bounded `max_uses`, cascade-revoked
  with the whole tree, and audited through per-action receipts linked to the
  workspace governance chain. Plugin tools/resources, agent tokens, and
  case-scoped webhook tokens cannot mint or use grants.
- **Runtime Watchdog Overseer, external decoys, and lessons (W12/W13).** The
  Hub-side per-workspace and per-host Runtime Watchdog Overseer detects stalled
  sensors, sustained capture/delivery drops, and counter resets or agent restarts
  from runtime telemetry, projecting `runtime_overseer` on host detail and fleet
  overview (gated on `runtime:read`) with loopback Prometheus metrics and
  evidence-confidence degradation. Migration 30 adds `decoy_integrations` and
  `decoy_replay_nonces`: host-bound external decoy integrations use hashed
  `vfd_` tokens, per-minute event quotas, bounded timestamp freshness, SHA-256
  nonce replay claims, forced `external_decoy` provenance, secret scrubbing, and
  a 15-minute same-host corroboration requirement before attack-chain
  eligibility. `vulnfrog://lessons` and `vulnfrog://lessons/{id}` expose
  read-only, redacted operational lessons from active risk acceptances and
  closed/verified/accepted-risk cases, gated on `findings:read` and denied to
  delegated grants and case-scoped tokens.
- **Signed subprocess plugin host and five zero-dependency plugins.**
  `internal/pluginhost` verifies signed `vulnfrog.plugin/v1` manifests,
  `SHA256SUMS` plus detached ECDSA P-256 signatures, pinned keyrings, per-binary
  digests, strict SemVer anti-downgrade, offline-only install archives, and
  Hub allowlist pins (`server.plugins`, root-owned non-group/world-writable
  files). Plugins execute as isolated subprocesses over `--vulnfrog-plugin-rpc`
  NDJSON JSON-RPC with scrubbed base environment plus allowlisted env, bounded
  output/stderr, process-group timeout kills on Linux, unprefixed shadowing
  rejection, prefixed `<name>_` MCP tools and `vulnfrog://plugins/<name>/`
  resources with RBAC checks and `plugin.tool.call` / `plugin.resource.read`
  audit, and denial for delegated-grant and case-scoped tokens. Five standalone
  pure-Go FIPS 140-3 first-party plugins (`cloud-aws`, `cloud-azure`,
  `cloud-gcp`, `iac`, `migrate-wazuh`) have zero external Go dependencies, no
  CGO, and are verified by the standalone `plugins` gate in CI and Release.
- **Deterministic eBPF auto-baselining and W9 holdout gates.** Migration 33 adds
  `ebpf_workload_baselines`; REST `/api/v1/ebpf/baselines*` and CLI
  `vulnfrog runtime baselines list|show|promote|freeze|delete` manage per-host
  workload process and public-egress profiles with lifecycle
  `learning -> candidate -> active -> frozen`. Promotion requires clean
  observation thresholds; critical alerts poison learning/candidate baselines and
  reset them to `learning`; workload baselines never suppress any `CRITICAL`
  detection or `IsNonSuppressibleRule` / `IsEventNonSuppressible` hard-invariant
  guardrail (including `runtime-kernel-module-load`, `runtime-preload-write`,
  `runtime-ptrace-injection`, `runtime-raw-socket`, `runtime-canary-access`,
  `runtime-memfd-exec`, `runtime-container-escape`, `runtime-reverse-shell`, and
  related high-signal rules), and allowlisted events cannot shift critical
  custom-rule poisoning onto an innocent workload (separately,
  `policy.runtime_allowlist` blocks suppression of `runtime-canary-access` and
  rule-scoped `runtime-agentic-attack-chain`, while narrow entries can still
  suppress other runtime rules). W9 holdout evaluation and comparison (`internal/detection/holdout.go`,
  `internal/ebpf/baseline_holdout_test.go`) must strictly improve incident recall
  without increasing false positives on the same corpus before a candidate is
  accepted.
- **Cloud-to-Host Security Context Graph.** Migration 34 adds
  `cloud_posture_snapshots` and `cloud_assets`. `vulnfrog cloud
  import|posture|snapshots`, REST `/api/v1/cloud/snapshots*` (`hosts:enroll`
  writes, `hosts:read` reads), and `/api/v1/cloud/posture` persist bounded,
  secret-scrubbed read-only cloud posture snapshots and merge cloud findings,
  coverage caveats, and linked host assets into `GET /api/v1/attack-paths`.
  MCP exposes authorized `vulnfrog://cloud/posture` and
  `vulnfrog://cloud/snapshots/{id}` resources bounded to the MCP response cap and
  denied to case-scoped and delegated tokens.
- **OAuth callback policy.** Login, device, invite, and status pages enforce
  `form-action 'self'`. `oauthFormActionCSP` also uses this strict policy for
  malformed or invalid callbacks. Only consent pages and redirects for
  validated callbacks omit `form-action` so Chromium can follow an HTTPS
  redirect chain ending in an app scheme. The consent form posts to the
  current URL, contains no password or device code, and requires CSRF validation
  and an exact registered redirect URI match. All these responses keep
  `default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`
  and `Cache-Control: no-store`.
- **OAuth scope discovery and consent.** Both discovery documents limit
  `scopes_supported` to `read`, `write`, and `admin`. Registration, authorization,
  and device requests still accept explicit fine-grained scopes. Selecting a
  permission level does not submit the form. The server rejects unknown
  presets and limits grants to the client's request and the user's role.
- **Option 1 default-on eBPF runtime detection.** The shipped
  `deploy/systemd/vulnfrog-agent.service` grants `CAP_BPF` and `CAP_PERFMON`
  (with `CAP_DAC_READ_SEARCH` and `CAP_NET_ADMIN`) and enables the CO-RE eBPF
  runtime sensor by default on Linux hosts. The startup BTF/capability preflight
  automatically degrades gracefully to posture-only mode on older kernels, LXC,
  or unprivileged containers without BTF or required capabilities. Explicit
  opt-out controls are `--disable-ebpf`, `runtime.enabled: false` (legacy
  `ebpf_enabled: false`), `VULNFROG_ENABLE_EBPF=false`, and
  `deploy/systemd/vulnfrog-agent-posture-only.conf`. The Helm `node-posture`
  DaemonSet enables eBPF by default with `RuntimeDefault` seccomp. It adds only
  `CAP_BPF` and `CAP_PERFMON` and mounts `/sys/kernel/btf/vmlinux` and
  `/sys/kernel/tracing` read-only. The optional `values-ebpf.yaml` selects a
  preinstalled `Localhost` profile. For posture only, `--set agent.ebpf.enabled=false`
  removes both added capabilities and kernel mounts.

### Schema v34 surface

`migrations.go`, `migrations_apifirst.go`, `migrations_k8s_oci.go`,
`migrations_delegation.go`, `migrations_decoys.go`, `migrations_ha.go`,
`migrations_ha_fencing.go`, `migrations_ebpf_baseline.go`, and
`migrations_cloud.go` contain migrations 1-34, matching the PostgreSQL 16+ schema
version 34. The resulting application tables include
`schema_migrations`, `workspaces`, `policies`, `users`, `api_keys`,
`enrollment_tokens`, `hosts`, `snapshots`, `findings`, `suppressions`,
`drift_events`, `inventory_packages`,
`inventory_containers`, `inventory_services`, `posture_history`, `workspace_roles`,
`workspace_members`, `workspace_invites`, `oauth_clients`, `oauth_auth_codes`,
`oauth_device_codes`, `oauth_tokens`, `host_pairings`,
`host_tags`, `analysis_jobs`, `delivery_outbox`,
`governance_chain`, `governance_chain_meta`, `governance_chain_dead_letters`,
`mcp_signal_heads`, `mcp_signals`, `auth_sessions`, `cases`, `case_findings`,
`case_changes`, `case_proofs`, `case_external_links`, `maintenance_windows`,
`snapshot_evidence_meta`, `host_snapshot_projections`,
`snapshot_inventory_blocks`, `webhooks`, `webhook_deliveries`,
`scim_tokens`, `scim_users`,
`scim_workspace_denials`, `scim_groups`, `scim_group_members`,
`risk_acceptances`, `risk_acceptance_coverages`, `k8s_posture_snapshots`,
`oci_digest_scans`, `delegated_grants`, `delegation_receipts`,
`decoy_integrations`, `decoy_replay_nonces`, `ha_rate_limits`,
`ha_stream_leases`, `ha_replay_nonces`, `governance_prune_leases`,
`ebpf_workload_baselines`, `cloud_posture_snapshots`, and `cloud_assets`.
Migration 7 adds
`oauth_tokens.family_id` and `oauth_tokens.auth_code_hash` plus their indexes;
migration 8 adds `policies.fapolicyd_policy`; migration 9 adds the `host_tags`
current-state table keyed by `(host_id, key)` with a `source` column (`agent` or
`server`) and an index on `(workspace_id, key, value)`, then backfills valid legacy
`hosts.tags_json` entries as agent-sourced tags. Migration 10 adds
`users.auth_provider` (`local` or `oidc`), `users.oidc_issuer`,
`users.oidc_subject`, and the partial unique index
`ux_users_oidc_identity ON users(oidc_issuer, oidc_subject) WHERE oidc_subject != ''`,
which enforces one IdP identity per account. Migration 12 adds
`hosts.revision INTEGER NOT NULL DEFAULT 0` plus the `analysis_jobs` table (job
state, attempts, lease, last error, and base URL) and its queue and
`(workspace_id, host_id)` indexes. Migration 13 adds `hosts.agent_uptime_seconds`
and `delivery_outbox`; migrations 14 and 15 add `hosts.inventory_hash`, compact
host summary columns, `findings.severity_rank`, and composite indexes; migration
16 adds the hash-chain tables (`governance_chain`,
`governance_chain_meta`, `governance_chain_dead_letters`); migration 17 adds
`mcp_signal_heads` and `mcp_signals`; migration 18 adds `auth_sessions`,
delegation columns, and dynamic OAuth client metadata; migration 19 adds cases,
case findings, changes, proofs, maintenance windows, snapshot evidence metadata,
case-scoped OAuth token bindings, webhook storm counters, and host evidence
epochs; migration 20 adds the dual-token rotation slots, a partial unique index
on `previous_agent_token_hash`, and cross-slot conflict triggers; migration 21
adds case, change, snapshot evidence, and outbox lookup indexes; migration 22
adds covering outbox/finding/inventory indexes, `hosts.inventory_packages_updated_at`,
and the `host_snapshot_projections` narrow projection table with workspace-sync
trigger; migration 23 adds `snapshot_inventory_blocks` (content-addressed
compressed package blocks), compressed snapshot/evidence columns
(`facts_encoding`, `facts_blob`, `facts_raw_len`, `facts_sha256`,
`pkg_block_digest`, `container_pkg_block_digest`, `collectors_encoding`,
`collectors_blob`, `collectors_raw_len`, `collectors_sha256`), and downgrade
guard triggers; migration 24 adds typed customization and routing columns
(`policies.options_json`, webhook route JSON, and `cases.route_inputs_hash`);
migration 25 adds SCIM and risk acceptance/coverage control-plane metadata.
Migration 26 backfills `findings.kev`, adds query indexes, and creates the FTS5
virtual tables `findings_fts` and `inventory_packages_fts` with their shadow tables.
Migration 27 adds `webhooks`, `webhook_deliveries`, and `case_external_links`.
It removes 14 legacy tables for SAML, alerts, wakeups, ticketing, ChatOps, and SIEM
while retaining all five SCIM tables. Migration 28 adds workspace-scoped
Kubernetes posture snapshots and OCI reports by digest and platform. Migration
29 adds `delegated_grants` and append-only `delegation_receipts`; migration 30
adds `decoy_integrations` and `decoy_replay_nonces`; migration 31 adds
`ha_rate_limits`, `ha_stream_leases`, and `ha_replay_nonces`; migration 32 adds
`analysis_jobs.lease_token`, `governance_chain_meta.prune_token`, and
`governance_prune_leases`; migration 33 adds `ebpf_workload_baselines`; migration
34 adds `cloud_posture_snapshots` and `cloud_assets`. `host_tags`
stores current label state only, not tag history; `analysis_jobs` stores queue
state only, not raw logs, runtime events, or audit records; `case_proofs` stores
canonical proof payloads, signatures, proof governance linkage
(`governance_event_id`, `governance_seq`, `governance_entry_hash`), and closure
findings (`closure_findings_json`) only; `delivery_outbox` stores delivery queue
metadata, and its audit retry rows transiently hold scrubbed compact payloads in
`payload_json` that successful delivery clears (migration 16 clears previously
delivered rows) and that retention prunes with terminal rows. JSON columns in
these tables hold structured posture payloads (snapshot facts, finding evidence,
inventory metadata, case targets, proof predicates, and closure findings), not
raw log, runtime-event, or audit streams. Tag mutations are written to the
external governance audit stream, and case proof/closure events are written to
the same governance chain, so the SQLite schema remains free of raw audit data.

### Reproducing the baseline checks

```bash
CGO_ENABLED=0 GOFIPS140=v1.0.0 go test -count=1 ./...
CGO_ENABLED=0 GOFIPS140=v1.0.0 GODEBUG=fips140=only go test -count=1 ./...
CGO_ENABLED=1 GOFIPS140=v1.0.0 go test -race -count=1 ./...
```

```bash
bash <<'BASH'
set -euo pipefail
forbidden='modernc\.org/sqlite|sqlite|internal/(store|logstore|auth|auth/scim|api|webhooks|mcp|compliance|cases|proof|externalscan|k8s|oci|export|vex|pluginhost)|cmd/vulnfrog|golang\.org/x/term|github\.com/jackc/pgx|internal/store/postgres'
for arch in amd64 arm64; do
  deps="$(GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOFIPS140=v1.0.0 go list -deps ./cmd/agent)"
  if [ -z "$deps" ]; then
    echo "go list -deps returned no dependencies for linux/$arch" >&2
    exit 1
  fi
  set +e
  matches="$(printf '%s\n' "$deps" | grep -E "$forbidden")"
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "Agent isolation violated on linux/$arch:" >&2
    printf '%s\n' "$matches" >&2
    exit 1
  fi
  if [ "$rc" -ne 1 ]; then
    echo "Agent isolation check failed on linux/$arch (grep exit $rc)" >&2
    exit 1
  fi
done
BASH
# no output and exit 0 = isolation holds on linux/amd64 and linux/arm64
```

```bash
grep -Ei 'CREATE TABLE (IF NOT EXISTS )?(security_logs|runtime_events|audit_logs|raw_logs)' \
  internal/store/sqlite/migrations.go
# no output = no raw event tables

grep -n 'analysis_jobs' internal/store/sqlite/migrations.go
# migration 12 queue state only; no raw event columns

grep -n 'previous_agent_token_hash' internal/store/sqlite/migrations.go
# migration 20 dual-token rotation slots only; no token values

make build-linux
wc -c bin/vulnfrog-linux-amd64 bin/vulnfrog-agent-linux-amd64
```

---

## 2. Formal invariant verification matrix

All sub-properties below are **Verified**: enforcement code paths and regression tests have been inspected and pass under the pure-Go `GOFIPS140=v1.0.0` build with default FIPS 140-3 runtime mode (`CGO_ENABLED=0 GOFIPS140=v1.0.0`, `GODEBUG=fips140=on`), strict assessment runtime (`GODEBUG=fips140=only`), and `-race` (`CGO_ENABLED=1`).

### I1. Tenant and workspace isolation

| Sub-property | Enforcement | Regression tests |
| --- | --- | --- |
| API keys are bound to exactly one workspace | `auth.(*LocalAdminAuth).VerifyAPIKey` returns a `Principal` with `AllWorkspaces: false`; `ResolvePrincipalWorkspace` rejects a different target workspace. `handleCreateAPIKey` rejects requested scopes above the caller's permissions. | `internal/auth.TestAPIKeys`, `TestAPIKeyPermissions`, `TestAuthenticateRequestSeparation`; `internal/mcp.TestMultiWorkspaceOAuthTokenSwitching`; `internal/api.TestWorkspaceAdminCannotEscalatePrivileges` |
| Pinned OAuth tokens cannot cross workspaces | `VerifyOAuthToken` pins `Principal.WorkspaceID`; `ResolvePrincipalWorkspace` returns `ErrForbidden` when `AllWorkspaces` is false and the target differs. | `internal/auth.TestOAuthTokenPinnedWorkspace`; `internal/mcp.TestMultiWorkspaceOAuthTokenSwitching` |
| Multi-workspace OAuth tokens resolve membership per request | `ResolvePrincipalWorkspace` re-loads `GetWorkspaceMember` and intersects `member.Permissions` with `p.TokenPermissions`. | `internal/auth.TestOAuthTokenMultiWorkspace`; `internal/mcp.TestMultiWorkspaceOAuthTokenSwitching`; `internal/api.TestWorkspaceCRUDAndIsolation` |
| MCP `workspace` argument cannot escape the token | `mcp.(*Server).callTool` peeks the `workspace` argument and calls `auth.ResolvePrincipalWorkspace` before permission checks. Only `list_workspaces` omits the argument, enforced by the tools schema. | `internal/mcp.TestMultiWorkspaceOAuthTokenSwitching`, `TestOAuthTokenAccessAndWorkspaceTools`, `TestInitializeAndToolsList` |
| `host move` requires target-workspace permission and moves data atomically | `api.(*Server).handleMoveHost` resolves the target with `ResolvePrincipalWorkspace` and requires `hosts:move`; `sqlite.(*SQLiteStore).MoveHost` moves the host plus snapshots, findings, drift, inventory, alert events, and suppressions in one transaction. | `internal/api.TestHostMoveAcrossWorkspaces`, `TestMoveHostUnknownTargetWorkspaceIsForbidden`; `internal/store/sqlite.TestMoveHostTransfersData` |
| Pairings are visible only to their bound workspace | `handleListPairings` calls `sqlite.(*SQLiteStore).ListHostPairings`, which filters pending pairings to the caller's workspace (plus legacy unbound rows only when exactly one workspace exists) and requires an exact workspace match for finished pairings. `handleApprovePairing` / `handleRejectPairing` return `404` for a foreign-bound pairing, and `ApproveHostPairing` rejects rebinding a pairing already bound elsewhere. | `internal/api.TestPairingListIsolatesFinishedPairingsByWorkspace`, `TestWorkspaceBoundPairingIsolationAndSingleConsume`, `TestPairingAuthorization`; `internal/store/sqlite.TestApproveHostPairingRejectsWorkspaceRebind` |
| MCP `list_pending_pairings` is aligned with the REST permission | The tool is registered with `perm: models.PermHostsEnroll`; REST `GET /api/v1/pairings` uses `withPerm(models.PermHostsEnroll, ...)`. A `hosts:read` key is rejected. | `internal/mcp.TestPairingTools`, `TestEveryPermissionGatedToolRequiresItsPermission`; `internal/api.TestPairingAuthorization` |
| Parquet paths cannot traverse out of the workspace root | `logstore.validateWorkspaceID` requires `^[a-zA-Z0-9_-]+$` and rejects `""`, `.`, and `..`; every `Append`, `Query`, and `Stats` call validates first. Partition names are parsed as dates and files must end in `.parquet`. | `internal/logstore.TestParquetStoreRejectsInvalidWorkspaceID`, `TestParquetStoreRoundTripIsolationAndFilters`, `TestParquetStoreSkipsCorruptPartitionFiles` |
| S3 keys reuse the validated local path | `S3ParquetStore.Append` delegates to `s.local.appendAndListFiles`, then builds the key from the validated workspace ID and `filepath.Base(file.Path)`. | `internal/logstore.TestS3ParquetStoreUploadsSignedPartitions`, `TestS3ParquetStoreValidationAndDefaults` |
| Unified signed webhook egress is SSRF-pinned, redirect-free, and airgap-blocked | `internal/webhooks.ValidateWebhookWithPolicy` validates destination URLs through `netutil.DefaultWebhookEgressPolicy` (DNS pinning, metadata/link-local blocks, redirects disabled), requires HTTPS when `include_mcp_token` is true, rejects reserved custom headers, and blocks outbound delivery in `airgap_mode: true`. | `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking`, `TestDispatcherAirgapModeBlocksAllEgress`, `TestDispatcherCaseTokenDeliverySigningAndRevocation`; `internal/api.TestWebhooksAPIAirgapModeBlocksTestDelivery` |
| Agent tokens are host-bound and rejected by user/MCP auth | `VerifyAgentToken` looks up `MatchHostByAgentTokenHash` and returns `Kind: PrincipalAgent`; `withAgent` requires that kind. `mcp.(*Server).authenticate` explicitly rejects agent principals. | `internal/auth.TestAgentTokenVerification`, `TestAuthenticateRequestSeparation`; `internal/api.TestAgentCannotForgeAuditSource`; `internal/mcp.TestRejectsUnauthenticatedAndAgentTokens` |

### I2. RBAC privilege-escalation ceiling

| Sub-property | Enforcement | Regression tests |
| --- | --- | --- |
| Role create/update cannot grant permissions the caller lacks | `api.callerCanGrantPermissions` gates `handleCreateRole` and `handleUpdateRole`; `models.NormalizePermissions` rejects unknown permissions; system role names are reserved. | `internal/api.TestWorkspaceAdminCannotEscalatePrivileges`, `TestCustomRoleCRUD`; `internal/store/sqlite.TestWorkspaceRoleCRUD` |
| Member `set-role` cannot promote above the caller | `handleUpdateMember` resolves the role and calls `callerCanGrantPermissions` before `UpsertWorkspaceMember`. | `internal/api.TestWorkspaceAdminCannotEscalatePrivileges`, `TestCustomRoleCRUD` |
| Invite create cannot mint a role above the caller | `handleCreateInvite` resolves the role and applies `callerCanGrantPermissions`; `CreateWorkspaceInvite` also verifies the role belongs to the workspace. | `internal/api.TestWorkspaceInviteFlowAndPermissions`, `TestWorkspaceAdminCannotEscalatePrivileges`; `internal/store/sqlite.TestCreateWorkspaceInviteRejectsForeignRole` |
| Invite accept cannot swap the role | `acceptInvite` re-loads the invite role; `AcceptWorkspaceInvite` requires `inviteRole == roleID` inside the transaction. | `internal/store/sqlite.TestAcceptWorkspaceInviteAtomicity`; `internal/api.TestWorkspaceInviteFlowAndPermissions` |
| Key create cannot mint permissions above the caller | `handleCreateAPIKey` checks `models.PermissionsForScopes(targetScopes)` with `callerCanGrantPermissions`. | `internal/api.TestWorkspaceAdminCannotEscalatePrivileges`; `cmd/vulnfrog.TestKeyCreateScopedKey`, `TestKeyCreateRejectsInvalidScopesWithoutCreatingDatabase` |
| OAuth issuance clamps requested scope to the user's actual role | `handleOAuthAuthorizePost` and `handleOAuthDeviceApprove` compute `perms = models.IntersectPermissions(s.oauthEffectivePermissions(...), requested)` before storing the code/device approval. | `internal/api.TestOAuthViewerCannotEscalateToAdminScope`, `TestOAuthAuthorizationCodePKCEFlow`, `TestOAuthDeviceFlow`; `internal/auth.TestOAuthTokenPinnedWorkspace`, `internal/mcp.TestOAuthTokenAccessAndWorkspaceTools` |
| OAuth verification re-intersects token permissions with current membership | `VerifyOAuthToken` intersects `member.Permissions` with `tok.Permissions`; workspace-less tokens intersect the selected workspace. | `internal/auth.TestOAuthTokenPinnedWorkspace`, `TestOAuthTokenMultiWorkspace`, `TestWebhookMCPTokenDelegationMintAndRevalidation` |
| Workspace creation has an owner-level permission ceiling | `POST /api/v1/workspaces` requires `workspace:manage` **and** `handleCreateWorkspace` calls `callerCanGrantPermissions(p, models.AllPermissions())`, so a custom role holding only `workspace:manage` cannot create a workspace and become Owner. | `internal/api.TestWorkspaceManageOnlyRoleCannotCreateWorkspace`, `TestWorkspaceCreateAndList` |
| System roles are immutable | `handleUpdateRole` rejects `existing.IsSystem`; `UpdateWorkspaceRole` and `DeleteWorkspaceRole` return `store.ErrSystemRole`; system role names are reserved on create/update. | `internal/api.TestCustomRoleCRUD`; `internal/store/sqlite.TestWorkspaceRoleCRUD` |
| Last-owner protection | `UpsertWorkspaceMember` and `DeleteWorkspaceMember` return `store.ErrLastOwner`; `acceptInvite` refuses to demote the last owner; `DeleteWorkspace` refuses `ErrLastWorkspace`. | `internal/store/sqlite.TestWorkspaceMembersAndGuards`, `TestDeleteWorkspaceMemberRevokesPinnedTokens`; `internal/api.TestCustomRoleCRUD`, `TestLastOwnerInviteAcceptDoesNotBurnInvite` |
| Privilege checks and RBAC mutations commit atomically | `UpdateWorkspaceMemberAuthorized`, `DeleteWorkspaceMemberAuthorized`, `CreateWorkspaceRoleAuthorized`, `UpdateWorkspaceRoleAuthorized`, `DeleteWorkspaceRoleAuthorized`, `CreateWorkspaceInviteAuthorized`, and `DeleteWorkspaceInviteAuthorized` run in `withImmediateTx` (`BEGIN IMMEDIATE`), resolving actor permissions and current/proposed role state inside the same write transaction. Authorized role expansion fails closed with `ErrRoleHasPendingInvites` while active pending invites for the role exist, rejecting the mutation rather than revoking invites; the legacy declarative `UpdateWorkspaceRole` path revokes unaccepted invites on expansion. | `internal/store/sqlite.TestAuthorizedMemberMutations`, `TestAuthorizedRoleMutations`, `TestAuthorizedInviteMutations`, `TestAuthorizedActorPermissionResolution`, `TestAuthorizedCallerDowngradeRace`, `TestUpdateWorkspaceRoleExpansionRevokesPendingInvites`, `TestAcceptWorkspaceInviteRejectsExpiredAfterExpansion`; `internal/api.TestWorkspaceAdminCannotEscalatePrivileges`, `TestWorkspaceRoleExpansionBlockedByPendingInvite`; `internal/config.TestReconcileDeclarativeRoleExpansionRevokesPendingInvites` |

### I3. Auth, OAuth 2.1, and pairing concurrency / state machines

| Sub-property | Enforcement | Regression tests |
| --- | --- | --- |
| Auth codes are validated before consume, then exchanged atomically | `oauthTokenAuthorizationCode` checks `UsedAt`, expiry, client, redirect URI, and PKCE before calling `ExchangeOAuthAuthCode`, which atomically executes `UPDATE oauth_auth_codes ... WHERE used_at IS NULL` (`RowsAffected == 1`) and `INSERT INTO oauth_tokens` in one SQLite transaction. A bad PKCE verifier does not burn the code. | `internal/api.TestOAuthBadPKCEDoesNotBurnAuthCode`, `TestOAuthConcurrentAuthCodeExchangeSucceedsOnce`; `internal/store/sqlite.TestGetOAuthAuthCodeReadDoesNotConsume`, `TestOAuthFlowSingleUseAndTokens` |
| Auth-code replay revokes tokens minted from that code | On `UsedAt != nil` beyond `oauthReplayGrace` (with matching `client_id`), `revokeOAuthCodeTokens` calls `RevokeOAuthTokensByAuthCodeHash` and writes an audit record scoped to `ac.WorkspaceID`; migration 7 adds `auth_code_hash`. Concurrent losers fail cleanly without revoking the winner's token. | `internal/api.TestOAuthAuthCodeReplayRevokesMintedTokens`, `TestOAuthConcurrentAuthCodeExchangeSucceedsOnce`; `internal/store/sqlite.TestRevokeOAuthTokensByAuthCodeHash` |
| Refresh rotation is single-use and reuses revoke the whole family | `oauthTokenRefresh` rejects a revoked token and calls `RevokeOAuthTokenFamily`; a successful refresh revokes the old row and mints a new pair with the same `FamilyID`. Migration 7 adds `family_id` and backfills pre-upgrade refresh-bearing rows. | `internal/api.TestOAuthRefreshReuseRevokesTokenFamily`; `internal/store/sqlite.TestRevokeOAuthTokenFamilyIsolatesFamilies`, `TestOAuthFlowSingleUseAndTokens` |
| Invite acceptance is one transaction, including role match, last-owner guard, and expiry | `sqlite.(*SQLiteStore).AcceptWorkspaceInvite` reads the invite, checks `accepted_at`, workspace, expiry, `inviteRole == roleID`, and `ErrLastOwner` protection, claims the invite with a conditional update, verifies role/user existence, and upserts membership in one transaction. | `internal/store/sqlite.TestAcceptWorkspaceInviteAtomicity`; `internal/api.TestLastOwnerInviteAcceptDoesNotBurnInvite`, `TestWorkspaceInviteFlowAndPermissions` |
| Pairing poll delivers exactly one agent token | `handlePairPoll` issues a token, upserts the host, then `ConsumeHostPairing` performs a conditional `UPDATE ... WHERE status = approved AND secret_hash = ?`; a losing concurrent poll deletes its orphan host and returns `410`. | `internal/api.TestWorkspaceBoundPairingIsolationAndSingleConsume`, `TestHostPairingEndToEnd`, `TestHostPairingRejectionAndPollSecret`; `internal/store/sqlite.TestHostPairingLifecycle` |
| Webhook MCP tokens are case-scoped, read-only, HTTPS-destination-bound, and hard-capped at 15 minutes | `auth.MaxWebhookTokenTTL = 15 * time.Minute`; `MintCaseWebhookMCPToken` fails closed without a case or HTTPS destination URL, and checks the active case version and trigger finding at mint time while atomically binding the token to the active case, webhook revision/destination, delegator, and canonical resource. Tokens carry no scopes or refresh token; `VerifyOAuthToken` rejects lifetimes over the cap, denies `tools/call`, allows only the bound case resource and evidence URI, rejects workspace switching, and revalidates live case, webhook, and delegator state on every request. | `internal/auth.TestWebhookMCPTokenDelegationMintAndRevalidation`; `internal/webhooks.TestDispatcherCaseTokenDeliverySigningAndRevocation`; `internal/mcp.TestCaseBoundTokenResourceSecurity`, `TestCaseWakeupDeliveredTokenScopesBothProtocols` |
| Agent token rotation is an optimistic dual-slot state machine | Migration 20 adds `previous_agent_token_hash`, `previous_agent_token_expires_at`, and `agent_token_generation` with CHECK constraints, a partial unique index, and cross-slot conflict triggers. `RotateHostToken` requires `expected_generation`, supports `overlap`, `immediate`, and `replace_pending` modes with 60 to 3600 second grace, and requires governance audit data (either prebuilt parameters or an audit builder). `VerifyAgentToken` accepts the current or unexpired previous slot in constant time; a committed heartbeat or snapshot authenticated with the new primary clears the previous slot and emits `host.token.confirm` once. Token operations require `hosts:rotate-token` and a trusted transport: HTTPS, or direct unforwarded loopback plaintext HTTP (loopback peer, not a trusted proxy, and no `X-Forwarded-Proto`, `X-Forwarded-For`, or `Forwarded` headers). | `internal/store/sqlite.TestHostTokenMigrationV20FreshUpgradeAndRoleBackfill`, `TestHostTokenConstraintsTriggersAndUpsertPreservation`, `TestHostTokenConfirmOnHeartbeatAndSnapshot`, `TestHostTokenConfirmClearsExpiredUnprunedPreviousSlot`; `internal/auth.TestVerifyAgentTokenDualSlotLifecycleAndSideEffects`; `internal/api.TestHostTokenAuthzAndRBAC`, `TestHostTokenLifecycleAndValidation`, `TestHostTokenAutoConfirmAndFailureRollback`, `TestHostTokenConcurrencyRace`, `TestHostTokenRequiresTrustedTransport` |
| Pairing creation enforces atomic per-workspace and global quotas | `CreateHostPairingForCaller` prunes expired pending/approved rows (15-minute retention) and checks pending counts inside one `withImmediateTx` (`BEGIN IMMEDIATE`) transaction. Caps are 256 pending per workspace and 4096 global, with unauthenticated callers capped at 192 per workspace and 3072 global so 64 and 1024 slots remain reserved for authenticated REST pair starts by `hosts:enroll` callers. | `internal/store/sqlite.TestHostPairingCapacityPerWorkspace`, `TestHostPairingCapacityGlobal`, `TestHostPairingUnauthorizedReservedCapacityPerWorkspace`, `TestHostPairingUnauthorizedReservedCapacityGlobal`, `TestHostPairingConcurrentCapacity`; `internal/api.TestPairingCapacityQuotaAndRecovery`, `TestPairingReservedQuotaForAuthorizedCallers` |
| OAuth/invite CSRF is session-bound and fail-closed on device approval | `issueCSRFToken` signs the nonce bound to the pending or current session cookie hash; `verifyCSRFToken` requires the cookie and form token to match and verifies the signature. Device approval requires an explicit `approve`/`deny` decision and sets the session cookie only after validation passes. | `internal/api.TestOAuthCSRFIsRequired`, `TestOAuthDeviceApproveRequiresExplicitDecision`, `TestInviteAcceptancePage` |
| JSON auth endpoints reject simple-request CSRF | `rejectUnsafeAuthRequest` rejects `Sec-Fetch-Site: cross-site` and form/text/multipart content types on setup/login, before body decoding. | `internal/api.TestAuthEndpointsRejectCSRFSimpleRequests` |
| Argon2id work is concurrency-capped across login, setup, and invite acceptance | `argonMaxConcurrent = 8`, `acquireArgonSlot` enforces a 2-second wait and returns `auth.ErrAuthBusy` in `Login`, `AuthenticateCredentials`, `SetupAdmin`, `CreateUserWithPassword`, and `VerifyPasswordContext`; handlers map `ErrAuthBusy` to `429` with `Retry-After: 2`. | `internal/auth.TestSaturatedArgonSlotsReturnBusy`, `TestCanceledContextDoesNotWaitForArgonSlot`, `TestPasswordHashing` |
| Universal tiered rate limiting with verified-principal isolation | `rateLimitMiddleware` wraps the entire mux across 5 tiers (`auth`, `pairing`, `public`, `agent`, `api`); unverified/forged `Authorization` headers and cookies always fall back to the single per-IP bucket (zero bypass or bucket spray); verified principals on `agent`/`api` get isolated buckets behind an outer 4x per-IP NAT ceiling; `429` carries `Retry-After` and every response carries `X-RateLimit-Limit` / `X-RateLimit-Remaining`. | `internal/api.TestRateLimitTiersRejectAndAdvertiseHeaders`, `TestClassifyRateLimitTierCoversRoutes`, `TestRateLimitForgedCredentialsCannotBypassIPLimit`, `TestRateLimitVerifiedPrincipalsGetIndependentBuckets`, `TestRateLimitIgnoresSpoofedForwardedForFromUntrustedPeer`, `TestRateLimitBucketMapIsBounded`, `TestHandlerAppliesRateLimitMiddleware` |
| Expired auth/pairing artifacts are pruned periodically | `PruneExpiredOAuthArtifacts` deletes expired auth/device codes and tokens revoked or expired >7 days ago; `PruneExpiredHostPairings` deletes expired pending and unpolled approved pairings. `cmd/vulnfrog/hub.go` runs `runAuthArtifactPruner` every 15 minutes. | `internal/store/sqlite.TestPruneExpiredOAuthArtifacts`, `TestPruneExpiredHostPairings`; `cmd/vulnfrog/hub.go` (`runAuthArtifactPruner`) |

### I4. SSRF, injection, XSS, and DoS resilience

| Sub-property | Enforcement | Regression tests |
| --- | --- | --- |
| One egress policy with DNS-rebinding-safe IP pinning | `netutil.EgressPolicy.DialContext` resolves the host, rejects any blocked candidate, dials a pinned IP, and `dialPinned` re-checks `conn.RemoteAddr()` after connect. | `internal/netutil.TestDialContextBlocksMetadata`, `TestEgressPolicyIsBlockedAddr`, `TestStrictPublicBlocksLoopback`, `TestDefaultWebhookAllowsLoopback` |
| IPv4-mapped IPv6 and zone identifiers are normalized | `ParseAddr` strips brackets and `%zone` and calls `Unmap()`; `IsBlockedMetadataAddr` uses `WithZone("").Unmap()`. | `internal/netutil.TestParseAddr`, `TestIsBlockedMetadataAddr`, `TestValidateURL` (mapped IPv6, zone IPv6, NAT64) |
| Metadata, Azure VIP, multicast, broadcast, and link-local targets are blocked | `metadataAddrSet` and `IsBlockedMetadataAddr` cover `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `192.0.0.192`, `168.63.129.16`, `fd00:ec2::254`, and `fd20:ce::254`, plus unspecified/link-local/multicast/broadcast. | `internal/netutil.TestIsBlockedMetadataAddr`, `TestIsBlockedMetadataHost`; `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking` |
| Redirects are not followed by default and are revalidated when enabled | `EgressPolicy.Client` sets `CheckRedirect` to `http.ErrUseLastResponse` when `FollowRedirects` is false; otherwise it re-runs `ValidateURL` and stops after 5 redirects. | `internal/netutil.TestClientRedirects`, `TestFollowRedirectsRevalidatesTarget`; `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking`; `internal/webhooks.TestDispatcherAirgapModeBlocksAllEgress` |
| Environment proxies cannot bypass the policy | `Transport` sets `Proxy = nil` unless `ProxyFromEnv` is explicitly true; `DefaultWebhookEgressPolicy` sets `ProxyFromEnv: false`. | `internal/netutil.TestTransportPreservesDefaults` |
| Unified signed webhooks, case links, and declarative config all validate egress and input | `webhooks.ValidateWebhookWithPolicy` (wired into both REST and MCP save paths), `webhooks.Dispatcher`, `api.createCaseLinkRequest` URL validation, and `config/declarative.go` call `netutil.DefaultWebhookEgressPolicy().ValidateURL` or reject dangerous URL/header/secret inputs. | `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking`; `internal/api.TestWebhooksAPICRUDRBACMaskingTestAuditAndOutbox`; `internal/api.TestCaseExternalLinksAPICRUDValidationRBACAndAudit`; `internal/config.TestReconcileDeclarativeRejectsMappedMetadataEgress` |
| POA&M CSV neutralizes formula injection, including invisible prefixes | `compliance.sanitizeCSVCell` trims Unicode space, ZWSP, BOM, and controls before checking `= + - @`, tab, CR, LF, VT, FF, and prefixes the original value with `'`. | `internal/compliance.TestRenderPOAMCSVNeutralizesFormulas`, `TestSanitizeCSVCellInvisibleFormulaPrefixes`, `TestRenderPOAMCSVInvisibleFormulaPrefixesRoundTrip` |
| OAuth pages and reports are XSS-safe | `internal/api/oauth_templates.go` uses `html/template` and sets `default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'` on all OAuth HTML pages, plus `form-action 'self'` except on consent with a validated callback. HTML responses include `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`. `cmd/vulnfrog/report.go` uses `html/template`, emits no external URLs, and escapes injected payloads. | `internal/api.TestOAuthAuthorizeRejectsInvalidClientOrRedirect`, `TestOAuthCSRFIsRequired`; `cmd/vulnfrog.TestReportHTML`, `TestReportTemplateCaseInsensitiveFamilyStatus` |
| Compressed and decompressed bodies are capped | `api.readMaybeGzipJSON` applies `http.MaxBytesReader` to the compressed body and a separate `io.LimitReader` to the gzip stream; logs and runtime ingest share the helper. | `internal/api.TestRuntimeCompressedBodyOverLimit`, `TestAgentLogsRejectsOversizedAndUnauthenticated` |
| Server-side snapshot package cardinality is capped | `handleIngestSnapshot` rejects more than 10,000 packages or 10,000 container packages with `413`. | `internal/api.TestIngestSnapshotRejectsOversizedPackageLists` |
| OSV, EPSS, behavioral, and rate-limiter caches are bounded | `OSVClient` uses `osvMaxCacheEntries` and `evictCacheLocked`; `TriageEngine` uses `maxEPSSCacheEntries`; `BehavioralEngine` prunes idle hosts and caps alert maps; `rateLimiter.makeRoom` sweeps/evicts above `max_buckets`. | `internal/analyzer.TestOSVCachesStayBoundedUnderHighCardinality`, `TestOSVCacheSweepsExpiredBeforeEvictingLive`, `TestTriageEPSSCacheStaysBounded`; `internal/ebpf.TestBehavioralEngineBoundedHosts`, `TestCapAlertTimesEvictsOldest`, `TestBehavioralEngineEventsCapped`; `internal/api.TestRateLimitBucketMapIsBounded` |
| Arbitrary CVE IDs cannot amplify EPSS requests | `triage.cveIDPattern` requires `^CVE-\d{4}-\d{4,}$` before `fetchEPSS`; invalid IDs return without a request. | `internal/analyzer.TestTriageEPSSRejectsInvalidCVEIDs` |

### I5. Agent read-only and lightweight guarantees

| Sub-property | Enforcement | Regression tests / gates |
| --- | --- | --- |
| Writes are limited to the agent state directory | The binary's default `--state-file` is `/var/lib/vulnfrog/agent.token`; the shipped unit overrides it to `/var/lib/vulnfrog-agent/agent.token`. `saveAgentToken` creates a temp file beside it, `0600`, fsync, and atomic rename. The log cursor defaults to the same directory. The unit sets `StateDirectory=vulnfrog-agent`, `StateDirectoryMode=0750`, `ReadWritePaths=/var/lib/vulnfrog-agent`, and `ProtectSystem=strict`. | `deploy/systemd/vulnfrog-agent.service`; `cmd/agent.TestAgentTokenStateRoundTrip`, `TestLoadAgentTokenMissing`, `TestCollectAndShipLogsPersistsCursorOnSuccess`; code inspection of `saveAgentToken` |
| Upgrade is opt-in and cannot install an unverified or partial binary | `vulnfrog-agent upgrade` is an explicit subcommand (no timer). `runUpgrade` rejects non-loopback plaintext `http://` unless `--sha256` is explicitly provided, blocks HTTPS→HTTP redirect downgrades, requires a SHA-256 digest from `SHA256SUMS` or `--sha256`, caps downloads at 128 MiB, verifies ELF/Mach-O magic, fsyncs, sets `chmod 0755` only after verification passes, and atomically renames. `--dry-run` stops before replacement. | `cmd/agent.TestUpgradeReplacesTargetAtomically`, `TestUpgradeChecksumMismatchLeavesTargetUntouched`, `TestUpgradeRejectsInvalidBinaryMagic`, `TestUpgradeDryRunLeavesTargetUntouched`, `TestUpgradeExplicitSHA256WithoutSumsEndpoint`, `TestUpgradePlaintextHTTPPolicy`, `TestUpgradeClientBlocksHTTPSDowngrade` |
| `/etc/shadow` hashes and private keys never enter output | `CountEmptyPasswordAccounts` reads `/etc/shadow` only to count entries with an empty password field and retains no usernames or hashes. No collector emits private key material; TLS collection parses certificate metadata only, and FIM stores SHA-256 and metadata only. | `internal/collectors.TestCountEmptyPasswordAccounts`, `TestCollectFIMPathsHashesWithoutContents`, `TestCollectFIMPathsMaxSize` |
| Collector subprocesses cannot inherit `VULNFROG_*` secrets | `collectors.safeCommandEnv` drops `VULNFROG_*` (case-insensitive) and resets `PATH` to `/usr/sbin:/usr/bin:/sbin:/bin`; `commandContext` resolves binaries from safe directories. | `internal/collectors.TestSafeCommandEnvStripsVulnfrogSecrets`, `TestRunCommandCappedCapsOutput` |
| Collector stdout, Docker, TLS, and FIM reads are bounded | `runCommandCapped` uses `maxCommandOutputBytes` (4 MiB); Docker uses `maxDockerResponseBytes` (4 MiB); TLS cert reads use `maxTLSCertBytes` (256 KiB) and `maxTLSCertFiles` (128); FIM hashing stops at `MaxFIMFileSize` (4 MiB). | `internal/collectors.TestRunCommandCappedCapsOutput`, `TestCappedBufferTruncationTrimsToStanzaBoundary`, `TestParseProcessListCaps`, `TestCollectFIMPathsMaxSize` |
| Log collection is bounded and time-limited by the agent | `CollectLogs` defaults to 512 KiB and 200 events per pass; `collectAndShipLogs` wraps it in `context.WithTimeout(ctx, 15*time.Second)`. | `internal/collectors.TestCollectLogsMaxBytesBound`, `TestCollectLogsMaxEventsBound`, `TestCollectLogsOversizedLineAdvances`; timeout is code-inspected in `cmd/agent/main.go` |
| The agent links no server, SQLite, or control-plane package | `go list -deps ./cmd/agent` is clean; CI enforces it. | `.github/workflows/ci.yml` "Agent dependency isolation" step |

### I6. Host tags, MCP prompts, and supply-chain gates (v0.10.2 delta)

| Sub-property | Enforcement | Regression tests / gates |
| --- | --- | --- |
| Host tags are workspace-scoped posture data, never cross-tenant | Tag reads/writes resolve the host through the caller's workspace before mutation; the REST handler under `/api/v1/hosts/{id}/tags` reuses the same `ResolvePrincipalWorkspace` path as host detail. Findings tag filters run in SQL inside the workspace query; `hosts`, `overview`, `compliance`, `crypto`, and MCP read tools filter post-query within the workspace-scoped host list (never cross-tenant). | `internal/api.TestHostTagPermissions`, `TestTagFiltersAcrossEndpoints`; `internal/mcp.TestTagFiltering`; `internal/store/sqlite.TestListFindingsTagFilters`, `TestHostTagsAgentSyncAndServerOverrides` |
| Tag keys and values are validated and bounded | `models.ValidateHostTagKey` requires a 1-64 byte key from `[A-Za-z0-9_.:/+-]`; `ValidateHostTagValue` allows up to 128 runes, valid UTF-8, and no control characters; `ValidateHostTags` caps a host at 32 tags. Agent-reported `tags:` / `VULNFROG_AGENT_TAGS` / `--tag` values pass through `ParseTagPairs` / `ValidateHostTags` on ingest, and migration 9's backfill skips invalid pairs and caps at 32 tags. | `internal/models.TestValidateHostTagKey`, `TestValidateHostTagValue`, `TestValidateHostTagsLimits`, `TestParseTagPairs`; `internal/api.TestHostTagEndpointsAndAudit`, `TestAgentSnapshotTagMergeSemantics` |
| Server overrides are protected from agent sync | `host_tags.source` separates agent rows from server rows. Agent snapshot sync (`SyncAgentHostTags`) updates/prunes only `source = 'agent'` rows and caps excess agent keys so server overrides survive and never break snapshot ingestion. `DeleteHostTag` / `untag` removes the key from `host_tags` (if the agent still reports that key, its baseline reappears on the next snapshot). `GET /api/v1/hosts/{id}/tags` and host detail expose the merged effective tag map. | `internal/store/sqlite.TestHostTagsAgentSyncAndServerOverrides`, `TestHostTagsSyncCapsExcessAgentKeys`, `TestUpsertHostSyncsAgentTagsWithoutClobberingServer`, `TestSetHostTagsReplacesServerTags`, `TestUpdateHostTagsSetUnsetAndLimit`, `TestDeleteHostTag`; `internal/api.TestAgentSnapshotTagMergeSemantics` |
| Tags survive moves and cascade with host deletion | `MoveHost` carries `host_tags` into the target workspace in the same transaction; `DeleteHost` removes tag rows through the foreign-key cascade, so no orphan labels survive a moved or deleted host. | `internal/store/sqlite.TestMoveHostMovesTags`, `TestDeleteHostCascadesTags` |
| Legacy tags migrate without widening trust | Migration 9 backfills only tags that pass current key/value validation (clamped to 32 per host) and marks them `source = agent`; invalid legacy keys or values are dropped rather than normalized into an unexpected form. | `internal/store/sqlite.TestHostTagsMigrationV9Backfill` |
| Every tag mutation is audited | `PUT` and `PATCH` on `/api/v1/hosts/{id}/tags`, `DELETE` on `/api/v1/hosts/{id}/tags/{key...}`, `vulnfrog host tag\|untag`, and the `set_host_tags` MCP tool append a governance audit event (`source: "audit"`, `category: "host.tags.update"`) carrying actor, transport, resource type/id, and outcome. | `internal/api.TestHostTagEndpointsAndAudit`; `internal/mcp.TestSetHostTags` |
| Tag mutation requires the host-management permission | The REST mutation routes and `set_host_tags` require `hosts:enroll`; a `hosts:read` key is rejected with `403`. Read filters need only the read permission of the endpoint they refine (`hosts:read`, `findings:read`, `compliance:read`). | `internal/api.TestHostTagPermissions`; `internal/mcp.TestEveryPermissionGatedToolRequiresItsPermission` |
| MCP prompts are advisory and unprivileged | `prompts/list` and `prompts/get` return static/templated plan text only; they never execute a tool or mint a credential on their own. Every subsequent tool call runs through the normal permission and workspace checks. Prompt arguments are plain strings and are not concatenated into SQL or shell. | `internal/mcp.TestMCPPrompts` |
| Release and CI workflows are SHA-pinned | Every `uses:` reference in `.github/workflows/ci.yml`, `release.yml`, and `vulncheck.yml` is pinned to a full 40-char commit SHA with the human-readable version in a comment. Workflow permissions are least-privilege (`contents: read` by default; `binaries` has `contents: write`; `id-token: write` on `binaries`, `docker`, `docker-agent`, and `helm`; `attestations: write` on `binaries`, `docker`, and `docker-agent`; `packages: write` on `docker`, `docker-agent`, and `helm`). | Manual workflow review; `.github/workflows/*.yml` `uses:` refs |
| Release artifacts carry SLSA v1.0 Build L2 provenance | The release jobs (`binaries`, `docker`, `docker-agent`, `helm`) publish the release inventory. `binaries` and `docker`/`docker-agent` generate **SLSA v1.0 Build L2** provenance with `actions/attest-build-provenance` for all 10 `GOFIPS140=v1.0.0` binaries, 8 Linux `.deb`/`.rpm` packages, 10 per-binary CycloneDX 1.6 SBOMs, optional OpenVEX v0.2.0, `SHA256SUMS` + Cosign bundle, the multi-arch server GHCR image (`ghcr.io/lilfrogdev/vulnfrog`), and the multi-arch `vulnfrog-agent` GHCR image (`ghcr.io/lilfrogdev/vulnfrog-agent`, with per-platform CycloneDX SBOM attestations). `helm` pushes and keyless-Cosign-signs the OCI Helm chart (`oci://ghcr.io/lilfrogdev/charts/vulnfrog`) for stable tags. **SLSA v1.0 Build L3** requires an isolated, trusted reusable builder workflow and is not claimed. `gh attestation verify` succeeds for the binary and image artifact classes. | `.github/workflows/release.yml` attest and sign steps; `docs/SECURITY_AUDIT.md` §3.5, §13 |

### I7. Pure-Go OIDC SSO (v0.10.3 delta)

| Sub-property | Enforcement | Regression tests |
| --- | --- | --- |
| Zero new module dependencies; stdlib-only OIDC crypto | `internal/auth/oidc.go` imports `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/sha256`/`sha512`, `crypto/fips140`, `crypto/subtle`, `net/http`, and `net/url`, plus `internal/netutil`; `go.mod` is unchanged, so `go mod tidy` would be a no-op and the agent dependency-isolation gate still passes. | `internal/auth.TestOIDCConstructor`, `TestOIDCVerifyAlgorithms`; `go list -deps ./cmd/agent` CI gate |
| FIPS 140-3 strict enforcement under `GODEBUG=fips140=only` | `fips140.Enforced()` rejects `alg: EdDSA` in `VerifyIDToken` and refuses Ed25519 JWKs in `parseOIDCJWK`/`verifyOIDCSignature`. This is a conservative Vulnfrog project policy restricting strict-mode OIDC ID tokens to the RSA and ECDSA families; the Go Cryptographic Module v1.0.0 / CMVP #5247 itself includes EdDSA. The shared `netutil.ClientTLSConfig()` supplies the PQC/FIPS curve set for IdP TLS, and the transaction cookie uses AES-256-GCM through `cipher.NewGCMWithRandomNonce`. | `internal/auth.TestOIDCEdDSA`, `TestOIDCVerifyAlgorithms`; `GODEBUG=fips140=only` suite gate |
| Discovery issuer exact-match and HTTPS enforcement | `NewOIDCClient` and `validateOIDCEndpoint` require `https` unless the host is loopback or `allow_insecure_http` is explicitly set; `fetchDiscovery` requires `doc.Issuer` to match `issuer_url` exactly (trailing slash normalized) and validates `authorization_endpoint`, `token_endpoint`, `jwks_uri`, and `userinfo_endpoint` before use. | `internal/auth.TestOIDCDiscovery`, `TestOIDCDiscoveryIssuerMismatch`, `TestOIDCDiscoveryInsecureEndpoint`, `TestOIDCDiscoveryMissingEndpoints`; `internal/config.TestLoadHubConfigOIDCValidationRejectsPlainHTTPIssuer`, `TestLoadHubConfigOIDCValidationAllowsLoopbackHTTP` |
| SSRF/metadata egress protection and bounded reads | The default client is `netutil.DefaultWebhookEgressPolicy().Client(10*time.Second, netutil.ClientTLSConfig())`: metadata, link-local, multicast, broadcast, and Azure VIP targets are blocked, DNS results are pinned to the vetted IP, redirects are not followed, and environment proxies are ignored. Every discovery, JWKS, token, and userinfo read is capped at `oidcMaxBody` (256 KiB) with `io.LimitReader` plus an explicit length check. | `internal/auth.TestOIDCDiscoveryOversizedBody`; `internal/netutil` egress suite; `internal/config.TestLoadHubConfigOIDCDefaults` |
| JWKS singleflight coalescing and rate-limited `kid`-miss rotation | `discInflight` and `keysInflight` channels coalesce concurrent discovery/JWKS fetches; a successful set is cached for `oidcJWKSTTL` (1 hour); an unknown `kid` triggers at most one forced refresh per `oidcJWKSMinRefresh` (30 seconds), so forged tokens cannot hammer the IdP into a DoS. | `internal/auth.TestOIDCKeyRotation`, `TestOIDCConcurrentKidMissCoalesces` |
| Strict ID token verification | `supportedOIDCAlg` allows only `RS256/384/512`, `PS256/384/512`, `ES256/384/512`, and `EdDSA`; `alg=none` and HMAC downgrades are rejected. `iss` must equal discovery, `aud` must contain `client_id` (multi-audience tokens require `azp`), `exp` is mandatory, `nbf`/`iat` tolerate at most 60 seconds of skew, `nonce` is compared with `subtle.ConstantTimeCompare`, `email_verified` must be a JSON boolean, and a `userinfo` fallback must return the same `sub`. | `internal/auth.TestOIDCVerifyAlgorithms`, `TestOIDCRejections`, `TestOIDCPKCERejectedByTokenEndpoint`, `TestOIDCUserInfoFallback`, `TestOIDCStartAuth` |
| Encrypted single-use `vf_oidc_tx` cookie and open-redirect blocking | The transaction cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` behind HTTPS, sealed with AES-256-GCM (`cipher.NewGCMWithRandomNonce`), and cleared immediately on callback. `return_to` rejects protocol-relative `//`, backslash `/\` forms, absolute URLs to other hosts, and control characters, so a successful login cannot be steered to an attacker origin. | v0.10.3 `internal/api` OIDC callback, cookie-tamper, and `return_to` tests |
| Identity linking and takeover prevention | Migration 10 adds `auth_provider`, `oidc_issuer`, and `oidc_subject`, plus the partial unique index `ux_users_oidc_identity` on `(oidc_issuer, oidc_subject) WHERE oidc_subject != ''`. `GetUserByOIDCIdentity` and `LinkUserOIDCIdentity` bind by issuer+subject, not email, so a rename at one IdP or a second IdP cannot claim an existing account; linking is allowed only to a verified email and preserves the local `password_hash` and `auth_provider = 'local'`. | `internal/store/sqlite.TestIdentityLinkingMigrationV10`, `TestOIDCIdentityLinking` |
| Password-login lockdown and auth-tier rate limiting | OIDC-provisioned users carry no local password hash and are rejected by password login. `disable_password_login: true` returns HTTP `403` on password endpoints while API keys and local CLI bootstrap (`server init`, `server auth approve`) still work. OIDC login/callback/device routes are classified in the existing `auth` rate-limit tier (20/min, burst 10). | `internal/auth.TestOIDCResolveAccess`; v0.10.3 `internal/api` password-lockdown tests; `internal/api.TestClassifyRateLimitTierCoversRoutes` |
| Secret-free SSO audit events | Each attempt appends `auth.sso.login` or `auth.sso.denied` to the external `logstore.LogStore` with action, actor, `transport: "oidc"`, issuer, subject, mapped role, and outcome; tokens, authorization codes, ID-token assertions, and client secrets are never recorded. There are still zero raw audit tables in SQLite (CI gate). | v0.10.3 `internal/api` SSO audit tests; `.github/workflows/ci.yml` raw-audit-table gate |

### I8. MCP Events (SEP-3415) authorization, payloads, and streaming bounds

| Sub-property | Enforcement | Regression tests |
| --- | --- | --- |
| Event payloads are ID-only and minimal | Every catalog event (`runtime.detected`, `fim.changed`, `attack_path.opened`, `cve.kev`, `finding.critical`) emits a `<= 1 KiB` payload built from a trusted enum/rule allowlist with zero hostnames, evidence, paths, command lines, or secrets, mitigating data leakage and indirect prompt injection. | `internal/mcp.TestMinimalEventPayload`, `TestEventPayloadCatalogAndIdentifierValidation`; `internal/store/sqlite/signals_test.go` |
| Event cursors are purpose-bound and tamper-evident | Opaque AES-256-GCM cursors bind `workspace_id`, canonical subject, event name, args hash, and sequence, preventing cross-workspace/cross-principal replay and tampering (invalid cursors return `-32602`). | `internal/mcp.TestEventCursorSecurity`, `TestEventsPollValidationAndArguments` |
| Event storage preserves the SQLite raw-log invariant | Migration 17 (`mcp_signal_heads`, `mcp_signals`) stores only bounded signals and heads, preserving the zero-raw-log SQLite invariant; host replay rows are purged on host deletion and move, and history is bounded to 24h, 2,000 rows per workspace+kind, and 10,000 rows per workspace. | `internal/store/sqlite/signals_test.go`; raw-audit-table CI gate |
| Stream push is authenticated and bounded | Origin validation rejects untrusted origins with `403`; auth and quota checks run before SSE starts (8/principal, 64/workspace, 256/server -> `-32025`); `auth.AuthenticateRequest` re-authenticates live before batches and heartbeats (revocation/expiry/role loss emits `notifications/events/terminated` with `-32024`); writes use rolling 5s deadlines with gzip bypass; non-blocking coalesced notifications ensure slow consumers cannot stall ingest. | `internal/mcp.TestOriginValidation`, `TestStreamActiveHeartbeatEventAndResume`, `TestStreamGapDuringDelivery`, `TestStreamTokenExpiryRevocationAndRoleLoss`, `TestStreamConcurrentLimitsAndSlotRelease`, `TestStreamSlowConsumerCannotBlockIngest`, `TestStreamNoGzipAndRollingWriteDeadline`, `TestStreamDisconnectAndGracefulShutdown`; `cmd/vulnfrog.TestMCPStdioConcurrentStreamsAndToolCalls`, `TestMCPStdioCancellationAndEOF`, `TestMCPStdioStreamingOAuthRefreshAndFrameBounds` |
| Webhook subscriptions remain disabled | `events/subscribe` requests are rejected with `-32026` (`Unsupported feature: delivery mode not supported`). | `internal/mcp.TestProtocolAndHeaderValidation` |

### I9. v0.20.0 transport, credential, and remediation invariants

| Sub-property | Enforcement | Regression tests / gates |
| --- | --- | --- |
| Inbound, outbound, agent, and CLI TLS floors are independent and validated | `netutil.ParseTLSMinVersion` / `NormalizeTLSMinVersion` default to `1.2` and accept only `1.2` or `1.3`; `ClientTLSConfigWithMinVersion` and `ServerTLSConfigWithMinVersion` clamp at TLS 1.2. `server.tls.min_version`, `server.tls.outbound_min_version`, `agent.tls_min_version`, and CLI `tls_min_version` reject invalid values. Outbound clients for OSV/KEV/EPSS, unified signed webhooks, OIDC, and S3 Parquet uploads all receive the configured floor; logstore HTTP clients cannot silently fall back below it. | `internal/config.TestLoadHubConfigTLSMinVersionDefaults`, `TestLoadHubConfigTLSMinVersionYAML`, `TestLoadHubConfigTLSMinVersionRejectsInvalid`, `TestLoadAgentConfigTLSMinVersionYAML`, `TestLoadAgentConfigTLSMinVersionRejectsInvalid`; `internal/analyzer.TestOSVClientTLSMinVersion`, `TestTriageEngineTLSMinVersion`; `internal/logstore.TestS3ParquetStoreTLSMinVersion`, `TestLogHTTPClientFallbackAndCustomClientTLSFloor`; `internal/auth.TestOIDCTLSMinVersion`; `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking`; `cmd/agent.TestNewClientTLSMinVersionDefaultsAndEnforcement`, `TestAgentCLITLSMinVersionPrecedence`; `cmd/vulnfrog.TestNewServerTLSConfigTLS13Enforcement`, `TestNewACMEAutocertManagerOutboundMinVersion`, `TestLoginPreservesSavedTLSMinVersion` |
| `InsecureSkipVerify` is allowlisted at AST level | `internal/netutil/insecure_tls_guard_test.go` parses every non-test `.go` file with `go/parser` and fails if `InsecureSkipVerify` appears outside the four allowlisted functions (`internal/collectors/tls.go:probeTLSConfig`, `cmd/agent/client.go:NewClient`, `cmd/agent/upgrade.go:upgradeHTTPClient`, `cmd/vulnfrog/cmd_upgrade.go:upgradeHTTPClient`), if an allowlisted function has zero or duplicate matches, or if a match hides in a method, closure, parenthesized selector, or package-scope literal. | `internal/netutil.TestInsecureSkipVerifyAllowlist`, `TestFindInsecureSkipVerifyParenthesizedAndRange`, `TestInsecureTLSAllowlistDoesNotExemptMethodOrClosure`, `TestValidateInsecureTLSAllowlistRejectsStaleEntry`, `TestValidateInsecureTLSAllowlistRejectsDuplicateInAllowlistedFunction` |
| Offline bundle verification supports a 1 to 16 key P-256 keyring | `analyzer.ParseBundlePublicKeyringPEM` and `LoadBundlePublicKeyring` accept only strict `PUBLIC KEY` P-256 PKIX PEM blocks, bound input at 64 KiB, reject headers, trailing data, duplicate keys, non-P-256 keys, and more than `OfflineBundleMaxKeys` (16) keys. `BundleKeyring` stores defensive public-key copies keyed by SPKI SHA-256 `key_id`; verification selects the matching key. | `internal/analyzer.TestParseBundlePublicKeyringPEM`, `TestBundleKeyringRotation`, `TestBundleKeyringDefensivePublicKeyCopies`, `TestParseBundlePublicKeyPEMRejectsAmbiguousDER`; `cmd/vulnfrog.TestLoadStartupOfflineBundleMaxAgeAndKeyring` |
| Signed bundle freshness fails closed | `ValidateBundleFreshness` checks canonical UTC `signed_at`, rejects timestamps older than `max_age`, rejects timestamps more than `BundleMaxFutureSkew` (5 minutes) in the future, and treats `0` as disabled. Startup and hot reload enforce `offline_bundle_max_age`; configuring it without an offline bundle or without a pinned key/keyring aborts startup. Expiry surfaces consistently across REST, MCP, and scan evaluation. | `internal/analyzer.TestValidateBundleFreshnessClockBoundaries`, `TestLoadOfflineBundleIfChangedFreshnessAndRotation`; `internal/api.TestOfflineBundleExpiryEnforcementAcrossSurfaces`; `cmd/vulnfrog.TestLoadStartupOfflineBundleMaxAgeAndKeyring`, `TestServeTLSAndBundleFlags` |
| Unified signed webhook validation enforces HTTPS token destinations and reserved-header/secret bounds | `webhooks.ValidateTargetURLWithPolicy` requires HTTPS when `include_mcp_token` is true; `ValidateHeaders` caps header counts/sizes and blocks `X-Vulnfrog-*`, hop-by-hop, and reserved names; `ValidateWebhookWithPolicy` enforces a 16-byte minimum HMAC signing secret; payload builders scrub recognized secrets. | `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking`, `TestHMACSigningAndAntiReplay`, `TestPayloadFormatsAndOCSFValidation`, `TestDispatcherCaseTokenDeliverySigningAndRevocation` |
| `base_url` and `public_url` are origin-only; `trusted_proxies` fails startup validation | `netutil.ValidateBaseURL` accepts only `http`/`https` origins, rejects path, query, fragment, userinfo, control characters, whitespace, invalid ports, and malformed hosts, and strips a trailing slash. Config loading and serve startup validate both URLs; invalid `rate_limit.trusted_proxies` entries abort startup before opening the database. | `internal/netutil.TestValidateBaseURL`; `internal/config.TestLoadHubConfigPublicURL`, `TestValidateBaseURL`, `TestLoadHubConfigTrustedProxiesValidation`; `cmd/vulnfrog.TestValidateServeStartup`, `TestInitRejectsInvalidBaseURLBeforeOpeningDB`, `TestBaseURLFlagOverridesInvalidConfiguredBaseURL` |
| Prometheus metrics listener is disabled by default and loopback-only | `metrics.ValidateLoopbackAddr` accepts only literal `127.0.0.1` or `::1` with a numeric port in `1..65535`; `server.metrics_listen` is validated before database open and the dedicated listener serves `/metrics` in Prometheus text format with bounded label cardinality coercion. Non-loopback addresses are rejected. | `internal/metrics.TestValidateLoopbackAddr`, `TestPrometheusExpositionFormat`, `TestLabelCardinalityCoercion`, `TestHandlerRoutesAndMethods`; `cmd/vulnfrog.TestServeRejectsNonLoopbackMetricsListenBeforeDatabase`, `TestMetricsListenerServesBuildInfoAndShutsDown` |
| HKDF-SHA256 Stage 1 separates key purposes with dual readers | `internal/auth/local.go` derives 32-byte session HMAC, OAuth CSRF HMAC, OIDC transaction AEAD, and MCP cursor AEAD keys with distinct `vulnfrog/v2/...` info strings through `crypto/hkdf`. Stage 1 accepts v1 and v2 inputs but keeps v1 writers (`defaultTokenFormatVersion = tokenFormatV1` at `internal/auth/local.go:192`) unchanged and the default in v0.23.1 (v2 writers remain test-gated for a future release); cross-purpose and cross-version tokens are rejected, including prefixed or version-tagged masquerades. | `internal/auth.TestHKDFStage1FrozenVectors`, `TestHKDFStage1DefaultWriterIsV1`, `TestHKDFStage1RoundTripAndInterop`, `TestHKDFStage1CrossPurposeAndCrossVersionRejections`, `TestHKDFStage1CSRFValidation`, `TestHKDFStage1SessionRevocationParity`, `TestHKDFStage1IndependentV2Verification`, `TestHKDFStage1ConcurrentSharedInstances` |
| Verified closure requires fresh authoritative evidence and an ECDSA P-256 proof | `internal/cases` freezes case membership and predicates at deployment, blocks verification on membership drift, stale or pre-deployment evidence, non-authoritative or legacy collectors, failed/unknown predicates, or missing signing key. `internal/proof` verifies canonical `vulnfrog.proof.v1` payloads signed with `ECDSA-P256-SHA256-DER`. The proof row, `case.verified` audit event, and governance chain entry commit in one transaction; proof rows are update/replace protected by triggers. `vulnfrog cases verify-proof` verifies envelopes offline and requires complete checkpoint flags together. | `internal/cases.TestComputeCaseKeyDeterministicAndCanonical`, `TestGroupHostFindingsDeterministicGroupingAndExclusions`, `TestCompareEcosystemVersionComparators`, `TestReconcilerVerifiedRemediationLoop`, `TestReconcilerMissingSigningKeyBlocks`, `TestReconcilerBlocksPredeploymentAndEpochMismatch`, `TestReconcilerMembershipChangedBlocks`, `TestReconcilerEpisodeReopensAfterManualClose`; `internal/proof.TestSignVerifyRoundTrip`, `TestVerifyRejectsTamperAndNonCanonical`, `TestVerifyEnvelopeOffline`, `TestVerifyEnvelopeCheckpoint`, `TestVerifyEnvelopeGovernanceReceipt`, `TestSigningDigestDomainSeparation`; `internal/api.TestVerifiedCaseEndToEndAndComplianceClosures`, `TestCaseRESTProjectionScrubsHiddenPredicatesAndProofAuth`, `TestVerifiedClosureExportDerivesFromSignedPredicatesAndEnrichesCVE`, `TestVerificationBlocksMissingCollectedAtWithZeroProofs`, `TestMixedCategoryProofAndRestrictedExportsHideRestrictedMembers`; `cmd/vulnfrog.TestCasesVerifyProofOffline` |
| Case-scoped webhook MCP tokens cannot call tools or escape their case | `MintCaseWebhookMCPToken` fails closed without a case or HTTPS destination URL; validates the active case version and trigger finding at mint time and binds the token, active case, webhook config/destination hash, delegator, and canonical resource in one transaction. Access-time revalidation denies tools, proofs, other resources, workspace switching, revoked delegators, closed or detached cases, and modified webhooks. Tokens are delivered only in `X-Vulnfrog-MCP-Token`, never in webhook bodies, prompts, stored deliveries, or outbox payloads; test deliveries never mint tokens. Prompt placeholders are restricted to six trusted server values (enforced on REST/MCP save and via safe-brief fallback on delivery). | `internal/auth.TestWebhookMCPTokenDelegationMintAndRevalidation`; `internal/webhooks.TestDispatcherCaseTokenDeliverySigningAndRevocation`; `internal/mcp.TestCaseBoundTokenResourceSecurity`, `TestCaseBoundTokenHostProjectionRestricted`, `TestCaseBoundTokenRevokedOnDelegatorRevocation`, `TestCaseWakeupDeliveredTokenScopesBothProtocols`, `TestResourceProofsEnvelopeVerifiesDirectly`, `TestCryptoCBOMResourceProjectionAndCaseTokenDenied`; `internal/api.TestWebhooksAPICRUDRBACMaskingTestAuditAndOutbox` |


### I10. v0.21.0 enterprise, K8s/OCI, detection, compliance, and auto-upgrade invariants

| Sub-property | Enforcement | Regression tests / gates |
| --- | --- | --- |
| Detection rules are non-Turing-complete and zero-`regexp` | `internal/detection` contains no `regexp` import, enforces bounded YAML preflight (1 MiB, 256 documents, depth/key/item caps, 256 rules), fixed operators, linear bounded glob matching with work-step caps, and fail-closed Sigma/Falco import diagnostics; Falco macro/list expansion is depth/token/byte bounded and rejects cycles and unsupported operators. | `internal/detection.TestNoRegexpImports`, `TestPreflightRejectsAbuse`, `TestFalcoRejectionsAndCycles`, `TestGlobMatchingAndWorkBounds`, `TestSigmaFailClosedModifiersAndConditions`; `cmd/vulnfrog.TestCLIRulesImportFalcoShadow` |
| Universal ingest and Datadog archives are bounded and symlink-safe | `internal/ingest` caps payload/line/field/event sizes, rejects reserved sources (`audit`, `ebpf`, `runtime`, `external_decoy`), parses Syslog, JSON/JSONL, DNS, and Suricata EVE with bounded allocations, and imports local Datadog archives descriptor-relatively with `O_NOFOLLOW`, symlink rejection, decompression ratio/size limits, file/event/parse-error caps, and partial emission on late corruption. `POST /api/v1/ingest/logs` requires `compliance:policy`, caps 500 events / 2 MiB request, and rejects reserved sources. | `internal/ingest.TestDatadogImportGzipBombsAndLimits`, `TestDatadogSymlinkComponentsRejected`, `TestParseFormatAndReservedSources`, `TestDatadogArchiveDirSymlinkRejected`, `TestDNSAndSuricataFormatRegistration`, `TestSuricataEVEVerificationFixtures`; `internal/api.TestIngestLogsAuthorizationAndFormats`, `TestIngestLogsDNSAndSuricataFormats` |
| Wazuh migration planning is read-only and artifact-safe | `internal/migrate/wazuh` enforces verified TLS/no-redirect/no-metadata egress for the read-only Manager API client, rejects unsafe targets and invalid host-tag/SSH values, reports Windows/macOS honestly as unsupported, caps agent/export sizes, sanitizes rendered artifacts, and writes rollout artifacts with strict permissions and symlink protection. | `internal/migrate/wazuh.TestNewClientSecurityEnforcement`, `TestWriteArtifactsPermissionsAndSymlinkSafety`, `TestRenderArtifactsSanitizationAndRolloutSafety`, `TestRolloutScriptBoundedConcurrencyAndFailureTracking`; `cmd/vulnfrog.TestCLIMigrateWazuhOffline` |
| Release verification and auto-upgrade are pinned and fail-closed | `internal/releaseverify` validates strict `SHA256SUMS` entries, signed `# vulnfrog-release: vX.Y.Z` headers, canonical DER ECDSA P-256 signatures, and bounded descriptor-relative `O_NOFOLLOW` reads. Auto-upgrade is disabled by default, requires explicit local opt-in, rejects disallowed flags, enforces rollout waves, monotonic SemVer anti-downgrade, atomic locking, smoke checks, rollback, and failed-release suppression; the Hub cannot enable upgrades or alter pins. | `internal/releaseverify.TestDecodeAndVerifyECDSASignature`, `TestParseSHA256SumsStrict`, `TestReadRegularFileNoFollow`, `TestDescriptorRelativeNoFollowOps`; `cmd/agent.TestUpgradeAutoDisabledAndInactiveService`, `TestUpgradeAutoWaveGating`, `TestUpgradeAutoRollbackOnFail`, `TestUpgradeAutoFailedReleaseSuppression`, `TestUpgradeECDSAP256StrictVerification`, `TestUpgradeRollbackRequiresCryptographicVerification` |
| Kubernetes collection is read-only with SSRF/redirect/TLS defenses | `internal/k8s` strictly parses kubeconfig files (rejecting insecure or malformed TLS material), validates HTTPS URLs, blocks metadata targets, rejects cross-origin credential redirects, bounds pagination/objects/bytes, and never reads Secrets. Helm `k8sCollector` is opt-in read-only RBAC (`get`/`list` only, no `secrets`, never the `default` ServiceAccount). | `internal/k8s.TestParseKubeconfigRejectsSecurityIssues`, `TestValidateHTTPSURL`, `TestClientCollectRedirectAndMetadataAndLoop`, `TestClientCollectPageAndObjectLimits`; `cmd/vulnfrog.TestK8sScanInvalidKubeconfigExitCodeAndSanitizedDiagnostics`; `deploy/helm/vulnfrog/ci/verify_manifests.py` |
| OCI scanning pins credentials and bounds extraction | `internal/oci` scans Registry v2 and local layout/archive inputs with HTTPS validation, trusted auth-realm mappings, cross-origin redirect credential stripping, digest verification, tar path normalization/traversal rejection, whiteout/replacement provenance tracking, decompression-bomb/size/index caps, bounded package parsers, and OpenVEX suppression matching. | `internal/oci.TestTrustedAuthRealmMappings`, `TestNormalizeTarPath`, `TestRegistryUntrustedBearerRealmGetsNoCredentials`, `TestRegistryCrossOriginRedirectStripsCredentials`, `TestExtractionTarTraversalRejected`, `TestExtractionDecompressionBombAndZstd`, `TestExtractionWhiteoutAndReplacementProvenance`; `cmd/vulnfrog.TestOCIScanLocalLayoutBundleVEXAndExitCodes` |
| SCIM 2.0 enforces hashed tokens, role ceilings, and atomic revocation | `internal/auth/scim` implements RFC 7643/7644 with `vf_scim_` tokens stored as SHA-256 hashes, workspace isolation, bounded bodies (1 MiB) and PatchOps (100), role-ceiling checks, persistent denial tombstones, CAS group updates, and atomic revocation of sessions, OAuth tokens, and API keys on deprovisioning. | `internal/auth/scim.TestBearerTokenAuthentication`, `TestUsersCRUDAndPatch`, `TestPutGroupCASConflict`, `TestWorkspaceIsolation`, `TestSCIMPatchPartialFieldsExplicitRemovalAndReprovision`, `TestRequestLimitsAndContentTypes`; `internal/api.TestSCIMProvisioningRevocationAndGroupCeiling`, `TestSCIMHTTPReprovisioningAfterDelete`, `TestOAuthTokenEndpointsRejectSCIMDeniedUsers` |
| OCSF v1.3.0 export validates schemas and scrubs secrets | `internal/export/ocsf` maps findings/runtime/cases/compliance to classes 2001-2005, validates required structured objects and enums, and scrubs secrets from nested fields. The pull export limits event size for JSON and NDJSON. | `internal/export/ocsf.TestOCSF130StructuredObjectsAndEnums`, `TestValidateEventRejectsInvalidSchemas`, `TestDeepSecretScrubbing`, `TestGoldenFixturesAllClasses`; `internal/api.TestOCSFExportFindingPermissionsAndNDJSON`, `TestOCSFExportRejectsOversizedEventForJSONAndNDJSON` |
| Signed webhooks, pull events, and case links enforce workspace scoping and bounds | `internal/webhooks` enforces HMAC signing with anti-replay skew, payload schema/OCSF validation, resource controls, secret scrubbing, and airgap blocking; `GET /api/v1/events` filters kinds by permission and validates cursors/filters; case external links validate provider, text, and URL bounds and require `cases:link_change` for writes. | `internal/webhooks.TestHMACSigningAndAntiReplay`, `TestPayloadFormatsAndOCSFValidation`, `TestDispatcherControlsCooldownOnceRateLimitStormMaintenanceAndOutbox`; `internal/api.TestEventsAPIPermissionsCursorsFiltersOCSFAndAirgap`, `TestCaseExternalLinksAPICRUDValidationRBACAndAudit` |
| Risk acceptance is bounded, non-destructive, and fail-closed on OpenVEX import | `internal/vex` requires target type/owner/approver/justification, mandatory bounded expiry (max 365 days or policy `max_suppression_hours`), verified-proof-only `fixed`, non-destructive suppression union, atomic create/revoke/import, and strict OpenVEX v0.2.0 structure/depth/statement/status validation. Release `security/vex.json` still has 0 statements in v0.23.1. | `internal/vex.TestValidateRiskAcceptanceRejections`, `TestParseAndValidateOpenVEXRejections`, `TestParseAndValidateOpenVEXStatementLimit`, `TestImportOpenVEXMatchesExactlyAndCommitsAtomically`, `TestImportOpenVEXRejections`, `TestGenerateOpenVEXZeroCoverageAcceptanceEmitsNothing`; `internal/api.TestRiskAcceptanceOpenVEXAndFailClosedImport`, `TestRiskAcceptanceAutoExpiry`, `TestRiskAcceptanceDirectFindingAndFingerprintSuppress` |
| CIS Linux and crosswalk compliance are honest and evidence packs are tamper-evident | Three CIS Linux catalogs classify `automated`/`partial`/`manual` controls explicitly and the 19 NIST 800-53 controls carry crosswalk tags; manual/unknown evidence never passes silently; evidence packs bound compressed/decompressed/entry counts, canonicalize and hash every entry, sign `ECDSA-P256-SHA256-DER` over a domain-separated manifest digest, reject unsigned downgrades when a key is supplied, and detect tampering. Crypto graphs preserve `unknown` for non-authoritative/stale evidence across CNSA 2.0, NIST IR 8547, and EU DORA. | `internal/compliance.TestFrameworksCatalogMetadata`, `TestFrameworkEvidenceHonesty`, `TestEvidencePackSignedRoundTripAndDeterministicManifest`, `TestEvidencePackUnsignedAndDowngradeProtection`, `TestEvidencePackTamperDetection`; `internal/compliance.TestCryptoGraphReadinessHonesty`, `TestCryptoGraphPolicyCNSA20`, `TestCryptoGraphPolicyNISTIR8547`, `TestCryptoGraphPolicyEUDORA`, `TestCryptoGraphRound3NonAuthoritativeNodesHaveNilPQCReady` |
| Node-posture disables host-only probes and pod enrichment | `cmd/agent` forces `EnableExtendedProbes = false`, disables the runtime pod enricher, and uses a non-collecting proc root in `node-posture`; Helm `agent.podEnrichment.enabled` injects only Downward API `VULNFROG_POD_NAME`/`VULNFROG_POD_NAMESPACE` env vars with no extra mounts or privileges, and `agent.mode` remains locked to `node-posture`. | `cmd/agent.TestNodePostureForcesExtendedProbesOff`, `TestEBPFExtendedProbesSensorOptions`; `internal/ebpf.TestProbeDefsForExtendedProbes`, `TestOpenatExtendedPrefixesWithCanaryCounts`, `TestPodMetadataCacheSanitizationAndCaps`; Helm manifest verifier |
| HKDF Stage 1 writers remain v1 in v0.23.1 | `internal/auth/local.go:192` keeps `defaultTokenFormatVersion = tokenFormatV1`; dual readers accept v1 and v2 while v2 writer activation remains test-gated for a future release, preserving rolling upgrade and rollback compatibility and rejecting cross-purpose/cross-version inputs. | `internal/auth.TestHKDFStage1DefaultWriterIsV1`, `TestHKDFStage1FrozenVectors`, `TestHKDFStage1RoundTripAndInterop`, `TestHKDFStage1CrossPurposeAndCrossVersionRejections` |

### I11. v0.22.0 evidence coverage, eBPF kernel gate, priority/baseline, and shift-left verification invariants

| Sub-property | Enforcement | Regression tests / gates |
| --- | --- | --- |
| Evidence Coverage Contract enforces canonical observations and dual-clock freshness | `internal/models/evidence.go` defines evidence schema v2 / observation schema v1 (`present`/`absent`/`unknown` with the 9 structured reasons), `ValidateObservation`, `EvaluateResourceObservation`, `EvaluateCollectorAuthority`, and `CanCloseFinding`. Missing raw `collector_reports`, carried inventory, stale observations at either the ingest or evaluation clock, non-authoritative reports, or missing required capabilities keep findings open and block verification across analyzer (`strictCollectorAuthority`, `strictCollectorAuthorityBoth`), ingest, remediation cases (`internal/cases`), and fleet projections. PR #88 closes the `v0.21.1` pre-tag Gate 3 exception. | `internal/models.TestObservationValidationAndCapabilities`, `TestEvaluateCollectorAuthorityStrict`, `TestEvaluateResourceObservationAndCanCloseFinding`, `TestCarriedInventoryCannotEstablishAuthority`, `TestValidateSnapshotEvidenceNewEvidenceContradictions`; `internal/analyzer.TestR102ResourceObservationsAtIngestAndEvaluation`, `TestR102CarriedPackageReportCannotProveAbsence`, `TestR103NestedKernelEvidenceAtBothClocks`, `TestR103StaleFindingRequiresCurrentOwner`; `internal/api.TestEvidenceCoverageUnknownReasonsPreserveOpenAndSuppressedFindings`, `TestEvidenceCoverageStaleAtIngestNeverRehabilitated`, `TestSnapshotAcceptanceRollsBackExpiredFIM`, `TestIngestRejectsContradictoryCarriedInventory`; `internal/cases.TestObservationFromSnapshotPreservesRawCollectorAuthority`, `TestObservationDurableCollectorsCannotBeOverridden`, `TestEvaluateVerificationFreshnessBudgetStricterOnly` |
| Opt-in process executable inspection is default-off, read-only, and bounded | `internal/config/agent.go` defaults `process_exe_inspection` to false; `internal/collectors/processes.go` bounds inspection to `maxProcessExeInspect` (500) and `internal/collectors/processes_linux.go` guards PID start time while mapping denied/truncated reads to `unknown`; `internal/analyzer/masquerade.go` emits `High` findings for standalone masquerading or fileless signals (subject to benign exclusions) and upgrades them to `Critical` when corroborated (including verified host preload); `cmd/agent` forces the opt-in off in `node-posture`. | `internal/config.TestAgentPostureOptInsDefaultFalse`, `TestLoadAgentConfigPostureOptInsYAMLAndEnv`; `internal/collectors.TestInspectProcessExesFromProcIdentityAndNamespace`, `TestInspectProcessExesFromProcCapAndPIDReuse`; `internal/analyzer.TestMasqueradeBenignExclusions`, `TestMasqueradeSingleSignalHighAndCorroboratedCritical`, `TestMasqueradeHostPreloadUntrustedDoesNotCorroborate`, `TestFilelessProcessFindings`; `cmd/agent.TestPostureOptInFlagsRunScanAndCollectFacts` |
| Opt-in container preload check is default-off, allowlisted, and identity-bound | `internal/collectors/container_source.go` allows only `GET /containers/{id}/archive?path=/etc/ld.so.preload`, regular-file archive entries, and `maxContainerPreloadBytes` (8 KiB); `internal/collectors/docker.go` caps checks at `maxContainerPreloadChecks` (64) running containers and enforces strict 64-hex `FullID` + `Runtime` identity; `internal/analyzer/fim.go` (`evaluateContainerPreloadFindings`) enforces strict identity and fresh authoritative observations with carry-forward guards; `node-posture` disables it. | `internal/config.TestAgentPostureOptInsDefaultFalse`; `internal/collectors.TestDockerCompatRequestAllowlistIncludesPreload`, `TestReadArchiveRegularFileCapped`, `TestReadContainerPreloadStates`, `TestCollectDockerPreloadCheckDisabledMakesZeroPreloadRequests`; `internal/analyzer.TestEvaluateContainerPreloadFindings`, `TestEvaluateContainerPreloadRequiresStrictIdentityAndFreshness`; `internal/api.TestEvidenceCoverageShortContainerIDCannotClosePreloadFinding` |
| FIM observations have safe migration and per-entry authority | `internal/collectors/fim.go` migrates `/etc/rc.local` safely; `internal/analyzer/fim.go` (`EvaluateFIMWithOptions`, `FilterAuthoritativePreAcceptFIMFindings`) requires fresh authoritative FIM observations and per-entry provenance before emitting transitions or suppressing findings. | `internal/analyzer.TestFIMChangesSafeMigrationAndAuthority`, `TestFilterAuthoritativePreAcceptFIMFindings`, `TestEvaluateFIMStampsEvidenceProvenance`, `TestEvaluateFIMStaleObservationsProduceNoTransitions`, `TestFIMStaleOrUnknownCollectorReportsProduceNoTransitions`; `internal/api.TestEvidenceCoverageMixedFIMObservationSyncAndAsync` |
| Running kernel posture is authoritative and used for CVE evaluation and verification | `internal/kernelposture` (`EvaluateAt`, `SameKernelTrack`, `IsKernelImagePackage`) compares the running kernel against installed RPM/Debian/Alpine kernel packages; `internal/collectors/host.go` reads the kernel release from `/proc/sys/kernel/osrelease` (or `uname -r` fallback) and `internal/collectors/host_linux.go` parses `/proc/version` build revision and inspects livepatch state; `internal/analyzer` emits `kernel-reboot-required` and evaluates running-kernel CVEs; `internal/cases` verifies kernel predicates against the running kernel. | `internal/collectors.TestParseProcVersionBuild`, `TestCollectHostKernelFromFSLivepatchInspection`, `TestCollectHostPopulatesKernelMetadata`; `internal/kernelposture.TestCanonicalArchAndPackageRecognition`, `TestSameKernelTrack`, `TestEvaluateStrictPreconditions`, `TestEvaluateDebianUbuntuAndBackports`, `TestEvaluateRPMNormalizationPairingAndFailures`, `TestEvaluateAlpineMissingArchGuard`; `internal/analyzer.TestAnalyzeRunningKernelSourceMappingAndReboot`, `TestAnalyzeKernelRebootIndependentOfOSV`, `TestAnalyzeNonRunningKernelCVEOnlyTagsKernelPackage`; `internal/cases.TestEvaluateVerificationKernelPackagePredicates`, `TestR103NestedKernelVerificationClocks`; `internal/api.TestEvidenceCoverageKernelLifecycleFreezeAndVerification` |
| Package PURL identity and OpenVEX/OCI VEX matching are canonicalized | `internal/purl` (`Parse`, `RPMVersion`, `ParseDistro`, `RPMDistro`) provides one canonical parser for package PURLs and distro identity; `internal/vex` and `internal/oci` use strict versioned product matching and bounded parsing. | `internal/purl.TestR103NumericReleaseAndEmptyQualifiers`; `internal/oci.TestVEXPurlAndDigestStrictness`, `FuzzVEXProductMatch`; `internal/vex.TestImportOpenVEXStrictCanonicalVersionedIdentity`, `TestCanonicalProductIdentityPreservesDistinctions`, `FuzzVEXProductMatch` |
| Server-origin priority scoring excludes agent-origin tags | `internal/models.Host.ServerOriginTags` exposes only `TagSources` entries marked `server`; `internal/analyzer.ResolveAssetCriticality`, `ComputeAttackPathPriority`, and `ComputeTriageHostPriority` emit versioned `priority_score`/`priority_version` `v1` with untagged and cloud-NAT parity; `TagSources` is internal-only (`json:"-"`) and priority scoring requires no schema changes. | `internal/analyzer.TestPriorityResolveAssetCriticality`, `TestPriorityComputeAttackPathPriority`, `TestPriorityComputeTriageHostPriority`, `TestPriorityUntaggedBuildAttackPathsParity`, `TestPriorityCloudNATParity`, `TestPriorityTriageEvaluateParityAndSorting` |
| Scan baselines are host-bound, anchored, and fail closed | `cmd/vulnfrog/baseline.go` (`compareScanBaselineWithBuildIssue`, `buildScanBaseline`, `BuildTopImpactPlan`, `scrubTerminalAdvisoryIDs`) records a versioned host binding, deterministic 5-way categorization, a top-20% impact plan, and the 3-CVE brief cap; `readScanBaselineFile`/`writeScanBaselineFile` use anchored `O_NOFOLLOW`/`O_NONBLOCK` I/O on Unix (`baseline_fs_unix.go`) and `os.Root` with `Lstat`/`Stat`/`SameFile` checks on non-Unix (`baseline_fs_other.go`); unprovable comparability yields `history: unknown`. | `cmd/vulnfrog.TestScanBaselineAnchoredFileReadWriteSecurity`, `TestScanBaselineStrictParsingAndStructure`, `TestScanBaselineComparisonFailClosed`, `TestScanBaselineCategorizationAndEdgeCases`, `TestBuildTopImpactPlanAndBriefRendering`, `TestBaselineRejectsCompleteCarriedCollector` |
| Runtime eBPF, OCI cache, detection health, and DNS/Suricata ingest | `internal/ebpf` adds `sys_enter_openat` write-flag persistence, corroborated rules, 5-minute summary compaction, workspace-scoped auth bursts, and host/workspace reset; `internal/oci` caches inventories by validated digest key with workspace/provenance isolation; `internal/detection` evaluates rule health; `internal/ingest` parses AdGuard Home, CoreDNS, systemd-resolved, and Suricata EVE DNS data. | `internal/ebpf.TestIsWriteOpenFlagsPortable`, `TestExeDeletedAndOpenFlagsLogRoundTrip`, `TestRulePreloadPersistence`, `TestBehavioralSummaryCrossWindowDedup`, `TestBehavioralAuthBurstScopedWorkspaceResetAndResetHost`, `TestHelianAttackChainStagesExplicit`; `internal/api.TestRuntimeIngestHistoricalAndPreloadEvidence`, `TestBehavioralAuthBurstMoveAndDeleteReset`, `TestRulesHealthEndpointSuppressionRatiosStaleAndSignals`, `TestIngestLogsDNSAndSuricataFormats`; `internal/oci.TestWorkspaceAndRepositoryIsolationAuthorizationAndProvenance`, `TestChangedAdvisoryReevaluationUsesCachedInventoryWithoutPullOrOSV`; `internal/detection.TestEvaluateHealthSuppressionCountsAndRatios`, `TestEvaluateHealthSignalTaxonomyAndStaleRules`, `TestDNSIngestToDetectionIntegration`; `internal/ingest.TestDNSAndSuricataFormatRegistration`, `TestComputeDNSFeaturesDeterministicAndBounds`, `TestSuricataEVEVerificationFixtures` |
| Shift-left invariants, mutation testing, and fuzz/property suites | `tools/vfvet` enforces 9 zero-dependency static checks in CI (`lint-and-fips`) and Release (`test`) via `go run ./tools/vfvet/main.go`, `tools/vfmutate` provides the mutation harness (`make test-mutate`), `internal/export/ocsf` and `internal/secret` use a zero-allocation fast path for separator-free sensitive keys (with single-builder normalization for separator-containing keys and cached struct-field masks in `internal/export/ocsf`), and native fuzz/property suites cover parser boundaries (seed corpora run under standard `go test`). | `tools/vfvet.TestDualClockFreshness`, `TestSinglePURL`, `TestAgentReadonly`, `TestNoTestSleepRatchet`, `TestStorageBoundary`, `TestSecretLeak`, `TestTypographyDash`, `TestGate1Surface`, `TestLayerDAG`, `TestRealRepoSmoke`; `tools/vfmutate.TestDiffBaseFiltersMutantsToChangedLines`, `TestAllFamiliesGenerateCompilingMutants`; `internal/export/ocsf.TestSensitiveMapKeyOpaqueValueScrubbing`, `TestSensitiveKeyRedactsNestedStructures`; `internal/analyzer.TestGate3FingerprintAndCloudNATParity`; `internal/externalscan.FuzzEvaluateSARIFAndCycloneDX`; `internal/oci.FuzzVEXProductMatch`; `internal/pkgversion.FuzzCompareEcosystem`; `internal/proof.FuzzDecodeAndValidateProof`; `internal/vex.FuzzVEXProductMatch` |
| Dual-arch real-kernel eBPF gate fails closed and blocks release binaries | `.github/workflows/ci.yml` and `.github/workflows/release.yml` run `ebpf-kernel-gate` on `ubuntu-24.04` (amd64) and `ubuntu-24.04-arm` (arm64), compiling the eBPF test binary and running `TestExtendedOpenatRealKernelGate` under sudo with `VULNFROG_EBPF_KERNEL_TEST=1` and `GODEBUG=fips140=only`; both jobs explicitly fail on `--- SKIP:` or missing anchored `^--- PASS: TestExtendedOpenatRealKernelGate([[:space:]]\|$)` output, and Release `binaries` declares `needs: [test, ebpf-kernel-gate]` (which gates `docker`, `docker-agent`, and `helm`). `internal/ebpf/program_linux.go` zeroes the `RingEventFileOpen` stack buffer via `asm.Mov.Imm` + `asm.StoreMem` so all tracepoint specs marshal valid BPF opcodes and attach on real kernels. | `internal/ebpf.TestBuildTracepointProgramSpecAllMarshalCleanly`, `TestExtendedOpenatRealKernelGate`, `TestExtendedOpenatRealKernelGateChild`; `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `scripts/test-ci-gates.sh` |

### I12. v0.23.0 API-first outbound, Option B auth, surface-trim, Wave 2/3, and default-on eBPF invariants

| Sub-property | Enforcement | Regression tests / gates |
| --- | --- | --- |
| Unified signed webhooks enforce signing, anti-replay, and payload schema | `internal/webhooks` requires a signing secret of at least 16 bytes for `SignPayload`/`VerifySignature` and compares the HMAC-SHA256 of `<timestamp>.<body>` in constant time; `VerifySignature` rejects non-numeric timestamps and skew beyond 300 seconds; `payload_format` accepts only `native`, `compact`, and `ocsf`, and OCSF payloads pass `ocsf.ValidateEvent`. | `internal/webhooks.TestHMACSigningAndAntiReplay`, `TestPayloadFormatsAndOCSFValidation`, `TestDispatcherCaseTokenDeliverySigningAndRevocation` |
| Outbound webhook egress is SSRF-pinned, redirect-free, header-safe, and airgap-blocked | `ValidateTargetURLWithPolicy` uses `netutil.DefaultWebhookEgressPolicy`; `ValidateHeaders` rejects reserved `X-Vulnfrog-*` and hop-by-hop names; `Dispatcher` disables redirects and returns `ErrAirgapBlocked` in `airgap_mode`. Test dispatches never mint MCP tokens and are blocked in airgap mode. | `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking`, `TestDispatcherAirgapModeBlocksAllEgress`, `TestDispatcherControlsCooldownOnceRateLimitStormMaintenanceAndOutbox`; `internal/api.TestWebhooksAPICRUDRBACMaskingTestAuditAndOutbox`, `TestWebhooksAPIAirgapModeBlocksTestDelivery` |
| Cursor pull events and OCSF export are workspace-scoped, permission-filtered, and airgap-safe | `GET /api/v1/events` requires `findings:read` and filters each event kind by its additional read permission (`runtime:read`, `fim:read`), validates `format=native|ocsf`, `min_severity`, `kind`, and `after_id` cursors, and returns `next_after_id`/`has_more`; `GET /api/v1/export/ocsf` requires `compliance:export` and shares the OCSF v1.3.0 serializer; both make no outbound call. | `internal/api.TestEventsAPIPermissionsCursorsFiltersOCSFAndAirgap`; `internal/export/ocsf` test suite |
| Generic case external links validate inputs and enforce RBAC | `api.validateCaseLinkProvider`, `validateCaseLinkURL`, `validateCaseLinkMetadata`, and bounded text validators reject control characters, userinfo, non-http(s) schemes, oversized fields, and invalid provider labels; reads require `findings:read`, writes require `cases:link_change`, and duplicates per `(workspace, case, provider, external_id)` are rejected. | `internal/api.TestCaseExternalLinksAPICRUDValidationRBACAndAudit` |
| Hand-rolled SAML 2.0 is removed; OIDC, OAuth 2.1, and SCIM 2.0 remain intact | `internal/auth/saml` and the `/api/v1/saml/*`, `/auth/saml/*`, and `vulnfrog saml` surfaces are removed (routes return `404`; schema migration 27 drops the four `saml_*` tables). OIDC discovery/JWKS verification, OAuth 2.1 PKCE and Device Flow, SCIM 2.0 RFC 7643/7644 provisioning, role ceilings, denial tombstones, and atomic revocation remain. | `internal/api.TestWebhooksAPICRUDRBACMaskingTestAuditAndOutbox`, `TestSCIMProvisioningRevocationAndGroupCeiling`, `TestSCIMHTTPReprovisioningAfterDelete`; `internal/auth` OIDC/HKDF suites; `internal/api` OAuth suites |
| MCP tool surface is exactly 48 built-in tools | Removed the 6 vendor alert/wakeup tools and duplicate `create_enrollment_token`; added `list_webhooks`, `upsert_webhook`, `delete_webhook`, `test_webhook`, and `list_webhook_deliveries`, plus 12 tools for cases, Kubernetes, OCI, and risk acceptance. Built-in tool count remains exactly 48, with additional authorized surfaces limited to allowlisted Hub `<plugin>_*` tools and `vulnfrog://lessons`, `vulnfrog://cloud/*`, and `vulnfrog://plugins/*` resources. Agent isolation excludes `internal/webhooks`, `internal/api`, `internal/pluginhost`, `internal/store/postgres`, and `github.com/jackc/pgx`. | `internal/mcp` 48-tool contract tests; `internal/mcp.TestCloudResourceBuiltInToolCountAndExtraURIs`; `internal/api.TestWebhooksAPICRUDRBACMaskingTestAuditAndOutbox`; CI `cmd/agent` dependency-isolation gate |
| Compliance catalogs, log-store drivers, and ingest formats are trimmed to the supported set | `/api/v1/compliance/frameworks` lists exactly the three host catalogs `cis_ubuntu`, `cis_rhel`, and `cis_debian` (removed thin org catalogs return `404`); `cis_kubernetes` is a valid persisted-posture framework evaluated against `k8s_posture_snapshots`; Linux controls are deepened with SSH algorithm, sysctl, auditd, crypto-policy, OSV/kernel freshness, and file/shared-library checks with authoritative evidence gates; and `compliance.ControlCrosswalks` populates non-empty crosswalk tags for all 19 NIST controls; `logstore.Open` accepts only `parquet` and `s3_parquet`; `ingest.ParseFormat` accepts only `syslog`, `json`, `datadog-s3`, `canonical`, `dns`, and `suricata` and reserves `audit`, `ebpf`, `runtime`, and `external_decoy`. | `internal/compliance.TestFrameworksCatalogMetadata`, `TestFrameworkDeepenedLinuxControls`, `TestFrameworkKubernetesCatalog`, `TestFrameworkKubernetesCleanAndViolations`, `TestControlCrosswalksCatalog`; `internal/api.TestCompliancePackFrameworksAndEvaluateEndpoints`; `internal/logstore.TestOpenDispatch`; `internal/ingest.TestParseFormatAndReservedSources`; `internal/api.TestIngestLogsDNSAndSuricataFormats` |
| Evidence packs use unified `internal/proof` ECDSA P-256 digest envelopes | `internal/compliance/evidence_pack.go` signs and verifies the manifest digest through `internal/proof` `DigestEnvelope` primitives (`proof.SignDigest` and `proof.VerifyDigest` in `internal/proof/envelope.go`) with domain separation, schema and algorithm checks, canonical base64 strict decoding, key-ID binding, and ECDSA P-256 verification; case closure proofs share the same envelope implementation. | `internal/compliance.TestEvidencePackSignedRoundTripAndDeterministicManifest`, `TestEvidencePackUnsignedAndDowngradeProtection`, `TestEvidencePackTamperDetection`, `TestEvidencePackSignatureInteroperatesWithProofDigest`; `internal/proof.TestDigestEnvelopeRoundTripAndRejections` |
| PostgreSQL 16+ HA parity and DB-fenced lease/prune tokens | `internal/store/postgres` implements schema v34 parity behind `server.database.driver: postgres`: remote connections require TLS (`verify-full` default, TLS 1.2+ minimum), MD5 is rejected in favor of SCRAM-SHA-256, and migrations run under `pg_advisory_xact_lock`. Shared coordination tables `ha_rate_limits`, `ha_stream_leases`, and `ha_replay_nonces` back cross-replica rate-limit buckets (fail-closed `503` on store errors), renewable MCP stream leases, and OIDC callback replay nonces. Migration 32's `analysis_jobs.lease_token`, `governance_chain_meta.prune_token`, and `governance_prune_leases` fence analysis job and governance prune completion to the lease-holding replica; stale or replayed finishes mutate nothing. CI runs a live PostgreSQL 16 `postgres-ha` race gate with zero skips. | `internal/store/postgres.TestRemoteTLSDefaults`, `TestExplicitTLSModes`, `TestCredentialScrubbing`, `TestPostgresSchemaParity`, `TestPostgresMigrationIdempotencyAndConcurrentBoot`, `TestPostgresMultiReplicaConcurrencyHAAndSkipLocked`, `TestPostgresStaleAnalysisJobFencingRegression`, `TestPostgresExpiredGovernancePruneFencingRegression`, `TestPostgresGovernancePruneRecoveryPreservesLiveLeases`; `internal/store/sqlite.TestGovernancePruneFencingAtEmptyHead`, `TestGovernancePruneAbandonedRecoveryAndLeaseExpiry`, `TestFencedDeliveryTransitionsAndLeaseGenerations`; `.github/workflows/ci.yml` `postgres-ha` |
| Delegated JIT MCP grants are attenuated, single-use by default, and cascade-revoked | Migration 29 adds `delegated_grants` and append-only `delegation_receipts`. `vfg_` child tokens are accepted only on `/mcp` and the delegation mint endpoint, never REST or the plugin host; child grants cannot widen tools, permissions, host/case scope, expiry, or uses; depth is capped at 4; default `single_use` is true with bounded `max_uses`; every ancestor chain is checked and charged atomically; revocation cascades to all descendants and writes receipts; receipts link to the workspace governance audit chain. Case-scoped webhook tokens and agent tokens cannot mint grants. | `internal/api.TestDelegationMintAndList`, `TestDelegationMintValidation`, `TestDelegationChainedRedelegation`, `TestDelegationRESTIsolation`, `TestDelegationCaseTokenRejected`, `TestDelegationRevocationTreeAndReceipts`, `TestDelegationCrossPrincipalIsolation`; `internal/mcp.TestDelegatedMCPToolOnce`, `TestDelegatedMCPConcurrentUse`, `TestDelegatedMCPPermissionsAndWorkspace`, `TestDelegatedMCPToolScope`, `TestDelegatedMCPResourceRead`, `TestDelegatedMCPChildFilterCannotAddResourceReads`, `TestDelegatedMCPSuppressFindingBlockedUnderHostScope` |
| Runtime Watchdog Overseer, external decoys, and lessons are bounded and fail closed | W12 projects per-workspace/per-host `runtime_overseer` state (stalled sensor, sustained drops, counter resets) gated on `runtime:read` with loopback Prometheus metrics and confidence degradation. W13 migration 30 adds `decoy_integrations` and `decoy_replay_nonces`: hashed `vfd_` bearer tokens, per-minute quotas, bounded timestamp freshness, SHA-256 nonce replay claims for 10 minutes, forced `external_decoy` provenance, secret scrubbing, and 15-minute same-host corroboration before attack-chain eligibility. `vulnfrog://lessons` and `vulnfrog://lessons/{id}` are workspace-scoped, redacted, bounded to 1024 runes per text field, and denied to delegated grants and case-scoped tokens. | `internal/api.TestDecoyManagementRBACAndAudit`, `TestDecoyEventProvenanceReplayAndCorroboration`; `internal/mcp.TestLessonsResourceVisibilityRedactionAndAudit`, `TestDelegatedMCPLessonsDenied`, `TestLessonsResourceDiscoveryAndCaseWakeup`, `TestLessonsResourceBoundsAndExpiry`, `TestLessonRationaleIsolatedFromWebhookPrompt`; `internal/metrics`, `internal/api` runtime overseer and readiness suites |
| Signed subprocess plugins verify trust, isolate execution, and gate CI/Release | `internal/pluginhost` verifies signed `vulnfrog.plugin/v1` manifests, `SHA256SUMS` plus detached ECDSA P-256 signatures, pinned keyrings, binary digests, strict SemVer anti-downgrade, offline-only bundles, archive entry/trailing-data limits, and Hub allowlist pins with root-owned/path policy. Hub plugins run as isolated subprocesses via `--vulnfrog-plugin-rpc` NDJSON JSON-RPC with scrubbed base environment plus allowlisted env, bounded output/stderr, process-group timeout kills on Linux, prefixed `<name>_` MCP tools and `vulnfrog://plugins/<name>/` resources with RBAC and audit, and denial for delegated-grant and case-scoped tokens. Five first-party pure-Go FIPS 140-3 plugins (`plugins/cloud-aws`, `plugins/cloud-azure`, `plugins/cloud-gcp`, `plugins/iac`, `plugins/migrate-wazuh`) have zero external Go dependencies and no CGO; CI and Release run a standalone `plugins` gate across all five modules, and Release `binaries` declares `needs: [test, ebpf-kernel-gate, plugins]`. | `internal/pluginhost.TestPackDeterminismAndInstall`, `TestIdentityReplayAndCorruption`, `TestUpgradeAndDowngrade`, `TestUnsignedAndHubTrust`, `TestOfflineArchiveLimits`, `TestLockfileAndRemovalNoFollow`, `TestHubTrustIgnoresCallerOptions`, `TestMinVulnfrogVersionFailClosed`, `TestChildEnvironment`, `TestDescribeRejectsUntrustedDeclarations`, `TestRPCAndLifecycle`, `TestRunCLIReservedFlagVariants`, `TestSignedToolSchemaVerificationAndPreference`, `TestKeyringRotation`, `TestRejectInvalidTrustMaterial`, `TestSignedHeader`, `TestManifestStrict`, `TestWave3PluginsEndToEndSignedHost`, `TestVerifiedDescriptorSurvivesPathReplacement`; `.github/workflows/ci.yml`, `.github/workflows/release.yml` `plugins` jobs |
| Hub-side eBPF auto-baselining enforces lifecycle, poisoning, guardrails, and W9 holdout gates | Migration 33 adds `ebpf_workload_baselines`; `internal/ebpf/baseline.go` normalizes stable workload identities, bounds process/egress entries and per-host profiles, and enforces `learning -> candidate -> active -> frozen` lifecycle with default `50` clean observations over `24h` before candidate/promotion. Critical alerts poison learning/candidate profiles (`poisoned` with reason) and reset them to `learning`; approved workload baselines never suppress any `CRITICAL` detection or `IsNonSuppressibleRule` / `IsEventNonSuppressible` hard-invariant guardrail (`runtime-kernel-module-load`, `runtime-preload-write`, `runtime-ptrace-injection`, `runtime-raw-socket`, `runtime-canary-access`, and related high-signal rules), and allowlisted events cannot shift critical custom-rule poisoning onto an innocent workload. REST `/api/v1/ebpf/baselines*` requires `hosts:read` for reads and `compliance:policy` for promote/freeze/delete, and delegated grants are rejected. W9 holdout compare requires strictly improved incident recall with no false-positive increase on the same corpus digest and trace set. | `internal/ebpf.TestEBPFBaselineWorkloadIdentity`, `TestEBPFBaselineDestScopes`, `TestEBPFBaselineLearningBoundsAndPoison`, `TestEBPFBaselineProcessDriftAndParent`, `TestEBPFBaselineEgressAndInvariants`, `TestEBPFBaselineCacheIsolationAndBounds`, `TestEBPFBaselineSanitizationAndExactIdentity`, `TestW9HoldoutCleanWorkloadFPReduction`, `TestW9HoldoutHelianAndOffensiveZeroRecallLoss`, `TestW9HoldoutActiveBaselineDriftEscalation`, `TestW9HoldoutPoisonedLearningBlockedFailClosed`; `internal/api.TestEBPFBaselineLifecycleRuntimeIngestAndAPI`, `TestEBPFBaselineHardInvariantGuardrails`, `TestEBPFBaselineAntiPoisoning`, `TestEBPFBaselineReplayAndStaleEventSafety`, `TestEBPFBaselineRBACAndDelegatedGrantRejected`, `TestEBPFBaselineCrossWorkspaceIsolationAndGovernanceAudit`, `TestEBPFBaselineMoveHostResetsPIDCacheAndCommitFailureRetries`, `TestEBPFBaselineMultiProfilePartialRetryAndCriticalCustomRulePoisoning`; `internal/detection.TestHoldoutCompareRejectsIncompleteOrRegressingReports`, `TestHoldoutJustBetterCorpusV022BeatsV021`; `internal/store/sqlite.TestEBPFBaselineMigrationV33Fresh`, `TestEBPFBaselineMigrationV33UpgradeAndCascades`; `cmd/vulnfrog.TestRuntimeBaselinesCLI` |
| Cloud-to-host Security Context Graph isolates snapshots, bounds reads, and merges paths | Migration 34 adds `cloud_posture_snapshots` and `cloud_assets`. REST `POST /api/v1/cloud/snapshots` and `DELETE /api/v1/cloud/snapshots/{id}` require `hosts:enroll`; `GET /api/v1/cloud/snapshots`, `GET /api/v1/cloud/snapshots/{id}`, and `GET /api/v1/cloud/posture` require `hosts:read`. Snapshots are workspace-scoped, size-capped (`4 MiB`), secret-scrubbed, and audited (`cloud_posture.ingest`, `cloud_posture.delete`); coverage caveats are surfaced and cloud findings merge into `GET /api/v1/attack-paths` without widening host or workspace boundaries. MCP `vulnfrog://cloud/posture` and `vulnfrog://cloud/snapshots/{id}` are authorized, response-capped, and denied to case-scoped/delegated scopes. | `internal/api.TestCloudPostureIngestCanonicalPluginAndAudit`, `TestCloudPostureRBACWorkspaceIsolationAndValidation`, `TestCloudPostureCaseTokenRejected`, `TestCloudPostureBodyCap`, `TestCloudPostureDriftAndCorrelatedPaths`, `TestAttackPathsCloudPostureMerge`, `TestCloudPostureEmptySkipsFleetAndSinglePairQuery`, `TestCloudPostureCrossProviderClusterAmbiguity`, `TestAttackPathsSharedIPAmbiguityUnderFilters`, `TestAttackPathsStandaloneCloudStorageWithZeroHosts`, `TestCloudPostureSnapshotInvalidIDAndStoreErrors`, `TestAttackPathsFilteredHostSnapshotIPsPreserveAmbiguity`, `TestCloudPostureProviderFilterAvoidsGlobalCapAndPreservesClusterAmbiguity`, `TestCloudPostureProviderFilterAvoidsPathBudgetStarvation`, `TestAttackPathsProviderFilterAvoidsPathBudgetStarvation`, `TestCloudPostureSnapshotHistoricalBackfillNot404`; `internal/mcp.TestCloudResourceBuiltInToolCountAndExtraURIs`, `TestCloudPostureResourceSummaryCoverageDriftAndAttackPaths`, `TestCloudSnapshotResourceReadRedactionAndAudit`, `TestCloudResourceAuditWithoutLogStore`, `TestCloudResourceCaseTokenMissingPermissionAndDelegation`, `TestCloudResourcePaginationAndCursorBinding`, `TestCloudPostureResourceCapsAttackPathsAtSizeLimit`, `TestCloudPostureResourceEmptySkipsFleetQueries`, `TestCloudPostureResourceAtomicDriftAndAdvertisedURIs`, `TestCloudPostureResourceOmitsUnreadableSnapshotURI`, `TestCloudPostureResourceOmitsInvalidSnapshotURI`; `internal/store/sqlite.TestCloudMigrationV34`, `TestCloudCRUDAndWorkspaceIsolation`, `TestCloudLatestAndPagination`, `TestCloudRetentionAndSizeLimit`; `cmd/vulnfrog.TestCmdCloudImport`, `TestCmdCloudPostureAndSnapshots` |
| OAuth callbacks can redirect to native apps | `oauthFormActionCSP` omits `form-action` only for validated consent and callback redirects. Password and device forms, status pages, and invalid callbacks retain `form-action 'self'`. | `internal/api.TestOAuthAuthorizeCSPFormAction`, `TestOAuthAuthorizeEmptyScopePresetsAndMultiHopCSP`, `TestOAuthCSPStrictOnErrorsAndDevice`, `TestInviteAcceptancePage` |
| OAuth discovery and consent preserve fine-grained permissions | `scopes_supported` lists only `read`, `write`, and `admin`. Explicit fine-grained scopes and the selected preset remain subject to workspace RBAC. | `internal/api.TestOAuthDiscoveryEndpoints`, `TestOAuthFineGrainedScopes`, `TestOAuthPresetValidation`, `TestOAuthOperatorPresetRespectsRBAC` |
| Default-on eBPF fallback is fail-closed | `v0.23.0` enables eBPF runtime detection by default on Linux hosts with `CAP_BPF CAP_PERFMON` in `deploy/systemd/vulnfrog-agent.service`; startup preflight degrades gracefully to posture-only mode when BTF/capabilities are unavailable, and explicit opt-out via `--disable-ebpf`, `runtime.enabled: false`, `VULNFROG_ENABLE_EBPF=false`, or `deploy/systemd/vulnfrog-agent-posture-only.conf` stays posture-only. Helm `node-posture` defaults to `agent.ebpf.enabled: true` with `RuntimeDefault` seccomp. Explicit opt-out removes both kernel mounts and added capabilities. | Agent eBPF BTF/capability preflight and `cmd/agent` posture-only flag behavior; Helm chart defaults and manifest verifier modes `ebpf` and `default` (posture only) |

---

## 3. Counterexamples discovered and fixed in v0.10.0

All fixes below are present in the v0.10.0 tree and covered by the listed tests.

| ID | Invariant | Severity | Counterexample / vulnerability | Fix location | Proof test |
| --- | --- | --- | --- | --- | --- |
| C-01 | I1 | High | A caller with `hosts:read` could list pending pairings bound to another workspace, harvesting host metadata and pairing codes. | `handleListPairings` filters via `ListHostPairings` by caller workspace (legacy unbound rows only in single-workspace deployments); `handleApprovePairing` / `handleRejectPairing` return `404` for a foreign-bound pairing. | `internal/api.TestPairingListIsolatesFinishedPairingsByWorkspace`, `TestWorkspaceBoundPairingIsolationAndSingleConsume`, `TestPairingAuthorization` |
| C-02 | I1 | High | MCP `list_pending_pairings` was readable with `hosts:read`, while REST listing required `hosts:enroll`. | Tool registration in `internal/mcp/server.go` now uses `perm: models.PermHostsEnroll`; REST route already used `withPerm(models.PermHostsEnroll, ...)`. | `internal/mcp.TestPairingTools`, `TestEveryPermissionGatedToolRequiresItsPermission` |
| C-03 | I1 | High | Approving an already workspace-bound pairing from a different workspace could rebind or disclose it. | `handleApprovePairing` rejects `existing.WorkspaceID != targetWSID` with `404`; `sqlite.(*SQLiteStore).ApproveHostPairing` returns `ErrConflict` on a workspace change; `ConsumeHostPairing` requires the approved secret and status. | `internal/store/sqlite.TestApproveHostPairingRejectsWorkspaceRebind`; `internal/api.TestWorkspaceBoundPairingIsolationAndSingleConsume` |
| C-04 | I1 | Medium | Unknown target workspaces in `host move` produced different responses than known-but-forbidden ones, creating a workspace-existence oracle. | `handleMoveHost` returns `403` for both `store.ErrNotFound` and authorization failure; `handleApprovePairing` returns `403` for an unknown target workspace. | `internal/api.TestMoveHostUnknownTargetWorkspaceIsForbidden` |
| C-05 | I2 | Critical | A custom role holding only `workspace:manage` could create a workspace; creation assigned the caller the Owner role, escalating to every permission. | `handleCreateWorkspace` requires `callerCanGrantPermissions(p, models.AllPermissions())` in addition to the route's `workspace:manage` check. | `internal/api.TestWorkspaceManageOnlyRoleCannotCreateWorkspace` |
| C-06 | I2 | High | OAuth consent issued the client's requested scopes without clamping to the user's actual role, allowing a viewer to obtain admin-scoped tokens. | `handleOAuthAuthorizePost` and `handleOAuthDeviceApprove` intersect requested permissions with `oauthEffectivePermissions`; `VerifyOAuthToken` intersects again with current membership. | `internal/api.TestOAuthViewerCannotEscalateToAdminScope`, `TestOAuthAuthorizationCodePKCEFlow`, `TestOAuthDeviceFlow`; `internal/auth.TestOAuthTokenPinnedWorkspace`, `TestOAuthTokenMultiWorkspace` |
| C-07 | I3 | High | Refresh-token reuse revoked only the reused row, leaving sibling tokens from the same authorization alive. | `oauthTokenRefresh` calls `RevokeOAuthTokenFamily` on reuse; migration 7 adds `family_id`; `generateOAuthTokenPair` reuses the family ID on rotation. | `internal/api.TestOAuthRefreshReuseRevokesTokenFamily`; `internal/store/sqlite.TestRevokeOAuthTokenFamilyIsolatesFamilies` |
| C-08 | I3 | High | Authorization codes were consumed before full validation, so a malformed or wrong-PKCE request could burn a valid code (DoS). Replayed codes also left previously minted tokens valid. | `oauthTokenAuthorizationCode` validates `UsedAt`, expiry, client, redirect URI, and PKCE before atomic `ExchangeOAuthAuthCode` (single transaction consume + token insert); replays beyond `oauthReplayGrace` call `RevokeOAuthTokensByAuthCodeHash` and audit under `ac.WorkspaceID`; migration 7 adds `auth_code_hash`. | `internal/api.TestOAuthBadPKCEDoesNotBurnAuthCode`, `TestOAuthAuthCodeReplayRevokesMintedTokens`, `TestOAuthConcurrentAuthCodeExchangeSucceedsOnce`; `internal/store/sqlite.TestRevokeOAuthTokensByAuthCodeHash` |
| C-09 | I3 | High | Invite accept/revoke had a TOCTOU window: an invite could be read, revoked, then accepted, and the accepted role could differ from the invited role. | `AcceptWorkspaceInvite` reads the invite, checks accepted/expiry/workspace/role, conditionally claims it, verifies role and user, and upserts membership in one transaction. | `internal/store/sqlite.TestAcceptWorkspaceInviteAtomicity`; `internal/api.TestRevokedInviteLeavesNoMembership`, `TestLastOwnerInviteAcceptDoesNotBurnInvite` |
| C-10 | I3 | High | JSON auth endpoints accepted browser simple requests (`text/plain`, form encodings), enabling cross-site login/setup attempts. | `rejectUnsafeAuthRequest` rejects `Sec-Fetch-Site: cross-site` and form/text/multipart content types on setup/login before decoding. | `internal/api.TestAuthEndpointsRejectCSRFSimpleRequests` |
| C-11 | I3 | High | OAuth consent/device CSRF tokens were valid independent of the session, and an empty device decision could be treated as approval. | `csrfSignedValue` binds the nonce to the pending/current session cookie hash; `handleOAuthDeviceApprove` requires an explicit `approve` or `deny`. | `internal/api.TestOAuthCSRFIsRequired`, `TestOAuthDeviceApproveRequiresExplicitDecision` |
| C-12 | I3 | High | Unauthenticated login attempts could trigger unlimited 64 MiB Argon2id hashes, exhausting memory. | `acquireArgonSlot` caps Argon2 work at 8 concurrent operations with a bounded wait; `rateLimitMiddleware` adds a universal auth tier (`20/min`, burst `10`) and returns `429` + `Retry-After` on saturation. | `internal/auth.TestSaturatedArgonSlotsReturnBusy`, `TestCanceledContextDoesNotWaitForArgonSlot`; `internal/api.TestRateLimitTiersRejectAndAdvertiseHeaders` |
| C-13 | I4 | Critical | Legacy outbound notification channels accepted metadata/link-local targets and followed redirects; relay dialing ignored context cancellation. | The shared egress policy validates destinations and blocks redirects; unified signed webhooks use it for all delivery and reject metadata targets. | `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking`; `internal/netutil.TestClientRedirects` |
| C-14 | I4 | High | Declarative config validated only literal host strings, missing IPv4-mapped IPv6 and link-local metadata targets; webhook URLs were not uniformly checked. | Declarative webhook validation calls the unified `EgressPolicy.ValidateURL`; `ParseAddr` unmaps and strips zones. | `internal/config.TestReconcileDeclarativeRejectsMappedMetadataEgress`, `TestReconcileDeclarativeRejectsMaskedAlertSecrets` |
| C-15 | I4 | High | Outbound webhook egress could inherit `HTTP_PROXY`/`HTTPS_PROXY` and bypass IP checks; multicast, broadcast, and the Azure metadata VIP (`168.63.129.16`) were not blocked. | `DefaultWebhookEgressPolicy` sets `ProxyFromEnv: false`; `Transport` leaves `Proxy` nil; `IsBlockedMetadataAddr` covers Azure VIP, multicast, broadcast, and link-local. | `internal/netutil.TestTransportPreservesDefaults`, `TestEgressPolicyIsBlockedAddr`; `internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking` |
| C-16 | I4 | Medium | OSV and EPSS caches grew without bound, and arbitrary strings could be sent as EPSS CVE IDs, amplifying outbound requests. | `osvMaxCacheEntries` / `evictCacheLocked`, `maxEPSSCacheEntries` / `TriageEngine.epssCacheLimit()`, and `triage.cveIDPattern` before `fetchEPSS`. | `internal/analyzer.TestOSVCachesStayBoundedUnderHighCardinality`, `TestOSVCacheSweepsExpiredBeforeEvictingLive`, `TestTriageEPSSCacheStaysBounded`, `TestTriageEPSSRejectsInvalidCVEIDs` |
| C-17 | I4 | Medium | A snapshot could contain an unbounded package or container-package list, driving CPU and memory during analysis. | `handleIngestSnapshot` returns `413` above 10,000 packages and 10,000 container packages. | `internal/api.TestIngestSnapshotRejectsOversizedPackageLists` |
| C-18 | I4 | Medium | POA&M CSV cells beginning with `=`, `+`, `-`, or `@` could execute spreadsheet formulas; leading spaces, NBSP, ZWSP, BOM, and control characters bypassed byte-0 checks. | `compliance.sanitizeCSVCell` trims invisible prefixes before checking formula starters and prefixes the original value with `'`. | `internal/compliance.TestRenderPOAMCSVNeutralizesFormulas`, `TestSanitizeCSVCellInvisibleFormulaPrefixes`, `TestRenderPOAMCSVInvisibleFormulaPrefixesRoundTrip` |
| C-19 | I5 | High | Collector subprocesses inherited `VULNFROG_*` secrets (including agent and enrollment tokens); Docker/TLS/command reads could grow unbounded; `CollectLogs` had no deadline. | `safeCommandEnv` strips `VULNFROG_*`; `runCommandCapped`, `maxDockerResponseBytes`, `maxTLSCertBytes`, and `MaxFIMFileSize` cap reads; `collectAndShipLogs` wraps collection in a 15-second context. | `internal/collectors.TestSafeCommandEnvStripsVulnfrogSecrets`, `TestRunCommandCappedCapsOutput`, `TestCollectLogsMaxBytesBound`, `TestCollectLogsMaxEventsBound`; timeout is code-inspected |

### 3.5 v0.10.2 hardening additions

**Host tags.** Host tags are posture metadata, so they inherit the same
workspace and permission boundaries as host records:

- Reads return the merged `host_tags` table combining the agent baseline
  (reported with snapshots) and server-side overrides. Writes validate keys and
  values (non-empty key in `[A-Za-z0-9_.:/+-]`, no control characters, bounded
  length, max 32 tags) in one validator shared by the agent ingest path, REST,
  CLI, and MCP; agent sync caps excess agent keys so server overrides never fail
  telemetry ingestion.
- `PUT/PATCH/DELETE /api/v1/hosts/{id}/tags`, `vulnfrog host tag|untag`, and
  `set_host_tags` require `hosts:enroll`; a `hosts:read` key can filter (`GET`)
  but not mutate (`403`). Every mutation writes a `host.tags.update` audit event
  with actor, transport, resource type/id, and outcome.
- Repeatable tag filters (AND semantics, key-only matches presence) run inside
  the workspace-scoped query for `findings` and post-query within the caller's
  workspace for `hosts`, `overview`, `compliance`, `crypto`, and the MCP read
  tools, so a filter cannot be used as a cross-tenant probe or existence oracle.

**MCP prompts and tools.** `prompts/list` and `prompts/get` serve four fixed,
versioned plans (`onboard_workspace`, `add_server`, `setup_webhooks`,
`triage_fleet`), these are MCP prompts, not tools in `tools/list`. Prompt content is static text plus caller-supplied arguments;
it never executes a tool, mints a token, or bypasses a permission check. The
three new tools extend the v0.10.1 32-tool matrix to 35: `get_fleet_overview`
is read-only (`hosts:read`), `get_agent_install_command` is gated on
`hosts:enroll` (read-only in default `pair` mode; mints an enrollment token when
`use_enroll_token: true`), and `set_host_tags` requires `hosts:enroll`.

**Supply chain.** CI and release workflows pin every third-party action to a
commit SHA, so a moved tag cannot execute new code with release credentials. The
release jobs (`binaries`, `docker`, `docker-agent`, `helm`) have least-privilege
permissions. `binaries`, `docker`, and `docker-agent` emit **SLSA v1.0 Build L2**
provenance attestations (`actions/attest-build-provenance`) for the release
artifacts and the multi-arch server and agent GHCR images; `binaries`, `docker`,
`docker-agent`, and `helm` publish keyless Cosign-signed assets, images, and the
OCI Helm chart (`oci://ghcr.io/lilfrogdev/charts/vulnfrog`), in addition to
`SHA256SUMS` and its keyless Cosign bundle (`SHA256SUMS.sigstore.json`).
Provenance is verifiable with `gh attestation verify`; SLSA v1.0 Build L3 requires
an isolated, trusted reusable builder workflow and is not claimed here. See §13
for the current reproducible-build, SBOM, and OpenVEX posture.

### 3.6 v0.10.3 hardening additions

**Pure-Go, FIPS-safe OIDC SSO.** `internal/auth/oidc.go` implements the relying
party without a new dependency: discovery, JWKS parsing, JWT verification, and
claim validation use `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`,
`crypto/sha256`/`sha512`, `crypto/fips140`, `crypto/subtle`, and the existing
`internal/netutil` package. `go.mod` is unchanged, so the agent and server
dependency surface does not grow. Under `GODEBUG=fips140=only`, a conservative
Vulnfrog project policy rejects `EdDSA` headers and Ed25519 JWKs at verification
and key parsing, restricting strict-mode OIDC to RSA and ECDSA (the Go
Cryptographic Module v1.0.0 / CMVP #5247 itself includes EdDSA), and the shared
`netutil.ClientTLSConfig()` keeps IdP TLS on the PQC/FIPS curve set.

**Discovery and egress.** The issuer URL must be HTTPS unless it is loopback or
`allow_insecure_http` is explicitly enabled for development, and the discovery
document's `issuer` must exactly match the configured value. Every advertised
endpoint is revalidated, so a compromised or misconfigured discovery document
cannot point the server at a metadata service or plaintext endpoint. The HTTP
client is the webhook egress policy (metadata/link-local/multicast/broadcast
blocked, DNS result pinned, redirects disabled, environment proxies ignored),
and every response body is bounded to 256 KiB. Discovery and JWKS fetches are
singleflighted through in-flight channels, and an unknown `kid` can force at most
one JWKS refresh per 30 seconds, preventing an attacker from using bogus tokens
to exhaust the IdP or the server.

**Token and session verification.** The `alg` allowlist is
`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, and `EdDSA` (the latter
rejected in strict `GODEBUG=fips140=only` mode by conservative Vulnfrog project
policy, even though the Go Cryptographic Module v1.0.0 / CMVP #5247 includes
EdDSA); `alg=none` and HMAC algorithms are rejected. The
verifier checks exact `iss`, `aud` membership with `azp` for multi-audience
tokens, mandatory `exp`, `nbf`/`iat` within 60 seconds of skew, a constant-time
`nonce`, a strict JSON boolean `email_verified`, and a `userinfo` `sub` that
matches the ID token before any account is created or linked. The PKCE `S256`
exchange is sent to the token endpoint with the expected verifier, and a token
endpoint rejection never falls back to a weaker path. Login state lives in a
single-use `vf_oidc_tx` cookie that is `HttpOnly`, `SameSite=Lax`, and `Secure`,
sealed with AES-256-GCM using `cipher.NewGCMWithRandomNonce`, and cleared as soon
as the callback consumes it. `return_to` values are constrained to local paths:
protocol-relative `//`, backslash `/\`, absolute external URLs, and control
characters are refused, closing the open-redirect surface.

**Identity, roles, and lockdown.** Migration 10 extends `users` with
`auth_provider`, `oidc_issuer`, and `oidc_subject` and adds a partial unique
index on `(oidc_issuer, oidc_subject)`, so one IdP identity maps to one account
and a second IdP or an email rename cannot take over an existing user. Linking is
performed only for a verified email and preserves the local password hash, so an
existing password login keeps working after an SSO link. Group mapping selects
the highest privilege among `admin` > `operator` > `viewer` (`operator` maps to
the workspace `member` role), `email_verified_required` defaults to `true`, and
an empty `default_role` fails closed instead of granting viewer. OIDC-created
users have no password hash and are rejected by password login;
`disable_password_login` returns `403` on password endpoints while API keys and
the local `server init` / `server auth approve` recovery path remain available.
OIDC routes run under the existing `auth` token bucket.

**Audit.** Successful and denied SSO attempts append `auth.sso.login` and
`auth.sso.denied` to the external log store with action, actor,
`transport: "oidc"`, issuer, subject, mapped role, and outcome. The events never
contain tokens, authorization codes, ID-token assertions, or the client secret,
and the SQLite schema remains free of raw audit tables.

---

## 4. Code de-duplications and binary size accounting

### Unified modules

| Unified module | Replaced / now shared by | Notes |
| --- | --- | --- |
| `internal/netutil/ip.go` | IP classifiers previously duplicated in `internal/ebpf` (`IsPublicIP`), `internal/collectors` (`IsPublicBind`), `internal/analyzer` (`isLoopbackHost`), and `cmd/vulnfrog/format.go` (`classifyIP`). Adds `ParseAddr`, metadata checks, `ParseTrustedProxies`, and `ClientIP`. | Thin wrappers remain where an exported API is part of a package contract. |
| `internal/netutil/ssrf.go` | `internal/webhooks`, `internal/config/declarative.go`. | One `EgressPolicy` with DNS pinning, post-connect `RemoteAddr` verification, redirect policy, and proxy policy. |
| `internal/secret/secret.go` | Secret masking/merging and URL sanitization in webhooks and declarative config. | Centralizes `Mask`, `IsMasked`, `MaskMap`, `MergeMasked`, `HasUnresolved`, and `SanitizeURLSecrets`. |
| `internal/api/ratelimit.go` | Replaces the ad-hoc pairing limiter with a universal tiered token-bucket limiter. | Five tiers, bounded bucket map, trusted-proxy-aware client IP, standard headers. |
| `internal/api/body.go` | Shared gzip/JSON body limits (`readMaybeGzipJSON`), scheme parsing (`requestScheme`), and post-ingest fan-out (`afterFindingsPersisted`). | Used by snapshot/log/runtime ingest and install/root URL generation. |

### Binary sizes (`linux/amd64`, unified `GOFIPS140=v1.0.0` build)

Built with the `Makefile` `build-linux` flags: `CGO_ENABLED=0`,
`GOFIPS140=v1.0.0` (CMVP-validated Go Cryptographic Module v1.0.0, Certificate
#5247), `-trimpath -buildvcs=false -ldflags "-s -w"`.

| Artifact | v0.9.0 baseline | v0.10.0 measured | Delta |
| --- | ---: | ---: | ---: |
| `vulnfrog-linux-amd64` | 26,206,370 bytes (~24.99 MiB) | 26,325,154 bytes (~25.11 MiB) | +118,784 bytes (+116 KiB) |
| `vulnfrog-agent-linux-amd64` | 8,630,434 bytes (~8.23 MiB) | 8,675,490 bytes (~8.27 MiB) | +45,056 bytes (+44 KiB) |

The v0.10.0 bytes were measured from `bin/` after `make clean && make build-linux`;
the v0.9.0 bytes are the recorded baseline from commit `850e50c`. The v0.10.2
release adds the host-tag, prompt, and install-command surfaces, and the v0.10.3
release adds OIDC SSO (`internal/auth/oidc.go`) with no new module dependencies.
Both deltas are measured from the same reproducible `make build-linux` output
(`CGO_ENABLED=0 GOFIPS140=v1.0.0 -trimpath -buildvcs=false -ldflags "-s -w"`);
the v0.10.3 byte counts are re-measured by the Tier 2 build gate rather than
estimated here.

For `v0.23.0`, the same pure-Go FIPS 140-3 flags produce the measured sizes below
(`linux/amd64`; plugin binaries are standalone pure-Go modules with zero external
dependencies):

| Artifact | v0.23.0 measured size | Notes |
| --- | ---: | --- |
| `vulnfrog-linux-amd64` | ~48 MB | CLI plus Hub server |
| `vulnfrog-agent-linux-amd64` | 9.7 MB | Monitored Linux host agent (`<25 MiB` typical RSS) |
| `vulnfrog-plugin-aws-linux-amd64` | 6.6 MB | `plugins/cloud-aws` |
| `vulnfrog-plugin-azure-linux-amd64` | 6.6 MB | `plugins/cloud-azure` |
| `vulnfrog-plugin-gcp-linux-amd64` | 6.8 MB | `plugins/cloud-gcp` |
| `vulnfrog-plugin-iac-linux-amd64` | 3.0 MB | `plugins/iac` |
| `vulnfrog-plugin-migrate-wazuh-linux-amd64` | 3.0 MB | `plugins/migrate-wazuh` |

The v0.23.0 growth reflects PostgreSQL 16+ HA support (`github.com/jackc/pgx/v5`),
signed subprocess plugin hosting, cloud posture and eBPF baselines, the expanded
compliance and evidence surface, and the OCSF/webhook APIs, while the agent moved
from opt-in to default-on CO-RE eBPF with graceful posture-only fallback.

---

## 5. Residual risks and known gaps

**G1: rate limits are per process on single-node SQLite.** In the default
single-node SQLite mode, `rateLimiter` keeps buckets in process memory, so
multiple server replicas behind a load balancer do not share counters; use sticky
sessions, a shared edge limiter, or a single server process when strict global
limits are required. In PostgreSQL 16+ HA mode
(`server.database.driver: postgres`), HA middleware backs rate-limit buckets with
the shared `ha_rate_limits` table across replicas and fails closed with `503` when
the coordination store is unavailable.

**G2: webhook policy allows loopback and private targets by default.**
`DefaultWebhookEgressPolicy` is intentionally permissive for self-hosted
webhooks, while still blocking metadata, link-local, multicast, broadcast, and
redirect-based bypasses. Operators who need public-only egress should use
`StrictPublicEgressPolicy` in code or restrict destinations at the network edge;
there is no server YAML switch for strict egress yet.

**G3: S3 endpoints may use plain HTTP.** `NewS3ParquetStore` accepts `http://`
for MinIO and local test endpoints. Production deployments should use HTTPS;
the SigV4 uploader does not enforce TLS, though it honors the configured
outbound TLS minimum floor once an HTTPS endpoint is used.

**G4: `CollectLogs` timeout is caller-supplied.** The agent wraps collection in
15 seconds, but `collectors.CollectLogs` itself honors only the passed context.
Any new caller must supply a deadline.

**G5: upgrade `--insecure` exists.** `vulnfrog-agent upgrade --insecure` skips
TLS verification for the download. Since v0.12.1 it fails closed unless an
explicit `--sha256` digest is supplied, and a non-loopback plaintext `http://`
download also requires the explicit digest; `SHA256SUMS` is never auto-trusted
over unverified transport (§8). SHA-256 and binary-magic checks still run, and the
flag remains intended only for controlled mirrors.

**G6: tags are labeling, not authorization.** Host tags refine queries but do
not grant or restrict access. Anyone with the endpoint's read permission can
filter by any tag, and anyone with `hosts:enroll` can rewrite tags. Do not treat a
tag such as `env=prod` or `critical=true` as a security boundary; use workspaces
and RBAC for that.

**G7: OIDC `allow_insecure_http` exists.** The switch permits a non-loopback
plaintext issuer explicitly for local development. Production deployments must
leave it `false`; the server does not otherwise downgrade an `https` issuer, and
a plaintext issuer is rejected during config validation unless the switch or a
loopback host is present.

**G8: MCP stream quotas and event-notification broker are per process on single-node SQLite.**
In default single-node SQLite mode, the 8/principal, 64/workspace, and 256/server
stream quotas and the in-memory event-notification broker live in one server
process, the same deployment model as G1 (`rateLimiter`); multiple replicas do not
share stream counts or notification fan-out. In PostgreSQL 16+ HA mode
(`server.database.driver: postgres`), HA middleware adds shared per-principal
`events/stream` leases in `ha_stream_leases` (default 8 concurrent streams per
principal, renewable 90s lease renewed every 30s) so the per-principal bound is
shared across replicas; the in-process workspace/server stream counters and
notification broker fan-out remain per replica. Run a single server process or
coordinate shared workspace/server quotas and notification fan-out externally when
strict global bounds are required.

**G9: legacy agents remain usable for detection, not proof.** Agents that
predate the collector coverage and timestamp contract still submit snapshots and
findings, but their evidence is classified as legacy or pre-deployment and blocks
verified closure until the agent is upgraded and fresh post-deployment evidence
is collected.

**G10: verified closure requires a signing key and clock discipline.** Without
`proof_signing_key_file`, verification remains blocked (`signing_unavailable`)
and never emits unsigned closures. Rotating the proof signing key changes the
key ID; retain old public keys to verify historical proofs. Freshness and
deployment ordering are enforced against server and collector timestamps, so
skew beyond tolerance blocks verification rather than passing it. Governance
checkpoint matching is metadata matching, not proof that the checkpoint reflects
the live chain; obtain checkpoints over a trusted channel.

**G11: manual resolution is not verified remediation.** Manually closing a case
records workflow state only. It creates no proof and never enters verified-closure
exports (`include_verified=true` exports only signed `case_proofs` rows), and a
still-present risk opens a new episode on the next reconciliation.
`accepted_risk` is time-bounded and reopens automatically when it expires.

**G12: case-scoped webhook MCP tokens are intentionally narrow.** Tokens expire
within 15 minutes, cannot refresh, can read only the bound case resources, cannot
call tools, require an HTTPS webhook destination, and are invalidated on case
closure or move, webhook modification, or delegator loss. Treat host or finding
text as untrusted prompt input.

**G13: pairing quotas are per database.** The 256 per-workspace and 4096 global
pending pairing caps are enforced atomically inside one `BEGIN IMMEDIATE`
database transaction in SQLite. Multiple server processes sharing the same SQLite
database share these atomic quotas; deployments with separate databases do not.
In PostgreSQL 16+ HA mode (`server.database.driver: postgres`), the same quota
checks execute under PostgreSQL advisory locks so replicas sharing the PostgreSQL
database share the atomic quotas.

**G14: custom detection rules are bounded and read-only (no live sensor deployment).** Rule
validation rejects abuse, unsupported operators, and cycles, but a valid custom
rule with a broad condition can still generate high match volume during
evaluation. Custom YAML, Sigma, and Falco rules currently support validation,
read-only backtesting (`vulnfrog rules backtest`), and Falco-only shadow replay
(`vulnfrog rules import falco --shadow --events`), with no live rule
installation path onto the host eBPF sensor.

**G15: universal ingest trusts authenticated operators.** `POST
/api/v1/ingest/logs` and `vulnfrog ingest` parse untrusted external log text in a
memory-bounded parser, but events attributed to an operator-supplied hostname are
only as trustworthy as the caller holding `compliance:policy`. Do not treat
ingested custom-host events as independent host-agent attestation.

**G16: local OCI archive scanning is bounded extraction, not a sandboxed parser
process.** `internal/oci` never executes image content and enforces
traversal/whiteout/decompression/size limits, but it runs in-process. Treat
hostile archives with the same care as any untrusted input and keep the server/
CLI patched.

**G17: SCIM metadata is operator-controlled.** Trust in SCIM bearer tokens and
identity-provider group mappings is an operator deployment responsibility.
Rotate SCIM tokens, restrict `workspace:manage`, and review SCIM group/role
mappings.

**G18: external integration bridges and webhook delivery depend on configured
secrets and network policy.** Core signs webhooks, validates egress, and caps
request/response handling, but external bridges that consume webhooks/events and
call case-link APIs hold their own provider credentials. Rotation and secret
management remain operator responsibilities.

**G19: risk acceptance is a governance record, not a vulnerability fix.** Active
risk acceptances suppress matching findings only until their mandatory bounded
expiry and never delete evidence; expired or revoked acceptances reopen findings
when no other applicable acceptance or suppression remains.
OpenVEX import requires an operator-supplied owner and expiry. Workspace OpenVEX
is distinct from release `security/vex.json` (0 statements in v0.23.1, no release
`.openvex.json` emitted).

**G20: CIS Linux benchmarks, crosswalk tags, and evidence packs are not a certification.**
Catalog mappings and `automated`/`partial`/`manual` classifications reflect
observed host evidence and explicit manual guidance only; they do not constitute
SOC 2, ISO 27001, PCI DSS, HIPAA, or CIS certification, and signed evidence packs
prove archive integrity/signature provenance rather than compliance itself.

**G21: auto-upgrade trust is local-root-rooted and Cosign is outside FIPS.**
Opt-in auto-upgrade requires local root-controlled config/pin and systemd timer
enablement. Cosign keyless verification invokes an external binary outside the Go
FIPS 140-3 module boundary; use the pure-Go ECDSA P-256 channel where FIPS
boundary purity is required. `node-posture` disables host-only extended probes and
runtime pod enrichment by design.

---

## 6. Test and gate index

Run the full suite with:

```bash
CGO_ENABLED=0 GOFIPS140=v1.0.0 go test -count=1 ./...
CGO_ENABLED=0 GOFIPS140=v1.0.0 GODEBUG=fips140=only go test -count=1 ./...
CGO_ENABLED=1 GOFIPS140=v1.0.0 go test -race -count=1 ./...
```

The most relevant packages for this audit:

- `internal/netutil`: IP parsing, metadata blocking, trusted proxies, egress client, origin-only URL validation, independent TLS 1.2/1.3 floors, and the `InsecureSkipVerify` AST allowlist guard.
- `internal/detection`: zero-`regexp` engine, bounded YAML preflight, fixed operators/linear glob, Sigma/Falco import diagnostics, shadow replay and backtests (`detection_test.go`).
- `internal/ingest`: Syslog, JSON/JSONL, DNS, and Suricata EVE parsers and local Datadog archive import with `O_NOFOLLOW`, symlink, ratio/size, and reserved-source guards (`ingest_test.go`).
- `internal/migrate/wazuh`: read-only Wazuh API/export parsing, classification, parity report, artifact rendering with permission/symlink safety (`wazuh_test.go`).
- `internal/k8s`, `internal/oci`: strict kubeconfig/TLS/SSRF/redirect bounds and K8S-001..010/K8S-AUDIT-001..006 posture/audit rules; Registry v2/local OCI scanning with auth-realm, traversal, decompression, whiteout, parser, and VEX bounds (`k8s_test.go`, `oci_test.go`).
- `internal/auth/scim`: SCIM RFC 7643/7644 bearer tokens, role ceilings, denial tombstones, CAS updates, and atomic revocation (`scim_test.go`).
- `internal/export/ocsf`, `internal/webhooks`: OCSF v1.3.0 schema/enum validation, unified signed webhook validation/signing/payload formats, SSRF-pinned egress, airgap blocking, routing/storm/cooldown controls, and case-scoped token delivery (`ocsf_test.go`, `webhooks_test.go`).
- `internal/vex`, `internal/compliance`: bounded risk acceptance and strict OpenVEX v0.2.0 import/export; three honest, deepened CIS Linux catalogs plus the persisted-posture `cis_kubernetes` catalog with NIST crosswalk tags, signed/tamper-evident Continuous Evidence Packs unified onto `internal/proof` ECDSA P-256 digest envelopes, and Crypto Asset Graph/HNDL planner honesty (`vex_test.go`, `frameworks_test.go`, `evidence_pack_test.go`, `crypto_graph_test.go`, `internal/proof/proof_test.go`).
- `internal/kernelposture`, `internal/purl`, `internal/models/evidence.go`: authoritative running-vs-installed kernel comparison, canonical package PURL/distro parsing, canonical observations (`present`/`absent`/`unknown`), strict raw-report authority, and dual-clock freshness.
- `internal/collectors/host_test.go`, `internal/collectors/processes_test.go`, `internal/collectors/container_source_test.go`: `/proc/version` build and livepatch inspection, PID start-time-guarded executable inspection, and allowlisted 8 KiB container preload archive reads.
- `tools/vfvet`, `tools/vfmutate`, `bench/`: 9 static invariant checks in CI (`vfvet`), mutation testing harness (`vfmutate`), deterministic ABBA benchmark comparison, and the dual-arch fail-closed real-kernel `ebpf-kernel-gate` workflow jobs.
- `internal/releaseverify`: strict `SHA256SUMS`, signed release headers, canonical DER ECDSA P-256 verification, bounded `O_NOFOLLOW` reads (`verify_test.go`); `cmd/agent` auto-upgrade wave/rollback/pin tests (`upgrade_test.go`, `extended_probes_test.go`).
- `internal/secret` handles masking, merging, URL sanitization, and webhook redaction.
- `internal/api`: OAuth state machines, pairing and atomic pairing quotas, RBAC handlers, rate limiting and PostgreSQL HA coordination middleware (shared buckets, stream leases, OIDC replay nonces), CSRF, body caps, host-tag validation and audit, host token rotation (`hosts:rotate-token`, dual-slot confirm/revoke), case lifecycle and compliance closure exports, unified signed webhook/authz and case-scoped token delivery, cursor events, generic case external links, OIDC callback/cookie/redirect and password-lockdown paths, delegated JIT MCP grants, Runtime Watchdog Overseer, external decoys, cloud posture import/posture endpoints, and eBPF baseline management.
- `internal/auth`: API keys, sessions, OAuth token verification, Argon2 slots, HKDF-SHA256 Stage 1 purpose-separated dual readers (`local.go`, `hkdf_stage1_test.go`), case-scoped webhook token minting/revalidation, OIDC discovery/JWKS/token verification and role resolution, and field-level host-detail projections (`projection.go`).
- `internal/store/sqlite`: migrations 1-34, atomic initial-admin bootstrap, dual-token rotation slots with constraints/triggers, OIDC identity linking and role reconciliation, atomic OAuth/pairing/invite transitions, transactional authorized member/role/invite mutations (`BEGIN IMMEDIATE`), atomic pairing capacity quotas, case and proof tables, snapshot projections and content-addressed inventory blocks, typed policy/routing option columns, unified webhook/delivery and generic case-link tables (migration 27, no raw event rows), SCIM and risk-acceptance control-plane tables, governance chain tables and DB-fenced lease/prune tokens, delegated grants and receipts, decoy integrations and replay nonces, HA coordination tables, eBPF workload baselines, cloud posture snapshots and assets, last-owner guards, pruning, monotonic host revisions, the durable `analysis_jobs` queue, and MCP Events signal history/cursors.
- `internal/store/postgres`: schema v34 parity, remote TLS defaults and explicit sslmode policy, credential scrubbing in errors, advisory-lock migrations, PostgreSQL 16+ HA concurrency with `FOR UPDATE SKIP LOCKED`, DB-fenced analysis job and governance prune leases, shared HA rate-limit/stream-lease/replay-nonce tables, and live integration suites for fleet snapshots, cases, auth/RBAC, SCIM/risk/webhooks/K8s/OCI, and HA concurrency (`postgres_core_test.go`, `postgres_integration_test.go`).
- `internal/webhooks`, `internal/export/ocsf`: SSRF-pinned egress, redirect blocking, HMAC-SHA256 signing and anti-replay, `native`/`compact`/`ocsf` payload validation, airgap blocking, delivery budgets, case-scoped token delivery and prompt boundaries, HMAC secret minimums, and outbound secret scrubbing.
- `internal/config`: declarative SSRF and secret-mask validation, OIDC YAML/env validation, HTTP-bootstrap opt-in, 16-byte HMAC secret validation, origin-only `base_url`/`public_url`, startup `trusted_proxies` validation, TLS minimum versions for server and agent, loopback-only metrics listen validation, offline bundle keyring/max-age validation, and proof signing key validation.
- `internal/analyzer`, `internal/ebpf`: bounded caches, behavioral state, runtime-event argument redaction, cloud-to-host attack-path graph correlation, multi-key P-256 offline bundle keyring parsing/rotation, bundle `max_age` freshness enforcement, analyzer TLS floors, Hub-side deterministic eBPF workload auto-baselines (`baseline.go`, `baseline_test.go`), and W9 holdout gates (`baseline_holdout_test.go`, `internal/detection/holdout_test.go`).
- `internal/pluginhost` and `plugins/*`: signed manifest and keyring verification, offline install archives, anti-downgrade lockfile, Hub trust pins, child process environment scrubbing and output/timeout bounds, NDJSON JSON-RPC lifecycle, and end-to-end signed hosting of the five zero-dependency first-party plugins (`cloud-aws`, `cloud-azure`, `cloud-gcp`, `iac`, `migrate-wazuh`).
- `internal/cases`, `internal/proof`: deterministic case keys and grouping, frozen predicate families and version comparators, reconciler verification gates, signed `vulnfrog.proof.v1` closure proofs (`ECDSA-P256-SHA256-DER`), offline envelope verification, governance checkpoints, and governance receipts.
- `internal/collectors`: env stripping, caps, FIM/shadow handling, log bounds, default process-argument stripping, and the shared secret scrubber (`redact.go`).
- `internal/metrics`: loopback address validation, Prometheus exposition format, bounded label cardinality, route/method handling, and concurrent registry updates.
- `cmd/agent`: atomic upgrade, token persistence, CollectLogs timeout, client TLS floors, and `--tls-min-version` / `VULNFROG_AGENT_TLS_MIN_VERSION` precedence.
- `cmd/vulnfrog`: password prompt, version drift, report escaping, the concurrent `vulnfrog mcp` stdio bridge (parallel streams + tool calls, cancellation), `cases verify-proof` offline verification, bundle keyring/`--bundle-max-age` verification, metrics listener startup/shutdown, and client TLS floor precedence.
- `internal/compliance`: POA&M CSV formula neutralization and `include_verified=true` closure projection.
- `internal/mcp`: exactly 48 built-in tools with the permission matrix, case resources and proof envelopes, `vulnfrog://lessons`, cloud posture/snapshot resources, plugin resource/tool gating, case-scoped webhook and delegated JIT token enforcement, prompts, tag filters, workspace isolation, and MCP Events signal catalog, opaque cursors, and live SSE streaming.
- `internal/logstore`: path traversal, S3 key construction, and TLS minimum floors on S3/custom HTTP clients.
- `.github/workflows`: SHA-pinned action refs, least-privilege permissions, SLSA v1.0 Build L2 provenance attestations, the 9-check `vfvet` static invariant suite, the live PostgreSQL 16 `postgres-ha` race gate, the standalone `plugins` gate across all five first-party plugin modules (in both CI and Release, gating Release `binaries`), and the dual-arch fail-closed `ebpf-kernel-gate` job.

---

## 7. v0.11.0 addendum

**Zero new dependencies; Pure-Go FIPS 140-3 preserved.** The Security Context
Graph (`internal/analyzer/graph.go`), server-side advisory refresh, stale-library
collector, and default alert severity add nothing to `go.mod` and no CGo. The
OSV, CISA KEV, and EPSS HTTP clients all use `netutil.ClientTLSConfig()`, so
advisory egress enforces the same FIPS 140-3 TLS 1.2+ / hybrid ML-KEM PQC curve
set and bounded HTTP timeouts as the rest of the server. `CGO_ENABLED=0 GOFIPS140=v1.0.0`
(default `GODEBUG=fips140=on`) and `GODEBUG=fips140=only` remain green, and the
`cmd/agent` dependency-isolation gate
is unchanged. CISA KEV refresh sends `If-None-Match` and treats `304 Not
Modified` as no change, so repeated refreshes do not re-download or re-parse an
unchanged feed.

**Read-only `/proc/<pid>/maps` stale-library bounds.**
`internal/collectors/stale_libs_linux.go` opens each target `maps` file
read-only and reads no file contents or environment. The collector is bounded at
1 MiB per PID (64 KiB per line), 64 processes (128 raw candidates), and 16
deleted libraries per process, and it skips its own PID and the agent's own
process names. `ParseDeletedSharedLibs` keeps only deleted `.so`/`.so.N`
mappings, deduplicates paths, and `CorrelateStaleLibraries` enriches results only
from already-collected processes, systemd units, and listening sockets. The rule
emits one finding per daemon (`service-needs-restart`, NIST `SI-2`/`RA-5`);
`stale_libs_other.go` is a no-op outside Linux, adding zero new agent
dependencies.

**SQLite migration v11.** Migration 11 adds only
`policies.default_alert_severity TEXT NOT NULL DEFAULT 'high'`. There are still
zero raw-log, runtime-event, or audit tables in SQLite (CI gate); the field is
validated to `critical`, `high`, `medium`, or `low` before write, inherited by
signed webhooks that omit `min_severity`, and enforced by declarative
reconciliation.

**RBAC and audit coverage for the new API surface.**
`GET /api/v1/attack-paths` requires `findings:read`,
`GET /api/v1/hosts/{id}/risk-graph` requires `hosts:read`, and
`POST /api/v1/advisories/refresh` requires `compliance:policy`. Mutating
`default_alert_severity` requires `compliance:policy`. On-demand advisory refresh
appends an `advisories.refresh` audit event (actor, transport, outcome, and
`hosts`, `packages`, `new`, `kev_promotions`, `epss_spikes` counts, never tokens
or feed contents) to the external log store, and a failed refresh records a
`failure` outcome. Invalid
`default_alert_severity` values are rejected before any policy or channel write.

---

## 8. v0.12.1 security-hardening addendum

This release resolves six findings from the v0.12.1 security review. Each is
closed in code and covered by the listed regression tests; findings outside this
set are unchanged and are not claimed as remediated here.

| Finding | Area | Status | Remediation in v0.12.1 | Evidence |
| --- | --- | --- | --- | --- |
| **01** | Admin bootstrap / HTTP setup | **Resolved** | Initial admin creation is one SQLite transaction; HTTP setup is closed by default; startup fails closed on a real admin-bootstrap error (historical demo mode was removed in v0.20.0). | `internal/store/sqlite/workspaces.go` (`BootstrapInitialAdmin`), `internal/auth/local.go` (`SetupAdmin`), `internal/api/handlers.go` (`handleAuthSetup`), `server.allow_http_bootstrap` / `VULNFROG_ALLOW_HTTP_BOOTSTRAP` / `--allow-http-bootstrap` |
| **02** | Field-level RBAC projections | **Resolved** | Host detail and fleet overview apply principal-aware projections before sensitive sub-sections are queried or serialized. | `internal/auth/projection.go` (`HostDetailProjectionFor`, `ProjectSnapshot`, `FilterFindings`, `FilterDrift`), `GET /api/v1/hosts/{id}`, `GET /api/v1/overview`, MCP `get_host_detail` / `get_fleet_overview` |
| **03** | Process arguments and outbound secrets | **Resolved** | Routine process inventory strips arguments by default; the opt-in still scrubs secrets; eBPF evaluates raw args first, then redacts retained events and outbound payloads. | `internal/collectors/processes.go`, `internal/collectors/redact.go`, `internal/ebpf/detector.go` (`EvaluateAndRedactEvent`), `internal/ebpf/record.go` (`RedactRuntimeEvent`), `internal/webhooks` |
| **08** | OIDC role reconciliation | **Resolved** | Mapped roles are canonicalized, resolved only against built-in system roles, and reconciled atomically with fail-closed errors. | `internal/auth/oidc.go` (`CanonicalOIDCRole`, `ValidOIDCRole`), `internal/auth/local.go` (`LoginOrProvisionOIDCUser`), `internal/store/sqlite/workspaces.go` (`ReconcileOIDCUser`) |
| **12** | FIPS 140-3 HMAC key lengths | **Resolved** | A centralized 16-byte (128-bit) minimum is enforced for session and unified signed webhook HMAC secrets, with delivery paths refusing legacy short secrets. | `internal/secret/secret.go` (`MinHMACSecretBytes`), `internal/auth/crypto_validate.go`, `internal/webhooks/validate.go`, `internal/config/declarative.go` |
| **18** | Demo defaults / agent upgrade | **Resolved** | Historical v0.12.1 demo mode was hardened to loopback with ephemeral credentials and later removed completely in v0.20.0; `upgrade --insecure` and non-loopback plaintext downloads require an explicit `--sha256`. | `cmd/vulnfrog/hub.go`, `cmd/agent/upgrade.go` |

### Finding 01: Atomic admin bootstrap and closed-by-default HTTP setup

`sqlite.(*SQLiteStore).BootstrapInitialAdmin` now opens a single transaction,
verifies the workspace exists and has no users, inserts the first administrator,
seeds the four built-in system roles (`owner`, `admin`, `member`, `viewer`), and
writes the `owner` membership before committing. Any intermediate error rolls the
whole bootstrap back; an already-initialized workspace returns
`store.ErrAlreadyInitialized` rather than partially applying a second admin.

`POST /api/v1/auth/setup` is closed by default. The server rejects it with HTTP
`403 Forbidden` and guidance to initialize locally with `vulnfrog server init`
unless `server.allow_http_bootstrap: true`, `VULNFROG_ALLOW_HTTP_BOOTSTRAP=true`,
or `--allow-http-bootstrap=true` explicitly opts in. `GET /api/v1/auth/status`
reports `initialized`, `needs_setup`, and `http_bootstrap_enabled`, so operators
and clients can distinguish a fresh database from a disabled setup surface.
Startup also refuses to boot (non-zero exit) when configured
`VULNFROG_ADMIN_EMAIL` / `VULNFROG_ADMIN_PASSWORD` (or `server.admin_*`) bootstrap
fails with a real error; an already-initialized database remains an idempotent
no-op. Historical demo seeding was removed in v0.20.0.

Regression coverage: `internal/store/sqlite.TestBootstrapInitialAdmin`,
`internal/api.TestHTTPBootstrapClosedByDefault`,
`TestHTTPBootstrapEnabledAllowsSetup`,
`internal/api.TestAuthSetupLoginAndAPIKeyScopes`,
`internal/config.TestLoadHubConfigAllowHTTPBootstrap`, and
`cmd/vulnfrog.TestServeFailsFastWithoutSessionSecret`.

### Finding 02: Field-level RBAC projections across REST and MCP

`auth.HostDetailProjectionFor` derives a capability set from the authenticated
principal, and the composite read paths apply it before querying or serializing
sensitive sub-sections. Core host metadata and tags require `hosts:read`.
Findings, drift, attack surface, and raw snapshots require `findings:read`;
snapshots additionally require `hosts:read`. Snapshot facts and finding
categories are further gated on `compliance:read`, `fim:read`, `runtime:read`,
and `logs:read`, so a principal without the category permission never receives
that data even when `findings:read` is present.

`GET /api/v1/hosts/{id}`, `GET /api/v1/overview`, and MCP `get_host_detail` /
`get_fleet_overview` use the same projection. Built-in `owner`, `admin`, `member`,
and `viewer` roles retain full read visibility. Narrow custom roles or
downscoped OAuth tokens / API keys holding only `hosts:read` receive core host
metadata and tags with empty findings, drift, attack-surface, and snapshot
sections, and the server avoids issuing the underlying queries for those
sections.

Regression coverage: `internal/auth.TestHostDetailProjectionHostsReadOnly`,
`TestHostDetailProjectionHostsAndFindings`,
`TestHostDetailProjectionViewerKeepsEverything`;
`internal/api.TestHostDetailRBACHostsReadOnly` (also asserting overview,
attack surface, and host drift do not query or leak hidden data),
`TestHostDetailRBACHostsAndFindingsRead`,
`TestHostDetailRBACViewerSeesEverything`; and
`internal/mcp.TestGetHostDetailOmitsUnpermittedData`,
`TestGetHostDetailProjectsSnapshotAndGeneralFindings`,
`TestGetHostDetailFullViewerReturnsAllCategories`.

### Finding 03: Process-argument redaction and outbound secret scrubbing

Routine process inventory now defaults to executable-only visibility.
`internal/collectors/processes.go` (`ParseProcessListWithOptions`) keeps PID,
PPID, user, `comm`, network/listening context, and `argv[0]`, and drops the rest
of the command line unless an operator opts in with agent
`--retain-process-args`, `retain_process_args: true` in `agent.yaml`, or
`VULNFROG_RETAIN_PROCESS_ARGS=true`. Retained arguments still pass through
`collectors.SummarizeProcessArgs` / `RedactProcessArgs`, so known secret material
is replaced with `[REDACTED]`.

eBPF detection is behavior-first: the Linux sensor and runtime ingest handler
evaluate signature and behavioral rules against transient raw arguments in
memory (with `ebpf.EvaluateAndRedactEvent` providing the combined signature
helper), then `ebpf.RedactRuntimeEvent` scrubs `args` on the retained
`RuntimeEvent`, log-store records, findings, and every outbound signed webhook
payload (and snapshot ingest defensively scrubs `Facts.Processes[].Args`). The
pure-Go scrubber in `internal/collectors/redact.go` handles sensitive CLI flags
(`--password`, `--requirepass`, `-p`, `--token`, `--secret`, `--api-key`,
`--key`, `--auth`, `--header`, `-b`, and variants), secret `KEY=VALUE`
environment assignments, URL userinfo and sensitive query parameters, HTTP
`Authorization` / `Bearer` / `Basic` headers, known token prefixes (`vf_`,
`vfk_`, `vfa_`, `vfo_`, `ghp_`, `github_pat_`, `sk-`, `AKIA`, `xoxb-`, JWTs),
and complete or truncated PEM private-key/token blocks.

Regression coverage: `internal/collectors.TestScrubSecretsPEMBlocks`,
`TestScrubSecretsURLs`, `TestScrubSecretsHTTPAuth`,
`TestScrubSecretsKnownTokenPrefixes`, `TestScrubSecretsEnvAssignments`,
`TestScrubSecretsCLIFlags`, `TestSummarizeProcessArgs`,
`TestRedactProcessArgsQuoted`, `TestParseProcessList`;
`internal/ebpf.TestEvaluateAndRedactEventScrubsSecretsAfterDetection`,
`TestEventToLogEventScrubsSecretsDefensively`;
`internal/alerts.TestDispatchFindingsScrubsOutboundSecrets`;
`internal/webhooks.TestPayloadFormatsAndOCSFValidation`,
`TestDispatchAgentWebhookWithMCPTokenHeaderOnly`;
`internal/api.TestRuntimeIngestRedactsSecretsAfterDetection`;
`internal/config.TestAgentRetainProcessArgsDefaultsFalse` and the YAML/env
retain-args tests; `cmd/agent.TestRunFlagRetainProcessArgs`.

### Finding 08: Deterministic, fail-closed OIDC role reconciliation

Mapped OIDC role names are canonicalized before any database lookup:
`operator` and `member` resolve to the built-in `member` role, `admin` to
`admin`, and `viewer` to `viewer`. Unrecognized or empty roles fail closed with
`ErrOIDCRoleDenied`, so no session is minted.

`sqlite.(*SQLiteStore).ReconcileOIDCUser` performs identity linking, JIT
provisioning, and workspace-membership reconciliation in one SQLite transaction.
Role resolution matches only built-in system roles
(`workspace_roles.is_system = 1`), so a custom workspace role named `operator`
cannot hijack an SSO group mapping. Existing `owner` memberships and last-owner
safeguards are preserved, and any role lookup, identity conflict, or persistence
error aborts the transaction and mints zero sessions.

Regression coverage: `internal/auth.TestOIDCRoleHelpers`,
`TestLoginOrProvisionOIDCJITProvisioning`,
`TestLoginOrProvisionOIDCCustomRoleCannotHijackMember`,
`TestLoginOrProvisionOIDCRejectsUnknownRole`,
`TestLoginOrProvisionOIDCStoreErrorFailsClosed`,
`TestLoginOrProvisionOIDCPreservesLastOwner`,
`TestLoginOrProvisionOIDCOwnerNotDowngraded`;
`internal/store/sqlite.TestReconcileOIDCUser`.

### Finding 12: Strict FIPS 140-3 HMAC secret minimum length

Go 1.26 strict FIPS mode (`GODEBUG=fips140=only`, a strict assessment/CI testing
mode per Go's `crypto/fips140` documentation) panics when an HMAC key is shorter
than 112 bits (14 bytes). Vulnfrog enforces a centralized 16-byte
(128-bit) minimum, with 32+ bytes recommended, through
`secret.MinHMACSecretBytes` and `secret.ValidateHMACSecret` /
`ValidateOptionalHMACSecret`. The rule covers `server.session_secret` on
startup (demo mode was removed in v0.20.0, so there is no separate demo secret
path) and unified signed webhook `signing_secret` when non-empty. REST returns `400 Bad Request`, MCP returns a
JSON-RPC tool error, and startup or declarative reconciliation returns a
validation error; delivery paths also re-validate before signing so a legacy
short secret stored before the upgrade cannot panic under strict FIPS mode.

Regression coverage: `internal/secret.TestValidateHMACSecret`;
`internal/api.TestShortHMACSecretsRejected`;
`internal/alerts.TestValidateChannelConfigWebhookSecret`,
`TestWebhookDeliveryRejectsLegacyShortSecret`;
`internal/webhooks.TestValidationSSRFHTTPSHeadersAndMasking`,
`TestDispatchRejectsLegacyShortHMACSecret`;
`internal/config.TestReconcileDeclarativeRejectsShortHMACSecrets`.

### Finding 18: Hardened demo defaults and agent upgrade digest guard

In v0.12.1, demo mode was hardened to bind `127.0.0.1:8080` (loopback-only) by
default, warn on explicit non-loopback bindings, and generate ephemeral random
admin passwords and session secrets instead of static values. Demo mode was
removed completely in v0.20.0; the agent upgrade digest guard below remains in
force.

`vulnfrog-agent upgrade` fails closed when `--insecure` is used without an
explicit `--sha256` digest, and when the asset is downloaded from a non-loopback
`http://` URL without an explicit digest. `SHA256SUMS` is not auto-trusted over
unverified TLS or plaintext transport; checksum, binary-magic, and atomic-replace
verification still run after the digest is pinned.

Regression coverage: `cmd/agent.TestUpgradeInsecureWithoutSHA256FailsClosed`,
`TestUpgradeInsecureWithExplicitSHA256Succeeds`,
`TestUpgradeInsecureWrongSHA256LeavesTargetUntouched`,
`TestUpgradeRejectsPlaintextNonLoopbackDownload`,
`TestUpgradeAllowsPlaintextHTTPWithDigest`,
`TestUpgradeClientBlocksHTTPSDowngrade`.

---

## 9. v0.13.0 Evidence Integrity & Durable Analysis Pipeline delta

This release closes six findings from the v0.13.0 review. Each is enforced in code
and covered by the listed regression tests; findings outside this set are unchanged
and are not claimed as remediated here. Schema v12 adds only `hosts.revision` and
the `analysis_jobs` queue, which stores job state and never raw log, runtime-event,
or audit content, so the SQLite boundary and the CI table-name gate are unchanged.

| Finding | Area | Status | Remediation in v0.13.0 | Evidence |
| --- | --- | --- | --- | --- |
| **04** | Collector evidence completeness | **Resolved** | Snapshots carry per-collector `collector_reports`; only `complete` reports are authoritative for resolving findings or proving removal drift, and legacy agents remain backward-compatible. | `internal/models/models.go` (`CollectorReport`, `CollectorReportFor`, `CollectorAuthoritative`), `internal/analyzer/analyzer.go` (`FindingCollectors`, `CarryForwardUnverifiedFindings`), `internal/analyzer/drift.go`, `internal/analyzer/fim.go`, `internal/api/ingest.go` (`preserveNonAuthoritativeFacts`) |
| **05** | Compliance readiness overstatement | **Resolved** | Readiness is computed from 4-state control outcomes and fleet evidence coverage; empty or partially observed fleets are `insufficient_evidence` / `partial_evidence` with zero readiness instead of a perfect score. | `internal/compliance/compliance.go` (`BuildSummary`), `internal/models/models.go` (`ComplianceSummary`, `ControlOutcome*`, `AssessmentStatus*`), OSCAL/POA&M/HTML renderers in `internal/compliance` and `cmd/vulnfrog/report.go` |
| **06** | Durable analysis and revision races | **Resolved** | Schema v12 adds monotonic `hosts.revision` and a restart-recoverable `analysis_jobs` queue; commits are revision-checked, and per-host coalescing preserves drift and FIM transitions already accepted with each snapshot. | `internal/store/sqlite/migrations.go` (migration 12), `internal/store/sqlite/analysis_jobs.go` (`AcceptSnapshotAtomic`, `CommitHostAnalysisIfRevision`, `LeaseAnalysisJob`, `RecoverRunningAnalysisJobs`, `FailAnalysisJob`, `CompleteAnalysisJob`), `internal/api/ingest.go` |
| **07** | Fail-open policy loading | **Resolved** | Workspace policy reads substitute `models.DefaultPolicy` only on `store.ErrNotFound`; every other store error propagates, so an unreadable policy cannot silently fall back to permissive defaults. | `internal/api/server.go` (`loadWorkspacePolicy`), `internal/api/compliance.go` (`loadComplianceContext`), `internal/api/handlers.go` (`handleGetPolicy`, `handleUpdatePolicy`), `internal/mcp/server.go` (`getPolicy`) |
| **11** | OSV batch length validation | **Resolved** | `/v1/querybatch` must return exactly one result per query; a short or long response fails the batch, sets `OSVFailed`, and does not cache the failed batch, so packages are retried on the next analysis. | `internal/analyzer/osv.go` (`OSVClient.batch`, `queryBatch`), `internal/analyzer/analyzer.go` (`Analyze` sets `OSVFailed`) |
| **17** | Async ingest queue backpressure | **Resolved** | Snapshot acceptance is bounded by a global pending-job limit with one job per host and answers `503 Service Unavailable` with `Retry-After` instead of growing the queue without limit; `analysis_pending` exposes outstanding work. | `internal/api/ingest.go` (`handleIngestSnapshot`, `ErrQueueFull` path), `internal/store/sqlite/analysis_jobs.go` (`AcceptSnapshotAtomic`, `CountPendingAnalysisJobs`), `GET /api/v1/overview` |

### Finding 04: Authoritative-only finding and drift resolution

`models.SnapshotFacts.CollectorReportFor` normalizes the five collector statuses
(`complete`, `partial`, `unavailable`, `unsupported`, `skipped`) and treats a
report as authoritative only when it is `complete`. Legacy snapshots without
`collector_reports` (and snapshots omitting an individual collector entry) fall
back per collector through the legacy `collectors` list: when both structured
and legacy entries are absent, fast scans classify slow collectors as `skipped`,
while other collectors default to `complete` unless explicitly marked failed in
`collectors`. `analyzer.FindingCollectors` maps each finding to
the collector domains that must be authoritative, and
`analyzer.CarryForwardUnverifiedFindings` keeps prior findings open when any of
those domains is not authoritative. `ComputeDrift` applies the same gate before
emitting removal events, and `internal/api/ingest.go` preserves prior package,
port, firewall, SSH, TLS, and slow-collector facts for non-authoritative passes.
An `unavailable` firewall with no rules also no longer produces a false
"firewall inactive" finding.

**v0.21.1 Gate 3 exception:** when both structured `collector_reports` and
legacy `collectors` entries are absent for a collector (other than slow
collectors on fast scans, which classify as `skipped`), the fallback defaults to
`complete`, so missing collector reports can still resolve absent ordinary CVE
or toxic findings unless explicitly marked failed in the legacy `collectors`
list. Strict raw `collector_reports` presence and freshness currently applies
only to library-linked `RuleToxicPublicService` findings
(`internal/analyzer/analyzer.go`), and full raw-report remediation is tracked
separately before tagging `v0.21.1`.

**Closed in v0.22.0:** PR #88 closed this pre-tag Gate 3 exception by
enforcing the unified Evidence Coverage Contract (evidence schema v2 /
observation schema v1) and strict raw-report authority: `Analyze` and
`CarryForwardUnverifiedFindingsWithOptions` require raw `collector_reports`
entries for authoritative collector decisions, missing raw reports or unknown
observations keep findings open, carried inventory cannot prove absence, and
freshness is checked against both ingest and evaluation clocks across analyzer,
ingest, case verification, and fleet surface projections.

Regression coverage: `internal/analyzer.TestCarryForwardUnverifiedFindingsCollectorCompleteness`,
`TestComputeDriftSkipsNonAuthoritativeCollectors`, `internal/api.TestFullSnapshotCarriesForwardOnFailedCollectors`.

### Finding 05: Readiness that cannot be inflated by missing evidence

`compliance.BuildSummary` assigns every tracked control one of four outcomes:
`pass`, `fail`, `unknown`, or `not_applicable`. With `observed_hosts == 0` every
control is `unknown`, `readiness_score` and `control_pass_rate` are `0`, and
`assessment_status` is `insufficient_evidence`. A partially observed fleet is
`partial_evidence` whenever any host lacks a snapshot or any control remains
unknown. `coverage_percent`, `observed_hosts`, `total_hosts`, and the per-control
assessment list are serialized through REST, OSCAL, the CLI summary, and the
offline HTML report, so no surface presents an empty workspace as fully ready.

Regression coverage: `internal/compliance.TestBuildSummaryEmpty`,
`TestBuildSummaryUnscannedFleet`, `TestBuildSummaryPartialCollectorCoverage`,
`TestRenderOSCALEmptyOmitsEmptyArrays`; `cmd/vulnfrog.TestComplianceInsufficientEvidenceSurfacing`.

### Finding 06: Revision checks, restart recovery, and coalescing

`AcceptSnapshotAtomic` writes the snapshot, inventory, drift, and FIM transition
findings, increments `hosts.revision`, and upserts one job per host in a single
transaction. `CommitHostAnalysisIfRevision` returns `store.ErrStaleRevision` when
a newer snapshot has advanced the revision, so a late worker cannot overwrite
newer results. `LeaseAnalysisJob` uses a lease and finite attempt budget;
`RecoverRunningAnalysisJobs` returns `running` jobs to `pending` at startup;
`FailAnalysisJob` retries with backoff before `failed`; and
`CompleteAnalysisJob`, `FailAnalysisJob`, and `ReleaseAnalysisJob` are
snapshot-scoped so a worker cannot finish a superseded job. Coalescing swaps the
pending job in place, while drift and FIM transitions were already committed with
each accepted snapshot, so A→B→C sequences keep their transitions.

Regression coverage: `internal/store/sqlite.TestMigrationV12HostRevisionAndAnalysisJobs`,
`TestAcceptSnapshotAtomicQueueAndRevision`, `TestCommitHostAnalysisIfRevision`,
`TestAnalysisJobLeaseBackoffAndRecovery`, `TestLeaseAnalysisJobExpiredLeaseReclamation`,
`TestCompleteAnalysisJobIgnoresSupersededSnapshot`; `internal/api.TestAsyncSnapshotStaleAnalysisDoesNotOverwriteNewer`.

### Findings 07, 11, and 17: Fail-closed inputs and bounded background work

Policy loading is fail-closed: `loadWorkspacePolicy` and `loadComplianceContext`
return the default policy only for `store.ErrNotFound` and otherwise return the
error, which the REST handlers surface as HTTP `500` and MCP surfaces as a tool
error. `handleGetPolicy` and `handleUpdatePolicy` follow the same rule.

OSV batch integrity is strict: `OSVClient.batch` rejects a `/v1/querybatch`
response whose result count differs from the query count, and `queryBatch` does
not store results from a failed chunk, so a malformed response cannot poison the
cache or be read as "no vulnerabilities". `Analyze` propagates the failure as
`OSVFailed`, which keeps prior CVE findings open instead of resolving them.

Async ingest is bounded: `AcceptSnapshotAtomic` checks the global pending-job
limit before enqueuing and returns `store.ErrQueueFull`; `handleIngestSnapshot`
maps that and an unavailable background context to `503 Service Unavailable` with
`Retry-After: 5`. `GET /api/v1/overview` reports `analysis_pending`, and the CLI
and smoke suite poll it until analysis drains.

Regression coverage: `internal/analyzer.TestOSVQueryBatchResultCountMismatch`,
`TestAnalyzeSetsOSVFailedOnBatchResultCountMismatch`;
`internal/api.TestAsyncSnapshotQueueBoundsAndCoalescesPerHost`,
`TestAsyncSnapshotIngestTracksPendingAnalysis`.

## 10. v0.14.0 Operational Reliability delta

This review covers Findings 09, 10, 13, 14, 15, and 16. The schema v12 inventory
in §1 is the prior baseline. Migration 13 in `internal/store/sqlite/migrations.go`
adds `hosts.agent_uptime_seconds` and `delivery_outbox` (with
`ON DELETE CASCADE` on `workspace_id`). SQLite still defines no `security_logs`,
`runtime_events`, `audit_logs`, or `raw_logs` tables. The outbox is a delivery
queue, not a searchable archive; signed webhook payloads exclude destination
credentials/tokens, and audit retry payloads store scrubbed compact intents.

| Finding | Area | Status | Remediation in v0.14.0 | Evidence |
| --- | --- | --- | --- | --- |
| **09** | Search completeness | **Implemented** | Page counts, explicit incomplete-result flags, and resumable cursors distinguish missing evidence from an empty search. | `internal/logstore/logstore.go` (`EncodeCursor`, `ParseCursor`), `internal/logstore/parquet.go`, `cmd/vulnfrog/cmd_ops.go` (`warnLogSearch`) |
| **10** | S3 durability and retention | **Implemented** | Content-addressed files and durable `.s3-outbox/` manifests protect unreplicated partitions and quarantine corrupt manifests. Bucket expiry remains an operator responsibility. | `internal/logstore/s3.go` (`appendDeterministicLocalFiles`, `reconcileDueUploads`, `FlushPendingUploads`, `Prune`), `docs/OPERATIONS.md` |
| **13** | OAuth refresh atomicity & CLI persistence | **Implemented** | Single-transaction `RotateOAuthRefreshToken` rolls back revocation on insert failure while preserving family reuse revocation; CLI/MCP propagate `errTokenPersist` and guard dirty in-memory tokens. | `internal/store/sqlite/oauth.go` (`RotateOAuthRefreshToken`), `internal/api/oauth.go` (`oauthTokenRefresh`), `cmd/vulnfrog/client.go` (`persistTokens`), `cmd/vulnfrog/config.go` (`withConfigLock`) |
| **14, 15** | Agent liveness & telemetry batching | **Implemented** | Independent execution lanes decouple heartbeats from slow snapshots, separate host vs agent uptime, and enforce 512 KiB / 500-event batching with 413 bisect and explicit drop counters. | `cmd/agent/main.go` (`runDaemonWithClient`, `partitionTelemetryBatches`, `shipTelemetry`), `cmd/agent/client.go`, `internal/ebpf/sensor.go` (`RecordDeliveryDropped`) |
| **16** | Delivery outbox & audit durability | **Implemented** | Leased delivery retries in SQLite `delivery_outbox` handle signed webhook deliveries (preserving event identity metadata) and scrubbed audit-intent retries with dead-letter visibility in health and `doctor`. | `internal/store/sqlite/outbox.go`, `internal/api/server.go`, `internal/audit/service.go` (`outboxPayload`), `internal/api/audit.go` (`appendAudit`), `internal/webhooks/engine.go` |

### Finding 09: Incomplete evidence and pagination

`ParquetStore.Query` marks skipped unreadable files as `partial` and reports scan
limits separately from page size. `returned_count`, `matched_count` and
`scanned_count` distinguish a displayed page from known matches and work done.
Neither a truncated page nor a partial scan establishes exhaustive absence.
`EncodeCursor` and `ParseCursor` (input capped at 1 KiB) use timestamp and event
ID, so equal timestamps do not collapse into a single boundary and 0-match scan
caps advance cleanly. Cursors are positions, not snapshots.

`cmd/vulnfrog/cmd_ops.go` and `cmd/vulnfrog/cmd_audit.go` accept `--cursor` and
warn on incomplete text results. `internal/mcp/server.go` (`querySecurityLogs`,
`queryRuntimeEvents`, `queryAuditLog`) accepts `cursor` and maps invalid cursors
cleanly; consumers must inspect the structured flags and warnings rather than
relying on the length of `events`.

Regression coverage: `internal/logstore.TestParquetStoreSkipsCorruptPartitionFiles`,
`TestParquetQueryCompletenessMetadataAndCursorPagination`;
`internal/mcp.TestMCPLogSearchCompletenessMetadataAndInvalidCursor`;
`scripts/smoke-cli.sh` checks the CLI page boundary, warning, and MCP response.

### Finding 10: Recoverable S3 writes and explicit archive boundaries

`appendDeterministicLocalFiles` sorts rows and derives the partition filename
from batch content. Retrying identical input reuses the filename and object key;
this does not deduplicate arbitrary overlapping batches. `saveManifest` persists
upload state in `.s3-outbox/`. `attempt` verifies payload existence and SHA-256
digest before upload (treating missing local files as errors rather than silent
deletes), quarantines malformed manifests as `.corrupt`, and updates cached atomic
backlog counters for `UploadBacklog`. Background reconciliation and
`FlushPendingUploads` retry outstanding work.

`S3ParquetStore.Query` and `Stats` use the local cache and report backlog counts.
`Prune` protects days with outstanding manifests and never expires bucket objects.
An operator must configure lifecycle rules and rehydrate replacement hosts before
querying old partitions. Losing the only local disk before upload can still lose
evidence.

Regression coverage: `internal/logstore.TestS3ParquetStoreUploadsSignedPartitions`,
`TestS3ParquetStoreValidationAndDefaults`,
`TestS3ParquetStoreDurableOutboxOutageRestartAndReconcile`,
`TestS3ParquetStoreDeterministicDeduplication`,
`TestS3ParquetStoreMissingFileAndCorruptManifestHandling`,
`TestS3ParquetStoreBackgroundReconcilerAndClose`.

### Finding 13: Atomic OAuth refresh rotation and CLI persistence

`RotateOAuthRefreshToken` in `internal/store/sqlite/oauth.go` revokes the old
refresh token conditionally (`revoked_at IS NULL AND refresh_expires_at > ?`) and
inserts the replacement token in a single SQLite transaction. Any insert error
rolls back revocation and maps to HTTP `500 server_error` in `oauthTokenRefresh`,
keeping the old refresh token usable for retry while preserving immediate family
revocation on post-commit refresh token reuse.

In `cmd/vulnfrog/client.go`, `persistTokens` propagates `errTokenPersist` with
actionable permission/re-login guidance instead of swallowing config save errors,
and sets `tokensDirty` on write failure so subsequent refreshes do not adopt a
stale consumed refresh token from disk. `cmd/vulnfrog/config.go` distinguishes
cross-process lock contention (`errConfigLockBusy`) from real persistence I/O
failures while preserving `0600` atomic writes and `Chmod` error checking.

Regression coverage: `internal/store/sqlite.TestRotateOAuthRefreshTokenAtomicAndRollback`;
`internal/api.TestOAuthRefreshReuseRevokesTokenFamily`,
`TestOAuthRefreshRotationFailureReturns500AndKeepsOldTokenUsable`;
`cmd/vulnfrog.TestTokenRefreshPersistFailurePropagatesAndPreservesDirtyMemory`.

### Findings 14, 15, and 16: Agent liveness, telemetry limits, and delivery outbox

**Liveness (Finding 14).** `runDaemonWithClient` in `cmd/agent/main.go` schedules
heartbeats (with bounded retry), snapshots, enabled log collection, and active
runtime delivery on independent goroutines. `readHostUptimeSeconds` reads
`/proc/uptime`; `HeartbeatRequest` in `cmd/agent/client.go` and
`RecordHostHeartbeat` in `internal/store/sqlite/analysis_jobs.go` distinguish host
OS `uptime_seconds` from elapsed process `agent_uptime_seconds`. Restarting the
agent no longer implies that the host rebooted.

**Telemetry loss (Finding 15).** `partitionTelemetryBatches` accounts for JSON
framing and caps batches at 512 KiB and 500 events with UTF-8-safe truncation.
`shipTelemetry` recursively bisects HTTP 413 failures, drops irreducible
single-event 413 and HTTP 400/422 rejections with explicit counters, and returns
only unsent batches on transient errors. `telemetryDroppedLogs` counts log losses;
`Sensor.RecordDeliveryDropped` in `internal/ebpf/sensor.go` accounts for runtime
`delivery_dropped` separately from kernel capture loss (`events_dropped`).

**Delivery retries & audit durability (Finding 16).** `internal/webhooks/engine.go`
(`WebhookOutboxPayload`, sanitizing `URL` and text and preserving stable event
identity across retries) keeps destination credentials and ephemeral MCP tokens
out of SQLite.
`appendAudit` in `internal/api/audit.go` and `recordAudit` in
`internal/mcp/server.go` enqueue scrubbed compact `audit.outboxPayload` intents
when the log store fails. `EnqueueDelivery` deduplicates inserts;
`ClaimPendingDeliveries` leases due work to `ProcessDeliveryOutboxOnce` in
`internal/api/server.go`; CAS-guarded `MarkDeliverySucceeded` and
`MarkDeliveryRetryOrDeadLetter` transition leased rows with capped exponential
backoff to `delivered` or `dead_letter` (without burning attempts on shutdown
cancellation). Delivery is at least once. `PruneExpiredHistory` and
`PruneDeliveryOutbox` delete only expired `delivered` and `dead_letter` rows,
never `pending` or `leased`. `/api/v1/health` and `cmd/vulnfrog/cmd_doctor.go`
surface `outbox_pending` and `outbox_dead_letter` separately.

Regression coverage: `internal/ebpf.TestSensorDeliveryDroppedSeparateFromCaptureDropped`;
`cmd/agent.TestRunDaemonHeartbeatsNotBlockedBySlowSnapshotAndDistinctUptime`,
`TestTelemetryBatchingAndAdaptive413AndDrops`;
`internal/store/sqlite.TestDeliveryOutboxLifecycleDedupeLeaseCASAndPrune`;
`internal/api.TestWebhooksAPICRUDRBACMaskingTestAuditAndOutbox`.

---

## 11. v0.15.0 Architectural Consolidation & Evidence Confidence delta

| Finding | Area | Status | Remediation in v0.15.0 | Evidence |
|---|---|---|---|---|
| **19** | REST/MCP drift | Closed | REST (`internal/api`) and MCP (`internal/mcp`) use transport-independent `FleetService`, `HostService` and `FindingService` in `internal/service`. | Fleet overviews agree on host count, posture score, and `evidence_confidence` (historical demo flag removed in v0.20.0). The MCP surface remains exactly 37 tools. Counting-store checks preserve RBAC query skipping. |
| **20** | Fleet-scale storage | Closed | Migration 14 adds `hosts.inventory_hash` and composite indexes. Unchanged inventories skip replacement. `GetLatestSnapshots` batches authorized reads and `ListHostsPage` bounds advisory re-evaluation. | SQLite contains no raw log, audit or runtime tables. Parquet caches footer statistics in bounded memory. `Append` encodes and stages data before locking for atomic rename. |
| **21** | Evidence quality and probe semantics | Closed | `EvidenceConfidence` distinguishes incomplete evidence from service availability. REST, MCP, CLI `status`, `doctor` (still five checks) and offline HTML reports surface confidence. | `GET /api/v1/ready` returns `200` or `503`. `GET /api/v1/health` returns `200` with `ready`, `evidence_level` (pipeline-only), `analysis_pending`, `analysis_failed`, `advisory_status`, plus `readiness_reasons` and `oldest_pending_seconds` when non-empty/non-zero. Neither public probe enumerates hosts. |

All 21 findings from the v0.12.0 full-codebase audit are now closed across v0.12.1, v0.13.0, v0.14.0 and v0.15.0.

## 12. v0.16.0 Deep Lightweight Scale delta

- No new `go.mod` dependencies. The pure-Go `GOFIPS140=v1.0.0` build (CMVP-validated Go Cryptographic Module v1.0.0, Certificate #5247; default `GODEBUG=fips140=on`) and strict runtime test mode (`GODEBUG=fips140=only`) are unchanged. The interface remains at 37 MCP tools and five `vulnfrog doctor` checks.
- SQLite migration 15 adds only compact host snapshot summary columns, `findings.severity_rank` and indexes. It creates no `security_logs`, `runtime_events`, `audit_logs` or `raw_logs` tables.
- SQL applies `Categories` before `LIMIT` using the same RBAC boundaries as `auth.HostDetailProjection`. The application retains its post-filter for defense in depth.
- The eBPF `openat` allowlist includes configured canary prefixes dynamically. If custom prefixes exceed capacity, filtering falls back to broader collection rather than dropping configured traps. Self-exclusion skips only the agent’s own TGID.
- Docker package inspection uses read-only `GET /containers/{id}/archive` over the Docker-compatible API only; the CLI metadata fallback uses `docker ps` and `inspect` for metadata only. Command execution inside containers from package readers is prohibited and enforced by regression tests; there is no command-execution fallback. Byte caps bound reads and trimming at stanza boundaries discards partial records. The agent remains read-only and `cmd/agent` retains its dependency isolation.

## 13. Supply-Chain Hardening: Reproducible Go Binaries, CycloneDX 1.6 SBOMs, OpenVEX v0.2.0 & SLSA v1.0 Build L2

The v0.23.1 release keeps the same supply-chain gates and the artifact inventory
with the `vulnfrog-agent` container image and OCI Helm chart (`0.8.1`) described
in this section. Both CI and Release test jobs run `tools/vfvet` (9 static checks).
These workflows retain the dual-arch `ebpf-kernel-gate` job (`ubuntu-24.04`
amd64 + `ubuntu-24.04-arm` arm64), running
`TestExtendedOpenatRealKernelGate` under strict FIPS and failing closed on skips
or missing pass output, and a standalone `plugins` job in CI and Release that
verifies all five first-party plugin modules (`plugins/cloud-aws`,
`plugins/cloud-azure`, `plugins/cloud-gcp`, `plugins/iac`,
`plugins/migrate-wazuh`) have exactly one module dependency line (zero external
Go dependencies), then runs `go vet`, strict `GODEBUG=fips140=only` tests, and
the race test suite in each module. The Release `binaries` job depends on `test`,
`ebpf-kernel-gate`, and `plugins`, so a plugin regression blocks release binaries
and the downstream container and Helm jobs.

Verification for v0.23.1 also covers the PostgreSQL 16+ HA store
(`internal/store/postgres`, including live migration, parity, multi-replica
concurrency, and DB-fenced lease tests gated by the CI `postgres-ha` job against
`postgres:16-alpine` with zero skips), the signed subprocess plugin host
(`internal/pluginhost`, including keyring rotation, offline archive limits,
manifest strictness, and end-to-end signed plugin hosting), the five standalone
`plugins/*` modules, Hub-side eBPF baseline lifecycle/poisoning/hard-invariant
guardrails and W9 holdout evaluation (`internal/ebpf/baseline*`,
`internal/detection/holdout.go`), and the cloud posture store and API/MCP
resources (`cloud_posture_snapshots`, `cloud_assets`, `internal/api/cloud_posture*`,
`internal/mcp/resources_cloud*`). Release `security/vex.json` has 0 statements in
v0.23.1, so no release `.openvex.json` asset is emitted; workspace risk acceptance
separately supports workspace OpenVEX v0.2.0 export/import and is not a release
artifact.

**Release inventory.** Each release publishes 10 pure-Go FIPS 140-3 binaries
(`vulnfrog` and `vulnfrog-agent` for Linux and macOS `amd64`/`arm64`, plus Windows
CLI `vulnfrog-windows-amd64.exe` and `vulnfrog-windows-arm64.exe`), 8 Linux `.deb`
and `.rpm` packages for `vulnfrog` and `vulnfrog-agent` on `amd64` and `arm64`, 10
per-binary CycloneDX 1.6 SBOMs (`<binary>.cdx.json`), `SHA256SUMS` with its keyless
Cosign Sigstore bundle (`SHA256SUMS.sigstore.json`), the optional OpenVEX v0.2.0
document only when reviewed statements apply (omitted in v0.23.1 because
`security/vex.json` has 0 statements), the multi-arch GHCR server image (`ghcr.io/lilfrogdev/vulnfrog`,
`linux/amd64` and `linux/arm64`), the multi-arch `vulnfrog-agent` GHCR image
(`ghcr.io/lilfrogdev/vulnfrog-agent`, `linux/amd64` and `linux/arm64`), and the
OCI Helm chart (`oci://ghcr.io/lilfrogdev/charts/vulnfrog`) published by the
`helm` release job for stable tags.

**Deterministic reproducible Go builds.** The pure-Go FIPS 140-3 binaries reproduce
byte-for-byte across clean build directories under identical `SOURCE_DATE_EPOCH`,
UTC `BUILD_DATE`, 12-char `COMMIT`, `VERSION`, pinned Go toolchain `1.26.12`,
`CGO_ENABLED=0`, `GOFIPS140=v1.0.0`, and `-trimpath -buildvcs=false`.
`scripts/verify-reproducible.sh` (`make verify-reproducible`) builds `vulnfrog` and
`vulnfrog-agent` in two separate clean temporary directories with isolated Go build
caches and asserts identical SHA-256 digests. `.deb`/`.rpm` archive metadata and
container image layers are outside the byte-identical claim unless independently
verified.

**CycloneDX 1.6 SBOMs.** Every binary has a deterministic CycloneDX 1.6 SBOM
(`<binary>.cdx.json`) generated with checksum-pinned `cyclonedx-gomod` using
`-std -noserial -notimestamp`, and validated in the release workflow before
checksum generation and signing. Each SBOM is covered by `SHA256SUMS` and the
Cosign signature.

**OpenVEX v0.2.0 policy.** Vulnerability exploitability statements live in
`security/vex.json` and are human-reviewed. `scripts/generate-vex.sh` emits
`vulnfrog_<version>.openvex.json` only when reviewed statements apply to the
release's PURLs; the document is omitted when zero statements apply and is never
fabricated or emitted empty. `scripts/test-vex.sh` validates the policy and
generator behavior.

**Checksums, signature, and provenance.** `SHA256SUMS` is generated before Cosign
signing and covers every binary, `.deb`/`.rpm` package, CycloneDX 1.6 SBOM, and the
OpenVEX document when emitted; `SHA256SUMS.sigstore.json` is the keyless Cosign
Sigstore bundle. Release artifacts and the GHCR server and agent images carry
**SLSA v1.0 Build L2** provenance attestations (`actions/attest-build-provenance`);
the `vulnfrog-agent` image also carries per-platform CycloneDX SBOM attestations
(`actions/attest`). The server image, agent image, and OCI Helm chart are
keyless-Cosign-signed and verified, and the `helm` job verifies chart metadata
against the release tag before pushing to `oci://ghcr.io/lilfrogdev/charts/vulnfrog`.
SLSA v1.0 Build L3 requires an isolated, trusted reusable builder workflow and is
not claimed.
