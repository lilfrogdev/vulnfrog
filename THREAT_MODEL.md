# Vulnfrog Threat Model (`v0.20.0`)

This document describes what Vulnfrog trusts, what it does not trust, where the boundaries sit in `v0.20.0`, and which threats are deliberately out of scope. It names the code paths and controls that implement each boundary so operators can verify the claims against the tree.

## Trust Boundaries

### Hub

The Hub is the Vulnfrog server binary (`cmd/vulnfrog`, started as `vulnfrog serve`). It stores posture metadata, findings, cases, users, RBAC state, OAuth token hashes, and governance chain headers in SQLite, loads proof signing keys from configured PEM files rather than storing signing material in SQLite, and writes security logs and runtime events to Parquet, S3, or ClickHouse. The Hub is the policy and control plane. It accepts agent snapshots, operator API calls, MCP requests, OAuth and OIDC logins, and alert/wakeup delivery state.

The Hub host and its database are trusted to enforce workspace isolation, RBAC, verification, and audit recording. Compromise of the Hub is covered below: it is a serious confidentiality and integrity event, but it does not grant command execution on monitored hosts through the agent.

### Monitored Host and Agent

Each monitored Linux host runs `vulnfrog-agent` (`cmd/agent`). The agent collects read-only host posture, packages, containers, services, files, logs, runtime eBPF events, and optional TLS endpoint observations, then sends snapshots, heartbeats, logs, and runtime events to the configured Hub over outbound HTTPS (per production guidance; loopback HTTP is supported for local development).

The agent has no Hub-to-agent control channel. It does not listen on a network port, does not poll for commands, and has no remote command execution API. Its local configuration and systemd unit define what it reads and the one Hub endpoint it talks to.

### Operator CLI and MCP Clients

Operators use the `vulnfrog` CLI and MCP clients (native Streamable HTTP `/mcp`, or the stdio bridge `vulnfrog mcp`) against the Hub API. These clients authenticate with API keys, OAuth 2.1 tokens, sessions, or case-scoped wakeup tokens. They are untrusted relative to the Hub: every request is authorized server-side against workspace membership, RBAC permissions, resource case bindings, and token state.

CLI users with local shell access to a Hub or monitored host can read local config files and credentials available to their OS user. That local access is outside the network trust boundary.

### Hub and Agent Outbound Egress

Both binaries make outbound connections by design. The Hub's outbound egress covers: default advisory lookups unless `airgap_mode: true`, optional ACME, optional OIDC provider endpoints, configured alert and wakeup webhooks, Telegram and PagerDuty alert APIs, SMTP relays, and optional S3 or ClickHouse log stores. The Hub does not probe agent-provided TLS endpoints. The agent's outbound egress covers its configured Hub, optional configured `tls_endpoints` probes, and potentially remote Docker CLI contexts. Exact destinations and controls are listed in the egress inventory below.

### External AI Responder Agents

Vulnfrog can wake an external AI agent or automation through an alert/wakeup webhook (`agent_webhook`, OpenClaw, Hermes) when a case or finding event matches. Wakeups are outbound notifications, not a trust relationship. The external responder runs outside Vulnfrog and can receive case context, a rendered prompt, and optionally a short-lived case-scoped MCP token (`include_mcp_token: true`, supported on `agent_webhook` and Hermes; OpenClaw explicitly rejects `include_mcp_token: true` during validation).

Prompt input from findings and hosts is treated as untrusted data. Prompt templates accept only server-controlled placeholders, delivered alerts and wakeups are scrubbed of recognized secrets, and wakeup MCP tokens are read-only, case-scoped, and live-revalidated. The external agent's own tools, credentials, and downstream actions remain outside Vulnfrog's boundary.

## Hub Compromise and Monitored Host Execution

### Running Agent Boundary

A running `vulnfrog-agent run` is read-only toward monitored workloads and host configuration and outbound-only toward the Hub. It has no listening ports, no remote command execution API, and no Hub-to-host push channel. A compromised Hub can send HTTP responses to the agent, but those responses are snapshot/heartbeat acknowledgments and pairing state, not commands. Nothing in the agent design fetches a script, command line, or configuration mutation from the Hub to execute on the host.

### Systemd Hardening

The shipped units (`deploy/systemd/vulnfrog-agent.service` and `packaging/nfpm/vulnfrog-agent.service`) run the agent as `root` because reading host state, container metadata, and eBPF requires elevated read access, then restrict what that process can change:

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
- `CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN`
- `AmbientCapabilities=`
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`

The packaged units designate `/var/lib/vulnfrog-agent` (`ReadWritePaths=/var/lib/vulnfrog-agent`) for persistent state: the agent token, pairing state, and default log cursor. `PrivateTmp=true` leaves private temporary directories writable, and a locally configured cursor path can differ if the operator changes it (`internal/config/agent.go`). The optional eBPF drop-in (`deploy/systemd/vulnfrog-agent-ebpf.conf`) adds `CAP_BPF` and `CAP_PERFMON` and sets `VULNFROG_ENABLE_EBPF=true`.

### Container Inspection and Collector Subprocesses

Container package inspection (`internal/collectors/container_source.go`) reads allowlisted package database paths (`/var/lib/dpkg/status` for dpkg, `/lib/apk/db/installed` for apk) through read-only container archive GET requests over the Docker-compatible API. It rejects other methods and paths. The CLI fallback in `internal/collectors/docker.go` uses `docker ps` and `inspect` for metadata only. Regression tests in `internal/collectors/container_source_test.go` explicitly prohibit command execution in package readers.

Collector subprocesses use `internal/collectors.safeCommandEnv` (via `commandContext`), which strips `VULNFROG_*` environment variables and resets `PATH` to safe system directories. One exception should be noted: `uname -r` in `internal/collectors/host.go` runs directly through `exec.CommandContext` without the `commandContext` wrapper, so it does not get the environment filter. It only reads the kernel release string on fallback when `/proc/sys/kernel/osrelease` is unavailable.

### Agent Dependency Isolation

The agent binary is built from `cmd/agent` and must not link Hub-side packages. `.github/workflows/ci.yml` and `.github/workflows/release.yml` enforce this for `linux/amd64` by failing if `go list -deps ./cmd/agent` includes SQLite, any of `internal/(store|logstore|auth|alerts|wakeups|mcp|api|compliance|cases|proof|externalscan)`, `cmd/vulnfrog`, or `golang.org/x/term`. This keeps database drivers, HTTP server auth/session code, wakeup dispatch, MCP server code, and CLI-only packages out of the host-resident binary.

### Privileged Install and Upgrade Paths

Installation and upgrade are a separate trust boundary from the running agent. These paths run as `root` and accept artifacts from the Hub in some configurations:

1. **Hub-served `/install.sh` (`internal/api/install.go`).** Pull enrollment fetches the script from the Hub and executes it as `root`. The script verifies the downloaded agent binary checksum and can verify a Cosign signature, but binary verification cannot authenticate a compromised installer script.
2. **`vulnfrog enroll ssh` (`cmd/vulnfrog/cmd_enroll_ssh.go`).** Push enrollment copies and runs install assets hosted by the Hub (with a verified GitHub Releases fallback) over SSH. It trusts the Hub-hosted install assets during that push flow.
3. **`vulnfrog-agent upgrade` (`cmd/agent/upgrade.go`).** This is an opt-in CLI subcommand with no background timer. When downloading from a configured Hub, it can fetch both the binary and `SHA256SUMS` from that Hub without Cosign verification unless `--verify-signature` is supplied or an independently obtained `--sha256` digest is passed.

Guidance: install from signed GitHub Releases, review or verify `/install.sh`, or use the `.deb`/`.rpm` packages covered by signed `SHA256SUMS` or the Cosign-signed container images. On upgrades, pin `--verify-signature` or an independently obtained `--sha256`.

### Residual Hub Compromise Impact

A compromised Hub cannot run commands on monitored hosts through the agent, but it can:

- Suppress or alter findings in its database
- Forge alerts and wakeups to configured targets
- Expose Hub-configured secrets: session secret, OIDC client secret, webhook and SMTP credentials, and proof signing key

Treat Hub host access and Hub backups as sensitive. External log shipping and off-host audit checkpoint anchoring limit what a Hub compromise can hide.

### Agent Credential Rotation

Agent credentials support overlapping dual-token rotation introduced in schema migration 20 (current schema is v24). Rotation requires `hosts:rotate-token`, which is excluded from the Fleet Operator preset. Overlap grace is 60 to 3600 seconds, mutations are optimistic on `expected_generation`, and the old token slot auto-retires on the first committed heartbeat or snapshot authenticated with the new primary token.

## Cryptographic Verification Boundaries

### Offline Advisory Bundles

Implemented in `internal/analyzer/bundle_sign.go` and loaded by `cmd/vulnfrog/hub.go`. Offline bundles use an ECDSA P-256 signed manifest. The PEM keyring accepts 1 to 16 distinct P-256 `PUBLIC KEY` blocks matched by `key_id`.

`airgap_mode: true` can operate without a bundle. When an air-gap bundle is supplied, signature verification is required. Outside fail-closed paths, unsigned bundles remain supported with warnings. Setting a positive `offline_bundle_max_age` enforces expiration and future-skew checks (`BundleMaxFutureSkew` = 5 minutes) and fails closed if configured without a bundle or without a pinned key or keyring. `vulnfrog bundle verify --bundle-max-age` applies the same freshness check offline.

### Verified Remediation Closure Proofs

Implemented in `internal/proof/proof.go` and `cmd/vulnfrog/cmd_cases.go`. Verified closure requires a configured signing key. Immutable `case_proofs` rows are signed with `ECDSA-P256-SHA256-DER` over domain-separated canonical JSON (`vulnfrog.proof.v1\x00`), commit atomically with the governance audit entry, and are protected from deletion while the workspace exists.

Offline verification is:

```sh
vulnfrog cases verify-proof --proof file.json --pubkey key.pem
```

The verifier checks the signature against the supplied public key. Use a public key obtained through an independently trusted channel; a proof and key distributed together prove internal consistency only.

### Governance Audit Chain

Implemented across `internal/audit/`, `internal/govhash/`, `internal/store/sqlite/governance_chain.go`, `internal/store/sqlite/outbox.go`, `internal/api/audit.go`, and `internal/audit/service.go`.

SQLite stores no raw security log, runtime event, or archive audit tables. CI blocks `security_logs`, `runtime_events`, `audit_logs`, and `raw_logs` in migrations. Per-workspace `governance_chain` rows store event IDs, timestamps, sequence numbers, and three 32-byte hashes: `payload_hash`, `prev_hash`, and `entry_hash`.

`delivery_outbox.payload_json` transiently holds serialized, scrubbed compact audit payloads until `logstore.Append` succeeds or rows are pruned. Failed deliveries retain their payloads until retried or pruned. For the S3 backend, `Append` can succeed locally during a remote outage and retry uploads through its separate `.s3-outbox/` queue, so clearing the SQLite outbox payload does not by itself guarantee remote S3 upload completion.

High-impact lifecycle operations commit their governance chain entries atomically. Standard writes append after commit and log delivery errors rather than rolling back the mutation.

`vulnfrog audit verify` queries the Hub (`/api/v1/audit/verify`; also MCP `verify_audit_log`), with optional checkpoint anchors. Verification is performed by the Hub, so an operator who needs assurance against a compromised Hub should anchor checkpoints off-host and compare them through a trusted channel.

### Release Supply Chain and FIPS 140-3

Release automation lives in `.github/workflows/release.yml`, with reproducibility and VEX checks in `scripts/verify-reproducible.sh` and `scripts/generate-vex.sh`.

- **Signing:** keyless Cosign Sigstore bundle (`SHA256SUMS.sigstore.json`) over `SHA256SUMS`, covering 10 pure-Go binaries, 10 deterministic compressed archives, 8 Linux `.deb`/`.rpm` packages, 10 CycloneDX 1.6 SBOMs (`*.cdx.json`), and optional OpenVEX v0.2.0 (`vulnfrog_<version>.openvex.json`). GHCR server and agent images and the OCI Helm chart are also keyless-Cosign-signed. Linux packages are covered by signed `SHA256SUMS` rather than individually signed.
- **Reproducible binaries:** `make verify-reproducible` (`./scripts/verify-reproducible.sh`) compares two clean local builds for the selected `GOOS`/`GOARCH` target under identical `SOURCE_DATE_EPOCH`, UTC `BUILD_DATE`, 12-char `COMMIT`, `VERSION`, Go `1.26.12`, `CGO_ENABLED=0`, `GOFIPS140=v1.0.0`, and `-trimpath -buildvcs=false`. `.deb`/`.rpm` archive metadata and container image layers are outside the byte-identical claim.
- **SBOMs:** deterministic CycloneDX 1.6 SBOMs (`*.cdx.json`) generated with checksum-pinned `cyclonedx-gomod -std -noserial -notimestamp`.
- **VEX:** OpenVEX v0.2.0 from `security/vex.json`, which has 0 statements in `v0.20.0`; the artifact is emitted only when human-reviewed statements apply to release PURLs and is never fabricated or emitted empty.
- **Provenance:** SLSA v1.0 Build L2 provenance via `actions/attest-build-provenance` on release artifacts and GHCR server and agent images. Vulnfrog does not claim SLSA v1.0 Build L3 (which requires isolated builds and unforgeable provenance, for example via a trusted reusable builder workflow).
- **FIPS 140-3:** official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (NIST CMVP Certificate #5247) with default `GODEBUG=fips140=on`. `GODEBUG=fips140=only` is Go's strict testing/assessment mode used in CI, and `GODEBUG=fips140=off` disables runtime FIPS mode. CMVP validation applies to the Go Cryptographic Module under its Security Policy, not to an independent FIPS certification of Vulnfrog itself.

## Prompt-Injection Defenses and Secret Scrubbing

`ValidatePromptTemplate` in `internal/notification/validation.go` (wrapped by `internal/wakeups/wakeups.go`) permits only 6 trusted, server-controlled placeholders:

- `{{case_id}}`
- `{{resource_uri}}`
- `{{severity}}`
- `{{event}}`
- `{{workspace_id}}`
- `{{mcp_resource}}`

Untrusted finding and host fields (`{{title}}`, `{{host}}`, `{{description}}`, `{{remediation_cmd}}`, `{{mcp_token}}`, `{{mcp_url}}`, and so on) are rejected at save time, and delivery falls back to a safe default prompt when a template is invalid.

Wakeup MCP tokens (`auth.MaxWakeupTokenTTL = 15 * time.Minute`) are case-scoped, read-only, non-refreshable, denied `tools/call` and workspace switching, bound to the case resource and evidence URI, and revalidated against live case, wakeup, and delegator state on every request.

Pattern-based secret scrubbing covers process snapshots, eBPF runtime events, alerts, and wakeups. It strips recognized PEM blocks, URL userinfo, HTTP auth headers, and known token prefixes. `retain_process_args: false` is the default and covers process snapshots, while eBPF events can carry scrubbed arguments. Collected security-log messages and sudo command fields (`internal/collectors/logs.go`, `internal/api/logs.go`) are outside that scrubber and can retain secrets through transmission and persistence.

## Egress Inventory, SSRF Policy, and Auth Controls

### Egress Inventory

| Destination | Default? | Disabled or changed by |
| --- | --- | --- |
| Configured Hub (`server_url` / `--server`, agent egress) | Yes (agent) | Agent configuration (offline `vulnfrog scan` does not contact a Hub) |
| `api.osv.dev`, CISA KEV, FIRST EPSS | Yes (Hub) | `airgap_mode: true` (uses signed offline bundles) |
| ACME certificate issuance and renewal | Optional | TLS configuration mode |
| OIDC IdP endpoints (discovery, JWKS, token, conditional UserInfo in `internal/auth/oidc.go`) | Optional | OIDC configuration |
| Configured alert and wakeup webhooks | Optional | Alert/wakeup configuration |
| Telegram and PagerDuty alert APIs (`internal/alerts/notifiers.go`) | Optional | Alert channel configuration |
| SMTP relays | Optional | Email alert channel configuration |
| S3 or ClickHouse log stores | Optional | Log store configuration |
| Agent TLS certificate probes (`internal/collectors/tls.go`) | Optional | Configured `tls_endpoints` (agent-only; `tls_paths` reads local certificate files) |
| Remote Docker CLI contexts | Optional | Local Docker CLI context and agent run flags |

`bench/egress-proof.sh` is a zero-telemetry verification harness for specific scenarios, not a blanket proof for every configuration. It traces network and process syscalls for an air-gap signed-bundle server flow and a `scan --submit` agent flow with logs, eBPF runtime collection, and TLS probes disabled, and optionally runs the scenario inside a `unshare -rn` network namespace. It fails on non-allowed INET destinations and runs a positive control to confirm detection.

### SSRF and TLS Policy

Implemented in `internal/netutil/ssrf.go` and `internal/netutil/smtp.go`. Webhooks, wakeups, OIDC, and SMTP use `netutil.DefaultWebhookEgressPolicy`:

- DNS resolution, IP pinning, and a post-connect `RemoteAddr` re-check
- Blocks cloud metadata, VIP, link-local, multicast, broadcast, and unspecified addresses, including IPv4-mapped IPv6 and zone IDs
- Permits loopback and private/LAN destinations for internal relays and webhooks
- Disables redirects and environment proxies by default

SMTP STARTTLS is mandatory only when `require_starttls` is enabled; otherwise STARTTLS can be opportunistic. Advisory (`internal/analyzer/osv.go`) and log-store (`internal/logstore/clickhouse.go`, S3) clients use separate transports that can honor environment proxies.

Independent inbound and outbound TLS 1.2/1.3 floors apply to server, agent, and CLI connections, and `TestInsecureSkipVerifyAllowlist` guards against unallowlisted `InsecureSkipVerify` use. Configured agent `tls_endpoints` probes (`internal/collectors/tls.go`) bypass the outbound TLS minimum-version floor and verify observed certificates separately so they can inspect weak ciphers and certificates; under Go 1.26.12, legacy TLS below 1.2 can only be negotiated when runtime FIPS mode is disabled (`GODEBUG=fips140=off`), because both `fips140=on` and `fips140=only` restrict TLS to 1.2 and 1.3.

### Authentication and RBAC

Implemented in `internal/api/oauth.go`, `internal/auth/oidc.go`, and `internal/auth/local.go`:

- **OAuth 2.1-style Authorization Code + PKCE:** atomic single-use code exchange, `redirect_uri` required on exchange, and replay revokes minted tokens when `client_id` matches and reuse occurs after the 250ms grace period.
- **Refresh tokens:** single-use rotation with family reuse revocation.
- **Device Flow:** RFC 8628-based flow with explicit approve/deny and session-bound CSRF. The device exchange does not enforce `client_id`.
- **OIDC SSO:** pure-Go implementation with fail-closed built-in role reconciliation (`ReconcileOIDCUser`).
- **RBAC:** transactional privilege ceilings (`withImmediateTx`).
- **Key separation:** Stage 1 HKDF-SHA256 purpose-separated dual readers, defaulting to v1 writes in `v0.20.0`.
- **Password hashing:** Argon2id concurrency cap (`argonMaxConcurrent = 8`).
- **Abuse limits:** configurable tiered rate limiting and atomic pairing quotas.

## Explicit Non-Goals and Out-of-Scope Threats

These threats are intentionally outside Vulnfrog's security claims:

- **Compromised `root` or kernel on a monitored host.** An attacker at that level can disable or tamper with the agent, steal other host credentials, and falsify telemetry or evidence that influences responders. Only the Vulnfrog agent credential itself has a host-scoped blast radius in the Hub.
- **Physical, firmware, or hypervisor attacks.**
- **Host-side automated remediation execution.** Remediation is performed outside Vulnfrog via operator or responder SSH, IaC, or other tooling.
- **Compromised Hub host OS or disk access without external log shipping and off-host audit checkpoint anchoring.** A Hub-level attacker can rewrite local state and chain history if nothing is anchored elsewhere.
- **L3/L4 network denial of service.**
- **Arbitrary downstream actions by an external AI responder agent using credentials outside Vulnfrog.** Vulnfrog scopes the wakeup token and scrubs data it sends; it does not control the responder's other tools or credentials.

## Related Documents

- [CORE-COMMITMENT.md](CORE-COMMITMENT.md)
- [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md)
- [SECURITY.md](SECURITY.md)
- [vulnfrog.com/trust](https://vulnfrog.com/trust)
