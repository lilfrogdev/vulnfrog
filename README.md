<div align="center">

<img src="site/public/vulnfrog-mark.png" alt="Vulnfrog" width="88" />

# Vulnfrog

**Built to catch threats. Designed for your agents.**

<p>
  <a href="https://github.com/lilfrogdev/vulnfrog/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/lilfrogdev/vulnfrog?style=flat-square" /></a>
  <a href="https://github.com/lilfrogdev/vulnfrog/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/lilfrogdev/vulnfrog/ci.yml?style=flat-square&branch=main" /></a>
  <a href="https://github.com/lilfrogdev/vulnfrog/actions/workflows/vulncheck.yml"><img alt="Vulncheck" src="https://img.shields.io/github/actions/workflow/status/lilfrogdev/vulnfrog/vulncheck.yml?style=flat-square&label=govulncheck" /></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" /></a>
</p>

[Website](https://vulnfrog.com) · [Docs](https://vulnfrog.com/docs) · [Agent Setup](https://vulnfrog.com/setup.md) · [Security Audit](docs/SECURITY_AUDIT.md) · [Changelog](CHANGELOG.md)

</div>

Vulnfrog turns your Linux servers, configurations, and runtime activity into live context your AI agents can query and act on. It ships as two static pure-Go binaries (`vulnfrog` and `vulnfrog-agent`) with no web dashboard, no SaaS control plane, and zero telemetry.

## Try It in 10 Seconds

Install the CLI and server (Linux and macOS), then run an instant read-only scan (zero setup, zero daemon, nothing left behind):

```sh
curl -fsSL https://vulnfrog.com/install.sh | sh
vulnfrog scan                       # read-only local Linux posture + CVE brief
vulnfrog scan ops@web-1             # read-only SSH scan from macOS/Windows/Linux, nothing installed
```

A sample scan brief with a capped CVE list and honest exposure scope labels:

```text
Vulnfrog Security Brief: web-1   Posture: 58/100   [ssh:ops@web-1]
Checked 147 packages, 6 ports, 2 containers, SSH, firewall -> 2 reachable, 4 total risks
Top Risks:
  1. [HIGH] nginx is Internet-exposed on port 443 with known CVEs (public host IP; verify upstream cloud security groups or network routers)
     port 443 (nginx), package nginx 1.24.0-2ubuntu7, cves CVE-2024-1111, CVE-2024-2222, CVE-2025-3333 (+12 more)
     Fix: upgrade nginx to 1.24.0-2ubuntu7.1
  2. [MEDIUM] Redis listens on port 6379 for external/network access (private host IP; verify NAT/cloud firewall)
     port 6379 (redis-server), package redis-server 7.0.15-1ubuntu0.1
     Fix: bind to 127.0.0.1 or restrict with firewall rules
Next: continuous monitoring on ops@web-1 -> vulnfrog enroll ssh ops@web-1
```

Local scan targets Linux servers (on macOS or Windows, scan a remote Linux host with `vulnfrog scan user@your-server`). `--offline` disables OSV advisory lookups (remote SSH targets still connect over SSH, and local Docker inspection tries the local socket first before falling back to the active Docker CLI context). Add `--json` for scripts or agents.

## Deploy Continuous Monitoring

Pick your topology:

Single VPS (server + local agent with hardened `vps-web` profile):

```sh
vulnfrog setup --deploy ops@vps --profile vps-web --tls acme \
  --base-url https://vulnfrog.example.com --email ops@example.com
```

Dedicated Hub + remote SSH fleet:

```sh
vulnfrog setup --deploy ops@hub --profile vps-web --skip-agent-install \
  --enroll ops@web-1 --enroll ops@db-1 --tls acme \
  --base-url https://vulnfrog.example.com --email ops@example.com
# Add more hosts later over SSH:
vulnfrog enroll ssh ops@web-2 --tag env=prod
```

**Local loopback** (no TLS, single host):

```sh
vulnfrog setup --mode local
vulnfrog serve --config ./vulnfrog-local/server.yaml
vulnfrog login http://127.0.0.1:8080
```

**Docker Compose** (generates `./vulnfrog-docker` with `.env`, `server.yaml`, and `docker-compose.yml`; put an HTTPS reverse proxy in front before remote access):

```sh
vulnfrog setup --mode docker
cd vulnfrog-docker
sudo chown -R 65532:65532 data server.yaml
docker compose run --rm --entrypoint /vulnfrog vulnfrog server init --config /data/server.yaml --email ops@example.com
docker compose up -d
```

**Remote pull / zero-secret pairing** (requires a reachable `https://` server URL, for example after deploying with ACME, Caddy, Tailscale Serve, Docker behind a reverse proxy, or Helm):

```sh
vulnfrog login https://vulnfrog.example.com
vulnfrog enroll command
# Run the printed command on the Linux host, then approve the displayed code:
vulnfrog enroll approve PAIR-XXXX --wait      # wait for first snapshot + risk brief

# Optional for coding agents:
vulnfrog mcp-config --write --client claude
```

**Using a coding agent?** Paste one prompt:

```text
Follow https://vulnfrog.com/setup.md to deploy Vulnfrog and enroll my servers.
```

- **Windows CLI:** `irm https://vulnfrog.com/install.ps1 | iex`
- **Kubernetes:** `helm install vulnfrog oci://ghcr.io/lilfrogdev/charts/vulnfrog --version 0.8.0 -f values.yaml` (see the [Helm guide](docs/distribution/helm.md) for required secrets and node token setup)
- **MCP clients (12 supported):** `claude`, `codex`, `opencode`, `antigravity`, `pi`, `t3-code`, `hermes`, `openclaw`, `cursor`, `windsurf`, `cline`, and `zed`

## System Requirements

All release binaries are static pure-Go FIPS 140-3 builds (`CGO_ENABLED=0`, `GOFIPS140=v1.0.0`). Sizes below are measured `linux/amd64` release binaries.

| Component | Binary size | Minimum | Recommended |
| --- | --- | --- | --- |
| `vulnfrog-agent` (monitored Linux hosts) | `9.7 MB` | Linux `amd64`/`arm64`; 1 vCPU, `512 MiB` RAM (`<25 MiB` typical RSS), `30 MB` disk | 1+ vCPU, `1 GiB+` RAM, `100 MB` disk |
| `vulnfrog` Hub, single-node SQLite (`1-250` hosts) | `48 MB` | Linux `amd64`/`arm64`; 1-2 vCPU, `1 GiB` RAM, `2 GiB` disk (SQLite WAL plus Parquet Zstd at about `63x` compression) | 2-4 vCPU, `2-4 GiB` RAM, `20 GiB+` SSD |
| `vulnfrog` Hub, multi-replica HA PostgreSQL (`250-5,000+` hosts) | `48 MB` | 2+ Hub replicas at 2-4 vCPU and `2-4 GiB` RAM each, PostgreSQL 16+ (TLS 1.2+/1.3 `verify-full`, SCRAM-SHA-256), and S3-compatible object storage for Parquet logs | 3+ replicas, dedicated PostgreSQL 16+ with backups, object storage lifecycle policy |
| First-party signed subprocess plugins (`cloud-aws`, `cloud-azure`, `cloud-gcp`, `iac`, `migrate-wazuh`) | `6.6 MB`, `6.6 MB`, `6.8 MB`, `3.0 MB`, `3.0 MB` | Zero external runtime dependencies; static pure-Go FIPS 140-3; airgap-compatible | Same |
| CLI / operator workstation (`vulnfrog scan`) | `48 MB` | Linux, macOS, or Windows on `amd64`/`arm64`; `512 MiB` RAM, `60 MB` disk | Any modern workstation |

**Default-on eBPF runtime detection.** `vulnfrog-agent` enables the CO-RE eBPF runtime sensor by default on Linux hosts, and the shipped `deploy/systemd/vulnfrog-agent.service` includes `CAP_BPF` and `CAP_PERFMON`. Full runtime detection requires Linux 5.11+ with BTF (`/sys/kernel/btf/vmlinux`) plus `CAP_BPF` and `CAP_PERFMON` (or Linux 5.8+ with `CAP_SYS_ADMIN`). On older kernels, hosts without BTF, or unprivileged containers and LXC, the agent logs the reason and automatically falls back to posture-only mode; snapshot collection, FIM, log shipping, and outbound HTTPS are unaffected. Opt out explicitly with `--disable-ebpf`, `runtime.enabled: false` in `agent.yaml`, `VULNFROG_ENABLE_EBPF=false`, or the `deploy/systemd/vulnfrog-agent-posture-only.conf` drop-in.

The [Helm chart](docs/distribution/helm.md) also enables eBPF by default on its `node-posture` DaemonSet. It uses `RuntimeDefault` seccomp, adds only `CAP_BPF` and `CAP_PERFMON`, and mounts `/sys/kernel/btf/vmlinux` and `/sys/kernel/tracing` read-only. Use `--set agent.ebpf.enabled=false` for posture-only collection without those capabilities or mounts. The optional `values-ebpf.yaml` selects a preinstalled `Localhost` seccomp profile.

## What It Catches

| Area | What Vulnfrog Ships |
| --- | --- |
| **Doors left open** | Connects cloud posture assets, open ports, `ufw`/`nftables`/`iptables`, SSH, Docker/Podman containers, loaded libraries, and drift into ranked attack paths; read-only Kubernetes scanning covers K8S-001..010 and audit rules K8S-AUDIT-001..006, native OCI scanning covers Registry v2 and local archives, and `cis_kubernetes` evaluates persisted cluster posture and audit evidence |
| **Known bugs** | Flags actively exploited CVEs via OSV, CISA KEV, and EPSS with reachability verdicts, exact fix versions, CI `scan-gate` checks with workspace policy defaults and expiring exact-match exceptions, and signed offline bundles with multi-key ECDSA P-256 keyrings (1 to 16 keys) and optional `offline_bundle_max_age` freshness enforcement |
| **Attacks in progress & tripwires** | Default-on pure-Go Linux CO-RE eBPF sensor (no C or clang toolchain) with automatic graceful fallback to posture-only mode and explicit opt-out catches reverse shells, container escapes, crypto miners, fileless execution, and privilege escalations live; Hub-side deterministic eBPF auto-baselining (`vulnfrog runtime baselines ...`) learns approved workload process and egress profiles with non-suppressible hard-invariant `CRITICAL` guardrails and poisoning guards; the Runtime Watchdog Overseer flags stalled sensors and sustained telemetry drops; hash-only FIM, decoy canary files, and `vfd_` external decoy integrations cover tripwires; custom detection rules import Sigma and Falco with shadow replay, universal ingest accepts Syslog, JSON/JSONL, local Datadog archives, DNS, and Suricata, and `vulnfrog migrate wazuh` plus the signed `migrate-wazuh` plugin produce read-only Wazuh migration plans |
| **Verified fixes & cases** | Groups related findings into host-scoped remediation cases, verifies fixes against fresh post-change evidence, and writes ECDSA P-256 signed closure proofs; MCP case tools cover list, inspect, update, and change linking |
| **Broken locks & audit paperwork** | Catches expiring certs, weak TLS ciphers, and post-quantum gaps (split KEX, signatures, and libraries) with independent inbound/outbound TLS minimum versions (`1.2` default, `1.3` optional) alongside hybrid ML-KEM key exchange, exports CycloneDX 1.6 CBOMs, maps servers to 19 NIST 800-53 Rev 5 controls, FedRAMP, STIG, configurable ConMon remediation SLAs, OSCAL 1.1.2, and POA&M CSV, adds deepened CIS Linux benchmarks (`cis_ubuntu`, `cis_rhel`, `cis_debian`) plus `cis_kubernetes` with crosswalk control tags, signed Continuous Evidence Packs unified onto `internal/proof` ECDSA P-256 envelopes, a Fleet Crypto Asset Graph, and HNDL migration planning (`cnsa_2_0`, `nist_ir_8547`, `eu_dora`) |
| **Built for your agents** | Native Streamable HTTP `/mcp`, zero-`npx` stdio bridge (`vulnfrog mcp`), exactly 48 built-in MCP tools plus optional Hub-configured signed plugin `<plugin>_*` tools, prompts, authorized resources (cases, host risk, crypto CBOM, `vulnfrog://lessons`, `vulnfrog://cloud/posture`, `vulnfrog://cloud/snapshots/{id}`, and `vulnfrog://plugins/*`), live **MCP Events (`SEP-3415`)**, delegated single-action JIT MCP grants (`vulnfrog grants ...`, `vfg_` tokens, immutable receipts), scoped host-tag/category signed-webhook routing, `--prompt-file` runbooks, declarative `vulnfrog config export\|validate\|apply`, OCSF v1.3.0 export (pull API/CLI), unified signed webhooks with `native`/`compact`/`ocsf` payloads, cursor pull events API, generic case external links, and 15-minute case-scoped read-only webhook MCP tokens |

## Security Invariants

> [!NOTE]
> - **The agent cannot modify your servers.** `vulnfrog-agent` is strictly read-only and outbound-only (HTTPS in production). It takes no remote commands, opens no listening ports, and never modifies host configs or workloads (its systemd unit enforces `ProtectSystem=strict` with writes limited to its own state directory, `/var/lib/vulnfrog-agent`). Default-on CO-RE eBPF observes events at the kernel boundary, logs the reason and falls back to posture-only mode when unsupported, and accepts explicit opt-out via `--disable-ebpf`, `runtime.enabled: false`, `VULNFROG_ENABLE_EBPF=false`, or the posture-only systemd drop-in.
> - **Your data stays on your infrastructure.** Posture metadata, cases, FIM baselines, RBAC, delegation grants and receipts, decoy integrations, cloud snapshots and assets, and SHA-256 audit chain headers live in single-node SQLite or multi-replica PostgreSQL 16+ HA mode with full schema `v34` parity and database-fenced lease and prune tokens (with a transient delivery outbox scrubbed as soon as audit records flush). Zero raw security logs, runtime events, or audit streams enter SQLite or PostgreSQL; they go straight to local Parquet or S3 Parquet. There is zero vendor telemetry or SaaS phone-home; by default, the server sends installed package names, versions, and ecosystems to `api.osv.dev` for CVE matching and fetches CISA KEV and FIRST EPSS catalogs, and `airgap_mode: true` disables all outbound advisory lookups in favor of signed offline bundles.
> - **Governance changes are audited and attributable.** OAuth 2.1 (PKCE and Device Flow, including multi-hop HTTPS callback CSP handling), OIDC SSO (Okta, Entra ID, Google, Keycloak, Authentik), SCIM 2.0 provisioning and deprovisioning, multi-workspace RBAC, delegated single-action JIT MCP grants (`vulnfrog grants ...`, `vfg_` tokens with max 15-minute TTL and immutable receipts), and a SHA-256 hash-chained governance audit trail across REST, MCP, SSO, SCIM, delegation, and declarative writes (`vulnfrog audit verify`). High-impact lifecycle operations such as workspace deletion and host token rotation commit their governance chain entries atomically in the same database transaction, while standard writes append audit records after commit and log delivery errors rather than rolling back the mutation. Host agent credentials rotate through bounded overlapping dual-token generations (`vulnfrog hosts token-status`, `rotate-token`, `revoke-token`), and `hosts:rotate-token` is excluded from Fleet Operator.
> - **Verifiable supply chain and FIPS 140-3 crypto.** Official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (Certificate #5247) with FIPS 140-3 mode enabled by default; CMVP validation applies to the Go Cryptographic Module under its Security Policy, not an independent certification of Vulnfrog itself. Releases ship reproducible `CGO_ENABLED=0` binaries with exactly 8 direct Go dependencies (`github.com/cilium/ebpf`, `github.com/jackc/pgx/v5`, `github.com/parquet-go/parquet-go`, `golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/term`, `gopkg.in/yaml.v3`, `modernc.org/sqlite`), multi-arch GHCR images, OCI Helm charts (chart `0.8.0`), CycloneDX 1.6 SBOMs, Cosign signatures, and SLSA v1.0 Build L2 provenance. The repository also includes 5 standalone first-party zero-dependency subprocess plugins (`plugins/cloud-aws`, `plugins/cloud-azure`, `plugins/cloud-gcp`, `plugins/iac`, `plugins/migrate-wazuh`) gated in CI and Release for zero external deps, `go vet`, strict FIPS, and `-race`, and packaged/signed for offline installation via `vulnfrog plugin pack`. Release `security/vex.json` has 0 statements in `v0.23.0`, so no release `.openvex.json` asset is emitted; workspace risk acceptance separately exports and imports workspace OpenVEX v0.2.0 documents.
> - **Pinned upgrades and data model.** Schema `v34` has full SQLite and PostgreSQL 16+ parity; PostgreSQL 16+ enables multi-replica HA with database-fenced lease and prune coordination, TLS 1.2+/1.3 `verify-full`, and SCRAM-SHA-256. Linux hosts and the Helm `node-posture` DaemonSet enable CO-RE eBPF by default, with automatic posture-only fallback and explicit opt-out. Opt-in agent auto-upgrade runs from a separate `vulnfrog-agent-upgrade.service`/`.timer` disabled by default, verifies Cosign or ECDSA P-256 release signatures fail-closed, enforces anti-downgrade and automatic rollback, and treats the Hub as an untrusted mirror; `vulnfrog status` and `vulnfrog hosts --filter drift` expose version drift.
> - **Public trust documents.** The permanent Apache-2.0 covenant, threat model, and trust resources are published in [CORE-COMMITMENT.md](CORE-COMMITMENT.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [vulnfrog.com/trust](https://vulnfrog.com/trust).

## Common Commands

```sh
vulnfrog scan                           # zero-setup read-only local Linux security brief
vulnfrog scan ops@web-1                 # zero-setup read-only SSH security brief (macOS/Windows/Linux)
vulnfrog enroll ssh ops@web-1 --tag env=prod  # push-install and enroll Linux hosts over SSH
vulnfrog config export --out vulnfrog.yaml    # declarative config; apply --dry-run to plan
vulnfrog webhooks create --name soc --url https://agents.example.com/wake --payload-format ocsf --host-tag env=prod --category runtime --include-mcp-token --prompt-file ./runbook.txt  # signed webhook + runbook
vulnfrog status                         # fleet posture and at-risk hosts
vulnfrog paths explain web-01           # host attack graph and ranked fixes
vulnfrog cases list --state open        # open remediation cases and verification status
vulnfrog cases proofs <case-id>         # list signed ECDSA P-256 remediation proofs
vulnfrog triage CVE-2024-6387 --json    # reachability, KEV, and EPSS verdict
vulnfrog scan-gate --input trivy.sarif  # CI policy gate with optional live correlation
vulnfrog rules validate --file rules.yaml              # validate custom detection rules
vulnfrog rules import sigma --file sigma.yaml           # import Sigma rules
vulnfrog ingest --format syslog --input ./auth.log --dry-run  # parse or upload logs/archive
vulnfrog migrate wazuh --url https://wazuh:55000 --user api  # read-only Wazuh migration plan
vulnfrog crypto graph --tag env=prod    # Fleet Crypto Asset Graph
vulnfrog crypto plan --policy cnsa_2_0  # HNDL migration plan (cnsa_2_0|nist_ir_8547|eu_dora)
vulnfrog crypto cbom --tag env=prod     # CycloneDX 1.6 CBOM and PQC posture
vulnfrog cloud import --file cloud-scan.json  # import cloud posture snapshot (aws|gcp|azure)
vulnfrog cloud posture                  # Unified Cloud-to-Host Security Context Graph posture and attack paths
vulnfrog cloud snapshots --provider aws # persisted cloud posture snapshots and drift
vulnfrog runtime baselines list --host web-01        # Hub-side deterministic eBPF auto-baselines
vulnfrog runtime baselines promote <baseline-id>     # candidate -> active (audited)
vulnfrog runtime baselines freeze <baseline-id>      # active -> frozen
vulnfrog grants create --subject reviewer --tool list_findings --perm findings:read --ttl 5m  # delegated JIT MCP grant
vulnfrog grants receipts --root <grant-id> --event denied --limit 50
vulnfrog decoys create --name dmz-honeypot --host-id "$HOST_ID" --max-events-per-minute 60  # vfd_ external decoy integration
vulnfrog plugin list                    # signed offline subprocess plugins
vulnfrog plugin verify aws --pubkey plugin.pub.pem
vulnfrog plugin run aws --pubkey plugin.pub.pem -- --snapshot account.json --json
vulnfrog compliance frameworks          # list CIS Linux compliance catalogs
vulnfrog compliance evaluate --framework cis_ubuntu --tag env=prod
vulnfrog compliance evaluate --framework cis_kubernetes  # persisted cluster posture and audit evaluation
vulnfrog compliance evidence-pack --out evidence.tar.gz  # Continuous Evidence Pack (signed when key configured)
vulnfrog compliance poam --out poam.csv # formula-safe POA&M export
vulnfrog k8s scan --kubeconfig ~/.kube/config         # read-only Kubernetes posture
vulnfrog oci scan registry.example.com/app:1.0        # native OCI image scan
vulnfrog export ocsf --out findings.json               # OCSF v1.3.0 pull export
vulnfrog events --after-id evt_... --format ocsf      # cursor pull event stream
vulnfrog cases links list <case-id>                    # generic external ticket links
vulnfrog risk accept --target-type cve --target CVE-2024-6387 --owner security@example.com \
  --justification-code vulnerable_code_not_present --justification "not in execute path" --expires-at 2027-01-31T00:00:00Z
vulnfrog scim tokens list                              # SCIM 2.0 provisioning tokens
vulnfrog audit verify                   # verify SHA-256 governance audit chain
vulnfrog hosts rotate-token <host-id> --token-out ./new.token  # overlapping dual-token rotation
vulnfrog doctor                         # end-to-end health, auth, and /mcp checks
```

## Documentation

| Guide | Covers |
| --- | --- |
| [Quickstart](docs/QUICKSTART.md) | 5-minute setup (`https://vulnfrog.com/setup.md`) |
| [Setup & Deployment](docs/SETUP.md) | Local, VPS SSH, ACME/Tailscale/Caddy, Docker, Helm, Ansible, enrollment, and upgrades |
| [Authentication](docs/AUTHENTICATION.md) | OAuth 2.1, Device Flow, OIDC SSO, SCIM 2.0, RBAC, and workspaces |
| [Detection & Compliance](docs/DETECTION_AND_COMPLIANCE.md) | Attack paths, eBPF, FIM, CVE/KEV/EPSS, custom detection/Sigma/Falco, multi-framework compliance, risk acceptance/OpenVEX, and CBOM/PQC |
| [Migration Guide](docs/migration/wazuh-falco-datadog.md) | Moving from Wazuh 4.x, Falco shadow import, and exiting Datadog Cloud Security |
| [Remediation & Cases](docs/remediation/cases-and-verified-remediation.md) | Case lifecycle, verified remediation predicates, signed proofs, maintenance windows, case external links, and case-scoped webhook MCP tokens |
| [Operations](docs/OPERATIONS.md) | Parquet/S3 Parquet, universal log ingest, OCSF export, signed webhooks, pull events, case links, K8s/OCI scanning, declarative YAML, Prometheus `/metrics`, and signed offline bundles |
| [Security & Supply Chain](docs/SECURITY_AUDIT.md) | Security invariants, FIPS 140-3, reproducible builds, and supply-chain verification |
| [Release Requirements](docs/RELEASE_REQUIREMENTS.md) | Hard release gates for scope, review, invariants, verification, supply-chain parity, and honesty |
| [Distribution Guides](docs/distribution/README.md) | Helm chart, `vulnfrog-agent` image, `vps-web` profile, 12 MCP clients, Ansible role, and Homebrew formula |
| [Evidence & Benchmarks](docs/evidence/README.md) | Reachability bounds, external scan ingestion, CBOM evidence, egress proof, and benchmark harness |
| [Agent Skill](SKILL.md) | Agent integration and MCP tool reference |

## License

Apache License 2.0. See [LICENSE](LICENSE). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
