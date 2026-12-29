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
- **Kubernetes:** `helm install vulnfrog oci://ghcr.io/lilfrogdev/charts/vulnfrog --version 0.6.0 -f values.yaml` (see the [Helm guide](docs/distribution/helm.md) for required secrets and node token setup)
- **MCP clients (12 supported):** `claude`, `codex`, `opencode`, `antigravity`, `pi`, `t3-code`, `hermes`, `openclaw`, `cursor`, `windsurf`, `cline`, and `zed`

## What It Catches

| Area | What Vulnfrog Ships |
| --- | --- |
| **Doors left open** | Connects open ports, `ufw`/`nftables`/`iptables`, SSH, Docker/Podman containers, loaded libraries, and drift into ranked attack paths; read-only Kubernetes scanning covers K8S-001..010 and audit rules K8S-AUDIT-001..006, and native OCI scanning covers Registry v2 and local archives |
| **Known bugs** | Flags actively exploited CVEs via OSV, CISA KEV, and EPSS with reachability verdicts, exact fix versions, CI `scan-gate` checks with workspace policy defaults and expiring exact-match exceptions, and signed offline bundles with multi-key ECDSA P-256 keyrings (1 to 16 keys) and optional `offline_bundle_max_age` freshness enforcement |
| **Attacks in progress & tripwires** | Pure-Go Linux CO-RE eBPF sensor (no C or clang toolchain) catches reverse shells, container escapes, crypto miners, fileless execution, and privilege escalations live, alongside hash-only FIM and decoy canary files; custom detection rules import Sigma and Falco with shadow replay, universal ingest accepts Syslog/CEF/LEEF/JSONL/OTLP and local Datadog archives, and `vulnfrog migrate wazuh` produces a read-only Wazuh migration plan |
| **Verified fixes & cases** | Groups related findings into host-scoped remediation cases, verifies fixes against fresh post-change evidence, and writes ECDSA P-256 signed closure proofs |
| **Broken locks & audit paperwork** | Catches expiring certs, weak TLS ciphers, and post-quantum gaps (split KEX, signatures, and libraries) with independent inbound/outbound TLS minimum versions (`1.2` default, `1.3` optional) alongside hybrid ML-KEM key exchange, exports CycloneDX 1.6 CBOMs, maps servers to 19 NIST 800-53 Rev 5 controls, FedRAMP, STIG, configurable ConMon remediation SLAs, OSCAL 1.1.2, and POA&M CSV, and adds seven multi-framework packs (`cis_ubuntu`, `cis_rhel`, `cis_debian`, `soc2`, `iso27001`, `pci_dss_v4`, `hipaa`), signed Continuous Evidence Packs, a Fleet Crypto Asset Graph, and HNDL migration planning (`cnsa_2_0`, `nist_ir_8547`, `eu_dora`) |
| **Built for your agents** | Native Streamable HTTP `/mcp`, zero-`npx` stdio bridge (`vulnfrog mcp`), exactly 38 MCP tools, prompts, Resources, live **MCP Events (`SEP-3415`)**, scoped host-tag/category alert and wakeup routing, `--prompt-file` runbooks, declarative `vulnfrog config export\|validate\|apply`, OCSF v1.3.0 SIEM export (Splunk HEC, Sentinel, Google SecOps, Datadog, Elastic, Syslog-CEF), bidirectional Jira/GitHub/GitLab/Linear/ServiceNow ticketing with signed Slack/Teams ChatOps, and 15-minute case-scoped read-only agent wakeups |

## Security Invariants

> [!NOTE]
> - **The agent cannot modify your servers.** `vulnfrog-agent` is strictly read-only and outbound-only (HTTPS in production). It takes no remote commands, opens no listening ports, and never modifies host configs or workloads (its systemd unit enforces `ProtectSystem=strict` with writes limited to its own state directory, `/var/lib/vulnfrog-agent`).
> - **Your data stays on your infrastructure.** Posture metadata, cases, FIM baselines, RBAC, and SHA-256 audit chain headers live in SQLite (with a transient delivery outbox scrubbed as soon as audit records flush). Raw security logs and runtime events never enter SQLite; they go straight to local Parquet, S3, or ClickHouse. There is zero vendor telemetry or SaaS phone-home; by default, the server sends installed package names, versions, and ecosystems to `api.osv.dev` for CVE matching and fetches CISA KEV and FIRST EPSS catalogs, and `airgap_mode: true` disables all outbound advisory lookups in favor of signed offline bundles.
> - **Governance changes are audited and attributable.** OAuth 2.1 (PKCE and Device Flow), OIDC SSO (Okta, Entra ID, Google, Keycloak, Authentik), native SAML 2.0 single sign-on, SCIM 2.0 provisioning and deprovisioning, multi-workspace RBAC, and a SHA-256 hash-chained governance audit trail across REST, MCP, SSO, SCIM, and declarative writes (`vulnfrog audit verify`). High-impact lifecycle operations such as workspace deletion and host token rotation commit their governance chain entries atomically in the same database transaction, while standard writes append audit records after commit and log delivery errors rather than rolling back the mutation. Host agent credentials rotate through bounded overlapping dual-token generations (`vulnfrog hosts token-status`, `rotate-token`, `revoke-token`), and `hosts:rotate-token` is excluded from Fleet Operator.
> - **Verifiable supply chain and FIPS 140-3 crypto.** Official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (Certificate #5247) with FIPS 140-3 mode enabled by default; CMVP validation applies to the Go Cryptographic Module under its Security Policy, not an independent certification of Vulnfrog itself. Releases ship reproducible `CGO_ENABLED=0` binaries with exactly 7 direct Go dependencies (`github.com/cilium/ebpf`, `github.com/parquet-go/parquet-go`, `golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/term`, `gopkg.in/yaml.v3`, `modernc.org/sqlite`), multi-arch GHCR images, OCI Helm charts (chart `0.6.0`), CycloneDX 1.6 SBOMs, Cosign signatures, and SLSA v1.0 Build L2 provenance. Release `security/vex.json` has 0 statements in `v0.21.0`, so no release `.openvex.json` asset is emitted; workspace risk acceptance separately exports and imports workspace OpenVEX v0.2.0 documents.
> - **Pinned upgrades and data model.** The SQLite schema is `v25`. Opt-in agent auto-upgrade runs from a separate `vulnfrog-agent-upgrade.service`/`.timer` disabled by default, verifies Cosign or ECDSA P-256 release signatures fail-closed, enforces anti-downgrade and automatic rollback, and treats the Hub as an untrusted mirror; `vulnfrog status` and `vulnfrog hosts --filter drift` expose version drift.
> - **Public trust documents.** The permanent Apache-2.0 covenant, threat model, and trust resources are published in [CORE-COMMITMENT.md](CORE-COMMITMENT.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [vulnfrog.com/trust](https://vulnfrog.com/trust).

## Common Commands

```sh
vulnfrog scan                           # zero-setup read-only local Linux security brief
vulnfrog scan ops@web-1                 # zero-setup read-only SSH security brief (macOS/Windows/Linux)
vulnfrog enroll ssh ops@web-1 --tag env=prod  # push-install and enroll Linux hosts over SSH
vulnfrog config export --out vulnfrog.yaml    # declarative config; apply --dry-run to plan
vulnfrog wakeup create --name soc --type agent_webhook --target-url https://agents.example.com/wake --host-tag env=prod --category runtime --prompt-file ./runbook.txt  # scoped routing + runbook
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
vulnfrog compliance frameworks          # list multi-framework catalogs
vulnfrog compliance evidence-pack --out evidence.tar.gz  # Continuous Evidence Pack (signed when key configured)
vulnfrog compliance poam --out poam.csv # formula-safe POA&M export
vulnfrog k8s scan --kubeconfig ~/.kube/config         # read-only Kubernetes posture
vulnfrog oci scan registry.example.com/app:1.0        # native OCI image scan
vulnfrog export ocsf --out findings.json               # OCSF v1.3.0 export
vulnfrog tickets integrations list                     # Jira/GitHub/GitLab/Linear/ServiceNow
vulnfrog risk accept --target-type cve --target CVE-2024-6387 --owner security@example.com \
  --justification-code vulnerable_code_not_present --justification "not in execute path" --expires-at 2027-01-31T00:00:00Z
vulnfrog saml list                                     # SAML 2.0 SSO providers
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
| [Authentication](docs/AUTHENTICATION.md) | OAuth 2.1, Device Flow, OIDC SSO, SAML 2.0 SSO, SCIM 2.0, RBAC, and workspaces |
| [Detection & Compliance](docs/DETECTION_AND_COMPLIANCE.md) | Attack paths, eBPF, FIM, CVE/KEV/EPSS, custom detection/Sigma/Falco, multi-framework compliance, risk acceptance/OpenVEX, and CBOM/PQC |
| [Migration Guide](docs/migration/wazuh-falco-datadog.md) | Moving from Wazuh 4.x, Falco shadow import, and exiting Datadog Cloud Security |
| [Remediation & Cases](docs/remediation/cases-and-verified-remediation.md) | Case lifecycle, verified remediation predicates, signed proofs, maintenance windows, and case-scoped wakeups |
| [Operations](docs/OPERATIONS.md) | Parquet/S3/ClickHouse, universal log ingest, OCSF SIEM export, ticketing/ChatOps, K8s/OCI scanning, declarative YAML, alerts, Prometheus `/metrics`, and signed offline bundles |
| [Security & Supply Chain](docs/SECURITY_AUDIT.md) | Security invariants, FIPS 140-3, reproducible builds, and supply-chain verification |
| [Release Requirements](docs/RELEASE_REQUIREMENTS.md) | Hard release gates for scope, review, invariants, verification, supply-chain parity, and honesty |
| [Distribution Guides](docs/distribution/README.md) | Helm chart, `vulnfrog-agent` image, `vps-web` profile, 12 MCP clients, Ansible role, and Homebrew formula |
| [Evidence & Benchmarks](docs/evidence/README.md) | Reachability bounds, external scan ingestion, CBOM evidence, egress proof, and benchmark harness |
| [Agent Skill](SKILL.md) | Agent integration and MCP tool reference |

## License

Apache License 2.0. See [LICENSE](LICENSE). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
