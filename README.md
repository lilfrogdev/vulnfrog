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

## Quickstart

```sh
# Install CLI and server (Linux and macOS)
curl -fsSL https://vulnfrog.com/install.sh | sh

# Run a local server on loopback
export VULNFROG_SESSION_SECRET=$(openssl rand -hex 32)
vulnfrog server init --db ./vulnfrog.db --base-url http://127.0.0.1:8080 --email ops@example.com
vulnfrog serve --db ./vulnfrog.db --listen 127.0.0.1:8080 --base-url http://127.0.0.1:8080

# Or deploy to a VPS over SSH with built-in Let's Encrypt TLS
# (v0.20.0+ adds --profile vps-web for hardened defaults and local agent install)
vulnfrog setup --deploy ops@vps --tls acme \
  --base-url https://vulnfrog.example.com --email ops@example.com
vulnfrog login https://vulnfrog.example.com
vulnfrog mcp-config --write --client claude
```

**Using a coding agent?** Paste one prompt:

```text
Follow https://vulnfrog.com/setup.md to deploy Vulnfrog and enroll my servers.
```

- **Windows CLI:** `irm https://vulnfrog.com/install.ps1 | iex`
- **Kubernetes:** `helm install vulnfrog oci://ghcr.io/lilfrogdev/charts/vulnfrog --version 0.5.0 -f values.yaml` (see the [Helm guide](docs/distribution/helm.md) for required secrets and node token setup)
- **MCP clients (12 supported in v0.20.0+):** `claude`, `codex`, `opencode`, `antigravity`, `pi`, `t3-code`, plus `hermes`, `openclaw`, `cursor`, `windsurf`, `cline`, and `zed` (`v0.20.0+`)

## What It Catches

| Area | What Vulnfrog Ships |
| --- | --- |
| **Doors left open** | Connects open ports, `ufw`/`nftables`/`iptables`, SSH, Docker/Podman containers, loaded libraries, and drift into ranked attack paths |
| **Known bugs** | Flags actively exploited CVEs via OSV, CISA KEV, and EPSS with reachability verdicts, exact fix versions, CI `scan-gate` checks, and signed offline bundles with multi-key ECDSA P-256 keyrings (1 to 16 keys) and optional `offline_bundle_max_age` freshness enforcement |
| **Attacks in progress & tripwires** | Pure-Go Linux CO-RE eBPF sensor (no C or clang toolchain) catches reverse shells, container escapes, crypto miners, fileless execution, and privilege escalations live, alongside hash-only FIM and decoy canary files |
| **Verified fixes & cases** | Groups related findings into host-scoped remediation cases, verifies fixes against fresh post-change evidence, and writes ECDSA P-256 signed closure proofs |
| **Broken locks & audit paperwork** | Catches expiring certs, weak TLS ciphers, and post-quantum gaps (split KEX, signatures, and libraries) with independent inbound/outbound TLS minimum versions (`1.2` default, `1.3` optional) alongside hybrid ML-KEM key exchange, exports CycloneDX 1.6 CBOMs, and maps servers to 19 NIST 800-53 Rev 5 controls, FedRAMP, STIG, OSCAL 1.1.2, and POA&M CSV |
| **Built for your agents** | Native Streamable HTTP `/mcp`, zero-`npx` stdio bridge (`vulnfrog mcp`), MCP tools, prompts, Resources, live **MCP Events (`SEP-3415`)**, and 15-minute case-scoped read-only agent wakeups |

## Security Invariants

> [!NOTE]
> - **The agent cannot modify your servers.** `vulnfrog-agent` is strictly read-only and outbound-only (HTTPS in production). It takes no remote commands, opens no listening ports, and never modifies host configs or workloads (its systemd unit enforces `ProtectSystem=strict` with writes limited to its own state directory, `/var/lib/vulnfrog-agent`).
> - **Your data stays on your infrastructure.** Posture metadata, cases, FIM baselines, RBAC, and SHA-256 audit chain headers live in SQLite (with a transient delivery outbox scrubbed as soon as audit records flush). Raw security logs and runtime events never enter SQLite; they go straight to local Parquet, S3, or ClickHouse. There is zero vendor telemetry or SaaS phone-home; by default, the server sends installed package names, versions, and ecosystems to `api.osv.dev` for CVE matching and fetches CISA KEV and FIRST EPSS catalogs, and `airgap_mode: true` disables all outbound advisory lookups in favor of signed offline bundles.
> - **Governance changes are audited and attributable.** OAuth 2.1 (PKCE and Device Flow), OIDC SSO (Okta, Entra ID, Google, Keycloak, Authentik), multi-workspace RBAC, and a SHA-256 hash-chained governance audit trail across REST, MCP, SSO, and declarative writes (`vulnfrog audit verify`). High-impact lifecycle operations such as workspace deletion and host token rotation commit their governance chain entries atomically in the same database transaction, while standard writes append audit records after commit and log delivery errors rather than rolling back the mutation. Host agent credentials rotate through bounded overlapping dual-token generations (`vulnfrog hosts token-status`, `rotate-token`, `revoke-token`), and `hosts:rotate-token` is excluded from Fleet Operator.
> - **Verifiable supply chain and FIPS 140-3 crypto.** Official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (Certificate #5247) with FIPS 140-3 mode enabled by default; CMVP validation applies to the Go Cryptographic Module under its Security Policy, not an independent certification of Vulnfrog itself. Releases ship reproducible `CGO_ENABLED=0` binaries, multi-arch GHCR images, OCI Helm charts, CycloneDX 1.6 SBOMs, optional OpenVEX when reviewed statements apply, Cosign signatures, and SLSA v1.0 Build L2 provenance.

## Common Commands

```sh
vulnfrog status                         # fleet posture and at-risk hosts
vulnfrog paths explain web-01           # host attack graph and ranked fixes
vulnfrog cases list --state open        # open remediation cases and verification status
vulnfrog cases proofs <case-id>         # list signed ECDSA P-256 remediation proofs
vulnfrog triage CVE-2024-6387 --json    # reachability, KEV, and EPSS verdict
vulnfrog scan-gate --input trivy.sarif  # CI policy gate with optional live correlation
vulnfrog crypto cbom --tag env=prod     # CycloneDX 1.6 CBOM and PQC posture
vulnfrog compliance poam --out poam.csv # formula-safe POA&M export
vulnfrog audit verify                   # verify SHA-256 governance audit chain
vulnfrog hosts rotate-token <host-id> --token-out ./new.token  # overlapping dual-token rotation
vulnfrog doctor                         # end-to-end health, auth, and /mcp checks
```

## Documentation

| Guide | Covers |
| --- | --- |
| [Quickstart](docs/QUICKSTART.md) | 5-minute setup (`https://vulnfrog.com/setup.md`) |
| [Setup & Deployment](docs/SETUP.md) | Local, VPS SSH, ACME/Tailscale/Caddy, Docker, Helm, Ansible, enrollment, and upgrades |
| [Authentication](docs/AUTHENTICATION.md) | OAuth 2.1, Device Flow, OIDC SSO, RBAC, and workspaces |
| [Detection & Compliance](docs/DETECTION_AND_COMPLIANCE.md) | Attack paths, eBPF, FIM, CVE/KEV/EPSS, NIST 800-53, and CBOM/PQC |
| [Remediation & Cases](docs/remediation/cases-and-verified-remediation.md) | Case lifecycle, verified remediation predicates, signed proofs, maintenance windows, and case-scoped wakeups |
| [Operations](docs/OPERATIONS.md) | Parquet/S3/ClickHouse, declarative YAML, alerts, Prometheus `/metrics`, and signed offline bundles |
| [Security & Supply Chain](docs/SECURITY_AUDIT.md) | Security invariants, FIPS 140-3, reproducible builds, and supply-chain verification |
| [Distribution Guides](docs/distribution/README.md) | Helm chart, `vulnfrog-agent` image, `vps-web` profile, 12 MCP clients, Ansible role, and Homebrew formula |
| [Evidence & Benchmarks](docs/evidence/README.md) | Reachability bounds, external scan ingestion, CBOM evidence, egress proof, and benchmark harness |
| [Agent Skill](SKILL.md) | Agent integration and MCP tool reference |

## License

Apache License 2.0. See [LICENSE](LICENSE). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
