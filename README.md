# Vulnfrog

**Built to catch threats. Designed for your agents.**

Vulnfrog is headless, agent-native security for the Linux servers you actually run:
exposure and attack-path analysis, opt-in eBPF runtime detection, CVE/KEV triage,
compliance evidence, and cryptographic posture — with no web dashboard. It ships as
one pure-Go server/CLI binary plus a lightweight read-only Linux agent, in pure-Go
FIPS 140-3 builds, with zero telemetry.

`v0.11.2` · Apache-2.0 · FIPS 140-3 · OAuth 2.1 + RBAC · OIDC SSO · PQC-ready · CLI + MCP-native

## 2-Minute Quickstart

### 1. Agent-led MCP setup

Point your MCP client at the server, then let the agent do the onboarding:

```bash
vulnfrog mcp-config --write --client claude --url https://vulnfrog.example.com
# clients: claude, codex, opencode, antigravity, pi, t3-code
```

`vulnfrog mcp` is a built-in stdio bridge: it relays a local stdio MCP client to
`<server-url>/mcp` over HTTPS, keeps OAuth 2.1 tokens refreshed under a
cross-process lock so concurrent agents never trigger refresh-token reuse
revocation, and needs no `npx` or extra browser tabs. The `t3-code` config
defaults to that transport (`command: "vulnfrog"`, `args: ["mcp"]`); sign in
once with `vulnfrog login <server-url>`, or pass `--transport http` for direct
Streamable HTTP OAuth or API keys.

Ask the agent to run the **`onboard_workspace`** prompt. It walks through compliance
baseline, `fapolicyd` policy, eBPF/logs/canaries, host tags, alert channels and
wakeups, host enrollment, and log retention. Use **`add_server`** to enroll a host.

### 2. CLI setup

Install the binary, prepare a deployment, run the server, then sign in from your
workstation:

```bash
curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh | sh
vulnfrog setup --mode local        # ./vulnfrog-local/server.yaml + bootstrapped SQLite
vulnfrog serve --config ./vulnfrog-local/server.yaml
vulnfrog login http://127.0.0.1:8080
```

For a public deployment, pass `--base-url https://vulnfrog.example.com --mode remote`
(or `--mode docker`) and terminate TLS at a reverse proxy.

Every prompt has a flag or environment variable, so `--non-interactive` works in CI.

| Setup mode | Result |
| --- | --- |
| `--mode local` | Writes `server.yaml`, bootstraps SQLite, and creates the admin, workspace, and first key |
| `--mode remote` | Generates a self-contained remote VPS deploy bundle (compose, systemd unit, `.env`) |
| `--mode docker` | Renders `server.yaml` plus compose/env for `ghcr.io/lilfrogdev/vulnfrog` |

Install, deploy, and enroll details live in [docs/SETUP.md](docs/SETUP.md).

### 3. Try it instantly in demo mode

```bash
vulnfrog serve --demo              # or: vulnfrog server serve --demo
# seeds a demo fleet, FIM baselines, and log events; prints the API key
export VULNFROG_URL=http://localhost:8080
export VULNFROG_API_KEY=vfk_...
vulnfrog status
vulnfrog paths
vulnfrog triage CVE-2024-6387
vulnfrog logs --limit 20
vulnfrog report --out report.html
```

Demo mode is for local evaluation only; never expose it publicly.

## What It Does

- **Exposure & Attack Paths.** A cross-layer Security Context Graph correlates
  internet exposure, CVEs, misconfigurations, runtime signals, stale loaded
  libraries, and drift into scored attack paths — so a public Docker API plus a
  privileged container is one toxic combo, not two unrelated facts.
- **Live eBPF & Canary Traps.** A pure-Go Linux CO-RE sensor matches reverse
  shells, container escapes, fileless execution, credential access, miners, and
  privilege escalation, maps them to MITRE ATT&CK, and adds ARTEX behavioral
  detection for agentic recon bursts, exploit loops, offensive tooling, and
  correlated kill chains. Honeypot canary files and hash-only FIM trip on access.
- **Proactive CVE/KEV/EPSS + Agent Wakeups.** OSV, CISA KEV, and EPSS triage with
  periodic server-side re-evaluation, ETag-cached advisory refresh, EPSS-spike and
  KEV-promotion events, and cooldown or once-mode wakeups to OpenClaw, Hermes, or
  any agent webhook.
- **Compliance, CBOM & PQC.** NIST 800-53 Rev 5 mapping, FedRAMP Moderate/High and
  STIG baselines, `fapolicyd` allowlisting posture, a fleet cryptographic bill of
  materials with TLS/SSH post-quantum readiness, and OSCAL or POA&M exports.
- **OIDC SSO, RBAC & Governance Audit.** OAuth 2.1 with PKCE and RFC 8628 device
  flow, fine-grained consent that groups permissions into Read & Inventory,
  Operations & Triage, and Admin & Destructive with one-click Read-only
  downscoping, OIDC SSO for Okta, Entra ID, Google, Keycloak, and Authentik,
  multi-workspace RBAC with custom roles, and an append-only audit log for every
  REST, MCP, and declarative write.
- **Zero-Telemetry Lightweight Binaries.** Two static pure-Go FIPS 140-3 binaries,
  no CGo, no Node.js toolchain, no external database required — local Parquet is
  the default log store, with S3-compatible object storage or ClickHouse optional.

## Design Principles

- **Read-only agent.** The collector reports state; it never accepts commands, opens
  an inbound port, or mutates the host. One hardened systemd unit, one writable
  state directory.
- **Raw events never live in SQLite.** Posture metadata, FIM baselines, and RBAC
  records stay in SQLite; security logs, runtime telemetry, and audit events go to
  the external log store.
- **No SaaS control plane, no telemetry.** You own the server, the database, and
  the event archive. Nothing is sent anywhere you did not configure.
- **Workspace isolation everywhere.** Tokens, API keys, hosts, findings, logs, and
  audit events are workspace-scoped; cross-workspace access is rejected.
- **Every write is attributable.** REST, MCP, SSO, and declarative changes append an
  audit event with actor, transport, resource, and outcome.

## Command Cheatsheet

| Task | Command |
| --- | --- |
| Fleet posture | `vulnfrog status` · `vulnfrog hosts --filter at_risk` |
| Attack paths | `vulnfrog paths` · `vulnfrog paths explain <host>` |
| CVE verdict | `vulnfrog triage CVE-2024-6387` · `vulnfrog advisories refresh` |
| Findings | `vulnfrog findings --severity high` · `vulnfrog suppress <fp> --reason "accepted" --ttl 1h` |
| Compliance | `vulnfrog compliance summary` · `vulnfrog compliance poam --out poam.csv` |
| Crypto/PQC | `vulnfrog crypto --tag env=prod` |
| Telemetry | `vulnfrog logs` · `vulnfrog fim` · `vulnfrog runtime` · `vulnfrog audit` |
| Enrollment | `vulnfrog enroll command --tag env=prod` · `vulnfrog enroll approve PAIR-XXXX` |
| Alerts & wakeups | `vulnfrog alert test <id>` · `vulnfrog wakeup test <id>` |
| MCP bridge | `vulnfrog mcp` (native stdio bridge) · `vulnfrog mcp-config --write --client <claude\|codex\|opencode\|antigravity\|pi\|t3-code>` |

Every read command accepts `--json`, and every fleet view accepts repeatable
`--tag k=v` filters with AND semantics.

## How It Works

```text
  Linux host                          Vulnfrog server
┌────────────────────────┐  HTTPS   ┌──────────────────────────────────┐
│ vulnfrog-agent         │ ───────► │ vulnfrog (server + CLI)          │
│ read-only collectors   │ snapshot │ REST · MCP · OAuth 2.1 · OIDC    │
│ FIM · opt-in logs/eBPF │ + events │ SQLite: posture + FIM + RBAC     │
│                        │          │ log store: Parquet/S3/ClickHouse │
└────────────────────────┘          └──────────────────────────────────┘

alerts ──► Discord · Slack · Telegram · email · PagerDuty · webhook
wakeups ─► OpenClaw · Hermes · agent_webhook (optional 15m read-only MCP token)
```

| Binary | Role |
| --- | --- |
| `vulnfrog` | Single operator binary: terminal CLI and headless server (`serve`, `server init\|key\|workspace\|auth`). Serves REST, Streamable HTTP `/mcp`, OAuth 2.1, `/install.sh`, and zero-JS consent/device/invite pages. |
| `vulnfrog-agent` | Lean static collector on each host. Reports ports, firewall, SSH, Docker, packages, TLS, FIM hashes, and optional logs/runtime events outbound over HTTPS. Never accepts commands from the server. |

Typical topology is three tiers: an operator workstation running the CLI, a server
host running `vulnfrog serve`, and remote Linux hosts running `vulnfrog-agent`.
Agents only push outbound HTTPS; the server never connects to a monitored host.

## Example Workflows

**Ask your agent: "Are we vulnerable to CVE-2024-6387?"**

Through MCP, the agent calls `assess_cve` and `get_attack_paths`, then answers with
the affected hosts, the reachable service and port, KEV/EPSS context, whether the
host is internet-exposed, any matching runtime signal, and the smallest reversible
remediation. It can follow up with `get_host_detail` or `explain_host_risk` — and
suppress a finding only with an explicit reason and expiry.

**Investigate from the terminal:**

```bash
vulnfrog paths                       # scored attack paths across the fleet
vulnfrog paths explain web-01        # one host's risk graph + ranked fixes
vulnfrog doctor                      # DNS, TLS/PQC, auth, versions, fleet health
vulnfrog doctor --bundle > diag.txt  # zero-telemetry, secret-redacted support bundle
```

## Documentation Index

Deep reference material is split into focused guides; start here and go deeper as
needed.

| Guide | Contents |
| --- | --- |
| [docs/SETUP.md](docs/SETUP.md) | Install, local/VPS/Docker deployment, agent enrollment, tagging & upgrades |
| [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) | OAuth 2.1, Device Flow, OIDC SSO (Okta, Entra ID, Google, Keycloak), RBAC & workspaces |
| [docs/DETECTION_AND_COMPLIANCE.md](docs/DETECTION_AND_COMPLIANCE.md) | Attack Paths, eBPF/ARTEX, canary traps, stale libraries, proactive CVE/KEV/EPSS, NIST 800-53, `fapolicyd`, CBOM/PQC & OSCAL/POA&M |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Log storage & retention (Parquet local files, S3-compatible object storage, ClickHouse), declarative YAML IaC, alerts & agent wakeups, rate limits, air-gap/offline bundles & `doctor` |
| [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) | Formal security invariants, FIPS 140-3 & SLSA supply-chain provenance |
| [SKILL.md](SKILL.md) | Agent integration & MCP tool reference |

## License

Apache License 2.0. See [LICENSE](LICENSE).
