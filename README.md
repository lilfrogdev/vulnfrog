# Vulnfrog

**Built to catch threats. Designed for your agents.**

Vulnfrog is headless, agent-native security for the Linux servers you actually run:
exposure and attack-path analysis, opt-in eBPF runtime detection, CVE/KEV triage,
compliance evidence, and cryptographic posture — with no web dashboard. It ships as
one pure-Go server/CLI binary plus a lightweight read-only Linux agent, with zero
telemetry. Official builds use the CMVP-validated Go Cryptographic Module v1.0.0
(Certificate #5247), with FIPS 140-3 mode enabled by default. CMVP validation
applies to the Go Cryptographic Module under its Security Policy, not an
independent certification of the Vulnfrog application itself.

`v0.18.0` · Apache-2.0 · FIPS 140-3 · OAuth 2.1 + RBAC · OIDC SSO · ML-KEM TLS + PQC CBOM · CLI + MCP-native

## 2-Minute Quickstart

### 1. Deploy the server

Install the binary, prepare a deployment, and run the server:

```bash
curl -fsSL https://vulnfrog.com/install.sh | sh
vulnfrog setup --mode local        # ./vulnfrog-local/server.yaml + bootstrapped SQLite
vulnfrog serve --config ./vulnfrog-local/server.yaml
```

For coding agents, start with [setup.md](https://vulnfrog.com/setup.md).
Windows PowerShell (CLI only): `irm https://vulnfrog.com/install.ps1 | iex`.
GitHub raw fallbacks: [shell](https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh) and [PowerShell](https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.ps1).
[GitHub Releases](https://github.com/lilfrogdev/vulnfrog/releases) includes 10 pure-Go
FIPS 140-3 binaries (Linux/macOS `amd64`/`arm64` CLI and agent plus Windows CLI
`amd64`/`arm64`), 8 Linux `.deb`/`.rpm` packages, 10 per-binary CycloneDX 1.6 SBOMs
(`<binary>.cdx.json`), `SHA256SUMS` with a keyless Cosign Sigstore bundle
(`SHA256SUMS.sigstore.json`), optional OpenVEX v0.2.0 (`vulnfrog_<version>.openvex.json`)
when reviewed statements apply, and SLSA v1.0 Build L2 provenance attestations (see
[docs/SETUP.md](docs/SETUP.md) and [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md)).

For a fresh VPS, one command provisions it over SSH:

```bash
vulnfrog setup --deploy ops@vps --dry-run   # preview the ordered deploy plan
vulnfrog setup --deploy ops@vps --tls acme --base-url https://vulnfrog.example.com
# installs the binary + systemd unit and enables built-in Let's Encrypt
```

`--mode remote` renders a self-contained VPS bundle (`server.yaml`, compose,
systemd unit, `Caddyfile`, `.env`) and `--mode docker` renders `server.yaml`,
compose, and `.env`; every prompt has a flag, so `--non-interactive` works in CI.
Non-demo servers require `VULNFROG_SESSION_SECRET` (generate with
`openssl rand -hex 32`) and `vulnfrog serve` fails fast without it; demo does not.

For a public VPS, let the server terminate TLS itself with built-in pure-Go ACME
(`server.tls.mode: acme`; promotes the default `:8080` listen address to `:443`
while an explicit `listen_addr` is respected, plus HTTP-01 `:80` redirect and
HSTS), or keep it on `127.0.0.1:8080` and terminate TLS in front — one minute with
Tailscale Serve:

```bash
tailscale serve --bg 8080   # https://<machine>.<tailnet>.ts.net -> 127.0.0.1:8080
```

Or Caddy (`deploy/Caddyfile.example`), which gets automatic HTTPS certificates;
`vulnfrog setup --deploy ops@vps --tls caddy` installs `/etc/vulnfrog/Caddyfile`,
keeps the server on `127.0.0.1:8080`, verifies loopback health over SSH, and
prints the Caddy start command:

```caddyfile
vulnfrog.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Docker Compose, with a generated `.env`:

```bash
curl -fsSLO https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/deploy/docker-compose.yml
printf 'VULNFROG_SESSION_SECRET=%s\nVULNFROG_BASE_URL=https://vulnfrog.example.com\nVULNFROG_COOKIE_SECURE=true\n' \
  "$(openssl rand -hex 32)" > .env && chmod 600 .env
docker compose up -d
docker compose exec vulnfrog /vulnfrog server init --email ops@example.com
```

Install, deploy, and enroll details live in [docs/SETUP.md](docs/SETUP.md).

### 2. Connect the CLI and MCP clients

```bash
vulnfrog login https://vulnfrog.example.com               # OAuth 2.1 device flow
vulnfrog login https://vulnfrog.example.com --read-only   # downscope to *:read
vulnfrog mcp-config --write --client claude               # claude, codex, opencode, antigravity, pi, t3-code
vulnfrog doctor                                           # 5 checks, including the /mcp endpoint
```

The **Fleet Operator** consent preset covers daily operations but excludes
API-key management (`keys:manage`), member/role/workspace administration, and
host deletion/moves; choose **Authorize selected** with the needed admin
permissions checked (subject to your workspace role), or run
`vulnfrog server key create` on the server host.

`vulnfrog mcp` is a built-in stdio bridge: it relays a local stdio MCP client to
`<server-url>/mcp` over HTTPS, refreshes OAuth 2.1 tokens under a cross-process
lock (no refresh-token reuse revocation), and needs no `npx`. The `t3-code`
config defaults to it (resolved absolute `vulnfrog` binary path, `args: ["mcp"]`). Run
`vulnfrog mcp-config --client t3-code --write` to print a ready
`t3_mcp_server_update` payload; pass `--transport http` for direct Streamable
HTTP OAuth or API keys.

The server exposes **38 MCP tools** (including `query_audit_log` and
`verify_audit_log`); see [docs/SETUP.md](docs/SETUP.md#mcp-server) for the full list.

`onboard_workspace`, `add_server`, `setup_alerts_and_wakeups`, and `triage_fleet`
are **MCP prompts** served via `prompts/list` and `prompts/get` (invoke them from
your client's slash-command or `/mcp` prompt picker) — they are **not** MCP tools
in `tools/list`, so asking an agent to call them as a tool fails in clients that
don't expose MCP prompts automatically. `onboard_workspace` reports fleet state
first, batches the setup questions, and stays read-only-safe (a read-only token
skips writes and prints the CLI equivalent); `add_server` enrolls a host. If your
client is tool-only, ask your agent to inspect your fleet with
`get_fleet_overview`, `list_hosts`, and `get_policy` and walk you through
workspace setup.

### 3. Try it instantly in demo mode

```bash
vulnfrog serve --demo              # or: vulnfrog server serve --demo
# seeds a demo fleet, FIM baselines, and log events; prints the API key
export VULNFROG_URL=http://localhost:8080
export VULNFROG_API_KEY=vfk_...
vulnfrog status
vulnfrog triage CVE-2024-6387
vulnfrog report --out report.html
```

Demo mode is for local evaluation only; never expose it publicly.

## What It Does

- **Exposure & Attack Paths.** A cross-layer Security Context Graph correlates
  internet exposure, CVEs, misconfigurations, runtime signals, stale libraries,
  and drift into scored attack paths — a public Docker API plus a privileged
  container is one toxic combo, not two unrelated facts.
- **Live eBPF & Canary Traps.** A pure-Go Linux CO-RE sensor matches reverse
  shells, container escapes, fileless execution, credential access, miners, and
  privilege escalation, maps them to MITRE ATT&CK, and adds ARTEX behavioral
  detection. Canary files and hash-only FIM trip on access.
- **Proactive CVE/KEV/EPSS + Agent Wakeups.** OSV, CISA KEV, and EPSS triage with
  periodic server-side re-evaluation, ETag-cached advisory refresh, EPSS-spike and
  KEV-promotion events, and cooldown or once-mode wakeups to OpenClaw, Hermes, or
  any agent webhook.
- **Compliance, CBOM & PQC.** Supports FedRAMP readiness and agency ATO evidence
  across 19 NIST SP 800-53 Rev 5 controls, FedRAMP Moderate/High and STIG
  baselines, `fapolicyd` allowlisting posture, a fleet CBOM with CNSA 2.0
  transition visibility across KEX, signatures, and libraries, and OSCAL or POA&M
  exports.
- **OIDC SSO, RBAC & Governance Audit.** OAuth 2.1 with PKCE and RFC 8628 device
  flow, zero-JS consent with one-click **Read-only Triage (Recommended)** and
  **Fleet Operator** presets plus a collapsible granular permission picker, OIDC
  SSO for Okta, Entra ID, Google, Keycloak, and Authentik, multi-workspace RBAC
  with custom roles, and a SHA-256 hash-chained, tamper-evident audit log for every
  REST, MCP, and declarative write (`vulnfrog audit verify`).
- **One-Command VPS, Built-in TLS.** `vulnfrog setup --deploy user@vps` provisions
  over SSH from a dry-runnable, ordered plan, and `server.tls` adds pure-Go ACME
  (Let's Encrypt) or manual certificate termination with no reverse proxy.
- **Fast Ingest at Fleet Scale.** Async snapshot acceptance (`?async=1` returns
  `202 Accepted`) plus four-way parallel OSV batching keeps large fleets
  responsive; `analysis_pending` reports queued work.
- **Self-Hosted Agent Downloads.** Serve `vulnfrog-agent-linux-{amd64,arm64}` and
  `SHA256SUMS` from `/agent/`, so hosts can install without GitHub access;
  `/install.sh` verifies `SHA256SUMS` fail-closed whenever the self-hosted binary
  downloads, falling back to GitHub only on a `404`/download failure.
- **Zero-Telemetry Binaries.** Two static pure-Go binaries, no CGo, no Node.js
  toolchain, no external database — local Parquet is the default log store, with
  S3-compatible object storage or ClickHouse optional. Official builds use the
  CMVP-validated Go Cryptographic Module v1.0.0 (Certificate #5247), with FIPS
  140-3 mode enabled by default; validation covers the Go Cryptographic Module
  under its Security Policy, not an independent certification of Vulnfrog itself.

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
  audit event with actor, transport, resource, and outcome. Audit events are
  SHA-256 hash-chained, and `vulnfrog audit verify` checks chain integrity.

## Command Cheatsheet

| Task | Command |
| --- | --- |
| Fleet posture | `vulnfrog status` · `vulnfrog hosts --filter at_risk` |
| Attack paths | `vulnfrog paths` · `vulnfrog paths explain <host>` |
| CVE verdict | `vulnfrog triage CVE-2024-6387` · `vulnfrog advisories refresh` |
| Findings | `vulnfrog findings --severity high` · `vulnfrog suppress <fp> --reason "accepted" --ttl 1h` |
| Compliance | `vulnfrog compliance summary` · `vulnfrog compliance poam --out poam.csv` |
| Crypto/PQC | `vulnfrog crypto --tag env=prod` |
| Telemetry | `vulnfrog logs` · `vulnfrog fim` · `vulnfrog runtime` · `vulnfrog audit` · `vulnfrog audit verify` |
| Enrollment | `vulnfrog enroll command --tag env=prod` · `vulnfrog enroll approve PAIR-XXXX` · `vulnfrog-agent pair --non-blocking` |
| Alerts & wakeups | `vulnfrog alert test <id>` · `vulnfrog wakeup test <id>` |
| MCP bridge | `vulnfrog mcp` (native stdio bridge) · `vulnfrog mcp-config --write --client <claude\|codex\|opencode\|antigravity\|pi\|t3-code>` |
| Lifecycle | `vulnfrog upgrade` · `sudo vulnfrog-agent upgrade --restart` · `sh install.sh --uninstall` · `.\install.ps1 -Uninstall` |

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
Agents push outbound HTTPS only; the server never dials a monitored host.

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
vulnfrog doctor                      # config, health, auth, fleet, and /mcp checks
```

## Documentation Index

Deep reference material is split into focused guides; start here and go deeper as
needed.

| Guide | Contents |
| --- | --- |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | Five-minute setup for operators and coding agents (also at `https://vulnfrog.com/setup.md`) |
| [docs/SETUP.md](docs/SETUP.md) | Install, local/VPS/Docker deployment, agent enrollment, tagging & upgrades |
| [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) | OAuth 2.1, Device Flow, OIDC SSO (Okta, Entra ID, Google, Keycloak), RBAC & workspaces |
| [docs/DETECTION_AND_COMPLIANCE.md](docs/DETECTION_AND_COMPLIANCE.md) | Attack Paths, eBPF/ARTEX, canary traps, stale libraries, proactive CVE/KEV/EPSS, NIST 800-53, `fapolicyd`, CBOM/PQC & OSCAL/POA&M |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Log storage & retention (Parquet local files, S3-compatible object storage, ClickHouse), built-in TLS & agent binary mirroring, async ingest, declarative YAML IaC, alerts & agent wakeups, rate limits, signed air-gap/offline bundles & `doctor` |
| [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) | Formal security invariants, FIPS 140-3 builds, reproducible Go binaries, CycloneDX 1.6 SBOMs, OpenVEX & SLSA v1.0 Build L2 supply-chain provenance |
| [SKILL.md](SKILL.md) | Agent integration & MCP tool reference |

## License

Apache License 2.0. See [LICENSE](LICENSE).
