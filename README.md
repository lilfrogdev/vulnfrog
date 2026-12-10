# Vulnfrog

**Open-source, self-hosted security posture for the Linux servers you actually run.**

`v0.11.0` · Apache-2.0 · headless · FIPS 140-3 · OAuth 2.1 + RBAC · OIDC SSO · PQC-ready · CLI + MCP-native

Vulnfrog collects what is really exposed on your Linux hosts, correlates it into
attack paths, tracks drift over time, archives security logs and file integrity
baselines, optionally detects runtime threats and behavioral agentic attacks via
eBPF, audits fleet cryptography for post-quantum readiness, keeps a governance
audit trail, sends alerts, wakes external AI agents, and exposes the whole model
to a first-class terminal CLI, Claude Code, Codex, Antigravity, OpenCode, Pi, and
any other MCP client.

No SaaS control plane. No inbound port on monitored hosts. No remote shell. No
Node.js toolchain and no JavaScript single-page app — just a small read-only
collector and a single pure-Go operator binary that is both the headless Vulnfrog Server and
the CLI, with zero-JS OAuth consent, device, and invite pages.

[Quickstart](#quickstart) · [CLI](#cli) · [Enroll Linux hosts](#enroll-linux-hosts) ·
[Host tags](#host-asset-tags) · [Pair an agent](#zero-secret-agent-pairing) ·
[Alerts & wakeups](#alerts-pagerduty--agent-wakeups) ·
[MCP](#connect-ai-agents-via-mcp) · [OIDC SSO](#oidc-sso-v0103) ·
[Runtime detection](#runtime-detection-ebpf) ·
[Crypto & PQC](#cryptographic-posture--post-quantum-readiness) · [Audit log](#governance-audit-log) ·
[Security](#security-model) · [Security audit](docs/SECURITY_AUDIT.md) · [Configuration](#configuration)

## Why Vulnfrog

- **Exposure-first.** Know which sockets are public, which process owns them,
  whether the firewall actually covers them, and whether a container is behind
  them.
- **Attack paths, not noise.** A public Docker API plus a privileged
  container is a different problem from either fact alone. Vulnfrog scores the
  combination.
- **Drift monitoring.** See when a port opens, an SSH setting changes, a
  container gains privileges, or a certificate is replaced.
- **Security log archive.** The agent can ship auth, audit, firewall, and
  journald events on an opt-in schedule. Events are queryable by host, source,
  severity, and free text, and are archived in a pluggable log store — local
  partitioned Parquet by default, S3-compatible Parquet, or ClickHouse. Raw
  events never go into SQLite.
- **Read-only file integrity monitoring.** SHA-256 and metadata baselines for
  critical system, auth, and audit paths, plus any `fim_paths` you add. Only
  digests and metadata are stored or sent — never file contents.
- **Opt-in runtime detection.** A pure-Go Linux CO-RE eBPF sensor watches
  process execution, network connections, and privileged container activity,
  matching threat signatures — reverse shells, container escapes, fileless
  `memfd` execution, credential access, crypto miners, suspicious daemon
  outbound connections, and unexpected privilege escalation — mapped to MITRE
  ATT&CK and NIST 800-53 `SI-4`. **Behavioral detection** then correlates
  per-host activity windows into ARTEX reconnaissance bursts, exploitation
  loops, offensive-tooling execution, and a five-minute cross-signal kill-chain
  alert, while **eBPF canary file traps** flag reads of decoy credential or
  honeypot paths. Raw runtime events go to the external log store under
  `source: "ebpf"`, never into SQLite. Trusted system helpers (including the
  `(systemd)` PAM session workers Ubuntu 24.04 uses) are allowlisted, and a
  workspace `policy.runtime_allowlist` suppresses known-good events. Built on
  `cilium/ebpf` with zero CGo, no clang/llvm toolchain, a BTF preflight check,
  and graceful fallback when eBPF or BTF is unavailable.
- **Fleet CBOM & post-quantum readiness.** A cryptographic bill of materials
  aggregates TLS endpoints, certificate keys and signatures, legacy TLS, weak
  keys, and SSH key-exchange posture into a PQC readiness score. Inspect it with
  `vulnfrog crypto`, `GET /api/v1/crypto`, or the `get_crypto_posture` MCP tool;
  detect `tls-legacy-protocol`, `tls-weak-key`, and `crypto-no-pqc-kex` findings.
  The server and agent prefer hybrid ML-KEM groups (`X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, FIPS 140-3 mode) and flag OpenSSH
  `mlkem768x25519-sha256` / `sntrup761x25519-sha512` support.
- **FedRAMP & NIST 800-53 Rev 5 ConMon.** Read-only collection of FIPS 140-3
  mode, auditd, AppArmor/SELinux, fapolicyd mode and integrity, sysctls, SSH
  crypto, accounts, time sync, and auto-update state; deterministic NIST 800-53
  Rev 5 control mapping; FedRAMP ConMon remediation SLAs (15d KEV, 30d
  Critical/High, 90d Medium, 180d Low);
  auditor-ready POA&M CSV via the CLI, REST, or MCP (`export_poam`) and NIST
  OSCAL 1.1.2 JSON via the CLI or REST; native Go FIPS 140-3 builds; and
  air-gapped offline advisory/KEV/EPSS bundles.
- **MCP OAuth 2.1, URL-only onboarding.** Point any MCP client at
  `https://<server>/mcp`. A `401` with `WWW-Authenticate` metadata triggers RFC 9728
  protected-resource and RFC 8414 authorization-server discovery, RFC 7591
  dynamic client registration, and an OAuth 2.1 authorization-code flow with
  PKCE `S256` and rotating refresh tokens. The CLI uses RFC 8628 device flow.
  Consent, device-approval, and invite pages are pure-Go zero-JS HTML:
  `vulnfrog login <server-url>` starts device flow, and an operator can approve a
  user code headlessly over SSH with `vulnfrog server auth approve <USER-CODE>`.
- **OIDC SSO, standards-only.** Pure-Go, stdlib-only OpenID Connect single
  sign-on for Okta, Microsoft Entra ID, Google Workspace, Keycloak, Authentik,
  and any compliant provider — with zero new `go.mod` dependencies and no SAML.
  When enabled, the sign-in pages for `vulnfrog login` and MCP OAuth automatically
  show a **Continue with \<DisplayName\>** button; group-to-role mapping, domain
  allowlists, JIT provisioning, and password-login lockdown are configuration,
  not code.
- **Multi-workspace RBAC.** Workspaces are many-to-many: a user belongs to any
  number of workspaces with a different role in each. Four built-in system roles
  (`owner`, `admin`, `member`, `viewer`) cover the common cases, and custom roles
  compose 19 granular permissions. Teammates join through `vulnfrog invite` /
  `vulnfrog join`, hosts move between workspaces with `vulnfrog host move`, and
  every request is pinned to one workspace by the `--workspace` flag,
  `X-Workspace-ID` header, or the token itself. API keys and pinned OAuth tokens
  are locked to their bound workspace.
- **Host asset tags.** AWS-style `k=v` tags on every host, with an agent baseline
  and server-side overrides. Filter `hosts`, `findings`, `compliance`, and
  `crypto` by any number of tags (AND semantics, on the CLI, REST, and MCP) so
  "show me prod in eu-west" is a query instead of a spreadsheet.
- **MCP-native, with onboarding prompts.** All 37 tools — hosts, findings, drift,
  security logs, audit trail, file integrity, runtime telemetry, cryptographic
  posture, attack paths, per-host risk graphs, compliance exports, suppressions,
  alert channels, agent wakeups, pairing, host tags, fleet overview, install
  commands, policy, workspaces, roles, and members — are available to AI agents
  through a Streamable HTTP MCP server
  that enforces granular permissions. Four MCP prompts
  (`onboard_workspace`, `add_server`, `setup_alerts_and_wakeups`, `triage_fleet`)
  turn first contact into a guided workflow instead of a blank tool list.
- **Alerts that page humans.** Native PagerDuty Events API v2 joins Discord,
  Slack, Telegram, email, and generic webhooks. Manage every channel from the
  terminal with `vulnfrog alert create|list|delete|test|history`.
- **Wake external agents, not just humans.** OpenClaw, Hermes, and generic agent
  webhooks receive a structured incident brief with cooldown and hourly storm
  budgets. Choose `repeat_mode: cooldown` for recurring reminders or
  `repeat_mode: once` to skip duplicate open findings without re-sending or
  burning hourly quota. No LLM keys live in the server, and an opt-in 15-minute,
  single-workspace, read-only MCP token lets the woken agent investigate
  immediately.
- **Workspace triage defaults.** A workspace `default_triage_prompt` is inherited
  by every wakeup that omits its own `config.prompt_template`, so one policy
  change steers all external agents. Manage it with `vulnfrog policy get|set`,
  `GET/PUT /api/v1/policy`, or the `get_policy` / `update_policy` MCP tools;
  canary trap paths live in the same policy.
- **Governance audit log.** Every REST, MCP, and declarative write appends an
  audit event (`source: "audit"`, with action, actor, transport, resource, and
  outcome) to the external Parquet/S3/ClickHouse log store — zero raw audit
  tables in SQLite. Query it with `vulnfrog audit`, `GET /api/v1/audit`, or the
  `query_audit_log` MCP tool.
- **CLI-native and zero-friction.** `vulnfrog` is both the terminal client and the
  Vulnfrog Server, with OAuth 2.1 device-flow login, multi-workspace and RBAC
  commands, `--json` on every read command, guided `vulnfrog setup`, a
  secret-redacted `vulnfrog doctor --bundle`, shell completion,
  `vulnfrog mcp-config --write`, `vulnfrog enroll command`, and a self-contained
  offline HTML executive report covering fleet CBOM/PQC readiness, fapolicyd
  compliance, and host tags.
- **Supply-chain hardened.** Release workflows use SHA-pinned GitHub Actions, and
  every release binary and GHCR container image carries a SLSA Build Provenance
  attestation alongside `SHA256SUMS`, so operators can verify provenance with
  `gh attestation verify`.
- **Declarative IaC.** A `declarative:` block in `server.yaml` (top-level or nested
  under `server:`) reconciles workspaces, policies, roles, alert channels, and
  wakeups idempotently on every `vulnfrog serve` startup, with `${ENV_VAR}` and
  `${ENV_VAR:-default}` expansion so secrets stay out of the file.
- **Read-only by design.** The agent reports state; it does not accept commands
  from the server and does not mutate the host.
- **Pure Go, zero CGo.** Two static binaries, pure-Go SQLite, and no runtime
  dependencies. Deploy the server with a binary, a database file, and a log archive
  directory — or point `log_store` at S3 or ClickHouse.

Vulnfrog is Apache-2.0 licensed and built for teams and self-hosters running Linux
servers—bare metal, cloud instances, VMs, on-prem, or homelabs—without the weight
of an enterprise security platform.

## What's new in v0.11.0

- **Pure-Go Security Context Graph & attack paths.** `vulnfrog paths`,
  `vulnfrog paths explain <host>`, `GET /api/v1/attack-paths`,
  `GET /api/v1/hosts/{id}/risk-graph`, and the MCP `get_attack_paths` /
  `explain_host_risk` tools correlate internet exposure, CVEs, misconfigurations,
  runtime signals, and stale-library drift into scored multi-layer chains.
- **Proactive server-side advisory refresh.** `advisory_refresh_interval` and
  `epss_spike_threshold` drive a background KEV/EPSS refresh with HTTP ETag/304
  caching and automatic fleet re-evaluation. Trigger it on demand with
  `POST /api/v1/advisories/refresh` or `vulnfrog advisories refresh`, and opt into
  `kev_promoted` / `epss_spike` wakeup events.
- **Read-only stale-restart detection.** The agent reads `/proc/<pid>/maps` for
  `(deleted)` shared-library mappings and emits the `service-needs-restart` rule
  (mapped to NIST `SI-2`/`RA-5`) when a daemon keeps patched-out code loaded.
- **Configurable default alert severity.** Workspace policy now carries
  `default_alert_severity` (SQLite migration v11), inherited by alert channels and
  wakeups that omit `min_severity`. Set it with
  `vulnfrog policy set --alert-severity`, `vulnfrog setup --alert-severity`, the
  onboarding interview, or `default_alert_severity` in declarative workspaces.

## Architecture

```text
  Linux Server                        Your Vulnfrog Server
┌──────────────────────────┐  HTTPS   ┌──────────────────────────────────────┐
│ vulnfrog-agent           │ ───────► │ vulnfrog (Vulnfrog Server)           │
│ read-only collectors     │ snapshot │ REST API · Streamable HTTP MCP       │
│ FIM SHA-256 baselines    │ + events │ OAuth 2.1 · OIDC SSO · RBAC          │
│ opt-in logs · eBPF       │          │ /install.sh · zero-JS OAuth/invite   │
└──────────────────────────┘          │ SQLite: posture + FIM + RBAC         │
                             alerts ◄─┴──┬──────────────────┬───────────────┘
                      Discord / Slack / │                  └────► log store
                      Telegram / email  │                       partitioned Parquet (default)
                      webhook /         │                       S3 Parquet · ClickHouse
                      PagerDuty         │
                                        │
  wakeups ──► OpenClaw · Hermes · agent webhooks
  vulnfrog CLI · Claude Code · Codex · Antigravity · OpenCode · Pi · your agent
        ▲
        └──── REST + MCP over HTTPS (/mcp) · OAuth 2.1 or scoped key ────
```

| Component | What it does |
| --- | --- |
| `vulnfrog` | The single pure-Go operator binary. It is both the first-class terminal CLI and the headless Vulnfrog Server: `vulnfrog login/status/hosts/findings/...` talks to the server over the authenticated REST API, while `vulnfrog serve` runs the server and `vulnfrog server init\|key\|workspace\|auth` handles headless bootstrap. It stores workspaces, roles, members, hosts, snapshots, findings, suppressions, drift, alerts, wakeups, API keys, pairing requests, policy, and FIM baselines in pure-Go SQLite; serves Streamable HTTP `/mcp`, an OAuth 2.1 authorization server with OIDC SSO and zero-JS consent/device/invite pages, `/install.sh`, and JSON discovery on `GET /`. |
| `vulnfrog-agent` | Lean static Go binary on each host. Collects listening sockets, firewall posture, SSH config, Docker posture, packages, TLS certificates, and host metadata. Records SHA-256 file integrity baselines and, when opted in, tails auth, audit, firewall, and journald logs and runs a CO-RE eBPF runtime sensor. Supports zero-secret pairing (`pair`) and one-time-token enrollment (`enroll`). Sends snapshots, heartbeats, and events outbound over HTTPS. |
| Log store | Pluggable external archive for raw security log and runtime events: local partitioned Parquet (default), S3-compatible object storage with a pure-Go SigV4 uploader, or ClickHouse over HTTP. Separate from the SQLite database by design. |

The server evaluates findings and drift from each new snapshot, and appends shipped
security log and runtime events to the configured log store. Agents are
pull-free: the server never opens a connection to a monitored host.

Every host record, finding, snapshot, suppression, drift event, log event, FIM
baseline, alert channel, agent wakeup, pairing request, policy, API key, role,
member, and invite is workspace-scoped. The server resolves the request's workspace
from the token, the `X-Workspace-ID` header, or the `workspace` argument and
rejects cross-workspace access.

## Quickstart

### 1. Install the prebuilt CLI (macOS / Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh | sh
vulnfrog version
```

`scripts/install.sh` downloads the release binary for your OS and architecture
and verifies it against the release `SHA256SUMS` before installing to
`/usr/local/bin` (use `--dir` for a user-local path; run with `sudo` when the
target is root-owned). Checksum verification is strict: a missing or mismatched
digest aborts the install and leaves any existing binary untouched.

| Flag | Use |
| --- | --- |
| `--version v0.11.0` | Install a specific release (default: latest stable) |
| `--dir "$HOME/.local/bin"` | Install somewhere other than `/usr/local/bin` |
| `--dry-run` | Resolve OS/arch and download URLs and print the install plan without downloading or writing |

Release binaries and GHCR images also carry SLSA Build Provenance attestations,
so you can verify what you run:

```bash
gh attestation verify --repo lilfrogdev/vulnfrog ./vulnfrog
```

### 2. Deploy the Vulnfrog Server

**Docker Compose (recommended).** The repository ships a compose file that runs
`ghcr.io/lilfrogdev/vulnfrog:latest` with a persistent data volume:

```bash
curl -fsSLO https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/deploy/docker-compose.yml
# Set VULNFROG_BASE_URL, VULNFROG_SESSION_SECRET, and VULNFROG_COOKIE_SECURE=true behind HTTPS.
docker compose up -d
docker compose exec vulnfrog /vulnfrog server init --email ops@example.com
```

Pin the image by digest in production, terminate TLS at a reverse proxy, and keep
`/data` on a backed-up volume. The image is distroless, runs as non-root, and
contains the single `vulnfrog` operator binary (CLI + server).

**Guided setup.** The CLI can prepare a local, remote, or Docker deployment:

```bash
vulnfrog setup --mode local                  # write server.yaml + bootstrap SQLite
vulnfrog setup --mode remote                 # generate a self-contained remote VPS deploy bundle
vulnfrog setup --mode docker                 # render server.yaml + compose/env for Docker
vulnfrog setup --mode docker --non-interactive
```

`--non-interactive` takes every value from flags or environment variables, so it
works in CI and configuration management.

**Headless bootstrap without guided setup:**

```bash
# 1. Create the database, admin user, default workspace, and first API key.
vulnfrog server init --config /etc/vulnfrog/server.yaml --email ops@example.com

# Alternative: bootstrap the first key into a named workspace (created if missing).
vulnfrog server init --config /etc/vulnfrog/server.yaml \
  --email ops@example.com --workspace production

# 2. Create additional workspaces and mint keys scoped to the right one.
vulnfrog server workspace create --config /etc/vulnfrog/server.yaml \
  --name staging --slug staging
vulnfrog server key create --config /etc/vulnfrog/server.yaml \
  --name ci-read --scopes read

# 3. Run the Vulnfrog Server.
vulnfrog serve --config /etc/vulnfrog/server.yaml
```

`vulnfrog server init` is the only bootstrap step; there is no browser setup
screen. OAuth consent, device approval, and invite pages are served only when an
MCP client, CLI sign-in, or teammate needs them.

### 3. Connect the CLI and AI agents

```bash
export VULNFROG_URL=https://vulnfrog.example.com
vulnfrog login                                  # OAuth 2.1 device flow
vulnfrog doctor                                 # verify connectivity, auth, and versions
vulnfrog mcp-config --write --client claude     # or codex, opencode, antigravity, pi
```

`vulnfrog mcp-config --write` updates the detected client config in place;
without `--write` it prints a ready-to-paste snippet. Point any Streamable HTTP
MCP client at `https://vulnfrog.example.com/mcp`.

Once connected, ask the agent to run the **`onboard_workspace`** MCP prompt. It
walks through server health, workspace selection, host enrollment, tag
conventions, alert channels, and a first fleet triage. The companion prompts
`add_server`, `setup_alerts_and_wakeups`, and `triage_fleet` cover the next steps.

### 4. Enroll remote Linux hosts

`vulnfrog enroll command` prints a one-line, audited install command for a new
host. Pairing is the default, so no secret is copied into shell history:

```bash
vulnfrog enroll command --enable-logs --enable-ebpf --tag env=prod
# ... run the printed command on the host; it shows PAIR-XXXX and waits
vulnfrog enroll approve PAIR-XXXX
vulnfrog hosts --tag env=prod
```

MCP clients can call `get_agent_install_command` for the same command, then
`approve_pairing` once the host displays its code. Repeat `--tag k=v` to attach
as many tags as you need; agent-side tags can be overridden later from the
server with `vulnfrog host tag`.

### 5. Build from source

Requirements: Go 1.26.2+ (no Node.js or frontend toolchain) and optionally
Docker.

```bash
make build         # bin/vulnfrog and bin/vulnfrog-agent (FIPS 140-3 defaults)
make test          # go vet and the Go test suite
make demo          # seeded demo fleet at http://localhost:8080
```

| Target | Result |
| --- | --- |
| `make build` | `bin/vulnfrog` and `bin/vulnfrog-agent` for the current platform, built with `CGO_ENABLED=0 GOFIPS140=v1.0.0` and `FIPSBuild=true` |
| `make build-linux` | `linux/amd64` and `linux/arm64` builds of both binaries plus `bin/SHA256SUMS` covering all four files, with the same unified FIPS 140-3 defaults |
| `make test` | `go vet` and Go tests |
| `make test-cli` | Builds the binaries and runs `scripts/smoke-cli.sh`, an end-to-end two-binary CLI, `serve`/`server`, host tags, zero-secret pairing, PagerDuty/wakeup, declarative reconciliation, OAuth 2.1/MCP, multi-workspace RBAC, fleet CBOM/PQC, governance audit, behavioral agentic detection, and canary trap smoke test |
| `make demo` | Builds both binaries and runs `vulnfrog serve --demo` with demo data |
| `make demo-start` / `make demo-stop` | Start or stop the demo server in the background |
| `make clean` | Removes `bin/` |

The demo seeds security log events and FIM baselines so `vulnfrog logs`,
`vulnfrog fim`, and the HTML report are populated. The demo API key is printed to
the terminal:

```bash
export VULNFROG_URL=http://localhost:8080
export VULNFROG_API_KEY=vfk_...          # printed by make demo

./bin/vulnfrog status
./bin/vulnfrog topology
./bin/vulnfrog triage CVE-2024-6387
./bin/vulnfrog report --out report.html
```

Use `make demo-start` / `make demo-stop` to run the demo in the background.

## CLI

`vulnfrog` is one binary with two roles. As a client it talks to the Vulnfrog
Server over the authenticated REST API; as a server it runs with
`vulnfrog serve` and performs headless administration with
`vulnfrog server ...`. Run
`vulnfrog login <server-url>` once to sign in with the OAuth 2.1 device flow — pass
`--key <api-key>` for headless or CI use — and every client command uses the
saved config at `~/.config/vulnfrog/config.yaml` with `0600` permissions. The
global `--workspace <id-or-name>` flag (or `VULNFROG_WORKSPACE`) selects the
target workspace; `vulnfrog workspace use` changes the saved default.

| Command | What it does |
| --- | --- |
| `vulnfrog serve [--config server.yaml] [--demo]` | Run the Vulnfrog Server (REST, MCP, OAuth 2.1, `/install.sh`, declarative reconciliation) |
| `vulnfrog server init\|key create\|workspace create\|workspace list\|auth approve` | Headless bootstrap and administration against the local database |
| `vulnfrog server version` | Print the server build version |
| `vulnfrog version` | Print version, commit, build date, and `fips=true` for FIPS 140-3 builds |
| `vulnfrog setup [--mode local\|remote\|docker] [--non-interactive] [--alert-severity <s>]` | Guided first-run setup for the server, CLI, or a Docker deployment; `--alert-severity` sets the workspace default for alert channels and wakeups |
| `vulnfrog doctor [--bundle]` | Check connectivity, TLS/PQC, auth, versions, and fleet status; `--bundle` prints a zero-telemetry, secret-redacted diagnostic report to stdout |
| `vulnfrog completion bash\|zsh\|fish` | Print shell completion for the detected shell |
| `vulnfrog login [server-url]` | Sign in with OAuth 2.1 device flow; `--key <key>` saves an API key instead (CI/headless) |
| `vulnfrog logout` | Revoke OAuth tokens and clear saved credentials |
| `vulnfrog join <invite-url>` | Accept a workspace invite, set a password if needed, and join; `--login` continues into device flow |
| `vulnfrog workspace list\|create\|use\|delete` | List workspaces, create one, select the active workspace, or delete one |
| `vulnfrog role list\|create\|update\|delete` | Manage the four system roles and custom roles over granular permissions |
| `vulnfrog member list\|set-role\|remove` | Manage workspace members and their role assignments |
| `vulnfrog invite create\|list\|revoke` | Invite teammates and manage pending invites |
| `vulnfrog status` | Fleet posture summary, severity counts, offline hosts, version drift, and top risks |
| `vulnfrog hosts [--filter all\|public\|internal\|at_risk\|offline\|drift] [--tag k=v]...` | List hosts, optionally only public-exposure, at-risk, offline, agent-version-drifted, or matching every supplied tag |
| `vulnfrog host <id-or-hostname>` | Host detail, latest findings, attack surface, tags, and drift |
| `vulnfrog host move <host> --to <workspace>` | Move a host and its history to another workspace |
| `vulnfrog host tag <host> k=v ...` | Set or override host tags server-side (repeatable) |
| `vulnfrog host untag <host> <key> ...` | Remove one or more server-side tag keys |
| `vulnfrog topology` | Fleet attack-path and exposure topology |
| `vulnfrog paths [--host <id\|hostname>] [--severity <s>] [--tag k=v]... [--limit N]` | Scored Security Context Graph attack paths across the fleet |
| `vulnfrog paths explain <host>` | One host's risk graph, attack paths, and ranked remediation |
| `vulnfrog advisories refresh` | Refresh CISA KEV/EPSS advisories and re-evaluate the fleet now |
| `vulnfrog findings [--tag k=v]...` | List findings with severity, category, status, host, and tag filters |
| `vulnfrog finding <id-prefix>` | Show a single finding and its remediation |
| `vulnfrog suppress <fingerprint> --reason <text> --ttl 1h` | Record accepted risk with an expiry |
| `vulnfrog unsuppress <fingerprint>` | Reopen a suppressed finding |
| `vulnfrog triage <CVE-ID>` or `--package <name> [--version-lt <ver>]` / `--image` / `--service` / `--port` | Per-host CVE / zero-day exploitability verdict |
| `vulnfrog inventory <packages\|containers\|services> [--q <text>]` | Search indexed packages, container images, or active services |
| `vulnfrog compliance [summary\|poam\|oscal] [--tag k=v]...` | NIST 800-53 / FedRAMP ConMon summary, POA&M CSV, or OSCAL JSON export |
| `vulnfrog logs [--limit N]` | Query the archived security log store |
| `vulnfrog fim` | File integrity summary, monitored paths, and recent changes |
| `vulnfrog runtime` | eBPF runtime detection summary and active signatures |
| `vulnfrog crypto [--host <id\|hostname>] [--tag k=v]...` | Fleet cryptographic bill of materials, PQC readiness, legacy TLS, weak certificates, and SSH key-exchange posture |
| `vulnfrog audit [--action <a>] [--actor <who>] [--q <text>] [--since <dur>]` | Query the workspace governance audit trail and delivery history |
| `vulnfrog policy get\|set` | Read or update the workspace triage prompt, canary trap paths, runtime allowlist, fapolicyd policy, thresholds, compliance baseline, and `--alert-severity` default |
| `vulnfrog enroll command [--enable-logs] [--enable-ebpf] [--tag k=v]...` | Print a one-line audited install command for a new host (zero-secret pairing by default) |
| `vulnfrog enroll create [--label <name>] [--ttl 15m]` | Issue a one-time enrollment token (default 15m) and print both env-token and `--pair` install commands |
| `vulnfrog enroll list` | List outstanding enrollment tokens |
| `vulnfrog enroll pending [--status pending\|all] [--json]` | List zero-secret pairing requests waiting for operator approval |
| `vulnfrog enroll approve <PAIR-CODE> [--workspace <ws>]` | Approve a pairing request and register the host |
| `vulnfrog enroll reject <PAIR-CODE>` | Reject a pending pairing request |
| `vulnfrog alert list\|create\|delete\|test\|history` | Manage Discord, Slack, Telegram, email, PagerDuty, and webhook alert channels |
| `vulnfrog wakeup list\|create\|delete\|test\|history` | Manage OpenClaw, Hermes, and generic agent wakeups, including `--repeat-mode cooldown\|once` |
| `vulnfrog mcp-config --client <claude\|codex\|opencode\|antigravity\|pi> [--auth oauth\|api-key] [--write]` | Print a ready-to-paste MCP client config (OAuth 2.1 by default); `--write` updates the detected client config in place |
| `vulnfrog report --out report.html` | Write a self-contained offline HTML executive report with fleet CBOM/PQC readiness, fapolicyd compliance status, and host tags |

Every read command accepts `--json` for scripting and agent use. Exports such as
`compliance poam --out poam.csv` and `compliance oscal --out oscal.json` write to
the path you choose.

The saved config holds either OAuth 2.1 tokens or an API key. `vulnfrog login` with
no key starts the device flow: the CLI prints a verification URL and user code,
and you approve it in a browser or headlessly on the server with
`vulnfrog server auth approve <USER-CODE>`. An explicit `--key`, `--url`, or
`VULNFROG_API_KEY` overrides saved tokens.

Password entry never echoes to the terminal. `vulnfrog server init` prompts for the
admin password when stdin is a TTY (or with `--prompt-password`) and
`vulnfrog join` prompts for the invite password when `--password` is omitted;
both use a no-echo TTY read with a piped-input fallback for automation.

### Operator quality of life

Five commands remove most of the first-hour friction:

- **`vulnfrog setup`** prepares a deployment interactively:
  `--mode local` writes `server.yaml` and bootstraps SQLite, `--mode remote`
  configures the CLI against an existing server, and `--mode docker` renders the
  compose environment and starts the image. `--non-interactive` takes every value
  from flags or environment variables for CI.
- **`vulnfrog doctor`** checks DNS, TLS, API reachability, token scope, workspace
  access, server/agent version skew, and config permissions. `vulnfrog doctor
  --bundle` writes a zero-telemetry diagnostic archive with secrets redacted, so
  it is safe to attach to a support request.
- **`vulnfrog mcp-config --write`** updates the detected MCP client config in
  place instead of printing a snippet.
- **`vulnfrog completion bash|zsh|fish`** prints shell completion.
- **`vulnfrog enroll command`** prints a copy-paste install command with pairing,
  log shipping, eBPF, and baseline tags already set.

The offline HTML report (`vulnfrog report --out report.html`) now includes fleet
CBOM/PQC readiness, fapolicyd compliance status, and host tags alongside the
existing posture, finding, and compliance sections. It remains fully
self-contained: no external scripts, fonts, or telemetry.

### Agent upgrades and version drift

`vulnfrog status` compares every host's reported `agent_version` with the server
version and prints a `Version Drift` line when they differ. Use
`vulnfrog hosts --filter drift` (or `--json`) to list only drifted hosts, then
upgrade them with the agent's opt-in, verified upgrade command:

```bash
sudo vulnfrog-agent upgrade --version latest
sudo vulnfrog-agent upgrade --version v0.11.0 --dry-run   # verify without replacing
sudo vulnfrog-agent upgrade --download-url https://mirror.example/vulnfrog-agent
sudo vulnfrog-agent upgrade --sha256 <64-hex-digest>      # explicit digest / pinned mirror
```

The command downloads `vulnfrog-agent-<os>-<arch>`, verifies the SHA-256 digest
from `SHA256SUMS` (or `--sha256`), confirms the payload is an ELF (Linux) or
Mach-O (macOS) executable, then atomically renames it over the target. A
checksum or magic mismatch leaves the existing binary untouched. `--dry-run`
stops after verification. The agent never upgrades itself on a timer; upgrades
are always an explicit operator action.

**fapolicyd-enforcing hosts.** fapolicyd identifies programs by path and hash, so
a replaced binary is untrusted until the allowlist is refreshed. After initial
install or any `vulnfrog-agent upgrade`, trust the new binary before restarting:

```bash
sudo fapolicyd-cli --file add /usr/local/bin/vulnfrog-agent && sudo fapolicyd-cli --update
```

Without this step the agent may fail to start while fapolicyd remains enforcing;
`vulnfrog status` then shows the host as offline or version-drifted until the
binary is trusted.

## Enroll Linux Hosts

The agent needs host visibility. Its systemd unit runs it as root with a
capability bounding set limited to `CAP_DAC_READ_SEARCH` and `CAP_NET_ADMIN`,
a strict read-only filesystem, and one writable state directory,
`/var/lib/vulnfrog-agent`.

v0.11.0 supports two gold-standard onboarding modes. **Mode A** is the default for
interactive operators: no secret ever crosses the shell. **Mode B** uses a
one-time, 15-minute enrollment token for automation and fleet tooling. Both modes
accept repeatable `--tag k=v` baseline tags, and either can be started from the
generated command:

```bash
vulnfrog enroll command --enable-logs --enable-ebpf --tag env=prod --tag role=web
```

### Zero-secret agent pairing

Mode A: the agent asks the Vulnfrog Server for a short code, an operator approves
it, and the agent receives its host token. Nothing secret is typed, copied, or
left in shell history.

1. **Start pairing on the host.** The agent prints a `PAIR-XXXX` code and waits.

   ```bash
   sudo vulnfrog-agent pair --server https://vulnfrog.example.com \
     --state-file /var/lib/vulnfrog-agent/agent.token --tag env=production
   ```

2. **Approve on the server.** Pairing requests expire after 15 minutes.

   ```bash
   vulnfrog enroll pending                       # human-readable queue
   vulnfrog enroll pending --json               # automation
   vulnfrog enroll approve PAIR-7K4M            # current workspace
   vulnfrog enroll approve PAIR-7K4M --workspace staging
   vulnfrog enroll reject PAIR-7K4M             # refuse an unexpected request
   ```

3. **Pairing completes.** The agent writes a `0600` host token with a `vfa_`
   prefix to the state file and exits 0; start the service as usual. The same
   flow is available through `/install.sh --pair` and the MCP tools
   `list_pending_pairings`, `approve_pairing`, and `reject_pairing`.

### One-time enrollment token (Mode B)

1. **Create an enrollment token** with the CLI or the `create_enrollment_token`
   MCP tool. Tokens are one-time and default to a 15-minute TTL.

   ```bash
   vulnfrog enroll create --label web-1              # 15m default
   vulnfrog enroll create --label web-1 --ttl 1h
   ```

   The command prints both secure paths:

   ```bash
   # preferred: token via environment, never written to agent.yaml
   export VULNFROG_ENROLL_TOKEN=...
   curl -fsSL https://vulnfrog.example.com/install.sh \
     | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh

   # or zero-secret pairing
   curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --pair

   # CI path: read the token from stdin (download first; piping the script steals stdin)
   curl -fsSL https://vulnfrog.example.com/install.sh -o /tmp/install.sh && \
     printf '%s\n' "$TOKEN" | sudo sh /tmp/install.sh --enroll-stdin && rm -f /tmp/install.sh
   ```

2. **Run the installer on the host**, or install manually. `install.sh`
   downloads `vulnfrog-agent-linux-<arch>` plus `SHA256SUMS`, verifies the
   SHA-256 checksum, writes `agent.yaml` with `0600`, installs the hardened unit,
   and enrolls. Useful flags:

   ```bash
   ... | sudo sh -s -- --enable-logs --enable-ebpf \
     --fim-path '/var/www/**/*' --canary-path /etc/vulnfrog/canary-creds.txt \
     --tag role=web --sha256 <hex>
   ```

   `--sha256` or `--checksums-url` pin the expected binary; `--skip-checksum` is
   available but not recommended. Manual install:

   ```bash
   make build-linux   # run on your workstation
   scp bin/vulnfrog-agent-linux-amd64 root@host:/tmp/vulnfrog-agent
   ```

   ```bash
   # on the host
   sudo install -m 0755 /tmp/vulnfrog-agent /usr/local/bin/vulnfrog-agent
   sudo install -d -m 0750 /etc/vulnfrog /var/lib/vulnfrog-agent
   sudo tee /etc/vulnfrog/agent.yaml >/dev/null <<'EOF'
   agent:
     server_url: "https://vulnfrog.example.com"
     tags:
       env: "production"
       role: "web"
   EOF
   sudo chmod 600 /etc/vulnfrog/agent.yaml
   sudo install -m 0644 deploy/systemd/vulnfrog-agent.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo VULNFROG_ENROLL_TOKEN="<ONE_TIME_TOKEN>" vulnfrog-agent enroll \
     --config /etc/vulnfrog/agent.yaml \
     --state-file /var/lib/vulnfrog-agent/agent.token
   sudo systemctl enable --now vulnfrog-agent
   ```

3. **Confirm the host is online** with `vulnfrog hosts`. The agent persists its
   issued token at `/var/lib/vulnfrog-agent/agent.token`, so you can remove the
   one-time `enrollment_token` from the config after the first successful run.
   The unit grants write access only to `/var/lib/vulnfrog-agent`.

Agent configuration is honored equally from `agent.yaml`, environment variables
(`VULNFROG_ENROLL_TOKEN`, `VULNFROG_FIM_PATHS`, `VULNFROG_CANARY_PATHS`,
`VULNFROG_AGENT_TAGS`, `VULNFROG_ENABLE_LOGS`, `VULNFROG_ENABLE_EBPF`), command-line
flags (`--fim-path`, `--canary-path`, `--tag`, `--enable-logs`, `--enable-ebpf`),
and installer flags. Later sources win: file, then environment, then flags.

Runtime detection is opt-in and needs kernel eBPF capabilities. Install
`deploy/systemd/vulnfrog-agent-ebpf.conf` as a unit drop-in to add
`CAP_BPF CAP_PERFMON` to that host (it also sets `VULNFROG_ENABLE_EBPF=true`).
The default unit is unchanged.

### Inspect a host before enrolling

`scan` collects locally and prints the snapshot as JSON. It is useful for
checking exactly what the server will receive:

```bash
sudo ./bin/vulnfrog-agent scan --json
sudo ./bin/vulnfrog-agent version
```

## Host asset tags

Tags are AWS-style `key=value` asset metadata that follow a host through findings,
compliance, crypto, and reports. They come from two layers:

| Layer | Set from | Behavior |
| --- | --- | --- |
| Agent baseline | `--tag k=v` on `pair`, `enroll`, `scan`, or `run`; `tags:` in `agent.yaml`; `VULNFROG_AGENT_TAGS=env=prod,role=web`; `/install.sh --tag k=v` | Reported with every snapshot; stale agent keys are pruned without overwriting server overrides |
| Server override | `vulnfrog host tag <host> k=v ...`; `vulnfrog host untag <host> <key> ...`; REST `GET/PUT/PATCH/DELETE /api/v1/hosts/{id}/tags`; MCP `set_host_tags` | Wins over the agent value for the same key; removing a tag deletes the key (if the agent still reports it, the baseline reappears on the next snapshot) |

Keys are 1–64 bytes from `A-Z a-z 0-9 . _ : / + -`; values are up to 128
characters of valid UTF-8 without control characters; and a host may carry at
most 32 tags. Every server-side change is validated with the same rules as agent
ingest and written to the governance audit log (`host.tags.update`) with the
actor, transport, host, and outcome. Tags survive `vulnfrog host move` and are
deleted with the host.

> **Upgrading from v0.10.1:** v0.10.2 removes the old `hub` naming cleanly —
> rename top-level `hub:` → `server:` in `server.yaml`, `hub_url` → `server_url`
> in `agent.yaml` and `~/.config/vulnfrog/config.yaml`, `VULNFROG_HUB_URL` →
> `VULNFROG_URL` (CLI) / `VULNFROG_SERVER_URL` (agent), and `--hub` → `--server`.

Filter any fleet view with repeatable tags. Multiple tags are ANDed; a bare `key`
matches any host that has the key:

```bash
vulnfrog hosts --tag env=prod --tag team=platform
vulnfrog findings --tag env=prod --tag tier=web --severity high
vulnfrog compliance summary --tag env=prod
vulnfrog crypto --tag env=prod
```

The equivalent REST filters are `?tag=env=prod&tag=team=platform`. MCP exposes the
same capability through `list_hosts`, `list_findings`, `get_fleet_overview`,
`get_compliance_summary`, `get_crypto_posture`, and the `set_host_tags` tool.

## Connect AI agents via MCP

Point any Streamable HTTP MCP client at your Vulnfrog Server:

```text
https://vulnfrog.example.com/mcp
```

**OAuth 2.1 is the default.** The first unauthenticated request returns `401`
with `WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource"`.
The client then follows RFC 9728 protected-resource and RFC 8414
authorization-server discovery, registers itself with RFC 7591 dynamic client
registration, and runs an authorization-code flow with PKCE `S256`. The server
issues a 1-hour access token and a rotating 30-day refresh token. Consent,
device-approval, and invite pages are pure-Go, zero-JS HTML.

Approve in the browser, or approve a device code headlessly over SSH:

```bash
vulnfrog server auth approve <USER-CODE> --email ops@example.com
```

**API keys still work** for CI, scripts, and clients without OAuth support. Mint
one with `vulnfrog server init` or `vulnfrog server key create` and pass it as a Bearer
token. Keys accept legacy scopes (`read`, `write`, `admin`) or granular
permissions such as `hosts:read` and `findings:suppress`; `write` includes read
access. Host agent tokens are not valid for MCP; use a user key or OAuth token.

Generate a ready-to-paste config, or let the CLI update the client config in
place with `--write` (it detects the platform's config path, backs up the file,
and preserves unrelated entries):

```bash
vulnfrog mcp-config --client claude         # print OAuth 2.1 config (default)
vulnfrog mcp-config --write --client claude # update the Claude config in place
vulnfrog mcp-config --write --client codex
vulnfrog mcp-config --client opencode
vulnfrog mcp-config --client antigravity
vulnfrog mcp-config --client pi
vulnfrog mcp-config --client codex --auth api-key
```

OAuth 2.1 client configs need only the URL — no key and no headers. The client
discovers the server's authorization server on first connect.

Claude Code:

```bash
claude mcp add --transport http vulnfrog https://vulnfrog.example.com/mcp
```

```toml
# Codex: ~/.codex/config.toml
[mcp_servers.vulnfrog]
url = "https://vulnfrog.example.com/mcp"
```

Antigravity (`~/.gemini/config/mcp_config.json` or `.agents/mcp_config.json`):

```json
{
  "mcpServers": {
    "vulnfrog": { "serverUrl": "https://vulnfrog.example.com/mcp" }
  }
}
```

OpenCode (`opencode.json`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "vulnfrog": {
      "type": "remote",
      "url": "https://vulnfrog.example.com/mcp",
      "enabled": true
    }
  }
}
```

Pi:

```json
{
  "mcpServers": {
    "vulnfrog": { "url": "https://vulnfrog.example.com/mcp" }
  }
}
```

For API-key mode, add `Authorization: Bearer <API_KEY>` (Claude Code `--header`,
OpenCode/Antigravity/Pi `headers`, Codex `bearer_token_env_var`). For example:

```toml
# Codex: ~/.codex/config.toml
[mcp_servers.vulnfrog]
url = "https://vulnfrog.example.com/mcp"
bearer_token_env_var = "VULNFROG_API_KEY"
```

The server exposes 37 tools:

`list_hosts`, `get_host_detail`, `get_fleet_overview`, `get_attack_surface`,
`get_attack_paths`, `explain_host_risk`,
`search_inventory`, `assess_cve`, `list_findings`, `get_host_drift`,
`get_compliance_summary`, `get_crypto_posture`, `export_poam`,
`query_security_logs`, `query_audit_log`, `get_fim_status`,
`get_runtime_summary`, `query_runtime_events`, `get_agent_install_command`,
`create_enrollment_token`, `set_host_tags`, `suppress_finding`,
`unsuppress_finding`, `list_alert_channels`, `upsert_alert_channel`,
`get_policy`, `update_policy`, `list_pending_pairings`, `approve_pairing`,
`reject_pairing`, `list_wakeups`, `upsert_wakeup`, `delete_wakeup`,
`test_wakeup`, `list_workspaces`, `list_roles`, `list_members`.

`get_agent_install_command` returns a ready-to-run enrollment/pairing command with
the tags and collectors you ask for. `set_host_tags` sets or removes server-side
tag overrides. `get_fleet_overview` is a single ranked fleet summary — posture,
severity counts, drift, and tag groups — for the first call in a triage session.
`get_attack_paths` returns the same scored Security Context Graph chains as
`vulnfrog paths`, and `explain_host_risk` returns one host's full risk graph and
ranked remediation.

`list_hosts`, `list_findings`, `get_fleet_overview`, and `get_crypto_posture`
accept a `tags` filter. Tags are ANDed; a key-only entry matches presence:

```json
{"name": "list_findings", "arguments": {"tags": {"env": "prod", "team": "platform"}, "severity": "high"}}
```

### MCP prompts

`prompts/list` and `prompts/get` expose four onboarding and operating workflows,
so an agent can start from a named task instead of a blank tool list:

| Prompt | What it does | Arguments |
| --- | --- | --- |
| `onboard_workspace` | Six-question onboarding interview modeling Operator Workstation → Server Host → Remote Linux Hosts (baseline, `fapolicyd_policy`, eBPF/logs/canaries, tags, alerts/wakeups, enrollment) | `workspace?` |
| `add_server` | Guided remote Linux host enrollment with tailored `/install.sh` flags, `--tag` pairs, and `PAIR-XXXX` approval | `hostname?`, `tags?`, `enable_ebpf?`, `enable_logs?` |
| `setup_alerts_and_wakeups` | Configure human alert channels and external AI agent wakeups (`repeat_mode: "once"`, `include_mcp_token`) and test delivery | `workspace?` |
| `triage_fleet` | Prioritized fleet triage across posture, findings, attack surface, CVEs, compliance, crypto, and runtime telemetry | `tags?`, `cve_id?` |

Each prompt accepts optional string arguments and returns an advisory plan that
calls the tools above through normal RBAC checks.

Every tool except `list_workspaces` accepts an optional `workspace` argument.
Multi-workspace OAuth tokens can use it to target another workspace; API keys and
workspace-pinned OAuth tokens are rejected outside their bound workspace.

The tools enforce granular permissions: for example `hosts:read` for fleet and
inventory reads, `findings:read` for triage, `findings:suppress` for suppressions,
`hosts:enroll` for enrollment, pairing approval, install commands, and server-side
tag changes, `compliance:read` / `compliance:export` / `compliance:policy` for
compliance and policy, plus `logs:read`, `fim:read`, `runtime:read`, `alerts:read`
(alert channels and wakeup listing), `alerts:write` (alert/wakeup mutations and
tests), and `members:read`. Legacy scopes expand to the same catalog (`read` → all
read permissions, `write` → read plus write, `admin` → all permissions).

Security log, runtime detection, and file integrity endpoints over the same
authenticated REST API:

| Endpoint | Method | Use |
| --- | --- | --- |
| `/api/v1/agent/logs` | `POST` | Agent → server log batch ingestion (agent token) |
| `/api/v1/agent/runtime` | `POST` | Agent → server runtime event batch ingestion (agent token) |
| `/api/v1/logs` | `GET` | Query archived events by `host_id`, `source`, `category`, `severity`, `q`, `since`, and `limit` |
| `/api/v1/fim` | `GET` | File integrity summary, per-host rollup, monitored paths, and recent changes |
| `/api/v1/runtime/summary` | `GET` | Per-host runtime event counts and matched signatures, with an optional `host_id` filter |
| `/api/v1/runtime/events` | `GET` | Query archived runtime events by `host_id`, `kind`, `severity`, `rule_id`, `q`, `since`, and `limit` |
| `/api/v1/crypto` | `GET` | Fleet cryptographic bill of materials and PQC readiness, scoped by optional `host` |
| `/api/v1/attack-paths` | `GET` | Fleet Security Context Graph attack paths, filtered by host, tags, and severity |
| `/api/v1/hosts/{id}/risk-graph` | `GET` | Per-host risk graph, attack paths, and ranked remediation |
| `/api/v1/advisories/refresh` | `POST` | Refresh KEV/EPSS advisories and re-evaluate the fleet on demand |
| `/api/v1/audit` | `GET` | Query the governance audit trail by `action`, `actor`, `q`, `since`, and `limit` |

Alerting, wakeups, and pairing over the same authenticated REST API:

| Endpoint | Method | Use |
| --- | --- | --- |
| `/api/v1/alert-channels` | `GET`, `POST` | List or upsert Discord, Slack, Telegram, email, PagerDuty, and webhook channels |
| `/api/v1/alert-channels/{id}/test` | `POST` | Send a test notification |
| `/api/v1/alert-events` | `GET` | Alert delivery history |
| `/api/v1/wakeups` | `GET`, `POST` | List or upsert OpenClaw, Hermes, and agent-webhook wakeups |
| `/api/v1/wakeups/{id}` | `PUT`, `DELETE` | Update or delete a wakeup |
| `/api/v1/wakeups/{id}/test` | `POST` | Send a test wakeup (mints a read-only MCP token when configured) |
| `/api/v1/wakeups/events` | `GET` | Wakeup delivery history (`sent`, `cooldown_skipped`, `rate_limited`, `failed`) |
| `/api/v1/pairings` | `GET` | List pending/approved/rejected/consumed pairing requests |
| `/api/v1/pairings/{code}/approve` | `POST` | Approve a zero-secret pairing request |
| `/api/v1/pairings/{code}/reject` | `POST` | Reject a pairing request |
| `/api/v1/hosts/{id}/tags` | `GET`, `PUT`, `PATCH`, `DELETE` | Read, replace, merge, or delete server-side host tag overrides |

Discovery and health:

```bash
curl -fsS https://vulnfrog.example.com/                 # {"name":"vulnfrog-server","mode":"headless",...}
curl -fsS https://vulnfrog.example.com/api/v1/health    # {"status":"ok","mode":"headless","fips_build":true,...}
curl -fsS https://vulnfrog.example.com/.well-known/oauth-protected-resource
curl -fsS https://vulnfrog.example.com/.well-known/oauth-authorization-server
```

Copy [`SKILL.md`](SKILL.md) into your agent's skills directory to give it the
triage workflow, attack-path checks, suppression policy, and lockout-safe
remediation rules. The skill deliberately teaches agents to plan SSH and
firewall changes without cutting the connection they are using.

## OIDC SSO (v0.10.3)

Vulnfrog Server ships native OpenID Connect single sign-on for the terminal CLI
and MCP OAuth. It is **pure Go and stdlib-only** — `crypto/rsa`, `crypto/ecdsa`,
`crypto/ed25519`, `crypto/sha256`/`sha512`, `crypto/aes` + `crypto/cipher`, and
the shared `internal/netutil` egress policy — with **zero new `go.mod`
dependencies**, and it is FIPS 140-3 compatible. There is no SAML, no bundled
identity provider, and no external auth service. Any standards-compliant OpenID
Provider works.

**Endpoints.** Register `<base_url>/auth/oidc/callback` as the redirect URI.
Sign-in starts at `<base_url>/auth/oidc/login` with authorization code + PKCE
`S256` and a per-attempt `state` and `nonce`. Both routes are live only while
`oidc.enabled: true`.

**No extra CLI flags.** When SSO is enabled, the device page opened by
`vulnfrog login` (RFC 8628 device flow on `/oauth/device`) and the MCP OAuth
consent page (`/oauth/authorize`) automatically render a
**Continue with \<DisplayName\>** button alongside password login. Operators keep
headless approval with `vulnfrog server auth approve <USER-CODE>`, and existing
API keys are unchanged.
`vulnfrog doctor` reports whether SSO is enabled and the configured button
label, and the CLI, REST, and MCP surfaces all use the same session and token
model.

### Configure `server.yaml`

```yaml
server:
  oidc:
    enabled: true
    display_name: "Acme SSO"              # label on the login button
    issuer_url: "https://acme.okta.com"   # discovery via /.well-known/openid-configuration
    client_id: "0oa..."
    client_secret: "${VULNFROG_OIDC_CLIENT_SECRET}"
    scopes: ["openid", "email", "profile", "groups"]
    allowed_domains: ["acme.com"]         # empty allows any verified email domain
    email_verified_required: true
    group_claim: "groups"
    group_role_map:                       # IdP group -> Vulnfrog role
      vulnfrog-admins: "admin"
      vulnfrog-ops: "operator"
      vulnfrog-auditors: "viewer"
    default_role: ""                      # fallback role; empty = fail closed
    auto_provision: true                  # create the user on first login
    disable_password_login: false         # true makes SSO the only interactive login
    # allow_insecure_http: false          # loopback development only
```

Every key has an environment override. Lists are comma-separated; `group_role_map`
accepts `group=role` pairs.

| Variable | Purpose |
| --- | --- |
| `VULNFROG_OIDC_ENABLED` | Master switch (`true`/`false`). |
| `VULNFROG_OIDC_DISPLAY_NAME` | Button label; defaults to `SSO`. |
| `VULNFROG_OIDC_ISSUER_URL` | Provider issuer; discovery is `<issuer>/.well-known/openid-configuration`. |
| `VULNFROG_OIDC_CLIENT_ID` | OIDC client ID. |
| `VULNFROG_OIDC_CLIENT_SECRET` | Client secret for confidential clients (may be empty for public PKCE clients). |
| `VULNFROG_OIDC_SCOPES` | Requested scopes, default `openid,email,profile`. |
| `VULNFROG_OIDC_ALLOWED_DOMAINS` | Verified email domains to accept, e.g. `acme.com,subsidiary.com`. |
| `VULNFROG_OIDC_EMAIL_VERIFIED_REQUIRED` | Require `email_verified: true` (default `true`). |
| `VULNFROG_OIDC_GROUP_CLAIM` | Claim carrying group membership (supports nested claims such as `realm_access.roles`). |
| `VULNFROG_OIDC_GROUP_ROLE_MAP` | `group=role` pairs, e.g. `vulnfrog-admins=admin,vulnfrog-ops=operator`. |
| `VULNFROG_OIDC_DEFAULT_ROLE` | Fallback role when no group matches; empty denies access. |
| `VULNFROG_OIDC_AUTO_PROVISION` | Create users on first successful login (default `true`). |
| `VULNFROG_OIDC_DISABLE_PASSWORD_LOGIN` | Disable interactive password login while keeping API keys and local CLI bootstrap. |
| `VULNFROG_OIDC_ALLOW_INSECURE_HTTP` | Permit non-loopback plaintext HTTP for local development only; never in production. |

### Provider setup

- **Okta.** Create an OIDC **Web Application** integration, set the sign-in
  redirect URI to `<base_url>/auth/oidc/callback`, and assign the groups that
  should map to roles. Add a `groups` claim to the ID token (or request the
  `groups` scope) so `group_claim: "groups"` resolves. Use your Okta org URL,
  `https://<org>.okta.com`, as `issuer_url`; for a custom authorization server,
  use its issuer URL instead.
- **Microsoft Entra ID.** In **App registrations**, add a **Web** platform with
  redirect URI `<base_url>/auth/oidc/callback`, create a client secret, and set
  `issuer_url` to `https://login.microsoftonline.com/<tenant-id>/v2.0`. Under
  **Token configuration**, add a `groups` claim for the security groups you map.
  Restrict `allowed_domains` to your tenant's verified domains.
- **Google Workspace.** Create an **OAuth client ID** of type **Web
  application**, add `<base_url>/auth/oidc/callback` as an authorized redirect
  URI, and use `https://accounts.google.com` as `issuer_url`. Google does not
  emit group membership in the ID token by default, so use `allowed_domains` for
  workspace restriction and `default_role` (or a separate groups source) for
  roles.
- **Keycloak / Authentik.** Create a confidential client with client
  authentication enabled and the same redirect URI, then add a group-membership
  mapper that emits a `groups` claim. Keycloak issuers look like
  `https://<host>/realms/<realm>`; Authentik issuers look like
  `https://<host>/application/o/<slug>/`.

### Access policy semantics

- **`email_verified_required`** defaults to `true`. The ID token's
  `email_verified` must be a JSON boolean `true`; a string, a missing claim, or
  `false` is rejected before any user is created or linked.
- **`allowed_domains`** is an exact, case-insensitive match against the verified
  email domain. An empty list accepts any domain the provider vouches for; set it
  whenever the provider can issue identities outside your organization.
- **`group_role_map`** grants the highest matching privilege: `admin` >
  `operator` > `viewer`. `operator` maps to the built-in workspace `member` role,
  and `member` is accepted as an alias. A user matching several groups gets the
  strongest one, never a union of permissions.
- **`default_role`** applies only when no mapped group matches. Leaving it empty
  is fail-closed: the login is denied rather than silently granted `viewer`.
- **`auto_provision`** creates the user on the first successful login (JIT) and
  links subsequent logins by the immutable `(oidc_issuer, oidc_subject)` pair,
  not by email. An email rename or a second IdP therefore cannot take over an
  existing account.
- **`disable_password_login`** makes SSO the only interactive login and returns
  HTTP `403` on password endpoints. API keys continue to work, and local
  bootstrap (`vulnfrog server init`, `vulnfrog server auth approve`) still works
  over SSH so an operator cannot lock the deployment out.
- **Audit.** Every attempt appends a secret-free `auth.sso.login` or
  `auth.sso.denied` event to the external log store: action, actor, transport,
  issuer/subject, mapped role, and outcome — never tokens, authorization codes,
  assertions, or client secrets. Query them with
  `vulnfrog audit --action auth.sso.login` or
  `vulnfrog audit --action auth.sso.denied`; there are no SQLite auth tables.

## What the agent collects

| Area | Examples |
| --- | --- |
| Host | Hostname, distro, kernel, architecture, uptime, IPs, agent version, baseline tags (`env=prod`, `role=web`) |
| Ports | Protocol, bind address, port, PID, process, user, container mapping, public exposure |
| Firewall | UFW, nftables, or iptables backend; active state; default policies; rules |
| SSH | Port, root login, password/public-key auth, empty passwords, max auth tries, allowed users |
| Docker | Containers, root/privileged flags, Docker socket mounts, host network/PID/IPC, published ports |
| Packages | Installed packages and OSV CVE matches when `enable_osv` is on |
| File integrity | SHA-256, size, mode, UID/GID, and mtime for critical paths (`/etc/passwd`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/ld.so.preload`, PAM, auditd, sysctl, and root `authorized_keys`) plus any `fim_paths` you add. Digests and metadata only — file contents are never captured in the snapshot or sent to the server. |
| Security logs | With log shipping enabled: SSH and sudo auth events, auditd records, firewall blocks, and journald fallback, bounded per collection by byte and event limits. Contents are stored in the external log store, not SQLite. |
| Runtime detection | With the eBPF sensor enabled: process execution, network connections, and container activity matched against threat signatures (reverse shells, container escapes, fileless `memfd` execution, credential access, crypto miners, suspicious daemon outbound connections, and unexpected privilege escalation), plus behavioral ARTEX recon burst, exploitation loop, offensive tooling, five-minute kill-chain correlation, and canary trap file access. Events carry MITRE ATT&CK technique and NIST 800-53 `SI-4` mappings and are stored in the external log store under `source: "ebpf"`, never in SQLite. |
| Compliance | FIPS 140-3 kernel mode and crypto policy, weak SSH ciphers/MACs/kex, auditd status and rules, kernel sysctls and ASLR, AppArmor/SELinux mode, fapolicyd mode and integrity, extra UID 0 and empty-password counts (never `/etc/shadow` hashes), time sync, and automatic security updates |
| TLS | Local certificate paths and remote endpoints, issuer, SANs, expiry, self-signed status |
| Health | Per-collector status and errors, so missing data is visible instead of silent |

Each snapshot is fingerprinted into findings with severity, category, evidence,
remediation guidance, and correlated attack-path stages. New snapshots are diffed against the
previous one to produce drift events.

## Security logs & file integrity

**Log shipping is opt-in.** The agent does not tail logs unless you enable it
with `--enable-logs` on `vulnfrog-agent run`, `VULNFROG_ENABLE_LOGS=true`, or
`logs_enabled: true` in `agent.yaml`. When enabled it keeps an inode-aware
cursor per file (and a journald cursor), resumes after rotation or truncation,
and caps each collection by a byte budget (512 KiB) and event count (200) so a
log burst cannot stall a snapshot.

**Raw events never live in SQLite.** The server appends shipped events to the
pluggable `log_store`:

| Driver | Storage | Notes |
| --- | --- | --- |
| `parquet` (default) | Local partitioned Parquet files under `<db_dir>/logs` | Partitions by workspace and day; pure-Go reader/writer; 30-day retention by default |
| `s3_parquet` | S3-compatible object storage | Partitioned Parquet uploaded with a pure-Go SigV4 signer; works with AWS S3, MinIO, and other S3 APIs |
| `clickhouse` | ClickHouse over HTTP | For teams that already run ClickHouse |

SQLite keeps posture metadata only: hosts, host tags, snapshots, findings, drift,
policy, and FIM baselines — never raw log, runtime, or audit events. Query archived
events with `vulnfrog logs`, over REST at `/api/v1/logs`, or through the
`query_security_logs` MCP tool; query governance actions with `vulnfrog audit`,
`/api/v1/audit`, or `query_audit_log`.

**FIM is hash-only.** The agent records SHA-256 plus size, mode, UID/GID, and
modified time for each monitored path. File contents are never captured in the
snapshot or transmitted to the server. Files larger than 4 MiB are skipped rather
than hashed. `/etc/ld.so.preload` is flagged whenever it exists, because it is a
common rootkit and credential-interception technique. Changes produce drift
events, findings, and `fim_change` security log events. Inspect current state
with `vulnfrog fim` or the `get_fim_status` MCP tool.

## Cryptographic posture & post-quantum readiness

Vulnfrog builds a fleet cryptographic bill of materials (CBOM) from every
endpoint's TLS probe and SSH compliance facts. `vulnfrog crypto`,
`GET /api/v1/crypto`, and `get_crypto_posture` return the PQC readiness
percentage, TLS endpoint and PQC-enabled counts, legacy TLS and weak certificate
counts, SSH PQC host coverage, TLS version counts, per-host summaries, and
per-endpoint detail (target, TLS version, cipher suite, key exchange, public-key
algorithm and size, signature algorithm, expiry).

Findings call out `tls-legacy-protocol` (`high`, `SC-8`/`SC-13`), `tls-weak-key`
(`high`, `SC-12`/`SC-13`), and `crypto-no-pqc-kex` (`info`, raised to `low` under
`fedramp_high`, `SC-13`/`SC-8`). The server and agent prefer hybrid ML-KEM key
exchange — `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`, with
the NIST P-curves retained in FIPS 140-3 mode — and report OpenSSH
`mlkem768x25519-sha256` / `sntrup761x25519-sha512` support as PQC-ready.

## Application allowlisting (fapolicyd)

fapolicyd application allowlisting supports NIST SP 800-53 `CM-7(5)`. The agent
collects two read-only fields on `CompliancePosture` — `fapolicyd_mode`
(`absent`, `disabled`, `permissive`, `enforcing`) and `fapolicyd_integrity`
(`none`, `size`, `sha256`) — and the workspace `fapolicyd_policy` decides whether
they produce findings:

| `fapolicyd_policy` | Behavior |
| --- | --- |
| `off` | Telemetry only; no fapolicyd findings. |
| `auto` (default) | Flags `compliance-fapolicyd-permissive` (`MEDIUM`) on any Linux host (regardless of baseline) when mode is `permissive`, or `enforcing` with `integrity` set to `none`. Flags `compliance-fapolicyd-inactive` (`MEDIUM` under `fedramp_moderate`, `HIGH` under `fedramp_high`) when fapolicyd is absent or disabled on RHEL-family hosts (`RHEL`, `Rocky`, `AlmaLinux`, `CentOS`, `Oracle Linux`) and `compliance_baseline` is `fedramp_moderate` or `fedramp_high`. `compliance-fapolicyd-inactive` stays silent on the `standard` baseline and on Ubuntu/Debian hosts without fapolicyd. |
| `required` | Flags `compliance-fapolicyd-inactive` (`HIGH` under `fedramp_high`, `MEDIUM` otherwise) when absent or disabled, and `compliance-fapolicyd-permissive` (`MEDIUM`) when permissive or enforcing with `integrity=none`, on every Linux host. |

Set it from any surface: `vulnfrog policy get`,
`vulnfrog policy set --fapolicyd-policy off|auto|required`,
`GET/PUT /api/v1/policy` (`fapolicyd_policy`), the `get_policy` /
`update_policy` MCP tools, or
`server.declarative.workspaces[].policy.fapolicyd_policy` in `server.yaml`.

On hosts that enforce fapolicyd, trust the agent binary after install or
`vulnfrog-agent upgrade` so the new build is allowed to run:

```bash
sudo fapolicyd-cli --file add /usr/local/bin/vulnfrog-agent && sudo fapolicyd-cli --update
```

## Governance audit log

Every write through the REST API, MCP server, or declarative reconciliation
appends a structured audit event to the external log store — there are **zero
raw audit tables in SQLite**. Events carry `source: "audit"`, the action
(`category`), actor, message, and structured `fields` (`actor_type`, `actor_id`,
`transport`, `resource_type`, `resource_id`, `outcome`). The `transport` is
`rest`, `mcp`, `oidc`, or `declarative`, so you can separate human, agent, SSO,
and configuration-driven changes.

```bash
vulnfrog audit --action policy.update --limit 50 --json
vulnfrog audit --actor ops@example.com --since 24h
```

Query the same trail over REST at `/api/v1/audit` or through the
`query_audit_log` MCP tool. Audit events flow through the same Parquet, S3, or
ClickHouse store as security logs and runtime telemetry, so retention, backup,
and air-gap handling are identical.

## Runtime detection (eBPF)

**Runtime detection is opt-in.** The agent ships a pure-Go Linux CO-RE eBPF
sensor built on `cilium/ebpf`. It needs no CGo, no clang/llvm toolchain, and no
per-host compilation: programs load from embedded CO-RE bytecode against the
host's BTF. On startup the sensor runs a BTF and capability preflight; if eBPF or
BTF is unavailable it logs the reason and the rest of the agent keeps reporting.
Process and network collection is unaffected.

When enabled, the sensor observes process execution, outbound connections, and
container activity and matches threat signatures, including reverse shells,
container escapes, fileless `memfd` execution, credential access, crypto miners,
suspicious daemon outbound connections, and unexpected privilege escalation.
Matches are mapped to MITRE ATT&CK techniques and NIST 800-53 `SI-4`, and
reported as findings and archived events. Raw runtime events are written to the
external `log_store` under `source: "ebpf"` and are **never** stored in SQLite.
Summarize them with `vulnfrog runtime` or the `get_runtime_summary` MCP tool.

**Behavioral agentic-attack detection.** Beyond single-signature matching, a
stateful per-host engine correlates short activity windows:

- `runtime-agentic-recon-burst` (`high`, `T1082`): one UID runs six or more
  distinct host-discovery probes (`whoami`, `id`, `uname`, `ps`, `env`, `ss`,
  and similar) within 30 seconds.
- `runtime-agentic-exploit-loop` (`high`, `T1059`): one UID repeatedly launches
  download, interpreter, or shell tooling in a 30-second window.
- `runtime-offensive-tooling` (`critical`, `T1588.002`): execution of known
  offensive or post-exploitation binaries.
- `runtime-agentic-attack-chain` (`critical`, `T1059`): two or more kill-chain
  stages — auth burst, recon, exploit loop, offensive tooling, credential access,
  canary access, outbound C2, reverse shell, container escape, or privilege
  escalation — observed on the same host within a rolling five-minute window.

**eBPF canary file traps.** Set workspace `policy.canary_paths` (or agent
`canary_paths`, `--canary-path`, or `VULNFROG_CANARY_PATHS`) to decoy credential
files or honeypot directories that normal workloads never touch. Any `file_open`
against a canary path raises `runtime-canary-access` (`critical`, `T1083`) and
also counts as a kill-chain stage. Canary paths match exactly or by directory
prefix and never match `/`.

The default `deploy/systemd/vulnfrog-agent.service` stays hardened with
`CAP_DAC_READ_SEARCH CAP_NET_ADMIN`. Enable runtime detection with the optional
drop-in instead, which adds only `CAP_BPF` and `CAP_PERFMON`:

```bash
sudo install -d -m 0755 /etc/systemd/system/vulnfrog-agent.service.d
sudo install -m 0644 deploy/systemd/vulnfrog-agent-ebpf.conf \
  /etc/systemd/system/vulnfrog-agent.service.d/ebpf.conf
sudo systemctl daemon-reload && sudo systemctl restart vulnfrog-agent
```

The drop-in is required to grant `CAP_BPF` and `CAP_PERFMON` and already sets
`VULNFROG_ENABLE_EBPF=true`. Separately, the agent switch (`ebpf_enabled: true`,
`--enable-ebpf`, or `VULNFROG_ENABLE_EBPF=true`) turns the sensor on and
`runtime_interval` / `--runtime-interval` (default `30s`) sets the collection
cadence.

Detection is tunable per workspace. The detector trusts known system helpers,
including the `(systemd)` PAM session workers Ubuntu 24.04 uses to read
`/etc/shadow`, and only from trusted system binary paths. Workspace
`policy.runtime_allowlist` holds substring entries matched against the process
command, executable, arguments, file path, and destination `IP:port`; matching
events are archived as info-level telemetry instead of becoming detections.
Manage the list with `PUT /api/v1/policy` or the `update_policy` MCP tool
(`runtime_allowlist` replaces the list wholesale). Keep entries narrow, such as
one agent binary or one monitoring process, rather than broad paths.

## Alerts: PagerDuty & agent wakeups

Vulnfrog alerts humans through Discord, Slack, Telegram, email, PagerDuty, and
generic webhooks — and wakes external AI agents through OpenClaw, Hermes, or a
generic agent webhook. The server **never stores an LLM key**: it sends a structured
brief to a gateway you already control.

### PagerDuty Events API v2

PagerDuty is a native channel type. The server POSTs Events API v2 payloads to
`https://events.pagerduty.com/v2/enqueue` by default, with `event_action:
"trigger"`, the finding fingerprint as `dedup_key`, and host, rule, controls,
remediation, and toxic-factor context in `payload.custom_details`. Point
`--endpoint` at a relay/proxy when required.

```bash
vulnfrog alert create --name pagerduty-primary --type pagerduty \
  --routing-key "$PAGERDUTY_ROUTING_KEY" --min-severity high
vulnfrog alert list                 # secrets masked in output
vulnfrog alert test <channel-id>    # sends a real test event
vulnfrog alert history              # delivery status and errors
vulnfrog alert delete <channel-id>
```

The same channels are available over MCP (`list_alert_channels`,
`upsert_alert_channel`) and REST (`/api/v1/alert-channels`). Secrets such as
`routing_key`, bot tokens, webhook URLs, and SMTP passwords are masked on every
read and preserved when you re-submit the masked value.

### External agent wakeups

A wakeup delivers a finding to an external agent gateway with a ready-to-use
incident brief. Types: `openclaw`, `hermes`, and `agent_webhook`.

- **Cooldown** (`--cooldown`, minutes) deduplicates repeat wakeups for the same
  finding fingerprint.
- **Repeat policy** (`--repeat-mode cooldown|once`). `cooldown` (the default)
  re-sends after the cooldown window. `once` sends the first time a finding is
  seen and then records `once_skipped` for every duplicate open finding, without
  re-sending or consuming hourly quota.
- **Hourly storm budget** (`--max-per-hour`) caps total deliveries per wakeup so
  a scan burst cannot flood the agent.
- **Prompt inheritance.** If a wakeup omits `config.prompt_template`, it inherits
  the workspace `policy.default_triage_prompt`, so one policy change steers every
  external agent. The hierarchy is wakeup `prompt_template` → workspace
  `default_triage_prompt` → built-in incident brief.
- **15-minute read-only MCP token** (`--include-mcp-token`) mints a `vfo_` OAuth
  token pinned to the finding's workspace with read-only permissions. The woken
  agent can immediately call `list_hosts`, `get_host_detail`, `list_findings`,
  and the other read tools, but cannot suppress findings, change policy, or cross
  into another workspace. Tokens expire in 15 minutes.
- **No LLM keys in the server.** OpenClaw receives `message`, `agentId`,
  `wakeMode`, and `deliver`; Hermes and generic webhooks receive the structured
  incident payload with `mcp.url`, `mcp.token`, and `mcp.token_expires_at`.

```bash
# OpenClaw: /hooks/agent, bearer token, agent "soc", read-only MCP token
vulnfrog wakeup create --name soc-openclaw --type openclaw \
  --target-url https://openclaw.example.com --token "$OPENCLAW_HOOK_TOKEN" \
  --agent-id soc --include-mcp-token --cooldown 30 --max-per-hour 10 \
  --min-severity high --events runtime_detection,attack_path,kev_cve

# Hermes: HMAC-SHA256 X-Hub-Signature-256 + X-Vulnfrog-Signature
vulnfrog wakeup create --name hermes-responder --type hermes \
  --target-url https://hermes.example.com/hook --secret "$HERMES_WEBHOOK_SECRET" \
  --include-mcp-token --cooldown 15 --max-per-hour 6 --min-severity critical

vulnfrog wakeup list
vulnfrog wakeup test <wakeup-id>
vulnfrog wakeup history        # sent, cooldown_skipped, once_skipped, rate_limited, failed
vulnfrog wakeup delete <wakeup-id>
```

Trigger events: `runtime_detection`, `attack_path`, `fim_change`, `kev_cve`,
and `finding_opened` (the default set). A custom `--prompt-template` can use
`{{title}}`, `{{severity}}`, `{{host}}`, `{{host_id}}`, `{{fingerprint}}`,
`{{rule_id}}`, `{{remediation}}`, `{{mcp_url}}`, and `{{mcp_token}}`. Delivery
history is also available over REST at `/api/v1/wakeups/events` and through the
`list_wakeups`, `upsert_wakeup`, `delete_wakeup`, and `test_wakeup` MCP tools.

Set one workspace prompt and inherit it everywhere; use `once` for page-once
behavior:

```bash
vulnfrog policy set \
  --default-triage-prompt "Investigate {{rule_id}} ({{severity}}) on {{host}}. Confirm with get_host_detail and get_crypto_posture." \
  --canary-path /etc/vulnfrog/canary-creds.txt

vulnfrog wakeup create --name page-once --type agent_webhook \
  --target-url https://agents.example.com/hook --min-severity high \
  --events runtime_detection --repeat-mode once
```

## FIPS 140-3 builds

FIPS 140-3 is the default, not an extra target. `make build`, `make build-linux`,
and the `Dockerfile` compile with `CGO_ENABLED=0` and `GOFIPS140=v1.0.0`, while
the linker sets `FIPSBuild=true`. `vulnfrog version` and `GET /api/v1/health`
report `fips_build` / `fips=true` accordingly.

The Go standard library uses the FIPS 140-3 module in FIPS-compatible mode by
default. To enforce strict runtime FIPS mode — failing closed instead of
falling back — set:

```bash
GODEBUG=fips140=only vulnfrog serve --config /etc/vulnfrog/server.yaml
GODEBUG=fips140=only vulnfrog status
GODEBUG=fips140=only vulnfrog-agent run
```

Run agents and the server with the same discipline in regulated environments, and
record the health response as build evidence. Under `GODEBUG=fips140=only`,
OIDC rejects `EdDSA`/Ed25519 ID tokens and keys while retaining the approved RSA
and ECDSA families, so an SSO deployment inherits the same fail-closed crypto
policy as the rest of the server.

## Security model

The full invariant matrix, counterexamples, host-tag validation and audit
controls, supply-chain gates, and binary size accounting are in
[`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md).

**Agent isolation**

- Read-only collectors. The agent does not accept commands from the server, open an
  inbound port, or modify host configuration.
- Outbound HTTPS only. Snapshots and heartbeats flow agent → server.
- Systemd hardening: `ProtectSystem=strict`, `ProtectHome=true`,
  `NoNewPrivileges=true`, a private `/tmp`, and a capability bounding set of only
  `CAP_DAC_READ_SEARCH CAP_NET_ADMIN`. The optional eBPF drop-in is the only
  supported way to widen it (`CAP_BPF CAP_PERFMON`) and is never required.
- One writable path, `/var/lib/vulnfrog-agent`, for the host token, log cursor,
  and local state.

**Runtime detection**

- The eBPF sensor is disabled by default and only runs after a successful BTF
  and capability preflight. It loads embedded CO-RE programs; it does not compile
  on the host or download anything.
- It observes kernel events; it does not modify kernel state, and it never
  accepts commands from the server.
- Matched runtime events are findings plus log-store records under
  `source: "ebpf"`. Raw events are never written to SQLite.
- Enabling it requires the explicit `ebpf.conf` drop-in for `CAP_BPF` and
  `CAP_PERFMON`; the `ebpf_enabled` switch turns the sensor on, and the default
  unit keeps its minimal capability set.

**Security logs and file integrity**

- FIM hashes only. The agent reads file metadata and a SHA-256 digest; file
  contents are never stored in a snapshot, sent to the server, or written to the
  log store.
- Log shipping is disabled by default and bounded when enabled: inode-aware
  cursors, a byte budget per collection, an event cap, and no arbitrary log
  paths beyond the built-in auth, audit, and firewall locations.
- Raw security events are archived in the external log store, never in SQLite.
  SQLite holds posture metadata, FIM baselines, and RBAC records only.
- Log events are workspace-scoped like every other record; queries cannot cross
  workspace boundaries.

**Authentication and scoping**

- **OAuth 2.1 authorization server.** MCP clients discover it through RFC 9728 /
  RFC 8414 metadata and register with RFC 7591 dynamic client registration. Only
  public PKCE clients are accepted (`token_endpoint_auth_method: none`) and
  `S256` is required. Access tokens last 1 hour; refresh tokens last 30 days and
  rotate on every refresh, revoking the previous token.
- **Device flow.** `vulnfrog login <server-url>` and headless MCP clients use RFC
  8628 device authorization. Approve in the zero-JS browser page or on the server
  with `vulnfrog server auth approve <USER-CODE>` over SSH.
- **OIDC SSO.** Optional standards-only OpenID Connect login for the CLI and MCP
  OAuth, configured under `server.oidc`. Discovery is issuer-matched and HTTPS-only
  (loopback excepted for development), ID tokens are verified with a strict
  algorithm allowlist and nonce check, and transaction state is held in an
  encrypted single-use `HttpOnly` cookie. Group mapping, domain allowlists, JIT
  provisioning, and password-login lockdown are covered in
  [OIDC SSO](#oidc-sso-v0103).
- **Multi-workspace RBAC.** Membership is many-to-many. The system roles are
  `owner`, `admin`, `member`, and `viewer`; custom roles compose any of 19
  granular permissions. Roles, members, and invites are workspace-scoped.
- Each host gets a host-scoped agent token. Tokens are stored hashed and can be
  revoked by removing the host.
- **API keys** are minted with `vulnfrog server init` or `vulnfrog server key create`,
  stored hashed, bound to one workspace, and scoped with legacy `read`, `write`,
  `admin` or explicit granular permissions. MCP uses the same key model as REST.
- **Strict workspace isolation.** The effective workspace comes from the token,
  the `X-Workspace-ID` header, the `workspace` query/argument, or the CLI
  `--workspace` flag. API keys and workspace-pinned OAuth tokens cannot read or
  write another workspace; cross-workspace requests are rejected.
- Set a strong `session_secret` and `cookie_secure: true` behind HTTPS. Session
  cookies back the browser consent, device-approval, and invite pages; API and
  MCP clients should use OAuth tokens or API keys.

**Supply-chain integrity**

- Release and CI workflows pin third-party GitHub Actions to commit SHAs, not
  floating tags, and the release job uses least-privilege `permissions`.
- Eight FIPS 140-3 binaries plus `SHA256SUMS` are produced per release, and every
  binary and GHCR container image carries a SLSA Build Provenance attestation
  generated by the release workflow.
- Verify provenance before deployment:

  ```bash
  gh attestation verify --repo lilfrogdev/vulnfrog ./vulnfrog
  gh attestation verify --repo lilfrogdev/vulnfrog --predicate-type \
    https://slsa.dev/provenance/v1 oci://ghcr.io/lilfrogdev/vulnfrog:latest
  ```

- Host tags are validated server-side (bounded key/value length, no control
  characters) and every tag mutation is audit-logged with actor, transport,
  host, and before/after values.

**HTTP rate limiting**

Every request passes through one token-bucket limiter before routing, including
`/mcp`. The limiter assigns a tier and returns `429 Too Many Requests` with
`Retry-After` when the bucket is empty. Allowed responses carry
`X-RateLimit-Limit` and `X-RateLimit-Remaining`.

| Tier | Default per minute / burst | Routes |
| --- | --- | --- |
| `auth` | 20 / 10 | login, setup, OAuth token/register/device/consent, invite accept |
| `pairing` | 30 / 15 | agent pair start/poll and enrollment |
| `public` | 120 / 40 | health, root, `install.sh`, OAuth/invite GET pages |
| `agent` | 300 / 60 | authenticated heartbeat, snapshot, log, runtime ingest |
| `api` | 240 / 80 | authenticated REST and MCP (fallback) |

Buckets are keyed by hashed bearer token for `agent`/`api`, by hashed session
cookie for `api`, and by client IP otherwise. Forwarding headers are trusted
only when the direct peer is listed in `server.rate_limit.trusted_proxies` (IPs,
CIDRs, or `loopback`/`private`); `X-Forwarded-For` is walked right-to-left.
The bucket map is capped by `max_buckets` and sweeps idle entries. Configure
`server.rate_limit` or the `VULNFROG_RATE_LIMIT_*` environment variables; see
[`vulnfrog.example.yaml`](vulnfrog.example.yaml). Limits are per server process, so
independent replicas do not share buckets.

**Data handling**

- State lives in a local SQLite database. Vulnfrog has no telemetry and no
  hosted control plane.
- Raw security logs live in the configured `log_store` (local Parquet, S3, or
  ClickHouse), separate from SQLite. Back up that location alongside the
  database when you need the full event archive.
- OSV lookups send package names, versions, and ecosystems, not hostnames or
  file contents. Set `enable_osv: false` to disable them, or `airgap_mode: true`
  to resolve only from the local offline bundle.
- Suppressions record a reason, author, and optional expiry. They do not delete
  findings.
- Do not expose demo mode publicly; it is for local evaluation.

**Network placement**

The server speaks HTTP and expects TLS termination at a reverse proxy:

```caddyfile
vulnfrog.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Set `base_url` to the public HTTPS URL and `cookie_secure: true`. The systemd
unit runs the server as the dedicated `vulnfrog` user with
`StateDirectory=vulnfrog`, `ProtectSystem=strict`, `NoNewPrivileges=true`, and a
private `/tmp`.

## Configuration

Copy [`vulnfrog.example.yaml`](vulnfrog.example.yaml) and keep the relevant
block in `/etc/vulnfrog/server.yaml` or `/etc/vulnfrog/agent.yaml`:

```yaml
# /etc/vulnfrog/server.yaml
server:
  listen_addr: ":8080"
  base_url: "https://vulnfrog.example.com"
  db_path: "/var/lib/vulnfrog/vulnfrog.db"
  session_secret: "${VULNFROG_SESSION_SECRET}"

# /etc/vulnfrog/agent.yaml
agent:
  server_url: "https://vulnfrog.example.com"
  tags:
    env: "production"
    role: "web"
```

Server keys: `listen_addr`, `base_url`, `db_path`, `session_secret`,
`admin_email`, `admin_password`, `demo`, `cookie_secure`, `enable_osv`,
`offline_bundle_path`, `agent_download_url`, `airgap_mode`, `log_store`,
`rate_limit`, `oidc`, and the top-level `declarative` block.

Agent keys: `server_url`, `agent_token`, `enrollment_token`, `interval`,
`inventory_interval`, `heartbeat`, `tls_paths`, `tls_endpoints`,
`docker_socket`, `tags`, `insecure_skip_tls`, `fim_paths`, `canary_paths`,
`logs_enabled`, `logs_interval`, `log_cursor_file`, `ebpf_enabled`,
`runtime_interval`.

Durations are Go duration strings such as `5m` and `60s`. Most settings can be
overridden with an environment variable:

| Component | Variables |
| --- | --- |
| Server | `VULNFROG_LISTEN_ADDR`, `VULNFROG_BASE_URL`, `VULNFROG_DB_PATH`, `VULNFROG_SESSION_SECRET`, `VULNFROG_ADMIN_EMAIL`, `VULNFROG_ADMIN_PASSWORD`, `VULNFROG_DEMO`, `VULNFROG_COOKIE_SECURE`, `VULNFROG_ENABLE_OSV`, `VULNFROG_OFFLINE_BUNDLE`, `VULNFROG_AGENT_DOWNLOAD_URL`, `VULNFROG_AIRGAP_MODE` |
| Server log store | `VULNFROG_LOG_DRIVER`, `VULNFROG_LOG_DIR`, `VULNFROG_LOG_RETENTION_DAYS`, `VULNFROG_CLICKHOUSE_URL`, `VULNFROG_CLICKHOUSE_DB`, `VULNFROG_CLICKHOUSE_USER`, `VULNFROG_CLICKHOUSE_PASSWORD`, `VULNFROG_S3_ENDPOINT`, `VULNFROG_S3_REGION`, `VULNFROG_S3_BUCKET`, `VULNFROG_S3_PREFIX`, `VULNFROG_S3_ACCESS_KEY`, `VULNFROG_S3_SECRET_KEY` |
| Server OIDC SSO | `VULNFROG_OIDC_ENABLED`, `VULNFROG_OIDC_DISPLAY_NAME`, `VULNFROG_OIDC_ISSUER_URL`, `VULNFROG_OIDC_CLIENT_ID`, `VULNFROG_OIDC_CLIENT_SECRET`, `VULNFROG_OIDC_SCOPES`, `VULNFROG_OIDC_ALLOWED_DOMAINS`, `VULNFROG_OIDC_EMAIL_VERIFIED_REQUIRED`, `VULNFROG_OIDC_GROUP_CLAIM`, `VULNFROG_OIDC_GROUP_ROLE_MAP`, `VULNFROG_OIDC_DEFAULT_ROLE`, `VULNFROG_OIDC_AUTO_PROVISION`, `VULNFROG_OIDC_DISABLE_PASSWORD_LOGIN`, `VULNFROG_OIDC_ALLOW_INSECURE_HTTP` |
| Server rate limits | `VULNFROG_RATE_LIMIT_ENABLED`, `VULNFROG_RATE_LIMIT_TRUSTED_PROXIES`, `VULNFROG_RATE_LIMIT_MAX_BUCKETS`, `VULNFROG_RATE_LIMIT_AUTH_PER_MINUTE`, `VULNFROG_RATE_LIMIT_AUTH_BURST`, `VULNFROG_RATE_LIMIT_PAIRING_PER_MINUTE`, `VULNFROG_RATE_LIMIT_PAIRING_BURST`, `VULNFROG_RATE_LIMIT_PUBLIC_PER_MINUTE`, `VULNFROG_RATE_LIMIT_PUBLIC_BURST`, `VULNFROG_RATE_LIMIT_AGENT_PER_MINUTE`, `VULNFROG_RATE_LIMIT_AGENT_BURST`, `VULNFROG_RATE_LIMIT_API_PER_MINUTE`, `VULNFROG_RATE_LIMIT_API_BURST` |
| CLI | `VULNFROG_URL`, `VULNFROG_API_KEY`, `VULNFROG_WORKSPACE`, `XDG_CONFIG_HOME`, `NO_COLOR` |
| Agent | `VULNFROG_SERVER_URL`, `VULNFROG_AGENT_TOKEN`, `VULNFROG_ENROLL_TOKEN` (preferred), `VULNFROG_ENROLLMENT_TOKEN` (legacy), `VULNFROG_INTERVAL`, `VULNFROG_INVENTORY_INTERVAL`, `VULNFROG_HEARTBEAT`, `VULNFROG_TLS_PATHS`, `VULNFROG_TLS_ENDPOINTS`, `VULNFROG_DOCKER_SOCKET`, `VULNFROG_AGENT_TAGS`, `VULNFROG_INSECURE_SKIP_TLS`, `VULNFROG_FIM_PATHS`, `VULNFROG_CANARY_PATHS`, `VULNFROG_ENABLE_LOGS`, `VULNFROG_LOGS_INTERVAL`, `VULNFROG_LOG_CURSOR_FILE`, `VULNFROG_ENABLE_EBPF`, `VULNFROG_RUNTIME_INTERVAL` |

### Declarative IaC (`declarative:`)

Add a `declarative:` block to `server.yaml` (top-level, or nested under `server:`) to
manage workspaces, policies, custom roles, alert channels, and wakeups as code.
Every `vulnfrog serve` startup reconciles the block idempotently: records are
matched by name and updated in place, so restarts never create duplicates.
String values expand `${ENV_VAR}` and `${ENV_VAR:-default}` before
reconciliation.

```yaml
declarative:
  workspaces:
    - slug: "production"
      name: "Production"
      policy:
        fedramp_mode: true
        compliance_baseline: "fedramp_moderate"
        fapolicyd_policy: "auto"          # off | auto | required
        runtime_allowlist: ["/usr/bin/curl"]
        default_triage_prompt: "Investigate {{rule_id}} ({{severity}}) on {{host}} before remediation."
        canary_paths: ["/etc/vulnfrog/canary-creds.txt", "/opt/vulnfrog/honeypot"]
  roles:
    - workspace: "production"
      name: "decl-reader"
      permissions: ["hosts:read", "findings:read", "compliance:export"]
  alert_channels:
    - workspace: "production"
      name: "pagerduty-primary"
      type: "pagerduty"
      min_severity: "high"
      config:
        routing_key: "${PAGERDUTY_ROUTING_KEY}"
  wakeups:
    - workspace: "production"
      name: "openclaw-soc"
      target_type: "openclaw"
      include_mcp_token: true
      min_severity: "high"
      repeat_mode: "once"          # send once per open finding, then once_skipped
      config:
        url: "${OPENCLAW_HOOK_URL:-https://openclaw.example.com}"
        token: "${OPENCLAW_HOOK_TOKEN}"
```

Secrets stay in the environment; the server masks them on every REST and MCP read.
See [`vulnfrog.example.yaml`](vulnfrog.example.yaml) for a complete example.

### Log store

Local partitioned Parquet is the default. Point `dir` at a volume with room for
your retention window, or switch drivers:

```yaml
server:
  log_store:
    driver: "parquet"        # parquet | s3_parquet | clickhouse
    dir: ""                  # defaults to <db_dir>/logs
    retention_days: 30
```

```yaml
server:
  log_store:
    driver: "s3_parquet"
    s3_endpoint: "https://s3.amazonaws.com"
    s3_region: "us-east-1"
    s3_bucket: "acme-vulnfrog-logs"
    s3_prefix: "vulnfrog/logs"
    s3_access_key: ""
    s3_secret_key: ""
```

```yaml
server:
  log_store:
    driver: "clickhouse"
    clickhouse_url: "http://localhost:8123"
    clickhouse_db: "vulnfrog"
    clickhouse_user: ""
    clickhouse_password: ""
```

### FIM, log shipping, and runtime detection

FIM baselines for the built-in critical paths are always collected. Add extra
paths with glob support. Log shipping and runtime detection stay off until you
opt in:

```yaml
agent:
  fim_paths:
    - "/var/www/**/*"
    - "/etc/nginx/**/*.conf"
  logs_enabled: false        # opt-in log shipping
  logs_interval: 60s
  # log_cursor_file: "/var/lib/vulnfrog-agent/logs.cursor.json"
  ebpf_enabled: false        # opt-in runtime detection
  runtime_interval: 30s
```

Enable log shipping with `logs_enabled: true`, `VULNFROG_ENABLE_LOGS=true`, or
`vulnfrog-agent run --enable-logs`. The cursor file persists inode and offset
state so restarts and log rotation do not replay or skip events.

Enable runtime detection with `ebpf_enabled: true`,
`VULNFROG_ENABLE_EBPF=true`, or `--enable-ebpf`; granting the kernel
capabilities requires the drop-in described in
[Runtime detection](#runtime-detection-ebpf).

For air-gapped deployments, load a signed offline advisory bundle with
`offline_bundle_path` (or `--offline-bundle <path>`) and set `airgap_mode: true`
(or `--airgap-mode`) so the server never makes outbound OSV, KEV, or EPSS
requests. The same bundle can be refreshed and shipped across the air gap.

Run the server in production with the included unit:

```bash
sudo useradd --system --user-group --home /var/lib/vulnfrog --shell /usr/sbin/nologin vulnfrog
sudo install -d -o vulnfrog -g vulnfrog -m 0750 /var/lib/vulnfrog
sudo install -d -o vulnfrog -g vulnfrog -m 0750 /etc/vulnfrog
sudo install -m 0755 bin/vulnfrog /usr/local/bin/vulnfrog
sudo install -m 0640 -o root -g vulnfrog vulnfrog.example.yaml /etc/vulnfrog/server.yaml
sudo install -m 0644 deploy/systemd/vulnfrog-server.service /etc/systemd/system/
```

Edit `/etc/vulnfrog/server.yaml` before starting the service: set a strong
`session_secret` (`openssl rand -hex 32`), a real `base_url`, and
`db_path: /var/lib/vulnfrog/vulnfrog.db`. Keep the file readable only by root
and the `vulnfrog` group, then bootstrap the admin and first API key headlessly:

```bash
sudo -u vulnfrog vulnfrog server init --config /etc/vulnfrog/server.yaml --email ops@example.com
sudo systemctl daemon-reload
sudo systemctl enable --now vulnfrog-server
```

Logs:

```bash
journalctl -u vulnfrog-server -f
journalctl -u vulnfrog-agent -f
```

Back up the SQLite database from `/var/lib/vulnfrog/` (including its WAL files)
or with SQLite's online backup API. The server owns the database; do not copy it
mid-write without a consistent snapshot. The security log archive lives in the
log store instead: include the Parquet directory, S3 bucket, or ClickHouse
database in your backup plan if you need historical events.

## Development

```bash
make test       # go vet ./... && go test ./...
make test-cli   # build binaries, then run scripts/smoke-cli.sh end to end
make build      # FIPS-default vulnfrog and vulnfrog-agent
make demo       # seeded fleet at http://localhost:8080 via vulnfrog serve --demo
```

GitHub Actions keeps the release honest. Every action is pinned to a commit SHA.
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `gofmt`, `go vet`, the
race-enabled FIPS test suite, a `go list -deps ./cmd/agent` isolation gate, a
SQLite raw-log/audit/runtime table gate, both Linux binaries with checksum
verification, and the CLI smoke suite.
[`.github/workflows/release.yml`](.github/workflows/release.yml) builds eight FIPS
140-3 binaries across four platform targets (Linux/macOS `amd64`/`arm64`) plus
`SHA256SUMS`, generates SLSA Build Provenance attestations for the binaries and
the multi-arch GHCR image, publishes the GitHub release, and pushes
`ghcr.io/lilfrogdev/vulnfrog` on `v*` tags.

Layout:

```text
cmd/vulnfrog/              operator CLI + server entrypoint
cmd/agent/                 read-only host agent entrypoint (pair|enroll|scan|run)
internal/alerts/           alert routing, PagerDuty Events API v2, notifiers
internal/analyzer/         findings, attack paths, drift, OSV/KEV/EPSS triage
internal/api/              REST API, OAuth 2.1, pairing, wakeups, /install.sh, MCP transport
internal/auth/             API keys, agent tokens, OAuth 2.1, sessions, permissions
internal/collectors/       ports, firewall, SSH, Docker, packages, TLS, host, FIM, logs
internal/config/           server/agent YAML, env config, declarative reconciliation
internal/ebpf/             CO-RE eBPF runtime sensor, behavioral detection, canary traps, BTF preflight
internal/compliance/       NIST 800-53 mapping, FedRAMP ConMon SLAs, fleet CBOM/PQC, POA&M/OSCAL export
internal/logstore/         Parquet, S3 Parquet, and ClickHouse security log archive
internal/mcp/              37 MCP tools and 4 prompts over Streamable HTTP
internal/models/           hosts, findings, drift, alerts, wakeups, pairing, RBAC, OAuth
internal/netutil/          shared IP classification, trusted proxies, SSRF egress policy, TLS
internal/secret/           shared secret masking, merging, and URL sanitization
internal/store/            SQLite persistence
internal/wakeups/          OpenClaw/Hermes/agent-webhook dispatch and budgets
scripts/smoke-cli.sh       end-to-end two-binary, pairing, alert, wakeup, declarative smoke test
deploy/systemd/            hardened production units
docs/SECURITY_AUDIT.md     v0.11.0 addendum plus the v0.10.3 invariant matrix and binary accounting
SKILL.md                   portable agent skill for MCP workflows
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
