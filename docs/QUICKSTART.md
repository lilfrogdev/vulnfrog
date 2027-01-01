# Vulnfrog Quickstart (`v0.23.0`)

Headless, agent-native Linux security in pure-Go binaries with zero telemetry.
Canonical short URL: `https://vulnfrog.com/setup.md` (pin a release with `?ref=v0.23.0`).

## Try It in 10 Seconds

macOS / Linux (SHA-256 + automatic Cosign verification when `cosign` is on `PATH`):

```bash
curl -fsSL https://vulnfrog.com/install.sh | sh
vulnfrog scan                                  # local Linux posture + CVE brief
vulnfrog scan ops@web-1                        # remote SSH scan (from macOS, Windows, or Linux), zero-install read-only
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

Local scan targets Linux servers (on macOS or Windows, `vulnfrog scan` exits with code `2` and directs you to `vulnfrog scan user@your-server`). There is no daemon, no account, and nothing installed or left behind on the
scanned host. The remote scan runs read-only commands over SSH and writes
nothing to the target. This works for both terminal operators and coding agents
before deploying a server.

## 1. Install the CLI

The one-line installer above works on macOS and Linux and verifies SHA-256 plus
Cosign when `cosign` is on `PATH`. Pin the release with `--version`, for example
`... | sh -s -- --version v0.23.0`, or download the script and run
`sh install.sh --version v0.23.0`:

```bash
# GitHub raw fallback pinned to a release tag:
# curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/v0.23.0/scripts/install.sh | sh
vulnfrog version
```

Windows (PowerShell 5.1+ / 7+, CLI only):

```powershell
irm https://vulnfrog.com/install.ps1 | iex
# GitHub raw fallback pinned to a release tag:
# irm https://raw.githubusercontent.com/lilfrogdev/vulnfrog/v0.23.0/scripts/install.ps1 | iex
vulnfrog version
```

Download the script to pin the installed binary with `-Version`, for example
`.\install.ps1 -Version v0.23.0`.

Native Linux packages (`.deb` / `.rpm` from [GitHub Releases](https://github.com/lilfrogdev/vulnfrog/releases), FHS `/usr/bin/...`):

```bash
# Debian / Ubuntu (replace amd64 with arm64 on ARM64)
sudo dpkg -i vulnfrog_0.23.0_linux_amd64.deb
sudo dpkg -i vulnfrog-agent_0.23.0_linux_amd64.deb

# RHEL / Rocky / Alma / Fedora
sudo rpm -Uvh vulnfrog_0.23.0_linux_amd64.rpm
sudo rpm -Uvh vulnfrog-agent_0.23.0_linux_amd64.rpm
```

An Ansible role and Homebrew formula generator are documented in
[distribution/packaging.md](distribution/packaging.md).

## 2. Run an Instant Read-Only Scan (Zero Setup)

Tune the scan for richer access, offline mode, or machine-readable output:

```bash
vulnfrog scan ops@web-1 --sudo                 # richer socket/firewall/sshd reads
vulnfrog scan --offline --json                 # disable OSV lookups, machine-readable JSON
vulnfrog scan --offline --bundle ./bundle.json # offline advisory bundle
```

`--offline` disables OSV advisory lookups (remote
SSH targets still connect over SSH, and local Docker inspection tries the local
socket first before falling back to the active Docker CLI context). Use
`--top N` to change how many risks are shown (default `3`, `0` shows all), and
`--ssh-port`, `--ssh-identity`, or `--timeout` for custom SSH access.
Pass `--policy-file <yaml|json>` to load a bounded local policy (up to 64 KiB)
without a server; `vulnfrog scan-gate` applies policy to Trivy or CycloneDX
artifacts (see [evidence/external-scan.md](evidence/external-scan.md)).

## 3. Deploy the Server

Option A, single VPS over SSH: the `--profile vps-web` profile installs the
server plus a local agent, configures Let's Encrypt ACME, and mirrors Linux agent
binaries into `/var/lib/vulnfrog/agent-bin`. The profile applies hardened
`server.yaml` defaults, refuses `--tls none`, and requires a canonical public
`https://` base URL for `acme` and `caddy`, while `--tls tailscale` can omit
`--base-url` and derive it from tailnet DNS (see
[distribution/vps-web.md](distribution/vps-web.md)).

```bash
# Hardened vps-web profile
vulnfrog setup --deploy ops@vps --profile vps-web \
  --base-url https://vulnfrog.example.com --dry-run
vulnfrog setup --deploy ops@vps --profile vps-web --tls acme \
  --base-url https://vulnfrog.example.com --email ops@example.com
```

Option B, dedicated Hub + remote SSH fleet: deploy the server without a local
agent, enroll remote Linux hosts during deploy, and print per-host risk briefs.
Add more hosts anytime over SSH:

```bash
vulnfrog setup --deploy ops@hub --profile vps-web --skip-agent-install \
  --enroll ops@web-1 --enroll ops@db-1 --tls acme \
  --base-url https://vulnfrog.example.com --email ops@example.com

vulnfrog enroll ssh ops@web-2 --tag env=prod
```

During `vulnfrog setup --deploy`, the CLI opportunistically detects local MCP
clients. `--mcp-auto` wires detected local MCP clients without prompting, and
`--no-mcp` skips local MCP detection entirely. On hosts with no supported MCP
clients, or for pure CLI usage, no MCP configuration is required.

Inbound and outbound TLS minima default to `1.2`; pass `--tls-min-version`,
`--tls-outbound-min-version`, or `--agent-tls-min-version` with `1.3` to require
TLS 1.3 per direction. Hybrid ML-KEM key exchange stays enabled at either
minimum.

Option C, local, remote bundle, or Docker Compose:

```bash
vulnfrog setup --mode local        # ./vulnfrog-local/server.yaml + SQLite
vulnfrog setup --mode remote       # VPS bundle (server.yaml, compose, systemd, Caddyfile)
vulnfrog setup --mode docker       # Docker Compose bundle
```

Docker Compose directly:

```bash
curl -fsSLO https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/deploy/docker-compose.yml
printf 'VULNFROG_SESSION_SECRET=%s\nVULNFROG_BASE_URL=https://vulnfrog.example.com\nVULNFROG_COOKIE_SECURE=true\n' \
  "$(openssl rand -hex 32)" > .env && chmod 600 .env
docker compose up -d
docker compose exec vulnfrog /vulnfrog server init --email ops@example.com
```

Helm chart `0.8.0` deploys a restricted `vulnfrog-agent` DaemonSet with eBPF
enabled by default and fail-closed NetworkPolicies. Check the
[Helm prerequisites](distribution/helm.md) before installing. For posture-only
collection, add `--set agent.ebpf.enabled=false`.

```bash
helm install vulnfrog oci://ghcr.io/lilfrogdev/charts/vulnfrog \
  --version 0.8.0 --namespace vulnfrog --values my-values.yaml
```

## 4. Connect CLI and Coding Agents (MCP)

MCP setup is optional for pure CLI operators. Sign in to use the CLI against
your server, and configure an MCP client only if you use a coding agent:

```bash
vulnfrog login https://vulnfrog.example.com
vulnfrog mcp-config --write --client claude   # 12 clients; see below
vulnfrog doctor
```

`vulnfrog mcp-config` supports `claude`, `codex`, `opencode`, `antigravity`,
`pi`, and `t3-code`, plus six additional clients: `hermes`, `openclaw`, `cursor`,
`windsurf`, `cline`, and `zed`. Per-client formats, transports, and auth modes
are in [distribution/mcp-clients.md](distribution/mcp-clients.md).

In T3 Code, run `vulnfrog mcp-config --client t3-code --write` and apply the printed `t3_mcp_server_update` payload (defaults to the native `vulnfrog mcp` stdio bridge with cross-process OAuth refresh).

During `vulnfrog login`, the consent presets are: **Read-only Triage** (read-only
`*:read`), **Fleet Operator** (daily ops: enroll, tags, suppressions, signed
webhooks, policy, and compliance exports, but excludes API keys (`keys:manage`),
member/role/workspace administration, host deletion/moves, and host agent token
rotation (`hosts:rotate-token`)), and **Authorize selected** (the permissions you
check in the picker). For OAuth callers (`vulnfrog login`), rotating or revoking
host agent tokens requires **both** a workspace role that grants
`hosts:rotate-token` (`owner`, `admin`, or a custom role with that permission; it
is absent from `member`, `viewer`, and legacy `write`) **and** OAuth consent for
`hosts:rotate-token`: choose **Authorize selected** and check
`hosts:rotate-token` under **Admin & Destructive** on the consent page, since
Fleet Operator excludes it. Explicitly scoped `hosts:rotate-token` API keys and
legacy `admin` API keys authorize rotation directly without OAuth consent. For
API keys or workspace administration from the CLI/MCP, choose **Authorize
selected** or run `vulnfrog server key create` on the server host.

`onboard_workspace` is an **MCP prompt** (served via `prompts/list` and
`prompts/get`), not a tool call. Invoke it from your client's MCP prompt picker /
slash-command or via `prompts/get`. If your client is tool-only, ask your agent
to start with `get_fleet_overview`, `list_hosts`, and `get_policy` to guide
workspace setup.

## 5. Enroll Linux Hosts

Minimum sizing is 1 vCPU, `512 MiB` RAM, and `30 MB` disk for `vulnfrog-agent`
on Linux `amd64`/`arm64`, and 1-2 vCPU, `1 GiB` RAM, and `2 GiB` disk for a
single-node SQLite `vulnfrog` Hub (`1-250` hosts); multi-replica HA PostgreSQL
(`250-5,000+` hosts) needs 2+ Hub replicas plus PostgreSQL 16+ and S3-compatible
log storage. See [SETUP.md](SETUP.md#requirements) for the full sizing and
kernel/capability tables.

eBPF runtime detection is **enabled by default** in `v0.23.0` on capable Linux
hosts (kernel 5.11+ with BTF and `CAP_BPF CAP_PERFMON` in
`deploy/systemd/vulnfrog-agent.service`). On older kernels, LXC, or
unprivileged containers the agent automatically falls back to posture-only mode.
To opt out explicitly, set `runtime.enabled: false` (or legacy
`ebpf_enabled: false`) in `agent.yaml`, pass `--disable-ebpf`, set
`VULNFROG_ENABLE_EBPF=false`, or install
`deploy/systemd/vulnfrog-agent-posture-only.conf`. Log shipping remains opt-in.

### Push over SSH

From any logged-in workstation, install, configure, and enroll one or more Linux
hosts over SSH:

```bash
vulnfrog enroll ssh ops@web-1 ops@db-1 --tag env=prod --enable-logs
vulnfrog enroll ssh --upgrade --enable-logs --tag env=prod ops@web-1
```

`vulnfrog enroll ssh` verifies binary checksums, preserves the existing host
token on re-runs, and waits for the first authoritative snapshot before printing
a host risk brief. Re-runs and `--upgrade` preserve existing
`/etc/vulnfrog/agent.yaml`, the systemd unit, host token, and sensor drop-ins by
default: a plain re-run keeps an already-installed binary and restarts the
service, while `--upgrade` with no provisioning flags refreshes only the agent
binary. Passing explicit
provisioning flags performs a validated surgical YAML merge with an
`agent.yaml.bak` backup and TLS 1.3 downgrade protection. `--replace-agent-config`
is a provisioning-only flag for `enroll ssh`, `setup --deploy`, and `/install.sh`
(not a `vulnfrog-agent run` daemon flag) that opts into full config replacement.
Provisioning flag parity is shared across `enroll ssh`, `setup --deploy`
(`--agent-*` names), and `/install.sh`, including `--fast-interval`,
`--log-path auth|audit|firewall=PATH`, `--journald-fallback`, `--log-max-bytes`,
`--log-max-events`, `--use-default-tls-paths`, `--log-cursor`, `--fim-path`, and
`--canary-path`. Useful flags: `--dry-run`,
`--upgrade`, `--enable-logs`, `--enable-ebpf`, `--agent-tls-min-version`,
`--ssh-port`, `--ssh-identity`, `--no-wait`, and `--json`. It refuses loopback
or plaintext non-loopback server URLs.

A local `/etc/vulnfrog/agent.yaml` can use typed log paths under `logs:`
(`logs.auth_paths`, `logs.audit_paths`, `logs.firewall_paths`,
`logs.journald_fallback`, `logs.max_bytes`, `logs.max_events`) alongside
`use_default_tls_paths`, `fim_paths`, and `canary_paths`:

```yaml
server_url: "https://vulnfrog.example.com"
tls_min_version: "1.3"
use_default_tls_paths: false
fim_paths:
  - "/etc/passwd"
canary_paths:
  - "/etc/vulnfrog/canary-creds.txt"
logs_enabled: true
logs:
  auth_paths:
    - "/var/log/auth.log"
  audit_paths:
    - "/var/log/audit/audit.log"
  firewall_paths:
    - "/var/log/ufw.log"
  journald_fallback: true
  max_bytes: 524288
  max_events: 200
```

### Pull / Zero-Secret Pairing

Works behind NAT, in airgapped networks, or without SSH access. In airgapped
networks, the server must mirror the Linux agent binaries
(`vulnfrog-agent-linux-amd64`, `vulnfrog-agent-linux-arm64`) and `SHA256SUMS`
locally via `server.agent_binary_dir` / `VULNFROG_AGENT_BINARY_DIR` so
`/install.sh` can install without reaching GitHub Releases. On your workstation,
print a tailored install command from **your server**:

```bash
vulnfrog enroll command --enable-logs --enable-ebpf --tag env=prod
```

Run the printed command on the target Linux host:

```bash
curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --pair --enable-logs --enable-ebpf --tag env=prod
```

Approve the displayed `PAIR-XXXX` code on your workstation (or via MCP `approve_pairing`):

```bash
vulnfrog enroll pending
vulnfrog enroll approve PAIR-XXXX              # add --wait for the first snapshot and risk brief
vulnfrog hosts
```

`--wait` waits up to 20s for the host's first snapshot and prints the host risk
brief.

### Agent credential rotation

Agent credentials support bounded overlapping dual-token rotation:

```bash
# 1. Issue the new generation while the current token stays valid during the grace window.
vulnfrog hosts rotate-token <host-id> --grace 15m --token-out ./new-agent.token

# 2. Atomically install the new token file on the host (mode 0400 or 0600),
#    then restart vulnfrog-agent and wait for a fresh heartbeat or snapshot.

# 3. Verify cutover via the new generation's host.token.confirm audit event
#    (requires logs:read; token-status alone also clears overlap_active on grace expiry):
vulnfrog audit --action host.token.confirm --actor <host-id> --limit 5 --json
vulnfrog hosts token-status <host-id>

# Optional early cutoff before grace expires if you do not wait for automatic retirement:
# vulnfrog hosts revoke-token <host-id> --previous

# Emergency full revocation (disconnects the agent until reprovisioned):
# vulnfrog hosts revoke-token <host-id> --all --yes
```

`--grace` accepts whole seconds from `60s` to `3600s` (default `15m`).
`--grace`, `--immediate`, and `--replace-pending` are mutually exclusive: use
`--immediate` for no overlap, or `--replace-pending` to recover a lost rotation
response. `--if-generation N` adds optimistic concurrency, and `--stdout` can
replace `--token-out`. Once the agent reports with the new primary token on a
committed heartbeat or snapshot, the server automatically retires the previous
token. `vulnfrog hosts revoke-token <host-id> --previous` is only an optional
early-cutoff command, and `--all --yes` revokes all credentials immediately (host
evidence is retained).

## 6. Upgrades and Removal

```bash
# CLI / server self-upgrade (SHA-256 + Cosign verified)
vulnfrog upgrade --dry-run --json
vulnfrog upgrade --verify-signature --restart

# Linux agent self-upgrade (default for configured hosts): replaces only the
# binary and preserves existing agent.yaml settings (including fim_paths and
# canary_paths). latest without --verify-signature prefers <server>/agent/
# (falls back to GitHub Releases on 404); --verify-signature bypasses <server>/agent/
# and downloads directly from GitHub Releases to verify SHA256SUMS against
# SHA256SUMS.sigstore.json (requires cosign on PATH; cannot combine with --sha256)
sudo vulnfrog-agent upgrade --config /etc/vulnfrog/agent.yaml --verify-signature --restart

# Refresh binary and preserve config/unit/token/drop-ins over SSH;
# explicit provisioning flags apply a validated surgical YAML merge with
# agent.yaml.bak backup and TLS 1.3 downgrade protection; add
# --replace-agent-config to rewrite agent.yaml fully
vulnfrog enroll ssh --upgrade ops@web-1
vulnfrog enroll ssh --upgrade --enable-logs --tag env=prod ops@web-1
vulnfrog enroll ssh --upgrade --replace-agent-config ops@web-1

# Idempotent agent re-run or uninstall via your server's /install.sh; existing
# agent.yaml, unit, token, and sensor drop-ins are preserved unless
# --replace-agent-config is passed
curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --upgrade
curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --upgrade --replace-agent-config
curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --uninstall          # keep config/state
curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --uninstall --purge  # remove config/state

# Uninstall script-installed CLI
curl -fsSL https://vulnfrog.com/install.sh | sh -s -- --uninstall
# Windows PowerShell:
# & ([scriptblock]::Create((irm https://vulnfrog.com/install.ps1))) -Uninstall
```

## 7. Verify Release Signatures and Provenance

Every release publishes 10 pure-Go FIPS 140-3 binaries, 8 Linux `.deb`/`.rpm`
packages, 10 per-binary CycloneDX 1.6 SBOMs (`<binary>.cdx.json`), `SHA256SUMS`,
its keyless Cosign Sigstore bundle (`SHA256SUMS.sigstore.json`), and SLSA v1.0
Build L2 provenance attestations. `SHA256SUMS` covers every binary, package, and
SBOM, plus the optional OpenVEX v0.2.0 document (`vulnfrog_<version>.openvex.json`,
emitted only when maintainer-reviewed statements apply):

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify --repo lilfrogdev/vulnfrog ./vulnfrog-linux-amd64
```

Inspect a binary's SBOM with `jq '.components[].name' vulnfrog-linux-amd64.cdx.json`, and
verify the pure-Go binaries reproduce byte-for-byte locally with
`make verify-reproducible` (or `./scripts/verify-reproducible.sh`).

## 8. FIPS 140-3 and CMVP Disclosure

Official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (Certificate
#5247), with FIPS 140-3 mode enabled by default; validation applies to the module
under its Security Policy, not an independent certification of Vulnfrog itself.

Full reference: [docs/SETUP.md](https://github.com/lilfrogdev/vulnfrog/blob/main/docs/SETUP.md) · [docs/OPERATIONS.md](https://github.com/lilfrogdev/vulnfrog/blob/main/docs/OPERATIONS.md) · [SKILL.md](https://github.com/lilfrogdev/vulnfrog/blob/main/SKILL.md) · [docs/RELEASE_REQUIREMENTS.md](https://github.com/lilfrogdev/vulnfrog/blob/main/docs/RELEASE_REQUIREMENTS.md)
