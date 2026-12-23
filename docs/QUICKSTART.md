# Vulnfrog Quickstart (`v0.19.2`)

Headless, agent-native Linux security in pure-Go binaries with zero telemetry.
Official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (Certificate
#5247), with FIPS 140-3 mode enabled by default; validation applies to the module
under its Security Policy, not an independent certification of Vulnfrog itself.
Canonical short URL: `https://vulnfrog.com/setup.md` (pin a release with `?ref=v0.19.2`).

## 1. Install the CLI

macOS / Linux (SHA-256 + automatic Cosign verification when `cosign` is on `PATH`):

```bash
curl -fsSL https://vulnfrog.com/install.sh | sh
# GitHub raw fallback pinned to a release tag:
# curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/v0.19.2/scripts/install.sh | sh
vulnfrog version
```

Pin the release with `--version`, for example `... | sh -s -- --version v0.19.2`, or
download the script and run `sh install.sh --version v0.19.2`.

Windows (PowerShell 5.1+ / 7+, CLI only):

```powershell
irm https://vulnfrog.com/install.ps1 | iex
# GitHub raw fallback pinned to a release tag:
# irm https://raw.githubusercontent.com/lilfrogdev/vulnfrog/v0.19.2/scripts/install.ps1 | iex
vulnfrog version
```

Download the script to pin the installed binary with `-Version`, for example
`.\install.ps1 -Version v0.19.2`.

Native Linux packages (`.deb` / `.rpm` from [GitHub Releases](https://github.com/lilfrogdev/vulnfrog/releases), FHS `/usr/bin/...`):

```bash
# Debian / Ubuntu (replace amd64 with arm64 on ARM64)
sudo dpkg -i vulnfrog_0.19.2_linux_amd64.deb
sudo dpkg -i vulnfrog-agent_0.19.2_linux_amd64.deb

# RHEL / Rocky / Alma / Fedora
sudo rpm -Uvh vulnfrog_0.19.2_linux_amd64.rpm
sudo rpm -Uvh vulnfrog-agent_0.19.2_linux_amd64.rpm
```

An Ansible role and Homebrew formula generator are documented in
[distribution/packaging.md](distribution/packaging.md).

## 2. Deploy the Server

Option A, one-command VPS deploy over SSH with the `vps-web` profile (requires
v0.20.0; hardened `server.yaml`, Let's Encrypt ACME, local agent enrollment, and
Linux agent binaries mirrored into `/var/lib/vulnfrog/agent-bin`; the profile
refuses `--tls none` and requires a canonical public `https://` base URL for
`acme` and `caddy`, while `--tls tailscale` can omit `--base-url` and derive it
from tailnet DNS, see [distribution/vps-web.md](distribution/vps-web.md)):

```bash
vulnfrog setup --deploy ops@vps --profile vps-web \
  --base-url https://vulnfrog.example.com --dry-run
vulnfrog setup --deploy ops@vps --profile vps-web --tls acme \
  --base-url https://vulnfrog.example.com --email ops@example.com
```

Inbound and outbound TLS minima default to `1.2`; on v0.20.0+, pass
`--tls-min-version`, `--tls-outbound-min-version`, or `--agent-tls-min-version`
with `1.3` to require TLS 1.3 per direction. Hybrid ML-KEM key exchange stays
enabled at either minimum.

Option B, local, remote bundle, or Docker Compose:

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

Kubernetes (Helm chart `0.5.0`, with a restricted `vulnfrog-agent` DaemonSet and
fail-closed NetworkPolicies; see [distribution/helm.md](distribution/helm.md)):

```bash
helm install vulnfrog oci://ghcr.io/lilfrogdev/charts/vulnfrog \
  --version 0.5.0 --namespace vulnfrog --values my-values.yaml
```

## 3. Connect CLI and Coding Agents (MCP)

```bash
vulnfrog login https://vulnfrog.example.com
vulnfrog mcp-config --write --client claude   # 12 clients; see below
vulnfrog doctor
```

`vulnfrog mcp-config` supports `claude`, `codex`, `opencode`, `antigravity`,
`pi`, and `t3-code`, plus six additional clients in v0.20.0+: `hermes`,
`openclaw`, `cursor`, `windsurf`, `cline`, and `zed`. Per-client formats,
transports, and auth modes are in
[distribution/mcp-clients.md](distribution/mcp-clients.md).

In T3 Code, run `vulnfrog mcp-config --client t3-code --write` and apply the printed `t3_mcp_server_update` payload (defaults to the native `vulnfrog mcp` stdio bridge with cross-process OAuth refresh).

During `vulnfrog login`, the consent presets are: **Read-only Triage** (read-only
`*:read`), **Fleet Operator** (daily ops: enroll, tags, suppressions, alerts,
wakeups, policy, and compliance exports, but excludes API keys (`keys:manage`),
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

## 4. Enroll Linux Hosts (Zero-Secret Pairing)

On your workstation, print a tailored install command from **your server**:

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
vulnfrog enroll approve PAIR-XXXX
vulnfrog hosts
```

Agent credentials support bounded overlapping dual-token rotation (requires v0.20.0):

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

## 5. Upgrades and Removal

```bash
# CLI / server self-upgrade (SHA-256 + Cosign verified)
vulnfrog upgrade --dry-run --json
vulnfrog upgrade --verify-signature --restart

# Linux agent self-upgrade: latest without --verify-signature prefers <server>/agent/
# (falls back to GitHub Releases on 404); --verify-signature bypasses <server>/agent/
# and downloads directly from GitHub Releases to verify SHA256SUMS against
# SHA256SUMS.sigstore.json (requires cosign on PATH; cannot combine with --sha256)
sudo vulnfrog-agent upgrade --config /etc/vulnfrog/agent.yaml --verify-signature --restart

# Idempotent agent re-run or uninstall via your server's /install.sh
curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --upgrade
curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --uninstall          # keep config/state
curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --uninstall --purge  # remove config/state

# Uninstall script-installed CLI
curl -fsSL https://vulnfrog.com/install.sh | sh -s -- --uninstall
# Windows PowerShell:
# & ([scriptblock]::Create((irm https://vulnfrog.com/install.ps1))) -Uninstall
```

## 6. Verify Release Signatures and Provenance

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

Full reference: [docs/SETUP.md](https://github.com/lilfrogdev/vulnfrog/blob/main/docs/SETUP.md) · [docs/OPERATIONS.md](https://github.com/lilfrogdev/vulnfrog/blob/main/docs/OPERATIONS.md) · [SKILL.md](https://github.com/lilfrogdev/vulnfrog/blob/main/SKILL.md)
