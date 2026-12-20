# Vulnfrog Quickstart (`v0.19.0`)

Headless, agent-native Linux security in pure-Go binaries with zero telemetry.
Official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (Certificate
#5247), with FIPS 140-3 mode enabled by default; validation applies to the module
under its Security Policy, not an independent certification of Vulnfrog itself.
Canonical short URL: `https://vulnfrog.com/setup.md` (pin a release with `?ref=v0.19.0`).

## 1. Install the CLI

macOS / Linux (SHA-256 + automatic Cosign verification when `cosign` is on `PATH`):

```bash
curl -fsSL https://vulnfrog.com/install.sh | sh
# GitHub raw fallback:
# curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh | sh
vulnfrog version
```

Windows (PowerShell 5.1+ / 7+, CLI only):

```powershell
irm https://vulnfrog.com/install.ps1 | iex
# GitHub raw fallback:
# irm https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.ps1 | iex
vulnfrog version
```

Native Linux packages (`.deb` / `.rpm` from [GitHub Releases](https://github.com/lilfrogdev/vulnfrog/releases), FHS `/usr/bin/...`):

```bash
# Debian / Ubuntu (replace amd64 with arm64 on ARM64)
sudo dpkg -i vulnfrog_0.19.0_linux_amd64.deb
sudo dpkg -i vulnfrog-agent_0.19.0_linux_amd64.deb

# RHEL / Rocky / Alma / Fedora
sudo rpm -Uvh vulnfrog_0.19.0_linux_amd64.rpm
sudo rpm -Uvh vulnfrog-agent_0.19.0_linux_amd64.rpm
```

## 2. Deploy the Server

Option A — One-command VPS deploy over SSH (installs server, systemd unit, Let's Encrypt ACME, and mirrors Linux agent binaries into `/var/lib/vulnfrog/agent-bin`):

```bash
vulnfrog setup --deploy ops@vps --dry-run
vulnfrog setup --deploy ops@vps --tls acme --base-url https://vulnfrog.example.com
```

Option B — Local, remote bundle, or Docker Compose:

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

## 3. Connect CLI and Coding Agents (MCP)

```bash
vulnfrog login https://vulnfrog.example.com
vulnfrog mcp-config --write --client claude   # claude | codex | antigravity | opencode | pi | t3-code
vulnfrog doctor
```

In T3 Code, run `vulnfrog mcp-config --client t3-code --write` and apply the printed `t3_mcp_server_update` payload (defaults to the native `vulnfrog mcp` stdio bridge with cross-process OAuth refresh).

During `vulnfrog login`, the consent presets are: **Read-only Triage** (read-only
`*:read`), **Fleet Operator** (daily ops — enroll, tags, suppressions, alerts,
wakeups, policy — but excludes API keys (`keys:manage`), member/role/workspace
administration, and host deletion/moves), and **Authorize selected** (the
permissions you check in the picker). Choose **Authorize selected** if you need
API-key or workspace admin from the CLI/MCP, or run `vulnfrog server key create`
on the server host.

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

## 5. Upgrades and Removal

```bash
# CLI / server self-upgrade (SHA-256 + Cosign verified)
vulnfrog upgrade --dry-run --json
vulnfrog upgrade --verify-signature --restart

# Linux agent self-upgrade (prefers <server>/agent/, falls back to GitHub Releases on 404)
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
