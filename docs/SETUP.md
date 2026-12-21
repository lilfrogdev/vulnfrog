# Setup

Install Vulnfrog, deploy the server, enroll Linux hosts, and connect your CLI and
AI agents. For the condensed version, see the [README](../README.md).

## Five-minute setup for operators and coding agents

1. Install the CLI on macOS or Linux with `curl -fsSL https://vulnfrog.com/install.sh | sh` or on Windows with `irm https://vulnfrog.com/install.ps1 | iex`. For native Linux packages, see [Install the binaries](#install-the-binaries).
2. Point your domain at the VPS, then run `vulnfrog setup --deploy user@vps --tls acme --base-url https://vulnfrog.example.com` with your SSH target and URL. Alternatively, run `vulnfrog setup --mode local`, `--mode remote`, or `--mode docker` and follow the printed steps. For [Docker Compose](#docker-compose-recommended-server-deployment), configure the session secret before starting the server.
3. Run `vulnfrog login https://vulnfrog.example.com`, complete device authorization, then run `vulnfrog mcp-config --write --client claude` and `vulnfrog doctor`. Use `claude` for Claude Code, `codex` for Codex, `antigravity` for Antigravity, `opencode` for OpenCode, `pi` for Pi or `t3-code` for T3 Code.
4. Run `vulnfrog enroll command` on the workstation. For pairing without a shared enrollment secret, run `curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --pair` on the Linux host, using **your server**, not vulnfrog.com. Check the host and code before running `vulnfrog enroll approve PAIR-XXXX` on the workstation.
5. See [signature verification](#cosign-signature-verification) before installing release assets and [upgrades and removal](#agent-upgrades-and-version-drift) for maintenance.

## Contents

- [Architecture and topology](#architecture-and-topology)
- [Requirements](#requirements)
- [Install the binaries](#install-the-binaries)
- [Guided setup](#guided-setup)
- [Manual server bootstrap](#manual-server-bootstrap)
- [Production deployment](#production-deployment)
- [CLI reference and completions](#cli-reference-and-completions)
- [Agent enrollment](#agent-enrollment)
- [Host asset tags](#host-asset-tags)
- [Agent upgrades and version drift](#agent-upgrades-and-version-drift)
- [MCP client configuration](#mcp-client-configuration)

## Architecture and topology

Vulnfrog is two binaries and three tiers. There is no web dashboard, no Node.js
toolchain, and no inbound port on monitored hosts.

| Tier | Runs | Role |
| --- | --- | --- |
| Operator workstation | `vulnfrog` (CLI) | `vulnfrog login`, fleet queries, triage, exports, MCP client config |
| Server host | `vulnfrog serve` | REST API, Streamable HTTP MCP, OAuth 2.1/OIDC, `/install.sh`, SQLite, log store |
| Remote Linux hosts | `vulnfrog-agent` | Read-only collection, FIM baselines, opt-in logs and eBPF, outbound HTTPS only |

```text
  Operator workstation                 Server host                        Linux hosts
┌──────────────────────┐   HTTPS   ┌─────────────────────────┐  HTTPS  ┌──────────────────┐
│ vulnfrog CLI         │ ────────► │ vulnfrog serve          │ ◄────── │ vulnfrog-agent   │
│ Claude/Codex/OpenCode│  REST/MCP │ SQLite + Parquet/S3/CH  │ snapshot│ read-only        │
└──────────────────────┘           └─────────────────────────┘         └──────────────────┘
```

| Binary | What it does |
| --- | --- |
| `vulnfrog` | The single pure-Go operator binary. It is both the first-class terminal CLI and the headless Vulnfrog Server: `vulnfrog login/status/hosts/findings/...` talks to the server over the authenticated REST API, while `vulnfrog serve` runs the server and `vulnfrog server init\|key\|workspace\|auth` handles headless bootstrap. It stores workspaces, roles, members, hosts, snapshots, findings, suppressions, drift, alerts, wakeups, API keys, pairing requests, policy, and FIM baselines in pure-Go SQLite; serves Streamable HTTP `/mcp`, an OAuth 2.1 authorization server with OIDC SSO and zero-JS consent/device/invite pages, `/install.sh`, and JSON discovery on `GET /`. |
| `vulnfrog-agent` | Lean static Go binary on each host. Collects listening sockets, firewall posture, SSH config, Docker posture, packages, TLS certificates, and host metadata. Records SHA-256 file integrity baselines and, when opted in, tails auth, audit, firewall, and journald logs and runs a CO-RE eBPF runtime sensor. Supports zero-secret pairing (`pair`) and one-time-token enrollment (`enroll`). Sends snapshots, heartbeats, and events outbound over HTTPS. |
| Log store | Pluggable external archive for raw security log and runtime events: local partitioned Parquet (default), S3-compatible object storage with a pure-Go SigV4 uploader, or ClickHouse over HTTP. Separate from the SQLite database by design. |

The server evaluates findings and drift from each new snapshot, and appends shipped
security log and runtime events to the configured log store. Agents are pull-free:
the server never opens a connection to a monitored host. See
[OPERATIONS.md](OPERATIONS.md) for log storage and retention.

## Requirements

- **Server:** Linux, macOS, or any platform Go targets; a static `vulnfrog` binary,
  a writable data directory, and TLS termination at a reverse proxy.
- **Build from source:** Go 1.26.12+ and optionally Docker. No Node.js or frontend
  toolchain is required.
- **Agent:** Linux with systemd for the shipped unit. Runtime detection needs a
  kernel with BTF and eBPF support.
- **Network:** agents and operators make outbound HTTPS to the server. Only the
  server listens (default `:8080`); expose it through a reverse proxy.

## Install the binaries

### `install.sh` (macOS / Linux)

```bash
curl -fsSL https://vulnfrog.com/install.sh | sh
vulnfrog version
```

GitHub fallback: `curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh | sh`.

`scripts/install.sh` downloads the release binary for your OS and architecture and
verifies it against the release `SHA256SUMS` before installing to `/usr/local/bin`
(use `--dir` for a user-local path; run with `sudo` when the target is root-owned).
Checksum verification is strict: a missing or mismatched digest aborts the install
and leaves any existing binary untouched.

| Flag | Use |
| --- | --- |
| `--version v0.19.0` | Install a specific release (default: latest stable) |
| `--dir "$HOME/.local/bin"` | Install somewhere other than `/usr/local/bin` |
| `--dry-run` | Resolve OS/arch and download URLs and print the install plan without downloading or writing |
| `--verify-signature` | Verify the signature on `SHA256SUMS` with Cosign |
| `--uninstall` | Remove the installed binary |

### Windows CLI (`install.ps1`)

`irm https://vulnfrog.com/install.ps1 | iex` installs the CLI only. The release
binaries are `vulnfrog-windows-amd64.exe` and `vulnfrog-windows-arm64.exe`.
To pass flags or use the GitHub fallback, download the script first:

```powershell
irm https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.ps1 -OutFile install.ps1
.\install.ps1 -Version v0.19.0 -Dir "$HOME\bin" -VerifySignature -DryRun
```

Remove `-DryRun` to install. Use `-NoPath` to leave PATH unchanged or `-Uninstall` to remove the CLI.

### Native `.deb` and `.rpm` packages

Download the packages you need from [GitHub Releases](https://github.com/lilfrogdev/vulnfrog/releases).
Choose the command for your distribution. Replace `amd64` with `arm64` on ARM64.
The packages install `/usr/bin/vulnfrog` and `/usr/bin/vulnfrog-agent` independently.

```bash
sudo dpkg -i vulnfrog_0.19.0_linux_amd64.deb vulnfrog-agent_0.19.0_linux_amd64.deb
sudo rpm -Uvh vulnfrog_0.19.0_linux_amd64.rpm vulnfrog-agent_0.19.0_linux_amd64.rpm
```

### Cosign signature verification

Download the binary, `SHA256SUMS` and its bundle from the same release. `SHA256SUMS`
covers every binary (10 pure-Go FIPS 140-3 binaries), 8 `.deb`/`.rpm` packages, 10
per-binary CycloneDX 1.6 SBOMs (`<binary>.cdx.json`), and the optional OpenVEX
v0.2.0 document (`vulnfrog_<version>.openvex.json`, emitted only when
maintainer-reviewed statements in `security/vex.json` apply to the release PURLs).
Verify the signer first, then check the downloaded files under their original
filenames:

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

### Verify supply-chain provenance

Release artifacts and GHCR images carry **SLSA v1.0 Build L2** provenance
attestations generated by GitHub Artifact Attestations
(`actions/attest-build-provenance`), so you can verify what you run before
deploying. SLSA v1.0 Build L3 requires an isolated, trusted reusable builder
workflow and is not claimed here:

```bash
gh attestation verify --repo lilfrogdev/vulnfrog ./vulnfrog
gh attestation verify --repo lilfrogdev/vulnfrog --predicate-type \
  https://slsa.dev/provenance/v1 oci://ghcr.io/lilfrogdev/vulnfrog:latest
```

Inspect a CycloneDX 1.6 SBOM (generated deterministically with checksum-pinned
`cyclonedx-gomod`) with `jq '.components[].name' vulnfrog-linux-amd64.cdx.json`, or
verify the Go binaries reproduce byte-for-byte across clean build directories:

```bash
make verify-reproducible        # or ./scripts/verify-reproducible.sh
```

Reproducibility requires identical `SOURCE_DATE_EPOCH`, `BUILD_DATE`, `COMMIT`
(12-char SHA), `VERSION`, pinned Go 1.26.12, `CGO_ENABLED=0`, `GOFIPS140=v1.0.0`,
and `-trimpath -buildvcs=false`. `.deb`/`.rpm` archive metadata and container
image layers are not claimed byte-for-byte identical.

See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for the full supply-chain invariant matrix.

### Docker Compose (recommended server deployment)

The repository ships a compose file that runs
`ghcr.io/lilfrogdev/vulnfrog:latest` with a persistent data volume:

```bash
curl -fsSLO https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/deploy/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/deploy/.env.example -o .env.example
{ grep -v '^VULNFROG_SESSION_SECRET=' .env.example
  printf 'VULNFROG_SESSION_SECRET=%s\n' "$(openssl rand -hex 32)"; } > .env && chmod 600 .env
# Edit VULNFROG_BASE_URL for your domain; keep VULNFROG_COOKIE_SECURE=true behind HTTPS.
docker compose up -d
docker compose exec vulnfrog /vulnfrog server init --email ops@example.com
```

Non-demo servers refuse to start without `VULNFROG_SESSION_SECRET` (or
`session_secret` in `server.yaml`); the compose file reads it from `.env`. The
secret must be at least 16 bytes (32+ recommended); `openssl rand -hex 32` above
produces 32 bytes. Demo mode (`--demo`) is exempt and creates an ephemeral secret.

Pin the image by digest in production, terminate TLS at a reverse proxy, and keep
`/data` on a backed-up volume. The image is distroless, runs as non-root, and
contains the single `vulnfrog` operator binary (CLI + server).

### Build from source

```bash
make build         # bin/vulnfrog and bin/vulnfrog-agent (GOFIPS140=v1.0.0, FIPS 140-3 on by default)
make test          # go vet and the Go test suite
make demo          # seeded demo fleet at http://localhost:8080
```

| Target | Result |
| --- | --- |
| `make build` | `bin/vulnfrog` and `bin/vulnfrog-agent` for the current platform, built with `CGO_ENABLED=0 GOFIPS140=v1.0.0` (CMVP-validated Go Cryptographic Module v1.0.0, Certificate #5247; FIPS 140-3 mode enabled by default) and `FIPSBuild=true` |
| `make build-linux` | `linux/amd64` and `linux/arm64` builds of both binaries plus `bin/SHA256SUMS` covering all four files, with the same `GOFIPS140=v1.0.0` FIPS 140-3 defaults |
| `make build-windows` | Windows CLI binaries for amd64 and arm64 |
| `make test` | `go vet` and Go tests |
| `make test-cli` | Builds the binaries and runs `scripts/smoke-cli.sh`, an end-to-end two-binary CLI, `serve`/`server`, host tags, zero-secret pairing, PagerDuty/wakeup, declarative reconciliation, OAuth 2.1/MCP, multi-workspace RBAC, fleet CBOM/PQC, governance audit, behavioral agentic detection, and canary trap smoke test |
| `make demo` | Builds both binaries and runs `vulnfrog serve --demo` with demo data |
| `make demo-start` / `make demo-stop` | Start or stop the demo server in the background |
| `make clean` | Removes `bin/` |

The demo seeds security log events and FIM baselines so `vulnfrog logs`,
`vulnfrog fim`, and the HTML report are populated. `vulnfrog serve --demo` binds
`127.0.0.1:8080` by default, so the demo is reachable only on loopback unless you
explicitly pass `--listen` (which prints a warning for a non-loopback address).
Each fresh demo run generates an ephemeral random admin password and a 32-byte
session secret; the password is printed in the startup banner and the static
`vulnfrog-demo` credentials no longer exist. The demo API key is printed to the
terminal:

```bash
export VULNFROG_URL=http://localhost:8080
export VULNFROG_API_KEY=vfk_...          # printed by make demo

./bin/vulnfrog status
./bin/vulnfrog topology
./bin/vulnfrog triage CVE-2024-6387
./bin/vulnfrog report --out report.html
```

Use `make demo-start` / `make demo-stop` to run the demo in the background. Do not
expose demo mode publicly.

### FIPS 140-3 builds

FIPS 140-3 is the default, not an extra target. Official builds use the
CMVP-validated Go Cryptographic Module v1.0.0 (Certificate #5247), with FIPS 140-3
mode enabled by default. `make build`, `make build-linux`, and the `Dockerfile`
compile with `CGO_ENABLED=0` and `GOFIPS140=v1.0.0`, while the linker sets
`FIPSBuild=true`. CMVP validation applies to the Go Cryptographic Module under its
Security Policy, not an independent certification of the Vulnfrog application
itself.

For `GOFIPS140=v1.0.0` builds, `GODEBUG=fips140=on` is active automatically at
runtime with no `GODEBUG` override; production Docker and systemd units should not
add unnecessary `GODEBUG=fips140=only` overrides. Per Go's
[FIPS 140-3 documentation](https://go.dev/doc/security/fips140),
`GODEBUG=fips140=only` is a best-effort testing/assessment mode — not suitable for
production — that can return errors or panic on non-approved algorithms or weak
keys (including HMAC keys shorter than 112 bits / 14 bytes) and may produce false
positives, false negatives, or crashes. `GODEBUG=fips140=off` disables runtime
FIPS 140-3 mode (`fips_enabled` reports `false` even when `fips_build` is `true`).

Runtime introspection on `GET /`, `GET /api/v1/health`, and `GET /api/v1/ready`
reports `fips_build` (legacy compatibility flag: linker `FIPSBuild=true` **or**
`crypto/fips140.Enabled()`, so it alone does not prove a frozen-module build),
`fips_enabled` (`crypto/fips140.Enabled()` — true in `on` and `only`, false in
`off`), `fips_enforced` (`crypto/fips140.Enforced()` — true only in `only`), and
`fips_module_version` (`crypto/fips140.Version()`, e.g. `"v1.0.0"` on official
`GOFIPS140=v1.0.0` builds, another resolved version for other frozen modules, or
`"latest"` when built without a frozen module). `vulnfrog version`,
`vulnfrog version --json`, `vulnfrog server version`, `vulnfrog-agent version`,
`vulnfrog status --json`, and `vulnfrog doctor` (`--json` and `--bundle`) report
all four fields (`fips` / `fips_build`, `fips_enabled`, `fips_enforced`,
`fips_module_version`), while human-readable `vulnfrog status` and API-key
`vulnfrog login --key` summarize runtime status, enforcement, and module version.
See [OPERATIONS.md](OPERATIONS.md#strict-fips-runtime-mode) for details.

## Guided setup

The CLI can prepare a local, remote, or Docker deployment:

```bash
vulnfrog setup --mode local                  # write server.yaml + bootstrap SQLite
vulnfrog setup --mode remote                 # generate a self-contained remote VPS deploy bundle
vulnfrog setup --mode docker                 # render server.yaml + compose/env for Docker
vulnfrog setup --mode docker --non-interactive
```

For a cold VPS, the guided provisioner runs the whole deployment over SSH:

```bash
vulnfrog setup --deploy ops@vps --dry-run                       # print the ordered plan
vulnfrog setup --deploy ops@vps --tls acme \
  --base-url https://vulnfrog.example.com                       # install + systemd + Let's Encrypt
vulnfrog setup --deploy ops@vps --ssh-port 2222 \
  --ssh-identity ~/.ssh/vps --tls none
```

It validates the target before connecting (shell metacharacters are rejected),
prints an ordered plan, installs the binary and hardened unit, bootstraps the
server, and starts the service. `--tls acme` includes the
`CAP_NET_BIND_SERVICE` systemd capability so the server can bind `:80`/`:443`.

| Flag | Use |
| --- | --- |
| `--mode local` | Writes `server.yaml`, bootstraps SQLite, creates the admin user, default workspace, and first key |
| `--mode remote` | Generates a self-contained remote VPS deploy bundle (`server.yaml`, compose, systemd unit, `Caddyfile`, `.env`) |
| `--mode docker` | Renders `server.yaml` and compose/env for the container image |
| `--deploy user@host` | Provisions a remote VPS over SSH from a validated target and ordered deploy plan |
| `--skip-agent-mirror` | Skip populating `/var/lib/vulnfrog/agent-bin` during `--deploy` (the directory and `agent_binary_dir` config are still created) |
| `--ssh-port <n>` | SSH port for `--deploy` (default `22`) |
| `--ssh-identity <path>` | SSH private key for `--deploy` |
| `--tls acme\|tailscale\|caddy\|none` | TLS strategy for `--deploy`: built-in ACME, Tailscale Serve, an installed `/etc/vulnfrog/Caddyfile` on a loopback-bound server, or HTTP behind your own proxy |
| `--dry-run` | Prints the ordered deploy plan and exits without installing, starting, or writing remote files |
| `--non-interactive` | Takes every value from flags or environment variables, so it works in CI and configuration management |
| `--alert-severity <s>` | Sets the workspace `default_alert_severity` inherited by channels and wakeups that omit `min_severity` |
| `--log-retention-days <n>` | Sets `log_store.retention_days` (`0` keeps events forever; see [OPERATIONS.md](OPERATIONS.md#log-storage-and-retention)) |

`--alert-severity` can also be set later with `vulnfrog policy set --alert-severity`.

`--mode remote` defaults the server to `127.0.0.1:8080` (loopback only) and emits a
ready-to-use `Caddyfile` alongside `docker-compose.yml`, the systemd unit, and
`.env`; put Tailscale Serve or Caddy in front instead of publishing the port.

`--deploy ... --tls caddy` generates the `Caddyfile`, installs it at
`/etc/vulnfrog/Caddyfile`, keeps the server bound to `127.0.0.1:8080`, verifies
loopback health over SSH, and prints the command to start Caddy.

## Manual server bootstrap

`vulnfrog server init` is the only bootstrap step; there is no browser setup screen.
OAuth consent, device approval, and invite pages are served only when an MCP client,
CLI sign-in, or teammate needs them.

Since v0.12.1, `POST /api/v1/auth/setup` is **closed by default** and returns
`403 Forbidden`. Initialize locally with `vulnfrog server init`; this creates the
first administrator, the four built-in system roles, and the `owner` membership in
one SQLite transaction. If a submission-based first-run flow is unavoidable, opt in
with `server.allow_http_bootstrap: true` (or `VULNFROG_ALLOW_HTTP_BOOTSTRAP=true`,
`--allow-http-bootstrap=true`) and turn it off again afterward. The
`GET /api/v1/auth/status` response reports `initialized`, `needs_setup`, and
`http_bootstrap_enabled`.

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

`vulnfrog server version` prints the server build version. A non-demo server needs
a session secret: set `session_secret` in `server.yaml` (`openssl rand -hex 32`,
which yields 32 bytes) or export `VULNFROG_SESSION_SECRET`; `vulnfrog serve` fails
fast without one. Vulnfrog enforces a 16-byte (128-bit) minimum (exceeding Go
strict FIPS mode's 112-bit / 14-byte floor), and 32+ bytes is recommended. Server configuration, log storage, and
declarative IaC are documented in [OPERATIONS.md](OPERATIONS.md).

### Reverse proxy and TLS

The server can terminate TLS itself with built-in pure-Go ACME, or speak HTTP on
`127.0.0.1:8080` behind a proxy. Three one-step options cover most deployments.

**Built-in ACME (no reverse proxy).** Set `server.tls.mode: acme` to obtain and
renew Let's Encrypt certificates in-process:

```yaml
server:
  base_url: "https://vulnfrog.example.com"
  tls:
    mode: "acme"                    # off | acme | manual
    domains: ["vulnfrog.example.com"]
    email: "ops@example.com"        # optional ACME account email
    cache_dir: "/var/lib/vulnfrog/acme-certs"   # default: <db_dir>/acme-certs
    http_listen_addr: ":80"         # HTTP-01 challenge + redirect listener
    directory_url: ""               # default: Let's Encrypt production
```

ACME domains must be public DNS names: no wildcards, IP literals, `localhost`, or
single-label names. With `mode: acme` or `mode: manual`, the server promotes the
default `listen_addr` of `:8080` to `:443`; an explicit `listen_addr` is
respected. Both modes set `cookie_secure: true` and emit HSTS. ACME also serves
HTTP-01 challenges on `http_listen_addr`, and every other HTTP request gets a
`308` redirect to HTTPS. The generated systemd unit includes
`AmbientCapabilities=CAP_NET_BIND_SERVICE` so the dedicated `vulnfrog` user can
bind the privileged ports:

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

Use `mode: manual` with `cert_file` and `key_file` for certificates supplied by
your own CA or renewal automation. Every key has an environment override:
`VULNFROG_TLS_MODE`, `VULNFROG_TLS_DOMAINS` (comma-separated),
`VULNFROG_TLS_EMAIL`, `VULNFROG_TLS_CACHE_DIR`, `VULNFROG_TLS_HTTP_LISTEN_ADDR`,
`VULNFROG_TLS_DIRECTORY_URL`, `VULNFROG_TLS_CERT_FILE`, and
`VULNFROG_TLS_KEY_FILE`. Use `VULNFROG_TLS_DIRECTORY_URL` to target the Let's
Encrypt staging directory while testing. See
[OPERATIONS.md](OPERATIONS.md#configuration-reference) for the full reference.

**Tailscale Serve (1 minute).** On the server host, with the server bound to
`127.0.0.1:8080`:

```bash
tailscale serve --bg 8080   # https://<machine>.<tailnet>.ts.net -> 127.0.0.1:8080
```

`--bg` keeps the proxy running after the command exits. Set `base_url` to the
`https://…ts.net` URL Tailscale prints and `cookie_secure: true`. Tailscale
handles certificates and access control; no ports are exposed publicly.

**Caddy.** `vulnfrog setup --mode remote` writes a ready-to-use `Caddyfile`
(mirrored as `deploy/Caddyfile.example`) that reverse-proxies the loopback
listener and obtains automatic HTTPS certificates:

```caddyfile
vulnfrog.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Set `base_url` to the public HTTPS URL and `cookie_secure: true`. The systemd unit
runs the server as the dedicated `vulnfrog` user with `StateDirectory=vulnfrog`,
`ProtectSystem=strict`, `NoNewPrivileges=true`, and a private `/tmp`.

## Production deployment

Run the server with the included unit:

```bash
sudo useradd --system --user-group --home /var/lib/vulnfrog --shell /usr/sbin/nologin vulnfrog
sudo install -d -o vulnfrog -g vulnfrog -m 0750 /var/lib/vulnfrog
sudo install -d -o vulnfrog -g vulnfrog -m 0750 /etc/vulnfrog
sudo install -m 0755 bin/vulnfrog /usr/local/bin/vulnfrog
sudo install -m 0640 -o root -g vulnfrog vulnfrog.example.yaml /etc/vulnfrog/server.yaml
sudo install -m 0644 deploy/systemd/vulnfrog-server.service /etc/systemd/system/
```

Edit `/etc/vulnfrog/server.yaml` before starting the service: set a strong
`session_secret` (`openssl rand -hex 32`, at least 16 bytes and 32+ recommended), a
real `base_url`, and `db_path: /var/lib/vulnfrog/vulnfrog.db`. Keep the file
readable only by root and the `vulnfrog` group, then bootstrap the admin and first
API key headlessly:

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

Back up the SQLite database from `/var/lib/vulnfrog/` (including its WAL files) or
with SQLite's online backup API. The server owns the database; do not copy it
mid-write without a consistent snapshot. The security log archive lives in the log
store instead: include the Parquet directory, S3 bucket, or ClickHouse database in
your backup plan if you need historical events.

## CLI reference and completions

`vulnfrog` is one binary with two roles. As a client it talks to the Vulnfrog Server
over the authenticated REST API; as a server it runs with `vulnfrog serve` and
performs headless administration with `vulnfrog server ...`. Run
`vulnfrog login <server-url>` once to sign in with the OAuth 2.1 device flow — pass
`--key <api-key>` for headless or CI use — and every client command uses the saved
config at `~/.config/vulnfrog/config.yaml` with `0600` permissions. The global
`--workspace <id-or-name>` flag (or `VULNFROG_WORKSPACE`) selects the target
workspace; `vulnfrog workspace use` changes the saved default.

The **Fleet Operator** consent preset excludes API-key management (`keys:manage`),
member/role/workspace administration, and host deletion/moves. If you need those
permissions from the CLI or MCP, choose **Authorize selected** in the consent
picker and check the needed permissions, or run `vulnfrog server key create` on
the server host.

Global flags: `--url`, `--key`, `--workspace`, `--json`, `-h/--help`.

| Command | What it does |
| --- | --- |
| `vulnfrog serve [--config server.yaml] [--demo]` | Run the Vulnfrog Server (REST, MCP, OAuth 2.1, `/install.sh`, declarative reconciliation) |
| `vulnfrog upgrade [--version latest\|vX.Y.Z] [--verify-signature] [--restart] [--dry-run] [--json]` | Preview or apply a CLI/server upgrade |
| `vulnfrog server init\|key create\|workspace create\|workspace list\|auth approve` | Headless bootstrap and administration against the local database |
| `vulnfrog server version` | Print the server build version |
| `vulnfrog version` | Print version, commit, build date, and FIPS runtime fields: `fips` / `fips_build`, `fips_enabled`, `fips_enforced`, and `fips_module_version` (`--json` emits the same fields) |
| `vulnfrog setup [--mode local\|remote\|docker] [--non-interactive] [--alert-severity <s>]` | Guided first-run setup for the server, CLI, or a Docker deployment; `--alert-severity` sets the workspace default for alert channels and wakeups |
| `vulnfrog doctor [--bundle]` | Five checks — CLI config, server health/TLS/PQC, authentication, fleet status, and the `/mcp` endpoint; `--bundle` prints a zero-telemetry, secret-redacted diagnostic report to stdout |
| `vulnfrog completion bash\|zsh\|fish` | Print shell completion for the detected shell |
| `vulnfrog login [server-url]` | Sign in with OAuth 2.1 device flow; `--read-only` requests a `*:read` token, `--scope` pins the requested scopes, and `--key <key>` saves an API key instead (CI/headless) |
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
| `vulnfrog bundle keygen\|sign\|verify` | Sign and verify offline bundles: `keygen --private-key <pem> --bundle-pubkey <pem> [--force]`, `sign <bundle> --private-key <pem> [--output <sig>]`, `verify <bundle> --bundle-pubkey <pem> [--sig <sig>]` (ECDSA P-256; uses `--private-key`/`--bundle-pubkey`, not global `--key`) |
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
| `vulnfrog enroll command [--token] [--enable-logs] [--enable-ebpf] [--tag k=v]...` | Print a one-line audited install command for a new host (zero-secret pairing by default; `--token` mints a one-time token without `--pair`) |
| `vulnfrog enroll create [--label <name>] [--ttl 15m]` | Issue a one-time enrollment token (default 15m) and print both env-token and `--pair` install commands |
| `vulnfrog enroll list` | List outstanding enrollment tokens |
| `vulnfrog enroll pending [--status pending\|all] [--json]` | List zero-secret pairing requests waiting for operator approval |
| `vulnfrog enroll approve <PAIR-CODE> [--workspace <ws>]` | Approve a pairing request and register the host |
| `vulnfrog enroll reject <PAIR-CODE>` | Reject a pending pairing request |
| `vulnfrog alert list\|create\|delete\|test\|history` | Manage Discord, Slack, Telegram, email, PagerDuty, and webhook alert channels |
| `vulnfrog wakeup list\|create\|delete\|test\|history` | Manage OpenClaw, Hermes, and generic agent wakeups, including `--repeat-mode cooldown\|once` |
| `vulnfrog mcp [--config FILE]` | Run the built-in stdio-to-HTTP MCP bridge for local MCP clients (auto-refreshing OAuth, zero `npx`) |
| `vulnfrog mcp-config --client <claude\|codex\|opencode\|antigravity\|pi\|t3-code> [--auth oauth\|api-key] [--transport auto\|http\|stdio] [--write]` | Print a ready-to-paste MCP client config (`t3-code` defaults to `stdio` for OAuth); `--write` updates file-backed client configs in place |
| `vulnfrog report --out report.html` | Write a self-contained offline HTML executive report with fleet CBOM/PQC readiness, fapolicyd compliance status, and host tags |

Every read command accepts `--json` for scripting and agent use. Exports such as
`compliance poam --out poam.csv` and `compliance oscal --out oscal.json` write to
the path you choose.

The saved config holds either OAuth 2.1 tokens or an API key. `vulnfrog login` with
no key starts the device flow: the CLI prints a verification URL and user code, and
you approve it in a browser or headlessly on the server with
`vulnfrog server auth approve <USER-CODE>`. Pass `--read-only` to request the
`*:read` downscope, or `--scope` to pin granular permissions before consent. An
explicit `--key`, `--url`, or `VULNFROG_API_KEY` overrides saved tokens. See
[AUTHENTICATION.md](AUTHENTICATION.md).

Password entry never echoes to the terminal. `vulnfrog server init` prompts for the
admin password when stdin is a TTY (or with `--prompt-password`) and `vulnfrog join`
prompts for the invite password when `--password` is omitted; both use a no-echo TTY
read with a piped-input fallback for automation.

### Shell completions

```bash
vulnfrog completion bash   # source <(vulnfrog completion bash)
vulnfrog completion zsh    # vulnfrog completion zsh > "${fpath[1]}/_vulnfrog"
vulnfrog completion fish   # vulnfrog completion fish > ~/.config/fish/completions/vulnfrog.fish
```

## Agent enrollment

The agent needs host visibility. Its systemd unit runs it as root with a capability
bounding set limited to `CAP_DAC_READ_SEARCH` and `CAP_NET_ADMIN`, a strict
read-only filesystem, and one writable state directory, `/var/lib/vulnfrog-agent`.

Two gold-standard onboarding modes are supported. **Mode A** is the default for
interactive operators: no secret ever crosses the shell. **Mode B** uses a
one-time, 15-minute enrollment token for automation and fleet tooling. Both modes
accept repeatable `--tag k=v` baseline tags, and either can be started from the
generated command:

```bash
vulnfrog enroll command --enable-logs --enable-ebpf --tag env=prod --tag role=web
```

MCP clients can call `get_agent_install_command` for the same command, then
`approve_pairing` once the host displays its code.

### Zero-secret agent pairing (Mode A)

The agent asks the Vulnfrog Server for a short code, an operator approves it, and
the agent receives its host token. Nothing secret is typed, copied, or left in shell
history.

1. **Start pairing on the host.** The agent prints a `PAIR-XXXX` code and waits.

   ```bash
   sudo vulnfrog-agent pair --server https://vulnfrog.example.com \
     --state-file /var/lib/vulnfrog-agent/agent.token --tag env=production
   ```

   For unattended provisioning, add `--non-blocking` (or its alias
   `--background`). The command prints the `PAIR-XXXX` code and exits `0`
   immediately, writing `<state-file>.pending` with mode `0600`. That file holds
   only `pairing_id` and `poll_secret`; the next `vulnfrog-agent run` polls in the
   background and persists the host token when an operator approves the code.
   `/install.sh --pair` uses this non-blocking path under systemd.

2. **Approve on the server.** Pairing requests expire after 15 minutes.

   ```bash
   vulnfrog enroll pending                       # human-readable queue
   vulnfrog enroll pending --json               # automation
   vulnfrog enroll approve PAIR-7K4M            # current workspace
   vulnfrog enroll approve PAIR-7K4M --workspace staging
   vulnfrog enroll reject PAIR-7K4M             # refuse an unexpected request
   ```

3. **Pairing completes.** The agent writes a `0600` host token with a `vfa_`
   prefix to the state file and exits 0; start the service as usual. The same flow
   is available through `/install.sh --pair` and the MCP tools
   `list_pending_pairings`, `approve_pairing`, and `reject_pairing`.

### One-time enrollment token (Mode B)

1. **Create an enrollment token** with the CLI or the `create_enrollment_token` MCP
   tool. Tokens are one-time and default to a 15-minute TTL.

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

2. **Run the installer on the host**, or install manually. `install.sh` downloads
   `vulnfrog-agent-linux-<arch>` plus `SHA256SUMS`, verifies the SHA-256 checksum,
   writes `agent.yaml` with `0600`, installs the hardened unit, and enrolls. When
   the server has `server.agent_binary_dir` or `VULNFROG_AGENT_BINARY_DIR` set, it
   tries `${SERVER_URL}/agent/` first. If that binary downloads cleanly,
   `SHA256SUMS` verification is required and the install fails closed on a
   missing or mismatched checksum; it falls back to GitHub Releases only when the
   self-hosted binary returns `404` or the download fails. Useful flags:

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
   one-time `enrollment_token` from the config after the first successful run. The
   unit grants write access only to `/var/lib/vulnfrog-agent`.

Agent configuration is honored equally from `agent.yaml`, environment variables
(`VULNFROG_ENROLL_TOKEN`, `VULNFROG_FIM_PATHS`, `VULNFROG_CANARY_PATHS`,
`VULNFROG_AGENT_TAGS`, `VULNFROG_RETAIN_PROCESS_ARGS`, `VULNFROG_ENABLE_LOGS`,
`VULNFROG_ENABLE_EBPF`), command-line flags (`--fim-path`, `--canary-path`,
`--tag`, `--retain-process-args`, `--enable-logs`, `--enable-ebpf`), and installer
flags. Later sources win: file, then environment, then flags. Process arguments are
stripped by default; set `retain_process_args: true` only when the extra visibility
is required, and note that retained values are still secret-scrubbed.

### Self-hosted agent binaries

To install agents without GitHub access, point the server at a directory of
release binaries:

```yaml
server:
  agent_binary_dir: "/var/lib/vulnfrog/agents"
```

Or export `VULNFROG_AGENT_BINARY_DIR`. The directory must contain
`vulnfrog-agent-linux-amd64`, `vulnfrog-agent-linux-arm64`, and a `SHA256SUMS`
file covering them. The server then exposes:

```text
GET /agent/vulnfrog-agent-linux-amd64
GET /agent/vulnfrog-agent-linux-arm64
GET /agent/SHA256SUMS
```

`/agent/SHA256SUMS` is served with `Cache-Control: public, max-age=300`; unknown
names and path traversal return `404`. `/install.sh` prefers
`${SERVER_URL}/agent/`. When the self-hosted binary downloads cleanly,
`SHA256SUMS` verification is required and the install fails closed if the
manifest is missing or the digest mismatches; it falls back to GitHub Releases
only when the self-hosted binary returns `404` or the download fails.

### Enable runtime detection capabilities

Runtime detection is opt-in and needs kernel eBPF capabilities. Install
`deploy/systemd/vulnfrog-agent-ebpf.conf` as a unit drop-in to add
`CAP_BPF CAP_PERFMON` to that host (it also sets `VULNFROG_ENABLE_EBPF=true`). The
default unit is unchanged.

```bash
sudo install -d -m 0755 /etc/systemd/system/vulnfrog-agent.service.d
sudo install -m 0644 deploy/systemd/vulnfrog-agent-ebpf.conf \
  /etc/systemd/system/vulnfrog-agent.service.d/ebpf.conf
sudo systemctl daemon-reload && sudo systemctl restart vulnfrog-agent
```

### Inspect a host before enrolling

`scan` collects locally and prints the snapshot as JSON. It is useful for checking
exactly what the server will receive:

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

Keys are 1–64 bytes from `A-Z a-z 0-9 . _ : / + -`; values are up to 128 characters
of valid UTF-8 without control characters; and a host may carry at most 32 tags.
Every server-side change is validated with the same rules as agent ingest and
written to the governance audit log (`host.tags.update`) with the actor, transport,
host, and outcome. Tags survive `vulnfrog host move` and are deleted with the host.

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

> **Upgrading from v0.10.1:** v0.10.2 removes the old `hub` naming cleanly — rename
> top-level `hub:` → `server:` in `server.yaml`, `hub_url` → `server_url` in
> `agent.yaml` and `~/.config/vulnfrog/config.yaml`, `VULNFROG_HUB_URL` →
> `VULNFROG_URL` (CLI) / `VULNFROG_SERVER_URL` (agent), and `--hub` → `--server`.

## Agent upgrades and version drift

For script installs, preview the CLI upgrade before applying it:

```bash
vulnfrog upgrade --version latest --dry-run --json
vulnfrog upgrade --version v0.19.0 --verify-signature
sudo vulnfrog-agent upgrade --config /etc/vulnfrog/agent.yaml --restart --verify-signature
```

Use `--restart` when upgrading a running service. For package installs, use your
package manager for upgrades and removal. For script installs, run `sh install.sh --uninstall`
with the public CLI installer or `.\install.ps1 -Uninstall` on Windows. For the Linux
agent, use the installer from **your server** instead:

```bash
curl -fsSL https://vulnfrog.example.com/install.sh -o agent-install.sh
sudo sh agent-install.sh --upgrade
```

To remove the agent instead, run `sudo sh agent-install.sh --uninstall`. Add
`--purge` only if you also want to delete local configuration and state.

`vulnfrog status` compares every host's reported `agent_version` with the server
version and prints a `Version Drift` line when they differ. Use
`vulnfrog hosts --filter drift` (or `--json`) to list only drifted hosts, then
upgrade them with the agent's opt-in, verified upgrade command:

```bash
sudo vulnfrog-agent upgrade --version latest
sudo vulnfrog-agent upgrade --version v0.19.0 --dry-run   # verify without replacing
sudo vulnfrog-agent upgrade --download-url https://mirror.example/vulnfrog-agent
sudo vulnfrog-agent upgrade --sha256 <64-hex-digest>      # explicit digest / pinned mirror
sudo vulnfrog-agent upgrade --download-url http://mirror.internal/vulnfrog-agent \
  --sha256 <64-hex-digest>                                # plaintext requires the digest
sudo vulnfrog-agent upgrade --insecure --sha256 <64-hex-digest>   # requires explicit digest
```

The command downloads `vulnfrog-agent-<os>-<arch>`, verifies the SHA-256 digest from
`SHA256SUMS` (or `--sha256`), confirms the payload is an ELF (Linux) or Mach-O
(macOS) executable, then atomically renames it over the target. A checksum or magic
mismatch leaves the existing binary untouched. `--dry-run` stops after verification.
`--insecure` fails closed unless `--sha256` is supplied, and a non-loopback
plaintext `http://` download also requires an explicit digest; `SHA256SUMS` is not
auto-trusted over unverified transport. The agent never upgrades itself on a timer;
upgrades are always an explicit operator action.

**fapolicyd-enforcing hosts.** fapolicyd identifies programs by path and hash, so a
replaced binary is untrusted until the allowlist is refreshed. After initial
install or any `vulnfrog-agent upgrade`, trust the new binary before restarting:

```bash
sudo fapolicyd-cli --file add /usr/local/bin/vulnfrog-agent && sudo fapolicyd-cli --update
```

Without this step the agent may fail to start while fapolicyd remains enforcing;
`vulnfrog status` then shows the host as offline or version-drifted until the binary
is trusted.

## MCP client configuration

Point any Streamable HTTP MCP client at your Vulnfrog Server:

```text
https://vulnfrog.example.com/mcp
```

OAuth 2.1 is the default; the client discovers the authorization server on first
connect, so the config needs only the URL. Both consent pages group requested
permissions into **Read & Inventory**, **Operations & Triage**, and **Admin &
Destructive** checkboxes; **Read-only** downscopes the token to `*:read`, and the
server enforces a fail-closed intersection with workspace RBAC. Generate a
ready-to-paste config, or let the CLI update the client config in place with
`--write` (it detects the platform's config path, backs up the file, and preserves
unrelated entries):

```bash
vulnfrog mcp-config --client claude         # print OAuth 2.1 config (default)
vulnfrog mcp-config --write --client claude # update the Claude config in place
vulnfrog mcp-config --write --client codex
vulnfrog mcp-config --client opencode
vulnfrog mcp-config --client antigravity
vulnfrog mcp-config --client pi
vulnfrog mcp-config --client t3-code        # stdio bridge (default for t3-code)
vulnfrog mcp-config --client t3-code --transport http
vulnfrog mcp-config --client codex --auth api-key
```

`vulnfrog mcp` bridges a local stdio MCP client to `<base_url>/mcp` over HTTPS
with FIPS-safe TLS 1.2+ (1.3 preferred) + PQC. OAuth 2.1 refresh uses a cross-process lock, so
concurrent agents never reuse a rotated refresh token and trigger revocation.
`t3-code` defaults to `--transport stdio` (resolving the installed `vulnfrog`
binary to its absolute path with `args: ["mcp"]`); sign in once with `vulnfrog login <server-url>`. The stdio
transport is also available for `claude`, `codex`, `opencode`, `antigravity`, and
`pi`, and `--transport http` selects direct Streamable HTTP OAuth or API keys.

Claude Code:

```bash
claude mcp add --transport http vulnfrog https://vulnfrog.example.com/mcp
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.vulnfrog]
url = "https://vulnfrog.example.com/mcp"
```

Antigravity (`~/.gemini/config/mcp_config.json` or `.agents/mcp_config.json`):

```json
{
  "mcpServers": {
    "vulnfrog": { "url": "https://vulnfrog.example.com/mcp" }
  }
}
```

T3 Code (**Settings -> MCP Servers**, or ask your T3 Code agent to call `t3_mcp_server_update` — do not edit provider-local `mcp_config.json` or `settings.json` directly when running inside T3 Code, then sign in with OAuth 2.1 in Settings -> MCP Servers):

```json
{
  "name": "vulnfrog",
  "server": {
    "enabled": true,
    "url": "https://vulnfrog.example.com/mcp"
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

Once connected, invoke the **`onboard_workspace`** MCP prompt — `onboard_workspace`,
`add_server`, `setup_alerts_and_wakeups`, and `triage_fleet` are **MCP prompts**
served via `prompts/list` and `prompts/get`, not MCP tools in `tools/list`. Use your
client's `/mcp` or slash-command prompt picker (or call `prompts/get` directly);
asking an agent to call them as tools fails in clients that don't expose MCP prompts
automatically. If your client is tool-only, ask your agent to start with
`get_fleet_overview`, `list_hosts`, and `get_policy` to guide workspace setup. The
companion prompts `add_server`, `setup_alerts_and_wakeups`, and `triage_fleet` cover
host enrollment, alerting, and fleet triage. The full tool and prompt reference,
plus the portable agent skill, is in [SKILL.md](../SKILL.md).

| Prompt | What it does | Arguments |
| --- | --- | --- |
| `onboard_workspace` | Answer-first, batchable, read-only-safe workspace onboarding: reports fleet state first, batches setup preferences into 1–2 turns (baseline, `fapolicyd_policy`, eBPF/logs/canaries, tags, alerts/wakeups, enrollment), and notes server-side log retention as optional | `workspace?` |
| `add_server` | Guided remote Linux host enrollment with tailored `/install.sh` flags, `--tag` pairs, and `PAIR-XXXX` approval | `hostname?`, `tags?`, `enable_ebpf?`, `enable_logs?` |
| `setup_alerts_and_wakeups` | Configure human alert channels and external AI agent wakeups (`repeat_mode: "once"`, `include_mcp_token`) and test delivery | `workspace?` |
| `triage_fleet` | Prioritized fleet triage across posture, findings, attack surface, CVEs, compliance, crypto, and runtime telemetry | `tags?`, `cve_id?` |

The server exposes 38 tools, including `list_hosts`, `get_host_detail`,
`get_fleet_overview`, `get_attack_surface`, `get_attack_paths`, `explain_host_risk`,
`search_inventory`, `assess_cve`, `list_findings`, `get_host_drift`,
`get_compliance_summary`, `get_crypto_posture`, `export_poam`,
`query_security_logs`, `query_audit_log`, `verify_audit_log`, `get_fim_status`, `get_runtime_summary`,
`query_runtime_events`, `get_agent_install_command`, `create_enrollment_token`,
`set_host_tags`, `suppress_finding`, `unsuppress_finding`, `list_alert_channels`,
`upsert_alert_channel`, `get_policy`, `update_policy`, `list_pending_pairings`,
`approve_pairing`, `reject_pairing`, `list_wakeups`, `upsert_wakeup`,
`delete_wakeup`, `test_wakeup`, `list_workspaces`, `list_roles`, and
`list_members`. Each tool enforces the same granular permissions as REST; see
[AUTHENTICATION.md](AUTHENTICATION.md#roles-and-permissions).

### MCP Events (SEP-3415)

The `/mcp` endpoint supports two protocol revisions side by side. Legacy
`2025-03-26` (`initialize`) remains fully backwards-compatible. Modern
`2026-07-28` (`server/discover`) advertises
`capabilities.extensions["io.modelcontextprotocol/events"]` with `events/list`,
`events/poll`, and `events/stream`. `events/list` descriptors advertise
`delivery: ["poll", "push"]` (supporting `events/poll` and `events/stream`);
webhook subscriptions (`events/subscribe`) remain unsupported and return
`-32026` (`Unsupported feature: delivery mode not supported`).

| Event | Trigger | Required permissions |
| --- | --- | --- |
| `runtime.detected` | Runtime detection event ingested | `findings:read` + `runtime:read` |
| `fim.changed` | File-integrity change detected | `findings:read` + `fim:read` |
| `attack_path.opened` | New attack path opened | `findings:read` |
| `cve.kev` | CVE added to CISA KEV | `findings:read` |
| `finding.critical` | Critical finding recorded | `findings:read` |

`events/list` returns only the events the caller can read. Optional arguments
`workspace`, `host_id`, and `min_severity` narrow a subscription. Event payloads
are ID-only and minimal (`<= 1 KiB`): they carry identifiers and trusted
enum/rule metadata only — never hostnames, evidence, command lines, or secrets.
Opaque AES-GCM cursors bind the workspace, canonical principal, event name, and
arguments, so a cursor cannot be replayed across workspaces or principals.

`events/stream` keeps a live SSE stream open with heartbeats every 30s by
default (clamped to 10–45s between configured values). Concurrency quotas are 8
streams per principal, 64 per workspace, and 256 per server; exceeding a quota
returns `-32025`. Credentials are re-authenticated live, and revocation,
expiry, or role loss terminates the stream with a
`notifications/events/terminated` notification carrying `-32024`. `vulnfrog mcp`
runs a concurrent stdio bridge: streams stay open alongside tool calls,
`notifications/cancelled` cancels an in-flight stream, and active streams are not
subject to the 60s request timeout.

Client setup is unchanged for Claude Code and OpenCode: both can connect
directly over Streamable HTTP (`claude mcp add --transport http vulnfrog ...`
or `opencode.json` remote MCP) or through the `vulnfrog mcp` stdio bridge. The
existing Read-only Triage and Fleet Operator OAuth 2.1 presets work with zero
new OAuth scopes.
