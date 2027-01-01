# Setup

Install Vulnfrog, deploy the server, enroll Linux hosts, and connect your CLI and
AI agents. For the condensed version, see the [README](../README.md).

## Five-minute setup for operators and coding agents

1. Install the CLI on macOS or Linux with `curl -fsSL https://vulnfrog.com/install.sh | sh` or on Windows with `irm https://vulnfrog.com/install.ps1 | iex`. For native Linux packages, see [Install the binaries](#install-the-binaries).
2. Optionally get an immediate zero-setup read-only brief before deploying anything: run `vulnfrog scan` locally on Linux or `vulnfrog scan user@host` over SSH from macOS, Windows, or Linux (local scan targets Linux servers and exits with code `2` on macOS/Windows with SSH guidance). Nothing is installed or modified on the target, `--offline` disables OSV advisory lookups (remote scans still connect over SSH, and local Docker inspection tries the local socket first before falling back to the active Docker CLI context), `--policy-file <yaml|json>` loads a bounded local policy without a server, and `--offline --json` works for offline advisory workflows and coding agents.
3. Point your domain at the VPS, then run `vulnfrog setup --deploy user@vps --tls acme --base-url https://vulnfrog.example.com --email ops@example.com` with your SSH target and URL (add `--profile vps-web` to apply hardened `server.yaml` defaults, refuse `--tls none`, and install a local agent by default; see the [vps-web profile](distribution/vps-web.md)). For a dedicated Hub plus remote Linux fleet, add `--skip-agent-install --enroll user@web-1 --enroll user@db-1` to enroll hosts during deploy. Alternatively, run `vulnfrog setup --mode local`, `--mode remote`, or `--mode docker` and follow the printed steps. For [Docker Compose](#docker-compose-recommended-server-deployment), configure the session secret before starting the server.
4. Run `vulnfrog login https://vulnfrog.example.com`, complete device authorization, then run `vulnfrog mcp-config --write --client claude` and `vulnfrog doctor`. MCP setup is optional for pure CLI operators. Supported MCP clients are `claude`, `codex`, `opencode`, `antigravity`, `pi`, and `t3-code`, plus six more (`hermes`, `openclaw`, `cursor`, `windsurf`, `cline`, and `zed`); see [MCP clients](distribution/mcp-clients.md).
5. Enroll hosts with `vulnfrog enroll ssh user@host` (push install over SSH) or `vulnfrog enroll command` on the workstation. For pull pairing without a shared enrollment secret, run `curl -fsSL https://vulnfrog.example.com/install.sh | sudo sh -s -- --pair` on the Linux host, using **your server**, not vulnfrog.com. Check the host and code before running `vulnfrog enroll approve PAIR-XXXX` on the workstation (add `--wait`; it waits up to 20s for the first snapshot and prints the host risk brief).
6. See [signature verification](#cosign-signature-verification) before installing release assets and [upgrades and removal](#agent-upgrades-and-version-drift) for maintenance.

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
| Remote Linux hosts | `vulnfrog-agent` | Read-only collection, FIM baselines, opt-in logs, default-on eBPF with graceful fallback and opt-out, outbound HTTPS only |

```text
  Operator workstation                 Server host                        Linux hosts
┌──────────────────────┐   HTTPS   ┌─────────────────────────┐  HTTPS  ┌──────────────────┐
│ vulnfrog CLI         │ ────────► │ vulnfrog serve          │ ◄────── │ vulnfrog-agent   │
│ Claude/Codex/OpenCode│  REST/MCP │ SQLite/PG + Parquet/S3  │ snapshot│ read-only        │
└──────────────────────┘           └─────────────────────────┘         └──────────────────┘
```

| Binary | What it does |
| --- | --- |
| `vulnfrog` | The single pure-Go operator binary. It is both the first-class terminal CLI and the headless Vulnfrog Server: `vulnfrog login/status/hosts/findings/...` talks to the server over the authenticated REST API, while `vulnfrog serve` runs the server and `vulnfrog server init\|key\|workspace\|auth` handles headless bootstrap. It stores workspaces, roles, members, hosts, snapshots, findings, suppressions, drift, signed webhooks, API keys, pairing requests, policy, and FIM baselines in pure-Go SQLite (or PostgreSQL 16+ for multi-replica HA); serves Streamable HTTP `/mcp`, an OAuth 2.1 authorization server with OIDC SSO and zero-JS consent/device/invite pages, `/install.sh`, and JSON discovery on `GET /`. |
| `vulnfrog-agent` | Lean static Go binary on each host. Collects listening sockets, firewall posture, SSH config, Docker posture, packages, TLS certificates, and host metadata. Records SHA-256 file integrity baselines, tails auth, audit, firewall, and journald logs when opted in, and runs a CO-RE eBPF runtime sensor enabled by default on capable Linux hosts (with automatic graceful fallback to posture-only mode and explicit opt-out controls). Supports zero-secret pairing (`pair`) and one-time-token enrollment (`enroll`). Sends snapshots, heartbeats, and events outbound over HTTPS. |
| Log store | Pluggable external archive for raw security log and runtime events: local partitioned Parquet (default), or S3-compatible object storage with a pure-Go SigV4 uploader (S3 Parquet). Separate from the SQLite database by design. |

The server evaluates findings and drift from each new snapshot, and appends shipped
security log and runtime events to the configured log store. Agents are pull-free:
the server never opens a connection to a monitored host. See
[OPERATIONS.md](OPERATIONS.md) for log storage and retention.

The default metadata store is pure-Go SQLite. For multi-replica high availability,
set `server.database.driver: postgres` and `server.database.url` (or
`VULNFROG_DATABASE_URL`) to share metadata, governance chain digests, delegation
and decoy state, and cross-replica coordination in PostgreSQL. Signed subprocess
plugins extend the CLI and Hub MCP surface without being compiled into the server;
the five first-party plugins are `plugins/cloud-aws`, `plugins/cloud-azure`,
`plugins/cloud-gcp`, `plugins/iac`, and `plugins/migrate-wazuh`.

## Requirements

- **Server:** Linux, macOS, or any platform Go targets; a static `vulnfrog` binary,
  a writable data directory, and TLS termination at a reverse proxy.
- **Build from source:** Go 1.26.12+ and optionally Docker. No Node.js or frontend
  toolchain is required.
- **Agent:** Linux `amd64` or `arm64` with systemd for the shipped unit. The
  static pure-Go FIPS 140-3 binary is `9.7 MB`.
- **Network:** agents and operators make outbound HTTPS to the server. Only the
  server listens (default `:8080`); expose it through a reverse proxy.

### Binary sizes and host sizing

All release binaries are static pure-Go FIPS 140-3 builds (`CGO_ENABLED=0`,
`GOFIPS140=v1.0.0`). The five first-party subprocess plugins are separate
pure-Go modules with zero external runtime dependencies.

| Component | Binary size | Minimum | Recommended |
| --- | --- | --- | --- |
| `vulnfrog-agent` (monitored Linux host) | `9.7 MB` | 1 vCPU, `512 MiB` RAM (`<25 MiB` typical RSS), `30 MB` disk | 1+ vCPU, `1 GiB+` RAM, `100 MB` disk |
| `vulnfrog` Hub, single-node SQLite (`1-250` hosts) | `48 MB` | Linux `amd64`/`arm64`; 1-2 vCPU, `1 GiB` RAM, `2 GiB` disk (SQLite WAL plus Parquet Zstd at about `63x` compression) | 2-4 vCPU, `2-4 GiB` RAM, `20 GiB+` SSD |
| `vulnfrog` Hub, multi-replica HA PostgreSQL (`250-5,000+` hosts) | `48 MB` | Linux `amd64`/`arm64`; 2+ Hub replicas at 2-4 vCPU and `2-4 GiB` RAM each, plus PostgreSQL 16+ and S3-compatible object storage for Parquet logs | 3+ replicas, dedicated PostgreSQL 16+ with backups, object storage lifecycle policy |
| `vulnfrog` CLI / operator workstation (`vulnfrog scan`) | `48 MB` | Linux, macOS, or Windows on `amd64`/`arm64`; `512 MiB` RAM, `60 MB` disk | Any modern workstation |

| First-party plugin | Name | Size | Runtime dependencies |
| --- | --- | --- | --- |
| `plugins/cloud-aws` | `aws` | `6.6 MB` | None (static pure-Go FIPS 140-3) |
| `plugins/cloud-azure` | `azure` | `6.6 MB` | None (static pure-Go FIPS 140-3) |
| `plugins/cloud-gcp` | `gcp` | `6.8 MB` | None (static pure-Go FIPS 140-3) |
| `plugins/iac` | `iac` | `3.0 MB` | None (static pure-Go FIPS 140-3) |
| `plugins/migrate-wazuh` | `migrate-wazuh` | `3.0 MB` | None (static pure-Go FIPS 140-3) |

### Kernel and capability matrix for eBPF runtime detection

`vulnfrog-agent` enables the CO-RE eBPF runtime sensor by default in `v0.23.0`.
The shipped `deploy/systemd/vulnfrog-agent.service` grants `CAP_BPF` and
`CAP_PERFMON` alongside `CAP_DAC_READ_SEARCH` and `CAP_NET_ADMIN`. On hosts that
cannot run eBPF, the agent logs the reason and continues in posture-only mode;
snapshot collection, FIM, log shipping, and outbound HTTPS are unaffected.

| Host condition | Capabilities | Behavior |
| --- | --- | --- |
| Linux 5.11+ with BTF (`/sys/kernel/btf/vmlinux`) | `CAP_BPF` and `CAP_PERFMON` (default unit) | Full default-on CO-RE eBPF runtime detection |
| Linux 5.8+ with BTF | `CAP_SYS_ADMIN` (or equivalent explicit grant) | Full runtime detection with the broader legacy capability |
| Older kernel without BTF, LXC, or unprivileged container | Default unit capabilities | Automatic graceful fallback to posture-only mode with a logged reason |
| Explicit opt-out | Any | Posture-only mode via `runtime.enabled: false` (or legacy `ebpf_enabled: false`), `--disable-ebpf`, `VULNFROG_ENABLE_EBPF=false`, or the `deploy/systemd/vulnfrog-agent-posture-only.conf` drop-in |

The Helm `node-posture` DaemonSet enables eBPF by default with `RuntimeDefault`
seccomp. It adds only `CAP_BPF` and `CAP_PERFMON` and mounts
`/sys/kernel/btf/vmlinux` and `/sys/kernel/tracing` read-only. If the paths are
missing or cluster policy denies these capabilities, Kubernetes can block pod
startup before the agent can fall back. Use `--set agent.ebpf.enabled=false` to
omit the kernel mounts and added capabilities.

## Install the binaries

### `install.sh` (macOS / Linux)

```bash
curl -fsSL https://vulnfrog.com/install.sh | sh
vulnfrog version
```

GitHub fallback: `curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/v0.23.0/scripts/install.sh | sh`.

`scripts/install.sh` downloads the release binary for your OS and architecture and
verifies it against the release `SHA256SUMS` before installing to `/usr/local/bin`
(use `--dir` for a user-local path; run with `sudo` when the target is root-owned).
Checksum verification is strict: a missing or mismatched digest aborts the install
and leaves any existing binary untouched.

| Flag | Use |
| --- | --- |
| `--version v0.23.0` | Install a specific release (default: latest stable) |
| `--dir "$HOME/.local/bin"` | Install somewhere other than `/usr/local/bin` |
| `--dry-run` | Resolve OS/arch and download URLs and print the install plan without downloading or writing |
| `--verify-signature` | Verify the signature on `SHA256SUMS` with Cosign |
| `--uninstall` | Remove the installed binary |

### Windows CLI (`install.ps1`)

`irm https://vulnfrog.com/install.ps1 | iex` installs the CLI only. The release
binaries are `vulnfrog-windows-amd64.exe` and `vulnfrog-windows-arm64.exe`.
To pass flags or use the GitHub fallback, download the script first:

```powershell
irm https://raw.githubusercontent.com/lilfrogdev/vulnfrog/v0.23.0/scripts/install.ps1 -OutFile install.ps1
.\install.ps1 -Version v0.23.0 -Dir "$HOME\bin" -VerifySignature -DryRun
```

Remove `-DryRun` to install. Use `-NoPath` to leave PATH unchanged or `-Uninstall` to remove the CLI.

### Native `.deb` and `.rpm` packages

Download the packages you need from [GitHub Releases](https://github.com/lilfrogdev/vulnfrog/releases).
Choose the command for your distribution. Replace `amd64` with `arm64` on ARM64.
The packages install `/usr/bin/vulnfrog` and `/usr/bin/vulnfrog-agent` independently.

```bash
sudo dpkg -i vulnfrog_0.23.0_linux_amd64.deb vulnfrog-agent_0.23.0_linux_amd64.deb
sudo rpm -Uvh vulnfrog_0.23.0_linux_amd64.rpm vulnfrog-agent_0.23.0_linux_amd64.rpm
```

### Ansible role and Homebrew formula

The first-party Ansible role `deploy/ansible/roles/vulnfrog_agent` installs the
agent from GitHub Release assets (`.deb`/`.rpm` by default, or the static binary
with `vulnfrog_agent_install_method: binary`), renders `/etc/vulnfrog/agent.yaml`
(`0600`), optionally enrolls the host, and starts the service only when usable
credentials exist. `packaging/homebrew/generate-formula.sh` renders a Homebrew
formula (`vulnfrog.rb`) from a release `SHA256SUMS` file. Neither publishes a
hosted package repository or Homebrew tap in v0.23.0. See
[distribution/packaging.md](distribution/packaging.md).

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

Servers refuse to start without `VULNFROG_SESSION_SECRET` (or
`session_secret` in `server.yaml`); the compose file reads it from `.env`. The
secret must be at least 16 bytes (32+ recommended); `openssl rand -hex 32` above
produces 32 bytes.

Pin the image by digest in production, terminate TLS at a reverse proxy, and keep
`/data` on a backed-up volume. The image is distroless, runs as non-root, and
contains the single `vulnfrog` operator binary (CLI + server).

### Helm chart (Kubernetes)

The official Helm chart (`0.8.0`) is published as an OCI artifact at
`oci://ghcr.io/lilfrogdev/charts/vulnfrog`. It deploys a single-replica server
StatefulSet with SQLite and Parquet storage, a restricted Linux node-posture agent
DaemonSet from the `ghcr.io/lilfrogdev/vulnfrog-agent` image with eBPF enabled
by default, and fail-closed NetworkPolicies. The chart never creates Secrets,
keeps the server Service `ClusterIP`, requires per-node token files provisioned
out of band, and supports keyless Cosign verification. See
[distribution/helm.md](distribution/helm.md) for values, prerequisites, credential
rotation, and the eBPF profile.

```bash
helm install vulnfrog oci://ghcr.io/lilfrogdev/charts/vulnfrog \
  --version 0.8.0 --namespace vulnfrog --values my-values.yaml
```

### Build from source

```bash
make build         # bin/vulnfrog and bin/vulnfrog-agent (GOFIPS140=v1.0.0, FIPS 140-3 on by default)
make test          # go vet and the Go test suite
make test-cli      # end-to-end CLI, server, agent, and MCP smoke suite
```

| Target | Result |
| --- | --- |
| `make build` | `bin/vulnfrog` and `bin/vulnfrog-agent` for the current platform, built with `CGO_ENABLED=0 GOFIPS140=v1.0.0` (CMVP-validated Go Cryptographic Module v1.0.0, Certificate #5247; FIPS 140-3 mode enabled by default) and `FIPSBuild=true` |
| `make build-linux` | `linux/amd64` and `linux/arm64` builds of both binaries plus `bin/SHA256SUMS` covering all four files, with the same `GOFIPS140=v1.0.0` FIPS 140-3 defaults |
| `make build-windows` | Windows CLI binaries for amd64 and arm64 |
| `make test` | `go vet` and Go tests |
| `make test-cli` | Builds the binaries and runs `scripts/smoke-cli.sh`, an end-to-end two-binary CLI, `serve`/`server`, host tags, zero-secret pairing, signed webhook, declarative reconciliation, OAuth 2.1/MCP, multi-workspace RBAC, fleet CBOM/PQC, governance audit, behavioral agentic detection, and canary trap smoke test |
| `make clean` | Removes `bin/` |

To run a local server from source on loopback:

```bash
export VULNFROG_SESSION_SECRET=$(openssl rand -hex 32)
./bin/vulnfrog server init --db /tmp/vulnfrog-local.db \
  --base-url http://127.0.0.1:8080 --email ops@example.com
./bin/vulnfrog serve --db /tmp/vulnfrog-local.db --log-dir /tmp/vulnfrog-local-logs \
  --listen 127.0.0.1:8080 --base-url http://127.0.0.1:8080
```

Then sign in with the API key printed by `server init` (or `vulnfrog login http://127.0.0.1:8080`):

```bash
export VULNFROG_URL=http://127.0.0.1:8080
export VULNFROG_API_KEY=vfk_...          # printed by server init

./bin/vulnfrog status
./bin/vulnfrog topology
./bin/vulnfrog triage CVE-2024-6387
./bin/vulnfrog report --out report.html
```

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
`GODEBUG=fips140=only` is a best-effort testing/assessment mode (not suitable for
production) that can return errors or panic on non-approved algorithms or weak
keys (including HMAC keys shorter than 112 bits / 14 bytes) and may produce false
positives, false negatives, or crashes. `GODEBUG=fips140=off` disables runtime
FIPS 140-3 mode (`fips_enabled` reports `false` even when `fips_build` is `true`).

Runtime introspection on `GET /`, `GET /api/v1/health`, and `GET /api/v1/ready`
reports `fips_build` (legacy compatibility flag: linker `FIPSBuild=true` **or**
`crypto/fips140.Enabled()`, so it alone does not prove a frozen-module build),
`fips_enabled` (`crypto/fips140.Enabled()`, true in `on` and `only`, false in
`off`), `fips_enforced` (`crypto/fips140.Enforced()`, true only in `only`), and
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
vulnfrog setup --deploy ops@vps --profile vps-web \
  --base-url https://vulnfrog.example.com --dry-run             # print the ordered plan
vulnfrog setup --deploy ops@vps --profile vps-web --tls acme \
  --base-url https://vulnfrog.example.com                       # install + systemd + Let's Encrypt
vulnfrog setup --deploy ops@vps --tls acme \
  --base-url https://vulnfrog.example.com                       # same deploy without the profile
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
| `--profile vps-web` | Hardened production VPS profile for `--deploy`: requires `acme`, `caddy`, or `tailscale` TLS, requires a canonical public `https://` `--base-url` for `acme` and `caddy` (`tailscale` can omit `--base-url` and derive it from tailnet DNS), writes `allow_http_bootstrap: false`, `cookie_secure: true`, and bounded Parquet retention (default `30` days), and installs a local agent by default (see [distribution/vps-web.md](distribution/vps-web.md)) |
| `--install-agent` | With `--deploy`, install and enroll the local agent on the remote host (already the default for `vps-web`) |
| `--skip-agent-install` | With `--deploy`, skip local agent installation and enrollment (used with `--enroll`) |
| `--enroll user@host` | Repeatable; with `--deploy`, install and enroll additional remote Linux hosts over SSH after the server is up; refuses loopback, plaintext, or caddy base URLs |
| `--mcp-auto` | With `--deploy`, automatically configure detected local MCP clients without prompting |
| `--no-mcp` | Skip local MCP client detection and prompting |
| `--deploy user@host` | Provisions a remote VPS over SSH from a validated target and ordered deploy plan |
| `--skip-agent-mirror` | Skip populating `/var/lib/vulnfrog/agent-bin` during `--deploy` (the directory and `agent_binary_dir` config are still created) |
| `--ssh-port <n>` | SSH port for `--deploy` (default `22`) |
| `--ssh-identity <path>` | SSH private key for `--deploy` |
| `--tls acme\|tailscale\|caddy\|none` | TLS strategy for `--deploy`: built-in ACME, Tailscale Serve, an installed `/etc/vulnfrog/Caddyfile` on a loopback-bound server, or HTTP behind your own proxy (`vps-web` refuses `none`) |
| `--tls-min-version 1.2\|1.3` | With `--deploy`, write `server.tls.min_version` into the remote `server.yaml` (default `1.2`); also `VULNFROG_TLS_MIN_VERSION` |
| `--tls-outbound-min-version 1.2\|1.3` | With `--deploy`, write `server.tls.outbound_min_version` into the remote `server.yaml` (default `1.2`); also `VULNFROG_TLS_OUTBOUND_MIN_VERSION` |
| `--agent-tls-min-version 1.2\|1.3` | With `--deploy`, write `agent.tls_min_version` into the remote `agent.yaml` (default `1.2`); also `VULNFROG_AGENT_TLS_MIN_VERSION` |
| `--dry-run` | Prints the ordered deploy plan and exits without installing, starting, or writing remote files |
| `--non-interactive` | Takes every value from flags or environment variables, so it works in CI and configuration management |
| `--alert-severity <s>` | Sets the workspace `default_alert_severity` inherited by signed webhooks that omit `min_severity` |
| `--log-retention-days <n>` | Sets `log_store.retention_days` (default `30` days when omitted, both normally and under `--profile vps-web`); passing `--log-retention-days=0` explicitly keeps events forever, including under `--profile vps-web` (see [OPERATIONS.md](OPERATIONS.md#log-storage-and-retention)) |

`--alert-severity` can also be set later with `vulnfrog policy set --alert-severity`.

`setup --deploy` exposes agent provisioning options under `--agent-*` names with
the same parsing and validation as `enroll ssh` and `/install.sh`:
`--agent-fast-interval`, `--agent-interval`,
`--agent-inventory-interval`, `--agent-heartbeat`, `--agent-logs-interval`,
`--agent-runtime-interval`, `--agent-log-path auth|audit|firewall=PATH`,
`--agent-journald-fallback`, `--agent-log-max-bytes`, `--agent-log-max-events`,
`--agent-use-default-tls-paths`, `--agent-log-cursor`, `--agent-fim-path`,
`--agent-canary-path`, `--agent-tls-paths`, `--agent-tls-endpoints`,
`--agent-docker-socket`, `--agent-podman-socket`, `--agent-retain-process-args`,
`--agent-tag`, `--agent-enable-logs`, `--agent-enable-ebpf`, and
`--agent-tls-min-version`. The provisioning-only `--replace-agent-config`
(unprefixed) is accepted by `setup --deploy`, `enroll ssh`, and `/install.sh`,
not by `vulnfrog-agent run`.

The `vps-web` profile writes a unique `0600` `vps-web-bootstrap-<16-hex-chars>.txt`
credentials file next to the CLI config, never changes host firewalls, preserves
existing databases and agent tokens on reruns, and defers agent enrollment when
Caddy or a remote loopback URL is not yet reachable from the operator host. Full
rules and verification states are in [distribution/vps-web.md](distribution/vps-web.md).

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

`vulnfrog server version` prints the server build version. Every server needs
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

### TLS minimum versions

Inbound and outbound TLS minimum versions are configured independently. Both
default to `1.2` and accept `1.3`; hybrid ML-KEM key exchange remains enabled at
either minimum. Values other than `1.2` and `1.3` are rejected.

| Component | Config key / environment variable | Flag |
| --- | --- | --- |
| Server inbound | `server.tls.min_version`, `VULNFROG_TLS_MIN_VERSION` | `vulnfrog serve --tls-min-version 1.2\|1.3` |
| Server outbound | `server.tls.outbound_min_version`, `VULNFROG_TLS_OUTBOUND_MIN_VERSION` | `vulnfrog serve --tls-outbound-min-version 1.2\|1.3` |
| Agent connections | `agent.tls_min_version`, `VULNFROG_AGENT_TLS_MIN_VERSION` | `vulnfrog-agent ... --tls-min-version 1.2\|1.3` (also `vulnfrog-agent upgrade --tls-min-version`) |
| CLI client | `tls_min_version` in `~/.config/vulnfrog/config.yaml`, `VULNFROG_CLIENT_TLS_MIN_VERSION` | `vulnfrog --client-tls-min-version 1.2\|1.3` |

For `vulnfrog setup --deploy`, pass `--tls-min-version`,
`--tls-outbound-min-version`, and `--agent-tls-min-version` to write the server
and agent values into the rendered remote configs. A remote binary that predates
these flags is not silently assumed to enforce TLS 1.3: upgrade it first if you
request `1.3`.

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
store instead: include the Parquet directory or S3 bucket in your backup plan if
you need historical events.

### PostgreSQL HA deployment

Set `server.database.driver: postgres` to replace SQLite with a shared PostgreSQL
metadata store. Provide the connection string in `server.database.url` or
`VULNFROG_DATABASE_URL`; pool and TLS settings use the exact config keys
`max_open_conns`, `max_idle_conns`, `conn_max_lifetime`, `sslmode`, and
`allow_insecure` (environment variables `VULNFROG_DATABASE_DRIVER`,
`VULNFROG_DATABASE_URL`, `VULNFROG_DATABASE_MAX_OPEN_CONNS`,
`VULNFROG_DATABASE_MAX_IDLE_CONNS`, `VULNFROG_DATABASE_CONN_MAX_LIFETIME`,
`VULNFROG_DATABASE_SSLMODE`, and `VULNFROG_DATABASE_ALLOW_INSECURE`):

```yaml
server:
  database:
    driver: postgres
    url: "postgres://vulnfrog:${VULNFROG_DATABASE_PASSWORD}@db.example.com:5432/vulnfrog"
    max_open_conns: 16
    max_idle_conns: 8
    conn_max_lifetime: "30m"
    sslmode: verify-full
```

Remote database hosts require TLS and default to `sslmode=verify-full` when the
DSN and `database.sslmode` omit it. The accepted sslmode values are `disable`,
`allow`, `prefer`, `require`, `verify-ca`, and `verify-full`; insecure modes on a
remote host fail startup unless `allow_insecure: true` is explicitly set. The
minimum TLS version is 1.2 (configurable through
`server.tls.outbound_min_version` / `VULNFROG_TLS_OUTBOUND_MIN_VERSION`), and
connections must satisfy the selected TLS policy including hostname verification
for `verify-full`. PostgreSQL MD5 authentication is rejected; use SCRAM-SHA-256.
The driver is pure-Go pgx and works under FIPS 140-3 mode, and connection errors
redact the DSN.

Startup runs schema migrations under a PostgreSQL advisory lock and bootstraps the
default workspace if needed, so replicas can start concurrently against an empty
database. Every replica shares the same PostgreSQL coordination tables: rate-limit
buckets, MCP event-stream leases, OIDC replay nonces, delivery outbox claims and
analysis job leases (`FOR UPDATE SKIP LOCKED`), hash-chained governance audit
appends, and database-fenced analysis job and governance prune lease generations.
The log store remains separate (local Parquet or S3 Parquet); configure the same
retention and backup policy on every replica. Back up PostgreSQL with `pg_dump` or
your provider's snapshot mechanism instead of copying a SQLite file, and note that
`vulnfrog server db downgrade-v22` is SQLite-only. See
[OPERATIONS.md](OPERATIONS.md#configuration-reference) for the full key reference.

## CLI reference and completions

`vulnfrog` is one binary with two roles. As a client it talks to the Vulnfrog Server
over the authenticated REST API; as a server it runs with `vulnfrog serve` and
performs headless administration with `vulnfrog server ...`. Run
`vulnfrog login <server-url>` once to sign in with the OAuth 2.1 device flow (pass
`--key <api-key>` for headless or CI use), and every client command uses the saved
config at `~/.config/vulnfrog/config.yaml` with `0600` permissions. The global
`--workspace <id-or-name>` flag (or `VULNFROG_WORKSPACE`) selects the target
workspace; `vulnfrog workspace use` changes the saved default.

The **Fleet Operator** consent preset excludes API-key management (`keys:manage`),
member/role/workspace administration, host deletion/moves, and host agent token
rotation (`hosts:rotate-token`). `hosts:rotate-token` is also excluded from the
`member` and `viewer` system roles, custom roles that omit it, and legacy `write`
API-key scopes; it is granted to `owner` and `admin` system roles (or a custom role
with that permission). For OAuth callers, rotating or revoking host agent tokens
requires **both** a workspace role that grants `hosts:rotate-token` **and** OAuth
consent for it: on the consent page, choose **Authorize selected** and check
`hosts:rotate-token` under **Admin & Destructive** (Fleet Operator excludes it).
Explicitly scoped `hosts:rotate-token` API keys and legacy `admin` API keys
authorize rotation independently without OAuth consent. If you need those
permissions from the CLI or MCP, choose **Authorize selected** in the consent
picker and check the needed permissions, or run `vulnfrog server key create` on the
server host.

Global flags: `--url`, `--key`, `--workspace`, `--json`, `--client-tls-min-version`, `-h/--help`.

| Command | What it does |
| --- | --- |
| `vulnfrog serve [--config server.yaml] [--tls-min-version 1.2\|1.3] [--tls-outbound-min-version 1.2\|1.3]` | Run the Vulnfrog Server (REST, MCP, OAuth 2.1, `/install.sh`, declarative reconciliation) |
| `vulnfrog upgrade [--version latest\|vX.Y.Z] [--verify-signature] [--restart] [--mirror-agents] [--agent-mirror-dir DIR] [--release-pubkey FILE\|PEM] [--dry-run] [--json]` | Preview or apply a CLI/server upgrade; `--mirror-agents` refreshes the Hub `/agent/` mirror (using `/var/lib/vulnfrog/agent-bin` or a root-owned `server.agent_binary_dir`) under the shared `mirror.lock` |
| `vulnfrog server init\|key create\|workspace create\|workspace list\|auth approve` | Headless bootstrap and administration against the local database |
| `vulnfrog server version` | Print the server build version |
| `vulnfrog version` | Print version, commit, build date, and FIPS runtime fields: `fips` / `fips_build`, `fips_enabled`, `fips_enforced`, and `fips_module_version` (`--json` emits the same fields) |
| `vulnfrog setup [--mode local\|remote\|docker] [--non-interactive] [--alert-severity <s>]` | Guided first-run setup for the server, CLI, or a Docker deployment; `--alert-severity` sets the workspace default for signed webhooks |
| `vulnfrog scan [user@host] [--offline] [--bundle FILE] [--policy-file FILE] [--top N] [--ssh-port N] [--ssh-identity FILE] [--sudo] [--timeout DUR] [--json]` | Zero-setup read-only local Linux or remote SSH security brief (nothing installed or modified on target; local scan targets Linux servers and exits 2 on macOS/Windows with SSH guidance); `--offline` disables OSV advisory lookups (a remote scan still connects over SSH); `--policy-file` loads a bounded local policy YAML/JSON (up to 64 KiB) without a server |
| `vulnfrog scan-gate --input FILE\|- [--format auto\|trivy-sarif\|cyclonedx-json] [--fail-on critical\|high\|medium\|low] [--fail-on-kev] [--fail-on-unknown] [--correlate-live] [--subject-digest sha256:...] [--output text\|json\|sarif]` | Evaluate an external Trivy SARIF or CycloneDX artifact for CI; explicitly passed flags override workspace `policy.scan_gate` defaults and the remaining settings still inherit them; requires `scans:evaluate` (plus `hosts:read` and `findings:read` with `--correlate-live`); exit `0` pass, `1` policy violation, `2` invalid input, `3` auth/transport/server error, `4` incomplete or unsupported evaluation |
| `vulnfrog setup --deploy user@host [--profile vps-web] [--tls acme\|caddy\|tailscale\|none] [--tls-min-version 1.2\|1.3] [--tls-outbound-min-version 1.2\|1.3] [--agent-tls-min-version 1.2\|1.3] [--agent-enable-auto-upgrade[=true\|false]] [--agent-upgrade-wave canary\|standard\|late] [--agent-upgrade-pubkey FILE\|PEM] [--enroll user@host]... [--mcp-auto \| --no-mcp]` | Provision a VPS over SSH from a dry-runnable plan; `vps-web` applies the hardened production profile; `--enroll` adds remote Linux hosts over SSH, `--mcp-auto` / `--no-mcp` control local MCP client detection, and `--agent-enable-auto-upgrade` installs and enables the separate `vulnfrog-agent-upgrade.service` + `.timer` units |
| `vulnfrog config export [--out FILE]` | Export workspaces, policies, custom roles, and signed webhooks in deterministic order (`--json` for JSON); omits recognized secret fields and strips URL userinfo/query/fragment (URL paths and prompt text are preserved, so review before sharing or committing), drops expired scan exceptions, and writes `--out` as `0600` |
| `vulnfrog config validate --file FILE` | Strictly validate a YAML or JSON declarative config (up to 1 MiB) with the shared REST/MCP validation; rejects unknown fields and invalid prompt placeholders without writing |
| `vulnfrog config apply --file FILE [--dry-run]` | Validate and idempotently reconcile workspaces, policies, custom roles, and signed webhooks against the server; omitted or masked secrets preserve existing values, unresolved masked secrets on new resources fail before any write, absent resources are never deleted, and `--dry-run` prints summary counts by default (or ordered per-item actions with `--json`) without writing |
| `vulnfrog doctor [--bundle]` | Five checks: CLI config, server health/TLS/PQC, authentication, fleet status, and the `/mcp` endpoint; `--bundle` prints a zero-telemetry, secret-redacted diagnostic report to stdout |
| `vulnfrog completion bash\|zsh\|fish` | Print shell completion for the detected shell |
| `vulnfrog login [server-url]` | Sign in with OAuth 2.1 device flow; `--read-only` is shorthand for `--scope read` (the legacy `read` scope, which expands to all `*:read` permissions plus `compliance:export`), `--scope` pins the requested scopes, and `--key <key>` saves an API key instead (CI/headless) |
| `vulnfrog logout` | Revoke OAuth tokens and clear saved credentials |
| `vulnfrog join <invite-url>` | Accept a workspace invite, set a password if needed, and join; `--login` continues into device flow |
| `vulnfrog workspace list\|create\|use\|delete` | List workspaces, create one, select the active workspace, or delete one |
| `vulnfrog role list\|create\|update\|delete` | Manage the four system roles and custom roles over granular permissions |
| `vulnfrog member list\|set-role\|remove` | Manage workspace members and their role assignments |
| `vulnfrog invite create\|list\|revoke` | Invite teammates and manage pending invites |
| `vulnfrog status` | Fleet posture summary, severity counts, offline hosts, version drift, and top risks |
| `vulnfrog hosts [--filter all\|public\|internal\|at_risk\|offline\|drift] [--tag k=v]...` | List hosts, optionally only public-exposure, at-risk, offline, agent-version-drifted, or matching every supplied tag |
| `vulnfrog hosts token-status <host-id>` | Show host agent token generation, active state, and overlap status |
| `vulnfrog hosts rotate-token <host-id> [--grace 15m] [--token-out FILE \| --stdout] [--immediate] [--replace-pending] [--if-generation N]` | Rotate an agent credential with bounded overlap (`--grace` 60s to 3600s, whole seconds); requires `--token-out` or `--stdout` |
| `vulnfrog hosts revoke-token <host-id> (--previous \| --all --yes) [--if-generation N]` | Revoke the previous agent token or all agent credentials (host evidence is retained) |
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
| `vulnfrog cases list\|show\|ack\|resolve\|accept-risk\|link-change\|proofs\|verify-proof` | Manage remediation cases: `list [--host id] [--state state] [--kind kind] [--severity sev] [--limit n] [--cursor token]`, `show <case-id>`, `ack <case-id> [--expected-version n]`, `resolve <case-id> --kind manual\|false_positive\|mitigated\|wont_fix --reason text [--expected-version n]`, `accept-risk <case-id> --reason text --until 7d\|<RFC3339> [--expected-version n]`, `link-change <case-id> --phase proposed\|deployed --kind commit\|pull_request\|deployment --repo ref --change-ref ref --commit sha256:... --expected-version n [--idempotency-key key]`, `proofs <case-id> [--output file]`, and `verify-proof --proof file\|- --pubkey pem [--checkpoint-workspace id --checkpoint-seq n --checkpoint-hash hash]` |
| `vulnfrog maintenance create\|list\|cancel` | Manage maintenance windows: `create --scope workspace\|host\|tags [--host id] [--tag k=v]... --starts now\|<RFC3339> (--ends <RFC3339>\|--duration 2h) --reason text`, `list [--all\|--include-cancelled]`, and `cancel <window-id>` |
| `vulnfrog triage <CVE-ID>` or `--package <name> [--version-lt <ver>]` / `--image` / `--service` / `--port` | Per-host CVE / zero-day exploitability verdict |
| `vulnfrog inventory <packages\|containers\|services> [--q <text>]` | Search indexed packages, container images, or active services |
| `vulnfrog compliance [summary\|poam\|oscal] [--out FILE] [--tag k=v]... [--include-verified] [--columns col1,col2,...]` | NIST 800-53 / FedRAMP ConMon summary, POA&M CSV, or OSCAL JSON export; `--include-verified` adds opt-in verified closure rows to `poam`/`oscal` (not `summary`), and `--columns` projects an ordered subset of the 12 approved POA&M columns for `poam` |
| `vulnfrog logs [--limit N]` | Query the archived security log store |
| `vulnfrog fim` | File integrity summary, monitored paths, and recent changes |
| `vulnfrog runtime` | eBPF runtime detection summary and active signatures |
| `vulnfrog runtime baselines list\|show\|promote\|freeze\|delete [--json]` | Manage Hub-side deterministic eBPF workload auto-baselines (`list [--host HOST] [--status learning\|candidate\|active\|frozen] [--limit N]`, `show ID`, `promote ID`, `freeze ID`, `delete ID`); lifecycle is `learning -> candidate -> active -> frozen` with poisoning guardrails and non-suppressible hard-invariant `CRITICAL` guardrails |
| `vulnfrog cloud import\|posture\|snapshots [--json]` | Import read-only cloud posture snapshots and inspect correlated cloud-to-host posture: `import --file FILE [--provider aws\|gcp\|azure] [--account-id ID] [--region REGION]`, `posture [--provider ...]`, and `snapshots [--provider ...] [--account-id ID] [--limit N] [--offset N]` |
| `vulnfrog crypto [--host <id\|hostname>] [--tag k=v]...` | Fleet cryptographic bill of materials, split PQC readiness (`kex_ready`, `signature_ready`, `library_ready`), legacy TLS, weak certificates, and SSH key-exchange posture |
| `vulnfrog crypto cbom [--host <id\|hostname>] [--tag k=v]... [--output FILE]` | Export the fleet CycloneDX 1.6 CBOM JSON (requires `compliance:export` and `hosts:read`); `--host` and `--tag` filter the export |
| `vulnfrog audit [--action <a>] [--actor <who>] [--q <text>] [--since <dur>]` | Query the workspace governance audit trail and delivery history |
| `vulnfrog policy get\|set` | Read or update the workspace policy: triage prompt (`--default-triage-prompt`, `--prompt-file`), canary paths (`--canary-paths`, `--canary-path`), runtime allowlist, fapolicyd policy, compliance baseline, `--min-alert-severity` (floor), `--alert-severity` (default), `--enforce-min-alert-severity`, `--alert-cooldown`, `--cert-warn-days`, `--cert-high-days`, `--heartbeat-offline`, `--enable-osv`, `--fedramp-mode`, `--storm-window`/`--storm-threshold`/`--storm-pause`, `--notification-max-attempts`, `--notification-retry-seconds`, `--verification-freshness-minutes`, `--sla-kev-days`/`--sla-critical-days`/`--sla-high-days`/`--sla-medium-days`/`--sla-low-days`/`--sla-due-soon-days`, `--scan-fail-on`/`--scan-fail-on-kev`/`--scan-fail-on-unknown`/`--scan-exceptions-file`, `--additional-sensitive-port`, `--ssh-failed-threshold`, `--ssh-quiet-hours`, `--require-suppression-reason`, and `--max-suppression-hours` |
| `vulnfrog enroll command [--token] [--enable-logs] [--enable-ebpf] [--tag k=v]...` | Print a one-line audited install command for a new host (zero-secret pairing by default; `--token` mints a one-time token without `--pair`) |
| `vulnfrog enroll create [--label <name>] [--ttl 15m]` | Issue a one-time enrollment token (default 15m) and print both env-token and `--pair` install commands |
| `vulnfrog enroll list` | List outstanding enrollment tokens |
| `vulnfrog enroll pending [--status pending\|all] [--json]` | List zero-secret pairing requests waiting for operator approval |
| `vulnfrog enroll ssh <user@host> [user@host2 ...] [--ssh-port N] [--ssh-identity FILE] [--tag k=v]... [--enable-logs] [--enable-ebpf] [--agent-tls-min-version 1.2\|1.3] [--enable-auto-upgrade[=true\|false]] [--upgrade-wave canary\|standard\|late] [--upgrade-pubkey FILE\|PEM] [--upgrade] [--replace-agent-config] [--no-wait] [--dry-run]` | Install, configure, and enroll Linux hosts over SSH, then wait for the first authoritative snapshot and print a host risk brief (refuses loopback or plaintext non-loopback server URLs). Re-runs and `--upgrade` preserve existing `/etc/vulnfrog/agent.yaml`, the systemd unit, host token, and sensor drop-ins by default (a plain re-run keeps an already-installed binary and restarts the service, while `--upgrade` with no provisioning flags refreshes only the binary); passing explicit provisioning flags performs a validated surgical YAML merge with an `agent.yaml.bak` backup and TLS 1.3 downgrade protection, `--enable-auto-upgrade` installs/enables the separate upgrade unit and timer (existing pins are always preserved before binary replacement), and `--replace-agent-config` opts into full config replacement and disables a previously enabled timer when auto-upgrade is not enabled in the new config |
| `vulnfrog enroll approve <PAIR-CODE> [--workspace <ws>] [--wait]` | Approve a pairing request and register the host (`--wait` waits up to 20s for the first snapshot and prints a risk brief) |
| `vulnfrog enroll reject <PAIR-CODE>` | Reject a pending pairing request |
| `vulnfrog webhooks list\|create\|update\|delete\|test\|deliveries` | Manage unified signed webhooks: URL, `--payload-format native\|compact\|ocsf`, event subscriptions (`--events`), routing selectors (`--host-tag`, `--category`, `--clear-host-tags`, `--clear-categories`), `--min-severity`, `--cooldown`, `--max-per-hour`, `--repeat-mode cooldown\|once`, HMAC `--secret`, `--headers`, `--include-mcp-token` (HTTPS only), `--timeout`, and `--prompt-template` or `--prompt-file` |
| `vulnfrog events [--after-id ID] [--limit N] [--kind KIND]... [--host-id ID] [--min-severity S] [--format native\|ocsf]` | Pull workspace-scoped events from the cursor events API without waiting for push delivery |
| `vulnfrog cases links list\|add\|delete <case-id>` | Manage generic case external links: `list <case-id>`, `add <case-id> --provider P --external-id ID --external-url URL [--title T] [--status S]`, and `delete <case-id> <link-id>` |
| `vulnfrog mcp [--config FILE]` | Run the built-in stdio-to-HTTP MCP bridge for local MCP clients (auto-refreshing OAuth, zero `npx`) |
| `vulnfrog mcp-config --client <claude\|codex\|opencode\|antigravity\|pi\|t3-code\|hermes\|openclaw\|cursor\|windsurf\|cline\|zed> [--auth oauth\|api-key] [--transport auto\|http\|stdio] [--write] [--path file]` | Print a ready-to-paste MCP client config (`t3-code` defaults to `stdio` with OAuth auth and to `http` with `--auth api-key`; the six newer clients default to `stdio`; `--path` targets legacy or custom config paths); `--write` updates file-backed client configs in place; see [distribution/mcp-clients.md](distribution/mcp-clients.md) |
| `vulnfrog plugin <list\|verify\|pack\|install\|remove\|run>` | Manage signed offline subprocess plugins. `list [--plugin-dir DIR]`; `verify [name] [--pubkey FILE] [--plugin-dir DIR] [--allow-unsigned-dev]`; `pack <dir-or-manifest> -o FILE (--sign-key FILE \| --allow-unsigned-dev)`; `install --offline FILE (--pubkey FILE \| --allow-unsigned-dev) [--plugin-dir DIR] [--airgap]`; `remove <name> [--plugin-dir DIR]`; `run <name> (--pubkey FILE \| --allow-unsigned-dev) [--plugin-dir DIR] [--airgap] [--timeout DUR] [-- args...]` |
| `vulnfrog decoys list\|create\|delete` | Manage host-bound external decoy integrations: `list`, `create --name NAME --host-id ID [--max-events-per-minute N]`, and `delete <id>` (all write/inspect commands accept `--json`) |
| `vulnfrog grants create\|list\|revoke\|receipts` | Manage delegated JIT MCP grants: `create --subject ID [--tool name]... [--perm p]... [--host id]... [--case id]... [--ttl 5m] [--expires-at RFC3339] [--single-use[=false]] [--max-uses n]`, `list [--root id] [--parent id] [--subject ID] [--active-only] [--limit n] [--offset n]`, `revoke <grant-id> [--reason text]`, and `receipts [--grant id] [--root id] [--child ID] [--event type] [--tool name] [--outcome outcome] [--limit n] [--offset n]` |
| `vulnfrog report --out report.html` | Write a self-contained offline HTML executive report with fleet CBOM/PQC readiness, fapolicyd compliance status, and host tags |

Every read command accepts `--json` for scripting and agent use. Exports such as
`compliance poam --out poam.csv` and `compliance oscal --out oscal.json` write to
the path you choose.

The saved config holds either OAuth 2.1 tokens or an API key. `vulnfrog login` with
no key starts the device flow: the CLI prints a verification URL and user code, and
you approve it in a browser or headlessly on the server with
`vulnfrog server auth approve <USER-CODE>`. Pass `--read-only` as shorthand for
`--scope read` to request the legacy `read` scope (`*:read` plus
`compliance:export`), or `--scope` to pin granular permissions before consent. On
the consent page, the **Read-only Triage** preset is narrower than the legacy
`read` scope: it grants only requested permissions ending in `:read` (no
`compliance:export`), so pick **Authorize selected** if you need
`compliance:export`. API keys created with the legacy `read` scope likewise include
`compliance:export`. An explicit `--key` or `VULNFROG_API_KEY` overrides saved
OAuth tokens; an explicit `--url` preserves saved OAuth credentials when the
origin matches and bypasses them only when targeting a different origin. See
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
bounding set limited to `CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`, `CAP_BPF`, and
`CAP_PERFMON`, a strict read-only filesystem, and one writable state directory,
`/var/lib/vulnfrog-agent`.

Three onboarding paths are supported. **Push enrollment over SSH**
installs and enrolls Linux hosts directly from a logged-in workstation. **Mode A**
is the default for interactive pull pairing: no secret ever crosses the shell.
**Mode B** uses a one-time, 15-minute enrollment token for automation and fleet
tooling. All paths accept repeatable `--tag k=v` baseline tags, and pull modes can
be started from the generated command:

```bash
vulnfrog enroll command --enable-logs --enable-ebpf --tag env=prod --tag role=web
```

MCP clients can call `get_agent_install_command` for the same command, then
`approve_pairing` once the host displays its code.

### Push enrollment over SSH

`vulnfrog enroll ssh` reaches Linux hosts over SSH, verifies the agent binary
checksum, installs and configures the service, enrolls with a single-use 15m
token, preserves an existing token on re-runs, and then waits for the first
authoritative snapshot to print a host risk brief:

```bash
# Enroll multiple hosts with tags and log collection
vulnfrog enroll ssh ops@web-1 ops@db-1 --tag env=prod --enable-logs

# Enroll a host with eBPF and TLS 1.3 minimum
vulnfrog enroll ssh ops@edge-1 --enable-ebpf --agent-tls-min-version 1.3

# Preview the per-host plan without running or writing anything
vulnfrog enroll ssh --dry-run ops@app-1

# Refresh the binary and preserve existing agent.yaml, unit, token, and drop-ins
vulnfrog enroll ssh --upgrade ops@web-1

# Explicit provisioning flags apply a validated surgical YAML merge (agent.yaml.bak backup)
vulnfrog enroll ssh --upgrade --enable-logs --tag env=prod ops@web-1

# Opt into full config replacement (rewrites agent.yaml, unit, and sensor drop-ins)
vulnfrog enroll ssh --upgrade --replace-agent-config ops@web-1

# Non-blocking JSON output for automation
vulnfrog enroll ssh --no-wait --json --tag env=staging ops@stage-1
```

`vulnfrog enroll ssh` verifies binary checksums, installs and configures the
service, enrolls with a single-use 15m token, preserves an existing host token on
re-runs, and waits for the first authoritative snapshot before printing a host
risk brief. Re-runs and `--upgrade` preserve existing
`/etc/vulnfrog/agent.yaml`, the systemd unit, host token, and systemd sensor
drop-ins byte-for-byte by default: a plain re-run keeps an already-installed
binary and restarts the service, while `--upgrade` with no provisioning flags
refreshes only the agent binary. Passing explicit
provisioning flags performs a validated surgical YAML merge into `agent.yaml`
(writing `agent.yaml.bak` with mode `0600` first and rejecting accidental TLS
1.3 to 1.2 downgrades unless explicitly requested); `--replace-agent-config`
opts into full config replacement and refreshes the unit and sensor drop-ins.

Provisioning flag parity is shared across `enroll ssh`, `setup --deploy` (under
`--agent-*` names), `/install.sh`, and `vulnfrog-agent run`: `--fast-interval`
(alias for `--interval`), `--heartbeat`, `--inventory-interval`,
`--logs-interval`, `--runtime-interval`, `--log-path auth|audit|firewall=PATH`,
`--journald-fallback`, `--log-max-bytes`, `--log-max-events`,
`--use-default-tls-paths`, `--log-cursor`, `--fim-path`, `--canary-path`,
`--tls-paths`, `--tls-endpoints`, `--docker-socket`, `--podman-socket`,
`--retain-process-args`, `--enable-logs`, `--enable-ebpf`, and `--tag`. The
install surfaces (`enroll ssh`, `setup --deploy`, and `/install.sh`, where
`--reconfigure` aliases `--replace-agent-config`) also accept
`--replace-agent-config`. For example, pass
`--log-path auth=/var/log/auth.log --journald-fallback=false
--log-max-bytes 65536 --log-max-events 200 --use-default-tls-paths=false
--log-cursor /var/lib/vulnfrog-agent/logs.cursor`.

`--dry-run` prints the per-host plan without running or writing anything.
`--upgrade` refreshes the agent binary on the remote host. `--tag`,
`--enable-logs`, `--enable-ebpf`, and `--agent-tls-min-version` set baseline tags,
collectors, and the agent TLS minimum; `--ssh-port` and `--ssh-identity` select
custom SSH access; `--no-wait` skips the snapshot wait and `--json` emits
structured results. The command refuses loopback server URLs and plaintext
non-loopback server URLs so a remote host never enrolls against an unreachable or
unencrypted endpoint.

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
   only pending pairing state (`pairing_id`, `poll_secret`, pairing code, server
   URL, tags, expiry, and polling interval, never the host token); the next
   `vulnfrog-agent run` polls in the background and persists the host token when
   an operator approves the code.
   `/install.sh --pair` uses this non-blocking path under systemd.

2. **Approve on the server.** Pairing requests expire after 15 minutes.

   ```bash
   vulnfrog enroll pending                       # human-readable queue
   vulnfrog enroll pending --json               # automation
   vulnfrog enroll approve PAIR-7K4M            # current workspace
   vulnfrog enroll approve PAIR-7K4M --wait     # wait up to 20s for first snapshot + risk brief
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
   ... | sudo sh -s -- --fast-interval 5m --heartbeat 30s --enable-logs --enable-ebpf \
     --log-path auth=/var/log/auth.log --log-path audit=/var/log/audit/audit.log \
     --journald-fallback=false --log-max-bytes 65536 --log-max-events 200 \
     --use-default-tls-paths=false --log-cursor /var/lib/vulnfrog-agent/logs.cursor \
     --fim-path /etc/nginx/nginx.conf --fim-path /etc/systemd/system/app.service \
     --canary-path /etc/vulnfrog/canary-creds.txt \
     --tls-paths '/etc/ssl/certs/vulnfrog-*.pem' --tls-endpoints vulnfrog.example.com:443 \
     --tag role=web --sha256 <hex>
   ```

   `--sha256` or `--checksums-url` pin the expected binary; `--skip-checksum` is
   available but not recommended. `/install.sh` is safe to re-run and upgrade:
   an existing `/etc/vulnfrog/agent.yaml` is preserved byte-for-byte along with
   the systemd unit, host token, and sensor drop-ins unless
   `--replace-agent-config` (alias `--reconfigure`) is passed. Passing
   provisioning flags without `--replace-agent-config` prints a preservation
   notice; `--replace-agent-config` writes `agent.yaml.bak` (`0600`) before
   rewriting and keeps an existing TLS 1.3 minimum (detected YAML-aware from
   top-level, nested `agent:`, or flow-style `tls_min_version`) when
   `--tls-min-version` / `--agent-tls-min-version` is omitted; if the existing
   value cannot be determined it fails closed unless `--tls-min-version` is
   passed explicitly. The full
   provisioning flag set (including `--fast-interval`, `--log-path`,
   `--journald-fallback`, `--log-max-bytes`, `--log-max-events`,
   `--use-default-tls-paths`, `--log-cursor`, `--fim-path`, `--canary-path`,
   `--tls-paths`, `--tls-endpoints`, `--docker-socket`, `--podman-socket`,
   `--retain-process-args`, `--heartbeat`, `--logs-interval`,
   `--runtime-interval`) matches `enroll ssh`, `setup --deploy` (`--agent-*`),
   and `vulnfrog-agent run`. The provisioning-only `--replace-agent-config`
   (accepted by `enroll ssh`, `setup --deploy`, and `/install.sh`) and the
   `/install.sh` alias `--reconfigure` are not `vulnfrog-agent run` flags.
   Manual install:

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

   A fuller local `/etc/vulnfrog/agent.yaml` with typed log paths, explicit TLS
   paths, FIM, and canary traps:

   ```yaml
   server_url: "https://vulnfrog.example.com"
   interval: "5m"
   inventory_interval: "60m"
   heartbeat: "60s"
   tls_min_version: "1.3"
   use_default_tls_paths: false
   tls_paths:
     - "/etc/ssl/certs/vulnfrog-*.pem"
   tls_endpoints:
     - "vulnfrog.example.com:443"
   fim_paths:
     - "/etc/passwd"
     - "/etc/ssh/sshd_config"
   canary_paths:
     - "/etc/vulnfrog/canary-creds.txt"
   logs_enabled: true
   logs:
     interval: "30s"
     cursor_file: "/var/lib/vulnfrog-agent/logs.cursor"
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

   The nested block populates `logs.auth_paths`, `logs.audit_paths`,
   `logs.firewall_paths`, `logs.journald_fallback`, `logs.max_bytes`, and
   `logs.max_events`. The flat keys emitted by `/install.sh` (`auth_log_paths`,
   `audit_log_paths`, `firewall_log_paths`, `journald_fallback`, `log_max_bytes`,
   `log_max_events`) are equivalent and both forms are accepted.

3. **Confirm the host is online** with `vulnfrog hosts`. The agent persists its
   issued token at `/var/lib/vulnfrog-agent/agent.token`, so you can remove the
   one-time `enrollment_token` from the config after the first successful run. The
   unit grants write access only to `/var/lib/vulnfrog-agent`.

Agent configuration is honored equally from `agent.yaml`, environment variables
(`VULNFROG_ENROLL_TOKEN`, `VULNFROG_FIM_PATHS`, `VULNFROG_CANARY_PATHS`,
`VULNFROG_AGENT_TAGS`, `VULNFROG_RETAIN_PROCESS_ARGS`, `VULNFROG_ENABLE_LOGS`,
`VULNFROG_ENABLE_EBPF`), command-line flags (`--fast-interval`,
`--log-path auth|audit|firewall=PATH`, `--journald-fallback`, `--log-max-bytes`,
`--log-max-events`, `--use-default-tls-paths`, `--log-cursor`, `--fim-path`,
`--canary-path`, `--tag`, `--retain-process-args`, `--enable-logs`,
`--enable-ebpf`, `--disable-ebpf`), and installer flags (`/install.sh`, `enroll ssh`, and
`setup --deploy` with `--agent-*` names). Later sources win: file, then
environment, then flags. On `v0.23.0` Linux hosts, eBPF runtime detection is
enabled by default and automatically falls back to posture-only mode when
unsupported; set `runtime.enabled: false`, `VULNFROG_ENABLE_EBPF=false`,
`--disable-ebpf`, or install `deploy/systemd/vulnfrog-agent-posture-only.conf`
to opt out. Process arguments are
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

### Agent credential rotation

Host agent tokens rotate through bounded overlapping dual-token generations,
so a host keeps authenticating while its token is replaced
without deleting the host record or losing history. For OAuth callers, the
commands require `hosts:rotate-token` in both the workspace role (`owner`,
`admin`, or a custom role with that permission; excluded from `member`, `viewer`,
and legacy `write` API keys) and OAuth consent (excluded from Fleet Operator;
choose **Authorize selected** and check `hosts:rotate-token` under
**Admin & Destructive**). Explicitly scoped `hosts:rotate-token` API keys and
legacy `admin` API keys independently authorize rotation.

| Command | Purpose |
| --- | --- |
| `vulnfrog hosts token-status <host-id>` | Show the current token generation, active state, overlap status, and previous-token expiry |
| `vulnfrog hosts rotate-token <host-id> [--grace 15m] [--token-out FILE \| --stdout] [--immediate] [--replace-pending] [--if-generation N]` | Issue the next generation. Default overlap grace is `15m`; `--grace` takes whole seconds from `60s` to `3600s`. One of `--token-out` (creates a `0600` file and refuses to overwrite) or `--stdout` is required. `--immediate` skips overlap, `--replace-pending` recovers a lost response without extending the original grace deadline, and `--if-generation N` guards against concurrent rotation. |
| `vulnfrog hosts revoke-token <host-id> (--previous \| --all --yes) [--if-generation N]` | Retire the previous generation or revoke all agent credentials immediately. Revoking all credentials disconnects the host and retains its evidence; reprovision with a fresh single-use enrollment token. |

Keep overlapping windows short, stage the new token atomically on the host with
owner-only permissions, restart `vulnfrog-agent`, and verify cutover by checking
for the new generation's `host.token.confirm` audit event (`vulnfrog audit
--action host.token.confirm --actor <host-id> --limit 5 --json`, which requires
`logs:read`), since a fresh heartbeat or snapshot can still use the previous
token during overlap and `token-status` also clears `overlap_active` on grace
expiry. Once the agent reports with the new primary token on a committed
heartbeat or snapshot, the server automatically retires the previous token;
`vulnfrog hosts revoke-token <host-id> --previous` is only for an optional
manual early cutoff before the grace deadline. See
[distribution/helm.md](distribution/helm.md#credential-rotation-and-replacement)
for the Kubernetes node flow.

### Enable runtime detection capabilities

In `v0.23.0`, eBPF runtime detection is **enabled by default**. The shipped
`deploy/systemd/vulnfrog-agent.service` grants `CAP_BPF` and `CAP_PERFMON` (plus
`CAP_DAC_READ_SEARCH` and `CAP_NET_ADMIN`), and the sensor runs automatically on
Linux 5.11+ hosts with BTF (`/sys/kernel/btf/vmlinux`) or Linux 5.8+ hosts with
`CAP_SYS_ADMIN`. When the kernel lacks BTF or the process lacks capabilities, for
example on older kernels, LXC, or unprivileged containers, the agent logs the
reason and automatically degrades to posture-only mode while the rest of the
agent keeps reporting.

Opt out explicitly on hosts that must stay posture-only with any of these
controls:

- `runtime.enabled: false` (or legacy `ebpf_enabled: false`) in `agent.yaml`
- `sudo vulnfrog-agent run --disable-ebpf ...` (or `--enable-ebpf=false`)
- `VULNFROG_ENABLE_EBPF=false` in the environment or a systemd drop-in
- install `deploy/systemd/vulnfrog-agent-posture-only.conf` as a drop-in, which
  removes the eBPF capabilities and sets `VULNFROG_ENABLE_EBPF=false`:

```bash
sudo install -d -m 0755 /etc/systemd/system/vulnfrog-agent.service.d
sudo install -m 0644 deploy/systemd/vulnfrog-agent-posture-only.conf \
  /etc/systemd/system/vulnfrog-agent.service.d/posture-only.conf
sudo systemctl daemon-reload && sudo systemctl restart vulnfrog-agent
```

The legacy opt-in drop-in `deploy/systemd/vulnfrog-agent-ebpf.conf` remains
available for older units that still ship the minimal capability set.

For Helm, use `--set agent.ebpf.enabled=false` to opt out of the default sensor.
To keep eBPF enabled with a hardened `Localhost` seccomp profile, install the
profile on every target node and add `-f deploy/helm/vulnfrog/values-ebpf.yaml`.
See the [Helm guide](distribution/helm.md).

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
| Server override | `vulnfrog host tag <host> k=v ...`; `vulnfrog host untag <host> <key> ...`; REST `GET/PUT/PATCH /api/v1/hosts/{id}/tags` and `DELETE /api/v1/hosts/{id}/tags/{key...}`; MCP `set_host_tags` | Wins over the agent value for the same key; removing a tag deletes the key (if the agent still reports it, the baseline reappears on the next snapshot) |

Keys are 1-64 bytes from `A-Z a-z 0-9 . _ : / + -`; values are up to 128 characters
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

> **Upgrading from v0.10.1:** v0.10.2 removes the old `hub` naming cleanly: rename
> top-level `hub:` → `server:` in `server.yaml`, `hub_url` → `server_url` in
> `agent.yaml` and `~/.config/vulnfrog/config.yaml`, `VULNFROG_HUB_URL` →
> `VULNFROG_URL` (CLI) / `VULNFROG_SERVER_URL` (agent), and `--hub` → `--server`.

## Agent upgrades and version drift

For script installs, preview the CLI upgrade before applying it:

```bash
vulnfrog upgrade --version latest --dry-run --json
vulnfrog upgrade --version v0.23.0 --verify-signature
sudo vulnfrog-agent upgrade --config /etc/vulnfrog/agent.yaml --restart --verify-signature
```

Hub-side agent mirroring publishes verified agent binaries and raw upstream release metadata into the Hub `/agent/` directory. Official GitHub Releases are verified with keyless Cosign (`SHA256SUMS.sigstore.json`, matching `.github/workflows/release.yml`). Use the same command to upgrade the Hub and refresh its agent mirror:

```bash
sudo vulnfrog upgrade --mirror-agents --restart
sudo vulnfrog upgrade --mirror-agents --restart --agent-mirror-dir /opt/vulnfrog/agent-bin

# operator-managed ECDSA P-256 channel (requires separately signed release infrastructure)
sudo vulnfrog upgrade --mirror-agents --restart --agent-mirror-dir /opt/vulnfrog/agent-bin --release-pubkey /etc/vulnfrog/release.pub
```

The mirror uses atomic generation directories under `server.agent_binary_dir` (default `/var/lib/vulnfrog/agent-bin`), preserves raw `SHA256SUMS` verbatim, keeps the current and previous generation, and serializes all Hub upgrades and `setup --deploy` uploads with `flock` on `<mirror-dir>/mirror.lock`. `setup --deploy` hardens `/var/lib/vulnfrog/agent-bin` to `root:vulnfrog` mode `0750` with `root:vulnfrog` mode `0644` files, so the `vulnfrog` server process can serve the mirror read-only and cannot overwrite it. Operators who want strict root-only confinement of the mirror parent can set a root-owned `server.agent_binary_dir` such as `/opt/vulnfrog/agent-bin` or `/etc/vulnfrog/agent-bin`.

`vulnfrog enroll ssh --upgrade` refreshes the agent binary and
preserves existing `/etc/vulnfrog/agent.yaml`, the systemd unit, host token, and
sensor drop-ins by default. Passing explicit provisioning flags such as
`--fim-path`, `--canary-path`, `--enable-logs`, or `--tag env=prod` performs a
validated surgical YAML merge (with an `agent.yaml.bak` backup and TLS 1.3
downgrade protection), and `--replace-agent-config` opts into full config
replacement. Existing `auto_upgrade` and `upgrade_pubkey` pins are read from
`/etc/vulnfrog/agent.yaml` before the binary is replaced, including on flagless
`--upgrade` reruns and merge or replace transitions. An existing ECDSA pin
continues to verify the binary transaction and is never replaced by Cosign, and
an existing `auto_upgrade: true` requires Cosign verification even when the
transition disables auto-upgrade. Official GitHub Releases examples verify with
Cosign:

```bash
vulnfrog enroll ssh --upgrade ops@web-1
vulnfrog enroll ssh --upgrade --enable-logs --tag env=prod ops@web-1
vulnfrog enroll ssh --upgrade --enable-auto-upgrade --upgrade-wave standard ops@web-1
vulnfrog enroll ssh --upgrade --replace-agent-config ops@web-1

# operator-managed ECDSA P-256 channel (requires separately signed release infrastructure)
vulnfrog enroll ssh --upgrade --enable-auto-upgrade --upgrade-wave standard --upgrade-pubkey /etc/vulnfrog/release.pub ops@web-1
```

`sudo vulnfrog-agent upgrade --config /etc/vulnfrog/agent.yaml --restart`
remains the direct host-side binary-only upgrade command; use `--restart` when
upgrading a running service. For package installs, use your
package manager for upgrades and removal. For script installs, run `sh install.sh --uninstall`
with the public CLI installer or `.\install.ps1 -Uninstall` on Windows. For the Linux
agent, use the installer from **your server** instead:

```bash
curl -fsSL https://vulnfrog.example.com/install.sh -o agent-install.sh
sudo sh agent-install.sh --upgrade
```

To remove the agent instead, run `sudo sh agent-install.sh --uninstall`. Add
`--purge` only if you also want to delete local configuration and state.

### Opt-in cryptographically pinned auto-upgrade

Automatic agent upgrades are off by default and require two local root-owned opt-ins: set `auto_upgrade: true` in `/etc/vulnfrog/agent.yaml` and install/enable the separate `vulnfrog-agent-upgrade.timer` systemd unit. `VULNFROG_AUTO_UPGRADE` can only disable auto-upgrade and cannot enable it. The timer runs `vulnfrog-agent upgrade --auto --config /etc/vulnfrog/agent.yaml` from the hardened, oneshot `vulnfrog-agent-upgrade.service`, which is separate from `vulnfrog-agent.service`; the running daemon unit keeps `ProtectSystem=strict`, stays immutable, and never upgrades itself. A timer run with `auto_upgrade: false` is a no-op.

SSH provisioning exposes the matching flags: `--enable-auto-upgrade` (with the `agent-` prefix under `vulnfrog setup --deploy`), `--upgrade-wave`, and `--upgrade-pubkey` (supplied as an inline PEM string or path). `setup --deploy` and `enroll ssh` stage `vulnfrog-agent-upgrade.service` and `vulnfrog-agent-upgrade.timer` (mode `0644`) and enable the timer when auto-upgrade is turned on; replacing a config without enabling auto-upgrade disables and removes both units, and ordinary reruns preserve any existing timer and pins. Reusing an existing agent binary that predates `--auto` fails with explicit remediation instead of silently ignoring the requested timer.

Choose one cryptographic pinning mode:

- **Cosign keyless OIDC (official GitHub Releases):** this is the default verification path for official GitHub Releases. Without an ECDSA pin, verification requires `SHA256SUMS.sigstore.json` (matching `.github/workflows/release.yml`) signed by Vulnfrog's GitHub Actions release workflow OIDC identity and pinned to the exact release tag. Cosign is an external binary outside Go's FIPS 140-3 module boundary.
- **ECDSA P-256 (operator-managed / enterprise / air-gapped channel, pure-Go FIPS 140-3):** this channel requires separately signed release infrastructure. Configure `upgrade_pubkey` with a PEM public key or trusted absolute path. Upgrade verification requires `SHA256SUMS.sig` (raw DER or base64) and the signed `# vulnfrog-release: vX.Y.Z` header over the raw `SHA256SUMS` bytes, and rejects unsigned releases. Strict modes (`--auto` and `--from-server`) bind the release version before executing a staged binary. Cosign is never substituted when an ECDSA pin is configured. SSH and `setup --deploy` binary installation verifies the pinned key is ECDSA P-256 before signature verification.

Auto-upgrade enforces rollout waves (`canary` 0h, `standard` 24h, `late` 72h) using the mirror's `published_at` hint, strict monotonic SemVer anti-downgrade, ELF and compiled-version smoke checks before swap, an atomic host-local `flock` on `/var/lib/vulnfrog-agent-upgrade/upgrade.lock`, and self-health restart verification with automatic rollback to the previous binary. Releases that fail smoke tests or post-restart health checks are recorded in `/var/lib/vulnfrog-agent-upgrade/state.json` and suppressed on later `--auto` runs. The Hub remains an untrusted mirror and version hint: it has no API, heartbeat, or config channel that can enable auto-upgrade, change pins or waves, or push unverified binaries. Every Hub-sourced upgrade authenticates `SHA256SUMS` against the local pin before downloading.

### Direct upgrades and version drift

`vulnfrog status` compares every host's reported `agent_version` with the server
version and prints a `Version Drift` line when they differ. Use
`vulnfrog hosts --filter drift` (or `--json`) to list only drifted hosts, then
upgrade them with the agent's opt-in, verified upgrade command:

```bash
sudo vulnfrog-agent upgrade --from-server --restart
sudo vulnfrog-agent upgrade --version latest
sudo vulnfrog-agent upgrade --version v0.23.0 --dry-run   # verify without replacing
sudo vulnfrog-agent upgrade --download-url https://mirror.example/vulnfrog-agent
sudo vulnfrog-agent upgrade --sha256 <64-hex-digest>      # explicit digest / pinned mirror
sudo vulnfrog-agent upgrade --download-url http://mirror.internal/vulnfrog-agent \
  --sha256 <64-hex-digest>                                # plaintext requires the digest
sudo vulnfrog-agent upgrade --insecure --sha256 <64-hex-digest>   # requires explicit digest
```

The command downloads `vulnfrog-agent-<os>-<arch>`, verifies the SHA-256 digest from
`SHA256SUMS` (or `--sha256`), confirms the payload is an ELF (Linux) or Mach-O
(macOS) executable, then atomically renames it over the target under the unified host lock. A checksum or magic
mismatch leaves the existing binary untouched. `--dry-run` stops after verification.
`--insecure` fails closed unless `--sha256` is supplied, and a non-loopback
plaintext `http://` download also requires an explicit digest; `SHA256SUMS` is not
auto-trusted over unverified transport. `--from-server` fetches strictly from the Hub `/agent/` mirror and requires fail-closed cryptographic verification (ECDSA P-256 or Cosign) with no GitHub fallback. Implicit Hub discovery for the default `latest` version also requires cryptographic verification. `--verify-signature` verifies `SHA256SUMS` against `SHA256SUMS.sigstore.json` (requires `cosign` on `PATH` and cannot be combined with `--sha256`). `--rollback-on-fail` implies `--restart`, smoke-tests the staged binary, and rolls back automatically when health checks fail.

### Trust boundary and deployment scope

Executing a freshly downloaded `<hub>/install.sh` (including piping it to `sudo sh` or re-running it for upgrades) trusts the Hub on every invocation, not only at initial bootstrap time, because every invocation executes a newly fetched script. Hosts requiring Zero Hub-to-Host RCE should use `vulnfrog-agent upgrade --auto` or `--from-server` after a trusted bootstrap, signed `.deb`/`.rpm` packages, verified GitHub Release installers/binaries, or `vulnfrog enroll ssh` from a trusted operator workstation with cryptographic verification enabled. Auto-upgrade targets script and SSH installed Linux hosts at `/usr/local/bin/vulnfrog-agent`; package-managed installations at `/usr/bin/vulnfrog-agent` should use the system package manager instead. `published_at` in `/agent/version` is an operational rollout-pacing hint for honest Hub upgrades, not a security boundary against a compromised Hub (which can also withhold updates). Package signature installs and Git/release verification remain the trust root for the binaries themselves.

**SELinux and fapolicyd-enforcing hosts.** SELinux enforcing domains must permit execution of staged binaries and replacement under `/usr/local/bin`, and `fapolicyd` identifies programs by path and hash, so a replaced binary is untrusted until the allowlist is refreshed. After initial install or any `vulnfrog-agent upgrade` (including auto-upgrade), trust the new binary before restarting when fapolicyd is enforcing:

```bash
sudo fapolicyd-cli --file add /usr/local/bin/vulnfrog-agent && sudo fapolicyd-cli --update
```

Without this step the agent may fail to start while fapolicyd remains enforcing;
`vulnfrog status` then shows the host as offline or version-drifted until the binary
is trusted. Auto-upgrade records failed releases and rolls back when the restarted agent cannot stay healthy.

## MCP client configuration

Point any Streamable HTTP MCP client at your Vulnfrog Server:

```text
https://vulnfrog.example.com/mcp
```

OAuth 2.1 is the default; the client discovers the authorization server on first
connect, so the config needs only the URL. Both consent pages group requested
permissions into **Read & Inventory**, **Operations & Triage**, and **Admin &
Destructive** checkboxes; the **Read-only Triage** preset grants only requested
permissions ending in `:read` (no `compliance:export`), while `vulnfrog login
--read-only` is only shorthand for `--scope read` (the legacy `read` scope, which
also includes `compliance:export`), and the server enforces a fail-closed
intersection with workspace RBAC. Generate a ready-to-paste config, or let the CLI
update the client config in place with `--write` (it detects the platform's config
path, backs up the file, and preserves unrelated entries):

`vulnfrog mcp-config` supports `claude`, `codex`, `opencode`, `antigravity`,
`pi`, and `t3-code`, plus six additional clients: `hermes`,
`openclaw`, `cursor`, `windsurf`, `cline`, and `zed`. Each client has its own
default transport and config format; see
[distribution/mcp-clients.md](distribution/mcp-clients.md) for the full matrix,
URL validation rules, API-key environment handling, and safe-write rules.

```bash
vulnfrog mcp-config --client claude         # print OAuth 2.1 config (default)
vulnfrog mcp-config --write --client claude # update the Claude config in place
vulnfrog mcp-config --write --client codex
vulnfrog mcp-config --client opencode
vulnfrog mcp-config --client antigravity
vulnfrog mcp-config --client pi
vulnfrog mcp-config --client t3-code        # stdio bridge (default for t3-code with OAuth)
vulnfrog mcp-config --client t3-code --transport http
vulnfrog mcp-config --client codex --auth api-key
# Additional clients:
vulnfrog mcp-config --write --client hermes --auth api-key
vulnfrog mcp-config --client openclaw --auth api-key
vulnfrog mcp-config --write --client cursor --auth api-key
vulnfrog mcp-config --write --client windsurf --transport http --auth api-key
vulnfrog mcp-config --write --client cline
vulnfrog mcp-config --write --client zed --transport stdio --auth api-key
```

`vulnfrog mcp` bridges a local stdio MCP client to `<base_url>/mcp` over HTTPS
with FIPS-safe TLS 1.2+ (1.3 preferred) + PQC. OAuth 2.1 refresh uses a
cross-process lock, so concurrent agents never reuse a rotated refresh token and
trigger revocation. `t3-code` defaults to the native `vulnfrog mcp` stdio bridge
(`--transport stdio`, resolving the installed `vulnfrog` binary to its absolute
path with `args: ["mcp"]`) when logged in with OAuth (the default `--auth oauth`);
sign in once with `vulnfrog login <server-url>`. With `--auth api-key`, `t3-code`
defaults to Streamable HTTP at `/mcp` instead; pass `--transport stdio` explicitly
to keep the bridge with an API key. The stdio transport is also available for
`claude`, `codex`, `opencode`, `antigravity`, and `pi`; the six newer clients
default to it, and `--transport http` selects direct Streamable HTTP OAuth or API
keys.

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

T3 Code (**Settings -> MCP Servers**, or ask your T3 Code agent to call `t3_mcp_server_update`; do not edit provider-local `mcp_config.json` or `settings.json` directly when running inside T3 Code, then sign in with OAuth 2.1 in Settings -> MCP Servers):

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

Once connected, invoke the **`onboard_workspace`** MCP prompt: `onboard_workspace`,
`add_server`, `setup_webhooks`, and `triage_fleet` are **MCP prompts**
served via `prompts/list` and `prompts/get`, not MCP tools in `tools/list`. Use your
client's `/mcp` or slash-command prompt picker (or call `prompts/get` directly);
asking an agent to call them as tools fails in clients that don't expose MCP prompts
automatically. If your client is tool-only, ask your agent to start with
`get_fleet_overview`, `list_hosts`, and `get_policy` to guide workspace setup. The
companion prompts `add_server`, `setup_webhooks`, and `triage_fleet` cover
host enrollment, signed webhook setup, and fleet triage. The full tool and prompt reference,
plus the portable agent skill, is in [SKILL.md](../SKILL.md).

| Prompt | What it does | Arguments |
| --- | --- | --- |
| `onboard_workspace` | Answer-first, batchable, read-only-safe workspace onboarding: reports fleet state first, batches setup preferences into 1-2 turns (baseline, `fapolicyd_policy`, eBPF/logs/canaries, tags, signed webhooks, enrollment), and notes server-side log retention as optional | `workspace?` |
| `add_server` | Guided remote Linux host enrollment with tailored `/install.sh` flags, `--tag` pairs, and `PAIR-XXXX` approval | `hostname?`, `tags?`, `enable_ebpf?`, `enable_logs?` |
| `setup_webhooks` | Configure unified signed webhooks (`payload_format`, routing, `repeat_mode`, `include_mcp_token`) and test delivery | `workspace?` |
| `triage_fleet` | Prioritized fleet triage across posture, findings, attack surface, CVEs, compliance, crypto, and runtime telemetry | `tags?`, `cve_id?` |

The server exposes 48 tools, including `list_hosts`, `get_host_detail`,
`get_fleet_overview`, `get_attack_surface`, `get_attack_paths`, `explain_host_risk`,
`search_inventory`, `assess_cve`, `list_findings`, `get_host_drift`,
`get_compliance_summary`, `get_crypto_posture`, `export_poam`,
`query_security_logs`, `query_audit_log`, `verify_audit_log`, `get_fim_status`, `get_runtime_summary`,
`query_runtime_events`, `get_agent_install_command`,
`set_host_tags`, `suppress_finding`, `unsuppress_finding`, `list_webhooks`,
`upsert_webhook`, `delete_webhook`, `test_webhook`, `list_webhook_deliveries`,
`get_policy`, `update_policy`, `list_pending_pairings`, `approve_pairing`,
`reject_pairing`, `list_workspaces`, `list_roles`, `list_members`,
`list_cases`, `get_case`, `update_case`, `link_case_change`,
`list_k8s_clusters`, `get_k8s_posture`, `get_k8s_attack_paths`,
`list_oci_images`, `get_oci_image_findings`, `list_risk_acceptances`,
`create_risk_acceptance`, and `revoke_risk_acceptance`. For the permissions
each tool requires, see
[AUTHENTICATION.md](AUTHENTICATION.md#roles-and-permissions).

### Delegated just-in-time MCP grants

`vulnfrog grants` mints short-lived, strictly attenuated child MCP credentials
(`vfg_` prefix) for subagents instead of sharing a user OAuth token or API key.
`vulnfrog grants create --subject reviewer --tool list_findings --tool get_case
--perm findings:read --host host-123 --ttl 5m` returns the grant, the one-time
token (shown once, stored hashed), and an immutable mint receipt. Child grants can
be further narrowed to depth 4 and never exceed the parent tool allowlist,
permission ceiling, resource scope, expiry, or remaining uses; revocation cascades
to all descendants. The token is accepted only on `/mcp` (and on the delegation
mint endpoint), never on general REST API routes; it advertises only allowed
tools in `tools/list`, supports single-use or `--max-uses`, and records every
mint, allowed use, denial, and revocation in the append-only
`delegation_receipts` table linked to the workspace governance audit chain. See
[AUTHENTICATION.md](AUTHENTICATION.md#delegated-just-in-time-mcp-grants) for the
full model and REST/CLI fields.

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
enum/rule metadata only: never hostnames, evidence, command lines, or secrets.
Opaque AES-GCM cursors bind the workspace, canonical principal, event name, and
arguments, so a cursor cannot be replayed across workspaces or principals.

`events/stream` keeps a live SSE stream open with heartbeats every 30s by
default (clamped to 10-45s between configured values). Concurrency quotas are 8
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
