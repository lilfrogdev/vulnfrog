# Vulnfrog

**Open-source, self-hosted security posture for the Linux servers you actually run.**

`v0.3` · Apache-2.0 · self-hosted · MCP-native

Vulnfrog collects what is really exposed on your Linux hosts, correlates it into
attack paths, tracks drift over time, sends alerts, and exposes the whole
model to Claude Code, Codex, Antigravity, OpenCode, and any other MCP client.

No SaaS control plane. No inbound port on monitored hosts. No remote shell.
Just a small read-only collector and a single-binary hub.

[Quickstart](#quickstart) · [Enroll a server](#enroll-a-linux-server) ·
[MCP](#connect-ai-agents-via-mcp) · [Security](#security-model) ·
[Configuration](#configuration)

## Why Vulnfrog

- **Exposure-first.** Know which sockets are public, which process owns them,
  whether the firewall actually covers them, and whether a container is behind
  them.
- **Attack paths, not noise.** A public Docker API plus a privileged
  container is a different problem from either fact alone. Vulnfrog scores the
  combination.
- **Drift monitoring.** See when a port opens, an SSH setting changes, a
  container gains privileges, or a certificate is replaced.
- **FedRAMP & NIST 800-53 Rev 5 ConMon.** Read-only collection of FIPS 140-3
  mode, auditd, AppArmor/SELinux, sysctls, SSH crypto, accounts, time sync, and
  auto-update state; deterministic NIST 800-53 Rev 5 control mapping; FedRAMP
  ConMon remediation SLAs (15d KEV, 30d Critical/High, 90d Medium, 180d Low);
  one-click POA&M CSV and NIST OSCAL 1.1.2 JSON exports; native Go FIPS 140-3
  builds; and air-gapped offline advisory/KEV/EPSS bundles.
- **MCP-native.** Every host, finding, drift event, suppression, alert channel,
  and policy is available to AI agents through a scoped Streamable HTTP MCP
  server.
- **Read-only by design.** The agent reports state; it does not accept commands
  from the hub and does not mutate the host.
- **One binary, zero CGo.** The hub embeds the React UI and uses pure-Go SQLite.
  Deploy it with a binary and a database file.

Vulnfrog is Apache-2.0 licensed and built for teams and self-hosters running Linux
servers—bare metal, cloud instances, VMs, on-prem, or homelabs—without the weight
of an enterprise security platform.

## Architecture

```text
 Linux Server                       Your hub
┌──────────────────────┐  HTTPS    ┌──────────────────────────────────┐
│ vulnfrog-agent       │ ────────► │ vulnfrog-hub                     │
│ read-only collectors │ snapshot  │ REST API · React UI · MCP · SQLite│
└──────────────────────┘           └──────────────┬───────────────────┘
                                                  │ alerts
                                     Discord / Slack / Telegram /
                                     email / webhook
                                                  │ MCP over HTTPS
                                     Claude Code · Codex · Antigravity ·
                                     OpenCode · your agent
```

| Component | What it does |
| --- | --- |
| `vulnfrog-agent` | Static Go binary on each host. Collects listening sockets, firewall posture, SSH config, Docker posture, packages, TLS certificates, and host metadata. Sends snapshots and heartbeats outbound over HTTPS. |
| `vulnfrog-hub` | Single Go binary with an embedded React UI and pure-Go SQLite. Stores workspaces, hosts, snapshots, findings, suppressions, drift, alerts, API keys, and policy. Serves REST, the UI, and `/mcp`. |

The hub evaluates findings and drift from each new snapshot. Agents are
pull-free: the hub never opens a connection to a monitored host.

## Quickstart

Requirements for building from source:

- Go 1.26.2+
- Node.js 22+ and pnpm 11 (the web UI is embedded into the hub)
- Docker (optional)

### Run the demo

```bash
make demo
```

This builds the web UI and both binaries, then starts a seeded demo fleet at
<http://localhost:8080>. No host or enrollment token is required; the demo
admin credentials and a demo API key are printed to the terminal.

### Run with Docker

```bash
docker build -t vulnfrog .
docker run --rm -p 8080:8080 \
  -v vulnfrog-data:/data \
  -e VULNFROG_SESSION_SECRET="$(openssl rand -hex 32)" \
  vulnfrog
```

Open <http://localhost:8080> and create the initial admin user. The image is
distroless, runs as non-root, and keeps its database in the `/data` volume.

### Build and run locally

```bash
make build
./bin/vulnfrog-hub --demo
# or, for a real deployment:
./bin/vulnfrog-hub --config /etc/vulnfrog/hub.yaml
```

| Target | Result |
| --- | --- |
| `make build` | `bin/vulnfrog-hub` and `bin/vulnfrog-agent` for the current platform |
| `make build-linux` | `linux/amd64` and `linux/arm64` binaries for both components |
| `make build-fips` | `bin/vulnfrog-hub-fips` and `bin/vulnfrog-agent-fips` using native Go 1.26 FIPS 140-3 (`GOFIPS140=v1.0.0`, `CGO_ENABLED=0`) |
| `make build-linux-fips` | `linux/amd64` and `linux/arm64` FIPS 140-3 binaries for both components |
| `make test` | `go vet`, Go tests, and the web TypeScript check |
| `make demo` | Builds everything and runs the hub with demo data |
| `make clean` | Removes `bin/` and the generated web build |

## Enroll a Linux Server

The agent needs host visibility. Its systemd unit runs it as root with a
capability bounding set limited to `CAP_DAC_READ_SEARCH` and `CAP_NET_ADMIN`,
a strict read-only filesystem, and one writable state directory,
`/var/lib/vulnfrog-agent`.

1. **Create an enrollment token** in the hub (hosts page) or with the
   `create_enrollment_token` MCP tool. Tokens are one-time and expire.
2. **Install the agent** on the server:

   ```bash
   make build-linux   # run on your workstation
   scp bin/vulnfrog-agent-linux-amd64 root@server:/tmp/vulnfrog-agent
   ```

   ```bash
   # on the server
   sudo install -m 0755 /tmp/vulnfrog-agent /usr/local/bin/vulnfrog-agent
   sudo install -d -m 0750 /etc/vulnfrog /var/lib/vulnfrog
   sudo tee /etc/vulnfrog/agent.yaml >/dev/null <<'EOF'
   agent:
     hub_url: "https://vulnfrog.example.com"
     enrollment_token: "<ONE_TIME_TOKEN>"
   EOF
   sudo chmod 600 /etc/vulnfrog/agent.yaml
   sudo install -m 0644 deploy/systemd/vulnfrog-agent.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now vulnfrog-agent
   ```

3. **Confirm the host is online** in the hub. The agent persists its issued token
   at `/var/lib/vulnfrog/agent.token`, so you can remove the one-time
   `enrollment_token` from the config after the first successful run. The unit
   grants write access only to `/var/lib/vulnfrog`.

### Inspect a host before enrolling

`scan` collects locally and prints the snapshot as JSON. It is useful for
checking exactly what the hub will receive:

```bash
sudo ./bin/vulnfrog-agent scan --json
sudo ./bin/vulnfrog-agent version
```

## Connect AI agents via MCP

Create a scoped API key in the hub, then point any Streamable HTTP MCP client at:

```text
https://vulnfrog.example.com/mcp
Authorization: Bearer <API_KEY>
```

Use the narrowest scope that works: `read` for triage, `write` for suppressions,
alert channels, and policy changes, and `admin` only when required. Host agent
tokens are scoped to a single host and are not intended for MCP access; use a
user API key instead.

```bash
# Claude Code
claude mcp add --transport http vulnfrog https://vulnfrog.example.com/mcp \
  --header "Authorization: Bearer $VULNFROG_API_KEY"
```

```toml
# Codex: ~/.codex/config.toml
[mcp_servers.vulnfrog]
url = "https://vulnfrog.example.com/mcp"
bearer_token_env_var = "VULNFROG_API_KEY"
```

Antigravity (`~/.gemini/config/mcp_config.json` or `.agents/mcp_config.json`):

```json
{
  "mcpServers": {
    "vulnfrog": {
      "serverUrl": "https://vulnfrog.example.com/mcp",
      "headers": { "Authorization": "Bearer YOUR_API_KEY" }
    }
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
      "enabled": true,
      "headers": { "Authorization": "Bearer {env:VULNFROG_API_KEY}" }
    }
  }
}
```

The server exposes 16 tools:

`list_hosts`, `get_host_detail`, `get_attack_surface`, `search_inventory`,
`assess_cve`, `list_findings`, `get_host_drift`, `get_compliance_summary`,
`export_poam`, `create_enrollment_token`, `suppress_finding`,
`unsuppress_finding`, `list_alert_channels`, `upsert_alert_channel`,
`get_policy`, `update_policy`.

Copy [`SKILL.md`](SKILL.md) into your agent's skills directory to give it the
triage workflow, attack-path checks, suppression policy, and lockout-safe
remediation rules. The skill deliberately teaches agents to plan SSH and
firewall changes without cutting the connection they are using.

## What the agent collects

| Area | Examples |
| --- | --- |
| Host | Hostname, distro, kernel, architecture, uptime, IPs, agent version |
| Ports | Protocol, bind address, port, PID, process, user, container mapping, public exposure |
| Firewall | UFW, nftables, or iptables backend; active state; default policies; rules |
| SSH | Port, root login, password/public-key auth, empty passwords, max auth tries, allowed users |
| Docker | Containers, root/privileged flags, Docker socket mounts, host network/PID/IPC, published ports |
| Packages | Installed packages and OSV CVE matches when `enable_osv` is on |
| Compliance | FIPS 140-3 kernel mode and crypto policy, weak SSH ciphers/MACs/kex, auditd status and rules, kernel sysctls and ASLR, AppArmor/SELinux mode, extra UID 0 and empty-password counts (never `/etc/shadow` hashes), time sync, and automatic security updates |
| TLS | Local certificate paths and remote endpoints, issuer, SANs, expiry, self-signed status |
| Health | Per-collector status and errors, so missing data is visible instead of silent |

Each snapshot is fingerprinted into findings with severity, category, evidence,
remediation guidance, and correlated attack-path stages. New snapshots are diffed against the
previous one to produce drift events.

## Security model

**Agent isolation**

- Read-only collectors. The agent does not accept commands from the hub, open an
  inbound port, or modify host configuration.
- Outbound HTTPS only. Snapshots and heartbeats flow agent → hub.
- Systemd hardening: `ProtectSystem=strict`, `ProtectHome=true`,
  `NoNewPrivileges=true`, a private `/tmp`, and a capability bounding set of only
  `CAP_DAC_READ_SEARCH CAP_NET_ADMIN`.
- One writable path, `/var/lib/vulnfrog`, for the host token and local state.

**Authentication and scoping**

- Each host gets a host-scoped agent token. Tokens are stored hashed and can be
  revoked by removing the host.
- User API keys are separately hashed and scoped `read`, `write`, or `admin`.
  MCP uses the same key model as the REST API.
- Sessions use a signed cookie. Set `cookie_secure: true` and a strong
  `session_secret` behind HTTPS.
- Every host, finding, snapshot, suppression, drift event, alert, and policy is
  scoped to a workspace. Queries cannot cross workspace boundaries.

**Data handling**

- State lives in a local SQLite database. Vulnfrog has no telemetry and no
  hosted control plane.
- OSV lookups send package names, versions, and ecosystems, not hostnames or
  file contents. Set `enable_osv: false` to disable them, or `airgap_mode: true`
  to resolve only from the local offline bundle.
- Suppressions record a reason, author, and optional expiry. They do not delete
  findings.
- Do not expose demo mode publicly; it is for local evaluation.

**Network placement**

The hub speaks HTTP and expects TLS termination at a reverse proxy:

```caddyfile
vulnfrog.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Set `base_url` to the public HTTPS URL and `cookie_secure: true`. The systemd
unit runs the hub as the dedicated `vulnfrog` user with
`StateDirectory=vulnfrog`, `ProtectSystem=strict`, `NoNewPrivileges=true`, and a
private `/tmp`.

## Configuration

Copy [`vulnfrog.example.yaml`](vulnfrog.example.yaml) and keep the relevant
block in `/etc/vulnfrog/hub.yaml` or `/etc/vulnfrog/agent.yaml`.

Hub keys: `listen_addr`, `base_url`, `db_path`, `session_secret`,
`admin_email`, `admin_password`, `demo`, `cookie_secure`, `enable_osv`,
`offline_bundle_path`, `airgap_mode`.

Agent keys: `hub_url`, `agent_token`, `enrollment_token`, `interval`,
`heartbeat`, `tls_paths`, `tls_endpoints`, `docker_socket`, `tags`,
`insecure_skip_tls`.

Durations are Go duration strings such as `5m` and `60s`. Most settings can be
overridden with an environment variable:

| Component | Variables |
| --- | --- |
| Hub | `VULNFROG_LISTEN_ADDR`, `VULNFROG_BASE_URL`, `VULNFROG_DB_PATH`, `VULNFROG_SESSION_SECRET`, `VULNFROG_ADMIN_EMAIL`, `VULNFROG_ADMIN_PASSWORD`, `VULNFROG_DEMO`, `VULNFROG_COOKIE_SECURE`, `VULNFROG_ENABLE_OSV`, `VULNFROG_OFFLINE_BUNDLE`, `VULNFROG_AIRGAP_MODE` |
| Agent | `VULNFROG_HUB_URL`, `VULNFROG_AGENT_TOKEN`, `VULNFROG_ENROLLMENT_TOKEN`, `VULNFROG_INTERVAL`, `VULNFROG_HEARTBEAT`, `VULNFROG_TLS_PATHS`, `VULNFROG_TLS_ENDPOINTS`, `VULNFROG_DOCKER_SOCKET`, `VULNFROG_INSECURE_SKIP_TLS` |

For air-gapped deployments, load a signed offline advisory bundle with
`offline_bundle_path` (or `--offline-bundle <path>`) and set `airgap_mode: true`
(or `--airgap-mode`) so the hub never makes outbound OSV, KEV, or EPSS
requests. The same bundle can be refreshed and shipped across the air gap.

Run the hub in production with the included unit:

```bash
sudo useradd --system --user-group --home /var/lib/vulnfrog --shell /usr/sbin/nologin vulnfrog
sudo install -d -o vulnfrog -g vulnfrog -m 0750 /etc/vulnfrog
sudo install -m 0755 bin/vulnfrog-hub /usr/local/bin/vulnfrog-hub
sudo install -m 0640 -o root -g vulnfrog vulnfrog.example.yaml /etc/vulnfrog/hub.yaml
sudo install -m 0644 deploy/systemd/vulnfrog-hub.service /etc/systemd/system/
```

Edit `/etc/vulnfrog/hub.yaml` before starting the service: set a strong
`session_secret` (`openssl rand -hex 32`), a real `base_url`, and
`db_path: /var/lib/vulnfrog/vulnfrog.db`. Keep the file readable only by root
and the `vulnfrog` group, then enable the service and finish first-run admin
setup in the UI:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now vulnfrog-hub
```

Logs:

```bash
journalctl -u vulnfrog-hub -f
journalctl -u vulnfrog-agent -f
```

Back up the SQLite database from `/var/lib/vulnfrog/` (including its WAL files)
or with SQLite's online backup API. The hub owns the database; do not copy it
mid-write without a consistent snapshot.

## Development

```bash
make test    # go vet ./... && go test ./... && pnpm --dir web exec tsc --noEmit
make build   # fresh web build + hub and agent binaries
make demo    # seeded fleet at http://localhost:8080
```

Layout:

```text
cmd/                       hub and agent entrypoints
internal/alerts/           alert routing and channel notifiers
internal/analyzer/         findings, attack paths, drift, OSV/KEV/EPSS triage
internal/auth/             sessions, API keys, agent tokens, scopes
internal/collectors/       ports, firewall, SSH, Docker, packages, TLS, host
internal/compliance/       NIST 800-53 mapping, FedRAMP ConMon SLAs, POA&M/OSCAL export
internal/config/           hub and agent YAML + environment config
internal/models/           hosts, snapshots, findings, drift, alerts, policy
internal/store/            SQLite persistence
web/                       React + Vite + Tailwind UI, embedded into the hub
deploy/systemd/            hardened production units
SKILL.md                   portable agent skill for MCP workflows
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
