# Vulnfrog

**Open-source, self-hosted security posture for the Linux servers you actually run.**

`v0.5` · Apache-2.0 · self-hosted · MCP-native

Vulnfrog collects what is really exposed on your Linux hosts, correlates it into
attack paths, tracks drift over time, archives security logs and file integrity
baselines, optionally detects runtime threats via eBPF, sends alerts, and exposes
the whole model to Claude Code, Codex, Antigravity, OpenCode, and any other MCP
client.

No SaaS control plane. No inbound port on monitored hosts. No remote shell.
Just a small read-only collector and a single-binary hub.

[Quickstart](#quickstart) · [Enroll a server](#enroll-a-linux-server) ·
[MCP](#connect-ai-agents-via-mcp) · [Runtime detection](#runtime-detection-ebpf) ·
[Security](#security-model) · [Configuration](#configuration)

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
  matching seven threat signatures — reverse shells, container escapes, fileless
  `memfd` execution, credential access, crypto miners, suspicious daemon
  outbound connections, and unexpected privilege escalation — mapped to MITRE
  ATT&CK and NIST 800-53 `SI-4`. Raw runtime events go to the external log store
  under `source: "ebpf"`, never into SQLite. Built on `cilium/ebpf` with zero
  CGo, no clang/llvm toolchain, a BTF preflight check, and graceful fallback when
  eBPF or BTF is unavailable.
- **FedRAMP & NIST 800-53 Rev 5 ConMon.** Read-only collection of FIPS 140-3
  mode, auditd, AppArmor/SELinux, sysctls, SSH crypto, accounts, time sync, and
  auto-update state; deterministic NIST 800-53 Rev 5 control mapping; FedRAMP
  ConMon remediation SLAs (15d KEV, 30d Critical/High, 90d Medium, 180d Low);
  one-click POA&M CSV and NIST OSCAL 1.1.2 JSON exports; native Go FIPS 140-3
  builds; and air-gapped offline advisory/KEV/EPSS bundles.
- **MCP-native.** Every host, finding, drift event, security log, file integrity
  baseline, suppression, alert channel, and policy is available to AI agents
  through a scoped Streamable HTTP MCP server.
- **Read-only by design.** The agent reports state; it does not accept commands
  from the hub and does not mutate the host.
- **One binary, zero CGo.** The hub embeds the React UI and uses pure-Go SQLite.
  Deploy it with a binary, a database file, and a log archive directory — or
  point `log_store` at S3 or ClickHouse.

Vulnfrog is Apache-2.0 licensed and built for teams and self-hosters running Linux
servers—bare metal, cloud instances, VMs, on-prem, or homelabs—without the weight
of an enterprise security platform.

## Architecture

```text
  Linux Server                        Your hub
┌──────────────────────────┐  HTTPS   ┌────────────────────────────────────┐
│ vulnfrog-agent           │ ───────► │ vulnfrog-hub                       │
│ read-only collectors     │ snapshot │ REST API · React UI · MCP          │
│ FIM SHA-256 baselines    │ + events │ SQLite: posture + FIM only         │
│ opt-in logs · eBPF       │          └───┬──────────────────┬─────────────┘
└──────────────────────────┘              │                  │
                             alerts ◄─────┘                  └────► log store
                     Discord / Slack / Telegram /          partitioned Parquet (default)
                     email / webhook                       S3 Parquet · ClickHouse

  Claude Code · Codex · Antigravity · OpenCode · your agent
        ▲
        └────────────── MCP over HTTPS (/mcp) ──────────────
```

| Component | What it does |
| --- | --- |
| `vulnfrog-agent` | Static Go binary on each host. Collects listening sockets, firewall posture, SSH config, Docker posture, packages, TLS certificates, and host metadata. Records SHA-256 file integrity baselines and, when opted in, tails auth, audit, firewall, and journald logs and runs a CO-RE eBPF runtime sensor. Sends snapshots, heartbeats, and events outbound over HTTPS. |
| `vulnfrog-hub` | Single Go binary with an embedded React UI and pure-Go SQLite. Stores workspaces, hosts, snapshots, findings, suppressions, drift, alerts, API keys, policy, and FIM baselines. Serves REST, the UI, and `/mcp`. |
| Log store | Pluggable external archive for raw security log and runtime events: local partitioned Parquet (default), S3-compatible object storage with a pure-Go SigV4 uploader, or ClickHouse over HTTP. Separate from the SQLite database by design. |

The hub evaluates findings and drift from each new snapshot, and appends shipped
security log and runtime events to the configured log store. Agents are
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
<http://localhost:8080>. The demo includes security log events and FIM baselines
so the **Logs & FIM** page is populated. No host or enrollment token is
required; the demo admin credentials and a demo API key are printed to the
terminal.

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
   sudo install -d -m 0750 /etc/vulnfrog /var/lib/vulnfrog-agent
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
   at `/var/lib/vulnfrog-agent/agent.token`, so you can remove the one-time
   `enrollment_token` from the config after the first successful run. The unit
   grants write access only to `/var/lib/vulnfrog-agent`.

Runtime detection is opt-in and needs kernel eBPF capabilities. Install
`deploy/systemd/vulnfrog-agent-ebpf.conf` as a unit drop-in to add
`CAP_BPF CAP_PERFMON` to that host (it also sets `VULNFROG_ENABLE_EBPF=true`).
The default unit is unchanged.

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

The server exposes 20 tools:

`list_hosts`, `get_host_detail`, `get_attack_surface`, `search_inventory`,
`assess_cve`, `list_findings`, `get_host_drift`, `get_compliance_summary`,
`export_poam`, `query_security_logs`, `get_fim_status`, `get_runtime_summary`,
`query_runtime_events`, `create_enrollment_token`, `suppress_finding`,
`unsuppress_finding`, `list_alert_channels`, `upsert_alert_channel`,
`get_policy`, `update_policy`.

All posture, log, runtime, and FIM tools use the `read` scope; only enrollment,
suppressions, channels, and policy need `write`.

Security log, runtime detection, and file integrity endpoints over the same
authenticated REST API:

| Endpoint | Method | Use |
| --- | --- | --- |
| `/api/v1/agent/logs` | `POST` | Agent → hub log batch ingestion (agent token) |
| `/api/v1/agent/runtime` | `POST` | Agent → hub runtime event batch ingestion (agent token) |
| `/api/v1/logs` | `GET` | Query archived events by `host_id`, `source`, `category`, `severity`, `q`, `since`, and `limit` |
| `/api/v1/fim` | `GET` | File integrity summary, per-host rollup, monitored paths, and recent changes |
| `/api/v1/runtime/summary` | `GET` | Per-host runtime event counts and matched signatures, with an optional `host_id` filter |
| `/api/v1/runtime/events` | `GET` | Query archived runtime events by `host_id`, `kind`, `severity`, `rule_id`, `q`, `since`, and `limit` |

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
| File integrity | SHA-256, size, mode, UID/GID, and mtime for critical paths (`/etc/passwd`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/ld.so.preload`, PAM, auditd, sysctl, and root `authorized_keys`) plus any `fim_paths` you add. Digests and metadata only — file contents are never captured in the snapshot or sent to the hub. |
| Security logs | With log shipping enabled: SSH and sudo auth events, auditd records, firewall blocks, and journald fallback, bounded per collection by byte and event limits. Contents are stored in the external log store, not SQLite. |
| Runtime detection | With the eBPF sensor enabled: process execution, network connections, and container activity matched against seven threat signatures (reverse shells, container escapes, fileless `memfd` execution, credential access, crypto miners, suspicious daemon outbound connections, and unexpected privilege escalation). Events carry MITRE ATT&CK technique and NIST 800-53 `SI-4` mappings and are stored in the external log store under `source: "ebpf"`, never in SQLite. |
| Compliance | FIPS 140-3 kernel mode and crypto policy, weak SSH ciphers/MACs/kex, auditd status and rules, kernel sysctls and ASLR, AppArmor/SELinux mode, extra UID 0 and empty-password counts (never `/etc/shadow` hashes), time sync, and automatic security updates |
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

**Raw events never live in SQLite.** The hub appends shipped events to the
pluggable `log_store`:

| Driver | Storage | Notes |
| --- | --- | --- |
| `parquet` (default) | Local partitioned Parquet files under `<db_dir>/logs` | Partitions by workspace and day; pure-Go reader/writer; 30-day retention by default |
| `s3_parquet` | S3-compatible object storage | Partitioned Parquet uploaded with a pure-Go SigV4 signer; works with AWS S3, MinIO, and other S3 APIs |
| `clickhouse` | ClickHouse over HTTP | For teams that already run ClickHouse |

SQLite keeps posture metadata only: hosts, snapshots, findings, drift, policy,
and FIM baselines. Query archived events in the UI under **Logs & FIM** or over
REST at `/api/v1/logs`.

**FIM is hash-only.** The agent records SHA-256 plus size, mode, UID/GID, and
modified time for each monitored path. File contents are never captured in the
snapshot or transmitted to the hub. Files larger than 4 MiB are skipped rather
than hashed. `/etc/ld.so.preload` is flagged whenever it exists, because it is a
common rootkit and credential-interception technique. Changes produce drift
events, findings, and `fim_change` security log events.

## Runtime detection (eBPF)

**Runtime detection is opt-in.** The agent ships a pure-Go Linux CO-RE eBPF
sensor built on `cilium/ebpf`. It needs no CGo, no clang/llvm toolchain, and no
per-host compilation: programs load from embedded CO-RE bytecode against the
host's BTF. On startup the sensor runs a BTF and capability preflight; if eBPF or
BTF is unavailable it logs the reason and the rest of the agent keeps reporting.
Process and network collection is unaffected.

When enabled, the sensor observes process execution, outbound connections, and
container activity and matches seven threat signatures, including reverse
shells, container escapes, fileless `memfd` execution, credential access, crypto
miners, suspicious daemon outbound connections, and unexpected privilege
escalation. Matches are mapped to MITRE ATT&CK techniques and NIST 800-53
`SI-4`, and reported as findings and archived events. Raw runtime events are
written to the external `log_store` under `source: "ebpf"` and are **never**
stored in SQLite.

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

## Security model

**Agent isolation**

- Read-only collectors. The agent does not accept commands from the hub, open an
  inbound port, or modify host configuration.
- Outbound HTTPS only. Snapshots and heartbeats flow agent → hub.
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
  accepts commands from the hub.
- Matched runtime events are findings plus log-store records under
  `source: "ebpf"`. Raw events are never written to SQLite.
- Enabling it requires the explicit `ebpf.conf` drop-in for `CAP_BPF` and
  `CAP_PERFMON`; the `ebpf_enabled` switch turns the sensor on, and the default
  unit keeps its minimal capability set.

**Security logs and file integrity**

- FIM hashes only. The agent reads file metadata and a SHA-256 digest; file
  contents are never stored in a snapshot, sent to the hub, or written to the
  log store.
- Log shipping is disabled by default and bounded when enabled: inode-aware
  cursors, a byte budget per collection, an event cap, and no arbitrary log
  paths beyond the built-in auth, audit, and firewall locations.
- Raw security events are archived in the external log store, never in SQLite.
  SQLite holds posture metadata and FIM baselines only.
- Log events are workspace-scoped like every other record; queries cannot cross
  workspace boundaries.

**Authentication and scoping**

- Each host gets a host-scoped agent token. Tokens are stored hashed and can be
  revoked by removing the host.
- User API keys are separately hashed and scoped `read`, `write`, or `admin`.
  MCP uses the same key model as the REST API.
- Sessions use a signed cookie. Set `cookie_secure: true` and a strong
  `session_secret` behind HTTPS.
- Every host, finding, snapshot, suppression, drift event, security log event,
  FIM baseline, alert, and policy is scoped to a workspace. Queries cannot cross
  workspace boundaries.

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
`offline_bundle_path`, `airgap_mode`, `log_store`.

Agent keys: `hub_url`, `agent_token`, `enrollment_token`, `interval`,
`inventory_interval`, `heartbeat`, `tls_paths`, `tls_endpoints`,
`docker_socket`, `tags`, `insecure_skip_tls`, `fim_paths`, `logs_enabled`,
`logs_interval`, `log_cursor_file`, `ebpf_enabled`, `runtime_interval`.

Durations are Go duration strings such as `5m` and `60s`. Most settings can be
overridden with an environment variable:

| Component | Variables |
| --- | --- |
| Hub | `VULNFROG_LISTEN_ADDR`, `VULNFROG_BASE_URL`, `VULNFROG_DB_PATH`, `VULNFROG_SESSION_SECRET`, `VULNFROG_ADMIN_EMAIL`, `VULNFROG_ADMIN_PASSWORD`, `VULNFROG_DEMO`, `VULNFROG_COOKIE_SECURE`, `VULNFROG_ENABLE_OSV`, `VULNFROG_OFFLINE_BUNDLE`, `VULNFROG_AIRGAP_MODE` |
| Hub log store | `VULNFROG_LOG_DRIVER`, `VULNFROG_LOG_DIR`, `VULNFROG_LOG_RETENTION_DAYS`, `VULNFROG_CLICKHOUSE_URL`, `VULNFROG_CLICKHOUSE_DB`, `VULNFROG_CLICKHOUSE_USER`, `VULNFROG_CLICKHOUSE_PASSWORD`, `VULNFROG_S3_ENDPOINT`, `VULNFROG_S3_REGION`, `VULNFROG_S3_BUCKET`, `VULNFROG_S3_PREFIX`, `VULNFROG_S3_ACCESS_KEY`, `VULNFROG_S3_SECRET_KEY` |
| Agent | `VULNFROG_HUB_URL`, `VULNFROG_AGENT_TOKEN`, `VULNFROG_ENROLLMENT_TOKEN`, `VULNFROG_INTERVAL`, `VULNFROG_INVENTORY_INTERVAL`, `VULNFROG_HEARTBEAT`, `VULNFROG_TLS_PATHS`, `VULNFROG_TLS_ENDPOINTS`, `VULNFROG_DOCKER_SOCKET`, `VULNFROG_INSECURE_SKIP_TLS`, `VULNFROG_FIM_PATHS`, `VULNFROG_ENABLE_LOGS`, `VULNFROG_LOGS_INTERVAL`, `VULNFROG_LOG_CURSOR_FILE`, `VULNFROG_ENABLE_EBPF`, `VULNFROG_RUNTIME_INTERVAL` |

### Log store

Local partitioned Parquet is the default. Point `dir` at a volume with room for
your retention window, or switch drivers:

```yaml
hub:
  log_store:
    driver: "parquet"        # parquet | s3_parquet | clickhouse
    dir: ""                  # defaults to <db_dir>/logs
    retention_days: 30
```

```yaml
hub:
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
hub:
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
mid-write without a consistent snapshot. The security log archive lives in the
log store instead: include the Parquet directory, S3 bucket, or ClickHouse
database in your backup plan if you need historical events.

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
internal/collectors/       ports, firewall, SSH, Docker, packages, TLS, host, FIM, logs
internal/ebpf/             CO-RE eBPF runtime sensor, threat signatures, BTF preflight
internal/compliance/       NIST 800-53 mapping, FedRAMP ConMon SLAs, POA&M/OSCAL export
internal/config/           hub and agent YAML + environment config
internal/logstore/         Parquet, S3 Parquet, and ClickHouse security log archive
internal/models/           hosts, snapshots, findings, drift, alerts, policy, logs, FIM
internal/store/            SQLite persistence
web/                       React + Vite + Tailwind UI, embedded into the hub
deploy/systemd/            hardened production units
SKILL.md                   portable agent skill for MCP workflows
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
