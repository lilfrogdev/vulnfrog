# Operations

Run Vulnfrog Server day to day: choose where events live and how long they are
kept, configure alerts and agent wakeups, reconcile configuration as code, protect
the API, operate air-gapped, and diagnose problems without leaking data.

## Contents

- [Log storage and retention](#log-storage-and-retention)
- [Durable analysis pipeline and host revisions](#durable-analysis-pipeline-and-host-revisions)
- [Liveness, readiness and evidence confidence](#liveness-readiness-and-evidence-confidence)
- [Fleet-scale SQLite and Parquet behavior (v0.15.0)](#fleet-scale-sqlite-and-parquet-behavior-v0150)
- [Performance on small VPSes (v0.16.0)](#performance-on-small-vpses-v0160)
- [Configuration reference](#configuration-reference)
- [Security hardening defaults (v0.12.1)](#security-hardening-defaults-v0121)
- [Strict FIPS runtime mode](#strict-fips-runtime-mode)
- [Universal log ingest and Datadog archives](#universal-log-ingest-and-datadog-archives)
- [OCSF SIEM export, ticketing, and ChatOps](#ocsf-siem-export-ticketing-and-chatops)
- [Kubernetes posture and OCI image scanning](#kubernetes-posture-and-oci-image-scanning)
- [Declarative IaC](#declarative-iac)
- [Alerts and agent wakeups](#alerts-and-agent-wakeups)
- [Rate limiting and CSRF protection](#rate-limiting-and-csrf-protection)
- [Air-gap and offline bundles](#air-gap-and-offline-bundles)
- [Backups and routine operations](#backups-and-routine-operations)
- [Diagnostics and troubleshooting](#diagnostics-and-troubleshooting)
- [Development](#development)

## Log storage and retention

Vulnfrog separates **posture metadata** from **raw events**:

- **SQLite** holds hosts, tags, snapshots, findings, drift, policy, RBAC, and FIM
  baselines. It never holds raw security log, runtime, or audit events.
- **The log store** holds security logs, runtime telemetry, and the governance audit
  trail. Pick one of three drivers. The default needs no external database. Note: when
  `server.yaml` uses a `server:` wrapper block, nest `log_store:` under `server:` (a
  top-level `log_store:` alongside `server:` is ignored).

### Driver 1: `parquet` (default)

Local compressed Parquet files on disk under `<db_dir>/logs`. Partitions are by
workspace and day. Pure-Go reader/writer, no CGO, no service to install, **zero
external database required**. Best for single-node deployments and small-to-medium
fleets.

```yaml
server:
  log_store:
    driver: "parquet"        # parquet | s3_parquet | clickhouse
    dir: ""                  # defaults to <db_dir>/logs
    retention_days: 30
    parquet:
      compact_min_files: 16
      auto_compact_min_files: 32
      compact_batch_mib: 16
```

### Driver 2: `s3_parquet`

Stores the same partitioned Parquet layout in **AWS S3 or any S3-compatible object
storage** (Cloudflare R2, MinIO, Backblaze B2, Wasabi, and similar) using a
pure-Go SigV4 uploader. **Queries, statistics and `retention_days` pruning use
only the local Parquet cache on this server.** The bucket is an archive, not a
shared query index. Replicas do not discover one another's uploads.

```yaml
server:
  log_store:
    driver: "s3_parquet"
    s3_endpoint: "https://s3.amazonaws.com"   # R2/MinIO/B2 endpoint here
    s3_region: "us-east-1"                    # "auto" for Cloudflare R2
    s3_bucket: "acme-vulnfrog-logs"
    s3_prefix: "vulnfrog/logs"
    s3_access_key: "${VULNFROG_S3_ACCESS_KEY}"
    s3_secret_key: "${VULNFROG_S3_SECRET_KEY}"
    s3:
      timeout: 60s
      reconcile_interval: 30s
      upload_concurrency: 4
      uploads_per_pass: 32
      pass_budget: 5s
```

```bash
export VULNFROG_LOG_DRIVER=s3_parquet
export VULNFROG_S3_ENDPOINT=https://<account>.r2.cloudflarestorage.com
export VULNFROG_S3_REGION=auto
export VULNFROG_S3_BUCKET=acme-vulnfrog-logs
export VULNFROG_S3_PREFIX=vulnfrog/logs
export VULNFROG_S3_ACCESS_KEY=...
export VULNFROG_S3_SECRET_KEY=...
```

Scope bucket permissions to the prefix and keep credentials in environment
variables. Preserve `<log_dir>/.s3-outbox/` alongside the cache. This durable
local upload queue uses deterministic, content-addressed batch IDs: retrying the
same batch reuses the local file and object key rather than duplicating records
or creating another key. Versioned buckets may still retain prior versions.
Background reconciliation retries due uploads; `FlushPendingUploads(ctx)` lets
Go callers force a pass. `Stats().PendingUploads` includes failed uploads;
`Stats().FailedUploads` counts the failed subset. Monitor `log_upload_pending`
and `log_upload_failed` on `/api/v1/health`. If they grow, check credentials,
endpoint connectivity and free disk space. Partitions with pending uploads are
never pruned until those uploads succeed.

**Automatic S3 expiry requires bucket lifecycle rules.** `retention_days` never
deletes remote objects. For the prefix above, merge this AWS S3 rule into the
bucket lifecycle configuration (use the equivalent policy on R2 or MinIO):

```json
{
  "Rules": [{
    "ID": "expire-vulnfrog-logs",
    "Status": "Enabled",
    "Filter": {"Prefix": "vulnfrog/logs/"},
    "Expiration": {"Days": 90}
  }]
}
```

Configure noncurrent-version expiry separately on versioned buckets.

**Restore a replacement server.** Restore the SQLite backup and configuration
first. Before starting `vulnfrog serve`, sync the prefix contents into the
configured log directory, preserving `<workspace_id>/dt=YYYY-MM-DD/*.parquet`:

```bash
LOG_DIR=/var/lib/vulnfrog/logs
aws s3 sync s3://acme-vulnfrog-logs/vulnfrog/logs/ "$LOG_DIR/" \
  --exclude '*' --include '*/dt=*/*.parquet'
```

Use `--endpoint-url` for compatible providers. Verify service-account access and
extend or disable local retention before startup if you need older partitions.
Start the server and check historical results with `vulnfrog logs`. Objects not
yet uploaded require recovery from the old host's cache and outbox backup.

### Driver 3: `clickhouse`

Optional external ClickHouse backend for large fleets that need high-volume
analytical queries and already operate ClickHouse.

```yaml
server:
  log_store:
    driver: "clickhouse"
    clickhouse_url: "http://localhost:8123"
    clickhouse_db: "vulnfrog"
    clickhouse_user: "${VULNFROG_CLICKHOUSE_USER}"
    clickhouse_password: "${VULNFROG_CLICKHOUSE_PASSWORD}"
    clickhouse:
      timeout: 30s
      max_insert_rows: 0
```

### Retention

The server's retention window is independent of bucket lifecycle rules:

```yaml
server:
  log_store:
    retention_days: 30       # 0 = keep forever
```

It can also be set with `VULNFROG_LOG_RETENTION_DAYS` or at setup time with
`vulnfrog setup --log-retention-days <n>`. The default is **30 days**.
`retention_days` accepts any non-negative integer (`0` keeps events forever;
negative values are rejected). `retention.history_days` and
`retention.snapshot_days` also accept any non-negative integer and clamp huge
windows safely to the Unix epoch before date arithmetic.

| Window | Fits |
| --- | --- |
| `14` | Small personal VPS with limited disk |
| `30` | Default; general operational triage |
| `90` | SOC 2-style evidence and quarterly investigations |
| `365` | FedRAMP / regulated retention |
| `0` | Keep everything until you prune manually |

**What pruning does.** On startup and every 24 hours the server prunes:

1. **Expired log partitions** older than `retention_days` from the active log store
   (local Parquet cache for either Parquet driver, or ClickHouse). Pending S3
   uploads protect their day partitions.
2. **Historical SQLite posture history** (old snapshots, drift events, and posture
   history rows beyond the same window) while **always preserving each host's
   active latest snapshot**. Pruning history never makes a host disappear or blank
   its current posture.

3. **Terminal delivery records** (`delivered` and `dead_letter`) older than the
   window. Pending and leased work is not aged out.

Setting `log_store.retention_days: 0` disables log pruning and any inherited
history/snapshot pruning; explicit `retention.history_days > 0` or
`retention.snapshot_days > 0` overrides still prune SQLite independently. Pruning
is automatic; there is no separate cron job. The Parquet pruner deletes only whole
expired day partitions, so retention is applied at day granularity.

**Visibility.** `GET /api/v1/health` reports `log_driver` and
`log_retention_days`; `vulnfrog doctor` prints the driver and retention window it
observes. Watch the log directory or bucket size against your window, and back up
the archive if you need events beyond it.

### Host and container log retention

Vulnfrog never prunes source logs on the host. The agent tails the paths configured
in `logs.auth_paths`, `logs.audit_paths`, and `logs.firewall_paths` (or their
defaults) and keeps its inode and offset cursors in `log_cursor_file`; once events
are shipped, their lifetime is controlled by the server's `retention_days`. Keep
host-side log rotation at least as long as your incident response window, and
retain a copy of the cursor file with backups so restarts and rotations do not
replay or skip events.

Containers need separate attention. Logs written only to a container's writable
layer disappear when the container is recreated by a redeploy, `docker compose up`,
or Kubernetes pod replacement, which can erase the pre-compromise timeline for the
exact event you are investigating. Configure the container runtime to write logs
to durable storage outside the container filesystem (for example a host bind mount,
the Docker `journald` or rotated `json-file` host log directory, or a dedicated log
volume), keep that storage long enough for retrospective analysis, and include it
in your own log shipping or backup pipeline. Do not rely on `docker logs` alone
after a container has been replaced.

### Retrospective DNS chronology correlation

Vulnfrog's shipped host logs cover auth, audit, and firewall activity, not recursive
DNS resolver logs. To reconstruct a compromise timeline in order, retain DNS
resolver or forwarding logs (client address or host identity, query name, type,
response, and UTC timestamp) in a durable store whose retention window is at least
as long as `log_store.retention_days`. Keep all hosts and resolvers synchronized
with NTP; clock skew breaks chronological joins between Vulnfrog runtime or
detection events and DNS lookups.

When an investigation needs DNS context, export the resolver logs and ingest them
into Vulnfrog alongside the host timeline with `vulnfrog ingest` (for example
`--format syslog` or `--format json` with `--hostname` and `--source dns`), then
query both streams with `vulnfrog logs` and `vulnfrog runtime`. Keep resolver logs
outside the compromised host where possible so an attacker cannot delete them
during an incident.

### Log search completeness and cursor pagination

Query the active store with:

```bash
vulnfrog logs --limit 50
vulnfrog audit --since 24h
```

`returned_count` measures this page, `matched_count` counts known matches for
this query after the cursor, and `scanned_count` reports the backend's scan count.
`truncated` means a page or scan limit cut off results. `partial` means evidence
may be incomplete, for example because a file was unreadable. Inspect `warnings`;
counts from incomplete scans are not archive totals. A partial empty page does
not prove absence.

Pass the opaque `next_cursor` to `vulnfrog logs --cursor TOKEN`, `vulnfrog audit
--cursor TOKEN` or `vulnfrog runtime --cursor TOKEN` with the same filters.
Runtime JSON nests the event page under `events`, separate from `summary`.
CLI text mode prints a prominent warning on stderr. MCP clients should display
`partial`, `truncated` and `warnings` prominently and pass `cursor` on the next
call. If no cursor is available, narrow the time range or repair the underlying
read error; pagination alone cannot recover skipped files.

### Transactional delivery outbox

Migration 13 adds SQLite `delivery_outbox` for alert and wakeup delivery metadata
and durable redacted audit intents when an audit append fails. Keep secrets out of
payloads: workers resolve destination credentials from configuration at delivery
time, and audit retry payloads scrub secrets from messages and fields before
enqueueing. Protect database backups alongside the log store.
Bounded workers (four by default) lease work, retry failures with exponential
backoff and move exhausted items to `dead_letter`. Delivery is at least once;
receivers should tolerate duplicates after a crash.

Check `/api/v1/health` for `outbox_pending` (including leased work) and
`outbox_dead_letter`. `vulnfrog doctor` highlights nonzero counts. Investigate
persistent backlog or dead letters before `retention_days` removes terminal rows.
This queue is separate from the local S3 upload outbox.

### Agent execution lanes and telemetry batching

Heartbeat, snapshot collection, log shipping and runtime delivery run on
independent schedules. A slow inventory need not delay heartbeats. Compare host
OS `uptime_seconds` with process `agent_uptime_seconds` to distinguish host
reboots from agent restarts.

Log and runtime requests are bounded by **512 KiB of encoded JSON and 500 events**.
HTTP 413 splits a batch in half and retries recursively. A single rejected event
or a permanent HTTP 400/422 rejection is dropped and counted, not retried forever.
Runtime `delivery_dropped` tracks delivery losses separately from sensor drops;
log shipping maintains a separate drop counter. Check agent logs for rejections.

## Durable analysis pipeline and host revisions

Snapshot analysis is durable and revision-checked. Schema v12 (migration 12 in
`internal/store/sqlite/migrations.go`) adds `hosts.revision` and the
`analysis_jobs` table. The table stores job state only: id, workspace, host,
snapshot, expected host revision, status (`pending`, `running`, `completed`,
`failed`), attempts, lease, last error, and the originating base URL. It holds no
raw log, runtime-event, or audit data; those stay in the external log store.

- **Atomic acceptance.** `AcceptSnapshotAtomic` persists the snapshot, inventory,
  drift events, and FIM transition findings, bumps `hosts.revision` monotonically,
  and upserts one job per host in a single transaction.
- **Revision-checked commit.** `CommitHostAnalysisIfRevision` writes findings and
  drift only when the host revision still matches the job's expected revision, and
  returns `store.ErrStaleRevision` otherwise. A slower analysis cannot overwrite
  the results of a newer snapshot.
- **Per-host coalescing.** The unique `(workspace_id, host_id)` job row replaces a
  pending job in place when a newer snapshot arrives. Drift events and FIM
  transition findings were already committed with each accepted snapshot, so
  superseded A→B→C snapshots keep their transitions instead of losing them during
  coalescing.
- **Restart recovery and retries.** Jobs are leased with `LeaseAnalysisJob` and a
  finite attempt budget. On startup `RecoverRunningAnalysisJobs` returns
  `running` jobs to `pending`, and `FailAnalysisJob` retries with backoff before
  marking a job `failed`. `CompleteAnalysisJob`, `FailAnalysisJob`, and
  `ReleaseAnalysisJob` are snapshot-scoped, so a late worker cannot complete a job
  for a snapshot it no longer owns.
- **Backpressure.** `POST /api/v1/ingest/snapshot?async=1` answers `202 Accepted`
  with `analysis_status: pending`, or `503 Service Unavailable` with `Retry-After`
  when the pending-job limit is reached. `GET /api/v1/overview` reports
  `analysis_pending`; poll until it returns to `0`, then read the host's `revision`,
  posture, and findings.

`host.revision` also lets clients detect ordering: compare the revision before and
after an asynchronous ingest instead of relying on wall-clock timestamps.

The current SQLite schema is **v25** (migrations 1-25 in
`internal/store/sqlite/migrations.go`). Historical migrations remain unchanged:
migration 12 added `hosts.revision` and `analysis_jobs`, 14 added
`hosts.inventory_hash` and composite indexes, 15 added compact host snapshot
summaries, 20 added overlapping dual-token agent credential slots, 21-23 added
case/snapshot indexes and content-addressed inventory blocks, and 24 added typed
policy/routing option columns. Migration 25 adds only control-plane metadata
tables for SIEM export sinks, ticketing integrations and links, ChatOps
integrations/user links/replay cache, SAML providers/authn requests/identities/
assertion replays, SCIM tokens/users/denials/groups/members, and risk
acceptances/coverages. Like earlier schemas it stores zero raw security log,
runtime-event, or audit rows in SQLite; those remain in the external log store.

## Liveness, readiness and evidence confidence

Both probes are unauthenticated and sit in the `public` rate-limit tier (so heavy polling can receive HTTP `429`). They expose non-secret pipeline signals without enumerating hosts.

- Use `GET /api/v1/health` for liveness. It returns HTTP `200` whenever the server process is alive (bounded by a short DB check timeout), even when the server cannot accept traffic. The response includes `ready`, `evidence_level` (pipeline-only readiness signal, distinct from workspace host coverage), `analysis_pending`, `analysis_failed`, `advisory_status`, `outbox_pending`, `outbox_dead_letter`, `log_upload_pending` and `log_upload_failed`, plus `readiness_reasons` and `oldest_pending_seconds` when non-empty/non-zero.
- Use `GET /api/v1/ready` to route traffic. It returns HTTP `200` when SQLite and core analysis/outbox subsystems are healthy, or `503` when SQLite is unavailable, shutdown is underway or the analysis queue is saturated.

A ready server can still have incomplete evidence. Check `evidence_confidence` in REST `GET /api/v1/overview` or MCP `get_fleet_overview` (requires snapshot-read permission; omitted for narrower roles). `vulnfrog status`, `vulnfrog doctor` and offline HTML reports from `vulnfrog report` also surface confidence.

`high` means the available evidence supports the assessment, `degraded` flags gaps, `low` indicates substantial limitations and `insufficient` means there is too little evidence to rely on the assessment. Confidence measures evidence quality, not fleet security. Read `reasons` alongside these signals:

- Coverage: `observed_hosts`, `total_hosts`, `awaiting_first_snapshot`, `stale_hosts`, `collector_gaps`.
- Analysis and advisories: `analysis_pending`, `analysis_failed`, `advisory_status`.
- Capture and delivery: `runtime_capture_dropped`, `runtime_delivery_dropped`, `outbox_dead_letter`, `log_upload_failed`.

## Fleet-scale SQLite and Parquet behavior (v0.15.0)

Migration 14 adds `hosts.inventory_hash` and composite indexes. SQLite still has no raw log, runtime or audit event tables. When package, container and service inventory is unchanged, snapshot ingestion skips the `inventory_*` DELETE and INSERT operations.

Fleet overview, attack surface, compliance, crypto and attack-path graph queries batch latest-snapshot reads with `GetLatestSnapshots` instead of issuing one query per host. Advisory re-evaluation loads hosts in bounded pages via `ListHostsPage` (50 hosts per page by default), deduplicates package/EPSS lookups across pages, and honors context cancellation.

Parquet uses a bounded in-memory footer metadata cache keyed by `(path, size, modTime)`. `Append` encodes and stages a temporary file before taking the write lock for the atomic rename.

## Performance on small VPSes (v0.16.0)

v0.16.0 targets VPSes with 512 MiB to 1 GiB of RAM. File-backed SQLite in WAL mode uses one writer and up to four query-only readers, a 16 MiB cache and a 32 MiB `mmap_size`.

Migration 15 stores compact host snapshot summaries (`surface_json`, `exposed_port_count`, `has_collector_gap`, `latest_collected_at` and runtime drop counters). It adds `findings.severity_rank` and composite indexes. SQLite applies RBAC category filters before limiting results. `PruneExpiredHistory` deletes expired history in chunks to shorten write transactions.

Parquet shards locks by workspace, matches case-insensitive searches without allocations on the ASCII fast path, and stops materializing rows past `limit` while keeping exact `Total` counts. Background and maintenance compaction process partitions in batches capped at 16 MiB. S3 uploads run with bounded concurrency.

Scale measurements and their comparison rules are documented in [evidence/egress-and-benchmarks.md](evidence/egress-and-benchmarks.md).

The eBPF programs exclude the agent’s own TGID and filter `connect` and `setuid` before reserving ring buffer space. The kernel’s `openat` prefix allowlist includes configured canary paths and forwards non-canonical paths (`//`, `/./`, `/../`) to userspace. The agent reuses ring buffer records with zero-allocation `ReadInto`. The hub uses per-host locking and bounded circular rings in `BehavioralEngine`.

Agent collectors run in two stages with bounded parallelism. Docker inventory prefers the Engine archive API over the Unix socket (falling back to `docker exec` when unavailable), deduplicating work by immutable image ID. The agent suppresses unchanged fast snapshots for up to 30 minutes.

`Analyzer.Analyze` uses pre-indexed lookups. The OSV LRU cache holds up to 32,768 entries with O(1) access. Advisory re-evaluation pages through hosts sequentially with parallel per-page analysis and uses a circuit breaker for EPSS requests.

Rate-limit middleware passes authentication through the request context and evicts entries in batches. `TouchAPIKey` and `TouchOAuthToken` have a 5m debounce. The server caches AEAD instances, pools HTTP gzip response writers and uses a fast path in `readMaybeGzipJSON`. MCP uses compact JSON and caches the tool schema list.

Parquet uses Zstd compression. LogStore caches workspace statistics and updates them incrementally. Records with `FieldsJSON == "{}"` skip JSON parsing. S3 results now sort in descending order and outbox counters take O(1) time to read. ClickHouse skips redundant `SELECT count()` queries and caches statistics with a TTL.

`OfflineBundle` uses an inverted package index. `TriageEngine` uses an `RWMutex` for concurrent reads. Attack paths use `BuildAttackPaths` directly. `/attack-paths`, `/fim`, `/runtime/summary` and MCP batch fleet queries.

On the agent, `ScrubSecrets` has a zero-allocation fast path. `ParseDpkgStatus` scans once and `stale_libs` filters bytes directly. Idle `readLogFile` calls return early and the agent skips `SaveLogCursor` when cursors are unchanged, avoiding cursor `fsync` calls. The agent marshals each telemetry batch once and streams it through a pooled `gzip.Writer`. Kernel release detection checks `/proc/sys/kernel/osrelease` first.

Run `go test -run '^$' -bench . -benchmem ./...` to establish a local performance baseline.
See [evidence/egress-and-benchmarks.md](evidence/egress-and-benchmarks.md) for the zero-telemetry egress proof, the reproducible agent and server benchmark harness, and the CBOM validation checks.

## Configuration reference

Copy [`vulnfrog.example.yaml`](../vulnfrog.example.yaml) and keep the relevant block
in `/etc/vulnfrog/server.yaml` or `/etc/vulnfrog/agent.yaml`. Durations are Go
duration strings such as `5m` and `60s`.

### Minimal `server.yaml`

```yaml
server:
  listen_addr: ":8080"
  base_url: "https://vulnfrog.example.com"
  db_path: "/var/lib/vulnfrog/vulnfrog.db"
  session_secret: "${VULNFROG_SESSION_SECRET}"
  cookie_secure: true
  # tls:                            # optional built-in HTTPS termination
  #   mode: "acme"                  # off | acme | manual
  #   domains: ["vulnfrog.example.com"]
  #   email: "ops@example.com"
  # agent_binary_dir: "/var/lib/vulnfrog/agents"
```

### Minimal `agent.yaml`

```yaml
agent:
  server_url: "https://vulnfrog.example.com"
  tags:
    env: "production"
    role: "web"
```

### Server keys

`listen_addr`, `metrics_listen`, `base_url`, `public_url`, `db_path`,
`session_secret`, `admin_email`, `admin_password`,
`allow_http_bootstrap`, `cookie_secure`, `enable_osv`,
`offline_bundle_path`, `offline_bundle_pubkey` (alias `bundle_pubkey`),
`offline_bundle_max_age`, `proof_signing_key_file`, `agent_download_url`,
`agent_binary_dir`, `airgap_mode`, `advisory_refresh_interval`,
`epss_spike_threshold`, `auto_close_verified_cases`, `stale_snapshot_threshold`,
`offline_check_interval`, `analysis`, `delivery`, `retention`, `log_store`,
`rate_limit`, `tls`, `oidc`, and the top-level `declarative` block.

### Hub, retention, and pipeline tuning

These keys live under `server:` in `server.yaml` (for example
`server.analysis.workers`). Durations are Go duration strings such as `30s`, `5m`,
or `24h`. Invalid or out-of-bounds values fail startup validation.

```yaml
server:
  auto_close_verified_cases: false
  stale_snapshot_threshold: 1h
  offline_check_interval: 30s
  analysis:
    workers: 4
    max_pending: 128
  delivery:
    workers: 4
    poll_interval: 5s
  retention:
    prune_interval: 24h
    snapshot_prune_budget_mib: 16
    history_days: 30
    snapshot_days: 30
```

| Key | Default | Bounds and behavior | Env var | `vulnfrog server serve` flag |
| --- | --- | --- | --- | --- |
| `server.auto_close_verified_cases` | `false` | Boolean. When true, a verified case transitions directly to `closed` after a verification proof is committed; otherwise it remains `verified`. | `VULNFROG_AUTO_CLOSE_VERIFIED_CASES` | `--auto-close-verified-cases` |
| `server.stale_snapshot_threshold` | `1h` | Duration `5m..24h`. Host snapshots older than this count as stale in evidence confidence. | `VULNFROG_STALE_SNAPSHOT_THRESHOLD` | `--stale-snapshot-threshold` |
| `server.offline_check_interval` | `30s` | Duration `5s..300s`. Cadence of the background offline-host detector sweep. | `VULNFROG_OFFLINE_CHECK_INTERVAL` | `--offline-check-interval` |
| `server.analysis.workers` | `4` | Integer `1..64`. Concurrent async snapshot analysis workers. | `VULNFROG_ANALYSIS_WORKERS` | `--analysis-workers` |
| `server.analysis.max_pending` | `128` | Integer `1..4096`. Pending analysis job cap; overflow returns `503` on async ingest. | `VULNFROG_ANALYSIS_MAX_PENDING` | config/env only |
| `server.delivery.workers` | `4` | Integer `1..64`. Concurrent delivery outbox workers for alerts and wakeups. | `VULNFROG_DELIVERY_WORKERS` | `--delivery-workers` |
| `server.delivery.poll_interval` | `5s` | Duration `1s..60s`. Delivery outbox poll cadence. | `VULNFROG_DELIVERY_POLL_INTERVAL` | config/env only |
| `server.retention.prune_interval` | `24h` | Duration `15m..168h`. Cadence of log and SQLite history pruning. | `VULNFROG_PRUNE_INTERVAL` | `--prune-interval` |
| `server.retention.snapshot_prune_budget_mib` | `16` | Integer `1..128`. Per-transaction-batch snapshot prune byte budget in MiB. | `VULNFROG_SNAPSHOT_PRUNE_BUDGET_MIB` | `--snapshot-prune-budget-mib` |
| `server.retention.history_days` | inherits `log_store.retention_days` (`30`) | Integer `>= 0`. Days to keep drift and posture history; `0` disables history pruning. Active/latest host state is always preserved. | `VULNFROG_HISTORY_RETENTION_DAYS` | `--history-retention-days` |
| `server.retention.snapshot_days` | inherits effective history retention (`30`) | Integer `>= 0`. Days to keep historical snapshots; `0` disables snapshot pruning. Latest and job-pinned snapshots are always preserved. | `VULNFROG_SNAPSHOT_RETENTION_DAYS` | `--snapshot-retention-days` |

`server.logRetentionDays` (or `server.log_store.retention_days`) remains the log
store retention window for the active backend; `server.retention.*` controls SQLite
history and snapshot pruning independently. If `history_days` is omitted it
inherits `log_store.retention_days`; if `snapshot_days` is omitted it inherits the
effective history retention.

### Log store tuning

The selected driver reads its own nested tuning block under `server.log_store`.
These values are separate from credentials and endpoint settings.

| Key | Default | Bounds and behavior | Env var |
| --- | --- | --- | --- |
| `server.log_store.parquet.compact_min_files` | `16` | Integer `4..4096`. Minimum Parquet files before a workspace is eligible for compaction. | `VULNFROG_PARQUET_COMPACT_MIN_FILES` |
| `server.log_store.parquet.auto_compact_min_files` | `32` | Integer `4..4096`, and must be >= `compact_min_files`. Minimum files before background auto-compaction runs. | `VULNFROG_PARQUET_AUTO_COMPACT_MIN_FILES` |
| `server.log_store.parquet.compact_batch_mib` | `16` | Integer `1..128`. Compaction batch size cap in MiB. | `VULNFROG_PARQUET_COMPACT_BATCH_MIB` |
| `server.log_store.s3.timeout` | `60s` | Duration `5s..120s`. S3 HTTP request timeout. | `VULNFROG_S3_TIMEOUT` |
| `server.log_store.s3.reconcile_interval` | `30s` | Duration `5s..300s`. Background pending-upload reconciliation interval. | `VULNFROG_S3_RECONCILE_INTERVAL` |
| `server.log_store.s3.upload_concurrency` | `4` | Integer `1..16`. Concurrent in-flight uploads. | `VULNFROG_S3_UPLOAD_CONCURRENCY` |
| `server.log_store.s3.uploads_per_pass` | `32` | Integer `1..256`. Maximum uploads attempted per reconciliation pass. | `VULNFROG_S3_UPLOADS_PER_PASS` |
| `server.log_store.s3.pass_budget` | `5s` | Duration `1s..60s`. Time budget for each reconciliation pass. | `VULNFROG_S3_PASS_BUDGET` |
| `server.log_store.clickhouse.timeout` | `30s` | Duration `5s..120s`. ClickHouse HTTP request timeout. | `VULNFROG_CLICKHOUSE_TIMEOUT` |
| `server.log_store.clickhouse.max_insert_rows` | `0` | Integer `0..10000`. Maximum rows per insert batch; `0` uses the driver default. When greater than `0`, chunks are committed synchronously per batch; a mid-batch failure leaves earlier chunks committed, so caller or agent retries may deliver duplicate rows. | `VULNFROG_CLICKHOUSE_MAX_INSERT_ROWS` |

When `clickhouse.max_insert_rows` is greater than `0`, chunks are committed
synchronously per batch. A mid-batch failure leaves earlier chunks committed, so
caller or agent retries may deliver duplicate rows.

### TLS termination

`server.tls` lets the server terminate HTTPS itself instead of relying on a
reverse proxy. `mode: off` (the default) keeps the existing HTTP listener behind
Caddy, Tailscale Serve, or another proxy.

```yaml
server:
  base_url: "https://vulnfrog.example.com"
  tls:
    mode: "acme"                           # off | acme | manual
    domains: ["vulnfrog.example.com"]      # required for acme
    email: "ops@example.com"               # ACME account email (optional)
    cache_dir: "/var/lib/vulnfrog/acme-certs"   # default: <db_dir>/acme-certs
    http_listen_addr: ":80"                # HTTP-01 + redirect listener
    directory_url: ""                      # default: Let's Encrypt production
    cert_file: ""                          # required for manual
    key_file: ""                           # required for manual
```

ACME domain validation rejects wildcards, IP literals, `localhost`, and
single-label names. With `mode: acme` or `mode: manual`, the server promotes the
default `listen_addr` of `:8080` to `:443`; an explicit `listen_addr` is
respected. Both modes force `cookie_secure: true` and emit HSTS, and `mode: acme`
redirects other HTTP traffic from `http_listen_addr` with `308 Permanent
Redirect`. The systemd unit needs `AmbientCapabilities=CAP_NET_BIND_SERVICE` to
bind `:80`/`:443` as the unprivileged `vulnfrog` user. `mode: manual` serves the
supplied `cert_file`/`key_file`.

| Variable | Purpose |
| --- | --- |
| `VULNFROG_TLS_MODE` | `off`, `acme`, or `manual` |
| `VULNFROG_TLS_DOMAINS` | Comma-separated ACME domains |
| `VULNFROG_TLS_EMAIL` | ACME account email |
| `VULNFROG_TLS_CACHE_DIR` | Certificate/account cache directory |
| `VULNFROG_TLS_HTTP_LISTEN_ADDR` | HTTP-01 challenge and redirect listener |
| `VULNFROG_TLS_DIRECTORY_URL` | ACME directory URL (use staging while testing) |
| `VULNFROG_TLS_CERT_FILE` / `VULNFROG_TLS_KEY_FILE` | Manual certificate pair |

`GET /api/v1/health` reports `tls_mode`, and `vulnfrog doctor` prints it with the
health/TLS/PQC checks.

### Minimum TLS versions

Inbound and outbound TLS floors are configured independently. Both default to
`1.2`; `1.3` is optional. Invalid values fail startup validation.

| Scope | Config / flags / environment | Default |
| --- | --- | --- |
| Server inbound (`server.tls.min_version`) | `--tls-min-version`, `VULNFROG_TLS_MIN_VERSION` | `1.2` |
| Server outbound (`server.tls.outbound_min_version`) | `--tls-outbound-min-version`, `VULNFROG_TLS_OUTBOUND_MIN_VERSION` | `1.2` |
| Agent (`agent.tls_min_version`) | `vulnfrog-agent run --tls-min-version` (also `pair`, `upgrade`), `VULNFROG_AGENT_TLS_MIN_VERSION` | `1.2` |
| CLI (`tls_min_version` in CLI config) | `--client-tls-min-version`, `VULNFROG_CLIENT_TLS_MIN_VERSION` | `1.2` |

The server inbound floor applies to the built-in HTTPS listener (`server.tls`).
The outbound floor applies to every server client, including OSV, KEV, and EPSS
advisory fetches, alert and wakeup webhooks, OIDC discovery and token requests,
S3 and ClickHouse clients, SMTP STARTTLS, and agent wakeup delivery. The agent
floor applies to its server connections, including `scan --submit`, `run`,
`pair`, `enroll`, and `upgrade`. Pass the subcommand before the flag, for
example `vulnfrog-agent run --tls-min-version 1.3`; Go's `flag` parser parses
subcommand flags after the subcommand name. The CLI floor applies to its API
client, `vulnfrog mcp`, `vulnfrog doctor`, `login`, and `upgrade`.

```yaml
server:
  tls:
    min_version: "1.2"
    outbound_min_version: "1.3"
```

```yaml
agent:
  tls_min_version: "1.3"
```

### Origin-only `base_url` and `public_url`

`server.base_url` and `server.public_url` accept origin-only URLs: `http` or
`https` scheme, a host (DNS name or IP literal), and an optional port. A path,
query string, fragment, userinfo, control character, or whitespace is rejected
at startup. A trailing slash is stripped. `public_url` takes precedence over
`base_url` when both are set.

`server.rate_limit.trusted_proxies` entries are parsed and validated at server
startup. Invalid IP addresses or CIDR ranges fail startup instead of being
silently ignored, so a typo cannot quietly change which peer is trusted for
forwarded headers.

### Self-hosted agent binaries

Set `server.agent_binary_dir` (or `VULNFROG_AGENT_BINARY_DIR`) to a directory
containing `vulnfrog-agent-linux-amd64`, `vulnfrog-agent-linux-arm64`, and
`SHA256SUMS`. The server then serves `GET /agent/vulnfrog-agent-linux-{amd64,arm64}`
and `GET /agent/SHA256SUMS`; the checksum manifest is cacheable for five minutes
(`Cache-Control: public, max-age=300`). Unknown names and path traversal return
`404`. `/install.sh` tries `${SERVER_URL}/agent/` first. When that self-hosted
binary downloads cleanly, `SHA256SUMS` verification is required and the install
fails closed if the checksum is missing or mismatched; it falls back to GitHub
Releases only when the self-hosted binary returns `404` or the download fails.
This enables fully self-hosted and air-gapped agent installs.

### Async snapshot ingest

Agents and integrations can decouple collection from analysis:

```bash
curl -fsS -X POST "https://vulnfrog.example.com/api/v1/ingest/snapshot?async=1" \
  -H "Authorization: Bearer $VULNFROG_AGENT_TOKEN" \
  -H "Content-Type: application/json" --data @snapshot.json
```

The server returns `202 Accepted` with `status: "accepted"`, `snapshot_id`, and
`analysis_status: "pending"` immediately; `GET /api/v1/hosts/{id}` already shows
the new `latest_snapshot_id` and `status: "online"`. Vulnerability and posture
analysis then runs asynchronously in the background. `get_fleet_overview` exposes
the queue depth as `analysis_pending`, which drops to `0` once enrichment
completes and the host's findings and posture score reflect the new snapshot.
Omitted `?async=1` keeps the synchronous `200` response. OSV lookups are split
into four concurrent batches to bound latency on large package sets.

### Prometheus metrics endpoint

Enable a dedicated Prometheus `/metrics` listener with
`server.metrics_listen` (or `--metrics-listen`, `VULNFROG_METRICS_LISTEN`). It is
disabled by default. The listener is loopback-only: the host must be the literal
`127.0.0.1` or `::1` with a port in `1..65535`; non-loopback addresses are
rejected at startup. It serves Prometheus text exposition (`text/plain;
version=0.0.4`) with `vulnfrog_*` counters, gauges, and histograms such as
`vulnfrog_build_info`, `vulnfrog_snapshots_total`,
`vulnfrog_snapshot_analysis_seconds`, `vulnfrog_analysis_queue_depth`,
`vulnfrog_delivery_queue_depth`, `vulnfrog_collector_reports_total`,
`vulnfrog_case_transitions_total`, `vulnfrog_verification_total`, and
`vulnfrog_process_resident_memory_bytes`.

```yaml
server:
  metrics_listen: "127.0.0.1:9091"
```

### Agent keys

`server_url`, `agent_token`, `enrollment_token`, `interval`, `inventory_interval`,
`heartbeat`, `tls_min_version`, `tls_paths`, `tls_endpoints`, `docker_socket`,
`tags`, `retain_process_args`, `insecure_skip_tls`, `fim_paths`, `canary_paths`,
`logs_enabled`, `logs_interval`, `log_cursor_file`, `ebpf_enabled`,
`runtime_interval`.

### Environment variables

| Component | Variables |
| --- | --- |
| Server | `VULNFROG_LISTEN_ADDR`, `VULNFROG_BASE_URL`, `VULNFROG_DB_PATH`, `VULNFROG_SESSION_SECRET`, `VULNFROG_ADMIN_EMAIL`, `VULNFROG_ADMIN_PASSWORD`, `VULNFROG_ALLOW_HTTP_BOOTSTRAP`, `VULNFROG_COOKIE_SECURE`, `VULNFROG_ENABLE_OSV`, `VULNFROG_PUBLIC_URL`, `VULNFROG_METRICS_LISTEN`, `VULNFROG_OFFLINE_BUNDLE`, `VULNFROG_OFFLINE_BUNDLE_MAX_AGE`, `VULNFROG_BUNDLE_PUBKEY`, `VULNFROG_PROOF_SIGNING_KEY_FILE`, `VULNFROG_AGENT_DOWNLOAD_URL`, `VULNFROG_AGENT_BINARY_DIR`, `VULNFROG_AIRGAP_MODE`, `VULNFROG_ADVISORY_REFRESH_INTERVAL`, `VULNFROG_EPSS_SPIKE_THRESHOLD`, `VULNFROG_TLS_MODE`, `VULNFROG_TLS_MIN_VERSION`, `VULNFROG_TLS_OUTBOUND_MIN_VERSION`, `VULNFROG_TLS_DOMAINS`, `VULNFROG_TLS_EMAIL`, `VULNFROG_TLS_CACHE_DIR`, `VULNFROG_TLS_HTTP_LISTEN_ADDR`, `VULNFROG_TLS_DIRECTORY_URL`, `VULNFROG_TLS_CERT_FILE`, `VULNFROG_TLS_KEY_FILE` |
| Server log store | `VULNFROG_LOG_DRIVER`, `VULNFROG_LOG_DIR`, `VULNFROG_LOG_RETENTION_DAYS`, `VULNFROG_CLICKHOUSE_URL`, `VULNFROG_CLICKHOUSE_DB`, `VULNFROG_CLICKHOUSE_USER`, `VULNFROG_CLICKHOUSE_PASSWORD`, `VULNFROG_CLICKHOUSE_TIMEOUT`, `VULNFROG_CLICKHOUSE_MAX_INSERT_ROWS`, `VULNFROG_S3_ENDPOINT`, `VULNFROG_S3_REGION`, `VULNFROG_S3_BUCKET`, `VULNFROG_S3_PREFIX`, `VULNFROG_S3_ACCESS_KEY`, `VULNFROG_S3_SECRET_KEY`, `VULNFROG_S3_TIMEOUT`, `VULNFROG_S3_RECONCILE_INTERVAL`, `VULNFROG_S3_UPLOAD_CONCURRENCY`, `VULNFROG_S3_UPLOADS_PER_PASS`, `VULNFROG_S3_PASS_BUDGET`, `VULNFROG_PARQUET_COMPACT_MIN_FILES`, `VULNFROG_PARQUET_AUTO_COMPACT_MIN_FILES`, `VULNFROG_PARQUET_COMPACT_BATCH_MIB` |
| Server tuning and retention | `VULNFROG_AUTO_CLOSE_VERIFIED_CASES`, `VULNFROG_STALE_SNAPSHOT_THRESHOLD`, `VULNFROG_OFFLINE_CHECK_INTERVAL`, `VULNFROG_ANALYSIS_WORKERS`, `VULNFROG_ANALYSIS_MAX_PENDING`, `VULNFROG_DELIVERY_WORKERS`, `VULNFROG_DELIVERY_POLL_INTERVAL`, `VULNFROG_PRUNE_INTERVAL`, `VULNFROG_SNAPSHOT_PRUNE_BUDGET_MIB`, `VULNFROG_HISTORY_RETENTION_DAYS`, `VULNFROG_SNAPSHOT_RETENTION_DAYS` |
| Server OIDC SSO | `VULNFROG_OIDC_ENABLED`, `VULNFROG_OIDC_DISPLAY_NAME`, `VULNFROG_OIDC_ISSUER_URL`, `VULNFROG_OIDC_CLIENT_ID`, `VULNFROG_OIDC_CLIENT_SECRET`, `VULNFROG_OIDC_SCOPES`, `VULNFROG_OIDC_ALLOWED_DOMAINS`, `VULNFROG_OIDC_EMAIL_VERIFIED_REQUIRED`, `VULNFROG_OIDC_GROUP_CLAIM`, `VULNFROG_OIDC_GROUP_ROLE_MAP`, `VULNFROG_OIDC_DEFAULT_ROLE`, `VULNFROG_OIDC_AUTO_PROVISION`, `VULNFROG_OIDC_DISABLE_PASSWORD_LOGIN`, `VULNFROG_OIDC_ALLOW_INSECURE_HTTP` |
| Server rate limits | `VULNFROG_RATE_LIMIT_ENABLED`, `VULNFROG_RATE_LIMIT_TRUSTED_PROXIES`, `VULNFROG_RATE_LIMIT_MAX_BUCKETS`, `VULNFROG_RATE_LIMIT_AUTH_PER_MINUTE`, `VULNFROG_RATE_LIMIT_AUTH_BURST`, `VULNFROG_RATE_LIMIT_PAIRING_PER_MINUTE`, `VULNFROG_RATE_LIMIT_PAIRING_BURST`, `VULNFROG_RATE_LIMIT_PUBLIC_PER_MINUTE`, `VULNFROG_RATE_LIMIT_PUBLIC_BURST`, `VULNFROG_RATE_LIMIT_AGENT_PER_MINUTE`, `VULNFROG_RATE_LIMIT_AGENT_BURST`, `VULNFROG_RATE_LIMIT_API_PER_MINUTE`, `VULNFROG_RATE_LIMIT_API_BURST` |
| CLI | `VULNFROG_URL`, `VULNFROG_API_KEY`, `VULNFROG_WORKSPACE`, `VULNFROG_CLIENT_TLS_MIN_VERSION`, `XDG_CONFIG_HOME`, `NO_COLOR` |
| Agent | `VULNFROG_SERVER_URL`, `VULNFROG_AGENT_TOKEN`, `VULNFROG_ENROLL_TOKEN` (preferred), `VULNFROG_ENROLLMENT_TOKEN` (legacy), `VULNFROG_INTERVAL`, `VULNFROG_INVENTORY_INTERVAL`, `VULNFROG_HEARTBEAT`, `VULNFROG_AGENT_TLS_MIN_VERSION`, `VULNFROG_TLS_PATHS`, `VULNFROG_TLS_ENDPOINTS`, `VULNFROG_DOCKER_SOCKET`, `VULNFROG_AGENT_TAGS`, `VULNFROG_RETAIN_PROCESS_ARGS`, `VULNFROG_INSECURE_SKIP_TLS`, `VULNFROG_FIM_PATHS`, `VULNFROG_CANARY_PATHS`, `VULNFROG_ENABLE_LOGS`, `VULNFROG_LOGS_INTERVAL`, `VULNFROG_LOG_CURSOR_FILE`, `VULNFROG_ENABLE_EBPF`, `VULNFROG_RUNTIME_INTERVAL` |

### FIM, log shipping, and runtime detection

FIM baselines for the built-in critical paths are always collected. Add extra paths
with glob support. Log shipping and runtime detection stay off until you opt in:

```yaml
agent:
  fim_paths:
    - "/var/www/**/*"
    - "/etc/nginx/**/*.conf"
  retain_process_args: false  # default: keep argv[0] only and strip the rest
  logs_enabled: false        # opt-in log shipping
  logs_interval: 60s
  # log_cursor_file: "/var/lib/vulnfrog-agent/logs.cursor.json"
  ebpf_enabled: false        # opt-in runtime detection
  runtime_interval: 30s
```

Enable log shipping with `logs_enabled: true`, `VULNFROG_ENABLE_LOGS=true`, or
`vulnfrog-agent run --enable-logs`. The cursor file persists inode and offset state
so restarts and log rotation do not replay or skip events.

Process inventory strips raw arguments by default: snapshots retain PID, PPID,
user, `comm`, `argv[0]`, and network/listening context, not the rest of the command
line. Opt in with `--retain-process-args`, `retain_process_args: true`, or
`VULNFROG_RETAIN_PROCESS_ARGS=true`; retained arguments still pass through the
shared secret scrubber.

Enable runtime detection with `ebpf_enabled: true`, `VULNFROG_ENABLE_EBPF=true`, or
`--enable-ebpf`; granting the kernel capabilities requires the eBPF systemd drop-in
described in [DETECTION_AND_COMPLIANCE.md](DETECTION_AND_COMPLIANCE.md#enable-and-tune-the-sensor).
Detection rules, canaries, and allowlists are documented there as well.

### Discovery endpoints

```bash
curl -fsS https://vulnfrog.example.com/                 # {"name":"vulnfrog-server","mode":"headless",...}
curl -fsS https://vulnfrog.example.com/api/v1/health    # status, version, fips_build, fips_enabled, fips_enforced, fips_module_version, tls_mode, log_driver, log_retention_days
curl -fsS https://vulnfrog.example.com/.well-known/oauth-protected-resource
curl -fsS https://vulnfrog.example.com/.well-known/oauth-authorization-server
```

## Security hardening defaults (v0.12.1)

### HTTP bootstrap is closed by default

`POST /api/v1/auth/setup` returns `403 Forbidden` unless HTTP bootstrap is
explicitly enabled. Use the local CLI for first-run setup:

```bash
vulnfrog server init --config /etc/vulnfrog/server.yaml --email ops@example.com
```

To enable the endpoint for a controlled deployment workflow, set
`server.allow_http_bootstrap: true`, `VULNFROG_ALLOW_HTTP_BOOTSTRAP=true`, or
`--allow-http-bootstrap=true` (`--allow-http-bootstrap=false` is the default).
Leave it `false` in production. The
`GET /api/v1/auth/status` response exposes `initialized`, `needs_setup`, and
`http_bootstrap_enabled` so provisioning automation can check state without
probing the setup endpoint. Initial admin bootstrap itself is atomic: the admin,
built-in system roles, and `owner` membership are committed in one SQLite
transaction, and the server exits non-zero if a configured admin bootstrap
fails for a real reason.

### Process arguments and outbound secret scrubbing

Routine process inventory keeps executable-level context only by default: PID,
PPID, user, `comm`, `argv[0]`, and listening/network information. Raw command
arguments are dropped before the snapshot leaves the host. Restore scrubbed
arguments only when the visibility is required:

```yaml
agent:
  retain_process_args: true
```

```bash
vulnfrog-agent run --retain-process-args
export VULNFROG_RETAIN_PROCESS_ARGS=true
```

Retained arguments still pass through the shared pure-Go scrubber, which removes
sensitive CLI flags (`--password`, `-p`, `--token`, `--secret`, `--api-key`,
`--key`, `--auth`, `--header`, and variants), secret `KEY=VALUE` environment
assignments, URL credentials and sensitive query parameters, HTTP
`Authorization` / `Bearer` / `Basic` headers, known token prefixes (`vf_`,
`vfk_`, `vfa_`, `vfo_`, `ghp_`, `github_pat_`, `sk-`, `AKIA`, `xoxb-`, JWTs), and
PEM blocks. Runtime detection evaluates behavioral and signature rules against
raw arguments in memory first, then redacts retained runtime events, log-store
records, findings, and outbound alert/wakeup payloads. Opting into argument
retention never disables scrubbing.

### HMAC secret minimums

Go 1.26 strict FIPS mode (`GODEBUG=fips140=only`) panics on HMAC keys shorter than
112 bits, so Vulnfrog enforces a centralized **16-byte (128-bit) minimum** and
recommends 32+ bytes. The rule applies to:

- `server.session_secret` on server startup;
- a webhook alert channel `secret` when non-empty;
- an agent wakeup `secret` or `webhook_secret` when non-empty.

REST returns `400 Bad Request`, MCP returns a JSON-RPC tool error, and startup
or declarative reconciliation returns a validation error for short values;
delivery paths also re-check before signing so a legacy short secret stored
before the upgrade is rejected instead of panicking in strict FIPS mode. `openssl rand -hex 32` produces a 32-byte value (64 hex characters).

### Agent upgrade digest guard

`vulnfrog-agent upgrade` requires an explicit `--sha256` digest when
`--insecure` skips TLS verification, and when downloading over non-loopback
plaintext `http://`. `SHA256SUMS` is never auto-trusted over unverified transport;
checksum, binary-magic, and atomic-replace checks still run after the digest is
pinned.

```bash
sudo vulnfrog-agent upgrade --version latest
sudo vulnfrog-agent upgrade --version latest --download-url http://mirror.internal/vulnfrog-agent \
  --sha256 <64-hex-digest>
sudo vulnfrog-agent upgrade --version latest --insecure --sha256 <64-hex-digest>
```

See [evidence/egress-and-benchmarks.md](evidence/egress-and-benchmarks.md) for the traced zero-telemetry proof and benchmark fixtures that run against the hardened defaults.

### Least-privilege Tailscale and mesh ACL hygiene

When Vulnfrog servers, agents, or operators communicate over Tailscale or another
mesh VPN, do not rely on flat broad access such as `autogroup:member` reaching every
host on every port. Scope mesh ACLs by provider tag and destination port: for
example, allow only an administrator tag to reach the Vulnfrog server on TCP `443`,
and allow agent tags to reach only the server's HTTPS endpoint they require. Keep
SSH, the server API, and any other service listening on the mesh interface behind
separate explicit grants.

Mesh provider tags are independent of Vulnfrog's host tags (`env=prod`,
`role=web`); assign both deliberately and review ACL changes together with host
enrollment. A private mesh address is not public internet exposure, but a
fabricated or overly broad mesh grant still lets a compromised device reach the
control plane or lateral services. Prefer short-lived or scoped credentials for
operator clients, and avoid exposing the Vulnfrog HTTP listener to the mesh without
TLS.

## Strict FIPS runtime mode

Official builds use the CMVP-validated Go Cryptographic Module v1.0.0 (Certificate
#5247), with FIPS 140-3 mode enabled by default. CMVP validation applies to the Go
Cryptographic Module under its Security Policy, not an independent certification
of the Vulnfrog application itself.

For official `GOFIPS140=v1.0.0` builds, the default runtime mode is
`GODEBUG=fips140=on`, which is active automatically without any `GODEBUG`
override. Production Docker and systemd units should **not** add unnecessary
`GODEBUG=fips140=only` overrides.

`GODEBUG=fips140=off` disables runtime FIPS 140-3 mode; `fips_enabled` then
reports `false` even when `fips_build` is `true`.

### Strict assessment mode (`GODEBUG=fips140=only`)

Per Go's [FIPS 140-3 documentation](https://go.dev/doc/security/fips140),
`GODEBUG=fips140=only` is a best-effort testing and assessment mode (**not**
recommended for production) that can return errors or panic on non-approved
algorithms or weak keys (including HMAC keys shorter than 112 bits / 14 bytes)
and may produce false positives, false negatives, or crashes. Production
deployments should stay on the default `GODEBUG=fips140=on` runtime mode.
Vulnfrog retains `GODEBUG=fips140=only` in CI and release test gates and for
local assessment runs:

```bash
GODEBUG=fips140=only vulnfrog serve --config /etc/vulnfrog/server.yaml
GODEBUG=fips140=only vulnfrog status
GODEBUG=fips140=only vulnfrog-agent run
```

Under `GODEBUG=fips140=only`, a conservative Vulnfrog project policy rejects
`EdDSA`/Ed25519 OIDC ID tokens and keys, restricting OIDC to the RSA and ECDSA
families (the Go Cryptographic Module v1.0.0 / CMVP #5247 itself includes EdDSA).
Strict mode also rejects HMAC keys below 112 bits (14 bytes), while Vulnfrog
enforces a 16-byte (128-bit) minimum (32+ bytes recommended) for
`session_secret`, webhook `secret`, and wakeup `secret` / `webhook_secret`.

### Runtime introspection fields

`GET /`, `GET /api/v1/health`, and `GET /api/v1/ready` report:

- `fips_build`: legacy compatibility boolean (`version.IsFIPS()`), `true` when
  compiled with `-X .../internal/version.FIPSBuild=true` **or** when runtime
  FIPS mode is enabled (`crypto/fips140.Enabled()`); do not rely on `fips_build`
  alone as proof of a frozen-module build (for example, `GOFIPS140=off GODEBUG=fips140=only`
  reports `fips_build: true` with `fips_module_version: "latest"`).
- `fips_enabled`: `crypto/fips140.Enabled()` (`true` in `on` and `only`, `false` in `off`).
- `fips_enforced`: `crypto/fips140.Enforced()` (`true` only in `only`).
- `fips_module_version`: `crypto/fips140.Version()` (e.g. `"v1.0.0"` on official
  `GOFIPS140=v1.0.0` builds, another resolved version for other frozen modules,
  or `"latest"` when built without a frozen module).

`vulnfrog version`, `vulnfrog version --json`, `vulnfrog server version`,
`vulnfrog-agent version`, `vulnfrog status --json`, and `vulnfrog doctor`
(`--json` and `--bundle`) report all four fields (`fips` / `fips_build`,
`fips_enabled`, `fips_enforced`, and `fips_module_version`). Human-readable
`vulnfrog status` and API-key `vulnfrog login --key` summarize runtime status,
enforcement, and module version (e.g. `FIPS 140-3: enabled (module v1.0.0)` or
`disabled (module v1.0.0)`). Record `fips_enabled`, `fips_enforced`, and
`fips_module_version` together as runtime/module evidence.

## Universal log ingest and Datadog archives

Vulnfrog can ingest logs that did not come from the agent's file tailer, so
existing Syslog/CEF/LEEF/JSON/OTLP streams and local Datadog archive exports can
feed the same log store, detection rules, search, and compliance evidence.

```bash
vulnfrog ingest --format syslog --input ./auth.log --hostname web-1 --source auth
vulnfrog ingest --format cef --input ./cef.ndjson --dry-run
vulnfrog ingest --format leef --input ./leef.log
vulnfrog ingest --format json --input ./events.jsonl --source app
vulnfrog ingest --format otlp --input ./otlp-logs.json
vulnfrog ingest --format datadog-s3 --input ./datadog-archive/ --dry-run
vulnfrog ingest --format datadog-s3 --input ./datadog-archive/ --hostname web-1
```

- **Formats.** `syslog` parses RFC 5424, RFC 3164, and RFC 6587 octet-counted
  framing; `cef` parses ArcSight CEF escaping and extensions; `leef` parses LEEF
  delimiters; `json`/`jsonl` accepts JSON objects or arrays with 64-bit timestamp
  handling and line bounds; `otlp` parses one OTLP JSON log export envelope per
  input (not newline-delimited JSONL) with resource, scope, attribute,
  isolation-depth, and timestamp bounds. `--input -` reads
  stdin for the raw formats. `--dry-run` parses and validates locally without
  contacting the server. `--host`/`--hostname` attribute events, and
  `--source` sets a custom source label.
- **HTTP API.** `POST /api/v1/ingest/logs` (requires `compliance:policy`) accepts
  a bounded JSON body (`format`: `syslog|cef|leef|json|otlp|canonical`,
  `payload` for raw text formats, `events` for `canonical`, optional `host_id`,
  `hostname`, `source`, and `dry_run`; max 2 MiB request, 4 MiB gzip-expanded,
  max 500 events per batch). The CLI uploads parsed canonical events in bounded
  batches. Ingested events are appended to the configured log store, never to
  SQLite.
- **Datadog local archive import.** `--format datadog-s3` reads a local directory
  or file containing Datadog JSONL/gzip archive exports (`*.json`, `*.jsonl`,
  `.gz`, concatenated gzip members) and emits deduplicated canonical events.
  Despite the historical format name, it performs **local file import**, not an
  S3 fetch, and `--input -` is rejected.
- **Safety bounds.** Reserved sources (`audit`, `ebpf`, and `runtime`) are
  rejected for custom sources so external ingest cannot impersonate system-owned
  streams. Raw inputs are capped at 4 MiB. Datadog archive walks reject symlinked directories and
  symlinked file components, open files descriptor-relatively with `O_NOFOLLOW`
  and regular-file checks, cap file count (default 1000, max 5000), per-file and
  total compressed/decompressed sizes, compression ratio (decompression-bomb
  guard), total events, parse errors, and dedupe entries, and report partial
  progress on late corruption instead of silently succeeding.

## OCSF SIEM export, ticketing, and ChatOps

**OCSF v1.3.0 SIEM export.** Vulnfrog maps findings, runtime events, cases, and
compliance results to OCSF v1.3.0 Findings category classes `2001` (Security
Finding), `2002` (Vulnerability Finding), `2003` (Compliance Finding), `2004`
(Detection Finding), and `2005` (Incident Finding). Export to JSON or NDJSON or
deliver through configured sinks:

```bash
vulnfrog export ocsf --types finding,runtime,case,compliance --format ndjson --out ocsf.ndjson
vulnfrog export sinks list
vulnfrog export sinks add --name splunk --kind splunk_hec --config url=https://splunk.example/services/collector --config token=...
vulnfrog export dispatch --types finding --sink-id <sink-id>
```

Supported sink kinds are `splunk_hec`, `sentinel`, `google_secops`, `datadog`,
`elastic`, and `syslog_cef` (TLS syslog with CEF, optional framing). Sink
delivery is optional and disabled until configured; egress uses the shared
SSRF-pinned policy with disabled redirects, response-size caps, pinned TLS floors,
secret masking, and credential discard when a destination changes. Delivery
state is outbox-backed so retries are bounded and failure payloads are scrubbed.

**Bidirectional ticketing.** Connect Jira, GitHub, GitLab, Linear, or ServiceNow:

```bash
vulnfrog tickets integrations list
vulnfrog tickets integrations add --name jira --provider jira --config url=https://acme.atlassian.net --config project=SEC --config email=secops@example.com --config api_token=...
vulnfrog tickets sync --integration-id <id> --entity-type case --entity-id <case-id>
vulnfrog tickets list
vulnfrog tickets pull <link-id>
vulnfrog tickets sync-proof <case-id>
```

Ticket links use deterministic dedupe keys and occurrence awareness, optimistic
CAS reservations and stale-claim takeover for concurrent sync, and marker-based
comment deduplication. When a verified remediation proof closes a case, linked
tickets can be closed automatically with proof markers; `pull` reconciles remote
status back while refusing to override verified closed links. Provider adapters
reject redirects and oversized responses and never carry credentials to a
changed host.

**Signed Slack/Teams ChatOps.** ChatOps action handlers are **API-driven signed
webhooks**, not CLI subcommands. Register a Slack or Teams integration with its
signing secret/tenant configuration; incoming action requests are verified with
HMAC signatures, timestamp skew bounds, tenant checks, and a replay cache before
performing allowlisted actions. Secrets are masked in API responses, and
workspace/user links bind actions to authorized operators.

## Kubernetes posture and OCI image scanning

**Kubernetes posture (`vulnfrog k8s scan`).** Evaluates a cluster snapshot plus
optional Kubernetes audit logs for rules `K8S-001` through `K8S-010`:

| Rule | Finding |
| --- | --- |
| `K8S-001` | Privileged container (including privileged DaemonSet containers) |
| `K8S-002` | Pod shares host namespaces or DaemonSet shares host namespaces |
| `K8S-003` | HostPath volume mounted |
| `K8S-004` | Dangerous container security context |
| `K8S-005` | ServiceAccount token automounted |
| `K8S-006` | Workload uses the default ServiceAccount |
| `K8S-007` | `cluster-admin` bound to risky subjects |
| `K8S-008` | Risky RBAC permission grant |
| `K8S-009` | Exposed workload |
| `K8S-010` | Container runs as root on an exposed workload |

```bash
vulnfrog k8s scan --kubeconfig ~/.kube/config --context prod --audit-log ./audit.jsonl
vulnfrog k8s scan --in-cluster
vulnfrog k8s scan --snapshot ./cluster.json --json
vulnfrog k8s audit --file ./audit.jsonl --fail-on high
```

`vulnfrog k8s scan` collects read-only via the Kubernetes API (kubeconfig or
in-cluster ServiceAccount), validates HTTPS URLs and TLS material, rejects
cross-origin credential redirects and metadata targets, enforces page/object/
byte limits, and can evaluate locally or through the Hub (`--hub`, REST
`POST /api/v1/k8s/evaluate`). `--snapshot` evaluates a supplied JSON snapshot
without contacting a cluster. The Helm chart's opt-in `k8sCollector` provisions a
least-privilege read-only ClusterRole (`get`/`list` only, no `secrets`, never the
`default` ServiceAccount). `vulnfrog k8s audit` evaluates Kubernetes audit log
JSONL (file or stdin) for `K8S-AUDIT-001` interactive pod access,
`K8S-AUDIT-002` secret read access, `K8S-AUDIT-003` RBAC mutation/escalation or
impersonation, `K8S-AUDIT-004` anonymous API access, `K8S-AUDIT-005` privileged
or host-namespace pod creation, and `K8S-AUDIT-006` ServiceAccount token
creation.

**Native OCI image scanning (`vulnfrog oci scan`).** Scans a Registry v2 image
reference, a local OCI image layout, or an OCI/Docker save tar archive:

```bash
vulnfrog oci scan registry.example.com/team/app:1.0 --platform linux/amd64
vulnfrog oci scan --layout ./oci-layout --vex ./openvex.json --offline --bundle ./bundle.json
vulnfrog oci scan --archive ./image.tar --offline --bundle ./bundle.json --fail-on high --fail-on-kev --fail-on-unknown
vulnfrog oci scan registry.example.com/team/app:1.0 --docker-config ~/.docker/config.json
```

It parses dpkg, apk, RPM (NDB/SQLite/BDB), Go module, npm (`package-lock.json`),
and PyPI metadata from image layers, then matches OSV advisories (or a local
offline advisory bundle with `--offline --bundle`; local `--bundle` parses the
bundle JSON directly, so verify detached signatures separately with
`vulnfrog bundle verify`), CISA KEV, EPSS, and optional OpenVEX suppression
documents. Local OCI layouts and archives still query OSV unless `--offline` is
passed; local `--fail-on-kev` has no KEV or EPSS source without `--bundle`, so
supply a verified bundle containing current KEV data (`kev_cves`; an empty
`kev_cves` list is accepted without triggering `--fail-on-unknown`) together
with `--fail-on-unknown` for strict local KEV gating.
`vulnfrog oci scan --hub` (REST `POST /api/v1/oci/scan`, requiring
`scans:evaluate`) returns OCI image scan reports; correlating image findings
with Kubernetes workload graph context uses `POST /api/v1/k8s/evaluate` with
both `cluster` and `images`. Registry access enforces HTTPS (private
registries require `--allow-private-registry` while metadata blocks remain),
trusted auth-realm mappings so bearer credentials are only sent to trusted
realms, cross-origin redirect credential stripping, digest verification, and
bounded descriptor/layer extraction. Local archive extraction rejects path
traversal, tracks whiteouts and replacements, and enforces
decompression-ratio/size/index bounds. Image contents are never executed. Exit
codes follow the scan-gate convention (`0` pass, including incomplete
evaluations by default with a warning; `1` policy violation; `2` invalid input;
`3` runtime/auth error; `4` incomplete evaluation when `--fail-on-unknown` is
set and no policy violation occurred).

## Declarative IaC

Add a `declarative:` block to `server.yaml` (top-level, or nested under `server:`)
to manage workspaces, policies, custom roles, alert channels, and wakeups as code.
Every `vulnfrog serve` startup reconciles the block idempotently: records are
matched by name and updated in place, so restarts never create duplicates. String
values expand `${ENV_VAR}` and `${ENV_VAR:-default}` before reconciliation.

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
        default_triage_prompt: "Investigate case {{case_id}} ({{severity}}, {{event}}) in {{workspace_id}} via {{mcp_resource}} before remediation."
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
      include_mcp_token: false     # OpenClaw rejects out-of-band tokens; use a preconfigured connector
      min_severity: "high"
      repeat_mode: "once"          # send once per open finding, then once_skipped
      config:
        url: "${OPENCLAW_HOOK_URL:-https://openclaw.example.com}"
        token: "${OPENCLAW_HOOK_TOKEN}"
        prompt_template: "Investigate case {{case_id}} ({{severity}}): {{resource_uri}}"
```

Secrets stay in the environment; the server masks them on every REST and MCP read.
Every reconciliation action is written to the governance audit log with
`transport: "declarative"`. See [`vulnfrog.example.yaml`](../vulnfrog.example.yaml)
for a complete example, including `default_alert_severity`, alert cooldowns,
certificate thresholds, and `kev_promoted` / `epss_spike` wakeup events.

The same declarative configuration can be exported, validated, and applied
against a running server without editing `server.yaml`:

```bash
vulnfrog config export --out config.yaml        # deterministic YAML (--json for JSON)
vulnfrog config validate --file config.yaml
vulnfrog config apply --file config.yaml --dry-run
vulnfrog config apply --file config.yaml
```

`config export` writes workspaces, policies, custom roles, alert channels, and
wakeups in deterministic order, exports only authorized resources and custom
roles (never built-in system roles), omits recognized secret fields (tokens,
keys, passwords, and masked values), strips URL userinfo, query strings, and
fragments while preserving URL paths and prompt text (review exported files
before sharing or committing), drops expired scan exceptions, and writes
`--out` as `0600`. `config validate`
strictly parses YAML or JSON (unknown fields rejected, up to 1 MiB) before any
write and shares validation with REST and MCP. `config apply` validates first,
reconciles idempotently, never deletes resources absent from the file, reports
created/updated/unchanged/failed counts (or ordered JSON items with `--json`),
and reports partial failures without rolling back completed items; `--dry-run`
prints counts by default (or ordered per-item actions with `--json`) without
writing.

Re-applying an exported file preserves existing secrets: omitted or masked
values (`********` or `****suffix`) leave stored secrets unchanged, explicit new
values replace them, and an unresolved masked secret on a new resource is
rejected before any write. Policy `default_triage_prompt` and wakeup
`config.prompt_template` (including the CLI `--prompt-file` path) all run the
same six-placeholder validator for `{{case_id}}`, `{{resource_uri}}`,
`{{severity}}`, `{{event}}`, `{{workspace_id}}`, and `{{mcp_resource}}`;
unsupported placeholders are rejected by `config validate`, REST, and MCP, and
legacy stored templates fall back to the built-in safe brief at delivery.

## Alerts and agent wakeups

Vulnfrog alerts humans through Discord, Slack, Telegram, email, PagerDuty, and
generic webhooks, and wakes external AI agents through OpenClaw, Hermes, or a
generic agent webhook. The server **never stores an LLM key**: it sends a structured
brief to a gateway you already control.

### Default alert severity

Workspace policy carries `default_alert_severity`, inherited by alert channels and
wakeups that omit `min_severity`. Set it once per workspace:

```bash
vulnfrog policy set --alert-severity high
vulnfrog setup --alert-severity high
```

The onboarding interview and declarative `workspaces[].policy.default_alert_severity`
set the same value. Explicit per-channel or per-wakeup `min_severity` always wins
unless the workspace severity floor is enforced.

### Routing selectors, severity floors, and delivery budgets

Alert channels and wakeups accept scoped routing options, validated on create
and update:

- **Selectors:** repeatable `--host-tag k=v` (a bare `--host-tag env` matches any
  host carrying the key) and repeatable `--category <category>` limit delivery
  to matching hosts and findings. The 11 categories are `exposure`,
  `toxic_combo`, `ssh`, `firewall`, `docker`, `cve`, `tls`, `compliance`, `fim`,
  `logs`, and `runtime`. `--clear-host-tags` and `--clear-categories` remove
  selectors.
- **Severity floors:** omitting `min_severity` inherits workspace
  `default_alert_severity` on creation and preserves the existing stored
  threshold on update. Workspace `min_alert_severity` is a floor; setting
  `enforce_min_alert_severity: true` (or
  `vulnfrog policy set --enforce-min-alert-severity`) raises any channel or
  wakeup threshold that is less severe than that floor. Otherwise an explicit
  per-channel or per-wakeup `min_severity` wins.
- **Cooldowns:** per-channel `--cooldown <minutes>` overrides workspace
  `alert_cooldown_minutes` (default `60`; `0` disables cooldown; per-channel
  override max `43200`), and `--inherit-cooldown` clears the override so the
  channel follows the workspace value again. Wakeups use their own `--cooldown`
  (default `30`) and `--max-per-hour` (default `10`).
- **Timeouts and payloads:** `--timeout` accepts a whole number of seconds from
  `1s` to `30s` (default `10s`) for alert channels and wakeups.
  `--payload-mode standard|compact` defaults to `standard`; `compact` is
  supported only by generic `webhook` alert channels and `agent_webhook`
  wakeups and is rejected for other types. Compact `webhook` alert payloads
  keep workspace/host identifiers, fingerprint, title, severity, category, rule,
  case/dedup metadata, and `url` without evidence or remediation fields;
  compact `agent_webhook` wakeup payloads keep event, severity, workspace, case,
  resource URI, and MCP metadata while omitting `prompt` and `evidence`.
- **Storm and retry policy:** workspace `policy.storm` overrides the storm
  defaults (`window_seconds` `10..3600` default `60`, `threshold` `2..1000`
  default `20`, `pause_seconds` `30..86400` default `900`). Workspace
  `policy.notification_max_attempts` (`1..10`, default `5`) and
  `policy.notification_retry_seconds` (`1..300`, default `5`) bound delivery
  outbox retries. Set them with `vulnfrog policy set --storm-window`,
  `--storm-threshold`, `--storm-pause`, `--notification-max-attempts`, and
  `--notification-retry-seconds`.

```bash
vulnfrog alert create --name ops-webhook --type webhook \
  --webhook-url https://hooks.example.com/ops --min-severity high \
  --host-tag env=prod --category cve --category exposure \
  --cooldown 15 --timeout 15s --payload-mode compact
vulnfrog wakeup create --name hermes-prod --type hermes \
  --target-url https://hermes.example.com/hook --secret "$HERMES_WEBHOOK_SECRET" \
  --host-tag env=prod --category runtime --timeout 20s \
  --prompt-file ./runbooks/hermes-triage.md
vulnfrog policy set --min-alert-severity high --enforce-min-alert-severity \
  --storm-threshold 25 --notification-max-attempts 6 --notification-retry-seconds 10
```

### PagerDuty Events API v2

PagerDuty is a native channel type. The server POSTs Events API v2 payloads to
`https://events.pagerduty.com/v2/enqueue` by default, with `event_action:
"trigger"`, using the finding fingerprint as `dedup_key` for finding alerts and
an episode-scoped `dedup_key` for case alerts (so each case episode triggers,
acknowledges, and resolves cleanly), plus host, rule, controls, remediation, and
toxic-factor context in `payload.custom_details`. Point `--endpoint` at a
relay/proxy when required.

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
`routing_key`, bot tokens, webhook URLs, and SMTP passwords are masked on every read
and preserved when you re-submit the masked value. A webhook channel `secret` used
for HMAC signing must be at least 16 bytes when set, and delivery refuses a
legacy short secret.

### Email alert channels

Email channels send through DNS-pinned SMTP. `smtp_port` must be numeric in
`1..65535` (default `587`). `require_starttls` is parsed as a boolean (`true`,
`1`, `yes` or `false`, `0`, `no`; empty defaults to `false`). Configured values
with control characters, raw control bytes, or any other spelling are rejected
at validation and delivery.

```yaml
declarative:
  alert_channels:
    - workspace: "production"
      type: "email"
      name: "soc-email"
      config:
        smtp_host: "smtp.example.com"
        smtp_port: "587"
        require_starttls: "true"
        from: "vulnfrog@example.com"
        to: "soc@example.com"
```

The SMTP client resolves the configured hostname once through the shared
`DefaultWebhookEgressPolicy`, checks every candidate IP against the blocked
address rules, and dials the vetted IP directly instead of re-resolving at
connect time. That policy permits loopback and private/LAN destinations so
operators can use internal or local SMTP relays, while blocking metadata and
other blocked addresses and pinning the dial to the resolved IP so DNS
rebinding cannot redirect delivery.

When `require_starttls` is `true`, the server requires the `STARTTLS` extension
and fails closed before authentication if the server does not offer it.
STARTTLS uses the server outbound TLS floor (`server.tls.outbound_min_version`).
Without `require_starttls`, STARTTLS is negotiated when offered, but Go's
`net/smtp.PlainAuth` permits plaintext authentication on `localhost`; set
`require_starttls: true` to prevent cleartext credential transmission over
unencrypted connections. On the CLI, pass `--require-starttls` with
`vulnfrog alert create` (or update with `--id`) for an `email` channel to write
`require_starttls: "true"`.

### External agent wakeups

A wakeup delivers a finding to an external agent gateway with a ready-to-use
incident brief. Types: `openclaw`, `hermes`, and `agent_webhook`.

- **Cooldown** (`--cooldown`, minutes) deduplicates repeat wakeups for the same
  finding fingerprint.
- **Repeat policy** (`--repeat-mode cooldown|once`). `cooldown` (the default)
  re-sends after the cooldown window. `once` sends the first time a finding is seen
  and then records `once_skipped` for every duplicate open finding, without
  re-sending or consuming hourly quota.
- **Hourly storm budget** (`--max-per-hour`) caps total deliveries per wakeup so a
  scan burst cannot flood the agent.
- **Prompt inheritance.** If a wakeup omits `config.prompt_template`, it inherits
  the workspace `policy.default_triage_prompt`, so one policy change steers every
  external agent. The hierarchy is wakeup `prompt_template` → workspace
  `default_triage_prompt` → built-in incident brief. Prompt templates accept
  only the six trusted server-controlled placeholders `{{case_id}}`,
  `{{resource_uri}}`, `{{severity}}`, `{{event}}`, `{{workspace_id}}`, and
  `{{mcp_resource}}`; REST, MCP, and declarative validation (including
  `config validate`, `config apply`, and startup reconciliation) reject
  unsupported placeholders on wakeup and policy updates, while legacy stored
  templates fall back to the built-in safe brief at delivery time.
- **Local prompt runbooks (`--prompt-file`).** `vulnfrog wakeup create
  --prompt-file FILE` (create or update with `--id`) and `vulnfrog policy set
  --prompt-file FILE` load the template from a bounded local regular file of at
  most 64 KiB. The path is checked as a regular file before opening, so a FIFO
  or other non-regular file is rejected instead of blocking. Contents must be
  non-empty valid UTF-8 with no NUL bytes and pass the same six-placeholder
  validation as `--prompt-template`.
- **15-minute case-scoped read-only wakeup token** (`--include-mcp-token`) mints
  a `vfo_` OAuth token bound to the active remediation case, wakeup, and
  workspace (validating the active case version and trigger finding at mint
  time; neither is retained in the token binding or revalidated on access).
  Supported targets (Hermes and `agent_webhook`) receive the token only in the
  `X-Vulnfrog-MCP-Token` HTTP request header; it is never placed in the JSON
  body, prompt, stored wakeup event, or delivery outbox payload, and outbox
  retries remint a fresh token. REST, MCP, and declarative validation
  (including startup reconciliation) all reject `include_mcp_token: true` on
  OpenClaw wakeups, and delivery also rejects any legacy stored OpenClaw wakeup
  with `include_mcp_token: true` because OpenClaw cannot accept out-of-band
  token headers; leave `include_mcp_token` disabled on OpenClaw wakeups and use
  a preconfigured connector. The woken agent can read only that case's MCP
  resources (`vulnfrog://cases/{case_id}` and
  `vulnfrog://cases/{case_id}/evidence`), not call `tools/call`, and not cross
  into another workspace. Tokens expire within 15 minutes, carry no refresh
  token, and are revoked immediately when the case closes, is detached, or the
  wakeup changes. Legacy generic wakeup tokens fail closed. Test deliveries
  (`vulnfrog wakeup test`, `POST /api/v1/wakeups/{id}/test`, and `test_wakeup`)
  never mint MCP tokens, even when `include_mcp_token` is set. See
  [remediation/cases-and-verified-remediation.md](remediation/cases-and-verified-remediation.md#case-scoped-wakeup-credentials-and-prompt-boundary).
- **HMAC signing secrets** (`secret` or `webhook_secret`) must be at least 16 bytes
  when set. The dispatcher re-validates before signing, so a short legacy secret
  causes a clear configuration/delivery error rather than a FIPS panic.
- **No LLM keys in the server.** OpenClaw receives `message`, `name`, `agentId`,
  `wakeMode`, and `deliver` (or `text` and `mode` in `endpoint_mode: wake`);
  Hermes and `agent_webhook` receive the structured incident payload with
  `event_id`, `event`, `severity`, `workspace_id`, `case_id`, `resource_uri`,
  `prompt`, `evidence`, `mcp.resource`, `mcp.token_expires_at`, and `sent_at`.
  The case-scoped token itself is sent only in the `X-Vulnfrog-MCP-Token`
  header.

```bash
# OpenClaw: /hooks/agent, bearer token, agent "soc" (no out-of-band MCP token)
vulnfrog wakeup create --name soc-openclaw --type openclaw \
  --target-url https://openclaw.example.com --token "$OPENCLAW_HOOK_TOKEN" \
  --agent-id soc --cooldown 30 --max-per-hour 10 \
  --min-severity high --events runtime_detection,attack_path,kev_cve

# Hermes: HMAC-SHA256 X-Hub-Signature-256 + X-Vulnfrog-Signature, header-only MCP token
vulnfrog wakeup create --name hermes-responder --type hermes \
  --target-url https://hermes.example.com/hook --secret "$HERMES_WEBHOOK_SECRET" \
  --include-mcp-token --cooldown 15 --max-per-hour 6 --min-severity critical

vulnfrog wakeup list
vulnfrog wakeup test <wakeup-id>
vulnfrog wakeup history        # sent, cooldown_skipped, once_skipped, rate_limited, failed
vulnfrog wakeup delete <wakeup-id>
```

Trigger events: `runtime_detection`, `attack_path`, `fim_change`, `kev_cve`,
`kev_promoted`, `epss_spike`, and `finding_opened` (the default set). A custom
`--prompt-template` can use only the six trusted placeholders `{{case_id}}`,
`{{resource_uri}}`, `{{severity}}`, `{{event}}`, `{{workspace_id}}`, and
`{{mcp_resource}}`. Templates with any other placeholder are rejected by REST,
MCP, and declarative validation, and any legacy stored template with unsupported
placeholders falls back to the built-in safe brief at delivery time. Delivery history is available over REST at `/api/v1/wakeups/events` and via
`vulnfrog wakeup history`; wakeup rules and test dispatches can be managed through
the `list_wakeups`, `upsert_wakeup`, `delete_wakeup`, and `test_wakeup` MCP tools.

Set one workspace prompt and inherit it everywhere; use `once` for page-once
behavior:

```bash
vulnfrog policy set \
  --default-triage-prompt "Investigate case {{case_id}} ({{severity}}, {{event}}) in {{workspace_id}} via {{resource_uri}} and {{mcp_resource}}." \
  --canary-path /etc/vulnfrog/canary-creds.txt

vulnfrog wakeup create --name page-once --type agent_webhook \
  --target-url https://agents.example.com/hook --min-severity high \
  --events runtime_detection --repeat-mode once
```

Alert, wakeup, and pairing endpoints over the authenticated REST API:

| Endpoint | Method | Use |
| --- | --- | --- |
| `/api/v1/alert-channels` | `GET`, `POST` | List or upsert Discord, Slack, Telegram, email, PagerDuty, and webhook channels |
| `/api/v1/alert-channels/{id}/test` | `POST` | Send a test notification |
| `/api/v1/alert-events` | `GET` | Alert delivery history |
| `/api/v1/wakeups` | `GET`, `POST` | List or upsert OpenClaw, Hermes, and agent-webhook wakeups |
| `/api/v1/wakeups/{id}` | `PUT`, `PATCH`, `DELETE` | Update or delete a wakeup |
| `/api/v1/wakeups/{id}/test` | `POST` | Send a test wakeup (never mints an MCP token) |
| `/api/v1/wakeups/events` | `GET` | Wakeup delivery history (`sent`, `cooldown_skipped`, `once_skipped`, `rate_limited`, `failed`) |
| `/api/v1/pairings` | `GET` | List pending/approved/rejected/consumed pairing requests |
| `/api/v1/pairings/{code}/approve` | `POST` | Approve a zero-secret pairing request |
| `/api/v1/pairings/{code}/reject` | `POST` | Reject a pairing request |

## Rate limiting and CSRF protection

Every request passes through one token-bucket limiter before routing, including
`/mcp`. The limiter assigns a tier and returns `429 Too Many Requests` with
`Retry-After` when the bucket is empty. Allowed responses carry `X-RateLimit-Limit`
and `X-RateLimit-Remaining`.

| Tier | Default per minute / burst | Routes |
| --- | --- | --- |
| `auth` | 20 / 10 | login, setup, OAuth token/register/device/consent, invite accept |
| `pairing` | 30 / 15 | agent pair start/poll and enrollment |
| `public` | 120 / 40 | health, root, `install.sh`, OAuth/invite GET pages |
| `agent` | 300 / 60 | authenticated heartbeat, snapshot, log, runtime ingest |
| `api` | 240 / 80 | authenticated REST and MCP (fallback) |

Buckets are keyed by verified principal (agent host ID or authenticated user/key ID)
for `agent`/`api` with a 4× per-IP NAT ceiling in front of principal buckets, and by
client IP (1×) for unauthenticated or invalid requests. Forwarding headers are trusted only when the
direct peer is listed in `server.rate_limit.trusted_proxies` (IPs, CIDRs, or
`loopback`/`private`); `X-Forwarded-For` is walked right-to-left. Every
`trusted_proxies` entry is validated at startup; an invalid IP or CIDR fails
startup rather than being ignored. The bucket map is capped by `max_buckets` and
sweeps idle entries. Configure `server.rate_limit` or the
`VULNFROG_RATE_LIMIT_*` environment variables; see
[`vulnfrog.example.yaml`](../vulnfrog.example.yaml). Limits are per server process,
so independent replicas do not share buckets.

```yaml
server:
  rate_limit:
    enabled: true
    trusted_proxies: ["loopback", "10.0.0.0/8"]
    max_buckets: 16384
    auth:    { per_minute: 20,  burst: 10 }
    pairing: { per_minute: 30,  burst: 15 }
    public:  { per_minute: 120, burst: 40 }
    agent:   { per_minute: 300, burst: 60 }
    api:     { per_minute: 240, burst: 80 }
```

**CSRF simple-request guard.** Browser state-changing requests that arrive as
cross-site simple requests are rejected before routing (`Sec-Fetch-Site:
cross-site`). The zero-JS consent, device, and invite forms carry a per-session CSRF
token; non-browser JSON clients with `Authorization` headers are unaffected.

### Pairing quotas

Pending pairing capacity is enforced atomically inside the SQLite `BEGIN
IMMEDIATE` transaction that creates a pairing, alongside expired-row pruning, so
concurrent requests cannot overshoot the limits:

| Scope | Total pending cap | Reserved for authenticated `hosts:enroll` | Unauthenticated cap |
| --- | ---: | ---: | ---: |
| Per workspace | 256 | 64 | 192 |
| Global | 4096 | 1024 | 3072 |

An unauthenticated pairing start (`POST /api/v1/agents/pair/start`) can use only
the unauthenticated cap (192 per workspace / 3072 global), leaving headroom for
authenticated REST pairing starts by callers with `hosts:enroll`. Those
authenticated starts qualify for the reserved capacity (64 per workspace / 1024
global) and share the total cap (256 per workspace / 4096 global). Reaching a cap
returns a capacity error (`429 Too Many Requests` with `Retry-After`) rather than
creating an unbounded queue.

## Air-gap and offline bundles

For air-gapped deployments, load a signed offline advisory bundle with
`offline_bundle_path` (or `--offline-bundle <path>`) and set `airgap_mode: true`
(or `--airgap-mode`) so the server never makes outbound OSV, KEV, or EPSS requests.
The same bundle can be refreshed and shipped across the air gap. Pin one P-256
public key or a 1 to 16 key PEM keyring for staged signing key rotation,
and set `offline_bundle_max_age` to fail closed on expired signed bundles.

```yaml
server:
  airgap_mode: true
  offline_bundle_path: "/var/lib/vulnfrog/advisories.bundle"
  offline_bundle_pubkey: "/etc/vulnfrog/bundle.pub.pem"   # alias: bundle_pubkey; may hold a 1 to 16 key P-256 PEM keyring
  offline_bundle_max_age: "168h"                          # 0 disables; requires a bundle and pinned key/keyring
```

```bash
vulnfrog serve --config /etc/vulnfrog/server.yaml \
  --airgap-mode --offline-bundle /var/lib/vulnfrog/advisories.bundle \
  --bundle-pubkey /etc/vulnfrog/bundle.pub.pem
```

In air-gap mode the server resolves advisories only from the local bundle, and
`GET /api/v1/health` reports `airgap_mode: true`. Agents still push snapshots
inbound; no agent feature requires outbound internet. Package inventory uses the
local bundle rather than OSV.

### Signed offline bundles

Bundles are signed with detached ECDSA P-256 signatures
(`ECDSA-P256-SHA256-DER`) using pure-Go stdlib crypto, FIPS 140-3 compliant
(`GODEBUG=fips140=only`) with no external dependencies. The sidecar
`<bundle-file>.sig` is a strict JSON envelope:

```json
{"manifest":{"version":1,"alg":"ECDSA-P256-SHA256-DER","key_id":"<sha256-spki-hex>","signed_at":"<RFC3339-UTC-seconds>","bundle_sha256":"<lowercase-sha256-hex>"},"signature":"<standard-base64-ASN1-DER>"}
```

The signed message is domain-separated:
`SHA-256("vulnfrog/bundle/v1\x00" || canonical_manifest_bytes)`. The parser is
strict: it rejects duplicate/non-canonical fields, unknown fields or algorithms,
non-P-256 keys, `key_id` mismatches, trailing data, malformed timestamps/hex/base64,
and `.sig` files over 64 KiB.

**Keyring and rotation.** `server.offline_bundle_pubkey` (alias `bundle_pubkey`,
also `--bundle-pubkey` and `VULNFROG_BUNDLE_PUBKEY`) accepts a PEM keyring with
1 to 16 distinct ECDSA P-256 `PUBLIC KEY` blocks. The verifier selects the key
whose `key_id` (SHA-256 SPKI hex) matches the signature manifest. The server
reads and pins the offline bundle keyring PEM at startup: hot reload re-verifies
the bundle JSON and `.sig` against the startup-pinned keyring, but reloading or
swapping the bundle JSON file does not reload the PEM file. Zero-downtime signing
key rotation requires three steps: (1) add the new public key alongside the old
key in the PEM file and restart the server so both keys are pinned; (2) sign and
deploy bundles with the new key; (3) after old bundles expire, remove the old
key from the PEM file and restart the server again. The keyring rejects empty
input, non-P-256 keys, duplicate keys, malformed or ambiguous PEM, headers, and
data outside PEM blocks.

**Freshness enforcement.** Set `server.offline_bundle_max_age` (also
`--bundle-max-age`, `VULNFROG_OFFLINE_BUNDLE_MAX_AGE`) to a Go duration such as
`168h`. `0` disables the age check. Startup fails closed if the signed bundle's
`signed_at` is older than the maximum age, is more than 5 minutes in the future
(`BundleMaxFutureSkew`), if `offline_bundle_max_age` is configured without an
offline bundle, or if it is configured without a pinned public key or keyring.
Hot reload enforces the same freshness check. `vulnfrog bundle verify
--bundle-max-age <duration>` applies the same check offline.

Generate a key pair (or use OpenSSL), sign the bundle, and verify it:

```bash
# Built-in keygen (pass --force to rotate existing files), or OpenSSL:
#   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out bundle.key.pem
#   openssl pkey -in bundle.key.pem -pubout -out bundle.pub.pem
vulnfrog bundle keygen --private-key bundle.key.pem --bundle-pubkey bundle.pub.pem

vulnfrog bundle sign advisories.bundle --private-key bundle.key.pem   # writes advisories.bundle.sig
vulnfrog bundle sign advisories.bundle --private-key bundle.key.pem --output /path/custom.sig

vulnfrog bundle verify advisories.bundle --bundle-pubkey bundle.pub.pem
vulnfrog bundle verify advisories.bundle --bundle-pubkey bundle.pub.pem --sig /path/custom.sig
```

Note: use `--private-key` and `--bundle-pubkey` for these subcommands, not the
global `--key`.

Pin the operator public key (PKIX PEM) via any of:

```yaml
server:
  airgap_mode: true
  offline_bundle_path: "/var/lib/vulnfrog/advisories.bundle"
  offline_bundle_pubkey: "/etc/vulnfrog/bundle.pub.pem"   # alias: bundle_pubkey
```

```bash
VULNFROG_BUNDLE_PUBKEY=/etc/vulnfrog/bundle.pub.pem vulnfrog serve ...
vulnfrog serve --config /etc/vulnfrog/server.yaml \
  --airgap-mode --offline-bundle /var/lib/vulnfrog/advisories.bundle \
  --bundle-pubkey /etc/vulnfrog/bundle.pub.pem \
  --bundle-max-age 168h
```

**Fail-closed verification.**

- Signature verification is required whenever air-gap mode is enabled with an
  offline bundle (`--airgap-mode` + `--offline-bundle`), **or** a bundle public
  key is configured (`--bundle-pubkey`, `VULNFROG_BUNDLE_PUBKEY`,
  `offline_bundle_pubkey`).
- Bundle-free air-gap operation (`--airgap-mode` without `--offline-bundle`) still
  boots cleanly.
- Legacy unsigned online bundles (non-air-gap with no pubkey configured) still
  load with a clear warning log.
- Bundle bytes are read once under a 64 MiB cap and cryptographically verified
  **before** any JSON parsing or indexing, preventing TOCTOU and untrusted parsing.
- A startup verification failure aborts server startup before database open or
  declarative reconciliation.
- Hot reload verifies bundle content and signature on every refresh (no
  size/mtime-only trust). A failed reload retains the last verified bundle, marks
  advisory health degraded, logs the error, aborts that refresh pass, and makes
  zero fallback network requests.
- `offline_bundle_max_age` rejects an expired `signed_at` (or one more than 5
  minutes in the future, `BundleMaxFutureSkew`) at startup and on hot reload,
  which bounds the usable lifetime of a validly signed bundle.

**Rollback caveat:** without `offline_bundle_max_age`, signed `signed_at`
timestamps authenticate when a bundle was signed but do not by themselves prevent
rollback to an older validly signed bundle. Set `offline_bundle_max_age` (and
refresh bundles before it lapses) when age-based rollback resistance is required.

## Backups and routine operations

- **SQLite:** back up `/var/lib/vulnfrog/` including WAL files, or use SQLite's
  online backup API. Do not copy mid-write without a consistent snapshot.
- **Log store:** include the Parquet directory, S3 bucket, or ClickHouse database in
  the backup plan if you need events beyond the retention window.
- **Config:** keep `/etc/vulnfrog/server.yaml` readable only by root and the
  `vulnfrog` group. `session_secret` rotation invalidates browser sessions; plan it
  with re-login.
- **Service logs:** `journalctl -u vulnfrog-server -f` and
  `journalctl -u vulnfrog-agent -f`.
- **Upgrades:** replace the server binary, restart the unit, and verify with
  `vulnfrog version` and `vulnfrog doctor`. Agent upgrades are explicit operator
  actions (see [SETUP.md](SETUP.md#agent-upgrades-and-version-drift)).
- **Snapshots and history:** pruning keeps each host's latest snapshot. If you need
  long-term posture history, export it or extend `retention_days`.

## Diagnostics and troubleshooting

```bash
vulnfrog doctor                  # DNS, TLS/PQC, auth, token scope, versions, fleet
vulnfrog doctor --bundle         # zero-telemetry, secret-redacted report to stdout
vulnfrog status                  # fleet posture, offline hosts, version drift
vulnfrog hosts --filter offline
vulnfrog hosts --filter drift
```

`vulnfrog doctor --bundle` redacts tokens, secrets, and URL credentials, writes
nothing to the network, and is safe to attach to a support request. Vulnfrog has no
telemetry and no hosted control plane: diagnostics are local unless you send them.

| Symptom | Check |
| --- | --- |
| `401` from an MCP client | Point it at `https://<server>/mcp`; approve the OAuth consent or device code; host agent tokens are not valid for MCP |
| `403` on password login | `disable_password_login: true`; use SSO, an API key, or headless `vulnfrog server auth approve` |
| `403` on `POST /api/v1/auth/setup` | HTTP bootstrap is closed by default; run `vulnfrog server init`, or opt in with `allow_http_bootstrap` for a controlled workflow |
| `400` for a secret value | HMAC secrets need at least 16 bytes; use `openssl rand -hex 32` for `session_secret`, webhook `secret`, and wakeup `secret` / `webhook_secret` |
| Process arguments are missing from inventory | Expected: args are stripped by default; opt in with `--retain-process-args` / `retain_process_args` / `VULNFROG_RETAIN_PROCESS_ARGS` |
| `upgrade: --insecure requires --sha256` | Pin the digest explicitly when using `--insecure` or a non-loopback plaintext `http://` download |
| Pairing request expired | Codes last 15 minutes; rerun `vulnfrog-agent pair` and approve promptly |
| Host offline after upgrade | fapolicyd may be blocking the new binary; `fapolicyd-cli --file add` then `--update` |
| Host shows version drift | `vulnfrog hosts --filter drift`, then `vulnfrog-agent upgrade --version latest` |
| No logs | Log shipping is opt-in; enable `--enable-logs` / `logs_enabled`; check `vulnfrog logs` and the log store path |
| Runtime sensor silent | eBPF is opt-in and needs BTF; install the `ebpf.conf` drop-in and check agent logs for preflight errors |
| `429 Too Many Requests` | Respect `Retry-After`; raise the tier limit or fix `trusted_proxies` if client IPs collapse to the proxy |
| `doctor` reports TLS/PQC gaps | Terminate TLS with a PQC-capable proxy; see `vulnfrog crypto` per endpoint |

## Development

```bash
make test              # go vet ./... && go test ./...
make test-cli          # build binaries, then run scripts/smoke-cli.sh end to end
make build             # FIPS-default vulnfrog and vulnfrog-agent
make verify-reproducible  # build twice in clean dirs and compare SHA-256 digests
```

GitHub Actions keeps the release honest. Every action is pinned to a commit SHA.
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs `gofmt`, `go vet`, the
race-enabled FIPS test suite, a `go list -deps ./cmd/agent` isolation gate, a SQLite
raw-log/audit/runtime table gate, both Linux binaries with checksum verification, and
the CLI smoke suite. [`.github/workflows/release.yml`](../.github/workflows/release.yml)
builds 10 binaries with `GOFIPS140=v1.0.0` (the CMVP-validated Go Cryptographic
Module v1.0.0, Certificate #5247) across Linux/macOS (`amd64`/`arm64`, CLI and agent)
and Windows (`amd64`/`arm64`, CLI), 8 Linux `.deb`/`.rpm` packages, and 10 per-binary
CycloneDX 1.6 SBOMs (`*.cdx.json` via checksum-pinned `cyclonedx-gomod`). It emits the
optional OpenVEX v0.2.0 document `vulnfrog_<version>.openvex.json` only when reviewed
statements in `security/vex.json` apply to the release PURLs, generates `SHA256SUMS`
before Cosign signing (`SHA256SUMS.sigstore.json`), and attests **SLSA v1.0 Build L2**
provenance for the release assets and the multi-arch GHCR server and agent
images (SLSA L3 requires an isolated reusable builder workflow and is not
claimed). `make verify-reproducible` verifies the Go binaries reproduce
byte-for-byte; `.deb`/`.rpm` packaging metadata and container image layers are
scoped separately. Release publishes the GitHub release, pushes
`ghcr.io/lilfrogdev/vulnfrog` and `ghcr.io/lilfrogdev/vulnfrog-agent` on `v*`
tags, and publishes and keyless-Cosign-signs the OCI Helm chart
`oci://ghcr.io/lilfrogdev/charts/vulnfrog` for stable tags.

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
internal/mcp/              38 MCP tools and 4 prompts over Streamable HTTP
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

See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for security invariants and
[SETUP.md](SETUP.md) for deployment and enrollment.
