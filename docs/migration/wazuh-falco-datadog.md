# Migration Guide: Wazuh, Falco, and Datadog

This guide covers three common paths to self-hosted Vulnfrog `v0.23.0`:

1. Wazuh 4.x agent fleet discovery and rollout planning
2. Falco custom rule shadow import and cutover
3. Exiting Datadog Cloud Security while optionally keeping Datadog APM/tracing

Every capability described here is 100% Apache-2.0 Core with zero feature
paywalls, as recorded in [CORE-COMMITMENT.md](../../CORE-COMMITMENT.md). All
migration commands are CLI-first and read-only toward the source system unless
you explicitly apply an operator-reviewed rollout artifact. Related references:
[SETUP.md](../SETUP.md), [DETECTION_AND_COMPLIANCE.md](../DETECTION_AND_COMPLIANCE.md),
and [OPERATIONS.md](../OPERATIONS.md).

## 1. Wazuh 4.x to Vulnfrog

`vulnfrog migrate wazuh` is a **read-only planner and rollout artifact
generator**. It never modifies your Wazuh Manager, never changes Wazuh agent
configuration, and never executes the rollout scripts it writes. It queries or
parses the agent inventory, classifies hosts honestly, produces a 10-capability
feature parity report, maps Wazuh groups to validated Vulnfrog host tags, and
generates parallel rollout artifacts for your review before decommissioning
Wazuh.

### Discovery (online or offline)

Online discovery against the Wazuh Manager API:

```bash
export WAZUH_API_PASSWORD='replace-me'
vulnfrog migrate wazuh \
  --url https://wazuh.example.com:55000 \
  --user wazuh-api-readonly \
  --password-env WAZUH_API_PASSWORD \
  --ca-file ./wazuh-ca.pem \
  --out-dir ./wazuh-migration \
  --server-url https://vulnfrog.example.com
```

The online client is read-only, verifies TLS (pass `--ca-file` for a private
CA), rejects redirects and metadata/SSRF targets, and reads the password only
from an environment variable or a single-line `--password-file` (never from a
command-line value). Prefix the URL with `https://`; non-loopback plaintext HTTP
is rejected.

Offline discovery from an existing Wazuh agents JSON export:

```bash
vulnfrog migrate wazuh \
  --export-file ./wazuh-agents-export.json \
  --out-dir ./wazuh-migration \
  --server-url https://vulnfrog.example.com
```

`--export-file` cannot be combined with Wazuh API flags. Exports are size-bounded
and streamed with truncation warnings; invalid or missing `affected_items` is
rejected instead of being treated as an empty fleet. Use `--json` for the full
machine-readable plan, `--ssh-user`, `--ssh-port`, and `--server-url` to control
the generated rollout commands.

### Honest platform classification

The plan classifies each Wazuh agent and reports coverage counts rather than
glossing over unsupported hosts:

- **Linux agents (`supported`)** are the supported target for `vulnfrog-agent`.
  Private IPv4 addresses are permitted, and the configured `--ssh-user` does not
  determine readiness. Ready targets have validated addresses and supported
  Linux architectures; unsafe targets (for example loopback, link-local,
  multicast, unspecified, or invalid addresses) and unsupported Linux
  architectures remain listed as supported Linux hosts with `preflight_required`
  so operators inspect and resolve them explicitly before onboarding.
- **Windows and macOS agents** are reported honestly as **unsupported** for
  `vulnfrog-agent` (`unsupported_windows`, `unsupported_macos`); do not attempt
  to install the Linux agent on them. Keep another control for those endpoints
  or plan a separate approach.
- **Wazuh Manager** rows are skipped from agent rollout and counted separately.
- Hosts with missing or invalid addresses, unsupported architectures, or
  ambiguous metadata record per-host details in `reason`, while plan-level
  input notices appear in `warnings`; hosts are never silently dropped.

The `Feature parity` report compares **10 capabilities** between Wazuh features
and Vulnfrog's supported capabilities (for example host posture, package/CVE
intelligence, log collection, eBPF runtime detection, FIM, compliance, and
alerting). Each row carries a status and notes so gaps are explicit instead of
implied parity.

Wazuh groups are mapped into bounded `key=value` Vulnfrog host tags; group names
are sanitized, deduplicated, and truncated to the bounded tag cap when needed.
Note that `inventory.ini` emits `vulnfrog_tags` as a text string, whereas the
shipped `deploy/ansible/roles/vulnfrog_agent` role expects `vulnfrog_agent_tags`
as a key/value mapping, so convert `vulnfrog_tags` into a `vulnfrog_agent_tags`
mapping when feeding the inventory to that role. Tags are applied during rollout
so alerts, queries, and policy selectors work after cutover.

### Generated rollout artifacts

With `--out-dir`, the command writes:

- `parity-report.json` and `parity-report.md` - coverage, supported/unsupported
  hosts, 10-capability parity, and warnings.
- `inventory.ini` - Ansible inventory listing discovered hosts with
  `vulnfrog_tags` text values; there is no ready-only group (`[linux_hosts]`
  mixes ready and `preflight_required` Linux hosts and uses Wazuh agent IDs
  without `ansible_host`, `ansible_user`, or `ansible_port`), so operators must
  filter to ready hosts, supply host addresses and SSH connection variables, and
  convert `vulnfrog_tags` to a `vulnfrog_agent_tags` mapping before running the
  Ansible role.
- `rollout-parallel.sh` - bounded-concurrency SSH rollout helper that filters
  strictly to ready, safe Linux targets and enrolls **all** ready hosts with
  logs and eBPF enabled by default (default concurrency bounded; failures are
  tracked and reported, not swallowed).

Artifact writes enforce restrictive file permissions and symlink-safe
replacement, and sanitize untrusted Wazuh fields so terminal/control sequences
cannot inject output or commands. Review every generated file before running it.

### Parallel rollout and decommissioning

1. Keep Wazuh running during the validation window; do not decommission first.
2. Onboard a small canary set of ready Linux hosts first by explicitly filtering
   targets out of `rollout-parallel.sh` (which otherwise enrolls all ready hosts
   with logs and eBPF enabled) or by running a filtered Ansible inventory with
   explicit `ansible_host`, SSH connection variables, and mapped
   `vulnfrog_agent_tags`, following the [SETUP.md](../SETUP.md) enrollment flow.
3. Confirm hosts appear in `vulnfrog hosts`, snapshots are authoritative, tags
   match the mapped Wazuh groups, and findings/risk briefs are as expected.
4. Widen the rollout wave by wave; check unsupported Windows/macOS hosts are
   handled by a separate plan.
5. Only after the agreed parallel validation period (the plan's default
   validation window is 14 days) and operator sign-off, decommission the
   corresponding Wazuh agents/manager.

See [DETECTION_AND_COMPLIANCE.md](../DETECTION_AND_COMPLIANCE.md) for the
detection/compliance mapping details and [OPERATIONS.md](../OPERATIONS.md) for
log storage, alerts, and daily operations.

## 2. Falco to Vulnfrog

Vulnfrog can import supported Falco YAML rules into its native bounded,
non-Turing-complete, zero-`regexp` detection engine
(`internal/detection`). You can validate and **shadow-test** existing Falco rules
against recorded runtime events before changing production detection.

### Inspect and convert

Build a local event file by exporting representative runtime events from your
existing log store or a test host in JSONL form (the same fields Vulnfrog
runtime events use). Then validate and import:

```bash
# Compare behavior against your current Falco rules without enabling anything
vulnfrog rules import falco \
  --file /etc/falco/falco_rules.yaml \
  --shadow \
  --events ./runtime-events.jsonl \
  --out ./vulnfrog-rules.yaml
```

Optional helpers:

```bash
vulnfrog rules validate --file ./vulnfrog-rules.yaml
vulnfrog rules backtest --file ./vulnfrog-rules.yaml --events ./runtime-events.jsonl
```

### What shadow replay reports

`--shadow --events` replays converted rules and Vulnfrog built-ins against the
local JSONL events file (`--out` writes the converted native YAML rules) and
reports:

- `events_scanned`
- `falco_total_hits` (converted Falco rule hits)
- `vulnfrog_builtin_hits` (total hits across Vulnfrog's built-in detections)
- `overlap_events` (events matched by both converted Falco rules and Vulnfrog
  built-ins, available in `--json`)
- `noise_delta` (difference in hit volume vs. built-ins)
- attack-graph context: `distinct_hosts`, `distinct_containers`, and the
  kill-chain `stage_breakdown` across Vulnfrog's built-in stages
  (`offensive_tool`, `credential_access`, `canary_access`, `outbound_c2`,
  `reverse_shell`, `container_escape`, and `privesc`).

Use `--json` for the full structured report. Shadow replay is read-only toward
the Hub and never writes findings, alerts, or live rules; passing `--out` writes
the converted native YAML rules locally to disk.

### Honest import diagnostics

Falco macro and list expansion is bounded (expansion depth, token count, and
expanded byte limits). Conversions accept only supported Falco operators and
fields. Unsupported macros, operators, unsupported conditions, reserved/unknown
fields, and cycles produce structured diagnostics and may skip the rule; they
are never guessed or silently reinterpreted. Native Vulnfrog rules support
fixed operators (`eq`, `ne`, `contains`, `startswith`, `endswith`, `in`,
`glob`, `path_glob`, `exists`, `gt`, `gte`, `lt`, `lte`) and do not execute
regular expressions, scripts, or remote fetches.

### Validation and parallel cutover

Imported custom YAML, Sigma, and Falco rules currently support **validation and
backtesting** (`vulnfrog rules validate|import|backtest`), and Falco rules
additionally support **shadow replay** (`vulnfrog rules import falco --shadow
--events`); there is no live rule installation path onto the host eBPF sensor
yet.

1. Run shadow replay over at least one full production-like event window and
   review `overlap_events`, `vulnfrog_builtin_hits`, `noise_delta`,
   diagnostics, and stage coverage.
2. Identify which Falco detections are already covered by Vulnfrog's live
   built-in eBPF rules, FIM, and canary traps versus rules that depend on
   Falco-only checks.
3. Save converted rules with `--out ./vulnfrog-rules.yaml` for offline/log
   backtesting (`vulnfrog rules backtest`) and rule-parity tracking.
4. Run Falco and Vulnfrog in parallel during validation, and retire only the
   Falco rules whose live coverage is verified by Vulnfrog's built-in runtime
   detections (not on converted backtest rules alone).

See [DETECTION_AND_COMPLIANCE.md](../DETECTION_AND_COMPLIANCE.md) for the custom
detection engine, Sigma import, and backtesting details.

## 3. Datadog Cloud Security Exit

You can move host posture, eBPF runtime detection, SIEM export, and compliance
evidence to self-hosted Apache-2.0 Vulnfrog while keeping Datadog for APM/tracing
if you prefer.

### Ingest existing log streams

Vulnfrog universal ingest accepts existing Syslog, JSON/JSONL, DNS, and Suricata
streams into the same log store, search, and detection pipeline:

```bash
# Validate locally first (no server contact)
vulnfrog ingest --format syslog --input ./auth.log --dry-run
vulnfrog ingest --format json --input ./app-events.jsonl --dry-run
vulnfrog ingest --format dns --input ./queries.jsonl --dry-run
vulnfrog ingest --format suricata --input ./eve.json --dry-run

# Upload after validation
vulnfrog ingest --format syslog --input ./auth.log --hostname web-1 --source auth
```

`--input -` reads stdin for raw formats. `--host` (existing host ID) or
`--hostname` attribute events, and `--source` sets a custom source label;
reserved system sources (`audit`, `ebpf`, `runtime`, `external_decoy`) are
rejected. Scripts can also call `POST /api/v1/ingest/logs` with the same format
names and bounded batches (max 500 events per batch; requires
`compliance:policy`).

### Import local Datadog archive exports

Export your Datadog log/security archives to a local directory of JSONL or gzip
files, then dry-run and import. Despite the compatibility name `datadog-s3`, this
is **local archive import** (no S3 fetch):

```bash
vulnfrog ingest --format datadog-s3 --input ./datadog-archive/ --dry-run
vulnfrog ingest --format datadog-s3 --input ./datadog-archive/ --hostname web-1
```

The importer walks the local directory or file, accepts `.json`/`.jsonl` and gzip
(including concatenated gzip members), deduplicates events, and enforces strict
safety bounds: symlinked directories or file components are rejected,
descriptor-relative `O_NOFOLLOW` opens and regular-file checks prevent symlink
races, and per-file/total compressed and decompressed limits, compression-ratio
(decompression-bomb) guards, file/event/parse-error caps, and dedupe caps apply.
Corrupt archives report partial progress and parse errors rather than claiming
complete success.

### Move the rest of the security workstream

1. Deploy a self-hosted Hub and enroll Linux hosts per [SETUP.md](../SETUP.md).
2. eBPF runtime detection is enabled by default on Linux hosts in `v0.23.0`
   (`CAP_BPF CAP_PERFMON` in the shipped systemd unit) and automatically falls
   back to posture-only mode when the kernel or container lacks support; opt out
   explicitly with `runtime.enabled: false`, `--disable-ebpf`,
   `VULNFROG_ENABLE_EBPF=false`, or `deploy/systemd/vulnfrog-agent-posture-only.conf`.
   Log shipping remains opt-in. See
   [SETUP.md](../SETUP.md#requirements) and
   [DETECTION_AND_COMPLIANCE.md](../DETECTION_AND_COMPLIANCE.md#enable-and-tune-the-sensor).
   The signed `plugins/migrate-wazuh` subprocess plugin (`vulnfrog plugin run
   migrate-wazuh -- --export-file agents.json`) is an optional offline
   airgap-compatible path for Wazuh migration readiness planning alongside the
   built-in `vulnfrog migrate wazuh` command (`plugins/migrate-wazuh`, `3.0 MB`,
   zero external dependencies, `egress_domains: []`).
3. Export OCSF v1.3.0 findings with `vulnfrog export ocsf` or pull cursor events
   from `GET /api/v1/events` / `vulnfrog events`, or configure unified signed
   webhooks with `payload_format: ocsf` (`vulnfrog webhooks`). External bridges
   can attach ticket URLs through generic case links (`vulnfrog cases links`).
   See [OPERATIONS.md](../OPERATIONS.md).
4. Generate CIS Linux compliance evaluations and signed Continuous Evidence
   Packs (`vulnfrog compliance frameworks|evaluate|evidence-pack`) and manage
   accepted risk with owned expiring acceptances plus workspace OpenVEX
   (`vulnfrog risk ...`).
5. Keep Datadog for APM/tracing if desired; consume Vulnfrog signed webhooks or
   pull events/OCSF from your chosen SIEM, and retire Datadog Cloud Security
   rules once the Vulnfrog fleet has been validated in parallel.
