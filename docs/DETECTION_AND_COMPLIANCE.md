# Detection & Compliance

What Vulnfrog collects, how it turns snapshots into attack paths and detections, and
how it maps the result to NIST SP 800-53 Rev 5, FedRAMP readiness and ConMon,
STIG, `fapolicyd`, and CNSA 2.0 transition visibility.

## Contents

- [What the agent collects](#what-the-agent-collects)
- [Evidence completeness and collector reports](#evidence-completeness-and-collector-reports)
- [Security Context Graph and attack paths](#security-context-graph-and-attack-paths)
- [Stale loaded shared libraries](#stale-loaded-shared-libraries)
- [Runtime detection with eBPF](#runtime-detection-with-ebpf)
- [Canary traps](#canary-traps)
- [File integrity monitoring](#file-integrity-monitoring)
- [Security logs](#security-logs)
- [Proactive CVE, KEV and EPSS triage](#proactive-cve-kev-and-epss-triage)
- [Compliance baselines](#compliance-baselines)
- [Compliance readiness and evidence coverage](#compliance-readiness-and-evidence-coverage)
- [Application allowlisting with fapolicyd](#application-allowlisting-with-fapolicyd)
- [Fleet CBOM and post-quantum readiness](#fleet-cbom-and-post-quantum-readiness)
- [OSCAL, POA&M and reports](#oscal-poam-and-reports)
- [Telemetry API and MCP tools](#telemetry-api-and-mcp-tools)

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
remediation guidance, and correlated attack-path stages. New snapshots are diffed
against the previous one to produce drift events.

## Evidence completeness and collector reports

v0.13.0+ snapshots carry `collector_reports`, a per-collector completeness contract
for the 13 collector domains: `host`, `ports`, `firewall`, `ssh`, `docker`,
`processes`, `services`, `fim`, `compliance`, `packages`, `tls`,
`container_packages`, and `stale_libraries`.

| `status` | Meaning | `authoritative` |
| --- | --- | --- |
| `complete` | The collector ran to completion; empty data is a real result. | `true` |
| `partial` | Usable data was returned, but a sub-collection failed. | `false` |
| `unavailable` | The collector could not run (permissions, missing tool, timeout). | `false` |
| `unsupported` | The platform has no such subsystem. | `false` |
| `skipped` | The collector was intentionally skipped, such as slow collectors in a fast scan. | `false` |

Only `complete` reports are authoritative. Finding resolution is authoritative-only:
a finding backed by SSH, packages, TLS, Docker, FIM, ports, firewall, or compliance
evidence stays open while the corresponding collector is not authoritative. Empty or
missing data from an `unavailable` collector never resolves a finding and never emits
a bogus removal drift event, so one failed collector cannot silently clear prior risk.

Snapshots from agents that predate v0.13.0 do not send `collector_reports`. They are
treated as complete unless a collector is explicitly marked failed in the legacy
`collectors` list, which keeps server upgrades from mass-resolving findings from older
agents. Fast scans mark slow collectors (`packages`, `tls`, `container_packages`,
`stale_libraries`) as `skipped` and carry forward the previous inventory instead of
resolving it.

## Security Context Graph and attack paths

Vulnfrog correlates internet exposure, CVEs, misconfigurations, runtime signals,
stale-library drift, and host privilege into scored multi-layer chains. A public
Docker API plus a privileged container is evaluated as one toxic combination, not
two unrelated facts.

```bash
vulnfrog paths                                  # fleet-wide scored paths
vulnfrog paths --severity high --tag env=prod
vulnfrog paths --host web-01 --limit 20
vulnfrog paths explain web-01                   # one host's graph + ranked remediation
```

| Path kind | Meaning |
| --- | --- |
| `internet_cve_chain` | Internet-reachable service with a known CVE (KEV/EPSS weighted) |
| `internet_runtime_chain` | Internet exposure plus a matching runtime detection |
| `exposed_misconfig_chain` | Public listener weakened by a misconfiguration |
| `stale_library_chain` | Service still running patched-out shared libraries |
| `active_intrusion_chain` | Multiple kill-chain signals or critical runtime evidence |

**Scoring.** Each path starts at 10 (low), 20 (medium), 35 (high), or 50 (critical)
based on finding severity, then adds: `+15` internet-exposed, `+15` CISA KEV, `+10`
EPSS ≥ 0.20 (or `+5` at ≥ 0.10), `+15` matching runtime signal, `+10`
root/privileged context, and `+5` missing defense. Scores cap at 100. Path severity
is `critical` at ≥ 80 (or active intrusion, exposed KEV, or a critical toxic combo),
`high` at ≥ 60, `medium` at ≥ 35, and `low` otherwise.

**Mesh and VPN noise.** Overlay networking should not look like internet exposure.
Mesh addresses (`100.64.0.0/10`, IPv6 ULA) are classified as non-public, and
well-known mesh/VPN listeners are excluded from exposure scoring: UDP `41641`
(Tailscale) and UDP `51820` (WireGuard), plus `tailscaled`, `tailscale`,
`wireguard`, `wireguard-go`, `boringtun`, `wg`, and `wg-quick` processes. A
Tailscale or WireGuard listener therefore does not create a phantom public attack
path, while a real public listener on the same host still does.

Equivalent REST and MCP surfaces: `GET /api/v1/attack-paths`,
`GET /api/v1/hosts/{id}/risk-graph`, the `get_attack_paths` tool, and
`explain_host_risk`. `vulnfrog topology` shows the fleet attack surface behind the
graph.

## Stale loaded shared libraries

Patching a library on disk does not patch a running daemon. The agent reads
`/proc/<pid>/maps` for mappings marked `(deleted)` and emits the
`service-needs-restart` rule (NIST `SI-2`/`RA-5`) when a process keeps removed
shared libraries loaded. Evidence includes the service, PIDs, deleted library
paths, and security-critical libraries; a public listener turns the finding into a
`stale_library_chain` path.

Detection is read-only: the agent never restarts the service. Restart it during a
maintenance window, then confirm the finding clears on the next snapshot.

## Runtime detection with eBPF

**Runtime detection is opt-in.** The agent ships a pure-Go Linux CO-RE eBPF sensor
built on `cilium/ebpf`. It needs no CGo, no clang/llvm toolchain, and no per-host
compilation: programs load from embedded CO-RE bytecode against the host's BTF. On
startup the sensor runs a BTF and capability preflight; if eBPF or BTF is
unavailable it logs the reason and the rest of the agent keeps reporting. Process
and network collection is unaffected.

When enabled, the sensor observes process execution, outbound connections, and
container activity and matches threat signatures, including reverse shells,
container escapes, fileless `memfd` execution, credential access, crypto miners,
suspicious daemon outbound connections, and unexpected privilege escalation.
Matches are mapped to MITRE ATT&CK techniques and NIST 800-53 `SI-4`, and reported
as findings and archived events. Raw runtime events are written to the external
`log_store` under `source: "ebpf"` and are **never** stored in SQLite. Summarize
them with `vulnfrog runtime` or the `get_runtime_summary` MCP tool.

The sensor is read-only at the kernel boundary: it observes events, does not modify
kernel state, does not compile or download anything on the host, and never accepts
commands from the server. Enabling it requires the explicit `ebpf.conf` drop-in for
`CAP_BPF` and `CAP_PERFMON`; the default unit keeps its minimal capability set.

### Behavioral agentic-attack detection (ARTEX)

Beyond single-signature matching, a stateful per-host engine correlates short
activity windows:

- `runtime-agentic-recon-burst` (`high`, `T1082`): one UID runs six or more distinct
  host-discovery probes (`whoami`, `id`, `uname`, `ps`, `env`, `ss`, and similar)
  within 30 seconds.
- `runtime-agentic-exploit-loop` (`high`, `T1059`): one UID repeatedly launches
  download, interpreter, or shell tooling in a 30-second window.
- `runtime-offensive-tooling` (`critical`, `T1588.002`): execution of known
  offensive or post-exploitation binaries.
- `runtime-agentic-attack-chain` (`critical`, `T1059`): two or more kill-chain
  stages — auth burst, recon, exploit loop, offensive tooling, credential access,
  canary access, outbound C2, reverse shell, container escape, or privilege
  escalation — observed on the same host within a rolling five-minute window.

### Enable and tune the sensor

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

Detection is tunable per workspace. The detector trusts known system helpers
(including `(systemd)` PAM session workers and verified root package-maintenance
invocations such as `needrestart` and `unattended-upgrade` reading `/etc/shadow`)
only from canonical trusted system paths. Behavioral windows require at least
six distinct probes within 30 seconds for `runtime-agentic-recon-burst` (and for
`uid=0`, at least two probes beyond routine system plumbing `env`, `find`, `id`,
`ps`, `ss`, `uname`). `runtime-agentic-exploit-loop` triggers on eight or more
download, interpreter, or shell exec or network-connect events within 30 seconds, excluding repeated
invocations of a single non-suspicious local script.

Workspace `policy.runtime_allowlist` holds entries that suppress matching
non-canary detections, archiving them as info-level telemetry. A pattern
starting with `/` matches the executable, file path, or (for exec events) first
argument by path prefix; a destination `IP`, `IP:port`, or `[IPv6]:port` matches
that destination exactly; any other entry matches the exact command or executable
basename. Entries may optionally be rule-scoped as `<rule-id>:<pattern>` for any
single-event runtime rule (`runtime-reverse-shell`, `runtime-container-escape`,
`runtime-memfd-exec`, `runtime-offensive-tooling`, `runtime-crypto-miner`,
`runtime-credential-access`, `runtime-unexpected-privesc`,
`runtime-suspicious-outbound`) or per-event behavioral rule
(`runtime-agentic-recon-burst`, `runtime-agentic-exploit-loop`), excluding
`runtime-canary-access` and `runtime-agentic-attack-chain`. Exec patterns with
arguments (for example
`runtime-memfd-exec:/dev/shm/hstgr. --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20`)
match the canonical path prefix and the exact case-sensitive argument list.
Scoped entries suppress only the named rule so other detections on the same
event still fire. Canary trap detections (`runtime-canary-access`) are evaluated
before `runtime_allowlist` and are never bypassed by allowlist entries. Manage
the list with `PUT /api/v1/policy` or the `update_policy` MCP tool
(`runtime_allowlist` replaces the list wholesale). Keep entries narrow, such as
one agent binary, one monitoring process, or one rule-scoped exec path and
argument list, rather than broad paths.

## Canary traps

eBPF canary file traps flag reads of decoy credential or honeypot paths. Set
workspace `policy.canary_paths` (required for server-side verification) and
configure matching agent `canary_paths`, `--canary-path`, or
`VULNFROG_CANARY_PATHS` on hosts so the kernel sensor monitors those paths.
Any `file_open` against a canary path raises `runtime-canary-access` (`critical`,
`T1083`) and also counts as a kill-chain stage. Canary paths match exactly or by
directory prefix and never match `/`.

```bash
vulnfrog policy set \
  --canary-path /etc/vulnfrog/canary-creds.txt \
  --canary-path /opt/vulnfrog/honeypot
```

Place canaries where an intruder would look for credentials, not where a backup
or indexer will read them — canary trap alerts are evaluated before
`policy.runtime_allowlist` and cannot be suppressed by allowlist entries.

## File integrity monitoring

**FIM is hash-only.** The agent records SHA-256 plus size, mode, UID/GID, and
modified time for each monitored path. File contents are never captured in the
snapshot or transmitted to the server. Files larger than 4 MiB are skipped rather
than hashed. `/etc/ld.so.preload` is flagged whenever it exists, because it is a
common rootkit and credential-interception technique. Changes produce drift events,
findings, and `fim_change` security log events. Inspect current state with
`vulnfrog fim` or the `get_fim_status` MCP tool.

Built-in critical paths cover `/etc/passwd`, `/etc/sudoers`,
`/etc/ssh/sshd_config`, `/etc/ld.so.preload`, PAM, auditd, sysctl, and root
`authorized_keys`. Add more with glob support:

```yaml
agent:
  fim_paths:
    - "/var/www/**/*"
    - "/etc/nginx/**/*.conf"
```

## Security logs

**Log shipping is opt-in.** The agent does not tail logs unless you enable it with
`--enable-logs` on `vulnfrog-agent run`, `VULNFROG_ENABLE_LOGS=true`, or
`logs_enabled: true` in `agent.yaml`. When enabled it keeps an inode-aware cursor
per file (and a journald cursor), resumes after rotation or truncation, and caps
each collection by a byte budget (512 KiB) and event count (200) so a log burst
cannot stall a snapshot.

Raw events never live in SQLite. The server appends shipped events to the pluggable
`log_store`. Query them with `vulnfrog logs`, over REST at `/api/v1/logs`, or
through the `query_security_logs` MCP tool. Storage drivers, retention, and backup
are covered in [OPERATIONS.md](OPERATIONS.md#log-storage-and-retention).

## Proactive CVE, KEV and EPSS triage

Vulnfrog matches installed packages to OSV advisories and enriches them with CISA
KEV and EPSS. A server-side loop refreshes advisory intelligence on a cadence,
re-evaluates the fleet when scores change, and can wake agents on promotions.

```yaml
server:
  advisory_refresh_interval: "30m"   # "0" disables the background loop
  epss_spike_threshold: 0.20         # (0.0, 1.0]; see below
```

- CISA KEV fetches use ETag/`If-None-Match`, so unchanged feeds cost a `304`.
- `epss_spike` fires when EPSS crosses the threshold or rises by ≥ 0.10 while at or
  above it.
- `kev_promoted` fires when a CVE is newly added to CISA KEV after a prior
  evaluation.
- Both events can drive alert channels and agent wakeups (see
  [OPERATIONS.md](OPERATIONS.md#alerts-and-agent-wakeups)).

Trigger a refresh on demand:

```bash
vulnfrog advisories refresh
```

or `POST /api/v1/advisories/refresh`. Per-host verdicts come from
`vulnfrog triage`:

```bash
vulnfrog triage CVE-2024-6387
vulnfrog triage --package openssl --version-lt 3.0.14
vulnfrog triage --image nginx:1.25 --service sshd --port 22
```

Triage answers: which hosts are affected, whether the service is actually
reachable, KEV/EPSS context, whether exploit code or runtime evidence exists, and
the smallest reversible remediation. `vulnfrog inventory packages|containers|services`
searches the indexed asset inventory. The `assess_cve` and `search_inventory` MCP
tools expose the same data to agents.

**Privacy of lookups.** OSV lookups send package names, versions, and ecosystems,
not hostnames or file contents. Set `enable_osv: false` to disable them, or
`airgap_mode: true` to resolve only from the local offline bundle.

**Fail-closed advisory and policy reads.** OSV `/v1/querybatch` responses must
return exactly one result per query. A short or long response fails the batch, sets
`OSVFailed`, and is not cached, so the next analysis retries instead of silently
treating packages as clean. Workspace policy reads also fail closed: callers
substitute `models.DefaultPolicy` only when the store returns `store.ErrNotFound`;
any other load error is propagated as a request failure.

**Suppressions.** `vulnfrog suppress <fingerprint> --reason <text> --ttl 1h` records
accepted risk with a reason, author, and optional expiry; it does not delete the
finding. Reopen it with `vulnfrog unsuppress <fingerprint>`. The same operations are
available through the `suppress_finding` and `unsuppress_finding` MCP tools and are
written to the governance audit log.

## Compliance baselines

Workspace `policy.compliance_baseline` selects the mapping and severity posture:

| Baseline | Use |
| --- | --- |
| `standard` | Default; general-purpose hardening findings |
| `fedramp_moderate` | FedRAMP Moderate ConMon, RHEL-family `fapolicyd` expectations |
| `fedramp_high` | FedRAMP High; raises selected findings and PQC gaps |
| `stig` | STIG-oriented baseline |

Read-only collection covers FIPS 140-3 mode, auditd, AppArmor/SELinux, fapolicyd
mode and integrity, sysctls and ASLR, SSH crypto, accounts, time sync, and
auto-update state. Findings carry deterministic NIST 800-53 Rev 5 control mappings,
for example `RA-5`/`SI-2` for vulnerable and stale packages, `SC-7`/`SC-39` for
exposed services and containers, `SC-8`/`SC-12`/`SC-13` for TLS and crypto, and
`SI-4` for runtime detection.

FedRAMP ConMon remediation SLAs: `15d` KEV, `30d` Critical/High, `90d` Medium,
`180d` Low.

Vulnfrog supports FedRAMP readiness and agency ATO evidence by mapping 19 NIST
SP 800-53 Rev 5 controls, applying these ConMon remediation SLAs, and exporting
OSCAL 1.1.2 and POA&M artifacts. It does not confer FedRAMP authorization or
certification; an agency's authorizing official makes that determination.

## Compliance readiness and evidence coverage

The summary reports four control outcomes instead of a binary pass/fail:

| `status` | Meaning |
| --- | --- |
| `pass` | Observed telemetry satisfies the control. |
| `fail` | An open non-informational finding maps to the control. |
| `unknown` | No authoritative evidence was collected, so the control is not claimed. |
| `not_applicable` | The control does not apply to the observed fleet (for example `SC-39` when every observed host reports Docker as unsupported). |

`assessment_status` states how much of the fleet the numbers cover: `assessed`
(every host observed and no unknown controls), `partial_evidence` (some hosts lack
snapshots or some controls remain unknown), and `insufficient_evidence` (no host
snapshots at all). `observed_hosts`, `total_hosts`, and `coverage_percent` quantify
coverage, while `passed_controls`, `failed_controls`, `unknown_controls`, and
`not_applicable_controls` count outcomes. `control_assessments` gives the
per-control result.

An empty or entirely unscanned workspace returns `assessment_status:
"insufficient_evidence"`, `readiness_score: 0`, and `control_pass_rate: 0`; it never
reports 100% readiness. The same fields are emitted by
`GET /api/v1/compliance/summary`, OSCAL assessment results
(`vulnfrog compliance oscal`), the `vulnfrog compliance summary` CLI output, and
the offline HTML report, so dashboards and auditors see the coverage caveat
instead of a perfect score.

```bash
vulnfrog compliance summary --tag env=prod
vulnfrog compliance poam --out poam.csv
vulnfrog compliance oscal --out oscal.json
```

Set the baseline with `vulnfrog policy set --compliance-baseline fedramp_moderate`,
the `update_policy` MCP tool, or declarative workspace policy.

## Application allowlisting with fapolicyd

fapolicyd application allowlisting supports NIST SP 800-53 `CM-7(5)`. The agent
collects two read-only fields on `CompliancePosture` — `fapolicyd_mode` (`absent`,
`disabled`, `permissive`, `enforcing`) and `fapolicyd_integrity` (`none`, `size`,
`sha256`) — and the workspace `fapolicyd_policy` decides whether they produce
findings:

| `fapolicyd_policy` | Behavior |
| --- | --- |
| `off` | Telemetry only; no fapolicyd findings. |
| `auto` (default) | Flags `compliance-fapolicyd-permissive` (`MEDIUM`) on any Linux host (regardless of baseline) when mode is `permissive`, or `enforcing` with `integrity` set to `none`. Flags `compliance-fapolicyd-inactive` (`MEDIUM` under `fedramp_moderate`, `HIGH` under `fedramp_high`) when fapolicyd is absent or disabled on RHEL-family hosts (`RHEL`, `Rocky`, `AlmaLinux`, `CentOS`, `Oracle Linux`) and `compliance_baseline` is `fedramp_moderate` or `fedramp_high`. `compliance-fapolicyd-inactive` stays silent on the `standard` baseline and on Ubuntu/Debian hosts without fapolicyd. |
| `required` | Flags `compliance-fapolicyd-inactive` (`HIGH` under `fedramp_high`, `MEDIUM` otherwise) when absent or disabled, and `compliance-fapolicyd-permissive` (`MEDIUM`) when permissive or enforcing with `integrity=none`, on every Linux host. |

Set it from any surface: `vulnfrog policy get`,
`vulnfrog policy set --fapolicyd-policy off|auto|required`,
`GET/PUT /api/v1/policy` (`fapolicyd_policy`), the `get_policy` / `update_policy`
MCP tools, or `server.declarative.workspaces[].policy.fapolicyd_policy` in
`server.yaml`.

On hosts that enforce fapolicyd, trust the agent binary after install or
`vulnfrog-agent upgrade` so the new build is allowed to run:

```bash
sudo fapolicyd-cli --file add /usr/local/bin/vulnfrog-agent && sudo fapolicyd-cli --update
```

## Fleet CBOM and post-quantum readiness

Vulnfrog builds a fleet cryptographic bill of materials (CBOM) from every
endpoint's TLS probe, SSH compliance facts, and host package inventory.
`vulnfrog crypto`, `GET /api/v1/crypto`, `get_crypto_posture`, and the offline
HTML report (`vulnfrog report`) surface the same computed view: CNSA 2.0
transition visibility across three host-based dimensions, the legacy PQC
readiness percentage, TLS endpoint and PQC-enabled counts, legacy TLS and weak
certificate counts, SSH PQC host coverage, TLS version counts, per-host summaries,
and per-endpoint detail (target, TLS version, cipher suite, key exchange,
public-key algorithm and size, signature algorithm, expiry).

### Split PQC readiness dimensions

PQC readiness is reported as CNSA 2.0 **transition visibility**, not a claim of
universal January 2027 CNSA 2.0 compliance. Three dimensions are computed once in
`internal/compliance/crypto.go` and returned consistently by REST
(`GET /api/v1/crypto`), MCP (`get_crypto_posture`), CLI (`vulnfrog crypto`), and
offline HTML reports (`vulnfrog report`):

| Dimension | Evidence | Not counted |
| --- | --- | --- |
| `kex_ready` | Negotiated TLS ML-KEM hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) or explicitly **configured** OpenSSH PQC key exchange (`mlkem768x25519-sha256` / `sntrup761x25519-sha512`). All assessed endpoints on a host must pass. | Incomplete probes and non-authoritative collectors stay `unknown`. |
| `signature_ready` | ML-DSA / SLH-DSA certificate and key evidence, keeping the issuer signature algorithm distinct from the leaf key algorithm. | No applicable signature evidence makes the host `unknown`; current collectors do not gather SSH host-key signatures yet, so SSH signature evidence stays `unknown`. |
| `library_ready` | Authoritative, version-normalized package inventory showing OpenSSL `>= 3.5` or Go `>= 1.24`. This is **capability only**, not negotiated wire usage. | Skipped, partial, unavailable, or carried-forward non-authoritative package collection stays `unknown`, never `false`. |

Each dimension returns `{ready, assessed, unknown, pct}` and each host carries
nullable booleans `kex_ready`, `signature_ready`, and `library_ready` plus
`kex_basis`, `signature_basis`, and `library_basis` explaining the evidence
(`null` means unassessed/`unknown`, never `false`). All three dimensions are
host-based: `unknown` hosts are excluded from the denominator, `pct` is
`ready / assessed * 100` rounded to 1 decimal, and `pct` is `null` when
`assessed == 0`.

Configured versus negotiated KEX matters: an OpenSSH `sshd` config advertising
PQC KEX is host configuration evidence, while TLS ML-KEM hybrid groups are
negotiated wire evidence from the probe. Leaf versus issuer signature matters:
a classical leaf key signed by an ML-DSA issuer is not leaf ML-DSA readiness.
Library evidence only indicates the package can support PQC, not that a service
negotiates it.

The legacy `pqc_readiness_pct` score is preserved unchanged for backwards
compatibility; it combines live TLS PQC endpoints and SSH PQC hosts over total
TLS endpoints plus SSH hosts and ignores the `unknown` semantics above.

Findings call out `tls-legacy-protocol` (`high`, `SC-8`/`SC-13`), `tls-weak-key`
(`high`, `SC-12`/`SC-13`), and `crypto-no-pqc-kex` (`info`, raised to `low` under
`fedramp_high`, `SC-13`/`SC-8`). The server and agent prefer hybrid ML-KEM key
exchange — `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`, with the
NIST P-curves retained in FIPS 140-3 mode — and report OpenSSH
`mlkem768x25519-sha256` / `sntrup761x25519-sha512` support as PQC-ready.

```bash
vulnfrog crypto
vulnfrog crypto --host web-01
vulnfrog crypto --tag env=prod
```

## OSCAL, POA&M and reports

- `vulnfrog compliance poam --out poam.csv` writes an auditor-ready POA&M CSV
  (ConMon remediation SLAs, control mappings, owners, and status). The `export_poam`
  MCP tool and REST export return the same data.
- `vulnfrog compliance oscal --out oscal.json` writes NIST OSCAL 1.1.2 JSON.
- `vulnfrog report --out report.html` writes a fully self-contained offline HTML
  executive report: posture, findings, compliance, fleet CBOM with split PQC
  transition-visibility dimensions, fapolicyd status, and host tags. No external
  scripts, fonts, or telemetry.

## Telemetry API and MCP tools

Security log, runtime detection, file integrity, crypto, attack-path, advisory, and
audit endpoints over the authenticated REST API:

| Endpoint | Method | Use |
| --- | --- | --- |
| `/api/v1/agent/logs` | `POST` | Agent → server log batch ingestion (agent token) |
| `/api/v1/agent/runtime` | `POST` | Agent → server runtime event batch ingestion (agent token) |
| `/api/v1/logs` | `GET` | Query archived events by `host_id`, `source`, `category`, `severity`, `q`, `since`, and `limit` |
| `/api/v1/fim` | `GET` | File integrity summary, per-host rollup, monitored paths, and recent changes |
| `/api/v1/runtime/summary` | `GET` | Per-host runtime event counts and matched signatures, with an optional `host_id` filter |
| `/api/v1/runtime/events` | `GET` | Query archived runtime events by `host_id`, `kind`, `severity`, `rule_id`, `q`, `since`, and `limit` |
| `/api/v1/crypto` | `GET` | Fleet cryptographic bill of materials and CNSA 2.0 transition readiness (`kex_ready`, `signature_ready`, `library_ready`), scoped by optional `host` |
| `/api/v1/attack-paths` | `GET` | Fleet Security Context Graph attack paths, filtered by host, tags, and severity |
| `/api/v1/hosts/{id}/risk-graph` | `GET` | Per-host risk graph, attack paths, and ranked remediation |
| `/api/v1/advisories/refresh` | `POST` | Refresh KEV/EPSS advisories and re-evaluate the fleet on demand |
| `/api/v1/audit` | `GET` | Query the governance audit trail by `action`, `actor`, `q`, `since`, and `limit` |

Corresponding MCP tools include `assess_cve`, `list_findings`, `get_host_detail`,
`get_attack_surface`, `get_attack_paths`, `explain_host_risk`, `search_inventory`,
`get_host_drift`, `get_compliance_summary`, `export_poam`, `get_crypto_posture`,
`query_security_logs`, `query_audit_log`, `get_fim_status`, `get_runtime_summary`,
and `query_runtime_events`. See [SKILL.md](../SKILL.md) for the full agent workflow.
