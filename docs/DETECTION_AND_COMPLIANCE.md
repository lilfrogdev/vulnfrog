# Detection & Compliance

What Vulnfrog collects, how it turns snapshots into attack paths and detections, and
how it maps the result to NIST SP 800-53 Rev 5, FedRAMP readiness and ConMon,
STIG, `fapolicyd`, CIS Linux benchmarks with crosswalk control tags, signed
Continuous Evidence Packs, owned risk acceptance and OpenVEX, and CNSA 2.0
transition visibility.

## Contents

- [What the agent collects](#what-the-agent-collects)
- [Evidence completeness and collector reports](#evidence-completeness-and-collector-reports)
- [Security Context Graph and attack paths](#security-context-graph-and-attack-paths)
- [Stale loaded shared libraries](#stale-loaded-shared-libraries)
- [Runtime detection with eBPF](#runtime-detection-with-ebpf)
- [Canary traps](#canary-traps)
- [File integrity monitoring](#file-integrity-monitoring)
- [Security logs](#security-logs)
- [Custom detection rules, Sigma, and Falco](#custom-detection-rules-sigma-and-falco)
- [Proactive CVE, KEV and EPSS triage](#proactive-cve-kev-and-epss-triage)
- [Compliance baselines](#compliance-baselines)
- [Compliance readiness and evidence coverage](#compliance-readiness-and-evidence-coverage)
- [Risk acceptance and OpenVEX](#risk-acceptance-and-openvex)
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
| Loaded libraries | On Linux in full scans, per-process memory-mapped shared libraries (PID, process start, device/inode, build ID, SONAME, package/version ownership, namespace, and deleted flag), bounded to `MaxLoadedLibraries` (128) entries and 256 KiB serialized JSON; skipped in fast scans |
| File integrity | SHA-256, size, mode, UID/GID, and mtime for critical paths (`/etc/passwd`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/ld.so.preload`, PAM, auditd, sysctl, and root `authorized_keys`) plus any `fim_paths` you add. Digests and metadata only: file contents are never captured in the snapshot or sent to the server. |
| Security logs | With log shipping enabled: SSH and sudo auth events, auditd records, firewall blocks, and journald fallback, bounded per collection by byte and event limits. Contents are stored in the external log store, not SQLite. |
| Runtime detection | With the eBPF sensor active (enabled by default in `v0.23.0` on capable Linux hosts with automatic posture-only fallback and explicit opt-out): process execution, network connections, and container activity matched against threat signatures (reverse shells, container escapes, fileless `memfd` execution, credential access, crypto miners, suspicious daemon outbound connections, and unexpected privilege escalation), plus behavioral ARTEX recon burst, exploitation loop, offensive tooling, five-minute kill-chain correlation, canary trap file access, and Hub-side workload baseline deviations. Events carry MITRE ATT&CK technique and NIST 800-53 `SI-4` mappings and are stored in the external log store under `source: "ebpf"`, never in SQLite. |
| Compliance | FIPS 140-3 kernel mode and crypto policy, weak SSH ciphers/MACs/kex, auditd status and rules, kernel sysctls and ASLR, AppArmor/SELinux mode, fapolicyd mode and integrity, extra UID 0 and empty-password counts (never `/etc/shadow` hashes), time sync, and automatic security updates |
| TLS | Local certificate paths and remote endpoints, issuer, SANs, expiry, self-signed status |
| Health | Per-collector status and errors, so missing data is visible instead of silent |

Each snapshot is fingerprinted into findings with severity, category, evidence,
remediation guidance, and correlated attack-path stages. New snapshots are diffed
against the previous one to produce drift events.

## Evidence completeness and collector reports

v0.13.0+ snapshots carry `collector_reports`, a per-collector completeness contract
for the 15 collector domains: `host`, `ports`, `firewall`, `ssh`, `docker`,
`processes`, `services`, `fim`, `compliance`, `packages`, `tls`,
`container_packages`, `stale_libraries`, `loaded_libraries`, and `crypto_assets`.

| `status` | Meaning | `authoritative` |
| --- | --- | --- |
| `complete` | The collector ran to completion; empty data is a real result. | `true` |
| `partial` | Usable data was returned, but a sub-collection failed. | `false` |
| `unavailable` | The collector could not run (permissions, missing tool, timeout). | `false` |
| `unsupported` | The platform has no such subsystem. | `false` |
| `skipped` | The collector was intentionally skipped, such as slow collectors in a fast scan. | `false` |

Only `complete` reports are authoritative. For each collector that carries a
structured entry in `collector_reports`, finding resolution is authoritative-only:
a finding backed by SSH, packages, TLS, Docker, FIM, ports, firewall, or compliance
evidence stays open while that collector's structured report is non-authoritative
(`partial`, `unavailable`, `unsupported`, or `skipped`). Empty or missing data from
an `unavailable` collector never resolves a finding and never emits a bogus removal
drift event, so one failed collector cannot silently clear prior risk.

Snapshots from v0.23.0+ agents carry canonical `present` / `absent` / `unknown`
resource observations with structured reason codes under the unified Evidence
Coverage Contract (evidence schema v2, observation schema v1). Collector
authority is strict on raw `collector_reports`: a missing raw report, non-complete
or non-authoritative report, carried inventory, missing required capability,
stale observation, or unknown observation keeps findings open and cannot resolve
them or verify remediation cases. `unknown` reasons distinguish `denied`,
`unsupported`, `truncated`, `partial`, `skipped`, `stale`, `legacy_agent`,
`livepatched`, and `ambiguous`. Freshness is enforced against both ingest and
evaluation clocks, and snapshots from older agents that lack the raw reports or
required capabilities are classified as legacy evidence rather than silently
treated as complete. This closes the pre-tag Gate 3 evidence-integrity exception
recorded for `v0.21.1` in [SECURITY_AUDIT.md](SECURITY_AUDIT.md). Fast scans
still mark slow collectors (`packages`, `tls`, `container_packages`,
`stale_libraries`, `crypto_assets`) as `skipped` and carry the previous inventory
forward as non-authoritative inventory instead of resolving it; `loaded_libraries`
is also skipped during fast scans without carrying prior loaded-library
observations forward.

### Precision evidence and reachability

The precision-evidence pages state what is observed, what is only configured,
and where the evidence stops; start with
[evidence/README.md](evidence/README.md). Evidence is derived from delivered
host snapshots and operator-supplied scan artifacts. No telemetry is emitted by
the server or agent, and metrics are local loopback-only Prometheus text at
`GET /metrics` on a dedicated listener. Absence of evidence is recorded as
`unknown` or `not_observed`, never silently upgraded to safe or passing;
benchmark numbers in `bench/` are reproducible harness output, and the
checked-in `bench/baselines/linux-amd64.json` is a target template, not a
measured claim.

Reachability is a three-valued decision (verdict version `v1`): `reachable`,
`not_observed`, or `unknown`, as detailed in
[evidence/reachability.md](evidence/reachability.md):

| State | Meaning |
| --- | --- |
| `reachable` | A verified `loaded_libraries` match shows the vulnerable library is loaded in a running process (`loaded` stage); listening ports, external/network exposure, or runtime signals elevate that stage further rather than marking a package `reachable` without a verified loaded-library match. A verified positive match can produce `reachable` even when `loaded_libraries` coverage is `partial` or truncated. |
| `not_observed` | `loaded_libraries` coverage is `complete`, authoritative, fresh, unambiguous, and not truncated, the packages collector is authoritative, and no matching loaded-library evidence was observed. Complete coverage is required: partial, unavailable, truncated, stale, ambiguous, or missing coverage never yields `not_observed`. This describes the observation, not proof that exploitation is impossible. |
| `unknown` | Coverage is partial, unavailable, truncated, missing, stale, or ambiguous and no verified positive match was observed, so neither `reachable` nor `not_observed` can be asserted. |

Each decision carries the highest observed stage, coverage, reasons, evidence
hashes, and observation time; hashes bind loaded-library records to process
identity, file identity, and provenance. `loaded_libraries` is bounded evidence,
not a complete process memory inventory: at most `MaxLoadedLibraries` (128)
entries and 256 KiB serialized JSON are accepted per snapshot, and larger or
truncated evidence is rejected or marked non-authoritative depending on the
path. Records can still be incomplete when collection is skipped, races a
process exit, or hits permission limits. A verified positive match still yields
`reachable` even when coverage is `partial` or truncated, while missing entries
without a positive match stay `unknown` unless coverage is complete and
authoritative. `not_observed` is never silently upgraded to safe: it cannot rule
out `dlopen` after the snapshot, short-lived processes, namespaces outside
collection scope, memory-only mappings, or collector gaps.

## Security Context Graph and attack paths

Vulnfrog correlates external/network exposure on host listeners, CVEs,
misconfigurations, runtime signals, stale-library drift, and host privilege into
scored multi-layer chains. Exposure here reflects host listener and host firewall
evidence, not proven Internet reachability. A public Docker API plus a privileged
container is evaluated as one toxic combination, not two unrelated facts.

```bash
vulnfrog paths                                  # fleet-wide scored paths
vulnfrog paths --severity high --tag env=prod
vulnfrog paths --host web-01 --limit 20
vulnfrog paths explain web-01                   # one host's graph + ranked remediation
```

| Path kind | Meaning |
| --- | --- |
| `internet_cve_chain` | Externally exposed service on a host listener with a known CVE (KEV/EPSS weighted) |
| `internet_runtime_chain` | External/network exposure plus a matching runtime detection |
| `exposed_misconfig_chain` | Externally exposed listener weakened by a misconfiguration |
| `stale_library_chain` | Service still running patched-out shared libraries |
| `active_intrusion_chain` | Multiple kill-chain signals or critical runtime evidence |

**Scoring.** Each path starts at 10 (low), 20 (medium), 35 (high), or 50 (critical)
based on finding severity, then adds: `+15` external/network exposed (identical risk
scoring across public-IP and cloud-NAT/private-IP hosts; "Internet" or
"Internet-exposed" labels apply only to verified `public_host_ip`, and even
`public_host_ip` cannot prove upstream cloud security group or network router
reachability), `+15` CISA KEV, `+10`
EPSS ≥ 0.20 (or `+5` at ≥ 0.10), `+15` matching runtime signal, `+10`
root/privileged context, and `+5` missing defense. Scores cap at 100. Path severity
is `critical` at ≥ 80 (or active intrusion, exposed KEV, or a critical toxic combo),
`high` at ≥ 60, `medium` at ≥ 35, and `low` otherwise.

**Mesh and VPN noise.** Overlay networking should not look like Internet exposure.
Mesh addresses (`100.64.0.0/10`, IPv6 ULA) are classified as non-public, and
host-owned UDP mesh/VPN tunnel listeners are excluded from unrelated exposure
attribution only when verified mesh/VPN process ownership is present: host-owned
UDP `41641` (Tailscale) and UDP `51820` (WireGuard) listeners owned by `tailscaled`,
`tailscale`, `wireguard`, `wireguard-go`, `boringtun`, `wg`, or `wg-quick`
processes. Ownerless listeners on those ports are not blindly excluded,
container-owned sockets remain eligible, and CVEs directly linked to a mesh package
still generate attack paths. A host-owned Tailscale or WireGuard tunnel therefore
does not create a phantom unrelated exposure path, while a real exposed listener on
the same host still does.

Equivalent REST and MCP surfaces: `GET /api/v1/attack-paths`,
`GET /api/v1/hosts/{id}/risk-graph`, the `get_attack_paths` tool, and
`explain_host_risk`. `vulnfrog topology` shows the fleet attack surface behind the
graph.

### Cloud-to-host security context graph

`v0.23.0` (schema v34) links read-only cloud posture snapshots to monitored hosts
so cloud exposure and host risk appear in the same Security Context Graph. The
first-party cloud plugins (`plugins/cloud-aws`, `plugins/cloud-azure`,
`plugins/cloud-gcp`) and `plugins/iac` emit JSON findings that operators import
into the Hub (pass `--provider` and `--account-id` explicitly when importing
`plugins/iac` output, since static IaC scans do not embed cloud account
metadata); imported snapshots are persisted in `cloud_posture_snapshots` and
linked assets in `cloud_assets` (workspace-scoped, secrets scrubbed). The graph
correlates cloud asset identity (provider, account, region, instance ID, IP, and
cluster metadata) with enrolled hosts and merges cloud findings and incomplete
coverage caveats into the scored attack paths returned by
`GET /api/v1/attack-paths`, `vulnfrog paths`, and the `vulnfrog://cloud/posture`
MCP resource (the `get_attack_paths` MCP tool returns host attack paths).

```bash
vulnfrog cloud import --file aws-cspm.json --provider aws --account-id 123456789012 --region us-east-1
vulnfrog cloud posture --provider aws
vulnfrog cloud snapshots --provider aws --account-id 123456789012 --limit 20 --offset 0
```

| Surface | Access | Behavior |
| --- | --- | --- |
| `vulnfrog cloud import --file FILE [--provider aws\|gcp\|azure] [--account-id ID] [--region REGION]` | `hosts:enroll` | Validate and persist a bounded (`4 MiB`) cloud posture snapshot |
| `vulnfrog cloud posture [--provider ...]` | `hosts:read` | Latest per-account summary, coverage caveats, drift, and correlated attack paths |
| `vulnfrog cloud snapshots [--provider ...] [--account-id ID] [--limit N] [--offset N]` | `hosts:read` | Page through persisted snapshots (`limit` 1-200, default 50) |
| `POST /api/v1/cloud/snapshots` | `hosts:enroll` | Ingest a cloud posture snapshot (JSON, gzip accepted, bounded); audited as `cloud_posture.ingest` |
| `GET /api/v1/cloud/snapshots` and `GET /api/v1/cloud/snapshots/{id}` | `hosts:read` | List or read persisted workspace snapshots |
| `DELETE /api/v1/cloud/snapshots/{id}` | `hosts:enroll` | Delete a snapshot; audited as `cloud_posture.delete` |
| `GET /api/v1/cloud/posture` | `hosts:read` | Workspace cloud posture summary, drift, coverage caveats, and merged attack paths |

Incomplete cloud collector coverage is surfaced as `incomplete_coverage` and
explicit caveats rather than being treated as an all-clear. Cloud resources are
never mutated: import only evaluates read-only snapshot JSON. MCP exposes the
authorized `vulnfrog://cloud/posture` and `vulnfrog://cloud/snapshots/{id}`
resources (workspace-scoped, secret-scrubbed, and bounded to the MCP response
cap).

### Exposure scope honesty and upstream caveats

Every exposed finding and attack path carries a human-facing `exposure_scope`
annotation chosen in strict precedence order:

| Scope | Meaning |
| --- | --- |
| `unverified_firewall` | The firewall report is missing, partial, stale, truncated, inactive, or uses an unrecognized backend, or the listener status is not proven. |
| `missing_ip_inventory` | The host has no valid parsed host IP inventory, even when a socket binds an explicit public address. |
| `private_bind` | The socket binds an explicit non-wildcard private or unparseable address rather than a wildcard or public IP. |
| `wildcard_private_host_ip` | The host IP inventory contains no globally routable public IP (typical cloud NAT), including when a non-private or contradictory bind address appears on a private-only host inventory. |
| `public_host_ip` | A fresh authoritative complete active recognized host firewall verifies the listener status (permitting inbound access for exposed findings, or blocking/restricting inbound access for firewalled findings), the host has a valid public IP, and the socket binds a wildcard or valid public IP. |

Only `public_host_ip` uses "Internet" or "Internet-exposed" wording; other scopes
use "External/Network" and explicit qualifiers such as "private host IP; verify
NAT/cloud firewall". In the graph, the entry node keeps its stable `ID: "internet"`
and kind, while its label is "Internet" only for `public_host_ip` and
"External/Network" otherwise; merged nodes keep the most conservative scope.
`exposure_scope` is annotation only and never changes finding eligibility,
severity, score, or visibility, so cloud-NAT and public-IP hosts receive identical
risk scoring.

**Upstream security groups and routers are out of host view.** Even for
`public_host_ip`, the agent observes only the host interface and host firewall.
Public host addressing and host firewall rules alone cannot prove that upstream
cloud security groups, NAT gateways, or network routers permit inbound traffic.
Exposed `public_host_ip` findings therefore set
`upstream_firewall_unverified: true` and state that upstream cloud security groups
or network routers are not observable from the host. Firewalled or restricted
listeners never claim that inbound access is permitted or that the service is
Internet-reachable.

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

**Runtime detection is enabled by default in `v0.23.0`.** The agent ships a pure-Go
Linux CO-RE eBPF sensor built on `cilium/ebpf`. It needs no CGo, no clang/llvm
toolchain, and no per-host compilation: programs load from embedded CO-RE bytecode
against the host's BTF. The shipped `deploy/systemd/vulnfrog-agent.service` grants
`CAP_BPF` and `CAP_PERFMON` alongside `CAP_DAC_READ_SEARCH` and `CAP_NET_ADMIN`. On
startup the sensor runs a BTF and capability preflight; on older kernels without
BTF, LXC, or unprivileged containers it logs the reason and automatically degrades
gracefully to posture-only mode so the rest of the agent keeps reporting. Process
and network collection is unaffected. Hosts that must stay posture-only can opt out
explicitly as described under [Enable and tune the sensor](#enable-and-tune-the-sensor).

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
commands from the server. Default-on operation relies on the `CAP_BPF` and
`CAP_PERFMON` capabilities granted by the shipped systemd unit; the narrower
minimal-capability setup from earlier releases remains available for operators who
prefer the legacy opt-in drop-in.

**Extended signals (opt-in).** Setting `runtime.extended_probes: true` (or
`ebpf_extended_probes: true`) in `agent.yaml` enables additional probes while
the default remains unchanged:

- `sys_enter_bind` tracepoint collection plus the `runtime-unexpected-bind` rule
  (`high`, `T1571`), flagging shells, interpreters, and network utilities that
  bind listening ports (a reverse-shell or backdoor indicator).
- Extended `openat` container-escape path prefixes for `/proc/1/ns/`,
  `/proc/1/root`, `/proc/sys/kernel/`, `/sys/kernel/uevent`, and
  `/sys/fs/cgroup/`, feeding the richer `runtime-container-escape` evaluation.

Independently of `runtime.extended_probes`, when eBPF runs on a normal host-mode
agent (`cmd/agent/main.go`), the runtime pod enricher automatically refreshes a
read-only filesystem cache to attach pod UID, pod name, and namespace metadata
to container runtime events.

`node-posture` mode forces `EnableExtendedProbes = false`, disables the runtime
pod enricher (`startPodEnricher` returns nothing), and uses a non-collecting
proc root. The DaemonSet mounts neither host `/proc` nor `/var/log/pods`.
The default eBPF sensor uses read-only mounts for `/sys/kernel/btf/vmlinux` and
`/sys/kernel/tracing`. In Helm, `agent.podEnrichment.enabled` injects only the
Downward API environment variables `VULNFROG_POD_NAME` and `VULNFROG_POD_NAMESPACE`.
It adds no mounts, privileges, or ServiceAccount token.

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
  stages (auth burst, recon, exploit loop, offensive tooling, credential access,
  canary access, outbound C2, reverse shell, container escape, or privilege
  escalation) observed on the same host within a rolling five-minute window.

### Enable and tune the sensor

In `v0.23.0`, `deploy/systemd/vulnfrog-agent.service` enables eBPF runtime
detection by default with `CAP_BPF` and `CAP_PERFMON` (plus `CAP_DAC_READ_SEARCH`
and `CAP_NET_ADMIN`). On Linux 5.11+ with BTF (`/sys/kernel/btf/vmlinux`) or Linux
5.8+ with `CAP_SYS_ADMIN`, the sensor starts automatically. On older kernels, LXC,
or unprivileged containers, the preflight failure is logged and the agent
automatically degrades to posture-only mode without interrupting snapshots, FIM,
or log shipping.

Opt out explicitly on hosts that must not run eBPF with any of these controls:

- `runtime.enabled: false` (or legacy `ebpf_enabled: false`) in `agent.yaml`
- `vulnfrog-agent run --disable-ebpf` (or `--enable-ebpf=false`)
- `VULNFROG_ENABLE_EBPF=false` in the environment or a systemd drop-in
- install `deploy/systemd/vulnfrog-agent-posture-only.conf` as a drop-in, which
  clears `CAP_BPF`/`CAP_PERFMON` and sets `VULNFROG_ENABLE_EBPF=false`:

```bash
sudo install -d -m 0755 /etc/systemd/system/vulnfrog-agent.service.d
sudo install -m 0644 deploy/systemd/vulnfrog-agent-posture-only.conf \
  /etc/systemd/system/vulnfrog-agent.service.d/posture-only.conf
sudo systemctl daemon-reload && sudo systemctl restart vulnfrog-agent
```

The legacy opt-in drop-in `deploy/systemd/vulnfrog-agent-ebpf.conf` remains
available for older units that still ship the minimal capability set; it adds
`CAP_BPF` and `CAP_PERFMON` and sets `VULNFROG_ENABLE_EBPF=true`. Separately,
`runtime.enabled: true` (or legacy `ebpf_enabled: true`), `--enable-ebpf`, or
`VULNFROG_ENABLE_EBPF=true` turns the sensor on, and `runtime_interval` /
`--runtime-interval` (default `30s`) sets the collection cadence.

The Helm `node-posture` DaemonSet enables eBPF by default with `RuntimeDefault`
seccomp, `CAP_BPF` and `CAP_PERFMON`. If the running agent cannot use BTF or
the required capabilities, it logs the reason and continues collecting posture
data. To omit the capabilities and kernel mounts, use
`--set agent.ebpf.enabled=false`. See the [Helm guide](distribution/helm.md).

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

### Deterministic eBPF auto-baselining

Hub-side deterministic workload auto-baselining (schema v33,
`ebpf_workload_baselines`) learns approved per-host workload process and public
egress profiles from observed runtime telemetry and turns deviations into findings.
Workloads are keyed stably by host or container scope plus workload identity, so
container churn and rollout suffixes do not create new profiles.

Lifecycle: `learning -> candidate -> active -> frozen`.

- **`learning`** accumulates bounded process and egress entries from observed
  runtime events. A profile becomes a **`candidate`** only after meeting the
  minimum clean observation count (`50`) and learning window (`24h`) with zero
  critical alerts. Promoting a candidate requires the clean-observation threshold;
  **`active`** profiles emit `runtime-baseline-deviation` findings for unexpected
  processes or public connections and keep updating observation counts, while
  **`frozen`** profiles preserve the approved profile without updating counts and
  continue to emit deviation findings for new behavior.
- **Poisoning guardrails.** A candidate that observes a critical security alert
  (for example credential access, reverse shell, canary access, or a malicious
  executable) is marked `poisoned` with a reason and reset to `learning`; poisoned
  profiles cannot be promoted. Sensitive fields are secret-scrubbed and
  control-character-stripped before storage.
- **Non-suppressible hard-invariant `CRITICAL` guardrails.** Workload baselines
  never suppress any `CRITICAL` detection or any `IsNonSuppressibleRule` /
  `IsEventNonSuppressible` hard-invariant guardrail (including
  `runtime-kernel-module-load`, `runtime-preload-write`,
  `runtime-ptrace-injection`, `runtime-raw-socket`, `runtime-canary-access`,
  `runtime-memfd-exec`, `runtime-container-escape`, `runtime-reverse-shell`,
  `runtime-preload-persistence`, `runtime-process-masquerade`,
  `runtime-offensive-tooling`, `runtime-agentic-attack-chain`,
  `runtime-crypto-miner`, `runtime-credential-access`, and
  `runtime-unexpected-privesc`), while `runtime-baseline-deviation` is emitted by
  the baseline evaluator itself. Separately, workspace `policy.runtime_allowlist`
  cannot suppress `runtime-canary-access` or rule-scoped
  `runtime-agentic-attack-chain`, and allowlisted events cannot shift critical
  custom-rule poisoning onto an innocent workload, though narrow allowlist
  entries can still suppress other matching runtime rules.
- **W9 holdout evaluation gates.** Detection and baseline behavior is gated by the
  holdout corpus and comparator in `internal/detection/holdout.go`
  (`HoldoutEvalReport`, `CompareHoldoutReports`) and the baseline holdout suite
  (`internal/ebpf/baseline_holdout_test.go`): a candidate must strictly improve
  incident recall over the baseline without increasing false positives on the same
  corpus digest and trace set.

```bash
vulnfrog runtime baselines list --host web-1 --status candidate
vulnfrog runtime baselines show <baseline-id>
vulnfrog runtime baselines promote <baseline-id>
vulnfrog runtime baselines freeze <baseline-id>
vulnfrog runtime baselines delete <baseline-id>
```

| Endpoint | Permission | Use |
| --- | --- | --- |
| `GET /api/v1/ebpf/baselines` | `hosts:read` | List workspace baselines (`host_id`, `status`, `limit` 1-500) |
| `GET /api/v1/ebpf/baselines/{id}` | `hosts:read` | Read one baseline with process/egress entries and poisoning state |
| `POST /api/v1/ebpf/baselines/{id}/promote` | `compliance:policy` | Promote a clean `candidate` to `active` |
| `POST /api/v1/ebpf/baselines/{id}/freeze` | `compliance:policy` | Freeze an `active` baseline |
| `DELETE /api/v1/ebpf/baselines/{id}` | `compliance:policy` | Delete a baseline |

### Runtime Watchdog Overseer

The Runtime Watchdog Overseer is a server-side, per-workspace and per-host state
tracker that watches runtime sensor telemetry even when the agent process is still
sending heartbeats and snapshots. It detects three failure modes that ordinary
host liveness and eBPF event matching can miss:

- **Silent sensor stall.** An enabled, active sensor on a non-offline host whose
  `events_captured` counter makes no progress for longer than the stall threshold
  (default 35 minutes) is flagged `runtime_stalled`. Any capture delta resets the
  stall state.
- **Sustained telemetry drops.** The overseer tracks `events_dropped` and
  `delivery_dropped` deltas across snapshots. A burst of 100 or more combined
  drops in a snapshot, or two consecutive snapshots with drops
  (`sustained_drop_windows >= 2`), flags `runtime_sustained_drops`. A snapshot with
  zero drop deltas clears the windows and the flag.
- **Counter resets and agent restarts.** A decrease in captured, dropped, or
  delivery counters, or a regressing `agent_uptime_seconds` on heartbeat, is
  treated as a counter reset or agent restart. The baseline and progress timer are
  recomputed so a restart does not look like a stall, `counter_resets` and
  `last_reset_at` are recorded, and a post-restart snapshot is baselined cleanly.
  Duplicate or out-of-order older snapshots are ignored, and an inactive or
  disabled sensor clears stall and drop flags.

The current status is projected as `runtime_overseer` on host detail and on each
host in the fleet overview (REST `GET /api/v1/hosts/{id}`,
`GET /api/v1/overview`, and MCP `get_host_detail` / `get_fleet_overview`). Fields
include `active`, `runtime_stalled`, `runtime_sustained_drops`,
`events_captured`, `events_dropped`, `delivery_dropped`,
`last_events_captured_delta`, `last_events_dropped_delta`,
`last_delivery_dropped_delta`, `sustained_drop_windows`, `counter_resets`,
`last_progress_at`, `last_observed_at`, `last_reset_at`, and a human `reason`.
The projection is gated on `runtime:read` (together with the snapshot-read
projection); callers without `runtime:read` receive no `runtime_overseer` data and
the server skips the underlying state evaluation for them.

Prometheus metrics expose fleet-wide state on the loopback metrics listener:
`vulnfrog_runtime_overseer_stalled_hosts` and
`vulnfrog_runtime_overseer_sustained_drop_hosts` gauges, plus the
`vulnfrog_runtime_overseer_events_total{signal="stalled"|"sustained_drops"|"counter_reset"}`
counter. `EvidenceConfidence` includes `runtime_stalled_hosts` and
`runtime_sustained_drop_hosts`: any such host adds a reason and degrades
confidence, and if all observed hosts are stalled or have sustained drops,
confidence drops to `low`. See
[OPERATIONS.md](OPERATIONS.md#liveness-readiness-and-evidence-confidence) for the
confidence rules.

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
or indexer will read them: canary trap alerts are evaluated before
`policy.runtime_allowlist` and cannot be suppressed by allowlist entries.

### External decoy integrations

External decoy integrations ingest telemetry from third-party honeypots and decoy
systems as a dedicated low-trust source without letting external data impersonate
native eBPF canaries or authoritative host telemetry. Each integration belongs to
one workspace and is bound to one host, with a generated dedicated bearer token
(`vfd_` prefix, shown only once at creation and stored hashed), an `enabled` flag,
and a `max_events_per_minute` quota (1-1000, default 60):

```bash
vulnfrog decoys create --name dmz-honeypot --host-id host-123 --max-events-per-minute 60
vulnfrog decoys list
vulnfrog decoys delete dec_abc123
```

The REST surface is `GET /api/v1/decoys/integrations` and
`GET /api/v1/decoys/integrations/{id}` (require `compliance:read`),
`POST /api/v1/decoys/integrations`, `PATCH /api/v1/decoys/integrations/{id}`,
and `DELETE /api/v1/decoys/integrations/{id}` (require `compliance:policy`), and
`POST /api/v1/decoys/events` (integration bearer token only). Integration
create, update, and delete operations append governance audit events
`decoy_integration.create`, `decoy_integration.update`, and
`decoy_integration.delete`. The event endpoint requires an `Authorization: Bearer
vfd_...` header, looks up the integration by token hash, rejects disabled,
deleted, wrong-workspace, or wrong-host credentials, and enforces the per-minute
sliding-window event quota with `429` and `Retry-After` when exceeded.

Event payloads carry `workspace_id`, `host_id`, `nonce`, `timestamp`,
`decoy_key`, `actor`, `src_ip`, `message`, and `fields`. Timestamps must fall
within a bounded freshness window (not older than 5 minutes and not more than 2
minutes in the future). Nonces must be 8-128 printable ASCII characters; the
server hashes each nonce with SHA-256 and claims it in the persisted
`decoy_replay_nonces` table for 10 minutes, returning `409` for a replay across
requests or replicas. Ingested events are forced to `source: external_decoy`,
reserved provenance keys are stripped, sensitive fields such as `pass`/`pwd`/
`passwd` and sensitive webhook-style headers are redacted, and the server adds
`integration_id`, `decoy_key`, `provenance: external_decoy`, and
`corroboration_required: true`. `external_decoy` is a reserved log source:
custom and universal external ingest rejects attempts to set it so remote data
cannot forge integration provenance.

Each accepted event upserts a finding with rule `external-decoy-alert` (severity
`medium`, category logs, fingerprint
`external_decoy:<integration-id>:<host-id>:<decoy-key>`) whose evidence records
`native_canary: false`, `corroboration_required: true`, `corroborated`,
`corroborating_finding_ids`, and `attack_chain_eligible`. The server checks the
same host for open, non-decoy findings in runtime, FIM, or log categories in the
previous 15 minutes, excluding unverified or carried-forward evidence, and records
up to 16 corroborating finding IDs. An uncorroborated external decoy finding is
never treated as a native eBPF canary and is excluded from Security Context Graph
attack-chain eligibility (`attack_chain_eligible` and the graph builder require
`corroborated: true`); corroboration with independent host activity makes it
eligible. Repeated unresolved alerts for the same fingerprint within 5 minutes
are deduplicated and skip duplicate notifications.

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

### ProtectHome confinement boundaries

The shipped agent systemd unit runs with `ProtectHome=true` in addition to
`ProtectSystem=strict` and `ReadWritePaths=/var/lib/vulnfrog-agent`. That boundary
makes `/root`, `/home`, and `/run/user` invisible to the agent, so `/root/.profile`
and user home shell startup files such as `~/.bashrc`, `~/.profile`, and `~/.zshrc`
are intentionally outside FIM scope to preserve read-only least privilege and keep
home-directory secrets out of reach. Audit home-directory persistence separately
with host-side controls (for example host-level file integrity tooling, auditd
watch rules, or dedicated root-owned checks). For shell startup or profile paths
outside home directories, add them explicitly with `fim_paths`, such as
`/etc/profile`, `/etc/profile.d`, or `/etc/bash.bashrc`.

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

## Custom detection rules, Sigma, and Falco

Vulnfrog supports custom detection rules for runtime and log events through a
non-Turing-complete, zero-`regexp` engine in `internal/detection`. Rules are
bounded YAML documents (max 1 MiB, max 256 YAML documents, depth/key/item caps)
and compile to fixed operators (`eq`, `ne`, `contains`, `startswith`, `endswith`,
`in`, `glob`, `path_glob`, `exists`, `gt`, `gte`, `lt`, `lte`) with linear
bounded glob matching and explicit work budgets. There is no regex engine, no
scripting, no network fetch, and no dynamic code execution, so a rule file cannot
cause catastrophic backtracking or arbitrary computation. Preflight and
compilation reject oversized or abusive rule sets, invalid operators, cycles,
and missing fields before evaluation.

```bash
vulnfrog rules validate --file ./rules.yaml
vulnfrog rules import sigma --file ./sigma-rules.yaml --out ./vulnfrog-rules.yaml
vulnfrog rules import falco --file /etc/falco/falco_rules.yaml --out ./falco-converted.yaml
vulnfrog rules import falco --file /etc/falco/falco_rules.yaml \
  --shadow --events ./runtime-events.jsonl --out ./vulnfrog-rules.yaml
vulnfrog rules backtest --file ./rules.yaml --events ./runtime-events.jsonl
vulnfrog rules backtest --file ./rules.yaml --since 24h --host <host-id>
```

- **Native YAML validation.** `vulnfrog rules validate --file <path>
  [--format yaml|sigma|falco]` checks a bounded file (1 MiB), compiles native
  rules, and reports diagnostics. Exit `0` means valid; `1` means invalid.
- **Sigma import.** `vulnfrog rules import sigma --file <path> [--out <path>]`
  converts supported Sigma selections, modifiers, and conditions into native
  Vulnfrog rules, returning imported/skipped counts and structured diagnostics
  for anything unsupported. Fail-closed behavior applies to unsupported
  modifiers and impossible conditions instead of silently dropping them.
- **Falco import and shadow replay.** `vulnfrog rules import falco --file <path>
  [--shadow --events <jsonl>] [--out <path>]` expands supported Falco macros and
  lists with bounded expansion depth/token/byte limits and accepts only supported
  Falco operators/fields. Unsupported macros, operators, or cyclic references
  produce diagnostics instead of guesses. With `--shadow`, the converted rules
  and Vulnfrog built-ins replay against local runtime events JSONL without
  touching production detection, reporting `events_scanned`,
  `falco_total_hits`, `vulnfrog_builtin_hits`, `noise_delta`, and the
  attack-graph context (`distinct_hosts`, `distinct_containers`, and a
  kill-chain `stage_breakdown`).
- **Backtest.** `vulnfrog rules backtest --file <path> [--format ...]` evaluates a
  rule file offline against `--events <jsonl>` or against the server log store
  with `--since`, `--host`, `--source`, and `--max-events` bounds. It is
  read-only and never writes findings or alerts.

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
- Both events can trigger signed webhooks and workspace pull events (see
  [OPERATIONS.md](OPERATIONS.md#signed-webhooks-and-outbound-delivery)).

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

Triage answers which hosts match the CVE or asset query, whether a matched library
or service is loaded or exposed on a host network listener (without proving upstream
cloud firewall reachability), CISA KEV/EPSS context, and suggested remediation
guidance. Check runtime telemetry separately with `query_runtime_events` or
`vulnfrog runtime`. `vulnfrog inventory packages|containers|services`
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

### External scan evaluation and `scan-gate`

`vulnfrog scan-gate` evaluates an operator-supplied Trivy SARIF 2.1.0 or
CycloneDX JSON artifact against caller-supplied policy flags, and
`POST /api/v1/scans/evaluate` exposes the same evaluation over REST (requires
`scans:evaluate`). Evaluation is **stateless**: the server persists no raw
assessments, artifacts, or derived findings, returns results to the caller, and
records only a governance audit event (decision, effective policy, and report
digest, with no raw report data). It never turns the server into a scanner or
outbound network client and works in `--airgap-mode`; no scanner binary, OSV
lookup, or webhook is invoked. See
[evidence/external-scan.md](evidence/external-scan.md) for full input rules and
the evaluation boundary.

- **Trivy SARIF.** The driver name must be `trivy` (case-insensitive) and the
  report must contain at least one run; every run must include a `results` array
  (`null` or missing is rejected). Results match by vulnerability/rule
  identifier, package metadata, and severity, not file location. SARIF is
  treated as untrusted input with bounded streaming validation before decoding,
  no remote `$ref` resolution, and no execution of embedded content. Failed
  invocations, missing `executionSuccessful`, and explicitly unknown severity
  surface as an incomplete evaluation rather than a pass.
- **CycloneDX SBOM/VEX.** Components, purls, versions, and supplied vulnerability
  records are declarative inventory evidence; no URL is fetched. Supplied
  vulnerability records are evaluated directly. Inventory-only SBOMs query only
  the signature-verified offline advisory bundle (unsigned bundles are rejected
  before querying), release-qualified ecosystems stay distinct for deduplication
  and coverage, and coverage is verified for every assessed ecosystem; an
  ecosystem without matching advisories marks the result incomplete while still
  reporting findings from covered ecosystems.
- **Evaluation boundary.** External artifacts are supplementary evidence and
  never mutate host snapshot facts or stored findings. Optional live correlation
  (`correlate_live: true`, CLI `--correlate-live`) returns separate match records
  and a graph overlay only; in addition to `scans:evaluate`, it requires
  `hosts:read` and `findings:read`.
  An unparsable, oversized, unsupported, or truncated artifact produces an
  explicit error or `unknown` outcome and is never treated as a clean scan.
  Incomplete coverage never passes silently.

`scan-gate` exit codes are deterministic for CI:

| Exit code | Meaning |
| --- | --- |
| `0` | Pass: no policy-blocking finding and evaluation completed. |
| `1` | Policy violation: at least one finding matches policy, or a complete `fail` decision. |
| `2` | Invalid input or CLI usage (malformed JSON, bad flags, unreadable input). |
| `3` | Authentication, transport, or server error. |
| `4` | Incomplete or unsupported evaluation (unknown decision, unsupported format or report version, or fail-closed incomplete result). |

Exit-code precedence is fixed: policy violations are checked before completion,
so any entry in `violations` returns `1` even when evaluation is incomplete, and
a complete `fail` decision also returns `1`. Exit code `4` applies only when
evaluation is incomplete with no policy violation and not a complete `fail`; a
complete `pass` returns `0`.

`--fail-on` defaults to `high`, `--fail-on-unknown` defaults to true, and
`--fail-on-kev` fails on known exploited vulnerabilities. Non-zero status is
never converted into a pass by a CI wrapper; inspect stderr and stdout to
distinguish policy failure (`1`) from input (`2`), transport (`3`), or
incomplete/unsupported evaluation (`4`).

**Workspace policy and precedence.** Gate settings resolve in three tiers:
an explicit CLI or API request field wins, then workspace `policy.scan_gate`,
then built-in defaults (`fail_on: high`, `fail_on_kev: false`,
`fail_on_unknown: true`). Visited flags override workspace defaults, so
`--fail-on-kev=false` or `--fail-on-unknown=false` disables a workspace `true`
setting for that evaluation.

**Expiring exceptions.** Workspace `policy.scan_gate.exceptions` holds governed
exact-match `ScanException` entries: `id`, `rule_id`, `package_name`,
`ecosystem`, `reason`, and `expires_at` (up to 365 days ahead, maximum 200
entries, no wildcards or regular expressions). Applied exceptions are reported
transparently in `exceptions_applied`. Exceptions never bypass an enforced
`fail_on_kev` decision and never convert an incomplete evaluation into a pass.

**Standalone policy file.** `vulnfrog scan --policy-file <path>` evaluates with
a bounded YAML or JSON policy file (up to 64 KiB) supporting `cert_warn_days`,
`cert_high_days`, `compliance_baseline`, and `additional_sensitive_ports`.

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

**Custom SLAs and workspace policy controls.** Workspace `policy.sla_days`
customizes `kev`, `critical`, `high`, `medium`, `low`, and `due_soon`
(defaults `15`, `30`, `30`, `90`, `180`, `7`). KEV findings use the more urgent
of `kev` and the severity deadline (`min(kev, severity)`); informational
findings remain without ordinary deadlines. Custom SLA schedules are reported
clearly in the compliance summary and OSCAL metadata without redefining the
named regulatory baselines (`standard`, `fedramp_moderate`, `fedramp_high`,
`stig`).

Other workspace policy controls: `additional_sensitive_ports` is additive on top
of the 8 built-in sensitive ports (up to 128 ports, deduplicated); `ssh_failed_threshold`
(`1..10000`, default `10`) sets failed logins per source IP within the 15-minute
burst window, and `ssh_quiet_hours` (`1..168`, default `24`) is the quiet window
after which a stale SSH brute-force finding auto-resolves when the host's SSH is
no longer publicly exposed and no recent failures remain. SSH failed-login
detection aggregates `ssh_failed` events over a bounded 15-minute observation
window across batches, so thresholds up to `10000` trigger reliably when an
agent delivers events in multiple log batches. Suppression governance uses
`require_suppression_reason` (suppressions require a reason) and
`max_suppression_hours` (`0..8760`; when greater than `0`, suppressions require
a bounded expiry no longer than the configured maximum).

### Declarative configuration

`vulnfrog config` exports, validates, and applies workspace configuration:

```bash
vulnfrog config export --out config.yaml
vulnfrog config validate --file config.yaml
vulnfrog config apply --file config.yaml --dry-run
vulnfrog config apply --file config.yaml
```

Exports use deterministic ordering, include only authorized resources, omit
recognized secret fields (tokens, keys, passwords, and masked values), and
strip URL userinfo, query strings, and fragments (URL paths and prompt text are
preserved, so review exported files before sharing or committing). `validate`
checks the file before any write;
`apply` validates first, never deletes resources absent from the file, and is
idempotent on repeat apply. Partial failures are reported explicitly rather than
silently ignored. Validation is shared across REST, MCP, and declarative config
surfaces.

Vulnfrog supports FedRAMP readiness and agency ATO evidence by mapping 19 NIST
SP 800-53 Rev 5 controls, applying these ConMon remediation SLAs, and exporting
OSCAL 1.1.2 and POA&M artifacts. It does not confer FedRAMP authorization or
certification; an agency's authorizing official makes that determination.

**CIS Linux benchmarks and NIST crosswalks.** Three CIS Linux catalogs ship
in `internal/compliance`: `cis_ubuntu` (CIS Ubuntu Linux 24.04, version
`24.04-v1.0.0`), `cis_rhel` (CIS Red Hat Enterprise Linux 9, version
`9-v2.0.0`), and `cis_debian` (CIS Debian Linux 12, version `12-v1.1.0`). Every
control is classified honestly as `automated`, `partial`, or `manual`; partial
and manual controls carry explicit guidance and are never silently reported as
passed. Manual controls are counted separately, and automated pass rates
exclude controls that require human evidence.

The automated Linux checks inspect SSH server hardening (`PermitRootLogin`,
password authentication, empty passwords, `MaxAuthTries`, X11 forwarding) and
strong SSH cryptographic algorithms (`1.5.2`), active firewall with default
inbound deny/drop (`3.5.2`) and no critical/high public network exposures
(`3.5.3`), active `auditd` with loaded rules and non-ignore log actions, kernel
sysctl hardening (ASLR, IP forwarding, rp_filter, redirects, syncookies,
suid_dumpable, dmesg_restrict), shadow/passwd account state (no empty passwords,
no extra UID 0 accounts, `login.defs` password maximum age and minimum length),
active time synchronization, enabled automatic security updates, no open
critical/high CVE findings with authoritative package and completed OSV analysis
evidence (`1.9.1`, including RHEL), running-kernel reboot-required posture with
livepatch awareness (`1.9.2`), host FIM `/etc/ld.so.preload` absence and
critical system file permissions (`1.3.2`), and absence of running processes
holding deleted shared libraries (`1.9.3`). Deepened `cis_ubuntu`, `cis_rhel`, and
`cis_debian` controls in `v0.23.0` also inspect secure SSH algorithm sets, kernel
hardening and crypto-policy detail, auditd rule coverage, and package/OSV/kernel
freshness with the same authoritative-evidence gates. The RHEL catalog adds
SELinux enforcing, fapolicyd enforcing, a non-legacy system crypto policy, and
FIPS mode. Partially
automatable controls such as AppArmor audit module enablement and exposed-workload
checks remain `partial` with manual review guidance; mount options, GRUB
bootloader password, RHEL separate `/var/log/audit`, and AIDE scheduling remain
`manual`. Evidence honesty is enforced: distro-ineligible hosts are excluded,
missing or non-authoritative or stale collector reports (24h freshness by
default) yield `unknown` rather than pass, partial controls return
`manual_review` unless an automated check fails, any eligible host failure fails
the control, and evidence packs record the same per-host status and observed
fields.

**CIS Kubernetes persisted-posture evaluation.** A `cis_kubernetes` catalog (CIS
Kubernetes Benchmark `1.9.0`) evaluates the latest persisted cluster posture and
audit reports in `k8s_posture_snapshots` (up to 200 snapshots per cluster,
workspace-scoped). Its ten controls cover privileged containers (`K8S-001`),
host namespaces (`K8S-002`), hostPath volumes (`K8S-003`), dangerous container
security contexts and exposed root workloads (`K8S-004`, `K8S-010`), cluster-admin
bindings (`K8S-007`), risky RBAC grants (`K8S-008`), default ServiceAccount and
token automount usage (`K8S-005`, `K8S-006`), anonymous API access audit findings
(`K8S-AUDIT-004`), and audit-log pod exec, RBAC escalation, privileged pod
creation, and ServiceAccount token creation activity
(`K8S-AUDIT-001`, `K8S-AUDIT-003`, `K8S-AUDIT-005`, `K8S-AUDIT-006`); exposed
workload evidence (`K8S-009`) is a `partial` control because NetworkPolicy and Pod
Security Admission enforcement are not collected. A matching rule fails the
control; missing, malformed, stale (older than 24h), future-dated, truncated, or
incomplete posture or audit evidence yields `unknown` rather than pass; the
partial exposure control returns `manual_review` when no matching exposure finding
fails.

The 19 tracked NIST SP 800-53
Rev 5 controls carry crosswalk tags for SOC 2, ISO/IEC 27001, PCI DSS v4, and
HIPAA mappings (`compliance.ControlCrosswalks`); these are control mapping tags
on NIST controls, not separate compliance packs or certifications. `v0.23.0`
removed the thin organization-specific catalogs in favor of these crosswalks.
Manage them with:

```bash
vulnfrog compliance frameworks
vulnfrog compliance evaluate --framework cis_ubuntu --tag env=prod
vulnfrog compliance evaluate --framework cis_kubernetes
vulnfrog compliance evidence-pack --out evidence.tar.gz --frameworks cis_ubuntu,cis_rhel
vulnfrog compliance verify-pack evidence.tar.gz --pubkey signing.pub.pem
```

`vulnfrog compliance evidence-pack` builds a bounded tar.gz archive containing
the framework evaluations, host/finding/compliance context, and a deterministic
canonical `manifest.json`. Signing uses ECDSA P-256 (`ECDSA-P256-SHA256-DER`
over a domain-separated manifest digest; ECDSA signatures are randomized)
through the unified `internal/proof` digest-envelope primitives
(`proof.SignDigest` / `proof.VerifyDigest` in `internal/proof/envelope.go`), so
evidence packs and case closure proofs share one canonical envelope, key-ID, and
signature-verification path: the Hub signs when a Hub signing key is configured,
or you can sign locally with `--sign-key <pem>`. Re-signing a Hub-signed pack locally with `--sign-key`
requires `--source-pubkey <pem>` to verify the Hub's source signature first
(`--source-pubkey` requires `--sign-key`). `vulnfrog compliance verify-pack`
checks archive integrity, entry hashes, and the signature against `--pubkey <pem>`;
unsigned packs require `--allow-unsigned` without `--pubkey` for integrity-only
verification (`--allow-unsigned` never permits downgrading a signed pack). These
packs are audit evidence tooling, not a certification or attestation of
compliance.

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

### Cases, verified remediation, and signed proofs

v0.20.0 adds host-scoped remediation **cases** with deterministic lifecycle,
CI/CD change linking, fresh-evidence verification, signed closure proofs, and
episode-aware alerting. A case key is a deterministic SHA-256 digest of
workspace, host, case kind, and canonicalized target JSON, so rescanning the
same target maps to the same case regardless of display names. Each case carries
an episode number; at most one active case exists per
`(workspace_id, case_key)`, and a target that reappears after closure opens a
new episode while preserving earlier history and proofs. States are `open`,
`investigating`, `change_proposed`, `deployed`, `verification_blocked`,
`verified`, `closed`, and `accepted_risk` (which reopens on expiry). Manual
resolution (`manual`, `false_positive`, `mitigated`, or `wont_fix`) closes a
case without creating a proof; only the reconciler writes verified closure. See
[remediation/cases-and-verified-remediation.md](remediation/cases-and-verified-remediation.md).

- **CI/CD change linking.** `POST /api/v1/cases/{id}/changes` (CLI
  `vulnfrog cases link-change`) requires the dedicated `cases:link_change`
  permission, separate from `findings:suppress`; owners and admins have it by
  default, members do not, and API keys can be scoped explicitly to it while a
  legacy `write` scope does not include it. Requests need an `Idempotency-Key`
  and strict `expected_case_version`; links record `commit`, `pull_request`, or
  `deployment` changes with `proposed` or `deployed` phase. Deploying a change
  advances the host's evidence epoch and freezes the verification baseline.
- **Generic case external links.** `GET/POST/DELETE /api/v1/cases/{id}/links`
  (CLI `vulnfrog cases links list|add|delete`) attach external ticket URLs,
  external IDs, provider labels, and statuses from any external Jira, Linear,
  GitHub, ServiceNow, n8n, or SOAR bridge without vendor adapters in core.
  Reads require `findings:read`; writes require `cases:link_change`.
- **Fresh post-change verification.** A deployed change verifies only when the
  snapshot is for the same workspace and host, latest and analyzed, from a newer
  `host_revision` with the matching evidence epoch; case membership still
  matches the frozen member hash; every required collector is present,
  `complete`, authoritative, coverage-version supported, not truncated, not
  carried forward, started at or after deployment, validly timestamped, and
  within the freshness budget; and every frozen predicate
  (`package`/`container_package`, `port`, `ssh`, or `tls`) passes. Missing,
  stale, ambiguous, or legacy evidence leaves the case `verification_blocked`
  with a reason code such as `predeployment_collection`,
  `collector_not_authoritative`, `membership_changed`, or `signing_unavailable`.
  Fallback cases and unsupported rules cannot produce a verified proof.
- **Signed closure proofs.** Configure a dedicated ECDSA P-256 key with
  `server.proof_signing_key_file` (or `VULNFROG_PROOF_SIGNING_KEY_FILE` /
  `--proof-signing-key`); never reuse TLS, session, or offline-bundle keys.
  Missing signing keys block verification and never produce unsigned closures.
  A passing verification commits a canonical `vulnfrog.proof.v1` payload, an
  `ECDSA-P256-SHA256-DER` signature, the `case.verified` governance audit event,
  and its hash-chain entry atomically. Verify offline with
  `vulnfrog cases verify-proof`, which reports `signature_verified`,
  `checkpoint_matched`, and `governance_receipt_verified` independently. Proof
  envelopes are available from `GET /api/v1/cases/{id}/proofs` and MCP resource
  `vulnfrog://cases/{case_id}/proofs`; verified closure rows in POA&M and OSCAL
  exports are opt-in with `include_verified=true` and require both
  `compliance:export` and `findings:read`.
- **Maintenance windows and case lifecycle webhooks.** Workspace-scoped
  maintenance windows (scope `workspace`, `host`, or `tags`, maximum 30 days)
  suppress new webhook triggers while never suppressing resolve notifications
  or governance/proof delivery. Unified signed webhooks receive case lifecycle
  events (`case.opened`, `case.acknowledged`, `case.verified`, `case.resolved`,
  `case.reopened`) with a delivery ID per event. Durable per-webhook storm
  counters pause further triggers for a configurable pause (default 15
  minutes) when a burst reaches a configurable threshold (default 20 case opens
  in 60 seconds; the 20th opening and subsequent triggers are suppressed).
  Workspace `policy.storm` overrides `window_seconds`, `threshold`, and
  `pause_seconds` (`10..3600`, `2..1000`, `30..86400`). Pause state survives
  restarts, and storm pausing never blocks resolve events or governance/proof
  delivery.

## Risk acceptance and OpenVEX

Workspace risk acceptance records owned, time-bounded decisions to accept a
finding, CVE, or finding fingerprint without deleting the underlying evidence.
Each acceptance records target type (`finding`, `cve`, or `fingerprint`),
target value, owner, approver, justification (8 to 2048 characters), a VEX
status (`not_affected`, `affected`, or `under_investigation`; manual risk
acceptance rejects `fixed`, which is emitted on OpenVEX export from verified
remediation proofs), optional justification code and impact statement,
and a mandatory expiry. Expiry is always required and bounded (maximum 365 days,
or the workspace `max_suppression_hours` cap when lower); expired, revoked, and
orphaned acceptances stop suppressing immediately.

```bash
vulnfrog risk list
vulnfrog risk accept --target-type cve --target CVE-2024-6387 --owner security@example.com \
  --vex-status not_affected --justification-code vulnerable_code_not_present \
  --justification "OpenSSH build does not include the affected code path" \
  --expires-at 2027-01-31T00:00:00Z
vulnfrog risk revoke <acceptance-id> --reason "mitigated by upgrade"
vulnfrog risk vex export --out workspace.openvex.json
vulnfrog risk vex import --file workspace.openvex.json --owner security@example.com \
  --expires-at 2027-01-31T00:00:00Z
```

- **Non-destructive suppression union.** Active risk acceptances and existing
  fingerprint suppressions both inform the effective suppression view as a union:
  accepting risk never deletes findings, suppressions, or audit history, and
  revoking or expiring an acceptance reopens the finding on evaluation when no
  other applicable risk acceptance or suppression remains. Every
  create/revoke is atomically audited (`risk_acceptance.created`,
  `risk_acceptance.revoked`).
- **Workspace OpenVEX.** `vulnfrog risk vex export` emits a workspace OpenVEX
  v0.2.0 document from active acceptances and verified proofs (filtered to the
  caller's permissions; verified proofs supply `fixed` status).
  `vulnfrog risk vex import` validates the OpenVEX v0.2.0 document strictly
  (bounded bytes, JSON depth, statement count, product and vulnerability shape,
  status/justification consistency) and imports `not_affected` statements
  matching versioned product PURLs into owned, time-bounded acceptances with the
  supplied owner and expiry in one atomic operation; a failed import is
  fail-closed and mutates nothing.
- **Distinct from release VEX.** Workspace OpenVEX is separate from the release
  supply-chain `security/vex.json` used by `scripts/generate-vex.sh`. Release
  `security/vex.json` has 0 statements in `v0.23.0`, so no release
  `.openvex.json` asset is emitted. Workspace export/import is an operator
  workflow and never changes release artifacts.

## Application allowlisting with fapolicyd

fapolicyd application allowlisting supports NIST SP 800-53 `CM-7(5)`. The agent
collects two read-only fields on `CompliancePosture`: `fapolicyd_mode` (`absent`,
`disabled`, `permissive`, `enforcing`) and `fapolicyd_integrity` (`none`, `size`,
`sha256`), and the workspace `fapolicyd_policy` decides whether they produce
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
exchange: `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`, with the
NIST P-curves retained in FIPS 140-3 mode, and report OpenSSH
`mlkem768x25519-sha256` / `sntrup761x25519-sha512` support as PQC-ready.

```bash
vulnfrog crypto
vulnfrog crypto --host web-01
vulnfrog crypto --tag env=prod
vulnfrog crypto graph --tag env=prod
vulnfrog crypto plan --policy cnsa_2_0
vulnfrog crypto plan --policy nist_ir_8547 --tag env=prod
vulnfrog crypto plan --policy eu_dora
```

**Fleet Crypto Asset Graph.** `vulnfrog crypto graph` (REST
`GET /api/v1/crypto/graph`) returns a node/edge graph of hosts, negotiated TLS
endpoints, loaded crypto libraries, crypto packages, and trust anchors with
KEX/signature/library/protocol readiness. Readiness still uses the same strict
collector-authority and freshness rules: missing, stale, truncated, or
non-authoritative evidence stays `unknown` and is excluded from denominators
rather than upgraded to safe.

**HNDL migration planner.** `vulnfrog crypto plan --policy
cnsa_2_0|nist_ir_8547|eu_dora` turns the graph into a ranked host migration plan
with per-host urgency, exposure state, policy compliance, HNDL factors, ranked
gaps, and ordered remediation steps. Policies are CNSA 2.0 (`cnsa_2_0`), NIST IR 8547
(`nist_ir_8547`), and EU DORA (`eu_dora`). The planner prioritizes
harvest-now-decrypt-later exposure for long-lived public-facing secrets and is a
prioritization aid, not a regulatory compliance determination.

### CycloneDX 1.6 CBOM export

`vulnfrog crypto cbom` exports the computed cryptographic inventory as a
CycloneDX 1.6 JSON CBOM (`GET /api/v1/crypto/cbom` requires `compliance:export`
and `hosts:read`; MCP resource `vulnfrog://crypto/cbom` requires the same;
CLI filters with `--host` and `--tag` and writes with `--output`).
Its purpose is cryptographic inventory and CNSA 2.0 transition visibility, not
proof that every algorithm in use was observed. The mapping is documented in
[evidence/cbom.md](evidence/cbom.md):

- `bomFormat` is `CycloneDX`, `specVersion` is `1.6`, and `version` is `1`.
  `serialNumber` is either a caller-supplied valid lowercase `urn:uuid:...`
  (invalid values are rejected) or, when omitted, a deterministic UUID derived
  from the export timestamp, host filter, tool version, and sorted canonical
  JSON of components and dependencies. `metadata.timestamp` is the export
  timestamp, not a per-asset observation time.
- Each cryptographic asset is a `cryptographic-asset` component with a stable
  `bom-ref` from host identity plus asset identity, never embedding secrets,
  private keys, or credentials. `cryptoProperties` records asset type, primitive
  or parameter set where known (unrecognized names use the valid fallback
  `unknown` rather than a guess), and protocol properties (version, cipher
  suites, key-exchange group, leaf key and signature algorithms, expiry).
  Installed packages and loaded libraries are `library` components without
  `cryptoProperties`.
- Provenance is expressed through component properties, not per-asset
  observation timestamps. `vulnfrog:observation_basis` is `negotiated` for TLS
  key exchange, `observed` for parsed public certificate/signature/key evidence
  and TLS protocol assets, and `configured` for SSH key-exchange lists.
  `vulnfrog:evidence_basis` is `installed` for package inventory, `loaded` only
  when loaded-library ownership is verified against a unique matching installed
  package, and `loaded_unverified` otherwise (including deleted, incomplete,
  ambiguous, or non-allowlisted ownership). `unknown` values are omitted or
  marked accordingly, not guessed.
- Failed TLS probes are counted in coverage properties and excluded from
  certificate and protocol assets. No private key material, keystore secret, or
  full certificate chain dump is included beyond public inventory metadata; text
  fields are scrubbed and length-bounded.

PQC posture in the CBOM keeps observed negotiation distinct from configured
capability. TLS ML-KEM hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`) from live probes and parsed certificate/key algorithm
evidence are endpoint-level observations, not proof that every host process or
connection uses the algorithm. OpenSSH PQC key exchange advertised in `sshd`
configuration is `configured` host configuration evidence until a negotiated
handshake is observed. Package inventory showing a PQC-capable library version
(for example OpenSSL `>= 3.5` or Go `>= 1.24`) is capability only, not proof of
negotiation or use. Skipped, partial, unavailable, or non-authoritative
collection stays `unknown` and is excluded from readiness denominators rather
than counted as ready or unready, and a classical leaf key signed by an ML-DSA
issuer is not leaf ML-DSA readiness.

## OSCAL, POA&M and reports

- `vulnfrog compliance poam --out poam.csv` writes an auditor-ready POA&M CSV
  (ConMon remediation SLAs, control mappings, owners, and status). The `export_poam`
  MCP tool and REST export return the same data.
  - `--columns <col1,col2,...>` projects an ordered subset of the 12 approved
    POA&M column IDs: `poam_id`, `controls`, `weakness_name`, `asset_identifier`,
    `severity`, `kev`, `original_detection_date`, `scheduled_completion_date`,
    `sla_status`, `status`, `remediation_plan`, `deviation_rationale`.
  - `--include-verified` on `poam` and `oscal` includes verified closure rows and
    requires both `compliance:export` and `findings:read`.
  - The `export_poam` MCP tool supports matching `include_verified`, `tags`, and
    `columns` parameters.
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
| `/api/v1/attack-paths` | `GET` | Fleet Security Context Graph attack paths (including cloud-to-host merged paths), filtered by host, tags, and severity |
| `/api/v1/hosts/{id}/risk-graph` | `GET` | Per-host risk graph, attack paths, and ranked remediation |
| `/api/v1/cloud/snapshots` | `POST`, `GET` | Persist (`hosts:enroll`) or list (`hosts:read`) workspace cloud posture snapshots |
| `/api/v1/cloud/snapshots/{id}` | `GET`, `DELETE` | Read (`hosts:read`) or delete (`hosts:enroll`) a cloud posture snapshot |
| `/api/v1/cloud/posture` | `GET` | Workspace cloud posture summary, coverage caveats, drift, and merged attack paths (`hosts:read`) |
| `/api/v1/ebpf/baselines` | `GET` | List Hub-side deterministic eBPF workload baselines (`hosts:read`) |
| `/api/v1/ebpf/baselines/{id}` | `GET`, `DELETE` | Read (`hosts:read`) or delete (`compliance:policy`) one baseline |
| `/api/v1/ebpf/baselines/{id}/promote`, `/freeze` | `POST` | Promote a clean candidate or freeze an active baseline (`compliance:policy`) |
| `/api/v1/advisories/refresh` | `POST` | Refresh KEV/EPSS advisories and re-evaluate the fleet on demand |
| `/api/v1/audit` | `GET` | Query the governance audit trail by `action`, `actor`, `q`, `since`, and `limit` |

Corresponding MCP tools include `assess_cve`, `list_findings`, `get_host_detail`,
`get_attack_surface`, `get_attack_paths`, `explain_host_risk`, `search_inventory`,
`get_host_drift`, `get_compliance_summary`, `export_poam`, `get_crypto_posture`,
`query_security_logs`, `query_audit_log`, `get_fim_status`, `get_runtime_summary`,
and `query_runtime_events`. See [SKILL.md](../SKILL.md) for the full agent workflow.

### MCP resources and case-scoped webhook MCP tokens

The MCP server exposes resources over both legacy streamable HTTP
(`2025-03-26`) and modern (`2026-07-28`) protocol versions through
`resources/list`, `resources/templates/list`, and `resources/read`, while
preserving the built-in 48-tool MCP surface (Hub-configured plugins may add
prefixed plugin tools and resources):

| Resource | Use |
| --- | --- |
| `vulnfrog://cases/{case_id}` | Case summary projection; supports `detail`. |
| `vulnfrog://cases/{case_id}/evidence` | Case evidence projection; supports `detail`. |
| `vulnfrog://cases/{case_id}/proofs` | Signed verification proofs and offline envelopes; requires `compliance:export` and `findings:read`, supports `detail`. |
| `vulnfrog://hosts/{host_id}/risk` | Host risk explanation graph; requires `hosts:read` and `findings:read`, supports `detail`. |
| `vulnfrog://crypto/cbom` | CycloneDX 1.6 CBOM; requires `compliance:export` and `hosts:read`; does not accept `detail` or `compact`. |
| `vulnfrog://lessons` and `vulnfrog://lessons/{id}` | Read-only operational and triage lessons distilled from active risk acceptances (`ra-<id>`) and closed, verified, or accepted-risk case closures (`case-<id>`) with a recorded resolution; requires `findings:read`. |
| `vulnfrog://cloud/posture` | Latest workspace cloud posture summaries, coverage caveats, drift, and correlated cloud-to-host attack paths; requires `hosts:read`. |
| `vulnfrog://cloud/snapshots/{id}` | Full persisted cloud posture snapshot scrubbed for secrets and bounded to the MCP response cap; requires `hosts:read`. |
| `vulnfrog://plugins/*` | Hub configured signed subprocess plugin resources under `vulnfrog://plugins/<name>/...` (for example `vulnfrog://plugins/aws/posture`), allowed only when the plugin is allowlisted and the caller holds the declared RBAC permission; delegated-grant and case-scoped tokens are denied. |

Ordinary tokens need `findings:read` to read case summary and evidence resources.
`vulnfrog://lessons` surfaces up to 50 workspace-scoped lessons ordered by most
recent update, with item IDs `ra-<risk-acceptance-id>` for active risk
acceptances and `case-<case-id>` for visible closed, verified, or accepted-risk
cases that have a resolution reason or kind. Each lesson contains a redacted
`rationale`, structured kind/state/target fields, and is limited to 1024 runes per
text field; secrets and decoy/delegation token prefixes are scrubbed with the same
scrubber used for decoy telemetry. Case lessons are projected through the same
case RBAC visibility rules as case reads, so narrower principals see only
projections they are allowed to read. The list and item resources are
workspace-bound, never cross-workspace, and are denied to case-scoped webhook
tokens and delegated JIT MCP grants (those tokens are not shown the resource and
receive forbidden errors on read). Successful reads append the governance audit
action `mcp.resource.lessons.read` with `resource_type: mcp_resource`,
`resource_id: vulnfrog://lessons...`, and `outcome: success`; missing or hidden
lesson IDs return `-32602` without a success audit. Resource listing pagination
places the lessons resource in the final page boundary after the CBOM resource.
`detail` accepts `summary` or `full` (and `compact: true` remains an alias for
`summary`); contradictory combinations are rejected. Supported tools
(`get_host_detail`, `get_fleet_overview`, `get_compliance_summary`, and
`get_attack_paths`) default to `full` when `detail` is omitted, while
`resources/read` defaults to `summary` when neither `detail` nor `compact` is
supplied. `detail=full` returns complete records. See
[remediation/cases-and-verified-remediation.md](remediation/cases-and-verified-remediation.md)
for full resource, projection, and export rules.

Case-scoped webhook MCP credentials (`vfo_` prefix) are short-lived and
read-only. Default and maximum TTL is 15 minutes, they are non-refreshable (no
refresh token or refresh expiry), and they carry no scopes or independent
permissions; access is only through the bound case. A unified signed webhook
mints one when `include_mcp_token: true` is set, which requires an HTTPS
destination URL. Minting requires an active case, a live webhook with token
delegation enabled, a target resource, and a valid delegator, checked atomically.
Access is restricted to `vulnfrog://cases/{case_id}` and
`vulnfrog://cases/{case_id}/evidence`; every `tools/call` request is denied, as
are `vulnfrog://cases/{case_id}/proofs` and any resource outside the bound case.
The token cannot switch workspaces through `X-Workspace-ID` or `?workspace=`.
Closing or detaching a case, moving its host, modifying the webhook, or losing
delegation permissions invalidates the token immediately.

The token is delivered only out-of-band in the `X-Vulnfrog-MCP-Token` request
header and is never placed in the webhook body, prompt, stored delivery record,
or delivery outbox payload; outbox retries remint a fresh token. Plaintext HTTP
destinations are rejected for token-bearing webhooks, and test deliveries never
mint a token. Prompt rendering accepts only the trusted server-controlled
placeholders `{{case_id}}`, `{{resource_uri}}`, `{{severity}}`, `{{event}}`,
`{{workspace_id}}`, and `{{mcp_resource}}`; host/finding-controlled values and
legacy unsafe prompts fall back to a safe static default.
