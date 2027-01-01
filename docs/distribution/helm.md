# Helm Distribution

Vulnfrog ships an official Helm chart at `deploy/helm/vulnfrog` (chart version
`0.8.1`, application version `0.23.1`). It deploys:

- a headless, single-replica server StatefulSet with SQLite and Parquet log storage,
- a restricted Linux `node-posture` DaemonSet with eBPF runtime detection enabled
  by default, no privileged containers, and no host namespaces,
- an opt-in read-only `k8sCollector` ServiceAccount/RBAC for Kubernetes API
  posture collection (`get`/`list` only, no `secrets`, never the `default` SA),
- fail-closed NetworkPolicies for the server and agents,
- a Helm test hook for `/api/v1/ready`.

The chart is deliberately opinionated about security: it never creates Secrets,
never exposes the server publicly, rejects shared enrollment secrets, and fails
closed when a node token file is missing.

## Prerequisites

- Kubernetes 1.25+ with Helm 3.10+.
- A CNI that enforces NetworkPolicy. Verify before relying on the default policies.
- A `ReadWriteOnce` StorageClass suitable for SQLite (local/block-backed filesystem
  with correct POSIX locking and `fsync`). Do not use NFS/SMB/EFS/CephFS or any
  `ReadWriteMany` filesystem.
- Linux worker nodes for the agent. The default eBPF sensor needs kernel BTF,
  tracefs, and permission to add `CAP_BPF` and `CAP_PERFMON`. Use
  `--set agent.ebpf.enabled=false` if the host paths or capabilities are unavailable.
- Out-of-band secrets for the server session secret, optional admin bootstrap, and
  the server TLS certificate/key.
- A unique per-node token file on every node before the agent DaemonSet starts.

## Backend prerequisites

### Single-writer SQLite storage

The server stores SQLite at `/data/vulnfrog.db` and Parquet logs under
`/data/logs` on the StatefulSet's `data` volume. SQLite allows a single writer, so:

- `server.replicas` is fixed at `1` by the values schema. Do not scale, do not add an
  HPA, and do not run a second server against the same database.
- `server.persistence.accessMode` only accepts `ReadWriteOnce`; `ReadWriteMany` is
  rejected by the schema.
- Use local SSD, a well-behaved block CSI driver, ext4, or xfs. NFS, SMB, EFS,
  CephFS, and similar network filesystems can corrupt SQLite under locking,
  failover, or `fsync` semantics and are unsupported.
- Back up the entire `/data` directory (database, WAL/SHM files, and Parquet logs)
  with a crash-consistent method. Prefer stopping the pod or using volume snapshots.
- With `server.persistence.enabled=false` the chart mounts an `emptyDir` at `/data`;
  use this only for tests and CI. Data is lost on pod replacement.

### NetworkPolicy CNI requirements

`networkPolicy.enabled` defaults to `true`. NetworkPolicy is enforced by the CNI,
not by Kubernetes API objects, so:

- Calico, Cilium, Antrea, and similar policy-capable CNIs enforce the policies.
- Vanilla Flannel without a policy engine silently ignores NetworkPolicy resources.
  Confirm enforcement before relying on these rules as a security boundary.
- `hostNetwork` pods and some node-local traffic bypass pod policies.
- Agent pods deny all ingress and allow egress only to server pods on the
  server container port `8080` (TCP) and DNS in `networkPolicy.dnsNamespace` on
  port 53 over UDP and TCP.
- Server pods allow ingress only from agent pods and the chart's readiness-test
  pods on container port `8080`, plus `networkPolicy.extraServerIngress`. Server
  egress is `[]` (deny all) unless `networkPolicy.extraServerEgress` is supplied.
- NetworkPolicy ports always target the server container port `8080`, even when
  `server.service.port` is set to another port such as `443`.
- The Helm test hook creates its own `readiness-test` Pod and a matching test
  NetworkPolicy that permits only DNS egress and TCP egress to server pods on
  port `8080`. The test pod does not carry server Service labels and does not
  need an `extraServerIngress` allowance.
- Operators and ingress controllers are **not** agent pods. Add ingress rules to
  `networkPolicy.extraServerIngress` for your ingress namespace and operator
  networks. If TLS terminates at an ingress controller, forward to the server
  Service on its port and consider `server.baseURL`.
- Add `networkPolicy.extraServerEgress` if the server needs DNS, OIDC, or S3
  egress. The empty default matches an air-gapped deployment.
- If cluster DNS runs outside `kube-system` or on another port, set
  `networkPolicy.dnsNamespace` and `networkPolicy.dnsPort`. The DNS namespace selector
  uses the standard `kubernetes.io/metadata.name` label.
- If `agent.serverURL` points outside the cluster, the default agent policy does not
  permit that egress. Keep the default in-cluster Service URL or adjust policies
  deliberately.

### Ingress and TLS

The server Service type is fixed to `ClusterIP`. The chart does not create an
Ingress, LoadBalancer, NodePort, or public endpoint. Expose the server through an
ingress controller or reverse proxy you operate, and allow that proxy in
`networkPolicy.extraServerIngress`.

`server.tls.mode` accepts only:

- `manual` (default): mount `server.tls.existingSecret` (`tls.crt`, `tls.key`) at
  `/etc/vulnfrog/tls`, serve HTTPS directly from the server, configure `HTTPS`
  probes, and require `server.tls.existingSecret` in the schema.
- `off`: serve plain HTTP inside the cluster, configure `HTTP` probes, and expect TLS
  termination at a trusted in-cluster proxy. Do not expose plain HTTP outside the
  cluster. `cookie_secure` is still true when `server.baseURL` is `https://`.

ACME is intentionally not supported by the chart. Use a manually managed certificate
Secret or terminate TLS at the ingress proxy and use `mode=off`.

## Create server secrets

The chart does not render `Secret` resources. Create them before installing:

```bash
kubectl create namespace vulnfrog

kubectl -n vulnfrog create secret generic vulnfrog-server \
  --from-literal=session-secret="$(openssl rand -hex 32)" \
  --from-literal=admin-email="admin@example.com" \
  --from-literal=admin-password='replace-with-a-strong-password'

kubectl -n vulnfrog create secret tls vulnfrog-tls \
  --cert=server.crt --key=server.key
```

The server consumes:

- `VULNFROG_SESSION_SECRET` from the session-secret key: required (`optional:
  false`); the server refuses to start in production without it.
- `VULNFROG_ADMIN_EMAIL` and `VULNFROG_ADMIN_PASSWORD` from the optional keys: used
  only for initial bootstrap; they are optional in the Secret and remain unset if the
  keys are absent.

If your Secret uses different key names, set `server.secretKeys.sessionSecret`,
`server.secretKeys.adminEmail`, and `server.secretKeys.adminPassword`. `session-secret`
should be at least 32 random bytes encoded in hex or base64. Rotating it invalidates
all existing sessions; update the Secret and restart the server pod.

For a cluster-local CA or private PKI, optionally create a ConfigMap containing the
CA certificate and reference it via `agent.tls.caConfigMap` and `agent.tls.caKey`.
The chart mounts that key read-only at `/etc/ssl/certs/vulnfrog-ca.crt` and sets
`SSL_CERT_FILE` for the agent.

## Log store backends

The chart renders `server.logStore.driver` into `server.yaml` and supports two
backends:

- `parquet` (default): local compressed Parquet partitions under
  `server.logStore.dir` (`/data/logs` on the `data` PVC), with no external service.
  Tune compaction with `server.logStore.parquet.compactMinFiles`,
  `autoCompactMinFiles`, and `compactBatchMiB`. `server.logStore.dir` must remain
  empty or under `/data` without `..` traversal (`/tmp/logs` is rejected).
- `s3_parquet`: local Parquet cache plus upload outbox under `server.logStore.dir`,
  uploading partitions to S3 or any S3-compatible bucket. Requires
  `server.logStore.s3.bucket` and `server.logStore.s3.existingSecret`. Tune
  `s3.endpoint`, `s3.region`, `s3.prefix`, `timeout`, `reconcileInterval`,
  `uploadConcurrency`, `uploadsPerPass`, and `passBudget`. Remote object expiry
  requires a bucket lifecycle rule; `server.logRetentionDays` prunes only the local
  cache and protects partitions with pending uploads. `server.logStore.dir` must
  remain empty or under `/data` without `..` traversal.

The ConfigMap never contains log store credentials. For `s3_parquet` the chart
injects `VULNFROG_S3_ACCESS_KEY` and `VULNFROG_S3_SECRET_KEY` with `secretKeyRef`
and `optional: false`. Create that Secret out of band, for example:

```bash
kubectl -n vulnfrog create secret generic vulnfrog-s3 \
  --from-literal=s3-access-key='<access-key>' \
  --from-literal=s3-secret-key='<secret-key>'
```

```yaml
server:
  logStore:
    driver: s3_parquet
    s3:
      endpoint: https://s3.example.com
      region: us-east-1
      bucket: acme-vulnfrog-logs
      prefix: vulnfrog/logs
      existingSecret: vulnfrog-s3
      secretKeys:
        accessKey: s3-access-key
        secretKey: s3-secret-key
networkPolicy:
  extraServerEgress:
    - to:
        - ipBlock:
            cidr: 203.0.113.10/32
      ports:
        - protocol: TCP
          port: 443
```

`networkPolicy.extraServerEgress` is required for external S3 endpoints because
the default server egress list is empty (deny all). Add a DNS egress rule too when
`s3.endpoint` uses a hostname. The schema rejects plaintext credential keys
directly under `s3`, rejects `s3_parquet` without `bucket` and `existingSecret`,
and rejects URLs containing `@`, `?`, or `#`.

## Install the chart

Minimal values for the restricted node-posture profile:

```yaml
# my-values.yaml
server:
  existingSecret: vulnfrog-server
  tls:
    mode: manual
    existingSecret: vulnfrog-tls
  persistence:
    storageClassName: local-ssd
    size: 10Gi
  baseURL: https://vulnfrog.example.internal

agent:
  credentials:
    nodeTokenPath: /var/lib/vulnfrog/agent.token
  tls:
    caConfigMap: vulnfrog-ca
    caKey: ca.crt

networkPolicy:
  extraServerIngress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
      ports:
        - protocol: TCP
          port: 8080
```

Then:

```bash
helm install vulnfrog deploy/helm/vulnfrog \
  --namespace vulnfrog \
  --values my-values.yaml
```

For CI, `deploy/helm/vulnfrog/ci/posture-values.yaml` explicitly disables eBPF
and `deploy/helm/vulnfrog/ci/ebpf-values.yaml` tests eBPF with `Localhost` seccomp.
Both files use placeholder Secret names. To test the chart's `RuntimeDefault`
profile, supply just the two required Secret names as shown in
[Local validation and CI](#local-validation-and-ci).

### Values schema guardrails

`values.schema.json` is a draft-07 schema enforced by Helm. It rejects:

- `server.replicas` anything other than `1`,
- `server.enabled: true` without `server.existingSecret`,
- `server.tls.mode` other than `manual` or `off`,
- enabled manual TLS without `server.tls.existingSecret`,
- any `server.service.type` other than `ClusterIP`,
- `agent.mode` other than `node-posture`,
- `agent.enabled: true` with an invalid `agent.credentials.nodeTokenPath`:
  it must be a single file directly under an approved credential directory
  (`/var/lib/vulnfrog/`, `/var/lib/vulnfrog-agent/`, `/etc/vulnfrog/`, or
  `/run/vulnfrog/`), for example `/var/lib/vulnfrog/agent.token`; `/`,
  root-level files, relative paths, trailing slashes, `..` traversal, and
  arbitrary host files such as `/etc/shadow` or `/root/.ssh/id_rsa` are rejected,
- unknown fields under `agent.credentials` or `agent.hostMounts`,
- `agent.hostMounts.*` values outside the allowed host paths:
  `osReleasePath` in `""`, `/etc/os-release`, `/usr/lib/os-release`;
  `dpkgStatusPath` in `""`, `/var/lib/dpkg/status`; `apkInstalledPath` in `""`,
  `/lib/apk/db/installed`,
- `agent.nodeSelector` without `kubernetes.io/os: linux` (Windows and other
  non-Linux selectors are rejected),
- `agent.enabled: true` with an empty `agent.serverURL` unless `server.enabled: true`
  and `server.tls.mode: manual` (the chart never derives an `http://` URL or points
  at a disabled local Service),
- a non-empty `agent.serverURL` that is not a canonical credential-free `https://`
  URL (no `@`, `?`, `#`, whitespace, `..`, or port outside `1..65535`),
- `agent.logs.enabled: true` (logs are disabled in node-posture mode),
- a non-empty `server.baseURL` that is not a canonical credential-free origin
  (`http(s)://host[:port]`, no credentials, path, query, fragment, or `..`), and
  `http://` `server.baseURL` while `server.tls.mode` is `manual`,
- `agent.ebpf.seccompProfile.type` of `Unconfined` (only `Localhost` and
  `RuntimeDefault` are accepted),
- `Localhost` seccomp with an empty `localhostProfile`,
- unknown fields under `server.logStore.*`, including plaintext credential keys such
  as `s3.accessKey` or `s3.secretKey`,
- `server.logStore.dir` outside `/data` or containing `..` traversal (for example
  `/tmp/logs` is rejected); empty uses the default `/data/logs`,
- `server.logStore.driver: s3_parquet` without `s3.bucket` and
  `s3.existingSecret` when `server.enabled` is true,
- `server.logStore.s3.timeout` outside `5s..120s`,
  `server.logStore.s3.reconcileInterval` outside `5s..300s`, and
  `server.logStore.s3.passBudget` outside `1s..60s`.

Because the defaults contain empty secret names, `helm install` with defaults alone
fails schema validation on purpose. Supply real secret names.

## Per-node credential provisioning

The agent design forbids a shared enrollment token or Secret mounted into every
agent. The supported credential lifecycle is a single-use enrollment token
exchanged for a persistent per-node agent token (`agent.token`). Each node must
carry its own pre-provisioned persistent token file on the host:

1. Create a short-lived single-use enrollment token on the server (for example
   with `vulnfrog enroll create`) for the specific node.
2. Exchange it for a persistent per-node agent token by enrolling on the node
   (for example with `vulnfrog-agent enroll` writing the returned token with
   `--state-file`). Do not mount the single-use enrollment token or any shared
   enrollment secret into Kubernetes.
3. Install the resulting persistent agent token file at the default path
   `/var/lib/vulnfrog/agent.token`, or the path configured with
   `agent.credentials.nodeTokenPath` (must be a single file directly under
   `/var/lib/vulnfrog/`, `/var/lib/vulnfrog-agent/`, `/etc/vulnfrog/`, or
   `/run/vulnfrog/`).
4. Make the file readable by UID `65532` because the agent runs as non-root
   UID/GID `65532`. Stage the token in a temporary file created with `mktemp`
   inside the same directory, then set ownership and mode and `mv` it into place
   atomically so the final path is never temporarily world-readable:

   ```bash
   sudo install -d -m 0755 /var/lib/vulnfrog
   tmp="$(sudo mktemp /var/lib/vulnfrog/agent.token.XXXXXX)"
   printf '%s' "$NODE_TOKEN" | sudo sh -c 'umask 077; cat > "$1"' _ "$tmp"
   sudo chown 65532:65532 "$tmp"
   sudo chmod 0400 "$tmp"
   sudo mv -f "$tmp" /var/lib/vulnfrog/agent.token
   ```

   If your configuration management runs as another user, `0640` with a group
   containing GID `65532` also works. Never make the token world-readable.
5. Do this on every node before (or while) the DaemonSet schedules there. The chart
   mounts the host file with `hostPath.type: File`, which makes the kubelet fail
   closed if the file is missing. The pod remains unable to start instead of
   falling back to a shared credential.

The agent receives the token path through
`--state-file=/var/lib/vulnfrog-agent/agent.token` and sees the file read-only. It
must not use `--enroll` or a mounted Secret. The chart sets `automountServiceAccountToken:
false` and mounts no Secret volumes in the agent pod.

Consider node bootstrap configuration management (cloud-init, Ansible, GitOps node
agent) to deliver tokens securely. Do not store tokens in ConfigMaps, Helm values,
container images, or Git. The agent ConfigMap intentionally contains no
`enrollment_token` or `agent_token` fields.

### Credential rotation and replacement

The server supports bounded overlapping dual-token rotation for a host, so a node's
persistent `agent.token` can be replaced without deleting the host record or losing
its identity or history. Rotate one node at a time:

1. Optionally inspect the host's current credential status and generation:

   ```bash
   vulnfrog hosts token-status <host-id>
   ```

2. Issue a bounded overlapping replacement credential on the server (default 15m
   grace, configurable from 60s to 3600s) and write it to a private `0600` file:

   ```bash
   vulnfrog hosts rotate-token <host-id> --grace 15m --token-out ./new-agent.token
   ```

3. Stage the replacement token onto the target node into a temporary file inside
   `/var/lib/vulnfrog` with `umask 077`, ownership `65532:65532`, and mode `0400`,
   then atomically rename it over `agent.credentials.nodeTokenPath` (`mv` within
   the same filesystem).
4. Recreate only that node's agent pod (include your Helm release label so only
   the target release is affected):

   ```bash
   kubectl -n vulnfrog delete pod \
     -l app.kubernetes.io/name=vulnfrog,app.kubernetes.io/component=agent,app.kubernetes.io/instance=<release> \
     --field-selector spec.nodeName=<node-name>
   ```

   Because the chart mounts the token file as a read-only `hostPath` with
   `type: File`, the pod must be recreated for the atomic replacement (new inode)
   to take effect.

5. Confirm both previous-credential retirement and active reporting with the new
   credential:

   ```bash
   vulnfrog hosts token-status <host-id>
   vulnfrog host <host-id>
   vulnfrog audit --action host.token.confirm --actor <host-id> --limit 5 --json
   ```

   Verify `overlap_active` is `false` AND either a fresh committed heartbeat or
   snapshot appears for the host or a `host.token.confirm` audit event is recorded
   for the new generation. Checking `overlap_active: false` alone is not enough,
   because it also becomes `false` if the grace window expires without cutover.

Overlapping rotation guarantees server-side authentication continuity during
rollout, while pod recreation still causes a brief collection pause on that node.

If a rotate-token response is lost before saving the token and the overlap window
is still active, recover without extending the original grace deadline:

```bash
vulnfrog hosts rotate-token <host-id> --replace-pending --token-out ./replacement.token
```

For suspected credential exposure, use immediate rotation (`--immediate`). For
suspected host compromise, revoke all credentials with
`vulnfrog hosts revoke-token <host-id> --all --yes` (which retains host evidence),
remediate the node, and reprovision with a fresh single-use enrollment token.

Periodically rotate credentials and audit for duplicate tokens across nodes; the
chart cannot detect token reuse if an operator copies one file to multiple hosts.

### Node replacement

When replacing a node (hardware failure, re-image, or scaling the node pool):

1. Cordon and drain the old node if it is still reachable.
2. Revoke all of the old node's credentials with
   `vulnfrog hosts revoke-token <host-id> --all --yes` and remove the old host
   token file when the host is decommissioned.
3. Provision a **new unique token** on the replacement node before uncordoning it or
   scheduling the agent DaemonSet there.
4. Join the replacement node and verify the new `spec.nodeName` appears as a distinct
   host with a fresh heartbeat.
5. Delete the old node object and review findings/records linked to the old host.

Never copy the retired node's token to its replacement: host identity and audit
history should not be reused, and revocation of the old token must not strand the
replacement.

### Decommissioning

1. Cordon and drain the node.
2. Remove `/var/lib/vulnfrog/agent.token` (or the configured node token path) from
   the host.
3. Revoke all of the node's credentials with
   `vulnfrog hosts revoke-token <host-id> --all --yes`.
4. Delete the node object and the stale host record once the agent has stopped
   heartbeating.
5. Confirm the host disappears from fleet views and that no old token remains valid.

If the host is re-imaged and returned to service, treat it as a new node with a new
token. Never restore a backed-up token from a decommissioned host.

## Restricted node-posture profile

`agent.mode` is fixed to `node-posture`. The following restrictions apply
whether eBPF is enabled or disabled.

- The pod sets `automountServiceAccountToken`, `hostPID`, `hostNetwork`, and
  `hostIPC` to `false`.
- The agent runs as non-root UID/GID `65532` with `runAsNonRoot: true`,
  `allowPrivilegeEscalation: false`, `privileged: false`, and
  `readOnlyRootFilesystem: true`.
- It drops all capabilities (`capabilities.drop: ["ALL"]`), adding back only
  `BPF` and `PERFMON` when eBPF is enabled.
- It reads host OS and package metadata through read-only `hostPath` files.
  - `/etc/os-release` → `/host/etc/os-release` (`type: File`) by default
  - Optionally `/var/lib/dpkg/status` → `/host/var/lib/dpkg/status` (`type: File`)
  - Optionally `/lib/apk/db/installed` → `/host/lib/apk/db/installed` (`type: File`)
- It mounts the per-node token read-only at `/var/lib/vulnfrog-agent/agent.token`,
  a bounded `64Mi` `emptyDir` at `/tmp`, and the read-only ConfigMap at
  `/etc/vulnfrog/agent.yaml`.

It never mounts `/`, `/proc`, `/var/run/docker.sock`, `/run/containerd`, `/run/crio`,
or `/var/run/podman`. The agent config sets `logs_enabled: false`,
`retain_process_args: false`, `docker_socket: ""`, `tls_paths: []`, and
`tls_endpoints: []`.

### Limitations of restricted node-posture

With these mounts the agent can read host OS release metadata and, when enabled,
dpkg/apk package databases. It cannot see:

- the host process table or command lines from `/proc`,
- an inventory of host listening sockets or network connections,
- firewall, SSH, or other host configuration files outside the explicit mounts,
- container runtime state or images (no Docker/containerd/CRI-O/Podman socket),
- arbitrary file integrity paths, canary files, or host logs.

An active eBPF sensor can still report process and network events. The chart
does not expose arbitrary host mounts. Keep host namespaces, privileged mode,
and runtime socket mounts disabled.

## eBPF runtime detection and posture-only mode

The chart sets `agent.ebpf.enabled: true` and uses `RuntimeDefault` seccomp.
The DaemonSet passes `--enable-ebpf`, adds only `CAP_BPF` and `CAP_PERFMON`,
and mounts `/sys/kernel/btf/vmlinux` (`File`) and `/sys/kernel/tracing`
(`Directory`) read-only. It needs no local seccomp file. Log shipping stays
disabled in both modes.

### Host prerequisites for eBPF

Use Linux 5.11+ with kernel BTF and tracefs for the default capability set.
Test on a canary node pool using `agent.nodeSelector` or `agent.tolerations`
and check the agent logs before widening the rollout.

- **Agent starts but the sensor cannot run.** If BTF is unusable, capabilities
  are unavailable, or the runtime blocks `bpf(2)`, the agent logs the reason,
  reports the inactive sensor, and continues collecting posture data.
- **Pod cannot start.** Kubernetes can block startup if either `hostPath` is
  missing or admission policy rejects the capabilities. In that case, opt out
  before deploying to those nodes.

### Opt out of eBPF

For posture-only collection, add `--set agent.ebpf.enabled=false` on install or
upgrade. This sets `ebpf_enabled: false` in the agent config, omits `--enable-ebpf`,
and removes both kernel mounts and the two added capabilities.

```bash
helm upgrade --install vulnfrog deploy/helm/vulnfrog \
  --namespace vulnfrog \
  -f my-values.yaml \
  --set agent.ebpf.enabled=false
```

### Optional Localhost seccomp profile

To use a hardened `Localhost` profile, install the JSON file on every target node
under the kubelet seccomp root, normally at
`/var/lib/kubelet/seccomp/profiles/vulnfrog-ebpf.json`. A missing profile
prevents container startup. The schema rejects `Unconfined`.

The `values-ebpf.yaml` override keeps eBPF enabled and selects `Localhost` with
`agent.ebpf.seccompProfile.localhostProfile: profiles/vulnfrog-ebpf.json`.

```bash
helm upgrade --install vulnfrog deploy/helm/vulnfrog \
  --namespace vulnfrog \
  -f my-values.yaml \
  -f deploy/helm/vulnfrog/values-ebpf.yaml
```

## Opt-in Kubernetes collector RBAC and pod enrichment

**`k8sCollector` (default disabled).** When `k8sCollector.enabled: true`, the
chart provisions an opt-in least-privilege read-only ServiceAccount and
ClusterRole for Kubernetes posture collection:

```yaml
k8sCollector:
  enabled: true
  serviceAccount:
    create: true
    name: ""        # generated non-default name; "default" is rejected
  rbac:
    create: true
```

The ClusterRole grants only `get` and `list` on pods, namespaces, nodes,
services, service accounts, daemonsets, and RBAC objects (`roles`,
`rolebindings`, `clusterroles`, `clusterrolebindings`). It never grants `secrets`
access, never uses wildcards or write verbs, and the ServiceAccount name must not
be `default` (and must be a DNS-1123 subdomain when referencing an existing
ServiceAccount with `create: false`). No workload automatically receives this
token; the collector is intended for out-of-cluster or explicitly wired read-only
collection.

**`agent.podEnrichment.enabled` (default false).** When enabled, the agent
DaemonSet injects only the Kubernetes Downward API environment variables
`VULNFROG_POD_NAME` (from `metadata.name`) and `VULNFROG_POD_NAMESPACE` (from
`metadata.namespace`). It does not mount extra host paths, does not widen
capabilities or privileges, and does not enable ServiceAccount token
automounting.

The chart keeps `agent.mode: node-posture`, which passes `--node-posture`. In
`node-posture` mode the agent disables runtime pod enrichment and extended eBPF
probes (`sys_enter_bind` collection and extended `openat` container-escape
prefixes are forced off), in addition to disabling logs, FIM, TLS probes, and
host process/network inspection. These restrictions apply even when the
default eBPF sensor is active.

## Values overview

| Key | Default | Notes |
| --- | --- | --- |
| `server.enabled` | `true` | Deploy server resources. |
| `server.replicas` | `1` | Schema locks this to `1`. |
| `server.image.repository` / `tag` / `digest` / `pullPolicy` | GHCR `0.23.1` | Non-empty digest renders `repo@digest`; otherwise `repo:tag`. |
| `server.existingSecret` | `""` | Required. Holds session secret and optional admin bootstrap keys. |
| `server.secretKeys.*` | session/admin keys | Maps Secret keys to env vars. |
| `server.baseURL` | internal Service URL | Public base URL used by the server. When set, must be a canonical credential-free origin `http(s)://host[:port]` (no path/query/fragment/credentials); `https://` is required with `tls.mode: manual`. |
| `server.tls.mode` | `manual` | `manual` or `off`. |
| `server.tls.existingSecret` | `""` | Required for `manual`; expects `tls.crt`/`tls.key`. |
| `server.persistence.*` | enabled, `10Gi`, `ReadWriteOnce` | SQLite + Parquet volume. |
| `server.service.type` / `port` | `ClusterIP` / `8080` | No public exposure. NetworkPolicies always target container port `8080`. |
| `server.airgapMode` | `true` | Disables outbound advisory refresh. |
| `server.logRetentionDays` | `30` | Active log store and SQLite history retention in days (`>= 0`; `0` keeps forever). |
| `server.logStore.driver` | `parquet` | `parquet` or `s3_parquet`. |
| `server.logStore.dir` | `/data/logs` | Local Parquet directory or `s3_parquet` cache/outbox under `/data`. Must be empty or under `/data` without `..` traversal; `/tmp/logs` is rejected. |
| `server.logStore.parquet.compactMinFiles` / `autoCompactMinFiles` / `compactBatchMiB` | `16` / `32` / `16` | Compaction thresholds (`4..4096`, `4..4096`) and batch MiB cap (`1..128`). |
| `server.logStore.s3.endpoint` | `""` | Optional credential-free `http(s)://` endpoint for S3/R2/MinIO. |
| `server.logStore.s3.region` / `bucket` / `prefix` | `us-east-1` / `""` / `""` | Bucket and optional key prefix; `bucket` is required for `s3_parquet`. |
| `server.logStore.s3.existingSecret` | `""` | Required for `s3_parquet`; supplies `VULNFROG_S3_ACCESS_KEY` and `VULNFROG_S3_SECRET_KEY` via `secretKeyRef`. |
| `server.logStore.s3.secretKeys.*` | `s3-access-key` / `s3-secret-key` | Override Secret key names. |
| `server.logStore.s3.timeout` / `reconcileInterval` / `passBudget` | `60s` / `30s` / `5s` | S3 request timeout (`5s..120s`), reconcile cadence (`5s..300s`), and pass time budget (`1s..60s`). |
| `server.logStore.s3.uploadConcurrency` / `uploadsPerPass` | `4` / `32` | Concurrent uploads (`1..16`) and uploads per pass (`1..256`). |
| `agent.enabled` | `true` | Deploy agent DaemonSet. |
| `agent.image.*` | GHCR agent `0.23.1` | Supports digest pinning. |
| `agent.mode` | `node-posture` | Only allowed value. |
| `agent.serverURL` | internal HTTPS Service URL | Optional override; derived URL requires `server.enabled: true` and `server.tls.mode: manual`. When non-empty must be canonical credential-free `https://` (no `@`, `?`, `#`, whitespace, `..`, or port outside `1..65535`). |
| `agent.credentials.nodeTokenPath` | `/var/lib/vulnfrog/agent.token` | Single file directly under `/var/lib/vulnfrog/`, `/var/lib/vulnfrog-agent/`, `/etc/vulnfrog/`, or `/run/vulnfrog/`; mounted `type: File` read-only. |
| `agent.interval` / `inventoryInterval` | `5m` / `60m` | Collection cadence. |
| `agent.logs.enabled` | `false` | Must remain `false`. |
| `agent.ebpf.enabled` | `true` | Set to `false` for posture only, with no added capabilities or kernel mounts. |
| `agent.ebpf.seccompProfile.type` | `RuntimeDefault` | `Localhost` requires a preinstalled profile. The schema rejects `Unconfined`. |
| `agent.ebpf.seccompProfile.localhostProfile` | `profiles/vulnfrog-ebpf.json` | Relative to the kubelet seccomp root. Used only with `Localhost`. |
| `agent.hostMounts.*` | os-release on; package DBs off | `osReleasePath`: `""`, `/etc/os-release`, `/usr/lib/os-release`; `dpkgStatusPath`: `""`, `/var/lib/dpkg/status`; `apkInstalledPath`: `""`, `/lib/apk/db/installed`. |
| `agent.nodeSelector` | `kubernetes.io/os: linux` | Must keep `kubernetes.io/os: linux`; non-Linux selectors are rejected. |
| `agent.tls.caConfigMap` / `caKey` | `""` / `ca.crt` | Optional CA bundle; sets `SSL_CERT_FILE`. |
| `agent.podEnrichment.enabled` | `false` | Injects Downward API `VULNFROG_POD_NAME` and `VULNFROG_POD_NAMESPACE` env vars only; no extra mounts or privileges. `node-posture` still disables runtime pod enrichment and extended eBPF probes. |
| `k8sCollector.enabled` | `false` | Opt-in read-only Kubernetes collector ServiceAccount/RBAC (`get`/`list` only, no `secrets`, never `default` SA). |
| `k8sCollector.serviceAccount.create` / `name` | `true` / `""` | Generated name; `default` and whitespace names are rejected. |
| `k8sCollector.rbac.create` | `true` | Read-only ClusterRole and ClusterRoleBinding when the collector is enabled. |
| `networkPolicy.enabled` | `true` | Fail-closed agent/server policies. |
| `networkPolicy.dnsNamespace` / `dnsPort` | `kube-system` / `53` | Agent DNS egress. |
| `networkPolicy.extraServerIngress` / `extraServerEgress` | `[]` | Operator ingress and server egress allowances. |

## Operations and verification

### Helm test

```bash
helm test vulnfrog -n vulnfrog
```

The test pod uses `curlimages/curl:8.12.1` and a fully restricted security context
(`automountServiceAccountToken: false`, non-root `65532`, read-only root filesystem,
no privilege escalation, unprivileged, all capabilities dropped, `RuntimeDefault`
seccomp). It calls `/api/v1/ready` on the internal Service URL. It carries distinct
`app.kubernetes.io/component: readiness-test` labels, so it does not match the
server Service selector or inherit server pod policies. When NetworkPolicy is
enabled, the chart renders a dedicated test NetworkPolicy that allows the test pod
only DNS egress and TCP egress to server pods on container port `8080`, while the
server policy allows ingress from readiness-test pods on port `8080`.

### Local validation and CI

`ci/verify_manifests.py` validates both the chart directory and rendered manifests:

```bash
python3 deploy/helm/vulnfrog/ci/verify_manifests.py \
  --check-chart-dir deploy/helm/vulnfrog

python3 deploy/helm/vulnfrog/ci/verify_manifests.py --self-test

# Chart defaults with only the required Secret names supplied
helm template vulnfrog deploy/helm/vulnfrog -n vulnfrog \
  --set server.existingSecret=vulnfrog-server \
  --set server.tls.existingSecret=vulnfrog-tls \
  | python3 deploy/helm/vulnfrog/ci/verify_manifests.py --mode ebpf

# The verifier calls the posture-only configuration "default".
helm template vulnfrog deploy/helm/vulnfrog -n vulnfrog \
  -f deploy/helm/vulnfrog/ci/posture-values.yaml \
  | python3 deploy/helm/vulnfrog/ci/verify_manifests.py --mode default

helm template vulnfrog deploy/helm/vulnfrog -n vulnfrog \
  -f deploy/helm/vulnfrog/ci/ebpf-values.yaml \
  | python3 deploy/helm/vulnfrog/ci/verify_manifests.py --mode ebpf
```

`--check-chart-dir` checks required files, Chart metadata, valid values parsing, and
schema rejection semantics. `--self-test` validates a synthetic valid manifest set
and asserts that injected regressions are rejected. `--mode default|ebpf` reads
rendered multi-document YAML from stdin or `--file` and asserts:

- zero privileged pods and no privilege escalation;
- no daemon socket references or mounts (`docker`, `containerd`, `crio`, `podman`);
- no shared enrollment Secret, enrollment args, or enrollment env in the agent pod
  or agent ConfigMap;
- only permitted agent volume types (`configMap`, `hostPath`, bounded `emptyDir`);
- per-node token mount is a read-only `hostPath` with `type: File`;
- every pod/container has `automountServiceAccountToken: false`, `hostPID/
  hostNetwork/hostIPC: false`, non-root UID `65532`, read-only root filesystem,
  capabilities dropped `ALL`, exact permitted capability additions (`[]` for
  posture only, `["BPF", "PERFMON"]` for the eBPF agent), and non-`Unconfined` seccomp;
- the server StatefulSet has `replicas: 1`, image entrypoint-compatible args
  (`--config /etc/vulnfrog/server.yaml` only), valid ConfigMap, probes, TLS Secret
  volume and mount, persistent `data` volumeClaimTemplate, config checksum
  annotations, no hostPath volumes, and ClusterIP-only Services;
- NetworkPolicies select the matching pod labels, deny agent ingress and server
  egress by default, allow only server container port `8080` and DNS port 53 from
  agents, and include the `readiness-test` pod's restricted policy;
- the readiness test pod uses distinct labels and does not match server selectors;
- the eBPF profile adds only `BPF` and `PERFMON`, mounts BTF and tracefs read-only,
  and never requests `SYS_ADMIN`.

The Python wrapper runs the Go verifier in `deploy/helm/vulnfrog/ci`.
Use `--mode ebpf` for both `RuntimeDefault` and `Localhost` when the sensor
is enabled. Use `--mode default` for the posture-only override.

### Upgrades, backups, and uninstall

- Back up the server PVC before upgrades and take a volume snapshot if your storage
  class supports it.
- `helm upgrade` rolls the StatefulSet (one pod at a time) and the DaemonSet
  (respecting node selectors/tolerations). Agent token files and server Secrets are
  untouched.
- On uninstall, Kubernetes keeps the StatefulSet PVC by default; confirm backups
  before deleting it manually.
- Uninstall does not remove host token files or server-side host enrollments. Revoke
  tokens and decommission hosts separately.
