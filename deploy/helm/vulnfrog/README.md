# Vulnfrog Helm Chart

Helm chart for the Vulnfrog server and the restricted node-posture agent.

- Chart version: `0.8.0`
- Application version: `0.23.0`
- Server: single-replica StatefulSet with persistent SQLite and Parquet log storage
- Agent: Linux DaemonSet with per-node host credentials, no host namespaces, no
  privileged containers, no shared enrollment secret, and eBPF enabled by default

See [docs/distribution/helm.md](../../../docs/distribution/helm.md) for the fuller
operational guide. This README is the chart-local reference.

## Layout

```text
deploy/helm/vulnfrog/
├── Chart.yaml
├── values.yaml
├── values.schema.json
├── values-ebpf.yaml
├── README.md
├── templates/
│   ├── _helpers.tpl
│   ├── server-statefulset.yaml
│   ├── server-service.yaml
│   ├── server-headless-service.yaml
│   ├── server-configmap.yaml
│   ├── agent-daemonset.yaml
│   ├── agent-configmap.yaml
│   ├── k8s-collector-rbac.yaml
│   ├── networkpolicy-server.yaml
│   ├── networkpolicy-agent.yaml
│   ├── NOTES.txt
│   └── tests/readiness.yaml
└── ci/
    ├── posture-values.yaml
    ├── ebpf-values.yaml
    └── verify_manifests.py
```

## Prerequisites

- Kubernetes 1.25+ and Helm 3.10+.
- A CNI that enforces `NetworkPolicy` (Calico, Cilium, Antrea, and similar). The
  default policies are fail-closed; verify your CNI before relying on them.
- A storage class for the server PVC that provides reliable POSIX file locking and
  `fsync` on a single node (for example local SSD or a block-backed CSI volume).
  **Do not use NFS, SMB, EFS, CephFS, or any `ReadWriteMany` filesystem for SQLite.**
- Linux nodes for the agent. The default eBPF profile mounts kernel BTF
  (`/sys/kernel/btf/vmlinux`) and tracefs (`/sys/kernel/tracing`) read-only.
  Use `--set agent.ebpf.enabled=false` if these paths are missing or cluster
  policy disallows the `BPF` and `PERFMON` capabilities.
- Secrets created out of band. The chart never renders `Secret` objects and never
  mounts a shared enrollment secret into agents.

## Quick start

Create the server and TLS secrets first:

```bash
kubectl create namespace vulnfrog

kubectl -n vulnfrog create secret generic vulnfrog-server \
  --from-literal=session-secret="$(openssl rand -hex 32)" \
  --from-literal=admin-email="admin@example.com" \
  --from-literal=admin-password='change-this-password'

kubectl -n vulnfrog create secret tls vulnfrog-tls \
  --cert=server.crt --key=server.key
```

Provision a unique persistent token file on every Linux node before the agent
DaemonSet starts. The file is the per-node `agent.token` obtained by exchanging a
single-use enrollment token outside Kubernetes; the default host path is
`/var/lib/vulnfrog/agent.token` and it must be readable by UID `65532`. Stage it
through a temp file created with `mktemp` in the same directory, then atomically
rename it so the final path is never temporarily world-readable:

```bash
sudo install -d -m 0755 /var/lib/vulnfrog
tmp="$(sudo mktemp /var/lib/vulnfrog/agent.token.XXXXXX)"
printf '%s' "$NODE_TOKEN" | sudo sh -c 'umask 077; cat > "$1"' _ "$tmp"
sudo chown 65532:65532 "$tmp"
sudo chmod 0400 "$tmp"
sudo mv -f "$tmp" /var/lib/vulnfrog/agent.token
```

Install the chart:

```bash
helm install vulnfrog deploy/helm/vulnfrog \
  --namespace vulnfrog \
  --set server.existingSecret=vulnfrog-server \
  --set server.tls.existingSecret=vulnfrog-tls \
  --set agent.credentials.nodeTokenPath=/var/lib/vulnfrog/agent.token
```

The default values deliberately fail schema validation until `server.existingSecret`
is set and, when `server.tls.mode=manual`, `server.tls.existingSecret` is set. This
prevents accidentally installing a server with no session secret or no certificate.

The server Service is always `ClusterIP`. It is never exposed publicly by the chart.
Terminate operator traffic at an ingress controller or reverse proxy in front of the
Service, and add the proxy/operator sources to `networkPolicy.extraServerIngress`.

## Values reference

| Key | Default | Notes |
| --- | --- | --- |
| `server.enabled` | `true` | Deploy the server StatefulSet and Services. |
| `server.replicas` | `1` | Fixed at `1`; the schema rejects any other value. |
| `server.image.*` | `ghcr.io/lilfrogdev/vulnfrog:0.23.0` | Set `digest` to pin by digest (`repo@digest` wins over tag). |
| `server.existingSecret` | `""` | Required when enabled. Keys: `session-secret`, optional `admin-email`, optional `admin-password`. |
| `server.secretKeys.*` | see `values.yaml` | Override secret key names if your Secret uses different keys. |
| `server.baseURL` | internal URL | Defaults to `https://<fullname>.<namespace>.svc.cluster.local:<port>` for manual TLS. |
| `server.tls.mode` | `manual` | `manual` or `off`. `manual` requires `server.tls.existingSecret` with `tls.crt` and `tls.key`. |
| `server.tls.minVersion` | `"1.2"` | Minimum TLS version for server inbound connections. Accepts `"1.2"` or `"1.3"` (quoted strings). Optional in the chart schema for `--reuse-values` upgrade compatibility; omitting it or clearing it with `--set server.tls.minVersion=null` removes the key during Helm value coalescing and resets the rendered minimum to `"1.2"`. Set `"1.3"` explicitly to enforce TLS 1.3. Hybrid ML-KEM key exchange is preferred when supported; `"1.3"` does not forbid classical fallback for compatibility. |
| `server.tls.outboundMinVersion` | `"1.2"` | Minimum TLS version for server outbound connections. Accepts `"1.2"` or `"1.3"` (quoted strings). Optional in the chart schema for `--reuse-values` upgrade compatibility; omitting it or clearing it with `--set server.tls.outboundMinVersion=null` removes the key during Helm value coalescing and resets the rendered minimum to `"1.2"`. Set `"1.3"` explicitly to enforce TLS 1.3. Hybrid ML-KEM key exchange is preferred when supported. |
| `server.persistence.enabled` | `true` | Creates a PVC `volumeClaimTemplates` entry mounted at `/data`. |
| `server.persistence.size` | `10Gi` | PVC request size. |
| `server.persistence.accessMode` | `ReadWriteOnce` | Only `ReadWriteOnce` is accepted. |
| `server.persistence.storageClassName` | `""` | Empty uses the cluster default StorageClass. |
| `server.service.type` | `ClusterIP` | Only `ClusterIP` is accepted. |
| `server.service.port` | `8080` | Internal Service port. NetworkPolicies always target server container port `8080`. |
| `server.airgapMode` | `true` | Disables outbound advisory network fetches in the server. |
| `server.logRetentionDays` | `30` | Retention window in days for the active log store and SQLite history (`>= 0`; `0` keeps forever). |
| `server.logStore.driver` | `parquet` | Log store backend: `parquet`, `s3_parquet`, or `clickhouse`. |
| `server.logStore.dir` | `/data/logs` | Local Parquet directory for `parquet`, or local cache/upload outbox directory for `s3_parquet`, under `/data`. Must be empty or under `/data` without `..` traversal; paths such as `/tmp/logs` are rejected. |
| `server.logStore.parquet.compactMinFiles` | `16` | Compaction input threshold (`4..4096`). |
| `server.logStore.parquet.autoCompactMinFiles` | `32` | Background auto-compaction threshold (`4..4096`). |
| `server.logStore.parquet.compactBatchMiB` | `16` | Compaction batch memory cap in MiB (`1..128`). |
| `server.logStore.s3.endpoint` | `""` | Optional S3-compatible endpoint (`http(s)://` only, no credentials, query, or fragment). Empty uses `https://s3.<region>.amazonaws.com`. |
| `server.logStore.s3.region` | `us-east-1` | S3 region (use `auto` for Cloudflare R2). |
| `server.logStore.s3.bucket` | `""` | S3 bucket. Required when `driver` is `s3_parquet` and `server.enabled` is true. |
| `server.logStore.s3.prefix` | `""` | Optional object key prefix. Apply a bucket lifecycle expiry rule for remote log retention. |
| `server.logStore.s3.existingSecret` | `""` | Secret holding the S3 access key and secret key. Required for `s3_parquet`; injected as `VULNFROG_S3_ACCESS_KEY` and `VULNFROG_S3_SECRET_KEY`. |
| `server.logStore.s3.secretKeys.accessKey` | `s3-access-key` | Key name in `s3.existingSecret`. |
| `server.logStore.s3.secretKeys.secretKey` | `s3-secret-key` | Key name in `s3.existingSecret`. |
| `server.logStore.s3.timeout` | `60s` | S3 HTTP timeout (`5s..120s`). |
| `server.logStore.s3.reconcileInterval` | `30s` | Background pending-upload reconciliation interval (`5s..300s`). |
| `server.logStore.s3.uploadConcurrency` | `4` | Concurrent S3 uploads (`1..16`). |
| `server.logStore.s3.uploadsPerPass` | `32` | Uploads attempted per reconciliation pass (`1..256`). |
| `server.logStore.s3.passBudget` | `5s` | Time budget per reconciliation pass (`1s..60s`). |
| `server.logStore.clickhouse.url` | `""` | ClickHouse HTTP endpoint (`http(s)://` only, no credentials, query, or fragment). Required when `driver` is `clickhouse` and `server.enabled` is true. |
| `server.logStore.clickhouse.database` | `default` | ClickHouse database identifier. |
| `server.logStore.clickhouse.existingSecret` | `""` | Optional Secret holding ClickHouse credentials. When set, both the `user` and `password` secret keys are required (`optional: false`) and injected as `VULNFROG_CLICKHOUSE_USER` and `VULNFROG_CLICKHOUSE_PASSWORD`. |
| `server.logStore.clickhouse.secretKeys.user` | `clickhouse-user` | Key name in `clickhouse.existingSecret`. |
| `server.logStore.clickhouse.secretKeys.password` | `clickhouse-password` | Key name in `clickhouse.existingSecret`. |
| `server.logStore.clickhouse.timeout` | `30s` | ClickHouse HTTP timeout (`5s..120s`). |
| `server.logStore.clickhouse.maxInsertRows` | `0` | Maximum rows per ClickHouse insert (`0..10000`; `0` uses the driver default). |
| `agent.enabled` | `true` | Deploy the agent DaemonSet. |
| `agent.image.*` | `ghcr.io/lilfrogdev/vulnfrog-agent:0.23.0` | Set `digest` to pin by digest. |
| `agent.mode` | `node-posture` | Only `node-posture` is accepted. |
| `agent.serverURL` | internal HTTPS URL | Optional override; when empty the chart derives an `https://` URL and requires `server.enabled: true` with `server.tls.mode: manual` (never derives `http://`). When set, it must be a canonical credential-free `https://` URL with no `@`, `?`, `#`, whitespace, `..`, or port outside `1..65535`. |
| `agent.tls.caConfigMap` | `""` | Optional ConfigMap mounted read-only at `/etc/ssl/certs/vulnfrog-ca.crt`; sets `SSL_CERT_FILE`. |
| `agent.tls.caKey` | `ca.crt` | Key inside `agent.tls.caConfigMap`. |
| `agent.tls.minVersion` | `"1.2"` | Minimum TLS version for agent to server connections. Accepts `"1.2"` or `"1.3"` (quoted strings). Optional in the chart schema for `--reuse-values` upgrade compatibility; omitting it or clearing it with `--set agent.tls.minVersion=null` (or clearing `agent.tls`) removes the key during Helm value coalescing and resets the rendered minimum to `"1.2"`. Set `"1.3"` explicitly to enforce TLS 1.3. Hybrid ML-KEM key exchange is preferred when supported. |
| `agent.credentials.nodeTokenPath` | `/var/lib/vulnfrog/agent.token` | Host path mounted read-only with `type: File` (fails closed if absent). Must be a single file directly under an approved credential directory: `/var/lib/vulnfrog/`, `/var/lib/vulnfrog-agent/`, `/etc/vulnfrog/`, or `/run/vulnfrog/`. `/`, root-level files, relative paths, trailing slashes, `..` traversal, and arbitrary host files such as `/etc/shadow` or `/root/.ssh/id_rsa` are rejected. |
| `agent.interval` | `5m` | Agent scan interval. |
| `agent.inventoryInterval` | `60m` | Full inventory interval. |
| `agent.logs.enabled` | `false` | Must stay `false`; the schema rejects `true`. |
| `agent.ebpf.enabled` | `true` | Set to `false` for posture only, with no added capabilities or kernel mounts. |
| `agent.ebpf.seccompProfile.type` | `RuntimeDefault` | Supports `RuntimeDefault` and `Localhost`. The schema rejects `Unconfined`. |
| `agent.ebpf.seccompProfile.localhostProfile` | `profiles/vulnfrog-ebpf.json` | Required when type is `Localhost`. |
| `agent.podEnrichment.enabled` | `false` | Opt-in Downward API pod metadata env injection (`VULNFROG_POD_NAME`, `VULNFROG_POD_NAMESPACE` only). |
| `agent.hostMounts.*` | os-release on, dpkg/apk off | Restricted enums: `osReleasePath` in `""`, `/etc/os-release`, `/usr/lib/os-release`; `dpkgStatusPath` in `""`, `/var/lib/dpkg/status`; `apkInstalledPath` in `""`, `/lib/apk/db/installed`. |
| `agent.nodeSelector` | `kubernetes.io/os: linux` | Must keep `kubernetes.io/os: linux`; non-Linux selectors are rejected. |
| `networkPolicy.enabled` | `true` | Creates fail-closed agent and server NetworkPolicies. |
| `networkPolicy.dnsNamespace` | `kube-system` | Namespace containing cluster DNS. |
| `networkPolicy.dnsPort` | `53` | DNS port allowed for agent egress (UDP and TCP). |
| `networkPolicy.extraServerIngress` | `[]` | Additional server ingress rules (operators, ingress controllers). |
| `networkPolicy.extraServerEgress` | `[]` | Additional server egress rules. Empty means deny all egress. |
| `k8sCollector.enabled` | `false` | Opt-in least-privilege read-only Kubernetes collector RBAC resources. |
| `k8sCollector.serviceAccount.create` | `true` | Create the dedicated collector ServiceAccount when `k8sCollector.enabled` is true. |
| `k8sCollector.serviceAccount.name` | `""` | Optional existing non-`default` ServiceAccount name; empty derives `<fullname>-k8s-collector`. |
| `k8sCollector.rbac.create` | `true` | Create the read-only `get`/`list` ClusterRole and ClusterRoleBinding when `k8sCollector.enabled` is true. |

### Pinning images by digest

```yaml
server:
  image:
    repository: ghcr.io/lilfrogdev/vulnfrog
    tag: "0.23.0"
    digest: sha256:0123456789abcdef...
agent:
  image:
    repository: ghcr.io/lilfrogdev/vulnfrog-agent
    tag: "0.23.0"
    digest: sha256:0123456789abcdef...
```

When `digest` is non-empty the chart renders `<repository>@<digest>`; otherwise
`<repository>:<tag>`.

## Server storage and SQLite requirements

The server stores its SQLite database at `/data/vulnfrog.db` (plus WAL/SHM files)
and Parquet log archives under `/data/logs`. SQLite is single-writer: the StatefulSet
is fixed at one replica, must not be scaled, and must not share its PVC across pods.

Use a `ReadWriteOnce` volume backed by a filesystem that correctly implements POSIX
advisory locks and durable `fsync` (ext4, xfs, or a block CSI driver). Network
filesystems such as NFS, EFS, SMB, and CephFS can corrupt SQLite databases under
locking or failover and are unsupported. Back up the whole `/data` directory
consistently (database, WAL/SHM, and logs). With `persistence.enabled=false` the
chart uses an `emptyDir`; that is suitable only for tests and loses all data when
the pod is replaced.

## Log store backends

`server.logStore.driver` selects where raw security logs, runtime telemetry, and the
governance audit trail live. The default `parquet` driver writes compressed Parquet
partitions under `server.logStore.dir` (`/data/logs` on the `data` PVC). It needs no
external service, and `server.logRetentionDays` controls local retention.

### S3-compatible Parquet (`s3_parquet`)

`s3_parquet` keeps the local Parquet cache and durable `.s3-outbox/` under
`server.logStore.dir` and uploads partitions to S3, Cloudflare R2, MinIO, or another
S3-compatible bucket. Queries and retention pruning use the local cache; pending
uploads protect their partitions from pruning. Configure S3 object expiry with a
bucket lifecycle rule.

Create the credentials Secret out of band. The chart injects only the two keys below
as `VULNFROG_S3_ACCESS_KEY` and `VULNFROG_S3_SECRET_KEY` using `secretKeyRef`; it
never writes credentials into the ConfigMap.

```bash
kubectl -n vulnfrog create secret generic vulnfrog-s3 \
  --from-literal=s3-access-key='<access-key>' \
  --from-literal=s3-secret-key='<secret-key>'
```

```yaml
server:
  existingSecret: vulnfrog-server
  tls:
    mode: manual
    existingSecret: vulnfrog-tls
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
```

The schema rejects `s3_parquet` when `server.enabled` is true and `s3.bucket` or
`s3.existingSecret` is empty. It also rejects plaintext credential keys such as
`accessKey` or `secretKey` directly under `s3`, and rejects `@`, `?`, or `#` in
`s3.endpoint`.

### ClickHouse (`clickhouse`)

`clickhouse` sends events to an external ClickHouse HTTP endpoint. Create the
credential Secret out of band and set `clickhouse.existingSecret`; when set, both
the `user` and `password` secret keys are required (`optional: false`), and the
chart injects `VULNFROG_CLICKHOUSE_USER` and `VULNFROG_CLICKHOUSE_PASSWORD` from
that Secret. No ClickHouse credentials are written into the ConfigMap. For the
local Parquet drivers (`parquet` and `s3_parquet`), `server.logStore.dir` must stay
under `/data` and must not contain `..` traversal; paths such as `/tmp/logs` are
rejected.

```bash
kubectl -n vulnfrog create secret generic vulnfrog-clickhouse \
  --from-literal=clickhouse-user='<user>' \
  --from-literal=clickhouse-password='<password>'
```

```yaml
server:
  existingSecret: vulnfrog-server
  tls:
    mode: manual
    existingSecret: vulnfrog-tls
  logStore:
    driver: clickhouse
    clickhouse:
      url: https://clickhouse.example.com:8443
      database: vulnfrog
      existingSecret: vulnfrog-clickhouse
      secretKeys:
        user: clickhouse-user
        password: clickhouse-password
```

The schema rejects `clickhouse` when `server.enabled` is true and `clickhouse.url`
is empty or not a credential-free `http(s)://` URL. Plaintext `user` or `password`
keys directly under `clickhouse` are rejected. `server.logStore.dir` is also
restricted to empty or paths under `/data` without `..` traversal (for example
`/tmp/logs` is rejected).

### NetworkPolicy egress for external log stores

The server NetworkPolicy denies all egress by default (`networkPolicy.extraServerEgress:
[]`). For `s3_parquet` or `clickhouse`, add explicit egress rules for each external
endpoint and port, plus cluster DNS if the endpoint uses a hostname. Keep CIDRs and
ports as narrow as possible:

```yaml
networkPolicy:
  extraServerEgress:
    - to:
        - ipBlock:
            cidr: 203.0.113.10/32
      ports:
        - protocol: TCP
          port: 443
```

## Server TLS and probes

With `server.tls.mode=manual`, the chart mounts `server.tls.existingSecret` read-only
at `/etc/vulnfrog/tls` using the `tls.crt` and `tls.key` keys, configures the server
for manual TLS, and uses `HTTPS` probes. With `server.tls.mode=off`, probes use
`HTTP` and no TLS secret is mounted. ACME is not supported in-cluster; terminate TLS
at your ingress/proxy instead, or provide a manually managed certificate.

`server.tls.minVersion`, `server.tls.outboundMinVersion`, and `agent.tls.minVersion`
are optional in the chart schema for `--reuse-values` upgrade compatibility. In Helm,
omitting any of these keys or clearing them with `--set ...=null` removes the key
during value coalescing and resets the rendered minimum TLS version to `"1.2"`. Set
`"1.3"` explicitly to enforce TLS 1.3.

The server config ConfigMap is mounted read-only at `/etc/vulnfrog/server.yaml`.
The image `ENTRYPOINT` is `/vulnfrog serve`; the chart passes only
`--config /etc/vulnfrog/server.yaml` so `serve` is not duplicated. Pod template
annotations carry the ConfigMap checksum so configuration changes roll the
StatefulSet. The container runs as
UID/GID `65532`, has a read-only root filesystem, drops all capabilities, uses the
`RuntimeDefault` seccomp profile, and mounts a bounded `64Mi` `emptyDir` at `/tmp`.

## Per-node agent credentials

Every node must have its own pre-provisioned persistent token file, obtained by
exchanging a single-use enrollment token outside Kubernetes. The chart:

- Mounts the host file at `agent.credentials.nodeTokenPath` as a `hostPath` with
  `type: File`, read-only at `/var/lib/vulnfrog-agent/agent.token`.
- Passes `--state-file=/var/lib/vulnfrog-agent/agent.token` and `--node-posture`.
- Never mounts a Kubernetes `Secret`, never sets `VULNFROG_ENROLLMENT_TOKEN`, and
  never supports a shared enrollment token in `agent.credentials`
  (`additionalProperties: false` in the schema).
- Fails closed: if the token file is missing on a node, Kubernetes cannot start that
  node's agent pod instead of falling back to a shared credential.

### Provisioning

Create a short-lived single-use enrollment token on the server for a node, then
exchange it for a persistent per-node agent token by enrolling on the node (for
example with `vulnfrog-agent enroll` and `--state-file` pointed at a temporary
file). The resulting `agent.token` is the persistent credential; the single-use
enrollment token is never mounted into Kubernetes. Install that file with the
atomic `umask 077`/`mktemp`/`mv` procedure shown in Quick start, mode `0400` owned
by `65532:65532` (or otherwise readable by UID `65532`). The file must contain
only the node token. Do not copy one node's token to another node, and do not bake
tokens into images or ConfigMaps. Provision the file before the DaemonSet
schedules onto the node.

### Credential rotation and replacement

The server supports bounded overlapping dual-token rotation for a host, so a node's
persistent `agent.token` can be replaced without deleting the host record or losing
its identity or history. Rotate one node at a time, preserving host identity and
collection history:

1. Optionally inspect the host's current credential status and generation on the
   server:

   ```bash
   vulnfrog hosts token-status <host-id>
   ```

2. Issue a bounded overlapping replacement credential on the server. The default
   grace window is 15m and is configurable from 60s to 3600s. Write the returned
   token to a private `0600` file:

   ```bash
   vulnfrog hosts rotate-token <host-id> --grace 15m --token-out ./new-agent.token
   ```

3. Stage the replacement token onto the target node into a temporary file inside the
   host credential directory with `umask 077`, ownership `65532:65532`, and mode
   `0400`, then atomically `mv` it over `agent.credentials.nodeTokenPath`.

4. Recreate only that node's DaemonSet pod (include your Helm release label so
   only the target release is affected), for example:

   ```bash
   kubectl -n vulnfrog delete pod \
     -l app.kubernetes.io/component=agent,app.kubernetes.io/instance=<release> \
     --field-selector spec.nodeName=<node>
   ```

   The chart mounts the token file as a read-only `hostPath` with `type: File`, so
   the pod must be recreated for the atomic replacement (which swaps the underlying
   inode) to take effect.

5. Verify automatic retirement of the previous credential AND confirm the restarted
   pod is actively reporting with the new credential:

   ```bash
   vulnfrog hosts token-status <host-id>
   vulnfrog host <host-id>
   vulnfrog audit --action host.token.confirm --actor <host-id> --limit 5 --json
   ```

   Confirm `overlap_active` is `false` AND either a fresh committed heartbeat or
   snapshot appears for the host or a `host.token.confirm` audit event is recorded
   for the new generation. Checking `overlap_active: false` alone is not enough,
   because it also becomes `false` if the grace window expires without the new
   credential ever checking in.

Overlapping rotation guarantees server-side authentication continuity during
rollout, while pod recreation still causes a brief collection pause on that node.

#### Lost-response recovery

If the rotate-token response is lost before the new token is saved and the overlap
window is still active, recover the pending replacement without issuing a new grace
deadline:

```bash
vulnfrog hosts rotate-token <host-id> --replace-pending --token-out ./replacement.token
```

This preserves the original grace deadline of the pending credential. If the grace
window has already expired, `--replace-pending` will be rejected; issue a new
rotation (`--grace` or `--immediate`) instead.

#### Emergency rotation and revocation

For suspected credential exposure, rotate immediately instead of waiting out an
overlap window:

```bash
vulnfrog hosts rotate-token <host-id> --immediate --token-out ./replacement.token
```

For suspected host compromise, revoke all credentials for the host:

```bash
vulnfrog hosts revoke-token <host-id> --all --yes
```

This retains the host's evidence; after remediation, reprovision the host with a
fresh single-use enrollment token.

Periodically rotate credentials and audit for duplicate tokens across nodes; the
chart cannot detect token reuse if an operator copies one file to multiple hosts.

### Node replacement

Drain or cordon the old node, revoke all of its credentials with
`vulnfrog hosts revoke-token <host-id> --all --yes`, and remove its token file when
the host is retired. Provision a brand new unique token on the replacement node
before uncordoning it or allowing the DaemonSet to schedule there, then verify the
new node appears under its new `spec.nodeName` identity. Never reuse the retired
node's token on its replacement.

### Decommissioning

Cordon and drain the node, remove the token file from the host, revoke all of the
host's credentials with `vulnfrog hosts revoke-token <host-id> --all --yes`, and
confirm the host stops heartbeating. Delete the stale host record and delete the
node object once workloads are gone. If the host is re-imaged, treat it as a new
node and provision a new token; do not restore the old one.

## Restricted node-posture limitations

Both agent profiles enforce these restrictions.

- `automountServiceAccountToken: false`, `hostPID: false`, `hostNetwork: false`,
  `hostIPC: false`.
- Non-root UID/GID `65532`, read-only root filesystem, `allowPrivilegeEscalation:
  false`, and `privileged: false`. The agent drops all capabilities before adding
  only `BPF` and `PERFMON` when eBPF is enabled.
- No mount of `/`, `/proc`, Docker/containerd/CRI-O/Podman sockets, or any broad host
  directory. The agent reads `/etc/os-release` and optionally `/var/lib/dpkg/status`
  and `/lib/apk/db/installed` through read-only mounts.
- Log shipping is forced off, process arguments are not retained, and container
  runtime socket collection is disabled.

Consequently, node-posture mode cannot inspect the host process table, host network
sockets, firewall or SSH configuration, container runtime state, arbitrary file
integrity paths, or host logs. It reports host identity plus the explicitly mounted
OS/package metadata. An active eBPF sensor also reports runtime process and
network events.

## Opt-in Kubernetes collector RBAC and pod enrichment

Both options are disabled by default and additive to the restricted agent profile.

### Kubernetes collector RBAC (`k8sCollector`)

`k8sCollector.enabled=false` by default. When enabled, the chart provisions opt-in
least-privilege read-only RBAC resources: a dedicated ServiceAccount (when
`serviceAccount.create=true`), a ClusterRole, and a ClusterRoleBinding. The
ClusterRole grants `get` and `list` only on `pods`, `namespaces`, `nodes`,
`services`, `serviceaccounts`, `daemonsets`, `roles`, `rolebindings`,
`clusterroles`, and `clusterrolebindings`. It grants no access to `secrets`, no
`watch` or write verbs, and no wildcard groups, resources, or verbs (for example
`nodes/proxy` and `pods/log` are not included). The ServiceAccount sets
`automountServiceAccountToken: false`. The collector never uses or binds the
`default` ServiceAccount; set `serviceAccount.create=false` only with an explicit
existing non-`default` name (empty names are rejected). The agent DaemonSet does
not use this ServiceAccount.

### Pod metadata enrichment (`agent.podEnrichment`)

`agent.podEnrichment.enabled=false` by default. When enabled, the chart injects
Downward API pod metadata environment variables only: `VULNFROG_POD_NAME` from
`metadata.name` and `VULNFROG_POD_NAMESPACE` from `metadata.namespace` (inline
values are rejected). It adds no Kubernetes API permissions, no ServiceAccount
token, and no extra volumes. In `node-posture` mode (the chart's only supported
`agent.mode`), runtime pod enrichment and extended eBPF probes are disabled (see
`cmd/agent/main.go`), so the injected env vars do not enable runtime pod
enrichment or extended probes.

## eBPF runtime sensor and posture-only mode

The chart enables eBPF with `RuntimeDefault` seccomp. It passes `--enable-ebpf`,
adds only `BPF` and `PERFMON`, and mounts `/sys/kernel/btf/vmlinux` (`File`) and
`/sys/kernel/tracing` (`Directory`) read-only. No local seccomp file is required.
If the container starts but its runtime blocks `bpf(2)` or probes cannot attach,
the agent logs a warning, reports the inactive sensor, and continues collecting
posture data.

Kubernetes can prevent the pod from starting when required host paths are
missing or admission policies prohibit those capabilities. For posture only,
add `--set agent.ebpf.enabled=false` to the install or upgrade command. For
example, with the secrets from the quick start, run

```bash
helm upgrade --install vulnfrog deploy/helm/vulnfrog \
  --namespace vulnfrog \
  --set server.existingSecret=vulnfrog-server \
  --set server.tls.existingSecret=vulnfrog-tls \
  --set agent.ebpf.enabled=false
```

This sets `ebpf_enabled: false`, adds no capabilities, and omits both kernel
mounts. Log shipping stays disabled in either mode.

To use a local seccomp profile, first install the profile on every target node
at `/var/lib/kubelet/seccomp/profiles/vulnfrog-ebpf.json` or the equivalent path
under your kubelet seccomp root. Then set `agent.ebpf.seccompProfile.type=Localhost`
or use `-f deploy/helm/vulnfrog/values-ebpf.yaml`. A missing local profile prevents
container startup. The schema rejects `Unconfined`. Test changes on a canary node
pool using `agent.nodeSelector` or `agent.tolerations`.

## NetworkPolicy and CNI caveats

With `networkPolicy.enabled=true` (default):

- Agent pods deny all ingress and allow egress only to server pods on container
  port `8080` (TCP) and DNS in `networkPolicy.dnsNamespace` on port 53 (UDP/TCP).
- Server pods allow ingress only from agent pods and readiness-test pods on
  container port `8080`, plus any `networkPolicy.extraServerIngress` rules you
  supply. Server egress is `[]` (deny all) unless `networkPolicy.extraServerEgress`
  is supplied.
- NetworkPolicy ports always target the server container port `8080`, even if
  `server.service.port` is changed (for example to `443`).
- The Helm test hook includes a dedicated `readiness-test` NetworkPolicy allowing
  the test pod only DNS egress and TCP egress to server pods on port `8080`; the
  test pod does not carry server Service labels and does not match server pod
  policies.

Operational caveats:

- **CNI enforcement:** NetworkPolicy is enforced by the CNI, not by Kubernetes
  itself. Vanilla Flannel without a policy engine silently ignores these resources.
  Verify enforcement in your cluster before treating the policies as a boundary.
- **Operator access:** The default server policy does not allow operators or ingress
  controllers. Add your ingress namespace/pod selectors or CIDRs to
  `networkPolicy.extraServerIngress`; without this, external access can fail. The
  Helm readiness test pod is allowed separately by the chart's test NetworkPolicy.
- **Server egress:** The default deny-all egress is deliberate for air-gapped
  deployments. Add `networkPolicy.extraServerEgress` for cluster DNS, OIDC IdP,
  object storage, or ClickHouse endpoints if your server uses them.
- **Agent egress:** Agents are restricted to the in-cluster server Service and
  cluster DNS. If `agent.serverURL` points outside the cluster, this policy does not
  permit that traffic; adjust policies deliberately or keep the default in-cluster
  URL.
- **Namespaces and labels:** Policies select pods in the release namespace.
  `kube-system` DNS selection relies on the standard
  `kubernetes.io/metadata.name` namespace label. `hostNetwork` pods and some
  node-local traffic can bypass pod policies.
- **DNS:** If your cluster DNS runs in another namespace or port, set
  `networkPolicy.dnsNamespace` and `networkPolicy.dnsPort` accordingly.

## Helm test and local validation

```bash
helm test vulnfrog -n vulnfrog
```

The test hook runs `curlimages/curl:8.12.1` with a restricted security context and
checks `GET /api/v1/ready` on the internal Service URL (HTTPS with `--insecure` for
manual TLS). It uses distinct `app.kubernetes.io/component: readiness-test` labels
and, when NetworkPolicy is enabled, renders a dedicated hook NetworkPolicy that
grants only DNS and server port `8080` egress.

Validate the chart and rendered manifests locally without a cluster:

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

The verifier checks chart layout, schema rejection behavior, zero privileged pods,
no daemon sockets, no shared enrollment Secret/args/env, permitted volume types,
per-node `hostPath` token mounts, all pod security contexts, exact capability sets,
single-replica StatefulSet with entrypoint-compatible args and persistent data,
config checksum annotations, NetworkPolicy selector/port matching, the readiness
test isolation, and the eBPF capability/seccomp/mount invariants. `--self-test`
injects negative mutations and asserts each one is rejected.

## Upgrade and removal

```bash
helm upgrade vulnfrog deploy/helm/vulnfrog -n vulnfrog -f values.yaml
helm uninstall vulnfrog -n vulnfrog
```

The StatefulSet PVC is retained after uninstall by Kubernetes; delete it explicitly
only after confirming backups. Removing the chart does not remove host token files
or server-side host records, so revoke per-node tokens and decommission hosts as
above. Rotate the server session secret by updating `server.existingSecret` and
restarting the StatefulSet pod; all existing sessions are invalidated.
