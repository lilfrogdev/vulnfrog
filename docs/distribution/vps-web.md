# VPS Web Profile (`vps-web`)

`vulnfrog setup --deploy user@host --profile vps-web` provisions an opinionated,
lockout-safe production VPS with the server and a local agent.

## Prerequisites

- A fresh Linux VPS (amd64 or arm64) reachable over SSH key auth (`BatchMode=yes`).
- A public DNS name pointing at the VPS for `acme` or `caddy` TLS.
- Or an active Tailscale connection for `--tls tailscale`.

## Quick start

```sh
# ACME TLS on ports 80/443 (default for vps-web)
vulnfrog setup --deploy root@vps.example.com \
  --profile vps-web \
  --base-url https://vulnfrog.example.com \
  --email ops@example.com \
  --alert-severity high

# Or behind Caddy on 127.0.0.1:8080
vulnfrog setup --deploy root@vps.example.com \
  --profile vps-web --tls caddy \
  --base-url https://vulnfrog.example.com

# Or private Tailscale-only access
vulnfrog setup --deploy root@vps.example.com \
  --profile vps-web --tls tailscale \
  --base-url https://vps.tailnet.ts.net

# Review the exact plan without touching the host
vulnfrog setup --deploy root@vps.example.com \
  --profile vps-web --base-url https://vulnfrog.example.com \
  --dry-run
```

## What the profile enforces

- **No plaintext TLS**: `--tls none` is rejected. TLS defaults to `acme`;
  `acme`/`caddy` require a public `https://` base URL (no IPs, localhost, or
  wildcards). `--base-url` must be canonical and credential-free (no userinfo,
  query string or `?`, fragment or `#`), DNS names must have valid non-empty
  labels without leading/trailing hyphens or a trailing dot, and `acme` rejects
  explicit non-`443` ports because ACME binds `:443`; this applies even when
  `--tls` is omitted and ACME is selected automatically for a public `https://`
  `--base-url`. `--base-url` must not include a path prefix (the server
  registers its API at `/`). `--tls caddy`/`--tls tailscale` require a loopback
  `--listen` address so the plaintext backend is never exposed.
- **Agent credentials require HTTPS or loopback HTTP**: whenever the deploy
  installs/uses a local agent (`--install-agent` or `--profile vps-web`),
  credential-bearing base URLs are validated before any agent config, unit, or
  enrollment work. Remote plaintext `http://` is refused (exit `2`); `https://`
  and loopback `http://127.0.0.1`/`localhost`/`http://[::1]` are allowed.
  Because a remote loopback URL refers to the VPS itself, not the operator's
  machine, the deploy never sends credential-bearing HTTP requests to it from
  the operator's workstation: enrollment is deferred to explicit pairing on the
  VPS and the snapshot check stays `unverified`.
- **Hardened server config** (`/etc/vulnfrog/server.yaml`, `0640 root:vulnfrog`):
  - `allow_http_bootstrap: false`
  - `cookie_secure: true`
  - `log_store.driver: parquet` with bounded retention (default `30` days)
  - declarative default workspace policy (`default_alert_severity`, default
    `high`)
- **No firewall changes**: the deploy never runs `ufw`, `iptables`, `nftables`,
  or `firewalld`, so an existing SSH session is never locked out.
- **One-time bootstrap credentials file**: on fresh initialization for
  `--profile vps-web` or any standalone `--install-agent` deployment, admin
  credentials and the minted API key are written atomically (`0600`,
  `O_CREATE|O_EXCL`) to a unique non-overwriting
  `vps-web-bootstrap-<8-hex-chars>.txt` next to the CLI config
  (`~/.config/vulnfrog/` by default); consecutive deployments never overwrite a
  previous bootstrap file. Partial `server init` output is still parsed and
  persisted before returning the error. Nothing secret is printed to stdout,
  stderr, or JSON output — only the file path is shown. Record the credentials
  and delete the file.
- **Local agent by default**: installs `/usr/local/bin/vulnfrog-agent` from the
  authenticated HTTPS release channel. The entire download, Cosign/SHA-256
  verification, and atomic install (`0755 root:root`) runs inside one
  privileged `sudo -n sh` invocation, so a sudo-capable non-root SSH user never
  needs to access the root-owned `0700` staging directory. Existing agent
  binaries are trusted only when they are regular non-symlink executable files
  owned by `root` with no group/world write bits; existing agent tokens only
  when the token file is a regular non-symlink file with non-whitespace
  contents. Root installation never trusts the service-writable
  `/var/lib/vulnfrog/agent-bin` directory. Writes
  `/etc/vulnfrog/agent.yaml` (`0600 root:root`) and a hardened systemd unit,
  then enrolls the agent with a short-lived single-use token delivered over SSH
  stdin (never in process arguments) and verifies the resulting token file
  before starting `vulnfrog-agent.service`. Use `--skip-agent-install` to opt
  out.
- **Caddy and remote-loopback deployments defer agent enrollment**: on a fresh
  `--tls caddy` deploy the server is started behind the loopback reverse-proxy
  address, but Caddy is not yet serving the public URL. A remote loopback
  `--base-url` (`127.0.0.1`, `localhost`, `[::1]`) is only reachable on the VPS.
  In both cases the agent binary/config/unit are installed without starting
  `vulnfrog-agent.service` and without minting an enrollment token from the
  operator's machine; the summary prints the pairing command and `sudo systemctl
  enable --now vulnfrog-agent` step. Start Caddy (when applicable),
  pair/approve the host, then enable the service. An unenrolled agent service is
  never started.
- **Idempotent, fail-closed reruns**: existing databases, agent tokens, and the
  `session_secret` in `/etc/vulnfrog/server.yaml` are preserved. When `python3`
  with `PyYAML` is available, the existing and staged configs are parsed with
  `yaml.safe_load`, the secret is copied into the staged document, re-serialized,
  and round-trip verified before moving into place. Without `PyYAML`, the
  fallback accepts only strictly unambiguous single-line scalars and fails
  closed on comments, YAML tags (`!!str`), block scalars, or multiline
  continuations, leaving the original config untouched and validating the
  rewritten scalar decodes back to the exact original secret. Secrets are never
  printed or passed on the command line.
- **Credential-safe errors**: deploy errors from credential-bearing steps
  (enrollment-token minting, SSH enrollment, snapshot checks, and post-init
  failures) strip known secrets and `vfk_`/`vfe_`/`vfa_` token patterns and are
  length-bounded before being printed.
- **Dry runs are complete**: `--dry-run` renders local agent installation and
  enrollment steps whenever the agent will be installed (including
  `--install-agent` without `--profile vps-web`).

## Verification

The deploy distinguishes **server readiness** from the **first authoritative
snapshot**:

- **Readiness**: polls `GET /api/v1/ready` and requires HTTP `200`; redirects
  are never followed (a `301`/`302` is not readiness). It falls back to
  `/api/v1/health` **only** when `/api/v1/ready` returns HTTP `404` (older
  server); HTTP `503`, `500`, and connection errors are never treated as ready.
  Loopback-backed `caddy`/`none` deployments are checked over SSH with an
  explicit `%{http_code}` probe using the actual loopback host and port (e.g.
  `[::1]:8080` with `curl -g`); `acme`/`tailscale` are checked over HTTPS.
- **First snapshot**: after agent enrollment, the deploy captures the enrolled
  host ID from `vulnfrog-agent enroll` stdout and checks
  `GET /api/v1/hosts/<enrolled-host-id>` for that specific host, inspecting
  `latest_snapshot`. `first_snapshot_status` is:
  - `observed` — a snapshot is present and at least one explicit collector
    report is both `authoritative: true` and `status: "complete"`
  - `received_unverified` — a snapshot ID was received, but its collector
    reports are empty, non-authoritative, or not complete
  - `pending` — the enrolled host exists but has no snapshot yet
  - `unverified` — enrollment was deferred, no API key/host ID was available, or
    the host query could not be verified
  The check is non-fatal and never trusts a different host's snapshot.
- API credential-bearing requests (enrollment-token creation and host snapshot
  checks) are refused over plaintext `http://` except loopback, are never sent
  to remote loopback URLs from the operator's machine, and use the same-origin
  redirect-protected client. If no API key was minted on a rerun and the agent is
  not enrolled, the deploy prints zero-secret pairing/next steps:

```sh
sudo /usr/local/bin/vulnfrog-agent pair \
  --server https://vulnfrog.example.com \
  --state-file /var/lib/vulnfrog-agent/agent.token
# approve the pairing code, then:
sudo systemctl enable --now vulnfrog-agent
```

## Useful flags

| Flag | Description |
| --- | --- |
| `--profile vps-web` | Enable the hardened production profile (requires `--deploy`). |
| `--tls acme\|caddy\|tailscale` | TLS mode; `none` is refused by `vps-web`. |
| `--base-url https://...` | Public server URL; canonical and credential-free (no `?`/`#`), strict DNS labels, port 443 for ACME, required for `acme`/`caddy`. |
| `--alert-severity critical\|high\|medium\|low` | Default alert threshold (default `high`). |
| `--log-retention-days N` | Bounded Parquet retention (default `30`; `<=0` becomes `30`). |
| `--install-agent` | Install the local agent (already default for `vps-web`). |
| `--skip-agent-install` | Skip the local agent install/enrollment. |
| `--dry-run` | Print the redacted deterministic plan without SSH or writes. |
