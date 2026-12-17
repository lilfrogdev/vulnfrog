# Authentication, SSO & RBAC

Vulnfrog is headless, so every interactive and machine identity is explicit: OAuth
2.1 for MCP clients and the CLI, RFC 8628 device flow for terminals, API keys for
automation, and optional OIDC SSO for humans. All of it is workspace-scoped and
audited.

## Contents

- [Authentication mechanisms at a glance](#authentication-mechanisms-at-a-glance)
- [Initial bootstrap and HTTP setup](#initial-bootstrap-and-http-setup)
- [OAuth 2.1 authorization server](#oauth-21-authorization-server)
- [Device flow (RFC 8628)](#device-flow-rfc-8628)
- [API keys](#api-keys)
- [OIDC single sign-on](#oidc-single-sign-on)
- [Workspaces and RBAC](#workspaces-and-rbac)
- [Field-level read projections](#field-level-read-projections)
- [Governance audit log](#governance-audit-log)

## Authentication mechanisms at a glance

| Mechanism | Used by | Lifetime |
| --- | --- | --- |
| OAuth 2.1 access token (PKCE `S256`) | MCP clients, CLI after `vulnfrog login` | 1 hour |
| Rotating refresh token | MCP clients, CLI | 30 days, rotated on every refresh |
| Device authorization (RFC 8628) | `vulnfrog login <server-url>`, headless MCP clients | Short-lived user code |
| API key (`vfk_` prefix) | CI, scripts, clients without OAuth | Until revoked |
| Agent host token (`vfa_` prefix) | `vulnfrog-agent` | Until the host is removed |
| Session cookie | Zero-JS consent, device-approval, and invite pages | Browser session |
| OIDC SSO | Okta, Entra ID, Google, Keycloak, Authentik | Provider session + Vulnfrog token |

Discovery and health:

```bash
curl -fsS https://vulnfrog.example.com/                 # {"name":"vulnfrog-server","mode":"headless",...}
curl -fsS https://vulnfrog.example.com/api/v1/health    # {"status":"ok","mode":"headless","fips_build":true,"fips_enabled":true,"fips_enforced":false,"fips_module_version":"v1.0.0",...}
curl -fsS https://vulnfrog.example.com/.well-known/oauth-protected-resource
curl -fsS https://vulnfrog.example.com/.well-known/oauth-authorization-server
```

## Initial bootstrap and HTTP setup

`vulnfrog server init` is the supported way to create the first administrator.
It creates the admin user, the default workspace, and the first API key, and the
underlying bootstrap runs in one SQLite transaction: the first administrator,
the four built-in system roles (`owner`, `admin`, `member`, `viewer`), and the
`owner` membership are written together or not at all. A second bootstrap attempt
returns "already initialized" instead of creating another admin.

`POST /api/v1/auth/setup` is **closed by default** in v0.12.1. An unauthenticated
HTTP setup attempt receives `403 Forbidden` with guidance to initialize locally:

```bash
vulnfrog server init --config /etc/vulnfrog/server.yaml --email ops@example.com
```

To re-enable the HTTP setup endpoint for a controlled first-run workflow, opt in
explicitly with `server.allow_http_bootstrap: true` in `server.yaml`,
`VULNFROG_ALLOW_HTTP_BOOTSTRAP=true`, or `--allow-http-bootstrap=true`. Leave it
off for production deployments; the local CLI path needs no network-facing setup
surface.

`GET /api/v1/auth/status` is the discovery endpoint for setup state. It reports:

| Field | Meaning |
| --- | --- |
| `initialized` | The workspace already has at least one user |
| `needs_setup` | The workspace has zero users (`CountUsers == 0`), so bootstrap is still required |
| `http_bootstrap_enabled` | Whether `POST /api/v1/auth/setup` is currently allowed |

Non-demo startup also validates configured admin bootstrap. If
`VULNFROG_ADMIN_EMAIL` / `VULNFROG_ADMIN_PASSWORD` (or `server.admin_email` /
`server.admin_password`) are set and bootstrap fails for a real reason, the
server exits non-zero instead of starting without an admin. An already
initialized database makes the same configuration an idempotent no-op. Demo
seeding is separate and never uses the production admin bootstrap path.

## OAuth 2.1 authorization server

Point any MCP client at `https://<server>/mcp`. The first unauthenticated request
returns `401` with:

```text
WWW-Authenticate: Bearer resource_metadata="https://<server>/.well-known/oauth-protected-resource"
```

The client then follows RFC 9728 protected-resource and RFC 8414
authorization-server discovery, registers itself with RFC 7591 dynamic client
registration, and runs an authorization-code flow with PKCE `S256`.

- Only public PKCE clients are accepted (`token_endpoint_auth_method: none`) and
  `S256` is required.
- Access tokens last 1 hour. Refresh tokens last 30 days and rotate on every
  refresh, revoking the previous token.
- Consent pages are pure-Go, zero-JS HTML.
- OAuth client configs need only the URL — no key and no headers.
- Host agent tokens are not valid for MCP; use a user key or OAuth token.
- Revoked OAuth artifacts are pruned automatically; the server keeps a short
  revocation window so replay is rejected before cleanup.

The consent page (`/oauth/authorize`) and device approval page (`/oauth/device`)
are zero-JS HTML with one-click presets:

| Button | `decision` | Grants |
| --- | --- | --- |
| **Read-only Triage (Recommended)** | `approve_readonly` | Requested `*:read` permissions only |
| **Fleet Operator** | `approve_operator` | Operational scopes such as `hosts:enroll`, `findings:suppress`, `alerts:write`, `compliance:export`, and `compliance:policy`; excludes admin scopes including API key management (`keys:manage`), member/role/workspace administration, and host deletion/moves |
| **Authorize selected** | `approve` | The permissions currently checked in the picker |
| **Deny** | `deny` | No token; the redirect carries `error=access_denied` |

A collapsible `<details>` section, **Customize individual permissions**, exposes
the requested **Read & Inventory**, **Operations & Triage**, and **Admin &
Destructive** checkboxes for fine-grained downscoping. Presets are intersected
with both the requested scopes and the user's workspace RBAC, and the server
fails closed when the intersection is empty. Fleet Operator never grants
`hosts:delete`, `keys:manage`, `workspace:manage`, role/member administration,
or host moves. When you need API-key or admin access from the CLI/MCP, select
**Authorize selected** during `vulnfrog login` or OAuth consent and check the
needed admin permissions in the picker, or run `vulnfrog server key create` on the
server host.

For clients that need a local command, `vulnfrog mcp` is a built-in stdio bridge
to `<server>/mcp` over HTTPS with FIPS-safe TLS 1.2+ (1.3 preferred) + PQC. It refreshes OAuth 2.1
tokens under a cross-process lock, preventing refresh-token reuse revocation when
several agents run concurrently, and avoids `npx` or extra browser tabs. Sign in
once with `vulnfrog login <server-url>`; `vulnfrog mcp-config --client t3-code`
defaults to this `stdio` transport, while `--transport http` selects direct
Streamable HTTP OAuth or API keys.

The CLI uses the same authorization server. `vulnfrog login <server-url>` opens the
device flow, and the resulting token is saved to `~/.config/vulnfrog/config.yaml`
with `0600` permissions. `vulnfrog logout` revokes tokens and clears saved
credentials.

## Device flow (RFC 8628)

```bash
vulnfrog login https://vulnfrog.example.com
```

The CLI prints a verification URL and user code. Approve it in a browser, or
headlessly over SSH on the server:

```bash
vulnfrog server auth approve <USER-CODE> --email ops@example.com
```

Password entry never echoes to the terminal. `vulnfrog server init` prompts for the
admin password when stdin is a TTY (or with `--prompt-password`), and `vulnfrog join`
prompts for the invite password when `--password` is omitted; both use a no-echo TTY
read with a piped-input fallback for automation.

For CI and headless clients, skip OAuth entirely:

```bash
vulnfrog login --key "$VULNFROG_API_KEY"
```

An explicit `--key`, `--url`, or `VULNFROG_API_KEY` overrides saved OAuth tokens.

## API keys

API keys still work for CI, scripts, and clients without OAuth support. Mint one
with `vulnfrog server init` or `vulnfrog server key create` and pass it as a Bearer
token.

```bash
vulnfrog server key create --config /etc/vulnfrog/server.yaml \
  --name ci-read --scopes read
```

Keys accept legacy scopes (`read`, `write`, `admin`) or granular permissions such
as `hosts:read` and `findings:suppress`; `write` includes read access. Legacy scopes
expand to the same catalog: `read` → all read permissions, `write` → read plus
write, `admin` → all permissions.

Keys are stored hashed, bound to one workspace, and rejected outside that workspace.
The same key model applies to REST and MCP. Remove or rotate a key when a pipeline
is retired; there is no shared tenant-wide key.

## OIDC single sign-on

Vulnfrog Server ships native OpenID Connect single sign-on for the terminal CLI and
MCP OAuth. It is **pure Go and stdlib-only** — `crypto/rsa`, `crypto/ecdsa`,
`crypto/ed25519`, `crypto/sha256`/`sha512`, `crypto/aes` + `crypto/cipher`, and the
shared `internal/netutil` egress policy — with **zero new `go.mod` dependencies**,
and it is compatible with the CMVP-validated Go Cryptographic Module v1.0.0
(`GOFIPS140=v1.0.0`, default `GODEBUG=fips140=on`). Under the strict
`GODEBUG=fips140=only` mode, a conservative Vulnfrog project policy restricts OIDC
ID tokens to RSA and ECDSA; the Go Cryptographic Module v1.0.0 / CMVP #5247 itself
includes EdDSA. There is no SAML, no bundled identity provider, and no external
auth service. Any standards-compliant OpenID Provider works.

**Endpoints.** Register `<base_url>/auth/oidc/callback` as the redirect URI. Sign-in
starts at `<base_url>/auth/oidc/login` with authorization code + PKCE `S256` and a
per-attempt `state` and `nonce`. Both routes are live only while `oidc.enabled: true`.

**No extra CLI flags.** When SSO is enabled, the device page opened by
`vulnfrog login` (RFC 8628 device flow on `/oauth/device`) and the MCP OAuth consent
page (`/oauth/authorize`) automatically render a **Continue with \<DisplayName\>**
button alongside password login. Operators keep headless approval with
`vulnfrog server auth approve <USER-CODE>`, and existing API keys are unchanged.
`vulnfrog doctor` reports whether SSO is enabled and the configured button label, and
the CLI, REST, and MCP surfaces all use the same session and token model.

### Configure `server.yaml`

```yaml
server:
  oidc:
    enabled: true
    display_name: "Acme SSO"              # label on the login button
    issuer_url: "https://acme.okta.com"   # discovery via /.well-known/openid-configuration
    client_id: "0oa..."
    client_secret: "${VULNFROG_OIDC_CLIENT_SECRET}"
    scopes: ["openid", "email", "profile", "groups"]
    allowed_domains: ["acme.com"]         # empty allows any verified email domain
    email_verified_required: true
    group_claim: "groups"
    group_role_map:                       # IdP group -> Vulnfrog role
      vulnfrog-admins: "admin"
      vulnfrog-ops: "operator"
      vulnfrog-auditors: "viewer"
    default_role: ""                      # fallback role; empty = fail closed
    auto_provision: true                  # create the user on first login
    disable_password_login: false         # true makes SSO the only interactive login
    # allow_insecure_http: false          # loopback development only
```

Every key has an environment override. Lists are comma-separated; `group_role_map`
accepts `group=role` pairs.

| Variable | Purpose |
| --- | --- |
| `VULNFROG_OIDC_ENABLED` | Master switch (`true`/`false`). |
| `VULNFROG_OIDC_DISPLAY_NAME` | Button label; defaults to `SSO`. |
| `VULNFROG_OIDC_ISSUER_URL` | Provider issuer; discovery is `<issuer>/.well-known/openid-configuration`. |
| `VULNFROG_OIDC_CLIENT_ID` | OIDC client ID. |
| `VULNFROG_OIDC_CLIENT_SECRET` | Client secret for confidential clients (may be empty for public PKCE clients). |
| `VULNFROG_OIDC_SCOPES` | Requested scopes, default `openid,email,profile`. |
| `VULNFROG_OIDC_ALLOWED_DOMAINS` | Verified email domains to accept, e.g. `acme.com,subsidiary.com`. |
| `VULNFROG_OIDC_EMAIL_VERIFIED_REQUIRED` | Require `email_verified: true` (default `true`). |
| `VULNFROG_OIDC_GROUP_CLAIM` | Claim carrying group membership (supports nested claims such as `realm_access.roles`). |
| `VULNFROG_OIDC_GROUP_ROLE_MAP` | `group=role` pairs, e.g. `vulnfrog-admins=admin,vulnfrog-ops=operator`. |
| `VULNFROG_OIDC_DEFAULT_ROLE` | Fallback role when no group matches; empty denies access. |
| `VULNFROG_OIDC_AUTO_PROVISION` | Create users on first successful login (default `true`). |
| `VULNFROG_OIDC_DISABLE_PASSWORD_LOGIN` | Disable interactive password login while keeping API keys and local CLI bootstrap. |
| `VULNFROG_OIDC_ALLOW_INSECURE_HTTP` | Permit non-loopback plaintext HTTP for local development only; never in production. |

### Provider setup

- **Okta.** Create an OIDC **Web Application** integration, set the sign-in redirect
  URI to `<base_url>/auth/oidc/callback`, and assign the groups that should map to
  roles. Add a `groups` claim to the ID token (or request the `groups` scope) so
  `group_claim: "groups"` resolves. Use your Okta org URL,
  `https://<org>.okta.com`, as `issuer_url`; for a custom authorization server, use
  its issuer URL instead.
- **Microsoft Entra ID.** In **App registrations**, add a **Web** platform with
  redirect URI `<base_url>/auth/oidc/callback`, create a client secret, and set
  `issuer_url` to `https://login.microsoftonline.com/<tenant-id>/v2.0`. Under
  **Token configuration**, add a `groups` claim for the security groups you map.
  Restrict `allowed_domains` to your tenant's verified domains.
- **Google Workspace.** Create an **OAuth client ID** of type **Web application**,
  add `<base_url>/auth/oidc/callback` as an authorized redirect URI, and use
  `https://accounts.google.com` as `issuer_url`. Google does not emit group
  membership in the ID token by default, so use `allowed_domains` for workspace
  restriction and `default_role` (or a separate groups source) for roles.
- **Keycloak / Authentik.** Create a confidential client with client authentication
  enabled and the same redirect URI, then add a group-membership mapper that emits a
  `groups` claim. Keycloak issuers look like `https://<host>/realms/<realm>`;
  Authentik issuers look like `https://<host>/application/o/<slug>/`.

### Access policy semantics

- **`email_verified_required`** defaults to `true`. The ID token's `email_verified`
  must be a JSON boolean `true`; a string, a missing claim, or `false` is rejected
  before any user is created or linked.
- **`allowed_domains`** is an exact, case-insensitive match against the verified
  email domain. An empty list accepts any domain the provider vouches for; set it
  whenever the provider can issue identities outside your organization.
- **`group_role_map`** grants the highest matching privilege: `admin` > `operator` >
  `viewer`. `operator` and `member` map to the built-in workspace `member` role.
  A user matching several groups gets the strongest one, never a union of
  permissions. Mapped role names are canonicalized before lookup, so an IdP role
  of `operator` cannot resolve to a custom workspace role of the same name.
- **`default_role`** applies only when no mapped group matches. Leaving it empty is
  fail-closed: the login is denied rather than silently granted `viewer`.
- **Role reconciliation is deterministic and fail-closed.** Role lookups match only
  built-in system roles (`is_system = 1`) and identity linking, JIT provisioning,
  and workspace-membership reconciliation run in one SQLite transaction. An
  unrecognized or empty role, an identity conflict, or any persistence error mints
  no session; existing `owner` and last-owner protections are preserved.
- **`auto_provision`** creates the user on the first successful login (JIT) and links
  subsequent logins by the immutable `(oidc_issuer, oidc_subject)` pair, not by
  email. An email rename or a second IdP therefore cannot take over an existing
  account.
- **`disable_password_login`** makes SSO the only interactive login and returns HTTP
  `403` on password endpoints. API keys continue to work, and local bootstrap
  (`vulnfrog server init`, `vulnfrog server auth approve`) still works over SSH so an
  operator cannot lock the deployment out.
- **Token verification.** ID tokens are checked against the provider JWKS with a
  strict algorithm allowlist, issuer and audience matching, a per-attempt `nonce`,
  and short clock skew. Transaction state lives in an encrypted single-use
  `HttpOnly` cookie.

## Workspaces and RBAC

Workspaces are many-to-many: a user belongs to any number of workspaces with a
different role in each. Every host, finding, snapshot, suppression, drift event, log
event, FIM baseline, alert channel, agent wakeup, pairing request, policy, API key,
role, member, and invite is workspace-scoped.

```bash
vulnfrog workspace list
vulnfrog workspace create --name staging --slug staging
vulnfrog workspace use production
vulnfrog workspace delete staging
```

### Roles and permissions

Four built-in system roles cover the common cases:

| Role | Intent |
| --- | --- |
| `owner` | Full workspace control, including membership and deletion |
| `admin` | Operate the workspace: policy, alerts, wakeups, enrollment, members |
| `member` | Day-to-day triage, suppression, and read access |
| `viewer` | Read-only posture, findings, compliance, logs, and crypto |

Custom roles compose 19 granular permissions. Examples: `hosts:read`,
`findings:read`, `findings:suppress`, `hosts:enroll`, `compliance:read`,
`compliance:export`, `compliance:policy`, `logs:read`, `fim:read`, `runtime:read`,
`alerts:read`, `alerts:write`, and `members:read`.

```bash
vulnfrog role list
vulnfrog role create --name auditor --permissions hosts:read,findings:read,compliance:export
vulnfrog role update <role> --permissions ...
vulnfrog role delete <role>
```

The tools and API enforce the same permissions: for example `hosts:read` gates fleet
and inventory reads, `findings:read` gates triage, `findings:suppress` gates
suppressions, `hosts:enroll` gates enrollment, pairing approval, install commands,
and server-side tag changes, `compliance:read`/`compliance:export`/`compliance:policy`
gate compliance reads, exports, and policy, plus `logs:read`, `fim:read`,
`runtime:read`, `alerts:read` (alert channels and wakeup listing), `alerts:write`
(alert/wakeup mutations and tests), and `members:read`. Legacy scopes expand to the
same catalog (`read` → all read permissions, `write` → read plus write, `admin` → all
permissions).

### Members, invites, and host moves

```bash
vulnfrog member list
vulnfrog member set-role <user> --role viewer
vulnfrog member remove <user>

vulnfrog invite create --email teammate@example.com --role member
vulnfrog invite list
vulnfrog invite revoke <invite-id>
vulnfrog join <invite-url>            # accept; --login continues into device flow
```

Move a host and its history between workspaces without re-enrolling:

```bash
vulnfrog host move web-01 --to staging
```

### Workspace resolution and isolation

The effective workspace comes from the token, the `X-Workspace-ID` header, the
`workspace` query/argument, or the CLI `--workspace` flag (and `VULNFROG_WORKSPACE`).
API keys and workspace-pinned OAuth tokens cannot read or write another workspace;
cross-workspace requests are rejected. Multi-workspace OAuth tokens may target
another workspace through the `workspace` argument on MCP tools; host agent tokens
are always pinned to their host and workspace.

## Field-level read projections

Composite host and fleet reads enforce field-level RBAC before the server queries
or serializes sensitive sub-sections. The same projection powers REST host detail
(`GET /api/v1/hosts/{id}`), the fleet overview (`GET /api/v1/overview`), and the
MCP tools `get_host_detail` and `get_fleet_overview`.

| Data | Permission required |
| --- | --- |
| Core host metadata, posture summary, and tags | `hosts:read` |
| Findings | `findings:read` |
| Drift events | `findings:read` |
| Attack surface | `findings:read` |
| Raw snapshots | `hosts:read` **and** `findings:read` |
| Snapshot compliance facts and compliance findings | `compliance:read` |
| Snapshot FIM facts and FIM findings | `fim:read` |
| Snapshot runtime-sensor facts and runtime findings | `runtime:read` |
| Log-category findings | `logs:read` |

The four built-in roles (`owner`, `admin`, `member`, `viewer`) retain full read
visibility. A narrow custom role, or a downscoped OAuth token or API key, that
holds only `hosts:read` receives core host metadata and tags with empty findings,
drift, attack-surface, and snapshot sections. The server does not run the
underlying queries for those hidden sections, so this is an authorization boundary
rather than response filtering after the fact.

## Governance audit log

Every write through the REST API, MCP server, or declarative reconciliation appends
a structured audit event to the external log store — there are **zero raw audit
tables in SQLite**. Events carry `source: "audit"`, the action (`category`), actor,
message, and structured `fields` (`actor_type`, `actor_id`, `transport`,
`resource_type`, `resource_id`, `outcome`). The `transport` is `rest`, `mcp`,
`oidc`, or `declarative`, so you can separate human, agent, SSO, and
configuration-driven changes.

```bash
vulnfrog audit --action policy.update --limit 50 --json
vulnfrog audit --actor ops@example.com --since 24h
vulnfrog audit --action auth.sso.login
vulnfrog audit --action auth.sso.denied
```

Every SSO attempt appends a secret-free `auth.sso.login` or `auth.sso.denied` event:
action, actor, transport, issuer/subject, mapped role, and outcome — never tokens,
authorization codes, assertions, or client secrets. There are no SQLite auth tables.

Query the same trail over REST at `/api/v1/audit` or through the `query_audit_log`
MCP tool. Audit events flow through the same Parquet, S3, or ClickHouse store as
security logs and runtime telemetry, so retention, backup, and air-gap handling are
identical. See [OPERATIONS.md](OPERATIONS.md#log-storage-and-retention).

Governance audit events are SHA-256 hash-chained per workspace in SQLite's
`governance_chain` table, which stores only 32-byte hashes (`payload_hash`,
`prev_hash`, `entry_hash`) and chain metadata — there are **no raw audit log
tables in SQLite**. The `delivery_outbox` table transiently holds complete
scrubbed audit delivery payloads until confirmed written to the external log
store (at which point the payload is cleared immediately) or pruned. Verify
chain integrity and optionally anchor an external checkpoint
(`<seq>:<hash>`, `<workspace_id>:<seq>:<hash>`, or a saved `--json` checkpoint
file) with:

```bash
vulnfrog audit verify
vulnfrog audit verify --json
vulnfrog audit verify --checkpoint <seq>:<hash>
```

The same check is available at `GET /api/v1/audit/verify` (requires
`logs:read`; optional `checkpoint` query parameter) and through the
`verify_audit_log` MCP tool (among the server's 38 MCP tools). For S3 and S3-Parquet
log stores, verification covers the local query mirror of the archive.

## Security notes

- Set a strong `session_secret` of at least 16 bytes (32+ recommended;
  `openssl rand -hex 32` yields 32 bytes) and `cookie_secure: true` behind HTTPS.
  Session cookies back the browser consent, device-approval, and invite pages;
  API and MCP clients should use OAuth tokens or API keys. The same 16-byte HMAC
  minimum applies to webhook alert `secret` values and agent wakeup `secret` /
  `webhook_secret` values when they are set.
- Prefer OIDC SSO with `disable_password_login: true` for human access in regulated
  environments, and keep local bootstrap available over SSH for break-glass.
- Scope API keys to the smallest workspace and permission set. Keys are hashed at
  rest and can be revoked.
- The full invariant matrix and supply-chain gates are in
  [SECURITY_AUDIT.md](SECURITY_AUDIT.md).
