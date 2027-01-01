# Authentication, SSO & RBAC

Vulnfrog is headless, so every interactive and machine identity is explicit: OAuth
2.1 for MCP clients and the CLI, RFC 8628 device flow for terminals, API keys for
automation, optional OIDC SSO for humans, and SCIM 2.0 provisioning and
deprovisioning. All of it is workspace-scoped and audited.

## Contents

- [Authentication mechanisms at a glance](#authentication-mechanisms-at-a-glance)
- [Initial bootstrap and HTTP setup](#initial-bootstrap-and-http-setup)
- [OAuth 2.1 authorization server](#oauth-21-authorization-server)
- [Device flow (RFC 8628)](#device-flow-rfc-8628)
- [API keys](#api-keys)
- [OIDC single sign-on](#oidc-single-sign-on)
- [SCIM 2.0 provisioning and deprovisioning](#scim-20-provisioning-and-deprovisioning)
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
| Agent host token (`vfa_` prefix) | `vulnfrog-agent` | Until rotated or revoked; `vulnfrog hosts rotate-token` and `vulnfrog hosts revoke-token` replace or revoke tokens without re-enrolling (overlap grace 60s to 3600s) |
| Session cookie | Zero-JS consent, device-approval, and invite pages | 7 days |
| OIDC SSO | Okta, Entra ID, Google, Keycloak, Authentik | Provider session + Vulnfrog token |
| SCIM 2.0 bearer token (`vf_scim_` prefix) | Identity-provider provisioning clients | Until expired or revoked |
| Delegated JIT MCP grant (`vfg_` prefix) | Subagents and child MCP clients minted by a user, API key, or OAuth caller | Short TTL (default 5m, maximum 15m), single-use by default or bounded `max_uses` |

`v0.23.0` removes the pre-1.0 hand-rolled SAML 2.0 service provider. OIDC SSO, OAuth 2.1 (PKCE and Device Flow), SCIM 2.0 provisioning and deprovisioning, and RBAC remain supported in 100% Apache-2.0 Core with zero feature paywalls; see [CORE-COMMITMENT.md](../CORE-COMMITMENT.md).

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

Startup also validates configured admin bootstrap. If
`VULNFROG_ADMIN_EMAIL` / `VULNFROG_ADMIN_PASSWORD` (or `server.admin_email` /
`server.admin_password`) are set and bootstrap fails for a real reason, the
server exits non-zero instead of starting without an admin. An already
initialized database makes the same configuration an idempotent no-op.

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
- OAuth client configs need only the URL: no key and no headers.
- Host agent tokens are not valid for MCP; use a user key or OAuth token.
- Revoked OAuth artifacts are pruned automatically; the server keeps a short
  revocation window so replay is rejected before cleanup.

Both discovery documents advertise only `read`, `write`, and `admin` in
`scopes_supported`. This keeps authorization URLs short for clients that
request every advertised scope. Clients can still explicitly request any
fine-grained permission, such as `hosts:read` or `findings:read`, at
`/oauth/register`, `/oauth/authorize`, and `/oauth/device`.

### Choose a permission level

On the consent page (`/oauth/authorize`) or device page (`/oauth/device`),
choose a workspace and a permission level, then click **Authorize**.
Selecting a card only changes the selection. Both forms work without JavaScript.

| Permission level | `preset` | Grants |
| --- | --- | --- |
| **Read-only Triage** (recommended) | `readonly` | Requested permissions ending in `:read`. This excludes `compliance:export`. |
| **Fleet Operator** | `operator` | Read access and operations such as host enrollment, finding suppression, webhook management, policy updates, and compliance exports. |
| **Custom permissions** | `custom` | Only the permissions checked under **Customize individual permissions**. Review the checked boxes before authorizing. |

The first available level in the table is selected by default. **Deny** cancels
the request. The header summarizes the client's request. **Full workspace
access requested** means the client requested all permissions or omitted
`scope`. The server limits every grant to the requested scopes, the user's workspace role,
and the chosen permission level. It rejects an empty intersection.

Fleet Operator excludes API keys, member, role and workspace administration,
host deletion and moves, and host agent token rotation. For these actions,
choose **Custom permissions** and review **Admin & Destructive**. For example,
**Rotate & revoke host agent tokens** grants `hosts:rotate-token` if your role
allows it.

**Authorize** submits `decision=approve` with the selected `preset`. With
`custom` or no preset, `perm_picker=1` applies the submitted `perm` values.
Without the picker, the server uses the allowed permissions. The server
rejects unknown presets and still accepts the legacy `decision=approve_readonly`
and `decision=approve_operator` submissions.

### OAuth page security

OAuth HTML pages and callback redirects set `Cache-Control: no-store` and
`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';
base-uri 'none'; frame-ancestors 'none'`. HTML pages also set
`X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`.

Login, device, invitation, and status pages add `form-action 'self'`. Invalid
or malformed redirect URIs also get this strict policy. Only consent pages and
redirects for validated callbacks omit `form-action`. Chromium can check the
original form policy on subsequent redirects, including an HTTPS callback's
handoff to a native app. The [`form-action` directive](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/form-action)
has no `default-src` fallback. The server still requires an exact match to a
registered redirect URI.

### CLI bridge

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

### HKDF-SHA256 Stage 1 purpose-separated dual readers

v0.23.0 ships Stage 1 purpose-separated key derivation. Keys are derived from
the configured session secret with HKDF-SHA256 for distinct purposes:

| Purpose | HKDF info |
| --- | --- |
| Session HMAC | `vulnfrog/v2/session-hmac-sha256` |
| OAuth CSRF HMAC | `vulnfrog/v2/oauth-csrf-hmac-sha256` |
| OIDC transaction AES-256-GCM | `vulnfrog/v2/oidc-tx-aes256-gcm` |
| MCP event-cursor AES-256-GCM | `vulnfrog/v2/mcp-event-cursor-aes256-gcm` |

The dual readers accept both the legacy v1 format and the purpose-separated v2
format, so existing session cookies, OAuth CSRF tokens, OIDC transaction state,
and MCP event cursors stay readable after upgrade. Writers remain on v1
throughout v0.23.0: `defaultTokenFormatVersion = tokenFormatV1` in
`internal/auth/local.go:192` still selects legacy v1 writers for new sessions and
tokens, while the v2 writer path remains test-gated for a future release. This
keeps rolling upgrades and rollbacks across v0.23.0 from invalidating live
sessions or tokens. The auth layer fails closed when key initialization is
incomplete.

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

An explicit `--key` or `VULNFROG_API_KEY` overrides saved OAuth tokens; an explicit
`--url` preserves saved OAuth credentials when the origin is unchanged and only
bypasses them when targeting a different origin.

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

### Host agent token rotation

v0.20.0 adds bounded overlapping dual-token rotation for host agent credentials
(`vfa_` prefix) in migration 20, so a host can replace its token without deleting
the host record or losing identity and history. The CLI commands are
`vulnfrog hosts token-status <host-id>`, `vulnfrog hosts rotate-token <host-id>`,
and `vulnfrog hosts revoke-token <host-id>`; the matching REST endpoints are
`GET /api/v1/hosts/{id}/token-status`, `POST /api/v1/hosts/{id}/rotate-token`,
and `POST /api/v1/hosts/{id}/revoke-token`. All require `hosts:rotate-token`,
require HTTPS (or direct loopback plaintext without proxy headers), and send
`Cache-Control: no-store`.

| Mode | Behavior |
| --- | --- |
| `overlap` (default) | Keeps the previous token valid for a grace window of `60s` to `3600s` (default `15m`; CLI `--grace`). A second overlap rotation is rejected while an overlap is active. |
| `immediate` | Replaces the primary token and clears the previous token slot immediately (CLI `--immediate`). |
| `replace_pending` | Replaces an active pending rotation with a new primary token without extending the original grace deadline (CLI `--replace-pending`). |

Revocation targets `previous` (clear the previous token slot) or `all` (clear
both token slots and increment the generation; the CLI requires `--all --yes`
for `all`). Every rotation and revocation uses optimistic concurrency:
REST requires `expected_generation`, the CLI accepts `--if-generation` (and
otherwise reads `token-status` first), and a stale generation returns
`409 Conflict`. `token-status` reports `generation`, `active`, `overlap_active`,
and `previous_valid_until`; the raw new agent token is returned only once by
`rotate-token`, and the CLI requires `--token-out FILE` or `--stdout` rather than
printing it implicitly.

The previous token is automatically retired as soon as the agent authenticates
with the new primary token on a committed heartbeat or snapshot, which records
`host.token.confirm`. The other governance audit events are `host.token.rotate`,
`host.token.revoke_previous`, and `host.token.revoke_all`.

## OIDC single sign-on

Vulnfrog Server ships native OpenID Connect single sign-on for the terminal CLI and
MCP OAuth. It is **pure Go and stdlib-only** (`crypto/rsa`, `crypto/ecdsa`,
`crypto/ed25519`, `crypto/sha256`/`sha512`, `crypto/aes` + `crypto/cipher`, and the
shared `internal/netutil` egress policy) with **zero new `go.mod` dependencies**,
and it is compatible with the CMVP-validated Go Cryptographic Module v1.0.0
(`GOFIPS140=v1.0.0`, default `GODEBUG=fips140=on`). Under the strict
`GODEBUG=fips140=only` mode, a conservative Vulnfrog project policy restricts OIDC
ID tokens to RSA and ECDSA; the Go Cryptographic Module v1.0.0 / CMVP #5247 itself
includes EdDSA. OIDC needs no bundled identity provider and no external auth
service; any standards-compliant OpenID Provider works. SCIM 2.0 provisioning is
documented separately (see
[SCIM 2.0 provisioning and deprovisioning](#scim-20-provisioning-and-deprovisioning)).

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

## SCIM 2.0 provisioning and deprovisioning

SCIM 2.0 (`internal/auth/scim`, `/scim/v2/`) implements RFC 7643 and RFC 7644 for
workspace-scoped user and group lifecycle from an identity provider, in 100%
Apache-2.0 Core with no new dependencies.

- **Discovery and resources.** `/scim/v2/ServiceProviderConfig`,
  `/scim/v2/Schemas`, and `/scim/v2/ResourceTypes` describe the implementation.
  `/scim/v2/Users` supports `GET`, `POST`, `PUT`, `PATCH`, and `DELETE` with
  filtering, pagination, and SCIM `PatchOp` requests (bounded to 100 operations
  and 1 MiB bodies). `/scim/v2/Groups` supports group creation, membership, and
  deletion; group membership maps to Vulnfrog roles through group mappings.
- **Bearer tokens.** Mint a token with `vulnfrog scim tokens create --name <name>`
  (optional `--expires-days <n>`). Tokens use the `vf_scim_` prefix and are stored
  only as SHA-256 hashes with a short display prefix; the raw token is shown once
  at creation. Requests authenticate with `Authorization: Bearer <token>` and
  `Content-Type: application/scim+json`; the token is bound to exactly one
  workspace, so it cannot read or mutate another workspace.
- **Role ceilings.** SCIM-created users and group mappings cannot grant more
  privilege than the workspace allows. Group mappings accept only built-in
  `admin`, `member`, or `viewer` roles (`vulnfrog scim mappings set <group-id>
  --role admin|member|viewer`, or `--role ""` to clear). Mapping updates enforce
  the caller's privilege ceiling and last-owner protections inside a SQLite
  transaction; `members:manage` is required to change mappings.
- **Persistent denial tombstones and atomic revocation.** Deleting or
  deactivating a SCIM user writes a persistent workspace denial tombstone so
  existing access and stale credentials are blocked immediately. Revocation
  invalidates the user's sessions, OAuth tokens, and API keys atomically in one
  SQLite transaction, so a terminated employee loses interactive and machine
  access in the same commit as the SCIM change. Authorized SCIM reprovisioning
  (`POST /scim/v2/Users`) after deletion creates a new SCIM resource ID while
  reusing the underlying internal user ID; deactivated (`active: false`)
  resources require reactivation (`PATCH`/`PUT` `active: true`).
- **CLI.**

  ```bash
  vulnfrog scim tokens list
  vulnfrog scim tokens create --name okta --expires-days 30
  vulnfrog scim tokens revoke <token-id>
  vulnfrog scim mappings list
  vulnfrog scim mappings set <group-id> --role member
  ```

  REST management endpoints are `GET/POST /api/v1/scim/tokens`,
  `DELETE /api/v1/scim/tokens/{id}` (`workspace:manage` for create/revoke,
  `members:read` for list), `GET /api/v1/scim/group-mappings`, and
  `PUT /api/v1/scim/group-mappings/{group_id}` (`members:manage`).
- **Audit.** Token creation/revocation and group role changes append
  `scim.token.create`, `scim.token.revoke`, and `scim.group.role` governance audit
  events to the external log store. SCIM adds no MCP tools: the surface remains
  exactly 48 tools.

## Workspaces and RBAC

Workspaces are many-to-many: a user belongs to any number of workspaces with a
different role in each. Every host, finding, snapshot, suppression, drift event, log
event, FIM baseline, signed webhook, pairing request, policy, API key,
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
| `admin` | Operate the workspace: policy, signed webhooks, enrollment, members |
| `member` | Day-to-day triage, suppression, and read access |
| `viewer` | Read-only posture, findings, compliance, logs, and crypto |

Custom roles compose 22 granular permissions: `hosts:read`, `hosts:enroll`,
`hosts:delete`, `hosts:move`, `hosts:rotate-token`, `findings:read`,
`findings:suppress`, `compliance:read`, `compliance:export`, `compliance:policy`,
`logs:read`, `fim:read`, `runtime:read`, `alerts:read`, `alerts:write`,
`members:read`, `members:manage`, `roles:manage`, `keys:manage`,
`workspace:manage`, `cases:link_change`, and `scans:evaluate`.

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
`runtime:read`, `alerts:read` (signed webhook and delivery history listing),
`alerts:write` (webhook mutations and tests), and `members:read`. Legacy scopes expand to the
same catalog (`read` → all read permissions, `write` → read plus write, `admin` → all
permissions).

### Host agent token rotation permission

`hosts:rotate-token` gates the host agent token status, rotation, and revocation
surfaces: `GET /api/v1/hosts/{id}/token-status`,
`POST /api/v1/hosts/{id}/rotate-token`, `POST /api/v1/hosts/{id}/revoke-token`,
and `vulnfrog hosts token-status|rotate-token|revoke-token`. It is granted to the
built-in `owner` and `admin` roles, grouped under **Admin & Destructive** as
**Rotate & revoke host agent tokens** on the OAuth consent page, and explicitly
excluded from `member`, `viewer`, the legacy `write` API-key scope, and the
`Fleet Operator` OAuth consent preset. A custom role or API key can grant it
explicitly. A client that needs it must use **Custom permissions**
and hold the permission in workspace RBAC.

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

### Transactional privilege hierarchy

Role edits, membership changes, and invites enforce actor-privilege hierarchy
inside a single SQLite `BEGIN IMMEDIATE` transaction (`withImmediateTx`). The
actor's live permissions are re-resolved from the database inside that
transaction for sessions, OAuth tokens, and API-key scopes. The caller must hold
`members:manage` or `roles:manage` and cover both the target's current
permissions and the proposed permissions (`permCovers`). Invite creation and
revocation check the invited role's permissions in the same transaction, and
invite acceptance rechecks expiry, role validity, and last-owner protection
atomically. Role permission expansion is rejected while unexpired pending
invites use that role, and member demotion or removal checks the last-owner
invariant in the same transaction. Concurrent demotions or promotions therefore
cannot race a caller into granting more privilege than they hold or bypass
last-owner protection.

### Workspace resolution and isolation

The effective workspace comes from the token, the `X-Workspace-ID` header, the
`workspace` query/argument, or the CLI `--workspace` flag (and `VULNFROG_WORKSPACE`).
API keys and workspace-pinned OAuth tokens cannot read or write another workspace;
cross-workspace requests are rejected. Multi-workspace OAuth tokens may target
another workspace through the `workspace` argument on MCP tools; host agent tokens
are always pinned to their host and workspace.

### Delegated just-in-time MCP grants

Delegated JIT MCP grants let a primary caller mint a short-lived child token
(`vfg_` prefix) for a subagent instead of sharing a broad OAuth token or API key.
The child token is accepted only on `/mcp` (and on the delegation mint endpoint),
never on general REST API routes, and is stored hashed at rest. A grant is
strictly attenuated relative to its parent:

- **Attenuated scope.** `allowed_tools` is a subset of built-in MCP tools only,
  `allowed_perms` is a subset of the parent's effective and token permissions, and
  `resource_scope` narrows `host_ids` and `case_ids`; a child cannot drop a parent
  filter or widen a scope. Child grants must list at least one tool or resource
  filter, and plugin tools/resources are unavailable to delegated grants.
- **Depth and expiry.** Grants start at depth 1 and can be narrowed further up to
  depth 4. TTL defaults to 5 minutes and cannot exceed 15 minutes or the parent's
  expiry. Root permissions, API-key/OAuth scopes, key expiry, workspace
  membership, and SCIM denials are re-checked on every use.
- **Use limits.** Grants are single-use by default (`single_use: true`,
  `max_uses: 1`); callers can request a bounded `max_uses` up to 100. A child's
  `max_uses` cannot exceed the parent's remaining uses, and a single-use parent
  forces single-use children. Every allowed action consumes one use across the
  whole ancestor chain atomically.
- **Method and resource enforcement.** Delegated grants may call only
  `initialize`, `ping`, `server/discover`, `tools/list`, `tools/call`, and
  `resources/read`. `tools/list` is filtered to allowed tools. Tool arguments
  are validated against the resource scope (`host_id`/`case_id` filters), and
  `suppress_finding` is denied when a resource scope is set. Resource reads are
  limited to case summary, evidence, and proofs for scoped cases and host risk
  graphs for scoped hosts, and `vulnfrog://lessons` is explicitly denied.
- **Cascade revocation.** Revoking a grant recursively revokes all descendant
  grants and records both the direct `revoked` and descendant
  `cascade_revoked` receipts. Revoked, expired, exhausted, or invalid ancestors
  deny the whole chain. Callers with `keys:manage` can list and revoke grants
  across the workspace; other callers are limited to grants they own.

Manage grants from the CLI (mutating commands return the one-time token only at
mint time):

```bash
vulnfrog grants create --subject reviewer --tool list_findings --tool get_case \
  --perm findings:read --host host-123 --case case-456 --ttl 5m
vulnfrog grants list --subject reviewer --active-only
vulnfrog grants revoke dgt_abc123 --reason "task complete"
vulnfrog grants receipts --root dgt_root123 --event denied --limit 50
```

`create` accepts `--subject` (required), repeatable or comma-separated `--tool`,
`--perm`, `--host`, and `--case`, `--ttl` (Go duration) or `--expires-at`
(RFC3339), `--single-use` (default true), and `--max-uses`. Passing
`--single-use=false` requires `--max-uses` above 0, and `--single-use=true`
cannot be combined with `--max-uses` greater than 1. `list` filters by `--root`,
`--parent`, `--subject`, and `--active-only` with `--limit` (1-500) and
`--offset`. `receipts` filters by `--grant`, `--root`, `--child`, `--event`,
`--tool`, and `--outcome` with `--limit` and `--offset`. The REST surface is
`POST /api/v1/delegation/grants`, `GET /api/v1/delegation/grants`,
`DELETE /api/v1/delegation/grants/{id}`, and `GET /api/v1/delegation/receipts`.
Case-scoped webhook tokens and host agent tokens cannot mint grants.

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
| Snapshot runtime-sensor facts, runtime findings, and `runtime_overseer` watchdog status | `runtime:read` |
| Log-category findings | `logs:read` |

The four built-in roles (`owner`, `admin`, `member`, `viewer`) retain full read
visibility. A narrow custom role, or a downscoped OAuth token or API key, that
holds only `hosts:read` receives core host metadata and tags with empty findings,
drift, attack-surface, and snapshot sections. The server does not run the
underlying queries for those hidden sections, so this is an authorization boundary
rather than response filtering after the fact.

## Governance audit log

Write operations through the REST API, MCP server, OIDC SSO, and declarative
reconciliation append structured audit events to the external log store: there
are **zero raw audit tables in SQLite**. High-impact operations such as workspace
deletion and host agent token rotation, confirmation, and revocation commit their
governance chain digest and delivery outbox entry atomically in the same SQLite
transaction as the state change; other writes (including member and role updates)
commit first and then record the audit event, logging a warning if the audit
write fails rather than rolling back the mutation. Events carry `source: "audit"`,
the action (`category`), actor, message, and structured `fields` (`actor_type`,
`actor_id`, `transport`, `resource_type`, `resource_id`, `outcome`). The
`transport` is `rest`, `mcp`, `oidc`, `declarative`, or `agent` (for
`host.token.confirm`), so you can separate human, agent, SSO, and
configuration-driven changes.

```bash
vulnfrog audit --action policy.update --limit 50 --json
vulnfrog audit --actor ops@example.com --since 24h
vulnfrog audit --action auth.sso.login
vulnfrog audit --action auth.sso.denied
```

Every SSO attempt appends a secret-free `auth.sso.login` or `auth.sso.denied` event:
action, actor, transport, issuer/subject, mapped role, and outcome: never tokens,
authorization codes, assertions, or client secrets. SQLite stores authentication,
RBAC, session/OAuth/OIDC, and host-token metadata tables alongside posture
metadata, but not raw audit log events or the audited secrets.

Query the same trail over REST at `/api/v1/audit` or through the `query_audit_log`
MCP tool. Audit events flow through the same Parquet or S3 Parquet store as
security logs and runtime telemetry, so retention, backup, and air-gap handling are
identical. See [OPERATIONS.md](OPERATIONS.md#log-storage-and-retention).

Governance audit events are SHA-256 hash-chained per workspace in SQLite's
`governance_chain` table, which stores only 32-byte hashes (`payload_hash`,
`prev_hash`, `entry_hash`) and chain metadata: there are **no raw audit log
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
`verify_audit_log` MCP tool (among the server's 48 MCP tools). For S3 and S3-Parquet
log stores, verification covers the local query mirror of the archive.

Delegated JIT grants have a dedicated append-only `delegation_receipts` table
recording `minted`, `consumed`, `denied`, `revoked`, and `cascade_revoked` events
with the attenuated scope, tool name, outcome, reason, `governance_seq`, and a
domain-separated SHA-256 `receipt_hash`. Each receipt is appended in the same
transaction as a `delegation.<event>` governance audit entry, so its
`governance_seq` points into the workspace hash chain. Database triggers reject
updates, deletes, replacements, and truncation of receipts in both SQLite and
PostgreSQL; the matching audit event records `resource_type: delegated_grant`,
grant and root IDs, parent/child identities, tool name, outcome, reason, and the
receipt content hash.

## Security notes

- Set a strong `session_secret` of at least 16 bytes (32+ recommended;
  `openssl rand -hex 32` yields 32 bytes) and `cookie_secure: true` behind HTTPS.
  Session cookies back the browser consent, device-approval, and invite pages;
  API and MCP clients should use OAuth tokens or API keys. The same 16-byte HMAC
  minimum applies to unified signed webhook `signing_secret` values when they
  are set.
- Prefer OIDC SSO with `disable_password_login: true` for human access in regulated
  environments, and keep local bootstrap available over SSH for break-glass.
- Scope API keys to the smallest workspace and permission set. Keys are hashed at
  rest and can be revoked.
- The full invariant matrix and supply-chain gates are in
  [SECURITY_AUDIT.md](SECURITY_AUDIT.md).
