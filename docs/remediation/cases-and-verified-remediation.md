# Cases & Verified Remediation

Vulnfrog turns findings into host-scoped remediation **cases** with a
deterministic lifecycle, CI/CD change linking, fresh-evidence verification,
signed offline proofs, case-scoped webhook MCP tokens, and episode-aware signed
webhook delivery.
This document describes the operator workflow and the boundaries that make a
verified closure trustworthy.

## Contents

- [Deterministic case lifecycle](#deterministic-case-lifecycle)
- [CI/CD change linking](#cicd-change-linking)
- [Fresh verification and signed proofs](#fresh-verification-and-signed-proofs)
- [Verified closure exports](#verified-closure-exports)
- [Case-scoped webhook credentials and prompt boundary](#case-scoped-webhook-credentials-and-prompt-boundary)
- [Case lifecycle webhooks, maintenance and storm auto-pause](#case-lifecycle-webhooks-maintenance-and-storm-auto-pause)
- [MCP resources and `detail`](#mcp-resources-and-detail)
- [Cross-model council verification](#cross-model-council-verification)
- [Factory and GitOps remediation loops](#factory-and-gitops-remediation-loops)
- [Security Onion, Elastic export, and DNS log coexistence](#security-onion-elastic-export-and-dns-log-coexistence)
- [OpenHack purple-team verification and companion schema gates](#openhack-purple-team-verification-and-companion-schema-gates)
- [Limitations and operational notes](#limitations-and-operational-notes)

## Deterministic case lifecycle

Cases group active findings on one host around a canonical **case target**.
The case key is a deterministic SHA-256 digest of workspace, host, case kind,
and canonicalized target JSON. Re-scanning the same target maps to the same
case; names, titles, hostnames, and other display text are not identity.

| Case kind | Canonical target fields |
| --- | --- |
| `package` | ecosystem, manager, package name, arch |
| `container_package` | image ID, ecosystem, package name, arch |
| `port` | protocol, port, network namespace, bind scope |
| `ssh` | SSH family/config identity |
| `tls` | TLS source and endpoint |
| `fallback` | finding fingerprint (for families without a dedicated target) |

Resolved findings are excluded from case membership. Suppressed findings remain
grouped in cases for lifecycle and reconciliation tracking, while
open-notification eligibility and alert severity gating are computed strictly
from `open` (non-suppressed) member findings; suppressed-only cases never page
or wake agents. Attack paths are attached to each case they reference without
merging unrelated cases.

Every case carries an `episode` number. There is at most one active case for a
given `(workspace_id, case_key)`. When a closed case's target reappears, the
server opens a **new case with the next episode** and preserves the earlier
episode and its history/proofs.

Reconciliation also stores a `route_inputs_hash` over the case's open finding
routing inputs (finding ID, category, status, severity, and KEV flag, plus host
tags). When an already-notified open case's routing inputs change, or when host
tags, webhook routing, or the policy severity floor change, the server stages a
route recheck so signed webhooks re-evaluate their selectors without opening a
new episode. `route_inputs_hash` is routing
bookkeeping, separate from the frozen member and evidence hashes used for
verification and signed proofs.

### States

| State | Meaning |
| --- | --- |
| `open` | Active case, not yet acknowledged |
| `investigating` | Acknowledged and under investigation |
| `change_proposed` | A linked change is attached, not yet deployed |
| `deployed` | A linked change is marked deployed and is awaiting verification |
| `verification_blocked` | Verification was attempted but fresh evidence or signing was unavailable/untrustworthy; `blocked_reason` records why |
| `verified` | All frozen predicates passed against fresh, authoritative evidence and a signed proof was committed |
| `closed` | Terminal state reached by manual resolution, accepted-risk closure, or auto-close after verification |
| `accepted_risk` | Risk accepted until `accepted_until_ms`; an expired acceptance reopens to `open` on the next reconciliation |

### Manual resolution vs verified closure

- **Manual resolution** closes a case with `resolution_kind` set to `manual`,
  `false_positive`, `mitigated`, or `wont_fix` and records the operator reason.
  It creates **no proof** and does not qualify for verified-closure exports.
- **Verified closure** is written only by the reconciler after a deployed change
  passes fresh verification. It commits an immutable `case_proof`, records
  `resolution_kind=verified`, and transitions directly to `closed` only when
  `server.auto_close_verified_cases` (`VULNFROG_AUTO_CLOSE_VERIFIED_CASES`,
  default `false`) is enabled (otherwise the case remains `verified`).
- Closing or detaching a case revokes its case-scoped webhook MCP tokens. Moving
  a host detaches its cases while retaining historical proofs.

## CI/CD change linking

Linking a change requires the dedicated **`cases:link_change`** permission. It
is separate from `findings:suppress`; do not grant suppression rights to a CI
service just to link remediation changes. Owners/admins have it by default,
members do not, and API keys can be scoped explicitly to `cases:link_change`
(a legacy `write` scope does not silently include it).

### REST API

```http
POST /api/v1/cases/{id}/changes
Authorization: Bearer <api-key-or-oauth-token>
Idempotency-Key: <caller-supplied-key>
Content-Type: application/json

{
  "expected_case_version": 3,
  "kind": "commit",
  "repository_ref": "github.com/acme/platform",
  "change_ref": "abc1234",
  "commit_digest": "sha256:<64 lowercase hex>",
  "artifact_digest": "sha256:<64 lowercase hex>",
  "phase": "proposed"
}
```

- `Idempotency-Key` is scoped to the case. Repeating the same key with the same
  request returns the original change; reusing it with a different payload
  returns an idempotency conflict.
- `expected_case_version` provides optimistic concurrency and rejects stale
  case versions.
- `kind` is one of `commit`, `pull_request`, or `deployment`.
- `commit_digest` must be lowercase hex with a `sha1:` (40 hex) or `sha256:`
  (64 hex) prefix. Optional `artifact_digest` accepts `sha256:`, `sha384:`, or
  `sha512:` lowercase digests.
- `phase` accepts `proposed` or `deployed` (`superseded` is applied internally
  when a newer change supersedes an earlier one). Recording a `proposed` or
  `deployed` change supersedes older changes on the case. Recording a
  `deployed` phase requires deployment metadata, advances the host's evidence
  epoch, and resets the case to `deployed` so only post-deployment evidence can
  verify it.
- The case's active finding membership, frozen predicate set/version, baseline
  snapshot, and member hash are captured at deployment time and form the
  verification baseline.

The CLI equivalent is:

```bash
vulnfrog cases link-change
```

It calls the same endpoint and sends the case ID, request body, and
`Idempotency-Key`.

### Manual state changes

The manual lifecycle endpoints require a strict positive
`expected_case_version` in the JSON body for optimistic concurrency:

```http
POST /api/v1/cases/{id}/acknowledge
POST /api/v1/cases/{id}/resolve
POST /api/v1/cases/{id}/accept-risk
```

CLI `--expected-version` behavior: `vulnfrog cases ack`, `resolve`, and
`accept-risk` auto-fetch the current `case.version` only when
`--expected-version` is omitted, and still send that positive
`expected_case_version` so every API mutation enforces optimistic locking.
Explicitly passing `--expected-version <= 0` is rejected with exit code 2 rather
than being silently replaced by the auto-fetched version. `vulnfrog cases
link-change` requires an explicit positive `--expected-version` and rejects
omitted or non-positive values with exit code 2.

### Generic external links

External ticketing and SOAR bridges can attach their own references to a case
without vendor adapters in core:

```bash
vulnfrog cases links list <case-id>
vulnfrog cases links add <case-id> --provider jira --external-id SEC-42 \
  --external-url https://jira.example.com/browse/SEC-42 --title "SEC-42" --status open
vulnfrog cases links delete <case-id> <link-id>
```

`GET/POST /api/v1/cases/{id}/links` and
`DELETE /api/v1/cases/{id}/links/{link_id}` validate the provider label (1-64
lowercase alphanumeric/`-`/`_`/`.` characters), external ID (up to 256
characters), and `http`/`https` URL (required, up to 2048 bytes, no userinfo or
control characters). Reads require `findings:read`; writes require the
dedicated `cases:link_change` permission. Links are unique per
`(workspace, case, provider, external_id)`, are removed with the case, and are
recorded in the governance audit log.

## Fresh verification and signed proofs

After a deployed change, reconciliation evaluates the frozen predicate set
against the host's latest analyzed snapshot. Verification passes only when all
four gates hold:

1. **Correct target and deployment**: snapshot-origin analysis for the same
   workspace/host, latest and analyzed snapshot current, deployed active change,
   `host_revision` greater than the deployment revision, matching evidence epoch.
2. **Unchanged membership**: current active case member hash equals the frozen
   baseline member hash. Drift blocks verification (`membership_changed`)
   instead of verifying a different set of risks.
3. **Fresh, authoritative evidence**: every required collector is present,
   `complete`, authoritative, coverage version supported, not truncated, not
   carried forward, started at or after deployment (`started_at >= deployed_at`,
   strict post-deployment boundary; clock-skew tolerance applies only to
   future/ingestion timestamps, not pre-deployment relaxation), has valid
   timestamps, and was ingested within the freshness budget.
4. **Passing deterministic predicates and a signing key**: every predicate is
   `passed`; any `failed` or `unknown` result leaves the case in
   `verification_blocked` with a reason code.

The freshness budget is capped at 15 minutes. Workspace
`policy.verification_freshness_minutes` may tighten the gate to `1` through `15`
minutes (default `15`), and the effective budget is the smaller of the policy
value and 15 minutes; policy can never relax verification beyond 15 minutes.

### Deterministic predicate families

| Family | Frozen predicate and pass condition |
| --- | --- |
| `package` (and `container_package`) | All frozen advisory fix requirements for the case member. For every required advisory/package/arch, the package must still be observable and every installed version must compare `>=` the required fixed version using the deterministic ecosystem comparator. Multiple distinct installed versions are ambiguous and block. |
| `port` | The originally exposed port/protocol/namespace/bind-scope is no longer listening on host sockets or Docker container port bindings. Incomplete port-family coverage blocks. |
| `ssh` | The frozen SSH directive has the expected safe value (`permit_root_login`, `password_authentication`, `permit_empty_passwords`, `x11_forwarding`, `max_auth_tries`, or SSH PQC KEX). Ambiguous/unreadable config blocks. |
| `tls` | Every matching observed certificate/endpoint satisfies the frozen requirements: minimum TLS version, no weak key/signature, PQC KEX when required, validity/expiry/self-signed/trust checks, and remaining-validity threshold. Unobserved trust or PQC data blocks rather than guessing. |

`fallback` cases and unsupported rules use an explicit unsupported/unknown
result so they can be tracked and manually resolved, but cannot produce a
verified proof.

### Honest blocking

Verification never treats missing, stale, or legacy evidence as remediation.
Common `blocked_reason` values include:

- `predeployment_collection`, `predeployment_revision`, `evidence_epoch_mismatch`
- `collector_not_authoritative`, `collector_truncated`, `evidence_carried_forward`, `stale_or_skewed_evidence`
- `legacy_collector_report`, `unsupported_coverage_version`, `missing_collector_report`
- `membership_changed`, `snapshot_not_latest_or_unanalyzed`, `non_snapshot_origin`
- `unresolved_fix`, `incomplete_advisory_fixes`, `unsupported_ecosystem`, `unsupported_version_comparator`, `ambiguous_package_identity`, `package_absent_not_proven`
- `incomplete_port_coverage`, `ssh_config_ambiguous`, `ssh_directive_unobserved`, `tls_trust_unvalidated`, `tls_pqc_kex_unobserved`
- `signing_unavailable` when no proof signing key is configured

### Proof signing key

Configure a dedicated ECDSA P-256 private key; do not reuse TLS, session, or
offline-bundle keys:

```yaml
server:
  proof_signing_key_file: "/etc/vulnfrog/proof-signing-key.pem"
```

Equivalent environment variable: `VULNFROG_PROOF_SIGNING_KEY_FILE`. The server
CLI also accepts `--proof-signing-key`. The key file must be a regular file,
bounded in size (64 KiB), containing exactly one PEM block: PKCS#8
`PRIVATE KEY` or SEC1 `EC PRIVATE KEY` on P-256. The key ID is the SHA-256
digest of the canonical SubjectPublicKeyInfo DER. If `proof_signing_key_file`
is explicitly configured but resolves to an empty path, server validation fails
at startup. If it is simply unset, the server runs, but verification is blocked
with `signing_unavailable`; **missing keys never produce unsigned closures**.

### Signed proof and governance commitment

A passing verification produces an immutable proof with:

- Canonical payload schema `vulnfrog.proof.v1`: workspace, case, change, host,
  snapshot, host revision, member hash, evidence hash, predicate version,
  verifier version, observed/verified timestamps, governance event ID, result
  (`passed`), and per-predicate results with hashed evidence references (no raw
  evidence contents or secrets).
- Signature `ECDSA-P256-SHA256-DER` over
  `SHA-256("vulnfrog.proof.v1\0" || canonical_payload_json)`, encoded as
  canonical base64. Predicate/evidence lists are sorted so canonical JSON is
  deterministic.
- Atomic commitment: the proof row, `case.verified` governance audit event, and
  the governance hash-chain entry (`governance_seq` + `governance_entry_hash`)
  are written in one transaction. Proof rows are update/replace protected by
  database triggers; proofs are unique per `(workspace, case, change, snapshot)`.
- Closure/resolve outbox items are committed atomically with verification.

Operators can verify a proof offline with:

```bash
vulnfrog cases verify-proof
```

It checks canonical payload encoding, signature validity against the supplied
public key, signing key ID, and payload hash. Optional governance checkpoint
flags (`--checkpoint-workspace`, `--checkpoint-seq`, `--checkpoint-hash`) must
be supplied together; partial checkpoint flags fail with exit code 2.

Verification output distinguishes three independent facts (also emitted as
JSON booleans):

- `signature_verified`: the canonical payload, payload hash, signing key ID,
  and ECDSA signature are valid against the supplied public key.
- `checkpoint_matched`: a complete governance checkpoint was supplied and the
  envelope's workspace, sequence, and entry hash match it. This is metadata
  matching, not proof that the checkpoint reflects the server's live chain;
  obtaining the checkpoint through a trusted channel remains an operator
  responsibility.
- `governance_receipt_verified`: the envelope carries a `governance_receipt`
  whose `prev_hash`, `event_time_ms`, and `audit_payload_hash` cryptographically
  reproduce the `vulnfrog/audit/v1` governance entry hash. When this is false
  (for example, an envelope without a receipt), the CLI reports that governance
  chain inclusion is not cryptographically verified and does not claim it.

## Verified closure exports

Default POA&M and OSCAL exports keep their existing behavior and exclude
verified closures. Opt in explicitly:

- `GET /api/v1/cases/{id}/proofs`: signed proofs and offline envelopes for a
  case, plus governance receipts where available.
- `GET /api/v1/compliance/poam.csv?include_verified=true`: appends verified
  closure rows with case ID, change reference, verification timestamp, proof
  payload hash, signing key ID, governance sequence, and governance entry hash.
- `GET /api/v1/compliance/oscal.json?include_verified=true`: emits OSCAL 1.1.2
  observations and satisfied findings with Vulnfrog namespace properties
  (`https://vulnfrog.dev/ns/oscal`) for case/change/proof/governance metadata
  and evidence links to `vulnfrog://cases/{case_id}/proofs`.
- MCP resource `vulnfrog://cases/{case_id}/proofs`: the same proof envelopes
  (including governance receipts) exposed over MCP resources/read.

All four (`GET /api/v1/cases/{id}/proofs`,
`GET /api/v1/compliance/poam.csv?include_verified=true`,
`GET /api/v1/compliance/oscal.json?include_verified=true`, and
`vulnfrog://cases/{case_id}/proofs`) require **both** `compliance:export` and
`findings:read`. CSV cells are formula-neutralized and redacted/scoped like
existing exports. Only fully valid proofs (payload hash, signing key ID,
governance sequence/entry hash present) are included.

## Case-scoped webhook credentials and prompt boundary

Unified signed webhooks can wake an external responder with a **case-scoped**
MCP credential. Legacy non-case-scoped webhook tokens fail closed; minting
requires an active case, a live webhook, target resource, and delegator.

### Short-lived tokens

- Tokens use the `vfo_` prefix, default/max TTL **15 minutes**, and are
  non-refreshable (no refresh token or refresh expiry). They carry no scopes or
  permissions; access is only via the case binding. Minting requires
  `include_mcp_token: true` on the webhook and an **HTTPS** destination URL;
  plaintext HTTP destinations are rejected at validation and delivery.
- **Mint-time atomic checks** (`MintCaseWebhookMCPToken`, single transaction):
  verifies the live webhook exists, has token delegation enabled, and matches
  the expected revision and destination URL; the delegator still exists, is
  unexpired, is a workspace member, and covers the required read permissions
  (`alerts:write` plus read-only permissions); the case is active at
  `expected_case_version` (not closed or detached); the live trigger finding
  (`trigger_finding_id`) is active in `case_findings` for the case; the event
  subscription and severity threshold still match; TTL is <= 15 minutes; no
  refresh token or refresh expiry is present; and the resource is the canonical
  `<base_url>/mcp` indicator.
- **Persisted token bindings** on `oauth_tokens`: `case_id`, the webhook
  webhook ID, webhook updated-at, webhook binding hash, and the canonical
  `resource`. The binding hash covers workspace, webhook ID/updated_at/URL,
  delegator identity, case ID, and the resource. Case version, trigger
  finding ID, and delegator identity are validated atomically at mint time and
  are not stored as separate columns on `oauth_tokens`. The only allowed read
  URIs are `vulnfrog://cases/{case_id}` and
  `vulnfrog://cases/{case_id}/evidence`. Every `tools/call` request is denied,
  as are `vulnfrog://cases/{case_id}/proofs` and any resource outside the bound
  case.
- **Access-time live revalidation** (on every authenticated request): verifies
  the token is not revoked/expired; the canonical `/mcp` resource indicator
  matches; the live webhook exists, still has token delegation enabled, and its
  live webhook binding matches the stored updated-at and binding hash; the
  delegator (session/OAuth user or API key) still exists, is unexpired, is a
  workspace member, still has `alerts:write`, and still covers the required read
  permissions; and the bound case and host still exist with the case active
  (not closed or detached). Revocation, case closure or detachment, webhook
  modification, or delegation loss invalidates the token immediately.
- Case tokens are rejected if they attempt to switch workspace via
  `X-Workspace-ID` or `?workspace=`, and cannot use normal permission checks.

### Delivery and prompt-injection boundary

- The token is delivered only out-of-band in the `X-Vulnfrog-MCP-Token` request
  header. It is never placed in the webhook body, prompt, stored delivery record,
  or delivery outbox payload. Outbox retries remint a fresh token.
- Test deliveries (`vulnfrog webhooks test`, `POST /api/v1/webhooks/{id}/test`,
  and `test_webhook`) never mint an MCP token, even when `include_mcp_token` is
  set, and token-bearing webhooks require an HTTPS destination URL.
- Prompt templates accept only the trusted server-controlled placeholders:
  `{{case_id}}`, `{{resource_uri}}`, `{{severity}}`, `{{event}}`,
  `{{workspace_id}}`, and `{{mcp_resource}}`. Host/finding-controlled values
  such as titles, hostnames, descriptions, remediation commands, or
  `{{mcp_token}}` are rejected. Legacy unsafe or unvalidated prompts fall back
  to a safe static default instead of being rendered.
- The MCP URL and resource URI are built from the server's canonical trusted
  base URL, never from host-controlled strings. Finding content is treated as
  untrusted data and scrubbed of secrets before dispatch.

## Case lifecycle webhooks, maintenance and storm auto-pause

### Case lifecycle webhook events

Unified signed webhooks receive case lifecycle events with `event` and a unique
`delivery_id`:

- `case.opened`: new case open (includes the signed payload; respects webhook
  severity threshold and maintenance windows)
- `case.acknowledged`: case acknowledged/investigating
- `case.verified`: verification proof committed
- `case.resolved`: case resolved/closed/detached
- `case.reopened`: a new case episode opened for the same target

Payloads use the webhook's configured `payload_format` (`native`, `compact`, or
`ocsf`). Case-scoped MCP tokens are minted only for eligible case events when
`include_mcp_token: true`; outbox retries remint a fresh token.

### Maintenance windows

Maintenance windows are workspace-scoped with scope `workspace`, `host`, or
`tags` (tag selector map). They are bounded to a maximum duration of **30 days**
and can be cancelled (idempotently). While a host is in an active maintenance
window:

- new webhook triggers are deferred (recorded as `maintenance_deferred`),
- **resolve** notifications and governance/proof delivery are never suppressed.

### Durable storm auto-pause

Each webhook keeps durable storm counters in SQLite (bucket start, count,
paused-until). When a burst reaches the threshold (default **20 case opens in 60
seconds**; the 20th opening and subsequent triggers are suppressed, so a burst of
>20 opens trips the pause), further triggers for that webhook are paused (default
**15 minutes**) and deliveries are recorded as `storm_paused`. Pause state
survives restarts. Storm pausing never blocks `resolve` events or
governance/proof delivery. Because state is per webhook, one noisy destination
cannot silence other webhooks. Workspace `policy.storm` overrides the defaults
per workspace: `window_seconds` (`10..3600`, default `60`), `threshold`
(`2..1000`, default `20`), and `pause_seconds` (`30..86400`, default `900`).

## MCP resources and `detail`

The MCP server exposes case resources over both protocol versions:

- Legacy streamable HTTP: `2025-03-26`
- Modern protocol: `2026-07-28`

Supported resource methods:

- `resources/list`: resources allowed for the caller, including
  `vulnfrog://cases/{case_id}` (and authorized evidence resources for
  case-scoped tokens)
- `resources/templates/list`: URI templates such as the case resource template
- `resources/read`: reads case details/evidence with normal workspace and
  permission scoping; case-scoped webhook MCP tokens are restricted to their
  bound case resource and its `/evidence` resource only

`detail` accepts `summary` or `full` alongside the existing `compact: true`
alias (`compact=true` is equivalent to `detail=summary`; contradictory
combinations such as `detail=full` with `compact=true` are rejected).

- **Supported tools:** `get_host_detail`, `get_fleet_overview`,
  `get_compliance_summary`, and `get_attack_paths`. When `detail` is omitted,
  the tools default to `full`; `detail=summary` returns trimmed
  metadata/summaries marked `"compact": true`, while `detail=full` returns
  complete records.
- **`resources/read`:** accepts `detail: "summary" | "full"` (and
  `compact: true`) for `vulnfrog://cases/{case_id}`,
  `vulnfrog://cases/{case_id}/evidence`, `vulnfrog://cases/{case_id}/proofs`,
  and `vulnfrog://hosts/{host_id}/risk`. `resources/read` defaults to
  `summary` when neither is supplied; `detail=full` returns the complete
  resource payload. The crypto CBOM resource does not accept `detail`/`compact`.

Case-scoped tokens cannot widen reads outside their bound case summary or
evidence resource regardless of `detail` or `compact`, and cannot call tools.

## Cross-model council verification

Multi-agent remediation must not become one model grading its own fix. Run a
bounded council where the implementing agent proposes a change and an
independent skeptic reviews it from a fresh cold session on a distinct model
family. Keep the loop bounded to a maximum of three rounds; if the skeptic has
not withdrawn its objection within that budget, escalate to a human or leave
the case blocked rather than iterating indefinitely.

Dismissal is asymmetric and evidence-gated: the skeptic, not the implementer,
owns the right to drop a finding, and only by attaching fresh, verifiable
evidence (a new snapshot, a fresh post-deployment check, or a signed proof).
The implementing agent may never dismiss a finding, waive a round, or grade its
own fix. Record every round, dissent, and dismissal rationale so the council
trail is auditable alongside the case history.

## Factory and GitOps remediation loops

Automation that links remediation changes from CI or GitOps should use a
dedicated CI identity scoped strictly to `cases:link_change`. Never grant that
identity `findings:suppress`: linking a change and suppressing a finding are
separate trust boundaries, and a compromised CI pipeline must not be able to
silence detections.

Every link call carries `expected_case_version` for optimistic concurrency and
an `Idempotency-Key` so retried pipeline jobs cannot duplicate or reorder
changes. After deployment, independent verification runs again from fresh
post-deployment evidence and, on success, commits an immutable ECDSA P-256
`Proof` (`vulnfrog.proof.v1`). The pipeline never marks a case verified itself;
it only proposes and deploys the change, and the server-side reconciler closes
the loop.

## Security Onion, Elastic export, and DNS log coexistence

Vulnfrog coexists with an existing Security Onion, Elastic, and DNS logging
stack without a JVM. Ingest Suricata EVE, AdGuard, CoreDNS, and
`systemd-resolved` logs directly with runnable commands:

```bash
vulnfrog ingest --format suricata --input /var/log/suricata/eve.json --source suricata
vulnfrog ingest --format dns --input /var/log/adguard/querylog.json --source dns
vulnfrog ingest --format dns --input /var/log/coredns/queries.jsonl --source dns
# systemd-resolved emits transaction/lookup lines only at debug log level (for example, `resolvectl log-level debug`)
journalctl -u systemd-resolved --since "15 min ago" -o json | vulnfrog ingest --format dns --input - --source dns
```

Each `vulnfrog ingest` invocation reads a bounded payload (up to 4 MiB and 5,000
events per call); for `systemd-resolved`, enable debug logging (for example,
`resolvectl log-level debug`) and bound
`journalctl` with `--since` or `-n` so ordinary non-debug journal output does
not silently yield zero DNS events.

For CoreDNS v1.11.3, configure the `log` plugin with a JSON template that omits
`{>time}` (that replacer does not exist in v1.11.3) and account for the
`[INFO] ` prefix that CoreDNS writes on stdout (`{size}` is request bytes and
`{rsize}` is response bytes):

```text
log . "{\"remote\":\"{remote}\",\"proto\":\"{proto}\",\"name\":\"{name}\",\"type\":\"{type}\",\"class\":\"{class}\",\"rcode\":\"{rcode}\",\"size\":{size},\"rsize\":{rsize},\"duration\":\"{duration}\"}"
```

Wire the resulting log lines into the `--input` path above (or a JSONL
shipper); the parser strips the `[INFO] ` (and `[WARNING] ` / `[ERROR] `)
prefix before decoding JSON.

OCSF export and signed webhooks can run side by side with the existing stack.
Pull OCSF events or point a `payload_format: ocsf` signed webhook at a bridge you
control, and attach external ticket URLs through generic case links:

```bash
vulnfrog export ocsf --types finding,runtime,case --format ndjson --out findings.ocsf.ndjson
vulnfrog events --after-id evt_... --format ocsf --out events.ocsf.ndjson
vulnfrog webhooks create --name sec-onion-bridge --url https://bridge.internal/ocsf \
  --payload-format ocsf --min-severity medium
vulnfrog cases links add <case-id> --provider security-onion --external-id CASE-42 \
  --external-url https://security-onion.internal/cases/CASE-42 --status open
```

## OpenHack purple-team verification and companion schema gates

To validate detections end to end, run OpenHack against a staging host that is
monitored by `vulnfrog-agent`, then measure detection quality from the
resulting telemetry. Use the rule health report to review hit rates,
suppression ratios, stale rules, and uncovered signal kinds:

```bash
vulnfrog rules health --file rules.yaml --since 1h
```

Two companion ingest presets remain intentionally omitted until verified
fixtures exist: the **Alderson** JSONL ingest preset and the **OpenHack**
external scan ingest preset. Both are gated on confirmed source-version output
schemas, and OpenHack additionally requires scan-gate compatibility
verification against `cmd_scan_gate.go` before it can be enabled.

## Limitations and operational notes

- **Legacy agents remain usable for detection, not proof.** Agents predating the
  collector coverage/timestamp contract still report snapshots and findings, but
  their evidence is `legacy_collector_report` / `predeployment_collection` and
  cannot verify remediation until the agent is upgraded. `predeployment_*`
  blocks until fresh post-deployment evidence arrives.
- **No signing key, no verified closure.** Verification stays blocked
  (`signing_unavailable`), never downgraded to unsigned success. Key rotation
  changes the signing key ID; retain old public keys to verify historical proofs.
- **Manual resolution is not verification.** Manually closing a case satisfies
  workflow state but does not create a proof or verified export row. If the risk
  is still present, the next reconciliation opens a new episode.
- **`accepted_risk` is time-bounded.** Expiry reopens the case automatically.
- **Verified exports are opt-in.** `include_verified=true` is required; default
  reports remain unchanged, which can omit verified closures until opted in.
- **Verification is evidence- and clock-dependent.** Freshness, deployment
  ordering, and collector authority are enforced against server and collector
  timestamps. Clock skew beyond tolerance blocks rather than passes.
- **Case-scoped tokens are intentionally narrow.** They expire within 15
  minutes, cannot refresh, cannot perform write/authorization actions, are
  invalidated on case closure/move or delegation change, and require an HTTPS
  webhook destination.
- **Prompt rendering is intentionally rigid.** Only the six trusted placeholders
  render; custom host/finding content is untrusted data and fallback prompts are
  static.
