# External scan evaluation

Vulnfrog can evaluate operator-supplied external scan artifacts without turning
the server into a scanner or an outbound network client.

## Supported inputs

- **Trivy SARIF 2.1.0**: the driver name must be exactly `trivy` (case-insensitive)
  and the report must contain at least one run. Every run must include a
  `results` array (`null` or missing is rejected). Results are matched by
  vulnerability/rule identifier, package metadata taken from purl/properties or
  the result message, and severity. File locations are not used for matching.
  SARIF is treated as untrusted input: bounded streaming validation before
  decoding, no remote `$ref` resolution, and no execution of embedded content.
  Failed invocations, invocations missing `executionSuccessful`, and findings
  with explicitly unknown severity (for example an `UNKNOWN` tag, a
  `security-severity` of `0.0`, or `note` without an explicit `low` severity)
  are surfaced as an incomplete evaluation rather than a pass.
- **CycloneDX** (JSON SBOM/VEX inputs): components, purls, versions, and
  supplied vulnerability records are read as declarative inventory evidence. No
  URL in the document is fetched and external references are not recorded.
  Supplied vulnerability records are evaluated directly. Inventory-only SBOMs
  are queried only against the signature-verified offline advisory bundle;
  unsigned bundles are rejected before querying. Release-qualified ecosystems
  (for example `Debian:11` vs `Debian:12`) are kept distinct for deduplication
  and coverage, and coverage is verified for every assessed ecosystem; an
  ecosystem without a matching advisory marks the result incomplete while still
  reporting findings from covered ecosystems.
- Evaluation is **stateless**: the server never persists raw assessments,
  artifacts, or derived findings. Results are returned to the caller and only a
  governance audit event (decision, effective policy, and report digest; no raw
  report data) is recorded. Evaluation uses the policy supplied in the request
  and, when present, the current verified offline advisory bundle.

## Evaluation boundary

- External artifacts are supplementary evidence. Evaluation never mutates host
  snapshot facts or stored findings; live correlation only returns separate
  match records and a graph overlay.
- An unparsable, oversized, unsupported, or truncated artifact produces an
  explicit error/`unknown` outcome and is never treated as a clean scan.
- Incomplete coverage (failed or malformed scanner invocations, unknown
  severity, skipped SBOM components, unsigned bundle provenance, or an advisory
  bundle missing coverage for any assessed ecosystem) marks evaluation
  incomplete and never passes silently.
- Ingest is purely local and works in `--airgap-mode`; no scanner binary, OSV
  lookup, or webhook is invoked as part of evaluation.

## Workspace policy, exceptions, and standalone scan policy

Workspace `policy.scan_gate` stores the default gate settings shared by the REST
API and CLI:

```yaml
policy:
  scan_gate:
    fail_on: high            # critical | high | medium | low (default: high)
    fail_on_kev: false       # fail on CISA KEV findings
    fail_on_unknown: true    # fail when evaluation is incomplete
    exceptions: []
```

- **Precedence and visited CLI flags.** Evaluation resolves explicit request
  values first, then workspace `policy.scan_gate`, then built-in defaults
  (`fail_on: high`, `fail_on_kev: false`, `fail_on_unknown: true`).
  `vulnfrog scan-gate` inherits the workspace defaults unless a flag is
  explicitly passed; a visited `--fail-on`, `--fail-on-kev`, or
  `--fail-on-unknown` overrides only that field, so `--fail-on-kev=false` or
  `--fail-on-unknown=false` can turn off a workspace `true` for one evaluation.
- **Expiring exact-match exceptions.** `scan_gate.exceptions` holds governed
  `ScanException` entries with `id`, `rule_id`, `package_name`, `ecosystem`,
  `reason`, and `expires_at` (up to 200 entries, expiry at most 365 days ahead,
  no wildcards or regular expressions). An active exception matching the rule,
  package, and ecosystem suppresses that finding's violation and is reported in
  `exceptions_applied`. Exceptions cannot bypass incomplete evaluations or an
  enforced `fail_on_kev` violation. `expires_at` must be in the future at
  validation; expired entries stop suppressing violations (the finding counts
  again) and are omitted from `vulnfrog config export`.
- **Standalone `--policy-file`.** `vulnfrog scan --policy-file <yaml|json>`
  evaluates a local or SSH scan with a bounded policy file (strict YAML/JSON up
  to 64 KiB, read once before collection) without a Hub. Pass bare policy keys
  at the top level without a `policy:` wrapper (such as `cert_warn_days`,
  `cert_high_days`, `compliance_baseline`, `fapolicyd_policy`, and
  `additional_sensitive_ports`); invalid keys or values exit with code `2`.
  Network advisory lookups in `vulnfrog scan` are controlled separately by
  `--offline`: passing `--bundle` alone still queries OSV alongside the bundle
  (`bundle+osv`), so combine `--offline --bundle` to disable network advisory
  lookups completely.

## `scan-gate` exit codes

`scan-gate` evaluates an artifact against caller-supplied policy flags for CI
use:

| Exit code | Meaning |
| --- | --- |
| `0` | Pass: no policy-blocking finding and evaluation completed. |
| `1` | Policy violation: at least one finding matches policy. |
| `2` | Invalid input or CLI usage (malformed JSON, bad flags, unreadable input). |
| `3` | Authentication, transport, or server error. |
| `4` | Incomplete or unsupported evaluation (unknown decision, unsupported format or report version, or fail-closed incomplete result). |

Exit codes `2`, `3`, and `4` are never silently converted into a pass by a CI
wrapper. Scripts should treat any non-zero status as a failed gate and inspect
stderr/stdout to distinguish policy failure (`1`) from input (`2`), transport
(`3`), or incomplete/unsupported evaluation (`4`).
