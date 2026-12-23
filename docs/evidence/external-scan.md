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
  and coverage, and coverage is verified for every assessed ecosystem — an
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
