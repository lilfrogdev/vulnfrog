# Cryptographic bill of materials (CBOM)

CBOM export uses CycloneDX 1.6 JSON. Its purpose is cryptographic inventory and
CNSA 2.0 transition visibility, not proof that every algorithm in use was seen.

## CycloneDX 1.6 mapping

- `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `version: 1`.
  - `serialNumber` is either the caller-supplied valid lowercase `urn:uuid:...`
    (invalid values are rejected) or, when omitted, a deterministic UUID
    derived by hashing canonical inputs: the export timestamp, host filter,
    tool version, and the sorted canonical JSON of components and
    dependencies. Repeated exports with the same inputs produce the same
    document, including the same serial number.
  - `metadata.timestamp` is the export timestamp (caller-provided or build
    time), not a per-asset observation time.
- Each cryptographic asset is a `component` with `type: "cryptographic-asset"`
  and a stable `bom-ref` derived from host identity + asset identity (never
  embedding secrets, private keys, or credentials). Installed packages and
  loaded libraries are emitted as `type: "library"` components without
  `cryptoProperties`.
- `cryptoProperties` records the asset type (algorithm, certificate, protocol),
  primitive/parameter set where known (unrecognized algorithm names use the
  valid CycloneDX fallback primitive `unknown` rather than a guessed
  primitive), and protocol properties for TLS/SSH endpoints (protocol version,
  cipher suites, key-exchange group, leaf key and signature algorithms,
  expiry).
- Provenance is expressed through component properties, not per-asset
  observation timestamps:
  - `vulnfrog:host_id` and host readiness/capability properties are attached to
    each host's assets.
  - `vulnfrog:observation_basis` is `negotiated` for TLS key exchange,
    `observed` for parsed public certificate/signature/key algorithm evidence
    and TLS protocol assets, and `configured` for SSH key-exchange lists.
  - `vulnfrog:evidence_basis` on library components is `installed` for package
    inventory, `loaded` only when loaded-library ownership is verified against a
    unique matching installed package, and `loaded_unverified` otherwise
    (including deleted, incomplete, ambiguous, or non-allowlisted ownership).
  - `unknown` values are omitted or marked accordingly, not guessed.
- Failed TLS probes are counted in metadata/host coverage properties and
  excluded from certificate and protocol assets. No private key material,
  keystore secret, or full certificate chain dump is included beyond public
  metadata needed for inventory; text fields are scrubbed and length-bounded.

## PQC readiness: observed versus configured

Readiness is reported as transition visibility with explicit basis:

- **Observed / negotiated**: TLS ML-KEM hybrid groups (`X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) from live endpoint probes, and
  certificate/key algorithm evidence from parsed public certificates. These are
  endpoint-level probe observations, not proof that every host process or
  connection uses the algorithm.
- **Configured**: OpenSSH PQC key exchange advertised in `sshd` configuration is
  host configuration evidence until a negotiated handshake is observed. The
  CBOM marks SSH algorithm assets `observation_basis: "configured"`.
- **Capability**: authoritative package inventory showing a PQC-capable library
  version (for example OpenSSL `>= 3.5` or Go `>= 1.24`) is capability only; it
  does not prove negotiation or use.
- Skipped, partial, unavailable, or non-authoritative collection remains
  `unknown` and is excluded from readiness denominators rather than counted as
  unready or ready.

Classical leaf keys signed by an ML-DSA issuer are not leaf ML-DSA readiness;
issuer signature algorithm and leaf public-key algorithm are tracked separately.

## Fleet Crypto Asset Graph (`vulnfrog crypto graph`)

`v0.21.0` adds a Fleet Crypto Asset Graph on top of the same CBOM evidence.
`vulnfrog crypto graph [--tag k=v] [--json]` (REST `GET /api/v1/crypto/graph`)
returns deterministic nodes and edges for hosts, negotiated TLS endpoints, loaded
crypto libraries, crypto-capable packages, and trust anchors, plus per-host
readiness for KEX, signatures, libraries, and protocols. Node IDs use
length-prefixed deterministic hashing, and edges encode ownership/use relations
between hosts and crypto assets.

Readiness honesty carries over from the CBOM and split PQC dimensions: only
`complete`, authoritative, fresh, non-truncated collector evidence can establish
ready or not-ready states. Skipped, partial, stale, non-authoritative, or
unavailable evidence remains `unknown` (nullable booleans/policy results), never
silently upgraded. File-sourced certificates are not treated as negotiated TLS
metadata, and unknown ciphers/algorithms stay unknown.

## HNDL migration planner (`vulnfrog crypto plan`)

`vulnfrog crypto plan --policy cnsa_2_0|nist_ir_8547|eu_dora` (REST
`GET /api/v1/crypto/plan`) turns the graph into a ranked harvest-now-decrypt-later
(HNDL) migration plan. Supported policies are:

- `cnsa_2_0`: CNSA 2.0 transition timeline.
- `nist_ir_8547`: NIST IR 8547 deprecation/transition milestones.
- `eu_dora`: EU DORA operational-resilience crypto expectations (advisory
  heuristics remain unknown where evidence is insufficient).

Each host receives an urgency tier/score, exposure state
(`confirmed_public`, `inferred_public`, `internal`, or `unknown`), policy
compliance (`true`, `false`, or `null` when unproven), HNDL factors, ranked gaps,
and ordered remediation steps. Long-lived or public-facing policy gaps receive
higher urgency, but the plan is prioritization guidance, not a regulatory
certification.

## Signed Continuous Evidence Packs

`vulnfrog compliance evidence-pack --out evidence.tar.gz [--frameworks
cis_ubuntu,cis_rhel,...] [--sign-key <pem>] [--source-pubkey <pem>]
[--include-verified] [--tag k=v]` builds a bounded compressed archive containing
framework evaluations and supporting host/finding/CBOM/closure evidence plus a
deterministic canonical `manifest.json` (schema `vulnfrog.evidence_pack.v1`)
listing every entry's path, SHA-256, and size. Signing requires a configured Hub
signing key or a local `--sign-key <pem>` (`--source-pubkey <pem>` requires
`--sign-key` and verifies the Hub's source signature before local re-signing).
When signed, the manifest digest (`vulnfrog.evidence_pack.v1\x00` + SHA-256 of
the manifest) is signed with `ECDSA-P256-SHA256-DER` (randomized ECDSA signature)
and written to `manifest.sig` (schema `vulnfrog.evidence_pack_sig.v1`).

`vulnfrog compliance verify-pack <file.tar.gz> --pubkey <pem>` verifies archive
bounds, every entry hash, manifest consistency, and the ECDSA signature against
the supplied public key, failing closed on missing, invalid, or mismatched
signatures. Verifying an unsigned pack requires `--allow-unsigned` without
`--pubkey`, and reports `integrity_only` rather than `signed_and_verified`.
Archive extraction enforces compressed/decompressed/entry/count limits and
rejects traversal/symlink entries. A signed pack proves archive integrity and
signature provenance, not regulatory compliance itself.
