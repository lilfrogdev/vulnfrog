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
