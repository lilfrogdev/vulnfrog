# Changelog

All notable changes to Vulnfrog are documented in this file.

## [v0.18.0] - 2026-12-17

### Highlights
- **Tamper-evident governance audit chain (#25):** Added a cryptographically hash-chained SQLite digest ledger (`governance_chain`, schema v16) that stores only 32-byte SHA-256 digests while keeping raw audit payloads outside SQLite. Unified REST, OIDC, MCP, declarative reconciliation, demo seeding, and outbox replay through one audit service, and added `GET /api/v1/audit/verify`, `vulnfrog audit verify [--checkpoint]`, and the 38th MCP tool `verify_audit_log`.
- **Fail-closed ECDSA P-256 signed offline bundles (#24):** Air-gap advisory bundles now verify detached `<bundle>.sig` signatures against an operator-pinned public key (`--bundle-pubkey`, `VULNFROG_BUNDLE_PUBKEY`, or `server.offline_bundle_pubkey`) before parsing at startup and hot reload. Added local `vulnfrog bundle keygen`, `vulnfrog bundle sign`, and `vulnfrog bundle verify` subcommands.
- **Evidence-based split PQC readiness & compliance clarity (#23):** Split cryptographic posture into three dimensions—`kex_ready`, `signature_ready`, and `library_ready`—with DER OID extraction for FIPS 204/205 (ML-DSA / SLH-DSA) and OpenSSH directive handling across REST, MCP, CLI, and HTML reports. Clarified CNSA 2.0 transition visibility and FedRAMP-ready / Agency ATO evidence positioning.
- **FIPS 140-3 runtime introspection & accuracy (#21):** Surfaced live `crypto/fips140` status (`fips_enabled`, `fips_enforced`, `fips_module_version`) across `/health`, `vulnfrog version`, `vulnfrog doctor`, `vulnfrog login`, HTML reports, and agent logs, with accurate Go Cryptographic Module v1.0.0 (CMVP #5247) and default `fips140=on` production guidance.
- **Supply-chain hardening (#22):** Enabled byte-for-byte reproducible Go binaries (`SOURCE_DATE_EPOCH` + `make verify-reproducible`), per-binary CycloneDX 1.6 SBOMs (`*.cdx.json`) for all 10 release binaries, an evidence-backed OpenVEX v0.2.0 pipeline (`security/vex.json`), and SLSA v1.0 Build L2 provenance documentation.
- **Web UI, site & docs redesign (#17, #19, #20):** Redesigned the zero-JS OAuth/MCP consent, device login, and offline HTML fleet report pages to match Vulnfrog's light/dark design system, launched the new `vulnfrog.com` landing page and foldered `/docs`, and added `SECURITY.md` (`team@vulnfrog.com`).

### Upgrade Notes
- **Signed air-gap bundles:** Air-gap servers configured with `--offline-bundle` now require a valid detached `<bundle>.sig` and pinned `--bundle-pubkey` before starting (`vulnfrog bundle keygen` + `vulnfrog bundle sign`). Bundle-free air-gap mode and unsigned online bundles (with a startup warning) remain supported.
- **Automatic schema migration (v16):** Existing databases migrate automatically to add the governance digest ledger; pre-upgrade audit logs remain queryable and are reported separately as `legacy_unverified_count` by `vulnfrog audit verify`.
- **MCP surface:** Total MCP tools increased from **37 → 38** with `verify_audit_log` (`logs:read`).

## [v0.17.1] - 2026-12-15

### Fixed
- Canary policy validation, catch-all firewall rule detection, kernel OSV filtering, onboarding clarity, and OSV concurrency test reliability (#16, #18).
