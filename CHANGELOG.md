# Changelog

All notable changes to Vulnfrog are documented in this file.

## [v0.19.0] - 2026-12-20

### Highlights
- **MCP Events (`SEP-3415`, `io.modelcontextprotocol/events`) (#29, #31):** Added dual-revision MCP protocol negotiation (`2025-03-26` + `2026-07-28`), durable workspace signal storage (`mcp_signals` / `mcp_signal_heads`, schema v17) emitting five high-signal security events (`runtime.detected`, `fim.changed`, `attack_path.opened`, `cve.kev`, `finding.critical`) with ID-only `<= 1 KiB` payloads, `server/discover`, `events/list`, `events/poll` with AES-256-GCM cursors, and authorized `events/stream` live SSE push with live re-authentication, bounded stream quotas (8/principal, 64/workspace, 256/server), and a concurrent `vulnfrog mcp` stdio bridge.
- **Compact MCP payloads, multi-workspace visibility & event lifecycle (#28):** Added backwards-compatible `compact: true` / `include_snapshots` / `drift_limit` parameters to `get_fleet_overview`, `get_host_detail`, and `get_compliance_summary`, added RBAC-scoped `other_workspaces` hints on `get_fleet_overview` and `list_hosts`, added stale `logs-ssh-bruteforce` auto-resolution, and added manual finding resolution via `POST /api/v1/findings/{id}/resolve` and `vulnfrog resolve`.
- **Third-party `.deb` CVE accuracy & unfixable posture calibration (#30):** Filtered third-party vendor `.deb` packages (NodeSource, Docker, PGDG, Sury, MariaDB, Percona, plus Ubuntu container distro inference) out of Ubuntu/Debian distro OSV queries while retaining air-gap and zero-day matching. Updated `fixed=None` OS CVEs with honest remediation guidance and calibrated monotonic posture scoring.
- **Runtime detection tuning, scoped glob allowlists & agent ergonomics (#27, #30):** Narrowly exempted verified root Ubuntu maintenance activity (`needrestart`/`debconf`/`update-motd`) and routine root plumbing from noisy runtime false positives, added rule-scoped and single-segment glob `policy.runtime_allowlist` matching, marked non-Docker hosts `docker`/`container_packages` as N/A, tolerated minority EACCES on `stale_libraries`, attributed Tailscale `udp/41641`, fixed `agent_uptime_seconds` zero-reset on reboot, staged `vulnfrog-agent upgrade --dry-run` in temp dir for non-root use, added `SIGHUP` on-demand snapshot push, and added soft `After=tailscaled.service` systemd ordering.

### Upgrade Notes
- **Automatic schema migration (v17):** Existing databases migrate automatically to add `mcp_signal_heads` and `mcp_signals` for durable MCP event cursors and live streaming.
- **MCP Events opt-in:** Existing `2025-03-26` MCP clients continue working unchanged; clients negotiating `2026-07-28` can discover, poll, and stream security events with existing workspace and read RBAC permissions.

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
