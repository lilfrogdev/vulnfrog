# Changelog

All notable changes to Vulnfrog are documented in this file.

## [v0.19.2] - 2026-12-22

### Security & Detection Accuracy
- **Atomic governance audit on workspace deletion & bounded MCP stream IDs (#39):** Committed workspace deletion, `governance_chain` append, and durable `delivery_outbox` insertion atomically in one transaction (`DeleteWorkspaceWithAudit`), with surviving-workspace fallback and redacted actor/hashed workspace identifiers for API-key and single-membership deletions; enforced a 256-byte cap on raw and reflected JSON-RPC / `events/stream` request IDs (`-32600 Invalid Request`, `id: null`) to prevent SSE heartbeat amplification.
- **Firewall exposure, PQC certificate validation, VPN socket ownership & critical CVE posture (#40):** Scoped nftables, iptables, UFW, and analyzer `"on <iface>"` restrictions strictly to private interfaces so public-interface allow rules remain classified as Internet-exposed; enforced exact NIST FIPS 204/205 OID allowlists (`.17..31`), DER structure, and exact public-key/signature byte lengths before marking certificates PQC signature-ready; added targeted `/proc/<pid>/fd` inode verification for VPN daemons (`tailscaled`, `wireguard-go`, `boringtun`) beyond the 512-PID scan cap and removed blind host-wide attribution/suppression of ownerless `udp/41641` listeners; guaranteed a non-zero minimum posture penalty for open critical unfixable CVEs.
- **Test stability (#38, #41):** Eliminated timing races in S3 Parquet background reconciler and concurrent multi-workspace upload tests.

### Upgrade Notes
- **Drop-in patch release:** No database schema migration (`v18` unchanged).

## [v0.19.1] - 2026-12-21

### Security & Highlights
- **Wakeup MCP token delegation, revocable sessions & OAuth registration hardening (#35):** Enforced full read-permission delegation checks and atomic live mint-time re-verification on `include_mcp_token: true` wakeups across REST, MCP, and declarative config; added server-side `auth_sessions` revocation (schema v18) on logout, password change, and member removal with `http.CrossOriginProtection` on cookie-backed mutations; tightened `POST /oauth/register` with a 16 KiB body cap, field/URI bounds, a persistent dynamic client quota, stale unused dynamic client pruning, and atomic device-code exchange.
- **Host pairing tenant isolation & installer transport hardening (#36):** Added workspace-bound pairing (`--workspace` / `VULNFROG_WORKSPACE`), SQL-level workspace filtering and atomic approval/rejection to prevent cross-workspace enumeration or hijacking of unbound agent pairings, and HTTPS-only plus anti-downgrade redirect enforcement across `/install.sh`, `scripts/install.sh`, and `scripts/install.ps1` (allowing plaintext HTTP mirrors only when pinned with an independent `--sha256`).
- **Toolchain & dependency security (#34):** Upgraded Go `1.26.2 → 1.26.12` (resolving 31 Go stdlib `govulncheck` CVEs while keeping `GOFIPS140=v1.0.0` CMVP #5247) and `golang.org/x/net v0.63.0 → v0.64.0` (`GO-2026-7051`, `GO-2026-7052`).
- **Site crawler & discovery files (#33):** Added `robots.txt`, dynamic `sitemap.xml`, `llms.txt`, and a branded `404` page to `vulnfrog.com`.

### Upgrade Notes
- **Automatic schema migration (v18):** Existing databases migrate automatically to add `auth_sessions`, wakeup delegator provenance columns on `agent_wakeups`, and `is_dynamic` on `oauth_clients`.
- **Browser sessions & token-bearing wakeups:** Existing stateless `vf_session` browser cookies issued before `v0.19.1` require a fresh sign-in; legacy `include_mcp_token: true` wakeups fail closed on token minting until re-saved by a principal holding full delegated read permissions.
- **Multi-workspace agent pairing:** Multi-workspace hubs require `--workspace <id>` / `VULNFROG_WORKSPACE` when starting a pairing (automatically embedded in generated install commands).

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
