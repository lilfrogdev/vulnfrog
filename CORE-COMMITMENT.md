# Vulnfrog Open-Source Covenant

This document records Vulnfrog's permanent commitment to open source, self-hosted parity, and data sovereignty for the `v0.23.0` codebase and every release after it.

## 100% Apache-2.0 Forever, Zero Feature Paywalls

Every Vulnfrog software feature is licensed under the [Apache License 2.0](LICENSE), permanently. There is no split edition: self-hosted Vulnfrog has complete feature parity and zero feature paywalls.

Features shipped today in `v0.23.0` are Apache-2.0 with zero feature paywalls, including:

- OAuth 2.1, OIDC SSO, and SCIM 2.0 provisioning and deprovisioning
- Delegated single-action JIT MCP grants (`vfg_`, max 15-minute TTL, depth 4) with cascading revocation and immutable governance receipts
- RBAC with multi-workspace isolation
- FIPS 140-3 Go Cryptographic Module builds
- Single-node SQLite and PostgreSQL 16+ multi-replica HA Hub mode (schema `v34` parity) with database-fenced lease and prune coordination
- SHA-256 governance audit chain
- Default-on pure-Go CO-RE eBPF runtime detection with automatic graceful fallback to posture-only mode and explicit opt-out
- Hub-side deterministic eBPF auto-baselining (`learning -> candidate -> active -> frozen`, non-suppressible hard-invariant `CRITICAL` guardrails, poisoning guards, and W9 holdout evaluation gates)
- Runtime Watchdog Overseer for stalled sensors, sustained telemetry drops, and counter resets
- External decoy integrations (`vfd_`, `external_decoy` source) with corroboration-required findings
- Signed subprocess plugin host and 5 first-party zero-dependency signed plugins (`cloud-aws`, `cloud-azure`, `cloud-gcp`, `iac`, `migrate-wazuh`)
- KEV/EPSS triage
- Signed offline advisory bundles
- CycloneDX 1.6 CBOM and PQC posture
- Fleet Crypto Asset Graph and HNDL migration planning (`cnsa_2_0`, `nist_ir_8547`, `eu_dora`)
- NIST 800-53 (19 controls), FedRAMP, STIG, OSCAL 1.1.2, POA&M, CIS Linux benchmarks (`cis_ubuntu`, `cis_rhel`, `cis_debian`) and `cis_kubernetes` with crosswalk control tags, and signed Continuous Evidence Packs unified onto `internal/proof` ECDSA P-256 envelopes
- Custom detection rules with Sigma and Falco import and shadow replay, plus universal log ingest (Syslog, JSON/JSONL, Datadog archives, DNS, Suricata; `external_decoy` reserved for decoy integration ingestion)
- Kubernetes read-only posture and audit scanning, native OCI image scanning, and the Unified Cloud-to-Host Security Context Graph (`vulnfrog cloud import|posture|snapshots`)
- OCSF v1.3.0 export (pull API and CLI), unified signed webhooks (`native`, `compact`, and `ocsf` payload formats), cursor pull events API, and generic case external links
- Owned risk acceptance with OpenVEX export and import
- Opt-in cryptographically pinned agent auto-upgrade with Hub mirroring and version drift visibility
- Verified remediation cases and signed closure proofs
- Exactly 48 built-in MCP tools (plus optional Hub-configured signed plugin `<plugin>_*` tools and authorized `vulnfrog://lessons`, `vulnfrog://cloud/*`, and `vulnfrog://plugins/*` resources) plus MCP Events

## Pre-1.0 Architecture Change Notice (`v0.23.0`)

`v0.23.0` narrows some pre-1.0 surfaces before the 1.0 compatibility freeze. None of these changes moves a feature behind a paywall or into a separate edition, and the Apache-2.0 zero-paywall covenant below still covers the complete self-hosted product.

- **Hand-rolled SAML 2.0 removed.** The custom SAML 2.0 service provider (`internal/auth/saml/`, `/api/v1/saml/*`, `/auth/saml/*`, `vulnfrog saml`, and its SQLite tables) was removed to eliminate custom XML DOM, canonicalization, and XML-DSig attack surface. OIDC SSO, OAuth 2.1 (PKCE and Device Flow), and SCIM 2.0 provisioning and deprovisioning remain 100% Apache-2.0 Core with zero feature paywalls.
- **Outbound integrations consolidated to three API-first primitives.** Hardcoded vendor alert channels, legacy external agent wakeup adapters, vendor SIEM push sinks, hardcoded bidirectional ticketing adapters, and Slack/Teams ChatOps handlers were removed and replaced by:
  1. **Unified Signed Webhooks** (`/api/v1/webhooks`, `vulnfrog webhooks ...`) with HMAC-SHA256 signing, `native`/`compact`/`ocsf` payload formats, routing and storm controls, and an optional 15-minute case-scoped read-only `vfo_` MCP token.
  2. **Cursor Pull Events API** (`GET /api/v1/events`, `vulnfrog events`) plus pull OCSF export (`GET /api/v1/export/ocsf`, `vulnfrog export ocsf`) for airgap-safe pull integrations.
  3. **Generic Case External Links** (`/api/v1/cases/{id}/links`, `vulnfrog cases links ...`) for attaching external ticket URLs, IDs, provider labels, and statuses from any external Jira, Linear, GitHub, ServiceNow, n8n, or SOAR bridge.
- **Thin organization compliance packs, ClickHouse, and extra ingest parsers trimmed.** The thin `soc2`, `iso27001`, `pci_dss_v4`, and `hipaa` compliance catalogs were replaced by crosswalk control tags on the 19 NIST 800-53 controls; the CIS Linux benchmarks (`cis_ubuntu`, `cis_rhel`, `cis_debian`) plus `cis_kubernetes`, NIST/FedRAMP/STIG/OSCAL/POA&M, and signed Continuous Evidence Packs remain. The ClickHouse log-store driver was removed, retaining local Parquet and S3 Parquet. The `otlp`, `cef`, and `leef` ingest parsers were removed, retaining `syslog`, `json`/`jsonl`, `datadog-s3`, `dns`, and `suricata` (with `external_decoy` reserved for dedicated decoy integration ingestion alongside `audit`, `ebpf`, and `runtime`).

Future software capabilities, if implemented, are covered by the same permanent Apache-2.0 commitment and zero feature paywalls.

## The Only Potential Future Commercial Offering

The only potential future commercial offering is an optional hosted or managed solution for teams that prefer not to operate infrastructure themselves.

Self-hosted Vulnfrog retains complete feature parity with zero phone-home and zero vendor telemetry.

## Governance and Contributions

Vulnfrog is community-first and stewarded under Apache-2.0 inbound=outbound licensing. Section 5 of the [Apache License 2.0](LICENSE) covers intentional contributions subject to its explicit exceptions, with no Contributor License Agreement (CLA) granting unilateral proprietary relicensing rights.

Developer Certificate of Origin (DCO) `Signed-off-by` trailers on commits are encouraged practice going forward. Automated DCO CI enforcement is not currently active.

## Zero Telemetry and Data Sovereignty

Vulnfrog has zero vendor telemetry and zero SaaS phone-home. Your posture data, findings, cases, audit chain headers, and configuration stay on infrastructure you control.

Default server advisory lookups are the one outbound default: the server sends installed package names, versions, and ecosystems to `api.osv.dev` for CVE matching, and fetches the CISA KEV catalog and FIRST EPSS scores by CVE ID. Setting `airgap_mode: true` disables all of these lookups in favor of signed offline bundles, blocks outbound signed-webhook delivery, and blocks optional plugin live API egress (propagated via `VULNFROG_AIRGAP_MODE=1` and enforced by each plugin, while manifest `egress_domains` documents declared service endpoints as metadata) while keeping pull events and OCSF export available.

You can verify this behavior yourself:

- [`bench/egress-proof.sh`](bench/egress-proof.sh) traces representative air-gap server and agent flows and fails on non-allowed network destinations. Its scope is specific and documented in [THREAT_MODEL.md](THREAT_MODEL.md).
- [THREAT_MODEL.md](THREAT_MODEL.md) covers trust boundaries, cryptographic verification limits, egress inventory, and prompt-injection defenses.
- [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) records the verified security invariants and test evidence for `v0.23.0`.
- [SECURITY.md](SECURITY.md) explains how to report vulnerabilities privately.
- [vulnfrog.com/trust](https://vulnfrog.com/trust) collects the public trust, covenant, supply-chain, and disclosure resources.
