# Vulnfrog Open-Source Covenant

This document records Vulnfrog's permanent commitment to open source, self-hosted parity, and data sovereignty for the `v0.22.0` codebase and every release after it.

## 100% Apache-2.0 Forever, Zero Feature Paywalls

Every Vulnfrog software feature is licensed under the [Apache License 2.0](LICENSE), permanently. There is no split edition: self-hosted Vulnfrog has complete feature parity and zero feature paywalls.

Features shipped today in `v0.22.0` are Apache-2.0 with zero feature paywalls, including:

- OIDC SSO and native SAML 2.0 single sign-on
- SCIM 2.0 provisioning and deprovisioning
- RBAC with multi-workspace isolation
- FIPS 140-3 Go Cryptographic Module builds
- SHA-256 governance audit chain
- Pure-Go CO-RE eBPF runtime detection
- KEV/EPSS triage
- Signed offline advisory bundles
- CycloneDX 1.6 CBOM and PQC posture
- Fleet Crypto Asset Graph and HNDL migration planning (`cnsa_2_0`, `nist_ir_8547`, `eu_dora`)
- Multi-framework compliance packs (`cis_ubuntu`, `cis_rhel`, `cis_debian`, `soc2`, `iso27001`, `pci_dss_v4`, `hipaa`), alongside NIST 800-53, FedRAMP, STIG, OSCAL 1.1.2, POA&M, and signed Continuous Evidence Packs
- Custom detection rules with Sigma and Falco import and shadow replay, plus universal log ingest (Syslog/CEF/LEEF/JSONL/OTLP and local Datadog archives)
- Kubernetes read-only posture and audit scanning, and native OCI image scanning
- OCSF v1.3.0 SIEM export with Splunk HEC, Sentinel, Google SecOps, Datadog, Elastic, and Syslog-CEF sinks
- Bidirectional ticketing (Jira, GitHub, GitLab, Linear, ServiceNow) and signed Slack/Teams ChatOps
- Owned risk acceptance with OpenVEX export and import
- Opt-in cryptographically pinned agent auto-upgrade with Hub mirroring and version drift visibility
- Verified remediation cases and signed closure proofs
- MCP tools and MCP events

Future software capabilities, if implemented (for example HA clustering, which is not shipped in `v0.22.0`), are covered by the same permanent Apache-2.0 commitment and zero feature paywalls.

## The Only Potential Future Commercial Offering

The only potential future commercial offering is an optional hosted or managed solution for teams that prefer not to operate infrastructure themselves.

Self-hosted Vulnfrog retains complete feature parity with zero phone-home and zero vendor telemetry.

## Governance and Contributions

Vulnfrog is community-first and stewarded under Apache-2.0 inbound=outbound licensing. Section 5 of the [Apache License 2.0](LICENSE) covers intentional contributions subject to its explicit exceptions, with no Contributor License Agreement (CLA) granting unilateral proprietary relicensing rights.

Developer Certificate of Origin (DCO) `Signed-off-by` trailers on commits are encouraged practice going forward. Automated DCO CI enforcement is not currently active.

## Zero Telemetry and Data Sovereignty

Vulnfrog has zero vendor telemetry and zero SaaS phone-home. Your posture data, findings, cases, audit chain headers, and configuration stay on infrastructure you control.

Default server advisory lookups are the one outbound default: the server sends installed package names, versions, and ecosystems to `api.osv.dev` for CVE matching, and fetches the CISA KEV catalog and FIRST EPSS scores by CVE ID. Setting `airgap_mode: true` disables all of these lookups in favor of signed offline bundles.

You can verify this behavior yourself:

- [`bench/egress-proof.sh`](bench/egress-proof.sh) traces representative air-gap server and agent flows and fails on non-allowed network destinations. Its scope is specific and documented in [THREAT_MODEL.md](THREAT_MODEL.md).
- [THREAT_MODEL.md](THREAT_MODEL.md) covers trust boundaries, cryptographic verification limits, egress inventory, and prompt-injection defenses.
- [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) records the verified security invariants and test evidence for `v0.22.0`.
- [SECURITY.md](SECURITY.md) explains how to report vulnerabilities privately.
- [vulnfrog.com/trust](https://vulnfrog.com/trust) collects the public trust, covenant, supply-chain, and disclosure resources.
