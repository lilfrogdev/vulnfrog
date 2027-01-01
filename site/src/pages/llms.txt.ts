import type { APIRoute } from "astro";

import { guideGroups } from "@/lib/docs";
import { REPO_URL, SITE_URL } from "@/lib/site";

export const GET: APIRoute = () => {
  const lines = [
    "# Vulnfrog",
    "",
    "> Open-source, agent-native Linux, Kubernetes, and cloud server security (Apache-2.0, FIPS 140-3 Go Cryptographic Module, single-node SQLite or multi-replica PostgreSQL 16+ HA Hub mode, default-on CO-RE eBPF runtime detection with graceful fallback and custom YAML/Sigma/Falco rule validation and backtesting plus Falco shadow replay, Hub-side deterministic eBPF auto-baselining, Unified Cloud-to-Host Security Context Graph with attack paths and Kubernetes/OCI scanning, 5 first-party signed zero-dependency plugins (cloud-aws, cloud-azure, cloud-gcp, iac, migrate-wazuh), CVE/KEV/EPSS triage with OpenVEX risk acceptance, verified remediation with ECDSA P-256 signed closure proofs, CI scan-gate, NIST 800-53, FedRAMP, STIG, CIS Linux and cis_kubernetes benchmarks with crosswalk control tags and signed evidence packs, Fleet Crypto Asset Graph and CycloneDX 1.6 CBOM/PQC posture, universal log ingest (Syslog, JSON, Datadog archives, DNS, Suricata) and Wazuh migration, OCSF v1.3.0 export, unified signed webhooks, cursor pull events, and generic case links, OAuth 2.1/OIDC SSO with SCIM 2.0, delegated JIT MCP grants, declarative config, Parquet/S3 Parquet logs, opt-in pinned auto-upgrade, and 48 built-in MCP tools plus MCP Events).",
    "",
    "## Quickstart",
    `- [Agent & Operator Quickstart (Markdown)](${SITE_URL}/setup.md): Canonical setup instructions for coding agents and operators, including zero-setup read-only \`vulnfrog scan\` over local Linux or remote SSH, push \`vulnfrog enroll ssh\`, and zero-secret pairing.`,
    `- [Quickstart Docs](${SITE_URL}/docs/quickstart): Install the CLI, run an instant scan, deploy the server, and pair your first host.`,
    `- [Documentation Overview](${SITE_URL}/docs): Full guides for OAuth 2.1, OIDC SSO, SCIM 2.0 provisioning, RBAC, and delegated JIT MCP grants; single-node SQLite and multi-replica PostgreSQL 16+ HA storage; Unified Cloud-to-Host Security Context Graph, Kubernetes posture, and native OCI image scanning; default-on CO-RE eBPF runtime detection with graceful fallback, Hub-side deterministic eBPF auto-baselining, and custom YAML/Sigma/Falco rule validation and backtesting plus Falco shadow replay; 5 first-party signed zero-dependency plugins (cloud-aws, cloud-azure, cloud-gcp, iac, migrate-wazuh); universal log ingest (Syslog, JSON, Datadog archives, DNS, Suricata) and Wazuh/Falco/Datadog migration; CVE/KEV/EPSS triage and OpenVEX risk acceptance; NIST/FedRAMP/STIG/CIS Linux and cis_kubernetes compliance evidence, Fleet Crypto Asset Graph, and signed evidence packs; OCSF v1.3.0 export, unified signed webhooks, cursor pull events, generic case links, and scoped host-tag webhook routing; verified remediation cases with ECDSA P-256 signed closure proofs; CI \`vulnfrog scan-gate\` (Trivy SARIF and CycloneDX JSON); fleet CycloneDX 1.6 CBOM and CNSA 2.0 PQC posture; declarative \`vulnfrog config export|validate|apply\`; customizable ConMon SLAs; Parquet and S3 Parquet log storage including Helm backend parity; opt-in pinned auto-upgrade; and MCP references for all 48 built-in tools.`,
    `- [GitHub Repository](${REPO_URL}): Source code, releases, and SBOMs.`,
    "",
    "## Trust & Security",
    `- [Trust, Open-Source Covenant & Supply-Chain Verification](${SITE_URL}/trust): Permanent Apache-2.0 covenant with zero feature paywalls, threat model highlights, Cosign/SLSA v1.0 Build L2/reproducible-build verification commands, FIPS 140-3 Go Cryptographic Module (CMVP #5247) details, zero-telemetry egress proof, and responsible disclosure policy.`,
    `- [RFC 9116 security.txt](${SITE_URL}/.well-known/security.txt): Machine-readable security contact (team@vulnfrog.com) and disclosure policy pointer.`,
    "",
  ];

  for (const group of guideGroups) {
    lines.push(`## ${group.title}`);
    for (const doc of group.docs) {
      lines.push(`- [${doc.title}](${SITE_URL}/docs/${doc.slug}): ${doc.description}`);
    }
    lines.push("");
  }

  return new Response(lines.join("\n"), {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
};
