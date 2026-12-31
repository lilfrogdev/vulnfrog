import type { APIRoute } from "astro";

import { guideGroups } from "@/lib/docs";
import { REPO_URL, SITE_URL } from "@/lib/site";

export const GET: APIRoute = () => {
  const lines = [
    "# Vulnfrog",
    "",
    "> Open-source, agent-native Linux, Kubernetes, and cloud server security (Apache-2.0, FIPS 140-3 Go Cryptographic Module, eBPF runtime detection with custom YAML/Sigma/Falco rule validation and backtesting plus Falco shadow replay, attack paths and Kubernetes/OCI scanning, CVE/KEV/EPSS triage with OpenVEX risk acceptance, verified remediation with ECDSA P-256 signed closure proofs, CI scan-gate, NIST 800-53, FedRAMP, STIG, CIS Linux benchmarks with crosswalk control tags and signed evidence packs, Fleet Crypto Asset Graph and CycloneDX 1.6 CBOM/PQC posture, universal log ingest (Syslog, JSON, Datadog archives, DNS, Suricata) and Wazuh migration, OCSF v1.3.0 export, unified signed webhooks, cursor pull events, and generic case links, OAuth 2.1/OIDC SSO with SCIM 2.0, declarative config, Parquet/S3 Parquet logs, opt-in pinned auto-upgrade, and 36 MCP tools plus MCP Events).",
    "",
    "## Quickstart",
    `- [Agent & Operator Quickstart (Markdown)](${SITE_URL}/setup.md): Canonical setup instructions for coding agents and operators, including zero-setup read-only \`vulnfrog scan\` over local Linux or remote SSH, push \`vulnfrog enroll ssh\`, and zero-secret pairing.`,
    `- [Quickstart Docs](${SITE_URL}/docs/quickstart): Install the CLI, run an instant scan, deploy the server, and pair your first host.`,
    `- [Documentation Overview](${SITE_URL}/docs): Full guides for OAuth 2.1, OIDC SSO, SCIM 2.0 provisioning, and RBAC; Kubernetes posture and native OCI image scanning; runtime eBPF with custom YAML/Sigma/Falco rule validation and backtesting plus Falco shadow replay; universal log ingest (Syslog, JSON, Datadog archives, DNS, Suricata) and Wazuh/Falco/Datadog migration; CVE/KEV/EPSS triage and OpenVEX risk acceptance; NIST/FedRAMP/STIG/CIS Linux compliance evidence, Fleet Crypto Asset Graph, and signed evidence packs; OCSF v1.3.0 export, unified signed webhooks, cursor pull events, generic case links, and scoped host-tag webhook routing; verified remediation cases with ECDSA P-256 signed closure proofs; CI \`vulnfrog scan-gate\` (Trivy SARIF and CycloneDX JSON); fleet CycloneDX 1.6 CBOM and CNSA 2.0 PQC posture; declarative \`vulnfrog config export|validate|apply\`; customizable ConMon SLAs; Parquet and S3 Parquet log storage including Helm backend parity; opt-in pinned auto-upgrade; and MCP references.`,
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
