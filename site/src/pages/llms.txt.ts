import type { APIRoute } from "astro";

import { guideGroups } from "@/lib/docs";
import { REPO_URL, SITE_URL } from "@/lib/site";

export const GET: APIRoute = () => {
  const lines = [
    "# Vulnfrog",
    "",
    "> Open-source, agent-native Linux and cloud server security (Apache-2.0, FIPS 140-3 Go Cryptographic Module, eBPF runtime detection, attack paths, verified remediation with ECDSA P-256 signed closure proofs, CI scan-gate, CycloneDX 1.6 CBOM/PQC posture, declarative config, Parquet/S3/ClickHouse logs, and 38 MCP tools plus MCP Events).",
    "",
    "## Quickstart",
    `- [Agent & Operator Quickstart (Markdown)](${SITE_URL}/setup.md): Canonical setup instructions for coding agents and operators, including zero-setup read-only \`vulnfrog scan\` over local Linux or remote SSH, push \`vulnfrog enroll ssh\`, and zero-secret pairing.`,
    `- [Quickstart Docs](${SITE_URL}/docs/quickstart): Install the CLI, run an instant scan, deploy the server, and pair your first host.`,
    `- [Documentation Overview](${SITE_URL}/docs): Full guides for verified remediation cases with ECDSA P-256 signed closure proofs, CI \`vulnfrog scan-gate\` (Trivy SARIF and CycloneDX JSON), fleet CycloneDX 1.6 CBOM and CNSA 2.0 PQC posture, declarative \`vulnfrog config export|validate|apply\`, scoped host-tag and category alert and wakeup routing, customizable ConMon SLAs, Parquet/S3/ClickHouse log storage including Helm backend parity, and MCP references.`,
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
