import type { APIRoute } from "astro";

import { guideGroups } from "@/lib/docs";
import { REPO_URL, SITE_URL } from "@/lib/site";

export const GET: APIRoute = () => {
  const lines = [
    "# Vulnfrog",
    "",
    "> Open-source, agent-native Linux and cloud server security (Apache-2.0, FIPS 140-3 Go Cryptographic Module, eBPF runtime detection, attack paths, CBOM/PQC readiness, and MCP-native fleet queries).",
    "",
    "## Quickstart",
    `- [Agent & Operator Quickstart (Markdown)](${SITE_URL}/setup.md): Canonical setup instructions for coding agents and operators.`,
    `- [Quickstart Docs](${SITE_URL}/docs/quickstart): Install the CLI and pair your first host.`,
    `- [Documentation Overview](${SITE_URL}/docs): Full guides and security references.`,
    `- [GitHub Repository](${REPO_URL}): Source code, releases, and SBOMs.`,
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
