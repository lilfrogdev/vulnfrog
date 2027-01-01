import {
  ArrowLeftRight,
  CheckCircle2,
  FileSearch,
  Fingerprint,
  Package,
  Radar,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  type LucideIcon,
} from "lucide-react";
import { docFilenameToSlug } from "./docs-links.ts";
import { REPO_URL } from "./site.ts";

export interface DocMeta {
  slug: string;
  title: string;
  description: string;
  file: string;
  group?: string;
  sections: string[];
}

function guide(file: string, title: string, description: string, icon: LucideIcon, pages: {
  path: string;
  title: string;
  sections: string[];
}[]) {
  const id = docFilenameToSlug(file);
  const docs: DocMeta[] = pages.map((page) => ({
    slug: page.path ? `${id}/${page.path}` : id,
    title: page.title,
    group: title,
    file,
    description,
    sections: page.sections,
  }));
  return { id, title, description, icon, docs };
}

function filesGuide(
  id: string,
  title: string,
  description: string,
  icon: LucideIcon,
  files: { file: string; title: string; sections: string[] }[],
) {
  const docs: DocMeta[] = files.map(({ file, title: pageTitle, sections }) => ({
    slug: docFilenameToSlug(file),
    title: pageTitle,
    group: title,
    file,
    description,
    sections,
  }));
  return { id, title, description, icon, docs };
}

export const setupIntroId = "five-minute-setup-for-operators-and-coding-agents";
export const setupHeadings = [
  { depth: 2, slug: setupIntroId, text: "Let your agent set it up" },
  { depth: 2, slug: "step-by-step-commands", text: "Step-by-step commands" },
  { depth: 3, slug: "install-the-cli", text: "Install the CLI" },
  { depth: 3, slug: "deploy-the-server", text: "Deploy the server" },
  { depth: 3, slug: "log-in-and-wire-mcp", text: "Log in & wire MCP" },
  { depth: 3, slug: "pair-your-first-linux-host", text: "Pair your first Linux host" },
];

export const guideGroups = [
  guide("SETUP.md", "Setup", "Scan, deploy, and enroll your first Linux hosts on single-node SQLite or PostgreSQL 16+ HA.", Server, [
    {
      path: "", title: "Overview & Architecture",
      sections: [setupIntroId, "architecture-and-topology", "requirements"],
    },
    { path: "install", title: "Install Binaries", sections: ["install-the-binaries"] },
    {
      path: "deploy", title: "Deploy Server",
      sections: ["guided-setup", "manual-server-bootstrap", "production-deployment"],
    },
    {
      path: "enrollment", title: "Agent Enrollment",
      sections: ["agent-enrollment", "host-asset-tags", "agent-upgrades-and-version-drift"],
    },
    {
      path: "mcp-cli", title: "MCP & CLI",
      sections: ["mcp-client-configuration", "cli-reference-and-completions"],
    },
  ]),
  guide("AUTHENTICATION.md", "Authentication", "Manage identities, OAuth 2.1/OIDC SSO, SCIM provisioning, RBAC, delegated JIT MCP grants, and audit logs.", Fingerprint, [
    {
      path: "", title: "OAuth 2.1 & API Keys",
      sections: [
        "authentication-mechanisms-at-a-glance", "initial-bootstrap-and-http-setup",
        "oauth-21-authorization-server", "device-flow-rfc-8628", "api-keys",
      ],
    },
    { path: "oidc-sso", title: "OIDC Single Sign-On", sections: ["oidc-single-sign-on"] },
    { path: "scim", title: "SCIM 2.0", sections: ["scim-20-provisioning-and-deprovisioning"] },
    {
      path: "rbac", title: "Workspaces, RBAC & Audit",
      sections: ["workspaces-and-rbac", "field-level-read-projections", "governance-audit-log", "security-notes"],
    },
  ]),
  guide("DETECTION_AND_COMPLIANCE.md", "Detection & Compliance", "Trace threats, runtime eBPF and auto-baselining, cloud posture, CVE triage, compliance evidence, and CBOM/PQC posture.", Radar, [
    {
      path: "", title: "Collectors & Attack Paths",
      sections: [
        "what-the-agent-collects", "evidence-completeness-and-collector-reports",
        "security-context-graph-and-attack-paths", "stale-loaded-shared-libraries",
      ],
    },
    {
      path: "runtime", title: "Runtime eBPF & FIM",
      sections: [
        "runtime-detection-with-ebpf", "custom-detection-rules-sigma-and-falco",
        "canary-traps", "file-integrity-monitoring", "security-logs",
      ],
    },
    {
      path: "cve-triage", title: "CVE, KEV & EPSS Triage",
      sections: ["proactive-cve-kev-and-epss-triage", "risk-acceptance-and-openvex"],
    },
    {
      path: "compliance", title: "Compliance & CBOM",
      sections: [
        "compliance-baselines", "compliance-readiness-and-evidence-coverage",
        "application-allowlisting-with-fapolicyd", "fleet-cbom-and-post-quantum-readiness",
        "oscal-poam-and-reports", "telemetry-api-and-mcp-tools",
      ],
    },
  ]),
  guide("OPERATIONS.md", "Operations", "Configure log storage, PostgreSQL HA, universal ingest, signed plugins, webhooks, events and case links, Kubernetes and OCI, config, and maintenance.", SlidersHorizontal, [
    {
      path: "", title: "Storage & Pipeline",
      sections: [
        "log-storage-and-retention", "durable-analysis-pipeline-and-host-revisions",
        "liveness-readiness-and-evidence-confidence", "fleet-scale-sqlite-and-parquet-behavior-v0150",
        "performance-on-small-vpses-v0160", "universal-log-ingest-and-datadog-archives",
      ],
    },
    { path: "configuration", title: "Configuration Reference", sections: ["configuration-reference"] },
    {
      path: "alerts", title: "Webhooks & Events",
      sections: ["ocsf-export-signed-webhooks-pull-events-and-case-links", "signed-webhooks-and-outbound-delivery"],
    },
    { path: "k8s-oci", title: "Kubernetes & OCI", sections: ["kubernetes-posture-and-oci-image-scanning"] },
    {
      path: "hardening", title: "Hardening, FIPS & Air-Gap",
      sections: [
        "security-hardening-defaults-v0121", "strict-fips-runtime-mode", "declarative-iac",
        "rate-limiting-and-csrf-protection", "air-gap-and-offline-bundles",
      ],
    },
    {
      path: "maintenance", title: "Maintenance & Dev",
      sections: ["backups-and-routine-operations", "diagnostics-and-troubleshooting", "development"],
    },
  ]),
  guide("SECURITY_AUDIT.md", "Security Audit", "Review security guarantees, residual risks, and verification gates.", ShieldCheck, [
    {
      path: "", title: "Summary & Invariants",
      sections: ["1-executive-summary-and-architecture-baseline", "2-formal-invariant-verification-matrix"],
    },
    {
      path: "findings", title: "Residual Risks & Gates",
      sections: [
        "4-code-de-duplications-and-binary-size-accounting",
        "5-residual-risks-and-known-gaps", "6-test-and-gate-index",
        "13-supply-chain-hardening-reproducible-go-binaries-cyclonedx-16-sboms-openvex-v020--slsa-v10-build-l2",
      ],
    },
  ]),
  filesGuide(
    "release-requirements",
    "Release Requirements",
    "Codified release gates for scope, review, invariants, verification, supply chain, and honesty.",
    ShieldCheck,
    [
      {
        file: "RELEASE_REQUIREMENTS.md",
        title: "Release Requirements",
        sections: [],
      },
    ],
  ),
  filesGuide(
    "remediation",
    "Remediation",
    "Track remediation cases, fresh verification, and ECDSA P-256 signed proofs.",
    CheckCircle2,
    [
      {
        file: "remediation/cases-and-verified-remediation.md",
        title: "Cases & Verified Remediation",
        sections: [],
      },
    ],
  ),
  filesGuide(
    "distribution",
    "Distribution",
    "Deploy on VPS web hosts, Kubernetes Helm, packages, and MCP clients.",
    Package,
    [
      { file: "distribution/vps-web.md", title: "VPS Web Profile", sections: [] },
      { file: "distribution/mcp-clients.md", title: "MCP Clients", sections: [] },
      { file: "distribution/helm.md", title: "Helm Chart", sections: [] },
      { file: "distribution/packaging.md", title: "Packaging & Ansible", sections: [] },
    ],
  ),
  filesGuide(
    "evidence",
    "Evidence",
    "Inspect reachability, external scan gates, CBOMs, and egress proofs.",
    FileSearch,
    [
      { file: "evidence/reachability.md", title: "Reachability", sections: [] },
      { file: "evidence/external-scan.md", title: "External Scan Gate", sections: [] },
      { file: "evidence/cbom.md", title: "CBOM & PQC", sections: [] },
      { file: "evidence/egress-and-benchmarks.md", title: "Egress & Benchmarks", sections: [] },
    ],
  ),
  filesGuide(
    "migration",
    "Migration",
    "Migrate from Wazuh, shadow-test Falco rules, and exit Datadog Cloud Security.",
    ArrowLeftRight,
    [
      {
        file: "migration/wazuh-falco-datadog.md",
        title: "Wazuh, Falco & Datadog",
        sections: [],
      },
    ],
  ),
];

// Historical release addenda stay on GitHub rather than cluttering current web docs.
export const OMITTED_DOC_SECTIONS: Record<string, readonly string[]> = {
  "SECURITY_AUDIT.md": [
    "3-counterexamples-discovered-and-fixed-in-v0100",
    "7-v0110-addendum",
    "8-v0121-security-hardening-addendum",
    "9-v0130-evidence-integrity--durable-analysis-pipeline-delta",
    "10-v0140-operational-reliability-delta",
    "11-v0150-architectural-consolidation--evidence-confidence-delta",
    "12-v0160-deep-lightweight-scale-delta",
  ],
};

export const DOCS_META: DocMeta[] = [
  {
    slug: "quickstart", title: "Quickstart", file: "QUICKSTART.md",
    description: "Install the CLI, run an instant scan, deploy the server, and enroll your first host.", sections: [],
  },
  ...guideGroups.flatMap((group) => group.docs),
];

export function getDocMeta(slug: string) {
  const doc = DOCS_META.find((doc) => doc.slug === slug);
  if (!doc) throw new Error(`Missing docs metadata for ${slug}`);
  return doc;
}

export function getDocGroupHref(groupId: string) {
  return DOCS_META.some((doc) => doc.slug === groupId) ? `/docs/${groupId}` : `/docs#${groupId}`;
}

export function getDocEditUrl(file: string) {
  return `${REPO_URL}/edit/main/docs/${file}`;
}

const pageOrder = [{ slug: "", title: "Overview" }, ...DOCS_META];

export function getDocNeighbors(slug: string) {
  const index = pageOrder.findIndex((page) => page.slug === slug);
  return { prev: pageOrder[index - 1], next: pageOrder[index + 1] };
}

export interface SearchHeading {
  slug: string;
  text: string;
  depth: number;
}

export function formatDocHeading(text: string) {
  return text
    .replace(/\s*\(v\d+\.\d+(?:\.\d+)?\)\s*$/i, "")
    .replaceAll(" \u2014 ", ": ")
    .replaceAll("\u2014", "-");
}

export function getDocHeadings(headings: SearchHeading[]) {
  return headings
    .filter((h) => h.depth === 2 || h.depth === 3)
    .flatMap((h) => h.slug === setupIntroId ? setupHeadings : [{ ...h, text: formatDocHeading(h.text) }]);
}

export interface SearchDocItem {
  slug: string;
  title: string;
  group?: string;
  href: string;
  keywords: string[];
  headings: SearchHeading[];
}
