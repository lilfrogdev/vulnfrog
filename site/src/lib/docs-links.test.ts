import { test } from "node:test";
import assert from "node:assert/strict";
import { createSatteriMarkdownProcessor } from "@astrojs/markdown-satteri";

import {
  createDocsLinkRewriterPlugin,
  docFilenameToSlug,
  extractDocsFromFile,
  rewriteDocsHref,
} from "./docs-links.ts";

test("docFilenameToSlug normalizes uppercase markdown filenames to lowercase hyphen slugs", () => {
  assert.equal(docFilenameToSlug("QUICKSTART.md"), "quickstart");
  assert.equal(docFilenameToSlug("DETECTION_AND_COMPLIANCE.md"), "detection-and-compliance");
  assert.equal(docFilenameToSlug("./SECURITY_AUDIT.md"), "security-audit");
  assert.equal(docFilenameToSlug("distribution/helm.md"), "distribution/helm");
  assert.equal(docFilenameToSlug("./evidence/cbom.md"), "evidence/cbom");
  assert.equal(docFilenameToSlug("migration/wazuh-falco-datadog.md"), "migration/wazuh-falco-datadog");
});

test("rewriteDocsHref rewrites sibling markdown links with and without anchors", () => {
  assert.equal(
    rewriteDocsHref("OPERATIONS.md#log-storage-and-retention"),
    "/docs/operations#log-storage-and-retention",
  );
  assert.equal(rewriteDocsHref("SETUP.md"), "/docs/setup");
  assert.equal(rewriteDocsHref("AUTHENTICATION.md#roles-and-permissions"), "/docs/authentication#roles-and-permissions");
  assert.equal(
    rewriteDocsHref("DETECTION_AND_COMPLIANCE.md#enable-and-tune-the-sensor"),
    "/docs/detection-and-compliance#enable-and-tune-the-sensor",
  );
  assert.equal(rewriteDocsHref("./SECURITY_AUDIT.md"), "/docs/security-audit");
  assert.equal(rewriteDocsHref("SETUP.md?ref=v0.17.0#tls"), "/docs/setup?ref=v0.17.0#tls");
  assert.equal(rewriteDocsHref("../docs/OPERATIONS.md#alerts"), "/docs/operations#alerts");
});

test("rewriteDocsHref maps parent repo paths to GitHub blob URLs", () => {
  assert.equal(
    rewriteDocsHref("../README.md"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/README.md",
  );
  assert.equal(
    rewriteDocsHref("../LICENSE"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/LICENSE",
  );
  assert.equal(
    rewriteDocsHref("../.github/workflows/release.yml"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/.github/workflows/release.yml",
  );
  assert.equal(
    rewriteDocsHref("../SKILL.md#workflow"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/SKILL.md#workflow",
  );
});

test("rewriteDocsHref rewrites registered subdirectory docs to docs routes", () => {
  assert.equal(rewriteDocsHref("distribution/helm.md"), "/docs/distribution/helm");
  assert.equal(rewriteDocsHref("./evidence/cbom.md#pqc"), "/docs/evidence/cbom#pqc");
  assert.equal(
    rewriteDocsHref("remediation/cases-and-verified-remediation.md#fresh-verification-and-signed-proofs"),
    "/docs/remediation/cases-and-verified-remediation#fresh-verification-and-signed-proofs",
  );
  assert.equal(
    rewriteDocsHref("../docs/evidence/egress-and-benchmarks.md?ref=main#benchmarks"),
    "/docs/evidence/egress-and-benchmarks?ref=main#benchmarks",
  );
  assert.equal(
    rewriteDocsHref("migration/wazuh-falco-datadog.md"),
    "/docs/migration/wazuh-falco-datadog",
  );
});

test("rewriteDocsHref maps covenant, threat model, and trust paths", () => {
  assert.equal(
    rewriteDocsHref("../CORE-COMMITMENT.md"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/CORE-COMMITMENT.md",
  );
  assert.equal(
    rewriteDocsHref("../THREAT_MODEL.md#trust-boundaries"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/THREAT_MODEL.md#trust-boundaries",
  );
  assert.equal(rewriteDocsHref("/trust"), "/trust");
  assert.equal(rewriteDocsHref("/.well-known/security.txt"), "/.well-known/security.txt");
  const fromHelm = { fromFile: "distribution/helm.md" };
  assert.equal(
    rewriteDocsHref("../../CORE-COMMITMENT.md", fromHelm),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/CORE-COMMITMENT.md",
  );
  assert.equal(
    rewriteDocsHref("../../THREAT_MODEL.md", fromHelm),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/THREAT_MODEL.md",
  );
  const fromMigration = { fromFile: "migration/wazuh-falco-datadog.md" };
  assert.equal(rewriteDocsHref("../SETUP.md", fromMigration), "/docs/setup");
  assert.equal(
    rewriteDocsHref("../../CORE-COMMITMENT.md", fromMigration),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/CORE-COMMITMENT.md",
  );
});

test("rewriteDocsHref maps unregistered subdirectory docs to GitHub blob URLs", () => {
  assert.equal(
    rewriteDocsHref("distribution/README.md?ref=v0.18.0"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/distribution/README.md?ref=v0.18.0",
  );
  assert.equal(
    rewriteDocsHref("evidence/README.md"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/evidence/README.md",
  );
  assert.equal(
    rewriteDocsHref("other/unregistered.md"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/other/unregistered.md",
  );
});

test("rewriteDocsHref resolves relative links from subdirectory docs", () => {
  const fromHelm = { fromFile: "distribution/helm.md" };
  assert.equal(rewriteDocsHref("vps-web.md", fromHelm), "/docs/distribution/vps-web");
  assert.equal(
    rewriteDocsHref("./mcp-clients.md#clients", fromHelm),
    "/docs/distribution/mcp-clients#clients",
  );
  assert.equal(
    rewriteDocsHref("README.md", fromHelm),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/distribution/README.md",
  );
  assert.equal(rewriteDocsHref("../SETUP.md#install", fromHelm), "/docs/setup#install");
  assert.equal(rewriteDocsHref("../evidence/cbom.md#pqc", fromHelm), "/docs/evidence/cbom#pqc");
  assert.equal(
    rewriteDocsHref("../../README.md", fromHelm),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/README.md",
  );
  assert.equal(
    rewriteDocsHref("nested/guide.md?ref=v1#start", fromHelm),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/distribution/nested/guide.md?ref=v1#start",
  );
  assert.equal(rewriteDocsHref("../evidence/%2e%2e/file.md", fromHelm), "../evidence/%2e%2e/file.md");
  assert.equal(rewriteDocsHref("..\\SETUP.md", fromHelm), "..\\SETUP.md");
  assert.equal(rewriteDocsHref("values.yaml", fromHelm), "values.yaml");
});

test("rewriteDocsHref leaves invalid, backslash, dot-segment, and non-markdown subdir paths untouched", () => {
  assert.equal(rewriteDocsHref("distribution\\helm.md"), "distribution\\helm.md");
  assert.equal(rewriteDocsHref("./SETUP.md\\extra"), "./SETUP.md\\extra");
  assert.equal(rewriteDocsHref("distribution/../README.md"), "distribution/../README.md");
  assert.equal(rewriteDocsHref("distribution/./helm.md"), "distribution/./helm.md");
  assert.equal(rewriteDocsHref("distribution/%2e%2e/%2e%2e/README.md"), "distribution/%2e%2e/%2e%2e/README.md");
  assert.equal(rewriteDocsHref("distribution/%2E/helm.md"), "distribution/%2E/helm.md");
  assert.equal(rewriteDocsHref("distribution/%2f../README.md"), "distribution/%2f../README.md");
  assert.equal(rewriteDocsHref("distribution/%5c/helm.md"), "distribution/%5c/helm.md");
  assert.equal(rewriteDocsHref("distribution/%ZZ/helm.md"), "distribution/%ZZ/helm.md");
  assert.equal(rewriteDocsHref("../docs/evidence/%2e%2e/file.md"), "../docs/evidence/%2e%2e/file.md");
  assert.equal(rewriteDocsHref("../docs/evidence/%5c/file.md"), "../docs/evidence/%5c/file.md");
  assert.equal(rewriteDocsHref("../docs/evidence/%ZZ/file.md"), "../docs/evidence/%ZZ/file.md");
  assert.equal(rewriteDocsHref("%2e%2e.md"), "%2e%2e.md");
  assert.equal(rewriteDocsHref("%2e.md"), "%2e.md");
  assert.equal(rewriteDocsHref("../docs/%2e%2e.md"), "../docs/%2e%2e.md");
  assert.equal(rewriteDocsHref("...md"), "...md");
  assert.equal(rewriteDocsHref("..md"), "..md");
  assert.equal(rewriteDocsHref(".md"), ".md");
  assert.equal(rewriteDocsHref("distribution/values.yaml"), "distribution/values.yaml");
});

test("rewriteDocsHref leaves external URLs, root paths, and local anchors untouched", () => {
  assert.equal(
    rewriteDocsHref("https://github.com/lilfrogdev/vulnfrog/blob/main/docs/SETUP.md"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/SETUP.md",
  );
  assert.equal(
    rewriteDocsHref("https://github.com/lilfrogdev/vulnfrog/blob/main/docs/distribution/helm.md#ebpf"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/distribution/helm.md#ebpf",
  );
  assert.equal(rewriteDocsHref("mailto:security@vulnfrog.com"), "mailto:security@vulnfrog.com");
  assert.equal(rewriteDocsHref("/docs/quickstart"), "/docs/quickstart");
  assert.equal(rewriteDocsHref("/docs/distribution/helm.md"), "/docs/distribution/helm.md");
  assert.equal(rewriteDocsHref("#local-heading"), "#local-heading");
});

test("extractDocsFromFile resolves paths relative to docs and handles repeated docs segments", () => {
  const repoDocs = new URL("../../../docs/", import.meta.url);
  assert.equal(extractDocsFromFile(new URL("distribution/helm.md", repoDocs)), "distribution/helm.md");
  assert.equal(extractDocsFromFile(new URL("SETUP.md", repoDocs)), "SETUP.md");
  assert.equal(
    extractDocsFromFile(new URL("file:///work/docs/repo/docs/distribution/helm.md")),
    "distribution/helm.md",
  );
  assert.equal(extractDocsFromFile(new URL("file:///work/outside/helm.md")), undefined);
  assert.equal(extractDocsFromFile(repoDocs), undefined);
});

test("docs link plugin extracts fromFile from real and nested-checkout file URLs", async () => {
  const processor = await createSatteriMarkdownProcessor({
    syntaxHighlight: false,
    hastPlugins: [createDocsLinkRewriterPlugin()],
  });
  const repoDocs = new URL("../../../docs/", import.meta.url);
  for (const fileURL of [
    new URL("distribution/helm.md", repoDocs),
    new URL("file:///work/docs/repo/docs/distribution/helm.md"),
  ]) {
    const { code } = await processor.render("[VPS](vps-web.md)\n", { fileURL });
    assert.match(code, /href="\/docs\/distribution\/vps-web"/);
  }
});
