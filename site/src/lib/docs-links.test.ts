import { test } from "node:test";
import assert from "node:assert/strict";

import { docFilenameToSlug, rewriteDocsHref } from "./docs-links.ts";

test("docFilenameToSlug normalizes uppercase markdown filenames to lowercase hyphen slugs", () => {
  assert.equal(docFilenameToSlug("QUICKSTART.md"), "quickstart");
  assert.equal(docFilenameToSlug("DETECTION_AND_COMPLIANCE.md"), "detection-and-compliance");
  assert.equal(docFilenameToSlug("./SECURITY_AUDIT.md"), "security-audit");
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

test("rewriteDocsHref maps subdirectory doc links to GitHub blob URLs", () => {
  assert.equal(
    rewriteDocsHref("distribution/helm.md"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/distribution/helm.md",
  );
  assert.equal(
    rewriteDocsHref("./evidence/cbom.md#pqc"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/evidence/cbom.md#pqc",
  );
  assert.equal(
    rewriteDocsHref("remediation/cases-and-verified-remediation.md#fresh-verification-and-signed-proofs"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/remediation/cases-and-verified-remediation.md#fresh-verification-and-signed-proofs",
  );
  assert.equal(
    rewriteDocsHref("../docs/evidence/egress-and-benchmarks.md?ref=main#benchmarks"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/evidence/egress-and-benchmarks.md?ref=main#benchmarks",
  );
  assert.equal(
    rewriteDocsHref("distribution/README.md?ref=v0.18.0"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/distribution/README.md?ref=v0.18.0",
  );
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
