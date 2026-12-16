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

test("rewriteDocsHref leaves external URLs, root paths, and local anchors untouched", () => {
  assert.equal(
    rewriteDocsHref("https://github.com/lilfrogdev/vulnfrog/blob/main/docs/SETUP.md"),
    "https://github.com/lilfrogdev/vulnfrog/blob/main/docs/SETUP.md",
  );
  assert.equal(rewriteDocsHref("mailto:security@vulnfrog.com"), "mailto:security@vulnfrog.com");
  assert.equal(rewriteDocsHref("/docs/quickstart"), "/docs/quickstart");
  assert.equal(rewriteDocsHref("#local-heading"), "#local-heading");
});
