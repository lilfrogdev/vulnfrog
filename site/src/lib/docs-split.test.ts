import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { test } from "node:test";
import { createSatteriMarkdownProcessor } from "@astrojs/markdown-satteri";
import { createDocsLinkRewriterPlugin, REGISTERED_SUBDIR_DOCS } from "./docs-links.ts";
import { DOCS_META, OMITTED_DOC_SECTIONS } from "./docs.ts";
import { linkDocPages, splitDoc } from "./docs-split.ts";

const base = new URL("../../../docs/", import.meta.url);
const rootFiles = (await readdir(base)).filter((file) => file.endsWith(".md")).sort();
const subdirFiles = [...new Set(DOCS_META.map((page) => page.file).filter((file) => file.includes("/")))];
const files = [...new Set([...rootFiles, ...subdirFiles])];
const renderer = await createSatteriMarkdownProcessor({
  syntaxHighlight: false,
  hastPlugins: [createDocsLinkRewriterPlugin()],
});

async function render(file: string, extra = "") {
  const source = await readFile(new URL(file, base), "utf8");
  const { code, metadata } = await renderer.render(source + extra, {
    fileURL: new URL(file, base),
  });
  return { html: code, metadata };
}

test("every non-omitted source section and its children appear exactly once, except Contents", async () => {
  for (const file of files) {
    const source = await render(file);
    const pages = splitDoc(file, source);
    const omitted = new Set(["contents", ...(OMITTED_DOC_SECTIONS[file] ?? [])]);
    let skipping = false;
    const expected: string[] = [];
    for (const h of source.metadata.headings) {
      if (h.depth === 2) skipping = omitted.has(h.slug);
      if (!skipping) expected.push(h.slug);
    }
    assert.deepEqual(pages.flatMap((page) => page.headings.map((h) => h.slug)).sort(), expected.sort(), file);
    const html = pages.map((page) => page.html).join("\n");
    assert.doesNotMatch(html, /<h2 id="contents">/);
    assert.doesNotMatch(html, /<h[23][^>]*>[^<]*\(v0\.\d+(?:\.\d+)?\)<\/h[23]>/);
  }
});

test("anchors follow their sections across pages and guides without touching code examples", async () => {
  const example = `
[Enrollment](#agent-enrollment)
[Production](SETUP.md?ref=latest#production-deployment)
[Webhooks](OPERATIONS.md#signed-webhooks-and-outbound-delivery)

\`\`\`text
## Not a section
[Example](#agent-enrollment)
\`\`\`
`;
  const pages = [];
  for (const file of files) {
    pages.push(...splitDoc(file, await render(file, file === "SETUP.md" ? example : "")));
  }
  const linked = new Map(linkDocPages(pages).map((page) => [page.id, page.html]));
  const client = linked.get("setup/mcp-cli")!;
  assert.match(client, /href="\/docs\/setup\/enrollment#agent-enrollment"/);
  assert.match(client, /href="\/docs\/setup\/deploy\?ref=latest#production-deployment"/);
  assert.match(client, /href="\/docs\/operations\/alerts#signed-webhooks-and-outbound-delivery"/);
  assert.match(client, /href="\/docs\/authentication\/rbac#roles-and-permissions"/);
  assert.match(client, /## Not a section\n\[Example\]\(#agent-enrollment\)/);
  assert.match(linked.get("operations/configuration")!, /\/docs\/detection-and-compliance\/runtime#enable-and-tune-the-sensor/);
});

test("REGISTERED_SUBDIR_DOCS matches subdirectory docs registered in DOCS_META", () => {
  const subdirSlugs = DOCS_META.filter((page) => page.file.includes("/"))
    .map((page) => page.slug)
    .sort();
  assert.deepEqual([...REGISTERED_SUBDIR_DOCS].sort(), subdirSlugs);
});

test("internal links resolve to registered docs routes and fall back for unregistered subdirectory docs", async () => {
  const pages = [];
  for (const file of files) {
    pages.push(...splitDoc(file, await render(file)));
  }
  const html = linkDocPages(pages).map((page) => page.html).join("\n");
  assert.match(html, /href="\/docs\/distribution\/helm#credential-rotation-and-replacement"/);
  assert.match(html, /href="\/docs\/distribution\/vps-web"/);
  assert.match(html, /href="\/docs\/distribution\/packaging"/);
  assert.match(html, /href="\/docs\/distribution\/mcp-clients"/);
  assert.match(html, /href="\/docs\/evidence\/egress-and-benchmarks"/);
  assert.match(html, /href="\/docs\/evidence\/reachability"/);
  assert.match(html, /href="\/docs\/evidence\/external-scan"/);
  assert.match(html, /href="\/docs\/evidence\/cbom"/);
  assert.match(html, /href="\/docs\/remediation\/cases-and-verified-remediation(?:#[^"]+)?"/);
  assert.match(html, /href="https:\/\/github\.com\/lilfrogdev\/vulnfrog\/blob\/main\/docs\/evidence\/README\.md"/);
  assert.doesNotMatch(html, /href="\/docs\/evidence\/README/);
});

test("registered migration guide links resolve from root docs and back to root files", async () => {
  const pages = [];
  for (const file of files) {
    const extra =
      file === "OPERATIONS.md"
        ? "\n\n[Migration](migration/wazuh-falco-datadog.md)\n"
        : file === "migration/wazuh-falco-datadog.md"
          ? "\n\n[Setup](../SETUP.md)\n[Covenant](../../CORE-COMMITMENT.md)\n"
          : "";
    pages.push(...splitDoc(file, await render(file, extra)));
  }
  const linked = new Map(linkDocPages(pages).map((page) => [page.id, page.html]));
  assert.match(linked.get("operations/maintenance")!, /href="\/docs\/migration\/wazuh-falco-datadog"/);
  const migration = linked.get("migration/wazuh-falco-datadog")!;
  assert.match(migration, /href="\/docs\/setup"/);
  assert.match(
    migration,
    /href="https:\/\/github\.com\/lilfrogdev\/vulnfrog\/blob\/main\/CORE-COMMITMENT\.md"/,
  );
});

test("sibling links and duplicate anchors resolve within their own subdirectory docs", async () => {
  const pages = [];
  for (const file of files) {
    const extra =
      file === "distribution/helm.md"
        ? "\n\n[VPS](vps-web.md)\n[Prereq](#prerequisites)\n"
        : file === "distribution/vps-web.md"
          ? "\n\n[Prereq](#prerequisites)\n"
          : "";
    pages.push(...splitDoc(file, await render(file, extra)));
  }
  const linked = new Map(linkDocPages(pages).map((page) => [page.id, page.html]));
  const helm = linked.get("distribution/helm")!;
  const vpsWeb = linked.get("distribution/vps-web")!;
  assert.match(helm, /href="\/docs\/distribution\/vps-web"/);
  assert.match(helm, /href="\/docs\/distribution\/helm#prerequisites"/);
  assert.match(vpsWeb, /href="\/docs\/distribution\/vps-web#prerequisites"/);
  assert.doesNotMatch(helm, /href="\/docs\/distribution\/vps-web#prerequisites"/);
  assert.doesNotMatch(vpsWeb, /href="\/docs\/distribution\/helm#prerequisites"/);
});

test("unregistered GitHub fallback links stay intact without double rewriting", async () => {
  const pages = splitDoc(
    "distribution/helm.md",
    await render(
      "distribution/helm.md",
      "\n\n[Index](README.md)\n[Example](../evidence/example.json)\n[Extra](../EXTRA.md)\n",
    ),
  );
  const [page] = linkDocPages(pages);
  assert.match(
    page.html,
    /href="https:\/\/github\.com\/lilfrogdev\/vulnfrog\/blob\/main\/docs\/distribution\/README\.md"/,
  );
  assert.doesNotMatch(page.html, /docs\/distribution\/distribution\/README\.md/);
  assert.match(
    page.html,
    /href="https:\/\/github\.com\/lilfrogdev\/vulnfrog\/blob\/main\/docs\/evidence\/example\.json"/,
  );
  assert.match(
    page.html,
    /href="https:\/\/github\.com\/lilfrogdev\/vulnfrog\/blob\/main\/docs\/EXTRA\.md"/,
  );
  assert.doesNotMatch(page.html, /href="\/docs\/extra"/);
});

test("generated setup headings resolve and omitted-section links keep query strings", async () => {
  const pages = [];
  for (const file of files) {
    const extra =
      file === "SETUP.md"
        ? "\n\n[Step by step](SETUP.md#step-by-step-commands)\n"
        : file === "OPERATIONS.md"
          ? "\n\n[Addendum](SECURITY_AUDIT.md?ref=v0.21.0#7-v0110-addendum)\n"
          : "";
    pages.push(...splitDoc(file, await render(file, extra)));
  }
  const html = linkDocPages(pages).map((page) => page.html).join("\n");
  assert.match(html, /href="\/docs\/setup#step-by-step-commands"/);
  assert.match(
    html,
    /href="https:\/\/github\.com\/lilfrogdev\/vulnfrog\/blob\/main\/docs\/SECURITY_AUDIT\.md\?ref=v0\.21\.0#7-v0110-addendum"/,
  );
});
