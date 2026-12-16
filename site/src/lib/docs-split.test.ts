import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { test } from "node:test";
import { createSatteriMarkdownProcessor } from "@astrojs/markdown-satteri";
import { createDocsLinkRewriterPlugin } from "./docs-links.ts";
import { OMITTED_DOC_SECTIONS } from "./docs.ts";
import { linkDocPages, splitDoc } from "./docs-split.ts";

const base = new URL("../../../docs/", import.meta.url);
const renderer = await createSatteriMarkdownProcessor({
  syntaxHighlight: false,
  hastPlugins: [createDocsLinkRewriterPlugin()],
});

async function render(file: string, extra = "") {
  const source = await readFile(new URL(file, base), "utf8");
  const { code, metadata } = await renderer.render(source + extra);
  return { html: code, metadata };
}

test("every non-omitted source section and its children appear exactly once, except Contents", async () => {
  for (const file of (await readdir(base)).filter((file) => file.endsWith(".md"))) {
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
[Alerts](OPERATIONS.md#alerts-and-agent-wakeups)

\`\`\`text
## Not a section
[Example](#agent-enrollment)
\`\`\`
`;
  const pages = [];
  for (const file of (await readdir(base)).filter((file) => file.endsWith(".md"))) {
    pages.push(...splitDoc(file, await render(file, file === "SETUP.md" ? example : "")));
  }
  const linked = new Map(linkDocPages(pages).map((page) => [page.id, page.html]));
  const client = linked.get("setup/mcp-cli")!;
  assert.match(client, /href="\/docs\/setup\/enrollment#agent-enrollment"/);
  assert.match(client, /href="\/docs\/setup\/deploy\?ref=latest#production-deployment"/);
  assert.match(client, /href="\/docs\/operations\/alerts#alerts-and-agent-wakeups"/);
  assert.match(client, /href="\/docs\/authentication\/rbac#roles-and-permissions"/);
  assert.match(client, /## Not a section\n\[Example\]\(#agent-enrollment\)/);
  assert.match(linked.get("operations/configuration")!, /\/docs\/detection-and-compliance\/runtime#enable-and-tune-the-sensor/);
});
