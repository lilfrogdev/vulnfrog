import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import type { Loader, LoaderContext } from "astro/loaders";
import { DOCS_META, OMITTED_DOC_SECTIONS, setupHeadings, setupIntroId, type SearchHeading } from "./docs.ts";
import { rewriteDocsHref } from "./docs-links.ts";
import { REPO_URL } from "./site.ts";

type Rendered = Awaited<ReturnType<LoaderContext["renderMarkdown"]>>;
interface Section {
  html: string;
  headings: SearchHeading[];
}

// Split after Markdown parsing so fenced examples, reference links and duplicate heading IDs stay intact.
export function splitDoc(file: string, { html, metadata }: Rendered) {
  const pages = DOCS_META.filter((page) => page.file === file);
  const sections = new Map<string, Section>();
  const [intro, ...blocks] = html.split(/(?=<h2\b)/);
  const preamble: Section = { html: intro, headings: [] };
  let section = preamble;
  for (const heading of metadata?.headings ?? []) {
    if (heading.depth === 2) {
      const block = blocks.shift();
      if (!block?.startsWith(`<h2 id="${heading.slug}">`)) {
        throw new Error(`${file}: cannot locate section ${heading.slug}`);
      }
      section = { html: block, headings: [] };
      sections.set(heading.slug, section);
    }
    section.headings.push(heading);
  }
  sections.delete("contents");
  for (const omitted of OMITTED_DOC_SECTIONS[file] ?? []) {
    sections.delete(omitted);
  }
  const stripVersionTag = (markup: string) =>
    markup.replace(/(<h[23]\b[^>]*>[^<]*?)\s*\(v\d+\.\d+(?:\.\d+)?\)(<\/h[23]>)/gi, "$1$2");
  const entries = pages.map(({ slug, sections: ids }, index) => {
    const parts = index === 0 ? [preamble] : [];
    for (const id of ids.length ? ids : [...sections.keys()]) {
      const part = sections.get(id);
      if (!part) throw new Error(`${file}: missing or repeated section ${id}`);
      parts.push(part);
      sections.delete(id);
    }
    return {
      id: slug,
      html: stripVersionTag(parts.map((part) => part.html).join("\n")),
      headings: parts.flatMap((part) => part.headings),
    };
  });
  if (sections.size || blocks.length) {
    throw new Error(`${file}: unmapped sections: ${[...sections.keys()].join(", ")}`);
  }
  return entries;
}

type Page = ReturnType<typeof splitDoc>[number];

export function linkDocPages(pages: Page[]) {
  const repoDocs = `${REPO_URL}/blob/main/docs/`;
  const idToFile = new Map(DOCS_META.map((doc) => [doc.slug, doc.file]));
  const registeredSlugs = new Set(DOCS_META.map((doc) => doc.slug));
  const pageRoutes = new Map<string, string>();
  const fileRoutes = new Map<string, string>();
  const splitGuideRoutes = new Map<string, string>();
  for (const { id, headings } of pages) {
    const file = idToFile.get(id);
    if (!file) continue;
    const [guide] = id.split("/");
    for (const { slug } of headings) {
      const headingSlugs = slug === setupIntroId ? setupHeadings.map((heading) => heading.slug) : [slug];
      for (const headingSlug of headingSlugs) {
        pageRoutes.set(`${id}#${headingSlug}`, id);
        fileRoutes.set(`${file}#${headingSlug}`, id);
        if (!file.includes("/")) splitGuideRoutes.set(`${guide}#${headingSlug}`, id);
      }
    }
  }
  return pages.map(({ id, html, headings }) => {
    const fromFile = idToFile.get(id);
    return {
      id,
      headings,
      html: html.replace(/(<a\b[^>]*?\shref=")([^"]+)"/g, (_, start: string, href: string) => {
        const fromRepoDocs = href.startsWith(repoDocs);
        const raw = fromRepoDocs ? href.slice(repoDocs.length) : href;
        let url: string;
        if (fromRepoDocs) {
          const rewritten = rewriteDocsHref(raw);
          const candidate = /^\/docs\/([^?#]+)/.exec(rewritten)?.[1];
          url = candidate && registeredSlugs.has(candidate) ? rewritten : href;
        } else {
          url = rewriteDocsHref(raw, fromFile ? { fromFile } : undefined);
        }
        const target = /^(?:\/docs\/([^?#]+))?(\?[^#]*)?#(.+)$/.exec(url);
        if (!target) return `${start}${url}"`;
        const [, targetDoc, query = "", anchor] = target;
        const decodedAnchor = decodeURIComponent(anchor);
        const route = targetDoc
          ? pageRoutes.get(`${targetDoc}#${decodedAnchor}`) ??
            splitGuideRoutes.get(`${targetDoc}#${decodedAnchor}`)
          : pageRoutes.get(`${id}#${decodedAnchor}`) ??
            (fromFile ? fileRoutes.get(`${fromFile}#${decodedAnchor}`) : undefined);
        if (!route) {
          const guide = targetDoc ?? id.split("/")[0];
          const meta = DOCS_META.find((d) => d.slug === guide || d.slug.startsWith(`${guide}/`));
          const omitted = meta ? OMITTED_DOC_SECTIONS[meta.file] ?? [] : [];
          if (meta && omitted.includes(decodedAnchor)) {
            return `${start}${REPO_URL}/blob/main/docs/${meta.file}${query}#${anchor}"`;
          }
          throw new Error(`Unknown docs anchor from ${id}: ${href}`);
        }
        return `${start}/docs/${route}${query}#${anchor}"`;
      }),
    };
  });
}

export const docsLoader: Loader = {
  name: "vulnfrog-docs",
  async load({ config, store, renderMarkdown, watcher }) {
    const files = [...new Set(DOCS_META.map((page) => page.file))];
    const base = new URL("../docs/", config.root);
    const paths = files.map((file) => fileURLToPath(new URL(file, base)));
    async function sync() {
      const pages: Page[] = [];
      for (const file of files) {
        const fileURL = new URL(file, base);
        const rendered = await renderMarkdown(await readFile(fileURL, "utf8"), { fileURL });
        pages.push(...splitDoc(file, rendered));
      }
      const linked = linkDocPages(pages);
      store.clear();
      for (const { id, html, headings } of linked) {
        store.set({ id, data: {}, rendered: { html, metadata: { headings } } });
      }
    }
    await sync();
    watcher?.add(paths);
    watcher?.on("change", (path) => {
      if (paths.includes(path)) return sync();
    });
  },
};
