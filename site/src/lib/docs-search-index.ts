import { getCollection, render } from "astro:content";
import { DOCS_META, getDocHeadings, type SearchDocItem } from "./docs";

let cachedIndex: Promise<SearchDocItem[]> | null = null;

export function getDocsSearchIndex(): Promise<SearchDocItem[]> {
  if (import.meta.env.DEV) return buildDocsSearchIndex();
  cachedIndex ??= buildDocsSearchIndex();
  return cachedIndex;
}

async function buildDocsSearchIndex(): Promise<SearchDocItem[]> {
  const entries = await getCollection("docs");
  const entryById = new Map(entries.map((entry) => [entry.id, entry]));

  return Promise.all(DOCS_META.map(async (meta) => {
    const entry = entryById.get(meta.slug);
    if (!entry) throw new Error(`Missing search entry for ${meta.slug}`);
    return {
      slug: meta.slug,
      title: meta.title,
      group: meta.group,
      href: `/docs/${meta.slug}`,
      keywords: [meta.slug, meta.file, meta.group ?? "Docs"],
      headings: getDocHeadings((await render(entry)).headings),
    };
  }));
}
