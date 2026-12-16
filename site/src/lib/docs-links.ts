import type { SatteriResolvedOptions } from "@astrojs/markdown-satteri";
import { REPO_URL } from "./site.ts";

export function docFilenameToSlug(filename: string): string {
  return filename
    .replace(/^\.\//, "")
    .replace(/\.md$/i, "")
    .toLowerCase()
    .replace(/_/g, "-");
}

export function rewriteDocsHref(href: string, repoUrl = REPO_URL): string {
  if (
    !href ||
    href.startsWith("#") ||
    href.startsWith("/") ||
    /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(href)
  ) {
    return href;
  }

  const hashIndex = href.indexOf("#");
  const beforeHash = hashIndex >= 0 ? href.slice(0, hashIndex) : href;
  const hash = hashIndex >= 0 ? href.slice(hashIndex) : "";

  const queryIndex = beforeHash.indexOf("?");
  const pathPart = queryIndex >= 0 ? beforeHash.slice(0, queryIndex) : beforeHash;
  const query = queryIndex >= 0 ? beforeHash.slice(queryIndex) : "";

  if (!pathPart) return href;

  const docsSibling = /^(?:\.\.\/docs\/|\.\/)?([^/]+\.md)$/i.exec(pathPart);
  if (docsSibling) {
    return `/docs/${docFilenameToSlug(docsSibling[1])}${query}${hash}`;
  }

  if (pathPart.startsWith("../")) {
    const repoPath = pathPart.replace(/^(?:\.\.\/)+/, "");
    return `${repoUrl}/blob/main/${repoPath}${query}${hash}`;
  }

  return href;
}

export function createDocsLinkRewriterPlugin(): SatteriResolvedOptions["hastPlugins"][number] {
  return {
    name: "vulnfrog-docs-links",
    element: {
      filter: ["a"],
      visit(node, ctx) {
        const href = node.properties?.href;
        if (typeof href !== "string") return;
        const rewritten = rewriteDocsHref(href);
        if (rewritten !== href) {
          ctx.setProperty(node, "href", rewritten);
        }
      },
    },
  };
}
