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

  if (!pathPart || pathPart.includes("\\")) return href;

  const docsSibling = /^(?:\.\.\/docs\/|\.\/)?([^/]+\.md)$/i.exec(pathPart);
  if (docsSibling) {
    const slug = docFilenameToSlug(docsSibling[1]);
    if (!isSafeDocsSubpath(docsSibling[1]) || !isSafeDocsSubpath(slug)) return href;
    return `/docs/${slug}${query}${hash}`;
  }

  if (pathPart.startsWith("../")) {
    const repoPath = pathPart.replace(/^(?:\.\.\/)+/, "");
    if (!isSafeDocsSubpath(repoPath)) return href;
    return `${repoUrl}/blob/main/${repoPath}${query}${hash}`;
  }

  const docsSubpath = /^(?:\.\/)?([^/]+(?:\/[^/]+)+\.md)$/i.exec(pathPart);
  if (docsSubpath && isSafeDocsSubpath(docsSubpath[1])) {
    return `${repoUrl}/blob/main/docs/${docsSubpath[1]}${query}${hash}`;
  }

  return href;
}

function isSafeDocsSubpath(subpath: string): boolean {
  for (const segment of subpath.split("/")) {
    if (!segment) return false;
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      return false;
    }
    if (
      !decoded ||
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\")
    ) {
      return false;
    }
  }
  return true;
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
