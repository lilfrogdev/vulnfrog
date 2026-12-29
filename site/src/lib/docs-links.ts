import { isAbsolute, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import type { SatteriResolvedOptions } from "@astrojs/markdown-satteri";
import { REPO_URL } from "./site.ts";

export const REGISTERED_ROOT_DOCS: ReadonlySet<string> = new Set([
  "quickstart",
  "setup",
  "authentication",
  "detection-and-compliance",
  "operations",
  "security-audit",
  "release-requirements",
]);

export const REGISTERED_SUBDIR_DOCS: ReadonlySet<string> = new Set([
  "remediation/cases-and-verified-remediation",
  "distribution/vps-web",
  "distribution/mcp-clients",
  "distribution/helm",
  "distribution/packaging",
  "evidence/reachability",
  "evidence/external-scan",
  "evidence/cbom",
  "evidence/egress-and-benchmarks",
  "migration/wazuh-falco-datadog",
]);

export interface RewriteDocsHrefOptions {
  repoUrl?: string;
  fromFile?: string;
  registeredSubdirDocs?: ReadonlySet<string>;
}

export function docFilenameToSlug(filename: string): string {
  return filename
    .replace(/^\.\//, "")
    .replace(/\.md$/i, "")
    .toLowerCase()
    .replace(/_/g, "-");
}

export function rewriteDocsHref(
  href: string,
  options?: string | RewriteDocsHrefOptions,
): string {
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

  const { repoUrl = REPO_URL, fromFile, registeredSubdirDocs = REGISTERED_SUBDIR_DOCS } =
    typeof options === "string" ? { repoUrl: options } : options ?? {};

  let fromDir = "";
  if (fromFile) {
    const normalizedFromFile = fromFile.replace(/^\.\//, "");
    const slashIndex = normalizedFromFile.lastIndexOf("/");
    if (slashIndex >= 0) {
      fromDir = normalizedFromFile.slice(0, slashIndex);
      if (!isSafeDocsSubpath(fromDir)) return href;
    }
  }

  if (fromDir) {
    if (pathPart.startsWith("../")) {
      let upCount = 0;
      let rest = pathPart;
      while (rest.startsWith("../")) {
        upCount += 1;
        rest = rest.slice(3);
      }
      if (!isSafeDocsSubpath(rest)) return href;

      const dirParts = fromDir.split("/");
      if (upCount <= dirParts.length) {
        const resolved = [...dirParts.slice(0, dirParts.length - upCount), rest].join("/");
        if (/\.md$/i.test(resolved)) {
          const slug = docFilenameToSlug(resolved);
          if (
            (!resolved.includes("/") &&
              REGISTERED_ROOT_DOCS.has(slug) &&
              isSafeDocsSubpath(slug)) ||
            registeredSubdirDocs.has(slug)
          ) {
            return `/docs/${slug}${query}${hash}`;
          }
        }
        return `${repoUrl}/blob/main/docs/${resolved}${query}${hash}`;
      }

      if (upCount === dirParts.length + 1 && /^docs\/(.+\.md)$/i.test(rest)) {
        const docPath = rest.slice("docs/".length);
        const slug = docFilenameToSlug(docPath);
        if (
          (!docPath.includes("/") &&
            REGISTERED_ROOT_DOCS.has(slug) &&
            isSafeDocsSubpath(slug)) ||
          registeredSubdirDocs.has(slug)
        ) {
          return `/docs/${slug}${query}${hash}`;
        }
      }
      return `${repoUrl}/blob/main/${rest}${query}${hash}`;
    }

    const sibling = /^(?:\.\/)?([^/]+\.md)$/i.exec(pathPart);
    if (sibling) {
      const name = sibling[1];
      const candidate = `${fromDir}/${name}`;
      const slug = docFilenameToSlug(candidate);
      if (!isSafeDocsSubpath(name) || !isSafeDocsSubpath(slug)) return href;
      if (registeredSubdirDocs.has(slug)) return `/docs/${slug}${query}${hash}`;
      return `${repoUrl}/blob/main/docs/${candidate}${query}${hash}`;
    }

    const nested = /^(?:\.\/)?([^/]+(?:\/[^/]+)+\.md)$/i.exec(pathPart);
    if (nested) {
      const subpath = nested[1];
      const candidate = `${fromDir}/${subpath}`;
      const slug = docFilenameToSlug(candidate);
      if (!isSafeDocsSubpath(subpath) || !isSafeDocsSubpath(slug)) return href;
      if (registeredSubdirDocs.has(slug)) return `/docs/${slug}${query}${hash}`;
      return `${repoUrl}/blob/main/docs/${candidate}${query}${hash}`;
    }

    return href;
  }

  const docsSibling = /^(?:\.\.\/docs\/|\.\/)?([^/]+\.md)$/i.exec(pathPart);
  if (docsSibling) {
    const name = docsSibling[1];
    const slug = docFilenameToSlug(name);
    if (!isSafeDocsSubpath(name) || !isSafeDocsSubpath(slug)) return href;
    return `/docs/${slug}${query}${hash}`;
  }

  const parentDocsSubpath = /^\.\.\/docs\/(.+\.md)$/i.exec(pathPart);
  if (parentDocsSubpath) {
    const subpath = parentDocsSubpath[1];
    const slug = docFilenameToSlug(subpath);
    if (!isSafeDocsSubpath(subpath) || !isSafeDocsSubpath(slug)) return href;
    if (registeredSubdirDocs.has(slug)) return `/docs/${slug}${query}${hash}`;
    return `${repoUrl}/blob/main/docs/${subpath}${query}${hash}`;
  }

  if (pathPart.startsWith("../")) {
    const repoPath = pathPart.replace(/^(?:\.\.\/)+/, "");
    if (!isSafeDocsSubpath(repoPath)) return href;
    return `${repoUrl}/blob/main/${repoPath}${query}${hash}`;
  }

  const docsSubpath = /^(?:\.\/)?([^/]+(?:\/[^/]+)+\.md)$/i.exec(pathPart);
  if (docsSubpath) {
    const subpath = docsSubpath[1];
    const slug = docFilenameToSlug(subpath);
    if (!isSafeDocsSubpath(subpath) || !isSafeDocsSubpath(slug)) return href;
    if (registeredSubdirDocs.has(slug)) return `/docs/${slug}${query}${hash}`;
    return `${repoUrl}/blob/main/docs/${subpath}${query}${hash}`;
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

export function extractDocsFromFile(
  fileURL: URL,
  docsRoot: URL = new URL("../../../docs/", import.meta.url),
): string | undefined {
  if (fileURL.protocol === "file:" && docsRoot.protocol === "file:") {
    try {
      const relativePath = relative(fileURLToPath(docsRoot), fileURLToPath(fileURL));
      if (relativePath && !relativePath.startsWith("..") && !isAbsolute(relativePath)) {
        return relativePath.split(sep).join("/");
      }
    } catch {
      // Fall through to pathname matching.
    }
  }
  try {
    const match = /.*\/docs\/(.+)$/.exec(decodeURIComponent(fileURL.pathname));
    return match?.[1];
  } catch {
    return undefined;
  }
}

export function createDocsLinkRewriterPlugin(
  docsRoot?: URL,
): SatteriResolvedOptions["hastPlugins"][number] {
  return {
    name: "vulnfrog-docs-links",
    element: {
      filter: ["a"],
      visit(node, ctx) {
        const href = node.properties?.href;
        if (typeof href !== "string") return;
        const fromFile = ctx.fileURL ? extractDocsFromFile(ctx.fileURL, docsRoot) : undefined;
        const rewritten = rewriteDocsHref(href, fromFile ? { fromFile } : undefined);
        if (rewritten !== href) {
          ctx.setProperty(node, "href", rewritten);
        }
      },
    },
  };
}
