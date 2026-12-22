import { readFile } from "node:fs/promises";
import { formatStarCount } from "./stars";

let cachedStars: Promise<string | null> | undefined;
let cachedReleaseVersion: Promise<string> | undefined;

export { formatStarCount };

export function getGitHubStars(): Promise<string | null> {
  if (!cachedStars) {
    cachedStars = (async () => {
      try {
        const res = await fetch("https://api.github.com/repos/lilfrogdev/vulnfrog", {
          headers: { Accept: "application/vnd.github+json", "User-Agent": "vulnfrog-site" },
          signal: AbortSignal.timeout(3000),
        });
        if (!res.ok) return null;
        const data = (await res.json()) as { stargazers_count?: unknown };
        if (typeof data.stargazers_count === "number") {
          return formatStarCount(data.stargazers_count);
        }
        return null;
      } catch {
        return null;
      }
    })();
  }
  return cachedStars;
}

async function readLocalVersion(): Promise<string> {
  try {
    const src = await readFile(new URL("../../../internal/version/version.go", import.meta.url), "utf8");
    const match = /Version\s*=\s*"([^"]+)"/.exec(src);
    if (match?.[1]) return match[1].startsWith("v") ? match[1] : `v${match[1]}`;
  } catch {
    // Fallback below if running outside repo root.
  }
  return "v0.19.2";
}

export function getLatestReleaseVersion(): Promise<string> {
  if (!cachedReleaseVersion) {
    cachedReleaseVersion = (async () => {
      try {
        const res = await fetch("https://api.github.com/repos/lilfrogdev/vulnfrog/releases/latest", {
          headers: { Accept: "application/vnd.github+json", "User-Agent": "vulnfrog-site" },
          signal: AbortSignal.timeout(3000),
        });
        if (res.ok) {
          const data = (await res.json()) as { tag_name?: unknown };
          if (typeof data.tag_name === "string" && data.tag_name.trim()) {
            return data.tag_name.trim();
          }
        }
      } catch {
        // Fall back to local repo version.
      }
      return readLocalVersion();
    })();
  }
  return cachedReleaseVersion;
}
