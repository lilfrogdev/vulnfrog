export function formatStarCount(count: number): string {
  if (count >= 100_000) return `${Math.floor(count / 1000)}k`;
  if (count >= 1000) {
    const k = Math.floor(count / 100) / 10;
    return `${k % 1 === 0 ? k.toFixed(0) : k.toFixed(1)}k`;
  }
  return String(count);
}

export function formatStarLabel(stars: string | null): string {
  return stars ? `${stars} ${stars === "1" ? "star" : "stars"}` : "GitHub";
}

let clientStarsRequest: Promise<string | null> | undefined;

export function fetchLiveGitHubStars(): Promise<string | null> {
  if (!clientStarsRequest) {
    clientStarsRequest = (async () => {
      try {
        const res = await fetch("https://api.github.com/repos/lilfrogdev/vulnfrog", {
          headers: { Accept: "application/vnd.github+json" },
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
  return clientStarsRequest;
}
