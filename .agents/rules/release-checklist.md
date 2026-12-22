# Vulnfrog Release Checklist

Before cutting any release (`vX.Y.Z`), complete these steps in order:

1. **Update documentation:** Sync `docs/*.md`, `site/src/content/docs/**`, `site/src/lib/github.ts`, and `README.md` (when install steps, commands, or capabilities changed) using the `vulnfrog.com` voice with zero em-dashes or en-dashes.
2. **Draft `CHANGELOG.md`:** Add the new `## [vX.Y.Z] - YYYY-MM-DD` section at the top of `CHANGELOG.md` in the `vulnfrog.com` voice with zero em-dashes or en-dashes.
3. **Get user approval on the changelog draft:** Show the exact `CHANGELOG.md` draft to the user and get explicit approval before opening or merging the release PR or creating and pushing the release tag.
4. **Verify and monitor to completion:** Merge the release PR once all required checks pass, push the GPG-signed `vX.Y.Z` tag, and actively monitor the GitHub Release workflow (`test`, `binaries`, `docker`, published assets) until every job finishes `success`. Do not report done while release jobs are still running.
