# Agent guidelines for `site/`

- This is an Astro 7 static site (`output: "static"`) with React 19 islands, Tailwind CSS v4, and the Vercel Labs UI SDK (`@ui-sdk/core`, `@ui-sdk/react`). Output is `site/dist/` for Cloudflare Pages / Workers Static Assets.
- Markdown for docs is processed by Sätteri via `@astrojs/markdown-satteri` in `astro.config.mjs`, with a custom HAST link rewriter (`src/lib/docs-links.ts`) that maps sibling `.md` links to `/docs/<slug>`.
- Import UI SDK components from their `@ui-sdk/react` subpaths. `@ui-sdk/core/layer.css` is imported at the top of `src/styles/globals.css`; keep it before the Tailwind import.
- `docs/*.md` at the repository root is the canonical single source of truth for documentation, loaded by the content collection in `src/content.config.ts`. Add or edit docs there, and update metadata in `src/lib/docs.ts` when adding a new doc.
- Do not create routes for `/install.sh`, `/install.ps1`, or `/setup.md`; those three root paths are reserved for Cloudflare edge routing in `vulnfrog-infra`.
- Page copy uses no em dashes. Use `@/` imports for `src/`.
- Verify changes from `site/` with `npm test`, `npm run check`, `npm run lint`, and `npm run build`.
