# Vulnfrog Website (`site/`)

Source directory for the Vulnfrog website (`vulnfrog.com`): a static landing page and documentation hub built with Astro 7, React 19, Tailwind CSS v4, and the Vercel Labs UI SDK (`@ui-sdk/core`, `@ui-sdk/react`). The build output in `site/dist/` is deployed to Cloudflare Pages / Workers Static Assets.

## Commands

Run these from `site/`, after `npm ci`.

| Command | What it does |
|---|---|
| `npm run dev` | Dev server |
| `npm run build` | Production build to `dist/` (static output) |
| `npm run preview` | Preview the production build locally |
| `npm run check` | `astro check` plus TypeScript type-checking |
| `npm run lint` | ESLint (includes Astro, TypeScript, and React Hooks rules) |
| `npm test` | Unit tests (Node's test runner; needs Node 22.18 or newer) |

## Where things live

- **Landing page:** `src/pages/index.astro`, with page copy arrays at the top (`CATCHES`, `PRINCIPLES`, `FOOTER_COLUMNS`, and the rest).
- **Docs pages:** `src/pages/docs/index.astro` (documentation hub) and `src/pages/docs/[slug].astro` (one page per markdown file).
- **Docs content:** `src/content.config.ts` loads `../docs/*.md` as the canonical content collection; markdown under `docs/` is the single source of truth. Link rewriting and slug helpers live in `src/lib/docs-links.ts`.
- **Links and the setup prompt:** `src/lib/site.ts` (`SITE_URL`, `REPO_URL`, `DOCS_URL`, `SETUP_PROMPT`, `PALETTE`).
- **Pinned hero demo:** `src/components/hero-stage.tsx` keeps the chat on screen while the use cases scroll past, then turns it into the phone alert.
- **Footer frogs:** `src/components/ui/frog-footer.tsx`, with the 3D frog and physics in `src/components/ui/ai-agent-mascot.tsx` and `src/lib/frog-physics.ts` (three.js loads only once the footer is near).
- **Scroll reveals:** elements marked `data-reveal` fade in with the inline `IntersectionObserver` script in `src/pages/index.astro` and rules in `src/styles/globals.css`.
- **UI SDK components:** `src/components/ui/`, importing from `@ui-sdk/react` subpaths and the `@ui-sdk/core/layer.css` layer imported in `src/styles/globals.css`.

## Notes for contributors

- Changes confined to `site/**` automatically skip Go and Docker CI builds while keeping required PR checks green.
- Short-domain install entrypoints (`https://vulnfrog.com/install.sh`, `/install.ps1`, and `/setup.md`) are routed at the Cloudflare edge by `vulnfrog-infra`; keep those three root paths unreserved and do not create site routes for them.
- The `main` branch enforces signed commits (`git commit -S`).
- Markdown is processed by Sätteri (`@astrojs/markdown-satteri`) configured in `astro.config.mjs`.
- Landing copy uses no em dashes.
