# Vulnfrog Voice and Writing Style

All human-facing writing in this repository (README, CHANGELOG, docs, site pages, release notes, and PR descriptions) must match the voice of `vulnfrog.com` (`site/src/pages/index.astro`).

## Voice Characteristics
- **Plain-spoken and direct:** Write the way you would explain a system to a sharp engineer or teammate. Prefer plain language ("Doors left open", "Known bugs", "Tripwires", "Broken locks", "Attacks in progress", "Audit paperwork") over corporate security jargon.
- **Short, concrete sentences:** Lead with what it does and what it does not do. Example: "No. The Linux agent is strictly read-only: it takes no remote commands, opens no listening ports, and changes nothing on disk."
- **Quiet confidence, zero hype:** Never exaggerate compliance or security claims. Keep exact technical precision (for example, CMVP #5247 covers the Go Cryptographic Module under its Security Policy, not an independent certification of Vulnfrog itself).

## Punctuation Rule
- **No em-dashes (U+2014) or en-dashes (U+2013):** Never use typographic dashes anywhere in `README.md`, `CHANGELOG.md`, `SKILL.md`, `docs/`, `site/`, release notes, or replies. Use periods, commas, colons, parentheses, or plain ASCII hyphens (`-`) for compound words.
