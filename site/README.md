# Vulnfrog Website (`site/`)

Source directory for the Vulnfrog website (`vulnfrog.com`).

## Notes for contributors

- Changes confined to `site/**` automatically skip Go and Docker CI builds while keeping required PR checks green.
- Short-domain install entrypoints (`https://vulnfrog.com/install.sh`, `/install.ps1`, and `/setup.md`) are routed at the Cloudflare edge by `vulnfrog-infra`; keep those three root paths unreserved.
- The `main` branch enforces signed commits (`git commit -S`).
