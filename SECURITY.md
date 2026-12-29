# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Vulnfrog, please report it privately rather than opening a public GitHub issue.

- **Email:** [team@vulnfrog.com](mailto:team@vulnfrog.com)
- **GitHub:** You may also submit a private report via [GitHub Security Advisories](https://github.com/lilfrogdev/vulnfrog/security/advisories/new)

Please include as much of the following as you can to help us triage and reproduce quickly:

- Affected component (`vulnfrog-server`, `vulnfrog-agent`, `vulnfrog` CLI, MCP server, or site) and version
- Step-by-step reproduction instructions or proof of concept
- Expected impact and any suggested mitigation

## Supported Versions

Security fixes are released for the latest minor/patch release on `main`.

## Response Timeline

- **Acknowledgment:** Within 48 hours of receipt
- **Triage & fix:** We work with reporters to verify impact, ship a patch, and coordinate public disclosure once a fix is available

## Good-Faith Research

We appreciate responsible disclosure and will not pursue legal action against researchers who report vulnerabilities in good faith without exploiting production systems or accessing data belonging to others.

## Trust & Security Resources

- [CORE-COMMITMENT.md](CORE-COMMITMENT.md): permanent Apache-2.0 commitment, self-hosted parity, and zero telemetry
- [THREAT_MODEL.md](THREAT_MODEL.md): trust boundaries, cryptographic verification limits, egress inventory, and out-of-scope threats
- [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md): verified `v0.21.0` security invariants and test evidence
- [vulnfrog.com/trust](https://vulnfrog.com/trust): public trust, supply-chain, and disclosure resources
- [vulnfrog.com/.well-known/security.txt](https://vulnfrog.com/.well-known/security.txt): machine-readable security contact and disclosure policy
