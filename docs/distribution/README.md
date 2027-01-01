# Distribution

VulnFrog is distributed as container images, an OCI Helm chart, native packages, Homebrew formula, and an Ansible role.

- [Helm chart](helm.md): Kubernetes deployment, default-on eBPF, and how to switch to posture-only collection.
- [MCP clients](mcp-clients.md): client setup and configuration.
- [VPS web](vps-web.md): single-host web deployment.
- [Packaging](packaging.md): `.deb`, `.rpm`, Homebrew, and Ansible install paths.

## Verify the agent image

The `vulnfrog-agent` image is published at `ghcr.io/lilfrogdev/vulnfrog-agent`, signed keylessly with Cosign, and attested with build provenance, per-platform CycloneDX SBOMs, and BuildKit SPDX SBOM attestations.

```bash
cosign verify \
  --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/lilfrogdev/vulnfrog-agent:0.23.0

gh attestation verify oci://ghcr.io/lilfrogdev/vulnfrog-agent:0.23.0 \
  --repo lilfrogdev/vulnfrog
```

Verify a platform SBOM attestation against the image digest:

```bash
gh attestation verify oci://ghcr.io/lilfrogdev/vulnfrog-agent@<sha256-digest> \
  --repo lilfrogdev/vulnfrog \
  --predicate-type https://cyclonedx.org/bom
```

## Verify the Helm chart

The chart is published as an OCI artifact at `oci://ghcr.io/lilfrogdev/charts/vulnfrog` and signed keylessly with Cosign. Chart publication runs only for stable release tags (prerelease tags skip the Helm job).

```bash
cosign verify \
  --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/lilfrogdev/charts/vulnfrog:0.8.0
```

Resolve the immutable chart digest before installing:

```bash
helm pull oci://ghcr.io/lilfrogdev/charts/vulnfrog --version 0.8.0
```
