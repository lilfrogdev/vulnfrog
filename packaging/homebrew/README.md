# Homebrew Formula Generator

Generates a multi-platform Homebrew formula for the `vulnfrog` CLI from a release `SHA256SUMS` file.

```bash
./generate-formula.sh \
  --version v0.21.0 \
  --checksums /path/to/SHA256SUMS \
  --output vulnfrog.rb
```

- `--version` accepts `0.21.0` or `v0.21.0` and must be strict semver.
- `--checksums` must contain exactly one 64-hex SHA-256 entry for each of `vulnfrog-darwin-arm64`, `vulnfrog-darwin-amd64`, `vulnfrog-linux-arm64`, and `vulnfrog-linux-amd64`.
- `--template` defaults to `vulnfrog.rb.tmpl`.
- Output is written atomically and verified to contain no remaining `{{...}}` placeholders.

Validate the generator and template:

```bash
./test-formula.sh
```
