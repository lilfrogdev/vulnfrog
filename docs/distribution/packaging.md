# Distribution Packaging

v0.23.0 ships two first-party deployment helpers for the existing signed GitHub Release assets.

## Ansible role

`deploy/ansible/roles/vulnfrog_agent` installs `vulnfrog-agent` from GitHub Release assets, renders `/etc/vulnfrog/agent.yaml` (`0600`), optionally enrolls the host, and starts the service only when usable credentials exist.

- Default `package` install uses `vulnfrog-agent_<version>_linux_<arch>.deb` on Debian/Ubuntu and `.rpm` on RHEL/Fedora; `vulnfrog_agent_install_method: binary` installs `vulnfrog-agent-linux-<arch>` with a hardened systemd unit.
- Release URLs and server URLs are strictly parsed (HTTPS only; loopback HTTP for `127.0.0.1`, `localhost`, or `::1` is allowed for local testing). Embedded credentials and lookalike hosts are rejected.
- Downloads use `curl --proto '=https' --proto-redir '=https'` with TLS verification always enabled so HTTPS-to-HTTP redirect downgrades fail closed on every hop (`SHA256SUMS` and artifacts); optional `vulnfrog_agent_ca_bundle` adds a CA bundle via `--cacert`. Artifacts are verified with `sha256sum`/`shasum -a 256` inside a `0700` staging directory before installation; set `vulnfrog_agent_sha256` to pin a checksum.
- Binary installs re-runs are idempotent (`changed=0` when the installed SHA-256 matches) while ownership and `0755` permissions are enforced every run so permission drift is repaired and reported as `changed`. Package installs compare the installed version and remove any stale role-managed `/etc/systemd/system/vulnfrog-agent.service` so it cannot shadow the package unit.
- Temporary staging directories are always cleaned up, including on failure, and check mode (`--check`) creates no temporary files or directories.
- Renders `/etc/vulnfrog/agent.yaml` (`0600`) with `no_log: true` and `diff: false` unconditionally so static tokens never appear in task output or `--check --diff`.
- `vulnfrog_agent_token` and `vulnfrog_agent_enrollment_token` are mutually exclusive and setting both fails fast. Enrollment runs before service start using `--enroll-stdin` with `no_log: true` and the resolved executable path; it skips only when a non-empty regular non-symlink `agent.token` exists. The service starts only when credentials are real: a verified non-empty regular non-symlink state token, re-verified enrollment from this run, or a configured static token. Empty, whitespace-only, or symlinked `agent.token` files never count as enrollment.
- `/etc/vulnfrog` preserves `vulnfrog` group ownership when that system group exists so a non-root server can read `/etc/vulnfrog/server.yaml`; override with `vulnfrog_agent_config_dir_group`.
- eBPF is enabled by default (`vulnfrog_agent_ebpf_enabled: true`, which removes `posture-only.conf` and uses the base unit's `CAP_BPF CAP_PERFMON`); setting `vulnfrog_agent_ebpf_enabled: false` installs `posture-only.conf` to drop `CAP_BPF CAP_PERFMON` and set `VULNFROG_ENABLE_EBPF=false`, removes `ebpf.conf` and `sensors.conf`, and writes `runtime.enabled: false` in `agent.yaml`.
- Paths and service management are overridable (`vulnfrog_agent_bin_dir`, `vulnfrog_agent_config_dir`, `vulnfrog_agent_state_dir`, `vulnfrog_agent_systemd_dir`, `vulnfrog_agent_manage_service`) for isolated non-root testing.

Validate the role with `deploy/ansible/tests/validate.sh`; when `ansible-playbook` is installed it runs an isolated local HTTPS release-server test covering check mode, idempotence, permission-drift convergence, eBPF enable/disable cleanup, static-token `--diff` redaction, empty/symlink token handling, token mutual exclusion, HTTPS-to-HTTP downgrade rejection, stale unit removal, and negative URL/checksum cases. See `deploy/ansible/README.md` and `deploy/ansible/playbook.example.yml`.

## Homebrew formula generator

`packaging/homebrew/generate-formula.sh` renders `vulnfrog.rb` from a release `SHA256SUMS` file and the `vulnfrog.rb.tmpl` template. It validates strict SemVer 2.0.0 over the full version string (rejecting control characters, newlines, leading zeros, and malformed prerelease identifiers), requires exactly one checksum per platform asset, and fails closed on missing, duplicated, or malformed entries.

```bash
packaging/homebrew/generate-formula.sh \
  --version v0.23.0 \
  --checksums dist/SHA256SUMS \
  --output vulnfrog.rb
```

Run `packaging/homebrew/test-formula.sh` to verify the generator, including negative cases for multiline, leading-zero, malformed-prerelease, and control-character versions.

## Out of scope for v0.23.0

Hosted APT/RPM repositories, publishing to a Homebrew tap, and Terraform modules are intentionally not included in v0.23.0. The Ansible role consumes GitHub Release assets directly, and the Homebrew generator produces a formula for later tap publication.
