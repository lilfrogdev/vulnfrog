# Vulnfrog Agent Ansible Role

Installs, configures, enrolls, and starts `vulnfrog-agent` from GitHub Release assets.

- Strict URL validation via `urlsplit`: release URLs must be `https` with a hostname and no embedded credentials; server URLs must be `https` or loopback `http` (`127.0.0.1`, `localhost`, `::1`).
- Downloads over HTTPS only and enforce HTTPS across every redirect hop via `curl --proto '=https' --proto-redir '=https'` with TLS verification always enabled; `SHA256SUMS` and downloaded artifacts are verified with `sha256sum`/`shasum -a 256` inside a `0700` staging directory before install. Set `vulnfrog_agent_sha256` to pin a checksum or `vulnfrog_agent_ca_bundle` for an extra CA bundle.
- `vulnfrog_agent_install_method: auto` (default) uses `.deb` on Debian/Ubuntu and `.rpm` on RHEL/Fedora; `binary` installs to `/usr/local/bin/vulnfrog-agent` with a hardened systemd unit. Package installs remove any stale role-managed `/etc/systemd/system/vulnfrog-agent.service` so it cannot shadow the package unit.
- Binary installs are idempotent: the installed binary SHA-256 is compared with the expected checksum and downloads are skipped when unchanged, while ownership and `0755` mode are still enforced on every run so permission drift is repaired and reported as `changed`. Package installs compare the installed version first.
- Temporary staging directories are created only when a download is needed and are always removed by `always:` cleanup, including on checksum or install failure.
- Check mode (`ansible-playbook --check`) creates no temporary directories or files and still validates URLs, checksums, and existing installed state.
- Renders `/etc/vulnfrog/agent.yaml` (`0600`) with `no_log: true` and `diff: false` unconditionally so static tokens are never exposed in output or `--check --diff`. The config directory keeps `vulnfrog` group ownership when a `vulnfrog` system group exists so a non-root server can read `/etc/vulnfrog/server.yaml`; override with `vulnfrog_agent_config_dir_group`.
- `vulnfrog_agent_token` (static config token) and `vulnfrog_agent_enrollment_token` are mutually exclusive; supplying both fails fast. Enrollment runs before service start using `--enroll-stdin` with `no_log: true` and the resolved executable path (`/usr/bin/vulnfrog-agent` for packages, `/usr/local/bin/vulnfrog-agent` for binary installs). It skips when a non-empty regular non-symlink `agent.token` exists.
- The systemd service is enabled and started only when usable credentials exist: a verified non-empty regular non-symlink state token file, successful enrollment re-verified in this run, or `vulnfrog_agent_token` configured in `agent.yaml`. Empty, whitespace-only, or symlinked `agent.token` files are not counted as enrollment.
- The role enables eBPF by default. It writes `runtime.enabled: true`, installs `ebpf.conf` for compatibility with older units, and removes `posture-only.conf`. The agent continues collecting posture data if the sensor cannot start.
- Set `vulnfrog_agent_ebpf_enabled: false` to write `runtime.enabled: false`, remove `ebpf.conf` and any legacy `sensors.conf`, and install `posture-only.conf`. This drop-in disables eBPF and limits the service to `CAP_DAC_READ_SEARCH` and `CAP_NET_ADMIN`. The role manages these files under `/etc/systemd/system/vulnfrog-agent.service.d/` and requests a systemd reload and restart on changes.
- Paths and service handling are overridable for isolated non-root testing: `vulnfrog_agent_bin_dir`, `vulnfrog_agent_config_dir`, `vulnfrog_agent_state_dir`, `vulnfrog_agent_systemd_dir`, `vulnfrog_agent_manage_service`, `vulnfrog_agent_owner`, and `vulnfrog_agent_group`.

## Example

```bash
ansible-galaxy install -r requirements.yml  # if vendoring the role
ansible-playbook -i inventory.ini playbook.example.yml
```

See `playbook.example.yml` for variables.

## Validation

```bash
./tests/validate.sh
```

Runs YAML parsing and security invariant checks. When `ansible-playbook`, `python3`, and `openssl` are available it also runs a real local end-to-end test against an isolated HTTPS release server and temporary target directories (no root or systemd required): check mode leaves no files or temp dirs, first install writes the verified binary and `0600` config, the second run reports `changed=0`, permission drift is repaired to `0755` with `changed > 0` then converges, switching eBPF on and off updates `runtime.enabled` and leaves only the matching drop-in, static tokens never leak through normal or `--check --diff` output, empty/symlinked `agent.token` files are not treated as credentials, setting both token variables fails fast, HTTPS-to-HTTP downgrade redirects fail closed for `SHA256SUMS` and asset downloads, stale role-managed systemd units are removed on package install, and insecure URLs or mismatched checksums are rejected. When `ansible-lint` is installed it lints the role as well.
