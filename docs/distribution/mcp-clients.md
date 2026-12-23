# MCP Client Configuration

`vulnfrog mcp-config` generates configuration for 12 MCP clients.

```bash
vulnfrog mcp-config --client <client> [--auth oauth|api-key] [--transport auto|http|stdio] [--write] [--path file]
```

## Clients

| Client | Aliases | Default transport (`auto`) | Config format / location | Notes |
| --- | --- | --- | --- | --- |
| `claude` | — | `http` | `claude mcp add` (CLI-managed) | OAuth by default; legacy client uses `--auth oauth` |
| `codex` | — | `http` | TOML `[mcp_servers.vulnfrog]`, `~/.codex/config.toml` | |
| `opencode` | — | `http` | JSON `mcp.vulnfrog`, `opencode.json` | |
| `antigravity` | — | `http` | JSON `mcpServers.vulnfrog`, `~/.gemini/config/mcp_config.json` | |
| `pi` | — | `http` | JSON `mcpServers.vulnfrog`, `~/.pi/agent/mcp.json` | |
| `t3-code` | `t3`, `t3code` | `stdio` (oauth), `http` (api-key) | T3 Code native MCP settings | Print-only (`t3_mcp_server_update`) |
| `hermes` | — | `stdio` | YAML `mcp_servers.vulnfrog`, `~/.hermes/config.yaml` | HTTP OAuth emits `auth: oauth`; refuses comments/anchors/merge keys/custom tags/duplicate keys/multi-doc |
| `openclaw` | `open-claw` | `stdio` | `openclaw mcp add` (CLI-managed) | Print-only (`openclaw_mcp_add`); HTTP uses `--transport streamable-http` |
| `cursor` | — | `stdio` | JSON `mcpServers.vulnfrog`, `~/.cursor/mcp.json` | |
| `windsurf` | — | `stdio` | JSON `mcpServers.vulnfrog`, `~/.codeium/windsurf/mcp_config.json` | HTTP uses `serverUrl` |
| `cline` | — | `stdio` | JSON `mcpServers.vulnfrog`, `~/.cline/data/settings/cline_mcp_settings.json` | Shared by Cline CLI and Cline v4.1.30+ VS Code extension; HTTP uses `type: streamableHttp`; legacy pre-v4 VS Code path via `--path` (see below) |
| `zed` | — | `stdio` | JSON `context_servers.vulnfrog`, `~/.config/zed/settings.json` | Refuses JSONC rewrites; no `${VAR}` interpolation in `env`/`headers` |

`t3-code` also accepts `--transport http` and `--transport stdio` explicitly. Prefer `--auth oauth` (the default) for the legacy clients (`claude`, `codex`, `opencode`, `antigravity`, `pi`, `t3-code`); API-key modes for those clients may embed the configured key in generated snippets — in particular, legacy `opencode` embeds the configured API key in `headers.Authorization` and `environment.VULNFROG_API_KEY`, so `--auth oauth` is strongly recommended for it.

## URL validation

Every `mcp-config` invocation validates the server URL before generating snippets or writing files (exit code 2 on failure):

- Embedded credentials (`https://user:pass@host`) are rejected for all 12 clients; the error never echoes the password.
- Only `http` and `https` schemes with a non-empty hostname are accepted.
- For the six new clients (`hermes`, `openclaw`, `cursor`, `windsurf`, `cline`, `zed`), URLs containing query strings or fragments are rejected (the original six clients retain legacy query-escaping behavior).
- With `--auth api-key`, remote plaintext `http://` URLs are rejected; loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) remain allowed for local development.

## Authentication and secrets

- Default `--auth` is `oauth`.
- With `--auth api-key`, the six new clients (`hermes`, `openclaw`, `cursor`, `windsurf`, `cline`, `zed`) reference `VULNFROG_API_KEY` from the environment instead of embedding the raw key. Export it before starting the client:
  ```bash
  export VULNFROG_API_KEY="vf_..."
  ```
- OAuth access and refresh tokens are never written into any client configuration.
- Existing clients keep their existing behavior for backward compatibility.

### Client-specific notes

- **OpenClaw:** commands are print-only. Stdio API-key commands single-quote `'VULNFROG_API_KEY=${VULNFROG_API_KEY}'` so the invoking shell does not expand it. HTTP OAuth adds `--auth oauth`; after adding, run `openclaw mcp login vulnfrog` to complete OAuth. HTTP API-key uses `--header 'Authorization=Bearer ${VULNFROG_API_KEY}'`.
- **Hermes:** HTTP OAuth writes `url` plus `auth: oauth`; HTTP API-key writes `headers.Authorization: Bearer ${VULNFROG_API_KEY}`.
- **Zed:** Zed passes configured `env` and `headers` values literally and does not expand `${VAR}`. For stdio with `--auth api-key`, only `VULNFROG_URL` is written; export `VULNFROG_API_KEY` in the environment that launches Zed so `vulnfrog mcp` inherits it. For HTTP with `--auth api-key`, the snippet uses a literal `Bearer YOUR_API_KEY` placeholder (never the raw key), and `--write` refuses HTTP API-key configs — use `--auth oauth`, `--transport stdio`, or paste the header manually.
- **Cline:** Cline v4.1.30+ (CLI and VS Code extension) share `~/.cline/data/settings/cline_mcp_settings.json`; `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` is only a legacy pre-v4 VS Code migration path and can be targeted with `--path`. Cline merges configured `env` values literally over inherited environment variables and passes HTTP `headers` through literally. For stdio with `--auth api-key`, only `VULNFROG_URL` is written; export `VULNFROG_API_KEY` in the environment that launches Cline so `vulnfrog mcp` inherits it. For HTTP with `--auth api-key`, the snippet uses a literal `Bearer YOUR_API_KEY` placeholder (never the raw key), and `--write` refuses HTTP API-key configs — use `--auth oauth`, `--transport stdio`, or paste the header manually.
- **JSON and YAML merges:** existing JSON files are validated strictly (comments, duplicate keys at any nesting level, and trailing tokens are rejected) while preserving large integer precision. Hermes YAML merges reject duplicate keys, comments, anchors/aliases, merge keys, custom tags, and multiple documents. Validation happens before any `.bak` file is created.

## Examples

```bash
# Claude Code (OAuth over HTTP)
vulnfrog mcp-config --client claude

# Codex (OAuth over HTTP)
vulnfrog mcp-config --client codex

# OpenCode (API key, writes to user config)
vulnfrog mcp-config --client opencode --auth api-key --write --path ~/.config/opencode/opencode.json

# Hermes (stdio bridge with API key env var)
vulnfrog mcp-config --client hermes --auth api-key --write

# Hermes (HTTP OAuth -> auth: oauth)
vulnfrog mcp-config --client hermes --transport http --auth oauth --write

# OpenClaw (prints native CLI command, writes nothing)
vulnfrog mcp-config --client openclaw --auth api-key --write

# OpenClaw (HTTP OAuth; then run: openclaw mcp login vulnfrog)
vulnfrog mcp-config --client openclaw --transport http --auth oauth

# Cursor (stdio bridge with API key env var)
vulnfrog mcp-config --client cursor --auth api-key --write

# Windsurf (HTTP transport with API key env var)
vulnfrog mcp-config --client windsurf --transport http --auth api-key --write

# Cline CLI (stdio bridge)
vulnfrog mcp-config --client cline --write

# Legacy pre-v4 Cline VS Code extension (pass the legacy extension settings path)
vulnfrog mcp-config --client cline --write --path "$HOME/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"

# Zed (stdio with API key; export VULNFROG_API_KEY before launching Zed)
vulnfrog mcp-config --client zed --transport stdio --auth api-key --write

# Zed (HTTP OAuth)
vulnfrog mcp-config --client zed --transport http --auth oauth --write

# T3 Code (print native payload)
vulnfrog mcp-config --client t3-code
```

Zed `settings.json` is commonly JSONC; `--write` refuses files containing `//` or `/*` comments and prints the snippet to paste manually instead. Hermes `config.yaml` rewrites are similarly refused when the file contains YAML comments, anchors/aliases/merge keys, custom tags, duplicate keys, or multiple documents.
