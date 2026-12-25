package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var mcpTestClients = []string{
	"claude", "codex", "opencode", "antigravity", "pi", "t3-code",
	"hermes", "openclaw", "cursor", "windsurf", "cline", "zed",
}

var mcpTestNewClients = []string{"hermes", "openclaw", "cursor", "windsurf", "cline", "zed"}

type mcpConfigOutput struct {
	Client      string `json:"client"`
	Auth        string `json:"auth"`
	Transport   string `json:"transport"`
	MCPURL      string `json:"mcp_url"`
	Path        string `json:"path"`
	BackupPath  string `json:"backup_path"`
	Written     *bool  `json:"written"`
	Action      string `json:"action"`
	Instruction string `json:"instruction"`
	Snippet     string `json:"snippet"`
}

func decodeMCPOutput(t *testing.T, out string) mcpConfigOutput {
	t.Helper()
	requireValidJSON(t, out)
	var res mcpConfigOutput
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode mcp-config output: %v\n%s", err, out)
	}
	return res
}

func decodeHermesYAML(t *testing.T, snippet string) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(snippet), &cfg); err != nil {
		t.Fatalf("decode Hermes YAML snippet: %v\n%s", err, snippet)
	}
	return cfg
}

func mcpServerEntry(t *testing.T, cfg map[string]any, top, server string) map[string]any {
	t.Helper()
	servers, ok := cfg[top].(map[string]any)
	if !ok {
		t.Fatalf("missing %q object in %v", top, cfg)
	}
	entry, ok := servers[server].(map[string]any)
	if !ok {
		t.Fatalf("missing %q.%q entry in %v", top, server, cfg)
	}
	return entry
}

type mcpGoldenCase struct {
	defaultOAuthTransport  string
	defaultAPIKeyTransport string
	snippets               map[string]string
}

var mcpGolden = map[string]mcpGoldenCase{
	"claude": {
		defaultOAuthTransport:  "http",
		defaultAPIKeyTransport: "http",
		snippets: map[string]string{
			"stdio/oauth":   "claude mcp add --transport stdio vulnfrog -- /opt/vulnfrog/bin/vulnfrog mcp",
			"stdio/api-key": `claude mcp add --transport stdio vulnfrog -e VULNFROG_URL='https://hub.example' -e "VULNFROG_API_KEY=$VULNFROG_API_KEY" -- /opt/vulnfrog/bin/vulnfrog mcp`,
			"http/oauth":    "claude mcp add --transport http vulnfrog 'https://hub.example/mcp'",
			"http/api-key":  `claude mcp add --transport http vulnfrog 'https://hub.example/mcp' --header "Authorization: Bearer $VULNFROG_API_KEY"`,
		},
	},
	"codex": {
		defaultOAuthTransport:  "http",
		defaultAPIKeyTransport: "http",
		snippets: map[string]string{
			"stdio/oauth":   "[mcp_servers.vulnfrog]\ncommand = \"/opt/vulnfrog/bin/vulnfrog\"\nargs = [\"mcp\"]",
			"stdio/api-key": "[mcp_servers.vulnfrog]\ncommand = \"/opt/vulnfrog/bin/vulnfrog\"\nargs = [\"mcp\"]\nenv = { VULNFROG_URL = \"https://hub.example\" }\nenv_vars = [\"VULNFROG_API_KEY\"]",
			"http/oauth":    "[mcp_servers.vulnfrog]\nurl = \"https://hub.example/mcp\"",
			"http/api-key":  "[mcp_servers.vulnfrog]\nurl = \"https://hub.example/mcp\"\nbearer_token_env_var = \"VULNFROG_API_KEY\"",
		},
	},
	"opencode": {
		defaultOAuthTransport:  "http",
		defaultAPIKeyTransport: "http",
		snippets: map[string]string{
			"stdio/oauth":   "{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"mcp\": {\n    \"vulnfrog\": {\n      \"command\": [\n        \"/opt/vulnfrog/bin/vulnfrog\",\n        \"mcp\"\n      ],\n      \"enabled\": true,\n      \"type\": \"local\"\n    }\n  }\n}",
			"stdio/api-key": "{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"mcp\": {\n    \"vulnfrog\": {\n      \"command\": [\n        \"/opt/vulnfrog/bin/vulnfrog\",\n        \"mcp\"\n      ],\n      \"enabled\": true,\n      \"environment\": {\n        \"VULNFROG_API_KEY\": \"vfk_GOLDEN_SECRET\",\n        \"VULNFROG_URL\": \"https://hub.example\"\n      },\n      \"type\": \"local\"\n    }\n  }\n}",
			"http/oauth":    "{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"mcp\": {\n    \"vulnfrog\": {\n      \"enabled\": true,\n      \"type\": \"remote\",\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}",
			"http/api-key":  "{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"mcp\": {\n    \"vulnfrog\": {\n      \"enabled\": true,\n      \"headers\": {\n        \"Authorization\": \"Bearer vfk_GOLDEN_SECRET\"\n      },\n      \"type\": \"remote\",\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}",
		},
	},
	"antigravity": {
		defaultOAuthTransport:  "http",
		defaultAPIKeyTransport: "http",
		snippets: map[string]string{
			"stdio/oauth":   mcpGoldenMCPStdioOAuth,
			"stdio/api-key": mcpGoldenMCPStdioAPIKey,
			"http/oauth":    mcpGoldenMCPHTTPOAuth,
			"http/api-key":  mcpGoldenMCPHTTPAPIKey,
		},
	},
	"pi": {
		defaultOAuthTransport:  "http",
		defaultAPIKeyTransport: "http",
		snippets: map[string]string{
			"stdio/oauth":   mcpGoldenMCPStdioOAuth,
			"stdio/api-key": mcpGoldenMCPStdioAPIKey,
			"http/oauth":    mcpGoldenMCPHTTPOAuth,
			"http/api-key":  mcpGoldenMCPHTTPAPIKey,
		},
	},
	"t3-code": {
		defaultOAuthTransport:  "stdio",
		defaultAPIKeyTransport: "http",
		snippets: map[string]string{
			"stdio/oauth":   "{\n  \"name\": \"vulnfrog\",\n  \"server\": {\n    \"args\": [\n      \"mcp\"\n    ],\n    \"command\": \"/opt/vulnfrog/bin/vulnfrog\",\n    \"enabled\": true\n  }\n}",
			"stdio/api-key": "{\n  \"name\": \"vulnfrog\",\n  \"server\": {\n    \"args\": [\n      \"mcp\"\n    ],\n    \"command\": \"/opt/vulnfrog/bin/vulnfrog\",\n    \"enabled\": true,\n    \"env\": {\n      \"VULNFROG_API_KEY\": \"${VULNFROG_API_KEY}\",\n      \"VULNFROG_URL\": \"https://hub.example\"\n    }\n  }\n}",
			"http/oauth":    "{\n  \"name\": \"vulnfrog\",\n  \"server\": {\n    \"enabled\": true,\n    \"url\": \"https://hub.example/mcp\"\n  }\n}",
			"http/api-key":  "{\n  \"name\": \"vulnfrog\",\n  \"server\": {\n    \"enabled\": true,\n    \"headers\": {\n      \"Authorization\": \"Bearer ${VULNFROG_API_KEY}\"\n    },\n    \"url\": \"https://hub.example/mcp\"\n  }\n}",
		},
	},
	"hermes": {
		defaultOAuthTransport:  "stdio",
		defaultAPIKeyTransport: "stdio",
		snippets: map[string]string{
			"stdio/oauth":   "mcp_servers:\n  vulnfrog:\n    command: /opt/vulnfrog/bin/vulnfrog\n    args:\n      - mcp",
			"stdio/api-key": "mcp_servers:\n  vulnfrog:\n    command: /opt/vulnfrog/bin/vulnfrog\n    args:\n      - mcp\n    env:\n      VULNFROG_URL: https://hub.example\n      VULNFROG_API_KEY: ${VULNFROG_API_KEY}",
			"http/oauth":    "mcp_servers:\n  vulnfrog:\n    url: https://hub.example/mcp\n    auth: oauth",
			"http/api-key":  "mcp_servers:\n  vulnfrog:\n    url: https://hub.example/mcp\n    headers:\n      Authorization: Bearer ${VULNFROG_API_KEY}",
		},
	},
	"openclaw": {
		defaultOAuthTransport:  "stdio",
		defaultAPIKeyTransport: "stdio",
		snippets: map[string]string{
			"stdio/oauth":   "openclaw mcp add vulnfrog --command /opt/vulnfrog/bin/vulnfrog --arg mcp",
			"stdio/api-key": "openclaw mcp add vulnfrog --command /opt/vulnfrog/bin/vulnfrog --arg mcp --env VULNFROG_URL='https://hub.example' --env 'VULNFROG_API_KEY=${VULNFROG_API_KEY}'",
			"http/oauth":    "openclaw mcp add vulnfrog --transport streamable-http --url 'https://hub.example/mcp' --auth oauth",
			"http/api-key":  "openclaw mcp add vulnfrog --transport streamable-http --url 'https://hub.example/mcp' --header 'Authorization=Bearer ${VULNFROG_API_KEY}'",
		},
	},
	"cursor": {
		defaultOAuthTransport:  "stdio",
		defaultAPIKeyTransport: "stdio",
		snippets: map[string]string{
			"stdio/oauth":   mcpGoldenMCPStdioOAuth,
			"stdio/api-key": "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"args\": [\n        \"mcp\"\n      ],\n      \"command\": \"/opt/vulnfrog/bin/vulnfrog\",\n      \"env\": {\n        \"VULNFROG_API_KEY\": \"${env:VULNFROG_API_KEY}\",\n        \"VULNFROG_URL\": \"https://hub.example\"\n      }\n    }\n  }\n}",
			"http/oauth":    mcpGoldenMCPHTTPOAuth,
			"http/api-key":  "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"headers\": {\n        \"Authorization\": \"Bearer ${env:VULNFROG_API_KEY}\"\n      },\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}",
		},
	},
	"windsurf": {
		defaultOAuthTransport:  "stdio",
		defaultAPIKeyTransport: "stdio",
		snippets: map[string]string{
			"stdio/oauth":   mcpGoldenMCPStdioOAuth,
			"stdio/api-key": "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"args\": [\n        \"mcp\"\n      ],\n      \"command\": \"/opt/vulnfrog/bin/vulnfrog\",\n      \"env\": {\n        \"VULNFROG_API_KEY\": \"${env:VULNFROG_API_KEY}\",\n        \"VULNFROG_URL\": \"https://hub.example\"\n      }\n    }\n  }\n}",
			"http/oauth":    "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"serverUrl\": \"https://hub.example/mcp\"\n    }\n  }\n}",
			"http/api-key":  "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"headers\": {\n        \"Authorization\": \"Bearer ${env:VULNFROG_API_KEY}\"\n      },\n      \"serverUrl\": \"https://hub.example/mcp\"\n    }\n  }\n}",
		},
	},
	"cline": {
		defaultOAuthTransport:  "stdio",
		defaultAPIKeyTransport: "stdio",
		snippets: map[string]string{
			"stdio/oauth":   mcpGoldenMCPStdioOAuth,
			"stdio/api-key": "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"args\": [\n        \"mcp\"\n      ],\n      \"command\": \"/opt/vulnfrog/bin/vulnfrog\",\n      \"env\": {\n        \"VULNFROG_URL\": \"https://hub.example\"\n      }\n    }\n  }\n}",
			"http/oauth":    "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"type\": \"streamableHttp\",\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}",
			"http/api-key":  "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"headers\": {\n        \"Authorization\": \"Bearer YOUR_API_KEY\"\n      },\n      \"type\": \"streamableHttp\",\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}",
		},
	},
	"zed": {
		defaultOAuthTransport:  "stdio",
		defaultAPIKeyTransport: "stdio",
		snippets: map[string]string{
			"stdio/oauth":   "{\n  \"context_servers\": {\n    \"vulnfrog\": {\n      \"args\": [\n        \"mcp\"\n      ],\n      \"command\": \"/opt/vulnfrog/bin/vulnfrog\"\n    }\n  }\n}",
			"stdio/api-key": "{\n  \"context_servers\": {\n    \"vulnfrog\": {\n      \"args\": [\n        \"mcp\"\n      ],\n      \"command\": \"/opt/vulnfrog/bin/vulnfrog\",\n      \"env\": {\n        \"VULNFROG_URL\": \"https://hub.example\"\n      }\n    }\n  }\n}",
			"http/oauth":    "{\n  \"context_servers\": {\n    \"vulnfrog\": {\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}",
			"http/api-key":  "{\n  \"context_servers\": {\n    \"vulnfrog\": {\n      \"headers\": {\n        \"Authorization\": \"Bearer YOUR_API_KEY\"\n      },\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}",
		},
	},
}

const (
	mcpGoldenMCPStdioOAuth  = "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"args\": [\n        \"mcp\"\n      ],\n      \"command\": \"/opt/vulnfrog/bin/vulnfrog\"\n    }\n  }\n}"
	mcpGoldenMCPStdioAPIKey = "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"args\": [\n        \"mcp\"\n      ],\n      \"command\": \"/opt/vulnfrog/bin/vulnfrog\",\n      \"env\": {\n        \"VULNFROG_API_KEY\": \"vfk_GOLDEN_SECRET\",\n        \"VULNFROG_URL\": \"https://hub.example\"\n      }\n    }\n  }\n}"
	mcpGoldenMCPHTTPOAuth   = "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}"
	mcpGoldenMCPHTTPAPIKey  = "{\n  \"mcpServers\": {\n    \"vulnfrog\": {\n      \"headers\": {\n        \"Authorization\": \"Bearer vfk_GOLDEN_SECRET\"\n      },\n      \"url\": \"https://hub.example/mcp\"\n    }\n  }\n}"
)

func TestMCPConfigGoldenSnippetsAllClients(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	resolveExecutable = func() (string, error) { return "/opt/vulnfrog/bin/vulnfrog", nil }

	h := newCLI(t)
	url := "https://hub.example"
	key := "vfk_GOLDEN_SECRET"

	for _, client := range mcpTestClients {
		golden, ok := mcpGolden[client]
		if !ok {
			t.Fatalf("missing golden fixture for %s", client)
		}
		cases := []struct {
			name          string
			transportArg  string
			authArg       string
			wantTransport string
			wantKey       string
		}{
			{name: "default_oauth", transportArg: "auto", authArg: "oauth", wantTransport: golden.defaultOAuthTransport, wantKey: golden.defaultOAuthTransport + "/oauth"},
			{name: "default_api_key", transportArg: "auto", authArg: "api-key", wantTransport: golden.defaultAPIKeyTransport, wantKey: golden.defaultAPIKeyTransport + "/api-key"},
			{name: "explicit_stdio_oauth", transportArg: "stdio", authArg: "oauth", wantTransport: "stdio", wantKey: "stdio/oauth"},
			{name: "explicit_stdio_api_key", transportArg: "stdio", authArg: "api-key", wantTransport: "stdio", wantKey: "stdio/api-key"},
			{name: "explicit_http_oauth", transportArg: "http", authArg: "oauth", wantTransport: "http", wantKey: "http/oauth"},
			{name: "explicit_http_api_key", transportArg: "http", authArg: "api-key", wantTransport: "http", wantKey: "http/api-key"},
		}
		for _, tc := range cases {
			t.Run(client+"/"+tc.name, func(t *testing.T) {
				code, out, _ := h.run("mcp-config", "--client", client, "--transport", tc.transportArg,
					"--auth", tc.authArg, "--url", url, "--key", key, "--json")
				requireCode(t, code, 0)
				res := decodeMCPOutput(t, out)
				if res.Client != client || res.Auth != tc.authArg || res.Transport != tc.wantTransport || res.MCPURL != url+"/mcp" {
					t.Fatalf("meta = %+v, want client=%s auth=%s transport=%s", res, client, tc.authArg, tc.wantTransport)
				}
				want := golden.snippets[tc.wantKey]
				if want == "" {
					t.Fatalf("missing fixture for %s %s", client, tc.wantKey)
				}
				if res.Snippet != want {
					t.Fatalf("%s %s snippet:\n got: %q\nwant: %q", client, tc.wantKey, res.Snippet, want)
				}
				if opsIsNewMCPClient(client) {
					requireNotContains(t, out, key)
				}
			})
		}
	}
}

func TestMCPConfigOpenClawAuthAndTransportSyntax(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	bin := "/home/ops/.local/bin/vulnfrog"
	resolveExecutable = func() (string, error) { return bin, nil }

	h := newCLI(t)
	url := "https://hub.example"

	code, out, _ := h.run("mcp-config", "--client", "openclaw", "--transport", "stdio", "--auth", "api-key", "--url", url, "--json")
	requireCode(t, code, 0)
	res := decodeMCPOutput(t, out)
	if !strings.Contains(res.Snippet, "--env 'VULNFROG_API_KEY=${VULNFROG_API_KEY}'") {
		t.Fatalf("openclaw stdio env not single-quoted: %q", res.Snippet)
	}

	code, out, _ = h.run("mcp-config", "--client", "openclaw", "--transport", "http", "--auth", "oauth", "--url", url, "--json")
	requireCode(t, code, 0)
	res = decodeMCPOutput(t, out)
	if !strings.Contains(res.Snippet, "--transport streamable-http") || !strings.Contains(res.Snippet, "--auth oauth") {
		t.Fatalf("openclaw http oauth snippet = %q", res.Snippet)
	}

	code, out, _ = h.run("mcp-config", "--client", "openclaw", "--transport", "http", "--auth", "api-key", "--url", url, "--json")
	requireCode(t, code, 0)
	res = decodeMCPOutput(t, out)
	if !strings.Contains(res.Snippet, "--transport streamable-http") ||
		!strings.Contains(res.Snippet, "--header 'Authorization=Bearer ${VULNFROG_API_KEY}'") {
		t.Fatalf("openclaw http api-key snippet = %q", res.Snippet)
	}

	code, out, _ = h.run("mcp-config", "--client", "openclaw", "--transport", "http", "--auth", "oauth", "--url", url)
	requireCode(t, code, 0)
	requireContains(t, out, "openclaw mcp login vulnfrog")

	code, out, _ = h.run("mcp-config", "--client", "openclaw", "--transport", "http", "--auth", "api-key", "--url", url)
	requireCode(t, code, 0)
	requireNotContains(t, out, "openclaw mcp login vulnfrog")
}

func TestMCPConfigHermesHTTPOAuthAuthKey(t *testing.T) {
	h := newCLI(t)
	code, out, _ := h.run("mcp-config", "--client", "hermes", "--transport", "http", "--auth", "oauth", "--url", "https://hub.example", "--json")
	requireCode(t, code, 0)
	res := decodeMCPOutput(t, out)
	cfg := decodeHermesYAML(t, res.Snippet)
	entry := mcpServerEntry(t, cfg, "mcp_servers", "vulnfrog")
	if entry["url"] != "https://hub.example/mcp" || entry["auth"] != "oauth" {
		t.Fatalf("hermes http oauth entry = %v", entry)
	}
	if _, ok := entry["headers"]; ok {
		t.Fatalf("hermes http oauth should not include headers: %v", entry)
	}
}

func TestMCPConfigZedAPIKeyBehavior(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	bin := "/opt/vulnfrog/bin/vulnfrog"
	resolveExecutable = func() (string, error) { return bin, nil }

	h := newCLI(t)
	url := "https://hub.example"
	key := "vfk_ZED_RAW_KEY_MUST_NOT_LEAK"

	code, out, _ := h.run("mcp-config", "--client", "zed", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key, "--json")
	requireCode(t, code, 0)
	res := decodeMCPOutput(t, out)
	requireNotContains(t, out, key)
	var cfg map[string]any
	if err := json.Unmarshal([]byte(res.Snippet), &cfg); err != nil {
		t.Fatalf("decode zed snippet: %v", err)
	}
	entry := mcpServerEntry(t, cfg, "context_servers", "vulnfrog")
	env, _ := entry["env"].(map[string]any)
	if env["VULNFROG_URL"] != url {
		t.Fatalf("zed stdio env = %v", entry["env"])
	}
	if _, ok := env["VULNFROG_API_KEY"]; ok {
		t.Fatalf("zed stdio env must not clobber VULNFROG_API_KEY: %v", entry["env"])
	}

	code, out, _ = h.run("mcp-config", "--client", "zed", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key)
	requireCode(t, code, 0)
	requireContains(t, out, "export VULNFROG_API_KEY")
	requireContains(t, out, "inherits it")
	requireNotContains(t, out, key)

	code, out, _ = h.run("mcp-config", "--client", "zed", "--transport", "http", "--auth", "api-key", "--url", url, "--key", key, "--json")
	requireCode(t, code, 0)
	res = decodeMCPOutput(t, out)
	requireNotContains(t, res.Snippet, key)
	requireContains(t, res.Snippet, `"Authorization": "Bearer YOUR_API_KEY"`)
	cfg = map[string]any{}
	if err := json.Unmarshal([]byte(res.Snippet), &cfg); err != nil {
		t.Fatalf("decode zed http snippet: %v", err)
	}
	entry = mcpServerEntry(t, cfg, "context_servers", "vulnfrog")
	headers, _ := entry["headers"].(map[string]any)
	if headers["Authorization"] != "Bearer YOUR_API_KEY" {
		t.Fatalf("zed http api-key headers = %v", entry["headers"])
	}

	code, out, _ = h.run("mcp-config", "--client", "zed", "--transport", "http", "--auth", "api-key", "--url", url, "--key", key)
	requireCode(t, code, 0)
	requireContains(t, out, "--transport stdio")
	requireContains(t, out, "--auth oauth")
	requireNotContains(t, out, key)

	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	seed := "{\"theme\":\"dark\"}\n"
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := h.run("mcp-config", "--client", "zed", "--transport", "http", "--auth", "api-key",
		"--url", url, "--key", key, "--write", "--path", path)
	requireCode(t, code, 1)
	requireContains(t, errOut, "refusing to write Zed HTTP API-key config")
	raw, _ := os.ReadFile(path)
	if string(raw) != seed {
		t.Fatalf("zed settings modified on refusal: %s", raw)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("zed backup should not be created on refusal: %v", err)
	}

	missing := filepath.Join(dir, "absent", "settings.json")
	code, _, errOut = h.run("mcp-config", "--client", "zed", "--transport", "http", "--auth", "api-key",
		"--url", url, "--key", key, "--write", "--path", missing)
	requireCode(t, code, 1)
	requireContains(t, errOut, "refusing to write Zed HTTP API-key config")
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("zed write should not create file on refusal: %v", err)
	}
}

func TestMCPConfigClineHintMentionsCLIAndVSCodeExtension(t *testing.T) {
	h := newCLI(t)
	for _, args := range [][]string{
		{"mcp-config", "--client", "cline", "--url", "https://hub.example"},
		{"mcp-config", "--client", "cline", "--auth", "api-key", "--url", "https://hub.example"},
	} {
		code, out, _ := h.run(args...)
		requireCode(t, code, 0)
		requireContains(t, out, "Cline CLI")
		requireContains(t, out, "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json")
		requireContains(t, out, "--path")
	}
}

func TestMCPConfigNewClientsNeverLeakSecrets(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	resolveExecutable = func() (string, error) { return "/opt/vulnfrog/bin/vulnfrog", nil }

	apiKey := "vfk_RAW_API_KEY_MUST_NOT_LEAK"
	accessToken := "oauth_access_token_must_not_leak"
	refreshToken := "oauth_refresh_token_must_not_leak"
	url := "https://hub.example"

	for _, client := range mcpTestNewClients {
		h := newCLI(t)
		cfg := "server_url: " + url + "\napi_key: " + apiKey + "\naccess_token: " + accessToken + "\nrefresh_token: " + refreshToken + "\n"
		if err := os.WriteFile(h.configPath, []byte(cfg), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		for _, authMode := range []string{"oauth", "api-key"} {
			for _, transport := range []string{"auto", "stdio", "http"} {
				code, out, errOut := h.run("mcp-config", "--client", client, "--auth", authMode, "--transport", transport, "--json")
				requireCode(t, code, 0)
				for _, secret := range []string{apiKey, accessToken, refreshToken} {
					requireNotContains(t, out, secret)
					requireNotContains(t, errOut, secret)
				}
			}
		}

		if client == "openclaw" {
			continue
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		if client == "hermes" {
			path = filepath.Join(dir, "config.yaml")
		}
		code, out, errOut := h.run("mcp-config", "--client", client, "--auth", "api-key", "--write", "--path", path, "--json")
		requireCode(t, code, 0)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s read written config: %v", client, err)
		}
		for _, secret := range []string{apiKey, accessToken, refreshToken} {
			requireNotContains(t, string(raw), secret)
			requireNotContains(t, out, secret)
			requireNotContains(t, errOut, secret)
		}
	}
}

func TestMCPConfigNewClientPathsWithSpaces(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	bin := "/Applications/Vuln Frog/vulnfrog"
	resolveExecutable = func() (string, error) { return bin, nil }

	h := newCLI(t)
	url := "https://hub.example"

	for _, client := range mcpTestNewClients {
		code, out, _ := h.run("mcp-config", "--client", client, "--transport", "stdio", "--url", url, "--json")
		requireCode(t, code, 0)
		res := decodeMCPOutput(t, out)
		switch client {
		case "hermes":
			cfg := decodeHermesYAML(t, res.Snippet)
			entry := mcpServerEntry(t, cfg, "mcp_servers", "vulnfrog")
			if entry["command"] != bin {
				t.Fatalf("hermes spaced command = %v", entry["command"])
			}
		case "openclaw":
			if res.Snippet != "openclaw mcp add vulnfrog --command '"+bin+"' --arg mcp" {
				t.Fatalf("openclaw spaced snippet = %q", res.Snippet)
			}
		case "cursor", "windsurf", "cline":
			var cfg map[string]any
			if err := json.Unmarshal([]byte(res.Snippet), &cfg); err != nil {
				t.Fatalf("%s snippet invalid JSON: %v", client, err)
			}
			entry := mcpServerEntry(t, cfg, "mcpServers", "vulnfrog")
			if entry["command"] != bin {
				t.Fatalf("%s spaced command = %v", client, entry["command"])
			}
		case "zed":
			var cfg map[string]any
			if err := json.Unmarshal([]byte(res.Snippet), &cfg); err != nil {
				t.Fatalf("zed snippet invalid JSON: %v", err)
			}
			entry := mcpServerEntry(t, cfg, "context_servers", "vulnfrog")
			if entry["command"] != bin {
				t.Fatalf("zed spaced command = %v", entry["command"])
			}
		}
	}

	code, out, _ := h.run("mcp-config", "--client", "codex", "--transport", "stdio", "--url", url, "--json")
	requireCode(t, code, 0)
	res := decodeMCPOutput(t, out)
	requireContains(t, res.Snippet, `command = "/Applications/Vuln Frog/vulnfrog"`)

	code, out, _ = h.run("mcp-config", "--client", "claude", "--transport", "stdio", "--url", url, "--json")
	requireCode(t, code, 0)
	res = decodeMCPOutput(t, out)
	requireContains(t, res.Snippet, "claude mcp add --transport stdio vulnfrog -- '/Applications/Vuln Frog/vulnfrog' mcp")
}

func TestMCPConfigNewClientsWriteJSONMerge(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	bin := "/opt/vulnfrog/bin/vulnfrog"
	resolveExecutable = func() (string, error) { return bin, nil }

	h := newCLI(t)
	url := "https://hub.example"
	key := "vfk_WRITE_SECRET_NOT_IN_FILE"

	cases := []struct {
		client string
		key    string
		http   bool
	}{
		{client: "cursor", key: "mcpServers"},
		{client: "windsurf", key: "mcpServers"},
		{client: "cline", key: "mcpServers"},
		{client: "zed", key: "context_servers"},
	}
	for _, tc := range cases {
		t.Run(tc.client, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "settings.json")
			seed := map[string]any{
				"theme": "dark",
				tc.key: map[string]any{
					"other":    map[string]any{"command": "other-bin", "args": []string{"serve"}},
					"vulnfrog": map[string]any{"stale": "yes"},
				},
			}
			encoded, err := json.MarshalIndent(seed, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			originalData := string(encoded) + "\n"
			if err := os.WriteFile(path, []byte(originalData), 0o644); err != nil {
				t.Fatal(err)
			}
			args := []string{"mcp-config", "--client", tc.client, "--auth", "api-key",
				"--url", url, "--key", key, "--write", "--path", path, "--json"}
			if tc.http {
				args = append(args, "--transport", "http")
			}
			code, out, errOut := h.run(args...)
			if code != 0 {
				t.Fatalf("write failed code=%d err=%s", code, errOut)
			}
			res := decodeMCPOutput(t, out)
			if res.Written == nil || !*res.Written || res.Path != path || res.BackupPath != path+".bak" {
				t.Fatalf("write output = %+v", res)
			}
			requireNotContains(t, out, key)
			requireNotContains(t, errOut, key)

			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("written permissions = %o, want 600", perm)
			}
			backup, err := os.ReadFile(path + ".bak")
			if err != nil {
				t.Fatalf("read backup: %v", err)
			}
			if string(backup) != originalData {
				t.Fatalf("backup did not preserve original")
			}
			backupInfo, err := os.Stat(path + ".bak")
			if err != nil {
				t.Fatal(err)
			}
			if perm := backupInfo.Mode().Perm(); perm != 0o600 {
				t.Fatalf("backup permissions = %o, want 600", perm)
			}

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			requireNotContains(t, string(raw), key)
			var merged map[string]any
			if err := json.Unmarshal(raw, &merged); err != nil {
				t.Fatalf("decode merged: %v", err)
			}
			if merged["theme"] != "dark" {
				t.Fatalf("unrelated top-level key lost: %v", merged)
			}
			servers := merged[tc.key].(map[string]any)
			if _, ok := servers["other"]; !ok {
				t.Fatalf("unrelated server lost: %v", servers)
			}
			entry := servers["vulnfrog"].(map[string]any)
			if _, stale := entry["stale"]; stale {
				t.Fatalf("stale vulnfrog entry survived: %v", entry)
			}
			if tc.http {
				if tc.client == "cline" {
					if entry["type"] != "streamableHttp" || entry["url"] != url+"/mcp" {
						t.Fatalf("cline http entry = %v", entry)
					}
				} else if entry["url"] != url+"/mcp" {
					t.Fatalf("%s url = %v", tc.client, entry)
				}
				headers, _ := entry["headers"].(map[string]any)
				if headers["Authorization"] != "Bearer ${env:VULNFROG_API_KEY}" {
					t.Fatalf("headers = %v", entry["headers"])
				}
			} else {
				if entry["command"] != bin {
					t.Fatalf("command = %v", entry["command"])
				}
				env, _ := entry["env"].(map[string]any)
				if env["VULNFROG_URL"] != url {
					t.Fatalf("env = %v", entry["env"])
				}
				if tc.client == "zed" || tc.client == "cline" {
					if _, ok := env["VULNFROG_API_KEY"]; ok {
						t.Fatalf("%s env must not include VULNFROG_API_KEY: %v", tc.client, env)
					}
				} else if env["VULNFROG_API_KEY"] != "${env:VULNFROG_API_KEY}" {
					t.Fatalf("env = %v", entry["env"])
				}
			}
		})
	}
}

func TestMCPConfigJSONMergePreservesPrecisionAndRejectsDuplicates(t *testing.T) {
	h := newCLI(t)
	url := "https://hub.example"

	for _, client := range []struct {
		name string
		key  string
	}{
		{name: "cursor", key: "mcpServers"},
		{name: "windsurf", key: "mcpServers"},
		{name: "cline", key: "mcpServers"},
		{name: "zed", key: "context_servers"},
	} {
		t.Run(client.name+"_preserves_large_int", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			seed := `{"theme":"dark","big":9007199254740993,"nested":{"bigger":9007199254740995},"` + client.key + `":{"other":{"url":"https://other.example/mcp"}}}`
			if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", client.name, "--url", url, "--write", "--path", path, "--json")
			requireCode(t, code, 0)
			if errOut != "" {
				t.Fatalf("unexpected error: %s", errOut)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{`"big": 9007199254740993`, `"bigger": 9007199254740995`} {
				if !strings.Contains(string(raw), want) {
					t.Fatalf("%s lost integer precision, missing %s in:\n%s", client.name, want, raw)
				}
			}
			requireNotContains(t, string(raw), "e+")
			requireNotContains(t, string(raw), "9007199254740992")
			requireNotContains(t, string(raw), "9007199254740994")
		})

		t.Run(client.name+"_rejects_duplicate_keys", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				seed string
			}{
				{name: "top_level", seed: "{\"theme\":\"dark\",\"theme\":\"light\"}\n"},
				{name: "nested", seed: "{\"theme\":\"dark\",\"" + client.key + "\":{\"a\":{},\"a\":{}}}\n"},
				{name: "duplicate_in_array_item", seed: "{\"theme\":\"dark\",\"list\":[{\"a\":1,\"a\":2}]}\n"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "settings.json")
					if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
						t.Fatal(err)
					}
					code, _, errOut := h.run("mcp-config", "--client", client.name, "--url", url, "--write", "--path", path)
					requireCode(t, code, 1)
					requireContains(t, errOut, "duplicate key")
					raw, _ := os.ReadFile(path)
					if string(raw) != tc.seed {
						t.Fatalf("%s duplicate-key file was modified", client.name)
					}
					if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
						t.Fatalf("%s backup should not be created on duplicate key: %v", client.name, err)
					}
				})
			}
		})

		t.Run(client.name+"_rejects_trailing_tokens", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			seed := "{\"theme\":\"dark\"} {\"extra\":1}\n"
			if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", client.name, "--url", url, "--write", "--path", path)
			requireCode(t, code, 1)
			requireContains(t, errOut, "invalid JSON")
			raw, _ := os.ReadFile(path)
			if string(raw) != seed {
				t.Fatalf("%s trailing-token file was modified", client.name)
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Fatalf("%s backup should not be created on trailing tokens: %v", client.name, err)
			}
		})
	}

	for _, client := range []struct {
		name string
		key  string
	}{
		{name: "claude", key: "mcpServers"},
		{name: "opencode", key: "mcp"},
	} {
		t.Run(client.name+"_preserves_large_int", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			seed := `{"theme":"dark","big":9007199254740993,"` + client.key + `":{"other":{"url":"https://other.example/mcp"}}}`
			if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", client.name, "--url", url, "--write", "--path", path, "--json")
			requireCode(t, code, 0)
			if errOut != "" {
				t.Fatalf("unexpected error: %s", errOut)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), `"big": 9007199254740993`) {
				t.Fatalf("%s lost integer precision in:\n%s", client.name, raw)
			}
			requireNotContains(t, string(raw), "e+")
		})

		t.Run(client.name+"_rejects_duplicate_keys", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			seed := "{\"theme\":\"dark\",\"theme\":\"light\"}\n"
			if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", client.name, "--url", url, "--write", "--path", path)
			requireCode(t, code, 1)
			requireContains(t, errOut, "duplicate key")
			raw, _ := os.ReadFile(path)
			if string(raw) != seed {
				t.Fatalf("%s duplicate-key file was modified", client.name)
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Fatalf("%s backup should not be created on duplicate key: %v", client.name, err)
			}
		})
	}
}

func TestMCPConfigHermesWriteMerge(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	bin := "/opt/vulnfrog/bin/vulnfrog"
	resolveExecutable = func() (string, error) { return bin, nil }

	h := newCLI(t)
	url := "https://hub.example"
	key := "vfk_HERMES_SECRET"
	path := filepath.Join(t.TempDir(), "config.yaml")
	originalYAML := "theme: dark\n\nmcp_servers:\n  other:\n    command: other-bin\n    args:\n      - serve\n"
	if err := os.WriteFile(path, []byte(originalYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := h.run("mcp-config", "--client", "hermes", "--auth", "api-key",
		"--url", url, "--key", key, "--write", "--path", path, "--json")
	if code != 0 {
		t.Fatalf("hermes write failed code=%d err=%s", code, errOut)
	}
	res := decodeMCPOutput(t, out)
	if res.Written == nil || !*res.Written || res.Path != path || res.BackupPath != path+".bak" {
		t.Fatalf("hermes write output = %+v", res)
	}
	requireNotContains(t, out, key)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("hermes permissions = %o, want 600", perm)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != originalYAML {
		t.Fatalf("hermes backup did not preserve original")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	requireNotContains(t, string(raw), key)
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("decode merged hermes YAML: %v\n%s", err, raw)
	}
	if cfg["theme"] != "dark" {
		t.Fatalf("hermes theme lost: %v", cfg)
	}
	servers, _ := cfg["mcp_servers"].(map[string]any)
	if _, ok := servers["other"]; !ok {
		t.Fatalf("hermes unrelated server lost: %v", servers)
	}
	entry, _ := servers["vulnfrog"].(map[string]any)
	if entry["command"] != bin {
		t.Fatalf("hermes command = %v", entry["command"])
	}
	env, _ := entry["env"].(map[string]any)
	if env["VULNFROG_URL"] != url || env["VULNFROG_API_KEY"] != "${VULNFROG_API_KEY}" {
		t.Fatalf("hermes env = %v", entry["env"])
	}

	// Create-from-scratch path with HTTP OAuth adds auth: oauth.
	newPath := filepath.Join(t.TempDir(), "nested", "config.yaml")
	code, _, errOut = h.run("mcp-config", "--client", "hermes", "--transport", "http",
		"--url", url, "--write", "--path", newPath)
	if code != 0 {
		t.Fatalf("hermes create failed code=%d err=%s", code, errOut)
	}
	raw, err = os.ReadFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg = map[string]any{}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("decode new hermes YAML: %v\n%s", err, raw)
	}
	entry = mcpServerEntry(t, cfg, "mcp_servers", "vulnfrog")
	if entry["url"] != url+"/mcp" || entry["auth"] != "oauth" {
		t.Fatalf("hermes http oauth entry = %v", entry)
	}
	if _, err := os.Stat(newPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("backup should not be created for new file: %v", err)
	}
}

func TestMCPConfigNewClientsRefuseUnsafeFiles(t *testing.T) {
	h := newCLI(t)
	url := "https://hub.example"

	jsonClients := []struct {
		client string
		key    string
	}{
		{client: "cursor", key: "mcpServers"},
		{client: "windsurf", key: "mcpServers"},
		{client: "cline", key: "mcpServers"},
		{client: "zed", key: "context_servers"},
	}
	for _, tc := range jsonClients {
		t.Run(tc.client+"_jsonc", func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "settings.json")
			for _, seed := range []string{
				"{\n  // comment\n  \"theme\": \"dark\"\n}\n",
				"{\n  /* block */ \"theme\": \"dark\"\n}\n",
			} {
				if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
					t.Fatal(err)
				}
				code, _, errOut := h.run("mcp-config", "--client", tc.client, "--url", url, "--write", "--path", path)
				requireCode(t, code, 1)
				requireContains(t, errOut, "refusing to rewrite JSONC file")
				raw, _ := os.ReadFile(path)
				if string(raw) != seed {
					t.Fatalf("%s JSONC file was modified", tc.client)
				}
				if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
					t.Fatalf("%s backup should not be created on refusal", tc.client)
				}
			}
		})
		t.Run(tc.client+"_trailing_comma", func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "settings.json")
			seed := "{\n  \"theme\": \"dark\",\n}\n"
			if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", tc.client, "--url", url, "--write", "--path", path)
			requireCode(t, code, 1)
			requireContains(t, errOut, "invalid JSON")
			raw, _ := os.ReadFile(path)
			if string(raw) != seed {
				t.Fatalf("%s trailing-comma file was modified", tc.client)
			}
		})
		t.Run(tc.client+"_non_object_key", func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "settings.json")
			seed := "{\"" + tc.key + "\":[\"bad\"]}\n"
			if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", tc.client, "--url", url, "--write", "--path", path)
			requireCode(t, code, 1)
			requireContains(t, errOut, "not a JSON object")
			raw, _ := os.ReadFile(path)
			if string(raw) != seed {
				t.Fatalf("%s non-object key file was modified", tc.client)
			}
		})
		t.Run(tc.client+"_non_object_root", func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "settings.json")
			seed := "[\"not\", \"an\", \"object\"]\n"
			if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", tc.client, "--url", url, "--write", "--path", path)
			requireCode(t, code, 1)
			requireContains(t, errOut, "not an object")
			raw, _ := os.ReadFile(path)
			if string(raw) != seed {
				t.Fatalf("%s non-object root was modified", tc.client)
			}
		})
		t.Run(tc.client+"_string_with_slashes_ok", func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "settings.json")
			seed := "{\"theme\":\"https://example.com/a/*b*/\", \"url\":\"x//y\"}\n"
			if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", tc.client, "--url", url, "--write", "--path", path, "--json")
			requireCode(t, code, 0)
			if errOut != "" {
				t.Fatalf("unexpected error: %s", errOut)
			}
		})
	}

	hermesRefusals := []struct {
		name string
		seed string
		want []string
	}{
		{
			name: "comments",
			seed: "# user comment\nmcp_servers:\n  other:\n    command: other-bin\n",
			want: []string{"refusing to rewrite", "comments or advanced syntax"},
		},
		{
			name: "inline_comment",
			seed: "mcp_servers:\n  # nested comment\n  other:\n    command: other-bin\n",
			want: []string{"refusing to rewrite", "comments or advanced syntax"},
		},
		{
			name: "anchors_and_aliases",
			seed: "defaults: &defaults\n  command: other-bin\nmcp_servers:\n  other: *defaults\n",
			want: []string{"refusing to rewrite", "comments or advanced syntax"},
		},
		{
			name: "merge_key",
			seed: "base: &base\n  command: other-bin\nmcp_servers:\n  other:\n    <<: *base\n",
			want: []string{"refusing to rewrite", "comments or advanced syntax"},
		},
		{
			name: "multiple_docs",
			seed: "mcp_servers:\n  other:\n    command: other-bin\n---\nfoo: bar\n",
			want: []string{"refusing to rewrite", "multiple YAML documents"},
		},
		{
			name: "top_level_sequence",
			seed: "- a\n- b\n",
			want: []string{"refusing to overwrite", "not a mapping"},
		},
		{
			name: "mcp_servers_not_mapping",
			seed: "mcp_servers:\n  - a\n  - b\n",
			want: []string{"refusing to overwrite", "not a YAML mapping"},
		},
		{
			name: "custom_tag",
			seed: "theme: !custom dark\nmcp_servers:\n  other:\n    command: other-bin\n",
			want: []string{"refusing to rewrite", "comments or advanced syntax"},
		},
		{
			name: "duplicate_top_level_key",
			seed: "theme: dark\ntheme: light\nmcp_servers:\n  other:\n    command: other-bin\n",
			want: []string{"refusing to rewrite", "duplicate YAML key"},
		},
		{
			name: "duplicate_nested_key",
			seed: "mcp_servers:\n  other:\n    command: other-bin\n    command: other-two\n",
			want: []string{"refusing to rewrite", "duplicate YAML key"},
		},
		{
			name: "duplicate_server_name",
			seed: "mcp_servers:\n  vulnfrog:\n    command: a\n  vulnfrog:\n    command: b\n",
			want: []string{"refusing to rewrite", "duplicate YAML key"},
		},
	}
	for _, tc := range hermesRefusals {
		t.Run("hermes_"+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := h.run("mcp-config", "--client", "hermes", "--url", url, "--write", "--path", path)
			requireCode(t, code, 1)
			for _, want := range tc.want {
				requireContains(t, errOut, want)
			}
			raw, _ := os.ReadFile(path)
			if string(raw) != tc.seed {
				t.Fatalf("unsafe Hermes file was modified:\n%s", raw)
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Fatalf("hermes backup should not be created on refusal")
			}
		})
	}
}

func TestMCPConfigOpenClawWriteIsPrintOnly(t *testing.T) {
	h := newCLI(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "should-not-exist.json")
	code, out, errOut := h.run("mcp-config", "--client", "openclaw", "--auth", "api-key",
		"--url", "https://hub.example", "--key", "vfk_OPENCLAW_SECRET", "--write", "--path", path, "--json")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("openclaw --write printed error: %s", errOut)
	}
	res := decodeMCPOutput(t, out)
	if res.Written == nil || *res.Written {
		t.Fatalf("openclaw written = %v, want false", res.Written)
	}
	if res.Action != "openclaw_mcp_add" || res.Instruction == "" || res.Snippet == "" {
		t.Fatalf("openclaw write output = %+v", res)
	}
	requireContains(t, res.Snippet, "openclaw mcp add vulnfrog")
	requireNotContains(t, out, "vfk_OPENCLAW_SECRET")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("openclaw --write should not create a file: %v", err)
	}

	code, out, errOut = h.run("mcp-config", "--client", "openclaw", "--url", "https://hub.example", "--write")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("openclaw text --write printed error: %s", errOut)
	}
	requireContains(t, out, "openclaw mcp add vulnfrog")
	requireContains(t, out, "native CLI")
}

func TestMCPConfigNewClientAliasesAndErrors(t *testing.T) {
	h := newCLI(t)
	url := "https://hub.example"

	for _, raw := range []string{" OpenClaw ", "open-claw", "OPEN-CLAW"} {
		code, out, _ := h.run("mcp-config", "--client", raw, "--url", url, "--json")
		requireCode(t, code, 0)
		res := decodeMCPOutput(t, out)
		if res.Client != "openclaw" || res.Transport != "stdio" {
			t.Fatalf("alias %q resolved to %+v", raw, res)
		}
	}
	for _, raw := range []string{" HERMES ", "Cursor", "ZED", "Windsurf", "CLINE"} {
		code, out, _ := h.run("mcp-config", "--client", raw, "--url", url, "--json")
		requireCode(t, code, 0)
		res := decodeMCPOutput(t, out)
		if res.Transport != "stdio" {
			t.Fatalf("case-insensitive %q transport = %q", raw, res.Transport)
		}
	}

	code, _, errOut := h.run("mcp-config", "--client", "bogus", "--url", url)
	requireCode(t, code, 2)
	for _, client := range mcpTestClients {
		requireContains(t, errOut, client)
	}

	code, _, errOut = h.run("mcp-config", "--client", "cursor", "--transport", "bogus", "--url", url)
	requireCode(t, code, 2)
	requireContains(t, errOut, `unknown transport "bogus"`)

	code, _, errOut = h.run("mcp-config", "--client", "cursor", "--auth", "bogus", "--url", url)
	requireCode(t, code, 2)
	requireContains(t, errOut, `unknown auth mode "bogus"`)

	code, _, errOut = h.run("mcp-config", "--client", "cursor", "extra", "--url", url)
	requireContains(t, errOut, "usage: vulnfrog mcp-config")
	for _, client := range mcpTestClients {
		requireContains(t, errOut, client)
	}
}

func TestMCPConfigClineAPIKeyBehavior(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	bin := "/opt/vulnfrog/bin/vulnfrog"
	resolveExecutable = func() (string, error) { return bin, nil }

	h := newCLI(t)
	url := "https://hub.example"
	key := "vfk_CLINE_RAW_KEY_MUST_NOT_LEAK"

	code, out, _ := h.run("mcp-config", "--client", "cline", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key, "--json")
	requireCode(t, code, 0)
	res := decodeMCPOutput(t, out)
	requireNotContains(t, out, key)
	requireNotContains(t, res.Snippet, "${env:VULNFROG_API_KEY}")
	var cfg map[string]any
	if err := json.Unmarshal([]byte(res.Snippet), &cfg); err != nil {
		t.Fatalf("decode cline snippet: %v", err)
	}
	entry := mcpServerEntry(t, cfg, "mcpServers", "vulnfrog")
	env, _ := entry["env"].(map[string]any)
	if env["VULNFROG_URL"] != url {
		t.Fatalf("cline stdio env = %v", entry["env"])
	}
	if _, ok := env["VULNFROG_API_KEY"]; ok {
		t.Fatalf("cline stdio env must not clobber VULNFROG_API_KEY: %v", entry["env"])
	}

	code, out, _ = h.run("mcp-config", "--client", "cline", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key)
	requireCode(t, code, 0)
	requireContains(t, out, "export VULNFROG_API_KEY")
	requireContains(t, out, "inherits it")
	requireNotContains(t, out, key)

	code, out, _ = h.run("mcp-config", "--client", "cline", "--transport", "http", "--auth", "api-key", "--url", url, "--key", key, "--json")
	requireCode(t, code, 0)
	res = decodeMCPOutput(t, out)
	requireNotContains(t, res.Snippet, key)
	requireContains(t, res.Snippet, `"Authorization": "Bearer YOUR_API_KEY"`)
	cfg = map[string]any{}
	if err := json.Unmarshal([]byte(res.Snippet), &cfg); err != nil {
		t.Fatalf("decode cline http snippet: %v", err)
	}
	entry = mcpServerEntry(t, cfg, "mcpServers", "vulnfrog")
	headers, _ := entry["headers"].(map[string]any)
	if headers["Authorization"] != "Bearer YOUR_API_KEY" {
		t.Fatalf("cline http api-key headers = %v", entry["headers"])
	}

	code, out, _ = h.run("mcp-config", "--client", "cline", "--transport", "http", "--auth", "api-key", "--url", url, "--key", key)
	requireCode(t, code, 0)
	requireContains(t, out, "--transport stdio")
	requireContains(t, out, "--auth oauth")
	requireNotContains(t, out, key)

	dir := t.TempDir()
	path := filepath.Join(dir, "cline_mcp_settings.json")
	seed := "{\"theme\":\"dark\"}\n"
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := h.run("mcp-config", "--client", "cline", "--transport", "http", "--auth", "api-key",
		"--url", url, "--key", key, "--write", "--path", path)
	requireCode(t, code, 1)
	requireContains(t, errOut, "refusing to write Cline HTTP API-key config")
	raw, _ := os.ReadFile(path)
	if string(raw) != seed {
		t.Fatalf("cline settings modified on refusal: %s", raw)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("cline backup should not be created on refusal: %v", err)
	}

	missing := filepath.Join(dir, "absent", "cline_mcp_settings.json")
	code, _, errOut = h.run("mcp-config", "--client", "cline", "--transport", "http", "--auth", "api-key",
		"--url", url, "--key", key, "--write", "--path", missing)
	requireCode(t, code, 1)
	requireContains(t, errOut, "refusing to write Cline HTTP API-key config")
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("cline write should not create file on refusal: %v", err)
	}
}

func TestMCPConfigRejectsUserinfoAcrossClients(t *testing.T) {
	h := newCLI(t)
	secret := "supersecretpass"
	rawURL := "https://user:" + secret + "@hub.example"
	for _, client := range []string{"cursor", "claude", "hermes", "openclaw", "opencode", "windsurf", "cline", "zed"} {
		code, out, errOut := h.run("mcp-config", "--client", client, "--url", rawURL, "--json")
		requireCode(t, code, 2)
		requireContains(t, errOut, "invalid server URL: embedded credentials are not allowed")
		requireNotContains(t, out, secret)
		requireNotContains(t, errOut, secret)
	}
}

func TestMCPConfigRejectsRemotePlaintextHTTPAPIKey(t *testing.T) {
	h := newCLI(t)
	remote := "http://hub.example"
	for _, client := range []string{"cursor", "windsurf", "cline", "zed", "hermes", "openclaw", "claude", "opencode"} {
		code, out, errOut := h.run("mcp-config", "--client", client, "--auth", "api-key", "--url", remote, "--json")
		requireCode(t, code, 2)
		requireContains(t, errOut, "refusing to generate api-key MCP config for remote plaintext HTTP URL; use https://")
		if out != "" {
			t.Fatalf("%s produced stdout on rejection: %s", client, out)
		}
	}
	loopback := "http://127.0.0.1:8080"
	for _, client := range []string{"cursor", "windsurf", "cline", "zed", "hermes", "openclaw", "claude", "opencode"} {
		code, out, errOut := h.run("mcp-config", "--client", client, "--auth", "api-key", "--url", loopback, "--json")
		if code != 0 {
			t.Fatalf("%s loopback rejected code=%d err=%s", client, code, errOut)
		}
		res := decodeMCPOutput(t, out)
		if !strings.Contains(res.MCPURL, loopback) && !strings.Contains(res.Snippet, loopback) {
			t.Fatalf("%s loopback output missing URL: %+v", client, res)
		}
	}
	for _, loopback := range []string{"http://localhost:8080", "http://[::1]:8080"} {
		code, _, errOut := h.run("mcp-config", "--client", "cursor", "--auth", "api-key", "--url", loopback, "--json")
		if code != 0 {
			t.Fatalf("loopback %s rejected code=%d err=%s", loopback, code, errOut)
		}
	}
}

func TestMCPConfigNewClientsRejectQueryAndFragment(t *testing.T) {
	h := newCLI(t)
	for _, rawURL := range []string{"https://hub.example?x=1", "https://hub.example/path?x=1", "https://hub.example#frag"} {
		for _, client := range mcpTestNewClients {
			code, out, errOut := h.run("mcp-config", "--client", client, "--url", rawURL, "--json")
			requireCode(t, code, 2)
			requireContains(t, errOut, "query strings and fragments are not allowed")
			if out != "" {
				t.Fatalf("%s %s produced stdout on rejection: %s", client, rawURL, out)
			}
		}
	}
}

func setTestHome(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
}

func TestMCPConfigDefaultPathsForNewClients(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	cases := map[string]string{
		"hermes":   filepath.Join(home, ".hermes", "config.yaml"),
		"cursor":   filepath.Join(home, ".cursor", "mcp.json"),
		"windsurf": filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		"cline":    filepath.Join(home, ".cline", "data", "settings", "cline_mcp_settings.json"),
		"zed":      filepath.Join(home, ".config", "zed", "settings.json"),
	}
	for client, want := range cases {
		got, err := opsDefaultMCPConfigPath(client)
		if err != nil {
			t.Fatalf("%s default path error: %v", client, err)
		}
		if got != want {
			t.Fatalf("%s default path = %q, want %q", client, got, want)
		}
	}

	h := newCLI(t)
	code, out, _ := h.run("mcp-config", "--client", "cursor", "--url", "https://hub.example")
	requireCode(t, code, 0)
	requireContains(t, out, "Cursor MCP configuration")
	requireContains(t, out, "~/.cursor/mcp.json")

	for client, title := range map[string]string{
		"hermes": "Hermes", "openclaw": "OpenClaw", "cursor": "Cursor",
		"windsurf": "Windsurf", "cline": "Cline", "zed": "Zed",
	} {
		code, out, _ := h.run("mcp-config", "--client", client, "--url", "https://hub.example")
		requireCode(t, code, 0)
		requireContains(t, out, title+" MCP configuration")
	}
}

func TestDetectInstalledMCPClientsZeroFalsePositives(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o700); err != nil {
		t.Fatal(err)
	}
	setTestHome(t, home)
	t.Chdir(cwd)
	if got := detectInstalledMCPClients(); len(got) != 0 {
		t.Fatalf("detected clients in empty home = %v, want none", got)
	}
	if got := detectInstalledMCPClientsIn(home, cwd); len(got) != 0 {
		t.Fatalf("detected clients in empty home = %v, want none", got)
	}
	for _, rel := range []string{".claude.json", ".claude", ".codex", ".cursor", ".config/opencode", ".config/zed", ".codeium/windsurf", ".cline", ".gemini/config", ".pi/agent", ".hermes"} {
		if _, err := os.Stat(filepath.Join(home, rel)); !os.IsNotExist(err) {
			t.Fatalf("detection must not create %s", rel)
		}
	}
}

func TestDetectInstalledMCPClientsSpecificDirs(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	cwd := t.TempDir()
	for _, rel := range []string{".claude", ".codex", ".cursor", ".config/zed", ".hermes"} {
		if err := os.MkdirAll(filepath.Join(home, filepath.FromSlash(rel)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if got := detectInstalledMCPClientsIn(home, cwd); strings.Join(got, ",") != "claude,codex,cursor,zed,hermes" {
		t.Fatalf("detected = %v, want claude,codex,cursor,zed,hermes", got)
	}
	for _, rel := range []string{".config/opencode", ".codeium/windsurf", ".cline", ".gemini/config", ".pi/agent"} {
		if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Fatalf("detection must not create %s", rel)
		}
	}
	if err := os.WriteFile(filepath.Join(cwd, "opencode.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := detectInstalledMCPClientsIn(home, cwd); strings.Join(got, ",") != "claude,codex,cursor,opencode,zed,hermes" {
		t.Fatalf("detected with cwd opencode = %v", got)
	}
}

func TestWriteDetectedMCPClient(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })
	bin := "/opt/vulnfrog/bin/vulnfrog"
	resolveExecutable = func() (string, error) { return bin, nil }

	serverURL := "https://hub.example"
	cases := []struct {
		client  string
		relPath string
		seed    string
	}{
		{client: "claude", relPath: ".claude.json", seed: `{"theme":"dark","mcpServers":{"other":{"url":"https://other.example/mcp"}}}` + "\n"},
		{client: "codex", relPath: ".codex/config.toml", seed: "model = \"gpt-5\"\n\n[mcp_servers.other]\nurl = \"https://other.example/mcp\"\n"},
		{client: "cursor", relPath: ".cursor/mcp.json", seed: `{"theme":"dark","mcpServers":{"other":{"command":"other-bin"}}}` + "\n"},
		{client: "windsurf", relPath: ".codeium/windsurf/mcp_config.json", seed: `{"theme":"dark","mcpServers":{"other":{"command":"other-bin"}}}` + "\n"},
		{client: "cline", relPath: ".cline/data/settings/cline_mcp_settings.json", seed: `{"theme":"dark","mcpServers":{"other":{"command":"other-bin"}}}` + "\n"},
		{client: "hermes", relPath: ".hermes/config.yaml", seed: "theme: dark\nmcp_servers:\n  other:\n    command: other-bin\n"},
		{client: "zed", relPath: ".config/zed/settings.json", seed: `{"theme":"dark","context_servers":{"other":{"command":"other-bin"}}}` + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.client, func(t *testing.T) {
			home := t.TempDir()
			setTestHome(t, home)
			path := filepath.Join(home, filepath.FromSlash(tc.relPath))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			target, err := writeDetectedMCPClient(tc.client, serverURL+"/")
			if err != nil {
				t.Fatalf("writeDetectedMCPClient(%s): %v", tc.client, err)
			}
			if target != path {
				t.Fatalf("target = %q, want %q", target, path)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			text := string(raw)
			for _, forbidden := range []string{"Authorization", "VULNFROG_API_KEY", "YOUR_API_KEY"} {
				requireNotContains(t, text, forbidden)
			}
			switch tc.client {
			case "codex":
				requireContains(t, text, `model = "gpt-5"`)
				requireContains(t, text, "[mcp_servers.other]")
				requireContains(t, text, "[mcp_servers.vulnfrog]")
				requireContains(t, text, `url = "https://hub.example/mcp"`)
			case "hermes":
				var cfg map[string]any
				if err := yaml.Unmarshal(raw, &cfg); err != nil {
					t.Fatalf("decode hermes config: %v", err)
				}
				if cfg["theme"] != "dark" {
					t.Fatalf("hermes unrelated key lost: %v", cfg)
				}
				mcpServerEntry(t, cfg, "mcp_servers", "other")
				entry := mcpServerEntry(t, cfg, "mcp_servers", "vulnfrog")
				if entry["command"] != bin {
					t.Fatalf("hermes vulnfrog entry = %v", entry)
				}
				args, _ := entry["args"].([]any)
				if len(args) != 3 || args[0] != "mcp" || args[1] != "--url" || args[2] != serverURL {
					t.Fatalf("hermes pinned args = %v", entry["args"])
				}
			default:
				key := "mcpServers"
				if tc.client == "zed" {
					key = "context_servers"
				}
				var cfg map[string]any
				if err := json.Unmarshal(raw, &cfg); err != nil {
					t.Fatalf("decode %s config: %v", tc.client, err)
				}
				if cfg["theme"] != "dark" {
					t.Fatalf("%s unrelated key lost: %v", tc.client, cfg)
				}
				mcpServerEntry(t, cfg, key, "other")
				entry := mcpServerEntry(t, cfg, key, "vulnfrog")
				if tc.client == "claude" {
					if entry["url"] != "https://hub.example/mcp" {
						t.Fatalf("claude vulnfrog entry = %v", entry)
					}
				} else if entry["command"] != bin {
					t.Fatalf("%s vulnfrog entry = %v", tc.client, entry)
				} else {
					args, _ := entry["args"].([]any)
					if len(args) != 3 || args[0] != "mcp" || args[1] != "--url" || args[2] != serverURL {
						t.Fatalf("%s pinned args = %v", tc.client, entry["args"])
					}
				}
			}
			if got := detectInstalledMCPClientsIn(home, t.TempDir()); !strings.Contains(","+strings.Join(got, ",")+",", ","+tc.client+",") {
				t.Fatalf("%s not detected after write: %v", tc.client, got)
			}
		})
	}
	t.Run("manual mcp-config keeps unpinned args", func(t *testing.T) {
		home := t.TempDir()
		setTestHome(t, home)
		h := newCLI(t)
		code, _, errOut := h.run("mcp-config", "--client", "cursor", "--write", "--url", serverURL)
		if code != 0 {
			t.Fatalf("manual mcp-config code=%d err=%s", code, errOut)
		}
		raw, err := os.ReadFile(filepath.Join(home, ".cursor", "mcp.json"))
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("decode manual cursor config: %v", err)
		}
		entry := mcpServerEntry(t, cfg, "mcpServers", "vulnfrog")
		args, _ := entry["args"].([]any)
		if len(args) != 1 || args[0] != "mcp" {
			t.Fatalf("manual cursor args = %v, want [mcp]", entry["args"])
		}
	})
}

func TestWriteDetectedMCPClientRejectsInstructionOnly(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, name := range []string{"t3-code", "openclaw"} {
		target, err := writeDetectedMCPClient(name, "https://hub.example")
		if err == nil || target != "" {
			t.Fatalf("%s: target=%q err=%v, want refusal", name, target, err)
		}
	}
}
