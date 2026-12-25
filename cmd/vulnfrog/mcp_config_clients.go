package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const opsMCPClientList = "claude, codex, opencode, antigravity, pi, t3-code, hermes, openclaw, cursor, windsurf, cline, zed"

func opsNormalizeMCPClient(raw string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	switch name {
	case "t3", "t3code":
		return "t3-code"
	case "open-claw":
		return "openclaw"
	}
	return name
}

func opsIsNewMCPClient(name string) bool {
	switch name {
	case "hermes", "openclaw", "cursor", "windsurf", "cline", "zed":
		return true
	}
	return false
}

func opsNewMCPClientEnvRef(name string) string {
	switch name {
	case "cursor", "windsurf", "cline":
		return "${env:VULNFROG_API_KEY}"
	default:
		return "${VULNFROG_API_KEY}"
	}
}

func opsNewMCPClientSnippet(name, serverURL, mcpURL, authMode, transport string) (string, error) {
	apiKeyMode := authMode == "api-key"
	switch name {
	case "hermes":
		return opsHermesSnippet(serverURL, mcpURL, apiKeyMode, transport)
	case "openclaw":
		return opsOpenClawSnippet(serverURL, mcpURL, apiKeyMode, transport), nil
	case "cursor", "windsurf", "cline", "zed":
		entry := opsNewMCPClientJSONEntry(name, serverURL, mcpURL, apiKeyMode, transport)
		key := "mcpServers"
		if name == "zed" {
			key = "context_servers"
		}
		return opsJSONSnippet(map[string]any{key: map[string]any{"vulnfrog": entry}})
	default:
		return "", nil
	}
}

func opsOpenClawSnippet(serverURL, mcpURL string, apiKeyMode bool, transport string) string {
	bin := resolveVulnfrogBinaryPath()
	if transport == "stdio" {
		cmd := "openclaw mcp add vulnfrog --command " + opsShellQuoteIfNeeded(bin) + " --arg mcp"
		if apiKeyMode {
			cmd += " --env VULNFROG_URL=" + opsShellQuote(serverURL) + ` --env 'VULNFROG_API_KEY=${VULNFROG_API_KEY}'`
		}
		return cmd
	}
	cmd := "openclaw mcp add vulnfrog --transport streamable-http --url " + opsShellQuote(mcpURL)
	if apiKeyMode {
		return cmd + ` --header 'Authorization=Bearer ${VULNFROG_API_KEY}'`
	}
	return cmd + " --auth oauth"
}

func opsNewMCPClientJSONEntry(name, serverURL, mcpURL string, apiKeyMode bool, transport string) map[string]any {
	entry := map[string]any{}
	if transport == "stdio" {
		entry["command"] = resolveVulnfrogBinaryPath()
		entry["args"] = []string{"mcp"}
		if apiKeyMode {
			env := map[string]string{"VULNFROG_URL": serverURL}
			if name != "zed" && name != "cline" {
				env["VULNFROG_API_KEY"] = opsNewMCPClientEnvRef(name)
			}
			entry["env"] = env
		}
		return entry
	}
	switch name {
	case "windsurf":
		entry["serverUrl"] = mcpURL
	case "cline":
		entry["type"] = "streamableHttp"
		entry["url"] = mcpURL
	default:
		entry["url"] = mcpURL
	}
	if apiKeyMode {
		authValue := "Bearer " + opsNewMCPClientEnvRef(name)
		if name == "zed" || name == "cline" {
			authValue = "Bearer YOUR_API_KEY"
		}
		entry["headers"] = map[string]string{"Authorization": authValue}
	}
	return entry
}

type opsYAMLKV struct {
	key string
	val *yaml.Node
}

func opsYAMLScalar(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
}

func opsYAMLMap(pairs ...opsYAMLKV) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, kv := range pairs {
		n.Content = append(n.Content, opsYAMLScalar(kv.key), kv.val)
	}
	return n
}

func opsYAMLSeq(values ...string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, v := range values {
		n.Content = append(n.Content, opsYAMLScalar(v))
	}
	return n
}

func opsHermesEntryNode(serverURL, mcpURL string, apiKeyMode bool, transport string, pinURL bool) *yaml.Node {
	if transport == "stdio" {
		args := []string{"mcp"}
		if pinURL && serverURL != "" {
			args = append(args, "--url", serverURL)
		}
		pairs := []opsYAMLKV{
			{key: "command", val: opsYAMLScalar(resolveVulnfrogBinaryPath())},
			{key: "args", val: opsYAMLSeq(args...)},
		}
		if apiKeyMode {
			pairs = append(pairs, opsYAMLKV{key: "env", val: opsYAMLMap(
				opsYAMLKV{key: "VULNFROG_URL", val: opsYAMLScalar(serverURL)},
				opsYAMLKV{key: "VULNFROG_API_KEY", val: opsYAMLScalar("${VULNFROG_API_KEY}")},
			)})
		}
		return opsYAMLMap(pairs...)
	}
	pairs := []opsYAMLKV{{key: "url", val: opsYAMLScalar(mcpURL)}}
	if apiKeyMode {
		pairs = append(pairs, opsYAMLKV{key: "headers", val: opsYAMLMap(
			opsYAMLKV{key: "Authorization", val: opsYAMLScalar("Bearer ${VULNFROG_API_KEY}")},
		)})
	} else {
		pairs = append(pairs, opsYAMLKV{key: "auth", val: opsYAMLScalar("oauth")})
	}
	return opsYAMLMap(pairs...)
}

func opsEncodeYAMLNode(node *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(node); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func opsHermesSnippet(serverURL, mcpURL string, apiKeyMode bool, transport string) (string, error) {
	root := opsYAMLMap(opsYAMLKV{
		key: "mcp_servers",
		val: opsYAMLMap(opsYAMLKV{
			key: "vulnfrog",
			val: opsHermesEntryNode(serverURL, mcpURL, apiKeyMode, transport, false),
		}),
	})
	data, err := opsEncodeYAMLNode(root)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\n"), nil
}

func opsYAMLNodeUnsafeReason(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return "comments or advanced syntax"
	}
	if n.Tag != "" && !strings.HasPrefix(n.Tag, "!!") {
		return "comments or advanced syntax"
	}
	if n.Kind == yaml.ScalarNode && (n.Value == "<<" || n.Tag == "!!merge") {
		return "comments or advanced syntax"
	}
	if n.HeadComment != "" || n.LineComment != "" || n.FootComment != "" {
		return "comments or advanced syntax"
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]bool)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind == yaml.ScalarNode {
				if seen[k.Value] {
					return "duplicate key " + k.Value
				}
				seen[k.Value] = true
			}
		}
	}
	for _, child := range n.Content {
		if reason := opsYAMLNodeUnsafeReason(child); reason != "" {
			return reason
		}
	}
	return ""
}

func opsYAMLFindKey(mapping *yaml.Node, key string) int {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return -1
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Kind == yaml.ScalarNode && mapping.Content[i].Value == key {
			return i
		}
	}
	return -1
}

func opsMergeHermesYAML(existing []byte, target, serverURL, mcpURL string, apiKeyMode bool, transport string, pinURL bool) ([]byte, error) {
	entry := opsHermesEntryNode(serverURL, mcpURL, apiKeyMode, transport, pinURL)
	var root *yaml.Node
	if len(bytes.TrimSpace(existing)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(existing))
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("refusing to rewrite %s: file contains YAML comments or advanced syntax that cannot be safely preserved; paste the snippet manually", target)
		}
		if err != nil {
			return nil, fmt.Errorf("refusing to rewrite %s: invalid YAML: %v", target, err)
		}
		var extra yaml.Node
		if err := dec.Decode(&extra); err == nil {
			return nil, fmt.Errorf("refusing to rewrite %s: file contains multiple YAML documents that cannot be safely preserved; paste the snippet manually", target)
		} else if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("refusing to rewrite %s: invalid YAML: %v", target, err)
		}
		if reason := opsYAMLNodeUnsafeReason(&doc); reason != "" {
			if strings.HasPrefix(reason, "duplicate key ") {
				return nil, fmt.Errorf("refusing to rewrite %s: duplicate YAML key %q cannot be safely preserved; paste the snippet manually", target, strings.TrimPrefix(reason, "duplicate key "))
			}
			return nil, fmt.Errorf("refusing to rewrite %s: file contains YAML comments or advanced syntax that cannot be safely preserved; paste the snippet manually", target)
		}
		if doc.Kind == yaml.DocumentNode {
			if len(doc.Content) == 0 {
				return nil, fmt.Errorf("refusing to rewrite %s: file contains YAML comments or advanced syntax that cannot be safely preserved; paste the snippet manually", target)
			}
			root = doc.Content[0]
		} else {
			root = &doc
		}
		if root.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("refusing to overwrite %s: top-level YAML document is not a mapping", target)
		}
	} else {
		root = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}

	idx := opsYAMLFindKey(root, "mcp_servers")
	var servers *yaml.Node
	if idx >= 0 {
		servers = root.Content[idx+1]
		if servers.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("refusing to overwrite %s: %q is not a YAML mapping", target, "mcp_servers")
		}
	} else {
		servers = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, opsYAMLScalar("mcp_servers"), servers)
	}
	vIdx := opsYAMLFindKey(servers, "vulnfrog")
	if vIdx >= 0 {
		servers.Content[vIdx+1] = entry
	} else {
		servers.Content = append(servers.Content, opsYAMLScalar("vulnfrog"), entry)
	}

	doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	out, err := opsEncodeYAMLNode(doc)
	if err != nil {
		return nil, fmt.Errorf("encode Hermes config: %v", err)
	}
	return out, nil
}

func opsJSONHasComments(data []byte) bool {
	inString := false
	escape := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			if escape {
				escape = false
				continue
			}
			if c == '\\' {
				escape = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c == '/' && i+1 < len(data) && (data[i+1] == '/' || data[i+1] == '*') {
			return true
		}
	}
	return false
}

func opsJSONDecodeError(target string, err error) error {
	return fmt.Errorf("refusing to overwrite %s: invalid JSON: %v", target, err)
}

func opsDecodeJSONObjectBody(dec *json.Decoder, target, path string) (map[string]any, error) {
	obj := make(map[string]any)
	seen := make(map[string]bool)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, opsJSONDecodeError(target, err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, opsJSONDecodeError(target, errors.New("expected object key"))
		}
		full := key
		if path != "" {
			full = path + "." + key
		}
		if seen[key] {
			return nil, opsJSONDecodeError(target, fmt.Errorf("duplicate key %q at %s", key, full))
		}
		seen[key] = true
		val, err := opsDecodeJSONValue(dec, target, full)
		if err != nil {
			return nil, err
		}
		obj[key] = val
	}
	end, err := dec.Token()
	if err != nil {
		return nil, opsJSONDecodeError(target, err)
	}
	if delim, ok := end.(json.Delim); !ok || delim != '}' {
		return nil, opsJSONDecodeError(target, errors.New("expected end of object"))
	}
	return obj, nil
}

func opsDecodeJSONValue(dec *json.Decoder, target, path string) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, opsJSONDecodeError(target, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		return opsDecodeJSONObjectBody(dec, target, path)
	case '[':
		arr := []any{}
		for dec.More() {
			val, err := opsDecodeJSONValue(dec, target, path)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		end, err := dec.Token()
		if err != nil {
			return nil, opsJSONDecodeError(target, err)
		}
		if d, ok := end.(json.Delim); !ok || d != ']' {
			return nil, opsJSONDecodeError(target, errors.New("expected end of array"))
		}
		return arr, nil
	default:
		return nil, opsJSONDecodeError(target, fmt.Errorf("unexpected delimiter %q", delim))
	}
}

func opsParseMCPJSONObject(existing []byte, target string) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(existing))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, opsJSONDecodeError(target, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("refusing to overwrite %s: top-level JSON is not an object", target)
	}
	obj, err := opsDecodeJSONObjectBody(dec, target, "")
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, opsJSONDecodeError(target, errors.New("unexpected trailing content"))
		}
		return nil, opsJSONDecodeError(target, err)
	}
	return obj, nil
}

func opsMergeMCPJSONClient(existing []byte, target, key string, entry map[string]any) ([]byte, error) {
	config := map[string]any{}
	if len(bytes.TrimSpace(existing)) > 0 {
		if opsJSONHasComments(existing) {
			return nil, fmt.Errorf("refusing to rewrite JSONC file %s: remove comments or paste the snippet manually", target)
		}
		obj, err := opsParseMCPJSONObject(existing, target)
		if err != nil {
			return nil, err
		}
		config = obj
	}
	var servers map[string]any
	if rawVal, present := config[key]; present && rawVal != nil {
		var ok bool
		servers, ok = rawVal.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("refusing to overwrite %s: %q is not a JSON object", target, key)
		}
	} else {
		servers = map[string]any{}
	}
	servers["vulnfrog"] = entry
	config[key] = servers
	encoded, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode MCP config: %v", err)
	}
	return append(encoded, '\n'), nil
}

type opsMCPConfigWriteSpec struct {
	format            string
	jsonKey           string
	action            string
	instruction       string
	instructionHint   string
	entry             func(name, serverURL, mcpURL, apiKey, authMode, transport string) map[string]any
	refuseBeforePath  func(authMode, transport string) string
	refuseDefaultPath func(authMode, path string) string
}

func opsLegacyMCPJSONEntry(name, serverURL, mcpURL, apiKey, authMode, transport string) map[string]any {
	return opsMCPJSONEntry(name, serverURL, mcpURL, apiKey, authMode, transport)
}

func opsNewMCPJSONEntry(name, serverURL, mcpURL, _ string, authMode, transport string) map[string]any {
	return opsNewMCPClientJSONEntry(name, serverURL, mcpURL, authMode == "api-key", transport)
}

func opsRefuseHTTPAPIKeyConfig(client string) func(authMode, transport string) string {
	return func(authMode, transport string) string {
		if transport == "http" && authMode == "api-key" {
			return fmt.Sprintf("refusing to write %s HTTP API-key config: %s passes HTTP headers literally and cannot expand ${VULNFROG_API_KEY}; use --auth oauth or --transport stdio, or paste the snippet manually", client, client)
		}
		return ""
	}
}

func opsRefuseOpenCodeProjectAPIKey(authMode, path string) string {
	if authMode == "api-key" && !filepath.IsAbs(path) {
		return fmt.Sprintf("refusing to write a raw API key to project-local %s: use --auth oauth or pass --path ~/.config/opencode/opencode.json", path)
	}
	return ""
}

var opsMCPConfigWriteSpecs = map[string]opsMCPConfigWriteSpec{
	"claude":      {format: "json", jsonKey: "mcpServers", entry: opsLegacyMCPJSONEntry},
	"codex":       {format: "toml"},
	"opencode":    {format: "json", jsonKey: "mcp", entry: opsLegacyMCPJSONEntry, refuseDefaultPath: opsRefuseOpenCodeProjectAPIKey},
	"antigravity": {format: "json", jsonKey: "mcpServers", entry: opsLegacyMCPJSONEntry},
	"pi":          {format: "json", jsonKey: "mcpServers", entry: opsLegacyMCPJSONEntry},
	"t3-code": {
		format:          "instruction",
		action:          "t3_mcp_server_update",
		instruction:     "T3 Code manages MCP servers internally: add vulnfrog in Settings -> MCP Servers or ask your T3 Code agent to call t3_mcp_server_update (do not edit settings.json directly)",
		instructionHint: "Call t3_mcp_server_update with this JSON payload:",
	},
	"hermes": {format: "yaml"},
	"openclaw": {
		format:      "instruction",
		action:      "openclaw_mcp_add",
		instruction: "OpenClaw manages MCP servers through its native CLI; run the command below (do not edit config files directly)",
	},
	"cursor":   {format: "json", jsonKey: "mcpServers", entry: opsNewMCPJSONEntry},
	"windsurf": {format: "json", jsonKey: "mcpServers", entry: opsNewMCPJSONEntry},
	"cline":    {format: "json", jsonKey: "mcpServers", entry: opsNewMCPJSONEntry, refuseBeforePath: opsRefuseHTTPAPIKeyConfig("Cline")},
	"zed":      {format: "json", jsonKey: "context_servers", entry: opsNewMCPJSONEntry, refuseBeforePath: opsRefuseHTTPAPIKeyConfig("Zed")},
}

func writeMCPConfigFile(name, authMode, pathOverride, serverURL, mcpURL, apiKey, snippet, transport string, pinURL bool) (target, backup string, err error) {
	spec, ok := opsMCPConfigWriteSpecs[name]
	if !ok {
		return "", "", fmt.Errorf("unknown client %q", name)
	}
	if spec.format == "instruction" {
		return "", "", fmt.Errorf("client %q does not support file-based MCP config", name)
	}
	if spec.refuseBeforePath != nil {
		if msg := spec.refuseBeforePath(authMode, transport); msg != "" {
			return "", "", errors.New(msg)
		}
	}

	target = pathOverride
	if target == "" {
		resolved, err := opsDefaultMCPConfigPath(name)
		if err != nil {
			return "", "", fmt.Errorf("resolve MCP config path: %v", err)
		}
		if spec.refuseDefaultPath != nil {
			if msg := spec.refuseDefaultPath(authMode, resolved); msg != "" {
				return "", "", errors.New(msg)
			}
		}
		target = resolved
	}
	target, err = opsExpandHome(target)
	if err != nil {
		return "", "", fmt.Errorf("resolve MCP config path: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return "", "", fmt.Errorf("create config directory: %v", err)
	}

	existing, readErr := os.ReadFile(target)
	exists := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return "", "", fmt.Errorf("read %s: %v", target, readErr)
	}

	var out []byte
	switch spec.format {
	case "toml":
		out = []byte(mergeCodexTOML(string(existing), snippet))
	case "yaml":
		out, err = opsMergeHermesYAML(existing, target, serverURL, mcpURL, authMode == "api-key", transport, pinURL)
		if err != nil {
			return "", "", err
		}
	case "json":
		entry := spec.entry(name, serverURL, mcpURL, apiKey, authMode, transport)
		if pinURL && transport == "stdio" && serverURL != "" {
			entry["args"] = []string{"mcp", "--url", serverURL}
		}
		out, err = opsMergeMCPJSONClient(existing, target, spec.jsonKey, entry)
		if err != nil {
			return "", "", err
		}
	}

	if exists {
		backup = target + ".bak"
		if err := opsWriteFileAtomic(backup, existing, 0o600); err != nil {
			return "", "", fmt.Errorf("back up %s: %v", target, err)
		}
	}
	if err := opsWriteFileAtomic(target, out, 0o600); err != nil {
		return "", "", fmt.Errorf("write %s: %v", target, err)
	}
	return target, backup, nil
}

func (a *cliApp) writeMCPConfig(name, authMode, pathOverride, serverURL, mcpURL, apiKey, snippet, transport string, g globalFlags) int {
	spec, ok := opsMCPConfigWriteSpecs[name]
	if !ok {
		return a.errf("unknown client %q", name)
	}
	if spec.format == "instruction" {
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{
				"client":      name,
				"auth":        authMode,
				"transport":   transport,
				"mcp_url":     mcpURL,
				"written":     false,
				"action":      spec.action,
				"instruction": spec.instruction,
				"snippet":     snippet,
			}); err != nil {
				return a.errf("encode mcp config: %v", err)
			}
			return 0
		}
		fmt.Fprintln(a.stdout, spec.instruction)
		fmt.Fprintln(a.stdout)
		if spec.instructionHint != "" {
			fmt.Fprintln(a.stdout, spec.instructionHint)
		}
		fmt.Fprintln(a.stdout, snippet)
		return 0
	}
	target, backup, err := writeMCPConfigFile(name, authMode, pathOverride, serverURL, mcpURL, apiKey, snippet, transport, false)
	if err != nil {
		return a.errf("%v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{
			"client":      name,
			"auth":        authMode,
			"transport":   transport,
			"mcp_url":     mcpURL,
			"path":        target,
			"backup_path": backup,
			"written":     true,
			"snippet":     snippet,
		}); err != nil {
			return a.errf("encode mcp config: %v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Wrote %s MCP configuration to %s\n", opsMCPClientTitle(name), target)
	if backup != "" {
		fmt.Fprintf(a.stdout, "Backup: %s\n", backup)
	}
	return 0
}

var opsMCPDetectClients = []struct {
	name  string
	paths []string
}{
	{"claude", []string{".claude.json", ".claude"}},
	{"codex", []string{".codex/config.toml", ".codex"}},
	{"cursor", []string{".cursor/mcp.json", ".cursor"}},
	{"opencode", []string{".config/opencode/opencode.json", ".config/opencode"}},
	{"zed", []string{".config/zed/settings.json", ".config/zed"}},
	{"windsurf", []string{".codeium/windsurf/mcp_config.json", ".codeium/windsurf"}},
	{"cline", []string{".cline/data/settings/cline_mcp_settings.json", ".cline"}},
	{"antigravity", []string{".gemini/config/mcp_config.json", ".gemini/config"}},
	{"pi", []string{".pi/agent/mcp.json", ".pi/agent"}},
	{"hermes", []string{".hermes/config.yaml", ".hermes"}},
}

var opsPathExists = func(path string) bool { _, err := os.Stat(path); return err == nil }

func detectInstalledMCPClients() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	cwd, _ := os.Getwd()
	return detectInstalledMCPClientsIn(home, cwd)
}

func detectInstalledMCPClientsIn(home, cwd string) (detected []string) {
	if home == "" {
		return nil
	}
	for _, c := range opsMCPDetectClients {
		found := c.name == "opencode" && cwd != "" && opsPathExists(filepath.Join(cwd, "opencode.json"))
		for _, rel := range c.paths {
			found = found || opsPathExists(filepath.Join(home, filepath.FromSlash(rel)))
		}
		if found {
			detected = append(detected, c.name)
		}
	}
	return detected
}

func writeDetectedMCPClient(name, serverURL string) (string, error) {
	name, serverURL = opsNormalizeMCPClient(name), strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if spec, ok := opsMCPConfigWriteSpecs[name]; !ok || spec.format == "instruction" {
		return "", fmt.Errorf("client %q does not support automatic MCP config writes", name)
	}
	if msg := opsValidateMCPServerURL(serverURL, name, "oauth"); msg != "" {
		return "", errors.New(msg)
	}
	transport, mcpURL := "http", serverURL+"/mcp"
	if opsIsNewMCPClient(name) {
		transport = "stdio"
	}
	snippet, err := opsMCPConfigSnippet(name, serverURL, mcpURL, "", "oauth", transport)
	if err != nil {
		return "", err
	}
	target, _, err := writeMCPConfigFile(name, "oauth", "", serverURL, mcpURL, "", snippet, transport, true)
	return target, err
}
