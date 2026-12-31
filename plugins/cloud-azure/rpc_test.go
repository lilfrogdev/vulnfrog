package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type testRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func decodeRPCResponse(t *testing.T, data []byte) testRPCResponse {
	t.Helper()
	var resp testRPCResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatalf("unmarshal RPC response %s: %v", data, err)
	}
	if resp.JSONRPC != "2.0" {
		t.Fatalf("response jsonrpc = %q", resp.JSONRPC)
	}
	return resp
}

func callRPCMethod(t *testing.T, server *RPCServer, id any, method string, params any) testRPCResponse {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal RPC request: %v", err)
	}
	line, ok := server.HandleLine(payload)
	if !ok {
		t.Fatalf("expected RPC response for method %s", method)
	}
	return decodeRPCResponse(t, line)
}

func TestRPCServerNDJSONDescribeScanAndMCP(t *testing.T) {
	snapshot := findingFixture()
	fixtureJSON, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	describeReq := `{"jsonrpc":"2.0","id":1,"method":"plugin/describe","params":{}}`
	scanReq := `{"jsonrpc":"2.0","id":"scan-2","method":"scan/run","params":{"snapshot":` + string(fixtureJSON) + `}}`
	optionsReq := `{"jsonrpc":"2.0","id":"scan-3","method":"scan/run","params":{"scanner":"azure-cspm","options":{"snapshot_json":` + quotedJSON(string(fixtureJSON)) + `,"checks":"azure-rbac"}}}`
	mcpReq := `{"jsonrpc":"2.0","id":4,"method":"mcp/call","params":{"name":"` + ToolName + `","arguments":{"snapshot":` + string(fixtureJSON) + `}}}`
	resourceReq := `{"jsonrpc":"2.0","id":"res-5","method":"mcp/read_resource","params":{"uri":"` + ResourceURI + `","snapshot":` + string(fixtureJSON) + `}}`
	input := strings.Join([]string{describeReq, "", scanReq, optionsReq, mcpReq, resourceReq}, "\n") + "\n"
	var out strings.Builder
	server := NewRPCServer(strings.NewReader(input), &out)
	server.Getenv = func(key string) string { return "" }
	if err := server.Serve(); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if strings.Contains(out.String(), "\r") {
		t.Fatalf("NDJSON output contains carriage returns")
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("got %d NDJSON responses, want 5: %q", len(lines), out.String())
	}

	describeResp := decodeRPCResponse(t, []byte(lines[0]))
	if describeResp.Error != nil {
		t.Fatalf("describe error: %+v", describeResp.Error)
	}
	if string(describeResp.ID) != "1" {
		t.Fatalf("describe id = %s", describeResp.ID)
	}
	var descriptor Descriptor
	if err := json.Unmarshal(describeResp.Result, &descriptor); err != nil {
		t.Fatalf("unmarshal descriptor: %v", err)
	}
	assertDescriptor(t, descriptor)
	var describeRaw map[string]json.RawMessage
	if err := json.Unmarshal(describeResp.Result, &describeRaw); err != nil {
		t.Fatalf("unmarshal raw descriptor: %v", err)
	}
	for _, key := range []string{"api_version", "name", "version", "description", "cli_commands", "scanners", "mcp_tools", "mcp_resources"} {
		if _, ok := describeRaw[key]; !ok {
			t.Fatalf("plugin/describe result missing top-level %q", key)
		}
	}

	for i, wantID := range []string{`"scan-2"`, `"scan-3"`, "4"} {
		resp := decodeRPCResponse(t, []byte(lines[i+1]))
		if resp.Error != nil {
			t.Fatalf("response %d error: %+v", i+1, resp.Error)
		}
		if string(resp.ID) != wantID {
			t.Fatalf("response %d id = %s, want %s", i+1, resp.ID, wantID)
		}
		var result ScanResult
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatalf("unmarshal scan result: %v", err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(resp.Result, &raw); err != nil {
			t.Fatalf("unmarshal raw result: %v", err)
		}
		if _, ok := raw["collector_report"]; !ok {
			t.Fatalf("response %d missing collector_report", i+1)
		}
		if _, ok := raw["report"]; !ok {
			t.Fatalf("response %d missing report", i+1)
		}
		if string(raw["collector_report"]) != string(raw["report"]) {
			t.Fatalf("response %d report fields differ", i+1)
		}
		if i == 1 {
			if result.CollectorReport.Status != "partial" || result.CollectorReport.Authoritative {
				t.Fatalf("filtered options scan report = %+v", result.CollectorReport)
			}
			if len(result.Findings) != 1 || result.Findings[0].RuleID != RuleRBAC001 {
				t.Fatalf("filtered findings = %+v", result.Findings)
			}
			continue
		}
		if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative || len(result.Findings) != 12 {
			t.Fatalf("response %d unexpected result: status=%s auth=%t findings=%d", i+1, result.CollectorReport.Status, result.CollectorReport.Authoritative, len(result.Findings))
		}
		if result.CollectorReport.Observation == nil || result.CollectorReport.Observation.State != "present" || result.CollectorReport.Observation.Reason != "" {
			t.Fatalf("response %d observation = %+v", i+1, result.CollectorReport.Observation)
		}
	}

	resourceResp := decodeRPCResponse(t, []byte(lines[4]))
	if resourceResp.Error != nil {
		t.Fatalf("read_resource error: %+v", resourceResp.Error)
	}
	if string(resourceResp.ID) != `"res-5"` {
		t.Fatalf("read_resource id = %s", resourceResp.ID)
	}
	var envelope struct {
		URI      string `json:"uri"`
		Name     string `json:"name"`
		MimeType string `json:"mime_type"`
		Contents []struct {
			URI      string `json:"uri"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(resourceResp.Result, &envelope); err != nil {
		t.Fatalf("unmarshal resource result: %v", err)
	}
	if envelope.URI != ResourceURI || envelope.Name != ResourceName || envelope.MimeType != ResourceMimeType || len(envelope.Contents) != 1 {
		t.Fatalf("unexpected resource envelope: %+v", envelope)
	}
	if envelope.Contents[0].URI != ResourceURI || envelope.Contents[0].MimeType != ResourceMimeType || envelope.Contents[0].Text == "" {
		t.Fatalf("unexpected resource content: %+v", envelope.Contents[0])
	}
	var posture postureSummary
	if err := json.Unmarshal([]byte(envelope.Contents[0].Text), &posture); err != nil {
		t.Fatalf("unmarshal posture text: %v", err)
	}
	if !posture.SnapshotProvided || posture.Status != "complete" || !posture.Authoritative || posture.FindingCount != 12 || len(posture.Findings) != 12 {
		t.Fatalf("unexpected posture summary: %+v", posture)
	}
	if posture.CollectorReport == nil || posture.CollectorReport.Status != "complete" || posture.Summary == nil || len(posture.Domains) != 5 || len(posture.Checks) != 5 || len(posture.Rules) != 12 {
		t.Fatalf("incomplete posture summary: %+v", posture)
	}
	if posture.URI != ResourceURI || posture.Plugin != PluginName || posture.Version != PluginVersion || posture.Scanner != CollectorName {
		t.Fatalf("unexpected posture identity: %+v", posture)
	}
}

func quotedJSON(value string) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func assertDescriptor(t *testing.T, descriptor Descriptor) {
	t.Helper()
	if descriptor.APIVersion != PluginAPIVersion || descriptor.Name != PluginName || descriptor.Version != PluginVersion {
		t.Fatalf("unexpected descriptor header: %+v", descriptor)
	}
	if descriptor.MinVulnFrogVersion != MinVulnFrogVersion || descriptor.License != PluginLicense || descriptor.Description != PluginDescription {
		t.Fatalf("unexpected descriptor metadata: %+v", descriptor)
	}
	if len(descriptor.CLICommands) != 1 || descriptor.CLICommands[0].Name != "azure" ||
		descriptor.CLICommands[0].Summary != "Run read-only Azure CSPM posture evaluation" ||
		descriptor.CLICommands[0].Usage != "vulnfrog plugin run azure -- [--snapshot file.json | --live --subscription SUBSCRIPTION_ID] [--json]" {
		t.Fatalf("unexpected CLI commands: %+v", descriptor.CLICommands)
	}
	if len(descriptor.Scanners) != 1 || descriptor.Scanners[0].Name != "azure-cspm" ||
		descriptor.Scanners[0].Description != "Read-only Azure CSPM checks across RBAC, Storage, NSG, Key Vault, and AKS/IMDS" {
		t.Fatalf("unexpected scanners: %+v", descriptor.Scanners)
	}
	if strings.Join(descriptor.Scanners[0].Capabilities, ",") != "azure-rbac,azure-storage,azure-nsg,azure-keyvault,azure-aks-imds" {
		t.Fatalf("scanner capabilities = %v", descriptor.Scanners[0].Capabilities)
	}
	if len(descriptor.MCPTools) != 1 || descriptor.MCPTools[0].Name != ToolName || !descriptor.MCPTools[0].ReadOnly || descriptor.MCPTools[0].Perm != ToolPermission {
		t.Fatalf("unexpected MCP tools: %+v", descriptor.MCPTools)
	}
	if descriptor.MCPTools[0].Description != "Evaluate Azure subscription security posture (RBAC, Storage, NSG, Key Vault, AKS/IMDS) from an offline snapshot or read-only Azure ARM APIs" {
		t.Fatalf("unexpected tool description: %q", descriptor.MCPTools[0].Description)
	}
	schema := descriptor.MCPTools[0].InputSchema
	if schema.Type != "object" || schema.AdditionalProperties || len(schema.Properties) != 5 {
		t.Fatalf("unexpected input schema: %+v", schema)
	}
	wantTypes := map[string]string{"snapshot_file": "string", "snapshot": "object", "live": "boolean", "subscription_id": "string", "checks": "array"}
	for name, wantType := range wantTypes {
		prop, ok := schema.Properties[name]
		if !ok || prop.Type != wantType {
			t.Fatalf("schema property %s = %+v, want type %s", name, prop, wantType)
		}
	}
	if schema.Properties["checks"].Items == nil || schema.Properties["checks"].Items.Type != "string" {
		t.Fatalf("checks items schema = %+v", schema.Properties["checks"].Items)
	}
	if len(descriptor.MCPResources) != 1 || descriptor.MCPResources[0].URI != ResourceURI ||
		descriptor.MCPResources[0].Name != ResourceName || descriptor.MCPResources[0].Description != ResourceDescription ||
		descriptor.MCPResources[0].MimeType != ResourceMimeType || descriptor.MCPResources[0].Perm != ToolPermission {
		t.Fatalf("unexpected MCP resources: %+v", descriptor.MCPResources)
	}
	if strings.Join(descriptor.EgressDomains, ",") != "login.microsoftonline.com,management.azure.com" {
		t.Fatalf("egress domains = %v", descriptor.EgressDomains)
	}
	if strings.Join(descriptor.AllowedEnvVars, ",") != "AZURE_TENANT_ID,AZURE_CLIENT_ID,AZURE_CLIENT_SECRET,AZURE_SUBSCRIPTION_ID,AZURE_ACCESS_TOKEN" {
		t.Fatalf("allowed env vars = %v", descriptor.AllowedEnvVars)
	}
	if !descriptor.SupportsAirgap {
		t.Fatalf("supports_airgap must be true")
	}
	if len(descriptor.Artifacts) != 3 {
		t.Fatalf("artifacts = %+v", descriptor.Artifacts)
	}
	wantBins := map[string]string{
		"linux/amd64":  "vulnfrog-plugin-azure-linux-amd64",
		"linux/arm64":  "vulnfrog-plugin-azure-linux-arm64",
		"darwin/arm64": "vulnfrog-plugin-azure-darwin-arm64",
	}
	for platform, wantBin := range wantBins {
		artifact, ok := descriptor.Artifacts[platform]
		if !ok || artifact.Bin != wantBin || artifact.SHA256 != "" {
			t.Fatalf("artifact %s = %+v, want bin %s", platform, artifact, wantBin)
		}
	}
	if len(descriptor.Capabilities.CLICommands) != len(descriptor.CLICommands) ||
		len(descriptor.Capabilities.Scanners) != len(descriptor.Scanners) ||
		len(descriptor.Capabilities.MCPTools) != len(descriptor.MCPTools) ||
		len(descriptor.Capabilities.MCPResources) != len(descriptor.MCPResources) ||
		strings.Join(descriptor.Capabilities.EgressDomains, ",") != strings.Join(descriptor.EgressDomains, ",") ||
		strings.Join(descriptor.Capabilities.AllowedEnvVars, ",") != strings.Join(descriptor.AllowedEnvVars, ",") ||
		!descriptor.Capabilities.SupportsAirgap {
		t.Fatalf("capabilities block does not mirror top-level descriptor fields")
	}
}

func TestRPCSnapshotSourcesAndValidation(t *testing.T) {
	snapshot := findingFixture()
	fixtureJSON, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	server := NewRPCServer(strings.NewReader(""), &strings.Builder{})
	server.Getenv = func(key string) string { return "" }

	t.Run("snapshot file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "snapshot.json")
		if err := os.WriteFile(path, fixtureJSON, 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}
		resp := callRPCMethod(t, server, 10, "scan/run", map[string]any{"snapshot_file": path})
		if resp.Error != nil {
			t.Fatalf("snapshot_file error: %+v", resp.Error)
		}
		var result ScanResult
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if result.CollectorReport.Status != "complete" || len(result.Findings) != 12 {
			t.Fatalf("unexpected result: status=%s findings=%d", result.CollectorReport.Status, len(result.Findings))
		}
		linkPath := filepath.Join(dir, "link.json")
		if err := os.Symlink(path, linkPath); err == nil {
			resp := callRPCMethod(t, server, 11, "scan/run", map[string]any{"snapshot_file": linkPath})
			if resp.Error == nil || !strings.Contains(resp.Error.Message, "regular file") {
				t.Fatalf("symlink snapshot_file error = %+v", resp.Error)
			}
		}
		resp = callRPCMethod(t, server, 12, "scan/run", map[string]any{"snapshot_file": dir})
		if resp.Error == nil || !strings.Contains(resp.Error.Message, "regular file") {
			t.Fatalf("directory snapshot_file error = %+v", resp.Error)
		}
		bigPath := filepath.Join(dir, "big.json")
		bigFile, err := os.Create(bigPath)
		if err != nil {
			t.Fatalf("create big file: %v", err)
		}
		if err := bigFile.Truncate(MaxSnapshotFileSize + 1); err != nil {
			t.Fatalf("truncate big file: %v", err)
		}
		_ = bigFile.Close()
		resp = callRPCMethod(t, server, 13, "scan/run", map[string]any{"snapshot_file": bigPath})
		if resp.Error == nil || !strings.Contains(resp.Error.Message, "exceeds") {
			t.Fatalf("oversized snapshot_file error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 14, "scan/run", map[string]any{"snapshot_file": filepath.Join(dir, "missing.json")})
		if resp.Error == nil {
			t.Fatalf("missing snapshot_file should fail")
		}
	})

	t.Run("inline string and object snapshots", func(t *testing.T) {
		resp := callRPCMethod(t, server, 20, "scan/run", map[string]any{"snapshot_json": string(fixtureJSON)})
		if resp.Error != nil {
			t.Fatalf("inline string snapshot error: %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 21, "scan/run", map[string]any{"snapshot": json.RawMessage(fixtureJSON)})
		if resp.Error != nil {
			t.Fatalf("inline object snapshot error: %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 22, "scan/run", map[string]any{"snapshot": json.RawMessage(fixtureJSON), "snapshot_json": string(fixtureJSON)})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("conflicting inline snapshots error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 23, "scan/run", map[string]any{})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("missing source error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 24, "scan/run", map[string]any{"snapshot": json.RawMessage(fixtureJSON), "live": true})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("multiple sources error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 25, "scan/run", map[string]any{"snapshot": json.RawMessage(fixtureJSON), "checks": []string{"nope"}})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("unknown check error = %+v", resp.Error)
		}
		var result ScanResult
		resp = callRPCMethod(t, server, 26, "scan/run", map[string]any{"snapshot": json.RawMessage(fixtureJSON), "checks": []string{"azure-storage", "azure-keyvault"}})
		if resp.Error != nil {
			t.Fatalf("filtered checks error: %+v", resp.Error)
		}
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatalf("unmarshal filtered result: %v", err)
		}
		assertRules(t, &result, RuleKV001, RuleKV002, RuleKV003, RuleStorage001, RuleStorage002, RuleStorage003)
		if result.CollectorReport.Status != "partial" || result.CollectorReport.Observation.Reason != "partial" {
			t.Fatalf("filtered report = %+v", result.CollectorReport)
		}
	})

	t.Run("target options maps", func(t *testing.T) {
		resp := callRPCMethod(t, server, 27, "scan/run", map[string]any{
			"scanner": "azure-cspm",
			"target": map[string]any{
				"host_root": "/",
				"target_id": "azure-target",
				"options":   map[string]string{"snapshot_json": string(fixtureJSON)},
			},
		})
		if resp.Error != nil {
			t.Fatalf("target options error: %+v", resp.Error)
		}
		var result ScanResult
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if len(result.Findings) != 12 || result.CollectorReport.Status != "complete" {
			t.Fatalf("unexpected result: %+v", result.CollectorReport)
		}
	})

	t.Run("airgap blocks live scan before credentials", func(t *testing.T) {
		var mu sync.Mutex
		var keys []string
		env := map[string]string{
			"AZURE_TENANT_ID":       testTenantID,
			"AZURE_CLIENT_ID":       "client",
			"AZURE_CLIENT_SECRET":   "top-secret",
			"AZURE_SUBSCRIPTION_ID": testSubscriptionID,
			"AZURE_ACCESS_TOKEN":    "top-token",
		}
		spyServer := NewRPCServer(strings.NewReader(""), &strings.Builder{})
		spyServer.Getenv = func(key string) string {
			mu.Lock()
			keys = append(keys, key)
			mu.Unlock()
			return env[key]
		}
		resp := callRPCMethod(t, spyServer, 30, "scan/run", map[string]any{"live": true, "airgap_mode": true})
		if resp.Error == nil || !strings.Contains(strings.ToLower(resp.Error.Message), "airgap") {
			t.Fatalf("airgap scan/run error = %+v", resp.Error)
		}
		mu.Lock()
		accessed := append([]string(nil), keys...)
		mu.Unlock()
		for _, key := range accessed {
			if strings.HasPrefix(key, "AZURE_") {
				t.Fatalf("airgap live scan read credential env %q", key)
			}
		}

		resp = callRPCMethod(t, server, 31, "mcp/call", map[string]any{
			"name":        ToolName,
			"arguments":   map[string]any{"live": true},
			"airgap_mode": true,
		})
		if resp.Error == nil || !strings.Contains(strings.ToLower(resp.Error.Message), "airgap") {
			t.Fatalf("airgap mcp/call error = %+v", resp.Error)
		}
		envServer := NewRPCServer(strings.NewReader(""), &strings.Builder{})
		envServer.Getenv = func(key string) string {
			if key == "VULNFROG_AIRGAP_MODE" {
				return "true"
			}
			return env[key]
		}
		resp = callRPCMethod(t, envServer, 32, "scan/run", map[string]any{"live": true})
		if resp.Error == nil || !strings.Contains(strings.ToLower(resp.Error.Message), "airgap") {
			t.Fatalf("env airgap scan/run error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, envServer, 33, "scan/run", map[string]any{"snapshot": json.RawMessage(fixtureJSON)})
		if resp.Error != nil {
			t.Fatalf("offline snapshot must remain allowed in airgap: %+v", resp.Error)
		}
	})

	t.Run("mcp strict schema and unknown tool", func(t *testing.T) {
		resp := callRPCMethod(t, server, 40, "mcp/call", map[string]any{
			"name":      ToolName,
			"arguments": map[string]any{"snapshot": json.RawMessage(fixtureJSON), "unexpected_field": true},
		})
		if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "invalid tool arguments") {
			t.Fatalf("strict schema error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 41, "mcp/call", map[string]any{
			"name":      "azure_delete_subscription",
			"arguments": map[string]any{},
		})
		if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "unknown tool") {
			t.Fatalf("unknown tool error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 42, "mcp/call", map[string]any{"name": ToolName})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("missing source mcp error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 43, "mcp/call", map[string]any{
			"tool":        ToolName,
			"snapshot":    json.RawMessage(fixtureJSON),
			"airgap_mode": true,
		})
		if resp.Error != nil {
			t.Fatalf("flattened mcp offline airgap error: %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 44, "mcp/call", map[string]any{
			"tool_name": ToolName,
			"arguments": string(mustJSON(t, map[string]any{"snapshot": json.RawMessage(fixtureJSON)})),
		})
		if resp.Error != nil {
			t.Fatalf("string encoded arguments error: %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 45, "mcp/call", map[string]any{
			"name":      ToolName,
			"arguments": map[string]any{"live": true, "airgap_mode": true},
		})
		if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "invalid tool arguments") {
			t.Fatalf("airgap_mode inside strict tool args error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 46, "mcp/call", map[string]any{
			"name":      ToolName,
			"arguments": map[string]any{"live": true},
		})
		if resp.Error == nil || !strings.Contains(resp.Error.Message, "subscription") {
			t.Fatalf("live mcp/call missing subscription error = %+v", resp.Error)
		}
	})

	t.Run("mcp read resource", func(t *testing.T) {
		resp := callRPCMethod(t, server, 50, "mcp/read_resource", map[string]any{"uri": ResourceURI})
		if resp.Error != nil {
			t.Fatalf("read_resource static error: %+v", resp.Error)
		}
		var envelope struct {
			URI      string `json:"uri"`
			Name     string `json:"name"`
			MimeType string `json:"mime_type"`
			Contents []struct {
				URI      string `json:"uri"`
				MimeType string `json:"mimeType"`
				Text     string `json:"text"`
			} `json:"contents"`
		}
		if err := json.Unmarshal(resp.Result, &envelope); err != nil {
			t.Fatalf("unmarshal resource: %v", err)
		}
		if len(envelope.Contents) != 1 {
			t.Fatalf("contents = %+v", envelope.Contents)
		}
		var posture postureSummary
		if err := json.Unmarshal([]byte(envelope.Contents[0].Text), &posture); err != nil {
			t.Fatalf("unmarshal posture: %v", err)
		}
		if posture.SnapshotProvided || posture.Status != "unavailable" || len(posture.Domains) != 5 || len(posture.Rules) != 12 || len(posture.Checks) != 5 {
			t.Fatalf("unexpected static posture: %+v", posture)
		}
		if len(posture.Findings) != 0 || posture.CollectorReport != nil {
			t.Fatalf("static posture should not include scan results: %+v", posture)
		}

		dir := t.TempDir()
		path := filepath.Join(dir, "snapshot.json")
		if err := os.WriteFile(path, fixtureJSON, 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}
		resp = callRPCMethod(t, server, 51, "mcp/read_resource", map[string]any{"uri": ResourceURI, "snapshot_file": path, "checks": []string{"azure-nsg"}})
		if resp.Error != nil {
			t.Fatalf("read_resource snapshot_file error: %+v", resp.Error)
		}
		if err := json.Unmarshal(resp.Result, &envelope); err != nil {
			t.Fatalf("unmarshal resource: %v", err)
		}
		if err := json.Unmarshal([]byte(envelope.Contents[0].Text), &posture); err != nil {
			t.Fatalf("unmarshal posture: %v", err)
		}
		if !posture.SnapshotProvided || posture.Status != "partial" || posture.FindingCount != 1 || len(posture.Findings) != 1 || posture.Findings[0].RuleID != RuleNSG001 {
			t.Fatalf("unexpected filtered posture: %+v", posture)
		}

		for _, bad := range []string{"", "vulnfrog://plugins/azure/other", "vulnfrog://plugins/aws/posture", "vulnfrog://plugins/azure/posture/../x", "https://example.com"} {
			resp = callRPCMethod(t, server, 52, "mcp/read_resource", map[string]any{"uri": bad})
			if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "invalid resource URI") {
				t.Fatalf("invalid uri %q error = %+v", bad, resp.Error)
			}
		}
		resp = callRPCMethod(t, server, 53, "mcp/read_resource", nil)
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("missing params error = %+v", resp.Error)
		}
	})

	t.Run("protocol errors", func(t *testing.T) {
		line, ok := server.HandleLine([]byte("{not-json"))
		if !ok {
			t.Fatalf("expected parse error response")
		}
		resp := decodeRPCResponse(t, line)
		if resp.Error == nil || resp.Error.Code != -32700 || string(resp.ID) != "null" {
			t.Fatalf("parse error response = %+v", resp)
		}
		resp = callRPCMethod(t, server, 60, "plugin/unknown", nil)
		if resp.Error == nil || resp.Error.Code != -32601 {
			t.Fatalf("unknown method error = %+v", resp.Error)
		}
		invalid, ok := server.HandleLine([]byte(`{"jsonrpc":"1.0","id":61,"method":"plugin/describe"}`))
		if !ok {
			t.Fatalf("expected invalid request response")
		}
		resp = decodeRPCResponse(t, invalid)
		if resp.Error == nil || resp.Error.Code != -32600 {
			t.Fatalf("invalid request error = %+v", resp.Error)
		}
		notification := []byte(`{"jsonrpc":"2.0","method":"plugin/describe"}`)
		if line, ok := server.HandleLine(notification); ok || line != nil {
			t.Fatalf("notification should not produce a response")
		}
	})
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

func TestPluginManifestMatchesDescriptor(t *testing.T) {
	manifest, err := os.ReadFile("plugin.yaml")
	if err != nil {
		t.Fatalf("read plugin.yaml: %v", err)
	}
	text := string(manifest)
	required := []string{
		"api_version: vulnfrog.plugin/v1",
		"name: azure",
		"version: v0.1.0",
		"min_vulnfrog_version: v0.22.0",
		"license: Apache-2.0",
		"description: Read-only Azure CSPM posture evaluator plugin for VulnFrog",
		"name: azure",
		"name: azure-cspm",
		"Read-only Azure CSPM checks across RBAC, Storage, NSG, Key Vault, and AKS/IMDS",
		"- azure-rbac",
		"- azure-storage",
		"- azure-nsg",
		"- azure-keyvault",
		"- azure-aks-imds",
		"name: azure_scan_subscription",
		"read_only: true",
		`perm: "hosts:read"`,
		"input_schema:",
		"snapshot_file:",
		"snapshot:",
		"live:",
		"subscription_id:",
		"checks:",
		"additionalProperties: false",
		`uri: "vulnfrog://plugins/azure/posture"`,
		"name: Azure CSPM Posture",
		"description: Read-only Azure CSPM posture summary",
		"mime_type: application/json",
		"- login.microsoftonline.com",
		"- management.azure.com",
		"- AZURE_TENANT_ID",
		"- AZURE_CLIENT_ID",
		"- AZURE_CLIENT_SECRET",
		"- AZURE_SUBSCRIPTION_ID",
		"- AZURE_ACCESS_TOKEN",
		"supports_airgap: true",
		"linux/amd64:",
		"bin: vulnfrog-plugin-azure-linux-amd64",
		"linux/arm64:",
		"bin: vulnfrog-plugin-azure-linux-arm64",
		"darwin/arm64:",
		"bin: vulnfrog-plugin-azure-darwin-arm64",
		`sha256: ""`,
	}
	for _, want := range required {
		if !strings.Contains(text, want) {
			t.Fatalf("plugin.yaml missing %q", want)
		}
	}
	if strings.ContainsAny(text, "\u2013\u2014") {
		t.Fatalf("plugin.yaml contains a disallowed dash character")
	}
	assertDescriptor(t, DescriptorForPlugin())
}
