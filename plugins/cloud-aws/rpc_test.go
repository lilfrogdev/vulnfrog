package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
	snapshot := completeFixture(t)
	fixtureJSON, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	describeReq := `{"jsonrpc":"2.0","id":1,"method":"plugin/describe","params":{}}`
	scanReq := `{"jsonrpc":"2.0","id":"scan-2","method":"scan/run","params":{"snapshot_json":` + string(fixtureJSON) + `}}`
	mcpReq := `{"jsonrpc":"2.0","id":3,"method":"mcp/call","params":{"name":"aws_scan_account","arguments":{"snapshot":` + string(fixtureJSON) + `}}}`
	input := describeReq + "\n\n" + scanReq + "\n" + mcpReq + "\n"
	var out strings.Builder
	server := NewRPCServer(strings.NewReader(input), &out)
	server.Getenv = func(key string) string { return "" }
	if err := server.Serve(); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d NDJSON responses, want 3: %q", len(lines), out.String())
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
	if descriptor.APIVersion != PluginAPIVersion || descriptor.Name != PluginName || descriptor.Version != PluginVersion {
		t.Fatalf("unexpected descriptor header: %+v", descriptor)
	}
	if len(descriptor.Capabilities.MCPTools) != 1 || descriptor.Capabilities.MCPTools[0].Name != "aws_scan_account" {
		t.Fatalf("unexpected MCP tools: %+v", descriptor.Capabilities.MCPTools)
	}
	tool := descriptor.Capabilities.MCPTools[0]
	if !tool.ReadOnly || tool.Perm != "compliance:read" {
		t.Fatalf("unexpected tool metadata: %+v", tool)
	}
	if tool.InputSchema.Type != "object" || tool.InputSchema.AdditionalProperties {
		t.Fatalf("unexpected input schema: %+v", tool.InputSchema)
	}
	for _, prop := range []string{"snapshot_file", "snapshot", "live", "region", "endpoint_url", "checks"} {
		if _, ok := tool.InputSchema.Properties[prop]; !ok {
			t.Fatalf("input schema missing property %q", prop)
		}
	}
	if len(tool.InputSchema.Properties) != 6 {
		t.Fatalf("input schema properties = %v", tool.InputSchema.Properties)
	}
	if len(descriptor.Capabilities.MCPResources) != 1 || descriptor.Capabilities.MCPResources[0].URI != "vulnfrog://plugins/aws/posture" {
		t.Fatalf("unexpected MCP resources: %+v", descriptor.Capabilities.MCPResources)
	}
	if strings.Join(descriptor.Capabilities.EgressDomains, ",") != "sts.amazonaws.com,iam.amazonaws.com,s3.amazonaws.com,ec2.amazonaws.com,kms.amazonaws.com,eks.amazonaws.com" {
		t.Fatalf("egress domains = %v", descriptor.Capabilities.EgressDomains)
	}
	if strings.Join(descriptor.Capabilities.AllowedEnvVars, ",") != "AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,AWS_SESSION_TOKEN,AWS_REGION,AWS_DEFAULT_REGION,AWS_ENDPOINT_URL" {
		t.Fatalf("allowed env vars = %v", descriptor.Capabilities.AllowedEnvVars)
	}
	if !descriptor.Capabilities.SupportsAirgap {
		t.Fatalf("supports_airgap must be true")
	}
	if len(descriptor.Artifacts) != 3 {
		t.Fatalf("artifacts = %+v", descriptor.Artifacts)
	}
	for platform, artifact := range descriptor.Artifacts {
		if platform == "" || artifact.Bin == "" || artifact.SHA256 != "" {
			t.Fatalf("unexpected artifact template: %s %+v", platform, artifact)
		}
	}

	for i, wantID := range []string{`"scan-2"`, "3"} {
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
		if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative || result.CollectorReport.Observation == nil || !result.CollectorReport.Observation.Authoritative {
			t.Fatalf("unexpected collector report: %+v", result.CollectorReport)
		}
		if len(result.Findings) != 18 || result.Summary.UnknownDomains == nil || len(result.Summary.UnknownDomains) != 0 {
			t.Fatalf("unexpected scan result: findings=%d unknown=%v", len(result.Findings), result.Summary.UnknownDomains)
		}
	}
}

func TestRPCSnapshotSourcesAndValidation(t *testing.T) {
	snapshot := completeFixture(t)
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
		if result.CollectorReport.Status != "complete" || len(result.Findings) != 18 {
			t.Fatalf("unexpected result: status=%s findings=%d", result.CollectorReport.Status, len(result.Findings))
		}
		// Symlinks are not regular files.
		linkPath := filepath.Join(dir, "link.json")
		if err := os.Symlink(path, linkPath); err == nil {
			resp := callRPCMethod(t, server, 11, "scan/run", map[string]any{"snapshot_file": linkPath})
			if resp.Error == nil || !strings.Contains(resp.Error.Message, "regular file") {
				t.Fatalf("symlink snapshot_file error = %+v", resp.Error)
			}
		}
		// Directories are rejected.
		resp = callRPCMethod(t, server, 12, "scan/run", map[string]any{"snapshot_file": dir})
		if resp.Error == nil || !strings.Contains(resp.Error.Message, "regular file") {
			t.Fatalf("directory snapshot_file error = %+v", resp.Error)
		}
		// Oversized files are rejected without reading them.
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
	})

	t.Run("airgap blocks live scan before credentials", func(t *testing.T) {
		resp := callRPCMethod(t, server, 30, "scan/run", map[string]any{"live": true, "airgap_mode": true})
		if resp.Error == nil || !strings.Contains(strings.ToLower(resp.Error.Message), "airgap") {
			t.Fatalf("airgap scan/run error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 31, "mcp/call", map[string]any{
			"name":        "aws_scan_account",
			"arguments":   map[string]any{"live": true},
			"airgap_mode": true,
		})
		if resp.Error == nil || !strings.Contains(strings.ToLower(resp.Error.Message), "airgap") {
			t.Fatalf("airgap mcp/call error = %+v", resp.Error)
		}
	})

	t.Run("mcp strict schema and unknown tool", func(t *testing.T) {
		resp := callRPCMethod(t, server, 40, "mcp/call", map[string]any{
			"name":      "aws_scan_account",
			"arguments": map[string]any{"snapshot": json.RawMessage(fixtureJSON), "unexpected_field": true},
		})
		if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "invalid tool arguments") {
			t.Fatalf("strict schema error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 41, "mcp/call", map[string]any{
			"name":      "aws_delete_account",
			"arguments": map[string]any{},
		})
		if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "unknown tool") {
			t.Fatalf("unknown tool error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 42, "mcp/call", map[string]any{"name": "aws_scan_account"})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("missing source mcp error = %+v", resp.Error)
		}
		resp = callRPCMethod(t, server, 43, "mcp/call", map[string]any{
			"tool":        "aws_scan_account",
			"live":        true,
			"airgap_mode": true,
		})
		if resp.Error == nil || !strings.Contains(strings.ToLower(resp.Error.Message), "airgap") {
			t.Fatalf("flattened mcp airgap error = %+v", resp.Error)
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
		resp = callRPCMethod(t, server, 50, "plugin/unknown", nil)
		if resp.Error == nil || resp.Error.Code != -32601 {
			t.Fatalf("unknown method error = %+v", resp.Error)
		}
		invalid, ok := server.HandleLine([]byte(`{"jsonrpc":"1.0","id":51,"method":"plugin/describe"}`))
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

func TestPluginManifestMatchesDescriptor(t *testing.T) {
	manifest, err := os.ReadFile("plugin.yaml")
	if err != nil {
		t.Fatalf("read plugin.yaml: %v", err)
	}
	text := string(manifest)
	required := []string{
		"api_version: vulnfrog.plugin/v1",
		"name: aws",
		"version: v0.1.0",
		"min_vulnfrog_version: v0.22.0",
		"license: Apache-2.0",
		"description: Read-only AWS CSPM snapshot and live SigV4 evaluator plugin for VulnFrog",
		"name: aws-cspm",
		"capabilities:",
		"- aws-iam",
		"- aws-s3",
		"- aws-ec2-sg",
		"- aws-kms",
		"- aws-imds-eks",
		"name: aws_scan_account",
		"read_only: true",
		`perm: "compliance:read"`,
		"input_schema:",
		"snapshot_file:",
		"snapshot:",
		"live:",
		"region:",
		"endpoint_url:",
		"checks:",
		"additionalProperties: false",
		`uri: "vulnfrog://plugins/aws/posture"`,
		"mime_type: application/json",
		"- sts.amazonaws.com",
		"- iam.amazonaws.com",
		"- s3.amazonaws.com",
		"- ec2.amazonaws.com",
		"- kms.amazonaws.com",
		"- eks.amazonaws.com",
		"- AWS_ACCESS_KEY_ID",
		"- AWS_SECRET_ACCESS_KEY",
		"- AWS_SESSION_TOKEN",
		"- AWS_REGION",
		"- AWS_DEFAULT_REGION",
		"- AWS_ENDPOINT_URL",
		"supports_airgap: true",
		"linux/amd64:",
		"bin: vulnfrog-plugin-aws-linux-amd64",
		"linux/arm64:",
		"bin: vulnfrog-plugin-aws-linux-arm64",
		"darwin/arm64:",
		"bin: vulnfrog-plugin-aws-darwin-arm64",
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
	descriptor := DescriptorForPlugin()
	if len(descriptor.Capabilities.Scanners) != 1 || descriptor.Capabilities.Scanners[0].Name != "aws-cspm" {
		t.Fatalf("unexpected scanner metadata: %+v", descriptor.Capabilities.Scanners)
	}
	if len(descriptor.Capabilities.CLICommands) != 1 || descriptor.Capabilities.CLICommands[0].Name != "aws" {
		t.Fatalf("unexpected CLI commands: %+v", descriptor.Capabilities.CLICommands)
	}
	wantSchemaTypes := map[string]string{
		"snapshot_file": "string",
		"snapshot":      "object",
		"live":          "boolean",
		"region":        "string",
		"endpoint_url":  "string",
		"checks":        "array",
	}
	tool := descriptor.Capabilities.MCPTools[0]
	for name, wantType := range wantSchemaTypes {
		prop, ok := tool.InputSchema.Properties[name]
		if !ok || prop.Type != wantType {
			t.Fatalf("schema property %s = %+v, want type %s", name, prop, wantType)
		}
	}
	if tool.InputSchema.Properties["checks"].Items == nil || tool.InputSchema.Properties["checks"].Items.Type != "string" {
		t.Fatalf("checks items schema = %+v", tool.InputSchema.Properties["checks"].Items)
	}
	if tool.InputSchema.AdditionalProperties {
		t.Fatalf("additionalProperties must be false")
	}
}
