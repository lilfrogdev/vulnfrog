package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func encodeRPCRequest(t *testing.T, id int, method string, params any) string {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func runRPCLines(t *testing.T, requests []string) []testRPCResponse {
	t.Helper()
	var in bytes.Buffer
	for _, req := range requests {
		in.WriteString(req)
		in.WriteByte('\n')
	}
	var out, errOut bytes.Buffer
	code := serveRPC(&in, &out, &errOut)
	if code != 0 {
		t.Fatalf("serveRPC code=%d stderr=%q", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil
	}
	responses := make([]testRPCResponse, 0, len(lines))
	for _, line := range lines {
		var resp testRPCResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("invalid response line %q: %v", line, err)
		}
		responses = append(responses, resp)
	}
	return responses
}

func TestRPCDescribeAndRunEndToEnd(t *testing.T) {
	dir := t.TempDir()
	exportPath := writeTestExport(t, dir, "agents.json", testExport)
	requests := []string{
		encodeRPCRequest(t, 1, "plugin/describe", map[string]any{}),
		encodeRPCRequest(t, 2, "scan/run", map[string]any{
			"scanner": ScannerName,
			"target": map[string]any{
				"target_id": "tgt-1",
				"options":   map[string]any{"export_json": testExport},
			},
			"deadline_unix_ms": 4102444800000,
			"airgap_mode":      true,
		}),
		encodeRPCRequest(t, 3, "scan/run", map[string]any{
			"scanner": ScannerName,
			"target": map[string]any{
				"target_id": "tgt-missing",
				"options":   map[string]any{"export_file": filepath.Join(dir, "missing.json")},
			},
		}),
		encodeRPCRequest(t, 4, "scan/run", map[string]any{
			"scanner": ScannerName,
			"target": map[string]any{
				"target_id": "tgt-bad",
				"options":   map[string]any{"export_json": "{not json"},
			},
		}),
		encodeRPCRequest(t, 5, "scan/run", map[string]any{
			"scanner": "other-scanner",
			"target":  map[string]any{"target_id": "tgt-x", "options": map[string]any{}},
		}),
		encodeRPCRequest(t, 6, "mcp/call", map[string]any{
			"name":      MCPToolPlanName,
			"arguments": map[string]any{"export_file": exportPath},
		}),
		encodeRPCRequest(t, 7, "mcp/call", map[string]any{
			"tool": MCPToolPlanName,
			"arguments": map[string]any{
				"agents": []map[string]any{
					{"id": "001", "name": "web-1", "ip": "10.0.0.10", "status": "active", "os": map[string]any{"name": "Ubuntu", "platform": "ubuntu", "arch": "amd64"}},
					{"id": "002", "name": "win-1", "ip": "10.0.0.20", "status": "active", "os": map[string]any{"name": "Windows", "platform": "windows", "arch": "amd64"}},
				},
			},
		}),
		encodeRPCRequest(t, 8, "mcp/call", map[string]any{
			"tool":      "migrate-wazuh_unknown",
			"arguments": map[string]any{},
		}),
		encodeRPCRequest(t, 9, "mcp/call", map[string]any{
			"tool":      MCPToolPlanName,
			"arguments": map[string]any{"export_file": exportPath, "bogus": true},
		}),
		encodeRPCRequest(t, 10, "unknown/method", map[string]any{}),
	}
	responses := runRPCLines(t, requests)
	if len(responses) != len(requests) {
		t.Fatalf("responses=%d want %d", len(responses), len(requests))
	}
	for _, resp := range responses {
		if resp.JSONRPC != "2.0" || resp.ID == nil {
			t.Fatalf("invalid response envelope: %+v", resp)
		}
	}

	var desc Descriptor
	if err := json.Unmarshal(responses[0].Result, &desc); err != nil {
		t.Fatalf("decode descriptor: %v", err)
	}
	if desc.APIVersion != PluginAPIVersion || desc.Name != PluginName || desc.Version != PluginVersion || desc.Description == "" {
		t.Fatalf("unexpected descriptor: %+v", desc)
	}
	if len(desc.CLICommands) != 1 || desc.CLICommands[0].Name != "migrate-wazuh" || len(desc.Scanners) != 1 || desc.Scanners[0].Name != ScannerName || len(desc.MCPTools) != 1 {
		t.Fatalf("descriptor capabilities mismatch: %+v", desc)
	}
	tool := desc.MCPTools[0]
	if tool.Name != MCPToolPlanName || !tool.ReadOnly || tool.InputSchema["type"] != "object" || tool.InputSchema["additionalProperties"] != false {
		t.Fatalf("unexpected mcp tool descriptor: %+v", tool)
	}
	if _, ok := tool.InputSchema["oneOf"]; !ok {
		t.Fatalf("mcp schema missing oneOf: %+v", tool.InputSchema)
	}

	var scan ScanResult
	if responses[1].Error != nil {
		t.Fatalf("complete scan error: %+v", responses[1].Error)
	}
	if err := json.Unmarshal(responses[1].Result, &scan); err != nil {
		t.Fatal(err)
	}
	if scan.Scanner != ScannerName || scan.TargetID != "tgt-1" || scan.SchemaVersion != FindingSchemaV1 || scan.CollectorReport.Status != "complete" || !scan.CollectorReport.Authoritative || scan.CollectorReport.SchemaVersion != 2 || scan.CollectorReport.Observation == nil {
		t.Fatalf("unexpected collector report: %+v", scan.CollectorReport)
	}
	if scan.Report.Status != "complete" || !scan.Report.Authoritative || scan.Report.SchemaVersion != 2 {
		t.Fatalf("unexpected report alias: %+v", scan.Report)
	}
	obs := scan.CollectorReport.Observation
	if obs.SchemaVersion != 1 || obs.Basis != "snapshot" || !obs.Authoritative || obs.ObservedAt.IsZero() {
		t.Fatalf("unexpected observation: %+v", obs)
	}
	if scan.Summary.TotalAgents != 7 || scan.Summary.SupportedLinux != 4 || scan.Summary.LinuxReady != 2 || scan.Summary.UnsupportedWindows != 1 || scan.Summary.UnsupportedMacOS != 1 || scan.Summary.LinuxCoveragePct < 66.6 || scan.Summary.LinuxCoveragePct > 66.7 {
		t.Fatalf("unexpected summary: %+v", scan.Summary)
	}
	ruleCounts := map[string]int{}
	for _, f := range scan.Findings {
		if f.SchemaVersion != FindingSchemaV1 || f.Schema != FindingSchemaV1 || f.ID == "" || f.RuleID == "" || f.Title == "" || f.Description == "" || f.Severity == "" || f.Fingerprint == "" || f.TargetID != "tgt-1" || len(f.Evidence) == 0 {
			t.Fatalf("malformed finding: %+v", f)
		}
		ruleCounts[f.RuleID]++
	}
	if len(scan.Findings) != 5 || ruleCounts["WAZUH-MIGRATE-001"] != 2 || ruleCounts["WAZUH-MIGRATE-002"] != 1 || ruleCounts["WAZUH-MIGRATE-003"] != 2 {
		t.Fatalf("unexpected findings: %+v", scan.Findings)
	}

	for _, idx := range []int{2, 3} {
		if responses[idx].Error != nil {
			t.Fatalf("unavailable scan %d returned transport error: %+v", idx, responses[idx].Error)
		}
		var bad ScanResult
		if err := json.Unmarshal(responses[idx].Result, &bad); err != nil {
			t.Fatal(err)
		}
		if bad.CollectorReport.Status != "unavailable" || bad.CollectorReport.Authoritative || bad.CollectorReport.SchemaVersion != 2 || bad.CollectorReport.Error == "" || bad.CollectorReport.Observation == nil || bad.CollectorReport.Observation.Authoritative || bad.CollectorReport.Observation.SchemaVersion != 1 || bad.CollectorReport.Observation.Basis != "snapshot" {
			t.Fatalf("unavailable scan %d report=%+v", idx, bad.CollectorReport)
		}
		if len(bad.Findings) != 0 || bad.Summary.TotalAgents != 0 {
			t.Fatalf("unavailable scan %d leaked findings: %+v", idx, bad)
		}
	}
	if responses[4].Error == nil || !strings.Contains(responses[4].Error.Message, "unknown scanner") {
		t.Fatalf("unknown scanner response: %+v", responses[4])
	}

	var plan PlanResult
	if responses[5].Error != nil {
		t.Fatalf("mcp plan export_file error: %+v", responses[5].Error)
	}
	if err := json.Unmarshal(responses[5].Result, &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Coverage.TotalAgents != 7 || plan.Coverage.SupportedLinux != 4 || len(plan.SupportedHosts) != 4 || len(plan.UnsupportedHosts) != 2 || len(plan.Parity) != 10 || plan.ParitySummary.Total != 10 || plan.ParitySummary.Gap != 2 {
		t.Fatalf("unexpected mcp plan: %+v", plan)
	}
	var agentsPlan PlanResult
	if responses[6].Error != nil {
		t.Fatalf("mcp plan agents error: %+v", responses[6].Error)
	}
	if err := json.Unmarshal(responses[6].Result, &agentsPlan); err != nil {
		t.Fatal(err)
	}
	if agentsPlan.Coverage.TotalAgents != 2 || agentsPlan.Coverage.SupportedLinux != 1 || agentsPlan.Coverage.LinuxReady != 1 || agentsPlan.Coverage.UnsupportedWindows != 1 {
		t.Fatalf("unexpected agents plan: %+v", agentsPlan)
	}
	if responses[7].Error == nil || !strings.Contains(responses[7].Error.Message, "unknown tool") {
		t.Fatalf("unknown tool response: %+v", responses[7])
	}
	if responses[8].Error == nil {
		t.Fatalf("unknown mcp argument must fail: %+v", responses[8])
	}
	if responses[9].Error == nil || responses[9].Error.Code != rpcMethodNotFound {
		t.Fatalf("unknown method response: %+v", responses[9])
	}
}

func TestRPCNotificationAndMalformedLines(t *testing.T) {
	var in bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","method":"plugin/describe","params":{}}` + "\n")
	in.WriteString(`not-json` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":"req-1","method":"plugin/describe","params":{}}` + "\n")
	var out, errOut bytes.Buffer
	if code := serveRPC(&in, &out, &errOut); code != 0 {
		t.Fatalf("serveRPC code=%d stderr=%q", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected notification skipped and two responses, got %d: %s", len(lines), out.String())
	}
	var parseResp testRPCResponse
	if err := json.Unmarshal([]byte(lines[0]), &parseResp); err != nil {
		t.Fatal(err)
	}
	if parseResp.Error == nil || parseResp.Error.Code != rpcParseError {
		t.Fatalf("malformed line response: %+v", parseResp)
	}
	var describeResp testRPCResponse
	if err := json.Unmarshal([]byte(lines[1]), &describeResp); err != nil {
		t.Fatal(err)
	}
	if describeResp.ID != "req-1" || describeResp.Error != nil || len(describeResp.Result) == 0 {
		t.Fatalf("describe response: %+v", describeResp)
	}
}

func TestPluginManifestMatchesDescriptor(t *testing.T) {
	raw, err := os.ReadFile("plugin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"api_version: vulnfrog.plugin/v1",
		"name: migrate-wazuh",
		"version: v0.1.0",
		"min_vulnfrog_version: v0.22.0",
		"license: Apache-2.0",
		"description: Offline and API Wazuh agent migration planner plugin for VulnFrog",
		"name: migrate-wazuh_plan",
		"read_only: true",
		"perm: hosts:read",
		"egress_domains: []",
		"supports_airgap: true",
		"linux/amd64:",
		"linux/arm64:",
		"darwin/arm64:",
		"vulnfrog-plugin-migrate-wazuh-linux-amd64",
		"vulnfrog-plugin-migrate-wazuh-linux-arm64",
		"vulnfrog-plugin-migrate-wazuh-darwin-arm64",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plugin.yaml missing %q", want)
		}
	}
	desc := pluginDescriptor()
	if desc.Name != PluginName || desc.Version != PluginVersion || desc.APIVersion != PluginAPIVersion {
		t.Fatalf("descriptor mismatch: %+v", desc)
	}
	if _, err := os.Stat(filepath.Join("go.mod")); err != nil {
		t.Fatal(err)
	}
}

func TestRPCFlatHostScanParamsAndFlagDispatch(t *testing.T) {
	dir := t.TempDir()
	exportPath := writeTestExport(t, dir, "agents.json", testExport)
	req := encodeRPCRequest(t, 1, "scan/run", map[string]any{
		"scanner":   ScannerName,
		"host_root": "/",
		"target_id": "tgt-host",
		"options":   map[string]any{"export_file": exportPath},
	})
	var in bytes.Buffer
	in.WriteString(req + "\n")
	var out, errOut bytes.Buffer
	if code := serveRPC(&in, &out, &errOut); code != 0 {
		t.Fatalf("serveRPC code=%d stderr=%q", code, errOut.String())
	}
	var resp testRPCResponse
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error != nil {
		t.Fatalf("flat scan error: %+v", resp.Error)
	}
	var scan ScanResult
	if err := json.Unmarshal(resp.Result, &scan); err != nil {
		t.Fatal(err)
	}
	if scan.TargetID != "tgt-host" || scan.CollectorReport.Status != "complete" || scan.Summary.TotalAgents != 7 {
		t.Fatalf("unexpected flat scan result: %+v", scan)
	}

	inPath := filepath.Join(dir, "stdin.ndjson")
	outPath := filepath.Join(dir, "stdout.ndjson")
	errPath := filepath.Join(dir, "stderr.txt")
	if err := os.WriteFile(inPath, []byte(encodeRPCRequest(t, 1, "plugin/describe", map[string]any{})+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inFile, err := os.Open(inPath)
	if err != nil {
		t.Fatal(err)
	}
	defer inFile.Close()
	outFile, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	errFile, err := os.Create(errPath)
	if err != nil {
		t.Fatal(err)
	}
	if code := runCLI([]string{"--vulnfrog-plugin-rpc"}, inFile, outFile, errFile); code != 0 {
		t.Fatalf("runCLI rpc code=%d", code)
	}
	outFile.Close()
	errFile.Close()
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var descResp testRPCResponse
	if err := json.Unmarshal(bytes.TrimSpace(raw), &descResp); err != nil || descResp.Error != nil {
		t.Fatalf("dispatch response err=%v resp=%+v", err, descResp)
	}
}
