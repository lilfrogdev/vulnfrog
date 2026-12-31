package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func jsonNormalize(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal for normalize: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("decode normalized: %v", err)
	}
	return normalizeNumbersForTest(out)
}

func normalizeNumbersForTest(v any) any {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err == nil && f == float64(int64(f)) {
			return int64(f)
		}
		return x.String()
	case map[string]any:
		for k, val := range x {
			x[k] = normalizeNumbersForTest(val)
		}
		return x
	case []any:
		for i, val := range x {
			x[i] = normalizeNumbersForTest(val)
		}
		return x
	default:
		return v
	}
}

func TestPluginManifestDescriptorParity(t *testing.T) {
	yamlData, err := os.ReadFile("plugin.yaml")
	if err != nil {
		t.Fatalf("read plugin.yaml: %v", err)
	}
	m, err := parseTestYAML(yamlData)
	if err != nil {
		t.Fatalf("parse plugin.yaml: %v", err)
	}
	if m["api_version"] != "vulnfrog.plugin/v1" || m["name"] != "gcp" || m["version"] != "v0.1.0" {
		t.Fatalf("manifest header mismatch: %v", m)
	}
	if m["min_vulnfrog_version"] != "v0.22.0" || m["license"] != "Apache-2.0" || m["description"] != PluginDescription {
		t.Fatalf("manifest metadata mismatch: %v", m)
	}

	caps, ok := m["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities not a map: %T", m["capabilities"])
	}
	if caps["supports_airgap"] != true {
		t.Fatal("supports_airgap must be true")
	}

	d := DescriptorForPlugin()
	descJSON, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var descMap map[string]any
	if err := json.Unmarshal(descJSON, &descMap); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"api_version", "name", "version", "description"} {
		if descMap[field] != m[field] {
			t.Fatalf("describe field %s = %v, manifest = %v", field, descMap[field], m[field])
		}
	}

	// Top-level describe capabilities must deep-equal manifest capabilities.
	for _, pair := range [][2]string{
		{"cli_commands", "cli_commands"},
		{"scanners", "scanners"},
		{"mcp_tools", "mcp_tools"},
		{"mcp_resources", "mcp_resources"},
	} {
		got := jsonNormalize(t, descMap[pair[0]])
		want := jsonNormalize(t, caps[pair[1]])
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("describe %s does not deep-equal manifest capabilities.%s\ngot:  %v\nwant: %v", pair[0], pair[1], got, want)
		}
	}

	// Nested capabilities block must also match manifest capabilities (egress, env vars, scanners, etc.).
	for _, key := range []string{"cli_commands", "scanners", "mcp_tools", "mcp_resources", "egress_domains", "allowed_env_vars", "supports_airgap"} {
		got := jsonNormalize(t, descMap["capabilities"].(map[string]any)[key])
		want := jsonNormalize(t, caps[key])
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("describe capabilities.%s mismatch\ngot:  %v\nwant: %v", key, got, want)
		}
	}

	// Explicit checks required by prompt.
	wantEgress := []any{
		"oauth2.googleapis.com",
		"www.googleapis.com",
		"cloudresourcemanager.googleapis.com",
		"iam.googleapis.com",
		"storage.googleapis.com",
		"compute.googleapis.com",
		"cloudkms.googleapis.com",
		"container.googleapis.com",
	}
	if !reflect.DeepEqual(caps["egress_domains"], wantEgress) {
		t.Fatalf("egress_domains mismatch: %v", caps["egress_domains"])
	}
	wantEnv := []any{"GOOGLE_APPLICATION_CREDENTIALS", "GCP_SERVICE_ACCOUNT_JSON", "GCP_ACCESS_TOKEN", "GCP_PROJECT", "GOOGLE_CLOUD_PROJECT"}
	if !reflect.DeepEqual(caps["allowed_env_vars"], wantEnv) {
		t.Fatalf("allowed_env_vars mismatch: %v", caps["allowed_env_vars"])
	}

	envRE := regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	forbiddenExact := map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "TZ": true, "GODEBUG": true, "GOFIPS140": true, "IFS": true, "BASH_ENV": true, "ENV": true}
	forbiddenPrefixes := []string{"VULNFROG_", "LD_", "DYLD_", "OIDC_", "SCIM_", "DATABASE_", "DB_", "SESSION_", "PROOF_"}
	for _, rawEnv := range caps["allowed_env_vars"].([]any) {
		envName := rawEnv.(string)
		if !envRE.MatchString(envName) || forbiddenExact[envName] {
			t.Fatalf("invalid or reserved allowed env var %q", envName)
		}
		for _, p := range forbiddenPrefixes {
			if strings.HasPrefix(envName, p) {
				t.Fatalf("forbidden env var prefix %q in %q", p, envName)
			}
		}
	}

	tools := caps["mcp_tools"].([]any)
	tool0 := tools[0].(map[string]any)
	if tool0["name"] != "gcp_scan_project" || tool0["read_only"] != true || tool0["perm"] != "hosts:read" {
		t.Fatalf("mcp tool declaration mismatch: %v", tool0)
	}
	res := caps["mcp_resources"].([]any)
	res0 := res[0].(map[string]any)
	if res0["uri"] != PostureResourceURI || res0["perm"] != "hosts:read" || res0["mime_type"] != "application/json" {
		t.Fatalf("mcp resource declaration mismatch: %v", res0)
	}

	artifacts, ok := m["artifacts"].(map[string]any)
	if !ok {
		t.Fatalf("artifacts missing: %v", m["artifacts"])
	}
	for _, pf := range []string{"linux/amd64", "linux/arm64", "darwin/arm64"} {
		am, ok := artifacts[pf].(map[string]any)
		if !ok {
			t.Fatalf("missing artifact platform %s", pf)
		}
		osPart, archPart, _ := strings.Cut(pf, "/")
		wantBin := "vulnfrog-plugin-gcp-" + osPart + "-" + archPart
		if am["bin"] != wantBin || am["sha256"] != "" {
			t.Fatalf("artifact %s = %v, want bin=%s sha256=''", pf, am, wantBin)
		}
	}

	// Also verify plugin/describe over NDJSON RPC returns exact descriptor.
	srv := NewRPCServer(nil, nil)
	raw, ok := srv.HandleLine([]byte(`{"jsonrpc":"2.0","id":1,"method":"plugin/describe"}`))
	if !ok {
		t.Fatal("plugin/describe HandleLine not handled")
	}
	var resp struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Error != nil || resp.JSONRPC != "2.0" || resp.ID != 1 {
		t.Fatalf("bad describe RPC response: %s err=%v", string(raw), err)
	}
	var rpcDesc map[string]any
	_ = json.Unmarshal(resp.Result, &rpcDesc)
	if !reflect.DeepEqual(rpcDesc["mcp_tools"], descMap["mcp_tools"]) || !reflect.DeepEqual(rpcDesc["mcp_resources"], descMap["mcp_resources"]) {
		t.Fatal("RPC plugin/describe differs from DescriptorForPlugin")
	}
}

type rpcWireMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func TestNDJSONRPCServeMethodsAndFraming(t *testing.T) {
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "snapshot.json")
	snapJSON := compliantSnapshotJSON(fixedNow.Format(time.RFC3339))
	if err := os.WriteFile(snapPath, []byte(snapJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	dirtyInline := `{"project_id":"test-project-123","iam":{"bindings":[{"role":"roles/owner","members":["serviceAccount:bad@p.iam.gserviceaccount.com"]}]}}`

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"plugin/describe"}`,
		`{"jsonrpc":"2.0","id":2,"method":"scan/run","params":{"scanner":"gcp-cspm","target_id":"host-1","options":{"snapshot_file":"` + snapPath + `"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"scan/run","params":{"snapshot":` + dirtyInline + `,"checks":["gcp-iam"]}}`,
		`{"jsonrpc":"2.0","id":4,"method":"scan/run","params":{"options":{"snapshot_json":` + strconvQuote(dirtyInline) + `,"checks":"gcp-iam,gcp-kms"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"mcp/call","params":{"workspace_id":"ws-1","name":"gcp_scan_project","arguments":{"snapshot":` + dirtyInline + `}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"mcp/call","params":{"name":"gcp_scan_project","arguments":{"snapshot":` + dirtyInline + `,"bogus_field":123}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"mcp/call","params":{"name":"gcp_scan_project","arguments":{"snapshot_file":"` + snapPath + `","endpoint_url":"https://evil.example"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"mcp/call","params":{"name":"not_gcp_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"mcp/read_resource","params":{"uri":"vulnfrog://plugins/gcp/posture","snapshot":` + dirtyInline + `}}`,
		`{"jsonrpc":"2.0","id":10,"method":"mcp/read_resource","params":{"uri":"vulnfrog://plugins/gcp/posture"}}`,
		`{"jsonrpc":"2.0","id":11,"method":"mcp/read_resource","params":{"uri":"vulnfrog://plugins/gcp/other"}}`,
		`{"jsonrpc":"2.0","id":12,"method":"mcp/read_resource","params":{"uri":"vulnfrog://plugins/aws/posture"}}`,
		`{"jsonrpc":"2.0","id":13,"method":"unknown/method"}`,
		`not valid json`,
		`{"jsonrpc":"1.0","id":14,"method":"plugin/describe"}`,
		`{"jsonrpc":"2.0","method":"scan/run","params":{"snapshot":` + dirtyInline + `}}`, // notification: no response expected
	}

	var in strings.Builder
	for _, r := range requests {
		in.WriteString(r)
		in.WriteByte('\n')
	}
	var out bytes.Buffer
	srv := NewRPCServer(strings.NewReader(in.String()), &out)
	srv.Getenv = func(k string) string {
		if k == "VULNFROG_AIRGAP_MODE" {
			return "1"
		}
		return ""
	}
	if err := srv.Serve(); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	if bytes.ContainsAny(out.Bytes(), "\r") {
		t.Fatal("RPC output contains carriage returns")
	}
	outText := out.String()
	if !strings.HasSuffix(outText, "\n") {
		t.Fatal("RPC output should end with newline")
	}
	lines := strings.Split(strings.TrimSuffix(outText, "\n"), "\n")
	// 16 requests with 1 trailing notification -> 15 responses expected.
	wantResponses := 15
	if len(lines) != wantResponses {
		t.Fatalf("expected %d NDJSON response lines, got %d", wantResponses, len(lines))
	}

	responses := make([]map[string]json.RawMessage, len(lines))
	for i, line := range lines {
		if strings.Contains(line, "\n") || strings.Contains(line, "\r") {
			t.Fatalf("response line %d has embedded newline", i)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("line %d not valid JSON: %v (%s)", i, err, line)
		}
		if string(m["jsonrpc"]) != `"2.0"` {
			t.Fatalf("line %d jsonrpc != 2.0", i)
		}
		_, hasResult := m["result"]
		_, hasError := m["error"]
		if hasResult == hasError {
			t.Fatalf("line %d must have exactly one of result or error: %s", i, line)
		}
		responses[i] = m
	}

	// Check specific results.
	decodeResultInto := func(idx int, dst any) {
		t.Helper()
		if err := json.Unmarshal(responses[idx]["result"], dst); err != nil {
			t.Fatalf("decode result line %d: %v", idx, err)
		}
	}

	var scanRes ScanResult
	decodeResultInto(1, &scanRes)
	if scanRes.SchemaVersion != FindingSchema || scanRes.CollectorReport.Status != "complete" {
		t.Fatalf("scan/run options snapshot_file unexpected result: status=%s schema=%s", scanRes.CollectorReport.Status, scanRes.SchemaVersion)
	}

	var scanDirty ScanResult
	decodeResultInto(2, &scanDirty)
	if len(scanDirty.Findings) == 0 || scanDirty.CollectorReport.Authoritative {
		t.Fatalf("scan/run inline snapshot expected IAM findings and partial report, got %+v", scanDirty.Summary)
	}

	var scanOpts ScanResult
	decodeResultInto(3, &scanOpts)
	if len(scanOpts.Findings) == 0 {
		t.Fatal("scan/run options snapshot_json expected findings")
	}

	var mcpRes ScanResult
	decodeResultInto(4, &mcpRes)
	if len(mcpRes.Findings) == 0 || mcpRes.SchemaVersion != FindingSchema {
		t.Fatal("mcp/call gcp_scan_project expected findings")
	}

	for _, idx := range []int{5, 6, 7} {
		var errObj rpcError
		if err := json.Unmarshal(responses[idx]["error"], &errObj); err != nil || errObj.Code != -32602 {
			t.Fatalf("expected -32602 invalid params at %d, got %s", idx, string(responses[idx]["error"]))
		}
	}

	var resourceRes struct {
		URI      string `json:"uri"`
		Name     string `json:"name"`
		MimeType string `json:"mime_type"`
		Contents []struct {
			URI      string `json:"uri"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
		} `json:"contents"`
	}
	decodeResultInto(8, &resourceRes)
	if resourceRes.URI != PostureResourceURI || resourceRes.MimeType != "application/json" || resourceRes.Name != "GCP CSPM Posture" || len(resourceRes.Contents) != 1 {
		t.Fatalf("mcp/read_resource envelope unexpected: %+v", resourceRes)
	}
	if resourceRes.Contents[0].URI != PostureResourceURI || resourceRes.Contents[0].MimeType != "application/json" {
		t.Fatalf("mcp/read_resource content entry unexpected: %+v", resourceRes.Contents[0])
	}
	var parsedSummary map[string]any
	if err := json.Unmarshal([]byte(resourceRes.Contents[0].Text), &parsedSummary); err != nil {
		t.Fatalf("resource text is not JSON: %v", err)
	}
	if _, ok := parsedSummary["finding_count"]; !ok {
		t.Fatalf("resource summary missing finding_count: %v", parsedSummary)
	}

	decodeResultInto(9, new(map[string]any)) // bare resource read also returns structured envelope

	for _, idx := range []int{10, 11, 12, 14} {
		var errObj rpcError
		if err := json.Unmarshal(responses[idx]["error"], &errObj); err != nil {
			t.Fatalf("expected error at %d", idx)
		}
		if idx != 14 && errObj.Code != -32602 && errObj.Code != -32601 {
			t.Fatalf("unexpected error code %d at %d", errObj.Code, idx)
		}
	}
	var parseErr rpcError
	_ = json.Unmarshal(responses[13]["error"], &parseErr)
	if parseErr.Code != -32700 {
		t.Fatalf("expected -32700 parse error, got %+v", parseErr)
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestRPCErrorRedactionAndInvalidParams(t *testing.T) {
	srv := NewRPCServer(nil, nil)
	secretTok := "ya29.rpcSuperSecretToken_9999"
	srv.Getenv = func(k string) string {
		if k == "GCP_ACCESS_TOKEN" {
			return secretTok
		}
		return ""
	}
	// Missing source in scan/run -> -32602.
	raw, ok := srv.HandleLine([]byte(`{"jsonrpc":"2.0","id":"abc","method":"scan/run","params":{"options":{}}}`))
	if !ok {
		t.Fatal("expected response for string-id request")
	}
	if !bytes.Contains(raw, []byte(`"id":"abc"`)) {
		t.Fatalf("expected echoed string id, got %s", string(raw))
	}
	var msg struct {
		Error rpcError `json:"error"`
	}
	_ = json.Unmarshal(raw, &msg)
	if msg.Error.Code != -32602 {
		t.Fatalf("expected -32602 for missing source, got %+v", msg.Error)
	}

	// Malformed args type containing secret value should not echo full secret if unmarshal error formats it.
	raw2, _ := srv.HandleLine([]byte(`{"jsonrpc":"2.0","id":2,"method":"mcp/call","params":{"name":"gcp_scan_project","arguments":{"project_id":12345,"checks":"` + secretTok + `"}}}`))
	if strings.Contains(string(raw2), secretTok) {
		t.Fatalf("RPC error leaked access token: %s", string(raw2))
	}
}

func TestSnapshotFileSafety(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "s.json")
	if err := os.WriteFile(realPath, []byte(compliantSnapshotJSON(fixedNow.Format(time.RFC3339))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSnapshotFile(realPath); err != nil {
		t.Fatalf("loadSnapshotFile valid file: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(realPath, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSnapshotFile(link); err == nil {
		t.Fatal("loadSnapshotFile accepted symlink")
	}
	// Trailing data rejection.
	trail := filepath.Join(dir, "trail.json")
	_ = os.WriteFile(trail, []byte(`{} {}`), 0o600)
	if _, err := loadSnapshotFile(trail); err == nil {
		t.Fatal("loadSnapshotFile accepted trailing JSON")
	}
}
