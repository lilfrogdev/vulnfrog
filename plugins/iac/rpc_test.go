package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func fromManifest(n *node) any {
	switch n.kind {
	case '[':
		out := []any{}
		for _, item := range n.children {
			out = append(out, fromManifest(item))
		}
		return out
	case '{':
		out := object{}
		for _, field := range n.children {
			out[field.key] = fromManifest(field)
		}
		return out
	}
	if value, err := strconv.ParseBool(n.text); err == nil && (n.text == "true" || n.text == "false") {
		return value
	}
	if value, err := strconv.Atoi(n.text); err == nil {
		return float64(value)
	}
	return n.text
}

func TestManifestDescriptorParity(t *testing.T) {
	src, err := os.ReadFile("plugin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	docs, err := parseYAML(string(src))
	if err != nil || len(docs) != 1 {
		t.Fatalf("invalid plugin manifest: %v", err)
	}
	m := fromManifest(docs[0]).(object)
	c := m["capabilities"].(object)
	if m["api_version"] != "vulnfrog.plugin/v1" || m["name"] != "iac" || m["version"] != "v0.1.0" ||
		m["min_vulnfrog_version"] != "v0.22.0" || m["license"] != "Apache-2.0" || c["supports_airgap"] != true ||
		!reflect.DeepEqual(c["egress_domains"], []any{}) || !reflect.DeepEqual(c["allowed_env_vars"], []any{"IAC_ALLOWED_ROOT"}) {
		t.Fatal("manifest identity or airgap policy mismatch")
	}
	artifacts := m["artifacts"].(object)
	if len(artifacts) != 3 {
		t.Fatal("unexpected platform count")
	}
	for _, platform := range []string{"linux/amd64", "linux/arm64", "darwin/arm64"} {
		if !reflect.DeepEqual(artifacts[platform], object{"bin": "vulnfrog-plugin-iac-" + strings.ReplaceAll(platform, "/", "-"), "sha256": ""}) {
			t.Fatalf("invalid artifact: %s", platform)
		}
	}
	want := object{}
	for _, key := range []string{"api_version", "name", "version", "description"} {
		want[key] = m[key]
	}
	for _, key := range []string{"cli_commands", "scanners", "mcp_tools", "mcp_resources"} {
		want[key] = c[key]
	}
	got := rpc(t, "plugin/describe", nil)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("descriptor differs from plugin.yaml: got %#v want %#v", got, want)
	}
}

func cli(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	if code := run(args, strings.NewReader(stdin), &out, &stderr); code != 0 || stderr.Len() > 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	return out.String()
}

func rpc(t *testing.T, method string, params any) object {
	t.Helper()
	line, err := json.Marshal(object{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	raw := cli(t, string(line)+"\n", "--vulnfrog-plugin-rpc")
	var resp struct {
		Version string    `json:"jsonrpc"`
		ID      int       `json:"id"`
		Error   *rpcError `json:"error"`
		Result  object    `json:"result"`
	}
	if strings.Count(raw, "\n") != 1 || json.Unmarshal([]byte(raw), &resp) != nil ||
		resp.Version != "2.0" || resp.ID != 1 || resp.Error != nil || resp.Result == nil {
		t.Fatalf("bad RPC response: %.500s", raw)
	}
	if strings.HasPrefix(method, "mcp/") && len(raw) > maxMCPBytes {
		t.Fatalf("MCP response exceeds host cap: %d", len(raw))
	}
	return resp.Result
}

func TestScanRPC(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	path := fixture(t, dir, "x.tf", publicBucket+"\n"+`resource "azurerm_key_vault" "key" { purge_protection_enabled = false }`)
	hostFull := rpc(t, "scan/run", object{
		"scanner": "iac-static", "host_root": dir, "target_id": "local", "airgap_mode": true,
		"options": object{"path": "x.tf"},
	})
	if hostFull["report"].(object)["status"] != "complete" || hostFull["report"].(object)["authoritative"] != true {
		t.Fatalf("expected full scan complete/authoritative: %+v", hostFull["report"])
	}
	host := rpc(t, "scan/run", object{
		"scanner": "iac-static", "host_root": dir, "target_id": "local", "airgap_mode": true,
		"options": object{"path": "x.tf", "checks": "tf-aws,tf-gcp"},
	})
	rep := host["report"].(object)
	if host["schema_version"] != "vulnfrog.finding.v1" || host["scanner"] != "iac-static" ||
		!reflect.DeepEqual(host["collector_report"], host["report"]) ||
		rep["status"] != "partial" || rep["authoritative"] != false ||
		rep["observation"].(object)["reason"] != "skipped" {
		t.Fatalf("invalid filtered host result: %+v", host)
	}
	findings := host["findings"].([]any)
	if len(findings) != 1 || findings[0].(object)["rule_id"] != "IAC-TF-AWS-001" || findings[0].(object)["target_id"] != "local" {
		t.Fatalf("host scan: %+v", findings)
	}
	direct := rpc(t, "scan/run", object{"path": path, "checks": []string{"tf-azure"}})
	if direct["findings"].([]any)[0].(object)["rule_id"] != "IAC-TF-AZURE-003" {
		t.Fatal("direct field selection failed")
	}
	mcp := rpc(t, "mcp/call", object{"name": "iac_scan_path", "workspace_id": "here", "airgap_mode": true,
		"arguments": object{"path": "x.tf", "root": dir, "checks": []string{"tf-aws"}, "format": "json"}})
	if mcp["findings"].([]any)[0].(object)["fingerprint"] != findings[0].(object)["fingerprint"] {
		t.Fatal("inconsistent CLI/RPC fingerprint")
	}
	for _, withPath := range []bool{false, true} {
		params := object{"uri": resourceURI}
		if withPath {
			params["root"], params["path"] = dir, "x.tf"
		}
		result := rpc(t, "mcp/read_resource", params)
		content := result["contents"].([]any)[0].(object)
		var data object
		if result["uri"] != resourceURI || result["name"] != resourceName || result["mime_type"] != "application/json" ||
			content["uri"] != resourceURI || content["mimeType"] != "application/json" ||
			json.Unmarshal([]byte(content["text"].(string)), &data) != nil || data["summary"] == nil ||
			(len(data["findings"].([]any)) == 2) != withPath {
			t.Fatalf("invalid resource: %+v", result)
		}
	}
}

func TestInvalidRPC(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	var lines bytes.Buffer
	lines.WriteString("bad\n{}\n")
	lines.WriteString(`{"jsonrpc":"2.0","method":"plugin/describe"}` + "\n")
	enc := json.NewEncoder(&lines)
	codes := []int{-32700, -32600}
	send := func(method string, params any, code int) {
		id := fmt.Sprint(len(codes))
		if err := enc.Encode(object{"id": id, "jsonrpc": "2.0", "method": method, "params": params}); err != nil {
			t.Fatal(err)
		}
		codes = append(codes, code)
	}
	for _, args := range []object{
		{}, {"path": dir, "unexpected": true}, {"path": dir, "root": ""}, {"path": dir, "checks": "tf-aws"},
		{"path": dir, "format": "text"}, {"path": dir, "checks": nil}, {"path": dir, "checks": []string{"bad"}},
		{"path": "..", "root": dir}, {"path": ".", "root": "../root"}, {"path": dir + "\x00"}, {"path": dir, "ROOT": dir},
		{"path": dir, "root": t.TempDir()},
	} {
		send("mcp/call", object{"name": toolName, "arguments": args}, -32602)
	}
	send("mcp/call", object{"name": "wrong", "arguments": object{"path": dir}}, -32602)
	send("mcp/read_resource", object{"uri": resourceURI + "/other"}, -32602)
	send("mcp/read_resource", object{"uri": resourceURI, "path": ".."}, -32602)
	send("scan/run", object{"host_root": dir, "options": object{"path": "../x.tf"}}, -32602)
	send("unknown", nil, -32601)
	out := strings.Split(strings.TrimSuffix(cli(t, lines.String(), "--vulnfrog-plugin-rpc"), "\n"), "\n")
	if len(out) != len(codes) {
		t.Fatalf("got %d responses, expected %d", len(out), len(codes))
	}
	for i, line := range out {
		var resp rpcResponse
		if json.Unmarshal([]byte(line), &resp) != nil || resp.Error == nil || resp.Error.Code != codes[i] ||
			resp.Result != nil || i >= 2 && string(resp.ID) != strconv.Quote(strconv.Itoa(i)) {
			t.Fatalf("unexpected response %d: %s", i, line)
		}
	}
}

func TestCLIAndSARIF(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	path := fixture(t, dir, "main file.tf", "# comment\n"+publicBucket+"\n"+publicBucket+"\n"+`resource "aws_kms_key" "test" {}`)
	if !strings.Contains(cli(t, "", "--version"), "v0.1.0") {
		t.Fatal("version missing")
	}
	var out ScanResult
	if err := json.Unmarshal([]byte(cli(t, "", "iac", "--root", dir, "--path", "main file.tf", "--checks", "tf-aws,tf-gcp", "--json")), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 3 || out.Findings[0].RuleID != "IAC-TF-AWS-001" {
		t.Fatal("CLI findings missing")
	}
	var doc object
	if err := json.Unmarshal([]byte(cli(t, "", "--path", path, "--format", "sarif")), &doc); err != nil {
		t.Fatal(err)
	}
	params := object{"path": path, "format": "sarif"}
	for _, sarif := range []object{doc, rpc(t, "scan/run", params), rpc(t, "mcp/call", object{"name": toolName, "arguments": params})} {
		run := sarif["runs"].([]any)[0].(object)
		driver := run["tool"].(object)["driver"].(object)
		rules := driver["rules"].([]any)
		results := run["results"].([]any)
		if sarif["$schema"] != "https://json.schemastore.org/sarif-2.1.0.json" || sarif["version"] != "2.1.0" ||
			driver["name"] != "vulnfrog-iac" || driver["version"] != "v0.1.0" || driver["informationUri"] == "" ||
			run["invocations"].([]any)[0].(object)["executionSuccessful"] != true || len(results) != 3 || len(rules) != 2 {
			t.Fatalf("invalid SARIF output: %+v", sarif)
		}
		for i, row := range results {
			result := row.(object)
			rule := rules[int(result["ruleIndex"].(float64))].(object)
			props := rule["properties"].(object)
			location := result["locations"].([]any)[0].(object)["physicalLocation"].(object)
			if result["ruleId"] != rule["id"] || result["level"] != "error" || rule["shortDescription"].(object)["text"] == "" ||
				rule["defaultConfiguration"].(object)["level"] != "error" || props["severity"] != out.Findings[i].Severity ||
				len(props["tags"].([]any)) == 0 || props["security-severity"] == nil || result["message"].(object)["text"] == "" ||
				result["partialFingerprints"].(object)["vulnfrog/v1"] != out.Findings[i].Fingerprint ||
				result["properties"].(object)["severity"] != props["severity"] ||
				location["artifactLocation"].(object)["uri"] != "main%20file.tf" || location["region"].(object)["startLine"] != float64(i+2) {
				t.Fatalf("invalid result: %+v", result)
			}
		}
	}
	for _, args := range [][]string{{}, {"--path", path, "--format", "text"}, {"--path", ".."}, {"--path", path, "--checks", "bad"}} {
		var stderr, stdout bytes.Buffer
		if run(args, strings.NewReader(""), &stdout, &stderr) == 0 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("accepted bad arguments: %q", args)
		}
	}
}

func TestMCPSizeBound(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	path := fixture(t, t.TempDir(), "many.tf", strings.Repeat(publicBucket+"\n", 1600))
	for _, format := range []string{"json", "sarif"} {
		result := rpc(t, "mcp/call", object{"name": toolName, "arguments": object{"path": path, "format": format}})
		if format == "sarif" {
			run := result["runs"].([]any)[0].(object)
			if run["invocations"].([]any)[0].(object)["executionSuccessful"] != false {
				t.Fatal("partial SARIF marked successful")
			}
			result = run["properties"].(object)
		}
		report := result["collector_report"].(object)
		if report["status"] != "partial" || report["truncated"] != true || report["authoritative"] != false {
			t.Fatalf("incorrect MCP response size handling: %+v", report)
		}
	}
}
