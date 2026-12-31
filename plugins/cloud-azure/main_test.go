package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func testGetenv(values map[string]string) func(string) string {
	return func(key string) string {
		return values[key]
	}
}

func TestCLIModes(t *testing.T) {
	snapshot := findingFixture()
	fixtureJSON, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	dir := t.TempDir()
	snapshotPath := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(snapshotPath, fixtureJSON, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	t.Run("version", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"version"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 0 || !strings.Contains(out.String(), PluginVersion) {
			t.Fatalf("version code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		var out2 bytes.Buffer
		code = runCLI([]string{"--version"}, strings.NewReader(""), &out2, &errOut, testGetenv(nil))
		if code != 0 || !strings.Contains(out2.String(), "vulnfrog-plugin-azure") {
			t.Fatalf("--version code=%d out=%q", code, out2.String())
		}
	})

	t.Run("help", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--help"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 0 {
			t.Fatalf("help code=%d stderr=%q", code, errOut.String())
		}
		help := out.String() + errOut.String()
		for _, want := range []string{"--snapshot", "--live", "--subscription", "--checks", "--airgap", "--json", "--vulnfrog-plugin-rpc", "--help"} {
			if !strings.Contains(help, want) {
				t.Fatalf("help missing %q:\n%s", want, help)
			}
		}
	})

	t.Run("no args", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI(nil, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code == 0 || !strings.Contains(errOut.String(), "provide --snapshot") {
			t.Fatalf("no-args code=%d stderr=%q", code, errOut.String())
		}
	})

	t.Run("snapshot json with azure prefix", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"azure", "--snapshot", snapshotPath, "--json"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 0 {
			t.Fatalf("snapshot --json code=%d stderr=%q", code, errOut.String())
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
			t.Fatalf("parse CLI JSON output: %v\n%s", err, out.String())
		}
		if _, ok := raw["collector_report"]; !ok {
			t.Fatalf("CLI JSON missing collector_report")
		}
		if _, ok := raw["report"]; !ok {
			t.Fatalf("CLI JSON missing report")
		}
		if string(raw["collector_report"]) != string(raw["report"]) {
			t.Fatalf("CLI JSON report fields differ")
		}
		var result ScanResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("parse CLI result: %v", err)
		}
		if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative || len(result.Findings) != 12 {
			t.Fatalf("unexpected CLI result: status=%s auth=%t findings=%d", result.CollectorReport.Status, result.CollectorReport.Authoritative, len(result.Findings))
		}
		if result.Summary.SubscriptionID != testSubscriptionID {
			t.Fatalf("summary subscription = %q", result.Summary.SubscriptionID)
		}
	})

	t.Run("snapshot human output", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--snapshot", snapshotPath}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 0 {
			t.Fatalf("snapshot human code=%d stderr=%q", code, errOut.String())
		}
		if !strings.Contains(out.String(), "Azure CSPM posture status: complete (authoritative=true)") || !strings.Contains(out.String(), "Findings: 12") {
			t.Fatalf("unexpected human output:\n%s", out.String())
		}
	})

	t.Run("checks csv filter", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--snapshot", snapshotPath, "--checks", "azure-rbac,azure-storage", "--json"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 0 {
			t.Fatalf("checks code=%d stderr=%q", code, errOut.String())
		}
		var result ScanResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("parse result: %v", err)
		}
		assertRules(t, &result, RuleRBAC001, RuleStorage001, RuleStorage002, RuleStorage003)
		if result.CollectorReport.Status != "partial" || result.CollectorReport.Authoritative {
			t.Fatalf("filtered report = %+v", result.CollectorReport)
		}
	})

	t.Run("mutually exclusive sources", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--snapshot", snapshotPath, "--live"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 2 || !strings.Contains(errOut.String(), "mutually exclusive") {
			t.Fatalf("mutually exclusive code=%d stderr=%q", code, errOut.String())
		}
	})

	t.Run("unexpected arguments", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--snapshot", snapshotPath, "extra"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 2 || !strings.Contains(errOut.String(), "unexpected arguments") {
			t.Fatalf("unexpected args code=%d stderr=%q", code, errOut.String())
		}
	})

	t.Run("missing snapshot file", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--snapshot", filepath.Join(dir, "missing.json")}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 1 || !strings.Contains(errOut.String(), "snapshot_file") {
			t.Fatalf("missing snapshot code=%d stderr=%q", code, errOut.String())
		}
	})

	t.Run("rpc mode", func(t *testing.T) {
		var out, errOut bytes.Buffer
		input := `{"jsonrpc":"2.0","id":1,"method":"plugin/describe"}` + "\n"
		code := runCLI([]string{"--vulnfrog-plugin-rpc"}, strings.NewReader(input), &out, &errOut, testGetenv(nil))
		if code != 0 {
			t.Fatalf("rpc CLI code=%d stderr=%q", code, errOut.String())
		}
		resp := decodeRPCResponse(t, bytes.TrimSpace(out.Bytes()))
		if resp.Error != nil {
			t.Fatalf("rpc CLI error: %+v", resp.Error)
		}
		var descriptor Descriptor
		if err := json.Unmarshal(resp.Result, &descriptor); err != nil {
			t.Fatalf("decode descriptor: %v", err)
		}
		if descriptor.Name != PluginName {
			t.Fatalf("descriptor name = %q", descriptor.Name)
		}
	})
}

func TestCLIAirgapFailsClosedBeforeCredentials(t *testing.T) {
	recordingGetenv := func(values map[string]string) (func(string) string, func() []string) {
		var mu sync.Mutex
		var keys []string
		return func(key string) string {
				mu.Lock()
				keys = append(keys, key)
				mu.Unlock()
				return values[key]
			}, func() []string {
				mu.Lock()
				defer mu.Unlock()
				return append([]string(nil), keys...)
			}
	}

	t.Run("airgap flag", func(t *testing.T) {
		getenv, accessed := recordingGetenv(map[string]string{
			"AZURE_TENANT_ID":       testTenantID,
			"AZURE_CLIENT_ID":       "client",
			"AZURE_CLIENT_SECRET":   "top-secret",
			"AZURE_SUBSCRIPTION_ID": testSubscriptionID,
			"AZURE_ACCESS_TOKEN":    "top-token",
		})
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--live", "--subscription", testSubscriptionID, "--airgap"}, strings.NewReader(""), &out, &errOut, getenv)
		if code == 0 || !strings.Contains(strings.ToLower(errOut.String()), "airgap") {
			t.Fatalf("live airgap code=%d stderr=%q", code, errOut.String())
		}
		for _, key := range accessed() {
			if strings.HasPrefix(key, "AZURE_") {
				t.Fatalf("airgap live CLI read credential env %q", key)
			}
		}
	})

	for _, value := range []string{"1", "true", "TRUE"} {
		t.Run("airgap env "+value, func(t *testing.T) {
			getenv, accessed := recordingGetenv(map[string]string{
				"VULNFROG_AIRGAP_MODE":  value,
				"AZURE_TENANT_ID":       testTenantID,
				"AZURE_CLIENT_ID":       "client",
				"AZURE_CLIENT_SECRET":   "top-secret",
				"AZURE_SUBSCRIPTION_ID": testSubscriptionID,
				"AZURE_ACCESS_TOKEN":    "top-token",
			})
			var out, errOut bytes.Buffer
			code := runCLI([]string{"--live", "--subscription", testSubscriptionID}, strings.NewReader(""), &out, &errOut, getenv)
			if code == 0 || !strings.Contains(strings.ToLower(errOut.String()), "airgap") {
				t.Fatalf("VULNFROG_AIRGAP_MODE=%s code=%d stderr=%q", value, code, errOut.String())
			}
			for _, key := range accessed() {
				if strings.HasPrefix(key, "AZURE_") {
					t.Fatalf("airgap env mode read credential env %q", key)
				}
			}
		})
	}

	t.Run("airgap env still allows offline snapshot", func(t *testing.T) {
		fixtureJSON, err := json.Marshal(cleanFixture())
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		path := filepath.Join(t.TempDir(), "snapshot.json")
		if err := os.WriteFile(path, fixtureJSON, 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}
		var out, errOut bytes.Buffer
		env := map[string]string{"VULNFROG_AIRGAP_MODE": "1"}
		code := runCLI([]string{"--snapshot", path, "--json"}, strings.NewReader(""), &out, &errOut, testGetenv(env))
		if code != 0 {
			t.Fatalf("offline snapshot in airgap code=%d stderr=%q", code, errOut.String())
		}
		var result ScanResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("parse result: %v", err)
		}
		if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative {
			t.Fatalf("report = %+v", result.CollectorReport)
		}
	})

	t.Run("live missing credentials fails without network", func(t *testing.T) {
		var out, errOut bytes.Buffer
		env := map[string]string{"AZURE_SUBSCRIPTION_ID": testSubscriptionID}
		code := runCLI([]string{"--live"}, strings.NewReader(""), &out, &errOut, testGetenv(env))
		if code == 0 || !strings.Contains(errOut.String(), "AZURE_TENANT_ID") {
			t.Fatalf("missing credentials code=%d stderr=%q", code, errOut.String())
		}
	})

	t.Run("live invalid subscription rejected", func(t *testing.T) {
		var out, errOut bytes.Buffer
		env := map[string]string{
			"AZURE_SUBSCRIPTION_ID": "not-a-uuid",
			"AZURE_TENANT_ID":       testTenantID,
			"AZURE_CLIENT_ID":       "client",
			"AZURE_CLIENT_SECRET":   "top-secret",
		}
		code := runCLI([]string{"--live"}, strings.NewReader(""), &out, &errOut, testGetenv(env))
		if code == 0 || !strings.Contains(errOut.String(), "subscription ID") {
			t.Fatalf("invalid subscription code=%d stderr=%q", code, errOut.String())
		}
		if strings.Contains(errOut.String(), "top-secret") {
			t.Fatalf("stderr leaked client secret: %q", errOut.String())
		}
	})
}
