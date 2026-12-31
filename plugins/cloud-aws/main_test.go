package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func testGetenv(values map[string]string) func(string) string {
	return func(key string) string {
		return values[key]
	}
}

func TestCLIModes(t *testing.T) {
	snapshot := completeFixture(t)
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
	})

	t.Run("help", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--help"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 0 {
			t.Fatalf("help code=%d stderr=%q", code, errOut.String())
		}
		help := out.String() + errOut.String()
		for _, want := range []string{"--snapshot", "--live", "--region", "--endpoint-url", "--airgap", "--json", "--vulnfrog-plugin-rpc", "--help"} {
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

	t.Run("snapshot json", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--snapshot", snapshotPath, "--json"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 0 {
			t.Fatalf("snapshot --json code=%d stderr=%q", code, errOut.String())
		}
		var result ScanResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("parse CLI JSON output: %v\n%s", err, out.String())
		}
		if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative || len(result.Findings) != 18 {
			t.Fatalf("unexpected CLI result: status=%s auth=%t findings=%d", result.CollectorReport.Status, result.CollectorReport.Authoritative, len(result.Findings))
		}
	})

	t.Run("snapshot human output", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--snapshot", snapshotPath}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 0 {
			t.Fatalf("snapshot human code=%d stderr=%q", code, errOut.String())
		}
		if !strings.Contains(out.String(), "AWS CSPM posture status: complete (authoritative=true)") || !strings.Contains(out.String(), "Findings: 18") {
			t.Fatalf("unexpected human output:\n%s", out.String())
		}
	})

	t.Run("live airgap fails closed", func(t *testing.T) {
		var out, errOut bytes.Buffer
		env := map[string]string{
			"AWS_ACCESS_KEY_ID":     "AKIDEXAMPLE",
			"AWS_SECRET_ACCESS_KEY": "SECRET",
		}
		code := runCLI([]string{"--live", "--airgap"}, strings.NewReader(""), &out, &errOut, testGetenv(env))
		if code == 0 || !strings.Contains(strings.ToLower(errOut.String()), "airgap") {
			t.Fatalf("live airgap code=%d stderr=%q", code, errOut.String())
		}
	})

	t.Run("airgap env blocks live before network", func(t *testing.T) {
		var hits atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Error(w, "unexpected request", http.StatusInternalServerError)
		}))
		defer server.Close()
		for _, value := range []string{"1", "true", "TRUE"} {
			var out, errOut bytes.Buffer
			env := map[string]string{
				"VULNFROG_AIRGAP_MODE":  value,
				"AWS_ACCESS_KEY_ID":     "AKIDEXAMPLE",
				"AWS_SECRET_ACCESS_KEY": "SECRET",
			}
			code := runCLI([]string{"--live", "--endpoint-url", server.URL}, strings.NewReader(""), &out, &errOut, testGetenv(env))
			if code == 0 || !strings.Contains(strings.ToLower(errOut.String()), "airgap") {
				t.Fatalf("VULNFROG_AIRGAP_MODE=%s code=%d stderr=%q", value, code, errOut.String())
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("airgap env mode made %d HTTP requests", hits.Load())
		}
	})

	t.Run("mutually exclusive sources", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runCLI([]string{"--snapshot", snapshotPath, "--live"}, strings.NewReader(""), &out, &errOut, testGetenv(nil))
		if code != 2 || !strings.Contains(errOut.String(), "mutually exclusive") {
			t.Fatalf("mutually exclusive code=%d stderr=%q", code, errOut.String())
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
