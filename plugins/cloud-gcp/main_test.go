package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCLICommandsAndFlags(t *testing.T) {
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(snapPath, []byte(compliantSnapshotJSON(fixedNow.Format(time.RFC3339))), 0o600); err != nil {
		t.Fatal(err)
	}
	isolatedEnv := func(k string) string {
		if k == "VULNFROG_AIRGAP_MODE" {
			return ""
		}
		return ""
	}

	t.Run("version-flags", func(t *testing.T) {
		for _, args := range [][]string{{"--version"}, {"version"}, {"gcp", "--version"}, {"gcp", "version"}} {
			var out, errBuf bytes.Buffer
			code := runCLI(args, strings.NewReader(""), &out, &errBuf, isolatedEnv)
			if code != 0 || !strings.Contains(out.String(), PluginVersion) {
				t.Fatalf("args %v: code=%d out=%q err=%q", args, code, out.String(), errBuf.String())
			}
		}
	})

	t.Run("snapshot-json-with-gcp-prefix", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"gcp", "--snapshot", snapPath, "--json"}, strings.NewReader(""), &out, &errBuf, isolatedEnv)
		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %s", code, errBuf.String())
		}
		var res ScanResult
		if err := jsonUnmarshalStrictCheck(out.Bytes(), &res); err != nil {
			t.Fatalf("parse CLI JSON: %v\n%s", err, out.String())
		}
		if res.SchemaVersion != FindingSchema || res.CollectorReport.Status != "complete" || res.Report.Status != "complete" {
			t.Fatalf("unexpected CLI scan result: %+v", res.Summary)
		}
	})

	t.Run("checks-csv-and-human-output", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"--snapshot", snapPath, "--checks", "gcp-iam,gcp-kms", "--json"}, strings.NewReader(""), &out, &errBuf, isolatedEnv)
		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %s", code, errBuf.String())
		}
		var res ScanResult
		if err := jsonUnmarshalStrictCheck(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.CollectorReport.Status != "partial" || res.CollectorReport.Authoritative {
			t.Fatalf("expected partial report with subset checks, got %s", res.CollectorReport.Status)
		}

		out.Reset()
		code = runCLI([]string{"--snapshot", snapPath}, strings.NewReader(""), &out, &errBuf, isolatedEnv)
		if code != 0 || !strings.Contains(out.String(), "GCP CSPM posture status:") {
			t.Fatalf("human output unexpected: code=%d out=%q", code, out.String())
		}
	})

	t.Run("bad-argument-combinations-exit-2", func(t *testing.T) {
		for _, args := range [][]string{
			{},
			{"--snapshot", snapPath, "--live"},
			{"--bogus-flag"},
			{"--snapshot", snapPath, "extra-positional"},
		} {
			var out, errBuf bytes.Buffer
			code := runCLI(args, strings.NewReader(""), &out, &errBuf, isolatedEnv)
			if code != 2 {
				t.Fatalf("args %v: expected exit 2, got %d (%s)", args, code, errBuf.String())
			}
		}
	})

	t.Run("cli-airgap-live-refused", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		tracker := &countingEnv{values: map[string]string{
			"GOOGLE_APPLICATION_CREDENTIALS": snapPath, // valid file but must never be read for creds
		}}
		code := runCLI([]string{"--live", "--project", "test-project-123", "--airgap", "--json"}, strings.NewReader(""), &out, &errBuf, tracker.get)
		if code == 0 {
			t.Fatalf("expected non-zero exit on --live --airgap, stdout=%s", out.String())
		}
		if !strings.Contains(strings.ToLower(errBuf.String()), "airgap") {
			t.Fatalf("expected airgap error on stderr, got %q", errBuf.String())
		}
		tracker.assertNoCredentialReads(t)
	})

	t.Run("cli-vulnfrog-plugin-rpc-flag", func(t *testing.T) {
		stdin := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"plugin/describe"}` + "\n")
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"--vulnfrog-plugin-rpc"}, stdin, &out, &errBuf, isolatedEnv)
		if code != 0 {
			t.Fatalf("rpc mode exit %d, stderr %s", code, errBuf.String())
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("expected 1 NDJSON line, got %d", len(lines))
		}
		if !strings.Contains(lines[0], `"gcp_scan_project"`) {
			t.Fatalf("describe output missing tool: %s", lines[0])
		}
	})
}

func jsonUnmarshalStrictCheck(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data after JSON result")
	}
	return nil
}

type countingEnv struct {
	mu     sync.Mutex
	calls  []string
	values map[string]string
}

func (c *countingEnv) get(k string) string {
	c.mu.Lock()
	c.calls = append(c.calls, k)
	c.mu.Unlock()
	return c.values[k]
}

func (c *countingEnv) assertNoCredentialReads(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range c.calls {
		switch k {
		case "VULNFROG_AIRGAP_MODE":
			continue
		default:
			t.Fatalf("unexpected getenv(%q) during airgap operation (calls=%v)", k, c.calls)
		}
	}
}

func TestAirgapFailClosedAllTriggers(t *testing.T) {
	rsaKey := rsaSigner2048(t)
	dir := t.TempDir()
	credPath := filepath.Join(dir, "sa.json")
	if err := os.WriteFile(credPath, []byte(saJSONString(t, pkcs8PEM(t, rsaKey), tokenURIOAuth2)), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("env-1-and-true", func(t *testing.T) {
		for _, val := range []string{"1", "true", "TRUE", " true "} {
			env := &countingEnv{values: map[string]string{
				"VULNFROG_AIRGAP_MODE":           val,
				"GOOGLE_APPLICATION_CREDENTIALS": credPath,
				"GCP_ACCESS_TOKEN":               "ya29.mustNotBeUsedInAirgap",
				"GCP_SERVICE_ACCOUNT_JSON":       "must-not-be-read",
				"GCP_PROJECT":                    "test-project-123",
			}}
			_, err := performScan(context.Background(), ScanRequest{Live: true, ProjectID: "test-project-123"}, env.get, time.Now)
			if err == nil || !errors.Is(err, ErrAirgapBlocked) {
				t.Fatalf("VULNFROG_AIRGAP_MODE=%q expected ErrAirgapBlocked, got %v", val, err)
			}
			env.assertNoCredentialReads(t)
		}
	})

	t.Run("request-airgap-fields", func(t *testing.T) {
		for _, req := range []ScanRequest{
			{Live: true, AirgapMode: true},
			{Live: true, Airgap: true},
		} {
			env := &countingEnv{values: map[string]string{
				"GOOGLE_APPLICATION_CREDENTIALS": credPath,
				"GCP_ACCESS_TOKEN":               "ya29.mustNotBeUsed",
			}}
			_, err := performScan(context.Background(), req, env.get, time.Now)
			if err == nil || !errors.Is(err, ErrAirgapBlocked) {
				t.Fatalf("expected ErrAirgapBlocked, got %v", err)
			}
			// req.AirgapMode true short-circuits even VULNFROG_AIRGAP_MODE lookup -> zero env calls at all.
			if len(env.calls) != 0 {
				t.Fatalf("expected zero env reads when airgap_mode set on request, got %v", env.calls)
			}
		}
	})

	t.Run("client-and-collect-live-refused-before-getenv", func(t *testing.T) {
		calls := 0
		c, err := NewGCPClient(ClientOptions{
			Airgap: true,
			Getenv: func(k string) string {
				calls++
				return "secret"
			},
		})
		if err != nil {
			t.Fatalf("NewGCPClient with Airgap: %v", err)
		}
		if _, err := CollectLiveSnapshot(context.Background(), c); err == nil || !errors.Is(err, ErrAirgapBlocked) {
			t.Fatalf("CollectLiveSnapshot expected ErrAirgapBlocked, got %v", err)
		}
		if _, err := c.getAPI(context.Background(), "iam", "/v1/ping", nil); err == nil || !errors.Is(err, ErrAirgapBlocked) {
			t.Fatalf("client.getAPI expected ErrAirgapBlocked, got %v", err)
		}
		if _, err := c.bearerToken(context.Background()); err == nil || !errors.Is(err, ErrAirgapBlocked) {
			t.Fatalf("client.bearerToken expected ErrAirgapBlocked, got %v", err)
		}
		if calls != 0 {
			t.Fatalf("getenv called %d times in airgap client, want 0", calls)
		}
	})

	t.Run("rpc-scan-and-mcp-airgap", func(t *testing.T) {
		srv := NewRPCServer(nil, nil)
		env := &countingEnv{values: map[string]string{"VULNFROG_AIRGAP_MODE": "1"}}
		srv.Getenv = env.get

		rpcCalls := []string{
			`{"jsonrpc":"2.0","id":1,"method":"scan/run","params":{"airgap_mode":true,"project_id":"test-project-123","options":{"live":"true"}}}`,
			`{"jsonrpc":"2.0","id":2,"method":"mcp/call","params":{"name":"gcp_scan_project","airgap_mode":true,"arguments":{"live":true,"project_id":"test-project-123"}}}`,
		}
		for _, line := range rpcCalls {
			raw, ok := srv.HandleLine([]byte(line))
			if !ok || !strings.Contains(string(raw), `"error"`) {
				t.Fatalf("expected RPC error response for airgap live call, got %s", string(raw))
			}
			var resp struct {
				Error *rpcError `json:"error"`
			}
			_ = json.Unmarshal([]byte(raw), &resp)
			if resp.Error == nil || !strings.Contains(strings.ToLower(resp.Error.Message), "airgap") {
				t.Fatalf("expected airgap error message, got %s", string(raw))
			}
		}
		env.assertNoCredentialReads(t)
	})

	t.Run("offline-snapshot-still-works-in-airgap", func(t *testing.T) {
		env := &countingEnv{values: map[string]string{"VULNFROG_AIRGAP_MODE": "true"}}
		rawSnap := compliantSnapshotJSON(fixedNow.Format(time.RFC3339))
		res, err := performScan(context.Background(), ScanRequest{Snapshot: []byte(rawSnap), AirgapMode: true}, env.get, time.Now)
		if err != nil {
			t.Fatalf("offline inline snapshot failed in airgap: %v", err)
		}
		if res.CollectorReport.Status != "complete" {
			t.Fatalf("expected complete offline report in airgap, got %s", res.CollectorReport.Status)
		}
		// Also via RPC scan/run with airgap_mode true and inline snapshot.
		srv := NewRPCServer(nil, nil)
		srv.Getenv = env.get
		line := `{"jsonrpc":"2.0","id":9,"method":"scan/run","params":{"airgap_mode":true,"snapshot":` + rawSnap + `}}`
		rpcRaw, ok := srv.HandleLine([]byte(line))
		if !ok || !strings.Contains(string(rpcRaw), `"status":"complete"`) {
			t.Fatalf("expected complete offline RPC result in airgap, got %s", string(rpcRaw))
		}
	})
}
