package api_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/detection"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type detectionTestEnv struct {
	*testEnv
	logStore logstore.LogStore
}

func newDetectionTestEnv(t *testing.T) *detectionTestEnv {
	t.Helper()
	ps, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = ps.Close() })
	return newDetectionTestEnvWithLogStore(t, ps)
}

func newDetectionTestEnvWithLogStore(t *testing.T, ls logstore.LogStore) *detectionTestEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		Alerts:             alerts.NewRouter(st, nil),
		BaseURL:            "http://hub.test",
		LogStore:           ls,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &detectionTestEnv{
		testEnv: &testEnv{
			t:           t,
			server:      ts,
			client:      &http.Client{Jar: jar},
			store:       st,
			auth:        a,
			serverStore: st,
			apiServer:   server,
		},
		logStore: ls,
	}
}

func (e *detectionTestEnv) postGzip(t *testing.T, path string, payload []byte, token string) (int, []byte) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(payload); err != nil {
		t.Fatalf("gzip payload: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, e.server.URL+path, &buf)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("compressed request: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read compressed response: %v", err)
	}
	return resp.StatusCode, raw
}

func appendDetectionLogs(t *testing.T, ls logstore.LogStore, workspaceID string, events ...models.SecurityLogEvent) {
	t.Helper()
	base := time.Now().UTC()
	for i := range events {
		if events[i].ID == "" {
			events[i].ID = id.New("log")
		}
		events[i].WorkspaceID = workspaceID
		if events[i].Timestamp.IsZero() {
			events[i].Timestamp = base.Add(-time.Duration(i+1) * time.Minute)
		}
	}
	if err := ls.Append(context.Background(), workspaceID, events); err != nil {
		t.Fatalf("append logs: %v", err)
	}
}

type validateRulesTestResponse struct {
	Valid       bool                   `json:"valid"`
	Format      string                 `json:"format"`
	RuleCount   int                    `json:"rule_count"`
	Rules       []detection.Rule       `json:"rules"`
	Diagnostics []detection.Diagnostic `json:"diagnostics"`
	Errors      []string               `json:"errors"`
}

type backtestRulesTestResponse struct {
	Report      detection.BacktestReport `json:"report"`
	Diagnostics []detection.Diagnostic   `json:"diagnostics"`
}

type ingestLogsTestResponse struct {
	Format      string   `json:"format"`
	Accepted    int      `json:"accepted"`
	Parsed      int      `json:"parsed"`
	ParseErrors int      `json:"parse_errors"`
	DryRun      bool     `json:"dry_run"`
	Warnings    []string `json:"warnings"`
}

const logsRootRuleYAML = `id: actor-root
title: Root Actor
severity: high
source: logs
condition:
  field: actor
  op: eq
  value: root
`

const runtimeKindRuleYAML = `id: runtime-exec
title: Runtime Exec
severity: high
source: runtime
condition:
  field: kind
  op: eq
  value: exec
`

const combinedRulesYAML = logsRootRuleYAML + `---
` + runtimeKindRuleYAML

func TestRulesValidateEndpoint(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()

	logsKey := env.createScopedKey(t, "logs", []string{models.PermLogsRead})
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})
	runtimeKey := env.createScopedKey(t, "runtime", []string{models.PermRuntimeRead})
	findingsKey := env.createScopedKey(t, "findings", []string{models.PermFindingsRead})

	resp, _ := env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/rules/validate", map[string]any{
		"content": logsRootRuleYAML,
	}, "")
	requireStatus(t, resp, http.StatusUnauthorized)

	resp = env.request(http.MethodPost, "/api/v1/rules/validate", map[string]any{
		"content": logsRootRuleYAML,
	}, findingsKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	for _, key := range []string{logsKey, policyKey, runtimeKey} {
		var out validateRulesTestResponse
		resp = env.request(http.MethodPost, "/api/v1/rules/validate", map[string]any{
			"content": logsRootRuleYAML,
		}, key, &out)
		requireStatus(t, resp, http.StatusOK)
		if !out.Valid || out.Format != "yaml" || out.RuleCount != 1 || len(out.Rules) != 1 || out.Rules[0].ID != "actor-root" {
			t.Fatalf("unexpected valid yaml response: %+v", out)
		}
		if out.Errors == nil || len(out.Errors) != 0 || out.Diagnostics == nil || len(out.Diagnostics) != 0 {
			t.Fatalf("expected empty diagnostic slices: %+v", out)
		}
	}

	invalidCompileYAML := `id: bad-op
title: Bad Op
severity: high
source: logs
condition:
  field: actor
  op: bogus
  value: root
`
	var invalidOut validateRulesTestResponse
	resp = env.request(http.MethodPost, "/api/v1/rules/validate", map[string]any{
		"format":  "yaml",
		"content": invalidCompileYAML,
	}, logsKey, &invalidOut)
	requireStatus(t, resp, http.StatusOK)
	if invalidOut.Valid || invalidOut.RuleCount != 1 || len(invalidOut.Errors) != 1 {
		t.Fatalf("unexpected invalid compile response: %+v", invalidOut)
	}

	unknownFieldYAML := logsRootRuleYAML + "unexpected_field: true\n"
	var unknownOut validateRulesTestResponse
	resp = env.request(http.MethodPost, "/api/v1/rules/validate", map[string]any{
		"format":  "yaml",
		"content": unknownFieldYAML,
	}, logsKey, &unknownOut)
	requireStatus(t, resp, http.StatusOK)
	if unknownOut.Valid || unknownOut.RuleCount != 0 || len(unknownOut.Rules) != 0 || len(unknownOut.Errors) != 1 {
		t.Fatalf("unexpected unknown field response: %+v", unknownOut)
	}

	aliasYAML := `id: &anchor actor-root
title: Root Actor
severity: high
source: logs
condition:
  field: *anchor
  op: eq
  value: root
`
	var aliasOut validateRulesTestResponse
	resp = env.request(http.MethodPost, "/api/v1/rules/validate", map[string]any{
		"format":  "yaml",
		"content": aliasYAML,
	}, logsKey, &aliasOut)
	requireStatus(t, resp, http.StatusOK)
	if aliasOut.Valid || len(aliasOut.Errors) != 1 {
		t.Fatalf("unexpected alias response: %+v", aliasOut)
	}

	sigmaCIDR := `title: Net CIDR
logsource:
  category: network_connection
detection:
  sel:
    DestinationIp|cidr: '10.0.0.0/8'
  condition: sel
`
	var sigmaOut validateRulesTestResponse
	resp = env.request(http.MethodPost, "/api/v1/rules/validate", map[string]any{
		"format":  "sigma",
		"content": sigmaCIDR,
	}, logsKey, &sigmaOut)
	requireStatus(t, resp, http.StatusOK)
	if sigmaOut.Valid || sigmaOut.Format != "sigma" || sigmaOut.RuleCount != 0 {
		t.Fatalf("unexpected sigma cidr response: %+v", sigmaOut)
	}
	sawCIDR := false
	for _, diagnostic := range sigmaOut.Diagnostics {
		if diagnostic.Code == "unsupported_modifier_cidr" && diagnostic.Severity == "warning" {
			sawCIDR = true
		}
	}
	if !sawCIDR {
		t.Fatalf("missing cidr warning diagnostic: %+v", sigmaOut.Diagnostics)
	}

	falcoCycle := `- macro: a
  condition: b
- macro: b
  condition: a
- rule: R
  desc: x
  condition: a
  output: x
  priority: High
`
	var falcoOut validateRulesTestResponse
	resp = env.request(http.MethodPost, "/api/v1/rules/validate", map[string]any{
		"format":  "falco",
		"content": falcoCycle,
	}, logsKey, &falcoOut)
	requireStatus(t, resp, http.StatusOK)
	if falcoOut.Valid || falcoOut.Format != "falco" || falcoOut.RuleCount != 0 {
		t.Fatalf("unexpected falco cycle response: %+v", falcoOut)
	}
	sawCycle := false
	for _, diagnostic := range falcoOut.Diagnostics {
		if diagnostic.Code == "macro_cycle" && diagnostic.Severity == "error" {
			sawCycle = true
		}
	}
	if !sawCycle {
		t.Fatalf("missing macro cycle diagnostic: %+v", falcoOut.Diagnostics)
	}

	for _, body := range []map[string]any{
		{"format": "yaml", "content": "   "},
		{"format": "bogus", "content": logsRootRuleYAML},
	} {
		resp = env.request(http.MethodPost, "/api/v1/rules/validate", body, logsKey, nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}

	oversized := map[string]any{"format": "yaml", "content": strings.Repeat("a", 2<<20)}
	rawOversized, err := json.Marshal(oversized)
	if err != nil {
		t.Fatalf("marshal oversized validate: %v", err)
	}
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/rules/validate", rawOversized, "", nil)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)
	status, _ := env.postGzip(t, "/api/v1/rules/validate", rawOversized, logsKey)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("gzip oversized validate status = %d, want 413", status)
	}
}

func TestBacktestRuntimeAuthorization(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	logsKey := env.createScopedKey(t, "logs-only", []string{models.PermLogsRead})
	bothKey := env.createScopedKey(t, "logs-runtime", []string{models.PermLogsRead, models.PermRuntimeRead})

	blocked := []map[string]any{
		{"format": "yaml", "content": logsRootRuleYAML, "source": "runtime"},
		{"format": "yaml", "content": logsRootRuleYAML, "source": " EBPF "},
		{"format": "yaml", "content": runtimeKindRuleYAML},
	}
	for _, body := range blocked {
		var errOut struct {
			Error string `json:"error"`
		}
		resp := env.request(http.MethodPost, "/api/v1/rules/backtest", body, logsKey, &errOut)
		requireStatus(t, resp, http.StatusForbidden)
		if !strings.Contains(errOut.Error, "runtime:read") {
			t.Fatalf("unexpected forbidden error: %q", errOut.Error)
		}
	}

	for _, body := range []map[string]any{
		{"format": "yaml", "content": logsRootRuleYAML, "source": "runtime"},
		{"format": "yaml", "content": logsRootRuleYAML, "source": " EBPF "},
		{"format": "yaml", "content": runtimeKindRuleYAML},
	} {
		resp := env.request(http.MethodPost, "/api/v1/rules/backtest", body, bothKey, nil)
		requireStatus(t, resp, http.StatusOK)
	}
}

func TestBacktestSourceFilteringAndWorkspaceIsolation(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	logsKey := env.createScopedKey(t, "logs-only", []string{models.PermLogsRead})
	bothKey := env.createScopedKey(t, "logs-runtime", []string{models.PermLogsRead, models.PermRuntimeRead})

	wsB := "ws_teamb"
	ctx := context.Background()
	if err := env.store.EnsureWorkspace(ctx, models.Workspace{ID: wsB, Name: "Team B", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create workspace B: %v", err)
	}
	appendDetectionLogs(t, env.logStore, models.DefaultWorkspaceID,
		models.SecurityLogEvent{Source: "auth", Actor: "root", HostID: "hst_auth", Hostname: "auth-host", Message: "auth root"},
		models.SecurityLogEvent{Source: "syslog", Actor: "root", HostID: "hst_syslog", Hostname: "syslog-host", Message: "syslog root"},
		models.SecurityLogEvent{Source: "ebpf", Category: "exec", Actor: "root", HostID: "hst_ebpf", Hostname: "ebpf-host", Message: "ebpf root"},
		models.SecurityLogEvent{Source: " EbPf ", Category: "exec", Actor: "root", HostID: "hst_ebpf_pad", Hostname: "ebpf-pad-host", Message: "ebpf padded root"},
		models.SecurityLogEvent{Source: "audit", Actor: "root", HostID: "hst_audit", Hostname: "audit-host", Message: "audit root"},
		models.SecurityLogEvent{Source: " AuDiT ", Actor: "root", HostID: "hst_audit_pad", Hostname: "audit-pad-host", Message: "audit padded root"},
	)
	appendDetectionLogs(t, env.logStore, wsB,
		models.SecurityLogEvent{Source: "auth", Actor: "root", HostID: "hst_wsb", Hostname: "wsb-host", Message: "wsb root"},
	)

	var logsOnly backtestRulesTestResponse
	resp := env.request(http.MethodPost, "/api/v1/rules/backtest", map[string]any{
		"format":  "yaml",
		"content": logsRootRuleYAML,
	}, logsKey, &logsOnly)
	requireStatus(t, resp, http.StatusOK)
	if logsOnly.Report.EventsScanned != 2 || logsOnly.Report.TotalMatches != 2 {
		t.Fatalf("logs-only backtest scanned=%d matches=%d, want 2/2", logsOnly.Report.EventsScanned, logsOnly.Report.TotalMatches)
	}
	if len(logsOnly.Report.PerRule) != 1 || logsOnly.Report.PerRule[0].HitCount != 2 {
		t.Fatalf("unexpected logs-only per rule: %+v", logsOnly.Report.PerRule)
	}
	for _, sample := range logsOnly.Report.PerRule[0].Samples {
		if sample.Source != "auth" && sample.Source != "syslog" {
			t.Fatalf("logs-only backtest leaked source %q", sample.Source)
		}
		if sample.HostID == "hst_wsb" {
			t.Fatalf("logs-only backtest leaked cross-workspace sample: %+v", sample)
		}
	}

	var both backtestRulesTestResponse
	resp = env.request(http.MethodPost, "/api/v1/rules/backtest", map[string]any{
		"format":  "yaml",
		"content": combinedRulesYAML,
	}, bothKey, &both)
	requireStatus(t, resp, http.StatusOK)
	if both.Report.EventsScanned != 4 || both.Report.TotalMatches != 4 || len(both.Report.PerRule) != 2 {
		t.Fatalf("runtime backtest scanned=%d matches=%d rules=%+v", both.Report.EventsScanned, both.Report.TotalMatches, both.Report.PerRule)
	}
	sawEBPFRuntime := false
	for _, ruleSummary := range both.Report.PerRule {
		if ruleSummary.HitCount != 2 {
			t.Fatalf("unexpected rule summary: %+v", ruleSummary)
		}
		for _, sample := range ruleSummary.Samples {
			if sample.Source == "audit" {
				t.Fatalf("runtime backtest leaked audit sample: %+v", sample)
			}
			if ruleSummary.RuleID == "runtime-exec" && sample.Source == "ebpf" {
				sawEBPFRuntime = true
			}
			if ruleSummary.RuleID == "actor-root" && sample.Source != "auth" && sample.Source != "syslog" {
				t.Fatalf("logs rule matched unexpected source %q", sample.Source)
			}
		}
	}
	if !sawEBPFRuntime {
		t.Fatalf("runtime backtest did not match ebpf rows: %+v", both.Report.PerRule)
	}

	_, wsBKey, err := env.auth.CreateAPIKey(ctx, wsB, "wsb-logs", []string{models.PermLogsRead}, nil)
	if err != nil {
		t.Fatalf("create workspace B key: %v", err)
	}
	var wsBReport backtestRulesTestResponse
	resp = env.request(http.MethodPost, "/api/v1/rules/backtest", map[string]any{
		"format":  "yaml",
		"content": logsRootRuleYAML,
	}, wsBKey, &wsBReport)
	requireStatus(t, resp, http.StatusOK)
	if wsBReport.Report.EventsScanned != 1 || wsBReport.Report.TotalMatches != 1 || len(wsBReport.Report.PerRule) != 1 {
		t.Fatalf("workspace B backtest = %+v", wsBReport.Report)
	}
	if len(wsBReport.Report.PerRule[0].Samples) != 1 || wsBReport.Report.PerRule[0].Samples[0].HostID != "hst_wsb" {
		t.Fatalf("workspace B sample = %+v", wsBReport.Report.PerRule[0].Samples)
	}
}

func TestBacktestSinceLimitsAndCaps(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	logsKey := env.createScopedKey(t, "logs-only", []string{models.PermLogsRead})
	now := time.Now().UTC()

	baseBody := func() map[string]any {
		return map[string]any{"format": "yaml", "content": logsRootRuleYAML}
	}

	badSince := []struct {
		since   string
		wantMsg string
	}{
		{since: "31d", wantMsg: "invalid since: max window is 30d"},
		{since: "721h", wantMsg: "invalid since: max window is 30d"},
		{since: "999999999999999999999999d", wantMsg: "invalid since: max window is 30d"},
		{since: now.Add(-31 * 24 * time.Hour).Format(time.RFC3339), wantMsg: "invalid since: max window is 30d"},
		{since: "0d"},
		{since: "-1d"},
		{since: "0s"},
		{since: "bad-duration"},
		{since: now.Add(2 * time.Hour).Format(time.RFC3339)},
	}
	for _, tc := range badSince {
		body := baseBody()
		body["since"] = tc.since
		var errOut struct {
			Error string `json:"error"`
		}
		resp := env.request(http.MethodPost, "/api/v1/rules/backtest", body, logsKey, &errOut)
		requireStatus(t, resp, http.StatusBadRequest)
		if tc.wantMsg != "" && errOut.Error != tc.wantMsg {
			t.Fatalf("since %q error = %q, want %q", tc.since, errOut.Error, tc.wantMsg)
		}
	}

	for _, since := range []string{"", "1d", "24h", "30d", now.Add(-time.Hour).Format(time.RFC3339)} {
		body := baseBody()
		if since != "" {
			body["since"] = since
		}
		resp := env.request(http.MethodPost, "/api/v1/rules/backtest", body, logsKey, nil)
		requireStatus(t, resp, http.StatusOK)
	}

	for _, body := range []map[string]any{
		{"format": "yaml", "content": logsRootRuleYAML, "max_events": -1},
		{"format": "yaml", "content": logsRootRuleYAML, "max_samples": -1},
		{"format": "yaml", "content": logsRootRuleYAML, "source": "audit"},
		{"format": "bogus", "content": logsRootRuleYAML},
		{"format": "yaml", "content": "   "},
		{"format": "yaml", "content": "rules: []\n"},
		{"format": "yaml", "content": "id: bad\n"},
	} {
		resp := env.request(http.MethodPost, "/api/v1/rules/backtest", body, logsKey, nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}
	for _, body := range []map[string]any{
		{"format": "yaml", "content": logsRootRuleYAML, "max_events": 999999},
		{"format": "yaml", "content": logsRootRuleYAML, "max_samples": 999},
	} {
		resp := env.request(http.MethodPost, "/api/v1/rules/backtest", body, logsKey, nil)
		requireStatus(t, resp, http.StatusOK)
	}

	oversized := map[string]any{"format": "yaml", "content": strings.Repeat("a", 2<<20)}
	rawOversized, err := json.Marshal(oversized)
	if err != nil {
		t.Fatalf("marshal oversized backtest: %v", err)
	}
	resp, _ := env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/rules/backtest", rawOversized, "", nil)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)

	noLogsEnv := newDetectionTestEnvWithLogStore(t, nil)
	noLogsEnv.setupAdmin()
	resp = noLogsEnv.request(http.MethodPost, "/api/v1/rules/backtest", map[string]any{
		"format":  "yaml",
		"content": logsRootRuleYAML,
	}, "", nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)
}

type blockingLogStore struct {
	logstore.LogStore
	started chan struct{}
	release chan struct{}
}

func (b *blockingLogStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
	case <-ctx.Done():
		return models.LogQueryResult{}, ctx.Err()
	}
	return b.LogStore.Query(ctx, workspaceID, q)
}

func TestBacktestConcurrencyLimit(t *testing.T) {
	t.Parallel()
	base, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	t.Cleanup(func() { _ = base.Close() })
	wrapper := &blockingLogStore{
		LogStore: base,
		started:  make(chan struct{}, 8),
		release:  make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(wrapper.release) }) }
	t.Cleanup(release)

	env := newDetectionTestEnvWithLogStore(t, wrapper)
	env.setupAdmin()
	logsKey := env.createScopedKey(t, "logs-only", []string{models.PermLogsRead})
	body := map[string]any{"format": "yaml", "content": logsRootRuleYAML}
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal backtest body: %v", err)
	}

	type result struct {
		status int
		err    error
	}
	results := make(chan result, 4)
	for range 4 {
		go func() {
			req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/rules/backtest", bytes.NewReader(payload))
			if err != nil {
				results <- result{err: err}
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+logsKey)
			resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
			if err != nil {
				results <- result{err: err}
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			results <- result{status: resp.StatusCode}
		}()
	}
	for i := range 4 {
		select {
		case <-wrapper.started:
		case <-time.After(5 * time.Second):
			release()
			t.Fatalf("timed out waiting for concurrent backtest %d", i+1)
		}
	}
	resp := env.request(http.MethodPost, "/api/v1/rules/backtest", body, logsKey, nil)
	requireStatus(t, resp, http.StatusTooManyRequests)
	release()
	for range 4 {
		res := <-results
		if res.err != nil {
			t.Fatalf("concurrent backtest request failed: %v", res.err)
		}
		if res.status != http.StatusOK {
			t.Fatalf("concurrent backtest status = %d, want 200", res.status)
		}
	}
}

func TestIngestLogsAuthorizationAndFormats(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()

	viewerClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "viewer-ingest@example.com", models.SystemRoleViewer)
	memberClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "member-ingest@example.com", models.SystemRoleMember)
	readKey := env.createScopedKey(t, "read-only", []string{auth.ScopeRead})
	logsKey := env.createScopedKey(t, "logs-read", []string{models.PermLogsRead})
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})
	forbiddenBody := map[string]any{"format": "canonical", "events": []models.SecurityLogEvent{{Source: "app", Message: "x"}}}

	resp, _ := env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/ingest/logs", forbiddenBody, "")
	requireStatus(t, resp, http.StatusUnauthorized)
	for _, client := range []*http.Client{viewerClient, memberClient} {
		resp, _ = env.rawRequestWithClient(client, http.MethodPost, "/api/v1/ingest/logs", forbiddenBody, "")
		requireStatus(t, resp, http.StatusForbidden)
	}
	for _, key := range []string{readKey, logsKey} {
		resp = env.request(http.MethodPost, "/api/v1/ingest/logs", forbiddenBody, key, nil)
		requireStatus(t, resp, http.StatusForbidden)
	}

	cases := []struct {
		name           string
		format         string
		payload        string
		events         []models.SecurityLogEvent
		expectedFormat string
	}{
		{
			name:           "syslog",
			format:         "syslog",
			payload:        "<34>1 2024-03-04T05:06:07Z host1 app1 1234 ID47 - hello world\n",
			expectedFormat: "syslog",
		},
		{
			name:           "cef",
			format:         "cef",
			payload:        "CEF:0|V|P|1.0|100|Alert|8|src=10.0.0.1 shost=web01 suser=alice sproc=sshd msg=hello world\n",
			expectedFormat: "cef",
		},
		{
			name:           "leef",
			format:         "leef",
			payload:        "LEEF:1.0|Vendor|Prod|1.0|E1|src=1.1.1.1\tmsg=hello\n",
			expectedFormat: "leef",
		},
		{
			name:           "json",
			format:         "json",
			payload:        `{"severity":"high","source":"app","host":"web-1","actor":"alice","message":"hello"}`,
			expectedFormat: "json",
		},
		{
			name:           "otlp",
			format:         "otlp",
			payload:        `{"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"otlp-host"}}]},"scopeLogs":[{"scope":{"name":"lib"},"logRecords":[{"timeUnixNano":"1700000000000000000","severityNumber":17,"severityText":"ERROR","body":{"stringValue":"otlp body"}}]}]}]}`,
			expectedFormat: "otlp",
		},
		{
			name:   "canonical",
			format: "canonical",
			events: []models.SecurityLogEvent{{
				Source:   "app",
				Category: "test",
				Severity: models.SeverityHigh,
				Actor:    "alice",
				Message:  "canonical hello",
				Fields:   map[string]string{"k": "v"},
			}},
			expectedFormat: "canonical",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := map[string]any{
				"format":  tc.format,
				"payload": tc.payload,
				"events":  tc.events,
			}
			var out ingestLogsTestResponse
			resp := env.request(http.MethodPost, "/api/v1/ingest/logs", body, policyKey, &out)
			requireStatus(t, resp, http.StatusOK)
			if out.Format != tc.expectedFormat || out.Accepted != 1 || out.Parsed != 1 || out.ParseErrors != 0 || out.DryRun {
				t.Fatalf("unexpected ingest response: %+v", out)
			}
			if out.Warnings == nil || len(out.Warnings) != 0 {
				t.Fatalf("expected empty warnings slice: %+v", out)
			}
		})
	}

	res, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Limit: 100})
	if err != nil {
		t.Fatalf("query ingested logs: %v", err)
	}
	ingested := 0
	for _, event := range res.Events {
		if event.Source == "audit" {
			continue
		}
		ingested++
		if event.WorkspaceID != models.DefaultWorkspaceID || event.ID == "" {
			t.Fatalf("ingested event not stamped: %+v", event)
		}
	}
	if ingested != len(cases) {
		t.Fatalf("persisted non-audit events = %d, want %d", ingested, len(cases))
	}
}

func TestIngestLogsReservedSourcesAndHostAttribution(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})
	ctx := context.Background()

	for _, source := range []string{"audit", "  AUDIT  ", "ebpf", " Eb\x00Pf ", "runtime", " Runtime\x00 "} {
		var errOut struct {
			Error string `json:"error"`
		}
		resp := env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
			"format":  "canonical",
			"source":  source,
			"dry_run": true,
			"events":  []models.SecurityLogEvent{{Source: "app", Message: "x"}},
		}, policyKey, &errOut)
		requireStatus(t, resp, http.StatusBadRequest)
		if errOut.Error != "reserved log source" {
			t.Fatalf("source %q error = %q", source, errOut.Error)
		}
	}
	for _, source := range []string{"audit", " EBPF ", "eb\x00pf", "runtime"} {
		var errOut struct {
			Error string `json:"error"`
		}
		resp := env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
			"format":  "canonical",
			"dry_run": true,
			"events":  []models.SecurityLogEvent{{Source: source, Message: "x"}},
		}, policyKey, &errOut)
		requireStatus(t, resp, http.StatusBadRequest)
		if errOut.Error != "reserved log source" {
			t.Fatalf("event source %q error = %q", source, errOut.Error)
		}
	}
	for _, source := range []string{"audit", "ebpf", "runtime"} {
		resp := env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
			"format":  "json",
			"payload": fmt.Sprintf(`{"source":%q,"message":"x"}`, source),
		}, policyKey, nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}

	now := time.Now().UTC()
	if err := env.store.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("create other workspace: %v", err)
	}
	if err := env.store.UpsertHost(ctx, models.Host{
		ID:          "hst_other",
		WorkspaceID: "ws_other",
		Hostname:    "other-host",
		Status:      models.HostStatusOnline,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create other host: %v", err)
	}
	for _, hostID := range []string{"hst_other", "hst_missing"} {
		var errOut struct {
			Error string `json:"error"`
		}
		resp := env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
			"format":  "canonical",
			"host_id": hostID,
			"events":  []models.SecurityLogEvent{{Source: "app", Message: "host check"}},
		}, policyKey, &errOut)
		requireStatus(t, resp, http.StatusNotFound)
		if errOut.Error != "host not found" {
			t.Fatalf("host %q error = %q", hostID, errOut.Error)
		}
	}

	var out ingestLogsTestResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format": "canonical",
		"events": []models.SecurityLogEvent{{
			HostID:   "external-99",
			Hostname: "ext-host",
			Source:   "app",
			Message:  "canonical external",
		}},
	}, policyKey, &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 1 {
		t.Fatalf("unexpected canonical ingest response: %+v", out)
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format":  "json",
		"payload": `{"host_id":"ext-json","host":"json-host","source":"app","message":"json external"}`,
	}, policyKey, &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 1 {
		t.Fatalf("unexpected json ingest response: %+v", out)
	}

	hostID, _ := env.enrollHost()
	resp = env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format":  "canonical",
		"host_id": hostID,
		"events": []models.SecurityLogEvent{
			{HostID: "spoofed", Source: "app", Message: "attributed external"},
			{Hostname: "custom-host", Source: "app", Message: "attributed custom hostname"},
		},
	}, policyKey, &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 2 {
		t.Fatalf("unexpected attributed ingest response: %+v", out)
	}

	res, err := env.logStore.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Limit: 100})
	if err != nil {
		t.Fatalf("query stored logs: %v", err)
	}
	byMessage := map[string]models.SecurityLogEvent{}
	for _, event := range res.Events {
		byMessage[event.Message] = event
	}
	canonicalExt, ok := byMessage["canonical external"]
	if !ok {
		t.Fatalf("canonical external event missing: %+v", res.Events)
	}
	if canonicalExt.HostID != "" || canonicalExt.Fields["external_host_id"] != "external-99" || canonicalExt.Hostname != "ext-host" {
		t.Fatalf("canonical external attribution = %+v", canonicalExt)
	}
	jsonExt, ok := byMessage["json external"]
	if !ok {
		t.Fatalf("json external event missing: %+v", res.Events)
	}
	if jsonExt.HostID != "" || jsonExt.Fields["external_host_id"] != "ext-json" || jsonExt.Hostname != "json-host" {
		t.Fatalf("json external attribution = %+v", jsonExt)
	}
	attributed, ok := byMessage["attributed external"]
	if !ok {
		t.Fatalf("attributed event missing: %+v", res.Events)
	}
	if attributed.HostID != hostID || attributed.Hostname != "prod-1" || attributed.Fields["external_host_id"] != "spoofed" {
		t.Fatalf("attributed event = %+v", attributed)
	}
	customHostname, ok := byMessage["attributed custom hostname"]
	if !ok {
		t.Fatalf("attributed custom hostname event missing: %+v", res.Events)
	}
	if customHostname.HostID != hostID || customHostname.Hostname != "custom-host" {
		t.Fatalf("custom hostname event = %+v", customHostname)
	}
}

func TestIngestLogsClampingBatchesDryRunAndLimits(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})
	ctx := context.Background()

	before, err := env.logStore.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Limit: 100})
	if err != nil {
		t.Fatalf("query before dry run: %v", err)
	}
	var out ingestLogsTestResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format":  "canonical",
		"dry_run": true,
		"events":  []models.SecurityLogEvent{{Source: "app", Message: "dry run"}},
	}, policyKey, &out)
	requireStatus(t, resp, http.StatusOK)
	if !out.DryRun || out.Accepted != 1 {
		t.Fatalf("unexpected dry run response: %+v", out)
	}
	res, err := env.logStore.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Limit: 100})
	if err != nil {
		t.Fatalf("query after dry run: %v", err)
	}
	if res.Total != before.Total {
		t.Fatalf("dry run persisted events: before=%d after=%d", before.Total, res.Total)
	}
	for _, event := range res.Events {
		if event.Message == "dry run" {
			t.Fatalf("dry run event was persisted: %+v", event)
		}
	}

	tooMany := make([]models.SecurityLogEvent, 501)
	for i := range tooMany {
		tooMany[i] = models.SecurityLogEvent{Source: "app", Message: "batch"}
	}
	var errOut struct {
		Error string `json:"error"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format": "canonical",
		"events": tooMany,
	}, policyKey, &errOut)
	requireStatus(t, resp, http.StatusBadRequest)
	if errOut.Error != "too many events in batch (max 500)" {
		t.Fatalf("batch error = %q", errOut.Error)
	}
	var lines strings.Builder
	for range 501 {
		lines.WriteString(`{"source":"app","message":"batch"}` + "\n")
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format":  "json",
		"payload": lines.String(),
	}, policyKey, &errOut)
	requireStatus(t, resp, http.StatusBadRequest)
	if errOut.Error != "too many events in batch (max 500)" {
		t.Fatalf("raw batch error = %q", errOut.Error)
	}

	old := time.Now().UTC().Add(-45 * 24 * time.Hour).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	future := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	recent := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Second)
	fullFields := map[string]string{}
	for i := range 64 {
		fullFields[fmt.Sprintf("k%02d", i)] = "value"
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format": "canonical",
		"events": []models.SecurityLogEvent{
			{Timestamp: old, Source: "app", Message: "clamped old"},
			{Timestamp: future, Source: "app", Message: "clamped future"},
			{Timestamp: recent, Source: "app", Message: "recent"},
			{Timestamp: old, HostID: "external-full", Source: "app", Message: "full fields", Fields: fullFields},
		},
	}, policyKey, &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 4 {
		t.Fatalf("accepted = %d, want 4", out.Accepted)
	}

	res, err = env.logStore.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Limit: 200})
	if err != nil {
		t.Fatalf("query clamped logs: %v", err)
	}
	byMessage := map[string]models.SecurityLogEvent{}
	for _, event := range res.Events {
		byMessage[event.Message] = event
	}
	now := time.Now().UTC()
	oldStored := byMessage["clamped old"]
	if oldStored.Fields["original_timestamp"] != old.Format(time.RFC3339Nano) {
		t.Fatalf("old original_timestamp = %q, want %q", oldStored.Fields["original_timestamp"], old.Format(time.RFC3339Nano))
	}
	if !strings.Contains(oldStored.Fields["original_timestamp"], ".123456789") {
		t.Fatalf("old original_timestamp lost fractional seconds: %q", oldStored.Fields["original_timestamp"])
	}
	minBound := now.Add(-30 * 24 * time.Hour)
	if oldStored.Timestamp.Before(minBound.Add(-2*time.Minute)) || oldStored.Timestamp.After(minBound.Add(2*time.Minute)) {
		t.Fatalf("old timestamp not clamped to 30d: %v", oldStored.Timestamp)
	}
	futureStored := byMessage["clamped future"]
	if futureStored.Fields["original_timestamp"] != future.Format(time.RFC3339Nano) {
		t.Fatalf("future original_timestamp = %q, want %q", futureStored.Fields["original_timestamp"], future.Format(time.RFC3339Nano))
	}
	maxBound := now.Add(5 * time.Minute)
	if futureStored.Timestamp.Before(maxBound.Add(-2*time.Minute)) || futureStored.Timestamp.After(maxBound.Add(2*time.Minute)) {
		t.Fatalf("future timestamp not clamped to +5m: %v", futureStored.Timestamp)
	}
	recentStored := byMessage["recent"]
	if _, ok := recentStored.Fields["original_timestamp"]; ok {
		t.Fatalf("in-range timestamp unexpectedly recorded original_timestamp: %+v", recentStored.Fields)
	}
	fullStored := byMessage["full fields"]
	if len(fullStored.Fields) > 64 {
		t.Fatalf("fields exceeded cap: %d", len(fullStored.Fields))
	}
	if fullStored.Fields["external_host_id"] != "external-full" {
		t.Fatalf("external_host_id dropped at field cap: %+v", fullStored.Fields)
	}
	if fullStored.Fields["original_timestamp"] != old.Format(time.RFC3339Nano) {
		t.Fatalf("original_timestamp = %q, want %q", fullStored.Fields["original_timestamp"], old.Format(time.RFC3339Nano))
	}
	if _, ok := fullStored.Fields["k62"]; ok {
		t.Fatalf("expected lexicographically largest user field to be evicted: %+v", fullStored.Fields)
	}
	if _, ok := fullStored.Fields["k63"]; ok {
		t.Fatalf("expected lexicographically largest user field to be evicted: %+v", fullStored.Fields)
	}
	if fullStored.Fields["k00"] != "value" {
		t.Fatalf("expected smaller user fields preserved: %+v", fullStored.Fields)
	}

	for _, body := range []map[string]any{
		{"format": "datadog-s3", "payload": "{}"},
		{"format": "unknown", "payload": "{}"},
		{"format": "canonical", "payload": `[{"message":"x"}]`},
	} {
		resp = env.request(http.MethodPost, "/api/v1/ingest/logs", body, policyKey, nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}

	oversized := map[string]any{
		"format": "canonical",
		"events": []models.SecurityLogEvent{{Source: "app", Message: strings.Repeat("x", 2<<20)}},
	}
	rawOversized, err := json.Marshal(oversized)
	if err != nil {
		t.Fatalf("marshal oversized ingest: %v", err)
	}
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/ingest/logs", rawOversized, "", nil)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)

	bomb := map[string]any{
		"format": "canonical",
		"events": []models.SecurityLogEvent{{Source: "app", Message: strings.Repeat("x", 5<<20)}},
	}
	rawBomb, err := json.Marshal(bomb)
	if err != nil {
		t.Fatalf("marshal gzip bomb ingest: %v", err)
	}
	status, _ := env.postGzip(t, "/api/v1/ingest/logs", rawBomb, policyKey)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("gzip bomb ingest status = %d, want 413", status)
	}

	noLogsEnv := newDetectionTestEnvWithLogStore(t, nil)
	noLogsEnv.setupAdmin()
	noLogsKey := noLogsEnv.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})
	resp = noLogsEnv.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format":  "canonical",
		"dry_run": true,
		"events":  []models.SecurityLogEvent{{Source: "app", Message: "dry run no store"}},
	}, noLogsKey, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = noLogsEnv.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format": "canonical",
		"events": []models.SecurityLogEvent{{Source: "app", Message: "persist no store"}},
	}, noLogsKey, nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)
}

func TestIngestLogsCanonicalStreamingLimit(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})

	eventJSON := `{"source":"app","message":"batch"}`
	var batch strings.Builder
	batch.WriteString(`{"format":"canonical","dry_run":true,"events":[`)
	for i := 0; i < 500; i++ {
		if i > 0 {
			batch.WriteByte(',')
		}
		batch.WriteString(eventJSON)
	}
	prefix := batch.String()

	resp, raw := env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/ingest/logs", []byte(prefix+`]}`), policyKey, nil)
	requireStatus(t, resp, http.StatusOK)
	var okOut ingestLogsTestResponse
	if err := json.Unmarshal(raw, &okOut); err != nil || okOut.Accepted != 500 {
		t.Fatalf("500-event canonical batch accepted=%d err=%v raw=%s", okOut.Accepted, err, raw)
	}

	var errOut struct {
		Error string `json:"error"`
	}
	resp, raw = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/ingest/logs", []byte(prefix+`,123]}`), policyKey, nil)
	requireStatus(t, resp, http.StatusBadRequest)
	if err := json.Unmarshal(raw, &errOut); err != nil {
		t.Fatalf("decode streaming limit error: %v raw=%s", err, raw)
	}
	if errOut.Error != "too many events in batch (max 500)" {
		t.Fatalf("streaming limit error = %q raw=%s", errOut.Error, raw)
	}

	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/ingest/logs", []byte(`{"format":"canonical","dry_run":true,"events":{}}`), policyKey, nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestIngestLogsCanonicalRejectsNonObjectElements(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})

	for _, elem := range []string{"null", "[1]", `"text"`, "123", "true"} {
		body := fmt.Sprintf(`{"format":"canonical","dry_run":true,"events":[%s]}`, elem)
		resp, raw := env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/ingest/logs", []byte(body), policyKey, nil)
		requireStatus(t, resp, http.StatusBadRequest)
		var errOut struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &errOut); err != nil {
			t.Fatalf("decode error for %s: %v raw=%s", elem, err, raw)
		}
		if errOut.Error != "invalid event in batch: must be JSON object" {
			t.Fatalf("element %s error = %q raw=%s", elem, errOut.Error, raw)
		}
	}
}

func TestIngestLogsCanonicalDefaultSourceBoundedAllocation(t *testing.T) {
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})

	const eventCount = 500
	events := make([]models.SecurityLogEvent, eventCount)
	for i := range events {
		events[i] = models.SecurityLogEvent{Message: fmt.Sprintf("big-source-%d", i)}
	}
	body, err := json.Marshal(map[string]any{
		"format": "canonical",
		"source": strings.Repeat("A", 64<<10),
		"events": events,
	})
	if err != nil {
		t.Fatalf("marshal big source request: %v", err)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	resp, raw := env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/ingest/logs", body, policyKey, nil)
	runtime.ReadMemStats(&after)
	requireStatus(t, resp, http.StatusOK)
	var out ingestLogsTestResponse
	if err := json.Unmarshal(raw, &out); err != nil || out.Accepted != eventCount {
		t.Fatalf("big source accepted=%d err=%v raw=%s", out.Accepted, err, raw)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 16<<20 {
		t.Fatalf("64 KiB default source allocated %d bytes for %d events", delta, eventCount)
	}

	res, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Limit: 1000})
	if err != nil {
		t.Fatalf("query big source logs: %v", err)
	}
	wantSource := strings.Repeat("a", 64)
	seen := 0
	for _, event := range res.Events {
		if !strings.HasPrefix(event.Message, "big-source-") {
			continue
		}
		seen++
		if event.Source != wantSource || len(event.Source) > 64 {
			t.Fatalf("stored source len=%d prefix=%q", len(event.Source), event.Source[:min(len(event.Source), 16)])
		}
	}
	if seen != eventCount {
		t.Fatalf("stored big source events = %d, want %d", seen, eventCount)
	}
}

func TestIngestLogsCanonicalProvenanceSurvivesFieldOverflow(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})

	fields := map[string]string{}
	for i := 0; i < 65; i++ {
		fields[fmt.Sprintf("a%02d", i)] = "value"
	}
	old := time.Now().UTC().Add(-45 * 24 * time.Hour).Truncate(time.Second)
	body := map[string]any{
		"format": "canonical",
		"events": []models.SecurityLogEvent{{
			Timestamp: old,
			HostID:    "external-big",
			Source:    "app",
			Message:   "provenance overflow",
			Fields:    fields,
		}},
	}
	var out ingestLogsTestResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/logs", body, policyKey, &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 1 {
		t.Fatalf("unexpected accepted=%d", out.Accepted)
	}

	res, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Limit: 100})
	if err != nil {
		t.Fatalf("query provenance logs: %v", err)
	}
	var stored models.SecurityLogEvent
	found := false
	for _, event := range res.Events {
		if event.Message == "provenance overflow" {
			stored = event
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("provenance overflow event not stored")
	}
	if len(stored.Fields) > 64 {
		t.Fatalf("fields exceeded cap: %d", len(stored.Fields))
	}
	if stored.Fields["external_host_id"] != "external-big" {
		t.Fatalf("external_host_id lost: %v", stored.Fields)
	}
	if stored.Fields["original_timestamp"] != old.Format(time.RFC3339Nano) {
		t.Fatalf("original_timestamp = %q, want %q", stored.Fields["original_timestamp"], old.Format(time.RFC3339Nano))
	}
	if stored.Fields["a00"] != "value" {
		t.Fatalf("smallest field lost: %v", stored.Fields)
	}
	if _, ok := stored.Fields["a64"]; ok {
		t.Fatalf("largest field not evicted: %v", stored.Fields)
	}
}

func TestRuntimeNetBindIngestAndFinding(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	event := models.RuntimeEvent{
		Timestamp: time.Now().UTC(),
		Kind:      models.RuntimeKindNetBind,
		Severity:  models.SeverityInfo,
		PID:       5000,
		PPID:      1,
		UID:       0,
		Comm:      "bash",
		DestIP:    "0.0.0.0",
		DestPort:  4444,
	}
	var ingest struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{event},
	}, agentToken, &ingest)
	requireStatus(t, resp, http.StatusOK)
	if ingest.Accepted != 1 || ingest.FindingsCreated != 1 {
		t.Fatalf("unexpected net_bind ingest response: %+v", ingest)
	}

	var logs models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/logs?source=ebpf", nil, "", &logs)
	requireStatus(t, resp, http.StatusOK)
	if len(logs.Events) != 1 {
		t.Fatalf("stored runtime events = %d, want 1", len(logs.Events))
	}
	stored := logs.Events[0]
	if stored.Category != models.RuntimeKindNetBind || stored.HostID != hostID {
		t.Fatalf("stored net_bind event = %+v", stored)
	}
	if stored.Fields["dest_ip"] != "0.0.0.0" || stored.Fields["dest_port"] != "4444" {
		t.Fatalf("stored net_bind fields = %+v", stored.Fields)
	}

	var runtimeEvents models.RuntimeEventsResponse
	resp = env.request(http.MethodGet, "/api/v1/runtime/events", nil, "", &runtimeEvents)
	requireStatus(t, resp, http.StatusOK)
	if len(runtimeEvents.Events) != 1 || runtimeEvents.Events[0].Kind != models.RuntimeKindNetBind {
		t.Fatalf("runtime event kind = %+v", runtimeEvents.Events)
	}

	var findings struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &findings)
	requireStatus(t, resp, http.StatusOK)
	if len(findings.Findings) != 1 {
		t.Fatalf("expected one finding, got %+v", findings.Findings)
	}
	finding := findings.Findings[0]
	if finding.RuleID != ebpf.RuleUnexpectedBind || finding.HostID != hostID {
		t.Fatalf("unexpected net_bind finding: %+v", finding)
	}
	if !strings.Contains(finding.Description, "attempted to bind 0.0.0.0:4444") || strings.Contains(finding.Description, "connected to") {
		t.Fatalf("net_bind finding description = %q", finding.Description)
	}
	if finding.Evidence["kind"] != models.RuntimeKindNetBind || finding.Port != 4444 {
		t.Fatalf("net_bind finding evidence/port = %+v port=%d", finding.Evidence, finding.Port)
	}
}

func TestIngestCanonicalLargeFieldsLinearTrimAndSharedHostnameBounded(t *testing.T) {
	env := newDetectionTestEnv(t)
	env.setupAdmin()

	fields := make(map[string]string, 4000)
	for i := 0; i < 4000; i++ {
		fields[fmt.Sprintf("f_%04d", i)] = "v"
	}
	start := time.Now()
	var out struct {
		Accepted int `json:"accepted"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format": "canonical",
		"events": []models.SecurityLogEvent{{
			HostID:  "ext-host-4000",
			Source:  "app",
			Message: "big fields",
			Fields:  fields,
		}},
	}, "", &out)
	requireStatus(t, resp, http.StatusOK)
	elapsed := time.Since(start)
	if out.Accepted != 1 {
		t.Fatalf("accepted = %d, want 1", out.Accepted)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("canonical ingest with 4000 fields took %v", elapsed)
	}

	var logs models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/logs?source=app", nil, "", &logs)
	requireStatus(t, resp, http.StatusOK)
	if len(logs.Events) != 1 {
		t.Fatalf("stored events = %d, want 1", len(logs.Events))
	}
	if len(logs.Events[0].Fields) != 64 || logs.Events[0].Fields["external_host_id"] != "ext-host-4000" {
		t.Fatalf("stored fields len=%d external_host_id=%q", len(logs.Events[0].Fields), logs.Events[0].Fields["external_host_id"])
	}

	batch := make([]models.SecurityLogEvent, 500)
	for i := range batch {
		batch[i] = models.SecurityLogEvent{Source: "hostcap", Message: "m"}
	}
	var hostOut struct {
		Accepted int `json:"accepted"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format":   "canonical",
		"hostname": strings.Repeat("a", 64*1024) + "\x00tail",
		"events":   batch,
		"dry_run":  true,
	}, "", &hostOut)
	requireStatus(t, resp, http.StatusOK)
	if hostOut.Accepted != 500 {
		t.Fatalf("accepted = %d, want 500", hostOut.Accepted)
	}
}

func TestRulesHealthEndpointAuthorization(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	logsKey := env.createScopedKey(t, "logs-only", []string{models.PermLogsRead})
	bothKey := env.createScopedKey(t, "logs-runtime", []string{models.PermLogsRead, models.PermRuntimeRead})

	resp := env.request(http.MethodPost, "/api/v1/rules/health", map[string]any{
		"format": "yaml", "content": logsRootRuleYAML,
	}, logsKey, nil)
	requireStatus(t, resp, http.StatusOK)

	for _, body := range []map[string]any{
		{"format": "yaml", "content": runtimeKindRuleYAML},
		{"format": "yaml", "content": logsRootRuleYAML, "source": "runtime"},
		{"format": "yaml", "content": logsRootRuleYAML, "source": " EBPF "},
	} {
		var errOut struct {
			Error string `json:"error"`
		}
		resp = env.request(http.MethodPost, "/api/v1/rules/health", body, logsKey, &errOut)
		requireStatus(t, resp, http.StatusForbidden)
		if !strings.Contains(errOut.Error, "runtime:read") {
			t.Fatalf("unexpected forbidden error: %q", errOut.Error)
		}
		resp = env.request(http.MethodPost, "/api/v1/rules/health", body, bothKey, nil)
		requireStatus(t, resp, http.StatusOK)
	}
}

const healthRulesYAML = `id: runtime-exec
title: Runtime Exec
severity: high
source: runtime
condition:
  field: kind
  op: eq
  value: exec
---
id: stale-rule
title: Stale Rule
severity: low
source: logs
condition:
  field: actor
  op: eq
  value: nobody
`

func detectionHealthNear(t *testing.T, name string, got, want float64) {
	t.Helper()
	if got < want-1e-9 || got > want+1e-9 {
		t.Fatalf("%s = %v, want %v", name, got, want)
	}
}

func TestRulesHealthEndpointSuppressionRatiosStaleAndSignals(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	bothKey := env.createScopedKey(t, "logs-runtime", []string{models.PermLogsRead, models.PermRuntimeRead})
	ctx := context.Background()
	now := time.Now().UTC()
	hostID := "hst_health"
	host := models.Host{
		ID: hostID, WorkspaceID: models.DefaultWorkspaceID, Hostname: "health-host",
		OS: "linux", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := env.store.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.RuntimeAllowlist = []string{"bash"}
	if err := env.store.UpsertPolicy(ctx, policy); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}
	evidence := map[string]any{
		"package_name": "openssl", "package_version": "3.0.1",
		"ecosystem": "deb", "product_id": "pkg:deb/openssl@3.0.1",
	}
	prepared := []models.Finding{
		{
			ID: "fnd_h1", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Hostname: host.Hostname,
			Fingerprint: "fp1", RuleID: "rule-cve", Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "h1", CVEIDs: []string{"CVE-2026-0001"},
			Evidence: evidence, FirstSeenAt: now.Add(-time.Hour), LastSeenAt: now,
		},
		{
			ID: "fnd_h2", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Hostname: host.Hostname,
			Fingerprint: "fp2", RuleID: "rule-cve", Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "h2", CVEIDs: []string{"CVE-2026-0001"},
			Evidence: evidence, FirstSeenAt: now.Add(-time.Hour), LastSeenAt: now,
		},
		{
			ID: "fnd_h3", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Hostname: host.Hostname,
			Fingerprint: "fp3", RuleID: "rule-logs", Category: models.CategoryLogs, Severity: models.SeverityMedium,
			Status: models.FindingStatusOpen, Title: "h3", FirstSeenAt: now.Add(-time.Hour), LastSeenAt: now,
		},
	}
	if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, prepared, now); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	acceptance := models.RiskAcceptance{
		ID: "ra_health_cve", WorkspaceID: models.DefaultWorkspaceID,
		TargetType: models.RiskAcceptanceTargetCVE, TargetValue: "CVE-2026-0001",
		HostID: hostID, Owner: "sec@example.com", ApproverID: "approver",
		Justification: "accepted package risk", VEXStatus: "not_affected",
		ExpiresAt: now.Add(time.Hour),
	}
	coverages := []models.RiskAcceptanceCoverage{
		{
			WorkspaceID: models.DefaultWorkspaceID, AcceptanceID: "ra_health_cve",
			Fingerprint: "fp1", HostID: hostID, CVEID: "CVE-2026-0001",
			PackageName: "openssl", PackageVersion: "3.0.1", Ecosystem: "deb", ProductID: "pkg:deb/openssl@3.0.1",
		},
		{
			WorkspaceID: models.DefaultWorkspaceID, AcceptanceID: "ra_health_cve",
			Fingerprint: "fp2", HostID: hostID, CVEID: "CVE-2026-0001",
			PackageName: "openssl", PackageVersion: "3.0.1", Ecosystem: "deb", ProductID: "pkg:deb/openssl@3.0.1",
		},
	}
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: acceptance, Coverages: coverages, Now: now,
	}); err != nil {
		t.Fatalf("create risk acceptance: %v", err)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup_h3", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID,
		Fingerprint: "fp3", Reason: "manual", CreatedBy: "tester", CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed manual suppression: %v", err)
	}
	appendDetectionLogs(t, env.logStore, models.DefaultWorkspaceID,
		models.SecurityLogEvent{
			Source: "ebpf", Category: "exec", Process: "bash", HostID: hostID, Hostname: host.Hostname,
			Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0", "finding_id": "fnd_h1", "fingerprint": "fp1"},
		},
		models.SecurityLogEvent{
			Source: "ebpf", Category: "exec", Process: "curl", HostID: hostID, Hostname: host.Hostname,
			Fields: map[string]string{"kind": "exec", "comm": "curl", "uid": "0", "finding_id": "fnd_h2", "fingerprint": "fp2"},
		},
		models.SecurityLogEvent{
			Source: "ebpf", Category: "exec", Process: "wget", HostID: hostID, Hostname: host.Hostname,
			Fields: map[string]string{"kind": "exec", "comm": "wget", "uid": "0", "finding_id": "fnd_h3", "fingerprint": "fp3"},
		},
		models.SecurityLogEvent{
			Source: "ebpf", Category: "exec", Process: "python", HostID: hostID, Hostname: host.Hostname,
			Fields: map[string]string{"kind": "exec", "comm": "python", "uid": "0"},
		},
		models.SecurityLogEvent{Source: "auth", Actor: "alice", HostID: hostID, Hostname: host.Hostname},
		models.SecurityLogEvent{Source: "dns", HostID: hostID, Hostname: host.Hostname, Fields: map[string]string{"dns_qname": "api.github.com"}},
		models.SecurityLogEvent{Source: "suricata", HostID: hostID, Hostname: host.Hostname},
	)

	var out struct {
		Report      detection.HealthReport `json:"report"`
		Diagnostics []detection.Diagnostic `json:"diagnostics"`
	}
	resp := env.request(http.MethodPost, "/api/v1/rules/health", map[string]any{
		"format": "yaml", "content": healthRulesYAML,
	}, bothKey, &out)
	requireStatus(t, resp, http.StatusOK)
	rep := out.Report
	if out.Diagnostics == nil {
		t.Fatal("diagnostics must be a non-nil slice")
	}
	if rep.RulesEvaluated != 2 || rep.MatchedEvents != 4 {
		t.Fatalf("rules/matched = %d/%d, want 2/4", rep.RulesEvaluated, rep.MatchedEvents)
	}
	if rep.AllowlistSuppressedCount != 1 || rep.RiskAcceptanceSuppressedCount != 2 || rep.ManualSuppressedCount != 1 ||
		rep.TotalSuppressedCount != 3 || rep.SuppressionUnknownCount != 1 || rep.EffectiveAlertCount != 1 {
		t.Fatalf("suppression counts = %+v", rep)
	}
	detectionHealthNear(t, "allowlist ratio", rep.AllowlistSuppressionRatio, 0.25)
	detectionHealthNear(t, "risk ratio", rep.RiskAcceptanceSuppressionRatio, 0.5)
	detectionHealthNear(t, "manual ratio", rep.ManualSuppressionRatio, 0.25)
	detectionHealthNear(t, "total ratio", rep.SuppressionRatio, 0.75)
	if len(rep.ZeroHitStaleRules) != 1 || rep.ZeroHitStaleRules[0] != "stale-rule" {
		t.Fatalf("stale rules = %#v", rep.ZeroHitStaleRules)
	}
	var staleEntry, runtimeEntry detection.RuleHealthEntry
	for _, entry := range rep.PerRule {
		switch entry.RuleID {
		case "stale-rule":
			staleEntry = entry
		case "runtime-exec":
			runtimeEntry = entry
		}
	}
	if !staleEntry.Stale || staleEntry.MatchedEvents != 0 || staleEntry.SuppressionRatio != 0 {
		t.Fatalf("stale entry = %+v", staleEntry)
	}
	if runtimeEntry.Stale || runtimeEntry.MatchedEvents != 4 || runtimeEntry.AllowlistSuppressedCount != 1 ||
		runtimeEntry.RiskAcceptanceSuppressedCount != 2 || runtimeEntry.ManualSuppressedCount != 1 ||
		runtimeEntry.TotalSuppressedCount != 3 || runtimeEntry.SuppressionUnknownCount != 1 || runtimeEntry.EffectiveAlertCount != 1 {
		t.Fatalf("runtime entry = %+v", runtimeEntry)
	}
	wantObserved := []string{"host:exec", "log:auth", "log:dns", "log:suricata"}
	if strings.Join(rep.ObservedSignalKinds, ",") != strings.Join(wantObserved, ",") {
		t.Fatalf("observed signal kinds = %#v, want %#v", rep.ObservedSignalKinds, wantObserved)
	}
	for _, kind := range []string{"log:dns", "log:suricata", "log:auth", "host:exec"} {
		for _, unobserved := range rep.UnobservedSignalKinds {
			if unobserved == kind {
				t.Fatalf("observed kind %q listed as unobserved: %#v", kind, rep.UnobservedSignalKinds)
			}
		}
	}
}

func TestRulesHealthManualSuppressionResolvesFindingWithoutRiskAcceptance(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	bothKey := env.createScopedKey(t, "logs-runtime", []string{models.PermLogsRead, models.PermRuntimeRead})
	ctx := context.Background()
	now := time.Now().UTC()
	hostID := "hst_manual_only"
	host := models.Host{
		ID: hostID, WorkspaceID: models.DefaultWorkspaceID, Hostname: "manual-host",
		OS: "linux", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := env.store.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	prepared := []models.Finding{{
		ID: "fnd_manual", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Hostname: host.Hostname,
		Fingerprint: "fp_manual", RuleID: "rule-manual", Category: models.CategoryLogs, Severity: models.SeverityMedium,
		Status: models.FindingStatusOpen, Title: "manual finding", FirstSeenAt: now.Add(-time.Hour), LastSeenAt: now,
	}}
	if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, prepared, now); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup_manual", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID,
		Fingerprint: "fp_manual", Reason: "manual", CreatedBy: "tester", CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed manual suppression: %v", err)
	}
	appendDetectionLogs(t, env.logStore, models.DefaultWorkspaceID,
		models.SecurityLogEvent{
			Source: "ebpf", Category: "exec", Process: "bash", HostID: hostID, Hostname: host.Hostname,
			Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0", "finding_id": "fnd_manual"},
		},
	)
	var out struct {
		Report detection.HealthReport `json:"report"`
	}
	resp := env.request(http.MethodPost, "/api/v1/rules/health", map[string]any{
		"format": "yaml", "content": runtimeKindRuleYAML,
	}, bothKey, &out)
	requireStatus(t, resp, http.StatusOK)
	rep := out.Report
	if rep.MatchedEvents != 1 || rep.ManualSuppressedCount != 1 || rep.SuppressionUnknownCount != 0 ||
		rep.RiskAcceptanceSuppressedCount != 0 || rep.EffectiveAlertCount != 0 {
		t.Fatalf("manual-only suppression report = %+v", rep)
	}
}

func TestIngestLogsDNSAndSuricataFormats(t *testing.T) {
	t.Parallel()
	env := newDetectionTestEnv(t)
	env.setupAdmin()
	policyKey := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})
	now := time.Now().UTC()
	dnsPayload := fmt.Sprintf(
		`{"T":%q,"QH":"cfg.turbo-gateway.com","QT":"A","QC":"IN","CP":"","IP":"10.0.1.15","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":14250000,"Result":{}}`,
		now.Format(time.RFC3339Nano),
	)
	var out ingestLogsTestResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format":  "dns",
		"payload": dnsPayload,
	}, policyKey, &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Format != "dns" || out.Accepted != 1 || out.Parsed != 1 || out.ParseErrors != 0 {
		t.Fatalf("dns ingest response = %+v", out)
	}

	suricataPayload := fmt.Sprintf(
		`{"timestamp":%q,"flow_id":1923374056181492,"event_type":"alert","src_ip":"10.0.1.15","src_port":52144,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","alert":{"action":"allowed","gid":1,"signature_id":2031234,"rev":3,"signature":"ET MALWARE Helian C2 Activity","category":"A Network Trojan was detected","severity":1}}`,
		now.Format("2006-01-02T15:04:05.999999-0700"),
	)
	out = ingestLogsTestResponse{}
	resp = env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{
		"format":  "suricata",
		"payload": suricataPayload,
	}, policyKey, &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Format != "suricata" || out.Accepted != 1 || out.Parsed != 1 || out.ParseErrors != 0 {
		t.Fatalf("suricata ingest response = %+v", out)
	}

	res, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Limit: 100})
	if err != nil {
		t.Fatalf("query logs: %v", err)
	}
	sawDNS := false
	sawSuricata := false
	for _, event := range res.Events {
		switch event.Source {
		case "dns":
			sawDNS = true
			if event.Fields["dns_qname"] != "cfg.turbo-gateway.com" || event.Fields["dns_tld"] != "com" || event.Fields["dns_qtype"] != "A" {
				t.Fatalf("dns stored fields = %+v", event.Fields)
			}
		case "suricata":
			sawSuricata = true
			if event.Category != "suricata_alert" || event.Fields["alert.signature_id"] != "2031234" || event.Message != "ET MALWARE Helian C2 Activity" {
				t.Fatalf("suricata stored event = %+v", event)
			}
		}
	}
	if !sawDNS || !sawSuricata {
		t.Fatalf("stored dns=%v suricata=%v", sawDNS, sawSuricata)
	}
}
