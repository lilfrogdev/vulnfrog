package api_test

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type logTestEnv struct {
	*testEnv
	logStore *logstore.ParquetStore
	dbPath   string
}

func newLogTestEnv(t *testing.T) *logTestEnv {
	t.Helper()
	st, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "vulnfrog.db", sqlite.Open)

	logStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "http://hub.test",
		LogStore:           logStore,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &logTestEnv{
		testEnv: &testEnv{
			t:      t,
			server: ts,
			client: &http.Client{Jar: jar},
			store:  st,
			auth:   a,
		},
		logStore: logStore,
		dbPath:   dbPath,
	}
}

func (e *logTestEnv) postCompressed(t *testing.T, path string, payload []byte, token string) (*http.Response, []byte) {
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
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("compressed request: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read compressed response: %v", err)
	}
	return resp, raw
}

func logEventsBody(t *testing.T, events []models.SecurityLogEvent) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatalf("marshal events: %v", err)
	}
	return raw
}

func sshFailureEvents(hostname, srcIP string, count int) []models.SecurityLogEvent {
	events := make([]models.SecurityLogEvent, 0, count)
	for i := 0; i < count; i++ {
		events = append(events, models.SecurityLogEvent{
			Timestamp: time.Now().UTC(),
			Source:    "auth",
			Category:  "ssh_failed",
			Severity:  models.SeverityMedium,
			Actor:     "root",
			SrcIP:     srcIP,
			Process:   "sshd",
			Message:   "Failed password for root from " + srcIP,
			Hostname:  hostname,
		})
	}
	return events
}

func TestAgentLogsIngestAndQuery(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	events := []models.SecurityLogEvent{
		{
			WorkspaceID: "ws_spoofed",
			HostID:      "hst_spoofed",
			Hostname:    "spoofed-host",
			Timestamp:   time.Now().UTC(),
			Source:      "auth",
			Category:    "ssh_failed",
			Severity:    models.SeverityMedium,
			Actor:       "root",
			SrcIP:       "203.0.113.7",
			Message:     "Failed password for root from 203.0.113.7",
		},
		{
			Source:   "auth",
			Category: "ssh_accepted",
			Message:  "Accepted publickey for deploy from 10.0.0.9",
			Actor:    "deploy",
		},
		{
			Source:   "auditd",
			Category: "audit_event",
			Severity: models.SeverityInfo,
			Message:  strings.Repeat("x", 5000),
		},
	}

	var ingest struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, agentToken, &ingest)
	requireStatus(t, resp, http.StatusOK)
	if ingest.Accepted != len(events) || ingest.FindingsCreated != 0 {
		t.Fatalf("unexpected ingest response: %+v", ingest)
	}

	// User sessions and unauthenticated callers cannot push agent logs.
	resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, "", nil)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, "")
	requireStatus(t, resp, http.StatusUnauthorized)

	var result models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/logs", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)
	if result.Total != len(events) || len(result.Events) != len(events) {
		t.Fatalf("unexpected query result: total=%d events=%d", result.Total, len(result.Events))
	}
	if result.Stats.Driver != "parquet" || result.Stats.TotalEvents != int64(len(events)+1) {
		t.Fatalf("unexpected log stats: %+v", result.Stats)
	}
	for _, event := range result.Events {
		if event.WorkspaceID != models.DefaultWorkspaceID || event.HostID != hostID || event.Hostname != "prod-1" {
			t.Fatalf("event scoping not enforced: %+v", event)
		}
		if event.ID == "" {
			t.Fatal("event id was not generated")
		}
		if len(event.Message) > 4096 {
			t.Fatalf("message length %d exceeds cap", len(event.Message))
		}
	}
	byCategory := map[string]models.SecurityLogEvent{}
	for _, event := range result.Events {
		byCategory[event.Category] = event
	}
	if severity := byCategory["ssh_accepted"].Severity; severity != models.SeverityInfo {
		t.Fatalf("default severity = %q, want info", severity)
	}
	if length := len(byCategory["audit_event"].Message); length == 0 || length > 4096 {
		t.Fatalf("audit message was not truncated correctly: %d bytes", length)
	}

	resp = env.request(http.MethodGet, "/api/v1/logs?source=auth", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)
	if result.Total != 2 {
		t.Fatalf("source filter matched %d events, want 2", result.Total)
	}
	resp = env.request(http.MethodGet, "/api/v1/logs?severity=medium", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)
	if result.Total != 1 || result.Events[0].SrcIP != "203.0.113.7" {
		t.Fatalf("severity filter leaked: %+v", result.Events)
	}
	resp = env.request(http.MethodGet, "/api/v1/logs?q=deploy", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)
	if result.Total != 1 || result.Events[0].Actor != "deploy" {
		t.Fatalf("q filter leaked: %+v", result.Events)
	}
	resp = env.request(http.MethodGet, "/api/v1/logs?host_id="+hostID+"&since=1h&limit=10", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)
	if result.Total != len(events) {
		t.Fatalf("host/since query matched %d events, want %d", result.Total, len(events))
	}
	resp = env.request(http.MethodGet, "/api/v1/logs?since=24h", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)
	// The audit event used a defaulted severity but a real timestamp, so all three match.
	if result.Total != len(events) {
		t.Fatalf("relative since query matched %d events, want %d", result.Total, len(events))
	}
	resp = env.request(http.MethodGet, "/api/v1/logs?since=not-a-duration", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/logs?limit=abc", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	// Compressed delivery with the same gzip encoding the agent uses.
	gzEvents := []models.SecurityLogEvent{{
		Source:   "firewall",
		Category: "firewall_block",
		Severity: models.SeverityLow,
		SrcIP:    "198.51.100.4",
		Message:  "UFW BLOCK IN=eth0 SRC=198.51.100.4",
	}}
	resp, raw := env.postCompressed(t, "/api/v1/agent/logs", logEventsBody(t, gzEvents), agentToken)
	requireStatus(t, resp, http.StatusOK)
	var gzIngest struct {
		Accepted int `json:"accepted"`
	}
	if err := json.Unmarshal(raw, &gzIngest); err != nil || gzIngest.Accepted != 1 {
		t.Fatalf("unexpected gzip ingest response: %s", raw)
	}
	resp = env.request(http.MethodGet, "/api/v1/logs?source=firewall", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)
	if result.Total != 1 || result.Events[0].HostID != hostID {
		t.Fatalf("gzip event not scoped: %+v", result.Events)
	}

	// A compressed payload that expands past 1 MiB must be rejected.
	bomb := []models.SecurityLogEvent{{
		Source:  "auth",
		Message: strings.Repeat("a", 2<<20),
	}}
	resp, _ = env.postCompressed(t, "/api/v1/agent/logs", logEventsBody(t, bomb), agentToken)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)
}

func TestAgentLogsSSHBruteforceFinding(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	events := sshFailureEvents("prod-1", "203.0.113.9", 10)
	var ingest struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, agentToken, &ingest)
	requireStatus(t, resp, http.StatusOK)
	if ingest.Accepted != 10 || ingest.FindingsCreated != 1 {
		t.Fatalf("unexpected ingest response: %+v", ingest)
	}

	var findings struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=logs&status=open", nil, "", &findings)
	requireStatus(t, resp, http.StatusOK)
	if len(findings.Findings) != 1 {
		t.Fatalf("expected one log finding, got %+v", findings.Findings)
	}
	finding := findings.Findings[0]
	if finding.RuleID != analyzer.RuleLogsSSHBruteforce || finding.Severity != models.SeverityHigh || finding.HostID != hostID {
		t.Fatalf("unexpected log finding: %+v", finding)
	}
	if !strings.Contains(finding.Title, "203.0.113.9") {
		t.Fatalf("finding title missing src ip: %q", finding.Title)
	}
	if len(finding.Controls) != 2 || finding.Controls[0] != "AC-7" || finding.Controls[1] != "AU-6" {
		t.Fatalf("controls = %v, want [AC-7 AU-6]", finding.Controls)
	}

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.FindingCounts.High != 1 || detail.Host.PostureScore >= 100 {
		t.Fatalf("host counts not recalculated: %+v", detail.Host)
	}

	stats, err := env.logStore.Stats(t.Context(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("log stats: %v", err)
	}
	if stats.TotalEvents != 11 {
		t.Fatalf("parquet store holds %d events, want 11 (10 ssh + 1 enrollment audit)", stats.TotalEvents)
	}

	// Raw security logs must never land in SQLite.
	db, err := sql.Open("sqlite", env.dbPath)
	if err != nil {
		t.Fatalf("open sqlite for inspection: %v", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatalf("list sqlite tables: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		if strings.Contains(name, "log") || strings.Contains(name, "audit") {
			t.Fatalf("raw log or audit table %q exists in sqlite", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate sqlite tables: %v", err)
	}

	// Findings and drift must not echo raw log lines back into posture storage.
	rawMessage := "Failed password for root from 203.0.113.9"
	for _, query := range []string{
		`SELECT COUNT(*) FROM findings WHERE evidence_json LIKE ?`,
		`SELECT COUNT(*) FROM drift_events WHERE detail LIKE ?`,
	} {
		var leaked int
		if err := db.QueryRow(query, "%"+rawMessage+"%").Scan(&leaked); err != nil {
			t.Fatalf("scan sqlite for raw log leak: %v", err)
		}
		if leaked != 0 {
			t.Fatalf("raw log message leaked into sqlite via %q (%d rows)", query, leaked)
		}
	}
}

func TestAgentLogsRejectsOversizedAndUnauthenticated(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	tooMany := make([]models.SecurityLogEvent, 501)
	for i := range tooMany {
		tooMany[i] = models.SecurityLogEvent{Source: "auth", Category: "ssh_failed", Message: "failed"}
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": tooMany}, agentToken, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	big := []models.SecurityLogEvent{{Source: "auth", Message: strings.Repeat("a", 2<<20)}}
	resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": big}, agentToken, nil)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)

	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/logs", nil, "")
	requireStatus(t, resp, http.StatusUnauthorized)
}

func TestFIMStatusAndLogEvents(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	firstAt := time.Now().UTC().Add(-2 * time.Minute)
	first := testSnapshotFacts()
	first.Collectors = []models.CollectorStatus{{Name: "fim", OK: true}}
	first.CollectorReports = map[string]models.CollectorReport{
		"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: firstAt},
	}
	first.FIM = []models.FIMEntry{
		{Path: "/etc/ssh/sshd_config", SHA256: "aaaa", Mode: "0600", UID: 0, GID: 0, Size: 100, Exists: true},
		{Path: "/etc/passwd", SHA256: "pppp", Mode: "0644", UID: 0, GID: 0, Size: 200, Exists: true},
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at": firstAt,
		"facts":        first,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	secondAt := time.Now().UTC().Add(-time.Minute)
	second := testSnapshotFacts()
	second.Collectors = []models.CollectorStatus{{Name: "fim", OK: true}}
	second.CollectorReports = map[string]models.CollectorReport{
		"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: secondAt},
	}
	second.FIM = []models.FIMEntry{
		{Path: "/etc/ssh/sshd_config", SHA256: "bbbb", Mode: "0600", UID: 0, GID: 0, Size: 120, Exists: true},
		{Path: "/etc/passwd", SHA256: "pppp", Mode: "0644", UID: 0, GID: 0, Size: 200, Exists: true},
		{Path: "/etc/ld.so.preload", SHA256: "cccc", Mode: "0644", UID: 0, GID: 0, Size: 12, Exists: true},
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at": secondAt,
		"facts":        second,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var fim models.FIMStatusResponse
	resp = env.request(http.MethodGet, "/api/v1/fim", nil, "", &fim)
	requireStatus(t, resp, http.StatusOK)
	if fim.Summary.TotalHosts != 1 || fim.Summary.MonitoredFiles != 3 {
		t.Fatalf("unexpected fim summary: %+v", fim.Summary)
	}
	if fim.Summary.AlertFiles != 1 || fim.Summary.ChangedFiles != 1 || fim.Summary.VerifiedFiles != 1 {
		t.Fatalf("unexpected fim status counts: %+v", fim.Summary)
	}
	if fim.Summary.RecentChanges < 2 || len(fim.RecentChanges) < 2 {
		t.Fatalf("expected fim recent changes: %+v", fim.RecentChanges)
	}
	for _, event := range fim.RecentChanges {
		if !strings.HasPrefix(event.Kind, "fim_") {
			t.Fatalf("non-fim drift leaked into recent changes: %+v", event)
		}
	}

	statuses := map[string]models.FIMFileStatus{}
	for _, entry := range fim.Entries {
		if entry.HostID != hostID || entry.Hostname == "" {
			t.Fatalf("fim entry not scoped: %+v", entry)
		}
		statuses[entry.Path] = entry
	}
	if statuses["/etc/ld.so.preload"].Status != "alert" {
		t.Fatalf("ld.so.preload status = %q", statuses["/etc/ld.so.preload"].Status)
	}
	if statuses["/etc/ssh/sshd_config"].Status != "modified" || statuses["/etc/ssh/sshd_config"].LastChange != "fim_modified" {
		t.Fatalf("sshd_config status = %+v", statuses["/etc/ssh/sshd_config"])
	}
	if statuses["/etc/passwd"].Status != "verified" {
		t.Fatalf("passwd status = %+v", statuses["/etc/passwd"])
	}
	if len(fim.Hosts) != 1 || fim.Hosts[0].HostID != hostID || fim.Hosts[0].LastCheckedAt == nil {
		t.Fatalf("unexpected fim host summary: %+v", fim.Hosts)
	}

	resp = env.request(http.MethodGet, "/api/v1/fim?host_id="+hostID, nil, "", &fim)
	requireStatus(t, resp, http.StatusOK)
	if len(fim.Entries) != 3 {
		t.Fatalf("host filter returned %d entries", len(fim.Entries))
	}
	resp = env.request(http.MethodGet, "/api/v1/fim?host_id=hst_missing", nil, "", &fim)
	requireStatus(t, resp, http.StatusOK)
	if len(fim.Hosts) != 0 || len(fim.Entries) != 0 || fim.Summary.TotalHosts != 0 {
		t.Fatalf("missing host filter leaked: %+v", fim)
	}

	var logs models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/logs?source=fim&category=fim_change", nil, "", &logs)
	requireStatus(t, resp, http.StatusOK)
	if logs.Total != 2 {
		t.Fatalf("expected 2 fim log events, got %d", logs.Total)
	}
	for _, event := range logs.Events {
		if event.HostID != hostID || event.Source != "fim" {
			t.Fatalf("fim log event not scoped: %+v", event)
		}
	}
}

func TestHealthReportsLogDriver(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	var health struct {
		Status    string `json:"status"`
		LogDriver string `json:"log_driver"`
	}
	resp := env.request(http.MethodGet, "/api/v1/health", nil, "", &health)
	requireStatus(t, resp, http.StatusOK)
	if health.Status != "ok" || health.LogDriver != "parquet" {
		t.Fatalf("unexpected health response: %+v", health)
	}
}

func TestLogsAndFIMWorkspaceIsolation(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	ctx := t.Context()
	now := time.Now().UTC()

	otherWS := "ws_other"
	if err := env.store.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("create other workspace: %v", err)
	}
	if err := env.store.UpsertHost(ctx, models.Host{
		ID:          "hst_other",
		WorkspaceID: otherWS,
		Hostname:    "other-host",
		Status:      models.HostStatusOnline,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create other host: %v", err)
	}
	if err := env.store.CreateSnapshot(ctx, models.Snapshot{
		ID:          "snp_other",
		WorkspaceID: otherWS,
		HostID:      "hst_other",
		CollectedAt: now,
		CreatedAt:   now,
		Facts: models.SnapshotFacts{FIM: []models.FIMEntry{
			{Path: "/etc/ssh/sshd_config", SHA256: "other", Exists: true},
		}},
	}); err != nil {
		t.Fatalf("create other snapshot: %v", err)
	}
	otherFinding := models.Finding{
		ID:          "fnd_other",
		WorkspaceID: otherWS,
		HostID:      "hst_other",
		Fingerprint: "fp_other",
		RuleID:      analyzer.RuleFIMCriticalFileChanged,
		Category:    models.CategoryFIM,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "other workspace finding",
		Evidence:    map[string]any{"path": "/etc/ssh/sshd_config"},
		Service:     "/etc/ssh/sshd_config",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.UpsertFindings(ctx, otherWS, "hst_other", []models.Finding{otherFinding}, now); err != nil {
		t.Fatalf("create other finding: %v", err)
	}
	if err := env.store.CreateDriftEvents(ctx, []models.DriftEvent{{
		ID:             "drift_other",
		WorkspaceID:    otherWS,
		HostID:         "hst_other",
		CurrSnapshotID: "snp_other",
		Kind:           "fim_modified",
		Severity:       models.SeverityHigh,
		Metadata:       map[string]any{"path": "/etc/ssh/sshd_config"},
		CreatedAt:      now,
	}}); err != nil {
		t.Fatalf("create other drift: %v", err)
	}
	if err := env.logStore.Append(ctx, otherWS, []models.SecurityLogEvent{{
		WorkspaceID: otherWS,
		HostID:      "hst_other",
		Source:      "auth",
		Category:    "ssh_failed",
		Message:     "other workspace event",
		Timestamp:   now,
	}}); err != nil {
		t.Fatalf("append other workspace logs: %v", err)
	}

	var logs models.LogQueryResult
	resp := env.request(http.MethodGet, "/api/v1/logs", nil, "", &logs)
	requireStatus(t, resp, http.StatusOK)
	if logs.Total != 0 || len(logs.Events) != 0 {
		t.Fatalf("logs leaked across workspaces: %+v", logs)
	}

	var fim models.FIMStatusResponse
	resp = env.request(http.MethodGet, "/api/v1/fim", nil, "", &fim)
	requireStatus(t, resp, http.StatusOK)
	if fim.Summary.TotalHosts != 0 || len(fim.Hosts) != 0 || len(fim.Entries) != 0 || len(fim.RecentChanges) != 0 {
		t.Fatalf("fim leaked across workspaces: %+v", fim)
	}

	// Even an explicit host id from another workspace must not resolve.
	resp = env.request(http.MethodGet, "/api/v1/fim?host_id=hst_other", nil, "", &fim)
	requireStatus(t, resp, http.StatusOK)
	if len(fim.Hosts) != 0 || len(fim.Entries) != 0 {
		t.Fatalf("fim host filter leaked across workspaces: %+v", fim)
	}
}

func TestAgentLogsRejectReservedDecoyBatch(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agent := env.enrollHost()
	policy := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})
	for _, source := range []string{"external_decoy", " EXTERNAL_DECOY ", "ex\x00tern\u0081al_\nDecoy\t"} {
		events := []models.SecurityLogEvent{{Source: "app", Message: "before"}, {Source: source, Message: "spoof"}}
		var out struct{ Error string }
		resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, agent, &out)
		requireStatus(t, resp, http.StatusBadRequest)
		if out.Error != "reserved log source: external_decoy" {
			t.Fatalf("unexpected error %q", out.Error)
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/logs", map[string]any{"format": "canonical", "host_id": hostID, "events": events}, policy, &out)
		requireStatus(t, resp, http.StatusBadRequest)
		if out.Error != "reserved log source" {
			t.Fatalf("canonical error %q", out.Error)
		}
	}
	got, err := env.logStore.Query(t.Context(), models.DefaultWorkspaceID, models.LogQuery{HostID: hostID})
	if err != nil || len(got.Events) != 0 {
		t.Fatalf("rejected batch persisted %d events, err=%v", len(got.Events), err)
	}
}
