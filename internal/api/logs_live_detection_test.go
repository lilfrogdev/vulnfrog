package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/detection"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type liveDetectionTestEnv struct {
	*logTestEnv
	apiServer *api.Server
}

func newLiveDetectionTestEnv(t *testing.T, wrapStore func(store.Store) store.Store) *liveDetectionTestEnv {
	t.Helper()
	st, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "vulnfrog.db", sqlite.Open)
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	var srvStore store.Store = st
	if wrapStore != nil {
		srvStore = wrapStore(st)
	}
	a := auth.NewLocalAdminAuth(srvStore, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              srvStore,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "http://hub.test",
		LogStore:           ls,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(func() {
		ts.Close()
		server.WaitBackgroundTimeout(2 * time.Second)
	})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &liveDetectionTestEnv{
		logTestEnv: &logTestEnv{
			testEnv: &testEnv{
				t:           t,
				server:      ts,
				client:      &http.Client{Jar: jar},
				store:       st,
				auth:        a,
				serverStore: srvStore,
				apiServer:   server,
			},
			logStore: ls,
			dbPath:   dbPath,
		},
		apiServer: server,
	}
}

func (e *liveDetectionTestEnv) enrollHostInWorkspace(t *testing.T, workspaceID, hostname string) (string, string) {
	t.Helper()
	resp, raw := e.doJSON(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": hostname}, "", map[string]string{
		"X-Workspace-ID": workspaceID,
	})
	requireStatus(t, resp, http.StatusCreated)
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	if err := json.Unmarshal(raw, &tokenResp); err != nil {
		t.Fatalf("decode enrollment token: %v", err)
	}

	var enrollResp struct {
		HostID     string `json:"host_id"`
		AgentToken string `json:"agent_token"`
	}
	resp = e.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         hostname,
		"os":               "linux",
		"distro":           "ubuntu",
		"distro_version":   "24.04",
		"kernel":           "6.8",
		"arch":             "amd64",
		"agent_version":    "0.23.0",
		"ips":              []string{"10.0.1.20"},
	}, "", &enrollResp)
	requireStatus(t, resp, http.StatusOK)
	return enrollResp.HostID, enrollResp.AgentToken
}

func TestLiveDetectionAgentLogsDNSAndSuricata(t *testing.T) {
	t.Parallel()
	env := newLiveDetectionTestEnv(t, nil)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	rulesYAML := []byte(`rules:
  - id: dns-tunnel-c2
    title: High-Entropy DNS C2 Query
    description: Detects base32 DNS tunneling queries to suspicious domains
    severity: high
    category: dns
    source: logs
    mitre_attack: ["T1071.004"]
    condition:
      all:
        - field: source
          op: eq
          value: dns
        - field: fields.dns_looks_base32_or_hex
          op: eq
          value: "true"
  - id: suricata-helian-c2
    title: Suricata Malware C2 Signature
    description: Detects Suricata critical C2 alert signature 2031234
    severity: critical
    category: suricata
    source: logs
    mitre_attack: ["T1071.001"]
    condition:
      all:
        - field: source
          op: eq
          value: suricata
        - field: fields.alert.signature_id
          op: eq
          value: "2031234"
`)
	if err := env.apiServer.SetLiveDetectionYAML(models.DefaultWorkspaceID, rulesYAML, nil); err != nil {
		t.Fatalf("SetLiveDetectionYAML: %v", err)
	}

	now := time.Now().UTC()
	events := []models.SecurityLogEvent{
		{
			ID:        "log_dns_1",
			Timestamp: now,
			Source:    "dns",
			Category:  "dns",
			Severity:  models.SeverityInfo,
			Process:   "systemd-resolved",
			SrcIP:     "10.0.1.15",
			Message:   "DNS query aabbccddeeff0011.c2.example",
			Fields: map[string]string{
				"dns_qname":               "aabbccddeeff0011.c2.example",
				"dns_tld":                 "example",
				"dns_looks_base32_or_hex": "true",
			},
		},
		{
			ID:        "log_dns_2",
			Timestamp: now,
			Source:    "dns",
			Category:  "dns",
			Severity:  models.SeverityInfo,
			Process:   "systemd-resolved",
			SrcIP:     "10.0.1.15",
			Message:   "DNS query 9988776655443322.c2.example",
			Fields: map[string]string{
				"dns_qname":               "9988776655443322.c2.example",
				"dns_tld":                 "example",
				"dns_looks_base32_or_hex": "true",
			},
		},
		{
			ID:        "log_suricata_1",
			Timestamp: now,
			Source:    "suricata",
			Category:  "suricata_alert",
			Severity:  models.SeverityCritical,
			Process:   "suricata",
			SrcIP:     "10.0.1.15",
			Message:   "ET MALWARE Helian C2 Activity",
			Fields: map[string]string{
				"alert.signature_id": "2031234",
				"alert.signature":    "ET MALWARE Helian C2 Activity",
			},
		},
		{
			ID:        "log_benign_1",
			Timestamp: now,
			Source:    "dns",
			Category:  "dns",
			Severity:  models.SeverityInfo,
			Message:   "DNS query updates.ubuntu.com",
			Fields: map[string]string{
				"dns_qname":               "updates.ubuntu.com",
				"dns_looks_base32_or_hex": "false",
			},
		},
	}

	var ingestResp struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, agentToken, &ingestResp)
	requireStatus(t, resp, http.StatusOK)
	if ingestResp.Accepted != 4 || ingestResp.FindingsCreated != 2 {
		t.Fatalf("unexpected ingest response: %+v", ingestResp)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=logs&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) != 2 {
		t.Fatalf("expected 2 custom log findings, got %d: %+v", len(findingsResp.Findings), findingsResp.Findings)
	}

	byRule := make(map[string]models.Finding, 2)
	for _, f := range findingsResp.Findings {
		byRule[f.RuleID] = f
	}

	dnsFinding, ok := byRule["custom:dns-tunnel-c2"]
	if !ok {
		t.Fatalf("missing custom:dns-tunnel-c2 finding: %+v", byRule)
	}
	wantDNSFP := analyzer.Fingerprint(models.DefaultWorkspaceID, hostID, "custom:dns-tunnel-c2", string(models.CategoryLogs))
	if dnsFinding.Fingerprint != wantDNSFP || dnsFinding.Category != models.CategoryLogs || dnsFinding.Severity != models.SeverityHigh {
		t.Fatalf("unexpected dns finding metadata: %+v", dnsFinding)
	}
	if dnsFinding.Evidence["source"] != "dns" || dnsFinding.Evidence["event_id"] != "log_dns_1" {
		t.Fatalf("unexpected dns evidence: %+v", dnsFinding.Evidence)
	}
	if gotCount, _ := dnsFinding.Evidence["match_count"].(float64); int(gotCount) != 2 {
		t.Fatalf("dns match_count = %v, want 2", dnsFinding.Evidence["match_count"])
	}

	surFinding, ok := byRule["custom:suricata-helian-c2"]
	if !ok {
		t.Fatalf("missing custom:suricata-helian-c2 finding: %+v", byRule)
	}
	if surFinding.Severity != models.SeverityCritical || surFinding.Evidence["source"] != "suricata" || surFinding.Evidence["event_id"] != "log_suricata_1" {
		t.Fatalf("unexpected suricata finding: %+v", surFinding)
	}
	if mitre, ok := surFinding.Evidence["mitre_attack"].([]any); !ok || len(mitre) != 1 || mitre[0] != "T1071.001" {
		t.Fatalf("unexpected suricata mitre_attack evidence: %+v", surFinding.Evidence["mitre_attack"])
	}

	// Host posture must be recalculated.
	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.FindingCounts.Critical < 1 || detail.Host.FindingCounts.High < 1 || detail.Host.PostureScore >= 100 {
		t.Fatalf("host posture not recalculated: %+v", detail.Host)
	}

	// Reconciled host cases must be generated via afterFindingsPersisted.
	hostCases, err := env.store.ListHostCases(t.Context(), models.DefaultWorkspaceID, hostID, true)
	if err != nil {
		t.Fatalf("ListHostCases: %v", err)
	}
	if len(hostCases) == 0 {
		t.Fatal("expected reconciled host cases for persisted custom live findings")
	}

	// Governance-safe batch audit summary must be recorded once for the batch.
	var auditRes models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=detection.live.evaluate", nil, "", &auditRes)
	requireStatus(t, resp, http.StatusOK)
	if auditRes.Total != 1 {
		t.Fatalf("expected 1 aggregated live detection audit event, got %d: %+v", auditRes.Total, auditRes.Events)
	}
	aud := auditRes.Events[0]
	if aud.Fields["outcome"] != "matched" || !strings.Contains(aud.Message, "dns-tunnel-c2:2") || !strings.Contains(aud.Message, "suricata-helian-c2:1") {
		t.Fatalf("unexpected audit summary: fields=%+v msg=%q", aud.Fields, aud.Message)
	}
}

func TestLiveDetectionAgentRuntimeCustomYAML(t *testing.T) {
	t.Parallel()
	env := newLiveDetectionTestEnv(t, nil)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	rulesYAML := []byte(`rules:
  - id: runtime-python-exfil
    title: Suspicious Python Exfil Script
    description: Detects execution of exfil.py via python3
    severity: high
    category: runtime
    source: runtime
    mitre_attack: ["T1041"]
    condition:
      all:
        - field: comm
          op: eq
          value: python3
        - field: args
          op: contains
          value: exfil.py
`)
	if err := env.apiServer.SetLiveDetectionYAML(models.DefaultWorkspaceID, rulesYAML, nil); err != nil {
		t.Fatalf("SetLiveDetectionYAML: %v", err)
	}

	rtEvents := []models.RuntimeEvent{
		{
			ID:        "rte_custom_1",
			Timestamp: time.Now().UTC(),
			Kind:      models.RuntimeKindExec,
			PID:       31337,
			PPID:      1,
			UID:       1000,
			Comm:      "python3",
			Exe:       "/usr/bin/python3",
			Args:      "/usr/bin/python3 /tmp/exfil.py --dest 198.51.100.7",
		},
	}

	var ingestResp struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": rtEvents}, agentToken, &ingestResp)
	requireStatus(t, resp, http.StatusOK)
	if ingestResp.Accepted != 1 || ingestResp.FindingsCreated != 1 {
		t.Fatalf("unexpected runtime ingest response: %+v", ingestResp)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) != 1 {
		t.Fatalf("expected 1 custom runtime finding, got %+v", findingsResp.Findings)
	}
	f := findingsResp.Findings[0]
	if f.RuleID != "custom:runtime-python-exfil" || f.Category != models.CategoryRuntime || f.HostID != hostID {
		t.Fatalf("unexpected runtime finding: %+v", f)
	}
	if f.Evidence["source"] != "ebpf" || f.Evidence["event_id"] != "rte_custom_1" || f.Evidence["comm"] != "python3" {
		t.Fatalf("unexpected runtime finding evidence: %+v", f.Evidence)
	}

	// Durable runtime signal must be recorded.
	sigPage, err := env.store.PollSignals(t.Context(), store.SignalQuery{
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        store.SignalKindRuntimeDetected,
		HostID:      hostID,
		HasCursor:   true,
		AfterSeq:    0,
		Limit:       20,
	})
	if err != nil {
		t.Fatalf("PollSignals runtime: %v", err)
	}
	foundRuntimeSignal := false
	for _, rec := range sigPage.Records {
		if rec.FindingID == f.ID && rec.Category == models.CategoryRuntime && rec.SeverityRank == models.SeverityRank(models.SeverityHigh) && rec.ChangeKind == store.SignalChangeOpened {
			foundRuntimeSignal = true
			break
		}
	}
	if !foundRuntimeSignal {
		t.Fatalf("expected durable runtime signal for finding %s, got %+v", f.ID, sigPage.Records)
	}

	// Policy RuntimeAllowlist must suppress custom live runtime rule matches.
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.RuntimeAllowlist = []string{"/usr/bin/python3"}
	if err := env.store.UpsertPolicy(t.Context(), policy); err != nil {
		t.Fatalf("UpsertPolicy: %v", err)
	}
	allowlistedEvt := []models.RuntimeEvent{
		{
			ID:        "rte_custom_2",
			Timestamp: time.Now().UTC(),
			Kind:      models.RuntimeKindExec,
			PID:       31338,
			PPID:      1,
			UID:       1000,
			Comm:      "python3",
			Exe:       "/usr/bin/python3",
			Args:      "/usr/bin/python3 /tmp/exfil.py --dest 198.51.100.8",
		},
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": allowlistedEvt}, agentToken, &ingestResp)
	requireStatus(t, resp, http.StatusOK)
	if ingestResp.Accepted != 1 || ingestResp.FindingsCreated != 0 {
		t.Fatalf("allowlisted runtime event should not create custom finding: %+v", ingestResp)
	}
}

func TestLiveDetectionSecretScrubbing(t *testing.T) {
	t.Parallel()
	env := newLiveDetectionTestEnv(t, nil)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	rulesYAML := []byte(`rules:
  - id: log-secret-bearing
    title: Suspicious Log Auth Probe
    severity: high
    source: logs
    condition:
      field: source
      op: eq
      value: suricata
  - id: rt-secret-bearing
    title: Suspicious Runtime Curl
    severity: high
    source: runtime
    condition:
      field: comm
      op: eq
      value: mytool
`)
	if err := env.apiServer.SetLiveDetectionYAML(models.DefaultWorkspaceID, rulesYAML, nil); err != nil {
		t.Fatalf("SetLiveDetectionYAML: %v", err)
	}

	secrets := []string{
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SuperSecretJwtSig",
		"sk-liveSecretKey9876543210",
		"ghp_secretTokenValue1234567890",
		"SuperSecretUrlPass99",
		"UltraSecretCliPass",
	}

	logEvents := []models.SecurityLogEvent{
		{
			ID:        "log_sec_1",
			Timestamp: time.Now().UTC(),
			Source:    "suricata",
			Category:  "suricata_http",
			Actor:     "API_KEY=" + secrets[1],
			Process:   "suricata",
			Message:   fmt.Sprintf("Authorization: Bearer %s https://admin:%s@db.internal/dump TOKEN=%s", secrets[0], secrets[3], secrets[2]),
		},
	}
	var logResp struct {
		FindingsCreated int `json:"findings_created"`
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": logEvents}, agentToken, &logResp)
	requireStatus(t, resp, http.StatusOK)
	if logResp.FindingsCreated != 1 {
		t.Fatalf("expected 1 log finding, got %d", logResp.FindingsCreated)
	}

	rtEvents := []models.RuntimeEvent{
		{
			ID:        "rte_sec_1",
			Timestamp: time.Now().UTC(),
			Kind:      models.RuntimeKindExec,
			PID:       555,
			UID:       1000,
			Comm:      "mytool",
			Exe:       "/usr/local/bin/mytool",
			Args:      fmt.Sprintf("mytool --password=%s --token %s https://admin:%s@api.internal", secrets[4], secrets[2], secrets[3]),
		},
	}
	var rtResp struct {
		FindingsCreated int `json:"findings_created"`
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": rtEvents}, agentToken, &rtResp)
	requireStatus(t, resp, http.StatusOK)
	if rtResp.FindingsCreated != 1 {
		t.Fatalf("expected 1 runtime finding, got %d", rtResp.FindingsCreated)
	}

	// Verify zero raw secrets exist in SQLite findings table or audit logs.
	db, err := sql.Open("sqlite", env.dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	for _, secret := range secrets {
		var count int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM findings WHERE title LIKE ? OR description LIKE ? OR evidence_json LIKE ?`,
			"%"+secret+"%", "%"+secret+"%", "%"+secret+"%",
		).Scan(&count); err != nil {
			t.Fatalf("query findings for secret: %v", err)
		}
		if count != 0 {
			t.Fatalf("raw secret %q leaked into SQLite findings (%d rows)", secret, count)
		}
	}

	var auditRes models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=detection.live.evaluate", nil, "", &auditRes)
	requireStatus(t, resp, http.StatusOK)
	if auditRes.Total < 2 {
		t.Fatalf("expected audit records for log and runtime batches, got %d", auditRes.Total)
	}
	rawAudit, _ := json.Marshal(auditRes.Events)
	for _, secret := range secrets {
		if strings.Contains(string(rawAudit), secret) {
			t.Fatalf("raw secret %q leaked into audit logs: %s", secret, string(rawAudit))
		}
	}
}

func TestLiveDetectionWorkspaceIsolation(t *testing.T) {
	t.Parallel()
	env := newLiveDetectionTestEnv(t, nil)
	env.setupAdmin()
	_, tokenA := env.enrollHost()

	var wsResp struct {
		Workspace struct {
			ID string `json:"id"`
		} `json:"workspace"`
	}
	resp := env.request(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "Tenant B"}, "", &wsResp)
	requireStatus(t, resp, http.StatusCreated)
	wsB := wsResp.Workspace.ID
	if wsB == "" || wsB == models.DefaultWorkspaceID {
		t.Fatalf("expected distinct workspace B id, got %q", wsB)
	}
	_, tokenB := env.enrollHostInWorkspace(t, wsB, "tenant-b-host")

	rulesYAML := []byte(`rules:
  - id: tenant-a-dns
    title: Tenant A DNS Rule
    severity: high
    source: logs
    condition:
      field: source
      op: eq
      value: dns
  - id: tenant-a-rt
    title: Tenant A Runtime Rule
    severity: high
    source: runtime
    condition:
      field: comm
      op: eq
      value: beacon
`)
	if err := env.apiServer.SetLiveDetectionYAML(models.DefaultWorkspaceID, rulesYAML, nil); err != nil {
		t.Fatalf("SetLiveDetectionYAML: %v", err)
	}

	// Tenant B events must NOT trigger Tenant A rules.
	var ingestResp struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
		"events": []models.SecurityLogEvent{{ID: "b_log_1", Source: "dns", Category: "dns", Message: "query evil.test"}},
	}, tokenB, &ingestResp)
	requireStatus(t, resp, http.StatusOK)
	if ingestResp.FindingsCreated != 0 {
		t.Fatalf("tenant A log rule fired on tenant B: %+v", ingestResp)
	}

	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{{ID: "b_rt_1", Kind: models.RuntimeKindExec, PID: 10, UID: 1000, Comm: "beacon"}},
	}, tokenB, &ingestResp)
	requireStatus(t, resp, http.StatusOK)
	if ingestResp.FindingsCreated != 0 {
		t.Fatalf("tenant A runtime rule fired on tenant B: %+v", ingestResp)
	}

	// Tenant A events MUST trigger Tenant A rules.
	resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
		"events": []models.SecurityLogEvent{{ID: "a_log_1", Source: "dns", Category: "dns", Message: "query evil.test"}},
	}, tokenA, &ingestResp)
	requireStatus(t, resp, http.StatusOK)
	if ingestResp.FindingsCreated != 1 {
		t.Fatalf("expected tenant A log rule to fire, got %+v", ingestResp)
	}

	// Verify Tenant B has zero open findings.
	resp, raw := env.doJSON(http.MethodGet, "/api/v1/findings?status=open", nil, "", map[string]string{
		"X-Workspace-ID": wsB,
	})
	requireStatus(t, resp, http.StatusOK)
	var bFindings struct {
		Findings []models.Finding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &bFindings); err != nil {
		t.Fatalf("decode tenant B findings: %v", err)
	}
	if len(bFindings.Findings) != 0 {
		t.Fatalf("tenant B unexpectedly received findings: %+v", bFindings.Findings)
	}
}

func TestLiveDetectionDisabledAndShadowRules(t *testing.T) {
	t.Parallel()
	env := newLiveDetectionTestEnv(t, nil)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	rulesYAML := []byte(`rules:
  - id: disabled-dns
    title: Disabled DNS Rule
    severity: critical
    source: logs
    enabled: false
    condition:
      field: source
      op: eq
      value: dns
  - id: shadow-dns
    title: Shadow DNS Rule
    severity: high
    source: logs
    condition:
      field: source
      op: eq
      value: dns
  - id: shadow-rt
    title: Shadow Runtime Rule
    severity: high
    source: runtime
    condition:
      field: comm
      op: eq
      value: shadowproc
`)
	shadowIDs := map[string]struct{}{
		"shadow-dns": {},
		"shadow-rt":  {},
	}
	if err := env.apiServer.SetLiveDetectionYAML(models.DefaultWorkspaceID, rulesYAML, shadowIDs); err != nil {
		t.Fatalf("SetLiveDetectionYAML: %v", err)
	}

	var beforeDetail api.HostDetailResponse
	resp := env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &beforeDetail)
	requireStatus(t, resp, http.StatusOK)

	var ingestResp struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
		"events": []models.SecurityLogEvent{{ID: "sh_log_1", Source: "dns", Category: "dns", Message: "query test.example"}},
	}, agentToken, &ingestResp)
	requireStatus(t, resp, http.StatusOK)
	if ingestResp.Accepted != 1 || ingestResp.FindingsCreated != 0 {
		t.Fatalf("shadow/disabled log rules must not create findings: %+v", ingestResp)
	}

	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{{ID: "sh_rt_1", Kind: models.RuntimeKindExec, PID: 12, UID: 1000, Comm: "shadowproc"}},
	}, agentToken, &ingestResp)
	requireStatus(t, resp, http.StatusOK)
	if ingestResp.Accepted != 1 || ingestResp.FindingsCreated != 0 {
		t.Fatalf("shadow runtime rule must not create findings: %+v", ingestResp)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) != 0 {
		t.Fatalf("expected 0 open findings for disabled/shadow rules, got %+v", findingsResp.Findings)
	}

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.PostureScore != beforeDetail.Host.PostureScore || detail.Host.FindingCounts != beforeDetail.Host.FindingCounts {
		t.Fatalf("shadow/disabled rules altered host posture: before=%+v after=%+v", beforeDetail.Host, detail.Host)
	}
	sigPage, err := env.store.PollSignals(t.Context(), store.SignalQuery{
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        store.SignalKindRuntimeDetected,
		HostID:      hostID,
		HasCursor:   true,
		AfterSeq:    0,
		Limit:       20,
	})
	if err != nil {
		t.Fatalf("PollSignals shadow: %v", err)
	}
	if len(sigPage.Records) != 0 {
		t.Fatalf("shadow runtime rule must not emit runtime signals: %+v", sigPage.Records)
	}

	var auditRes models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=detection.live.evaluate", nil, "", &auditRes)
	requireStatus(t, resp, http.StatusOK)
	if auditRes.Total != 2 {
		t.Fatalf("expected 2 shadow audit summaries (logs + runtime), got %d", auditRes.Total)
	}
	for _, ev := range auditRes.Events {
		if ev.Fields["outcome"] != "shadow" {
			t.Fatalf("expected outcome=shadow, got %q (msg=%q)", ev.Fields["outcome"], ev.Message)
		}
		if strings.Contains(ev.Message, "disabled-dns") {
			t.Fatalf("disabled rule appeared in shadow audit: %q", ev.Message)
		}
	}
}

func TestLiveDetectionBoundedWorkAndTruncation(t *testing.T) {
	t.Parallel()

	t.Run("match_budget_preserves_ingest", func(t *testing.T) {
		t.Parallel()
		env := newLiveDetectionTestEnv(t, nil)
		env.setupAdmin()
		_, agentToken := env.enrollHost()

		eng := detection.NewLiveEngine(detection.LiveEngineOptions{
			MaxMatchesPerEvent: 1,
			MaxMatchesPerBatch: 2,
		})
		rules := make([]detection.Rule, 4)
		for i := range rules {
			rules[i] = detection.Rule{
				ID:       fmt.Sprintf("cap-rule-%d", i),
				Title:    fmt.Sprintf("Cap Rule %d", i),
				Severity: models.SeverityMedium,
				Source:   detection.SourceLogs,
				Condition: detection.Condition{
					Field: "source",
					Op:    detection.OpEq,
					Value: "dns",
				},
			}
		}
		if err := eng.SetWorkspaceRules(models.DefaultWorkspaceID, rules, nil); err != nil {
			t.Fatalf("SetWorkspaceRules: %v", err)
		}
		env.apiServer.SetLiveDetectionEngine(eng)

		events := make([]models.SecurityLogEvent, 5)
		for i := range events {
			events[i] = models.SecurityLogEvent{
				ID:       fmt.Sprintf("cap_ev_%d", i),
				Source:   "dns",
				Category: "dns",
				Message:  "query cap.example",
			}
		}
		var ingestResp struct {
			Accepted        int `json:"accepted"`
			FindingsCreated int `json:"findings_created"`
		}
		resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, agentToken, &ingestResp)
		requireStatus(t, resp, http.StatusOK)
		if ingestResp.Accepted != 5 {
			t.Fatalf("log ingest must not be dropped on match_budget cap: %+v", ingestResp)
		}
		if ingestResp.FindingsCreated < 1 || ingestResp.FindingsCreated > 2 {
			t.Fatalf("expected bounded partial findings (1..2), got %d", ingestResp.FindingsCreated)
		}

		// All 5 raw log events must still be persisted in Parquet.
		var logsRes models.LogQueryResult
		resp = env.request(http.MethodGet, "/api/v1/logs?source=dns", nil, "", &logsRes)
		requireStatus(t, resp, http.StatusOK)
		if logsRes.Total != 5 {
			t.Fatalf("expected all 5 logs persisted despite truncation, got %d", logsRes.Total)
		}

		var auditRes models.LogQueryResult
		resp = env.request(http.MethodGet, "/api/v1/audit?action=detection.live.evaluate", nil, "", &auditRes)
		requireStatus(t, resp, http.StatusOK)
		if auditRes.Total != 1 || auditRes.Events[0].Fields["outcome"] != "truncated" || !strings.Contains(auditRes.Events[0].Message, "truncated=match_budget") {
			t.Fatalf("expected match_budget truncation audit, got %+v", auditRes.Events)
		}
	})

	t.Run("timeout_preserves_ingest", func(t *testing.T) {
		t.Parallel()
		env := newLiveDetectionTestEnv(t, nil)
		env.setupAdmin()
		_, agentToken := env.enrollHost()

		base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		var clockCalls atomic.Int64
		eng := detection.NewLiveEngine(detection.LiveEngineOptions{
			MaxBatchDuration: 20 * time.Millisecond,
			Now: func() time.Time {
				n := clockCalls.Add(1)
				if n <= 3 {
					return base.Add(time.Duration(n-1) * 5 * time.Millisecond)
				}
				return base.Add(100 * time.Millisecond)
			},
		})
		if err := eng.SetWorkspaceRules(models.DefaultWorkspaceID, []detection.Rule{
			{
				ID:       "timeout-dns",
				Title:    "Timeout DNS",
				Severity: models.SeverityHigh,
				Source:   detection.SourceLogs,
				Condition: detection.Condition{
					Field: "source",
					Op:    detection.OpEq,
					Value: "dns",
				},
			},
		}, nil); err != nil {
			t.Fatalf("SetWorkspaceRules: %v", err)
		}
		env.apiServer.SetLiveDetectionEngine(eng)

		events := make([]models.SecurityLogEvent, 6)
		for i := range events {
			events[i] = models.SecurityLogEvent{
				ID:       fmt.Sprintf("to_ev_%d", i),
				Source:   "dns",
				Category: "dns",
				Message:  "query slow.example",
			}
		}
		var ingestResp struct {
			Accepted        int `json:"accepted"`
			FindingsCreated int `json:"findings_created"`
		}
		resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, agentToken, &ingestResp)
		requireStatus(t, resp, http.StatusOK)
		if ingestResp.Accepted != 6 || ingestResp.FindingsCreated != 1 {
			t.Fatalf("timeout must preserve ingest and partial finding: %+v", ingestResp)
		}

		var logsRes models.LogQueryResult
		resp = env.request(http.MethodGet, "/api/v1/logs?source=dns", nil, "", &logsRes)
		requireStatus(t, resp, http.StatusOK)
		if logsRes.Total != 6 {
			t.Fatalf("expected all 6 logs persisted despite timeout, got %d", logsRes.Total)
		}

		var auditRes models.LogQueryResult
		resp = env.request(http.MethodGet, "/api/v1/audit?action=detection.live.evaluate", nil, "", &auditRes)
		requireStatus(t, resp, http.StatusOK)
		if auditRes.Total != 1 || auditRes.Events[0].Fields["outcome"] != "truncated" || !strings.Contains(auditRes.Events[0].Message, "truncated=timeout") {
			t.Fatalf("expected timeout truncation audit, got %+v", auditRes.Events)
		}
	})
}

type mockDetectionRuleStore struct {
	store.Store
	yamlByWorkspace map[string][]byte
	loads           atomic.Int32
}

func (m *mockDetectionRuleStore) GetWorkspaceDetectionRulesYAML(_ context.Context, workspaceID string) ([]byte, map[string]struct{}, error) {
	m.loads.Add(1)
	raw, ok := m.yamlByWorkspace[workspaceID]
	if !ok {
		return nil, nil, store.ErrNotFound
	}
	return raw, nil, nil
}

func TestLiveDetectionOptionalStoreLoader(t *testing.T) {
	t.Parallel()
	var loader *mockDetectionRuleStore
	env := newLiveDetectionTestEnv(t, func(base store.Store) store.Store {
		loader = &mockDetectionRuleStore{
			Store: base,
			yamlByWorkspace: map[string][]byte{
				models.DefaultWorkspaceID: []byte(`rules:
  - id: store-loaded-suricata
    title: Store Loaded Suricata Rule
    severity: high
    source: logs
    condition:
      field: source
      op: eq
      value: suricata
`),
			},
		}
		return loader
	})
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	for i := 0; i < 2; i++ {
		var ingestResp struct {
			Accepted        int `json:"accepted"`
			FindingsCreated int `json:"findings_created"`
		}
		resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
			"events": []models.SecurityLogEvent{{ID: fmt.Sprintf("sl_%d", i), Source: "suricata", Category: "suricata_alert", Message: "alert"}},
		}, agentToken, &ingestResp)
		requireStatus(t, resp, http.StatusOK)
		if ingestResp.Accepted != 1 || ingestResp.FindingsCreated != 1 {
			t.Fatalf("batch %d unexpected response: %+v", i, ingestResp)
		}
	}
	if got := loader.loads.Load(); got != 1 {
		t.Fatalf("store rule loader called %d times, want 1 (cached)", got)
	}
}

type failOnceUpsertStore struct {
	store.Store
	failed atomic.Bool
}

func (f *failOnceUpsertStore) UpsertFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error) {
	if f.failed.CompareAndSwap(false, true) {
		return nil, errors.New("transient upsert failure")
	}
	return f.Store.UpsertFindings(ctx, workspaceID, hostID, findings, now)
}

func TestLiveDetectionRuntimeRetryPreservesCustomFindingAndAuditsPrincipal(t *testing.T) {
	t.Parallel()
	var failStore *failOnceUpsertStore
	env := newLiveDetectionTestEnv(t, func(base store.Store) store.Store {
		failStore = &failOnceUpsertStore{Store: base}
		return failStore
	})
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	rulesYAML := []byte(`rules:
  - id: rt-retry-custom
    title: Custom Runtime Retry Rule
    severity: high
    source: runtime
    condition:
      field: comm
      op: eq
      value: retryproc
`)
	if err := env.apiServer.SetLiveDetectionYAML(models.DefaultWorkspaceID, rulesYAML, nil); err != nil {
		t.Fatalf("SetLiveDetectionYAML: %v", err)
	}

	batch := map[string]any{
		"events": []models.RuntimeEvent{{
			ID:         "rte_retry_custom_1",
			Kind:       models.RuntimeKindExec,
			PID:        4242,
			UID:        1000,
			Comm:       "retryproc",
			Exe:        "/usr/local/bin/retryproc",
			SensorMode: models.RuntimeModeCoreEBPF,
		}},
	}

	// First attempt fails transiently in UpsertFindings -> 500, no audit recorded yet.
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", batch, agentToken, nil)
	requireStatus(t, resp, http.StatusInternalServerError)

	var auditBefore models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=detection.live.evaluate", nil, "", &auditBefore)
	requireStatus(t, resp, http.StatusOK)
	if auditBefore.Total != 0 {
		t.Fatalf("expected 0 audit events after failed UpsertFindings, got %d", auditBefore.Total)
	}

	// Retry with same event ID must NOT drop the custom finding as duplicate.
	var retryResp struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
		Duplicates      int `json:"duplicates"`
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", batch, agentToken, &retryResp)
	requireStatus(t, resp, http.StatusOK)
	if retryResp.FindingsCreated != 1 || retryResp.Duplicates != 0 {
		t.Fatalf("retry response = %+v, want findings_created=1 duplicates=0", retryResp)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?host_id="+hostID+"&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	found := false
	for _, f := range findingsResp.Findings {
		if f.RuleID == "custom:rt-retry-custom" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("custom runtime finding lost on retry: %+v", findingsResp.Findings)
	}

	var auditAfter models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=detection.live.evaluate", nil, "", &auditAfter)
	requireStatus(t, resp, http.StatusOK)
	if auditAfter.Total != 1 || auditAfter.Events[0].Fields["actor_type"] != "agent" {
		t.Fatalf("expected 1 agent-attributed live audit event after retry, got %+v", auditAfter.Events)
	}
}

func TestLiveDetectionRuntimeMixedRetryMergesEvidenceAndAuditCounts(t *testing.T) {
	t.Parallel()
	var failStore *failOnceUpsertStore
	env := newLiveDetectionTestEnv(t, func(base store.Store) store.Store {
		failStore = &failOnceUpsertStore{Store: base}
		return failStore
	})
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	rulesYAML := []byte(`rules:
  - id: custom:shared-rt
    title: Shared Runtime Rule
    severity: high
    source: runtime
    condition:
      field: comm
      op: eq
      value: sharedproc
  - id: second-shared-rt
    title: Second Shared Runtime Rule
    severity: high
    source: runtime
    condition:
      field: comm
      op: eq
      value: sharedproc
  - id: fresh-rt
    title: Fresh Runtime Rule
    severity: high
    source: runtime
    condition:
      field: comm
      op: eq
      value: freshproc
`)
	if err := env.apiServer.SetLiveDetectionYAML(models.DefaultWorkspaceID, rulesYAML, nil); err != nil {
		t.Fatalf("SetLiveDetectionYAML: %v", err)
	}

	evA := models.RuntimeEvent{ID: "rte_mix_a", Kind: models.RuntimeKindExec, PID: 101, UID: 1000, Comm: "sharedproc", Exe: "/bin/sharedproc", SensorMode: models.RuntimeModeCoreEBPF}
	evB := models.RuntimeEvent{ID: "rte_mix_b", Kind: models.RuntimeKindExec, PID: 102, UID: 1000, Comm: "sharedproc", Exe: "/bin/sharedproc", SensorMode: models.RuntimeModeCoreEBPF}
	evC := models.RuntimeEvent{ID: "rte_mix_c", Kind: models.RuntimeKindExec, PID: 103, UID: 1000, Comm: "freshproc", Exe: "/bin/freshproc", SensorMode: models.RuntimeModeCoreEBPF}

	// First attempt with [A] fails transiently in UpsertFindings.
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []models.RuntimeEvent{evA}}, agentToken, nil)
	requireStatus(t, resp, http.StatusInternalServerError)

	// Retry with [A, B, C]: A replays 2 rules, B matches both shared rules, C matches fresh-rt.
	var retryResp struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []models.RuntimeEvent{evA, evB, evC}}, agentToken, &retryResp)
	requireStatus(t, resp, http.StatusOK)
	if retryResp.FindingsCreated != 3 {
		t.Fatalf("mixed retry findings_created = %d, want 3", retryResp.FindingsCreated)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?host_id="+hostID+"&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	var sharedFinding *models.Finding
	for i := range findingsResp.Findings {
		if findingsResp.Findings[i].RuleID == "custom:shared-rt" {
			sharedFinding = &findingsResp.Findings[i]
		}
	}
	if sharedFinding == nil {
		t.Fatalf("missing custom:shared-rt finding: %+v", findingsResp.Findings)
	}
	if got := sharedFinding.Evidence["match_count"]; got != float64(2) {
		t.Fatalf("shared-rt match_count = %v, want 2", got)
	}
	rawIDs, _ := sharedFinding.Evidence["event_ids"].([]any)
	if len(rawIDs) != 2 {
		t.Fatalf("shared-rt event_ids = %v, want 2 entries (A and B)", rawIDs)
	}

	var auditRes models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=detection.live.evaluate", nil, "", &auditRes)
	requireStatus(t, resp, http.StatusOK)
	if auditRes.Total != 1 {
		t.Fatalf("expected 1 audit event, got %d", auditRes.Total)
	}
	msg := auditRes.Events[0].Message
	if !strings.Contains(msg, "evaluated 3 runtime event(s)") || !strings.Contains(msg, "active=5") || !strings.Contains(msg, "custom:shared-rt:2") || !strings.Contains(msg, "second-shared-rt:2") || !strings.Contains(msg, "fresh-rt:1") {
		t.Fatalf("audit message incorrect for prefixed/multi-rule mixed retry: %q", msg)
	}
}
