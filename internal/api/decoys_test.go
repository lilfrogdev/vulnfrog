package api_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	decoysPath      = "/api/v1/decoys/integrations"
	decoyEventsPath = "/api/v1/decoys/events"
)

func createDecoy(t *testing.T, env *testEnv, key string, body map[string]any) (models.DecoyIntegration, string) {
	t.Helper()
	resp, raw := env.rawRequest(http.MethodPost, decoysPath, body, key)
	requireStatus(t, resp, http.StatusCreated)
	var result map[string]json.RawMessage
	var d models.DecoyIntegration
	var credential string
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") || bytes.Contains(raw, []byte("token_hash")) ||
		json.Unmarshal(raw, &result) != nil || json.Unmarshal(result["integration"], &d) != nil || json.Unmarshal(result["token"], &credential) != nil {
		t.Fatal("unsafe or invalid creation response")
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(credential, "vfd_"))
	if !strings.HasPrefix(credential, "vfd_") || err != nil || len(decoded) < 16 || d.ID == "" || d.TokenPrefix != credential[:12] {
		t.Fatal("invalid decoy credential format")
	}
	stored, err := env.store.GetDecoyIntegration(t.Context(), models.DefaultWorkspaceID, d.ID)
	if err != nil || stored.TokenHash != env.auth.HashToken(credential) || stored.HostID != body["host_id"] {
		t.Fatal("incorrect stored credential or binding")
	}
	return d, credential
}

func TestDecoyManagementRBACAndAudit(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agent := env.enrollHost()
	reader := env.createScopedKey(t, "reader", []string{models.PermComplianceRead})
	policy := env.createScopedKey(t, "policy", []string{models.PermCompliancePolicy})
	ctx := t.Context()
	const ws, other = models.DefaultWorkspaceID, "ws_other"
	if err := env.store.EnsureWorkspace(ctx, models.Workspace{ID: other, Name: other}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.UpsertHost(ctx, models.Host{ID: "other-host", WorkspaceID: other, Hostname: "other"}); err != nil {
		t.Fatal(err)
	}
	_, foreign, err := env.auth.CreateAPIKey(ctx, other, "foreign", []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"name": "sensor", "host_id": hostID}
	requireStatus(t, env.request("POST", decoysPath, body, reader, nil), 403)
	requireStatus(t, env.request("GET", decoysPath, nil, policy, nil), 403)
	for _, bad := range []map[string]any{
		{"name": "sensor"}, {"name": "sensor", "host_id": "other-host"}, {"name": "  ", "host_id": hostID}, {"name": strings.Repeat("x", 129), "host_id": hostID},
		{"name": "sensor", "host_id": hostID, "max_events_per_minute": 0}, {"name": "sensor", "host_id": hostID, "max_events_per_minute": 1001},
	} {
		requireStatus(t, env.request("POST", decoysPath, bad, policy, nil), 400)
	}
	before, err := env.store.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	d, credential := createDecoy(t, env.testEnv, policy, body)
	if d.MaxEventsPerMinute != 60 || !d.Enabled || d.WorkspaceID != ws || d.CreatedBy == "" {
		t.Fatal("incorrect create defaults")
	}
	requireStatus(t, env.request("POST", decoysPath, body, policy, nil), 409)
	item := decoysPath + "/" + d.ID
	for _, path := range []string{decoysPath, item} {
		resp, raw := env.rawRequest("GET", path, nil, reader)
		requireStatus(t, resp, 200)
		if !bytes.Contains(raw, []byte(d.ID)) || bytes.Contains(raw, []byte("token_hash")) || bytes.Contains(raw, []byte(credential)) || bytes.Contains(raw, []byte(env.auth.HashToken(credential))) {
			t.Fatal("unexpected integration projection")
		}
	}
	var list struct{ Integrations []models.DecoyIntegration }
	requireStatus(t, env.request("GET", decoysPath, nil, foreign, &list), 200)
	if len(list.Integrations) != 0 {
		t.Fatal("foreign workspace listed integration")
	}
	requireStatus(t, env.request("GET", item, nil, foreign, nil), 404)
	for _, method := range []string{"PATCH", "DELETE"} {
		requireStatus(t, env.request(method, item, body, foreign, nil), 404)
		requireStatus(t, env.request(method, item, body, reader, nil), 403)
	}
	requireStatus(t, env.request("PATCH", item, map[string]any{"host_id": "other-host"}, policy, nil), 400)
	var patch struct{ Integration models.DecoyIntegration }
	requireStatus(t, env.request("PATCH", item, map[string]any{"name": "updated", "enabled": false, "max_events_per_minute": 3}, policy, &patch), 200)
	if patch.Integration.Enabled || patch.Integration.Name != "updated" || patch.Integration.MaxEventsPerMinute != 3 {
		t.Fatal("patch not applied")
	}
	for _, token := range []string{"", agent, policy, "vfo_unsupported", "vfd_unknown", credential} {
		requireStatus(t, env.request("POST", decoyEventsPath, map[string]any{}, token, nil), 401)
	}
	requireStatus(t, env.request("DELETE", item, nil, policy, nil), 200)
	requireStatus(t, env.request("GET", item, nil, reader, nil), 404)
	requireStatus(t, env.request("POST", decoyEventsPath, map[string]any{}, credential, nil), 401)
	after, err := env.store.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil || after.HeadSeq != before.HeadSeq+3 {
		t.Fatalf("governance head=%d want %d err=%v", after.HeadSeq, before.HeadSeq+3, err)
	}
	logs, err := env.logStore.Query(ctx, ws, models.LogQuery{Source: "audit", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(logs.Events)
	if err != nil || bytes.Contains(encoded, []byte(credential)) || bytes.Contains(encoded, []byte(env.auth.HashToken(credential))) {
		t.Fatal("credential in audit log")
	}
	for _, op := range []string{"create", "update", "delete"} {
		if !bytes.Contains(encoded, []byte("decoy_integration."+op)) {
			t.Errorf("missing %s audit", op)
		}
	}
}

func TestDecoyEventProvenanceReplayAndCorroboration(t *testing.T) {
	t.Parallel()
	logs, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	fixture := newHostTokenEnv(t, func(o *api.Options) { o.LogStore = logs })
	defer fixture.srv.WaitBackground()
	env := fixture.testEnv
	hostID, _ := env.enrollHost()
	ctx := t.Context()
	const ws = models.DefaultWorkspaceID
	d, credential := createDecoy(t, env, "", map[string]any{"name": "sensor", "host_id": hostID, "max_events_per_minute": 2})
	now := fixture.clock.Now()
	for _, bad := range []map[string]any{
		{"nonce": "nonce001"}, {"nonce": "nonce001", "timestamp": now.Add(-5*time.Minute - time.Nanosecond)},
		{"nonce": "nonce001", "timestamp": now.Add(2*time.Minute + time.Nanosecond)}, {"timestamp": now},
		{"nonce": "short", "timestamp": now}, {"nonce": "nonce 001", "timestamp": now}, {"nonce": "bad\x7fvalue", "timestamp": now},
		{"nonce": "nonascii界", "timestamp": now}, {"nonce": strings.Repeat("a", 129), "timestamp": now},
	} {
		requireStatus(t, env.request("POST", decoyEventsPath, bad, credential, nil), 400)
	}
	for _, key := range []string{"workspace_id", "host_id"} {
		requireStatus(t, env.request("POST", decoyEventsPath, map[string]any{"nonce": "nonce001", "timestamp": now, key: "forged"}, credential, nil), 403)
	}
	requireStatus(t, env.request("POST", decoyEventsPath, map[string]any{"message": strings.Repeat("a", 64<<10)}, credential, nil), 413)
	seed := func(fingerprint, source string, when time.Time) string {
		t.Helper()
		findings, err := env.store.UpsertFindings(ctx, ws, hostID, []models.Finding{{
			RuleID: "runtime-check", Fingerprint: fingerprint, Category: models.CategoryRuntime, Severity: models.SeverityMedium, Evidence: map[string]any{"source": source},
		}}, when)
		if err != nil {
			t.Fatal(err)
		}
		return findings[0].ID
	}
	seed("old", "runtime", now.Add(-16*time.Minute))
	seed("prior-external", "external_decoy", now)
	event := map[string]any{
		"timestamp": now.Add(-5 * time.Minute), "nonce": "nonce001", "host_id": hostID, "workspace_id": ws, "decoy_key": "file-a",
		"source": "ebpf", "hostname": "fake", "message": "trigger " + credential + " PASSWORD=leaked", "actor": "vfk_actorleak",
		"fields": map[string]string{
			"provenance": "ebpf", "integration_id": "fake", "corroboration_required": "false",
			"native_canary": "true", "attack_chain_eligible": "true", "rule_id": ebpf.RuleCanaryAccess,
			"password": "fieldleak", "url": "https://u:passleak@example.org/?token=urlleak",
		},
	}
	post := func(nonce string, corroborated, dedup bool) string {
		t.Helper()
		event["nonce"] = nonce
		var result map[string]any
		requireStatus(t, env.request("POST", decoyEventsPath, event, credential, &result), 200)
		if result["accepted"] != true || result["source"] != "external_decoy" || result["rule_id"] != "external-decoy-alert" || result["corroboration_required"] != true ||
			result["corroborated"] != corroborated || result["deduplicated"] != dedup || result["event_id"] == "" {
			t.Fatalf("unexpected event response %+v", result)
		}
		f, err := env.store.GetFinding(ctx, ws, result["finding_id"].(string))
		if err != nil || f.HostID != hostID || f.Fingerprint != "external_decoy:"+d.ID+":"+hostID+":file-a" || f.RuleID != models.RuleExternalDecoyAlert ||
			f.RuleID == ebpf.RuleCanaryAccess || f.Category != models.CategoryLogs || f.Evidence["native_canary"] != false || f.Evidence["corroboration_required"] != true ||
			f.Evidence["corroborated"] != corroborated || f.Evidence["attack_chain_eligible"] != corroborated || f.Evidence["source"] != "external_decoy" || f.Evidence["event_id"] != result["event_id"] {
			t.Fatalf("incorrect decoy finding provenance, err=%v", err)
		}
		return f.ID
	}
	findingID := post("nonce001", false, false)
	resp, raw := env.rawRequest("POST", decoyEventsPath, event, credential)
	requireStatus(t, resp, 409)
	if !bytes.Contains(raw, []byte("replay detected")) {
		t.Fatal("missing replay error")
	}
	fixture.clock.Advance(20 * time.Second)
	event["timestamp"] = fixture.clock.Now().Add(2 * time.Minute)
	if post("nonce002", false, true) != findingID {
		t.Fatal("duplicate finding")
	}
	event["nonce"] = "nonce003"
	resp = env.request("POST", decoyEventsPath, event, credential, nil)
	requireStatus(t, resp, 429)
	if resp.Header.Get("Retry-After") != "40" {
		t.Fatalf("retry-after=%q", resp.Header.Get("Retry-After"))
	}
	fixture.clock.Advance(40 * time.Second)
	nativeID := seed("recent", "runtime", fixture.clock.Now())
	if post("nonce003", true, true) != findingID {
		t.Fatal("corroboration changed finding identity")
	}
	found, err := env.store.ListFindings(ctx, ws, store.FindingFilter{HostID: hostID, RuleID: models.RuleExternalDecoyAlert})
	if err != nil || len(found) != 1 {
		t.Fatalf("findings=%d err=%v", len(found), err)
	}
	ids := found[0].Evidence["corroborating_finding_ids"].([]any)
	if len(ids) != 1 || ids[0] != nativeID {
		t.Fatalf("wrong corroboration %v", ids)
	}
	fixture.clock.Advance(16 * time.Minute)
	event["timestamp"] = fixture.clock.Now()
	if post("nonce001", false, false) != findingID {
		t.Fatal("quiet interval changed finding identity")
	}
	stored, err := env.store.GetDecoyIntegration(ctx, ws, d.ID)
	if err != nil || stored.LastEventAt == nil || !stored.LastEventAt.Equal(fixture.clock.Now()) {
		t.Fatal("last event time not updated")
	}
	events, err := logs.Query(ctx, ws, models.LogQuery{Source: "external_decoy", HostID: hostID, Limit: 10})
	if err != nil || len(events.Events) != 4 {
		t.Fatalf("stored events=%d err=%v", len(events.Events), err)
	}
	for _, ev := range events.Events {
		if ev.Hostname != "prod-1" || ev.WorkspaceID != ws || ev.Fields["provenance"] != "external_decoy" || ev.Fields["integration_id"] != d.ID || ev.Fields["corroboration_required"] != "true" ||
			ev.Fields["native_canary"] != "" || ev.Fields["attack_chain_eligible"] != "" || ev.Fields["rule_id"] != "" ||
			ev.Fields["password"] != secret.RedactedValue || ev.Actor != secret.RedactedValue {
			t.Fatal("incorrect Parquet attribution or redaction")
		}
	}
	data, err := json.Marshal([]any{events.Events, found})
	if err != nil || bytes.Contains(data, []byte("leak")) || bytes.Contains(data, []byte(credential)) || bytes.Contains(data, []byte("nonce00")) {
		t.Fatal("secret or nonce retained in stored evidence")
	}

	// Verify >64 custom fields respect ingest.MaxFieldsPerEvent and carried-forward FIM cannot corroborate.
	carriedID := "fnd_carried_fim"
	if _, err := env.store.UpsertFindings(ctx, ws, hostID, []models.Finding{{
		ID: carriedID, WorkspaceID: ws, HostID: hostID, Hostname: "prod-1",
		Fingerprint: "fim:carried", RuleID: "fim-modified", Category: models.CategoryFIM,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Carried FIM",
		Evidence: map[string]any{"evidence_carried_forward": true},
	}, {
		ID: "fnd_stale_obs_fim", WorkspaceID: ws, HostID: hostID, Hostname: "prod-1",
		Fingerprint: "fim:stale-obs", RuleID: "fim-modified", Category: models.CategoryFIM,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Stale Observed FIM",
		Evidence: map[string]any{"evidence_observed_at": fixture.clock.Now().Add(-20 * time.Minute).UTC().Format(time.RFC3339Nano)},
	}}, fixture.clock.Now()); err != nil {
		t.Fatalf("seed carried FIM finding: %v", err)
	}
	manyFields := make(map[string]string, 70)
	for i := 0; i < 70; i++ {
		manyFields[fmt.Sprintf("custom_%02d", i)] = "val"
	}
	capEvent := map[string]any{
		"nonce": "nonce_cap_01", "timestamp": fixture.clock.Now(), "decoy_key": "file-cap",
		"message": "many fields", "fields": manyFields,
	}
	var capRes map[string]any
	requireStatus(t, env.request("POST", decoyEventsPath, capEvent, credential, &capRes), 200)
	if capRes["corroborated"] != false {
		t.Fatalf("carried-forward FIM falsely corroborated decoy: %+v", capRes)
	}
	capLogs, err := logs.Query(ctx, ws, models.LogQuery{Source: "external_decoy", HostID: hostID, Limit: 20})
	if err != nil {
		t.Fatalf("query decoy logs: %v", err)
	}
	checkedCap := false
	for _, ev := range capLogs.Events {
		if ev.ID == capRes["event_id"] {
			checkedCap = true
			if len(ev.Fields) > 64 || ev.Fields["provenance"] != "external_decoy" || ev.Fields["integration_id"] != d.ID {
				t.Fatalf("field cap or provenance violated: len=%d fields=%+v", len(ev.Fields), ev.Fields)
			}
		}
	}
	if !checkedCap {
		t.Fatal("stored cap event not found in log store")
	}
}
