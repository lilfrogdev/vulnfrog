package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

func laneTool(t *testing.T, s *Server, token, name string, args map[string]any) map[string]any {
	t.Helper()
	result, text, failed := callTool(t, s, token, name, args)
	if failed {
		t.Fatalf("%s failed: %s", name, text)
	}
	return result
}

func laneReject(t *testing.T, s *Server, token, name string, args map[string]any, want string) {
	t.Helper()
	_, text, failed := callTool(t, s, token, name, args)
	if !failed || !strings.Contains(text, want) {
		t.Fatalf("%s got %q, expected error containing %q", name, text, want)
	}
}

func TestLane4ToolAuthorization(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	if got := len(s.toolList()); got != 48 {
		t.Fatalf("MCP tool count = %d, want 48", got)
	}
	ctx := t.Context()
	ws := models.DefaultWorkspaceID
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "elsewhere", Name: "Elsewhere"}); err != nil {
		t.Fatal(err)
	}
	seedCaseResourceFixture(t, st, ws, "host-a", "case-a", "finding-a", models.CategoryExposure)
	bound := mintCaseTokenForTest(t, st, a, ws, "case-a", "whk_lane", "", models.WebhookDelegatorDeclarative, "", "")
	principal, err := a.VerifyOAuthToken(ctx, bound)
	if err != nil || !principal.IsCaseToken() {
		t.Fatalf("case token: %v", err)
	}
	denied := createKey(t, a, "hosts only", models.PermHostsRead)
	admin := createKey(t, a, "lane admin", auth.ScopeAdmin)
	for _, name := range []string{
		"list_cases", "get_case", "update_case", "link_case_change",
		"list_k8s_clusters", "get_k8s_posture", "get_k8s_attack_paths", "list_oci_images", "get_oci_image_findings",
		"list_risk_acceptances", "create_risk_acceptance", "revoke_risk_acceptance",
	} {
		t.Run(name, func(t *testing.T) {
			tool, ok := s.tools[name]
			if !ok {
				t.Fatalf("missing tool %s", name)
			}
			laneReject(t, s, denied, name, map[string]any{}, "forbidden: missing permission")
			laneReject(t, s, admin, name, map[string]any{"workspace": "elsewhere"}, "forbidden: unauthorized workspace")
			laneReject(t, s, admin, name, map[string]any{"workspace_id": "elsewhere"}, "unknown field")
			laneReject(t, s, admin, name, map[string]any{"unused": strings.Repeat("a", 17<<10)}, "oversized")
			env := decodeEnvelope(t, rpc(t, s, bound, "tools/call", map[string]any{"name": name, "arguments": map[string]any{}}))
			if env.Error == nil || env.Error.Code != errCodeForbidden {
				t.Fatalf("case token response: %+v", env)
			}
			for _, p := range []*auth.Principal{nil, principal, {ID: "no-workspace"}} {
				if _, err := tool.run(ctx, p, json.RawMessage("{}")); !errors.Is(err, auth.ErrForbidden) {
					t.Fatalf("handler bypass: %v", err)
				}
			}
		})
	}
}

func requireCaseWebhook(t *testing.T, st store.OutboxStore, caseID, hostID, event string, version int64) {
	t.Helper()
	items, err := st.ClaimPendingDeliveriesByKinds(t.Context(), []string{models.DeliveryKindCaseWebhook}, time.Now().UTC(), time.Minute, 2)
	if err != nil || len(items) != 1 {
		t.Fatalf("pending case webhooks = %d, err = %v", len(items), err)
	}
	item := items[0]
	var payload webhooks.CaseEventPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("case_event:%s:%s:%d", caseID, event, version)
	if item.WorkspaceID != models.DefaultWorkspaceID || item.DedupeKey != want || payload.CaseID != caseID || payload.HostID != hostID || payload.EventType != event {
		t.Fatalf("unexpected case webhook: %+v", item)
	}
}

func TestLane4ProjectedCases(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	ctx := t.Context()
	ws := models.DefaultWorkspaceID
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "elsewhere", Name: "Elsewhere"}); err != nil {
		t.Fatal(err)
	}
	seedCaseResourceFixture(t, st, "elsewhere", "host-foreign", "case-foreign", "finding-foreign", models.CategoryExposure)
	seedCasesWithFindings(t, st, ws, "host-a", []string{"case-a", "case-b", "case-c"}, map[string][]models.Finding{
		"case-a": {{ID: "public", Category: models.CategoryExposure, Severity: models.SeverityHigh}, {ID: "hidden", Category: models.CategoryCompliance, Severity: models.SeverityCritical}},
		"case-b": {{ID: "private", Category: models.CategoryCompliance}},
		"case-c": {{ID: "public2", Category: models.CategoryExposure, Severity: models.SeverityHigh}},
	})
	reader := createKey(t, a, "limited", models.PermFindingsRead, models.PermFindingsSuppress, models.PermCasesLinkChange)
	listArgs := map[string]any{"host_id": "host-a", "state": "open", "kind": "package", "severity": "high", "limit": 1, "workspace": ws}
	got := laneTool(t, s, reader, "list_cases", listArgs)
	if items := asSlice(t, got["cases"]); len(items) != 1 || asMap(t, items[0])["id"] != "case-a" || got["next_cursor"] != "case-a" {
		t.Fatalf("first page: %+v", got)
	}
	listArgs["cursor"] = got["next_cursor"]
	got = laneTool(t, s, reader, "list_cases", listArgs)
	if items := asSlice(t, got["cases"]); len(items) != 1 || asMap(t, items[0])["id"] != "case-c" || got["next_cursor"] != "" {
		t.Fatalf("next page: %+v", got)
	}
	limited := laneTool(t, s, reader, "get_case", map[string]any{"case_id": "case-a"})
	if items := asSlice(t, limited["findings"]); len(items) != 1 || asMap(t, items[0])["id"] != "public" || asMap(t, limited["case"])["severity"] != "high" || limited["proofs"] != nil {
		t.Fatalf("case projection: %+v", limited)
	}
	for _, id := range []string{"case-b", "case-foreign"} {
		laneReject(t, s, reader, "get_case", map[string]any{"case_id": id}, "not found")
		laneReject(t, s, reader, "update_case", map[string]any{"case_id": id, "action": "acknowledge", "expected_case_version": 1}, "not found")
	}
	laneReject(t, s, reader, "list_cases", map[string]any{"limit": 0}, "limit")
	laneReject(t, s, reader, "list_cases", map[string]any{"limit": 101}, "limit")
	laneReject(t, s, reader, "list_cases", map[string]any{"state": "unknown"}, "invalid")
	laneReject(t, s, reader, "update_case", map[string]any{"case_id": "case-a", "action": "resolve", "reason": "test", "resolution_kind": "verified", "expected_case_version": 1}, "resolution_kind")
	laneReject(t, s, reader, "update_case", map[string]any{"case_id": "case-a", "action": "acknowledge", "notes": "x\ny", "expected_case_version": 1}, "notes")
	laneReject(t, s, reader, "update_case", map[string]any{"case_id": "case-a", "action": "accept_risk", "reason": strings.Repeat("界", 1025), "expected_case_version": 1}, "reason")
	for _, until := range []time.Time{time.Now().Add(-time.Hour), time.Now().Add(366 * 24 * time.Hour)} {
		laneReject(t, s, reader, "update_case", map[string]any{"case_id": "case-a", "action": "accept_risk", "notes": "exception", "accepted_until": until, "expected_case_version": 1}, "accepted_until")
	}
	accepted := laneTool(t, s, reader, "update_case", map[string]any{"case_id": "case-a", "action": "accept_risk", "reason": "time bound", "accepted_until_ms": time.Now().Add(time.Hour).UnixMilli(), "expected_case_version": 1})
	if c := asMap(t, accepted["case"]); c["state"] != "accepted_risk" || c["severity"] != "high" || c["active_finding_count"] != float64(1) {
		t.Fatalf("risk projection: %+v", c)
	}
	requireCaseWebhook(t, st, "case-a", "host-a", models.WebhookEventCaseResolved, 2)
	chain, err := st.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil || chain.HeadSeq != 1 {
		t.Fatalf("missing durable case audit without log backend: %+v err=%v", chain, err)
	}
}

func TestLane4MutationAuditAndIdempotency(t *testing.T) {
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ls.Close()
	s, st, a := newTestServerWithLogStore(t, ls)
	defer s.Close()
	ctx := t.Context()
	ws := models.DefaultWorkspaceID
	admin := createKey(t, a, "administrator", auth.ScopeAdmin)
	restricted := createKey(t, a, "limited", models.PermFindingsRead, models.PermFindingsSuppress)
	host, _ := seedHost(t, st)
	host.Revision = 1
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	seedCasesWithFindings(t, st, ws, host.ID, []string{"case-link", "case-risk", "case-hidden"}, map[string][]models.Finding{
		"case-link":   {{ID: "finding-link", Category: models.CategoryCVE, Evidence: map[string]any{"package": "openssl", "version": "1.0", "fixed_version": "2.0"}}},
		"case-risk":   {{ID: "finding-risk", Category: models.CategoryExposure}},
		"case-hidden": {{ID: "finding-hidden", Category: models.CategoryCompliance}},
	})
	ack := laneTool(t, s, admin, "update_case", map[string]any{"case_id": "case-link", "action": "acknowledge", "expected_case_version": 1, "notes": "triaging"})
	if c := asMap(t, ack["case"]); c["state"] != "investigating" || c["version"] != float64(2) {
		t.Fatalf("acknowledge: %+v", c)
	}
	requireCaseWebhook(t, st, "case-link", host.ID, models.WebhookEventCaseAcknowledged, 2)
	change := map[string]any{"case_id": "case-link", "phase": "proposed", "kind": "commit", "repository_ref": "team/repo", "change_ref": "42", "commit_digest": "sha256:" + strings.Repeat("b", 64), "expected_case_version": 2, "idempotency_key": "link-42"}
	first := laneTool(t, s, admin, "link_case_change", change)
	retry := laneTool(t, s, admin, "link_case_change", change)
	if first["idempotent"] != false || retry["idempotent"] != true || first["change_id"] != retry["change_id"] || retry["case_version"] != float64(3) {
		t.Fatalf("retry first=%+v second=%+v", first, retry)
	}
	bad := maps.Clone(change)
	bad["change_ref"] = "43"
	laneReject(t, s, admin, "link_case_change", bad, "idempotency key conflict")
	for _, key := range []string{"", strings.Repeat("x", 129), "bad\nkey"} {
		bad["idempotency_key"] = key
		laneReject(t, s, admin, "link_case_change", bad, "idempotency_key")
	}
	change["phase"], change["idempotency_key"], change["expected_case_version"] = "deployed", "deploy-42", 3
	before, err := st.GetHostCaseState(ctx, ws, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	deployed := laneTool(t, s, admin, "link_case_change", change)
	after, err := st.GetHostCaseState(ctx, ws, host.ID)
	if err != nil || after.EvidenceEpoch == "" || after.EvidenceEpoch == before.EvidenceEpoch {
		t.Fatalf("evidence epoch did not advance: %v", err)
	}
	ch, err := st.GetCaseChange(ctx, ws, deployed["change_id"].(string))
	if err != nil || ch.DeployedMs == nil || ch.PredicateVersion == nil || !strings.Contains(ch.PredicatesJSON, "finding-link") || ch.BaselineSnapshotID != host.LatestSnapshotID || len(ch.RequestHash) != 32 {
		t.Fatalf("deployed change=%+v err=%v", ch, err)
	}
	detail := laneTool(t, s, admin, "get_case", map[string]any{"case_id": "case-link"})
	if len(asSlice(t, detail["changes"])) != 2 || len(asSlice(t, detail["proofs"])) != 0 {
		t.Fatalf("detail=%+v", detail)
	}
	bound := mintCaseTokenForTest(t, st, a, ws, "case-link", "whk_resolve", "", models.WebhookDelegatorDeclarative, "", "")
	if _, err := a.VerifyOAuthToken(ctx, bound); err != nil {
		t.Fatal(err)
	}
	resolved := laneTool(t, s, admin, "update_case", map[string]any{"case_id": "case-link", "action": "resolve", "resolution_kind": "manual", "reason": "verified independently", "expected_case_version": deployed["case_version"]})
	if c := asMap(t, resolved["case"]); c["state"] != "closed" || c["resolution_kind"] != "manual" {
		t.Fatalf("resolution=%+v", c)
	}
	requireCaseWebhook(t, st, "case-link", host.ID, models.WebhookEventCaseResolved, 5)
	if stored, err := st.GetOAuthTokenByAccessHash(ctx, a.HashToken(bound)); err != nil || stored.RevokedAt == nil {
		t.Fatalf("missing revocation timestamp: %v", err)
	}
	if _, err := a.VerifyOAuthToken(ctx, bound); err == nil {
		t.Fatal("case token valid after resolution")
	}
	risk := map[string]any{"target_type": "finding", "target_value": "finding-hidden", "host_id": host.ID, "owner": "team", "justification": "time limited exception", "vex_status": "affected", "expires_at": time.Now().Add(time.Hour)}
	laneReject(t, s, restricted, "create_risk_acceptance", risk, "no matching findings")
	risk["target_value"] = "finding-risk"
	invalid := maps.Clone(risk)
	invalid["expires_at"] = time.Now().Add(-time.Hour)
	laneReject(t, s, restricted, "create_risk_acceptance", invalid, "future")
	created := laneTool(t, s, restricted, "create_risk_acceptance", risk)
	acceptID := created["id"].(string)
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "outside", Name: "Outside"}); err != nil {
		t.Fatal(err)
	}
	_, foreign, err := a.CreateAPIKey(ctx, "outside", "foreign", []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	laneReject(t, s, foreign, "create_risk_acceptance", risk, "no matching findings")
	laneReject(t, s, foreign, "revoke_risk_acceptance", map[string]any{"acceptance_id": acceptID, "reason": "not allowed"}, "not found")
	if got := laneTool(t, s, foreign, "list_risk_acceptances", map[string]any{}); len(asSlice(t, got["risk_acceptances"])) != 0 {
		t.Fatal("cross-workspace risk acceptance")
	}
	coverage, err := st.ListRiskAcceptanceCoverages(ctx, ws, acceptID)
	if err != nil || len(coverage) != 1 || coverage[0].Fingerprint != "fp-finding-risk" {
		t.Fatalf("coverage=%+v err=%v", coverage, err)
	}
	list := laneTool(t, s, restricted, "list_risk_acceptances", map[string]any{"status": "active", "target_type": "finding", "host_id": host.ID})
	if items := asSlice(t, list["risk_acceptances"]); len(items) != 1 || asMap(t, items[0])["id"] != acceptID {
		t.Fatalf("active acceptances=%+v", list)
	}
	laneReject(t, s, restricted, "revoke_risk_acceptance", map[string]any{"acceptance_id": acceptID, "reason": strings.Repeat("x", 1025)}, "reason")
	revoked := laneTool(t, s, restricted, "revoke_risk_acceptance", map[string]any{"acceptance_id": acceptID, "reason": "fixed in production"})
	if revoked["status"] != "revoked" || revoked["revoke_reason"] != "fixed in production" {
		t.Fatalf("revoked=%+v", revoked)
	}
	if active := laneTool(t, s, restricted, "list_risk_acceptances", map[string]any{"status": "active"}); len(asSlice(t, active["risk_acceptances"])) != 0 {
		t.Fatalf("stale active list=%+v", active)
	}
	verified := laneTool(t, s, admin, "verify_audit_log", map[string]any{})
	if verified["valid"] != true || verified["verified_count"] != float64(6) || len(asMap(t, verified["checkpoint"])["head_hash"].(string)) != 64 {
		t.Fatalf("audit verification=%+v", verified)
	}
	auditLog := laneTool(t, s, admin, "query_audit_log", map[string]any{})
	counts := map[string]int{}
	for _, entry := range asSlice(t, auditLog["events"]) {
		event := asMap(t, entry)
		if asMap(t, event["fields"])["transport"] != "mcp" {
			t.Fatalf("audit transport=%+v", event)
		}
		counts[event["category"].(string)]++
	}
	if !maps.Equal(counts, map[string]int{"case.acknowledge": 1, "case.link_change": 2, "case.resolve": 1, "risk_acceptance.created": 1, "risk_acceptance.revoked": 1}) {
		t.Fatalf("audit categories=%v", counts)
	}
}

func TestLane4PersistedScanToolsAfterRestart(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "mcp.db")
	open := func() (*Server, *sqlite.SQLiteStore, *auth.LocalAdminAuth) {
		st, err := sqlite.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
		return NewServer(Options{Store: st, Auth: a}), st, a
	}
	s, st, a := open()
	ws := models.DefaultWorkspaceID
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "elsewhere", Name: "Elsewhere"}); err != nil {
		t.Fatal(err)
	}
	evaluator := createKey(t, a, "evaluator", models.PermScansEvaluate)
	compliance := createKey(t, a, "compliance", models.PermComplianceRead)
	reader := createKey(t, a, "findings", models.PermFindingsRead)
	full := createKey(t, a, "admin", auth.ScopeAdmin)
	encode := func(v any) json.RawMessage {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	now := time.Now().UTC()
	for i, cluster := range []string{"prod", "prod", "dev", "private"} {
		rec := store.K8sPostureSnapshot{WorkspaceID: ws, ClusterName: cluster, Complete: true, EvaluatedAt: now.Add(time.Duration(i) * time.Minute)}
		if cluster == "private" {
			rec.WorkspaceID = "elsewhere"
		}
		rep := k8s.PostureReport{ClusterName: cluster, Complete: true, EvaluatedAt: rec.EvaluatedAt, Findings: []k8s.PostureFinding{}}
		if i != 0 {
			rep.Findings = append(rep.Findings, k8s.PostureFinding{RuleID: "K8S-001", Kind: "Pod", Resource: "web", Severity: models.SeverityHigh})
		}
		rec.PostureScore = k8s.PostureScore(&rep)
		rec.PostureFindingsCount = len(rep.Findings)
		rec.PostureJSON = encode(rep)
		rec.AuditJSON = encode(k8s.AuditReport{Findings: []k8s.AuditFinding{{AuditID: "audit-" + cluster}}})
		rec.AuditFindingsCount = 1
		rec.AttackPathsJSON = encode([]models.AttackPath{
			{ID: "runtime-" + cluster, Severity: models.SeverityCritical, Kind: models.AttackPathActiveIntrusion},
			{ID: fmt.Sprintf("%s-%d", cluster, i), Severity: models.SeverityHigh},
		})
		rec.AttackPathsCount = 2
		if err := st.SaveK8sPostureSnapshot(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	digest := "sha256:" + strings.Repeat("f", 64)
	ref := "ghcr.io/team/web:v1"
	for _, tenant := range []string{ws, "elsewhere"} {
		rep := oci.ScanReport{
			Image: oci.ImageMetadata{Reference: ref, Digest: digest}, Summary: oci.ScanSummary{TotalVulns: 2, High: 1, Low: 1, VEXSuppressed: 1},
			Vulnerabilities:      []oci.ImageVulnerability{{VulnID: "low", Severity: models.SeverityLow}, {VulnID: "high-" + tenant, Severity: models.SeverityHigh}},
			VEXSuppressed:        []oci.VEXSuppression{{VulnID: "suppressed-" + tenant}},
			CorrelatedContainers: []oci.ContainerCorrelation{{ContainerID: "container-" + tenant, HostID: "host-" + tenant}},
		}
		rec := store.OCIScanMetadata{WorkspaceID: tenant, Registry: "ghcr.io", Repository: "team/web", ImageDigest: digest, Platform: "linux/amd64", ImageRef: ref, ReportJSON: encode(rep), TotalVulns: 2}
		if err := st.UpsertOCIScanMetadata(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	s, st, _ = open()
	defer st.Close()
	defer s.Close()
	for _, token := range []string{evaluator, compliance} {
		clusters := laneTool(t, s, token, "list_k8s_clusters", map[string]any{})
		if len(asSlice(t, clusters["clusters"])) != 2 {
			t.Fatalf("clusters=%+v", clusters)
		}
		result := laneTool(t, s, token, "get_k8s_posture", map[string]any{"cluster_name": "prod"})
		drift := asMap(t, result["drift"])
		if drift["new_finding_count"] != float64(1) || drift["score_delta"].(float64) >= 0 || len(asSlice(t, asMap(t, result["audit"])["findings"])) != 1 {
			t.Fatalf("posture=%+v", result)
		}
		compact := laneTool(t, s, token, "get_k8s_posture", map[string]any{"cluster_name": "prod", "compact": true})
		if len(asSlice(t, asMap(t, compact["posture"])["findings"])) != 0 || compact["drift"] == nil {
			t.Fatalf("compact=%+v", compact)
		}
	}
	laneReject(t, s, compliance, "get_k8s_posture", map[string]any{"cluster_name": "private"}, "not found")
	laneReject(t, s, evaluator, "get_k8s_attack_paths", map[string]any{}, "forbidden")
	paths := asSlice(t, laneTool(t, s, reader, "get_k8s_attack_paths", map[string]any{})["attack_paths"])
	if len(paths) != 2 || asMap(t, paths[0])["id"] != "dev-2" || asMap(t, paths[1])["id"] != "prod-1" {
		t.Fatalf("visible paths=%+v", paths)
	}
	paths = asSlice(t, laneTool(t, s, full, "get_k8s_attack_paths", map[string]any{"cluster_name": "prod", "severity": "critical", "limit": 1})["attack_paths"])
	if len(paths) != 1 || asMap(t, paths[0])["id"] != "runtime-prod" {
		t.Fatalf("runtime paths=%+v", paths)
	}
	for _, token := range []string{evaluator, reader, full} {
		images := laneTool(t, s, token, "list_oci_images", map[string]any{"query": "Web", "repository": "team/web", "registry": "ghcr.io", "platform": "linux/amd64", "digest": digest})
		if rows := asSlice(t, images["images"]); len(rows) != 1 || asMap(t, rows[0])["workspace_id"] != ws {
			t.Fatalf("images=%+v", images)
		}
		result := laneTool(t, s, token, "get_oci_image_findings", map[string]any{"image_ref": ref, "severity": "high", "limit": 1})
		vulns := asSlice(t, result["vulnerabilities"])
		if len(vulns) != 1 || asMap(t, vulns[0])["vuln_id"] != "high-"+ws || asMap(t, asSlice(t, result["vex_suppressed"])[0])["vuln_id"] != "suppressed-"+ws || asMap(t, result["summary"])["total_vulns"] != float64(2) {
			t.Fatalf("findings=%+v", result)
		}
		if token != full && len(asSlice(t, result["correlated_containers"])) != 0 {
			t.Fatal("host details leaked")
		}
	}
	result := laneTool(t, s, full, "get_oci_image_findings", map[string]any{"digest": digest})
	if got := asSlice(t, result["correlated_containers"]); len(got) != 1 || asMap(t, got[0])["container_id"] != "container-"+ws {
		t.Fatalf("containers=%+v", got)
	}
	laneReject(t, s, full, "get_oci_image_findings", map[string]any{"image_ref": "team/web"}, "not found")
	laneReject(t, s, full, "list_oci_images", map[string]any{"limit": 201}, "limit")

	// Empty-platform row must remain findable by image_ref even when a newer platform row shares the digest.
	emptyPlatRef := "ghcr.io/team/web:v1-empty-plat"
	newerPlatRef := "ghcr.io/team/web:v2-amd64"
	sharedDigest := "sha256:" + strings.Repeat("e", 64)
	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	for _, row := range []struct {
		ref      string
		platform string
		vulnID   string
		at       time.Time
	}{
		{ref: emptyPlatRef, platform: "", vulnID: "CVE-EMPTY-PLAT", at: t1},
		{ref: newerPlatRef, platform: "linux/amd64", vulnID: "CVE-NEWER-PLAT", at: t2},
	} {
		rep := oci.ScanReport{
			Image:           oci.ImageMetadata{Reference: row.ref, Digest: sharedDigest},
			Summary:         oci.ScanSummary{TotalVulns: 1, High: 1},
			Vulnerabilities: []oci.ImageVulnerability{{VulnID: row.vulnID, Severity: models.SeverityHigh}},
		}
		if err := st.UpsertOCIScanMetadata(ctx, store.OCIScanMetadata{
			WorkspaceID: ws, Registry: "ghcr.io", Repository: "team/web", ImageDigest: sharedDigest,
			Platform: row.platform, ImageRef: row.ref, ReportJSON: encode(rep), TotalVulns: 1, ScannedAt: row.at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	emptyRes := laneTool(t, s, full, "get_oci_image_findings", map[string]any{"image_ref": emptyPlatRef})
	if vulns := asSlice(t, emptyRes["vulnerabilities"]); len(vulns) != 1 || asMap(t, vulns[0])["vuln_id"] != "CVE-EMPTY-PLAT" {
		t.Fatalf("empty-platform lookup by image_ref = %+v", emptyRes)
	}
}
