package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func delegatedMCPGrant(t *testing.T, a *auth.LocalAdminAuth, parent string, tools, perms []string, scope models.DelegationResourceScope, uses int) *auth.MintDelegatedGrantResult {
	t.Helper()
	p, err := a.VerifyAPIKey(t.Context(), parent)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.MintDelegatedGrant(t.Context(), p, auth.MintDelegatedGrantRequest{
		ChildSubject: "test-worker", AllowedTools: tools, AllowedPerms: perms, ResourceScope: scope,
		TTL: 5 * time.Minute, SingleUse: uses == 1, MaxUses: uses,
	})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	return result
}

func checkMCPGrant(t *testing.T, st store.Store, m *auth.MintDelegatedGrantResult, uses, denied int) {
	t.Helper()
	g, err := st.GetDelegatedGrant(t.Context(), m.Grant.WorkspaceID, m.Grant.ID)
	if err != nil || g.UseCount != uses || (g.ConsumedAt != nil) != (uses == g.MaxUses) {
		t.Fatalf("expected %d committed uses: %v", uses, err)
	}
	receipts, err := st.ListDelegationReceipts(t.Context(), g.WorkspaceID, store.DelegationReceiptFilter{GrantID: g.ID})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, r := range receipts {
		if r.GovernanceSeq <= 0 || r.ReceiptHash != models.ComputeDelegationReceiptHash(r) ||
			(r.EventType == models.DelegationEventDenied && (r.Reason == "" || r.Outcome != models.DelegationOutcomeDenied)) {
			t.Fatalf("invalid receipt %s", r.ID)
		}
		counts[r.EventType]++
	}
	if counts["minted"] != 1 || counts["consumed"] != uses || counts["denied"] != denied {
		t.Fatalf("receipt counts = %v, want 1 mint, %d uses, %d denials", counts, uses, denied)
	}
}

func TestDelegatedMCPToolOnce(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	key := createKey(t, a, "parent", auth.ScopeAdmin)
	m := delegatedMCPGrant(t, a, key, []string{"list_hosts"}, []string{models.PermHostsRead}, models.DelegationResourceScope{}, 1)
	for _, headers := range []map[string]string{nil, evModernHeaders("tools/list", "")} {
		list := evResultMap(t, evRequest(t, s, m.Token, "tools/list", nil, headers))
		if tools := asSlice(t, list["tools"]); len(tools) != 1 || asMap(t, tools[0])["name"] != "list_hosts" {
			t.Fatalf("delegated tools = %v", tools)
		}
		normal := evResultMap(t, evRequest(t, s, key, "tools/list", nil, headers))
		if n := len(asSlice(t, normal["tools"])); n != 48 {
			t.Fatalf("normal tool count = %d", n)
		}
	}
	laneReject(t, s, m.Token, "get_host_detail", map[string]any{"host_id": "outside"}, "tool not allowed")
	laneReject(t, s, m.Token, "LIST_HOSTS", nil, "tool not allowed")
	checkMCPGrant(t, st, m, 0, 2)
	laneTool(t, s, m.Token, "list_hosts", nil)
	rec := rpc(t, s, m.Token, "tools/call", map[string]any{"name": "list_hosts"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("replay status = %d", rec.Code)
	}
	checkMCPGrant(t, st, m, 1, 3)
	replay, err := st.ListDelegationReceipts(t.Context(), models.DefaultWorkspaceID, store.DelegationReceiptFilter{
		GrantID: m.Grant.ID, EventType: "denied", ToolName: "list_hosts",
	})
	if err != nil || len(replay) != 1 || replay[0].Reason != "exhausted" {
		t.Fatalf("missing replay denial: %v", err)
	}
}

func TestDelegatedMCPConcurrentUse(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	key := createKey(t, a, "parent", auth.ScopeRead)
	m := delegatedMCPGrant(t, a, key, []string{"list_hosts"}, []string{models.PermHostsRead}, models.DelegationResourceScope{}, 1)
	var executions atomic.Int32
	run := s.tools["list_hosts"].run
	s.tools["list_hosts"].run = func(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
		executions.Add(1)
		g, err := st.GetDelegatedGrant(ctx, p.WorkspaceID, p.ID)
		if err != nil || g.UseCount != 1 || g.ConsumedAt == nil {
			t.Errorf("tool ran before commit: %v", err)
		}
		return run(ctx, p, raw)
	}
	const n = 20
	var replies [n]*httptest.ResponseRecorder
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		req := evBuildRequest(t, m.Token, "tools/call", map[string]any{"name": "list_hosts"}, nil, nil)
		wg.Go(func() {
			<-start
			replies[i] = httptest.NewRecorder()
			s.ServeHTTP(replies[i], req)
		})
	}
	close(start)
	wg.Wait()
	success := 0
	for _, reply := range replies {
		if reply.Code == http.StatusForbidden {
			continue
		}
		_, text, failed := parseToolCall(t, reply, "list_hosts")
		if !failed {
			success++
		} else if !strings.Contains(text, "forbidden: delegated grant denied") {
			t.Fatalf("unexpected failure %s", text)
		}
	}
	if success != 1 || executions.Load() != 1 {
		t.Fatalf("success = %d, executions = %d", success, executions.Load())
	}
	checkMCPGrant(t, st, m, 1, n-1)
}

func TestDelegatedMCPPermissionsAndWorkspace(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	key := createKey(t, a, "parent", auth.ScopeAdmin)
	tools := []string{"list_hosts", "list_findings", "explain_host_risk", "get_crypto_posture"}
	m := delegatedMCPGrant(t, a, key, tools, []string{models.PermHostsRead}, models.DelegationResourceScope{}, 1)
	laneReject(t, s, m.Token, "list_findings", nil, "missing permission")
	laneReject(t, s, m.Token, "explain_host_risk", map[string]any{"host_id": "host"}, "missing permission")
	other := delegatedMCPGrant(t, a, key, tools, []string{models.PermFindingsRead}, models.DelegationResourceScope{}, 1)
	laneReject(t, s, other.Token, "get_crypto_posture", nil, "missing permission")
	checkMCPGrant(t, st, other, 0, 1)
	laneReject(t, s, m.Token, "list_hosts", map[string]any{"workspace": "other"}, "unauthorized workspace")
	for _, mode := range []string{"query", "header", "double", "delete"} {
		req := evBuildRequest(t, m.Token, "tools/call", map[string]any{"name": "list_hosts"}, nil, nil)
		switch mode {
		case "query":
			req.URL.RawQuery = "workspace=other"
		case "header":
			req.Header.Set("X-Workspace-ID", "other")
		case "double":
			req.Header.Set("X-Workspace-ID", models.DefaultWorkspaceID)
			req.URL.RawQuery = "workspace=" + models.DefaultWorkspaceID + "&workspace=other"
		case "delete":
			req.Method = http.MethodDelete
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s status = %d", mode, rec.Code)
		}
	}
	blocked := []string{"events/list", "events/poll", "events/stream", "events/subscribe", "prompts/list", "prompts/get", "resources/list", "resources/templates/list"}
	for _, method := range blocked {
		evExpectError(t, evRequest(t, s, m.Token, method, nil, evModernHeaders(method, "")), errCodeForbidden, "")
	}
	checkMCPGrant(t, st, m, 0, 7+len(blocked))
	laneTool(t, s, m.Token, "list_hosts", map[string]any{"workspace": models.DefaultWorkspaceID})
}

func TestDelegatedMCPToolScope(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	seedCaseResourceFixture(t, st, ws, "host-a", "case-a", "finding-a", models.CategoryExposure)
	seedCaseResourceFixture(t, st, ws, "host-b", "case-b", "finding-b", models.CategoryExposure)
	key := createKey(t, a, "parent", auth.ScopeAdmin)
	tools := []string{"list_hosts", "list_findings", "get_case", "list_cases"}
	perms := []string{models.PermHostsRead, models.PermFindingsRead}
	scope := models.DelegationResourceScope{HostIDs: []string{"host-a"}}
	m := delegatedMCPGrant(t, a, key, tools, perms, scope, 2)
	laneReject(t, s, m.Token, "list_hosts", map[string]any{"host_id": "host-a"}, "outside scope")
	laneReject(t, s, m.Token, "list_findings", nil, "outside scope")
	laneReject(t, s, m.Token, "list_findings", map[string]any{"host_id": "host-b"}, "outside scope")
	laneReject(t, s, m.Token, "get_case", map[string]any{"case_id": "case-b"}, "outside scope")
	items := laneTool(t, s, m.Token, "list_findings", map[string]any{"host_id": "host-a"})
	if findings := asSlice(t, items["findings"]); len(findings) != 1 || asMap(t, findings[0])["host_id"] != "host-a" {
		t.Fatalf("unexpected findings: %v", items)
	}
	laneTool(t, s, m.Token, "get_case", map[string]any{"case_id": "case-a"})
	checkMCPGrant(t, st, m, 2, 4)

	scope.CaseIDs = []string{"case-a"}
	m = delegatedMCPGrant(t, a, key, tools, perms, scope, 1)
	laneReject(t, s, m.Token, "list_cases", map[string]any{"host_id": "host-a", "case_id": "case-a"}, "outside scope")
	laneReject(t, s, m.Token, "get_case", map[string]any{"case_id": "case-b"}, "outside scope")
	laneReject(t, s, m.Token, "get_case", nil, "outside scope")
	laneTool(t, s, m.Token, "get_case", map[string]any{"case_id": "case-a"})
	checkMCPGrant(t, st, m, 1, 3)
}

func TestDelegatedMCPResourceRead(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	seedCaseResourceFixture(t, st, ws, "host-a", "case-a", "finding-a", models.CategoryExposure)
	seedCaseResourceFixture(t, st, ws, "host-b", "case-b", "finding-b", models.CategoryExposure)
	key := createKey(t, a, "parent", auth.ScopeAdmin)
	perms := []string{models.PermHostsRead, models.PermFindingsRead, models.PermComplianceExport}
	scope := models.DelegationResourceScope{HostIDs: []string{"host-a"}, CaseIDs: []string{"case-a"}}
	m := delegatedMCPGrant(t, a, key, nil, perms, scope, 4)
	read := func(token, uri string) *httptest.ResponseRecorder {
		return rpc(t, s, token, "resources/read", map[string]any{"uri": "vulnfrog://" + uri})
	}
	for _, uri := range []string{"crypto/cbom", "cases/case-b", "cases/case-b/evidence", "hosts/host-b/risk", "cases/case-a/../case-b"} {
		evExpectError(t, read(m.Token, uri), errCodeForbidden, "")
	}
	checkMCPGrant(t, st, m, 0, 5)
	for _, uri := range []string{"cases/case-a", "cases/case-a/evidence", "cases/case-a/proofs", "hosts/host-a/risk"} {
		content := readResourceContent(t, evResultMap(t, read(m.Token, uri)))
		if content["case_id"] != "case-a" && content["host_id"] != "host-a" {
			t.Fatalf("unexpected content for %s", uri)
		}
	}
	if rec := read(m.Token, "cases/case-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("resource replay = %d", rec.Code)
	}
	checkMCPGrant(t, st, m, 4, 6)
	limited := delegatedMCPGrant(t, a, key, nil, []string{models.PermFindingsRead}, scope, 1)
	evExpectError(t, read(limited.Token, "cases/case-a/proofs"), errCodeForbidden, "")
	evExpectError(t, read(limited.Token, "hosts/host-a/risk"), errCodeForbidden, "")
	checkMCPGrant(t, st, limited, 0, 2)
	unscoped := delegatedMCPGrant(t, a, key, []string{"list_findings"}, perms, models.DelegationResourceScope{}, 1)
	evExpectError(t, read(unscoped.Token, "cases/case-a"), errCodeForbidden, "")
	evExpectError(t, read(unscoped.Token, "hosts/host-a/risk"), errCodeForbidden, "")
	checkMCPGrant(t, st, unscoped, 0, 2)
	scope.HostIDs = []string{"host-b"}
	mismatch := delegatedMCPGrant(t, a, key, nil, perms, scope, 1)
	evExpectError(t, read(mismatch.Token, "cases/case-a"), errCodeForbidden, "")
	checkMCPGrant(t, st, mismatch, 0, 1)
}

func TestDelegatedMCPChildFilterCannotAddResourceReads(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	key := createKey(t, a, "parent", auth.ScopeRead)
	perms := []string{models.PermHostsRead, models.PermFindingsRead}
	root := delegatedMCPGrant(t, a, key, []string{"list_findings"}, perms, models.DelegationResourceScope{}, 1)
	parent, err := a.VerifyDelegatedGrantToken(t.Context(), root.Token)
	if err != nil {
		t.Fatal(err)
	}
	child, err := a.MintDelegatedGrant(t.Context(), parent, auth.MintDelegatedGrantRequest{
		ChildSubject: "child", AllowedTools: []string{"list_findings"}, AllowedPerms: perms, TTL: time.Minute,
		ResourceScope: models.DelegationResourceScope{HostIDs: []string{"host-a"}}, SingleUse: true, MaxUses: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	evExpectError(t, rpc(t, s, child.Token, "resources/read", map[string]any{"uri": "vulnfrog://hosts/host-a/risk"}), errCodeForbidden, "")
	checkMCPGrant(t, st, child, 0, 1)
	if _, err := a.VerifyDelegatedGrantToken(t.Context(), root.Token); err != nil {
		t.Fatalf("denial consumed parent: %v", err)
	}
}

func TestDelegatedMCPSuppressFindingBlockedUnderHostScope(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	seedCaseResourceFixture(t, st, ws, "host-a", "case-a", "finding-a", models.CategoryExposure)
	seedCaseResourceFixture(t, st, ws, "host-b", "case-b", "finding-b", models.CategoryExposure)
	key := createKey(t, a, "parent", auth.ScopeAdmin)
	scoped := delegatedMCPGrant(t, a, key, []string{"suppress_finding"}, []string{models.PermFindingsSuppress},
		models.DelegationResourceScope{HostIDs: []string{"host-a"}}, 1)
	_, text, isErr := callTool(t, s, scoped.Token, "suppress_finding", map[string]any{
		"fingerprint": "fp-shared", "host_id": "host-a", "reason": "test",
	})
	if !isErr || !strings.Contains(text, "resource outside scope") {
		t.Fatalf("scoped suppress_finding = isErr:%v text:%q", isErr, text)
	}
	checkMCPGrant(t, st, scoped, 0, 1)
}
