package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type grantsRecordedRequest struct {
	Method      string
	Path        string
	EscapedPath string
	RawQuery    string
	Query       url.Values
	Auth        string
	Body        []byte
}

type grantsRecorder struct {
	mu   sync.Mutex
	reqs []grantsRecordedRequest
}

func (r *grantsRecorder) record(req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.reqs = append(r.reqs, grantsRecordedRequest{
		Method:      req.Method,
		Path:        req.URL.Path,
		EscapedPath: req.URL.EscapedPath(),
		RawQuery:    req.URL.RawQuery,
		Query:       req.URL.Query(),
		Auth:        req.Header.Get("Authorization"),
		Body:        body,
	})
	r.mu.Unlock()
}

func (r *grantsRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

func (r *grantsRecorder) last(t *testing.T) grantsRecordedRequest {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reqs) == 0 {
		t.Fatal("no HTTP request recorded")
	}
	return r.reqs[len(r.reqs)-1]
}

func grantsWriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func grantsRunOK(t *testing.T, h *cliHarness, args ...string) string {
	t.Helper()
	code, out, errOut := h.run(args...)
	if code != 0 {
		t.Fatalf("args %v exit code = %d, stderr: %s", args, code, errOut)
	}
	return out
}

func TestGrantsUsageAndHelp(t *testing.T) {
	h := newCLI(t)
	out := grantsRunOK(t, h, "help")
	requireContains(t, out, "grants")

	code, gotOut, errOut := h.run("grants", "--help")
	if code != 0 {
		t.Fatalf("grants --help exit code = %d, stderr: %s", code, errOut)
	}
	requireContains(t, gotOut, "vulnfrog grants <create|list|revoke|receipts>")

	code, _, errOut = h.run("grants")
	if code != 2 {
		t.Fatalf("grants exit code = %d, want 2 (stderr: %s)", code, errOut)
	}
	requireContains(t, errOut, "usage: vulnfrog grants")

	code, _, errOut = h.run("grants", "bogus")
	if code != 2 {
		t.Fatalf("grants bogus exit code = %d, want 2 (stderr: %s)", code, errOut)
	}
	requireContains(t, errOut, "usage: vulnfrog grants")
}

func TestGrantsCreate(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	expires := now.Add(5 * time.Minute)
	grant := models.DelegatedGrant{
		ID:            "dlg_1",
		RootGrantID:   "dlg_1",
		ChildSubject:  "subagent:recon",
		Depth:         1,
		AllowedTools:  []string{"read_file", "list_hosts", "triage"},
		AllowedPerms:  []string{"host:read", "case:write"},
		ResourceScope: models.DelegationResourceScope{HostIDs: []string{"hst_1", "hst_2"}, CaseIDs: []string{"case_1"}},
		SingleUse:     true,
		MaxUses:       1,
		ExpiresAt:     expires,
		CreatedAt:     now,
	}
	receipt := models.DelegationReceipt{
		ID: "dgr_1", GrantID: "dlg_1", RootGrantID: "dlg_1", ChildIdentity: "subagent:recon",
		EventType: models.DelegationEventMinted, Outcome: models.DelegationOutcomeAllowed,
		GovernanceSeq: 1, CreatedAt: now,
	}
	resp := DelegatedGrantCreateResponse{Grant: grant, Token: "vfg_live_secret_token", Receipt: receipt}

	rec := &grantsRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/delegation/grants" {
			grantsWriteJSON(w, resp)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}
	createArgs := []string{
		"grants", "create",
		"--subject", "subagent:recon",
		"--tool", "read_file,list_hosts",
		"--tool", "triage",
		"--perm", "host:read,case:write",
		"--host", "hst_1",
		"--host", "hst_2",
		"--case", "case_1",
		"--ttl", "5m",
	}

	out := grantsRunOK(t, h, append(append([]string{}, createArgs...), base...)...)
	for _, want := range []string{
		"Delegated grant created",
		"Grant ID: dlg_1",
		"Subject: subagent:recon",
		"Depth: 1",
		"Tools: read_file, list_hosts, triage",
		"Perms: host:read, case:write",
		"Expires: " + opsTime(expires),
		"Receipt ID: dgr_1",
		"Token: vfg_live_secret_token",
		"Save this token now; it will not be shown again.",
	} {
		requireContains(t, out, want)
	}

	req := rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/delegation/grants" || req.Auth != "Bearer test-key" {
		t.Fatalf("create request = %+v", req)
	}
	var body DelegatedGrantCreateRequest
	if err := json.Unmarshal(req.Body, &body); err != nil {
		t.Fatalf("decode create body: %v", err)
	}
	if body.ChildSubject != "subagent:recon" {
		t.Fatalf("child_subject = %q", body.ChildSubject)
	}
	if !slices.Equal(body.AllowedTools, []string{"read_file", "list_hosts", "triage"}) {
		t.Fatalf("allowed_tools = %v", body.AllowedTools)
	}
	if !slices.Equal(body.AllowedPerms, []string{"host:read", "case:write"}) {
		t.Fatalf("allowed_perms = %v", body.AllowedPerms)
	}
	if !slices.Equal(body.ResourceScope.HostIDs, []string{"hst_1", "hst_2"}) {
		t.Fatalf("resource_scope.host_ids = %v", body.ResourceScope.HostIDs)
	}
	if !slices.Equal(body.ResourceScope.CaseIDs, []string{"case_1"}) {
		t.Fatalf("resource_scope.case_ids = %v", body.ResourceScope.CaseIDs)
	}
	if body.TTL != "5m" {
		t.Fatalf("ttl = %q", body.TTL)
	}
	if body.SingleUse == nil || !*body.SingleUse {
		t.Fatalf("single_use = %v, want true", body.SingleUse)
	}
	if body.MaxUses != 0 {
		t.Fatalf("max_uses = %d, want 0", body.MaxUses)
	}
	requireNotContains(t, string(req.Body), `"max_uses"`)

	expiresStr := "2026-12-31T12:10:00Z"
	out = grantsRunOK(t, h, append([]string{
		"grants", "create", "--subject", "worker", "--tool", "read_file",
		"--expires-at", expiresStr, "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var jsonResp DelegatedGrantCreateResponse
	if err := json.Unmarshal([]byte(out), &jsonResp); err != nil {
		t.Fatalf("decode create JSON: %v", err)
	}
	if jsonResp.Grant.ID != "dlg_1" || jsonResp.Token != "vfg_live_secret_token" || jsonResp.Receipt.ID != "dgr_1" {
		t.Fatalf("create JSON = %+v", jsonResp)
	}
	req = rec.last(t)
	var expiresBody DelegatedGrantCreateRequest
	if err := json.Unmarshal(req.Body, &expiresBody); err != nil {
		t.Fatalf("decode expires body: %v", err)
	}
	if expiresBody.ExpiresAt != expiresStr {
		t.Fatalf("expires_at = %q", expiresBody.ExpiresAt)
	}

	out = grantsRunOK(t, h, append([]string{
		"grants", "create", "--subject", "worker", "--max-uses", "3", "--json",
	}, base...)...)
	requireValidJSON(t, out)
	req = rec.last(t)
	var multiBody DelegatedGrantCreateRequest
	if err := json.Unmarshal(req.Body, &multiBody); err != nil {
		t.Fatalf("decode multi-use body: %v", err)
	}
	if multiBody.SingleUse == nil || *multiBody.SingleUse {
		t.Fatalf("single_use with --max-uses 3 = %v, want false", multiBody.SingleUse)
	}
	if multiBody.MaxUses != 3 {
		t.Fatalf("max_uses = %d, want 3", multiBody.MaxUses)
	}
	if len(multiBody.AllowedTools) != 0 || len(multiBody.AllowedPerms) != 0 {
		t.Fatalf("default lists = tools %v perms %v, want empty", multiBody.AllowedTools, multiBody.AllowedPerms)
	}

	before := rec.count()
	usageCases := [][]string{
		{"grants", "create"},
		{"grants", "create", "--tool", "read_file"},
		{"grants", "create", "--subject", "worker", "--ttl", "bogus"},
		{"grants", "create", "--subject", "worker", "--expires-at", "bogus"},
		{"grants", "create", "--subject", "worker", "--max-uses", "-1"},
		{"grants", "create", "--subject", "worker", "--single-use=true", "--max-uses", "3"},
		{"grants", "create", "--subject", "worker", "--single-use=false"},
		{"grants", "create", "--subject", "worker", "extra"},
	}
	for _, tc := range usageCases {
		code, _, errOut := h.run(append(append([]string{}, tc...), base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2 (stderr: %s)", tc, code, errOut)
		}
	}
	if rec.count() != before {
		t.Fatalf("invalid create invocations made %d HTTP requests", rec.count()-before)
	}
}

func TestGrantsList(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	expires := now.Add(5 * time.Minute)
	revokedAt := now.Add(-time.Minute)
	g1 := models.DelegatedGrant{
		ID: "dlg_1", ChildSubject: "subagent:recon", Depth: 1,
		AllowedTools: []string{"read_file", "list_hosts"},
		UseCount:     2, MaxUses: 5, ExpiresAt: expires, CreatedAt: now,
	}
	g2 := models.DelegatedGrant{
		ID: "dlg_2", ChildSubject: "subagent:triage", Depth: 2,
		UseCount: 0, MaxUses: 1, ExpiresAt: expires, RevokedAt: &revokedAt, CreatedAt: now,
	}

	rec := &grantsRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/delegation/grants" {
			grantsWriteJSON(w, map[string]any{"grants": []models.DelegatedGrant{g1, g2}})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	grantsRunOK(t, h, append([]string{
		"grants", "list", "--root", "root_1", "--parent", "parent_1", "--subject", "subagent:recon",
		"--active-only", "--limit", "5", "--offset", "10",
	}, base...)...)
	req := rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/delegation/grants" || req.Auth != "Bearer test-key" {
		t.Fatalf("list request = %+v", req)
	}
	q := req.Query
	if q.Get("root_grant_id") != "root_1" || q.Get("parent_grant_id") != "parent_1" ||
		q.Get("child_subject") != "subagent:recon" || q.Get("active_only") != "true" ||
		q.Get("limit") != "5" || q.Get("offset") != "10" || len(q) != 6 {
		t.Fatalf("list query = %v", q)
	}

	out := grantsRunOK(t, h, append([]string{"grants", "list"}, base...)...)
	for _, want := range []string{
		"ID", "SUBJECT", "DEPTH", "TOOLS", "USES", "EXPIRES", "REVOKED",
		"dlg_1", "subagent:recon", "read_file, list_hosts", "2/5", opsTime(expires),
		"dlg_2", "subagent:triage", "0/1", opsTime(revokedAt),
	} {
		requireContains(t, out, want)
	}
	req = rec.last(t)
	if req.RawQuery != "" {
		t.Fatalf("unfiltered list query = %q, want empty", req.RawQuery)
	}

	out = grantsRunOK(t, h, append([]string{"grants", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var listResp struct {
		Grants []models.DelegatedGrant `json:"grants"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil {
		t.Fatalf("decode list JSON: %v", err)
	}
	if len(listResp.Grants) != 2 || listResp.Grants[0].ID != "dlg_1" || listResp.Grants[1].ID != "dlg_2" {
		t.Fatalf("list JSON = %+v", listResp.Grants)
	}

	before := rec.count()
	usageCases := [][]string{
		{"grants", "list", "extra"},
		{"grants", "list", "--limit", "0"},
		{"grants", "list", "--offset", "-1"},
	}
	for _, tc := range usageCases {
		code, _, errOut := h.run(append(append([]string{}, tc...), base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2 (stderr: %s)", tc, code, errOut)
		}
	}
	if rec.count() != before {
		t.Fatalf("invalid list invocations made %d HTTP requests", rec.count()-before)
	}
}

func TestGrantsRevoke(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	resp := DelegatedGrantRevokeResponse{
		OK:              true,
		RevokedCount:    2,
		RevokedGrantIDs: []string{"dlg_1", "dlg_2"},
		Receipts: []models.DelegationReceipt{{
			ID: "dgr_r1", EventType: models.DelegationEventRevoked, Outcome: models.DelegationOutcomeRevoked,
			GovernanceSeq: 9, CreatedAt: now,
		}},
	}

	rec := &grantsRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodDelete {
			grantsWriteJSON(w, resp)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out := grantsRunOK(t, h, append([]string{
		"grants", "revoke", "dlg/1", "--reason", "compromised token",
	}, base...)...)
	req := rec.last(t)
	if req.Method != http.MethodDelete || req.Auth != "Bearer test-key" {
		t.Fatalf("revoke request = %+v", req)
	}
	if req.EscapedPath != "/api/v1/delegation/grants/dlg%2F1" {
		t.Fatalf("revoke escaped path = %q", req.EscapedPath)
	}
	if req.Query.Get("reason") != "compromised token" {
		t.Fatalf("revoke query = %q", req.RawQuery)
	}
	requireContains(t, out, "Revoked 2 grant(s)")
	requireContains(t, out, "dlg_1, dlg_2")

	out = grantsRunOK(t, h, append([]string{"grants", "revoke", "dlg_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	var jsonResp DelegatedGrantRevokeResponse
	if err := json.Unmarshal([]byte(out), &jsonResp); err != nil {
		t.Fatalf("decode revoke JSON: %v", err)
	}
	if !jsonResp.OK || jsonResp.RevokedCount != 2 || !slices.Equal(jsonResp.RevokedGrantIDs, []string{"dlg_1", "dlg_2"}) || len(jsonResp.Receipts) != 1 {
		t.Fatalf("revoke JSON = %+v", jsonResp)
	}
	req = rec.last(t)
	if req.EscapedPath != "/api/v1/delegation/grants/dlg_1" {
		t.Fatalf("revoke escaped path = %q", req.EscapedPath)
	}
	if _, has := req.Query["reason"]; has {
		t.Fatalf("reasonless revoke query = %q, want no reason", req.RawQuery)
	}

	before := rec.count()
	for _, tc := range [][]string{
		{"grants", "revoke"},
		{"grants", "revoke", "a", "b"},
	} {
		code, _, errOut := h.run(append(append([]string{}, tc...), base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2 (stderr: %s)", tc, code, errOut)
		}
	}
	if rec.count() != before {
		t.Fatalf("invalid revoke invocations made %d HTTP requests", rec.count()-before)
	}
}

func TestGrantsReceipts(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	r1 := models.DelegationReceipt{
		ID: "dgr_9", GrantID: "dlg_1", RootGrantID: "dlg_root", ParentGrantID: "dlg_0",
		ParentIdentity: "user:usr_1", ChildIdentity: "subagent:recon", EventType: models.DelegationEventConsumed,
		ToolName: "read_file", Outcome: models.DelegationOutcomeAllowed, GovernanceSeq: 42, CreatedAt: now,
	}
	r2 := models.DelegationReceipt{
		ID: "dgr_10", GrantID: "dlg_1", RootGrantID: "dlg_root",
		ChildIdentity: "subagent:recon", EventType: models.DelegationEventMinted,
		Outcome: models.DelegationOutcomeAllowed, GovernanceSeq: 41, CreatedAt: now,
	}

	rec := &grantsRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/delegation/receipts" {
			grantsWriteJSON(w, map[string]any{"receipts": []models.DelegationReceipt{r1, r2}})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out := grantsRunOK(t, h, append([]string{
		"grants", "receipts", "--grant", "dlg_1", "--root", "dlg_root", "--child", "subagent:recon",
		"--event", "consumed", "--tool", "read_file", "--outcome", "allowed", "--limit", "20", "--offset", "5", "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var receiptResp struct {
		Receipts []models.DelegationReceipt `json:"receipts"`
	}
	if err := json.Unmarshal([]byte(out), &receiptResp); err != nil {
		t.Fatalf("decode receipts JSON: %v", err)
	}
	if len(receiptResp.Receipts) != 2 || receiptResp.Receipts[0].ID != "dgr_9" || receiptResp.Receipts[1].ID != "dgr_10" {
		t.Fatalf("receipts JSON = %+v", receiptResp.Receipts)
	}
	req := rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/delegation/receipts" || req.Auth != "Bearer test-key" {
		t.Fatalf("receipts request = %+v", req)
	}
	q := req.Query
	if q.Get("grant_id") != "dlg_1" || q.Get("root_grant_id") != "dlg_root" ||
		q.Get("child_identity") != "subagent:recon" || q.Get("event_type") != "consumed" ||
		q.Get("tool_name") != "read_file" || q.Get("outcome") != "allowed" ||
		q.Get("limit") != "20" || q.Get("offset") != "5" || len(q) != 8 {
		t.Fatalf("receipts query = %v", q)
	}

	out = grantsRunOK(t, h, append([]string{"grants", "receipts", "--grant", "dlg_1"}, base...)...)
	for _, want := range []string{
		"ID", "EVENT", "GRANT", "PARENT", "CHILD", "TOOL", "OUTCOME", "SEQ", "CREATED",
		"dgr_9", "consumed", "dlg_1", "dlg_0", "subagent:recon", "read_file", "allowed", "42", opsTime(now),
		"dgr_10", "minted", "41",
	} {
		requireContains(t, out, want)
	}
	req = rec.last(t)
	q = req.Query
	if q.Get("grant_id") != "dlg_1" || len(q) != 1 {
		t.Fatalf("receipts filter query = %v", q)
	}

	before := rec.count()
	for _, tc := range [][]string{
		{"grants", "receipts", "extra"},
		{"grants", "receipts", "--limit", "0"},
		{"grants", "receipts", "--offset", "-2"},
	} {
		code, _, errOut := h.run(append(append([]string{}, tc...), base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2 (stderr: %s)", tc, code, errOut)
		}
	}
	if rec.count() != before {
		t.Fatalf("invalid receipts invocations made %d HTTP requests", rec.count()-before)
	}
}
