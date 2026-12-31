package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type entRecordedRequest struct {
	Method    string
	Path      string
	RawQuery  string
	Auth      string
	Workspace string
	Body      []byte
}

type entRecorder struct {
	mu   sync.Mutex
	reqs []entRecordedRequest
}

func (r *entRecorder) record(req *http.Request) []byte {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.reqs = append(r.reqs, entRecordedRequest{
		Method:    req.Method,
		Path:      req.URL.Path,
		RawQuery:  req.URL.RawQuery,
		Auth:      req.Header.Get("Authorization"),
		Workspace: req.Header.Get("X-Workspace-ID"),
		Body:      body,
	})
	r.mu.Unlock()
	return body
}

func (r *entRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

func (r *entRecorder) last(t *testing.T) entRecordedRequest {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reqs) == 0 {
		t.Fatal("no HTTP request recorded")
	}
	return r.reqs[len(r.reqs)-1]
}

func entWriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func entRun(t *testing.T, h *cliHarness, args ...string) (string, string) {
	t.Helper()
	code, out, errOut := h.run(args...)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	return out, errOut
}

func TestCmdEnterpriseUsage(t *testing.T) {
	h := newCLI(t)
	code, out, errOut := h.run("help")
	if code != 0 {
		t.Fatalf("help exit code = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{"export", "webhooks", "events", "scim", "risk", "Enterprise workflow"} {
		requireContains(t, out, want)
	}
	for _, gone := range []string{"tickets", "saml", "wakeup", "alert "} {
		requireNotContains(t, out, gone)
	}
}

func TestCmdEnterpriseArgumentValidation(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	validDocPath := filepath.Join(tmp, "doc.json")
	if err := os.WriteFile(validDocPath, []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[]}`), 0o600); err != nil {
		t.Fatalf("write doc: %v", err)
	}
	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	usageCases := [][]string{
		{"export"},
		{"export", "bogus"},
		{"export", "sinks"},
		{"export", "dispatch"},
		{"export", "ocsf", "--types", "bogus"},
		{"export", "ocsf", "--format", "xml"},
		{"export", "ocsf", "extra"},
		{"webhooks"},
		{"webhooks", "bogus"},
		{"webhooks", "get"},
		{"webhooks", "get", "a", "b"},
		{"webhooks", "add"},
		{"webhooks", "add", "--name", "hook"},
		{"webhooks", "add", "--url", "https://hooks.example.com/hook"},
		{"webhooks", "update"},
		{"webhooks", "delete"},
		{"webhooks", "delete", "a", "b"},
		{"webhooks", "test"},
		{"webhooks", "deliveries", "a", "b"},
		{"webhooks", "deliveries", "--limit", "0"},
		{"events", "extra"},
		{"events", "--format", "xml"},
		{"events", "--min-severity", "bogus"},
		{"events", "--limit", "0"},
		{"events", "--limit", "501"},
		{"cases", "links"},
		{"cases", "links", "bogus"},
		{"cases", "links", "list"},
		{"cases", "links", "add", "case_1"},
		{"cases", "links", "add", "case_1", "--provider", "jira"},
		{"cases", "links", "add", "case_1", "--provider", "jira", "--external-id", "SEC-1"},
		{"cases", "links", "delete", "case_1"},
		{"cases", "links", "delete", "case_1", "link_1", "extra"},
		{"scim"},
		{"scim", "bogus"},
		{"scim", "tokens"},
		{"scim", "tokens", "bogus"},
		{"scim", "tokens", "list", "extra"},
		{"scim", "tokens", "create"},
		{"scim", "tokens", "create", "--name", "ci", "--expires-days", "-1"},
		{"scim", "tokens", "create", "--name", "ci", "extra"},
		{"scim", "tokens", "revoke"},
		{"scim", "tokens", "revoke", "a", "b"},
		{"scim", "mappings"},
		{"scim", "mappings", "bogus"},
		{"scim", "mappings", "list", "extra"},
		{"scim", "mappings", "set"},
		{"scim", "mappings", "set", "grp_1"},
		{"scim", "mappings", "set", "grp_1", "--role", "owner"},
		{"scim", "mappings", "set", "grp_1", "--role", "viewer", "extra"},
		{"risk"},
		{"risk", "bogus"},
		{"risk", "list", "extra"},
		{"risk", "accept"},
		{"risk", "accept", "--target-type", "bogus", "--target", "x", "--owner", "o", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", future},
		{"risk", "accept", "--target-type", "finding", "--target", "x", "--owner", "o", "--justification", "not present", "--expires-at", future, "--vex-status", "not_affected"},
		{"risk", "accept", "--target-type", "finding", "--target", "x", "--owner", "o", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", "bogus"},
		{"risk", "accept", "--target-type", "finding", "--target", "x", "--owner", "o", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", future, "--vex-status", "fixed"},
		{"risk", "accept", "--target-type", "finding", "--target", "x", "--owner", "o", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", future, "extra"},
		{"risk", "revoke"},
		{"risk", "revoke", "ra_1"},
		{"risk", "revoke", "ra_1", "--reason", "   "},
		{"risk", "revoke", "a", "b"},
		{"risk", "vex"},
		{"risk", "vex", "bogus"},
		{"risk", "vex", "export", "extra"},
		{"risk", "vex", "import"},
		{"risk", "vex", "import", "--file", validDocPath, "--owner", "o", "--expires-at", "bogus"},
		{"risk", "vex", "import", "--file", validDocPath, "--owner", "o", "--expires-at", future, "extra"},
	}
	h := newCLI(t)
	for _, tc := range usageCases {
		args := append(append([]string{}, tc...), "--url", srv.URL, "--key", "test-key")
		code, _, errOut := h.run(args...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2 (stderr: %s)", tc, code, errOut)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("invalid invocations made %d HTTP requests", got)
	}

	badJSONPath := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badJSONPath, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write bad json: %v", err)
	}
	nonObjectPath := filepath.Join(tmp, "array.json")
	if err := os.WriteFile(nonObjectPath, []byte(`[1,2,3]`), 0o600); err != nil {
		t.Fatalf("write array json: %v", err)
	}
	errorCases := [][]string{
		{"risk", "vex", "import", "--file", filepath.Join(tmp, "missing.json"), "--owner", "o", "--expires-at", future},
		{"risk", "vex", "import", "--file", badJSONPath, "--owner", "o", "--expires-at", future},
		{"risk", "vex", "import", "--file", nonObjectPath, "--owner", "o", "--expires-at", future},
	}
	for _, tc := range errorCases {
		args := append(append([]string{}, tc...), "--url", srv.URL, "--key", "test-key")
		code, _, errOut := h.run(args...)
		if code != 1 {
			t.Errorf("%v exit code = %d, want 1 (stderr: %s)", tc, code, errOut)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("invalid file invocations made %d HTTP requests", got)
	}
}

func TestCmdEnterpriseExport(t *testing.T) {
	const ocsfJSON = `{"version":"1.3.0","events":[{"class_uid":2002}]}`
	const ndjsonBody = "{\"class_uid\":2002}\n{\"class_uid\":2004}\n"
	rec := &entRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/export/ocsf" {
			if r.URL.Query().Get("format") == "ndjson" {
				w.Header().Set("Content-Type", "application/x-ndjson")
				_, _ = io.WriteString(w, ndjsonBody)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, ocsfJSON)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out, _ := entRun(t, h, append([]string{"export", "ocsf", "--types", "finding,runtime", "--format", "ndjson"}, base...)...)
	if out != ndjsonBody {
		t.Fatalf("ocsf ndjson output = %q, want %q", out, ndjsonBody)
	}
	req := rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/export/ocsf" || req.Auth != "Bearer test-key" {
		t.Fatalf("ocsf request = %+v", req)
	}
	if req.RawQuery != "format=ndjson&types=finding%2Cruntime" {
		t.Fatalf("ocsf query = %q", req.RawQuery)
	}

	outPath := filepath.Join(t.TempDir(), "ocsf.json")
	out, _ = entRun(t, h, append([]string{"export", "ocsf", "--out", outPath, "--json"}, base...)...)
	requireValidJSON(t, out)
	var confirm struct {
		OK     bool     `json:"ok"`
		Out    string   `json:"out"`
		Bytes  int      `json:"bytes"`
		Format string   `json:"format"`
		Types  []string `json:"types"`
	}
	if err := json.Unmarshal([]byte(out), &confirm); err != nil {
		t.Fatalf("decode ocsf confirmation: %v", err)
	}
	if !confirm.OK || confirm.Out != outPath || confirm.Bytes != len(ocsfJSON) || confirm.Format != "json" || len(confirm.Types) != 0 {
		t.Fatalf("ocsf confirmation = %+v", confirm)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read ocsf output: %v", err)
	}
	if string(data) != ocsfJSON {
		t.Fatalf("ocsf file = %q, want %q", string(data), ocsfJSON)
	}
	if info, err := os.Stat(outPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ocsf file mode = %v err=%v", info, err)
	}
	req = rec.last(t)
	if req.RawQuery != "format=json" {
		t.Fatalf("default ocsf query = %q", req.RawQuery)
	}
}

func TestCmdEnterpriseExportTruncationWarnings(t *testing.T) {
	const line = "{\"class_uid\":2002}\n"
	var ocsfCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/export/ocsf" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		switch ocsfCalls.Add(1) {
		case 1:
			w.Header().Set("X-Vulnfrog-Truncated", "true")
		case 2:
			w.Header().Set("X-Vulnfrog-Partial", "true")
		}
		_, _ = io.WriteString(w, line)
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}
	for i := 0; i < 2; i++ {
		code, out, errOut := h.run(append([]string{"export", "ocsf", "--format", "ndjson"}, base...)...)
		if code != 0 {
			t.Fatalf("ocsf truncated run %d exit code = %d, stderr: %s", i+1, code, errOut)
		}
		if out != line {
			t.Fatalf("ocsf truncated run %d output = %q, want %q", i+1, out, line)
		}
		lower := strings.ToLower(errOut)
		if !strings.Contains(lower, "warning") || !strings.Contains(lower, "truncated") || !strings.Contains(lower, "partial") {
			t.Fatalf("ocsf truncated run %d stderr = %q, want warning", i+1, errOut)
		}
	}
	code, out, errOut := h.run(append([]string{"export", "ocsf", "--format", "ndjson"}, base...)...)
	if code != 0 || out != line {
		t.Fatalf("ocsf complete run code=%d out=%q stderr=%q", code, out, errOut)
	}
	if strings.Contains(strings.ToLower(errOut), "warning") {
		t.Fatalf("ocsf complete run stderr = %q, want no warning", errOut)
	}
}

func TestCmdEnterpriseErrorStatuses(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "upstream unavailable"})
	}))
	defer srv.Close()

	tmp := t.TempDir()
	docPath := filepath.Join(tmp, "doc.json")
	if err := os.WriteFile(docPath, []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[]}`), 0o600); err != nil {
		t.Fatalf("write doc: %v", err)
	}
	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)

	cases := [][]string{
		{"export", "ocsf"},
		{"webhooks", "list"},
		{"webhooks", "get", "whk_1"},
		{"webhooks", "add", "--name", "n", "--url", "https://hooks.example.com/hook"},
		{"webhooks", "update", "whk_1", "--name", "n"},
		{"webhooks", "delete", "whk_1"},
		{"webhooks", "test", "whk_1"},
		{"webhooks", "deliveries"},
		{"events"},
		{"cases", "links", "list", "case_1"},
		{"cases", "links", "add", "case_1", "--provider", "jira", "--external-id", "SEC-1", "--url", "https://jira.example.com/browse/SEC-1"},
		{"cases", "links", "delete", "case_1", "link_1"},
		{"scim", "tokens", "list"},
		{"scim", "tokens", "create", "--name", "ci"},
		{"scim", "tokens", "revoke", "sct_1"},
		{"scim", "mappings", "list"},
		{"scim", "mappings", "set", "scg_1", "--role", "viewer"},
		{"risk", "list"},
		{"risk", "accept", "--target-type", "finding", "--target", "fp_1", "--owner", "team", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", future},
		{"risk", "revoke", "ra_1", "--reason", "done"},
		{"risk", "vex", "export"},
		{"risk", "vex", "import", "--file", docPath, "--owner", "team", "--expires-at", future},
	}
	h := newCLI(t)
	for _, tc := range cases {
		before := hits.Load()
		args := append(append([]string{}, tc...), "--url", srv.URL, "--key", "test-key")
		code, _, errOut := h.run(args...)
		if code != 1 {
			t.Errorf("%v exit code = %d, want 1 (stderr: %s)", tc, code, errOut)
		}
		if !strings.Contains(errOut, "HTTP 503") || !strings.Contains(errOut, "upstream unavailable") {
			t.Errorf("%v stderr = %q, want HTTP 503 error", tc, errOut)
		}
		if hits.Load() != before+1 {
			t.Errorf("%v did not make exactly one HTTP request", tc)
		}
	}
}

func TestCmdEnterpriseSCIM(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	expires := now.Add(30 * 24 * time.Hour)
	token := models.SCIMToken{ID: "sct_1", WorkspaceID: "ws_default", Name: "ci", TokenPrefix: "vf_scim_ab", CreatedAt: now}
	group := models.SCIMGroup{
		ID: "scg_1", WorkspaceID: "ws_default", DisplayName: "Engineering", MappedRole: "member",
		MemberIDs: []string{"scu_1", "scu_2"}, CreatedAt: now, UpdatedAt: now,
	}
	rec := &entRecorder{}
	var gotTokenBody map[string]any
	var gotMappingBody struct {
		MappedRole string `json:"mapped_role"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/scim/tokens":
			entWriteJSON(w, map[string]any{"tokens": []models.SCIMToken{token}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/scim/tokens":
			gotTokenBody = nil
			if err := json.Unmarshal(body, &gotTokenBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := token
			out.ExpiresAt = &expires
			entWriteJSON(w, SCIMTokenCreateResponse{Token: out, RawToken: "vf_scim_ab_live_secret"})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/scim/tokens/sct_1":
			entWriteJSON(w, map[string]bool{"ok": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/scim/group-mappings":
			entWriteJSON(w, map[string]any{"groups": []models.SCIMGroup{group}})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/scim/group-mappings/scg_1":
			if err := json.Unmarshal(body, &gotMappingBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := group
			out.MappedRole = gotMappingBody.MappedRole
			entWriteJSON(w, out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out, _ := entRun(t, h, append([]string{"scim", "tokens", "list"}, base...)...)
	for _, want := range []string{"ID", "NAME", "PREFIX", "sct_1", "ci", "vf_scim_ab"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"scim", "tokens", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var tokensResp struct {
		Tokens []models.SCIMToken `json:"tokens"`
	}
	if err := json.Unmarshal([]byte(out), &tokensResp); err != nil {
		t.Fatalf("decode SCIM tokens JSON: %v", err)
	}
	if len(tokensResp.Tokens) != 1 || tokensResp.Tokens[0].ID != "sct_1" {
		t.Fatalf("SCIM tokens JSON = %+v", tokensResp.Tokens)
	}

	out, _ = entRun(t, h, append([]string{"scim", "tokens", "create", "--name", "ci", "--expires-days", "30", "--json"}, base...)...)
	requireValidJSON(t, out)
	var createResp SCIMTokenCreateResponse
	if err := json.Unmarshal([]byte(out), &createResp); err != nil {
		t.Fatalf("decode SCIM token create JSON: %v", err)
	}
	if createResp.RawToken != "vf_scim_ab_live_secret" || createResp.Token.ID != "sct_1" {
		t.Fatalf("SCIM token create JSON = %+v", createResp)
	}
	if gotTokenBody["name"] != "ci" || gotTokenBody["expires_days"] != float64(30) {
		t.Fatalf("SCIM token create body = %v", gotTokenBody)
	}
	req := rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/scim/tokens" {
		t.Fatalf("SCIM token create request = %+v", req)
	}
	out, _ = entRun(t, h, append([]string{"scim", "tokens", "create", "--name", "ci"}, base...)...)
	requireContains(t, out, "vf_scim_ab_live_secret")
	requireContains(t, out, "sct_1")
	req = rec.last(t)
	gotTokenBody = nil
	if err := json.Unmarshal(req.Body, &gotTokenBody); err != nil {
		t.Fatalf("decode SCIM token body: %v", err)
	}
	if _, has := gotTokenBody["expires_days"]; has {
		t.Fatalf("SCIM token body unexpectedly included expires_days: %v", gotTokenBody)
	}

	out, _ = entRun(t, h, append([]string{"scim", "tokens", "revoke", "sct_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	req = rec.last(t)
	if req.Method != http.MethodDelete || req.Path != "/api/v1/scim/tokens/sct_1" {
		t.Fatalf("SCIM token revoke request = %+v", req)
	}

	out, _ = entRun(t, h, append([]string{"scim", "mappings", "list"}, base...)...)
	for _, want := range []string{"ID", "DISPLAY NAME", "MAPPED ROLE", "scg_1", "Engineering", "member", "scu_1"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"scim", "mappings", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var groupsResp struct {
		Groups []models.SCIMGroup `json:"groups"`
	}
	if err := json.Unmarshal([]byte(out), &groupsResp); err != nil {
		t.Fatalf("decode SCIM groups JSON: %v", err)
	}
	if len(groupsResp.Groups) != 1 || groupsResp.Groups[0].ID != "scg_1" {
		t.Fatalf("SCIM groups JSON = %+v", groupsResp.Groups)
	}

	out, _ = entRun(t, h, append([]string{"scim", "mappings", "set", "scg_1", "--role", "admin", "--json"}, base...)...)
	requireValidJSON(t, out)
	var setResp models.SCIMGroup
	if err := json.Unmarshal([]byte(out), &setResp); err != nil {
		t.Fatalf("decode SCIM mapping set JSON: %v", err)
	}
	if setResp.ID != "scg_1" || setResp.MappedRole != "admin" {
		t.Fatalf("SCIM mapping set JSON = %+v", setResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPut || req.Path != "/api/v1/scim/group-mappings/scg_1" {
		t.Fatalf("SCIM mapping set request = %+v", req)
	}
	if gotMappingBody.MappedRole != "admin" {
		t.Fatalf("SCIM mapping body = %+v", gotMappingBody)
	}
	_, _ = entRun(t, h, append([]string{"scim", "mappings", "set", "scg_1", "--role", ""}, base...)...)
	req = rec.last(t)
	gotMappingBody = struct {
		MappedRole string `json:"mapped_role"`
	}{}
	if err := json.Unmarshal(req.Body, &gotMappingBody); err != nil {
		t.Fatalf("decode empty mapping body: %v", err)
	}
	if gotMappingBody.MappedRole != "" {
		t.Fatalf("empty mapped role body = %+v", gotMappingBody)
	}
	var rawMapping map[string]any
	if err := json.Unmarshal(req.Body, &rawMapping); err != nil {
		t.Fatalf("decode raw mapping body: %v", err)
	}
	if v, ok := rawMapping["mapped_role"]; !ok || v != "" {
		t.Fatalf("raw empty mapped role body = %v", rawMapping)
	}
}

func TestCmdEnterpriseRisk(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	expires := now.Add(72 * time.Hour)
	ra := models.RiskAcceptance{
		ID: "ra_1", WorkspaceID: "ws_default", TargetType: models.RiskAcceptanceTargetCVE, TargetValue: "CVE-2024-1234",
		HostID: "hst_1", Owner: "sec-team", ApproverID: "usr_1", JustificationCode: "accepted_business_risk",
		Justification: "accepted risk for test", VEXStatus: "affected", ImpactStatement: "mitigated by waf",
		Status: models.RiskAcceptanceStatusActive, ExpiresAt: expires, CreatedAt: now, UpdatedAt: now,
	}
	openVEX := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://vulnfrog.example/vex/1","author":"sec-team","timestamp":"2026-12-27T12:00:00Z","version":1,"statements":[]}`
	rec := &entRecorder{}
	var gotAcceptBody map[string]any
	var gotRevokeBody map[string]any
	var gotImportBody struct {
		Owner     string          `json:"owner"`
		ExpiresAt string          `json:"expires_at"`
		Document  json.RawMessage `json:"document"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/risk-acceptances":
			entWriteJSON(w, map[string]any{"risk_acceptances": []models.RiskAcceptance{ra}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/risk-acceptances":
			gotAcceptBody = nil
			if err := json.Unmarshal(body, &gotAcceptBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := ra
			out.TargetType = models.RiskAcceptanceTargetType(fmt.Sprint(gotAcceptBody["target_type"]))
			out.TargetValue = fmt.Sprint(gotAcceptBody["target_value"])
			out.Owner = fmt.Sprint(gotAcceptBody["owner"])
			out.JustificationCode = fmt.Sprint(gotAcceptBody["justification_code"])
			out.Justification = fmt.Sprint(gotAcceptBody["justification"])
			out.VEXStatus = fmt.Sprint(gotAcceptBody["vex_status"])
			if v, ok := gotAcceptBody["host_id"]; ok {
				out.HostID = fmt.Sprint(v)
			} else {
				out.HostID = ""
			}
			if v, ok := gotAcceptBody["impact_statement"]; ok {
				out.ImpactStatement = fmt.Sprint(v)
			} else {
				out.ImpactStatement = ""
			}
			entWriteJSON(w, out)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/risk-acceptances/ra_1/revoke":
			gotRevokeBody = nil
			if err := json.Unmarshal(body, &gotRevokeBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := ra
			out.Status = models.RiskAcceptanceStatusRevoked
			out.RevokeReason = fmt.Sprint(gotRevokeBody["reason"])
			revokedAt := now
			out.RevokedAt = &revokedAt
			entWriteJSON(w, out)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/vex/openvex.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, openVEX)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/vex/import":
			if err := json.Unmarshal(body, &gotImportBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			entWriteJSON(w, OpenVEXImportResponse{Imported: 1, RiskAcceptances: []models.RiskAcceptance{ra}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	future := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	expiresStr := future.Format(time.RFC3339)
	docPath := filepath.Join(t.TempDir(), "openvex.json")
	if err := os.WriteFile(docPath, []byte(openVEX), 0o600); err != nil {
		t.Fatalf("write openvex doc: %v", err)
	}

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out, _ := entRun(t, h, append([]string{"risk", "list"}, base...)...)
	for _, want := range []string{"ID", "TARGET TYPE", "TARGET", "ra_1", "cve", "CVE-2024-1234", "sec-team", "active", "affected"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"risk", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var listResp struct {
		RiskAcceptances []models.RiskAcceptance `json:"risk_acceptances"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil {
		t.Fatalf("decode risk list JSON: %v", err)
	}
	if len(listResp.RiskAcceptances) != 1 || listResp.RiskAcceptances[0].ID != "ra_1" {
		t.Fatalf("risk list JSON = %+v", listResp.RiskAcceptances)
	}

	out, _ = entRun(t, h, append([]string{
		"risk", "accept", "--target-type", "cve", "--target", "CVE-2024-1234", "--owner", "sec-team",
		"--justification-code", "accepted_business_risk", "--justification", "accepted risk for test",
		"--expires-at", expiresStr, "--host-id", "hst_1", "--vex-status", "affected", "--impact", "mitigated by waf", "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var acceptResp models.RiskAcceptance
	if err := json.Unmarshal([]byte(out), &acceptResp); err != nil {
		t.Fatalf("decode risk accept JSON: %v", err)
	}
	if acceptResp.ID != "ra_1" || acceptResp.TargetValue != "CVE-2024-1234" {
		t.Fatalf("risk accept JSON = %+v", acceptResp)
	}
	req := rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/risk-acceptances" {
		t.Fatalf("risk accept request = %+v", req)
	}
	if gotAcceptBody["target_type"] != "cve" || gotAcceptBody["target_value"] != "CVE-2024-1234" ||
		gotAcceptBody["owner"] != "sec-team" || gotAcceptBody["justification_code"] != "accepted_business_risk" ||
		gotAcceptBody["justification"] != "accepted risk for test" || gotAcceptBody["expires_at"] != expiresStr ||
		gotAcceptBody["host_id"] != "hst_1" || gotAcceptBody["vex_status"] != "affected" ||
		gotAcceptBody["impact_statement"] != "mitigated by waf" {
		t.Fatalf("risk accept body = %v", gotAcceptBody)
	}
	_, _ = entRun(t, h, append([]string{
		"risk", "accept", "--target-type", "finding", "--target", "fp_1", "--owner", "team",
		"--justification-code", "component_not_present", "--justification", "not present", "--expires-at", expiresStr,
	}, base...)...)
	req = rec.last(t)
	gotAcceptBody = nil
	if err := json.Unmarshal(req.Body, &gotAcceptBody); err != nil {
		t.Fatalf("decode minimal risk accept body: %v", err)
	}
	if gotAcceptBody["vex_status"] != "not_affected" {
		t.Fatalf("default vex_status = %v", gotAcceptBody["vex_status"])
	}
	if _, has := gotAcceptBody["host_id"]; has {
		t.Fatalf("minimal risk accept unexpectedly included host_id: %v", gotAcceptBody)
	}
	if _, has := gotAcceptBody["impact_statement"]; has {
		t.Fatalf("minimal risk accept unexpectedly included impact_statement: %v", gotAcceptBody)
	}
	_, _ = entRun(t, h, append([]string{
		"risk", "accept", "--target-type", "cve", "--target", "CVE-2024-1234", "--owner", "team",
		"--justification", "not reachable from untrusted networks", "--impact", "not reachable from untrusted networks",
		"--expires-at", expiresStr, "--vex-status", "not_affected", "--json",
	}, base...)...)
	req = rec.last(t)
	gotAcceptBody = nil
	if err := json.Unmarshal(req.Body, &gotAcceptBody); err != nil {
		t.Fatalf("decode impact-only risk accept body: %v", err)
	}
	if gotAcceptBody["vex_status"] != "not_affected" || gotAcceptBody["justification_code"] != "" ||
		gotAcceptBody["impact_statement"] != "not reachable from untrusted networks" {
		t.Fatalf("impact-only risk accept body = %v", gotAcceptBody)
	}
	_, _ = entRun(t, h, append([]string{
		"risk", "accept", "--target-type", "cve", "--target", "CVE-2024-1234", "--owner", "team",
		"--justification", "investigating reachability of vulnerable code",
		"--expires-at", expiresStr, "--vex-status", "under_investigation", "--json",
	}, base...)...)
	req = rec.last(t)
	gotAcceptBody = nil
	if err := json.Unmarshal(req.Body, &gotAcceptBody); err != nil {
		t.Fatalf("decode under_investigation risk accept body: %v", err)
	}
	if gotAcceptBody["vex_status"] != "under_investigation" || gotAcceptBody["justification_code"] != "" {
		t.Fatalf("under_investigation risk accept body = %v", gotAcceptBody)
	}

	out, _ = entRun(t, h, append([]string{"risk", "revoke", "ra_1", "--reason", "upgraded", "--json"}, base...)...)
	requireValidJSON(t, out)
	var revokeResp models.RiskAcceptance
	if err := json.Unmarshal([]byte(out), &revokeResp); err != nil {
		t.Fatalf("decode risk revoke JSON: %v", err)
	}
	if revokeResp.Status != models.RiskAcceptanceStatusRevoked || revokeResp.RevokeReason != "upgraded" {
		t.Fatalf("risk revoke JSON = %+v", revokeResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/risk-acceptances/ra_1/revoke" {
		t.Fatalf("risk revoke request = %+v", req)
	}
	if gotRevokeBody["reason"] != "upgraded" {
		t.Fatalf("risk revoke body = %v", gotRevokeBody)
	}
	beforeReasonless := rec.count()
	if code, _, errOut := h.run(append([]string{"risk", "revoke", "ra_1"}, base...)...); code != 2 || !strings.Contains(errOut, "--reason") {
		t.Fatalf("reasonless revoke code = %d stderr = %q, want usage error", code, errOut)
	}
	if rec.count() != beforeReasonless {
		t.Fatal("reasonless revoke made an HTTP request")
	}

	out, _ = entRun(t, h, append([]string{"risk", "vex", "export"}, base...)...)
	if out != openVEX {
		t.Fatalf("vex export output = %q, want %q", out, openVEX)
	}
	req = rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/vex/openvex.json" {
		t.Fatalf("vex export request = %+v", req)
	}
	outPath := filepath.Join(t.TempDir(), "openvex.json")
	out, _ = entRun(t, h, append([]string{"risk", "vex", "export", "--out", outPath, "--json"}, base...)...)
	requireValidJSON(t, out)
	var exportConfirm struct {
		OK    bool   `json:"ok"`
		Out   string `json:"out"`
		Bytes int    `json:"bytes"`
	}
	if err := json.Unmarshal([]byte(out), &exportConfirm); err != nil {
		t.Fatalf("decode vex export confirmation: %v", err)
	}
	if !exportConfirm.OK || exportConfirm.Out != outPath || exportConfirm.Bytes != len(openVEX) {
		t.Fatalf("vex export confirmation = %+v", exportConfirm)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read vex export file: %v", err)
	}
	if string(data) != openVEX {
		t.Fatalf("vex export file = %q, want %q", string(data), openVEX)
	}
	if info, err := os.Stat(outPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("vex export file mode = %v err=%v", info, err)
	}

	out, _ = entRun(t, h, append([]string{
		"risk", "vex", "import", "--file", docPath, "--owner", "sec-team", "--expires-at", expiresStr, "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var importResp OpenVEXImportResponse
	if err := json.Unmarshal([]byte(out), &importResp); err != nil {
		t.Fatalf("decode vex import JSON: %v", err)
	}
	if importResp.Imported != 1 || len(importResp.RiskAcceptances) != 1 || importResp.RiskAcceptances[0].ID != "ra_1" {
		t.Fatalf("vex import JSON = %+v", importResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/vex/import" {
		t.Fatalf("vex import request = %+v", req)
	}
	if gotImportBody.Owner != "sec-team" || gotImportBody.ExpiresAt != expiresStr {
		t.Fatalf("vex import body = %+v", gotImportBody)
	}
	var docObj map[string]any
	if err := json.Unmarshal(gotImportBody.Document, &docObj); err != nil {
		t.Fatalf("vex import document is invalid: %v", err)
	}
	if docObj["@context"] != "https://openvex.dev/ns/v0.2.0" {
		t.Fatalf("vex import document = %v", docObj)
	}
	out, _ = entRun(t, h, append([]string{
		"risk", "vex", "import", "--file", docPath, "--owner", "sec-team", "--expires-at", expiresStr,
	}, base...)...)
	requireContains(t, out, "Imported 1 risk acceptance(s)")
}
