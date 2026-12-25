package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type fakeSignals struct {
	records    []store.SignalRecord
	floorSeq   int64
	lastQuery  store.SignalQuery
	calls      int
	forceError error
}

func (f *fakeSignals) GetSignalHead(ctx context.Context, workspaceID, kind string) (store.SignalHead, error) {
	return store.SignalHead{WorkspaceID: workspaceID, Kind: kind}, nil
}

func (f *fakeSignals) PruneExpiredSignals(ctx context.Context, now time.Time) (int64, error) {
	return 0, nil
}

func (f *fakeSignals) PollSignals(ctx context.Context, q store.SignalQuery) (store.SignalPage, error) {
	f.calls++
	f.lastQuery = q
	if f.forceError != nil {
		return store.SignalPage{}, f.forceError
	}
	var head int64
	for _, r := range f.records {
		if r.WorkspaceID == q.WorkspaceID && r.Kind == q.Kind && r.Seq > head {
			head = r.Seq
		}
	}
	if !q.HasCursor {
		return store.SignalPage{
			Records:   []store.SignalRecord{},
			HeadSeq:   head,
			FloorSeq:  f.floorSeq,
			NextSeq:   head,
			HasMore:   false,
			Truncated: false,
		}, nil
	}
	after := q.AfterSeq
	truncated := false
	if f.floorSeq > 0 && after < f.floorSeq {
		truncated = true
		after = f.floorSeq - 1
	}
	var filtered []store.SignalRecord
	for _, r := range f.records {
		if r.WorkspaceID != q.WorkspaceID || r.Kind != q.Kind || r.Seq <= after {
			continue
		}
		if q.MaxSeq > 0 && r.Seq > q.MaxSeq {
			continue
		}
		if q.HostID != "" && r.HostID != q.HostID {
			continue
		}
		if q.MinSeverityRank > 0 && r.SeverityRank < q.MinSeverityRank {
			continue
		}
		filtered = append(filtered, r)
	}
	if q.HasMaxAge {
		minTime := q.Now.Add(-q.MaxAge)
		kept := filtered[:0]
		for _, r := range filtered {
			if r.OccurredAt.Before(minTime) {
				truncated = true
				continue
			}
			kept = append(kept, r)
		}
		filtered = kept
	}
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultSignalPollLimit
	}
	hasMore := len(filtered) > limit
	out := filtered
	if hasMore {
		out = filtered[:limit]
	}
	effectiveHead := head
	if q.MaxSeq > 0 && effectiveHead > q.MaxSeq {
		effectiveHead = q.MaxSeq
	}
	nextSeq := effectiveHead
	if len(out) > 0 && hasMore {
		nextSeq = out[len(out)-1].Seq
	}
	if nextSeq < after {
		nextSeq = after
	}
	records := append([]store.SignalRecord(nil), out...)
	return store.SignalPage{
		Records:   records,
		HeadSeq:   effectiveHead,
		FloorSeq:  f.floorSeq,
		NextSeq:   nextSeq,
		HasMore:   hasMore,
		Truncated: truncated,
	}, nil
}

type signalTestStore struct {
	store.Store
	reader store.SignalReader
}

func (s *signalTestStore) GetSignalHead(ctx context.Context, workspaceID, kind string) (store.SignalHead, error) {
	return s.reader.GetSignalHead(ctx, workspaceID, kind)
}

func (s *signalTestStore) PollSignals(ctx context.Context, q store.SignalQuery) (store.SignalPage, error) {
	return s.reader.PollSignals(ctx, q)
}

func (s *signalTestStore) PruneExpiredSignals(ctx context.Context, now time.Time) (int64, error) {
	return s.reader.PruneExpiredSignals(ctx, now)
}

func newEventsTestServer(t *testing.T) (*Server, store.Store, *auth.LocalAdminAuth, *fakeSignals) {
	t.Helper()
	s, st, a := newTestServer(t)
	fake := &fakeSignals{}
	s.store = &signalTestStore{Store: st, reader: fake}
	return s, st, a, fake
}

type evError struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data"`
}

type evEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *evError        `json:"error"`
}

func evMeta() map[string]any {
	return map[string]any{
		"io.modelcontextprotocol/protocolVersion":    modernProtocolVersion,
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
}

func evEncodeMCPHeaderName(name string) string {
	if name == "" {
		return ""
	}
	encode := strings.HasPrefix(name, "=?base64?")
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] >= 0x7f {
			encode = true
			break
		}
	}
	if !encode {
		return name
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(name)) + "?="
}

func evModernHeaders(method, name string) map[string]string {
	h := map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           method,
	}
	if isNamedMethod(method) {
		h["Mcp-Name"] = evEncodeMCPHeaderName(name)
	}
	return h
}

func evBuildRequest(t *testing.T, token, method string, params any, headers map[string]string, extraHeaders map[string][]string) *http.Request {
	t.Helper()
	isModern := headers["MCP-Protocol-Version"] == modernProtocolVersion
	payload := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	switch {
	case isModern:
		m, ok := params.(map[string]any)
		if !ok || m == nil {
			m = map[string]any{}
		}
		clone := make(map[string]any, len(m)+1)
		for k, v := range m {
			clone[k] = v
		}
		if _, ok := clone["_meta"]; !ok {
			clone["_meta"] = evMeta()
		}
		payload["params"] = clone
	case params != nil:
		payload["params"] = params
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for k, values := range extraHeaders {
		for _, v := range values {
			req.Header.Add(k, v)
		}
	}
	return req
}

func evRequest(t *testing.T, s *Server, token, method string, params any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := evBuildRequest(t, token, method, params, headers, nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func evRawRequest(t *testing.T, s *Server, token, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func evDecode(t *testing.T, rec *httptest.ResponseRecorder) evEnvelope {
	t.Helper()
	var env evEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope status=%d body=%q: %v", rec.Code, rec.Body.String(), err)
	}
	return env
}

func evResultMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	env := evDecode(t, rec)
	if env.Error != nil {
		t.Fatalf("unexpected rpc error: %+v", env.Error)
	}
	var out map[string]any
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("decode result %q: %v", string(env.Result), err)
	}
	return out
}

func evExpectErrorStatus(t *testing.T, rec *httptest.ResponseRecorder, status, code int, message string) *evError {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d, body %s", rec.Code, status, rec.Body.String())
	}
	env := evDecode(t, rec)
	if env.Error == nil {
		t.Fatalf("expected rpc error code %d, got result %s", code, string(env.Result))
	}
	if env.Error.Code != code {
		t.Fatalf("error code = %d, want %d (message %q)", env.Error.Code, code, env.Error.Message)
	}
	if message != "" && env.Error.Message != message {
		t.Fatalf("error message = %q, want %q", env.Error.Message, message)
	}
	return env.Error
}

func evExpectError(t *testing.T, rec *httptest.ResponseRecorder, code int, message string) *evError {
	t.Helper()
	return evExpectErrorStatus(t, rec, http.StatusOK, code, message)
}

func evEventNames(t *testing.T, result map[string]any) []string {
	t.Helper()
	raw, ok := result["events"]
	if !ok {
		t.Fatal("result missing events")
	}
	list, ok := raw.([]any)
	if !ok {
		t.Fatalf("events has type %T, want array", raw)
	}
	names := make([]string, 0, len(list))
	for _, item := range list {
		m := asMap(t, item)
		name, _ := m["name"].(string)
		names = append(names, name)
	}
	return names
}

func evPoll(t *testing.T, s *Server, token, name string, args any, cursor string, maxEvents *int, maxAgeMs *int64) (map[string]any, *evError) {
	t.Helper()
	params := map[string]any{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	if cursor != "" {
		params["cursor"] = cursor
	}
	if maxEvents != nil {
		params["maxEvents"] = *maxEvents
	}
	if maxAgeMs != nil {
		params["maxAgeMs"] = *maxAgeMs
	}
	rec := evRequest(t, s, token, "events/poll", params, evModernHeaders("events/poll", name))
	env := evDecode(t, rec)
	if env.Error != nil {
		return nil, env.Error
	}
	var out map[string]any
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("decode poll result: %v", err)
	}
	return out, nil
}

func evSeedSignal(workspaceID, kind string, seq int64, at time.Time, hostID, findingID string, rank int, change string) store.SignalRecord {
	return store.SignalRecord{
		WorkspaceID:  workspaceID,
		Kind:         kind,
		Seq:          seq,
		EventID:      fmt.Sprintf("evt_%s_%d", kind, seq),
		OccurredAt:   at,
		HostID:       hostID,
		FindingID:    findingID,
		Category:     models.CategoryRuntime,
		SeverityRank: rank,
		RuleID:       "rule_" + kind,
		ChangeKind:   change,
	}
}

func evCreateOAuthToken(t *testing.T, st store.Store, a *auth.LocalAdminAuth, id, userID, workspaceID string, perms []string) string {
	t.Helper()
	raw, hash, _, err := a.GenerateToken("vfo")
	if err != nil {
		t.Fatalf("generate oauth token: %v", err)
	}
	now := time.Now().UTC()
	if err := st.CreateOAuthToken(context.Background(), models.OAuthToken{
		ID:          id,
		TokenHash:   hash,
		UserID:      userID,
		WorkspaceID: workspaceID,
		Scope:       auth.ScopeRead,
		Permissions: perms,
		ExpiresAt:   now.Add(time.Hour),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create oauth token %s: %v", id, err)
	}
	return raw
}

func evCreateOAuthUser(t *testing.T, st store.Store, a *auth.LocalAdminAuth, workspaceID, email string) string {
	t.Helper()
	ctx := context.Background()
	user, err := a.CreateUserWithPassword(ctx, workspaceID, email, "supersecret", models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}
	role, err := st.GetWorkspaceRoleByName(ctx, workspaceID, models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("get owner role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, workspaceID, user.ID, role.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}
	return user.ID
}

func evFleetOperatorPermissions() []string {
	return []string{
		models.PermHostsRead,
		models.PermFindingsRead,
		models.PermComplianceRead,
		models.PermLogsRead,
		models.PermFIMRead,
		models.PermRuntimeRead,
		models.PermAlertsRead,
		models.PermMembersRead,
		models.PermHostsEnroll,
		models.PermFindingsSuppress,
		models.PermAlertsWrite,
		models.PermComplianceExport,
		models.PermCompliancePolicy,
	}
}

func TestLegacyProtocolPreservedAndDiscoverInterleaved(t *testing.T) {
	t.Parallel()
	s, _, a, _ := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)

	rec := evRequest(t, s, token, "initialize", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d", rec.Code)
	}
	if got := rec.Header().Get("MCP-Protocol-Version"); got != "" {
		t.Fatalf("legacy initialize response protocol header = %q, want empty", got)
	}
	initResult := evResultMap(t, rec)
	if initResult["protocolVersion"] != protocolVersion {
		t.Fatalf("initialize protocolVersion = %v, want %s", initResult["protocolVersion"], protocolVersion)
	}
	serverInfo := asMap(t, initResult["serverInfo"])
	if serverInfo["name"] != "vulnfrog" || serverInfo["version"] != version.Version {
		t.Fatalf("serverInfo = %+v", serverInfo)
	}
	caps := asMap(t, initResult["capabilities"])
	if _, ok := caps["extensions"]; ok {
		t.Fatalf("legacy initialize advertised extensions: %+v", caps)
	}
	toolsCap := asMap(t, caps["tools"])
	if toolsCap["listChanged"] != false {
		t.Fatalf("tools capability = %+v", toolsCap)
	}
	if _, ok := caps["prompts"]; !ok {
		t.Fatalf("legacy initialize missing prompts capability: %+v", caps)
	}

	legacyTools := evResultMap(t, evRequest(t, s, token, "tools/list", nil, nil))
	if _, ok := legacyTools["resultType"]; ok {
		t.Fatalf("legacy tools/list included resultType: %+v", legacyTools)
	}
	if _, ok := legacyTools["ttlMs"]; ok {
		t.Fatalf("legacy tools/list included ttlMs: %+v", legacyTools)
	}
	if _, ok := legacyTools["cacheScope"]; ok {
		t.Fatalf("legacy tools/list included cacheScope: %+v", legacyTools)
	}
	if got := len(asSlice(t, legacyTools["tools"])); got != 38 {
		t.Fatalf("legacy tools count = %d, want 38", got)
	}
	legacyPrompts := evResultMap(t, evRequest(t, s, token, "prompts/list", nil, nil))
	if _, ok := legacyPrompts["resultType"]; ok {
		t.Fatalf("legacy prompts/list included resultType: %+v", legacyPrompts)
	}
	if got := len(asSlice(t, legacyPrompts["prompts"])); got != 4 {
		t.Fatalf("legacy prompts count = %d, want 4", got)
	}

	discoverRec := evRequest(t, s, token, "server/discover", nil, evModernHeaders("server/discover", ""))
	if got := discoverRec.Header().Get("MCP-Protocol-Version"); got != modernProtocolVersion {
		t.Fatalf("discover response protocol header = %q, want %s", got, modernProtocolVersion)
	}
	discover := evResultMap(t, discoverRec)
	if discover["resultType"] != "complete" || discover["ttlMs"] != float64(0) || discover["cacheScope"] != "private" {
		t.Fatalf("discover metadata = %+v", discover)
	}
	if _, ok := discover["protocolVersion"]; ok {
		t.Fatalf("discover retains legacy protocolVersion field: %+v", discover)
	}
	if _, ok := discover["serverInfo"]; ok {
		t.Fatalf("discover retains legacy serverInfo field: %+v", discover)
	}
	supported := asStrings(t, discover["supportedVersions"])
	if len(supported) != 2 || supported[0] != modernProtocolVersion || supported[1] != protocolVersion {
		t.Fatalf("discover supportedVersions = %v", supported)
	}
	dCaps := asMap(t, discover["capabilities"])
	exts := asMap(t, dCaps["extensions"])
	if _, ok := exts[eventsExtensionID]; !ok {
		t.Fatalf("discover extensions = %+v, want %s", exts, eventsExtensionID)
	}
	if _, ok := dCaps["tools"]; !ok {
		t.Fatalf("discover capabilities missing tools: %+v", dCaps)
	}
	if _, ok := dCaps["prompts"]; !ok {
		t.Fatalf("discover capabilities missing prompts: %+v", dCaps)
	}
	meta := asMap(t, discover["_meta"])
	dInfo := asMap(t, meta["io.modelcontextprotocol/serverInfo"])
	if dInfo["name"] != "vulnfrog" || dInfo["version"] != version.Version {
		t.Fatalf("discover serverInfo = %+v", dInfo)
	}

	legacyInitAgain := evResultMap(t, evRequest(t, s, token, "initialize", nil, nil))
	if legacyInitAgain["protocolVersion"] != protocolVersion {
		t.Fatalf("interleaved initialize protocolVersion = %v", legacyInitAgain["protocolVersion"])
	}
	if _, ok := asMap(t, legacyInitAgain["capabilities"])["extensions"]; ok {
		t.Fatal("interleaved legacy initialize leaked extensions")
	}
	modernTools := evResultMap(t, evRequest(t, s, token, "tools/list", nil, evModernHeaders("tools/list", "")))
	if modernTools["resultType"] != "complete" || modernTools["ttlMs"] != float64(0) || modernTools["cacheScope"] != "private" {
		t.Fatalf("modern tools/list metadata = %+v", modernTools)
	}
	if got := len(asSlice(t, modernTools["tools"])); got != 38 {
		t.Fatalf("modern tools count = %d, want 38", got)
	}
	modernPrompts := evResultMap(t, evRequest(t, s, token, "prompts/list", nil, evModernHeaders("prompts/list", "")))
	if modernPrompts["resultType"] != "complete" || modernPrompts["ttlMs"] != float64(0) || modernPrompts["cacheScope"] != "private" {
		t.Fatalf("modern prompts/list metadata = %+v", modernPrompts)
	}
	if got := len(asSlice(t, modernPrompts["prompts"])); got != 4 {
		t.Fatalf("modern prompts count = %d, want 4", got)
	}

	legacyCall := evResultMap(t, evRequest(t, s, token, "tools/call", map[string]any{"name": "list_hosts", "arguments": map[string]any{}}, nil))
	if _, ok := legacyCall["resultType"]; ok {
		t.Fatalf("legacy tools/call included resultType: %+v", legacyCall)
	}
	modernCall := evResultMap(t, evRequest(t, s, token, "tools/call", map[string]any{"name": "list_hosts", "arguments": map[string]any{}}, evModernHeaders("tools/call", "list_hosts")))
	if modernCall["resultType"] != "complete" {
		t.Fatalf("modern tools/call resultType = %v", modernCall["resultType"])
	}
	modernErrorCall := evResultMap(t, evRequest(t, s, token, "tools/call", map[string]any{"name": "get_host_detail", "arguments": map[string]any{}}, evModernHeaders("tools/call", "get_host_detail")))
	if modernErrorCall["isError"] != true || modernErrorCall["resultType"] != "complete" {
		t.Fatalf("modern tools/call error result = %+v", modernErrorCall)
	}

	legacyPrompt := evResultMap(t, evRequest(t, s, token, "prompts/get", map[string]any{"name": "triage_fleet", "arguments": map[string]any{}}, nil))
	if _, ok := legacyPrompt["resultType"]; ok {
		t.Fatalf("legacy prompts/get included resultType: %+v", legacyPrompt)
	}
	modernPrompt := evResultMap(t, evRequest(t, s, token, "prompts/get", map[string]any{"name": "triage_fleet", "arguments": map[string]any{}}, evModernHeaders("prompts/get", "triage_fleet")))
	if modernPrompt["resultType"] != "complete" {
		t.Fatalf("modern prompts/get resultType = %v", modernPrompt["resultType"])
	}

	legacyToolsAgain := evResultMap(t, evRequest(t, s, token, "tools/list", nil, nil))
	if _, ok := legacyToolsAgain["resultType"]; ok {
		t.Fatal("interleaved legacy tools/list leaked resultType")
	}
}

func TestOriginValidation(t *testing.T) {
	t.Parallel()
	s, _, a, _ := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)

	allowed := []string{
		"",
		"https://vulnfrog.test",
		"https://vulnfrog.test:443",
		"https://VULNFROG.TEST",
	}
	for _, origin := range allowed {
		headers := map[string]string{}
		if origin != "" {
			headers["Origin"] = origin
		}
		rec := evRequest(t, s, token, "initialize", nil, headers)
		if rec.Code != http.StatusOK {
			t.Errorf("origin %q status = %d, want 200: %s", origin, rec.Code, rec.Body.String())
		}
	}

	rejected := []string{
		"",
		"null",
		"https://evil.test",
		"http://vulnfrog.test",
		"https://vulnfrog.test/",
		"https://vulnfrog.test/path",
		"https://vulnfrog.test?x=1",
		"https://vulnfrog.test?",
		"https://vulnfrog.test#frag",
		"https://vulnfrog.test#",
		"https://user@vulnfrog.test",
		"https://vulnfrog.test:",
		"ftp://vulnfrog.test",
		"https://vulnfrog.test:8443",
		"not a url",
	}
	for _, origin := range rejected {
		rec := evRequest(t, s, token, "initialize", nil, map[string]string{"Origin": origin})
		if rec.Code != http.StatusForbidden {
			t.Errorf("origin %q status = %d, want 403", origin, rec.Code)
			continue
		}
		if !strings.Contains(rec.Body.String(), `"forbidden origin"`) {
			t.Errorf("origin %q body = %s", origin, rec.Body.String())
		}
	}

	dupReq := evBuildRequest(t, token, "initialize", nil, nil, map[string][]string{
		"Origin": {"https://vulnfrog.test", "https://vulnfrog.test"},
	})
	dupRec := httptest.NewRecorder()
	s.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusForbidden {
		t.Fatalf("duplicate Origin status = %d, want 403", dupRec.Code)
	}

	origBase := s.baseURL
	t.Cleanup(func() { s.baseURL = origBase })
	for _, tc := range []struct {
		base    string
		allowed []string
		reject  []string
	}{
		{
			base:    "http://[::1]:8080",
			allowed: []string{"http://[::1]:8080"},
			reject:  []string{"http://[::1]", "https://[::1]:8080", "http://[::1]:8081", "http://[0:0:0:0:0:0:0:1]:8080"},
		},
		{
			base:    "https://[2001:db8::1]",
			allowed: []string{"https://[2001:db8::1]", "https://[2001:DB8::1]:443"},
			reject:  []string{"https://[2001:db8::1]:444", "http://[2001:db8::1]"},
		},
	} {
		s.baseURL = tc.base
		for _, origin := range tc.allowed {
			rec := evRequest(t, s, token, "initialize", nil, map[string]string{"Origin": origin})
			if rec.Code != http.StatusOK {
				t.Errorf("base %q origin %q status = %d, want 200", tc.base, origin, rec.Code)
			}
		}
		for _, origin := range tc.reject {
			rec := evRequest(t, s, token, "initialize", nil, map[string]string{"Origin": origin})
			if rec.Code != http.StatusForbidden {
				t.Errorf("base %q origin %q status = %d, want 403", tc.base, origin, rec.Code)
			}
		}
	}
	s.baseURL = origBase

	rec := evRequest(t, s, "", "initialize", nil, map[string]string{"Origin": "https://evil.test"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("rejected origin without auth status = %d, want 403", rec.Code)
	}
}

func TestProtocolAndHeaderValidation(t *testing.T) {
	t.Parallel()
	s, st, a, _ := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)

	errBody := evExpectErrorStatus(t, evRequest(t, s, token, "initialize", nil, map[string]string{"MCP-Protocol-Version": "2026-01-01"}), http.StatusBadRequest, -32022, "")
	if errBody.Data["requested"] != "2026-01-01" {
		t.Fatalf("version error data = %+v", errBody.Data)
	}
	supported := asStrings(t, errBody.Data["supported"])
	if len(supported) != 2 || supported[0] != modernProtocolVersion || supported[1] != protocolVersion {
		t.Fatalf("version error supported = %v", supported)
	}

	for _, method := range []string{"server/discover", "events/list"} {
		e := evExpectErrorStatus(t, evRequest(t, s, token, method, nil, map[string]string{
			"MCP-Protocol-Version": protocolVersion,
			"Mcp-Method":           method,
		}), http.StatusBadRequest, -32022, "")
		if e.Data["requested"] != protocolVersion {
			t.Fatalf("%s version error requested = %v", method, e.Data["requested"])
		}
		supported := asStrings(t, e.Data["supported"])
		if len(supported) != 1 || supported[0] != modernProtocolVersion {
			t.Fatalf("%s version error supported = %v", method, supported)
		}
	}

	bodyLegacy := evExpectErrorStatus(t, evRequest(t, s, token, "events/list", map[string]any{
		"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": protocolVersion},
	}, map[string]string{"Mcp-Method": "events/list"}), http.StatusBadRequest, -32022, "")
	if bodyLegacy.Data["requested"] != protocolVersion {
		t.Fatalf("body legacy version data = %+v", bodyLegacy.Data)
	}

	evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", map[string]any{
		"_meta": "not-an-object",
	}, nil), http.StatusBadRequest, -32602, "Invalid params")
	evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", map[string]any{
		"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": 123},
	}, nil), http.StatusBadRequest, -32022, "")
	evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", map[string]any{
		"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-01-01"},
	}, nil), http.StatusBadRequest, -32022, "")

	mismatch := evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", map[string]any{
		"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": protocolVersion},
	}, map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "tools/list",
	}), http.StatusBadRequest, -32020, "")
	if mismatch.Data["header"] != "MCP-Protocol-Version" || mismatch.Data["expected"] != protocolVersion || mismatch.Data["actual"] != modernProtocolVersion {
		t.Fatalf("version header mismatch data = %+v", mismatch.Data)
	}

	bodyModernMissingHeader := evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", map[string]any{
		"_meta": evMeta(),
	}, map[string]string{"Mcp-Method": "tools/list"}), http.StatusBadRequest, -32020, "")
	if bodyModernMissingHeader.Data["header"] != "MCP-Protocol-Version" || bodyModernMissingHeader.Data["expected"] != modernProtocolVersion || bodyModernMissingHeader.Data["actual"] != "" {
		t.Fatalf("missing protocol header data = %+v", bodyModernMissingHeader.Data)
	}

	missingMethod := evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", nil, map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
	}), http.StatusBadRequest, -32020, "")
	if missingMethod.Data["header"] != "Mcp-Method" || missingMethod.Data["expected"] != "tools/list" || missingMethod.Data["actual"] != "" {
		t.Fatalf("missing Mcp-Method data = %+v", missingMethod.Data)
	}

	bodyDiscoverMissingHeader := evExpectErrorStatus(t, evRequest(t, s, token, "server/discover", map[string]any{
		"_meta": evMeta(),
	}, map[string]string{"Mcp-Method": "server/discover"}), http.StatusBadRequest, -32020, "")
	if bodyDiscoverMissingHeader.Data["header"] != "MCP-Protocol-Version" || bodyDiscoverMissingHeader.Data["expected"] != modernProtocolVersion {
		t.Fatalf("discover missing header data = %+v", bodyDiscoverMissingHeader.Data)
	}

	versionlessDiscover := evExpectErrorStatus(t, evRequest(t, s, token, "server/discover", nil, map[string]string{"Mcp-Method": "server/discover"}), http.StatusBadRequest, -32602, "Invalid params")
	_ = versionlessDiscover

	methodErr := evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", nil, map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "prompts/list",
	}), http.StatusBadRequest, -32020, "")
	if methodErr.Data["header"] != "Mcp-Method" || methodErr.Data["expected"] != "tools/list" || methodErr.Data["actual"] != "prompts/list" {
		t.Fatalf("Mcp-Method error data = %+v", methodErr.Data)
	}
	legacyMethodErr := evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", nil, map[string]string{"Mcp-Method": "prompts/list"}), http.StatusBadRequest, -32020, "")
	if legacyMethodErr.Data["header"] != "Mcp-Method" || legacyMethodErr.Data["expected"] != "tools/list" || legacyMethodErr.Data["actual"] != "prompts/list" {
		t.Fatalf("legacy Mcp-Method error data = %+v", legacyMethodErr.Data)
	}
	if rec := evRequest(t, s, token, "tools/list", nil, map[string]string{"Mcp-Method": "tools/list"}); rec.Code != http.StatusOK {
		t.Fatalf("legacy matching Mcp-Method status = %d", rec.Code)
	}
	if env := evDecode(t, evRequest(t, s, token, "tools/list", nil, map[string]string{"Mcp-Method": "tools/list"})); env.Error != nil {
		t.Fatalf("legacy matching Mcp-Method error = %+v", env.Error)
	}

	legacyNameErr := evExpectErrorStatus(t, evRequest(t, s, token, "tools/call", map[string]any{
		"name": "list_hosts", "arguments": map[string]any{},
	}, map[string]string{"Mcp-Name": "other_tool"}), http.StatusBadRequest, -32020, "")
	if legacyNameErr.Data["header"] != "Mcp-Name" || legacyNameErr.Data["expected"] != "list_hosts" || legacyNameErr.Data["actual"] != "other_tool" {
		t.Fatalf("legacy Mcp-Name error data = %+v", legacyNameErr.Data)
	}
	if env := evDecode(t, evRequest(t, s, token, "tools/call", map[string]any{
		"name": "list_hosts", "arguments": map[string]any{},
	}, map[string]string{"Mcp-Name": "list_hosts"})); env.Error != nil {
		t.Fatalf("legacy matching Mcp-Name error = %+v", env.Error)
	}

	nameErr := evExpectErrorStatus(t, evRequest(t, s, token, "tools/call", map[string]any{
		"name": "list_hosts", "arguments": map[string]any{},
	}, map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "tools/call",
		"Mcp-Name":             "other_tool",
	}), http.StatusBadRequest, -32020, "")
	if nameErr.Data["header"] != "Mcp-Name" || nameErr.Data["expected"] != "list_hosts" || nameErr.Data["actual"] != "other_tool" {
		t.Fatalf("Mcp-Name error data = %+v", nameErr.Data)
	}
	if rec := evRequest(t, s, token, "tools/call", map[string]any{
		"name": "list_hosts", "arguments": map[string]any{},
	}, evModernHeaders("tools/call", "list_hosts")); rec.Code != http.StatusOK {
		t.Fatalf("modern matching Mcp-Name status = %d", rec.Code)
	}

	unexpectedName := evExpectErrorStatus(t, evRequest(t, s, token, "tools/list", nil, map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "tools/list",
		"Mcp-Name":             "unexpected",
	}), http.StatusBadRequest, -32020, "")
	if unexpectedName.Data["header"] != "Mcp-Name" || unexpectedName.Data["expected"] != "" || unexpectedName.Data["actual"] != "unexpected" {
		t.Fatalf("unexpected Mcp-Name data = %+v", unexpectedName.Data)
	}

	missingName := map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "events/poll",
	}
	nErr := evExpectErrorStatus(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected,
	}, missingName), http.StatusBadRequest, -32020, "")
	if nErr.Data["header"] != "Mcp-Name" || nErr.Data["expected"] != store.SignalKindRuntimeDetected || nErr.Data["actual"] != "" {
		t.Fatalf("missing Mcp-Name data = %+v", nErr.Data)
	}

	encodedName := "=?base64?" + base64.StdEncoding.EncodeToString([]byte(store.SignalKindRuntimeDetected)) + "?="
	rec := evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected,
	}, map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "events/poll",
		"Mcp-Name":             encodedName,
	})
	if rec.Code != http.StatusOK || evDecode(t, rec).Error != nil {
		t.Fatalf("valid base64 Mcp-Name failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, badName := range []string{
		"=?base64?***?=",
		"=?base64?A?=",
		"=?base64?/w==?=",
		"caf\xc3\xa9",
		"bad\x01name",
	} {
		e := evExpectErrorStatus(t, evRequest(t, s, token, "events/poll", map[string]any{
			"name": store.SignalKindRuntimeDetected,
		}, map[string]string{
			"MCP-Protocol-Version": modernProtocolVersion,
			"Mcp-Method":           "events/poll",
			"Mcp-Name":             badName,
		}), http.StatusBadRequest, -32020, "")
		if e.Data["header"] != "Mcp-Name" {
			t.Fatalf("bad Mcp-Name %q data = %+v", badName, e.Data)
		}
	}

	for _, header := range []string{"MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"} {
		req := evBuildRequest(t, token, "tools/call", map[string]any{
			"name": "list_hosts", "arguments": map[string]any{},
		}, evModernHeaders("tools/call", "list_hosts"), map[string][]string{
			header: {"one", "two"},
		})
		dupRec := httptest.NewRecorder()
		s.ServeHTTP(dupRec, req)
		evExpectErrorStatus(t, dupRec, http.StatusBadRequest, -32020, "")
	}

	for _, method := range []string{"events/subscribe"} {
		e := evExpectError(t, evRequest(t, s, token, method, map[string]any{"name": store.SignalKindRuntimeDetected}, evModernHeaders(method, store.SignalKindRuntimeDetected)), -32026, "Unsupported feature: delivery mode not supported")
		if e.Data["feature"] != "deliveryMode" {
			t.Fatalf("%s error data = %+v", method, e.Data)
		}
	}
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{"name": "unknown.event"}, evModernHeaders("events/poll", "unknown.event")), -32023, "Unknown event")

	notifBody := []byte(`{"jsonrpc":"2.0","method":"events/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	notifReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(notifBody))
	notifReq.Header.Set("Authorization", "Bearer "+token)
	notifReq.Header.Set("Content-Type", "application/json")
	notifReq.Header.Set("MCP-Protocol-Version", modernProtocolVersion)
	notifRec := httptest.NewRecorder()
	s.ServeHTTP(notifRec, notifReq)
	evExpectErrorStatus(t, notifRec, http.StatusBadRequest, -32020, "")
	if strings.Contains(notifRec.Body.String(), `"id"`) {
		t.Fatalf("modern notification error included id: %s", notifRec.Body.String())
	}

	validNotifBody := []byte(`{"jsonrpc":"2.0","method":"events/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	validNotifReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(validNotifBody))
	validNotifReq.Header.Set("Authorization", "Bearer "+token)
	validNotifReq.Header.Set("Content-Type", "application/json")
	validNotifReq.Header.Set("MCP-Protocol-Version", modernProtocolVersion)
	validNotifReq.Header.Set("Mcp-Method", "events/list")
	validNotifRec := httptest.NewRecorder()
	s.ServeHTTP(validNotifRec, validNotifReq)
	if validNotifRec.Code != http.StatusAccepted {
		t.Fatalf("valid modern notification status = %d, want 202", validNotifRec.Code)
	}

	modernUnknown := evExpectErrorStatus(t, evRequest(t, s, token, "bogus/method", nil, map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "bogus/method",
	}), http.StatusNotFound, -32601, "Method not found")
	_ = modernUnknown
	evExpectError(t, evRequest(t, s, token, "bogus/method", nil, nil), -32601, "Method not found")

	rawAgent := "agent-events-raw-token"
	if err := st.UpsertHost(context.Background(), models.Host{
		ID:             "hst_agent_events",
		WorkspaceID:    models.DefaultWorkspaceID,
		Hostname:       "agent-host",
		AgentTokenHash: a.HashToken(rawAgent),
		Status:         models.HostStatusOnline,
		CreatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed agent host: %v", err)
	}
	if rec := evRequest(t, s, rawAgent, "initialize", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("agent token status = %d, want 401", rec.Code)
	}
}

func TestModernProtocolMetaRequirement(t *testing.T) {
	t.Parallel()
	s, _, a, _ := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)
	modernHeaders := map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "tools/list",
	}
	for _, tc := range []struct {
		name    string
		body    string
		message string
		code    int
	}{
		{
			name:    "missing params",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			code:    -32602,
			message: "Invalid params",
		},
		{
			name:    "missing meta",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
			code:    -32602,
			message: "Invalid params",
		},
		{
			name:    "meta non-object",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":"bad"}}`,
			code:    -32602,
			message: "Invalid params",
		},
		{
			name:    "missing protocolVersion",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{}}}}`,
			code:    -32602,
			message: "Invalid params: missing protocolVersion",
		},
		{
			name:    "non-string protocolVersion",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":123,"io.modelcontextprotocol/clientCapabilities":{}}}}`,
			code:    -32602,
			message: "Invalid params",
		},
		{
			name:    "unsupported protocolVersion",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}`,
			code:    -32022,
			message: "Unsupported protocol version",
		},
		{
			name:    "missing clientCapabilities",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
			code:    -32602,
			message: "Invalid params: missing clientCapabilities",
		},
		{
			name:    "non-object clientCapabilities",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":[]}}}`,
			code:    -32602,
			message: "Invalid params: missing clientCapabilities",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := evRawRequest(t, s, token, tc.body, modernHeaders)
			evExpectErrorStatus(t, rec, http.StatusBadRequest, tc.code, tc.message)
		})
	}

	t.Run("missing protocol header", func(t *testing.T) {
		rec := evRawRequest(t, s, token, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, map[string]string{"Mcp-Method": "tools/list"})
		e := evExpectErrorStatus(t, rec, http.StatusBadRequest, -32020, "")
		if e.Data["header"] != "MCP-Protocol-Version" || e.Data["expected"] != modernProtocolVersion {
			t.Fatalf("missing header data = %+v", e.Data)
		}
	})

	t.Run("versionless discover", func(t *testing.T) {
		rec := evRawRequest(t, s, token, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`, map[string]string{"Mcp-Method": "server/discover"})
		evExpectErrorStatus(t, rec, http.StatusBadRequest, -32602, "Invalid params")
	})
}

func TestModernRemovedMethodsAndUnknownNamedMethods(t *testing.T) {
	t.Parallel()
	s, _, a, _ := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)

	for _, method := range []string{"initialize", "ping"} {
		rec := evRequest(t, s, token, method, nil, evModernHeaders(method, ""))
		evExpectErrorStatus(t, rec, http.StatusNotFound, -32601, "Method not found")
	}
	if rec := evRequest(t, s, token, "ping", nil, nil); rec.Code != http.StatusOK || evDecode(t, rec).Error != nil {
		t.Fatalf("legacy ping failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	for _, method := range []string{"custom/unknown", "events/unsubscribe"} {
		headers := map[string]string{
			"MCP-Protocol-Version": modernProtocolVersion,
			"Mcp-Method":           method,
			"Mcp-Name":             "valid.target",
		}
		rec := evRequest(t, s, token, method, nil, headers)
		evExpectErrorStatus(t, rec, http.StatusNotFound, -32601, "Method not found")

		badHeaders := map[string]string{
			"MCP-Protocol-Version": modernProtocolVersion,
			"Mcp-Method":           method,
			"Mcp-Name":             "bad\x01name",
		}
		badRec := evRequest(t, s, token, method, nil, badHeaders)
		evExpectErrorStatus(t, badRec, http.StatusBadRequest, -32020, "")
	}
}

func TestModernEnvelopeValidationAndNotificationID(t *testing.T) {
	t.Parallel()
	s, _, a, _ := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)
	headers := map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "tools/list",
	}
	validMeta := `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`

	t.Run("invalid jsonrpc", func(t *testing.T) {
		rec := evRawRequest(t, s, token, `{"jsonrpc":"1.0","id":1,"method":"tools/list","params":`+validMeta+`}`, headers)
		evExpectErrorStatus(t, rec, http.StatusBadRequest, -32600, "Invalid Request")
	})

	for _, idLiteral := range []string{"null", "1.5", "{}", "[]", "true"} {
		t.Run("invalid id "+idLiteral, func(t *testing.T) {
			rec := evRawRequest(t, s, token, `{"jsonrpc":"2.0","id":`+idLiteral+`,"method":"tools/list","params":`+validMeta+`}`, headers)
			evExpectErrorStatus(t, rec, http.StatusBadRequest, -32600, "Invalid Request")
			var raw map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			val, ok := raw["id"]
			if !ok || val != nil {
				t.Fatalf("invalid id response id = %v (present=%v), want explicit null", val, ok)
			}
		})
	}

	for _, idLiteral := range []string{`"abc"`, `42`} {
		t.Run("valid id "+idLiteral, func(t *testing.T) {
			rec := evRawRequest(t, s, token, `{"jsonrpc":"2.0","id":`+idLiteral+`,"method":"tools/list","params":`+validMeta+`}`, headers)
			if rec.Code != http.StatusOK || evDecode(t, rec).Error != nil {
				t.Fatalf("valid id failed: status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("invalid jsonrpc notification omits id", func(t *testing.T) {
		rec := evRawRequest(t, s, token, `{"jsonrpc":"1.0","method":"tools/list","params":`+validMeta+`}`, headers)
		evExpectErrorStatus(t, rec, http.StatusBadRequest, -32600, "Invalid Request")
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if _, ok := raw["id"]; ok {
			t.Fatalf("notification error included id: %s", rec.Body.String())
		}
	})

	t.Run("missing capabilities notification omits id", func(t *testing.T) {
		rec := evRawRequest(t, s, token, `{"jsonrpc":"2.0","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, headers)
		evExpectErrorStatus(t, rec, http.StatusBadRequest, -32602, "Invalid params: missing clientCapabilities")
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if _, ok := raw["id"]; ok {
			t.Fatalf("notification error included id: %s", rec.Body.String())
		}
	})
}

func TestEventsListRBACAndPollAuthorization(t *testing.T) {
	t.Parallel()
	s, _, a, fake := newEventsTestServer(t)
	now := time.Now().UTC()
	for i, kind := range []string{
		store.SignalKindRuntimeDetected,
		store.SignalKindFIMChanged,
		store.SignalKindAttackPathOpened,
		store.SignalKindCVEKEV,
		store.SignalKindFindingCritical,
	} {
		fake.records = append(fake.records, evSeedSignal(models.DefaultWorkspaceID, kind, int64(i+1), now, "hst_rbac", "fnd_rbac", 4, store.SignalChangeOpened))
	}
	wantAll := []string{
		store.SignalKindRuntimeDetected,
		store.SignalKindFIMChanged,
		store.SignalKindAttackPathOpened,
		store.SignalKindCVEKEV,
		store.SignalKindFindingCritical,
	}

	readOnly := createKey(t, a, "read-only-triage", auth.ScopeRead)
	operator := createKey(t, a, "fleet-operator", auth.ScopeRead, auth.ScopeWrite)

	for _, tc := range []struct {
		name  string
		token string
	}{
		{"read-only triage", readOnly},
		{"fleet operator", operator},
	} {
		rec := evRequest(t, s, tc.token, "events/list", nil, evModernHeaders("events/list", ""))
		result := evResultMap(t, rec)
		if result["resultType"] != "complete" || result["ttlMs"] != float64(0) || result["cacheScope"] != "private" {
			t.Errorf("%s events/list metadata = %+v", tc.name, result)
		}
		got := evEventNames(t, result)
		if strings.Join(got, ",") != strings.Join(wantAll, ",") {
			t.Errorf("%s events/list names = %v, want %v", tc.name, got, wantAll)
		}
		events := asSlice(t, result["events"])
		first := asMap(t, events[0])
		if first["description"] == "" {
			t.Errorf("%s descriptor missing description", tc.name)
		}
		delivery := asStrings(t, first["delivery"])
		if len(delivery) != 2 || delivery[0] != "poll" || delivery[1] != "push" {
			t.Errorf("%s descriptor delivery = %v, want [poll push]", tc.name, delivery)
		}
		schema := asMap(t, first["inputSchema"])
		if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" || schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Errorf("%s inputSchema = %+v", tc.name, schema)
		}
		props := asMap(t, schema["properties"])
		for _, key := range []string{"workspace", "host_id", "min_severity"} {
			if _, ok := props[key]; !ok {
				t.Errorf("%s inputSchema missing %s", tc.name, key)
			}
		}
		sevEnum := asStrings(t, asMap(t, props["min_severity"])["enum"])
		if len(sevEnum) != 5 {
			t.Errorf("%s min_severity enum = %v", tc.name, sevEnum)
		}
		payload := asMap(t, first["payloadSchema"])
		if payload["$schema"] != "https://json-schema.org/draft/2020-12/schema" || payload["type"] != "object" || payload["additionalProperties"] != false {
			t.Errorf("%s payloadSchema = %+v", tc.name, payload)
		}
		required := asStrings(t, payload["required"])
		for _, key := range []string{"host_id", "finding_id", "category", "severity", "rule_id", "change"} {
			found := false
			for _, r := range required {
				if r == key {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s payloadSchema required missing %s: %v", tc.name, key, required)
			}
		}
		payloadProps := asMap(t, payload["properties"])
		for _, key := range []string{"host_id", "finding_id", "category", "severity", "rule_id", "change"} {
			if _, ok := payloadProps[key]; !ok {
				t.Errorf("%s payloadSchema properties missing %s", tc.name, key)
			}
		}
		for _, kind := range wantAll {
			if _, pollErr := evPoll(t, s, tc.token, kind, nil, "", nil, nil); pollErr != nil {
				t.Errorf("%s poll %s error = %+v", tc.name, kind, pollErr)
			}
		}
	}

	noRuntime := createKey(t, a, "no-runtime", models.PermFindingsRead, models.PermFIMRead)
	res := evResultMap(t, evRequest(t, s, noRuntime, "events/list", nil, evModernHeaders("events/list", "")))
	if got := evEventNames(t, res); strings.Join(got, ",") != strings.Join(wantAll[1:], ",") {
		t.Fatalf("no-runtime events/list = %v, want %v", got, wantAll[1:])
	}
	evExpectError(t, evRequest(t, s, noRuntime, "events/poll", map[string]any{"name": store.SignalKindRuntimeDetected}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32024, "")
	if _, err := evPoll(t, s, noRuntime, store.SignalKindFIMChanged, nil, "", nil, nil); err != nil {
		t.Fatalf("no-runtime poll fim.changed error = %+v", err)
	}

	noFIM := createKey(t, a, "no-fim", models.PermFindingsRead, models.PermRuntimeRead)
	res = evResultMap(t, evRequest(t, s, noFIM, "events/list", nil, evModernHeaders("events/list", "")))
	wantNoFIM := []string{store.SignalKindRuntimeDetected, store.SignalKindAttackPathOpened, store.SignalKindCVEKEV, store.SignalKindFindingCritical}
	if got := evEventNames(t, res); strings.Join(got, ",") != strings.Join(wantNoFIM, ",") {
		t.Fatalf("no-fim events/list = %v, want %v", got, wantNoFIM)
	}
	evExpectError(t, evRequest(t, s, noFIM, "events/poll", map[string]any{"name": store.SignalKindFIMChanged}, evModernHeaders("events/poll", store.SignalKindFIMChanged)), -32024, "")

	noFindings := createKey(t, a, "no-findings", models.PermRuntimeRead, models.PermFIMRead)
	rec := evRequest(t, s, noFindings, "events/list", nil, evModernHeaders("events/list", ""))
	if !strings.Contains(string(evDecode(t, rec).Result), `"events":[]`) {
		t.Fatalf("no-findings events/list result not empty array: %s", rec.Body.String())
	}
	evExpectError(t, evRequest(t, s, noFindings, "events/poll", map[string]any{"name": store.SignalKindRuntimeDetected}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32024, "")

	evExpectError(t, evRequest(t, s, readOnly, "events/list", map[string]any{"workspace": "missing"}, evModernHeaders("events/list", "")), -32024, "")
	if _, err := evPoll(t, s, readOnly, store.SignalKindRuntimeDetected, map[string]any{"workspace": "missing"}, "", nil, nil); err == nil || err.Code != -32024 {
		t.Fatalf("missing workspace poll error = %+v, want -32024", err)
	}
}

func TestEventsPollValidationAndArguments(t *testing.T) {
	t.Parallel()
	s, _, a, fake := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)

	evExpectError(t, evRequest(t, s, token, "events/list", map[string]any{"bogus": true}, evModernHeaders("events/list", "")), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "bogus": true,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	for _, raw := range []string{`null`, `123`, `""`} {
		evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
			"name": json.RawMessage(raw),
		}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	}
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{}, map[string]string{
		"MCP-Protocol-Version": modernProtocolVersion,
		"Mcp-Method":           "events/poll",
	}), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": "",
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": 42,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "arguments": map[string]any{"bogus": "x"},
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "arguments": "not-an-object",
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "arguments": map[string]any{"host_id": nil},
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "arguments": map[string]any{"host_id": 42},
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "arguments": map[string]any{"min_severity": "urgent"},
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "maxEvents": 0,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "maxEvents": -3,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "maxAgeMs": -1,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	for _, params := range []map[string]any{
		{"name": store.SignalKindRuntimeDetected, "arguments": nil},
		{"name": store.SignalKindRuntimeDetected, "maxEvents": nil},
		{"name": store.SignalKindRuntimeDetected, "maxAgeMs": nil},
		{"name": store.SignalKindRuntimeDetected, "maxEvents": 1.5},
		{"name": store.SignalKindRuntimeDetected, "maxAgeMs": 1.5},
		{"name": store.SignalKindRuntimeDetected, "maxEvents": "1"},
		{"name": store.SignalKindRuntimeDetected, "arguments": map[string]any{"min_severity": ""}},
		{"name": store.SignalKindRuntimeDetected, "arguments": map[string]any{"min_severity": " HIGH "}},
		{"name": store.SignalKindRuntimeDetected, "arguments": map[string]any{"min_severity": "HIGH"}},
	} {
		evExpectError(t, evRequest(t, s, token, "events/poll", params, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid params")
	}
	cursorNull := evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": nil,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected))
	if cursorNull.Code != http.StatusOK || evDecode(t, cursorNull).Error != nil {
		t.Fatalf("cursor null poll failed: status=%d body=%s", cursorNull.Code, cursorNull.Body.String())
	}

	if _, err := evPoll(t, s, token, store.SignalKindRuntimeDetected, map[string]any{
		"host_id": " hst_normalized ", "min_severity": "high",
	}, "", nil, nil); err != nil {
		t.Fatalf("exact severity poll error = %+v", err)
	}
	if fake.lastQuery.HostID != "hst_normalized" {
		t.Fatalf("host_id = %q, want hst_normalized", fake.lastQuery.HostID)
	}
	if fake.lastQuery.MinSeverityRank != 4 {
		t.Fatalf("min severity rank = %d, want 4", fake.lastQuery.MinSeverityRank)
	}
	if fake.lastQuery.WorkspaceID != models.DefaultWorkspaceID || fake.lastQuery.Kind != store.SignalKindRuntimeDetected {
		t.Fatalf("query workspace/kind = %+v", fake.lastQuery)
	}

	zeroAge := int64(0)
	if _, err := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, "", nil, &zeroAge); err != nil {
		t.Fatalf("maxAgeMs 0 poll error = %+v", err)
	}
	if !fake.lastQuery.HasMaxAge || fake.lastQuery.MaxAge != 0 {
		t.Fatalf("maxAgeMs 0 query = has=%v maxAge=%v", fake.lastQuery.HasMaxAge, fake.lastQuery.MaxAge)
	}
	hugeAge := int64(math.MaxInt64)
	if _, err := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, "", nil, &hugeAge); err != nil {
		t.Fatalf("large maxAgeMs poll error = %+v", err)
	}
	if !fake.lastQuery.HasMaxAge || fake.lastQuery.MaxAge != time.Duration(math.MaxInt64) {
		t.Fatalf("large maxAgeMs query = has=%v maxAge=%v", fake.lastQuery.HasMaxAge, fake.lastQuery.MaxAge)
	}
}

func TestMinimalEventPayload(t *testing.T) {
	t.Parallel()
	s, _, a, fake := newEventsTestServer(t)
	now := time.Now().UTC()
	token := createKey(t, a, "triage", auth.ScopeRead)

	start, errBody := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("bootstrap poll error = %+v", errBody)
	}
	if len(asSlice(t, start["events"])) != 0 {
		t.Fatalf("bootstrap events = %+v, want empty", start["events"])
	}
	cursor := start["cursor"].(string)
	fake.records = []store.SignalRecord{{
		WorkspaceID:  models.DefaultWorkspaceID,
		Kind:         store.SignalKindRuntimeDetected,
		Seq:          7,
		EventID:      "evt_minimal_7",
		OccurredAt:   now,
		HostID:       "hst_only_id",
		FindingID:    "fnd_only_id",
		Category:     models.CategoryRuntime,
		SeverityRank: 5,
		RuleID:       "runtime-reverse-shell",
		ChangeKind:   store.SignalChangeOpened,
	}}
	result, errBody := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, cursor, nil, nil)
	if errBody != nil {
		t.Fatalf("poll error = %+v", errBody)
	}
	events := asSlice(t, result["events"])
	if len(events) != 1 {
		t.Fatalf("events len = %d, want 1", len(events))
	}
	event := asMap(t, events[0])
	rawEvent, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	if len(rawEvent) > maxEventOccurrenceBytes {
		t.Fatalf("event payload %d bytes > %d: %s", len(rawEvent), maxEventOccurrenceBytes, rawEvent)
	}
	for _, forbidden := range []string{"hostname", "description", "evidence", "cmdline", "path", "ip", "secret", "token"} {
		if strings.Contains(strings.ToLower(string(rawEvent)), fmt.Sprintf("%q", forbidden)) {
			t.Fatalf("event payload contains forbidden field %q: %s", forbidden, rawEvent)
		}
	}
	for _, key := range []string{"eventId", "name", "timestamp", "data"} {
		if _, ok := event[key]; !ok {
			t.Fatalf("event missing %s: %+v", key, event)
		}
	}
	if len(event) != 4 {
		t.Fatalf("event keys = %+v, want exactly eventId/name/timestamp/data", event)
	}
	if event["eventId"] != "evt_minimal_7" || event["name"] != store.SignalKindRuntimeDetected {
		t.Fatalf("event identity = %+v", event)
	}
	ts, err := time.Parse(time.RFC3339Nano, event["timestamp"].(string))
	if err != nil || !ts.Equal(now) || !strings.HasSuffix(event["timestamp"].(string), "Z") {
		t.Fatalf("timestamp = %v (err %v), want %s", event["timestamp"], err, now.UTC().Format(time.RFC3339Nano))
	}
	data := asMap(t, event["data"])
	if len(data) != 6 {
		t.Fatalf("data keys = %+v, want exactly 6 ID-only fields", data)
	}
	if data["host_id"] != "hst_only_id" || data["finding_id"] != "fnd_only_id" ||
		data["category"] != string(models.CategoryRuntime) || data["severity"] != "critical" ||
		data["rule_id"] != "runtime-reverse-shell" || data["change"] != store.SignalChangeOpened {
		t.Fatalf("data payload = %+v", data)
	}
	if result["resultType"] != "complete" || result["hasMore"] != false || result["truncated"] != false || result["nextPollMs"] != float64(5000) {
		t.Fatalf("poll metadata = %+v", result)
	}
}

func TestEventPayloadCatalogAndIdentifierValidation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	valid := store.SignalRecord{
		WorkspaceID:  models.DefaultWorkspaceID,
		Kind:         store.SignalKindRuntimeDetected,
		Seq:          1,
		EventID:      "evt_valid_1",
		OccurredAt:   now,
		HostID:       "hst_valid",
		FindingID:    "fnd_valid",
		Category:     models.CategoryRuntime,
		SeverityRank: 5,
		RuleID:       "runtime-reverse-shell",
		ChangeKind:   store.SignalChangeOpened,
	}

	payload, ok := eventPayload(valid)
	if !ok {
		t.Fatal("valid record rejected")
	}
	data := payload["data"].(map[string]any)
	if data["rule_id"] != "runtime-reverse-shell" {
		t.Fatalf("builtin rule_id = %v", data["rule_id"])
	}

	nonBuiltin := valid
	nonBuiltin.RuleID = "custom-rule-id"
	payload, ok = eventPayload(nonBuiltin)
	if !ok {
		t.Fatal("non-builtin compatible rule record rejected")
	}
	if got := payload["data"].(map[string]any)["rule_id"]; got != "" {
		t.Fatalf("non-builtin rule_id = %v, want empty", got)
	}

	oversizedHost := valid
	oversizedHost.HostID = strings.Repeat("h", maxSignalIdentifierBytes+1)
	findingControl := valid
	findingControl.FindingID = "fnd_bad\nname"
	invalidUTF8 := valid
	invalidUTF8.FindingID = string([]byte{0xff, 0xfe})
	emptyHost := valid
	emptyHost.HostID = ""
	oversizedFinding := valid
	oversizedFinding.FindingID = strings.Repeat("f", maxSignalIdentifierBytes+1)
	emptyEventID := valid
	emptyEventID.EventID = ""
	oversizedEventID := valid
	oversizedEventID.EventID = strings.Repeat("e", maxSignalIdentifierBytes+1)
	for name, record := range map[string]store.SignalRecord{
		"oversized host":    oversizedHost,
		"control finding":   findingControl,
		"invalid utf8":      invalidUTF8,
		"empty host":        emptyHost,
		"oversized finding": oversizedFinding,
		"empty eventId":     emptyEventID,
		"oversized eventId": oversizedEventID,
	} {
		if _, ok := eventPayload(record); ok {
			t.Fatalf("%s record was delivered", name)
		}
	}

	s, _, a, fake := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)
	start, errBody := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("bootstrap poll error = %+v", errBody)
	}
	oversized := evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 2, now, strings.Repeat("h", maxSignalIdentifierBytes+1), "fnd_ok", 4, store.SignalChangeOpened)
	control := evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 3, now, "hst_ok", "fnd_bad\tid", 4, store.SignalChangeOpened)
	fake.records = []store.SignalRecord{valid, oversized, control}
	result, errBody := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, start["cursor"].(string), nil, nil)
	if errBody != nil {
		t.Fatalf("poll error = %+v", errBody)
	}
	if result["truncated"] != true {
		t.Fatalf("truncated = %v, want true when invalid payloads dropped", result["truncated"])
	}
	events := asSlice(t, result["events"])
	if len(events) != 1 || asMap(t, events[0])["eventId"] != "evt_valid_1" {
		t.Fatalf("delivered events = %+v, want only valid event", events)
	}
	if fake.records[1].HostID != strings.Repeat("h", maxSignalIdentifierBytes+1) || fake.records[2].FindingID != "fnd_bad\tid" {
		t.Fatalf("source records mutated: %+v", fake.records)
	}
}

func TestRound3ProtocolEnvelopeAndNamedMethodFixes(t *testing.T) {
	t.Parallel()
	s, _, a, _ := newEventsTestServer(t)
	token := createKey(t, a, "triage", auth.ScopeRead)

	for _, tc := range []struct {
		name     string
		body     string
		wantNoID bool
	}{
		{"numericJSONRPC", `{"jsonrpc":2,"id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, false},
		{"objectMethod", `{"jsonrpc":"2.0","id":1,"method":{"x":1},"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, false},
		{"numericJSONRPCNotif", `{"jsonrpc":2,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, true},
		{"emptyModernMethod", `{"jsonrpc":"2.0","id":1,"method":"","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := evRawRequest(t, s, token, tc.body, map[string]string{
				"MCP-Protocol-Version": modernProtocolVersion,
				"Mcp-Method":           "server/discover",
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
			}
			env := evDecode(t, rec)
			if env.Error == nil || env.Error.Code != -32600 {
				t.Fatalf("error = %+v, want -32600", env.Error)
			}
			if tc.wantNoID {
				var raw map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if _, exists := raw["id"]; exists {
					t.Fatalf("notification error should omit id: %s", rec.Body.String())
				}
			}
		})
	}

	for _, method := range []string{"server/discover", "events/list"} {
		rec := evRequest(t, s, token, method, map[string]any{
			"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    modernProtocolVersion,
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			},
		}, map[string]string{
			"MCP-Protocol-Version": protocolVersion,
			"Mcp-Method":           method,
		})
		evExpectErrorStatus(t, rec, http.StatusBadRequest, errCodeHeaderMismatch, "Header mismatch")
	}

	for _, tc := range []struct {
		method       string
		params       map[string]any
		name         string
		validStatus  int
		validCode    int
		validMessage string
	}{
		{"resources/read", map[string]any{"uri": "vulnfrog://host/h1"}, "vulnfrog://host/h1", http.StatusOK, -32602, "Invalid params: invalid resource URI"},
		{"events/unsubscribe", map[string]any{"name": "runtime.detected"}, "runtime.detected", http.StatusNotFound, -32601, "Method not found"},
	} {
		missing := evRequest(t, s, token, tc.method, tc.params, map[string]string{
			"MCP-Protocol-Version": modernProtocolVersion,
			"Mcp-Method":           tc.method,
		})
		evExpectErrorStatus(t, missing, http.StatusBadRequest, errCodeHeaderMismatch, "Header mismatch")

		valid := evRequest(t, s, token, tc.method, tc.params, evModernHeaders(tc.method, tc.name))
		evExpectErrorStatus(t, valid, tc.validStatus, tc.validCode, tc.validMessage)
	}
}

func evNonCanonicalCursor(t *testing.T, cursor string) string {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		t.Fatalf("decode cursor: %v", err)
	}
	if len(decoded)%3 == 0 {
		return cursor + "="
	}
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := cursor[len(cursor)-1]
	idx := strings.IndexByte(alphabet, last)
	if idx < 0 {
		t.Fatalf("invalid base64url char %q", last)
	}
	return cursor[:len(cursor)-1] + string(alphabet[idx^1])
}

func TestEventCursorSecurity(t *testing.T) {
	t.Parallel()
	s, st, a, fake := newEventsTestServer(t)
	now := time.Now().UTC()
	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 1, now, "hst_1", "fnd_1", 4, store.SignalChangeOpened),
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 2, now, "hst_1", "fnd_2", 4, store.SignalChangeOpened),
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindFIMChanged, 3, now, "hst_1", "fnd_3", 4, store.SignalChangeChanged),
	}
	ctx := context.Background()
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_cursor_other", Name: "Other"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if err := st.EnsureSystemRoles(ctx, "ws_cursor_other"); err != nil {
		t.Fatalf("EnsureSystemRoles: %v", err)
	}

	token := createKey(t, a, "triage", auth.ScopeRead)
	limitOne := 1
	result, errBody := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, "", &limitOne, nil)
	if errBody != nil {
		t.Fatalf("initial poll error = %+v", errBody)
	}
	cursor := result["cursor"].(string)
	if cursor == "" {
		t.Fatal("initial poll returned empty cursor")
	}

	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": "not-a-valid-cursor",
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid cursor")

	flipped := cursor[:len(cursor)-1] + string(differentBase64Char(cursor[len(cursor)-1]))
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": flipped,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid cursor")

	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		t.Fatalf("decode cursor: %v", err)
	}
	decoded[len(decoded)/2] ^= 0x01
	tampered := base64.RawURLEncoding.EncodeToString(decoded)
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": tampered,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid cursor")

	nonCanonical := evNonCanonicalCursor(t, cursor)
	if nonCanonical == cursor {
		t.Fatal("failed to construct noncanonical cursor")
	}
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": nonCanonical,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid cursor")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": " " + cursor,
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid cursor")

	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": cursor, "arguments": map[string]any{"host_id": "hst_other"},
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid cursor")
	evExpectError(t, evRequest(t, s, token, "events/poll", map[string]any{
		"name": store.SignalKindFIMChanged, "cursor": cursor,
	}, evModernHeaders("events/poll", store.SignalKindFIMChanged)), -32602, "Invalid cursor")

	userID := evCreateOAuthUser(t, st, a, models.DefaultWorkspaceID, "cursor@example.com")
	otherOwnerRole, err := st.GetWorkspaceRoleByName(ctx, "ws_cursor_other", models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("get other owner role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_cursor_other", userID, otherOwnerRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember other: %v", err)
	}
	readPerms := models.ReadOnlyPermissions()
	oauthToken1 := evCreateOAuthToken(t, st, a, "otk_cursor_1", userID, models.DefaultWorkspaceID, readPerms)
	oauthToken2 := evCreateOAuthToken(t, st, a, "otk_cursor_2", userID, models.DefaultWorkspaceID, readPerms)
	oauthResult, errBody := evPoll(t, s, oauthToken1, store.SignalKindRuntimeDetected, nil, "", &limitOne, nil)
	if errBody != nil {
		t.Fatalf("oauth token1 poll error = %+v", errBody)
	}
	oauthCursor := oauthResult["cursor"].(string)
	if _, errBody := evPoll(t, s, oauthToken2, store.SignalKindRuntimeDetected, nil, oauthCursor, &limitOne, nil); errBody != nil {
		t.Fatalf("rotated oauth token poll error = %+v", errBody)
	}

	allWorkspaceToken := evCreateOAuthToken(t, st, a, "otk_cursor_all", userID, "", readPerms)
	wsResult, errBody := evPoll(t, s, allWorkspaceToken, store.SignalKindRuntimeDetected, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("all-workspace poll error = %+v", errBody)
	}
	wsCursor := wsResult["cursor"].(string)
	evExpectError(t, evRequest(t, s, allWorkspaceToken, "events/poll", map[string]any{
		"name": store.SignalKindRuntimeDetected, "cursor": wsCursor,
		"arguments": map[string]any{"workspace": "ws_cursor_other"},
	}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)), -32602, "Invalid cursor")

	seedCaseResourceFixture(t, st, models.DefaultWorkspaceID, "hst_ev_case", "case_ev_test", "fnd_ev_case", models.CategoryRuntime)
	declarativeWakeup := models.AgentWakeup{
		ID:              "wkp_ev_test",
		WorkspaceID:     models.DefaultWorkspaceID,
		Name:            "declarative wakeup",
		TargetType:      models.WakeupTargetAgentWebhook,
		Enabled:         true,
		MinSeverity:     models.SeverityHigh,
		Events:          []string{models.WakeupEventFindingOpened},
		Config:          map[string]string{"url": "https://agent.example/hook"},
		IncludeMCPToken: true,
		DelegatedByType: models.WakeupDelegatorDeclarative,
		DelegatedPerms:  models.ReadOnlyPermissions(),
		UpdatedAt:       now,
	}
	if err := st.UpsertAgentWakeup(ctx, declarativeWakeup); err != nil {
		t.Fatalf("UpsertAgentWakeup: %v", err)
	}
	storedWakeup, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, declarativeWakeup.ID)
	if err != nil {
		t.Fatalf("GetAgentWakeup: %v", err)
	}
	caseRec, err := st.GetCase(ctx, models.DefaultWorkspaceID, "case_ev_test")
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	wakeupToken1, _, err := a.MintCaseWakeupMCPToken(ctx, models.DefaultWorkspaceID, *storedWakeup, caseRec.ID, caseRec.Version, "fnd_ev_case", models.WakeupEventFindingOpened, "https://vulnfrog.test/mcp", time.Minute)
	if err != nil {
		t.Fatalf("MintCaseWakeupMCPToken 1: %v", err)
	}
	wakeupToken2, _, err := a.MintCaseWakeupMCPToken(ctx, models.DefaultWorkspaceID, *storedWakeup, caseRec.ID, caseRec.Version, "fnd_ev_case", models.WakeupEventFindingOpened, "https://vulnfrog.test/mcp", time.Minute)
	if err != nil {
		t.Fatalf("MintCaseWakeupMCPToken 2: %v", err)
	}
	for _, tc := range []struct {
		name    string
		method  string
		params  any
		headers map[string]string
	}{
		{"events/poll", "events/poll", map[string]any{"name": store.SignalKindRuntimeDetected}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)},
		{"events/stream", "events/stream", map[string]any{"name": store.SignalKindRuntimeDetected}, evModernHeaders("events/stream", store.SignalKindRuntimeDetected)},
		{"events/list", "events/list", nil, evModernHeaders("events/list", "")},
		{"tools/list", "tools/list", nil, nil},
		{"tools/call", "tools/call", map[string]any{"name": "list_hosts", "arguments": map[string]any{}}, nil},
		{"prompts/list", "prompts/list", nil, nil},
	} {
		for _, token := range []string{wakeupToken1, wakeupToken2} {
			evExpectError(t, evRequest(t, s, token, tc.method, tc.params, tc.headers), errCodeForbidden, "forbidden: case-scoped token is restricted to assigned case resources")
		}
	}
}

func differentBase64Char(c byte) byte {
	if c == 'A' {
		return 'B'
	}
	return 'A'
}

func TestEventPaginationLimitsAndTruncation(t *testing.T) {
	t.Parallel()
	s, _, a, fake := newEventsTestServer(t)
	now := time.Now().UTC()
	token := createKey(t, a, "triage", auth.ScopeRead)

	start, errBody := evPoll(t, s, token, store.SignalKindFindingCritical, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("bootstrap error = %+v", errBody)
	}
	startCursor := start["cursor"].(string)
	if len(asSlice(t, start["events"])) != 0 {
		t.Fatalf("bootstrap events = %+v, want empty", start["events"])
	}

	var many []store.SignalRecord
	for i := int64(1); i <= 120; i++ {
		many = append(many, evSeedSignal(models.DefaultWorkspaceID, store.SignalKindFindingCritical, i, now, "hst_page", "fnd_page", 5, store.SignalChangeOpened))
	}
	fake.records = many

	result, errBody := evPoll(t, s, token, store.SignalKindFindingCritical, nil, startCursor, nil, nil)
	if errBody != nil {
		t.Fatalf("default poll error = %+v", errBody)
	}
	if fake.lastQuery.Limit != 50 {
		t.Fatalf("default limit = %d, want 50", fake.lastQuery.Limit)
	}
	if got := len(asSlice(t, result["events"])); got != 50 {
		t.Fatalf("default events len = %d, want 50", got)
	}
	if result["hasMore"] != true || result["truncated"] != false || result["nextPollMs"] != float64(5000) {
		t.Fatalf("default poll metadata = %+v", result)
	}

	huge := 500
	result, errBody = evPoll(t, s, token, store.SignalKindFindingCritical, nil, startCursor, &huge, nil)
	if errBody != nil {
		t.Fatalf("capped poll error = %+v", errBody)
	}
	if fake.lastQuery.Limit != 100 {
		t.Fatalf("capped limit = %d, want 100", fake.lastQuery.Limit)
	}
	if got := len(asSlice(t, result["events"])); got != 100 {
		t.Fatalf("capped events len = %d, want 100", got)
	}
	if result["hasMore"] != true {
		t.Fatalf("capped hasMore = %v, want true", result["hasMore"])
	}

	fake.records = nil
	cveStart, errBody := evPoll(t, s, token, store.SignalKindCVEKEV, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("cve empty bootstrap error = %+v", errBody)
	}
	cveStartCursor := cveStart["cursor"].(string)
	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindCVEKEV, 1, now, "hst_page", "fnd_1", 4, store.SignalChangeKEVPromoted),
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindCVEKEV, 2, now, "hst_page", "fnd_2", 4, store.SignalChangeKEVPromoted),
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindCVEKEV, 3, now, "hst_page", "fnd_3", 4, store.SignalChangeKEVPromoted),
	}
	two := 2
	page1, errBody := evPoll(t, s, token, store.SignalKindCVEKEV, nil, cveStartCursor, &two, nil)
	if errBody != nil {
		t.Fatalf("page1 error = %+v", errBody)
	}
	if got := len(asSlice(t, page1["events"])); got != 2 || page1["hasMore"] != true {
		t.Fatalf("page1 = %+v", page1)
	}
	cursor1 := page1["cursor"].(string)

	page2, errBody := evPoll(t, s, token, store.SignalKindCVEKEV, nil, cursor1, &two, nil)
	if errBody != nil {
		t.Fatalf("page2 error = %+v", errBody)
	}
	if !fake.lastQuery.HasCursor || fake.lastQuery.AfterSeq != 2 {
		t.Fatalf("page2 query cursor = has=%v after=%d", fake.lastQuery.HasCursor, fake.lastQuery.AfterSeq)
	}
	if got := len(asSlice(t, page2["events"])); got != 1 || page2["hasMore"] != false {
		t.Fatalf("page2 = %+v", page2)
	}
	page2Events := asSlice(t, page2["events"])
	if asMap(t, page2Events[0])["eventId"] != "evt_cve.kev_3" {
		t.Fatalf("page2 event id = %v", asMap(t, page2Events[0])["eventId"])
	}

	ageMs := int64(60000)
	fake.records = nil
	ageBoot, errBody := evPoll(t, s, token, store.SignalKindAttackPathOpened, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("age bootstrap error = %+v", errBody)
	}
	ageCursor := ageBoot["cursor"].(string)
	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindAttackPathOpened, 1, now.Add(-2*time.Hour), "hst_page", "fnd_old", 4, store.SignalChangeOpened),
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindAttackPathOpened, 2, now, "hst_page", "fnd_new", 4, store.SignalChangeOpened),
	}
	aged, errBody := evPoll(t, s, token, store.SignalKindAttackPathOpened, nil, ageCursor, nil, &ageMs)
	if errBody != nil {
		t.Fatalf("maxAge poll error = %+v", errBody)
	}
	if !fake.lastQuery.HasMaxAge || fake.lastQuery.MaxAge != time.Minute {
		t.Fatalf("MaxAge = has:%v %v, want 1m", fake.lastQuery.HasMaxAge, fake.lastQuery.MaxAge)
	}
	if got := len(asSlice(t, aged["events"])); got != 1 || aged["truncated"] != true {
		t.Fatalf("maxAge result = %+v", aged)
	}
	bootstrapAge, errBody := evPoll(t, s, token, store.SignalKindAttackPathOpened, nil, "", nil, &ageMs)
	if errBody != nil {
		t.Fatalf("bootstrap maxAge poll error = %+v", errBody)
	}
	if len(asSlice(t, bootstrapAge["events"])) != 0 || fake.lastQuery.HasCursor {
		t.Fatalf("bootstrap with maxAge = %+v, query %+v", bootstrapAge, fake.lastQuery)
	}

	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindAttackPathOpened, 1, now.Add(-2*time.Hour), "hst_page", "fnd_old", 4, store.SignalChangeOpened),
	}
	zeroAge := int64(0)
	zeroResult, errBody := evPoll(t, s, token, store.SignalKindAttackPathOpened, nil, ageCursor, nil, &zeroAge)
	if errBody != nil {
		t.Fatalf("zero maxAge poll error = %+v", errBody)
	}
	if len(asSlice(t, zeroResult["events"])) != 0 || zeroResult["truncated"] != true || !fake.lastQuery.HasMaxAge || fake.lastQuery.MaxAge != 0 {
		t.Fatalf("zero maxAge result = %+v query %+v", zeroResult, fake.lastQuery)
	}

	fake.floorSeq = 0
	fake.records = nil
	zeroStart, errBody := evPoll(t, s, token, store.SignalKindFIMChanged, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("gap zero bootstrap error = %+v", errBody)
	}
	zeroCursor := zeroStart["cursor"].(string)
	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindFIMChanged, 1, now, "hst_page", "fnd_1", 4, store.SignalChangeChanged),
	}
	one := 1
	gapStart, errBody := evPoll(t, s, token, store.SignalKindFIMChanged, nil, zeroCursor, &one, nil)
	if errBody != nil {
		t.Fatalf("gap start error = %+v", errBody)
	}
	gapCursor := gapStart["cursor"].(string)
	fake.floorSeq = 5
	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindFIMChanged, 1, now, "hst_page", "fnd_1", 4, store.SignalChangeChanged),
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindFIMChanged, 6, now, "hst_page", "fnd_6", 4, store.SignalChangeChanged),
	}
	gap, errBody := evPoll(t, s, token, store.SignalKindFIMChanged, nil, gapCursor, &one, nil)
	if errBody != nil {
		t.Fatalf("gap poll error = %+v", errBody)
	}
	if gap["truncated"] != true {
		t.Fatalf("retention gap truncated = %v, want true", gap["truncated"])
	}
	gapEvents := asSlice(t, gap["events"])
	if len(gapEvents) != 1 || asMap(t, gapEvents[0])["eventId"] != "evt_fim.changed_6" {
		t.Fatalf("retention gap events = %+v", gapEvents)
	}

	fake.records = nil
	fake.floorSeq = 0
	empty := evRequest(t, s, token, "events/poll", map[string]any{"name": store.SignalKindRuntimeDetected}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected))
	if !strings.Contains(string(evDecode(t, empty).Result), `"events":[]`) {
		t.Fatalf("empty poll result not empty array: %s", empty.Body.String())
	}
	emptyResult := evResultMap(t, empty)
	if emptyResult["cursor"] == "" {
		t.Fatal("empty poll did not seal cursor")
	}
	if emptyResult["resultType"] != "complete" {
		t.Fatalf("empty poll resultType = %v", emptyResult["resultType"])
	}
}

func TestEventsRealSQLiteOAuthPaginationAndSanitizedPayload(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	userID := evCreateOAuthUser(t, st, a, models.DefaultWorkspaceID, "events-real@example.com")
	readOnlyToken := evCreateOAuthToken(t, st, a, "otk_events_readonly", userID, models.DefaultWorkspaceID, models.ReadOnlyPermissions())
	operatorToken := evCreateOAuthToken(t, st, a, "otk_events_operator", userID, models.DefaultWorkspaceID, evFleetOperatorPermissions())

	for _, token := range []string{readOnlyToken, operatorToken} {
		result := evResultMap(t, evRequest(t, s, token, "events/list", nil, evModernHeaders("events/list", "")))
		if result["resultType"] != "complete" || result["ttlMs"] != float64(0) || result["cacheScope"] != "private" {
			t.Fatalf("events/list metadata = %+v", result)
		}
		names := evEventNames(t, result)
		if len(names) != 5 {
			t.Fatalf("events/list names = %v, want 5", names)
		}
	}

	bootstrap, errBody := evPoll(t, s, readOnlyToken, store.SignalKindRuntimeDetected, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("bootstrap poll error = %+v", errBody)
	}
	if len(asSlice(t, bootstrap["events"])) != 0 {
		t.Fatalf("bootstrap events = %+v, want empty", bootstrap["events"])
	}
	runtimeCursor := bootstrap["cursor"].(string)

	now := time.Now().UTC()
	hostID := "hst_ev_sensitive"
	if err := st.UpsertHost(ctx, models.Host{
		ID:          hostID,
		WorkspaceID: models.DefaultWorkspaceID,
		Hostname:    "HOST_SECRET_HOSTNAME",
		IPs:         []string{"10.99.99.99"},
		Status:      models.HostStatusOnline,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	const (
		hostSecret       = "HOST_SECRET_HOSTNAME"
		descSecret       = "DESC_SECRET_MARKER"
		evidenceHost     = "EVIDENCE_HOST_SECRET"
		cmdlineSecret    = "CMDLINE_SECRET_MARKER"
		pathSecret       = "PATH_SECRET_MARKER"
		ipSecret         = "IP_SECRET_MARKER"
		secretMarker     = "TOP_SECRET_MARKER"
		ruleOversizeTail = "RULE_SECRET_MARKER"
		ruleInjected     = "RULE_INJECT_SECRET"
	)
	findings := []models.Finding{
		{
			Fingerprint: "fp_ev_sensitive_1",
			RuleID:      strings.Repeat("r", 4096) + "\n" + ruleOversizeTail,
			Category:    models.CategoryRuntime,
			Severity:    models.SeverityCritical,
			Title:       "Sensitive runtime alert " + descSecret,
			Description: descSecret,
			Evidence: map[string]any{
				"hostname": evidenceHost,
				"cmdline":  cmdlineSecret,
				"path":     "/tmp/" + pathSecret,
				"ip":       ipSecret,
				"secret":   secretMarker,
			},
		},
		{
			Fingerprint: "fp_ev_sensitive_2",
			RuleID:      "malicious rule\n" + ruleInjected,
			Category:    models.CategoryRuntime,
			Severity:    models.SeverityHigh,
			Title:       "Another runtime alert " + descSecret,
			Description: descSecret,
			Evidence: map[string]any{
				"cmdline": "/bin/sh -c " + cmdlineSecret,
			},
		},
	}
	if _, err := st.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, findings, now); err != nil {
		t.Fatalf("UpsertFindings runtime: %v", err)
	}

	rawPoll, errBody := evPoll(t, s, readOnlyToken, store.SignalKindRuntimeDetected, nil, runtimeCursor, nil, nil)
	if errBody != nil {
		t.Fatalf("runtime poll error = %+v", errBody)
	}
	runtimeEvents := asSlice(t, rawPoll["events"])
	if len(runtimeEvents) != 2 {
		t.Fatalf("runtime events len = %d, want 2", len(runtimeEvents))
	}
	for _, item := range runtimeEvents {
		event := asMap(t, item)
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		if len(raw) > maxEventOccurrenceBytes {
			t.Fatalf("real event payload %d bytes > %d: %s", len(raw), maxEventOccurrenceBytes, raw)
		}
		for _, secret := range []string{
			hostSecret, descSecret, evidenceHost, cmdlineSecret, pathSecret, ipSecret, secretMarker, ruleOversizeTail, ruleInjected,
		} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("event leaked secret %q: %s", secret, raw)
			}
		}
		for _, forbidden := range []string{"hostname", "description", "evidence", "cmdline", "path", "ip", "secret"} {
			if strings.Contains(string(raw), fmt.Sprintf("%q", forbidden)) {
				t.Fatalf("event leaked forbidden field %q: %s", forbidden, raw)
			}
		}
		if len(event) != 4 || event["eventId"] == "" || event["name"] != store.SignalKindRuntimeDetected {
			t.Fatalf("event shape = %+v", event)
		}
		if _, err := time.Parse(time.RFC3339Nano, event["timestamp"].(string)); err != nil {
			t.Fatalf("event timestamp = %v: %v", event["timestamp"], err)
		}
		data := asMap(t, event["data"])
		if len(data) != 6 || data["severity"] != "critical" && data["severity"] != "high" {
			t.Fatalf("event data = %+v", data)
		}
		if ruleID, _ := data["rule_id"].(string); len(ruleID) > maxSignalIdentifierBytes {
			t.Fatalf("rule_id len = %d, want <= %d", len(ruleID), maxSignalIdentifierBytes)
		}
	}

	pagBootstrap, errBody := evPoll(t, s, operatorToken, store.SignalKindFindingCritical, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("pagination bootstrap error = %+v", errBody)
	}
	pageCursor := pagBootstrap["cursor"].(string)
	pageHost := "hst_ev_pages"
	if err := st.UpsertHost(ctx, models.Host{
		ID:          pageHost,
		WorkspaceID: models.DefaultWorkspaceID,
		Hostname:    "pages-host",
		Status:      models.HostStatusOnline,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("UpsertHost pages: %v", err)
	}
	pageFindings := make([]models.Finding, 0, 120)
	for i := 0; i < 120; i++ {
		pageFindings = append(pageFindings, models.Finding{
			Fingerprint: fmt.Sprintf("fp_ev_page_%03d", i),
			RuleID:      fmt.Sprintf("rule-page-%03d", i),
			Category:    models.CategoryExposure,
			Severity:    models.SeverityCritical,
			Title:       fmt.Sprintf("Exposed finding %d", i),
		})
	}
	if _, err := st.UpsertFindings(ctx, models.DefaultWorkspaceID, pageHost, pageFindings, now); err != nil {
		t.Fatalf("UpsertFindings pages: %v", err)
	}

	first, errBody := evPoll(t, s, operatorToken, store.SignalKindFindingCritical, nil, pageCursor, nil, nil)
	if errBody != nil {
		t.Fatalf("page 1 error = %+v", errBody)
	}
	if got := len(asSlice(t, first["events"])); got != 50 || first["hasMore"] != true {
		t.Fatalf("page 1 len=%d hasMore=%v", got, first["hasMore"])
	}
	second, errBody := evPoll(t, s, operatorToken, store.SignalKindFindingCritical, nil, first["cursor"].(string), nil, nil)
	if errBody != nil {
		t.Fatalf("page 2 error = %+v", errBody)
	}
	if got := len(asSlice(t, second["events"])); got != 50 || second["hasMore"] != true {
		t.Fatalf("page 2 len=%d hasMore=%v", got, second["hasMore"])
	}
	third, errBody := evPoll(t, s, operatorToken, store.SignalKindFindingCritical, nil, second["cursor"].(string), nil, nil)
	if errBody != nil {
		t.Fatalf("page 3 error = %+v", errBody)
	}
	if got := len(asSlice(t, third["events"])); got != 20 || third["hasMore"] != false {
		t.Fatalf("page 3 len=%d hasMore=%v", got, third["hasMore"])
	}
}

func TestPolicyUpdatePreservesRuntimeFindings(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	hostID := "hst_policy_runtime"
	if err := st.UpsertHost(ctx, models.Host{
		ID:              hostID,
		WorkspaceID:     models.DefaultWorkspaceID,
		Hostname:        "policy-host",
		Status:          models.HostStatusOnline,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	old := now.Add(-2 * time.Hour)
	runtimeFinding := models.Finding{
		Fingerprint: "fp_policy_runtime",
		RuleID:      "runtime-test",
		Category:    models.CategoryRuntime,
		Severity:    models.SeverityCritical,
		Title:       "Runtime alert",
	}
	logFinding := models.Finding{
		Fingerprint: "fp_policy_logs",
		RuleID:      "logs-test",
		Category:    models.CategoryLogs,
		Severity:    models.SeverityHigh,
		Title:       "Log alert",
	}
	if _, err := st.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{runtimeFinding, logFinding}, old); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
	snap := models.Snapshot{
		ID:          "snap_policy_runtime",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host:       models.HostMetadata{Hostname: "policy-host", OS: "linux", Distro: "Ubuntu"},
			Compliance: &models.CompliancePosture{FIPSEnabled: false},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	token := createKey(t, a, "policy-writer", models.PermCompliancePolicy)
	if _, text, isErr := callTool(t, s, token, "update_policy", map[string]any{"compliance_baseline": "fedramp_moderate"}); isErr {
		t.Fatalf("update_policy error: %s", text)
	}
	findings, err := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	foundRuntime := false
	for _, f := range findings {
		if f.Fingerprint == "fp_policy_runtime" {
			foundRuntime = true
			if !f.LastSeenAt.Equal(old) {
				t.Fatalf("runtime last_seen_at = %v, want preserved %v", f.LastSeenAt, old)
			}
		}
	}
	if !foundRuntime {
		t.Fatal("runtime finding missing after policy update")
	}
}

func TestRPCIDLengthLimit(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "rpc-id-length", auth.ScopeRead)
	headers := evModernHeaders("tools/list", "")
	meta := `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`
	assertIDNull := func(t *testing.T, body []byte) {
		t.Helper()
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatalf("decode envelope: %v body=%s", err, body)
		}
		if string(raw["id"]) != "null" {
			t.Fatalf("id = %s, want null; body=%s", raw["id"], body)
		}
	}
	assertNoHTMLEcho := func(t *testing.T, body []byte) {
		t.Helper()
		if strings.Contains(string(body), "<") || strings.Contains(string(body), `\u003c`) {
			t.Fatalf("response echoed HTML-sensitive id payload: %s", body)
		}
	}

	validIDs := []struct {
		name  string
		idRaw string
	}{
		{name: "256 byte string", idRaw: `"` + strings.Repeat("x", 254) + `"`},
		{name: "256 digit integer", idRaw: strings.Repeat("7", 256)},
		{name: "42 angle brackets", idRaw: `"` + strings.Repeat("<", 42) + `"`},
	}
	for _, tc := range validIDs {
		t.Run("modern/valid/"+tc.name, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":` + tc.idRaw + `,"method":"tools/list","params":` + meta + `}`
			rec := evRawRequest(t, s, token, body, headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			env := evDecode(t, rec)
			if env.Error != nil {
				t.Fatalf("unexpected rpc error: %+v", env.Error)
			}
		})
	}

	rejected := []struct {
		name     string
		idRaw    string
		payload  string
		htmlEcho bool
	}{
		{name: "257 byte string", idRaw: `"` + strings.Repeat("x", 255) + `"`, payload: strings.Repeat("x", 255)},
		{name: "257 digit integer", idRaw: strings.Repeat("9", 257), payload: strings.Repeat("9", 257)},
		{name: "43 angle brackets", idRaw: `"` + strings.Repeat("<", 43) + `"`, payload: strings.Repeat("<", 43), htmlEcho: true},
		{name: "254 angle brackets", idRaw: `"` + strings.Repeat("<", 254) + `"`, payload: strings.Repeat("<", 254), htmlEcho: true},
	}
	for _, tc := range rejected {
		t.Run("modern/"+tc.name, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":` + tc.idRaw + `,"method":"tools/list","params":` + meta + `}`
			rec := evRawRequest(t, s, token, body, headers)
			evExpectErrorStatus(t, rec, http.StatusBadRequest, -32600, "Invalid Request")
			assertIDNull(t, rec.Body.Bytes())
			if strings.Contains(rec.Body.String(), tc.payload) {
				t.Fatalf("response echoed oversized id payload")
			}
			if tc.htmlEcho {
				assertNoHTMLEcho(t, rec.Body.Bytes())
			}
		})
	}

	legacyValid := []struct {
		name  string
		idRaw string
	}{
		{name: "null id", idRaw: "null"},
		{name: "256 byte string", idRaw: `"` + strings.Repeat("x", 254) + `"`},
		{name: "256 digit integer", idRaw: strings.Repeat("7", 256)},
	}
	for _, tc := range legacyValid {
		t.Run("legacy/"+tc.name, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":` + tc.idRaw + `,"method":"tools/list"}`
			rec := evRawRequest(t, s, token, body, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			env := evDecode(t, rec)
			if env.Error != nil {
				t.Fatalf("unexpected rpc error: %+v", env.Error)
			}
		})
	}

	t.Run("legacy/257 byte string", func(t *testing.T) {
		payload := strings.Repeat("x", 255)
		body := `{"jsonrpc":"2.0","id":"` + payload + `","method":"tools/list"}`
		rec := evRawRequest(t, s, token, body, nil)
		evExpectErrorStatus(t, rec, http.StatusBadRequest, -32600, "Invalid Request")
		assertIDNull(t, rec.Body.Bytes())
		if strings.Contains(rec.Body.String(), payload) {
			t.Fatalf("response echoed oversized id payload")
		}
	})

	t.Run("legacy/254 angle brackets", func(t *testing.T) {
		payload := strings.Repeat("<", 254)
		body := `{"jsonrpc":"2.0","id":"` + payload + `","method":"tools/list"}`
		rec := evRawRequest(t, s, token, body, nil)
		evExpectErrorStatus(t, rec, http.StatusBadRequest, -32600, "Invalid Request")
		assertIDNull(t, rec.Body.Bytes())
		if strings.Contains(rec.Body.String(), payload) {
			t.Fatalf("response echoed oversized id payload")
		}
		assertNoHTMLEcho(t, rec.Body.Bytes())
	})
}
