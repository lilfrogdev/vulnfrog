package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func testAgentToken(seed byte) string {
	return "vfa_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{seed}, 24))
}

var (
	testRotatedAgentToken   = testAgentToken(1)
	testImmediateAgentToken = testAgentToken(2)
)

type pruneRecordingStore struct {
	store.Store
	oauthCalls   int
	oauthNow     time.Time
	pairingCalls int
	pairingNow   time.Time
	sessionCalls int
	sessionNow   time.Time
	prevCalls    int
	prevNow      time.Time
}

func (s *pruneRecordingStore) PruneExpiredOAuthArtifacts(_ context.Context, now time.Time) error {
	s.oauthCalls++
	s.oauthNow = now
	return nil
}

func (s *pruneRecordingStore) PruneExpiredHostPairings(_ context.Context, now time.Time) error {
	s.pairingCalls++
	s.pairingNow = now
	return nil
}

func (s *pruneRecordingStore) PruneAuthSessions(_ context.Context, now time.Time) error {
	s.sessionCalls++
	s.sessionNow = now
	return nil
}

func (s *pruneRecordingStore) PruneExpiredHostPreviousTokens(_ context.Context, now time.Time) (int64, error) {
	s.prevCalls++
	s.prevNow = now
	return 0, nil
}

func TestPruneAuthArtifactsOncePrunesHostPreviousTokens(t *testing.T) {
	t.Parallel()
	st := &pruneRecordingStore{}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	pruneAuthArtifactsOnce(context.Background(), st, now)

	if st.oauthCalls != 1 || !st.oauthNow.Equal(now) {
		t.Fatalf("oauth prune calls=%d now=%s, want 1 at %s", st.oauthCalls, st.oauthNow, now)
	}
	if st.pairingCalls != 1 || !st.pairingNow.Equal(now.Add(-store.ExpiredPairingRetention)) {
		t.Fatalf("pairing prune calls=%d now=%s, want 1 at %s", st.pairingCalls, st.pairingNow, now.Add(-store.ExpiredPairingRetention))
	}
	if st.sessionCalls != 1 || !st.sessionNow.Equal(now) {
		t.Fatalf("session prune calls=%d now=%s, want 1 at %s", st.sessionCalls, st.sessionNow, now)
	}
	if st.prevCalls != 1 || !st.prevNow.Equal(now) {
		t.Fatalf("host previous token prune calls=%d now=%s, want 1 at %s", st.prevCalls, st.prevNow, now)
	}
}

type tokenTestRequest struct {
	Method string
	Path   string
	Body   string
}

type tokenTestServer struct {
	server *httptest.Server

	mu             sync.Mutex
	requests       []tokenTestRequest
	statusResponse HostTokenStatusResponse
	rotateResponse RotateHostTokenResponse
	revokeResponse RevokeHostTokenResponse
	rawStatus      string
	rawRotate      string
	rawRevoke      string
	onRequest      func(path string)
	truncatePath   string
	truncateLength int
	truncateBody   string

	failPath   string
	failStatus int
	failBody   string
}

func newTokenTestServer(t *testing.T) *tokenTestServer {
	t.Helper()
	s := &tokenTestServer{
		statusResponse: HostTokenStatusResponse{
			HostID: "hst_x", WorkspaceID: "ws_default", Generation: 3,
			Active: true, OverlapActive: true, PreviousValidUntil: "2026-12-22T12:15:00Z",
		},
		rotateResponse: RotateHostTokenResponse{
			HostID: "hst_x", WorkspaceID: "ws_default", Generation: 4,
			AgentToken: testRotatedAgentToken, PreviousValidUntil: "2026-12-22T12:15:00Z",
		},
		revokeResponse: RevokeHostTokenResponse{OK: true, Generation: 4},
	}
	s.server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.server.Close)
	return s
}

func (s *tokenTestServer) url() string { return s.server.URL }

func (s *tokenTestServer) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.requests = append(s.requests, tokenTestRequest{Method: r.Method, Path: r.URL.Path, Body: string(body)})
	failPath, failStatus, failBody := s.failPath, s.failStatus, s.failBody
	statusResponse := s.statusResponse
	rotateResponse := s.rotateResponse
	revokeResponse := s.revokeResponse
	rawStatus, rawRotate, rawRevoke := s.rawStatus, s.rawRotate, s.rawRevoke
	onRequest := s.onRequest
	truncatePath, truncateLength, truncateBody := s.truncatePath, s.truncateLength, s.truncateBody
	s.mu.Unlock()

	if onRequest != nil {
		onRequest(r.URL.Path)
	}
	if r.URL.Path == failPath {
		w.WriteHeader(failStatus)
		_, _ = w.Write([]byte(failBody))
		return
	}
	if truncatePath != "" && r.URL.Path == truncatePath {
		if truncateLength <= 0 {
			truncateLength = 200
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(truncateLength))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(truncateBody))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/token-status"):
		if rawStatus != "" {
			_, _ = w.Write([]byte(rawStatus))
			return
		}
		_ = json.NewEncoder(w).Encode(statusResponse)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rotate-token"):
		if rawRotate != "" {
			_, _ = w.Write([]byte(rawRotate))
			return
		}
		_ = json.NewEncoder(w).Encode(rotateResponse)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revoke-token"):
		if rawRevoke != "" {
			_, _ = w.Write([]byte(rawRevoke))
			return
		}
		_ = json.NewEncoder(w).Encode(revokeResponse)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}
}

func (s *tokenTestServer) allRequests() []tokenTestRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]tokenTestRequest, len(s.requests))
	copy(out, s.requests)
	return out
}

func (s *tokenTestServer) requestsFor(path string) []tokenTestRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]tokenTestRequest, 0)
	for _, req := range s.requests {
		if req.Path == path {
			out = append(out, req)
		}
	}
	return out
}

func (s *tokenTestServer) lastBodyFor(t *testing.T, path string) []byte {
	t.Helper()
	reqs := s.requestsFor(path)
	if len(reqs) == 0 {
		t.Fatalf("no request recorded for %s", path)
	}
	return []byte(reqs[len(reqs)-1].Body)
}

func runTokenCLI(t *testing.T, s *tokenTestServer, args ...string) (int, string, string) {
	t.Helper()
	h := newCLI(t)
	full := append([]string{}, args...)
	full = append(full, "--url", s.url(), "--key", "test-key")
	return h.run(full...)
}

type malformedTokenResponseCase struct {
	name  string
	raw   string
	args  []string
	check func(t *testing.T, out, errOut string)
}

type malformedTokenResponseSpec struct {
	actionPath string
	baseArgs   []string
	setRaw     func(s *tokenTestServer, raw string)
	check      func(t *testing.T, out, errOut string)
}

func runMalformedTokenResponseCases(t *testing.T, spec malformedTokenResponseSpec, cases []malformedTokenResponseCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTokenTestServer(t)
			spec.setRaw(s, tc.raw)
			args := append(append([]string{}, spec.baseArgs...), tc.args...)
			code, out, errOut := runTokenCLI(t, s, args...)
			requireCode(t, code, 1)
			if spec.check != nil {
				spec.check(t, out, errOut)
			}
			if tc.check != nil {
				tc.check(t, out, errOut)
			}
			if got := len(s.requestsFor(spec.actionPath)); got != 1 {
				t.Fatalf("%s attempts = %d, want 1", tc.name, got)
			}
		})
	}
}

func decodeBodyMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode request body %q: %v", string(body), err)
	}
	return out
}

func TestHostsTokenStatusCLI(t *testing.T) {
	s := newTokenTestServer(t)

	code, out, errOut := runTokenCLI(t, s, "hosts", "token-status", "hst_x")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("token-status stderr = %q, want empty", errOut)
	}
	for _, want := range []string{
		"Host ID:", "hst_x", "Workspace:", "ws_default", "Generation:", "3",
		"Active:", "true", "Overlap active:", "Previous valid until:", "2026-12-22T12:15:00Z",
	} {
		requireContains(t, out, want)
	}
	reqs := s.allRequests()
	if len(reqs) != 1 || reqs[0].Method != http.MethodGet || reqs[0].Path != "/api/v1/hosts/hst_x/token-status" {
		t.Fatalf("token-status requests = %+v, want one exact GET status request", reqs)
	}

	code, out, errOut = runTokenCLI(t, s, "hosts", "token-status", "hst_x", "--json")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("token-status --json stderr = %q, want empty", errOut)
	}
	requireValidJSON(t, out)
	var status HostTokenStatusResponse
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatalf("decode token-status JSON: %v", err)
	}
	if status != s.statusResponse {
		t.Fatalf("token-status JSON = %+v, want %+v", status, s.statusResponse)
	}

	for _, args := range [][]string{
		{"hosts", "token-status"},
		{"hosts", "token-status", "hst_x", "extra"},
		{"hosts", "token-status", "   "},
	} {
		code, _, _ = runTokenCLI(t, s, args...)
		requireCode(t, code, 2)
	}
	if got := len(s.allRequests()); got != 2 {
		t.Fatalf("invalid token-status invocations made requests: total=%d, want 2", got)
	}

	fail := newTokenTestServer(t)
	fail.failPath = "/api/v1/hosts/hst_x/token-status"
	fail.failStatus = http.StatusNotFound
	fail.failBody = "raw-secret-body vfo_should_never_echo"
	code, _, errOut = runTokenCLI(t, fail, "hosts", "token-status", "hst_x")
	if code == 0 {
		t.Fatal("token-status accepted HTTP 404")
	}
	requireContains(t, errOut, "HTTP 404")
	requireNotContains(t, errOut, "raw-secret-body")
	requireNotContains(t, errOut, "vfo_should_never_echo")
	if got := len(fail.requestsFor("/api/v1/hosts/hst_x/token-status")); got != 1 {
		t.Fatalf("failed token-status attempts = %d, want 1", got)
	}
}

func TestHostsRotateTokenValidation(t *testing.T) {
	s := newTokenTestServer(t)
	tokenPath := filepath.Join(t.TempDir(), "agent.token")
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no output destination", []string{"hosts", "rotate-token", "hst_x"}, "refusing to print agent token implicitly; pass --token-out FILE or --stdout"},
		{"both output destinations", []string{"hosts", "rotate-token", "hst_x", "--token-out", tokenPath, "--stdout"}, "cannot be combined"},
		{"token-out dash", []string{"hosts", "rotate-token", "hst_x", "--token-out", "-"}, "use --stdout instead of --token-out -"},
		{"immediate and replace pending", []string{"hosts", "rotate-token", "hst_x", "--immediate", "--replace-pending", "--stdout"}, "cannot be combined"},
		{"grace with immediate", []string{"hosts", "rotate-token", "hst_x", "--immediate", "--grace", "15m", "--stdout"}, "--grace cannot be used with --immediate or --replace-pending"},
		{"grace with replace pending", []string{"hosts", "rotate-token", "hst_x", "--replace-pending", "--grace", "5m", "--stdout"}, "--grace cannot be used with --immediate or --replace-pending"},
		{"grace too short", []string{"hosts", "rotate-token", "hst_x", "--grace", "30s", "--stdout"}, "--grace must be a whole number of seconds between 60s and 3600s"},
		{"grace too long", []string{"hosts", "rotate-token", "hst_x", "--grace", "2h", "--stdout"}, "--grace must be a whole number of seconds between 60s and 3600s"},
		{"grace fractional seconds", []string{"hosts", "rotate-token", "hst_x", "--grace", "61s500ms", "--stdout"}, "--grace must be a whole number of seconds between 60s and 3600s"},
		{"grace invalid", []string{"hosts", "rotate-token", "hst_x", "--grace", "bogus", "--stdout"}, "invalid --grace"},
		{"negative if-generation", []string{"hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "-1"}, "--if-generation must be >= 0"},
		{"missing host", []string{"hosts", "rotate-token"}, "usage:"},
		{"extra host", []string{"hosts", "rotate-token", "hst_x", "hst_y", "--stdout"}, "usage:"},
		{"empty host", []string{"hosts", "rotate-token", "   ", "--stdout"}, "host-id must not be empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := runTokenCLI(t, s, tc.args...)
			requireCode(t, code, 2)
			requireContains(t, errOut, tc.wantErr)
		})
	}
	if got := len(s.allRequests()); got != 0 {
		t.Fatalf("rejected rotate-token invocations made %d requests, want 0", got)
	}
}

func TestHostsRotateTokenPreflightTokenOut(t *testing.T) {
	s := newTokenTestServer(t)
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.token")
	if err := os.WriteFile(existing, []byte("keep\n"), 0o600); err != nil {
		t.Fatalf("write existing file: %v", err)
	}
	link := filepath.Join(dir, "link.token")
	if err := os.Symlink(existing, link); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	dirTarget := filepath.Join(dir, "dir.token")
	if err := os.Mkdir(dirTarget, 0o700); err != nil {
		t.Fatalf("create directory target: %v", err)
	}
	missingParent := filepath.Join(dir, "missing", "token.txt")

	for _, path := range []string{existing, link, dirTarget, missingParent} {
		code, _, errOut := runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--token-out", path, "--if-generation", "3")
		if code == 0 {
			t.Fatalf("rotate-token accepted --token-out %s", path)
		}
		if errOut == "" {
			t.Fatalf("rotate-token --token-out %s produced no error", path)
		}
	}
	if got := len(s.allRequests()); got != 0 {
		t.Fatalf("failed preflight invocations made %d API requests, want 0", got)
	}
	content, err := os.ReadFile(existing)
	if err != nil || string(content) != "keep\n" {
		t.Fatalf("existing token file changed: content=%q err=%v", content, err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink target was altered: info=%v err=%v", info, err)
	}
}

func TestHostsRotateTokenTokenOutSuccess(t *testing.T) {
	s := newTokenTestServer(t)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "agent.token")
	code, out, errOut := runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--token-out", outPath, "--if-generation", "3")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("rotate-token --token-out stderr = %q, want empty", errOut)
	}
	requireNotContains(t, out, s.rotateResponse.AgentToken)
	requireNotContains(t, out, "vfa_")
	for _, want := range []string{"hst_x", "ws_default", "4", "2026-12-22T12:15:00Z", outPath} {
		requireContains(t, out, want)
	}
	content, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read token output: %v", err)
	}
	if string(content) != s.rotateResponse.AgentToken+"\n" {
		t.Fatalf("token output content = %q, want exact token plus newline", string(content))
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat token output: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token output permissions = %o, want 600", info.Mode().Perm())
	}
	if got := len(s.requestsFor("/api/v1/hosts/hst_x/token-status")); got != 0 {
		t.Fatalf("--if-generation fetched token status %d times, want 0", got)
	}
	rotateReqs := s.requestsFor("/api/v1/hosts/hst_x/rotate-token")
	if len(rotateReqs) != 1 || rotateReqs[0].Method != http.MethodPost {
		t.Fatalf("rotate requests = %+v, want one POST", rotateReqs)
	}
	body := decodeBodyMap(t, []byte(rotateReqs[0].Body))
	if body["expected_generation"] != float64(3) || body["mode"] != "overlap" || body["grace_seconds"] != float64(900) {
		t.Fatalf("rotate request body = %+v, want expected_generation=3 mode=overlap grace_seconds=900", body)
	}

	jsonPath := filepath.Join(dir, "agent-json.token")
	code, out, errOut = runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--token-out", jsonPath, "--if-generation", "3", "--json")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("rotate-token --token-out --json stderr = %q, want empty", errOut)
	}
	requireValidJSON(t, out)
	requireNotContains(t, out, s.rotateResponse.AgentToken)
	requireNotContains(t, out, "vfa_")
	var meta map[string]any
	if err := json.Unmarshal([]byte(out), &meta); err != nil {
		t.Fatalf("decode rotate-token metadata JSON: %v", err)
	}
	if _, ok := meta["agent_token"]; ok {
		t.Fatalf("rotate-token --token-out --json leaked agent_token: %s", out)
	}
	if meta["host_id"] != "hst_x" || meta["workspace_id"] != "ws_default" || meta["generation"] != float64(4) ||
		meta["previous_valid_until"] != "2026-12-22T12:15:00Z" || meta["token_out"] != jsonPath {
		t.Fatalf("rotate-token metadata JSON = %+v", meta)
	}
	jsonContent, err := os.ReadFile(jsonPath)
	if err != nil || string(jsonContent) != s.rotateResponse.AgentToken+"\n" {
		t.Fatalf("json token output = %q err=%v", string(jsonContent), err)
	}
}

func TestHostsRotateTokenStdoutAndGenerationLookup(t *testing.T) {
	s := newTokenTestServer(t)
	code, out, errOut := runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("rotate-token --stdout stderr = %q, want empty", errOut)
	}
	if out != s.rotateResponse.AgentToken+"\n" {
		t.Fatalf("rotate-token --stdout output = %q, want pure token", out)
	}
	if got := len(s.requestsFor("/api/v1/hosts/hst_x/rotate-token")); got != 1 {
		t.Fatalf("rotate requests = %d, want 1", got)
	}
	if got := len(s.requestsFor("/api/v1/hosts/hst_x/token-status")); got != 0 {
		t.Fatalf("status requests = %d, want 0 with --if-generation", got)
	}

	code, out, errOut = runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--stdout", "--json", "--if-generation", "3")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("rotate-token --stdout --json stderr = %q, want empty", errOut)
	}
	requireValidJSON(t, out)
	var resp RotateHostTokenResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("decode rotate-token JSON: %v", err)
	}
	if resp != s.rotateResponse {
		t.Fatalf("rotate-token JSON = %+v, want %+v", resp, s.rotateResponse)
	}

	zeroGen := newTokenTestServer(t)
	zeroGen.rotateResponse.Generation = 1
	code, _, errOut = runTokenCLI(t, zeroGen, "hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "0")
	requireCode(t, code, 0)
	body := decodeBodyMap(t, zeroGen.lastBodyFor(t, "/api/v1/hosts/hst_x/rotate-token"))
	if body["expected_generation"] != float64(0) {
		t.Fatalf("--if-generation 0 sent expected_generation=%v, want 0", body["expected_generation"])
	}
	if got := len(zeroGen.requestsFor("/api/v1/hosts/hst_x/token-status")); got != 0 {
		t.Fatalf("--if-generation 0 fetched token status %d times, want 0", got)
	}

	lookup := newTokenTestServer(t)
	code, out, errOut = runTokenCLI(t, lookup, "hosts", "rotate-token", "hst_x", "--stdout")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("rotate-token lookup stderr = %q, want empty", errOut)
	}
	if out != lookup.rotateResponse.AgentToken+"\n" {
		t.Fatalf("rotate-token lookup output = %q", out)
	}
	reqs := lookup.allRequests()
	if len(reqs) != 2 || reqs[0].Method != http.MethodGet || reqs[0].Path != "/api/v1/hosts/hst_x/token-status" ||
		reqs[1].Method != http.MethodPost || reqs[1].Path != "/api/v1/hosts/hst_x/rotate-token" {
		t.Fatalf("lookup requests = %+v, want status GET then rotate POST", reqs)
	}
	body = decodeBodyMap(t, []byte(reqs[1].Body))
	if body["expected_generation"] != float64(3) {
		t.Fatalf("omitted --if-generation sent expected_generation=%v, want 3", body["expected_generation"])
	}
}

func TestHostsRotateTokenModePayloads(t *testing.T) {
	cases := []struct {
		name         string
		args         []string
		mode         string
		graceAbsent  bool
		graceSeconds float64
	}{
		{name: "replace pending", args: []string{"--replace-pending", "--stdout", "--if-generation", "3"}, mode: "replace_pending", graceAbsent: true},
		{name: "immediate", args: []string{"--immediate", "--stdout", "--if-generation", "3"}, mode: "immediate", graceAbsent: true},
		{name: "default overlap", args: []string{"--stdout", "--if-generation", "3"}, mode: "overlap", graceSeconds: 900},
		{name: "minimum grace", args: []string{"--grace", "60s", "--stdout", "--if-generation", "3"}, mode: "overlap", graceSeconds: 60},
		{name: "maximum grace", args: []string{"--grace", "1h", "--stdout", "--if-generation", "3"}, mode: "overlap", graceSeconds: 3600},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTokenTestServer(t)
			if tc.mode == "immediate" {
				s.rotateResponse.PreviousValidUntil = ""
			}
			args := append([]string{"hosts", "rotate-token", "hst_x"}, tc.args...)
			code, _, errOut := runTokenCLI(t, s, args...)
			requireCode(t, code, 0)
			if errOut != "" {
				t.Fatalf("stderr = %q, want empty", errOut)
			}
			body := decodeBodyMap(t, s.lastBodyFor(t, "/api/v1/hosts/hst_x/rotate-token"))
			if body["mode"] != tc.mode || body["expected_generation"] != float64(3) {
				t.Fatalf("body = %+v, want mode=%s expected_generation=3", body, tc.mode)
			}
			grace, hasGrace := body["grace_seconds"]
			if tc.graceAbsent {
				if hasGrace {
					t.Fatalf("body unexpectedly included grace_seconds=%v", grace)
				}
				return
			}
			if !hasGrace || grace != tc.graceSeconds {
				t.Fatalf("body grace_seconds = %v (present=%t), want %v", grace, hasGrace, tc.graceSeconds)
			}
		})
	}
}

func TestHostsRotateTokenServerErrorsSanitizedNoRetry(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		body       string
		wantOutput []string
		absent     []string
	}{
		{
			name:       "500 non-json body",
			status:     http.StatusInternalServerError,
			body:       "raw-failure-body vfa_should_not_leak",
			wantOutput: []string{"HTTP 500", "Internal Server Error"},
			absent:     []string{"raw-failure-body", "vfa_should_not_leak"},
		},
		{
			name:       "409 disallowed json error suppressed",
			status:     http.StatusConflict,
			body:       `{"error":"generation conflict vfa_should_not_leak"}`,
			wantOutput: []string{"HTTP 409", "Conflict"},
			absent:     []string{"generation conflict", "vfa_should_not_leak"},
		},
		{
			name:       "409 allowlisted json error preserved",
			status:     http.StatusConflict,
			body:       `{"error":"stale host token generation"}`,
			wantOutput: []string{"HTTP 409", "stale host token generation"},
			absent:     []string{"vfa_should_not_leak"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTokenTestServer(t)
			s.failPath = "/api/v1/hosts/hst_x/rotate-token"
			s.failStatus = tc.status
			s.failBody = tc.body
			code, out, errOut := runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3")
			if code == 0 {
				t.Fatal("rotate-token accepted server error")
			}
			requireNotContains(t, out, "vfa_should_not_leak")
			for _, want := range tc.wantOutput {
				requireContains(t, errOut, want)
			}
			for _, absent := range tc.absent {
				requireNotContains(t, errOut, absent)
			}
			if got := len(s.requestsFor("/api/v1/hosts/hst_x/rotate-token")); got != 1 {
				t.Fatalf("rotate attempts = %d, want exactly 1 (no retry)", got)
			}
		})
	}
}

func TestHostsRevokeTokenValidation(t *testing.T) {
	s := newTokenTestServer(t)
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"missing target", []string{"hosts", "revoke-token", "hst_x"}, "pass exactly one of --previous or --all"},
		{"both targets", []string{"hosts", "revoke-token", "hst_x", "--previous", "--all", "--yes"}, "pass exactly one of --previous or --all"},
		{"all without yes", []string{"hosts", "revoke-token", "hst_x", "--all"}, "revoking all credentials disconnects the host immediately; pass --yes to confirm"},
		{"negative if-generation", []string{"hosts", "revoke-token", "hst_x", "--previous", "--if-generation", "-1"}, "--if-generation must be >= 0"},
		{"missing host", []string{"hosts", "revoke-token", "--previous"}, "usage:"},
		{"extra host", []string{"hosts", "revoke-token", "hst_x", "hst_y", "--previous"}, "usage:"},
		{"empty host", []string{"hosts", "revoke-token", "   ", "--previous"}, "host-id must not be empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := runTokenCLI(t, s, tc.args...)
			requireCode(t, code, 2)
			requireContains(t, errOut, tc.wantErr)
		})
	}
	if got := len(s.allRequests()); got != 0 {
		t.Fatalf("rejected revoke-token invocations made %d requests, want 0", got)
	}
}

func TestHostsRevokeTokenPayloadsAndOutput(t *testing.T) {
	s := newTokenTestServer(t)
	code, out, errOut := runTokenCLI(t, s, "hosts", "revoke-token", "hst_x", "--previous", "--if-generation", "4", "--json")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("revoke-token --json stderr = %q, want empty", errOut)
	}
	requireValidJSON(t, out)
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode revoke-token JSON: %v", err)
	}
	if got["ok"] != true || got["generation"] != float64(4) || got["host_id"] != "hst_x" || got["target"] != "previous" {
		t.Fatalf("revoke-token JSON = %+v", got)
	}
	reqs := s.allRequests()
	if len(reqs) != 1 || reqs[0].Method != http.MethodPost || reqs[0].Path != "/api/v1/hosts/hst_x/revoke-token" {
		t.Fatalf("revoke-token requests = %+v, want one POST", reqs)
	}
	body := decodeBodyMap(t, []byte(reqs[0].Body))
	if body["expected_generation"] != float64(4) || body["target"] != "previous" {
		t.Fatalf("revoke previous body = %+v", body)
	}

	all := newTokenTestServer(t)
	code, out, errOut = runTokenCLI(t, all, "hosts", "revoke-token", "hst_x", "--all", "--yes")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("revoke-token --all stderr = %q, want empty", errOut)
	}
	for _, want := range []string{"hst_x", "all", "4"} {
		requireContains(t, out, want)
	}
	allReqs := all.allRequests()
	if len(allReqs) != 2 || allReqs[0].Method != http.MethodGet || allReqs[0].Path != "/api/v1/hosts/hst_x/token-status" ||
		allReqs[1].Method != http.MethodPost || allReqs[1].Path != "/api/v1/hosts/hst_x/revoke-token" {
		t.Fatalf("revoke all requests = %+v, want status GET then revoke POST", allReqs)
	}
	body = decodeBodyMap(t, []byte(allReqs[1].Body))
	if body["expected_generation"] != float64(3) || body["target"] != "all" {
		t.Fatalf("revoke all body = %+v", body)
	}

	zero := newTokenTestServer(t)
	zero.revokeResponse = RevokeHostTokenResponse{OK: true, Generation: 1}
	code, out, errOut = runTokenCLI(t, zero, "hosts", "revoke-token", "hst_x", "--all", "--yes", "--if-generation", "0", "--json")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("revoke-token --if-generation 0 stderr = %q, want empty", errOut)
	}
	if got := len(zero.requestsFor("/api/v1/hosts/hst_x/token-status")); got != 0 {
		t.Fatalf("revoke --if-generation 0 fetched status %d times, want 0", got)
	}
	zeroReqs := zero.requestsFor("/api/v1/hosts/hst_x/revoke-token")
	if len(zeroReqs) != 1 {
		t.Fatalf("revoke --if-generation 0 requests = %d, want 1", len(zeroReqs))
	}
	body = decodeBodyMap(t, []byte(zeroReqs[0].Body))
	if body["expected_generation"] != float64(0) || body["target"] != "all" {
		t.Fatalf("revoke --if-generation 0 body = %+v", body)
	}
}

func TestHostsListBehaviorUnchanged(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	code, out, errOut := h.run("hosts", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("hosts stderr = %q, want empty", errOut)
	}
	for _, want := range []string{"prod-api-1", "db-internal", "prod-api-2", "3 hosts (all)"} {
		requireContains(t, out, want)
	}

	code, out, errOut = h.run("hosts", "--filter", "internal", "--json", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("hosts --json stderr = %q, want empty", errOut)
	}
	requireValidJSON(t, out)
	requireContains(t, out, `"filter": "internal"`)
	requireContains(t, out, `"count": 1`)
}

func TestCompletionAndHelpIncludeHostTokenCommands(t *testing.T) {
	h := newCLI(t)
	for _, shell := range []string{"bash", "zsh", "fish"} {
		code, out, errOut := h.run("completion", shell)
		requireCode(t, code, 0)
		if errOut != "" {
			t.Fatalf("%s completion stderr = %q, want empty", shell, errOut)
		}
		for _, want := range []string{"hosts", "token-status", "rotate-token", "revoke-token"} {
			requireContains(t, out, want)
		}
	}

	code, out, errOut := h.run("--help")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("help stderr = %q, want empty", errOut)
	}
	for _, want := range []string{"hosts token-status", "hosts rotate-token", "hosts revoke-token"} {
		requireContains(t, out, want)
	}
}

func TestHostsTokenMutationsDoNotFollowRedirects(t *testing.T) {
	commands := []struct {
		name string
		args []string
	}{
		{"rotate-token", []string{"hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3"}},
		{"revoke-token", []string{"hosts", "revoke-token", "hst_x", "--previous", "--if-generation", "4"}},
	}
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, cmd := range commands {
			t.Run(fmt.Sprintf("%s/%d", cmd.name, status), func(t *testing.T) {
				var mu sync.Mutex
				total, followed := 0, 0
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					if r.URL.Path == "/redirected" {
						followed++
					} else {
						total++
					}
					mu.Unlock()
					if r.URL.Path == "/redirected" {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"host_id":"hst_x","workspace_id":"ws_default","generation":4,"agent_token":"vfa_redirected_secret","previous_valid_until":"2026-12-22T12:15:00Z","ok":true}`))
						return
					}
					w.Header().Set("Location", "/redirected")
					w.WriteHeader(status)
				}))
				t.Cleanup(srv.Close)
				h := newCLI(t)
				args := append([]string{}, cmd.args...)
				args = append(args, "--url", srv.URL, "--key", "test-key")
				code, out, errOut := h.run(args...)
				if code == 0 {
					t.Fatalf("%s followed HTTP %d redirect: out=%q err=%q", cmd.name, status, out, errOut)
				}
				mu.Lock()
				gotTotal, gotFollowed := total, followed
				mu.Unlock()
				if gotTotal != 1 || gotFollowed != 0 {
					t.Fatalf("%s HTTP %d requests: total=%d followed=%d, want total=1 followed=0", cmd.name, status, gotTotal, gotFollowed)
				}
				requireContains(t, errOut, fmt.Sprintf("HTTP %d", status))
			})
		}
	}
}

func TestHostsTokenStatusRejectsMalformed200(t *testing.T) {
	cases := []malformedTokenResponseCase{
		{name: "empty object", raw: "{}"},
		{name: "null", raw: "null"},
		{name: "mismatched host_id", raw: `{"host_id":"hst_other","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":false}`},
		{name: "negative generation", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":-1,"active":true,"overlap_active":false}`},
		{name: "missing generation", raw: `{"host_id":"hst_x","workspace_id":"ws_default","active":true,"overlap_active":false}`},
		{name: "empty workspace_id", raw: `{"host_id":"hst_x","workspace_id":"  ","generation":3,"active":true,"overlap_active":false}`},
		{name: "missing active", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"overlap_active":false}`},
		{name: "missing overlap_active", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true}`},
		{name: "overlap missing previous_valid_until", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":true}`},
	}
	runMalformedTokenResponseCases(t, malformedTokenResponseSpec{
		actionPath: "/api/v1/hosts/hst_x/token-status",
		baseArgs:   []string{"hosts", "token-status", "hst_x"},
		setRaw:     func(s *tokenTestServer, raw string) { s.rawStatus = raw },
		check: func(t *testing.T, out, errOut string) {
			t.Helper()
			if out != "" {
				t.Fatalf("token-status malformed 200 wrote stdout %q, want empty", out)
			}
			if errOut == "" {
				t.Fatal("token-status malformed 200 produced no error")
			}
		},
	}, cases)
}

func TestHostsRotateTokenRejectsMalformed200(t *testing.T) {
	cases := []malformedTokenResponseCase{
		{name: "empty object", raw: "{}", args: []string{"--stdout", "--if-generation", "3"}},
		{name: "null", raw: "null", args: []string{"--stdout", "--if-generation", "3"}},
		{name: "mismatched host_id", raw: `{"host_id":"hst_other","workspace_id":"ws_default","generation":4,"agent_token":"` + testRotatedAgentToken + `","previous_valid_until":"2026-12-22T12:15:00Z"}`, args: []string{"--stdout", "--if-generation", "3"}},
		{name: "mismatched generation", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"agent_token":"` + testRotatedAgentToken + `","previous_valid_until":"2026-12-22T12:15:00Z"}`, args: []string{"--stdout", "--if-generation", "3"}},
		{name: "empty agent_token", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":4,"agent_token":"   ","previous_valid_until":"2026-12-22T12:15:00Z"}`, args: []string{"--stdout", "--if-generation", "3"}},
		{name: "missing previous_valid_until overlap", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":4,"agent_token":"` + testRotatedAgentToken + `"}`, args: []string{"--stdout", "--if-generation", "3"}},
		{name: "missing previous_valid_until replace_pending", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":4,"agent_token":"` + testRotatedAgentToken + `"}`, args: []string{"--replace-pending", "--stdout", "--if-generation", "3"}},
		{name: "empty workspace_id", raw: `{"host_id":"hst_x","workspace_id":"","generation":4,"agent_token":"` + testRotatedAgentToken + `","previous_valid_until":"2026-12-22T12:15:00Z"}`, args: []string{"--stdout", "--if-generation", "3"}},
	}
	runMalformedTokenResponseCases(t, malformedTokenResponseSpec{
		actionPath: "/api/v1/hosts/hst_x/rotate-token",
		baseArgs:   []string{"hosts", "rotate-token", "hst_x"},
		setRaw:     func(s *tokenTestServer, raw string) { s.rawRotate = raw },
		check: func(t *testing.T, out, errOut string) {
			t.Helper()
			requireContains(t, errOut, "ambiguous")
			requireNotContains(t, errOut, testRotatedAgentToken)
			requireNotContains(t, out, testRotatedAgentToken)
		},
	}, cases)

	immediate := newTokenTestServer(t)
	immediate.rawRotate = `{"host_id":"hst_x","workspace_id":"ws_default","generation":4,"agent_token":"` + testImmediateAgentToken + `"}`
	code, out, errOut := runTokenCLI(t, immediate, "hosts", "rotate-token", "hst_x", "--immediate", "--stdout", "--if-generation", "3")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("immediate rotate stderr = %q, want empty", errOut)
	}
	if out != testImmediateAgentToken+"\n" {
		t.Fatalf("immediate rotate stdout = %q, want token", out)
	}
}

func TestHostsRevokeTokenRejectsMalformed200(t *testing.T) {
	previousArgs := []string{"--previous", "--if-generation", "4"}
	allArgs := []string{"--all", "--yes", "--if-generation", "4"}
	cases := []malformedTokenResponseCase{
		{name: "empty object", raw: "{}", args: previousArgs},
		{name: "null", raw: "null", args: previousArgs},
		{name: "ok false", raw: `{"ok":false,"generation":4}`, args: previousArgs},
		{name: "missing ok", raw: `{"generation":4}`, args: previousArgs},
		{name: "missing generation", raw: `{"ok":true}`, args: previousArgs},
		{name: "previous mismatched generation", raw: `{"ok":true,"generation":5}`, args: previousArgs},
		{name: "all mismatched generation", raw: `{"ok":true,"generation":4}`, args: allArgs},
	}
	runMalformedTokenResponseCases(t, malformedTokenResponseSpec{
		actionPath: "/api/v1/hosts/hst_x/revoke-token",
		baseArgs:   []string{"hosts", "revoke-token", "hst_x"},
		setRaw:     func(s *tokenTestServer, raw string) { s.rawRevoke = raw },
		check: func(t *testing.T, out, errOut string) {
			t.Helper()
			requireContains(t, errOut, "ambiguous")
			if out != "" {
				t.Fatalf("revoke-token malformed 200 wrote stdout %q, want empty", out)
			}
		},
	}, cases)
}

func TestHostsRotateTokenTokenOutUnwritableBeforeRequests(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	s := newTokenTestServer(t)
	code, _, errOut := runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--token-out", filepath.Join(notDir, "agent.token"), "--if-generation", "3")
	requireCode(t, code, 1)
	requireContains(t, errOut, "not a directory")
	if got := len(s.allRequests()); got != 0 {
		t.Fatalf("invalid --token-out parent made %d requests, want 0", got)
	}

	roDir := filepath.Join(dir, "read-only")
	if err := os.Mkdir(roDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
	if os.Geteuid() != 0 {
		code, _, errOut = runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--token-out", filepath.Join(roDir, "agent.token"), "--if-generation", "3")
		requireCode(t, code, 1)
		if errOut == "" {
			t.Fatal("unwritable --token-out directory produced no error")
		}
		if got := len(s.allRequests()); got != 0 {
			t.Fatalf("unwritable --token-out directory made %d requests, want 0", got)
		}
	}
}

func TestHostsRotateTokenTokenOutReserveAndCleanup(t *testing.T) {
	t.Run("reserves before API", func(t *testing.T) {
		s := newTokenTestServer(t)
		outPath := filepath.Join(t.TempDir(), "agent.token")
		var mu sync.Mutex
		reservedDuringRequest := false
		modeDuringRequest := os.FileMode(0)
		s.onRequest = func(path string) {
			info, err := os.Stat(outPath)
			if err != nil {
				return
			}
			mu.Lock()
			reservedDuringRequest = true
			modeDuringRequest = info.Mode().Perm()
			mu.Unlock()
		}
		code, _, errOut := runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--token-out", outPath, "--if-generation", "3")
		requireCode(t, code, 0)
		if errOut != "" {
			t.Fatalf("rotate-token --token-out stderr = %q, want empty", errOut)
		}
		mu.Lock()
		gotReserved, gotMode := reservedDuringRequest, modeDuringRequest
		mu.Unlock()
		if !gotReserved {
			t.Fatal("--token-out file was not reserved before the API request")
		}
		if gotMode != 0o600 {
			t.Fatalf("reserved --token-out mode = %o, want 600", gotMode)
		}
	})

	t.Run("server error cleans up reserved file", func(t *testing.T) {
		s := newTokenTestServer(t)
		s.failPath = "/api/v1/hosts/hst_x/rotate-token"
		s.failStatus = http.StatusConflict
		s.failBody = `{"error":"stale host token generation"}`
		outPath := filepath.Join(t.TempDir(), "agent.token")
		code, _, errOut := runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--token-out", outPath, "--if-generation", "3")
		requireCode(t, code, 1)
		requireContains(t, errOut, "stale host token generation")
		if _, err := os.Stat(outPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reserved --token-out file left after rotate error: %v", err)
		}
		if got := len(s.requestsFor("/api/v1/hosts/hst_x/rotate-token")); got != 1 {
			t.Fatalf("rotate attempts = %d, want 1", got)
		}
	})

	t.Run("status lookup error cleans up reserved file", func(t *testing.T) {
		s := newTokenTestServer(t)
		s.failPath = "/api/v1/hosts/hst_x/token-status"
		s.failStatus = http.StatusInternalServerError
		s.failBody = `{"error":"unable to load host token status"}`
		outPath := filepath.Join(t.TempDir(), "agent.token")
		code, _, _ := runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--token-out", outPath)
		requireCode(t, code, 1)
		if _, err := os.Stat(outPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reserved --token-out file left after status error: %v", err)
		}
		if got := len(s.requestsFor("/api/v1/hosts/hst_x/rotate-token")); got != 0 {
			t.Fatalf("rotate requests = %d, want 0", got)
		}
	})
}

type echoingFailWriter struct{}

func (echoingFailWriter) Write(p []byte) (int, error) {
	return 0, fmt.Errorf("write failed for %q", string(p))
}

func runTokenCLIWithWriter(t *testing.T, s *tokenTestServer, stdout io.Writer, args ...string) (int, string) {
	t.Helper()
	h := newCLI(t)
	h.app.stdout = stdout
	var errOut bytes.Buffer
	h.app.stderr = &errOut
	full := append([]string{}, args...)
	full = append(full, "--url", s.url(), "--key", "test-key")
	code := h.app.run(full)
	return code, errOut.String()
}

func TestHostsRotateTokenStdoutWriteFailureRecovery(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantFlag string
		denyFlag string
	}{
		{"overlap", []string{"hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3"}, "--replace-pending", ""},
		{"replace pending", []string{"hosts", "rotate-token", "hst_x", "--replace-pending", "--stdout", "--if-generation", "3"}, "--replace-pending", ""},
		{"immediate", []string{"hosts", "rotate-token", "hst_x", "--immediate", "--stdout", "--if-generation", "3"}, "--immediate", "--replace-pending"},
		{"json", []string{"hosts", "rotate-token", "hst_x", "--stdout", "--json", "--if-generation", "3"}, "--replace-pending", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTokenTestServer(t)
			if tc.name == "immediate" {
				s.rotateResponse.PreviousValidUntil = ""
			}
			code, errOut := runTokenCLIWithWriter(t, s, echoingFailWriter{}, tc.args...)
			requireCode(t, code, 1)
			requireContains(t, errOut, "generation 4")
			requireContains(t, errOut, tc.wantFlag)
			requireContains(t, errOut, "--if-generation 4")
			if tc.denyFlag != "" {
				requireNotContains(t, errOut, tc.denyFlag)
			}
			requireContains(t, errOut, "[REDACTED]")
			requireNotContains(t, errOut, s.rotateResponse.AgentToken)
			if got := len(s.requestsFor("/api/v1/hosts/hst_x/rotate-token")); got != 1 {
				t.Fatalf("rotate attempts = %d, want 1 (no retry)", got)
			}
		})
	}
}

func TestHostTokenErrorSanitizationStrictAllowlist(t *testing.T) {
	t.Parallel()
	digest := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	boundarySecret := strings.Repeat("x", 190) + digest + "tail"
	disallowed := []struct {
		name   string
		status int
		body   string
	}{
		{"bare digest in error", http.StatusConflict, `{"error":"` + digest + `"}`},
		{"bare digest in error_description", http.StatusBadRequest, `{"error_description":"` + digest + `"}`},
		{"truncated digest in error", http.StatusBadGateway, `{"error":"` + boundarySecret + `"}`},
		{"truncated digest in error_description", http.StatusServiceUnavailable, `{"error_description":"` + boundarySecret + `"}`},
		{"token crossing boundary in error", http.StatusConflict, `{"error":"` + strings.Repeat("y", 195) + `vfa_boundary_secret_token_1234567890"}`},
	}
	for _, tc := range disallowed {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			msg := sanitizedAPIErrorMessage(tc.status, []byte(tc.body))
			if msg != http.StatusText(tc.status) {
				t.Fatalf("sanitized message = %q, want %q", msg, http.StatusText(tc.status))
			}
			requireNotContains(t, msg, digest[:12])
			requireNotContains(t, msg, "vfa_")
			if code := sanitizedAPIErrorCode([]byte(tc.body)); code != "" {
				t.Fatalf("sanitized code = %q, want empty", code)
			}
		})
	}
	allowed := []struct {
		name     string
		status   int
		body     string
		wantMsg  string
		wantCode string
	}{
		{"allowlisted normalized", http.StatusConflict, `{"error":"  Stale Host Token Generation "}`, "stale host token generation", "stale host token generation"},
		{"allowlisted canonical case", http.StatusForbidden, `{"error":"forbidden: case-scoped token cannot access REST API"}`, "forbidden: case-scoped token cannot access rest api", "forbidden: case-scoped token cannot access rest api"},
		{"allowlisted description", http.StatusTooManyRequests, `{"error_description":"rate limit exceeded"}`, "rate limit exceeded", ""},
		{"allowlisted host token https", http.StatusBadRequest, `{"error":"host token operations require https"}`, "host token operations require https", "host token operations require https"},
	}
	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if msg := sanitizedAPIErrorMessage(tc.status, []byte(tc.body)); msg != tc.wantMsg {
				t.Fatalf("sanitized message = %q, want %q", msg, tc.wantMsg)
			}
			if code := sanitizedAPIErrorCode([]byte(tc.body)); code != tc.wantCode {
				t.Fatalf("sanitized code = %q, want %q", code, tc.wantCode)
			}
		})
	}
}

func TestHostsTokenStatusErrorBodySecretsSuppressed(t *testing.T) {
	digest := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	boundary := strings.Repeat("x", 190) + digest + "tail"
	cases := []struct {
		name string
		body string
	}{
		{"bare digest error", `{"error":"` + digest + `"}`},
		{"bare digest error_description", `{"error_description":"` + digest + `"}`},
		{"truncated digest error", `{"error":"` + boundary + `"}`},
		{"truncated digest error_description", `{"error_description":"` + boundary + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTokenTestServer(t)
			s.failPath = "/api/v1/hosts/hst_x/token-status"
			s.failStatus = http.StatusConflict
			s.failBody = tc.body
			code, out, errOut := runTokenCLI(t, s, "hosts", "token-status", "hst_x")
			requireCode(t, code, 1)
			requireContains(t, errOut, "HTTP 409: Conflict")
			requireNotContains(t, errOut, digest[:12])
			requireNotContains(t, errOut, strings.Repeat("x", 20))
			if out != "" {
				t.Fatalf("token-status error wrote stdout %q, want empty", out)
			}
		})
	}
}

func TestHostsTokenStatusValidationRules(t *testing.T) {
	tooLong := "ws_" + strings.Repeat("a", 1022)
	cases := []malformedTokenResponseCase{
		{name: "workspace vfa prefix", raw: `{"host_id":"hst_x","workspace_id":"vfa_workspace_token_1234567890","generation":3,"active":true,"overlap_active":false}`},
		{name: "workspace vfo prefix", raw: `{"host_id":"hst_x","workspace_id":"vfo_workspace_token_1234567890","generation":3,"active":true,"overlap_active":false}`},
		{name: "workspace vf prefix", raw: `{"host_id":"hst_x","workspace_id":"vf_workspace_token_1234567890","generation":3,"active":true,"overlap_active":false}`},
		{name: "workspace invalid chars", raw: `{"host_id":"hst_x","workspace_id":"ws default","generation":3,"active":true,"overlap_active":false}`},
		{name: "workspace uppercase", raw: `{"host_id":"hst_x","workspace_id":"ws_Default","generation":3,"active":true,"overlap_active":false}`},
		{name: "workspace too long", raw: fmt.Sprintf(`{"host_id":"hst_x","workspace_id":"%s","generation":3,"active":true,"overlap_active":false}`, tooLong)},
		{name: "workspace whitespace", raw: `{"host_id":"hst_x","workspace_id":"   ","generation":3,"active":true,"overlap_active":false}`},
		{name: "overlap invalid timestamp", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":true,"previous_valid_until":"2026-12-22 12:15:00"}`},
		{name: "overlap timestamp leading space", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":true,"previous_valid_until":" 2026-12-22T12:15:00Z"}`},
		{name: "overlap timestamp trailing space", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":true,"previous_valid_until":"2026-12-22T12:15:00Z "}`},
		{name: "overlap timestamp missing zone", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":true,"previous_valid_until":"2026-12-22T12:15:00"}`},
		{name: "non-overlap unexpected previous_valid_until", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":false,"previous_valid_until":"2026-12-22T12:15:00Z"}`},
		{name: "non-overlap explicitly empty previous_valid_until", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":false,"previous_valid_until":""}`},
	}
	runMalformedTokenResponseCases(t, malformedTokenResponseSpec{
		actionPath: "/api/v1/hosts/hst_x/token-status",
		baseArgs:   []string{"hosts", "token-status", "hst_x"},
		setRaw:     func(s *tokenTestServer, raw string) { s.rawStatus = raw },
		check: func(t *testing.T, out, errOut string) {
			t.Helper()
			if out != "" {
				t.Fatalf("token-status malformed 200 wrote stdout %q, want empty", out)
			}
			requireContains(t, errOut, "unexpected host token status response from server")
		},
	}, cases)
}

func TestHostsTokenStatusRejectsSyntheticTokens(t *testing.T) {
	synthetic := "vfa_synthetic_token_1234567890abcdefghij"
	cases := []malformedTokenResponseCase{
		{name: "workspace_id synthetic token", raw: `{"host_id":"hst_x","workspace_id":"` + synthetic + `","generation":3,"active":true,"overlap_active":false}`},
		{name: "previous_valid_until synthetic token", raw: `{"host_id":"hst_x","workspace_id":"ws_default","generation":3,"active":true,"overlap_active":true,"previous_valid_until":"` + synthetic + `"}`},
	}
	runMalformedTokenResponseCases(t, malformedTokenResponseSpec{
		actionPath: "/api/v1/hosts/hst_x/token-status",
		baseArgs:   []string{"hosts", "token-status", "hst_x"},
		setRaw:     func(s *tokenTestServer, raw string) { s.rawStatus = raw },
		check: func(t *testing.T, out, errOut string) {
			t.Helper()
			if out != "" {
				t.Fatalf("token-status synthetic token wrote stdout %q, want empty", out)
			}
			if errOut == "" {
				t.Fatal("token-status synthetic token produced no error")
			}
			requireNotContains(t, out, synthetic)
			requireNotContains(t, errOut, synthetic)
			requireNotContains(t, errOut, "vfa_")
		},
	}, cases)
}

func TestHostsTokenStatusJSONRejectsSecretLikeWorkspaceIDs(t *testing.T) {
	digest := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	secretCases := []struct {
		name   string
		secret string
	}{
		{"api key prefix", "vfk_" + strings.Repeat("A", 32)},
		{"refresh token prefix", "vfr_" + strings.Repeat("B", 32)},
		{"bare digest", digest},
	}
	cases := make([]malformedTokenResponseCase, 0, len(secretCases))
	for _, tc := range secretCases {
		secret := tc.secret
		cases = append(cases, malformedTokenResponseCase{
			name: tc.name,
			raw:  fmt.Sprintf(`{"host_id":"hst_x","workspace_id":%q,"generation":3,"active":true,"overlap_active":false}`, secret),
			check: func(t *testing.T, out, errOut string) {
				requireNotContains(t, out, secret)
				requireNotContains(t, errOut, secret)
				requireNotContains(t, errOut, "vfa_")
			},
		})
	}
	runMalformedTokenResponseCases(t, malformedTokenResponseSpec{
		actionPath: "/api/v1/hosts/hst_x/token-status",
		baseArgs:   []string{"hosts", "token-status", "hst_x", "--json"},
		setRaw:     func(s *tokenTestServer, raw string) { s.rawStatus = raw },
		check: func(t *testing.T, out, errOut string) {
			t.Helper()
			if out != "" {
				t.Fatalf("token-status --json malformed 200 wrote stdout %q, want empty", out)
			}
			requireContains(t, errOut, "unexpected host token status response from server")
		},
	}, cases)
}

func TestHostsTokenOperationsAcceptLongWorkspaceIDAndCanonicalToken(t *testing.T) {
	longWorkspace := "ws_" + strings.Repeat("a", 126)
	if len(longWorkspace) != 129 {
		t.Fatalf("test workspace length = %d, want 129", len(longWorkspace))
	}
	s := newTokenTestServer(t)
	s.rawStatus = fmt.Sprintf(`{"host_id":"hst_x","workspace_id":%q,"generation":3,"active":true,"overlap_active":false}`, longWorkspace)
	code, out, errOut := runTokenCLI(t, s, "hosts", "token-status", "hst_x", "--json")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("token-status stderr = %q, want empty", errOut)
	}
	var status HostTokenStatusResponse
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatalf("decode token-status JSON: %v", err)
	}
	if status.WorkspaceID != longWorkspace {
		t.Fatalf("workspace_id = %q, want %q", status.WorkspaceID, longWorkspace)
	}
	s.rawRotate = fmt.Sprintf(`{"host_id":"hst_x","workspace_id":%q,"generation":4,"agent_token":%q,"previous_valid_until":"2026-12-22T12:15:00Z"}`, longWorkspace, testRotatedAgentToken)
	code, out, errOut = runTokenCLI(t, s, "hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("rotate-token stderr = %q, want empty", errOut)
	}
	if out != testRotatedAgentToken+"\n" {
		t.Fatalf("rotate-token stdout = %q, want canonical agent token", out)
	}
}

func TestValidateTrustedHostTokenURL(t *testing.T) {
	t.Parallel()
	allowed := []string{
		"https://example.invalid:8443",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	}
	for _, raw := range allowed {
		if err := validateTrustedHostTokenURL(raw); err != nil {
			t.Fatalf("validateTrustedHostTokenURL(%q) = %v, want nil", raw, err)
		}
	}
	rejected := []string{
		"http://example.invalid:8443",
		"http://192.0.2.10:8080",
		"http://10.0.0.5",
	}
	for _, raw := range rejected {
		err := validateTrustedHostTokenURL(raw)
		if err == nil || !strings.Contains(err.Error(), "require HTTPS for non-loopback") {
			t.Fatalf("validateTrustedHostTokenURL(%q) = %v, want HTTPS rejection", raw, err)
		}
	}
}

type recordingRoundTripper struct {
	mu       sync.Mutex
	requests []*http.Request
}

func (rt *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.requests = append(rt.requests, req)
	rt.mu.Unlock()
	return nil, errors.New("unexpected HTTP request")
}

func TestHostsTokenOperationsRejectNonLoopbackHTTP(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"token-status", []string{"hosts", "token-status", "hst_x"}},
		{"rotate-token", []string{"hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3"}},
		{"revoke-token", []string{"hosts", "revoke-token", "hst_x", "--previous", "--if-generation", "4"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &recordingRoundTripper{}
			h := newCLI(t)
			h.app.httpClient = &http.Client{Transport: rt}
			args := append([]string{}, tc.args...)
			args = append(args, "--url", "http://example.invalid:8443", "--key", "super-secret-key")
			code, out, errOut := h.run(args...)
			requireCode(t, code, 1)
			if out != "" {
				t.Fatalf("%s non-loopback HTTP wrote stdout %q, want empty", tc.name, out)
			}
			requireContains(t, errOut, "host token operations require HTTPS for non-loopback server URLs")
			requireNotContains(t, out, "super-secret-key")
			requireNotContains(t, errOut, "super-secret-key")
			rt.mu.Lock()
			got := len(rt.requests)
			rt.mu.Unlock()
			if got != 0 {
				t.Fatalf("%s sent %d HTTP requests, want 0", tc.name, got)
			}
		})
	}
}

func TestHostsRotateTokenValidationRules(t *testing.T) {
	overlapArgs := []string{"--stdout", "--if-generation", "3"}
	immediateArgs := []string{"--immediate", "--stdout", "--if-generation", "3"}
	replaceArgs := []string{"--replace-pending", "--stdout", "--if-generation", "3"}
	tooLong := "ws_" + strings.Repeat("a", 1022)
	mk := func(workspace, token, prev string) string {
		if prev == "" {
			return fmt.Sprintf(`{"host_id":"hst_x","workspace_id":%q,"generation":4,"agent_token":%q}`, workspace, token)
		}
		return fmt.Sprintf(`{"host_id":"hst_x","workspace_id":%q,"generation":4,"agent_token":%q,"previous_valid_until":%q}`, workspace, token, prev)
	}
	cases := []malformedTokenResponseCase{
		{name: "workspace vfa prefix", raw: mk("vfa_workspace_token_1234567890", testRotatedAgentToken, "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "workspace vfo prefix", raw: mk("vfo_workspace_token_1234567890", testRotatedAgentToken, "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "workspace vf prefix", raw: mk("vf_workspace_token_1234567890", testRotatedAgentToken, "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "workspace invalid chars", raw: mk("ws default", testRotatedAgentToken, "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "workspace too long", raw: mk(tooLong, testRotatedAgentToken, "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "overlap redacted token", raw: mk("ws_default", "[REDACTED]", "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "immediate redacted token rejected", raw: mk("ws_default", "[REDACTED]", ""), args: immediateArgs},
		{name: "short token", raw: mk("ws_default", "vfa_short", "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "wrong token prefix", raw: mk("ws_default", "xfa_rotated_secret_1234567890abcdefghij", "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "token with 33 char suffix", raw: mk("ws_default", "vfa_"+strings.Repeat("A", 33), "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "token with padding", raw: mk("ws_default", testRotatedAgentToken+"=", "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "token with space", raw: mk("ws_default", " "+testRotatedAgentToken, "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "token with newline", raw: mk("ws_default", testRotatedAgentToken+"\n", "2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "immediate unexpected previous_valid_until", raw: mk("ws_default", testRotatedAgentToken, "2026-12-22T12:15:00Z"), args: immediateArgs},
		{name: "immediate explicitly empty previous_valid_until", raw: fmt.Sprintf(`{"host_id":"hst_x","workspace_id":"ws_default","generation":4,"agent_token":%q,"previous_valid_until":""}`, testRotatedAgentToken), args: immediateArgs},
		{name: "overlap invalid timestamp", raw: mk("ws_default", testRotatedAgentToken, "2026-12-22 12:15:00"), args: overlapArgs},
		{name: "overlap timestamp leading space", raw: mk("ws_default", testRotatedAgentToken, " 2026-12-22T12:15:00Z"), args: overlapArgs},
		{name: "overlap timestamp missing zone", raw: mk("ws_default", testRotatedAgentToken, "2026-12-22T12:15:00"), args: overlapArgs},
		{name: "replace pending invalid timestamp", raw: mk("ws_default", testRotatedAgentToken, "2026-12-22 12:15:00"), args: replaceArgs},
	}
	runMalformedTokenResponseCases(t, malformedTokenResponseSpec{
		actionPath: "/api/v1/hosts/hst_x/rotate-token",
		baseArgs:   []string{"hosts", "rotate-token", "hst_x"},
		setRaw:     func(s *tokenTestServer, raw string) { s.rawRotate = raw },
		check: func(t *testing.T, out, errOut string) {
			t.Helper()
			if out != "" {
				t.Fatalf("rotate-token malformed 200 wrote stdout %q, want empty", out)
			}
			requireContains(t, errOut, "ambiguous")
			requireNotContains(t, errOut, "[REDACTED]")
		},
	}, cases)
}

func TestHostsTokenMutationsTruncated200PreserveAmbiguousOutcome(t *testing.T) {
	cases := []struct {
		name         string
		args         []string
		truncatePath string
	}{
		{"rotate-token", []string{"hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3"}, "/api/v1/hosts/hst_x/rotate-token"},
		{"revoke-token", []string{"hosts", "revoke-token", "hst_x", "--previous", "--if-generation", "4"}, "/api/v1/hosts/hst_x/revoke-token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTokenTestServer(t)
			s.truncatePath = tc.truncatePath
			s.truncateLength = 200
			s.truncateBody = `{"ok":true`
			code, out, errOut := runTokenCLI(t, s, tc.args...)
			requireCode(t, code, 1)
			if out != "" {
				t.Fatalf("%s truncated 200 wrote stdout %q, want empty", tc.name, out)
			}
			requireContains(t, errOut, "ambiguous host token mutation")
			requireContains(t, errOut, "committed")
			requireContains(t, errOut, "token-status")
			requireContains(t, errOut, "before retrying")
			if got := len(s.allRequests()); got != 1 {
				t.Fatalf("%s truncated 200 made %d requests, want exactly 1", tc.name, got)
			}
		})
	}
}

func TestHostTokenErrorsNeverEchoRawJSONNumbers(t *testing.T) {
	big := strings.Repeat("1", 64)
	cases := []struct {
		name string
		args []string
		raw  string
	}{
		{
			name: "token-status",
			args: []string{"hosts", "token-status", "hst_x"},
			raw:  `{"host_id":"hst_x","workspace_id":"ws_default","generation":` + big + `,"active":true,"overlap_active":false}`,
		},
		{
			name: "rotate-token",
			args: []string{"hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3"},
			raw:  `{"host_id":"hst_x","workspace_id":"ws_default","generation":` + big + `,"agent_token":"` + testRotatedAgentToken + `","previous_valid_until":"2026-12-22T12:15:00Z"}`,
		},
		{
			name: "revoke-token",
			args: []string{"hosts", "revoke-token", "hst_x", "--previous", "--if-generation", "4"},
			raw:  `{"ok":true,"generation":` + big + `}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTokenTestServer(t)
			switch tc.name {
			case "token-status":
				s.rawStatus = tc.raw
			case "rotate-token":
				s.rawRotate = tc.raw
			case "revoke-token":
				s.rawRevoke = tc.raw
			}
			code, out, errOut := runTokenCLI(t, s, tc.args...)
			requireCode(t, code, 1)
			if out != "" {
				t.Fatalf("%s malformed numeric 200 wrote stdout %q, want empty", tc.name, out)
			}
			requireNotContains(t, out, big[:16])
			requireNotContains(t, errOut, big[:16])
			requireNotContains(t, errOut, big)
			if got := len(s.allRequests()); got != 1 {
				t.Fatalf("%s malformed numeric 200 made %d requests, want 1", tc.name, got)
			}
		})
	}
}

func TestHostTokenRedirectErrorsNeverEchoLocation(t *testing.T) {
	digest := strings.Repeat("a", 64)
	location := "http://[::1]:bad/" + digest
	cases := []struct {
		name string
		args []string
	}{
		{"token-status", []string{"hosts", "token-status", "hst_x"}},
		{"rotate-token", []string{"hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3"}},
		{"revoke-token", []string{"hosts", "revoke-token", "hst_x", "--previous", "--if-generation", "4"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests++
				mu.Unlock()
				w.Header().Set("Location", location)
				w.WriteHeader(http.StatusTemporaryRedirect)
			}))
			t.Cleanup(srv.Close)
			h := newCLI(t)
			args := append([]string{}, tc.args...)
			args = append(args, "--url", srv.URL, "--key", "test-key")
			code, out, errOut := h.run(args...)
			requireCode(t, code, 1)
			if out != "" {
				t.Fatalf("%s malformed redirect wrote stdout %q, want empty", tc.name, out)
			}
			if errOut == "" {
				t.Fatalf("%s malformed redirect produced no error", tc.name)
			}
			requireNotContains(t, out, digest)
			requireNotContains(t, errOut, digest)
			requireNotContains(t, errOut, "::1")
			requireNotContains(t, errOut, "Location")
			mu.Lock()
			got := requests
			mu.Unlock()
			if got != 1 {
				t.Fatalf("%s malformed redirect made %d requests, want 1", tc.name, got)
			}
		})
	}
}

func TestHostTokenRotateStdoutClosedPipeSubprocess(t *testing.T) {
	if os.Getenv("VULNFROG_TEST_CLOSED_PIPE_HELPER") != "1" {
		t.Skip("helper subprocess for closed stdout pipe test")
	}
	os.Unsetenv("VULNFROG_URL")
	os.Unsetenv("VULNFROG_API_KEY")
	args := []string{"hosts", "rotate-token", "hst_x", "--stdout", "--if-generation", "3"}
	if os.Getenv("VULNFROG_TEST_MODE") == "immediate" {
		args = append(args, "--immediate")
	}
	args = append(args, "--url", os.Getenv("VULNFROG_TEST_SERVER_URL"), "--key", "test-key")
	app := newApp(os.Stdout, os.Stderr)
	app.configPath = os.Getenv("VULNFROG_TEST_CONFIG")
	os.Exit(app.run(args))
}

func TestHostsRotateTokenStdoutClosedPipeRecovery(t *testing.T) {
	t.Parallel()
	token := testAgentToken(3)
	cases := []struct {
		name     string
		mode     string
		wantFlag string
		denyFlag string
		response string
	}{
		{
			name:     "overlap",
			mode:     "overlap",
			wantFlag: "--replace-pending",
			response: `{"host_id":"hst_x","workspace_id":"ws_default","generation":4,"agent_token":"` + token + `","previous_valid_until":"2026-12-22T12:15:00Z"}`,
		},
		{
			name:     "immediate",
			mode:     "immediate",
			wantFlag: "--immediate",
			denyFlag: "--replace-pending",
			response: `{"host_id":"hst_x","workspace_id":"ws_default","generation":4,"agent_token":"` + token + `"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			requestSeen := make(chan struct{}, 1)
			release := make(chan struct{})
			var mu sync.Mutex
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests++
				mu.Unlock()
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/hosts/hst_x/rotate-token" {
					http.NotFound(w, r)
					return
				}
				select {
				case requestSeen <- struct{}{}:
				default:
				}
				<-release
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.response))
			}))
			t.Cleanup(srv.Close)

			readR, writeW, err := os.Pipe()
			if err != nil {
				t.Fatalf("create stdout pipe: %v", err)
			}
			var stderr bytes.Buffer
			cmd := exec.Command(os.Args[0], "-test.run=TestHostTokenRotateStdoutClosedPipeSubprocess")
			cmd.Env = append(os.Environ(),
				"VULNFROG_TEST_CLOSED_PIPE_HELPER=1",
				"VULNFROG_TEST_SERVER_URL="+srv.URL,
				"VULNFROG_TEST_MODE="+tc.mode,
				"VULNFROG_TEST_CONFIG="+filepath.Join(t.TempDir(), "config.yaml"),
			)
			cmd.Stdout = writeW
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				_ = readR.Close()
				_ = writeW.Close()
				t.Fatalf("start subprocess: %v", err)
			}
			_ = writeW.Close()
			waitDone := make(chan error, 1)
			go func() { waitDone <- cmd.Wait() }()
			select {
			case <-requestSeen:
			case err := <-waitDone:
				_ = readR.Close()
				close(release)
				t.Fatalf("subprocess exited before rotate request: %v\nstderr: %s", err, stderr.String())
			case <-time.After(15 * time.Second):
				_ = cmd.Process.Kill()
				_ = readR.Close()
				close(release)
				t.Fatalf("timed out waiting for rotate request\nstderr: %s", stderr.String())
			}
			if err := readR.Close(); err != nil {
				_ = cmd.Process.Kill()
				close(release)
				t.Fatalf("close stdout read end: %v", err)
			}
			close(release)
			var waitErr error
			select {
			case waitErr = <-waitDone:
			case <-time.After(15 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("timed out waiting for subprocess exit")
			}
			var exitErr *exec.ExitError
			if !errors.As(waitErr, &exitErr) {
				t.Fatalf("subprocess wait error = %v, want exit code 1\nstderr: %s", waitErr, stderr.String())
			}
			if exitErr.ExitCode() != 1 {
				t.Fatalf("subprocess exit code = %d, want 1 (not a signal)\nstderr: %s", exitErr.ExitCode(), stderr.String())
			}
			errText := stderr.String()
			requireContains(t, errText, "generation 4")
			requireContains(t, errText, tc.wantFlag)
			if tc.denyFlag != "" {
				requireNotContains(t, errText, tc.denyFlag)
			}
			requireContains(t, errText, "--if-generation 4")
			requireNotContains(t, errText, token)
			mu.Lock()
			got := requests
			mu.Unlock()
			if got != 1 {
				t.Fatalf("subprocess requests = %d, want 1", got)
			}
		})
	}
}

func TestClientTLSMinVersionWithHostSubcommandsAndCases(t *testing.T) {
	unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
	t.Run("host subcommand after client tls value flag", func(t *testing.T) {
		hub := newTestHub(t)
		h := newCLI(t)
		code, out, errOut := h.run("host", "--client-tls-min-version", "1.3", "--url", hub.url(), "--key", "key", "tag", "prod-api-1", "env=staging")
		requireCode(t, code, 0)
		if errOut != "" {
			t.Fatalf("host tag stderr = %q, want empty", errOut)
		}
		requireContains(t, out, "Tags updated for prod-api-1")
		requireContains(t, out, "env=staging")
	})
	t.Run("cases commands accept client tls flag", func(t *testing.T) {
		env := newCLICasesEnv(t)
		code, out, errOut := env.run("cases", "list", "--client-tls-min-version", "1.3", "--json")
		requireCode(t, code, 0)
		if errOut != "" {
			t.Fatalf("cases list stderr = %q, want empty", errOut)
		}
		requireValidJSON(t, out)
		code, out, errOut = env.run("maintenance", "list", "--client-tls-min-version", "1.3", "--json")
		requireCode(t, code, 0)
		if errOut != "" {
			t.Fatalf("maintenance list stderr = %q, want empty", errOut)
		}
		requireValidJSON(t, out)
		code, _, errOut = env.run("cases", "list", "--client-tls-min-version", "1.1")
		requireCode(t, code, 1)
		requireContains(t, errOut, "invalid TLS min version")
	})
}

func TestAPIErrorPreservesCodeWithNonStringDescription(t *testing.T) {
	t.Parallel()
	err := newAPIError(http.StatusBadRequest, []byte(`{"error":"authorization_pending","error_description":123}`))
	if err.Code != "authorization_pending" {
		t.Fatalf("Code = %q, want authorization_pending", err.Code)
	}
	if err.Message != "authorization_pending" {
		t.Fatalf("Message = %q, want authorization_pending", err.Message)
	}
	sanitized := newSanitizedAPIError(http.StatusConflict, []byte(`{"error":"stale host token generation","error_description":{"nested":true}}`))
	if sanitized.Code != "stale host token generation" || sanitized.Message != "stale host token generation" {
		t.Fatalf("sanitized = %+v, want stale host token generation", sanitized)
	}
}

func TestSaveDeviceLoginRereadsTLSMinVersion(t *testing.T) {
	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: "https://hub.example", TLSMinVersion: "1.3"}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	code := h.app.saveDeviceLogin(context.Background(), nil, "https://hub.example", "ws_default", h.configPath, "1.2", OAuthTokenResponse{
		AccessToken:  "vfo_access",
		RefreshToken: "vfr_refresh",
		ExpiresIn:    3600,
	}, globalFlags{})
	requireCode(t, code, 0)
	saved, err := loadConfigFile(h.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.TLSMinVersion != "1.3" {
		t.Fatalf("saved tls_min_version = %q, want 1.3", saved.TLSMinVersion)
	}
}
