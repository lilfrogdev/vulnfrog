package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type hostTokenClock struct {
	mu  sync.Mutex
	now time.Time
}

func newHostTokenClock(now time.Time) *hostTokenClock {
	return &hostTokenClock{now: now.UTC().Truncate(time.Second)}
}

func (c *hostTokenClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *hostTokenClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *hostTokenClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t.UTC()
	c.mu.Unlock()
}

type hostTokenEnv struct {
	*testEnv
	srv   *api.Server
	clock *hostTokenClock
	logs  *lifecycleLogStore
}

func newHostTokenEnv(t *testing.T, configure ...func(*api.Options)) *hostTokenEnv {
	t.Helper()
	return newHostTokenEnvWithWrapper(t, nil, configure...)
}

func newHostTokenEnvWithWrapper(t *testing.T, wrap func(*sqlite.SQLiteStore) store.Store, configure ...func(*api.Options)) *hostTokenEnv {
	t.Helper()
	return newHostTokenEnvAtClock(t, newHostTokenClock(time.Now().UTC()), wrap, configure...)
}

func newHostTokenEnvAtClock(t *testing.T, clock *hostTokenClock, wrap func(*sqlite.SQLiteStore) store.Store, configure ...func(*api.Options)) *hostTokenEnv {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "vulnfrog.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var serverStore store.Store = st
	if wrap != nil {
		serverStore = wrap(st)
	}
	logs := &lifecycleLogStore{}
	a := auth.NewLocalAdminAuth(serverStore, "test-session-secret", false)
	opts := api.Options{
		Store:                  serverStore,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		LogStore:               logs,
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableAnalysisWorkers: true,
		Now:                    clock.Now,
	}
	for _, fn := range configure {
		if fn != nil {
			fn(&opts)
		}
	}
	server := api.NewServer(opts)
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &hostTokenEnv{
		testEnv: &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st},
		srv:     server,
		clock:   clock,
		logs:    logs,
	}
	env.setupAdmin()
	return env
}

func (e *hostTokenEnv) enrollNamedHost(hostname string) (string, string) {
	e.t.Helper()
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp := e.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": hostname}, "", &tokenResp)
	requireStatus(e.t, resp, http.StatusCreated)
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
		"agent_version":    "0.1.0",
		"ips":              []string{"10.0.0.5"},
	}, "", &enrollResp)
	requireStatus(e.t, resp, http.StatusOK)
	if enrollResp.HostID == "" || enrollResp.AgentToken == "" {
		e.t.Fatalf("unexpected enroll response: %+v", enrollResp)
	}
	return enrollResp.HostID, enrollResp.AgentToken
}

func (e *hostTokenEnv) rawRequest(method, path string, body []byte, token string, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.server.URL+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatalf("build %s %s: %v", method, path, err)
	}
	if body != nil && headers["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("request %s %s: %v", method, path, err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		e.t.Fatalf("read %s %s: %v", method, path, err)
	}
	return resp, raw
}

func (e *hostTokenEnv) handlerRequest(method, path string, body []byte, token, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, "http://hub.test"+path, bytes.NewReader(body))
	req.RemoteAddr = remoteAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.server.Config.Handler.ServeHTTP(rec, req)
	return rec
}

func (e *hostTokenEnv) nonAuditLogCount() int {
	e.logs.mu.Lock()
	defer e.logs.mu.Unlock()
	n := 0
	for _, ev := range e.logs.events {
		if ev.Source != "audit" {
			n++
		}
	}
	return n
}

func (e *hostTokenEnv) tokenStatus(hostID string) hostTokenStatusResponse {
	e.t.Helper()
	var out hostTokenStatusResponse
	resp := e.request(http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, "", &out)
	requireStatus(e.t, resp, http.StatusOK)
	return out
}

func (e *hostTokenEnv) rotateToken(hostID string, body map[string]any) (*http.Response, rotateHostTokenResponse) {
	e.t.Helper()
	var out rotateHostTokenResponse
	resp := e.request(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", body, "", &out)
	return resp, out
}

func (e *hostTokenEnv) revokeToken(hostID string, body map[string]any) (*http.Response, map[string]any) {
	e.t.Helper()
	var out map[string]any
	resp := e.request(http.MethodPost, "/api/v1/hosts/"+hostID+"/revoke-token", body, "", &out)
	return resp, out
}

func (e *hostTokenEnv) auditEvents(prefix string) []models.SecurityLogEvent {
	e.logs.mu.Lock()
	defer e.logs.mu.Unlock()
	out := make([]models.SecurityLogEvent, 0)
	for _, ev := range e.logs.events {
		if ev.Source != "audit" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(ev.Category, prefix) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

func (e *hostTokenEnv) eventsWithCategory(category string) []models.SecurityLogEvent {
	e.t.Helper()
	out := make([]models.SecurityLogEvent, 0)
	for _, ev := range e.auditEvents(category) {
		if ev.Category == category {
			out = append(out, ev)
		}
	}
	return out
}

type hostTokenStatusResponse struct {
	HostID             string  `json:"host_id"`
	WorkspaceID        string  `json:"workspace_id"`
	Generation         int64   `json:"generation"`
	Active             bool    `json:"active"`
	OverlapActive      bool    `json:"overlap_active"`
	PreviousValidUntil *string `json:"previous_valid_until"`
}

type rotateHostTokenResponse struct {
	HostID             string  `json:"host_id"`
	WorkspaceID        string  `json:"workspace_id"`
	Generation         int64   `json:"generation"`
	AgentToken         string  `json:"agent_token"`
	PreviousValidUntil *string `json:"previous_valid_until"`
}

func requireNoStoreHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := resp.Header.Get("Pragma"); got != "no-cache" {
		t.Fatalf("Pragma = %q, want no-cache", got)
	}
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func doHTTP(client *http.Client, baseURL, method, path string, body []byte, token string) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, raw, nil
}

func TestHostTokenAuthzAndRBAC(t *testing.T) {
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()
	statusPath := "/api/v1/hosts/" + hostID + "/token-status"

	resp := env.request(http.MethodGet, statusPath, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	ownerClient, _ := env.createWorkspaceUser(t, models.DefaultWorkspaceID, "owner-tokens@example.com", models.SystemRoleOwner, "supersecret")
	resp = env.wsRequest(ownerClient, http.MethodGet, statusPath, nil, "", models.DefaultWorkspaceID, nil)
	requireStatus(t, resp, http.StatusOK)

	adminClient, _ := env.createWorkspaceUser(t, models.DefaultWorkspaceID, "admin-tokens@example.com", models.SystemRoleAdmin, "supersecret")
	resp = env.wsRequest(adminClient, http.MethodGet, statusPath, nil, "", models.DefaultWorkspaceID, nil)
	requireStatus(t, resp, http.StatusOK)

	memberClient, _ := env.createWorkspaceUser(t, models.DefaultWorkspaceID, "member-tokens@example.com", models.SystemRoleMember, "supersecret")
	resp = env.wsRequest(memberClient, http.MethodGet, statusPath, nil, "", models.DefaultWorkspaceID, nil)
	requireStatus(t, resp, http.StatusForbidden)

	viewerClient, _ := env.createWorkspaceUser(t, models.DefaultWorkspaceID, "viewer-tokens@example.com", models.SystemRoleViewer, "supersecret")
	resp = env.wsRequest(viewerClient, http.MethodGet, statusPath, nil, "", models.DefaultWorkspaceID, nil)
	requireStatus(t, resp, http.StatusForbidden)

	env.createRole(t, models.DefaultWorkspaceID, "token-rotator", []string{models.PermHostsRotateToken})
	rotatorClient, _ := env.createWorkspaceUser(t, models.DefaultWorkspaceID, "rotator@example.com", "token-rotator", "supersecret")
	resp = env.wsRequest(rotatorClient, http.MethodGet, statusPath, nil, "", models.DefaultWorkspaceID, nil)
	requireStatus(t, resp, http.StatusOK)

	writeKey := v09CreateScopedKey(t, env, "write-key", []string{"write"})
	requireStatus(t, env.request(http.MethodGet, statusPath, nil, writeKey, nil), http.StatusForbidden)
	adminKey := v09CreateScopedKey(t, env, "admin-key", []string{"admin"})
	requireStatus(t, env.request(http.MethodGet, statusPath, nil, adminKey, nil), http.StatusOK)
	rotateKey := v09CreateScopedKey(t, env, "rotate-key", []string{models.PermHostsRotateToken})
	requireStatus(t, env.request(http.MethodGet, statusPath, nil, rotateKey, nil), http.StatusOK)

	redirectURI := "http://127.0.0.1:9999/cb"
	clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
	verifier, challenge := oauthPKCE(t)
	params := oauthAuthorizeValues(clientID, redirectURI, "admin", "rotate-operator", challenge)
	browser := oauthBrowser(t)
	oauthSessionLogin(t, env, browser, "admin@example.com", "supersecret")
	csrf, body := oauthConsentPage(t, env, browser, params, "", "")
	if !strings.Contains(body, `value="hosts:rotate-token"`) || !strings.Contains(body, "Rotate &amp; revoke host agent tokens") {
		t.Fatalf("consent page missing rotate-token permission option: %s", body)
	}
	resp, _ = oauthSubmitConsent(t, env, browser, params, csrf, "approve_operator", nil, false)
	requireStatus(t, resp, http.StatusFound)
	operatorTokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
	if set := oauthScopeSet(operatorTokens["scope"].(string)); set[models.PermHostsRotateToken] {
		t.Fatalf("operator preset leaked hosts:rotate-token: %v", operatorTokens["scope"])
	}
	requireStatus(t, env.request(http.MethodGet, statusPath, nil, operatorTokens["access_token"].(string), nil), http.StatusForbidden)

	verifier2, challenge2 := oauthPKCE(t)
	explicitCode := oauthAuthorizationCode(t, env, oauthBrowser(t), clientID, redirectURI, models.PermHostsRotateToken, "rotate-explicit", verifier2, challenge2)
	explicitTokens := oauthExchangeCode(t, env, explicitCode, redirectURI, clientID, verifier2)
	requireStatus(t, env.request(http.MethodGet, statusPath, nil, explicitTokens["access_token"].(string), nil), http.StatusOK)

	resp, _ = env.rawRequest(http.MethodGet, statusPath, nil, agentToken)
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("agent token on REST endpoint status = %d, want 401 or 403", resp.StatusCode)
	}

	wsB := env.createWorkspace(t, "Other Team", "other-team")
	resp = env.wsRequest(env.client, http.MethodGet, statusPath, nil, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", map[string]any{"expected_generation": 0}, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/hosts/"+hostID+"/revoke-token", map[string]any{"expected_generation": 0, "target": "previous"}, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)
}

func TestHostTokenLifecycleAndValidation(t *testing.T) {
	t.Run("status and invalid requests", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, _ := env.enrollNamedHost("lifecycle-status")
		status := env.tokenStatus(hostID)
		if status.HostID != hostID || status.WorkspaceID != models.DefaultWorkspaceID || status.Generation < 0 {
			t.Fatalf("unexpected initial status: %+v", status)
		}
		if !status.Active || status.OverlapActive || status.PreviousValidUntil != nil {
			t.Fatalf("unexpected initial token status flags: %+v", status)
		}
		gen := status.Generation
		rotatePath := "/api/v1/hosts/" + hostID + "/rotate-token"
		revokePath := "/api/v1/hosts/" + hostID + "/revoke-token"
		invalidRotate := []string{
			`{}`,
			`{"expected_generation":-1}`,
			fmt.Sprintf(`{"expected_generation":%d,"grace_seconds":59}`, gen),
			fmt.Sprintf(`{"expected_generation":%d,"grace_seconds":3601}`, gen),
			fmt.Sprintf(`{"expected_generation":%d,"mode":"bogus"}`, gen),
			fmt.Sprintf(`{"expected_generation":%d,"mode":"immediate","grace_seconds":600}`, gen),
			fmt.Sprintf(`{"expected_generation":%d,"mode":"replace_pending","grace_seconds":600}`, gen),
			fmt.Sprintf(`{"expected_generation":%d,"unknown_field":true}`, gen),
			fmt.Sprintf(`{"expected_generation":%d}{"extra":1}`, gen),
		}
		for _, raw := range invalidRotate {
			resp, body := env.rawRequest(http.MethodPost, rotatePath, []byte(raw), "", nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("rotate body %s status = %d, want 400: %s", raw, resp.StatusCode, body)
			}
			requireNoStoreHeaders(t, resp)
		}
		invalidRevoke := []string{
			`{}`,
			`{"expected_generation":-1,"target":"previous"}`,
			fmt.Sprintf(`{"expected_generation":%d,"target":"bogus"}`, gen),
			fmt.Sprintf(`{"expected_generation":%d,"target":"previous","extra":1}`, gen),
		}
		for _, raw := range invalidRevoke {
			resp, body := env.rawRequest(http.MethodPost, revokePath, []byte(raw), "", nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("revoke body %s status = %d, want 400: %s", raw, resp.StatusCode, body)
			}
			requireNoStoreHeaders(t, resp)
		}
		unchanged := env.tokenStatus(hostID)
		if unchanged.Generation != gen || unchanged.OverlapActive {
			t.Fatalf("invalid requests changed token state: %+v", unchanged)
		}
		resp, body := env.rawRequest(http.MethodPost, rotatePath, []byte(fmt.Sprintf(`{"expected_generation":%d,"mode":"replace_pending"}`, gen)), "", nil)
		if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "no active host token overlap") {
			t.Fatalf("replace_pending without overlap status=%d body=%s", resp.StatusCode, body)
		}
	})

	t.Run("overlap default grace conflict replace_pending and immediate", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, oldToken := env.enrollNamedHost("lifecycle-overlap")
		start := env.clock.Now()
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation})
		requireStatus(t, resp, http.StatusOK)
		requireNoStoreHeaders(t, resp)
		if rotated.AgentToken == "" || rotated.AgentToken == oldToken {
			t.Fatalf("rotate did not issue a fresh token: %+v", rotated)
		}
		if rotated.Generation != initial.Generation+1 {
			t.Fatalf("generation = %d, want %d", rotated.Generation, initial.Generation+1)
		}
		wantDefaultDeadline := start.Add(store.DefaultHostTokenGrace).UTC().Format(time.RFC3339)
		if rotated.PreviousValidUntil == nil || *rotated.PreviousValidUntil != wantDefaultDeadline {
			t.Fatalf("previous_valid_until = %v, want %s", rotated.PreviousValidUntil, wantDefaultDeadline)
		}
		status := env.tokenStatus(hostID)
		if !status.Active || !status.OverlapActive || status.PreviousValidUntil == nil || *status.PreviousValidUntil != wantDefaultDeadline {
			t.Fatalf("unexpected overlap status: %+v", status)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusOK)
		if still := env.tokenStatus(hostID); !still.OverlapActive || still.Generation != rotated.Generation {
			t.Fatalf("old token heartbeat retired overlap: %+v", still)
		}

		resp, body := env.rawRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", []byte(fmt.Sprintf(`{"expected_generation":%d,"mode":"overlap"}`, rotated.Generation)), "", nil)
		if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "host token rotation overlap is already active") {
			t.Fatalf("overlap conflict status=%d body=%s", resp.StatusCode, body)
		}

		env.clock.Advance(60 * time.Second)
		resp, replaced := env.rotateToken(hostID, map[string]any{
			"expected_generation": rotated.Generation,
			"mode":                store.HostTokenRotateModeReplacePending,
		})
		requireStatus(t, resp, http.StatusOK)
		if replaced.Generation != rotated.Generation+1 {
			t.Fatalf("replace_pending generation = %d, want %d", replaced.Generation, rotated.Generation+1)
		}
		if replaced.PreviousValidUntil == nil || *replaced.PreviousValidUntil != wantDefaultDeadline {
			t.Fatalf("replace_pending deadline = %v, want preserved %s", replaced.PreviousValidUntil, wantDefaultDeadline)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusOK)
		status = env.tokenStatus(hostID)
		if !status.OverlapActive || status.Generation != replaced.Generation || status.PreviousValidUntil == nil || *status.PreviousValidUntil != wantDefaultDeadline {
			t.Fatalf("previous token heartbeat after replace_pending should not confirm: %+v", status)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, replaced.AgentToken, nil), http.StatusOK)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusUnauthorized)
		status = env.tokenStatus(hostID)
		if status.OverlapActive {
			t.Fatalf("new token confirm did not clear overlap: %+v", status)
		}

		staleResp, staleBody := env.rawRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", []byte(fmt.Sprintf(`{"expected_generation":%d}`, status.Generation+5)), "", nil)
		if staleResp.StatusCode != http.StatusConflict || !strings.Contains(string(staleBody), "stale host token generation") {
			t.Fatalf("stale generation status=%d body=%s", staleResp.StatusCode, staleBody)
		}
	})

	t.Run("custom grace and immediate rotation", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, oldToken := env.enrollNamedHost("lifecycle-grace")
		start := env.clock.Now()
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{
			"expected_generation": initial.Generation,
			"grace_seconds":       120,
		})
		requireStatus(t, resp, http.StatusOK)
		wantDeadline := start.Add(120 * time.Second).UTC().Format(time.RFC3339)
		if rotated.PreviousValidUntil == nil || *rotated.PreviousValidUntil != wantDeadline {
			t.Fatalf("custom grace deadline = %v, want %s", rotated.PreviousValidUntil, wantDeadline)
		}
		resp, immediate := env.rotateToken(hostID, map[string]any{
			"expected_generation": rotated.Generation,
			"mode":                store.HostTokenRotateModeImmediate,
		})
		requireStatus(t, resp, http.StatusOK)
		if immediate.PreviousValidUntil != nil || immediate.Generation != rotated.Generation+1 {
			t.Fatalf("unexpected immediate response: %+v", immediate)
		}
		status := env.tokenStatus(hostID)
		if !status.Active || status.OverlapActive || status.PreviousValidUntil != nil {
			t.Fatalf("immediate rotation left overlap: %+v", status)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, immediate.AgentToken, nil), http.StatusOK)
	})

	t.Run("revoke previous all and inactive host", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, oldToken := env.enrollNamedHost("lifecycle-revoke")
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation})
		requireStatus(t, resp, http.StatusOK)
		resp, revokeResp := env.revokeToken(hostID, map[string]any{
			"expected_generation": rotated.Generation,
			"target":              store.HostTokenRevokeTargetPrevious,
		})
		requireStatus(t, resp, http.StatusOK)
		requireNoStoreHeaders(t, resp)
		if revokeResp["ok"] != true || int64(revokeResp["generation"].(float64)) != rotated.Generation {
			t.Fatalf("unexpected revoke previous response: %+v", revokeResp)
		}
		status := env.tokenStatus(hostID)
		if !status.Active || status.OverlapActive || status.PreviousValidUntil != nil {
			t.Fatalf("revoke previous left overlap: %+v", status)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusOK)

		resp, rotated2 := env.rotateToken(hostID, map[string]any{"expected_generation": rotated.Generation})
		requireStatus(t, resp, http.StatusOK)
		resp, revokeResp = env.revokeToken(hostID, map[string]any{
			"expected_generation": rotated2.Generation,
			"target":              store.HostTokenRevokeTargetAll,
		})
		requireStatus(t, resp, http.StatusOK)
		if revokeResp["ok"] != true || int64(revokeResp["generation"].(float64)) != rotated2.Generation+1 {
			t.Fatalf("unexpected revoke all response: %+v", revokeResp)
		}
		status = env.tokenStatus(hostID)
		if status.Active || status.OverlapActive || status.Generation != rotated2.Generation+1 {
			t.Fatalf("revoke all left active token state: %+v", status)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated2.AgentToken, nil), http.StatusUnauthorized)
		inactiveResp, inactiveBody := env.rawRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", []byte(fmt.Sprintf(`{"expected_generation":%d}`, status.Generation)), "", nil)
		if inactiveResp.StatusCode != http.StatusConflict || !strings.Contains(string(inactiveBody), "host agent token is inactive; reprovision host") {
			t.Fatalf("inactive rotate status=%d body=%s", inactiveResp.StatusCode, inactiveBody)
		}
		rotateEvents := env.eventsWithCategory("host.token.rotate")
		if len(rotateEvents) == 0 {
			t.Fatal("missing host.token.rotate audit events")
		}
		prevEvents := env.eventsWithCategory("host.token.revoke_previous")
		if len(prevEvents) != 1 {
			t.Fatalf("revoke_previous audit count = %d, want 1", len(prevEvents))
		}
		if prevEvents[0].Fields["target"] != store.HostTokenRevokeTargetPrevious || prevEvents[0].Fields["changed"] != "true" || prevEvents[0].Fields["outcome"] != "success" {
			t.Fatalf("unexpected revoke_previous audit fields: %+v", prevEvents[0].Fields)
		}
		allEvents := env.eventsWithCategory("host.token.revoke_all")
		if len(allEvents) != 1 {
			t.Fatalf("revoke_all audit count = %d, want 1", len(allEvents))
		}
		if allEvents[0].Fields["target"] != store.HostTokenRevokeTargetAll || allEvents[0].Fields["changed"] != "true" || allEvents[0].Fields["host_id"] != hostID || allEvents[0].Fields["workspace_id"] != models.DefaultWorkspaceID {
			t.Fatalf("unexpected revoke_all audit fields: %+v", allEvents[0].Fields)
		}
	})
}

func TestHostTokenAutoConfirmAndFailureRollback(t *testing.T) {
	t.Run("first committed heartbeat confirms once", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, oldToken := env.enrollNamedHost("confirm-heartbeat")
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
		requireStatus(t, resp, http.StatusOK)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusOK)
		status := env.tokenStatus(hostID)
		if !status.OverlapActive || len(env.eventsWithCategory("host.token.confirm")) != 0 {
			t.Fatalf("old token heartbeat unexpectedly confirmed rotation: status=%+v confirms=%d", status, len(env.eventsWithCategory("host.token.confirm")))
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusOK)
		status = env.tokenStatus(hostID)
		if status.OverlapActive || status.Generation != rotated.Generation {
			t.Fatalf("heartbeat confirm did not retire previous: %+v", status)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusUnauthorized)
		confirms := env.eventsWithCategory("host.token.confirm")
		if len(confirms) != 1 {
			t.Fatalf("confirm audit count = %d, want 1", len(confirms))
		}
		ev := confirms[0]
		if ev.Fields["trigger"] != "heartbeat" || ev.Fields["generation"] != strconv.FormatInt(rotated.Generation, 10) || ev.Actor != hostID || ev.Fields["actor_type"] != "agent" || ev.Fields["actor_id"] != hostID || ev.Fields["transport"] != "agent" || ev.Fields["resource_type"] != "host" || ev.Fields["resource_id"] != hostID || ev.Fields["host_id"] != hostID || ev.Fields["workspace_id"] != models.DefaultWorkspaceID || ev.Fields["outcome"] != "success" {
			t.Fatalf("unexpected confirm audit event: %+v fields=%+v", ev, ev.Fields)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusOK)
		if got := len(env.eventsWithCategory("host.token.confirm")); got != 1 {
			t.Fatalf("repeat heartbeat added duplicate confirm audit events: %d", got)
		}
		rotateEvents := env.eventsWithCategory("host.token.rotate")
		if len(rotateEvents) != 1 {
			t.Fatalf("rotate audit count = %d, want 1", len(rotateEvents))
		}
		if rotateEvents[0].Fields["mode"] != store.HostTokenRotateModeOverlap || rotateEvents[0].Fields["grace_seconds"] != "600" || rotateEvents[0].Fields["generation"] != strconv.FormatInt(rotated.Generation, 10) {
			t.Fatalf("unexpected rotate audit fields: %+v", rotateEvents[0].Fields)
		}
		if rotateEvents[0].Fields["previous_valid_until"] == "" {
			t.Fatalf("rotate audit missing previous_valid_until: %+v", rotateEvents[0].Fields)
		}
	})

	t.Run("first committed sync and async snapshots confirm once", func(t *testing.T) {
		for _, async := range []bool{false, true} {
			name := "sync"
			path := "/api/v1/ingest/snapshot"
			wantStatus := http.StatusOK
			if async {
				name = "async"
				path += "?async=1"
				wantStatus = http.StatusAccepted
			}
			t.Run(name, func(t *testing.T) {
				env := newHostTokenEnv(t)
				hostID, oldToken := env.enrollNamedHost("confirm-snapshot-" + name)
				initial := env.tokenStatus(hostID)
				resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
				requireStatus(t, resp, http.StatusOK)
				requireStatus(t, env.request(http.MethodPost, path, map[string]any{"facts": testSnapshotFacts()}, oldToken, nil), wantStatus)
				status := env.tokenStatus(hostID)
				if !status.OverlapActive || len(env.eventsWithCategory("host.token.confirm")) != 0 {
					t.Fatalf("old token snapshot unexpectedly confirmed rotation: %+v", status)
				}
				requireStatus(t, env.request(http.MethodPost, path, map[string]any{"facts": testSnapshotFacts()}, rotated.AgentToken, nil), wantStatus)
				status = env.tokenStatus(hostID)
				if status.OverlapActive {
					t.Fatalf("snapshot confirm did not retire previous: %+v", status)
				}
				confirms := env.eventsWithCategory("host.token.confirm")
				if len(confirms) != 1 || confirms[0].Fields["trigger"] != "snapshot" || confirms[0].Fields["generation"] != strconv.FormatInt(rotated.Generation, 10) {
					t.Fatalf("unexpected confirm audit events: %+v", confirms)
				}
				requireStatus(t, env.request(http.MethodPost, path, map[string]any{"facts": testSnapshotFacts()}, oldToken, nil), http.StatusUnauthorized)
				requireStatus(t, env.request(http.MethodPost, path, map[string]any{"facts": testSnapshotFacts()}, rotated.AgentToken, nil), wantStatus)
				if got := len(env.eventsWithCategory("host.token.confirm")); got != 1 {
					t.Fatalf("repeat snapshot added confirm audit events: %d", got)
				}
			})
		}
	})

	t.Run("malformed new token request does not retire previous", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, oldToken := env.enrollNamedHost("rollback-malformed")
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
		requireStatus(t, resp, http.StatusOK)
		resp, body := env.rawRequest(http.MethodPost, "/api/v1/ingest/heartbeat", []byte(`{"agent_version":`), rotated.AgentToken, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("malformed heartbeat status=%d body=%s", resp.StatusCode, body)
		}
		resp, body = env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", []byte(`{"facts":`), rotated.AgentToken, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("malformed snapshot status=%d body=%s", resp.StatusCode, body)
		}
		resp, body = env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", []byte(`{"tags":{"bad key":"value"}}`), rotated.AgentToken, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid snapshot tags status=%d body=%s", resp.StatusCode, body)
		}
		status := env.tokenStatus(hostID)
		if !status.OverlapActive || len(env.eventsWithCategory("host.token.confirm")) != 0 {
			t.Fatalf("malformed request retired previous token: %+v", status)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusOK)
	})

	t.Run("rate limited new token request does not retire previous", func(t *testing.T) {
		env := newHostTokenEnv(t, func(opts *api.Options) {
			opts.DisableRateLimit = false
			opts.RateLimit = &api.RateLimitConfig{
				Enabled: true,
				Auth:    api.RateLimitTier{PerMinute: 600, Burst: 50},
				Pairing: api.RateLimitTier{PerMinute: 600, Burst: 50},
				Public:  api.RateLimitTier{PerMinute: 600, Burst: 50},
				API:     api.RateLimitTier{PerMinute: 600, Burst: 50},
				Agent:   api.RateLimitTier{PerMinute: 600, Burst: 2},
			}
		})
		hostID, oldToken := env.enrollNamedHost("rollback-ratelimit")
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
		requireStatus(t, resp, http.StatusOK)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusOK)
		resp, body := env.rawRequest(http.MethodPost, "/api/v1/ingest/heartbeat", []byte(`{"agent_version":`), rotated.AgentToken, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("malformed heartbeat status=%d body=%s", resp.StatusCode, body)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusTooManyRequests)
		status := env.tokenStatus(hostID)
		if !status.OverlapActive || len(env.eventsWithCategory("host.token.confirm")) != 0 {
			t.Fatalf("rate limited request retired previous token: %+v", status)
		}
		time.Sleep(150 * time.Millisecond)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusOK)
		if still := env.tokenStatus(hostID); !still.OverlapActive {
			t.Fatalf("old token after rate limit confirm unexpectedly retired overlap: %+v", still)
		}
	})

	t.Run("queue full async snapshot does not retire previous", func(t *testing.T) {
		env := newHostTokenEnv(t, func(opts *api.Options) {
			opts.AsyncMaxPending = 1
		})
		_, fillerToken := env.enrollNamedHost("queue-filler")
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": testSnapshotFacts()}, fillerToken, nil)
		requireStatus(t, resp, http.StatusAccepted)

		hostID, oldToken := env.enrollNamedHost("rollback-queuefull")
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
		requireStatus(t, resp, http.StatusOK)
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": testSnapshotFacts()}, rotated.AgentToken, nil)
		requireStatus(t, resp, http.StatusServiceUnavailable)
		status := env.tokenStatus(hostID)
		if !status.OverlapActive || len(env.eventsWithCategory("host.token.confirm")) != 0 {
			t.Fatalf("queue-full snapshot retired previous token: %+v", status)
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusOK)
	})
}

func TestHostTokenRevalidationUnderLock(t *testing.T) {
	newRateLimitedEnv := func(t *testing.T, wrap func(*sqlite.SQLiteStore) store.Store) *hostTokenEnv {
		t.Helper()
		return newHostTokenEnvWithWrapper(t, wrap, func(opts *api.Options) {
			opts.DisableRateLimit = false
			opts.RateLimit = &api.RateLimitConfig{
				Enabled: true,
				Auth:    api.RateLimitTier{PerMinute: 600, Burst: 50},
				Pairing: api.RateLimitTier{PerMinute: 600, Burst: 50},
				Public:  api.RateLimitTier{PerMinute: 600, Burst: 50},
				API:     api.RateLimitTier{PerMinute: 600, Burst: 50},
				Agent:   api.RateLimitTier{PerMinute: 600, Burst: 50},
			}
		})
	}

	t.Run("expired previous token rejected with cached principal", func(t *testing.T) {
		env := newRateLimitedEnv(t, nil)
		hostID, oldToken := env.enrollNamedHost("revalidate-expired")
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 60})
		requireStatus(t, resp, http.StatusOK)
		env.clock.Advance(60 * time.Second)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": []any{}}, oldToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []any{}}, oldToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": testSnapshotFacts()}, oldToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusOK)
	})

	t.Run("revoked token rejected for logs and runtime", func(t *testing.T) {
		env := newRateLimitedEnv(t, nil)
		hostID, oldToken := env.enrollNamedHost("revalidate-revoked")
		initial := env.tokenStatus(hostID)
		resp, _ := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "mode": store.HostTokenRotateModeImmediate})
		requireStatus(t, resp, http.StatusOK)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": []any{}}, oldToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []any{}}, oldToken, nil), http.StatusUnauthorized)
	})

	t.Run("cached principal revoked in store rejected for logs and runtime", func(t *testing.T) {
		var stale *staleAgentCredentialStore
		env := newRateLimitedEnv(t, func(st *sqlite.SQLiteStore) store.Store {
			stale = &staleAgentCredentialStore{Store: st}
			return stale
		})
		hostID, oldToken := env.enrollNamedHost("revalidate-cached")
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "mode": store.HostTokenRotateModeImmediate})
		requireStatus(t, resp, http.StatusOK)
		stale.setStale(oldToken, store.AgentCredentialMatch{
			HostID:      hostID,
			WorkspaceID: models.DefaultWorkspaceID,
			Hostname:    "revalidate-cached",
			Generation:  rotated.Generation,
		})
		requireStatus(t, env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": []any{}}, oldToken, nil), http.StatusUnauthorized)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []any{}}, oldToken, nil), http.StatusUnauthorized)
	})
}

func TestHostTokenPreviousValidUntilSubsecondPrecision(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Second).Add(time.Hour + 750*time.Millisecond)
	clock := &hostTokenClock{now: base}
	env := newHostTokenEnvAtClock(t, clock, nil)
	hostID, oldToken := env.enrollNamedHost("subsecond-deadline")
	initial := env.tokenStatus(hostID)
	resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation})
	requireStatus(t, resp, http.StatusOK)
	requireNoStoreHeaders(t, resp)

	deadline := base.Add(store.DefaultHostTokenGrace)
	want := deadline.Format(time.RFC3339Nano)
	if !strings.Contains(want, ".75Z") {
		t.Fatalf("test clock lost fractional seconds: %s", want)
	}
	if rotated.PreviousValidUntil == nil || *rotated.PreviousValidUntil != want {
		t.Fatalf("rotate previous_valid_until = %v, want %s", rotated.PreviousValidUntil, want)
	}
	status := env.tokenStatus(hostID)
	if status.PreviousValidUntil == nil || *status.PreviousValidUntil != want {
		t.Fatalf("status previous_valid_until = %v, want %s", status.PreviousValidUntil, want)
	}
	rotateEvents := env.eventsWithCategory("host.token.rotate")
	if len(rotateEvents) != 1 {
		t.Fatalf("rotate audit count = %d, want 1", len(rotateEvents))
	}
	if got := rotateEvents[0].Fields["previous_valid_until"]; got != want {
		t.Fatalf("audit previous_valid_until = %q, want %q", got, want)
	}

	clock.Set(deadline.Add(-time.Millisecond))
	requireStatus(t, env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []any{}}, oldToken, nil), http.StatusOK)
	clock.Set(deadline)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []any{}}, oldToken, nil), http.StatusUnauthorized)
}

func TestHostTokenRuntimeRevalidatesAfterHostLockWait(t *testing.T) {
	var gate *gatedHostTokenStore
	env := newHostTokenEnvWithWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		gate = &gatedHostTokenStore{
			Store:     st,
			entered:   make(chan struct{}),
			release:   make(chan struct{}),
			matched:   make(chan struct{}, 4),
			validated: make(chan time.Time, 4),
		}
		return gate
	})
	hostID, oldToken := env.enrollNamedHost("runtime-lock-wait")
	initial := env.tokenStatus(hostID)
	start := env.clock.Now()
	resp, _ := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 60})
	requireStatus(t, resp, http.StatusOK)
	deadline := start.Add(60 * time.Second)

	defer gate.unblock()
	snapshotDone := make(chan error, 1)
	go func() {
		body, _ := json.Marshal(map[string]any{"facts": testSnapshotFacts()})
		status, raw, err := doHTTP(&http.Client{}, env.server.URL, http.MethodPost, "/api/v1/ingest/snapshot?async=1", body, oldToken)
		if err == nil && status != http.StatusUnauthorized {
			err = fmt.Errorf("snapshot status=%d body=%s", status, raw)
		}
		snapshotDone <- err
	}()
	select {
	case <-gate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot did not reach store")
	}
	for {
		select {
		case <-gate.matched:
			continue
		default:
		}
		break
	}
	for {
		select {
		case <-gate.validated:
			continue
		default:
		}
		break
	}

	runtimeDone := make(chan struct {
		status int
		raw    []byte
		err    error
	}, 1)
	go func() {
		body, _ := json.Marshal(map[string]any{"events": []models.RuntimeEvent{runtimeReverseShellEvent()}})
		status, raw, err := doHTTP(&http.Client{}, env.server.URL, http.MethodPost, "/api/v1/agent/runtime", body, oldToken)
		runtimeDone <- struct {
			status int
			raw    []byte
			err    error
		}{status: status, raw: raw, err: err}
	}()
	select {
	case <-gate.matched:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime request did not authenticate")
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case got := <-gate.validated:
		t.Fatalf("runtime validated before host lock release with %s", got)
	default:
	}
	env.clock.Advance(deadline.Sub(env.clock.Now()) + time.Second)
	gate.unblock()
	if err := <-snapshotDone; err != nil {
		t.Fatalf("snapshot failed: %v", err)
	}
	result := <-runtimeDone
	if result.err != nil {
		t.Fatalf("runtime request failed: %v", result.err)
	}
	if result.status != http.StatusUnauthorized {
		t.Fatalf("runtime status=%d want 401 body=%s", result.status, result.raw)
	}
	select {
	case got := <-gate.validated:
		if got.Before(deadline) {
			t.Fatalf("runtime revalidated with stale clock %s before deadline %s", got, deadline)
		}
	default:
		t.Fatal("runtime did not revalidate host token")
	}
	env.logs.mu.Lock()
	runtimeLogCount := 0
	for _, ev := range env.logs.events {
		if ev.Source == "ebpf" {
			runtimeLogCount++
		}
	}
	env.logs.mu.Unlock()
	if runtimeLogCount != 0 {
		t.Fatalf("rejected runtime request persisted %d log events", runtimeLogCount)
	}
	findings, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("rejected runtime request persisted findings: %+v", findings)
	}
}

func TestHostTokenRateLimitedResponseNoStoreHeaders(t *testing.T) {
	env := newHostTokenEnv(t, func(opts *api.Options) {
		opts.DisableRateLimit = false
		opts.RateLimit = &api.RateLimitConfig{
			Enabled: true,
			Auth:    api.RateLimitTier{PerMinute: 600, Burst: 50},
			Pairing: api.RateLimitTier{PerMinute: 600, Burst: 50},
			Public:  api.RateLimitTier{PerMinute: 600, Burst: 50},
			Agent:   api.RateLimitTier{PerMinute: 600, Burst: 50},
			API:     api.RateLimitTier{PerMinute: 1, Burst: 1},
		}
	})
	hostID, _ := env.enrollNamedHost("rate-limit-nostore")
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", []byte(`{"expected_generation":0}`), "", nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rotate-token status=%d want 429 body=%s", resp.StatusCode, raw)
	}
	requireNoStoreHeaders(t, resp)
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("rate-limited rotate-token missing Retry-After")
	}
}

func TestHostTokenStatusBusyReturnsServiceUnavailable(t *testing.T) {
	env := newHostTokenEnvWithWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		return &busyTokenStatusStore{Store: st}
	})
	hostID, _ := env.enrollNamedHost("busy-token-status")
	resp, raw := env.rawRequest(http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, "", nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("token-status status=%d want 503 body=%s", resp.StatusCode, raw)
	}
	if got := resp.Header.Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
	requireNoStoreHeaders(t, resp)
	if !strings.Contains(string(raw), "database is busy") {
		t.Fatalf("token-status body=%s", raw)
	}
}

type staleAgentCredentialStore struct {
	store.Store
	mu        sync.Mutex
	staleHash string
	match     store.AgentCredentialMatch
}

func (s *staleAgentCredentialStore) setStale(rawToken string, match store.AgentCredentialMatch) {
	s.mu.Lock()
	s.staleHash = sha256Hex(rawToken)
	s.match = match
	s.mu.Unlock()
}

func (s *staleAgentCredentialStore) MatchHostByAgentTokenHash(ctx context.Context, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	s.mu.Lock()
	staleHash := s.staleHash
	match := s.match
	s.mu.Unlock()
	if staleHash != "" && tokenHash == staleHash {
		cp := match
		return &cp, nil
	}
	return s.Store.MatchHostByAgentTokenHash(ctx, tokenHash, now)
}

type gatedHostTokenStore struct {
	store.Store
	entered     chan struct{}
	release     chan struct{}
	once        sync.Once
	releaseOnce sync.Once
	matched     chan struct{}
	validated   chan time.Time
}

func (s *gatedHostTokenStore) unblock() {
	if s == nil || s.release == nil {
		return
	}
	s.releaseOnce.Do(func() { close(s.release) })
}

func (s *gatedHostTokenStore) AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int, confirm store.AgentTokenConfirmation) (*models.Host, *models.AnalysisJob, *store.AgentTokenConfirmResult, error) {
	s.once.Do(func() { close(s.entered) })
	if s.release != nil {
		<-s.release
	}
	return s.Store.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, workspaceID, host, snap, drift, fimFindings, evidenceMeta, enqueueJob, baseURL, maxPending, confirm)
}

func (s *gatedHostTokenStore) MatchHostByAgentTokenHash(ctx context.Context, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	if s.matched != nil {
		select {
		case s.matched <- struct{}{}:
		default:
		}
	}
	return s.Store.MatchHostByAgentTokenHash(ctx, tokenHash, now)
}

func (s *gatedHostTokenStore) ValidateHostAgentToken(ctx context.Context, workspaceID, hostID, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	if s.validated != nil {
		select {
		case s.validated <- now:
		default:
		}
	}
	return s.Store.ValidateHostAgentToken(ctx, workspaceID, hostID, tokenHash, now)
}

type busyTokenStatusStore struct {
	store.Store
	busyAuth bool
}

func (s *busyTokenStatusStore) GetHostTokenStatus(ctx context.Context, workspaceID, hostID string, now time.Time) (*store.HostTokenStatus, error) {
	return nil, store.ErrBusy
}

func (s *busyTokenStatusStore) MatchHostByAgentTokenHash(ctx context.Context, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	if s.busyAuth {
		return nil, store.ErrBusy
	}
	return s.Store.MatchHostByAgentTokenHash(ctx, tokenHash, now)
}

func TestAgentAuthBusyReturnsServiceUnavailable(t *testing.T) {
	var wrapped *busyTokenStatusStore
	env := newHostTokenEnvWithWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		wrapped = &busyTokenStatusStore{Store: st}
		return wrapped
	})
	_, agentToken := env.enrollNamedHost("busy-agent-auth")
	wrapped.busyAuth = true
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/heartbeat", []byte(`{"agent_version":"0.2.0"}`), agentToken, nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("heartbeat busy auth status=%d want 503 body=%s", resp.StatusCode, raw)
	}
	if got := resp.Header.Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
}

func TestHostTokenWorkspaceMoveAndDeleteSerialization(t *testing.T) {
	t.Run("move blocked during overlap then succeeds after confirm", func(t *testing.T) {
		env := newHostTokenEnv(t)
		wsB := env.createWorkspace(t, "Move Target", "move-target")
		hostID, _ := env.enrollNamedHost("move-overlap")
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
		requireStatus(t, resp, http.StatusOK)
		resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/hosts/"+hostID+"/move", map[string]any{
			"target_workspace_id": wsB,
		}, "", models.DefaultWorkspaceID, nil)
		requireStatus(t, resp, http.StatusConflict)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, rotated.AgentToken, nil), http.StatusOK)
		if status := env.tokenStatus(hostID); status.OverlapActive {
			t.Fatalf("overlap not cleared after confirm: %+v", status)
		}
		resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/hosts/"+hostID+"/move", map[string]any{
			"target_workspace_id": wsB,
		}, "", models.DefaultWorkspaceID, nil)
		requireStatus(t, resp, http.StatusOK)
		resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, "", wsB, nil)
		requireStatus(t, resp, http.StatusOK)
		resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, "", models.DefaultWorkspaceID, nil)
		requireStatus(t, resp, http.StatusNotFound)
	})

	t.Run("delete waits for in-flight snapshot", func(t *testing.T) {
		var gate *gatedHostTokenStore
		env := newHostTokenEnvWithWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
			gate = &gatedHostTokenStore{
				Store:   st,
				entered: make(chan struct{}),
				release: make(chan struct{}),
			}
			return gate
		})
		hostID, agentToken := env.enrollNamedHost("delete-serialize")
		defer gate.unblock()
		adminKey := v09CreateScopedKey(t, env.testEnv, "delete-admin", []string{"admin"})

		defer gate.unblock()
		snapshotDone := make(chan error, 1)
		go func() {
			body, _ := json.Marshal(map[string]any{"facts": testSnapshotFacts()})
			status, raw, err := doHTTP(&http.Client{}, env.server.URL, http.MethodPost, "/api/v1/ingest/snapshot?async=1", body, agentToken)
			if err == nil && status != http.StatusAccepted {
				err = fmt.Errorf("snapshot status=%d body=%s", status, raw)
			}
			snapshotDone <- err
		}()
		select {
		case <-gate.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("snapshot did not reach store")
		}

		deleteDone := make(chan struct {
			status int
			err    error
		}, 1)
		go func() {
			status, _, err := doHTTP(&http.Client{}, env.server.URL, http.MethodDelete, "/api/v1/hosts/"+hostID, nil, adminKey)
			deleteDone <- struct {
				status int
				err    error
			}{status: status, err: err}
		}()
		select {
		case result := <-deleteDone:
			t.Fatalf("delete completed while snapshot lock was held: status=%d err=%v", result.status, result.err)
		case <-time.After(100 * time.Millisecond):
		}
		gate.unblock()
		if err := <-snapshotDone; err != nil {
			t.Fatalf("snapshot failed: %v", err)
		}
		result := <-deleteDone
		if result.err != nil || result.status != http.StatusOK {
			t.Fatalf("delete failed after snapshot: status=%d err=%v", result.status, result.err)
		}
		requireStatus(t, env.request(http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, adminKey, nil), http.StatusNotFound)
		requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, agentToken, nil), http.StatusUnauthorized)
	})
}

func TestHostTokenSecretContainmentAndAuditChain(t *testing.T) {
	env := newHostTokenEnv(t)
	hostID, firstToken := env.enrollNamedHost("secret-containment")
	initial := env.tokenStatus(hostID)
	resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
	requireStatus(t, resp, http.StatusOK)
	requireNoStoreHeaders(t, resp)
	secondToken := rotated.AgentToken

	requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, secondToken, nil), http.StatusOK)
	resp, rotated2 := env.rotateToken(hostID, map[string]any{"expected_generation": rotated.Generation, "grace_seconds": 600})
	requireStatus(t, resp, http.StatusOK)
	thirdToken := rotated2.AgentToken
	revokePrevResp, _ := env.revokeToken(hostID, map[string]any{
		"expected_generation": rotated2.Generation,
		"target":              store.HostTokenRevokeTargetPrevious,
	})
	requireStatus(t, revokePrevResp, http.StatusOK)
	requireNoStoreHeaders(t, revokePrevResp)
	resp, rotated3 := env.rotateToken(hostID, map[string]any{"expected_generation": rotated2.Generation})
	requireStatus(t, resp, http.StatusOK)
	fourthToken := rotated3.AgentToken
	revokeAllResp, _ := env.revokeToken(hostID, map[string]any{
		"expected_generation": rotated3.Generation,
		"target":              store.HostTokenRevokeTargetAll,
	})
	requireStatus(t, revokeAllResp, http.StatusOK)
	requireNoStoreHeaders(t, revokeAllResp)

	tokens := []string{firstToken, secondToken, thirdToken, fourthToken}
	rawTokensAndHashes := make([]string, 0, len(tokens)*2)
	for _, token := range tokens {
		rawTokensAndHashes = append(rawTokensAndHashes, token, sha256Hex(token))
	}
	assertClean := func(label string, raw []byte) {
		t.Helper()
		text := string(raw)
		for _, secret := range rawTokensAndHashes {
			if strings.Contains(text, secret) {
				t.Fatalf("%s leaked token material: %s", label, text)
			}
		}
	}

	statusResp, statusBody := env.rawRequest(http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, "", nil)
	requireStatus(t, statusResp, http.StatusOK)
	requireNoStoreHeaders(t, statusResp)
	assertClean("token-status", statusBody)
	if strings.Contains(string(statusBody), "agent_token") || strings.Contains(string(statusBody), "token_hash") {
		t.Fatalf("token-status leaked token fields: %s", statusBody)
	}

	listResp, listBody := env.rawRequest(http.MethodGet, "/api/v1/hosts", nil, "", nil)
	requireStatus(t, listResp, http.StatusOK)
	assertClean("hosts list", listBody)
	if strings.Contains(string(listBody), "agent_token") || strings.Contains(string(listBody), "token_hash") {
		t.Fatalf("hosts list leaked token fields: %s", listBody)
	}
	detailResp, detailBody := env.rawRequest(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", nil)
	requireStatus(t, detailResp, http.StatusOK)
	assertClean("host detail", detailBody)
	if strings.Contains(string(detailBody), "agent_token") || strings.Contains(string(detailBody), "token_hash") {
		t.Fatalf("host detail leaked token fields: %s", detailBody)
	}

	notFoundResp, notFoundBody := env.rawRequest(http.MethodGet, "/api/v1/hosts/hst_missing/token-status", nil, "", nil)
	requireStatus(t, notFoundResp, http.StatusNotFound)
	requireNoStoreHeaders(t, notFoundResp)
	assertClean("not-found error", notFoundBody)
	badRotateResp, badRotateBody := env.rawRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", []byte(`{"expected_generation":`), "", nil)
	requireStatus(t, badRotateResp, http.StatusBadRequest)
	requireNoStoreHeaders(t, badRotateResp)
	assertClean("bad rotate error", badRotateBody)
	badRevokeResp, badRevokeBody := env.rawRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/revoke-token", []byte(`{"expected_generation":`), "", nil)
	requireStatus(t, badRevokeResp, http.StatusBadRequest)
	requireNoStoreHeaders(t, badRevokeResp)
	assertClean("bad revoke error", badRevokeBody)

	memberClient, _ := env.createWorkspaceUser(t, models.DefaultWorkspaceID, "secret-viewer@example.com", models.SystemRoleMember, "supersecret")
	forbiddenResp := env.wsRequest(memberClient, http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, "", models.DefaultWorkspaceID, nil)
	requireStatus(t, forbiddenResp, http.StatusForbidden)
	requireNoStoreHeaders(t, forbiddenResp)

	auditEvents := env.auditEvents("host.token.")
	categories := map[string]int{}
	for _, ev := range auditEvents {
		categories[ev.Category]++
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal audit event: %v", err)
		}
		assertClean("audit event "+ev.Category, raw)
		if strings.HasPrefix(ev.Fields["token"], "vfa_") || strings.HasPrefix(ev.Fields["agent_token"], "vfa_") {
			t.Fatalf("audit event contains token field: %+v", ev.Fields)
		}
	}
	for _, want := range []string{"host.token.rotate", "host.token.confirm", "host.token.revoke_previous", "host.token.revoke_all"} {
		if categories[want] == 0 {
			t.Fatalf("audit events missing category %q: %+v", want, categories)
		}
	}

	auditResp, auditBody := env.rawRequest(http.MethodGet, "/api/v1/audit", nil, "", nil)
	requireStatus(t, auditResp, http.StatusOK)
	assertClean("audit query", auditBody)

	entries, err := env.store.ListGovernanceChainPage(context.Background(), models.DefaultWorkspaceID, 0, 1<<62, 1000)
	if err != nil {
		t.Fatalf("list governance chain: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("governance chain is empty")
	}
	for _, entry := range entries {
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatalf("marshal governance entry: %v", err)
		}
		assertClean("governance chain entry", raw)
	}

	var verify models.AuditVerifyResult
	verifyResp := env.request(http.MethodGet, "/api/v1/audit/verify", nil, "", &verify)
	requireStatus(t, verifyResp, http.StatusOK)
	if !verify.Valid || verify.Status != models.AuditVerifyStatusValid || len(verify.Issues) != 0 {
		t.Fatalf("governance audit verification failed: %+v", verify)
	}
	if verify.VerifiedCount == 0 {
		t.Fatalf("governance audit verification count = 0: %+v", verify)
	}
}

func TestHostTokenConcurrencyRace(t *testing.T) {
	env := newHostTokenEnv(t)
	hostID, oldToken := env.enrollNamedHost("race-host")
	adminKey := v09CreateScopedKey(t, env.testEnv, "race-admin", []string{"admin"})
	initial := env.tokenStatus(hostID)
	resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
	requireStatus(t, resp, http.StatusOK)
	newToken := rotated.AgentToken
	var tokenMu sync.Mutex
	getNewToken := func() string {
		tokenMu.Lock()
		defer tokenMu.Unlock()
		return newToken
	}
	setNewToken := func(token string) {
		tokenMu.Lock()
		newToken = token
		tokenMu.Unlock()
	}

	errs := make(chan error, 32)
	report := func(err error) {
		if err != nil {
			select {
			case errs <- err:
			default:
			}
		}
	}
	checkStatus := func(operation string, status int, allowed ...int) {
		for _, want := range allowed {
			if status == want {
				return
			}
		}
		report(fmt.Errorf("%s returned unexpected status %d", operation, status))
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(6)
	go func() {
		defer wg.Done()
		<-start
		client := &http.Client{}
		for i := 0; i < 8; i++ {
			status, _, err := doHTTP(client, env.server.URL, http.MethodPost, "/api/v1/ingest/heartbeat", []byte(`{"agent_version":"0.2.0"}`), oldToken)
			if err != nil {
				report(err)
				return
			}
			checkStatus("heartbeat", status, http.StatusOK, http.StatusUnauthorized, http.StatusNotFound, http.StatusTooManyRequests)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		client := &http.Client{}
		body, _ := json.Marshal(map[string]any{"facts": testSnapshotFacts()})
		for i := 0; i < 4; i++ {
			status, raw, err := doHTTP(client, env.server.URL, http.MethodPost, "/api/v1/ingest/snapshot", body, getNewToken())
			if err != nil {
				report(err)
				return
			}
			if status == http.StatusInternalServerError {
				report(fmt.Errorf("snapshot returned 500: %s", raw))
				return
			}
			checkStatus("snapshot", status, http.StatusOK, http.StatusUnauthorized, http.StatusNotFound, http.StatusServiceUnavailable)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		client := &http.Client{}
		for i := 0; i < 8; i++ {
			status, _, err := doHTTP(client, env.server.URL, http.MethodPost, "/api/v1/agent/logs", []byte(`{"events":[]}`), getNewToken())
			if err != nil {
				report(err)
				return
			}
			checkStatus("logs", status, http.StatusOK, http.StatusUnauthorized, http.StatusNotFound, http.StatusServiceUnavailable)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		client := &http.Client{}
		for i := 0; i < 4; i++ {
			status, _, err := doHTTP(client, env.server.URL, http.MethodPost, "/api/v1/agent/runtime", []byte(`{"events":[]}`), getNewToken())
			if err != nil {
				report(err)
				return
			}
			checkStatus("runtime", status, http.StatusOK, http.StatusUnauthorized, http.StatusNotFound, http.StatusServiceUnavailable)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		client := &http.Client{}
		for i := 0; i < 4; i++ {
			statusCode, raw, err := doHTTP(client, env.server.URL, http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, adminKey)
			if err != nil {
				report(err)
				return
			}
			if statusCode == http.StatusNotFound {
				continue
			}
			if statusCode != http.StatusOK {
				report(fmt.Errorf("status returned unexpected status %d: %s", statusCode, raw))
				return
			}
			var current hostTokenStatusResponse
			if err := json.Unmarshal(raw, &current); err != nil {
				report(err)
				return
			}
			rotateBody, _ := json.Marshal(map[string]any{
				"expected_generation": current.Generation,
				"grace_seconds":       600,
			})
			statusCode, raw, err = doHTTP(client, env.server.URL, http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", rotateBody, adminKey)
			if err != nil {
				report(err)
				return
			}
			checkStatus("rotate", statusCode, http.StatusOK, http.StatusConflict, http.StatusNotFound, http.StatusServiceUnavailable)
			if statusCode == http.StatusOK {
				var next rotateHostTokenResponse
				if err := json.Unmarshal(raw, &next); err == nil && next.AgentToken != "" {
					setNewToken(next.AgentToken)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		time.Sleep(10 * time.Millisecond)
		client := &http.Client{}
		statusCode, _, err := doHTTP(client, env.server.URL, http.MethodDelete, "/api/v1/hosts/"+hostID, nil, adminKey)
		if err != nil {
			report(err)
			return
		}
		checkStatus("delete", statusCode, http.StatusOK, http.StatusNotFound, http.StatusServiceUnavailable)
	}()

	close(start)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("concurrent host token operations did not complete")
	}
	close(errs)
	for err := range errs {
		t.Fatalf("race operation failed: %v", err)
	}
	finalResp, _ := env.rawRequest(http.MethodGet, "/api/v1/hosts/"+hostID+"/token-status", nil, "", nil)
	if finalResp.StatusCode != http.StatusOK && finalResp.StatusCode != http.StatusNotFound {
		t.Fatalf("final token-status status = %d", finalResp.StatusCode)
	}
}

func TestHostTokenRequiresTrustedTransport(t *testing.T) {
	t.Run("direct non-loopback plaintext rejected", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, _ := env.enrollNamedHost("transport-direct")
		adminKey := v09CreateScopedKey(t, env.testEnv, "transport-admin", []string{"admin"})
		initial := env.tokenStatus(hostID)
		requests := []struct {
			method string
			path   string
			body   []byte
		}{
			{http.MethodGet, "/api/v1/hosts/" + hostID + "/token-status", nil},
			{http.MethodPost, "/api/v1/hosts/" + hostID + "/rotate-token", []byte(fmt.Sprintf(`{"expected_generation":%d}`, initial.Generation))},
			{http.MethodPost, "/api/v1/hosts/" + hostID + "/revoke-token", []byte(fmt.Sprintf(`{"expected_generation":%d,"target":"previous"}`, initial.Generation))},
		}
		for _, req := range requests {
			rec := env.handlerRequest(req.method, req.path, req.body, adminKey, "203.0.113.10:12345", nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s %s status = %d, want 400: %s", req.method, req.path, rec.Code, rec.Body.String())
			}
			requireNoStoreHeaders(t, rec.Result())
		}
		status := env.tokenStatus(hostID)
		if status.Generation != initial.Generation || !status.Active || status.OverlapActive {
			t.Fatalf("rejected plaintext request changed token state: %+v", status)
		}
	})

	t.Run("untrusted forwarded proto https rejected", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, _ := env.enrollNamedHost("transport-untrusted-xfp")
		adminKey := v09CreateScopedKey(t, env.testEnv, "transport-untrusted-admin", []string{"admin"})
		initial := env.tokenStatus(hostID)
		body := []byte(fmt.Sprintf(`{"expected_generation":%d}`, initial.Generation))
		rec := env.handlerRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", body, adminKey, "203.0.113.10:12345", map[string]string{
			"X-Forwarded-Proto": "https",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("untrusted X-Forwarded-Proto status = %d, want 400: %s", rec.Code, rec.Body.String())
		}
		requireNoStoreHeaders(t, rec.Result())
		if status := env.tokenStatus(hostID); status.Generation != initial.Generation || status.OverlapActive {
			t.Fatalf("untrusted forwarded proto changed token state: %+v", status)
		}
	})

	t.Run("trusted proxy https allowed", func(t *testing.T) {
		env := newHostTokenEnv(t, func(opts *api.Options) {
			opts.TrustedProxies = []string{"127.0.0.1/32"}
		})
		hostID, _ := env.enrollNamedHost("transport-trusted-https")
		adminKey := v09CreateScopedKey(t, env.testEnv, "transport-proxy-admin", []string{"admin"})
		initial, err := env.store.GetHostTokenStatus(context.Background(), models.DefaultWorkspaceID, hostID, env.clock.Now())
		if err != nil {
			t.Fatalf("GetHostTokenStatus: %v", err)
		}
		body := []byte(fmt.Sprintf(`{"expected_generation":%d}`, initial.Generation))
		rec := env.handlerRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", body, adminKey, "127.0.0.1:4444", map[string]string{
			"X-Forwarded-Proto": "https",
			"X-Forwarded-For":   "203.0.113.10",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("trusted proxy https status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		requireNoStoreHeaders(t, rec.Result())
		var rotated rotateHostTokenResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &rotated); err != nil {
			t.Fatalf("decode rotate response: %v", err)
		}
		if rotated.Generation != initial.Generation+1 || rotated.AgentToken == "" {
			t.Fatalf("unexpected trusted proxy rotate response: %+v", rotated)
		}
	})

	t.Run("trusted proxy plaintext rejected even without remote forwarded ip", func(t *testing.T) {
		env := newHostTokenEnv(t, func(opts *api.Options) {
			opts.TrustedProxies = []string{"127.0.0.1/32"}
		})
		hostID, _ := env.enrollNamedHost("transport-trusted-http")
		adminKey := v09CreateScopedKey(t, env.testEnv, "transport-proxy-http-admin", []string{"admin"})
		initial, err := env.store.GetHostTokenStatus(context.Background(), models.DefaultWorkspaceID, hostID, env.clock.Now())
		if err != nil {
			t.Fatalf("GetHostTokenStatus: %v", err)
		}
		body := []byte(fmt.Sprintf(`{"expected_generation":%d}`, initial.Generation))
		cases := []map[string]string{
			{"X-Forwarded-Proto": "http", "X-Forwarded-For": "203.0.113.10"},
			{"X-Forwarded-Proto": "http"},
			{"X-Forwarded-For": "127.0.0.1"},
			nil,
		}
		for _, hdrs := range cases {
			rec := env.handlerRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", body, adminKey, "127.0.0.1:4444", hdrs)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("trusted proxy plaintext (%v) status = %d, want 400: %s", hdrs, rec.Code, rec.Body.String())
			}
			requireNoStoreHeaders(t, rec.Result())
		}
		status, err := env.store.GetHostTokenStatus(context.Background(), models.DefaultWorkspaceID, hostID, env.clock.Now())
		if err != nil {
			t.Fatalf("GetHostTokenStatus: %v", err)
		}
		if status.Generation != initial.Generation || status.OverlapActive {
			t.Fatalf("trusted proxy plaintext changed token state: %+v", status)
		}
	})

	t.Run("loopback plaintext with forwarded headers rejected", func(t *testing.T) {
		env := newHostTokenEnv(t)
		hostID, _ := env.enrollNamedHost("transport-loopback-forwarded")
		adminKey := v09CreateScopedKey(t, env.testEnv, "transport-loopback-fwd-admin", []string{"admin"})
		initial := env.tokenStatus(hostID)
		body := []byte(fmt.Sprintf(`{"expected_generation":%d}`, initial.Generation))
		for _, hdrs := range []map[string][]string{
			{"X-Forwarded-For": {"203.0.113.10"}},
			{"X-Forwarded-For": {"", "203.0.113.10"}},
			{"X-Forwarded-Proto": {"", "http"}},
			{"Forwarded": {"", "for=203.0.113.10;proto=http"}},
		} {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/rotate-token", bytes.NewReader(body))
			req.RemoteAddr = "127.0.0.1:4444"
			req.Header.Set("Authorization", "Bearer "+adminKey)
			req.Header.Set("Content-Type", "application/json")
			for k, vals := range hdrs {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			rec := httptest.NewRecorder()
			env.server.Config.Handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("forwarded loopback (%v) status = %d, want 400: %s", hdrs, rec.Code, rec.Body.String())
			}
			requireNoStoreHeaders(t, rec.Result())
		}
	})
}

func TestHostTokenHeartbeatRejectsTrailingData(t *testing.T) {
	env := newHostTokenEnv(t)
	hostID, oldToken := env.enrollNamedHost("heartbeat-trailing")
	initial := env.tokenStatus(hostID)
	resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 600})
	requireStatus(t, resp, http.StatusOK)
	for _, raw := range []string{
		`{"agent_version":"0.2.0"} trailing`,
		`{"agent_version":"0.2.0"}{"agent_version":"0.9.0"}`,
	} {
		resp, body := env.rawRequest(http.MethodPost, "/api/v1/ingest/heartbeat", []byte(raw), rotated.AgentToken, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("heartbeat body %s status = %d, want 400: %s", raw, resp.StatusCode, body)
		}
		status := env.tokenStatus(hostID)
		if !status.Active || !status.OverlapActive || status.Generation != rotated.Generation {
			t.Fatalf("heartbeat body %s retired previous token: %+v", raw, status)
		}
	}
	requireStatus(t, env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.2.0"}, oldToken, nil), http.StatusOK)
	if still := env.tokenStatus(hostID); !still.OverlapActive {
		t.Fatalf("previous token rejected after trailing heartbeat: %+v", still)
	}
}

type expiryGateStore struct {
	store.Store
	mu          sync.Mutex
	target      string
	entered     chan struct{}
	release     chan struct{}
	once        sync.Once
	releaseOnce sync.Once
}

func (s *expiryGateStore) unblock() {
	if s == nil || s.release == nil {
		return
	}
	s.releaseOnce.Do(func() { close(s.release) })
}

func (s *expiryGateStore) arm(target string) {
	s.mu.Lock()
	s.target = target
	s.mu.Unlock()
}

func (s *expiryGateStore) block(step string) {
	s.mu.Lock()
	target := s.target
	s.mu.Unlock()
	if target != step {
		return
	}
	s.once.Do(func() { close(s.entered) })
	<-s.release
}

func (s *expiryGateStore) ValidateHostAgentToken(ctx context.Context, workspaceID, hostID, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	s.block("validate")
	return s.Store.ValidateHostAgentToken(ctx, workspaceID, hostID, tokenHash, now)
}

func (s *expiryGateStore) GetHost(ctx context.Context, workspaceID, hostID string) (*models.Host, error) {
	s.block("get_host")
	return s.Store.GetHost(ctx, workspaceID, hostID)
}

func (s *expiryGateStore) GetPolicy(ctx context.Context, workspaceID string) (*models.Policy, error) {
	s.block("get_policy")
	return s.Store.GetPolicy(ctx, workspaceID)
}

func TestHostTokenPreviousExpiryRecheckedBeforeSideEffects(t *testing.T) {
	logBody := []byte(`{"events":[{"source":"ssh","category":"auth","severity":"high","message":"Failed password for invalid user root from 203.0.113.50 port 22 ssh2"}]}`)
	runtimeRaw, err := json.Marshal(map[string]any{"events": []models.RuntimeEvent{runtimeReverseShellEvent()}})
	if err != nil {
		t.Fatalf("marshal runtime body: %v", err)
	}
	cases := []struct {
		name string
		path string
		body []byte
		gate string
	}{
		{"logs validate wait", "/api/v1/agent/logs", logBody, "validate"},
		{"logs host read wait", "/api/v1/agent/logs", logBody, "get_host"},
		{"runtime validate wait", "/api/v1/agent/runtime", runtimeRaw, "validate"},
		{"runtime host read wait", "/api/v1/agent/runtime", runtimeRaw, "get_host"},
		{"runtime policy read wait", "/api/v1/agent/runtime", runtimeRaw, "get_policy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gate *expiryGateStore
			env := newHostTokenEnvWithWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
				gate = &expiryGateStore{
					Store:   st,
					entered: make(chan struct{}),
					release: make(chan struct{}),
				}
				return gate
			})
			hostID, oldToken := env.enrollNamedHost("expiry-recheck")
			defer gate.unblock()
			initial := env.tokenStatus(hostID)
			resp, _ := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 60})
			requireStatus(t, resp, http.StatusOK)
			deadline := env.clock.Now().Add(60 * time.Second)
			beforeLogs := env.nonAuditLogCount()
			gate.arm(tc.gate)

			type outcome struct {
				status int
				raw    []byte
				err    error
			}
			done := make(chan outcome, 1)
			go func() {
				status, raw, err := doHTTP(&http.Client{}, env.server.URL, http.MethodPost, tc.path, tc.body, oldToken)
				done <- outcome{status: status, raw: raw, err: err}
			}()
			select {
			case <-gate.entered:
			case <-time.After(5 * time.Second):
				gate.unblock()
				t.Fatal("request did not reach expiry gate")
			}
			env.clock.Advance(deadline.Sub(env.clock.Now()) + time.Second)
			gate.unblock()
			result := <-done
			if result.err != nil {
				t.Fatalf("request failed: %v", result.err)
			}
			if result.status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401: %s", result.status, result.raw)
			}
			if after := env.nonAuditLogCount(); after != beforeLogs {
				t.Fatalf("rejected request persisted %d log events", after-beforeLogs)
			}
			findings, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{})
			if err != nil {
				t.Fatalf("list findings: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("rejected request persisted findings: %+v", findings)
			}
		})
	}

	t.Run("runtime policy wait expiry does not mutate behavioral state", func(t *testing.T) {
		var gate *expiryGateStore
		env := newHostTokenEnvWithWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
			gate = &expiryGateStore{
				Store:   st,
				entered: make(chan struct{}),
				release: make(chan struct{}),
			}
			return gate
		})
		hostID, oldToken := env.enrollNamedHost("expiry-behavioral-clean")
		defer gate.unblock()
		initial := env.tokenStatus(hostID)
		resp, rotated := env.rotateToken(hostID, map[string]any{"expected_generation": initial.Generation, "grace_seconds": 60})
		requireStatus(t, resp, http.StatusOK)
		deadline := env.clock.Now().Add(60 * time.Second)
		// Start 1s before expiry so both batches stay well within the 30s recon window.
		env.clock.Advance(59 * time.Second)
		gate.arm("get_policy")

		mkRecon := func(comm string) models.RuntimeEvent {
			return models.RuntimeEvent{
				Kind:       models.RuntimeKindExec,
				PID:        4200,
				UID:        1000,
				Comm:       comm,
				Exe:        "/usr/bin/" + comm,
				SensorMode: models.RuntimeModeCoreEBPF,
			}
		}
		// 5 distinct probes would prime recon burst (threshold 6) if ObserveRuntime ran before expiry check.
		expiredBatch, err := json.Marshal(map[string]any{
			"events": []models.RuntimeEvent{
				mkRecon("whoami"),
				mkRecon("id"),
				mkRecon("uname"),
				mkRecon("ip"),
				mkRecon("ss"),
			},
		})
		if err != nil {
			t.Fatalf("marshal expired recon batch: %v", err)
		}
		done := make(chan int, 1)
		go func() {
			status, _, _ := doHTTP(&http.Client{}, env.server.URL, http.MethodPost, "/api/v1/agent/runtime", expiredBatch, oldToken)
			done <- status
		}()
		select {
		case <-gate.entered:
		case <-time.After(5 * time.Second):
			gate.unblock()
			t.Fatal("runtime request did not reach get_policy gate")
		}
		env.clock.Advance(deadline.Sub(env.clock.Now()) + time.Second)
		gate.arm("")
		gate.unblock()
		if status := <-done; status != http.StatusUnauthorized {
			t.Fatalf("expired runtime batch status = %d, want 401", status)
		}

		// Sending the 6th probe with the valid new token must NOT trigger recon burst.
		sixthProbe, err := json.Marshal(map[string]any{
			"events": []models.RuntimeEvent{mkRecon("ps")},
		})
		if err != nil {
			t.Fatalf("marshal 6th probe: %v", err)
		}
		status, raw, err := doHTTP(&http.Client{}, env.server.URL, http.MethodPost, "/api/v1/agent/runtime", sixthProbe, rotated.AgentToken)
		if err != nil || status != http.StatusOK {
			t.Fatalf("valid runtime batch status=%d err=%v body=%s", status, err, raw)
		}
		findings, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
		if err != nil {
			t.Fatalf("list findings: %v", err)
		}
		if len(findings) != 0 {
			t.Fatalf("expired runtime batch mutated behavioral state and triggered findings: %+v", findings)
		}
	})
}
