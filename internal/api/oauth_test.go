package api_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

var oauthCSRFTokenPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func oauthBrowser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func oauthReadBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return string(raw)
}

func oauthGet(t *testing.T, client *http.Client, rawURL string) (*http.Response, string) {
	t.Helper()
	resp, err := client.Get(rawURL)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	return resp, oauthReadBody(t, resp)
}

func oauthPostForm(t *testing.T, client *http.Client, rawURL string, values url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := client.PostForm(rawURL, values)
	if err != nil {
		t.Fatalf("POST %s: %v", rawURL, err)
	}
	return resp, oauthReadBody(t, resp)
}

func oauthCSRF(t *testing.T, body string) string {
	t.Helper()
	match := oauthCSRFTokenPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("csrf token missing from page: %s", body)
	}
	return match[1]
}

func oauthPKCE(t *testing.T) (verifier, challenge string) {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate verifier: %v", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func oauthRegisterClient(t *testing.T, env *testEnv, redirectURIs ...string) map[string]any {
	t.Helper()
	var out map[string]any
	resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
		"client_name":   "Test MCP Client",
		"redirect_uris": redirectURIs,
	}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out["client_id"] == nil || out["client_id"] == "" {
		t.Fatalf("registration missing client_id: %+v", out)
	}
	return out
}

func oauthAuthorizationCode(t *testing.T, env *testEnv, browser *http.Client, clientID, redirectURI, scope, state, verifier, challenge string) string {
	t.Helper()
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize GET status = %d: %s", resp.StatusCode, body)
	}
	csrf := oauthCSRF(t, body)
	form := url.Values{}
	for key, values := range params {
		form[key] = append([]string(nil), values...)
	}
	if strings.Contains(body, "Sign in to Vulnfrog") {
		form.Set("csrf_token", csrf)
		form.Set("action", "login")
		form.Set("email", "admin@example.com")
		form.Set("password", "supersecret")
		resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", form)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("authorize login status = %d: %s", resp.StatusCode, body)
		}
		csrf = oauthCSRF(t, body)
	}
	if !strings.Contains(body, oauthAuthorizeButton) {
		t.Fatalf("authorize did not render consent: %s", body)
	}

	form.Del("action")
	form.Set("csrf_token", csrf)
	form.Set("decision", "approve")
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", form)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize approve status = %d: %s", resp.StatusCode, body)
	}
	location := resp.Header.Get("Location")
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	if got := u.Query().Get("state"); got != state {
		t.Fatalf("redirect state = %q, want %q", got, state)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("redirect missing code: %s", location)
	}
	return code
}

func oauthTokenRequest(t *testing.T, env *testEnv, values url.Values) (*http.Response, map[string]any) {
	t.Helper()
	resp, err := http.PostForm(env.server.URL+"/oauth/token", values)
	if err != nil {
		t.Fatalf("token request: %v", err)
	}
	body := oauthReadBody(t, resp)
	out := map[string]any{}
	if body != "" {
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("decode token response: %v: %s", err, body)
		}
	}
	return resp, out
}

func TestOAuthDiscoveryEndpoints(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	wantScopes := []string{"read", "write", "admin"}

	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		var doc struct {
			Resource             string   `json:"resource"`
			AuthorizationServers []string `json:"authorization_servers"`
			ScopesSupported      []string `json:"scopes_supported"`
			BearerMethods        []string `json:"bearer_methods_supported"`
		}
		resp := env.request(http.MethodGet, path, nil, "", &doc)
		requireStatus(t, resp, http.StatusOK)
		if !strings.HasSuffix(doc.Resource, "/mcp") {
			t.Fatalf("%s resource = %q, want /mcp suffix", path, doc.Resource)
		}
		if len(doc.AuthorizationServers) != 1 || doc.AuthorizationServers[0] == "" {
			t.Fatalf("%s authorization_servers = %+v", path, doc.AuthorizationServers)
		}
		if !slices.Equal(doc.ScopesSupported, wantScopes) {
			t.Fatalf("%s scopes_supported = %v, want %v", path, doc.ScopesSupported, wantScopes)
		}
		if len(doc.BearerMethods) != 1 || doc.BearerMethods[0] != "header" {
			t.Fatalf("%s bearer methods = %+v", path, doc.BearerMethods)
		}
	}

	var server struct {
		Issuer             string   `json:"issuer"`
		AuthorizationEnd   string   `json:"authorization_endpoint"`
		TokenEndpoint      string   `json:"token_endpoint"`
		RegistrationEnd    string   `json:"registration_endpoint"`
		DeviceEndpoint     string   `json:"device_authorization_endpoint"`
		RevocationEndpoint string   `json:"revocation_endpoint"`
		ResponseTypes      []string `json:"response_types_supported"`
		GrantTypes         []string `json:"grant_types_supported"`
		ChallengeMethods   []string `json:"code_challenge_methods_supported"`
		TokenAuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
		ScopesSupported    []string `json:"scopes_supported"`
	}
	resp := env.request(http.MethodGet, "/.well-known/oauth-authorization-server", nil, "", &server)
	requireStatus(t, resp, http.StatusOK)
	if !slices.Equal(server.ScopesSupported, wantScopes) {
		t.Fatalf("authorization server scopes_supported = %v, want %v", server.ScopesSupported, wantScopes)
	}
	for _, endpoint := range []string{server.AuthorizationEnd, server.TokenEndpoint, server.RegistrationEnd, server.DeviceEndpoint, server.RevocationEndpoint} {
		if !strings.HasPrefix(endpoint, server.Issuer+"/oauth/") {
			t.Fatalf("endpoint %q does not belong to issuer %q", endpoint, server.Issuer)
		}
	}
	if len(server.ResponseTypes) != 1 || server.ResponseTypes[0] != "code" {
		t.Fatalf("response types = %+v", server.ResponseTypes)
	}
	if !containsString(server.GrantTypes, "urn:ietf:params:oauth:grant-type:device_code") {
		t.Fatalf("grant types missing device code: %+v", server.GrantTypes)
	}
	if len(server.ChallengeMethods) != 1 || server.ChallengeMethods[0] != "S256" {
		t.Fatalf("challenge methods = %+v", server.ChallengeMethods)
	}
	if len(server.TokenAuthMethods) != 1 || server.TokenAuthMethods[0] != "none" {
		t.Fatalf("token auth methods = %+v", server.TokenAuthMethods)
	}
}

func TestOAuthFineGrainedScopes(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	browser := oauthBrowser(t)
	oauthSessionLogin(t, env, browser, "admin@example.com", "supersecret")
	redirect := "https://www.cursor.com/agents/mcp/oauth/callback"
	all := strings.Join(models.AllPermissions(), " ")
	for _, tc := range []struct {
		scope, summary, preset string
	}{
		{"hosts:read findings:read", "2 scopes requested", "custom"},
		{"hosts:enroll", "1 scope requested", "operator"},
		{all, "Full workspace access requested", "readonly"},
		{"read write admin " + all, "Full workspace access requested", "readonly"},
	} {
		var registration struct {
			ClientID string `json:"client_id"`
		}
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"redirect_uris": []string{redirect},
			"scope":         tc.scope,
		}, "", &registration)
		requireStatus(t, resp, http.StatusCreated)
		_, challenge := oauthPKCE(t)
		params := oauthAuthorizeValues(registration.ClientID, redirect, tc.scope, "fine-grained", challenge)
		_, consent := oauthConsentPage(t, env, browser, params, "", "")
		device := oauthStartDevice(t, env, tc.scope)
		_, approval := oauthDeviceConsent(t, env, browser, device["user_code"].(string))
		for page, body := range map[string]string{"consent": consent, "device": approval} {
			header, _, ok := strings.Cut(body, "<form")
			if !ok || !strings.Contains(header, tc.summary) || strings.Contains(header, tc.scope) {
				t.Fatalf("%s header should summarize %q as %q", page, tc.scope, tc.summary)
			}
			oauthAssertSelectedPreset(t, body, tc.preset)
			_, picker, _ := strings.Cut(body, `<details class="perm-details">`)
			want := models.PermissionsForScopes(strings.Fields(tc.scope))
			if strings.Count(picker, `name="perm"`) != len(want) {
				t.Fatalf("%s picker should offer %d permissions for %q", page, len(want), tc.scope)
			}
			for _, perm := range want {
				if !strings.Contains(picker, `name="perm" value="`+perm+`"`) {
					t.Fatalf("%s picker missing %q", page, perm)
				}
			}
		}
	}
}

func TestOAuthClientRegistration(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)

	for _, redirect := range []string{"http://127.0.0.1:9999/cb", "https://app.example/cb", "cursor://auth"} {
		out := oauthRegisterClient(t, env, redirect)
		if out["token_endpoint_auth_method"] != "none" {
			t.Fatalf("%s auth method = %v", redirect, out["token_endpoint_auth_method"])
		}
		if out["client_name"] != "Test MCP Client" {
			t.Fatalf("%s client name = %v", redirect, out["client_name"])
		}
		redirects, ok := out["redirect_uris"].([]any)
		if !ok || len(redirects) != 1 || redirects[0] != redirect {
			t.Fatalf("%s redirect_uris = %#v", redirect, out["redirect_uris"])
		}
		if out["client_id_issued_at"] == nil {
			t.Fatalf("%s missing client_id_issued_at", redirect)
		}
	}

	for _, redirect := range []string{"javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "http://evil.com/cb"} {
		var out map[string]any
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"client_name":   "bad",
			"redirect_uris": []string{redirect},
		}, "", &out)
		requireStatus(t, resp, http.StatusBadRequest)
		if out["error"] != "invalid_redirect_uri" {
			t.Fatalf("%s error = %v, want invalid_redirect_uri", redirect, out["error"])
		}
	}

	resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
		"redirect_uris":              []string{"https://app.example/cb"},
		"token_endpoint_auth_method": "client_secret_basic",
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPost, "/oauth/register", map[string]any{
		"grant_types": []string{"authorization_code"},
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestOAuthAuthorizationCodePKCEFlow(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	redirectURI := "http://127.0.0.1:9999/cb"
	registration := oauthRegisterClient(t, env, redirectURI)
	clientID := registration["client_id"].(string)
	browser := oauthBrowser(t)

	verifier, challenge := oauthPKCE(t)
	code := oauthAuthorizationCode(t, env, browser, clientID, redirectURI, "read", "state-123", verifier, challenge)

	resp, tokens := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	requireStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("token cache-control = %q, want no-store", got)
	}
	accessToken, _ := tokens["access_token"].(string)
	refreshToken, _ := tokens["refresh_token"].(string)
	if !strings.HasPrefix(accessToken, "vfo_") {
		t.Fatalf("access token = %q, want vfo_ prefix", accessToken)
	}
	if !strings.HasPrefix(refreshToken, "vfr_") {
		t.Fatalf("refresh token = %q, want vfr_ prefix", refreshToken)
	}
	if tokens["token_type"] != "Bearer" || tokens["expires_in"] != float64(3600) {
		t.Fatalf("unexpected token metadata: %+v", tokens)
	}

	var hosts struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, accessToken, &hosts)
	requireStatus(t, resp, http.StatusOK)

	// A replay after the concurrent-duplicate window must revoke the minted pair.
	time.Sleep(300 * time.Millisecond)
	resp, replay := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if replay["error"] != "invalid_grant" {
		t.Fatalf("code replay error = %v, want invalid_grant", replay["error"])
	}
	// Replay detection must revoke the token pair minted from that code.
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, accessToken, &hosts)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp, replayedRefresh := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if replayedRefresh["error"] != "invalid_grant" {
		t.Fatalf("replayed refresh error = %v, want invalid_grant", replayedRefresh["error"])
	}

	verifier2, challenge2 := oauthPKCE(t)
	code2 := oauthAuthorizationCode(t, env, browser, clientID, redirectURI, "", "", verifier2, challenge2)
	resp, wrongPKCE := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {strings.Repeat("x", len(verifier2))},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if wrongPKCE["error"] != "invalid_grant" {
		t.Fatalf("wrong PKCE error = %v, want invalid_grant", wrongPKCE["error"])
	}
	// A failed PKCE check must not burn the code.
	resp, fresh := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier2},
	})
	requireStatus(t, resp, http.StatusOK)
	freshRefresh, _ := fresh["refresh_token"].(string)

	resp, rotated := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {freshRefresh},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusOK)
	rotatedAccess, _ := rotated["access_token"].(string)
	rotatedRefresh, _ := rotated["refresh_token"].(string)
	if rotatedAccess == "" || rotatedRefresh == "" || rotatedRefresh == freshRefresh {
		t.Fatalf("refresh rotation did not issue a new pair: %+v", rotated)
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, rotatedAccess, &hosts)
	requireStatus(t, resp, http.StatusOK)

	resp, oldRefresh := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {freshRefresh},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if oldRefresh["error"] != "invalid_grant" {
		t.Fatalf("old refresh error = %v, want invalid_grant", oldRefresh["error"])
	}

	resp, _ = oauthPostForm(t, http.DefaultClient, env.server.URL+"/oauth/revoke", url.Values{"token": {rotatedAccess}})
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, rotatedAccess, &hosts)
	requireStatus(t, resp, http.StatusUnauthorized)
}

func TestOAuthDeviceFlow(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	startDevice := func() map[string]any {
		var out map[string]any
		resp := env.request(http.MethodPost, "/oauth/device", map[string]any{
			"client_id": "vulnfrog-cli",
			"scope":     "read",
		}, "", &out)
		requireStatus(t, resp, http.StatusOK)
		return out
	}

	device := startDevice()
	deviceCode, _ := device["device_code"].(string)
	userCode, _ := device["user_code"].(string)
	if !strings.HasPrefix(deviceCode, "vfd_") {
		t.Fatalf("device code = %q, want vfd_ prefix", deviceCode)
	}
	if len(userCode) != 9 || userCode[4] != '-' {
		t.Fatalf("user code = %q, want XXXX-XXXX", userCode)
	}
	if device["expires_in"] != float64(900) || device["interval"] != float64(5) {
		t.Fatalf("unexpected device metadata: %+v", device)
	}
	if !strings.HasSuffix(device["verification_uri"].(string), "/oauth/device") {
		t.Fatalf("verification uri = %v", device["verification_uri"])
	}

	resp, pending := oauthTokenRequest(t, env, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if pending["error"] != "authorization_pending" {
		t.Fatalf("pending poll error = %v, want authorization_pending", pending["error"])
	}

	browser := oauthBrowser(t)
	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/device?user_code="+url.QueryEscape(userCode))
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, userCode) {
		t.Fatalf("device page missing user code %q: %s", userCode, body)
	}
	if !strings.Contains(body, "1 scope requested") {
		t.Fatalf("device page missing requested access: %s", body)
	}
	csrf := oauthCSRF(t, body)
	loweredCode := strings.ToLower(strings.ReplaceAll(userCode, "-", ""))
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", url.Values{
		"csrf_token":   {csrf},
		"user_code":    {loweredCode},
		"email":        {"admin@example.com"},
		"password":     {"supersecret"},
		"workspace_id": {""},
		"decision":     {"approve"},
	})
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Device approved") {
		t.Fatalf("unexpected approval page: %s", body)
	}

	resp, issued := oauthTokenRequest(t, env, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
	})
	requireStatus(t, resp, http.StatusOK)
	access, _ := issued["access_token"].(string)
	if !strings.HasPrefix(access, "vfo_") {
		t.Fatalf("device access token = %q, want vfo_ prefix", access)
	}
	if _, ok := issued["refresh_token"].(string); !ok {
		t.Fatalf("device flow did not issue a refresh token: %+v", issued)
	}

	resp, consumed := oauthTokenRequest(t, env, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if consumed["error"] != "invalid_grant" {
		t.Fatalf("replayed device poll error = %v, want invalid_grant", consumed["error"])
	}

	deniedDevice := startDevice()
	deniedCode := deniedDevice["device_code"].(string)
	deniedUserCode := deniedDevice["user_code"].(string)
	resp, body = oauthGet(t, browser, env.server.URL+"/oauth/device?user_code="+url.QueryEscape(deniedUserCode))
	requireStatus(t, resp, http.StatusOK)
	csrf = oauthCSRF(t, body)
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", url.Values{
		"csrf_token": {csrf},
		"user_code":  {deniedUserCode},
		"decision":   {"deny"},
	})
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Device login denied") {
		t.Fatalf("unexpected denial page: %s", body)
	}
	resp, denied := oauthTokenRequest(t, env, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deniedCode},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if denied["error"] != "access_denied" {
		t.Fatalf("denied poll error = %v, want access_denied", denied["error"])
	}
}

func TestInviteAcceptancePage(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	ctx := context.Background()
	role, err := env.store.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleMember)
	if err != nil {
		t.Fatalf("get member role: %v", err)
	}
	hasher := auth.NewLocalAdminAuth(env.store, "test-session-secret", false)
	rawToken := "invite-token-for-browser"
	if err := env.store.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
		WorkspaceID: models.DefaultWorkspaceID,
		Email:       "invitee@example.com",
		RoleID:      role.ID,
		TokenHash:   hasher.HashToken(rawToken),
		TokenPrefix: "vfi_test",
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("create invite: %v", err)
	}

	browser := oauthBrowser(t)
	resp, body := oauthGet(t, browser, env.server.URL+"/invite/"+rawToken)
	requireStatus(t, resp, http.StatusOK)
	oauthAssertCSP(t, resp, oauthStrictCSPValue)
	for _, want := range []string{"Join Default", "invitee@example.com", "member", "password"} {
		if !strings.Contains(body, want) {
			t.Fatalf("invite page missing %q: %s", want, body)
		}
	}
	csrf := oauthCSRF(t, body)

	resp, body = oauthPostForm(t, browser, env.server.URL+"/invite/"+rawToken, url.Values{
		"csrf_token": {csrf},
		"password":   {"invitee-pass-123"},
	})
	requireStatus(t, resp, http.StatusOK)
	oauthAssertCSP(t, resp, oauthStrictCSPValue)
	if !strings.Contains(body, "vulnfrog login") {
		t.Fatalf("invite confirmation missing login command: %s", body)
	}

	user, err := env.store.GetUserByEmailGlobal(ctx, "invitee@example.com")
	if err != nil {
		t.Fatalf("invited user was not created: %v", err)
	}
	if user.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("invited user workspace = %q, want %q", user.WorkspaceID, models.DefaultWorkspaceID)
	}
	if !strings.HasPrefix(user.PasswordHash, "$argon2id$") {
		t.Fatalf("invited user password is not Argon2id: %q", user.PasswordHash)
	}
	member, err := env.store.GetWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID)
	if err != nil {
		t.Fatalf("invited user membership missing: %v", err)
	}
	if member.RoleName != models.SystemRoleMember {
		t.Fatalf("invited user role = %q, want member", member.RoleName)
	}

	resp, _ = oauthGet(t, oauthBrowser(t), env.server.URL+"/invite/"+rawToken)
	requireStatus(t, resp, http.StatusGone)
}

func TestOAuthAuthorizeRejectsInvalidClientOrRedirect(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	registration := oauthRegisterClient(t, env, redirectURI)
	clientID := registration["client_id"].(string)
	_, challenge := oauthPKCE(t)
	browser := oauthBrowser(t)

	buildURL := func(client, redirect string) string {
		return env.server.URL + "/oauth/authorize?" + url.Values{
			"response_type":         {"code"},
			"client_id":             {client},
			"redirect_uri":          {redirect},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}.Encode()
	}

	for _, tc := range []struct {
		name   string
		rawURL string
	}{
		{"unknown client", buildURL("cli_missing", redirectURI)},
		{"unregistered redirect", buildURL(clientID, "https://attacker.example/cb")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := oauthGet(t, browser, tc.rawURL)
			requireStatus(t, resp, http.StatusBadRequest)
			if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
				t.Fatalf("content-type = %q, want text/html", got)
			}
			if !strings.Contains(body, "Invalid authorization request") {
				t.Fatalf("unexpected error page: %s", body)
			}
		})
	}
}

func TestOAuthCSRFIsRequired(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	registration := oauthRegisterClient(t, env, redirectURI)
	clientID := registration["client_id"].(string)
	_, challenge := oauthPKCE(t)

	form := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"decision":              {"approve"},
	}
	browser := oauthBrowser(t)
	resp, _ := oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", form)
	requireStatus(t, resp, http.StatusForbidden)
	form.Set("csrf_token", "bogus-token")
	resp, _ = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", form)
	requireStatus(t, resp, http.StatusForbidden)

	deviceForm := url.Values{"user_code": {"ABCD-EFGH"}, "decision": {"approve"}}
	resp, _ = oauthPostForm(t, oauthBrowser(t), env.server.URL+"/oauth/device/approve", deviceForm)
	requireStatus(t, resp, http.StatusForbidden)
	deviceForm.Set("csrf_token", "bogus-token")
	resp, _ = oauthPostForm(t, oauthBrowser(t), env.server.URL+"/oauth/device/approve", deviceForm)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestOAuthTokenRejectsMismatchedRedirectURI(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	registration := oauthRegisterClient(t, env, redirectURI)
	clientID := registration["client_id"].(string)
	browser := oauthBrowser(t)
	verifier, challenge := oauthPKCE(t)
	code := oauthAuthorizationCode(t, env, browser, clientID, redirectURI, "read", "state", verifier, challenge)

	resp, out := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:9998/cb"},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if out["error"] != "invalid_grant" {
		t.Fatalf("mismatched redirect error = %v, want invalid_grant", out["error"])
	}
}

func TestOAuthRegisterRejectsUnsupportedMetadata(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	for _, tc := range []struct {
		name      string
		payload   map[string]any
		wantError string
	}{
		{
			name:      "client credentials grant",
			payload:   map[string]any{"client_name": "bad", "grant_types": []string{"client_credentials"}},
			wantError: "invalid_client_metadata",
		},
		{
			name:      "blocked intent scheme",
			payload:   map[string]any{"client_name": "bad", "redirect_uris": []string{"intent://foo"}},
			wantError: "invalid_redirect_uri",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out map[string]any
			resp := env.request(http.MethodPost, "/oauth/register", tc.payload, "", &out)
			requireStatus(t, resp, http.StatusBadRequest)
			if out["error"] != tc.wantError {
				t.Fatalf("error = %v, want %s", out["error"], tc.wantError)
			}
		})
	}
}

func TestOAuthRefreshReuseRevokesTokenFamily(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	registration := oauthRegisterClient(t, env, redirectURI)
	clientID := registration["client_id"].(string)
	browser := oauthBrowser(t)
	verifier, challenge := oauthPKCE(t)
	code := oauthAuthorizationCode(t, env, browser, clientID, redirectURI, "read", "", verifier, challenge)

	resp, first := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	requireStatus(t, resp, http.StatusOK)
	firstRefresh := first["refresh_token"].(string)

	resp, rotated := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {firstRefresh},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusOK)
	rotatedAccess := rotated["access_token"].(string)
	rotatedRefresh := rotated["refresh_token"].(string)

	resp, reuse := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {firstRefresh},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if reuse["error"] != "invalid_grant" {
		t.Fatalf("refresh reuse error = %v, want invalid_grant", reuse["error"])
	}

	var hosts struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, rotatedAccess, &hosts)
	requireStatus(t, resp, http.StatusUnauthorized)

	resp, after := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rotatedRefresh},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if after["error"] != "invalid_grant" {
		t.Fatalf("family revocation error = %v, want invalid_grant", after["error"])
	}
}

func TestOAuthAuthCodeReplayRevokesMintedTokens(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	registration := oauthRegisterClient(t, env, redirectURI)
	clientID := registration["client_id"].(string)
	browser := oauthBrowser(t)
	verifier, challenge := oauthPKCE(t)
	code := oauthAuthorizationCode(t, env, browser, clientID, redirectURI, "read", "", verifier, challenge)

	values := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	}
	resp, tokens := oauthTokenRequest(t, env, values)
	requireStatus(t, resp, http.StatusOK)
	accessToken := tokens["access_token"].(string)
	refreshToken := tokens["refresh_token"].(string)

	time.Sleep(300 * time.Millisecond)
	resp, replay := oauthTokenRequest(t, env, values)
	requireStatus(t, resp, http.StatusBadRequest)
	if replay["error"] != "invalid_grant" {
		t.Fatalf("code replay error = %v, want invalid_grant", replay["error"])
	}

	var hosts struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, accessToken, &hosts)
	requireStatus(t, resp, http.StatusUnauthorized)

	resp, refresh := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if refresh["error"] != "invalid_grant" {
		t.Fatalf("replayed code refresh error = %v, want invalid_grant", refresh["error"])
	}
}

func TestOAuthBadPKCEDoesNotBurnAuthCode(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	registration := oauthRegisterClient(t, env, redirectURI)
	clientID := registration["client_id"].(string)
	browser := oauthBrowser(t)
	verifier, challenge := oauthPKCE(t)
	code := oauthAuthorizationCode(t, env, browser, clientID, redirectURI, "read", "", verifier, challenge)

	resp, failed := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {strings.Repeat("x", len(verifier))},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if failed["error"] != "invalid_grant" {
		t.Fatalf("bad PKCE error = %v, want invalid_grant", failed["error"])
	}

	resp, tokens := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	requireStatus(t, resp, http.StatusOK)
	if tokens["access_token"] == nil {
		t.Fatalf("legitimate exchange after bad PKCE failed: %+v", tokens)
	}
}

func TestOAuthConcurrentAuthCodeExchangeSucceedsOnce(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	registration := oauthRegisterClient(t, env, redirectURI)
	clientID := registration["client_id"].(string)
	browser := oauthBrowser(t)
	verifier, challenge := oauthPKCE(t)
	code := oauthAuthorizationCode(t, env, browser, clientID, redirectURI, "read", "", verifier, challenge)

	const attempts = 8
	start := make(chan struct{})
	type exchangeResult struct {
		status int
		token  string
	}
	results := make(chan exchangeResult, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp, err := http.PostForm(env.server.URL+"/oauth/token", url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {code},
				"redirect_uri":  {redirectURI},
				"client_id":     {clientID},
				"code_verifier": {verifier},
			})
			if err != nil {
				results <- exchangeResult{}
				return
			}
			defer resp.Body.Close()
			var payload struct {
				AccessToken string `json:"access_token"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&payload)
			results <- exchangeResult{status: resp.StatusCode, token: payload.AccessToken}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	successes := 0
	winnerToken := ""
	for result := range results {
		switch result.status {
		case http.StatusOK:
			successes++
			winnerToken = result.token
		case http.StatusBadRequest:
		default:
			t.Errorf("concurrent exchange status = %d, want 200 or 400", result.status)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent exchanges succeeded %d times, want exactly 1", successes)
	}
	if winnerToken == "" {
		t.Fatal("winning exchange did not return an access token")
	}

	var me struct {
		Principal struct {
			Kind string `json:"kind"`
		} `json:"principal"`
	}
	requireStatus(t, env.request(http.MethodGet, "/api/v1/auth/me", nil, winnerToken, &me), http.StatusOK)
	if me.Principal.Kind != string(auth.PrincipalOAuth) {
		t.Fatalf("access token principal kind = %q, want %q", me.Principal.Kind, auth.PrincipalOAuth)
	}
}

func TestOAuthDeviceApproveRequiresExplicitDecision(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	var device map[string]any
	resp := env.request(http.MethodPost, "/oauth/device", map[string]any{
		"client_id": "vulnfrog-cli",
		"scope":     "read",
	}, "", &device)
	requireStatus(t, resp, http.StatusOK)
	deviceCode := device["device_code"].(string)
	userCode := device["user_code"].(string)

	browser := oauthBrowser(t)
	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/device?user_code="+url.QueryEscape(userCode))
	requireStatus(t, resp, http.StatusOK)
	csrf := oauthCSRF(t, body)

	resp, _ = oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", url.Values{
		"csrf_token": {csrf},
		"user_code":  {userCode},
		"email":      {"admin@example.com"},
		"password":   {"supersecret"},
		"decision":   {""},
	})
	requireStatus(t, resp, http.StatusBadRequest)

	resp, pending := oauthTokenRequest(t, env, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if pending["error"] != "authorization_pending" {
		t.Fatalf("device poll after missing decision = %v, want authorization_pending", pending["error"])
	}
}

func TestOAuthViewerCannotEscalateToAdminScope(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	env.seedWorkspaceUserWithPassword(t, "ws_default", "viewer@example.com", models.SystemRoleViewer, "viewerpass123")

	redirectURI := "http://127.0.0.1:43991/callback"
	client := oauthRegisterClient(t, env, redirectURI)
	clientID := client["client_id"].(string)
	verifier, challenge := oauthPKCE(t)

	browser := oauthBrowser(t)
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"admin"},
		"state":                 {"viewer-clamp-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
	requireStatus(t, resp, http.StatusOK)

	loginForm := url.Values{}
	for k, v := range params {
		loginForm[k] = append([]string(nil), v...)
	}
	loginForm.Set("csrf_token", oauthCSRF(t, body))
	loginForm.Set("action", "login")
	loginForm.Set("email", "viewer@example.com")
	loginForm.Set("password", "viewerpass123")
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", loginForm)
	requireStatus(t, resp, http.StatusOK)

	approveForm := url.Values{}
	for k, v := range params {
		approveForm[k] = append([]string(nil), v...)
	}
	approveForm.Set("csrf_token", oauthCSRF(t, body))
	approveForm.Set("decision", "approve")
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", approveForm)
	requireStatus(t, resp, http.StatusFound)
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("missing auth code in redirect: %s", resp.Header.Get("Location"))
	}

	resp, tokens := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	})
	requireStatus(t, resp, http.StatusOK)
	accessToken, _ := tokens["access_token"].(string)
	if accessToken == "" {
		t.Fatalf("missing access_token: %+v", tokens)
	}

	requireStatus(t, env.request(http.MethodGet, "/api/v1/hosts", nil, accessToken, nil), http.StatusOK)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "escalated",
		"scopes": []string{"admin"},
	}, accessToken, nil), http.StatusForbidden)
	requireStatus(t, env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"compliance_profile": "fedramp_high",
	}, accessToken, nil), http.StatusForbidden)
}

const (
	oauthConsentCSPValue = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
	oauthStrictCSPValue  = oauthConsentCSPValue + "; form-action 'self'"
	oauthAuthorizeButton = `<button class="primary" type="submit" name="decision" value="approve">Authorize</button>`
)

func oauthAssertCSP(t *testing.T, resp *http.Response, want string) {
	t.Helper()
	if got := resp.Header.Values("Content-Security-Policy"); len(got) != 1 || got[0] != want {
		t.Fatalf("Content-Security-Policy = %q, want %q", got, want)
	}
}

func oauthAuthorizeValues(clientID, redirectURI, scope, state, challenge string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
}

func oauthCloneValues(values url.Values) url.Values {
	out := url.Values{}
	for key, list := range values {
		out[key] = append([]string(nil), list...)
	}
	return out
}

func oauthSessionLogin(t *testing.T, env *testEnv, browser *http.Client, email, password string) {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"email": email, "password": password})
	if err != nil {
		t.Fatalf("encode login: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/login", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatalf("build login request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatalf("login request: %v", err)
	}
	body := oauthReadBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d: %s", resp.StatusCode, body)
	}
}

func oauthConsentPage(t *testing.T, env *testEnv, browser *http.Client, params url.Values, email, password string) (string, string) {
	t.Helper()
	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize GET status = %d: %s", resp.StatusCode, body)
	}
	if strings.Contains(body, "Sign in to Vulnfrog") {
		if email == "" {
			t.Fatalf("unexpected login page: %s", body)
		}
		login := oauthCloneValues(params)
		login.Set("csrf_token", oauthCSRF(t, body))
		login.Set("action", "login")
		login.Set("email", email)
		login.Set("password", password)
		resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", login)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("authorize login status = %d: %s", resp.StatusCode, body)
		}
	}
	return oauthCSRF(t, body), body
}

func oauthSubmitConsent(t *testing.T, env *testEnv, browser *http.Client, params url.Values, csrf, decision string, perms []string, picker bool) (*http.Response, string) {
	t.Helper()
	form := oauthCloneValues(params)
	form.Set("csrf_token", csrf)
	form.Set("decision", decision)
	if picker {
		form.Set("perm_picker", "1")
		for _, p := range perms {
			form.Add("perm", p)
		}
	}
	return oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", form)
}

func oauthCodeFromRedirect(t *testing.T, resp *http.Response) string {
	t.Helper()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected redirect, got status %d", resp.StatusCode)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("redirect missing code: %s", resp.Header.Get("Location"))
	}
	return code
}

func oauthExchangeCode(t *testing.T, env *testEnv, code, redirectURI, clientID, verifier string) map[string]any {
	t.Helper()
	resp, tokens := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	requireStatus(t, resp, http.StatusOK)
	return tokens
}

func oauthStartDevice(t *testing.T, env *testEnv, scope string) map[string]any {
	t.Helper()
	var out map[string]any
	resp := env.request(http.MethodPost, "/oauth/device", map[string]any{
		"client_id": "vulnfrog-cli",
		"scope":     scope,
	}, "", &out)
	requireStatus(t, resp, http.StatusOK)
	return out
}

func oauthDeviceConsent(t *testing.T, env *testEnv, browser *http.Client, userCode string) (string, string) {
	t.Helper()
	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/device?user_code="+url.QueryEscape(userCode))
	requireStatus(t, resp, http.StatusOK)
	return oauthCSRF(t, body), body
}

func oauthSubmitDevice(t *testing.T, env *testEnv, browser *http.Client, userCode, csrf, decision string, perms []string, picker bool) (*http.Response, string) {
	t.Helper()
	form := url.Values{
		"csrf_token": {csrf},
		"user_code":  {userCode},
		"decision":   {decision},
	}
	if picker {
		form.Set("perm_picker", "1")
		for _, p := range perms {
			form.Add("perm", p)
		}
	}
	return oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", form)
}

func oauthExchangeDevice(t *testing.T, env *testEnv, deviceCode string) map[string]any {
	t.Helper()
	resp, tokens := oauthTokenRequest(t, env, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
	})
	requireStatus(t, resp, http.StatusOK)
	return tokens
}

func oauthAssertReadOnlyScope(t *testing.T, scope string) {
	t.Helper()
	perms := strings.Fields(scope)
	if len(perms) == 0 {
		t.Fatalf("scope %q has no permissions", scope)
	}
	for _, p := range perms {
		if !strings.HasSuffix(p, ":read") {
			t.Fatalf("read-only scope contains non-read permission %q: %s", p, scope)
		}
	}
	if strings.Contains(scope, "compliance:export") {
		t.Fatalf("read-only scope leaked compliance:export: %s", scope)
	}
}

func TestOAuthAuthorizeCSPFormAction(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	cases := []struct {
		name     string
		redirect string
	}{
		{"localhost", "http://localhost:9999/cb"},
		{"loopback", "http://127.0.0.1:9999/cb"},
		{"https", "https://www.cursor.com/agents/mcp/oauth/callback"},
		{"custom scheme", "cursor://callback"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			registration := oauthRegisterClient(t, env, tc.redirect)
			clientID := registration["client_id"].(string)
			_, challenge := oauthPKCE(t)
			params := oauthAuthorizeValues(clientID, tc.redirect, "read", "csp-state", challenge)
			browser := oauthBrowser(t)

			resp, body := oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
			requireStatus(t, resp, http.StatusOK)
			oauthAssertCSP(t, resp, oauthStrictCSPValue)
			if !strings.Contains(body, "Sign in to Vulnfrog") {
				t.Fatalf("expected login page: %s", body)
			}

			login := oauthCloneValues(params)
			login.Set("csrf_token", oauthCSRF(t, body))
			login.Set("action", "login")
			login.Set("email", "admin@example.com")
			login.Set("password", "supersecret")
			resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", login)
			requireStatus(t, resp, http.StatusOK)
			oauthAssertCSP(t, resp, oauthConsentCSPValue)

			resp, body = oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
			requireStatus(t, resp, http.StatusOK)
			oauthAssertCSP(t, resp, oauthConsentCSPValue)
			if !strings.Contains(body, oauthAuthorizeButton) {
				t.Fatalf("consent page missing permission picker: %s", body)
			}

			approve := oauthCloneValues(params)
			approve.Set("csrf_token", oauthCSRF(t, body))
			approve.Set("decision", "approve")
			resp, _ = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", approve)
			requireStatus(t, resp, http.StatusFound)
			oauthAssertCSP(t, resp, oauthConsentCSPValue)

			resp, body = oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
			requireStatus(t, resp, http.StatusOK)
			deny := oauthCloneValues(params)
			deny.Set("csrf_token", oauthCSRF(t, body))
			deny.Set("decision", "deny")
			resp, _ = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", deny)
			requireStatus(t, resp, http.StatusFound)
			oauthAssertCSP(t, resp, oauthConsentCSPValue)

			invalid := oauthCloneValues(params)
			invalid.Set("scope", "not-a-scope")
			resp, _ = oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+invalid.Encode())
			requireStatus(t, resp, http.StatusFound)
			oauthAssertCSP(t, resp, oauthConsentCSPValue)
		})
	}
}

func TestOAuthCSPStrictOnErrorsAndDevice(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, challenge := oauthPKCE(t)

	resp, body := oauthGet(t, oauthBrowser(t), env.server.URL+"/oauth/device")
	requireStatus(t, resp, http.StatusOK)
	oauthAssertCSP(t, resp, oauthStrictCSPValue)
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("device page must not contain scripts")
	}

	resp, _ = oauthGet(t, oauthBrowser(t), env.server.URL+"/invite/nonexistent-token")
	requireStatus(t, resp, http.StatusNotFound)
	oauthAssertCSP(t, resp, oauthStrictCSPValue)

	params := oauthAuthorizeValues("cli_missing", "http://127.0.0.1:9999/cb", "read", "", challenge)
	resp, body = oauthGet(t, oauthBrowser(t), env.server.URL+"/oauth/authorize?"+params.Encode())
	requireStatus(t, resp, http.StatusBadRequest)
	oauthAssertCSP(t, resp, oauthStrictCSPValue)
	if !strings.Contains(body, "Invalid authorization request") {
		t.Fatalf("unexpected error page: %s", body)
	}

	registered := oauthRegisterClient(t, env, "http://127.0.0.1:9999/cb")["client_id"].(string)
	unregistered := oauthAuthorizeValues(registered, "https://attacker.example/cb", "read", "", challenge)
	resp, _ = oauthGet(t, oauthBrowser(t), env.server.URL+"/oauth/authorize?"+unregistered.Encode())
	requireStatus(t, resp, http.StatusBadRequest)
	oauthAssertCSP(t, resp, oauthStrictCSPValue)

	malicious := []string{
		"http://127.0.0.1:9999/cb; form-action *",
		"http://127.0.0.1:9999/cb\n",
		"http://127.0.0.1:9999/cb\t",
		"http://127.0.0.1:9999/cb\r",
		"http://127.0.0.1:9999/cb\u00a0",
		"https://client.example/cb#fragment",
		"https://client.example/%ZZ",
		"/cb",
		"https://:443/cb",
		"http://:8080/cb",
		"myapp://:8080/cb",
		"https://client.example/cb\u009f",
		"javascript:alert(1)",
		"intent://foo",
	}
	for _, redirect := range malicious {
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"client_name": "bad", "redirect_uris": []string{redirect},
		}, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}
	// The CSP guard is stricter than registration, including for existing clients.
	malformed := append(malicious, "http://user:pass@127.0.0.1:9999/cb", "https://client.example/cb;param", "https://client.example/cb#")
	authedBrowser := oauthBrowser(t)
	oauthSessionLogin(t, env, authedBrowser, "admin@example.com", "supersecret")
	for i, redirect := range malformed {
		clientID := fmt.Sprintf("cli_malicious_%d", i)
		if err := env.store.CreateOAuthClient(context.Background(), models.OAuthClient{
			ClientID:                clientID,
			ClientName:              "malicious",
			RedirectURIs:            []string{redirect},
			GrantTypes:              []string{"authorization_code"},
			TokenEndpointAuthMethod: "none",
			CreatedAt:               time.Now().UTC(),
		}); err != nil {
			t.Fatalf("create malicious client: %v", err)
		}
		params := oauthAuthorizeValues(clientID, redirect, "read", "", challenge)
		resp, _ = oauthGet(t, oauthBrowser(t), env.server.URL+"/oauth/authorize?"+params.Encode())
		requireStatus(t, resp, http.StatusOK)
		oauthAssertCSP(t, resp, oauthStrictCSPValue)
		// Authenticated consent page must also stay strict when stored redirect URI is malformed.
		resp, _ = oauthGet(t, authedBrowser, env.server.URL+"/oauth/authorize?"+params.Encode())
		requireStatus(t, resp, http.StatusOK)
		oauthAssertCSP(t, resp, oauthStrictCSPValue)
		// An invalid scope exercises the callback redirect or its parse-error page.
		params.Set("scope", "unknown")
		resp, _ = oauthGet(t, authedBrowser, env.server.URL+"/oauth/authorize?"+params.Encode())
		oauthAssertCSP(t, resp, oauthStrictCSPValue)
	}
}

func TestOAuthAuthorizePermissionDownscoping(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
	verifier, challenge := oauthPKCE(t)
	params := oauthAuthorizeValues(clientID, redirectURI, "read", "downscope", challenge)
	browser := oauthBrowser(t)

	csrf, body := oauthConsentPage(t, env, browser, params, "admin@example.com", "supersecret")
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("consent page must not contain scripts")
	}
	for _, want := range []string{"Read &amp; Inventory", "Operations &amp; Triage", `name="perm"`, `name="perm_picker" value="1"`, oauthAuthorizeButton, "Read-only"} {
		if !strings.Contains(body, want) {
			t.Fatalf("consent page missing %q: %s", want, body)
		}
	}

	params.Set("preset", "custom")
	resp, body := oauthSubmitConsent(t, env, browser, params, csrf, "approve", []string{"hosts:read", "findings:read"}, true)
	requireStatus(t, resp, http.StatusFound)
	tokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
	if got := tokens["scope"].(string); got != "findings:read hosts:read" {
		t.Fatalf("downscoped token scope = %q, want %q", got, "findings:read hosts:read")
	}
	access := tokens["access_token"].(string)
	requireStatus(t, env.request(http.MethodGet, "/api/v1/hosts", nil, access, nil), http.StatusOK)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label": "downscoped",
	}, access, nil), http.StatusForbidden)
}

func TestOAuthAuthorizeReadOnlyDecision(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
	verifier, challenge := oauthPKCE(t)
	params := oauthAuthorizeValues(clientID, redirectURI, "admin", "readonly", challenge)
	browser := oauthBrowser(t)

	csrf, body := oauthConsentPage(t, env, browser, params, "admin@example.com", "supersecret")
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("consent page must not contain scripts")
	}
	if !strings.Contains(body, `type="radio" name="preset" value="readonly" checked`) {
		t.Fatalf("consent page missing read-only action: %s", body)
	}
	resp, _ := oauthSubmitConsent(t, env, browser, params, csrf, "approve_readonly", nil, false)
	requireStatus(t, resp, http.StatusFound)
	tokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
	oauthAssertReadOnlyScope(t, tokens["scope"].(string))
	access := tokens["access_token"].(string)
	requireStatus(t, env.request(http.MethodGet, "/api/v1/hosts", nil, access, nil), http.StatusOK)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label": "readonly",
	}, access, nil), http.StatusForbidden)

	noRead := oauthAuthorizeValues(clientID, redirectURI, "hosts:delete", "no-read", challenge)
	csrf, _ = oauthConsentPage(t, env, browser, noRead, "admin@example.com", "supersecret")
	resp, body = oauthSubmitConsent(t, env, browser, noRead, csrf, "approve_readonly", nil, false)
	requireStatus(t, resp, http.StatusBadRequest)
	if !strings.Contains(body, "No read-only permissions were requested or available for this workspace.") {
		t.Fatalf("missing read-only error: %s", body)
	}
	if location := resp.Header.Get("Location"); location != "" {
		t.Fatalf("read-only rejection unexpectedly redirected to %q", location)
	}
}

func oauthExpectedOperatorPermissions() []string {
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

func oauthDestructivePermissions() []string {
	return []string{
		models.PermHostsDelete,
		models.PermHostsMove,
		models.PermHostsRotateToken,
		models.PermKeysManage,
		models.PermMembersManage,
		models.PermRolesManage,
		models.PermWorkspaceManage,
	}
}

func oauthScopeSet(scope string) map[string]bool {
	set := make(map[string]bool)
	for _, p := range strings.Fields(scope) {
		set[p] = true
	}
	return set
}

func oauthAssertOperatorScope(t *testing.T, scope string) {
	t.Helper()
	set := oauthScopeSet(scope)
	for _, p := range oauthExpectedOperatorPermissions() {
		if !set[p] {
			t.Fatalf("operator scope missing %q: %s", p, scope)
		}
	}
	for _, p := range oauthDestructivePermissions() {
		if set[p] {
			t.Fatalf("operator scope leaked destructive permission %q: %s", p, scope)
		}
	}
}

func oauthAssertSelectedPreset(t *testing.T, body, want string) {
	t.Helper()
	checked := regexp.MustCompile(`type="radio" name="preset" value="([^"]+)" checked`).FindAllStringSubmatch(body, -1)
	if len(checked) != 1 || checked[0][1] != want {
		t.Fatalf("checked presets = %v, want only %q", checked, want)
	}
}

func oauthAssertPresetConsentHTML(t *testing.T, body string) {
	t.Helper()
	oauthAssertSelectedPreset(t, body, "readonly")
	for _, want := range []string{
		`<svg width="34" height="30" viewBox="0 0 64 56"`,
		"<legend>Permission level</legend>",
		`<details class="perm-details">`,
		"<summary>Customize individual permissions",
		`name="perm_picker" value="1"`,
		`type="radio" name="preset" value="operator"`,
		`type="radio" name="preset" value="custom"`,
		oauthAuthorizeButton,
		`<button class="ghost" type="submit" name="decision" value="deny">Deny</button>`,
		"Fleet Operator",
		"Read-only Triage",
		"Recommended",
		"Custom permissions",
		"keys:manage",
		"Excludes",
		"managing users/roles/workspaces",
		"host deletion/moves",
		"admin or destructive scopes",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("consent page missing %q: %s", want, body)
		}
	}
	if strings.Count(body, `type="submit"`) != 2 || strings.Count(body, `name="preset"`) != 3 {
		t.Fatalf("expected three preset radios and only Authorize and Deny submit buttons")
	}
	rest := body
	for _, marker := range []string{"<form", `class="presets"`, "<details", "</details>", oauthAuthorizeButton, "</form>"} {
		var ok bool
		_, rest, ok = strings.Cut(rest, marker)
		if !ok {
			t.Fatalf("consent form missing or misplaced %q", marker)
		}
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("consent page must not contain scripts")
	}
}

func TestOAuthAuthorizeOperatorPreset(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
	verifier, challenge := oauthPKCE(t)
	params := oauthAuthorizeValues(clientID, redirectURI, "admin", "operator", challenge)
	browser := oauthBrowser(t)
	oauthSessionLogin(t, env, browser, "admin@example.com", "supersecret")

	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
	requireStatus(t, resp, http.StatusOK)
	csrf := oauthCSRF(t, body)
	oauthAssertCSP(t, resp, oauthConsentCSPValue)
	oauthAssertPresetConsentHTML(t, body)

	params.Set("preset", "operator")
	resp, _ = oauthSubmitConsent(t, env, browser, params, csrf, "approve", models.AllPermissions(), true)
	requireStatus(t, resp, http.StatusFound)
	tokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
	scope, _ := tokens["scope"].(string)
	oauthAssertOperatorScope(t, scope)
	if got := len(oauthScopeSet(scope)); got != len(oauthExpectedOperatorPermissions()) {
		t.Fatalf("operator scope has %d permissions, want %d: %s", got, len(oauthExpectedOperatorPermissions()), scope)
	}

	access := tokens["access_token"].(string)
	requireStatus(t, env.request(http.MethodGet, "/api/v1/hosts", nil, access, nil), http.StatusOK)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label": "operator",
	}, access, nil), http.StatusCreated)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "operator",
		"scopes": []string{"read"},
	}, access, nil), http.StatusForbidden)

	adminVerifier, adminChallenge := oauthPKCE(t)
	adminParams := oauthAuthorizeValues(clientID, redirectURI, "admin", "admin-approve", adminChallenge)
	csrf, body = oauthConsentPage(t, env, browser, adminParams, "", "")
	if !strings.Contains(body, "Custom permissions") || !strings.Contains(body, "admin or destructive scopes") {
		t.Fatalf("admin consent page missing custom permission description: %s", body)
	}
	resp, _ = oauthSubmitConsent(t, env, browser, adminParams, csrf, "approve", nil, false)
	requireStatus(t, resp, http.StatusFound)
	adminTokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, adminVerifier)
	if got := adminTokens["scope"]; got != "admin" {
		t.Fatalf("admin approve scope = %q, want admin", got)
	}
	requireStatus(t, env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "admin-approved",
		"scopes": []string{"read"},
	}, adminTokens["access_token"].(string), nil), http.StatusCreated)
}

func TestOAuthDeviceOperatorPreset(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	browser := oauthBrowser(t)
	oauthSessionLogin(t, env, browser, "admin@example.com", "supersecret")

	device := oauthStartDevice(t, env, "admin")
	userCode := device["user_code"].(string)
	deviceCode := device["device_code"].(string)

	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/device?user_code="+url.QueryEscape(userCode))
	requireStatus(t, resp, http.StatusOK)
	csrf := oauthCSRF(t, body)
	oauthAssertCSP(t, resp, oauthStrictCSPValue)
	oauthAssertPresetConsentHTML(t, body)

	resp, body = oauthSubmitDevice(t, env, browser, userCode, csrf, "approve_operator", nil, false)
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Device approved") {
		t.Fatalf("unexpected device approval page: %s", body)
	}
	tokens := oauthExchangeDevice(t, env, deviceCode)
	scope, _ := tokens["scope"].(string)
	oauthAssertOperatorScope(t, scope)
	if got := len(oauthScopeSet(scope)); got != len(oauthExpectedOperatorPermissions()) {
		t.Fatalf("device operator scope has %d permissions, want %d: %s", got, len(oauthExpectedOperatorPermissions()), scope)
	}
	access := tokens["access_token"].(string)
	requireStatus(t, env.request(http.MethodGet, "/api/v1/hosts", nil, access, nil), http.StatusOK)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label": "device-operator",
	}, access, nil), http.StatusCreated)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "device-operator",
		"scopes": []string{"read"},
	}, access, nil), http.StatusForbidden)
}

func TestOAuthOperatorPresetRespectsRBAC(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
	verifier, challenge := oauthPKCE(t)

	t.Run("member gets only granted operational scopes", func(t *testing.T) {
		env.seedWorkspaceUserWithPassword(t, models.DefaultWorkspaceID, "operator@example.com", models.SystemRoleMember, "memberpass123")
		browser := oauthBrowser(t)
		oauthSessionLogin(t, env, browser, "operator@example.com", "memberpass123")
		params := oauthAuthorizeValues(clientID, redirectURI, "admin", "member-operator", challenge)

		csrf, body := oauthConsentPage(t, env, browser, params, "", "")
		if !strings.Contains(body, `type="radio" name="preset" value="operator"`) {
			t.Fatalf("member consent page missing operator preset: %s", body)
		}
		for _, want := range []string{"Fleet Operator", "Excludes", "keys:manage", "Custom permissions", "admin or destructive scopes"} {
			if !strings.Contains(body, want) {
				t.Fatalf("member consent page missing preset description %q: %s", want, body)
			}
		}
		resp, _ := oauthSubmitConsent(t, env, browser, params, csrf, "approve_operator", nil, false)
		requireStatus(t, resp, http.StatusFound)
		tokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
		set := oauthScopeSet(tokens["scope"].(string))
		for _, p := range []string{models.PermHostsRead, models.PermHostsEnroll, models.PermFindingsSuppress, models.PermComplianceExport} {
			if !set[p] {
				t.Fatalf("member operator scope missing %q: %s", p, tokens["scope"])
			}
		}
		for _, p := range []string{models.PermAlertsWrite, models.PermCompliancePolicy, models.PermKeysManage} {
			if set[p] {
				t.Fatalf("member operator scope escalated to %q: %s", p, tokens["scope"])
			}
		}
	})

	t.Run("viewer cannot escalate and sees no operator preset", func(t *testing.T) {
		env.seedWorkspaceUserWithPassword(t, models.DefaultWorkspaceID, "viewer-operator@example.com", models.SystemRoleViewer, "viewerpass123")
		browser := oauthBrowser(t)
		oauthSessionLogin(t, env, browser, "viewer-operator@example.com", "viewerpass123")
		params := oauthAuthorizeValues(clientID, redirectURI, "admin", "viewer-operator", challenge)

		csrf, body := oauthConsentPage(t, env, browser, params, "", "")
		if strings.Contains(body, `type="radio" name="preset" value="operator"`) {
			t.Fatalf("viewer consent page should not offer the operator preset: %s", body)
		}
		if strings.Contains(body, "Fleet Operator") {
			t.Fatalf("viewer consent page should not render the Fleet Operator description: %s", body)
		}
		if !strings.Contains(body, "Read-only Triage") || !strings.Contains(body, "Custom permissions") {
			t.Fatalf("viewer consent page missing available preset descriptions: %s", body)
		}
		if strings.Contains(strings.ToLower(body), "<script") {
			t.Fatalf("viewer consent page must not contain scripts")
		}
		resp, _ := oauthSubmitConsent(t, env, browser, params, csrf, "approve_operator", nil, false)
		requireStatus(t, resp, http.StatusFound)
		tokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
		set := oauthScopeSet(tokens["scope"].(string))
		for _, p := range []string{models.PermHostsEnroll, models.PermFindingsSuppress, models.PermAlertsWrite, models.PermCompliancePolicy} {
			if set[p] {
				t.Fatalf("viewer operator scope escalated to %q: %s", p, tokens["scope"])
			}
		}
		if !set[models.PermHostsRead] {
			t.Fatalf("viewer operator scope missing read baseline: %s", tokens["scope"])
		}
	})

	t.Run("operator preset fails closed without overlap", func(t *testing.T) {
		browser := oauthBrowser(t)
		oauthSessionLogin(t, env, browser, "admin@example.com", "supersecret")
		params := oauthAuthorizeValues(clientID, redirectURI, "hosts:delete", "operator-no-overlap", challenge)

		csrf, _ := oauthConsentPage(t, env, browser, params, "", "")
		resp, body := oauthSubmitConsent(t, env, browser, params, csrf, "approve_operator", nil, false)
		requireStatus(t, resp, http.StatusBadRequest)
		if !strings.Contains(body, "No operator permissions were requested or available for this workspace.") {
			t.Fatalf("missing operator fail-closed error: %s", body)
		}
		if location := resp.Header.Get("Location"); location != "" {
			t.Fatalf("operator fail-closed unexpectedly redirected to %q", location)
		}
	})
}

func TestOAuthPresetValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirect := "https://client.example/cb"
	clientID := oauthRegisterClient(t, env, redirect)["client_id"].(string)
	browser := oauthBrowser(t)
	oauthSessionLogin(t, env, browser, "admin@example.com", "supersecret")

	for _, path := range []string{"/oauth/authorize", "/oauth/device/approve"} {
		t.Run(path, func(t *testing.T) {
			verifier, challenge := oauthPKCE(t)
			form := oauthAuthorizeValues(clientID, redirect, "admin", "preset", challenge)
			var csrf, deviceCode string
			csp := oauthConsentCSPValue
			if path == "/oauth/device/approve" {
				device := oauthStartDevice(t, env, "admin")
				deviceCode = device["device_code"].(string)
				userCode := device["user_code"].(string)
				csrf, _ = oauthDeviceConsent(t, env, browser, userCode)
				form = url.Values{"user_code": {userCode}}
				csp = oauthStrictCSPValue
			} else {
				csrf, _ = oauthConsentPage(t, env, browser, form, "", "")
			}
			form.Set("csrf_token", csrf)
			form.Set("decision", "approve")
			form.Set("perm_picker", "1")
			form.Set("perm", "keys:manage")
			form.Set("preset", "invalid")
			resp, body := oauthPostForm(t, browser, env.server.URL+path, form)
			requireStatus(t, resp, http.StatusBadRequest)
			oauthAssertCSP(t, resp, csp)
			if resp.Header.Get("Location") != "" || !strings.Contains(body, "Select a valid permission level to authorize, or click Deny.") {
				t.Fatal("unknown preset must be rejected even with a valid checkbox")
			}

			form.Set("csrf_token", oauthCSRF(t, body))
			form.Set("preset", " Operator ")
			form.Set("workspace_id", "missing-workspace")
			resp, body = oauthPostForm(t, browser, env.server.URL+path, form)
			requireStatus(t, resp, http.StatusForbidden)
			oauthAssertSelectedPreset(t, body, "operator")
			if !strings.Contains(body, `name="perm" value="keys:manage" checked`) || strings.Contains(body, `name="perm" value="hosts:read" checked`) {
				t.Fatal("validation should preserve custom checkboxes independently of the preset")
			}

			form.Set("csrf_token", oauthCSRF(t, body))
			form.Del("workspace_id")
			resp, _ = oauthPostForm(t, browser, env.server.URL+path, form)
			var tokens map[string]any
			if deviceCode != "" {
				requireStatus(t, resp, http.StatusOK)
				tokens = oauthExchangeDevice(t, env, deviceCode)
			} else {
				tokens = oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirect, clientID, verifier)
			}
			oauthAssertOperatorScope(t, tokens["scope"].(string))
		})
	}
}

func TestOAuthAuthorizeEmptyPermissionSelectionRejected(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
	_, challenge := oauthPKCE(t)
	params := oauthAuthorizeValues(clientID, redirectURI, "read", "empty", challenge)
	browser := oauthBrowser(t)

	csrf, _ := oauthConsentPage(t, env, browser, params, "admin@example.com", "supersecret")
	params.Set("preset", "custom")
	resp, body := oauthSubmitConsent(t, env, browser, params, csrf, "approve", nil, true)
	requireStatus(t, resp, http.StatusBadRequest)
	oauthAssertSelectedPreset(t, body, "custom")
	if !strings.Contains(body, "Select at least one permission to authorize, or click Deny.") {
		t.Fatalf("missing empty-selection error: %s", body)
	}
	if location := resp.Header.Get("Location"); location != "" {
		t.Fatalf("empty selection unexpectedly redirected to %q", location)
	}
}

func TestOAuthPermissionEscalationStripped(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	redirectURI := "http://127.0.0.1:9999/cb"
	clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
	verifier, challenge := oauthPKCE(t)

	t.Run("admin outside requested scope", func(t *testing.T) {
		params := oauthAuthorizeValues(clientID, redirectURI, "read", "escalate-admin", challenge)
		browser := oauthBrowser(t)
		csrf, _ := oauthConsentPage(t, env, browser, params, "admin@example.com", "supersecret")
		resp, _ := oauthSubmitConsent(t, env, browser, params, csrf, "approve", []string{"hosts:read", "hosts:delete", "workspace:manage"}, true)
		requireStatus(t, resp, http.StatusFound)
		tokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
		if got := tokens["scope"].(string); got != "hosts:read" {
			t.Fatalf("escalation scope = %q, want %q", got, "hosts:read")
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
			"label": "escalated",
		}, tokens["access_token"].(string), nil), http.StatusForbidden)
	})

	t.Run("viewer cannot self-elevate", func(t *testing.T) {
		env.seedWorkspaceUserWithPassword(t, models.DefaultWorkspaceID, "viewer2@example.com", models.SystemRoleViewer, "viewerpass123")
		browser := oauthBrowser(t)
		oauthSessionLogin(t, env, browser, "viewer2@example.com", "viewerpass123")
		params := oauthAuthorizeValues(clientID, redirectURI, "admin", "escalate-viewer", challenge)
		csrf, _ := oauthConsentPage(t, env, browser, params, "", "")
		resp, _ := oauthSubmitConsent(t, env, browser, params, csrf, "approve", []string{"hosts:read", "workspace:manage", "roles:manage"}, true)
		requireStatus(t, resp, http.StatusFound)
		tokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
		if got := tokens["scope"].(string); got != "hosts:read" {
			t.Fatalf("viewer escalation scope = %q, want %q", got, "hosts:read")
		}
		requireStatus(t, env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
			"name":   "escalated",
			"scopes": []string{"admin"},
		}, tokens["access_token"].(string), nil), http.StatusForbidden)
	})

	t.Run("legacy approve with zero RBAC overlap fails closed", func(t *testing.T) {
		env.seedWorkspaceUserWithPassword(t, models.DefaultWorkspaceID, "viewer3@example.com", models.SystemRoleViewer, "viewerpass123")
		browser := oauthBrowser(t)
		oauthSessionLogin(t, env, browser, "viewer3@example.com", "viewerpass123")
		params := oauthAuthorizeValues(clientID, redirectURI, "hosts:delete", "no-overlap", challenge)
		csrf, _ := oauthConsentPage(t, env, browser, params, "", "")
		resp, body := oauthSubmitConsent(t, env, browser, params, csrf, "approve", nil, false)
		requireStatus(t, resp, http.StatusBadRequest)
		if !strings.Contains(body, "do not have any of the requested permissions") {
			t.Fatalf("expected fail-closed no-overlap error, got: %s", body)
		}
		if location := resp.Header.Get("Location"); location != "" {
			t.Fatalf("zero-overlap legacy approve unexpectedly redirected to %q", location)
		}
	})
}

func TestOAuthDevicePermissionDownscoping(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	browser := oauthBrowser(t)
	oauthSessionLogin(t, env, browser, "admin@example.com", "supersecret")

	device := oauthStartDevice(t, env, "read")
	userCode := device["user_code"].(string)
	deviceCode := device["device_code"].(string)
	csrf, body := oauthDeviceConsent(t, env, browser, userCode)
	for _, want := range []string{"Read &amp; Inventory", `name="perm_picker" value="1"`, `name="perm"`, oauthAuthorizeButton, "Read-only"} {
		if !strings.Contains(body, want) {
			t.Fatalf("device page missing %q: %s", want, body)
		}
	}

	resp, body := oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", url.Values{
		"user_code": {userCode}, "csrf_token": {csrf}, "decision": {"approve"},
		"preset": {"custom"}, "perm_picker": {"1"}, "perm": {"hosts:read"},
	})
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Device approved") {
		t.Fatalf("unexpected device approval page: %s", body)
	}
	tokens := oauthExchangeDevice(t, env, deviceCode)
	if got := tokens["scope"].(string); got != "hosts:read" {
		t.Fatalf("device downscoped scope = %q, want %q", got, "hosts:read")
	}
	access := tokens["access_token"].(string)
	requireStatus(t, env.request(http.MethodGet, "/api/v1/hosts", nil, access, nil), http.StatusOK)
	requireStatus(t, env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label": "device-downscoped",
	}, access, nil), http.StatusForbidden)
}

func TestOAuthDeviceReadOnlyAndEmptySelection(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	browser := oauthBrowser(t)
	oauthSessionLogin(t, env, browser, "admin@example.com", "supersecret")

	readOnly := oauthStartDevice(t, env, "admin")
	readOnlyCode := readOnly["device_code"].(string)
	readOnlyUserCode := readOnly["user_code"].(string)
	csrf, _ := oauthDeviceConsent(t, env, browser, readOnlyUserCode)
	resp, body := oauthSubmitDevice(t, env, browser, readOnlyUserCode, csrf, "approve_readonly", nil, false)
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Device approved") {
		t.Fatalf("unexpected read-only device page: %s", body)
	}
	tokens := oauthExchangeDevice(t, env, readOnlyCode)
	oauthAssertReadOnlyScope(t, tokens["scope"].(string))
	requireStatus(t, env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label": "device-readonly",
	}, tokens["access_token"].(string), nil), http.StatusForbidden)

	noRead := oauthStartDevice(t, env, "hosts:delete")
	noReadCode := noRead["device_code"].(string)
	noReadUserCode := noRead["user_code"].(string)
	csrf, _ = oauthDeviceConsent(t, env, browser, noReadUserCode)
	resp, body = oauthSubmitDevice(t, env, browser, noReadUserCode, csrf, "approve_readonly", nil, false)
	requireStatus(t, resp, http.StatusBadRequest)
	if !strings.Contains(body, "No read-only permissions were requested or available for this workspace.") {
		t.Fatalf("missing device read-only error: %s", body)
	}
	resp, pending := oauthTokenRequest(t, env, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {noReadCode},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if pending["error"] != "authorization_pending" {
		t.Fatalf("device with no read-only perms was approved: %+v", pending)
	}

	empty := oauthStartDevice(t, env, "read")
	emptyCode := empty["device_code"].(string)
	emptyUserCode := empty["user_code"].(string)
	csrf, _ = oauthDeviceConsent(t, env, browser, emptyUserCode)
	resp, body = oauthSubmitDevice(t, env, browser, emptyUserCode, csrf, "approve", nil, true)
	requireStatus(t, resp, http.StatusBadRequest)
	if !strings.Contains(body, "Select at least one permission to authorize, or click Deny.") {
		t.Fatalf("missing device empty-selection error: %s", body)
	}
	resp, pending = oauthTokenRequest(t, env, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {emptyCode},
	})
	requireStatus(t, resp, http.StatusBadRequest)
	if pending["error"] != "authorization_pending" {
		t.Fatalf("device with empty selection was approved: %+v", pending)
	}
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// --- OIDC SSO end-to-end tests (mock identity provider) ---

const oidcTestClientID = "vulnfrog-oidc-test-client"
const oidcTestClientSecret = "oidc-test-client-secret-value"

type oidcMockAuthRequest struct {
	ClientID      string
	RedirectURI   string
	State         string
	Nonce         string
	CodeChallenge string
}

type oidcMockIdP struct {
	t           *testing.T
	srv         *httptest.Server
	key         *rsa.PrivateKey
	kid         string
	clientID    string
	mu          sync.Mutex
	codes       map[string]oidcMockAuthRequest
	email       string
	verified    bool
	sub         string
	name        string
	lastIDToken string
}

var testRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("generate test RSA key: %v", err))
	}
	return key
})

func nextTestRSAKey() *rsa.PrivateKey {
	return testRSAKey()
}

func newOIDCMockIdP(t *testing.T, clientID string) *oidcMockIdP {
	t.Helper()
	m := &oidcMockIdP{
		t:        t,
		key:      nextTestRSAKey(),
		kid:      "test-key-1",
		clientID: clientID,
		codes:    make(map[string]oidcMockAuthRequest),
		email:    "sso@example.com",
		verified: true,
		sub:      "oidc-subject-123",
		name:     "SSO Test User",
	}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *oidcMockIdP) setIdentity(email string, verified bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.email = email
	m.verified = verified
}

func (m *oidcMockIdP) tlsConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(m.srv.Certificate())
	cfg := netutil.ClientTLSConfig()
	cfg.RootCAs = pool
	return cfg
}

func (m *oidcMockIdP) httpClient() *http.Client {
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: m.tlsConfig()},
	}
}

func (m *oidcMockIdP) browserClient() *http.Client {
	client := &http.Client{
		Jar:       mustCookieJar(m.t),
		Transport: &http.Transport{TLSClientConfig: m.tlsConfig()},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client
}

func mustCookieJar(t *testing.T) http.CookieJar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return jar
}

func (m *oidcMockIdP) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		oidcWriteJSON(w, map[string]any{
			"issuer":                 m.srv.URL,
			"authorization_endpoint": m.srv.URL + "/authorize",
			"token_endpoint":         m.srv.URL + "/token",
			"jwks_uri":               m.srv.URL + "/jwks",
		})
	case "/jwks":
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(m.key.E)).Bytes())
		oidcWriteJSON(w, map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": m.kid,
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(m.key.N.Bytes()),
				"e":   e,
			}},
		})
	case "/authorize":
		q := r.URL.Query()
		code := "oidc-code-" + randomOIDCTestString(m.t)
		m.mu.Lock()
		m.codes[code] = oidcMockAuthRequest{
			ClientID:      q.Get("client_id"),
			RedirectURI:   q.Get("redirect_uri"),
			State:         q.Get("state"),
			Nonce:         q.Get("nonce"),
			CodeChallenge: q.Get("code_challenge"),
		}
		m.mu.Unlock()
		redirect, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}
		values := redirect.Query()
		values.Set("code", code)
		values.Set("state", q.Get("state"))
		redirect.RawQuery = values.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusFound)
	case "/token":
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		code := r.PostForm.Get("code")
		m.mu.Lock()
		req, ok := m.codes[code]
		delete(m.codes, code)
		email, verified, sub, name := m.email, m.verified, m.sub, m.name
		m.mu.Unlock()
		if !ok {
			oidcWriteJSON(w, map[string]any{"error": "invalid_grant"})
			return
		}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != req.CodeChallenge {
			oidcWriteJSON(w, map[string]any{"error": "invalid_grant", "error_description": "pkce mismatch"})
			return
		}
		claims := map[string]any{
			"iss":            m.srv.URL,
			"sub":            sub,
			"aud":            m.clientID,
			"exp":            time.Now().Add(5 * time.Minute).Unix(),
			"iat":            time.Now().Add(-time.Minute).Unix(),
			"nonce":          req.Nonce,
			"email":          email,
			"email_verified": verified,
			"name":           name,
		}
		token := m.signJWT(claims)
		m.mu.Lock()
		m.lastIDToken = token
		m.mu.Unlock()
		oidcWriteJSON(w, map[string]any{
			"access_token": "mock-access-token-value",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     token,
		})
	default:
		http.NotFound(w, r)
	}
}

func (m *oidcMockIdP) signJWT(claims map[string]any) string {
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": m.kid})
	payload, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, digest[:])
	if err != nil {
		m.t.Fatalf("sign id token: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func oidcWriteJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func randomOIDCTestString(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate random string: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

type oidcTestEnv struct {
	*testEnv
	idp      *oidcMockIdP
	logStore *logstore.ParquetStore
}

func newOIDCTestEnv(t *testing.T, mutate func(*auth.OIDCConfig)) *oidcTestEnv {
	t.Helper()
	idp := newOIDCMockIdP(t, oidcTestClientID)
	cfg := auth.OIDCConfig{
		DisplayName:       "Acme SSO",
		IssuerURL:         idp.srv.URL,
		ClientID:          oidcTestClientID,
		ClientSecret:      oidcTestClientSecret,
		DefaultRole:       "member",
		AutoProvision:     true,
		AllowInsecureHTTP: true,
		HTTPClient:        idp.httpClient(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	oidcClient, err := auth.NewOIDCClient(cfg)
	if err != nil {
		t.Fatalf("create OIDC client: %v", err)
	}

	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	logStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "",
		LogStore:           logStore,
		OIDC:               oidcClient,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	return &oidcTestEnv{
		testEnv: &testEnv{
			t:      t,
			server: ts,
			client: idp.browserClient(),
			store:  st,
			auth:   a,
		},
		idp:      idp,
		logStore: logStore,
	}
}

func (e *oidcTestEnv) beginLogin(t *testing.T, browser *http.Client, returnTo string) (string, string) {
	t.Helper()
	resp, body := oauthGet(t, browser, e.server.URL+"/auth/oidc/login?return_to="+url.QueryEscape(returnTo))
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("oidc login status = %d: %s", resp.StatusCode, body)
	}
	authURL := resp.Header.Get("Location")
	if !strings.HasPrefix(authURL, e.idp.srv.URL+"/authorize") {
		t.Fatalf("oidc login redirected to %q", authURL)
	}
	txCookie := ""
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "vf_oidc_tx" {
			txCookie = cookie.Value
		}
	}
	if txCookie == "" {
		t.Fatalf("oidc login did not set vf_oidc_tx cookie")
	}
	return authURL, txCookie
}

func (e *oidcTestEnv) idpAuthorize(t *testing.T, browser *http.Client, authURL string) string {
	t.Helper()
	resp, body := oauthGet(t, browser, authURL)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("idp authorize status = %d: %s", resp.StatusCode, body)
	}
	return resp.Header.Get("Location")
}

func (e *oidcTestEnv) commitLogin(t *testing.T, browser *http.Client, callbackURL string) (*http.Response, string) {
	t.Helper()
	return oauthGet(t, browser, callbackURL)
}

func (e *oidcTestEnv) login(t *testing.T, browser *http.Client, returnTo string) (*http.Response, string) {
	t.Helper()
	authURL, _ := e.beginLogin(t, browser, returnTo)
	callbackURL := e.idpAuthorize(t, browser, authURL)
	return e.commitLogin(t, browser, callbackURL)
}

func (e *oidcTestEnv) auditEvents(t *testing.T, category string) []models.SecurityLogEvent {
	t.Helper()
	result, err := e.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{
		Source:   "audit",
		Category: category,
		Limit:    100,
	})
	if err != nil {
		t.Fatalf("query audit events %q: %v", category, err)
	}
	return result.Events
}

func oidcAuthorizeParams(clientID, redirectURI, scope, state, challenge string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
}

func oidcRequestWithCookie(t *testing.T, client *http.Client, rawURL, cookieValue string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("build callback request: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: "vf_oidc_tx", Value: cookieValue})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("callback request: %v", err)
	}
	return resp, oauthReadBody(t, resp)
}

func oidcTestLocationPath(t *testing.T, location string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse location %q: %v", location, err)
	}
	return u.RequestURI()
}

func TestOIDCSSOLoginResumesAuthorizeAndDeviceFlows(t *testing.T) {
	t.Parallel()
	env := newOIDCTestEnv(t, nil)

	client := oauthRegisterClient(t, env.testEnv, "http://127.0.0.1:9876/callback")
	clientID := client["client_id"].(string)
	verifier, challenge := oauthPKCE(t)
	params := oidcAuthorizeParams(clientID, "http://127.0.0.1:9876/callback", "read", "state-authorize", challenge)
	authorizePath := "/oauth/authorize?" + params.Encode()

	browser := env.idp.browserClient()
	resp, body := oauthGet(t, browser, env.server.URL+authorizePath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize GET status = %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "Continue with Acme SSO") {
		t.Fatalf("login page missing SSO button: %s", body)
	}
	if !strings.Contains(body, `/auth/oidc/login?return_to=`) {
		t.Fatalf("login page missing OIDC login link: %s", body)
	}

	resp, body = env.login(t, browser, authorizePath)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("oidc callback status = %d: %s", resp.StatusCode, body)
	}
	if got := oidcTestLocationPath(t, resp.Header.Get("Location")); got != authorizePath {
		t.Fatalf("oidc callback redirected to %q, want %q", got, authorizePath)
	}

	resp, body = oauthGet(t, browser, env.server.URL+authorizePath)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, oauthAuthorizeButton) {
		t.Fatalf("authorize after SSO status = %d, body = %s", resp.StatusCode, body)
	}
	csrf := oauthCSRF(t, body)
	form := url.Values{}
	for key, values := range params {
		form[key] = append([]string(nil), values...)
	}
	form.Set("csrf_token", csrf)
	form.Set("decision", "approve")
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", form)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize approve status = %d: %s", resp.StatusCode, body)
	}
	code := ""
	if u, err := url.Parse(resp.Header.Get("Location")); err == nil {
		code = u.Query().Get("code")
	}
	if code == "" {
		t.Fatalf("authorize approval missing code: %q", resp.Header.Get("Location"))
	}
	tokenResp, tokens := oauthTokenRequest(t, env.testEnv, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:9876/callback"},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	requireStatus(t, tokenResp, http.StatusOK)
	if tokens["access_token"] == "" {
		t.Fatalf("token exchange missing access token: %+v", tokens)
	}

	deviceResp, rawDevice := env.rawRequest(http.MethodPost, "/oauth/device", map[string]any{
		"client_id": clientID,
		"scope":     "read",
	}, "")
	requireStatus(t, deviceResp, http.StatusOK)
	var device map[string]any
	if err := json.Unmarshal(rawDevice, &device); err != nil {
		t.Fatalf("decode device response: %v", err)
	}
	userCode, _ := device["user_code"].(string)
	if userCode == "" {
		t.Fatalf("device response missing user_code: %s", rawDevice)
	}

	deviceBrowser := env.idp.browserClient()
	deviceReturn := "/oauth/device?user_code=" + url.QueryEscape(userCode)
	resp, body = env.login(t, deviceBrowser, deviceReturn)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("device oidc callback status = %d: %s", resp.StatusCode, body)
	}
	if got := oidcTestLocationPath(t, resp.Header.Get("Location")); got != deviceReturn {
		t.Fatalf("device oidc redirect = %q, want %q", got, deviceReturn)
	}

	resp, body = oauthGet(t, deviceBrowser, env.server.URL+deviceReturn)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device page status = %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "sso@example.com") || !strings.Contains(body, oauthAuthorizeButton) {
		t.Fatalf("device page not signed in via SSO: %s", body)
	}
	csrf = oauthCSRF(t, body)
	resp, body = oauthPostForm(t, deviceBrowser, env.server.URL+"/oauth/device/approve", url.Values{
		"csrf_token": {csrf},
		"user_code":  {userCode},
		"decision":   {"approve"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Device approved") {
		t.Fatalf("device approve status = %d: %s", resp.StatusCode, body)
	}

	events := env.auditEvents(t, "auth.sso.login")
	if len(events) < 2 {
		t.Fatalf("expected at least 2 auth.sso.login events, got %d", len(events))
	}
	provisioned := false
	for _, event := range events {
		if event.Source != "audit" || event.Process != "oidc" || event.Hostname != "server" {
			t.Fatalf("unexpected SSO audit event: %+v", event)
		}
		if event.Actor != "sso@example.com" {
			t.Fatalf("audit actor = %q", event.Actor)
		}
		if event.Fields["transport"] != "oidc" || event.Fields["outcome"] != "success" {
			t.Fatalf("unexpected SSO audit fields: %+v", event.Fields)
		}
		if event.Fields["issuer"] != env.idp.srv.URL || event.Fields["subject"] != "oidc-subject-123" {
			t.Fatalf("missing identity fields: %+v", event.Fields)
		}
		if event.Fields["role"] != "member" {
			t.Fatalf("missing role field: %+v", event.Fields)
		}
		if event.Fields["provisioned"] == "true" {
			provisioned = true
		}
	}
	if !provisioned {
		t.Fatalf("expected at least one event with provisioned=true")
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	for _, secret := range []string{oidcTestClientSecret, "mock-access-token-value", env.idp.lastIDToken} {
		if secret != "" && strings.Contains(string(encoded), secret) {
			t.Fatalf("audit events leaked secret %q", secret)
		}
	}
}

func TestOIDCOpenRedirectReturnToBlocked(t *testing.T) {
	t.Parallel()
	env := newOIDCTestEnv(t, nil)
	browser := env.idp.browserClient()
	for _, returnTo := range []string{"//evil.com", "https://evil.com", `/\evil.com`, "javascript:alert(1)", "/%5cevil.com", "/%00", "/%0d%0a"} {
		resp, body := oauthGet(t, browser, env.server.URL+"/auth/oidc/login?return_to="+url.QueryEscape(returnTo))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("return_to %q status = %d, want 400: %s", returnTo, resp.StatusCode, body)
		}
		if !strings.Contains(body, "Invalid redirect") {
			t.Fatalf("return_to %q missing rejection message: %s", returnTo, body)
		}
		if location := resp.Header.Get("Location"); location != "" {
			t.Fatalf("return_to %q unexpectedly redirected to %q", returnTo, location)
		}
	}
	resp, body := oauthGet(t, browser, env.server.URL+"/auth/oidc/login?return_to=%2F")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("valid return_to status = %d: %s", resp.StatusCode, body)
	}
}

func TestOIDCStateAndTransactionCookieValidation(t *testing.T) {
	t.Parallel()
	env := newOIDCTestEnv(t, nil)
	browser := env.idp.browserClient()

	authURL, _ := env.beginLogin(t, browser, "/")
	callbackURL := env.idpAuthorize(t, browser, authURL)
	tampered, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatalf("parse callback: %v", err)
	}
	values := tampered.Query()
	values.Set("state", "wrong-state")
	tampered.RawQuery = values.Encode()
	resp, body := oauthGet(t, browser, tampered.String())
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong state status = %d, want 401: %s", resp.StatusCode, body)
	}

	authURL, _ = env.beginLogin(t, browser, "/")
	callbackURL = env.idpAuthorize(t, browser, authURL)
	noCookieClient := &http.Client{Transport: &http.Transport{TLSClientConfig: env.idp.tlsConfig()}}
	resp, body = oauthGet(t, noCookieClient, callbackURL)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing tx cookie status = %d, want 401: %s", resp.StatusCode, body)
	}

	rawClient := &http.Client{Transport: &http.Transport{TLSClientConfig: env.idp.tlsConfig()}}
	resp, body = oidcRequestWithCookie(t, rawClient, callbackURL, "tampered-cookie-value")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered tx cookie status = %d, want 401: %s", resp.StatusCode, body)
	}

	authURL, txCookie := env.beginLogin(t, browser, "/")
	callbackURL = env.idpAuthorize(t, browser, authURL)
	resp, body = env.commitLogin(t, browser, callbackURL)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("initial oidc login status = %d: %s", resp.StatusCode, body)
	}
	replayClient := &http.Client{Transport: &http.Transport{TLSClientConfig: env.idp.tlsConfig()}}
	resp, body = oidcRequestWithCookie(t, replayClient, callbackURL, txCookie)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed tx cookie status = %d, want 401: %s", resp.StatusCode, body)
	}

	events := env.auditEvents(t, "auth.sso.denied")
	if len(events) < 4 {
		t.Fatalf("expected at least 4 denied audit events, got %d", len(events))
	}
	for _, event := range events {
		if event.Fields["reason"] != "invalid_state" || event.Fields["outcome"] != "denied" {
			t.Fatalf("unexpected denied audit event: %+v", event)
		}
		if event.Severity != models.SeverityMedium {
			t.Fatalf("denied audit severity = %q", event.Severity)
		}
		if event.Actor != "anonymous" {
			t.Fatalf("denied audit actor = %q", event.Actor)
		}
	}
}

func TestOIDCDomainAndAutoProvisionDenials(t *testing.T) {
	t.Parallel()
	t.Run("domain not allowed", func(t *testing.T) {
		env := newOIDCTestEnv(t, func(cfg *auth.OIDCConfig) {
			cfg.AllowedDomains = []string{"allowed.example"}
		})
		env.idp.setIdentity("user@evil.example", true)
		browser := env.idp.browserClient()
		resp, body := env.login(t, browser, "/")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("domain denial status = %d, want 403: %s", resp.StatusCode, body)
		}
		events := env.auditEvents(t, "auth.sso.denied")
		if len(events) == 0 {
			t.Fatalf("expected auth.sso.denied audit event")
		}
		event := events[0]
		if event.Fields["reason"] != "domain_not_allowed" {
			t.Fatalf("denial reason = %q", event.Fields["reason"])
		}
		if event.Fields["email"] != "user@evil.example" || event.Fields["subject"] != "oidc-subject-123" {
			t.Fatalf("denial event missing identity: %+v", event.Fields)
		}
	})

	t.Run("auto provision disabled", func(t *testing.T) {
		env := newOIDCTestEnv(t, func(cfg *auth.OIDCConfig) {
			cfg.AutoProvision = false
		})
		browser := env.idp.browserClient()
		resp, body := env.login(t, browser, "/")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("provision denial status = %d, want 403: %s", resp.StatusCode, body)
		}
		events := env.auditEvents(t, "auth.sso.denied")
		if len(events) == 0 {
			t.Fatalf("expected auth.sso.denied audit event")
		}
		if got := events[0].Fields["reason"]; got != "user_not_provisioned" {
			t.Fatalf("denial reason = %q", got)
		}
	})
}

func TestOIDCDisablePasswordLogin(t *testing.T) {
	t.Parallel()
	env := newOIDCTestEnv(t, func(cfg *auth.OIDCConfig) {
		cfg.DisablePasswordLogin = true
	})
	client := oauthRegisterClient(t, env.testEnv, "http://127.0.0.1:9877/callback")
	clientID := client["client_id"].(string)
	_, challenge := oauthPKCE(t)
	params := oidcAuthorizeParams(clientID, "http://127.0.0.1:9877/callback", "read", "state-disabled", challenge)
	authorizePath := "/oauth/authorize?" + params.Encode()

	browser := env.idp.browserClient()
	resp, body := oauthGet(t, browser, env.server.URL+authorizePath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize GET status = %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "Continue with Acme SSO") {
		t.Fatalf("SSO-only page missing SSO button: %s", body)
	}
	if strings.Contains(body, `type="password"`) || strings.Contains(body, `name="password"`) {
		t.Fatalf("SSO-only page still renders password form: %s", body)
	}

	loginForm := url.Values{}
	for key, values := range params {
		loginForm[key] = append([]string(nil), values...)
	}
	loginForm.Set("action", "login")
	loginForm.Set("email", "sso@example.com")
	loginForm.Set("password", "irrelevant")
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", loginForm)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "Password login is disabled; use SSO.") {
		t.Fatalf("password authorize status = %d: %s", resp.StatusCode, body)
	}

	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", url.Values{
		"user_code": {"ABCD-EFGH"},
		"decision":  {"approve"},
	})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "Password login is disabled; use SSO.") {
		t.Fatalf("password device approve status = %d: %s", resp.StatusCode, body)
	}

	resp = env.request(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    "sso@example.com",
		"password": "irrelevant",
	}, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("password api login status = %d, want 403", resp.StatusCode)
	}
	resp = env.request(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"email":    "attacker@example.com",
		"password": "password1234",
	}, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("password api setup status = %d, want 403", resp.StatusCode)
	}

	resp, body = env.login(t, browser, authorizePath)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("SSO login status = %d: %s", resp.StatusCode, body)
	}
	resp, body = oauthGet(t, browser, env.server.URL+authorizePath)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, oauthAuthorizeButton) {
		t.Fatalf("consent after SSO status = %d: %s", resp.StatusCode, body)
	}
	form := url.Values{}
	for key, values := range params {
		form[key] = append([]string(nil), values...)
	}
	form.Set("csrf_token", oauthCSRF(t, body))
	form.Set("decision", "approve")
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", form)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("SSO session authorize approve status = %d: %s", resp.StatusCode, body)
	}

	_, rawDevice := env.rawRequest(http.MethodPost, "/oauth/device", map[string]any{
		"client_id": clientID,
		"scope":     "read",
	}, "")
	var device map[string]any
	if err := json.Unmarshal(rawDevice, &device); err != nil {
		t.Fatalf("decode device response: %v", err)
	}
	userCode, _ := device["user_code"].(string)
	if userCode == "" {
		t.Fatalf("device response missing user_code: %s", rawDevice)
	}
	deviceBrowser := env.idp.browserClient()
	devicePath := "/oauth/device?user_code=" + url.QueryEscape(userCode)
	resp, body = env.login(t, deviceBrowser, devicePath)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("device SSO login status = %d: %s", resp.StatusCode, body)
	}
	resp, body = oauthGet(t, deviceBrowser, env.server.URL+devicePath)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "sso@example.com") {
		t.Fatalf("device page after SSO status = %d: %s", resp.StatusCode, body)
	}
	resp, body = oauthPostForm(t, deviceBrowser, env.server.URL+"/oauth/device/approve", url.Values{
		"csrf_token": {oauthCSRF(t, body)},
		"user_code":  {userCode},
		"decision":   {"approve"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Device approved") {
		t.Fatalf("device approve after SSO status = %d: %s", resp.StatusCode, body)
	}
}

func TestOIDCPasswordlessUserCannotUsePasswordLogin(t *testing.T) {
	t.Parallel()
	env := newOIDCTestEnv(t, nil)
	browser := env.idp.browserClient()
	resp, body := env.login(t, browser, "/")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("SSO provision login status = %d: %s", resp.StatusCode, body)
	}
	resp = env.request(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    "sso@example.com",
		"password": "not-the-password",
	}, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("passwordless login status = %d, want 401", resp.StatusCode)
	}
}

func TestOIDCDiscoverySurfaceExposesNoSecrets(t *testing.T) {
	t.Parallel()
	env := newOIDCTestEnv(t, func(cfg *auth.OIDCConfig) {
		cfg.DisablePasswordLogin = true
	})

	rootResp, rootBody := oauthGet(t, env.client, env.server.URL+"/")
	if rootResp.StatusCode != http.StatusOK {
		t.Fatalf("root status = %d: %s", rootResp.StatusCode, rootBody)
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(rootBody), &root); err != nil {
		t.Fatalf("decode root: %v: %s", err, rootBody)
	}
	if root["oidc_enabled"] != true || root["oidc_display_name"] != "Acme SSO" {
		t.Fatalf("root OIDC fields = %+v", root)
	}
	endpoints, _ := root["endpoints"].(map[string]any)
	if endpoints["oidc_login"] != "/auth/oidc/login" {
		t.Fatalf("root endpoints missing oidc_login: %+v", endpoints)
	}

	healthResp, healthBody := oauthGet(t, env.client, env.server.URL+"/api/v1/health")
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d: %s", healthResp.StatusCode, healthBody)
	}
	var health map[string]any
	if err := json.Unmarshal([]byte(healthBody), &health); err != nil {
		t.Fatalf("decode health: %v: %s", err, healthBody)
	}
	if health["oidc_enabled"] != true || health["oidc_display_name"] != "Acme SSO" {
		t.Fatalf("health OIDC fields = %+v", health)
	}

	statusResp, statusBody := oauthGet(t, env.client, env.server.URL+"/api/v1/auth/status")
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("auth status = %d: %s", statusResp.StatusCode, statusBody)
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(statusBody), &status); err != nil {
		t.Fatalf("decode auth status: %v: %s", err, statusBody)
	}
	if status["oidc_enabled"] != true || status["oidc_display_name"] != "Acme SSO" || status["disable_password_login"] != true {
		t.Fatalf("auth status OIDC fields = %+v", status)
	}

	for name, body := range map[string]string{"root": rootBody, "health": healthBody, "status": statusBody} {
		if strings.Contains(body, "client_secret") || strings.Contains(body, oidcTestClientSecret) {
			t.Fatalf("%s response leaked OIDC secrets: %s", name, body)
		}
	}
}

func TestOIDCRateLimitTiers(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/auth/oidc/login", "/auth/oidc/callback"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			server := api.NewServer(api.Options{
				Auth: auth.NewLocalAdminAuth(nil, "test-session-secret", false),
				RateLimit: &api.RateLimitConfig{
					Enabled: true,
					Auth:    api.RateLimitTier{PerMinute: 1, Burst: 1},
					Public:  api.RateLimitTier{PerMinute: 1000, Burst: 1000},
				},
			})
			ts := httptest.NewServer(server.Handler())
			t.Cleanup(ts.Close)

			client := &http.Client{}
			resp, body := oauthGet(t, client, ts.URL+path)
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s first status = %d: %s", path, resp.StatusCode, body)
			}
			resp, body = oauthGet(t, client, ts.URL+path)
			if resp.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("%s second status = %d, want 429 (auth tier): %s", path, resp.StatusCode, body)
			}
		})
	}
}

func TestOAuthDeviceFreshBrowserShowsPermissionConsentAfterLogin(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	deviceReq := url.Values{"client_id": {"vulnfrog-cli"}, "scope": {"read write"}}
	resp, body := oauthPostForm(t, env.client, env.server.URL+"/oauth/device", deviceReq)
	requireStatus(t, resp, http.StatusOK)
	var deviceData struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	if err := json.Unmarshal([]byte(body), &deviceData); err != nil {
		t.Fatalf("decode device response: %v", err)
	}

	browser := oauthBrowser(t)
	resp, body = oauthGet(t, browser, env.server.URL+"/oauth/device?user_code="+url.QueryEscape(deviceData.UserCode))
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, `name="action" value="login"`) {
		t.Fatalf("logged-out device page should submit action=login before approving: %s", body)
	}
	if strings.Contains(body, `name="perm_picker"`) {
		t.Fatalf("logged-out device page should not expose permission picker before auth")
	}

	login := url.Values{
		"csrf_token": {oauthCSRF(t, body)},
		"user_code":  {deviceData.UserCode},
		"action":     {"login"},
		"email":      {"admin@example.com"},
		"password":   {"supersecret"},
	}
	resp, consentHTML := oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", login)
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(consentHTML, `name="perm_picker" value="1"`) || !strings.Contains(consentHTML, `type="radio" name="preset" value="readonly" checked`) {
		t.Fatalf("post-login device page missing permission picker/read-only action: %s", consentHTML)
	}

	// Device code must still be pending until the user submits the consent form.
	tokenReq := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {deviceData.DeviceCode}, "client_id": {"vulnfrog-cli"}}
	resp, body = oauthPostForm(t, env.client, env.server.URL+"/oauth/token", tokenReq)
	requireStatus(t, resp, http.StatusBadRequest)
	if !strings.Contains(body, "authorization_pending") {
		t.Fatalf("device code approved prematurely before consent: %s", body)
	}

	approve := url.Values{
		"csrf_token":  {oauthCSRF(t, consentHTML)},
		"user_code":   {deviceData.UserCode},
		"perm_picker": {"1"},
		"decision":    {"approve"},
		"preset":      {"readonly"},
		"perm":        {"hosts:delete", "compliance:export"},
	}
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", approve)
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Device approved") {
		t.Fatalf("expected approval confirmation: %s", body)
	}

	resp, body = oauthPostForm(t, env.client, env.server.URL+"/oauth/token", tokenReq)
	requireStatus(t, resp, http.StatusOK)
	var tok struct {
		Scope string `json:"scope"`
	}
	if err := json.Unmarshal([]byte(body), &tok); err != nil {
		t.Fatalf("decode device token: %v", err)
	}
	oauthAssertReadOnlyScope(t, tok.Scope)
}

type failingRotateStore struct {
	store.Store
	failNext atomic.Bool
}

func (f *failingRotateStore) RotateOAuthRefreshToken(ctx context.Context, oldTokenID string, newTok models.OAuthToken, now time.Time) error {
	if f.failNext.CompareAndSwap(true, false) {
		return errors.New("simulated sqlite write failure")
	}
	return f.Store.RotateOAuthRefreshToken(ctx, oldTokenID, newTok, now)
}

func TestOAuthRefreshRotationFailureReturns500AndKeepsOldTokenUsable(t *testing.T) {
	t.Parallel()
	baseStore := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	wrapped := &failingRotateStore{Store: baseStore}
	a := auth.NewLocalAdminAuth(wrapped, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              wrapped,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: baseStore, auth: a}
	env.setupAdmin()

	redirectURI := "http://127.0.0.1:9999/cb"
	reg := oauthRegisterClient(t, env, redirectURI)
	clientID := reg["client_id"].(string)
	browser := oauthBrowser(t)
	verifier, challenge := oauthPKCE(t)
	code := oauthAuthorizationCode(t, env, browser, clientID, redirectURI, "read", "", verifier, challenge)

	resp, first := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	requireStatus(t, resp, http.StatusOK)
	firstRefresh := first["refresh_token"].(string)

	wrapped.failNext.Store(true)
	resp, failed := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {firstRefresh},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusInternalServerError)
	if failed["error"] != "server_error" {
		t.Fatalf("failed rotation error = %v, want server_error", failed["error"])
	}

	// Retry with the same refresh token must succeed because the failed rotation did not revoke it.
	resp, retried := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {firstRefresh},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusOK)
	accessToken, _ := retried["access_token"].(string)
	if accessToken == "" {
		t.Fatalf("retry did not issue access token: %+v", retried)
	}
	var hosts struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, accessToken, &hosts)
	requireStatus(t, resp, http.StatusOK)
}

type oauthCapEnv struct {
	*testEnv
	dbPath string
}

func newOAuthCapEnv(t *testing.T, maxDynamicClients int) *oauthCapEnv {
	t.Helper()
	st, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "vulnfrog.db", sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		MaxDynamicOAuthClients: maxDynamicClients,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &oauthCapEnv{
		testEnv: &testEnv{
			t:      t,
			server: ts,
			client: &http.Client{Jar: jar},
			store:  st,
			auth:   a,
		},
		dbPath: dbPath,
	}
}

func (e *oauthCapEnv) countDynamicClients(t *testing.T) int {
	t.Helper()
	db, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM oauth_clients WHERE is_dynamic = 1`).Scan(&n); err != nil {
		t.Fatalf("count dynamic clients: %v", err)
	}
	return n
}

func TestOAuthRegisterRejectsOversizedAndInvalidMetadata(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	validURI := "https://app.example/cb"

	t.Run("oversized body", func(t *testing.T) {
		var out map[string]any
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"client_name":   strings.Repeat("a", 17<<10),
			"redirect_uris": []string{validURI},
		}, "", &out)
		requireStatus(t, resp, http.StatusRequestEntityTooLarge)
		if out["error"] != "invalid_client_metadata" {
			t.Fatalf("error = %v, want invalid_client_metadata", out["error"])
		}
	})

	t.Run("oversized client_name", func(t *testing.T) {
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"client_name":   strings.Repeat("a", 129),
			"redirect_uris": []string{validURI},
		}, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	})

	t.Run("redirect_uris bounds", func(t *testing.T) {
		cases := []struct {
			name string
			uris []string
		}{
			{name: "empty", uris: []string{}},
			{name: "too many", uris: func() []string {
				out := make([]string, 11)
				for i := range out {
					out[i] = fmt.Sprintf("https://app.example/cb%d", i)
				}
				return out
			}()},
			{name: "too long", uris: []string{"https://app.example/" + strings.Repeat("a", 520)}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var out map[string]any
				resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
					"client_name":   "Bad URI",
					"redirect_uris": tc.uris,
				}, "", &out)
				requireStatus(t, resp, http.StatusBadRequest)
				if out["error"] != "invalid_redirect_uri" {
					t.Fatalf("error = %v, want invalid_redirect_uri", out["error"])
				}
			})
		}
	})

	t.Run("duplicate redirect_uris deduplicated", func(t *testing.T) {
		var out map[string]any
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"client_name":   "Dup",
			"redirect_uris": []string{validURI, validURI},
		}, "", &out)
		requireStatus(t, resp, http.StatusCreated)
		redirects, ok := out["redirect_uris"].([]any)
		if !ok || len(redirects) != 1 || redirects[0] != validURI {
			t.Fatalf("redirect_uris = %#v, want deduplicated", out["redirect_uris"])
		}
	})

	t.Run("invalid metadata fields", func(t *testing.T) {
		cases := []struct {
			name    string
			payload map[string]any
		}{
			{
				name: "too many grant_types",
				payload: map[string]any{
					"client_name":   "Bad",
					"redirect_uris": []string{validURI},
					"grant_types":   []string{"authorization_code", "refresh_token", "refresh_token", "refresh_token", "refresh_token"},
				},
			},
			{
				name: "oversized scope",
				payload: map[string]any{
					"client_name":   "Bad",
					"redirect_uris": []string{validURI},
					"scope":         strings.Repeat("a", 513),
				},
			},
			{
				name: "invalid scope",
				payload: map[string]any{
					"client_name":   "Bad",
					"redirect_uris": []string{validURI},
					"scope":         "not-a-real-scope",
				},
			},
			{
				name: "invalid response_types",
				payload: map[string]any{
					"client_name":    "Bad",
					"redirect_uris":  []string{validURI},
					"response_types": []string{"token"},
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var out map[string]any
				resp := env.request(http.MethodPost, "/oauth/register", tc.payload, "", &out)
				requireStatus(t, resp, http.StatusBadRequest)
				if out["error"] != "invalid_client_metadata" {
					t.Fatalf("error = %v, want invalid_client_metadata", out["error"])
				}
			})
		}
	})
}

func TestOAuthRegisterDeviceOnlyClientAllowsNoRedirectURIs(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)

	var out map[string]any
	resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
		"client_name":   "Device Client",
		"grant_types":   []string{"urn:ietf:params:oauth:grant-type:device_code"},
		"redirect_uris": []string{},
	}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out["client_id"] == nil || out["client_id"] == "" {
		t.Fatalf("device-only registration missing client_id: %+v", out)
	}

	out = nil
	resp = env.request(http.MethodPost, "/oauth/register", map[string]any{
		"client_name":   "Auth Code Client",
		"grant_types":   []string{"authorization_code"},
		"redirect_uris": []string{},
	}, "", &out)
	requireStatus(t, resp, http.StatusBadRequest)
	if out["error"] != "invalid_redirect_uri" {
		t.Fatalf("auth code zero redirect error = %v, want invalid_redirect_uri", out["error"])
	}
}

func TestOAuthRegisterDynamicClientCap(t *testing.T) {
	t.Parallel()
	env := newOAuthCapEnv(t, 2)
	redirectURI := "https://app.example/cb"
	first := oauthRegisterClient(t, env.testEnv, redirectURI)
	second := oauthRegisterClient(t, env.testEnv, redirectURI)

	var out map[string]any
	resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
		"client_name":   "Overflow",
		"redirect_uris": []string{redirectURI},
	}, "", &out)
	requireStatus(t, resp, http.StatusTooManyRequests)
	if out["error"] != "temporarily_unavailable" {
		t.Fatalf("error = %v, want temporarily_unavailable", out["error"])
	}
	if got := env.countDynamicClients(t); got != 2 {
		t.Fatalf("dynamic clients = %d, want 2 (no row inserted on limit)", got)
	}
	for _, id := range []string{first["client_id"].(string), second["client_id"].(string)} {
		if _, err := env.store.GetOAuthClient(context.Background(), id); err != nil {
			t.Fatalf("existing client %s missing: %v", id, err)
		}
	}
}

func TestOAuthRegisterDynamicClientPrunesStale(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	redirectURI := "https://app.example/cb"
	now := time.Now().UTC()
	stale := now.Add(-48 * time.Hour)

	newEnv := func(t *testing.T) (*oauthCapEnv, string) {
		env := newOAuthCapEnv(t, 2)
		env.setupAdmin()
		user, err := env.store.GetUserByEmailGlobal(ctx, "admin@example.com")
		if err != nil {
			t.Fatalf("get admin user: %v", err)
		}
		return env, user.ID
	}
	seedStale := func(t *testing.T, env *oauthCapEnv, id string) {
		t.Helper()
		if err := env.store.RegisterDynamicOAuthClient(ctx, models.OAuthClient{
			ClientID:     id,
			ClientName:   id,
			RedirectURIs: []string{redirectURI},
			GrantTypes:   []string{"authorization_code", "refresh_token"},
			CreatedAt:    stale,
		}, 0, now.Add(-24*time.Hour), stale); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}

	t.Run("preserves stale client with active auth code", func(t *testing.T) {
		env, userID := newEnv(t)
		seedStale(t, env, "cli_stale_code")
		seedStale(t, env, "cli_stale_unused")
		if err := env.store.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
			CodeHash:      "code_hash_stale",
			ClientID:      "cli_stale_code",
			UserID:        userID,
			WorkspaceID:   models.DefaultWorkspaceID,
			RedirectURI:   redirectURI,
			CodeChallenge: "challenge",
			ExpiresAt:     now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("create auth code: %v", err)
		}
		var out map[string]any
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"client_name":   "Fresh",
			"redirect_uris": []string{redirectURI},
		}, "", &out)
		requireStatus(t, resp, http.StatusCreated)
		if _, err := env.store.GetOAuthClient(ctx, "cli_stale_code"); err != nil {
			t.Fatalf("stale client with active auth code pruned: %v", err)
		}
		if _, err := env.store.GetOAuthClient(ctx, "cli_stale_unused"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("stale unused client not pruned: %v", err)
		}
	})

	t.Run("preserves stale client with active token", func(t *testing.T) {
		env, userID := newEnv(t)
		seedStale(t, env, "cli_stale_token")
		seedStale(t, env, "cli_stale_unused")
		if err := env.store.CreateOAuthToken(ctx, models.OAuthToken{
			TokenHash:   "token_hash_stale",
			ClientID:    "cli_stale_token",
			UserID:      userID,
			WorkspaceID: models.DefaultWorkspaceID,
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("create token: %v", err)
		}
		var out map[string]any
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"client_name":   "Fresh",
			"redirect_uris": []string{redirectURI},
		}, "", &out)
		requireStatus(t, resp, http.StatusCreated)
		if _, err := env.store.GetOAuthClient(ctx, "cli_stale_token"); err != nil {
			t.Fatalf("stale client with active token pruned: %v", err)
		}
		if _, err := env.store.GetOAuthClient(ctx, "cli_stale_unused"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("stale unused client not pruned: %v", err)
		}
	})

	t.Run("429 when only stale clients are protected", func(t *testing.T) {
		env, userID := newEnv(t)
		seedStale(t, env, "cli_stale_code")
		seedStale(t, env, "cli_stale_token")
		if err := env.store.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
			CodeHash:      "code_hash_stale",
			ClientID:      "cli_stale_code",
			UserID:        userID,
			WorkspaceID:   models.DefaultWorkspaceID,
			RedirectURI:   redirectURI,
			CodeChallenge: "challenge",
			ExpiresAt:     now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("create auth code: %v", err)
		}
		if err := env.store.CreateOAuthToken(ctx, models.OAuthToken{
			TokenHash:   "token_hash_stale",
			ClientID:    "cli_stale_token",
			UserID:      userID,
			WorkspaceID: models.DefaultWorkspaceID,
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("create token: %v", err)
		}
		var out map[string]any
		resp := env.request(http.MethodPost, "/oauth/register", map[string]any{
			"client_name":   "Overflow",
			"redirect_uris": []string{redirectURI},
		}, "", &out)
		requireStatus(t, resp, http.StatusTooManyRequests)
		if out["error"] != "temporarily_unavailable" {
			t.Fatalf("error = %v, want temporarily_unavailable", out["error"])
		}
		for _, id := range []string{"cli_stale_code", "cli_stale_token"} {
			if _, err := env.store.GetOAuthClient(ctx, id); err != nil {
				t.Fatalf("protected stale client %s pruned: %v", id, err)
			}
		}
	})
}

func TestOAuthDeviceApproveReusesActiveSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	browser := oauthBrowser(t)
	resp, _ := env.rawRequestWithClient(browser, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    "admin@example.com",
		"password": "supersecret",
	}, "")
	requireStatus(t, resp, http.StatusOK)
	originalSID := ""
	for _, c := range resp.Cookies() {
		if c.Name == auth.SessionCookieName {
			originalSID = c.Value
		}
	}
	if originalSID == "" {
		t.Fatalf("login response missing %s cookie", auth.SessionCookieName)
	}

	var device map[string]any
	resp = env.request(http.MethodPost, "/oauth/device", map[string]any{
		"client_id": "vulnfrog-cli",
		"scope":     "read",
	}, "", &device)
	requireStatus(t, resp, http.StatusOK)
	userCode := device["user_code"].(string)

	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/device?user_code="+url.QueryEscape(userCode))
	requireStatus(t, resp, http.StatusOK)
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", url.Values{
		"csrf_token":   {oauthCSRF(t, body)},
		"user_code":    {userCode},
		"workspace_id": {""},
		"decision":     {"approve"},
	})
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Device approved") {
		t.Fatalf("unexpected approval page: %s", body)
	}

	serverURL, err := url.Parse(env.server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	afterSID := ""
	for _, c := range browser.Jar.Cookies(serverURL) {
		if c.Name == auth.SessionCookieName {
			afterSID = c.Value
		}
	}
	if afterSID != originalSID {
		t.Fatalf("device approval replaced active session: got %q, want %q", afterSID, originalSID)
	}

	resp = env.wsRequest(browser, http.MethodPost, "/api/v1/auth/logout", nil, "", "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", originalSID, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
}

func TestOAuthRegisterConcurrentClientCap(t *testing.T) {
	t.Parallel()
	env := newOAuthCapEnv(t, 5)
	payload := []byte(`{"client_name":"Concurrent","redirect_uris":["https://app.example/cb"]}`)

	const attempts = 20
	start := make(chan struct{})
	statuses := make(chan int, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp, err := http.Post(env.server.URL+"/oauth/register", "application/json", bytes.NewReader(payload))
			if err != nil {
				statuses <- 0
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	close(start)
	wg.Wait()
	close(statuses)

	created, limited := 0, 0
	for status := range statuses {
		switch status {
		case http.StatusCreated:
			created++
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Errorf("concurrent registration status = %d, want 201 or 429", status)
		}
	}
	if created != 5 || limited != attempts-5 {
		t.Fatalf("created=%d limited=%d, want created=5 limited=%d", created, limited, attempts-5)
	}
	if got := env.countDynamicClients(t); got != 5 {
		t.Fatalf("dynamic clients = %d, want 5", got)
	}
}

type failingDeviceExchangeStore struct {
	store.Store
	failLookup   atomic.Bool
	forceDupHash atomic.Bool
	dupHash      string
}

func (f *failingDeviceExchangeStore) GetOAuthDeviceCodeByHash(ctx context.Context, hash string) (*models.OAuthDeviceCode, error) {
	if f.failLookup.CompareAndSwap(true, false) {
		return nil, errors.New("simulated lookup error")
	}
	return f.Store.GetOAuthDeviceCodeByHash(ctx, hash)
}

func (f *failingDeviceExchangeStore) ExchangeOAuthDeviceCode(ctx context.Context, deviceCodeHash string, now time.Time, tok models.OAuthToken) (*models.OAuthDeviceCode, error) {
	if f.forceDupHash.CompareAndSwap(true, false) {
		tok.TokenHash = f.dupHash
	}
	return f.Store.ExchangeOAuthDeviceCode(ctx, deviceCodeHash, now, tok)
}

func TestOAuthDeviceExchangeDBFailureReturns500AndAllowsRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	baseStore := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	wrapped := &failingDeviceExchangeStore{Store: baseStore, dupHash: "existing-device-tok-hash"}
	a := auth.NewLocalAdminAuth(wrapped, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              wrapped,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: baseStore, auth: a}
	env.setupAdmin()
	user, err := baseStore.GetUserByEmailGlobal(ctx, "admin@example.com")
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}

	if err := baseStore.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_dup_seed", TokenHash: wrapped.dupHash, ClientID: "vulnfrog-cli", UserID: user.ID,
		WorkspaceID: models.DefaultWorkspaceID, Scope: "read", Permissions: models.ReadOnlyPermissions(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed token: %v", err)
	}

	var devResp map[string]any
	resp := env.request(http.MethodPost, "/oauth/device", map[string]any{"scope": "read"}, "", &devResp)
	requireStatus(t, resp, http.StatusOK)
	deviceCode := devResp["device_code"].(string)
	userCode := devResp["user_code"].(string)
	if err := baseStore.ApproveOAuthDeviceCode(ctx, userCode, user.ID, models.DefaultWorkspaceID, models.ReadOnlyPermissions()); err != nil {
		t.Fatalf("approve device code: %v", err)
	}

	exchange := func() (*http.Response, map[string]any) {
		var out map[string]any
		r := env.request(http.MethodPost, "/oauth/token", map[string]any{
			"grant_type":  "urn:ietf:params:oauth:grant-type:device_code",
			"device_code": deviceCode,
		}, "", &out)
		return r, out
	}

	wrapped.failLookup.Store(true)
	resp, out := exchange()
	requireStatus(t, resp, http.StatusInternalServerError)
	if out["error"] != "server_error" {
		t.Fatalf("lookup failure error = %v, want server_error", out["error"])
	}

	wrapped.forceDupHash.Store(true)
	resp, out = exchange()
	requireStatus(t, resp, http.StatusInternalServerError)
	if out["error"] != "server_error" {
		t.Fatalf("token insert failure error = %v, want server_error", out["error"])
	}

	resp, out = exchange()
	requireStatus(t, resp, http.StatusOK)
	if out["access_token"] == nil || out["access_token"] == "" {
		t.Fatalf("retry exchange missing access_token: %+v", out)
	}
}

func TestOAuthAuthorizeEmptyScopePresetsAndMultiHopCSP(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	redirectURI := "https://grok.com/connectors-oauth-exchange-code"
	clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
	verifier, challenge := oauthPKCE(t)
	params := oauthAuthorizeValues(clientID, redirectURI, "", "grok-empty-scope", challenge)
	browser := oauthBrowser(t)

	// Login page stays strictly self-only so password forms never redirect off-origin.
	resp, body := oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
	requireStatus(t, resp, http.StatusOK)
	oauthAssertCSP(t, resp, oauthStrictCSPValue)
	if !strings.Contains(body, "Sign in to Vulnfrog") {
		t.Fatalf("expected login page: %s", body)
	}

	login := oauthCloneValues(params)
	login.Set("csrf_token", oauthCSRF(t, body))
	login.Set("action", "login")
	login.Set("email", "admin@example.com")
	login.Set("password", "supersecret")
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", login)
	requireStatus(t, resp, http.StatusOK)
	oauthAssertCSP(t, resp, oauthConsentCSPValue)
	oauthAssertPresetConsentHTML(t, body)
	if !strings.Contains(body, "Full workspace access") {
		t.Fatalf("empty scope consent page missing Full workspace access label: %s", body)
	}

	// Empty decision (e.g. pressing Enter) returns HTTP 400 with a visible error banner.
	emptyDecision := oauthCloneValues(params)
	emptyDecision.Set("csrf_token", oauthCSRF(t, body))
	resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", emptyDecision)
	requireStatus(t, resp, http.StatusBadRequest)
	if !strings.Contains(body, "Choose an authorization option to continue, or click Deny.") {
		t.Fatalf("empty decision did not render visible error banner: %s", body)
	}

	// Legacy decisions reject invalid or conflicting presets fail-closed on both authorize and device endpoints.
	for _, tc := range []struct {
		decision string
		preset   string
	}{
		{"approve_readonly", "bogus"},
		{"approve_readonly", "operator"},
		{"approve_operator", "bogus"},
		{"approve_operator", "readonly"},
	} {
		resp, body = oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
		requireStatus(t, resp, http.StatusOK)
		badParams := oauthCloneValues(params)
		badParams.Set("preset", tc.preset)
		resp, body = oauthSubmitConsent(t, env, browser, badParams, oauthCSRF(t, body), tc.decision, nil, false)
		requireStatus(t, resp, http.StatusBadRequest)
		if !strings.Contains(body, "Select a valid permission level to authorize, or click Deny.") {
			t.Fatalf("%s+%s missing invalid preset error: %s", tc.decision, tc.preset, body)
		}

		var devResp map[string]any
		devCreate := env.request(http.MethodPost, "/oauth/device", map[string]any{"scope": "admin"}, "", &devResp)
		requireStatus(t, devCreate, http.StatusOK)
		userCode := devResp["user_code"].(string)
		resp, body = oauthGet(t, browser, env.server.URL+"/oauth/device?user_code="+url.QueryEscape(userCode))
		requireStatus(t, resp, http.StatusOK)
		devForm := url.Values{
			"csrf_token": {oauthCSRF(t, body)},
			"user_code":  {userCode},
			"decision":   {tc.decision},
			"preset":     {tc.preset},
		}
		resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/device/approve", devForm)
		requireStatus(t, resp, http.StatusBadRequest)
		if !strings.Contains(body, "Select a valid permission level to authorize, or click Deny.") {
			t.Fatalf("device %s+%s missing invalid preset error: %s", tc.decision, tc.preset, body)
		}
	}

	// Legacy decisions still work with an empty client scope and multi-hop redirects.
	resp, _ = oauthSubmitConsent(t, env, browser, params, oauthCSRF(t, body), "approve_operator", nil, false)
	requireStatus(t, resp, http.StatusFound)
	oauthAssertCSP(t, resp, oauthConsentCSPValue)
	tokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier)
	oauthAssertOperatorScope(t, tokens["scope"].(string))

	// Read-only preset also succeeds with empty client scope.
	verifier2, challenge2 := oauthPKCE(t)
	params2 := oauthAuthorizeValues(clientID, redirectURI, "", "grok-ro", challenge2)
	resp, body = oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params2.Encode())
	requireStatus(t, resp, http.StatusOK)
	params2.Set("preset", "readonly")
	resp, _ = oauthSubmitConsent(t, env, browser, params2, oauthCSRF(t, body), "approve", models.AllPermissions(), true)
	requireStatus(t, resp, http.StatusFound)
	roTokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier2)
	oauthAssertReadOnlyScope(t, roTokens["scope"].(string))

	// Multi-workspace user (viewer in default, owner in second) can approve Fleet Operator across all workspaces.
	ws2 := env.createWorkspace(t, "ProdOps", "prodops")
	_, multiUserID := env.seedWorkspaceUserWithPassword(t, models.DefaultWorkspaceID, "multi-op@example.com", models.SystemRoleViewer, "supersecret")
	ownerRole, err := env.store.GetWorkspaceRoleByName(context.Background(), ws2, models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("get ws2 owner role: %v", err)
	}
	if err := env.store.UpsertWorkspaceMember(context.Background(), ws2, multiUserID, ownerRole.ID); err != nil {
		t.Fatalf("add ws2 owner membership: %v", err)
	}
	multiBrowser := oauthBrowser(t)
	oauthSessionLogin(t, env, multiBrowser, "multi-op@example.com", "supersecret")
	verifier3, challenge3 := oauthPKCE(t)
	params3 := oauthAuthorizeValues(clientID, redirectURI, "", "multi-ws", challenge3)
	resp, body = oauthGet(t, multiBrowser, env.server.URL+"/oauth/authorize?"+params3.Encode())
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, `type="radio" name="preset" value="operator"`) {
		t.Fatalf("multi-workspace owner missing Fleet Operator radio: %s", body)
	}
	resp, _ = oauthSubmitConsent(t, env, multiBrowser, params3, oauthCSRF(t, body), "approve_operator", nil, false)
	requireStatus(t, resp, http.StatusFound)
	multiTokens := oauthExchangeCode(t, env, oauthCodeFromRedirect(t, resp), redirectURI, clientID, verifier3)
	oauthAssertOperatorScope(t, multiTokens["scope"].(string))
	// Runtime RBAC still clamps writes per workspace: viewer in default is denied, owner in ws2 succeeds.
	multiAccess := multiTokens["access_token"].(string)
	for _, tc := range []struct {
		wsID string
		want int
	}{
		{models.DefaultWorkspaceID, http.StatusForbidden},
		{ws2, http.StatusCreated},
	} {
		req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/enrollment-tokens", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+multiAccess)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Workspace-ID", tc.wsID)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("enroll token in %s: %v", tc.wsID, err)
		}
		r.Body.Close()
		if r.StatusCode != tc.want {
			t.Fatalf("enroll token in %s status = %d, want %d", tc.wsID, r.StatusCode, tc.want)
		}
	}

	// Viewer requesting write-only scope gets a visible explanation banner alongside Deny.
	env.seedWorkspaceUserWithPassword(t, models.DefaultWorkspaceID, "viewer-only@example.com", models.SystemRoleViewer, "supersecret")
	viewerBrowser := oauthBrowser(t)
	oauthSessionLogin(t, env, viewerBrowser, "viewer-only@example.com", "supersecret")
	_, challenge4 := oauthPKCE(t)
	params4 := oauthAuthorizeValues(clientID, redirectURI, models.PermHostsEnroll, "no-overlap", challenge4)
	resp, body = oauthGet(t, viewerBrowser, env.server.URL+"/oauth/authorize?"+params4.Encode())
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Your account does not have any of the requested permissions. Click Deny to cancel.") {
		t.Fatalf("empty permission group consent page missing explanation banner: %s", body)
	}
}
