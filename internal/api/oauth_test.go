package api_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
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
	if !strings.Contains(body, "Approve") {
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
	env := newTestEnv(t)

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
		if len(doc.ScopesSupported) != len(models.AllPermissions())+3 {
			t.Fatalf("%s scopes_supported = %d entries, want %d", path, len(doc.ScopesSupported), len(models.AllPermissions())+3)
		}
		for _, scope := range []string{"read", "write", "admin", models.PermHostsRead} {
			if !containsString(doc.ScopesSupported, scope) {
				t.Fatalf("%s missing scope %q", path, scope)
			}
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

func TestOAuthClientRegistration(t *testing.T) {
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

	resp, rotated := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
	})
	requireStatus(t, resp, http.StatusOK)
	rotatedAccess, _ := rotated["access_token"].(string)
	rotatedRefresh, _ := rotated["refresh_token"].(string)
	if rotatedAccess == "" || rotatedRefresh == "" || rotatedRefresh == refreshToken {
		t.Fatalf("refresh rotation did not issue a new pair: %+v", rotated)
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, rotatedAccess, &hosts)
	requireStatus(t, resp, http.StatusOK)

	resp, oldRefresh := oauthTokenRequest(t, env, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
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
	if !strings.Contains(body, "Requested access") {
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

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
