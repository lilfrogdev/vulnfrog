package api_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type stage1OIDCFixture struct {
	v1, v2 *oidcTestEnv
	aV2    *auth.LocalAdminAuth
	idp    *oidcMockIdP
}

func newStage1OIDCFixture(t *testing.T) *stage1OIDCFixture {
	t.Helper()
	idp := newOIDCMockIdP(t, oidcTestClientID)
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	aV1 := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	aV2 := aV1.WithTokenFormatV2ForTest()
	return &stage1OIDCFixture{
		v1:  stage1NewOIDCServer(t, st, idp, aV1),
		v2:  stage1NewOIDCServer(t, st, idp, aV2),
		aV2: aV2,
		idp: idp,
	}
}

func stage1NewOIDCServer(t *testing.T, st *sqlite.SQLiteStore, idp *oidcMockIdP, a *auth.LocalAdminAuth) *oidcTestEnv {
	t.Helper()
	oidcClient, err := auth.NewOIDCClient(auth.OIDCConfig{
		DisplayName:       "Acme SSO",
		IssuerURL:         idp.srv.URL,
		ClientID:          oidcTestClientID,
		ClientSecret:      oidcTestClientSecret,
		DefaultRole:       "member",
		AutoProvision:     true,
		AllowInsecureHTTP: true,
		HTTPClient:        idp.httpClient(),
	})
	if err != nil {
		t.Fatalf("create OIDC client: %v", err)
	}
	logStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		Alerts:             alerts.NewRouter(st, nil),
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

func stage1NoRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func stage1RewriteCallbackURL(t *testing.T, callbackURL, base string) string {
	t.Helper()
	u, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatalf("parse callback URL %q: %v", callbackURL, err)
	}
	return base + u.RequestURI()
}

func stage1RequireSSODeniedReason(t *testing.T, env *oidcTestEnv, want string) {
	t.Helper()
	events := env.auditEvents(t, "auth.sso.denied")
	if len(events) == 0 {
		t.Fatal("expected auth.sso.denied audit event")
	}
	if got := events[0].Fields["reason"]; got != want {
		t.Fatalf("denied audit reason = %q, want %q", got, want)
	}
}

func TestHKDFStage1OIDCTxWriterFormatAndReplayProtection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		v2   bool
		pick func(*stage1OIDCFixture) *oidcTestEnv
	}{
		{"v1 default writer", false, func(fx *stage1OIDCFixture) *oidcTestEnv { return fx.v1 }},
		{"v2 writer", true, func(fx *stage1OIDCFixture) *oidcTestEnv { return fx.v2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fx := newStage1OIDCFixture(t)
			env := tc.pick(fx)
			browser := env.idp.browserClient()
			authURL, txCookie := env.beginLogin(t, browser, "/after-login")
			if tc.v2 {
				if !strings.HasPrefix(txCookie, "o2.") {
					t.Fatalf("vf_oidc_tx cookie = %q, want o2. prefix", txCookie)
				}
			} else if strings.Contains(txCookie, ".") {
				t.Fatalf("vf_oidc_tx cookie = %q, want dot-free v1 value", txCookie)
			}
			callbackURL := env.idpAuthorize(t, browser, authURL)
			resp, body := env.commitLogin(t, browser, callbackURL)
			if resp.StatusCode != http.StatusFound {
				t.Fatalf("oidc callback status = %d: %s", resp.StatusCode, body)
			}
			if got := oidcTestLocationPath(t, resp.Header.Get("Location")); got != "/after-login" {
				t.Fatalf("oidc callback redirected to %q, want /after-login", got)
			}
			resp, body = oidcRequestWithCookie(t, stage1NoRedirectClient(), callbackURL, txCookie)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("replayed callback status = %d, want 401: %s", resp.StatusCode, body)
			}
			stage1RequireSSODeniedReason(t, env, "invalid_state")
		})
	}
}

func TestHKDFStage1OIDCTxRollingInterop(t *testing.T) {
	t.Parallel()
	t.Run("v1 tx accepted by v2 server", func(t *testing.T) {
		t.Parallel()
		fx := newStage1OIDCFixture(t)
		browser := fx.idp.browserClient()
		authURL, txCookie := fx.v1.beginLogin(t, browser, "/interop-v1-to-v2")
		if strings.Contains(txCookie, ".") {
			t.Fatalf("v1 vf_oidc_tx cookie = %q, want dot-free value", txCookie)
		}
		callbackURL := fx.v1.idpAuthorize(t, browser, authURL)
		target := stage1RewriteCallbackURL(t, callbackURL, fx.v2.server.URL)
		resp, body := oidcRequestWithCookie(t, stage1NoRedirectClient(), target, txCookie)
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("v2 callback status = %d, want 302: %s", resp.StatusCode, body)
		}
		if got := oidcTestLocationPath(t, resp.Header.Get("Location")); got != "/interop-v1-to-v2" {
			t.Fatalf("v2 callback redirected to %q, want /interop-v1-to-v2", got)
		}
	})

	t.Run("v2 tx accepted by v1 server", func(t *testing.T) {
		t.Parallel()
		fx := newStage1OIDCFixture(t)
		browser := fx.idp.browserClient()
		authURL, txCookie := fx.v2.beginLogin(t, browser, "/interop-v2-to-v1")
		if !strings.HasPrefix(txCookie, "o2.") {
			t.Fatalf("v2 vf_oidc_tx cookie = %q, want o2. prefix", txCookie)
		}
		callbackURL := fx.v2.idpAuthorize(t, browser, authURL)
		target := stage1RewriteCallbackURL(t, callbackURL, fx.v1.server.URL)
		resp, body := oidcRequestWithCookie(t, stage1NoRedirectClient(), target, txCookie)
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("v1 callback status = %d, want 302: %s", resp.StatusCode, body)
		}
		if got := oidcTestLocationPath(t, resp.Header.Get("Location")); got != "/interop-v2-to-v1" {
			t.Fatalf("v1 callback redirected to %q, want /interop-v2-to-v1", got)
		}
	})
}

func stage1EventCursorForTx(t *testing.T, fx *stage1OIDCFixture, realCookie string) string {
	t.Helper()
	plaintext, err := fx.aV2.OpenOIDCTx(realCookie)
	if err != nil {
		t.Fatalf("OpenOIDCTx(real cookie): %v", err)
	}
	cursor, err := fx.aV2.SealEventCursor(plaintext)
	if err != nil {
		t.Fatalf("SealEventCursor: %v", err)
	}
	if !strings.HasPrefix(cursor, "m2.") {
		t.Fatalf("event cursor = %q, want m2. prefix", cursor)
	}
	return cursor
}

func TestHKDFStage1OIDCTxCrossPurposeAndTamperRejected(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		pick   func(*stage1OIDCFixture) *oidcTestEnv
		mutate func(t *testing.T, fx *stage1OIDCFixture, realCookie string) string
	}{
		{
			name: "m2 event cursor as oidc tx",
			pick: func(fx *stage1OIDCFixture) *oidcTestEnv { return fx.v2 },
			mutate: func(t *testing.T, fx *stage1OIDCFixture, realCookie string) string {
				t.Helper()
				return stage1EventCursorForTx(t, fx, realCookie)
			},
		},
		{
			name: "m2 event cursor retagged as o2",
			pick: func(fx *stage1OIDCFixture) *oidcTestEnv { return fx.v2 },
			mutate: func(t *testing.T, fx *stage1OIDCFixture, realCookie string) string {
				t.Helper()
				return "o2." + strings.TrimPrefix(stage1EventCursorForTx(t, fx, realCookie), "m2.")
			},
		},
		{
			name: "v1 tx prefixed with o2",
			pick: func(fx *stage1OIDCFixture) *oidcTestEnv { return fx.v1 },
			mutate: func(t *testing.T, _ *stage1OIDCFixture, realCookie string) string {
				t.Helper()
				if strings.Contains(realCookie, ".") {
					t.Fatalf("v1 vf_oidc_tx cookie = %q, want dot-free value", realCookie)
				}
				return "o2." + realCookie
			},
		},
		{
			name: "v2 tx tag stripped",
			pick: func(fx *stage1OIDCFixture) *oidcTestEnv { return fx.v2 },
			mutate: func(t *testing.T, _ *stage1OIDCFixture, realCookie string) string {
				t.Helper()
				if !strings.HasPrefix(realCookie, "o2.") {
					t.Fatalf("v2 vf_oidc_tx cookie = %q, want o2. prefix", realCookie)
				}
				return strings.TrimPrefix(realCookie, "o2.")
			},
		},
		{
			name: "unknown oidc tag",
			pick: func(fx *stage1OIDCFixture) *oidcTestEnv { return fx.v2 },
			mutate: func(t *testing.T, _ *stage1OIDCFixture, realCookie string) string {
				t.Helper()
				if !strings.HasPrefix(realCookie, "o2.") {
					t.Fatalf("v2 vf_oidc_tx cookie = %q, want o2. prefix", realCookie)
				}
				return "o9." + strings.TrimPrefix(realCookie, "o2.")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fx := newStage1OIDCFixture(t)
			env := tc.pick(fx)
			browser := env.idp.browserClient()
			authURL, realCookie := env.beginLogin(t, browser, "/")
			callbackURL := env.idpAuthorize(t, browser, authURL)
			cookie := tc.mutate(t, fx, realCookie)
			resp, body := oidcRequestWithCookie(t, stage1NoRedirectClient(), callbackURL, cookie)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("callback status = %d, want 401: %s", resp.StatusCode, body)
			}
			stage1RequireSSODeniedReason(t, env, "invalid_state")
		})
	}
}

type stage1OAuthFixture struct {
	v1, v2 *testEnv
}

func newStage1OAuthFixture(t *testing.T) *stage1OAuthFixture {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	aV1 := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	aV2 := aV1.WithTokenFormatV2ForTest()
	fx := &stage1OAuthFixture{
		v1: stage1NewAPIEnv(t, st, aV1),
		v2: stage1NewAPIEnv(t, st, aV2),
	}
	fx.v1.setupAdmin()
	return fx
}

func stage1NewAPIEnv(t *testing.T, st *sqlite.SQLiteStore, a *auth.LocalAdminAuth) *testEnv {
	t.Helper()
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		Alerts:             alerts.NewRouter(st, nil),
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &testEnv{
		t:      t,
		server: ts,
		client: &http.Client{Jar: jar},
		store:  st,
		auth:   a,
	}
}

func stage1RequireCSRFCookie(t *testing.T, resp *http.Response, token string) {
	t.Helper()
	if got := stage1ResponseCookie(resp, "vf_oauth_csrf"); got != token {
		t.Fatalf("vf_oauth_csrf cookie = %q, want %q", got, token)
	}
}

func stage1ResponseCookie(resp *http.Response, name string) string {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == name {
			return cookie.Value
		}
	}
	return ""
}

func stage1AssertCSRFTokenShape(t *testing.T, token string, wantV2 bool) {
	t.Helper()
	parts := strings.Split(token, ".")
	if wantV2 {
		if len(parts) != 3 || parts[0] == "" || parts[1] != "c2" || parts[2] == "" {
			t.Fatalf("csrf token = %q, want v2 nonce.c2.mac", token)
		}
	} else if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		t.Fatalf("csrf token = %q, want v1 nonce.mac", token)
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != parts[0] {
		t.Fatalf("csrf nonce = %q, want canonical base64url", parts[0])
	}
}

func stage1FetchLoginCSRF(t *testing.T, env *testEnv, params url.Values) string {
	t.Helper()
	resp, body := oauthGet(t, oauthBrowser(t), env.server.URL+"/oauth/authorize?"+params.Encode())
	requireStatus(t, resp, http.StatusOK)
	token := oauthCSRF(t, body)
	stage1RequireCSRFCookie(t, resp, token)
	return token
}

func stage1PostFormWithCookie(t *testing.T, rawURL, cookieHeader string, values url.Values) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatalf("build POST %s: %v", rawURL, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookieHeader != "" {
		req.Header.Set("Cookie", cookieHeader)
	}
	resp, err := stage1NoRedirectClient().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", rawURL, err)
	}
	return resp, oauthReadBody(t, resp)
}

func TestHKDFStage1OAuthCSRFWriterFormatAndApproval(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		state string
		v2    bool
		pick  func(*stage1OAuthFixture) *testEnv
	}{
		{"v1 default writer", "writer-v1", false, func(fx *stage1OAuthFixture) *testEnv { return fx.v1 }},
		{"v2 writer", "writer-v2", true, func(fx *stage1OAuthFixture) *testEnv { return fx.v2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fx := newStage1OAuthFixture(t)
			env := tc.pick(fx)
			redirectURI := "http://127.0.0.1:9999/hkdf-stage1-" + tc.state
			clientID := oauthRegisterClient(t, env, redirectURI)["client_id"].(string)
			verifier, challenge := oauthPKCE(t)
			params := oauthAuthorizeValues(clientID, redirectURI, "read", tc.state, challenge)
			browser := oauthBrowser(t)

			resp, body := oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+params.Encode())
			requireStatus(t, resp, http.StatusOK)
			loginCSRF := oauthCSRF(t, body)
			stage1AssertCSRFTokenShape(t, loginCSRF, tc.v2)
			stage1RequireCSRFCookie(t, resp, loginCSRF)

			loginForm := oauthCloneValues(params)
			loginForm.Set("csrf_token", loginCSRF)
			loginForm.Set("action", "login")
			loginForm.Set("email", "admin@example.com")
			loginForm.Set("password", "supersecret")
			resp, body = oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", loginForm)
			requireStatus(t, resp, http.StatusOK)
			consentCSRF := oauthCSRF(t, body)
			stage1AssertCSRFTokenShape(t, consentCSRF, tc.v2)
			stage1RequireCSRFCookie(t, resp, consentCSRF)

			resp, body = oauthSubmitConsent(t, env, browser, params, consentCSRF, "approve", nil, false)
			requireStatus(t, resp, http.StatusFound)
			code := oauthCodeFromRedirect(t, resp)
			oauthExchangeCode(t, env, code, redirectURI, clientID, verifier)
		})
	}
}

func TestHKDFStage1OAuthCSRFRollingInterop(t *testing.T) {
	t.Parallel()
	t.Run("v2 csrf accepted by v1 server", func(t *testing.T) {
		t.Parallel()
		fx := newStage1OAuthFixture(t)
		redirectURI := "http://127.0.0.1:9999/hkdf-interop-v2-v1"
		clientID := oauthRegisterClient(t, fx.v1, redirectURI)["client_id"].(string)
		_, challenge := oauthPKCE(t)
		params := oauthAuthorizeValues(clientID, redirectURI, "read", "interop-v2-v1", challenge)

		resp, body := oauthGet(t, oauthBrowser(t), fx.v2.server.URL+"/oauth/authorize?"+params.Encode())
		requireStatus(t, resp, http.StatusOK)
		csrfV2 := oauthCSRF(t, body)
		stage1AssertCSRFTokenShape(t, csrfV2, true)
		stage1RequireCSRFCookie(t, resp, csrfV2)

		loginForm := oauthCloneValues(params)
		loginForm.Set("csrf_token", csrfV2)
		loginForm.Set("action", "login")
		loginForm.Set("email", "admin@example.com")
		loginForm.Set("password", "supersecret")
		resp, body = stage1PostFormWithCookie(t, fx.v1.server.URL+"/oauth/authorize", "vf_oauth_csrf="+csrfV2, loginForm)
		requireStatus(t, resp, http.StatusOK)
		if !strings.Contains(body, "Authorize selected") {
			t.Fatalf("v1 consent page missing after v2 csrf: %s", body)
		}
		consentCSRF := oauthCSRF(t, body)
		stage1AssertCSRFTokenShape(t, consentCSRF, false)
		stage1RequireCSRFCookie(t, resp, consentCSRF)
		sessionToken := stage1ResponseCookie(resp, auth.SessionCookieName)
		if sessionToken == "" {
			t.Fatal("v1 login response missing session cookie")
		}
		approveForm := oauthCloneValues(params)
		approveForm.Set("csrf_token", consentCSRF)
		approveForm.Set("decision", "approve")
		cookieHeader := auth.SessionCookieName + "=" + sessionToken + "; vf_oauth_csrf=" + consentCSRF
		resp, body = stage1PostFormWithCookie(t, fx.v1.server.URL+"/oauth/authorize", cookieHeader, approveForm)
		requireStatus(t, resp, http.StatusFound)
		oauthCodeFromRedirect(t, resp)
	})

	t.Run("v1 csrf accepted by v2 server", func(t *testing.T) {
		t.Parallel()
		fx := newStage1OAuthFixture(t)
		redirectURI := "http://127.0.0.1:9999/hkdf-interop-v1-v2"
		clientID := oauthRegisterClient(t, fx.v1, redirectURI)["client_id"].(string)
		_, challenge := oauthPKCE(t)
		params := oauthAuthorizeValues(clientID, redirectURI, "read", "interop-v1-v2", challenge)

		resp, body := oauthGet(t, oauthBrowser(t), fx.v1.server.URL+"/oauth/authorize?"+params.Encode())
		requireStatus(t, resp, http.StatusOK)
		csrfV1 := oauthCSRF(t, body)
		stage1AssertCSRFTokenShape(t, csrfV1, false)
		stage1RequireCSRFCookie(t, resp, csrfV1)

		loginForm := oauthCloneValues(params)
		loginForm.Set("csrf_token", csrfV1)
		loginForm.Set("action", "login")
		loginForm.Set("email", "admin@example.com")
		loginForm.Set("password", "supersecret")
		resp, body = stage1PostFormWithCookie(t, fx.v2.server.URL+"/oauth/authorize", "vf_oauth_csrf="+csrfV1, loginForm)
		requireStatus(t, resp, http.StatusOK)
		if !strings.Contains(body, "Authorize selected") {
			t.Fatalf("v2 consent page missing after v1 csrf: %s", body)
		}
		consentCSRF := oauthCSRF(t, body)
		stage1AssertCSRFTokenShape(t, consentCSRF, true)
		stage1RequireCSRFCookie(t, resp, consentCSRF)
		sessionToken := stage1ResponseCookie(resp, auth.SessionCookieName)
		if !strings.HasPrefix(sessionToken, "s2.") {
			t.Fatalf("v2 session token = %q, want s2. prefix", sessionToken)
		}
		approveForm := oauthCloneValues(params)
		approveForm.Set("csrf_token", consentCSRF)
		approveForm.Set("decision", "approve")
		cookieHeader := auth.SessionCookieName + "=" + sessionToken + "; vf_oauth_csrf=" + consentCSRF
		resp, body = stage1PostFormWithCookie(t, fx.v2.server.URL+"/oauth/authorize", cookieHeader, approveForm)
		requireStatus(t, resp, http.StatusFound)
		oauthCodeFromRedirect(t, resp)
	})
}

func TestHKDFStage1OAuthCSRFV2SessionBinding(t *testing.T) {
	t.Parallel()
	fx := newStage1OAuthFixture(t)
	redirectURI := "http://127.0.0.1:9999/hkdf-v2-session-binding"
	clientID := oauthRegisterClient(t, fx.v2, redirectURI)["client_id"].(string)
	_, challenge := oauthPKCE(t)
	params := oauthAuthorizeValues(clientID, redirectURI, "read", "v2-session-binding", challenge)

	browser := oauthBrowser(t)
	resp, body := oauthGet(t, browser, fx.v2.server.URL+"/oauth/authorize?"+params.Encode())
	requireStatus(t, resp, http.StatusOK)
	preLoginCSRF := oauthCSRF(t, body)
	stage1AssertCSRFTokenShape(t, preLoginCSRF, true)

	loginForm := oauthCloneValues(params)
	loginForm.Set("csrf_token", preLoginCSRF)
	loginForm.Set("action", "login")
	loginForm.Set("email", "admin@example.com")
	loginForm.Set("password", "supersecret")
	resp, body = oauthPostForm(t, browser, fx.v2.server.URL+"/oauth/authorize", loginForm)
	requireStatus(t, resp, http.StatusOK)
	postLoginCSRF := oauthCSRF(t, body)
	stage1AssertCSRFTokenShape(t, postLoginCSRF, true)
	sessionToken := stage1ResponseCookie(resp, auth.SessionCookieName)
	if !strings.HasPrefix(sessionToken, "s2.") {
		t.Fatalf("v2 session token = %q, want s2. prefix", sessionToken)
	}

	reuseForm := oauthCloneValues(params)
	reuseForm.Set("csrf_token", preLoginCSRF)
	reuseForm.Set("decision", "approve")
	cookieHeader := auth.SessionCookieName + "=" + sessionToken + "; vf_oauth_csrf=" + preLoginCSRF
	resp, body = stage1PostFormWithCookie(t, fx.v2.server.URL+"/oauth/authorize", cookieHeader, reuseForm)
	requireStatus(t, resp, http.StatusForbidden)

	resp, body = oauthSubmitConsent(t, fx.v2, browser, params, postLoginCSRF, "approve", nil, false)
	requireStatus(t, resp, http.StatusFound)
	oauthCodeFromRedirect(t, resp)
}

func TestHKDFStage1OAuthCSRFTamperAndUnknownTagRejected(t *testing.T) {
	t.Parallel()
	fx := newStage1OAuthFixture(t)
	redirectURI := "http://127.0.0.1:9999/hkdf-csrf-tamper"
	clientID := oauthRegisterClient(t, fx.v1, redirectURI)["client_id"].(string)
	_, challenge := oauthPKCE(t)
	params := oauthAuthorizeValues(clientID, redirectURI, "read", "csrf-tamper", challenge)

	v1Token := stage1FetchLoginCSRF(t, fx.v1, params)
	stage1AssertCSRFTokenShape(t, v1Token, false)
	v2Token := stage1FetchLoginCSRF(t, fx.v2, params)
	stage1AssertCSRFTokenShape(t, v2Token, true)

	v1Parts := strings.Split(v1Token, ".")
	v2Parts := strings.Split(v2Token, ".")
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"unknown c3 tag", v2Parts[0] + ".c3." + v2Parts[2]},
		{"v2 tag stripped", v2Parts[0] + "." + v2Parts[2]},
		{"v1 c2 tag injected", v1Parts[0] + ".c2." + v1Parts[1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := oauthCloneValues(params)
			form.Set("csrf_token", tc.token)
			form.Set("decision", "approve")
			resp, body := stage1PostFormWithCookie(t, fx.v2.server.URL+"/oauth/authorize", "vf_oauth_csrf="+tc.token, form)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", resp.StatusCode, body)
			}
		})
	}

	t.Run("v2 session token substituted as csrf", func(t *testing.T) {
		payload, err := json.Marshal(map[string]string{
			"email":    "admin@example.com",
			"password": "supersecret",
		})
		if err != nil {
			t.Fatalf("marshal login payload: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, fx.v2.server.URL+"/api/v1/auth/login", strings.NewReader(string(payload)))
		if err != nil {
			t.Fatalf("build login request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatalf("login request: %v", err)
		}
		oauthReadBody(t, resp)
		requireStatus(t, resp, http.StatusOK)
		sessionToken := stage1ResponseCookie(resp, auth.SessionCookieName)
		if !strings.HasPrefix(sessionToken, "s2.") {
			t.Fatalf("v2 session token = %q, want s2. prefix", sessionToken)
		}
		form := oauthCloneValues(params)
		form.Set("csrf_token", sessionToken)
		form.Set("decision", "approve")
		cookieHeader := "vf_oauth_csrf=" + sessionToken + "; " + auth.SessionCookieName + "=" + sessionToken
		resp, body := stage1PostFormWithCookie(t, fx.v2.server.URL+"/oauth/authorize", cookieHeader, form)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403: %s", resp.StatusCode, body)
		}
	})
}
