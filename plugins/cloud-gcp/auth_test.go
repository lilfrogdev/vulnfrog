package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestJWTExchangeRS256AndES256(t *testing.T) {
	rsaKey := rsaSigner2048(t)
	ecKey := ecSignerP256(t)

	cases := []struct {
		name   string
		alg    string
		pem    string
		rsaPub *rsa.PublicKey
		ecPub  *ecdsa.PublicKey
	}{
		{name: "rs256-pkcs8", alg: "RS256", pem: pkcs8PEM(t, rsaKey), rsaPub: &rsaKey.PublicKey},
		{name: "rs256-pkcs1", alg: "RS256", pem: pkcs1PEM(rsaKey), rsaPub: &rsaKey.PublicKey},
		{name: "es256-pkcs8", alg: "ES256", pem: pkcs8PEM(t, ecKey), ecPub: &ecKey.PublicKey},
		{name: "es256-sec1", alg: "ES256", pem: sec1PEM(t, ecKey), ecPub: &ecKey.PublicKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const accessToken = "ya29.mockAccessToken_1234567890"
			email := "test-sa@test-project-123.iam.gserviceaccount.com"
			var ts *tlsTestServer
			ts = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/token":
					ts.incr("token")
					if r.Method != http.MethodPost {
						http.Error(w, "bad method", http.StatusMethodNotAllowed)
						return
					}
					if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
						http.Error(w, "bad content type", http.StatusBadRequest)
						return
					}
					if err := r.ParseForm(); err != nil {
						http.Error(w, "bad form", http.StatusBadRequest)
						return
					}
					if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
						http.Error(w, "bad grant_type", http.StatusBadRequest)
						return
					}
					if err := verifyJWTAssertion(r.Form.Get("assertion"), tc.alg, ts.Server.URL+"/token", email, tc.rsaPub, tc.ecPub); err != nil {
						http.Error(w, "invalid assertion", http.StatusUnauthorized)
						return
					}
					jsonResponse(w, http.StatusOK, map[string]any{
						"access_token": accessToken,
						"token_type":   "Bearer",
						"expires_in":   3600,
					})
				case "/v1/ping":
					ts.incr("api")
					if r.Header.Get("Authorization") != "Bearer "+accessToken {
						jsonResponse(w, http.StatusUnauthorized, map[string]any{"error": map[string]any{"code": 401, "message": "bad token"}})
						return
					}
					jsonResponse(w, http.StatusOK, map[string]any{"ok": true})
				default:
					http.NotFound(w, r)
				}
			}))

			saJSON := saJSONString(t, tc.pem, ts.Server.URL+"/token")
			c := ts.client(t, func(o *ClientOptions) {
				o.tokenURL = ""
				o.ServiceAccountJSON = []byte(saJSON)
			})

			for i := 0; i < 3; i++ {
				body, err := c.getAPI(context.Background(), "iam", "/v1/ping", nil)
				if err != nil {
					t.Fatalf("API call %d failed: %v", i, err)
				}
				if !strings.Contains(string(body), `"ok":true`) {
					t.Fatalf("unexpected API body %s", string(body))
				}
			}
			if got := ts.count("token"); got != 1 {
				t.Fatalf("token exchange calls = %d, want 1 (cached)", got)
			}
			if got := ts.count("api"); got != 3 {
				t.Fatalf("API calls = %d, want 3", got)
			}
		})
	}
}

func TestWeakAndUnsupportedKeysRejectedBeforeExchange(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384: %v", err)
	}
	cases := []struct {
		name string
		pem  string
		want string
	}{
		{name: "rsa-1024-pkcs8", pem: weakRSA1024PKCS8PEM, want: "2048"},
		{name: "ec-p384", pem: pkcs8PEM(t, p384), want: "P-256"},
		{name: "not-pem", pem: "definitely-not-a-pem-private-key-block", want: "PEM"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ts *tlsTestServer
			ts = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ts.incr("any")
				jsonResponse(w, http.StatusOK, map[string]any{"access_token": "ya29.unexpected"})
			}))
			saJSON := saJSONString(t, tc.pem, ts.Server.URL+"/token")
			c := ts.client(t, func(o *ClientOptions) {
				o.ServiceAccountJSON = []byte(saJSON)
			})
			_, err := c.getAPI(context.Background(), "iam", "/v1/ping", nil)
			if err == nil {
				t.Fatal("expected key rejection error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err.Error(), tc.want)
			}
			if strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "MII") {
				t.Fatalf("error leaks key material: %s", err.Error())
			}
			if got := ts.count("any"); got != 0 {
				t.Fatalf("network calls = %d, want 0 on weak key", got)
			}
		})
	}
}

func TestTokenURIStrictAllowlist(t *testing.T) {
	allowed := []string{tokenURIOAuth2, tokenURIV4}
	for _, u := range allowed {
		got, err := validateTokenURI(u, false)
		if err != nil || got != u {
			t.Fatalf("expected %q allowed, got %q err %v", u, got, err)
		}
	}
	if got, err := validateTokenURI("", false); err != nil || got != tokenURIOAuth2 {
		t.Fatalf("empty token_uri default = %q, %v", got, err)
	}
	badURIs := []string{
		"http://oauth2.googleapis.com/token",
		"https://user:pass@oauth2.googleapis.com/token",
		"https://user@oauth2.googleapis.com/token",
		"https://oauth2.googleapis.com/token?foo=bar",
		"https://oauth2.googleapis.com/token?next=https://evil.example",
		"https://oauth2.googleapis.com/token#frag",
		"https://oauth2.googleapis.com/token#",
		"https://evil.example.com/token",
		"https://oauth2.googleapis.com.evil.example.com/token",
		"https://www.googleapis.com/token",
		"https://oauth2.googleapis.com/v4/token",
		"https://oauth2.googleapis.com:8443/token",
		"https://oauth2.googleapis.com/token/",
		"https://oauth2.googleapis.com/%74oken",
		"oauth2.googleapis.com/token",
		"file:///etc/passwd",
	}
	for _, raw := range badURIs {
		if _, err := validateTokenURI(raw, false); err == nil {
			t.Fatalf("expected token_uri %q rejected by validateTokenURI", raw)
		}
	}

	rsaKey := rsaSigner2048(t)
	for _, raw := range badURIs {
		saJSON := saJSONString(t, pkcs8PEM(t, rsaKey), raw)
		c, err := NewGCPClient(ClientOptions{
			Getenv: func(string) string { return "" },
		})
		if err != nil {
			t.Fatalf("NewGCPClient production: %v", err)
		}
		c.rawSAJSON = []byte(saJSON)
		_, err = c.bearerToken(context.Background())
		if err == nil {
			t.Fatalf("production client accepted untrusted token_uri %q", raw)
		}
	}

	if _, err := NewGCPClient(ClientOptions{tokenURL: tokenURIOAuth2}); err == nil {
		t.Fatal("production client accepted tokenURL override without allowTestEndpoints")
	}
	if _, err := NewGCPClient(ClientOptions{apiBaseURL: "https://iam.googleapis.com"}); err == nil {
		t.Fatal("production client accepted apiBaseURL override without allowTestEndpoints")
	}
}

func TestCredentialsFileSafety(t *testing.T) {
	rsaKey := rsaSigner2048(t)
	pemKey := pkcs8PEM(t, rsaKey)

	var ts *tlsTestServer
	ts = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			ts.incr("token")
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if err := verifyJWTAssertion(r.Form.Get("assertion"), "RS256", ts.Server.URL+"/token", "test-sa@test-project-123.iam.gserviceaccount.com", &rsaKey.PublicKey, nil); err != nil {
				http.Error(w, "bad assertion", http.StatusUnauthorized)
				return
			}
			jsonResponse(w, http.StatusOK, map[string]any{"access_token": "ya29.fileCredToken999", "expires_in": 3600})
			return
		}
		if r.Header.Get("Authorization") != "Bearer ya29.fileCredToken999" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		jsonResponse(w, http.StatusOK, map[string]any{"ok": true})
	}))

	dir := t.TempDir()
	validPath := filepath.Join(dir, "sa.json")
	saJSON := saJSONString(t, pemKey, ts.Server.URL+"/token")
	if err := os.WriteFile(validPath, []byte(saJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("regular-file-via-env", func(t *testing.T) {
		c := ts.client(t, func(o *ClientOptions) {
			o.tokenURL = ""
			o.Getenv = func(k string) string {
				if k == "GOOGLE_APPLICATION_CREDENTIALS" {
					return validPath
				}
				return ""
			}
		})
		if _, err := c.getAPI(context.Background(), "iam", "/v1/ping", nil); err != nil {
			t.Fatalf("load via GOOGLE_APPLICATION_CREDENTIALS failed: %v", err)
		}
	})

	t.Run("symlink-refused", func(t *testing.T) {
		linkPath := filepath.Join(dir, "link.json")
		if err := os.Symlink(validPath, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := readCredentialsFile(linkPath); err == nil {
			t.Fatal("symlink credentials file was not rejected")
		}
		c := ts.client(t, func(o *ClientOptions) {
			o.Getenv = func(k string) string {
				if k == "GOOGLE_APPLICATION_CREDENTIALS" {
					return linkPath
				}
				return ""
			}
		})
		before := ts.count("token")
		if _, err := c.getAPI(context.Background(), "iam", "/v1/ping", nil); err == nil {
			t.Fatal("client accepted symlink credentials")
		}
		if ts.count("token") != before {
			t.Fatal("token endpoint called for symlink credentials")
		}
	})

	t.Run("oversized-refused", func(t *testing.T) {
		bigPath := filepath.Join(dir, "big.json")
		bigData := []byte("{\"private_key\":\"" + strings.Repeat("A", MaxCredFileSize) + "\"}")
		if err := os.WriteFile(bigPath, bigData, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readCredentialsFile(bigPath); err == nil {
			t.Fatal("oversized credentials file was not rejected")
		}
	})

	t.Run("directory-refused", func(t *testing.T) {
		if _, err := readCredentialsFile(dir); err == nil {
			t.Fatal("directory credentials path was not rejected")
		}
	})

	t.Run("inline-env-sa-json", func(t *testing.T) {
		c := ts.client(t, func(o *ClientOptions) {
			o.tokenURL = ""
			o.Getenv = func(k string) string {
				if k == "GCP_SERVICE_ACCOUNT_JSON" {
					return saJSON
				}
				return ""
			}
		})
		if _, err := c.getAPI(context.Background(), "iam", "/v1/ping", nil); err != nil {
			t.Fatalf("inline GCP_SERVICE_ACCOUNT_JSON failed: %v", err)
		}
	})
}

func TestPreProvidedAccessTokenSkipsExchange(t *testing.T) {
	const staticToken = "ya29.preProvidedToken_abcdef123456"
	var ts *tlsTestServer
	ts = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			ts.incr("token")
			http.Error(w, "should not be called", http.StatusInternalServerError)
			return
		}
		ts.incr("api")
		if r.Header.Get("Authorization") != "Bearer "+staticToken {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		jsonResponse(w, http.StatusOK, map[string]any{"ok": true})
	}))

	c := ts.client(t, func(o *ClientOptions) {
		o.Getenv = func(k string) string {
			if k == "GCP_ACCESS_TOKEN" {
				return staticToken
			}
			return ""
		}
	})
	for i := 0; i < 2; i++ {
		if _, err := c.getAPI(context.Background(), "iam", "/v1/ping", nil); err != nil {
			t.Fatalf("API call with GCP_ACCESS_TOKEN failed: %v", err)
		}
	}
	if ts.count("token") != 0 {
		t.Fatalf("token endpoint called %d times despite GCP_ACCESS_TOKEN", ts.count("token"))
	}

	c2 := ts.client(t, func(o *ClientOptions) {
		o.AccessToken = staticToken
	})
	if _, err := c2.getAPI(context.Background(), "iam", "/v1/ping", nil); err != nil {
		t.Fatalf("API call with opts.AccessToken failed: %v", err)
	}
}

func TestSecretScrubbingOnErrors(t *testing.T) {
	rsaKey := rsaSigner2048(t)
	pemKey := pkcs8PEM(t, rsaKey)
	saJSON := saJSONString(t, pemKey, "")

	var ts *tlsTestServer
	ts = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			assertion := r.Form.Get("assertion")
			msg := "invalid grant for " + assertion + " key " + pemKey + " tok ya29.leakedToken123456"
			jsonResponse(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": msg,
			})
			return
		}
		msg := "denied for Bearer ya29.apiLeakedSecret999 and Authorization: Bearer ya29.anotherSecret123"
		jsonResponse(w, http.StatusForbidden, map[string]any{
			"error": map[string]any{"code": 403, "message": msg, "status": "PERMISSION_DENIED"},
		})
	}))

	t.Run("token-error-scrubs-jwt-pem", func(t *testing.T) {
		c := ts.client(t, func(o *ClientOptions) {
			o.tokenURL = ""
			o.ServiceAccountJSON = []byte(saJSON)
		})
		_, err := c.bearerToken(context.Background())
		if err == nil {
			t.Fatal("expected token error")
		}
		msg := err.Error()
		for _, forbidden := range []string{"PRIVATE KEY", "MII", "eyJ", "ya29.leakedToken123456"} {
			if strings.Contains(msg, forbidden) {
				t.Fatalf("token error leaked secret fragment %q in: %s", forbidden, msg)
			}
		}
	})

	t.Run("api-error-scrubs-tokens", func(t *testing.T) {
		c := ts.client(t, func(o *ClientOptions) {
			o.AccessToken = "ya29.staticTokenSuperSecret777"
		})
		_, err := c.getAPI(context.Background(), "iam", "/v1/denied", nil)
		if err == nil {
			t.Fatal("expected API 403 error")
		}
		msg := err.Error()
		for _, forbidden := range []string{"ya29.apiLeakedSecret999", "ya29.anotherSecret123", "ya29.staticTokenSuperSecret777", "staticTokenSuperSecret777"} {
			if strings.Contains(msg, forbidden) {
				t.Fatalf("API error leaked token %q in: %s", forbidden, msg)
			}
		}
		var apiErr *GCPAPIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
			t.Fatalf("expected *GCPAPIError 403, got %T %v", err, err)
		}
	})

	t.Run("outer-redact-scrubs-env-secrets", func(t *testing.T) {
		secretTok := "ya29.envSecretToken_abcdef123456"
		msg := "error while using " + secretTok + " and key " + pemKey + " and JWT eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ4In0.c2lnbmF0dXJl"
		out := redactSecrets(msg, func(k string) string {
			if k == "GCP_ACCESS_TOKEN" {
				return secretTok
			}
			if k == "GCP_SERVICE_ACCOUNT_JSON" {
				return saJSON
			}
			return ""
		})
		if strings.Contains(out, "envSecretToken") || strings.Contains(out, "MII") || strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "c2lnbmF0dXJl") {
			t.Fatalf("redactSecrets failed to scrub: %s", out)
		}
	})
}

func TestConcurrentBearerTokenAndAPICallsRaceSafe(t *testing.T) {
	rsaKey := rsaSigner2048(t)
	pemKey := pkcs8PEM(t, rsaKey)
	var ts *tlsTestServer
	ts = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			ts.incr("token")
			if err := r.ParseForm(); err != nil {
				http.Error(w, "form", http.StatusBadRequest)
				return
			}
			if err := verifyJWTAssertion(r.Form.Get("assertion"), "RS256", ts.Server.URL+"/token", "test-sa@test-project-123.iam.gserviceaccount.com", &rsaKey.PublicKey, nil); err != nil {
				http.Error(w, "assertion", http.StatusUnauthorized)
				return
			}
			jsonResponse(w, http.StatusOK, map[string]any{"access_token": "ya29.concurrentToken_123", "expires_in": 3600})
			return
		}
		if r.Header.Get("Authorization") != "Bearer ya29.concurrentToken_123" {
			http.Error(w, "auth", http.StatusUnauthorized)
			return
		}
		jsonResponse(w, http.StatusOK, map[string]any{"ok": true})
	}))

	c := ts.client(t, func(o *ClientOptions) {
		o.tokenURL = ""
		o.ServiceAccountJSON = []byte(saJSONString(t, pemKey, ts.Server.URL+"/token"))
	})
	var wg sync.WaitGroup
	errCh := make(chan error, 24)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := c.getAPI(context.Background(), "iam", fmtIntPath(n), nil)
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent API error: %v", err)
	}
	if got := ts.count("token"); got != 1 {
		t.Fatalf("concurrent token exchange count = %d, want 1", got)
	}
}

func fmtIntPath(n int) string {
	return "/v1/ping/" + strconv.Itoa(n)
}
