package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestAzureClient(t *testing.T, tokenURL, armURL string, pool *x509.CertPool) *AzureClient {
	t.Helper()
	client, err := NewAzureClient(ClientOptions{
		TenantID:           testTenantID,
		ClientID:           "client-id",
		ClientSecret:       "supersecret-value",
		SubscriptionID:     testSubscriptionID,
		Timeout:            5 * time.Second,
		Now:                func() time.Time { return testNow },
		allowTestEndpoints: true,
		tokenBaseURL:       tokenURL,
		armBaseURL:         armURL,
		rootCAs:            pool,
	})
	if err != nil {
		t.Fatalf("NewAzureClient: %v", err)
	}
	return client
}

func newStaticARMClient(t *testing.T, armURL, accessToken string, pool *x509.CertPool) *AzureClient {
	t.Helper()
	client, err := NewAzureClient(ClientOptions{
		AccessToken:        accessToken,
		SubscriptionID:     testSubscriptionID,
		Timeout:            5 * time.Second,
		Now:                func() time.Time { return testNow },
		allowTestEndpoints: true,
		armBaseURL:         armURL,
		rootCAs:            pool,
	})
	if err != nil {
		t.Fatalf("NewAzureClient: %v", err)
	}
	return client
}

func TestOAuthTokenExchangeAndARMRequest(t *testing.T) {
	var tokenHits atomic.Int32
	var armRequests atomic.Int32
	var mu sync.Mutex
	var authHeaders []string
	tokenServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertTLS12(t, r.TLS)
		if r.Method != http.MethodPost || r.URL.Path != "/"+testTenantID+"/oauth2/v2.0/token" {
			t.Errorf("unexpected token request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "bad token request", http.StatusNotFound)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		want := map[string]string{
			"client_id":     "client-id",
			"client_secret": "supersecret-value",
			"grant_type":    "client_credentials",
			"scope":         "https://management.azure.com/.default",
		}
		for key, value := range want {
			if got := r.Form.Get(key); got != value {
				t.Errorf("form %s = %q, want %q", key, got, value)
			}
		}
		tokenHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"TOKEN-ABC","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenServer.Close()
	armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertTLS12(t, r.TLS)
		if r.Method != http.MethodGet {
			t.Errorf("ARM method = %s, want GET", r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/subscriptions/"+testSubscriptionID+"/providers/Microsoft.Storage/storageAccounts" {
			t.Errorf("unexpected ARM path: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("api-version") != "2023-01-01" {
			t.Errorf("api-version = %q", r.URL.Query().Get("api-version"))
			http.Error(w, "missing api-version", http.StatusBadRequest)
			return
		}
		auth := r.Header.Get("Authorization")
		mu.Lock()
		authHeaders = append(authHeaders, auth)
		mu.Unlock()
		if auth != "Bearer TOKEN-ABC" {
			t.Errorf("authorization = %q", auth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		armRequests.Add(1)
		_, _ = io.WriteString(w, `{"value":[{"id":"/subscriptions/x/accounts/acct","name":"acct","properties":{"allowBlobPublicAccess":true}}]}`)
	}))
	defer armServer.Close()

	client := newTestAzureClient(t, tokenServer.URL, armServer.URL, certPoolFor(tokenServer, armServer))
	listURL := armListURL(client, subscriptionPath(client, "/providers/Microsoft.Storage/storageAccounts"), "2023-01-01")
	body, err := client.armGet(context.Background(), listURL)
	if err != nil {
		t.Fatalf("armGet: %v", err)
	}
	if !strings.Contains(string(body), "acct") {
		t.Fatalf("unexpected ARM body: %s", body)
	}
	if _, err := client.armGet(context.Background(), listURL); err != nil {
		t.Fatalf("second armGet: %v", err)
	}
	if tokenHits.Load() != 1 {
		t.Fatalf("token endpoint hits = %d, want 1 (cached)", tokenHits.Load())
	}
	if armRequests.Load() != 2 {
		t.Fatalf("ARM requests = %d, want 2", armRequests.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(authHeaders) != 2 || authHeaders[0] != "Bearer TOKEN-ABC" || authHeaders[1] != "Bearer TOKEN-ABC" {
		t.Fatalf("authorization headers = %v", authHeaders)
	}
}

func TestPreProvidedAccessTokenSkipsTokenExchange(t *testing.T) {
	var tokenHits atomic.Int32
	tokenServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer tokenServer.Close()
	var gotAuth string
	armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"value":[]}`)
	}))
	defer armServer.Close()
	client := newStaticARMClient(t, armServer.URL, "PRESET-TOKEN", certPoolFor(armServer))
	if _, err := client.armGet(context.Background(), client.armURL("/subscriptions/"+testSubscriptionID+"/providers/Microsoft.Storage/storageAccounts", url.Values{"api-version": {"2023-01-01"}})); err != nil {
		t.Fatalf("armGet: %v", err)
	}
	if tokenHits.Load() != 0 {
		t.Fatalf("token endpoint hits = %d, want 0", tokenHits.Load())
	}
	if gotAuth != "Bearer PRESET-TOKEN" {
		t.Fatalf("authorization = %q", gotAuth)
	}
}

func TestSecretsNeverLeakInErrors(t *testing.T) {
	tokenServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid_client_supersecret-value","error_description":"echo supersecret-value"}`)
	}))
	defer tokenServer.Close()
	armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unused", http.StatusInternalServerError)
	}))
	defer armServer.Close()
	client := newTestAzureClient(t, tokenServer.URL, armServer.URL, certPoolFor(tokenServer, armServer))
	_, err := client.armGet(context.Background(), client.armURL("/subscriptions/"+testSubscriptionID+"/providers/Microsoft.Storage/storageAccounts", url.Values{"api-version": {"2023-01-01"}}))
	if err == nil {
		t.Fatalf("expected token exchange failure")
	}
	msg := err.Error()
	for _, forbidden := range []string{"supersecret-value", "Bearer ", "client_secret"} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("token error leaked %q: %s", forbidden, msg)
		}
	}
	if !strings.Contains(msg, "HTTP 401") {
		t.Fatalf("token error missing status: %s", msg)
	}

	const leakedToken = "TOKEN-ARM-LEAK-987"
	armErrorServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":{"code":"ServerError","message":"echo `+leakedToken+` Authorization: Bearer `+leakedToken+`"}}`)
	}))
	defer armErrorServer.Close()
	armClient := newStaticARMClient(t, armErrorServer.URL, leakedToken, certPoolFor(armErrorServer))
	_, err = armClient.armGet(context.Background(), armClient.armURL("/subscriptions/"+testSubscriptionID+"/providers/Microsoft.Storage/storageAccounts", url.Values{"api-version": {"2023-01-01"}}))
	if err == nil {
		t.Fatalf("expected ARM failure")
	}
	if strings.Contains(err.Error(), leakedToken) || strings.Contains(err.Error(), "Bearer "+leakedToken) {
		t.Fatalf("ARM error leaked token: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("ARM error was not redacted: %s", err.Error())
	}

	raw := "Authorization: Bearer abc.def.ghi client_secret=topsecret access_token: another eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
	scrubbed := scrubSecretsText(raw)
	for _, forbidden := range []string{"abc.def.ghi", "topsecret", "another", "eyJhbGciOiJIUzI1NiJ9"} {
		if strings.Contains(scrubbed, forbidden) {
			t.Fatalf("scrubSecretsText leaked %q: %s", forbidden, scrubbed)
		}
	}
	redacted := redactSecrets("secret=env-secret token=env-token", func(key string) string {
		switch key {
		case "AZURE_CLIENT_SECRET":
			return "env-secret"
		case "AZURE_ACCESS_TOKEN":
			return "env-token"
		}
		return ""
	})
	if strings.Contains(redacted, "env-secret") || strings.Contains(redacted, "env-token") {
		t.Fatalf("redactSecrets leaked env secret: %s", redacted)
	}
}

func TestClientValidationRejectsUnsafeIdentifiers(t *testing.T) {
	validTenants := []string{testTenantID, "contoso.onmicrosoft.com", "tenant123", "TENANT-1"}
	for _, tenant := range validTenants {
		if err := validateTenantID(tenant); err != nil {
			t.Fatalf("validateTenantID(%q): %v", tenant, err)
		}
	}
	invalidTenants := []string{
		"", "../evil", "tenant/child", "tenant?x=1", "tenant#frag", "tenant%2fchild", "a..b",
		"bad tenant", "tenant\\evil", strings.Repeat("a", 129), "-leading", "trailing-", "tenant:443",
	}
	for _, tenant := range invalidTenants {
		if err := validateTenantID(tenant); err == nil {
			t.Fatalf("validateTenantID(%q) succeeded, want error", tenant)
		}
	}
	if _, err := NewAzureClient(ClientOptions{
		TenantID:       "../evil",
		ClientID:       "client-id",
		ClientSecret:   "secret",
		SubscriptionID: testSubscriptionID,
	}); err == nil {
		t.Fatalf("NewAzureClient accepted traversal tenant")
	}
	if _, err := NewAzureClient(ClientOptions{
		TenantID:       testTenantID,
		ClientID:       "bad/id",
		ClientSecret:   "secret",
		SubscriptionID: testSubscriptionID,
	}); err == nil || !strings.Contains(err.Error(), "client ID") {
		t.Fatalf("invalid client ID error = %v", err)
	}
	if _, err := NewAzureClient(ClientOptions{SubscriptionID: testSubscriptionID}); err == nil {
		t.Fatalf("expected error without credentials")
	}
	if _, err := NewAzureClient(ClientOptions{TenantID: testTenantID, SubscriptionID: testSubscriptionID}); err == nil {
		t.Fatalf("expected error without client secret")
	}

	invalidSubs := []string{
		"", "not-a-uuid", "../" + testSubscriptionID, testSubscriptionID + "/../x",
		"11111111-2222-3333-4444-55555555555", "zzzzzzzz-2222-3333-4444-555555555555",
	}
	for _, sub := range invalidSubs {
		if _, err := validateSubscriptionID(sub); err == nil {
			t.Fatalf("validateSubscriptionID(%q) succeeded, want error", sub)
		}
		if _, err := NewAzureClient(ClientOptions{AccessToken: "token", SubscriptionID: sub}); err == nil {
			t.Fatalf("NewAzureClient accepted subscription %q", sub)
		}
	}
	if sub, err := validateSubscriptionID(strings.ToUpper(testSubscriptionID)); err != nil || sub == "" {
		t.Fatalf("uppercase subscription UUID rejected: %v", err)
	}

	if _, err := NewAzureClient(ClientOptions{Airgap: true, AccessToken: "token", SubscriptionID: testSubscriptionID}); !errors.Is(err, ErrAirgapBlocked) {
		t.Fatalf("airgap client error = %v, want ErrAirgapBlocked", err)
	}

	client, err := NewAzureClient(ClientOptions{
		AccessToken:        "token",
		SubscriptionID:     testSubscriptionID,
		tokenBaseURL:       "https://evil.example",
		armBaseURL:         "https://evil.example",
		allowTestEndpoints: false,
	})
	if err != nil {
		t.Fatalf("NewAzureClient default endpoints: %v", err)
	}
	if client.tokenBase.Host != "login.microsoftonline.com" || client.armBase.Host != "management.azure.com" {
		t.Fatalf("test hooks overrode production endpoints: %s %s", client.tokenBase, client.armBase)
	}
	for _, tc := range []struct {
		name   string
		opts   ClientOptions
		substr string
	}{
		{name: "http token base", opts: ClientOptions{allowTestEndpoints: true, tokenBaseURL: "http://127.0.0.1:1"}, substr: "https"},
		{name: "userinfo arm base", opts: ClientOptions{allowTestEndpoints: true, armBaseURL: "https://user:pass@example.com"}, substr: "user information"},
		{name: "path arm base", opts: ClientOptions{allowTestEndpoints: true, armBaseURL: "https://example.com/path"}, substr: "path"},
		{name: "query token base", opts: ClientOptions{allowTestEndpoints: true, tokenBaseURL: "https://example.com?x=1"}, substr: "query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			opts.AccessToken = "token"
			opts.SubscriptionID = testSubscriptionID
			_, err := NewAzureClient(opts)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.substr) {
				t.Fatalf("NewAzureClient error = %v, want substring %q", err, tc.substr)
			}
		})
	}
}

func TestRedirectsRejected(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = io.WriteString(w, `{"value":[]}`)
	}))
	defer target.Close()

	t.Run("ARM redirect", func(t *testing.T) {
		armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/landed", http.StatusFound)
		}))
		defer armServer.Close()
		client := newStaticARMClient(t, armServer.URL, "ARM-TOKEN", certPoolFor(armServer))
		_, err := client.armGet(context.Background(), client.armURL("/subscriptions/"+testSubscriptionID+"/providers/Microsoft.Storage/storageAccounts", url.Values{"api-version": {"2023-01-01"}}))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "redirect") {
			t.Fatalf("redirect error = %v", err)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("redirect was followed: %d hits", targetHits.Load())
		}
	})

	t.Run("token redirect", func(t *testing.T) {
		tokenServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/landed", http.StatusTemporaryRedirect)
		}))
		defer tokenServer.Close()
		armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"value":[]}`)
		}))
		defer armServer.Close()
		client := newTestAzureClient(t, tokenServer.URL, armServer.URL, certPoolFor(tokenServer, armServer))
		_, err := client.armGet(context.Background(), client.armURL("/subscriptions/"+testSubscriptionID+"/providers/Microsoft.Storage/storageAccounts", url.Values{"api-version": {"2023-01-01"}}))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "redirect") {
			t.Fatalf("token redirect error = %v", err)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("token redirect was followed: %d hits", targetHits.Load())
		}
	})
}

func TestNextLinkSecurityAndPagination(t *testing.T) {
	var attackerHits atomic.Int32
	var attackerAuth atomic.Value
	attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		attackerAuth.Store(r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"value":[]}`)
	}))
	defer attacker.Close()

	var baseServer *httptest.Server
	var pageHits atomic.Int32
	baseServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pageHits.Add(1)
		baseURL, _ := url.Parse(baseServer.URL)
		switch r.URL.Path {
		case "/start":
			body, _ := json.Marshal(map[string]any{
				"value":    []any{},
				"nextLink": attacker.URL + "/steal",
			})
			_, _ = w.Write(body)
		case "/next":
			_, _ = io.WriteString(w, `{"value":[{"id":"one"}]}`)
		case "/loop":
			_, _ = io.WriteString(w, `{"value":[{"id":"loop"}],"nextLink":"`+baseServer.URL+`/loop"}`)
		case "/insecure":
			body, _ := json.Marshal(map[string]any{
				"value":    []any{},
				"nextLink": "http://" + baseURL.Host + "/next",
			})
			_, _ = w.Write(body)
		case "/userinfo":
			body, _ := json.Marshal(map[string]any{
				"value":    []any{},
				"nextLink": "https://user:pass@" + baseURL.Host + "/next",
			})
			_, _ = w.Write(body)
		case "/fragment":
			body, _ := json.Marshal(map[string]any{
				"value":    []any{},
				"nextLink": baseServer.URL + "/next#frag",
			})
			_, _ = w.Write(body)
		case "/traversal":
			body, _ := json.Marshal(map[string]any{
				"value":    []any{},
				"nextLink": baseServer.URL + "/subscriptions/../next",
			})
			_, _ = w.Write(body)
		case "/encoded-traversal":
			body, _ := json.Marshal(map[string]any{
				"value":    []any{},
				"nextLink": baseServer.URL + "/subscriptions/%2e%2e/next",
			})
			_, _ = w.Write(body)
		case "/different-port":
			body, _ := json.Marshal(map[string]any{
				"value":    []any{},
				"nextLink": attacker.URL + "/other",
			})
			_, _ = w.Write(body)
		case "/valid-pagination":
			if r.URL.Query().Get("page") == "2" {
				_, _ = io.WriteString(w, `{"value":[{"id":"two"}]}`)
				return
			}
			body, _ := json.Marshal(map[string]any{
				"value":    []any{map[string]any{"id": "one"}},
				"nextLink": baseServer.URL + "/valid-pagination?page=2",
			})
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer baseServer.Close()
	client := newStaticARMClient(t, baseServer.URL, "ARM-SECRET-TOKEN", certPoolFor(baseServer, attacker))

	rejectCases := []struct {
		name string
		path string
		want string
	}{
		{name: "untrusted host", path: "/start", want: "host is not allowed"},
		{name: "insecure scheme", path: "/insecure", want: "https"},
		{name: "userinfo", path: "/userinfo", want: "user information"},
		{name: "fragment", path: "/fragment", want: "fragment"},
		{name: "path traversal", path: "/traversal", want: "path traversal"},
		{name: "encoded path traversal", path: "/encoded-traversal", want: "path traversal"},
		{name: "different port", path: "/different-port", want: "host is not allowed"},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			var collected []string
			truncated, err := client.collectARM(context.Background(), baseServer.URL+tc.path, func(raw json.RawMessage) error {
				collected = append(collected, string(raw))
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("collectARM error = %v, want substring %q", err, tc.want)
			}
			if truncated {
				t.Fatalf("unexpected truncation on rejected nextLink")
			}
			if attackerHits.Load() != 0 {
				t.Fatalf("attacker received %d requests", attackerHits.Load())
			}
			if value := attackerAuth.Load(); value != nil && value.(string) != "" {
				t.Fatalf("authorization header leaked: %v", value)
			}
		})
	}

	var validRaws []string
	truncated, err := client.collectARM(context.Background(), baseServer.URL+"/valid-pagination", func(raw json.RawMessage) error {
		validRaws = append(validRaws, string(raw))
		return nil
	})
	if err != nil {
		t.Fatalf("valid pagination: %v", err)
	}
	if truncated || len(validRaws) != 2 {
		t.Fatalf("valid pagination truncated=%t raws=%v", truncated, validRaws)
	}

	pageHits.Store(0)
	var loopItems atomic.Int32
	truncated, err = client.collectARM(context.Background(), baseServer.URL+"/loop", func(raw json.RawMessage) error {
		loopItems.Add(1)
		return nil
	})
	if err != nil {
		t.Fatalf("loop pagination: %v", err)
	}
	if !truncated {
		t.Fatalf("loop pagination should be truncated")
	}
	if pageHits.Load() != maxLivePages || loopItems.Load() != maxLivePages {
		t.Fatalf("loop pages=%d items=%d, want %d", pageHits.Load(), loopItems.Load(), maxLivePages)
	}
}

func TestResponseBodyCaps(t *testing.T) {
	t.Run("token body cap", func(t *testing.T) {
		tokenServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"`+strings.Repeat("a", MaxTokenBodySize+16)+`"}`)
		}))
		defer tokenServer.Close()
		armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"value":[]}`)
		}))
		defer armServer.Close()
		client := newTestAzureClient(t, tokenServer.URL, armServer.URL, certPoolFor(tokenServer, armServer))
		_, err := client.armGet(context.Background(), client.armURL("/subscriptions/"+testSubscriptionID+"/providers/Microsoft.Storage/storageAccounts", url.Values{"api-version": {"2023-01-01"}}))
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("token body cap error = %v", err)
		}
	})

	t.Run("ARM body cap", func(t *testing.T) {
		armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			chunk := make([]byte, 64<<10)
			for written := 0; written <= MaxResponseBodySize; written += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}))
		defer armServer.Close()
		client := newStaticARMClient(t, armServer.URL, "ARM-TOKEN", certPoolFor(armServer))
		_, err := client.armGet(context.Background(), client.armURL("/subscriptions/"+testSubscriptionID+"/providers/Microsoft.Storage/storageAccounts", url.Values{"api-version": {"2023-01-01"}}))
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("ARM body cap error = %v", err)
		}
	})
}

func TestClientTransportHardening(t *testing.T) {
	client, err := NewAzureClient(ClientOptions{
		AccessToken:    "token",
		SubscriptionID: testSubscriptionID,
		Timeout:        7 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewAzureClient: %v", err)
	}
	transport, ok := client.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T", client.httpClient.Transport)
	}
	if transport.Proxy != nil {
		t.Fatalf("proxy must be nil")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS config = %+v, want MinVersion TLS 1.2", transport.TLSClientConfig)
	}
	if transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("InsecureSkipVerify must be false")
	}
	if client.httpClient.Timeout != 7*time.Second {
		t.Fatalf("timeout = %v", client.httpClient.Timeout)
	}
	if client.httpClient.CheckRedirect == nil {
		t.Fatalf("CheckRedirect must be set")
	}
	if err := client.httpClient.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect error = %v, want ErrUseLastResponse", err)
	}

	airgapClient := &AzureClient{airgap: true}
	if _, err := CollectLiveSnapshot(context.Background(), airgapClient); !errors.Is(err, ErrAirgapBlocked) {
		t.Fatalf("airgap live collection error = %v", err)
	}
	if _, err := CollectLiveSnapshot(context.Background(), nil); err == nil {
		t.Fatalf("nil client should fail")
	}
	if _, err := airgapClient.armGet(context.Background(), "https://management.azure.com/subscriptions/x"); !errors.Is(err, ErrAirgapBlocked) {
		t.Fatalf("airgap armGet error = %v", err)
	}
	if _, err := airgapClient.ensureToken(context.Background()); !errors.Is(err, ErrAirgapBlocked) {
		t.Fatalf("airgap ensureToken error = %v", err)
	}
	if _, err := NewAzureClient(ClientOptions{
		AccessToken:    "token",
		SubscriptionID: testSubscriptionID,
		Timeout:        -1,
	}); err != nil {
		t.Fatalf("negative timeout should default: %v", err)
	}
}

func TestARMErrorParsingAndAccessDenied(t *testing.T) {
	armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"code":"AuthorizationFailed","message":"The client does not have authorization to perform action"}}`)
	}))
	defer armServer.Close()
	client := newStaticARMClient(t, armServer.URL, "ARM-TOKEN", certPoolFor(armServer))
	_, err := client.armGet(context.Background(), client.armURL("/subscriptions/"+testSubscriptionID+"/providers/Microsoft.KeyVault/vaults", url.Values{"api-version": {"2023-02-01"}}))
	if err == nil {
		t.Fatalf("expected ARM error")
	}
	var azureErr *AzureError
	if !errors.As(err, &azureErr) {
		t.Fatalf("error type = %T", err)
	}
	if azureErr.StatusCode != http.StatusForbidden || azureErr.Code != "AuthorizationFailed" {
		t.Fatalf("unexpected AzureError: %+v", azureErr)
	}
	if !isAccessDenied(err) {
		t.Fatalf("403 AuthorizationFailed must be access denied")
	}
	if !strings.Contains(err.Error(), "AuthorizationFailed") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("error string = %s", err.Error())
	}
}
