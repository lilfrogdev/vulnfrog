package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestClient(t *testing.T, srv *httptest.Server, cfg Config) *Client {
	t.Helper()
	cfg.BaseURL = srv.URL
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func TestDoJSONRoundTrip(t *testing.T) {
	var mu sync.Mutex
	var gotMethod, gotQuery, gotAccept, gotContentType, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotMethod, gotQuery, gotAccept, gotContentType, gotBody = r.Method, r.URL.RawQuery, r.Header.Get("Accept"), r.Header.Get("Content-Type"), string(body)
		mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			_, _ = io.WriteString(w, `{"value":"ok","count":2}`)
		case http.MethodPost:
			_, _ = io.WriteString(w, `{"value":"hello","count":1}`)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, srv, Config{UserAgent: "test-agent/1"})

	type reply struct {
		Value string `json:"value"`
		Count int    `json:"count"`
	}
	query := url.Values{"a": {"1"}, "b": {"two"}}
	got, err := Do[struct{}, reply](context.Background(), c, http.MethodGet, "/api/v1/echo", query, nil)
	if err != nil {
		t.Fatalf("GET Do: %v", err)
	}
	if got.Value != "ok" || got.Count != 2 {
		t.Fatalf("GET reply = %+v", got)
	}
	mu.Lock()
	if gotMethod != http.MethodGet || gotQuery != "a=1&b=two" || gotAccept != "application/json" || gotContentType != "" {
		t.Fatalf("GET request method=%q query=%q accept=%q content-type=%q", gotMethod, gotQuery, gotAccept, gotContentType)
	}
	mu.Unlock()

	type request struct {
		Name string `json:"name"`
	}
	posted, err := Do[request, reply](context.Background(), c, http.MethodPost, "/api/v1/echo", nil, &request{Name: "hello"})
	if err != nil {
		t.Fatalf("POST Do: %v", err)
	}
	if posted.Value != "hello" || posted.Count != 1 {
		t.Fatalf("POST reply = %+v", posted)
	}
	mu.Lock()
	if gotMethod != http.MethodPost || gotContentType != "application/json" || gotBody != `{"name":"hello"}` {
		t.Fatalf("POST request method=%q content-type=%q body=%q", gotMethod, gotContentType, gotBody)
	}
	mu.Unlock()
}

func TestDoNoContentAnd204(t *testing.T) {
	var methods []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c := newTestClient(t, srv, Config{})

	if _, err := Do[struct{}, struct{ OK bool }](context.Background(), c, http.MethodDelete, "/api/v1/resource/1", nil, nil); err == nil {
		t.Fatalf("DELETE Do expected decode error on HTTP 204, got nil")
	}
	type req struct {
		ID string `json:"id"`
	}
	if err := DoNoContent(context.Background(), c, http.MethodPost, "/api/v1/resource/1/action", nil, &req{ID: "r1"}); err != nil {
		t.Fatalf("DoNoContent: %v", err)
	}
	mu.Lock()
	if len(methods) != 2 || methods[0] != http.MethodDelete || methods[1] != http.MethodPost {
		t.Fatalf("methods = %v", methods)
	}
	mu.Unlock()
}

func TestDoAuthHeaders(t *testing.T) {
	type seen struct {
		APIKey    string
		Auth      string
		Workspace string
	}
	var reqs []seen
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs = append(reqs, seen{
			APIKey:    r.Header.Get("X-API-Key"),
			Auth:      r.Header.Get("Authorization"),
			Workspace: r.Header.Get("X-Workspace-ID"),
		})
		mu.Unlock()
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	apiClient := newTestClient(t, srv, Config{APIKey: "k1", WorkspaceID: "ws_alpha"})
	if _, err := Do[struct{}, struct{}](context.Background(), apiClient, http.MethodGet, "/api/v1/health", nil, nil); err != nil {
		t.Fatalf("api key Do: %v", err)
	}
	if _, err := Do[struct{}, struct{}](context.Background(), apiClient.WithWorkspace("ws_beta"), http.MethodGet, "/api/v1/health", nil, nil); err != nil {
		t.Fatalf("with workspace Do: %v", err)
	}
	bearerClient := newTestClient(t, srv, Config{APIKey: "k1", BearerToken: "b1", WorkspaceID: "ws_gamma"})
	if _, err := Do[struct{}, struct{}](context.Background(), bearerClient, http.MethodGet, "/api/v1/health", nil, nil); err != nil {
		t.Fatalf("bearer Do: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 3 {
		t.Fatalf("requests = %d, want 3", len(reqs))
	}
	if reqs[0].APIKey != "" || reqs[0].Auth != "Bearer k1" || reqs[0].Workspace != "ws_alpha" {
		t.Fatalf("request 0 = %+v", reqs[0])
	}
	if reqs[1].APIKey != "" || reqs[1].Auth != "Bearer k1" || reqs[1].Workspace != "ws_beta" {
		t.Fatalf("request 1 = %+v", reqs[1])
	}
	if reqs[2].Auth != "Bearer b1" || reqs[2].APIKey != "" || reqs[2].Workspace != "ws_gamma" {
		t.Fatalf("request 2 = %+v", reqs[2])
	}
}

func TestCallerHTTPClientRedirectPolicy(t *testing.T) {
	var mu sync.Mutex
	targetHits := 0
	targetAuth := []string{}
	finalAuth := ""
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		targetHits++
		targetAuth = append(targetAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, `{}`)
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/final":
			mu.Lock()
			finalAuth = r.Header.Get("Authorization")
			mu.Unlock()
			_, _ = io.WriteString(w, `{}`)
		case "/same":
			http.Redirect(w, r, "/final", http.StatusFound)
		default:
			http.Redirect(w, r, target.URL+"/stolen", http.StatusFound)
		}
	}))
	defer origin.Close()

	for _, withCustom := range []bool{false, true} {
		mu.Lock()
		targetHits, targetAuth = 0, nil
		mu.Unlock()
		customCalls := 0
		supplied := &http.Client{}
		if withCustom {
			supplied.CheckRedirect = func(req *http.Request, via []*http.Request) error {
				customCalls++
				return nil
			}
		}
		c, err := New(Config{BaseURL: origin.URL, APIKey: "k1", HTTPClient: supplied})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := Do[struct{}, struct{}](context.Background(), c, http.MethodGet, "/cross", nil, nil); err == nil || !strings.Contains(err.Error(), "refusing cross-origin redirect") {
			t.Fatalf("custom=%t cross-origin error = %v", withCustom, err)
		}
		mu.Lock()
		hits := targetHits
		mu.Unlock()
		if hits != 0 {
			t.Fatalf("custom=%t target hits = %d, want 0", withCustom, hits)
		}
		if withCustom && customCalls != 0 {
			t.Fatalf("custom CheckRedirect called %d times for cross-origin redirect", customCalls)
		}
	}

	mu.Lock()
	targetHits, targetAuth = 0, nil
	finalAuth = ""
	mu.Unlock()
	customCalls := 0
	supplied := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		customCalls++
		return nil
	}}
	c, err := New(Config{BaseURL: origin.URL, APIKey: "k1", HTTPClient: supplied})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if supplied.CheckRedirect == nil {
		t.Fatal("caller CheckRedirect mutated")
	}
	if _, err := Do[struct{}, struct{}](context.Background(), c, http.MethodGet, "/same", nil, nil); err != nil {
		t.Fatalf("same-origin redirect: %v", err)
	}
	if customCalls != 1 {
		t.Fatalf("custom CheckRedirect calls = %d, want 1", customCalls)
	}
	mu.Lock()
	gotFinalAuth := finalAuth
	mu.Unlock()
	if gotFinalAuth != "Bearer k1" {
		t.Fatalf("same-origin redirect Authorization = %q", gotFinalAuth)
	}

	base, err := New(Config{BaseURL: origin.URL, APIKey: "k1"})
	if err != nil {
		t.Fatalf("New base: %v", err)
	}
	supplied = &http.Client{}
	withHC := base.WithHTTPClient(supplied)
	if withHC.HTTPClient() == supplied {
		t.Fatal("WithHTTPClient did not clone caller client")
	}
	if _, err := Do[struct{}, struct{}](context.Background(), withHC, http.MethodGet, "/cross", nil, nil); err == nil || !strings.Contains(err.Error(), "refusing cross-origin redirect") {
		t.Fatalf("WithHTTPClient cross-origin error = %v", err)
	}
	mu.Lock()
	hits := targetHits
	mu.Unlock()
	if hits != 0 {
		t.Fatalf("WithHTTPClient target hits = %d, want 0", hits)
	}
}

func TestListEnvelopesRequireKey(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		call      func(*Client) (int, error)
		wantErr   string
		wantCount int
	}{
		{
			name: "hosts missing key",
			body: `{}`,
			call: func(c *Client) (int, error) {
				hosts, err := c.ListHosts(context.Background())
				return len(hosts), err
			},
			wantErr: `missing "hosts" field`,
		},
		{
			name: "hosts empty array",
			body: `{"hosts":[]}`,
			call: func(c *Client) (int, error) {
				hosts, err := c.ListHosts(context.Background())
				return len(hosts), err
			},
		},
		{
			name: "hosts bare array",
			body: `[]`,
			call: func(c *Client) (int, error) {
				hosts, err := c.ListHosts(context.Background())
				return len(hosts), err
			},
		},
		{
			name: "findings missing key",
			body: `{}`,
			call: func(c *Client) (int, error) {
				findings, err := c.ListFindings(context.Background(), "", "", "", "", "", 0)
				return len(findings), err
			},
			wantErr: `missing "findings" field`,
		},
		{
			name: "findings empty array",
			body: `{"findings":[]}`,
			call: func(c *Client) (int, error) {
				findings, err := c.ListFindings(context.Background(), "", "", "", "", "", 0)
				return len(findings), err
			},
		},
		{
			name: "findings bare array",
			body: `[]`,
			call: func(c *Client) (int, error) {
				findings, err := c.ListFindings(context.Background(), "", "", "", "", "", 0)
				return len(findings), err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c := newTestClient(t, srv, Config{})
			count, err := tc.call(c)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if count != tc.wantCount {
				t.Fatalf("count = %d, want %d", count, tc.wantCount)
			}
		})
	}
}

func TestAPIErrorDecoding(t *testing.T) {
	t.Run("structured 401 hint", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
		}))
		defer srv.Close()
		c := newTestClient(t, srv, Config{})
		_, err := Do[struct{}, struct{}](context.Background(), c, http.MethodGet, "/api/v1/auth/me", nil, nil)
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("error = %v, want *APIError", err)
		}
		if apiErr.StatusCode != http.StatusUnauthorized || apiErr.Code != "unauthorized" || apiErr.Message != "unauthorized" {
			t.Fatalf("api error = %+v", apiErr)
		}
		want := "HTTP 401: unauthorized (hint: run 'vulnfrog login <server-url>' or set VULNFROG_URL and VULNFROG_API_KEY)"
		if err.Error() != want {
			t.Fatalf("Error() = %q, want %q", err.Error(), want)
		}
	})

	t.Run("error description and non-string field", func(t *testing.T) {
		c := newAPITestClientNoServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"authorization_pending","error_description":123}`)
		})
		_, err := Do[struct{}, struct{}](context.Background(), c, http.MethodGet, "/api/v1/auth/me", nil, nil)
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("error = %v, want *APIError", err)
		}
		if apiErr.Code != "authorization_pending" || apiErr.Message != "authorization_pending" {
			t.Fatalf("api error = %+v", apiErr)
		}

		desc := newAPITestClientNoServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"conflict","error_description":"already exists"}`)
		})
		_, err = Do[struct{}, struct{}](context.Background(), desc, http.MethodGet, "/api/v1/auth/me", nil, nil)
		if !errors.As(err, &apiErr) {
			t.Fatalf("error = %v, want *APIError", err)
		}
		if apiErr.Code != "conflict" || apiErr.Message != "already exists" {
			t.Fatalf("api error = %+v", apiErr)
		}
	})

	t.Run("plain text fallback", func(t *testing.T) {
		c := newAPITestClientNoServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "  backend exploded  ")
		})
		_, err := Do[struct{}, struct{}](context.Background(), c, http.MethodGet, "/api/v1/auth/me", nil, nil)
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("error = %v, want *APIError", err)
		}
		if apiErr.StatusCode != http.StatusInternalServerError || apiErr.Message != "backend exploded" || apiErr.Code != "" {
			t.Fatalf("api error = %+v", apiErr)
		}
		if err.Error() != "HTTP 500: backend exploded" {
			t.Fatalf("Error() = %q", err.Error())
		}
	})
}

func newAPITestClientNoServer(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return newTestClient(t, srv, Config{})
}

func TestDoContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()
	c := newTestClient(t, srv, Config{Timeout: 5 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Do[struct{}, struct{}](ctx, c, http.MethodGet, "/api/v1/health", nil, nil)
	if err == nil {
		t.Fatal("canceled Do returned nil error")
	}
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("error = %v, want context cancellation", err)
	}
}

func TestDoOversizedResponseProtection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 128))
	}))
	defer srv.Close()
	c := newTestClient(t, srv, Config{})
	c.maxResponseBytes = 32
	_, err := Do[struct{}, struct{}](context.Background(), c, http.MethodGet, "/api/v1/health", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "response exceeds 32 byte limit") {
		t.Fatalf("oversized error = %v, want limit error", err)
	}
}

func TestNewValidatesBaseURL(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty base URL accepted")
	}
	if _, err := New(Config{BaseURL: "ftp://example.com"}); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
	if _, err := New(Config{BaseURL: "http://example.com"}); err == nil {
		t.Fatal("non-loopback http accepted without AllowInsecureHTTP")
	}
	if _, err := New(Config{BaseURL: "http://example.com", AllowInsecureHTTP: true}); err != nil {
		t.Fatalf("loopback/insecure allowed URL rejected: %v", err)
	}
	c, err := New(Config{BaseURL: "http://127.0.0.1:8080/"})
	if err != nil {
		t.Fatalf("loopback http URL rejected: %v", err)
	}
	if c.BaseURL() != "http://127.0.0.1:8080" {
		t.Fatalf("BaseURL() = %q", c.BaseURL())
	}
	if c.HTTPClient() == nil {
		t.Fatal("HTTPClient() returned nil")
	}
}

func TestTypedHealthAndRequestEncoding(t *testing.T) {
	var mu sync.Mutex
	var body string
	var query string
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		body, query, auth = string(raw), r.URL.RawQuery, r.Header.Get("Authorization")
		mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/health":
			_, _ = io.WriteString(w, `{"status":"ok","version":"1.0","mode":"hub","fips_build":false,"airgap_mode":false,"log_driver":"stdout"}`)
		case "/api/v1/enrollment-tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"token":{"id":"enr_1"},"raw_token":"vfe_abc","install_command":"cmd","server_url":"https://hub.example"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not found"}`)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, srv, Config{BearerToken: "tok"})

	health, err := c.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if health.Status != "ok" || health.Version != "1.0" {
		t.Fatalf("health = %+v", health)
	}

	tok, err := c.CreateEnrollmentToken(context.Background(), "prod", 60)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	if tok.Token.ID != "enr_1" || tok.RawToken != "vfe_abc" || tok.InstallCommand != "cmd" {
		t.Fatalf("token = %+v", tok)
	}
	mu.Lock()
	bodyCopy, authCopy := body, auth
	mu.Unlock()
	if authCopy != "Bearer tok" {
		t.Fatalf("authorization = %q", authCopy)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(bodyCopy), &decoded); err != nil {
		t.Fatalf("request body not JSON: %v (%q)", err, bodyCopy)
	}
	if decoded["label"] != "prod" || decoded["ttl_minutes"] != float64(60) {
		t.Fatalf("request body = %v", decoded)
	}
	if query != "" {
		t.Fatalf("unexpected query = %q", query)
	}
}
