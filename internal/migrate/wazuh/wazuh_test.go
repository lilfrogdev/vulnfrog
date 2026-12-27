package wazuh

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func serverCACertPEM(t *testing.T, srv *httptest.Server) []byte {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("test server has no certificate")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func newTestClient(t *testing.T, srv *httptest.Server, mutate func(*ClientConfig)) *Client {
	t.Helper()
	cfg := DefaultClientConfig()
	cfg.BaseURL = srv.URL
	cfg.Username = "admin"
	cfg.Password = "secret"
	cfg.CACertPEM = serverCACertPEM(t, srv)
	cfg.AllowLoopback = true
	if mutate != nil {
		mutate(&cfg)
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

func authHandler(t *testing.T, token string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/security/user/authenticate" {
			http.NotFound(w, r)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || user != "admin" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":401,"message":"secret-auth-body"}`)
			return
		}
		writeJSON(w, fmt.Sprintf(`{"error":0,"data":{"token":%q}}`, token))
	}
}

func agentsEnvelopeJSON(items string, total, failed int) string {
	return fmt.Sprintf(`{"error":0,"data":{"affected_items":%s,"total_affected_items":%d,"total_failed_items":%d}}`, items, total, failed)
}

func TestNewClientSecurityEnforcement(t *testing.T) {
	base := DefaultClientConfig()
	if base.TLSMinVersion == 0 || base.Timeout <= 0 || base.PageSize <= 0 || base.MaxAgents <= 0 || base.MaxPages <= 0 || base.MaxTotalBytes <= 0 {
		t.Fatalf("DefaultClientConfig has zero security defaults: %+v", base)
	}
	invalid := []struct {
		name string
		cfg  ClientConfig
	}{
		{name: "plain http", cfg: ClientConfig{BaseURL: "http://example.com"}},
		{name: "missing url", cfg: ClientConfig{}},
		{name: "loopback blocked by default", cfg: ClientConfig{BaseURL: "https://127.0.0.1:8443"}},
		{name: "private blocked by default", cfg: ClientConfig{BaseURL: "https://10.0.0.5"}},
		{name: "metadata host blocked", cfg: ClientConfig{BaseURL: "https://metadata.google.internal"}},
		{name: "metadata ip blocked", cfg: ClientConfig{BaseURL: "https://169.254.169.254", AllowLoopback: true}},
		{name: "invalid ca pem", cfg: ClientConfig{BaseURL: "https://example.com", CACertPEM: []byte("not a pem")}},
		{name: "userinfo rejected", cfg: ClientConfig{BaseURL: "https://user:pass@example.com"}},
		{name: "path rejected", cfg: ClientConfig{BaseURL: "https://example.com/api"}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewClient(tc.cfg); err == nil {
				t.Fatalf("NewClient(%s) succeeded, want error", tc.name)
			}
		})
	}
	if _, err := NewClient(ClientConfig{BaseURL: "https://example.com"}); err != nil {
		t.Fatalf("valid https URL rejected: %v", err)
	}
}

func TestClientListAgentsPaginationAndAuth(t *testing.T) {
	var authCalls, agentsCalls atomic.Int32
	var offsets []int
	var authBad bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			authCalls.Add(1)
			if r.Method != http.MethodPost {
				authBad = true
			}
			if user, pass, ok := r.BasicAuth(); !ok || user != "admin" || pass != "secret" {
				authBad = true
			}
			writeJSON(w, `{"error":0,"data":{"token":"jwt-test-token"}}`)
			return
		}
		if r.URL.Path == "/agents" {
			agentsCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer jwt-test-token" {
				authBad = true
			}
			offset := 0
			limit := 0
			_, _ = fmt.Sscanf(r.URL.Query().Get("offset"), "%d", &offset)
			_, _ = fmt.Sscanf(r.URL.Query().Get("limit"), "%d", &limit)
			if limit != 3 {
				http.Error(w, "bad limit", http.StatusBadRequest)
				return
			}
			offsets = append(offsets, offset)
			switch offset {
			case 0:
				writeJSON(w, agentsEnvelopeJSON(`[{"id":"001","name":"web-1","ip":"10.0.0.1","os":{"name":"Ubuntu","platform":"ubuntu","arch":"x86_64"}},{"id":"002","name":"web-2","ip":"10.0.0.2","os":{"name":"Ubuntu","platform":"ubuntu","arch":"x86_64"}}]`, 5, 0))
			case 2:
				writeJSON(w, agentsEnvelopeJSON(`[{"id":"003","name":"web-3","ip":"10.0.0.3","os":{"name":"Ubuntu","platform":"ubuntu","arch":"x86_64"}},{"id":"004","name":"web-4","ip":"10.0.0.4","os":{"name":"Ubuntu","platform":"ubuntu","arch":"x86_64"}}]`, 5, 0))
			case 4:
				writeJSON(w, agentsEnvelopeJSON(`[{"id":"005","name":"web-5","ip":"10.0.0.5","os":{"name":"Ubuntu","platform":"ubuntu","arch":"x86_64"}}]`, 5, 0))
			default:
				writeJSON(w, agentsEnvelopeJSON(`[]`, 5, 0))
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	client := newTestClient(t, srv, func(cfg *ClientConfig) { cfg.PageSize = 3 })
	result, err := client.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if authCalls.Load() != 1 || agentsCalls.Load() != 3 || authBad {
		t.Fatalf("unexpected auth/agents calls or headers: auth=%d agents=%d bad=%v", authCalls.Load(), agentsCalls.Load(), authBad)
	}
	if !reflect.DeepEqual(offsets, []int{0, 2, 4}) {
		t.Fatalf("offsets = %v, want [0 2 4]", offsets)
	}
	if len(result.Agents) != 5 || result.Truncated || len(result.Warnings) != 0 {
		t.Fatalf("unexpected result: agents=%d truncated=%v warnings=%v", len(result.Agents), result.Truncated, result.Warnings)
	}
	if result.Agents[4].ID != "005" || result.Agents[0].OS.Platform != "ubuntu" {
		t.Fatalf("unexpected parsed agents: %+v", result.Agents)
	}
}

func TestClientListAgentsRepeatedEmptyAndErrorHygiene(t *testing.T) {
	t.Run("repeated page truncates", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/security/user/authenticate" {
				writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
				return
			}
			calls.Add(1)
			writeJSON(w, agentsEnvelopeJSON(`[{"id":"101"},{"id":"102"}]`, 10, 0))
		}))
		defer srv.Close()
		client := newTestClient(t, srv, func(cfg *ClientConfig) { cfg.PageSize = 2 })
		result, err := client.ListAgents(context.Background())
		if err != nil {
			t.Fatalf("ListAgents: %v", err)
		}
		if !result.Truncated || len(result.Agents) != 2 || calls.Load() != 2 {
			t.Fatalf("expected repeated page truncation after 2 calls: agents=%d truncated=%v calls=%d", len(result.Agents), result.Truncated, calls.Load())
		}
		if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, " "), "repeated") {
			t.Fatalf("warnings = %v, want repeated page warning", result.Warnings)
		}
	})

	t.Run("empty page before total truncates", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/security/user/authenticate" {
				writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
				return
			}
			writeJSON(w, agentsEnvelopeJSON(`[]`, 5, 0))
		}))
		defer srv.Close()
		client := newTestClient(t, srv, nil)
		result, err := client.ListAgents(context.Background())
		if err != nil {
			t.Fatalf("ListAgents: %v", err)
		}
		if !result.Truncated || len(result.Agents) != 0 || len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "empty") {
			t.Fatalf("unexpected empty-page result: %+v", result)
		}
	})

	t.Run("max pages max agents and total bytes truncate", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/security/user/authenticate" {
				writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
				return
			}
			offset := 0
			_, _ = fmt.Sscanf(r.URL.Query().Get("offset"), "%d", &offset)
			writeJSON(w, agentsEnvelopeJSON(fmt.Sprintf(`[{"id":"%03d"},{"id":"%03d"}]`, offset+1, offset+2), 10, 0))
		}))
		defer srv.Close()

		maxPagesClient := newTestClient(t, srv, func(cfg *ClientConfig) { cfg.PageSize = 2; cfg.MaxPages = 1 })
		res, err := maxPagesClient.ListAgents(context.Background())
		if err != nil || !res.Truncated || len(res.Agents) != 2 || len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "pages") {
			t.Fatalf("max pages result = %+v err=%v", res, err)
		}

		maxAgentsClient := newTestClient(t, srv, func(cfg *ClientConfig) { cfg.PageSize = 2; cfg.MaxAgents = 3 })
		res, err = maxAgentsClient.ListAgents(context.Background())
		if err != nil || !res.Truncated || len(res.Agents) != 3 || len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "max agents") {
			t.Fatalf("max agents result = %+v err=%v", res, err)
		}

		maxBytesClient := newTestClient(t, srv, func(cfg *ClientConfig) { cfg.PageSize = 2; cfg.MaxTotalBytes = 32 })
		res, err = maxBytesClient.ListAgents(context.Background())
		if err != nil || !res.Truncated || len(res.Agents) != 0 || len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "byte") {
			t.Fatalf("max bytes result = %+v err=%v", res, err)
		}
	})

	t.Run("failed items warning", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/security/user/authenticate" {
				writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
				return
			}
			writeJSON(w, agentsEnvelopeJSON(`[{"id":"001"}]`, 1, 2))
		}))
		defer srv.Close()
		client := newTestClient(t, srv, nil)
		result, err := client.ListAgents(context.Background())
		if err != nil {
			t.Fatalf("ListAgents: %v", err)
		}
		if len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "failed") {
			t.Fatalf("warnings = %v, want failed items warning", result.Warnings)
		}
	})

	t.Run("response body and credentials never in errors", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/security/user/authenticate" {
				writeJSON(w, `{"error":0,"data":{"token":"secret-jwt-token"}}`)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `secret-server-body jwt secret-jwt-token`)
		}))
		defer srv.Close()
		client := newTestClient(t, srv, nil)
		_, err := client.ListAgents(context.Background())
		if err == nil {
			t.Fatal("expected error for 500 response")
		}
		msg := err.Error()
		for _, secret := range []string{"secret-server-body", "secret-jwt-token", "secret", "admin"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("error leaked %q: %s", secret, msg)
			}
		}
	})

	t.Run("non 2xx auth and error envelope rejected", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/security/user/authenticate" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `secret-auth-body`)
				return
			}
			writeJSON(w, `{"error":7,"message":"secret-envelope-body"}`)
		}))
		defer srv.Close()
		client := newTestClient(t, srv, nil)
		_, err := client.ListAgents(context.Background())
		if err == nil {
			t.Fatal("expected auth error")
		}
		if strings.Contains(err.Error(), "secret-auth-body") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("auth error leaked body: %v", err)
		}
	})

	t.Run("api error envelope rejected without body leak", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/security/user/authenticate" {
				writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
				return
			}
			writeJSON(w, `{"error":5,"message":"secret-envelope-body"}`)
		}))
		defer srv.Close()
		client := newTestClient(t, srv, nil)
		_, err := client.ListAgents(context.Background())
		if err == nil || !strings.Contains(err.Error(), "error code 5") {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(err.Error(), "secret-envelope-body") {
			t.Fatalf("envelope error leaked body: %v", err)
		}
	})
}

func TestClientRedirectRejectionAndTLSChecks(t *testing.T) {
	var redirected atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/evil", func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		writeJSON(w, `{"error":0,"data":{"token":"evil"}}`)
	})
	mux.HandleFunc("/security/user/authenticate", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/evil", http.StatusFound)
	})
	mux.HandleFunc("/agents", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/evil", http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	if _, err := client.ListAgents(context.Background()); err == nil {
		t.Fatal("expected redirect auth response to fail")
	}
	if redirected.Load() != 0 {
		t.Fatalf("redirect was followed")
	}

	var agentsRedirect atomic.Int32
	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
		case "/agents":
			http.Redirect(w, r, "/evil", http.StatusMovedPermanently)
		case "/evil":
			agentsRedirect.Add(1)
			writeJSON(w, agentsEnvelopeJSON(`[]`, 0, 0))
		}
	}))
	defer srv2.Close()
	client2 := newTestClient(t, srv2, nil)
	if _, err := client2.ListAgents(context.Background()); err == nil {
		t.Fatal("expected redirect agents response to fail")
	}
	if agentsRedirect.Load() != 0 {
		t.Fatalf("agents redirect was followed")
	}

	cfg := DefaultClientConfig()
	cfg.BaseURL = srv.URL
	cfg.Username = "admin"
	cfg.Password = "secret"
	cfg.AllowLoopback = true
	noCA, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient without CA: %v", err)
	}
	if _, err := noCA.ListAgents(context.Background()); err == nil {
		t.Fatal("expected self-signed server to fail without custom CA")
	}
}

func TestParseAgentsExport(t *testing.T) {
	flat := `[{"id":"001","name":"web-1","ip":"10.0.0.1","group":["web"],"os":{"name":"Ubuntu","platform":"ubuntu","arch":"x86_64"}}]`
	agents, err := ParseAgentsExport(strings.NewReader(flat))
	if err != nil || len(agents) != 1 || agents[0].ID != "001" || len(agents[0].Groups) != 1 || agents[0].Groups[0] != "web" {
		t.Fatalf("flat export parsed = %+v err=%v", agents, err)
	}
	wrapped := `{"error":0,"data":{"affected_items":[{"id":"002","name":"db-1","ip":"10.0.0.2","os":{"name":"Debian","platform":"debian","arch":"arm64"}}]}}`
	agents, err = ParseAgentsExport(strings.NewReader(wrapped))
	if err != nil || len(agents) != 1 || agents[0].ID != "002" || agents[0].OS.Platform != "debian" {
		t.Fatalf("wrapped export parsed = %+v err=%v", agents, err)
	}
	empty, err := ParseAgentsExport(strings.NewReader(`[]`))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty export parsed = %+v err=%v", empty, err)
	}
	for _, raw := range []string{``, `not-json`, `{}`, `{"error":3,"message":"secret-export-body"}`, `null`, `"text"`} {
		_, err := ParseAgentsExport(strings.NewReader(raw))
		if err == nil {
			t.Fatalf("ParseAgentsExport(%q) succeeded, want error", raw)
		}
		if strings.Contains(err.Error(), "secret-export-body") {
			t.Fatalf("export error leaked body: %v", err)
		}
	}
	if _, err := ParseAgentsExport(infiniteReader{ch: ' '}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized export error = %v, want limit error", err)
	}
}

func TestParseAgentsExportMetadataAndCap(t *testing.T) {
	partial := `{"error":0,"data":{"affected_items":[{"id":"001"}],"total_affected_items":4,"total_failed_items":2}}`
	res, err := ParseAgentsExportWithMeta(strings.NewReader(partial))
	if err != nil {
		t.Fatalf("ParseAgentsExportWithMeta: %v", err)
	}
	if len(res.Agents) != 1 || !res.Truncated || len(res.Warnings) != 2 {
		t.Fatalf("partial export result = %+v", res)
	}
	joined := strings.Join(res.Warnings, " ")
	if !strings.Contains(joined, "contains 1 of 4 reported agents") {
		t.Fatalf("partial export warnings = %v, want reported agent warning", res.Warnings)
	}
	if !strings.Contains(joined, "reported 2 failed agent entries") {
		t.Fatalf("partial export warnings = %v, want failed agent warning", res.Warnings)
	}
	agents, err := ParseAgentsExport(strings.NewReader(partial))
	if err != nil || len(agents) != 1 || agents[0].ID != "001" {
		t.Fatalf("ParseAgentsExport wrapper = %+v err=%v", agents, err)
	}
	if _, err := ParseAgentsExportWithMeta(strings.NewReader(`{"error":3,"data":{"affected_items":[{"id":"001"}]}}`)); err == nil {
		t.Fatal("ParseAgentsExportWithMeta accepted non-zero error envelope")
	}

	var b strings.Builder
	b.WriteString(`{"error":0,"data":{"affected_items":[`)
	for i := 0; i < DefaultMaxAgents+1; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"%d"}`, i)
	}
	fmt.Fprintf(&b, `],"total_affected_items":%d,"total_failed_items":0}}`, DefaultMaxAgents+1)
	capped, err := ParseAgentsExportWithMeta(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("ParseAgentsExportWithMeta capped: %v", err)
	}
	if len(capped.Agents) != DefaultMaxAgents || !capped.Truncated || len(capped.Warnings) == 0 {
		t.Fatalf("capped export agents=%d truncated=%v warnings=%v", len(capped.Agents), capped.Truncated, capped.Warnings)
	}
	if !strings.Contains(strings.Join(capped.Warnings, " "), "max agents limit") {
		t.Fatalf("capped export warnings = %v, want max agents warning", capped.Warnings)
	}
}

func TestParseAgentsExportRejectsMissingOrInvalidAffectedItems(t *testing.T) {
	invalid := []string{
		`{"error":0,"data":{}}`,
		`{"error":0,"data":{"affected_items":null,"total_affected_items":0}}`,
		`{"error":0,"data":{"affected_items":{}}}`,
		`{"error":0,"data":{"affected_items":"nope"}}`,
		`{"error":0,"data":{"affected_items":5}}`,
		`{"error":0,"data":{"affected_items":true}}`,
		`{"error":0,"data":{"total_affected_items":0}}`,
		`{"error":0,"data":null}`,
		`{"error":0,"data":[]}`,
		`{"error":0,"data":"nope"}`,
		`{"data":{"affected_items":null}}`,
	}
	for _, raw := range invalid {
		res, err := ParseAgentsExportWithMeta(strings.NewReader(raw))
		if err == nil {
			t.Fatalf("ParseAgentsExportWithMeta(%s) succeeded with %d agents, want explicit error", raw, len(res.Agents))
		}
		if !strings.Contains(err.Error(), "affected_items") && !strings.Contains(err.Error(), "data") {
			t.Fatalf("ParseAgentsExportWithMeta(%s) error = %v, want data/affected_items error", raw, err)
		}
	}
	empty, err := ParseAgentsExportWithMeta(strings.NewReader(`{"error":0,"data":{"affected_items":[]}}`))
	if err != nil || len(empty.Agents) != 0 {
		t.Fatalf("valid empty affected_items rejected or misparsed: res=%+v err=%v", empty, err)
	}
}

func TestClientListAgentsRejectsMissingOrInvalidAffectedItems(t *testing.T) {
	invalid := []string{
		`{"error":0}`,
		`{"error":0,"data":{}}`,
		`{"error":0,"data":{"affected_items":null,"total_affected_items":0}}`,
		`{"error":0,"data":{"affected_items":{}}}`,
		`{"error":0,"data":{"affected_items":"nope"}}`,
		`{"error":0,"data":{"affected_items":5}}`,
		`{"error":0,"data":{"total_affected_items":0}}`,
		`{"error":0,"data":null}`,
		`{"error":0,"data":[]}`,
	}
	for i, body := range invalid {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/security/user/authenticate" {
					writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
					return
				}
				writeJSON(w, body)
			}))
			defer srv.Close()
			client := newTestClient(t, srv, nil)
			res, err := client.ListAgents(context.Background())
			if err == nil {
				t.Fatalf("ListAgents(%s) succeeded with %d agents, want explicit error", body, len(res.Agents))
			}
			if !strings.Contains(err.Error(), "data") && !strings.Contains(err.Error(), "affected_items") {
				t.Fatalf("ListAgents(%s) error = %v, want data/affected_items error", body, err)
			}
		})
	}
}

func TestClientListAgentsStopsDecodingPastBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString(`[`)
	for i := 0; i < 100; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":"%03d"}`, i)
	}
	b.WriteString(`]`)
	body := agentsEnvelopeJSON(b.String(), 100, 0)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
			return
		}
		writeJSON(w, body)
	}))
	defer srv.Close()
	client := newTestClient(t, srv, func(cfg *ClientConfig) { cfg.MaxAgents = 2 })
	res, err := client.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(res.Agents) != 2 || !res.Truncated || cap(res.Agents) > 2 {
		t.Fatalf("budget result = len=%d cap=%d truncated=%v", len(res.Agents), cap(res.Agents), res.Truncated)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "max agents") {
		t.Fatalf("warnings = %v, want max agents warning", res.Warnings)
	}
}

func TestParseAgentsExportStreamsLargeExportWithinBudget(t *testing.T) {
	const totalItems = 55000
	for _, wrapped := range []bool{false, true} {
		name := "flat"
		if wrapped {
			name = "envelope"
		}
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			if wrapped {
				b.WriteString(`{"error":0,"data":{"affected_items":[`)
			} else {
				b.WriteString(`[`)
			}
			for i := 0; i < totalItems; i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `{"id":"%05d","name":"host-%05d"}`, i, i)
			}
			if wrapped {
				fmt.Fprintf(&b, `],"total_affected_items":%d,"total_failed_items":0}}`, totalItems)
			} else {
				b.WriteString(`]`)
			}
			res, err := ParseAgentsExportWithMeta(strings.NewReader(b.String()))
			if err != nil {
				t.Fatalf("ParseAgentsExportWithMeta: %v", err)
			}
			if len(res.Agents) != DefaultMaxAgents || !res.Truncated {
				t.Fatalf("agents=%d truncated=%v, want %d truncated", len(res.Agents), res.Truncated, DefaultMaxAgents)
			}
			if cap(res.Agents) > DefaultMaxAgents {
				t.Fatalf("agents backing capacity = %d, want <= %d", cap(res.Agents), DefaultMaxAgents)
			}
			if res.Agents[0].ID != "00000" || res.Agents[DefaultMaxAgents-1].ID != fmt.Sprintf("%05d", DefaultMaxAgents-1) {
				t.Fatalf("unexpected boundary agents: first=%+v last=%+v", res.Agents[0], res.Agents[DefaultMaxAgents-1])
			}
			joined := strings.Join(res.Warnings, " ")
			if !strings.Contains(joined, "max agents limit") {
				t.Fatalf("warnings = %v, want max agents warning", res.Warnings)
			}
			if wrapped && !strings.Contains(joined, fmt.Sprintf("contains %d of %d reported agents", DefaultMaxAgents, totalItems)) {
				t.Fatalf("warnings = %v, want partial coverage warning", res.Warnings)
			}
		})
	}
}

func TestClientListAgentsByteBudgetNeverOvershoots(t *testing.T) {
	page1 := agentsEnvelopeJSON(`[{"id":"001"},{"id":"002"}]`, 4, 0)
	page2 := agentsEnvelopeJSON(`[{"id":"003"},{"id":"004"}]`, 4, 0)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
			return
		}
		offset := 0
		_, _ = fmt.Sscanf(r.URL.Query().Get("offset"), "%d", &offset)
		if offset == 0 {
			writeJSON(w, page1)
			return
		}
		writeJSON(w, page2)
	}))
	defer srv.Close()

	exact := newTestClient(t, srv, func(cfg *ClientConfig) {
		cfg.PageSize = 2
		cfg.MaxTotalBytes = int64(len(page1) + len(page2))
	})
	res, err := exact.ListAgents(context.Background())
	if err != nil || res.Truncated || len(res.Agents) != 4 {
		t.Fatalf("exact budget result = %+v err=%v", res, err)
	}

	short := newTestClient(t, srv, func(cfg *ClientConfig) {
		cfg.PageSize = 2
		cfg.MaxTotalBytes = int64(len(page1) + len(page2) - 1)
	})
	res, err = short.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("short budget ListAgents: %v", err)
	}
	if !res.Truncated || len(res.Agents) != 2 || len(res.Warnings) == 0 {
		t.Fatalf("short budget result = %+v", res)
	}
	if !strings.Contains(strings.Join(res.Warnings, " "), "byte budget") {
		t.Fatalf("short budget warnings = %v, want byte budget warning", res.Warnings)
	}
}

type infiniteReader struct {
	ch byte
}

func (r infiniteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.ch
	}
	return len(p), nil
}

func TestBuildPlanValidationAndClassification(t *testing.T) {
	defaults := DefaultPlanOptions()
	if defaults.SSHUser != "root" || defaults.SSHPort != 22 || defaults.ValidationDays != 14 || !defaults.EnableLogs || !defaults.EnableEBPF {
		t.Fatalf("DefaultPlanOptions = %+v", defaults)
	}
	badOpts := []struct {
		name string
		opts PlanOptions
	}{
		{name: "empty user", opts: func() PlanOptions { o := DefaultPlanOptions(); o.SSHUser = ""; return o }()},
		{name: "uppercase user", opts: func() PlanOptions { o := DefaultPlanOptions(); o.SSHUser = "Root"; return o }()},
		{name: "leading dash user", opts: func() PlanOptions { o := DefaultPlanOptions(); o.SSHUser = "-root"; return o }()},
		{name: "injection user", opts: func() PlanOptions { o := DefaultPlanOptions(); o.SSHUser = "root;id"; return o }()},
		{name: "long user", opts: func() PlanOptions { o := DefaultPlanOptions(); o.SSHUser = strings.Repeat("a", 33); return o }()},
		{name: "port zero", opts: func() PlanOptions { o := DefaultPlanOptions(); o.SSHPort = 0; return o }()},
		{name: "port high", opts: func() PlanOptions { o := DefaultPlanOptions(); o.SSHPort = 65536; return o }()},
		{name: "http server", opts: func() PlanOptions {
			o := DefaultPlanOptions()
			o.VulnfrogServerURL = "http://hub.example.com"
			return o
		}()},
		{name: "localhost server", opts: func() PlanOptions { o := DefaultPlanOptions(); o.VulnfrogServerURL = "https://localhost"; return o }()},
		{name: "localhost dot server", opts: func() PlanOptions { o := DefaultPlanOptions(); o.VulnfrogServerURL = "https://localhost."; return o }()},
		{name: "loopback server", opts: func() PlanOptions {
			o := DefaultPlanOptions()
			o.VulnfrogServerURL = "https://127.0.0.1:8443"
			return o
		}()},
		{name: "ipv6 loopback server", opts: func() PlanOptions { o := DefaultPlanOptions(); o.VulnfrogServerURL = "https://[::1]:8443"; return o }()},
		{name: "unspecified server", opts: func() PlanOptions { o := DefaultPlanOptions(); o.VulnfrogServerURL = "https://0.0.0.0"; return o }()},
		{name: "invalid server", opts: func() PlanOptions { o := DefaultPlanOptions(); o.VulnfrogServerURL = "not a url"; return o }()},
	}
	for _, tc := range badOpts {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildPlan(nil, tc.opts); err == nil {
				t.Fatalf("BuildPlan accepted invalid options: %+v", tc.opts)
			}
		})
	}

	opts := DefaultPlanOptions()
	opts.VulnfrogServerURL = "https://hub.example.com/"
	opts.Truncated = true
	opts.InputWarnings = []string{"input list warning"}
	agents := []Agent{
		{ID: "009", Name: "rocky-linux", IP: "10.0.0.23", OS: AgentOS{Name: "Rocky Linux", Platform: "rocky", Uname: "Linux rock 6.1 x86_64 GNU/Linux"}},
		{ID: "000", Name: "wazuh-manager", IP: "10.0.0.1", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "001", Name: "linux-amd64", IP: "10.0.0.10", Status: "active", Groups: []string{"web", "prod", "web"}, OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Version: "22.04", Arch: "x86_64"}},
		{ID: "002", Name: "linux-arm64", IP: "web-02.example.com", OS: AgentOS{Name: "Debian", Platform: "debian", Arch: "aarch64"}},
		{ID: "003", Name: "linux-riscv", IP: "10.0.0.12", OS: AgentOS{Name: "Linux", Platform: "linux", Arch: "riscv64"}},
		{ID: "004", Name: "linux-ipv6", IP: "2001:db8::1", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "005", Name: "linux-any", IP: "any", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "006", Name: "win-box", IP: "10.0.0.20", OS: AgentOS{Name: "Microsoft Windows Server 2019", Platform: "windows", Arch: "x86_64"}},
		{ID: "007", Name: "mac-box", IP: "10.0.0.21", OS: AgentOS{Name: "macOS", Platform: "darwin", Arch: "arm64"}},
		{ID: "008", Name: "bsd-box", IP: "10.0.0.22", OS: AgentOS{Name: "FreeBSD", Platform: "freebsd", Arch: "amd64"}},
	}
	plan, err := BuildPlan(agents, opts)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if plan.GeneratedAt.IsZero() || !plan.Truncated || len(plan.Warnings) != 1 || plan.Warnings[0] != "input list warning" || len(plan.Parity) != 10 {
		t.Fatalf("plan metadata not propagated: %+v", plan)
	}
	cov := plan.Coverage
	if cov.TotalAgents != 10 || cov.SupportedLinux != 6 || cov.LinuxReady != 3 || cov.LinuxPreflightRequired != 3 ||
		cov.UnsupportedWindows != 1 || cov.UnsupportedMacOS != 1 || cov.UnsupportedOther != 1 ||
		cov.SkippedManager != 1 || cov.UnsafeTargets != 2 {
		t.Fatalf("coverage = %+v", cov)
	}
	wantPct := float64(6) * 100 / float64(9)
	if math.Abs(cov.LinuxCoveragePct-wantPct) > 1e-9 {
		t.Fatalf("LinuxCoveragePct = %v, want %v", cov.LinuxCoveragePct, wantPct)
	}
	gotSupportedIDs := make([]string, len(plan.SupportedHosts))
	for i, host := range plan.SupportedHosts {
		gotSupportedIDs[i] = host.AgentID
	}
	if !reflect.DeepEqual(gotSupportedIDs, []string{"001", "002", "003", "004", "005", "009"}) {
		t.Fatalf("supported host order = %v", gotSupportedIDs)
	}
	gotUnsupportedIDs := make([]string, len(plan.UnsupportedHosts))
	for i, host := range plan.UnsupportedHosts {
		gotUnsupportedIDs[i] = host.AgentID
	}
	if !reflect.DeepEqual(gotUnsupportedIDs, []string{"006", "007", "008"}) {
		t.Fatalf("unsupported host order = %v", gotUnsupportedIDs)
	}
	byID := map[string]ClassifiedHost{}
	for _, host := range append(append([]ClassifiedHost{}, plan.SupportedHosts...), plan.UnsupportedHosts...) {
		byID[host.AgentID] = host
	}
	if _, ok := byID["000"]; ok {
		t.Fatal("manager 000 must be skipped")
	}
	ready := byID["001"]
	if !ready.Supported || ready.Readiness != "ready" || !ready.SafeTarget || ready.Reason != "" {
		t.Fatalf("host 001 = %+v", ready)
	}
	wantTags := map[string]string{"wazuh_group": "prod", "wazuh_group_2": "web"}
	if !reflect.DeepEqual(ready.VulnfrogTags, wantTags) || models.ValidateHostTags(ready.VulnfrogTags) != nil {
		t.Fatalf("host 001 tags = %v, want %v", ready.VulnfrogTags, wantTags)
	}
	arm := byID["002"]
	if arm.Readiness != "ready" || !arm.SafeTarget || arm.Arch != "aarch64" {
		t.Fatalf("host 002 = %+v", arm)
	}
	riscv := byID["003"]
	if riscv.Readiness != "preflight_required" || !riscv.SafeTarget || !riscv.Supported || !strings.Contains(riscv.Reason, "riscv64") {
		t.Fatalf("host 003 = %+v", riscv)
	}
	ipv6 := byID["004"]
	if ipv6.Readiness != "preflight_required" || ipv6.SafeTarget || ipv6.Reason != ipv6SSHReason {
		t.Fatalf("host 004 = %+v", ipv6)
	}
	placeholder := byID["005"]
	if placeholder.SafeTarget || placeholder.Readiness != "preflight_required" || placeholder.Reason == "" {
		t.Fatalf("host 005 = %+v", placeholder)
	}
	if win := byID["006"]; win.Supported || win.Readiness != "unsupported" || win.Reason == "" {
		t.Fatalf("host 006 = %+v", win)
	}
	if mac := byID["007"]; mac.Supported || mac.Readiness != "unsupported" {
		t.Fatalf("host 007 = %+v", mac)
	}
	if other := byID["008"]; other.Supported || other.Readiness != "unsupported" {
		t.Fatalf("host 008 = %+v", other)
	}
	if uname := byID["009"]; uname.Readiness != "ready" || uname.Arch != "x86_64" {
		t.Fatalf("host 009 = %+v", uname)
	}
}

func TestTargetValidationAndGroupTagCap(t *testing.T) {
	safeTargets := []string{"10.0.0.5", "192.168.1.10", "web-01.example.com", "web-01", "203.0.113.9"}
	for _, target := range safeTargets {
		_, safe, reason := validateSSHTarget(target)
		if !safe {
			t.Fatalf("validateSSHTarget(%q) unsafe: %s", target, reason)
		}
	}
	unsafeTargets := map[string]string{
		"any":                  "placeholder",
		"unknown":              "placeholder",
		"localhost":            "localhost",
		"none":                 "placeholder",
		"127.0.0.1":            "loopback",
		"0.0.0.0":              "unspecified",
		"169.254.1.1":          "link-local",
		"224.0.0.1":            "multicast",
		"2001:db8::1":          "IPv6",
		"[2001:db8::1]":        "IPv6",
		"fe80::1%eth0":         "IPv6",
		"::ffff:10.0.0.1%eth0": "IPv6",
		"a.localhost":          "localhost",
		"sub.host.localhost":   "localhost",
		"a.localhost.":         "localhost",
		"::1":                  "loopback",
		"10.0.0.5; rm -rf /":   "whitespace",
		"-oProxyCommand=sh":    "hyphen",
		"$(touch /tmp/pwn)":    "whitespace",
		"bad host":             "whitespace",
		"host\tname":           "whitespace",
		"999.999.999.999":      "valid IPv4 address or DNS name",
		"user@10.0.0.5":        "valid IPv4 address or DNS name",
		"":                     "missing",
	}
	for target, wantReason := range unsafeTargets {
		_, safe, reason := validateSSHTarget(target)
		if safe {
			t.Fatalf("validateSSHTarget(%q) unexpectedly safe", target)
		}
		if !strings.Contains(reason, wantReason) {
			t.Fatalf("validateSSHTarget(%q) reason = %q, want substring %q", target, reason, wantReason)
		}
	}
	groups := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		groups = append(groups, fmt.Sprintf("group-%02d", i))
	}
	agent := Agent{
		ID:     "001",
		Name:   "web-01",
		IP:     "10.0.0.5",
		Groups: groups,
		OS:     AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"},
	}
	plan, err := BuildPlan([]Agent{agent}, DefaultPlanOptions())
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.SupportedHosts) != 1 {
		t.Fatalf("supported hosts = %d", len(plan.SupportedHosts))
	}
	tags := plan.SupportedHosts[0].VulnfrogTags
	if len(tags) != models.MaxHostTags {
		t.Fatalf("tags = %d, want %d", len(tags), models.MaxHostTags)
	}
	if err := models.ValidateHostTags(tags); err != nil {
		t.Fatalf("tags invalid: %v", err)
	}
	reversed := append([]string(nil), groups...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	agent.Groups = reversed
	plan2, err := BuildPlan([]Agent{agent}, DefaultPlanOptions())
	if err != nil {
		t.Fatalf("BuildPlan reversed: %v", err)
	}
	if !reflect.DeepEqual(tags, plan2.SupportedHosts[0].VulnfrogTags) {
		t.Fatalf("tag mapping is not deterministic: %v vs %v", tags, plan2.SupportedHosts[0].VulnfrogTags)
	}
}

func TestFeatureParityReportContract(t *testing.T) {
	wantStatuses := []string{"full", "stronger", "full", "full", "stronger", "stronger", "full", "gap", "gap", "partial"}
	report := FeatureParityReport()
	if len(report) != len(wantStatuses) {
		t.Fatalf("parity items = %d, want %d", len(report), len(wantStatuses))
	}
	for i, item := range report {
		if item.Status != wantStatuses[i] {
			t.Fatalf("item %d status = %q, want %q", i, item.Status, wantStatuses[i])
		}
		if item.Capability == "" || item.WazuhFeature == "" || item.VulnfrogCap == "" || item.Notes == "" {
			t.Fatalf("item %d has empty fields: %+v", i, item)
		}
	}
	report[0].Status = "mutated"
	report[0].Capability = "mutated"
	if FeatureParityReport()[0].Status != "full" || FeatureParityReport()[0].Capability == "mutated" {
		t.Fatal("FeatureParityReport returned shared mutable data")
	}
}

func TestRenderArtifactsSanitizationAndRolloutSafety(t *testing.T) {
	agents := []Agent{
		{ID: "000", Name: "wazuh-manager", IP: "10.0.0.1", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "001", Name: "web-01", IP: "10.0.0.10", Groups: []string{"web", "prod"}, OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "002", Name: "evil\n[injected]|name\u2014<script>\u2013", IP: "10.0.0.11", Groups: []string{"ops'quote;$(id)"}, OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "amd64"}},
		{ID: "004", Name: "linux-ipv6", IP: "2001:db8::1", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "006", Name: "win-box", IP: "10.0.0.20", OS: AgentOS{Name: "Windows", Platform: "windows", Arch: "x86_64"}},
	}
	opts := DefaultPlanOptions()
	opts.VulnfrogServerURL = "https://hub.example.com/"
	plan, err := BuildPlan(agents, opts)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	artifacts, err := RenderArtifacts(plan, opts)
	if err != nil {
		t.Fatalf("RenderArtifacts: %v", err)
	}
	for name, data := range map[string][]byte{
		"parity JSON": artifacts.ParityJSON,
		"parity MD":   artifacts.ParityMD,
		"inventory":   artifacts.InventoryINI,
		"rollout":     artifacts.RolloutSH,
	} {
		if len(data) == 0 {
			t.Fatalf("%s artifact is empty", name)
		}
		if strings.ContainsRune(string(data), '\u2014') || strings.ContainsRune(string(data), '\u2013') {
			t.Fatalf("%s contains an em or en dash", name)
		}
	}
	if !json.Valid(artifacts.ParityJSON) {
		t.Fatalf("parity JSON is invalid")
	}
	var decoded MigrationPlan
	if err := json.Unmarshal(artifacts.ParityJSON, &decoded); err != nil {
		t.Fatalf("unmarshal parity JSON: %v", err)
	}
	if decoded.Coverage.TotalAgents != 5 || decoded.Coverage.SkippedManager != 1 {
		t.Fatalf("decoded coverage = %+v", decoded.Coverage)
	}
	script := string(artifacts.RolloutSH)
	if !strings.HasPrefix(script, "#!/bin/sh\nset -eu\n") {
		t.Fatalf("rollout script missing POSIX header")
	}
	if !strings.Contains(script, `vulnfrog_url='https://hub.example.com'`) {
		t.Fatalf("rollout script missing single-quoted URL:\n%s", script)
	}
	if !strings.Contains(script, "vulnfrog enroll ssh --ssh-port 22 --enable-logs --enable-ebpf --tag 'wazuh_group=prod' --tag 'wazuh_group_2=web' 'root@10.0.0.10'") {
		t.Fatalf("rollout script missing ready host command:\n%s", script)
	}
	if !strings.Contains(script, `--tag 'wazuh_group=ops'\''quote;$(id)'`) {
		t.Fatalf("rollout script did not POSIX-quote malicious tag:\n%s", script)
	}
	if !strings.Contains(script, `'root@10.0.0.11'`) {
		t.Fatalf("rollout script missing second ready host:\n%s", script)
	}
	for _, forbidden := range []string{"2001:db8::1", "wazuh-manager", "win-box", "root@10.0.0.1 "} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("rollout script contains forbidden target/manager %q:\n%s", forbidden, script)
		}
	}
	for _, forbidden := range []string{"systemctl stop", "systemctl disable", "wazuh-control stop", "service wazuh", "uninstall", "apt remove", "yum remove", "rm -rf"} {
		if strings.Contains(strings.ToLower(script), forbidden) {
			t.Fatalf("rollout script contains forbidden Wazuh disruption command %q:\n%s", forbidden, script)
		}
	}
	if !strings.Contains(script, "14-day side-by-side shadow validation") || !strings.Contains(script, "systemd") || !strings.Contains(script, "sudo") {
		t.Fatalf("rollout script missing validation/preflight documentation:\n%s", script)
	}
	if strings.Contains(script, "\n[injected]") {
		t.Fatalf("rollout script comment injection occurred:\n%s", script)
	}
	md := string(artifacts.ParityMD)
	if strings.Contains(md, "\n[injected]") || !strings.Contains(md, "&#124;") {
		t.Fatalf("markdown sanitization failed:\n%s", md)
	}
	if !strings.Contains(md, "Feature parity") || !strings.Contains(md, "14 days of side-by-side shadow validation") {
		t.Fatalf("markdown missing parity or validation documentation")
	}
	ini := string(artifacts.InventoryINI)
	if strings.Contains(ini, "\n[injected]") || !strings.Contains(ini, "[linux_hosts]") || !strings.Contains(ini, "ssh_user=\"root\"") {
		t.Fatalf("inventory sanitization failed:\n%s", ini)
	}
	if !strings.Contains(ini, `agent_id="002"`) || !strings.Contains(ini, "evil [injected]|name-<script>-") {
		t.Fatalf("inventory missing sanitized host data:\n%s", ini)
	}

	envOpts := DefaultPlanOptions()
	envOpts.EnableLogs = false
	envOpts.EnableEBPF = false
	envOpts.ValidationDays = 7
	plan2, err := BuildPlan(agents, envOpts)
	if err != nil {
		t.Fatalf("BuildPlan env opts: %v", err)
	}
	artifacts2, err := RenderArtifacts(plan2, envOpts)
	if err != nil {
		t.Fatalf("RenderArtifacts env opts: %v", err)
	}
	script2 := string(artifacts2.RolloutSH)
	if !strings.Contains(script2, `"${VULNFROG_URL:?set VULNFROG_URL before running}"`) {
		t.Fatalf("rollout script missing double-quoted VULNFROG_URL check:\n%s", script2)
	}
	if !strings.Contains(script2, "vulnfrog_url=\"${VULNFROG_URL:?set VULNFROG_URL before running}\"") {
		t.Fatalf("rollout script missing VULNFROG_URL assignment:\n%s", script2)
	}
	if strings.Contains(script2, "--enable-logs") || strings.Contains(script2, "--enable-ebpf") {
		t.Fatalf("rollout script enabled optional collectors when disabled:\n%s", script2)
	}
	if !strings.Contains(script2, "7-day side-by-side shadow validation") {
		t.Fatalf("rollout script missing configured validation window:\n%s", script2)
	}
	if _, err := RenderArtifacts(plan2, PlanOptions{SSHUser: "root", SSHPort: 22, VulnfrogServerURL: "https://localhost"}); err == nil {
		t.Fatal("RenderArtifacts accepted loopback server URL")
	}
}

func TestWriteArtifactsPermissionsAndSymlinkSafety(t *testing.T) {
	plan, err := BuildPlan([]Agent{
		{ID: "001", Name: "web-01", IP: "10.0.0.10", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
	}, DefaultPlanOptions())
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	artifacts, err := RenderArtifacts(plan, DefaultPlanOptions())
	if err != nil {
		t.Fatalf("RenderArtifacts: %v", err)
	}

	root := t.TempDir()
	outDir := filepath.Join(root, "nested", "out")
	if err := WriteArtifacts(outDir, artifacts); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}
	expected := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"parity-report.json":  {data: artifacts.ParityJSON, mode: 0o600},
		"parity-report.md":    {data: artifacts.ParityMD, mode: 0o600},
		"inventory.ini":       {data: artifacts.InventoryINI, mode: 0o600},
		"rollout-parallel.sh": {data: artifacts.RolloutSH, mode: 0o700},
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != len(expected) {
		t.Fatalf("output has %d entries, want %d (temp files may remain)", len(entries), len(expected))
	}
	for name, want := range expected {
		path := filepath.Join(outDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("Lstat %s: %v", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			t.Fatalf("%s is not a regular file", name)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile %s: %v", name, err)
		}
		if !reflect.DeepEqual(got, want.data) {
			t.Fatalf("%s content mismatch", name)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != want.mode {
			t.Fatalf("%s mode = %o, want %o", name, info.Mode().Perm(), want.mode)
		}
	}

	changed := artifacts
	changed.ParityJSON = []byte("{}\n")
	if err := WriteArtifacts(outDir, changed); err != nil {
		t.Fatalf("WriteArtifacts overwrite: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "parity-report.json"))
	if err != nil || string(got) != "{}\n" {
		t.Fatalf("overwrite content = %q err=%v", got, err)
	}
	entries, _ = os.ReadDir(outDir)
	if len(entries) != len(expected) {
		t.Fatalf("overwrite left temp files: %d entries", len(entries))
	}

	realDir := filepath.Join(root, "real-target")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "linked-out")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := WriteArtifacts(linkDir, artifacts); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("WriteArtifacts symlink out dir error = %v, want symlink error", err)
	}
	entries, err = os.ReadDir(realDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("symlinked target directory was written: entries=%d err=%v", len(entries), err)
	}

	realParent := filepath.Join(root, "real-parent")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(root, "parent-link")
	if err := os.Symlink(realParent, parentLink); err != nil {
		t.Fatal(err)
	}
	if err := WriteArtifacts(filepath.Join(parentLink, "out"), artifacts); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("WriteArtifacts symlink parent error = %v, want symlink error", err)
	}
	if _, err := os.Lstat(filepath.Join(realParent, "out")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlinked parent target was modified: %v", err)
	}

	safeDir := filepath.Join(root, "safe-out")
	if err := os.Mkdir(safeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(root, "victim.txt")
	if err := os.WriteFile(victim, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(safeDir, "inventory.ini")); err != nil {
		t.Fatal(err)
	}
	if err := WriteArtifacts(safeDir, artifacts); err != nil {
		t.Fatalf("WriteArtifacts over file symlink: %v", err)
	}
	victimData, err := os.ReadFile(victim)
	if err != nil || string(victimData) != "original" {
		t.Fatalf("file symlink victim was modified: %q err=%v", victimData, err)
	}
	info, err := os.Lstat(filepath.Join(safeDir, "inventory.ini"))
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		t.Fatalf("inventory.ini was not atomically replaced: info=%v err=%v", info, err)
	}

	if err := WriteArtifacts("", artifacts); err == nil {
		t.Fatal("WriteArtifacts accepted empty outDir")
	}
	fileOut := filepath.Join(root, "file-out")
	if err := os.WriteFile(fileOut, []byte("not dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteArtifacts(fileOut, artifacts); err == nil {
		t.Fatal("WriteArtifacts accepted regular file outDir")
	}
}

func TestRolloutScriptBoundedConcurrencyAndFailureTracking(t *testing.T) {
	agents := []Agent{
		{ID: "001", Name: "web-01", IP: "10.0.0.10", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "002", Name: "web-02", IP: "10.0.0.11", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
	}
	opts := DefaultPlanOptions()
	opts.VulnfrogServerURL = "https://hub.example.com/"
	plan, err := BuildPlan(agents, opts)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	artifacts, err := RenderArtifacts(plan, opts)
	if err != nil {
		t.Fatalf("RenderArtifacts: %v", err)
	}
	script := string(artifacts.RolloutSH)
	for _, want := range []string{
		`ROLLOUT_CONCURRENCY="${ROLLOUT_CONCURRENCY:-8}"`,
		`case "$ROLLOUT_CONCURRENCY" in`,
		`''|*[!0-9]*|0*)`,
		`if [ "${#ROLLOUT_CONCURRENCY}" -gt 2 ] || [ "$ROLLOUT_CONCURRENCY" -gt 64 ]; then`,
		`if [ "$pending" -ge "$ROLLOUT_CONCURRENCY" ]; then`,
		`pids="$pids $!"`,
		"if ! wait \"$pid\"; then",
		"failures=$((failures + 1))",
		`if [ "$failures" -gt 0 ]; then`,
		`echo "Rollout completed with $failures failed host enrollments" >&2`,
		"exit 1",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("rollout script missing %q:\n%s", want, script)
		}
	}
	if got := strings.Count(script, "\nvulnfrog enroll ssh "); got != 2 {
		t.Fatalf("rollout script has %d enroll commands, want 2", got)
	}
	if strings.Contains(script, "for pid in $pids; do wait \"$pid\"; done") {
		t.Fatalf("rollout script still waits without tracking failures:\n%s", script)
	}
	if !strings.Contains(script, "if [ \"$pending\" -gt 0 ]; then\n  wait_batch\nfi") {
		t.Fatalf("rollout script does not reap final partial batch:\n%s", script)
	}
}

func mergeTestEnv(overrides map[string]string) []string {
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, entry := range os.Environ() {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		if _, ok := overrides[key]; ok {
			continue
		}
		env = append(env, entry)
	}
	for key, value := range overrides {
		env = append(env, key+"="+value)
	}
	return env
}

func TestRolloutScriptExecutionBehavior(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell execution test skipped on Windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skipf("bash not available: %v", err)
	}
	agents := []Agent{
		{ID: "001", Name: "web-01", IP: "10.0.0.10", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "002", Name: "web-02", IP: "10.0.0.11", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "003", Name: "web-03", IP: "10.0.0.12", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
		{ID: "004", Name: "web-04", IP: "10.0.0.13", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "x86_64"}},
	}
	opts := DefaultPlanOptions()
	opts.VulnfrogServerURL = "https://hub.example.com/"
	plan, err := BuildPlan(agents, opts)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	artifacts, err := RenderArtifacts(plan, opts)
	if err != nil {
		t.Fatalf("RenderArtifacts: %v", err)
	}
	root := t.TempDir()
	scriptPath := filepath.Join(root, "rollout-parallel.sh")
	if err := os.WriteFile(scriptPath, artifacts.RolloutSH, 0o700); err != nil {
		t.Fatalf("write rollout script: %v", err)
	}
	stubDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(stubDir, 0o700); err != nil {
		t.Fatalf("mkdir stub dir: %v", err)
	}
	stub := `#!/bin/sh
printf '%s\n' "$*" >> "$STUB_LOG"
if [ -n "${STUB_STATE_DIR:-}" ]; then
  lock="$STUB_STATE_DIR/lock"
  while ! mkdir "$lock" 2>/dev/null; do sleep 0.01; done
  cur=$(cat "$STUB_COUNT_FILE" 2>/dev/null || echo 0)
  cur=$((cur + 1))
  printf '%s\n' "$cur" > "$STUB_COUNT_FILE"
  max=$(cat "$STUB_MAX_FILE" 2>/dev/null || echo 0)
  if [ "$cur" -gt "$max" ]; then
    printf '%s\n' "$cur" > "$STUB_MAX_FILE"
  fi
  rmdir "$lock"
  sleep 0.15
  while ! mkdir "$lock" 2>/dev/null; do sleep 0.01; done
  cur=$(cat "$STUB_COUNT_FILE" 2>/dev/null || echo 0)
  cur=$((cur - 1))
  printf '%s\n' "$cur" > "$STUB_COUNT_FILE"
  rmdir "$lock"
fi
if [ -n "${STUB_FAIL_TARGET:-}" ]; then
  case "$*" in
    *"$STUB_FAIL_TARGET"*) exit 7 ;;
  esac
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(stubDir, "vulnfrog"), []byte(stub), 0o755); err != nil {
		t.Fatalf("write stub vulnfrog: %v", err)
	}
	run := func(t *testing.T, extra map[string]string) (int, string, string) {
		t.Helper()
		overrides := map[string]string{
			"PATH": stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		}
		for key, value := range extra {
			overrides[key] = value
		}
		cmd := exec.Command("bash", scriptPath)
		cmd.Env = mergeTestEnv(overrides)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err == nil {
			return 0, stdout.String(), stderr.String()
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run rollout script: %v", err)
		}
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}

	t.Run("bounded concurrency executes all hosts", func(t *testing.T) {
		caseDir := t.TempDir()
		stateDir := filepath.Join(caseDir, "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(caseDir, "log")
		if err := os.WriteFile(logPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := run(t, map[string]string{
			"ROLLOUT_CONCURRENCY": "2",
			"STUB_LOG":            logPath,
			"STUB_STATE_DIR":      stateDir,
			"STUB_COUNT_FILE":     filepath.Join(stateDir, "count"),
			"STUB_MAX_FILE":       filepath.Join(stateDir, "max"),
		})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%s stdout=%s", code, stderr, stdout)
		}
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		invocations := string(data)
		lines := 0
		for _, line := range strings.Split(strings.TrimSpace(invocations), "\n") {
			if strings.TrimSpace(line) != "" {
				lines++
			}
		}
		if lines != len(agents) {
			t.Fatalf("invocations = %d, want %d: %q", lines, len(agents), invocations)
		}
		for _, ip := range []string{"10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13"} {
			if !strings.Contains(invocations, "@"+ip) {
				t.Fatalf("missing host %s in invocations: %s", ip, invocations)
			}
		}
		maxRaw, err := os.ReadFile(filepath.Join(stateDir, "max"))
		if err != nil {
			t.Fatal(err)
		}
		maxConcurrent, err := strconv.Atoi(strings.TrimSpace(string(maxRaw)))
		if err != nil {
			t.Fatalf("parse max concurrency %q: %v", maxRaw, err)
		}
		if maxConcurrent < 1 || maxConcurrent > 2 {
			t.Fatalf("max concurrent invocations = %d, want 1..2", maxConcurrent)
		}
		if !strings.Contains(stdout, "Rollout complete for 4 hosts") {
			t.Fatalf("stdout missing summary: %s", stdout)
		}
	})

	t.Run("invalid concurrency rejected before any invocation", func(t *testing.T) {
		values := []string{"99999999999999999999", "65", "0", "00", "08", "-1", "abc"}
		for _, value := range values {
			t.Run(value, func(t *testing.T) {
				caseDir := t.TempDir()
				logPath := filepath.Join(caseDir, "log")
				if err := os.WriteFile(logPath, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				code, stdout, stderr := run(t, map[string]string{
					"ROLLOUT_CONCURRENCY": value,
					"STUB_LOG":            logPath,
				})
				if code != 2 {
					t.Fatalf("ROLLOUT_CONCURRENCY=%s exit code = %d, want 2; stderr=%s stdout=%s", value, code, stderr, stdout)
				}
				data, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				if len(data) != 0 {
					t.Fatalf("ROLLOUT_CONCURRENCY=%s ran vulnfrog %q, want zero invocations", value, data)
				}
				if !strings.Contains(stderr, "ROLLOUT_CONCURRENCY must be an integer between 1 and 64") {
					t.Fatalf("stderr = %q, want validation message", stderr)
				}
				if strings.Contains(stderr, "Illegal number") {
					t.Fatalf("ROLLOUT_CONCURRENCY=%s triggered shell Illegal number: %s", value, stderr)
				}
			})
		}
	})

	t.Run("failed host still reaps remaining hosts and exits one", func(t *testing.T) {
		caseDir := t.TempDir()
		logPath := filepath.Join(caseDir, "log")
		if err := os.WriteFile(logPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := run(t, map[string]string{
			"ROLLOUT_CONCURRENCY": "2",
			"STUB_LOG":            logPath,
			"STUB_FAIL_TARGET":    "10.0.0.10",
		})
		if code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr=%s stdout=%s", code, stderr, stdout)
		}
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		invocations := string(data)
		for _, ip := range []string{"10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13"} {
			if !strings.Contains(invocations, "@"+ip) {
				t.Fatalf("host %s was not reached after failure: %s", ip, invocations)
			}
		}
		if !strings.Contains(stderr, "Rollout completed with 1 failed host enrollments") {
			t.Fatalf("stderr = %q, want failure summary", stderr)
		}
	})
}

func TestClientTLSCAVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
		case "/agents":
			writeJSON(w, agentsEnvelopeJSON(`[{"id":"001"}]`, 1, 0))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	base := DefaultClientConfig()
	base.BaseURL = srv.URL
	base.Username = "admin"
	base.Password = "secret"
	base.AllowLoopback = true

	withoutCA, err := NewClient(base)
	if err != nil {
		t.Fatalf("NewClient without CA: %v", err)
	}
	if _, err := withoutCA.ListAgents(context.Background()); err == nil {
		t.Fatal("ListAgents without server CA succeeded, want TLS verification failure")
	} else if !strings.Contains(strings.ToLower(err.Error()), "certificate") {
		t.Fatalf("ListAgents without server CA error = %v, want certificate failure", err)
	}

	invalidCA := base
	invalidCA.CACertPEM = []byte("invalid-ca-pem")
	if _, err := NewClient(invalidCA); err == nil {
		t.Fatal("NewClient accepted invalid CA PEM")
	}

	withCA := base
	withCA.CACertPEM = serverCACertPEM(t, srv)
	validClient, err := NewClient(withCA)
	if err != nil {
		t.Fatalf("NewClient with server CA: %v", err)
	}
	res, err := validClient.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents with server CA: %v", err)
	}
	if len(res.Agents) != 1 || res.Agents[0].ID != "001" {
		t.Fatalf("agents = %+v, want one agent", res.Agents)
	}
}

func TestClientContextCancellation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			writeJSON(w, `{"error":0,"data":{"token":"jwt"}}`)
			return
		}
		time.Sleep(200 * time.Millisecond)
		writeJSON(w, agentsEnvelopeJSON(`[]`, 0, 0))
	}))
	defer srv.Close()
	client := newTestClient(t, srv, func(cfg *ClientConfig) { cfg.Timeout = 2 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := client.ListAgents(ctx); err == nil {
		t.Fatal("expected context deadline error")
	}
}

func TestClientRepeatedTruncatedPageDoesNotDuplicateAgentAndRejectsDuplicateEnvelopeKeys(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"tok-dup-test"},"error":0}`))
		case "/agents":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":"001","name":"web-1","ip":"10.0.0.1","status":"active","os":{"platform":"ubuntu","arch":"x86_64"}},{"id":"002","name":"web-2","ip":"10.0.0.2","status":"active","os":{"platform":"ubuntu","arch":"x86_64"}}],"total_affected_items":4,"total_failed_items":0},"error":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, func(cfg *ClientConfig) {
		cfg.PageSize = 2
		cfg.MaxAgents = 3
	})
	res, err := client.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if !res.Truncated {
		t.Fatalf("expected Truncated=true on repeated truncated page")
	}
	if len(res.Agents) != 2 {
		t.Fatalf("got %d agents (%+v), want 2 unique agents without duplicating 001", len(res.Agents), res.Agents)
	}

	dupTop := `{"data":{"affected_items":[{"id":"001","name":"a","ip":"10.0.0.1"}],"total_affected_items":1},"data":{"affected_items":[],"total_affected_items":0},"error":0}`
	if _, err := ParseAgentsExportWithMeta(strings.NewReader(dupTop)); err == nil {
		t.Fatal("expected error for duplicate top-level data key in export envelope")
	}
	dupNested := `{"data":{"affected_items":[{"id":"001","name":"a","ip":"10.0.0.1"}],"affected_items":[],"total_affected_items":1},"error":0}`
	if _, err := ParseAgentsExportWithMeta(strings.NewReader(dupNested)); err == nil {
		t.Fatal("expected error for duplicate data.affected_items key in export envelope")
	}
}

func TestClientAuthenticateRejectsDuplicateEnvelopeKeys(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			_, _ = w.Write([]byte(`{"data":{"token":"first","token":"second"},"error":0}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	if _, err := client.ListAgents(context.Background()); err == nil {
		t.Fatal("expected error for duplicate token key in auth envelope")
	}
}
