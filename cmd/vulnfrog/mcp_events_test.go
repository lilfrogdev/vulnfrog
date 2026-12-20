package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type recordedMCPHeaders struct {
	Method          string
	ProtocolVersion string
	McpMethod       string
	McpName         string
}

func newHeaderRecordingMCPServer(t *testing.T) (*httptest.Server, func() []recordedMCPHeaders) {
	t.Helper()
	var mu sync.Mutex
	var got []recordedMCPHeaders
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Errorf("decode body: %v", err)
		}
		mu.Lock()
		got = append(got, recordedMCPHeaders{
			Method:          env.Method,
			ProtocolVersion: r.Header.Get("MCP-Protocol-Version"),
			McpMethod:       r.Header.Get("Mcp-Method"),
			McpName:         r.Header.Get("Mcp-Name"),
		})
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if env.Method == "server/discover" {
			w.Header().Set("MCP-Protocol-Version", mcpModernProtocolVersion)
		}
		if len(env.ID) == 0 || string(env.ID) == "null" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recordedMCPHeaders {
		mu.Lock()
		defer mu.Unlock()
		out := make([]recordedMCPHeaders, len(got))
		copy(out, got)
		return out
	}
}

func TestMCPEventsModernHeaderForwarding(t *testing.T) {
	srv, recorded := newHeaderRecordingMCPServer(t)
	h := newMCPHarness(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"events/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"events/poll","params":{"name":"runtime.detected"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"events/unsubscribe","params":{"name":"runtime.detected"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"vulnfrog://host/h1"}}`,
	}, "\n") + "\n"

	if code := h.run(input); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
	}
	if lines := mcpOutputLines(t, h.out.String()); len(lines) != 6 {
		t.Fatalf("stdout lines = %d, want 6", len(lines))
	}

	got := recorded()
	want := []recordedMCPHeaders{
		{Method: "server/discover", ProtocolVersion: "2026-07-28", McpMethod: "server/discover"},
		{Method: "events/list", ProtocolVersion: "2026-07-28", McpMethod: "events/list"},
		{Method: "events/poll", ProtocolVersion: "2026-07-28", McpMethod: "events/poll", McpName: "runtime.detected"},
		{Method: "tools/call", ProtocolVersion: "2026-07-28", McpMethod: "tools/call", McpName: "list_hosts"},
		{Method: "events/unsubscribe", ProtocolVersion: "2026-07-28", McpMethod: "events/unsubscribe", McpName: "runtime.detected"},
		{Method: "resources/read", ProtocolVersion: "2026-07-28", McpMethod: "resources/read", McpName: "vulnfrog://host/h1"},
	}
	if len(got) != len(want) {
		t.Fatalf("requests = %d, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("request %d headers = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestMCPEventsLegacyHeadersUntouched(t *testing.T) {
	srv, recorded := newHeaderRecordingMCPServer(t)
	h := newMCPHarness(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
	}, "\n") + "\n"

	if code := h.run(input); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
	}
	got := recorded()
	if len(got) != 2 {
		t.Fatalf("requests = %d, want 2: %+v", len(got), got)
	}
	for _, req := range got {
		if req.ProtocolVersion != "" || req.McpMethod != "" || req.McpName != "" {
			t.Fatalf("legacy %s sent modern headers: %+v", req.Method, req)
		}
	}
}

func TestMCPEventsFailedDiscoverDoesNotStickModernHeaders(t *testing.T) {
	cases := []struct {
		name        string
		statusCode  int
		contentType string
		body        string
	}{
		{"http404", http.StatusNotFound, "application/json", `{"error":"not found"}`},
		{"jsonrpcMethodNotFound", http.StatusOK, "application/json", `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"not found"}}`},
		{"multilineSSEError", http.StatusOK, "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\"error\":{\"code\":-32601,\"message\":\"not found\"}}\n\n"},
		{"malformedJSON", http.StatusOK, "application/json", `{"jsonrpc":"2.0","id":1,"result":`},
		{"missingID", http.StatusOK, "application/json", `{"jsonrpc":"2.0","result":{}}`},
		{"mismatchedID", http.StatusOK, "application/json", `{"jsonrpc":"2.0","id":99,"result":{}}`},
		{"primitiveResult", http.StatusOK, "application/json", `{"jsonrpc":"2.0","id":1,"result":"ok"}`},
		{"nullError", http.StatusOK, "application/json", `{"jsonrpc":"2.0","id":1,"result":{},"error":null}`},
		{"unterminatedSSE", http.StatusOK, "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"},
		{"unterminatedSSESingleLF", http.StatusOK, "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n"},
		{"unterminatedSSESingleCRLF", http.StatusOK, "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var got []recordedMCPHeaders
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/mcp" {
					http.NotFound(w, r)
					return
				}
				body, _ := io.ReadAll(r.Body)
				var env struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				_ = json.Unmarshal(body, &env)
				mu.Lock()
				got = append(got, recordedMCPHeaders{
					Method:          env.Method,
					ProtocolVersion: r.Header.Get("MCP-Protocol-Version"),
					McpMethod:       r.Header.Get("Mcp-Method"),
					McpName:         r.Header.Get("Mcp-Name"),
				})
				mu.Unlock()
				w.Header().Set("Content-Type", tc.contentType)
				if env.Method == "server/discover" {
					w.Header().Set("MCP-Protocol-Version", mcpModernProtocolVersion)
					w.WriteHeader(tc.statusCode)
					_, _ = io.WriteString(w, tc.body)
					return
				}
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
			}))
			t.Cleanup(srv.Close)

			h := newMCPHarness(t)
			if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
				t.Fatalf("save config: %v", err)
			}
			input := strings.Join([]string{
				`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`,
				`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
			}, "\n") + "\n"
			if code := h.run(input); code != 0 {
				t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
			}

			mu.Lock()
			recorded := append([]recordedMCPHeaders(nil), got...)
			mu.Unlock()
			if len(recorded) != 2 {
				t.Fatalf("requests = %d, want 2: %+v", len(recorded), recorded)
			}
			if recorded[1].Method != "tools/list" {
				t.Fatalf("second method = %q, want tools/list", recorded[1].Method)
			}
			if recorded[1].ProtocolVersion != "" || recorded[1].McpMethod != "" || recorded[1].McpName != "" {
				t.Fatalf("tools/list sent modern headers after failed discover: %+v", recorded[1])
			}
		})
	}
}

func TestMCPEventsModernHeadersPreservedAcrossOAuthRetry(t *testing.T) {
	var mu sync.Mutex
	var got []recordedMCPHeaders
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`)
		case "/mcp":
			body, _ := io.ReadAll(r.Body)
			var env struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			_ = json.Unmarshal(body, &env)
			mu.Lock()
			got = append(got, recordedMCPHeaders{
				Method:          env.Method,
				ProtocolVersion: r.Header.Get("MCP-Protocol-Version"),
				McpMethod:       r.Header.Get("Mcp-Method"),
				McpName:         r.Header.Get("Mcp-Name"),
			})
			auth := r.Header.Get("Authorization")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if auth != "Bearer new-access" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid_token"}`)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	h := newMCPHarness(t)
	testMCPConfig(t, h.configPath, srv.URL, "old-access", "old-refresh")
	input := `{"jsonrpc":"2.0","id":1,"method":"events/poll","params":{"name":"runtime.detected"}}` + "\n"
	if code := h.run(input); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
	}
	lines := mcpOutputLines(t, h.out.String())
	if len(lines) != 1 || lines[0]["error"] != nil {
		t.Fatalf("unexpected stdout: %s", h.out.String())
	}
	mu.Lock()
	recorded := append([]recordedMCPHeaders(nil), got...)
	mu.Unlock()
	if len(recorded) != 2 {
		t.Fatalf("requests = %d, want 2 (401 then retry): %+v", len(recorded), recorded)
	}
	want := recordedMCPHeaders{Method: "events/poll", ProtocolVersion: "2026-07-28", McpMethod: "events/poll", McpName: "runtime.detected"}
	if recorded[1] != want {
		t.Fatalf("retry headers = %+v, want %+v", recorded[1], want)
	}
}

type fakeSignalStore struct {
	store.Store
	called bool
	now    time.Time
	pruned int64
	err    error
}

func (f *fakeSignalStore) PruneExpiredSignals(_ context.Context, now time.Time) (int64, error) {
	f.called = true
	f.now = now
	return f.pruned, f.err
}

func TestRunSignalPruneOnceCallsPruneExpiredSignals(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	fake := &fakeSignalStore{pruned: 3}
	runSignalPruneOnce(context.Background(), fake, now)
	if !fake.called {
		t.Fatal("PruneExpiredSignals was not called")
	}
	if !fake.now.Equal(now) {
		t.Fatalf("now = %s, want %s", fake.now, now)
	}
}

func TestRunSignalPruneOnceIgnoresError(t *testing.T) {
	fake := &fakeSignalStore{err: errors.New("boom")}
	runSignalPruneOnce(context.Background(), fake, time.Now().UTC())
	if !fake.called {
		t.Fatal("PruneExpiredSignals was not called")
	}
	runSignalPruneOnce(context.Background(), nil, time.Now().UTC())
}
