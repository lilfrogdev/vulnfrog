package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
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
	t.Parallel()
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
	t.Parallel()
	fake := &fakeSignalStore{err: errors.New("boom")}
	runSignalPruneOnce(context.Background(), fake, time.Now().UTC())
	if !fake.called {
		t.Fatal("PruneExpiredSignals was not called")
	}
	runSignalPruneOnce(context.Background(), nil, time.Now().UTC())
}

type lockedTestBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedTestBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedTestBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type mcpPipeLine struct {
	line []byte
}

type mcpPipeSession struct {
	t          *testing.T
	input      *io.PipeWriter
	lines      chan mcpPipeLine
	stderr     *lockedTestBuffer
	done       chan struct{}
	readerDone chan struct{}
	code       int
}

func startMCPPipeSession(t *testing.T, configPath string, httpClient *http.Client) *mcpPipeSession {
	t.Helper()
	t.Setenv("VULNFROG_URL", "")
	t.Setenv("VULNFROG_API_KEY", "")
	t.Setenv("VULNFROG_WORKSPACE", "")

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	stderr := &lockedTestBuffer{}
	app := newApp(stdoutW, stderr)
	app.configPath = configPath
	app.stdin = stdinR
	app.httpClient = httpClient

	s := &mcpPipeSession{
		t:          t,
		input:      stdinW,
		lines:      make(chan mcpPipeLine, 256),
		stderr:     stderr,
		done:       make(chan struct{}),
		readerDone: make(chan struct{}),
	}
	go func() {
		defer close(s.readerDone)
		br := bufio.NewReader(stdoutR)
		for {
			raw, err := br.ReadBytes('\n')
			if len(raw) > 0 {
				line := bytes.TrimRight(raw, "\r\n")
				s.lines <- mcpPipeLine{line: append([]byte(nil), line...)}
			}
			if err != nil {
				close(s.lines)
				return
			}
		}
	}()
	go func() {
		s.code = app.cmdMCP(nil, globalFlags{})
		_ = stdoutW.Close()
		close(s.done)
	}()
	t.Cleanup(func() {
		_ = stdinW.Close()
		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
		}
		_ = stdoutR.Close()
		select {
		case <-s.readerDone:
		case <-time.After(5 * time.Second):
		}
	})
	return s
}

func (s *mcpPipeSession) send(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.input, line+"\n"); err != nil {
		s.t.Fatalf("write stdin: %v (stderr: %s)", err, s.stderr.String())
	}
}

func (s *mcpPipeSession) closeInput() {
	_ = s.input.Close()
}

func (s *mcpPipeSession) nextLine() map[string]any {
	s.t.Helper()
	select {
	case msg, ok := <-s.lines:
		if !ok {
			s.t.Fatalf("stdout closed while waiting for MCP line (stderr: %s)", s.stderr.String())
		}
		var env map[string]any
		if err := json.Unmarshal(msg.line, &env); err != nil {
			s.t.Fatalf("stdout line is not valid JSON: %q (%v)", msg.line, err)
		}
		if env["jsonrpc"] != "2.0" {
			s.t.Fatalf("stdout line is not JSON-RPC 2.0: %q", msg.line)
		}
		return env
	case <-time.After(5 * time.Second):
		s.t.Fatalf("timed out waiting for MCP stdout line (stderr: %s)", s.stderr.String())
		return nil
	}
}

func (s *mcpPipeSession) waitDone() int {
	s.t.Helper()
	select {
	case <-s.done:
		return s.code
	case <-time.After(5 * time.Second):
		s.t.Fatalf("timed out waiting for cmdMCP to exit (stderr: %s)", s.stderr.String())
		return -1
	}
}

func (s *mcpPipeSession) expectNoMoreLines() {
	s.t.Helper()
	select {
	case msg, ok := <-s.lines:
		if !ok {
			return
		}
		s.t.Fatalf("unexpected extra MCP stdout line: %s", msg.line)
	case <-time.After(5 * time.Second):
		s.t.Fatal("timed out waiting for stdout to close")
	}
}

func waitMCPTestSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func waitMCPTestWG(t *testing.T, wg *sync.WaitGroup, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	waitMCPTestSignal(t, done, what)
}

func TestMCPStdioConcurrentStreamsAndToolCalls(t *testing.T) {
	liveRelease := make(chan struct{})
	var releaseOnce sync.Once
	releaseLive := func() { releaseOnce.Do(func() { close(liveRelease) }) }
	t.Cleanup(releaseLive)

	var mu sync.Mutex
	var recorded []recordedMCPHeaders
	var handlerWG sync.WaitGroup

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		handlerWG.Add(1)
		defer handlerWG.Done()

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Errorf("decode body: %v", err)
			return
		}
		mu.Lock()
		recorded = append(recorded, recordedMCPHeaders{
			Method:          env.Method,
			ProtocolVersion: r.Header.Get("MCP-Protocol-Version"),
			McpMethod:       r.Header.Get("Mcp-Method"),
			McpName:         r.Header.Get("Mcp-Name"),
		})
		mu.Unlock()

		if env.Method == "server/discover" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("MCP-Protocol-Version", mcpModernProtocolVersion)
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q}}`, string(env.ID), mcpModernProtocolVersion)
			return
		}
		if env.Method == "events/stream" {
			flusher, _ := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-liveRelease:
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/event\",\"params\":{\"name\":%q,\"seq\":1,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
				if flusher != nil {
					flusher.Flush()
				}
			case <-r.Context().Done():
				return
			}
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true,"name":%q}}`, string(env.ID), env.Params.Name)
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`)
	discover := s.nextLine()
	if discover["id"] != float64(1) || discover["error"] != nil {
		t.Fatalf("server/discover response = %v", discover)
	}

	s.send(`{"jsonrpc":"2.0","id":10,"method":"events/stream","params":{"name":"stream-a"}}`)
	s.send(`{"jsonrpc":"2.0","id":"sub-2","method":"events/stream","params":{"name":"stream-b"}}`)

	activeNames := map[string]bool{}
	for i := 0; i < 2; i++ {
		env := s.nextLine()
		if env["method"] != "notifications/events/active" {
			t.Fatalf("stream notification = %v, want notifications/events/active", env)
		}
		params, _ := env["params"].(map[string]any)
		name, _ := params["name"].(string)
		activeNames[name] = true
	}
	if !activeNames["stream-a"] || !activeNames["stream-b"] {
		t.Fatalf("active stream names = %v, want both stream-a and stream-b", activeNames)
	}

	s.send(`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"ping-a","arguments":{}}}`)
	s.send(`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"ping-b","arguments":{}}}`)
	gotTools := map[float64]bool{}
	for i := 0; i < 2; i++ {
		env := s.nextLine()
		id, ok := env["id"].(float64)
		if !ok || (id != 20 && id != 21) {
			t.Fatalf("tool response id = %v, want 20 or 21: %v", env["id"], env)
		}
		if env["error"] != nil {
			t.Fatalf("tool response error = %v", env["error"])
		}
		res, ok := env["result"].(map[string]any)
		if !ok || res["ok"] != true {
			t.Fatalf("tool response result = %v", env["result"])
		}
		gotTools[id] = true
	}
	if !gotTools[20] || !gotTools[21] {
		t.Fatalf("tool responses = %v, want both 20 and 21", gotTools)
	}

	releaseLive()
	eventNames := map[string]bool{}
	for i := 0; i < 2; i++ {
		env := s.nextLine()
		if env["method"] != "notifications/events/event" {
			t.Fatalf("stream event = %v, want notifications/events/event", env)
		}
		params, _ := env["params"].(map[string]any)
		name, _ := params["name"].(string)
		eventNames[name] = true
	}
	if !eventNames["stream-a"] || !eventNames["stream-b"] {
		t.Fatalf("event stream names = %v, want both stream-a and stream-b", eventNames)
	}

	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
	s.expectNoMoreLines()
	waitMCPTestWG(t, &handlerWG, "server handlers")

	mu.Lock()
	got := append([]recordedMCPHeaders(nil), recorded...)
	mu.Unlock()
	want := []recordedMCPHeaders{
		{Method: "server/discover", ProtocolVersion: mcpModernProtocolVersion, McpMethod: "server/discover"},
		{Method: "events/stream", ProtocolVersion: mcpModernProtocolVersion, McpMethod: "events/stream", McpName: "stream-a"},
		{Method: "events/stream", ProtocolVersion: mcpModernProtocolVersion, McpMethod: "events/stream", McpName: "stream-b"},
		{Method: "tools/call", ProtocolVersion: mcpModernProtocolVersion, McpMethod: "tools/call", McpName: "ping-a"},
		{Method: "tools/call", ProtocolVersion: mcpModernProtocolVersion, McpMethod: "tools/call", McpName: "ping-b"},
	}
	if len(got) != len(want) {
		t.Fatalf("recorded requests = %d, want %d: %+v", len(got), len(want), got)
	}
	counts := map[recordedMCPHeaders]int{}
	for _, h := range got {
		counts[h]++
	}
	for _, w := range want {
		if counts[w] != 1 {
			t.Fatalf("recorded header %+v count = %d, want 1 (all: %+v)", w, counts[w], got)
		}
	}
}

func TestMCPStdioCancellationAndEOF(t *testing.T) {
	s1Done := make(chan struct{})
	s2Done := make(chan struct{})
	s2Trigger := make(chan struct{})
	var triggerOnce sync.Once
	triggerS2 := func() { triggerOnce.Do(func() { close(s2Trigger) }) }
	t.Cleanup(triggerS2)

	var mu sync.Mutex
	var methods []string
	var handlerWG sync.WaitGroup

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		handlerWG.Add(1)
		defer handlerWG.Done()

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Errorf("decode body: %v", err)
			return
		}
		mu.Lock()
		methods = append(methods, env.Method)
		mu.Unlock()

		if env.Method == "events/stream" {
			flusher, _ := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
			if flusher != nil {
				flusher.Flush()
			}
			switch env.Params.Name {
			case "s1":
				defer close(s1Done)
				<-r.Context().Done()
				return
			case "s2":
				defer close(s2Done)
				select {
				case <-s2Trigger:
					fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/event\",\"params\":{\"name\":\"s2\",\"seq\":1,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", string(env.ID))
					if flusher != nil {
						flusher.Flush()
					}
				case <-r.Context().Done():
					return
				}
				<-r.Context().Done()
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if len(env.ID) > 0 && string(env.ID) != "null" {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"s1"}}`)
	s.send(`{"jsonrpc":"2.0","id":"s2","method":"events/stream","params":{"name":"s2"}}`)
	activeNames := map[string]bool{}
	for i := 0; i < 2; i++ {
		env := s.nextLine()
		if env["method"] != "notifications/events/active" {
			t.Fatalf("stream notification = %v, want notifications/events/active", env)
		}
		params, _ := env["params"].(map[string]any)
		name, _ := params["name"].(string)
		activeNames[name] = true
	}
	if !activeNames["s1"] || !activeNames["s2"] {
		t.Fatalf("active streams = %v, want s1 and s2", activeNames)
	}

	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	waitMCPTestSignal(t, s1Done, "stream 1 cancellation")
	select {
	case <-s2Done:
		t.Fatal("stream s2 was cancelled when only stream 1 was cancelled")
	default:
	}

	triggerS2()
	event := s.nextLine()
	if event["method"] != "notifications/events/event" {
		t.Fatalf("stream s2 event = %v, want notifications/events/event", event)
	}
	params, _ := event["params"].(map[string]any)
	if params["name"] != "s2" {
		t.Fatalf("stream s2 event params = %v, want name s2", params)
	}

	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
	waitMCPTestSignal(t, s2Done, "stream s2 EOF cancellation")
	waitMCPTestWG(t, &handlerWG, "server handlers")
	s.expectNoMoreLines()

	mu.Lock()
	gotMethods := append([]string(nil), methods...)
	mu.Unlock()
	streamCount := 0
	for _, m := range gotMethods {
		if m == "notifications/cancelled" {
			t.Fatalf("notifications/cancelled was forwarded upstream: %v", gotMethods)
		}
		if m == "events/stream" {
			streamCount++
		}
	}
	if streamCount != 2 {
		t.Fatalf("upstream events/stream calls = %d, want 2: %v", streamCount, gotMethods)
	}
}

func TestMCPStdioStreamingOAuthRefreshAndFrameBounds(t *testing.T) {
	t.Run("oauthRefreshAndNoStreamTimeout", func(t *testing.T) {
		slowCanceled := make(chan struct{})
		var slowOnce sync.Once
		closeSlow := func() { slowOnce.Do(func() { close(slowCanceled) }) }
		t.Cleanup(closeSlow)

		var mu sync.Mutex
		tokenCalls := 0
		var calls []struct {
			method string
			auth   string
		}
		var handlerWG sync.WaitGroup

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/oauth/token":
				body, _ := io.ReadAll(r.Body)
				var form map[string]string
				_ = json.Unmarshal(body, &form)
				if form["grant_type"] != "refresh_token" || form["refresh_token"] != "old-refresh" {
					t.Errorf("token request form = %v", form)
				}
				mu.Lock()
				tokenCalls++
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`)
			case "/mcp":
				handlerWG.Add(1)
				defer handlerWG.Done()
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read body: %v", err)
					return
				}
				var env struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
					Params struct {
						Name string `json:"name"`
					} `json:"params"`
				}
				if err := json.Unmarshal(body, &env); err != nil {
					t.Errorf("decode body: %v", err)
					return
				}
				mu.Lock()
				calls = append(calls, struct {
					method string
					auth   string
				}{method: env.Method, auth: r.Header.Get("Authorization")})
				mu.Unlock()

				if r.Header.Get("Authorization") != "Bearer new-access" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = io.WriteString(w, `{"error":"invalid_token"}`)
					return
				}
				switch env.Method {
				case "events/stream":
					flusher, _ := w.(http.Flusher)
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
					fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
					if flusher != nil {
						flusher.Flush()
					}
					select {
					case <-slowCanceled:
						fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/event\",\"params\":{\"name\":%q,\"seq\":1,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
						if flusher != nil {
							flusher.Flush()
						}
					case <-r.Context().Done():
						return
					}
					<-r.Context().Done()
					return
				case "tools/call":
					<-r.Context().Done()
					closeSlow()
					return
				default:
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
				}
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		testMCPConfig(t, configPath, srv.URL, "old-access", "old-refresh")
		httpClient := srv.Client()
		httpClient.Timeout = 80 * time.Millisecond
		s := startMCPPipeSession(t, configPath, httpClient)

		s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"stream-timeout-ok"}}`)
		active := s.nextLine()
		if active["method"] != "notifications/events/active" {
			t.Fatalf("stream active = %v, want notifications/events/active", active)
		}
		params, _ := active["params"].(map[string]any)
		if params["name"] != "stream-timeout-ok" {
			t.Fatalf("stream active params = %v", params)
		}

		s.send(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"slow-tool","arguments":{}}}`)
		var slowResp, event map[string]any
		for range 2 {
			msg := s.nextLine()
			if msg["id"] == float64(9) && slowResp == nil {
				slowResp = msg
			} else if msg["method"] == "notifications/events/event" && event == nil {
				event = msg
			} else {
				t.Fatalf("unexpected stdout message after slow tool call = %v", msg)
			}
		}
		errObj, ok := slowResp["error"].(map[string]any)
		if !ok || errObj["code"] != float64(-32000) {
			t.Fatalf("ordinary RPC response = %v, want timeout -32000 error", slowResp)
		}
		params, _ = event["params"].(map[string]any)
		if params["name"] != "stream-timeout-ok" {
			t.Fatalf("stream event params = %v", params)
		}

		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		waitMCPTestWG(t, &handlerWG, "server handlers")
		s.expectNoMoreLines()

		cfg, err := loadConfigFile(configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if cfg.AccessToken != "new-access" || cfg.RefreshToken != "new-refresh" {
			t.Fatalf("config tokens = %q/%q, want new-access/new-refresh", cfg.AccessToken, cfg.RefreshToken)
		}
		mu.Lock()
		gotTokenCalls := tokenCalls
		gotCalls := append([]struct {
			method string
			auth   string
		}(nil), calls...)
		mu.Unlock()
		if gotTokenCalls != 1 {
			t.Fatalf("token calls = %d, want 1", gotTokenCalls)
		}
		if len(gotCalls) != 3 {
			t.Fatalf("mcp calls = %d, want 3: %+v", len(gotCalls), gotCalls)
		}
		if gotCalls[0].method != "events/stream" || gotCalls[0].auth != "Bearer old-access" {
			t.Fatalf("first mcp call = %+v, want events/stream with old access", gotCalls[0])
		}
		if gotCalls[1].method != "events/stream" || gotCalls[1].auth != "Bearer new-access" {
			t.Fatalf("second mcp call = %+v, want events/stream with refreshed access", gotCalls[1])
		}
		if gotCalls[2].method != "tools/call" || gotCalls[2].auth != "Bearer new-access" {
			t.Fatalf("third mcp call = %+v, want tools/call with refreshed access", gotCalls[2])
		}
	})

	t.Run("frameBounds", func(t *testing.T) {
		oldLimit := maxMCPSSEFrameBytes
		maxMCPSSEFrameBytes = 64
		t.Cleanup(func() { maxMCPSSEFrameBytes = oldLimit })

		streamDone := map[string]chan struct{}{
			"multi":  make(chan struct{}),
			"single": make(chan struct{}),
		}
		var handlerWG sync.WaitGroup

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				http.NotFound(w, r)
				return
			}
			handlerWG.Add(1)
			defer handlerWG.Done()

			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read body: %v", err)
				return
			}
			var env struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if err := json.Unmarshal(body, &env); err != nil {
				t.Errorf("decode body: %v", err)
				return
			}
			if env.Method == "events/stream" {
				flusher, _ := w.(http.Flusher)
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				pad := strings.Repeat("a", 40)
				if env.Params.Name == "single" {
					pad = strings.Repeat("b", 100)
					fmt.Fprintf(w, "data: %s\n\n", pad)
				} else {
					fmt.Fprintf(w, "data: %s\ndata: %s\n\n", pad, pad)
				}
				if flusher != nil {
					flusher.Flush()
				}
				defer close(streamDone[env.Params.Name])
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())

		s.send(`{"jsonrpc":"2.0","id":7,"method":"events/stream","params":{"name":"multi"}}`)
		s.send(`{"jsonrpc":"2.0","id":8,"method":"events/stream","params":{"name":"single"}}`)
		gotErrors := map[float64]string{}
		for i := 0; i < 2; i++ {
			env := s.nextLine()
			id, ok := env["id"].(float64)
			if !ok || (id != 7 && id != 8) {
				t.Fatalf("frame error id = %v, want 7 or 8: %v", env["id"], env)
			}
			errObj, ok := env["error"].(map[string]any)
			if !ok || errObj["code"] != float64(-32000) {
				t.Fatalf("frame error = %v, want -32000", env)
			}
			msg, _ := errObj["message"].(string)
			if !strings.Contains(msg, "SSE frame exceeds 64 byte limit") {
				t.Fatalf("frame error message = %q", msg)
			}
			gotErrors[id] = msg
		}
		if len(gotErrors) != 2 {
			t.Fatalf("frame errors = %v, want errors for both 7 and 8", gotErrors)
		}

		s.send(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"after-overflow","arguments":{}}}`)
		next := s.nextLine()
		if next["id"] != float64(9) || next["error"] != nil {
			t.Fatalf("subsequent tools/call = %v, want success for id 9", next)
		}
		res, ok := next["result"].(map[string]any)
		if !ok || res["ok"] != true {
			t.Fatalf("subsequent tools/call result = %v", next["result"])
		}

		waitMCPTestSignal(t, streamDone["multi"], "multi-line stream close")
		waitMCPTestSignal(t, streamDone["single"], "single-line stream close")
		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		waitMCPTestWG(t, &handlerWG, "server handlers")
		s.expectNoMoreLines()
	})
}

func TestMCPStdioConcurrentStreamOAuthRefreshOnce(t *testing.T) {
	var mu sync.Mutex
	tokenCalls := 0
	oldArrivals := 0
	bothOld := make(chan struct{})
	var handlerWG sync.WaitGroup

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			mu.Lock()
			tokenCalls++
			mu.Unlock()
			time.Sleep(50 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`)
		case "/mcp":
			handlerWG.Add(1)
			defer handlerWG.Done()
			body, _ := io.ReadAll(r.Body)
			var env struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &env)
			if r.Header.Get("Authorization") == "Bearer old-access" {
				mu.Lock()
				oldArrivals++
				if oldArrivals == 2 {
					close(bothOld)
				}
				mu.Unlock()
				select {
				case <-bothOld:
				case <-time.After(2 * time.Second):
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid_token"}`)
				return
			}
			if r.Header.Get("Authorization") != "Bearer new-access" {
				http.Error(w, "unexpected token", http.StatusUnauthorized)
				return
			}
			flusher, _ := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	testMCPConfig(t, configPath, srv.URL, "old-access", "old-refresh")
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"a"}}`)
	s.send(`{"jsonrpc":"2.0","id":2,"method":"events/stream","params":{"name":"b"}}`)
	active := map[string]bool{}
	for i := 0; i < 2; i++ {
		line := s.nextLine()
		if line["method"] != "notifications/events/active" {
			t.Fatalf("expected active notification, got %v", line)
		}
		params, _ := line["params"].(map[string]any)
		name, _ := params["name"].(string)
		active[name] = true
	}
	if !active["a"] || !active["b"] {
		t.Fatalf("active streams = %v, want a and b", active)
	}

	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
	waitMCPTestWG(t, &handlerWG, "server handlers")
	s.expectNoMoreLines()

	mu.Lock()
	calls := tokenCalls
	mu.Unlock()
	if calls != 1 {
		t.Fatalf("/oauth/token calls = %d, want 1", calls)
	}
}

func TestMCPStdioBlockedToolDoesNotBlockStdinCancellation(t *testing.T) {
	toolStarted := make(chan struct{})
	var toolOnce sync.Once
	toolCanceled := make(chan struct{})
	streamCanceled := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &env)
		switch env.Method {
		case "tools/call":
			toolOnce.Do(func() { close(toolStarted) })
			<-r.Context().Done()
			close(toolCanceled)
			return
		case "events/stream":
			flusher, _ := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
			close(streamCanceled)
			return
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
		}
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"blocked","arguments":{}}}`)
	waitMCPTestSignal(t, toolStarted, "blocked tool request")
	s.send(`{"jsonrpc":"2.0","id":20,"method":"events/stream","params":{"name":"live"}}`)
	if got := s.nextLine(); got["method"] != "notifications/events/active" {
		t.Fatalf("stream active = %v", got)
	}

	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":20}}`)
	waitMCPTestSignal(t, streamCanceled, "stream cancellation while tool blocked")
	select {
	case <-toolCanceled:
		t.Fatal("tool was cancelled by stream cancellation")
	default:
	}

	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":10}}`)
	waitMCPTestSignal(t, toolCanceled, "blocked tool cancellation")
	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
	s.expectNoMoreLines()
}

func TestMCPStdioBlockedToolDoesNotBlockEOFCancelStream(t *testing.T) {
	toolStarted := make(chan struct{})
	var toolOnce sync.Once
	toolRelease := make(chan struct{})
	var releaseOnce sync.Once
	releaseTool := func() { releaseOnce.Do(func() { close(toolRelease) }) }
	t.Cleanup(releaseTool)
	streamCanceled := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &env)
		switch env.Method {
		case "tools/call":
			toolOnce.Do(func() { close(toolStarted) })
			select {
			case <-toolRelease:
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
			case <-r.Context().Done():
			}
			return
		case "events/stream":
			flusher, _ := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
			close(streamCanceled)
			return
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
		}
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"blocked","arguments":{}}}`)
	waitMCPTestSignal(t, toolStarted, "blocked tool request")
	s.send(`{"jsonrpc":"2.0","id":20,"method":"events/stream","params":{"name":"live"}}`)
	if got := s.nextLine(); got["method"] != "notifications/events/active" {
		t.Fatalf("stream active = %v", got)
	}

	s.closeInput()
	waitMCPTestSignal(t, streamCanceled, "stream EOF cancellation while tool blocked")
	releaseTool()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
}

type mcpFailWriteWriter struct{}

func (mcpFailWriteWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

type mcpFailFlushWriter struct {
	bytes.Buffer
}

func (w *mcpFailFlushWriter) Flush() error { return errors.New("flush failed") }

func TestMCPStdioStdoutFailureReturnsNonZero(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: "http://127.0.0.1:1", AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	t.Run("writeError", func(t *testing.T) {
		stderr := &bytes.Buffer{}
		app := newApp(mcpFailWriteWriter{}, stderr)
		app.configPath = configPath
		app.stdin = strings.NewReader("not-json\n")
		if code := app.cmdMCP(nil, globalFlags{}); code == 0 {
			t.Fatalf("cmdMCP exit code = 0, want non-zero")
		}
		if !strings.Contains(stderr.String(), "broken pipe") {
			t.Fatalf("stderr = %q, want broken pipe error", stderr.String())
		}
	})

	t.Run("flushError", func(t *testing.T) {
		stdout := &mcpFailFlushWriter{}
		stderr := &bytes.Buffer{}
		app := newApp(stdout, stderr)
		app.configPath = configPath
		app.stdin = strings.NewReader("not-json\n")
		if code := app.cmdMCP(nil, globalFlags{}); code == 0 {
			t.Fatalf("cmdMCP exit code = 0, want non-zero")
		}
		if !strings.Contains(stderr.String(), "flush failed") {
			t.Fatalf("stderr = %q, want flush failed error", stderr.String())
		}
	})

	t.Run("blockedPipe", func(t *testing.T) {
		oldTimeout := mcpStdoutShutdownTimeout
		mcpStdoutShutdownTimeout = 50 * time.Millisecond
		t.Cleanup(func() { mcpStdoutShutdownTimeout = oldTimeout })

		outR, outW := io.Pipe()
		stderr := &lockedTestBuffer{}
		app := newApp(outW, stderr)
		app.configPath = configPath
		app.stdin = strings.NewReader("not-json\n")
		code := app.cmdMCP(nil, globalFlags{})
		_ = outR.Close()
		if code == 0 {
			t.Fatalf("cmdMCP exit code = 0, want non-zero (stderr: %s)", stderr.String())
		}
	})
}

func TestMCPStdioStreamErrorDoesNotEnableModernProtocol(t *testing.T) {
	var mu sync.Mutex
	var recorded []recordedMCPHeaders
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
		recorded = append(recorded, recordedMCPHeaders{
			Method:          env.Method,
			ProtocolVersion: r.Header.Get("MCP-Protocol-Version"),
			McpMethod:       r.Header.Get("Mcp-Method"),
			McpName:         r.Header.Get("Mcp-Name"),
		})
		mu.Unlock()
		if env.Method == "events/stream" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("MCP-Protocol-Version", mcpModernProtocolVersion)
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32025,"message":"unsupported"}}`, string(env.ID))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"x"}}`)
	streamResp := s.nextLine()
	errObj, ok := streamResp["error"].(map[string]any)
	if !ok || errObj["code"] != float64(-32025) {
		t.Fatalf("stream response = %v, want -32025 error", streamResp)
	}

	s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"after","arguments":{}}}`)
	toolResp := s.nextLine()
	if toolResp["id"] != float64(2) || toolResp["error"] != nil {
		t.Fatalf("tools/call response = %v", toolResp)
	}
	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}

	mu.Lock()
	got := append([]recordedMCPHeaders(nil), recorded...)
	mu.Unlock()
	if len(got) != 2 || got[1].Method != "tools/call" {
		t.Fatalf("recorded = %+v, want stream then tools/call", got)
	}
	if got[1].ProtocolVersion != "" || got[1].McpMethod != "" || got[1].McpName != "" {
		t.Fatalf("tools/call sent modern headers after failed stream: %+v", got[1])
	}
}

func TestMCPStdioLargeIntegerIDs(t *testing.T) {
	canceled := map[string]chan struct{}{
		"pos": make(chan struct{}),
		"neg": make(chan struct{}),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &env)
		if env.Method != "events/stream" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
			return
		}
		flusher, _ := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
		if ch, ok := canceled[env.Params.Name]; ok {
			close(ch)
		}
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":9223372036854775808,"method":"events/stream","params":{"name":"pos"}}`)
	s.send(`{"jsonrpc":"2.0","id":-9223372036854775809,"method":"events/stream","params":{"name":"neg"}}`)
	active := map[string]bool{}
	for i := 0; i < 2; i++ {
		line := s.nextLine()
		if line["method"] != "notifications/events/active" {
			t.Fatalf("expected active notification, got %v", line)
		}
		params, _ := line["params"].(map[string]any)
		name, _ := params["name"].(string)
		active[name] = true
	}
	if !active["pos"] || !active["neg"] {
		t.Fatalf("active streams = %v, want pos and neg", active)
	}

	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9223372036854775808}}`)
	waitMCPTestSignal(t, canceled["pos"], "positive large id cancellation")
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":-9223372036854775809}}`)
	waitMCPTestSignal(t, canceled["neg"], "negative large id cancellation")

	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
	s.expectNoMoreLines()
}

func TestMCPStdioUnreadStdoutEOFShutdownNoDeadlock(t *testing.T) {
	oldItems := maxMCPOrdinaryQueueItems
	oldTimeout := mcpStdoutShutdownTimeout
	maxMCPOrdinaryQueueItems = 512
	mcpStdoutShutdownTimeout = 50 * time.Millisecond
	t.Cleanup(func() {
		maxMCPOrdinaryQueueItems = oldItems
		mcpStdoutShutdownTimeout = oldTimeout
	})

	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseServer := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseServer)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var env struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &env)
		<-release
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	stderr := &lockedTestBuffer{}
	app := newApp(stdoutW, stderr)
	app.configPath = configPath
	app.stdin = stdinR
	app.httpClient = srv.Client()
	t.Cleanup(func() {
		_ = stdinW.Close()
		_ = stdinR.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
	})

	done := make(chan int, 1)
	go func() {
		code := app.cmdMCP(nil, globalFlags{})
		_ = stdoutW.Close()
		done <- code
	}()

	for i := 0; i < 300; i++ {
		if _, err := fmt.Fprintf(stdinW, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"x"}}`+"\n", i+1); err != nil {
			t.Fatalf("write stdin: %v (stderr: %s)", err, stderr.String())
		}
	}
	_ = stdinW.Close()
	releaseServer()

	select {
	case code := <-done:
		if code == 0 {
			t.Fatalf("cmdMCP exit code = 0, want non-zero (stderr: %s)", stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("cmdMCP deadlocked during EOF shutdown with unread stdout (stderr: %s)", stderr.String())
	}
	_ = stdoutR.Close()
	_ = stdoutW.Close()
}

func TestMCPStdioStdoutFailureInterruptsIdleStdin(t *testing.T) {
	t.Parallel()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: "http://127.0.0.1:1", AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	stdinR, stdinW := io.Pipe()
	stderr := &lockedTestBuffer{}
	app := newApp(mcpFailWriteWriter{}, stderr)
	app.configPath = configPath
	app.stdin = stdinR
	t.Cleanup(func() {
		_ = stdinW.Close()
		_ = stdinR.Close()
	})

	done := make(chan int, 1)
	go func() { done <- app.cmdMCP(nil, globalFlags{}) }()

	if _, err := io.WriteString(stdinW, "not-json\n"); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	select {
	case code := <-done:
		if code == 0 {
			t.Fatalf("cmdMCP exit code = 0, want non-zero (stderr: %s)", stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("cmdMCP did not exit after stdout failure while stdin remained open (stderr: %s)", stderr.String())
	}
}

func TestMCPStdioCanceledStreamRefreshPersistsRotatedToken(t *testing.T) {
	refreshStarted := make(chan struct{})
	refreshRelease := make(chan struct{})
	var refreshOnce sync.Once
	var releaseOnce sync.Once
	releaseRefresh := func() { releaseOnce.Do(func() { close(refreshRelease) }) }
	t.Cleanup(releaseRefresh)

	var mu sync.Mutex
	tokenCalls := 0
	refreshReused := false
	var handlerWG sync.WaitGroup

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			body, _ := io.ReadAll(r.Body)
			var form map[string]string
			_ = json.Unmarshal(body, &form)
			mu.Lock()
			tokenCalls++
			call := tokenCalls
			mu.Unlock()
			if call == 1 {
				if form["refresh_token"] != "old-refresh" {
					t.Errorf("token request form = %v", form)
				}
				refreshOnce.Do(func() { close(refreshStarted) })
				<-refreshRelease
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`)
				return
			}
			mu.Lock()
			refreshReused = true
			mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		case "/mcp":
			handlerWG.Add(1)
			defer handlerWG.Done()
			body, _ := io.ReadAll(r.Body)
			var env struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &env)
			if r.Header.Get("Authorization") != "Bearer new-access" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid_token"}`)
				return
			}
			if env.Method == "events/stream" {
				flusher, _ := w.(http.Flusher)
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
				if flusher != nil {
					flusher.Flush()
				}
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	testMCPConfig(t, configPath, srv.URL, "old-access", "old-refresh")
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"a"}}`)
	waitMCPTestSignal(t, refreshStarted, "stream A OAuth refresh start")
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	releaseRefresh()
	s.send(`{"jsonrpc":"2.0","id":2,"method":"events/stream","params":{"name":"b"}}`)

	active := s.nextLine()
	if active["method"] != "notifications/events/active" {
		t.Fatalf("stream B active = %v, want notifications/events/active", active)
	}
	params, _ := active["params"].(map[string]any)
	if params["name"] != "b" {
		t.Fatalf("stream B active params = %v, want name b", params)
	}

	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
	waitMCPTestWG(t, &handlerWG, "server handlers")
	s.expectNoMoreLines()

	cfg, err := loadConfigFile(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.AccessToken != "new-access" || cfg.RefreshToken != "new-refresh" {
		t.Fatalf("config tokens = %q/%q, want new-access/new-refresh", cfg.AccessToken, cfg.RefreshToken)
	}
	mu.Lock()
	gotCalls := tokenCalls
	gotReused := refreshReused
	mu.Unlock()
	if gotCalls != 1 || gotReused {
		t.Fatalf("token calls = %d, reused refresh token = %v; want 1 call and no reuse", gotCalls, gotReused)
	}
}

func TestMCPStdioCancelQueuedOrdinaryRPC(t *testing.T) {
	blockedStarted := make(chan struct{})
	var blockedOnce sync.Once
	var mu sync.Mutex
	var names []string
	var handlerWG sync.WaitGroup

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		handlerWG.Add(1)
		defer handlerWG.Done()
		body, _ := io.ReadAll(r.Body)
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &env)
		mu.Lock()
		names = append(names, env.Params.Name)
		mu.Unlock()
		if env.Params.Name == "blocked" {
			blockedOnce.Do(func() { close(blockedStarted) })
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"blocked","arguments":{}}}`)
	waitMCPTestSignal(t, blockedStarted, "blocked ordinary RPC")
	s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"queued","arguments":{}}}`)
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	s.send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"after","arguments":{}}}`)

	after := s.nextLine()
	if after["id"] != float64(4) || after["error"] != nil {
		t.Fatalf("after response = %v, want success for id 4", after)
	}

	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
	waitMCPTestWG(t, &handlerWG, "server handlers")
	s.expectNoMoreLines()

	mu.Lock()
	got := append([]string(nil), names...)
	mu.Unlock()
	sawBlocked, sawAfter := false, false
	for _, name := range got {
		if name == "queued" {
			t.Fatalf("canceled queued RPC executed upstream: %v", got)
		}
		if name == "blocked" {
			sawBlocked = true
		}
		if name == "after" {
			sawAfter = true
		}
	}
	if !sawBlocked || !sawAfter {
		t.Fatalf("upstream calls = %v, want blocked and after", got)
	}
}

func TestMCPStdioSSEActiveValidationAndUnexpectedEOF(t *testing.T) {
	cases := []struct {
		name         string
		frame        string
		expectActive bool
	}{
		{
			name:  "unterminatedActive",
			frame: `data: {"jsonrpc":"2.0","method":"notifications/events/active","params":{"name":"x","_meta":{"io.modelcontextprotocol/subscriptionId":1}}}`,
		},
		{
			name:  "mismatchedActive",
			frame: "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":\"x\",\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":99}}}\n\n",
		},
		{
			name:  "missingActiveSubscription",
			frame: "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":\"x\"}}\n\n",
		},
		{
			name:  "mismatchedResponse",
			frame: "data: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{\"ok\":true}}\n\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var recorded []recordedMCPHeaders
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
				if env.Method == "events/stream" {
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, tc.frame)
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
					return
				}
				mu.Lock()
				recorded = append(recorded, recordedMCPHeaders{
					Method:          env.Method,
					ProtocolVersion: r.Header.Get("MCP-Protocol-Version"),
					McpMethod:       r.Header.Get("Mcp-Method"),
					McpName:         r.Header.Get("Mcp-Name"),
				})
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
			}))
			t.Cleanup(srv.Close)

			configPath := filepath.Join(t.TempDir(), "config.yaml")
			if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
				t.Fatalf("save config: %v", err)
			}
			s := startMCPPipeSession(t, configPath, srv.Client())

			s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"x"}}`)
			if tc.expectActive {
				active := s.nextLine()
				if active["method"] != "notifications/events/active" {
					t.Fatalf("first line = %v, want notifications/events/active", active)
				}
			}
			errLine := s.nextLine()
			if errLine["id"] != float64(1) {
				t.Fatalf("stream EOF error = %v, want id 1", errLine)
			}
			errObj, ok := errLine["error"].(map[string]any)
			if !ok || errObj["code"] != float64(-32000) {
				t.Fatalf("stream EOF error = %v, want -32000", errLine)
			}

			s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"after","arguments":{}}}`)
			after := s.nextLine()
			if after["id"] != float64(2) || after["error"] != nil {
				t.Fatalf("after response = %v, want success for id 2", after)
			}
			s.closeInput()
			if code := s.waitDone(); code != 0 {
				t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
			}
			s.expectNoMoreLines()

			mu.Lock()
			got := append([]recordedMCPHeaders(nil), recorded...)
			mu.Unlock()
			if len(got) != 1 || got[0].Method != "tools/call" {
				t.Fatalf("recorded = %+v, want one tools/call", got)
			}
			if got[0].ProtocolVersion != "" || got[0].McpMethod != "" || got[0].McpName != "" {
				t.Fatalf("tools/call sent modern headers after invalid active/EOF: %+v", got[0])
			}
		})
	}
}

func TestMCPStdioBridgeLimitsAndCancellation(t *testing.T) {
	t.Run("activeStreamLimit", func(t *testing.T) {
		oldLimit := maxMCPActiveStreams
		maxMCPActiveStreams = 2
		t.Cleanup(func() { maxMCPActiveStreams = oldLimit })

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				http.NotFound(w, r)
				return
			}
			body, _ := io.ReadAll(r.Body)
			var env struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &env)
			if env.Method != "events/stream" {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
				return
			}
			flusher, _ := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\",\"params\":{\"name\":%q,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", env.Params.Name, string(env.ID))
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())

		s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"a"}}`)
		s.send(`{"jsonrpc":"2.0","id":2,"method":"events/stream","params":{"name":"b"}}`)
		s.send(`{"jsonrpc":"2.0","id":3,"method":"events/stream","params":{"name":"c"}}`)

		activeNames := map[string]bool{}
		limitRejected := false
		for i := 0; i < 3; i++ {
			line := s.nextLine()
			if line["method"] == "notifications/events/active" {
				params, _ := line["params"].(map[string]any)
				name, _ := params["name"].(string)
				activeNames[name] = true
				continue
			}
			if line["id"] != float64(3) {
				t.Fatalf("unexpected line = %v", line)
			}
			errObj, _ := line["error"].(map[string]any)
			if errObj == nil || errObj["code"] != float64(-32025) {
				t.Fatalf("stream limit error = %v, want -32025", line)
			}
			limitRejected = true
		}
		if !activeNames["a"] || !activeNames["b"] || len(activeNames) != 2 {
			t.Fatalf("active streams = %v, want a and b", activeNames)
		}
		if !limitRejected {
			t.Fatal("third stream was not rejected with -32025")
		}

		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		s.expectNoMoreLines()
	})

	t.Run("ordinaryQueueItemLimit", func(t *testing.T) {
		oldItems := maxMCPOrdinaryQueueItems
		maxMCPOrdinaryQueueItems = 1
		t.Cleanup(func() { maxMCPOrdinaryQueueItems = oldItems })

		started := make(chan struct{})
		var startOnce sync.Once
		var mu sync.Mutex
		var names []string
		var handlerWG sync.WaitGroup

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				http.NotFound(w, r)
				return
			}
			handlerWG.Add(1)
			defer handlerWG.Done()
			body, _ := io.ReadAll(r.Body)
			var env struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &env)
			mu.Lock()
			names = append(names, env.Params.Name)
			mu.Unlock()
			if env.Params.Name == "hold" || env.Params.Name == "hold-queued" {
				startOnce.Do(func() { close(started) })
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())

		s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hold","arguments":{}}}`)
		waitMCPTestSignal(t, started, "blocked first RPC")
		s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hold-queued","arguments":{}}}`)
		s.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"overload","arguments":{}}}`)

		overloaded := s.nextLine()
		if overloaded["id"] != float64(3) {
			t.Fatalf("overload response = %v, want id 3", overloaded)
		}
		errObj, _ := overloaded["error"].(map[string]any)
		if errObj == nil || errObj["code"] != float64(-32000) {
			t.Fatalf("overload response = %v, want -32000", overloaded)
		}

		s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
		s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
		s.send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"after","arguments":{}}}`)
		after := s.nextLine()
		if after["id"] != float64(4) || after["error"] != nil {
			t.Fatalf("after response = %v, want success for id 4", after)
		}

		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		waitMCPTestWG(t, &handlerWG, "server handlers")
		s.expectNoMoreLines()

		mu.Lock()
		got := append([]string(nil), names...)
		mu.Unlock()
		sawAfter := false
		for _, name := range got {
			if name == "hold-queued" || name == "overload" {
				t.Fatalf("canceled or rejected RPC executed upstream: %v", got)
			}
			if name == "after" {
				sawAfter = true
			}
		}
		if !sawAfter {
			t.Fatalf("upstream calls = %v, want after", got)
		}
	})

	t.Run("ordinaryQueueByteLimit", func(t *testing.T) {
		oldBytes := maxMCPOrdinaryQueueBytes
		maxMCPOrdinaryQueueBytes = 200
		t.Cleanup(func() { maxMCPOrdinaryQueueBytes = oldBytes })

		started := make(chan struct{})
		var startOnce sync.Once
		var mu sync.Mutex
		var names []string
		var handlerWG sync.WaitGroup

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				http.NotFound(w, r)
				return
			}
			handlerWG.Add(1)
			defer handlerWG.Done()
			body, _ := io.ReadAll(r.Body)
			var env struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &env)
			mu.Lock()
			names = append(names, env.Params.Name)
			mu.Unlock()
			if env.Params.Name == "hold" {
				startOnce.Do(func() { close(started) })
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())

		s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hold","arguments":{}}}`)
		waitMCPTestSignal(t, started, "blocked RPC for byte limit")
		pad := strings.Repeat("a", 300)
		s.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"overload","arguments":{"pad":%q}}}`, pad))
		s.send(fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"pad":%q}}`, pad))

		overloaded := s.nextLine()
		if overloaded["id"] != float64(2) {
			t.Fatalf("byte-limit response = %v, want id 2", overloaded)
		}
		errObj, _ := overloaded["error"].(map[string]any)
		if errObj == nil || errObj["code"] != float64(-32000) {
			t.Fatalf("byte-limit response = %v, want -32000", overloaded)
		}

		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(s.stderr.String(), "dropped notification: pending request queue full") {
			if time.Now().After(deadline) {
				t.Fatalf("stderr = %q, want dropped notification notice", s.stderr.String())
			}
			time.Sleep(10 * time.Millisecond)
		}

		s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
		s.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"after","arguments":{}}}`)
		after := s.nextLine()
		if after["id"] != float64(3) || after["error"] != nil {
			t.Fatalf("after response = %v, want success for id 3", after)
		}

		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		waitMCPTestWG(t, &handlerWG, "server handlers")
		s.expectNoMoreLines()

		mu.Lock()
		got := append([]string(nil), names...)
		mu.Unlock()
		for _, name := range got {
			if name == "overload" {
				t.Fatalf("overloaded RPC executed upstream: %v", got)
			}
		}
	})
}

func TestMCPStdioUnreadStdoutBoundedDispatcherWrites(t *testing.T) {
	oldTimeout := mcpStdoutShutdownTimeout
	mcpStdoutShutdownTimeout = 50 * time.Millisecond
	t.Cleanup(func() { mcpStdoutShutdownTimeout = oldTimeout })

	runUnread := func(t *testing.T, app *cliApp, stdoutW *io.PipeWriter, stderr *lockedTestBuffer) int {
		t.Helper()
		done := make(chan int, 1)
		go func() {
			code := app.cmdMCP(nil, globalFlags{})
			_ = stdoutW.Close()
			done <- code
		}()
		select {
		case code := <-done:
			if code == 0 {
				t.Fatalf("cmdMCP exit code = 0, want non-zero (stderr: %s)", stderr.String())
			}
			if !strings.Contains(stderr.String(), "stdout writer blocked") {
				t.Fatalf("stderr = %q, want stdout writer blocked", stderr.String())
			}
			return code
		case <-time.After(5 * time.Second):
			t.Fatalf("cmdMCP deadlocked with unread stdout (stderr: %s)", stderr.String())
			return -1
		}
	}

	t.Run("manyOrdinaryRPCs", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				http.NotFound(w, r)
				return
			}
			body, _ := io.ReadAll(r.Body)
			var env struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(body, &env)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		var input strings.Builder
		for i := 1; i <= 600; i++ {
			fmt.Fprintf(&input, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"x","arguments":{}}}`+"\n", i)
		}
		stdoutR, stdoutW := io.Pipe()
		stderr := &lockedTestBuffer{}
		app := newApp(stdoutW, stderr)
		app.configPath = configPath
		app.stdin = strings.NewReader(input.String())
		app.httpClient = srv.Client()
		t.Cleanup(func() {
			_ = stdoutR.Close()
			_ = stdoutW.Close()
		})
		runUnread(t, app, stdoutW, stderr)
	})

	t.Run("manyMalformedLines", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: "http://127.0.0.1:1", AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		stdoutR, stdoutW := io.Pipe()
		stderr := &lockedTestBuffer{}
		app := newApp(stdoutW, stderr)
		app.configPath = configPath
		app.stdin = strings.NewReader(strings.Repeat("not-json\n", 300))
		t.Cleanup(func() {
			_ = stdoutR.Close()
			_ = stdoutW.Close()
		})
		runUnread(t, app, stdoutW, stderr)
	})
}

func TestMCPStdioOutputQueueByteBudget(t *testing.T) {
	oldBytes := maxMCPOutputQueueBytes
	oldTimeout := mcpStdoutShutdownTimeout
	maxMCPOutputQueueBytes = 300
	mcpStdoutShutdownTimeout = 50 * time.Millisecond
	t.Cleanup(func() {
		maxMCPOutputQueueBytes = oldBytes
		mcpStdoutShutdownTimeout = oldTimeout
	})

	pad := strings.Repeat("a", 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var env struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &env)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"payload":%q}}`, string(env.ID), pad)
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	var input strings.Builder
	for i := 1; i <= 4; i++ {
		fmt.Fprintf(&input, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"x","arguments":{}}}`+"\n", i)
	}
	stdoutR, stdoutW := io.Pipe()
	stderr := &lockedTestBuffer{}
	app := newApp(stdoutW, stderr)
	app.configPath = configPath
	app.stdin = strings.NewReader(input.String())
	app.httpClient = srv.Client()
	t.Cleanup(func() {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
	})

	done := make(chan int, 1)
	go func() {
		code := app.cmdMCP(nil, globalFlags{})
		_ = stdoutW.Close()
		done <- code
	}()
	select {
	case code := <-done:
		if code == 0 {
			t.Fatalf("cmdMCP exit code = 0, want non-zero (stderr: %s)", stderr.String())
		}
		if !strings.Contains(stderr.String(), "stdout writer blocked") {
			t.Fatalf("stderr = %q, want stdout writer blocked", stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("cmdMCP deadlocked on output byte budget (stderr: %s)", stderr.String())
	}
}

func TestMCPStdioSSEStreamStopsOnFinalAndTerminated(t *testing.T) {
	t.Run("finalResponseStopsStream", func(t *testing.T) {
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
			if env.Method == "events/stream" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Content-Length", "100000")
				w.WriteHeader(http.StatusOK)
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"done\":true}}\n\n", string(env.ID))
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/event\",\"params\":{\"name\":\"after\",\"seq\":99,\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", string(env.ID))
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())

		s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"x"}}`)
		final := s.nextLine()
		if final["id"] != float64(1) || final["error"] != nil {
			t.Fatalf("final stream response = %v, want id 1 success", final)
		}
		s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"after","arguments":{}}}`)
		after := s.nextLine()
		if after["id"] != float64(2) || after["error"] != nil {
			t.Fatalf("after response = %v, want id 2 success (no post-final frames or -32000)", after)
		}
		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		s.expectNoMoreLines()
	})

	t.Run("terminatedSuppressesTruncationError", func(t *testing.T) {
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
			if env.Method == "events/stream" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Content-Length", "100000")
				w.WriteHeader(http.StatusOK)
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/terminated\",\"params\":{\"name\":\"x\",\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", string(env.ID))
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())

		s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"x"}}`)
		terminated := s.nextLine()
		if terminated["method"] != "notifications/events/terminated" {
			t.Fatalf("stream terminated line = %v, want terminated notification", terminated)
		}
		s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"after","arguments":{}}}`)
		after := s.nextLine()
		if after["id"] != float64(2) || after["error"] != nil {
			t.Fatalf("after response = %v, want id 2 success (no -32000 after terminated)", after)
		}
		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		s.expectNoMoreLines()
	})
}

func TestMCPStdioBufferedSSEUnterminatedNotForwarded(t *testing.T) {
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
		if env.Method == "server/discover" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"ok\":true}}\n", string(env.ID))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
	}))
	t.Cleanup(srv.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	s := startMCPPipeSession(t, configPath, srv.Client())

	s.send(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`)
	s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"after","arguments":{}}}`)
	line := s.nextLine()
	if line["id"] != float64(2) || line["error"] != nil {
		t.Fatalf("first stdout line = %v, want unterminated discover SSE dropped and id 2 response", line)
	}
	s.closeInput()
	if code := s.waitDone(); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
	}
	s.expectNoMoreLines()
}

func TestMCPStdioNotificationErrorDoesNotLogBodyCursor(t *testing.T) {
	t.Run("bridge", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid cursor SECRET-CURSOR-123","cursor":"SECRET-CURSOR-123"}`)
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())
		s.send(`{"jsonrpc":"2.0","method":"notifications/progress","params":{}}`)

		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(s.stderr.String(), "notification rejected: HTTP 400 (Bad Request)") {
			if time.Now().After(deadline) {
				t.Fatalf("stderr = %q, want notification rejection status", s.stderr.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if strings.Contains(s.stderr.String(), "SECRET-CURSOR-123") {
			t.Fatalf("stderr leaked response body cursor: %s", s.stderr.String())
		}

		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		s.expectNoMoreLines()
	})

	t.Run("legacy", func(t *testing.T) {
		stdout := &bytes.Buffer{}
		stderr := &bytes.Buffer{}
		app := newApp(stdout, stderr)
		app.emitMCPResponse(false, nil, http.StatusBadRequest, []byte(`{"error":"invalid cursor SECRET-CURSOR-123","cursor":"SECRET-CURSOR-123"}`), "application/json")
		if !strings.Contains(stderr.String(), "notification rejected: HTTP 400 (Bad Request)") {
			t.Fatalf("stderr = %q, want notification rejection status", stderr.String())
		}
		if strings.Contains(stderr.String(), "SECRET-CURSOR-123") {
			t.Fatalf("stderr leaked response body cursor: %s", stderr.String())
		}
	})
}

func TestMCPStdioOversizedSingleOutputAndStrictFinalCorrelation(t *testing.T) {
	t.Run("oversizedSingleResponseRejected", func(t *testing.T) {
		prevBytes := maxMCPOutputQueueBytes
		maxMCPOutputQueueBytes = 256
		t.Cleanup(func() { maxMCPOutputQueueBytes = prevBytes })

		big := strings.Repeat("x", 512)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"data":%q}}`, big)
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())
		s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"big","arguments":{}}}`)
		line := s.nextLine()
		errObj, ok := line["error"].(map[string]any)
		if !ok || errObj["code"] != float64(-32000) {
			t.Fatalf("oversized response line = %v, want -32000 error", line)
		}
		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		s.expectNoMoreLines()
	})

	t.Run("conflictingFinalMetaAndJSONFallbackIDRejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				http.NotFound(w, r)
				return
			}
			body, _ := io.ReadAll(r.Body)
			var env struct {
				ID     json.RawMessage `json:"id"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &env)
			switch env.Params.Name {
			case "sse-conflict":
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"resultType\":\"complete\",\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":999}}}\n\n", string(env.ID))
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"resultType\":\"complete\",\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":%s}}}\n\n", string(env.ID), string(env.ID))
			case "json-mismatch":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":999,"result":{"resultType":"complete"}}`)
			}
		}))
		t.Cleanup(srv.Close)

		configPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := saveConfigFile(configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
			t.Fatalf("save config: %v", err)
		}
		s := startMCPPipeSession(t, configPath, srv.Client())
		s.send(`{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"sse-conflict"}}`)
		got1 := s.nextLine()
		res1, ok := got1["result"].(map[string]any)
		if !ok || got1["id"] != float64(1) {
			t.Fatalf("sse-conflict line = %v, want matching completion", got1)
		}
		meta1, _ := res1["_meta"].(map[string]any)
		if meta1["io.modelcontextprotocol/subscriptionId"] != float64(1) {
			t.Fatalf("sse-conflict forwarded conflicting subscriptionId: %v", got1)
		}

		s.send(`{"jsonrpc":"2.0","id":2,"method":"events/stream","params":{"name":"json-mismatch"}}`)
		got2 := s.nextLine()
		err2, ok := got2["error"].(map[string]any)
		if !ok || got2["id"] != float64(2) || err2["code"] != float64(-32000) {
			t.Fatalf("json-mismatch line = %v, want -32000 error for id 2", got2)
		}

		s.closeInput()
		if code := s.waitDone(); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, s.stderr.String())
		}
		s.expectNoMoreLines()
	})
}

func TestMCPOutputSpaceRetry(t *testing.T) {
	t.Parallel()
	const seed = "seed"
	newBridge := func(t *testing.T) (*mcpStdioBridge, int) {
		t.Helper()
		queue := make([]string, maxMCPOutputQueueItems)
		for i := range queue {
			queue[i] = seed
		}
		b := &mcpStdioBridge{
			app:          newApp(&bytes.Buffer{}, &bytes.Buffer{}),
			rootCtx:      t.Context(),
			outNotify:    make(chan struct{}, 1),
			outSpace:     make(chan struct{}, 1),
			outBroken:    make(chan struct{}),
			shuttingDown: make(chan struct{}),
			outQueue:     queue,
			outBytes:     len(queue) * len(seed),
		}
		return b, len(queue) * len(seed)
	}
	startWrite := func(t *testing.T, b *mcpStdioBridge, payload string, bounded bool) <-chan bool {
		t.Helper()
		done := make(chan bool, 1)
		go func() {
			if bounded {
				done <- b.writeStdoutBounded(b.rootCtx, payload)
			} else {
				done <- b.writeStdoutRaw(b.rootCtx, payload)
			}
		}()
		synctest.Wait()
		select {
		case got := <-done:
			t.Fatalf("write returned %v immediately while queue full", got)
		default:
		}
		return done
	}
	requireResult := func(t *testing.T, b *mcpStdioBridge, start time.Time, done <-chan bool, want bool, what string) {
		t.Helper()
		synctest.Wait()
		select {
		case got := <-done:
			if got != want {
				t.Fatalf("%s = %v, want %v", what, got, want)
			}
		default:
			t.Fatalf("%s remained blocked", what)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("%s elapsed = %s, want 0", what, elapsed)
		}
		if err := b.outErr(); err != nil {
			t.Fatalf("%s unexpected outErr: %v", what, err)
		}
	}
	sendSpuriousSpace := func(t *testing.T, b *mcpStdioBridge, done <-chan bool) {
		t.Helper()
		signalOutputChan(b.outSpace)
		synctest.Wait()
		if len(b.outSpace) != 0 {
			t.Fatal("spurious outSpace signal was not consumed")
		}
		select {
		case got := <-done:
			t.Fatalf("write returned %v after spurious outSpace while queue still full", got)
		default:
		}
	}
	popOutput := func(t *testing.T, b *mcpStdioBridge) string {
		t.Helper()
		b.outQueueMu.Lock()
		if len(b.outQueue) == 0 {
			b.outQueueMu.Unlock()
			t.Fatal("output queue is empty")
		}
		item := b.outQueue[0]
		b.outQueue[0] = ""
		b.outQueue = b.outQueue[1:]
		b.outBytes -= len(item)
		if b.outBytes < 0 {
			b.outBytes = 0
		}
		b.outQueueMu.Unlock()
		signalOutputChan(b.outSpace)
		return item
	}
	markClosed := func(b *mcpStdioBridge) {
		b.outQueueMu.Lock()
		b.outClosed = true
		b.outQueueMu.Unlock()
		signalOutputChan(b.outSpace)
	}
	checkOutput := func(t *testing.T, b *mcpStdioBridge, wantItems, wantBytes int, wantPayload string) {
		t.Helper()
		b.outQueueMu.Lock()
		defer b.outQueueMu.Unlock()
		if len(b.outQueue) != wantItems || b.outBytes != wantBytes {
			t.Fatalf("queue len/bytes = %d/%d, want %d/%d", len(b.outQueue), b.outBytes, wantItems, wantBytes)
		}
		if wantPayload != "" {
			got := ""
			if len(b.outQueue) > 0 {
				got = b.outQueue[len(b.outQueue)-1]
			}
			if got != wantPayload {
				t.Fatalf("last queued payload = %q, want %q", got, wantPayload)
			}
		}
	}

	t.Run("unbounded retries after spurious outSpace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			b, initialBytes := newBridge(t)
			const payload = "retained-payload"
			done := startWrite(t, b, payload, false)
			sendSpuriousSpace(t, b, done)
			if got := popOutput(t, b); got != seed {
				t.Fatalf("popped item = %q, want %q", got, seed)
			}
			requireResult(t, b, start, done, true, "writeStdoutRaw")
			checkOutput(t, b, maxMCPOutputQueueItems, initialBytes-len(seed)+len(payload), payload)
		})
	})

	t.Run("shutdown retries after spurious outSpace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			b, initialBytes := newBridge(t)
			const payload = "shutdown-payload"
			done := startWrite(t, b, payload, false)
			sendSpuriousSpace(t, b, done)
			close(b.shuttingDown)
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("write returned %v upon shutdown while queue still full", got)
			default:
			}
			sendSpuriousSpace(t, b, done)
			if got := popOutput(t, b); got != seed {
				t.Fatalf("popped item = %q, want %q", got, seed)
			}
			requireResult(t, b, start, done, true, "writeStdoutRaw during shutdown")
			checkOutput(t, b, maxMCPOutputQueueItems, initialBytes-len(seed)+len(payload), payload)
		})
	})

	t.Run("bounded retries after spurious outSpace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			b, initialBytes := newBridge(t)
			const payload = "bounded-payload"
			done := startWrite(t, b, payload, true)
			sendSpuriousSpace(t, b, done)
			if got := popOutput(t, b); got != seed {
				t.Fatalf("popped item = %q, want %q", got, seed)
			}
			requireResult(t, b, start, done, true, "writeStdoutBounded")
			checkOutput(t, b, maxMCPOutputQueueItems, initialBytes-len(seed)+len(payload), payload)
		})
	})

	t.Run("closed queue while waiting unbounded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			b, initialBytes := newBridge(t)
			done := startWrite(t, b, "closed-payload", false)
			sendSpuriousSpace(t, b, done)
			markClosed(b)
			requireResult(t, b, start, done, false, "writeStdoutRaw on closed queue")
			checkOutput(t, b, maxMCPOutputQueueItems, initialBytes, "")
		})
	})

	t.Run("closed queue while waiting in shutdown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			b, initialBytes := newBridge(t)
			done := startWrite(t, b, "closed-shutdown-payload", false)
			close(b.shuttingDown)
			synctest.Wait()
			sendSpuriousSpace(t, b, done)
			markClosed(b)
			requireResult(t, b, start, done, false, "writeStdoutRaw during shutdown on closed queue")
			checkOutput(t, b, maxMCPOutputQueueItems, initialBytes, "")
		})
	})

	t.Run("closed queue while waiting bounded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			b, initialBytes := newBridge(t)
			done := startWrite(t, b, "closed-bounded-payload", true)
			sendSpuriousSpace(t, b, done)
			markClosed(b)
			requireResult(t, b, start, done, false, "writeStdoutBounded on closed queue")
			checkOutput(t, b, maxMCPOutputQueueItems, initialBytes, "")
		})
	})
}
