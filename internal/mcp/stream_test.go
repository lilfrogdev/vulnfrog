package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

type streamNoNotifyStore struct{ store.Store }

func newNoNotifyStreamServer(t *testing.T, st store.Store, a *auth.LocalAdminAuth) *Server {
	t.Helper()
	s := NewServer(Options{
		Store:   streamNoNotifyStore{Store: st},
		Auth:    a,
		Triage:  analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true}),
		BaseURL: "https://vulnfrog.test",
	})
	t.Cleanup(s.Close)
	return s
}

func newShutdownStreamServer(t *testing.T, shutdownCtx context.Context) (*Server, store.Store, *auth.LocalAdminAuth) {
	t.Helper()
	st := testdb.OpenMemory(t, mcpTestTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	s := NewServer(Options{
		Store:       st,
		Auth:        a,
		Triage:      analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true}),
		BaseURL:     "https://vulnfrog.test",
		ShutdownCtx: shutdownCtx,
	})
	t.Cleanup(s.Close)
	return s, st, a
}

func streamSeedHost(t *testing.T, st store.Store, hostID string, now time.Time) {
	t.Helper()
	if err := st.UpsertHost(context.Background(), models.Host{
		ID:          hostID,
		WorkspaceID: models.DefaultWorkspaceID,
		Hostname:    hostID,
		Status:      models.HostStatusOnline,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
}

func streamCommitFinding(t *testing.T, st store.Store, hostID, fingerprint string, at time.Time) {
	t.Helper()
	_, err := st.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{{
		Fingerprint: fingerprint,
		RuleID:      "runtime-reverse-shell",
		Category:    models.CategoryRuntime,
		Severity:    models.SeverityCritical,
		Title:       fingerprint,
	}}, at)
	if err != nil {
		t.Fatalf("UpsertFindings %s: %v", fingerprint, err)
	}
}

func streamCreateOAuthToken(t *testing.T, st store.Store, a *auth.LocalAdminAuth, id, userID string, perms []string, ttl time.Duration) string {
	t.Helper()
	raw, hash, _, err := a.GenerateToken("vfo")
	if err != nil {
		t.Fatalf("generate oauth token: %v", err)
	}
	now := time.Now().UTC()
	if err := st.CreateOAuthToken(context.Background(), models.OAuthToken{
		ID:          id,
		TokenHash:   hash,
		UserID:      userID,
		WorkspaceID: models.DefaultWorkspaceID,
		Scope:       auth.ScopeRead,
		Permissions: perms,
		ExpiresAt:   now.Add(ttl),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("CreateOAuthToken %s: %v", id, err)
	}
	return raw
}

func streamRequest(t *testing.T, ctx context.Context, baseURL, token, eventName, idRaw string, params map[string]any, headers map[string]string) *http.Request {
	t.Helper()
	clone := make(map[string]any, len(params)+2)
	for k, v := range params {
		clone[k] = v
	}
	clone["name"] = eventName
	if _, ok := clone["_meta"]; !ok {
		clone["_meta"] = evMeta()
	}
	payload := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  map[string]any  `json:"params"`
	}{
		JSONRPC: "2.0",
		ID:      json.RawMessage(idRaw),
		Method:  "events/stream",
		Params:  clone,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal stream request: %v", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/mcp", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build stream request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("MCP-Protocol-Version", modernProtocolVersion)
	req.Header.Set("Mcp-Method", "events/stream")
	req.Header.Set("Mcp-Name", eventName)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func doStreamRequest(t *testing.T, ts *httptest.Server, token, eventName, idRaw string, params map[string]any, headers map[string]string) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req := streamRequest(t, ctx, ts.URL, token, eventName, idRaw, params, headers)
	resp, err := ts.Client().Do(req)
	if err != nil {
		cancel()
		t.Fatalf("stream request: %v", err)
	}
	return resp, cancel
}

func rawStreamBody(idRaw, eventName string) string {
	name, _ := json.Marshal(eventName)
	return `{"jsonrpc":"2.0","id":` + idRaw + `,"method":"events/stream","params":{"name":` + string(name) + `,"_meta":{"io.modelcontextprotocol/protocolVersion":"` + modernProtocolVersion + `","io.modelcontextprotocol/clientCapabilities":{}}}}`
}

func doRawStreamRequest(t *testing.T, ts *httptest.Server, token, eventName, body string, headers map[string]string) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		cancel()
		t.Fatalf("build raw stream request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("MCP-Protocol-Version", modernProtocolVersion)
	req.Header.Set("Mcp-Method", "events/stream")
	req.Header.Set("Mcp-Name", eventName)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		cancel()
		t.Fatalf("raw stream request: %v", err)
	}
	return resp, cancel
}

type sseFrame struct {
	Raw     []byte
	JSONRPC string
	ID      json.RawMessage
	Method  string
	Result  json.RawMessage
	Error   *evError
	Params  map[string]any
}

func decodeSSEFrame(raw []byte) (sseFrame, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return sseFrame{}, err
	}
	frame := sseFrame{Raw: append([]byte(nil), raw...)}
	if v, ok := top["jsonrpc"]; ok {
		if err := json.Unmarshal(v, &frame.JSONRPC); err != nil {
			return sseFrame{}, err
		}
	}
	if v, ok := top["id"]; ok {
		frame.ID = append(json.RawMessage(nil), v...)
	}
	if v, ok := top["method"]; ok {
		if err := json.Unmarshal(v, &frame.Method); err != nil {
			return sseFrame{}, err
		}
	}
	if v, ok := top["result"]; ok {
		frame.Result = append(json.RawMessage(nil), v...)
	}
	if v, ok := top["error"]; ok {
		var rpcErr evError
		if err := json.Unmarshal(v, &rpcErr); err != nil {
			return sseFrame{}, err
		}
		frame.Error = &rpcErr
	}
	if v, ok := top["params"]; ok {
		dec := json.NewDecoder(bytes.NewReader(v))
		dec.UseNumber()
		if err := dec.Decode(&frame.Params); err != nil {
			return sseFrame{}, err
		}
	}
	return frame, nil
}

type sseStream struct {
	t        *testing.T
	resp     *http.Response
	cancel   context.CancelFunc
	frames   chan sseFrame
	finished chan struct{}
	done     chan struct{}
	doneOnce sync.Once
	mu       sync.Mutex
	readErr  error
}

func newSSEStream(t *testing.T, resp *http.Response, cancel context.CancelFunc) *sseStream {
	t.Helper()
	s := &sseStream{
		t:        t,
		resp:     resp,
		cancel:   cancel,
		frames:   make(chan sseFrame, 64),
		finished: make(chan struct{}),
		done:     make(chan struct{}),
	}
	go func() {
		defer close(s.finished)
		defer close(s.frames)
		finalize := func(err error) {
			s.mu.Lock()
			s.readErr = err
			s.mu.Unlock()
		}
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			frame, err := decodeSSEFrame([]byte(strings.TrimPrefix(line, "data: ")))
			if err != nil {
				finalize(err)
				return
			}
			select {
			case s.frames <- frame:
			case <-s.done:
				return
			}
		}
		finalize(scanner.Err())
	}()
	t.Cleanup(s.close)
	return s
}

func (s *sseStream) close() {
	if s == nil {
		return
	}
	s.doneOnce.Do(func() { close(s.done) })
	if s.cancel != nil {
		s.cancel()
	}
	if s.resp != nil && s.resp.Body != nil {
		_ = s.resp.Body.Close()
	}
}

func (s *sseStream) next(timeout time.Duration) (sseFrame, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case frame, ok := <-s.frames:
		if !ok {
			return sseFrame{}, false
		}
		return frame, true
	case <-timer.C:
		return sseFrame{}, false
	}
}

func (s *sseStream) expectFrame(method string, timeout time.Duration) sseFrame {
	s.t.Helper()
	frame, ok := s.next(timeout)
	if !ok {
		s.mu.Lock()
		err := s.readErr
		s.mu.Unlock()
		s.t.Fatalf("timed out waiting for %s frame (readErr=%v)", method, err)
	}
	if frame.Error != nil {
		s.t.Fatalf("unexpected error frame: %+v raw=%s", frame.Error, frame.Raw)
	}
	if frame.Method != method {
		s.t.Fatalf("frame method = %q, want %q raw=%s", frame.Method, method, frame.Raw)
	}
	return frame
}

func (s *sseStream) waitFinished(timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.finished:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.readErr
	case <-timer.C:
		return context.DeadlineExceeded
	}
}

func openSSEStream(t *testing.T, ts *httptest.Server, token, eventName, idRaw string, params map[string]any) *sseStream {
	t.Helper()
	return openSSEStreamHeaders(t, ts, token, eventName, idRaw, params, nil)
}

func openSSEStreamHeaders(t *testing.T, ts *httptest.Server, token, eventName, idRaw string, params map[string]any, headers map[string]string) *sseStream {
	t.Helper()
	resp, cancel := doStreamRequest(t, ts, token, eventName, idRaw, params, headers)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		t.Fatalf("stream status = %d, body=%s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		t.Fatalf("stream content-type = %q, want text/event-stream; body=%s", ct, body)
	}
	return newSSEStream(t, resp, cancel)
}

func waitBrokerActive(t *testing.T, b *signalBroker, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if b.ActiveCount() == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("broker active count = %d, want %d", b.ActiveCount(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func testInt(t *testing.T, value any) int64 {
	t.Helper()
	switch v := value.(type) {
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			t.Fatalf("invalid integer %q: %v", v.String(), err)
		}
		return n
	case float64:
		return int64(v)
	case int:
		return int64(v)
	case int64:
		return v
	default:
		t.Fatalf("value %v (%T) is not numeric", value, value)
	}
	return 0
}

func frameSubID(t *testing.T, frame sseFrame) any {
	t.Helper()
	if frame.Params == nil {
		t.Fatalf("frame %s missing params: %s", frame.Method, frame.Raw)
	}
	meta, ok := frame.Params["_meta"].(map[string]any)
	if !ok {
		t.Fatalf("frame missing _meta object: %s", frame.Raw)
	}
	subID, ok := meta["io.modelcontextprotocol/subscriptionId"]
	if !ok {
		t.Fatalf("frame missing subscriptionId: %s", frame.Raw)
	}
	return subID
}

func assertFrameSubIDNumber(t *testing.T, frame sseFrame, want int64) {
	t.Helper()
	subID := frameSubID(t, frame)
	num, ok := subID.(json.Number)
	if !ok || num.String() != fmt.Sprintf("%d", want) {
		t.Fatalf("subscriptionId = %v (%T), want integer %d", subID, subID, want)
	}
}

func assertFrameSubIDString(t *testing.T, frame sseFrame, want string) {
	t.Helper()
	subID := frameSubID(t, frame)
	str, ok := subID.(string)
	if !ok || str != want {
		t.Fatalf("subscriptionId = %v (%T), want string %q", subID, subID, want)
	}
}

func activeCursor(t *testing.T, frame sseFrame) string {
	t.Helper()
	cursor, ok := frame.Params["cursor"].(string)
	if !ok || cursor == "" {
		t.Fatalf("active frame missing cursor: %s", frame.Raw)
	}
	if _, ok := frame.Params["truncated"].(bool); !ok {
		t.Fatalf("active frame missing truncated: %s", frame.Raw)
	}
	if _, ok := frame.Params["heartbeatMs"]; !ok {
		t.Fatalf("active frame missing heartbeatMs: %s", frame.Raw)
	}
	return cursor
}

func expectTerminatedFrame(t *testing.T, stream *sseStream, timeout time.Duration) sseFrame {
	t.Helper()
	frame := stream.expectFrame("notifications/events/terminated", timeout)
	if frame.Params["reason"] != "unauthorized" {
		t.Fatalf("terminated reason = %v, want unauthorized", frame.Params["reason"])
	}
	errMap, ok := frame.Params["error"].(map[string]any)
	if !ok {
		t.Fatalf("terminated frame missing error: %s", frame.Raw)
	}
	if got := testInt(t, errMap["code"]); got != errCodeForbidden {
		t.Fatalf("terminated error code = %d, want %d", got, errCodeForbidden)
	}
	if errMap["message"] != "Forbidden: stream authorization revoked or expired" {
		t.Fatalf("terminated error message = %v", errMap["message"])
	}
	return frame
}

func assertCompleteResult(t *testing.T, raw json.RawMessage, wantIDRaw string) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var result map[string]any
	if err := dec.Decode(&result); err != nil {
		t.Fatalf("decode complete result %s: %v", raw, err)
	}
	if result["resultType"] != "complete" {
		t.Fatalf("complete resultType = %v, want complete: %s", result["resultType"], raw)
	}
	meta, ok := result["_meta"].(map[string]any)
	if !ok {
		t.Fatalf("complete result missing _meta: %s", raw)
	}
	subID, ok := meta["io.modelcontextprotocol/subscriptionId"]
	if !ok {
		t.Fatalf("complete result missing subscriptionId: %s", raw)
	}
	wdec := json.NewDecoder(strings.NewReader(wantIDRaw))
	wdec.UseNumber()
	var want any
	if err := wdec.Decode(&want); err != nil {
		t.Fatalf("decode want subscriptionId %q: %v", wantIDRaw, err)
	}
	switch w := want.(type) {
	case json.Number:
		n, ok := subID.(json.Number)
		if !ok || n.String() != w.String() {
			t.Fatalf("complete subscriptionId = %v (%T), want number %s", subID, subID, w)
		}
	case string:
		s, ok := subID.(string)
		if !ok || s != w {
			t.Fatalf("complete subscriptionId = %v (%T), want string %q", subID, subID, w)
		}
	default:
		t.Fatalf("unsupported want subscriptionId %q", wantIDRaw)
	}
}

func expectCompleteFrame(t *testing.T, stream *sseStream, wantIDRaw string, timeout time.Duration) sseFrame {
	t.Helper()
	frame, ok := stream.next(timeout)
	if !ok {
		t.Fatal("timed out waiting for completion frame")
	}
	if frame.Error != nil || frame.Method != "" || string(bytes.TrimSpace(frame.ID)) != wantIDRaw {
		t.Fatalf("completion frame = %s", frame.Raw)
	}
	assertCompleteResult(t, frame.Result, wantIDRaw)
	return frame
}

func streamCursorSeq(t *testing.T, s *Server, token, eventName, cursor string) int64 {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	principal, err := s.auth.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("authenticate token: %v", err)
	}
	eff, err := s.auth.ResolvePrincipalWorkspace(context.Background(), principal, "")
	if err != nil {
		t.Fatalf("resolve workspace: %v", err)
	}
	seq, err := s.openEventCursor(cursor, eff.WorkspaceID, canonicalCursorSubject(eff), eventName, canonicalEventArgsHash("", ""))
	if err != nil {
		t.Fatalf("open event cursor: %v", err)
	}
	return seq
}

func streamExpectLimitError(t *testing.T, ts *httptest.Server, token, idRaw, eventName, wantLimit string, wantMax int) {
	t.Helper()
	resp, cancel := doStreamRequest(t, ts, token, eventName, idRaw, nil, nil)
	defer cancel()
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read limit error body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("limit error status = %d, want 200; body=%s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("limit error content-type = %q, want application/json; body=%s", ct, body)
	}
	var env evEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode limit error: %v body=%s", err, body)
	}
	if env.Error == nil || env.Error.Code != errCodeLimitExceeded || env.Error.Message != "Stream limit exceeded" {
		t.Fatalf("limit error envelope = %s", body)
	}
	if env.Error.Data["limit"] != wantLimit {
		t.Fatalf("limit error limit = %v, want %q", env.Error.Data["limit"], wantLimit)
	}
	if got := testInt(t, env.Error.Data["max"]); got != int64(wantMax) {
		t.Fatalf("limit error max = %d, want %d", got, wantMax)
	}
}

func TestStreamActiveHeartbeatEventAndResume(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	hostID := "hst_stream_live"
	streamSeedHost(t, st, hostID, time.Now().UTC())
	token := createKey(t, a, "stream-live", auth.ScopeRead)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)

	low := openSSEStream(t, ts, token, store.SignalKindRuntimeDetected, "42", map[string]any{"heartbeatMs": 1000})
	lowActive := low.expectFrame("notifications/events/active", 2*time.Second)
	if lowActive.Params["truncated"] != false {
		t.Fatalf("low active truncated = %v", lowActive.Params["truncated"])
	}
	if got := testInt(t, lowActive.Params["heartbeatMs"]); got != 10000 {
		t.Fatalf("low heartbeatMs = %d, want 10000", got)
	}
	assertFrameSubIDNumber(t, lowActive, 42)
	low.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)

	high := openSSEStream(t, ts, token, store.SignalKindRuntimeDetected, `"sub-alpha"`, map[string]any{"heartbeatMs": 60000})
	highActive := high.expectFrame("notifications/events/active", 2*time.Second)
	if got := testInt(t, highActive.Params["heartbeatMs"]); got != 45000 {
		t.Fatalf("high heartbeatMs = %d, want 45000", got)
	}
	assertFrameSubIDString(t, highActive, "sub-alpha")
	high.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)

	live := openSSEStream(t, ts, token, store.SignalKindRuntimeDetected, "42", nil)
	liveActive := live.expectFrame("notifications/events/active", 2*time.Second)
	if got := testInt(t, liveActive.Params["heartbeatMs"]); got != 30000 {
		t.Fatalf("default heartbeatMs = %d, want 30000", got)
	}
	activeCursor(t, liveActive)
	assertFrameSubIDNumber(t, liveActive, 42)

	streamCommitFinding(t, st, hostID, "fp_stream_live_1", time.Now().UTC())
	event1 := live.expectFrame("notifications/events/event", 2*time.Second)
	assertFrameSubIDNumber(t, event1, 42)
	if event1.Params["name"] != store.SignalKindRuntimeDetected {
		t.Fatalf("event name = %v", event1.Params["name"])
	}
	firstEventID, _ := event1.Params["eventId"].(string)
	if firstEventID == "" {
		t.Fatalf("event missing eventId: %s", event1.Raw)
	}
	eventCursor1, ok := event1.Params["cursor"].(string)
	if !ok || eventCursor1 == "" {
		t.Fatalf("event missing cursor: %s", event1.Raw)
	}
	data, ok := event1.Params["data"].(map[string]any)
	if !ok || data["severity"] != "critical" {
		t.Fatalf("event data = %v", event1.Params["data"])
	}
	seq1 := streamCursorSeq(t, s, token, store.SignalKindRuntimeDetected, eventCursor1)
	live.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)

	resume := openSSEStream(t, ts, token, store.SignalKindRuntimeDetected, `"sub-alpha"`, map[string]any{"cursor": eventCursor1})
	resumeActive := resume.expectFrame("notifications/events/active", 2*time.Second)
	if resumeActive.Params["truncated"] != false {
		t.Fatalf("resume active truncated = %v", resumeActive.Params["truncated"])
	}
	assertFrameSubIDString(t, resumeActive, "sub-alpha")

	streamCommitFinding(t, st, hostID, "fp_stream_live_2", time.Now().UTC())
	event2 := resume.expectFrame("notifications/events/event", 2*time.Second)
	assertFrameSubIDString(t, event2, "sub-alpha")
	if event2.Params["eventId"] == firstEventID {
		t.Fatalf("resume delivered duplicate event %v", event2.Params["eventId"])
	}
	eventCursor2, _ := event2.Params["cursor"].(string)
	seq2 := streamCursorSeq(t, s, token, store.SignalKindRuntimeDetected, eventCursor2)
	if seq2 != seq1+1 {
		t.Fatalf("resumed event seq = %d, want %d (no duplicates/gaps)", seq2, seq1+1)
	}
	resume.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)

	idleSrv := newNoNotifyStreamServer(t, st, a)
	idleSrv.streamHeartbeatDefault = 40 * time.Millisecond
	idleSrv.streamHeartbeatMin = 15 * time.Millisecond
	idleSrv.streamHeartbeatMax = 300 * time.Millisecond
	idleTS := httptest.NewServer(idleSrv)
	t.Cleanup(idleTS.Close)

	idle := openSSEStream(t, idleTS, token, store.SignalKindRuntimeDetected, "42", nil)
	idleActive := idle.expectFrame("notifications/events/active", 2*time.Second)
	if got := testInt(t, idleActive.Params["heartbeatMs"]); got != 40 {
		t.Fatalf("idle heartbeatMs = %d, want 40", got)
	}
	assertFrameSubIDNumber(t, idleActive, 42)

	streamCommitFinding(t, st, hostID, "fp_stream_idle_3", time.Now().UTC())
	event3 := idle.expectFrame("notifications/events/event", 2*time.Second)
	assertFrameSubIDNumber(t, event3, 42)
	eventCursor3, _ := event3.Params["cursor"].(string)
	seq3 := streamCursorSeq(t, idleSrv, token, store.SignalKindRuntimeDetected, eventCursor3)
	if seq3 != seq2+1 {
		t.Fatalf("idle event seq = %d, want %d", seq3, seq2+1)
	}
	heartbeat := idle.expectFrame("notifications/events/heartbeat", 2*time.Second)
	assertFrameSubIDNumber(t, heartbeat, 42)
	heartbeatCursor, ok := heartbeat.Params["cursor"].(string)
	if !ok || heartbeatCursor == "" {
		t.Fatalf("heartbeat missing cursor: %s", heartbeat.Raw)
	}
	if got := streamCursorSeq(t, idleSrv, token, store.SignalKindRuntimeDetected, heartbeatCursor); got != seq3 {
		t.Fatalf("heartbeat cursor seq = %d, want %d", got, seq3)
	}
	idle.close()
	waitBrokerActive(t, idleSrv.broker, 0, 2*time.Second)
}

func TestStreamGapDuringDelivery(t *testing.T) {
	t.Parallel()
	_, st, a := newTestServer(t)
	noNotify := newNoNotifyStreamServer(t, st, a)
	ts := httptest.NewServer(noNotify)
	t.Cleanup(ts.Close)
	hostID := "hst_stream_gap"
	streamSeedHost(t, st, hostID, time.Now().UTC())
	token := createKey(t, a, "stream-gap", auth.ScopeRead)

	stream := openSSEStream(t, ts, token, store.SignalKindRuntimeDetected, "42", nil)
	initial := stream.expectFrame("notifications/events/active", 2*time.Second)
	if initial.Params["truncated"] != false {
		t.Fatalf("initial truncated = %v", initial.Params["truncated"])
	}

	now := time.Now().UTC()
	streamCommitFinding(t, st, hostID, "fp_gap_old", now.Add(-25*time.Hour))
	streamCommitFinding(t, st, hostID, "fp_gap_new", now)
	pruned, err := st.PruneExpiredSignals(context.Background(), now)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredSignals = %d, err=%v; want 1", pruned, err)
	}
	head, err := st.GetSignalHead(context.Background(), models.DefaultWorkspaceID, store.SignalKindRuntimeDetected)
	if err != nil {
		t.Fatalf("GetSignalHead: %v", err)
	}
	if head.FloorSeq < 1 || head.HeadSeq < 2 {
		t.Fatalf("signal head = %+v, want floor>=1 head>=2", head)
	}

	noNotify.NotifySignal(store.SignalNotification{
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        store.SignalKindRuntimeDetected,
		HeadSeq:     head.HeadSeq,
	})

	gapActive := stream.expectFrame("notifications/events/active", 2*time.Second)
	if gapActive.Params["truncated"] != true {
		t.Fatalf("gap active truncated = %v, want true: %s", gapActive.Params["truncated"], gapActive.Raw)
	}
	gapCursor, ok := gapActive.Params["cursor"].(string)
	if !ok || gapCursor == "" {
		t.Fatalf("gap active missing cursor: %s", gapActive.Raw)
	}
	if got := streamCursorSeq(t, noNotify, token, store.SignalKindRuntimeDetected, gapCursor); got != head.FloorSeq {
		t.Fatalf("gap active cursor seq = %d, want floor %d", got, head.FloorSeq)
	}

	event := stream.expectFrame("notifications/events/event", 2*time.Second)
	eventCursor, ok := event.Params["cursor"].(string)
	if !ok || eventCursor == "" {
		t.Fatalf("surviving event missing cursor: %s", event.Raw)
	}
	if got := streamCursorSeq(t, noNotify, token, store.SignalKindRuntimeDetected, eventCursor); got != 2 {
		t.Fatalf("surviving event cursor seq = %d, want 2", got)
	}
	stream.close()
	waitBrokerActive(t, noNotify.broker, 0, 2*time.Second)
}

func TestStreamTokenExpiryRevocationAndRoleLoss(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected

	t.Run("token expiry", func(t *testing.T) {
		s, st, a := newTestServer(t)
		userID := evCreateOAuthUser(t, st, a, models.DefaultWorkspaceID, "stream-expiry@example.com")
		token := streamCreateOAuthToken(t, st, a, "otk_stream_expiry", userID, models.ReadOnlyPermissions(), time.Second)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		stream := openSSEStream(t, ts, token, eventName, "42", nil)
		active := stream.expectFrame("notifications/events/active", 2*time.Second)
		assertFrameSubIDNumber(t, active, 42)

		terminated := expectTerminatedFrame(t, stream, 3*time.Second)
		assertFrameSubIDNumber(t, terminated, 42)
		expectCompleteFrame(t, stream, "42", 2*time.Second)
		if err := stream.waitFinished(2 * time.Second); err != nil {
			t.Fatalf("stream did not close cleanly after expiry: %v", err)
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("token revocation", func(t *testing.T) {
		s, st, a := newTestServer(t)
		s.streamHeartbeatDefault = 30 * time.Millisecond
		s.streamHeartbeatMin = 10 * time.Millisecond
		s.streamHeartbeatMax = 200 * time.Millisecond
		userID := evCreateOAuthUser(t, st, a, models.DefaultWorkspaceID, "stream-revoke@example.com")
		token := evCreateOAuthToken(t, st, a, "otk_stream_revoke", userID, models.DefaultWorkspaceID, models.ReadOnlyPermissions())
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		stream := openSSEStream(t, ts, token, eventName, `"revoke"`, nil)
		active := stream.expectFrame("notifications/events/active", 2*time.Second)
		assertFrameSubIDString(t, active, "revoke")

		if err := st.RevokeOAuthToken(context.Background(), "otk_stream_revoke", time.Now().UTC()); err != nil {
			t.Fatalf("RevokeOAuthToken: %v", err)
		}
		terminated := expectTerminatedFrame(t, stream, 2*time.Second)
		assertFrameSubIDString(t, terminated, "revoke")
		expectCompleteFrame(t, stream, `"revoke"`, 2*time.Second)
		if err := stream.waitFinished(2 * time.Second); err != nil {
			t.Fatalf("stream did not close cleanly after revocation: %v", err)
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("workspace role loss", func(t *testing.T) {
		s, st, a := newTestServer(t)
		s.streamHeartbeatDefault = 30 * time.Millisecond
		s.streamHeartbeatMin = 10 * time.Millisecond
		s.streamHeartbeatMax = 200 * time.Millisecond
		userID := evCreateOAuthUser(t, st, a, models.DefaultWorkspaceID, "stream-role@example.com")
		_ = evCreateOAuthUser(t, st, a, models.DefaultWorkspaceID, "stream-role-owner@example.com")
		token := evCreateOAuthToken(t, st, a, "otk_stream_role", userID, models.DefaultWorkspaceID, models.ReadOnlyPermissions())
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		stream := openSSEStream(t, ts, token, eventName, `"role"`, nil)
		active := stream.expectFrame("notifications/events/active", 2*time.Second)
		assertFrameSubIDString(t, active, "role")

		if err := st.CreateWorkspaceRole(context.Background(), models.WorkspaceRole{
			WorkspaceID: models.DefaultWorkspaceID,
			Name:        "stream-no-runtime",
			Permissions: []string{models.PermFindingsRead, models.PermHostsRead},
		}); err != nil {
			t.Fatalf("CreateWorkspaceRole: %v", err)
		}
		role, err := st.GetWorkspaceRoleByName(context.Background(), models.DefaultWorkspaceID, "stream-no-runtime")
		if err != nil {
			t.Fatalf("GetWorkspaceRoleByName: %v", err)
		}
		if err := st.UpsertWorkspaceMember(context.Background(), models.DefaultWorkspaceID, userID, role.ID); err != nil {
			t.Fatalf("UpsertWorkspaceMember: %v", err)
		}
		terminated := expectTerminatedFrame(t, stream, 2*time.Second)
		assertFrameSubIDString(t, terminated, "role")
		expectCompleteFrame(t, stream, `"role"`, 2*time.Second)
		if err := stream.waitFinished(2 * time.Second); err != nil {
			t.Fatalf("stream did not close cleanly after role loss: %v", err)
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})
}

func TestStreamConcurrentLimitsAndSlotRelease(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected

	t.Run("defaults", func(t *testing.T) {
		s, _, _ := newTestServer(t)
		if s.broker.maxPrincipal != 8 || s.broker.maxWorkspace != 64 || s.broker.maxServer != 256 {
			t.Fatalf("default limits = principal:%d workspace:%d server:%d, want 8/64/256",
				s.broker.maxPrincipal, s.broker.maxWorkspace, s.broker.maxServer)
		}
		if defaultMaxStreamsPerPrincipal != 8 || defaultMaxStreamsPerWorkspace != 64 || defaultMaxStreamsPerServer != 256 {
			t.Fatal("default stream limit constants changed")
		}
	})

	t.Run("principal limit", func(t *testing.T) {
		s, _, a := newTestServer(t)
		token := createKey(t, a, "stream-limit-principal", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		streams := make([]*sseStream, 0, 8)
		for i := 0; i < 8; i++ {
			stream := openSSEStream(t, ts, token, eventName, fmt.Sprintf("%d", i+1), nil)
			stream.expectFrame("notifications/events/active", 2*time.Second)
			streams = append(streams, stream)
		}
		streamExpectLimitError(t, ts, token, "9", eventName, "principal", 8)

		streams[0].close()
		waitBrokerActive(t, s.broker, 7, 2*time.Second)
		replacement := openSSEStream(t, ts, token, eventName, `"replacement"`, nil)
		replacement.expectFrame("notifications/events/active", 2*time.Second)
		if got := s.broker.ActiveCount(); got != 8 {
			t.Fatalf("active count after replacement = %d, want 8", got)
		}
		replacement.close()
		for _, stream := range streams[1:] {
			stream.close()
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("workspace limit", func(t *testing.T) {
		s, _, a := newTestServer(t)
		token := createKey(t, a, "stream-limit-workspace", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		fillers := make([]*streamSubscription, 0, 64)
		for i := 0; i < 64; i++ {
			sub, limitErr := s.broker.Subscribe(models.DefaultWorkspaceID, eventName, fmt.Sprintf("filler-ws-%d", i))
			if limitErr != nil {
				t.Fatalf("filler subscribe %d failed: %+v", i, limitErr)
			}
			fillers = append(fillers, sub)
		}
		defer func() {
			for _, sub := range fillers {
				sub.Release()
			}
		}()
		streamExpectLimitError(t, ts, token, "91", eventName, "workspace", 64)
	})

	t.Run("server limit", func(t *testing.T) {
		s, _, a := newTestServer(t)
		token := createKey(t, a, "stream-limit-server", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		fillers := make([]*streamSubscription, 0, 256)
		for i := 0; i < 256; i++ {
			sub, limitErr := s.broker.Subscribe(fmt.Sprintf("ws_filler_%d", i), eventName, fmt.Sprintf("principal-filler-%d", i))
			if limitErr != nil {
				t.Fatalf("filler subscribe %d failed: %+v", i, limitErr)
			}
			fillers = append(fillers, sub)
		}
		defer func() {
			for _, sub := range fillers {
				sub.Release()
			}
		}()
		streamExpectLimitError(t, ts, token, "256", eventName, "server", 256)
	})
}

type blockingSSEWriter struct {
	mu           sync.Mutex
	header       http.Header
	status       int
	writes       int
	firstWritten chan struct{}
	firstOnce    sync.Once
	blocked      chan struct{}
	blockedOnce  sync.Once
	release      chan struct{}
}

func newBlockingSSEWriter() *blockingSSEWriter {
	return &blockingSSEWriter{
		header:       make(http.Header),
		firstWritten: make(chan struct{}),
		blocked:      make(chan struct{}),
		release:      make(chan struct{}),
	}
}

func (w *blockingSSEWriter) Header() http.Header { return w.header }

func (w *blockingSSEWriter) WriteHeader(status int) {
	w.mu.Lock()
	if w.status == 0 {
		w.status = status
	}
	w.mu.Unlock()
}

func (w *blockingSSEWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes++
	call := w.writes
	w.mu.Unlock()
	if call == 1 {
		w.firstOnce.Do(func() { close(w.firstWritten) })
		return len(p), nil
	}
	w.blockedOnce.Do(func() { close(w.blocked) })
	<-w.release
	return 0, io.ErrClosedPipe
}

func (w *blockingSSEWriter) Flush() {}

func (w *blockingSSEWriter) SetWriteDeadline(time.Time) error { return nil }

func TestStreamSlowConsumerCannotBlockIngest(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	hostID := "hst_stream_slow"
	streamSeedHost(t, st, hostID, time.Now().UTC())
	token := createKey(t, a, "stream-slow", auth.ScopeRead)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := streamRequest(t, ctx, "http://vulnfrog.test", token, store.SignalKindRuntimeDetected, "42", nil, nil)
	writer := newBlockingSSEWriter()
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		s.ServeHTTP(writer, req)
	}()

	select {
	case <-writer.firstWritten:
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not write initial active frame")
	}

	streamCommitFinding(t, st, hostID, "fp_slow_0", time.Now().UTC())
	select {
	case <-writer.blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("stream writer did not block on first event frame")
	}

	commitDone := make(chan error, 1)
	go func() {
		for i := 1; i < 200; i++ {
			_, err := st.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{{
				Fingerprint: fmt.Sprintf("fp_slow_%d", i),
				RuleID:      "runtime-reverse-shell",
				Category:    models.CategoryRuntime,
				Severity:    models.SeverityCritical,
				Title:       fmt.Sprintf("slow finding %d", i),
			}}, time.Now().UTC())
			if err != nil {
				commitDone <- err
				return
			}
		}
		commitDone <- nil
	}()
	select {
	case err := <-commitDone:
		if err != nil {
			t.Fatalf("commit while consumer blocked: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("SQLite commits blocked on slow SSE consumer")
	}

	head, err := st.GetSignalHead(context.Background(), models.DefaultWorkspaceID, store.SignalKindRuntimeDetected)
	if err != nil || head.HeadSeq != 200 {
		t.Fatalf("signal head = %+v (err=%v), want 200", head, err)
	}

	close(writer.release)
	cancel()
	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("stream handler did not exit")
	}
	waitBrokerActive(t, s.broker, 0, 2*time.Second)
}

type probeOp struct {
	kind     string
	deadline time.Time
	at       time.Time
}

type deadlineProbeWriter struct {
	mu        sync.Mutex
	header    http.Header
	status    int
	deadline  time.Time
	ops       []probeOp
	writes    int
	writeHook func(call int, deadline time.Time, p []byte) (int, error)
}

func newDeadlineProbeWriter() *deadlineProbeWriter {
	return &deadlineProbeWriter{header: make(http.Header)}
}

func (w *deadlineProbeWriter) Header() http.Header { return w.header }

func (w *deadlineProbeWriter) WriteHeader(status int) {
	w.mu.Lock()
	if w.status == 0 {
		w.status = status
	}
	w.ops = append(w.ops, probeOp{kind: "header", at: time.Now()})
	w.mu.Unlock()
}

func (w *deadlineProbeWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes++
	call := w.writes
	current := w.deadline
	hook := w.writeHook
	w.ops = append(w.ops, probeOp{kind: "write", deadline: current, at: time.Now()})
	w.mu.Unlock()
	if hook != nil {
		return hook(call, current, p)
	}
	return len(p), nil
}

func (w *deadlineProbeWriter) Flush() {
	w.mu.Lock()
	w.ops = append(w.ops, probeOp{kind: "flush", at: time.Now()})
	w.mu.Unlock()
}

func (w *deadlineProbeWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadline = t
	w.ops = append(w.ops, probeOp{kind: "deadline", deadline: t, at: time.Now()})
	w.mu.Unlock()
	return nil
}

func (w *deadlineProbeWriter) snapshot() ([]probeOp, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]probeOp(nil), w.ops...), w.writes
}

func waitProbeWrites(t *testing.T, w *deadlineProbeWriter, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		_, writes := w.snapshot()
		if writes >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe writer writes = %d, want >= %d", writes, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStreamNoGzipAndRollingWriteDeadline(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected

	t.Run("api handler does not gzip SSE", func(t *testing.T) {
		s, st, a := newTestServer(t)
		token := createKey(t, a, "stream-gzip", auth.ScopeRead)
		apiSrv := api.NewServer(api.Options{
			Store:                  st,
			Auth:                   a,
			Analyzer:               analyzer.New(nil),
			Webhooks:               webhooks.NewDispatcher(st, a, nil),
			BaseURL:                "http://hub.test",
			MCPHandler:             s,
			DisableRateLimit:       true,
			AllowHTTPBootstrap:     true,
			DisableAnalysisWorkers: true,
			DisableOutboxWorkers:   true,
		})
		ts := httptest.NewServer(apiSrv.Handler())
		t.Cleanup(ts.Close)

		stream := openSSEStreamHeaders(t, ts, token, eventName, "42", nil, map[string]string{"Accept-Encoding": "gzip"})
		if enc := stream.resp.Header.Get("Content-Encoding"); enc != "" {
			t.Fatalf("Content-Encoding = %q, want empty", enc)
		}
		if ct := stream.resp.Header.Get("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("Content-Type = %q, want text/event-stream", ct)
		}
		if cc := stream.resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", cc)
		}
		if xab := stream.resp.Header.Get("X-Accel-Buffering"); xab != "no" {
			t.Fatalf("X-Accel-Buffering = %q, want no", xab)
		}
		active := stream.expectFrame("notifications/events/active", 2*time.Second)
		activeCursor(t, active)
		assertFrameSubIDNumber(t, active, 42)
		stream.close()
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("rolling write deadlines", func(t *testing.T) {
		s, st, a := newTestServer(t)
		hostID := "hst_stream_deadline"
		streamSeedHost(t, st, hostID, time.Now().UTC())
		token := createKey(t, a, "stream-deadline", auth.ScopeRead)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := streamRequest(t, ctx, "http://vulnfrog.test", token, eventName, "42", nil, nil)
		writer := newDeadlineProbeWriter()
		handlerDone := make(chan struct{})
		go func() {
			defer close(handlerDone)
			s.ServeHTTP(writer, req)
		}()

		waitProbeWrites(t, writer, 1, 2*time.Second)
		streamCommitFinding(t, st, hostID, "fp_stream_deadline", time.Now().UTC())
		waitProbeWrites(t, writer, 2, 2*time.Second)
		cancel()
		select {
		case <-handlerDone:
		case <-time.After(2 * time.Second):
			t.Fatal("stream handler did not exit after cancellation")
		}

		ops, writes := writer.snapshot()
		if writes < 2 {
			t.Fatalf("writes = %d, want at least 2 frames", writes)
		}
		if len(ops) == 0 || ops[0].kind != "deadline" || !ops[0].deadline.IsZero() {
			t.Fatalf("first operation = %+v, want clearing zero deadline", ops)
		}
		var current time.Time
		pendingClear := false
		checkedWrites := 0
		for _, op := range ops {
			switch op.kind {
			case "deadline":
				if pendingClear {
					if !op.deadline.IsZero() {
						t.Fatalf("deadline not cleared after write: %+v", ops)
					}
					pendingClear = false
				}
				current = op.deadline
				if !current.IsZero() {
					remaining := current.Sub(op.at)
					if remaining <= 0 || remaining > s.streamWriteTimeout {
						t.Fatalf("write deadline delta = %v, want in (0, %v]", remaining, s.streamWriteTimeout)
					}
				}
			case "write":
				if pendingClear {
					t.Fatalf("write before clearing previous deadline: %+v", ops)
				}
				if current.IsZero() {
					t.Fatalf("write without active deadline: %+v", ops)
				}
				if !op.deadline.Equal(current) {
					t.Fatalf("write deadline %v != active deadline %v", op.deadline, current)
				}
				pendingClear = true
				checkedWrites++
			}
		}
		if pendingClear {
			t.Fatalf("deadline not cleared after last write: %+v", ops)
		}
		if checkedWrites < 2 {
			t.Fatalf("checked writes = %d, want at least 2", checkedWrites)
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("write deadline timeout closes stream", func(t *testing.T) {
		s, st, a := newTestServer(t)
		s.streamWriteTimeout = 20 * time.Millisecond
		hostID := "hst_stream_timeout"
		streamSeedHost(t, st, hostID, time.Now().UTC())
		token := createKey(t, a, "stream-timeout", auth.ScopeRead)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := streamRequest(t, ctx, "http://vulnfrog.test", token, eventName, "42", nil, nil)
		writer := newDeadlineProbeWriter()
		var mu sync.Mutex
		var timeoutObserved bool
		var timeoutDeadline time.Time
		writer.writeHook = func(call int, deadline time.Time, p []byte) (int, error) {
			if call == 1 {
				return len(p), nil
			}
			if deadline.IsZero() {
				return 0, os.ErrDeadlineExceeded
			}
			if d := time.Until(deadline); d > 0 {
				time.Sleep(d + time.Millisecond)
			}
			mu.Lock()
			timeoutObserved = true
			timeoutDeadline = deadline
			mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		handlerDone := make(chan struct{})
		go func() {
			defer close(handlerDone)
			s.ServeHTTP(writer, req)
		}()

		waitProbeWrites(t, writer, 1, 2*time.Second)
		if s.broker.ActiveCount() != 1 {
			t.Fatalf("active count = %d, want 1", s.broker.ActiveCount())
		}
		streamCommitFinding(t, st, hostID, "fp_stream_timeout", time.Now().UTC())
		select {
		case <-handlerDone:
		case <-time.After(2 * time.Second):
			t.Fatal("stream handler did not close on write timeout")
		}
		mu.Lock()
		observed := timeoutObserved
		deadline := timeoutDeadline
		mu.Unlock()
		if !observed || deadline.IsZero() || !time.Now().UTC().After(deadline) {
			t.Fatalf("timeout not observed with expired deadline: observed=%v deadline=%v", observed, deadline)
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})
}

func TestStreamDisconnectAndGracefulShutdown(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected

	t.Run("client disconnect releases slot", func(t *testing.T) {
		s, _, a := newTestServer(t)
		token := createKey(t, a, "stream-disconnect", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		stream := openSSEStream(t, ts, token, eventName, "42", nil)
		active := stream.expectFrame("notifications/events/active", 2*time.Second)
		activeCursor(t, active)
		if s.broker.ActiveCount() != 1 {
			t.Fatalf("active count = %d, want 1", s.broker.ActiveCount())
		}
		stream.cancel()
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
		_ = stream.waitFinished(2 * time.Second)
	})

	t.Run("shutdown context emits terminal response", func(t *testing.T) {
		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		defer cancelShutdown()
		s, _, a := newShutdownStreamServer(t, shutdownCtx)
		token := createKey(t, a, "stream-shutdown-ctx", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		stream1 := openSSEStream(t, ts, token, eventName, "42", nil)
		stream1.expectFrame("notifications/events/active", 2*time.Second)
		stream2 := openSSEStream(t, ts, token, eventName, `"shutdown-sub"`, nil)
		stream2.expectFrame("notifications/events/active", 2*time.Second)
		if s.broker.ActiveCount() != 2 {
			t.Fatalf("active count = %d, want 2", s.broker.ActiveCount())
		}

		start := time.Now()
		cancelShutdown()
		frame1, ok := stream1.next(2 * time.Second)
		if !ok {
			t.Fatal("timed out waiting for stream1 terminal response")
		}
		if frame1.Error != nil || frame1.Method != "" || string(bytes.TrimSpace(frame1.ID)) != "42" {
			t.Fatalf("stream1 terminal frame = %s", frame1.Raw)
		}
		assertCompleteResult(t, frame1.Result, "42")
		frame2, ok := stream2.next(2 * time.Second)
		if !ok {
			t.Fatal("timed out waiting for stream2 terminal response")
		}
		if frame2.Error != nil || frame2.Method != "" || string(bytes.TrimSpace(frame2.ID)) != `"shutdown-sub"` {
			t.Fatalf("stream2 terminal frame = %s", frame2.Raw)
		}
		assertCompleteResult(t, frame2.Result, `"shutdown-sub"`)
		if err := stream1.waitFinished(2 * time.Second); err != nil {
			t.Fatalf("stream1 did not close cleanly: %v", err)
		}
		if err := stream2.waitFinished(2 * time.Second); err != nil {
			t.Fatalf("stream2 did not close cleanly: %v", err)
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("shutdown took %v, want well under 10s", elapsed)
		}

		resp, cancel := doStreamRequest(t, ts, token, eventName, `"after-shutdown"`, nil, nil)
		defer cancel()
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read post-shutdown response: %v", err)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Fatalf("post-shutdown content-type = %q, want application/json", ct)
		}
		var env evEnvelope
		if err := json.Unmarshal(body, &env); err != nil || env.Error != nil {
			t.Fatalf("post-shutdown envelope = %s (err=%v)", body, err)
		}
		assertCompleteResult(t, env.Result, `"after-shutdown"`)
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("BeginShutdown emits terminal response", func(t *testing.T) {
		s, _, a := newTestServer(t)
		token := createKey(t, a, "stream-begin-shutdown", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		stream := openSSEStream(t, ts, token, eventName, "77", nil)
		stream.expectFrame("notifications/events/active", 2*time.Second)

		start := time.Now()
		s.BeginShutdown()
		frame, ok := stream.next(2 * time.Second)
		if !ok {
			t.Fatal("timed out waiting for BeginShutdown terminal response")
		}
		if frame.Error != nil || frame.Method != "" || string(bytes.TrimSpace(frame.ID)) != "77" {
			t.Fatalf("terminal frame = %s", frame.Raw)
		}
		assertCompleteResult(t, frame.Result, "77")
		if err := stream.waitFinished(2 * time.Second); err != nil {
			t.Fatalf("stream did not close cleanly: %v", err)
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("BeginShutdown took %v, want prompt close", elapsed)
		}
	})
}

func TestStreamMultiWorkspacePinnedToInitialWorkspace(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected
	s, st, a := newTestServer(t)
	s.streamHeartbeatDefault = 30 * time.Millisecond
	s.streamHeartbeatMin = 10 * time.Millisecond
	s.streamHeartbeatMax = 200 * time.Millisecond
	ctx := context.Background()
	now := time.Now().UTC()
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	createWorkspaceUser(t, st, "usr_stream_multi", models.DefaultWorkspaceID, "stream-multi@example.com", models.SystemRoleMember)
	addWorkspaceMember(t, st, models.DefaultWorkspaceID, "usr_stream_multi", models.SystemRoleMember)
	addWorkspaceMember(t, st, "ws_other", "usr_stream_multi", models.SystemRoleMember)
	token := createOAuthToken(t, st, a, "usr_stream_multi", "", models.AllPermissions())
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)

	stream := openSSEStream(t, ts, token, eventName, "42", nil)
	stream.expectFrame("notifications/events/active", 2*time.Second)

	if err := st.DeleteWorkspaceMember(ctx, models.DefaultWorkspaceID, "usr_stream_multi"); err != nil {
		t.Fatalf("delete workspace member: %v", err)
	}
	terminated := expectTerminatedFrame(t, stream, 2*time.Second)
	assertFrameSubIDNumber(t, terminated, 42)
	expectCompleteFrame(t, stream, "42", 2*time.Second)
	if err := stream.waitFinished(2 * time.Second); err != nil {
		t.Fatalf("stream did not close cleanly: %v", err)
	}
	waitBrokerActive(t, s.broker, 0, 2*time.Second)
}

func TestStreamTimePruneBoundsActiveCursorBelowSurvivor(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected
	s, st, a := newTestServer(t)
	hostID := "hst_stream_time_prune"
	streamSeedHost(t, st, hostID, time.Now().UTC())
	token := createKey(t, a, "stream-time-prune", auth.ScopeRead)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)

	first := openSSEStream(t, ts, token, eventName, "42", nil)
	firstActive := first.expectFrame("notifications/events/active", 2*time.Second)
	startCursor := activeCursor(t, firstActive)
	first.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)

	now := time.Now().UTC()
	old := now.Add(-25 * time.Hour)
	streamCommitFinding(t, st, hostID, "fp_prune_old_1", old)
	streamCommitFinding(t, st, hostID, "fp_prune_fresh_2", now)
	streamCommitFinding(t, st, hostID, "fp_prune_old_3", old)
	pruned, err := st.PruneExpiredSignals(context.Background(), now)
	if err != nil || pruned != 2 {
		t.Fatalf("PruneExpiredSignals = %d, err=%v; want 2", pruned, err)
	}
	head, err := st.GetSignalHead(context.Background(), models.DefaultWorkspaceID, eventName)
	if err != nil || head.FloorSeq != 3 || head.HeadSeq != 3 {
		t.Fatalf("signal head = %+v (err=%v), want floor=3 head=3", head, err)
	}

	resume := openSSEStream(t, ts, token, eventName, `"bounded"`, map[string]any{"cursor": startCursor})
	resumeActive := resume.expectFrame("notifications/events/active", 2*time.Second)
	if resumeActive.Params["truncated"] != true {
		t.Fatalf("resume active truncated = %v, want true", resumeActive.Params["truncated"])
	}
	boundedCursor := activeCursor(t, resumeActive)
	if got := streamCursorSeq(t, s, token, eventName, boundedCursor); got != 1 {
		t.Fatalf("bounded active cursor seq = %d, want 1 (strictly below surviving seq 2)", got)
	}
	event := resume.expectFrame("notifications/events/event", 2*time.Second)
	eventCursor, ok := event.Params["cursor"].(string)
	if !ok || eventCursor == "" {
		t.Fatalf("event missing cursor: %s", event.Raw)
	}
	if got := streamCursorSeq(t, s, token, eventName, eventCursor); got != 2 {
		t.Fatalf("event cursor seq = %d, want 2", got)
	}
	resume.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)

	reconnect := openSSEStream(t, ts, token, eventName, `"reconnect"`, map[string]any{"cursor": boundedCursor})
	reconnect.expectFrame("notifications/events/active", 2*time.Second)
	replayed := reconnect.expectFrame("notifications/events/event", 2*time.Second)
	replayedCursor, ok := replayed.Params["cursor"].(string)
	if !ok || replayedCursor == "" {
		t.Fatalf("replayed event missing cursor: %s", replayed.Raw)
	}
	if got := streamCursorSeq(t, s, token, eventName, replayedCursor); got != 2 {
		t.Fatalf("replayed event cursor seq = %d, want 2", got)
	}
	reconnect.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)
}

func TestStreamHeartbeatFallbackResetsTimerWithoutImmediateHeartbeat(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected
	_, st, a := newTestServer(t)
	hostID := "hst_stream_hb_fallback"
	streamSeedHost(t, st, hostID, time.Now().UTC())
	token := createKey(t, a, "stream-hb-fallback", auth.ScopeRead)
	s := newNoNotifyStreamServer(t, st, a)
	s.streamHeartbeatDefault = 300 * time.Millisecond
	s.streamHeartbeatMin = 50 * time.Millisecond
	s.streamHeartbeatMax = 2 * time.Second
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)

	stream := openSSEStream(t, ts, token, eventName, "42", nil)
	stream.expectFrame("notifications/events/active", 2*time.Second)

	streamCommitFinding(t, st, hostID, "fp_hb_fallback", time.Now().UTC())
	event := stream.expectFrame("notifications/events/event", 2*time.Second)
	eventCursor, ok := event.Params["cursor"].(string)
	if !ok || eventCursor == "" {
		t.Fatalf("event missing cursor: %s", event.Raw)
	}
	eventSeq := streamCursorSeq(t, s, token, eventName, eventCursor)

	if frame, ok := stream.next(100 * time.Millisecond); ok {
		t.Fatalf("unexpected frame immediately after heartbeat-delivered events: %s", frame.Raw)
	}
	heartbeat := stream.expectFrame("notifications/events/heartbeat", 2*time.Second)
	heartbeatCursor, ok := heartbeat.Params["cursor"].(string)
	if !ok || heartbeatCursor == "" {
		t.Fatalf("heartbeat missing cursor: %s", heartbeat.Raw)
	}
	if got := streamCursorSeq(t, s, token, eventName, heartbeatCursor); got != eventSeq {
		t.Fatalf("heartbeat cursor seq = %d, want %d", got, eventSeq)
	}
	stream.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)
}

func TestStreamShutdownDuringMultiPageReplay(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected
	s, st, a := newTestServer(t)
	hostID := "hst_stream_replay_shutdown"
	streamSeedHost(t, st, hostID, time.Now().UTC())
	token := createKey(t, a, "stream-replay-shutdown", auth.ScopeRead)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)

	first := openSSEStream(t, ts, token, eventName, "42", nil)
	firstActive := first.expectFrame("notifications/events/active", 2*time.Second)
	startCursor := activeCursor(t, firstActive)
	first.close()
	waitBrokerActive(t, s.broker, 0, 2*time.Second)

	now := time.Now().UTC()
	for i := 0; i < 75; i++ {
		streamCommitFinding(t, st, hostID, fmt.Sprintf("fp_replay_shutdown_%d", i), now)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := streamRequest(t, ctx, "http://vulnfrog.test", token, eventName, "42", map[string]any{"cursor": startCursor}, nil)
	writer := newDeadlineProbeWriter()
	var mu sync.Mutex
	var payloads [][]byte
	writer.writeHook = func(call int, deadline time.Time, p []byte) (int, error) {
		mu.Lock()
		payloads = append(payloads, append([]byte(nil), p...))
		mu.Unlock()
		if call == 51 {
			s.BeginShutdown()
		}
		return len(p), nil
	}
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		s.ServeHTTP(writer, req)
	}()
	select {
	case <-handlerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("stream handler did not exit promptly during replay shutdown")
	}

	mu.Lock()
	frames := append([][]byte(nil), payloads...)
	mu.Unlock()
	if len(frames) != 52 {
		t.Fatalf("replay wrote %d frames, want 52 (active + 50 events + complete)", len(frames))
	}
	parse := func(raw []byte) sseFrame {
		t.Helper()
		trimmed := bytes.TrimSpace(raw)
		trimmed = bytes.TrimPrefix(trimmed, []byte("data: "))
		frame, err := decodeSSEFrame(bytes.TrimSpace(trimmed))
		if err != nil {
			t.Fatalf("decode replay frame %q: %v", raw, err)
		}
		return frame
	}
	if got := parse(frames[1]).Method; got != "notifications/events/event" {
		t.Fatalf("first replay frame method = %q, want notifications/events/event", got)
	}
	last := parse(frames[len(frames)-1])
	if last.Error != nil || last.Method != "" || string(bytes.TrimSpace(last.ID)) != "42" {
		t.Fatalf("terminal frame = %s", last.Raw)
	}
	assertCompleteResult(t, last.Result, "42")
	waitBrokerActive(t, s.broker, 0, 2*time.Second)
}

func TestStreamMaxAgeZeroLiveDelivery(t *testing.T) {
	t.Parallel()
	eventName := store.SignalKindRuntimeDetected

	assertLiveEvent := func(t *testing.T, event sseFrame, liveAt time.Time) {
		t.Helper()
		ts, ok := event.Params["timestamp"].(string)
		if !ok {
			t.Fatalf("event missing timestamp: %s", event.Raw)
		}
		got, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			t.Fatalf("parse event timestamp %q: %v", ts, err)
		}
		if got.Before(liveAt) {
			t.Fatalf("delivered stale event timestamp %v, want >= %v: %s", got, liveAt, event.Raw)
		}
	}

	t.Run("without cursor", func(t *testing.T) {
		s, st, a := newTestServer(t)
		hostID := "hst_stream_maxage_nocursor"
		streamSeedHost(t, st, hostID, time.Now().UTC())
		token := createKey(t, a, "stream-maxage-nocursor", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		stream := openSSEStream(t, ts, token, eventName, "42", map[string]any{"maxAgeMs": 0})
		stream.expectFrame("notifications/events/active", 2*time.Second)

		liveAt := time.Now().UTC()
		streamCommitFinding(t, st, hostID, "fp_maxage_live_nocursor", liveAt)
		event := stream.expectFrame("notifications/events/event", 2*time.Second)
		assertLiveEvent(t, event, liveAt)
		stream.close()
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("with cursor filters stale replay", func(t *testing.T) {
		s, st, a := newTestServer(t)
		hostID := "hst_stream_maxage_cursor"
		streamSeedHost(t, st, hostID, time.Now().UTC())
		token := createKey(t, a, "stream-maxage-cursor", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		first := openSSEStream(t, ts, token, eventName, "42", nil)
		firstActive := first.expectFrame("notifications/events/active", 2*time.Second)
		startCursor := activeCursor(t, firstActive)
		first.close()
		waitBrokerActive(t, s.broker, 0, 2*time.Second)

		streamCommitFinding(t, st, hostID, "fp_maxage_stale", time.Now().UTC().Add(-time.Hour))

		stream := openSSEStream(t, ts, token, eventName, `"aged"`, map[string]any{"cursor": startCursor, "maxAgeMs": 0})
		active := stream.expectFrame("notifications/events/active", 2*time.Second)
		if active.Params["truncated"] != true {
			t.Fatalf("active truncated = %v, want true for stale replay: %s", active.Params["truncated"], active.Raw)
		}
		assertFrameSubIDString(t, active, "aged")

		liveAt := time.Now().UTC()
		streamCommitFinding(t, st, hostID, "fp_maxage_live_cursor", liveAt)
		event := stream.expectFrame("notifications/events/event", 2*time.Second)
		assertLiveEvent(t, event, liveAt)
		stream.close()
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("multi-page replay pins head seq so concurrent live older timestamp is delivered", func(t *testing.T) {
		s, st, a := newTestServer(t)
		hostID := "hst_stream_maxage_multipage"
		streamSeedHost(t, st, hostID, time.Now().UTC())
		token := createKey(t, a, "stream-maxage-multipage", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		first := openSSEStream(t, ts, token, eventName, "42", nil)
		firstActive := first.expectFrame("notifications/events/active", 2*time.Second)
		startCursor := activeCursor(t, firstActive)
		first.close()
		waitBrokerActive(t, s.broker, 0, 2*time.Second)

		now := time.Now().UTC()
		for i := 0; i < 60; i++ {
			streamCommitFinding(t, st, hostID, fmt.Sprintf("fp_mp_%d", i), now)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := streamRequest(t, ctx, "http://vulnfrog.test", token, eventName, "42", map[string]any{"cursor": startCursor, "maxAgeMs": 5000}, nil)
		writer := newDeadlineProbeWriter()
		var mu sync.Mutex
		var payloads [][]byte
		liveCommitted := false
		writer.writeHook = func(call int, deadline time.Time, p []byte) (int, error) {
			mu.Lock()
			payloads = append(payloads, append([]byte(nil), p...))
			shouldCommit := !liveCommitted && call == 2
			if shouldCommit {
				liveCommitted = true
			}
			count := len(payloads)
			mu.Unlock()
			if shouldCommit {
				streamCommitFinding(t, st, hostID, "fp_mp_live_older_ts", now.Add(-time.Hour))
			}
			if count == 62 {
				cancel()
			}
			return len(p), nil
		}
		handlerDone := make(chan struct{})
		go func() {
			defer close(handlerDone)
			s.ServeHTTP(writer, req)
		}()
		select {
		case <-handlerDone:
		case <-time.After(20 * time.Second):
			t.Fatal("multi-page replay stream did not finish")
		}
		mu.Lock()
		gotCount := len(payloads)
		mu.Unlock()
		if gotCount != 62 {
			t.Fatalf("delivered frames = %d, want 62 (active + 60 replay + 1 live commit with older timestamp)", gotCount)
		}
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})
}

func TestEventStreamRPCIDSizeBounds(t *testing.T) {
	t.Parallel()
	t.Run("valid 256 byte string id", func(t *testing.T) {
		s, _, a := newTestServer(t)
		s.streamHeartbeatMin = 20 * time.Millisecond
		s.streamHeartbeatDefault = 25 * time.Millisecond
		s.streamHeartbeatMax = time.Second
		token := createKey(t, a, "stream-id-limit-valid", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		value := strings.Repeat("a", 254)
		idRaw := `"` + value + `"`
		if len(idRaw) != maxModernRPCIDBytes {
			t.Fatalf("encoded id length = %d, want %d", len(idRaw), maxModernRPCIDBytes)
		}
		stream := openSSEStream(t, ts, token, store.SignalKindRuntimeDetected, idRaw, nil)
		active := stream.expectFrame("notifications/events/active", 2*time.Second)
		assertFrameSubIDString(t, active, value)
		heartbeat := stream.expectFrame("notifications/events/heartbeat", 2*time.Second)
		assertFrameSubIDString(t, heartbeat, value)
		stream.close()
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	rejected := []struct {
		name      string
		idRaw     string
		payload   string
		forbidRaw string
	}{
		{name: "257 byte string", idRaw: `"` + strings.Repeat("a", 255) + `"`, payload: strings.Repeat("a", 255)},
		{name: "64 KiB string", idRaw: `"` + strings.Repeat("b", 65536) + `"`, payload: strings.Repeat("b", 65536)},
		{name: "257 digit integer", idRaw: strings.Repeat("9", 257), payload: strings.Repeat("9", 257)},
		{name: "254 angle brackets", idRaw: `"` + strings.Repeat("<", 254) + `"`, payload: strings.Repeat("<", 254), forbidRaw: "<"},
		{name: "43 angle brackets", idRaw: `"` + strings.Repeat("<", 43) + `"`, payload: strings.Repeat("<", 43), forbidRaw: "<"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			s, _, a := newTestServer(t)
			token := createKey(t, a, "stream-id-limit-reject", auth.ScopeRead)
			ts := httptest.NewServer(s)
			t.Cleanup(ts.Close)

			resp, cancel := doRawStreamRequest(t, ts, token, store.SignalKindRuntimeDetected, rawStreamBody(tc.idRaw, store.SignalKindRuntimeDetected), nil)
			defer cancel()
			if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "text/event-stream") {
				resp.Body.Close()
				t.Fatalf("content-type = %q, want JSON rejection (status=%d)", ct, resp.StatusCode)
			}
			if resp.StatusCode != http.StatusBadRequest {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				resp.Body.Close()
				t.Fatalf("status = %d, want 400; body=%s", resp.StatusCode, body)
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(body, &raw); err != nil {
				t.Fatalf("decode response: %v body=%s", err, body)
			}
			if string(raw["id"]) != "null" {
				t.Fatalf("id = %s, want null; body=%s", raw["id"], body)
			}
			var env evEnvelope
			if err := json.Unmarshal(body, &env); err != nil {
				t.Fatalf("decode envelope: %v body=%s", err, body)
			}
			if env.Error == nil || env.Error.Code != -32600 || env.Error.Message != "Invalid Request" {
				t.Fatalf("response = %s, want -32600 Invalid Request", body)
			}
			if strings.Contains(string(body), tc.payload) {
				t.Fatalf("response echoed oversized id payload")
			}
			if tc.forbidRaw != "" && (strings.Contains(string(body), tc.forbidRaw) || strings.Contains(string(body), `\u003c`)) {
				t.Fatalf("response echoed HTML-sensitive id payload: %s", body)
			}
			if got := s.broker.ActiveCount(); got != 0 {
				t.Fatalf("broker active count = %d, want 0", got)
			}
		})
	}

	t.Run("42 angle brackets accepted", func(t *testing.T) {
		s, _, a := newTestServer(t)
		s.streamHeartbeatMin = 20 * time.Millisecond
		s.streamHeartbeatDefault = 25 * time.Millisecond
		s.streamHeartbeatMax = time.Second
		token := createKey(t, a, "stream-id-limit-angle-ok", auth.ScopeRead)
		ts := httptest.NewServer(s)
		t.Cleanup(ts.Close)

		want := strings.Repeat("<", 42)
		resp, cancel := doRawStreamRequest(t, ts, token, store.SignalKindRuntimeDetected, rawStreamBody(`"`+want+`"`, store.SignalKindRuntimeDetected), nil)
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			cancel()
			t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			cancel()
			t.Fatalf("content-type = %q, want text/event-stream; body=%s", ct, body)
		}
		stream := newSSEStream(t, resp, cancel)
		active := stream.expectFrame("notifications/events/active", 2*time.Second)
		assertFrameSubIDString(t, active, want)
		stream.close()
		waitBrokerActive(t, s.broker, 0, 2*time.Second)
	})

	t.Run("direct handleEventStream guard", func(t *testing.T) {
		s, _, a := newTestServer(t)
		token := createKey(t, a, "stream-id-limit-direct", auth.ScopeRead)
		reqHTTP := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		reqHTTP.Header.Set("Authorization", "Bearer "+token)
		principal, err := s.auth.AuthenticateRequest(reqHTTP)
		if err != nil {
			t.Fatalf("authenticate: %v", err)
		}
		payload := strings.Repeat("a", 255)
		rpcReq := rpcRequest{JSONRPC: "2.0", ID: json.RawMessage(`"` + payload + `"`), Method: "events/stream"}
		rec := httptest.NewRecorder()
		s.handleEventStream(rec, reqHTTP, principal, rpcReq)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode response: %v body=%s", err, rec.Body.String())
		}
		if string(raw["id"]) != "null" {
			t.Fatalf("id = %s, want null; body=%s", raw["id"], rec.Body.String())
		}
		env := evDecode(t, rec)
		if env.Error == nil || env.Error.Code != -32600 || env.Error.Message != "Invalid Request" {
			t.Fatalf("response = %s, want -32600 Invalid Request", rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), payload) {
			t.Fatalf("response echoed oversized id payload")
		}
		if got := s.broker.ActiveCount(); got != 0 {
			t.Fatalf("broker active count = %d, want 0", got)
		}
	})
}
