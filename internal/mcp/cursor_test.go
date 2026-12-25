package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	cursorTestWorkspace = "ws_cursor"
	cursorTestSubject   = "api_key:key_cursor_test"
	cursorTestEvent     = "runtime.detected"
	cursorTestArgsHash  = "args_hash_cursor_test"
)

func newCursorServer(t *testing.T, st store.Store, a *auth.LocalAdminAuth, base *Server) *Server {
	t.Helper()
	s := NewServer(Options{
		Store:   st,
		Auth:    a,
		Triage:  base.triage,
		BaseURL: base.baseURL,
	})
	t.Cleanup(s.Close)
	return s
}

func cursorTestServerPair(t *testing.T) (*Server, *Server, *auth.LocalAdminAuth) {
	t.Helper()
	sV1, _, a, _ := newEventsTestServer(t)
	aV2 := a.WithTokenFormatV2ForTest()
	sV2 := newCursorServer(t, sV1.store, aV2, sV1)
	return sV1, sV2, aV2
}

func cursorRequireRejected(t *testing.T, s *Server, raw string) {
	t.Helper()
	seq, err := s.openEventCursor(raw, cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash)
	if seq != 0 || !errors.Is(err, errInvalidCursor) {
		t.Fatalf("openEventCursor(%q) = (%d, %v), want (0, errInvalidCursor)", raw, seq, err)
	}
}

func cursorMutateTrailingBits(t *testing.T, canonical string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(canonical)
	if err != nil {
		t.Fatalf("decode canonical %q: %v", canonical, err)
	}
	if len(raw)%3 == 0 {
		t.Fatalf("canonical encoding %q has no trailing unused bits", canonical)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := canonical[len(canonical)-1]
	idx := strings.IndexByte(alphabet, last)
	if idx < 0 || idx+1 >= len(alphabet) {
		t.Fatalf("unexpected last base64url character %q", last)
	}
	mutated := canonical[:len(canonical)-1] + string(alphabet[idx+1])
	decoded, err := base64.RawURLEncoding.DecodeString(mutated)
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatalf("mutated encoding %q did not preserve non-strict decode: %v", mutated, err)
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(mutated); err == nil {
		t.Fatalf("mutated encoding %q was accepted by strict decoder", mutated)
	}
	return mutated
}

func cursorInsertNewline(s string) string {
	mid := len(s) / 2
	if mid == 0 {
		mid = 1
	}
	return s[:mid] + "\n" + s[mid:]
}

func cursorMarshaled(t *testing.T, cur eventCursor) []byte {
	t.Helper()
	payload, err := json.Marshal(cur)
	if err != nil {
		t.Fatalf("marshal eventCursor: %v", err)
	}
	return payload
}

func TestEventCursorV1DefaultWriterRoundTripAndPoll(t *testing.T) {
	t.Parallel()
	s, _, a, fake := newEventsTestServer(t)
	token := createKey(t, a, "cursor-v1", auth.ScopeRead)

	cur, err := s.sealEventCursor(cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash, 41)
	if err != nil {
		t.Fatalf("sealEventCursor: %v", err)
	}
	if strings.Contains(cur, ".") || strings.HasPrefix(cur, "m2.") {
		t.Fatalf("v1 cursor = %q, want dot-free v1", cur)
	}
	seq, err := s.openEventCursor(cur, cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash)
	if err != nil || seq != 41 {
		t.Fatalf("openEventCursor(v1) = (%d, %v), want (41, nil)", seq, err)
	}

	now := time.Now().UTC()
	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 7, now, "hst_cursor_v1", "fnd_cursor_v1", 4, store.SignalChangeOpened),
	}
	start, errBody := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("bootstrap poll error = %+v", errBody)
	}
	startCursor, _ := start["cursor"].(string)
	if startCursor == "" || strings.Contains(startCursor, ".") {
		t.Fatalf("poll cursor = %q, want dot-free v1", startCursor)
	}
	fake.records = append(fake.records, evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 8, now, "hst_cursor_v1", "fnd_cursor_v1", 4, store.SignalChangeOpened))
	next, errBody := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, startCursor, nil, nil)
	if errBody != nil {
		t.Fatalf("poll with v1 cursor error = %+v", errBody)
	}
	if got := len(asSlice(t, next["events"])); got != 1 {
		t.Fatalf("events len = %d, want 1", got)
	}
	nextCursor, _ := next["cursor"].(string)
	if nextCursor == "" || strings.Contains(nextCursor, ".") {
		t.Fatalf("next cursor = %q, want dot-free v1", nextCursor)
	}
	if _, errBody := evPoll(t, s, token, store.SignalKindRuntimeDetected, nil, nextCursor, nil, nil); errBody != nil {
		t.Fatalf("poll with advanced v1 cursor error = %+v", errBody)
	}
}

func TestEventCursorV2WriterRoundTripPollAndStreamResume(t *testing.T) {
	t.Parallel()
	sV1, st, a, fake := newEventsTestServer(t)
	aV2 := a.WithTokenFormatV2ForTest()
	sV2 := newCursorServer(t, sV1.store, aV2, sV1)
	token := createKey(t, a, "cursor-v2", auth.ScopeRead)

	cur, err := sV2.sealEventCursor(cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash, 77)
	if err != nil {
		t.Fatalf("sealEventCursor: %v", err)
	}
	if !strings.HasPrefix(cur, "m2.") || strings.Count(cur, ".") != 1 {
		t.Fatalf("v2 cursor = %q, want single m2. prefix", cur)
	}
	seq, err := sV2.openEventCursor(cur, cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash)
	if err != nil || seq != 77 {
		t.Fatalf("openEventCursor(v2) = (%d, %v), want (77, nil)", seq, err)
	}

	now := time.Now().UTC()
	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 12, now, "hst_cursor_poll", "fnd_cursor_poll", 4, store.SignalChangeOpened),
	}
	start, errBody := evPoll(t, sV2, token, store.SignalKindRuntimeDetected, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("bootstrap poll error = %+v", errBody)
	}
	startCursor, _ := start["cursor"].(string)
	if !strings.HasPrefix(startCursor, "m2.") {
		t.Fatalf("poll cursor = %q, want m2. prefix", startCursor)
	}
	fake.records = append(fake.records, evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 13, now, "hst_cursor_poll", "fnd_cursor_poll", 4, store.SignalChangeOpened))
	next, errBody := evPoll(t, sV2, token, store.SignalKindRuntimeDetected, nil, startCursor, nil, nil)
	if errBody != nil {
		t.Fatalf("poll with v2 cursor error = %+v", errBody)
	}
	if got := len(asSlice(t, next["events"])); got != 1 {
		t.Fatalf("events len = %d, want 1", got)
	}
	nextCursor, _ := next["cursor"].(string)
	if !strings.HasPrefix(nextCursor, "m2.") {
		t.Fatalf("next cursor = %q, want m2. prefix", nextCursor)
	}
	if _, errBody := evPoll(t, sV2, token, store.SignalKindRuntimeDetected, nil, nextCursor, nil, nil); errBody != nil {
		t.Fatalf("poll with advanced v2 cursor error = %+v", errBody)
	}

	streamSrv := newCursorServer(t, st, aV2, sV1)
	hostID := "hst_cursor_v2_stream"
	streamSeedHost(t, st, hostID, now)
	ts := httptest.NewServer(streamSrv)
	t.Cleanup(ts.Close)

	stream := openSSEStream(t, ts, token, store.SignalKindRuntimeDetected, "42", nil)
	active := stream.expectFrame("notifications/events/active", 2*time.Second)
	activeCur := activeCursor(t, active)
	if !strings.HasPrefix(activeCur, "m2.") {
		t.Fatalf("active cursor = %q, want m2. prefix", activeCur)
	}
	if got := streamCursorSeq(t, streamSrv, token, store.SignalKindRuntimeDetected, activeCur); got != 0 {
		t.Fatalf("active cursor seq = %d, want 0", got)
	}

	streamCommitFinding(t, st, hostID, "fp_cursor_v2_stream_1", time.Now().UTC())
	event1 := stream.expectFrame("notifications/events/event", 2*time.Second)
	cur1, ok := event1.Params["cursor"].(string)
	if !ok || !strings.HasPrefix(cur1, "m2.") {
		t.Fatalf("event cursor = %q, want m2. prefix: %s", cur1, event1.Raw)
	}
	seq1 := streamCursorSeq(t, streamSrv, token, store.SignalKindRuntimeDetected, cur1)
	if seq1 <= 0 {
		t.Fatalf("event cursor seq = %d, want > 0", seq1)
	}
	stream.close()
	waitBrokerActive(t, streamSrv.broker, 0, 2*time.Second)

	resume := openSSEStream(t, ts, token, store.SignalKindRuntimeDetected, `"resume-v2"`, map[string]any{"cursor": cur1})
	resumeActive := resume.expectFrame("notifications/events/active", 2*time.Second)
	if resumeActive.Params["truncated"] != false {
		t.Fatalf("resume active truncated = %v, want false", resumeActive.Params["truncated"])
	}
	if got := activeCursor(t, resumeActive); !strings.HasPrefix(got, "m2.") {
		t.Fatalf("resume cursor = %q, want m2. prefix", got)
	}
	streamCommitFinding(t, st, hostID, "fp_cursor_v2_stream_2", time.Now().UTC())
	event2 := resume.expectFrame("notifications/events/event", 2*time.Second)
	cur2, ok := event2.Params["cursor"].(string)
	if !ok || !strings.HasPrefix(cur2, "m2.") {
		t.Fatalf("resumed event cursor = %q, want m2. prefix: %s", cur2, event2.Raw)
	}
	if seq2 := streamCursorSeq(t, streamSrv, token, store.SignalKindRuntimeDetected, cur2); seq2 != seq1+1 {
		t.Fatalf("resumed event cursor seq = %d, want %d", seq2, seq1+1)
	}
	resume.close()
	waitBrokerActive(t, streamSrv.broker, 0, 2*time.Second)
}

func TestEventCursorV1V2CrossVersionInterop(t *testing.T) {
	t.Parallel()
	sV1, _, a, fake := newEventsTestServer(t)
	aV2 := a.WithTokenFormatV2ForTest()
	sV2 := newCursorServer(t, sV1.store, aV2, sV1)
	token := createKey(t, a, "cursor-interop", auth.ScopeRead)

	v1Cursor, err := sV1.sealEventCursor(cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash, 21)
	if err != nil {
		t.Fatalf("seal v1 cursor: %v", err)
	}
	v2Cursor, err := sV2.sealEventCursor(cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash, 22)
	if err != nil {
		t.Fatalf("seal v2 cursor: %v", err)
	}
	if seq, err := sV2.openEventCursor(v1Cursor, cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash); err != nil || seq != 21 {
		t.Fatalf("v2 server open v1 cursor = (%d, %v), want (21, nil)", seq, err)
	}
	if seq, err := sV1.openEventCursor(v2Cursor, cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash); err != nil || seq != 22 {
		t.Fatalf("v1 server open v2 cursor = (%d, %v), want (22, nil)", seq, err)
	}

	now := time.Now().UTC()
	fake.records = []store.SignalRecord{
		evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 30, now, "hst_cursor_interop", "fnd_cursor_interop", 4, store.SignalChangeOpened),
	}
	start, errBody := evPoll(t, sV1, token, store.SignalKindRuntimeDetected, nil, "", nil, nil)
	if errBody != nil {
		t.Fatalf("v1 bootstrap poll error = %+v", errBody)
	}
	v1PollCursor, _ := start["cursor"].(string)
	if v1PollCursor == "" || strings.Contains(v1PollCursor, ".") {
		t.Fatalf("v1 poll cursor = %q, want dot-free v1", v1PollCursor)
	}

	fake.records = append(fake.records, evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 31, now, "hst_cursor_interop", "fnd_cursor_interop", 4, store.SignalChangeOpened))
	nextOnV2, errBody := evPoll(t, sV2, token, store.SignalKindRuntimeDetected, nil, v1PollCursor, nil, nil)
	if errBody != nil {
		t.Fatalf("v2 poll with v1 cursor error = %+v", errBody)
	}
	if got := len(asSlice(t, nextOnV2["events"])); got != 1 {
		t.Fatalf("v2 events len = %d, want 1", got)
	}
	v2PollCursor, _ := nextOnV2["cursor"].(string)
	if !strings.HasPrefix(v2PollCursor, "m2.") {
		t.Fatalf("v2 poll cursor = %q, want m2. prefix", v2PollCursor)
	}

	fake.records = append(fake.records, evSeedSignal(models.DefaultWorkspaceID, store.SignalKindRuntimeDetected, 32, now, "hst_cursor_interop", "fnd_cursor_interop", 4, store.SignalChangeOpened))
	nextOnV1, errBody := evPoll(t, sV1, token, store.SignalKindRuntimeDetected, nil, v2PollCursor, nil, nil)
	if errBody != nil {
		t.Fatalf("v1 poll with v2 cursor error = %+v", errBody)
	}
	if got := len(asSlice(t, nextOnV1["events"])); got != 1 {
		t.Fatalf("v1 events len = %d, want 1", got)
	}
}

func TestEventCursorCrossPurposeRejection(t *testing.T) {
	t.Parallel()
	sV1, sV2, aV2 := cursorTestServerPair(t)
	payload := cursorMarshaled(t, eventCursor{
		Purpose:     cursorPurpose,
		Version:     cursorVersion,
		WorkspaceID: cursorTestWorkspace,
		Subject:     cursorTestSubject,
		Event:       cursorTestEvent,
		ArgsHash:    cursorTestArgsHash,
		Seq:         17,
	})
	oidc, err := aV2.SealOIDCTx(payload)
	if err != nil {
		t.Fatalf("SealOIDCTx: %v", err)
	}
	if !strings.HasPrefix(oidc, "o2.") {
		t.Fatalf("OIDC ciphertext = %q, want o2. prefix", oidc)
	}
	retagged := "m2." + strings.TrimPrefix(oidc, "o2.")
	for _, server := range []*Server{sV1, sV2} {
		cursorRequireRejected(t, server, oidc)
		cursorRequireRejected(t, server, retagged)
	}
}

func TestEventCursorFailClosedGrammarAndCanonicalEncoding(t *testing.T) {
	t.Parallel()
	sV1, sV2, _ := cursorTestServerPair(t)
	v1, err := sV1.sealEventCursor(cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash, 17)
	if err != nil {
		t.Fatalf("seal v1 cursor: %v", err)
	}
	v2, err := sV2.sealEventCursor(cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash, 17)
	if err != nil {
		t.Fatalf("seal v2 cursor: %v", err)
	}
	if strings.Contains(v1, ".") {
		t.Fatalf("v1 cursor = %q, want dot-free", v1)
	}
	if !strings.HasPrefix(v2, "m2.") {
		t.Fatalf("v2 cursor = %q, want m2. prefix", v2)
	}
	v2Body := strings.TrimPrefix(v2, "m2.")

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"v1 prefixed with m2", "m2." + v1},
		{"v2 with m2 stripped", v2Body},
		{"unknown tag m3", "m3." + v2Body},
		{"legacy tag m1", "m1." + v2Body},
		{"bare m2 tag", "m2."},
		{"extra dot after m2", "m2." + v2Body + ".extra"},
		{"unknown dot pair", "x.y"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, server := range []*Server{sV1, sV2} {
				cursorRequireRejected(t, server, tc.raw)
			}
		})
	}

	v1Trailing := cursorMutateTrailingBits(t, v1)
	v2Trailing := "m2." + cursorMutateTrailingBits(t, v2Body)
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"v1 non-canonical trailing bits", v1Trailing},
		{"v2 non-canonical trailing bits", v2Trailing},
		{"v1 padded", v1 + "="},
		{"v2 padded", v2 + "="},
		{"v1 embedded newline", cursorInsertNewline(v1)},
		{"v2 embedded newline", "m2." + cursorInsertNewline(v2Body)},
		{"v1 leading whitespace", " " + v1},
		{"v1 trailing whitespace", v1 + " "},
		{"v2 leading whitespace before tag", " " + v2},
		{"v2 trailing whitespace", v2 + " "},
		{"v2 leading whitespace in body", "m2. " + v2Body},
		{"v2 trailing whitespace in body", "m2." + v2Body + " "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, server := range []*Server{sV1, sV2} {
				cursorRequireRejected(t, server, tc.raw)
			}
		})
	}
}

func TestEventCursorV2BindingAndPayloadValidation(t *testing.T) {
	t.Parallel()
	_, sV2, aV2 := cursorTestServerPair(t)
	cur, err := sV2.sealEventCursor(cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash, 55)
	if err != nil {
		t.Fatalf("seal v2 cursor: %v", err)
	}
	if seq, err := sV2.openEventCursor(cur, cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash); err != nil || seq != 55 {
		t.Fatalf("open exact v2 cursor = (%d, %v), want (55, nil)", seq, err)
	}
	for _, tc := range []struct {
		name      string
		workspace string
		subject   string
		event     string
		argsHash  string
	}{
		{"workspace", cursorTestWorkspace + "x", cursorTestSubject, cursorTestEvent, cursorTestArgsHash},
		{"subject", cursorTestWorkspace, cursorTestSubject + "x", cursorTestEvent, cursorTestArgsHash},
		{"event", cursorTestWorkspace, cursorTestSubject, cursorTestEvent + "x", cursorTestArgsHash},
		{"args hash", cursorTestWorkspace, cursorTestSubject, cursorTestEvent, cursorTestArgsHash + "x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seq, err := sV2.openEventCursor(cur, tc.workspace, tc.subject, tc.event, tc.argsHash)
			if seq != 0 || !errors.Is(err, errInvalidCursor) {
				t.Fatalf("open mismatched v2 cursor = (%d, %v), want (0, errInvalidCursor)", seq, err)
			}
		})
	}

	valid := eventCursor{
		Purpose:     cursorPurpose,
		Version:     cursorVersion,
		WorkspaceID: cursorTestWorkspace,
		Subject:     cursorTestSubject,
		Event:       cursorTestEvent,
		ArgsHash:    cursorTestArgsHash,
		Seq:         55,
	}
	wrongPurpose := valid
	wrongPurpose.Purpose = "wrong-purpose"
	wrongVersion := valid
	wrongVersion.Version = cursorVersion + 1
	negativeSeq := valid
	negativeSeq.Seq = -1
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"malformed json", []byte("{")},
		{"wrong purpose", cursorMarshaled(t, wrongPurpose)},
		{"wrong version", cursorMarshaled(t, wrongVersion)},
		{"negative seq", cursorMarshaled(t, negativeSeq)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := aV2.SealEventCursor(tc.payload)
			if err != nil {
				t.Fatalf("SealEventCursor: %v", err)
			}
			cursorRequireRejected(t, sV2, sealed)
		})
	}
}
