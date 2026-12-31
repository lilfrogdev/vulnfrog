package audit_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	_ "modernc.org/sqlite"
)

func TestGoldenVectorsAndCheckpoints(t *testing.T) {
	t.Parallel()
	if audit.DomainSeparator != "vulnfrog/audit/v1\x00" {
		t.Fatalf("DomainSeparator = %q", audit.DomainSeparator)
	}
	if audit.GenesisPrevHash != ([32]byte{}) {
		t.Fatalf("GenesisPrevHash = %x, want zero", audit.GenesisPrevHash)
	}

	goldenTime := time.Date(2026, 1, 2, 3, 4, 5, 678999999, time.UTC)
	golden := models.SecurityLogEvent{
		ID:          "aud_golden_001",
		WorkspaceID: "ws_default",
		HostID:      "host_1",
		Hostname:    "web-01",
		Timestamp:   goldenTime,
		Source:      "audit",
		Category:    "policy.update",
		Severity:    models.SeverityHigh,
		Actor:       "admin@example.com",
		SrcIP:       "192.0.2.10",
		Process:     "rest",
		Message:     "policy updated",
		Fields:      map[string]string{"z": "last", "a": "first"},
	}
	const wantPayloadJSON = `{"host_id":"host_1","hostname":"web-01","source":"audit","category":"policy.update","severity":"high","actor":"admin@example.com","src_ip":"192.0.2.10","process":"rest","message":"policy updated","fields":{"a":"first","z":"last"}}`
	const wantPayloadHex = "8acdecdc3f693cb07fd8332021ad65034ab3ce64e0292cbbb8e0456533db8ab2"
	const wantEventTimeMs = int64(1767323045678)
	const wantEntry1Hex = "bcf5f1e5a4c41437ef6d56056aec23e57f989d59eccfb65387084af5464023ef"

	normalized := audit.NormalizeAndScrubEvent(golden, time.Time{})
	if normalized.Timestamp.Nanosecond() != 678000000 || normalized.Timestamp.Location() != time.UTC {
		t.Fatalf("normalized timestamp = %v, want UTC millisecond truncation", normalized.Timestamp)
	}
	if got := normalized.Timestamp.UnixMilli(); got != wantEventTimeMs {
		t.Fatalf("event time ms = %d, want %d", got, wantEventTimeMs)
	}
	canonical, err := audit.CanonicalPayloadJSON(normalized)
	if err != nil {
		t.Fatalf("CanonicalPayloadJSON: %v", err)
	}
	if string(canonical) != wantPayloadJSON {
		t.Fatalf("canonical JSON:\n got %s\nwant %s", canonical, wantPayloadJSON)
	}
	payloadHash, err := audit.ComputePayloadHash(normalized)
	if err != nil {
		t.Fatalf("ComputePayloadHash: %v", err)
	}
	if got := hex.EncodeToString(payloadHash[:]); got != wantPayloadHex {
		t.Fatalf("payload hash = %s, want %s", got, wantPayloadHex)
	}
	entry1 := audit.ComputeEntryHash("ws_default", 1, audit.GenesisPrevHash, normalized.ID, normalized.Timestamp.UnixMilli(), payloadHash)
	if got := hex.EncodeToString(entry1[:]); got != wantEntry1Hex {
		t.Fatalf("entry1 hash = %s, want %s", got, wantEntry1Hex)
	}

	noFields := models.SecurityLogEvent{
		ID:          "aud_golden_002",
		WorkspaceID: "ws_default",
		Hostname:    "server",
		Timestamp:   time.UnixMilli(1767324000123).UTC(),
		Source:      "audit",
		Category:    "auth.login",
		Severity:    models.SeverityInfo,
		Actor:       "alice",
		Process:     "rest",
		Message:     "login ok",
		Fields:      nil,
	}
	emptyFields := noFields
	emptyFields.Fields = map[string]string{}
	const wantPayload2JSON = `{"host_id":"","hostname":"server","source":"audit","category":"auth.login","severity":"info","actor":"alice","src_ip":"","process":"rest","message":"login ok","fields":{}}`
	const wantPayload2Hex = "0fa42eed88718376da57fc714d10fe3d564726e37ff754747e8b886cbd20bce2"
	const wantEntry2Hex = "bf0df9fe0a9696c4d9ee8c2a5f5217adfab6fa23c3f44ecacb56a6144291af0b"
	c2, err := audit.CanonicalPayloadJSON(noFields)
	if err != nil {
		t.Fatalf("CanonicalPayloadJSON nil fields: %v", err)
	}
	if string(c2) != wantPayload2JSON {
		t.Fatalf("nil fields canonical JSON = %s, want %s", c2, wantPayload2JSON)
	}
	c3, err := audit.CanonicalPayloadJSON(emptyFields)
	if err != nil {
		t.Fatalf("CanonicalPayloadJSON empty fields: %v", err)
	}
	if !bytes.Equal(c2, c3) {
		t.Fatalf("nil and empty fields produced different canonical JSON: %s vs %s", c2, c3)
	}
	payloadHash2, _ := audit.ComputePayloadHash(noFields)
	payloadHash3, _ := audit.ComputePayloadHash(emptyFields)
	if payloadHash2 != payloadHash3 || hex.EncodeToString(payloadHash2[:]) != wantPayload2Hex {
		t.Fatalf("payload hash 2 = %x / %x, want %s", payloadHash2, payloadHash3, wantPayload2Hex)
	}
	entry2 := audit.ComputeEntryHash("ws_default", 2, entry1, noFields.ID, noFields.Timestamp.UnixMilli(), payloadHash2)
	if got := hex.EncodeToString(entry2[:]); got != wantEntry2Hex {
		t.Fatalf("entry2 hash = %s, want %s", got, wantEntry2Hex)
	}

	subMsA := golden
	subMsA.Timestamp = time.Date(2026, 1, 2, 3, 4, 5, 678100000, time.UTC)
	subMsB := golden
	subMsB.Timestamp = time.Date(2026, 1, 2, 3, 4, 5, 678900000, time.UTC)
	if !audit.TruncateEventTime(subMsA.Timestamp).Equal(audit.TruncateEventTime(subMsB.Timestamp)) {
		t.Fatalf("sub-ms timestamps did not truncate identically")
	}
	hashA, _ := audit.ComputePayloadHash(audit.NormalizeAndScrubEvent(subMsA, time.Time{}))
	hashB, _ := audit.ComputePayloadHash(audit.NormalizeAndScrubEvent(subMsB, time.Time{}))
	if hashA != hashB {
		t.Fatalf("sub-ms truncation changed payload hash")
	}

	cp := models.AuditCheckpoint{WorkspaceID: "ws_default", Seq: 2, HeadHash: wantEntry2Hex}
	formatted := audit.FormatCheckpoint(cp)
	if formatted != "ws_default:2:"+wantEntry2Hex {
		t.Fatalf("FormatCheckpoint = %q", formatted)
	}
	parsed, err := audit.ParseCheckpoint("  ws_default:2:" + strings.ToUpper(wantEntry2Hex) + " ")
	if err != nil {
		t.Fatalf("ParseCheckpoint full: %v", err)
	}
	if parsed != cp {
		t.Fatalf("ParseCheckpoint round trip = %+v, want %+v", parsed, cp)
	}
	short, err := audit.ParseCheckpoint("2:" + wantEntry2Hex)
	if err != nil {
		t.Fatalf("ParseCheckpoint short: %v", err)
	}
	if short.WorkspaceID != "" || short.Seq != 2 || short.HeadHash != wantEntry2Hex {
		t.Fatalf("ParseCheckpoint short = %+v", short)
	}
	if got := audit.FormatCheckpoint(short); got != "2:"+wantEntry2Hex {
		t.Fatalf("FormatCheckpoint short = %q", got)
	}
	if audit.FormatCheckpoint(models.AuditCheckpoint{Seq: 0, HeadHash: wantEntry2Hex}) != "" ||
		audit.FormatCheckpoint(models.AuditCheckpoint{Seq: 1}) != "" {
		t.Fatalf("FormatCheckpoint should return empty for invalid checkpoint")
	}
	for _, bad := range []string{
		"",
		"1:abc",
		"0:" + wantEntry2Hex,
		"ws::" + wantEntry2Hex,
		"ws:1:" + strings.Repeat("z", 64),
		"a:b:c:" + wantEntry2Hex,
		"1:" + wantEntry2Hex[:63],
		"ws:1:" + wantEntry2Hex[:63],
		"ws:1:" + wantEntry2Hex + "0",
	} {
		if _, err := audit.ParseCheckpoint(bad); err == nil {
			t.Fatalf("ParseCheckpoint(%q) succeeded, want error", bad)
		}
	}
}

func TestNormalizeAndScrubEvent(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 6, 7, 8, 9, 123987654, time.UTC)
	originalFields := map[string]string{
		"env":  "DB_PASSWORD=hunter2",
		"dsn":  "postgres://user:supersecret@db.example/app",
		"safe": "plain-value",
	}
	ev := models.SecurityLogEvent{
		WorkspaceID: models.DefaultWorkspaceID,
		Timestamp:   time.Time{},
		Message:     "login failed token=abc123 password=hunter2",
		Fields:      originalFields,
	}
	out := audit.NormalizeAndScrubEvent(ev, now)
	if !strings.HasPrefix(out.ID, "aud_") {
		t.Fatalf("generated ID = %q, want aud_ prefix", out.ID)
	}
	if out.Source != "audit" {
		t.Fatalf("default source = %q, want audit", out.Source)
	}
	if !out.Timestamp.Equal(audit.TruncateEventTime(now)) {
		t.Fatalf("timestamp = %v, want truncated now", out.Timestamp)
	}
	if strings.Contains(out.Message, "hunter2") || strings.Contains(out.Message, "abc123") {
		t.Fatalf("message not scrubbed: %q", out.Message)
	}
	for k, v := range out.Fields {
		if strings.Contains(v, "hunter2") || strings.Contains(v, "supersecret") {
			t.Fatalf("field %q not scrubbed: %q", k, v)
		}
	}
	if out.Fields["safe"] != "plain-value" {
		t.Fatalf("benign field changed: %q", out.Fields["safe"])
	}
	if originalFields["env"] != "DB_PASSWORD=hunter2" || originalFields["dsn"] != "postgres://user:supersecret@db.example/app" {
		t.Fatalf("caller fields map was mutated")
	}
	empty := audit.NormalizeAndScrubEvent(models.SecurityLogEvent{WorkspaceID: models.DefaultWorkspaceID, Fields: map[string]string{}}, now)
	if empty.Fields != nil {
		t.Fatalf("empty fields should normalize to nil, got %#v", empty.Fields)
	}
	fallback := audit.NormalizeAndScrubEvent(models.SecurityLogEvent{WorkspaceID: models.DefaultWorkspaceID}, time.Time{})
	if fallback.Timestamp.IsZero() {
		t.Fatalf("zero timestamp with zero now was not defaulted")
	}
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func testBaseTime() time.Time {
	return time.Now().UTC().Truncate(time.Millisecond).Add(time.Hour)
}

type testEnv struct {
	dir    string
	dbPath string
	logDir string
	store  *sqlite.SQLiteStore
	clock  *testClock
	ls     logstore.LogStore
	svc    *audit.Service
}

var auditTestDBTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) { return sqlite.Open(path) })

func setupEnv(t *testing.T, clock *testClock) *testEnv {
	t.Helper()
	dir := t.TempDir()
	e := &testEnv{
		dir:    dir,
		logDir: filepath.Join(dir, "logs"),
		clock:  clock,
	}
	st, dbPath := testdb.OpenFile(t, auditTestDBTemplate, "vulnfrog.db", sqlite.Open)
	e.dbPath = dbPath
	e.store = st
	ls, err := logstore.NewParquetStore(e.logDir)
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	e.ls = ls
	e.svc = audit.NewService(audit.ServiceOptions{Store: e.store, LogStore: e.ls, Now: e.clock.Now})
	t.Cleanup(func() { _ = e.ls.Close() })
	return e
}

func (e *testEnv) reopenLogs(t *testing.T) {
	t.Helper()
	if err := e.ls.Close(); err != nil {
		t.Fatalf("close logstore: %v", err)
	}
	ls, err := logstore.NewParquetStore(e.logDir)
	if err != nil {
		t.Fatalf("reopen parquet store: %v", err)
	}
	e.ls = ls
	e.svc = audit.NewService(audit.ServiceOptions{Store: e.store, LogStore: e.ls, Now: e.clock.Now})
}

func mkEvent(id string, ts time.Time, msg string, fields map[string]string) models.SecurityLogEvent {
	return models.SecurityLogEvent{
		ID:          id,
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      "host_1",
		Hostname:    "web-01",
		Timestamp:   ts,
		Source:      "audit",
		Category:    "policy.update",
		Severity:    models.SeverityHigh,
		Actor:       "admin@example.com",
		SrcIP:       "192.0.2.10",
		Process:     "rest",
		Message:     msg,
		Fields:      fields,
	}
}

func mustRecord(t *testing.T, svc *audit.Service, ev models.SecurityLogEvent) *models.GovernanceChainEntry {
	t.Helper()
	entry, err := svc.Record(context.Background(), ev)
	if err != nil {
		t.Fatalf("Record(%s): %v", ev.ID, err)
	}
	if entry == nil {
		t.Fatalf("Record(%s) returned nil entry", ev.ID)
	}
	return entry
}

func mustVerify(t *testing.T, svc *audit.Service, opts audit.VerifyOptions) models.AuditVerifyResult {
	t.Helper()
	res, err := svc.Verify(context.Background(), models.DefaultWorkspaceID, opts)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return res
}

func hasIssue(res models.AuditVerifyResult, kind, eventID string) bool {
	for _, issue := range res.Issues {
		if issue.Kind == kind && (eventID == "" || issue.EventID == eventID) {
			return true
		}
	}
	return false
}

func hasWarning(res models.AuditVerifyResult, substr string) bool {
	for _, w := range res.Warnings {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
}

type testParquetRow struct {
	ID          string `parquet:"id"`
	WorkspaceID string `parquet:"workspace_id"`
	HostID      string `parquet:"host_id"`
	Hostname    string `parquet:"hostname"`
	Timestamp   int64  `parquet:"timestamp"`
	Source      string `parquet:"source"`
	Category    string `parquet:"category"`
	Severity    string `parquet:"severity"`
	Actor       string `parquet:"actor"`
	SrcIP       string `parquet:"src_ip"`
	Process     string `parquet:"process"`
	Message     string `parquet:"message"`
	FieldsJSON  string `parquet:"fields_json"`
}

func rewriteParquet(t *testing.T, logDir string, keepAndMutate func(*testParquetRow) bool) {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(logDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".parquet") || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		t.Fatalf("walk parquet dir: %v", err)
	}
	if len(paths) == 0 {
		t.Fatalf("no parquet files under %s", logDir)
	}
	for _, path := range paths {
		rows, err := parquet.ReadFile[testParquetRow](path)
		if err != nil {
			t.Fatalf("read parquet %s: %v", path, err)
		}
		out := make([]testParquetRow, 0, len(rows))
		for i := range rows {
			if keepAndMutate(&rows[i]) {
				out = append(out, rows[i])
			}
		}
		var buf bytes.Buffer
		writer := parquet.NewGenericWriter[testParquetRow](&buf, parquet.Compression(&parquet.Zstd))
		if len(out) > 0 {
			if _, err := writer.Write(out); err != nil {
				t.Fatalf("write parquet rows: %v", err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("close parquet writer: %v", err)
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".rewrite-*.parquet")
		if err != nil {
			t.Fatalf("create temp parquet: %v", err)
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(buf.Bytes()); err != nil {
			tmp.Close()
			os.Remove(tmpName)
			t.Fatalf("write temp parquet: %v", err)
		}
		if err := tmp.Close(); err != nil {
			os.Remove(tmpName)
			t.Fatalf("close temp parquet: %v", err)
		}
		if err := os.Rename(tmpName, path); err != nil {
			os.Remove(tmpName)
			t.Fatalf("replace parquet: %v", err)
		}
	}
}

func openRawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestRecordAndVerifyValidChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clock := &testClock{t: testBaseTime()}
	e := setupEnv(t, clock)
	base := clock.Now()

	events := []models.SecurityLogEvent{
		mkEvent("aud_1", base, "first", map[string]string{"b": "2", "a": "1"}),
		mkEvent("aud_2", base.Add(time.Millisecond), "second", nil),
		mkEvent("aud_3", base.Add(2*time.Millisecond), "third", map[string]string{"k": "v"}),
	}
	for i, ev := range events {
		entry := mustRecord(t, e.svc, ev)
		if entry.Seq != int64(i+1) {
			t.Fatalf("entry %d seq = %d, want %d", i, entry.Seq, i+1)
		}
		if entry.WorkspaceID != models.DefaultWorkspaceID {
			t.Fatalf("entry workspace = %q", entry.WorkspaceID)
		}
	}
	if _, err := e.svc.Record(ctx, mkEvent("aud_1", base, "conflicting", nil)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("conflicting duplicate Record error = %v, want ErrConflict", err)
	}

	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if !res.Valid || res.Status != models.AuditVerifyStatusValid || res.VerifiedCount != 3 {
		t.Fatalf("valid chain verify = %+v", res)
	}
	if res.HeadSeq != 3 || res.LogDriver != logstore.DriverParquet || len(res.Issues) != 0 {
		t.Fatalf("unexpected verify metadata: %+v", res)
	}
	if res.Checkpoint.WorkspaceID != models.DefaultWorkspaceID || res.Checkpoint.Seq != 3 || len(res.Checkpoint.HeadHash) != 64 {
		t.Fatalf("unexpected exported checkpoint: %+v", res.Checkpoint)
	}

	// An exact replay of an existing audit event is an idempotent duplicate.
	replay := events[0]
	replay.Timestamp = audit.TruncateEventTime(replay.Timestamp)
	if err := e.ls.Append(ctx, models.DefaultWorkspaceID, []models.SecurityLogEvent{replay}); err != nil {
		t.Fatalf("append idempotent replay: %v", err)
	}
	res = mustVerify(t, e.svc, audit.VerifyOptions{})
	if !res.Valid || hasIssue(res, "duplicate_conflict", "") {
		t.Fatalf("idempotent replay should verify cleanly: %+v", res)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := testBaseTime()
	newRecorded := func(t *testing.T) (*testEnv, []models.SecurityLogEvent) {
		clock := &testClock{t: base}
		e := setupEnv(t, clock)
		events := []models.SecurityLogEvent{
			mkEvent("aud_t1", base, "first message", map[string]string{"a": "1"}),
			mkEvent("aud_t2", base.Add(time.Millisecond), "second message", nil),
		}
		for _, ev := range events {
			mustRecord(t, e.svc, ev)
		}
		return e, events
	}

	t.Run("payload tampering in parquet", func(t *testing.T) {
		e, _ := newRecorded(t)
		e.reopenLogs(t)
		rewriteParquet(t, e.logDir, func(row *testParquetRow) bool {
			if row.ID == "aud_t1" {
				row.Message = "tampered message"
			}
			return true
		})
		e.reopenLogs(t)
		res := mustVerify(t, e.svc, audit.VerifyOptions{})
		if res.Valid || res.Status != models.AuditVerifyStatusTampered {
			t.Fatalf("payload tamper verify = %+v", res)
		}
		if !hasIssue(res, "payload_hash_mismatch", "aud_t1") {
			t.Fatalf("expected payload_hash_mismatch, got %+v", res.Issues)
		}
		if res.VerifiedCount != 1 {
			t.Fatalf("verified count = %d, want 1", res.VerifiedCount)
		}
	})

	t.Run("timestamp tampering in parquet", func(t *testing.T) {
		e, _ := newRecorded(t)
		e.reopenLogs(t)
		rewriteParquet(t, e.logDir, func(row *testParquetRow) bool {
			if row.ID == "aud_t1" {
				row.Timestamp += int64(5 * time.Millisecond)
			}
			return true
		})
		e.reopenLogs(t)
		res := mustVerify(t, e.svc, audit.VerifyOptions{})
		if res.Valid || !hasIssue(res, "timestamp_mismatch", "aud_t1") {
			t.Fatalf("timestamp tamper verify = %+v", res)
		}
	})

	t.Run("missing retained event", func(t *testing.T) {
		e, _ := newRecorded(t)
		e.reopenLogs(t)
		rewriteParquet(t, e.logDir, func(row *testParquetRow) bool {
			return row.ID != "aud_t2"
		})
		e.reopenLogs(t)
		res := mustVerify(t, e.svc, audit.VerifyOptions{})
		if res.Valid || !hasIssue(res, "missing_event", "aud_t2") {
			t.Fatalf("missing event verify = %+v", res)
		}
		if res.VerifiedCount != 1 {
			t.Fatalf("verified count = %d, want 1", res.VerifiedCount)
		}
	})

	t.Run("rogue unchained event", func(t *testing.T) {
		e, _ := newRecorded(t)
		rogue := mkEvent("aud_rogue", base.Add(time.Hour), "injected directly into parquet", nil)
		if err := e.ls.Append(ctx, models.DefaultWorkspaceID, []models.SecurityLogEvent{rogue}); err != nil {
			t.Fatalf("append rogue: %v", err)
		}
		res := mustVerify(t, e.svc, audit.VerifyOptions{})
		if res.Valid || !hasIssue(res, "unchained_event", "aud_rogue") {
			t.Fatalf("rogue event verify = %+v", res)
		}
		if res.LegacyUnverifiedCount != 0 {
			t.Fatalf("post-upgrade rogue event counted as legacy: %+v", res)
		}
	})

	t.Run("conflicting duplicate event", func(t *testing.T) {
		e, _ := newRecorded(t)
		dup := mkEvent("aud_t1", base, "changed duplicate", map[string]string{"a": "2"})
		if err := e.ls.Append(ctx, models.DefaultWorkspaceID, []models.SecurityLogEvent{dup}); err != nil {
			t.Fatalf("append duplicate: %v", err)
		}
		res := mustVerify(t, e.svc, audit.VerifyOptions{})
		if res.Valid || !hasIssue(res, "duplicate_conflict", "aud_t1") {
			t.Fatalf("duplicate conflict verify = %+v", res)
		}
	})
}

type failAppendLogStore struct {
	logstore.LogStore
	fail atomic.Bool
}

func (f *failAppendLogStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	if f.fail.Load() {
		return errors.New("simulated parquet outage")
	}
	return f.LogStore.Append(ctx, workspaceID, events)
}

func TestOutboxOutageRecoveryAndDeadLetter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID

	t.Run("outage retains outbox then replays cleanly", func(t *testing.T) {
		base := testBaseTime()
		clock := &testClock{t: base}
		e := setupEnv(t, clock)
		failLS := &failAppendLogStore{LogStore: e.ls}
		failLS.fail.Store(true)
		var wakes atomic.Int64
		svc := audit.NewService(audit.ServiceOptions{
			Store:    e.store,
			LogStore: failLS,
			Now:      clock.Now,
			OnOutboxWake: func() {
				wakes.Add(1)
			},
		})
		ev := mkEvent("aud_outbox_1", base, "during outage", map[string]string{"a": "1"})
		entry, err := svc.Record(ctx, ev)
		if err == nil || entry == nil || entry.Seq != 1 {
			t.Fatalf("Record during outage = (%+v, %v), want entry seq 1 and error", entry, err)
		}
		if wakes.Load() != 1 {
			t.Fatalf("OnOutboxWake calls = %d, want 1", wakes.Load())
		}
		res := mustVerify(t, svc, audit.VerifyOptions{})
		if !res.Valid || res.Status != models.AuditVerifyStatusValid {
			t.Fatalf("verify with pending outbox = %+v", res)
		}
		if res.PendingDeliveryCount != 1 || res.VerifiedCount != 0 || res.DeadLetterCount != 0 {
			t.Fatalf("unexpected counts with pending outbox = %+v", res)
		}
		if !hasWarning(res, "pending") {
			t.Fatalf("expected pending delivery warning, got %v", res.Warnings)
		}

		failLS.fail.Store(false)
		clock.Advance(audit.DefaultRetryBackoff + time.Second)
		items, err := e.store.ClaimPendingDeliveries(ctx, clock.Now(), audit.DefaultLeaseDuration, 10)
		if err != nil || len(items) != 1 {
			t.Fatalf("ClaimPendingDeliveries = (%+v, %v), want 1 item", items, err)
		}
		if items[0].Kind != models.DeliveryKindAudit || items[0].Status != models.DeliveryStatusLeased {
			t.Fatalf("claimed item = %+v", items[0])
		}
		if err := svc.DeliverOutboxItem(ctx, items[0]); err != nil {
			t.Fatalf("DeliverOutboxItem: %v", err)
		}
		if err := e.store.MarkDeliverySucceeded(ctx, items[0].ID, clock.Now()); err != nil {
			t.Fatalf("MarkDeliverySucceeded: %v", err)
		}
		raw := openRawDB(t, e.dbPath)
		var payloadJSON string
		if err := raw.QueryRow(`SELECT payload_json FROM delivery_outbox WHERE id = ?`, items[0].ID).Scan(&payloadJSON); err != nil {
			t.Fatalf("query outbox payload_json: %v", err)
		}
		if payloadJSON != "" {
			t.Fatalf("delivered audit outbox payload_json = %q, want cleared", payloadJSON)
		}
		res = mustVerify(t, svc, audit.VerifyOptions{})
		if !res.Valid || res.PendingDeliveryCount != 0 || res.VerifiedCount != 1 {
			t.Fatalf("verify after replay = %+v", res)
		}
	})

	t.Run("dead letter distinct from tampering", func(t *testing.T) {
		base := testBaseTime()
		clock := &testClock{t: base}
		e := setupEnv(t, clock)
		failLS := &failAppendLogStore{LogStore: e.ls}
		failLS.fail.Store(true)
		svc := audit.NewService(audit.ServiceOptions{Store: e.store, LogStore: failLS, Now: clock.Now})
		if _, err := svc.Record(ctx, mkEvent("aud_dead_1", base, "will dead letter", nil)); err == nil {
			t.Fatalf("Record during outage should return append error")
		}
		deadLettered := false
		for i := 0; i < 10; i++ {
			clock.Advance(audit.DefaultRetryBackoff + time.Second)
			items, err := e.store.ClaimPendingDeliveries(ctx, clock.Now(), audit.DefaultLeaseDuration, 10)
			if err != nil {
				t.Fatalf("ClaimPendingDeliveries: %v", err)
			}
			if len(items) == 0 {
				break
			}
			dead, err := e.store.MarkDeliveryRetryOrDeadLetter(ctx, items[0].ID, "still failing", clock.Now().Add(audit.DefaultRetryBackoff), clock.Now())
			if err != nil {
				t.Fatalf("MarkDeliveryRetryOrDeadLetter: %v", err)
			}
			if dead {
				deadLettered = true
				break
			}
		}
		if !deadLettered {
			t.Fatalf("outbox item was never dead-lettered")
		}
		stats, err := e.store.DeliveryOutboxStats(ctx, ws)
		if err != nil || stats.DeadLetter != 1 {
			t.Fatalf("outbox stats = (%+v, %v), want dead_letter 1", stats, err)
		}
		res := mustVerify(t, svc, audit.VerifyOptions{})
		if !res.Valid || res.Status != models.AuditVerifyStatusValid {
			t.Fatalf("verify with dead letter = %+v", res)
		}
		if res.DeadLetterCount != 1 || res.PendingDeliveryCount != 0 || len(res.Issues) != 0 {
			t.Fatalf("dead letter verify counts = %+v", res)
		}
		if !hasWarning(res, "dead") {
			t.Fatalf("expected dead-letter warning, got %v", res.Warnings)
		}
	})
}

type partialLogStore struct {
	logstore.LogStore
	driver string
}

func (p partialLogStore) Driver() string {
	if p.driver != "" {
		return p.driver
	}
	return p.LogStore.Driver()
}

func (p partialLogStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	res, err := p.LogStore.Query(ctx, workspaceID, q)
	if err == nil {
		res.Partial = true
		res.Warnings = append(res.Warnings, "query mirror incomplete")
	}
	return res, err
}

type truncatingLogStore struct {
	logstore.LogStore
}

func (t truncatingLogStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	res, err := t.LogStore.Query(ctx, workspaceID, q)
	if err == nil {
		res.Truncated = true
		res.NextCursor = ""
	}
	return res, err
}

func TestPartialScanInconclusive(t *testing.T) {
	t.Parallel()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	mustRecord(t, e.svc, mkEvent("aud_p1", base, "one", nil))
	mustRecord(t, e.svc, mkEvent("aud_p2", base.Add(time.Millisecond), "two", nil))

	partialSvc := audit.NewService(audit.ServiceOptions{
		Store:    e.store,
		LogStore: partialLogStore{LogStore: e.ls},
		Now:      clock.Now,
	})
	res := mustVerify(t, partialSvc, audit.VerifyOptions{})
	if res.Status != models.AuditVerifyStatusInconclusive || res.Valid || !res.Inconclusive {
		t.Fatalf("partial verify = %+v", res)
	}
	if len(res.Issues) != 0 {
		t.Fatalf("partial scan without tampering should have no issues: %+v", res.Issues)
	}
	if !hasWarning(res, "query mirror incomplete") {
		t.Fatalf("partial warnings = %v", res.Warnings)
	}

	truncSvc := audit.NewService(audit.ServiceOptions{
		Store:    e.store,
		LogStore: truncatingLogStore{LogStore: e.ls},
		Now:      clock.Now,
	})
	res = mustVerify(t, truncSvc, audit.VerifyOptions{})
	if res.Status != models.AuditVerifyStatusInconclusive || res.Valid || !res.Inconclusive {
		t.Fatalf("truncated verify = %+v", res)
	}
	if !hasWarning(res, "truncated") {
		t.Fatalf("truncated warning missing: %v", res.Warnings)
	}
}

func TestPruningBoundaries(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	ev1 := mkEvent("aud_prune_1", base, "prunable", nil)
	ev2 := mkEvent("aud_prune_2", base.Add(10*time.Millisecond), "retained", nil)
	ev3 := mkEvent("aud_prune_3", base.Add(20*time.Millisecond), "retained too", nil)
	mustRecord(t, e.svc, ev1)
	mustRecord(t, e.svc, ev2)
	mustRecord(t, e.svc, ev3)

	boundary := base.Add(5 * time.Millisecond)
	if err := e.svc.RecordPruneBoundary(ctx, models.DefaultWorkspaceID, boundary); err != nil {
		t.Fatalf("RecordPruneBoundary: %v", err)
	}
	snap, err := e.store.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snap.Meta.PrunedBeforeMs != boundary.UnixMilli() || snap.Meta.PrunedThroughSeq != 1 {
		t.Fatalf("prune meta = %+v", snap.Meta)
	}

	e.reopenLogs(t)
	rewriteParquet(t, e.logDir, func(row *testParquetRow) bool { return row.ID != ev1.ID })
	e.reopenLogs(t)
	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if !res.Valid || res.Status != models.AuditVerifyStatusValid {
		t.Fatalf("verify after pruning = %+v", res)
	}
	if res.PrunedCount != 1 || res.VerifiedCount != 2 || len(res.Issues) != 0 {
		t.Fatalf("pruned counts = %+v", res)
	}
	if res.PrunedBefore == nil || !res.PrunedBefore.Equal(boundary) {
		t.Fatalf("PrunedBefore = %v, want %v", res.PrunedBefore, boundary)
	}

	// Deleting a retained event after the prune boundary must be treated as tampering.
	e.reopenLogs(t)
	rewriteParquet(t, e.logDir, func(row *testParquetRow) bool { return row.ID != ev2.ID })
	e.reopenLogs(t)
	res = mustVerify(t, e.svc, audit.VerifyOptions{})
	if res.Valid || !hasIssue(res, "missing_event", ev2.ID) {
		t.Fatalf("verify after deleting retained event = %+v", res)
	}
	if res.PrunedCount != 1 {
		t.Fatalf("pruned count should stay 1, got %d", res.PrunedCount)
	}
}

func TestLegacyEventsOnUpgrade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vulnfrog.db")
	logDir := filepath.Join(dir, "logs")

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("initial sqlite.Open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close initial sqlite: %v", err)
	}
	raw := openRawDB(t, dbPath)
	for _, stmt := range []string{
		`DROP TABLE IF EXISTS auth_sessions`,
		`DROP INDEX IF EXISTS idx_oauth_clients_dynamic_created`,
		`DROP INDEX IF EXISTS idx_oauth_auth_codes_client`,
		`DROP INDEX IF EXISTS idx_oauth_device_codes_client`,
		`DROP INDEX IF EXISTS idx_oauth_tokens_client`,
		`ALTER TABLE oauth_clients DROP COLUMN is_dynamic`,
		`DROP TABLE IF EXISTS webhooks`,
		`DROP TABLE IF EXISTS webhook_deliveries`,
		`DROP TABLE IF EXISTS case_external_links`,
		`CREATE TABLE IF NOT EXISTS alert_channels (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, min_severity TEXT NOT NULL DEFAULT 'high', cooldown_minutes INTEGER NOT NULL DEFAULT 30, config_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS agent_wakeups (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, target_type TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, min_severity TEXT NOT NULL DEFAULT 'high', events_json TEXT NOT NULL DEFAULT '[]', cooldown_minutes INTEGER NOT NULL DEFAULT 30, max_per_hour INTEGER NOT NULL DEFAULT 10, include_mcp_token INTEGER NOT NULL DEFAULT 0, repeat_mode TEXT NOT NULL DEFAULT 'cooldown', config_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`DROP TABLE IF EXISTS mcp_signals`,
		`DROP TABLE IF EXISTS mcp_signal_heads`,
		`DROP TABLE IF EXISTS governance_chain`,
		`DROP TABLE IF EXISTS governance_chain_meta`,
		`DROP TABLE IF EXISTS governance_chain_dead_letters`,
		`DROP INDEX IF EXISTS idx_hosts_case_pending`,
		`DROP INDEX IF EXISTS idx_oauth_tokens_case_active`,
		`DROP INDEX IF EXISTS idx_snapshot_evidence_meta_host`,
		`DROP INDEX IF EXISTS idx_case_proofs_ws_verified`,
		`DROP INDEX IF EXISTS idx_delivery_outbox_ws_kind_dedupe`,
		`DROP TABLE IF EXISTS case_proofs`,
		`DROP TABLE IF EXISTS case_changes`,
		`DROP TABLE IF EXISTS case_findings`,
		`DROP TABLE IF EXISTS cases`,
		`DROP TABLE IF EXISTS maintenance_windows`,
		`DROP TABLE IF EXISTS snapshot_evidence_meta`,
		`ALTER TABLE oauth_tokens DROP COLUMN case_id`,
		`ALTER TABLE oauth_tokens DROP COLUMN wakeup_id`,
		`ALTER TABLE oauth_tokens DROP COLUMN wakeup_updated_at`,
		`ALTER TABLE oauth_tokens DROP COLUMN wakeup_binding_hash`,
		`ALTER TABLE oauth_tokens DROP COLUMN resource`,
		`ALTER TABLE hosts DROP COLUMN case_generation`,
		`ALTER TABLE hosts DROP COLUMN case_pending`,
		`ALTER TABLE hosts DROP COLUMN verification_snapshot_id`,
		`ALTER TABLE hosts DROP COLUMN verification_case_gen`,
		`ALTER TABLE hosts DROP COLUMN evidence_epoch`,
		`DROP TRIGGER IF EXISTS trg_hosts_agent_token_cross_slot_insert`,
		`DROP TRIGGER IF EXISTS trg_hosts_agent_token_cross_slot_update`,
		`DROP INDEX IF EXISTS ux_hosts_previous_agent_token`,
		`ALTER TABLE hosts DROP COLUMN previous_agent_token_expires_at`,
		`ALTER TABLE hosts DROP COLUMN previous_agent_token_hash`,
		`ALTER TABLE hosts DROP COLUMN agent_token_generation`,
		`DELETE FROM schema_migrations WHERE version >= 16`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("downgrade v16 stmt %q: %v", stmt, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}

	ls, err := logstore.NewParquetStore(logDir)
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	legacyTime := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	legacyEv := mkEvent("aud_legacy_1", legacyTime, "pre-upgrade audit", nil)
	if err := ls.Append(ctx, models.DefaultWorkspaceID, []models.SecurityLogEvent{legacyEv}); err != nil {
		t.Fatalf("append legacy event: %v", err)
	}

	upgraded, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("upgrade sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = upgraded.Close() })
	snap, err := upgraded.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("snapshot after upgrade: %v", err)
	}
	if snap.Meta.ChainEnabledAtMs <= legacyEv.Timestamp.UnixMilli() {
		t.Fatalf("chain_enabled_at_ms = %d, legacy ts = %d", snap.Meta.ChainEnabledAtMs, legacyEv.Timestamp.UnixMilli())
	}

	svc := audit.NewService(audit.ServiceOptions{Store: upgraded, LogStore: ls, Now: time.Now})
	res := mustVerify(t, svc, audit.VerifyOptions{})
	if !res.Valid || res.Status != models.AuditVerifyStatusValid {
		t.Fatalf("verify after upgrade = %+v", res)
	}
	if res.LegacyUnverifiedCount != 1 || res.VerifiedCount != 0 || len(res.Issues) != 0 {
		t.Fatalf("legacy counts = %+v", res)
	}
	if res.ChainEnabledAt == nil || !hasWarning(res, "pre-upgrade") {
		t.Fatalf("legacy warning/chain enabled metadata missing: %+v", res)
	}

	rogueTime := time.Now().UTC().Add(time.Hour).Truncate(time.Millisecond)
	if rogueTime.UnixMilli() < snap.Meta.ChainEnabledAtMs {
		t.Fatalf("test rogue timestamp precedes chain enable time")
	}
	rogue := mkEvent("aud_legacy_rogue", rogueTime, "post-upgrade unchained", nil)
	if err := ls.Append(ctx, models.DefaultWorkspaceID, []models.SecurityLogEvent{rogue}); err != nil {
		t.Fatalf("append rogue: %v", err)
	}
	res = mustVerify(t, svc, audit.VerifyOptions{})
	if res.Valid || !hasIssue(res, "unchained_event", rogue.ID) {
		t.Fatalf("post-upgrade rogue verify = %+v", res)
	}
	if res.LegacyUnverifiedCount != 1 {
		t.Fatalf("legacy count changed: %+v", res)
	}
}

func TestExternalCheckpointAnchoring(t *testing.T) {
	t.Parallel()
	base := testBaseTime()

	t.Run("valid checkpoint matches", func(t *testing.T) {
		clock := &testClock{t: base}
		e := setupEnv(t, clock)
		for i := 0; i < 3; i++ {
			mustRecord(t, e.svc, mkEvent(fmt.Sprintf("aud_cp_%d", i+1), base.Add(time.Duration(i)*time.Millisecond), "event", nil))
		}
		res := mustVerify(t, e.svc, audit.VerifyOptions{})
		cp := res.Checkpoint
		formatted := audit.FormatCheckpoint(cp)
		if !strings.HasPrefix(formatted, models.DefaultWorkspaceID+":3:") {
			t.Fatalf("formatted checkpoint = %q", formatted)
		}
		parsed, err := audit.ParseCheckpoint(formatted)
		if err != nil {
			t.Fatalf("ParseCheckpoint: %v", err)
		}
		res = mustVerify(t, e.svc, audit.VerifyOptions{Checkpoint: &parsed})
		if !res.Valid || res.CheckpointVerified == nil || !*res.CheckpointVerified || len(res.Issues) != 0 {
			t.Fatalf("checkpoint verify = %+v", res)
		}
		short := models.AuditCheckpoint{Seq: parsed.Seq, HeadHash: parsed.HeadHash}
		res = mustVerify(t, e.svc, audit.VerifyOptions{Checkpoint: &short})
		if !res.Valid || res.CheckpointVerified == nil || !*res.CheckpointVerified {
			t.Fatalf("short checkpoint verify = %+v", res)
		}
	})

	t.Run("tail truncation detected", func(t *testing.T) {
		clockA := &testClock{t: base}
		eA := setupEnv(t, clockA)
		for i := 0; i < 3; i++ {
			mustRecord(t, eA.svc, mkEvent(fmt.Sprintf("aud_cp_%d", i+1), base.Add(time.Duration(i)*time.Millisecond), "event", nil))
		}
		cp := mustVerify(t, eA.svc, audit.VerifyOptions{}).Checkpoint

		clockB := &testClock{t: base}
		eB := setupEnv(t, clockB)
		for i := 0; i < 2; i++ {
			mustRecord(t, eB.svc, mkEvent(fmt.Sprintf("aud_cp_%d", i+1), base.Add(time.Duration(i)*time.Millisecond), "event", nil))
		}
		res := mustVerify(t, eB.svc, audit.VerifyOptions{Checkpoint: &cp})
		if res.Valid || !hasIssue(res, "checkpoint_truncated", "") {
			t.Fatalf("truncated checkpoint verify = %+v", res)
		}
		if res.CheckpointVerified == nil || *res.CheckpointVerified {
			t.Fatalf("checkpoint_verified = %v, want false", res.CheckpointVerified)
		}
	})

	t.Run("history fork detected", func(t *testing.T) {
		clockA := &testClock{t: base}
		eA := setupEnv(t, clockA)
		mustRecord(t, eA.svc, mkEvent("aud_cp_1", base, "event one", nil))
		mustRecord(t, eA.svc, mkEvent("aud_cp_2", base.Add(time.Millisecond), "event two", nil))
		cp := mustVerify(t, eA.svc, audit.VerifyOptions{}).Checkpoint
		if cp.Seq != 2 {
			t.Fatalf("checkpoint seq = %d", cp.Seq)
		}

		clockB := &testClock{t: base}
		eB := setupEnv(t, clockB)
		mustRecord(t, eB.svc, mkEvent("aud_cp_1", base, "event one", nil))
		mustRecord(t, eB.svc, mkEvent("aud_cp_2", base.Add(time.Millisecond), "forked event two", nil))
		res := mustVerify(t, eB.svc, audit.VerifyOptions{Checkpoint: &cp})
		if res.Valid || !hasIssue(res, "checkpoint_hash_mismatch", "") {
			t.Fatalf("forked checkpoint verify = %+v", res)
		}
		if res.CheckpointVerified == nil || *res.CheckpointVerified {
			t.Fatalf("checkpoint_verified = %v, want false", res.CheckpointVerified)
		}
	})

	t.Run("workspace mismatch detected", func(t *testing.T) {
		clock := &testClock{t: base}
		e := setupEnv(t, clock)
		mustRecord(t, e.svc, mkEvent("aud_cp_1", base, "event one", nil))
		cp := mustVerify(t, e.svc, audit.VerifyOptions{}).Checkpoint
		cp.WorkspaceID = "ws_other"
		res := mustVerify(t, e.svc, audit.VerifyOptions{Checkpoint: &cp})
		if res.Valid || !hasIssue(res, "checkpoint_workspace_mismatch", "") {
			t.Fatalf("workspace mismatch verify = %+v", res)
		}
	})
}

func TestConcurrentWritersAndVerifier(t *testing.T) {
	ctx := context.Background()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	const writers = 24
	const verifiers = 6

	var wg sync.WaitGroup
	errCh := make(chan error, writers+verifiers*4)
	for i := 0; i < writers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			ev := mkEvent(fmt.Sprintf("aud_conc_%02d", i), base.Add(time.Duration(i)*time.Millisecond), fmt.Sprintf("concurrent %d", i), map[string]string{"i": fmt.Sprint(i)})
			entry, err := e.svc.Record(ctx, ev)
			if err != nil {
				errCh <- fmt.Errorf("Record %d: %w", i, err)
				return
			}
			if entry == nil || entry.Seq < 1 {
				errCh <- fmt.Errorf("Record %d returned invalid entry %+v", i, entry)
			}
		}()
	}
	for v := 0; v < verifiers; v++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			for iter := 0; iter < 4; iter++ {
				res, err := e.svc.Verify(ctx, models.DefaultWorkspaceID, audit.VerifyOptions{})
				if err != nil {
					errCh <- fmt.Errorf("Verify v%d iter%d: %w", v, iter, err)
					return
				}
				if !res.Valid || len(res.Issues) != 0 || res.Status != models.AuditVerifyStatusValid {
					errCh <- fmt.Errorf("Verify v%d iter%d invalid: %+v", v, iter, res)
					return
				}
			}
		}(v)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if !res.Valid || res.HeadSeq != writers || res.VerifiedCount != writers || len(res.Issues) != 0 {
		t.Fatalf("final verify after concurrent writes = %+v", res)
	}
}

func TestOutboxPayloadDigestMismatchRejected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	mustRecord(t, e.svc, mkEvent("aud_digest_1", base, "original", nil))
	ev := mkEvent("aud_digest_2", base.Add(time.Millisecond), "second", nil)
	payload, err := json.Marshal(map[string]any{
		"id":           ev.ID,
		"host_id":      ev.HostID,
		"hostname":     ev.Hostname,
		"timestamp_ms": ev.Timestamp.UnixMilli(),
		"source":       ev.Source,
		"category":     ev.Category,
		"severity":     ev.Severity,
		"actor":        ev.Actor,
		"src_ip":       ev.SrcIP,
		"process":      ev.Process,
		"message":      "tampered outbox payload",
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if _, err := e.store.AppendGovernanceAudit(ctx, store.GovernanceAuditAppendParams{
		WorkspaceID:   models.DefaultWorkspaceID,
		EventID:       ev.ID,
		EventTimeMs:   ev.Timestamp.UnixMilli(),
		PayloadHash:   [32]byte{},
		OutboxID:      "dlv_digest_test",
		PayloadJSON:   string(payload),
		LeaseDuration: audit.DefaultLeaseDuration,
		Now:           clock.Now(),
	}); err != nil {
		t.Fatalf("AppendGovernanceAudit: %v", err)
	}
	err = e.svc.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
		ID:          "dlv_digest_test",
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        models.DeliveryKindAudit,
		DedupeKey:   "audit:" + ev.ID,
		PayloadJSON: string(payload),
	})
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("DeliverOutboxItem error = %v, want digest mismatch", err)
	}
}

type omittingLogStore struct {
	logstore.LogStore
	omitID string
}

func (o omittingLogStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	res, err := o.LogStore.Query(ctx, workspaceID, q)
	if err != nil {
		return res, err
	}
	kept := make([]models.SecurityLogEvent, 0, len(res.Events))
	for _, ev := range res.Events {
		if ev.ID != o.omitID {
			kept = append(kept, ev)
		}
	}
	res.Events = kept
	res.Partial = true
	res.Warnings = append(res.Warnings, "partial mirror omitted event")
	return res, nil
}

func TestVerifyPartialScanOmittedEventIsInconclusive(t *testing.T) {
	t.Parallel()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	mustRecord(t, e.svc, mkEvent("aud_partial_1", base, "one", nil))
	mustRecord(t, e.svc, mkEvent("aud_partial_2", base.Add(time.Millisecond), "two", nil))

	svc := audit.NewService(audit.ServiceOptions{
		Store:    e.store,
		LogStore: omittingLogStore{LogStore: e.ls, omitID: "aud_partial_2"},
		Now:      clock.Now,
	})
	res := mustVerify(t, svc, audit.VerifyOptions{})
	if res.Valid || !res.Inconclusive || res.Status != models.AuditVerifyStatusInconclusive {
		t.Fatalf("partial scan with omitted event = %+v, want inconclusive", res)
	}
	if len(res.Issues) != 0 {
		t.Fatalf("partial scan must suppress missing_event issues, got %+v", res.Issues)
	}
}

func TestVerifyDetectsWorkspaceIDTamper(t *testing.T) {
	t.Parallel()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	mustRecord(t, e.svc, mkEvent("aud_ws_tamper", base, "original", nil))
	e.reopenLogs(t)
	rewriteParquet(t, e.logDir, func(row *testParquetRow) bool {
		if row.ID == "aud_ws_tamper" {
			row.WorkspaceID = "ws_attacker"
		}
		return true
	})
	e.reopenLogs(t)
	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if res.Valid || res.Status != models.AuditVerifyStatusTampered {
		t.Fatalf("workspace tamper verify = %+v", res)
	}
	if !hasIssue(res, "workspace_mismatch", "aud_ws_tamper") {
		t.Fatalf("expected workspace_mismatch, got %+v", res.Issues)
	}
	if res.VerifiedCount != 0 {
		t.Fatalf("tampered workspace event counted as verified: %+v", res)
	}
}

func TestVerifyConflictingDuplicateSurvivesCompaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	ev := mkEvent("aud_compaction_dup", base, "original", map[string]string{"a": "1"})
	mustRecord(t, e.svc, ev)
	dup := mkEvent("aud_compaction_dup", base, "conflicting duplicate", map[string]string{"a": "2"})
	if err := e.ls.Append(ctx, models.DefaultWorkspaceID, []models.SecurityLogEvent{dup}); err != nil {
		t.Fatalf("append conflicting duplicate: %v", err)
	}
	pq, ok := e.ls.(*logstore.ParquetStore)
	if !ok {
		t.Fatalf("log store is %T, want *logstore.ParquetStore", e.ls)
	}
	if _, err := pq.CompactWorkspace(ctx, models.DefaultWorkspaceID, 2); err != nil {
		t.Fatalf("CompactWorkspace: %v", err)
	}
	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if res.Valid || res.Status != models.AuditVerifyStatusTampered {
		t.Fatalf("compacted duplicate verify = %+v", res)
	}
	if !hasIssue(res, "duplicate_conflict", "aud_compaction_dup") {
		t.Fatalf("expected duplicate_conflict after compaction, got %+v", res.Issues)
	}
}

func TestFencedOutboxAttemptsProtectNewerLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	failLS := &failAppendLogStore{LogStore: e.ls}
	failLS.fail.Store(true)
	svc := audit.NewService(audit.ServiceOptions{Store: e.store, LogStore: failLS, Now: clock.Now})
	if _, err := svc.Record(ctx, mkEvent("aud_fenced_1", base, "outage", nil)); err == nil {
		t.Fatalf("Record during outage should return append error")
	}
	clock.Advance(audit.DefaultRetryBackoff + time.Second)
	items, err := e.store.ClaimPendingDeliveries(ctx, clock.Now(), audit.DefaultLeaseDuration, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("ClaimPendingDeliveries = (%+v, %v), want 1", items, err)
	}
	item := items[0]
	if item.Attempts != 2 {
		t.Fatalf("claimed attempts = %d, want 2", item.Attempts)
	}
	if _, err := e.store.MarkDeliveryRetryOrDeadLetterFenced(ctx, item.ID, 1, "stale worker failure", clock.Now().Add(time.Minute), clock.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale fenced failure error = %v, want ErrNotFound", err)
	}
	raw := openRawDB(t, e.dbPath)
	var status, lastError, payloadJSON string
	var attempts int
	if err := raw.QueryRow(`SELECT status, last_error, payload_json, attempts FROM delivery_outbox WHERE id = ?`, item.ID).Scan(&status, &lastError, &payloadJSON, &attempts); err != nil {
		t.Fatalf("query outbox: %v", err)
	}
	if status != "leased" || attempts != 2 || lastError == "stale worker failure" || payloadJSON == "" {
		t.Fatalf("stale fence clobbered newer lease: status=%q attempts=%d last_error=%q payload_len=%d", status, attempts, lastError, len(payloadJSON))
	}
	clock.Advance(30 * time.Second)
	if err := e.store.MarkDeliverySucceededFenced(ctx, item.ID, 1, clock.Now()); err != nil {
		t.Fatalf("MarkDeliverySucceededFenced stale slow success: %v", err)
	}
	if err := raw.QueryRow(`SELECT status, payload_json FROM delivery_outbox WHERE id = ?`, item.ID).Scan(&status, &payloadJSON); err != nil {
		t.Fatalf("query delivered outbox: %v", err)
	}
	if status != "delivered" || payloadJSON != "" {
		t.Fatalf("confirmed success did not clear payload: status=%q payload_len=%d", status, len(payloadJSON))
	}
}

func TestCanceledRequestContextStillCommitsChainAndOutbox(t *testing.T) {
	t.Parallel()
	base := testBaseTime()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("outage path persists chain and outbox intent", func(t *testing.T) {
		clock := &testClock{t: base}
		e := setupEnv(t, clock)
		failLS := &failAppendLogStore{LogStore: e.ls}
		failLS.fail.Store(true)
		svc := audit.NewService(audit.ServiceOptions{Store: e.store, LogStore: failLS, Now: clock.Now})
		entry, err := svc.Record(ctx, mkEvent("aud_cancel_outage", base, "outage", nil))
		if err == nil || entry == nil || entry.Seq != 1 {
			t.Fatalf("Record with canceled ctx during outage = (%+v, %v), want entry seq 1 and error", entry, err)
		}
		snap, err := e.store.GetGovernanceChainSnapshot(context.Background(), models.DefaultWorkspaceID)
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		if snap.HeadSeq != 1 || snap.ActiveOutbox["aud_cancel_outage"] == "" {
			t.Fatalf("chain/outbox not durably committed with canceled ctx: %+v", snap)
		}
		raw := openRawDB(t, e.dbPath)
		var payloadJSON string
		if err := raw.QueryRow(`SELECT payload_json FROM delivery_outbox WHERE kind = 'audit'`).Scan(&payloadJSON); err != nil {
			t.Fatalf("query outbox: %v", err)
		}
		if payloadJSON == "" {
			t.Fatalf("outbox intent payload was not persisted")
		}
	})

	t.Run("success path commits event", func(t *testing.T) {
		clock := &testClock{t: base}
		e := setupEnv(t, clock)
		entry, err := e.svc.Record(ctx, mkEvent("aud_cancel_success", base, "success", nil))
		if err != nil || entry == nil || entry.Seq != 1 {
			t.Fatalf("Record with canceled ctx = (%+v, %v), want entry seq 1", entry, err)
		}
		res := mustVerify(t, e.svc, audit.VerifyOptions{})
		if !res.Valid || res.VerifiedCount != 1 {
			t.Fatalf("verify after canceled-ctx success = %+v", res)
		}
	})
}

func TestOutboxReplayValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	makePayload := func(eventID string, timestampMs int64) string {
		payload, err := json.Marshal(map[string]any{
			"id":           eventID,
			"timestamp_ms": timestampMs,
			"source":       "audit",
			"category":     "policy.update",
			"severity":     models.SeverityHigh,
			"actor":        "admin@example.com",
			"process":      "rest",
			"message":      "replayed",
		})
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		return string(payload)
	}

	err := e.svc.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
		ID:          "dlv_bad_dedupe",
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        models.DeliveryKindAudit,
		DedupeKey:   "audit:aud_other",
		PayloadJSON: makePayload("aud_replay_1", base.UnixMilli()),
	})
	if err == nil || !strings.Contains(err.Error(), "does not match dedupe key") {
		t.Fatalf("mismatched dedupe key error = %v", err)
	}

	err = e.svc.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
		ID:          "dlv_unchained",
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        models.DeliveryKindAudit,
		DedupeKey:   "audit:aud_unchained_item",
		PayloadJSON: makePayload("aud_unchained_item", base.UnixMilli()),
	})
	if err == nil || !strings.Contains(err.Error(), "no matching governance chain entry") {
		t.Fatalf("unchained outbox replay error = %v", err)
	}

	err = e.svc.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
		ID:          "dlv_empty_dedupe",
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        models.DeliveryKindAudit,
		DedupeKey:   "",
		PayloadJSON: makePayload("aud_replay_dedupe", base.UnixMilli()),
	})
	if err == nil || !strings.Contains(err.Error(), "does not match dedupe key") {
		t.Fatalf("empty dedupe key error = %v", err)
	}

	zeroPayload, err := json.Marshal(map[string]any{
		"id":       "aud_replay_zero_ts",
		"source":   "audit",
		"category": "policy.update",
		"severity": models.SeverityHigh,
		"actor":    "admin@example.com",
		"process":  "rest",
		"message":  "replayed zero timestamp",
	})
	if err != nil {
		t.Fatalf("marshal zero timestamp payload: %v", err)
	}
	err = e.svc.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
		ID:          "dlv_zero_ts",
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        models.DeliveryKindAudit,
		DedupeKey:   "audit:aud_replay_zero_ts",
		PayloadJSON: string(zeroPayload),
		CreatedAt:   base,
	})
	if err == nil || !strings.Contains(err.Error(), "no matching governance chain entry") {
		t.Fatalf("zero timestamp legacy replay error = %v", err)
	}

	err = e.svc.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
		ID:          "dlv_zero_created_at",
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        models.DeliveryKindAudit,
		DedupeKey:   "audit:aud_replay_zero_created",
		PayloadJSON: makePayload("aud_replay_zero_created", 0),
	})
	if err == nil || !strings.Contains(err.Error(), "no matching governance chain entry") {
		t.Fatalf("zero created_at legacy replay error = %v", err)
	}

	err = e.svc.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
		ID:          "dlv_empty_id",
		WorkspaceID: models.DefaultWorkspaceID,
		Kind:        models.DeliveryKindAudit,
		PayloadJSON: makePayload("", base.UnixMilli()),
	})
	if err == nil || !strings.Contains(err.Error(), "missing event id") {
		t.Fatalf("empty payload id error = %v", err)
	}
}

func TestActorAndProcessScrubbedBeforeHashAndPersistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	ev := mkEvent("aud_actor_secret", base, "message", nil)
	ev.Actor = "DB_PASSWORD=hunter2"
	ev.Process = "rest token=procsecret"
	mustRecord(t, e.svc, ev)

	normalized := audit.NormalizeAndScrubEvent(ev, clock.Now())
	if strings.Contains(normalized.Actor, "hunter2") || strings.Contains(normalized.Process, "procsecret") {
		t.Fatalf("actor/process not scrubbed before hashing: %+v", normalized)
	}
	q, err := e.ls.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 10})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(q.Events) != 1 {
		t.Fatalf("query returned %d events, want 1", len(q.Events))
	}
	persisted := q.Events[0]
	if strings.Contains(persisted.Actor, "hunter2") || strings.Contains(persisted.Process, "procsecret") {
		t.Fatalf("persisted actor/process leaked secret: actor=%q process=%q", persisted.Actor, persisted.Process)
	}
	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if !res.Valid || res.VerifiedCount != 1 {
		t.Fatalf("verify with scrubbed actor/process = %+v", res)
	}
}

func TestPruneLogsExplicitCutoffRecordsBoundary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	clock := &testClock{t: now}
	e := setupEnv(t, clock)
	oldTS := now.AddDate(0, 0, -10).Truncate(time.Millisecond)
	retainedTS := now.Add(-time.Minute).Truncate(time.Millisecond)
	mustRecord(t, e.svc, mkEvent("aud_prune_old", oldTS, "old", nil))
	mustRecord(t, e.svc, mkEvent("aud_prune_kept", retainedTS, "kept", nil))

	deleted, err := e.svc.PruneLogs(ctx, 5)
	if err != nil || deleted == 0 {
		t.Fatalf("PruneLogs = (%d, %v), want deleted > 0", deleted, err)
	}
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -5)
	snap, err := e.store.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("snapshot after prune: %v", err)
	}
	if snap.Meta.PrunedBeforeMs != cutoff.UnixMilli() {
		t.Fatalf("pruned_before_ms = %d, want %d", snap.Meta.PrunedBeforeMs, cutoff.UnixMilli())
	}
	if snap.Meta.PrunedThroughSeq < 1 {
		t.Fatalf("pruned_through_seq = %d, want >= 1", snap.Meta.PrunedThroughSeq)
	}
	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if !res.Valid || res.PrunedCount != 1 || res.VerifiedCount != 1 || len(res.Issues) != 0 {
		t.Fatalf("verify after PruneLogs = %+v", res)
	}
}

func TestPruneLogsRecordsBoundaryForLogOnlyWorkspace(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	e := setupEnv(t, &testClock{t: now})
	ctx := t.Context()
	ev := mkEvent("log_only", now.AddDate(0, 0, -10), "old", nil)
	ev.WorkspaceID = "ws_log_only"
	if err := e.ls.Append(ctx, ev.WorkspaceID, []models.SecurityLogEvent{ev}); err != nil {
		t.Fatal(err)
	}
	if deleted, err := e.svc.PruneLogs(ctx, 5); err != nil || deleted == 0 {
		t.Fatalf("prune log-only workspace: deleted=%d err=%v", deleted, err)
	}
	snap, err := e.store.GetGovernanceChainSnapshot(ctx, ev.WorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -5)
	if snap.Meta.PruneActive || snap.Meta.PrunedBeforeMs != cutoff.UnixMilli() {
		t.Fatalf("log-only workspace boundary: %+v", snap.Meta)
	}
}

func TestPruneLogsS3ProtectedPartition(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	st, err := logstore.NewS3ParquetStore(t.TempDir(), logstore.S3Config{
		ReconcileInterval: -1,
		Endpoint:          srv.URL,
		Region:            "us-east-1",
		Bucket:            "vuln-logs",
		Prefix:            "tenant",
		AccessKey:         "AKIDTEST",
		SecretKey:         "SECRETTEST",
	})
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC().Truncate(time.Second)
	clock := &testClock{t: now}
	e := setupEnv(t, clock)
	svc := audit.NewService(audit.ServiceOptions{Store: e.store, LogStore: st, Now: clock.Now})
	oldTS := now.AddDate(0, 0, -10).Truncate(time.Millisecond)
	mustRecord(t, svc, mkEvent("aud_s3_protected", oldTS, "unuploaded old event", nil))

	deleted, err := svc.PruneLogs(ctx, 5)
	if err != nil || deleted != 0 {
		t.Fatalf("PruneLogs protected S3 partition = (%d, %v), want (0, nil)", deleted, err)
	}
	q, err := st.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 10})
	if err != nil || len(q.Events) != 1 {
		t.Fatalf("protected partition query = (%d events, %v), want 1 event", len(q.Events), err)
	}
	res := mustVerify(t, svc, audit.VerifyOptions{})
	if !res.Valid || res.VerifiedCount != 1 || len(res.Issues) != 0 {
		t.Fatalf("verify after protected prune = %+v", res)
	}
}

func TestLegacySubMsDuplicateNotConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vulnfrog.db")
	logDir := filepath.Join(dir, "logs")

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("initial sqlite.Open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close initial sqlite: %v", err)
	}
	raw := openRawDB(t, dbPath)
	for _, stmt := range []string{
		`DROP TABLE IF EXISTS auth_sessions`,
		`DROP INDEX IF EXISTS idx_oauth_clients_dynamic_created`,
		`DROP INDEX IF EXISTS idx_oauth_auth_codes_client`,
		`DROP INDEX IF EXISTS idx_oauth_device_codes_client`,
		`DROP INDEX IF EXISTS idx_oauth_tokens_client`,
		`ALTER TABLE oauth_clients DROP COLUMN is_dynamic`,
		`DROP TABLE IF EXISTS webhooks`,
		`DROP TABLE IF EXISTS webhook_deliveries`,
		`DROP TABLE IF EXISTS case_external_links`,
		`CREATE TABLE IF NOT EXISTS alert_channels (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, min_severity TEXT NOT NULL DEFAULT 'high', cooldown_minutes INTEGER NOT NULL DEFAULT 30, config_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS agent_wakeups (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, target_type TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, min_severity TEXT NOT NULL DEFAULT 'high', events_json TEXT NOT NULL DEFAULT '[]', cooldown_minutes INTEGER NOT NULL DEFAULT 30, max_per_hour INTEGER NOT NULL DEFAULT 10, include_mcp_token INTEGER NOT NULL DEFAULT 0, repeat_mode TEXT NOT NULL DEFAULT 'cooldown', config_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`DROP TABLE IF EXISTS mcp_signals`,
		`DROP TABLE IF EXISTS mcp_signal_heads`,
		`DROP TABLE IF EXISTS governance_chain`,
		`DROP TABLE IF EXISTS governance_chain_meta`,
		`DROP TABLE IF EXISTS governance_chain_dead_letters`,
		`DROP INDEX IF EXISTS idx_hosts_case_pending`,
		`DROP INDEX IF EXISTS idx_oauth_tokens_case_active`,
		`DROP INDEX IF EXISTS idx_snapshot_evidence_meta_host`,
		`DROP INDEX IF EXISTS idx_case_proofs_ws_verified`,
		`DROP INDEX IF EXISTS idx_delivery_outbox_ws_kind_dedupe`,
		`DROP TABLE IF EXISTS case_proofs`,
		`DROP TABLE IF EXISTS case_changes`,
		`DROP TABLE IF EXISTS case_findings`,
		`DROP TABLE IF EXISTS cases`,
		`DROP TABLE IF EXISTS maintenance_windows`,
		`DROP TABLE IF EXISTS snapshot_evidence_meta`,
		`ALTER TABLE oauth_tokens DROP COLUMN case_id`,
		`ALTER TABLE oauth_tokens DROP COLUMN wakeup_id`,
		`ALTER TABLE oauth_tokens DROP COLUMN wakeup_updated_at`,
		`ALTER TABLE oauth_tokens DROP COLUMN wakeup_binding_hash`,
		`ALTER TABLE oauth_tokens DROP COLUMN resource`,
		`ALTER TABLE hosts DROP COLUMN case_generation`,
		`ALTER TABLE hosts DROP COLUMN case_pending`,
		`ALTER TABLE hosts DROP COLUMN verification_snapshot_id`,
		`ALTER TABLE hosts DROP COLUMN verification_case_gen`,
		`ALTER TABLE hosts DROP COLUMN evidence_epoch`,
		`DROP TRIGGER IF EXISTS trg_hosts_agent_token_cross_slot_insert`,
		`DROP TRIGGER IF EXISTS trg_hosts_agent_token_cross_slot_update`,
		`DROP INDEX IF EXISTS ux_hosts_previous_agent_token`,
		`ALTER TABLE hosts DROP COLUMN previous_agent_token_expires_at`,
		`ALTER TABLE hosts DROP COLUMN previous_agent_token_hash`,
		`ALTER TABLE hosts DROP COLUMN agent_token_generation`,
		`DELETE FROM schema_migrations WHERE version >= 16`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("downgrade v16 stmt %q: %v", stmt, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}

	ls, err := logstore.NewParquetStore(logDir)
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	legacyTime := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond).Add(123456 * time.Nanosecond)
	legacy := mkEvent("aud_legacy_subms", legacyTime, "pre-upgrade sub-ms audit", nil)
	for i := 0; i < 2; i++ {
		if err := ls.Append(ctx, models.DefaultWorkspaceID, []models.SecurityLogEvent{legacy}); err != nil {
			t.Fatalf("append legacy sub-ms event %d: %v", i, err)
		}
	}

	upgraded, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("upgrade sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = upgraded.Close() })
	svc := audit.NewService(audit.ServiceOptions{Store: upgraded, LogStore: ls, Now: time.Now})
	res := mustVerify(t, svc, audit.VerifyOptions{})
	if hasIssue(res, "duplicate_conflict", "") {
		t.Fatalf("identical legacy sub-ms duplicate raised duplicate_conflict: %+v", res.Issues)
	}
	if !res.Valid || res.LegacyUnverifiedCount != 1 {
		t.Fatalf("legacy sub-ms duplicate verify = %+v", res)
	}
}

func TestVerifyPruneActiveInconclusive(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	mustRecord(t, e.svc, mkEvent("aud_pa_1", base, "one", nil))
	mustRecord(t, e.svc, mkEvent("aud_pa_2", base.Add(time.Millisecond), "two", nil))
	if _, _, err := e.store.BeginGovernancePrune(ctx, models.DefaultWorkspaceID, clock.Now()); err != nil {
		t.Fatalf("BeginGovernancePrune: %v", err)
	}
	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if res.Valid || !res.Inconclusive || res.Status != models.AuditVerifyStatusInconclusive {
		t.Fatalf("verify during active prune = %+v, want inconclusive", res)
	}
	if !hasWarning(res, "concurrent log retention prune") {
		t.Fatalf("active prune warning missing: %v", res.Warnings)
	}
	if len(res.Issues) != 0 {
		t.Fatalf("active prune should not report tampering: %+v", res.Issues)
	}

	// Once the prune lease expires, verification resumes normally and catches missing events.
	clock.Advance(store.GovernancePruneLeaseTTL)
	res = mustVerify(t, e.svc, audit.VerifyOptions{})
	if !res.Valid || res.Inconclusive || res.Status != models.AuditVerifyStatusValid {
		t.Fatalf("verify after prune lease expiry = %+v, want valid", res)
	}

	// Delete the underlying Parquet log files; an expired prune marker must not suppress tampering.
	entries, err := os.ReadDir(e.logDir)
	if err != nil {
		t.Fatalf("ReadDir(logDir): %v", err)
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(e.logDir, entry.Name())); err != nil {
			t.Fatalf("RemoveAll(%s): %v", entry.Name(), err)
		}
	}
	res = mustVerify(t, e.svc, audit.VerifyOptions{})
	if res.Valid || res.Inconclusive || res.Status != models.AuditVerifyStatusTampered || !hasIssue(res, "missing_event", "aud_pa_1") {
		t.Fatalf("verify after deletion with expired prune marker = %+v, want tampered/missing_event", res)
	}
}

func TestPruneLogsCoversDeletedWorkspacesAndLargeRetention(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	clock := &testClock{t: now}
	e := setupEnv(t, clock)
	wsB := "ws_archived_b"
	if err := e.store.EnsureWorkspace(ctx, models.Workspace{ID: wsB, Name: "Archived B", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	oldTS := now.AddDate(0, 0, -10).Truncate(time.Millisecond)
	mustRecord(t, e.svc, mkEvent("aud_prune_ws_default", oldTS, "old default", nil))
	evB := mkEvent("aud_prune_ws_b", oldTS, "old b", nil)
	evB.WorkspaceID = wsB
	mustRecord(t, e.svc, evB)
	if err := e.store.DeleteWorkspace(ctx, wsB); err != nil {
		t.Fatalf("DeleteWorkspace: %v", err)
	}

	deleted, err := e.svc.PruneLogs(ctx, 5)
	if err != nil || deleted == 0 {
		t.Fatalf("PruneLogs = (%d, %v), want deleted > 0", deleted, err)
	}
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -5)
	for _, ws := range []string{models.DefaultWorkspaceID, wsB} {
		snap, err := e.store.GetGovernanceChainSnapshot(ctx, ws)
		if err != nil {
			t.Fatalf("snapshot %s: %v", ws, err)
		}
		if snap.Meta.PrunedBeforeMs != cutoff.UnixMilli() || snap.Meta.PrunedThroughSeq < 1 {
			t.Fatalf("workspace %s prune meta = %+v", ws, snap.Meta)
		}
		if snap.Meta.PruneActive {
			t.Fatalf("workspace %s prune_active not cleared", ws)
		}
	}

	deleted, err = e.svc.PruneLogs(ctx, 200000)
	if err != nil || deleted != 0 {
		t.Fatalf("large retention PruneLogs = (%d, %v), want (0, nil)", deleted, err)
	}
	res := mustVerify(t, e.svc, audit.VerifyOptions{})
	if !res.Valid || res.PrunedCount != 1 || len(res.Issues) != 0 {
		t.Fatalf("verify after large retention prune = %+v", res)
	}
}

type deadlineLogStore struct {
	logstore.LogStore
	mu        sync.Mutex
	remaining time.Duration
}

func (d *deadlineLogStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	if dl, ok := ctx.Deadline(); ok {
		d.mu.Lock()
		d.remaining = time.Until(dl)
		d.mu.Unlock()
	}
	return d.LogStore.Append(ctx, workspaceID, events)
}

func TestShortLeaseDeliveryTimeout(t *testing.T) {
	base := testBaseTime()
	clock := &testClock{t: base}
	e := setupEnv(t, clock)
	ls := &deadlineLogStore{LogStore: e.ls}
	svc := audit.NewService(audit.ServiceOptions{
		Store:         e.store,
		LogStore:      ls,
		LeaseDuration: 2 * time.Second,
		Now:           clock.Now,
	})
	if _, err := svc.Record(context.Background(), mkEvent("aud_short_lease", base, "short lease", nil)); err != nil {
		t.Fatalf("Record: %v", err)
	}
	ls.mu.Lock()
	remaining := ls.remaining
	ls.mu.Unlock()
	if remaining <= 0 || remaining > time.Second {
		t.Fatalf("delivery timeout remaining = %v, want within (0, 1s]", remaining)
	}
}
