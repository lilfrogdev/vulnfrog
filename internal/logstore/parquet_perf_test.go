package logstore

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/encoding/thrift"
	"github.com/parquet-go/parquet-go/format"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var (
	_ MultiHostRuntimeQuerier = (*ParquetStore)(nil)
	_ MultiHostRuntimeQuerier = (*S3ParquetStore)(nil)
)

func TestParquetRowGroupTimestampPruning(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()

	const ws = "ws_prune"
	base := time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
	const total = 9000
	events := make([]models.SecurityLogEvent, 0, total)
	for i := 0; i < total; i++ {
		events = append(events, models.SecurityLogEvent{
			ID:        fmt.Sprintf("p_%05d", i),
			HostID:    "h1",
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Source:    "sshd",
			Category:  "auth",
			Actor:     "alice",
			Message:   fmt.Sprintf("m %d", i),
			Fields:    map[string]string{"i": fmt.Sprintf("%d", i)},
		})
	}
	if err := st.Append(ctx, ws, events); err != nil {
		t.Fatalf("Append: %v", err)
	}
	partDir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
	files, err := partitionFiles(partDir)
	if err != nil || len(files) != 1 {
		t.Fatalf("partitionFiles=%v err=%v, want 1", files, err)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatalf("open partition: %v", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		t.Fatalf("stat partition: %v", err)
	}
	pf, err := parquet.OpenFile(f, info.Size())
	if err != nil {
		f.Close()
		t.Fatalf("open parquet: %v", err)
	}
	rowGroups := len(pf.Metadata().RowGroups)
	f.Close()
	if rowGroups < 3 {
		t.Fatalf("row groups=%d, want >= 3", rowGroups)
	}

	since := base.Add(7000 * time.Second)
	st.prunedRowGroups.Store(0)
	res := mustQuery(t, st, ws, models.LogQuery{Since: since, Limit: maxQueryLimit})
	if st.prunedRowGroups.Load() == 0 {
		t.Fatal("Since query did not prune row groups")
	}
	if res.Total != 2000 || res.MatchedCount != 2000 || res.ScannedCount != 4096 || res.ReturnedCount != 2000 || res.Truncated || res.NextCursor != "" {
		t.Fatalf("Since result=%+v", res)
	}
	for j, evt := range res.Events {
		wantI := 8999 - j
		if evt.ID != fmt.Sprintf("p_%05d", wantI) || !evt.Timestamp.Equal(base.Add(time.Duration(wantI)*time.Second)) {
			t.Fatalf("Since event[%d]=%s/%v, want index %d", j, evt.ID, evt.Timestamp, wantI)
		}
	}

	until := base.Add(1000 * time.Second)
	st.prunedRowGroups.Store(0)
	res = mustQuery(t, st, ws, models.LogQuery{Until: until, Limit: maxQueryLimit})
	if st.prunedRowGroups.Load() == 0 {
		t.Fatal("Until query did not prune row groups")
	}
	if res.Total != 1001 || res.MatchedCount != 1001 || res.ScannedCount != 4904 || res.ReturnedCount != 1001 || res.Truncated || res.NextCursor != "" {
		t.Fatalf("Until result=%+v", res)
	}
	for j, evt := range res.Events {
		wantI := 1000 - j
		if evt.ID != fmt.Sprintf("p_%05d", wantI) {
			t.Fatalf("Until event[%d]=%s, want index %d", j, evt.ID, wantI)
		}
	}

	cursor := EncodeCursor(base.Add(4500*time.Second), "")
	st.prunedRowGroups.Store(0)
	res = mustQuery(t, st, ws, models.LogQuery{Cursor: cursor, Limit: maxQueryLimit})
	if st.prunedRowGroups.Load() == 0 {
		t.Fatal("Cursor query did not prune row groups")
	}
	if res.Total != 4500 || res.MatchedCount != 4500 || res.ScannedCount != 4500 || res.ReturnedCount != 2000 || !res.Truncated {
		t.Fatalf("Cursor result=%+v", res)
	}
	if want := EncodeCursor(base.Add(2500*time.Second), "p_02500"); res.NextCursor != want {
		t.Fatalf("Cursor next=%q, want %q", res.NextCursor, want)
	}
	for j, evt := range res.Events {
		wantI := 4499 - j
		if evt.ID != fmt.Sprintf("p_%05d", wantI) {
			t.Fatalf("Cursor event[%d]=%s, want index %d", j, evt.ID, wantI)
		}
	}

	st.prunedRowGroups.Store(0)
	res2 := mustQuery(t, st, ws, models.LogQuery{Cursor: res.NextCursor, Limit: maxQueryLimit})
	if st.prunedRowGroups.Load() == 0 {
		t.Fatal("cursor with id did not prune row groups")
	}
	if res2.Total != 2500 || res2.MatchedCount != 2500 || res2.ScannedCount != 2500 || res2.ReturnedCount != 2000 || !res2.Truncated {
		t.Fatalf("Cursor2 result=%+v", res2)
	}
	if res2.Events[0].ID != "p_02499" {
		t.Fatalf("Cursor2 first id=%s, want p_02499", res2.Events[0].ID)
	}
}

func TestRowGroupTimestampBoundsFallbacks(t *testing.T) {
	enc := func(v int64) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, uint64(v))
		return b
	}
	rowGroup := func(meta format.ColumnMetaData) format.RowGroup {
		meta.PathInSchema = []string{"timestamp"}
		if meta.NumValues == 0 {
			meta.NumValues = 1
		}
		return format.RowGroup{NumRows: 1, Columns: []format.ColumnChunk{{MetaData: meta}}}
	}
	valid := format.Statistics{MinValue: enc(10), MaxValue: enc(20)}
	if lo, hi, ok := rowGroupTimestampBounds(rowGroup(format.ColumnMetaData{Type: format.Int64, Statistics: valid})); !ok || lo != 10 || hi != 20 {
		t.Fatalf("valid bounds = (%d,%d,%v), want (10,20,true)", lo, hi, ok)
	}
	legacy := format.Statistics{Min: enc(5), Max: enc(7)}
	if lo, hi, ok := rowGroupTimestampBounds(rowGroup(format.ColumnMetaData{Type: format.Int64, Statistics: legacy})); !ok || lo != 5 || hi != 7 {
		t.Fatalf("legacy bounds = (%d,%d,%v), want (5,7,true)", lo, hi, ok)
	}
	cases := map[string]format.ColumnMetaData{
		"missing stats":       {Type: format.Int64},
		"wrong length":        {Type: format.Int64, Statistics: format.Statistics{MinValue: []byte{1, 2, 3, 4}, MaxValue: []byte{5, 6, 7, 8}}},
		"null count":          {Type: format.Int64, Statistics: format.Statistics{MinValue: enc(1), MaxValue: enc(2), NullCount: 1}},
		"lo greater hi":       {Type: format.Int64, Statistics: format.Statistics{MinValue: enc(20), MaxValue: enc(10)}},
		"non int64":           {Type: format.Int32, Statistics: format.Statistics{MinValue: enc(1), MaxValue: enc(2)}},
		"num values mismatch": {Type: format.Int64, NumValues: 2, Statistics: valid},
	}
	for name, meta := range cases {
		if lo, hi, ok := rowGroupTimestampBounds(rowGroup(meta)); ok {
			t.Fatalf("%s bounds = (%d,%d,%v), want false", name, lo, hi, ok)
		}
	}
	if _, _, ok := rowGroupTimestampBounds(format.RowGroup{NumRows: 0, Columns: []format.ColumnChunk{{MetaData: format.ColumnMetaData{PathInSchema: []string{"timestamp"}, Type: format.Int64, NumValues: 0, Statistics: valid}}}}); ok {
		t.Fatal("zero-row group bounds accepted")
	}
	if _, _, ok := rowGroupTimestampBounds(format.RowGroup{NumRows: 1}); ok {
		t.Fatal("row group without timestamp column accepted")
	}
}

func corruptRowGroupZeroRows(t *testing.T, raw []byte) []byte {
	t.Helper()
	if len(raw) < 12 || string(raw[len(raw)-4:]) != "PAR1" {
		t.Fatalf("invalid parquet fixture len=%d", len(raw))
	}
	footerLen := int(binary.LittleEndian.Uint32(raw[len(raw)-8 : len(raw)-4]))
	bodyEnd := len(raw) - 8 - footerLen
	var meta format.FileMetaData
	if err := thrift.Unmarshal(&thrift.CompactProtocol{}, raw[bodyEnd:len(raw)-8], &meta); err != nil {
		t.Fatalf("unmarshal footer: %v", err)
	}
	if len(meta.RowGroups) < 2 {
		t.Fatalf("need >= 2 row groups, got %d", len(meta.RowGroups))
	}
	meta.NumRows -= meta.RowGroups[0].NumRows
	meta.RowGroups[0].NumRows = 0
	newFooter, err := thrift.Marshal(&thrift.CompactProtocol{}, &meta)
	if err != nil {
		t.Fatalf("marshal footer: %v", err)
	}
	out := make([]byte, 0, bodyEnd+len(newFooter)+8)
	out = append(out, raw[:bodyEnd]...)
	out = append(out, newFooter...)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(newFooter)))
	out = append(out, lenBuf[:]...)
	out = append(out, "PAR1"...)
	return out
}

func TestParquetRejectsDamagedZeroRowGroupFooter(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)
	ws := "ws_damaged"
	dir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	goodData, err := encodePartitionBytes(perfRows("dmg", 4200, base))
	if err != nil {
		t.Fatalf("encodePartitionBytes: %v", err)
	}
	damagedPath := filepath.Join(dir, "0000000000000000001-damaged.parquet")
	if err := os.WriteFile(damagedPath, corruptRowGroupZeroRows(t, goodData), 0o600); err != nil {
		t.Fatalf("write damaged: %v", err)
	}
	peerPath := writePerfParquetFile(t, dir, "0000000000000000002-peer.parquet", perfRows("peer", 3, base))

	if _, _, _, _, err := parquetFileStats(damagedPath); err == nil {
		t.Fatal("parquetFileStats accepted damaged zero-row group")
	}
	if sc, err := openParquetFileScanner(damagedPath, scanBounds{}, nil); err == nil {
		sc.close()
		t.Fatal("openParquetFileScanner accepted damaged zero-row group")
	}
	removed, err := st.CompactPartition(ctx, ws, base.Format(partitionDateFmt))
	if err != nil || removed != 0 {
		t.Fatalf("CompactPartition removed=%d err=%v, want 0/nil", removed, err)
	}
	if _, err := os.Stat(damagedPath); err != nil {
		t.Fatalf("damaged source was removed: %v", err)
	}
	if _, err := os.Stat(peerPath); err != nil {
		t.Fatalf("peer source was removed: %v", err)
	}
	res := mustQuery(t, st, ws, models.LogQuery{Limit: 10})
	if !res.Partial || len(res.Warnings) == 0 || res.Total != 3 {
		t.Fatalf("query with damaged file = %+v", res)
	}
}

func TestParquetFilterBeforeJSONDecodeParity(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()
	st.disableAutoCompact = true

	const ws = "ws_decode"
	base := time.Date(2026, 3, 5, 12, 0, 0, 0, time.UTC)
	events := []models.SecurityLogEvent{
		{ID: "d5", HostID: "h1", Timestamp: base.Add(5 * time.Minute), Source: "sshd", Actor: "carol", Message: "plain event", Fields: map[string]string{"client_id": "Client-Alpha"}},
		{ID: "d4", HostID: "h1", Timestamp: base.Add(4 * time.Minute), Source: "ebpf", Actor: "root", Message: "exec /bin/sh", Fields: map[string]string{"actor_id": "Service-Acct"}},
		{ID: "d3", HostID: "h1", Timestamp: base.Add(3 * time.Minute), Source: "audit", Actor: "auditor", Message: "audit event", Fields: map[string]string{"note": "<script>alert(1)</script>"}},
		{ID: "d2", HostID: "h1", Timestamp: base.Add(2 * time.Minute), Source: "sshd", Actor: "bob", Message: "quote data", Fields: map[string]string{"quote": `say "hi" \ path`}},
		{ID: "d1", HostID: "h1", Timestamp: base.Add(time.Minute), Source: "sshd", Actor: "alice", Message: "login ok", Fields: map[string]string{"client_id": "Client-Alpha", "actor_id": "Service-Acct"}},
	}
	if err := st.Append(ctx, ws, events); err != nil {
		t.Fatalf("Append: %v", err)
	}

	check := func(name string, q models.LogQuery, wantIDs []string) {
		t.Helper()
		res := mustQuery(t, st, ws, q)
		ids := make([]string, len(res.Events))
		for i, evt := range res.Events {
			ids[i] = evt.ID
		}
		if strings.Join(ids, ",") != strings.Join(wantIDs, ",") {
			t.Fatalf("%s ids=%v, want %v", name, ids, wantIDs)
		}
		if res.Total != len(wantIDs) || res.MatchedCount != len(wantIDs) || res.ScannedCount != len(events) || res.ReturnedCount != len(wantIDs) {
			t.Fatalf("%s total=%d matched=%d scanned=%d returned=%d, want total=%d scanned=%d", name, res.Total, res.MatchedCount, res.ScannedCount, res.ReturnedCount, len(wantIDs), len(events))
		}
		if res.Truncated || res.Partial || res.NextCursor != "" {
			t.Fatalf("%s unexpected truncation/partial: %+v", name, res)
		}
	}
	check("actor client_id", models.LogQuery{Actor: "CLIENT-ALPHA"}, []string{"d5", "d1"})
	check("actor actor_id", models.LogQuery{Actor: "service-acct"}, []string{"d4", "d1"})
	check("escaped script", models.LogQuery{Query: "<script>"}, []string{"d3"})
	check("escaped quote slash", models.LogQuery{Query: `say "hi" \ path`}, []string{"d2"})
	check("exclude audit", models.LogQuery{ExcludeSource: "audit"}, []string{"d5", "d4", "d2", "d1"})
	check("source exclude audit", models.LogQuery{Source: "sshd", ExcludeSource: "audit"}, []string{"d5", "d2", "d1"})

	scriptRes := mustQuery(t, st, ws, models.LogQuery{Query: "<script>"})
	if got := scriptRes.Events[0].Fields["note"]; got != "<script>alert(1)</script>" {
		t.Fatalf("decoded script field=%q", got)
	}
	quoteRes := mustQuery(t, st, ws, models.LogQuery{Query: `say "hi" \ path`})
	if got := quoteRes.Events[0].Fields["quote"]; got != `say "hi" \ path` {
		t.Fatalf("decoded quote field=%q", got)
	}

	p1 := mustQuery(t, st, ws, models.LogQuery{Source: "sshd", Limit: 2})
	if p1.Total != 3 || p1.MatchedCount != 3 || p1.ScannedCount != 5 || p1.ReturnedCount != 2 || !p1.Truncated || p1.NextCursor == "" {
		t.Fatalf("limit page1=%+v", p1)
	}
	if len(p1.Events) != 2 || p1.Events[0].ID != "d5" || p1.Events[1].ID != "d2" {
		t.Fatalf("limit page1 events=%+v", p1.Events)
	}
	p2 := mustQuery(t, st, ws, models.LogQuery{Source: "sshd", Limit: 2, Cursor: p1.NextCursor})
	if p2.Total != 1 || p2.MatchedCount != 1 || p2.ScannedCount != 1 || p2.ReturnedCount != 1 || p2.Truncated || p2.NextCursor != "" {
		t.Fatalf("limit page2=%+v", p2)
	}
	if len(p2.Events) != 1 || p2.Events[0].ID != "d1" {
		t.Fatalf("limit page2 events=%+v", p2.Events)
	}

	origCap := parquetMaxScanRows
	parquetMaxScanRows = 2
	t.Cleanup(func() { parquetMaxScanRows = origCap })

	s1 := mustQuery(t, st, ws, models.LogQuery{Source: "sshd", Limit: 10})
	if s1.Total != 1 || s1.MatchedCount != 1 || s1.ScannedCount != 2 || s1.ReturnedCount != 1 || !s1.Truncated || s1.NextCursor == "" || len(s1.Warnings) == 0 {
		t.Fatalf("scan page1=%+v", s1)
	}
	if len(s1.Events) != 1 || s1.Events[0].ID != "d5" {
		t.Fatalf("scan page1 events=%+v", s1.Events)
	}
	s2 := mustQuery(t, st, ws, models.LogQuery{Source: "sshd", Limit: 10, Cursor: s1.NextCursor})
	if s2.Total != 1 || s2.MatchedCount != 1 || s2.ScannedCount != 2 || s2.ReturnedCount != 1 || !s2.Truncated || s2.NextCursor == "" || len(s2.Warnings) == 0 {
		t.Fatalf("scan page2=%+v", s2)
	}
	if len(s2.Events) != 1 || s2.Events[0].ID != "d2" {
		t.Fatalf("scan page2 events=%+v", s2.Events)
	}
	s3 := mustQuery(t, st, ws, models.LogQuery{Source: "sshd", Limit: 10, Cursor: s2.NextCursor})
	if s3.Total != 1 || s3.MatchedCount != 1 || s3.ScannedCount != 1 || s3.ReturnedCount != 1 || s3.Truncated || s3.NextCursor != "" {
		t.Fatalf("scan page3=%+v", s3)
	}
	if len(s3.Events) != 1 || s3.Events[0].ID != "d1" {
		t.Fatalf("scan page3 events=%+v", s3.Events)
	}
	parquetMaxScanRows = origCap

	partDir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
	corrupt := "0000000000000000001-corrupt.parquet"
	if err := os.WriteFile(filepath.Join(partDir, corrupt), []byte("not parquet"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	corruptRes := mustQuery(t, st, ws, models.LogQuery{Actor: "service-acct"})
	if !corruptRes.Partial || len(corruptRes.Warnings) == 0 || !strings.Contains(corruptRes.Warnings[0], corrupt) || strings.Contains(corruptRes.Warnings[0], st.baseDir) {
		t.Fatalf("corrupt warnings=%+v partial=%v", corruptRes.Warnings, corruptRes.Partial)
	}
	if corruptRes.Total != 2 || corruptRes.MatchedCount != 2 || corruptRes.ScannedCount != 5 || corruptRes.ReturnedCount != 2 || corruptRes.Truncated {
		t.Fatalf("corrupt query result=%+v", corruptRes)
	}
}

func eventsEqual(a, b []models.SecurityLogEvent) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !reflect.DeepEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

func TestQueryRuntimeByHostsParityAndBounds(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()
	st.disableAutoCompact = true

	const wsRT = "ws_rt"
	base := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	allEvents := make([]models.SecurityLogEvent, 0, 600)
	for i := 0; i < 600; i++ {
		host := "h1"
		if i%3 == 1 {
			host = "h2"
		} else if i%3 == 2 {
			host = "h3"
		}
		src := "ebpf"
		if i%5 == 0 {
			src = "sshd"
		}
		allEvents = append(allEvents, models.SecurityLogEvent{
			ID:        fmt.Sprintf("rt_%04d", i),
			HostID:    host,
			Timestamp: base.Add(time.Duration(i/2) * time.Second),
			Source:    src,
			Message:   fmt.Sprintf("runtime %d", i),
			Fields:    map[string]string{"seq": fmt.Sprintf("%d", i)},
		})
	}
	for start := 0; start < len(allEvents); start += 150 {
		if err := st.Append(ctx, wsRT, allEvents[start:start+150]); err != nil {
			t.Fatalf("Append batch %d: %v", start, err)
		}
	}
	if err := st.Append(ctx, "ws_other_rt", []models.SecurityLogEvent{{
		ID: "other_rt", HostID: "h1", Timestamp: base.Add(100 * time.Second), Source: "ebpf", Message: "other workspace",
	}}); err != nil {
		t.Fatalf("Append other ws: %v", err)
	}

	since, until := base.Add(50*time.Second), base.Add(250*time.Second)
	gotRes, err := st.QueryRuntimeByHosts(ctx, wsRT, MultiHostRuntimeQuery{
		HostIDs: []string{"h1", "h2", "h3", "missing", ""}, Since: since, Until: until, PerHostLimit: 500,
	})
	if err != nil {
		t.Fatalf("QueryRuntimeByHosts: %v", err)
	}
	got := gotRes.Events
	if gotRes.Truncated {
		t.Fatalf("expected non-truncated result, got %+v", gotRes)
	}
	if _, exists := got[""]; exists {
		t.Fatal("empty host id should be skipped")
	}
	for _, host := range []string{"h1", "h2", "h3"} {
		ref := mustQuery(t, st, wsRT, models.LogQuery{HostID: host, Source: "ebpf", Since: since, Until: until, Limit: 500})
		if !eventsEqual(got[host], ref.Events) {
			t.Fatalf("host %s events=%d, ref=%d", host, len(got[host]), len(ref.Events))
		}
		if len(got[host]) == 0 {
			t.Fatalf("host %s returned no runtime events", host)
		}
		for i := 1; i < len(got[host]); i++ {
			prev, cur := got[host][i-1], got[host][i]
			if cur.Timestamp.After(prev.Timestamp) || (cur.Timestamp.Equal(prev.Timestamp) && cur.ID > prev.ID) {
				t.Fatalf("host %s events not descending at %d", host, i)
			}
		}
		for _, evt := range got[host] {
			if evt.ID == "other_rt" {
				t.Fatal("workspace isolation leaked other_rt")
			}
		}
	}
	if len(got["missing"]) != 0 {
		t.Fatalf("missing host returned %d events", len(got["missing"]))
	}

	gotLimitRes, err := st.QueryRuntimeByHosts(ctx, wsRT, MultiHostRuntimeQuery{
		HostIDs: []string{"h1", "h2", "h3"}, Since: since, Until: until, PerHostLimit: 7,
	})
	if err != nil {
		t.Fatalf("QueryRuntimeByHosts limit: %v", err)
	}
	gotLimit := gotLimitRes.Events
	for _, host := range []string{"h1", "h2", "h3"} {
		ref := mustQuery(t, st, wsRT, models.LogQuery{HostID: host, Source: "ebpf", Since: since, Until: until, Limit: 7})
		if !eventsEqual(gotLimit[host], ref.Events) {
			t.Fatalf("limited host %s mismatch", host)
		}
		if len(gotLimit[host]) != 7 {
			t.Fatalf("limited host %s len=%d, want 7", host, len(gotLimit[host]))
		}
	}

	otherRes, err := st.QueryRuntimeByHosts(ctx, "ws_other_rt", MultiHostRuntimeQuery{
		HostIDs: []string{"h1"}, Since: base, Until: base.Add(time.Hour), PerHostLimit: 50,
	})
	other := otherRes.Events
	if err != nil || len(other["h1"]) != 1 || other["h1"][0].ID != "other_rt" {
		t.Fatalf("other workspace result=%+v err=%v", other, err)
	}

	const wsEarly = "ws_early"
	const earlyTotal = 1000
	early := make([]models.SecurityLogEvent, 0, earlyTotal)
	for i := 0; i < earlyTotal; i++ {
		host := "h1"
		if i%2 == 1 {
			host = "h2"
		}
		early = append(early, models.SecurityLogEvent{
			ID:        fmt.Sprintf("early_%04d", i),
			HostID:    host,
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Source:    "ebpf",
			Message:   "tick",
			Fields:    map[string]string{"i": fmt.Sprintf("%d", i)},
		})
	}
	if err := st.Append(ctx, wsEarly, early); err != nil {
		t.Fatalf("Append early: %v", err)
	}
	rEarlyRes, err := st.QueryRuntimeByHosts(ctx, wsEarly, MultiHostRuntimeQuery{
		HostIDs: []string{"h1", "h2"}, Since: base, Until: base.Add(time.Hour), PerHostLimit: 2, MaxScanRows: 10000,
	})
	if err != nil {
		t.Fatalf("QueryRuntimeByHosts early: %v", err)
	}
	rEarly := rEarlyRes.Events
	if rEarlyRes.Truncated {
		t.Fatalf("early exit unexpectedly truncated: %+v", rEarlyRes)
	}
	if len(rEarly["h1"]) != 2 || len(rEarly["h2"]) != 2 {
		t.Fatalf("early result sizes h1=%d h2=%d", len(rEarly["h1"]), len(rEarly["h2"]))
	}
	scanned := st.lastRuntimeScanned.Load()
	if scanned != 4 || scanned >= earlyTotal/10 {
		t.Fatalf("early exit lastRuntimeScanned=%d, want 4 far below %d", scanned, earlyTotal)
	}
	if rEarly["h2"][0].ID != "early_0999" || rEarly["h2"][1].ID != "early_0997" || rEarly["h1"][0].ID != "early_0998" || rEarly["h1"][1].ID != "early_0996" {
		t.Fatalf("early result order h2=%v h1=%v", rEarly["h2"], rEarly["h1"])
	}

	rCapRes, err := st.QueryRuntimeByHosts(ctx, wsEarly, MultiHostRuntimeQuery{
		HostIDs: []string{"h1", "h2"}, Since: base, Until: base.Add(time.Hour), PerHostLimit: 500, MaxScanRows: 10,
	})
	if err != nil {
		t.Fatalf("QueryRuntimeByHosts cap: %v", err)
	}
	rCap := rCapRes.Events
	if st.lastRuntimeScanned.Load() != 10 {
		t.Fatalf("cap lastRuntimeScanned=%d, want 10", st.lastRuntimeScanned.Load())
	}
	if !rCapRes.Truncated || rCapRes.NextCursor == "" {
		t.Fatalf("cap result expected Truncated=true and NextCursor, got %+v", rCapRes)
	}
	if len(rCap["h1"]) != 5 || len(rCap["h2"]) != 5 {
		t.Fatalf("cap result sizes h1=%d h2=%d, want 5/5", len(rCap["h1"]), len(rCap["h2"]))
	}
	// Continuation from NextCursor must yield the next non-overlapping rows in descending order.
	rContRes, err := st.QueryRuntimeByHosts(ctx, wsEarly, MultiHostRuntimeQuery{
		HostIDs: []string{"h1", "h2"}, Since: base, Until: base.Add(time.Hour), Cursor: rCapRes.NextCursor, PerHostLimit: 500, MaxScanRows: 4,
	})
	if err != nil {
		t.Fatalf("QueryRuntimeByHosts continuation: %v", err)
	}
	if !rContRes.Truncated || len(rContRes.Events["h2"]) != 2 || rContRes.Events["h2"][0].ID != "early_0989" || len(rContRes.Events["h1"]) != 2 || rContRes.Events["h1"][0].ID != "early_0988" {
		t.Fatalf("continuation result = %+v, want early_0989/early_0988", rContRes)
	}

	st.lastRuntimeScanned.Store(99)
	emptyRes, err := st.QueryRuntimeByHosts(ctx, wsEarly, MultiHostRuntimeQuery{HostIDs: []string{""}})
	if err != nil || len(emptyRes.Events) != 0 || st.lastRuntimeScanned.Load() != 0 {
		t.Fatalf("empty host result=%+v err=%v scanned=%d", emptyRes, err, st.lastRuntimeScanned.Load())
	}
	st.lastRuntimeScanned.Store(99)
	badRangeRes, err := st.QueryRuntimeByHosts(ctx, wsEarly, MultiHostRuntimeQuery{
		HostIDs: []string{"h1"}, Since: base.Add(time.Hour), Until: base,
	})
	if err != nil || len(badRangeRes.Events) != 0 || st.lastRuntimeScanned.Load() != 0 {
		t.Fatalf("bad range result=%+v err=%v scanned=%d", badRangeRes, err, st.lastRuntimeScanned.Load())
	}
	if _, err := st.QueryRuntimeByHosts(ctx, "../bad", MultiHostRuntimeQuery{HostIDs: []string{"h1"}}); err == nil {
		t.Fatal("invalid workspace id accepted")
	}
	if _, err := st.QueryRuntimeByHosts(ctx, wsEarly, MultiHostRuntimeQuery{HostIDs: []string{"h1"}, Cursor: "not-a-valid-cursor"}); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("invalid cursor err=%v, want ErrInvalidCursor", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s3st, err := NewS3ParquetStore(t.TempDir(), newTestS3Config(srv.URL, -1))
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer s3st.Close()
	s3Base := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	if err := s3st.Append(ctx, "ws_s3_rt", []models.SecurityLogEvent{{
		ID: "s3_rt_1", HostID: "h1", Timestamp: s3Base, Source: "ebpf", Message: "s3 runtime",
	}}); err != nil {
		t.Fatalf("s3 Append: %v", err)
	}
	s3gotRes, err := s3st.QueryRuntimeByHosts(ctx, "ws_s3_rt", MultiHostRuntimeQuery{
		HostIDs: []string{"h1"}, Since: s3Base.Add(-time.Minute), Until: s3Base.Add(time.Minute), PerHostLimit: 5,
	})
	s3got := s3gotRes.Events
	if err != nil || len(s3got["h1"]) != 1 || s3got["h1"][0].ID != "s3_rt_1" {
		t.Fatalf("s3 runtime result=%+v err=%v", s3got, err)
	}
}

func TestQueryRuntimeByHostsCompactionRetryRespectsScanCap(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	makeRows := func(prefix string, start, n int) []parquetRow {
		rows := make([]parquetRow, n)
		for i := 0; i < n; i++ {
			rows[i] = parquetRow{
				ID:        fmt.Sprintf("%s_%04d", prefix, start+i),
				HostID:    "h1",
				Timestamp: base.Add(time.Duration(start+i) * time.Second).UnixNano(),
				Source:    "ebpf",
				Message:   "ok",
			}
		}
		return rows
	}

	for _, tc := range []struct {
		name             string
		deleteAt         string
		f1Start          int
		f2Start          int
		wantMetaAttempts int
		wantScanAttempts int
		wantEvents       int
	}{
		{"missing during metadata collection", "meta", 20, 0, 2, 1, 10},
		{"missing on first scanner open", "scan", 20, 0, 2, 2, 10},
		{"missing mid-scan after partial progress", "scan", 15, 20, 2, 2, 5},
		{"missing after budget already filled preserves scanned rows", "scan", 10, 20, 1, 1, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := NewParquetStore(t.TempDir())
			if err != nil {
				t.Fatalf("NewParquetStore: %v", err)
			}
			defer st.Close()

			const ws = "ws_retry_cap"
			partDir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
			f1 := writePerfParquetFile(t, partDir, "01.parquet", makeRows("a", tc.f1Start, 20))
			_ = writePerfParquetFile(t, partDir, "02.parquet", makeRows("b", tc.f2Start, 20))

			removed := false
			metaAttempts, scanAttempts := 0, 0
			st.onRuntimeBeforeMeta = func(attempt int) {
				metaAttempts++
				if tc.deleteAt == "meta" && attempt == 0 && !removed {
					removed = true
					_ = os.Remove(f1)
				}
			}
			st.onRuntimeBeforeScan = func(attempt int) {
				scanAttempts++
				if tc.deleteAt == "scan" && attempt == 0 && !removed {
					removed = true
					_ = os.Remove(f1)
				}
			}

			res, err := st.QueryRuntimeByHosts(ctx, ws, MultiHostRuntimeQuery{
				HostIDs: []string{"h1"}, Since: base.Add(-time.Minute), Until: base.Add(time.Hour), PerHostLimit: 50, MaxScanRows: 10,
			})
			if err != nil {
				t.Fatalf("QueryRuntimeByHosts retry: %v", err)
			}
			if !removed || metaAttempts != tc.wantMetaAttempts {
				t.Fatalf("removed=%v metaAttempts=%d, want true/%d", removed, metaAttempts, tc.wantMetaAttempts)
			}
			if scanAttempts != tc.wantScanAttempts {
				t.Fatalf("scanAttempts=%d, want %d", scanAttempts, tc.wantScanAttempts)
			}
			if got := st.lastRuntimeScanned.Load(); got != 10 {
				t.Fatalf("lastRuntimeScanned = %d, want 10 (never exceeding MaxScanRows=10 across retry)", got)
			}
			if !res.Truncated || res.NextCursor == "" || len(res.Events["h1"]) != tc.wantEvents {
				t.Fatalf("retry result truncated=%v cursor=%q len=%d, want truncated=true non-empty cursor len=%d",
					res.Truncated, res.NextCursor, len(res.Events["h1"]), tc.wantEvents)
			}
		})
	}
}

func writePerfParquetFile(t *testing.T, dir, name string, rows []parquetRow) string {
	t.Helper()
	data, err := encodePartitionBytes(rows)
	if err != nil {
		t.Fatalf("encodePartitionBytes: %v", err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile %s: %v", name, err)
	}
	return path
}

func perfRows(prefix string, n int, base time.Time) []parquetRow {
	rows := make([]parquetRow, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, parquetRow{
			ID:          fmt.Sprintf("%s_%04d", prefix, i),
			WorkspaceID: "ws",
			HostID:      "h1",
			Timestamp:   base.Add(time.Duration(i) * time.Second).UnixNano(),
			Source:      "sshd",
			Category:    "auth",
			Actor:       "alice",
			Message:     fmt.Sprintf("msg %d", i),
			FieldsJSON:  `{"k":"v"}`,
		})
	}
	return rows
}

func encodeLargePerfParquet(t *testing.T, minSize, maxSize int64) []byte {
	t.Helper()
	const msgHexLen = 12544
	rowsN := int(minSize/9000) + 32
	rng := rand.New(rand.NewSource(1))
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	rows := make([]parquetRow, rowsN)
	for i := 0; i < rowsN; i++ {
		raw := make([]byte, msgHexLen/2)
		if _, err := rng.Read(raw); err != nil {
			t.Fatalf("rand: %v", err)
		}
		rows[i] = parquetRow{
			ID:          fmt.Sprintf("big_%04d", i),
			WorkspaceID: "ws",
			HostID:      "h1",
			Timestamp:   base.Add(time.Duration(i) * time.Second).UnixNano(),
			Source:      "sshd",
			Message:     hex.EncodeToString(raw),
			FieldsJSON:  "{}",
		}
	}
	data, err := encodePartitionBytes(rows)
	if err != nil {
		t.Fatalf("encodePartitionBytes: %v", err)
	}
	if int64(len(data)) <= minSize || int64(len(data)) > maxSize {
		t.Fatalf("large parquet size=%d, want (%d,%d]", len(data), minSize, maxSize)
	}
	return data
}

func TestParquetSizeTieredCompactionSelection(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()

	matureData := encodeLargePerfParquet(t, maxCompactionBatchBytes/2+1, maxCompactionBatchBytes)
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	ws := "ws_tier"
	dir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
	smallPaths := []string{
		writePerfParquetFile(t, dir, "0000000000000000001-a.parquet", perfRows("a", 3, base)),
		writePerfParquetFile(t, dir, "0000000000000000002-b.parquet", perfRows("b", 3, base)),
		writePerfParquetFile(t, dir, "0000000000000000003-c.parquet", perfRows("c", 3, base)),
	}
	maturePath := filepath.Join(dir, "0000000000000000004-mature.parquet")
	if err := os.WriteFile(maturePath, matureData, 0o600); err != nil {
		t.Fatalf("write mature: %v", err)
	}
	if rows, _, _, ok, err := parquetFileStats(maturePath); err != nil || !ok || rows == 0 {
		t.Fatalf("mature parquet invalid: rows=%d ok=%v err=%v", rows, ok, err)
	}
	matureBefore, err := os.Stat(maturePath)
	if err != nil {
		t.Fatalf("stat mature: %v", err)
	}
	totalFound, candidates, pendingJournal, err := listCompactionCandidates(dir)
	if err != nil || pendingJournal || totalFound != 4 || len(candidates) != 3 {
		t.Fatalf("listCompactionCandidates total=%d cands=%d pending=%v err=%v, want 4/3/false", totalFound, len(candidates), pendingJournal, err)
	}
	selected, err := st.selectCompactionFiles(ctx, candidates, 2)
	if err != nil || len(selected) != 3 {
		t.Fatalf("selected=%d err=%v, want 3", len(selected), err)
	}
	for _, f := range selected {
		if f.path == maturePath {
			t.Fatal("mature file selected for compaction")
		}
	}
	removed, err := st.CompactPartition(ctx, ws, base.Format(partitionDateFmt))
	if err != nil || removed != 3 {
		t.Fatalf("CompactPartition removed=%d err=%v, want 3", removed, err)
	}
	matureAfter, err := os.Stat(maturePath)
	if err != nil {
		t.Fatalf("stat mature after merge: %v", err)
	}
	if !os.SameFile(matureBefore, matureAfter) || !matureAfter.ModTime().Equal(matureBefore.ModTime()) {
		t.Fatal("mature file identity changed")
	}
	for _, p := range smallPaths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("small file %s still exists, err=%v", p, err)
		}
	}
	afterFiles, err := partitionFiles(dir)
	if err != nil || len(afterFiles) != 2 {
		t.Fatalf("after merge files=%v err=%v, want 2", afterFiles, err)
	}
	var compactedPath string
	for _, p := range afterFiles {
		if p != maturePath {
			compactedPath = p
		}
	}
	rows, _, _, ok, err := parquetFileStats(compactedPath)
	if err != nil || !ok || rows != 9 {
		t.Fatalf("compacted stats rows=%d ok=%v err=%v, want 9/true", rows, ok, err)
	}

	// Partition with unresolved committed journal must be skipped so superseded sources are not resurrected.
	dirJournal := filepath.Join(st.baseDir, "ws_journal", "dt="+base.Format(partitionDateFmt))
	outFile := writePerfParquetFile(t, dirJournal, "0000000000000000010-cmp-out.parquet", perfRows("jout", 4, base))
	superseded := writePerfParquetFile(t, dirJournal, "0000000000000000001-old.parquet", perfRows("jout", 2, base))
	_ = writePerfParquetFile(t, dirJournal, "0000000000000000002-newa.parquet", perfRows("jna", 1, base))
	_ = writePerfParquetFile(t, dirJournal, "0000000000000000003-newb.parquet", perfRows("jnb", 1, base))
	if err := writeCompactionRecord(dirJournal, filepath.Join(dirJournal, ".compact-abcd1234.json"), compactionRecord{
		Output:  filepath.Base(outFile),
		Sources: []string{filepath.Base(superseded)},
	}); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	if removed, err := st.CompactPartition(ctx, "ws_journal", base.Format(partitionDateFmt)); err != nil || removed != 0 {
		t.Fatalf("journal partition CompactPartition removed=%d err=%v, want 0/nil", removed, err)
	}
	if res := mustQuery(t, st, "ws_journal", models.LogQuery{Limit: 20}); res.Total != 6 {
		t.Fatalf("journal partition query total=%d, want 6 without resurrected duplicates", res.Total)
	}

	// Malformed or incomplete compaction journals must fail closed and block compaction.
	for _, tc := range []struct {
		ws   string
		body string
	}{
		{"ws_bad_journal_json", "{not-json"},
		{"ws_bad_journal_empty", `{"output":"","sources":["a.parquet"]}`},
	} {
		dirBad := filepath.Join(st.baseDir, tc.ws, "dt="+base.Format(partitionDateFmt))
		writePerfParquetFile(t, dirBad, "0000000000000000001-a.parquet", perfRows("ba", 1, base))
		writePerfParquetFile(t, dirBad, "0000000000000000002-b.parquet", perfRows("bb", 1, base))
		if err := os.WriteFile(filepath.Join(dirBad, ".compact-bad.json"), []byte(tc.body), 0o600); err != nil {
			t.Fatalf("write %s journal: %v", tc.ws, err)
		}
		if removed, err := st.CompactPartition(ctx, tc.ws, base.Format(partitionDateFmt)); err != nil || removed != 0 {
			t.Fatalf("%s CompactPartition removed=%d err=%v, want 0/nil", tc.ws, removed, err)
		}
	}

	// Over 260 valid mature prefix files must not starve small files later in directory order.
	dirStarve := filepath.Join(st.baseDir, "ws_starve", "dt="+base.Format(partitionDateFmt))
	if err := os.MkdirAll(dirStarve, 0o750); err != nil {
		t.Fatalf("mkdir starve: %v", err)
	}
	for i := 0; i < 260; i++ {
		dst := filepath.Join(dirStarve, fmt.Sprintf("000-%03d-mature.parquet", i))
		if err := os.Link(maturePath, dst); err != nil {
			t.Fatalf("link mature %d: %v", i, err)
		}
	}
	for i := 0; i < 3; i++ {
		writePerfParquetFile(t, dirStarve, fmt.Sprintf("zzz-%03d-small.parquet", i), perfRows(fmt.Sprintf("st%d", i), 2, base))
	}
	if removed, err := st.CompactPartition(ctx, "ws_starve", base.Format(partitionDateFmt)); err != nil || removed != 3 {
		t.Fatalf("starvation CompactPartition removed=%d err=%v, want 3", removed, err)
	}
	starveAfter, err := partitionFiles(dirStarve)
	if err != nil || len(starveAfter) != 261 {
		t.Fatalf("starvation files after=%d err=%v, want 261", len(starveAfter), err)
	}

	dir32 := t.TempDir()
	for i := 0; i < 40; i++ {
		writePerfParquetFile(t, dir32, fmt.Sprintf("f_%03d.parquet", i), perfRows(fmt.Sprintf("p%02d", i), 1, base))
	}
	_, cands32, _, err := listCompactionCandidates(dir32)
	if err != nil {
		t.Fatalf("listCompactionCandidates 32: %v", err)
	}
	sel32, err := st.selectCompactionFiles(ctx, cands32, 2)
	if err != nil || len(sel32) != 32 {
		t.Fatalf("32 cap selected=%d err=%v, want 32", len(sel32), err)
	}

	largeData := encodeLargePerfParquet(t, maxCompactionBatchBytes/4, maxCompactionBatchBytes/3)
	dirCap := t.TempDir()
	for i := 0; i < 5; i++ {
		p := filepath.Join(dirCap, fmt.Sprintf("big_%02d.parquet", i))
		if err := os.WriteFile(p, largeData, 0o600); err != nil {
			t.Fatalf("write large %d: %v", i, err)
		}
	}
	_, candsCap, _, err := listCompactionCandidates(dirCap)
	if err != nil {
		t.Fatalf("listCompactionCandidates cap: %v", err)
	}
	selCap, err := st.selectCompactionFiles(ctx, candsCap, 2)
	if err != nil || len(selCap) != 3 {
		t.Fatalf("byte cap selected=%d err=%v, want 3", len(selCap), err)
	}
	// Auto-compaction minGroup=4 must still select 3 byte-limited Tier 2 files when >= 4 candidates exist.
	selAutoCap, err := st.selectCompactionFiles(ctx, candsCap, 4)
	if err != nil || len(selAutoCap) != 3 {
		t.Fatalf("auto byte cap selected=%d err=%v, want 3", len(selAutoCap), err)
	}
	var totalSel int64
	for i, f := range selCap {
		want := filepath.Join(dirCap, fmt.Sprintf("big_%02d.parquet", i))
		if f.path != want {
			t.Fatalf("byte cap selected[%d]=%s, want %s", i, f.path, want)
		}
		info, err := os.Stat(f.path)
		if err != nil {
			t.Fatalf("stat selected: %v", err)
		}
		totalSel += info.Size()
	}
	if totalSel > maxCompactionBatchBytes {
		t.Fatalf("selected bytes=%d exceed %d", totalSel, maxCompactionBatchBytes)
	}

	st2, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore second: %v", err)
	}
	defer st2.Close()
	const ws2 = "ws_compact_skip"
	dayOld := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dayNew := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	dirOld := filepath.Join(st2.baseDir, ws2, "dt="+dayOld.Format(partitionDateFmt))
	dirNew := filepath.Join(st2.baseDir, ws2, "dt="+dayNew.Format(partitionDateFmt))
	for i := 0; i < 3; i++ {
		writePerfParquetFile(t, dirOld, fmt.Sprintf("000000000000000000%d-old.parquet", i), perfRows(fmt.Sprintf("o%d", i), 2, dayOld))
	}
	var maturePaths []string
	var matureInfos []os.FileInfo
	for i := 0; i < 2; i++ {
		if err := os.MkdirAll(dirNew, 0o750); err != nil {
			t.Fatalf("mkdir mature dir: %v", err)
		}
		p := filepath.Join(dirNew, fmt.Sprintf("000000000000000000%d-mature.parquet", i))
		if err := os.WriteFile(p, matureData, 0o600); err != nil {
			t.Fatalf("write partition mature: %v", err)
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat partition mature: %v", err)
		}
		maturePaths = append(maturePaths, p)
		matureInfos = append(matureInfos, info)
	}
	removed, err = st2.CompactWorkspace(ctx, ws2, 2)
	if err != nil || removed != 3 {
		t.Fatalf("CompactWorkspace removed=%d err=%v, want 3", removed, err)
	}
	for i, p := range maturePaths {
		after, err := os.Stat(p)
		if err != nil || !os.SameFile(matureInfos[i], after) || !after.ModTime().Equal(matureInfos[i].ModTime()) {
			t.Fatalf("mature partition file %s changed: err=%v", p, err)
		}
	}
	oldFiles, err := partitionFiles(dirOld)
	if err != nil || len(oldFiles) != 1 {
		t.Fatalf("old partition files=%v err=%v, want 1", oldFiles, err)
	}
	newFiles, err := partitionFiles(dirNew)
	if err != nil || len(newFiles) != 2 {
		t.Fatalf("new partition files=%v err=%v, want 2", newFiles, err)
	}
}
