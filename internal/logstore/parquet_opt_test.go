package logstore

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/format"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestParquetColumnStringBoundsHelpers(t *testing.T) {
	rg := func(md format.ColumnMetaData) format.RowGroup {
		md.Type = format.ByteArray
		return format.RowGroup{NumRows: 1, Columns: []format.ColumnChunk{{MetaData: md}}}
	}
	if lo, hi, ok := columnStringBounds(format.Statistics{MinValue: []byte("alpha"), MaxValue: []byte("omega")}); !ok || lo != "alpha" || hi != "omega" {
		t.Fatalf("modern bounds = %q/%q/%v", lo, hi, ok)
	}
	if lo, hi, ok := columnStringBounds(format.Statistics{Min: []byte("beta"), Max: []byte("gamma")}); !ok || lo != "beta" || hi != "gamma" {
		t.Fatalf("legacy bounds = %q/%q/%v", lo, hi, ok)
	}
	if _, _, ok := columnStringBounds(format.Statistics{}); ok {
		t.Fatal("empty statistics accepted")
	}
	if _, _, ok := columnStringBounds(format.Statistics{MinValue: []byte("z"), MaxValue: []byte("a")}); ok {
		t.Fatal("inverted bounds accepted")
	}
	good := rowGroupStringBounds(rg(format.ColumnMetaData{PathInSchema: []string{"source"}, NumValues: 1, Statistics: format.Statistics{MinValue: []byte("audit"), MaxValue: []byte("sshd")}}), "source")
	if !good.ok || good.min != "audit" || good.max != "sshd" {
		t.Fatalf("good row group bounds = %+v", good)
	}
	for _, bad := range []format.ColumnMetaData{
		{PathInSchema: []string{"source"}, NumValues: 2, Statistics: format.Statistics{MinValue: []byte("a"), MaxValue: []byte("b")}},
		{PathInSchema: []string{"source"}, NumValues: 1, Statistics: format.Statistics{MinValue: []byte("a"), MaxValue: []byte("b"), NullCount: 1}},
	} {
		if got := rowGroupStringBounds(rg(bad), "source"); got.ok {
			t.Fatalf("bad metadata accepted: %+v", got)
		}
	}
	badType := format.RowGroup{NumRows: 1, Columns: []format.ColumnChunk{{MetaData: format.ColumnMetaData{
		PathInSchema: []string{"source"}, Type: format.Int64, NumValues: 1, Statistics: format.Statistics{MinValue: []byte("a"), MaxValue: []byte("b")},
	}}}}
	if rowGroupStringBounds(badType, "source").ok {
		t.Fatal("non-byte-array column accepted")
	}
	if rowGroupStringBounds(format.RowGroup{NumRows: 0}, "source").ok {
		t.Fatal("zero-row group accepted")
	}
}

func TestParquetStringStatsPruningSoundness(t *testing.T) {
	bounds := func(lo, hi string) parquetStringBounds {
		return parquetStringBounds{min: lo, max: hi, ok: true}
	}
	if !asciiFoldRangePrunes(bounds("sshd", "sshd"), "audit") {
		t.Fatal("source range should prune")
	}
	if asciiFoldRangePrunes(bounds("AUDIT", "AUDIT"), "audit") {
		t.Fatal("case variants should not prune")
	}
	if asciiFoldRangePrunes(bounds("sshd", "sshd"), "SSHD") {
		t.Fatal("uppercase target should not prune matching lowercase bounds")
	}
	if !asciiFoldRangePrunes(bounds("sshd", "sshd"), "ssh") {
		t.Fatal("ssh should prune sshd-only range")
	}
	if !asciiFoldRangePrunes(bounds("ssh", "ssh"), "sshd") {
		t.Fatal("sshd should prune ssh-only range")
	}
	if asciiFoldRangePrunes(bounds("SSHD", "sshd"), "sshd") {
		t.Fatal("mixed case range containing sshd must not prune")
	}
	if asciiFoldRangePrunes(bounds("a", "z"), "Ä") {
		t.Fatal("non-ASCII target must fail closed")
	}
	if !asciiFoldRangePrunes(bounds("b", "b"), "A") {
		t.Fatal("ASCII uppercase target should prune lowercase-outside range")
	}
	if !excludedSourcePrunes(bounds("Audit", "Audit"), "audit") {
		t.Fatal("excluded constant source should prune")
	}
	if excludedSourcePrunes(bounds("audit", "sshd"), "audit") {
		t.Fatal("mixed source range must not prune by exclude")
	}
	if !hostBoundsPrune(bounds("h1", "h3"), "h9", nil) {
		t.Fatal("host outside bounds should prune")
	}
	if !hostBoundsPrune(bounds("h1", "h3"), "H1", nil) {
		t.Fatal("case-sensitive host outside ASCII range should prune")
	}
	if hostBoundsPrune(bounds("h1", "h3"), "h2", nil) {
		t.Fatal("exact host inside range must not prune")
	}
	if hostBoundsPrune(bounds("h1", "h3"), "", []string{"h2", "h9"}) {
		t.Fatal("wanted host inside range must not prune")
	}
	if !hostBoundsPrune(bounds("h1", "h3"), "", []string{"a", "h9"}) {
		t.Fatal("no wanted host inside range should prune")
	}
	sc := scanBounds{source: "EBPF", excludeSource: "audit", category: "AUTH", severity: "HIGH", wantHosts: []string{"h1", "h9"}}
	if sc.prunesSummary(parquetRowGroupSummary{
		rows: 1, tsOK: true,
		host: bounds("h1", "h2"), source: bounds("ebpf", "ebpf"), category: bounds("auth", "auth"), severity: bounds("high", "high"),
	}) {
		t.Fatal("matching group wrongly pruned")
	}
	if sc.prunesFileBounds(bounds("h1", "h3"), bounds("audit", "audit"), bounds("auth", "auth"), bounds("high", "high")) == false {
		t.Fatal("excluded-only source file should prune")
	}
}

func buildMixedPartition(t *testing.T, st *ParquetStore, ws string, base time.Time) {
	t.Helper()
	dir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
	rows := make([]parquetRow, 0, 240)
	add := func(i int, src, host, cat, sev string, ts time.Time) {
		rows = append(rows, parquetRow{
			ID: fmt.Sprintf("%s_%s_%03d", src, host, i), WorkspaceID: ws, HostID: host, Hostname: "host-" + host,
			Timestamp: ts.UnixNano(), Source: src, Category: cat, Severity: sev, Actor: "alice",
			Message: strings.Repeat("payload ", 8) + fmt.Sprintf("%d", i), FieldsJSON: fmt.Sprintf(`{"i":"%d"}`, i),
		})
	}
	for i := 0; i < 30; i++ {
		add(i, "audit", "h2", "sec", "high", base.Add(time.Duration(i)*time.Second))
		add(i, "ebpf", "h1", "proc", "low", base.Add(2*time.Hour+time.Duration(i)*time.Second))
		add(i, "sshd", "h3", "auth", "medium", base.Add(4*time.Hour+time.Duration(i)*time.Second))
	}
	for i := 0; i < len(rows); i += 80 {
		end := min(i+80, len(rows))
		writePerfParquetFile(t, dir, fmt.Sprintf("%03d-mix.parquet", i/80), rows[i:end])
	}
}

func TestParquetStatsPruningEndToEnd(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()
	base := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	const ws = "ws_prune_opt"
	buildMixedPartition(t, st, ws, base)
	if _, err := st.CompactPartition(ctx, ws, base.Format(partitionDateFmt)); err != nil {
		t.Fatalf("CompactPartition: %v", err)
	}
	files, err := partitionFiles(filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt)))
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%v err=%v", files, err)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	info, _ := f.Stat()
	pf, err := parquet.OpenFile(f, info.Size())
	f.Close()
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if len(pf.Metadata().RowGroups) < 3 {
		t.Fatalf("row groups=%d, want >= 3", len(pf.Metadata().RowGroups))
	}
	for _, rg := range pf.Metadata().RowGroups {
		src := rowGroupStringBounds(rg, "source")
		if !src.ok || src.min != src.max {
			t.Fatalf("compacted row group source bounds=%+v, want tight uniform source", src)
		}
	}

	check := func(name string, q models.LogQuery, want int, wantSources []string) models.LogQueryResult {
		t.Helper()
		st.prunedRowGroups.Store(0)
		res := mustQuery(t, st, ws, q)
		if res.Total != want || len(res.Events) != want {
			t.Fatalf("%s total=%d events=%d, want %d", name, res.Total, len(res.Events), want)
		}
		if st.prunedRowGroups.Load() == 0 {
			t.Fatalf("%s did not prune row groups", name)
		}
		if len(wantSources) > 0 {
			for _, evt := range res.Events {
				if !strings.EqualFold(evt.Source, wantSources[0]) {
					t.Fatalf("%s event source=%q, want %q", name, evt.Source, wantSources[0])
				}
			}
		}
		return res
	}
	check("source", models.LogQuery{Source: "ebpf"}, 30, []string{"ebpf"})
	check("source ci", models.LogQuery{Source: "EBPF"}, 30, []string{"ebpf"})
	check("exclude", models.LogQuery{ExcludeSource: "audit"}, 60, nil)
	check("category", models.LogQuery{Category: "AUTH"}, 30, []string{"sshd"})
	check("severity", models.LogQuery{Severity: models.SeverityHigh}, 30, []string{"audit"})
	check("host", models.LogQuery{HostID: "h1"}, 30, []string{"ebpf"})
	nonASCII := mustQuery(t, st, ws, models.LogQuery{Source: "Ä"})
	if nonASCII.Total != 0 || nonASCII.Partial {
		t.Fatalf("non-ascii result=%+v", nonASCII)
	}
	st.prunedRowGroups.Store(0)
	rt, err := st.QueryRuntimeByHosts(ctx, ws, MultiHostRuntimeQuery{HostIDs: []string{"h1", "h9"}})
	if err != nil {
		t.Fatalf("QueryRuntimeByHosts: %v", err)
	}
	if len(rt.Events["h1"]) != 30 || len(rt.Events["h9"]) != 0 {
		t.Fatalf("runtime events h1=%d h9=%d", len(rt.Events["h1"]), len(rt.Events["h9"]))
	}
	if st.prunedRowGroups.Load() == 0 {
		t.Fatal("runtime host/source pruning did not prune row groups")
	}

	const wsFile = "ws_file_prune"
	fileDir := filepath.Join(st.baseDir, wsFile, "dt="+base.Format(partitionDateFmt))
	writePerfParquetFile(t, fileDir, "0001-sshd.parquet", perfRows("fp", 5, base))
	if _, err := st.Stats(ctx, wsFile); err != nil {
		t.Fatalf("Stats: %v", err)
	}
	reads := st.footerReads.Load()
	st.prunedRowGroups.Store(0)
	fileRes := mustQuery(t, st, wsFile, models.LogQuery{Source: "ebpf"})
	if fileRes.Total != 0 || fileRes.ScannedCount != 0 || fileRes.Partial {
		t.Fatalf("file prune result=%+v", fileRes)
	}
	if st.prunedRowGroups.Load() == 0 {
		t.Fatal("file-level string pruning did not count pruned groups")
	}
	if st.footerReads.Load() != reads {
		t.Fatalf("file-pruned query performed footer reads: %d -> %d", reads, st.footerReads.Load())
	}
}

func refFilterEvents(events []models.SecurityLogEvent, host, source, exclude, category, severity string) []models.SecurityLogEvent {
	out := make([]models.SecurityLogEvent, 0)
	for _, e := range events {
		if host != "" && e.HostID != host {
			continue
		}
		if source != "" && !strings.EqualFold(e.Source, source) {
			continue
		}
		if exclude != "" && strings.EqualFold(e.Source, exclude) {
			continue
		}
		if category != "" && !strings.EqualFold(e.Category, category) {
			continue
		}
		if severity != "" && !strings.EqualFold(string(e.Severity), severity) {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.After(out[j].Timestamp)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

func TestParquetNarrowProjectionParityDenseAndSparse(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()
	base := time.Date(2026, 7, 2, 0, 0, 0, 0, time.UTC)
	const ws = "ws_narrow_parity"
	hosts := []string{"h1", "h2", "h3", "h4"}
	sources := []string{"ebpf", "sshd", "audit", "linux"}
	cats := []string{"proc", "auth", "sec"}
	sevs := []models.Severity{models.SeverityLow, models.SeverityMedium, models.SeverityHigh}
	const total = 2400
	events := make([]models.SecurityLogEvent, 0, total)
	for i := 0; i < total; i++ {
		src := sources[i%len(sources)]
		if i%11 == 0 {
			src = "ebpf"
		}
		host := hosts[i%len(hosts)]
		if src == "ebpf" && i%3 != 0 {
			host = "h1"
		}
		events = append(events, models.SecurityLogEvent{
			ID:          fmt.Sprintf("np_%05d", i),
			WorkspaceID: ws,
			HostID:      host,
			Hostname:    "host-" + host,
			Timestamp:   base.Add(time.Duration(i/3) * time.Second),
			Source:      src,
			Category:    cats[i%len(cats)],
			Severity:    sevs[i%len(sevs)],
			Actor:       fmt.Sprintf("user-%d", i%17),
			SrcIP:       fmt.Sprintf("10.0.0.%d", i%251),
			Process:     "proc-" + fmt.Sprint(i%7),
			Message:     strings.Repeat("wide-message ", 6) + fmt.Sprint(i),
			Fields:      map[string]string{"seq": fmt.Sprint(i), "rule": "r" + fmt.Sprint(i%5)},
		})
	}
	for start := 0; start < len(events); start += 600 {
		if err := st.Append(ctx, ws, events[start:start+600]); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if _, err := st.CompactPartition(ctx, ws, base.Format(partitionDateFmt)); err != nil {
		t.Fatalf("CompactPartition: %v", err)
	}
	cases := []struct {
		name                  string
		host, source, exclude string
		category, severity    string
		limit                 int
	}{
		{"dense host source", "h1", "ebpf", "", "", "", 150},
		{"sparse host source", "h3", "sshd", "", "", "", 25},
		{"category severity", "", "", "", "auth", "high", 40},
		{"exclude source", "", "", "audit", "", "", 120},
		{"all", "", "", "", "", "", 333},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := models.LogQuery{HostID: tc.host, Source: tc.source, ExcludeSource: tc.exclude, Category: tc.category, Severity: models.Severity(tc.severity), Limit: tc.limit}
			want := refFilterEvents(events, tc.host, tc.source, tc.exclude, tc.category, tc.severity)
			limit := tc.limit
			if limit <= 0 {
				limit = defaultQueryLimit
			}
			res := mustQuery(t, st, ws, q)
			wantReturned := min(len(want), limit)
			if res.Total != len(want) || res.MatchedCount != len(want) || res.ReturnedCount != wantReturned || len(res.Events) != wantReturned {
				t.Fatalf("result total=%d matched=%d returned=%d len=%d, want total=%d returned=%d", res.Total, res.MatchedCount, res.ReturnedCount, len(res.Events), len(want), wantReturned)
			}
			if !eventsEqual(res.Events, want[:wantReturned]) {
				for i := 0; i < min(len(res.Events), wantReturned); i++ {
					if !reflect.DeepEqual(res.Events[i], want[i]) {
						t.Fatalf("events mismatch for %s at %d:\n got=%#v\nwant=%#v", tc.name, i, res.Events[i], want[i])
					}
				}
				t.Fatalf("events mismatch for %s (len %d vs %d)", tc.name, len(res.Events), wantReturned)
			}
			if res.Truncated != (len(want) > limit) {
				t.Fatalf("truncated=%v, want %v", res.Truncated, len(want) > limit)
			}
			if page := mustQueryPage(t, st, ws, q); !eventsEqual(page.Events, res.Events) || page.NextCursor != res.NextCursor || page.Truncated != res.Truncated {
				t.Fatalf("QueryPage mismatch: page=%+v full=%+v", page, res)
			}
		})
	}
	rt, err := st.QueryRuntimeByHosts(ctx, ws, MultiHostRuntimeQuery{HostIDs: []string{"h1", "h3", "h4"}, PerHostLimit: 17})
	if err != nil {
		t.Fatalf("QueryRuntimeByHosts: %v", err)
	}
	for _, host := range []string{"h1", "h3", "h4"} {
		ref := mustQuery(t, st, ws, models.LogQuery{HostID: host, Source: "ebpf", Limit: 17})
		if !eventsEqual(rt.Events[host], ref.Events) {
			t.Fatalf("runtime host %s mismatch len=%d ref=%d", host, len(rt.Events[host]), len(ref.Events))
		}
	}
	sparse, err := st.QueryRuntimeByHosts(ctx, ws, MultiHostRuntimeQuery{HostIDs: []string{"missing", "h4"}, PerHostLimit: 5})
	if err != nil {
		t.Fatalf("sparse runtime: %v", err)
	}
	for _, host := range []string{"missing", "h4"} {
		ref := mustQuery(t, st, ws, models.LogQuery{HostID: host, Source: "ebpf", Limit: 5})
		if !eventsEqual(sparse.Events[host], ref.Events) {
			t.Fatalf("sparse runtime host %s mismatch", host)
		}
	}
}

func mustQueryPage(t *testing.T, st *ParquetStore, ws string, q models.LogQuery) models.LogQueryResult {
	t.Helper()
	res, err := st.QueryPage(context.Background(), ws, q)
	if err != nil {
		t.Fatalf("QueryPage: %v", err)
	}
	return res
}

func assertDescendingOrder(t *testing.T, events []models.SecurityLogEvent) {
	t.Helper()
	for i := 1; i < len(events); i++ {
		prev, cur := events[i-1], events[i]
		if cur.Timestamp.After(prev.Timestamp) || (cur.Timestamp.Equal(prev.Timestamp) && cur.ID > prev.ID) {
			t.Fatalf("order violation at %d: %s/%v after %s/%v", i, cur.ID, cur.Timestamp, prev.ID, prev.Timestamp)
		}
	}
}

func TestParquetCompactionClusteringOrderDedupAndCursors(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()
	base := time.Date(2026, 7, 3, 0, 0, 0, 0, time.UTC)
	const ws = "ws_cluster"
	dir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
	rows := make([]parquetRow, 0, 5200)
	for i := 0; i < 2500; i++ {
		ts := base.Add(time.Duration(i%3600) * time.Second)
		rows = append(rows, parquetRow{
			ID: fmt.Sprintf("eb_%05d", i), WorkspaceID: ws, HostID: fmt.Sprintf("h%d", i%3), Hostname: "n",
			Timestamp: ts.UnixNano(), Source: "ebpf", Category: "proc", Severity: "low", Message: fmt.Sprintf("ebpf %d", i), FieldsJSON: `{"k":"v"}`,
		})
		rows = append(rows, parquetRow{
			ID: fmt.Sprintf("ss_%05d", i), WorkspaceID: ws, HostID: fmt.Sprintf("h%d", (i+1)%3), Hostname: "n",
			Timestamp: base.Add(2*time.Hour + time.Duration(i%3600)*time.Second).UnixNano(), Source: "sshd", Category: "auth", Severity: "high", Message: fmt.Sprintf("sshd %d", i), FieldsJSON: `{"k":"v"}`,
		})
	}
	// Duplicate matrix: non-audit duplicates collapse, exact audit duplicates collapse, distinct audit rows stay.
	dupTS := base.Add(30 * time.Minute).UnixNano()
	rows = append(rows,
		parquetRow{ID: "dup_e1", WorkspaceID: ws, HostID: "h1", Timestamp: dupTS, Source: "ebpf", Message: "first"},
		parquetRow{ID: "dup_e1", WorkspaceID: ws, HostID: "h1", Timestamp: dupTS, Source: "ebpf", Message: "second"},
		parquetRow{ID: "dup_a1", WorkspaceID: ws, HostID: "h2", Timestamp: dupTS, Source: "audit", Message: "audit-a"},
		parquetRow{ID: "dup_a1", WorkspaceID: ws, HostID: "h2", Timestamp: dupTS, Source: "audit", Message: "audit-a"},
		parquetRow{ID: "dup_a1", WorkspaceID: ws, HostID: "h2", Timestamp: dupTS, Source: "audit", Message: "audit-b"},
	)
	for i := 0; i < len(rows); i += 900 {
		end := min(i+900, len(rows))
		writePerfParquetFile(t, dir, fmt.Sprintf("%03d-in.parquet", i/900), rows[i:end])
	}
	removed, err := st.CompactPartition(ctx, ws, base.Format(partitionDateFmt))
	if err != nil || removed == 0 {
		t.Fatalf("CompactPartition removed=%d err=%v", removed, err)
	}
	files, err := partitionFiles(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%v err=%v", files, err)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	info, _ := f.Stat()
	pf, err := parquet.OpenFile(f, info.Size())
	if err != nil {
		f.Close()
		t.Fatalf("OpenFile: %v", err)
	}
	if len(pf.Metadata().RowGroups) < 3 {
		f.Close()
		t.Fatalf("row groups=%d, want clustered multiple groups", len(pf.Metadata().RowGroups))
	}
	for i, rg := range pf.Metadata().RowGroups {
		s := summarizeRowGroup(rg)
		if !s.tsOK || !s.source.ok || s.source.min != s.source.max {
			f.Close()
			t.Fatalf("row group %d not clustered tight: %+v", i, s)
		}
		reader := parquet.NewGenericRowGroupReader[parquetRow](pf.RowGroups()[i])
		var buf [256]parquetRow
		var prev *parquetRow
		for {
			n, err := reader.Read(buf[:])
			for _, row := range buf[:n] {
				if prev != nil && (row.Timestamp > prev.Timestamp || (row.Timestamp == prev.Timestamp && row.ID > prev.ID)) {
					f.Close()
					t.Fatalf("row group %d not sorted at %s after %s", i, row.ID, prev.ID)
				}
				cp := row
				prev = &cp
			}
			if err != nil {
				break
			}
		}
		reader.Close()
	}
	f.Close()

	wantTotal := len(rows) - 2
	all := mustQuery(t, st, ws, models.LogQuery{Limit: maxQueryLimit})
	if all.Total != wantTotal || len(all.Events) != maxQueryLimit {
		t.Fatalf("all total=%d events=%d, want %d/%d", all.Total, len(all.Events), wantTotal, maxQueryLimit)
	}
	assertDescendingOrder(t, all.Events)
	var collected []models.SecurityLogEvent
	cursor := ""
	pages := 0
	for {
		page := mustQueryPage(t, st, ws, models.LogQuery{Limit: 137, Cursor: cursor})
		if len(page.Events) > 137 {
			t.Fatalf("page returned %d", len(page.Events))
		}
		assertDescendingOrder(t, page.Events)
		collected = append(collected, page.Events...)
		pages++
		if !page.Truncated {
			break
		}
		if page.NextCursor == "" {
			t.Fatalf("page %d truncated without cursor", pages)
		}
		cursor = page.NextCursor
		if pages > 100 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(collected) != wantTotal {
		t.Fatalf("collected=%d, want %d", len(collected), wantTotal)
	}
	assertDescendingOrder(t, collected)
	seenDupE1, seenDupAudit := 0, 0
	for _, evt := range collected {
		switch evt.ID {
		case "dup_e1":
			seenDupE1++
		case "dup_a1":
			seenDupAudit++
		}
	}
	if seenDupE1 != 1 {
		t.Fatalf("non-audit duplicate count=%d, want 1", seenDupE1)
	}
	if seenDupAudit != 2 {
		t.Fatalf("distinct audit duplicate count=%d, want 2", seenDupAudit)
	}
	// Verify row-group overlap inside a bucket still merges strictly by timestamp/id.
	mid := mustQuery(t, st, ws, models.LogQuery{Since: base.Add(20 * time.Minute), Until: base.Add(90 * time.Minute), Limit: 500})
	if mid.Total == 0 || len(mid.Events) == 0 {
		t.Fatalf("mid range empty: %+v", mid)
	}
	assertDescendingOrder(t, mid.Events)
	for _, evt := range mid.Events {
		if evt.Timestamp.Before(base.Add(20*time.Minute)) || evt.Timestamp.After(base.Add(90*time.Minute)) {
			t.Fatalf("range violation: %v", evt.Timestamp)
		}
	}
	auditSeen := 0
	partial, warnings, err := st.ScanAuditEvents(ctx, ws, func(evt models.SecurityLogEvent) error {
		if !strings.EqualFold(evt.Source, "audit") {
			return fmt.Errorf("non-audit event %q", evt.Source)
		}
		auditSeen++
		return nil
	})
	if err != nil || partial || len(warnings) != 0 || auditSeen != 2 {
		t.Fatalf("ScanAuditEvents audit=%d partial=%v warnings=%v err=%v", auditSeen, partial, warnings, err)
	}
}

func TestParquetQueryPageEarlyStopAndFullParity(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()
	base := time.Date(2026, 7, 4, 0, 0, 0, 0, time.UTC)
	const ws = "ws_page"
	const total = 900
	events := make([]models.SecurityLogEvent, 0, total)
	for i := 0; i < total; i++ {
		events = append(events, models.SecurityLogEvent{
			ID: fmt.Sprintf("pg_%05d", i), HostID: "h1", Timestamp: base.Add(time.Duration(i) * time.Second),
			Source: "sshd", Category: "auth", Severity: models.SeverityHigh, Actor: "root",
			Message: fmt.Sprintf("login %d", i), Fields: map[string]string{"n": fmt.Sprint(i)},
		})
	}
	if err := st.Append(ctx, ws, events); err != nil {
		t.Fatalf("Append: %v", err)
	}
	q := models.LogQuery{HostID: "h1", Source: "sshd", Category: "auth", Severity: models.SeverityHigh, Limit: 10}
	full := mustQuery(t, st, ws, q)
	if full.Total != total || !full.Truncated || len(full.Events) != 10 {
		t.Fatalf("full=%+v", full)
	}
	page1 := mustQueryPage(t, st, ws, q)
	if page1.ReturnedCount != 10 || len(page1.Events) != 10 || !page1.Truncated || page1.NextCursor != full.NextCursor {
		t.Fatalf("page1=%+v full cursor=%q", page1, full.NextCursor)
	}
	if page1.Total != 11 || page1.MatchedCount != 11 {
		t.Fatalf("page1 should stop at limit+1 matches, got total=%d matched=%d", page1.Total, page1.MatchedCount)
	}
	if page1.ScannedCount != 11 || full.ScannedCount < total {
		t.Fatalf("early stop scanned=%d full scanned=%d", page1.ScannedCount, full.ScannedCount)
	}
	if !eventsEqual(page1.Events, full.Events) {
		t.Fatal("page1 events differ from full query first page")
	}
	var got []models.SecurityLogEvent
	cursor := ""
	pages := 0
	for {
		p := mustQueryPage(t, st, ws, models.LogQuery{HostID: "h1", Source: "sshd", Category: "auth", Severity: models.SeverityHigh, Limit: 100, Cursor: cursor})
		got = append(got, p.Events...)
		pages++
		if !p.Truncated {
			if p.NextCursor != "" {
				t.Fatalf("final page cursor=%q", p.NextCursor)
			}
			break
		}
		cursor = p.NextCursor
	}
	if len(got) != total || pages != 9 {
		t.Fatalf("pages=%d got=%d, want 9/%d", pages, len(got), total)
	}
	all := mustQuery(t, st, ws, models.LogQuery{HostID: "h1", Source: "sshd", Category: "auth", Severity: models.SeverityHigh, Limit: maxQueryLimit})
	if !eventsEqual(got, all.Events) {
		t.Fatal("paged events differ from full query")
	}
	textQ := models.LogQuery{Actor: "ROOT", Query: "login", Limit: 10}
	textFull := mustQuery(t, st, ws, textQ)
	textPage := mustQueryPage(t, st, ws, textQ)
	if textPage.NextCursor != textFull.NextCursor || !eventsEqual(textPage.Events, textFull.Events) || textPage.Total != 11 {
		t.Fatalf("text page=%+v full=%+v", textPage, textFull)
	}
	short := mustQueryPage(t, st, ws, models.LogQuery{HostID: "h1", Source: "sshd", Category: "auth", Severity: models.SeverityHigh, Limit: 5000})
	fullShort := mustQuery(t, st, ws, models.LogQuery{HostID: "h1", Source: "sshd", Category: "auth", Severity: models.SeverityHigh, Limit: 5000})
	if short.Truncated || len(short.Events) != total || short.Total != fullShort.Total || short.ScannedCount != fullShort.ScannedCount || short.NextCursor != "" {
		t.Fatalf("short page=%+v full=%+v", short, fullShort)
	}
	if _, err := st.QueryPage(ctx, ws, models.LogQuery{Cursor: "bad-cursor"}); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}

func TestParquetDamagedFileOverwriteNotTrustedFromCache(t *testing.T) {
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()
	base := time.Date(2026, 7, 5, 0, 0, 0, 0, time.UTC)
	const ws = "ws_damage_cache"
	dir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
	target := writePerfParquetFile(t, dir, "0001-target.parquet", perfRows("ok", 3, base))
	writePerfParquetFile(t, dir, "0002-peer.parquet", perfRows("peer", 2, base))
	if res := mustQuery(t, st, ws, models.LogQuery{Limit: 10}); res.Total != 5 || res.Partial {
		t.Fatalf("initial query=%+v", res)
	}
	goodData, err := encodePartitionBytes(perfRows("dmg", 4200, base))
	if err != nil {
		t.Fatalf("encodePartitionBytes: %v", err)
	}
	damaged := corruptRowGroupZeroRows(t, goodData)
	if err := os.WriteFile(target, damaged, 0o600); err != nil {
		t.Fatalf("overwrite target: %v", err)
	}
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(target, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	res := mustQuery(t, st, ws, models.LogQuery{Limit: 10})
	if !res.Partial || len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "0001-target.parquet") {
		t.Fatalf("overwritten damaged query=%+v", res)
	}
	if res.Total != 2 || len(res.Events) != 2 {
		t.Fatalf("peer events total=%d len=%d, want 2", res.Total, len(res.Events))
	}
	if sc, err := openParquetFileScanner(target, scanBounds{}, nil); err == nil {
		sc.close()
		t.Fatal("openParquetFileScanner accepted damaged file")
	}
}

func TestParquetReviewRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("QueryPage stops across multiple day partitions", func(t *testing.T) {
		st, err := NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		st.disableAutoCompact = true
		const ws = "ws_page_days"
		d1 := time.Date(2026, 7, 3, 12, 0, 0, 0, time.UTC)
		d2 := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
		d3 := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
		for _, day := range []time.Time{d1, d2, d3} {
			evts := make([]models.SecurityLogEvent, 20)
			for i := range evts {
				evts[i] = models.SecurityLogEvent{
					ID: fmt.Sprintf("e_%s_%02d", day.Format("02"), i), HostID: "h1",
					Timestamp: day.Add(time.Duration(i) * time.Second), Source: "sshd", Message: "needle match",
				}
			}
			if err := st.Append(ctx, ws, evts); err != nil {
				t.Fatal(err)
			}
		}
		res := mustQueryPage(t, st, ws, models.LogQuery{Source: "sshd", Limit: 10})
		if res.ReturnedCount != 10 || res.Total != 11 || res.MatchedCount != 11 || res.ScannedCount != 11 || !res.Truncated {
			t.Fatalf("multi-day QueryPage=%+v, want 10 returned and 11 total/matched/scanned", res)
		}
		// Older large non-matching partition must not be scanned after newer partition fills limit+1.
		st2, err := NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()
		st2.disableAutoCompact = true
		noise := make([]models.SecurityLogEvent, 500)
		for i := range noise {
			noise[i] = models.SecurityLogEvent{
				ID: fmt.Sprintf("n_%04d", i), HostID: "h1",
				Timestamp: d2.Add(time.Duration(i) * time.Second), Source: "sshd", Message: "noise only",
			}
		}
		hits := make([]models.SecurityLogEvent, 15)
		for i := range hits {
			hits[i] = models.SecurityLogEvent{
				ID: fmt.Sprintf("h_%02d", i), HostID: "h1",
				Timestamp: d3.Add(time.Duration(i) * time.Second), Source: "sshd", Message: "needle match",
			}
		}
		if err := st2.Append(ctx, ws, append(noise, hits...)); err != nil {
			t.Fatal(err)
		}
		res2 := mustQueryPage(t, st2, ws, models.LogQuery{Query: "needle", Limit: 10})
		if res2.ScannedCount != 11 || len(res2.Warnings) != 0 || res2.Total != 11 {
			t.Fatalf("text QueryPage scanned older partition: %+v", res2)
		}
	})

	t.Run("Unicode EqualFold pruning soundness", func(t *testing.T) {
		st, err := NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		st.disableAutoCompact = true
		const ws = "ws_unicode_fold"
		base := time.Date(2026, 7, 6, 12, 0, 0, 0, time.UTC)
		if err := st.Append(ctx, ws, []models.SecurityLogEvent{
			{ID: "u1", HostID: "h1", Timestamp: base.Add(3 * time.Second), Source: "\u212aernel", Category: "tas\u212a", Message: "kelvin"},
			{ID: "u2", HostID: "h1", Timestamp: base.Add(2 * time.Second), Source: "\u017fshd", Category: "a\u017f", Message: "longs"},
			{ID: "u3", HostID: "h1", Timestamp: base.Add(time.Second), Source: "sshd", Category: "at", Message: "ascii"},
			{ID: "u4", HostID: "h1", Timestamp: base, Source: "sshd", Category: "b", Message: "ascii2"},
		}); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			q    models.LogQuery
			want int
		}{
			{models.LogQuery{Source: "kernel"}, 1},
			{models.LogQuery{Source: "sshd"}, 3},
			{models.LogQuery{Category: "task"}, 1},
			{models.LogQuery{Category: "as"}, 1},
		} {
			got := mustQuery(t, st, ws, tc.q)
			if got.Total != tc.want {
				t.Fatalf("query %+v total=%d, want %d", tc.q, got.Total, tc.want)
			}
		}
	})

	t.Run("Valid file replacement refreshes metaCache and compaction keeps all rows", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewParquetStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		st.disableAutoCompact = true
		const ws = "ws_replace_valid"
		base := time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)
		partDir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
		f1 := writePerfParquetFile(t, partDir, "0001-a.parquet", perfRows("a", 3, base))
		writePerfParquetFile(t, partDir, "0002-b.parquet", perfRows("b", 2, base.Add(time.Hour)))
		if got := mustQuery(t, st, ws, models.LogQuery{Limit: 10}); got.Total != 5 {
			t.Fatalf("initial total=%d, want 5", got.Total)
		}
		bigData, err := encodePartitionBytes(perfRows("big", 4200, base))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f1, bigData, 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(time.Minute)
		if err := os.Chtimes(f1, future, future); err != nil {
			t.Fatal(err)
		}
		got := mustQuery(t, st, ws, models.LogQuery{Limit: 10})
		if got.Total != 4202 || got.Partial {
			t.Fatalf("replaced total=%d partial=%v, want 4202/false", got.Total, got.Partial)
		}
		st.disableAutoCompact = false
		if removed, err := st.CompactPartition(ctx, ws, base.Format(partitionDateFmt)); err != nil || removed != 2 {
			t.Fatalf("CompactPartition removed=%d err=%v, want 2/nil", removed, err)
		}
		if got2 := mustQuery(t, st, ws, models.LogQuery{Limit: 10}); got2.Total != 4202 {
			t.Fatalf("post-compact total=%d, want 4202", got2.Total)
		}
	})

	t.Run("Repeated compaction preserves distinct syslog and audit sharing key", func(t *testing.T) {
		st, err := NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		st.disableAutoCompact = true
		const ws = "ws_repeat_compact"
		base := time.Date(2026, 7, 8, 10, 0, 0, 0, time.UTC)
		if err := st.Append(ctx, ws, []models.SecurityLogEvent{
			{ID: "same", HostID: "h1", Timestamp: base, Source: "syslog", Message: "sys-1"},
			{ID: "same", HostID: "h1", Timestamp: base, Source: "audit", Message: "aud-1"},
			{ID: "same", HostID: "h1", Timestamp: base, Source: "audit", Message: "aud-2"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(ctx, ws, []models.SecurityLogEvent{
			{ID: "old1", HostID: "h1", Timestamp: base.Add(-time.Minute), Source: "sshd", Message: "old-1"},
		}); err != nil {
			t.Fatal(err)
		}
		st.disableAutoCompact = false
		if _, err := st.CompactPartition(ctx, ws, base.Format(partitionDateFmt)); err != nil {
			t.Fatal(err)
		}
		st.disableAutoCompact = true
		if err := st.Append(ctx, ws, []models.SecurityLogEvent{
			{ID: "old2", HostID: "h1", Timestamp: base.Add(-2 * time.Minute), Source: "sshd", Message: "old-2"},
		}); err != nil {
			t.Fatal(err)
		}
		st.disableAutoCompact = false
		if _, err := st.CompactPartition(ctx, ws, base.Format(partitionDateFmt)); err != nil {
			t.Fatal(err)
		}
		all := mustQuery(t, st, ws, models.LogQuery{Limit: 20})
		if all.Total != 5 {
			t.Fatalf("after 2 compactions total=%d, want 5", all.Total)
		}
		// Literal control-byte event IDs paginate cleanly without mangling.
		const wsID = "ws_literal_id"
		if err := st.Append(ctx, wsID, []models.SecurityLogEvent{
			{ID: "abc\x00skip:1", HostID: "h1", Timestamp: base, Source: "sshd", Message: "m1"},
			{ID: "abc", HostID: "h1", Timestamp: base, Source: "sshd", Message: "m2"},
		}); err != nil {
			t.Fatal(err)
		}
		p1 := mustQueryPage(t, st, wsID, models.LogQuery{Limit: 1})
		if len(p1.Events) != 1 || p1.Events[0].ID != "abc\x00skip:1" || !p1.Truncated {
			t.Fatalf("literal id page1=%+v", p1)
		}
		p2 := mustQueryPage(t, st, wsID, models.LogQuery{Limit: 1, Cursor: p1.NextCursor})
		if len(p2.Events) != 1 || p2.Events[0].ID != "abc" || p2.Truncated {
			t.Fatalf("literal id page2=%+v", p2)
		}
	})

	t.Run("Same-size same-mtime inode replacement invalidates metaCache", func(t *testing.T) {
		st, err := NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		st.disableAutoCompact = true
		const ws = "ws_inode_swap"
		base := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
		partDir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
		a := []parquetRow{{ID: "id1", WorkspaceID: ws, HostID: "aaa", Timestamp: base.UnixNano(), Source: "sshd", Message: "msg"}}
		b := []parquetRow{{ID: "id1", WorkspaceID: ws, HostID: "xyz", Timestamp: base.UnixNano(), Source: "sshd", Message: "msg"}}
		fPath := writePerfParquetFile(t, partDir, "0001-swap.parquet", a)
		infoA, err := os.Stat(fPath)
		if err != nil {
			t.Fatal(err)
		}
		if res := mustQuery(t, st, ws, models.LogQuery{HostID: "aaa"}); res.Total != 1 {
			t.Fatalf("initial host aaa=%d", res.Total)
		}
		tmp := writePerfParquetFile(t, t.TempDir(), "swap.parquet", b)
		if err := os.Chtimes(tmp, infoA.ModTime(), infoA.ModTime()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, fPath); err != nil {
			t.Fatal(err)
		}
		if res := mustQuery(t, st, ws, models.LogQuery{HostID: "xyz"}); res.Total != 1 {
			t.Fatalf("post-inode-swap host xyz=%d, want 1", res.Total)
		}
	})

	t.Run("Narrow materialize corrupt wide column skips damaged file instead of hard error", func(t *testing.T) {
		st, err := NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		st.disableAutoCompact = true
		const ws = "ws_corrupt_wide"
		base := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)
		partDir := filepath.Join(st.baseDir, ws, "dt="+base.Format(partitionDateFmt))
		goodRows := []parquetRow{
			{ID: "g1", WorkspaceID: ws, HostID: "h1", Timestamp: base.Add(3 * time.Second).UnixNano(), Source: "ebpf", Message: "healthy-1", FieldsJSON: "{}"},
			{ID: "g2", WorkspaceID: ws, HostID: "h1", Timestamp: base.Add(2 * time.Second).UnixNano(), Source: "ebpf", Message: "healthy-2", FieldsJSON: "{}"},
		}
		badRows := []parquetRow{
			{ID: "b1", WorkspaceID: ws, HostID: "h1", Timestamp: base.Add(4 * time.Second).UnixNano(), Source: "ebpf", Message: strings.Repeat("corrupt-message-payload-", 40), FieldsJSON: "{}"},
		}
		writePerfParquetFile(t, partDir, "0001-good.parquet", goodRows)
		badPath := writePerfParquetFile(t, partDir, "0002-bad.parquet", badRows)
		// Corrupt the message column chunk payload bytes while preserving footer and narrow columns.
		raw, err := os.ReadFile(badPath)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(badPath)
		if err != nil {
			t.Fatal(err)
		}
		info, _ := f.Stat()
		pf, err := parquet.OpenFile(f, info.Size())
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
		var msgOff, msgSize int64
		for _, col := range pf.Metadata().RowGroups[0].Columns {
			p := col.MetaData.PathInSchema
			if len(p) > 0 && p[len(p)-1] == "message" {
				msgOff = col.MetaData.DataPageOffset
				msgSize = col.MetaData.TotalCompressedSize
			}
		}
		f.Close()
		if msgOff <= 0 || msgSize <= 0 {
			t.Fatalf("failed to locate message column chunk: off=%d size=%d", msgOff, msgSize)
		}
		for i := msgOff; i < msgOff+msgSize && i < int64(len(raw)); i++ {
			raw[i] ^= 0xff
		}
		if err := os.WriteFile(badPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(time.Minute)
		_ = os.Chtimes(badPath, future, future)

		qRes, err := st.Query(ctx, ws, models.LogQuery{Limit: 10})
		if err != nil || !qRes.Partial || qRes.Total != 2 || len(qRes.Events) != 2 {
			t.Fatalf("narrow Query with corrupt wide col = %+v err=%v", qRes, err)
		}
		qLim1, err := st.Query(ctx, ws, models.LogQuery{Limit: 1})
		if err != nil || !qLim1.Partial || qLim1.Total != 2 || len(qLim1.Events) != 1 {
			t.Fatalf("narrow Query limit=1 with corrupt wide col = %+v err=%v", qLim1, err)
		}
		pRes, err := st.QueryPage(ctx, ws, models.LogQuery{Limit: 10})
		if err != nil || !pRes.Partial || len(pRes.Events) != 2 {
			t.Fatalf("narrow QueryPage with corrupt wide col = %+v err=%v", pRes, err)
		}
		rtRes, err := st.QueryRuntimeByHosts(ctx, ws, MultiHostRuntimeQuery{HostIDs: []string{"h1"}, PerHostLimit: 10})
		if err != nil || len(rtRes.Events["h1"]) != 2 {
			t.Fatalf("QueryRuntimeByHosts with corrupt wide col = %+v err=%v", rtRes, err)
		}

		// Multi-RG damaged file must drop all sibling row groups from the merge heap.
		const wsMulti = "ws_corrupt_multi_rg"
		mDir := filepath.Join(st.baseDir, wsMulti, "dt="+base.Format(partitionDateFmt))
		writeMultiRG := func(name string, rows []parquetRow) string {
			p := filepath.Join(mDir, name)
			_ = os.MkdirAll(mDir, 0o750)
			f, err := os.Create(p)
			if err != nil {
				t.Fatal(err)
			}
			w := parquet.NewGenericWriter[parquetRow](f, parquet.Compression(&parquet.Zstd))
			for _, r := range rows {
				if _, err := w.Write([]parquetRow{r}); err != nil {
					t.Fatal(err)
				}
				if err := w.Flush(); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			return p
		}
		ts := base.UnixNano()
		badMulti := writeMultiRG("0001-bad.parquet", []parquetRow{
			{ID: "9", WorkspaceID: wsMulti, HostID: "h1", Timestamp: ts, Source: "ebpf", Message: strings.Repeat("bad-rg0-", 30), FieldsJSON: "{}"},
			{ID: "6", WorkspaceID: wsMulti, HostID: "h1", Timestamp: ts, Source: "ebpf", Message: "bad-rg1-must-not-leak", FieldsJSON: "{}"},
			{ID: "8", WorkspaceID: wsMulti, HostID: "h1", Timestamp: ts, Source: "ebpf", Message: "bad-rg2-must-not-leak", FieldsJSON: "{}"},
			{ID: "5", WorkspaceID: wsMulti, HostID: "h1", Timestamp: ts, Source: "ebpf", Message: "bad-rg3-must-not-leak", FieldsJSON: "{}"},
		})
		writeMultiRG("0002-good.parquet", []parquetRow{
			{ID: "7", WorkspaceID: wsMulti, HostID: "h1", Timestamp: ts, Source: "ebpf", Message: "good-7", FieldsJSON: "{}"},
			{ID: "4", WorkspaceID: wsMulti, HostID: "h1", Timestamp: ts, Source: "ebpf", Message: "good-4", FieldsJSON: "{}"},
			{ID: "3", WorkspaceID: wsMulti, HostID: "h1", Timestamp: ts, Source: "ebpf", Message: "good-3", FieldsJSON: "{}"},
		})
		rawM, _ := os.ReadFile(badMulti)
		mf, _ := os.Open(badMulti)
		mInfo, _ := mf.Stat()
		mpf, _ := parquet.OpenFile(mf, mInfo.Size())
		for _, col := range mpf.Metadata().RowGroups[0].Columns {
			cp := col.MetaData.PathInSchema
			if len(cp) > 0 && cp[len(cp)-1] == "message" {
				for i := col.MetaData.DataPageOffset; i < col.MetaData.DataPageOffset+col.MetaData.TotalCompressedSize && i < int64(len(rawM)); i++ {
					rawM[i] ^= 0xff
				}
			}
		}
		mf.Close()
		_ = os.WriteFile(badMulti, rawM, 0o600)
		mRes, err := st.Query(ctx, wsMulti, models.LogQuery{Limit: 10})
		if err != nil || !mRes.Partial || len(mRes.Events) != 3 {
			t.Fatalf("multi-RG corrupt file leaked rows: events=%+v partial=%v err=%v", mRes.Events, mRes.Partial, err)
		}
		for _, evt := range mRes.Events {
			if evt.ID == "9" || evt.ID == "6" || evt.ID == "8" || evt.ID == "5" {
				t.Fatalf("leaked event from damaged file: %+v", evt)
			}
		}
	})
}
