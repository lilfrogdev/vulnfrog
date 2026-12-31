package logstore

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func newMixedBenchStore(b *testing.B) (*ParquetStore, string) {
	b.Helper()
	st, err := NewParquetStore(b.TempDir())
	if err != nil {
		b.Fatalf("NewParquetStore: %v", err)
	}
	b.Cleanup(func() { _ = st.Close() })
	const ws = "bench_mixed"
	base := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	sources := []string{"audit", "ebpf", "sshd", "linux"}
	hosts := []string{"h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8"}
	cats := []string{"sec", "proc", "auth", "system"}
	sevs := []models.Severity{models.SeverityLow, models.SeverityMedium, models.SeverityHigh}
	const totalEvents = 8000
	events := make([]models.SecurityLogEvent, 0, totalEvents)
	for i := 0; i < totalEvents; i++ {
		src := sources[(i/7)%len(sources)]
		host := hosts[(i/3)%len(hosts)]
		cat := cats[(i/5)%len(cats)]
		evt := models.SecurityLogEvent{
			ID:        fmt.Sprintf("bm_%05d", i),
			HostID:    host,
			Hostname:  "bench-" + host,
			Timestamp: base.Add(time.Duration(i) * 2 * time.Second),
			Source:    src,
			Category:  cat,
			Severity:  sevs[i%len(sevs)],
			Actor:     fmt.Sprintf("user-%d", i%13),
			SrcIP:     fmt.Sprintf("10.0.0.%d", i%251),
			Process:   fmt.Sprintf("proc-%d", i%9),
			Message:   fmt.Sprintf("event message %d payload=%s", i, strings.Repeat("x", 16+i%48)),
		}
		if i%2 == 0 {
			evt.Fields = map[string]string{"seq": fmt.Sprint(i), "rule": fmt.Sprintf("r%d", i%5)}
		}
		events = append(events, evt)
	}
	for start := 0; start < len(events); start += 1000 {
		if err := st.Append(context.Background(), ws, events[start:start+1000]); err != nil {
			b.Fatalf("Append: %v", err)
		}
	}
	removed, err := st.CompactPartition(context.Background(), ws, base.Format(partitionDateFmt))
	if err != nil || removed != 8 {
		b.Fatalf("CompactPartition removed=%d err=%v", removed, err)
	}
	return st, ws
}

func benchQuery(b *testing.B, st *ParquetStore, ws string, q models.LogQuery) models.LogQueryResult {
	b.Helper()
	res, err := st.Query(context.Background(), ws, q)
	if err != nil {
		b.Fatalf("Query: %v", err)
	}
	return res
}

func BenchmarkParquetQ1BroadTextQuery(b *testing.B) {
	st, ws := newMixedBenchStore(b)
	q := models.LogQuery{Query: "event", Category: "auth", Limit: 100}
	if res := benchQuery(b, st, ws, q); res.Total == 0 {
		b.Fatal("empty Q1 fixture")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := st.Query(b.Context(), ws, q); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParquetQ2SelectiveHostSourceQuery(b *testing.B) {
	st, ws := newMixedBenchStore(b)
	q := models.LogQuery{HostID: "h2", Source: "ebpf", Category: "proc", Severity: models.SeverityLow, Limit: 100}
	if res := benchQuery(b, st, ws, q); res.Total == 0 {
		q = models.LogQuery{HostID: "h3", Source: "ebpf", Limit: 100}
		if res = benchQuery(b, st, ws, q); res.Total == 0 {
			b.Fatal("empty Q2 fixture")
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := st.Query(b.Context(), ws, q); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParquetQ3QueryRuntimeByHosts(b *testing.B) {
	st, ws := newMixedBenchStore(b)
	q := MultiHostRuntimeQuery{HostIDs: []string{"h1", "h2", "h3", "h9"}, PerHostLimit: 100}
	res, err := st.QueryRuntimeByHosts(b.Context(), ws, q)
	if err != nil || len(res.Events["h1"]) == 0 {
		b.Fatalf("empty Q3 fixture res=%+v err=%v", res, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := st.QueryRuntimeByHosts(b.Context(), ws, q); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParquetQ4ScanAuditEvents(b *testing.B) {
	st, ws := newMixedBenchStore(b)
	count := 0
	_, _, err := st.ScanAuditEvents(b.Context(), ws, func(models.SecurityLogEvent) error {
		count++
		return nil
	})
	if err != nil || count == 0 {
		b.Fatalf("empty Q4 fixture count=%d err=%v", count, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, _, err := st.ScanAuditEvents(b.Context(), ws, func(models.SecurityLogEvent) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParquetQueryPageEarlyStop(b *testing.B) {
	st, ws := newMixedBenchStore(b)
	q := models.LogQuery{Source: "ebpf", Limit: 20}
	res, err := st.QueryPage(context.Background(), ws, q)
	if err != nil || !res.Truncated || len(res.Events) != 20 {
		b.Fatalf("page fixture truncated=%v len=%d err=%v", res.Truncated, len(res.Events), err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := st.QueryPage(b.Context(), ws, q); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParquetQueryFull(b *testing.B) {
	st, ws := newMixedBenchStore(b)
	q := models.LogQuery{Source: "ebpf", Limit: 20}
	res := benchQuery(b, st, ws, q)
	if res.Total == 0 || len(res.Events) != 20 {
		b.Fatalf("full fixture total=%d len=%d", res.Total, len(res.Events))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := st.Query(b.Context(), ws, q); err != nil {
			b.Fatal(err)
		}
	}
}
