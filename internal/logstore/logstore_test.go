package logstore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func mustQuery(t *testing.T, store LogStore, ws string, q models.LogQuery) models.LogQueryResult {
	t.Helper()
	result, err := store.Query(context.Background(), ws, q)
	if err != nil {
		t.Fatalf("Query(%q): %v", ws, err)
	}
	return result
}

func mustStats(t *testing.T, store LogStore, ws string) models.LogStoreStats {
	t.Helper()
	stats, err := store.Stats(context.Background(), ws)
	if err != nil {
		t.Fatalf("Stats(%q): %v", ws, err)
	}
	return stats
}

func BenchmarkParquetStoreQuery(b *testing.B) {
	store, err := NewParquetStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	const ws = "benchmark"
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for batch := 0; batch < 4; batch++ {
		events := make([]models.SecurityLogEvent, 0, 7*512)
		for day := 0; day < 7; day++ {
			for i := 0; i < 512; i++ {
				events = append(events, models.SecurityLogEvent{ID: fmt.Sprintf("log_%d_%d_%d", day, batch, i), Timestamp: start.AddDate(0, 0, day).Add(time.Duration(batch*512+i) * 30 * time.Second), HostID: fmt.Sprintf("host-%d", i%31), Source: "linux", Category: "auth", Actor: fmt.Sprintf("user-%d", i%19), Message: "Failed password for local account", Fields: map[string]string{"service": "sshd"}})
			}
		}
		if err := store.Append(b.Context(), ws, events); err != nil {
			b.Fatal(err)
		}
	}
	q := models.LogQuery{Since: start.AddDate(0, 0, 2), Source: "linux", Category: "auth", Actor: "USER-1", Query: "password", Limit: 100}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := store.Query(b.Context(), ws, q); err != nil {
			b.Fatal(err)
		}
	}
}

func TestParquetStoreRoundTripIsolationAndFilters(t *testing.T) {
	ctx := context.Background()
	store, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}

	d1 := time.Date(2024, 5, 1, 10, 0, 0, 0, time.UTC)
	d2 := time.Date(2024, 5, 2, 12, 0, 0, 0, time.UTC)
	d3 := time.Date(2024, 5, 3, 9, 0, 0, 0, time.UTC)

	a1 := models.SecurityLogEvent{
		ID: "a1", HostID: "h1", Hostname: "web-1", Timestamp: d1,
		Source: "sshd", Category: "ssh", Severity: models.SeverityHigh,
		Actor: "root", SrcIP: "10.0.0.1", Process: "sshd",
		Message: "Failed password for root", Fields: map[string]string{"rule": "auth_fail"},
	}
	a2 := models.SecurityLogEvent{
		ID: "a2", HostID: "h1", Hostname: "web-1", Timestamp: d2,
		Source: "auditd", Category: "fim", Severity: models.SeverityMedium,
		Message: "File changed /etc/passwd", Fields: map[string]string{"path": "/etc/passwd"},
	}
	a3 := models.SecurityLogEvent{
		ID: "a3", HostID: "h2", Hostname: "db-1", Timestamp: d3,
		Source: "docker", Category: "docker", Severity: models.SeverityLow,
		Message: "Container started nginx", Fields: map[string]string{"container": "web"},
	}
	b1 := models.SecurityLogEvent{
		ID: "b1", HostID: "h9", Hostname: "other", Timestamp: d2,
		Source: "sshd", Category: "ssh", Severity: models.SeverityCritical,
		Message: "root login", Fields: map[string]string{"rule": "auth_success"},
	}

	if err := store.Append(ctx, "ws_a", []models.SecurityLogEvent{a1, a2, a3}); err != nil {
		t.Fatalf("Append ws_a: %v", err)
	}
	if err := store.Append(ctx, "ws_b", []models.SecurityLogEvent{b1}); err != nil {
		t.Fatalf("Append ws_b: %v", err)
	}
	if err := store.Append(ctx, "ws_a", nil); err != nil {
		t.Fatalf("Append empty: %v", err)
	}

	all := mustQuery(t, store, "ws_a", models.LogQuery{})
	if all.Events == nil {
		t.Fatal("Events must be non-nil")
	}
	if all.Total != 3 || len(all.Events) != 3 {
		t.Fatalf("ws_a total=%d len=%d, want 3", all.Total, len(all.Events))
	}
	gotOrder := []string{all.Events[0].ID, all.Events[1].ID, all.Events[2].ID}
	if want := []string{"a3", "a2", "a1"}; fmt.Sprint(gotOrder) != fmt.Sprint(want) {
		t.Fatalf("order=%v, want %v", gotOrder, want)
	}
	for _, evt := range all.Events {
		if evt.WorkspaceID != "ws_a" {
			t.Fatalf("event %s leaked workspace %q", evt.ID, evt.WorkspaceID)
		}
	}
	if !all.Events[1].Timestamp.Equal(d2) {
		t.Fatalf("timestamp=%v, want %v", all.Events[1].Timestamp, d2)
	}
	if got := all.Events[1].Fields["path"]; got != "/etc/passwd" {
		t.Fatalf("fields round-trip=%q", got)
	}

	isolated := mustQuery(t, store, "ws_b", models.LogQuery{})
	if isolated.Total != 1 || len(isolated.Events) != 1 || isolated.Events[0].ID != "b1" {
		t.Fatalf("ws_b result=%+v", isolated)
	}

	empty := mustQuery(t, store, "ws_empty", models.LogQuery{})
	if empty.Events == nil || empty.Total != 0 || len(empty.Events) != 0 {
		t.Fatalf("empty workspace result=%+v", empty)
	}

	stats := mustStats(t, store, "ws_a")
	if stats.Driver != DriverParquet || stats.TotalEvents != 3 || stats.PartitionCount != 3 || stats.DiskBytes <= 0 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.OldestTimestamp == nil || !stats.OldestTimestamp.Equal(d1) {
		t.Fatalf("oldest=%v, want %v", stats.OldestTimestamp, d1)
	}
	if stats.NewestTimestamp == nil || !stats.NewestTimestamp.Equal(d3) {
		t.Fatalf("newest=%v, want %v", stats.NewestTimestamp, d3)
	}
	if bStats := mustStats(t, store, "ws_b"); bStats.TotalEvents != 1 {
		t.Fatalf("ws_b stats=%+v", bStats)
	}

	cases := []struct {
		name string
		q    models.LogQuery
		want []string
	}{
		{"host", models.LogQuery{HostID: "h1"}, []string{"a2", "a1"}},
		{"source", models.LogQuery{Source: "sshd"}, []string{"a1"}},
		{"category", models.LogQuery{Category: "fim"}, []string{"a2"}},
		{"severity", models.LogQuery{Severity: models.SeverityHigh}, []string{"a1"}},
		{"since", models.LogQuery{Since: d2}, []string{"a3", "a2"}},
		{"until", models.LogQuery{Until: d1}, []string{"a1"}},
		{"message", models.LogQuery{Query: "PASSWORD"}, []string{"a1"}},
		{"field value", models.LogQuery{Query: "auth_fail"}, []string{"a1"}},
		{"actor", models.LogQuery{Query: "ROOT"}, []string{"a1"}},
		{"src ip", models.LogQuery{Query: "10.0.0.1"}, []string{"a1"}},
		{"process", models.LogQuery{Query: "sshd"}, []string{"a1"}},
		{"hostname", models.LogQuery{Query: "db-1"}, []string{"a3"}},
		{"combined", models.LogQuery{HostID: "h1", Source: "sshd", Category: "ssh", Severity: models.SeverityHigh, Query: "failed"}, []string{"a1"}},
		{"no match", models.LogQuery{Query: "does-not-exist"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := mustQuery(t, store, "ws_a", tc.q)
			ids := make([]string, 0, len(res.Events))
			for _, evt := range res.Events {
				ids = append(ids, evt.ID)
			}
			if fmt.Sprint(ids) != fmt.Sprint(tc.want) {
				t.Fatalf("ids=%v, want %v", ids, tc.want)
			}
			if res.Total != len(tc.want) {
				t.Fatalf("total=%d, want %d", res.Total, len(tc.want))
			}
		})
	}

	limited := mustQuery(t, store, "ws_a", models.LogQuery{Limit: 2})
	if limited.Total != 3 || len(limited.Events) != 2 || limited.Events[0].ID != "a3" || limited.Events[1].ID != "a2" {
		t.Fatalf("limited result=%+v", limited)
	}

	// Appended without ID enrichment must synthesize IDs.
	if err := store.Append(ctx, "ws_a", []models.SecurityLogEvent{{HostID: "h1", Timestamp: d1, Message: "no id"}}); err != nil {
		t.Fatalf("Append without id: %v", err)
	}
	withID := mustQuery(t, store, "ws_a", models.LogQuery{Query: "no id"})
	if len(withID.Events) != 1 || withID.Events[0].ID == "" {
		t.Fatalf("generated id result=%+v", withID)
	}
}

func TestParquetStoreGovernanceAuditFilters(t *testing.T) {
	ctx := context.Background()
	store, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}

	t1 := time.Date(2024, 7, 1, 8, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	t3 := t1.Add(2 * time.Hour)

	events := []models.SecurityLogEvent{
		{
			ID: "audit-login", Timestamp: t1, Source: "audit", Category: "auth.login",
			Severity: models.SeverityInfo, Actor: "admin@example.com", Message: "admin signed in",
			Fields: map[string]string{
				"actor_type": "user", "actor_id": "u-admin", "client_id": "web-console",
				"transport": "https", "resource_type": "session", "resource_id": "sess-1", "outcome": "success",
			},
		},
		{
			ID: "audit-role", Timestamp: t2, Source: "audit", Category: "rbac.role.update",
			Severity: models.SeverityMedium, Actor: "ops@example.com", Message: "role updated",
			Fields: map[string]string{
				"actor_type": "user", "actor_id": "u-ops", "client_id": "vulnfrog-cli",
				"transport": "grpc", "resource_type": "role", "resource_id": "role-admin", "outcome": "success",
			},
		},
		{
			ID: "audit-token-denied", Timestamp: t3, Source: "audit", Category: "token.create",
			Severity: models.SeverityHigh, Actor: "vulnfrog-wakeup", Message: "token request denied",
			Fields: map[string]string{
				"actor_type": "service", "actor_id": "svc-wakeup", "client_id": "wakeup-worker",
				"transport": "http", "resource_type": "token", "resource_id": "tok-9", "outcome": "denied",
			},
		},
		{
			ID: "sshd-1", Timestamp: t2, Source: "sshd", Category: "ssh",
			Severity: models.SeverityHigh, Actor: "root", Message: "root login",
		},
	}
	if err := store.Append(ctx, "ws_audit", events); err != nil {
		t.Fatalf("Append: %v", err)
	}

	cases := []struct {
		name string
		q    models.LogQuery
		want []string
	}{
		{"source", models.LogQuery{Source: "audit"}, []string{"audit-token-denied", "audit-role", "audit-login"}},
		{"category", models.LogQuery{Source: "audit", Category: "RBAC.ROLE.UPDATE"}, []string{"audit-role"}},
		{"actor email", models.LogQuery{Source: "audit", Actor: "ADMIN@EXAMPLE.COM"}, []string{"audit-login"}},
		{"actor email padded", models.LogQuery{Source: "audit", Actor: "  Ops@Example.com "}, []string{"audit-role"}},
		{"actor value", models.LogQuery{Source: "audit", Actor: "vulnfrog-wakeup"}, []string{"audit-token-denied"}},
		{"actor client id", models.LogQuery{Source: "audit", Actor: "VULNFROG-CLI"}, []string{"audit-role"}},
		{"actor id", models.LogQuery{Source: "audit", Actor: "svc-wakeup"}, []string{"audit-token-denied"}},
		{"actor no match", models.LogQuery{Source: "audit", Actor: "nobody@example.com"}, nil},
		{"query actor", models.LogQuery{Query: "admin@example.com"}, []string{"audit-login"}},
		{"query field value", models.LogQuery{Query: "wakeup-worker"}, []string{"audit-token-denied"}},
		{"since", models.LogQuery{Source: "audit", Since: t2}, []string{"audit-token-denied", "audit-role"}},
		{"combined", models.LogQuery{Source: "audit", Category: "token.create", Actor: "wakeup", Since: t3}, []string{"audit-token-denied"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := mustQuery(t, store, "ws_audit", tc.q)
			ids := make([]string, 0, len(res.Events))
			for _, evt := range res.Events {
				ids = append(ids, evt.ID)
			}
			if fmt.Sprint(ids) != fmt.Sprint(tc.want) {
				t.Fatalf("ids=%v, want %v", ids, tc.want)
			}
			if res.Total != len(tc.want) {
				t.Fatalf("total=%d, want %d", res.Total, len(tc.want))
			}
		})
	}

	res := mustQuery(t, store, "ws_audit", models.LogQuery{Source: "audit", Category: "token.create"})
	if len(res.Events) != 1 {
		t.Fatalf("token.create events=%d", len(res.Events))
	}
	got := res.Events[0].Fields
	if got["actor_type"] != "service" || got["actor_id"] != "svc-wakeup" || got["client_id"] != "wakeup-worker" ||
		got["transport"] != "http" || got["resource_type"] != "token" || got["resource_id"] != "tok-9" || got["outcome"] != "denied" {
		t.Fatalf("audit fields=%v", got)
	}
}

func TestParquetStoreStatsAndPrune(t *testing.T) {
	ctx := context.Background()
	store, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}

	now := time.Now().UTC()
	old := now.AddDate(0, 0, -30)
	recent := now.AddDate(0, 0, -1)

	if err := store.Append(ctx, "ws_a", []models.SecurityLogEvent{
		{ID: "old", HostID: "h1", Timestamp: old, Source: "sshd", Message: "old event"},
		{ID: "recent", HostID: "h1", Timestamp: recent, Source: "sshd", Message: "recent event"},
	}); err != nil {
		t.Fatalf("Append ws_a: %v", err)
	}
	if err := store.Append(ctx, "ws_b", []models.SecurityLogEvent{
		{ID: "b-old", HostID: "h2", Timestamp: old, Source: "auditd", Message: "old other workspace"},
	}); err != nil {
		t.Fatalf("Append ws_b: %v", err)
	}

	stats := mustStats(t, store, "ws_a")
	if stats.TotalEvents != 2 || stats.PartitionCount != 2 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.OldestTimestamp == nil || !stats.OldestTimestamp.Equal(old) || stats.NewestTimestamp == nil || !stats.NewestTimestamp.Equal(recent) {
		t.Fatalf("timestamp bounds oldest=%v newest=%v", stats.OldestTimestamp, stats.NewestTimestamp)
	}

	deleted, err := store.Prune(ctx, 7)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted=%d, want 2 (one per workspace)", deleted)
	}

	stats = mustStats(t, store, "ws_a")
	if stats.TotalEvents != 1 || stats.PartitionCount != 1 {
		t.Fatalf("stats after prune=%+v", stats)
	}
	res := mustQuery(t, store, "ws_a", models.LogQuery{})
	if res.Total != 1 || res.Events[0].ID != "recent" {
		t.Fatalf("query after prune=%+v", res)
	}
	if bStats := mustStats(t, store, "ws_b"); bStats.TotalEvents != 0 || bStats.PartitionCount != 0 {
		t.Fatalf("ws_b after prune=%+v", bStats)
	}
	if _, err := os.Stat(filepath.Join(store.baseDir, "ws_b", "dt="+old.Format(partitionDateFmt))); !os.IsNotExist(err) {
		t.Fatalf("old ws_b partition still present: %v", err)
	}

	for _, days := range []int{0, -1} {
		deleted, err := store.Prune(ctx, days)
		if err != nil || deleted != 0 {
			t.Fatalf("Prune(%d)=%d,%v; want 0,nil", days, deleted, err)
		}
	}
}

func TestParquetStoreRejectsInvalidWorkspaceID(t *testing.T) {
	ctx := context.Background()
	store, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}

	if _, err := NewParquetStore("  "); err == nil {
		t.Fatal("NewParquetStore with blank dir must fail")
	}

	for _, ws := range []string{"", ".", "..", "../escape", "a/b", `a\b`, "ws with space", "ws.", "ws:bad"} {
		if err := store.Append(ctx, ws, []models.SecurityLogEvent{{Message: "x"}}); err == nil {
			t.Fatalf("Append accepted invalid workspace %q", ws)
		}
		if _, err := store.Query(ctx, ws, models.LogQuery{}); err == nil {
			t.Fatalf("Query accepted invalid workspace %q", ws)
		}
		if _, err := store.Stats(ctx, ws); err == nil {
			t.Fatalf("Stats accepted invalid workspace %q", ws)
		}
	}

	if err := store.Append(ctx, "WS_ok-1", []models.SecurityLogEvent{{Message: "valid"}}); err != nil {
		t.Fatalf("valid workspace rejected: %v", err)
	}
}

func TestOpenDispatch(t *testing.T) {
	store, err := Open(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("Open default driver: %v", err)
	}
	if store.Driver() != DriverParquet {
		t.Fatalf("driver=%q", store.Driver())
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := Open(Config{Driver: "unknown"}); err == nil {
		t.Fatal("unknown driver must fail")
	}
	if _, err := Open(Config{Driver: DriverS3Parquet, Dir: t.TempDir()}); err == nil {
		t.Fatal("s3 driver without bucket must fail")
	}

	ch, err := Open(Config{Driver: DriverClickHouse, ClickHouseURL: "http://localhost:8123", ClickHouseDB: "default"})
	if err != nil {
		t.Fatalf("Open clickhouse: %v", err)
	}
	if ch.Driver() != DriverClickHouse {
		t.Fatalf("driver=%q", ch.Driver())
	}
	if _, err := Open(Config{Driver: DriverClickHouse, ClickHouseURL: "http://localhost:8123", ClickHouseDB: "bad;db"}); err == nil {
		t.Fatal("invalid clickhouse database must fail")
	}
}

type capturedS3Put struct {
	mu          sync.Mutex
	method      string
	path        string
	escapedPath string
	rawQuery    string
	host        string
	auth        string
	amzDate     string
	contentSHA  string
	contentType string
	body        []byte
	calls       int
}

type s3PutSnapshot struct {
	method      string
	path        string
	escapedPath string
	rawQuery    string
	host        string
	auth        string
	amzDate     string
	contentSHA  string
	contentType string
	body        []byte
	calls       int
}

func (c *capturedS3Put) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.method = r.Method
	c.path = r.URL.Path
	c.escapedPath = r.URL.EscapedPath()
	c.rawQuery = r.URL.RawQuery
	c.host = r.Host
	c.auth = r.Header.Get("Authorization")
	c.amzDate = r.Header.Get("X-Amz-Date")
	c.contentSHA = r.Header.Get("X-Amz-Content-Sha256")
	c.contentType = r.Header.Get("Content-Type")
	c.body = body
}

func (c *capturedS3Put) snapshot() s3PutSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return s3PutSnapshot{
		method: c.method, path: c.path, escapedPath: c.escapedPath, rawQuery: c.rawQuery,
		host: c.host, auth: c.auth, amzDate: c.amzDate, contentSHA: c.contentSHA,
		contentType: c.contentType, body: append([]byte(nil), c.body...), calls: c.calls,
	}
}

func testAWSURIEncode(s string, encodeSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func testCanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ""
	}
	type pair struct{ key, value string }
	pairs := make([]pair, 0)
	for key, vals := range values {
		encodedKey := testAWSURIEncode(key, true)
		for _, val := range vals {
			pairs = append(pairs, pair{key: encodedKey, value: testAWSURIEncode(val, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key == pairs[j].key {
			return pairs[i].value < pairs[j].value
		}
		return pairs[i].key < pairs[j].key
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.key + "=" + p.value
	}
	return strings.Join(parts, "&")
}

func testHMACSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func testSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func expectedS3Signature(got s3PutSnapshot, secret, region string) string {
	signedHeaders := "content-type;host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := "content-type:" + strings.TrimSpace(got.contentType) + "\n" +
		"host:" + got.host + "\n" +
		"x-amz-content-sha256:" + got.contentSHA + "\n" +
		"x-amz-date:" + got.amzDate + "\n"
	canonicalRequest := strings.Join([]string{
		got.method,
		got.escapedPath,
		testCanonicalQuery(got.rawQuery),
		canonicalHeaders,
		signedHeaders,
		got.contentSHA,
	}, "\n")

	date := got.amzDate[:8]
	scope := date + "/" + region + "/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + got.amzDate + "\n" + scope + "\n" + testSHA256Hex([]byte(canonicalRequest))

	key := testHMACSHA256([]byte("AWS4"+secret), date)
	key = testHMACSHA256(key, region)
	key = testHMACSHA256(key, "s3")
	key = testHMACSHA256(key, "aws4_request")
	return hex.EncodeToString(testHMACSHA256(key, stringToSign))
}

func TestS3ParquetStoreUploadsSignedPartitions(t *testing.T) {
	ctx := context.Background()
	captured := &capturedS3Put{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured.record(r)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := NewS3ParquetStore(t.TempDir(), S3Config{
		Endpoint:  srv.URL,
		Region:    "eu-west-1",
		Bucket:    "vuln-logs",
		Prefix:    "tenant",
		AccessKey: "AKIDEXAMPLE",
		SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	})
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	if store.Driver() != DriverS3Parquet {
		t.Fatalf("driver=%q", store.Driver())
	}

	ts := time.Date(2024, 5, 1, 10, 30, 15, 123456789, time.UTC)
	events := []models.SecurityLogEvent{
		{ID: "s1", HostID: "h1", Hostname: "web-1", Timestamp: ts, Source: "sshd", Category: "ssh", Severity: models.SeverityHigh, Message: "failed login", Fields: map[string]string{"rule": "auth_fail"}},
		{ID: "s2", HostID: "h1", Timestamp: ts.Add(time.Minute), Source: "auditd", Category: "fim", Severity: models.SeverityMedium, Message: "file changed"},
	}
	if err := store.Append(ctx, "ws_s3", events); err != nil {
		t.Fatalf("Append: %v", err)
	}

	got := captured.snapshot()
	if got.calls != 1 {
		t.Fatalf("PUT calls=%d, want 1", got.calls)
	}
	if got.method != http.MethodPut {
		t.Fatalf("method=%q", got.method)
	}
	wantPrefix := "/vuln-logs/tenant/ws_s3/dt=2024-05-01/"
	if !strings.HasPrefix(got.path, wantPrefix) || !strings.HasSuffix(got.path, ".parquet") {
		t.Fatalf("upload path=%q, want prefix %q and .parquet suffix", got.path, wantPrefix)
	}
	if strings.Contains(got.escapedPath, "dt=") || !strings.Contains(got.escapedPath, "dt%3D2024-05-01") {
		t.Fatalf("escaped upload path=%q, want dt%%3D encoding", got.escapedPath)
	}

	if !strings.HasPrefix(got.auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") {
		t.Fatalf("authorization=%q", got.auth)
	}
	if !strings.Contains(got.auth, "/eu-west-1/s3/aws4_request") || !strings.Contains(got.auth, "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date") {
		t.Fatalf("authorization scope=%q", got.auth)
	}
	idx := strings.LastIndex(got.auth, "Signature=")
	if idx < 0 || len(got.auth[idx+len("Signature="):]) != 64 {
		t.Fatalf("authorization signature missing/invalid: %q", got.auth)
	}
	if _, err := time.Parse("20060102T150405Z", got.amzDate); err != nil {
		t.Fatalf("X-Amz-Date=%q: %v", got.amzDate, err)
	}
	if !strings.Contains(got.auth, "/"+got.amzDate[:8]+"/eu-west-1/s3/aws4_request") {
		t.Fatalf("credential date does not match X-Amz-Date: %q vs %q", got.auth, got.amzDate)
	}

	sum := sha256.Sum256(got.body)
	if got.contentSHA != hex.EncodeToString(sum[:]) {
		t.Fatalf("content sha=%q, want %q", got.contentSHA, hex.EncodeToString(sum[:]))
	}

	wantSignature := expectedS3Signature(got, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-1")
	gotSignature := got.auth[idx+len("Signature="):]
	if gotSignature != wantSignature {
		t.Fatalf("signature mismatch: got %q want %q (escaped path %q)", gotSignature, wantSignature, got.escapedPath)
	}

	uploaded := filepath.Join(t.TempDir(), "upload.parquet")
	if err := os.WriteFile(uploaded, got.body, 0o600); err != nil {
		t.Fatalf("write uploaded body: %v", err)
	}
	rows, err := parquet.ReadFile[parquetRow](uploaded)
	if err != nil {
		t.Fatalf("decode uploaded parquet: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("uploaded rows=%d, want 2", len(rows))
	}
	if rows[1].ID != "s1" || rows[1].WorkspaceID != "ws_s3" || rows[1].Timestamp != ts.UnixNano() {
		t.Fatalf("uploaded row[1]=%+v", rows[1])
	}
	if rows[0].ID != "s2" || rows[0].WorkspaceID != "ws_s3" || rows[0].Timestamp != ts.Add(time.Minute).UnixNano() || rows[0].Message != "file changed" {
		t.Fatalf("uploaded row[0]=%+v", rows[0])
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(rows[1].FieldsJSON), &fields); err != nil || fields["rule"] != "auth_fail" {
		t.Fatalf("uploaded fields=%q err=%v", rows[1].FieldsJSON, err)
	}

	res := mustQuery(t, store, "ws_s3", models.LogQuery{})
	if res.Total != 2 || res.Stats.Driver != DriverS3Parquet {
		t.Fatalf("local query result=%+v", res)
	}
	if stats := mustStats(t, store, "ws_s3"); stats.Driver != DriverS3Parquet || stats.TotalEvents != 2 {
		t.Fatalf("stats=%+v", stats)
	}
}

func TestS3ParquetStoreValidationAndDefaults(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewS3ParquetStore(dir, S3Config{}); err == nil {
		t.Fatal("missing bucket must fail")
	}
	if _, err := NewS3ParquetStore(dir, S3Config{Bucket: "b"}); err == nil {
		t.Fatal("missing access key must fail")
	}
	if _, err := NewS3ParquetStore(dir, S3Config{Bucket: "b", AccessKey: "a"}); err == nil {
		t.Fatal("missing secret key must fail")
	}
	if _, err := NewS3ParquetStore(dir, S3Config{Bucket: "b", AccessKey: "a", SecretKey: "s", Endpoint: "ftp://example.com"}); err == nil {
		t.Fatal("unsupported endpoint scheme must fail")
	}

	store, err := NewS3ParquetStore(dir, S3Config{Bucket: "b", AccessKey: "a", SecretKey: "s"})
	if err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if store.region != s3DefaultRegion || store.endpoint.Host != "s3.us-east-1.amazonaws.com" {
		t.Fatalf("region=%q endpoint=%q", store.region, store.endpoint.Host)
	}
	if err := store.Append(context.Background(), "ws_defaults", nil); err != nil {
		t.Fatalf("Append empty: %v", err)
	}
}

type chRequest struct {
	sql    string
	body   string
	params url.Values
	user   string
	key    string
}

type chRecorder struct {
	mu       sync.Mutex
	requests []chRequest
}

func (r *chRecorder) add(req chRequest) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, req)
}

func (r *chRecorder) all() []chRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]chRequest(nil), r.requests...)
}

func (r *chRecorder) find(t *testing.T, prefix string) chRequest {
	t.Helper()
	reqs := r.all()
	for i := len(reqs) - 1; i >= 0; i-- {
		if strings.HasPrefix(reqs[i].sql, prefix) {
			return reqs[i]
		}
	}
	t.Fatalf("no clickhouse request with prefix %q in %d requests", prefix, len(reqs))
	return chRequest{}
}

func newClickHouseTestServer(t *testing.T, rec *chRecorder) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		params := r.URL.Query()
		sql := params.Get("query")
		if sql == "" {
			sql = string(body)
		}
		rec.add(chRequest{
			sql:    sql,
			body:   string(body),
			params: params,
			user:   r.Header.Get("X-ClickHouse-User"),
			key:    r.Header.Get("X-ClickHouse-Key"),
		})

		switch {
		case strings.HasPrefix(sql, "CREATE TABLE"):
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(sql, "INSERT INTO"):
			w.WriteHeader(http.StatusOK)
		case strings.Contains(sql, "count() AS matched_count"):
			_, _ = w.Write([]byte(`{"matched_count":"2"}`))
		case strings.Contains(sql, "count() AS total_events"):
			row, _ := json.Marshal(map[string]string{
				"total_events":    "2",
				"partition_count": "1",
				"oldest":          "2024-05-01 10:00:00.000",
				"newest":          "2024-05-01 11:00:00.000",
			})
			_, _ = w.Write(append(row, '\n'))
		case strings.HasPrefix(sql, "ALTER TABLE"):
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(sql, "SELECT id,"):
			rows := []map[string]string{
				{
					"id": "ch1", "workspace_id": "ws_ch", "host_id": "h1", "hostname": "web-1",
					"timestamp": "2024-05-01 10:00:00.000", "source": "sshd", "category": "ssh",
					"severity": "high", "actor": "root", "src_ip": "10.0.0.1", "process": "sshd",
					"message": "failed login", "fields_json": `{"rule":"auth_fail"}`,
				},
				{
					"id": "ch2", "workspace_id": "ws_ch", "host_id": "h1", "hostname": "web-1",
					"timestamp": "2024-05-01 11:00:00.000", "source": "auditd", "category": "fim",
					"severity": "medium", "actor": "root", "src_ip": "", "process": "auditd",
					"message": "file changed", "fields_json": "{}",
				},
				{
					"id": "ch3", "workspace_id": "ws_other", "host_id": "h1", "hostname": "web-1",
					"timestamp": "2024-05-01 12:00:00.000", "source": "sshd", "category": "ssh",
					"severity": "high", "actor": "root", "src_ip": "", "process": "sshd",
					"message": "foreign workspace row", "fields_json": "{}",
				},
			}
			for _, row := range rows {
				b, _ := json.Marshal(row)
				_, _ = w.Write(append(b, '\n'))
			}
		default:
			t.Errorf("unexpected clickhouse query: %s", sql)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func TestClickHouseAppendQueryStatsAndInjectionSafety(t *testing.T) {
	ctx := context.Background()
	rec := &chRecorder{}
	srv := newClickHouseTestServer(t, rec)
	defer srv.Close()

	store, err := NewClickHouseStore(ClickHouseConfig{
		URL:      srv.URL,
		Database: "default",
		User:     "vuln",
		Password: "s3cret",
	})
	if err != nil {
		t.Fatalf("NewClickHouseStore: %v", err)
	}
	if store.Driver() != DriverClickHouse {
		t.Fatalf("driver=%q", store.Driver())
	}

	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema second call: %v", err)
	}
	creates := 0
	for _, req := range rec.all() {
		if strings.HasPrefix(req.sql, "CREATE TABLE") {
			creates++
			if !strings.Contains(req.sql, "default.vulnfrog_security_logs") ||
				!strings.Contains(req.sql, "PARTITION BY toYYYYMM(timestamp)") ||
				!strings.Contains(req.sql, "ORDER BY (workspace_id, timestamp, host_id, id)") {
				t.Fatalf("schema sql=%s", req.sql)
			}
		}
	}
	if creates != 1 {
		t.Fatalf("CREATE TABLE requests=%d, want 1", creates)
	}

	events := []models.SecurityLogEvent{
		{
			ID: "ch1", HostID: "h1", Hostname: "web-1",
			Timestamp: time.Date(2024, 5, 1, 10, 0, 0, 0, time.UTC),
			Source:    "sshd", Category: "ssh", Severity: models.SeverityHigh,
			Actor: "root", SrcIP: "10.0.0.1", Process: "sshd", Message: "failed login",
			Fields: map[string]string{"rule": "auth_fail"},
		},
		{
			ID: "ch2", HostID: "h1", Timestamp: time.Date(2024, 5, 1, 11, 0, 0, 0, time.UTC),
			Source: "auditd", Category: "fim", Severity: models.SeverityMedium, Message: "file changed",
		},
	}
	if err := store.Append(ctx, "ws_ch", events); err != nil {
		t.Fatalf("Append: %v", err)
	}

	insert := rec.find(t, "INSERT INTO")
	if insert.params.Get("query") != "INSERT INTO default.vulnfrog_security_logs FORMAT JSONEachRow" {
		t.Fatalf("insert query param=%q", insert.params.Get("query"))
	}
	lines := strings.Split(strings.TrimSpace(insert.body), "\n")
	if len(lines) != 2 {
		t.Fatalf("insert lines=%d, want 2", len(lines))
	}
	var inserted map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &inserted); err != nil {
		t.Fatalf("decode insert row: %v", err)
	}
	if inserted["workspace_id"] != "ws_ch" || inserted["timestamp"] != "2024-05-01 10:00:00.000" {
		t.Fatalf("insert row=%v", inserted)
	}
	if inserted["fields_json"] != `{"rule":"auth_fail"}` {
		t.Fatalf("insert fields_json=%v", inserted["fields_json"])
	}

	maliciousQuery := `'; DROP TABLE vulnfrog_security_logs; --`
	maliciousHost := `h1' OR '1'='1`
	res, err := store.Query(ctx, "ws_ch", models.LogQuery{
		HostID:   maliciousHost,
		Source:   "sshd",
		Category: "ssh",
		Severity: models.SeverityHigh,
		Actor:    "ROOT",
		Query:    maliciousQuery,
		Since:    time.Date(2024, 5, 1, 0, 0, 0, 0, time.UTC),
		Until:    time.Date(2024, 5, 2, 0, 0, 0, 0, time.UTC),
		Limit:    5,
	})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}

	selectReq := rec.find(t, "SELECT id,")
	for _, banned := range []string{"DROP TABLE", "vulnfrog_security_logs; --", maliciousHost, `OR '1'='1`} {
		if strings.Contains(selectReq.sql, banned) {
			t.Fatalf("user input %q interpolated into SQL: %s", banned, selectReq.sql)
		}
	}
	if !strings.Contains(selectReq.sql, "workspace_id = {ws:String}") ||
		!strings.Contains(selectReq.sql, "host_id = {host_id:String}") ||
		!strings.Contains(selectReq.sql, "lower(source) = lower({source:String})") ||
		!strings.Contains(selectReq.sql, "lower(category) = lower({category:String})") ||
		!strings.Contains(selectReq.sql, "lower(severity) = lower({severity:String})") ||
		!strings.Contains(selectReq.sql, "positionCaseInsensitive(actor, {actor:String})") ||
		!strings.Contains(selectReq.sql, "{q:String}") ||
		!strings.Contains(selectReq.sql, "positionCaseInsensitive") ||
		!strings.Contains(selectReq.sql, "LIMIT {limit:UInt64}") {
		t.Fatalf("select sql missing placeholders: %s", selectReq.sql)
	}
	checks := map[string]string{
		"param_ws":       "ws_ch",
		"param_host_id":  maliciousHost,
		"param_q":        maliciousQuery,
		"param_source":   "sshd",
		"param_category": "ssh",
		"param_severity": "high",
		"param_actor":    "ROOT",
		"param_since":    "2024-05-01 00:00:00.000",
		"param_until":    "2024-05-02 00:00:00.000",
		"param_limit":    "6",
	}
	for key, want := range checks {
		if got := selectReq.params.Get(key); got != want {
			t.Fatalf("%s=%q, want %q", key, got, want)
		}
	}

	if len(res.Events) != 2 || res.Total != 2 {
		t.Fatalf("query result=%+v", res)
	}
	if res.Events[0].ID != "ch1" || res.Events[0].Fields["rule"] != "auth_fail" {
		t.Fatalf("parsed event=%+v", res.Events[0])
	}
	if want := time.Date(2024, 5, 1, 10, 0, 0, 0, time.UTC); !res.Events[0].Timestamp.Equal(want) {
		t.Fatalf("parsed timestamp=%v, want %v", res.Events[0].Timestamp, want)
	}
	if res.Stats.Driver != DriverClickHouse || res.Stats.TotalEvents != 2 || res.Stats.PartitionCount != 1 {
		t.Fatalf("query stats=%+v", res.Stats)
	}

	stats := mustStats(t, store, "ws_ch")
	if stats.Driver != DriverClickHouse || stats.TotalEvents != 2 || stats.PartitionCount != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.OldestTimestamp == nil || !stats.OldestTimestamp.Equal(time.Date(2024, 5, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("oldest=%v", stats.OldestTimestamp)
	}
	if stats.NewestTimestamp == nil || !stats.NewestTimestamp.Equal(time.Date(2024, 5, 1, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("newest=%v", stats.NewestTimestamp)
	}

	statsReq := rec.find(t, "SELECT count() AS total_events")
	if statsReq.params.Get("param_ws") != "ws_ch" || !strings.Contains(statsReq.sql, "workspace_id = {ws:String}") {
		t.Fatalf("stats request params=%v sql=%s", statsReq.params, statsReq.sql)
	}

	before := len(rec.all())
	if deleted, err := store.Prune(ctx, 0); err != nil || deleted != 0 {
		t.Fatalf("Prune(0)=%d,%v", deleted, err)
	}
	if len(rec.all()) != before {
		t.Fatal("Prune(0) must not send a request")
	}
	if _, err := store.Prune(ctx, 7); err != nil {
		t.Fatalf("Prune(7): %v", err)
	}
	alter := rec.find(t, "ALTER TABLE")
	if alter.params.Get("param_cutoff") == "" || !strings.Contains(alter.sql, "toDateTime64({cutoff:String}, 3, 'UTC')") || strings.Contains(alter.sql, alter.params.Get("param_cutoff")) {
		t.Fatalf("alter params=%v sql=%s", alter.params, alter.sql)
	}

	for _, req := range rec.all() {
		if req.user != "vuln" || req.key != "s3cret" {
			t.Fatalf("missing clickhouse auth headers: user=%q key=%q", req.user, req.key)
		}
	}

	custom, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL, Database: "vulnfrog_events"})
	if err != nil {
		t.Fatalf("custom db store: %v", err)
	}
	if err := custom.EnsureSchema(ctx); err != nil {
		t.Fatalf("custom EnsureSchema: %v", err)
	}
	if !strings.Contains(rec.find(t, "CREATE TABLE").sql, "vulnfrog_events.vulnfrog_security_logs") {
		t.Fatalf("custom database not applied: %s", rec.find(t, "CREATE TABLE").sql)
	}
}

func TestParquetStoreSkipsCorruptPartitionFiles(t *testing.T) {
	ctx := context.Background()
	store, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}

	ts := time.Date(2024, 6, 1, 12, 0, 0, 0, time.UTC)
	if err := store.Append(ctx, "ws_corrupt", []models.SecurityLogEvent{
		{ID: "c1", HostID: "h1", Timestamp: ts, Source: "sshd", Message: "valid one"},
		{ID: "c2", HostID: "h1", Timestamp: ts, Source: "sshd", Message: "valid two"},
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}

	dir := filepath.Join(store.baseDir, "ws_corrupt", "dt="+ts.Format(partitionDateFmt))
	corrupt := filepath.Join(dir, "0000000000000000001-corrupt.parquet")
	if err := os.WriteFile(corrupt, []byte("this is not a parquet file"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}

	res := mustQuery(t, store, "ws_corrupt", models.LogQuery{})
	if res.Total != 2 || len(res.Events) != 2 {
		t.Fatalf("query total=%d len=%d, want 2 valid events", res.Total, len(res.Events))
	}
	seen := map[string]bool{}
	for _, evt := range res.Events {
		seen[evt.ID] = true
	}
	if !seen["c1"] || !seen["c2"] {
		t.Fatalf("query events=%v, want c1 and c2", seen)
	}

	stats := mustStats(t, store, "ws_corrupt")
	if stats.TotalEvents != 2 || stats.PartitionCount != 1 {
		t.Fatalf("stats=%+v, want 2 events in 1 partition", stats)
	}
	if stats.OldestTimestamp == nil || !stats.OldestTimestamp.Equal(ts) {
		t.Fatalf("oldest=%v, want %v", stats.OldestTimestamp, ts)
	}
}

func TestClickHouseValidation(t *testing.T) {
	for _, cfg := range []ClickHouseConfig{
		{},
		{URL: "not a url"},
		{URL: "ftp://example.com"},
		{URL: "http://localhost:8123", Database: "bad;db"},
		{URL: "http://localhost:8123", Database: "1bad"},
		{URL: "http://localhost:8123", Database: "bad-name"},
	} {
		if _, err := NewClickHouseStore(cfg); err == nil {
			t.Fatalf("NewClickHouseStore(%+v) must fail", cfg)
		}
	}

	store, err := NewClickHouseStore(ClickHouseConfig{URL: "http://localhost:8123"})
	if err != nil {
		t.Fatalf("default database: %v", err)
	}
	if store.db != clickHouseDefaultDB {
		t.Fatalf("db=%q", store.db)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestParquetQueryCompletenessMetadataAndCursorPagination(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}

	base := time.Date(2025, 3, 10, 12, 0, 0, 0, time.UTC)
	events := []models.SecurityLogEvent{
		{ID: "e5", HostID: "h1", Timestamp: base.Add(2 * time.Minute), Source: "sshd", Message: "m5"},
		{ID: "e4", HostID: "h1", Timestamp: base.Add(time.Minute), Source: "sshd", Message: "m4"},
		{ID: "e3", HostID: "h1", Timestamp: base.Add(time.Minute), Source: "sshd", Message: "m3"},
		{ID: "e2", HostID: "h1", Timestamp: base, Source: "sshd", Message: "m2"},
		{ID: "e1", HostID: "h1", Timestamp: base.Add(-24 * time.Hour), Source: "sshd", Message: "m1"},
	}
	if err := st.Append(ctx, "ws_page", events); err != nil {
		t.Fatalf("Append: %v", err)
	}

	var gotIDs []string
	cursor := ""
	for page := 1; page <= 3; page++ {
		res := mustQuery(t, st, "ws_page", models.LogQuery{Limit: 2, Cursor: cursor})
		if res.Partial {
			t.Fatalf("page %d unexpectedly partial: %+v", page, res)
		}
		if res.ReturnedCount != len(res.Events) {
			t.Fatalf("page %d returned_count=%d len=%d", page, res.ReturnedCount, len(res.Events))
		}
		for _, ev := range res.Events {
			gotIDs = append(gotIDs, ev.ID)
		}
		if page < 3 {
			if !res.Truncated || res.NextCursor == "" {
				t.Fatalf("page %d want truncated with next_cursor, got %+v", page, res)
			}
			cursor = res.NextCursor
		} else {
			if res.Truncated || res.NextCursor != "" {
				t.Fatalf("final page want truncated=false next_cursor='', got %+v", res)
			}
		}
	}
	wantIDs := []string{"e5", "e4", "e3", "e2", "e1"}
	if strings.Join(gotIDs, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("paginated IDs = %v, want %v", gotIDs, wantIDs)
	}

	corruptDir := filepath.Join(st.baseDir, "ws_page", "dt="+base.Format(partitionDateFmt))
	corruptName := "0000000000000000001-bad.parquet"
	if err := os.WriteFile(filepath.Join(corruptDir, corruptName), []byte("not parquet"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	partialRes := mustQuery(t, st, "ws_page", models.LogQuery{Limit: 10})
	if !partialRes.Partial || len(partialRes.Warnings) == 0 {
		t.Fatalf("expected partial=true with warning, got %+v", partialRes)
	}
	if !strings.Contains(partialRes.Warnings[0], corruptName) || strings.Contains(partialRes.Warnings[0], st.baseDir) {
		t.Fatalf("warning should include basename only: %q", partialRes.Warnings[0])
	}
	if err := os.Remove(filepath.Join(corruptDir, corruptName)); err != nil {
		t.Fatalf("remove corrupt file: %v", err)
	}

	if _, err := st.Query(ctx, "ws_page", models.LogQuery{Cursor: "%%%invalid%%%"}); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("bad cursor err = %v, want ErrInvalidCursor", err)
	}
	if _, err := st.Query(ctx, "ws_page", models.LogQuery{Cursor: strings.Repeat("a", 1100)}); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("oversized cursor err = %v, want ErrInvalidCursor", err)
	}

	origCap := parquetMaxScanRows
	parquetMaxScanRows = 2
	t.Cleanup(func() { parquetMaxScanRows = origCap })

	// 0-match scan cap must advance its cursor and find older matches on the next page.
	if err := st.Append(ctx, "ws_cap", []models.SecurityLogEvent{
		{ID: "c4", HostID: "h1", Timestamp: base.Add(4 * time.Minute), Source: "sshd", Message: "noise"},
		{ID: "c3", HostID: "h1", Timestamp: base.Add(3 * time.Minute), Source: "sshd", Message: "noise"},
		{ID: "c2", HostID: "h1", Timestamp: base.Add(2 * time.Minute), Source: "auditd", Message: "target"},
		{ID: "c1", HostID: "h1", Timestamp: base.Add(1 * time.Minute), Source: "auditd", Message: "target"},
	}); err != nil {
		t.Fatalf("Append ws_cap: %v", err)
	}
	p1 := mustQuery(t, st, "ws_cap", models.LogQuery{Source: "auditd", Limit: 10})
	if !p1.Truncated || p1.ReturnedCount != 0 || p1.ScannedCount != 2 || p1.NextCursor == "" || len(p1.Warnings) == 0 {
		t.Fatalf("0-match scan cap page 1 = %+v", p1)
	}
	p2 := mustQuery(t, st, "ws_cap", models.LogQuery{Source: "auditd", Limit: 10, Cursor: p1.NextCursor})
	if p2.NextCursor == p1.NextCursor {
		t.Fatalf("cursor did not advance on 0-match scan cap: %q", p2.NextCursor)
	}
	if p2.ReturnedCount != 2 || p2.Truncated || p2.Events[0].ID != "c2" || p2.Events[1].ID != "c1" {
		t.Fatalf("page 2 after 0-match scan cap = %+v", p2)
	}

	// Appending an older backlog file AFTER newer events must not skip newer events on scan-cap pagination.
	if err := st.Append(ctx, "ws_order", []models.SecurityLogEvent{
		{ID: "new-2", HostID: "h1", Timestamp: base.Add(10 * time.Minute), Source: "sshd", Message: "m"},
		{ID: "new-1", HostID: "h1", Timestamp: base.Add(6 * time.Minute), Source: "sshd", Message: "m"},
	}); err != nil {
		t.Fatalf("Append newer file: %v", err)
	}
	if err := st.Append(ctx, "ws_order", []models.SecurityLogEvent{
		{ID: "mid-1", HostID: "h1", Timestamp: base.Add(8 * time.Minute), Source: "sshd", Message: "m"},
		{ID: "old-2", HostID: "h1", Timestamp: base.Add(2 * time.Minute), Source: "sshd", Message: "m"},
		{ID: "old-1", HostID: "h1", Timestamp: base.Add(1 * time.Minute), Source: "sshd", Message: "m"},
	}); err != nil {
		t.Fatalf("Append older backlog file: %v", err)
	}
	var orderedIDs []string
	cur := ""
	for i := 0; i < 5; i++ {
		res := mustQuery(t, st, "ws_order", models.LogQuery{Limit: 10, Cursor: cur})
		for _, ev := range res.Events {
			orderedIDs = append(orderedIDs, ev.ID)
		}
		if !res.Truncated {
			break
		}
		if res.NextCursor == "" || res.NextCursor == cur {
			t.Fatalf("stuck cursor at step %d: %+v", i, res)
		}
		cur = res.NextCursor
	}
	wantOrdered := []string{"new-2", "mid-1", "new-1", "old-2", "old-1"}
	if strings.Join(orderedIDs, ",") != strings.Join(wantOrdered, ",") {
		t.Fatalf("out-of-order file scan-cap IDs = %v, want %v", orderedIDs, wantOrdered)
	}
}

func TestClickHouseQueryCompletenessMetadataAndFallback(t *testing.T) {
	ctx := context.Background()
	var failCount bool
	var lastSelectParams url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		params := r.URL.Query()
		sql := params.Get("query")
		if sql == "" {
			sql = string(body)
		}
		switch {
		case strings.Contains(sql, "count() AS matched_count"):
			if failCount {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("count unavailable"))
				return
			}
			_, _ = w.Write([]byte(`{"matched_count":"5"}` + "\n"))
		case strings.Contains(sql, "count() AS total_events"):
			_, _ = w.Write([]byte(`{"total_events":"5","partition_count":"1","oldest":"2024-05-01 10:00:00.000","newest":"2024-05-01 12:00:00.000"}` + "\n"))
		case strings.HasPrefix(sql, "SELECT id,"):
			lastSelectParams = params
			rows := []map[string]string{
				{"id": "c3", "workspace_id": "ws_ch", "host_id": "h1", "timestamp": "2024-05-01 12:00:00.000", "source": "sshd", "message": "m3", "fields_json": "{}"},
				{"id": "c2", "workspace_id": "ws_ch", "host_id": "h1", "timestamp": "2024-05-01 11:00:00.000", "source": "sshd", "message": "m2", "fields_json": "{}"},
				{"id": "c1", "workspace_id": "ws_ch", "host_id": "h1", "timestamp": "2024-05-01 10:00:00.000", "source": "sshd", "message": "m1", "fields_json": "{}"},
			}
			for _, row := range rows {
				b, _ := json.Marshal(row)
				_, _ = w.Write(append(b, '\n'))
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	st, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL})
	if err != nil {
		t.Fatalf("NewClickHouseStore: %v", err)
	}
	res, err := st.Query(ctx, "ws_ch", models.LogQuery{Limit: 2})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if res.ReturnedCount != 2 || res.MatchedCount != 5 || res.Total != 5 || !res.Truncated || res.NextCursor == "" {
		t.Fatalf("clickhouse truncated result = %+v", res)
	}
	if _, err := st.Query(ctx, "ws_ch", models.LogQuery{Limit: 2, Cursor: res.NextCursor}); err != nil {
		t.Fatalf("Query with cursor: %v", err)
	}
	if lastSelectParams.Get("param_cursor_id") != "c2" || lastSelectParams.Get("param_cursor_ts") == "" {
		t.Fatalf("cursor params missing: %v", lastSelectParams)
	}

	failCount = true
	fallback, err := st.Query(ctx, "ws_ch", models.LogQuery{Limit: 2})
	if err != nil {
		t.Fatalf("Query count fallback: %v", err)
	}
	if !fallback.Truncated || fallback.ReturnedCount != 2 || fallback.MatchedCount != 2 || fallback.Total != 2 || len(fallback.Warnings) == 0 {
		t.Fatalf("count fallback result = %+v", fallback)
	}
}

func TestParquetFooterMetadataCacheHitInvalidationAndPrune(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := NewParquetStore(dir)
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	oldDay := time.Now().UTC().AddDate(0, 0, -40)
	today := time.Now().UTC()
	if err := st.Append(ctx, "ws_cache", []models.SecurityLogEvent{
		{ID: "e_old", HostID: "h1", Timestamp: oldDay, Source: "sshd", Message: "old"},
		{ID: "e_now", HostID: "h1", Timestamp: today, Source: "sshd", Message: "now"},
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}

	if _, err := st.Query(ctx, "ws_cache", models.LogQuery{Limit: 10}); err != nil {
		t.Fatalf("Query 1: %v", err)
	}
	readsAfterFirst := st.footerReads.Load()
	if readsAfterFirst != 2 {
		t.Fatalf("footerReads after first query = %d, want 2", readsAfterFirst)
	}

	// Second Query and Stats must hit cache with zero additional footer reads.
	if _, err := st.Query(ctx, "ws_cache", models.LogQuery{Limit: 10}); err != nil {
		t.Fatalf("Query 2: %v", err)
	}
	if _, err := st.Stats(ctx, "ws_cache"); err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if got := st.footerReads.Load(); got != readsAfterFirst {
		t.Fatalf("footerReads increased on cached reads: got %d, want %d", got, readsAfterFirst)
	}

	// Prune must evict the removed partition's cache entries.
	deleted, err := st.Prune(ctx, 7)
	if err != nil || deleted != 1 {
		t.Fatalf("Prune = %d, %v, want 1", deleted, err)
	}
	st.metaMu.Lock()
	cachedAfterPrune := len(st.metaCache)
	st.metaMu.Unlock()
	if cachedAfterPrune != 1 {
		t.Fatalf("cached entries after prune = %d, want 1", cachedAfterPrune)
	}
}

func TestParquetConcurrentAppendQueryStatsPruneNoTempLeak(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := NewParquetStore(dir)
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}

	now := time.Now().UTC()
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				if err := st.Append(ctx, "ws_conc", []models.SecurityLogEvent{{
					ID:        fmt.Sprintf("w%d-e%d", worker, i),
					HostID:    "h1",
					Timestamp: now.Add(-time.Duration(i) * time.Second),
					Source:    "sshd",
					Message:   "concurrent event",
				}}); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	for r := 0; r < 2; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				if _, err := st.Query(ctx, "ws_conc", models.LogQuery{Limit: 50}); err != nil {
					errCh <- err
					return
				}
				if _, err := st.Stats(ctx, "ws_conc"); err != nil {
					errCh <- err
					return
				}
				if _, err := st.Prune(ctx, 30); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent parquet op failed: %v", err)
	}

	stats, err := st.Stats(ctx, "ws_conc")
	if err != nil {
		t.Fatalf("final Stats: %v", err)
	}
	if stats.TotalEvents != 24 {
		t.Fatalf("TotalEvents = %d, want 24", stats.TotalEvents)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir baseDir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") {
			t.Fatalf("leaked temp file in baseDir: %s", entry.Name())
		}
	}
}

func TestParquetStatsCacheIncrementalAndPrune(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	oldTS := time.Now().UTC().AddDate(0, 0, -10).Truncate(time.Second)
	newTS := time.Now().UTC().Truncate(time.Second)

	if err := st.Append(ctx, "ws_inc", []models.SecurityLogEvent{{ID: "e1", Timestamp: oldTS, Source: "sshd", Message: "old"}}); err != nil {
		t.Fatalf("append old: %v", err)
	}
	s1 := mustStats(t, st, "ws_inc")
	if s1.TotalEvents != 1 || s1.PartitionCount != 1 {
		t.Fatalf("s1 = %+v, want 1 event / 1 partition", s1)
	}
	if err := st.Append(ctx, "ws_inc", []models.SecurityLogEvent{{ID: "e2", Timestamp: newTS, Source: "sshd", Message: "new"}}); err != nil {
		t.Fatalf("append new: %v", err)
	}
	s2 := mustStats(t, st, "ws_inc")
	if s2.TotalEvents != 2 || s2.PartitionCount != 2 || !s2.NewestTimestamp.Equal(newTS) || !s2.OldestTimestamp.Equal(oldTS) {
		t.Fatalf("s2 = %+v, want 2 events / 2 partitions", s2)
	}
	if _, err := st.Prune(ctx, 5); err != nil {
		t.Fatalf("prune: %v", err)
	}
	s3 := mustStats(t, st, "ws_inc")
	if s3.TotalEvents != 1 || s3.PartitionCount != 1 {
		t.Fatalf("s3 after prune = %+v, want 1 event / 1 partition", s3)
	}
}

func TestClickHouseSkipsCountWhenWithinLimit(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := string(body)
		queries = append(queries, q)
		switch {
		case strings.Contains(q, "CREATE TABLE"):
			w.WriteHeader(http.StatusOK)
		case strings.Contains(q, "uniqExact"):
			_, _ = w.Write([]byte(`{"total_events":1,"partition_count":1,"oldest":"2026-12-12 00:00:00.000","newest":"2026-12-12 00:00:00.000"}` + "\n"))
		default:
			_, _ = w.Write([]byte(`{"id":"e1","workspace_id":"ws_1","host_id":"h1","hostname":"web","timestamp":"2026-12-12 00:00:00.000","source":"sshd","category":"auth","severity":"medium","actor":"root","src_ip":"1.2.3.4","process":"sshd","message":"hi","fields_json":"{}"}` + "\n"))
		}
	}))
	defer srv.Close()

	st, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewClickHouseStore: %v", err)
	}
	res := mustQuery(t, st, "ws_1", models.LogQuery{Limit: 10})
	if res.Total != 1 || len(res.Events) != 1 || res.NextCursor != "" {
		t.Fatalf("query result = %+v", res)
	}
	for _, q := range queries {
		if strings.Contains(q, "SELECT count() AS total ") {
			t.Fatalf("unexpected count() query executed when len <= limit: %s", q)
		}
	}
	beforeSecond := len(queries)
	_ = mustQuery(t, st, "ws_1", models.LogQuery{Limit: 10})
	if len(queries) != beforeSecond+1 {
		t.Fatalf("second query executed %d HTTP calls, want 1 (skipping count and reusing cached stats)", len(queries)-beforeSecond)
	}
}

func TestParquetCompactPartitionAndWorkspace(t *testing.T) {
	ctx := context.Background()
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer st.Close()
	st.disableAutoCompact = true

	day := time.Date(2026, 4, 10, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 20; i++ {
		if err := st.Append(ctx, "ws_cmp", []models.SecurityLogEvent{{
			ID:        fmt.Sprintf("evt_%02d", i),
			HostID:    "h1",
			Timestamp: day.Add(time.Duration(i) * time.Second),
			Source:    "sshd",
			Category:  "auth",
			Actor:     "alice",
			Message:   fmt.Sprintf("login attempt %02d", i),
			Fields:    map[string]string{"seq": fmt.Sprintf("%d", i)},
		}}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	partDir := filepath.Join(st.baseDir, "ws_cmp", "dt=2026-04-10")
	before, err := partitionFiles(partDir)
	if err != nil || len(before) != 20 {
		t.Fatalf("before compaction files=%d err=%v, want 20", len(before), err)
	}
	// Prime metadata cache before compacting to verify stale entries are evicted.
	if res := mustQuery(t, st, "ws_cmp", models.LogQuery{Limit: 5}); res.Total != 20 || res.MatchedCount != 20 || len(res.Events) != 5 {
		t.Fatalf("pre-compact query = total:%d matched:%d len:%d", res.Total, res.MatchedCount, len(res.Events))
	}

	st.disableAutoCompact = false
	removed, err := st.CompactWorkspace(ctx, "ws_cmp", 16)
	if err != nil || removed != 20 {
		t.Fatalf("CompactWorkspace removed=%d err=%v, want 20", removed, err)
	}
	after, err := partitionFiles(partDir)
	if err != nil || len(after) != 1 {
		t.Fatalf("after compaction files=%d err=%v, want 1", len(after), err)
	}

	res := mustQuery(t, st, "ws_cmp", models.LogQuery{Limit: 50})
	if res.Total != 20 || len(res.Events) != 20 || res.Partial {
		t.Fatalf("post-compact query = total:%d len:%d partial:%v", res.Total, len(res.Events), res.Partial)
	}
	for i := 0; i < 20; i++ {
		wantSeq := fmt.Sprintf("%d", 19-i)
		if res.Events[i].Fields["seq"] != wantSeq {
			t.Fatalf("event[%d] seq=%q, want %q", i, res.Events[i].Fields["seq"], wantSeq)
		}
	}
	stats := mustStats(t, st, "ws_cmp")
	if stats.TotalEvents != 20 || stats.PartitionCount != 1 {
		t.Fatalf("stats after compact = %+v", stats)
	}
	st.metaMu.Lock()
	stale := 0
	for _, oldPath := range before {
		if _, ok := st.metaPathKey[oldPath]; ok {
			stale++
		}
	}
	st.metaMu.Unlock()
	if stale != 0 {
		t.Fatalf("metaCache retained %d compacted paths", stale)
	}

	// Simulate an interrupted compaction leaving both output and a source file behind alongside .compact-*.json.
	dupSrc := filepath.Join(partDir, "0000000000000000001-leftover.parquet")
	compactedData, err := os.ReadFile(after[0])
	if err != nil {
		t.Fatalf("read compacted file: %v", err)
	}
	if err := os.WriteFile(dupSrc, compactedData, 0o600); err != nil {
		t.Fatalf("write simulated leftover source: %v", err)
	}
	journalPath := filepath.Join(partDir, ".compact-deadbeef.json")
	if err := writeCompactionRecord(partDir, journalPath, compactionRecord{
		Output:  filepath.Base(after[0]),
		Sources: []string{filepath.Base(dupSrc)},
	}); err != nil {
		t.Fatalf("write compaction journal: %v", err)
	}
	st.invalidateStats("ws_cmp")
	if live := mustQuery(t, st, "ws_cmp", models.LogQuery{Limit: 50}); live.Total != 20 || len(live.Events) != 20 {
		t.Fatalf("live query with pending compaction journal = total:%d len:%d, want 20/20", live.Total, len(live.Events))
	}
	reopened, err := NewParquetStore(st.baseDir)
	if err != nil {
		t.Fatalf("reopen ParquetStore: %v", err)
	}
	defer reopened.Close()
	if _, err := os.Stat(dupSrc); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected startup recovery to delete leftover source, stat err=%v", err)
	}
	if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected startup recovery to delete completed journal, stat err=%v", err)
	}
	recovered := mustQuery(t, reopened, "ws_cmp", models.LogQuery{Limit: 50})
	if recovered.Total != 20 || len(recovered.Events) != 20 {
		t.Fatalf("recovered query = total:%d len:%d, want 20/20", recovered.Total, len(recovered.Events))
	}
}

func TestParquetConcurrentAppendQueryCompactPrune(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := NewParquetStore(dir)
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	oldDay := now.AddDate(0, 0, -45)
	for i := 0; i < 18; i++ {
		if err := st.Append(ctx, "ws_a", []models.SecurityLogEvent{{
			ID:        fmt.Sprintf("init_%02d", i),
			HostID:    "h1",
			Timestamp: now.Add(-time.Duration(i) * time.Second),
			Source:    "sshd",
			Message:   "steady state event",
		}}); err != nil {
			t.Fatalf("seed ws_a: %v", err)
		}
	}
	if err := st.Append(ctx, "ws_b", []models.SecurityLogEvent{{
		ID: "old_1", HostID: "h2", Timestamp: oldDay, Source: "sshd", Message: "expired event",
	}}); err != nil {
		t.Fatalf("seed ws_b: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if err := st.Append(ctx, "ws_a", []models.SecurityLogEvent{{
				ID:        fmt.Sprintf("live_%02d", i),
				HostID:    "h1",
				Timestamp: now.Add(time.Duration(i+1) * time.Millisecond),
				Source:    "sshd",
				Message:   "live event",
			}}); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 25; i++ {
			res, err := st.Query(ctx, "ws_a", models.LogQuery{Limit: 10})
			if err != nil {
				errCh <- err
				return
			}
			if res.Total < len(res.Events) {
				errCh <- fmt.Errorf("total %d < returned %d", res.Total, len(res.Events))
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			if _, err := st.CompactPartition(ctx, "ws_a", now.Format(partitionDateFmt)); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := st.Prune(ctx, 10); err != nil {
			errCh <- err
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent op failed: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("stray temp file left after Close: %s", e.Name())
		}
	}
}

func TestClickHousePruneLargeRetentionDoesNotOverflowCutoff(t *testing.T) {
	ctx := context.Background()
	rec := &chRecorder{}
	srv := newClickHouseTestServer(t, rec)
	defer srv.Close()
	store, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL})
	if err != nil {
		t.Fatalf("NewClickHouseStore: %v", err)
	}
	if _, err := store.Prune(ctx, 200000); err != nil {
		t.Fatalf("Prune(200000): %v", err)
	}
	alter := rec.find(t, "ALTER TABLE")
	cutoff, ok := parseClickHouseTime(alter.params.Get("param_cutoff"))
	if !ok {
		t.Fatalf("invalid clickhouse cutoff %q", alter.params.Get("param_cutoff"))
	}
	now := time.Now().UTC()
	if !cutoff.Before(now) || cutoff.Year() >= now.Year() {
		t.Fatalf("Prune(200000) cutoff = %v, want a past cutoff before %v", cutoff, now)
	}
}

func TestS3PruneBeforeProtectsNewerPartitionBehindOlderPending(t *testing.T) {
	ctx := context.Background()
	var failUploads atomic.Bool
	failUploads.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if failUploads.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := NewS3ParquetStore(t.TempDir(), S3Config{
		Endpoint:          srv.URL,
		Bucket:            "vuln-logs",
		AccessKey:         "AKIDEXAMPLE",
		SecretKey:         "test-s3-secret-key-0123456789abcdef",
		ReconcileInterval: -1,
	})
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer store.Close()

	const ws = "ws_s3_prune"
	older := time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)
	newer := time.Date(2024, 1, 5, 10, 0, 0, 0, time.UTC)
	if err := store.Append(ctx, ws, []models.SecurityLogEvent{{ID: "older", Timestamp: older, Source: "sshd", Message: "older"}}); err != nil {
		t.Fatalf("Append older: %v", err)
	}
	if pending, _ := store.UploadBacklog(); pending != 1 {
		t.Fatalf("UploadBacklog pending after failed upload = %d, want 1", pending)
	}
	failUploads.Store(false)
	if err := store.Append(ctx, ws, []models.SecurityLogEvent{{ID: "newer", Timestamp: newer, Source: "sshd", Message: "newer"}}); err != nil {
		t.Fatalf("Append newer: %v", err)
	}
	if pending, _ := store.UploadBacklog(); pending != 1 {
		t.Fatalf("UploadBacklog pending = %d, want 1", pending)
	}

	res, err := store.PruneBefore(ctx, time.Date(2024, 1, 10, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("PruneBefore: %v", err)
	}
	wantCutoff := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	gotCutoff, ok := res.WorkspaceCutoffs[ws]
	if !ok || !gotCutoff.Equal(wantCutoff) {
		t.Fatalf("WorkspaceCutoffs[%s] = %v (ok=%v), want %v", ws, gotCutoff, ok, wantCutoff)
	}
	stats := mustStats(t, store, ws)
	if stats.PartitionCount != 2 || stats.TotalEvents != 2 {
		t.Fatalf("stats after prune = %+v, want 2 partitions / 2 events preserved", stats)
	}
}

func TestContainsFoldLower(t *testing.T) {
	if !containsFoldLower("Failed Password for ROOT", "password") {
		t.Fatal("expected ASCII case-insensitive match")
	}
	if containsFoldLower("short", "longer-needle") {
		t.Fatal("unexpected match for longer needle")
	}
	if !containsFoldLower("ÜberAdmin login", "überadmin") {
		t.Fatal("expected UTF-8 fallback match")
	}
}

func TestOpenWiresTuningOptions(t *testing.T) {
	ps, err := Open(Config{
		Dir:                        t.TempDir(),
		ParquetCompactMinFiles:     8,
		ParquetAutoCompactMinFiles: 12,
		ParquetCompactBatchBytes:   4 << 20,
	})
	if err != nil {
		t.Fatalf("Open parquet: %v", err)
	}
	parquetStore, ok := ps.(*ParquetStore)
	if !ok {
		t.Fatalf("Open parquet returned %T", ps)
	}
	if parquetStore.compactMinFiles != 8 || parquetStore.autoCompactMinFiles != 12 || parquetStore.compactBatchBytes != 4<<20 {
		t.Errorf("parquet options = %d/%d/%d", parquetStore.compactMinFiles, parquetStore.autoCompactMinFiles, parquetStore.compactBatchBytes)
	}
	if err := ps.Close(); err != nil {
		t.Fatalf("Close parquet: %v", err)
	}
	if _, err := Open(Config{Dir: t.TempDir(), ParquetCompactMinFiles: 2}); err == nil {
		t.Fatal("Open parquet must reject invalid options")
	}

	s3Store, err := Open(Config{
		Driver:              DriverS3Parquet,
		Dir:                 t.TempDir(),
		S3Endpoint:          "http://127.0.0.1:9000",
		S3Bucket:            "bucket",
		S3AccessKey:         "access",
		S3SecretKey:         "secret",
		S3ReconcileInterval: -1,
		S3Timeout:           15 * time.Second,
		S3UploadConcurrency: 2,
		S3UploadsPerPass:    7,
		S3PassBudget:        2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Open s3: %v", err)
	}
	s3 := s3Store.(*S3ParquetStore)
	if s3.client.Timeout != 15*time.Second || cap(s3.uploadSem) != 2 || s3.uploadsPerPass != 7 || s3.passBudget != 2*time.Second {
		t.Errorf("s3 options = timeout:%s sem:%d perPass:%d budget:%s", s3.client.Timeout, cap(s3.uploadSem), s3.uploadsPerPass, s3.passBudget)
	}
	if err := s3Store.Close(); err != nil {
		t.Fatalf("Close s3: %v", err)
	}

	chStore, err := Open(Config{
		Driver:                  DriverClickHouse,
		ClickHouseURL:           "http://localhost:8123",
		ClickHouseTimeout:       15 * time.Second,
		ClickHouseMaxInsertRows: 50,
	})
	if err != nil {
		t.Fatalf("Open clickhouse: %v", err)
	}
	ch := chStore.(*ClickHouseStore)
	if ch.client.Timeout != 15*time.Second || ch.maxInsertRows != 50 {
		t.Errorf("clickhouse options = timeout:%s maxRows:%d", ch.client.Timeout, ch.maxInsertRows)
	}
}

func TestParquetStoreOptionsValidationAndDefaults(t *testing.T) {
	st, err := NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	if st.compactMinFiles != 16 || st.autoCompactMinFiles != 32 || st.compactBatchBytes != 16<<20 {
		t.Errorf("defaults = %d/%d/%d", st.compactMinFiles, st.autoCompactMinFiles, st.compactBatchBytes)
	}
	_ = st.Close()

	invalids := []ParquetOptions{
		{CompactMinFiles: -1},
		{CompactMinFiles: 3},
		{CompactMinFiles: 4097},
		{AutoCompactMinFiles: -1},
		{AutoCompactMinFiles: 3},
		{AutoCompactMinFiles: 4097},
		{CompactMinFiles: 16, AutoCompactMinFiles: 15},
		{CompactMinFiles: 8, AutoCompactMinFiles: 4},
		{CompactBatchBytes: -1},
		{CompactBatchBytes: 1<<20 - 1},
		{CompactBatchBytes: 128<<20 + 1},
	}
	for _, opts := range invalids {
		if _, err := NewParquetStoreWithOptions(t.TempDir(), opts); err == nil {
			t.Fatalf("NewParquetStoreWithOptions(%+v) must fail", opts)
		}
	}

	custom, err := NewParquetStoreWithOptions(t.TempDir(), ParquetOptions{CompactMinFiles: 4, AutoCompactMinFiles: 6, CompactBatchBytes: 2 << 20})
	if err != nil {
		t.Fatalf("custom options: %v", err)
	}
	if custom.compactMinFiles != 4 || custom.autoCompactMinFiles != 6 || custom.compactBatchBytes != 2<<20 {
		t.Errorf("custom = %d/%d/%d", custom.compactMinFiles, custom.autoCompactMinFiles, custom.compactBatchBytes)
	}
	_ = custom.Close()

	highMin, err := NewParquetStoreWithOptions(t.TempDir(), ParquetOptions{CompactMinFiles: 40})
	if err != nil {
		t.Fatalf("high min options: %v", err)
	}
	if highMin.autoCompactMinFiles != 40 {
		t.Errorf("autoCompactMinFiles = %d, want 40 derived from compactMinFiles", highMin.autoCompactMinFiles)
	}
	_ = highMin.Close()
}

func TestParquetStoreCustomCompactionOptions(t *testing.T) {
	t.Run("candidate_half_budget_limit", func(t *testing.T) {
		st, err := NewParquetStoreWithOptions(t.TempDir(), ParquetOptions{CompactMinFiles: 4, AutoCompactMinFiles: 8, CompactBatchBytes: 1 << 20})
		if err != nil {
			t.Fatalf("NewParquetStoreWithOptions: %v", err)
		}
		defer st.Close()
		dir := filepath.Join(st.baseDir, "ws_limit", "dt=2026-05-01")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		small := filepath.Join(dir, "0000000000000000001-small.parquet")
		atLimit := filepath.Join(dir, "0000000000000000002-limit.parquet")
		if err := os.WriteFile(small, make([]byte, 128), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(atLimit, make([]byte, (1<<20)/2), 0o600); err != nil {
			t.Fatal(err)
		}
		total, candidates, pendingJournal, err := st.listCompactionCandidates(dir)
		if err != nil || pendingJournal || total != 2 || len(candidates) != 1 || candidates[0].path != small {
			t.Fatalf("candidates total=%d len=%d pending=%v err=%v", total, len(candidates), pendingJournal, err)
		}
	})

	t.Run("compact_min_files", func(t *testing.T) {
		ctx := context.Background()
		st, err := NewParquetStoreWithOptions(t.TempDir(), ParquetOptions{CompactMinFiles: 4, AutoCompactMinFiles: 8, CompactBatchBytes: 1 << 20})
		if err != nil {
			t.Fatalf("NewParquetStoreWithOptions: %v", err)
		}
		defer st.Close()
		st.disableAutoCompact = true
		day := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		for i := 0; i < 4; i++ {
			if err := st.Append(ctx, "ws_min", []models.SecurityLogEvent{{
				ID: fmt.Sprintf("min_%d", i), HostID: "h1", Timestamp: day.Add(time.Duration(i) * time.Second), Source: "sshd", Message: "min",
			}}); err != nil {
				t.Fatalf("append %d: %v", i, err)
			}
		}
		st.disableAutoCompact = false
		removed, err := st.CompactWorkspace(ctx, "ws_min", 0)
		if err != nil || removed != 4 {
			t.Fatalf("CompactWorkspace removed=%d err=%v, want 4", removed, err)
		}
		files, err := partitionFiles(filepath.Join(st.baseDir, "ws_min", "dt=2026-05-01"))
		if err != nil || len(files) != 1 {
			t.Fatalf("files after compact=%d err=%v, want 1", len(files), err)
		}
	})

	t.Run("auto_compact_min_files", func(t *testing.T) {
		ctx := context.Background()
		st, err := NewParquetStoreWithOptions(t.TempDir(), ParquetOptions{CompactMinFiles: 4, AutoCompactMinFiles: 4, CompactBatchBytes: 1 << 20})
		if err != nil {
			t.Fatalf("NewParquetStoreWithOptions: %v", err)
		}
		defer st.Close()
		st.disableAutoCompact = true
		day := time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)
		for i := 0; i < 4; i++ {
			if err := st.Append(ctx, "ws_auto", []models.SecurityLogEvent{{
				ID: fmt.Sprintf("auto_%d", i), HostID: "h1", Timestamp: day.Add(time.Duration(i) * time.Second), Source: "sshd", Message: "auto",
			}}); err != nil {
				t.Fatalf("append %d: %v", i, err)
			}
		}
		partDir := filepath.Join(st.baseDir, "ws_auto", "dt=2026-05-02")
		st.disableAutoCompact = false
		st.maybeCompact("ws_auto", partDir)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			files, err := partitionFiles(partDir)
			if err == nil && len(files) == 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		files, err := partitionFiles(partDir)
		if err != nil || len(files) != 1 {
			t.Fatalf("files after auto compact=%d err=%v, want 1", len(files), err)
		}
	})
}

func newChunkingServer(t *testing.T, failOn int) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var inserts []string
	insertNum := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sql := r.URL.Query().Get("query")
		if sql == "" {
			sql = string(body)
		}
		if strings.HasPrefix(sql, "CREATE TABLE") {
			w.WriteHeader(http.StatusOK)
			return
		}
		if !strings.HasPrefix(sql, "INSERT INTO") {
			t.Errorf("unexpected clickhouse query: %s", sql)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		inserts = append(inserts, string(body))
		insertNum++
		n := insertNum
		mu.Unlock()
		if failOn > 0 && n == failOn {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	get := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), inserts...)
	}
	return srv, get
}

func TestClickHouseAppendChunking(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	makeEvents := func(n int) []models.SecurityLogEvent {
		events := make([]models.SecurityLogEvent, n)
		for i := range events {
			events[i] = models.SecurityLogEvent{
				ID: fmt.Sprintf("evt_%d", i), HostID: "h1", Timestamp: base.Add(time.Duration(i) * time.Second), Source: "sshd", Message: "chunk",
			}
		}
		return events
	}
	bodyLines := func(body string) []string {
		return strings.Split(strings.TrimSpace(body), "\n")
	}

	t.Run("zero_is_single_request", func(t *testing.T) {
		srv, getInserts := newChunkingServer(t, 0)
		st, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Append(ctx, "ws_chunk", makeEvents(5)); err != nil {
			t.Fatalf("Append: %v", err)
		}
		inserts := getInserts()
		if len(inserts) != 1 || len(bodyLines(inserts[0])) != 5 {
			t.Fatalf("inserts=%d lines=%d, want 1/5", len(inserts), len(bodyLines(inserts[0])))
		}
	})

	t.Run("len_at_limit_single_request", func(t *testing.T) {
		srv, getInserts := newChunkingServer(t, 0)
		st, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL, MaxInsertRows: 5})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Append(ctx, "ws_chunk", makeEvents(5)); err != nil {
			t.Fatalf("Append: %v", err)
		}
		inserts := getInserts()
		if len(inserts) != 1 || len(bodyLines(inserts[0])) != 5 {
			t.Fatalf("inserts=%d lines=%d, want 1/5", len(inserts), len(bodyLines(inserts[0])))
		}
	})

	t.Run("chunked_sequential_batches", func(t *testing.T) {
		srv, getInserts := newChunkingServer(t, 0)
		st, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL, MaxInsertRows: 2})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Append(ctx, "ws_chunk", makeEvents(5)); err != nil {
			t.Fatalf("Append: %v", err)
		}
		inserts := getInserts()
		if len(inserts) != 3 {
			t.Fatalf("inserts=%d, want 3", len(inserts))
		}
		wantSizes := []int{2, 2, 1}
		wantIDs := [][]string{{"evt_0", "evt_1"}, {"evt_2", "evt_3"}, {"evt_4"}}
		for i, body := range inserts {
			lines := bodyLines(body)
			if len(lines) != wantSizes[i] {
				t.Fatalf("insert[%d] lines=%d, want %d", i, len(lines), wantSizes[i])
			}
			for j, line := range lines {
				var row map[string]any
				if err := json.Unmarshal([]byte(line), &row); err != nil {
					t.Fatalf("decode insert[%d][%d]: %v", i, j, err)
				}
				if row["id"] != wantIDs[i][j] {
					t.Fatalf("insert[%d][%d] id=%v, want %s", i, j, row["id"], wantIDs[i][j])
				}
			}
		}
	})

	t.Run("partial_error_stops_and_invalidates", func(t *testing.T) {
		srv, getInserts := newChunkingServer(t, 2)
		st, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL, MaxInsertRows: 2})
		if err != nil {
			t.Fatal(err)
		}
		genBefore := st.generation
		err = st.Append(ctx, "ws_chunk", makeEvents(5))
		if err == nil {
			t.Fatal("Append must propagate batch error")
		}
		if inserts := getInserts(); len(inserts) != 2 {
			t.Fatalf("inserts=%d, want 2 before failing immediately", len(inserts))
		}
		if st.generation <= genBefore {
			t.Fatalf("stats generation %d, want > %d after failed append", st.generation, genBefore)
		}
	})
}

func TestClickHouseAppendPartialFailureAndRetry(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	events := make([]models.SecurityLogEvent, 5)
	for i := range events {
		events[i] = models.SecurityLogEvent{
			ID: fmt.Sprintf("evt_%d", i), HostID: "h1", Timestamp: base.Add(time.Duration(i) * time.Second), Source: "sshd", Message: "chunk",
		}
	}

	var mu sync.Mutex
	var committed []string
	inserts := 0
	failSecond := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sql := r.URL.Query().Get("query")
		if sql == "" {
			sql = string(body)
		}
		if strings.HasPrefix(sql, "CREATE TABLE") {
			w.WriteHeader(http.StatusOK)
			return
		}
		if !strings.HasPrefix(sql, "INSERT INTO") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		inserts++
		fail := inserts == 2 && failSecond
		if fail {
			failSecond = false
		}
		if !fail {
			for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
				var row struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal([]byte(line), &row); err == nil {
					committed = append(committed, row.ID)
				}
			}
		}
		mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	st, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL, MaxInsertRows: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Append(ctx, "ws_partial", events); err == nil {
		t.Fatal("Append must return error when chunk 2 fails")
	}
	mu.Lock()
	got := append([]string(nil), committed...)
	mu.Unlock()
	if want := []string{"evt_0", "evt_1"}; !slices.Equal(got, want) {
		t.Fatalf("committed after failed append = %v, want %v", got, want)
	}

	if err := st.Append(ctx, "ws_partial", events); err != nil {
		t.Fatalf("retry Append: %v", err)
	}
	mu.Lock()
	got = append([]string(nil), committed...)
	mu.Unlock()
	want := []string{"evt_0", "evt_1", "evt_0", "evt_1", "evt_2", "evt_3", "evt_4"}
	if !slices.Equal(got, want) {
		t.Fatalf("committed after retry = %v, want %v", got, want)
	}
}

func TestClickHouseStoreTuningValidationAndTimeout(t *testing.T) {
	for _, cfg := range []ClickHouseConfig{
		{URL: "http://localhost:8123", Timeout: -1},
		{URL: "http://localhost:8123", MaxInsertRows: -1},
		{URL: "http://localhost:8123", MaxInsertRows: 10001},
	} {
		if _, err := NewClickHouseStore(cfg); err == nil {
			t.Fatalf("NewClickHouseStore(%+v) must fail", cfg)
		}
	}
	def, err := NewClickHouseStore(ClickHouseConfig{URL: "http://localhost:8123"})
	if err != nil {
		t.Fatalf("default store: %v", err)
	}
	if def.client.Timeout != 30*time.Second || def.maxInsertRows != 0 {
		t.Errorf("defaults timeout=%s maxRows=%d", def.client.Timeout, def.maxInsertRows)
	}
	custom, err := NewClickHouseStore(ClickHouseConfig{URL: "http://localhost:8123", Timeout: 45 * time.Second, MaxInsertRows: 3})
	if err != nil {
		t.Fatalf("custom store: %v", err)
	}
	if custom.client.Timeout != 45*time.Second || custom.maxInsertRows != 3 {
		t.Errorf("custom timeout=%s maxRows=%d", custom.client.Timeout, custom.maxInsertRows)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
	}))
	defer slow.Close()
	timed, err := NewClickHouseStore(ClickHouseConfig{URL: slow.URL, Timeout: 30 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if timed.client.Timeout != 30*time.Millisecond {
		t.Errorf("client timeout=%s, want 30ms", timed.client.Timeout)
	}
	err = timed.Append(context.Background(), "ws_timeout", []models.SecurityLogEvent{{
		ID: "t1", HostID: "h1", Timestamp: time.Now().UTC(), Source: "sshd", Message: "timeout",
	}})
	if err == nil {
		t.Fatal("Append must fail when request exceeds configured timeout")
	}
}
