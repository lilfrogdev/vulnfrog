package logstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func newTestS3Config(endpoint string, interval time.Duration) S3Config {
	return S3Config{
		ReconcileInterval: interval,
		Endpoint:          endpoint,
		Region:            "us-east-1",
		Bucket:            "vuln-logs",
		Prefix:            "tenant",
		AccessKey:         "AKIDTEST",
		SecretKey:         "SECRETTEST",
	}
}

func TestS3ParquetStoreDurableOutboxOutageRestartAndReconcile(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	fail.Store(true)
	var mu sync.Mutex
	var uploadedPaths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		mu.Lock()
		uploadedPaths = append(uploadedPaths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	st, err := NewS3ParquetStore(dir, newTestS3Config(srv.URL, -1))
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}

	oldTS := time.Now().UTC().AddDate(0, 0, -10).Truncate(time.Second)
	ev := models.SecurityLogEvent{
		ID:        "s3-old-1",
		HostID:    "h1",
		Timestamp: oldTS,
		Source:    "sshd",
		Message:   "outage event",
	}
	if err := st.Append(ctx, "ws_s3", []models.SecurityLogEvent{ev}); err != nil {
		t.Fatalf("Append during S3 outage should succeed locally: %v", err)
	}

	pending, failed := st.UploadBacklog()
	if pending != 1 || failed != 1 {
		t.Fatalf("UploadBacklog = (%d,%d), want (1,1)", pending, failed)
	}
	qres := mustQuery(t, st, "ws_s3", models.LogQuery{})
	if qres.ReturnedCount != 1 || qres.Stats.PendingUploads != 1 || qres.Stats.FailedUploads != 1 {
		t.Fatalf("Query during outage = %+v", qres)
	}
	if deleted, err := st.Prune(ctx, 1); err != nil || deleted != 0 {
		t.Fatalf("Prune must protect un-uploaded partition: deleted=%d err=%v", deleted, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen on the same directory to verify manifest durability across restart.
	st2, err := NewS3ParquetStore(dir, newTestS3Config(srv.URL, -1))
	if err != nil {
		t.Fatalf("reopen NewS3ParquetStore: %v", err)
	}
	defer st2.Close()

	pending, failed = st2.UploadBacklog()
	if pending != 1 || failed != 1 {
		t.Fatalf("post-restart UploadBacklog = (%d,%d), want (1,1)", pending, failed)
	}

	fail.Store(false)
	if err := st2.FlushPendingUploads(ctx); err != nil {
		t.Fatalf("FlushPendingUploads: %v", err)
	}
	pending, failed = st2.UploadBacklog()
	if pending != 0 || failed != 0 {
		t.Fatalf("post-flush UploadBacklog = (%d,%d), want (0,0)", pending, failed)
	}
	mu.Lock()
	gotUploads := len(uploadedPaths)
	mu.Unlock()
	if gotUploads != 1 {
		t.Fatalf("uploaded objects = %d, want 1", gotUploads)
	}
	if deleted, err := st2.Prune(ctx, 1); err != nil || deleted != 1 {
		t.Fatalf("Prune after upload should remove expired partition: deleted=%d err=%v", deleted, err)
	}
}

func TestS3ParquetStoreDeterministicDeduplication(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	st, err := NewS3ParquetStore(dir, newTestS3Config(srv.URL, -1))
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer st.Close()

	ts := time.Date(2025, 2, 1, 10, 0, 0, 0, time.UTC)
	e1 := models.SecurityLogEvent{ID: "d1", HostID: "h1", Timestamp: ts, Source: "sshd", Message: "one"}
	e2 := models.SecurityLogEvent{ID: "d2", HostID: "h1", Timestamp: ts.Add(time.Second), Source: "sshd", Message: "two"}
	if err := st.Append(ctx, "ws_dedup", []models.SecurityLogEvent{e1, e2}); err != nil {
		t.Fatalf("first Append: %v", err)
	}
	if err := st.Append(ctx, "ws_dedup", []models.SecurityLogEvent{e2, e1}); err != nil {
		t.Fatalf("second Append: %v", err)
	}

	mu.Lock()
	got := append([]string(nil), paths...)
	mu.Unlock()
	if len(got) != 2 || got[0] != got[1] {
		t.Fatalf("expected identical deterministic object keys, got %v", got)
	}
	partDir := filepath.Join(dir, "ws_dedup", "dt=2025-02-01")
	entries, err := os.ReadDir(partDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("local parquet files = %d, want 1", len(entries))
	}
}

func TestS3ParquetStoreMissingFileAndCorruptManifestHandling(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	fail.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	st, err := NewS3ParquetStore(dir, newTestS3Config(srv.URL, -1))
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer st.Close()

	ts := time.Date(2025, 2, 2, 10, 0, 0, 0, time.UTC)
	if err := st.Append(ctx, "ws_err", []models.SecurityLogEvent{
		{ID: "m1", HostID: "h1", Timestamp: ts, Source: "sshd", Message: "missing local"},
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}

	// Remove the local Parquet file; flush must fail and keep the manifest rather than dropping it.
	ms := st.manifests()
	if len(ms) != 1 {
		t.Fatalf("manifests = %d, want 1", len(ms))
	}
	if err := os.Remove(ms[0].LocalPath); err != nil {
		t.Fatalf("remove local parquet: %v", err)
	}
	fail.Store(false)
	if err := st.FlushPendingUploads(ctx); err == nil {
		t.Fatal("FlushPendingUploads must fail when local parquet file is missing")
	}
	if pending, failed := st.UploadBacklog(); pending != 1 || failed != 1 {
		t.Fatalf("missing local file must retain manifest, backlog = (%d,%d)", pending, failed)
	}

	// Malformed manifest must be quarantined rather than poisoning Stats or Prune.
	badManifest := filepath.Join(st.outbox, "corrupt.json")
	if err := os.WriteFile(badManifest, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt manifest: %v", err)
	}
	if _, err := st.Stats(ctx, "ws_err"); err != nil {
		t.Fatalf("Stats failed on corrupt manifest: %v", err)
	}
	if _, err := st.Prune(ctx, 1); err != nil {
		t.Fatalf("Prune failed on corrupt manifest: %v", err)
	}
	if _, err := os.Stat(badManifest + ".corrupt"); err != nil {
		t.Fatalf("corrupt manifest not quarantined: %v", err)
	}
}

func TestS3ParquetStoreBackgroundReconcilerAndClose(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	fail.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := NewS3ParquetStore(t.TempDir(), newTestS3Config(srv.URL, 20*time.Millisecond))
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	if err := st.Append(ctx, "ws_bg", []models.SecurityLogEvent{
		{ID: "bg1", HostID: "h1", Timestamp: time.Now().UTC(), Source: "sshd", Message: "retry me"},
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}

	if ms := st.manifests(); len(ms) != 1 {
		t.Fatalf("manifests = %d, want 1", len(ms))
	}
	fail.Store(false)
	st.outboxMu.Lock()
	ms := st.readManifestsLocked()
	if len(ms) == 1 {
		ms[0].NextRetryAt = time.Now().UTC().Add(-time.Second)
		err = st.saveManifest(ms[0])
	}
	st.outboxMu.Unlock()
	if err != nil {
		t.Fatalf("saveManifest: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p, _ := st.UploadBacklog(); p == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if p, f := st.UploadBacklog(); p != 0 || f != 0 {
		t.Fatalf("background reconciler did not drain backlog: (%d,%d)", p, f)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestS3ParquetStoreConcurrentMultiWorkspaceUploads(t *testing.T) {
	ctx := context.Background()
	var inFlight, maxInFlight, totalPuts atomic.Int32
	concurrent := make(chan struct{})
	var markConcurrent sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur >= 2 {
			markConcurrent.Do(func() { close(concurrent) })
		} else {
			select {
			case <-concurrent:
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}
		inFlight.Add(-1)
		totalPuts.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := NewS3ParquetStore(t.TempDir(), newTestS3Config(srv.URL, -1))
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer st.Close()

	ts := time.Date(2026, 4, 10, 15, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		ws := string([]byte{'w', 's', '_', byte('a' + i)})
		wg.Add(1)
		go func(workspace string, idx int) {
			defer wg.Done()
			if err := st.Append(ctx, workspace, []models.SecurityLogEvent{{
				ID:        workspace + "_evt",
				HostID:    "h1",
				Timestamp: ts.Add(time.Duration(idx) * time.Second),
				Source:    "sshd",
				Message:   "concurrent upload",
			}}); err != nil {
				errCh <- err
			}
		}(ws, i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Append failed: %v", err)
	}
	if totalPuts.Load() != 4 {
		t.Fatalf("total PUTs = %d, want 4", totalPuts.Load())
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent cross-workspace uploads, maxInFlight=%d", maxInFlight.Load())
	}
	if p, f := st.UploadBacklog(); p != 0 || f != 0 {
		t.Fatalf("backlog after concurrent uploads = (%d,%d), want (0,0)", p, f)
	}
}

func TestS3ParquetStoreTuningValidationAndDefaults(t *testing.T) {
	baseCfg := func() S3Config { return newTestS3Config("http://127.0.0.1:9000", -1) }
	invalids := []struct {
		name   string
		mutate func(*S3Config)
	}{
		{"timeout_negative", func(c *S3Config) { c.Timeout = -time.Second }},
		{"pass_budget_negative", func(c *S3Config) { c.PassBudget = -time.Second }},
		{"concurrency_negative", func(c *S3Config) { c.UploadConcurrency = -1 }},
		{"concurrency_high", func(c *S3Config) { c.UploadConcurrency = 17 }},
		{"uploads_negative", func(c *S3Config) { c.UploadsPerPass = -1 }},
		{"uploads_high", func(c *S3Config) { c.UploadsPerPass = 257 }},
	}
	for _, tc := range invalids {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseCfg()
			tc.mutate(&cfg)
			if _, err := NewS3ParquetStore(t.TempDir(), cfg); err == nil {
				t.Fatal("NewS3ParquetStore must reject invalid tuning bounds")
			}
		})
	}

	st, err := NewS3ParquetStore(t.TempDir(), baseCfg())
	if err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if st.client.Timeout != 60*time.Second || cap(st.uploadSem) != 4 || st.uploadsPerPass != 32 || st.passBudget != 5*time.Second {
		t.Errorf("defaults timeout=%s sem=%d perPass=%d budget=%s",
			st.client.Timeout, cap(st.uploadSem), st.uploadsPerPass, st.passBudget)
	}
	if !st.local.disableAutoCompact {
		t.Fatal("s3 local store must keep auto compaction disabled")
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := baseCfg()
	cfg.Timeout = 12 * time.Second
	cfg.UploadConcurrency = 2
	cfg.UploadsPerPass = 5
	cfg.PassBudget = 2 * time.Second
	custom, err := NewS3ParquetStore(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("custom: %v", err)
	}
	if custom.client.Timeout != 12*time.Second || cap(custom.uploadSem) != 2 || custom.uploadsPerPass != 5 || custom.passBudget != 2*time.Second {
		t.Errorf("custom timeout=%s sem=%d perPass=%d budget=%s",
			custom.client.Timeout, cap(custom.uploadSem), custom.uploadsPerPass, custom.passBudget)
	}
	if !custom.local.disableAutoCompact {
		t.Fatal("s3 local store must keep auto compaction disabled with custom options")
	}
	if err := custom.Close(); err != nil {
		t.Fatalf("Close custom: %v", err)
	}
}

func TestS3ParquetStoreUploadsPerPassCap(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	fail.Store(true)
	var successes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		successes.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := newTestS3Config(srv.URL, -1)
	cfg.UploadsPerPass = 2
	st, err := NewS3ParquetStore(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		ev := models.SecurityLogEvent{
			ID: fmt.Sprintf("cap_%d", i), HostID: "h1", Timestamp: base.AddDate(0, 0, i), Source: "sshd", Message: "cap",
		}
		if err := st.Append(ctx, "ws_cap", []models.SecurityLogEvent{ev}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if pending, _ := st.UploadBacklog(); pending != 3 {
		t.Fatalf("pending=%d, want 3", pending)
	}

	fail.Store(false)
	st.outboxMu.Lock()
	var saveErr error
	for _, m := range st.readManifestsLocked() {
		m.NextRetryAt = time.Now().UTC().Add(-time.Second)
		if err := st.saveManifest(m); err != nil {
			saveErr = err
			break
		}
	}
	st.outboxMu.Unlock()
	if saveErr != nil {
		t.Fatalf("saveManifest: %v", saveErr)
	}

	if err := st.flush(ctx, false); err != nil {
		t.Fatalf("first flush: %v", err)
	}
	if successes.Load() != 2 {
		t.Fatalf("first pass successes=%d, want 2", successes.Load())
	}
	if pending, _ := st.UploadBacklog(); pending != 1 {
		t.Fatalf("pending after first pass=%d, want 1", pending)
	}

	if err := st.flush(ctx, false); err != nil {
		t.Fatalf("second flush: %v", err)
	}
	if successes.Load() != 3 {
		t.Fatalf("second pass successes=%d, want 3", successes.Load())
	}
	if pending, failed := st.UploadBacklog(); pending != 0 || failed != 0 {
		t.Fatalf("backlog=%d/%d, want 0/0", pending, failed)
	}
}

func TestS3ParquetStorePassBudgetCancelsInFlightUpload(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	fail.Store(true)
	started := make(chan struct{})
	canceled := make(chan struct{})
	var markStarted, markCanceled sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		markStarted.Do(func() { close(started) })
		select {
		case <-r.Context().Done():
			markCanceled.Do(func() { close(canceled) })
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	cfg := newTestS3Config(srv.URL, -1)
	cfg.PassBudget = 100 * time.Millisecond
	st, err := NewS3ParquetStore(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer st.Close()

	if err := st.Append(ctx, "ws_budget", []models.SecurityLogEvent{{
		ID: "budget_0", HostID: "h1", Timestamp: time.Date(2026, 5, 10, 10, 0, 0, 0, time.UTC), Source: "sshd", Message: "budget",
	}}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	fail.Store(false)
	st.outboxMu.Lock()
	var saveErr error
	for _, m := range st.readManifestsLocked() {
		m.NextRetryAt = time.Now().UTC().Add(-time.Second)
		if err := st.saveManifest(m); err != nil {
			saveErr = err
			break
		}
	}
	st.outboxMu.Unlock()
	if saveErr != nil {
		t.Fatalf("saveManifest: %v", saveErr)
	}

	start := time.Now()
	err = st.flush(ctx, false)
	if err == nil {
		t.Fatal("non-forced flush must report pass budget expiry")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("flush error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("flush blocked for %s, want return near PassBudget", elapsed)
	}
	select {
	case <-started:
	default:
		t.Fatal("upload never started")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("in-flight upload was not canceled when PassBudget expired")
	}
	if pending, failed := st.UploadBacklog(); pending != 1 || failed != 1 {
		t.Fatalf("backlog after budget expiry = (%d,%d), want (1,1)", pending, failed)
	}
}

func TestS3ParquetStoreForcedFlushIgnoresPassBudget(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	fail.Store(true)
	var successes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		time.Sleep(150 * time.Millisecond)
		successes.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := newTestS3Config(srv.URL, -1)
	cfg.PassBudget = 50 * time.Millisecond
	st, err := NewS3ParquetStore(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer st.Close()

	if err := st.Append(ctx, "ws_force", []models.SecurityLogEvent{{
		ID: "force_0", HostID: "h1", Timestamp: time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC), Source: "sshd", Message: "force",
	}}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	fail.Store(false)
	if err := st.FlushPendingUploads(ctx); err != nil {
		t.Fatalf("forced flush: %v", err)
	}
	if successes.Load() != 1 {
		t.Fatalf("forced flush successes=%d, want 1", successes.Load())
	}
	if pending, failed := st.UploadBacklog(); pending != 0 || failed != 0 {
		t.Fatalf("backlog after forced flush = (%d,%d), want (0,0)", pending, failed)
	}
}

func TestS3ParquetStoreFlushQuarantinesCorruptManifest(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := NewS3ParquetStore(t.TempDir(), newTestS3Config(srv.URL, -1))
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer st.Close()

	bad := filepath.Join(st.outbox, "corrupt.json")
	if err := os.WriteFile(bad, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt manifest: %v", err)
	}
	if err := st.flush(ctx, false); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if _, err := os.Stat(bad + ".corrupt"); err != nil {
		t.Fatalf("corrupt manifest not quarantined during flush: %v", err)
	}

	// Verify extreme retentionDays clamps safely to Unix epoch instead of wrapping AddDate.
	if err := st.Append(ctx, "ws_keep", []models.SecurityLogEvent{{
		ID: "keep_0", HostID: "h1", Timestamp: time.Now().UTC(), Source: "sshd", Message: "keep",
	}}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	deleted, err := st.Prune(ctx, int(^uint(0)>>1))
	if err != nil {
		t.Fatalf("Prune(MaxInt): %v", err)
	}
	if deleted != 0 {
		t.Fatalf("Prune(MaxInt) deleted=%d, want 0", deleted)
	}
}

func TestS3ParquetStoreUploadConcurrencyAndTimeout(t *testing.T) {
	t.Run("upload_concurrency", func(t *testing.T) {
		ctx := context.Background()
		var inFlight, maxInFlight atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(40 * time.Millisecond)
			inFlight.Add(-1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := newTestS3Config(srv.URL, -1)
		cfg.UploadConcurrency = 1
		st, err := NewS3ParquetStore(t.TempDir(), cfg)
		if err != nil {
			t.Fatalf("NewS3ParquetStore: %v", err)
		}
		defer st.Close()

		base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		var wg sync.WaitGroup
		errCh := make(chan error, 3)
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ws := fmt.Sprintf("ws_conc_%d", i)
				errCh <- st.Append(ctx, ws, []models.SecurityLogEvent{{
					ID: ws + "_evt", HostID: "h1", Timestamp: base.Add(time.Duration(i) * time.Second), Source: "sshd", Message: "concurrent",
				}})
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("concurrent Append: %v", err)
			}
		}
		if maxInFlight.Load() != 1 {
			t.Fatalf("maxInFlight=%d, want 1 with UploadConcurrency=1", maxInFlight.Load())
		}
		if pending, failed := st.UploadBacklog(); pending != 0 || failed != 0 {
			t.Fatalf("backlog=%d/%d, want 0/0", pending, failed)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := newTestS3Config(srv.URL, -1)
		cfg.Timeout = 25 * time.Millisecond
		st, err := NewS3ParquetStore(t.TempDir(), cfg)
		if err != nil {
			t.Fatalf("NewS3ParquetStore: %v", err)
		}
		defer st.Close()
		if st.client.Timeout != 25*time.Millisecond {
			t.Fatalf("client timeout=%s, want 25ms", st.client.Timeout)
		}
		if err := st.Append(context.Background(), "ws_timeout", []models.SecurityLogEvent{{
			ID: "to", HostID: "h1", Timestamp: time.Now().UTC(), Source: "sshd", Message: "timeout",
		}}); err != nil {
			t.Fatalf("Append local spool: %v", err)
		}
		if err := st.FlushPendingUploads(context.Background()); err == nil {
			t.Fatal("FlushPendingUploads must fail when upload exceeds configured timeout")
		}
	})
}
