package logstore

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/parquet-go/parquet-go"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	s3DefaultRegion            = "us-east-1"
	s3DefaultTimeout           = 60 * time.Second
	s3DefaultUploadConcurrency = 4
	s3DefaultUploadsPerPass    = 32
	s3DefaultPassBudget        = 5 * time.Second
)

type S3Config struct {
	ReconcileInterval time.Duration
	Timeout           time.Duration
	UploadConcurrency int
	UploadsPerPass    int
	PassBudget        time.Duration
	Endpoint          string
	Region            string
	Bucket            string
	Prefix            string
	AccessKey         string
	SecretKey         string
	HTTPClient        *http.Client
	TLSMinVersion     uint16
}

type S3ParquetStore struct {
	outbox                  string
	outboxMu                sync.Mutex
	inFlight                map[string]chan struct{}
	uploadSem               chan struct{}
	pendingByWS, failedByWS map[string]int64
	tracked                 map[string]backlogEntry
	pendingCount            atomic.Int64
	failedCount             atomic.Int64
	cancel                  context.CancelFunc
	wg                      sync.WaitGroup
	local                   *ParquetStore
	endpoint                *url.URL
	prefix                  string
	region                  string
	bucket                  string
	access                  string
	secret                  string
	client                  *http.Client
	uploadsPerPass          int
	passBudget              time.Duration
}

func NewS3ParquetStore(localDir string, cfg S3Config) (*S3ParquetStore, error) {
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("logstore: s3 bucket is required")
	}
	if strings.TrimSpace(cfg.AccessKey) == "" {
		return nil, errors.New("logstore: s3 access key is required")
	}
	if strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, errors.New("logstore: s3 secret key is required")
	}
	if cfg.Timeout < 0 {
		return nil, errors.New("logstore: s3 timeout must be >= 0")
	}
	if cfg.PassBudget < 0 {
		return nil, errors.New("logstore: s3 pass_budget must be >= 0")
	}
	if cfg.UploadConcurrency < 0 || cfg.UploadConcurrency > 16 {
		return nil, fmt.Errorf("logstore: s3 upload_concurrency must be in 0..16, got %d", cfg.UploadConcurrency)
	}
	if cfg.UploadsPerPass < 0 || cfg.UploadsPerPass > 256 {
		return nil, fmt.Errorf("logstore: s3 uploads_per_pass must be in 0..256, got %d", cfg.UploadsPerPass)
	}

	timeout := cmp.Or(cfg.Timeout, s3DefaultTimeout)
	uploadConcurrency := cmp.Or(cfg.UploadConcurrency, s3DefaultUploadConcurrency)
	uploadsPerPass := cmp.Or(cfg.UploadsPerPass, s3DefaultUploadsPerPass)
	passBudget := cmp.Or(cfg.PassBudget, s3DefaultPassBudget)
	region := cmp.Or(strings.TrimSpace(cfg.Region), s3DefaultRegion)
	endpoint := cmp.Or(strings.TrimSpace(cfg.Endpoint), "https://s3."+region+".amazonaws.com")
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("logstore: invalid s3 endpoint %q", endpoint)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("logstore: unsupported s3 endpoint scheme %q", parsed.Scheme)
	}

	local, err := NewParquetStore(localDir)
	if err != nil {
		return nil, err
	}

	client := withLogClientPolicy(cfg.HTTPClient, cfg.TLSMinVersion)
	if client == nil {
		client = newLogHTTPClient(timeout, cfg.TLSMinVersion)
	}

	local.disableAutoCompact = true
	s := &S3ParquetStore{
		inFlight: make(map[string]chan struct{}), uploadSem: make(chan struct{}, uploadConcurrency),
		outbox:         filepath.Join(local.baseDir, ".s3-outbox"),
		local:          local,
		endpoint:       parsed,
		prefix:         strings.Trim(cfg.Prefix, "/"),
		region:         region,
		bucket:         cfg.Bucket,
		access:         cfg.AccessKey,
		secret:         cfg.SecretKey,
		client:         client,
		uploadsPerPass: uploadsPerPass,
		passBudget:     passBudget,
	}
	if err := os.MkdirAll(s.outbox, 0750); err != nil {
		return nil, err
	}
	s.pendingByWS = make(map[string]int64)
	s.failedByWS = make(map[string]int64)
	s.tracked = make(map[string]backlogEntry)
	for _, m := range s.readManifestsLocked() {
		s.trackLocked(m)
	}
	interval := cmp.Or(cfg.ReconcileInterval, 30*time.Second)
	if interval > 0 {
		ctx, cancel := context.WithCancel(context.Background())
		s.cancel = cancel
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.reconcileDueUploads(ctx)
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					s.reconcileDueUploads(ctx)
				}
			}
		}()
	}
	return s, nil
}

func (s *S3ParquetStore) Driver() string { return DriverS3Parquet }

type uploadManifest struct {
	ObjectKey, WorkspaceID, Date, LocalPath, SHA256 string
	Attempts                                        int
	LastError                                       string
	NextRetryAt, CreatedAt, UpdatedAt               time.Time
}

func atomicS3Write(name string, data []byte) error {
	dir := filepath.Dir(name)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), name); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	if errors.Is(syncErr, syscall.EINVAL) || errors.Is(syncErr, syscall.ENOTSUP) {
		syncErr = nil
	}
	return errors.Join(syncErr, d.Close())
}

func (s *S3ParquetStore) manifestPath(key string) string {
	return filepath.Join(s.outbox, sha256Hex([]byte(key))+".json")
}

func (s *S3ParquetStore) saveManifest(m uploadManifest) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return atomicS3Write(s.manifestPath(m.ObjectKey), b)
}

func readManifest(name string) (uploadManifest, error) {
	var m uploadManifest
	b, err := os.ReadFile(name)
	if err != nil {
		return m, err
	}
	if err = json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if m.Attempts < 0 {
		m.Attempts = 0
	}
	return m, nil
}

func compareRows(a, b parquetRow) int {
	return cmp.Or(
		cmp.Compare(b.Timestamp, a.Timestamp),
		cmp.Compare(b.ID, a.ID),
		cmp.Compare(a.HostID, b.HostID),
		cmp.Compare(a.Source, b.Source),
		cmp.Compare(a.Category, b.Category),
		cmp.Compare(a.Severity, b.Severity),
		cmp.Compare(a.Actor, b.Actor),
		cmp.Compare(a.SrcIP, b.SrcIP),
		cmp.Compare(a.Process, b.Process),
		cmp.Compare(a.Message, b.Message),
		cmp.Compare(a.FieldsJSON, b.FieldsJSON),
		cmp.Compare(a.Hostname, b.Hostname),
	)
}

type stagedUpload struct {
	name   string
	data   []byte
	digest string
}

func (s *S3ParquetStore) appendDeterministicLocalFiles(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) ([]stagedUpload, error) {
	if err := validateWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	groups := map[string][]parquetRow{}
	for _, evt := range events {
		if evt.Timestamp.IsZero() {
			evt.Timestamp = now
		}
		evt.Timestamp = evt.Timestamp.UTC()
		evt.WorkspaceID = workspaceID
		row := rowFromEvent(evt)
		if row.ID == "" {
			b, err := json.Marshal(row)
			if err != nil {
				return nil, err
			}
			row.ID = "log_" + sha256Hex(b)[:32]
		}
		date := evt.Timestamp.Format(partitionDateFmt)
		groups[date] = append(groups[date], row)
	}
	dates := make([]string, 0, len(groups))
	for date := range groups {
		dates = append(dates, date)
	}
	sort.Strings(dates)

	lock := s.local.wsMu(workspaceID)
	var uploads []stagedUpload
	for _, date := range dates {
		rows := groups[date]
		slices.SortFunc(rows, compareRows)
		b, err := json.Marshal(rows)
		if err != nil {
			return nil, err
		}
		base := fmt.Sprintf("%019d-%s.parquet", rows[0].Timestamp, sha256Hex(b)[:16])
		rel := filepath.Join(workspaceID, "dt="+date, base)
		var buf bytes.Buffer
		if err := parquet.Write(&buf, rows, parquet.Compression(&parquet.Zstd)); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m := uploadManifest{
			ObjectKey:   path.Join(s.prefix, filepath.ToSlash(rel)),
			WorkspaceID: workspaceID,
			Date:        date,
			LocalPath:   filepath.Join(s.local.baseDir, rel),
			SHA256:      sha256Hex(buf.Bytes()),
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		lock.Lock()
		err = s.spool(m, buf.Bytes())
		lock.Unlock()
		if err != nil {
			return nil, err
		}
		uploads = append(uploads, stagedUpload{s.manifestPath(m.ObjectKey), buf.Bytes(), m.SHA256})
	}
	return uploads, nil
}

// spool commits the local Parquet file before writing its outbox manifest so removal means uploaded.
func (s *S3ParquetStore) spool(m uploadManifest, data []byte) error {
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	prev, err := readManifest(s.manifestPath(m.ObjectKey))
	if err == nil {
		m.CreatedAt = prev.CreatedAt
		m.Attempts = prev.Attempts
		m.LastError = prev.LastError
		m.NextRetryAt = prev.NextRetryAt
		if prev.SHA256 == m.SHA256 {
			m.UpdatedAt = prev.UpdatedAt
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		s.quarantineLocked(s.manifestPath(m.ObjectKey))
	}
	if err := atomicS3Write(m.LocalPath, data); err != nil {
		return err
	}
	s.local.evictPathMeta(m.LocalPath)
	s.local.invalidateStats(m.WorkspaceID)
	if err := s.saveManifest(m); err != nil {
		return err
	}
	s.trackLocked(m)
	return nil
}

func (s *S3ParquetStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	uploads, err := s.appendDeterministicLocalFiles(ctx, workspaceID, events)
	if err != nil {
		return err
	}
	for _, upload := range uploads {
		if _, err := s.attemptWithData(ctx, upload.name, true, upload.data, upload.digest); err != nil {
			return err
		}
	}
	return nil
}

func (s *S3ParquetStore) attempt(ctx context.Context, name string, force bool) (remoteErr, localErr error) {
	return s.attemptWithData(ctx, name, force, nil, "")
}

func (s *S3ParquetStore) attemptWithData(ctx context.Context, name string, force bool, data []byte, digest string) (remoteErr, localErr error) {
	for {
		s.outboxMu.Lock()
		done := s.inFlight[name]
		if done == nil {
			s.inFlight[name] = make(chan struct{})
			s.outboxMu.Unlock()
			break
		}
		s.outboxMu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err(), nil
		}
	}
	defer func() { s.outboxMu.Lock(); close(s.inFlight[name]); delete(s.inFlight, name); s.outboxMu.Unlock() }()
	select {
	case s.uploadSem <- struct{}{}:
		defer func() { <-s.uploadSem }()
	case <-ctx.Done():
		return ctx.Err(), nil
	}
	s.outboxMu.Lock()
	m, ok := s.readValidManifestLocked(name)
	s.outboxMu.Unlock()
	if !ok {
		return nil, nil
	}
	if !force && time.Now().Before(m.NextRetryAt) {
		return nil, nil
	}
	lastErrLabel := "S3 PUT failed"
	var err error
	if data == nil || digest != m.SHA256 {
		data, err = os.ReadFile(m.LocalPath)
		if err == nil {
			digest = sha256Hex(data)
		}
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			remoteErr = errors.New("logstore: local parquet file missing")
			lastErrLabel = "local parquet file missing"
		} else {
			return nil, err
		}
	} else if digest != m.SHA256 {
		remoteErr = errors.New("logstore: upload checksum mismatch")
		lastErrLabel = "local parquet checksum mismatch"
	} else {
		remoteErr = s.upload(ctx, m.ObjectKey, data, m.SHA256)
	}
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	current, err := readManifest(name)
	if errors.Is(err, os.ErrNotExist) {
		s.untrackLocked(name)
		return remoteErr, nil
	}
	if err != nil {
		return remoteErr, err
	}
	if current.SHA256 != m.SHA256 || !current.UpdatedAt.Equal(m.UpdatedAt) {
		return remoteErr, nil
	}
	if remoteErr == nil {
		rmErr := os.Remove(name)
		if errors.Is(rmErr, os.ErrNotExist) {
			rmErr = nil
		}
		if rmErr == nil {
			s.untrackLocked(name)
		}
		return nil, rmErr
	}
	m.Attempts = max(m.Attempts, 0) + 1
	m.LastError = lastErrLabel
	m.UpdatedAt = time.Now().UTC()
	shift := min(max(m.Attempts-1, 0), 8)
	m.NextRetryAt = m.UpdatedAt.Add(min(2*time.Second<<shift, 5*time.Minute))
	saveErr := s.saveManifest(m)
	if saveErr == nil {
		s.trackLocked(m)
	}
	return remoteErr, saveErr
}

func (s *S3ParquetStore) quarantineLocked(name string) {
	if err := os.Rename(name, name+".corrupt"); err == nil || os.IsNotExist(err) {
		s.untrackLocked(name)
	}
}

type backlogEntry struct {
	ws, date string
	failed   bool
}

func (s *S3ParquetStore) trackLocked(m uploadManifest) {
	name := s.manifestPath(m.ObjectKey)
	e := backlogEntry{m.WorkspaceID, m.Date, m.Attempts > 0 && m.LastError != ""}
	if old, ok := s.tracked[name]; ok {
		if old == e {
			return
		}
		if old.ws == e.ws && !old.failed && e.failed {
			s.tracked[name] = e
			s.failedByWS[e.ws]++
			s.failedCount.Add(1)
			return
		}
		s.untrackLocked(name)
	}
	s.tracked[name] = e
	s.pendingByWS[e.ws]++
	s.pendingCount.Add(1)
	if e.failed {
		s.failedByWS[e.ws]++
		s.failedCount.Add(1)
	}
}

func (s *S3ParquetStore) untrackLocked(name string) {
	e, ok := s.tracked[name]
	if !ok {
		return
	}
	delete(s.tracked, name)
	s.pendingByWS[e.ws]--
	s.pendingCount.Add(-1)
	if e.failed {
		s.failedByWS[e.ws]--
		s.failedCount.Add(-1)
	}
	if s.pendingByWS[e.ws] == 0 {
		delete(s.pendingByWS, e.ws)
		delete(s.failedByWS, e.ws)
	}
}

func (s *S3ParquetStore) readManifestsLocked() []uploadManifest {
	entries, err := os.ReadDir(s.outbox)
	if err != nil {
		return nil
	}
	var ms []uploadManifest
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		name := filepath.Join(s.outbox, entry.Name())
		m, err := readManifest(name)
		if err != nil || name != s.manifestPath(m.ObjectKey) {
			s.quarantineLocked(name)
			continue
		}
		ms = append(ms, m)
	}
	return ms
}

func (s *S3ParquetStore) manifests() []uploadManifest {
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	return s.readManifestsLocked()
}

func (s *S3ParquetStore) reconcileDueUploads(ctx context.Context) { _ = s.flush(ctx, false) }

func (s *S3ParquetStore) FlushPendingUploads(ctx context.Context) error { return s.flush(ctx, true) }

func (s *S3ParquetStore) readValidManifestLocked(name string) (uploadManifest, bool) {
	m, err := readManifest(name)
	if errors.Is(err, os.ErrNotExist) {
		s.untrackLocked(name)
		return uploadManifest{}, false
	}
	if err != nil || s.manifestPath(m.ObjectKey) != name || validateWorkspaceID(m.WorkspaceID) != nil ||
		m.LocalPath != filepath.Join(s.local.baseDir, m.WorkspaceID, "dt="+m.Date, path.Base(m.ObjectKey)) {
		s.quarantineLocked(name)
		return uploadManifest{}, false
	}
	if _, err := time.Parse(partitionDateFmt, m.Date); err != nil {
		s.quarantineLocked(name)
		return uploadManifest{}, false
	}
	return m, true
}

func (s *S3ParquetStore) readOrQuarantineManifest(name string) (uploadManifest, bool) {
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	return s.readValidManifestLocked(name)
}

func (s *S3ParquetStore) flush(ctx context.Context, force bool) error {
	deadline := time.Now().Add(s.passBudget)
	passCtx := ctx
	if !force {
		var cancel context.CancelFunc
		passCtx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	dir, err := os.Open(s.outbox)
	if err != nil {
		return err
	}
	defer dir.Close()
	var errs []error
	count := 0
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(err, errors.Join(errs...))
		}
		if !force && (count >= s.uploadsPerPass || time.Now().After(deadline)) {
			break
		}
		entries, readErr := dir.ReadDir(64)
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return errors.Join(err, errors.Join(errs...))
			}
			if !force && (count >= s.uploadsPerPass || time.Now().After(deadline)) {
				return errors.Join(errs...)
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			name := filepath.Join(s.outbox, entry.Name())
			m, ok := s.readOrQuarantineManifest(name)
			if !ok {
				continue
			}
			if !force && time.Now().Before(m.NextRetryAt) {
				continue
			}
			remote, local := s.attempt(passCtx, name, force)
			errs = append(errs, remote, local)
			count++
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			errs = append(errs, readErr)
			break
		}
	}
	return errors.Join(errs...)
}

func (s *S3ParquetStore) upload(ctx context.Context, key string, body []byte, payloadHash string) error {
	u := *s.endpoint
	fullPath := path.Join("/", strings.TrimSuffix(s.endpoint.Path, "/"), s.bucket, key)
	if fullPath == "" {
		fullPath = "/"
	}
	u.Path = fullPath
	u.RawPath = awsURIEncode(fullPath, false)

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("logstore: build s3 request: %w", err)
	}
	req.Header.Set("Content-Type", "application/vnd.apache.parquet")
	signS3Request(req, payloadHash, s.access, s.secret, s.region, time.Now().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("logstore: s3 upload: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("logstore: s3 upload %s returned HTTP %d", key, resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

func (s *S3ParquetStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	result, err := s.local.Query(ctx, workspaceID, q)
	if err != nil {
		return result, err
	}
	result.Stats.Driver = DriverS3Parquet
	result.Stats.PendingUploads, result.Stats.FailedUploads = s.backlog(workspaceID)
	return result, nil
}

func (s *S3ParquetStore) Stats(ctx context.Context, workspaceID string) (models.LogStoreStats, error) {
	stats, err := s.local.Stats(ctx, workspaceID)
	if err != nil {
		return stats, err
	}
	stats.Driver = DriverS3Parquet
	stats.PendingUploads, stats.FailedUploads = s.backlog(workspaceID)
	return stats, nil
}

func (s *S3ParquetStore) backlog(ws string) (pending, failed int) {
	if ws == "" {
		return s.UploadBacklog()
	}
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	return int(s.pendingByWS[ws]), int(s.failedByWS[ws])
}

func (s *S3ParquetStore) UploadBacklog() (int, int) {
	return int(s.pendingCount.Load()), int(s.failedCount.Load())
}

func (s *S3ParquetStore) ScanAuditEvents(ctx context.Context, workspaceID string, visit func(models.SecurityLogEvent) error) (partial bool, warnings []string, err error) {
	return s.local.ScanAuditEvents(ctx, workspaceID, visit)
}

func (s *S3ParquetStore) QueryRuntimeByHosts(ctx context.Context, workspaceID string, q MultiHostRuntimeQuery) (MultiHostRuntimeResult, error) {
	return s.local.QueryRuntimeByHosts(ctx, workspaceID, q)
}

func (s *S3ParquetStore) Prune(ctx context.Context, retentionDays int) (int, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	cutoff := retentionCutoffDay(time.Now().UTC(), retentionDays)
	res, err := s.PruneBefore(ctx, cutoff)
	return res.Deleted, err
}

func (s *S3ParquetStore) PruneBefore(ctx context.Context, cutoff time.Time) (PruneBeforeResult, error) {
	cutoffDate := cutoff.UTC().Truncate(24 * time.Hour)
	result := PruneBeforeResult{Cutoff: cutoffDate, WorkspaceCutoffs: map[string]time.Time{}}
	s.outboxMu.Lock()
	for _, m := range s.readManifestsLocked() {
		s.trackLocked(m)
	}
	s.outboxMu.Unlock()
	entries, err := os.ReadDir(s.local.baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return result, err
	}
	deleted := 0
	for _, entry := range entries {
		if !entry.IsDir() || validateWorkspaceID(entry.Name()) != nil {
			continue
		}
		ws := entry.Name()
		lock := s.local.wsMu(ws)
		lock.Lock()
		protected := map[string]bool{}
		var minProt time.Time
		s.outboxMu.Lock()
		if s.pendingByWS[ws] > 0 {
			for _, m := range s.tracked {
				if m.ws != ws {
					continue
				}
				protected[filepath.Join(s.local.baseDir, m.ws, "dt="+m.date)] = true
				if d, parseErr := time.Parse(partitionDateFmt, m.date); parseErr == nil && d.Before(cutoffDate) {
					if minProt.IsZero() || d.Before(minProt) {
						minProt = d
					}
				}
			}
		}
		s.outboxMu.Unlock()
		effectiveCutoff := cutoffDate
		if !minProt.IsZero() && minProt.Before(effectiveCutoff) {
			effectiveCutoff = minProt
		}
		n, partialCutoff, err := s.local.pruneLocked(ctx, ws, effectiveCutoff, protected)
		lock.Unlock()
		deleted += n
		if err != nil {
			if n > 0 && !partialCutoff.IsZero() {
				result.WorkspaceCutoffs[ws] = partialCutoff
			}
			result.Deleted = deleted
			return result, err
		}
		result.WorkspaceCutoffs[ws] = effectiveCutoff
	}
	result.Deleted = deleted
	return result, nil
}

func (s *S3ParquetStore) Close() error {
	if s.cancel != nil {
		s.cancel()
		s.wg.Wait()
	}
	return s.local.Close()
}

func signS3Request(req *http.Request, payloadHash string, accessKey, secretKey, region string, now time.Time) {
	dateTime := now.UTC().Format("20060102T150405Z")
	date := now.UTC().Format("20060102")

	req.Header.Set("X-Amz-Date", dateTime)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalURI := awsURIEncode(req.URL.Path, false)
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	canonicalHeaders := ""
	signedHeaders := ""
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		canonicalHeaders = "content-type:" + ct + "\n"
		signedHeaders = "content-type;"
	}
	canonicalHeaders += "host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + dateTime + "\n"
	signedHeaders += "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQueryString(req.URL),
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := date + "/" + region + "/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + dateTime + "\n" + scope + "\n" + sha256Hex([]byte(canonicalRequest))

	key := hmacSHA256([]byte("AWS4"+secretKey), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(key, stringToSign))

	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func awsURIEncode(s string, encodeSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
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

func canonicalQueryString(u *url.URL) string {
	type pair struct{ key, value string }
	pairs := make([]pair, 0)
	for key, values := range u.Query() {
		encodedKey := awsURIEncode(key, true)
		if len(values) == 0 {
			pairs = append(pairs, pair{key: encodedKey})
			continue
		}
		for _, value := range values {
			pairs = append(pairs, pair{key: encodedKey, value: awsURIEncode(value, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key == pairs[j].key {
			return pairs[i].value < pairs[j].value
		}
		return pairs[i].key < pairs[j].key
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.value)
	}
	return b.String()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
