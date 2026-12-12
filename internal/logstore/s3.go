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
	s3DefaultRegion  = "us-east-1"
	s3DefaultTimeout = 60 * time.Second
)

type S3Config struct {
	ReconcileInterval time.Duration
	Endpoint          string
	Region            string
	Bucket            string
	Prefix            string
	AccessKey         string
	SecretKey         string
	HTTPClient        *http.Client
}

type S3ParquetStore struct {
	outbox             string
	outboxMu, uploadMu sync.Mutex
	pendingCount       atomic.Int64
	failedCount        atomic.Int64
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	local              *ParquetStore
	endpoint           *url.URL
	prefix             string
	region             string
	bucket             string
	access             string
	secret             string
	client             *http.Client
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

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = s3DefaultRegion
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		endpoint = "https://s3." + region + ".amazonaws.com"
	}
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

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: s3DefaultTimeout}
	}

	s := &S3ParquetStore{
		outbox:   filepath.Join(local.baseDir, ".s3-outbox"),
		local:    local,
		endpoint: parsed,
		prefix:   strings.Trim(cfg.Prefix, "/"),
		region:   region,
		bucket:   cfg.Bucket,
		access:   cfg.AccessKey,
		secret:   cfg.SecretKey,
		client:   client,
	}
	if err := os.MkdirAll(s.outbox, 0750); err != nil {
		return nil, err
	}
	s.refreshBacklogCache()
	interval := cfg.ReconcileInterval
	if interval == 0 {
		interval = 30 * time.Second
	}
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
		cmp.Compare(a.Timestamp, b.Timestamp),
		cmp.Compare(a.ID, b.ID),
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

func (s *S3ParquetStore) appendDeterministicLocalFiles(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) ([]string, error) {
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

	s.local.mu.Lock()
	defer s.local.mu.Unlock()
	var names []string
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
		if err := parquet.Write(&buf, rows); err != nil {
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
		if err := s.spool(m, buf.Bytes()); err != nil {
			return nil, err
		}
		names = append(names, s.manifestPath(m.ObjectKey))
	}
	return names, nil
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
		_ = os.Rename(s.manifestPath(m.ObjectKey), s.manifestPath(m.ObjectKey)+".corrupt")
	}
	if err := atomicS3Write(m.LocalPath, data); err != nil {
		return err
	}
	if err := s.saveManifest(m); err != nil {
		return err
	}
	s.refreshBacklogLocked()
	return nil
}

func (s *S3ParquetStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	names, err := s.appendDeterministicLocalFiles(ctx, workspaceID, events)
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := s.attempt(ctx, name, true); err != nil {
			return err
		}
	}
	return nil
}

func (s *S3ParquetStore) attempt(ctx context.Context, name string, force bool) (remoteErr, localErr error) {
	s.uploadMu.Lock()
	defer s.uploadMu.Unlock()
	s.outboxMu.Lock()
	m, err := readManifest(name)
	s.outboxMu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		s.quarantineManifest(name)
		return nil, nil
	}
	if !force && time.Now().Before(m.NextRetryAt) {
		return nil, nil
	}
	if s.manifestPath(m.ObjectKey) != name || validateWorkspaceID(m.WorkspaceID) != nil || m.LocalPath != filepath.Join(s.local.baseDir, m.WorkspaceID, "dt="+m.Date, path.Base(m.ObjectKey)) {
		s.quarantineManifest(name)
		return nil, nil
	}
	if _, err := time.Parse(partitionDateFmt, m.Date); err != nil {
		s.quarantineManifest(name)
		return nil, nil
	}
	lastErrLabel := "S3 PUT failed"
	data, err := os.ReadFile(m.LocalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			remoteErr = errors.New("logstore: local parquet file missing")
			lastErrLabel = "local parquet file missing"
		} else {
			return nil, err
		}
	} else if sha256Hex(data) != m.SHA256 {
		remoteErr = errors.New("logstore: upload checksum mismatch")
		lastErrLabel = "local parquet checksum mismatch"
	} else {
		remoteErr = s.upload(ctx, m.ObjectKey, data)
	}
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	current, err := readManifest(name)
	if errors.Is(err, os.ErrNotExist) {
		s.refreshBacklogLocked()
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
		s.refreshBacklogLocked()
		return nil, rmErr
	}
	m.Attempts = max(m.Attempts, 0) + 1
	m.LastError = lastErrLabel
	m.UpdatedAt = time.Now().UTC()
	shift := min(max(m.Attempts-1, 0), 8)
	m.NextRetryAt = m.UpdatedAt.Add(min(2*time.Second<<shift, 5*time.Minute))
	saveErr := s.saveManifest(m)
	s.refreshBacklogLocked()
	return remoteErr, saveErr
}

func (s *S3ParquetStore) quarantineManifest(name string) {
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	_ = os.Rename(name, name+".corrupt")
	s.refreshBacklogLocked()
}

func (s *S3ParquetStore) refreshBacklogCache() {
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	s.refreshBacklogLocked()
}

func (s *S3ParquetStore) refreshBacklogLocked() {
	ms := s.readManifestsLocked()
	var pending, failed int64
	for _, m := range ms {
		pending++
		if m.Attempts > 0 && m.LastError != "" {
			failed++
		}
	}
	s.pendingCount.Store(pending)
	s.failedCount.Store(failed)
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
			_ = os.Rename(name, name+".corrupt")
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

func (s *S3ParquetStore) reconcileDueUploads(ctx context.Context)       { _ = s.flush(ctx, false) }
func (s *S3ParquetStore) FlushPendingUploads(ctx context.Context) error { return s.flush(ctx, true) }
func (s *S3ParquetStore) flush(ctx context.Context, force bool) error {
	ms := s.manifests()
	var errs []error
	deadline := time.Now().Add(5 * time.Second)
	count := 0
	for _, m := range ms {
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), errors.Join(errs...))
		}
		if !force && (time.Now().Before(m.NextRetryAt) || count >= 32 || time.Now().After(deadline)) {
			continue
		}
		remote, local := s.attempt(ctx, s.manifestPath(m.ObjectKey), force)
		errs = append(errs, remote, local)
		count++
	}
	return errors.Join(errs...)
}

func (s *S3ParquetStore) upload(ctx context.Context, key string, body []byte) error {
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
	signS3Request(req, body, s.access, s.secret, s.region, time.Now().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("logstore: s3 upload: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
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
	ms := s.manifests()
	for _, m := range ms {
		if ws != "" && ws != m.WorkspaceID {
			continue
		}
		pending++
		if m.Attempts > 0 && m.LastError != "" {
			failed++
		}
	}
	return pending, failed
}

func (s *S3ParquetStore) UploadBacklog() (int, int) {
	return int(s.pendingCount.Load()), int(s.failedCount.Load())
}

func (s *S3ParquetStore) Prune(ctx context.Context, retentionDays int) (int, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	s.local.mu.Lock()
	defer s.local.mu.Unlock()
	ms := s.manifests()
	protected := map[string]bool{}
	for _, m := range ms {
		protected[filepath.Join(s.local.baseDir, m.WorkspaceID, "dt="+m.Date)] = true
	}
	entries, err := os.ReadDir(s.local.baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	cutoff := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -retentionDays)
	deleted := 0
	for _, entry := range entries {
		if !entry.IsDir() || validateWorkspaceID(entry.Name()) != nil {
			continue
		}
		parts, err := s.local.listPartitions(entry.Name())
		if err != nil {
			return deleted, err
		}
		for _, part := range parts {
			if err := ctx.Err(); err != nil {
				return deleted, err
			}
			if protected[part.dir] || !part.date.Before(cutoff) {
				continue
			}
			if err := os.RemoveAll(part.dir); err != nil {
				return deleted, err
			}
			s.local.evictDirMeta(part.dir)
			deleted++
		}
	}
	return deleted, nil
}
func (s *S3ParquetStore) Close() error {
	if s.cancel != nil {
		s.cancel()
		s.wg.Wait()
	}
	return s.local.Close()
}

func signS3Request(req *http.Request, body []byte, accessKey, secretKey, region string, now time.Time) {
	payloadHash := sha256Hex(body)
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
