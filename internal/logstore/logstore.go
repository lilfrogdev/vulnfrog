package logstore

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

var ErrInvalidCursor = errors.New("logstore: invalid cursor")

func noRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newLogHTTPTransport(tlsMinVersion uint16) *http.Transport {
	t := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		t = base.Clone()
	}
	t.MaxIdleConns = 32
	t.MaxIdleConnsPerHost = 16
	t.IdleConnTimeout = 90 * time.Second
	t.TLSClientConfig = netutil.ClientTLSConfigWithMinVersion(tlsMinVersion)
	return t
}

func withLogClientPolicy(client *http.Client, tlsMinVersion uint16) *http.Client {
	if client == nil {
		return nil
	}
	clone := *client
	clone.CheckRedirect = noRedirects
	if tlsMinVersion != 0 {
		floor := netutil.ClientTLSConfigWithMinVersion(tlsMinVersion)
		switch tr := clone.Transport.(type) {
		case nil:
			clone.Transport = newLogHTTPTransport(tlsMinVersion)
		case *http.Transport:
			trClone := tr.Clone()
			if trClone.TLSClientConfig == nil {
				trClone.TLSClientConfig = floor
			} else {
				tlsCfg := trClone.TLSClientConfig.Clone()
				if tlsCfg.MinVersion < floor.MinVersion {
					tlsCfg.MinVersion = floor.MinVersion
				}
				trClone.TLSClientConfig = tlsCfg
			}
			clone.Transport = trClone
		}
	}
	return &clone
}

func newLogHTTPClient(timeout time.Duration, tlsMinVersion uint16) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     newLogHTTPTransport(tlsMinVersion),
		CheckRedirect: noRedirects,
	}
}

type UploadBacklogReporter interface {
	UploadBacklog() (pending int, failed int)
}

type AuditScanner interface {
	ScanAuditEvents(ctx context.Context, workspaceID string, visit func(models.SecurityLogEvent) error) (partial bool, warnings []string, err error)
}

type MultiHostRuntimeQuery struct {
	HostIDs      []string
	Since        time.Time
	Until        time.Time
	Cursor       string
	PerHostLimit int
	MaxScanRows  int
}

type MultiHostRuntimeResult struct {
	Events     map[string][]models.SecurityLogEvent
	Truncated  bool
	NextCursor string
}

type MultiHostRuntimeQuerier interface {
	QueryRuntimeByHosts(ctx context.Context, workspaceID string, q MultiHostRuntimeQuery) (MultiHostRuntimeResult, error)
}

type PruneBeforeResult struct {
	Deleted          int
	Cutoff           time.Time
	WorkspaceCutoffs map[string]time.Time
}

type CutoffPruner interface {
	PruneBefore(ctx context.Context, cutoff time.Time) (PruneBeforeResult, error)
}

const (
	DriverParquet   = "parquet"
	DriverS3Parquet = "s3_parquet"
)

type LogStore interface {
	Driver() string
	Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error
	Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error)
	Stats(ctx context.Context, workspaceID string) (models.LogStoreStats, error)
	Prune(ctx context.Context, retentionDays int) (int, error)
	Close() error
}

type Config struct {
	Driver        string
	Dir           string
	RetentionDays int
	S3Endpoint    string
	S3Region      string
	S3Bucket      string
	S3Prefix      string
	S3AccessKey   string
	S3SecretKey   string
	TLSMinVersion uint16

	ParquetCompactMinFiles     int
	ParquetAutoCompactMinFiles int
	ParquetCompactBatchBytes   int64
	S3Timeout                  time.Duration
	S3ReconcileInterval        time.Duration
	S3UploadConcurrency        int
	S3UploadsPerPass           int
	S3PassBudget               time.Duration
}

func Open(cfg Config) (LogStore, error) {
	switch cfg.Driver {
	case "", DriverParquet:
		return NewParquetStoreWithOptions(cfg.Dir, ParquetOptions{
			CompactMinFiles:     cfg.ParquetCompactMinFiles,
			AutoCompactMinFiles: cfg.ParquetAutoCompactMinFiles,
			CompactBatchBytes:   cfg.ParquetCompactBatchBytes,
		})
	case DriverS3Parquet:
		return NewS3ParquetStore(cfg.Dir, S3Config{
			ReconcileInterval: cfg.S3ReconcileInterval,
			Timeout:           cfg.S3Timeout,
			UploadConcurrency: cfg.S3UploadConcurrency,
			UploadsPerPass:    cfg.S3UploadsPerPass,
			PassBudget:        cfg.S3PassBudget,
			Endpoint:          cfg.S3Endpoint,
			Region:            cfg.S3Region,
			Bucket:            cfg.S3Bucket,
			Prefix:            cfg.S3Prefix,
			AccessKey:         cfg.S3AccessKey,
			SecretKey:         cfg.S3SecretKey,
			TLSMinVersion:     cfg.TLSMinVersion,
		})
	default:
		return nil, fmt.Errorf("logstore: unknown driver %q", cfg.Driver)
	}
}

var workspaceIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func validateWorkspaceID(ws string) error {
	if ws == "" || ws == "." || ws == ".." || !workspaceIDPattern.MatchString(ws) {
		return fmt.Errorf("logstore: invalid workspace id %q", ws)
	}
	return nil
}

func retentionCutoffDay(now time.Time, retentionDays int) time.Time {
	day := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	maxDays := int(day.Sub(time.Unix(0, 0).UTC()) / (24 * time.Hour))
	if retentionDays >= maxDays {
		return time.Unix(0, 0).UTC()
	}
	return day.AddDate(0, 0, -retentionDays)
}

func EncodeCursor(ts time.Time, eventID string) string {
	raw := fmt.Sprintf("v1:%d:%s", ts.UTC().UnixNano(), eventID)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func ParseCursor(raw string) (time.Time, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, "", nil
	}
	if len(raw) > 1024 {
		return time.Time{}, "", ErrInvalidCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return time.Time{}, "", ErrInvalidCursor
	}
	parts := strings.SplitN(string(decoded), ":", 3)
	if len(parts) != 3 || parts[0] != "v1" {
		return time.Time{}, "", ErrInvalidCursor
	}
	ns, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || ns <= 0 {
		return time.Time{}, "", ErrInvalidCursor
	}
	return time.Unix(0, ns).UTC(), parts[2], nil
}
