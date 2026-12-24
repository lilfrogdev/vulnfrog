package logstore

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var ErrInvalidCursor = errors.New("logstore: invalid cursor")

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
	DriverParquet    = "parquet"
	DriverS3Parquet  = "s3_parquet"
	DriverClickHouse = "clickhouse"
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
	Driver             string
	Dir                string
	RetentionDays      int
	ClickHouseURL      string
	ClickHouseDB       string
	ClickHouseUser     string
	ClickHousePassword string
	S3Endpoint         string
	S3Region           string
	S3Bucket           string
	S3Prefix           string
	S3AccessKey        string
	S3SecretKey        string
	TLSMinVersion      uint16
}

func Open(cfg Config) (LogStore, error) {
	switch cfg.Driver {
	case "", DriverParquet:
		return NewParquetStore(cfg.Dir)
	case DriverS3Parquet:
		return NewS3ParquetStore(cfg.Dir, S3Config{
			Endpoint:      cfg.S3Endpoint,
			Region:        cfg.S3Region,
			Bucket:        cfg.S3Bucket,
			Prefix:        cfg.S3Prefix,
			AccessKey:     cfg.S3AccessKey,
			SecretKey:     cfg.S3SecretKey,
			TLSMinVersion: cfg.TLSMinVersion,
		})
	case DriverClickHouse:
		return NewClickHouseStore(ClickHouseConfig{
			URL:           cfg.ClickHouseURL,
			Database:      cfg.ClickHouseDB,
			User:          cfg.ClickHouseUser,
			Password:      cfg.ClickHousePassword,
			TLSMinVersion: cfg.TLSMinVersion,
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
