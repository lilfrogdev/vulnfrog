package logstore

import (
	"context"
	"fmt"
	"regexp"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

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
}

func Open(cfg Config) (LogStore, error) {
	switch cfg.Driver {
	case "", DriverParquet:
		return NewParquetStore(cfg.Dir)
	case DriverS3Parquet:
		return NewS3ParquetStore(cfg.Dir, S3Config{
			Endpoint:  cfg.S3Endpoint,
			Region:    cfg.S3Region,
			Bucket:    cfg.S3Bucket,
			Prefix:    cfg.S3Prefix,
			AccessKey: cfg.S3AccessKey,
			SecretKey: cfg.S3SecretKey,
		})
	case DriverClickHouse:
		return NewClickHouseStore(ClickHouseConfig{
			URL:      cfg.ClickHouseURL,
			Database: cfg.ClickHouseDB,
			User:     cfg.ClickHouseUser,
			Password: cfg.ClickHousePassword,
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
