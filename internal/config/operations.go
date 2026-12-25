package config

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type AnalysisConfig struct {
	Workers    int `yaml:"workers"`
	MaxPending int `yaml:"max_pending"`
}

type DeliveryConfig struct {
	Workers      int           `yaml:"workers"`
	PollInterval time.Duration `yaml:"poll_interval"`
}

type RetentionConfig struct {
	PruneInterval          time.Duration `yaml:"prune_interval"`
	SnapshotPruneBudgetMiB int           `yaml:"snapshot_prune_budget_mib"`
	HistoryDays            *int          `yaml:"history_days,omitempty"`
	SnapshotDays           *int          `yaml:"snapshot_days,omitempty"`
}

type ParquetLogStoreConfig struct {
	CompactMinFiles     int `yaml:"compact_min_files"`
	AutoCompactMinFiles int `yaml:"auto_compact_min_files"`
	CompactBatchMiB     int `yaml:"compact_batch_mib"`
}

type S3LogStoreConfig struct {
	Timeout           time.Duration `yaml:"timeout"`
	ReconcileInterval time.Duration `yaml:"reconcile_interval"`
	UploadConcurrency int           `yaml:"upload_concurrency"`
	UploadsPerPass    int           `yaml:"uploads_per_pass"`
	PassBudget        time.Duration `yaml:"pass_budget"`
}

type ClickHouseLogStoreConfig struct {
	Timeout       time.Duration `yaml:"timeout"`
	MaxInsertRows int           `yaml:"max_insert_rows"`
}

type hubOperationsYAML struct {
	AutoCloseVerifiedCases yaml.Node     `yaml:"auto_close_verified_cases"`
	StaleSnapshotThreshold yaml.Node     `yaml:"stale_snapshot_threshold"`
	OfflineCheckInterval   yaml.Node     `yaml:"offline_check_interval"`
	Analysis               analysisYAML  `yaml:"analysis"`
	Delivery               deliveryYAML  `yaml:"delivery"`
	Retention              retentionYAML `yaml:"retention"`
}

type analysisYAML struct {
	Workers    yaml.Node `yaml:"workers"`
	MaxPending yaml.Node `yaml:"max_pending"`
}

type deliveryYAML struct {
	Workers      yaml.Node `yaml:"workers"`
	PollInterval yaml.Node `yaml:"poll_interval"`
}

type retentionYAML struct {
	PruneInterval          yaml.Node `yaml:"prune_interval"`
	SnapshotPruneBudgetMiB yaml.Node `yaml:"snapshot_prune_budget_mib"`
	HistoryDays            yaml.Node `yaml:"history_days"`
	SnapshotDays           yaml.Node `yaml:"snapshot_days"`
}

type parquetLogStoreYAML struct {
	CompactMinFiles     yaml.Node `yaml:"compact_min_files"`
	AutoCompactMinFiles yaml.Node `yaml:"auto_compact_min_files"`
	CompactBatchMiB     yaml.Node `yaml:"compact_batch_mib"`
}

type s3LogStoreYAML struct {
	Timeout           yaml.Node `yaml:"timeout"`
	ReconcileInterval yaml.Node `yaml:"reconcile_interval"`
	UploadConcurrency yaml.Node `yaml:"upload_concurrency"`
	UploadsPerPass    yaml.Node `yaml:"uploads_per_pass"`
	PassBudget        yaml.Node `yaml:"pass_budget"`
}

type clickHouseLogStoreYAML struct {
	Timeout       yaml.Node `yaml:"timeout"`
	MaxInsertRows yaml.Node `yaml:"max_insert_rows"`
}

func (c HubConfig) EffectiveHistoryRetentionDays() int {
	if c.Retention.HistoryDays != nil {
		return *c.Retention.HistoryDays
	}
	return c.LogStore.RetentionDays
}

func (c HubConfig) EffectiveSnapshotRetentionDays() int {
	if c.Retention.SnapshotDays != nil {
		return *c.Retention.SnapshotDays
	}
	return c.EffectiveHistoryRetentionDays()
}

type intBound struct {
	name, env string
	lo, hi    int
	get       func(*HubConfig) *int
}

type durationBound struct {
	name, env string
	lo, hi    time.Duration
	get       func(*HubConfig) *time.Duration
}

var operationsIntBounds = []intBound{
	{"analysis.workers", "VULNFROG_ANALYSIS_WORKERS", 1, 64, func(c *HubConfig) *int { return &c.Analysis.Workers }},
	{"analysis.max_pending", "VULNFROG_ANALYSIS_MAX_PENDING", 1, 4096, func(c *HubConfig) *int { return &c.Analysis.MaxPending }},
	{"delivery.workers", "VULNFROG_DELIVERY_WORKERS", 1, 64, func(c *HubConfig) *int { return &c.Delivery.Workers }},
	{"retention.snapshot_prune_budget_mib", "VULNFROG_SNAPSHOT_PRUNE_BUDGET_MIB", 1, 128, func(c *HubConfig) *int { return &c.Retention.SnapshotPruneBudgetMiB }},
	{"log_store.retention_days", "VULNFROG_LOG_RETENTION_DAYS", 0, math.MaxInt, func(c *HubConfig) *int { return &c.LogStore.RetentionDays }},
	{"log_store.parquet.compact_min_files", "VULNFROG_PARQUET_COMPACT_MIN_FILES", 4, 4096, func(c *HubConfig) *int { return &c.LogStore.Parquet.CompactMinFiles }},
	{"log_store.parquet.auto_compact_min_files", "VULNFROG_PARQUET_AUTO_COMPACT_MIN_FILES", 4, 4096, func(c *HubConfig) *int { return &c.LogStore.Parquet.AutoCompactMinFiles }},
	{"log_store.parquet.compact_batch_mib", "VULNFROG_PARQUET_COMPACT_BATCH_MIB", 1, 128, func(c *HubConfig) *int { return &c.LogStore.Parquet.CompactBatchMiB }},
	{"log_store.s3.upload_concurrency", "VULNFROG_S3_UPLOAD_CONCURRENCY", 1, 16, func(c *HubConfig) *int { return &c.LogStore.S3.UploadConcurrency }},
	{"log_store.s3.uploads_per_pass", "VULNFROG_S3_UPLOADS_PER_PASS", 1, 256, func(c *HubConfig) *int { return &c.LogStore.S3.UploadsPerPass }},
	{"log_store.clickhouse.max_insert_rows", "VULNFROG_CLICKHOUSE_MAX_INSERT_ROWS", 0, 10000, func(c *HubConfig) *int { return &c.LogStore.ClickHouse.MaxInsertRows }},
}

var operationsDurationBounds = []durationBound{
	{"stale_snapshot_threshold", "VULNFROG_STALE_SNAPSHOT_THRESHOLD", 5 * time.Minute, 24 * time.Hour, func(c *HubConfig) *time.Duration { return &c.StaleSnapshotThreshold }},
	{"offline_check_interval", "VULNFROG_OFFLINE_CHECK_INTERVAL", 5 * time.Second, 300 * time.Second, func(c *HubConfig) *time.Duration { return &c.OfflineCheckInterval }},
	{"delivery.poll_interval", "VULNFROG_DELIVERY_POLL_INTERVAL", time.Second, 60 * time.Second, func(c *HubConfig) *time.Duration { return &c.Delivery.PollInterval }},
	{"retention.prune_interval", "VULNFROG_PRUNE_INTERVAL", 15 * time.Minute, 168 * time.Hour, func(c *HubConfig) *time.Duration { return &c.Retention.PruneInterval }},
	{"log_store.s3.timeout", "VULNFROG_S3_TIMEOUT", 5 * time.Second, 120 * time.Second, func(c *HubConfig) *time.Duration { return &c.LogStore.S3.Timeout }},
	{"log_store.s3.reconcile_interval", "VULNFROG_S3_RECONCILE_INTERVAL", 5 * time.Second, 300 * time.Second, func(c *HubConfig) *time.Duration { return &c.LogStore.S3.ReconcileInterval }},
	{"log_store.s3.pass_budget", "VULNFROG_S3_PASS_BUDGET", time.Second, 60 * time.Second, func(c *HubConfig) *time.Duration { return &c.LogStore.S3.PassBudget }},
	{"log_store.clickhouse.timeout", "VULNFROG_CLICKHOUSE_TIMEOUT", 5 * time.Second, 120 * time.Second, func(c *HubConfig) *time.Duration { return &c.LogStore.ClickHouse.Timeout }},
}

func (c HubConfig) ValidateOperations() error {
	for _, b := range operationsIntBounds {
		if v := *b.get(&c); v < b.lo || v > b.hi {
			return fmt.Errorf("server: %s must be in %d..%d, got %d", b.name, b.lo, b.hi, v)
		}
	}
	for _, b := range operationsDurationBounds {
		if v := *b.get(&c); v < b.lo || v > b.hi {
			return fmt.Errorf("server: %s must be in %s..%s, got %s", b.name, b.lo, b.hi, v)
		}
	}
	for _, d := range []struct {
		name  string
		value *int
	}{
		{"retention.history_days", c.Retention.HistoryDays},
		{"retention.snapshot_days", c.Retention.SnapshotDays},
	} {
		if d.value != nil && *d.value < 0 {
			return fmt.Errorf("server: %s must be >= 0, got %d", d.name, *d.value)
		}
	}
	if c.LogStore.Parquet.AutoCompactMinFiles < c.LogStore.Parquet.CompactMinFiles {
		return fmt.Errorf("server: log_store.parquet.auto_compact_min_files (%d) must be >= compact_min_files (%d)",
			c.LogStore.Parquet.AutoCompactMinFiles, c.LogStore.Parquet.CompactMinFiles)
	}
	return nil
}

func yamlScalar(node yaml.Node, name string) (string, bool, error) {
	if node.Kind == 0 {
		return "", false, nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = *node.Alias
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		return "", false, nil
	}
	if node.Kind != yaml.ScalarNode {
		return "", false, fmt.Errorf("%s: expected scalar", name)
	}
	if node.Tag == "!!float" {
		return "", false, fmt.Errorf("%s: fractional numbers are not allowed, got %s", name, node.Value)
	}
	raw, _, err := decodeYAMLNodeString(node)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", name, err)
	}
	return strings.TrimSpace(ExpandEnvVars(raw)), true, nil
}

func parseInt(raw string) (int, error) {
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", raw)
	}
	return v, nil
}

func parseEnvBoolStrict(raw string) (bool, error) {
	b, ok := parseEnvBool(raw)
	if !ok {
		return false, fmt.Errorf("invalid bool %q", raw)
	}
	return b, nil
}

func assignYAML[T any](node yaml.Node, name string, dst *T, parse func(string) (T, error)) error {
	raw, ok, err := yamlScalar(node, name)
	if err != nil || !ok {
		return err
	}
	v, err := parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	*dst = v
	return nil
}

func parseOptionalInt(raw string) (*int, error) {
	v, err := parseInt(raw)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func mergeOperationsYAML(dst *HubConfig, src hubOperationsYAML) error {
	return errors.Join(
		assignYAML(src.AutoCloseVerifiedCases, "server: auto_close_verified_cases", &dst.AutoCloseVerifiedCases, parseEnvBoolStrict),
		assignYAML(src.StaleSnapshotThreshold, "server: stale_snapshot_threshold", &dst.StaleSnapshotThreshold, time.ParseDuration),
		assignYAML(src.OfflineCheckInterval, "server: offline_check_interval", &dst.OfflineCheckInterval, time.ParseDuration),
		assignYAML(src.Analysis.Workers, "server: analysis.workers", &dst.Analysis.Workers, parseInt),
		assignYAML(src.Analysis.MaxPending, "server: analysis.max_pending", &dst.Analysis.MaxPending, parseInt),
		assignYAML(src.Delivery.Workers, "server: delivery.workers", &dst.Delivery.Workers, parseInt),
		assignYAML(src.Delivery.PollInterval, "server: delivery.poll_interval", &dst.Delivery.PollInterval, time.ParseDuration),
		assignYAML(src.Retention.PruneInterval, "server: retention.prune_interval", &dst.Retention.PruneInterval, time.ParseDuration),
		assignYAML(src.Retention.SnapshotPruneBudgetMiB, "server: retention.snapshot_prune_budget_mib", &dst.Retention.SnapshotPruneBudgetMiB, parseInt),
		assignYAML(src.Retention.HistoryDays, "server: retention.history_days", &dst.Retention.HistoryDays, parseOptionalInt),
		assignYAML(src.Retention.SnapshotDays, "server: retention.snapshot_days", &dst.Retention.SnapshotDays, parseOptionalInt),
	)
}

func mergeLogStoreTuningYAML(dst *LogStoreConfig, src logStoreYAML) error {
	return errors.Join(
		assignYAML(src.Parquet.CompactMinFiles, "server: log_store.parquet.compact_min_files", &dst.Parquet.CompactMinFiles, parseInt),
		assignYAML(src.Parquet.AutoCompactMinFiles, "server: log_store.parquet.auto_compact_min_files", &dst.Parquet.AutoCompactMinFiles, parseInt),
		assignYAML(src.Parquet.CompactBatchMiB, "server: log_store.parquet.compact_batch_mib", &dst.Parquet.CompactBatchMiB, parseInt),
		assignYAML(src.S3.Timeout, "server: log_store.s3.timeout", &dst.S3.Timeout, time.ParseDuration),
		assignYAML(src.S3.ReconcileInterval, "server: log_store.s3.reconcile_interval", &dst.S3.ReconcileInterval, time.ParseDuration),
		assignYAML(src.S3.UploadConcurrency, "server: log_store.s3.upload_concurrency", &dst.S3.UploadConcurrency, parseInt),
		assignYAML(src.S3.UploadsPerPass, "server: log_store.s3.uploads_per_pass", &dst.S3.UploadsPerPass, parseInt),
		assignYAML(src.S3.PassBudget, "server: log_store.s3.pass_budget", &dst.S3.PassBudget, time.ParseDuration),
		assignYAML(src.ClickHouse.Timeout, "server: log_store.clickhouse.timeout", &dst.ClickHouse.Timeout, time.ParseDuration),
		assignYAML(src.ClickHouse.MaxInsertRows, "server: log_store.clickhouse.max_insert_rows", &dst.ClickHouse.MaxInsertRows, parseInt),
	)
}

func envSet[T any](name string, dst *T, parse func(string) (T, error)) error {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return nil
	}
	v, err := parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	*dst = v
	return nil
}

func applyOperationsEnv(cfg *HubConfig) error {
	if err := envSet("VULNFROG_AUTO_CLOSE_VERIFIED_CASES", &cfg.AutoCloseVerifiedCases, parseEnvBoolStrict); err != nil {
		return err
	}
	for _, b := range operationsIntBounds {
		if err := envSet(b.env, b.get(cfg), parseInt); err != nil {
			return err
		}
	}
	for _, b := range operationsDurationBounds {
		if err := envSet(b.env, b.get(cfg), time.ParseDuration); err != nil {
			return err
		}
	}
	for _, e := range []struct {
		name string
		dst  **int
	}{
		{"VULNFROG_HISTORY_RETENTION_DAYS", &cfg.Retention.HistoryDays},
		{"VULNFROG_SNAPSHOT_RETENTION_DAYS", &cfg.Retention.SnapshotDays},
	} {
		if err := envSet(e.name, e.dst, parseOptionalInt); err != nil {
			return err
		}
	}
	return nil
}
