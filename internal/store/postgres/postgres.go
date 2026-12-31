package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

const (
	DefaultSnapshotPruneByteBudget = 16 << 20
	MinSnapshotPruneByteBudget     = 1 << 20
	MaxSnapshotPruneByteBudget     = 128 << 20
)

type Config struct {
	DSN             string `json:"-"`
	SSLMode         string
	TLSMinVersion   uint16
	AllowInsecure   bool
	MaxConns        int32
	MinConns        int32
	MaxIdleConns    int32
	ConnMaxLifetime time.Duration
	ConnectTimeout  time.Duration
}

type leasedJobRecord struct {
	attempts int
	seq      uint64
}

type pruneEpochRecord struct {
	epoch   int64
	headSeq int64
}

type PostgresStore struct {
	db                      *sql.DB
	snapshotPruneByteBudget atomic.Int64
	signalObserverMu        sync.Mutex
	signalObservers         []*signalObserver
	leasedJobsMu            sync.Mutex
	leasedJobSeq            uint64
	leasedJobAttempts       map[string]leasedJobRecord
	pruneEpochsMu           sync.Mutex
	pruneEpochs             map[string][]pruneEpochRecord
}

type signalObserver struct {
	fn func(store.SignalNotification)
}

var (
	_ store.Store           = (*PostgresStore)(nil)
	_ store.FleetStore      = (*PostgresStore)(nil)
	_ store.FindingsStore   = (*PostgresStore)(nil)
	_ store.CaseStore       = (*PostgresStore)(nil)
	_ store.AuthRBACStore   = (*PostgresStore)(nil)
	_ store.OutboxStore     = (*PostgresStore)(nil)
	_ store.GovernanceStore = (*PostgresStore)(nil)
	_ store.EnterpriseStore = (*PostgresStore)(nil)
	_ store.WebhookStore    = (*PostgresStore)(nil)
	_ store.CaseLinkStore   = (*PostgresStore)(nil)
	_ store.K8sOCIStore     = (*PostgresStore)(nil)
	_ store.DelegationStore = (*PostgresStore)(nil)
	_ store.DecoyStore      = (*PostgresStore)(nil)
	_ store.HACoordinator   = (*PostgresStore)(nil)
	_ store.SignalNotifier  = (*PostgresStore)(nil)
)

func isLoopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" || strings.HasPrefix(host, "/")
}

func isURI(dsn string) bool {
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
}

// Never echo individual components of a potentially malformed connection string.
func RedactDSN(dsn string) string {
	if isURI(dsn) {
		scheme, _, _ := strings.Cut(dsn, ":")
		return scheme + "://" + secret.RedactedValue
	}
	return secret.RedactedValue
}

func (cfg Config) String() string   { return RedactDSN(cfg.DSN) }
func (cfg Config) GoString() string { return cfg.String() }

var (
	errDSN      = errors.New("postgres: invalid connection configuration")
	errSSLMode  = errors.New("postgres: invalid sslmode")
	keywordPair = regexp.MustCompile(`(?s)^([^[:space:]=]+)[[:space:]]*=[[:space:]]*('(?:[^'\\]|\\.)*'|(?:[^[:space:]\\]|\\.)*)`)
	sqlState    = regexp.MustCompile(`^[0-9A-Z]{5}$`)
)

func uriQuery(dsn string) (string, bool) {
	_, host, _ := strings.Cut(dsn, "://")
	if i := strings.IndexAny(host, "@/"); i >= 0 && host[i] == '@' {
		host = host[i+1:]
	}
	_, query, found := strings.Cut(host, "?")
	return query, found
}

// pgx exposes the resolved TLS fallbacks, but not whether sslmode was explicit.
func dsnSSLMode(dsn string) (string, error) {
	var mode string
	if isURI(dsn) {
		query, _ := uriQuery(dsn)
		for pair := range strings.SplitSeq(query, "&") {
			key, value, _ := strings.Cut(pair, "=")
			key, err := url.PathUnescape(strings.Trim(key, " "))
			if err != nil {
				return "", errDSN
			}
			if key == "sslmode" {
				mode, err = url.PathUnescape(strings.Trim(value, " "))
				if err != nil || mode == "" {
					return "", errSSLMode
				}
			}
		}
		return mode, nil
	}
	const whitespace = " \t\r\n\v\f"
	for rest := strings.TrimLeft(dsn, whitespace); rest != ""; {
		pair := keywordPair.FindStringSubmatch(rest)
		if pair == nil {
			return "", errDSN
		}
		if pair[1] == "sslmode" {
			mode = strings.Trim(pair[2], "'")
			if mode == "" {
				return "", errSSLMode
			}
		}
		rest = strings.TrimLeft(rest[len(pair[0]):], whitespace)
	}
	return mode, nil
}

func withSSLMode(dsn, mode string) string {
	if !isURI(dsn) {
		return dsn + " sslmode=" + mode
	}
	sep := "?"
	if query, found := uriQuery(dsn); found {
		sep = "&"
		if query == "" || strings.HasSuffix(query, "&") {
			sep = ""
		}
	}
	return dsn + sep + "sslmode=" + mode
}

func ParseAndValidateConfig(cfg Config) (*pgxpool.Config, error) {
	if strings.TrimSpace(cfg.DSN) == "" || cfg.MinConns < 0 || cfg.MaxConns < 0 || cfg.MaxIdleConns < 0 || cfg.ConnMaxLifetime < 0 || cfg.ConnectTimeout < 0 {
		return nil, errDSN
	}
	minTLS := cfg.TLSMinVersion
	if minTLS == 0 {
		minTLS = tls.VersionTLS12
	} else if minTLS < tls.VersionTLS12 || minTLS > tls.VersionTLS13 {
		return nil, errors.New("postgres: TLS 1.2 or 1.3 is required")
	}
	mode, err := dsnSSLMode(cfg.DSN)
	if err != nil {
		return nil, err
	}
	explicit := mode != ""
	if cfg.SSLMode != "" {
		mode = cfg.SSLMode
	}
	dsn := cfg.DSN
	switch mode {
	case "":
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
		if !isURI(dsn) && !explicit {
			dsn = "sslmode=" + mode + " " + dsn
		} else if isURI(dsn) || cfg.SSLMode != "" {
			dsn = withSSLMode(dsn, mode)
		}
	default:
		return nil, errSSLMode
	}
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errDSN
	}
	remote := !isLoopbackHost(pc.ConnConfig.Host)
	for _, f := range pc.ConnConfig.Fallbacks {
		remote = remote || !isLoopbackHost(f.Host)
	}
	if remote && mode == "" {
		mode = "verify-full"
		dsn = "sslmode=verify-full " + cfg.DSN
		if isURI(cfg.DSN) {
			dsn = withSSLMode(cfg.DSN, mode)
		}
		pc, err = pgxpool.ParseConfig(dsn)
		if err != nil {
			return nil, errDSN
		}
	}
	insecure := mode == "disable" || mode == "allow" || mode == "prefer"
	if remote && insecure && !cfg.AllowInsecure {
		return nil, errors.New("postgres: remote hosts require sslmode=require, verify-ca or verify-full")
	}
	enforceTLS := func(host string, tc *tls.Config) error {
		if tc != nil {
			tc.MinVersion = minTLS
		}
		if strings.HasPrefix(host, "/") || insecure || mode == "" && isLoopbackHost(host) {
			return nil
		}
		if tc == nil || mode == "verify-full" && (tc.InsecureSkipVerify || tc.ServerName != host) ||
			mode == "verify-ca" && tc.InsecureSkipVerify && tc.VerifyPeerCertificate == nil {
			return errors.New("postgres: connection does not satisfy TLS policy")
		}
		return nil
	}
	cc := pc.ConnConfig
	if err := enforceTLS(cc.Host, cc.TLSConfig); err != nil {
		return nil, err
	}
	for _, f := range cc.Fallbacks {
		if err := enforceTLS(f.Host, f.TLSConfig); err != nil {
			return nil, err
		}
	}
	auth := strings.TrimSpace(cc.RequireAuth)
	for method := range strings.SplitSeq(auth, ",") {
		if strings.TrimSpace(method) == "md5" {
			return nil, errors.New("postgres: MD5 authentication is unsupported")
		}
	}
	if auth == "" {
		cc.RequireAuth = "!md5"
	} else if strings.HasPrefix(auth, "!") && !strings.Contains(auth, "!md5") {
		cc.RequireAuth += ",!md5"
	}
	if cfg.MaxConns > 0 {
		pc.MaxConns = cfg.MaxConns
	}
	if cfg.MinConns > 0 {
		pc.MinConns = cfg.MinConns
	}
	if pc.MinConns > pc.MaxConns || pc.MinIdleConns > pc.MaxConns || pc.HealthCheckPeriod <= 0 {
		return nil, errDSN
	}
	if cfg.ConnMaxLifetime > 0 {
		pc.MaxConnLifetime = cfg.ConnMaxLifetime
	}
	if cfg.ConnectTimeout > 0 {
		cc.ConnectTimeout = cfg.ConnectTimeout
	}
	return pc, nil
}

func isRetryablePGError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "40P01")
}

func isBusyPGError(ctx context.Context, err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "55P03", "53300":
		return true
	case "57014":
		return ctx == nil || ctx.Err() == nil
	default:
		return false
	}
}

// Keep SQLSTATE for classification without retaining server messages, details or connection strings.
func SanitizeError(err error) error {
	return sanitizeErrorWithContext(nil, err)
}

func sanitizeErrorWithContext(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	for _, safe := range []error{context.Canceled, context.DeadlineExceeded, sql.ErrNoRows, sql.ErrTxDone, store.ErrNotFound, store.ErrConflict, store.ErrBusy} {
		if errors.Is(err, safe) {
			return safe
		}
	}
	if isBusyPGError(ctx, err) {
		return store.ErrBusy
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && sqlState.MatchString(pgErr.Code) {
		return &pgconn.PgError{Severity: "ERROR", Code: pgErr.Code, Message: "postgres operation failed"}
	}
	return errors.New("postgres: operation failed")
}

func Open(ctx context.Context, dsn string) (*PostgresStore, error) {
	return OpenWithConfig(ctx, Config{DSN: dsn})
}

func OpenWithConfig(ctx context.Context, cfg Config) (*PostgresStore, error) {
	pc, err := ParseAndValidateConfig(cfg)
	if err != nil {
		return nil, err
	}
	db := stdlib.OpenDB(*pc.ConnConfig)
	if pc.MaxConns > 0 {
		db.SetMaxOpenConns(int(pc.MaxConns))
	}
	if cfg.MaxIdleConns > 0 {
		db.SetMaxIdleConns(int(cfg.MaxIdleConns))
	}
	if pc.MaxConnLifetime > 0 {
		db.SetConnMaxLifetime(pc.MaxConnLifetime)
	}
	if pc.MaxConnIdleTime > 0 {
		db.SetConnMaxIdleTime(pc.MaxConnIdleTime)
	}
	s := &PostgresStore{db: db}
	s.snapshotPruneByteBudget.Store(DefaultSnapshotPruneByteBudget)
	if err := s.Ping(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("postgres ping: %w", err)
	}
	if err := s.migrate(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("postgres migrate: %w", err)
	}
	if err := s.bootstrap(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("postgres bootstrap: %w", err)
	}
	return s, nil
}

func (s *PostgresStore) Close() error {
	return SanitizeError(s.db.Close())
}

func (s *PostgresStore) Ping(ctx context.Context) error {
	return SanitizeError(s.db.PingContext(ctx))
}

func (s *PostgresStore) GetDBStats(ctx context.Context) (store.DBStats, error) {
	var stats store.DBStats
	err := s.db.QueryRowContext(ctx, `SELECT current_setting('block_size')::bigint,
		pg_database_size(current_database()) / current_setting('block_size')::bigint`).
		Scan(&stats.PageSize, &stats.PageCount)
	return stats, SanitizeError(err)
}

func (s *PostgresStore) SetSnapshotPruneByteBudget(bytes int64) error {
	if bytes < MinSnapshotPruneByteBudget || bytes > MaxSnapshotPruneByteBudget {
		return fmt.Errorf("snapshot prune byte budget %d outside [%d,%d]", bytes, MinSnapshotPruneByteBudget, MaxSnapshotPruneByteBudget)
	}
	s.snapshotPruneByteBudget.Store(bytes)
	return nil
}

func (s *PostgresStore) SnapshotPruneByteBudget() int64 {
	return s.snapshotPruneByteBudget.Load()
}

func leasedJobKey(jobID, snapshotID string) string {
	return jobID + "\x00" + snapshotID
}

func (s *PostgresStore) recordLeasedJobAttempt(jobID, snapshotID string, attempts int) {
	s.leasedJobsMu.Lock()
	defer s.leasedJobsMu.Unlock()
	if s.leasedJobAttempts == nil {
		s.leasedJobAttempts = make(map[string]leasedJobRecord)
	}
	key := leasedJobKey(jobID, snapshotID)
	if _, exists := s.leasedJobAttempts[key]; !exists && len(s.leasedJobAttempts) >= 4096 {
		var oldestKey string
		var oldestSeq uint64
		for k, rec := range s.leasedJobAttempts {
			if oldestKey == "" || rec.seq < oldestSeq {
				oldestKey, oldestSeq = k, rec.seq
			}
		}
		if oldestKey != "" {
			delete(s.leasedJobAttempts, oldestKey)
		}
	}
	s.leasedJobSeq++
	s.leasedJobAttempts[key] = leasedJobRecord{attempts: attempts, seq: s.leasedJobSeq}
}

func (s *PostgresStore) peekLeasedJobAttempt(jobID, snapshotID string) int {
	s.leasedJobsMu.Lock()
	defer s.leasedJobsMu.Unlock()
	return s.leasedJobAttempts[leasedJobKey(jobID, snapshotID)].attempts
}

func (s *PostgresStore) clearLeasedJobAttempt(jobID, snapshotID string, attempt int) {
	s.leasedJobsMu.Lock()
	defer s.leasedJobsMu.Unlock()
	key := leasedJobKey(jobID, snapshotID)
	if s.leasedJobAttempts[key].attempts == attempt {
		delete(s.leasedJobAttempts, key)
	}
}

func (s *PostgresStore) pushPruneEpoch(workspaceID string, epoch, headSeq int64) {
	s.pruneEpochsMu.Lock()
	defer s.pruneEpochsMu.Unlock()
	if s.pruneEpochs == nil {
		s.pruneEpochs = make(map[string][]pruneEpochRecord)
	}
	s.pruneEpochs[workspaceID] = append(s.pruneEpochs[workspaceID], pruneEpochRecord{epoch: epoch, headSeq: headSeq})
}

func (s *PostgresStore) matchPruneEpoch(workspaceID string, maxThroughSeq, dbEpoch int64) bool {
	s.pruneEpochsMu.Lock()
	defer s.pruneEpochsMu.Unlock()
	records := s.pruneEpochs[workspaceID]
	if len(records) == 0 {
		return false
	}
	if maxThroughSeq >= 0 {
		seqMatched := false
		for _, rec := range records {
			if rec.headSeq == maxThroughSeq {
				seqMatched = true
				if rec.epoch == dbEpoch {
					return true
				}
			}
		}
		if seqMatched {
			return false
		}
	}
	for _, rec := range records {
		if rec.epoch == dbEpoch {
			return true
		}
	}
	return false
}

func (s *PostgresStore) consumePruneEpoch(workspaceID string, maxThroughSeq, dbEpoch int64, decremented bool) {
	s.pruneEpochsMu.Lock()
	defer s.pruneEpochsMu.Unlock()
	records := s.pruneEpochs[workspaceID]
	if len(records) == 0 {
		return
	}
	removeIdx := -1
	if decremented {
		if maxThroughSeq >= 0 {
			for i, rec := range records {
				if rec.headSeq == maxThroughSeq && rec.epoch == dbEpoch {
					removeIdx = i
					break
				}
			}
		}
		if removeIdx < 0 {
			for i, rec := range records {
				if rec.epoch == dbEpoch {
					removeIdx = i
					break
				}
			}
		}
	} else {
		if maxThroughSeq >= 0 {
			for i, rec := range records {
				if rec.headSeq == maxThroughSeq && rec.epoch < dbEpoch {
					removeIdx = i
					break
				}
			}
		}
		if removeIdx < 0 {
			for i, rec := range records {
				if rec.epoch < dbEpoch {
					removeIdx = i
					break
				}
			}
		}
	}
	if removeIdx >= 0 {
		records = slices.Delete(records, removeIdx, removeIdx+1)
	}
	if len(records) == 0 {
		delete(s.pruneEpochs, workspaceID)
	} else {
		s.pruneEpochs[workspaceID] = records
	}
}

func (s *PostgresStore) OnSignalCommitted(fn func(store.SignalNotification)) func() {
	if fn == nil {
		return func() {}
	}
	observer := &signalObserver{fn}
	s.signalObserverMu.Lock()
	s.signalObservers = append(s.signalObservers, observer)
	s.signalObserverMu.Unlock()
	return func() {
		s.signalObserverMu.Lock()
		defer s.signalObserverMu.Unlock()
		if i := slices.Index(s.signalObservers, observer); i >= 0 {
			s.signalObservers = slices.Delete(s.signalObservers, i, i+1)
		}
	}
}

func (s *PostgresStore) notifySignals(notifications []store.SignalNotification) {
	s.signalObserverMu.Lock()
	observers := slices.Clone(s.signalObservers)
	s.signalObserverMu.Unlock()
	for _, o := range observers {
		for _, n := range notifications {
			o.fn(n)
		}
	}
}

func (s *PostgresStore) runTx(ctx context.Context, opts *sql.TxOptions, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return sanitizeErrorWithContext(ctx, err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		var pgErr *pgconn.PgError
		var connErr *pgconn.ConnectError
		if errors.As(err, &pgErr) || errors.As(err, &connErr) {
			return sanitizeErrorWithContext(ctx, err)
		}
		return err
	}
	return sanitizeErrorWithContext(ctx, tx.Commit())
}

func (s *PostgresStore) withTx(ctx context.Context, fn func(*sql.Tx) error) error {
	for attempt := 0; ; attempt++ {
		err := s.runTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted}, fn)
		if !isRetryablePGError(err) {
			return err
		}
		if attempt >= 3 {
			return store.ErrBusy
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Millisecond << attempt):
		}
	}
}

func withTxResult[T any](ctx context.Context, s *PostgresStore, fn func(*sql.Tx) (T, error)) (T, error) {
	var value T
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var err error
		value, err = fn(tx)
		return err
	})
	if err != nil {
		var zero T
		return zero, err
	}
	return value, nil
}

func (s *PostgresStore) withReadTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.runTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}, fn)
}

func advisoryLockKey(namespace, key string) int64 {
	sum := sha256.Sum256([]byte(namespace + "\x00" + key))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

func advisoryLockTx(ctx context.Context, tx *sql.Tx, namespace, key string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey(namespace, key))
	return SanitizeError(err)
}

type rowScanner interface {
	Scan(...any) error
}

type sqlExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type sqlTxConn interface {
	sqlExecutor
	querier
}

const sqlTimeLayout = "2006-01-02T15:04:05.000000000Z07:00"

func pgTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Microsecond)
}

func nullableTimeValue(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return pgTime(*t)
}

func nullTimePtr(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	t := nt.Time.UTC()
	return &t
}

func formatTime(t time.Time) string {
	return t.UTC().Format(sqlTimeLayout)
}

func parseNullTime(raw sql.NullString) *time.Time {
	if !raw.Valid || raw.String == "" {
		return nil
	}
	t := parseTime(raw.String)
	return &t
}

func parseTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(sqlTimeLayout, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	t, _ := time.Parse(time.RFC3339, raw)
	return t.UTC()
}

func mapConflict(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return store.ErrConflict
	}
	return SanitizeError(err)
}

func conflictIfUnchanged(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return SanitizeError(err)
	}
	if n == 0 {
		return store.ErrConflict
	}
	return nil
}

func rowsAffected(res sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, SanitizeError(err)
	}
	n, err := res.RowsAffected()
	return n, SanitizeError(err)
}

func notFoundIfEmpty(res sql.Result, err error) error {
	n, err := rowsAffected(res, err)
	if err == nil && n == 0 {
		return store.ErrNotFound
	}
	return err
}

func rebind(query string) string {
	return sqlutil.Rebind(sqlutil.DialectPostgres, query)
}

func inPlaceholders(start, n int) string {
	return sqlutil.InPlaceholdersFrom(sqlutil.DialectPostgres, start, n)
}

func encodeJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func encodeStrings(values []string) string {
	if values == nil {
		return "[]"
	}
	raw, _ := json.Marshal(values)
	return string(raw)
}

func decodeStrings(raw string) []string {
	if raw == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func encodeStringMap(values map[string]string) string {
	if len(values) == 0 {
		return "{}"
	}
	raw, _ := json.Marshal(values)
	return string(raw)
}

func decodeStringMap(raw string) map[string]string {
	if raw == "" {
		return map[string]string{}
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return map[string]string{}
	}
	return out
}

func decodeSeverityCounts(raw string) models.SeverityCounts {
	var out models.SeverityCounts
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func decodeStrictOptions(raw string, dst any) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if raw[0] != '{' {
		return fmt.Errorf("expected JSON object")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func strictIntersect(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(b))
	for _, p := range b {
		allowed[p] = struct{}{}
	}
	seen := make(map[string]struct{}, len(a))
	out := make([]string, 0, len(a))
	for _, p := range a {
		if _, ok := allowed[p]; !ok {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func permContains(list []string, target string) bool {
	for _, candidate := range list {
		if candidate == target {
			return true
		}
	}
	return false
}

func permCovers(have, need []string) bool {
	for _, perm := range need {
		if !permContains(have, perm) {
			return false
		}
	}
	return true
}

var diagnosticCredentials = regexp.MustCompile(`(?i)postgres(?:ql)?://|(?:user|password|sslpassword)\s*=`)

func safeDiagnostic(text string) string {
	if diagnosticCredentials.MatchString(text) {
		return secret.RedactedValue
	}
	return secret.ScrubSecrets(strings.ReplaceAll(text, "\x00", ""))
}
