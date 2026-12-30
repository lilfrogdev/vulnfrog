package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	sqlite3 "modernc.org/sqlite"
)

const sqlTimeLayout = "2006-01-02T15:04:05.000000000Z07:00"

const (
	DefaultSnapshotPruneByteBudget = 16 << 20
	MinSnapshotPruneByteBudget     = 1 << 20
	MaxSnapshotPruneByteBudget     = 128 << 20
)

const poolPragmas = "_pragma=busy_timeout(5000)&_pragma=cache_size(-16384)&_pragma=temp_store(MEMORY)&_pragma=mmap_size(33554432)"
const pragmaQuery = poolPragmas + "&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_pragma=wal_autocheckpoint(1000)"

var _ store.Store = (*SQLiteStore)(nil)

type SQLiteStore struct {
	db                      *sql.DB
	readDB                  *sql.DB
	dbPath                  string
	optimizeMu              sync.Mutex
	lastOptimizeAt          time.Time
	optimizeInterval        time.Duration
	snapshotPruneByteBudget atomic.Int64
	onPruneBatch            func(deleted int64, batchBytes int64)
	suppressionMu           sync.RWMutex
	suppressionGen          uint64
	suppressionNextExp      map[string]time.Time
	signalObserverMu        sync.RWMutex
	signalObserverSeq       uint64
	signalObservers         []signalObserverEntry
}

type signalObserverEntry struct {
	id uint64
	fn func(store.SignalNotification)
}

func (s *SQLiteStore) reader() *sql.DB {
	if s.readDB != nil {
		return s.readDB
	}
	return s.db
}

func Open(path string) (*SQLiteStore, error) {
	if path == "" {
		return nil, fmt.Errorf("sqlite: empty database path")
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, err
			}
		}
	}

	db, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	s := &SQLiteStore{
		db:                 db,
		dbPath:             resolveMainDBPath(context.Background(), db),
		optimizeInterval:   6 * time.Hour,
		suppressionNextExp: make(map[string]time.Time),
	}
	s.snapshotPruneByteBudget.Store(DefaultSnapshotPruneByteBudget)
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.bootstrap(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if path != ":memory:" && !strings.Contains(strings.ToLower(path), "mode=memory") && !strings.HasPrefix(path, "file::memory:") {
		readDB, err := sql.Open("sqlite", sqliteDSN(path, poolPragmas+"&_pragma=query_only(1)"))
		if err != nil {
			db.Close()
			return nil, err
		}
		readDB.SetMaxOpenConns(min(4, max(2, runtime.NumCPU())))
		readDB.SetMaxIdleConns(2)
		if err := readDB.Ping(); err != nil {
			readDB.Close()
			db.Close()
			return nil, err
		}
		s.readDB = readDB
	}
	return s, nil
}

func buildDSN(path string) string { return sqliteDSN(path, pragmaQuery) }

func sqliteDSN(path, pragmaQuery string) string {
	if path == ":memory:" {
		return "file:" + id.New("mem") + "?mode=memory&cache=shared&" + pragmaQuery
	}
	if strings.HasPrefix(path, "file:") {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		return path + sep + pragmaQuery
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	return u.String() + "?" + pragmaQuery
}

func resolveMainDBPath(ctx context.Context, db *sql.DB) string {
	rows, err := db.QueryContext(ctx, `PRAGMA database_list`)
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var seq int
		var name, file string
		if err := rows.Scan(&seq, &name, &file); err != nil {
			return ""
		}
		if name == "main" {
			return file
		}
	}
	return ""
}

func (s *SQLiteStore) bootstrap(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var wsCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces`).Scan(&wsCount); err != nil {
		return err
	}
	if wsCount > 0 {
		return tx.Commit()
	}
	var historicalRows int
	if err := tx.QueryRowContext(ctx,
		`SELECT (SELECT COUNT(*) FROM governance_chain WHERE workspace_id = ?) + (SELECT COUNT(*) FROM governance_chain_meta WHERE workspace_id = ?)`,
		models.DefaultWorkspaceID, models.DefaultWorkspaceID).Scan(&historicalRows); err != nil {
		return err
	}
	if historicalRows > 0 {
		return tx.Commit()
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?) ON CONFLICT(id) DO NOTHING`,
		models.DefaultWorkspaceID, "Default", formatTime(now)); err != nil {
		return err
	}
	p := models.DefaultPolicy(models.DefaultWorkspaceID)
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO policies(workspace_id, min_alert_severity, default_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, fapolicyd_policy, runtime_allowlist_json, default_triage_prompt, canary_paths_json, options_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.WorkspaceID, string(p.MinAlertSeverity), string(p.EffectiveDefaultAlertSeverity()), p.AlertCooldownMinutes, p.CertWarnDays, p.CertHighDays, p.HeartbeatOfflineMins, boolInt(p.EnableOSV), boolInt(p.FedRAMPMode), p.ComplianceBaseline, p.FapolicydPolicy, encodeStrings(p.RuntimeAllowlist), p.DefaultTriagePrompt, encodeStrings(p.CanaryPaths), encodeJSON(p.PolicyOptions), formatTime(p.UpdatedAt)); err != nil {
		return err
	}
	if err := seedSystemRolesTx(ctx, tx, models.DefaultWorkspaceID, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) Close() error {
	_, _ = s.db.Exec("PRAGMA optimize")
	var err error
	if s.readDB != nil {
		err = s.readDB.Close()
	}
	return errors.Join(err, s.db.Close())
}

func (s *SQLiteStore) SetSnapshotPruneByteBudget(bytes int64) error {
	if bytes < MinSnapshotPruneByteBudget || bytes > MaxSnapshotPruneByteBudget {
		return fmt.Errorf("snapshot prune byte budget %d outside [%d,%d]", bytes, MinSnapshotPruneByteBudget, MaxSnapshotPruneByteBudget)
	}
	s.snapshotPruneByteBudget.Store(bytes)
	return nil
}

func (s *SQLiteStore) SnapshotPruneByteBudget() int64 {
	return s.snapshotPruneByteBudget.Load()
}

func (s *SQLiteStore) EnsureWorkspace(ctx context.Context, ws models.Workspace) error {
	if ws.ID == "" {
		ws.ID = id.New("ws")
	}
	if ws.CreatedAt.IsZero() {
		ws.CreatedAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var existingWorkspace int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, ws.ID).Scan(&existingWorkspace); err != nil {
		return err
	}
	if existingWorkspace == 0 {
		var historicalRows int
		if err := tx.QueryRowContext(ctx,
			`SELECT (SELECT COUNT(*) FROM governance_chain WHERE workspace_id = ?) + (SELECT COUNT(*) FROM governance_chain_meta WHERE workspace_id = ?)`,
			ws.ID, ws.ID).Scan(&historicalRows); err != nil {
			return err
		}
		if historicalRows > 0 {
			return store.ErrConflict
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name`,
		ws.ID, ws.Name, formatTime(ws.CreatedAt)); err != nil {
		return err
	}
	p := models.DefaultPolicy(ws.ID)
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO policies(workspace_id, min_alert_severity, default_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, fapolicyd_policy, runtime_allowlist_json, default_triage_prompt, canary_paths_json, options_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.WorkspaceID, string(p.MinAlertSeverity), string(p.EffectiveDefaultAlertSeverity()), p.AlertCooldownMinutes, p.CertWarnDays, p.CertHighDays, p.HeartbeatOfflineMins, boolInt(p.EnableOSV), boolInt(p.FedRAMPMode), p.ComplianceBaseline, p.FapolicydPolicy, encodeStrings(p.RuntimeAllowlist), p.DefaultTriagePrompt, encodeStrings(p.CanaryPaths), encodeJSON(p.PolicyOptions), formatTime(p.UpdatedAt)); err != nil {
		return err
	}
	if err := seedSystemRolesTx(ctx, tx, ws.ID, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetWorkspace(ctx context.Context, workspaceID string) (*models.Workspace, error) {
	var ws models.Workspace
	var createdAt string
	err := s.reader().QueryRowContext(ctx, `SELECT id, name, created_at FROM workspaces WHERE id = ?`, workspaceID).
		Scan(&ws.ID, &ws.Name, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ws.CreatedAt = parseTime(createdAt)
	return &ws, nil
}

func (s *SQLiteStore) GetPolicy(ctx context.Context, workspaceID string) (*models.Policy, error) {
	var p models.Policy
	var severity, defaultSeverity, baseline, fapolicyd, allowlist, canaryPaths, optionsJSON, updatedAt string
	var osv, fedramp int
	err := s.reader().QueryRowContext(ctx,
		`SELECT workspace_id, min_alert_severity, default_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, fapolicyd_policy, runtime_allowlist_json, default_triage_prompt, canary_paths_json, options_json, updated_at FROM policies WHERE workspace_id = ?`,
		workspaceID).
		Scan(&p.WorkspaceID, &severity, &defaultSeverity, &p.AlertCooldownMinutes, &p.CertWarnDays, &p.CertHighDays, &p.HeartbeatOfflineMins, &osv, &fedramp, &baseline, &fapolicyd, &allowlist, &p.DefaultTriagePrompt, &canaryPaths, &optionsJSON, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := decodeStrictOptions(optionsJSON, &p.PolicyOptions); err != nil {
		return nil, fmt.Errorf("decode policy options: %w", err)
	}
	p.MinAlertSeverity = models.Severity(severity)
	if defaultSeverity == "" {
		defaultSeverity = string(models.SeverityHigh)
	}
	p.DefaultAlertSeverity = models.Severity(defaultSeverity)
	p.EnableOSV = osv != 0
	p.FedRAMPMode = fedramp != 0
	if baseline == "" {
		baseline = models.BaselineStandard
	}
	p.ComplianceBaseline = baseline
	if fapolicyd == "" {
		fapolicyd = models.FapolicydPolicyAuto
	}
	p.FapolicydPolicy = fapolicyd
	p.RuntimeAllowlist = decodeStrings(allowlist)
	p.CanaryPaths = decodeStrings(canaryPaths)
	p.UpdatedAt = parseTime(updatedAt)
	return &p, nil
}

func (s *SQLiteStore) UpsertPolicy(ctx context.Context, policy models.Policy) error {
	if policy.UpdatedAt.IsZero() {
		policy.UpdatedAt = time.Now().UTC()
	}
	if policy.ComplianceBaseline == "" {
		policy.ComplianceBaseline = models.BaselineStandard
	}
	if policy.FapolicydPolicy == "" {
		policy.FapolicydPolicy = models.FapolicydPolicyAuto
	}
	if policy.DefaultAlertSeverity == "" {
		policy.DefaultAlertSeverity = models.SeverityHigh
	}
	optionsJSON, err := encodePolicyOptions(policy)
	if err != nil {
		return fmt.Errorf("encode policy options: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO policies(workspace_id, min_alert_severity, default_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, fapolicyd_policy, runtime_allowlist_json, default_triage_prompt, canary_paths_json, options_json, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id) DO UPDATE SET
			min_alert_severity = excluded.min_alert_severity,
			default_alert_severity = excluded.default_alert_severity,
			alert_cooldown_minutes = excluded.alert_cooldown_minutes,
			cert_warn_days = excluded.cert_warn_days,
			cert_high_days = excluded.cert_high_days,
			heartbeat_offline_mins = excluded.heartbeat_offline_mins,
			enable_osv = excluded.enable_osv,
			fedramp_mode = excluded.fedramp_mode,
			compliance_baseline = excluded.compliance_baseline,
			fapolicyd_policy = excluded.fapolicyd_policy,
			runtime_allowlist_json = excluded.runtime_allowlist_json,
			default_triage_prompt = excluded.default_triage_prompt,
			canary_paths_json = excluded.canary_paths_json,
			options_json = excluded.options_json,
			updated_at = excluded.updated_at`,
		policy.WorkspaceID, string(policy.MinAlertSeverity), string(policy.DefaultAlertSeverity), policy.AlertCooldownMinutes, policy.CertWarnDays, policy.CertHighDays, policy.HeartbeatOfflineMins, boolInt(policy.EnableOSV), boolInt(policy.FedRAMPMode), policy.ComplianceBaseline, policy.FapolicydPolicy, encodeStrings(policy.RuntimeAllowlist), policy.DefaultTriagePrompt, encodeStrings(policy.CanaryPaths), optionsJSON, formatTime(policy.UpdatedAt))
	return err
}

func encodePolicyOptions(p models.Policy) (string, error) {
	raw, err := json.Marshal(p.PolicyOptions)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

type alertRouteJSON struct {
	models.RouteOptions
	CooldownMinutes *int `json:"cooldown_minutes,omitempty"`
}

func encodeAlertRoute(ch models.AlertChannel) (string, error) {
	if ch.ClearRouteOptions {
		return "{}", nil
	}
	raw, err := json.Marshal(alertRouteJSON{RouteOptions: ch.RouteOptions, CooldownMinutes: ch.CooldownMinutes})
	return string(raw), err
}

func decodeAlertRoute(raw string, ch *models.AlertChannel) error {
	var route alertRouteJSON
	if err := decodeStrictOptions(raw, &route); err != nil {
		return fmt.Errorf("decode alert channel route: %w", err)
	}
	ch.RouteOptions = route.RouteOptions
	ch.CooldownMinutes = route.CooldownMinutes
	return nil
}

func encodeWakeupRoute(w models.AgentWakeup) (string, error) {
	if w.ClearRouteOptions {
		return "{}", nil
	}
	raw, err := json.Marshal(w.RouteOptions)
	return string(raw), err
}

func decodeWakeupRoute(raw string, w *models.AgentWakeup) error {
	if err := decodeStrictOptions(raw, &w.RouteOptions); err != nil {
		return fmt.Errorf("decode agent wakeup route: %w", err)
	}
	return nil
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

func (s *SQLiteStore) CountUsers(ctx context.Context, workspaceID string) (int, error) {
	var n int
	err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE workspace_id = ?`, workspaceID).Scan(&n)
	return n, err
}

func (s *SQLiteStore) CreateUser(ctx context.Context, user models.User) error {
	if user.ID == "" {
		user.ID = id.New("usr")
	}
	if user.AuthProvider == "" {
		user.AuthProvider = "local"
	}
	if user.CreatedAt.IsZero() {
		user.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.ID, user.WorkspaceID, user.Email, user.PasswordHash, user.Role, user.AuthProvider, user.OIDCIssuer, user.OIDCSubject, formatTime(user.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) GetUserByEmail(ctx context.Context, workspaceID, email string) (*models.User, error) {
	return s.getUser(ctx, `SELECT id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at FROM users WHERE workspace_id = ? AND email = ?`, workspaceID, email)
}

func (s *SQLiteStore) GetUserByID(ctx context.Context, workspaceID, userID string) (*models.User, error) {
	return s.getUser(ctx, `SELECT id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at FROM users WHERE workspace_id = ? AND id = ?`, workspaceID, userID)
}

func (s *SQLiteStore) GetUserByEmailGlobal(ctx context.Context, email string) (*models.User, error) {
	return s.getUser(ctx, `SELECT id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at FROM users WHERE lower(email) = lower(?) ORDER BY created_at ASC LIMIT 1`, email)
}

func (s *SQLiteStore) GetUserByIDGlobal(ctx context.Context, userID string) (*models.User, error) {
	return s.getUser(ctx, `SELECT id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at FROM users WHERE id = ?`, userID)
}

func (s *SQLiteStore) GetUserByOIDCIdentity(ctx context.Context, issuer, subject string) (*models.User, error) {
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(subject) == "" {
		return nil, store.ErrNotFound
	}
	return s.getUser(ctx, `SELECT id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at FROM users WHERE oidc_issuer = ? AND oidc_subject = ?`, issuer, subject)
}

func (s *SQLiteStore) LinkUserOIDCIdentity(ctx context.Context, userID, issuer, subject string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET oidc_issuer = ?, oidc_subject = ? WHERE id = ? AND (oidc_subject = '' OR (oidc_issuer = ? AND oidc_subject = ?))`,
		issuer, subject, userID, issuer, subject)
	if err != nil {
		return mapConflict(err)
	}
	if n, nErr := res.RowsAffected(); nErr == nil && n > 0 {
		return nil
	}
	var count int
	if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

func (s *SQLiteStore) getUser(ctx context.Context, query string, args ...any) (*models.User, error) {
	var u models.User
	var createdAt string
	err := s.reader().QueryRowContext(ctx, query, args...).Scan(&u.ID, &u.WorkspaceID, &u.Email, &u.PasswordHash, &u.Role, &u.AuthProvider, &u.OIDCIssuer, &u.OIDCSubject, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.CreatedAt = parseTime(createdAt)
	return &u, nil
}

func (s *SQLiteStore) CreateAPIKey(ctx context.Context, key models.APIKey) error {
	if key.ID == "" {
		key.ID = id.New("key")
	}
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}
	var userID any
	if strings.TrimSpace(key.UserID) != "" {
		userID = key.UserID
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_keys(id, workspace_id, user_id, name, key_hash, key_prefix, scopes_json, last_used_at, expires_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		key.ID, key.WorkspaceID, userID, key.Name, key.KeyHash, key.KeyPrefix, encodeStrings(key.Scopes), timePtrParam(key.LastUsedAt), timePtrParam(key.ExpiresAt), formatTime(key.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) ListAPIKeys(ctx context.Context, workspaceID string) ([]models.APIKey, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT id, workspace_id, user_id, name, key_hash, key_prefix, scopes_json, last_used_at, expires_at, created_at FROM api_keys WHERE workspace_id = ? ORDER BY created_at DESC`,
		workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := []models.APIKey{}
	for rows.Next() {
		var k models.APIKey
		var scopes, createdAt string
		var userID, lastUsed, expires sql.NullString
		if err := rows.Scan(&k.ID, &k.WorkspaceID, &userID, &k.Name, &k.KeyHash, &k.KeyPrefix, &scopes, &lastUsed, &expires, &createdAt); err != nil {
			return nil, err
		}
		if userID.Valid {
			k.UserID = userID.String
		}
		k.Scopes = decodeStrings(scopes)
		k.LastUsedAt = parseNullTime(lastUsed)
		k.ExpiresAt = parseNullTime(expires)
		k.CreatedAt = parseTime(createdAt)
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (s *SQLiteStore) GetAPIKeyByHash(ctx context.Context, keyHash string) (*models.APIKey, error) {
	var k models.APIKey
	var scopes, createdAt string
	var userID, lastUsed, expires sql.NullString
	err := s.reader().QueryRowContext(ctx,
		`SELECT id, workspace_id, user_id, name, key_hash, key_prefix, scopes_json, last_used_at, expires_at, created_at FROM api_keys WHERE key_hash = ? AND key_hash <> ''`,
		keyHash).
		Scan(&k.ID, &k.WorkspaceID, &userID, &k.Name, &k.KeyHash, &k.KeyPrefix, &scopes, &lastUsed, &expires, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if userID.Valid {
		k.UserID = userID.String
	}
	k.Scopes = decodeStrings(scopes)
	k.LastUsedAt = parseNullTime(lastUsed)
	k.ExpiresAt = parseNullTime(expires)
	k.CreatedAt = parseTime(createdAt)
	return &k, nil
}

func (s *SQLiteStore) UpdateUserPasswordHash(ctx context.Context, userID, passwordHash string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
		formatTime(now.UTC()), userID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) TouchAPIKey(ctx context.Context, workspaceID, keyID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET last_used_at = ? WHERE workspace_id = ? AND id = ?`,
		formatTime(usedAt), workspaceID, keyID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) DeleteAPIKey(ctx context.Context, workspaceID, keyID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_keys WHERE workspace_id = ? AND id = ?`, workspaceID, keyID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) CreateEnrollmentToken(ctx context.Context, token models.EnrollmentToken) error {
	if token.ID == "" {
		token.ID = id.New("enr")
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO enrollment_tokens(id, workspace_id, label, token_hash, token_prefix, expires_at, used_at, used_by_host, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		token.ID, token.WorkspaceID, token.Label, token.TokenHash, token.TokenPrefix, formatTime(token.ExpiresAt), timePtrParam(token.UsedAt), token.UsedByHost, formatTime(token.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) ListEnrollmentTokens(ctx context.Context, workspaceID string) ([]models.EnrollmentToken, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT id, workspace_id, label, token_hash, token_prefix, expires_at, used_at, used_by_host, created_at FROM enrollment_tokens WHERE workspace_id = ? ORDER BY created_at DESC`,
		workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tokens := []models.EnrollmentToken{}
	for rows.Next() {
		t, err := scanEnrollmentToken(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

func (s *SQLiteStore) GetEnrollmentTokenByHash(ctx context.Context, tokenHash string) (*models.EnrollmentToken, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT id, workspace_id, label, token_hash, token_prefix, expires_at, used_at, used_by_host, created_at FROM enrollment_tokens WHERE token_hash = ?`,
		tokenHash)
	t, err := scanEnrollmentToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *SQLiteStore) MarkEnrollmentTokenUsed(ctx context.Context, workspaceID, tokenID, hostID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE enrollment_tokens SET used_at = ?, used_by_host = ? WHERE workspace_id = ? AND id = ? AND used_at IS NULL`,
		formatTime(usedAt), hostID, workspaceID, tokenID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var exists int
	if err := s.reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM enrollment_tokens WHERE workspace_id = ? AND id = ?`, workspaceID, tokenID).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return store.ErrConflict
	}
	return store.ErrNotFound
}

func (s *SQLiteStore) UpsertHost(ctx context.Context, host models.Host) error {
	if host.ID == "" {
		host.ID = id.New("hst")
	}
	if host.CreatedAt.IsZero() {
		host.CreatedAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE id = ?`, host.ID).Scan(&exists); err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO hosts(id, workspace_id, hostname, os, distro, distro_version, kernel, arch, uptime_seconds, agent_uptime_seconds, ips_json, agent_version, agent_token_hash, tags_json, status, posture_score, finding_counts_json, latest_snapshot_id, revision, last_heartbeat_at, last_snapshot_at, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
			hostname = excluded.hostname,
			os = excluded.os,
			distro = excluded.distro,
			distro_version = excluded.distro_version,
			kernel = excluded.kernel,
			arch = excluded.arch,
			uptime_seconds = excluded.uptime_seconds,
			agent_uptime_seconds = excluded.agent_uptime_seconds,
			ips_json = excluded.ips_json,
			agent_version = excluded.agent_version,
			tags_json = excluded.tags_json,
			status = excluded.status,
			posture_score = excluded.posture_score,
			finding_counts_json = excluded.finding_counts_json,
			latest_snapshot_id = excluded.latest_snapshot_id,
			revision = CASE WHEN excluded.revision > hosts.revision THEN excluded.revision ELSE hosts.revision END,
			last_heartbeat_at = excluded.last_heartbeat_at,
			last_snapshot_at = excluded.last_snapshot_at
		 WHERE hosts.workspace_id = excluded.workspace_id`,
		host.ID, host.WorkspaceID, host.Hostname, host.OS, host.Distro, host.DistroVersion, host.Kernel, host.Arch, host.UptimeSeconds, host.AgentUptimeSeconds,
		encodeStrings(host.IPs), host.AgentVersion, host.AgentTokenHash, encodeStringMap(host.Tags), string(host.Status), host.PostureScore,
		encodeJSON(host.FindingCounts), host.LatestSnapshotID, host.Revision, timeParam(host.LastHeartbeatAt), timePtrParam(host.LastSnapshotAt), formatTime(host.CreatedAt))
	if err != nil {
		return mapConflict(err)
	}
	if err := conflictIfUnchanged(res); err != nil {
		return err
	}

	if len(host.Tags) > 0 {
		if err := upsertAgentHostTagsTx(ctx, tx, host.WorkspaceID, host.ID, host.Tags); err != nil {
			return err
		}
	}
	merged, err := loadHostTags(ctx, tx, host.WorkspaceID, host.ID)
	if err != nil {
		return err
	}
	if exists == 0 || len(host.Tags) > 0 || len(merged) > 0 {
		if err := updateHostTagsJSONTx(ctx, tx, host.WorkspaceID, host.ID, merged); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetHost(ctx context.Context, workspaceID, hostID string) (*models.Host, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID)
	h, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := attachSingleHostTagSources(ctx, s.reader(), &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *SQLiteStore) GetHostByAgentTokenHash(ctx context.Context, tokenHash string) (*models.Host, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+hostColumns+` FROM hosts WHERE agent_token_hash = ? AND agent_token_hash <> ''`, tokenHash)
	h, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := attachSingleHostTagSources(ctx, s.reader(), &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *SQLiteStore) Ping(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return err
	}
	if s.readDB != nil {
		return s.readDB.PingContext(ctx)
	}
	return nil
}

func forHostBatches(ids []string, column string, visit func(string, []any) error) error {
	if ids == nil {
		return visit("", nil)
	}
	unique := slices.Clone(ids)
	slices.Sort(unique)
	unique = slices.Compact(unique)
	for batch := range slices.Chunk(unique, 500) {
		args := make([]any, len(batch))
		for i, id := range batch {
			args[i] = id
		}
		filter := " AND " + column + " IN (?" + strings.Repeat(",?", len(batch)-1) + ")"
		if err := visit(filter, args); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) ListHostsPage(ctx context.Context, workspaceID, afterHostID string, limit int) ([]models.Host, error) {
	if limit <= 0 {
		limit = 50
	}
	if afterHostID != "" {
		return s.listHosts(ctx, workspaceID, ` AND id > ? ORDER BY id ASC LIMIT ?`, afterHostID, limit)
	}
	return s.listHosts(ctx, workspaceID, ` ORDER BY id ASC LIMIT ?`, limit)
}

func (s *SQLiteStore) ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error) {
	return s.listHosts(ctx, workspaceID, ` ORDER BY hostname COLLATE NOCASE ASC, created_at ASC`)
}

func (s *SQLiteStore) listHosts(ctx context.Context, workspaceID string, suffix string, args ...any) ([]models.Host, error) {
	rows, err := s.reader().QueryContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ?`+suffix, append([]any{workspaceID}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	hosts := []models.Host{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := attachHostTagSources(ctx, s.reader(), workspaceID, hosts); err != nil {
		return nil, err
	}
	return hosts, nil
}

func (s *SQLiteStore) GetHostTags(ctx context.Context, workspaceID, hostID string) (map[string]string, error) {
	var exists int
	if err := s.reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&exists); err != nil {
		return nil, err
	}
	if exists == 0 {
		return nil, store.ErrNotFound
	}
	return loadHostTags(ctx, s.reader(), workspaceID, hostID)
}

func (s *SQLiteStore) unchangedAgentTags(ctx context.Context, workspaceID, hostID string, tags map[string]string) (map[string]string, error) {
	rows, err := s.reader().QueryContext(ctx, `SELECT h.tags_json, t.key,t.value,t.source FROM hosts h LEFT JOIN host_tags t ON t.workspace_id=h.workspace_id AND t.host_id=h.id WHERE h.workspace_id=? AND h.id=?`, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	current := map[string]string{}
	var raw string
	for rows.Next() {
		var key, value, source sql.NullString
		if err := rows.Scan(&raw, &key, &value, &source); err != nil {
			return nil, err
		}
		if !key.Valid {
			continue
		}
		if source.String == models.TagSourceAgent {
			if v, ok := tags[key.String]; !ok || v != value.String {
				return nil, nil
			}
		}
		current[key.String] = value.String
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(current) < models.MaxHostTags {
		for k := range tags {
			if _, ok := current[k]; !ok {
				return nil, nil
			}
		}
	}
	if raw != encodeStringMap(current) {
		return nil, nil
	}
	return current, nil
}

func syncAgentHostTagsTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string, tags map[string]string, now time.Time) (map[string]string, error) {
	if err := models.ValidateHostTags(tags); err != nil {
		return nil, err
	}
	deleteSQL := `DELETE FROM host_tags WHERE workspace_id = ? AND host_id = ? AND source = ?`
	deleteArgs := []any{workspaceID, hostID, models.TagSourceAgent}
	keys := sortedTagKeys(tags)
	if len(keys) > 0 {
		placeholders := make([]string, len(keys))
		for i, key := range keys {
			placeholders[i] = "?"
			deleteArgs = append(deleteArgs, key)
		}
		deleteSQL += ` AND key NOT IN (` + strings.Join(placeholders, ",") + `)`
	}
	if _, err := tx.ExecContext(ctx, deleteSQL, deleteArgs...); err != nil {
		return nil, err
	}

	var total int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM host_tags WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID).Scan(&total); err != nil {
		return nil, err
	}

	updatedAt := formatTime(now.UTC())
	for _, key := range keys {
		var source string
		err := tx.QueryRowContext(ctx,
			`SELECT source FROM host_tags WHERE workspace_id = ? AND host_id = ? AND key = ?`, workspaceID, hostID, key).Scan(&source)
		isNew := false
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// Cap excess agent tags so server overrides never break snapshot ingestion.
			if total >= models.MaxHostTags {
				continue
			}
			isNew = true
		case err != nil:
			return nil, err
		case source != models.TagSourceAgent:
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES(?, ?, ?, ?, ?, ?)
			 ON CONFLICT(host_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at WHERE host_tags.source = ?`,
			hostID, workspaceID, key, tags[key], models.TagSourceAgent, updatedAt, models.TagSourceAgent); err != nil {
			return nil, err
		}
		if isNew {
			total++
		}
	}
	merged, err := loadHostTags(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	if len(merged) > models.MaxHostTags {
		return nil, fmt.Errorf("host has %d tags, maximum is %d", len(merged), models.MaxHostTags)
	}
	if err := updateHostTagsJSONTx(ctx, tx, workspaceID, hostID, merged); err != nil {
		return nil, err
	}
	return merged, nil
}

func (s *SQLiteStore) SyncAgentHostTags(ctx context.Context, workspaceID, hostID string, tags map[string]string, now time.Time) (map[string]string, error) {
	if err := models.ValidateHostTags(tags); err != nil {
		return nil, err
	}
	if current, err := s.unchangedAgentTags(ctx, workspaceID, hostID, tags); err != nil || current != nil {
		return current, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
		return nil, err
	}
	merged, err := syncAgentHostTagsTx(ctx, tx, workspaceID, hostID, tags, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return merged, nil
}

func (s *SQLiteStore) SetHostTags(ctx context.Context, workspaceID, hostID string, tags map[string]string, now time.Time) (map[string]string, error) {
	if err := models.ValidateHostTags(tags); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM host_tags WHERE workspace_id = ? AND host_id = ? AND source = ?`,
		workspaceID, hostID, models.TagSourceServer); err != nil {
		return nil, err
	}

	updatedAt := formatTime(now.UTC())
	for _, key := range sortedTagKeys(tags) {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES(?, ?, ?, ?, ?, ?)
			 ON CONFLICT(host_id, key) DO UPDATE SET value = excluded.value, source = excluded.source, updated_at = excluded.updated_at`,
			hostID, workspaceID, key, tags[key], models.TagSourceServer, updatedAt); err != nil {
			return nil, err
		}
	}
	return finalizeHostTagsTx(ctx, tx, workspaceID, hostID)
}

func (s *SQLiteStore) UpdateHostTags(ctx context.Context, workspaceID, hostID string, set map[string]string, unset []string, now time.Time) (map[string]string, error) {
	for key, value := range set {
		if err := models.ValidateHostTagKey(key); err != nil {
			return nil, err
		}
		if err := models.ValidateHostTagValue(value); err != nil {
			return nil, fmt.Errorf("host tag %q: %w", key, err)
		}
	}
	for _, key := range unset {
		if err := models.ValidateHostTagKey(key); err != nil {
			return nil, err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
		return nil, err
	}
	for _, key := range unset {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM host_tags WHERE workspace_id = ? AND host_id = ? AND key = ?`,
			workspaceID, hostID, key); err != nil {
			return nil, err
		}
	}

	updatedAt := formatTime(now.UTC())
	for _, key := range sortedTagKeys(set) {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES(?, ?, ?, ?, ?, ?)
			 ON CONFLICT(host_id, key) DO UPDATE SET value = excluded.value, source = excluded.source, updated_at = excluded.updated_at`,
			hostID, workspaceID, key, set[key], models.TagSourceServer, updatedAt); err != nil {
			return nil, err
		}
	}
	return finalizeHostTagsTx(ctx, tx, workspaceID, hostID)
}

func (s *SQLiteStore) DeleteHostTag(ctx context.Context, workspaceID, hostID, key string) (map[string]string, error) {
	if err := models.ValidateHostTagKey(key); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx,
		`DELETE FROM host_tags WHERE workspace_id = ? AND host_id = ? AND key = ?`,
		workspaceID, hostID, key)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, store.ErrNotFound
	}
	return finalizeHostTagsTx(ctx, tx, workspaceID, hostID)
}

func ensureHostExistsTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string) error {
	var exists int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return nil
}

func upsertAgentHostTagsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, tags map[string]string) error {
	updatedAt := formatTime(time.Now().UTC())
	var total int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM host_tags WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID).Scan(&total); err != nil {
		return err
	}
	for _, key := range sortedTagKeys(tags) {
		value := tags[key]
		if models.ValidateHostTagKey(key) != nil || models.ValidateHostTagValue(value) != nil {
			continue
		}
		var source string
		err := tx.QueryRowContext(ctx,
			`SELECT source FROM host_tags WHERE workspace_id = ? AND host_id = ? AND key = ?`, workspaceID, hostID, key).Scan(&source)
		isNew := false
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if total >= models.MaxHostTags {
				continue
			}
			isNew = true
		case err != nil:
			return err
		case source != models.TagSourceAgent:
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES(?, ?, ?, ?, ?, ?)
			 ON CONFLICT(host_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at WHERE host_tags.source = ?`,
			hostID, workspaceID, key, value, models.TagSourceAgent, updatedAt, models.TagSourceAgent); err != nil {
			return err
		}
		if isNew {
			total++
		}
	}
	return nil
}

func finalizeHostTagsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) (map[string]string, error) {
	merged, err := loadHostTags(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	if len(merged) > models.MaxHostTags {
		return nil, fmt.Errorf("host has %d tags, maximum is %d", len(merged), models.MaxHostTags)
	}
	if err := updateHostTagsJSONTx(ctx, tx, workspaceID, hostID, merged); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return merged, nil
}

func updateHostTagsJSONTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string, tags map[string]string) error {
	encoded := encodeStringMap(tags)
	_, err := tx.ExecContext(ctx,
		`UPDATE hosts SET tags_json = ?, case_pending = CASE WHEN tags_json <> ? THEN 1 ELSE case_pending END, verification_case_gen = CASE WHEN tags_json <> ? AND verification_case_gen = case_generation AND verification_case_gen > 0 THEN case_generation + 1 ELSE verification_case_gen END, case_generation = CASE WHEN tags_json <> ? THEN case_generation + 1 ELSE case_generation END WHERE workspace_id = ? AND id = ?`,
		encoded, encoded, encoded, encoded, workspaceID, hostID)
	return err
}

func sortedTagKeys(tags map[string]string) []string {
	keys := make([]string, 0, len(tags))
	for key := range tags {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func loadHostTags(ctx context.Context, q querier, workspaceID, hostID string) (map[string]string, error) {
	tags, _, err := loadHostTagsWithSources(ctx, q, workspaceID, hostID)
	return tags, err
}

func loadHostTagsWithSources(ctx context.Context, q querier, workspaceID, hostID string) (map[string]string, map[string]string, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT key, value, source FROM host_tags WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	tags := map[string]string{}
	var sources map[string]string
	for rows.Next() {
		var key, value, source string
		if err := rows.Scan(&key, &value, &source); err != nil {
			return nil, nil, err
		}
		tags[key] = value
		if source == models.TagSourceServer || source == models.TagSourceAgent {
			if sources == nil {
				sources = map[string]string{}
			}
			sources[key] = source
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return tags, sources, nil
}

func attachHostTagSources(ctx context.Context, q querier, workspaceID string, hosts []models.Host) error {
	taggedIDs := make([]string, 0)
	seen := make(map[string]struct{})
	for i := range hosts {
		if len(hosts[i].Tags) == 0 {
			continue
		}
		if _, ok := seen[hosts[i].ID]; ok {
			continue
		}
		seen[hosts[i].ID] = struct{}{}
		taggedIDs = append(taggedIDs, hosts[i].ID)
	}
	// Empty guard: forHostBatches with nil IDs runs an unfiltered query.
	if len(taggedIDs) == 0 {
		return nil
	}
	byID := make(map[string][]int, len(taggedIDs))
	for i := range hosts {
		if len(hosts[i].Tags) == 0 {
			continue
		}
		byID[hosts[i].ID] = append(byID[hosts[i].ID], i)
	}
	return forHostBatches(taggedIDs, "host_id", func(filter string, args []any) error {
		queryArgs := make([]any, 0, len(args)+1)
		queryArgs = append(queryArgs, workspaceID)
		queryArgs = append(queryArgs, args...)
		rows, err := q.QueryContext(ctx,
			`SELECT host_id, key, value, source FROM host_tags WHERE workspace_id = ?`+filter, queryArgs...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var hostID, key, value, source string
			if err := rows.Scan(&hostID, &key, &value, &source); err != nil {
				rows.Close()
				return err
			}
			if source != models.TagSourceServer && source != models.TagSourceAgent {
				continue
			}
			for _, idx := range byID[hostID] {
				tagVal, ok := hosts[idx].Tags[key]
				if !ok || tagVal != value {
					continue
				}
				if hosts[idx].TagSources == nil {
					hosts[idx].TagSources = make(map[string]string)
				}
				hosts[idx].TagSources[key] = source
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		return rows.Close()
	})
}

func attachSingleHostTagSources(ctx context.Context, q querier, h *models.Host) error {
	if h == nil || len(h.Tags) == 0 {
		return nil
	}
	batch := []models.Host{*h}
	if err := attachHostTagSources(ctx, q, h.WorkspaceID, batch); err != nil {
		return err
	}
	h.TagSources = batch[0].TagSources
	return nil
}

func (s *SQLiteStore) UpdateHostHeartbeat(ctx context.Context, workspaceID, hostID string, at time.Time, status models.HostStatus) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET last_heartbeat_at = ?, status = ? WHERE workspace_id = ? AND id = ?`,
		formatTime(at), string(status), workspaceID, hostID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) DeleteHost(ctx context.Context, workspaceID, hostID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	if err := detachHostCasesConn(ctx, tx, workspaceID, hostID, now); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID)
	if err := notFoundIfEmpty(res, err); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM snapshot_evidence_meta WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mcp_signals WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID); err != nil {
		return err
	}
	return tx.Commit()
}

// PruneExpiredHistory deletes aged snapshots, drift, posture history, and settled outbox rows while keeping active snapshots.
func (s *SQLiteStore) PruneExpiredHistory(ctx context.Context, retentionDays int, now time.Time) (int64, error) {
	return s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{HistoryDays: retentionDays, SnapshotDays: retentionDays}, now)
}

func retentionCutoff(now time.Time, days int) time.Time {
	now = now.UTC()
	if days >= int(now.Sub(time.Unix(0, 0).UTC())/(24*time.Hour)) {
		return time.Unix(0, 0).UTC()
	}
	return now.AddDate(0, 0, -days)
}

func (s *SQLiteStore) PruneExpiredHistoryWithOptions(ctx context.Context, opts store.HistoryRetentionOptions, now time.Time) (int64, error) {
	if opts.HistoryDays <= 0 && opts.SnapshotDays <= 0 {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var total int64
	if opts.SnapshotDays > 0 {
		n, err := s.pruneSnapshots(ctx, retentionCutoff(now, opts.SnapshotDays))
		total += n
		if err != nil {
			return total, err
		}
	}
	if opts.HistoryDays > 0 {
		cutoff := retentionCutoff(now, opts.HistoryDays)
		m, err := s.pruneChunks(ctx, cutoff,
			`DELETE FROM drift_events WHERE rowid IN (SELECT rowid FROM drift_events WHERE created_at < ? LIMIT 500)`,
			`DELETE FROM posture_history WHERE rowid IN (SELECT rowid FROM posture_history WHERE recorded_at < ? LIMIT 500)`, pruneOutboxSQL)
		total += m
		if err != nil {
			return total, err
		}
		m, err = s.pruneAuditDeadLetters(ctx)
		total += m
		if err != nil {
			return total, err
		}
	}
	_, _ = s.OptimizeIfDue(ctx, now)
	return total, nil
}

func (s *SQLiteStore) OptimizeIfDue(ctx context.Context, now time.Time) (bool, error) {
	s.optimizeMu.Lock()
	defer s.optimizeMu.Unlock()
	interval := s.optimizeInterval
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	if !s.lastOptimizeAt.IsZero() && now.Sub(s.lastOptimizeAt) < interval {
		return false, nil
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA optimize`); err != nil {
		return false, err
	}
	s.lastOptimizeAt = now
	return true, nil
}

const snapshotPruneEligibilityClause = `
AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.latest_snapshot_id=s.id)
AND NOT EXISTS (SELECT 1 FROM analysis_jobs j WHERE j.snapshot_id=s.id AND j.status IN ('pending','running'))
AND EXISTS (SELECT 1 FROM snapshots s2 WHERE s2.workspace_id=s.workspace_id AND s2.host_id=s.host_id
AND (s2.collected_at,s2.created_at,s2.id) > (s.collected_at,s.created_at,s.id))`

const snapshotPruneSelectFrom = `SELECT s.rowid, s.created_at, octet_length(s.facts_json) + COALESCE(octet_length(s.facts_blob), 0), s.workspace_id, s.host_id, s.pkg_block_digest, s.container_pkg_block_digest, COALESCE(octet_length(pb.payload_blob), 0), COALESCE(octet_length(cb.payload_blob), 0)
FROM snapshots s INDEXED BY idx_snapshots_created_at
LEFT JOIN snapshot_inventory_blocks pb ON s.pkg_block_digest != '' AND pb.workspace_id = s.workspace_id AND pb.host_id = s.host_id AND pb.kind = 'packages' AND pb.digest = s.pkg_block_digest
LEFT JOIN snapshot_inventory_blocks cb ON s.container_pkg_block_digest != '' AND cb.workspace_id = s.workspace_id AND cb.host_id = s.host_id AND cb.kind = 'container_packages' AND cb.digest = s.container_pkg_block_digest
WHERE s.created_at `

const snapshotPruneCandidateQuery = snapshotPruneSelectFrom + `< ?` + snapshotPruneEligibilityClause + `
ORDER BY s.created_at ASC, s.rowid ASC LIMIT ?`

const snapshotPruneCandidateSameTimeQuery = snapshotPruneSelectFrom + `= ? AND s.rowid > ?` + snapshotPruneEligibilityClause + `
ORDER BY s.rowid ASC LIMIT ?`

const snapshotPruneCandidateAfterTimeQuery = snapshotPruneSelectFrom + `> ? AND s.created_at < ?` + snapshotPruneEligibilityClause + `
ORDER BY s.created_at ASC, s.rowid ASC LIMIT ?`

type snapshotPruneCandidate struct {
	rowid          int64
	createdAt      string
	workspaceID    string
	hostID         string
	pkgDigest      string
	cpkgDigest     string
	pkgBlockBytes  int64
	cpkgBlockBytes int64
}

func inventoryBlockGCDeleteQuery(kind string) string {
	digestColumn := "pkg_block_digest"
	if kind == models.InventoryBlockKindContainerPackage {
		digestColumn = "container_pkg_block_digest"
	}
	return `DELETE FROM snapshot_inventory_blocks
 WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest = ?
   AND NOT EXISTS (
     SELECT 1 FROM snapshots s
     WHERE s.workspace_id = snapshot_inventory_blocks.workspace_id
       AND s.host_id = snapshot_inventory_blocks.host_id
       AND s.` + digestColumn + ` = snapshot_inventory_blocks.digest
       AND s.` + digestColumn + ` != ''
   )`
}

func pruneDeletedInventoryBlocks(ctx context.Context, conn *sql.Conn, candidates []snapshotPruneCandidate) error {
	type blockRef struct {
		workspaceID string
		hostID      string
		kind        string
		digest      string
	}
	refs := []blockRef{}
	seen := map[blockRef]struct{}{}
	add := func(workspaceID, hostID, kind, digest string) {
		if digest == "" {
			return
		}
		ref := blockRef{workspaceID: workspaceID, hostID: hostID, kind: kind, digest: digest}
		if _, ok := seen[ref]; !ok {
			seen[ref] = struct{}{}
			refs = append(refs, ref)
		}
	}
	for _, c := range candidates {
		add(c.workspaceID, c.hostID, models.InventoryBlockKindPackages, c.pkgDigest)
		add(c.workspaceID, c.hostID, models.InventoryBlockKindContainerPackage, c.cpkgDigest)
	}
	for _, ref := range refs {
		if _, err := conn.ExecContext(ctx, inventoryBlockGCDeleteQuery(ref.kind), ref.workspaceID, ref.hostID, ref.kind, ref.digest); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) pruneSnapshots(ctx context.Context, cutoff time.Time) (int64, error) {
	const maxRowsPerBatch = 500
	stamp := formatTime(cutoff)
	var total int64
	var cursorCreatedAt string
	var cursorRowID int64
	hasCursor := false
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		var deleted int64
		var batchBytes int64
		var nextCreatedAt string
		var nextRowID int64
		err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
			budget := s.snapshotPruneByteBudget.Load()
			var candidates []snapshotPruneCandidate
			seenBlocks := map[inventoryBlockKey]struct{}{}
			budgetHit := false
			collect := func(query string, args ...any) error {
				rows, err := conn.QueryContext(ctx, query, args...)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var candidate snapshotPruneCandidate
					var size int64
					if err := rows.Scan(&candidate.rowid, &candidate.createdAt, &size, &candidate.workspaceID, &candidate.hostID, &candidate.pkgDigest, &candidate.cpkgDigest, &candidate.pkgBlockBytes, &candidate.cpkgBlockBytes); err != nil {
						return err
					}
					pkgKey := inventoryBlockKey{workspaceID: candidate.workspaceID, hostID: candidate.hostID, kind: models.InventoryBlockKindPackages, digest: candidate.pkgDigest}
					cpkgKey := inventoryBlockKey{workspaceID: candidate.workspaceID, hostID: candidate.hostID, kind: models.InventoryBlockKindContainerPackage, digest: candidate.cpkgDigest}
					rowBytes := size
					if candidate.pkgDigest != "" {
						if _, ok := seenBlocks[pkgKey]; !ok {
							rowBytes += candidate.pkgBlockBytes
						}
					}
					if candidate.cpkgDigest != "" {
						if _, ok := seenBlocks[cpkgKey]; !ok {
							rowBytes += candidate.cpkgBlockBytes
						}
					}
					if len(candidates) > 0 && batchBytes+rowBytes > budget {
						budgetHit = true
						break
					}
					candidates = append(candidates, candidate)
					if candidate.pkgDigest != "" {
						seenBlocks[pkgKey] = struct{}{}
					}
					if candidate.cpkgDigest != "" {
						seenBlocks[cpkgKey] = struct{}{}
					}
					batchBytes += rowBytes
					nextCreatedAt = candidate.createdAt
					nextRowID = candidate.rowid
					if len(candidates) >= maxRowsPerBatch {
						budgetHit = true
						break
					}
				}
				return rows.Err()
			}
			if !hasCursor {
				if err := collect(snapshotPruneCandidateQuery, stamp, maxRowsPerBatch); err != nil {
					return err
				}
			} else {
				if err := collect(snapshotPruneCandidateSameTimeQuery, cursorCreatedAt, cursorRowID, maxRowsPerBatch); err != nil {
					return err
				}
				if !budgetHit && len(candidates) < maxRowsPerBatch {
					if err := collect(snapshotPruneCandidateAfterTimeQuery, cursorCreatedAt, stamp, maxRowsPerBatch-len(candidates)); err != nil {
						return err
					}
				}
			}
			if len(candidates) == 0 {
				return nil
			}
			placeholders := make([]string, len(candidates))
			args := make([]any, len(candidates))
			for i, candidate := range candidates {
				placeholders[i] = "?"
				args[i] = candidate.rowid
			}
			res, err := conn.ExecContext(ctx, `DELETE FROM snapshots WHERE rowid IN (`+strings.Join(placeholders, ",")+`)`, args...)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if err := pruneDeletedInventoryBlocks(ctx, conn, candidates); err != nil {
				return err
			}
			deleted = n
			return nil
		})
		if err != nil {
			return total, wrapBusyError(err)
		}
		if deleted == 0 {
			return total, nil
		}
		if s.onPruneBatch != nil {
			s.onPruneBatch(deleted, batchBytes)
		}
		cursorCreatedAt = nextCreatedAt
		cursorRowID = nextRowID
		hasCursor = true
		total += deleted
		runtime.Gosched()
	}
}

func (s *SQLiteStore) pruneChunks(ctx context.Context, cutoff time.Time, statements ...string) (int64, error) {
	stamp := formatTime(cutoff)
	var total int64
	for _, statement := range statements {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			res, err := s.db.ExecContext(ctx, statement, stamp)
			if err != nil {
				return total, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return total, err
			}
			total += n
			if n < 500 {
				break
			}
			runtime.Gosched()
		}
	}
	return total, nil
}

const summaryAssignments = `has_collector_gap=?,runtime_events_dropped=?,runtime_delivery_dropped=?,exposed_port_count=?,latest_collected_at=?,surface_json=?`

func snapshotSummary(snap models.Snapshot) store.HostSnapshotSummary {
	facts := snap.Facts
	summary := store.HostSnapshotSummary{HostID: snap.HostID, LatestCollectedAt: snap.CollectedAt, HasCollectorGap: store.HasCollectorGap(facts)}
	if r := facts.RuntimeSensor; r != nil {
		summary.RuntimeEventsDropped = r.EventsDropped
		summary.RuntimeDeliveryDropped = r.DeliveryDropped
	}
	for _, entry := range analyzer.ComputeAttackSurface(models.Host{}, snap, nil) {
		if entry.Public && entry.FirewallStatus != analyzer.FirewallStatusBlocked {
			summary.ExposedPortCount++
		}
	}
	type container struct {
		ID    string                     `json:"id"`
		Name  string                     `json:"name"`
		Image string                     `json:"image"`
		Ports []models.DockerPortBinding `json:"ports"`
	}
	containers := make([]container, len(facts.Docker.Containers))
	for i, c := range facts.Docker.Containers {
		containers[i] = container{c.ID, c.Name, c.Image, c.Ports}
	}
	reports := make(map[string]models.CollectorReport, 4)
	for _, name := range []string{"host", "ports", "firewall", "stale_libraries"} {
		if report, ok := facts.RawCollectorReport(name); ok {
			reports[name] = report
		}
	}
	var processes []models.ProcessInfo
	for _, p := range facts.Processes {
		if p.InContainerNS && p.PID > 0 {
			processes = append(processes, models.ProcessInfo{PID: p.PID, InContainerNS: true, NamespaceObserved: p.NamespaceObserved})
		}
	}
	summary.SurfaceJSON = encodeJSON(map[string]any{
		"created_at": snap.CreatedAt, "evidence_schema_version": facts.EvidenceSchemaVersion, "collector_reports": reports,
		"host":  map[string]any{"hostname": facts.Host.Hostname, "ips": facts.Host.IPs},
		"ports": facts.Ports, "firewall": facts.Firewall, "docker": map[string]any{"containers": containers},
		"stale_libraries": facts.StaleLibraries, "processes": processes,
	})
	return summary
}

type snapshotProjectionRow struct {
	version         int
	collectionMode  string
	nodeReportsJSON string
	runtimeJSON     string
	fimJSON         string
	complianceJSON  string
	cryptoJSON      string
	processesJSON   string
}

type snapshotRuntimeProjection struct {
	RuntimeSensor *models.RuntimeSensorStatus `json:"runtime_sensor,omitempty"`
}

type snapshotFIMProjection struct {
	FIM []models.FIMEntry `json:"fim,omitempty"`
}

type snapshotComplianceProjection struct {
	SnapshotMode     string                            `json:"snapshot_mode"`
	Compliance       *models.CompliancePosture         `json:"compliance"`
	Collectors       []models.CollectorStatus          `json:"collectors"`
	CollectorReports map[string]models.CollectorReport `json:"collector_reports"`
}

type snapshotCryptoProjection struct {
	SnapshotMode     string                            `json:"snapshot_mode"`
	Compliance       *models.CompliancePosture         `json:"compliance"`
	SSHPresent       bool                              `json:"ssh_present"`
	TLSCerts         []models.TLSCertInfo              `json:"tls_certs"`
	CryptoPackages   []models.PackageInfo              `json:"crypto_packages"`
	Collectors       []models.CollectorStatus          `json:"collectors"`
	CollectorReports map[string]models.CollectorReport `json:"collector_reports"`
}

type snapshotProcessesProjection struct {
	Hostname  string               `json:"hostname"`
	Processes []models.ProcessInfo `json:"processes"`
}

func buildSnapshotProjection(snap models.Snapshot) snapshotProjectionRow {
	facts := snap.Facts
	nodeReports := ""
	if facts.CollectionMode == models.CollectionModeNodePosture {
		if facts.CollectorReports == nil {
			nodeReports = "{}"
		} else {
			nodeReports = encodeJSON(facts.CollectorReports)
		}
	}
	return snapshotProjectionRow{
		version:         store.CurrentSnapshotProjectionVersion,
		collectionMode:  facts.CollectionMode,
		nodeReportsJSON: nodeReports,
		runtimeJSON:     encodeJSON(snapshotRuntimeProjection{RuntimeSensor: facts.RuntimeSensor}),
		fimJSON:         encodeJSON(snapshotFIMProjection{FIM: facts.FIM}),
		complianceJSON: encodeJSON(snapshotComplianceProjection{
			SnapshotMode:     facts.SnapshotMode,
			Compliance:       facts.Compliance,
			Collectors:       facts.Collectors,
			CollectorReports: facts.CollectorReports,
		}),
		cryptoJSON: encodeJSON(snapshotCryptoProjection{
			SnapshotMode:     facts.SnapshotMode,
			Compliance:       facts.Compliance,
			SSHPresent:       facts.SSH.Present,
			TLSCerts:         facts.TLSCerts,
			CryptoPackages:   filterCryptoLibraryPackages(facts.Packages),
			Collectors:       facts.Collectors,
			CollectorReports: facts.CollectorReports,
		}),
		processesJSON: encodeJSON(snapshotProcessesProjection{
			Hostname:  facts.Host.Hostname,
			Processes: facts.Processes,
		}),
	}
}

func filterCryptoLibraryPackages(packages []models.PackageInfo) []models.PackageInfo {
	out := []models.PackageInfo{}
	for _, pkg := range packages {
		if isCryptoLibraryPackageName(strings.ToLower(strings.TrimSpace(pkg.Name))) {
			out = append(out, models.PackageInfo{Name: pkg.Name, Version: pkg.Version})
		}
	}
	return out
}

func isCryptoLibraryPackageName(name string) bool {
	switch name {
	case "openssl", "openssl-libs", "openssl3", "libssl3", "libssl3t64",
		"libssl1.1", "libssl1.0.0", "libssl1.0.2", "libcrypto3", "libcrypto1.1",
		"libopenssl3", "libopenssl1_1", "go", "golang", "golang-go", "golang-bin":
		return true
	}
	rest, ok := strings.CutPrefix(name, "golang-")
	if !ok {
		return false
	}
	rest, ok = trimLeadingDigits(rest)
	if !ok || rest == "" || rest[0] != '.' {
		return false
	}
	rest, ok = trimLeadingDigits(rest[1:])
	if !ok {
		return false
	}
	return rest == "" || rest == "-go"
}

func trimLeadingDigits(s string) (string, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		if i >= 9 {
			return s, false
		}
		i++
	}
	if i == 0 {
		return s, false
	}
	return s[i:], true
}

func upsertSnapshotProjection(ctx context.Context, q execer, workspaceID, hostID, snapshotID string, collectedAt time.Time, proj snapshotProjectionRow) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO host_snapshot_projections(host_id, workspace_id, snapshot_id, collected_at, projection_version, collection_mode, node_reports_json, runtime_json, fim_json, compliance_json, crypto_json, processes_json)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(host_id) DO UPDATE SET
			workspace_id = excluded.workspace_id,
			snapshot_id = excluded.snapshot_id,
			collected_at = excluded.collected_at,
			projection_version = excluded.projection_version,
			collection_mode = excluded.collection_mode,
			node_reports_json = excluded.node_reports_json,
			runtime_json = excluded.runtime_json,
			fim_json = excluded.fim_json,
			compliance_json = excluded.compliance_json,
			crypto_json = excluded.crypto_json,
			processes_json = excluded.processes_json`,
		hostID, workspaceID, snapshotID, formatTime(collectedAt), proj.version, proj.collectionMode,
		proj.nodeReportsJSON, proj.runtimeJSON, proj.fimJSON, proj.complianceJSON, proj.cryptoJSON, proj.processesJSON)
	return err
}

func snapshotProjectionColumn(kind store.SnapshotProjectionKind) (string, bool) {
	switch kind {
	case store.SnapshotProjectionRuntime:
		return "runtime_json", true
	case store.SnapshotProjectionFIM:
		return "fim_json", true
	case store.SnapshotProjectionCompliance:
		return "compliance_json", true
	case store.SnapshotProjectionCrypto:
		return "crypto_json", true
	case store.SnapshotProjectionProcesses:
		return "processes_json", true
	}
	return "", false
}

func decodeSnapshotProjection(kind store.SnapshotProjectionKind, hostID, workspaceID, snapshotID, collectedAt, raw string) (*models.Snapshot, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	snap := &models.Snapshot{
		ID:          snapshotID,
		WorkspaceID: workspaceID,
		HostID:      hostID,
		CollectedAt: parseTime(collectedAt),
	}
	switch kind {
	case store.SnapshotProjectionRuntime:
		var payload snapshotRuntimeProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.RuntimeSensor = payload.RuntimeSensor
	case store.SnapshotProjectionFIM:
		var payload snapshotFIMProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.FIM = payload.FIM
	case store.SnapshotProjectionCompliance:
		var payload snapshotComplianceProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.SnapshotMode = payload.SnapshotMode
		snap.Facts.Compliance = payload.Compliance
		snap.Facts.Collectors = payload.Collectors
		snap.Facts.CollectorReports = payload.CollectorReports
	case store.SnapshotProjectionCrypto:
		var payload snapshotCryptoProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.SnapshotMode = payload.SnapshotMode
		snap.Facts.Compliance = payload.Compliance
		snap.Facts.SSH.Present = payload.SSHPresent
		snap.Facts.TLSCerts = payload.TLSCerts
		snap.Facts.Packages = payload.CryptoPackages
		snap.Facts.Collectors = payload.Collectors
		snap.Facts.CollectorReports = payload.CollectorReports
	case store.SnapshotProjectionProcesses:
		var payload snapshotProcessesProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.Host.Hostname = payload.Hostname
		snap.Facts.Processes = payload.Processes
	default:
		return nil, false
	}
	normalizeFacts(&snap.Facts)
	return snap, true
}

func (s *SQLiteStore) GetHostSnapshotSummaries(ctx context.Context, workspaceID string, hostIDs []string, includeSurface bool) (map[string]store.HostSnapshotSummary, error) {
	out := map[string]store.HostSnapshotSummary{}
	query := `SELECT id,has_collector_gap,runtime_events_dropped,runtime_delivery_dropped,exposed_port_count,latest_collected_at,'' FROM hosts WHERE workspace_id=? AND latest_collected_at <> ''`
	if includeSurface {
		query = `SELECT id,has_collector_gap,runtime_events_dropped,runtime_delivery_dropped,exposed_port_count,latest_collected_at,surface_json FROM hosts WHERE workspace_id=? AND latest_collected_at <> ''`
	}
	err := forHostBatches(hostIDs, "id", func(filter string, args []any) error {
		rows, err := s.reader().QueryContext(ctx, query+filter, append([]any{workspaceID}, args...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x store.HostSnapshotSummary
			var collected string
			if err := rows.Scan(&x.HostID, &x.HasCollectorGap, &x.RuntimeEventsDropped, &x.RuntimeDeliveryDropped, &x.ExposedPortCount, &collected, &x.SurfaceJSON); err != nil {
				return err
			}
			x.LatestCollectedAt = parseTime(collected)
			out[x.HostID] = x
		}
		return rows.Err()
	})
	return out, err
}

func (s *SQLiteStore) GetLatestSnapshotProjections(ctx context.Context, workspaceID string, hostIDs []string, kind store.SnapshotProjectionKind) (map[string]*models.Snapshot, error) {
	column, ok := snapshotProjectionColumn(kind)
	if !ok {
		return s.GetLatestSnapshots(ctx, workspaceID, hostIDs)
	}
	out := map[string]*models.Snapshot{}
	var missing []string
	query := `SELECT h.id,
		COALESCE(
			(SELECT s1.id FROM snapshots s1 WHERE h.latest_snapshot_id <> '' AND s1.id = h.latest_snapshot_id AND s1.workspace_id = h.workspace_id AND s1.host_id = h.id),
			(SELECT s2.id FROM snapshots s2 WHERE s2.workspace_id = h.workspace_id AND s2.host_id = h.id ORDER BY s2.collected_at DESC, s2.created_at DESC, s2.id DESC LIMIT 1),
			''
		),
		COALESCE(p.snapshot_id, ''),
		COALESCE(p.collected_at, ''),
		COALESCE(p.projection_version, 0),
		COALESCE(p.` + column + `, '')
	 FROM hosts h
	 LEFT JOIN host_snapshot_projections p ON p.host_id = h.id AND p.workspace_id = h.workspace_id
	 WHERE h.workspace_id = ?`
	err := forHostBatches(hostIDs, "h.id", func(filter string, args []any) error {
		rows, err := s.reader().QueryContext(ctx, query+filter, append([]any{workspaceID}, args...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var hostID, expectedSnapID, projSnapID, projCollectedAt, raw string
			var projVersion int
			if err := rows.Scan(&hostID, &expectedSnapID, &projSnapID, &projCollectedAt, &projVersion, &raw); err != nil {
				return err
			}
			if expectedSnapID == "" {
				continue
			}
			if projSnapID == expectedSnapID && projVersion == store.CurrentSnapshotProjectionVersion && raw != "" {
				if snap, ok := decodeSnapshotProjection(kind, hostID, workspaceID, expectedSnapID, projCollectedAt, raw); ok {
					out[hostID] = snap
					continue
				}
			}
			missing = append(missing, hostID)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		fallback, err := s.GetLatestSnapshots(ctx, workspaceID, missing)
		if err != nil {
			return nil, err
		}
		for hostID, snap := range fallback {
			out[hostID] = snap
		}
	}
	return out, nil
}

func (s *SQLiteStore) GetDBStats(ctx context.Context) (store.DBStats, error) {
	var stats store.DBStats
	if err := s.reader().QueryRowContext(ctx, `PRAGMA page_count`).Scan(&stats.PageCount); err != nil {
		return stats, err
	}
	if err := s.reader().QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&stats.FreelistCount); err != nil {
		return stats, err
	}
	if err := s.reader().QueryRowContext(ctx, `PRAGMA page_size`).Scan(&stats.PageSize); err != nil {
		return stats, err
	}
	if s.dbPath != "" {
		info, err := os.Stat(s.dbPath + "-wal")
		switch {
		case err == nil:
			stats.WALBytes = info.Size()
		case !errors.Is(err, os.ErrNotExist):
			return stats, err
		}
	}
	return stats, nil
}

func (s *SQLiteStore) CreateSnapshot(ctx context.Context, snap models.Snapshot) error {
	if snap.ID == "" {
		snap.ID = id.New("snap")
	}
	if snap.CreatedAt.IsZero() {
		snap.CreatedAt = time.Now().UTC()
	}
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = snap.CreatedAt
	}
	normalizeFacts(&snap.Facts)
	encoded, err := encodeSnapshotForStorage(snap.Facts)
	if err != nil {
		return err
	}
	summary := snapshotSummary(snap)
	projection := buildSnapshotProjection(snap)
	inv := prepareHostInventory(snap.Facts.Host.Hostname, snap.Facts)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var hostname, latestSnapshotID, latestCollectedAt string
	if err := tx.QueryRowContext(ctx,
		`SELECT hostname, latest_snapshot_id, latest_collected_at FROM hosts WHERE workspace_id = ? AND id = ?`, snap.WorkspaceID, snap.HostID).Scan(&hostname, &latestSnapshotID, &latestCollectedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return err
	}
	if snap.Facts.Host.Hostname != "" {
		hostname = snap.Facts.Host.Hostname
	}

	if err := upsertSnapshotInventoryBlocks(ctx, tx, snap.WorkspaceID, snap.HostID, encoded); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json, facts_encoding, facts_blob, facts_raw_len, facts_sha256, pkg_block_digest, container_pkg_block_digest)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.ID, snap.WorkspaceID, snap.HostID, formatTime(snap.CollectedAt), formatTime(snap.CreatedAt),
		encoded.factsJSON, encoded.encoding, encoded.blob, encoded.rawLen, encoded.sum, encoded.pkgBlockDigest, encoded.containerPkgBlockDigest); err != nil {
		return mapConflict(err)
	}

	collected := formatTime(summary.LatestCollectedAt)
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET `+summaryAssignments+` WHERE workspace_id=? AND id=? AND (latest_collected_at='' OR ? >= latest_collected_at OR latest_snapshot_id=?)`, summary.HasCollectorGap, summary.RuntimeEventsDropped, summary.RuntimeDeliveryDropped, summary.ExposedPortCount, collected, summary.SurfaceJSON, snap.WorkspaceID, snap.HostID, collected, snap.ID); err != nil {
		return err
	}
	if latestSnapshotID == snap.ID || (latestSnapshotID == "" && (latestCollectedAt == "" || collected >= latestCollectedAt)) {
		if err := upsertSnapshotProjection(ctx, tx, snap.WorkspaceID, snap.HostID, snap.ID, snap.CollectedAt, projection); err != nil {
			return err
		}
	}
	if err := replaceHostInventoryTx(ctx, tx, snap.WorkspaceID, snap.HostID, hostname, inv, snap.CollectedAt); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetSnapshot(ctx context.Context, workspaceID, snapshotID string) (*models.Snapshot, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+snapshotJoinColumns+` FROM snapshots s`+snapshotBlockJoins+` WHERE s.workspace_id = ? AND s.id = ?`, workspaceID, snapshotID)
	snap, err := scanSnapshotWithBlocks(row, nil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &snap, nil
}

func (s *SQLiteStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	out, _, err := s.getLatestSnapshotsWithCache(ctx, workspaceID, hostIDs)
	return out, err
}

func (s *SQLiteStore) getLatestSnapshotsWithCache(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, *latestSnapshotInventoryCache, error) {
	out := map[string]*models.Snapshot{}
	cache := newLatestSnapshotInventoryCache()
	tx, err := s.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	const query = `SELECT ` + snapshotJoinColumns + `
 FROM hosts h JOIN snapshots s ON s.workspace_id=h.workspace_id AND s.host_id=h.id
 AND s.id=COALESCE(
  (SELECT s1.id FROM snapshots s1 WHERE h.latest_snapshot_id <> '' AND s1.id=h.latest_snapshot_id AND s1.workspace_id=h.workspace_id AND s1.host_id=h.id),
  (SELECT s2.id FROM snapshots s2 WHERE s2.workspace_id=h.workspace_id AND s2.host_id=h.id ORDER BY s2.collected_at DESC,s2.created_at DESC,s2.id DESC LIMIT 1)
 )` + snapshotBlockJoins + `
 WHERE h.workspace_id = ?`
	err = forHostBatches(hostIDs, "h.id", func(filter string, args []any) error {
		rows, err := tx.QueryContext(ctx, query+filter, append([]any{workspaceID}, args...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			snap, err := scanSnapshotWithBlocks(rows, cache)
			if err != nil {
				return err
			}
			out[snap.HostID] = &snap
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, err
	}
	return out, cache, nil
}

func (s *SQLiteStore) GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+snapshotJoinColumns+`
 FROM hosts h JOIN snapshots s ON s.workspace_id=h.workspace_id AND s.host_id=h.id
 AND s.id=COALESCE(
  (SELECT s1.id FROM snapshots s1 WHERE h.latest_snapshot_id <> '' AND s1.id=h.latest_snapshot_id AND s1.workspace_id=h.workspace_id AND s1.host_id=h.id),
  (SELECT s2.id FROM snapshots s2 WHERE s2.workspace_id=h.workspace_id AND s2.host_id=h.id ORDER BY s2.collected_at DESC,s2.created_at DESC,s2.id DESC LIMIT 1)
 )`+snapshotBlockJoins+`
 WHERE h.workspace_id = ? AND h.id = ?`,
		workspaceID, hostID)
	snap, err := scanSnapshotWithBlocks(row, nil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &snap, nil
}

func (s *SQLiteStore) ListHostSnapshots(ctx context.Context, workspaceID, hostID string, limit int) ([]models.Snapshot, error) {
	tx, err := s.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	query := `SELECT ` + storedSnapshotColumns + ` FROM snapshots s WHERE s.workspace_id = ? AND s.host_id = ? ORDER BY s.collected_at DESC, s.created_at DESC`
	args := []any{workspaceID, hostID}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	stored, err := queryStoredSnapshots(ctx, tx, query, args...)
	if err != nil {
		return nil, err
	}
	return loadStoredSnapshots(ctx, tx, workspaceID, stored)
}

func (s *SQLiteStore) GetLatestSnapshotWithInlineRecovery(ctx context.Context, workspaceID, hostID string, recovery store.InlineSnapshotRecovery) (*models.Snapshot, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+snapshotJoinColumns+`
 FROM hosts h JOIN snapshots s ON s.workspace_id=h.workspace_id AND s.host_id=h.id
 AND s.id=COALESCE(
  (SELECT s1.id FROM snapshots s1 WHERE h.latest_snapshot_id <> '' AND s1.id=h.latest_snapshot_id AND s1.workspace_id=h.workspace_id AND s1.host_id=h.id),
  (SELECT s2.id FROM snapshots s2 WHERE s2.workspace_id=h.workspace_id AND s2.host_id=h.id ORDER BY s2.collected_at DESC,s2.created_at DESC,s2.id DESC LIMIT 1)
 )`+snapshotBlockJoins+`
 WHERE h.workspace_id = ? AND h.id = ?`,
		workspaceID, hostID)
	stored, pkgBlock, cpkgBlock, err := scanStoredSnapshotWithBlocks(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	facts, err := decodeSnapshotFactsFromBlocks(stored.fields, pkgBlock, cpkgBlock, nil)
	if err == nil {
		snap := stored.model(facts)
		return &snap, nil
	}
	if stored.fields.factsEncoding != snapshotEncodingZlibV1 {
		return nil, err
	}
	facts, err = recoverSnapshotFactsWithInlineInventory(stored.fields, pkgBlock, cpkgBlock, recovery)
	if err != nil {
		return nil, err
	}
	snap := stored.model(facts)
	return &snap, nil
}

func (s *SQLiteStore) GetSnapshotInventoryPackages(ctx context.Context, workspaceID, hostID, digest string) ([]models.PackageInfo, error) {
	return decodeInventoryBlock(ctx, s.reader(), workspaceID, hostID, models.InventoryBlockKindPackages, digest, decodePackagesBlock)
}

func (s *SQLiteStore) GetSnapshotInventoryContainerPackages(ctx context.Context, workspaceID, hostID, digest string) ([]models.ContainerPackageInfo, error) {
	return decodeInventoryBlock(ctx, s.reader(), workspaceID, hostID, models.InventoryBlockKindContainerPackage, digest, decodeContainerPackagesBlock)
}

func (s *SQLiteStore) ReplaceHostFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error) {
	return s.syncHostFindings(ctx, workspaceID, hostID, findings, now, true)
}

func (s *SQLiteStore) UpsertFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error) {
	if len(findings) == 0 {
		return []models.Finding{}, nil
	}
	return s.syncHostFindings(ctx, workspaceID, hostID, findings, now, false)
}

func patchResolvedFindingsEvidenceTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string, patches map[string]map[string]any) error {
	if len(patches) == 0 {
		return nil
	}
	for fp, patch := range patches {
		if fp == "" || len(patch) == 0 {
			continue
		}
		var raw string
		err := tx.QueryRowContext(ctx,
			`SELECT evidence_json FROM findings WHERE workspace_id = ? AND host_id = ? AND fingerprint = ? AND status = ?`,
			workspaceID, hostID, fp, string(models.FindingStatusResolved),
		).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		ev := map[string]any{}
		if strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &ev)
		}
		updated := false
		for k, v := range patch {
			if existing, exists := ev[k]; !exists || existing == nil || existing == "" {
				ev[k] = v
				updated = true
			}
		}
		if !updated {
			continue
		}
		encoded, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE findings SET evidence_json = ? WHERE workspace_id = ? AND host_id = ? AND fingerprint = ? AND status = ?`,
			string(encoded), workspaceID, hostID, fp, string(models.FindingStatusResolved),
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) syncHostFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time, resolveMissing bool) ([]models.Finding, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	out, emitted, err := syncHostFindingsWithSignalsTx(ctx, tx, workspaceID, hostID, findings, now, resolveMissing)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.notifySignals(emitted)
	return out, nil
}

func syncHostFindingsTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string, findings []models.Finding, now time.Time, resolveMissing bool) ([]models.Finding, error) {
	out, _, err := syncHostFindingsWithSignalsTx(ctx, tx, workspaceID, hostID, findings, now, resolveMissing)
	return out, err
}

func syncHostFindingsWithSignalsTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string, findings []models.Finding, now time.Time, resolveMissing bool) ([]models.Finding, []store.SignalNotification, error) {
	return syncHostFindingsWithSignalsCategoryTx(ctx, tx, workspaceID, hostID, findings, now, resolveMissing, true, "")
}

type existingFinding struct {
	id         string
	firstSeen  time.Time
	status     models.FindingStatus
	category   models.FindingCategory
	rank       int
	snapshotID string
	lastSeen   time.Time
	kev        bool
}

const existingFindingColumns = `id, fingerprint, first_seen_at, status, category, severity, snapshot_id, last_seen_at,
	CASE WHEN category = 'cve' THEN COALESCE(CAST(json_extract(evidence_json, '$.kev') AS TEXT), '') ELSE '' END`

func loadExistingFindings(ctx context.Context, tx sqlTxConn, existing map[string]existingFinding, query string, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, fingerprint, firstSeen, status, category, severity, snapshotID, lastSeen, prevKEV string
		if err := rows.Scan(&id, &fingerprint, &firstSeen, &status, &category, &severity, &snapshotID, &lastSeen, &prevKEV); err != nil {
			return err
		}
		existing[fingerprint] = existingFinding{
			id:         id,
			firstSeen:  parseTime(firstSeen),
			status:     models.FindingStatus(status),
			category:   models.FindingCategory(category),
			rank:       models.SeverityRank(models.Severity(severity)),
			snapshotID: snapshotID,
			lastSeen:   parseTime(lastSeen),
			kev:        isKEVText(prevKEV),
		}
	}
	return rows.Err()
}

func loadExistingFindingsByFingerprints(ctx context.Context, tx sqlTxConn, existing map[string]existingFinding, workspaceID, hostID string, fingerprints []string, onlyCategory models.FindingCategory) error {
	for _, chunk := range chunkStrings(fingerprints, batchLoadChunkSize) {
		query := `SELECT ` + existingFindingColumns + ` FROM findings WHERE workspace_id = ? AND host_id = ? AND fingerprint IN (` + sqlPlaceholders(len(chunk)) + `)`
		args := make([]any, 0, 3+len(chunk))
		args = append(args, workspaceID, hostID)
		for _, fp := range chunk {
			args = append(args, fp)
		}
		if onlyCategory != "" {
			query += ` AND category = ?`
			args = append(args, string(onlyCategory))
		}
		if err := loadExistingFindings(ctx, tx, existing, query, args...); err != nil {
			return err
		}
	}
	return nil
}

func syncHostFindingsWithSignalsCoreTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string, findings []models.Finding, now time.Time, resolveMissing bool, bumpCase bool) ([]models.Finding, []store.SignalNotification, error) {
	return syncHostFindingsWithSignalsCategoryTx(ctx, tx, workspaceID, hostID, findings, now, resolveMissing, bumpCase, "")
}

func syncHostFindingsWithSignalsCategoryTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string, findings []models.Finding, now time.Time, resolveMissing bool, bumpCase bool, onlyCategory models.FindingCategory) ([]models.Finding, []store.SignalNotification, error) {
	now = now.UTC()
	if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
		return nil, nil, err
	}

	findings = dedupeFindingsByFingerprint(findings)
	fingerprints := make([]string, len(findings))
	for i, f := range findings {
		fingerprints[i] = f.Fingerprint
	}
	categoryClause := ""
	var categoryArgs []any
	if onlyCategory != "" {
		categoryClause = ` AND category = ?`
		categoryArgs = []any{string(onlyCategory)}
	}
	existing := map[string]existingFinding{}
	if !resolveMissing {
		if len(fingerprints) > 0 {
			if err := loadExistingFindingsByFingerprints(ctx, tx, existing, workspaceID, hostID, fingerprints, onlyCategory); err != nil {
				return nil, nil, err
			}
		}
	} else {
		fullHostScan := false
		if len(fingerprints) >= 500 {
			var total int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM findings WHERE workspace_id = ? AND host_id = ?`+categoryClause,
				append([]any{workspaceID, hostID}, categoryArgs...)...).Scan(&total); err != nil {
				return nil, nil, err
			}
			fullHostScan = total > 0 && len(fingerprints)*2 >= total
		}
		if fullHostScan {
			if err := loadExistingFindings(ctx, tx, existing,
				`SELECT `+existingFindingColumns+` FROM findings WHERE workspace_id = ? AND host_id = ?`+categoryClause,
				append([]any{workspaceID, hostID}, categoryArgs...)...); err != nil {
				return nil, nil, err
			}
		} else {
			if err := loadExistingFindings(ctx, tx, existing,
				`SELECT `+existingFindingColumns+` FROM findings WHERE workspace_id = ? AND host_id = ? AND status IN ('open', 'suppressed')`+categoryClause,
				append([]any{workspaceID, hostID}, categoryArgs...)...); err != nil {
				return nil, nil, err
			}
			remaining := make([]string, 0, len(fingerprints))
			for _, fp := range fingerprints {
				if _, ok := existing[fp]; !ok {
					remaining = append(remaining, fp)
				}
			}
			if len(remaining) > 0 {
				if err := loadExistingFindingsByFingerprints(ctx, tx, existing, workspaceID, hostID, remaining, onlyCategory); err != nil {
					return nil, nil, err
				}
			}
		}
	}

	sups, err := loadActiveSuppressionsAdaptive(ctx, tx, workspaceID, hostID, fingerprints, now)
	if err != nil {
		return nil, nil, err
	}
	riskAcceptances, err := loadActiveRiskAcceptances(ctx, tx, workspaceID, now)
	if err != nil {
		return nil, nil, err
	}
	riskIndex := newRiskAcceptanceIndex(riskAcceptances)
	suppressionFor := suppressionMatcher(sups)

	out := make([]models.Finding, len(findings))
	incoming := make(map[string]bool, len(findings))
	var emitted map[string]int64
	for i, f := range findings {
		f.WorkspaceID = workspaceID
		f.HostID = hostID
		f.LastSeenAt = now
		f.ResolvedAt = nil
		f.Suppression = nil
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		if f.ToxicFactors == nil {
			f.ToxicFactors = []string{}
		}
		if f.CVEIDs == nil {
			f.CVEIDs = []string{}
		}
		if f.Category == models.CategoryCVE && f.KEV && !evidenceBool(f.Evidence, "kev") {
			cloned := make(map[string]any, len(f.Evidence)+1)
			for k, v := range f.Evidence {
				cloned[k] = v
			}
			cloned["kev"] = true
			f.Evidence = cloned
		}

		if ex, ok := existing[f.Fingerprint]; ok {
			f.ID = ex.id
			if ex.status == models.FindingStatusResolved {
				f.FirstSeenAt = now
			} else {
				f.FirstSeenAt = ex.firstSeen
			}
			if ex.lastSeen.After(f.LastSeenAt) {
				f.LastSeenAt = ex.lastSeen
			}
		} else {
			if f.ID == "" {
				f.ID = id.New("fnd")
			}
			f.FirstSeenAt = now
		}

		if sup, ok := suppressionFor(hostID, f.Fingerprint); ok {
			supCopy := sup
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &supCopy
		} else if sup, ok := riskAcceptanceSuppressionForFindingIndexed(riskIndex, f, now); ok {
			supCopy := sup
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &supCopy
		} else {
			f.Status = models.FindingStatusOpen
		}

		ex, existed := existing[f.Fingerprint]
		if existed {
			if err := updateFinding(ctx, tx, f, onlyCategory); err != nil {
				return nil, nil, err
			}
		} else {
			if err := insertFinding(ctx, tx, f); err != nil {
				return nil, nil, err
			}
		}
		if f.Status == models.FindingStatusOpen {
			if kind, change, ok := classifyFindingSignal(f, existed, ex.status, ex.rank, ex.snapshotID, ex.lastSeen, ex.kev, now); ok {
				seq, err := emitSignalTx(ctx, tx, workspaceID, kind, hostID, f, change, now)
				if err != nil {
					return nil, nil, err
				}
				if seq > 0 {
					if emitted == nil {
						emitted = map[string]int64{}
					}
					if seq > emitted[kind] {
						emitted[kind] = seq
					}
				}
			}
		}
		out[i] = f
		incoming[f.Fingerprint] = true
	}

	if resolveMissing {
		for fingerprint, ex := range existing {
			if incoming[fingerprint] || ex.category == models.CategoryLogs || ex.category == models.CategoryRuntime {
				continue
			}
			if ex.status != models.FindingStatusOpen && ex.status != models.FindingStatusSuppressed {
				continue
			}
			query := `UPDATE findings SET status = ?, resolved_at = ? WHERE workspace_id = ? AND host_id = ? AND fingerprint = ?`
			args := []any{string(models.FindingStatusResolved), formatTime(now), workspaceID, hostID, fingerprint}
			if onlyCategory != "" {
				query += ` AND category = ?`
				args = append(args, string(onlyCategory))
			}
			if _, err := tx.ExecContext(ctx, query, args...); err != nil {
				return nil, nil, err
			}
		}
	}
	if bumpCase {
		if _, err := tx.ExecContext(ctx,
			`UPDATE hosts SET case_generation = case_generation + 1, case_pending = 1, verification_snapshot_id = '', verification_case_gen = 0 WHERE workspace_id = ? AND id = ?`,
			workspaceID, hostID); err != nil {
			return nil, nil, err
		}
	}
	var notifications []store.SignalNotification
	if len(emitted) > 0 {
		kinds := make([]string, 0, len(emitted))
		for kind := range emitted {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		notifications = make([]store.SignalNotification, 0, len(kinds))
		for _, kind := range kinds {
			notifications = append(notifications, store.SignalNotification{WorkspaceID: workspaceID, Kind: kind, HeadSeq: emitted[kind]})
		}
	}
	return out, notifications, nil
}

func (s *SQLiteStore) CommitHostComplianceIfRevision(ctx context.Context, workspaceID, hostID string, expectedRevision int64, findings []models.Finding, now time.Time) ([]models.Finding, *models.Host, error) {
	for _, f := range findings {
		if f.Category != models.CategoryCompliance {
			return nil, nil, fmt.Errorf("compliance commit rejects category %q", f.Category)
		}
	}
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID)
	current, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, store.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if current.Revision != expectedRevision {
		return nil, nil, store.ErrStaleRevision
	}
	if err := attachSingleHostTagSources(ctx, tx, &current); err != nil {
		return nil, nil, err
	}
	persisted, notifications, err := syncHostFindingsWithSignalsCategoryTx(ctx, tx, workspaceID, hostID, findings, now, true, false, models.CategoryCompliance)
	if err != nil {
		return nil, nil, err
	}
	all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, nil, err
	}
	counts := analyzer.CountOpenFindings(all)
	postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, current.LatestSnapshotID)
	if err != nil {
		return nil, nil, err
	}
	score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
	if _, err := tx.ExecContext(ctx,
		`UPDATE hosts SET posture_score = ?, finding_counts_json = ?, case_generation = case_generation + 1, case_pending = 1, verification_snapshot_id = '', verification_case_gen = 0 WHERE workspace_id = ? AND id = ?`,
		score, encodeJSON(counts), workspaceID, hostID); err != nil {
		return nil, nil, err
	}
	current.PostureScore = score
	current.FindingCounts = counts
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	s.notifySignals(notifications)
	return persisted, &current, nil
}

func listFindingsWhereOrder(workspaceID string, filter store.FindingFilter) (string, []any) {
	where, args := findingWhere(workspaceID, filter)
	orderBy := ` ORDER BY f.severity_rank DESC, f.last_seen_at DESC`
	if filter.HostID != "" || len(filter.HostIDs) == 1 {
		orderBy = ` ORDER BY +f.severity_rank DESC, +f.last_seen_at DESC`
	}
	return where + orderBy, args
}

func (s *SQLiteStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	if filter.Status != models.FindingStatusResolved {
		if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
			return nil, err
		}
	}
	whereOrder, args := listFindingsWhereOrder(workspaceID, filter)
	return s.queryFindings(ctx, workspaceID, whereOrder, args, filter.Limit)
}

func findingWhere(workspaceID string, filter store.FindingFilter) (string, []any) {
	query := ` WHERE f.workspace_id = ?`
	args := []any{workspaceID}

	if filter.HostID != "" {
		query += ` AND f.host_id = ?`
		args = append(args, filter.HostID)
	}
	if len(filter.HostIDs) > 0 {
		if filter.HostID == "" && len(filter.HostIDs) == 1 {
			query += ` AND f.host_id = ?`
			args = append(args, filter.HostIDs[0])
		} else if len(filter.HostIDs) > 500 {
			query += ` AND f.host_id IN (SELECT value FROM json_each(?))`
			args = append(args, encodeJSON(filter.HostIDs))
		} else {
			placeholders := make([]string, len(filter.HostIDs))
			for i, hid := range filter.HostIDs {
				placeholders[i] = "?"
				args = append(args, hid)
			}
			query += ` AND f.host_id IN (` + strings.Join(placeholders, ",") + `)`
		}
	}
	if filter.RuleID != "" {
		query += ` AND f.rule_id = ?`
		args = append(args, filter.RuleID)
	}
	if len(filter.Fingerprints) > 0 {
		if len(filter.Fingerprints) == 1 {
			query += ` AND f.fingerprint = ?`
			args = append(args, filter.Fingerprints[0])
		} else if len(filter.Fingerprints) > 500 {
			query += ` AND f.fingerprint IN (SELECT value FROM json_each(?))`
			args = append(args, encodeJSON(filter.Fingerprints))
		} else {
			placeholders := make([]string, len(filter.Fingerprints))
			for i, fp := range filter.Fingerprints {
				placeholders[i] = "?"
				args = append(args, fp)
			}
			query += ` AND f.fingerprint IN (` + strings.Join(placeholders, ",") + `)`
		}
	}
	if filter.Severity != "" {
		query += ` AND f.severity = ?`
		args = append(args, string(filter.Severity))
	}
	if filter.Status != "" {
		query += ` AND f.status = ?`
		args = append(args, string(filter.Status))
	}
	if filter.ExcludeStatus != "" {
		query += ` AND f.status <> ?`
		args = append(args, string(filter.ExcludeStatus))
	}
	if filter.Category != "" {
		query += ` AND f.category = ?`
		args = append(args, string(filter.Category))
	}
	if len(filter.Categories) > 0 {
		placeholders := make([]string, len(filter.Categories))
		for i, cat := range filter.Categories {
			placeholders[i] = "?"
			args = append(args, string(cat))
		}
		query += ` AND f.category IN (` + strings.Join(placeholders, ",") + `)`
	}
	if filter.Query != "" {
		q := strings.ToLower(filter.Query)
		query += ` AND (instr(lower(f.id), ?) > 0 OR instr(lower(f.title), ?) > 0 OR instr(lower(f.description), ?) > 0 OR instr(lower(f.rule_id), ?) > 0 OR instr(lower(f.service), ?) > 0 OR instr(lower(f.fingerprint), ?) > 0 OR instr(lower(f.cve_ids_json), ?) > 0)`
		args = append(args, q, q, q, q, q, q, q)
	}
	for _, key := range sortedTagKeys(filter.Tags) {
		if value := filter.Tags[key]; value == "" {
			query += ` AND EXISTS (SELECT 1 FROM host_tags ht WHERE ht.workspace_id = f.workspace_id AND ht.host_id = f.host_id AND ht.key = ?)`
			args = append(args, key)
		} else {
			query += ` AND EXISTS (SELECT 1 FROM host_tags ht WHERE ht.workspace_id = f.workspace_id AND ht.host_id = f.host_id AND ht.key = ? AND ht.value = ?)`
			args = append(args, key, value)
		}
	}

	return query, args
}

func fleetFindingOverviewTopOrderBy(filter store.FindingFilter) string {
	if filter.HostID != "" || len(filter.HostIDs) == 1 {
		return ` ORDER BY +(f.category='toxic_combo') DESC,+f.severity_rank DESC,+f.last_seen_at DESC,f.category ASC,f.id ASC`
	}
	return ` ORDER BY (f.category='toxic_combo') DESC,f.severity_rank DESC,f.last_seen_at DESC,f.category ASC,f.id ASC`
}

func fleetFindingOverviewTopWhereOrder(workspaceID string, filter store.FindingFilter) (string, []any) {
	filter.Status = models.FindingStatusOpen
	where, args := findingWhere(workspaceID, filter)
	return where + ` AND (f.category='toxic_combo' OR f.severity_rank>=4)` + fleetFindingOverviewTopOrderBy(filter), args
}

func (s *SQLiteStore) GetFleetFindingOverview(ctx context.Context, workspaceID string, filter store.FindingFilter, topLimit int) (store.FleetFindingOverview, error) {
	var out store.FleetFindingOverview
	if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
		return out, err
	}
	filter.Status = models.FindingStatusOpen
	where, args := findingWhere(workspaceID, filter)
	c := &out.Counts
	err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE severity_rank=5),COUNT(*) FILTER (WHERE severity_rank=4),COUNT(*) FILTER (WHERE severity_rank=3),COUNT(*) FILTER (WHERE severity_rank=2),COUNT(*) FILTER (WHERE severity_rank=1),COUNT(*) FILTER (WHERE category='toxic_combo') FROM findings f`+where, args...).Scan(&c.Critical, &c.High, &c.Medium, &c.Low, &c.Info, &out.ToxicComboCount)
	if err != nil || topLimit <= 0 {
		return out, err
	}
	topWhereOrder, topArgs := fleetFindingOverviewTopWhereOrder(workspaceID, filter)
	out.TopToxicFindings, err = s.queryFindings(ctx, workspaceID, topWhereOrder, topArgs, topLimit)
	return out, err
}

func selectFindingRowsSQL(whereOrder string, limit int) string {
	query := `SELECT ` + findingColumns + `, COALESCE(h.hostname,'') FROM findings f LEFT JOIN hosts h ON h.workspace_id=f.workspace_id AND h.id=f.host_id` + whereOrder
	if limit > 0 {
		query += ` LIMIT ?`
	}
	return query
}

func (s *SQLiteStore) queryFindingRows(ctx context.Context, where string, args []any, limit int) ([]models.Finding, error) {
	query := selectFindingRowsSQL(where, limit)
	if limit > 0 {
		args = append(args, limit)
	}
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	findings := []models.Finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		findings = append(findings, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return findings, nil
}

func (s *SQLiteStore) queryFindingRowsByIDs(ctx context.Context, workspaceID string, chunk []string) ([]models.Finding, error) {
	rows, err := s.reader().QueryContext(ctx, findingsByIDsQuery, encodeJSON(chunk), workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	findings := []models.Finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

func commonFindingHostID(findings []models.Finding) string {
	hostID := ""
	for _, f := range findings {
		if f.HostID == "" {
			return ""
		}
		if hostID == "" {
			hostID = f.HostID
			continue
		}
		if f.HostID != hostID {
			return ""
		}
	}
	return hostID
}

func findingFingerprints(findings []models.Finding) []string {
	out := make([]string, len(findings))
	for i, f := range findings {
		out[i] = f.Fingerprint
	}
	return out
}

func hasUnresolvedFindings(findings []models.Finding) bool {
	for i := range findings {
		if findings[i].Status != models.FindingStatusResolved {
			return true
		}
	}
	return false
}

func (s *SQLiteStore) queryFindings(ctx context.Context, workspaceID, where string, args []any, limit int) ([]models.Finding, error) {
	findings, err := s.queryFindingRows(ctx, where, args, limit)
	if err != nil {
		return nil, err
	}
	if !hasUnresolvedFindings(findings) {
		return findings, nil
	}
	now := time.Now().UTC()
	sups, err := loadActiveSuppressionsAdaptive(ctx, s.reader(), workspaceID, commonFindingHostID(findings), findingFingerprints(findings), now)
	if err != nil {
		return nil, err
	}
	acceptances, err := loadActiveRiskAcceptances(ctx, s.reader(), workspaceID, now)
	if err != nil {
		return nil, err
	}
	attachSuppressions(findings, sups, acceptances)
	return findings, nil
}

const batchLoadChunkSize = 500

func sqlPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	return "?" + strings.Repeat(",?", n-1)
}

func normalizeBatchIDs(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func chunkStrings(items []string, size int) [][]string {
	if len(items) == 0 {
		return nil
	}
	if size <= 0 {
		size = batchLoadChunkSize
	}
	out := make([][]string, 0, (len(items)+size-1)/size)
	for start := 0; start < len(items); start += size {
		end := start + size
		if end > len(items) {
			end = len(items)
		}
		out = append(out, items[start:end])
	}
	return out
}

func (s *SQLiteStore) GetFindingsByIDs(ctx context.Context, workspaceID string, findingIDs []string) (map[string]models.Finding, error) {
	if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
		return nil, err
	}
	out := map[string]models.Finding{}
	ids := normalizeBatchIDs(findingIDs)
	if len(ids) == 0 {
		return out, nil
	}
	var findings []models.Finding
	for _, chunk := range chunkStrings(ids, batchLoadChunkSize) {
		rows, err := s.queryFindingRowsByIDs(ctx, workspaceID, chunk)
		if err != nil {
			return nil, err
		}
		findings = append(findings, rows...)
	}
	if hasUnresolvedFindings(findings) {
		now := time.Now().UTC()
		sups, err := loadActiveSuppressionsAdaptive(ctx, s.reader(), workspaceID, commonFindingHostID(findings), findingFingerprints(findings), now)
		if err != nil {
			return nil, err
		}
		acceptances, err := loadActiveRiskAcceptances(ctx, s.reader(), workspaceID, now)
		if err != nil {
			return nil, err
		}
		attachSuppressions(findings, sups, acceptances)
	}
	for _, f := range findings {
		out[f.ID] = f
	}
	return out, nil
}

func (s *SQLiteStore) GetFinding(ctx context.Context, workspaceID, findingID string) (*models.Finding, error) {
	if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
		return nil, err
	}
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+findingColumns+`, COALESCE(h.hostname, '') FROM findings f LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id WHERE f.workspace_id = ? AND f.id = ?`,
		workspaceID, findingID)
	return s.findingWithSuppression(ctx, row, workspaceID)
}

func (s *SQLiteStore) GetFindingByFingerprint(ctx context.Context, workspaceID, fingerprint string) (*models.Finding, error) {
	if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
		return nil, err
	}
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+findingColumns+`, COALESCE(h.hostname, '') FROM findings f LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id WHERE f.workspace_id = ? AND f.fingerprint = ? ORDER BY f.last_seen_at DESC LIMIT 1`,
		workspaceID, fingerprint)
	return s.findingWithSuppression(ctx, row, workspaceID)
}

func (s *SQLiteStore) RefreshHostPosture(ctx context.Context, workspaceID, hostID string) error {
	if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
	if err != nil {
		return err
	}
	counts := analyzer.CountOpenFindings(all)
	var latestSnapshotID string
	if err := tx.QueryRowContext(ctx, `SELECT latest_snapshot_id FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&latestSnapshotID); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, latestSnapshotID)
	if err != nil {
		return err
	}
	score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
	res, err := tx.ExecContext(ctx,
		`UPDATE hosts SET posture_score = ?, finding_counts_json = ? WHERE workspace_id = ? AND id = ?`,
		score, encodeJSON(counts), workspaceID, hostID)
	if err := notFoundIfEmpty(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) ResolveFinding(ctx context.Context, workspaceID, findingID string, now time.Time) (*models.Finding, *models.Host, error) {
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx,
		`SELECT `+findingColumns+`, COALESCE(h.hostname, '') FROM findings f LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id WHERE f.workspace_id = ? AND f.id = ?`,
		workspaceID, findingID)
	f, err := scanFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, store.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if f.Status != models.FindingStatusResolved {
		if _, err := tx.ExecContext(ctx,
			`UPDATE findings SET status = ?, resolved_at = ? WHERE workspace_id = ? AND id = ?`,
			string(models.FindingStatusResolved), formatTime(now), workspaceID, findingID); err != nil {
			return nil, nil, err
		}
		f.Status = models.FindingStatusResolved
		resolvedAt := now
		f.ResolvedAt = &resolvedAt
		f.Suppression = nil
		all, err := loadHostFindingsTx(ctx, tx, workspaceID, f.HostID)
		if err != nil {
			return nil, nil, err
		}
		counts := analyzer.CountOpenFindings(all)
		var latestSnapshotID string
		if err := tx.QueryRowContext(ctx, `SELECT latest_snapshot_id FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, f.HostID).Scan(&latestSnapshotID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, err
		}
		postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, latestSnapshotID)
		if err != nil {
			return nil, nil, err
		}
		score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
		if _, err := tx.ExecContext(ctx,
			`UPDATE hosts SET posture_score = ?, finding_counts_json = ?, case_generation = case_generation + 1, case_pending = 1, verification_snapshot_id = '', verification_case_gen = 0 WHERE workspace_id = ? AND id = ?`,
			score, encodeJSON(counts), workspaceID, f.HostID); err != nil {
			return nil, nil, err
		}
	}

	var host *models.Host
	hrow := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, f.HostID)
	h, err := scanHost(hrow)
	if err == nil {
		if err := attachSingleHostTagSources(ctx, tx, &h); err != nil {
			return nil, nil, err
		}
		host = &h
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return &f, host, nil
}

func (s *SQLiteStore) ResolveStaleHostFindings(ctx context.Context, workspaceID, hostID string, expectedRevision int64, snapCollectedAt time.Time, findingIDs []string, maxLastSeen time.Time, now time.Time, opts ...store.CommitAnalysisOptions) (int64, *models.Host, error) {
	if len(findingIDs) == 0 {
		return 0, nil, nil
	}
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxLastSeen = maxLastSeen.UTC()
	snapCollectedAt = snapCollectedAt.UTC()
	clock := newAnalysisClock(now, opts...)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	if err := clock.checkExpiry(); err != nil {
		return 0, nil, err
	}

	hrow := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID)
	current, err := scanHost(hrow)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	if current.Revision != expectedRevision {
		return 0, nil, store.ErrStaleRevision
	}
	if err := attachSingleHostTagSources(ctx, tx, &current); err != nil {
		return 0, nil, err
	}
	var newestCollected string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(collected_at), '') FROM snapshots WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID).Scan(&newestCollected); err != nil {
		return 0, nil, err
	}
	if newestCollected != "" && (snapCollectedAt.IsZero() || parseTime(newestCollected).After(snapCollectedAt)) {
		return 0, nil, store.ErrStaleRevision
	}

	var resolvedCount int64
	for _, fid := range findingIDs {
		res, err := tx.ExecContext(ctx,
			`UPDATE findings
			 SET status = ?, resolved_at = ?
			 WHERE workspace_id = ? AND host_id = ? AND id = ?
			   AND rule_id = ? AND category = ?
			   AND status = ? AND last_seen_at <= ?`,
			string(models.FindingStatusResolved), formatTime(now),
			workspaceID, hostID, fid,
			analyzer.RuleLogsSSHBruteforce, string(models.CategoryLogs),
			string(models.FindingStatusOpen), formatTime(maxLastSeen))
		if err != nil {
			return 0, nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, nil, err
		}
		resolvedCount += n
	}

	var host *models.Host
	if resolvedCount > 0 {
		all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
		if err != nil {
			return 0, nil, err
		}
		counts := analyzer.CountOpenFindings(all)
		postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, current.LatestSnapshotID)
		if err != nil {
			return 0, nil, err
		}
		score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
		if _, err := tx.ExecContext(ctx,
			`UPDATE hosts SET posture_score = ?, finding_counts_json = ?, case_generation = case_generation + 1, case_pending = 1, verification_snapshot_id = '', verification_case_gen = 0 WHERE workspace_id = ? AND id = ? AND revision = ?`,
			score, encodeJSON(counts), workspaceID, hostID, expectedRevision); err != nil {
			return 0, nil, err
		}
		current.PostureScore = score
		current.FindingCounts = counts
		host = &current
	}
	if err := clock.checkExpiry(); err != nil {
		return 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, err
	}
	return resolvedCount, host, nil
}

func (s *SQLiteStore) invalidateSuppressionExpiry(workspaceID string) {
	s.suppressionMu.Lock()
	s.suppressionGen++
	delete(s.suppressionNextExp, workspaceID)
	s.suppressionMu.Unlock()
}

func (s *SQLiteStore) expireStaleSuppressions(ctx context.Context, workspaceID string) error {
	now := time.Now().UTC()
	s.suppressionMu.RLock()
	next, known := s.suppressionNextExp[workspaceID]
	gen := s.suppressionGen
	s.suppressionMu.RUnlock()
	if known && (next.IsZero() || now.Before(next)) {
		return nil
	}
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		scope := newSuppressionReconcileScope()
		stamp := formatTime(now)
		supRows, err := conn.QueryContext(ctx,
			`SELECT fingerprint, host_id FROM suppressions WHERE workspace_id = ? AND expires_at IS NOT NULL AND expires_at <= ?`,
			workspaceID, stamp)
		if err != nil {
			return err
		}
		for supRows.Next() {
			var fingerprint, hostID string
			if err := supRows.Scan(&fingerprint, &hostID); err != nil {
				supRows.Close()
				return err
			}
			scope.addFingerprint(fingerprint)
			scope.addHost(hostID)
		}
		if err := supRows.Err(); err != nil {
			supRows.Close()
			return err
		}
		supRows.Close()
		accRows, err := conn.QueryContext(ctx,
			`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances
			 WHERE workspace_id = ? AND status = ? AND expires_at <= ? ORDER BY created_at ASC, id ASC`,
			workspaceID, string(models.RiskAcceptanceStatusActive), stamp)
		if err != nil {
			return err
		}
		var expired []activeRiskAcceptance
		for accRows.Next() {
			a, err := scanRiskAcceptance(accRows)
			if err != nil {
				accRows.Close()
				return err
			}
			expired = append(expired, activeRiskAcceptance{Acceptance: a})
		}
		if err := accRows.Err(); err != nil {
			accRows.Close()
			return err
		}
		accRows.Close()
		for i := range expired {
			coverages, err := loadRiskAcceptanceCoveragesQ(ctx, conn, workspaceID, expired[i].Acceptance.ID)
			if err != nil {
				return err
			}
			expired[i].Coverages = coverages
			scope.addAcceptance(expired[i])
		}
		if len(expired) > 0 {
			res, err := conn.ExecContext(ctx,
				`UPDATE risk_acceptances SET status = ?, updated_at = ? WHERE workspace_id = ? AND status = ? AND expires_at <= ?`,
				string(models.RiskAcceptanceStatusExpired), stamp, workspaceID, string(models.RiskAcceptanceStatusActive), stamp)
			if err != nil {
				return err
			}
			if _, err := res.RowsAffected(); err != nil {
				return err
			}
			for i := range expired {
				expired[i].Acceptance.Status = models.RiskAcceptanceStatusExpired
				expired[i].Acceptance.UpdatedAt = now
				eventID := "aud_ra_exp_" + expired[i].Acceptance.ID
				auditParams, err := riskAcceptanceLifecycleAuditParams(workspaceID, eventID, "risk_acceptance.expired",
					"risk acceptance expired", expired[i].Acceptance,
					map[string]string{"expires_at": formatTime(expired[i].Acceptance.ExpiresAt)}, now)
				if err != nil {
					return err
				}
				if _, err := appendGovernanceAuditConn(ctx, conn, auditParams); err != nil {
					return err
				}
			}
		}
		if !scope.all && len(scope.hostIDs) == 0 && len(scope.fingerprints) == 0 {
			return nil
		}
		changedHosts, err := reconcileSuppressionStatusScopedQ(ctx, conn, workspaceID, now, scope, false)
		if err != nil {
			return err
		}
		return applyHostSuppressionEffectsQ(ctx, conn, workspaceID, changedHosts, now)
	})
	if err != nil {
		return err
	}
	nextExp, err := nextSuppressionExpiryQ(ctx, s.reader(), workspaceID, now)
	if err != nil {
		return err
	}
	s.suppressionMu.Lock()
	if s.suppressionGen == gen {
		s.suppressionNextExp[workspaceID] = nextExp
	}
	s.suppressionMu.Unlock()
	return nil
}

func queryFindingHostIDsTx(ctx context.Context, q sqlExecutor, dest map[string]struct{}, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var hostID string
		if err := rows.Scan(&hostID); err != nil {
			return err
		}
		if hostID != "" {
			dest[hostID] = struct{}{}
		}
	}
	return rows.Err()
}

func invalidateHostCaseVerificationTx(ctx context.Context, q sqlExecutor, workspaceID string, hostIDs map[string]struct{}) error {
	for hostID := range hostIDs {
		if _, err := q.ExecContext(ctx,
			`UPDATE hosts SET case_generation = case_generation + 1, case_pending = 1, verification_snapshot_id = '', verification_case_gen = 0
			 WHERE workspace_id = ? AND id = ?`, workspaceID, hostID); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) findingWithSuppression(ctx context.Context, row *sql.Row, workspaceID string) (*models.Finding, error) {
	f, err := scanFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if f.Status == models.FindingStatusResolved {
		return &f, nil
	}
	now := time.Now().UTC()
	sup, err := scanSuppression(s.reader().QueryRowContext(ctx, `SELECT `+suppressionColumns+` FROM suppressions WHERE workspace_id = ? AND fingerprint = ? AND (host_id = '' OR host_id = ?) AND (expires_at IS NULL OR expires_at > ?) ORDER BY host_id DESC LIMIT 1`, workspaceID, f.Fingerprint, f.HostID, formatTime(now)))
	if err == nil {
		f.Suppression = &sup
		return &f, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	acceptances, err := loadActiveRiskAcceptances(ctx, s.reader(), workspaceID, now)
	if err != nil {
		return nil, err
	}
	idx := newRiskAcceptanceIndex(acceptances)
	if riskSup, ok := riskAcceptanceSuppressionForFindingIndexed(idx, f, now); ok {
		f.Suppression = &riskSup
		return &f, nil
	}
	if f.Status == models.FindingStatusSuppressed {
		f.Status = models.FindingStatusOpen
	}
	return &f, nil
}

func upsertSuppressionConn(ctx context.Context, conn *sql.Conn, sup models.Suppression, now time.Time) (map[string]struct{}, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if sup.ID == "" {
		sup.ID = id.New("sup")
	}
	if sup.CreatedAt.IsZero() {
		sup.CreatedAt = now
	}

	hostIDs := map[string]struct{}{}
	var existingHostID string
	err := conn.QueryRowContext(ctx, `SELECT host_id FROM suppressions WHERE workspace_id = ? AND fingerprint = ?`, sup.WorkspaceID, sup.Fingerprint).Scan(&existingHostID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if existingHostID != "" {
		hostIDs[existingHostID] = struct{}{}
	}
	if err := queryFindingHostIDsTx(ctx, conn, hostIDs,
		`SELECT DISTINCT host_id FROM findings WHERE workspace_id = ? AND fingerprint = ? AND status = 'suppressed'`,
		sup.WorkspaceID, sup.Fingerprint); err != nil {
		return nil, err
	}
	if sup.ExpiresAt == nil || sup.ExpiresAt.After(now) {
		query := `SELECT DISTINCT host_id FROM findings WHERE workspace_id = ? AND fingerprint = ? AND status <> 'resolved'`
		args := []any{sup.WorkspaceID, sup.Fingerprint}
		if sup.HostID != "" {
			query += ` AND host_id = ?`
			args = append(args, sup.HostID)
		}
		if err := queryFindingHostIDsTx(ctx, conn, hostIDs, query, args...); err != nil {
			return nil, err
		}
	}

	_, err = conn.ExecContext(ctx,
		`INSERT INTO suppressions(id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, fingerprint) DO UPDATE SET
			host_id = excluded.host_id,
			reason = excluded.reason,
			created_by = excluded.created_by,
			expires_at = excluded.expires_at`,
		sup.ID, sup.WorkspaceID, sup.HostID, sup.Fingerprint, sup.Reason, sup.CreatedBy, timePtrParam(sup.ExpiresAt), formatTime(sup.CreatedAt))
	if err != nil {
		return nil, mapConflict(err)
	}

	scope := newSuppressionReconcileScope()
	scope.addFingerprint(sup.Fingerprint)
	changedHosts, err := reconcileSuppressionStatusScopedQ(ctx, conn, sup.WorkspaceID, now, scope, true)
	if err != nil {
		return nil, err
	}
	for hostID := range changedHosts {
		hostIDs[hostID] = struct{}{}
	}
	if err := applyHostSuppressionEffectsQ(ctx, conn, sup.WorkspaceID, hostIDs, now); err != nil {
		return nil, err
	}
	return hostIDs, nil
}

func (s *SQLiteStore) UpsertSuppression(ctx context.Context, sup models.Suppression) error {
	defer s.invalidateSuppressionExpiry(sup.WorkspaceID)
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := upsertSuppressionConn(ctx, conn, sup, time.Now().UTC())
		return err
	})
}

func (s *SQLiteStore) ListSuppressions(ctx context.Context, workspaceID string) ([]models.Suppression, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+suppressionColumns+` FROM suppressions WHERE workspace_id = ? ORDER BY created_at DESC`,
		workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sups := []models.Suppression{}
	for rows.Next() {
		sup, err := scanSuppression(rows)
		if err != nil {
			return nil, err
		}
		sups = append(sups, sup)
	}
	return sups, rows.Err()
}

func (s *SQLiteStore) DeleteSuppressionByFingerprint(ctx context.Context, workspaceID, fingerprint string) error {
	defer s.invalidateSuppressionExpiry(workspaceID)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	hostIDs := map[string]struct{}{}
	if err := queryFindingHostIDsTx(ctx, tx, hostIDs,
		`SELECT DISTINCT host_id FROM findings WHERE workspace_id = ? AND fingerprint = ? AND status = 'suppressed'`,
		workspaceID, fingerprint); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM suppressions WHERE workspace_id = ? AND fingerprint = ?`, workspaceID, fingerprint); err != nil {
		return err
	}
	now := time.Now().UTC()
	changedHosts, err := reconcileSuppressionStatusQ(ctx, tx, workspaceID, now, "", fingerprint, false)
	if err != nil {
		return err
	}
	for hostID := range changedHosts {
		hostIDs[hostID] = struct{}{}
	}
	if err := applyHostSuppressionEffectsQ(ctx, tx, workspaceID, hostIDs, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) CreateDriftEvents(ctx context.Context, events []models.DriftEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := createDriftEventsTx(ctx, tx, events); err != nil {
		return err
	}
	return tx.Commit()
}

func createDriftEventsTx(ctx context.Context, tx sqlTxConn, events []models.DriftEvent) error {
	for _, ev := range events {
		if ev.ID == "" {
			ev.ID = id.New("drift")
		}
		if ev.CreatedAt.IsZero() {
			ev.CreatedAt = time.Now().UTC()
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO drift_events(id, workspace_id, host_id, prev_snapshot_id, curr_snapshot_id, kind, severity, title, detail, metadata_json, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ev.ID, ev.WorkspaceID, ev.HostID, ev.PrevSnapshotID, ev.CurrSnapshotID, ev.Kind, string(ev.Severity), ev.Title, ev.Detail, encodeAnyMap(ev.Metadata), formatTime(ev.CreatedAt)); err != nil {
			return mapConflict(err)
		}
	}
	return nil
}

func (s *SQLiteStore) ListDriftEvents(ctx context.Context, workspaceID, hostID string, limit int) ([]models.DriftEvent, error) {
	if hostID != "" {
		return s.ListDriftEventsByHosts(ctx, workspaceID, []string{hostID}, limit)
	}
	return s.listDriftEvents(ctx, workspaceID, nil, limit)
}

func (s *SQLiteStore) ListDriftEventsByHosts(ctx context.Context, workspaceID string, hostIDs []string, limit int) ([]models.DriftEvent, error) {
	if len(hostIDs) == 0 {
		return []models.DriftEvent{}, nil
	}
	return s.listDriftEvents(ctx, workspaceID, hostIDs, limit)
}

func (s *SQLiteStore) listDriftEvents(ctx context.Context, workspaceID string, hostIDs []string, limit int) ([]models.DriftEvent, error) {
	query := `SELECT ` + driftColumns + `, COALESCE(h.hostname, '') FROM drift_events d LEFT JOIN hosts h ON h.workspace_id = d.workspace_id AND h.id = d.host_id WHERE d.workspace_id = ?`
	args := []any{workspaceID}
	if len(hostIDs) > 500 {
		query += ` AND d.host_id IN (SELECT value FROM json_each(?))`
		args = append(args, encodeJSON(hostIDs))
	} else if len(hostIDs) == 1 {
		query += ` AND d.host_id = ?`
		args = append(args, hostIDs[0])
	} else if len(hostIDs) > 1 {
		placeholders := make([]string, len(hostIDs))
		for i, hid := range hostIDs {
			placeholders[i] = "?"
			args = append(args, hid)
		}
		query += ` AND d.host_id IN (` + strings.Join(placeholders, ",") + `)`
	}
	query += ` ORDER BY d.created_at DESC`
	if limit <= 0 {
		limit = 100
	}
	query += ` LIMIT ?`
	args = append(args, limit)

	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := []models.DriftEvent{}
	for rows.Next() {
		ev, err := scanDriftEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

func (s *SQLiteStore) UpsertAlertChannel(ctx context.Context, ch models.AlertChannel) error {
	if ch.ID == "" {
		ch.ID = id.New("chan")
	}
	now := time.Now().UTC()
	if ch.CreatedAt.IsZero() {
		ch.CreatedAt = now
	}
	if ch.UpdatedAt.IsZero() {
		ch.UpdatedAt = now
	}
	var existingWorkspace string
	err := s.reader().QueryRowContext(ctx, `SELECT workspace_id FROM alert_channels WHERE id = ?`, ch.ID).Scan(&existingWorkspace)
	if err == nil && existingWorkspace != ch.WorkspaceID {
		return store.ErrConflict
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	routeJSON, err := encodeAlertRoute(ch)
	if err != nil {
		return err
	}
	hasRouteUpdate := ch.RouteOptions.HasUpdate() || ch.CooldownMinutes != nil
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_channels(id, workspace_id, name, channel_type, enabled, min_severity, config_json, route_json, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			channel_type = excluded.channel_type,
			enabled = excluded.enabled,
			min_severity = excluded.min_severity,
			config_json = excluded.config_json,
			route_json = CASE WHEN ? = 1 THEN excluded.route_json ELSE alert_channels.route_json END,
			updated_at = excluded.updated_at
		 WHERE alert_channels.workspace_id = excluded.workspace_id`,
		ch.ID, ch.WorkspaceID, ch.Name, string(ch.Type), boolInt(ch.Enabled), string(ch.MinSeverity), encodeStringMap(ch.Config), routeJSON, formatTime(ch.CreatedAt), formatTime(ch.UpdatedAt), boolInt(hasRouteUpdate))
	if err != nil {
		return mapConflict(err)
	}
	return conflictIfUnchanged(res)
}

func (s *SQLiteStore) GetAlertChannel(ctx context.Context, workspaceID, channelID string) (*models.AlertChannel, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+alertChannelColumns+` FROM alert_channels WHERE workspace_id = ? AND id = ?`, workspaceID, channelID)
	ch, err := scanAlertChannel(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ch, nil
}

func (s *SQLiteStore) ListAlertChannels(ctx context.Context, workspaceID string) ([]models.AlertChannel, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+alertChannelColumns+` FROM alert_channels WHERE workspace_id = ? ORDER BY name COLLATE NOCASE ASC, created_at ASC`,
		workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	channels := []models.AlertChannel{}
	for rows.Next() {
		ch, err := scanAlertChannel(rows)
		if err != nil {
			return nil, err
		}
		channels = append(channels, ch)
	}
	return channels, rows.Err()
}

func (s *SQLiteStore) DeleteAlertChannel(ctx context.Context, workspaceID, channelID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alert_channels WHERE workspace_id = ? AND id = ?`, workspaceID, channelID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) CreateAlertEvent(ctx context.Context, ev models.AlertEvent) error {
	if ev.ID == "" {
		ev.ID = id.New("alert")
	}
	if ev.SentAt.IsZero() {
		ev.SentAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_events(id, workspace_id, channel_id, host_id, fingerprint, severity, title, status, error, sent_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.WorkspaceID, ev.ChannelID, ev.HostID, ev.Fingerprint, string(ev.Severity), ev.Title, ev.Status, ev.Error, formatTime(ev.SentAt))
	return mapConflict(err)
}

func (s *SQLiteStore) ListAlertEvents(ctx context.Context, workspaceID string, limit int) ([]models.AlertEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+alertEventColumns+` FROM alert_events e LEFT JOIN alert_channels c ON c.workspace_id = e.workspace_id AND c.id = e.channel_id LEFT JOIN hosts h ON h.workspace_id = e.workspace_id AND h.id = e.host_id WHERE e.workspace_id = ? ORDER BY e.sent_at DESC LIMIT ?`,
		workspaceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := []models.AlertEvent{}
	for rows.Next() {
		ev, err := scanAlertEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

func (s *SQLiteStore) GetLastAlertSentAt(ctx context.Context, workspaceID, channelID, fingerprint string) (*time.Time, error) {
	var sentAt string
	err := s.reader().QueryRowContext(ctx,
		`SELECT sent_at FROM alert_events WHERE workspace_id = ? AND channel_id = ? AND fingerprint = ? AND status = 'sent' ORDER BY sent_at DESC LIMIT 1`,
		workspaceID, channelID, fingerprint).Scan(&sentAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := parseTime(sentAt)
	return &t, nil
}

const hostColumns = `id, workspace_id, hostname, os, distro, distro_version, kernel, arch, uptime_seconds, agent_uptime_seconds, ips_json, agent_version, agent_token_hash, tags_json, status, posture_score, finding_counts_json, latest_snapshot_id, revision, last_heartbeat_at, last_snapshot_at, created_at`

const findingColumns = `f.id, f.workspace_id, f.host_id, f.snapshot_id, f.fingerprint, f.rule_id, f.category, f.severity, f.status, f.title, f.description, f.evidence_json, f.remediation, f.remediation_cmd, f.toxic_factors_json, f.cve_ids_json, f.port, f.service, f.first_seen_at, f.last_seen_at, f.resolved_at`

const findingsByIDsQuery = `SELECT ` + findingColumns + `, COALESCE(h.hostname, '') FROM json_each(?) req CROSS JOIN findings f ON f.workspace_id = ? AND f.id = req.value LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id`

const suppressionColumns = `id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at`

const driftColumns = `d.id, d.workspace_id, d.host_id, d.prev_snapshot_id, d.curr_snapshot_id, d.kind, d.severity, d.title, d.detail, d.metadata_json, d.created_at`

const alertChannelColumns = `id, workspace_id, name, channel_type, enabled, min_severity, config_json, route_json, created_at, updated_at`

const alertEventColumns = `e.id, e.workspace_id, e.channel_id, COALESCE(c.name, ''), e.host_id, COALESCE(h.hostname, ''), e.fingerprint, e.severity, e.title, e.status, e.error, e.sent_at`

type rowScanner interface {
	Scan(dest ...any) error
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type sqlTxConn interface {
	sqlExecutor
	PrepareContext(ctx context.Context, query string) (*sql.Stmt, error)
}

func scanHost(row rowScanner) (models.Host, error) {
	var h models.Host
	var ips, tags, counts, status, createdAt string
	var heartbeat, lastSnapshot sql.NullString
	err := row.Scan(&h.ID, &h.WorkspaceID, &h.Hostname, &h.OS, &h.Distro, &h.DistroVersion, &h.Kernel, &h.Arch,
		&h.UptimeSeconds, &h.AgentUptimeSeconds, &ips, &h.AgentVersion, &h.AgentTokenHash, &tags, &status, &h.PostureScore, &counts,
		&h.LatestSnapshotID, &h.Revision, &heartbeat, &lastSnapshot, &createdAt)
	if err != nil {
		return h, err
	}
	h.IPs = decodeStrings(ips)
	h.Tags = decodeStringMap(tags)
	for key, value := range h.Tags {
		if models.ValidateHostTagKey(key) != nil || models.ValidateHostTagValue(value) != nil {
			delete(h.Tags, key)
		}
	}
	if len(h.Tags) > models.MaxHostTags {
		for _, key := range sortedTagKeys(h.Tags)[models.MaxHostTags:] {
			delete(h.Tags, key)
		}
	}
	h.Status = models.HostStatus(status)
	h.FindingCounts = decodeSeverityCounts(counts)
	h.LastHeartbeatAt = parseTime(heartbeat.String)
	h.LastSnapshotAt = parseNullTime(lastSnapshot)
	h.CreatedAt = parseTime(createdAt)
	return h, nil
}

func scanFinding(row rowScanner) (models.Finding, error) {
	var f models.Finding
	var category, severity, status string
	var evidence, toxic, cves, firstSeen, lastSeen, hostname string
	var resolved sql.NullString
	err := row.Scan(&f.ID, &f.WorkspaceID, &f.HostID, &f.SnapshotID, &f.Fingerprint, &f.RuleID, &category, &severity, &status,
		&f.Title, &f.Description, &evidence, &f.Remediation, &f.RemediationCmd, &toxic, &cves, &f.Port, &f.Service,
		&firstSeen, &lastSeen, &resolved, &hostname)
	if err != nil {
		return f, err
	}
	f.Category = models.FindingCategory(category)
	f.Severity = models.Severity(severity)
	f.Status = models.FindingStatus(status)
	f.Evidence = decodeAnyMap(evidence)
	f.ToxicFactors = decodeStrings(toxic)
	f.CVEIDs = decodeStrings(cves)
	f.FirstSeenAt = parseTime(firstSeen)
	f.LastSeenAt = parseTime(lastSeen)
	f.ResolvedAt = parseNullTime(resolved)
	f.Hostname = hostname
	return f, nil
}

func scanSuppression(row rowScanner) (models.Suppression, error) {
	var sup models.Suppression
	var expires sql.NullString
	var createdAt string
	err := row.Scan(&sup.ID, &sup.WorkspaceID, &sup.HostID, &sup.Fingerprint, &sup.Reason, &sup.CreatedBy, &expires, &createdAt)
	if err != nil {
		return sup, err
	}
	sup.ExpiresAt = parseNullTime(expires)
	sup.CreatedAt = parseTime(createdAt)
	return sup, nil
}

func scanDriftEvent(row rowScanner) (models.DriftEvent, error) {
	var ev models.DriftEvent
	var severity, metadata, createdAt, hostname string
	err := row.Scan(&ev.ID, &ev.WorkspaceID, &ev.HostID, &ev.PrevSnapshotID, &ev.CurrSnapshotID, &ev.Kind, &severity,
		&ev.Title, &ev.Detail, &metadata, &createdAt, &hostname)
	if err != nil {
		return ev, err
	}
	ev.Severity = models.Severity(severity)
	ev.Metadata = decodeAnyMap(metadata)
	ev.CreatedAt = parseTime(createdAt)
	ev.Hostname = hostname
	return ev, nil
}

func scanAlertChannel(row rowScanner) (models.AlertChannel, error) {
	var ch models.AlertChannel
	var channelType, severity, config, route, createdAt, updatedAt string
	var enabled int
	err := row.Scan(&ch.ID, &ch.WorkspaceID, &ch.Name, &channelType, &enabled, &severity, &config, &route, &createdAt, &updatedAt)
	if err != nil {
		return ch, err
	}
	ch.Type = models.AlertChannelType(channelType)
	ch.Enabled = enabled != 0
	ch.MinSeverity = models.Severity(severity)
	ch.Config = decodeStringMap(config)
	if err := decodeAlertRoute(route, &ch); err != nil {
		return ch, err
	}
	ch.CreatedAt = parseTime(createdAt)
	ch.UpdatedAt = parseTime(updatedAt)
	return ch, nil
}

func scanAlertEvent(row rowScanner) (models.AlertEvent, error) {
	var ev models.AlertEvent
	var severity, sentAt string
	err := row.Scan(&ev.ID, &ev.WorkspaceID, &ev.ChannelID, &ev.ChannelName, &ev.HostID, &ev.Hostname, &ev.Fingerprint,
		&severity, &ev.Title, &ev.Status, &ev.Error, &sentAt)
	if err != nil {
		return ev, err
	}
	ev.Severity = models.Severity(severity)
	ev.SentAt = parseTime(sentAt)
	return ev, nil
}

func scanEnrollmentToken(row rowScanner) (models.EnrollmentToken, error) {
	var t models.EnrollmentToken
	var expiresAt, createdAt string
	var usedAt sql.NullString
	err := row.Scan(&t.ID, &t.WorkspaceID, &t.Label, &t.TokenHash, &t.TokenPrefix, &expiresAt, &usedAt, &t.UsedByHost, &createdAt)
	if err != nil {
		return t, err
	}
	t.ExpiresAt = parseTime(expiresAt)
	t.UsedAt = parseNullTime(usedAt)
	t.CreatedAt = parseTime(createdAt)
	return t, nil
}

func insertFinding(ctx context.Context, q execer, f models.Finding) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO findings(id, workspace_id, host_id, snapshot_id, fingerprint, rule_id, category, severity, severity_rank, status, title, description, evidence_json, remediation, remediation_cmd, toxic_factors_json, cve_ids_json, port, service, first_seen_at, last_seen_at, resolved_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.WorkspaceID, f.HostID, f.SnapshotID, f.Fingerprint, f.RuleID, string(f.Category), string(f.Severity), models.SeverityRank(f.Severity), string(f.Status),
		f.Title, f.Description, encodeAnyMap(f.Evidence), f.Remediation, f.RemediationCmd, encodeStrings(f.ToxicFactors), encodeStrings(f.CVEIDs),
		f.Port, f.Service, formatTime(f.FirstSeenAt), formatTime(f.LastSeenAt), timePtrParam(f.ResolvedAt))
	return mapConflict(err)
}

func updateFinding(ctx context.Context, q execer, f models.Finding, onlyCategory models.FindingCategory) error {
	query := `UPDATE findings SET snapshot_id = ?, rule_id = ?, category = ?, severity = ?, severity_rank = ?, status = ?, title = ?, description = ?, evidence_json = ?, remediation = ?, remediation_cmd = ?, toxic_factors_json = ?, cve_ids_json = ?, port = ?, service = ?, first_seen_at = ?, last_seen_at = ?, resolved_at = ? WHERE id = ? AND workspace_id = ? AND host_id = ?`
	args := []any{
		f.SnapshotID, f.RuleID, string(f.Category), string(f.Severity), models.SeverityRank(f.Severity), string(f.Status), f.Title, f.Description, encodeAnyMap(f.Evidence),
		f.Remediation, f.RemediationCmd, encodeStrings(f.ToxicFactors), encodeStrings(f.CVEIDs), f.Port, f.Service,
		formatTime(f.FirstSeenAt), formatTime(f.LastSeenAt), timePtrParam(f.ResolvedAt), f.ID, f.WorkspaceID, f.HostID,
	}
	if onlyCategory != "" {
		query += ` AND category = ?`
		args = append(args, string(onlyCategory))
	}
	_, err := q.ExecContext(ctx, query, args...)
	return err
}

func loadActiveSuppressions(ctx context.Context, q querier, workspaceID string, now time.Time) ([]models.Suppression, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT `+suppressionColumns+` FROM suppressions WHERE workspace_id = ? AND (expires_at IS NULL OR expires_at > ?)`,
		workspaceID, formatTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sups := []models.Suppression{}
	for rows.Next() {
		sup, err := scanSuppression(rows)
		if err != nil {
			return nil, err
		}
		sups = append(sups, sup)
	}
	return sups, rows.Err()
}

func loadActiveSuppressionsAdaptive(ctx context.Context, q querier, workspaceID, hostID string, fingerprints []string, now time.Time) ([]models.Suppression, error) {
	fps := make([]string, 0, len(fingerprints))
	seen := make(map[string]struct{}, len(fingerprints))
	for _, fp := range fingerprints {
		if fp == "" {
			continue
		}
		if _, ok := seen[fp]; ok {
			continue
		}
		seen[fp] = struct{}{}
		fps = append(fps, fp)
	}
	if len(fps) == 0 {
		return nil, nil
	}
	selective := len(fps) <= 64
	if !selective {
		var probe int
		err := q.QueryRowContext(ctx,
			`SELECT 1 FROM suppressions WHERE workspace_id = ? LIMIT 1 OFFSET ?`,
			workspaceID, len(fps)*2).Scan(&probe)
		switch {
		case err == nil:
			selective = true
		case errors.Is(err, sql.ErrNoRows):
			selective = false
		default:
			return nil, err
		}
	}
	if !selective {
		return loadActiveSuppressions(ctx, q, workspaceID, now)
	}
	stamp := formatTime(now)
	query := `SELECT s.id, s.workspace_id, s.host_id, s.fingerprint, s.reason, s.created_by, s.expires_at, s.created_at
		FROM json_each(?) req
		CROSS JOIN suppressions s ON s.workspace_id = ? AND s.fingerprint = req.value
		WHERE (s.expires_at IS NULL OR s.expires_at > ?)`
	args := []any{encodeJSON(fps), workspaceID, stamp}
	if hostID != "" {
		query += ` AND (s.host_id = '' OR s.host_id = ?)`
		args = append(args, hostID)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sups := []models.Suppression{}
	for rows.Next() {
		sup, err := scanSuppression(rows)
		if err != nil {
			return nil, err
		}
		sups = append(sups, sup)
	}
	return sups, rows.Err()
}

func suppressionMatcher(sups []models.Suppression) func(string, string) (models.Suppression, bool) {
	byHost := make(map[string]models.Suppression)
	wildcard := make(map[string]models.Suppression)
	for _, sup := range sups {
		if sup.HostID == "" {
			wildcard[sup.Fingerprint] = sup
		} else {
			byHost[sup.HostID+"\x00"+sup.Fingerprint] = sup
		}
	}
	return func(hostID, fingerprint string) (models.Suppression, bool) {
		if sup, ok := byHost[hostID+"\x00"+fingerprint]; ok {
			return sup, true
		}
		sup, ok := wildcard[fingerprint]
		return sup, ok
	}
}

func attachSuppressions(findings []models.Finding, sups []models.Suppression, riskAcceptances ...[]activeRiskAcceptance) {
	var acceptances []activeRiskAcceptance
	if len(riskAcceptances) > 0 {
		acceptances = riskAcceptances[0]
	}
	now := time.Now().UTC()
	match := suppressionMatcher(sups)
	acceptanceIndex := newRiskAcceptanceIndex(acceptances)
	for i := range findings {
		if findings[i].Status == models.FindingStatusResolved {
			findings[i].Suppression = nil
			continue
		}
		if sup, ok := match(findings[i].HostID, findings[i].Fingerprint); ok {
			supCopy := sup
			findings[i].Suppression = &supCopy
			continue
		}
		if riskSup, ok := riskAcceptanceSuppressionForFindingIndexed(acceptanceIndex, findings[i], now); ok {
			supCopy := riskSup
			findings[i].Suppression = &supCopy
			continue
		}
		if findings[i].Status == models.FindingStatusSuppressed {
			findings[i].Status = models.FindingStatusOpen
		}
	}
}

func dedupeFindingsByFingerprint(findings []models.Finding) []models.Finding {
	index := make(map[string]int, len(findings))
	out := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		if i, ok := index[f.Fingerprint]; ok {
			out[i] = f
			continue
		}
		index[f.Fingerprint] = len(out)
		out = append(out, f)
	}
	return out
}

func formatTime(t time.Time) string {
	return t.UTC().Format(sqlTimeLayout)
}

func parseTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	t, err := time.Parse(sqlTimeLayout, raw)
	if err != nil {
		t, _ = time.Parse(time.RFC3339Nano, raw)
	}
	return t
}

func parseNullTime(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTime(ns.String)
	return &t
}

func timeParam(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return formatTime(t)
}

func timePtrParam(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return formatTime(*t)
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func encodeJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

func encodeStrings(v []string) string {
	if v == nil {
		v = []string{}
	}
	return encodeJSON(v)
}

func encodeStringMap(v map[string]string) string {
	if v == nil {
		v = map[string]string{}
	}
	return encodeJSON(v)
}

func encodeAnyMap(v map[string]any) string {
	if v == nil {
		v = map[string]any{}
	}
	return encodeJSON(v)
}

func decodeStrings(raw string) []string {
	out := []string{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func decodeStringMap(raw string) map[string]string {
	out := map[string]string{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = map[string]string{}
	}
	return out
}

func decodeAnyMap(raw string) map[string]any {
	out := map[string]any{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func decodeSeverityCounts(raw string) models.SeverityCounts {
	var counts models.SeverityCounts
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &counts)
	}
	return counts
}

func decodeFacts(raw string) models.SnapshotFacts {
	var facts models.SnapshotFacts
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &facts)
	}
	normalizeFacts(&facts)
	return facts
}

func normalizeFacts(facts *models.SnapshotFacts) {
	if facts.Host.IPs == nil {
		facts.Host.IPs = []string{}
	}
	if facts.Ports == nil {
		facts.Ports = []models.ListeningSocket{}
	}
	if facts.Firewall.Rules == nil {
		facts.Firewall.Rules = []models.FirewallRule{}
	}
	if facts.SSH.AllowUsers == nil {
		facts.SSH.AllowUsers = []string{}
	}
	if facts.SSH.ConfigFiles == nil {
		facts.SSH.ConfigFiles = []string{}
	}
	if facts.Docker.Containers == nil {
		facts.Docker.Containers = []models.DockerContainer{}
	}
	for i := range facts.Docker.Containers {
		if facts.Docker.Containers[i].Mounts == nil {
			facts.Docker.Containers[i].Mounts = []string{}
		}
		if facts.Docker.Containers[i].Ports == nil {
			facts.Docker.Containers[i].Ports = []models.DockerPortBinding{}
		}
	}
	if facts.Packages == nil {
		facts.Packages = []models.PackageInfo{}
	}
	if facts.Processes == nil {
		facts.Processes = []models.ProcessInfo{}
	}
	if facts.Services == nil {
		facts.Services = []models.ServiceInfo{}
	}
	if facts.ContainerPackages == nil {
		facts.ContainerPackages = []models.ContainerPackageInfo{}
	}
	if facts.TLSCerts == nil {
		facts.TLSCerts = []models.TLSCertInfo{}
	}
	for i := range facts.TLSCerts {
		if facts.TLSCerts[i].SANs == nil {
			facts.TLSCerts[i].SANs = []string{}
		}
	}
	if facts.Collectors == nil {
		facts.Collectors = []models.CollectorStatus{}
	}
	if facts.RuntimeSensor != nil && facts.RuntimeSensor.ProbesAttached == nil {
		facts.RuntimeSensor.ProbesAttached = []string{}
	}
}

func notFoundIfEmpty(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func conflictIfUnchanged(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrConflict
	}
	return nil
}

func mapConflict(err error) error {
	if err == nil {
		return nil
	}
	if isConflict(err) || strings.Contains(strings.ToLower(err.Error()), "agent token hash conflict across slots") {
		return store.ErrConflict
	}
	return err
}

func isConflict(err error) bool {
	var se *sqlite3.Error
	if errors.As(err, &se) {
		code := se.Code()
		if code&0xff == 19 {
			kind := (code >> 8) & 0xff
			if kind == 6 || kind == 8 {
				return true
			}
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "primary key constraint failed")
}
