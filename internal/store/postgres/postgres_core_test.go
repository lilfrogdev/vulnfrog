package postgres

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestRemoteTLSDefaults(t *testing.T) {
	t.Setenv("PGSSLMODE", "disable")
	for _, dsn := range []string{
		"postgres://localhost:5440,replica.example:5441/db",
		"postgresql://[::1],replica.example/db?application_name=test",
		"postgresql:///db?host=localhost%2Creplica.example",
		"host='db.example,127.0.0.1' password='hello \\' sslmode=disable'",
		`host=replica.example password=abc\ sslmode=require`,
		"host=replica.example",
	} {
		cfg, err := ParseAndValidateConfig(Config{DSN: dsn, TLSMinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatal(err)
		}
		check := func(host string, tc *tls.Config) {
			t.Helper()
			if tc == nil || tc.MinVersion != tls.VersionTLS13 || tc.InsecureSkipVerify || tc.ServerName != host {
				t.Fatal("remote connection or fallback lacks full TLS verification")
			}
		}
		check(cfg.ConnConfig.Host, cfg.ConnConfig.TLSConfig)
		for _, f := range cfg.ConnConfig.Fallbacks {
			check(f.Host, f.TLSConfig)
		}
		if cfg.ConnConfig.RequireAuth != "!md5" {
			t.Fatal("MD5 authentication permitted")
		}
	}
}

func TestExplicitTLSModes(t *testing.T) {
	for _, mode := range []string{"disable", "allow", "prefer"} {
		for _, dsn := range []string{
			"host=localhost,db.example sslmode = '" + mode + "'",
			"postgres://localhost,db.example/db?sslmode=" + mode,
			"postgres://db.example,localhost/db?%73slmode=" + mode,
			"host=/var/run/postgresql,db.example sslmode=" + mode,
		} {
			if _, err := ParseAndValidateConfig(Config{DSN: dsn}); err == nil {
				t.Fatalf("remote %s accepted", mode)
			}
			cfg, err := ParseAndValidateConfig(Config{DSN: dsn, AllowInsecure: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range cfg.ConnConfig.Fallbacks {
				if f.TLSConfig != nil && f.TLSConfig.MinVersion != tls.VersionTLS12 {
					t.Fatal("fallback lacks TLS minimum")
				}
			}
			if _, err := ParseAndValidateConfig(Config{DSN: dsn, SSLMode: "verify-full"}); err != nil {
				t.Fatalf("secure override: %v", err)
			}
		}
	}
	for _, host := range []string{"localhost", "127.0.0.1", "::1", "/var/run/postgresql"} {
		cfg, err := ParseAndValidateConfig(Config{DSN: "host=" + host, SSLMode: "disable"})
		if err != nil || cfg.ConnConfig.TLSConfig != nil {
			t.Fatalf("local host %s: %v", host, err)
		}
	}
	for _, mode := range []string{"require", "verify-ca", "verify-full"} {
		cfg, err := ParseAndValidateConfig(Config{DSN: "postgres://db.example/db?sslmode=disable", SSLMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		tc := cfg.ConnConfig.TLSConfig
		if tc == nil || tc.MinVersion != tls.VersionTLS12 || len(cfg.ConnConfig.Fallbacks) != 0 ||
			mode == "verify-ca" && tc.VerifyPeerCertificate == nil || mode == "verify-full" && tc.InsecureSkipVerify {
			t.Fatalf("incorrect TLS policy for %s", mode)
		}
	}
	for _, cfg := range []Config{
		{}, {DSN: "host=localhost", SSLMode: "other"}, {DSN: "host=/tmp sslmode=wrong"},
		{DSN: "host=localhost", TLSMinVersion: tls.VersionTLS11, AllowInsecure: true},
		{DSN: "host=localhost", TLSMinVersion: tls.VersionTLS13 + 1, AllowInsecure: true},
		{DSN: "host=localhost", ConnMaxLifetime: -time.Second},
		{DSN: "host=127.0.0.2", SSLMode: "prefer"}, {DSN: "host=localhost.example", SSLMode: "allow"},
		{DSN: "host=db.example sslmode=verify-full", SSLMode: "disable"},
		{DSN: "host=db.example require_auth=md5"}, {DSN: "postgres://db.example/?sslmode="},
	} {
		if _, err := ParseAndValidateConfig(cfg); err == nil {
			t.Fatalf("accepted invalid config %v", cfg)
		}
	}
}

func TestCredentialScrubbing(t *testing.T) {
	for _, dsn := range []string{
		"postgres://sensitive:private%40value@host:bad/db?password=secret",
		"postgresql://sensitive@host/db?sslpassword=private&sslmode=bad",
		"host=remote user=sensitive password='private \\' secret' sslmode=disable",
		"host=localhost password='secret value",
		"postgres://sensitive:private%zz@host/",
	} {
		cfg := Config{DSN: dsn}
		_, err := ParseAndValidateConfig(cfg)
		if err == nil {
			t.Fatal("invalid DSN accepted")
		}
		for _, text := range []string{err.Error(), RedactDSN(dsn), fmt.Sprint(cfg), fmt.Sprintf("%#v", cfg), safeDiagnostic(dsn),
			SanitizeError(errors.New(dsn)).Error(), SanitizeError(&pgconn.PgError{Code: "28000", Message: dsn, Detail: dsn}).Error()} {
			for _, fragment := range []string{"sensitive", "private", "secret", "password=", "@"} {
				if strings.Contains(text, fragment) {
					t.Fatalf("unredacted credential fragment %q", fragment)
				}
			}
		}
	}
	if SanitizeError(nil) != nil || !errors.Is(mapConflict(&pgconn.PgError{Code: "23505"}), store.ErrConflict) {
		t.Fatal("error classification lost")
	}
}

func TestAdvisoryLockKey(t *testing.T) {
	const want int64 = 4328605972862277099
	if advisoryLockKey("ha_stream", "w\x00p") != want || advisoryLockKey("other", "w\x00p") == want ||
		advisoryLockKey("ha", "_streamw\x00p") == want || advisoryLockKey("ha_stream", "p\x00w") == want {
		t.Fatal("unstable or ambiguous advisory lock key")
	}
}

func TestPostgresSchemaParity(t *testing.T) {
	var sqlite string
	for _, file := range []string{"migrations.go", "migrations_apifirst.go", "migrations_k8s_oci.go", "migrations_delegation.go", "migrations_decoys.go", "migrations_ha.go", "migrations_ha_fencing.go"} {
		src, err := os.ReadFile("../sqlite/" + file)
		if err != nil {
			t.Fatal(err)
		}
		sqlite += string(src)
	}
	tableRE := regexp.MustCompile(`(?s)CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\n\s*\)`)
	columnRE := regexp.MustCompile(`(?m)^\s*(\w+) (?:TEXT|INTEGER|BLOB|BIGINT|BOOLEAN|TIMESTAMPTZ|BYTEA|BIGSERIAL)\b`)
	tables := func(src string) map[string]map[string]bool {
		result := make(map[string]map[string]bool)
		for _, m := range tableRE.FindAllStringSubmatch(src, -1) {
			cols := make(map[string]bool)
			for _, col := range columnRE.FindAllStringSubmatch(m[2], -1) {
				cols[col[1]] = true
			}
			result[m[1]] = cols
		}
		return result
	}
	want := tables(sqlite)
	want["oauth_tokens"] = want["oauth_tokens_v5"]
	delete(want, "oauth_tokens_v5")
	for _, m := range regexp.MustCompile(`ALTER TABLE (\w+) ADD COLUMN (\w+)`).FindAllStringSubmatch(sqlite, -1) {
		want[m[1]][m[2]] = true
	}
	got := tables(migrationDDL + schemaDDL + triggerDDL + haDDL + delegationDDL + decoyDDL + haFencingDDL)
	for _, m := range regexp.MustCompile(`DROP TABLE IF EXISTS (\w+)`).FindAllStringSubmatch(sqlite, -1) {
		delete(want, m[1])
		if got[m[1]] != nil {
			t.Errorf("retired table %s present", m[1])
		}
	}
	for table, cols := range want {
		for col := range cols {
			if !got[table][col] {
				t.Errorf("missing %s.%s", table, col)
			}
		}
	}
	if !strings.Contains(schemaDDL, "row_id BIGSERIAL UNIQUE") || !strings.Contains(schemaDDL, "EXCEPTION WHEN insufficient_privilege OR undefined_file OR feature_not_supported") {
		t.Fatal("missing signal identity or optional extension guard")
	}
	for _, stmt := range []string{leaseAnalysisJobSQL, claimDeliveriesSQL} {
		if !strings.Contains(stmt, "FOR UPDATE SKIP LOCKED") {
			t.Fatal("lease query missing row lock")
		}
	}
}

func TestPostgresMaxIdleConnsConfig(t *testing.T) {
	pc, err := ParseAndValidateConfig(Config{DSN: "host=localhost", MaxConns: 0, MaxIdleConns: 10})
	if err != nil {
		t.Fatal(err)
	}
	if pc.MinConns != 0 {
		t.Fatalf("MinConns = %d, want 0", pc.MinConns)
	}
	if _, err := ParseAndValidateConfig(Config{DSN: "host=localhost", MaxIdleConns: -1}); err == nil {
		t.Fatal("negative MaxIdleConns accepted")
	}
}

func TestSanitizeErrorMapsBusyAndScrubs(t *testing.T) {
	for _, code := range []string{"55P03", "53300", "57014"} {
		err := sanitizeErrorWithContext(context.Background(), &pgconn.PgError{Code: code, Message: "secret password=xyz"})
		if !errors.Is(err, store.ErrBusy) {
			t.Fatalf("SQLSTATE %s: got %v, want store.ErrBusy", code, err)
		}
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sanitizeErrorWithContext(canceledCtx, &pgconn.PgError{Code: "57014", Message: "canceled"}); errors.Is(err, store.ErrBusy) {
		t.Fatalf("canceled 57014 should not map to ErrBusy: %v", err)
	}
}

func testPostgres(t *testing.T) *PostgresStore {
	t.Helper()
	dsn := os.Getenv("VULNFROG_POSTGRES_TEST_URL")
	if dsn == "" {
		dsn = os.Getenv("VULNFROG_TEST_POSTGRES_DSN")
	}
	if dsn == "" {
		t.Skip("set VULNFROG_POSTGRES_TEST_URL to run against PostgreSQL")
	}
	ctx := t.Context()
	pc, err := ParseAndValidateConfig(Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(SanitizeError(err))
	}
	t.Cleanup(admin.Close)
	schema := id.New("test")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quoted); err != nil {
		t.Fatal(SanitizeError(err))
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.WithoutCancel(ctx), `DROP SCHEMA `+quoted+` CASCADE`); err != nil {
			t.Error(SanitizeError(err))
		}
	})
	if isURI(dsn) {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		dsn += sep + "search_path=" + schema
	} else {
		dsn += " search_path=" + schema
	}
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestPostgresHAConcurrency(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	now := time.Unix(300, 0)
	var rates, nonces, leases atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 32 {
		wg.Go(func() {
			<-start
			if ok, _, reset, err := s.AllowRateLimit(ctx, "key", 5, time.Minute, now); err != nil || !reset.Equal(now.Add(time.Minute)) {
				t.Error(reset, err)
			} else if ok {
				rates.Add(1)
			}
			if ok, err := s.ClaimReplayNonce(ctx, "scope", "hash", now.Add(time.Minute), now); err != nil {
				t.Error(err)
			} else if ok {
				nonces.Add(1)
			}
			if ok, err := s.AcquireStreamLease(ctx, "w", "p", fmt.Sprint(i), 3, time.Minute, now); err != nil {
				t.Error(err)
			} else if ok {
				leases.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if rates.Load() != 5 || nonces.Load() != 1 || leases.Load() != 3 {
		t.Fatalf("allowed %d, claimed %d, acquired %d", rates.Load(), nonces.Load(), leases.Load())
	}
	if _, err := s.db.Exec(`UPDATE ha_rate_limits SET count = $1`, int64(math.MaxInt64)); err != nil {
		t.Fatal(SanitizeError(err))
	}
	if ok, n, _, err := s.AllowRateLimit(ctx, "key", math.MaxInt, time.Minute, now); err != nil || ok || n != 0 {
		t.Fatalf("saturated rate: %v %d %v", ok, n, err)
	}
	end := now.Add(time.Minute)
	if ok, n, _, err := s.AllowRateLimit(ctx, "key", 5, time.Minute, end); err != nil || !ok || n != 4 {
		t.Fatalf("new rate window: %v %d %v", ok, n, err)
	}
	if ok, err := s.ClaimReplayNonce(ctx, "scope", "hash", end.Add(time.Minute), end); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := s.AcquireStreamLease(ctx, "w", "p", "a", 1, time.Minute, end); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := s.RenewStreamLease(ctx, "w", "p", "a", time.Minute, end.Add(time.Minute)); err != nil || ok {
		t.Fatal(ok, err)
	}
	if err := s.PruneExpiredHAState(ctx, end.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresSchemaAndRetries(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	var roles int
	if err := s.db.QueryRow(`SELECT count(*) FROM workspace_roles WHERE is_system`).Scan(&roles); err != nil || roles != len(models.SystemRoleSpecs()) {
		t.Fatal(roles, SanitizeError(err))
	}
	for _, code := range []string{"40001", "40P01"} {
		attempts := 0
		err := s.withTx(ctx, func(tx *sql.Tx) error {
			attempts++
			if _, err := tx.Exec(`INSERT INTO ha_replay_nonces VALUES ('scope', $1, now())`, code); err != nil {
				return err
			}
			if attempts == 1 {
				_, err := tx.Exec(`DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '` + code + `'; END $$`)
				return err
			}
			return nil
		})
		if err != nil || attempts != 2 {
			t.Fatal(attempts, SanitizeError(err))
		}
	}
	if _, err := s.db.Exec(`INSERT INTO schema_migrations(version) VALUES ($1)`, schemaVersion+1); err != nil {
		t.Fatal(SanitizeError(err))
	}
	if err := s.migrate(ctx); err == nil {
		t.Fatal("accepted newer schema")
	}
}

func TestPostgresQueueLeases(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	now := time.Unix(300, 0).UTC()
	ws := models.DefaultWorkspaceID
	for _, key := range []string{"a", "b"} {
		item := models.DeliveryOutboxItem{ID: key, WorkspaceID: ws, Kind: "webhook", DedupeKey: key, PayloadJSON: `{"host_id":"a"}`, CreatedAt: now}
		if ok, err := s.EnqueueDelivery(ctx, item); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if _, err := s.db.Exec(`INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES ($1,$2,$1,$3)`, key, ws, now); err != nil {
			t.Fatal(SanitizeError(err))
		}
		if _, err := s.db.Exec(`INSERT INTO analysis_jobs(id, workspace_id, host_id, snapshot_id, host_revision, status, created_at, updated_at)
			VALUES ($1,$2,$1,'snap',1,'pending',$3,$3)`, key, ws, now); err != nil {
			t.Fatal(SanitizeError(err))
		}
	}
	if n, err := s.CountPendingAnalysisJobs(ctx, ws, nil); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if n, err := s.CountPendingAnalysisJobs(ctx, ws, []string{}); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(SanitizeError(err))
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT 1 FROM analysis_jobs a JOIN delivery_outbox d ON a.id = d.id WHERE a.id = 'a' FOR UPDATE`); err != nil {
		t.Fatal(SanitizeError(err))
	}
	lockedCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	j, err := s.LeaseAnalysisJob(lockedCtx, now, time.Minute)
	if err != nil || j.ID != "b" || j.Attempts != 1 || len(j.LeaseToken) != 32 {
		t.Fatal("analysis did not skip locked row", err)
	}
	items, err := s.ClaimPendingDeliveriesByKinds(lockedCtx, []string{"webhook"}, now, time.Minute, 5)
	if err != nil || len(items) != 1 || items[0].ID != "b" || items[0].Attempts != 1 {
		t.Fatal("outbox did not skip locked row", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(SanitizeError(err))
	}
	if n, err := s.RecoverRunningAnalysisJobs(ctx, now); err != nil || n != 0 {
		t.Fatal("recovered a live lease", n, err)
	}
	if err := s.CompleteAnalysisJob(ctx, "b", "old", j.LeaseToken, now); err != nil {
		t.Fatal(err)
	}
	if j, err := s.GetHostAnalysisJob(ctx, ws, "b"); err != nil || j.Status != "running" {
		t.Fatal("stale snapshot completed job", err)
	}
	if err := s.FailAnalysisJob(ctx, "b", "snap", j.LeaseToken, "retry", time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if stats, err := s.AnalysisJobStats(ctx, ws, []string{"b"}, now.Add(time.Second)); err != nil || stats.Pending != 1 || stats.OldestPendingSeconds != 1 {
		t.Fatal(stats, err)
	}
	var token string
	if err := s.db.QueryRow(`UPDATE analysis_jobs SET lease_token = 'stale' WHERE id = 'b' RETURNING lease_token`).Scan(&token); err != nil || token != "" {
		t.Fatalf("non-running job retained a lease token: %v", err)
	}
	if err := s.MarkDeliverySucceededFenced(ctx, "b", 2, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("stale delivery completion accepted", err)
	}
	if dead, err := s.MarkDeliveryRetryOrDeadLetterFenced(ctx, "b", 1, "retry", now.Add(time.Minute), now); err != nil || dead {
		t.Fatal(dead, err)
	}
	items, err = s.ClaimPendingDeliveries(ctx, now, time.Minute, 0)
	if err != nil || len(items) != 1 || items[0].ID != "a" {
		t.Fatal("unexpected ready items", err)
	}
	if _, err := s.db.Exec(`INSERT INTO host_tags(host_id, workspace_id, key, value, updated_at) VALUES ('a',$1,'env','prod',$2)`, ws, now); err != nil {
		t.Fatal(SanitizeError(err))
	}
	if _, err := s.db.Exec(`INSERT INTO maintenance_windows(workspace_id, id, scope, selector_json, starts_ms, ends_ms, reason, created_by, created_ms)
		VALUES ($1,'mw','tags','{"env":""}',0,$2,'planned','user',0)`, ws, now.Add(time.Second).UnixMilli()); err != nil {
		t.Fatal(SanitizeError(err))
	}
	if err := s.DeferDeliveryFenced(ctx, "a", 1, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if items, err = s.ClaimPendingDeliveries(ctx, now, time.Minute, 0); err != nil || len(items) != 0 {
		t.Fatal("maintenance ignored", err)
	}
	items, err = s.ClaimPendingDeliveries(ctx, now.Add(time.Second), time.Minute, 0)
	if err != nil || len(items) != 1 || items[0].Attempts != 1 {
		t.Fatal("maintenance expiry", err)
	}
	if err := s.MarkDeliverySucceededFenced(ctx, "a", 1, now); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneDeliveryOutbox(ctx, now.Add(time.Hour)); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestPostgresIntegrityGuards(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(SanitizeError(err))
		}
	}
	exec(`INSERT INTO hosts(id, workspace_id, hostname, created_at, agent_token_hash)
		VALUES ('a',$1,'one',now(),repeat('a',64)), ('b',$1,'two',now(),repeat('b',64))`, ws)
	_, err := s.db.Exec(`UPDATE hosts SET previous_agent_token_hash = repeat('a',64), previous_agent_token_expires_at = now() WHERE id = 'b'`)
	if !errors.Is(mapConflict(err), store.ErrConflict) {
		t.Fatal("previous token shared with another host", SanitizeError(err))
	}
	exec(`UPDATE hosts SET previous_agent_token_hash = agent_token_hash, previous_agent_token_expires_at = now(), agent_token_hash = repeat('c',64) WHERE id = 'a'`)
	_, err = s.db.Exec(`UPDATE hosts SET agent_token_hash = repeat('a',64) WHERE id = 'b'`)
	if !errors.Is(mapConflict(err), store.ErrConflict) {
		t.Fatal("active token shared with another host", SanitizeError(err))
	}
	exec(`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at) VALUES ('snap',$1,'a',now(),now())`, ws)
	exec(`INSERT INTO host_snapshot_projections(host_id, workspace_id, snapshot_id) VALUES ('a',$1,'snap')`, ws)
	exec(`INSERT INTO snapshot_inventory_blocks VALUES ($1,'a','packages',repeat('a',64),1,1,'x',now())`, ws)
	exec(`INSERT INTO workspaces VALUES ('target','Target',now())`)
	exec(`UPDATE hosts SET workspace_id = 'target' WHERE id = 'a'`)
	var synced int
	if err := s.db.QueryRow(`SELECT count(*) FROM host_snapshot_projections p JOIN snapshot_inventory_blocks b
		USING (workspace_id, host_id) WHERE workspace_id = 'target'`).Scan(&synced); err != nil || synced != 1 {
		t.Fatal("workspace sync failed", SanitizeError(err))
	}
	exec(`INSERT INTO governance_chain_meta(workspace_id, pruned_through_seq, updated_at) VALUES ($1,1,now())`, ws)
	exec(`INSERT INTO governance_chain VALUES ($1,1,'event',1,repeat('a',32)::bytea,repeat('b',32)::bytea,repeat('c',32)::bytea)`, ws)
	exec(`INSERT INTO cases(workspace_id,id,host_id,case_key,episode,kind,target_json,state,severity,member_hash,created_ms,updated_ms,last_seen_ms)
		VALUES ($1,'case','b',repeat('k',32)::bytea,1,'test','{}','open','high',repeat('m',32)::bytea,1,1,1)`, ws)
	exec(`INSERT INTO case_proofs VALUES ($1,'proof','case','change','snap',1,1,'1',1,1,repeat('m',32)::bytea,repeat('e',32)::bytea,
		'{}',repeat('p',32)::bytea,'x','key','event',1,repeat('c',32)::bytea,'[]')`, ws)
	for _, query := range []string{
		`DELETE FROM governance_chain`, `UPDATE governance_chain SET seq = 2`, `TRUNCATE governance_chain`,
		`UPDATE governance_chain_meta SET pruned_through_seq = 0`, `DELETE FROM governance_chain_meta`,
		`UPDATE case_proofs SET verified_ms = 2`, `DELETE FROM case_proofs`,
	} {
		var pgErr *pgconn.PgError
		if _, err := s.db.Exec(query); !errors.As(err, &pgErr) || pgErr.Code != "P0001" {
			t.Fatalf("missing guard for %s: %v", query, SanitizeError(err))
		}
	}
	exec(`UPDATE governance_chain_meta SET pruned_through_seq = 2`)
	exec(`DELETE FROM workspaces`)
	if err := s.bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM workspaces`).Scan(&count); err != nil || count != 0 {
		t.Fatal("historical workspace resurrected", SanitizeError(err))
	}
}

func TestPostgresAuditDeadLetters(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	now := time.Unix(100, 0).UTC()
	ws := models.DefaultWorkspaceID
	if _, err := s.db.Exec(`INSERT INTO governance_chain VALUES ($1,1,'event',1,repeat('a',32)::bytea,repeat('b',32)::bytea,repeat('c',32)::bytea)`, ws); err != nil {
		t.Fatal(SanitizeError(err))
	}
	item := models.DeliveryOutboxItem{ID: "audit", WorkspaceID: ws, Kind: models.DeliveryKindAudit, DedupeKey: "audit:event",
		CreatedAt: now, PayloadJSON: "{}", MaxAttempts: 1}
	for _, want := range []bool{true, false} {
		if inserted, err := s.EnqueueDelivery(ctx, item); err != nil || inserted != want {
			t.Fatal(inserted, err)
		}
	}
	if items, err := s.ClaimPendingDeliveries(ctx, now, time.Minute, 10); err != nil || len(items) != 1 {
		t.Fatal("initial audit claim", err)
	}
	if items, err := s.ClaimPendingDeliveries(ctx, now.Add(time.Minute), time.Minute, 10); err != nil || len(items) != 0 {
		t.Fatal("exhausted audit lease reclaimed", err)
	}
	var reason string
	if err := s.db.QueryRow(`SELECT reason FROM governance_chain_dead_letters WHERE event_id = 'event'`).Scan(&reason); err != nil || reason != "retry budget exhausted" {
		t.Fatal("missing audit dead letter", SanitizeError(err))
	}
	if err := s.MarkDeliverySucceededFenced(ctx, item.ID, 1, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var cleared bool
	if err := s.db.QueryRow(`SELECT payload_json = '' AND NOT EXISTS (SELECT FROM governance_chain_dead_letters) FROM delivery_outbox`).Scan(&cleared); err != nil || !cleared {
		t.Fatal("audit acknowledgement failed", SanitizeError(err))
	}
}
