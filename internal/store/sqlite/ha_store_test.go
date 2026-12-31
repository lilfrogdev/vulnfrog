package sqlite

import (
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHAMigrationFromV30(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "ha.db")
	raw := openLegacyEnterpriseDB(t, path, 30)
	_, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES ('ws', 'Upgrade', CURRENT_TIMESTAMP);
		INSERT INTO decoy_integrations(id, workspace_id, name, token_hash, token_prefix, created_at, updated_at)
		VALUES ('dec', 'ws', 'Decoy', 'hash', 'vfd', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
		INSERT INTO decoy_replay_nonces VALUES ('ws', 'dec', 'nonce', '2099-01-01T00:00:00.000000000Z')`)
	if closeErr := raw.Close(); err != nil || closeErr != nil {
		t.Fatalf("seed v30: %v, close: %v", err, closeErr)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var version, tables int
	err = s.db.QueryRow(`SELECT (SELECT MAX(version) FROM schema_migrations), count(*) FROM sqlite_schema
		WHERE type='table' AND name IN ('delegated_grants','delegation_receipts','decoy_integrations',
		'decoy_replay_nonces','ha_rate_limits','ha_replay_nonces','ha_stream_leases',
		'governance_prune_leases','ebpf_workload_baselines','cloud_assets','cloud_posture_snapshots')`).Scan(&version, &tables)
	if err != nil || version != expectedSchemaVersion || tables != 11 {
		t.Fatalf("version=%d tables=%d err=%v", version, tables, err)
	}
	now := time.Unix(100, 0)
	if ok, err := s.ClaimDecoyReplayNonce(t.Context(), "ws", "dec", "nonce", now.Add(time.Hour), now); err != nil || ok {
		t.Fatalf("v30 replay state lost: %v, %v", ok, err)
	}
	if ok, err := s.ClaimReplayNonce(t.Context(), "dec", "nonce", now.Add(time.Hour), now); err != nil || !ok {
		t.Fatalf("v31 replay state unavailable: %v, %v", ok, err)
	}
}

func TestHARateLimit(t *testing.T) {
	s := newTestStore(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 123, time.FixedZone("local", 18000))
	for _, tc := range []struct {
		offset    time.Duration
		limit     int
		allowed   bool
		remaining int
		reset     time.Duration
	}{
		{0, 2, true, 1, time.Minute},
		{time.Second, 2, true, 0, time.Minute},
		{time.Second, 2, false, 0, time.Minute},
		{2 * time.Second, 1, false, 0, time.Minute},
		{time.Minute - 1, 3, true, 0, time.Minute},
		{time.Minute, 2, true, 1, 2 * time.Minute},
	} {
		ok, left, reset, err := s.AllowRateLimit(t.Context(), "bucket", tc.limit, time.Minute, now.Add(tc.offset))
		if err != nil || ok != tc.allowed || left != tc.remaining || reset != now.UTC().Add(tc.reset) {
			t.Fatalf("offset %v: got (%v, %d, %v, %v)", tc.offset, ok, left, reset, err)
		}
	}
	if _, err := s.db.Exec(`UPDATE ha_rate_limits SET count = ?`, int64(math.MaxInt64)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if ok, left, _, err := s.AllowRateLimit(t.Context(), "bucket", math.MaxInt, time.Minute, now); err != nil || ok || left != 0 {
			t.Fatalf("saturated bucket: %v, %d, %v", ok, left, err)
		}
	}
}

func TestHAStreamLeaseIsolation(t *testing.T) {
	ctx, s := t.Context(), newTestStore(t)
	now := time.Unix(100, 0)
	acquire := func(ws, principal, stream string, offset time.Duration, want bool) {
		t.Helper()
		if ok, err := s.AcquireStreamLease(ctx, ws, principal, stream, 1, time.Minute, now.Add(offset)); err != nil || ok != want {
			t.Fatalf("acquire %s/%s/%s: %v, %v", ws, principal, stream, ok, err)
		}
	}
	acquire("w", "p", "a", 0, true)
	acquire("w", "q", "a", 0, true)
	acquire("v", "p", "a", 0, true)
	acquire("w", "p", "a", time.Second, true)
	for range 2 {
		if err := s.ReleaseStreamLease(ctx, "w", "q", "a"); err != nil {
			t.Fatal(err)
		}
	}
	acquire("w", "q", "b", 0, true)
	acquire("w", "p", "b", time.Minute, false)
	if ok, err := s.RenewStreamLease(ctx, "v", "p", "a", time.Minute, now.Add(time.Minute)); err != nil || ok {
		t.Fatalf("expired lease renewed: %v, %v", ok, err)
	}
	if ok, err := s.RenewStreamLease(ctx, "w", "p", "a", time.Minute, now.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("active lease lost: %v, %v", ok, err)
	}
	acquire("w", "p", "b", 2*time.Minute-1, false)
	acquire("w", "p", "b", 2*time.Minute, true)
}

func TestHAReplayAndPrune(t *testing.T) {
	ctx, s := t.Context(), newTestStore(t)
	now := time.Unix(100, 0)
	for _, key := range []string{"short", "long"} {
		ttl := time.Minute
		if key == "long" {
			ttl *= 2
		}
		if ok, _, _, err := s.AllowRateLimit(ctx, key, 1, ttl, now); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if ok, err := s.AcquireStreamLease(ctx, "w", key, "s", 1, ttl, now); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if ok, err := s.ClaimReplayNonce(ctx, key, "hash", now.Add(ttl), now); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	if ok, err := s.ClaimReplayNonce(ctx, "short", "hash", now.Add(time.Hour), now); err != nil || ok {
		t.Fatalf("replay accepted: %v, %v", ok, err)
	}
	if err := s.PruneExpiredHAState(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"ha_rate_limits", "ha_stream_leases", "ha_replay_nonces"} {
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s: %d, %v", table, n, err)
		}
	}
	if ok, err := s.ClaimReplayNonce(ctx, "long", "hash", now.Add(time.Hour), now.Add(time.Minute)); err != nil || ok {
		t.Fatalf("active nonce lost: %v, %v", ok, err)
	}
	if ok, err := s.ClaimReplayNonce(ctx, "long", "hash", now.Add(time.Hour), now.Add(2*time.Minute)); err != nil || !ok {
		t.Fatalf("nonce not reusable at expiry: %v, %v", ok, err)
	}
}

func TestHARejectInvalidParameters(t *testing.T) {
	ctx, s := t.Context(), newTestStore(t)
	now := time.Unix(100, 0)
	check := func(ok bool, err error) {
		t.Helper()
		if ok || err == nil {
			t.Fatalf("invalid request: %v, %v", ok, err)
		}
	}
	for _, tc := range []struct {
		key string
		n   int
		d   time.Duration
	}{{"  ", 1, time.Minute}, {"a", 0, time.Minute}, {"a", 1, 0}} {
		ok, _, _, err := s.AllowRateLimit(ctx, tc.key, tc.n, tc.d, now)
		check(ok, err)
		check(s.AcquireStreamLease(ctx, tc.key, "p", "s", tc.n, tc.d, now))
	}
	for _, ids := range [][3]string{{"", "p", "s"}, {"w", " ", "s"}, {"w", "p", "\t"}} {
		check(s.AcquireStreamLease(ctx, ids[0], ids[1], ids[2], 1, time.Second, now))
		check(s.RenewStreamLease(ctx, ids[0], ids[1], ids[2], time.Second, now))
		check(false, s.ReleaseStreamLease(ctx, ids[0], ids[1], ids[2]))
	}
	check(s.RenewStreamLease(ctx, "w", "p", "s", 0, now))
	check(s.ClaimReplayNonce(ctx, " ", "hash", now.Add(time.Minute), now))
	check(s.ClaimReplayNonce(ctx, "scope", "", now.Add(time.Minute), now))
	check(s.ClaimReplayNonce(ctx, "scope", "hash", now, now))
	check(s.ClaimReplayNonce(ctx, "scope", "hash", now, time.Time{}))
}

func TestHAConcurrentReplicas(t *testing.T) {
	ctx, first := t.Context(), newFreshTestStore(t)
	second, err := Open(first.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	now := time.Unix(100, 0)
	var rates, leases, nonces atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 48 {
		s := []*SQLiteStore{first, second}[i%2]
		wg.Go(func() {
			<-start
			if ok, _, _, err := s.AllowRateLimit(ctx, "shared", 7, time.Minute, now); err != nil {
				t.Error(err)
			} else if ok {
				rates.Add(1)
			}
			if ok, err := s.AcquireStreamLease(ctx, "w", "p", fmt.Sprint(i), 3, time.Minute, now); err != nil {
				t.Error(err)
			} else if ok {
				leases.Add(1)
			}
			if ok, err := s.ClaimReplayNonce(ctx, "scope", "nonce", now.Add(time.Minute), now); err != nil {
				t.Error(err)
			} else if ok {
				nonces.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if rates.Load() != 7 || leases.Load() != 3 || nonces.Load() != 1 {
		t.Fatalf("allowed %d, acquired %d, claimed %d", rates.Load(), leases.Load(), nonces.Load())
	}
}
