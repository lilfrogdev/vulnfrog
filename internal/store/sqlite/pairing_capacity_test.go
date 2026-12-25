package sqlite

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func pairingAt(workspaceID, code, secret string, createdAt, expiresAt time.Time) models.HostPairing {
	return models.HostPairing{
		PairingCode: code,
		SecretHash:  secret,
		Status:      models.PairingStatusPending,
		WorkspaceID: workspaceID,
		ExpiresAt:   expiresAt,
		CreatedAt:   createdAt,
	}
}

func seedHostPairings(t *testing.T, s *SQLiteStore, workspaceID, prefix string, count int, createdAt, expiresAt time.Time) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO host_pairings(id, pairing_code, secret_hash, hostname, os, distro, distro_version, kernel, arch, ips_json, agent_version, tags_json, status, workspace_id, approved_by, host_id, expires_at, created_at, updated_at)
		 VALUES(?, ?, ?, '', '', '', '', '', '', '[]', '', '{}', ?, ?, '', '', ?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		t.Fatalf("prepare seed: %v", err)
	}
	for i := 0; i < count; i++ {
		if _, err := stmt.ExecContext(ctx,
			fmt.Sprintf("%s_pair_%d", prefix, i),
			fmt.Sprintf("%s-%04d", prefix, i),
			fmt.Sprintf("%s-secret-%d", prefix, i),
			string(models.PairingStatusPending), workspaceID,
			formatTime(expiresAt), formatTime(createdAt), formatTime(createdAt)); err != nil {
			stmt.Close()
			tx.Rollback()
			t.Fatalf("seed pairing %d: %v", i, err)
		}
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed: %v", err)
	}
}

func TestHostPairingCapacityPerWorkspace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	base := time.Now().UTC().Truncate(time.Second)
	const wsA, wsB = "ws_pair_a", "ws_pair_b"
	for _, ws := range []string{wsA, wsB} {
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
			t.Fatalf("ensure %s: %v", ws, err)
		}
	}

	seedHostPairings(t, s, wsA, "CAPA", store.MaxPendingPairingsPerWorkspace-1, base, base.Add(time.Hour))
	if err := s.CreateHostPairing(ctx, pairingAt(wsA, "CAPA-FULL", "secret-a-full", base, base.Add(time.Hour))); err != nil {
		t.Fatalf("create pairing reaching per-workspace cap: %v", err)
	}
	over := pairingAt(wsA, "CAPA-OVER", "secret-a-over", base, base.Add(time.Hour))
	if err := s.CreateHostPairing(ctx, over); !errors.Is(err, store.ErrPairingCapacity) {
		t.Fatalf("wsA over-capacity error = %v, want ErrPairingCapacity", err)
	}
	if err := s.CreateHostPairing(ctx, pairingAt(wsB, "CAPB-0001", "secret-b-1", base, base.Add(time.Hour))); err != nil {
		t.Fatalf("wsB first pairing: %v", err)
	}
	pendingA, err := s.ListHostPairings(ctx, wsA, models.PairingStatusPending, base, 1000)
	if err != nil || len(pendingA) != store.MaxPendingPairingsPerWorkspace {
		t.Fatalf("wsA pending count = %d, %v, want %d", len(pendingA), err, store.MaxPendingPairingsPerWorkspace)
	}
	pendingB, err := s.ListHostPairings(ctx, wsB, models.PairingStatusPending, base, 10)
	if err != nil || len(pendingB) != 1 {
		t.Fatalf("wsB pending count = %d, %v, want 1", len(pendingB), err)
	}
}

func TestHostPairingCapacityGlobal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	base := time.Now().UTC().Truncate(time.Second)
	const workspaces = 17
	wsIDs := make([]string, workspaces)
	for i := 0; i < workspaces; i++ {
		wsIDs[i] = fmt.Sprintf("ws_global_%02d", i)
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsIDs[i], Name: wsIDs[i]}); err != nil {
			t.Fatalf("ensure %s: %v", wsIDs[i], err)
		}
	}
	for wi := 0; wi < workspaces-1; wi++ {
		count := store.MaxPendingPairingsPerWorkspace
		if wi == workspaces-2 {
			count = store.MaxPendingPairingsPerWorkspace - 1
		}
		seedHostPairings(t, s, wsIDs[wi], fmt.Sprintf("G%02d", wi), count, base, base.Add(time.Hour))
	}

	reach := pairingAt(wsIDs[workspaces-2], "GREACH-0001", "global-secret-reach", base, base.Add(time.Hour))
	if err := s.CreateHostPairing(ctx, reach); err != nil {
		t.Fatalf("create pairing reaching global cap: %v", err)
	}
	fresh := pairingAt(wsIDs[workspaces-1], "GFRESH-0001", "global-secret-fresh", base, base.Add(time.Hour))
	if err := s.CreateHostPairing(ctx, fresh); !errors.Is(err, store.ErrPairingCapacity) {
		t.Fatalf("global over-capacity error = %v, want ErrPairingCapacity", err)
	}
	pending, err := s.ListHostPairings(ctx, wsIDs[workspaces-1], models.PairingStatusPending, base, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("fresh workspace pending = %d, %v, want 0", len(pending), err)
	}
}

func TestHostPairingExpiredPruneRecoversCapacity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()
	const ws = "ws_expire_pairs"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
		t.Fatalf("ensure ws: %v", err)
	}
	seedHostPairings(t, s, ws, "EXPR", store.MaxPendingPairingsPerWorkspace, now, now.Add(time.Hour))
	if err := s.CreateHostPairing(ctx, pairingAt(ws, "EXPR-OVER", "exp-secret-over", now, now.Add(time.Hour))); !errors.Is(err, store.ErrPairingCapacity) {
		t.Fatalf("at-capacity error = %v, want ErrPairingCapacity", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE host_pairings SET expires_at = ? WHERE workspace_id = ?`, formatTime(now.Add(-time.Minute)), ws); err != nil {
		t.Fatalf("expire seeded pairings: %v", err)
	}

	recovered := pairingAt(ws, "EXPR-NEW", "exp-secret-new", now, now.Add(time.Hour))
	if err := s.CreateHostPairing(ctx, recovered); err != nil {
		t.Fatalf("create after expiry: %v", err)
	}
	if _, err := s.GetHostPairing(ctx, "EXPR-0000"); err != nil {
		t.Fatalf("recently expired pairing tombstone lookup: %v", err)
	}
	pending, err := s.ListHostPairings(ctx, ws, models.PairingStatusPending, now, 10)
	if err != nil || len(pending) != 1 || pending[0].PairingCode != "EXPR-NEW" {
		t.Fatalf("pending after expiry = %+v, %v, want only EXPR-NEW", pending, err)
	}

	if _, err := s.db.ExecContext(ctx,
		`UPDATE host_pairings SET expires_at = ? WHERE workspace_id = ? AND pairing_code LIKE 'EXPR-0%'`,
		formatTime(now.Add(-20*time.Minute)), ws); err != nil {
		t.Fatalf("age expired pairings past retention: %v", err)
	}
	if err := s.CreateHostPairing(ctx, pairingAt(ws, "EXPR-AFTER", "exp-secret-after", now, now.Add(time.Hour))); err != nil {
		t.Fatalf("create after retention prune: %v", err)
	}
	if _, err := s.GetHostPairing(ctx, "EXPR-0000"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("aged pairing lookup error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetHostPairing(ctx, "EXPR-NEW"); err != nil {
		t.Fatalf("live pairing after retention prune: %v", err)
	}
}

func TestHostPairingUnauthorizedReservedCapacityPerWorkspace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	base := time.Now().UTC().Truncate(time.Second)
	const ws = "ws_unauth_pair_cap"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
		t.Fatalf("ensure ws: %v", err)
	}
	seedHostPairings(t, s, ws, "UN", store.MaxUnauthPendingPairingsPerWorkspace-1, base, base.Add(time.Hour))
	reach := pairingAt(ws, "UN-REACH", "un-secret-reach", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, reach, false); err != nil {
		t.Fatalf("unauthorized reach cap: %v", err)
	}
	unauthOver := pairingAt(ws, "UN-OVER", "un-secret-over", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, unauthOver, false); !errors.Is(err, store.ErrPairingCapacity) {
		t.Fatalf("unauthorized over cap error = %v, want ErrPairingCapacity", err)
	}
	authExtra := pairingAt(ws, "AUTH-ONE", "auth-secret-one", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, authExtra, true); err != nil {
		t.Fatalf("authorized above unauthorized cap: %v", err)
	}
	seedHostPairings(t, s, ws, "AU", store.MaxPendingPairingsPerWorkspace-store.MaxUnauthPendingPairingsPerWorkspace-2, base, base.Add(time.Hour))
	authFull := pairingAt(ws, "AUTH-FULL", "auth-secret-full", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, authFull, true); err != nil {
		t.Fatalf("authorized reach cap: %v", err)
	}
	authOver := pairingAt(ws, "AUTH-OVER", "auth-secret-over", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, authOver, true); !errors.Is(err, store.ErrPairingCapacity) {
		t.Fatalf("authorized over cap error = %v, want ErrPairingCapacity", err)
	}
}

func TestHostPairingUnauthorizedReservedCapacityGlobal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	base := time.Now().UTC().Truncate(time.Second)
	const fullWorkspaces = 12
	for i := 0; i < fullWorkspaces; i++ {
		ws := fmt.Sprintf("ws_unauth_global_%02d", i)
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
			t.Fatalf("ensure %s: %v", ws, err)
		}
		seedHostPairings(t, s, ws, fmt.Sprintf("UG%02d", i), store.MaxPendingPairingsPerWorkspace, base, base.Add(time.Hour))
	}
	const freshWS = "ws_unauth_global_fresh"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: freshWS, Name: freshWS}); err != nil {
		t.Fatalf("ensure fresh ws: %v", err)
	}
	unauth := pairingAt(freshWS, "UG-FRESH-UNAUTH", "ug-secret-unauth", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, unauth, false); !errors.Is(err, store.ErrPairingCapacity) {
		t.Fatalf("unauthorized global over cap error = %v, want ErrPairingCapacity", err)
	}
	authFirst := pairingAt(freshWS, "UG-FRESH-AUTH", "ug-secret-auth", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, authFirst, true); err != nil {
		t.Fatalf("authorized above unauthorized global cap: %v", err)
	}

	const extraWorkspaces = 4
	for i := 0; i < extraWorkspaces; i++ {
		ws := fmt.Sprintf("ws_unauth_global_x%d", i)
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
			t.Fatalf("ensure %s: %v", ws, err)
		}
		seedHostPairings(t, s, ws, fmt.Sprintf("UX%d", i), store.MaxPendingPairingsPerWorkspace-1, base, base.Add(time.Hour))
	}
	// 3072 + 1 authorized + 4*255 = 4093, plus 2 here = 4095.
	seedHostPairings(t, s, freshWS, "UFX", 2, base, base.Add(time.Hour))
	authFull := pairingAt(freshWS, "UG-FRESH-FULL", "ug-secret-full", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, authFull, true); err != nil {
		t.Fatalf("authorized reach global cap: %v", err)
	}
	authOver := pairingAt(freshWS, "UG-FRESH-OVER", "ug-secret-over", base, base.Add(time.Hour))
	if err := s.CreateHostPairingForCaller(ctx, authOver, true); !errors.Is(err, store.ErrPairingCapacity) {
		t.Fatalf("authorized global over cap error = %v, want ErrPairingCapacity", err)
	}
}

func TestHostPairingFutureCreatedAtDoesNotPruneLivePairings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()
	const ws = "ws_future_clock_pairs"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
		t.Fatalf("ensure ws: %v", err)
	}
	seedHostPairings(t, s, ws, "LIVE", store.MaxPendingPairingsPerWorkspace, now, now.Add(time.Hour))

	future := now.Add(2 * time.Hour)
	if err := s.CreateHostPairing(ctx, pairingAt(ws, "FUT-0001", "future-secret", future, future.Add(time.Hour))); !errors.Is(err, store.ErrPairingCapacity) {
		t.Fatalf("future-clock capacity error = %v, want ErrPairingCapacity", err)
	}
	if _, err := s.GetHostPairing(ctx, "LIVE-0000"); err != nil {
		t.Fatalf("live pairing pruned by future clock: %v", err)
	}
	pending, err := s.ListHostPairings(ctx, ws, models.PairingStatusPending, now, 1000)
	if err != nil || len(pending) != store.MaxPendingPairingsPerWorkspace {
		t.Fatalf("live pending after future-clock create = %d, %v, want %d", len(pending), err, store.MaxPendingPairingsPerWorkspace)
	}
}

func TestHostPairingConcurrentCapacity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	base := time.Now().UTC().Truncate(time.Second)
	const ws = "ws_race_pairs"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
		t.Fatalf("ensure ws: %v", err)
	}
	const workers = store.MaxPendingPairingsPerWorkspace + 44
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	capacityErrs := 0
	otherErrs := []error{}
	start := make(chan struct{})
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			<-start
			p := pairingAt(ws, fmt.Sprintf("RACE-%04d", i), fmt.Sprintf("race-secret-%d", i), base, base.Add(time.Hour))
			err := s.CreateHostPairing(ctx, p)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
			case errors.Is(err, store.ErrPairingCapacity):
				capacityErrs++
			default:
				otherErrs = append(otherErrs, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if len(otherErrs) != 0 {
		t.Fatalf("unexpected race errors: %v", otherErrs)
	}
	if successes != store.MaxPendingPairingsPerWorkspace || capacityErrs != workers-store.MaxPendingPairingsPerWorkspace {
		t.Fatalf("race results: successes=%d capacity=%d, want %d/%d", successes, capacityErrs, store.MaxPendingPairingsPerWorkspace, workers-store.MaxPendingPairingsPerWorkspace)
	}
	pending, err := s.ListHostPairings(ctx, ws, models.PairingStatusPending, base, 1000)
	if err != nil {
		t.Fatalf("list pending: %v", err)
	}
	if len(pending) != store.MaxPendingPairingsPerWorkspace {
		t.Fatalf("stored pending = %d, want %d", len(pending), store.MaxPendingPairingsPerWorkspace)
	}
}
