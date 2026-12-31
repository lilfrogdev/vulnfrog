package sqlite

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestDecoySchemaFreshAndUpgrade(t *testing.T) {
	t.Parallel()
	for _, from := range []struct {
		name    string
		version int
	}{{"fresh", 0}, {"v28", 28}, {"v29", 29}} {
		t.Run(from.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "decoys.db")
			if from.version != 0 {
				raw := openLegacyEnterpriseDB(t, path, from.version)
				if from.version == 29 {
					_, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES ('ws', 'Upgrade', CURRENT_TIMESTAMP);
						INSERT INTO delegated_grants(id, workspace_id, root_grant_id, parent_principal_id, parent_principal_type,
							child_subject, depth, token_hash, expires_at, created_at)
						VALUES ('grant', 'ws', 'grant', 'parent', 'api_key', 'worker', 1, 'hash', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
						INSERT INTO delegation_receipts(id, workspace_id, grant_id, root_grant_id, parent_identity, child_identity,
							event_type, outcome, receipt_hash, created_at)
						VALUES ('receipt', 'ws', 'grant', 'grant', 'parent', 'worker', 'minted', 'allowed', 'receipt-hash', CURRENT_TIMESTAMP)`)
					if err != nil {
						raw.Close()
						t.Fatal(err)
					}
				}
				if err := raw.Close(); err != nil {
					t.Fatal(err)
				}
			}
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var version, objects int
			err = s.reader().QueryRowContext(t.Context(), `SELECT (SELECT MAX(version) FROM schema_migrations), COUNT(*) FROM sqlite_master
				WHERE (type='table' AND name IN ('delegated_grants','delegation_receipts','decoy_integrations','decoy_replay_nonces'))
				   OR (type='index' AND name IN ('idx_decoy_integrations_workspace','idx_decoy_replay_nonces_expires'))`).Scan(&version, &objects)
			if err != nil || version != expectedSchemaVersion || objects != 6 {
				t.Fatalf("version=%d objects=%d err=%v", version, objects, err)
			}
			if from.version == 29 {
				grant, err := s.GetDelegatedGrant(t.Context(), "ws", "grant")
				if err != nil || grant.ChildSubject != "worker" {
					t.Fatalf("upgraded grant=%+v err=%v", grant, err)
				}
				receipts, err := s.ListDelegationReceipts(t.Context(), "ws", store.DelegationReceiptFilter{GrantID: grant.ID})
				if err != nil || len(receipts) != 1 || receipts[0].ReceiptHash != "receipt-hash" {
					t.Fatalf("upgraded receipts=%+v err=%v", receipts, err)
				}
			}
		})
	}
}

func TestDecoyReplayConcurrentClaimAndWorkspaceIsolation(t *testing.T) {
	t.Parallel()
	s := newFreshTestStore(t)
	ctx := t.Context()
	const ws, other = models.DefaultWorkspaceID, "other"
	seedEnterpriseWorkspace(t, s, other)
	now := ts(2026, 1, 1, 0, 0, 0)
	expiry := now.Add(10 * time.Minute)
	for _, workspace := range []string{ws, other} {
		d := models.DecoyIntegration{WorkspaceID: workspace, ID: "dec_" + workspace, Name: "shared", Enabled: true, TokenHash: "hash-" + workspace,
			TokenPrefix: "vfd", MaxEventsPerMinute: 60, CreatedAt: now, UpdatedAt: now}
		if err := s.CreateDecoyIntegration(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	id := "dec_" + ws
	d, err := s.GetDecoyIntegration(ctx, ws, id)
	if err != nil {
		t.Fatal(err)
	}
	d.WorkspaceID = other
	assertNotFound(t, "update", s.UpdateDecoyIntegration(ctx, *d))
	assertNotFound(t, "touch", s.TouchDecoyIntegrationLastEvent(ctx, other, id, now))
	assertNotFound(t, "delete", s.DeleteDecoyIntegration(ctx, other, id))
	_, err = s.GetDecoyIntegration(ctx, other, id)
	assertNotFound(t, "get", err)
	if ok, err := s.ClaimDecoyReplayNonce(ctx, other, id, "same", expiry, now); ok || !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign claim=%v err=%v", ok, err)
	}

	peer, err := Open(s.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	writers := []*SQLiteStore{s, peer}
	var winners atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 16 {
		wg.Go(func() {
			<-start
			ok, err := writers[i%len(writers)].ClaimDecoyReplayNonce(ctx, ws, id, "same", expiry, now)
			if err != nil {
				t.Error(err)
			}
			if ok {
				winners.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("got %d winners", winners.Load())
	}
	claim := func(workspace string, at time.Time, want bool) {
		t.Helper()
		got, err := s.ClaimDecoyReplayNonce(ctx, workspace, "dec_"+workspace, "same", at.Add(10*time.Minute), at)
		if err != nil || got != want {
			t.Fatalf("claim=%v want=%v err=%v", got, want, err)
		}
	}
	claim(other, now, true)
	claim(ws, expiry.Add(-time.Nanosecond), false)
	claim(ws, expiry, true)
	if n, err := s.PruneExpiredDecoyReplayNonces(ctx, expiry); err != nil || n != 1 {
		t.Fatalf("pruned=%d err=%v", n, err)
	}
	claim(ws, expiry, false)
	if err := s.DeleteDecoyIntegration(ctx, ws, id); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneExpiredDecoyReplayNonces(ctx, expiry.Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("cascade left %d rows err=%v", n, err)
	}
}
