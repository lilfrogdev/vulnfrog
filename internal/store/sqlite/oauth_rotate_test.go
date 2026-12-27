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

func seedOAuthRotationFixture(t *testing.T, s *SQLiteStore) (ws string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	ws = models.DefaultWorkspaceID
	now = time.Now().UTC().Truncate(time.Second)
	mustUser(t, s, ws, "usr_rot", "rot@example.com")
	if err := s.UpsertWorkspaceMember(context.Background(), ws, "usr_rot", mustRoleID(t, s, ws, models.SystemRoleMember)); err != nil {
		t.Fatalf("add rotation member: %v", err)
	}
	if err := s.CreateOAuthClient(ctx, models.OAuthClient{
		ClientID:     "client_rot",
		ClientName:   "Rotate Client",
		RedirectURIs: []string{"http://127.0.0.1/cb"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
	}); err != nil {
		t.Fatalf("CreateOAuthClient: %v", err)
	}
	return ws, now
}

func TestRotateOAuthRefreshTokenAtomicAndRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws, now := seedOAuthRotationFixture(t, s)
	refreshExp := now.Add(24 * time.Hour)

	tok1 := models.OAuthToken{
		ID:               "otok_1",
		TokenHash:        "access-hash-1",
		RefreshTokenHash: "refresh-hash-1",
		ClientID:         "client_rot",
		UserID:           "usr_rot",
		WorkspaceID:      ws,
		Scope:            "read",
		Permissions:      []string{models.PermHostsRead},
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: &refreshExp,
		FamilyID:         "fam_1",
		CreatedAt:        now,
	}
	tokOther := models.OAuthToken{
		ID:               "otok_other",
		TokenHash:        "access-hash-collide",
		RefreshTokenHash: "refresh-hash-other",
		ClientID:         "client_rot",
		UserID:           "usr_rot",
		WorkspaceID:      ws,
		Scope:            "read",
		Permissions:      []string{models.PermHostsRead},
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: &refreshExp,
		FamilyID:         "fam_other",
		CreatedAt:        now,
	}
	if err := s.CreateOAuthToken(ctx, tok1); err != nil {
		t.Fatalf("CreateOAuthToken tok1: %v", err)
	}
	if err := s.CreateOAuthToken(ctx, tokOther); err != nil {
		t.Fatalf("CreateOAuthToken tokOther: %v", err)
	}

	// Insert collision must roll back revocation of tok1 and not classify as revoked/expired.
	colliding := tok1
	colliding.ID = "otok_collide"
	colliding.TokenHash = tokOther.TokenHash
	colliding.RefreshTokenHash = "refresh-hash-2"
	err := s.RotateOAuthRefreshToken(ctx, tok1.ID, colliding, now)
	if err == nil {
		t.Fatal("expected collision error during RotateOAuthRefreshToken")
	}
	if errors.Is(err, store.ErrTokenAlreadyRevoked) || errors.Is(err, store.ErrTokenExpired) {
		t.Fatalf("insert collision misclassified as %v", err)
	}
	stillActive, err := s.GetOAuthTokenByRefreshHash(ctx, tok1.RefreshTokenHash)
	if err != nil {
		t.Fatalf("GetOAuthTokenByRefreshHash after rollback: %v", err)
	}
	if stillActive.RevokedAt != nil {
		t.Fatalf("old token was revoked despite failed insert: revoked_at=%v", stillActive.RevokedAt)
	}

	// Happy-path rotation atomically revokes tok1 and persists tok2.
	tok2 := tok1
	tok2.ID = "otok_2"
	tok2.TokenHash = "access-hash-2"
	tok2.RefreshTokenHash = "refresh-hash-2"
	if err := s.RotateOAuthRefreshToken(ctx, tok1.ID, tok2, now); err != nil {
		t.Fatalf("RotateOAuthRefreshToken happy path: %v", err)
	}
	revokedOld, err := s.GetOAuthTokenByRefreshHash(ctx, tok1.RefreshTokenHash)
	if err != nil || revokedOld.RevokedAt == nil {
		t.Fatalf("old token not revoked: tok=%+v err=%v", revokedOld, err)
	}
	if gotNew, err := s.GetOAuthTokenByRefreshHash(ctx, tok2.RefreshTokenHash); err != nil || gotNew.ID != tok2.ID {
		t.Fatalf("new token not found: tok=%+v err=%v", gotNew, err)
	}

	// Already revoked and expired tokens return distinct sentinel errors.
	tok3 := tok2
	tok3.ID = "otok_3"
	tok3.TokenHash = "access-hash-3"
	tok3.RefreshTokenHash = "refresh-hash-3"
	if err := s.RotateOAuthRefreshToken(ctx, tok1.ID, tok3, now); !errors.Is(err, store.ErrTokenAlreadyRevoked) {
		t.Fatalf("already revoked err = %v, want ErrTokenAlreadyRevoked", err)
	}
	if err := s.RotateOAuthRefreshToken(ctx, tok2.ID, tok3, refreshExp.Add(time.Second)); !errors.Is(err, store.ErrTokenExpired) {
		t.Fatalf("expired token err = %v, want ErrTokenExpired", err)
	}
	if err := s.RotateOAuthRefreshToken(ctx, "otok_missing", tok3, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing token err = %v, want ErrNotFound", err)
	}

	// Concurrent rotations on the same token succeed exactly once.
	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var succeeded, revoked int
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			cand := tok2
			cand.ID = fmt.Sprintf("otok_race_%d", idx)
			cand.TokenHash = fmt.Sprintf("access-race-%d", idx)
			cand.RefreshTokenHash = fmt.Sprintf("refresh-race-%d", idx)
			err := s.RotateOAuthRefreshToken(ctx, tok2.ID, cand, now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				succeeded++
			case errors.Is(err, store.ErrTokenAlreadyRevoked):
				revoked++
			default:
				t.Errorf("unexpected concurrent rotation error: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if succeeded != 1 || revoked != workers-1 {
		t.Fatalf("concurrent rotate succeeded=%d revoked=%d, want 1 and %d", succeeded, revoked, workers-1)
	}
}
