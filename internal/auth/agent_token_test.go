package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func testTokenAuditParams(workspaceID, eventID string, now time.Time) store.GovernanceAuditAppendParams {
	payload := `{"id":"` + eventID + `","category":"host.token.test"}`
	return store.GovernanceAuditAppendParams{
		WorkspaceID: workspaceID,
		EventID:     eventID,
		EventTimeMs: now.UTC().UnixMilli(),
		PayloadHash: sha256.Sum256([]byte(payload)),
		PayloadJSON: payload,
		Now:         now.UTC(),
	}
}

func TestVerifyAgentTokenDualSlotLifecycleAndSideEffects(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a, st := newTestAuth(t)
	ws := models.DefaultWorkspaceID
	baseNow := time.Now().UTC().Truncate(time.Second)
	a.now = func() time.Time { return baseNow }

	rawOld, oldHash, _, err := a.GenerateToken("vfa")
	if err != nil {
		t.Fatalf("GenerateToken primary: %v", err)
	}
	hostID := "hst_auth_dual_slot"
	if err := st.UpsertHost(ctx, models.Host{
		ID:             hostID,
		WorkspaceID:    ws,
		Hostname:       "dual-slot",
		AgentTokenHash: oldHash,
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	rawNew, newHash, _, err := a.GenerateToken("vfa")
	if err != nil {
		t.Fatalf("GenerateToken rotated: %v", err)
	}
	rotated, err := st.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID:        ws,
		HostID:             hostID,
		ExpectedGeneration: 0,
		NewHash:            newHash,
		Grace:              5 * time.Minute,
		Mode:               store.HostTokenRotateModeOverlap,
		Audit:              testTokenAuditParams(ws, "aud_auth_rot_1", baseNow),
		NowFunc:            func() time.Time { return baseNow },
	})
	if err != nil {
		t.Fatalf("RotateHostToken: %v", err)
	}
	if rotated.Generation != 1 || rotated.PreviousValidUntil == nil {
		t.Fatalf("unexpected rotation result: %+v", rotated)
	}
	wantExpiry := baseNow.Add(5 * time.Minute)

	primary, err := a.VerifyAgentToken(ctx, rawNew)
	if err != nil {
		t.Fatalf("VerifyAgentToken primary: %v", err)
	}
	if primary.Kind != PrincipalAgent || primary.ID != hostID || primary.HostID != hostID || primary.WorkspaceID != ws || primary.Name != "dual-slot" {
		t.Fatalf("unexpected primary principal: %+v", primary)
	}
	if primary.AgentTokenHash != newHash || primary.AgentTokenGeneration != 1 || primary.AgentTokenPrevious {
		t.Fatalf("unexpected primary token metadata: hash=%q generation=%d previous=%v", primary.AgentTokenHash, primary.AgentTokenGeneration, primary.AgentTokenPrevious)
	}
	if len(primary.Scopes) != 1 || primary.Scopes[0] != agentScope {
		t.Fatalf("unexpected scopes: %v", primary.Scopes)
	}

	a.now = func() time.Time { return wantExpiry.Add(-time.Nanosecond) }
	previous, err := a.VerifyAgentToken(ctx, rawOld)
	if err != nil {
		t.Fatalf("VerifyAgentToken previous within grace: %v", err)
	}
	if previous.Kind != PrincipalAgent || previous.ID != hostID || previous.HostID != hostID || previous.WorkspaceID != ws || previous.Name != "dual-slot" {
		t.Fatalf("unexpected previous principal: %+v", previous)
	}
	if previous.AgentTokenHash != oldHash || previous.AgentTokenGeneration != 1 || !previous.AgentTokenPrevious {
		t.Fatalf("unexpected previous token metadata: hash=%q generation=%d previous=%v", previous.AgentTokenHash, previous.AgentTokenGeneration, previous.AgentTokenPrevious)
	}

	status, err := st.GetHostTokenStatus(ctx, ws, hostID, wantExpiry.Add(-time.Nanosecond))
	if err != nil {
		t.Fatalf("GetHostTokenStatus: %v", err)
	}
	if !status.Active || !status.OverlapActive || status.Generation != 1 || status.PreviousValidUntil == nil || !status.PreviousValidUntil.Equal(wantExpiry) {
		t.Fatalf("verification mutated token state: %+v", status)
	}

	a.now = func() time.Time { return wantExpiry }
	if _, err := a.VerifyAgentToken(ctx, rawOld); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("previous token at exact expiry error = %v, want ErrInvalidToken", err)
	}
	if _, err := a.VerifyAgentToken(ctx, rawNew); err != nil {
		t.Fatalf("primary token near expiry failed: %v", err)
	}

	rawNext, nextHash, _, err := a.GenerateToken("vfa")
	if err != nil {
		t.Fatalf("GenerateToken next: %v", err)
	}
	immediate, err := st.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID:        ws,
		HostID:             hostID,
		ExpectedGeneration: 1,
		NewHash:            nextHash,
		Grace:              0,
		Mode:               store.HostTokenRotateModeImmediate,
		Audit:              testTokenAuditParams(ws, "aud_auth_rot_2", wantExpiry),
		NowFunc:            func() time.Time { return wantExpiry },
	})
	if err != nil {
		t.Fatalf("RotateHostToken immediate: %v", err)
	}
	if immediate.Generation != 2 || immediate.PreviousValidUntil != nil {
		t.Fatalf("unexpected immediate rotation: %+v", immediate)
	}
	if _, err := a.VerifyAgentToken(ctx, rawOld); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked previous token error = %v, want ErrInvalidToken", err)
	}
	if _, err := a.VerifyAgentToken(ctx, rawNew); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked primary token error = %v, want ErrInvalidToken", err)
	}
	nextPrincipal, err := a.VerifyAgentToken(ctx, rawNext)
	if err != nil {
		t.Fatalf("VerifyAgentToken next: %v", err)
	}
	if nextPrincipal.AgentTokenGeneration != 2 || nextPrincipal.AgentTokenPrevious || nextPrincipal.AgentTokenHash != nextHash {
		t.Fatalf("unexpected next principal metadata: %+v", nextPrincipal)
	}

	if _, err := st.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID:        ws,
		HostID:             hostID,
		ExpectedGeneration: 2,
		Target:             store.HostTokenRevokeTargetAll,
		Audit:              testTokenAuditParams(ws, "aud_auth_rev_1", wantExpiry),
		NowFunc:            func() time.Time { return wantExpiry },
	}); err != nil {
		t.Fatalf("RevokeHostToken all: %v", err)
	}
	if _, err := a.VerifyAgentToken(ctx, rawNext); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoke-all token error = %v, want ErrInvalidToken", err)
	}
	if _, err := a.VerifyAgentToken(ctx, "vfa_unknown"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown token error = %v, want ErrInvalidToken", err)
	}
}

type busyAgentMatchStore struct {
	store.Store
}

func (s *busyAgentMatchStore) MatchHostByAgentTokenHash(ctx context.Context, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	return nil, store.ErrBusy
}

func TestVerifyAgentTokenPreservesBusyError(t *testing.T) {
	t.Parallel()
	a, st := newTestAuth(t)
	a.st = &busyAgentMatchStore{Store: st}
	if _, err := a.VerifyAgentToken(context.Background(), "vfa_any"); !errors.Is(err, store.ErrBusy) {
		t.Fatalf("VerifyAgentToken busy err = %v, want store.ErrBusy", err)
	}
}
