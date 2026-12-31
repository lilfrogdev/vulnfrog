package store

import (
	"context"
	"time"
)

type HACoordinator interface {
	AllowRateLimit(ctx context.Context, bucketKey string, limit int, window time.Duration, now time.Time) (allowed bool, remaining int, resetAt time.Time, err error)
	AcquireStreamLease(ctx context.Context, workspaceID, principalID, streamID string, maxStreams int, ttl time.Duration, now time.Time) (acquired bool, err error)
	RenewStreamLease(ctx context.Context, workspaceID, principalID, streamID string, ttl time.Duration, now time.Time) (renewed bool, err error)
	ReleaseStreamLease(ctx context.Context, workspaceID, principalID, streamID string) error
	ClaimReplayNonce(ctx context.Context, scope, nonceHash string, expiresAt, now time.Time) (claimed bool, err error)
	PruneExpiredHAState(ctx context.Context, now time.Time) error
}
