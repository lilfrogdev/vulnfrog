package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var ErrWebhookDelegationDenied = errors.New("webhook token delegation denied")

type WebhookTokenMintParams struct {
	WorkspaceID         string
	WebhookID           string
	ExpectedUpdatedAt   time.Time
	ExpectedURL         string
	CaseID              string
	ExpectedCaseVersion int64
	TriggerFindingID    string
	TriggerEvent        string
	Resource            string
	Token               models.OAuthToken
	Now                 time.Time
	NowFunc             func() time.Time
}

func ComputeWebhookBindingHash(workspaceID, webhookID, webhookUpdatedAt, destinationURL, delegatorType, delegatorUserID, delegatorKeyID, caseID, resource string) []byte {
	parts := []string{workspaceID, webhookID, webhookUpdatedAt, destinationURL, delegatorType, delegatorUserID, delegatorKeyID, caseID, resource}
	total := len("vulnfrog.webhook-binding.v1\x00")
	for _, p := range parts {
		total += 4 + len(p)
	}
	buf := make([]byte, 0, total)
	buf = append(buf, "vulnfrog.webhook-binding.v1\x00"...)
	for _, p := range parts {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(p)))
		buf = append(buf, p...)
	}
	sum := sha256.Sum256(buf)
	out := make([]byte, 32)
	copy(out, sum[:])
	return out
}

type WebhookStore interface {
	UpsertWebhook(ctx context.Context, webhook models.Webhook) error
	UpsertWebhookIfAuthorized(ctx context.Context, webhook models.Webhook, allowTokenWebhook bool) error
	GetWebhook(ctx context.Context, workspaceID, webhookID string) (*models.Webhook, error)
	ListWebhooks(ctx context.Context, workspaceID string) ([]models.Webhook, error)
	DeleteWebhook(ctx context.Context, workspaceID, webhookID string) error
	CreateWebhookDelivery(ctx context.Context, delivery models.WebhookDelivery) error
	ListWebhookDeliveries(ctx context.Context, workspaceID, webhookID string, limit int) ([]models.WebhookDelivery, error)
	GetLastWebhookSentAt(ctx context.Context, workspaceID, webhookID, fingerprint string) (*time.Time, error)
	CountWebhookDeliveriesSince(ctx context.Context, workspaceID, webhookID string, since time.Time) (int, error)
	GetWebhookStorm(ctx context.Context, workspaceID, webhookID string) (models.StormState, error)
	RecordWebhookStorm(ctx context.Context, workspaceID, webhookID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (paused bool, justPaused bool, state models.StormState, err error)
	MintWebhookOAuthTokenAtomic(ctx context.Context, params WebhookTokenMintParams) error
	RevalidateCaseWebhookToken(ctx context.Context, tok models.OAuthToken, now time.Time) error
}
