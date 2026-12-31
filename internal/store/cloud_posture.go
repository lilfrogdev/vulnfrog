package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const MaxCloudPostureJSONBytes = models.MaxCloudPostureJSONBytes
const MaxCloudPostureHistory = 200

var (
	ErrCloudPostureTooLarge = models.ErrCloudPostureTooLarge
	ErrInvalidCloudPosture  = models.ErrInvalidCloudPosture
)

type CloudPostureFilter struct {
	Provider  string
	AccountID string
	Limit     int
	Offset    int
}

type CloudPostureAccountPair struct {
	Latest   models.CloudPostureSnapshot
	Previous *models.CloudPostureSnapshot
}

type CloudPostureStore interface {
	SaveCloudPostureSnapshot(ctx context.Context, snap models.CloudPostureSnapshot) error
	GetCloudPostureSnapshot(ctx context.Context, workspaceID, snapshotID string) (*models.CloudPostureSnapshot, error)
	ListCloudPostureSnapshots(ctx context.Context, workspaceID string, filter CloudPostureFilter) ([]models.CloudPostureSnapshot, error)
	LatestCloudPostureByAccount(ctx context.Context, workspaceID, provider string) ([]models.CloudPostureSnapshot, error)
	LatestCloudPosturePairsByAccount(ctx context.Context, workspaceID, provider string) ([]CloudPostureAccountPair, error)
	DeleteCloudPostureSnapshot(ctx context.Context, workspaceID, snapshotID string) error
}

func CheckCloudScope(ids ...string) error {
	for _, id := range ids {
		if id == "" || len(id) > 512 || strings.TrimSpace(id) != id || !utf8.ValidString(id) || strings.IndexFunc(id, unicode.IsControl) >= 0 {
			return fmt.Errorf("%w: invalid cloud posture identifier", ErrInvalidCloudPosture)
		}
	}
	return nil
}

func CheckCloudSnapshotID(id string) error {
	if !models.ValidCloudSnapshotID(id) {
		return fmt.Errorf("%w: invalid cloud posture snapshot id", ErrInvalidCloudPosture)
	}
	return nil
}

func (f CloudPostureFilter) Normalize(workspaceID string) (CloudPostureFilter, error) {
	f.Provider = strings.ToLower(strings.TrimSpace(f.Provider))
	f.AccountID = strings.TrimSpace(f.AccountID)
	if f.Provider != "" && !models.ValidCloudProvider(f.Provider) {
		return f, fmt.Errorf("%w: invalid cloud provider", ErrInvalidCloudPosture)
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	f.Limit = min(f.Limit, MaxCloudPostureHistory)
	f.Offset = max(f.Offset, 0)
	if f.AccountID != "" {
		return f, CheckCloudScope(workspaceID, f.AccountID)
	}
	return f, CheckCloudScope(workspaceID)
}

type CloudPostureJSON struct {
	Coverage, Assets, Findings []byte
}

func PrepareCloudPosture(s *models.CloudPostureSnapshot) (CloudPostureJSON, error) {
	var data CloudPostureJSON
	if err := CheckCloudScope(s.WorkspaceID); err != nil {
		return data, err
	}
	if err := CheckCloudSnapshotID(s.ID); err != nil {
		return data, err
	}
	workspace, id := s.WorkspaceID, s.ID
	if s.ReceivedAt.IsZero() {
		s.ReceivedAt = time.Now().UTC()
	}
	if s.CollectedAt.IsZero() {
		s.CollectedAt = s.ReceivedAt
	}
	s.CollectedAt = s.CollectedAt.UTC().Truncate(time.Microsecond)
	s.ReceivedAt = s.ReceivedAt.UTC().Truncate(time.Microsecond)
	if err := models.NormalizeAndValidateCloudSnapshot(s); err != nil {
		return data, err
	}
	if s.WorkspaceID != workspace || s.ID != id {
		return data, fmt.Errorf("%w: invalid cloud posture scope after redaction", ErrInvalidCloudPosture)
	}
	var err error
	if data.Coverage, err = json.Marshal(s.Coverage); err != nil {
		return data, err
	}
	if data.Assets, err = json.Marshal(s.Assets); err != nil {
		return data, err
	}
	data.Findings, err = json.Marshal(s.Findings)
	return data, err
}

func GroupCloudPosturePairs(rows []models.CloudPostureSnapshot) []CloudPostureAccountPair {
	pairs := make([]CloudPostureAccountPair, 0, len(rows))
	idxByKey := make(map[string]int, len(rows))
	for _, snap := range rows {
		key := snap.Provider + "\x00" + snap.AccountID
		if idx, exists := idxByKey[key]; !exists {
			idxByKey[key] = len(pairs)
			pairs = append(pairs, CloudPostureAccountPair{Latest: snap})
		} else if pairs[idx].Previous == nil && snap.ID != pairs[idx].Latest.ID {
			prev := snap
			pairs[idx].Previous = &prev
		}
	}
	return pairs
}

func (data CloudPostureJSON) Decode(s *models.CloudPostureSnapshot) error {
	if err := json.Unmarshal(data.Coverage, &s.Coverage); err != nil {
		return err
	}
	if data.Assets == nil && data.Findings == nil {
		return nil
	}
	if err := json.Unmarshal(data.Assets, &s.Assets); err != nil {
		return err
	}
	return json.Unmarshal(data.Findings, &s.Findings)
}
