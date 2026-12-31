package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var (
	ErrEBPFBaselineCapacity      = errors.New("ebpf baseline host profile capacity reached")
	ErrEBPFBaselineAuditRequired = errors.New("ebpf baseline governance audit is required")
)

type EBPFBaselineFilter struct {
	HostID      string
	Status      models.EBPFBaselineStatus
	WorkloadKey string
	Limit       int
}

type EBPFBaselineAuditBuilder func(models.EBPFBaseline, time.Time) (GovernanceAuditAppendParams, error)

type UpdateEBPFBaselineStatusParams struct {
	WorkspaceID       string
	BaselineID        string
	ExpectedStatuses  []models.EBPFBaselineStatus
	NewStatus         models.EBPFBaselineStatus
	Actor             string
	Now               time.Time
	RequireClean      bool
	MinObservations   int64
	MinLearningWindow time.Duration
	Audit             *GovernanceAuditAppendParams
	BuildAudit        EBPFBaselineAuditBuilder
}

type UpdateEBPFBaselineStatusResult struct {
	Baseline    models.EBPFBaseline
	AuditResult *GovernanceAuditAppendResult
}

type DeleteEBPFBaselineParams struct {
	WorkspaceID string
	BaselineID  string
	Now         time.Time
	Audit       *GovernanceAuditAppendParams
	BuildAudit  EBPFBaselineAuditBuilder
}

type DeleteEBPFBaselineResult struct {
	Baseline    models.EBPFBaseline
	AuditResult *GovernanceAuditAppendResult
}

type EBPFBaselineStore interface {
	UpsertEBPFBaseline(ctx context.Context, baseline models.EBPFBaseline) (*models.EBPFBaseline, error)
	GetEBPFBaseline(ctx context.Context, workspaceID, baselineID string) (*models.EBPFBaseline, error)
	ListEBPFBaselines(ctx context.Context, workspaceID string, filter EBPFBaselineFilter) ([]models.EBPFBaseline, error)
	UpdateEBPFBaselineStatus(ctx context.Context, params UpdateEBPFBaselineStatusParams) (*UpdateEBPFBaselineStatusResult, error)
	DeleteEBPFBaseline(ctx context.Context, params DeleteEBPFBaselineParams) (*DeleteEBPFBaselineResult, error)
}

func EBPFBaselineMaxProfiles(b *models.EBPFBaseline) int {
	limit := models.MaxEBPFBaselinesPerHost
	if b != nil && b.BatchDelta != nil && b.BatchDelta.MaxProfilesPerHost > 0 && b.BatchDelta.MaxProfilesPerHost < limit {
		return b.BatchDelta.MaxProfilesPerHost
	}
	return limit
}

func PrepareEBPFBaseline(in models.EBPFBaseline) *models.EBPFBaseline {
	maxProc := models.MaxEBPFBaselineProcessEntries
	maxEgress := models.MaxEBPFBaselineEgressEntries
	if in.BatchDelta != nil {
		if in.BatchDelta.MaxProcessEntries > 0 && in.BatchDelta.MaxProcessEntries < maxProc {
			maxProc = in.BatchDelta.MaxProcessEntries
		}
		if in.BatchDelta.MaxEgressEntries > 0 && in.BatchDelta.MaxEgressEntries < maxEgress {
			maxEgress = in.BatchDelta.MaxEgressEntries
		}
	}
	if len(in.Processes) > maxProc {
		in.Processes = in.Processes[:maxProc]
		in.ProcessesTruncated = true
	}
	if len(in.Egress) > maxEgress {
		in.Egress = in.Egress[:maxEgress]
		in.EgressTruncated = true
	}
	if in.BatchDelta != nil {
		d := *in.BatchDelta
		if len(d.ProcessDeltas) > maxProc {
			d.ProcessDeltas = d.ProcessDeltas[:maxProc]
		}
		if len(d.EgressDeltas) > maxEgress {
			d.EgressDeltas = d.EgressDeltas[:maxEgress]
		}
		in.BatchDelta = &d
	}
	b := ebpf.CloneEBPFBaseline(&in)
	ebpf.SanitizeEBPFBaseline(b, ebpf.BaselineConfig{MaxProcessEntries: maxProc, MaxEgressEntries: maxEgress})
	if b.ContainerScope == "" {
		b.ContainerScope = "host"
	}
	if b.Status == "" {
		b.Status = models.EBPFBaselineStatusLearning
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = b.UpdatedAt
	}
	if b.UpdatedAt.IsZero() {
		b.UpdatedAt = b.CreatedAt
	}
	return b
}

func MergeEBPFBaseline(cur, next *models.EBPFBaseline) (profile *models.EBPFBaseline, write bool, err error) {
	if cur != nil {
		if next.RequireExisting && (next.ID == "" || cur.ID != next.ID) {
			return nil, false, ErrNotFound
		}
		switch cur.Status {
		case models.EBPFBaselineStatusFrozen:
			return cur, false, nil
		case models.EBPFBaselineStatusActive:
			if next.Status != cur.Status {
				return cur, false, nil
			}
			changed := ebpf.MergeActiveBaselineCounters(cur, next)
			return cur, changed, nil
		}
		if next.BatchDelta != nil {
			ebpf.MergeLearningBaselineDelta(cur, next)
			return cur, true, nil
		}
		next.ID, next.CreatedAt = cur.ID, cur.CreatedAt
		next.PromotedAt, next.PromotedBy = cur.PromotedAt, cur.PromotedBy
		next.FrozenAt, next.FrozenBy = cur.FrozenAt, cur.FrozenBy
		if next.Status == models.EBPFBaselineStatusActive || next.Status == models.EBPFBaselineStatusFrozen {
			next.Status = cur.Status
		}
		if cur.Poisoned || cur.CriticalAlertCount > 0 {
			next.Poisoned = true
			next.CriticalAlertCount = max(cur.CriticalAlertCount, next.CriticalAlertCount)
			if cur.LastCriticalAlertAt != nil && (next.LastCriticalAlertAt == nil || cur.LastCriticalAlertAt.After(*next.LastCriticalAlertAt)) {
				next.LastCriticalAlertAt, next.PoisonedReason = cur.LastCriticalAlertAt, cur.PoisonedReason
			}
			if next.PoisonedReason == "" {
				next.PoisonedReason = cur.PoisonedReason
			}
		}
	} else {
		if next.RequireExisting {
			return nil, false, ErrNotFound
		}
		if next.Status == models.EBPFBaselineStatusActive || next.Status == models.EBPFBaselineStatusFrozen {
			return nil, false, ErrInvalidTransition
		}
		if next.ID == "" {
			next.ID = id.New("ebl")
		}
	}
	if !models.ValidEBPFBaselineStatus(next.Status) || next.ObservationCount < 0 || next.CriticalAlertCount < 0 {
		return nil, false, ErrInvalidTransition
	}
	if next.Poisoned || next.CriticalAlertCount > 0 {
		next.Poisoned, next.Status = true, models.EBPFBaselineStatusLearning
	}
	return next, true, nil
}

func (p UpdateEBPFBaselineStatusParams) Apply(b *models.EBPFBaseline) error {
	if !slices.Contains(p.ExpectedStatuses, b.Status) {
		return ErrInvalidTransition
	}
	if p.RequireClean && (b.Poisoned || b.CriticalAlertCount != 0 ||
		p.MinObservations > 0 && b.ObservationCount < p.MinObservations ||
		p.MinLearningWindow > 0 && b.ObservedSpan() < p.MinLearningWindow) {
		return ErrInvalidTransition
	}
	now := p.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	switch p.NewStatus {
	case models.EBPFBaselineStatusActive:
		if b.Status != models.EBPFBaselineStatusCandidate || b.Poisoned || b.CriticalAlertCount != 0 {
			return ErrInvalidTransition
		}
		b.PromotedAt, b.PromotedBy = &now, p.Actor
	case models.EBPFBaselineStatusFrozen:
		if b.Status != models.EBPFBaselineStatusActive {
			return ErrInvalidTransition
		}
		b.FrozenAt, b.FrozenBy = &now, p.Actor
	default:
		return ErrInvalidTransition
	}
	b.Status, b.UpdatedAt = p.NewStatus, now
	ebpf.SanitizeEBPFBaseline(b, ebpf.BaselineConfig{})
	return nil
}

func EBPFBaselineAudit(b models.EBPFBaseline, now time.Time, audit *GovernanceAuditAppendParams, build EBPFBaselineAuditBuilder) (*GovernanceAuditAppendParams, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if build != nil {
		params, err := build(*ebpf.CloneEBPFBaseline(&b), now.UTC())
		if err != nil {
			return nil, err
		}
		audit = &params
	}
	if audit == nil {
		return nil, ErrEBPFBaselineAuditRequired
	}
	if audit.WorkspaceID != b.WorkspaceID {
		return nil, ErrForbidden
	}
	return audit, nil
}

const EBPFBaselineColumns = `id, workspace_id, host_id, workload_key, container_scope, status,
	observation_count, critical_alert_count, poisoned, poisoned_reason, processes_json, egress_json,
	processes_truncated, egress_truncated, first_observed_at, last_observed_at, last_critical_alert_at,
	promoted_at, promoted_by, frozen_at, frozen_by, created_at, updated_at`

const EBPFBaselineUpsertSQL = `INSERT INTO ebpf_workload_baselines (` + EBPFBaselineColumns + `)
	VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(workspace_id, host_id, workload_key) DO UPDATE SET
	container_scope=excluded.container_scope, status=excluded.status,
	observation_count=excluded.observation_count, critical_alert_count=excluded.critical_alert_count,
	poisoned=excluded.poisoned, poisoned_reason=excluded.poisoned_reason,
	processes_json=excluded.processes_json, egress_json=excluded.egress_json,
	processes_truncated=excluded.processes_truncated, egress_truncated=excluded.egress_truncated,
	first_observed_at=excluded.first_observed_at, last_observed_at=excluded.last_observed_at,
	last_critical_alert_at=excluded.last_critical_alert_at, updated_at=excluded.updated_at`

func (f EBPFBaselineFilter) ListQuery(workspaceID string) (string, []any) {
	query := `SELECT ` + EBPFBaselineColumns + ` FROM ebpf_workload_baselines WHERE workspace_id=?`
	args := []any{workspaceID}
	if f.HostID != "" {
		query += " AND host_id=?"
		args = append(args, f.HostID)
	}
	if f.Status != "" {
		query += " AND status=?"
		args = append(args, f.Status)
	}
	if f.WorkloadKey != "" {
		query += " AND workload_key=?"
		args = append(args, f.WorkloadKey)
	}
	query += " ORDER BY updated_at DESC, id"
	if f.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, f.Limit)
	}
	return query, args
}

func EBPFBaselineValues(b *models.EBPFBaseline) ([]any, error) {
	processes, err := json.Marshal(b.Processes)
	if err != nil {
		return nil, err
	}
	egress, err := json.Marshal(b.Egress)
	if err != nil {
		return nil, err
	}
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z07:00") }
	optional := func(t *time.Time) any {
		if t == nil {
			return nil
		}
		return stamp(*t)
	}
	return []any{b.ID, b.WorkspaceID, b.HostID, b.WorkloadKey, b.ContainerScope, b.Status,
		b.ObservationCount, b.CriticalAlertCount, b.Poisoned, b.PoisonedReason, string(processes), string(egress),
		b.ProcessesTruncated, b.EgressTruncated, stamp(b.FirstObservedAt), stamp(b.LastObservedAt), optional(b.LastCriticalAlertAt),
		optional(b.PromotedAt), b.PromotedBy, optional(b.FrozenAt), b.FrozenBy, stamp(b.CreatedAt), stamp(b.UpdatedAt)}, nil
}

func ScanEBPFBaseline(row interface{ Scan(...any) error }) (*models.EBPFBaseline, error) {
	var b models.EBPFBaseline
	var processes, egress string
	var first, last, created, updated string
	var critical, promoted, frozen *string
	err := row.Scan(&b.ID, &b.WorkspaceID, &b.HostID, &b.WorkloadKey, &b.ContainerScope, &b.Status,
		&b.ObservationCount, &b.CriticalAlertCount, &b.Poisoned, &b.PoisonedReason, &processes, &egress,
		&b.ProcessesTruncated, &b.EgressTruncated, &first, &last, &critical,
		&promoted, &b.PromotedBy, &frozen, &b.FrozenBy, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(processes), &b.Processes); err != nil {
		return nil, err
	}
	if b.Processes == nil {
		b.Processes = []models.EBPFBaselineProcessEntry{}
	}
	if err := json.Unmarshal([]byte(egress), &b.Egress); err != nil {
		return nil, err
	}
	if b.Egress == nil {
		b.Egress = []models.EBPFBaselineEgressEntry{}
	}
	for _, field := range []struct {
		raw string
		dst *time.Time
	}{
		{first, &b.FirstObservedAt}, {last, &b.LastObservedAt}, {created, &b.CreatedAt}, {updated, &b.UpdatedAt},
	} {
		*field.dst, err = time.Parse(time.RFC3339Nano, field.raw)
		if err != nil {
			return nil, err
		}
	}
	for _, field := range []struct {
		raw *string
		dst **time.Time
	}{
		{critical, &b.LastCriticalAlertAt}, {promoted, &b.PromotedAt}, {frozen, &b.FrozenAt},
	} {
		if field.raw != nil {
			t, err := time.Parse(time.RFC3339Nano, *field.raw)
			if err != nil {
				return nil, err
			}
			*field.dst = &t
		}
	}
	return &b, nil
}
