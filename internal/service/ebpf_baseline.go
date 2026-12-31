package service

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	pendingBaselineCommitTTL   = 15 * time.Minute
	maxPendingBaselineHosts    = 4096
	maxPendingBaselineFindings = 4096
)

type ebpfBaselineAtomicStore interface {
	UpsertEBPFBaselinesAtomic(ctx context.Context, baselines []models.EBPFBaseline) ([]*models.EBPFBaseline, []error, error)
}

type PendingBaselineCommit struct {
	Batch    *EBPFBaselineBatch
	Pending  map[string][]models.Finding
	StoredAt time.Time
}

type pendingBaselineHostKey struct {
	workspaceID string
	hostID      string
}

type EBPFBaselineService struct {
	store     store.EBPFBaselineStore
	engine    *ebpf.BaselineEngine
	mu        sync.RWMutex
	cfg       ebpf.BaselineConfig
	pendingMu sync.Mutex
	pending   map[pendingBaselineHostKey]*PendingBaselineCommit
}

func NewEBPFBaselineService(st store.Store, cfg ebpf.BaselineConfig) *EBPFBaselineService {
	return &EBPFBaselineService{
		store:   st,
		engine:  ebpf.NewBaselineEngine(cfg),
		cfg:     cfg.Normalized(),
		pending: make(map[pendingBaselineHostKey]*PendingBaselineCommit),
	}
}

func (s *EBPFBaselineService) Config() ebpf.BaselineConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *EBPFBaselineService) SetConfig(cfg ebpf.BaselineConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg.Normalized()
}

func (s *EBPFBaselineService) List(ctx context.Context, workspaceID string, filter store.EBPFBaselineFilter) ([]models.EBPFBaseline, error) {
	return s.store.ListEBPFBaselines(ctx, workspaceID, filter)
}

func (s *EBPFBaselineService) Get(ctx context.Context, workspaceID, baselineID string) (*models.EBPFBaseline, error) {
	return s.store.GetEBPFBaseline(ctx, workspaceID, baselineID)
}

func (s *EBPFBaselineService) Promote(ctx context.Context, workspaceID, baselineID, actor string, now time.Time, buildAudit func(models.EBPFBaseline, time.Time) (store.GovernanceAuditAppendParams, error)) (*store.UpdateEBPFBaselineStatusResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cfg := s.Config()
	return s.store.UpdateEBPFBaselineStatus(ctx, store.UpdateEBPFBaselineStatusParams{
		WorkspaceID: workspaceID, BaselineID: baselineID, Actor: actor, Now: now, BuildAudit: buildAudit,
		ExpectedStatuses: []models.EBPFBaselineStatus{models.EBPFBaselineStatusCandidate},
		NewStatus:        models.EBPFBaselineStatusActive, RequireClean: true,
		MinObservations: cfg.MinObservations, MinLearningWindow: cfg.MinLearningWindow,
	})
}

func (s *EBPFBaselineService) Freeze(ctx context.Context, workspaceID, baselineID, actor string, now time.Time, buildAudit func(models.EBPFBaseline, time.Time) (store.GovernanceAuditAppendParams, error)) (*store.UpdateEBPFBaselineStatusResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return s.store.UpdateEBPFBaselineStatus(ctx, store.UpdateEBPFBaselineStatusParams{
		WorkspaceID: workspaceID, BaselineID: baselineID, Actor: actor, Now: now, BuildAudit: buildAudit,
		ExpectedStatuses: []models.EBPFBaselineStatus{models.EBPFBaselineStatusActive},
		NewStatus:        models.EBPFBaselineStatusFrozen,
	})
}

func (s *EBPFBaselineService) Delete(ctx context.Context, workspaceID, baselineID string, now time.Time, buildAudit func(models.EBPFBaseline, time.Time) (store.GovernanceAuditAppendParams, error)) (*store.DeleteEBPFBaselineResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return s.store.DeleteEBPFBaseline(ctx, store.DeleteEBPFBaselineParams{
		WorkspaceID: workspaceID, BaselineID: baselineID, Now: now, BuildAudit: buildAudit,
	})
}

func (s *EBPFBaselineService) ResetHost(hostID string) {
	s.engine.ResetHost(hostID)
	s.pendingMu.Lock()
	for k := range s.pending {
		if k.hostID == hostID {
			delete(s.pending, k)
		}
	}
	s.pendingMu.Unlock()
}

func (s *EBPFBaselineService) ResetWorkspace(workspaceID string) {
	s.engine.ResetWorkspace(workspaceID)
	s.pendingMu.Lock()
	for k := range s.pending {
		if k.workspaceID == workspaceID {
			delete(s.pending, k)
		}
	}
	s.pendingMu.Unlock()
}

func (s *EBPFBaselineService) SavePendingCommit(workspaceID, hostID string, batch *EBPFBaselineBatch, pendingFindings map[string][]models.Finding, now time.Time) {
	if batch == nil || workspaceID == "" || hostID == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	copied := make(map[string][]models.Finding, len(pendingFindings))
	total := 0
	for id, list := range pendingFindings {
		if total+len(list) > maxPendingBaselineFindings {
			copied[id] = nil
			continue
		}
		cloned := make([]models.Finding, len(list))
		copy(cloned, list)
		copied[id] = cloned
		total += len(cloned)
	}
	key := pendingBaselineHostKey{workspaceID: workspaceID, hostID: hostID}
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	s.prunePendingLocked(now)
	if len(s.pending) >= maxPendingBaselineHosts {
		var oldestKey pendingBaselineHostKey
		var oldestAt time.Time
		first := true
		for k, v := range s.pending {
			if first || v.StoredAt.Before(oldestAt) {
				oldestKey, oldestAt, first = k, v.StoredAt, false
			}
		}
		if !first {
			delete(s.pending, oldestKey)
		}
	}
	s.pending[key] = &PendingBaselineCommit{Batch: batch, Pending: copied, StoredAt: now}
}

// ResumePendingCommit retries an uncommitted post-log-append baseline batch before new work.
func (s *EBPFBaselineService) ResumePendingCommit(ctx context.Context, workspaceID, hostID string, now time.Time) (*PendingBaselineCommit, error) {
	if workspaceID == "" || hostID == "" {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := pendingBaselineHostKey{workspaceID: workspaceID, hostID: hostID}
	s.pendingMu.Lock()
	s.prunePendingLocked(now)
	p := s.pending[key]
	s.pendingMu.Unlock()
	if p == nil {
		return nil, nil
	}
	if err := p.Batch.Commit(ctx); err != nil && !errors.Is(err, store.ErrEBPFBaselineCapacity) {
		return nil, err
	}
	s.pendingMu.Lock()
	if s.pending[key] == p {
		delete(s.pending, key)
	}
	s.pendingMu.Unlock()
	return p, nil
}

func (s *EBPFBaselineService) prunePendingLocked(now time.Time) {
	cutoff := now.Add(-pendingBaselineCommitTTL)
	for k, v := range s.pending {
		if v == nil || v.StoredAt.Before(cutoff) {
			delete(s.pending, k)
		}
	}
}

type EBPFBaselineBatch struct {
	store       store.EBPFBaselineStore
	workspaceID string
	hostID      string
	cfg         ebpf.BaselineConfig
	engine      *ebpf.BaselineEngine
	commitPIDs  func()
	profiles    map[string]*models.EBPFBaseline
	existing    map[string]string
	deltas      map[string]*models.EBPFBaselineDelta
	dirty       map[string]bool
}

func (s *EBPFBaselineService) BeginHostBatch(ctx context.Context, workspaceID, hostID string) (*EBPFBaselineBatch, error) {
	if workspaceID == "" || hostID == "" {
		return nil, store.ErrNotFound
	}
	rows, err := s.List(ctx, workspaceID, store.EBPFBaselineFilter{HostID: hostID})
	if err != nil {
		return nil, err
	}
	cfg := s.Config()
	engine, commitPIDs := s.engine.StageHost(workspaceID, hostID, cfg)
	b := &EBPFBaselineBatch{
		store: s.store, workspaceID: workspaceID, hostID: hostID, cfg: cfg,
		engine: engine, commitPIDs: commitPIDs,
		profiles: make(map[string]*models.EBPFBaseline, len(rows)),
		existing: make(map[string]string, len(rows)),
		deltas:   make(map[string]*models.EBPFBaselineDelta),
		dirty:    make(map[string]bool),
	}
	for i := range rows {
		b.profiles[rows[i].WorkloadKey] = &rows[i]
		b.existing[rows[i].WorkloadKey] = rows[i].ID
	}
	return b, nil
}

func (b *EBPFBaselineBatch) EvaluateEvent(evt *models.RuntimeEvent, matches []ebpf.DetectionMatch, now time.Time) ebpf.BaselineEvalResult {
	if evt == nil || b.commitPIDs == nil {
		return ebpf.BaselineEvalResult{}
	}
	event := *evt
	event.WorkspaceID, event.HostID = b.workspaceID, b.hostID
	key, scope := ebpf.NormalizeWorkloadKey(&event)
	profile := b.profiles[key]
	if profile == nil && len(b.profiles) >= b.cfg.MaxProfilesPerHost {
		b.engine.TrackExecPID(&event)
		return ebpf.BaselineEvalResult{WorkloadKey: key, ContainerScope: scope, CapacityExceeded: true}
	}
	r := b.engine.ObserveEvent(profile, &event, matches, now)
	if r.ProfileModified {
		b.profiles[key] = ebpf.CloneEBPFBaseline(r.Profile)
		b.recordDelta(key, r)
		b.dirty[key] = true
	}
	return r
}

func (b *EBPFBaselineBatch) recordDelta(key string, r ebpf.BaselineEvalResult) {
	d := b.deltas[key]
	if d == nil {
		d = &models.EBPFBaselineDelta{
			MinObservations:    b.cfg.MinObservations,
			MinLearningWindow:  b.cfg.MinLearningWindow,
			MaxProcessEntries:  b.cfg.MaxProcessEntries,
			MaxEgressEntries:   b.cfg.MaxEgressEntries,
			MaxProfilesPerHost: b.cfg.MaxProfilesPerHost,
		}
		b.deltas[key] = d
	}
	if r.ObservedLearning {
		d.ObservationDelta++
	}
	if r.PoisonedEvent {
		d.CriticalAlertDelta++
	}
	if r.ObservedProcess != nil {
		p := *r.ObservedProcess
		if idx := slices.IndexFunc(d.ProcessDeltas, func(cur models.EBPFBaselineProcessEntry) bool {
			return cur.Comm == p.Comm && cur.ExePath == p.ExePath && cur.ParentComm == p.ParentComm && cur.UID == p.UID && cur.ContainerScope == p.ContainerScope
		}); idx >= 0 {
			d.ProcessDeltas[idx].Count += p.Count
			if p.FirstSeenAt.Before(d.ProcessDeltas[idx].FirstSeenAt) {
				d.ProcessDeltas[idx].FirstSeenAt = p.FirstSeenAt
			}
			if p.LastSeenAt.After(d.ProcessDeltas[idx].LastSeenAt) {
				d.ProcessDeltas[idx].LastSeenAt = p.LastSeenAt
			}
		} else {
			d.ProcessDeltas = append(d.ProcessDeltas, p)
		}
	}
	if r.ObservedEgress != nil {
		e := *r.ObservedEgress
		if idx := slices.IndexFunc(d.EgressDeltas, func(cur models.EBPFBaselineEgressEntry) bool {
			return cur.Comm == e.Comm && cur.DstPort == e.DstPort && cur.Proto == e.Proto && cur.DstScope == e.DstScope
		}); idx >= 0 {
			d.EgressDeltas[idx].Count += e.Count
			if e.FirstSeenAt.Before(d.EgressDeltas[idx].FirstSeenAt) {
				d.EgressDeltas[idx].FirstSeenAt = e.FirstSeenAt
			}
			if e.LastSeenAt.After(d.EgressDeltas[idx].LastSeenAt) {
				d.EgressDeltas[idx].LastSeenAt = e.LastSeenAt
			}
		} else {
			d.EgressDeltas = append(d.EgressDeltas, e)
		}
	}
}

// Commit persists dirty profiles (existing/poisoned first) after runtime log append succeeds.
func (b *EBPFBaselineBatch) Commit(ctx context.Context) error {
	keys := slices.Collect(maps.Keys(b.dirty))
	slices.SortFunc(keys, func(a, c string) int {
		aExist, cExist := b.existing[a] != "", b.existing[c] != ""
		if aExist != cExist {
			if aExist {
				return -1
			}
			return 1
		}
		aPoison, cPoison := b.profiles[a] != nil && b.profiles[a].Poisoned, b.profiles[c] != nil && b.profiles[c].Poisoned
		if aPoison != cPoison {
			if aPoison {
				return -1
			}
			return 1
		}
		return cmp.Compare(a, c)
	})
	stagedKeys := make([]string, 0, len(keys))
	staged := make([]models.EBPFBaseline, 0, len(keys))
	for _, key := range keys {
		profile := ebpf.CloneEBPFBaseline(b.profiles[key])
		if profile == nil {
			delete(b.dirty, key)
			continue
		}
		if existingID := b.existing[key]; existingID != "" {
			profile.ID = existingID
			profile.RequireExisting = true
		}
		if d := b.deltas[key]; d != nil {
			copyDelta := *d
			copyDelta.ProcessDeltas = slices.Clone(d.ProcessDeltas)
			copyDelta.EgressDeltas = slices.Clone(d.EgressDeltas)
			profile.BatchDelta = &copyDelta
		}
		stagedKeys = append(stagedKeys, key)
		staged = append(staged, *profile)
	}
	var capErr error
	if atomicStore, ok := b.store.(ebpfBaselineAtomicStore); ok && len(staged) > 1 {
		saved, itemErrs, err := atomicStore.UpsertEBPFBaselinesAtomic(ctx, staged)
		if err != nil {
			return err
		}
		for i, key := range stagedKeys {
			if errors.Is(itemErrs[i], store.ErrEBPFBaselineCapacity) {
				capErr = itemErrs[i]
				delete(b.dirty, key)
				delete(b.deltas, key)
				delete(b.profiles, key)
				continue
			}
			if errors.Is(itemErrs[i], store.ErrNotFound) && staged[i].RequireExisting {
				delete(b.dirty, key)
				delete(b.deltas, key)
				delete(b.profiles, key)
				delete(b.existing, key)
				continue
			}
			if saved[i] != nil {
				b.profiles[key] = saved[i]
				b.existing[key] = saved[i].ID
			}
			delete(b.dirty, key)
			delete(b.deltas, key)
		}
	} else {
		for i, key := range stagedKeys {
			saved, err := b.store.UpsertEBPFBaseline(ctx, staged[i])
			if errors.Is(err, store.ErrEBPFBaselineCapacity) {
				capErr = err
				delete(b.dirty, key)
				delete(b.deltas, key)
				delete(b.profiles, key)
				continue
			}
			if errors.Is(err, store.ErrNotFound) && staged[i].RequireExisting {
				delete(b.dirty, key)
				delete(b.deltas, key)
				delete(b.profiles, key)
				delete(b.existing, key)
				continue
			}
			if err != nil {
				return err
			}
			if saved != nil {
				b.profiles[key] = saved
				b.existing[key] = saved.ID
			}
			delete(b.dirty, key)
			delete(b.deltas, key)
		}
	}
	if b.commitPIDs != nil {
		b.commitPIDs()
		b.commitPIDs = nil
	}
	return capErr
}
