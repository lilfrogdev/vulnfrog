package service_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func testBaselineAuditBuilder(prefix string) func(models.EBPFBaseline, time.Time) (store.GovernanceAuditAppendParams, error) {
	seq := 0
	return func(b models.EBPFBaseline, at time.Time) (store.GovernanceAuditAppendParams, error) {
		seq++
		payload := fmt.Sprintf(`{"action":%q,"baseline_id":%q,"status":%q}`, prefix, b.ID, b.Status)
		return store.GovernanceAuditAppendParams{
			WorkspaceID: b.WorkspaceID,
			EventID:     fmt.Sprintf("aud_%s_%d", prefix, seq),
			EventTimeMs: at.UTC().UnixMilli(),
			PayloadHash: sha256.Sum256([]byte(payload)),
			PayloadJSON: payload,
			Now:         at.UTC(),
		}, nil
	}
}

type baselineBatchStore struct {
	store.Store
	loads  int
	writes int
	failAt int
}

func (s *baselineBatchStore) ListEBPFBaselines(ctx context.Context, ws string, f store.EBPFBaselineFilter) ([]models.EBPFBaseline, error) {
	s.loads++
	return s.Store.ListEBPFBaselines(ctx, ws, f)
}

func (s *baselineBatchStore) UpsertEBPFBaseline(ctx context.Context, b models.EBPFBaseline) (*models.EBPFBaseline, error) {
	s.writes++
	if s.writes == s.failAt {
		return nil, store.ErrBusy
	}
	return s.Store.UpsertEBPFBaseline(ctx, b)
}

func newBaselineService(t *testing.T) (*service.EBPFBaselineService, *baselineBatchStore) {
	t.Helper()
	s := &baselineBatchStore{Store: testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)}
	if err := s.UpsertHost(t.Context(), models.Host{ID: "host", Hostname: "host", WorkspaceID: models.DefaultWorkspaceID, CreatedAt: time.Unix(1770000000, 0)}); err != nil {
		t.Fatal(err)
	}
	return service.NewEBPFBaselineService(s, ebpf.BaselineConfig{MinObservations: 2, MinLearningWindow: time.Hour, MaxProfilesPerHost: 2}), s
}

func TestEBPFBaselineBatchCommitRetryAndPIDIsolation(t *testing.T) {
	s, st := newBaselineService(t)
	ctx, ws, now := t.Context(), models.DefaultWorkspaceID, time.Unix(1770000000, 1234).UTC()
	begin := func() *service.EBPFBaselineBatch {
		t.Helper()
		b, err := s.BeginHostBatch(ctx, ws, "host")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	parent := models.RuntimeEvent{HostID: "untrusted", WorkspaceID: "untrusted", Kind: models.RuntimeKindExec, Comm: "parent", PID: 11}
	child := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "child", PPID: 11, PID: 12}
	abandoned := begin()
	abandoned.EvaluateEvent(&parent, nil, now)
	if r := begin().EvaluateEvent(&child, nil, now); r.Profile.Processes[0].ParentComm != "" {
		t.Fatal("uncommitted PID became visible")
	}
	b := begin()
	pr := b.EvaluateEvent(&parent, nil, now)
	pr.Profile.Processes[0].Comm = "mutated"
	r := b.EvaluateEvent(&child, nil, now)
	if r.Profile.HostID != "host" || r.Profile.WorkspaceID != ws || r.Profile.Processes[0].ParentComm != "parent" || st.loads != 3 || st.writes != 0 {
		t.Fatalf("staged event: %+v loads=%d writes=%d", r.Profile, st.loads, st.writes)
	}
	if _, err := s.Get(ctx, ws, r.BaselineID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("persisted before commit: %v", err)
	}
	if r := b.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "other"}, nil, now); !r.CapacityExceeded || r.ProfileModified {
		t.Fatalf("exceeded capacity: %+v", r)
	}
	st.failAt = 2
	if err := b.Commit(ctx); !errors.Is(err, store.ErrBusy) {
		t.Fatalf("commit failure: %v", err)
	}
	if err := b.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.Commit(ctx); err != nil || st.writes != 3 {
		t.Fatalf("repeated write on retry: %v writes=%d", err, st.writes)
	}
	got, err := s.Get(ctx, ws, pr.BaselineID)
	if err != nil || got.Processes[0].Comm != "parent" {
		t.Fatalf("result aliases staged profile: %+v %v", got, err)
	}
	if got := begin().EvaluateEvent(&child, nil, now.Add(time.Hour)); got.Profile.Processes[0].Count != 2 || len(got.Profile.Processes) != 1 {
		t.Fatalf("committed PID unavailable: %+v", got.Profile.Processes)
	}
	for _, reset := range []func(){func() { s.ResetHost("host") }, func() { s.ResetWorkspace(ws) }} {
		b = begin()
		b.EvaluateEvent(&parent, nil, now)
		if err := b.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		reset()
		r = begin().EvaluateEvent(&child, nil, now)
		if len(r.Profile.Processes) != 2 || r.Profile.Processes[0].ParentComm != "" {
			t.Fatal("reset retained parent")
		}
	}
}

func TestEBPFBaselineServiceLifecycle(t *testing.T) {
	s, st := newBaselineService(t)
	ctx, ws, now := t.Context(), models.DefaultWorkspaceID, time.Unix(1770000000, 0).UTC()
	event := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "server", Exe: "/bin/server"}
	match := []ebpf.DetectionMatch{{RuleID: ebpf.RuleAgenticReconBurst}}
	observe := func(at time.Time, matches []ebpf.DetectionMatch) ebpf.BaselineEvalResult {
		t.Helper()
		b, err := s.BeginHostBatch(ctx, ws, "host")
		if err != nil {
			t.Fatal(err)
		}
		r := b.EvaluateEvent(&event, matches, at)
		if err := b.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := observe(now, match)
	if _, err := s.Promote(ctx, ws, r.BaselineID, "owner", now, testBaselineAuditBuilder("promote_learn")); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("promote learning: %v", err)
	}
	r = observe(now.Add(time.Hour), match)
	if r.SuppressedPrimary || r.BaselineStatus != models.EBPFBaselineStatusCandidate {
		t.Fatalf("candidate: %+v", r)
	}
	if _, err := s.Promote(ctx, ws, r.BaselineID, "owner", now.Add(2*time.Hour), nil); !errors.Is(err, store.ErrEBPFBaselineAuditRequired) {
		t.Fatalf("promote without audit: %v", err)
	}
	cfg := s.Config()
	s.SetConfig(ebpf.BaselineConfig{})
	if _, err := s.Promote(ctx, ws, r.BaselineID, "owner", now, testBaselineAuditBuilder("promote_cfg")); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("old config applied: %v", err)
	}
	s.SetConfig(cfg)
	if _, err := s.Freeze(ctx, ws, r.BaselineID, "owner", now, testBaselineAuditBuilder("freeze_cand")); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("freeze candidate: %v", err)
	}
	if _, err := s.Promote(ctx, ws, r.BaselineID, "owner", now.Add(2*time.Hour), testBaselineAuditBuilder("promote")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Freeze(ctx, ws, r.BaselineID, "admin", now.Add(3*time.Hour), nil); !errors.Is(err, store.ErrEBPFBaselineAuditRequired) {
		t.Fatalf("freeze without audit: %v", err)
	}
	r = observe(now.Add(3*time.Hour), match)
	if !r.SuppressedPrimary || !r.ProfileModified || r.Profile.Processes[0].Count != 3 {
		t.Fatalf("active suppression: %+v", r)
	}
	frozen, err := s.Freeze(ctx, ws, r.BaselineID, "admin", now.Add(4*time.Hour), testBaselineAuditBuilder("freeze"))
	if err != nil {
		t.Fatal(err)
	}
	writes := st.writes
	if r = observe(now.Add(5*time.Hour), match); !r.SuppressedPrimary || r.ProfileModified || st.writes != writes || !reflect.DeepEqual(*r.Profile, frozen.Baseline) {
		t.Fatalf("frozen evaluation: %+v", r)
	}
	event.UID = 123
	if r = observe(now.Add(6*time.Hour), match); r.Deviation == nil || r.SuppressedPrimary || st.writes != writes {
		t.Fatalf("frozen drift: %+v", r)
	}
	event.Comm = "different"
	poison := observe(now, []ebpf.DetectionMatch{{RuleID: ebpf.RuleMemfdExec}})
	if !poison.PoisonedEvent || len(poison.Profile.Processes) != 0 {
		t.Fatalf("initial poison: %+v", poison)
	}
	rows, err := s.List(ctx, ws, store.EBPFBaselineFilter{Status: models.EBPFBaselineStatusLearning})
	if err != nil || len(rows) != 1 || !rows[0].Poisoned {
		t.Fatalf("poison persisted: %+v %v", rows, err)
	}
	event.Comm = "third"
	if !observe(now, nil).CapacityExceeded {
		t.Fatal("profile cap ignored")
	}
	// Existing frozen profile must remain evaluated and un-evicted at host capacity.
	event.Comm, event.UID = "server", 0
	if rAtCap := observe(now.Add(6*time.Hour+time.Minute), match); !rAtCap.SuppressedPrimary || rAtCap.BaselineStatus != models.EBPFBaselineStatusFrozen {
		t.Fatalf("frozen profile evicted or skipped at capacity: %+v", rAtCap)
	}
	if _, err := s.Delete(ctx, ws, r.BaselineID, now.Add(7*time.Hour), nil); !errors.Is(err, store.ErrEBPFBaselineAuditRequired) {
		t.Fatalf("delete without audit: %v", err)
	}
	deleted, err := s.Delete(ctx, ws, r.BaselineID, now.Add(7*time.Hour), testBaselineAuditBuilder("delete"))
	if err != nil || !reflect.DeepEqual(deleted.Baseline, frozen.Baseline) {
		t.Fatalf("delete: %+v %v", deleted, err)
	}
}

func TestEBPFBaselineBatchConcurrencyNonResurrectionAndCapacity(t *testing.T) {
	ctx, ws, now := t.Context(), models.DefaultWorkspaceID, time.Unix(1770000000, 0).UTC()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	if err := st.UpsertHost(ctx, models.Host{ID: "host", Hostname: "host", WorkspaceID: ws, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	cfg := ebpf.BaselineConfig{MinObservations: 3, MinLearningWindow: time.Hour, MaxProfilesPerHost: models.MaxEBPFBaselinesPerHost}
	svcA := service.NewEBPFBaselineService(st, cfg)
	svcB := service.NewEBPFBaselineService(st, cfg)

	// 1. Concurrent replica lossless delta merge in learning and active states.
	evt := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "worker", Exe: "/usr/bin/worker", ContainerName: "ci"}
	seedBatch, err := svcA.BeginHostBatch(ctx, ws, "host")
	if err != nil {
		t.Fatal(err)
	}
	seedRes := seedBatch.EvaluateEvent(&evt, nil, now)
	if err := seedBatch.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	batchA, err := svcA.BeginHostBatch(ctx, ws, "host")
	if err != nil {
		t.Fatal(err)
	}
	batchB, err := svcB.BeginHostBatch(ctx, ws, "host")
	if err != nil {
		t.Fatal(err)
	}
	batchA.EvaluateEvent(&evt, nil, now.Add(30*time.Minute))
	batchB.EvaluateEvent(&evt, nil, now.Add(time.Hour))
	if err := batchA.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := batchB.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	merged, err := svcA.Get(ctx, ws, seedRes.BaselineID)
	if err != nil || merged.ObservationCount != 3 || merged.Processes[0].Count != 3 || merged.Status != models.EBPFBaselineStatusCandidate {
		t.Fatalf("concurrent learning merge lost observations: %+v err=%v", merged, err)
	}
	if _, err := svcA.Promote(ctx, ws, seedRes.BaselineID, "owner", now.Add(2*time.Hour), testBaselineAuditBuilder("promote_conc")); err != nil {
		t.Fatal(err)
	}
	actA, err := svcA.BeginHostBatch(ctx, ws, "host")
	if err != nil {
		t.Fatal(err)
	}
	actB, err := svcB.BeginHostBatch(ctx, ws, "host")
	if err != nil {
		t.Fatal(err)
	}
	actA.EvaluateEvent(&evt, nil, now.Add(3*time.Hour))
	actB.EvaluateEvent(&evt, nil, now.Add(3*time.Hour+time.Second))
	if err := actA.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := actB.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	activeMerged, err := svcA.Get(ctx, ws, seedRes.BaselineID)
	if err != nil || activeMerged.Processes[0].Count != 5 {
		t.Fatalf("concurrent active merge lost hits: %+v err=%v", activeMerged, err)
	}

	// 2. Deleted profile must not be resurrected by an in-flight batch.
	staleBatch, err := svcA.BeginHostBatch(ctx, ws, "host")
	if err != nil {
		t.Fatal(err)
	}
	staleBatch.EvaluateEvent(&evt, nil, now.Add(4*time.Hour))
	if _, err := svcA.Delete(ctx, ws, seedRes.BaselineID, now.Add(4*time.Hour+time.Second), testBaselineAuditBuilder("delete_race")); err != nil {
		t.Fatal(err)
	}
	if err := staleBatch.Commit(ctx); err != nil {
		t.Fatalf("commit after concurrent delete: %v", err)
	}
	if _, err := svcA.Get(ctx, ws, seedRes.BaselineID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted baseline was resurrected: %v", err)
	}

	// 3. Per-key capacity failure on a new profile must still persist poisoning on existing candidates and commit PIDs.
	cand := models.EBPFBaseline{
		ID: "ebl_zzz", WorkspaceID: ws, HostID: "host", WorkloadKey: "host:zzz:/usr/bin/zzz", Status: models.EBPFBaselineStatusCandidate,
		ObservationCount: 50, FirstObservedAt: now, LastObservedAt: now.Add(24 * time.Hour), CreatedAt: now, UpdatedAt: now.Add(24 * time.Hour),
		Processes: []models.EBPFBaselineProcessEntry{{Comm: "zzz", ExePath: "/usr/bin/zzz", ContainerScope: "host", FirstSeenAt: now, LastSeenAt: now.Add(24 * time.Hour), Count: 50}},
	}
	if _, err := st.UpsertEBPFBaseline(ctx, cand); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < models.MaxEBPFBaselinesPerHost-1; i++ {
		if _, err := st.UpsertEBPFBaseline(ctx, models.EBPFBaseline{
			ID: fmt.Sprintf("ebl_fill_%d", i), WorkspaceID: ws, HostID: "host", WorkloadKey: fmt.Sprintf("host:fill%d:/usr/bin/f", i),
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	raceBatch, err := svcA.BeginHostBatch(ctx, ws, "host")
	if err != nil {
		t.Fatal(err)
	}
	// Another replica inserts the 64th profile before raceBatch commits.
	if _, err := st.UpsertEBPFBaseline(ctx, models.EBPFBaseline{
		ID: "ebl_replica_64", WorkspaceID: ws, HostID: "host", WorkloadKey: "host:mmm:/usr/bin/mmm",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	raceBatch.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "aaa", Exe: "/usr/bin/aaa", PID: 700}, nil, now.Add(25*time.Hour))
	raceBatch.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "zzz", Exe: "/usr/bin/zzz", PID: 701, PPID: 700}, []ebpf.DetectionMatch{{RuleID: ebpf.RuleMemfdExec, Severity: models.SeverityCritical}}, now.Add(25*time.Hour))
	if err := raceBatch.Commit(ctx); !errors.Is(err, store.ErrEBPFBaselineCapacity) {
		t.Fatalf("expected ErrEBPFBaselineCapacity, got %v", err)
	}
	poisoned, err := svcA.Get(ctx, ws, "ebl_zzz")
	if err != nil || !poisoned.Poisoned || poisoned.Status != models.EBPFBaselineStatusLearning || poisoned.CriticalAlertCount != 1 {
		t.Fatalf("existing candidate poisoning dropped on sibling capacity error: %+v err=%v", poisoned, err)
	}
	nextBatch, err := svcA.BeginHostBatch(ctx, ws, "host")
	if err != nil {
		t.Fatal(err)
	}
	pidCheck := nextBatch.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "zzz", Exe: "/usr/bin/zzz", PID: 702, PPID: 700}, nil, now.Add(26*time.Hour))
	if len(pidCheck.Profile.Processes) < 2 || pidCheck.Profile.Processes[1].ParentComm != "aaa" {
		t.Fatalf("PID cache was not committed after capacity-only error: %+v", pidCheck.Profile.Processes)
	}
	if err := nextBatch.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// 4. Subsequent clean batches on a poisoned profile must not inflate CriticalAlertCount.
	for i := range 3 {
		cleanBatch, err := svcA.BeginHostBatch(ctx, ws, "host")
		if err != nil {
			t.Fatal(err)
		}
		cleanBatch.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "zzz", Exe: "/usr/bin/zzz", PID: uint32(710 + i)}, nil, now.Add(time.Duration(27+i)*time.Hour))
		if err := cleanBatch.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	afterClean, err := svcA.Get(ctx, ws, "ebl_zzz")
	if err != nil || !afterClean.Poisoned || afterClean.CriticalAlertCount != 1 || afterClean.Status != models.EBPFBaselineStatusLearning {
		t.Fatalf("clean batches inflated critical count or cleared poison: %+v err=%v", afterClean, err)
	}

	// 5. Concurrent replica merges must strictly respect configured small capacity limits.
	if err := st.UpsertHost(ctx, models.Host{ID: "cap-host", Hostname: "cap-host", WorkspaceID: ws, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	smallCfg := ebpf.BaselineConfig{MinObservations: 2, MinLearningWindow: time.Hour, MaxProcessEntries: 1, MaxEgressEntries: 1, MaxProfilesPerHost: 1}
	smallA := service.NewEBPFBaselineService(st, smallCfg)
	smallB := service.NewEBPFBaselineService(st, smallCfg)
	sbA, err := smallA.BeginHostBatch(ctx, ws, "cap-host")
	if err != nil {
		t.Fatal(err)
	}
	sbB, err := smallB.BeginHostBatch(ctx, ws, "cap-host")
	if err != nil {
		t.Fatal(err)
	}
	sbA.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "p1", Exe: "/bin/p1", ContainerName: "app"}, nil, now)
	sbA.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "p1", DestIP: "8.8.8.8", DestPort: 443, ContainerName: "app"}, nil, now)
	sbB.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "p2", Exe: "/bin/p2", ContainerName: "app"}, nil, now.Add(time.Second))
	sbB.EvaluateEvent(&models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "p2", DestIP: "8.8.8.8", DestPort: 8443, ContainerName: "app"}, nil, now.Add(time.Second))
	if err := sbA.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sbB.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	capRows, err := smallA.List(ctx, ws, store.EBPFBaselineFilter{HostID: "cap-host"})
	if err != nil || len(capRows) != 1 || len(capRows[0].Processes) != 1 || len(capRows[0].Egress) != 1 || !capRows[0].ProcessesTruncated || !capRows[0].EgressTruncated {
		t.Fatalf("concurrent merge exceeded configured process/egress caps: %+v err=%v", capRows, err)
	}
	// Concurrent second profile beyond MaxProfilesPerHost=1 must be rejected by DB capacity check.
	pCapB, err := smallB.BeginHostBatch(ctx, ws, "cap-host")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertEBPFBaseline(ctx, models.EBPFBaseline{
		WorkspaceID: ws, HostID: "cap-host", WorkloadKey: "container:container/other",
		CreatedAt: now, UpdatedAt: now,
		BatchDelta: &models.EBPFBaselineDelta{MaxProfilesPerHost: 1},
	}); !errors.Is(err, store.ErrEBPFBaselineCapacity) {
		t.Fatalf("expected ErrEBPFBaselineCapacity for MaxProfilesPerHost=1, got %v", err)
	}
	_ = pCapB
}
