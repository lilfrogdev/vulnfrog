package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/testkit"
)

type covClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *covClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *covClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type covOSV struct {
	mu    sync.Mutex
	vulns map[string][]analyzer.Vulnerability
	err   error
	keys  []string
}

func (o *covOSV) QueryBatch(_ context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, pkg := range pkgs {
		o.keys = append(o.keys, pkg.Name+"@"+pkg.Version)
	}
	out := make(map[string][]analyzer.Vulnerability)
	for _, pkg := range pkgs {
		key := pkg.Name + "@" + pkg.Version
		if vulns, ok := o.vulns[key]; ok {
			out[key] = vulns
		}
	}
	return out, o.err
}

func (o *covOSV) setError(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.err = err
}

func (o *covOSV) queriedKeys() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.keys...)
}

func (o *covOSV) resetKeys() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.keys = nil
}

type evidenceCoverageEnv struct {
	*testEnv
	srv *api.Server
}

func newEvidenceCoverageEnv(t *testing.T, osv analyzer.OSVQuerier, configure ...func(*api.Options)) *evidenceCoverageEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	opts := api.Options{
		Store:              st,
		Auth:               a,
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	}
	if osv != nil {
		opts.OSVQuerier = osv
	}
	for _, fn := range configure {
		if fn != nil {
			fn(&opts)
		}
	}
	srv := api.NewServer(opts)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &evidenceCoverageEnv{
		testEnv: &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a, serverStore: st, apiServer: srv},
		srv:     srv,
	}
	env.setupAdmin()
	return env
}

func covCompleteReport(at time.Time) models.CollectorReport {
	obsAt := at
	return models.CollectorReport{
		Status:          models.CollectorStatusComplete,
		StartedAt:       at.Add(-5 * time.Second),
		CollectedAt:     at,
		Authoritative:   true,
		CoverageVersion: models.CurrentCoverageVersion,
		SchemaVersion:   models.CurrentEvidenceSchemaVersion,
		Observation: &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &obsAt,
		},
	}
}

func covStartNearExpiry(t *testing.T, clk *covClock, facts models.SnapshotFacts) {
	t.Helper()
	clk.Advance(models.DefaultMaxFreshnessAge - time.Second)
	for name, rep := range facts.CollectorReports {
		if rep.StartedAt.IsZero() || clk.Now().Sub(rep.StartedAt) >= models.DefaultMaxFreshnessAge || clk.Now().Sub(rep.CollectedAt) >= models.DefaultMaxFreshnessAge {
			t.Fatalf("%s already expired at reevaluation start: %+v", name, rep)
		}
		if ok, reason := models.EvaluateCollectorAuthority(facts, name, models.CollectorAuthorityOptions{ReferenceNow: clk.Now()}); !ok {
			t.Fatalf("%s not authoritative before clock jump: %s", name, reason)
		}
	}
}

func covInstantReport(at time.Time) models.CollectorReport {
	rep := covCompleteReport(at)
	rep.StartedAt = at
	return rep
}

type expiryProbeStore struct {
	store.Store
	clock                     *covClock
	jumpAt                    int32
	checks, expired, attempts atomic.Int32
}

func (s *expiryProbeStore) observe(opts []store.CommitAnalysisOptions) {
	s.attempts.Add(1)
	if len(opts) == 0 || opts[0].Now == nil {
		return
	}
	now := opts[0].Now
	opts[0].Now = func() time.Time {
		if s.checks.Add(1) == s.jumpAt {
			s.clock.Advance(2 * time.Second)
		}
		return now()
	}
}

func (s *expiryProbeStore) CommitHostAnalysisWithOrigin(ctx context.Context, ws, hostID string, rev int64, origin models.AnalysisOrigin, snapID string, findings []models.Finding, drift []models.DriftEvent, now time.Time, opts ...store.CommitAnalysisOptions) ([]models.Finding, *models.Host, error) {
	s.observe(opts)
	rows, host, err := s.Store.CommitHostAnalysisWithOrigin(ctx, ws, hostID, rev, origin, snapID, findings, drift, now, opts...)
	if errors.Is(err, store.ErrEvidenceExpired) {
		s.expired.Add(1)
	}
	return rows, host, err
}

func (s *expiryProbeStore) ResolveStaleHostFindings(ctx context.Context, ws, hostID string, rev int64, collected time.Time, ids []string, cutoff, now time.Time, opts ...store.CommitAnalysisOptions) (int64, *models.Host, error) {
	s.observe(opts)
	n, host, err := s.Store.ResolveStaleHostFindings(ctx, ws, hostID, rev, collected, ids, cutoff, now, opts...)
	if errors.Is(err, store.ErrEvidenceExpired) {
		s.expired.Add(1)
	}
	return n, host, err
}

func (s *expiryProbeStore) AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx context.Context, ws string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fim []models.Finding, meta *models.SnapshotEvidenceMeta, enqueue bool, baseURL string, maxPending int, confirm store.AgentTokenConfirmation, opts ...store.CommitAnalysisOptions) (*models.Host, *models.AnalysisJob, *store.AgentTokenConfirmResult, error) {
	if len(fim) != 0 {
		s.observe(opts)
	}
	updated, job, confirmed, err := s.Store.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws, host, snap, drift, fim, meta, enqueue, baseURL, maxPending, confirm, opts...)
	if errors.Is(err, store.ErrEvidenceExpired) {
		s.expired.Add(1)
	}
	return updated, job, confirmed, err
}

func covUnknownReport(reason string, at time.Time) models.CollectorReport {
	obsAt := at
	return models.CollectorReport{
		Status:          models.CollectorStatusPartial,
		StartedAt:       at.Add(-5 * time.Second),
		CollectedAt:     at,
		Authoritative:   false,
		CoverageVersion: models.CurrentCoverageVersion,
		SchemaVersion:   models.CurrentEvidenceSchemaVersion,
		Observation: &models.Observation{
			State:         models.ObservationStateUnknown,
			Reason:        reason,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &obsAt,
		},
	}
}

func covBaseFacts(now time.Time) models.SnapshotFacts {
	obsAt := now
	return models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		AgentCapabilities: []string{
			models.CapabilityEvidenceCoverageV1,
			models.CapabilityProcessExeInspection,
			models.CapabilityContainerPreloadCheck,
			models.CapabilityKernelPosture,
		},
		Host: models.HostMetadata{
			Hostname:          "coverage-host",
			OS:                "linux",
			Distro:            "debian",
			DistroVersion:     "12.5",
			Kernel:            "6.1.0-27-amd64",
			KernelVersion:     "Linux version 6.1.0-27-amd64",
			KernelBuild:       "6.1.119-1",
			Arch:              "amd64",
			UptimeSeconds:     3600,
			IPs:               []string{"10.0.0.5"},
			AgentVersion:      "0.22.0",
			KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt},
			KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
		},
		Ports:    []models.ListeningSocket{},
		Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{}},
		SSH:      models.SSHConfig{Present: false},
		Docker:   models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		Packages: []models.PackageInfo{{
			Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64",
			Ecosystem: "Debian", Manager: "dpkg", Source: "linux",
		}},
		FIM: []models.FIMEntry{{
			Path:          "/etc/ld.so.preload",
			Exists:        false,
			MissingReason: "not_found",
			Observation:   &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt},
		}},
		CollectorReports: map[string]models.CollectorReport{
			"host":     covCompleteReport(now),
			"packages": covCompleteReport(now),
			"ports": func() models.CollectorReport {
				r := covCompleteReport(now)
				complete := true
				r.PortsCompleteFamilies = &complete
				return r
			}(),
			"firewall":  covCompleteReport(now),
			"ssh":       covCompleteReport(now),
			"docker":    covCompleteReport(now),
			"processes": covCompleteReport(now),
			"fim":       covCompleteReport(now),
		},
	}
}

func covPreloadContainer(fullID, name string, obs *models.Observation, sha string) models.DockerContainer {
	id := fullID
	if len(id) > 12 {
		id = id[:12]
	}
	return models.DockerContainer{
		ID:                 id,
		FullID:             fullID,
		Runtime:            "docker",
		Name:               name,
		Image:              "app:1",
		State:              "running",
		PreloadObservation: obs,
		PreloadSHA256:      sha,
	}
}

func covAbsentPreloadObs(at time.Time) *models.Observation {
	return &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at}
}

func covPresentPreloadObs(at time.Time) *models.Observation {
	return &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at}
}

func covIngestSyncErr(env *evidenceCoverageEnv, token string, facts models.SnapshotFacts, collectedAt time.Time) (models.SeverityCounts, error) {
	body := map[string]any{"facts": facts}
	if !collectedAt.IsZero() {
		body["collected_at"] = collectedAt
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return models.SeverityCounts{}, err
	}
	req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/ingest/snapshot", strings.NewReader(string(raw)))
	if err != nil {
		return models.SeverityCounts{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := env.client.Do(req)
	if err != nil {
		return models.SeverityCounts{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return models.SeverityCounts{}, fmt.Errorf("ingest status = %d, want 200", resp.StatusCode)
	}
	var out struct {
		SnapshotID    string                `json:"snapshot_id"`
		FindingCounts models.SeverityCounts `json:"finding_counts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return models.SeverityCounts{}, err
	}
	if out.SnapshotID == "" {
		return models.SeverityCounts{}, errors.New("ingest response missing snapshot_id")
	}
	return out.FindingCounts, nil
}

func covIngest(t *testing.T, env *evidenceCoverageEnv, token string, facts models.SnapshotFacts, collectedAt time.Time, async bool) string {
	t.Helper()
	path := "/api/v1/ingest/snapshot"
	if async {
		path += "?async=1"
	}
	body := map[string]any{"facts": facts}
	if !collectedAt.IsZero() {
		body["collected_at"] = collectedAt
	}
	var out struct {
		SnapshotID string `json:"snapshot_id"`
	}
	resp := env.request(http.MethodPost, path, body, token, &out)
	if async {
		requireStatus(t, resp, http.StatusAccepted)
		if !env.srv.WaitBackgroundTimeout(10 * time.Second) {
			t.Fatal("background analysis did not drain")
		}
	} else {
		requireStatus(t, resp, http.StatusOK)
	}
	if out.SnapshotID == "" {
		t.Fatal("ingest response missing snapshot_id")
	}
	return out.SnapshotID
}

func covListFindings(t *testing.T, env *evidenceCoverageEnv, hostID string) []models.Finding {
	t.Helper()
	all, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	return all
}

func covFindingsByRule(t *testing.T, env *evidenceCoverageEnv, hostID, ruleID string) []models.Finding {
	t.Helper()
	all := covListFindings(t, env, hostID)
	out := make([]models.Finding, 0)
	for _, f := range all {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func covGetFinding(t *testing.T, env *evidenceCoverageEnv, id string) models.Finding {
	t.Helper()
	f, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, id)
	if err != nil {
		t.Fatalf("get finding %s: %v", id, err)
	}
	return *f
}

func covSuppress(t *testing.T, env *evidenceCoverageEnv, hostID, fingerprint, reason string, expiresHours int) {
	t.Helper()
	body := map[string]any{"fingerprint": fingerprint, "host_id": hostID, "reason": reason}
	if expiresHours > 0 {
		body["expires_hours"] = expiresHours
	}
	resp := env.request(http.MethodPost, "/api/v1/findings/suppress", body, "", nil)
	requireStatus(t, resp, http.StatusOK)
}

func covVerifyPersistedObservation(t *testing.T, env *evidenceCoverageEnv, hostID, snapID, reason string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	snap, err := env.store.GetSnapshot(ctx, models.DefaultWorkspaceID, snapID)
	if err != nil {
		t.Fatalf("load snapshot %s: %v", snapID, err)
	}
	meta, err := env.store.GetSnapshotEvidenceMeta(ctx, models.DefaultWorkspaceID, snapID)
	if err != nil {
		t.Fatalf("load snapshot %s meta: %v", snapID, err)
	}
	var persisted map[string]cases.CollectorObservation
	if err := json.Unmarshal([]byte(meta.CollectorsJSON), &persisted); err != nil {
		t.Fatalf("decode persisted collectors: %v", err)
	}
	ports, ok := persisted["ports"]
	if !ok || !ports.Present || ports.SchemaVersion != models.CurrentEvidenceSchemaVersion ||
		ports.ObservationSchemaVersion != models.CurrentObservationSchemaVersion ||
		ports.ObservationState != models.ObservationStateUnknown || ports.ObservationReason != reason {
		t.Fatalf("persisted ports metadata = %+v, want unknown %s with schema %d/%d",
			ports, reason, models.CurrentEvidenceSchemaVersion, models.CurrentObservationSchemaVersion)
	}
	host, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host %s: %v", hostID, err)
	}
	state := models.HostCaseState{
		WorkspaceID:      models.DefaultWorkspaceID,
		HostID:           hostID,
		LatestSnapshotID: snapID,
		EvidenceEpoch:    snap.Facts.EvidenceEpoch,
	}
	obs := cases.ObservationFromSnapshotWithMeta(
		models.OriginSnapshot, *host, state, *snap, nil, snap.Facts.EvidenceEpoch, meta, true,
	)
	if col := obs.Collectors["ports"]; col.SchemaVersion != models.CurrentEvidenceSchemaVersion ||
		col.ObservationSchemaVersion != models.CurrentObservationSchemaVersion ||
		col.ObservationState != models.ObservationStateUnknown || col.ObservationReason != reason {
		t.Fatalf("observation ports metadata = %+v, want unknown %s with schema %d/%d",
			col, reason, models.CurrentEvidenceSchemaVersion, models.CurrentObservationSchemaVersion)
	}
	set := models.FrozenPredicateSet{
		Version:  cases.CurrentPredicateVersion,
		CaseKind: models.CaseKindPort,
		Predicates: []models.FrozenPredicate{{
			ID:     "port:verify-unknown",
			Family: string(models.CaseKindPort),
			Port:   &models.PortPredicateSpec{Protocol: "tcp", Port: 8080, NetNamespace: "host", BindScope: "public"},
		}},
	}
	payload, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal predicates: %v", err)
	}
	member := sha256.Sum256([]byte("cov-verify-member"))
	deployed := now.Add(-time.Hour)
	deployedMs := deployed.UnixMilli()
	revision := host.Revision - 1
	if revision < 0 {
		revision = 0
	}
	predicateVersion := cases.CurrentPredicateVersion
	caseModel := models.Case{
		WorkspaceID:    models.DefaultWorkspaceID,
		ID:             "case_cov_verify",
		HostID:         hostID,
		Kind:           models.CaseKindPort,
		ActiveChangeID: "chg_cov_verify",
		Target:         models.CaseTarget{Kind: models.CaseKindPort},
	}
	change := models.CaseChange{
		ID:                 "chg_cov_verify",
		WorkspaceID:        models.DefaultWorkspaceID,
		CaseID:             caseModel.ID,
		Phase:              models.CaseChangePhaseDeployed,
		DeployedMs:         &deployedMs,
		DeploymentRevision: &revision,
		BaselineMemberHash: member[:],
		PredicateVersion:   &predicateVersion,
		PredicatesJSON:     string(payload),
	}
	out := cases.EvaluateVerification(cases.VerificationInput{
		Case:                  caseModel,
		Change:                change,
		ExpectedEvidenceEpoch: snap.Facts.EvidenceEpoch,
		CurrentMemberHash:     member[:],
		Observation:           obs,
		Now:                   now,
	})
	if out.Status != models.VerificationStatusUnknown || out.ReasonCode != "observation_"+reason {
		t.Fatalf("verification outcome = %+v, want unknown observation_%s", out, reason)
	}
}

func TestEvidenceCoverageUnknownReasonsPreserveOpenAndSuppressedFindings(t *testing.T) {
	t.Parallel()
	reasons := []string{
		models.ObservationReasonDenied,
		models.ObservationReasonUnsupported,
		models.ObservationReasonTruncated,
		models.ObservationReasonPartial,
		models.ObservationReasonSkipped,
		models.ObservationReasonStale,
		models.ObservationReasonLegacyAgent,
		models.ObservationReasonLivepatched,
		models.ObservationReasonAmbiguous,
	}
	for _, reason := range reasons {
		t.Run(reason, func(t *testing.T) {
			env := newEvidenceCoverageEnv(t, nil)
			hostID, token := env.enrollNamedHost("coverage-host")
			now := time.Now().UTC().Truncate(time.Second)
			openFullID := strings.Repeat("1", 64)
			supFullID := strings.Repeat("2", 64)
			facts := covBaseFacts(now)
			facts.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
				covPreloadContainer(openFullID, "web-open", covPresentPreloadObs(now), strings.Repeat("a", 64)),
				covPreloadContainer(supFullID, "web-suppressed", covPresentPreloadObs(now), strings.Repeat("b", 64)),
			}}
			snapID := covIngest(t, env, token, facts, now, false)
			findings := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
			if len(findings) != 2 {
				t.Fatalf("container preload findings = %d, want 2", len(findings))
			}
			var openFinding, suppressedFinding models.Finding
			for _, f := range findings {
				switch f.Evidence["container"] {
				case "web-open":
					openFinding = f
				case "web-suppressed":
					suppressedFinding = f
				}
			}
			if openFinding.ID == "" || suppressedFinding.ID == "" || openFinding.Fingerprint == "" || suppressedFinding.Fingerprint == "" {
				t.Fatalf("initial container findings incomplete: open=%+v suppressed=%+v", openFinding, suppressedFinding)
			}
			if openFinding.Fingerprint == suppressedFinding.Fingerprint {
				t.Fatalf("container findings share fingerprint %s", openFinding.Fingerprint)
			}
			openObservedAt, _ := openFinding.Evidence["evidence_observed_at"].(string)
			supObservedAt, _ := suppressedFinding.Evidence["evidence_observed_at"].(string)
			if openFinding.Evidence["evidence_snapshot_id"] != snapID || openObservedAt == "" ||
				suppressedFinding.Evidence["evidence_snapshot_id"] != snapID || supObservedAt == "" {
				t.Fatalf("initial provenance open=%+v suppressed=%+v want snapshot %s", openFinding.Evidence, suppressedFinding.Evidence, snapID)
			}
			covSuppress(t, env, hostID, suppressedFinding.Fingerprint, "approved", 0)

			checkState := func(label string) {
				t.Helper()
				got := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
				if len(got) != 2 {
					t.Fatalf("%s container preload findings = %d, want 2: %+v", label, len(got), got)
				}
				byFingerprint := make(map[string]models.Finding, len(got))
				for _, f := range got {
					byFingerprint[f.Fingerprint] = f
				}
				expect := []struct {
					id, fingerprint, container, observedAt string
					status                                 models.FindingStatus
				}{
					{id: openFinding.ID, fingerprint: openFinding.Fingerprint, container: "web-open", status: models.FindingStatusOpen, observedAt: openObservedAt},
					{id: suppressedFinding.ID, fingerprint: suppressedFinding.Fingerprint, container: "web-suppressed", status: models.FindingStatusSuppressed, observedAt: supObservedAt},
				}
				for _, want := range expect {
					f, ok := byFingerprint[want.fingerprint]
					if !ok {
						t.Fatalf("%s missing finding identity %s: %+v", label, want.fingerprint, got)
					}
					if f.ID != want.id || f.Fingerprint != want.fingerprint || f.Evidence["container"] != want.container {
						t.Fatalf("%s finding identity changed: got id=%s fingerprint=%s container=%v, want id=%s fingerprint=%s container=%s",
							label, f.ID, f.Fingerprint, f.Evidence["container"], want.id, want.fingerprint, want.container)
					}
					if f.Status != want.status || f.ResolvedAt != nil {
						t.Fatalf("%s finding %s status=%s resolved_at=%v, want %s unresolved", label, want.container, f.Status, f.ResolvedAt, want.status)
					}
					if f.Evidence["evidence_snapshot_id"] != snapID || f.Evidence["evidence_observed_at"] != want.observedAt {
						t.Fatalf("%s finding %s provenance changed: got %+v, want snapshot %s observed %s",
							label, want.container, f.Evidence, snapID, want.observedAt)
					}
				}
			}

			for step, async := range []bool{false, true} {
				at := now.Add(time.Duration(step+1) * time.Second)
				unknown := covBaseFacts(at)
				unknown.Docker = models.DockerPosture{Available: false, Containers: []models.DockerContainer{}}
				unknown.CollectorReports["docker"] = covUnknownReport(reason, at)
				covIngest(t, env, token, unknown, at, async)
				label := "sync ingest"
				if async {
					label = "async durable job"
				}
				checkState(label)
			}
			if _, err := env.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
				t.Fatalf("reevaluate workspace: %v", err)
			}
			checkState("reevaluate workspace")

			verifyAt := now.Add(4 * time.Second)
			verifyFacts := covBaseFacts(verifyAt)
			verifyFacts.EvidenceEpoch = "epoch-cov-verify"
			verifyFacts.CollectorReports["ports"] = covUnknownReport(reason, verifyAt)
			verifySnapID := covIngest(t, env, token, verifyFacts, verifyAt, false)
			covVerifyPersistedObservation(t, env, hostID, verifySnapID, reason, verifyAt)
		})
	}
}

func TestEvidenceCoverageSnapshotManagedResolutionForPostureRules(t *testing.T) {
	t.Parallel()
	env := newEvidenceCoverageEnv(t, &covOSV{})
	hostID, token := env.enrollNamedHost("coverage-host")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	openFullID := strings.Repeat("3", 64)
	supFullID := strings.Repeat("4", 64)
	processFindings := []models.Finding{
		{
			ID: "fnd_proc_open", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleProcessMasquerade, "4242", "1001"),
			RuleID: analyzer.RuleProcessMasquerade, Category: models.CategoryFIM, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Process masquerade open", Evidence: map[string]any{"pid": 4242, "start_time_ticks": 1001},
		},
		{
			ID: "fnd_proc_sup", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleProcessMasquerade, "4243", "1002"),
			RuleID: analyzer.RuleProcessMasquerade, Category: models.CategoryFIM, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Process masquerade suppressed", Evidence: map[string]any{"pid": 4243, "start_time_ticks": 1002},
		},
	}
	containerFindings := []models.Finding{
		{
			ID: "fnd_ctr_open", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleContainerLdSoPreload, "docker:"+openFullID, "/etc/ld.so.preload"),
			RuleID: analyzer.RuleContainerLdSoPreload, Category: models.CategoryDocker, Severity: models.SeverityCritical,
			Status: models.FindingStatusOpen, Title: "Container preload open",
			Evidence: map[string]any{"container_full_id": openFullID, "container_runtime": "docker", "container": "web-open"},
		},
		{
			ID: "fnd_ctr_sup", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleContainerLdSoPreload, "docker:"+supFullID, "/etc/ld.so.preload"),
			RuleID: analyzer.RuleContainerLdSoPreload, Category: models.CategoryDocker, Severity: models.SeverityCritical,
			Status: models.FindingStatusOpen, Title: "Container preload suppressed",
			Evidence: map[string]any{"container_full_id": supFullID, "container_runtime": "docker", "container": "web-suppressed"},
		},
	}
	fimFindings := []models.Finding{
		{
			ID: "fnd_fim_open", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleFIMLdSoPreloadPresent, "/etc/ld.so.preload", "open"),
			RuleID: analyzer.RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM, Severity: models.SeverityCritical,
			Status: models.FindingStatusOpen, Title: "FIM preload open", Evidence: map[string]any{"path": "/etc/ld.so.preload"},
		},
		{
			ID: "fnd_fim_sup", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleFIMLdSoPreloadPresent, "/etc/ld.so.preload", "suppressed"),
			RuleID: analyzer.RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM, Severity: models.SeverityCritical,
			Status: models.FindingStatusOpen, Title: "FIM preload suppressed", Evidence: map[string]any{"path": "/etc/ld.so.preload"},
		},
	}
	rebootFindings := []models.Finding{
		{
			ID: "fnd_reboot_open", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleKernelRebootRequired, "open"),
			RuleID: analyzer.RuleKernelRebootRequired, Category: models.CategoryExposure, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Kernel reboot open", Evidence: map[string]any{"running_kernel": "6.1.0-27-amd64"},
		},
		{
			ID: "fnd_reboot_sup", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleKernelRebootRequired, "suppressed"),
			RuleID: analyzer.RuleKernelRebootRequired, Category: models.CategoryExposure, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Kernel reboot suppressed", Evidence: map[string]any{"running_kernel": "6.1.0-27-amd64"},
		},
	}
	kernelCVEFindings := []models.Finding{
		{
			ID: "fnd_kcve_open", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian", "open"),
			RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Kernel CVE open", CVEIDs: []string{"CVE-2026-1000"},
			Evidence: map[string]any{"kernel_package": true, "package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1", "ecosystem": "Debian:12"},
		},
		{
			ID: "fnd_kcve_sup", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian", "suppressed"),
			RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Kernel CVE suppressed", CVEIDs: []string{"CVE-2026-1000"},
			Evidence: map[string]any{"kernel_package": true, "package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1", "ecosystem": "Debian:12"},
		},
	}
	seeded := [][]models.Finding{processFindings, containerFindings, fimFindings, rebootFindings, kernelCVEFindings}
	allSeed := make([]models.Finding, 0, 10)
	for _, group := range seeded {
		allSeed = append(allSeed, group...)
	}
	if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, allSeed, now); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	suppressedIDs := map[string]bool{
		"fnd_proc_sup": true, "fnd_ctr_sup": true, "fnd_fim_sup": true, "fnd_reboot_sup": true, "fnd_kcve_sup": true,
	}
	for _, f := range allSeed {
		if suppressedIDs[f.ID] {
			covSuppress(t, env, hostID, f.Fingerprint, "approved", 0)
		}
	}

	unknown := covBaseFacts(now.Add(time.Second))
	unknown.CollectorReports["host"] = covUnknownReport(models.ObservationReasonDenied, now.Add(time.Second))
	unknown.CollectorReports["packages"] = covCompleteReport(now.Add(time.Second))
	unknown.CollectorReports["docker"] = covUnknownReport(models.ObservationReasonDenied, now.Add(time.Second))
	unknown.CollectorReports["processes"] = covUnknownReport(models.ObservationReasonDenied, now.Add(time.Second))
	unknown.CollectorReports["fim"] = covUnknownReport(models.ObservationReasonDenied, now.Add(time.Second))
	covIngest(t, env, token, unknown, now.Add(time.Second), false)
	for _, f := range allSeed {
		got := covGetFinding(t, env, f.ID)
		want := models.FindingStatusOpen
		if suppressedIDs[f.ID] {
			want = models.FindingStatusSuppressed
		}
		if got.Status != want || got.ResolvedAt != nil {
			t.Fatalf("%s after unknown snapshot status=%s resolved_at=%v, want %s unresolved", f.ID, got.Status, got.ResolvedAt, want)
		}
	}

	cleanAt := now.Add(2 * time.Second)
	clean := covBaseFacts(cleanAt)
	clean.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
		covPreloadContainer(openFullID, "web-open", covAbsentPreloadObs(cleanAt), ""),
		covPreloadContainer(supFullID, "web-suppressed", covAbsentPreloadObs(cleanAt), ""),
	}}
	covIngest(t, env, token, clean, cleanAt, false)
	for _, f := range allSeed {
		got := covGetFinding(t, env, f.ID)
		if got.Status != models.FindingStatusResolved || got.ResolvedAt == nil {
			t.Fatalf("%s after verified absence status=%s resolved_at=%v, want resolved", f.ID, got.Status, got.ResolvedAt)
		}
	}
}

func TestEvidenceCoveragePreservesProvenanceAcrossCarriedSnapshots(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.Now = clock.Now })
	hostID, token := env.enrollNamedHost("coverage-host")
	fullID := strings.Repeat("5", 64)
	facts := covBaseFacts(base)
	facts.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
		covPreloadContainer(fullID, "web", covPresentPreloadObs(base), strings.Repeat("c", 64)),
	}}
	snap1 := covIngest(t, env, token, facts, base, false)
	findings := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
	if len(findings) != 1 {
		t.Fatalf("container preload findings = %d, want 1", len(findings))
	}
	first := findings[0]
	observedAt, _ := first.Evidence["evidence_observed_at"].(string)
	if first.Evidence["evidence_snapshot_id"] != snap1 || observedAt == "" {
		t.Fatalf("initial provenance = %+v, want snapshot %s", first.Evidence, snap1)
	}

	clock.Advance(time.Minute)
	t2 := clock.Now()
	unknown := covBaseFacts(t2)
	unknown.Docker = models.DockerPosture{Available: false, Containers: []models.DockerContainer{}}
	unknown.CollectorReports["docker"] = covUnknownReport(models.ObservationReasonDenied, t2)
	covIngest(t, env, token, unknown, t2, false)

	got := covGetFinding(t, env, first.ID)
	if got.Status != models.FindingStatusOpen {
		t.Fatalf("carried finding status = %s, want open", got.Status)
	}
	if got.Evidence["evidence_snapshot_id"] != snap1 || got.Evidence["evidence_observed_at"] != observedAt {
		t.Fatalf("carried provenance changed: got %+v, want snapshot %s observed %s", got.Evidence, snap1, observedAt)
	}
	if got.Evidence["evidence_carried_forward"] != true {
		t.Fatalf("carried evidence marker missing: %+v", got.Evidence)
	}
	if !got.LastSeenAt.Equal(t2) || !got.LastSeenAt.After(first.LastSeenAt) {
		t.Fatalf("last_seen_at = %s, want updated to %s (was %s)", got.LastSeenAt, t2, first.LastSeenAt)
	}
}

func TestEvidenceCoverageSuppressionLifecycleAcrossUnknownSnapshots(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.Now = clock.Now })
	hostID, token := env.enrollNamedHost("coverage-host")
	fullID := strings.Repeat("6", 64)
	facts := covBaseFacts(base)
	facts.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
		covPreloadContainer(fullID, "instrumented", covPresentPreloadObs(base), strings.Repeat("d", 64)),
	}}
	covIngest(t, env, token, facts, base, false)
	findings := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
	if len(findings) != 1 {
		t.Fatalf("container preload findings = %d, want 1", len(findings))
	}
	finding := findings[0]

	unknownAt := func(t time.Time) models.SnapshotFacts {
		f := covBaseFacts(t)
		f.Docker = models.DockerPosture{Available: false, Containers: []models.DockerContainer{}}
		f.CollectorReports["docker"] = covUnknownReport(models.ObservationReasonDenied, t)
		return f
	}

	covSuppress(t, env, hostID, finding.Fingerprint, "benign instrumentation", 1)
	t1 := base.Add(time.Minute)
	covIngest(t, env, token, unknownAt(t1), t1, false)
	got := covGetFinding(t, env, finding.ID)
	if got.Status != models.FindingStatusSuppressed || got.ResolvedAt != nil {
		t.Fatalf("suppressed finding = %+v, want suppressed", got)
	}
	sups, err := env.store.ListSuppressions(context.Background(), models.DefaultWorkspaceID)
	if err != nil || len(sups) != 1 {
		t.Fatalf("suppressions = %+v err=%v, want 1", sups, err)
	}

	clock.Advance(2 * time.Hour)
	t2 := clock.Now()
	covIngest(t, env, token, unknownAt(t2), t2, false)
	got = covGetFinding(t, env, finding.ID)
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("expired suppression finding = %+v, want open unresolved", got)
	}

	covSuppress(t, env, hostID, finding.Fingerprint, "benign instrumentation", 0)
	t3 := t2.Add(time.Minute)
	covIngest(t, env, token, unknownAt(t3), t3, false)
	got = covGetFinding(t, env, finding.ID)
	if got.Status != models.FindingStatusSuppressed {
		t.Fatalf("re-suppressed finding = %+v, want suppressed", got)
	}
	resp := env.request(http.MethodPost, "/api/v1/findings/unsuppress", map[string]any{"fingerprint": finding.Fingerprint}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	sups, err = env.store.ListSuppressions(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list suppressions after removal: %v", err)
	}
	if sups == nil || len(sups) != 0 {
		t.Fatalf("suppressions after removing last = %#v, want empty slice", sups)
	}
	t4 := t3.Add(time.Minute)
	covIngest(t, env, token, unknownAt(t4), t4, false)
	got = covGetFinding(t, env, finding.ID)
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("finding after last suppression removed = %+v, want open unresolved", got)
	}
}

func TestEvidenceCoverageCompliancePolicyReconcilePreservesKernelReboot(t *testing.T) {
	t.Parallel()
	for _, kernelState := range []string{"present", "unknown"} {
		t.Run(kernelState, func(t *testing.T) {
			env := newEvidenceCoverageEnv(t, nil)
			hostID, token := env.enrollNamedHost("coverage-host")
			now := time.Now().UTC().Truncate(time.Second)
			facts := covBaseFacts(now)
			posture := testCompliancePosture()
			facts.Compliance = &posture
			if kernelState == "present" {
				facts.Host.KernelBuild = "6.1.119-1"
				facts.Packages = []models.PackageInfo{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"},
					{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"},
				}
			} else {
				facts.CollectorReports["host"] = covUnknownReport(models.ObservationReasonDenied, now)
			}
			covIngest(t, env, token, facts, now, false)

			openFinding := models.Finding{
				ID: "fnd_policy_reboot_open", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleKernelRebootRequired, "policy-open"),
				RuleID: analyzer.RuleKernelRebootRequired, Category: models.CategoryExposure, Severity: models.SeverityHigh,
				Status: models.FindingStatusOpen, Title: "Kernel reboot open",
				Evidence: map[string]any{"running_kernel": "6.1.0-27-amd64", "kernel_reboot_required": true},
			}
			suppressedFinding := models.Finding{
				ID: "fnd_policy_reboot_sup", Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleKernelRebootRequired, "policy-sup"),
				RuleID: analyzer.RuleKernelRebootRequired, Category: models.CategoryExposure, Severity: models.SeverityHigh,
				Status: models.FindingStatusOpen, Title: "Kernel reboot suppressed",
				Evidence: map[string]any{"running_kernel": "6.1.0-27-amd64", "kernel_reboot_required": true},
			}
			if _, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{openFinding, suppressedFinding}, now); err != nil {
				t.Fatalf("seed reboot findings: %v", err)
			}
			covSuppress(t, env, hostID, suppressedFinding.Fingerprint, "maintenance window", 0)

			resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
				"compliance_baseline": models.BaselineFedRAMPHigh,
				"fedramp_mode":        true,
			}, "", nil)
			requireStatus(t, resp, http.StatusOK)

			gotOpen := covGetFinding(t, env, openFinding.ID)
			if gotOpen.Status != models.FindingStatusOpen || gotOpen.ResolvedAt != nil {
				t.Fatalf("open reboot finding after policy reconcile = %+v, want open", gotOpen)
			}
			gotSup := covGetFinding(t, env, suppressedFinding.ID)
			if gotSup.Status != models.FindingStatusSuppressed || gotSup.ResolvedAt != nil {
				t.Fatalf("suppressed reboot finding after policy reconcile = %+v, want suppressed", gotSup)
			}
		})
	}
}

func TestEvidenceCoverageMixedVersionFleetAndCapabilityDisabled(t *testing.T) {
	t.Parallel()
	t.Run("v022 to legacy snapshot and verified absence", func(t *testing.T) {
		env := newEvidenceCoverageEnv(t, nil)
		hostID, token := env.enrollNamedHost("coverage-host")
		now := time.Now().UTC().Truncate(time.Second)
		fullID := strings.Repeat("7", 64)
		facts := covBaseFacts(now)
		facts.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			covPreloadContainer(fullID, "web", covPresentPreloadObs(now), strings.Repeat("e", 64)),
		}}
		covIngest(t, env, token, facts, now, false)
		findings := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
		if len(findings) != 1 || findings[0].Status != models.FindingStatusOpen {
			t.Fatalf("initial container preload finding = %+v", findings)
		}
		findingID := findings[0].ID

		legacy := models.SnapshotFacts{
			Host: models.HostMetadata{
				Hostname: "coverage-host", OS: "linux", Distro: "debian", DistroVersion: "12.5",
				Kernel: "6.1.0-27-amd64", Arch: "amd64", IPs: []string{"10.0.0.5"}, AgentVersion: "0.21.5",
			},
			Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{}},
			SSH:      models.SSHConfig{Present: false},
			Docker:   models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		}
		covIngest(t, env, token, legacy, now.Add(time.Second), false)
		got := covGetFinding(t, env, findingID)
		if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("legacy snapshot auto-resolved finding: %+v", got)
		}

		verifiedAt := now.Add(2 * time.Second)
		verified := covBaseFacts(verifiedAt)
		verified.Host = facts.Host
		verified.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			covPreloadContainer(fullID, "web", covAbsentPreloadObs(verifiedAt), ""),
		}}
		covIngest(t, env, token, verified, verifiedAt, false)
		got = covGetFinding(t, env, findingID)
		if got.Status != models.FindingStatusResolved || got.ResolvedAt == nil {
			t.Fatalf("verified absence did not resolve finding: %+v", got)
		}
	})

	t.Run("capability disabled after detection", func(t *testing.T) {
		env := newEvidenceCoverageEnv(t, nil)
		hostID, token := env.enrollNamedHost("coverage-host")
		now := time.Now().UTC().Truncate(time.Second)
		fullID := strings.Repeat("8", 64)
		facts := covBaseFacts(now)
		facts.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			covPreloadContainer(fullID, "web", covPresentPreloadObs(now), strings.Repeat("f", 64)),
		}}
		covIngest(t, env, token, facts, now, false)
		findings := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
		if len(findings) != 1 {
			t.Fatalf("container preload findings = %d, want 1", len(findings))
		}
		findingID := findings[0].ID

		disabledAt := now.Add(time.Second)
		disabled := covBaseFacts(disabledAt)
		disabled.AgentCapabilities = []string{
			models.CapabilityEvidenceCoverageV1,
			models.CapabilityProcessExeInspection,
			models.CapabilityKernelPosture,
		}
		disabled.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			covPreloadContainer(fullID, "web", covAbsentPreloadObs(disabledAt), ""),
		}}
		covIngest(t, env, token, disabled, disabledAt, false)
		got := covGetFinding(t, env, findingID)
		if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("skipped capability finding = %+v, want carried open", got)
		}
	})
}

func TestEvidenceCoverageStaleAtIngestNeverRehabilitated(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.Now = clock.Now })
	hostID, token := env.enrollNamedHost("coverage-host")
	fullID := strings.Repeat("9", 64)
	present := covBaseFacts(base)
	present.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
		covPreloadContainer(fullID, "web", covPresentPreloadObs(base), strings.Repeat("0", 64)),
	}}
	covIngest(t, env, token, present, base, false)
	findings := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
	if len(findings) != 1 {
		t.Fatalf("container preload findings = %d, want 1", len(findings))
	}
	findingID := findings[0].ID

	staleCollected := base.Add(-20 * time.Minute)
	stale := covBaseFacts(staleCollected)
	stale.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
		covPreloadContainer(fullID, "web", covAbsentPreloadObs(staleCollected), ""),
	}}
	staleReport := covCompleteReport(staleCollected)
	staleReport.StartedAt = base.Add(-21 * time.Minute)
	stale.CollectorReports["docker"] = staleReport
	covIngest(t, env, token, stale, base, true)
	got := covGetFinding(t, env, findingID)
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("stale-at-ingest durable analysis resolved finding: %+v", got)
	}

	clock.Advance(24 * time.Hour)
	if _, err := env.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("reevaluate workspace: %v", err)
	}
	got = covGetFinding(t, env, findingID)
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("stale-at-ingest advisory reeval rehabilitated finding: %+v", got)
	}
}

func TestEvidenceCoverageMixedFIMObservationSyncAndAsync(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	presentSHA := strings.Repeat("1", 64)

	t.Run("valid entry survives denied entry", func(t *testing.T) {
		for _, async := range []bool{false, true} {
			name := "sync"
			if async {
				name = "async"
			}
			t.Run(name, func(t *testing.T) {
				env := newEvidenceCoverageEnv(t, nil)
				hostID, token := env.enrollNamedHost("coverage-host")
				facts := covBaseFacts(now)
				facts.FIM = []models.FIMEntry{
					{Path: "/etc/ld.so.preload", Exists: true, SHA256: presentSHA, Mode: "0644", Observation: covPresentPreloadObs(now)},
					{Path: "/etc/passwd", Exists: true, MissingReason: "permission_denied", Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now}},
				}
				facts.CollectorReports["fim"] = models.CollectorReport{
					Status:          models.CollectorStatusPartial,
					StartedAt:       now.Add(-5 * time.Second),
					CollectedAt:     now,
					Authoritative:   false,
					CoverageVersion: models.CurrentCoverageVersion,
					SchemaVersion:   models.CurrentEvidenceSchemaVersion,
				}
				snapID := covIngest(t, env, token, facts, now, async)
				findings := covFindingsByRule(t, env, hostID, analyzer.RuleFIMLdSoPreloadPresent)
				if len(findings) != 1 {
					t.Fatalf("%s mixed FIM findings = %d, want 1: %+v", name, len(findings), findings)
				}
				if findings[0].Evidence["sha256"] != presentSHA || findings[0].SnapshotID != snapID {
					t.Fatalf("%s mixed FIM finding = %+v, want sha %s snapshot %s", name, findings[0], presentSHA, snapID)
				}
			})
		}
	})

	t.Run("prior validated provenance is not overwritten", func(t *testing.T) {
		for _, async := range []bool{false, true} {
			name := "sync"
			if async {
				name = "async"
			}
			t.Run(name, func(t *testing.T) {
				base := time.Now().UTC().Truncate(time.Second)
				clock := &covClock{now: base}
				env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.Now = clock.Now })
				hostID, token := env.enrollNamedHost("coverage-host")
				firstFacts := covBaseFacts(base)
				firstFacts.FIM = []models.FIMEntry{
					{Path: "/etc/ld.so.preload", Exists: true, SHA256: presentSHA, Mode: "0644", Observation: covPresentPreloadObs(base)},
				}
				snap1 := covIngest(t, env, token, firstFacts, base, false)
				findings := covFindingsByRule(t, env, hostID, analyzer.RuleFIMLdSoPreloadPresent)
				if len(findings) != 1 {
					t.Fatalf("initial FIM findings = %d, want 1", len(findings))
				}
				first := findings[0]
				observedAt, _ := first.Evidence["evidence_observed_at"].(string)
				if first.Evidence["evidence_snapshot_id"] != snap1 || observedAt == "" {
					t.Fatalf("initial FIM provenance = %+v", first.Evidence)
				}

				clock.Advance(time.Minute)
				mixedAt := clock.Now()
				mixed := covBaseFacts(mixedAt)
				denied := models.Observation{
					State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied,
					SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &mixedAt,
				}
				mixed.FIM = []models.FIMEntry{
					{Path: "/etc/ld.so.preload", Exists: true, MissingReason: "permission_denied", Observation: &denied},
					{Path: "/etc/passwd", Exists: true, SHA256: strings.Repeat("2", 64), Observation: covPresentPreloadObs(mixedAt)},
				}
				mixed.CollectorReports["fim"] = models.CollectorReport{
					Status:          models.CollectorStatusPartial,
					StartedAt:       mixedAt.Add(-5 * time.Second),
					CollectedAt:     mixedAt,
					Authoritative:   false,
					CoverageVersion: models.CurrentCoverageVersion,
					SchemaVersion:   models.CurrentEvidenceSchemaVersion,
				}
				covIngest(t, env, token, mixed, mixedAt, async)
				got := covGetFinding(t, env, first.ID)
				if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
					t.Fatalf("%s FIM finding = %+v, want open", name, got)
				}
				if got.Evidence["evidence_snapshot_id"] != snap1 || got.Evidence["evidence_observed_at"] != observedAt {
					t.Fatalf("%s FIM provenance overwritten: %+v, want snapshot %s observed %s", name, got.Evidence, snap1, observedAt)
				}
				if got.Evidence["sha256"] != presentSHA || got.Evidence["evidence_carried_forward"] != true {
					t.Fatalf("%s FIM carried evidence = %+v", name, got.Evidence)
				}
			})
		}
	})
}

func TestEvidenceCoverageSSHBruteforceAuthorityGuards(t *testing.T) {
	t.Parallel()
	type scenario struct {
		name        string
		mutate      func(*models.SnapshotFacts, time.Time)
		wantResolve bool
	}
	scenarios := []scenario{
		{name: "fresh authoritative resolves", mutate: func(*models.SnapshotFacts, time.Time) {}, wantResolve: true},
		{name: "missing ports report", mutate: func(f *models.SnapshotFacts, _ time.Time) { delete(f.CollectorReports, "ports") }},
		{name: "missing firewall report", mutate: func(f *models.SnapshotFacts, _ time.Time) { delete(f.CollectorReports, "firewall") }},
		{name: "missing ssh report", mutate: func(f *models.SnapshotFacts, _ time.Time) { delete(f.CollectorReports, "ssh") }},
		{name: "non-authoritative firewall", mutate: func(f *models.SnapshotFacts, _ time.Time) {
			f.CollectorReports["firewall"] = models.CollectorReport{Status: models.CollectorStatusPartial, Authoritative: false, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion}
		}},
		{name: "truncated ssh", mutate: func(f *models.SnapshotFacts, at time.Time) {
			rep := covCompleteReport(at)
			rep.Truncated = true
			f.CollectorReports["ssh"] = rep
		}},
		{name: "unknown observation ports", mutate: func(f *models.SnapshotFacts, at time.Time) {
			f.CollectorReports["ports"] = covUnknownReport(models.ObservationReasonDenied, at)
		}},
		{name: "stale ssh", mutate: func(f *models.SnapshotFacts, at time.Time) {
			old := at.Add(-20 * time.Minute)
			rep := covCompleteReport(old)
			rep.StartedAt = old.Add(-time.Minute)
			f.CollectorReports["ssh"] = rep
		}},
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			ls := &lifecycleLogStore{}
			env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.LogStore = ls })
			hostID, token := env.enrollNamedHost("coverage-host")
			now := time.Now().UTC().Truncate(time.Second)
			finding := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.77", now.Add(-48*time.Hour))
			facts := covBaseFacts(now)
			tc.mutate(&facts, now)
			covIngest(t, env, token, facts, now, false)
			got := covGetFinding(t, env, finding.ID)
			if tc.wantResolve {
				if got.Status != models.FindingStatusResolved || got.ResolvedAt == nil {
					t.Fatalf("finding not resolved: %+v", got)
				}
				return
			}
			if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
				t.Fatalf("finding resolved despite %s: %+v", tc.name, got)
			}
		})
	}
}

func covKernelFacts(at time.Time, hostBuild, packageVersion string) models.SnapshotFacts {
	facts := covBaseFacts(at)
	facts.Host.Distro = "debian"
	facts.Host.DistroVersion = "12.5"
	facts.Host.Kernel = "6.1.0-27-amd64"
	facts.Host.KernelVersion = "Linux version 6.1.0-27-amd64"
	facts.Host.KernelBuild = hostBuild
	facts.Packages = []models.PackageInfo{{
		Name: "linux-image-6.1.0-27-amd64", Version: packageVersion, Arch: "amd64",
		Ecosystem: "Debian", Manager: "dpkg", Source: "linux",
	}}
	return facts
}

func covKernelVerifyInput(t *testing.T, env *evidenceCoverageEnv, host models.Host, c models.Case, change models.CaseChange, member []byte) cases.VerificationInput {
	t.Helper()
	ctx := context.Background()
	snap, err := env.store.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, host.ID)
	if err != nil {
		t.Fatalf("load latest snapshot: %v", err)
	}
	meta, err := env.store.GetSnapshotEvidenceMeta(ctx, models.DefaultWorkspaceID, snap.ID)
	if err != nil {
		t.Fatalf("load snapshot meta: %v", err)
	}
	state := models.HostCaseState{
		WorkspaceID:      models.DefaultWorkspaceID,
		HostID:           host.ID,
		LatestSnapshotID: snap.ID,
		EvidenceEpoch:    snap.Facts.EvidenceEpoch,
	}
	obs := cases.ObservationFromSnapshotWithMeta(
		models.OriginSnapshot, host, state, *snap, nil, snap.Facts.EvidenceEpoch, meta, true,
	)
	return cases.VerificationInput{
		Case:                  c,
		Change:                change,
		ExpectedEvidenceEpoch: snap.Facts.EvidenceEpoch,
		CurrentMemberHash:     member,
		Observation:           obs,
		Now:                   time.Now().UTC(),
	}
}

func TestEvidenceCoverageKernelLifecycleFreezeAndVerification(t *testing.T) {
	t.Parallel()
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"linux@6.1.119-1": {{
			ID:       "DSA-5680-1",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2026-4242"},
			Fixed:    "6.1.119-1+deb12u1",
		}},
	}}
	env := newEvidenceCoverageEnv(t, osv)
	hostID, token := env.enrollNamedHost("coverage-host")
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	pre := covKernelFacts(at, "6.1.119-1", "6.1.119-1+deb12u1")
	pre.EvidenceEpoch = "kernel-epoch-1"
	covIngest(t, env, token, pre, at, false)

	findings := covListFindings(t, env, hostID)
	var reboot, kernelCVE models.Finding
	for _, f := range findings {
		switch f.RuleID {
		case analyzer.RuleKernelRebootRequired:
			reboot = f
		case analyzer.RuleCVEPackage:
			if f.Evidence["kernel_package"] == true {
				kernelCVE = f
			}
		}
	}
	if reboot.ID == "" || kernelCVE.ID == "" {
		t.Fatalf("kernel findings missing: reboot=%+v cve=%+v all=%+v", reboot, kernelCVE, findings)
	}
	if reboot.Category != models.CategoryExposure || kernelCVE.Evidence["package"] != "linux-image-6.1.0-27-amd64" || kernelCVE.Evidence["version"] != "6.1.119-1" {
		t.Fatalf("kernel findings mismatch: reboot=%+v cve=%+v", reboot, kernelCVE)
	}
	if kernelCVE.Evidence["source_package"] != "linux" || kernelCVE.Evidence["running_kernel"] != "6.1.0-27-amd64" {
		t.Fatalf("kernel cve evidence = %+v", kernelCVE.Evidence)
	}
	fixes, ok := kernelCVE.Evidence["advisory_fixes"].([]any)
	if !ok || len(fixes) < 2 {
		t.Fatalf("advisory_fixes = %#v, want DSA and CVE requirements", kernelCVE.Evidence["advisory_fixes"])
	}

	snap, err := env.store.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load pre-reboot snapshot: %v", err)
	}
	caseModel := models.Case{
		WorkspaceID: models.DefaultWorkspaceID, ID: "case_kernel_cve", HostID: hostID,
		Kind: models.CaseKindPackage,
		Target: models.CaseTarget{
			Kind: models.CaseKindPackage, Ecosystem: "Debian:12",
			PackageName: "linux-image-6.1.0-27-amd64", Arch: "amd64", Manager: "dpkg",
		},
	}
	set, err := cases.FreezePredicatesWithPolicy(caseModel, []models.Finding{kernelCVE}, snap, nil, models.DefaultPolicy(models.DefaultWorkspaceID))
	if err != nil {
		t.Fatalf("FreezePredicatesWithPolicy: %v", err)
	}
	if len(set.Predicates) != 1 || set.Predicates[0].UnsupportedReason != "" || len(set.Predicates[0].Package) < 2 {
		t.Fatalf("frozen kernel predicates = %+v", set.Predicates)
	}
	seenAdvisories := map[string]bool{}
	for _, req := range set.Predicates[0].Package {
		seenAdvisories[req.AdvisoryID] = true
		if req.PackageName != "linux-image-6.1.0-27-amd64" || req.RequiredFixedVersion != "6.1.119-1+deb12u1" {
			t.Fatalf("kernel requirement = %+v", req)
		}
	}
	for _, id := range []string{"DSA-5680-1", "CVE-2026-4242"} {
		if !seenAdvisories[id] {
			t.Fatalf("frozen requirements missing %s: %+v", id, set.Predicates[0].Package)
		}
	}

	osv.resetKeys()
	if _, err := env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("reevaluate workspace: %v", err)
	}
	queried := map[string]bool{}
	for _, key := range osv.queriedKeys() {
		queried[key] = true
	}
	if !queried["linux-image-6.1.0-27-amd64@6.1.119-1"] || !queried["linux@6.1.119-1"] {
		t.Fatalf("advisory refresh queries = %v, want running image and source alias", osv.queriedKeys())
	}

	host, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host: %v", err)
	}
	deployed := at.Add(-time.Hour)
	deployedMs := deployed.UnixMilli()
	deploymentRevision := host.Revision - 1
	if deploymentRevision < 0 {
		deploymentRevision = 0
	}
	predicateVersion := cases.CurrentPredicateVersion
	payload, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal predicates: %v", err)
	}
	member := sha256.Sum256([]byte("kernel-case-member"))
	change := models.CaseChange{
		ID:                 "chg_kernel_deploy",
		WorkspaceID:        models.DefaultWorkspaceID,
		CaseID:             caseModel.ID,
		Phase:              models.CaseChangePhaseDeployed,
		DeployedMs:         &deployedMs,
		DeploymentRevision: &deploymentRevision,
		BaselineMemberHash: member[:],
		PredicateVersion:   &predicateVersion,
		PredicatesJSON:     string(payload),
	}
	caseModel.ActiveChangeID = change.ID

	preOut := cases.EvaluateVerification(covKernelVerifyInput(t, env, *host, caseModel, change, member[:]))
	if preOut.Status != models.VerificationStatusFailed || preOut.ReasonCode != "running_kernel_below_fix" {
		t.Fatalf("pre-reboot verification = %+v, want failed running_kernel_below_fix", preOut)
	}

	checkCarried := func(label string) {
		t.Helper()
		gotReboot := covGetFinding(t, env, reboot.ID)
		gotCVE := covGetFinding(t, env, kernelCVE.ID)
		if gotReboot.Status != models.FindingStatusOpen || gotReboot.ResolvedAt != nil {
			t.Fatalf("%s reboot finding = %+v, want carried open", label, gotReboot)
		}
		if gotCVE.Status != models.FindingStatusOpen || gotCVE.ResolvedAt != nil {
			t.Fatalf("%s kernel CVE finding = %+v, want carried open", label, gotCVE)
		}
	}

	livepatchedAt := time.Now().UTC().Truncate(time.Second)
	livepatched := covKernelFacts(livepatchedAt, "6.1.119-1", "6.1.119-1+deb12u1")
	livepatched.EvidenceEpoch = "kernel-epoch-1"
	livepatched.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: true, State: models.ObservationStatePresent, Patches: []string{"lp-1"}}
	covIngest(t, env, token, livepatched, livepatchedAt, false)
	checkCarried("livepatched")

	ambiguousAt := time.Now().UTC().Truncate(time.Second)
	ambiguous := covKernelFacts(ambiguousAt, "6.1.119-1", "6.1.119-1+deb12u1")
	ambiguous.EvidenceEpoch = "kernel-epoch-1"
	ambiguous.Host.Arch = "sparc64-unknown"
	covIngest(t, env, token, ambiguous, ambiguousAt, false)
	checkCarried("ambiguous")

	unknownAt := time.Now().UTC().Truncate(time.Second)
	unknown := covKernelFacts(unknownAt, "6.1.119-1", "6.1.119-1+deb12u1")
	unknown.EvidenceEpoch = "kernel-epoch-1"
	unknown.CollectorReports["host"] = covUnknownReport(models.ObservationReasonDenied, unknownAt)
	covIngest(t, env, token, unknown, unknownAt, false)
	checkCarried("unknown")

	postAt := time.Now().UTC().Truncate(time.Second)
	post := covKernelFacts(postAt, "6.1.119-1+deb12u1", "6.1.119-1+deb12u1")
	post.EvidenceEpoch = "kernel-epoch-1"
	covIngest(t, env, token, post, postAt, false)
	gotReboot := covGetFinding(t, env, reboot.ID)
	gotCVE := covGetFinding(t, env, kernelCVE.ID)
	if gotReboot.Status != models.FindingStatusResolved || gotReboot.ResolvedAt == nil {
		t.Fatalf("post-reboot kernel reboot finding = %+v, want resolved", gotReboot)
	}
	if gotCVE.Status != models.FindingStatusResolved || gotCVE.ResolvedAt == nil {
		t.Fatalf("post-reboot kernel CVE finding = %+v, want resolved", gotCVE)
	}

	host, err = env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host after post-reboot: %v", err)
	}
	postOut := cases.EvaluateVerification(covKernelVerifyInput(t, env, *host, caseModel, change, member[:]))
	if postOut.Status != models.VerificationStatusPassed || len(postOut.Predicates) != 1 || len(postOut.Predicates[0].Result.EvidenceRefs) == 0 {
		t.Fatalf("post-reboot verification = %+v, want passed with kernel evidence ref", postOut)
	}
}

func TestEvidenceCoverageShortContainerIDCannotClosePreloadFinding(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.Now = clock.Now })
	hostID, token := env.enrollNamedHost("coverage-host")
	fullID := strings.Repeat("a", 64)
	facts := covBaseFacts(base)
	facts.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
		covPreloadContainer(fullID, "web", covPresentPreloadObs(base), strings.Repeat("b", 64)),
	}}
	snapID := covIngest(t, env, token, facts, base, false)
	findings := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
	if len(findings) != 1 {
		t.Fatalf("container preload findings = %d, want 1", len(findings))
	}
	finding := findings[0]
	observedAt, _ := finding.Evidence["evidence_observed_at"].(string)
	if finding.Evidence["evidence_snapshot_id"] != snapID || observedAt == "" {
		t.Fatalf("initial container provenance = %+v, want snapshot %s", finding.Evidence, snapID)
	}

	clock.Advance(time.Minute)
	at := clock.Now()
	short := covBaseFacts(at)
	short.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
		ID: fullID[:12], FullID: fullID[:12], Runtime: "docker", Name: "web", Image: "app:1", State: "running",
		PreloadObservation: covAbsentPreloadObs(at),
	}}}
	covIngest(t, env, token, short, at, false)

	after := covFindingsByRule(t, env, hostID, analyzer.RuleContainerLdSoPreload)
	if len(after) != 1 {
		t.Fatalf("container preload findings after short ID = %d, want 1: %+v", len(after), after)
	}
	got := covGetFinding(t, env, finding.ID)
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("short ID-only snapshot resolved container preload finding: %+v", got)
	}
	if got.Fingerprint != finding.Fingerprint || got.Evidence["evidence_snapshot_id"] != snapID ||
		got.Evidence["evidence_observed_at"] != observedAt {
		t.Fatalf("short ID-only snapshot changed container identity/provenance: got %+v, want fingerprint %s snapshot %s observed %s",
			got, finding.Fingerprint, snapID, observedAt)
	}
	if got.Evidence["evidence_carried_forward"] != true {
		t.Fatalf("short ID-only snapshot missing carried marker: %+v", got.Evidence)
	}
}

func TestEvidenceCoveragePersistedMetaVerificationWithCarriedCollector(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	scenarios := []struct {
		name        string
		packageFunc func(time.Time) models.CollectorReport
		wantStatus  string
		wantReason  string
	}{
		{name: "carried unrelated fim passes", packageFunc: covCompleteReport, wantStatus: models.VerificationStatusPassed},
		{
			name: "unknown required packages fails closed",
			packageFunc: func(at time.Time) models.CollectorReport {
				return covUnknownReport(models.ObservationReasonDenied, at)
			},
			wantStatus: models.VerificationStatusUnknown,
			wantReason: "observation_denied",
		},
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			clock := &covClock{now: base}
			env := newEvidenceCoverageEnv(t, &covOSV{}, func(o *api.Options) { o.Now = clock.Now })
			hostID, token := env.enrollNamedHost("coverage-host")
			initial := covBaseFacts(base)
			initial.EvidenceEpoch = "pkg-epoch"
			covIngest(t, env, token, initial, base, false)

			clock.Advance(10 * time.Second)
			at := clock.Now()
			facts := covBaseFacts(at)
			facts.EvidenceEpoch = "pkg-epoch"
			facts.Packages = append(append([]models.PackageInfo(nil), facts.Packages...), models.PackageInfo{
				Name: "openssl", Version: "3.0.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg",
			})
			facts.FIM = nil
			facts.CollectorReports["fim"] = covUnknownReport(models.ObservationReasonDenied, at)
			facts.CollectorReports["packages"] = tc.packageFunc(at)
			snapID := covIngest(t, env, token, facts, at, false)

			ctx := context.Background()
			snap, err := env.store.GetSnapshot(ctx, models.DefaultWorkspaceID, snapID)
			if err != nil {
				t.Fatalf("load snapshot: %v", err)
			}
			meta, err := env.store.GetSnapshotEvidenceMeta(ctx, models.DefaultWorkspaceID, snapID)
			if err != nil {
				t.Fatalf("load snapshot evidence meta: %v", err)
			}
			if !meta.OSVOutcomeRecorded || meta.OSVFailed {
				t.Fatalf("persisted OSV meta = recorded:%t failed:%t, want recorded and not failed", meta.OSVOutcomeRecorded, meta.OSVFailed)
			}
			var persisted map[string]cases.CollectorObservation
			if err := json.Unmarshal([]byte(meta.CollectorsJSON), &persisted); err != nil {
				t.Fatalf("decode persisted collectors: %v", err)
			}
			if got := persisted["fim"]; !got.Present || !got.CarriedForward ||
				got.SchemaVersion != models.CurrentEvidenceSchemaVersion ||
				got.ObservationSchemaVersion != models.CurrentObservationSchemaVersion ||
				got.ObservationState != models.ObservationStateUnknown || got.ObservationReason != models.ObservationReasonDenied {
				t.Fatalf("persisted fim metadata = %+v, want carried unknown denied with schema %d/%d",
					got, models.CurrentEvidenceSchemaVersion, models.CurrentObservationSchemaVersion)
			}
			if got := persisted["packages"]; got.SchemaVersion != models.CurrentEvidenceSchemaVersion ||
				got.ObservationSchemaVersion != models.CurrentObservationSchemaVersion {
				t.Fatalf("persisted packages metadata = %+v, want schema %d/%d",
					got, models.CurrentEvidenceSchemaVersion, models.CurrentObservationSchemaVersion)
			}
			host, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
			if err != nil {
				t.Fatalf("load host: %v", err)
			}
			state := models.HostCaseState{
				WorkspaceID:      models.DefaultWorkspaceID,
				HostID:           hostID,
				LatestSnapshotID: snapID,
				EvidenceEpoch:    snap.Facts.EvidenceEpoch,
			}
			obs := cases.ObservationFromSnapshotWithMeta(
				models.OriginSnapshot, *host, state, *snap, nil, snap.Facts.EvidenceEpoch, meta, true,
			)
			if col, ok := obs.Collectors["fim"]; ok && col.Present {
				t.Fatalf("unrelated carried fim leaked into verification observation: %+v", col)
			}
			if col := obs.Collectors["packages"]; col.SchemaVersion != models.CurrentEvidenceSchemaVersion ||
				col.ObservationSchemaVersion != models.CurrentObservationSchemaVersion {
				t.Fatalf("observation packages metadata = %+v, want schema %d/%d",
					col, models.CurrentEvidenceSchemaVersion, models.CurrentObservationSchemaVersion)
			}

			set := models.FrozenPredicateSet{
				Version:  cases.CurrentPredicateVersion,
				CaseKind: models.CaseKindPackage,
				Predicates: []models.FrozenPredicate{{
					ID:     "pkg:verify-carried-fim",
					Family: string(models.CaseKindPackage),
					Package: []models.PackageFixRequirement{{
						AdvisoryID:           "CVE-2026-0001",
						Ecosystem:            "Debian:12",
						PackageName:          "openssl",
						Manager:              "dpkg",
						Arch:                 "amd64",
						RequiredFixedVersion: "3.0.0",
					}},
				}},
			}
			payload, err := json.Marshal(set)
			if err != nil {
				t.Fatalf("marshal predicates: %v", err)
			}
			member := sha256.Sum256([]byte("pkg-case-member"))
			deployed := base.Add(-time.Hour)
			deployedMs := deployed.UnixMilli()
			revision := host.Revision - 1
			if revision < 0 {
				revision = 0
			}
			predicateVersion := cases.CurrentPredicateVersion
			caseModel := models.Case{
				WorkspaceID:    models.DefaultWorkspaceID,
				ID:             "case_pkg_verify",
				HostID:         hostID,
				Kind:           models.CaseKindPackage,
				ActiveChangeID: "chg_pkg_verify",
				Target: models.CaseTarget{
					Kind:        models.CaseKindPackage,
					Ecosystem:   "Debian:12",
					PackageName: "openssl",
					Arch:        "amd64",
					Manager:     "dpkg",
				},
			}
			change := models.CaseChange{
				ID:                 "chg_pkg_verify",
				WorkspaceID:        models.DefaultWorkspaceID,
				CaseID:             caseModel.ID,
				Phase:              models.CaseChangePhaseDeployed,
				DeployedMs:         &deployedMs,
				DeploymentRevision: &revision,
				BaselineMemberHash: member[:],
				PredicateVersion:   &predicateVersion,
				PredicatesJSON:     string(payload),
			}
			out := cases.EvaluateVerification(cases.VerificationInput{
				Case:                  caseModel,
				Change:                change,
				ExpectedEvidenceEpoch: "pkg-epoch",
				CurrentMemberHash:     member[:],
				Observation:           obs,
				Now:                   at,
			})
			if out.Status != tc.wantStatus || out.ReasonCode != tc.wantReason {
				t.Fatalf("verification outcome = %+v, want %s/%s", out, tc.wantStatus, tc.wantReason)
			}
		})
	}
}

func TestEvidenceCoverageMixedPartialOSVErrorPreservesKernelCVE(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"linux@6.1.119-1": {{
			ID:       "DSA-5680-1",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2026-4242"},
			Fixed:    "6.1.119-1+deb12u1",
		}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) { o.Now = clock.Now })
	hostID, token := env.enrollNamedHost("coverage-host")
	initial := covKernelFacts(base, "6.1.119-1", "6.1.119-1+deb12u1")
	initial.EvidenceEpoch = "osv-mixed-epoch"
	snap1 := covIngest(t, env, token, initial, base, false)
	var kernelCVE models.Finding
	for _, f := range covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage) {
		if f.Evidence["kernel_package"] == true {
			kernelCVE = f
		}
	}
	if kernelCVE.ID == "" {
		t.Fatal("initial running-kernel CVE finding missing")
	}
	observedAt, _ := kernelCVE.Evidence["evidence_observed_at"].(string)
	if kernelCVE.Evidence["evidence_snapshot_id"] != snap1 || observedAt == "" {
		t.Fatalf("initial running-kernel CVE provenance = %+v, want snapshot %s", kernelCVE.Evidence, snap1)
	}
	if len(kernelCVE.CVEIDs) == 0 || kernelCVE.Evidence["fixed_version"] != "6.1.119-1+deb12u1" ||
		kernelCVE.Evidence["running_kernel"] != "6.1.0-27-amd64" {
		t.Fatalf("initial running-kernel CVE evidence = %+v cves=%v", kernelCVE.Evidence, kernelCVE.CVEIDs)
	}

	osv.setError(errors.New("osv partial batch failure"))
	clock.Advance(time.Minute)
	at := clock.Now()
	second := covKernelFacts(at, "6.1.119-1", "6.1.119-1+deb12u1")
	second.EvidenceEpoch = "osv-mixed-epoch"
	snap2 := covIngest(t, env, token, second, at, false)

	ctx := context.Background()
	meta, err := env.store.GetSnapshotEvidenceMeta(ctx, models.DefaultWorkspaceID, snap2)
	if err != nil {
		t.Fatalf("load snapshot meta: %v", err)
	}
	if !meta.OSVFailed || !meta.OSVOutcomeRecorded {
		t.Fatalf("mixed OSV meta = failed:%t recorded:%t, want failed and recorded", meta.OSVFailed, meta.OSVOutcomeRecorded)
	}
	got := covGetFinding(t, env, kernelCVE.ID)
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("mixed OSV kernel CVE finding = %+v, want open unresolved", got)
	}
	if got.Fingerprint != kernelCVE.Fingerprint || got.Evidence["evidence_snapshot_id"] != snap1 ||
		got.Evidence["evidence_observed_at"] != observedAt || got.Evidence["evidence_carried_forward"] != true {
		t.Fatalf("mixed OSV kernel CVE provenance = %+v, want preserved snapshot %s observed %s carried",
			got.Evidence, snap1, observedAt)
	}
	if got.Evidence["kernel_package"] != true || got.Evidence["source_package"] != "linux" ||
		got.Evidence["fix_status"] != "unknown" || got.Evidence["fixed_version"] != nil || got.Evidence["running_kernel"] != "6.1.0-27-amd64" {
		t.Fatalf("mixed OSV kernel CVE evidence = %+v", got.Evidence)
	}
	foundCVE := false
	for _, cve := range got.CVEIDs {
		if cve == "CVE-2026-4242" {
			foundCVE = true
		}
	}
	if !foundCVE {
		t.Fatalf("mixed OSV kernel CVE ids = %v, want CVE-2026-4242", got.CVEIDs)
	}
}

func TestEvidenceCoverageTrackedUnconfiguredAirgapOSVClientPreservesKernelCVE(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	client := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(nil, true)
	env := newEvidenceCoverageEnv(t, client, func(o *api.Options) { o.Now = clock.Now })
	hostID, token := env.enrollNamedHost("coverage-host")

	seeded := models.Finding{
		ID:          "fnd_kernel_cve_airgap",
		Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian"),
		RuleID:      analyzer.RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Title: "Running kernel CVE", CVEIDs: []string{"CVE-2026-4242"},
		Evidence: map[string]any{
			"package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1",
			"kernel_package": true, "running": true,
			"running_kernel": "6.1.0-27-amd64", "running_kernel_version": "6.1.119-1", "running_kernel_build": "6.1.119-1",
			"evidence_observed_at": base.Add(-time.Minute).Format(time.RFC3339Nano), "evidence_snapshot_id": "snap_prev",
		},
	}
	if _, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{seeded}, base); err != nil {
		t.Fatalf("seed kernel CVE: %v", err)
	}
	facts := covKernelFacts(base, "6.1.119-1", "6.1.119-1")
	covIngest(t, env, token, facts, base, false)
	got := covGetFinding(t, env, seeded.ID)
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("unconfigured airgap OSV client resolved running-kernel CVE: %+v", got)
	}
	if got.Evidence["evidence_carried_forward"] != true {
		t.Fatalf("running-kernel CVE was not carried forward: %+v", got.Evidence)
	}
}

func TestEvidenceCoverageRejectsContradictoryObservations(t *testing.T) {
	t.Parallel()
	env := newEvidenceCoverageEnv(t, nil)
	_, token := env.enrollNamedHost("coverage-host")
	now := time.Now().UTC().Truncate(time.Second)
	validSHA := strings.Repeat("a", 64)

	casesList := []struct {
		name  string
		build func() models.SnapshotFacts
	}{
		{
			name: "unknown observation authoritative",
			build: func() models.SnapshotFacts {
				f := covBaseFacts(now)
				f.CollectorReports["docker"] = models.CollectorReport{
					Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion,
					SchemaVersion: models.CurrentEvidenceSchemaVersion,
					StartedAt:     now.Add(-5 * time.Second), CollectedAt: now,
					Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
				}
				return f
			},
		},
		{
			name: "absent preload with sha",
			build: func() models.SnapshotFacts {
				f := covBaseFacts(now)
				f.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
					{ID: "c1", FullID: strings.Repeat("b", 64), Runtime: "docker", Name: "web", State: "running",
						PreloadObservation: covAbsentPreloadObs(now), PreloadSHA256: validSHA},
				}}
				return f
			},
		},
		{
			name: "absent exe with memfd",
			build: func() models.SnapshotFacts {
				f := covBaseFacts(now)
				f.Processes = []models.ProcessInfo{{
					PID: 123, Comm: "masq", ExeMemfd: true,
					ExeObservation: &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
				}}
				return f
			},
		},
		{
			name: "invalid preload sha",
			build: func() models.SnapshotFacts {
				f := covBaseFacts(now)
				f.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
					{ID: "c1", FullID: strings.Repeat("b", 64), Runtime: "docker", Name: "web", State: "running",
						PreloadObservation: covPresentPreloadObs(now), PreloadSHA256: "not-a-sha256"},
				}}
				return f
			},
		},
		{
			name: "active livepatch absent",
			build: func() models.SnapshotFacts {
				f := covBaseFacts(now)
				f.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: true, State: models.ObservationStateAbsent}
				return f
			},
		},
	}
	for _, tc := range casesList {
		t.Run(tc.name, func(t *testing.T) {
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": tc.build()}, token, nil)
			requireStatus(t, resp, http.StatusBadRequest)
		})
	}
}

func TestEvidenceCoverageSchemaV2NilPreloadAndMissingBuildNonElevation(t *testing.T) {
	t.Parallel()
	t.Run("schema v2 nil observation preload emits nothing", func(t *testing.T) {
		for _, async := range []bool{false, true} {
			mode := "sync"
			if async {
				mode = "async"
			}
			t.Run(mode, func(t *testing.T) {
				now := time.Now().UTC().Truncate(time.Second)
				env := newEvidenceCoverageEnv(t, nil)
				hostID, token := env.enrollNamedHost("nil-fim-host")
				facts := covBaseFacts(now)
				facts.FIM = []models.FIMEntry{
					{Path: "/etc/ld.so.preload", Exists: true, SHA256: strings.Repeat("a", 64), Mode: "0644"},
				}
				covIngest(t, env, token, facts, now, async)
				if got := covFindingsByRule(t, env, hostID, analyzer.RuleFIMLdSoPreloadPresent); len(got) != 0 {
					t.Fatalf("%s schema v2 nil observation emitted preload finding: %+v", mode, got)
				}
			})
		}
	})

	t.Run("missing kernel build prevents carried CVE from elevating reboot", func(t *testing.T) {
		for _, async := range []bool{false, true} {
			mode := "sync"
			if async {
				mode = "async"
			}
			t.Run(mode, func(t *testing.T) {
				base := time.Now().UTC().Truncate(time.Second)
				clock := &covClock{now: base}
				osv := &covOSV{
					vulns: map[string][]analyzer.Vulnerability{
						"linux-image-6.1.0-27-amd64@6.1.119-1": {{
							ID: "DSA-5800-1", Severity: models.SeverityHigh,
							Aliases: []string{"CVE-2026-5800"}, Fixed: "6.1.120-1",
						}},
					},
				}
				env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) { o.Now = clock.Now })
				hostID, token := env.enrollNamedHost("kernel-build-host")

				s1 := covBaseFacts(base)
				s1.Host.Distro = "debian"
				s1.Host.Kernel = "6.1.0-27-amd64"
				s1.Host.KernelBuild = "6.1.119-1"
				s1.Host.Arch = "amd64"
				s1.Host.KernelObservation = covPresentPreloadObs(base)
				s1.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent}
				s1.Packages = []models.PackageInfo{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
				}
				covIngest(t, env, token, s1, base, async)
				if len(covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage)) != 1 {
					t.Fatalf("%s snap1 missing running kernel CVE", mode)
				}

				clock.Advance(time.Minute)
				t2 := clock.Now()
				osv.mu.Lock()
				osv.err = errors.New("osv temporary outage")
				osv.vulns = nil
				osv.mu.Unlock()
				s2 := covBaseFacts(t2)
				s2.Host.Distro = "debian"
				s2.Host.Kernel = "6.1.0-27-amd64"
				s2.Host.KernelBuild = "6.1.123-1"
				s2.Host.Arch = "amd64"
				s2.Host.KernelObservation = covPresentPreloadObs(t2)
				s2.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent}
				s2.Packages = []models.PackageInfo{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.123-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
					{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.124-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
				}
				covIngest(t, env, token, s2, t2, async)
				reboots := covFindingsByRule(t, env, hostID, analyzer.RuleKernelRebootRequired)
				if len(reboots) != 1 || reboots[0].Severity != models.SeverityMedium {
					t.Fatalf("%s snap2 reboot = %+v, want medium", mode, reboots)
				}

				clock.Advance(time.Minute)
				t3 := clock.Now()
				s3 := s2
				s3.CollectorReports = covBaseFacts(t3).CollectorReports
				s3.Host.KernelBuild = ""
				s3.Host.KernelObservation = covPresentPreloadObs(t3)
				covIngest(t, env, token, s3, t3, async)
				reboots = covFindingsByRule(t, env, hostID, analyzer.RuleKernelRebootRequired)
				if len(reboots) != 1 || reboots[0].Severity != models.SeverityMedium {
					t.Fatalf("%s snap3 reboot elevated on missing build = %+v, want medium", mode, reboots)
				}
			})
		}
	})
}

func TestEvidenceCoverageTrackedOSVPaginationPreservesKernelCVE(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	// mode: 0 = HIGH OSV-2026-KTRACK, 1 = empty paginated, 2 = nonempty paginated MEDIUM, 3 = detail 500, 4 = empty clean, 5 = >100 capped minimal
	var mode atomic.Int32
	var cleanUpgrade atomic.Bool
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "clean-app" {
					id := "OSV-2026-CLEAN"
					if cleanUpgrade.Load() {
						id = "OSV-2026-CLEAN-HIGH"
					}
					results[i] = map[string]any{"vulns": []map[string]any{{"id": id}}}
					continue
				}
				switch mode.Load() {
				case 1:
					results[i] = map[string]any{"vulns": []any{}, "next_page_token": "page-2"}
				case 2:
					results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-2026-LOWPAGE"}}, "next_page_token": "page-2"}
				case 4:
					results[i] = map[string]any{"vulns": []any{}}
				case 5:
					list := make([]map[string]any, 105)
					for j := range list {
						list[j] = map[string]any{"id": fmt.Sprintf("OSV-2026-CAP-%03d", j)}
					}
					results[i] = map[string]any{"vulns": list}
				default:
					results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-2026-KTRACK"}}}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/OSV-2026-CLEAN":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "OSV-2026-CLEAN",
				"summary":           "clean host advisory",
				"aliases":           []string{"CVE-2026-3333"},
				"database_specific": map[string]any{"severity": "MEDIUM"},
			})
		case "/v1/vulns/OSV-2026-CLEAN-HIGH":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "OSV-2026-CLEAN-HIGH",
				"summary":           "clean host upgraded advisory",
				"aliases":           []string{"CVE-2026-3334"},
				"database_specific": map[string]any{"severity": "HIGH"},
			})
		case "/v1/vulns/OSV-2026-KTRACK":
			if mode.Load() == 3 {
				http.Error(w, "detail unavailable", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "OSV-2026-KTRACK",
				"summary":           "validated advisory",
				"aliases":           []string{"CVE-2026-8888"},
				"database_specific": map[string]any{"severity": "HIGH"},
			})
		case "/v1/vulns/OSV-2026-LOWPAGE":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "OSV-2026-LOWPAGE",
				"summary":           "page 1 partial advisory",
				"aliases":           []string{"CVE-2026-1111"},
				"database_specific": map[string]any{"severity": "MEDIUM"},
			})
		default:
			if strings.HasPrefix(r.URL.Path, "/v1/vulns/OSV-2026-CAP-") {
				id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":                id,
					"summary":           "capped batch advisory",
					"aliases":           []string{"CVE-2026-2222"},
					"database_specific": map[string]any{"severity": "LOW"},
				})
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer osvSrv.Close()

	osvClient := analyzer.NewOSVClient(osvSrv.URL, osvSrv.Client())
	env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) {
		o.Now = clock.Now
		o.OSVClient = osvClient
		o.Triage = analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true})
		o.AdvisoryReevalPageSize = 2
	})
	type enrolledHost struct{ id, tok string }
	enrolled := make([]enrolledHost, 3)
	for i, name := range []string{"kernel-pag-host", "clean-same-page-host", "clean-page2-host"} {
		hid, tok := env.enrollNamedHost(name)
		enrolled[i] = enrolledHost{id: hid, tok: tok}
	}
	sort.Slice(enrolled, func(i, j int) bool { return enrolled[i].id < enrolled[j].id })
	hostID, token := enrolled[0].id, enrolled[0].tok
	samePageCleanHostID, samePageCleanToken := enrolled[1].id, enrolled[1].tok
	cleanHostID, cleanToken := enrolled[2].id, enrolled[2].tok

	makeFacts := func(at time.Time) models.SnapshotFacts {
		f := covBaseFacts(at)
		f.Host.Distro = "debian"
		f.Host.DistroVersion = "12"
		f.Host.Kernel = "6.1.0-27-amd64"
		f.Host.KernelVersion = "6.1.0-27-amd64"
		f.Host.KernelBuild = "6.1.119-1"
		f.Host.Arch = "amd64"
		f.Host.KernelObservation = covPresentPreloadObs(at)
		f.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent}
		f.Packages = []models.PackageInfo{
			{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
			{Name: "openssl", Version: "3.0.13-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		}
		return f
	}

	covIngest(t, env, token, makeFacts(base), base, false)
	cleanFacts := covBaseFacts(base)
	cleanFacts.Host.Distro = "debian"
	cleanFacts.Host.DistroVersion = "12"
	cleanFacts.Packages = []models.PackageInfo{{Name: "clean-app", Version: "1.0-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, env, samePageCleanToken, cleanFacts, base, false)
	covIngest(t, env, cleanToken, cleanFacts, base, false)
	samePageCleanCVEs := covFindingsByRule(t, env, samePageCleanHostID, analyzer.RuleCVEPackage)
	if len(samePageCleanCVEs) != 1 || samePageCleanCVEs[0].Severity != models.SeverityMedium {
		t.Fatalf("initial same-page clean-host CVE = %+v, want 1 medium", samePageCleanCVEs)
	}
	cleanCVEs := covFindingsByRule(t, env, cleanHostID, analyzer.RuleCVEPackage)
	if len(cleanCVEs) != 1 || cleanCVEs[0].Severity != models.SeverityMedium {
		t.Fatalf("initial clean-host CVE = %+v, want 1 medium", cleanCVEs)
	}
	allCVEs := covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage)
	if len(allCVEs) != 2 {
		t.Fatalf("initial kernel+app CVE findings = %d, want 2: %+v", len(allCVEs), allCVEs)
	}
	assertPreserved := func(phase string) {
		t.Helper()
		for _, orig := range allCVEs {
			got := covGetFinding(t, env, orig.ID)
			if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
				t.Fatalf("%s prematurely resolved %s (%v): %+v", phase, orig.ID, orig.Evidence["package"], got)
			}
			if got.Severity != models.SeverityHigh {
				t.Fatalf("%s overwrote severity for %s (%v): got %q, want high", phase, orig.ID, orig.Evidence["package"], got.Severity)
			}
			cves := strings.Join(got.CVEIDs, ",")
			if !strings.Contains(cves, "CVE-2026-8888") {
				t.Fatalf("%s dropped validated cve_ids for %s (%v): %v", phase, orig.ID, orig.Evidence["package"], got.CVEIDs)
			}
		}
	}
	assertPreserved("initial")

	for _, tc := range []struct {
		name string
		mode int32
	}{
		{name: "empty_paginated", mode: 1},
		{name: "nonempty_paginated", mode: 2},
		{name: "detail_fetch_failed", mode: 3},
		{name: "detail_cap_truncated", mode: 5},
	} {
		mode.Store(tc.mode)
		if tc.mode == 5 {
			osvClient.SetDetailLimit(50)
		} else {
			osvClient.SetDetailLimit(0)
		}
		clock.Advance(time.Minute)
		osvClient.ClearCache()
		covIngest(t, env, token, makeFacts(clock.Now()), clock.Now(), false)
		assertPreserved(tc.name + "_ingest")

		// Warm-cache ingest (or still-capped retry) must also preserve findings.
		clock.Advance(time.Minute)
		covIngest(t, env, token, makeFacts(clock.Now()), clock.Now(), false)
		assertPreserved(tc.name + "_cached_ingest")

		// ReevaluateWorkspace without ClearCache exercises RefreshBatchReport against live warm cache.
		if _, err := env.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
			t.Fatalf("%s ReevaluateWorkspace: %v", tc.name, err)
		}
		assertPreserved(tc.name + "_reeval_warm")
	}
	osvClient.SetDetailLimit(0)

	// Prime cache with empty results, then fail detail fetches during RefreshBatchReport while upgrading unrelated page-2 host.
	mode.Store(4)
	if _, err := osvClient.RefreshBatch(context.Background(), makeFacts(clock.Now()).Packages); err != nil {
		t.Fatalf("prime empty cache: %v", err)
	}
	mode.Store(3)
	cleanUpgrade.Store(true)
	if _, err := env.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("warm empty cache detail_fetch_failed ReevaluateWorkspace: %v", err)
	}
	assertPreserved("stale_empty_cache_detail_failed_reeval")
	if got := covGetFinding(t, env, samePageCleanCVEs[0].ID); got.Severity != models.SeverityHigh {
		t.Fatalf("unrelated same-page host severity = %q, want upgraded high despite peer OSV failure", got.Severity)
	}
	if got := covGetFinding(t, env, cleanCVEs[0].ID); got.Severity != models.SeverityHigh {
		t.Fatalf("unrelated page-2 host severity = %q, want upgraded high despite page-1 OSV failure", got.Severity)
	}
}

func TestReevaluateWorkspaceRefreshesDistinctEmptyEcosystemManagers(t *testing.T) {
	t.Parallel()
	var seenMu sync.Mutex
	seenEcosystems := make(map[string]int)
	var serveRPM atomic.Bool
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Queries []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			seenMu.Lock()
			seenEcosystems[q.Package.Ecosystem+":"+q.Package.Name]++
			seenMu.Unlock()
			if q.Package.Ecosystem == "Red Hat" && serveRPM.Load() {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id":                "RHSA-2026-MIX",
					"summary":           "rpm advisory",
					"aliases":           []string{"CVE-2026-8811"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer osvSrv.Close()

	osvClient := analyzer.NewOSVClient(osvSrv.URL, osvSrv.Client())
	base := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	clock := &covClock{now: base}
	env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) {
		o.Now = clock.Now
		o.OSVClient = osvClient
		o.Triage = analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true})
	})
	hostID, token := env.enrollNamedHost("mix-host")
	facts := covBaseFacts(base)
	facts.Host.Hostname = "mix-host"
	facts.Host.Distro = ""
	facts.Host.DistroVersion = ""
	facts.Packages = []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Manager: "dpkg", Source: "linux-meta"},
		{Name: "openssl", Version: "1.0", Manager: "dpkg"},
		{Name: "OpenSSL", Version: "1.0", Manager: "dpkg"},
		{Name: "openssl", Version: "1.0", Manager: "rpm"},
	}
	covIngest(t, env, token, facts, clock.Now(), false)
	serveRPM.Store(true)
	seenMu.Lock()
	clear(seenEcosystems)
	seenMu.Unlock()
	if _, err := env.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("ReevaluateWorkspace: %v", err)
	}
	seenMu.Lock()
	gotUbuntuLower, gotUbuntuUpper, gotRedHat := seenEcosystems["Ubuntu:openssl"], seenEcosystems["Ubuntu:OpenSSL"], seenEcosystems["Red Hat:openssl"]
	seenMu.Unlock()
	if gotUbuntuLower == 0 || gotUbuntuUpper == 0 || gotRedHat == 0 {
		t.Fatalf("refresh queries = (Ubuntu:openssl=%d, Ubuntu:OpenSSL=%d, Red Hat:openssl=%d), want all > 0", gotUbuntuLower, gotUbuntuUpper, gotRedHat)
	}
	cves := covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage)
	if len(cves) != 1 || cves[0].Severity != models.SeverityHigh {
		t.Fatalf("findings after mixed-manager refresh = %+v, want 1 HIGH RPM finding", cves)
	}
}

type r82RetryFailQuerier struct {
	onQuery func() (map[string][]analyzer.Vulnerability, analyzer.OSVBatchReport, error)
}

func (q *r82RetryFailQuerier) QueryBatch(_ context.Context, _ []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	out, _, err := q.onQuery()
	return out, err
}

func (q *r82RetryFailQuerier) QueryBatchReport(_ context.Context, _ []models.PackageInfo) (map[string][]analyzer.Vulnerability, analyzer.OSVBatchReport, error) {
	return q.onQuery()
}

func TestAutoResolveStaleSSHBruteforceRequiresCompletePortFamilies(t *testing.T) {
	t.Parallel()
	boolPtr := func(v bool) *bool { return &v }
	for _, tc := range []struct {
		name           string
		completeFamily *bool
		wantStatus     models.FindingStatus
	}{
		{name: "false_blocks_autoresolve", completeFamily: boolPtr(false), wantStatus: models.FindingStatusOpen},
		{name: "omitted_schema2_blocks_autoresolve", completeFamily: nil, wantStatus: models.FindingStatusOpen},
		{name: "true_allows_autoresolve", completeFamily: boolPtr(true), wantStatus: models.FindingStatusResolved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			ls := &lifecycleLogStore{}
			env, _ := newFindingLifecycleEnv(t, ls)
			hostID, token := env.enrollHost()
			finding := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.42", now.Add(-48*time.Hour))

			facts := sshClosedSnapshotFacts()
			facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
			portsRep := covCompleteReport(now)
			portsRep.PortsCompleteFamilies = tc.completeFamily
			facts.CollectorReports = map[string]models.CollectorReport{
				"ports":    portsRep,
				"firewall": covCompleteReport(now),
				"ssh":      covCompleteReport(now),
			}
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, token, nil)
			requireStatus(t, resp, http.StatusOK)

			got, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, finding.ID)
			if err != nil {
				t.Fatalf("load finding: %v", err)
			}
			if got.Status != tc.wantStatus {
				t.Fatalf("R96 #2 %s status = %q, want %q (finding=%+v)", tc.name, got.Status, tc.wantStatus, got)
			}
		})
	}

	// R97 #1: No raw collector reports OR facts schema 0 + ports report schema 2 with omitted family coverage must block SSH auto-resolve.
	for _, tc := range []struct {
		name   string
		mutate func(*models.SnapshotFacts, time.Time)
	}{
		{
			name: "no_raw_reports",
			mutate: func(f *models.SnapshotFacts, _ time.Time) {
				f.EvidenceSchemaVersion = 0
				f.CollectorReports = nil
			},
		},
		{
			name: "facts_schema0_ports_schema2_omitted_families",
			mutate: func(f *models.SnapshotFacts, now time.Time) {
				f.EvidenceSchemaVersion = 0
				portsRep := covCompleteReport(now)
				portsRep.SchemaVersion = models.CurrentEvidenceSchemaVersion
				portsRep.PortsCompleteFamilies = nil
				portsRep.Observation = nil
				f.CollectorReports["ports"] = portsRep
			},
		},
	} {
		t.Run("R97_1_"+tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			ls := &lifecycleLogStore{}
			env, _ := newFindingLifecycleEnv(t, ls)
			hostID, token := env.enrollHost()
			finding := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.43", now.Add(-48*time.Hour))
			facts := sshClosedSnapshotFacts()
			tc.mutate(&facts, now)
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, token, nil)
			requireStatus(t, resp, http.StatusOK)
			got, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, finding.ID)
			if err != nil {
				t.Fatalf("load finding: %v", err)
			}
			if got.Status != models.FindingStatusOpen {
				t.Fatalf("R97 #1 %s resolved stale SSH finding: %+v", tc.name, got)
			}
		})
	}
}

func TestIngestRejectsContradictoryCarriedInventory(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.Now = func() time.Time { return now } })
	hostID, token := env.enrollHost()
	facts := covBaseFacts(now)
	first := covIngest(t, env, token, facts, now, false)
	facts.Packages = nil
	facts.CollectorReports["packages"].Observation.Detail = models.FormatCarriedInventoryDetail(first, now)
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, token, nil)
	requireStatus(t, resp, http.StatusBadRequest)
	latest, err := env.store.GetLatestSnapshot(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil || latest == nil || latest.ID != first || len(latest.Facts.Packages) != 1 {
		t.Fatalf("contradictory report replaced authoritative inventory: snapshot=%+v err=%v", latest, err)
	}
}

func TestSnapshotAcceptanceRollsBackExpiredFIM(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: now}
	probe := &expiryProbeStore{clock: clock, jumpAt: 2}
	env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) {
		probe.Store = o.Store
		o.Store, o.Now = probe, clock.Now
	})
	hostID, token := env.enrollHost()
	first := covIngest(t, env, token, covBaseFacts(now), now, false)
	clock.Advance(time.Minute)
	facts := covBaseFacts(clock.Now())
	facts.FIM[0] = models.FIMEntry{Path: "/etc/ld.so.preload", Exists: true, SHA256: strings.Repeat("1", 64),
		Observation: covPresentPreloadObs(clock.Now().Add(-models.DefaultMaxFreshnessAge + time.Second))}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts, "collected_at": clock.Now()}, token, nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)
	if probe.expired.Load() != 1 || probe.checks.Load() != 2 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("expired=%d clock checks=%d headers=%v", probe.expired.Load(), probe.checks.Load(), resp.Header)
	}
	latest, err := env.store.GetLatestSnapshot(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil || latest == nil || latest.ID != first || len(covFindingsByRule(t, env, hostID, analyzer.RuleFIMLdSoPreloadPresent)) != 0 {
		t.Fatalf("expired snapshot or FIM change persisted: latest=%+v err=%v", latest, err)
	}
}

func TestSSHResolutionRollsBackOnEvidenceExpiry(t *testing.T) {
	t.Parallel()
	for _, jump := range []int32{1, 2} {
		t.Run(fmt.Sprintf("clock_check_%d", jump), func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			clk := &covClock{now: now}
			probe := &expiryProbeStore{clock: clk, jumpAt: jump}
			env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) {
				probe.Store = o.Store
				o.Store, o.Now, o.LogStore = probe, clk.Now, &lifecycleLogStore{}
			})
			hostID, token := env.enrollHost()
			f := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.42", now.Add(-48*time.Hour))
			facts := sshClosedSnapshotFacts()
			rep := covCompleteReport(now)
			rep.StartedAt = now.Add(-models.DefaultMaxFreshnessAge + time.Second)
			facts.CollectorReports["ssh"] = rep
			covIngest(t, env, token, facts, now, false)
			got, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, f.ID)
			if err != nil || got.Status != models.FindingStatusOpen || probe.expired.Load() != 1 || probe.checks.Load() != jump {
				t.Fatalf("resolution expiry: finding=%+v err=%v expired=%d checks=%d", got, err, probe.expired.Load(), probe.checks.Load())
			}
		})
	}
}

func TestR97CopiedInventoryStalenessAndDerivedFindingProvenance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}

	// R97 #2: Copied listener with incoming fresh present partial observation must be marked unknown/stale and never yield exploitable_now.
	t.Run("copied_listener_with_fresh_present_obs_not_exploitable_now", func(t *testing.T) {
		env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.Now = clock.Now })
		hostID, token := env.enrollNamedHost("r97-2-host")
		f1 := covBaseFacts(clock.Now())
		f1.Host.Hostname = "r97-2-host"
		f1.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}}
		f1.Firewall = models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"}
		f1.Packages = []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
		covIngest(t, env, token, f1, clock.Now(), false)

		clock.Advance(time.Minute)
		at2 := clock.Now()
		f2 := covBaseFacts(at2)
		f2.Host.Hostname = "r97-2-host"
		f2.Ports = nil
		f2.Firewall = f1.Firewall
		f2.Packages = f1.Packages
		f2.CollectorReports["ports"] = models.CollectorReport{
			Status: models.CollectorStatusPartial, Authoritative: false,
			StartedAt: at2.Add(-5 * time.Second), CollectedAt: at2,
			CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion,
			Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at2},
		}
		covIngest(t, env, token, f2, at2, false)
		latest, err := env.store.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, hostID)
		if err != nil || latest == nil {
			t.Fatalf("GetLatestSnapshot: %v", err)
		}
		portsRep, ok := latest.Facts.RawCollectorReport("ports")
		if !ok || portsRep.Observation == nil || portsRep.Observation.State != models.ObservationStateUnknown {
			t.Fatalf("R97 #2 copied ports observation = %+v, want unknown/stale", portsRep)
		}
		eng := analyzer.NewTriageEngine(analyzer.TriageOptions{
			OfflineOnly: true,
			StaticAdvisories: map[string]models.TriageAdvisory{
				"CVE-2026-9702": {
					ID: "CVE-2026-9702", Severity: models.SeverityCritical,
					AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssh-server", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "1:9.6p1-3ubuntu13.9"}},
				},
			},
		})
		host, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
		if err != nil {
			t.Fatalf("GetHost: %v", err)
		}
		triageResp, err := eng.Evaluate(ctx, models.TriageRequest{CVEID: "CVE-2026-9702"}, []analyzer.TriageHostInput{{Host: *host, Snapshot: latest}})
		if err != nil {
			t.Fatalf("triage Evaluate: %v", err)
		}
		if len(triageResp.Hosts) != 1 || triageResp.Hosts[0].Verdict == models.VerdictExploitableNow {
			t.Fatalf("R97 #2 copied listener yielded exploitable_now: %+v", triageResp.Hosts)
		}
	})

	// R97 #3: New findings derived from carried ports or carried packages must cite source snapshot provenance and carry/unverified markers.
	t.Run("derived_exposure_and_cve_findings_preserve_carried_provenance", func(t *testing.T) {
		osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{}}
		clk := &covClock{now: base}
		env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) { o.Now = clk.Now })
		hostID, token := env.enrollNamedHost("r97-3-host")

		f1 := covBaseFacts(clk.Now())
		f1.Host.Hostname = "r97-3-host"
		f1.Host.IPs = []string{"203.0.113.10"}
		f1.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 3306, Process: "mysqld", Public: true}}
		f1.Firewall = models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"}
		f1.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		snap1 := covIngest(t, env, token, f1, clk.Now(), false)

		osv.mu.Lock()
		osv.vulns["widget@1.0"] = []analyzer.Vulnerability{{ID: "DSA-R97-3", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9703"}, Fixed: "2.0"}}
		osv.mu.Unlock()
		clk.Advance(time.Minute)
		at2 := clk.Now()
		f2 := covBaseFacts(at2)
		f2.Host.Hostname = "r97-3-host"
		f2.Host.IPs = []string{"203.0.113.10"}
		f2.Ports = nil
		f2.Packages = nil
		f2.Firewall = models.FirewallPosture{
			Backend: "ufw", Active: true, DefaultInbound: "deny",
			Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "3306", From: "anywhere"}},
		}
		f2.CollectorReports["ports"] = covUnknownReport(models.ObservationReasonDenied, at2)
		f2.CollectorReports["packages"] = covUnknownReport(models.ObservationReasonDenied, at2)
		snap2 := covIngest(t, env, token, f2, at2, false)
		if snap1 == snap2 {
			t.Fatalf("expected distinct snapshot IDs")
		}

		expFindings := covFindingsByRule(t, env, hostID, analyzer.RuleExposureSensitive)
		if len(expFindings) != 1 {
			t.Fatalf("R97 #3 expected 1 sensitive exposure finding, got %+v", expFindings)
		}
		exp := expFindings[0]
		if exp.Evidence["evidence_snapshot_id"] != snap1 || exp.Evidence["evidence_carried_forward"] != true || exp.Evidence["evidence_unverified"] != true {
			t.Fatalf("R97 #3 derived exposure finding fabricated provenance = %+v, want snap1=%s carried+unverified", exp.Evidence, snap1)
		}
		if strings.Contains(strings.ToLower(exp.Title), "exposed to the internet") {
			t.Fatalf("R97 #3 derived exposure finding made unqualified internet claim on carried ports: %q", exp.Title)
		}

		cveFindings := covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage)
		if len(cveFindings) != 1 {
			t.Fatalf("R97 #3 expected 1 newly published CVE finding, got %+v", cveFindings)
		}
		cve := cveFindings[0]
		if cve.Evidence["evidence_snapshot_id"] != snap1 || cve.Evidence["evidence_carried_forward"] != true || cve.Evidence["evidence_unverified"] != true {
			t.Fatalf("R97 #3 derived CVE finding against copied packages fabricated provenance = %+v, want snap1=%s carried+unverified", cve.Evidence, snap1)
		}
	})

	// R98 #1: Schema-0 facts with complete raw reports followed by schema-0 facts with NO raw reports must NOT resolve open findings.
	t.Run("R98_1_missing_legacy_reports_do_not_resolve", func(t *testing.T) {
		clk := &covClock{now: base}
		env := newEvidenceCoverageEnv(t, nil, func(o *api.Options) { o.Now = clk.Now })
		hostID, token := env.enrollNamedHost("r98-1-host")
		f1 := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r98-1-host", OS: "linux", IPs: []string{"203.0.113.10"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 3306, Process: "mysqld", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: clk.Now(), CoverageVersion: models.CurrentCoverageVersion},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: clk.Now(), CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		covIngest(t, env, token, f1, clk.Now(), false)
		initExp := covFindingsByRule(t, env, hostID, analyzer.RuleExposureSensitive)
		if len(initExp) != 1 || initExp[0].Status != models.FindingStatusOpen {
			t.Fatalf("R98 #1 initial sensitive port finding = %+v, want 1 open", initExp)
		}
		clk.Advance(time.Minute)
		f2 := models.SnapshotFacts{
			Host:     f1.Host,
			Firewall: f1.Firewall,
		}
		covIngest(t, env, token, f2, clk.Now(), false)
		if got := covGetFinding(t, env, initExp[0].ID); got.Status != models.FindingStatusOpen {
			t.Fatalf("R98 #1 schema-0 snapshot without raw reports resolved port 3306 finding: %+v", got)
		}
	})

	// R98 #4: Legacy downgrade must preserve original provenance for copied packages in async mode AND retain current provenance for genuinely new packages in sync mode.
	t.Run("R98_4_legacy_downgrade_separates_copied_vs_new_provenance", func(t *testing.T) {
		// Async downgrade with copied packages -> newly emitted advisory cites snap1 + carried/unverified.
		osvA := &covOSV{vulns: map[string][]analyzer.Vulnerability{}}
		clkA := &covClock{now: base}
		envA := newEvidenceCoverageEnv(t, osvA, func(o *api.Options) { o.Now = clkA.Now })
		hostA, tokA := envA.enrollNamedHost("r98-4-async")
		fa1 := covBaseFacts(clkA.Now())
		fa1.Host.Hostname = "r98-4-async"
		fa1.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		snapA1 := covIngest(t, envA, tokA, fa1, clkA.Now(), false)

		osvA.mu.Lock()
		osvA.vulns["widget@1.0"] = []analyzer.Vulnerability{{ID: "DSA-R98-4A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9804"}, Fixed: "2.0"}}
		osvA.mu.Unlock()
		clkA.Advance(time.Minute)
		fa2 := models.SnapshotFacts{Host: fa1.Host} // schema-0 downgrade with skipped/empty packages
		covIngest(t, envA, tokA, fa2, clkA.Now(), true)
		cvesA := covFindingsByRule(t, envA, hostA, analyzer.RuleCVEPackage)
		if len(cvesA) != 1 || cvesA[0].Evidence["evidence_snapshot_id"] != snapA1 || cvesA[0].Evidence["evidence_carried_forward"] != true || cvesA[0].Evidence["evidence_unverified"] != true {
			t.Fatalf("R98 #4 async downgrade copied package lost original provenance: %+v (want snapA1=%s)", cvesA, snapA1)
		}

		// Sync downgrade with genuinely NEW package -> newly emitted advisory cites snap2 (not empty snap1).
		osvS := &covOSV{vulns: map[string][]analyzer.Vulnerability{
			"widget@1.0": {{ID: "DSA-R98-4S", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9805"}, Fixed: "2.0"}},
		}}
		clkS := &covClock{now: base}
		envS := newEvidenceCoverageEnv(t, osvS, func(o *api.Options) { o.Now = clkS.Now })
		hostS, tokS := envS.enrollNamedHost("r98-4-sync")
		fs1 := covBaseFacts(clkS.Now())
		fs1.Host.Hostname = "r98-4-sync"
		fs1.Packages = nil
		snapS1 := covIngest(t, envS, tokS, fs1, clkS.Now(), false)
		clkS.Advance(time.Minute)
		fs2 := models.SnapshotFacts{
			Host:     fs1.Host,
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		}
		snapS2 := covIngest(t, envS, tokS, fs2, clkS.Now(), false)
		if snapS1 == snapS2 {
			t.Fatal("expected distinct snapshot IDs")
		}
		cvesS := covFindingsByRule(t, envS, hostS, analyzer.RuleCVEPackage)
		if len(cvesS) != 1 || cvesS[0].Evidence["evidence_snapshot_id"] != snapS2 || cvesS[0].Evidence["evidence_carried_forward"] == true {
			t.Fatalf("R98 #4 sync downgrade genuinely new package fabricated snap1 provenance: %+v (want snapS2=%s)", cvesS, snapS2)
		}
		// R99 #16: New downgraded package must still be marked unverified and qualified.
		if cvesS[0].Evidence["evidence_unverified"] != true || !strings.Contains(strings.ToLower(cvesS[0].Title), "unverified") {
			t.Fatalf("R99 #16 new downgraded package lacks unverified qualification: %+v", cvesS[0])
		}
	})

	// R99 #2: Timestamp-less legacy report with zero CollectedAt and 48h-old StartedAt must NOT resolve open findings.
	t.Run("R99_2_timestampless_legacy_report_preserves_findings", func(t *testing.T) {
		clk := &covClock{now: base}
		env := newEvidenceCoverageEnv(t, &covOSV{}, func(o *api.Options) { o.Now = clk.Now })
		hostID, token := env.enrollNamedHost("r99-2-legacy-ts")
		completeFam := true
		f1 := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r99-2-legacy-ts", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.12"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 3306, Process: "mysqld", Public: true}},
			Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: clk.Now(), CoverageVersion: models.CurrentCoverageVersion},
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: clk.Now(), CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeFam},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: clk.Now(), CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		covIngest(t, env, token, f1, clk.Now(), false)
		initExp := covFindingsByRule(t, env, hostID, analyzer.RuleExposureSensitive)
		if len(initExp) != 1 {
			t.Fatalf("R99 #2 initial port 3306 finding = %+v, want 1", initExp)
		}
		clk.Advance(time.Minute)
		oldStart := clk.Now().Add(-48 * time.Hour)
		f2 := models.SnapshotFacts{
			Host:     f1.Host,
			Firewall: f1.Firewall,
			CollectorReports: map[string]models.CollectorReport{
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: oldStart, PortsCompleteFamilies: &completeFam},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: oldStart},
			},
		}
		covIngest(t, env, token, f2, clk.Now(), false)
		if got := covGetFinding(t, env, initExp[0].ID); got.Status != models.FindingStatusOpen {
			t.Fatalf("R99 #2 zero-CollectedAt legacy report resolved open port 3306 finding: %+v", got)
		}
	})

	// R99 #3: Stale advisory re-evaluation after 25h must neither resolve prior CVEs nor confirm running/exposed on newly introduced advisories.
	t.Run("R99_3_stale_reeval_validates_current_clock", func(t *testing.T) {
		osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
			"nginx@1.0": {{ID: "DSA-R99-3A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9903"}, Fixed: "2.0"}},
		}}
		clk := &covClock{now: base}
		env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) { o.Now = clk.Now })
		hostID, token := env.enrollNamedHost("r99-3-reeval-stale")
		f1 := covBaseFacts(clk.Now())
		f1.Host.Hostname = "r99-3-reeval-stale"
		f1.Host.IPs = []string{"198.51.100.33"}
		f1.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		f1.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", PID: 51, Public: true}}
		f1.Processes = []models.ProcessInfo{{PID: 51, Comm: "nginx", Args: "nginx"}}
		f1.Firewall = models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"}
		covIngest(t, env, token, f1, clk.Now(), false)
		initCVEs := covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage)
		if len(initCVEs) != 1 || initCVEs[0].Evidence["exposed"] != true {
			t.Fatalf("R99 #3 initial nginx CVE = %+v, want 1 exposed", initCVEs)
		}

		// Advance 25 hours and clear OSV results -> existing CVE must stay open (stale snapshot cannot prove absence).
		clk.Advance(25 * time.Hour)
		osv.mu.Lock()
		osv.vulns = map[string][]analyzer.Vulnerability{}
		osv.mu.Unlock()
		if _, err := env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
			t.Fatalf("R99 #3 stale empty reeval: %v", err)
		}
		if got := covGetFinding(t, env, initCVEs[0].ID); got.Status != models.FindingStatusOpen {
			t.Fatalf("R99 #3 25h-stale reeval resolved open CVE: %+v", got)
		}

		// Introduce a new advisory on a fresh second host, advance 25h, and reeval -> must NOT emit verified running=true or exposed=true.
		osv2 := &covOSV{vulns: map[string][]analyzer.Vulnerability{}}
		clk2 := &covClock{now: base}
		env2 := newEvidenceCoverageEnv(t, osv2, func(o *api.Options) { o.Now = clk2.Now })
		host2, tok2 := env2.enrollNamedHost("r99-3-reeval-new")
		f2 := covBaseFacts(clk2.Now())
		f2.Host.Hostname = "r99-3-reeval-new"
		f2.Host.IPs = []string{"198.51.100.34"}
		f2.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		f2.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", PID: 52, Public: true}}
		f2.Processes = []models.ProcessInfo{{PID: 52, Comm: "nginx", Args: "nginx"}}
		f2.Firewall = models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"}
		covIngest(t, env2, tok2, f2, clk2.Now(), false)

		clk2.Advance(25 * time.Hour)
		osv2.mu.Lock()
		osv2.vulns = map[string][]analyzer.Vulnerability{
			"nginx@1.0": {{ID: "DSA-R99-3B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9904"}, Fixed: "2.0"}},
		}
		osv2.mu.Unlock()
		if _, err := env2.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
			t.Fatalf("R99 #3 stale new-advisory reeval: %v", err)
		}
		cves2 := covFindingsByRule(t, env2, host2, analyzer.RuleCVEPackage)
		if len(cves2) != 1 || cves2[0].Evidence["running"] == true || cves2[0].Evidence["exposed"] == true || cves2[0].Evidence["evidence_unverified"] != true {
			t.Fatalf("R99 #3 25h-stale reeval confirmed running/exposed on new advisory: %+v", cves2)
		}
	})

	// R99 #17: Copied collector provenance must preserve prevRep.CollectedAt even when prevRep.Observation is nil.
	t.Run("R99_17_copied_timestamp_preserves_collector_collected_at", func(t *testing.T) {
		clk := &covClock{now: base}
		env := newEvidenceCoverageEnv(t, &covOSV{vulns: map[string][]analyzer.Vulnerability{
			"widget@1.0": {{ID: "DSA-R99-17", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9917"}, Fixed: "2.0"}},
		}}, func(o *api.Options) { o.Now = clk.Now })
		hostID, token := env.enrollNamedHost("r99-17-col-ts")
		pkgCollectedAt := clk.Now().Add(-8 * time.Minute)
		f1 := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r99-17-col-ts", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: pkgCollectedAt, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		covIngest(t, env, token, f1, clk.Now(), false)
		clk.Advance(time.Minute)
		f2 := models.SnapshotFacts{
			Host: f1.Host,
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusUnavailable, Authoritative: false, CollectedAt: clk.Now(), CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		covIngest(t, env, token, f2, clk.Now(), false)
		var detail api.HostDetailResponse
		resp := env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
		requireStatus(t, resp, http.StatusOK)
		rep, ok := detail.LatestSnapshot.Facts.RawCollectorReport("packages")
		if !ok || rep.Observation == nil {
			t.Fatalf("R99 #17 missing carried packages observation: %+v", rep)
		}
		_, srcAt, parsed := models.ParseCarriedInventoryDetail(rep.Observation.Detail)
		if !parsed || !srcAt.Equal(pkgCollectedAt) {
			t.Fatalf("R99 #17 carried detail = %q (srcAt=%v), want pkgCollectedAt=%v", rep.Observation.Detail, srcAt, pkgCollectedAt)
		}
	})

	// R100 #4: Reevaluation starting at 14m59s whose clock advances +2s during QueryBatch must reanalyze before commit.
	t.Run("R100_4_reeval_evidence_expires_mid_query", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			initialVuln bool
			reevalVuln  bool
		}{
			{name: "empty_reeval_preserves_prior_cve", initialVuln: true, reevalVuln: false},
			{name: "new_advisory_marks_unverified_exposure", initialVuln: false, reevalVuln: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clk := &covClock{now: base}
				var mu sync.Mutex
				vulns := map[string][]analyzer.Vulnerability{}
				if tc.initialVuln {
					vulns["nginx@1.0"] = []analyzer.Vulnerability{{ID: "DSA-R100-4", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-10004"}, Fixed: "2.0"}}
				}
				var advanceOnce atomic.Bool
				var queries atomic.Int32
				osvStub := &r100HookOSV{
					queryFn: func(_ context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
						queries.Add(1)
						if advanceOnce.CompareAndSwap(true, false) {
							clk.Advance(2 * time.Second)
						}
						mu.Lock()
						defer mu.Unlock()
						out := make(map[string][]analyzer.Vulnerability)
						for _, pkg := range pkgs {
							key := pkg.Name + "@" + pkg.Version
							if v, ok := vulns[key]; ok {
								out[key] = v
							}
						}
						return out, nil
					},
				}
				env := newEvidenceCoverageEnv(t, osvStub, func(o *api.Options) { o.Now = clk.Now })
				hostID, token := env.enrollNamedHost("r100-4-" + tc.name)
				cf := true
				portsRep := covInstantReport(clk.Now())
				portsRep.PortsCompleteFamilies = &cf
				facts := models.SnapshotFacts{
					EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
					Host:                  models.HostMetadata{Hostname: "r100-4-" + tc.name, OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.4"}},
					Packages:              []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
					Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, PID: 100, Process: "nginx", Public: true}},
					Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
					CollectorReports: map[string]models.CollectorReport{
						"packages": covInstantReport(clk.Now()),
						"ports":    portsRep,
						"host":     covInstantReport(clk.Now()),
						"firewall": covInstantReport(clk.Now()),
					},
				}
				covIngest(t, env, token, facts, clk.Now(), false)
				covStartNearExpiry(t, clk, facts)
				queries.Store(0)
				mu.Lock()
				if tc.reevalVuln {
					vulns["nginx@1.0"] = []analyzer.Vulnerability{{ID: "DSA-R100-4", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-10004"}, Fixed: "2.0"}}
				} else {
					delete(vulns, "nginx@1.0")
				}
				mu.Unlock()
				advanceOnce.Store(true)
				if _, err := env.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
					t.Fatalf("ReevaluateWorkspace R100 #4 %s: %v", tc.name, err)
				}
				if queries.Load() != 2 || !clk.Now().Equal(base.Add(models.DefaultMaxFreshnessAge+time.Second)) {
					t.Fatalf("expected a query and expiry reanalysis, got %d queries at %s", queries.Load(), clk.Now())
				}
				open, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
				if err != nil {
					t.Fatalf("list findings: %v", err)
				}
				var cve *models.Finding
				for i := range open {
					if open[i].RuleID == analyzer.RuleCVEPackage {
						cve = &open[i]
						break
					}
				}
				if cve == nil {
					t.Fatalf("R100 #4 %s resolved/dropped CVE after evidence expired at 15m01s", tc.name)
				}
				if unverified, _ := cve.Evidence["evidence_unverified"].(bool); !unverified {
					t.Fatalf("R100 #4 %s persisted verified finding at 15m01s: %+v", tc.name, cve.Evidence)
				}
				if tc.reevalVuln {
					if exp, _ := cve.Evidence["exposed"].(bool); exp {
						t.Fatalf("R100 #4 %s confirmed exposed=true at 15m01s: %+v", tc.name, cve.Evidence)
					}
				}
			})
		}
	})

	// R100 #6: Delayed durable async analysis worker running +25h later must stamp evidence_unverified on stale snapshot findings.
	t.Run("R100_6_delayed_async_worker_marks_stale_unverified", func(t *testing.T) {
		osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
			"openssl@3.0.0": {{ID: "CVE-2026-10006", Summary: "openssl issue", Severity: models.SeverityCritical, Fixed: "3.0.2"}},
		}}
		st1, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "r100-6-delayed.db", sqlite.Open)
		auth1 := auth.NewLocalAdminAuth(st1, "test-session-secret", false)
		srv1 := api.NewServer(api.Options{
			Store:                  st1,
			Auth:                   auth1,
			Analyzer:               analyzer.New(osv),
			DisableRateLimit:       true,
			DisableAnalysisWorkers: true,
			AllowHTTPBootstrap:     true,
			Now:                    func() time.Time { return base },
		})
		ts1 := httptest.NewServer(srv1.Handler())
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatalf("cookiejar: %v", err)
		}
		env1 := &testEnv{t: t, store: st1, server: ts1, client: &http.Client{Jar: jar}, auth: auth1}
		env1.setupAdmin()
		hostID, agentToken := env1.enrollHost()
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "r100-6-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": covCompleteReport(base),
				"host":     covCompleteReport(base),
			},
		}
		var accepted struct {
			SnapshotID string `json:"snapshot_id"`
		}
		resp := env1.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"collected_at": base, "facts": facts}, agentToken, &accepted)
		requireStatus(t, resp, http.StatusAccepted)
		ts1.Close()
		if err := st1.Close(); err != nil {
			t.Fatalf("close st1: %v", err)
		}

		st2, err := sqlite.Open(dbPath)
		if err != nil {
			t.Fatalf("reopen sqlite: %v", err)
		}
		t.Cleanup(func() { _ = st2.Close() })
		auth2 := auth.NewLocalAdminAuth(st2, "test-session-secret", false)
		delayedNow := base.Add(25 * time.Hour)
		srv2 := api.NewServer(api.Options{
			Store:              st2,
			Auth:               auth2,
			Analyzer:           analyzer.New(osv),
			DisableRateLimit:   true,
			AllowHTTPBootstrap: true,
			Now:                func() time.Time { return delayedNow },
		})
		t.Cleanup(func() { srv2.WaitBackgroundTimeout(5 * time.Second) })
		testkit.WaitUntil(t, 10*time.Second, func() bool {
			return srv2.AnalysisPendingCount(models.DefaultWorkspaceID, nil) == 0 && srv2.HostAnalysisStatus(models.DefaultWorkspaceID, hostID) == "complete"
		}, "R100 #6 delayed async job did not complete")
		open, err := st2.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
		if err != nil {
			t.Fatalf("list findings: %v", err)
		}
		var cve *models.Finding
		for i := range open {
			if open[i].RuleID == analyzer.RuleCVEPackage {
				cve = &open[i]
				break
			}
		}
		if cve == nil {
			t.Fatalf("R100 #6 missing CVE finding after delayed async analysis")
		}
		if unverified, _ := cve.Evidence["evidence_unverified"].(bool); !unverified {
			t.Fatalf("R100 #6 delayed async worker persisted verified CVE without evidence_unverified: title=%q ev=%+v", cve.Title, cve.Evidence)
		}
	})

	testTxExpiry := func(t *testing.T, jumpAt int32) {
		clk := &covClock{now: base}
		probe := &expiryProbeStore{clock: clk, jumpAt: jumpAt}
		var queries atomic.Int32
		var vulnsMu sync.Mutex
		vulns := map[string][]analyzer.Vulnerability{
			"nginx@1.0": {{ID: "DSA-R101-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-10101"}, Fixed: "2.0"}},
		}
		osvStub := &r100HookOSV{
			queryFn: func(_ context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
				queries.Add(1)
				vulnsMu.Lock()
				defer vulnsMu.Unlock()
				out := make(map[string][]analyzer.Vulnerability)
				for _, pkg := range pkgs {
					key := pkg.Name + "@" + pkg.Version
					if v, ok := vulns[key]; ok {
						out[key] = v
					}
				}
				return out, nil
			},
		}
		env := newEvidenceCoverageEnv(t, osvStub, func(o *api.Options) {
			probe.Store = o.Store
			o.Store, o.Now = probe, clk.Now
		})
		hostID, token := env.enrollNamedHost("r101-1-tx-exp")
		cf := true
		portsRep := covInstantReport(clk.Now())
		portsRep.PortsCompleteFamilies = &cf
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "r101-1-tx-exp", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.101"}},
			Packages:              []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, PID: 100, Process: "nginx", Public: true}},
			Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": covInstantReport(clk.Now()),
				"ports":    portsRep,
				"host":     covInstantReport(clk.Now()),
				"firewall": covInstantReport(clk.Now()),
			},
		}
		covIngest(t, env, token, facts, clk.Now(), false)
		covStartNearExpiry(t, clk, facts)
		// Clear advisories so an unguarded commit at 15m01s would falsely resolve the CVE.
		vulnsMu.Lock()
		delete(vulns, "nginx@1.0")
		vulnsMu.Unlock()
		queries.Store(0)
		if _, err := env.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
			t.Fatalf("ReevaluateWorkspace: %v", err)
		}
		if probe.expired.Load() != 1 || probe.attempts.Load() != 2 || queries.Load() != 2 {
			t.Fatalf("expected ErrEvidenceExpired and one reanalysis: expired=%d commits=%d queries=%d", probe.expired.Load(), probe.attempts.Load(), queries.Load())
		}
		open, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
		if err != nil {
			t.Fatalf("list findings: %v", err)
		}
		found := false
		for _, f := range open {
			if f.RuleID == analyzer.RuleCVEPackage {
				found = true
				if unverified, _ := f.Evidence["evidence_unverified"].(bool); !unverified {
					t.Fatalf("persisted verified CVE after transaction expiry: %+v", f.Evidence)
				}
			}
		}
		if !found {
			t.Fatal("transaction evidence expiry falsely resolved prior CVE")
		}
	}
	t.Run("R101_1_tx_startup_evidence_expiry_forces_reanalysis", func(t *testing.T) { testTxExpiry(t, 1) })
	t.Run("R102_tx_precommit_evidence_expiry_forces_reanalysis", func(t *testing.T) { testTxExpiry(t, 2) })
}

type r100HookOSV struct {
	queryFn func(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, error)
}

func (h *r100HookOSV) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	return h.queryFn(ctx, pkgs)
}

func TestR104IngestPrunedLegacyCVE(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	for _, mode := range []string{"missing", "partial", "carried", "expired", "future", "fresh"} {
		t.Run(mode, func(t *testing.T) {
			osv := &covOSV{}
			env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) { o.Now = func() time.Time { return now } })
			hostID, token := env.enrollNamedHost("coverage-host")
			legacy := models.Finding{
				ID: "fnd-r104-legacy", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, SnapshotID: "pruned",
				Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleCVEPackage, "package", "widget", "debian"),
				RuleID:      analyzer.RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
				Title: "Vulnerable package: widget 1.0", CVEIDs: []string{"CVE-2026-10402"},
				Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian", "evidence_snapshot_id": "pruned"},
			}
			if _, err := env.store.ReplaceHostFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{legacy}, now.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
			facts := covBaseFacts(now)
			facts.Host.DistroVersion = "11"
			facts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"}}
			switch mode {
			case "missing":
				delete(facts.CollectorReports, "host")
			case "partial":
				rep := covCompleteReport(now)
				rep.Status, rep.Authoritative = models.CollectorStatusPartial, false
				facts.CollectorReports["host"] = rep
			case "carried":
				rep := covCompleteReport(now.Add(-time.Minute))
				rep.Status, rep.Authoritative = models.CollectorStatusPartial, false
				rep.Observation.Detail = models.FormatCarriedInventoryDetail("old", rep.CollectedAt)
				facts.CollectorReports["host"] = rep
			case "expired":
				facts.CollectorReports["host"] = covCompleteReport(now.Add(-16 * time.Minute))
			case "future":
				facts.CollectorReports["host"] = covCompleteReport(now.Add(7 * time.Minute))
			}
			covIngest(t, env, token, facts, now, false)
			if !slices.Contains(osv.queriedKeys(), "widget@1.0") {
				t.Fatalf("widget was not queried: %v", osv.queriedKeys())
			}
			got := covGetFinding(t, env, legacy.ID)
			if mode == "fresh" {
				if got.Status != models.FindingStatusResolved {
					t.Fatalf("fresh evidence did not resolve legacy finding: %+v", got)
				}
			} else if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil || got.Evidence["evidence_unverified"] != true || got.Fingerprint != legacy.Fingerprint {
				t.Fatalf("lost legacy finding: %+v", got)
			}
		})
	}
}

func TestR105IngestPrunedLegacyBlankDistroDpkg(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	osv := &covOSV{}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) { o.Now = func() time.Time { return now } })
	hostID, token := env.enrollNamedHost("coverage-host-r105")
	legacy := models.Finding{
		ID: "fnd-r105-legacy", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, SnapshotID: "pruned",
		Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleCVEPackage, "package", "widget", "debian"),
		RuleID:      analyzer.RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: widget 1.0", CVEIDs: []string{"CVE-2026-10501"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian", "evidence_snapshot_id": "pruned"},
	}
	if _, err := env.store.ReplaceHostFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{legacy}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	facts := covBaseFacts(now)
	facts.Host.Distro = ""
	facts.Host.DistroVersion = ""
	delete(facts.CollectorReports, "host")
	facts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Manager: "dpkg"}}
	covIngest(t, env, token, facts, now, false)
	got := covGetFinding(t, env, legacy.ID)
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil || got.Evidence["evidence_unverified"] != true || got.Fingerprint != legacy.Fingerprint {
		t.Fatalf("pruned legacy Debian CVE resolved without host evidence: %+v", got)
	}
}

func TestR104IngestMixedRPMArchitectureSuppression(t *testing.T) {
	t.Parallel()
	clock := &covClock{now: time.Now().UTC().Truncate(time.Second)}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{"widget@1.0-1": {{ID: "CVE-2026-10407", Severity: models.SeverityHigh, Fixed: "2.0-1"}}}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) { o.Now = clock.Now })
	hostID, token := env.enrollNamedHost("coverage-host")
	scan := func(arches ...string) models.Finding {
		t.Helper()
		clock.Advance(time.Minute)
		facts := covBaseFacts(clock.Now())
		facts.Host.Distro, facts.Host.DistroVersion = "ol", "9"
		facts.Packages = nil
		for _, arch := range arches {
			facts.Packages = append(facts.Packages, models.PackageInfo{Name: "widget", Version: "1.0-1", Manager: "rpm", Ecosystem: "Oracle Linux", Arch: arch})
		}
		covIngest(t, env, token, facts, clock.Now(), false)
		var active []models.Finding
		for _, f := range covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage) {
			if f.Status != models.FindingStatusResolved {
				active = append(active, f)
			}
		}
		if len(active) != 1 {
			t.Fatalf("arches=%v, active=%+v", arches, active)
		}
		return active[0]
	}
	first := scan("x86_64")
	covSuppress(t, env, hostID, first.Fingerprint, "accepted for x86_64", 24)
	if alias := scan("amd64"); alias.Fingerprint != first.Fingerprint || alias.Status != models.FindingStatusSuppressed {
		t.Fatalf("suppression lost on alias: %+v", alias)
	}
	for _, arches := range [][]string{{"x86_64", "i686"}, {"i686", "x86_64"}, {"i686"}} {
		if f := scan(arches...); f.Fingerprint == first.Fingerprint || f.Status != models.FindingStatusOpen || f.Suppression != nil {
			t.Errorf("suppression transferred to %v: %+v", arches, f)
		}
	}
	if back := scan("x86_64"); back.Fingerprint != first.Fingerprint || back.Status != models.FindingStatusSuppressed {
		t.Errorf("suppression not restored for original architecture: %+v", back)
	}
}
