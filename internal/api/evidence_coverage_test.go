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
		clock.Advance(time.Minute)
		osvClient.ClearCache()
		covIngest(t, env, token, makeFacts(clock.Now()), clock.Now(), false)
		assertPreserved(tc.name + "_ingest")

		// Warm-cache ingest (including cached detail_cap_truncated / paginated flags) must also preserve findings.
		clock.Advance(time.Minute)
		covIngest(t, env, token, makeFacts(clock.Now()), clock.Now(), false)
		assertPreserved(tc.name + "_cached_ingest")

		// ReevaluateWorkspace without ClearCache exercises RefreshBatchReport against live warm cache.
		if _, err := env.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
			t.Fatalf("%s ReevaluateWorkspace: %v", tc.name, err)
		}
		assertPreserved(tc.name + "_reeval_warm")
	}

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

func TestSuppressionDoesNotTransferAcrossCleanScanBetweenCaseVariants(t *testing.T) {
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	hostID, token := env.enrollNamedHost("case-sup-host")
	ctx := context.Background()

	// Scan 1: sole OpenSSL@1.0, then suppress its fingerprint.
	f1 := covBaseFacts(clock.Now())
	f1.Host.Hostname = "case-sup-host"
	f1.Host.Distro = "ubuntu"
	f1.Host.DistroVersion = "24.04"
	f1.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f1, clock.Now(), false)
	cves1 := covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage)
	if len(cves1) != 1 {
		t.Fatalf("scan 1 cves = %+v, want 1", cves1)
	}
	upperFP := cves1[0].Fingerprint
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID:          "sup-upper-only",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Fingerprint: upperFP,
		Reason:      "accepted for OpenSSL",
		CreatedBy:   "tester",
		CreatedAt:   clock.Now(),
	}); err != nil {
		t.Fatalf("CreateSuppression: %v", err)
	}

	// Scan 2: authoritative clean scan resolves OpenSSL@1.0.
	clock.Advance(time.Minute)
	f2 := covBaseFacts(clock.Now())
	f2.Host.Hostname = "case-sup-host"
	f2.Host.Distro = "ubuntu"
	f2.Host.DistroVersion = "24.04"
	f2.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f2, clock.Now(), false)
	if got := covGetFinding(t, env, cves1[0].ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("scan 2 OpenSSL status = %q, want resolved", got.Status)
	}

	// Scan 3: sole lowercase openssl@1.0 must NOT inherit OpenSSL@1.0's active suppression.
	clock.Advance(time.Minute)
	f3 := covBaseFacts(clock.Now())
	f3.Host.Hostname = "case-sup-host"
	f3.Host.Distro = "ubuntu"
	f3.Host.DistroVersion = "24.04"
	f3.Packages = []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f3, clock.Now(), false)
	var lowerFound *models.Finding
	for _, f := range covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage) {
		if f.Status != models.FindingStatusResolved {
			fc := f
			lowerFound = &fc
		}
	}
	if lowerFound == nil || lowerFound.Status != models.FindingStatusOpen || lowerFound.Fingerprint == upperFP {
		t.Fatalf("scan 3 lowercase openssl finding = %+v (upperFP=%s), want open finding with distinct fingerprint", lowerFound, upperFP)
	}

	// Reevaluation must keep lowercase openssl open and not transfer OpenSSL's suppression.
	clock.Advance(time.Minute)
	if _, err := env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("ReevaluateWorkspace: %v", err)
	}
	if got := covGetFinding(t, env, lowerFound.ID); got.Status != models.FindingStatusOpen || got.Fingerprint == upperFP {
		t.Fatalf("post-reeval lowercase openssl finding = %+v, want open with distinct fingerprint", got)
	}

	// Scan 4: when OpenSSL@1.0 itself returns, it must still retain its own suppression.
	clock.Advance(time.Minute)
	f4 := covBaseFacts(clock.Now())
	f4.Host.Hostname = "case-sup-host"
	f4.Host.Distro = "ubuntu"
	f4.Host.DistroVersion = "24.04"
	f4.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f4, clock.Now(), false)
	if got := covGetFinding(t, env, cves1[0].ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != upperFP {
		t.Fatalf("scan 4 returning OpenSSL finding = %+v, want suppressed with original FP %s", got, upperFP)
	}

	// Scan 5: returning alongside lowercase sibling must still restore OpenSSL's original suppression while keeping lowercase open.
	clock.Advance(time.Minute)
	f5Clean := covBaseFacts(clock.Now())
	f5Clean.Host.Hostname = "case-sup-host"
	f5Clean.Host.Distro = "ubuntu"
	f5Clean.Host.DistroVersion = "24.04"
	f5Clean.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f5Clean, clock.Now(), false)
	clock.Advance(time.Minute)
	f5Both := covBaseFacts(clock.Now())
	f5Both.Host.Hostname = "case-sup-host"
	f5Both.Host.Distro = "ubuntu"
	f5Both.Host.DistroVersion = "24.04"
	f5Both.Packages = []models.PackageInfo{
		{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, env, token, f5Both, clock.Now(), false)
	if got := covGetFinding(t, env, cves1[0].ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != upperFP {
		t.Fatalf("scan 5 coinstalled OpenSSL finding = %+v, want suppressed with original FP %s", got, upperFP)
	}
	foundOpenLower := false
	for _, f := range covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "openssl" && f.Status == models.FindingStatusOpen && f.Fingerprint != upperFP {
			foundOpenLower = true
		}
	}
	if !foundOpenLower {
		t.Fatalf("scan 5 coinstalled lowercase openssl not open with distinct FP: %+v", covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage))
	}

	// Disambiguated-to-sole return: suppress case:OpenSSL when coinstalled, resolve both, then reinstall OpenSSL alone.
	host2, token2 := env.enrollNamedHost("case-disambig-return-host")
	clock.Advance(time.Minute)
	g1 := covBaseFacts(clock.Now())
	g1.Host.Hostname = "case-disambig-return-host"
	g1.Host.Distro = "ubuntu"
	g1.Host.DistroVersion = "24.04"
	g1.Packages = []models.PackageInfo{
		{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, env, token2, g1, clock.Now(), false)
	var upper2 models.Finding
	for _, f := range covFindingsByRule(t, env, host2, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "OpenSSL" {
			upper2 = f
		}
	}
	if upper2.ID == "" {
		t.Fatalf("host2 missing OpenSSL finding")
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-case-upper2", WorkspaceID: models.DefaultWorkspaceID, HostID: host2,
		Fingerprint: upper2.Fingerprint, Reason: "accepted case:OpenSSL", CreatedBy: "tester", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("UpsertSuppression host2: %v", err)
	}
	clock.Advance(time.Minute)
	g2 := covBaseFacts(clock.Now())
	g2.Host.Hostname = "case-disambig-return-host"
	g2.Host.Distro = "ubuntu"
	g2.Host.DistroVersion = "24.04"
	g2.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token2, g2, clock.Now(), false)
	clock.Advance(time.Minute)
	g3 := covBaseFacts(clock.Now())
	g3.Host.Hostname = "case-disambig-return-host"
	g3.Host.Distro = "ubuntu"
	g3.Host.DistroVersion = "24.04"
	g3.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token2, g3, clock.Now(), false)
	if got := covGetFinding(t, env, upper2.ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != upper2.Fingerprint {
		t.Fatalf("host2 sole returning OpenSSL = %+v, want suppressed with restored case FP %s", got, upper2.Fingerprint)
	}

	// Active fingerprint risk acceptance must also preserve historical ownership across a clean scan.
	host3, token3 := env.enrollNamedHost("case-ra-host")
	clock.Advance(time.Minute)
	r1 := covBaseFacts(clock.Now())
	r1.Host.Hostname = "case-ra-host"
	r1.Host.Distro = "ubuntu"
	r1.Host.DistroVersion = "24.04"
	r1.Packages = []models.PackageInfo{
		{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	osv.vulns["zlib@1.0"] = []analyzer.Vulnerability{{ID: "USN-2026-ZLIB", Severity: models.SeverityMedium, Aliases: []string{"CVE-2026-7199"}, Fixed: "1.1"}}
	covIngest(t, env, token3, r1, clock.Now(), false)
	var r1OpenSSL models.Finding
	for _, f := range covFindingsByRule(t, env, host3, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "OpenSSL" {
			r1OpenSSL = f
		}
	}
	if r1OpenSSL.ID == "" {
		t.Fatalf("host3 scan 1 missing OpenSSL finding")
	}
	raFP := r1OpenSSL.Fingerprint
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-upper-fp",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host3,
			TargetType:    models.RiskAcceptanceTargetFingerprint,
			TargetValue:   raFP,
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "accepted OpenSSL risk",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(24 * time.Hour),
			CreatedAt:     clock.Now(),
			UpdatedAt:     clock.Now(),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:  models.DefaultWorkspaceID,
			AcceptanceID: "ra-upper-fp",
			Fingerprint:  raFP,
			HostID:       host3,
		}},
		Now: clock.Now(),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic: %v", err)
	}
	// Also seed an expired acceptance to verify ListActiveRiskAcceptanceFingerprints excludes expired rows.
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-expired-fp",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host3,
			TargetType:    models.RiskAcceptanceTargetFingerprint,
			TargetValue:   "expired-fp",
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "expired acceptance",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(-time.Hour),
			CreatedAt:     clock.Now().Add(-2 * time.Hour),
			UpdatedAt:     clock.Now().Add(-2 * time.Hour),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:  models.DefaultWorkspaceID,
			AcceptanceID: "ra-expired-fp",
			Fingerprint:  "expired-fp",
			HostID:       host3,
		}},
		Now: clock.Now().Add(-2 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic expired: %v", err)
	}
	activeRAFPs, err := env.store.ListActiveRiskAcceptanceFingerprints(ctx, models.DefaultWorkspaceID, host3, clock.Now())
	if err != nil || len(activeRAFPs) != 1 || activeRAFPs[0].Fingerprint != raFP {
		t.Fatalf("ListActiveRiskAcceptanceFingerprints = (%+v, %v), want only active %s", activeRAFPs, err, raFP)
	}
	clock.Advance(time.Minute)
	r2 := covBaseFacts(clock.Now())
	r2.Host.Hostname = "case-ra-host"
	r2.Host.Distro = "ubuntu"
	r2.Host.DistroVersion = "24.04"
	r2.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token3, r2, clock.Now(), false)
	// After r2 resolves both OpenSSL and unrelated zlib, fingerprint filter must return only exact matching rows.
	posResolved, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{
		HostID:       host3,
		Status:       models.FindingStatusResolved,
		Category:     models.CategoryCVE,
		RuleID:       analyzer.RuleCVEPackage,
		Fingerprints: []string{raFP},
	})
	if err != nil || len(posResolved) != 1 || posResolved[0].Fingerprint != raFP {
		t.Fatalf("positive fingerprint-filtered resolved query = (%+v, %v), want 1 row (%s)", posResolved, err, raFP)
	}
	negResolved, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{
		HostID:       host3,
		Status:       models.FindingStatusResolved,
		Category:     models.CategoryCVE,
		RuleID:       analyzer.RuleCVEPackage,
		Fingerprints: []string{"nonexistent-fp"},
	})
	if err != nil || len(negResolved) != 0 {
		t.Fatalf("negative fingerprint-filtered resolved query = (%+v, %v), want 0 rows", negResolved, err)
	}
	clock.Advance(time.Minute)
	r3 := covBaseFacts(clock.Now())
	r3.Host.Hostname = "case-ra-host"
	r3.Host.Distro = "ubuntu"
	r3.Host.DistroVersion = "24.04"
	r3.Packages = []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token3, r3, clock.Now(), false)
	var host3OpenLower int
	for _, f := range covFindingsByRule(t, env, host3, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusResolved {
			continue
		}
		if f.Evidence["package"] != "openssl" || f.Status != models.FindingStatusOpen || f.Fingerprint == raFP {
			t.Fatalf("host3 scan 3 unexpected unresolved finding: %+v (raFP=%s)", f, raFP)
		}
		host3OpenLower++
	}
	if host3OpenLower != 1 {
		t.Fatalf("host3 scan 3 open lowercase findings = %d, want 1", host3OpenLower)
	}
	clock.Advance(time.Minute)
	r4 := covBaseFacts(clock.Now())
	r4.Host.Hostname = "case-ra-host"
	r4.Host.Distro = "ubuntu"
	r4.Host.DistroVersion = "24.04"
	r4.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token3, r4, clock.Now(), false)
	if got := covGetFinding(t, env, r1OpenSSL.ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != raFP {
		t.Fatalf("host3 scan 4 returning OpenSSL lost risk acceptance: %+v (want suppressed FP %s)", got, raFP)
	}

	// CVE-targeted risk acceptance with coverage fingerprint must preserve historical case-disambiguated ownership.
	osv.vulns["LibSSL@1.0"] = []analyzer.Vulnerability{{ID: "CVE-2026-7101", Severity: models.SeverityHigh, Fixed: "1.1"}}
	osv.vulns["libssl@1.0"] = []analyzer.Vulnerability{{ID: "CVE-2026-7102", Severity: models.SeverityHigh, Fixed: "1.1"}}
	host4, token4 := env.enrollNamedHost("case-cve-ra-host")
	clock.Advance(time.Minute)
	c1 := covBaseFacts(clock.Now())
	c1.Host.Hostname = "case-cve-ra-host"
	c1.Host.Distro = "ubuntu"
	c1.Host.DistroVersion = "24.04"
	c1.Packages = []models.PackageInfo{
		{Name: "LibSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, env, token4, c1, clock.Now(), false)
	var c1Upper models.Finding
	for _, f := range covFindingsByRule(t, env, host4, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "LibSSL" {
			c1Upper = f
		}
	}
	if c1Upper.ID == "" {
		t.Fatalf("host4 missing LibSSL finding")
	}
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-cve-upper",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host4,
			TargetType:    models.RiskAcceptanceTargetCVE,
			TargetValue:   "CVE-2026-7101",
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "accepted LibSSL CVE",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(24 * time.Hour),
			CreatedAt:     clock.Now(),
			UpdatedAt:     clock.Now(),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:  models.DefaultWorkspaceID,
			AcceptanceID: "ra-cve-upper",
			Fingerprint:  c1Upper.Fingerprint,
			HostID:       host4,
			CVEID:        "CVE-2026-7101",
		}},
		Now: clock.Now(),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic CVE-targeted: %v", err)
	}
	clock.Advance(time.Minute)
	c2 := covBaseFacts(clock.Now())
	c2.Host.Hostname = "case-cve-ra-host"
	c2.Host.Distro = "ubuntu"
	c2.Host.DistroVersion = "24.04"
	c2.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token4, c2, clock.Now(), false)
	if got := covGetFinding(t, env, c1Upper.ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host4 scan 2 LibSSL status = %q, want resolved before restoration check", got.Status)
	}
	clock.Advance(time.Minute)
	c3 := covBaseFacts(clock.Now())
	c3.Host.Hostname = "case-cve-ra-host"
	c3.Host.Distro = "ubuntu"
	c3.Host.DistroVersion = "24.04"
	c3.Packages = []models.PackageInfo{{Name: "LibSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token4, c3, clock.Now(), false)
	if got := covGetFinding(t, env, c1Upper.ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != c1Upper.Fingerprint {
		t.Fatalf("host4 returning LibSSL lost CVE-targeted risk acceptance: %+v (want suppressed FP %s)", got, c1Upper.Fingerprint)
	}

	// Explicit-Linux risk acceptance must survive rescan when package metadata fields become blank (osv_ecosystem fallback).
	osv.vulns["curl@1.0"] = []analyzer.Vulnerability{{ID: "CVE-2026-7110", Severity: models.SeverityHigh, Fixed: "1.1"}}
	host5, token5 := env.enrollNamedHost("linux-ra-host")
	clock.Advance(time.Minute)
	l1 := covBaseFacts(clock.Now())
	l1.Host.Hostname = "linux-ra-host"
	l1.Host.Distro = "ubuntu"
	l1.Host.DistroVersion = "24.04"
	l1.Packages = []models.PackageInfo{{Name: "curl", Version: "1.0", Ecosystem: "Linux"}}
	covIngest(t, env, token5, l1, clock.Now(), false)
	l1CVEs := covFindingsByRule(t, env, host5, analyzer.RuleCVEPackage)
	if len(l1CVEs) != 1 {
		t.Fatalf("host5 scan 1 findings = %+v, want 1", l1CVEs)
	}
	_, _, _, l1PID := models.ExtractFindingProductIdentity(l1CVEs[0])
	if l1PID != "pkg:linux/curl@1.0" {
		t.Fatalf("host5 scan 1 productID = %q, want pkg:linux/curl@1.0", l1PID)
	}
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-linux-curl",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host5,
			TargetType:    models.RiskAcceptanceTargetCVE,
			TargetValue:   "CVE-2026-7110",
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "accepted linux curl",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(24 * time.Hour),
			CreatedAt:     clock.Now(),
			UpdatedAt:     clock.Now(),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:    models.DefaultWorkspaceID,
			AcceptanceID:   "ra-linux-curl",
			Fingerprint:    l1CVEs[0].Fingerprint,
			HostID:         host5,
			CVEID:          "CVE-2026-7110",
			PackageName:    "curl",
			PackageVersion: "1.0",
			Ecosystem:      "Linux",
			ProductID:      l1PID,
		}},
		Now: clock.Now(),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic linux curl: %v", err)
	}
	clock.Advance(time.Minute)
	l2 := covBaseFacts(clock.Now())
	l2.Host.Hostname = "linux-ra-host"
	l2.Host.Distro = "ubuntu"
	l2.Host.DistroVersion = "24.04"
	l2.Packages = []models.PackageInfo{{Name: "curl", Version: "1.0"}}
	covIngest(t, env, token5, l2, clock.Now(), false)
	gotL2 := covGetFinding(t, env, l1CVEs[0].ID)
	_, _, _, l2PID := models.ExtractFindingProductIdentity(gotL2)
	if gotL2.Status != models.FindingStatusSuppressed || l2PID != "pkg:linux/curl@1.0" {
		t.Fatalf("host5 blank-metadata rescan status=%q pid=%q, want suppressed pkg:linux/curl@1.0", gotL2.Status, l2PID)
	}

	// Airgap ingest without offline bundle must preserve prior non-kernel CVE finding on unchanged authoritative inventory.
	agClient := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	agClient.SetOfflineBundle(nil, true)
	agEnv := newEvidenceCoverageEnv(t, agClient, func(o *api.Options) {
		o.Now = clock.Now
		o.AirgapMode = true
	})
	host6, token6 := agEnv.enrollNamedHost("airgap-preserve-host")
	clock.Advance(time.Minute)
	agFacts := covBaseFacts(clock.Now())
	agFacts.Host.Hostname = "airgap-preserve-host"
	agFacts.Host.Distro = "ubuntu"
	agFacts.Host.DistroVersion = "24.04"
	agFacts.Packages = []models.PackageInfo{{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	seedFP := analyzer.Fingerprint(host6, analyzer.RuleCVEPackage, "package", "curl", "ubuntu:24.04")
	seedFinding := models.Finding{
		ID: "fnd-airgap-curl", WorkspaceID: models.DefaultWorkspaceID, HostID: host6,
		Fingerprint: seedFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: curl 1.0", CVEIDs: []string{"CVE-2026-7120"},
		Evidence: map[string]any{"package": "curl", "version": "1.0", "ecosystem": "Ubuntu:24.04", "arch": "amd64"},
	}
	if _, err := agEnv.store.UpsertFindings(ctx, models.DefaultWorkspaceID, host6, []models.Finding{seedFinding}, clock.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("seed airgap finding: %v", err)
	}
	covIngest(t, agEnv, token6, agFacts, clock.Now(), false)
	if got := covGetFinding(t, agEnv, seedFinding.ID); got.Status != models.FindingStatusOpen {
		t.Fatalf("airgap ingest without bundle changed non-kernel CVE status to %q, want open", got.Status)
	}

	// Legacy implicit-Linux suppression resolved during a clean Ubuntu scan must not transfer to a later Ubuntu finding.
	host7, token7 := env.enrollNamedHost("legacy-linux-sup-host")
	clock.Advance(time.Minute)
	ls1 := covBaseFacts(clock.Now())
	ls1.Host.Hostname = "legacy-linux-sup-host"
	ls1.Host.Distro = "ubuntu"
	ls1.Host.DistroVersion = "24.04"
	ls1.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0"}}
	covIngest(t, env, token7, ls1, clock.Now(), false)
	snaps7, err := env.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host7, 10)
	if err != nil || len(snaps7) == 0 {
		t.Fatalf("host7 snapshots err=%v len=%d", err, len(snaps7))
	}
	legFP := analyzer.Fingerprint(host7, analyzer.RuleCVEPackage, "package", "widget", "")
	legFinding := models.Finding{
		ID: "fnd-leg-widget", WorkspaceID: models.DefaultWorkspaceID, HostID: host7, SnapshotID: snaps7[0].ID,
		Fingerprint: legFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: widget 1.0", CVEIDs: []string{"CVE-2026-7130"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": snaps7[0].ID},
	}
	if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, host7, []models.Finding{legFinding}, clock.Now()); err != nil {
		t.Fatalf("seed legacy widget finding: %v", err)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-leg-widget", WorkspaceID: models.DefaultWorkspaceID, HostID: host7,
		Fingerprint: legFP, Reason: "suppress legacy implicit linux", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress legacy widget: %v", err)
	}
	clock.Advance(time.Minute)
	ls2 := covBaseFacts(clock.Now())
	ls2.Host.Hostname = "legacy-linux-sup-host"
	ls2.Host.Distro = "ubuntu"
	ls2.Host.DistroVersion = "24.04"
	ls2.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Manager: "dpkg"}}
	covIngest(t, env, token7, ls2, clock.Now(), false)
	if got := covGetFinding(t, env, legFinding.ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host7 clean Ubuntu scan status = %q, want resolved", got.Status)
	}
	clock.Advance(time.Minute)
	osv.vulns["widget@1.0"] = []analyzer.Vulnerability{{ID: "USN-7131", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7131"}}}
	ls3 := covBaseFacts(clock.Now())
	ls3.Host.Hostname = "legacy-linux-sup-host"
	ls3.Host.Distro = "ubuntu"
	ls3.Host.DistroVersion = "24.04"
	ls3.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Manager: "dpkg"}}
	covIngest(t, env, token7, ls3, clock.Now(), false)
	var gotUbWidget *models.Finding
	for _, f := range covFindingsByRule(t, env, host7, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotUbWidget = &fc
		}
	}
	if gotUbWidget == nil || gotUbWidget.Fingerprint == legFP {
		t.Fatalf("host7 Ubuntu widget inherited legacy Linux suppression: findings=%+v", covFindingsByRule(t, env, host7, analyzer.RuleCVEPackage))
	}

	// Async ingest and reevaluation of legacy metadata-less nginx 1.0 -> paginated Linux 2.0 must not duplicate and must persist recovered osv_ecosystem.
	pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"OSV-ASYNC-2","summary":"partial","aliases":["CVE-2026-7140"],"database_specific":{"severity":"MEDIUM"}}],"next_page_token":"tok"}]}`))
	}))
	defer pagSrv.Close()
	pagOSV := analyzer.NewOSVClient(pagSrv.URL, pagSrv.Client())
	asyncEnv := newEvidenceCoverageEnv(t, pagOSV, func(o *api.Options) {
		o.Now = clock.Now
		o.OSVClient = pagOSV
	})
	host8, token8 := asyncEnv.enrollNamedHost("async-legacy-nginx-host")
	clock.Advance(time.Minute)
	as1 := covBaseFacts(clock.Now())
	as1.Host.Hostname = "async-legacy-nginx-host"
	as1.Host.Distro = "ubuntu"
	as1.Host.DistroVersion = "24.04"
	as1.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0"}}
	covIngest(t, asyncEnv, token8, as1, clock.Now(), false)
	snaps8, err := asyncEnv.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host8, 10)
	if err != nil || len(snaps8) == 0 {
		t.Fatalf("host8 snapshots err=%v len=%d", err, len(snaps8))
	}
	ngFP := analyzer.Fingerprint(host8, analyzer.RuleCVEPackage, "package", "nginx", "")
	ngSeed := models.Finding{
		ID: "fnd-leg-nginx", WorkspaceID: models.DefaultWorkspaceID, HostID: host8, SnapshotID: snaps8[0].ID,
		Fingerprint: ngFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: nginx 1.0", CVEIDs: []string{"CVE-2026-7139"},
		Evidence: map[string]any{"package": "nginx", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": snaps8[0].ID},
	}
	if _, err := asyncEnv.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host8, []models.Finding{ngSeed}, clock.Now()); err != nil {
		t.Fatalf("seed legacy nginx finding: %v", err)
	}
	clock.Advance(time.Minute)
	as2 := covBaseFacts(clock.Now())
	as2.Host.Hostname = "async-legacy-nginx-host"
	as2.Host.Distro = "ubuntu"
	as2.Host.DistroVersion = "24.04"
	as2.Packages = []models.PackageInfo{{Name: "nginx", Version: "2.0", Ecosystem: "Linux"}}
	covIngest(t, asyncEnv, token8, as2, clock.Now(), true)
	ngAfterAsync := covFindingsByRule(t, asyncEnv, host8, analyzer.RuleCVEPackage)
	var openNG []models.Finding
	for _, f := range ngAfterAsync {
		if f.Status == models.FindingStatusOpen {
			openNG = append(openNG, f)
		}
	}
	if len(openNG) != 1 || openNG[0].Fingerprint != ngFP || openNG[0].Evidence["version"] != "1.0" || openNG[0].Evidence["osv_ecosystem"] != "Linux" {
		t.Fatalf("async legacy nginx upgrade open findings = %+v, want sole carried v1.0 with osv_ecosystem=Linux", openNG)
	}

	// Reevaluation on snap2 with a legacy metadata-less finding (no osv_ecosystem) must also recover snap1 identity and avoid duplication.
	if _, err := asyncEnv.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host8, []models.Finding{ngSeed}, clock.Now()); err != nil {
		t.Fatalf("re-seed legacy nginx finding for reeval: %v", err)
	}
	if _, err := asyncEnv.apiServer.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("ReevaluateWorkspace: %v", err)
	}
	openNG = nil
	for _, f := range covFindingsByRule(t, asyncEnv, host8, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			openNG = append(openNG, f)
		}
	}
	if len(openNG) != 1 || openNG[0].Fingerprint != ngFP || openNG[0].Evidence["version"] != "1.0" || openNG[0].Evidence["osv_ecosystem"] != "Linux" {
		t.Fatalf("reeval legacy nginx upgrade open findings = %+v, want sole carried v1.0 with osv_ecosystem=Linux", openNG)
	}

	// Legacy blank-eco dpkg suppression from Ubuntu 22.04 must recover Ubuntu:22.04 after upgrade to 24.04 and not suppress 24.04.
	host9, token9 := env.enrollNamedHost("ubuntu-upgrade-sup-host")
	clock.Advance(time.Minute)
	u1 := covBaseFacts(clock.Now())
	u1.Host.Hostname = "ubuntu-upgrade-sup-host"
	u1.Host.Distro = "ubuntu"
	u1.Host.DistroVersion = "22.04"
	u1.Packages = []models.PackageInfo{{Name: "libdemo", Version: "1.0", Arch: "amd64", Manager: "dpkg"}}
	covIngest(t, env, token9, u1, clock.Now(), false)
	snaps9, err := env.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host9, 10)
	if err != nil || len(snaps9) == 0 {
		t.Fatalf("host9 snapshots err=%v len=%d", err, len(snaps9))
	}
	u22FP := analyzer.Fingerprint(host9, analyzer.RuleCVEPackage, "package", "libdemo", "")
	u22Seed := models.Finding{
		ID: "fnd-u22-libdemo", WorkspaceID: models.DefaultWorkspaceID, HostID: host9, SnapshotID: snaps9[0].ID,
		Fingerprint: u22FP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: libdemo 1.0", CVEIDs: []string{"CVE-2026-7150"},
		Evidence: map[string]any{"package": "libdemo", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": snaps9[0].ID},
	}
	if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host9, []models.Finding{u22Seed}, clock.Now()); err != nil {
		t.Fatalf("seed u22 libdemo finding: %v", err)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-u22-libdemo", WorkspaceID: models.DefaultWorkspaceID, HostID: host9,
		Fingerprint: u22FP, Reason: "suppress Ubuntu 22.04 libdemo", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress u22 libdemo: %v", err)
	}
	clock.Advance(time.Minute)
	u2 := covBaseFacts(clock.Now())
	u2.Host.Hostname = "ubuntu-upgrade-sup-host"
	u2.Host.Distro = "ubuntu"
	u2.Host.DistroVersion = "24.04"
	u2.Packages = []models.PackageInfo{{Name: "libdemo", Version: "1.0", Arch: "amd64", Manager: "dpkg"}}
	covIngest(t, env, token9, u2, clock.Now(), false)
	if got := covGetFinding(t, env, u22Seed.ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host9 clean 24.04 scan status = %q, want resolved", got.Status)
	}
	clock.Advance(time.Minute)
	osv.vulns["libdemo@1.0"] = []analyzer.Vulnerability{{ID: "USN-7151", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7151"}}}
	u3 := covBaseFacts(clock.Now())
	u3.Host.Hostname = "ubuntu-upgrade-sup-host"
	u3.Host.Distro = "ubuntu"
	u3.Host.DistroVersion = "24.04"
	u3.Packages = []models.PackageInfo{{Name: "libdemo", Version: "1.0", Arch: "amd64", Manager: "dpkg"}}
	covIngest(t, env, token9, u3, clock.Now(), false)
	var gotU24 *models.Finding
	for _, f := range covFindingsByRule(t, env, host9, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotU24 = &fc
		}
	}
	if gotU24 == nil || gotU24.Fingerprint == u22FP {
		t.Fatalf("host9 Ubuntu 24.04 libdemo inherited Ubuntu 22.04 suppression: %+v", covFindingsByRule(t, env, host9, analyzer.RuleCVEPackage))
	}

	// Unqualified raw ecosystem "Ubuntu" suppressed on 22.04 must persist qualified identity and not restore on 24.04.
	host10, token10 := env.enrollNamedHost("ubuntu-raw-eco-sup-host")
	osv.vulns["libraw@1.0"] = []analyzer.Vulnerability{{ID: "USN-7160", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7160"}}}
	clock.Advance(time.Minute)
	raw1 := covBaseFacts(clock.Now())
	raw1.Host.Hostname = "ubuntu-raw-eco-sup-host"
	raw1.Host.Distro = "ubuntu"
	raw1.Host.DistroVersion = "22.04"
	raw1.Packages = []models.PackageInfo{{Name: "libraw", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token10, raw1, clock.Now(), false)
	raw1CVEs := covFindingsByRule(t, env, host10, analyzer.RuleCVEPackage)
	if len(raw1CVEs) != 1 || raw1CVEs[0].Evidence["osv_ecosystem"] != "Ubuntu:22.04" {
		t.Fatalf("host10 scan 1 findings = %+v, want osv_ecosystem=Ubuntu:22.04", raw1CVEs)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-u22-libraw", WorkspaceID: models.DefaultWorkspaceID, HostID: host10,
		Fingerprint: raw1CVEs[0].Fingerprint, Reason: "suppress Ubuntu 22.04 libraw", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress u22 libraw: %v", err)
	}
	clock.Advance(time.Minute)
	delete(osv.vulns, "libraw@1.0")
	raw2 := covBaseFacts(clock.Now())
	raw2.Host.Hostname = "ubuntu-raw-eco-sup-host"
	raw2.Host.Distro = "ubuntu"
	raw2.Host.DistroVersion = "24.04"
	raw2.Packages = []models.PackageInfo{{Name: "libraw", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token10, raw2, clock.Now(), false)
	if got := covGetFinding(t, env, raw1CVEs[0].ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host10 clean 24.04 scan status = %q, want resolved", got.Status)
	}
	clock.Advance(time.Minute)
	osv.vulns["libraw@1.0"] = []analyzer.Vulnerability{{ID: "USN-7161", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7161"}}}
	raw3 := covBaseFacts(clock.Now())
	raw3.Host.Hostname = "ubuntu-raw-eco-sup-host"
	raw3.Host.Distro = "ubuntu"
	raw3.Host.DistroVersion = "24.04"
	raw3.Packages = []models.PackageInfo{{Name: "libraw", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token10, raw3, clock.Now(), false)
	var gotRaw3 *models.Finding
	for _, f := range covFindingsByRule(t, env, host10, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotRaw3 = &fc
		}
	}
	if gotRaw3 == nil || gotRaw3.Fingerprint == raw1CVEs[0].Fingerprint {
		t.Fatalf("host10 Ubuntu 24.04 libraw restored 22.04 suppression: %+v", covFindingsByRule(t, env, host10, analyzer.RuleCVEPackage))
	}

	// Pre-existing legacy finding with unqualified "Ubuntu" (no osv_ecosystem) must load original 22.04 release metadata and not suppress 24.04.
	host11, token11 := env.enrollNamedHost("ubuntu-legacy-raw-eco-host")
	delete(osv.vulns, "liblegacy@1.0")
	clock.Advance(time.Minute)
	uLeg1 := covBaseFacts(clock.Now())
	uLeg1.Host.Hostname = "ubuntu-legacy-raw-eco-host"
	uLeg1.Host.Distro = "ubuntu"
	uLeg1.Host.DistroVersion = "22.04"
	uLeg1.Packages = []models.PackageInfo{{Name: "liblegacy", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token11, uLeg1, clock.Now(), false)
	snaps11, err := env.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host11, 10)
	if err != nil || len(snaps11) == 0 {
		t.Fatalf("host11 snapshots err=%v len=%d", err, len(snaps11))
	}
	uLegFP := analyzer.Fingerprint(host11, analyzer.RuleCVEPackage, "package", "liblegacy", "ubuntu")
	uLegSeed := models.Finding{
		ID: "fnd-u22-liblegacy", WorkspaceID: models.DefaultWorkspaceID, HostID: host11, SnapshotID: snaps11[0].ID,
		Fingerprint: uLegFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: liblegacy 1.0", CVEIDs: []string{"CVE-2026-7170"},
		Evidence: map[string]any{"package": "liblegacy", "version": "1.0", "ecosystem": "Ubuntu", "evidence_snapshot_id": snaps11[0].ID},
	}
	if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host11, []models.Finding{uLegSeed}, clock.Now()); err != nil {
		t.Fatalf("seed u22 liblegacy finding: %v", err)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-u22-liblegacy", WorkspaceID: models.DefaultWorkspaceID, HostID: host11,
		Fingerprint: uLegFP, Reason: "suppress legacy Ubuntu 22.04 liblegacy", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress u22 liblegacy: %v", err)
	}
	clock.Advance(time.Minute)
	uLeg2 := covBaseFacts(clock.Now())
	uLeg2.Host.Hostname = "ubuntu-legacy-raw-eco-host"
	uLeg2.Host.Distro = "ubuntu"
	uLeg2.Host.DistroVersion = "24.04"
	uLeg2.Packages = []models.PackageInfo{{Name: "liblegacy", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token11, uLeg2, clock.Now(), false)
	if got := covGetFinding(t, env, uLegSeed.ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host11 clean 24.04 scan status = %q, want resolved", got.Status)
	}
	clock.Advance(time.Minute)
	osv.vulns["liblegacy@1.0"] = []analyzer.Vulnerability{{ID: "USN-7171", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7171"}}}
	uLeg3 := covBaseFacts(clock.Now())
	uLeg3.Host.Hostname = "ubuntu-legacy-raw-eco-host"
	uLeg3.Host.Distro = "ubuntu"
	uLeg3.Host.DistroVersion = "24.04"
	uLeg3.Packages = []models.PackageInfo{{Name: "liblegacy", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token11, uLeg3, clock.Now(), false)
	var gotULeg3 *models.Finding
	for _, f := range covFindingsByRule(t, env, host11, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotULeg3 = &fc
		}
	}
	if gotULeg3 == nil || gotULeg3.Fingerprint == uLegFP {
		t.Fatalf("host11 Ubuntu 24.04 liblegacy restored legacy 22.04 suppression: %+v", covFindingsByRule(t, env, host11, analyzer.RuleCVEPackage))
	}

	// HEAD-persisted raw Debian:12 PPA finding must recover ThirdParty origin from snap1 and survive a mixed live-only rescan.
	ppaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []json.RawMessage `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i := range results {
			results[i] = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer ppaSrv.Close()
	ppaClock := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
	ppaEnv := newEvidenceCoverageEnv(t, analyzer.NewOSVClient(ppaSrv.URL, ppaSrv.Client()), func(o *api.Options) { o.Now = func() time.Time { return ppaClock } })
	host12, token12 := ppaEnv.enrollNamedHost("debian-ppa-live-host")
	ppaF1 := covBaseFacts(ppaClock)
	ppaF1.Host.Hostname = "debian-ppa-live-host"
	ppaF1.Host.Distro = "debian"
	ppaF1.Host.DistroVersion = "12"
	ppaF1.Packages = []models.PackageInfo{
		{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"},
		{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"},
	}
	covIngest(t, ppaEnv, token12, ppaF1, ppaClock, false)
	snaps12, err := ppaEnv.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host12, 10)
	if err != nil || len(snaps12) == 0 {
		t.Fatalf("host12 snapshots err=%v len=%d", err, len(snaps12))
	}
	ppaHeadFP := analyzer.Fingerprint(host12, analyzer.RuleCVEPackage, "package", "widget", "debian:12")
	ppaHeadSeed := models.Finding{
		ID: "fnd-head-ppa-widget", WorkspaceID: models.DefaultWorkspaceID, HostID: host12, SnapshotID: snaps12[0].ID,
		Fingerprint: ppaHeadFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: widget 1.0", CVEIDs: []string{"CVE-2026-7180"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12", "evidence_snapshot_id": snaps12[0].ID},
	}
	if _, err := ppaEnv.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host12, []models.Finding{ppaHeadSeed}, ppaClock); err != nil {
		t.Fatalf("seed head PPA widget finding: %v", err)
	}
	ppaClock = ppaClock.Add(time.Minute)
	ppaF2 := covBaseFacts(ppaClock)
	ppaF2.Host.Hostname = "debian-ppa-live-host"
	ppaF2.Host.Distro = "debian"
	ppaF2.Host.DistroVersion = "12"
	ppaF2.Packages = ppaF1.Packages
	covIngest(t, ppaEnv, token12, ppaF2, ppaClock, false)
	gotPPA12 := covGetFinding(t, ppaEnv, ppaHeadSeed.ID)
	if gotPPA12.Status != models.FindingStatusOpen || gotPPA12.Evidence["osv_ecosystem"] != models.EcosystemThirdParty {
		t.Fatalf("host12 mixed live-only rescan PPA finding = status:%q ev:%+v, want open with osv_ecosystem=ThirdParty", gotPPA12.Status, gotPPA12.Evidence)
	}

	// Resolving a suppressed v1 while coinstalled with v2 must persist version_disambiguated onto the resolved row so later v2 stays open.
	host13, token13 := env.enrollNamedHost("resolved-coinst-sup-host")
	clock.Advance(time.Minute)
	osv.vulns["libco@1.0"] = []analyzer.Vulnerability{{ID: "USN-CO-7190", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7190"}}}
	co1 := covBaseFacts(clock.Now())
	co1.Host.Hostname = "resolved-coinst-sup-host"
	co1.Host.Distro = "ubuntu"
	co1.Host.DistroVersion = "24.04"
	co1.Packages = []models.PackageInfo{{Name: "libco", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token13, co1, clock.Now(), false)
	co1CVEs := covFindingsByRule(t, env, host13, analyzer.RuleCVEPackage)
	if len(co1CVEs) != 1 {
		t.Fatalf("host13 scan 1 CVEs = %+v, want 1", co1CVEs)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-co-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: host13,
		Fingerprint: co1CVEs[0].Fingerprint, Reason: "suppress sole v1", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress co v1: %v", err)
	}
	clock.Advance(time.Minute)
	delete(osv.vulns, "libco@1.0")
	co2 := covBaseFacts(clock.Now())
	co2.Host.Hostname = "resolved-coinst-sup-host"
	co2.Host.Distro = "ubuntu"
	co2.Host.DistroVersion = "24.04"
	co2.Packages = []models.PackageInfo{
		{Name: "libco", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "libco", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, env, token13, co2, clock.Now(), false)
	resCo1 := covGetFinding(t, env, co1CVEs[0].ID)
	if resCo1.Status != models.FindingStatusResolved || resCo1.Evidence["version_disambiguated"] != true {
		t.Fatalf("host13 resolved coinstalled v1 = status:%q ev:%+v, want resolved with version_disambiguated=true", resCo1.Status, resCo1.Evidence)
	}
	clock.Advance(time.Minute)
	co3 := covBaseFacts(clock.Now())
	co3.Host.Hostname = "resolved-coinst-sup-host"
	co3.Host.Distro = "ubuntu"
	co3.Host.DistroVersion = "24.04"
	co3.Packages = []models.PackageInfo{{Name: "libco", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token13, co3, clock.Now(), false)
	clock.Advance(time.Minute)
	osv.vulns["libco@2.0"] = []analyzer.Vulnerability{{ID: "USN-CO-7191", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7191"}}}
	co4 := covBaseFacts(clock.Now())
	co4.Host.Hostname = "resolved-coinst-sup-host"
	co4.Host.Distro = "ubuntu"
	co4.Host.DistroVersion = "24.04"
	co4.Packages = []models.PackageInfo{{Name: "libco", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token13, co4, clock.Now(), false)
	var gotCo4 *models.Finding
	for _, f := range covFindingsByRule(t, env, host13, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotCo4 = &fc
		}
	}
	if gotCo4 == nil || gotCo4.Fingerprint == co1CVEs[0].Fingerprint {
		t.Fatalf("host13 v2 inherited resolved coinstalled v1 suppression: %+v", covFindingsByRule(t, env, host13, analyzer.RuleCVEPackage))
	}

	// Concurrent suppression of resolved OpenSSL@1 while lowercase openssl@1 is blocked in OSV must trigger reconciliation retry and keep openssl open.
	blockStarted := make(chan struct{})
	releaseBlock := make(chan struct{})
	var blockLower atomic.Bool
	var upperVuln atomic.Bool
	upperVuln.Store(true)
	concSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			switch q.Package.Name {
			case "OpenSSL":
				if upperVuln.Load() {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "USN-CASE-UP", "summary": "upper vuln", "aliases": []string{"CVE-2026-7210"},
						"database_specific": map[string]any{"severity": "HIGH"},
					}}}
				} else {
					results[i] = map[string]any{}
				}
			case "openssl":
				if blockLower.CompareAndSwap(true, false) {
					close(blockStarted)
					<-releaseBlock
				}
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-CASE-LO", "summary": "lower vuln", "aliases": []string{"CVE-2026-7211"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			default:
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer concSrv.Close()
	var releaseBlockOnce sync.Once
	unlockBlock := func() { releaseBlockOnce.Do(func() { close(releaseBlock) }) }
	defer unlockBlock()
	concClock := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	concOSV := analyzer.NewOSVClient(concSrv.URL, concSrv.Client())
	concEnv := newEvidenceCoverageEnv(t, concOSV, func(o *api.Options) { o.Now = func() time.Time { return concClock } })
	host14, token14 := concEnv.enrollNamedHost("concurrent-sup-race-host")
	cs1 := covBaseFacts(concClock)
	cs1.Host.Hostname = "concurrent-sup-race-host"
	cs1.Host.Distro = "ubuntu"
	cs1.Host.DistroVersion = "24.04"
	cs1.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, concEnv, token14, cs1, concClock, false)
	upCVEs := covFindingsByRule(t, concEnv, host14, analyzer.RuleCVEPackage)
	if len(upCVEs) != 1 {
		t.Fatalf("host14 OpenSSL scan 1 = %+v, want 1", upCVEs)
	}
	concUpperFP := upCVEs[0].Fingerprint
	// Resolve OpenSSL@1 cleanly (no suppression yet).
	upperVuln.Store(false)
	concOSV.ClearCache()
	concClock = concClock.Add(time.Minute)
	cs2 := covBaseFacts(concClock)
	cs2.Host.Hostname = "concurrent-sup-race-host"
	cs2.Host.Distro = "ubuntu"
	cs2.Host.DistroVersion = "24.04"
	cs2.Packages = cs1.Packages
	covIngest(t, concEnv, token14, cs2, concClock, false)
	if got := covGetFinding(t, concEnv, upCVEs[0].ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host14 OpenSSL clean status = %q, want resolved", got.Status)
	}
	// Start lowercase openssl@1 ingest blocked inside OSV, then suppress concUpperFP concurrently before releasing OSV.
	blockLower.Store(true)
	concClock = concClock.Add(time.Minute)
	cs3 := covBaseFacts(concClock)
	cs3.Host.Hostname = "concurrent-sup-race-host"
	cs3.Host.Distro = "ubuntu"
	cs3.Host.DistroVersion = "24.04"
	cs3.Packages = []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	ingestDone := make(chan error, 1)
	go func() {
		_, err := covIngestSyncErr(concEnv, token14, cs3, concClock)
		ingestDone <- err
	}()
	select {
	case <-blockStarted:
	case err := <-ingestDone:
		t.Fatalf("host14 ingest exited before blocking in OSV: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("host14 timed out waiting for OSV block")
	}
	if err := concEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-conc-upper", WorkspaceID: models.DefaultWorkspaceID, HostID: host14,
		Fingerprint: concUpperFP, Reason: "suppress resolved OpenSSL concurrently", CreatedAt: concClock,
	}); err != nil {
		t.Fatalf("concurrent UpsertSuppression: %v", err)
	}
	unlockBlock()
	select {
	case err := <-ingestDone:
		if err != nil {
			t.Fatalf("host14 concurrent ingest failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("host14 timed out waiting for concurrent ingest")
	}
	var gotLower *models.Finding
	for _, f := range covFindingsByRule(t, concEnv, host14, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotLower = &fc
		}
	}
	if gotLower == nil || gotLower.Fingerprint == concUpperFP {
		t.Fatalf("host14 concurrent suppression applied to lowercase openssl: %+v", covFindingsByRule(t, concEnv, host14, analyzer.RuleCVEPackage))
	}

	// R69 #1 & R70 #3/#10/#11: Suppression A expiring during OSV + concurrent permanent suppression B must commit A open (verified before read-path expiry).
	var expBlock atomic.Bool
	var expReleaseMu sync.Mutex
	expStarted := make(chan struct{})
	expRelease := make(chan struct{})
	releaseExp := func() {
		expReleaseMu.Lock()
		ch := expRelease
		expRelease = nil
		expReleaseMu.Unlock()
		if ch != nil {
			close(ch)
		}
	}
	getExpRelease := func() chan struct{} {
		expReleaseMu.Lock()
		defer expReleaseMu.Unlock()
		return expRelease
	}
	expSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "pkg-a" && expBlock.CompareAndSwap(true, false) {
				close(expStarted)
				if ch := getExpRelease(); ch != nil {
					<-ch
				}
			}
			switch q.Package.Name {
			case "pkg-a":
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-EXP-A", "summary": "vuln a", "aliases": []string{"CVE-2026-7301"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			case "pkg-b":
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-EXP-B", "summary": "vuln b", "aliases": []string{"CVE-2026-7302"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			default:
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer expSrv.Close()
	defer releaseExp()
	expOSV := analyzer.NewOSVClient(expSrv.URL, expSrv.Client())
	expEnv := newEvidenceCoverageEnv(t, expOSV)
	host15, token15 := expEnv.enrollNamedHost("exp-retry-host")
	baseNow := time.Now().UTC()
	e1 := covBaseFacts(baseNow)
	e1.Host.Hostname = "exp-retry-host"
	e1.Host.Distro = "ubuntu"
	e1.Host.DistroVersion = "24.04"
	e1.Packages = []models.PackageInfo{
		{Name: "pkg-a", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "pkg-b", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, expEnv, token15, e1, baseNow, false)
	var fpA, fpB, idA, idB string
	for _, f := range covFindingsByRule(t, expEnv, host15, analyzer.RuleCVEPackage) {
		switch f.Evidence["package"] {
		case "pkg-a":
			fpA, idA = f.Fingerprint, f.ID
		case "pkg-b":
			fpB, idB = f.Fingerprint, f.ID
		}
	}
	if fpA == "" || fpB == "" {
		t.Fatalf("host15 missing initial findings: fpA=%q fpB=%q", fpA, fpB)
	}
	expAt := time.Now().UTC().Add(40 * time.Millisecond)
	if err := expEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-exp-a", WorkspaceID: models.DefaultWorkspaceID, HostID: host15,
		Fingerprint: fpA, Reason: "short-lived A", ExpiresAt: &expAt, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed expiring suppression A: %v", err)
	}
	expOSV.ClearCache()
	expBlock.Store(true)
	e2Now := time.Now().UTC()
	e2 := covBaseFacts(e2Now)
	e2.Host.Hostname = "exp-retry-host"
	e2.Host.Distro = "ubuntu"
	e2.Host.DistroVersion = "24.04"
	e2.Packages = e1.Packages
	type syncIngestRes struct {
		counts models.SeverityCounts
		err    error
	}
	expIngestDone := make(chan syncIngestRes, 1)
	go func() {
		counts, err := covIngestSyncErr(expEnv, token15, e2, e2Now)
		expIngestDone <- syncIngestRes{counts: counts, err: err}
	}()
	select {
	case <-expStarted:
	case res := <-expIngestDone:
		t.Fatalf("host15 sync ingest exited before blocking in OSV: %+v", res)
	case <-time.After(10 * time.Second):
		t.Fatal("host15 timed out waiting for sync OSV block")
	}
	for !time.Now().UTC().After(expAt.Add(5 * time.Millisecond)) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := expEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-perm-b", WorkspaceID: models.DefaultWorkspaceID, HostID: host15,
		Fingerprint: fpB, Reason: "permanent B", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("concurrent permanent suppression B: %v", err)
	}
	releaseExp()
	var syncRes syncIngestRes
	select {
	case syncRes = <-expIngestDone:
	case <-time.After(10 * time.Second):
		t.Fatal("host15 timed out waiting for sync ingest")
	}
	if syncRes.err != nil {
		t.Fatalf("host15 sync retry ingest failed: %v", syncRes.err)
	}
	// Verify committed finding_counts directly from commit transaction before read-path expiry runs.
	if syncRes.counts.High != 1 {
		t.Fatalf("host15 sync committed finding_counts.high = %d, want 1 (A committed open, B suppressed)", syncRes.counts.High)
	}
	if h, err := expEnv.store.GetHost(ctx, models.DefaultWorkspaceID, host15); err != nil || h.FindingCounts.High != 1 {
		t.Fatalf("host15 sync committed host FindingCounts = (%+v, %v), want High=1 before read-path expiry", h, err)
	}
	if gotA := covGetFinding(t, expEnv, idA); gotA.Status != models.FindingStatusOpen {
		t.Fatalf("host15 sync retry resurrected expired suppression A: status=%q", gotA.Status)
	}
	if gotB := covGetFinding(t, expEnv, idB); gotB.Status != models.FindingStatusSuppressed {
		t.Fatalf("host15 sync retry missed permanent suppression B: status=%q", gotB.Status)
	}

	// Same expiry + concurrent suppression scenario in ReevaluateWorkspace.
	if err := expEnv.store.DeleteSuppressionByFingerprint(ctx, models.DefaultWorkspaceID, fpB); err != nil {
		t.Fatalf("delete sup-perm-b: %v", err)
	}
	expAt2 := time.Now().UTC().Add(40 * time.Millisecond)
	if err := expEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-exp-a", WorkspaceID: models.DefaultWorkspaceID, HostID: host15,
		Fingerprint: fpA, Reason: "short-lived A reeval", ExpiresAt: &expAt2, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("re-seed expiring suppression A for reeval: %v", err)
	}
	expStarted = make(chan struct{})
	expReleaseMu.Lock()
	expRelease = make(chan struct{})
	expReleaseMu.Unlock()
	expOSV.ClearCache()
	expBlock.Store(true)
	reevalDone := make(chan error, 1)
	go func() {
		_, err := expEnv.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID)
		reevalDone <- err
	}()
	select {
	case <-expStarted:
	case err := <-reevalDone:
		t.Fatalf("host15 reeval exited before blocking in OSV: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("host15 timed out waiting for reeval OSV block")
	}
	for !time.Now().UTC().After(expAt2.Add(5 * time.Millisecond)) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := expEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-perm-b-reeval", WorkspaceID: models.DefaultWorkspaceID, HostID: host15,
		Fingerprint: fpB, Reason: "permanent B reeval", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("concurrent permanent suppression B (reeval): %v", err)
	}
	releaseExp()
	select {
	case err := <-reevalDone:
		if err != nil {
			t.Fatalf("ReevaluateWorkspace with expiring A + permanent B: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("host15 timed out waiting for reeval")
	}
	// GetHost reads committed host counts directly without running expireStaleSuppressions.
	if h, err := expEnv.store.GetHost(ctx, models.DefaultWorkspaceID, host15); err != nil || h.FindingCounts.High != 1 {
		t.Fatalf("host15 reeval committed host FindingCounts = (%+v, %v), want High=1 before read-path expiry", h, err)
	}
	if gotA := covGetFinding(t, expEnv, idA); gotA.Status != models.FindingStatusOpen {
		t.Fatalf("host15 reeval retry resurrected expired suppression A: status=%q", gotA.Status)
	}
	if gotB := covGetFinding(t, expEnv, idB); gotB.Status != models.FindingStatusSuppressed {
		t.Fatalf("host15 reeval retry missed permanent suppression B: status=%q", gotB.Status)
	}

	// R69 #3: CVE-only risk acceptance with empty coverage fingerprint must reconcile without ErrSuppressionStateChanged.
	osv.vulns["cve-only-pkg@1.0"] = []analyzer.Vulnerability{{ID: "CVE-2026-7310", Severity: models.SeverityHigh, Fixed: "1.1"}}
	host16, token16 := env.enrollNamedHost("cve-only-ra-host")
	clock.Advance(time.Minute)
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-cve-only-wild",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host16,
			TargetType:    models.RiskAcceptanceTargetCVE,
			TargetValue:   "CVE-2026-7310",
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "accepted by CVE only",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(24 * time.Hour),
			CreatedAt:     clock.Now(),
			UpdatedAt:     clock.Now(),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:  models.DefaultWorkspaceID,
			AcceptanceID: "ra-cve-only-wild",
			HostID:       host16,
			CVEID:        "CVE-2026-7310",
		}},
		Now: clock.Now(),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic CVE-only wildcard: %v", err)
	}
	cWild := covBaseFacts(clock.Now())
	cWild.Host.Hostname = "cve-only-ra-host"
	cWild.Host.Distro = "ubuntu"
	cWild.Host.DistroVersion = "24.04"
	cWild.Packages = []models.PackageInfo{{Name: "cve-only-pkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token16, cWild, clock.Now(), false)
	wildCVEs := covFindingsByRule(t, env, host16, analyzer.RuleCVEPackage)
	if len(wildCVEs) != 1 || wildCVEs[0].Status != models.FindingStatusSuppressed {
		t.Fatalf("host16 CVE-only wildcard risk acceptance findings = %+v, want 1 suppressed", wildCVEs)
	}

	// R72 #1: Bidirectional suppression parity must detect deletion of a resolved version-specific suppression mid-OSV.
	var delBlock atomic.Bool
	delStarted := make(chan struct{})
	delRelease := make(chan struct{})
	var delReleaseOnce sync.Once
	unlockDel := func() { delReleaseOnce.Do(func() { close(delRelease) }) }
	var delVuln atomic.Bool
	delVuln.Store(true)
	delSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Version string `json:"version"`
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "delpkg" && q.Version == "1.0" && delBlock.CompareAndSwap(true, false) {
				close(delStarted)
				<-delRelease
			}
			if q.Package.Name == "delpkg" && delVuln.Load() {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-DEL-" + q.Version, "summary": "del vuln", "aliases": []string{"CVE-2026-7350"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer delSrv.Close()
	defer unlockDel()
	delClock := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)
	delOSV := analyzer.NewOSVClient(delSrv.URL, delSrv.Client())
	delEnv := newEvidenceCoverageEnv(t, delOSV, func(o *api.Options) { o.Now = func() time.Time { return delClock } })
	host17, token17 := delEnv.enrollNamedHost("del-parity-host")
	d1 := covBaseFacts(delClock)
	d1.Host.Hostname = "del-parity-host"
	d1.Host.Distro = "ubuntu"
	d1.Host.DistroVersion = "24.04"
	d1.Packages = []models.PackageInfo{
		{Name: "delpkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "delpkg", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, delEnv, token17, d1, delClock, false)
	var fpV1, fpV2 string
	for _, f := range covFindingsByRule(t, delEnv, host17, analyzer.RuleCVEPackage) {
		switch f.Evidence["version"] {
		case "1.0":
			fpV1 = f.Fingerprint
		case "2.0":
			fpV2 = f.Fingerprint
		}
	}
	if fpV1 == "" || fpV2 == "" || fpV1 == fpV2 {
		t.Fatalf("host17 missing distinct v1/v2 FPs: v1=%q v2=%q", fpV1, fpV2)
	}
	if err := delEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-del-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: host17, Fingerprint: fpV1, Reason: "v1", CreatedAt: delClock,
	}); err != nil {
		t.Fatalf("suppress v1: %v", err)
	}
	if err := delEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-del-v2", WorkspaceID: models.DefaultWorkspaceID, HostID: host17, Fingerprint: fpV2, Reason: "v2", CreatedAt: delClock,
	}); err != nil {
		t.Fatalf("suppress v2: %v", err)
	}
	// Resolve both cleanly while both suppressions are active.
	delVuln.Store(false)
	delOSV.ClearCache()
	delClock = delClock.Add(time.Minute)
	d2 := covBaseFacts(delClock)
	d2.Host.Hostname = "del-parity-host"
	d2.Host.Distro = "ubuntu"
	d2.Host.DistroVersion = "24.04"
	d2.Packages = d1.Packages
	covIngest(t, delEnv, token17, d2, delClock, false)
	// Return sole delpkg@1.0; delete v1's suppression mid-OSV while v2's suppression remains active.
	delVuln.Store(true)
	delOSV.ClearCache()
	delBlock.Store(true)
	delClock = delClock.Add(time.Minute)
	d3 := covBaseFacts(delClock)
	d3.Host.Hostname = "del-parity-host"
	d3.Host.Distro = "ubuntu"
	d3.Host.DistroVersion = "24.04"
	d3.Packages = []models.PackageInfo{{Name: "delpkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	delDone := make(chan error, 1)
	go func() {
		_, err := covIngestSyncErr(delEnv, token17, d3, delClock)
		delDone <- err
	}()
	select {
	case <-delStarted:
	case err := <-delDone:
		t.Fatalf("host17 ingest exited before OSV block: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("host17 timed out waiting for OSV block")
	}
	if err := delEnv.store.DeleteSuppressionByFingerprint(ctx, models.DefaultWorkspaceID, fpV1); err != nil {
		t.Fatalf("delete v1 suppression mid-OSV: %v", err)
	}
	unlockDel()
	select {
	case err := <-delDone:
		if err != nil {
			t.Fatalf("host17 ingest after mid-OSV suppression deletion failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("host17 timed out waiting for ingest completion")
	}
	var openV1 *models.Finding
	for _, f := range covFindingsByRule(t, delEnv, host17, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			openV1 = &fc
		}
	}
	if openV1 == nil || openV1.Fingerprint == fpV1 || openV1.Fingerprint == fpV2 {
		t.Fatalf("host17 returning v1 after mid-OSV suppression deletion = %+v (want fresh FP != stale fpV1=%s and != fpV2=%s)", openV1, fpV1, fpV2)
	}

	// R78 #5: Suppression expiring during SQLite writer wait must return ErrSuppressionStateChanged instead of committing stale suppressed status.
	writerNow := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)
	supExpAt := writerNow.Add(50 * time.Millisecond)
	hWriter, err := delEnv.store.GetHost(ctx, models.DefaultWorkspaceID, host17)
	if err != nil {
		t.Fatalf("GetHost writer-wait: %v", err)
	}
	writerFP := openV1.Fingerprint
	if err := delEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-writer-exp", WorkspaceID: models.DefaultWorkspaceID, HostID: host17,
		Fingerprint: writerFP, Reason: "writer wait expiry test", ExpiresAt: &supExpAt, CreatedAt: writerNow,
	}); err != nil {
		t.Fatalf("UpsertSuppression writer-wait: %v", err)
	}
	if _, _, err := delEnv.store.CommitHostAnalysisWithOrigin(ctx, models.DefaultWorkspaceID, host17, hWriter.Revision, models.OriginAdvisory, "", []models.Finding{*openV1}, nil, writerNow, store.CommitAnalysisOptions{
		KnownActiveSuppressionFPs: map[string]struct{}{writerFP: {}},
		EnforceSuppressionParity:  true,
		Now:                       func() time.Time { return supExpAt.Add(time.Second) },
	}); !errors.Is(err, store.ErrSuppressionStateChanged) {
		t.Fatalf("CommitHostAnalysisWithOrigin after writer-wait expiry err = %v, want ErrSuppressionStateChanged", err)
	}

	// R78 #8: Direct OfflineBundle passed through Options.OSVQuerier must preserve kernel split-source reintroductions through trackedOSVQuerier.
	kNow := time.Date(2026, 12, 29, 17, 5, 0, 0, time.UTC)
	splitKernRaw, err := json.Marshal(analyzer.OfflineBundle{
		GeneratedAt: kNow,
		Advisories: []models.TriageAdvisory{{
			ID: "DSA-R78-DIRECT-BUNDLE", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7808"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.121-1"},
				{Name: "linux", Ecosystem: "Debian:12", Introduced: "6.1.122-1"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("marshal split kernel bundle: %v", err)
	}
	splitKernBundle, err := analyzer.ParseOfflineBundle(splitKernRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle split kernel: %v", err)
	}
	kbEnv := newEvidenceCoverageEnv(t, splitKernBundle, func(o *api.Options) { o.Now = func() time.Time { return kNow } })
	kbHostID, kbToken := kbEnv.enrollNamedHost("r78-direct-bundle-kern")
	kbFacts := covBaseFacts(kNow)
	kbFacts.Host.Hostname = "r78-direct-bundle-kern"
	kbFacts.Packages = []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.123-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	}
	covIngest(t, kbEnv, kbToken, kbFacts, kNow, false)
	var kbKernelFinding *models.Finding
	for _, f := range covFindingsByRule(t, kbEnv, kbHostID, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			fc := f
			kbKernelFinding = &fc
			break
		}
	}
	if kbKernelFinding == nil {
		t.Fatal("expected running kernel CVE finding via direct OfflineBundle OSVQuerier")
	}
	if kbKernelFinding.RemediationCmd == "sudo reboot" {
		t.Fatalf("direct OfflineBundle wrapped by trackedOSVQuerier falsely recommended sudo reboot: %+v", kbKernelFinding)
	}
	if _, hasFixes := kbKernelFinding.Evidence["advisory_fixes"]; hasFixes {
		t.Fatalf("direct OfflineBundle wrapped by trackedOSVQuerier falsely emitted advisory_fixes: %+v", kbKernelFinding.Evidence)
	}
	if nonMono, _ := kbKernelFinding.Evidence["fix_non_monotonic"].(bool); !nonMono {
		t.Fatalf("direct OfflineBundle wrapped by trackedOSVQuerier missing fix_non_monotonic=true: %+v", kbKernelFinding.Evidence)
	}

	// R80 #1: Stale ingest blocked in OSV must not resolve a newer CVE committed by ReevaluateWorkspace on the same snapshot.
	var r80BlockIngest atomic.Bool
	var r80ServeCVE atomic.Bool
	r80Started := make(chan struct{})
	r80Release := make(chan struct{})
	var r80ReleaseOnce sync.Once
	unlockR80 := func() { r80ReleaseOnce.Do(func() { close(r80Release) }) }
	r80Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "r80pkg" && r80BlockIngest.CompareAndSwap(true, false) {
				close(r80Started)
				<-r80Release
				results[i] = map[string]any{"vulns": []any{}}
				continue
			}
			if q.Package.Name == "r80pkg" && r80ServeCVE.Load() {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-R80-RACE", "summary": "r80 race cve", "aliases": []string{"CVE-2026-8001"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
				continue
			}
			results[i] = map[string]any{"vulns": []any{}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r80Srv.Close()
	defer unlockR80()
	r80OSV := analyzer.NewOSVClient(r80Srv.URL, r80Srv.Client())
	r80Env := newEvidenceCoverageEnv(t, r80OSV, func(o *api.Options) {
		o.OSVClient = r80OSV
	})
	r80HostID, r80Token := r80Env.enrollNamedHost("r80-stale-ingest-host")
	r80Now := time.Now().UTC()
	r80BlockIngest.Store(true)
	r80Facts := covBaseFacts(r80Now)
	r80Facts.Host.Hostname = "r80-stale-ingest-host"
	r80Facts.Host.Distro = "ubuntu"
	r80Facts.Host.DistroVersion = "24.04"
	r80Facts.Packages = []models.PackageInfo{{Name: "r80pkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	r80IngestErr := make(chan error, 1)
	go func() {
		_, err := covIngestSyncErr(r80Env, r80Token, r80Facts, r80Now)
		r80IngestErr <- err
	}()
	select {
	case <-r80Started:
	case err := <-r80IngestErr:
		t.Fatalf("r80 ingest exited before OSV block: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("r80 timed out waiting for ingest OSV block")
	}
	r80ServeCVE.Store(true)
	if _, err := r80Env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("r80 ReevaluateWorkspace: %v", err)
	}
	var preUnlockID string
	for _, f := range covFindingsByRule(t, r80Env, r80HostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-8001") {
			preUnlockID = f.ID
		}
	}
	if preUnlockID == "" {
		t.Fatalf("r80 ReevaluateWorkspace did not commit open CVE-2026-8001: %+v", covFindingsByRule(t, r80Env, r80HostID, analyzer.RuleCVEPackage))
	}
	unlockR80()
	select {
	case err := <-r80IngestErr:
		if err != nil {
			t.Fatalf("r80 stale ingest after reeval failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("r80 timed out waiting for stale ingest")
	}
	if got := covGetFinding(t, r80Env, preUnlockID); got.Status != models.FindingStatusOpen {
		t.Fatalf("r80 stale ingest resolved newer CVE-2026-8001: status=%q", got.Status)
	}

	// R81 #1: Pre-commit suppression expiry reconciliation must detect a changed generation and force full reanalysis instead of committing a stale clean OSV response.
	var r81BlockIngest atomic.Bool
	var r81ServeCVE atomic.Bool
	r81Started := make(chan struct{})
	r81Release := make(chan struct{})
	var r81ReleaseOnce sync.Once
	unlockR81 := func() { r81ReleaseOnce.Do(func() { close(r81Release) }) }
	r81Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "r81pkg" && r81BlockIngest.CompareAndSwap(true, false) {
				close(r81Started)
				<-r81Release
				results[i] = map[string]any{"vulns": []any{}}
				continue
			}
			if q.Package.Name == "r81pkg" && r81ServeCVE.Load() {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-R81-RACE", "summary": "r81 race cve", "aliases": []string{"CVE-2026-8101"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
				continue
			}
			results[i] = map[string]any{"vulns": []any{}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r81Srv.Close()
	defer unlockR81()
	r81Clock := &covClock{now: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)}
	r81OSV := analyzer.NewOSVClient(r81Srv.URL, r81Srv.Client())
	r81Env := newEvidenceCoverageEnv(t, r81OSV, func(o *api.Options) {
		o.OSVClient = r81OSV
		o.Now = r81Clock.Now
	})
	r81HostID, r81Token := r81Env.enrollNamedHost("r81-exp-gen-race-host")
	r81ExpAt := r81Clock.Now().Add(time.Minute)
	if err := r81Env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-r81-unrelated", WorkspaceID: models.DefaultWorkspaceID, HostID: r81HostID,
		Fingerprint: "fp-unrelated-r81", Reason: "unrelated expiring suppression", ExpiresAt: &r81ExpAt, CreatedAt: r81Clock.Now(),
	}); err != nil {
		t.Fatalf("seed r81 expiring suppression: %v", err)
	}
	r81BlockIngest.Store(true)
	r81Now := r81Clock.Now()
	r81Facts := covBaseFacts(r81Now)
	r81Facts.Host.Hostname = "r81-exp-gen-race-host"
	r81Facts.Host.Distro = "ubuntu"
	r81Facts.Host.DistroVersion = "24.04"
	r81Facts.Packages = []models.PackageInfo{{Name: "r81pkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	r81IngestErr := make(chan error, 1)
	go func() {
		_, err := covIngestSyncErr(r81Env, r81Token, r81Facts, r81Now)
		r81IngestErr <- err
	}()
	select {
	case <-r81Started:
	case err := <-r81IngestErr:
		t.Fatalf("r81 ingest exited before OSV block: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("r81 timed out waiting for ingest OSV block")
	}
	r81ServeCVE.Store(true)
	if _, err := r81Env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("r81 ReevaluateWorkspace: %v", err)
	}
	var r81PreID string
	for _, f := range covFindingsByRule(t, r81Env, r81HostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-8101") {
			r81PreID = f.ID
		}
	}
	if r81PreID == "" {
		t.Fatalf("r81 ReevaluateWorkspace did not commit open CVE-2026-8101: %+v", covFindingsByRule(t, r81Env, r81HostID, analyzer.RuleCVEPackage))
	}
	r81Clock.Advance(2 * time.Minute)
	unlockR81()
	select {
	case err := <-r81IngestErr:
		if err != nil {
			t.Fatalf("r81 ingest failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("r81 timed out waiting for ingest")
	}
	if got := covGetFinding(t, r81Env, r81PreID); got.Status != models.FindingStatusOpen {
		t.Fatalf("r81 expiry reconciliation defeated generation guard and resolved CVE-2026-8101: status=%q", got.Status)
	}

	// R82 #3: Failed OSV lookup during generation-triggered reanalysis in ReevaluateWorkspace must record advisory failure instead of reporting fresh health.
	r82ReevalStarted := make(chan struct{})
	r82ReevalRelease := make(chan struct{})
	var r82ReevalOnce sync.Once
	unlockR82Reeval := func() { r82ReevalOnce.Do(func() { close(r82ReevalRelease) }) }
	defer unlockR82Reeval()
	var r82Stage atomic.Int32
	r82HealthQuerier := &r82RetryFailQuerier{
		onQuery: func() (map[string][]analyzer.Vulnerability, analyzer.OSVBatchReport, error) {
			switch r82Stage.Add(1) {
			case 1:
				// Initial ingest succeeds cleanly.
				return map[string][]analyzer.Vulnerability{}, analyzer.OSVBatchReport{OSVEvaluated: true}, nil
			case 2:
				// Initial ReevaluateWorkspace analysis blocks so test can bump case_generation, then succeeds cleanly.
				close(r82ReevalStarted)
				<-r82ReevalRelease
				return map[string][]analyzer.Vulnerability{}, analyzer.OSVBatchReport{OSVEvaluated: true}, nil
			default:
				// Generation-triggered reanalysis fails OSV.
				return nil, analyzer.OSVBatchReport{OSVErr: errors.New("osv retry failed")}, errors.New("osv retry failed")
			}
		},
	}
	r82HealthEnv := newEvidenceCoverageEnv(t, r82HealthQuerier)
	r82HealthHost, r82HealthToken := r82HealthEnv.enrollNamedHost("r82-reeval-health-host")
	r82HealthNow := time.Now().UTC()
	r82HealthFacts := covBaseFacts(r82HealthNow)
	r82HealthFacts.Host.Hostname = "r82-reeval-health-host"
	r82HealthFacts.Host.Distro = "ubuntu"
	r82HealthFacts.Host.DistroVersion = "24.04"
	r82HealthFacts.Packages = []models.PackageInfo{{Name: "r82healthpkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, r82HealthEnv, r82HealthToken, r82HealthFacts, r82HealthNow, false)
	r82ReevalErr := make(chan error, 1)
	go func() {
		_, err := r82HealthEnv.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID)
		r82ReevalErr <- err
	}()
	select {
	case <-r82ReevalStarted:
	case err := <-r82ReevalErr:
		t.Fatalf("r82 reeval exited before blocking: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("r82 timed out waiting for reeval initial analysis block")
	}
	if _, err := r82HealthEnv.store.SetHostTags(ctx, models.DefaultWorkspaceID, r82HealthHost, map[string]string{"env": "prod"}, time.Now().UTC()); err != nil {
		t.Fatalf("r82 SetHostTags: %v", err)
	}
	unlockR82Reeval()
	select {
	case err := <-r82ReevalErr:
		if err != nil {
			t.Fatalf("r82 ReevaluateWorkspace failed unexpectedly: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("r82 timed out waiting for reeval")
	}
	if gotCalls := r82Stage.Load(); gotCalls < 3 {
		t.Fatalf("R82 #3 expected generation-triggered reanalysis retry (>=3 calls), got %d", gotCalls)
	}
	r82HealthSnap := r82HealthEnv.srv.AdvisoryHealth()
	if r82HealthSnap.Status != models.AdvisoryStatusDegraded || r82HealthSnap.LastError == "" {
		t.Fatalf("R82 #3 advisory health reported %+v after failed generation-triggered reanalysis, want degraded with LastError", r82HealthSnap)
	}

	// R83 #3: Failed refresh + empty ordinary lookup must preserve carried kernel CVE (requiring 6.1.130-1) AND keep kernel-reboot-required neutral without sudo reboot.
	var r83Mode atomic.Int32 // 0=ingest CVE requiring 6.1.130-1, 1=500 refresh failure, 2=empty ordinary lookup
	var r83RefreshHits atomic.Int32
	r83Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mode := r83Mode.Load()
		if mode == 1 {
			r83RefreshHits.Add(1)
			r83Mode.Store(2)
			http.Error(w, "refresh outage", http.StatusInternalServerError)
			return
		}
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if mode == 0 && q.Package.Name == "linux-image-6.1.0-27-amd64" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R83-130", "summary": "needs 6.1.130-1", "aliases": []string{"CVE-2026-8303"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.130-1"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r83Srv.Close()
	r83OSV := analyzer.NewOSVClient(r83Srv.URL, r83Srv.Client())
	r83Env := newEvidenceCoverageEnv(t, r83OSV, func(o *api.Options) { o.OSVClient = r83OSV })
	r83HostID, r83Token := r83Env.enrollNamedHost("r83-reboot-refresh-host")
	r83Now := time.Now().UTC()
	r83Facts := covBaseFacts(r83Now)
	r83Facts.Host.Hostname = "r83-reboot-refresh-host"
	r83Facts.Host.Distro = "debian"
	r83Facts.Host.DistroVersion = "12"
	r83Facts.Host.Arch = "amd64"
	r83Facts.Host.Kernel = "6.1.0-27-amd64"
	r83Facts.Host.KernelVersion = "6.1.0-27-amd64"
	r83Facts.Host.KernelBuild = "6.1.119-1"
	r83Facts.Packages = []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	}
	covIngest(t, r83Env, r83Token, r83Facts, r83Now, false)
	r83Mode.Store(1)
	if _, err := r83Env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("r83 ReevaluateWorkspace: %v", err)
	}
	if r83RefreshHits.Load() == 0 {
		t.Fatalf("R83 #3 refresh HTTP 500 path never executed")
	}
	var r83FoundCVE bool
	for _, f := range covFindingsByRule(t, r83Env, r83HostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-8303") {
			r83FoundCVE = true
		}
	}
	if !r83FoundCVE {
		t.Fatalf("R83 #3 failed refresh dropped CVE-2026-8303: %+v", covFindingsByRule(t, r83Env, r83HostID, analyzer.RuleCVEPackage))
	}
	rebootsR83 := covFindingsByRule(t, r83Env, r83HostID, analyzer.RuleKernelRebootRequired)
	if len(rebootsR83) != 1 || rebootsR83[0].RemediationCmd != "" || strings.Contains(strings.ToLower(rebootsR83[0].Title), "patched") {
		t.Fatalf("R83 #3 failed refresh persisted patched/sudo reboot guidance: %+v", rebootsR83)
	}

	// R90 #6: Suppressing Debian:12 toxic nginx finding, resolving on clean scan, then replacing with Ubuntu:22.04 nginx must not inherit suppression.
	r90Now := time.Now().UTC()
	r90Bundle := &analyzer.OfflineBundle{
		GeneratedAt: r90Now,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R90-TOX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9000"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
			{ID: "USN-R90-TOX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9001"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Ubuntu:22.04", Introduced: "0", Fixed: "2.0"}}},
		},
	}
	r90OSV := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	r90OSV.SetOfflineBundle(r90Bundle, true)
	r90Env := newEvidenceCoverageEnv(t, r90OSV)
	r90HostID, r90Token := r90Env.enrollNamedHost("r90-toxic-eco-host")
	makeR90ToxFacts := func(ts time.Time, distro, dver, eco string, includeNginx bool) models.SnapshotFacts {
		f := covBaseFacts(ts)
		f.Host.Hostname = "r90-toxic-eco-host"
		f.Host.Distro = distro
		f.Host.DistroVersion = dver
		f.Host.Arch = "amd64"
		f.Firewall = models.FirewallPosture{Active: false}
		if includeNginx {
			f.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: eco, Manager: "dpkg"}}
			f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: 100, Public: true}}
			f.Processes = []models.ProcessInfo{{PID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx"}}
		} else {
			f.Packages = []models.PackageInfo{{Name: "cleanpkg", Version: "1.0", Arch: "amd64", Ecosystem: eco, Manager: "dpkg"}}
		}
		return f
	}
	covIngest(t, r90Env, r90Token, makeR90ToxFacts(r90Now, "debian", "12", "Debian:12", true), r90Now, false)
	debTox := covFindingsByRule(t, r90Env, r90HostID, analyzer.RuleToxicPublicService)
	if len(debTox) != 1 {
		t.Fatalf("R90 #6 initial Debian toxic findings = %+v, want 1", debTox)
	}
	if err := r90Env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-r90-tox-api", WorkspaceID: models.DefaultWorkspaceID, HostID: r90HostID,
		Fingerprint: debTox[0].Fingerprint, Reason: "accepted debian risk", CreatedAt: r90Now,
	}); err != nil {
		t.Fatalf("R90 #6 UpsertSuppression: %v", err)
	}
	// Resolve Debian toxic finding on clean scan, then report Ubuntu:22.04 nginx@1.0.
	covIngest(t, r90Env, r90Token, makeR90ToxFacts(r90Now.Add(time.Minute), "debian", "12", "Debian:12", false), r90Now.Add(time.Minute), false)
	covIngest(t, r90Env, r90Token, makeR90ToxFacts(r90Now.Add(2*time.Minute), "ubuntu", "22.04", "Ubuntu:22.04", true), r90Now.Add(2*time.Minute), false)
	var ubuOpenTox int
	for _, f := range covFindingsByRule(t, r90Env, r90HostID, analyzer.RuleToxicPublicService) {
		if f.Status == models.FindingStatusResolved {
			continue
		}
		if f.Fingerprint == debTox[0].Fingerprint || f.Status == models.FindingStatusSuppressed {
			t.Fatalf("R90 #6 Ubuntu toxic finding inherited resolved Debian suppression: %+v", f)
		}
		ubuOpenTox++
	}
	if ubuOpenTox != 1 {
		t.Fatalf("R90 #6 expected 1 open rekeyed Ubuntu toxic finding, got %d", ubuOpenTox)
	}

	// R91 #5: Equal-severity paginated KEV positive from static triage must persist during reconciliation.
	var r91KevScan atomic.Int32
	r91KevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name != "widget" {
				results[i] = map[string]any{"vulns": []any{}}
				continue
			}
			if r91KevScan.Load() == 0 {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R91-9120", "summary": "high non-kev", "aliases": []string{"CVE-2026-9120"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			} else {
				results[i] = map[string]any{
					"next_page_token": "page-2",
					"vulns": []map[string]any{{
						"id": "DSA-R91-9121", "summary": "high kev", "aliases": []string{"CVE-2026-9121"},
						"database_specific": map[string]any{"severity": "HIGH"},
					}},
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r91KevSrv.Close()
	r91KevOSV := analyzer.NewOSVClient(r91KevSrv.URL, r91KevSrv.Client())
	r91KevEnv := newEvidenceCoverageEnv(t, r91KevOSV, func(o *api.Options) {
		o.OSVClient = r91KevOSV
		o.Triage = analyzer.NewTriageEngine(analyzer.TriageOptions{
			OfflineOnly: true,
			StaticAdvisories: map[string]models.TriageAdvisory{
				"CVE-2026-9120": {ID: "CVE-2026-9120", KEV: true},
				"CVE-2026-9121": {ID: "CVE-2026-9121", KEV: true},
			},
		})
	})
	r91KevHostID, r91KevToken := r91KevEnv.enrollNamedHost("r91-kev-paginated-host")
	r91Now := time.Now().UTC()
	r91KevFacts := covBaseFacts(r91Now)
	r91KevFacts.Host.Hostname = "r91-kev-paginated-host"
	r91KevFacts.Host.Distro = "debian"
	r91KevFacts.Host.DistroVersion = "12"
	r91KevFacts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, r91KevEnv, r91KevToken, r91KevFacts, r91Now, false)
	r91KevScan.Store(1)
	r91KevOSV.ClearCache()
	covIngest(t, r91KevEnv, r91KevToken, r91KevFacts, r91Now.Add(time.Minute), false)
	var r91SawKEV bool
	for _, f := range covFindingsByRule(t, r91KevEnv, r91KevHostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-9121") && (f.KEV || f.Evidence["kev"] == true) {
			r91SawKEV = true
		}
	}
	if !r91SawKEV {
		t.Fatalf("R91 #5 equal-severity paginated KEV positive lost: %+v", covFindingsByRule(t, r91KevEnv, r91KevHostID, analyzer.RuleCVEPackage))
	}

	// R91 #6: Ingesting empty-version widget after Debian widget@1.0 must preserve the open finding instead of resolving it.
	r91EmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "widget" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R91-6-API", "summary": "version-dependent", "aliases": []string{"CVE-2026-9106"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r91EmptySrv.Close()
	r91EmptyOSV := analyzer.NewOSVClient(r91EmptySrv.URL, r91EmptySrv.Client())
	r91EmptyEnv := newEvidenceCoverageEnv(t, r91EmptyOSV, func(o *api.Options) { o.OSVClient = r91EmptyOSV })
	r91EmptyHostID, r91EmptyToken := r91EmptyEnv.enrollNamedHost("r91-empty-ver-host")
	r91EmptyF1 := covBaseFacts(r91Now)
	r91EmptyF1.Host.Hostname = "r91-empty-ver-host"
	r91EmptyF1.Host.Distro = "debian"
	r91EmptyF1.Host.DistroVersion = "12"
	r91EmptyF1.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, r91EmptyEnv, r91EmptyToken, r91EmptyF1, r91Now, false)
	r91EmptyF2 := covBaseFacts(r91Now.Add(time.Minute))
	r91EmptyF2.Host.Hostname = "r91-empty-ver-host"
	r91EmptyF2.Host.Distro = "debian"
	r91EmptyF2.Host.DistroVersion = "12"
	r91EmptyF2.Packages = []models.PackageInfo{{Name: "widget", Version: "", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, r91EmptyEnv, r91EmptyToken, r91EmptyF2, r91Now.Add(time.Minute), false)
	var r91EmptyOpen bool
	for _, f := range covFindingsByRule(t, r91EmptyEnv, r91EmptyHostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-9106") {
			r91EmptyOpen = true
		}
	}
	if !r91EmptyOpen {
		t.Fatalf("R91 #6 empty-version ingest falsely resolved widget@1.0 finding: %+v", covFindingsByRule(t, r91EmptyEnv, r91EmptyHostID, analyzer.RuleCVEPackage))
	}

	// R91 #9: Replacing active suppressed Nginx@1.0-1 toxic finding directly with nginx@1.0-1 on Red Hat:9 must persist open rekeyed toxic finding.
	r91CaseBundle := &analyzer.OfflineBundle{
		GeneratedAt: r91Now,
		Advisories: []models.TriageAdvisory{
			{ID: "RHSA-R91-9U", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9109"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Nginx", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
			{ID: "RHSA-R91-9L", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9109"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
		},
	}
	r91CaseOSV := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	r91CaseOSV.SetOfflineBundle(r91CaseBundle, true)
	r91CaseEnv := newEvidenceCoverageEnv(t, r91CaseOSV, func(o *api.Options) { o.OSVClient = r91CaseOSV })
	r91CaseHostID, r91CaseToken := r91CaseEnv.enrollNamedHost("r91-case-tox-host")
	makeR91CaseFacts := func(ts time.Time, pkgName string) models.SnapshotFacts {
		f := covBaseFacts(ts)
		f.Host.Hostname = "r91-case-tox-host"
		f.Host.Distro = "rhel"
		f.Host.DistroVersion = "9"
		f.Host.Arch = "x86_64"
		f.Firewall = models.FirewallPosture{Active: false}
		f.Packages = []models.PackageInfo{{Name: pkgName, Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
		f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: 100, Public: true}}
		f.Processes = []models.ProcessInfo{{PID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx"}}
		return f
	}
	covIngest(t, r91CaseEnv, r91CaseToken, makeR91CaseFacts(r91Now, "Nginx"), r91Now, false)
	upperTox := covFindingsByRule(t, r91CaseEnv, r91CaseHostID, analyzer.RuleToxicPublicService)
	if len(upperTox) != 1 {
		t.Fatalf("R91 #9 initial Nginx toxic findings = %+v, want 1", upperTox)
	}
	if err := r91CaseEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-r91-9-api", WorkspaceID: models.DefaultWorkspaceID, HostID: r91CaseHostID,
		Fingerprint: upperTox[0].Fingerprint, Reason: "accepted Nginx risk", CreatedAt: r91Now,
	}); err != nil {
		t.Fatalf("R91 #9 UpsertSuppression: %v", err)
	}
	covIngest(t, r91CaseEnv, r91CaseToken, makeR91CaseFacts(r91Now.Add(time.Minute), "nginx"), r91Now.Add(time.Minute), false)
	var r91LowerOpenTox int
	for _, f := range covFindingsByRule(t, r91CaseEnv, r91CaseHostID, analyzer.RuleToxicPublicService) {
		if f.Status == models.FindingStatusResolved {
			continue
		}
		if f.Fingerprint == upperTox[0].Fingerprint || f.Status == models.FindingStatusSuppressed {
			t.Fatalf("R91 #9 lowercase nginx toxic finding inherited active Nginx suppression: %+v", f)
		}
		r91LowerOpenTox++
	}
	if r91LowerOpenTox != 1 {
		t.Fatalf("R91 #9 expected 1 open rekeyed lowercase nginx toxic finding, got %d", r91LowerOpenTox)
	}

	// R92 #1: Consecutive schema-0 legacy snapshots after an authoritative OpenSSL@1.0 ingest must never resolve the open finding.
	r92LegBundle := &analyzer.OfflineBundle{GeneratedAt: r91Now, Advisories: []models.TriageAdvisory{{
		ID: "USN-R92-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9201"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "OpenSSL", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
	}}}
	r92LegOSV := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	r92LegOSV.SetOfflineBundle(r92LegBundle, true)
	r92LegEnv := newEvidenceCoverageEnv(t, r92LegOSV, func(o *api.Options) { o.OSVClient = r92LegOSV })
	r92LegHostID, r92LegToken := r92LegEnv.enrollNamedHost("r92-legacy-downgrade-host")
	r92LegAuth := covBaseFacts(r91Now)
	r92LegAuth.Host.Hostname = "r92-legacy-downgrade-host"
	r92LegAuth.Host.Distro = "ubuntu"
	r92LegAuth.Host.DistroVersion = "24.04"
	r92LegAuth.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, r92LegEnv, r92LegToken, r92LegAuth, r91Now, false)
	r92LegInit := covFindingsByRule(t, r92LegEnv, r92LegHostID, analyzer.RuleCVEPackage)
	if len(r92LegInit) != 1 || r92LegInit[0].Status != models.FindingStatusOpen {
		t.Fatalf("R92 #1 initial authoritative OpenSSL findings = %+v, want 1 open", r92LegInit)
	}
	for step := 1; step <= 2; step++ {
		legFacts := models.SnapshotFacts{
			Host: models.HostMetadata{
				Hostname: "r92-legacy-downgrade-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04",
				Arch: "amd64", AgentVersion: "0.21.5",
			},
		}
		covIngest(t, r92LegEnv, r92LegToken, legFacts, r91Now.Add(time.Duration(step)*time.Minute), false)
		got := covGetFinding(t, r92LegEnv, r92LegInit[0].ID)
		if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("R92 #1 legacy snapshot #%d falsely resolved OpenSSL finding: %+v", step, got)
		}
	}

	// R93 #1: Schema-0 packages report marked complete with Authoritative=false, 24h-old CollectedAt, or nonempty Error must never resolve findings.
	for _, tc := range []struct {
		name string
		rep  models.CollectorReport
	}{
		{"non_authoritative", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: false}},
		{"stale_24h", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r91Now.Add(-24 * time.Hour)}},
		{"nonempty_error", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, Error: "dpkg query failed"}},
	} {
		r93Env1 := newEvidenceCoverageEnv(t, r92LegOSV, func(o *api.Options) { o.OSVClient = r92LegOSV })
		h1, tok1 := r93Env1.enrollNamedHost("r93-1-" + tc.name)
		f1 := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r93-1-" + tc.name, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		}
		covIngest(t, r93Env1, tok1, f1, r91Now, false)
		init1 := covFindingsByRule(t, r93Env1, h1, analyzer.RuleCVEPackage)
		if len(init1) != 1 || init1[0].Status != models.FindingStatusOpen {
			t.Fatalf("R93 #1 %s initial = %+v, want 1 open", tc.name, init1)
		}
		f2 := models.SnapshotFacts{
			Host:             f1.Host,
			CollectorReports: map[string]models.CollectorReport{"packages": tc.rep},
		}
		covIngest(t, r93Env1, tok1, f2, r91Now.Add(time.Minute), false)
		got := covGetFinding(t, r93Env1, init1[0].ID)
		if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("R93 #1 %s schema-0 report falsely resolved finding: %+v", tc.name, got)
		}
	}

	// R93 #2: Complete authoritative ports report with PortsCompleteFamilies=false or omitted must preserve exp-public-port and toxic-public-service-cve.
	r93False := false
	for _, tc := range []struct {
		name string
		pf   *bool
	}{
		{"false", &r93False},
		{"omitted", nil},
	} {
		r93Env2 := newEvidenceCoverageEnv(t, r90OSV)
		h2, tok2 := r93Env2.enrollNamedHost("r93-2-" + tc.name)
		f2a := makeR90ToxFacts(r90Now, "debian", "12", "Debian:12", true)
		f2a.Host.Hostname = "r93-2-" + tc.name
		covIngest(t, r93Env2, tok2, f2a, r90Now, false)
		initExp := covFindingsByRule(t, r93Env2, h2, analyzer.RuleExposurePublicPort)
		initTox := covFindingsByRule(t, r93Env2, h2, analyzer.RuleToxicPublicService)
		if len(initExp) != 1 || len(initTox) != 1 {
			t.Fatalf("R93 #2 %s initial exp=%d tox=%d, want 1/1", tc.name, len(initExp), len(initTox))
		}
		f2b := makeR90ToxFacts(r90Now.Add(time.Minute), "debian", "12", "Debian:12", true)
		f2b.Host.Hostname = "r93-2-" + tc.name
		f2b.Ports = nil
		pRep := f2b.CollectorReports["ports"]
		pRep.PortsCompleteFamilies = tc.pf
		f2b.CollectorReports["ports"] = pRep
		covIngest(t, r93Env2, tok2, f2b, r90Now.Add(time.Minute), false)
		if got := covGetFinding(t, r93Env2, initExp[0].ID); got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("R93 #2 %s resolved exp-public-port without complete families: %+v", tc.name, got)
		}
		if got := covGetFinding(t, r93Env2, initTox[0].ID); got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("R93 #2 %s resolved toxic-public-service-cve without complete families: %+v", tc.name, got)
		}
	}

	// R93 #3: Active suppressions must never transfer across disjoint single<->multiarch inventories for package or toxic findings.
	for _, tc := range []struct {
		name   string
		first  []models.PackageInfo
		second []models.PackageInfo
	}{
		{
			"single_to_multi",
			[]models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			[]models.PackageInfo{
				{Name: "nginx", Version: "1.0", Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "nginx", Version: "1.0", Arch: "armhf", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
		},
		{
			"multi_to_single",
			[]models.PackageInfo{
				{Name: "nginx", Version: "1.0", Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "nginx", Version: "1.0", Arch: "armhf", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
			[]models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		},
	} {
		r93Env3 := newEvidenceCoverageEnv(t, r90OSV)
		h3, tok3 := r93Env3.enrollNamedHost("r93-3-" + tc.name)
		f3a := makeR90ToxFacts(r90Now, "debian", "12", "Debian:12", true)
		f3a.Host.Hostname = "r93-3-" + tc.name
		f3a.Packages = tc.first
		covIngest(t, r93Env3, tok3, f3a, r90Now, false)
		pkgInit := covFindingsByRule(t, r93Env3, h3, analyzer.RuleCVEPackage)
		toxInit := covFindingsByRule(t, r93Env3, h3, analyzer.RuleToxicPublicService)
		if len(pkgInit) != 1 || len(toxInit) != 1 {
			t.Fatalf("R93 #3 %s initial pkg=%d tox=%d, want 1/1", tc.name, len(pkgInit), len(toxInit))
		}
		for idxSup, fp := range []string{pkgInit[0].Fingerprint, toxInit[0].Fingerprint} {
			if err := r93Env3.store.UpsertSuppression(ctx, models.Suppression{
				ID: fmt.Sprintf("sup-r93-3-%s-%d", tc.name, idxSup), WorkspaceID: models.DefaultWorkspaceID,
				HostID: h3, Fingerprint: fp, Reason: "accepted arch risk", CreatedAt: r90Now,
			}); err != nil {
				t.Fatalf("R93 #3 %s UpsertSuppression: %v", tc.name, err)
			}
		}
		f3b := makeR90ToxFacts(r90Now.Add(time.Minute), "debian", "12", "Debian:12", true)
		f3b.Host.Hostname = "r93-3-" + tc.name
		f3b.Packages = tc.second
		covIngest(t, r93Env3, tok3, f3b, r90Now.Add(time.Minute), false)
		var openPkg, openTox int
		for _, f := range covFindingsByRule(t, r93Env3, h3, analyzer.RuleCVEPackage) {
			if f.Status == models.FindingStatusResolved {
				continue
			}
			if f.Fingerprint == pkgInit[0].Fingerprint || f.Status == models.FindingStatusSuppressed {
				t.Fatalf("R93 #3 %s package finding inherited disjoint arch suppression: %+v", tc.name, f)
			}
			openPkg++
		}
		for _, f := range covFindingsByRule(t, r93Env3, h3, analyzer.RuleToxicPublicService) {
			if f.Status == models.FindingStatusResolved {
				continue
			}
			if f.Fingerprint == toxInit[0].Fingerprint || f.Status == models.FindingStatusSuppressed {
				t.Fatalf("R93 #3 %s toxic finding inherited disjoint arch suppression: %+v", tc.name, f)
			}
			openTox++
		}
		if openPkg != 1 || openTox != 1 {
			t.Fatalf("R93 #3 %s expected 1 open rekeyed pkg & toxic finding, got pkg=%d tox=%d", tc.name, openPkg, openTox)
		}
	}

	// R94 #7: Current-schema ingest reports with CoverageVersion:99 or missing CollectedAt must not replace persisted packages with empty inventory.
	now94 := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name string
		rep  models.CollectorReport
	}{
		{"bad_coverage_ver", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now94.Add(time.Minute), CoverageVersion: 99}},
		{"missing_collected_at", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion}},
	} {
		r94Env7 := newEvidenceCoverageEnv(t, nil)
		h7, tok7 := r94Env7.enrollNamedHost("r94-7-" + tc.name)
		f7a := covBaseFacts(now94)
		f7a.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		f7a.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		covIngest(t, r94Env7, tok7, f7a, now94, false)
		f7b := covBaseFacts(now94.Add(time.Minute))
		f7b.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		f7b.Packages = nil
		f7b.CollectorReports["packages"] = tc.rep
		covIngest(t, r94Env7, tok7, f7b, now94.Add(time.Minute), false)
		latestSnap7, err := r94Env7.store.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, h7)
		if err != nil || latestSnap7 == nil || len(latestSnap7.Facts.Packages) != 1 {
			t.Fatalf("R94 #7 %s replaced persisted packages with empty inventory: snap=%+v err=%v", tc.name, latestSnap7, err)
		}
	}

	// R94 #13: After refresh HTTP 500 followed by successful ordinary lookup, BOTH new and existing findings must mark fix_status=unknown identically.
	var r94RefMode atomic.Int32 // 0=ingest clean on hostNew & vulnerable on hostOld; 1=refresh 500; 2=ordinary lookup returns fixed CVE for both
	var r94RefHits atomic.Int32
	r94RefSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mode := r94RefMode.Load()
		if mode == 1 {
			r94RefHits.Add(1)
			r94RefMode.Store(2)
			http.Error(w, "refresh failed", http.StatusInternalServerError)
			return
		}
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "widget" && (mode == 2 || (mode == 0 && r94RefHits.Load() == 0)) {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R94-13", "summary": "fixed in 2.0", "aliases": []string{"CVE-2026-9413"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r94RefSrv.Close()
	r94RefOSV := analyzer.NewOSVClient(r94RefSrv.URL, r94RefSrv.Client())
	r94RefEnv := newEvidenceCoverageEnv(t, r94RefOSV, func(o *api.Options) { o.OSVClient = r94RefOSV })
	hOld, tokOld := r94RefEnv.enrollNamedHost("r94-13-old")
	hNew, tokNew := r94RefEnv.enrollNamedHost("r94-13-new")
	f13 := covBaseFacts(now94)
	f13.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, r94RefEnv, tokOld, f13, now94, false)
	r94RefMode.Store(9) // empty during initial ingest for hNew so finding is brand-new on reeval
	covIngest(t, r94RefEnv, tokNew, f13, now94, false)
	r94RefMode.Store(1)
	if _, err := r94RefEnv.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("R94 #13 ReevaluateWorkspace: %v", err)
	}
	if r94RefHits.Load() == 0 {
		t.Fatal("R94 #13 refresh 500 path never executed")
	}
	for _, tc := range []struct {
		label  string
		hostID string
	}{
		{"existing", hOld},
		{"new", hNew},
	} {
		fs := covFindingsByRule(t, r94RefEnv, tc.hostID, analyzer.RuleCVEPackage)
		if len(fs) != 1 || fs[0].Evidence["fix_status"] != "unknown" || fs[0].Evidence["fixed_version"] != nil || fs[0].Evidence["fix_available"] != nil {
			t.Fatalf("R94 #13 %s host finding = %+v, want fix_status=unknown without fixed_version", tc.label, fs)
		}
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
		deadline := time.Now().Add(10 * time.Second)
		for {
			if srv2.AnalysisPendingCount(models.DefaultWorkspaceID, nil) == 0 && srv2.HostAnalysisStatus(models.DefaultWorkspaceID, hostID) == "complete" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("R100 #6 delayed async job did not complete")
			}
			time.Sleep(10 * time.Millisecond)
		}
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
