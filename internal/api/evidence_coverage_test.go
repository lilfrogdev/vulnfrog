package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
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
			"host":      covCompleteReport(now),
			"packages":  covCompleteReport(now),
			"ports":     covCompleteReport(now),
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
		got.Evidence["fixed_version"] != "6.1.119-1+deb12u1" || got.Evidence["running_kernel"] != "6.1.0-27-amd64" {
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
