package cases

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type reconcilerTestEnv struct {
	t      *testing.T
	ctx    context.Context
	store  *sqlite.SQLiteStore
	logs   logstore.LogStore
	audit  *audit.Service
	ws     string
	hostID string
	key    *ecdsa.PrivateKey
	pub    *ecdsa.PublicKey
	keyID  string

	baseTime time.Time
	now      time.Time
	deployAt time.Time
	epoch    string
}

var casesTestDBTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) { return sqlite.Open(path) })

func newReconcilerTestEnv(t *testing.T) *reconcilerTestEnv {
	t.Helper()
	env := &reconcilerTestEnv{
		t:        t,
		ctx:      context.Background(),
		ws:       models.DefaultWorkspaceID,
		hostID:   "host_reconcile_1",
		baseTime: time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC),
	}
	dir := t.TempDir()
	st, _ := testdb.OpenFile(t, casesTestDBTemplate, "vulnfrog.db", sqlite.Open)
	env.store = st
	ls, err := logstore.NewParquetStore(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatalf("open parquet logstore: %v", err)
	}
	env.logs = ls
	env.audit = audit.NewService(audit.ServiceOptions{
		Store:    st,
		LogStore: ls,
		Now:      func() time.Time { return env.now },
	})
	t.Cleanup(func() { _ = ls.Close() })

	privPEM, pubPEM, keyID, err := proof.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate proof key: %v", err)
	}
	priv, err := proof.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	pub, err := proof.ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	env.key = priv
	env.pub = pub
	env.keyID = keyID
	env.now = env.baseTime

	if err := st.UpsertHost(env.ctx, models.Host{
		ID:          env.hostID,
		WorkspaceID: env.ws,
		Hostname:    "reconcile-host",
		Status:      models.HostStatusOnline,
		Revision:    1,
	}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	return env
}

func (e *reconcilerTestEnv) newReconciler(modify ...func(*ReconcilerOptions)) *Reconciler {
	opts := ReconcilerOptions{
		Store:           e.store,
		Audit:           e.audit,
		ProofSigningKey: e.key,
		Now:             func() time.Time { return e.now },
	}
	for _, fn := range modify {
		fn(&opts)
	}
	return NewReconciler(opts)
}

func opensslPackages(ver string) []models.PackageInfo {
	return []models.PackageInfo{{
		Name:      "openssl",
		Version:   ver,
		Ecosystem: "debian",
		Manager:   "dpkg",
		Arch:      "amd64",
	}}
}

func opensslFinding(fingerprint, cve string) models.Finding {
	return models.Finding{
		Fingerprint: fingerprint,
		RuleID:      analyzer.RuleCVEPackage,
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Title:       "OpenSSL vulnerable package",
		Evidence: map[string]any{
			"package":       "openssl",
			"ecosystem":     "debian",
			"fixed_version": "3.0.0",
			"version":       "1.0.0",
		},
		CVEIDs: []string{cve},
	}
}

func rawReportFromObservation(obs CollectorObservation) models.CollectorReport {
	return models.CollectorReport{
		Status:          obs.Status,
		Error:           obs.Error,
		StartedAt:       obs.StartedAt,
		CollectedAt:     obs.CollectedAt,
		Authoritative:   obs.Authoritative,
		CoverageVersion: obs.CoverageVersion,
		Truncated:       obs.Truncated,
	}
}

func rawReportsFromMeta(meta *models.SnapshotEvidenceMeta) map[string]models.CollectorReport {
	if meta == nil || strings.TrimSpace(meta.CollectorsJSON) == "" {
		return nil
	}
	var durable map[string]CollectorObservation
	if json.Unmarshal([]byte(meta.CollectorsJSON), &durable) != nil {
		return nil
	}
	reports := make(map[string]models.CollectorReport, len(durable))
	for name, obs := range durable {
		if !obs.Present {
			continue
		}
		reports[name] = rawReportFromObservation(obs)
	}
	if len(reports) == 0 {
		return nil
	}
	return reports
}

func (e *reconcilerTestEnv) ingestSnapshot(snapID string, packages []models.PackageInfo, findings []models.Finding) {
	e.t.Helper()
	e.ingestSnapshotWithReports(snapID, packages, findings, true)
}

func (e *reconcilerTestEnv) ingestSnapshotWithReports(snapID string, packages []models.PackageInfo, findings []models.Finding, includePackagesReport bool) {
	e.t.Helper()
	host, err := e.store.GetHost(e.ctx, e.ws, e.hostID)
	if err != nil {
		e.t.Fatalf("get host: %v", err)
	}
	snap := models.Snapshot{
		ID:          snapID,
		WorkspaceID: e.ws,
		HostID:      e.hostID,
		CollectedAt: e.now.Add(-5 * time.Second),
		CreatedAt:   e.now,
		Facts: models.SnapshotFacts{
			Packages: packages,
		},
	}
	var durableCollectors map[string]CollectorObservation
	if e.epoch != "" {
		durableCollectors = e.packagesCollectors()
	}
	if includePackagesReport {
		if durableObs, ok := durableCollectors["packages"]; ok {
			snap.Facts.CollectorReports = map[string]models.CollectorReport{
				"packages": rawReportFromObservation(durableObs),
			}
		} else {
			snap.Facts.CollectorReports = map[string]models.CollectorReport{
				"packages": {
					Status:        models.CollectorStatusComplete,
					Authoritative: true,
					CollectedAt:   snap.CollectedAt,
				},
			}
		}
	}
	var evidenceMeta *models.SnapshotEvidenceMeta
	if e.epoch != "" {
		collectorsJSON := "{}"
		if raw, marshalErr := json.Marshal(durableCollectors); marshalErr == nil {
			collectorsJSON = string(raw)
		}
		evidenceMeta = &models.SnapshotEvidenceMeta{
			WorkspaceID:        e.ws,
			SnapshotID:         snapID,
			HostID:             e.hostID,
			EvidenceEpoch:      e.epoch,
			CollectorsJSON:     collectorsJSON,
			OSVFailed:          false,
			OSVOutcomeRecorded: true,
			CollectedAtPresent: true,
			CreatedMs:          e.now.UnixMilli(),
		}
	}
	updated, _, err := e.store.AcceptSnapshotWithEvidenceAtomic(e.ctx, e.ws, *host, snap, nil, nil, evidenceMeta, false, "", 0)
	if err != nil {
		e.t.Fatalf("accept snapshot %s: %v", snapID, err)
	}
	if evidenceMeta != nil {
		if _, _, err := e.store.CommitHostAnalysisWithEvidence(e.ctx, e.ws, e.hostID, updated.Revision, models.OriginSnapshot, snapID, false, true, findings, nil, e.now); err != nil {
			e.t.Fatalf("commit snapshot analysis %s: %v", snapID, err)
		}
	} else if _, _, err := e.store.CommitHostAnalysisWithOrigin(e.ctx, e.ws, e.hostID, updated.Revision, models.OriginSnapshot, snapID, findings, nil, e.now); err != nil {
		e.t.Fatalf("commit snapshot analysis %s: %v", snapID, err)
	}
}

func (e *reconcilerTestEnv) packagesCollectors() map[string]CollectorObservation {
	started := e.deployAt.Add(30 * time.Second)
	collected := started.Add(10 * time.Second)
	return map[string]CollectorObservation{
		"packages": {
			Present:         true,
			Status:          models.CollectorStatusComplete,
			Authoritative:   true,
			StartedAt:       started,
			CollectedAt:     collected,
			CoverageVersion: 1,
		},
	}
}

func (e *reconcilerTestEnv) freshPackagesObservation(ctx context.Context, workspaceID, hostID, snapshotID string) (map[string]CollectorObservation, string, bool) {
	return e.packagesCollectors(), e.epoch, false
}

func (e *reconcilerTestEnv) sshCollectors() map[string]CollectorObservation {
	started := e.deployAt.Add(30 * time.Second)
	collected := started.Add(10 * time.Second)
	return map[string]CollectorObservation{
		"ssh": {
			Present:              true,
			Status:               models.CollectorStatusComplete,
			Authoritative:        true,
			StartedAt:            started,
			CollectedAt:          collected,
			CoverageVersion:      1,
			SSHIncludesReadable:  ptrBool(true),
			SSHEffectiveObserved: true,
		},
	}
}

func (e *reconcilerTestEnv) ingestSSHSnapshot(snapID, permitRootLogin string, findings []models.Finding, meta *models.SnapshotEvidenceMeta) {
	e.t.Helper()
	e.ingestSSHSnapshotWithConfig(snapID, models.SSHConfig{Present: true, EffectiveObserved: true, PermitRootLogin: permitRootLogin}, findings, meta)
}

func (e *reconcilerTestEnv) ingestSSHSnapshotWithConfig(snapID string, ssh models.SSHConfig, findings []models.Finding, meta *models.SnapshotEvidenceMeta) {
	e.t.Helper()
	host, err := e.store.GetHost(e.ctx, e.ws, e.hostID)
	if err != nil {
		e.t.Fatalf("get host: %v", err)
	}
	collectedAt := e.now.Add(-5 * time.Second)
	collectorReports := rawReportsFromMeta(meta)
	if collectorReports == nil {
		collectorReports = map[string]models.CollectorReport{
			"ssh": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: collectedAt},
		}
	}
	snap := models.Snapshot{
		ID:          snapID,
		WorkspaceID: e.ws,
		HostID:      e.hostID,
		CollectedAt: collectedAt,
		CreatedAt:   e.now,
		Facts: models.SnapshotFacts{
			SSH:              ssh,
			CollectorReports: collectorReports,
		},
	}
	updated, _, err := e.store.AcceptSnapshotWithEvidenceAtomic(e.ctx, e.ws, *host, snap, nil, nil, meta, false, "", 0)
	if err != nil {
		e.t.Fatalf("accept ssh snapshot %s: %v", snapID, err)
	}
	if meta != nil {
		if _, _, err := e.store.CommitHostAnalysisWithEvidence(e.ctx, e.ws, e.hostID, updated.Revision, models.OriginSnapshot, snapID, false, true, findings, nil, e.now); err != nil {
			e.t.Fatalf("commit ssh analysis %s: %v", snapID, err)
		}
	} else if _, _, err := e.store.CommitHostAnalysisWithOrigin(e.ctx, e.ws, e.hostID, updated.Revision, models.OriginSnapshot, snapID, findings, nil, e.now); err != nil {
		e.t.Fatalf("commit ssh analysis %s: %v", snapID, err)
	}
}

func (e *reconcilerTestEnv) openAndDeploySSH(t *testing.T, rec *Reconciler) string {
	t.Helper()
	e.now = e.baseTime
	finding := models.Finding{
		WorkspaceID: e.ws,
		HostID:      e.hostID,
		Hostname:    "reconcile-host",
		Fingerprint: "fp-ssh-root",
		RuleID:      analyzer.RuleSSHRootLogin,
		Category:    models.CategorySSH,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "SSH root login enabled",
		Evidence:    map[string]any{"permit_root_login": "yes"},
		FirstSeenAt: e.baseTime,
		LastSeenAt:  e.baseTime,
	}
	e.ingestSSHSnapshot("snap_ssh_vuln", "yes", []models.Finding{finding}, nil)
	e.now = e.baseTime.Add(time.Minute)
	openRes, err := rec.ReconcileHost(e.ctx, e.ws, e.hostID, nil)
	if err != nil {
		t.Fatalf("open ssh reconcile: %v", err)
	}
	if len(openRes.OpenedCases) != 1 || openRes.OpenedCases[0].Kind != models.CaseKindSSH {
		t.Fatalf("opened ssh cases = %+v", openRes.OpenedCases)
	}
	caseID := openRes.OpenedCases[0].ID
	c, err := e.store.GetCase(e.ctx, e.ws, caseID)
	if err != nil {
		t.Fatalf("get ssh case: %v", err)
	}
	snap, err := e.store.GetLatestSnapshot(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get ssh snapshot: %v", err)
	}
	findings, err := e.store.ListFindings(e.ctx, e.ws, store.FindingFilter{HostID: e.hostID})
	if err != nil {
		t.Fatalf("list ssh findings: %v", err)
	}
	set, err := FreezePredicates(*c, findings, snap, nil)
	if err != nil {
		t.Fatalf("freeze ssh predicates: %v", err)
	}
	if len(set.Predicates) != 1 || set.Predicates[0].SSH == nil || set.Predicates[0].SSH.Directive != "permit_root_login" {
		t.Fatalf("unexpected ssh predicate set: %+v", set)
	}
	predJSON, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal ssh predicates: %v", err)
	}
	host, err := e.store.GetHost(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get host before ssh deploy: %v", err)
	}
	state, err := e.store.GetHostCaseState(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get host state before ssh deploy: %v", err)
	}
	epoch, err := GenerateEvidenceEpoch()
	if err != nil {
		t.Fatalf("generate ssh epoch: %v", err)
	}
	e.deployAt = e.baseTime.Add(2 * time.Minute)
	e.epoch = epoch
	e.now = e.deployAt
	reqHash := sha256.Sum256([]byte("deploy-request-ssh"))
	revision := host.Revision
	predicateVersion := CurrentPredicateVersion
	change := models.CaseChange{
		IdempotencyKey:     "idem-deploy-ssh",
		RequestHash:        reqHash[:],
		Kind:               models.CaseChangeKindDeployment,
		RepositoryRef:      "github.com/acme/app",
		ChangeRef:          "refs/heads/main",
		CommitDigest:       "sha1:" + strings.Repeat("e", 40),
		Phase:              models.CaseChangePhaseDeployed,
		ActorKind:          "user",
		ActorID:            "alice",
		DeploymentRevision: &revision,
		BaselineSnapshotID: snap.ID,
		BaselineMemberHash: append([]byte(nil), c.MemberHash...),
		PredicateVersion:   &predicateVersion,
		PredicatesJSON:     string(predJSON),
	}
	changeRes, err := e.store.RecordCaseChange(e.ctx, store.RecordCaseChangeParams{
		WorkspaceID:            e.ws,
		CaseID:                 caseID,
		ExpectedCaseVersion:    c.Version,
		ExpectedCaseGeneration: state.CaseGeneration,
		Change:                 change,
		NewEvidenceEpoch:       epoch,
		NowMs:                  e.deployAt.UnixMilli(),
	})
	if err != nil {
		t.Fatalf("record deployed ssh change: %v", err)
	}
	if changeRes.Case.State != models.CaseStateDeployed || changeRes.EvidenceEpoch != epoch {
		t.Fatalf("deployed ssh change result = %+v", changeRes)
	}
	return caseID
}

func containerImageID() string {
	return "sha256:" + strings.Repeat("c", 64)
}

func containerFinding(fingerprint, cve, imageID string) models.Finding {
	return models.Finding{
		Fingerprint: fingerprint,
		RuleID:      analyzer.RuleCVEPackage,
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Title:       "Container OpenSSL vulnerable package",
		Evidence: map[string]any{
			"package":       "openssl",
			"ecosystem":     "debian",
			"arch":          "amd64",
			"fixed_version": "3.0.0",
			"version":       "1.0.0",
			"image_id":      imageID,
		},
		CVEIDs: []string{cve},
	}
}

func (e *reconcilerTestEnv) containerCollectors() map[string]CollectorObservation {
	started := e.deployAt.Add(30 * time.Second)
	collected := started.Add(10 * time.Second)
	obs := CollectorObservation{
		Present:         true,
		Status:          models.CollectorStatusComplete,
		Authoritative:   true,
		StartedAt:       started,
		CollectedAt:     collected,
		CoverageVersion: 1,
	}
	return map[string]CollectorObservation{
		"container_packages": obs,
		"docker":             obs,
	}
}

func (e *reconcilerTestEnv) ingestContainerSnapshot(snapID, imageID, version string, findings []models.Finding) {
	e.t.Helper()
	host, err := e.store.GetHost(e.ctx, e.ws, e.hostID)
	if err != nil {
		e.t.Fatalf("get host: %v", err)
	}
	collectedAt := e.now.Add(-5 * time.Second)
	collectorReports := map[string]models.CollectorReport{
		"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: collectedAt},
		"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: collectedAt},
	}
	var evidenceMeta *models.SnapshotEvidenceMeta
	if e.epoch != "" {
		durable := e.containerCollectors()
		collectorReports = make(map[string]models.CollectorReport, len(durable))
		for name, obs := range durable {
			if obs.Present {
				collectorReports[name] = rawReportFromObservation(obs)
			}
		}
		collectorsJSON := "{}"
		if raw, marshalErr := json.Marshal(durable); marshalErr == nil {
			collectorsJSON = string(raw)
		}
		evidenceMeta = &models.SnapshotEvidenceMeta{
			WorkspaceID:        e.ws,
			SnapshotID:         snapID,
			HostID:             e.hostID,
			EvidenceEpoch:      e.epoch,
			CollectorsJSON:     collectorsJSON,
			OSVOutcomeRecorded: true,
			CollectedAtPresent: true,
			CreatedMs:          e.now.UnixMilli(),
		}
	}
	snap := models.Snapshot{
		ID:          snapID,
		WorkspaceID: e.ws,
		HostID:      e.hostID,
		CollectedAt: collectedAt,
		CreatedAt:   e.now,
		Facts: models.SnapshotFacts{
			ContainerPackages: []models.ContainerPackageInfo{{
				ContainerID:   "ctr_1",
				ContainerName: "web",
				Image:         imageID,
				Name:          "openssl",
				Version:       version,
				Arch:          "amd64",
				Ecosystem:     "debian",
				Manager:       "dpkg",
			}},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID:      "ctr_1",
					Name:    "web",
					Image:   "debian:bookworm",
					ImageID: imageID,
					State:   "running",
				}},
			},
			CollectorReports: collectorReports,
		},
	}
	updated, _, err := e.store.AcceptSnapshotWithEvidenceAtomic(e.ctx, e.ws, *host, snap, nil, nil, evidenceMeta, false, "", 0)
	if err != nil {
		e.t.Fatalf("accept container snapshot %s: %v", snapID, err)
	}
	if evidenceMeta != nil {
		if _, _, err := e.store.CommitHostAnalysisWithEvidence(e.ctx, e.ws, e.hostID, updated.Revision, models.OriginSnapshot, snapID, false, true, findings, nil, e.now); err != nil {
			e.t.Fatalf("commit container analysis %s: %v", snapID, err)
		}
	} else if _, _, err := e.store.CommitHostAnalysisWithOrigin(e.ctx, e.ws, e.hostID, updated.Revision, models.OriginSnapshot, snapID, findings, nil, e.now); err != nil {
		e.t.Fatalf("commit container analysis %s: %v", snapID, err)
	}
}

type deployedFixture struct {
	caseID             string
	change             *store.RecordCaseChangeResult
	deploymentRevision int64
	baselineMemberHash []byte
}

func (e *reconcilerTestEnv) openAndDeploy(t *testing.T, rec *Reconciler) *deployedFixture {
	t.Helper()
	e.now = e.baseTime
	e.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
	e.now = e.baseTime.Add(time.Minute)
	openRes, err := rec.ReconcileHost(e.ctx, e.ws, e.hostID, nil)
	if err != nil {
		t.Fatalf("open reconcile: %v", err)
	}
	if len(openRes.OpenedCases) != 1 {
		t.Fatalf("opened cases = %d, want 1", len(openRes.OpenedCases))
	}
	caseID := openRes.OpenedCases[0].ID
	c, err := e.store.GetCase(e.ctx, e.ws, caseID)
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	snap, err := e.store.GetLatestSnapshot(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get latest snapshot: %v", err)
	}
	findings, err := e.store.ListFindings(e.ctx, e.ws, store.FindingFilter{HostID: e.hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	set, err := FreezePredicates(*c, findings, snap, nil)
	if err != nil {
		t.Fatalf("freeze predicates: %v", err)
	}
	if len(set.Predicates) != 1 || len(set.Predicates[0].Package) != 1 ||
		set.Predicates[0].Package[0].RequiredFixedVersion != "3.0.0" {
		t.Fatalf("unexpected frozen predicate set: %+v", set)
	}
	predJSON, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal predicates: %v", err)
	}
	host, err := e.store.GetHost(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get host before deploy: %v", err)
	}
	state, err := e.store.GetHostCaseState(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get host state before deploy: %v", err)
	}
	epoch, err := GenerateEvidenceEpoch()
	if err != nil {
		t.Fatalf("generate evidence epoch: %v", err)
	}
	if !strings.HasPrefix(epoch, "ep_") || len(epoch) != len("ep_")+32 {
		t.Fatalf("unexpected evidence epoch format %q", epoch)
	}
	e.deployAt = e.baseTime.Add(2 * time.Minute)
	e.epoch = epoch
	e.now = e.deployAt
	reqHash := sha256.Sum256([]byte("deploy-request-1"))
	revision := host.Revision
	predicateVersion := CurrentPredicateVersion
	change := models.CaseChange{
		IdempotencyKey:     "idem-deploy-1",
		RequestHash:        reqHash[:],
		Kind:               models.CaseChangeKindDeployment,
		RepositoryRef:      "github.com/acme/app",
		ChangeRef:          "refs/heads/main",
		CommitDigest:       "sha1:" + strings.Repeat("a", 40),
		Phase:              models.CaseChangePhaseDeployed,
		ActorKind:          "user",
		ActorID:            "alice",
		DeploymentRevision: &revision,
		BaselineSnapshotID: snap.ID,
		BaselineMemberHash: append([]byte(nil), c.MemberHash...),
		PredicateVersion:   &predicateVersion,
		PredicatesJSON:     string(predJSON),
	}
	changeRes, err := e.store.RecordCaseChange(e.ctx, store.RecordCaseChangeParams{
		WorkspaceID:            e.ws,
		CaseID:                 caseID,
		ExpectedCaseVersion:    c.Version,
		ExpectedCaseGeneration: state.CaseGeneration,
		Change:                 change,
		NewEvidenceEpoch:       epoch,
		NowMs:                  e.deployAt.UnixMilli(),
	})
	if err != nil {
		t.Fatalf("record deployed change: %v", err)
	}
	if changeRes.Case.State != models.CaseStateDeployed || changeRes.EvidenceEpoch != epoch {
		t.Fatalf("deployed change result = %+v", changeRes)
	}
	return &deployedFixture{
		caseID:             caseID,
		change:             changeRes,
		deploymentRevision: revision,
		baselineMemberHash: append([]byte(nil), c.MemberHash...),
	}
}

func assertVerificationBlocked(t *testing.T, env *reconcilerTestEnv, res *ReconcileHostResult, caseID, wantReason string) {
	t.Helper()
	if len(res.VerifiedCases) != 0 || len(res.Proofs) != 0 {
		t.Fatalf("unexpected verified output: verified=%d proofs=%d", len(res.VerifiedCases), len(res.Proofs))
	}
	if len(res.BlockedCases) != 1 {
		t.Fatalf("blocked cases = %d, want 1", len(res.BlockedCases))
	}
	blocked := res.BlockedCases[0]
	if blocked.ID != caseID || blocked.State != models.CaseStateVerificationBlocked || blocked.BlockedReason != wantReason {
		t.Fatalf("blocked case = %+v, want state verification_blocked reason %q", blocked, wantReason)
	}
	got, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get blocked case: %v", err)
	}
	if got.State != models.CaseStateVerificationBlocked || got.BlockedReason != wantReason || got.ClosedMs != nil {
		t.Fatalf("persisted blocked case = %+v", got)
	}
	proofs, err := env.store.ListCaseProofs(env.ctx, env.ws, caseID)
	if err != nil || len(proofs) != 0 {
		t.Fatalf("proofs after blocked verification = %d, %v", len(proofs), err)
	}
	chain, err := env.store.GetGovernanceChainSnapshot(env.ctx, env.ws)
	if err != nil || chain.HeadSeq != 0 {
		t.Fatalf("governance chain after blocked verification = %+v, %v", chain, err)
	}
}

func TestReconcilerVerifiedRemediationLoop(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	var openedCalls int
	var verifiedCalls int
	var verifiedProof models.CaseProof
	var blockedCalls int
	var outboxWakeCalls int
	var outboxBuilt bool
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.FreshObservation = env.freshPackagesObservation
		o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
			openedCalls++
			if workspaceID != env.ws || host.ID != env.hostID || c.ID == "" || len(findings) != 1 {
				t.Fatalf("unexpected OnCaseOpened args: ws=%s host=%s case=%+v findings=%d", workspaceID, host.ID, c, len(findings))
			}
			if stored, err := env.store.GetCase(ctx, workspaceID, c.ID); err != nil || stored.ID != c.ID {
				t.Fatalf("opened case not committed before callback: %+v, %v", stored, err)
			}
		}
		o.OnCaseVerified = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, p models.CaseProof) {
			verifiedCalls++
			verifiedProof = p
		}
		o.OnCaseBlocked = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, reason string) {
			blockedCalls++
		}
		o.OnOutboxWake = func() { outboxWakeCalls++ }
		o.BuildResolveOutbox = func(workspaceID string, host models.Host, c models.Case, now time.Time) []models.DeliveryOutboxItem {
			outboxBuilt = true
			return []models.DeliveryOutboxItem{{
				ID:          "dlv_case_resolved",
				WorkspaceID: workspaceID,
				Kind:        models.DeliveryKindCaseWebhook,
				DedupeKey:   "case:verified:" + c.ID,
				PayloadJSON: `{"case_id":"` + c.ID + `","action":"resolve"}`,
			}}
		}
	})
	if !rec.HasSigningKey() || rec.SigningPublicKey() == nil || rec.SigningKeyID() != env.keyID {
		t.Fatalf("signing accessors = has=%v pub=%v keyID=%q", rec.HasSigningKey(), rec.SigningPublicKey(), rec.SigningKeyID())
	}
	fixture := env.openAndDeploy(t, rec)
	if openedCalls != 1 {
		t.Fatalf("opened callbacks = %d, want 1", openedCalls)
	}

	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("verify reconcile: %v", err)
	}
	if len(res.VerifiedCases) != 1 || len(res.BlockedCases) != 0 || len(res.Proofs) != 1 || len(res.UpdatedCases) != 0 {
		t.Fatalf("verified reconcile result = %+v", res)
	}
	if res.VerifiedCases[0].ID != fixture.caseID || res.VerifiedCases[0].State != models.CaseStateVerified {
		t.Fatalf("verified case = %+v", res.VerifiedCases[0])
	}
	if verifiedCalls != 1 || blockedCalls != 0 || verifiedProof.ID != res.Proofs[0].ID {
		t.Fatalf("callbacks verified=%d blocked=%d proofID=%q resProofID=%q", verifiedCalls, blockedCalls, verifiedProof.ID, res.Proofs[0].ID)
	}
	if outboxWakeCalls == 0 || !outboxBuilt {
		t.Fatalf("outbox wake=%d built=%v, want both used", outboxWakeCalls, outboxBuilt)
	}

	storedCase, err := env.store.GetCase(env.ctx, env.ws, fixture.caseID)
	if err != nil {
		t.Fatalf("get verified case: %v", err)
	}
	if storedCase.State != models.CaseStateVerified || storedCase.ResolutionKind != models.CaseResolutionVerified || storedCase.ClosedMs != nil {
		t.Fatalf("stored verified case = %+v", storedCase)
	}
	activeFindings, err := env.store.ListCaseFindings(env.ctx, env.ws, fixture.caseID, true)
	if err != nil || len(activeFindings) != 0 {
		t.Fatalf("active findings after verification = %d, %v", len(activeFindings), err)
	}
	allFindings, err := env.store.ListCaseFindings(env.ctx, env.ws, fixture.caseID, false)
	if err != nil || len(allFindings) != 1 || allFindings[0].Active {
		t.Fatalf("historical findings after verification = %+v, %v", allFindings, err)
	}

	proofs, err := env.store.ListCaseProofs(env.ctx, env.ws, fixture.caseID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("case proofs = %+v, %v", proofs, err)
	}
	p := proofs[0]
	if p.ChangeID != fixture.change.Change.ID || p.SnapshotID != "snap_patched" || p.SigningKeyID != env.keyID {
		t.Fatalf("proof metadata = %+v", p)
	}
	if !bytes.Equal(p.MemberHash, fixture.baselineMemberHash) || p.VerifierVersion != version.Version {
		t.Fatalf("proof binding = %+v", p)
	}
	if p.GovernanceSeq < 1 || p.GovernanceEventID == "" || len(p.GovernanceEntryHash) != 32 {
		t.Fatalf("proof governance binding = %+v", p)
	}
	entry, err := env.store.GetGovernanceChainEntryByEventID(env.ctx, env.ws, p.GovernanceEventID)
	if err != nil {
		t.Fatalf("governance entry: %v", err)
	}
	if entry.Seq != p.GovernanceSeq || !bytes.Equal(entry.EntryHash, p.GovernanceEntryHash) {
		t.Fatalf("governance entry = %+v, proof seq=%d hash=%x", entry, p.GovernanceSeq, p.GovernanceEntryHash)
	}

	payload, payloadHash, err := proof.Verify([]byte(p.PayloadJSON), p.SignatureDER, env.pub)
	if err != nil {
		t.Fatalf("offline proof verify: %v", err)
	}
	if !bytes.Equal(payloadHash[:], p.PayloadHash) {
		t.Fatalf("payload hash mismatch: computed=%x stored=%x", payloadHash, p.PayloadHash)
	}
	if payload.WorkspaceID != env.ws || payload.CaseID != fixture.caseID || payload.ChangeID != fixture.change.Change.ID ||
		payload.HostID != env.hostID || payload.SnapshotID != "snap_patched" {
		t.Fatalf("proof payload identity = %+v", payload)
	}
	if payload.HostRevision <= fixture.deploymentRevision {
		t.Fatalf("proof host revision = %d, want > %d", payload.HostRevision, fixture.deploymentRevision)
	}
	if payload.MemberHash != "sha256:"+hex.EncodeToString(fixture.baselineMemberHash) ||
		payload.EvidenceHash != "sha256:"+p.EvidenceHashHex {
		t.Fatalf("proof payload hashes = %+v", payload)
	}
	if payload.PredicateVersion != CurrentPredicateVersion || payload.VerifierVersion != version.Version ||
		payload.ObservedAtMs <= 0 || payload.VerifiedAtMs <= 0 || payload.Result != "passed" ||
		payload.GovernanceEventID != p.GovernanceEventID {
		t.Fatalf("proof payload metadata = %+v", payload)
	}
	if len(payload.Predicates) != 1 || payload.Predicates[0].Status != "passed" || payload.Predicates[0].Family != string(models.CaseKindPackage) {
		t.Fatalf("proof payload predicates = %+v", payload.Predicates)
	}
	wantObservedMs := env.baseTime.Add(2*time.Minute + 40*time.Second).UnixMilli()
	if p.ObservedMs != wantObservedMs || payload.ObservedAtMs != wantObservedMs || p.ObservedMs == env.now.UnixMilli() {
		t.Fatalf("proof observed_ms = %d payload = %d want %d (now=%d)", p.ObservedMs, payload.ObservedAtMs, wantObservedMs, env.now.UnixMilli())
	}
	verifyRes, err := env.audit.Verify(env.ctx, env.ws, audit.VerifyOptions{})
	if err != nil {
		t.Fatalf("verify governance chain: %v", err)
	}
	if !verifyRes.Valid || verifyRes.Status != models.AuditVerifyStatusValid || len(verifyRes.Issues) != 0 ||
		verifyRes.HeadSeq != entry.Seq || verifyRes.VerifiedCount != 1 {
		t.Fatalf("governance chain verify = %+v", verifyRes)
	}

	findingsAfter, err := env.store.ListFindings(env.ctx, env.ws, store.FindingFilter{HostID: env.hostID})
	if err != nil {
		t.Fatalf("list findings after verification: %v", err)
	}
	var verifiedFinding models.Finding
	for _, f := range findingsAfter {
		if f.Fingerprint == "fp-openssl-vuln" {
			verifiedFinding = f
		}
	}
	if verifiedFinding.ID == "" {
		t.Fatalf("verified finding missing: %+v", findingsAfter)
	}
	var closure []models.CaseProofClosureFinding
	if err := json.Unmarshal([]byte(p.ClosureFindingsJSON), &closure); err != nil {
		t.Fatalf("decode closure findings %q: %v", p.ClosureFindingsJSON, err)
	}
	if len(closure) != 1 {
		t.Fatalf("closure findings = %+v, want 1", closure)
	}
	cf := closure[0]
	if cf.FindingID != verifiedFinding.ID || cf.Fingerprint != "fp-openssl-vuln" || cf.RuleID != analyzer.RuleCVEPackage ||
		cf.Category != models.CategoryCVE || cf.Title != "OpenSSL vulnerable package" || cf.Severity != models.SeverityHigh ||
		len(cf.CVEs) != 1 || cf.CVEs[0] != "CVE-2026-0001" || !cf.FirstSeenAt.Equal(verifiedFinding.FirstSeenAt) ||
		cf.HostID != env.hostID || cf.Hostname != "reconcile-host" {
		t.Fatalf("closure finding = %+v, finding=%+v", cf, verifiedFinding)
	}
}

func TestReconcilerMissingSigningKeyBlocks(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	var blockedReasons []string
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.ProofSigningKey = nil
		o.FreshObservation = env.freshPackagesObservation
		o.OnCaseBlocked = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, reason string) {
			blockedReasons = append(blockedReasons, reason)
		}
	})
	if rec.HasSigningKey() || rec.SigningPublicKey() != nil || rec.SigningKeyID() != "" {
		t.Fatalf("missing key accessors = has=%v pub=%v keyID=%q", rec.HasSigningKey(), rec.SigningPublicKey(), rec.SigningKeyID())
	}
	fixture := env.openAndDeploy(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("reconcile without signing key: %v", err)
	}
	assertVerificationBlocked(t, env, res, fixture.caseID, "signing_unavailable")
	if len(blockedReasons) != 1 || blockedReasons[0] != "signing_unavailable" {
		t.Fatalf("blocked callbacks = %v", blockedReasons)
	}
}

func TestReconcilerBlocksPredeploymentAndEpochMismatch(t *testing.T) {
	t.Parallel()
	t.Run("mismatched evidence epoch", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		rec := env.newReconciler(func(o *ReconcilerOptions) {
			o.FreshObservation = func(ctx context.Context, workspaceID, hostID, snapshotID string) (map[string]CollectorObservation, string, bool) {
				return env.packagesCollectors(), "ep_wrong", false
			}
		})
		fixture := env.openAndDeploy(t, rec)
		env.now = env.baseTime.Add(3 * time.Minute)
		env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
		env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
		res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("reconcile mismatched epoch: %v", err)
		}
		assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
	})

	for _, mode := range []string{"predeployment_revision", "missing metadata", "port namespace", "tls trust"} {
		t.Run(mode, func(t *testing.T) {
			env := newReconcilerTestEnv(t)
			rec := env.newReconciler(func(o *ReconcilerOptions) {
				o.FreshObservation = env.freshPackagesObservation
			})
			fixture := env.openAndDeploy(t, rec)
			env.now = env.baseTime.Add(3 * time.Minute)
			env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
			env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
			host, err := env.store.GetHost(env.ctx, env.ws, env.hostID)
			if err != nil {
				t.Fatalf("get host: %v", err)
			}
			state, err := env.store.GetHostCaseState(env.ctx, env.ws, env.hostID)
			if err != nil {
				t.Fatalf("get host state: %v", err)
			}
			snap, err := env.store.GetLatestSnapshot(env.ctx, env.ws, env.hostID)
			if err != nil {
				t.Fatalf("get latest snapshot: %v", err)
			}
			obs := ObservationFromSnapshot(models.OriginSnapshot, *host, *state, *snap, env.packagesCollectors(), fixture.change.EvidenceEpoch, false, true)
			obs.CollectedAtPresent = true
			obs.OSVOutcomeRecorded = true
			obs.Collectors = env.packagesCollectors()
			reason := "non_snapshot_origin"
			switch mode {
			case "predeployment_revision":
				reason = mode
				obs.HostRevision = fixture.deploymentRevision
			case "missing metadata":
				rec.store = &evidenceMetaOverrideStore{Store: env.store, override: func(string, string, *models.SnapshotEvidenceMeta) (*models.SnapshotEvidenceMeta, error) {
					return nil, nil
				}}
			default:
				c := obs.Collectors["packages"]
				complete := true
				if mode == "port namespace" {
					c.PortNamespaceCoverage = &complete
				} else {
					c.TLSTrustComplete = &complete
				}
				obs.Collectors["packages"] = c
			}
			res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, &obs)
			if err != nil {
				t.Fatalf("reconcile explicit observation: %v", err)
			}
			assertVerificationBlocked(t, env, res, fixture.caseID, reason)
		})
	}
}

func TestReconcilerMembershipChangedBlocks(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.FreshObservation = env.freshPackagesObservation
	})
	fixture := env.openAndDeploy(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_new_finding", opensslPackages("3.0.1"), []models.Finding{opensslFinding("fp-openssl-new", "CVE-2026-0002")})
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("reconcile membership drift: %v", err)
	}
	if len(res.UpdatedCases) != 1 || res.UpdatedCases[0].ID != fixture.caseID {
		t.Fatalf("updated cases = %+v", res.UpdatedCases)
	}
	assertVerificationBlocked(t, env, res, fixture.caseID, "membership_changed")
	stored, err := env.store.GetCase(env.ctx, env.ws, fixture.caseID)
	if err != nil {
		t.Fatalf("get drifted case: %v", err)
	}
	if bytes.Equal(stored.MemberHash, fixture.baselineMemberHash) {
		t.Fatalf("member hash did not drift: %x", stored.MemberHash)
	}
	active, err := env.store.ListCaseFindings(env.ctx, env.ws, fixture.caseID, true)
	if err != nil || len(active) != 1 || active[0].Fingerprint != "fp-openssl-new" {
		t.Fatalf("active findings after drift = %+v, %v", active, err)
	}
}

func TestReconcilerEpisodeReopensAfterManualClose(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler()
	env.now = env.baseTime
	env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	if len(first.OpenedCases) != 1 || first.OpenedCases[0].Episode != 1 {
		t.Fatalf("first opened = %+v", first.OpenedCases)
	}
	firstCase := first.OpenedCases[0]
	closed, err := env.store.ResolveCaseManual(env.ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID:         env.ws,
		CaseID:              firstCase.ID,
		ExpectedCaseVersion: firstCase.Version,
		Actor:               "alice",
		Reason:              "manual close",
		ResolutionKind:      models.CaseResolutionManual,
		NowMs:               env.now.UnixMilli() + 1,
	})
	if err != nil {
		t.Fatalf("manual resolve: %v", err)
	}
	if closed.State != models.CaseStateClosed || closed.ClosedMs == nil {
		t.Fatalf("closed case = %+v", closed)
	}

	env.now = env.baseTime.Add(2 * time.Minute)
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if len(second.OpenedCases) != 1 {
		t.Fatalf("second opened cases = %+v", second.OpenedCases)
	}
	reopened := second.OpenedCases[0]
	if reopened.ID == firstCase.ID || reopened.Episode != 2 || reopened.State != models.CaseStateOpen {
		t.Fatalf("reopened case = %+v, first ID=%s", reopened, firstCase.ID)
	}
	items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("case opened outbox = %+v, %v", items, err)
	}
	for _, item := range items {
		var payload CaseOpenedOutboxPayload
		if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Reopened != (payload.CaseID == reopened.ID) {
			t.Fatalf("unexpected reopened flag: %+v", payload)
		}
	}
	old, err := env.store.GetCase(env.ctx, env.ws, firstCase.ID)
	if err != nil || old.Episode != 1 || old.ClosedMs == nil || old.State != models.CaseStateClosed {
		t.Fatalf("old case changed = %+v, %v", old, err)
	}
	all, err := env.store.ListHostCases(env.ctx, env.ws, env.hostID, true)
	if err != nil || len(all) != 2 {
		t.Fatalf("host cases = %+v, %v", all, err)
	}
}

func TestReconcilerReopensExpiredAcceptedRisk(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler()
	env.now = env.baseTime
	env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	if len(first.OpenedCases) != 1 {
		t.Fatalf("opened cases = %+v", first.OpenedCases)
	}
	firstCase := first.OpenedCases[0]
	until := env.now.Add(10 * time.Minute).UnixMilli()
	if _, err := env.store.AcceptCaseRisk(env.ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID:         env.ws,
		CaseID:              firstCase.ID,
		ExpectedCaseVersion: firstCase.Version,
		Actor:               "alice",
		Reason:              "temporary exposure",
		AcceptedUntilMs:     &until,
		NowMs:               env.now.UnixMilli(),
	}); err != nil {
		t.Fatalf("seed accepted risk case: %v", err)
	}
	accepted, err := env.store.GetCase(env.ctx, env.ws, firstCase.ID)
	if err != nil {
		t.Fatalf("get accepted risk case: %v", err)
	}
	if accepted.State != models.CaseStateAcceptedRisk {
		t.Fatalf("accepted case = %+v", accepted)
	}

	env.now = time.UnixMilli(until + 1).UTC()
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("expired risk reconcile: %v", err)
	}
	if len(second.OpenedCases) != 0 || len(second.BlockedCases) != 0 || len(second.VerifiedCases) != 0 {
		t.Fatalf("unexpected expired risk result = %+v", second)
	}
	if len(second.UpdatedCases) != 1 || second.UpdatedCases[0].ID != firstCase.ID || second.UpdatedCases[0].State != models.CaseStateOpen {
		t.Fatalf("updated expired case = %+v", second.UpdatedCases)
	}
	got, err := env.store.GetCase(env.ctx, env.ws, firstCase.ID)
	if err != nil {
		t.Fatalf("get reopened case: %v", err)
	}
	if got.State != models.CaseStateOpen {
		t.Fatalf("reopened case state = %q, want open", got.State)
	}
	if got.AcceptedUntilMs != nil && *got.AcceptedUntilMs > env.now.UnixMilli() {
		t.Fatalf("accepted_until_ms still in the future: %d > %d", *got.AcceptedUntilMs, env.now.UnixMilli())
	}
}

func TestReconcilerDurableSnapshotEvidenceMetaVerification(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler()
	fixture := env.openAndDeploy(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("verify reconcile using durable meta: %v", err)
	}
	if len(res.VerifiedCases) != 1 || res.VerifiedCases[0].ID != fixture.caseID || len(res.Proofs) != 1 {
		t.Fatalf("durable meta verified result = %+v", res)
	}
}

func TestReconcilerVerifiedRecurrenceRetiresOldEpisode(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	var openedCalls int
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.FreshObservation = env.freshPackagesObservation
		o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
			openedCalls++
		}
	})
	fixture := env.openAndDeploy(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	verifyRes, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("verify reconcile: %v", err)
	}
	if len(verifyRes.VerifiedCases) != 1 || verifyRes.VerifiedCases[0].ID != fixture.caseID {
		t.Fatalf("verified result = %+v", verifyRes)
	}

	env.now = env.baseTime.Add(4 * time.Minute)
	env.ingestSnapshot("snap_recur", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
	env.now = env.baseTime.Add(4*time.Minute + 10*time.Second)
	recurRes, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("recurrence reconcile: %v", err)
	}
	if len(recurRes.OpenedCases) != 1 {
		t.Fatalf("recurrence opened cases = %+v", recurRes.OpenedCases)
	}
	next := recurRes.OpenedCases[0]
	if next.ID == fixture.caseID || next.Episode != 2 || next.State != models.CaseStateOpen {
		t.Fatalf("recurrence next case = %+v, old ID=%s", next, fixture.caseID)
	}
	if len(recurRes.VerifiedCases) != 0 || len(recurRes.BlockedCases) != 0 || openedCalls != 2 {
		t.Fatalf("recurrence result = %+v openedCalls=%d", recurRes, openedCalls)
	}
	old, err := env.store.GetCase(env.ctx, env.ws, fixture.caseID)
	if err != nil {
		t.Fatalf("get retired verified case: %v", err)
	}
	if old.State != models.CaseStateClosed || old.ResolutionKind != models.CaseResolutionVerified || old.ClosedMs == nil {
		t.Fatalf("retired verified case = %+v", old)
	}
	proofs, err := env.store.ListCaseProofs(env.ctx, env.ws, fixture.caseID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("retired verified proofs = %+v, %v", proofs, err)
	}
	oldActive, err := env.store.ListCaseFindings(env.ctx, env.ws, fixture.caseID, true)
	if err != nil || len(oldActive) != 0 {
		t.Fatalf("retired verified active findings = %+v, %v", oldActive, err)
	}
	newActive, err := env.store.ListCaseFindings(env.ctx, env.ws, next.ID, true)
	if err != nil || len(newActive) != 1 || newActive[0].Fingerprint != "fp-openssl-vuln" {
		t.Fatalf("recurrence active findings = %+v, %v", newActive, err)
	}
}

func TestReconcilerAdvisoryCommitInvalidatesSnapshotVerification(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.FreshObservation = env.freshPackagesObservation
	})
	fixture := env.openAndDeploy(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
	host, err := env.store.GetHost(env.ctx, env.ws, env.hostID)
	if err != nil {
		t.Fatalf("get host before advisory commit: %v", err)
	}
	if _, _, err := env.store.CommitHostAnalysisWithOrigin(env.ctx, env.ws, env.hostID, host.Revision, models.OriginPolicy, "", nil, nil, env.now); err != nil {
		t.Fatalf("advisory commit: %v", err)
	}
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("reconcile after advisory commit: %v", err)
	}
	assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
}

func TestReconcilerMissingRawCollectorReportBlocksVerification(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.FreshObservation = env.freshPackagesObservation
	})
	fixture := env.openAndDeploy(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshotWithReports("snap_no_raw_report", opensslPackages("3.0.1"), nil, false)
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("reconcile with missing raw report: %v", err)
	}
	assertVerificationBlocked(t, env, res, fixture.caseID, "missing_collector_report")
}

type reconcileHookStore struct {
	store.Store
	hook func(ctx context.Context, update store.CaseReconcileHostUpdate) error
}

func (s *reconcileHookStore) ApplyHostCaseReconciliation(ctx context.Context, update store.CaseReconcileHostUpdate) error {
	if s.hook != nil {
		if err := s.hook(ctx, update); err != nil {
			return err
		}
	}
	return s.Store.ApplyHostCaseReconciliation(ctx, update)
}

type failHostsStore struct {
	store.Store
	fail map[string]bool
}

func (s *failHostsStore) GetHost(ctx context.Context, workspaceID, hostID string) (*models.Host, error) {
	if s.fail[hostID] {
		return nil, errors.New("injected persistent host failure")
	}
	return s.Store.GetHost(ctx, workspaceID, hostID)
}

func (e *reconcilerTestEnv) deployConcurrentChange(t *testing.T, caseID, suffix string) string {
	t.Helper()
	c, err := e.store.GetCase(e.ctx, e.ws, caseID)
	if err != nil {
		t.Fatalf("get case before concurrent deployment: %v", err)
	}
	host, err := e.store.GetHost(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get host before concurrent deployment: %v", err)
	}
	state, err := e.store.GetHostCaseState(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get host state before concurrent deployment: %v", err)
	}
	findings, err := e.store.ListFindings(e.ctx, e.ws, store.FindingFilter{HostID: e.hostID})
	if err != nil {
		t.Fatalf("list findings before concurrent deployment: %v", err)
	}
	snap, err := e.store.GetLatestSnapshot(e.ctx, e.ws, e.hostID)
	if err != nil {
		t.Fatalf("get snapshot before concurrent deployment: %v", err)
	}
	set, err := FreezePredicates(*c, findings, snap, nil)
	if err != nil {
		t.Fatalf("freeze concurrent predicates: %v", err)
	}
	predJSON, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal concurrent predicates: %v", err)
	}
	epoch, err := GenerateEvidenceEpoch()
	if err != nil {
		t.Fatalf("generate concurrent epoch: %v", err)
	}
	revision := host.Revision
	reqHash := sha256.Sum256([]byte("concurrent-deploy-" + suffix))
	predicateVersion := CurrentPredicateVersion
	change := models.CaseChange{
		IdempotencyKey:     "idem-concurrent-" + suffix,
		RequestHash:        reqHash[:],
		Kind:               models.CaseChangeKindDeployment,
		RepositoryRef:      "github.com/acme/app",
		ChangeRef:          "refs/heads/main",
		CommitDigest:       "sha1:" + strings.Repeat("b", 40),
		Phase:              models.CaseChangePhaseDeployed,
		ActorKind:          "user",
		ActorID:            "alice",
		DeploymentRevision: &revision,
		BaselineSnapshotID: snap.ID,
		BaselineMemberHash: append([]byte(nil), c.MemberHash...),
		PredicateVersion:   &predicateVersion,
		PredicatesJSON:     string(predJSON),
	}
	changeRes, err := e.store.RecordCaseChange(e.ctx, store.RecordCaseChangeParams{
		WorkspaceID:            e.ws,
		CaseID:                 caseID,
		ExpectedCaseVersion:    c.Version,
		ExpectedCaseGeneration: state.CaseGeneration,
		Change:                 change,
		NewEvidenceEpoch:       epoch,
		NowMs:                  e.now.UnixMilli(),
	})
	if err != nil {
		t.Fatalf("record concurrent deployed change: %v", err)
	}
	return changeRes.Change.ID
}

func TestReconcilerConcurrentDeploymentRetriesCleanly(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	hooked := &reconcileHookStore{Store: env.store}
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.Store = hooked
		o.FreshObservation = env.freshPackagesObservation
	})
	env.now = env.baseTime
	env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("open reconcile: %v", err)
	}
	if len(first.OpenedCases) != 1 {
		t.Fatalf("opened cases = %+v", first.OpenedCases)
	}
	caseID := first.OpenedCases[0].ID

	env.now = env.baseTime.Add(90 * time.Second)
	env.ingestSnapshot("snap_vuln_2", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
	state, err := env.store.GetHostCaseState(env.ctx, env.ws, env.hostID)
	if err != nil || !state.CasePending {
		t.Fatalf("host not pending before race: %+v, %v", state, err)
	}

	var deployedChangeID string
	hookCalls := 0
	pendingDuringRetry := false
	hooked.hook = func(ctx context.Context, update store.CaseReconcileHostUpdate) error {
		hookCalls++
		switch hookCalls {
		case 1:
			st, err := env.store.GetHostCaseState(ctx, env.ws, env.hostID)
			if err != nil {
				return err
			}
			if !st.CasePending {
				t.Fatalf("host pending before concurrent deployment = false")
			}
			deployedChangeID = env.deployConcurrentChange(t, caseID, "grouping")
		case 2:
			st, err := env.store.GetHostCaseState(ctx, env.ws, env.hostID)
			if err != nil {
				return err
			}
			pendingDuringRetry = st.CasePending
		}
		return nil
	}

	env.now = env.baseTime.Add(2 * time.Minute)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("reconcile with concurrent deployment: %v", err)
	}
	if hookCalls < 2 {
		t.Fatalf("hook calls = %d, want SQLite stale-version retry", hookCalls)
	}
	if !pendingDuringRetry {
		t.Fatalf("case_pending was cleared before retry completed")
	}
	if len(res.OpenedCases) != 0 {
		t.Fatalf("retry reopened cases = %+v", res.OpenedCases)
	}
	got, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get retried case: %v", err)
	}
	if got.ActiveChangeID != deployedChangeID {
		t.Fatalf("retried case active change = %q, want %q", got.ActiveChangeID, deployedChangeID)
	}
	if got.State == models.CaseStateOpen {
		t.Fatalf("concurrent deployment was reverted to open: %+v", got)
	}
	if got.State != models.CaseStateVerificationBlocked {
		t.Fatalf("retried case state = %q, want verification_blocked", got.State)
	}
	change, err := env.store.GetCaseChange(env.ctx, env.ws, deployedChangeID)
	if err != nil || change.Phase != models.CaseChangePhaseDeployed {
		t.Fatalf("deployed change after retry = %+v, %v", change, err)
	}
	finalState, err := env.store.GetHostCaseState(env.ctx, env.ws, env.hostID)
	if err != nil || finalState.CasePending {
		t.Fatalf("host pending after completed reconciliation = %+v, %v", finalState, err)
	}
}

func TestReconcilerCaseOpenedOutboxOpenOnly(t *testing.T) {
	t.Parallel()
	t.Run("open findings emit durable outbox and callback", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		var openedCalls int
		var callbackFindings []models.Finding
		var callbackCase models.Case
		rec := env.newReconciler(func(o *ReconcilerOptions) {
			o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
				openedCalls++
				callbackFindings = append([]models.Finding(nil), findings...)
				callbackCase = c
			}
		})
		env.now = env.baseTime
		env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
		env.now = env.baseTime.Add(time.Minute)
		res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("open reconcile: %v", err)
		}
		if len(res.OpenedCases) != 1 {
			t.Fatalf("opened cases = %+v", res.OpenedCases)
		}
		caseID := res.OpenedCases[0].ID
		if openedCalls != 1 || len(callbackFindings) != 1 || callbackFindings[0].Status != models.FindingStatusOpen || callbackCase.ID != caseID {
			t.Fatalf("opened callback calls=%d findings=%+v case=%+v", openedCalls, callbackFindings, callbackCase)
		}
		items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
		if err != nil {
			t.Fatalf("claim case_opened outbox: %v", err)
		}
		if len(items) != 1 {
			t.Fatalf("case_opened outbox items = %+v, want 1", items)
		}
		item := items[0]
		if item.DedupeKey != "case_opened:"+caseID || item.PayloadJSON == "" {
			t.Fatalf("case_opened outbox item = %+v", item)
		}
		var payload CaseOpenedOutboxPayload
		if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
			t.Fatalf("decode case_opened payload: %v", err)
		}
		if payload.CaseID != caseID || payload.HostID != env.hostID || payload.Episode != 1 || payload.OpenSeverity != models.SeverityHigh {
			t.Fatalf("case_opened payload = %+v", payload)
		}
	})

	t.Run("suppressed findings are excluded from severity and notifications", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		if err := env.store.UpsertSuppression(env.ctx, models.Suppression{
			ID: "sup_fp", WorkspaceID: env.ws, HostID: env.hostID, Fingerprint: "fp-openssl-suppressed",
			Reason: "accepted", CreatedBy: "alice",
		}); err != nil {
			t.Fatalf("upsert suppression: %v", err)
		}
		var openedCalls int
		var callbackFindings []models.Finding
		var callbackCase models.Case
		rec := env.newReconciler(func(o *ReconcilerOptions) {
			o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
				openedCalls++
				callbackFindings = append([]models.Finding(nil), findings...)
				callbackCase = c
			}
		})
		suppressed := opensslFinding("fp-openssl-suppressed", "CVE-2026-0009")
		suppressed.Severity = models.SeverityCritical
		open := opensslFinding("fp-openssl-open", "CVE-2026-0001")
		open.Severity = models.SeverityLow
		env.now = env.baseTime
		env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{suppressed, open})
		env.now = env.baseTime.Add(time.Minute)
		res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("open reconcile with suppressed member: %v", err)
		}
		if len(res.OpenedCases) != 1 {
			t.Fatalf("opened cases = %+v", res.OpenedCases)
		}
		caseID := res.OpenedCases[0].ID
		if openedCalls != 1 || len(callbackFindings) != 1 || callbackFindings[0].Fingerprint != "fp-openssl-open" || callbackCase.Severity != models.SeverityLow {
			t.Fatalf("opened callback calls=%d findings=%+v caseSeverity=%q", openedCalls, callbackFindings, callbackCase.Severity)
		}
		items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
		if err != nil {
			t.Fatalf("claim case_opened outbox: %v", err)
		}
		if len(items) != 1 {
			t.Fatalf("case_opened outbox items = %+v, want 1", items)
		}
		var payload CaseOpenedOutboxPayload
		if err := json.Unmarshal([]byte(items[0].PayloadJSON), &payload); err != nil {
			t.Fatalf("decode case_opened payload: %v", err)
		}
		if payload.OpenSeverity != models.SeverityLow || payload.CaseID != caseID {
			t.Fatalf("case_opened payload severity = %+v, want low", payload)
		}
	})

	t.Run("suppressed-only case emits no outbox or callback", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		if err := env.store.UpsertSuppression(env.ctx, models.Suppression{
			ID: "sup_only", WorkspaceID: env.ws, HostID: env.hostID, Fingerprint: "fp-openssl-suppressed",
			Reason: "accepted", CreatedBy: "alice",
		}); err != nil {
			t.Fatalf("upsert suppression: %v", err)
		}
		var openedCalls int
		rec := env.newReconciler(func(o *ReconcilerOptions) {
			o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
				openedCalls++
			}
		})
		suppressed := opensslFinding("fp-openssl-suppressed", "CVE-2026-0009")
		suppressed.Severity = models.SeverityCritical
		env.now = env.baseTime
		env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{suppressed})
		env.now = env.baseTime.Add(time.Minute)
		res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("open reconcile suppressed-only: %v", err)
		}
		if len(res.OpenedCases) != 1 {
			t.Fatalf("opened cases = %+v", res.OpenedCases)
		}
		if openedCalls != 0 {
			t.Fatalf("opened callbacks = %d, want 0 for suppressed-only case", openedCalls)
		}
		items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
		if err != nil {
			t.Fatalf("claim case_opened outbox: %v", err)
		}
		if len(items) != 0 {
			t.Fatalf("case_opened outbox items for suppressed-only case = %+v, want 0", items)
		}
	})
}

func TestReconcilerInitiallySuppressedCaseEmitsCaseOpenedOnce(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	if err := env.store.UpsertSuppression(env.ctx, models.Suppression{
		ID: "sup_initial", WorkspaceID: env.ws, HostID: env.hostID, Fingerprint: "fp-openssl-suppressed",
		Reason: "accepted", CreatedBy: "alice",
	}); err != nil {
		t.Fatalf("upsert suppression: %v", err)
	}
	var openedCalls int
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
			openedCalls++
		}
	})
	suppressed := opensslFinding("fp-openssl-suppressed", "CVE-2026-0009")
	suppressed.Severity = models.SeverityCritical
	env.now = env.baseTime
	env.ingestSnapshot("snap_suppressed", opensslPackages("1.0.0"), []models.Finding{suppressed})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("suppressed reconcile: %v", err)
	}
	if len(first.OpenedCases) != 1 || openedCalls != 0 {
		t.Fatalf("suppressed opened cases=%+v calls=%d", first.OpenedCases, openedCalls)
	}
	caseID := first.OpenedCases[0].ID
	outboxTotal := func() int {
		stats, err := env.store.DeliveryOutboxStats(env.ctx, env.ws)
		if err != nil {
			t.Fatalf("delivery outbox stats: %v", err)
		}
		return stats.Pending + stats.Leased + stats.DeadLetter + stats.Delivered
	}
	if n := outboxTotal(); n != 0 {
		t.Fatalf("outbox items after suppressed-only reconcile = %d, want 0", n)
	}

	if err := env.store.DeleteSuppressionByFingerprint(env.ctx, env.ws, "fp-openssl-suppressed"); err != nil {
		t.Fatalf("delete suppression: %v", err)
	}
	env.now = env.baseTime.Add(2 * time.Minute)
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("post-suppression reconcile: %v", err)
	}
	if len(second.OpenedCases) != 0 || openedCalls != 1 {
		t.Fatalf("post-suppression opened cases=%+v calls=%d", second.OpenedCases, openedCalls)
	}
	items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil {
		t.Fatalf("claim case_opened outbox: %v", err)
	}
	if len(items) != 1 || items[0].DedupeKey != "case_opened:"+caseID {
		t.Fatalf("case_opened outbox items = %+v, want 1 for %s", items, caseID)
	}

	env.now = env.baseTime.Add(3 * time.Minute)
	third, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("repeat reconcile: %v", err)
	}
	if len(third.OpenedCases) != 0 || openedCalls != 1 {
		t.Fatalf("repeat opened cases=%+v calls=%d", third.OpenedCases, openedCalls)
	}
	if n := outboxTotal(); n != 1 {
		t.Fatalf("outbox items after repeat reconcile = %d, want 1", n)
	}
}

func TestReconcilerDurableMetaContradictionFailsClosedNonPackage(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"truncated collector", "contradictory epoch"} {
		t.Run(mode, func(t *testing.T) {
			env := newReconcilerTestEnv(t)
			rec := env.newReconciler(func(o *ReconcilerOptions) {
				o.FreshObservation = func(ctx context.Context, workspaceID, hostID, snapshotID string) (map[string]CollectorObservation, string, bool) {
					return env.sshCollectors(), env.epoch, false
				}
			})
			caseID := env.openAndDeploySSH(t, rec)
			env.now = env.baseTime.Add(3 * time.Minute)
			collectors := env.sshCollectors()
			if mode == "truncated collector" {
				ssh := collectors["ssh"]
				ssh.Truncated = true
				collectors["ssh"] = ssh
			}
			raw, err := json.Marshal(collectors)
			if err != nil {
				t.Fatalf("marshal durable collectors: %v", err)
			}
			meta := &models.SnapshotEvidenceMeta{
				WorkspaceID:        env.ws,
				SnapshotID:         "snap_ssh_patched",
				HostID:             env.hostID,
				EvidenceEpoch:      env.epoch,
				CollectorsJSON:     string(raw),
				OSVOutcomeRecorded: true,
				CollectedAtPresent: true,
				CreatedMs:          env.now.UnixMilli(),
			}
			if mode == "contradictory epoch" {
				meta.EvidenceEpoch = "ep_durable_stale"
			}
			env.ingestSSHSnapshot("snap_ssh_patched", "no", nil, meta)
			env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
			res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
			if err != nil {
				t.Fatalf("reconcile ssh with contradictory meta: %v", err)
			}
			assertVerificationBlocked(t, env, res, caseID, "non_snapshot_origin")
		})
	}
}

func TestReconcilerOpenNotifiedPreventsDuplicateOutboxAfterPrune(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	var openedCalls int
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
			openedCalls++
		}
	})
	env.now = env.baseTime
	env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	if len(first.OpenedCases) != 1 {
		t.Fatalf("opened cases = %+v", first.OpenedCases)
	}
	caseID := first.OpenedCases[0].ID
	opened, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get opened case: %v", err)
	}
	if !opened.OpenNotified || len(opened.DeliveryState) != 0 || opened.State != models.CaseStateOpen {
		t.Fatalf("opened case = %+v, want open_notified", opened)
	}
	items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("initial case_opened items = %+v, %v", items, err)
	}
	if err := env.store.MarkDeliverySucceeded(env.ctx, items[0].ID, env.now.Add(2*time.Second)); err != nil {
		t.Fatalf("mark case_opened delivered: %v", err)
	}
	if _, err := env.store.PruneDeliveryOutbox(env.ctx, env.now.Add(time.Hour)); err != nil {
		t.Fatalf("prune delivery outbox: %v", err)
	}
	stats, err := env.store.DeliveryOutboxStats(env.ctx, env.ws)
	if err != nil {
		t.Fatalf("outbox stats after prune: %v", err)
	}
	if stats.Pending+stats.Leased+stats.DeadLetter+stats.Delivered != 0 {
		t.Fatalf("outbox rows after prune = %+v, want 0", stats)
	}

	env.now = env.baseTime.Add(2 * time.Minute)
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("second reconcile after prune: %v", err)
	}
	if len(second.OpenedCases) != 0 || openedCalls != 1 {
		t.Fatalf("second opened cases=%+v calls=%d", second.OpenedCases, openedCalls)
	}
	got, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get case after prune reconcile: %v", err)
	}
	if !got.OpenNotified || got.State != models.CaseStateOpen {
		t.Fatalf("case after prune reconcile = %+v", got)
	}
	items, err = env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil {
		t.Fatalf("claim duplicate case_opened outbox: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("duplicate case_opened outbox items = %+v, want 0", items)
	}
	stats, err = env.store.DeliveryOutboxStats(env.ctx, env.ws)
	if err != nil {
		t.Fatalf("outbox stats after repeat reconcile: %v", err)
	}
	if stats.Pending+stats.Leased+stats.DeadLetter+stats.Delivered != 0 {
		t.Fatalf("outbox rows after repeat reconcile = %+v, want 0", stats)
	}
}

func TestReconcilerSeverityEscalationReenqueuesCaseOpened(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	var openedCalls int
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
			openedCalls++
		}
	})
	low := opensslFinding("fp-openssl-low", "CVE-2026-0001")
	low.Severity = models.SeverityLow
	env.now = env.baseTime
	env.ingestSnapshot("snap_low", opensslPackages("1.0.0"), []models.Finding{low})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	if len(first.OpenedCases) != 1 {
		t.Fatalf("opened cases = %+v", first.OpenedCases)
	}
	caseID := first.OpenedCases[0].ID
	opened, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get opened case: %v", err)
	}
	if !opened.OpenNotified || opened.OpenNotifiedSeverity != models.SeverityLow {
		t.Fatalf("opened case notified=%v severity=%q, want low", opened.OpenNotified, opened.OpenNotifiedSeverity)
	}
	items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 || items[0].DedupeKey != "case_opened:"+caseID {
		t.Fatalf("initial case_opened outbox = %+v, %v", items, err)
	}
	if err := env.store.MarkDeliverySucceeded(env.ctx, items[0].ID, env.now.Add(2*time.Second)); err != nil {
		t.Fatalf("mark initial case_opened delivered: %v", err)
	}
	if _, err := env.store.PruneDeliveryOutbox(env.ctx, env.now.Add(time.Hour)); err != nil {
		t.Fatalf("prune delivery outbox: %v", err)
	}

	env.now = env.baseTime.Add(2 * time.Minute)
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("repeat low reconcile: %v", err)
	}
	if len(second.OpenedCases) != 0 || openedCalls != 1 {
		t.Fatalf("repeat low opened=%+v calls=%d", second.OpenedCases, openedCalls)
	}
	items, err = env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("repeat low case_opened outbox = %+v, %v", items, err)
	}

	high := opensslFinding("fp-openssl-high", "CVE-2026-0002")
	env.now = env.baseTime.Add(2*time.Minute + 30*time.Second)
	env.ingestSnapshot("snap_high", opensslPackages("1.0.0"), []models.Finding{low, high})
	env.now = env.baseTime.Add(3 * time.Minute)
	third, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("severity escalation reconcile: %v", err)
	}
	if len(third.OpenedCases) != 0 || openedCalls != 2 {
		t.Fatalf("escalation opened=%+v calls=%d, want no new case and callback", third.OpenedCases, openedCalls)
	}
	items, err = env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("escalation case_opened outbox = %+v, %v", items, err)
	}
	if items[0].DedupeKey != "case_opened:"+caseID+":severity:high" {
		t.Fatalf("escalation dedupe key = %q", items[0].DedupeKey)
	}
	var payload CaseOpenedOutboxPayload
	if err := json.Unmarshal([]byte(items[0].PayloadJSON), &payload); err != nil {
		t.Fatalf("decode escalation payload: %v", err)
	}
	if payload.CaseID != caseID || payload.OpenSeverity != models.SeverityHigh {
		t.Fatalf("escalation payload = %+v", payload)
	}
	escalated, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get escalated case: %v", err)
	}
	if !escalated.OpenNotified || escalated.OpenNotifiedSeverity != models.SeverityHigh {
		t.Fatalf("escalated case notified=%v severity=%q, want high", escalated.OpenNotified, escalated.OpenNotifiedSeverity)
	}
}

func TestReconcilerPendingBatchReopensExpiredAcceptedRisk(t *testing.T) {
	t.Parallel()
	t.Run("with active findings", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		rec := env.newReconciler()
		env.now = env.baseTime
		env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
		env.now = env.baseTime.Add(time.Minute)
		first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("open reconcile: %v", err)
		}
		if len(first.OpenedCases) != 1 {
			t.Fatalf("opened cases = %+v", first.OpenedCases)
		}
		caseID := first.OpenedCases[0].ID
		until := env.now.Add(10 * time.Minute).UnixMilli()
		if _, err := env.store.AcceptCaseRisk(env.ctx, store.CaseLifecycleTransitionParams{
			WorkspaceID:         env.ws,
			CaseID:              caseID,
			ExpectedCaseVersion: first.OpenedCases[0].Version,
			Actor:               "alice",
			Reason:              "temporary exposure",
			AcceptedUntilMs:     &until,
			NowMs:               env.now.UnixMilli(),
		}); err != nil {
			t.Fatalf("accept risk: %v", err)
		}
		hostState, err := env.store.GetHostCaseState(env.ctx, env.ws, env.hostID)
		if err != nil || hostState.CasePending {
			t.Fatalf("host state after accept risk = %+v, %v", hostState, err)
		}
		env.now = time.UnixMilli(until - 1).UTC()
		count, err := rec.ReconcilePendingBatch(env.ctx, 10)
		if err != nil || count != 0 {
			t.Fatalf("batch before expiry = %d, %v; want 0", count, err)
		}
		env.now = time.UnixMilli(until).UTC()
		count, err = rec.ReconcilePendingBatch(env.ctx, 10)
		if err != nil || count != 1 {
			t.Fatalf("batch at expiry = %d, %v; want 1", count, err)
		}
		reopened, err := env.store.GetCase(env.ctx, env.ws, caseID)
		if err != nil || reopened.State != models.CaseStateOpen {
			t.Fatalf("reopened case = %+v, %v", reopened, err)
		}
		count, err = rec.ReconcilePendingBatch(env.ctx, 10)
		if err != nil || count != 0 {
			t.Fatalf("batch after expiry = %d, %v; want 0", count, err)
		}
	})

	t.Run("without active findings", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		rec := env.newReconciler()
		host, err := env.store.GetHost(env.ctx, env.ws, env.hostID)
		if err != nil {
			t.Fatalf("get host: %v", err)
		}
		hostState, err := env.store.GetHostCaseState(env.ctx, env.ws, env.hostID)
		if err != nil {
			t.Fatalf("get host state: %v", err)
		}
		until := env.baseTime.UnixMilli() - 1000
		caseKey := sha256.Sum256([]byte("case-risk-expiry-key"))
		memberHash := sha256.Sum256([]byte("case-risk-expiry-member"))
		c := models.Case{
			WorkspaceID:     env.ws,
			ID:              "case_risk_expiry_empty",
			HostID:          env.hostID,
			CaseKey:         caseKey[:],
			Episode:         1,
			Kind:            models.CaseKindFallback,
			Target:          models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: "fp-risk-expiry"},
			State:           models.CaseStateAcceptedRisk,
			Severity:        models.SeverityHigh,
			MemberHash:      memberHash[:],
			CreatedMs:       env.baseTime.UnixMilli(),
			UpdatedMs:       env.baseTime.UnixMilli(),
			LastSeenMs:      env.baseTime.UnixMilli(),
			AcceptedUntilMs: &until,
		}
		if err := env.store.ApplyHostCaseReconciliation(env.ctx, store.CaseReconcileHostUpdate{
			WorkspaceID:            env.ws,
			HostID:                 env.hostID,
			ExpectedCaseGeneration: hostState.CaseGeneration,
			ExpectedHostRevision:   host.Revision,
			ExpectedSnapshotID:     hostState.VerificationSnapshotID,
			NowMs:                  env.baseTime.UnixMilli(),
			UpsertCases:            []models.Case{c},
		}); err != nil {
			t.Fatalf("seed expired accepted risk case: %v", err)
		}
		hostState, err = env.store.GetHostCaseState(env.ctx, env.ws, env.hostID)
		if err != nil || hostState.CasePending {
			t.Fatalf("seeded host state = %+v, %v", hostState, err)
		}
		count, err := rec.ReconcilePendingBatch(env.ctx, 10)
		if err != nil || count != 1 {
			t.Fatalf("batch with expired empty accepted risk = %d, %v; want 1", count, err)
		}
		reopened, err := env.store.GetCase(env.ctx, env.ws, c.ID)
		if err != nil || reopened.State != models.CaseStateOpen || reopened.AcceptedUntilMs != nil || reopened.ActiveFindingCount != 0 {
			t.Fatalf("reopened empty accepted risk case = %+v, %v", reopened, err)
		}
		count, err = rec.ReconcilePendingBatch(env.ctx, 10)
		if err != nil || count != 0 {
			t.Fatalf("batch after reopening empty accepted risk = %d, %v; want 0", count, err)
		}
	})
}

type evidenceMetaOverrideStore struct {
	store.Store
	override func(workspaceID, snapshotID string, meta *models.SnapshotEvidenceMeta) (*models.SnapshotEvidenceMeta, error)
}

func (s *evidenceMetaOverrideStore) GetSnapshotEvidenceMeta(ctx context.Context, workspaceID, snapshotID string) (*models.SnapshotEvidenceMeta, error) {
	meta, err := s.Store.GetSnapshotEvidenceMeta(ctx, workspaceID, snapshotID)
	if s.override != nil {
		return s.override(workspaceID, snapshotID, meta)
	}
	return meta, err
}

func TestReconcilerEvidenceMetaIdentityRejectsBlankFields(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"workspace", "host"} {
		t.Run("blank "+field, func(t *testing.T) {
			env := newReconcilerTestEnv(t)
			overridden := &evidenceMetaOverrideStore{
				Store: env.store,
				override: func(workspaceID, snapshotID string, meta *models.SnapshotEvidenceMeta) (*models.SnapshotEvidenceMeta, error) {
					if meta != nil {
						copied := *meta
						if field == "workspace" {
							copied.WorkspaceID = ""
						} else {
							copied.HostID = ""
						}
						meta = &copied
					}
					return meta, nil
				},
			}
			rec := env.newReconciler(func(o *ReconcilerOptions) {
				o.Store = overridden
			})
			fixture := env.openAndDeploy(t, rec)
			env.now = env.baseTime.Add(3 * time.Minute)
			env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
			env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
			res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
			if err != nil {
				t.Fatalf("reconcile with blank %s meta: %v", field, err)
			}
			assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
		})
	}
}

func TestReconcilerFreshObservationCannotOverrideDurableMeta(t *testing.T) {
	t.Parallel()
	t.Run("callback cannot override durable osv failure", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		rec := env.newReconciler(func(o *ReconcilerOptions) {
			o.FreshObservation = env.freshPackagesObservation
		})
		fixture := env.openAndDeploy(t, rec)
		env.now = env.baseTime.Add(3 * time.Minute)
		env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
		meta, err := env.store.GetSnapshotEvidenceMeta(env.ctx, env.ws, "snap_patched")
		if err != nil || meta == nil {
			t.Fatalf("get evidence meta: %+v, %v", meta, err)
		}
		meta.OSVFailed = true
		if err := env.store.SaveSnapshotEvidenceMeta(env.ctx, *meta); err != nil {
			t.Fatalf("save durable osv failure: %v", err)
		}
		env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
		res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("reconcile with durable osv failure: %v", err)
		}
		assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
	})

	t.Run("callback cannot override durable evidence epoch", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		rec := env.newReconciler(func(o *ReconcilerOptions) {
			o.FreshObservation = env.freshPackagesObservation
		})
		fixture := env.openAndDeploy(t, rec)
		env.now = env.baseTime.Add(3 * time.Minute)
		env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
		meta, err := env.store.GetSnapshotEvidenceMeta(env.ctx, env.ws, "snap_patched")
		if err != nil || meta == nil {
			t.Fatalf("get evidence meta: %+v, %v", meta, err)
		}
		meta.EvidenceEpoch = "ep_durable_stale"
		if err := env.store.SaveSnapshotEvidenceMeta(env.ctx, *meta); err != nil {
			t.Fatalf("save durable stale epoch: %v", err)
		}
		env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
		res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("reconcile with durable stale epoch: %v", err)
		}
		assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
	})
}

func TestReconcilerEvidenceMetaIdentityAndOSVRequired(t *testing.T) {
	t.Parallel()
	t.Run("missing osv outcome blocks verification", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		rec := env.newReconciler()
		fixture := env.openAndDeploy(t, rec)
		env.now = env.baseTime.Add(3 * time.Minute)
		env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
		meta, err := env.store.GetSnapshotEvidenceMeta(env.ctx, env.ws, "snap_patched")
		if err != nil || meta == nil {
			t.Fatalf("get evidence meta: %+v, %v", meta, err)
		}
		meta.OSVOutcomeRecorded = false
		if err := env.store.SaveSnapshotEvidenceMeta(env.ctx, *meta); err != nil {
			t.Fatalf("save evidence meta without osv outcome: %v", err)
		}
		env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
		res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("reconcile without osv outcome: %v", err)
		}
		assertVerificationBlocked(t, env, res, fixture.caseID, "osv_outcome_missing")
	})

	t.Run("wrong meta host id blocks verification", func(t *testing.T) {
		env := newReconcilerTestEnv(t)
		rec := env.newReconciler()
		fixture := env.openAndDeploy(t, rec)
		env.now = env.baseTime.Add(3 * time.Minute)
		env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
		meta, err := env.store.GetSnapshotEvidenceMeta(env.ctx, env.ws, "snap_patched")
		if err != nil || meta == nil {
			t.Fatalf("get evidence meta: %+v, %v", meta, err)
		}
		meta.HostID = "host_other"
		if err := env.store.SaveSnapshotEvidenceMeta(env.ctx, *meta); err != nil {
			t.Fatalf("save evidence meta with wrong host: %v", err)
		}
		env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
		res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
		if err != nil {
			t.Fatalf("reconcile with foreign meta: %v", err)
		}
		assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
	})
}

func TestReconcilerMissingOrFailedDurableMetaFailsClosed(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"nil meta", "meta error"} {
		t.Run(mode, func(t *testing.T) {
			env := newReconcilerTestEnv(t)
			overridden := &evidenceMetaOverrideStore{
				Store: env.store,
				override: func(workspaceID, snapshotID string, meta *models.SnapshotEvidenceMeta) (*models.SnapshotEvidenceMeta, error) {
					if mode == "meta error" {
						return nil, errors.New("injected meta lookup failure")
					}
					return nil, nil
				},
			}
			rec := env.newReconciler(func(o *ReconcilerOptions) {
				o.Store = overridden
				o.FreshObservation = env.freshPackagesObservation
			})
			fixture := env.openAndDeploy(t, rec)
			env.now = env.baseTime.Add(3 * time.Minute)
			env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
			env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
			res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
			if err != nil {
				t.Fatalf("reconcile with %s: %v", mode, err)
			}
			assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
		})
	}
}

func TestReconcilerDurableMetaContradictorySSHObservationFailsClosed(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"unresolved match", "collector error"} {
		t.Run(mode, func(t *testing.T) {
			env := newReconcilerTestEnv(t)
			rec := env.newReconciler(func(o *ReconcilerOptions) {
				o.FreshObservation = func(ctx context.Context, workspaceID, hostID, snapshotID string) (map[string]CollectorObservation, string, bool) {
					collectors := env.sshCollectors()
					ssh := collectors["ssh"]
					if mode == "unresolved match" {
						ssh.SSHUnresolvedMatch = true
					} else {
						ssh.Error = "collector crashed"
					}
					collectors["ssh"] = ssh
					return collectors, env.epoch, false
				}
			})
			caseID := env.openAndDeploySSH(t, rec)
			env.now = env.baseTime.Add(3 * time.Minute)
			raw, err := json.Marshal(env.sshCollectors())
			if err != nil {
				t.Fatalf("marshal durable collectors: %v", err)
			}
			meta := &models.SnapshotEvidenceMeta{
				WorkspaceID:        env.ws,
				SnapshotID:         "snap_ssh_patched",
				HostID:             env.hostID,
				EvidenceEpoch:      env.epoch,
				CollectorsJSON:     string(raw),
				OSVOutcomeRecorded: true,
				CollectedAtPresent: true,
				CreatedMs:          env.now.UnixMilli(),
			}
			env.ingestSSHSnapshot("snap_ssh_patched", "no", nil, meta)
			env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
			res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
			if err != nil {
				t.Fatalf("reconcile ssh with contradictory %s: %v", mode, err)
			}
			assertVerificationBlocked(t, env, res, caseID, "non_snapshot_origin")
		})
	}
}

func TestReconcilerSSHFactsContradictingDurableMetaFailsClosed(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler()
	caseID := env.openAndDeploySSH(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	raw, err := json.Marshal(env.sshCollectors())
	if err != nil {
		t.Fatalf("marshal durable collectors: %v", err)
	}
	meta := &models.SnapshotEvidenceMeta{
		WorkspaceID:        env.ws,
		SnapshotID:         "snap_ssh_patched",
		HostID:             env.hostID,
		EvidenceEpoch:      env.epoch,
		CollectorsJSON:     string(raw),
		OSVOutcomeRecorded: true,
		CollectedAtPresent: true,
		CreatedMs:          env.now.UnixMilli(),
	}
	env.ingestSSHSnapshotWithConfig("snap_ssh_patched", models.SSHConfig{Present: true, PermitRootLogin: "no"}, nil, meta)
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("reconcile ssh with contradictory facts: %v", err)
	}
	assertVerificationBlocked(t, env, res, caseID, "non_snapshot_origin")
}

func TestReconcilerRawSnapshotContradictingDurableMetaFailsClosed(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"status", "authoritative", "coverage version", "started_at", "collected_at", "missing durable report"} {
		t.Run(mode, func(t *testing.T) {
			env := newReconcilerTestEnv(t)
			rec := env.newReconciler()
			fixture := env.openAndDeploy(t, rec)
			env.now = env.baseTime.Add(3 * time.Minute)
			env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
			meta, err := env.store.GetSnapshotEvidenceMeta(env.ctx, env.ws, "snap_patched")
			if err != nil || meta == nil {
				t.Fatalf("get evidence meta: %+v, %v", meta, err)
			}
			var durable map[string]CollectorObservation
			if err := json.Unmarshal([]byte(meta.CollectorsJSON), &durable); err != nil {
				t.Fatalf("decode durable collectors: %v", err)
			}
			pkg := durable["packages"]
			switch mode {
			case "status":
				pkg.Status = models.CollectorStatusPartial
				pkg.Authoritative = false
				durable["packages"] = pkg
			case "authoritative":
				pkg.Authoritative = false
				durable["packages"] = pkg
			case "coverage version":
				pkg.CoverageVersion = 2
				durable["packages"] = pkg
			case "started_at":
				pkg.StartedAt = pkg.StartedAt.Add(time.Second)
				durable["packages"] = pkg
			case "collected_at":
				pkg.CollectedAt = pkg.CollectedAt.Add(time.Second)
				durable["packages"] = pkg
			case "missing durable report":
				delete(durable, "packages")
			}
			raw, err := json.Marshal(durable)
			if err != nil {
				t.Fatalf("marshal durable collectors: %v", err)
			}
			meta.CollectorsJSON = string(raw)
			if err := env.store.SaveSnapshotEvidenceMeta(env.ctx, *meta); err != nil {
				t.Fatalf("save contradictory evidence meta: %v", err)
			}
			env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
			res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
			if err != nil {
				t.Fatalf("reconcile with contradictory durable meta: %v", err)
			}
			assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
		})
	}
}

func TestReconcilerSnapshotEpochContradictingDurableMetaFailsClosed(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler()
	fixture := env.openAndDeploy(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	host, err := env.store.GetHost(env.ctx, env.ws, env.hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	durable := env.packagesCollectors()
	collectorsJSON, err := json.Marshal(durable)
	if err != nil {
		t.Fatalf("marshal durable collectors: %v", err)
	}
	meta := &models.SnapshotEvidenceMeta{
		WorkspaceID:        env.ws,
		SnapshotID:         "snap_patched",
		HostID:             env.hostID,
		EvidenceEpoch:      env.epoch,
		CollectorsJSON:     string(collectorsJSON),
		OSVOutcomeRecorded: true,
		CollectedAtPresent: true,
		CreatedMs:          env.now.UnixMilli(),
	}
	snap := models.Snapshot{
		ID:          "snap_patched",
		WorkspaceID: env.ws,
		HostID:      env.hostID,
		CollectedAt: env.now.Add(-5 * time.Second),
		CreatedAt:   env.now,
		Facts: models.SnapshotFacts{
			EvidenceEpoch: "ep_snapshot_mismatch",
			Packages:      opensslPackages("3.0.1"),
			CollectorReports: map[string]models.CollectorReport{
				"packages": rawReportFromObservation(durable["packages"]),
			},
		},
	}
	updated, _, err := env.store.AcceptSnapshotWithEvidenceAtomic(env.ctx, env.ws, *host, snap, nil, nil, meta, false, "", 0)
	if err != nil {
		t.Fatalf("accept mismatched epoch snapshot: %v", err)
	}
	if _, _, err := env.store.CommitHostAnalysisWithEvidence(env.ctx, env.ws, env.hostID, updated.Revision, models.OriginSnapshot, "snap_patched", false, true, nil, nil, env.now); err != nil {
		t.Fatalf("commit mismatched epoch analysis: %v", err)
	}
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("reconcile with mismatched snapshot epoch: %v", err)
	}
	assertVerificationBlocked(t, env, res, fixture.caseID, "non_snapshot_origin")
}

func TestReconcilerContainerPackageEndToEndVerification(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	var openedCalls int
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.FreshObservation = func(ctx context.Context, workspaceID, hostID, snapshotID string) (map[string]CollectorObservation, string, bool) {
			return env.containerCollectors(), env.epoch, false
		}
		o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
			openedCalls++
			if c.Kind != models.CaseKindContainerPackage {
				t.Fatalf("opened case kind = %q, want container_package", c.Kind)
			}
		}
	})
	imageID := containerImageID()
	env.now = env.baseTime
	env.ingestContainerSnapshot("snap_cnt_vuln", imageID, "1.0.0", []models.Finding{
		containerFinding("fp-container-openssl", "CVE-2026-0001", imageID),
	})
	env.now = env.baseTime.Add(time.Minute)
	openRes, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("open container case: %v", err)
	}
	if len(openRes.OpenedCases) != 1 || openRes.OpenedCases[0].Kind != models.CaseKindContainerPackage || openedCalls != 1 {
		t.Fatalf("opened container cases=%+v calls=%d", openRes.OpenedCases, openedCalls)
	}
	caseID := openRes.OpenedCases[0].ID
	c, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get container case: %v", err)
	}
	snap, err := env.store.GetLatestSnapshot(env.ctx, env.ws, env.hostID)
	if err != nil {
		t.Fatalf("get container snapshot: %v", err)
	}
	findings, err := env.store.ListFindings(env.ctx, env.ws, store.FindingFilter{HostID: env.hostID})
	if err != nil {
		t.Fatalf("list container findings: %v", err)
	}
	set, err := FreezePredicates(*c, findings, snap, nil)
	if err != nil {
		t.Fatalf("freeze container predicates: %v", err)
	}
	if set.CaseKind != models.CaseKindContainerPackage || len(set.Predicates) != 1 ||
		set.Predicates[0].Family != string(models.CaseKindContainerPackage) ||
		set.Predicates[0].ID != "container_package:"+findings[0].ID {
		t.Fatalf("unexpected container predicate set: %+v", set)
	}
	predJSON, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal container predicates: %v", err)
	}
	host, err := env.store.GetHost(env.ctx, env.ws, env.hostID)
	if err != nil {
		t.Fatalf("get host before container deploy: %v", err)
	}
	state, err := env.store.GetHostCaseState(env.ctx, env.ws, env.hostID)
	if err != nil {
		t.Fatalf("get host state before container deploy: %v", err)
	}
	epoch, err := GenerateEvidenceEpoch()
	if err != nil {
		t.Fatalf("generate container epoch: %v", err)
	}
	env.deployAt = env.baseTime.Add(2 * time.Minute)
	env.epoch = epoch
	env.now = env.deployAt
	reqHash := sha256.Sum256([]byte("container-deploy-1"))
	deploymentRevision := host.Revision
	predicateVersion := CurrentPredicateVersion
	change := models.CaseChange{
		IdempotencyKey:     "idem-container-deploy-1",
		RequestHash:        reqHash[:],
		Kind:               models.CaseChangeKindDeployment,
		RepositoryRef:      "github.com/acme/container",
		ChangeRef:          "refs/heads/main",
		CommitDigest:       "sha1:" + strings.Repeat("d", 40),
		Phase:              models.CaseChangePhaseDeployed,
		ActorKind:          "user",
		ActorID:            "alice",
		DeploymentRevision: &deploymentRevision,
		BaselineSnapshotID: snap.ID,
		BaselineMemberHash: append([]byte(nil), c.MemberHash...),
		PredicateVersion:   &predicateVersion,
		PredicatesJSON:     string(predJSON),
	}
	changeRes, err := env.store.RecordCaseChange(env.ctx, store.RecordCaseChangeParams{
		WorkspaceID:            env.ws,
		CaseID:                 caseID,
		ExpectedCaseVersion:    c.Version,
		ExpectedCaseGeneration: state.CaseGeneration,
		Change:                 change,
		NewEvidenceEpoch:       epoch,
		NowMs:                  env.deployAt.UnixMilli(),
	})
	if err != nil {
		t.Fatalf("record container deployed change: %v", err)
	}
	if changeRes.Case.State != models.CaseStateDeployed || changeRes.EvidenceEpoch != epoch {
		t.Fatalf("container deployed change result = %+v", changeRes)
	}

	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestContainerSnapshot("snap_cnt_patched", imageID, "3.0.1", nil)
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("verify container case: %v", err)
	}
	if len(res.VerifiedCases) != 1 || res.VerifiedCases[0].ID != caseID || len(res.BlockedCases) != 0 || len(res.Proofs) != 1 {
		t.Fatalf("container verification result = %+v", res)
	}
	proofs, err := env.store.ListCaseProofs(env.ctx, env.ws, caseID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("container proofs = %+v, %v", proofs, err)
	}
	p := proofs[0]
	payload, payloadHash, err := proof.Verify([]byte(p.PayloadJSON), p.SignatureDER, env.pub)
	if err != nil {
		t.Fatalf("verify container proof signature: %v", err)
	}
	if !bytes.Equal(payloadHash[:], p.PayloadHash) {
		t.Fatalf("container proof payload hash mismatch: computed=%x stored=%x", payloadHash, p.PayloadHash)
	}
	if payload.WorkspaceID != env.ws || payload.CaseID != caseID || payload.ChangeID != changeRes.Change.ID ||
		payload.HostID != env.hostID || payload.SnapshotID != "snap_cnt_patched" {
		t.Fatalf("container proof payload identity = %+v", payload)
	}
	if payload.MemberHash != "sha256:"+hex.EncodeToString(c.MemberHash) || payload.Result != "passed" ||
		len(payload.Predicates) != 1 || payload.Predicates[0].Family != string(models.CaseKindContainerPackage) ||
		payload.Predicates[0].Status != "passed" {
		t.Fatalf("container proof payload = %+v", payload)
	}
	verifyRes, err := env.audit.Verify(env.ctx, env.ws, audit.VerifyOptions{})
	if err != nil || !verifyRes.Valid {
		t.Fatalf("container governance verify = %+v, %v", verifyRes, err)
	}
}

func markHostPending(t *testing.T, env *reconcilerTestEnv, hostID string) {
	t.Helper()
	if err := env.store.UpsertHost(env.ctx, models.Host{
		ID: hostID, WorkspaceID: env.ws, Hostname: hostID, Status: models.HostStatusOnline, Revision: 1,
	}); err != nil {
		t.Fatalf("upsert pending host %s: %v", hostID, err)
	}
	host, err := env.store.GetHost(env.ctx, env.ws, hostID)
	if err != nil {
		t.Fatalf("get pending host %s: %v", hostID, err)
	}
	snapID := "snap_" + hostID
	updated, _, err := env.store.AcceptSnapshotAtomic(env.ctx, env.ws, *host, models.Snapshot{
		ID: snapID, CollectedAt: env.now, CreatedAt: env.now,
	}, nil, nil, false, "", 0)
	if err != nil {
		t.Fatalf("accept snapshot for pending host %s: %v", hostID, err)
	}
	if _, _, err := env.store.CommitHostAnalysisWithOrigin(env.ctx, env.ws, hostID, updated.Revision, models.OriginSnapshot, snapID, nil, nil, env.now); err != nil {
		t.Fatalf("commit analysis for pending host %s: %v", hostID, err)
	}
	state, err := env.store.GetHostCaseState(env.ctx, env.ws, hostID)
	if err != nil || !state.CasePending {
		t.Fatalf("pending host %s state = %+v, %v", hostID, state, err)
	}
}

func TestReconcileResultAccumulatorOrdering(t *testing.T) {
	t.Parallel()
	acc := newReconcileResultAccumulator()
	acc.add(&ReconcileHostResult{
		OpenedCases:   []models.Case{{ID: "open-1", Severity: models.SeverityLow}, {ID: "open-2", Severity: models.SeverityLow}},
		UpdatedCases:  []models.Case{{ID: "upd-1", Severity: models.SeverityLow}},
		VerifiedCases: []models.Case{{ID: "verified-1", Severity: models.SeverityLow}},
		BlockedCases:  []models.Case{{ID: "blocked-1", BlockedReason: "old"}},
		Proofs:        []models.CaseProof{{ID: "proof-1", VerifierVersion: "first"}},
	})
	acc.add(&ReconcileHostResult{
		OpenedCases:   []models.Case{{ID: "open-2", Severity: models.SeverityHigh}, {ID: "open-3", Severity: models.SeverityHigh}},
		UpdatedCases:  []models.Case{{ID: "upd-2", Severity: models.SeverityLow}, {ID: "upd-1", Severity: models.SeverityHigh}},
		VerifiedCases: []models.Case{{ID: "verified-1", Severity: models.SeverityHigh}, {ID: "verified-2", Severity: models.SeverityLow}},
		BlockedCases:  []models.Case{{ID: "blocked-2", BlockedReason: "second"}, {ID: "blocked-1", BlockedReason: "new"}},
		Proofs:        []models.CaseProof{{ID: "proof-1", VerifierVersion: "second"}, {ID: "proof-2", VerifierVersion: "second"}},
	})
	acc.add(nil)
	got := acc.result
	if got == nil {
		t.Fatal("accumulator result is nil")
	}
	openedIDs := make([]string, 0, len(got.OpenedCases))
	for _, c := range got.OpenedCases {
		openedIDs = append(openedIDs, c.ID)
	}
	if strings.Join(openedIDs, ",") != "open-1,open-2,open-3" {
		t.Fatalf("opened order = %v", openedIDs)
	}
	if got.OpenedCases[1].Severity != models.SeverityLow {
		t.Fatalf("opened case should be first-wins: %+v", got.OpenedCases[1])
	}
	updatedIDs := make([]string, 0, len(got.UpdatedCases))
	for _, c := range got.UpdatedCases {
		updatedIDs = append(updatedIDs, c.ID)
	}
	if strings.Join(updatedIDs, ",") != "upd-1,upd-2" {
		t.Fatalf("updated order = %v", updatedIDs)
	}
	if got.UpdatedCases[0].Severity != models.SeverityHigh {
		t.Fatalf("updated case should be latest-wins: %+v", got.UpdatedCases[0])
	}
	verifiedIDs := make([]string, 0, len(got.VerifiedCases))
	for _, c := range got.VerifiedCases {
		verifiedIDs = append(verifiedIDs, c.ID)
	}
	if strings.Join(verifiedIDs, ",") != "verified-1,verified-2" {
		t.Fatalf("verified order = %v", verifiedIDs)
	}
	if got.VerifiedCases[0].Severity != models.SeverityLow {
		t.Fatalf("verified case should be first-wins: %+v", got.VerifiedCases[0])
	}
	blockedIDs := make([]string, 0, len(got.BlockedCases))
	for _, c := range got.BlockedCases {
		blockedIDs = append(blockedIDs, c.ID)
	}
	if strings.Join(blockedIDs, ",") != "blocked-1,blocked-2" {
		t.Fatalf("blocked order = %v", blockedIDs)
	}
	if got.BlockedCases[0].BlockedReason != "new" || got.BlockedCases[1].BlockedReason != "second" {
		t.Fatalf("blocked cases should be latest-wins: %+v", got.BlockedCases)
	}
	proofIDs := make([]string, 0, len(got.Proofs))
	for _, p := range got.Proofs {
		proofIDs = append(proofIDs, p.ID)
	}
	if strings.Join(proofIDs, ",") != "proof-1,proof-2" {
		t.Fatalf("proof order = %v", proofIDs)
	}
	if got.Proofs[0].VerifierVersion != "first" {
		t.Fatalf("proof should be first-wins: %+v", got.Proofs[0])
	}
}

type listHostCasesSpyStore struct {
	store.Store
	includeClosedCalls []bool
	maxEpisodeCalls    int
}

func (s *listHostCasesSpyStore) ListHostCases(ctx context.Context, workspaceID, hostID string, includeClosed bool) ([]models.Case, error) {
	s.includeClosedCalls = append(s.includeClosedCalls, includeClosed)
	return s.Store.ListHostCases(ctx, workspaceID, hostID, includeClosed)
}

func (s *listHostCasesSpyStore) ListHostCaseMaxEpisodes(ctx context.Context, workspaceID, hostID string) (map[string]int, error) {
	s.maxEpisodeCalls++
	return s.Store.ListHostCaseMaxEpisodes(ctx, workspaceID, hostID)
}

func TestReconcilerUsesActiveCasesAndMaxEpisodes(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	spy := &listHostCasesSpyStore{Store: env.store}
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.Store = spy
	})
	env.now = env.baseTime
	env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{opensslFinding("fp-openssl-vuln", "CVE-2026-0001")})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil || len(first.OpenedCases) != 1 || first.OpenedCases[0].Episode != 1 {
		t.Fatalf("first reconcile = %+v, %v", first, err)
	}
	firstCase := first.OpenedCases[0]
	if _, err := env.store.ResolveCaseManual(env.ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID:         env.ws,
		CaseID:              firstCase.ID,
		ExpectedCaseVersion: firstCase.Version,
		Actor:               "alice",
		Reason:              "manual close",
		ResolutionKind:      models.CaseResolutionManual,
		NowMs:               env.now.UnixMilli() + 1,
	}); err != nil {
		t.Fatalf("manual resolve: %v", err)
	}

	env.now = env.baseTime.Add(2 * time.Minute)
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil || len(second.OpenedCases) != 1 {
		t.Fatalf("second reconcile = %+v, %v", second, err)
	}
	reopened := second.OpenedCases[0]
	if reopened.ID == firstCase.ID || reopened.Episode != 2 || reopened.State != models.CaseStateOpen {
		t.Fatalf("reopened case = %+v, first ID=%s", reopened, firstCase.ID)
	}
	if len(spy.includeClosedCalls) < 2 {
		t.Fatalf("ListHostCases calls = %d, want at least 2", len(spy.includeClosedCalls))
	}
	for i, includeClosed := range spy.includeClosedCalls {
		if includeClosed {
			t.Fatalf("ListHostCases call %d requested closed history", i)
		}
	}
	if spy.maxEpisodeCalls < 2 {
		t.Fatalf("ListHostCaseMaxEpisodes calls = %d, want at least 2", spy.maxEpisodeCalls)
	}
	all, err := env.store.ListHostCases(env.ctx, env.ws, env.hostID, true)
	if err != nil || len(all) != 2 {
		t.Fatalf("host cases after reopen = %+v, %v", all, err)
	}
}

type metaStubStore struct {
	store.Store
	meta  *models.SnapshotEvidenceMeta
	calls int
}

func (s *metaStubStore) GetSnapshotEvidenceMeta(ctx context.Context, workspaceID, snapshotID string) (*models.SnapshotEvidenceMeta, error) {
	s.calls++
	if s.meta == nil {
		return nil, store.ErrNotFound
	}
	copied := *s.meta
	return &copied, nil
}

func TestVerificationContextCachesObservationAndPortRef(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := started.Add(5 * time.Minute)
	packagesObs := CollectorObservation{
		Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
		StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
	}
	portsObs := CollectorObservation{
		Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
		StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
		PortsCompleteFamilies: ptrBool(true),
	}
	durable := map[string]CollectorObservation{"packages": packagesObs, "ports": portsObs}
	rawStored, err := json.Marshal(durable)
	if err != nil {
		t.Fatalf("marshal durable collectors: %v", err)
	}
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Hostname: "host", Revision: 6, LatestSnapshotID: "snap_1"}
	state := models.HostCaseState{
		WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", Revision: 6,
		CaseGeneration: 1, VerificationSnapshotID: "snap_1", VerificationCaseGen: 1, EvidenceEpoch: "epoch_1",
	}
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: now.Add(-10 * time.Minute),
		Facts: models.SnapshotFacts{
			EvidenceEpoch: "epoch_1",
			Packages:      opensslPackages("3.0.1"),
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Public: true,
			}},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID(), State: "running",
					Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
				}},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages": rawReportFromObservation(packagesObs),
				"ports":    rawReportFromObservation(portsObs),
			},
		},
	}
	meta := &models.SnapshotEvidenceMeta{
		WorkspaceID: "ws_1", HostID: "host_1", SnapshotID: "snap_1",
		EvidenceEpoch: "epoch_1", CollectorsJSON: string(rawStored),
		OSVOutcomeRecorded: true, CollectedAtPresent: true, CreatedMs: now.UnixMilli(),
	}
	stub := &metaStubStore{meta: meta}
	rec := NewReconciler(ReconcilerOptions{Store: stub})
	vc := newVerificationContext(&host, &state, &snap, nil, nil, true)

	obs1 := vc.resolveObservation(context.Background(), rec, "ws_1", "host_1")
	if obs1.Origin != models.OriginSnapshot || obs1.EvidenceEpoch != "epoch_1" || !obs1.OSVOutcomeRecorded {
		t.Fatalf("first observation = %+v", obs1)
	}
	portsCollector, ok := obs1.Collectors["ports"]
	if !ok || portsCollector.PortsCompleteFamilies == nil || !*portsCollector.PortsCompleteFamilies {
		t.Fatalf("first observation ports collector = %+v", portsCollector)
	}
	firstObsPtr := vc.resolvedObs
	if firstObsPtr == nil || vc.cachedDecoded.cols == nil {
		t.Fatalf("observation decode was not cached: resolved=%v decoded=%+v", firstObsPtr != nil, vc.cachedDecoded)
	}
	obs2 := vc.resolveObservation(context.Background(), rec, "ws_1", "host_1")
	if stub.calls != 2 {
		t.Fatalf("GetSnapshotEvidenceMeta calls = %d, want 2", stub.calls)
	}
	if vc.resolvedObs != firstObsPtr {
		t.Fatal("unchanged metadata did not reuse cached snapshot observation")
	}
	if obs2.Origin != models.OriginSnapshot || obs2.EvidenceEpoch != "epoch_1" {
		t.Fatalf("second observation = %+v", obs2)
	}

	memberSum := sha256.Sum256([]byte("member-set"))
	member := memberSum[:]
	predicateVersion := 1
	set := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "package:f1", Family: string(models.CaseKindPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "openssl",
				Manager: "dpkg", Arch: "amd64", RequiredFixedVersion: "3.0.0",
			}},
		}},
	}
	setJSON, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal predicate set: %v", err)
	}
	revision := int64(5)
	deployed1 := now.Add(-time.Hour).UnixMilli()
	change1 := models.CaseChange{
		ID: "chg_1", WorkspaceID: "ws_1", CaseID: "case_1", Phase: models.CaseChangePhaseDeployed,
		DeployedMs: &deployed1, DeploymentRevision: &revision,
		BaselineMemberHash: append([]byte(nil), member...),
		PredicateVersion:   &predicateVersion, PredicatesJSON: string(setJSON),
	}
	case1 := models.Case{
		WorkspaceID: "ws_1", ID: "case_1", HostID: "host_1", Kind: models.CaseKindPackage,
		ActiveChangeID: "chg_1", Target: models.CaseTarget{Kind: models.CaseKindPackage},
	}
	out1 := evaluateVerificationWithContext(VerificationInput{
		Case: case1, Change: change1, ExpectedEvidenceEpoch: "epoch_1",
		CurrentMemberHash: member, Observation: obs1, Now: now,
	}, vc)
	if out1.Status != models.VerificationStatusPassed {
		t.Fatalf("first deployed case outcome = %+v", out1)
	}
	deployed2 := started.UnixMilli() + 1
	change2 := change1
	change2.ID = "chg_2"
	change2.CaseID = "case_2"
	change2.DeployedMs = &deployed2
	case2 := case1
	case2.ID = "case_2"
	case2.ActiveChangeID = "chg_2"
	out2 := evaluateVerificationWithContext(VerificationInput{
		Case: case2, Change: change2, ExpectedEvidenceEpoch: "epoch_1",
		CurrentMemberHash: member, Observation: obs2, Now: now,
	}, vc)
	if out2.Status != models.VerificationStatusUnknown || out2.ReasonCode != "predeployment_collection" {
		t.Fatalf("second deployed case outcome = %+v", out2)
	}

	ref1 := vc.cachedPortObservationRef(obs2)
	refPtr := vc.portObsRef
	if refPtr == nil || vc.portObsRef == nil {
		t.Fatal("port observation ref was not cached")
	}
	ref2 := vc.cachedPortObservationRef(obs2)
	if vc.portObsRef != refPtr {
		t.Fatal("port observation ref cache was replaced for identical observation")
	}
	if ref1 != ref2 || ref1 != portObservationRef(obs2) {
		t.Fatalf("cached port ref mismatch: %+v vs %+v", ref1, portObservationRef(obs2))
	}

	mutated := *meta
	mutated.OSVFailed = true
	stub.meta = &mutated
	obs3 := vc.resolveObservation(context.Background(), rec, "ws_1", "host_1")
	if !obs3.OSVFailed || obs3.Origin != models.OriginSnapshot {
		t.Fatalf("mutated metadata observation = %+v", obs3)
	}
	if vc.resolvedObs == firstObsPtr {
		t.Fatal("mutated metadata reused stale cached observation")
	}
	staleEpoch := *meta
	staleEpoch.EvidenceEpoch = "epoch_other"
	stub.meta = &staleEpoch
	obs4 := vc.resolveObservation(context.Background(), rec, "ws_1", "host_1")
	if obs4.Origin != models.OriginPolicy {
		t.Fatalf("contradicting metadata observation = %+v", obs4)
	}
	if stub.calls != 4 {
		t.Fatalf("GetSnapshotEvidenceMeta calls after mutations = %d, want 4", stub.calls)
	}
}

type retryMetaStore struct {
	store.Store
	metaCalls     int
	commitCalls   int
	onFirstCommit func()
}

func (s *retryMetaStore) GetSnapshotEvidenceMeta(ctx context.Context, workspaceID, snapshotID string) (*models.SnapshotEvidenceMeta, error) {
	s.metaCalls++
	return s.Store.GetSnapshotEvidenceMeta(ctx, workspaceID, snapshotID)
}

func (s *retryMetaStore) CommitCaseVerification(ctx context.Context, params store.CommitCaseVerificationParams) (*store.CommitCaseVerificationResult, error) {
	s.commitCalls++
	if s.commitCalls == 1 {
		if s.onFirstCommit != nil {
			s.onFirstCommit()
		}
		return nil, store.ErrStaleCaseVersion
	}
	return s.Store.CommitCaseVerification(ctx, params)
}

func TestReconcilerRetryDiscardsVerificationContext(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	wrapped := &retryMetaStore{Store: env.store}
	var mutateErr error
	wrapped.onFirstCommit = func() {
		meta, err := env.store.GetSnapshotEvidenceMeta(env.ctx, env.ws, "snap_patched")
		if err != nil || meta == nil {
			mutateErr = fmt.Errorf("get evidence meta: %v", err)
			return
		}
		mutated := *meta
		mutated.EvidenceEpoch = "epoch_retry_mutated"
		mutateErr = env.store.SaveSnapshotEvidenceMeta(env.ctx, mutated)
	}
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.Store = wrapped
	})
	fixture := env.openAndDeploy(t, rec)
	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("reconcile with stale first commit: %v", err)
	}
	if mutateErr != nil {
		t.Fatalf("mutate evidence meta: %v", mutateErr)
	}
	if wrapped.commitCalls != 1 {
		t.Fatalf("CommitCaseVerification calls = %d, want 1", wrapped.commitCalls)
	}
	if wrapped.metaCalls < 2 {
		t.Fatalf("GetSnapshotEvidenceMeta calls = %d, want at least 2 across retry", wrapped.metaCalls)
	}
	if len(res.VerifiedCases) != 0 {
		t.Fatalf("retry verified stale context: %+v", res.VerifiedCases)
	}
	if len(res.BlockedCases) != 1 || res.BlockedCases[0].ID != fixture.caseID || res.BlockedCases[0].BlockedReason != "evidence_epoch_mismatch" {
		t.Fatalf("retry blocked cases = %+v", res.BlockedCases)
	}
}

func TestReconcilerPrepareGovernanceAuditFallback(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	event := models.SecurityLogEvent{
		ID: "aud_1", WorkspaceID: "ws_1", HostID: "host_1", Hostname: "host",
		Timestamp: now.Add(-time.Second), Source: "audit", Category: "case.verified",
		Severity: models.SeverityInfo, Actor: "verifier", Process: "cases",
		Message: "verified case remediation", Fields: map[string]string{"case_id": "case_1"},
	}
	rec := &Reconciler{}
	gotEvent, gotParams, err := rec.prepareGovernanceAudit(event, now)
	if err != nil {
		t.Fatalf("prepareGovernanceAudit fallback: %v", err)
	}
	wantEvent, wantParams, err := audit.PrepareGovernanceAuditEvent(event, now, audit.DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("PrepareGovernanceAuditEvent: %v", err)
	}
	if gotEvent.ID != wantEvent.ID || gotEvent.WorkspaceID != wantEvent.WorkspaceID || gotEvent.Category != wantEvent.Category {
		t.Fatalf("fallback normalized event = %+v, want %+v", gotEvent, wantEvent)
	}
	if gotParams.WorkspaceID != wantParams.WorkspaceID || gotParams.EventID != wantParams.EventID ||
		gotParams.EventTimeMs != wantParams.EventTimeMs || gotParams.PayloadJSON != wantParams.PayloadJSON ||
		gotParams.LeaseDuration != audit.DefaultLeaseDuration || !gotParams.Now.Equal(now) {
		t.Fatalf("fallback params = %+v, want payload/lease matching %+v with Now=%v", gotParams, wantParams, now)
	}
}

func TestReconcilerPendingBatchCursorRotatesPastFailures(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	hostIDs := make([]string, 5)
	for i := range hostIDs {
		hostIDs[i] = fmt.Sprintf("host_pending_%d", i+1)
		markHostPending(t, env, hostIDs[i])
	}
	failing := &failHostsStore{
		Store: env.store,
		fail:  map[string]bool{hostIDs[0]: true, hostIDs[1]: true},
	}
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.Store = failing
	})
	total := 0
	for batch := 0; batch < 3; batch++ {
		count, err := rec.ReconcilePendingBatch(env.ctx, 2)
		total += count
		switch batch {
		case 0:
			if err == nil {
				t.Fatalf("batch 0 error = nil, want persistent failures")
			}
		case 1, 2:
			if err != nil {
				t.Fatalf("batch %d err = %v, want success after cursor rotation", batch, err)
			}
		}
	}
	if total != 3 {
		t.Fatalf("reconciled count = %d, want 3 (hosts 3,4,5)", total)
	}
	for i, hostID := range hostIDs {
		state, err := env.store.GetHostCaseState(env.ctx, env.ws, hostID)
		if err != nil {
			t.Fatalf("get host state %s: %v", hostID, err)
		}
		if i < 2 {
			if !state.CasePending {
				t.Fatalf("failing host %s pending = false, want true", hostID)
			}
		} else if state.CasePending {
			t.Fatalf("host %s pending = true, want reconciled", hostID)
		}
	}
	count, err := rec.ReconcilePendingBatch(env.ctx, 2)
	if err == nil || count != 0 {
		t.Fatalf("wrap-around batch = count %d err %v, want persistent failures retried", count, err)
	}
}

func TestComputeRouteInputsHashDeterministicOpenOnly(t *testing.T) {
	t.Parallel()
	base := []models.Finding{
		{ID: "f2", Category: models.CategoryCVE, Status: models.FindingStatusOpen, Severity: models.SeverityHigh},
		{ID: "f1", Category: models.CategoryExposure, Status: models.FindingStatusOpen, Severity: models.SeverityCritical},
	}
	hash := ComputeRouteInputsHash(base)
	if len(hash) != 64 {
		t.Fatalf("hash length = %d, want 64", len(hash))
	}
	reversed := []models.Finding{base[1], base[0]}
	if got := ComputeRouteInputsHash(reversed); got != hash {
		t.Fatalf("order-dependent hash: %s != %s", got, hash)
	}
	if base[0].ID != "f2" {
		t.Fatalf("input slice mutated: %+v", base)
	}
	for _, status := range []models.FindingStatus{models.FindingStatusSuppressed, models.FindingStatusResolved} {
		withNonOpen := append([]models.Finding(nil), base...)
		withNonOpen = append(withNonOpen, models.Finding{ID: "f3", Category: models.CategoryCVE, Status: status, Severity: models.SeverityCritical})
		if got := ComputeRouteInputsHash(withNonOpen); got != hash {
			t.Fatalf("%s finding changed hash: %s != %s", status, got, hash)
		}
	}
	mutations := []struct {
		name   string
		mutate func([]models.Finding)
	}{
		{"id", func(f []models.Finding) { f[0].ID = "f2-changed" }},
		{"category", func(f []models.Finding) { f[0].Category = models.CategoryTLS }},
		{"severity", func(f []models.Finding) { f[0].Severity = models.SeverityLow }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			changed := append([]models.Finding(nil), base...)
			tc.mutate(changed)
			if got := ComputeRouteInputsHash(changed); got == hash {
				t.Fatalf("changing open finding %s did not change hash %s", tc.name, got)
			}
		})
	}
	memberBefore := memberHashForTarget(base, models.CaseTarget{})
	_ = ComputeRouteInputsHash(base)
	memberAfter := memberHashForTarget(base, models.CaseTarget{})
	if !bytes.Equal(memberBefore, memberAfter) {
		t.Fatalf("route hash altered member hash: %x != %x", memberBefore, memberAfter)
	}
}

func TestReconcilerRouteRecheckOnNewOpenMember(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	var openedCalls int
	rec := env.newReconciler(func(o *ReconcilerOptions) {
		o.OnCaseOpened = func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
			openedCalls++
		}
	})
	critical := opensslFinding("fp-openssl-critical", "CVE-2026-0001")
	critical.Severity = models.SeverityCritical
	env.now = env.baseTime
	env.ingestSnapshot("snap_critical", opensslPackages("1.0.0"), []models.Finding{critical})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	if len(first.OpenedCases) != 1 || openedCalls != 1 {
		t.Fatalf("initial opened=%d calls=%d", len(first.OpenedCases), openedCalls)
	}
	caseID := first.OpenedCases[0].ID
	findings, err := env.store.ListFindings(env.ctx, env.ws, store.FindingFilter{HostID: env.hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	initialHash := ComputeRouteInputsHash(findings)
	opened, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get opened case: %v", err)
	}
	if opened.RouteInputsHash != initialHash {
		t.Fatalf("opened route hash = %q, want %q", opened.RouteInputsHash, initialHash)
	}
	items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 || items[0].DedupeKey != "case_opened:"+caseID {
		t.Fatalf("initial case_opened outbox = %+v, %v", items, err)
	}
	var initialPayload CaseOpenedOutboxPayload
	if err := json.Unmarshal([]byte(items[0].PayloadJSON), &initialPayload); err != nil {
		t.Fatalf("decode initial payload: %v", err)
	}
	if initialPayload.RouteRecheck || initialPayload.OpenSeverity != models.SeverityCritical {
		t.Fatalf("initial payload = %+v", initialPayload)
	}
	if err := env.store.MarkDeliverySucceeded(env.ctx, items[0].ID, env.now.Add(2*time.Second)); err != nil {
		t.Fatalf("mark initial delivered: %v", err)
	}
	if _, err := env.store.PruneDeliveryOutbox(env.ctx, env.now.Add(time.Hour)); err != nil {
		t.Fatalf("prune initial outbox: %v", err)
	}

	high := opensslFinding("fp-openssl-high", "CVE-2026-0002")
	high.Severity = models.SeverityHigh
	env.now = env.baseTime.Add(2*time.Minute + 30*time.Second)
	env.ingestSnapshot("snap_member_added", opensslPackages("1.0.0"), []models.Finding{critical, high})
	env.now = env.baseTime.Add(3 * time.Minute)
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("member added reconcile: %v", err)
	}
	if len(second.OpenedCases) != 0 || openedCalls != 1 {
		t.Fatalf("member added opened=%d calls=%d, want no new case or callback", len(second.OpenedCases), openedCalls)
	}
	findings, err = env.store.ListFindings(env.ctx, env.ws, store.FindingFilter{HostID: env.hostID})
	if err != nil {
		t.Fatalf("list findings after add: %v", err)
	}
	newHash := ComputeRouteInputsHash(findings)
	if newHash == initialHash {
		t.Fatalf("route hash did not change after member add: %s", newHash)
	}
	updated, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get updated case: %v", err)
	}
	if updated.RouteInputsHash != newHash {
		t.Fatalf("updated route hash = %q, want %q", updated.RouteInputsHash, newHash)
	}
	if !updated.OpenNotified || updated.OpenNotifiedSeverity != models.SeverityCritical {
		t.Fatalf("updated notify state notified=%v severity=%q, want unchanged critical", updated.OpenNotified, updated.OpenNotifiedSeverity)
	}
	items, err = env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("route recheck outbox = %+v, %v", items, err)
	}
	if want := "case_opened:" + caseID + ":route_recheck:2:" + newHash; items[0].DedupeKey != want {
		t.Fatalf("route recheck dedupe key = %q, want %q", items[0].DedupeKey, want)
	}
	var recheckPayload CaseOpenedOutboxPayload
	if err := json.Unmarshal([]byte(items[0].PayloadJSON), &recheckPayload); err != nil {
		t.Fatalf("decode route recheck payload: %v", err)
	}
	if !recheckPayload.RouteRecheck || recheckPayload.CaseID != caseID || recheckPayload.HostID != env.hostID ||
		recheckPayload.Episode != 1 || recheckPayload.OpenSeverity != models.SeverityCritical {
		t.Fatalf("route recheck payload = %+v", recheckPayload)
	}
	if err := env.store.MarkDeliverySucceeded(env.ctx, items[0].ID, env.now.Add(2*time.Second)); err != nil {
		t.Fatalf("mark route recheck delivered: %v", err)
	}
	if _, err := env.store.PruneDeliveryOutbox(env.ctx, env.now.Add(time.Hour)); err != nil {
		t.Fatalf("prune route recheck outbox: %v", err)
	}

	env.now = env.baseTime.Add(4 * time.Minute)
	third, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("idempotent reconcile: %v", err)
	}
	if len(third.OpenedCases) != 0 || openedCalls != 1 {
		t.Fatalf("idempotent opened=%d calls=%d", len(third.OpenedCases), openedCalls)
	}
	items, err = env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("idempotent case_opened outbox = %+v, %v, want none", items, err)
	}
	reloaded, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get reloaded case: %v", err)
	}
	if reloaded.RouteInputsHash != newHash || reloaded.OpenNotified != updated.OpenNotified ||
		reloaded.OpenNotifiedSeverity != updated.OpenNotifiedSeverity {
		t.Fatalf("reloaded case = %+v, want unchanged route and notify state", reloaded)
	}
}

func TestReconcilerRouteRecheckRecurringTransitionsDoNotCollide(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler()
	critical := opensslFinding("fp-openssl-critical", "CVE-2026-0001")
	critical.Severity = models.SeverityCritical
	high := opensslFinding("fp-openssl-high", "CVE-2026-0002")
	high.Severity = models.SeverityHigh

	claimOne := func(stage string) models.DeliveryOutboxItem {
		t.Helper()
		items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
		if err != nil || len(items) != 1 {
			t.Fatalf("%s outbox = %+v, %v", stage, items, err)
		}
		if err := env.store.MarkDeliverySucceeded(env.ctx, items[0].ID, env.now.Add(2*time.Second)); err != nil {
			t.Fatalf("mark %s delivered: %v", stage, err)
		}
		return items[0]
	}
	routeHash := func() string {
		t.Helper()
		findings, err := env.store.ListFindings(env.ctx, env.ws, store.FindingFilter{HostID: env.hostID})
		if err != nil {
			t.Fatalf("list findings: %v", err)
		}
		return ComputeRouteInputsHash(findings)
	}

	env.now = env.baseTime
	env.ingestSnapshot("snap_route_a1", opensslPackages("1.0.0"), []models.Finding{critical})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	if len(first.OpenedCases) != 1 {
		t.Fatalf("initial opened cases = %+v", first.OpenedCases)
	}
	caseID := first.OpenedCases[0].ID
	hashA := routeHash()
	initial := claimOne("initial")
	if initial.DedupeKey != "case_opened:"+caseID {
		t.Fatalf("initial dedupe key = %q", initial.DedupeKey)
	}

	env.now = env.baseTime.Add(2 * time.Minute)
	env.ingestSnapshot("snap_route_b1", opensslPackages("1.0.0"), []models.Finding{critical, high})
	env.now = env.baseTime.Add(2*time.Minute + 30*time.Second)
	if _, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil); err != nil {
		t.Fatalf("first branch reconcile: %v", err)
	}
	hashB := routeHash()
	if hashB == hashA {
		t.Fatalf("route hash did not change after adding member: %s", hashB)
	}
	itemB1 := claimOne("first branch")
	wantB1 := "case_opened:" + caseID + ":route_recheck:2:" + hashB
	if itemB1.DedupeKey != wantB1 {
		t.Fatalf("first branch dedupe key = %q, want %q", itemB1.DedupeKey, wantB1)
	}
	var payloadB1 CaseOpenedOutboxPayload
	if err := json.Unmarshal([]byte(itemB1.PayloadJSON), &payloadB1); err != nil || !payloadB1.RouteRecheck {
		t.Fatalf("first branch payload = %+v, %v", payloadB1, err)
	}

	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_route_a2", opensslPackages("1.0.0"), []models.Finding{critical})
	env.now = env.baseTime.Add(3*time.Minute + 30*time.Second)
	if _, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil); err != nil {
		t.Fatalf("return branch reconcile: %v", err)
	}
	hashA2 := routeHash()
	if hashA2 != hashA {
		t.Fatalf("returned route hash = %q, want %q", hashA2, hashA)
	}
	itemA2 := claimOne("return branch")
	wantA2 := "case_opened:" + caseID + ":route_recheck:3:" + hashA
	if itemA2.DedupeKey != wantA2 {
		t.Fatalf("return branch dedupe key = %q, want %q", itemA2.DedupeKey, wantA2)
	}

	env.now = env.baseTime.Add(4 * time.Minute)
	env.ingestSnapshot("snap_route_b2", opensslPackages("1.0.0"), []models.Finding{critical, high})
	env.now = env.baseTime.Add(4*time.Minute + 30*time.Second)
	if _, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil); err != nil {
		t.Fatalf("second branch reconcile: %v", err)
	}
	hashB2 := routeHash()
	if hashB2 != hashB {
		t.Fatalf("second branch route hash = %q, want %q", hashB2, hashB)
	}
	itemB2 := claimOne("second branch")
	wantB2 := "case_opened:" + caseID + ":route_recheck:4:" + hashB
	if itemB2.DedupeKey != wantB2 {
		t.Fatalf("second branch dedupe key = %q, want %q", itemB2.DedupeKey, wantB2)
	}
	if itemB2.DedupeKey == itemB1.DedupeKey {
		t.Fatalf("second branch collided with first branch dedupe key %q", itemB1.DedupeKey)
	}
	var payloadB2 CaseOpenedOutboxPayload
	if err := json.Unmarshal([]byte(itemB2.PayloadJSON), &payloadB2); err != nil || !payloadB2.RouteRecheck {
		t.Fatalf("second branch payload = %+v, %v", payloadB2, err)
	}
	reloaded, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get case after recurring transitions: %v", err)
	}
	if reloaded.RouteInputsHash != hashB || !reloaded.OpenNotified || reloaded.OpenNotifiedSeverity != models.SeverityCritical {
		t.Fatalf("reloaded case = %+v", reloaded)
	}
}

func TestReconcilerRouteRecheckAfterEmptyTransition(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler()
	critical := opensslFinding("fp-openssl-critical", "CVE-2026-0001")
	critical.Severity = models.SeverityCritical
	env.now = env.baseTime
	env.ingestSnapshot("snap_a", opensslPackages("1.0.0"), []models.Finding{critical})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil || len(first.OpenedCases) != 1 {
		t.Fatalf("initial reconcile = %+v, %v", first, err)
	}
	caseID := first.OpenedCases[0].ID
	findings, err := env.store.ListFindings(env.ctx, env.ws, store.FindingFilter{HostID: env.hostID})
	if err != nil {
		t.Fatalf("list initial findings: %v", err)
	}
	initialHash := ComputeRouteInputsHash(findings)
	opened, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get opened case: %v", err)
	}
	if opened.RouteInputsHash != initialHash || !opened.OpenNotified {
		t.Fatalf("opened case hash=%q notified=%v", opened.RouteInputsHash, opened.OpenNotified)
	}
	initialMemberHash := append([]byte(nil), opened.MemberHash...)
	items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 || items[0].DedupeKey != "case_opened:"+caseID {
		t.Fatalf("initial outbox = %+v, %v", items, err)
	}
	if err := env.store.MarkDeliverySucceeded(env.ctx, items[0].ID, env.now.Add(2*time.Second)); err != nil {
		t.Fatalf("mark initial delivered: %v", err)
	}

	env.now = env.baseTime.Add(2 * time.Minute)
	env.ingestSnapshot("snap_a_empty", opensslPackages("1.0.0"), nil)
	env.now = env.baseTime.Add(2*time.Minute + 10*time.Second)
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil || len(second.OpenedCases) != 0 {
		t.Fatalf("empty reconcile = %+v, %v", second, err)
	}
	emptied, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get emptied case: %v", err)
	}
	emptyHash := ComputeRouteInputsHash(nil)
	if emptied.RouteInputsHash != emptyHash || emptied.ActiveFindingCount != 0 || !bytes.Equal(emptied.MemberHash, initialMemberHash) {
		t.Fatalf("emptied case hash=%q empty=%q count=%d memberMatch=%v", emptied.RouteInputsHash, emptyHash, emptied.ActiveFindingCount, bytes.Equal(emptied.MemberHash, initialMemberHash))
	}
	items, err = env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("empty transition outbox = %+v, %v, want none", items, err)
	}

	returned := opensslFinding("fp-openssl-critical", "CVE-2026-0001")
	returned.Severity = models.SeverityCritical
	env.now = env.baseTime.Add(3 * time.Minute)
	env.ingestSnapshot("snap_a_return", opensslPackages("1.0.0"), []models.Finding{returned})
	env.now = env.baseTime.Add(3*time.Minute + 10*time.Second)
	third, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil || len(third.OpenedCases) != 0 {
		t.Fatalf("return reconcile = %+v, %v", third, err)
	}
	reloaded, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil {
		t.Fatalf("get returned case: %v", err)
	}
	if reloaded.RouteInputsHash != initialHash {
		t.Fatalf("returned route hash = %q, want %q", reloaded.RouteInputsHash, initialHash)
	}
	items, err = env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("return route_recheck outbox = %+v, %v", items, err)
	}
	wantKey := "case_opened:" + caseID + ":route_recheck:" + fmt.Sprintf("%d", reloaded.Version) + ":" + initialHash
	if items[0].DedupeKey != wantKey {
		t.Fatalf("return dedupe key = %q, want %q", items[0].DedupeKey, wantKey)
	}
	var payload CaseOpenedOutboxPayload
	if err := json.Unmarshal([]byte(items[0].PayloadJSON), &payload); err != nil {
		t.Fatalf("decode return payload: %v", err)
	}
	if !payload.RouteRecheck || payload.Reopened || payload.CaseID != caseID || payload.HostID != env.hostID || payload.Episode != 1 {
		t.Fatalf("return payload = %+v", payload)
	}
}

func TestReconcilerRouteRecheckOnExpiredAcceptedRisk(t *testing.T) {
	t.Parallel()
	env := newReconcilerTestEnv(t)
	rec := env.newReconciler()
	critical := opensslFinding("fp-openssl-critical", "CVE-2026-0001")
	critical.Severity = models.SeverityCritical
	env.now = env.baseTime
	env.ingestSnapshot("snap_vuln", opensslPackages("1.0.0"), []models.Finding{critical})
	env.now = env.baseTime.Add(time.Minute)
	first, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil || len(first.OpenedCases) != 1 {
		t.Fatalf("initial reconcile = %+v, %v", first, err)
	}
	caseID := first.OpenedCases[0].ID
	items, err := env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 || items[0].DedupeKey != "case_opened:"+caseID {
		t.Fatalf("initial outbox = %+v, %v", items, err)
	}
	if err := env.store.MarkDeliverySucceeded(env.ctx, items[0].ID, env.now.Add(2*time.Second)); err != nil {
		t.Fatalf("mark initial delivered: %v", err)
	}
	until := env.now.Add(10 * time.Minute).UnixMilli()
	if _, err := env.store.AcceptCaseRisk(env.ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID:         env.ws,
		CaseID:              caseID,
		ExpectedCaseVersion: first.OpenedCases[0].Version,
		Actor:               "alice",
		Reason:              "temporary exposure",
		AcceptedUntilMs:     &until,
		NowMs:               env.now.UnixMilli(),
	}); err != nil {
		t.Fatalf("accept risk: %v", err)
	}
	accepted, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil || accepted.State != models.CaseStateAcceptedRisk || !accepted.OpenNotified {
		t.Fatalf("accepted case = %+v, %v", accepted, err)
	}
	env.now = time.UnixMilli(until + 1).UTC()
	second, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
	if err != nil || len(second.OpenedCases) != 0 {
		t.Fatalf("expiry reconcile = %+v, %v", second, err)
	}
	reopened, err := env.store.GetCase(env.ctx, env.ws, caseID)
	if err != nil || reopened.State != models.CaseStateOpen || reopened.RouteInputsHash != accepted.RouteInputsHash {
		t.Fatalf("reopened case = %+v, %v", reopened, err)
	}
	items, err = env.store.ClaimPendingDeliveriesByKinds(env.ctx, []string{models.DeliveryKindCaseOpened}, env.now.Add(time.Second), time.Minute, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("expiry route_recheck outbox = %+v, %v", items, err)
	}
	wantKey := "case_opened:" + caseID + ":route_recheck:" + fmt.Sprintf("%d", reopened.Version) + ":" + reopened.RouteInputsHash
	if items[0].DedupeKey != wantKey {
		t.Fatalf("expiry dedupe key = %q, want %q", items[0].DedupeKey, wantKey)
	}
	var payload CaseOpenedOutboxPayload
	if err := json.Unmarshal([]byte(items[0].PayloadJSON), &payload); err != nil {
		t.Fatalf("decode expiry payload: %v", err)
	}
	if !payload.RouteRecheck || !payload.Reopened || payload.CaseID != caseID || payload.HostID != env.hostID || payload.Episode != 1 {
		t.Fatalf("expiry payload = %+v", payload)
	}
}

func TestReconcilerVerificationFreshnessPolicyStricterOnly(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		minutes  int
		age      time.Duration
		verified bool
		reason   string
	}{
		{"stricter policy accepts 3 minute snapshot", 5, 3 * time.Minute, true, ""},
		{"stricter policy rejects 7 minute snapshot", 5, 7 * time.Minute, false, "stale_or_skewed_evidence"},
		{"over ceiling policy clamps and rejects 16 minute snapshot", 30, 16 * time.Minute, false, "stale_or_skewed_evidence"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newReconcilerTestEnv(t)
			rec := env.newReconciler(func(o *ReconcilerOptions) {
				o.FreshObservation = env.freshPackagesObservation
			})
			fixture := env.openAndDeploy(t, rec)
			policy := models.DefaultPolicy(env.ws)
			policy.VerificationFreshnessMinutes = &tc.minutes
			policy.UpdatedAt = env.baseTime
			if err := env.store.UpsertPolicy(env.ctx, policy); err != nil {
				t.Fatalf("upsert policy: %v", err)
			}
			env.now = env.deployAt.Add(tc.age)
			env.ingestSnapshot("snap_patched", opensslPackages("3.0.1"), nil)
			res, err := rec.ReconcileHost(env.ctx, env.ws, env.hostID, nil)
			if err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if tc.verified {
				if len(res.VerifiedCases) != 1 || len(res.BlockedCases) != 0 || len(res.Proofs) != 1 {
					t.Fatalf("verified result = %+v", res)
				}
				return
			}
			assertVerificationBlocked(t, env, res, fixture.caseID, tc.reason)
		})
	}
}
