package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

type snapshotAcceptedResponse struct {
	SnapshotID    string                        `json:"snapshot_id"`
	InventoryRefs *models.SnapshotInventoryRefs `json:"inventory_refs"`
}

type inventoryRefConflict struct {
	Error   string   `json:"error"`
	Code    string   `json:"code"`
	Missing []string `json:"missing"`
}

func assertInventoryRefsCapability(t *testing.T, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Get(models.CapabilityHeader); got != models.CapabilityInventoryRefsV1 {
		t.Fatalf("%s header = %q, want %q", models.CapabilityHeader, got, models.CapabilityInventoryRefsV1)
	}
}

func inventoryRefsLargePackages() []models.PackageInfo {
	pkgs := make([]models.PackageInfo, 0, 50)
	pkgs = append(pkgs, models.PackageInfo{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"})
	for i := 1; i < 50; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("example-package-%02d", i),
			Version:   fmt.Sprintf("1.%d.0", i%7),
			Ecosystem: "Ubuntu",
			Manager:   "apt",
		})
	}
	return pkgs
}

func inventoryRefsLargeContainerPackages() []models.ContainerPackageInfo {
	cpkgs := make([]models.ContainerPackageInfo, 0, 16)
	for i := 0; i < 16; i++ {
		cpkgs = append(cpkgs, models.ContainerPackageInfo{
			ContainerID:   "c1",
			ContainerName: "web",
			Image:         "nginx:latest",
			Name:          fmt.Sprintf("container-package-%02d", i),
			Version:       "2.0.0",
			Ecosystem:     "Debian",
			Manager:       "dpkg",
		})
	}
	return cpkgs
}

func inventoryRefsRoundTripFacts(collectedAt time.Time, port int) models.SnapshotFacts {
	facts := testSnapshotFacts()
	facts.Host.Hostname = "inventory-ref-host"
	facts.Ports = []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: port, Process: "postgres", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
	}
	facts.Packages = inventoryRefsLargePackages()
	facts.ContainerPackages = inventoryRefsLargeContainerPackages()
	startedAt := collectedAt.Add(-time.Second)
	facts.CollectorReports = map[string]models.CollectorReport{
		"packages": {
			Status:          models.CollectorStatusComplete,
			Authoritative:   true,
			StartedAt:       startedAt,
			CollectedAt:     collectedAt,
			CoverageVersion: 1,
		},
		"container_packages": {
			Status:          models.CollectorStatusComplete,
			Authoritative:   true,
			StartedAt:       startedAt,
			CollectedAt:     collectedAt,
			CoverageVersion: 1,
		},
	}
	return facts
}

func factsBodyOmittingInventory(t *testing.T, facts models.SnapshotFacts) map[string]any {
	t.Helper()
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("marshal facts: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal facts: %v", err)
	}
	delete(out, "packages")
	delete(out, "container_packages")
	return out
}

func mustMarshalBody(t *testing.T, body map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request body: %v", err)
	}
	return raw
}

func requireInventoryRefsEqual(t *testing.T, label string, got *models.SnapshotInventoryRefs, wantPkg, wantCPkg string) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: inventory_refs missing", label)
	}
	if got.PackagesSHA256 != wantPkg || got.ContainerPackagesSHA256 != wantCPkg {
		t.Fatalf("%s: inventory_refs = %+v, want packages=%q container_packages=%q", label, *got, wantPkg, wantCPkg)
	}
}

type inventoryPackageProjection struct {
	Source        string
	ContainerName string
	Name          string
	Version       string
	Arch          string
	Ecosystem     string
	Manager       string
}

type inventoryContainerProjection struct {
	ContainerID   string
	Name          string
	Image         string
	State         string
	RunningAsRoot bool
	Privileged    bool
	DockerSock    bool
	HostNetwork   bool
	Public        bool
}

type findingProjection struct {
	RuleID         string
	Category       models.FindingCategory
	Severity       models.Severity
	Status         models.FindingStatus
	Title          string
	Description    string
	Evidence       string
	Remediation    string
	RemediationCmd string
	ToxicFactors   []string
	CVEIDs         []string
	Controls       []string
	Port           int
	Service        string
	KEV            bool
}

type driftProjection struct {
	Kind     string
	Severity models.Severity
	Title    string
	Detail   string
	Metadata string
}

type metaProjection struct {
	EvidenceEpoch      string
	CollectorsJSON     string
	OSVFailed          bool
	OSVOutcomeRecorded bool
	CollectedAtPresent bool
}

type inventoryRefsOutcome struct {
	Facts               models.SnapshotFacts
	Meta                metaProjection
	InventoryPackages   []inventoryPackageProjection
	InventoryContainers []inventoryContainerProjection
	Findings            []findingProjection
	Drift               []driftProjection
	PostureScore        int
	FindingCounts       models.SeverityCounts
}

func captureInventoryRefsOutcome(t *testing.T, env *testEnv, hostID, prevSnapshotID, snapshotID string) inventoryRefsOutcome {
	t.Helper()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID

	snap, err := env.store.GetSnapshot(ctx, ws, snapshotID)
	if err != nil {
		t.Fatalf("get snapshot %s: %v", snapshotID, err)
	}
	meta, err := env.store.GetSnapshotEvidenceMeta(ctx, ws, snapshotID)
	if err != nil {
		t.Fatalf("get snapshot evidence meta %s: %v", snapshotID, err)
	}
	var collectors map[string]cases.CollectorObservation
	if err := json.Unmarshal([]byte(meta.CollectorsJSON), &collectors); err != nil {
		t.Fatalf("decode collectors json: %v: %s", err, meta.CollectorsJSON)
	}
	for _, name := range []string{models.InventoryBlockKindPackages, models.InventoryBlockKindContainerPackage} {
		obs, ok := collectors[name]
		if !ok || !obs.Present || !obs.Authoritative || obs.CarriedForward || obs.Status != models.CollectorStatusComplete {
			t.Fatalf("collector %s metadata = %+v, want present authoritative complete and not carried forward", name, obs)
		}
	}
	host, err := env.store.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host %s: %v", hostID, err)
	}

	pkgs, err := env.store.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("search inventory packages: %v", err)
	}
	pkgOut := make([]inventoryPackageProjection, 0, len(pkgs))
	for _, p := range pkgs {
		pkgOut = append(pkgOut, inventoryPackageProjection{
			Source: p.Source, ContainerName: p.ContainerName, Name: p.Name, Version: p.Version,
			Arch: p.Arch, Ecosystem: p.Ecosystem, Manager: p.Manager,
		})
	}
	sort.Slice(pkgOut, func(i, j int) bool {
		return strings.Join([]string{pkgOut[i].Source, pkgOut[i].ContainerName, pkgOut[i].Name, pkgOut[i].Version, pkgOut[i].Arch, pkgOut[i].Ecosystem, pkgOut[i].Manager}, "\x00") <
			strings.Join([]string{pkgOut[j].Source, pkgOut[j].ContainerName, pkgOut[j].Name, pkgOut[j].Version, pkgOut[j].Arch, pkgOut[j].Ecosystem, pkgOut[j].Manager}, "\x00")
	})

	containers, err := env.store.SearchInventoryContainers(ctx, ws, store.InventoryFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("search inventory containers: %v", err)
	}
	containerOut := make([]inventoryContainerProjection, 0, len(containers))
	for _, c := range containers {
		containerOut = append(containerOut, inventoryContainerProjection{
			ContainerID: c.ContainerID, Name: c.Name, Image: c.Image, State: c.State,
			RunningAsRoot: c.RunningAsRoot, Privileged: c.Privileged, DockerSock: c.DockerSock,
			HostNetwork: c.HostNetwork, Public: c.Public,
		})
	}
	sort.Slice(containerOut, func(i, j int) bool {
		return strings.Join([]string{containerOut[i].ContainerID, containerOut[i].Name, containerOut[i].Image, containerOut[i].State}, "\x00") <
			strings.Join([]string{containerOut[j].ContainerID, containerOut[j].Name, containerOut[j].Image, containerOut[j].State}, "\x00")
	})

	normalize := func(s string) string {
		s = strings.ReplaceAll(s, hostID, "<host>")
		if prevSnapshotID != "" {
			s = strings.ReplaceAll(s, prevSnapshotID, "<prev-snapshot>")
		}
		if snapshotID != "" {
			s = strings.ReplaceAll(s, snapshotID, "<snapshot>")
		}
		return s
	}

	findings, err := env.store.ListFindings(ctx, ws, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	findingOut := make([]findingProjection, 0, len(findings))
	for _, f := range findings {
		evidenceRaw, err := json.Marshal(f.Evidence)
		if err != nil {
			t.Fatalf("marshal finding evidence: %v", err)
		}
		findingOut = append(findingOut, findingProjection{
			RuleID: f.RuleID, Category: f.Category, Severity: f.Severity,
			Status: f.Status, Title: normalize(f.Title), Description: normalize(f.Description),
			Evidence: normalize(string(evidenceRaw)), Remediation: normalize(f.Remediation),
			RemediationCmd: normalize(f.RemediationCmd), ToxicFactors: f.ToxicFactors, CVEIDs: f.CVEIDs,
			Controls: f.Controls, Port: f.Port, Service: f.Service, KEV: f.KEV,
		})
	}
	sort.Slice(findingOut, func(i, j int) bool {
		return strings.Join([]string{findingOut[i].RuleID, findingOut[i].Title, string(findingOut[i].Status)}, "\x00") <
			strings.Join([]string{findingOut[j].RuleID, findingOut[j].Title, string(findingOut[j].Status)}, "\x00")
	})

	drift, err := env.store.ListDriftEvents(ctx, ws, hostID, 100)
	if err != nil {
		t.Fatalf("list drift events: %v", err)
	}
	driftOut := make([]driftProjection, 0, len(drift))
	for _, ev := range drift {
		metaRaw, err := json.Marshal(ev.Metadata)
		if err != nil {
			t.Fatalf("marshal drift metadata: %v", err)
		}
		driftOut = append(driftOut, driftProjection{
			Kind: ev.Kind, Severity: ev.Severity, Title: normalize(ev.Title), Detail: normalize(ev.Detail), Metadata: normalize(string(metaRaw)),
		})
	}
	sort.Slice(driftOut, func(i, j int) bool {
		return strings.Join([]string{driftOut[i].Kind, driftOut[i].Title, driftOut[i].Detail, driftOut[i].Metadata}, "\x00") <
			strings.Join([]string{driftOut[j].Kind, driftOut[j].Title, driftOut[j].Detail, driftOut[j].Metadata}, "\x00")
	})

	return inventoryRefsOutcome{
		Facts: snap.Facts,
		Meta: metaProjection{
			EvidenceEpoch:      meta.EvidenceEpoch,
			CollectorsJSON:     meta.CollectorsJSON,
			OSVFailed:          meta.OSVFailed,
			OSVOutcomeRecorded: meta.OSVOutcomeRecorded,
			CollectedAtPresent: meta.CollectedAtPresent,
		},
		InventoryPackages:   pkgOut,
		InventoryContainers: containerOut,
		Findings:            findingOut,
		Drift:               driftOut,
		PostureScore:        host.PostureScore,
		FindingCounts:       host.FindingCounts,
	}
}

func requireInventoryRefsOutcomeEqual(t *testing.T, label string, want, got inventoryRefsOutcome) {
	t.Helper()
	if !reflect.DeepEqual(want.Facts, got.Facts) {
		t.Fatalf("%s snapshot facts differ:\nwant=%+v\ngot=%+v", label, want.Facts, got.Facts)
	}
	if want.Meta != got.Meta {
		t.Fatalf("%s snapshot evidence meta differ: want=%+v got=%+v", label, want.Meta, got.Meta)
	}
	if !reflect.DeepEqual(want.InventoryPackages, got.InventoryPackages) {
		t.Fatalf("%s inventory packages differ:\nwant=%+v\ngot=%+v", label, want.InventoryPackages, got.InventoryPackages)
	}
	if !reflect.DeepEqual(want.InventoryContainers, got.InventoryContainers) {
		t.Fatalf("%s inventory containers differ:\nwant=%+v\ngot=%+v", label, want.InventoryContainers, got.InventoryContainers)
	}
	if !reflect.DeepEqual(want.Findings, got.Findings) {
		t.Fatalf("%s findings differ:\nwant=%+v\ngot=%+v", label, want.Findings, got.Findings)
	}
	if !reflect.DeepEqual(want.Drift, got.Drift) {
		t.Fatalf("%s drift differ:\nwant=%+v\ngot=%+v", label, want.Drift, got.Drift)
	}
	if want.PostureScore != got.PostureScore || want.FindingCounts != got.FindingCounts {
		t.Fatalf("%s posture differ: want score=%d counts=%+v got score=%d counts=%+v",
			label, want.PostureScore, want.FindingCounts, got.PostureScore, got.FindingCounts)
	}
}

func TestIngestInventoryRefsCapabilityAndRoundTripIdentity(t *testing.T) {
	t.Parallel()
	osv := staticOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID:       "CVE-2026-9001",
			Summary:  "openssl vulnerable package",
			Severity: models.SeverityCritical,
			Fixed:    "3.0.2",
		}},
	}
	env := newTestEnvWithAnalyzer(t, analyzer.New(osv))
	env.setupAdmin()

	base := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	t1 := base
	t2 := base.Add(time.Minute)
	facts1 := inventoryRefsRoundTripFacts(t1, 5432)
	facts2 := inventoryRefsRoundTripFacts(t2, 8080)

	_, wantPkgDigest1, err := models.CanonicalPackagesJSON(facts1.Packages)
	if err != nil {
		t.Fatalf("canonical packages digest: %v", err)
	}
	_, wantCPkgDigest1, err := models.CanonicalContainerPackagesJSON(facts1.ContainerPackages)
	if err != nil {
		t.Fatalf("canonical container packages digest: %v", err)
	}
	_, wantPkgDigest2, err := models.CanonicalPackagesJSON(facts2.Packages)
	if err != nil {
		t.Fatalf("canonical packages digest: %v", err)
	}
	_, wantCPkgDigest2, err := models.CanonicalContainerPackagesJSON(facts2.ContainerPackages)
	if err != nil {
		t.Fatalf("canonical container packages digest: %v", err)
	}

	inlineHostID, inlineToken := env.enrollNamedHost("inline-sync-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, inlineToken, nil)
	requireStatus(t, resp, http.StatusOK)
	assertInventoryRefsCapability(t, resp)

	firstBody := map[string]any{"collected_at": t1, "facts": facts1}
	var inlineSnap1 snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", firstBody, inlineToken, &inlineSnap1)
	requireStatus(t, resp, http.StatusOK)
	assertInventoryRefsCapability(t, resp)
	requireInventoryRefsEqual(t, "first inline snapshot", inlineSnap1.InventoryRefs, wantPkgDigest1, wantCPkgDigest1)

	inlineSecondBody := map[string]any{"collected_at": t2, "facts": facts2}
	var inlineSnap2 snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", inlineSecondBody, inlineToken, &inlineSnap2)
	requireStatus(t, resp, http.StatusOK)
	assertInventoryRefsCapability(t, resp)
	requireInventoryRefsEqual(t, "second inline snapshot", inlineSnap2.InventoryRefs, wantPkgDigest2, wantCPkgDigest2)

	refSyncHostID, refSyncToken := env.enrollNamedHost("ref-sync-host")
	var refSyncSnap1 snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", firstBody, refSyncToken, &refSyncSnap1)
	requireStatus(t, resp, http.StatusOK)
	requireInventoryRefsEqual(t, "ref sync first snapshot", refSyncSnap1.InventoryRefs, wantPkgDigest1, wantCPkgDigest1)

	refSecondBody := map[string]any{
		"collected_at":   t2,
		"facts":          factsBodyOmittingInventory(t, facts2),
		"inventory_refs": refSyncSnap1.InventoryRefs,
	}
	var refSyncSnap2 snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", refSecondBody, refSyncToken, &refSyncSnap2)
	requireStatus(t, resp, http.StatusOK)
	assertInventoryRefsCapability(t, resp)
	requireInventoryRefsEqual(t, "ref sync second snapshot", refSyncSnap2.InventoryRefs, wantPkgDigest2, wantCPkgDigest2)

	refAsyncHostID, refAsyncToken := env.enrollNamedHost("ref-async-host")
	var refAsyncSnap1 snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", firstBody, refAsyncToken, &refAsyncSnap1)
	requireStatus(t, resp, http.StatusOK)
	requireInventoryRefsEqual(t, "ref async first snapshot", refAsyncSnap1.InventoryRefs, wantPkgDigest1, wantCPkgDigest1)

	refAsyncBody := map[string]any{
		"collected_at":   t2,
		"facts":          factsBodyOmittingInventory(t, facts2),
		"inventory_refs": refAsyncSnap1.InventoryRefs,
	}
	var refAsyncSnap2 snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", refAsyncBody, refAsyncToken, &refAsyncSnap2)
	requireStatus(t, resp, http.StatusAccepted)
	assertInventoryRefsCapability(t, resp)
	requireInventoryRefsEqual(t, "ref async second snapshot", refAsyncSnap2.InventoryRefs, wantPkgDigest2, wantCPkgDigest2)
	env.apiServer.WaitBackground()

	inlineBytes := len(mustMarshalBody(t, inlineSecondBody))
	refSyncBytes := len(mustMarshalBody(t, refSecondBody))
	refAsyncBytes := len(mustMarshalBody(t, refAsyncBody))
	t.Logf("snapshot wire bytes: inline_full=%d refs_sync=%d refs_async=%d", inlineBytes, refSyncBytes, refAsyncBytes)
	if refSyncBytes*4 >= inlineBytes {
		t.Fatalf("ref sync payload %d bytes is not significantly smaller than inline %d bytes", refSyncBytes, inlineBytes)
	}
	if refAsyncBytes*4 >= inlineBytes {
		t.Fatalf("ref async payload %d bytes is not significantly smaller than inline %d bytes", refAsyncBytes, inlineBytes)
	}

	baseline := captureInventoryRefsOutcome(t, env, inlineHostID, inlineSnap1.SnapshotID, inlineSnap2.SnapshotID)
	refSync := captureInventoryRefsOutcome(t, env, refSyncHostID, refSyncSnap1.SnapshotID, refSyncSnap2.SnapshotID)
	requireInventoryRefsOutcomeEqual(t, "sync digest ref", baseline, refSync)
	refAsync := captureInventoryRefsOutcome(t, env, refAsyncHostID, refAsyncSnap1.SnapshotID, refAsyncSnap2.SnapshotID)
	requireInventoryRefsOutcomeEqual(t, "async digest ref", baseline, refAsync)
}

func TestIngestInventoryRefsLegacyInlineCompatibility(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	facts := testSnapshotFacts()
	facts.Host.Hostname = "legacy-inline-host"
	facts.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"}}
	facts.ContainerPackages = []models.ContainerPackageInfo{{
		ContainerID: "c1", ContainerName: "web", Image: "nginx:latest", Name: "openssl", Version: "1.0.0", Ecosystem: "Debian", Manager: "dpkg",
	}}
	body := map[string]any{"collected_at": time.Now().UTC().Add(-time.Minute), "facts": facts}

	var out map[string]any
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, &out)
	requireStatus(t, resp, http.StatusOK)
	for _, key := range []string{"snapshot_id", "host_id", "host_revision", "posture_score", "finding_counts", "drift_count"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("legacy response missing %q: %+v", key, out)
		}
	}
	snapshotID, _ := out["snapshot_id"].(string)
	if snapshotID == "" {
		t.Fatalf("legacy response missing snapshot_id: %+v", out)
	}
	rawRefs, ok := out["inventory_refs"]
	if !ok {
		t.Fatalf("legacy response missing additive inventory_refs: %+v", out)
	}
	var refs models.SnapshotInventoryRefs
	refsRaw, err := json.Marshal(rawRefs)
	if err != nil {
		t.Fatalf("marshal response inventory_refs: %v", err)
	}
	if err := json.Unmarshal(refsRaw, &refs); err != nil {
		t.Fatalf("decode response inventory_refs: %v", err)
	}
	_, wantPkgDigest, err := models.CanonicalPackagesJSON(facts.Packages)
	if err != nil {
		t.Fatalf("canonical packages digest: %v", err)
	}
	_, wantCPkgDigest, err := models.CanonicalContainerPackagesJSON(facts.ContainerPackages)
	if err != nil {
		t.Fatalf("canonical container packages digest: %v", err)
	}
	requireInventoryRefsEqual(t, "legacy inline", &refs, wantPkgDigest, wantCPkgDigest)

	snap, err := env.store.GetSnapshot(ctx, ws, snapshotID)
	if err != nil {
		t.Fatalf("load legacy snapshot: %v", err)
	}
	if snap.HostID != hostID || !reflect.DeepEqual(snap.Facts.Packages, facts.Packages) || !reflect.DeepEqual(snap.Facts.ContainerPackages, facts.ContainerPackages) {
		t.Fatalf("legacy snapshot facts changed: %+v", snap.Facts)
	}
	pkgs, err := env.store.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("search inventory packages: %v", err)
	}
	if len(pkgs) != len(facts.Packages)+len(facts.ContainerPackages) {
		t.Fatalf("inventory package rows = %d, want %d", len(pkgs), len(facts.Packages)+len(facts.ContainerPackages))
	}

	empty := testSnapshotFacts()
	emptyNow := time.Now().UTC()
	empty.CollectorReports = map[string]models.CollectorReport{
		"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: emptyNow},
		"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: emptyNow},
	}
	var emptyOut map[string]any
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": empty}, agentToken, &emptyOut)
	requireStatus(t, resp, http.StatusOK)
	if _, ok := emptyOut["inventory_refs"]; ok {
		t.Fatalf("empty inventory snapshot unexpectedly returned inventory_refs: %+v", emptyOut)
	}
}

func TestIngestInventoryRefsValidationAndFailClosed(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	hostID, agentToken := env.enrollHost()

	missingDigest := models.InventoryBlockDigest([]byte("missing-inventory-block"))
	inlinePkgFacts := testSnapshotFacts()
	inlinePkgFacts.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"}}
	inlineContainerFacts := testSnapshotFacts()
	inlineContainerFacts.ContainerPackages = []models.ContainerPackageInfo{{
		ContainerID: "c1", ContainerName: "web", Image: "nginx:latest", Name: "openssl", Version: "1.0.0", Ecosystem: "Debian", Manager: "dpkg",
	}}

	post := func(body map[string]any, wantStatus int, wantSubstring string) (*http.Response, []byte) {
		t.Helper()
		resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken)
		requireStatus(t, resp, wantStatus)
		assertInventoryRefsCapability(t, resp)
		if wantSubstring != "" && !strings.Contains(string(raw), wantSubstring) {
			t.Fatalf("response = %s, want substring %q", raw, wantSubstring)
		}
		return resp, raw
	}

	post(map[string]any{
		"facts":          inlinePkgFacts,
		"inventory_refs": map[string]any{"packages_sha256": missingDigest},
	}, http.StatusBadRequest, "cannot specify both inline packages and inventory_refs.packages_sha256")
	post(map[string]any{
		"facts":          inlineContainerFacts,
		"inventory_refs": map[string]any{"container_packages_sha256": missingDigest},
	}, http.StatusBadRequest, "cannot specify both inline container_packages and inventory_refs.container_packages_sha256")

	invalidDigests := map[string]string{
		"uppercase": strings.ToUpper(strings.Repeat("ab", 32)),
		"short":     strings.Repeat("a", 63),
		"nonhex":    strings.Repeat("g", 64),
	}
	for _, field := range []string{"packages_sha256", "container_packages_sha256"} {
		for name, digest := range invalidDigests {
			t.Run(field+"_"+name, func(t *testing.T) {
				post(map[string]any{
					"facts":          testSnapshotFacts(),
					"inventory_refs": map[string]any{field: digest},
				}, http.StatusBadRequest, "invalid inventory_refs."+field)
			})
		}
	}

	_, raw := post(map[string]any{
		"facts":          factsBodyOmittingInventory(t, testSnapshotFacts()),
		"inventory_refs": map[string]any{"packages_sha256": missingDigest},
	}, http.StatusConflict, "")
	var conflict inventoryRefConflict
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatalf("decode conflict response: %v: %s", err, raw)
	}
	if conflict.Error != "referenced inventory block not found" || conflict.Code != models.ErrorCodeInventoryRefMissing ||
		!reflect.DeepEqual(conflict.Missing, []string{models.InventoryBlockKindPackages}) {
		t.Fatalf("unexpected missing block response: %+v", conflict)
	}
	snapshots, err := env.store.ListHostSnapshots(ctx, ws, hostID, 10)
	if err != nil {
		t.Fatalf("list host snapshots: %v", err)
	}
	if len(snapshots) != 0 {
		t.Fatalf("missing block persisted %d snapshot(s)", len(snapshots))
	}

	_, raw = post(map[string]any{
		"facts": factsBodyOmittingInventory(t, testSnapshotFacts()),
		"inventory_refs": map[string]any{
			"packages_sha256":           missingDigest,
			"container_packages_sha256": missingDigest,
		},
	}, http.StatusConflict, "")
	conflict = inventoryRefConflict{}
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatalf("decode conflict response: %v: %s", err, raw)
	}
	if conflict.Code != models.ErrorCodeInventoryRefMissing ||
		!reflect.DeepEqual(conflict.Missing, []string{models.InventoryBlockKindPackages, models.InventoryBlockKindContainerPackage}) {
		t.Fatalf("unexpected missing blocks response: %+v", conflict)
	}
	snapshots, err = env.store.ListHostSnapshots(ctx, ws, hostID, 10)
	if err != nil {
		t.Fatalf("list host snapshots: %v", err)
	}
	if len(snapshots) != 0 {
		t.Fatalf("missing blocks persisted %d snapshot(s)", len(snapshots))
	}

	var accepted snapshotAcceptedResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": inlinePkgFacts}, agentToken, &accepted)
	requireStatus(t, resp, http.StatusOK)
	if accepted.InventoryRefs == nil || accepted.InventoryRefs.PackagesSHA256 == "" {
		t.Fatalf("inline snapshot did not return packages digest: %+v", accepted.InventoryRefs)
	}

	_, raw = post(map[string]any{
		"facts": factsBodyOmittingInventory(t, testSnapshotFacts()),
		"inventory_refs": map[string]any{
			"packages_sha256":           accepted.InventoryRefs.PackagesSHA256,
			"container_packages_sha256": missingDigest,
		},
	}, http.StatusConflict, "")
	conflict = inventoryRefConflict{}
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatalf("decode partial conflict response: %v: %s", err, raw)
	}
	if conflict.Code != models.ErrorCodeInventoryRefMissing || !reflect.DeepEqual(conflict.Missing, []string{models.InventoryBlockKindContainerPackage}) {
		t.Fatalf("unexpected partial missing response: %+v", conflict)
	}
	snapshots, err = env.store.ListHostSnapshots(ctx, ws, hostID, 10)
	if err != nil {
		t.Fatalf("list host snapshots: %v", err)
	}
	if len(snapshots) != 1 || snapshots[0].ID != accepted.SnapshotID {
		t.Fatalf("partial resolution persisted snapshots: %+v", snapshots)
	}

	t.Run("storage error fails closed", func(t *testing.T) {
		t.Parallel()
		errEnv := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
			return &inventoryLookupErrorStore{
				Store:        st,
				packagesErr:  errors.New("disk I/O error"),
				containerErr: errors.New("disk I/O error"),
			}
		})
		errHostID, errToken := errEnv.enrollHost()
		emptyFacts := factsBodyOmittingInventory(t, testSnapshotFacts())
		for _, body := range []map[string]any{
			{"facts": emptyFacts, "inventory_refs": map[string]any{"packages_sha256": missingDigest}},
			{"facts": emptyFacts, "inventory_refs": map[string]any{"container_packages_sha256": missingDigest}},
		} {
			resp, raw := errEnv.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", body, errToken)
			requireStatus(t, resp, http.StatusInternalServerError)
			assertInventoryRefsCapability(t, resp)
			if !strings.Contains(string(raw), "unable to load inventory block") {
				t.Fatalf("response = %s, want unable to load inventory block", raw)
			}
		}
		snaps, err := errEnv.store.ListHostSnapshots(ctx, ws, errHostID, 10)
		if err != nil {
			t.Fatalf("list host snapshots after storage error: %v", err)
		}
		if len(snaps) != 0 {
			t.Fatalf("storage error persisted %d snapshot(s)", len(snaps))
		}
	})
}

type inventoryLookupErrorStore struct {
	store.Store
	packagesErr  error
	containerErr error
}

func (s *inventoryLookupErrorStore) GetSnapshotInventoryPackages(ctx context.Context, workspaceID, hostID, digest string) ([]models.PackageInfo, error) {
	if s.packagesErr != nil {
		return nil, s.packagesErr
	}
	return s.Store.GetSnapshotInventoryPackages(ctx, workspaceID, hostID, digest)
}

func (s *inventoryLookupErrorStore) GetSnapshotInventoryContainerPackages(ctx context.Context, workspaceID, hostID, digest string) ([]models.ContainerPackageInfo, error) {
	if s.containerErr != nil {
		return nil, s.containerErr
	}
	return s.Store.GetSnapshotInventoryContainerPackages(ctx, workspaceID, hostID, digest)
}

func enrollTestHostInWorkspace(t *testing.T, env *testEnv, workspaceID, hostname string) (string, string) {
	t.Helper()
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": hostname}, "", workspaceID, &tokenResp)
	requireStatus(t, resp, http.StatusCreated)
	var enrollResp struct {
		HostID     string `json:"host_id"`
		AgentToken string `json:"agent_token"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         hostname,
		"os":               "linux",
		"distro":           "ubuntu",
		"distro_version":   "24.04",
		"kernel":           "6.8",
		"arch":             "amd64",
		"agent_version":    "0.1.0",
		"ips":              []string{"10.0.0.6"},
	}, "", &enrollResp)
	requireStatus(t, resp, http.StatusOK)
	if enrollResp.HostID == "" || enrollResp.AgentToken == "" {
		t.Fatalf("unexpected enroll response: %+v", enrollResp)
	}
	return enrollResp.HostID, enrollResp.AgentToken
}

func TestIngestInventoryRefsHostAndWorkspaceIsolation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID

	_, tokenA := env.enrollNamedHost("isolation-host-a")
	factsA := testSnapshotFacts()
	factsA.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"}}
	factsA.ContainerPackages = []models.ContainerPackageInfo{{
		ContainerID: "c1", ContainerName: "web", Image: "nginx:latest", Name: "curl", Version: "8.0.0", Ecosystem: "Debian", Manager: "dpkg",
	}}
	var snapA snapshotAcceptedResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": factsA}, tokenA, &snapA)
	requireStatus(t, resp, http.StatusOK)
	if snapA.InventoryRefs == nil || snapA.InventoryRefs.PackagesSHA256 == "" || snapA.InventoryRefs.ContainerPackagesSHA256 == "" {
		t.Fatalf("host A snapshot missing inventory_refs: %+v", snapA.InventoryRefs)
	}

	hostB, tokenB := env.enrollNamedHost("isolation-host-b")
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":          factsBodyOmittingInventory(t, testSnapshotFacts()),
		"inventory_refs": map[string]any{"packages_sha256": snapA.InventoryRefs.PackagesSHA256},
	}, tokenB)
	requireStatus(t, resp, http.StatusConflict)
	assertInventoryRefsCapability(t, resp)
	var conflict inventoryRefConflict
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatalf("decode host isolation conflict: %v: %s", err, raw)
	}
	if conflict.Code != models.ErrorCodeInventoryRefMissing || !reflect.DeepEqual(conflict.Missing, []string{models.InventoryBlockKindPackages}) {
		t.Fatalf("unexpected host isolation response: %+v", conflict)
	}
	snapshotsB, err := env.store.ListHostSnapshots(ctx, ws, hostB, 10)
	if err != nil {
		t.Fatalf("list host B snapshots: %v", err)
	}
	if len(snapshotsB) != 0 {
		t.Fatalf("cross-host digest persisted %d snapshot(s)", len(snapshotsB))
	}

	wsB := env.createWorkspace(t, "Isolation Team", "isolation-team")
	hostC, tokenC := enrollTestHostInWorkspace(t, env, wsB, "isolation-host-ws-b")
	resp, raw = env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":          factsBodyOmittingInventory(t, testSnapshotFacts()),
		"inventory_refs": map[string]any{"packages_sha256": snapA.InventoryRefs.PackagesSHA256},
	}, tokenC)
	requireStatus(t, resp, http.StatusConflict)
	assertInventoryRefsCapability(t, resp)
	conflict = inventoryRefConflict{}
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatalf("decode workspace isolation conflict: %v: %s", err, raw)
	}
	if conflict.Code != models.ErrorCodeInventoryRefMissing || !reflect.DeepEqual(conflict.Missing, []string{models.InventoryBlockKindPackages}) {
		t.Fatalf("unexpected workspace isolation response: %+v", conflict)
	}

	resp, raw = env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":          factsBodyOmittingInventory(t, testSnapshotFacts()),
		"inventory_refs": map[string]any{"container_packages_sha256": snapA.InventoryRefs.ContainerPackagesSHA256},
	}, tokenC)
	requireStatus(t, resp, http.StatusConflict)
	conflict = inventoryRefConflict{}
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatalf("decode container workspace isolation conflict: %v: %s", err, raw)
	}
	if conflict.Code != models.ErrorCodeInventoryRefMissing || !reflect.DeepEqual(conflict.Missing, []string{models.InventoryBlockKindContainerPackage}) {
		t.Fatalf("unexpected container workspace isolation response: %+v", conflict)
	}
	snapshotsC, err := env.store.ListHostSnapshots(ctx, wsB, hostC, 10)
	if err != nil {
		t.Fatalf("list host C snapshots: %v", err)
	}
	if len(snapshotsC) != 0 {
		t.Fatalf("cross-workspace digest persisted %d snapshot(s)", len(snapshotsC))
	}
}

func TestIngestInventoryRefsDedicatedRoute(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID

	base := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute)
	seedFacts := inventoryRefsRoundTripFacts(base, 5432)
	var seeded snapshotAcceptedResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": base, "facts": seedFacts}, agentToken, &seeded)
	requireStatus(t, resp, http.StatusOK)
	if seeded.InventoryRefs == nil || seeded.InventoryRefs.PackagesSHA256 == "" || seeded.InventoryRefs.ContainerPackagesSHA256 == "" {
		t.Fatalf("seed snapshot missing inventory_refs: %+v", seeded.InventoryRefs)
	}

	refFacts := inventoryRefsRoundTripFacts(base.Add(time.Minute), 8080)
	refBody := map[string]any{
		"collected_at":   base.Add(time.Minute),
		"facts":          factsBodyOmittingInventory(t, refFacts),
		"inventory_refs": seeded.InventoryRefs,
	}

	var syncOut snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot/refs", refBody, agentToken, &syncOut)
	requireStatus(t, resp, http.StatusOK)
	assertInventoryRefsCapability(t, resp)
	if syncOut.SnapshotID == "" {
		t.Fatal("refs sync snapshot missing id")
	}

	var asyncOut snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot/refs?async=1", refBody, agentToken, &asyncOut)
	requireStatus(t, resp, http.StatusAccepted)
	assertInventoryRefsCapability(t, resp)
	if asyncOut.SnapshotID == "" {
		t.Fatal("refs async snapshot missing id")
	}
	env.apiServer.WaitBackground()

	rejected := []map[string]any{
		{"facts": refFacts},
		{"facts": refFacts, "inventory_refs": map[string]any{}},
		{"facts": refFacts, "inventory_refs": nil},
		{"facts": refFacts, "inventory_refs": map[string]any{"packages_sha256": nil}},
	}
	for i, body := range rejected {
		resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot/refs", body, agentToken)
		requireStatus(t, resp, http.StatusBadRequest)
		assertInventoryRefsCapability(t, resp)
		if !strings.Contains(string(raw), "inventory_refs required") {
			t.Fatalf("rejected case %d response = %s, want inventory_refs required", i, raw)
		}
	}

	snapshots, err := env.store.ListHostSnapshots(ctx, ws, hostID, 10)
	if err != nil {
		t.Fatalf("list host snapshots: %v", err)
	}
	if len(snapshots) != 3 {
		t.Fatalf("persisted snapshots = %d, want 3 (seed sync async)", len(snapshots))
	}
}

func TestIngestInventoryRefsRejectExplicitEmptyInlineAndDigest(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	seedFacts := testSnapshotFacts()
	seedFacts.Packages = inventoryRefsLargePackages()
	seedFacts.ContainerPackages = inventoryRefsLargeContainerPackages()
	var seeded snapshotAcceptedResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": seedFacts}, agentToken, &seeded)
	requireStatus(t, resp, http.StatusOK)
	if seeded.InventoryRefs == nil || seeded.InventoryRefs.PackagesSHA256 == "" || seeded.InventoryRefs.ContainerPackagesSHA256 == "" {
		t.Fatalf("seed snapshot missing inventory_refs: %+v", seeded.InventoryRefs)
	}

	baseFacts := func() map[string]any {
		return factsBodyOmittingInventory(t, testSnapshotFacts())
	}
	check := func(label, path string, body map[string]any, wantStatus int, wantSubstring string) {
		t.Helper()
		resp, raw := env.rawRequest(http.MethodPost, path, body, agentToken)
		requireStatus(t, resp, wantStatus)
		assertInventoryRefsCapability(t, resp)
		if wantSubstring != "" && !strings.Contains(string(raw), wantSubstring) {
			t.Fatalf("%s response = %s, want substring %q", label, raw, wantSubstring)
		}
	}

	for _, path := range []string{"/api/v1/ingest/snapshot", "/api/v1/ingest/snapshot/refs"} {
		emptyPkgFacts := baseFacts()
		emptyPkgFacts["packages"] = []any{}
		check("empty packages "+path, path, map[string]any{
			"facts":          emptyPkgFacts,
			"inventory_refs": map[string]any{"packages_sha256": seeded.InventoryRefs.PackagesSHA256},
		}, http.StatusBadRequest, "cannot specify both inline packages and inventory_refs.packages_sha256")

		emptyContainerFacts := baseFacts()
		emptyContainerFacts["container_packages"] = []any{}
		check("empty container packages "+path, path, map[string]any{
			"facts":          emptyContainerFacts,
			"inventory_refs": map[string]any{"container_packages_sha256": seeded.InventoryRefs.ContainerPackagesSHA256},
		}, http.StatusBadRequest, "cannot specify both inline container_packages and inventory_refs.container_packages_sha256")

		check("empty packages digest "+path, path, map[string]any{
			"facts":          baseFacts(),
			"inventory_refs": map[string]any{"packages_sha256": ""},
		}, http.StatusBadRequest, "invalid inventory_refs.packages_sha256")

		check("empty container digest "+path, path, map[string]any{
			"facts":          baseFacts(),
			"inventory_refs": map[string]any{"container_packages_sha256": ""},
		}, http.StatusBadRequest, "invalid inventory_refs.container_packages_sha256")
	}

	nullPkgFacts := baseFacts()
	nullPkgFacts["packages"] = nil
	var out snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot/refs", map[string]any{
		"facts":          nullPkgFacts,
		"inventory_refs": map[string]any{"packages_sha256": seeded.InventoryRefs.PackagesSHA256},
	}, agentToken, &out)
	requireStatus(t, resp, http.StatusOK)
	assertInventoryRefsCapability(t, resp)
	if out.SnapshotID == "" {
		t.Fatal("null inline packages with valid ref did not persist snapshot")
	}
}

func TestIngestInventoryRefsSignedCaseClosureProofParity(t *testing.T) {
	t.Parallel()
	type closureSummary struct {
		Result     string
		State      models.CaseState
		Resolution string
		Predicates []string
	}
	run := func(t *testing.T, useRefs bool) closureSummary {
		t.Helper()
		env := newCasesTestEnv(t)
		hostname := "closure-inline-host"
		if useRefs {
			hostname = "closure-refs-host"
		}
		_, agentToken := env.enrollNamedHost(hostname)

		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		c := env.findPackageCase("", "openssl")

		resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "closure-deploy-" + hostname})
		requireStatus(t, resp, http.StatusOK)

		var hb struct {
			OK            bool   `json:"ok"`
			EvidenceEpoch string `json:"evidence_epoch"`
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
		requireStatus(t, resp, http.StatusOK)
		if !hb.OK || hb.EvidenceEpoch == "" {
			t.Fatalf("heartbeat missing evidence epoch: %+v", hb)
		}

		preStarted := time.Now().UTC().Add(-10 * time.Minute)
		preCollected := preStarted.Add(time.Second)
		var preResp snapshotAcceptedResponse
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", freshSnapshotBody("3.0.1", hb.EvidenceEpoch, preStarted, preCollected), agentToken, &preResp)
		requireStatus(t, resp, http.StatusOK)
		if preResp.InventoryRefs == nil || preResp.InventoryRefs.PackagesSHA256 == "" {
			t.Fatalf("predeployment snapshot missing packages digest: %+v", preResp.InventoryRefs)
		}

		startedAt := time.Now().UTC()
		time.Sleep(5 * time.Millisecond)
		collectedAt := time.Now().UTC()
		fresh := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
		route := "/api/v1/ingest/snapshot"
		if useRefs {
			factsMap := fresh["facts"].(map[string]any)
			delete(factsMap, "packages")
			fresh["inventory_refs"] = map[string]any{"packages_sha256": preResp.InventoryRefs.PackagesSHA256}
			route = "/api/v1/ingest/snapshot/refs"
		}
		var finalResp snapshotAcceptedResponse
		resp = env.request(http.MethodPost, route, fresh, agentToken, &finalResp)
		requireStatus(t, resp, http.StatusOK)
		if useRefs {
			requireInventoryRefsEqual(t, "digest refs verification snapshot", finalResp.InventoryRefs, preResp.InventoryRefs.PackagesSHA256, "")
		}
		env.srv.WaitBackground()

		var verified struct {
			Case models.Case `json:"case"`
		}
		resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &verified)
		requireStatus(t, resp, http.StatusOK)
		if verified.Case.State != models.CaseStateVerified || verified.Case.ResolutionKind != models.CaseResolutionVerified {
			t.Fatalf("case did not verify via %s: %+v", route, verified.Case)
		}

		var proofResp struct {
			Proofs    []models.CaseProof      `json:"proofs"`
			Envelopes []proof.OfflineEnvelope `json:"envelopes"`
		}
		resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID+"/proofs", nil, "", &proofResp)
		requireStatus(t, resp, http.StatusOK)
		if len(proofResp.Proofs) != 1 || len(proofResp.Envelopes) != 1 {
			t.Fatalf("proofs=%d envelopes=%d, want 1 each", len(proofResp.Proofs), len(proofResp.Envelopes))
		}
		detail, err := proof.VerifyEnvelopeDetailed(proofResp.Envelopes[0], env.pubKey, nil)
		if err != nil {
			t.Fatalf("verify proof envelope: %v", err)
		}
		if !detail.GovernanceReceiptVerified || proofResp.Envelopes[0].GovernanceReceipt == nil {
			t.Fatalf("proof envelope missing verified governance receipt: %+v", proofResp.Envelopes[0])
		}
		payload := detail.Payload
		if payload.CaseID != c.ID || payload.Result != "passed" || proofResp.Envelopes[0].SigningKeyID != env.keyID || proofResp.Proofs[0].GovernanceSeq <= 0 {
			t.Fatalf("unexpected proof payload: %+v envelope=%+v", payload, proofResp.Envelopes[0])
		}
		preds := make([]string, 0, len(payload.Predicates))
		for _, p := range payload.Predicates {
			preds = append(preds, p.Family+":"+p.Status)
		}
		sort.Strings(preds)
		return closureSummary{
			Result:     payload.Result,
			State:      verified.Case.State,
			Resolution: verified.Case.ResolutionKind,
			Predicates: preds,
		}
	}

	inline := run(t, false)
	refs := run(t, true)
	if !reflect.DeepEqual(inline, refs) {
		t.Fatalf("digest-ref closure proof parity mismatch:\ninline=%+v\nrefs=%+v", inline, refs)
	}
}

func TestIngestInventoryRefsCorruptEvidenceMetaBlocksRefCaseClosure(t *testing.T) {
	t.Parallel()
	key, err := testProofKey()
	if err != nil {
		t.Fatalf("load proof key: %v", err)
	}
	priv, pub, keyID := key.priv, key.pub, key.keyID
	osv := versionedCaseOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID:       "CVE-2026-0001",
			Summary:  "openssl vulnerable package",
			Severity: models.SeverityCritical,
			Fixed:    "3.0.1",
		}},
	}
	open := func(st *sqlite.SQLiteStore, disableWorkers bool) (*api.Server, *casesTestEnv, func()) {
		t.Helper()
		a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
		dispatcher := wakeups.NewDispatcher(st, a, nil)
		if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
			_ = st.Close()
			t.Fatalf("set canonical base URL: %v", err)
		}
		logs := &lifecycleLogStore{}
		srv := api.NewServer(api.Options{
			Store:                  st,
			Auth:                   a,
			OSVQuerier:             osv,
			Alerts:                 alerts.NewRouter(st, nil),
			Wakeups:                dispatcher,
			LogStore:               logs,
			BaseURL:                "http://hub.test",
			DisableRateLimit:       true,
			AllowHTTPBootstrap:     true,
			ProofSigningKey:        priv,
			DisableAnalysisWorkers: disableWorkers,
		})
		ts := httptest.NewServer(srv.Handler())
		if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
			ts.Close()
			_ = st.Close()
			t.Fatalf("set canonical base URL: %v", err)
		}
		jar, err := cookiejar.New(nil)
		if err != nil {
			ts.Close()
			_ = st.Close()
			t.Fatalf("create cookie jar: %v", err)
		}
		env := &casesTestEnv{
			testEnv: &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a, serverStore: st, apiServer: srv},
			srv:     srv,
			privKey: priv,
			pubKey:  pub,
			keyID:   keyID,
			logs:    logs,
		}
		closed := false
		closeFn := func() {
			if closed {
				return
			}
			closed = true
			ts.Close()
			_ = st.Close()
		}
		return srv, env, closeFn
	}

	st1, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "db", sqlite.Open)
	_, env1, close1 := open(st1, true)
	env1.setupAdmin()
	_, agentToken := env1.enrollNamedHost("corrupt-ref-meta-host")

	resp := env1.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env1.findPackageCase("", "openssl")

	resp, _ = env1.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "corrupt-ref-meta-deploy"})
	requireStatus(t, resp, http.StatusOK)

	var hb struct {
		OK            bool   `json:"ok"`
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env1.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	if !hb.OK || hb.EvidenceEpoch == "" {
		t.Fatalf("heartbeat missing evidence epoch: %+v", hb)
	}

	preStarted := time.Now().UTC().Add(-10 * time.Minute)
	preCollected := preStarted.Add(time.Second)
	var preResp snapshotAcceptedResponse
	resp = env1.request(http.MethodPost, "/api/v1/ingest/snapshot", freshSnapshotBody("3.0.1", hb.EvidenceEpoch, preStarted, preCollected), agentToken, &preResp)
	requireStatus(t, resp, http.StatusOK)
	if preResp.InventoryRefs == nil || preResp.InventoryRefs.PackagesSHA256 == "" {
		t.Fatalf("predeployment snapshot missing packages digest: %+v", preResp.InventoryRefs)
	}

	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	fresh := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
	delete(fresh["facts"].(map[string]any), "packages")
	fresh["inventory_refs"] = map[string]any{"packages_sha256": preResp.InventoryRefs.PackagesSHA256}
	var accepted snapshotAcceptedResponse
	resp = env1.request(http.MethodPost, "/api/v1/ingest/snapshot/refs?async=1", fresh, agentToken, &accepted)
	requireStatus(t, resp, http.StatusAccepted)
	if accepted.SnapshotID == "" {
		t.Fatal("async refs snapshot missing id")
	}
	close1()

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite for corruption: %v", err)
	}
	result, err := db.Exec(`UPDATE snapshot_evidence_meta SET collectors_blob = X'000102' WHERE workspace_id = ? AND snapshot_id = ?`,
		models.DefaultWorkspaceID, accepted.SnapshotID)
	if err != nil {
		_ = db.Close()
		t.Fatalf("corrupt collectors_blob: %v", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		_ = db.Close()
		t.Fatalf("rows affected: %v", err)
	}
	if affected != 1 {
		_ = db.Close()
		t.Fatalf("corrupted rows = %d, want 1", affected)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close corruption db: %v", err)
	}

	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	srv2, env2, close2 := open(st2, false)
	defer func() {
		_ = srv2.WaitBackgroundTimeout(10 * time.Second)
		close2()
	}()
	if !srv2.WaitBackgroundTimeout(10 * time.Second) {
		t.Fatal("background analysis did not drain after reopening corrupted ref store")
	}
	if _, err := env2.store.GetSnapshotEvidenceMeta(context.Background(), models.DefaultWorkspaceID, accepted.SnapshotID); err == nil {
		t.Fatal("corrupted collectors_blob unexpectedly loaded")
	}

	got, err := env2.store.GetCase(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil {
		t.Fatalf("load case after corrupted ref meta analysis: %v", err)
	}
	if got.State == models.CaseStateVerified || got.ResolutionKind == models.CaseResolutionVerified || got.ClosedMs != nil {
		t.Fatalf("corrupted ref evidence meta still closed case as verified: %+v", got)
	}
	if got.State != models.CaseStateVerificationBlocked || got.BlockedReason != "non_snapshot_origin" {
		t.Fatalf("case state after corrupted ref evidence meta = %s reason=%q, want verification_blocked non_snapshot_origin", got.State, got.BlockedReason)
	}
	proofs, err := env2.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil {
		t.Fatalf("list case proofs: %v", err)
	}
	if len(proofs) != 0 {
		t.Fatalf("corrupted ref evidence meta generated %d closure proof(s): %+v", len(proofs), proofs)
	}
}

func TestIngestInventoryRefsCorruptEvidenceMetaBlocksCaseClosure(t *testing.T) {
	t.Parallel()
	key, err := testProofKey()
	if err != nil {
		t.Fatalf("load proof key: %v", err)
	}
	priv, pub, keyID := key.priv, key.pub, key.keyID
	osv := versionedCaseOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID:       "CVE-2026-0001",
			Summary:  "openssl vulnerable package",
			Severity: models.SeverityCritical,
			Fixed:    "3.0.1",
		}},
	}
	open := func(st *sqlite.SQLiteStore, disableWorkers bool) (*api.Server, *casesTestEnv, func()) {
		t.Helper()
		a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
		dispatcher := wakeups.NewDispatcher(st, a, nil)
		if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
			_ = st.Close()
			t.Fatalf("set canonical base URL: %v", err)
		}
		logs := &lifecycleLogStore{}
		srv := api.NewServer(api.Options{
			Store:                  st,
			Auth:                   a,
			OSVQuerier:             osv,
			Alerts:                 alerts.NewRouter(st, nil),
			Wakeups:                dispatcher,
			LogStore:               logs,
			BaseURL:                "http://hub.test",
			DisableRateLimit:       true,
			AllowHTTPBootstrap:     true,
			ProofSigningKey:        priv,
			DisableAnalysisWorkers: disableWorkers,
		})
		ts := httptest.NewServer(srv.Handler())
		if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
			ts.Close()
			_ = st.Close()
			t.Fatalf("set canonical base URL: %v", err)
		}
		jar, err := cookiejar.New(nil)
		if err != nil {
			ts.Close()
			_ = st.Close()
			t.Fatalf("create cookie jar: %v", err)
		}
		env := &casesTestEnv{
			testEnv: &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a, serverStore: st, apiServer: srv},
			srv:     srv,
			privKey: priv,
			pubKey:  pub,
			keyID:   keyID,
			logs:    logs,
		}
		closed := false
		closeFn := func() {
			if closed {
				return
			}
			closed = true
			ts.Close()
			_ = st.Close()
		}
		return srv, env, closeFn
	}

	st1, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "db", sqlite.Open)
	_, env1, close1 := open(st1, true)
	env1.setupAdmin()
	_, agentToken := env1.enrollNamedHost("corrupt-meta-host")

	resp := env1.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env1.findPackageCase("", "openssl")

	resp, _ = env1.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "corrupt-meta-deploy"})
	requireStatus(t, resp, http.StatusOK)

	var hb struct {
		OK            bool   `json:"ok"`
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env1.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	if !hb.OK || hb.EvidenceEpoch == "" {
		t.Fatalf("heartbeat missing evidence epoch: %+v", hb)
	}

	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	var accepted snapshotAcceptedResponse
	resp = env1.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt), agentToken, &accepted)
	requireStatus(t, resp, http.StatusAccepted)
	if accepted.SnapshotID == "" {
		t.Fatal("async snapshot missing id")
	}
	close1()

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite for corruption: %v", err)
	}
	result, err := db.Exec(`UPDATE snapshot_evidence_meta SET collectors_blob = X'000102' WHERE workspace_id = ? AND snapshot_id = ?`,
		models.DefaultWorkspaceID, accepted.SnapshotID)
	if err != nil {
		_ = db.Close()
		t.Fatalf("corrupt collectors_blob: %v", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		_ = db.Close()
		t.Fatalf("rows affected: %v", err)
	}
	if affected != 1 {
		_ = db.Close()
		t.Fatalf("corrupted rows = %d, want 1", affected)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close corruption db: %v", err)
	}

	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	srv2, env2, close2 := open(st2, false)
	defer func() {
		_ = srv2.WaitBackgroundTimeout(10 * time.Second)
		close2()
	}()
	if !srv2.WaitBackgroundTimeout(10 * time.Second) {
		t.Fatal("background analysis did not drain after reopening corrupted store")
	}
	if _, err := env2.store.GetSnapshotEvidenceMeta(context.Background(), models.DefaultWorkspaceID, accepted.SnapshotID); err == nil {
		t.Fatal("corrupted collectors_blob unexpectedly loaded")
	}

	got, err := env2.store.GetCase(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil {
		t.Fatalf("load case after corrupted meta analysis: %v", err)
	}
	if got.State == models.CaseStateVerified || got.ResolutionKind == models.CaseResolutionVerified || got.ClosedMs != nil {
		t.Fatalf("corrupted evidence meta still closed case as verified: %+v", got)
	}
	if got.State != models.CaseStateVerificationBlocked || got.BlockedReason != "non_snapshot_origin" {
		t.Fatalf("case state after corrupted evidence meta = %s reason=%q, want verification_blocked non_snapshot_origin", got.State, got.BlockedReason)
	}
	proofs, err := env2.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil {
		t.Fatalf("list case proofs: %v", err)
	}
	if len(proofs) != 0 {
		t.Fatalf("corrupted evidence meta generated %d closure proof(s): %+v", len(proofs), proofs)
	}
}

func newIngestRecoveryEnv(t *testing.T) (*testEnv, string) {
	t.Helper()
	st, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "ingest-recovery.db", sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		Alerts:                 alerts.NewRouter(st, nil),
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableAnalysisWorkers: true,
	})
	ts := httptest.NewServer(server.Handler())
	jar, err := cookiejar.New(nil)
	if err != nil {
		ts.Close()
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &testEnv{
		t:           t,
		server:      ts,
		client:      &http.Client{Jar: jar},
		store:       st,
		auth:        a,
		serverStore: st,
		apiServer:   server,
	}
	t.Cleanup(func() {
		server.WaitBackground()
		ts.Close()
	})
	return env, dbPath
}

func openIngestRecoveryDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open recovery sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func execIngestRecoverySQL(t *testing.T, db *sql.DB, query string, args ...any) int64 {
	t.Helper()
	res, err := db.Exec(query, args...)
	if err != nil {
		t.Fatalf("exec recovery sql: %v", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		t.Fatalf("recovery rows affected: %v", err)
	}
	return n
}

func countIngestRecoveryRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("query recovery count: %v", err)
	}
	return n
}

func TestIngestInventoryRefsMissingLatestBlockInlineRecovery(t *testing.T) {
	t.Parallel()
	env, dbPath := newIngestRecoveryEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollNamedHost("missing-latest-block-host")
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	base := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute)

	seedFacts := inventoryRefsRoundTripFacts(base, 5432)
	var seeded snapshotAcceptedResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": base, "facts": seedFacts}, agentToken, &seeded)
	requireStatus(t, resp, http.StatusOK)
	if seeded.SnapshotID == "" || seeded.InventoryRefs == nil || seeded.InventoryRefs.PackagesSHA256 == "" || seeded.InventoryRefs.ContainerPackagesSHA256 == "" {
		t.Fatalf("seed snapshot missing inventory refs: %+v", seeded)
	}

	db := openIngestRecoveryDB(t, dbPath)
	if n := execIngestRecoverySQL(t, db, `DELETE FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, ws, hostID); n != 2 {
		t.Fatalf("deleted inventory blocks = %d, want 2", n)
	}

	nextCollected := base.Add(time.Minute)
	nextFacts := inventoryRefsRoundTripFacts(nextCollected, 8080)
	refBody := map[string]any{
		"collected_at":   nextCollected,
		"facts":          factsBodyOmittingInventory(t, nextFacts),
		"inventory_refs": seeded.InventoryRefs,
	}
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot/refs", refBody, agentToken)
	requireStatus(t, resp, http.StatusConflict)
	assertInventoryRefsCapability(t, resp)
	var conflict inventoryRefConflict
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatalf("decode missing block conflict: %v: %s", err, raw)
	}
	if conflict.Code != models.ErrorCodeInventoryRefMissing ||
		!reflect.DeepEqual(conflict.Missing, []string{models.InventoryBlockKindPackages, models.InventoryBlockKindContainerPackage}) {
		t.Fatalf("unexpected missing block conflict: %+v", conflict)
	}

	var recovered snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": nextCollected, "facts": nextFacts}, agentToken, &recovered)
	requireStatus(t, resp, http.StatusOK)
	assertInventoryRefsCapability(t, resp)
	if recovered.SnapshotID == "" || recovered.InventoryRefs == nil || recovered.InventoryRefs.PackagesSHA256 == "" || recovered.InventoryRefs.ContainerPackagesSHA256 == "" {
		t.Fatalf("inline fallback recovery missing snapshot or refs: %+v", recovered)
	}
	if got := countIngestRecoveryRows(t, db, `SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, ws, hostID); got != 2 {
		t.Fatalf("inventory block rows after recovery = %d, want 2", got)
	}
	latest, err := env.store.GetLatestSnapshot(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get latest snapshot after recovery: %v", err)
	}
	if latest.ID != recovered.SnapshotID {
		t.Fatalf("latest snapshot id = %q, want %q", latest.ID, recovered.SnapshotID)
	}
	prev, err := env.store.GetSnapshot(ctx, ws, seeded.SnapshotID)
	if err != nil {
		t.Fatalf("get recovered previous snapshot: %v", err)
	}
	if !reflect.DeepEqual(prev.Facts.Packages, seedFacts.Packages) || !reflect.DeepEqual(prev.Facts.ContainerPackages, seedFacts.ContainerPackages) {
		t.Fatal("recovered previous snapshot inventory differs from seed")
	}

	var followup snapshotAcceptedResponse
	followupCollected := base.Add(2 * time.Minute)
	followupFacts := inventoryRefsRoundTripFacts(followupCollected, 9090)
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot/refs", map[string]any{
		"collected_at":   followupCollected,
		"facts":          factsBodyOmittingInventory(t, followupFacts),
		"inventory_refs": recovered.InventoryRefs,
	}, agentToken, &followup)
	requireStatus(t, resp, http.StatusOK)
	if followup.SnapshotID == "" {
		t.Fatal("followup refs snapshot missing id")
	}
}

func TestIngestInventoryRefsCorruptLatestBlockInlineRecovery(t *testing.T) {
	t.Parallel()
	env, dbPath := newIngestRecoveryEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollNamedHost("corrupt-latest-block-host")
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	base := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute)

	seedFacts := inventoryRefsRoundTripFacts(base, 5432)
	var seeded snapshotAcceptedResponse
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": base, "facts": seedFacts}, agentToken, &seeded)
	requireStatus(t, resp, http.StatusOK)
	if seeded.SnapshotID == "" || seeded.InventoryRefs == nil || seeded.InventoryRefs.PackagesSHA256 == "" || seeded.InventoryRefs.ContainerPackagesSHA256 == "" {
		t.Fatalf("seed snapshot missing inventory refs: %+v", seeded)
	}

	db := openIngestRecoveryDB(t, dbPath)
	if n := execIngestRecoverySQL(t, db, `UPDATE snapshot_inventory_blocks SET payload_blob = X'00' WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
		ws, hostID, models.InventoryBlockKindPackages); n != 1 {
		t.Fatalf("corrupted inventory blocks = %d, want 1", n)
	}

	nextCollected := base.Add(time.Minute)
	nextFacts := inventoryRefsRoundTripFacts(nextCollected, 8080)
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot/refs", map[string]any{
		"collected_at":   nextCollected,
		"facts":          factsBodyOmittingInventory(t, nextFacts),
		"inventory_refs": seeded.InventoryRefs,
	}, agentToken)
	requireStatus(t, resp, http.StatusConflict)
	assertInventoryRefsCapability(t, resp)
	var conflict inventoryRefConflict
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatalf("decode corrupt block conflict: %v: %s", err, raw)
	}
	if conflict.Code != models.ErrorCodeInventoryRefMissing ||
		!reflect.DeepEqual(conflict.Missing, []string{models.InventoryBlockKindPackages}) {
		t.Fatalf("unexpected corrupt block conflict: %+v", conflict)
	}

	var recovered snapshotAcceptedResponse
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": nextCollected, "facts": nextFacts}, agentToken, &recovered)
	requireStatus(t, resp, http.StatusOK)
	assertInventoryRefsCapability(t, resp)
	if recovered.SnapshotID == "" || recovered.InventoryRefs == nil || recovered.InventoryRefs.PackagesSHA256 == "" || recovered.InventoryRefs.ContainerPackagesSHA256 == "" {
		t.Fatalf("inline fallback repair missing snapshot or refs: %+v", recovered)
	}
	if got := countIngestRecoveryRows(t, db, `SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, ws, hostID); got != 2 {
		t.Fatalf("inventory block rows after repair = %d, want 2", got)
	}
	pkgs, err := env.store.GetSnapshotInventoryPackages(ctx, ws, hostID, seeded.InventoryRefs.PackagesSHA256)
	if err != nil {
		t.Fatalf("load repaired packages block: %v", err)
	}
	if !reflect.DeepEqual(pkgs, seedFacts.Packages) {
		t.Fatal("repaired packages block differs from seed")
	}
	cpkgs, err := env.store.GetSnapshotInventoryContainerPackages(ctx, ws, hostID, seeded.InventoryRefs.ContainerPackagesSHA256)
	if err != nil {
		t.Fatalf("load repaired container packages block: %v", err)
	}
	if !reflect.DeepEqual(cpkgs, seedFacts.ContainerPackages) {
		t.Fatal("repaired container packages block differs from seed")
	}
	prev, err := env.store.GetSnapshot(ctx, ws, seeded.SnapshotID)
	if err != nil {
		t.Fatalf("get repaired previous snapshot: %v", err)
	}
	if !reflect.DeepEqual(prev.Facts.Packages, seedFacts.Packages) || !reflect.DeepEqual(prev.Facts.ContainerPackages, seedFacts.ContainerPackages) {
		t.Fatal("repaired previous snapshot inventory differs from seed")
	}

	var followup snapshotAcceptedResponse
	followupCollected := base.Add(2 * time.Minute)
	followupFacts := inventoryRefsRoundTripFacts(followupCollected, 9090)
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot/refs", map[string]any{
		"collected_at":   followupCollected,
		"facts":          factsBodyOmittingInventory(t, followupFacts),
		"inventory_refs": recovered.InventoryRefs,
	}, agentToken, &followup)
	requireStatus(t, resp, http.StatusOK)
	if followup.SnapshotID == "" {
		t.Fatal("followup refs snapshot missing id")
	}
}

func TestIngestInventoryRefsUnrelatedCorruptionStillFailsClosed(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute)
	ws := models.DefaultWorkspaceID
	seed := func(t *testing.T, hostname string) (*testEnv, *sql.DB, string, string, snapshotAcceptedResponse, models.SnapshotFacts) {
		t.Helper()
		env, dbPath := newIngestRecoveryEnv(t)
		env.setupAdmin()
		hostID, agentToken := env.enrollNamedHost(hostname)
		seedFacts := inventoryRefsRoundTripFacts(base, 5432)
		var seeded snapshotAcceptedResponse
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": base, "facts": seedFacts}, agentToken, &seeded)
		requireStatus(t, resp, http.StatusOK)
		if seeded.SnapshotID == "" || seeded.InventoryRefs == nil || seeded.InventoryRefs.PackagesSHA256 == "" {
			t.Fatalf("seed snapshot missing inventory refs: %+v", seeded)
		}
		return env, openIngestRecoveryDB(t, dbPath), hostID, agentToken, seeded, seedFacts
	}

	t.Run("corrupt facts blob", func(t *testing.T) {
		t.Parallel()
		env, db, hostID, agentToken, seeded, _ := seed(t, "corrupt-facts-host")
		if n := execIngestRecoverySQL(t, db, `UPDATE snapshots SET facts_blob = X'00' WHERE workspace_id = ? AND id = ?`, ws, seeded.SnapshotID); n != 1 {
			t.Fatalf("corrupted facts_blob rows = %d, want 1", n)
		}
		nextCollected := base.Add(time.Minute)
		nextFacts := inventoryRefsRoundTripFacts(nextCollected, 8080)
		resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": nextCollected, "facts": nextFacts}, agentToken)
		requireStatus(t, resp, http.StatusInternalServerError)
		assertInventoryRefsCapability(t, resp)
		if !strings.Contains(string(raw), "unable to load previous snapshot") {
			t.Fatalf("corrupt facts response = %s, want unable to load previous snapshot", raw)
		}
		if got := countIngestRecoveryRows(t, db, `SELECT COUNT(*) FROM snapshots WHERE workspace_id = ? AND host_id = ?`, ws, hostID); got != 1 {
			t.Fatalf("snapshots after corrupt facts upload = %d, want 1", got)
		}
	})

	t.Run("non-authoritative fast snapshot still fails closed on corrupt inventory block", func(t *testing.T) {
		t.Parallel()
		env, db, hostID, agentToken, _, _ := seed(t, "corrupt-fast-host")
		if n := execIngestRecoverySQL(t, db, `UPDATE snapshot_inventory_blocks SET payload_blob = X'00' WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindPackages); n != 1 {
			t.Fatalf("corrupted inventory blocks = %d, want 1", n)
		}
		nextCollected := base.Add(time.Minute)
		fastFacts := inventoryRefsRoundTripFacts(nextCollected, 8080)
		fastFacts.SnapshotMode = models.SnapshotModeFast
		fastFacts.Packages = nil
		fastFacts.ContainerPackages = nil
		fastFacts.CollectorReports["packages"] = models.CollectorReport{Status: models.CollectorStatusSkipped, Authoritative: false}
		fastFacts.CollectorReports["container_packages"] = models.CollectorReport{Status: models.CollectorStatusSkipped, Authoritative: false}
		resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
			"collected_at":  nextCollected,
			"snapshot_mode": models.SnapshotModeFast,
			"facts":         fastFacts,
		}, agentToken)
		requireStatus(t, resp, http.StatusInternalServerError)
		assertInventoryRefsCapability(t, resp)
		if !strings.Contains(string(raw), "unable to load previous snapshot") {
			t.Fatalf("fast snapshot corrupt block response = %s, want unable to load previous snapshot", raw)
		}
		if got := countIngestRecoveryRows(t, db, `SELECT COUNT(*) FROM snapshots WHERE workspace_id = ? AND host_id = ?`, ws, hostID); got != 1 {
			t.Fatalf("snapshots after fast upload on corrupt block = %d, want 1", got)
		}
	})

	t.Run("authoritative full upload with changed packages self-heals missing or corrupt historical block", func(t *testing.T) {
		t.Parallel()
		env, db, hostID, agentToken, _, _ := seed(t, "changed-baseline-host")
		if n := execIngestRecoverySQL(t, db, `DELETE FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindPackages); n != 1 {
			t.Fatalf("deleted packages block rows = %d, want 1", n)
		}
		nextCollected := base.Add(time.Minute)
		changedFacts := inventoryRefsRoundTripFacts(nextCollected, 8080)
		changedFacts.Packages = []models.PackageInfo{{Name: "different-package", Version: "9.9.9", Ecosystem: "Ubuntu", Manager: "apt"}}
		var accepted snapshotAcceptedResponse
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": nextCollected, "facts": changedFacts}, agentToken, &accepted)
		requireStatus(t, resp, http.StatusOK)
		assertInventoryRefsCapability(t, resp)
		_, wantPkgDigest, err := models.CanonicalPackagesJSON(changedFacts.Packages)
		if err != nil {
			t.Fatalf("CanonicalPackagesJSON: %v", err)
		}
		if accepted.SnapshotID == "" || accepted.InventoryRefs == nil || accepted.InventoryRefs.PackagesSHA256 != wantPkgDigest {
			t.Fatalf("accepted response = %+v, want new packages digest %q", accepted, wantPkgDigest)
		}
		latest, err := env.store.GetLatestSnapshot(context.Background(), ws, hostID)
		if err != nil {
			t.Fatalf("GetLatestSnapshot after self-heal: %v", err)
		}
		if !reflect.DeepEqual(latest.Facts.Packages, changedFacts.Packages) {
			t.Fatalf("latest packages = %+v, want %+v", latest.Facts.Packages, changedFacts.Packages)
		}
		// Port drift from intact dynamic facts must still be recorded while spurious package drift is suppressed.
		driftEvents, err := env.store.ListDriftEvents(context.Background(), ws, hostID, 50)
		if err != nil {
			t.Fatalf("ListDriftEvents: %v", err)
		}
		sawPortDrift := false
		for _, ev := range driftEvents {
			if strings.HasPrefix(ev.Kind, "package_") {
				t.Fatalf("unexpected package drift event when previous packages block was unavailable: %+v", ev)
			}
			if ev.Kind == "port_added" || ev.Kind == "port_removed" {
				sawPortDrift = true
			}
		}
		if !sawPortDrift {
			t.Fatalf("expected intact port drift events to survive packages block recovery, got %+v", driftEvents)
		}
		// Subsequent refs upload using the healed baseline must succeed.
		followupCollected := nextCollected.Add(time.Minute)
		followupFacts := changedFacts
		followupFacts.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 9090, Process: "svc"}}
		var followup snapshotAcceptedResponse
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot/refs", map[string]any{
			"collected_at":   followupCollected,
			"facts":          factsBodyOmittingInventory(t, followupFacts),
			"inventory_refs": accepted.InventoryRefs,
		}, agentToken, &followup)
		requireStatus(t, resp, http.StatusOK)
	})

	t.Run("authoritative empty container packages self-heals missing historical container block", func(t *testing.T) {
		t.Parallel()
		env, db, hostID, agentToken, _, _ := seed(t, "empty-containers-heal-host")
		if n := execIngestRecoverySQL(t, db, `DELETE FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindContainerPackage); n != 1 {
			t.Fatalf("deleted container block rows = %d, want 1", n)
		}
		nextCollected := base.Add(time.Minute)
		emptyContainerFacts := inventoryRefsRoundTripFacts(nextCollected, 5432)
		emptyContainerFacts.ContainerPackages = nil
		emptyContainerFacts.CollectorReports["container_packages"] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true}
		var accepted snapshotAcceptedResponse
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": nextCollected, "facts": emptyContainerFacts}, agentToken, &accepted)
		requireStatus(t, resp, http.StatusOK)
		latest, err := env.store.GetLatestSnapshot(context.Background(), ws, hostID)
		if err != nil {
			t.Fatalf("GetLatestSnapshot after empty container self-heal: %v", err)
		}
		if len(latest.Facts.ContainerPackages) != 0 {
			t.Fatalf("latest container packages = %+v, want empty", latest.Facts.ContainerPackages)
		}
	})
}
