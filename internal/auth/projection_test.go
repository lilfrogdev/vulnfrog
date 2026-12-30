package auth

import (
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func principalWithPermissions(perms ...string) *Principal {
	return &Principal{Kind: PrincipalUser, Permissions: perms}
}

func fullSnapshot() *models.Snapshot {
	return &models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			Compliance:    &models.CompliancePosture{FIPSEnabled: true},
			FIM:           []models.FIMEntry{{Path: "/etc/passwd"}},
			RuntimeSensor: &models.RuntimeSensorStatus{Enabled: true},
		},
	}
}

func TestHostDetailProjectionHostsReadOnly(t *testing.T) {
	t.Parallel()
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead))
	if !proj.CanReadHost {
		t.Error("hosts:read must grant host read")
	}
	if proj.CanReadFindings || proj.CanReadAttackSurface || proj.CanReadDrift || proj.CanReadSnapshot ||
		proj.CanReadCompliance || proj.CanReadFIM || proj.CanReadRuntime || proj.CanReadLogs {
		t.Fatalf("unexpected extra capabilities: %+v", proj)
	}
	if HostDetailProjectionFor(nil) != (HostDetailProjection{}) {
		t.Error("nil principal must project to zero capabilities")
	}
	if got := ProjectSnapshot(fullSnapshot(), proj); got != nil {
		t.Errorf("snapshot = %+v, want nil", got)
	}
	if got := FilterFindings([]models.Finding{{Category: models.CategoryCVE}}, proj); got != nil {
		t.Errorf("findings = %+v, want nil", got)
	}
	if got := FilterDrift([]models.DriftEvent{{Kind: "port_opened"}}, proj); got != nil {
		t.Errorf("drift = %+v, want nil", got)
	}
}

func TestHostDetailProjectionHostsAndFindings(t *testing.T) {
	t.Parallel()
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead))
	if !proj.CanReadSnapshot || !proj.CanReadAttackSurface || !proj.CanReadDrift {
		t.Fatalf("derived capabilities missing: %+v", proj)
	}
	if proj.CanReadCompliance || proj.CanReadFIM || proj.CanReadRuntime || proj.CanReadLogs {
		t.Fatalf("unexpected detail capabilities: %+v", proj)
	}

	source := fullSnapshot()
	snap := ProjectSnapshot(source, proj)
	if snap == nil || snap.ID != "snap_1" {
		t.Fatalf("snapshot = %+v, want retained copy", snap)
	}
	if snap.Facts.Compliance != nil || snap.Facts.FIM != nil || snap.Facts.RuntimeSensor != nil {
		t.Fatalf("snapshot details not scrubbed: %+v", snap.Facts)
	}
	if source.Facts.Compliance == nil || len(source.Facts.FIM) != 1 || source.Facts.RuntimeSensor == nil {
		t.Fatal("ProjectSnapshot mutated the source snapshot")
	}

	findings := []models.Finding{
		{ID: "general", Category: models.CategoryCVE},
		{ID: "compliance", Category: models.CategoryCompliance},
		{ID: "fim", Category: models.CategoryFIM},
		{ID: "runtime", Category: models.CategoryRuntime},
		{ID: "logs", Category: models.CategoryLogs},
		{ID: "unknown", Category: models.FindingCategory("future_secret_category")},
	}
	filtered := FilterFindings(findings, proj)
	if len(filtered) != 1 || filtered[0].ID != "general" {
		t.Fatalf("filtered findings = %+v, want only general", filtered)
	}

	drift := []models.DriftEvent{{ID: "d1"}, {ID: "d2"}}
	if got := FilterDrift(drift, proj); len(got) != 2 {
		t.Fatalf("drift = %+v, want both events", got)
	}
}

func TestProjectionScrubsRuntimeRelationshipWithoutMutatingSource(t *testing.T) {
	t.Parallel()
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead))
	source := &models.Snapshot{
		ID: "snap_runtime",
		Facts: models.SnapshotFacts{
			EvidenceEpoch:   "epoch-9",
			CollectionMode:  models.CollectionModeNodePosture,
			RuntimeSensor:   &models.RuntimeSensorStatus{Enabled: true},
			LoadedLibraries: []models.LoadedLibrary{{PID: 10, PackageName: "openssl", Provenance: "dpkg_owner"}},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			},
		},
	}
	snap := ProjectSnapshot(source, proj)
	if snap == nil {
		t.Fatal("snapshot projection returned nil")
	}
	if snap.Facts.LoadedLibraries != nil {
		t.Fatalf("loaded_libraries not scrubbed: %+v", snap.Facts.LoadedLibraries)
	}
	if snap.Facts.RuntimeSensor != nil {
		t.Fatalf("runtime sensor not scrubbed: %+v", snap.Facts.RuntimeSensor)
	}
	if _, leaked := snap.Facts.CollectorReports["loaded_libraries"]; leaked {
		t.Fatal("loaded_libraries collector report leaked without runtime permission")
	}
	if _, leaked := source.Facts.CollectorReports["loaded_libraries"]; !leaked {
		t.Fatal("source loaded_libraries collector report removed")
	}
	if snap.Facts.EvidenceEpoch != "epoch-9" || snap.Facts.CollectionMode != models.CollectionModeNodePosture {
		t.Fatalf("non-sensitive metadata not preserved: %+v", snap.Facts)
	}
	if len(source.Facts.LoadedLibraries) != 1 || source.Facts.RuntimeSensor == nil || len(source.Facts.CollectorReports) != 1 {
		t.Fatalf("source snapshot mutated: %+v", source.Facts)
	}
	snap.Facts.CollectorReports["packages"] = models.CollectorReport{Status: models.CollectorStatusComplete}
	if _, leaked := source.Facts.CollectorReports["packages"]; leaked {
		t.Fatal("projected collector report map aliases source map")
	}

	viewerPerms, _ := models.SystemRolePermissions(models.SystemRoleViewer)
	viewerSnap := ProjectSnapshot(source, HostDetailProjectionFor(principalWithPermissions(viewerPerms...)))
	if viewerSnap == nil || len(viewerSnap.Facts.LoadedLibraries) != 1 {
		t.Fatalf("viewer loaded_libraries scrubbed: %+v", viewerSnap)
	}
	viewerSnap.Facts.LoadedLibraries[0].PID = 99
	if source.Facts.LoadedLibraries[0].PID != 10 {
		t.Fatal("projected loaded_libraries slice aliases source slice")
	}
}

func TestFilterFindingsRedactsReachabilityWithoutRuntime(t *testing.T) {
	t.Parallel()
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead))
	original := &models.ReachabilityDecision{
		State:          models.Reachable,
		HighestStage:   models.ReachabilityStageRuntimeSignal,
		Coverage:       models.ReachabilityCoverageComplete,
		Reasons:        []string{"verified_loaded_library", "public_exposure_observed", "runtime_signal_correlated"},
		EvidenceHashes: []string{"sha256:abc"},
		VerdictVersion: models.ReachabilityVerdictVersion,
	}
	source := []models.Finding{{
		ID:           "f1",
		Category:     models.CategoryCVE,
		Reachability: original,
	}}
	filtered := FilterFindings(source, proj)
	if len(filtered) != 1 || filtered[0].Reachability == nil {
		t.Fatalf("filtered = %+v", filtered)
	}
	got := filtered[0].Reachability
	if got == original {
		t.Fatal("reachability pointer was not cloned")
	}
	if len(got.EvidenceHashes) != 0 {
		t.Fatalf("evidence hashes not scrubbed: %v", got.EvidenceHashes)
	}
	if got.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("stage = %s, want capped exposed", got.HighestStage)
	}
	for _, reason := range got.Reasons {
		if strings.Contains(strings.ToLower(reason), "runtime") {
			t.Fatalf("runtime reason leaked: %v", got.Reasons)
		}
	}
	if original.HighestStage != models.ReachabilityStageRuntimeSignal || len(original.EvidenceHashes) != 1 || len(original.Reasons) != 3 {
		t.Fatalf("source reachability mutated: %+v", original)
	}

	loadedOnly := &models.ReachabilityDecision{
		State:        models.Reachable,
		HighestStage: models.ReachabilityStageRuntimeSignal,
		Coverage:     models.ReachabilityCoverageComplete,
		Reasons:      []string{"verified_loaded_library", "runtime_signal_correlated"},
	}
	filtered = FilterFindings([]models.Finding{{ID: "f2", Category: models.CategoryCVE, Reachability: loadedOnly}}, proj)
	if filtered[0].Reachability.HighestStage != models.ReachabilityStageLoaded {
		t.Fatalf("loaded cap = %s, want loaded", filtered[0].Reachability.HighestStage)
	}

	viewerPerms, _ := models.SystemRolePermissions(models.SystemRoleViewer)
	viewerFiltered := FilterFindings(source, HostDetailProjectionFor(principalWithPermissions(viewerPerms...)))
	if viewerFiltered[0].Reachability != original {
		t.Fatal("runtime-authorized projection altered reachability")
	}
	if len(viewerFiltered[0].Reachability.EvidenceHashes) != 1 {
		t.Fatalf("runtime-authorized hashes scrubbed: %v", viewerFiltered[0].Reachability.EvidenceHashes)
	}
}

func TestProjectSnapshotScrubsLoadedLibrariesReportsAndCollectors(t *testing.T) {
	t.Parallel()
	source := &models.Snapshot{
		ID: "snap_reports",
		Facts: models.SnapshotFacts{
			Collectors: []models.CollectorStatus{
				{Name: "packages", OK: true},
				{Name: "loaded_libraries", OK: true},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			},
		},
	}
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead))
	snap := ProjectSnapshot(source, proj)
	if snap == nil {
		t.Fatal("snapshot projection returned nil")
	}
	if _, ok := snap.Facts.CollectorReports["loaded_libraries"]; ok {
		t.Fatal("loaded_libraries report leaked")
	}
	if _, ok := snap.Facts.CollectorReports["packages"]; !ok {
		t.Fatal("unrelated collector report removed")
	}
	for _, collector := range snap.Facts.Collectors {
		if collector.Name == "loaded_libraries" {
			t.Fatal("loaded_libraries collector status leaked")
		}
	}
	if len(snap.Facts.Collectors) != 1 || snap.Facts.Collectors[0].Name != "packages" {
		t.Fatalf("projected collectors = %+v", snap.Facts.Collectors)
	}
	if len(source.Facts.Collectors) != 2 || len(source.Facts.CollectorReports) != 2 {
		t.Fatalf("source snapshot mutated: %+v", source.Facts)
	}
	snap.Facts.Collectors[0].OK = false
	if !source.Facts.Collectors[0].OK {
		t.Fatal("projected collectors slice aliases source")
	}
}

func TestProjectionRedactsRuntimeReachabilityAcrossResponses(t *testing.T) {
	t.Parallel()
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead))
	if proj.CanReadRuntime {
		t.Fatal("findings-only principal unexpectedly has runtime read")
	}
	runtimeDecision := func() *models.ReachabilityDecision {
		return &models.ReachabilityDecision{
			State:          models.Reachable,
			HighestStage:   models.ReachabilityStageRuntimeSignal,
			Coverage:       models.ReachabilityCoverageComplete,
			Reasons:        []string{"verified_loaded_library", "public_exposure_observed", "runtime_signal_correlated"},
			EvidenceHashes: []string{"sha256:secret"},
			VerdictVersion: models.ReachabilityVerdictVersion,
		}
	}
	assertRedacted := func(t *testing.T, got *models.ReachabilityDecision) {
		t.Helper()
		if got == nil {
			t.Fatal("reachability missing")
		}
		if len(got.EvidenceHashes) != 0 {
			t.Fatalf("evidence hashes leaked: %v", got.EvidenceHashes)
		}
		if got.HighestStage == models.ReachabilityStageRuntimeSignal {
			t.Fatalf("runtime stage leaked: %+v", got)
		}
		for _, reason := range got.Reasons {
			if strings.Contains(strings.ToLower(reason), "runtime") {
				t.Fatalf("runtime reason leaked: %v", got.Reasons)
			}
		}
	}

	sourceDecision := runtimeDecision()
	projectedDecision := ProjectReachability(sourceDecision, proj)
	if projectedDecision == sourceDecision {
		t.Fatal("ProjectReachability did not clone")
	}
	assertRedacted(t, projectedDecision)
	if len(sourceDecision.EvidenceHashes) != 1 || sourceDecision.HighestStage != models.ReachabilityStageRuntimeSignal {
		t.Fatalf("ProjectReachability mutated source: %+v", sourceDecision)
	}
	viewerPerms, _ := models.SystemRolePermissions(models.SystemRoleViewer)
	viewerProj := HostDetailProjectionFor(principalWithPermissions(viewerPerms...))
	if got := ProjectReachability(sourceDecision, viewerProj); got != sourceDecision {
		t.Fatal("runtime-authorized ProjectReachability cloned unnecessarily")
	}

	triageSource := &models.TriageResponse{
		Mode: "cve",
		Hosts: []models.TriageHostResult{{
			HostID:       "h1",
			Reachability: runtimeDecision(),
		}},
	}
	triageOut := ProjectTriageResponse(triageSource, proj)
	if triageOut == nil || triageOut == triageSource {
		t.Fatal("ProjectTriageResponse did not clone")
	}
	assertRedacted(t, triageOut.Hosts[0].Reachability)
	if len(triageSource.Hosts[0].Reachability.EvidenceHashes) != 1 {
		t.Fatal("ProjectTriageResponse mutated source")
	}

	pathsSource := &models.AttackPathsResponse{
		TotalPaths: 1,
		Paths: []models.AttackPath{{
			ID:           "p1",
			Reachability: runtimeDecision(),
		}},
	}
	pathsOut := ProjectAttackPathsResponse(pathsSource, proj)
	if pathsOut == nil || pathsOut == pathsSource {
		t.Fatal("ProjectAttackPathsResponse did not clone")
	}
	assertRedacted(t, pathsOut.Paths[0].Reachability)
	if len(pathsSource.Paths[0].Reachability.EvidenceHashes) != 1 {
		t.Fatal("ProjectAttackPathsResponse mutated source")
	}

	explanationSource := &models.HostRiskExplanation{
		HostID: "h1",
		AttackPaths: []models.AttackPath{{
			ID:           "p1",
			Reachability: runtimeDecision(),
		}},
	}
	explanationOut := ProjectHostRiskExplanation(explanationSource, proj)
	if explanationOut == nil || explanationOut == explanationSource {
		t.Fatal("ProjectHostRiskExplanation did not clone")
	}
	assertRedacted(t, explanationOut.AttackPaths[0].Reachability)
	if len(explanationSource.AttackPaths[0].Reachability.EvidenceHashes) != 1 {
		t.Fatal("ProjectHostRiskExplanation mutated source")
	}

	noFindings := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead))
	if ProjectTriageResponse(triageSource, noFindings) != nil ||
		ProjectAttackPathsResponse(pathsSource, noFindings) != nil ||
		ProjectHostRiskExplanation(explanationSource, noFindings) != nil {
		t.Fatal("response projection leaked data without findings permission")
	}
	if ProjectTriageResponse(nil, proj) != nil ||
		ProjectAttackPathsResponse(nil, proj) != nil ||
		ProjectHostRiskExplanation(nil, proj) != nil ||
		ProjectReachability(nil, proj) != nil {
		t.Fatal("nil projection inputs must return nil")
	}
}

func TestProjectionRedactsRuntimeGraphNodesEdgesAndMetadata(t *testing.T) {
	t.Parallel()
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead))
	if proj.CanReadRuntime {
		t.Fatal("findings-only principal unexpectedly has runtime read")
	}
	runtimeDecision := func() *models.ReachabilityDecision {
		return &models.ReachabilityDecision{
			State:          models.Reachable,
			HighestStage:   models.ReachabilityStageRuntimeSignal,
			Coverage:       models.ReachabilityCoverageComplete,
			Reasons:        []string{"verified_loaded_library", "runtime_signal_correlated"},
			EvidenceHashes: []string{"sha256:secret"},
			VerdictVersion: models.ReachabilityVerdictVersion,
		}
	}
	cvePath := models.AttackPath{
		ID:           "p_cve",
		HostID:       "h1",
		Kind:         models.AttackPathInternetCVE,
		Severity:     models.SeverityHigh,
		Reachability: runtimeDecision(),
		Nodes: []models.GraphNode{
			{ID: "n_web", Kind: models.GraphNodeInternet, Label: "internet", Metadata: map[string]any{"comm": "curl", "args": "-s", "safe": "keep"}},
			{ID: "n_pkg", Kind: models.GraphNodePackage, Label: "openssl", Metadata: map[string]any{"pid": 100, "package": "openssl"}},
		},
		Edges: []models.GraphEdge{
			{From: "n_web", To: "n_pkg", Relation: models.GraphEdgeExposes},
		},
		FindingIDs:  []string{"fnd_cve"},
		Remediation: []string{"Update openssl to a patched version."},
		Title:       "Internet-exposed openssl CVE",
		Summary:     "cve path summary",
	}
	runtimePath := models.AttackPath{ID: "p_rt", Kind: models.AttackPathInternetRuntime, Reachability: runtimeDecision(), Nodes: []models.GraphNode{{ID: "r1", Kind: models.GraphNodeRuntimeSignal, Metadata: map[string]any{"comm": "bash"}}}}
	intrusionPath := models.AttackPath{ID: "p_intr", Kind: models.AttackPathActiveIntrusion, Reachability: runtimeDecision()}
	source := &models.HostRiskExplanation{
		HostID:      "h1",
		Hostname:    "web1",
		AttackPaths: []models.AttackPath{runtimePath, cvePath, intrusionPath},
		Nodes: []models.GraphNode{
			{ID: "n_web", Kind: models.GraphNodeInternet, Label: "internet"},
			{ID: "n_rt_top", Kind: models.GraphNodeRuntimeSignal, Label: "runtime"},
			{ID: "n_host", Kind: models.GraphNodeHost, Label: "host", Metadata: map[string]any{"pid": 1, "mitre_technique": "T1059", "comm": "bash", "args": "-c id", "safe": "host"}},
		},
		Edges: []models.GraphEdge{
			{From: "n_web", To: "n_rt_top", Relation: models.GraphEdgeTriggeredBy},
			{From: "n_web", To: "n_host", Relation: models.GraphEdgeRuns},
			{From: "n_web", To: "n_rt_top", Relation: models.GraphEdgeProbedBy},
			{From: "n_host", To: "n_web", Relation: models.GraphEdgeTriggeredBy},
		},
	}

	out := ProjectHostRiskExplanation(source, proj)
	if out == nil || out == source {
		t.Fatal("ProjectHostRiskExplanation did not clone")
	}
	if len(out.AttackPaths) != 1 || out.AttackPaths[0].ID != "p_cve" || out.AttackPaths[0].Kind != models.AttackPathInternetCVE {
		t.Fatalf("projected attack paths = %+v, want only non-runtime CVE path", out.AttackPaths)
	}
	path := out.AttackPaths[0]
	if path.Reachability == nil || path.Reachability == source.AttackPaths[1].Reachability || len(path.Reachability.EvidenceHashes) != 0 {
		t.Fatalf("path reachability not redacted: %+v", path.Reachability)
	}
	if len(path.Nodes) != 2 {
		t.Fatalf("projected path nodes = %+v, want runtime signal removed", path.Nodes)
	}
	for _, node := range path.Nodes {
		if node.Kind == models.GraphNodeRuntimeSignal {
			t.Fatalf("runtime signal node leaked: %+v", node)
		}
	}
	webNode := path.Nodes[0]
	if _, ok := webNode.Metadata["comm"]; ok || webNode.Metadata["safe"] != "keep" {
		t.Fatalf("path node metadata not scrubbed: %+v", webNode.Metadata)
	}
	pkgNode := path.Nodes[1]
	if _, ok := pkgNode.Metadata["pid"]; ok || pkgNode.Metadata["package"] != "openssl" {
		t.Fatalf("path package metadata not scrubbed: %+v", pkgNode.Metadata)
	}
	if len(path.Edges) != 1 || path.Edges[0] != (models.GraphEdge{From: "n_web", To: "n_pkg", Relation: models.GraphEdgeExposes}) {
		t.Fatalf("projected path edges = %+v, want only n_web->n_pkg exposes", path.Edges)
	}
	if len(out.Nodes) != 3 {
		t.Fatalf("projected top-level nodes = %+v, want host + surviving CVE path nodes only", out.Nodes)
	}
	for _, node := range out.Nodes {
		if node.Kind == models.GraphNodeRuntimeSignal {
			t.Fatalf("top-level runtime signal node leaked: %+v", node)
		}
		if node.ID == "n_host" {
			for _, key := range []string{"pid", "pids", "mitre_technique", "comm", "args"} {
				if _, ok := node.Metadata[key]; ok {
					t.Fatalf("top-level metadata key %q not scrubbed: %+v", key, node.Metadata)
				}
			}
			if node.Metadata["safe"] != "host" {
				t.Fatalf("top-level safe metadata lost: %+v", node.Metadata)
			}
		}
	}
	if len(out.Edges) != 1 || out.Edges[0] != (models.GraphEdge{From: "n_web", To: "n_pkg", Relation: models.GraphEdgeExposes}) {
		t.Fatalf("projected top-level edges = %+v, want only surviving path edge n_web->n_pkg exposes", out.Edges)
	}

	if len(source.AttackPaths) != 3 || source.AttackPaths[0].Kind != models.AttackPathInternetRuntime || source.AttackPaths[2].Kind != models.AttackPathActiveIntrusion {
		t.Fatal("projection mutated source attack paths")
	}
	if len(source.AttackPaths[1].Nodes) != 2 || source.AttackPaths[1].Nodes[0].Metadata["comm"] != "curl" {
		t.Fatal("projection mutated source path nodes/metadata")
	}
	if len(source.Nodes) != 3 || source.Nodes[1].Kind != models.GraphNodeRuntimeSignal || source.Nodes[2].Metadata["pid"] != 1 {
		t.Fatal("projection mutated source top-level nodes/metadata")
	}
	if len(source.AttackPaths[0].Reachability.EvidenceHashes) != 1 {
		t.Fatal("projection mutated source reachability")
	}
	out.AttackPaths[0].Nodes[0].Metadata["safe"] = "changed"
	if source.AttackPaths[1].Nodes[0].Metadata["safe"] != "keep" {
		t.Fatal("projected metadata map aliases source map")
	}

	pathsSource := &models.AttackPathsResponse{
		TotalPaths: 3,
		HighPaths:  1,
		Paths:      []models.AttackPath{runtimePath, cvePath, intrusionPath},
	}
	pathsOut := ProjectAttackPathsResponse(pathsSource, proj)
	if pathsOut == nil || pathsOut == pathsSource {
		t.Fatal("ProjectAttackPathsResponse did not clone")
	}
	if pathsOut.TotalPaths != 1 || pathsOut.HighPaths != 1 || len(pathsOut.Paths) != 1 || pathsOut.Paths[0].ID != "p_cve" {
		t.Fatalf("projected response = %+v, want only CVE path with recomputed totals", pathsOut)
	}
	if len(pathsOut.Paths[0].Nodes) != 2 {
		t.Fatalf("projected response path nodes = %+v, want runtime node redacted", pathsOut.Paths[0].Nodes)
	}
	if len(pathsOut.Paths[0].Edges) != 1 || pathsOut.Paths[0].Edges[0].Relation == models.GraphEdgeTriggeredBy {
		t.Fatalf("projected response path edges = %+v", pathsOut.Paths[0].Edges)
	}
	if len(pathsSource.Paths) != 3 || len(pathsSource.Paths[1].Nodes) != 2 {
		t.Fatal("ProjectAttackPathsResponse mutated source")
	}

	viewerPerms, _ := models.SystemRolePermissions(models.SystemRoleViewer)
	viewer := HostDetailProjectionFor(principalWithPermissions(viewerPerms...))
	viewerOut := ProjectHostRiskExplanation(source, viewer)
	if len(viewerOut.AttackPaths) != 3 || len(viewerOut.Nodes) != 3 || len(viewerOut.Edges) != 4 {
		t.Fatalf("runtime-authorized projection redacted graph: paths=%d nodes=%d edges=%d", len(viewerOut.AttackPaths), len(viewerOut.Nodes), len(viewerOut.Edges))
	}
	if len(viewerOut.AttackPaths[1].Nodes) != 2 || viewerOut.AttackPaths[1].Nodes[1].Metadata["pid"] != 100 {
		t.Fatalf("runtime-authorized path nodes redacted: %+v", viewerOut.AttackPaths[1].Nodes)
	}
	if viewerOut.AttackPaths[0].Reachability != source.AttackPaths[0].Reachability {
		t.Fatal("runtime-authorized projection cloned reachability unnecessarily")
	}
	viewerPaths := ProjectAttackPathsResponse(pathsSource, viewer)
	if len(viewerPaths.Paths) != 3 || viewerPaths.TotalPaths != 3 {
		t.Fatalf("runtime-authorized paths response redacted: %+v", viewerPaths)
	}
}

func TestProjectionDropsMixedRuntimePathsAndRecomputesHostRisk(t *testing.T) {
	t.Parallel()
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead))
	mixed := models.AttackPath{
		ID:           "p_mixed",
		HostID:       "h_runtime",
		Hostname:     "web1",
		Kind:         models.AttackPathInternetCVE,
		Severity:     models.SeverityCritical,
		Score:        95,
		Title:        "Internet-exposed nginx CVE",
		Summary:      "runtime-derived summary",
		FindingIDs:   []string{"fnd_runtime"},
		Remediation:  []string{"Investigate runtime activity on nginx before patching."},
		Nodes:        []models.GraphNode{{ID: "n_pkg", Kind: models.GraphNodePackage, Label: "nginx"}, {ID: "n_rt", Kind: models.GraphNodeRuntimeSignal, Label: "runtime", Metadata: map[string]any{"comm": "bash", "pid": 42}}},
		Edges:        []models.GraphEdge{{From: "n_pkg", To: "n_rt", Relation: models.GraphEdgeTriggeredBy}},
		Reachability: &models.ReachabilityDecision{State: models.Reachable, HighestStage: models.ReachabilityStageRuntimeSignal, Reasons: []string{"runtime_signal_correlated"}, EvidenceHashes: []string{"sha256:runtime"}},
	}
	pure := models.AttackPath{
		ID:           "p_pure",
		HostID:       "h_pure",
		Hostname:     "web2",
		Kind:         models.AttackPathInternetCVE,
		Severity:     models.SeverityMedium,
		Score:        30,
		Title:        "Internet-exposed openssl CVE",
		Summary:      "pure summary",
		FindingIDs:   []string{"fnd_cve"},
		Remediation:  []string{"Update openssl to a patched version."},
		Nodes:        []models.GraphNode{{ID: "n_pure", Kind: models.GraphNodePackage, Label: "openssl", Metadata: map[string]any{"pid": 7, "package": "openssl"}}},
		Edges:        []models.GraphEdge{{From: "n_pure", To: "n_host", Relation: models.GraphEdgeRuns}},
		Reachability: &models.ReachabilityDecision{State: models.Reachable, HighestStage: models.ReachabilityStageRuntimeSignal, Reasons: []string{"verified_loaded_library", "runtime_signal_correlated"}, EvidenceHashes: []string{"sha256:secret"}},
	}
	runtimeOnly := models.AttackPath{ID: "p_runtime", HostID: "h_rt_only", Kind: models.AttackPathActiveIntrusion, Severity: models.SeverityCritical, Score: 100, FindingIDs: []string{"fnd_attack"}, Remediation: []string{"Contain runtime intrusion."}, Summary: "intrusion"}

	explanationSource := &models.HostRiskExplanation{
		HostID:         "h1",
		Hostname:       "web1",
		PostureScore:   40,
		RiskLevel:      models.SeverityCritical,
		Summary:        "9 attack path(s) detected including runtime intrusion",
		AttackPaths:    []models.AttackPath{mixed, pure, runtimeOnly},
		TopRemediation: []string{"Investigate runtime activity on nginx before patching.", "Contain runtime intrusion."},
		Nodes: []models.GraphNode{
			{ID: "n_host", Kind: models.GraphNodeHost, Label: "web1", Severity: models.SeverityCritical},
			{ID: "n_rt", Kind: models.GraphNodeRuntimeSignal, Label: "runtime", Metadata: map[string]any{"comm": "bash", "args": "-c id", "mitre_technique": "T1059"}},
			{ID: "n_pkg", Kind: models.GraphNodePackage, Label: "nginx", Metadata: map[string]any{"comm": "nginx", "package": "nginx", "pid": 42}},
		},
		Edges: []models.GraphEdge{
			{From: "n_pkg", To: "n_rt", Relation: models.GraphEdgeTriggeredBy},
			{From: "n_pkg", To: "n_host", Relation: models.GraphEdgeRuns},
		},
	}
	explanation := ProjectHostRiskExplanation(explanationSource, proj)
	if len(explanation.AttackPaths) != 1 || explanation.AttackPaths[0].ID != "p_pure" {
		t.Fatalf("projected attack paths = %+v, want only pure path", explanation.AttackPaths)
	}
	if explanation.RiskLevel != models.SeverityMedium {
		t.Fatalf("risk level = %s, want recomputed medium", explanation.RiskLevel)
	}
	if strings.Contains(strings.ToLower(explanation.Summary), "runtime") || strings.Contains(explanation.Summary, "9 attack path") {
		t.Fatalf("summary leaked runtime-derived text: %q", explanation.Summary)
	}
	if !strings.Contains(explanation.Summary, "1 attack path(s) detected on web1; highest risk is medium via Internet-exposed openssl CVE.") {
		t.Fatalf("summary = %q, want recomputed from pure path", explanation.Summary)
	}
	if len(explanation.TopRemediation) != 1 || explanation.TopRemediation[0] != "Update openssl to a patched version." {
		t.Fatalf("top remediation = %v, want only pure remediation", explanation.TopRemediation)
	}
	for _, path := range explanation.AttackPaths {
		for _, id := range path.FindingIDs {
			if id == "fnd_runtime" || id == "fnd_attack" {
				t.Fatalf("runtime-derived finding id leaked: %+v", path.FindingIDs)
			}
		}
		if len(path.Nodes) != 1 || path.Nodes[0].ID != "n_pure" {
			t.Fatalf("path nodes = %+v, want only pure node", path.Nodes)
		}
		if path.Edges[0].Relation == models.GraphEdgeTriggeredBy {
			t.Fatalf("triggered_by edge leaked: %+v", path.Edges)
		}
	}
	for _, node := range explanation.Nodes {
		if node.Kind == models.GraphNodeRuntimeSignal {
			t.Fatalf("runtime signal node leaked: %+v", node)
		}
		if node.ID == "n_host" && node.Severity != models.SeverityMedium {
			t.Fatalf("host node severity = %s, want recomputed medium", node.Severity)
		}
		if node.ID == "n_pkg" {
			if _, ok := node.Metadata["comm"]; ok {
				t.Fatalf("runtime metadata leaked: %+v", node.Metadata)
			}
			if node.Metadata["package"] != "nginx" {
				t.Fatalf("safe metadata lost: %+v", node.Metadata)
			}
		}
	}
	for _, edge := range explanation.Edges {
		if edge.Relation == models.GraphEdgeTriggeredBy {
			t.Fatalf("top-level triggered_by edge leaked: %+v", edge)
		}
	}

	pathsSource := &models.AttackPathsResponse{
		TotalHosts:    3,
		AffectedHosts: 3,
		TotalPaths:    3,
		CriticalPaths: 2,
		HighPaths:     1,
		Paths:         []models.AttackPath{mixed, pure, runtimeOnly},
	}
	paths := ProjectAttackPathsResponse(pathsSource, proj)
	if paths.TotalPaths != 1 || paths.CriticalPaths != 0 || paths.HighPaths != 0 || paths.AffectedHosts != 1 {
		t.Fatalf("projected totals = total:%d critical:%d high:%d affected:%d, want 1/0/0/1", paths.TotalPaths, paths.CriticalPaths, paths.HighPaths, paths.AffectedHosts)
	}
	if len(paths.Paths) != 1 || paths.Paths[0].ID != "p_pure" {
		t.Fatalf("projected paths = %+v, want only pure path", paths.Paths)
	}
	if len(pathsSource.Paths) != 3 || pathsSource.AffectedHosts != 3 || pathsSource.TotalPaths != 3 {
		t.Fatal("ProjectAttackPathsResponse mutated source")
	}
	if explanationSource.RiskLevel != models.SeverityCritical || len(explanationSource.AttackPaths) != 3 || len(explanationSource.TopRemediation) != 2 {
		t.Fatal("ProjectHostRiskExplanation mutated source")
	}
}

func TestScrubRuntimeSnapshotStripsLoadedLibrariesCoverageWithoutMutatingSource(t *testing.T) {
	t.Parallel()
	source := &models.Snapshot{
		ID: "snap_scrub",
		Facts: models.SnapshotFacts{
			RuntimeSensor:   &models.RuntimeSensorStatus{Enabled: true},
			LoadedLibraries: []models.LoadedLibrary{{PID: 10, PackageName: "openssl", Provenance: "dpkg_owner"}},
			Collectors: []models.CollectorStatus{
				{Name: "packages", OK: true},
				{Name: "loaded_libraries", OK: true},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			},
		},
	}
	if got := ScrubRuntimeSnapshot(nil, false); got != nil {
		t.Fatalf("nil snapshot = %+v, want nil", got)
	}
	if authorized := ScrubRuntimeSnapshot(source, true); authorized == nil || authorized == source {
		t.Fatal("runtime-authorized scrub did not return an independent copy")
	} else if authorized.Facts.RuntimeSensor == nil || len(authorized.Facts.LoadedLibraries) != 1 {
		t.Fatalf("runtime-authorized scrub altered facts: %+v", authorized.Facts)
	} else {
		authorized.Facts.CollectorReports["packages"] = models.CollectorReport{Status: models.CollectorStatusPartial}
		authorized.Facts.Collectors[0].OK = false
		if source.Facts.CollectorReports["packages"].Status != models.CollectorStatusComplete || !source.Facts.Collectors[0].OK {
			t.Fatal("runtime-authorized scrub aliases source map or slice")
		}
	}

	scrubbed := ScrubRuntimeSnapshot(source, false)
	if scrubbed == nil || scrubbed == source {
		t.Fatal("ScrubRuntimeSnapshot did not return a copy")
	}
	if scrubbed.Facts.RuntimeSensor != nil || scrubbed.Facts.LoadedLibraries != nil {
		t.Fatalf("runtime facts not scrubbed: %+v", scrubbed.Facts)
	}
	if _, ok := scrubbed.Facts.CollectorReports["loaded_libraries"]; ok {
		t.Fatal("loaded_libraries collector report leaked")
	}
	if _, ok := scrubbed.Facts.CollectorReports["packages"]; !ok {
		t.Fatal("packages collector report removed")
	}
	if len(scrubbed.Facts.Collectors) != 1 || scrubbed.Facts.Collectors[0].Name != "packages" {
		t.Fatalf("collectors = %+v, want only packages", scrubbed.Facts.Collectors)
	}
	if source.Facts.RuntimeSensor == nil || len(source.Facts.LoadedLibraries) != 1 ||
		len(source.Facts.CollectorReports) != 2 || len(source.Facts.Collectors) != 2 {
		t.Fatalf("source snapshot mutated: %+v", source.Facts)
	}
	scrubbed.Facts.CollectorReports["packages"] = models.CollectorReport{Status: models.CollectorStatusPartial}
	scrubbed.Facts.Collectors[0].OK = false
	if !source.Facts.CollectorReports["packages"].Authoritative || !source.Facts.Collectors[0].OK {
		t.Fatal("scrubbed snapshot aliases source map or slice")
	}
}

func TestProjectSnapshotForAnalysisDropsHiddenComplianceFIMAndRuntime(t *testing.T) {
	t.Parallel()
	source := &models.Snapshot{
		ID: "snap_analysis",
		Facts: models.SnapshotFacts{
			Compliance:      &models.CompliancePosture{FIPSEnabled: true, ExtraUID0Accounts: []string{"root", "backdoor"}},
			FIM:             []models.FIMEntry{{Path: "/etc/passwd"}},
			RuntimeSensor:   &models.RuntimeSensorStatus{Enabled: true},
			LoadedLibraries: []models.LoadedLibrary{{PID: 10, PackageName: "openssl", Provenance: "dpkg_owner"}},
			Collectors: []models.CollectorStatus{
				{Name: "packages", OK: true},
				{Name: "loaded_libraries", OK: true},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
				"compliance":       {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			},
		},
	}
	if got := ProjectSnapshotForAnalysis(nil, HostDetailProjection{}); got != nil {
		t.Fatalf("nil snapshot = %+v, want nil", got)
	}
	all := HostDetailProjection{CanReadRuntime: true, CanReadCompliance: true, CanReadFIM: true}
	if authorized := ProjectSnapshotForAnalysis(source, all); authorized == nil || authorized == source {
		t.Fatal("fully authorized analysis snapshot did not return an independent copy")
	} else if authorized.Facts.RuntimeSensor == nil || len(authorized.Facts.LoadedLibraries) != 1 ||
		authorized.Facts.Compliance == nil || len(authorized.Facts.FIM) != 1 {
		t.Fatalf("fully authorized analysis facts altered: %+v", authorized.Facts)
	} else {
		authorized.Facts.CollectorReports["packages"] = models.CollectorReport{Status: models.CollectorStatusPartial}
		authorized.Facts.Collectors[0].OK = false
		authorized.Facts.Compliance.ExtraUID0Accounts[0] = "mutated"
		if source.Facts.CollectorReports["packages"].Status != models.CollectorStatusComplete || !source.Facts.Collectors[0].OK ||
			source.Facts.Compliance.ExtraUID0Accounts[0] != "root" {
			t.Fatal("fully authorized analysis snapshot aliases source")
		}
	}

	hidden := ProjectSnapshotForAnalysis(source, HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead)))
	if hidden == nil || hidden == source {
		t.Fatal("hidden analysis snapshot did not return a copy")
	}
	if hidden.Facts.Compliance != nil || hidden.Facts.FIM != nil || hidden.Facts.RuntimeSensor != nil || hidden.Facts.LoadedLibraries != nil {
		t.Fatalf("hidden analysis facts not scrubbed: %+v", hidden.Facts)
	}
	if _, ok := hidden.Facts.CollectorReports["loaded_libraries"]; ok {
		t.Fatal("loaded_libraries collector report leaked")
	}
	if _, ok := hidden.Facts.CollectorReports["compliance"]; !ok {
		t.Fatal("compliance collector report dropped; posture score would be wrong")
	}
	if len(hidden.Facts.Collectors) != 1 || hidden.Facts.Collectors[0].Name != "packages" {
		t.Fatalf("collectors = %+v, want only packages", hidden.Facts.Collectors)
	}
	if source.Facts.Compliance == nil || len(source.Facts.FIM) != 1 || source.Facts.RuntimeSensor == nil || len(source.Facts.LoadedLibraries) != 1 ||
		len(source.Facts.CollectorReports) != 3 || len(source.Facts.Collectors) != 2 {
		t.Fatalf("source snapshot mutated: %+v", source.Facts)
	}

	runtimeOnly := ProjectSnapshotForAnalysis(source, HostDetailProjection{CanReadRuntime: true})
	if runtimeOnly == nil || runtimeOnly.Facts.Compliance != nil || runtimeOnly.Facts.FIM != nil ||
		runtimeOnly.Facts.RuntimeSensor == nil || len(runtimeOnly.Facts.LoadedLibraries) != 1 {
		t.Fatalf("runtime-only projection = %+v", runtimeOnly)
	}
	if _, ok := runtimeOnly.Facts.CollectorReports["loaded_libraries"]; !ok {
		t.Fatal("runtime-authorized projection removed loaded_libraries report")
	}

	complianceOnly := ProjectSnapshotForAnalysis(source, HostDetailProjection{CanReadCompliance: true})
	if complianceOnly == nil || complianceOnly.Facts.Compliance == nil || complianceOnly.Facts.FIM != nil || complianceOnly.Facts.RuntimeSensor != nil {
		t.Fatalf("compliance-only projection = %+v", complianceOnly)
	}

	fimOnly := ProjectSnapshotForAnalysis(source, HostDetailProjection{CanReadFIM: true})
	if fimOnly == nil || fimOnly.Facts.FIM == nil || fimOnly.Facts.Compliance != nil || fimOnly.Facts.RuntimeSensor != nil {
		t.Fatalf("FIM-only projection = %+v", fimOnly)
	}
}

func TestAuthorizedProjectionClonesWithoutAliasing(t *testing.T) {
	t.Parallel()
	source := &models.Snapshot{
		ID:   "snap_auth_clone",
		Tags: map[string]string{"env": "prod"},
		Facts: models.SnapshotFacts{
			Host:             models.HostMetadata{IPs: []string{"10.0.0.1"}},
			StaleLibraries:   []models.StaleLibraryProcess{{PID: 7, ListeningPorts: []int{443}, DeletedLibs: []string{"/tmp/libssl.so"}}},
			CryptoAssets:     cryptoProjectionFixture(),
			Compliance:       &models.CompliancePosture{FIPSEnabled: true, ExtraUID0Accounts: []string{"root"}},
			RuntimeSensor:    &models.RuntimeSensorStatus{Enabled: true, ProbesAttached: []string{"execve"}},
			CollectorReports: map[string]models.CollectorReport{"crypto_assets": {Status: models.CollectorStatusComplete, Authoritative: true}},
		},
	}
	all := HostDetailProjection{CanReadRuntime: true, CanReadCompliance: true, CanReadFIM: true}
	for _, tc := range []struct {
		name string
		snap *models.Snapshot
	}{
		{name: "scrub authorized", snap: ScrubRuntimeSnapshot(source, true)},
		{name: "analysis authorized", snap: ProjectSnapshotForAnalysis(source, all)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.snap
			if got == nil || got == source {
				t.Fatal("projection did not return independent snapshot")
			}
			if got.Facts.CryptoAssets == source.Facts.CryptoAssets || got.Facts.Compliance == source.Facts.Compliance ||
				got.Facts.RuntimeSensor == source.Facts.RuntimeSensor {
				t.Fatal("projection aliased pointer facts")
			}
			got.Tags["env"] = "mutated"
			got.Facts.Host.IPs[0] = "10.0.0.2"
			got.Facts.StaleLibraries[0].ListeningPorts[0] = 8443
			got.Facts.StaleLibraries[0].DeletedLibs[0] = "/tmp/mutated.so"
			got.Facts.Compliance.ExtraUID0Accounts[0] = "mutated"
			got.Facts.RuntimeSensor.ProbesAttached[0] = "mutated"
			got.Facts.CryptoAssets.LoadedLibs[0].SamplePIDs[0] = 99
			got.Facts.CryptoAssets.TrustAnchors[0].Subject = "CN=Mutated"
			got.Facts.CollectorReports["crypto_assets"] = models.CollectorReport{Status: models.CollectorStatusPartial}
			if source.Tags["env"] != "prod" || source.Facts.Host.IPs[0] != "10.0.0.1" ||
				source.Facts.StaleLibraries[0].ListeningPorts[0] != 443 ||
				source.Facts.StaleLibraries[0].DeletedLibs[0] != "/tmp/libssl.so" ||
				source.Facts.Compliance.ExtraUID0Accounts[0] != "root" ||
				source.Facts.RuntimeSensor.ProbesAttached[0] != "execve" ||
				source.Facts.CryptoAssets.LoadedLibs[0].SamplePIDs[0] != 10 ||
				source.Facts.CryptoAssets.TrustAnchors[0].Subject != "CN=Test CA" ||
				source.Facts.CollectorReports["crypto_assets"].Status != models.CollectorStatusComplete {
				t.Fatal("source snapshot mutated through projected copy")
			}
		})
	}

	scrubbed := ScrubRuntimeSnapshot(source, false)
	if scrubbed.Facts.CryptoAssets == nil || scrubbed.Facts.CryptoAssets == source.Facts.CryptoAssets {
		t.Fatal("scrubbed CryptoAssets aliased source")
	}
	scrubbed.Facts.CryptoAssets.TrustAnchors[0].Subject = "CN=Scrubbed"
	if source.Facts.CryptoAssets.TrustAnchors[0].Subject != "CN=Test CA" {
		t.Fatal("scrubbed trust anchors aliased source")
	}

	cloned := cloneSnapshotFacts(source.Facts)
	cryptoPtr := cloned.CryptoAssets
	stripRuntimeFacts(&cloned)
	if cloned.CryptoAssets == nil || cloned.CryptoAssets != cryptoPtr {
		t.Fatal("stripRuntimeFacts did not mutate cloned CryptoAssets in place")
	}
	if cloned.CryptoAssets.LoadedLibs != nil || cloned.CryptoAssets.LoadedLibsTruncated {
		t.Fatalf("loaded library facts not stripped: %+v", cloned.CryptoAssets)
	}
	if source.Facts.CryptoAssets.LoadedLibs == nil || len(source.Facts.CryptoAssets.LoadedLibs) != 1 {
		t.Fatal("stripRuntimeFacts mutated source CryptoAssets")
	}
}

func TestProjectSnapshotForCBOMRequiresMinimumPermissions(t *testing.T) {
	t.Parallel()
	source := &models.Snapshot{
		ID: "snap_cbom",
		Facts: models.SnapshotFacts{
			TLSCerts:        []models.TLSCertInfo{{Source: "tcp/0.0.0.0:443", Target: "web1:443", Subject: "CN=web1", TLSVersion: "TLS1.3"}},
			Packages:        []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64"}},
			Compliance:      &models.CompliancePosture{FIPSEnabled: true, SSHKexAlgorithms: []string{"curve25519-sha256"}},
			FIM:             []models.FIMEntry{{Path: "/etc/passwd"}},
			RuntimeSensor:   &models.RuntimeSensorStatus{Enabled: true},
			LoadedLibraries: []models.LoadedLibrary{{PID: 10, PackageName: "openssl", Provenance: "dpkg_owner"}},
			Collectors: []models.CollectorStatus{
				{Name: "packages", OK: true},
				{Name: "loaded_libraries", OK: true},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			},
		},
	}
	minimum := principalWithPermissions(models.PermComplianceExport, models.PermHostsRead)
	if got := ProjectSnapshotForCBOM(nil, minimum); got != nil {
		t.Fatalf("nil snapshot projected to %+v, want nil", got)
	}
	if got := ProjectSnapshotForCBOM(source, nil); got != nil {
		t.Fatalf("nil principal projected to %+v, want nil", got)
	}
	for _, perms := range [][]string{
		{models.PermComplianceExport},
		{models.PermHostsRead},
		{models.PermComplianceRead, models.PermComplianceExport},
	} {
		if got := ProjectSnapshotForCBOM(source, principalWithPermissions(perms...)); got != nil {
			t.Fatalf("principal %v projected snapshot %+v, want nil", perms, got)
		}
	}

	snap := ProjectSnapshotForCBOM(source, minimum)
	if snap == nil {
		t.Fatal("minimum-permission principal got nil snapshot")
	}
	if len(snap.Facts.TLSCerts) != 1 || len(snap.Facts.Packages) != 1 {
		t.Fatalf("TLS certs or packages stripped: %+v", snap.Facts)
	}
	if snap.Facts.Compliance != nil || snap.Facts.FIM != nil || snap.Facts.RuntimeSensor != nil || snap.Facts.LoadedLibraries != nil {
		t.Fatalf("restricted facts leaked: %+v", snap.Facts)
	}
	if _, ok := snap.Facts.CollectorReports["loaded_libraries"]; ok {
		t.Fatal("loaded_libraries collector report leaked to CBOM")
	}
	if _, ok := snap.Facts.CollectorReports["packages"]; !ok {
		t.Fatal("packages collector report missing from CBOM projection")
	}
	if len(snap.Facts.Collectors) != 1 || snap.Facts.Collectors[0].Name != "packages" {
		t.Fatalf("collectors = %+v, want only packages", snap.Facts.Collectors)
	}
	if source.Facts.Compliance == nil || len(source.Facts.TLSCerts) != 1 || len(source.Facts.LoadedLibraries) != 1 {
		t.Fatal("ProjectSnapshotForCBOM mutated source")
	}
}

func TestHostDetailProjectionViewerKeepsEverything(t *testing.T) {
	t.Parallel()
	perms, ok := models.SystemRolePermissions(models.SystemRoleViewer)
	if !ok {
		t.Fatal("viewer system role missing")
	}
	proj := HostDetailProjectionFor(principalWithPermissions(perms...))
	if !proj.CanReadHost || !proj.CanReadFindings || !proj.CanReadSnapshot || !proj.CanReadCompliance ||
		!proj.CanReadFIM || !proj.CanReadRuntime || !proj.CanReadLogs || !proj.CanReadAttackSurface || !proj.CanReadDrift {
		t.Fatalf("viewer projection incomplete: %+v", proj)
	}

	snap := ProjectSnapshot(fullSnapshot(), proj)
	if snap == nil || snap.Facts.Compliance == nil || len(snap.Facts.FIM) != 1 || snap.Facts.RuntimeSensor == nil {
		t.Fatalf("viewer snapshot scrubbed: %+v", snap)
	}

	findings := []models.Finding{
		{ID: "general", Category: models.CategoryCVE},
		{ID: "compliance", Category: models.CategoryCompliance},
		{ID: "fim", Category: models.CategoryFIM},
		{ID: "runtime", Category: models.CategoryRuntime},
		{ID: "logs", Category: models.CategoryLogs},
	}
	if got := FilterFindings(findings, proj); len(got) != len(findings) {
		t.Fatalf("viewer findings = %+v, want all", got)
	}
	if got := FilterDrift([]models.DriftEvent{}, proj); got == nil || len(got) != 0 {
		t.Fatalf("empty drift = %#v, want non-nil empty slice", got)
	}
}

func cryptoProjectionFixture() *models.CryptoAssetEvidence {
	return &models.CryptoAssetEvidence{
		LoadedLibs: []models.LoadedCryptoLibrary{{
			Library:      "libcrypto",
			Path:         "/usr/lib/libcrypto.so.3",
			Device:       "08:01",
			Inode:        42,
			NamespaceID:  "mnt:[1]",
			Version:      "3.0.13",
			Provenance:   "dpkg_owner",
			ProcessCount: 2,
			SamplePIDs:   []int{10, 20},
			SampleComms:  []string{"nginx", "ssh"},
		}},
		TrustAnchors: []models.CATrustAnchor{{
			SourcePath:    "/etc/ssl/certs/ca-certificates.crt",
			Subject:       "CN=Test CA",
			Issuer:        "CN=Test CA",
			SHA256:        strings.Repeat("b", 64),
			DaysRemaining: 20,
			PublicKeyBits: 256,
			IsCA:          true,
		}},
		TrustAnchorTotal:      1,
		LoadedLibsTruncated:   false,
		TrustAnchorsTruncated: false,
	}
}

func TestProjectionDeepCopiesCryptoAssetsWithoutMutatingSource(t *testing.T) {
	t.Parallel()
	source := &models.Snapshot{
		ID: "snap_crypto",
		Facts: models.SnapshotFacts{
			CryptoAssets: cryptoProjectionFixture(),
			CollectorReports: map[string]models.CollectorReport{
				"crypto_assets": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		},
	}
	all := HostDetailProjectionFor(principalWithPermissions(
		models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead, models.PermFIMRead, models.PermRuntimeRead,
	))
	projected := ProjectSnapshot(source, all)
	if projected == nil || projected.Facts.CryptoAssets == nil {
		t.Fatalf("crypto assets missing: %+v", projected)
	}
	if projected.Facts.CryptoAssets == source.Facts.CryptoAssets {
		t.Fatal("crypto assets pointer aliased source")
	}
	projected.Facts.CryptoAssets.LoadedLibs[0].SamplePIDs[0] = 999
	projected.Facts.CryptoAssets.LoadedLibs[0].SampleComms[0] = "mutated"
	projected.Facts.CryptoAssets.TrustAnchors[0].Subject = "CN=Mutated"
	if source.Facts.CryptoAssets.LoadedLibs[0].SamplePIDs[0] != 10 ||
		source.Facts.CryptoAssets.LoadedLibs[0].SampleComms[0] != "nginx" ||
		source.Facts.CryptoAssets.TrustAnchors[0].Subject != "CN=Test CA" {
		t.Fatalf("source crypto assets mutated: %+v", source.Facts.CryptoAssets)
	}

	analysis := ProjectSnapshotForAnalysis(source, HostDetailProjection{CanReadRuntime: true})
	if analysis == nil || analysis.Facts.CryptoAssets == nil {
		t.Fatal("analysis snapshot missing crypto assets")
	}
	analysis.Facts.CryptoAssets.LoadedLibs[0].SamplePIDs[0] = 888
	if source.Facts.CryptoAssets.LoadedLibs[0].SamplePIDs[0] != 10 {
		t.Fatal("ProjectSnapshotForAnalysis aliased crypto assets nested slices")
	}
}

func TestStripRuntimeFactsScrubsCryptoAssetsAndReports(t *testing.T) {
	t.Parallel()
	withAnchors := &models.Snapshot{
		ID: "snap_crypto_strip",
		Facts: models.SnapshotFacts{
			CryptoAssets: cryptoProjectionFixture(),
			Collectors: []models.CollectorStatus{
				{Name: "crypto_assets", OK: false, Error: "/proc/secret permission denied"},
				{Name: "packages", OK: true},
			},
			CollectorReports: map[string]models.CollectorReport{
				"crypto_assets": {Status: models.CollectorStatusPartial, Error: "/proc/secret permission denied"},
				"packages":      {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		},
	}
	scrubbed := ScrubRuntimeSnapshot(withAnchors, false)
	if scrubbed == nil || scrubbed == withAnchors {
		t.Fatal("ScrubRuntimeSnapshot did not copy")
	}
	got := scrubbed.Facts.CryptoAssets
	if got == nil || got.LoadedLibs != nil || got.LoadedLibsTruncated {
		t.Fatalf("runtime crypto library facts not stripped: %+v", got)
	}
	if len(got.TrustAnchors) != 1 || got.TrustAnchorTotal != 1 {
		t.Fatalf("trust anchors not preserved: %+v", got)
	}
	rep, ok := scrubbed.Facts.CollectorReports["crypto_assets"]
	if !ok || rep.Error != "" {
		t.Fatalf("crypto_assets report not preserved/sanitized: %+v", rep)
	}
	for _, collector := range scrubbed.Facts.Collectors {
		if collector.Name == "crypto_assets" && collector.Error != "" {
			t.Fatalf("crypto_assets collector status error leaked: %+v", collector)
		}
	}
	if withAnchors.Facts.CryptoAssets.LoadedLibs == nil || withAnchors.Facts.CollectorReports["crypto_assets"].Error == "" {
		t.Fatal("source snapshot mutated by ScrubRuntimeSnapshot")
	}

	noAnchors := &models.Snapshot{
		ID: "snap_crypto_libs_only",
		Facts: models.SnapshotFacts{
			CryptoAssets: &models.CryptoAssetEvidence{
				LoadedLibs: cryptoProjectionFixture().LoadedLibs,
			},
			Collectors: []models.CollectorStatus{
				{Name: "crypto_assets", OK: true},
				{Name: "packages", OK: true},
			},
			CollectorReports: map[string]models.CollectorReport{
				"crypto_assets": {Status: models.CollectorStatusComplete, Authoritative: true},
				"packages":      {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		},
	}
	stripped := ScrubRuntimeSnapshot(noAnchors, false)
	if stripped.Facts.CryptoAssets != nil {
		t.Fatalf("CryptoAssets = %+v, want nil when no trust anchors remain", stripped.Facts.CryptoAssets)
	}
	if _, exists := stripped.Facts.CollectorReports["crypto_assets"]; exists {
		t.Fatal("crypto_assets collector report leaked without trust anchors")
	}
	for _, collector := range stripped.Facts.Collectors {
		if collector.Name == "crypto_assets" {
			t.Fatal("crypto_assets collector status leaked without trust anchors")
		}
	}
}

func TestProjectSnapshotForCryptoPermissions(t *testing.T) {
	t.Parallel()
	source := &models.Snapshot{
		ID: "snap_crypto_view",
		Facts: models.SnapshotFacts{
			Compliance:   &models.CompliancePosture{FIPSEnabled: true},
			FIM:          []models.FIMEntry{{Path: "/etc/passwd"}},
			CryptoAssets: cryptoProjectionFixture(),
			CollectorReports: map[string]models.CollectorReport{
				"crypto_assets": {Status: models.CollectorStatusComplete, Authoritative: true, Error: "/proc/error"},
			},
		},
	}
	if got := ProjectSnapshotForCrypto(nil, principalWithPermissions(models.PermComplianceRead, models.PermHostsRead)); got != nil {
		t.Fatalf("nil snapshot projected to %+v", got)
	}
	if got := ProjectSnapshotForCrypto(source, nil); got != nil {
		t.Fatalf("nil principal projected to %+v", got)
	}
	for _, perms := range [][]string{
		{models.PermComplianceRead},
		{models.PermHostsRead},
		{models.PermComplianceExport, models.PermComplianceRead},
	} {
		if got := ProjectSnapshotForCrypto(source, principalWithPermissions(perms...)); got != nil {
			t.Fatalf("principal %v projected snapshot %+v, want nil", perms, got)
		}
	}

	base := ProjectSnapshotForCrypto(source, principalWithPermissions(models.PermComplianceRead, models.PermHostsRead))
	if base == nil || base.Facts.Compliance == nil {
		t.Fatalf("base crypto projection = %+v", base)
	}
	if base.Facts.FIM != nil {
		t.Fatalf("FIM leaked without fim:read: %+v", base.Facts.FIM)
	}
	if base.Facts.CryptoAssets == nil || base.Facts.CryptoAssets.LoadedLibs != nil || len(base.Facts.CryptoAssets.TrustAnchors) != 1 {
		t.Fatalf("runtime projection wrong: %+v", base.Facts.CryptoAssets)
	}
	if base.Facts.CollectorReports["crypto_assets"].Error != "" {
		t.Fatal("runtime error leaked in crypto_assets report")
	}
	if source.Facts.CryptoAssets.LoadedLibs == nil || len(source.Facts.FIM) != 1 ||
		source.Facts.CollectorReports["crypto_assets"].Error == "" {
		t.Fatal("ProjectSnapshotForCrypto mutated source")
	}
	base.Facts.CryptoAssets.TrustAnchors[0].Subject = "CN=Changed"
	if source.Facts.CryptoAssets.TrustAnchors[0].Subject != "CN=Test CA" {
		t.Fatal("ProjectSnapshotForCrypto aliased trust anchors")
	}

	full := ProjectSnapshotForCrypto(source, principalWithPermissions(
		models.PermComplianceRead, models.PermHostsRead, models.PermRuntimeRead, models.PermFIMRead,
	))
	if full == nil || len(full.Facts.FIM) != 1 || full.Facts.CryptoAssets == nil ||
		len(full.Facts.CryptoAssets.LoadedLibs) != 1 || full.Facts.CollectorReports["crypto_assets"].Error == "" {
		t.Fatalf("full authorized crypto projection = %+v", full)
	}
	if full.Facts.CryptoAssets == source.Facts.CryptoAssets {
		t.Fatal("ProjectSnapshotForCrypto aliased source crypto assets")
	}
}
