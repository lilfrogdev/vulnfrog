package analyzer

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestR102ResourceObservationsAtIngestAndEvaluation(t *testing.T) {
	ingest := graphTestNow()
	now := ingest.Add(6 * time.Minute)
	observation := func(state string, at time.Time) *models.Observation {
		return &models.Observation{State: state, ObservedAt: &at, SchemaVersion: models.CurrentObservationSchemaVersion}
	}
	for _, tc := range []struct {
		name      string
		at        time.Time
		wantCount int
	}{
		{"fresh", ingest, 1},
		{"future at ingest", now, 0},
		{"expired at evaluation", ingest.Add(-10 * time.Minute), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := lane4aMasqueradeFacts(ingest)
			proc := lane4aMasqueradeProc(ingest, 50, 100, "sshd", "/usr/bin/curl")
			proc.NamespaceObserved = true
			fileless := lane4aMasqueradeProc(ingest, 51, 101, "worker", "/memfd:worker")
			fileless.ExeMemfd = true
			proc.ExeObservation = observation(models.ObservationStatePresent, tc.at)
			fileless.ExeObservation = observation(models.ObservationStatePresent, tc.at)
			facts.Processes = []models.ProcessInfo{proc, fileless}
			facts.Docker.Containers = []models.DockerContainer{{
				ID: "app", FullID: strings.Repeat("a", 64), Runtime: "docker", Name: "app", State: "running",
				PreloadObservation: observation(models.ObservationStatePresent, tc.at),
			}}
			prev := models.Snapshot{ID: "prev", CreatedAt: ingest, Facts: facts}
			prev.Facts.FIM = []models.FIMEntry{
				{Path: ldSoPreloadPath, Observation: observation(models.ObservationStateAbsent, ingest)},
				{Path: "/etc/passwd", Exists: true, SHA256: "old", Observation: observation(models.ObservationStatePresent, ingest)},
			}
			facts.FIM = []models.FIMEntry{
				{Path: ldSoPreloadPath, Exists: true, Observation: observation(models.ObservationStatePresent, tc.at)},
				{Path: "/etc/passwd", Exists: true, SHA256: "new", Observation: observation(models.ObservationStatePresent, tc.at)},
			}
			snap := models.Snapshot{ID: "curr", CreatedAt: now, CollectedAt: ingest, Facts: facts}
			opts := AnalyzeOptions{IngestReferenceNow: ingest, ReferenceNow: now}
			result := New(nil).AnalyzeWithOptions(context.Background(), "ws", baseHost(), snap, &prev, models.Policy{}, nil, opts)
			for _, rule := range []string{RuleProcessMasquerade, RuleProcessFileless, RuleContainerLdSoPreload, RuleFIMLdSoPreloadPresent, RuleFIMCriticalFileChanged} {
				if tc.wantCount == 0 {
					assertNoRule(t, result.Findings, rule)
				} else {
					mustRule(t, result.Findings, rule)
				}
			}
			if len(result.Drift) != 2*tc.wantCount || len(result.FIMLogEvents) != 2*tc.wantCount {
				t.Fatalf("drift=%v logs=%v", result.Drift, result.FIMLogEvents)
			}
			snap.Facts.Processes[0].ExeObservation = observation(models.ObservationStatePresent, ingest)
			result = New(nil).AnalyzeWithOptions(context.Background(), "ws", baseHost(), snap, nil, models.Policy{}, nil, opts)
			f := mustRule(t, result.Findings, RuleProcessMasquerade)
			if tc.wantCount == 0 {
				assertSeverity(t, f, models.SeverityHigh)
			} else {
				assertSeverity(t, f, models.SeverityCritical)
			}
		})
	}
}

func TestR102CarriedPackageReportCannotProveAbsence(t *testing.T) {
	now := time.Now().UTC()
	facts := lane4aMasqueradeFacts(now)
	snap := &models.Snapshot{CreatedAt: now, CollectedAt: now, Facts: facts}
	q := triageQuery{targets: []packageTarget{{name: "widget", ranges: []versionRange{{fixed: "2"}}}}}
	input := TriageHostInput{Host: baseHost(), Snapshot: snap}
	if got := evaluateHost(q, input); got.Verdict != models.VerdictNotAffected {
		t.Fatalf("fresh empty inventory: %+v", got)
	}
	facts.CollectorReports["packages"].Observation.Detail = models.FormatCarriedInventoryDetail("prev", now)
	if got := evaluateHost(q, input); got.Verdict != models.VerdictUnknown {
		t.Fatalf("carried empty inventory: %+v", got)
	}
	snap.Facts.Packages = []models.PackageInfo{{Name: "widget", Version: "1", Ecosystem: "Debian:12"}}
	if got := evaluateHost(q, input); got.Verdict != models.VerdictUnknown {
		t.Fatalf("carried package confirmed current applicability: %+v", got)
	}
}

func TestR102TriageRequiresHostEvidenceForRelease(t *testing.T) {
	now := time.Now().UTC()
	ingest := now.Add(-7 * time.Minute)
	q := triageQuery{targets: []packageTarget{{name: "libfoo", ranges: []versionRange{{ecosystem: "Debian:12", fixed: "2.0"}}}}}
	for _, tc := range []struct {
		name, pkgEco, manager, release, report string
		want                                   models.TriageVerdict
	}{
		{"fresh matching", "Debian", "dpkg", "12", "fresh", models.VerdictInternalOnly},
		{"fresh other release", "Debian", "dpkg", "11", "fresh", models.VerdictNotAffected},
		{"expired cannot exclude", "Debian", "dpkg", "11", "expired", models.VerdictUnknown},
		{"future cannot confirm", "Debian", "dpkg", "12", "future", models.VerdictUnknown},
		{"carried cannot exclude", "Debian", "dpkg", "11", "carried", models.VerdictUnknown},
		{"missing cannot confirm", "", "dpkg", "12", "missing", models.VerdictUnknown},
		{"no release", "Debian", "dpkg", "", "fresh", models.VerdictUnknown},
		{"release without distro", "", "dpkg", "12", "no distro", models.VerdictUnknown},
		{"unidentified distro", "", "dpkg", "12", "unknown distro", models.VerdictUnknown},
		{"self qualified", "Debian:12", "dpkg", "11", "expired", models.VerdictInternalOnly},
		{"self excluded", "Debian:11", "dpkg", "12", "carried", models.VerdictNotAffected},
		{"different manager", "", "rpm", "12", "missing", models.VerdictNotAffected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := lane4aMasqueradeFacts(ingest)
			facts.Host.Distro, facts.Host.DistroVersion = "debian", tc.release
			facts.Packages = []models.PackageInfo{{Name: "libfoo", Version: "1.0", Manager: tc.manager, Ecosystem: tc.pkgEco}}
			switch tc.report {
			case "missing":
				delete(facts.CollectorReports, "host")
			case "no distro":
				facts.Host.Distro = ""
			case "unknown distro":
				facts.Host.Distro = "unknown"
			case "carried":
				facts.CollectorReports["host"].Observation.Detail = models.FormatCarriedInventoryDetail("old", ingest)
			case "future":
				facts.CollectorReports["host"] = lane4aKernelTestReport(now)
			case "expired":
				facts.CollectorReports["host"] = lane4aKernelTestReport(now.Add(-16 * time.Minute))
			}
			snap := &models.Snapshot{CreatedAt: ingest, CollectedAt: ingest, Facts: facts}
			host := models.Host{ID: "h", Distro: "debian", DistroVersion: tc.release}
			res := evaluateHost(q, TriageHostInput{Host: host, Snapshot: snap})
			if res.Verdict != tc.want || (tc.report != "fresh" && tc.report != "unknown distro" && res.Distro != "") {
				t.Fatalf("want %s, got %+v", tc.want, res)
			}
		})
	}
}

func r102ListenerSnapshot(ingest time.Time) models.Snapshot {
	facts := lane4aMasqueradeFacts(ingest)
	facts.Host.IPs = []string{"8.8.8.8"}
	facts.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true}}
	facts.Firewall.DefaultInbound = "allow"
	facts.CollectorReports["firewall"] = lane4aKernelTestReport(ingest)
	facts.CollectorReports["stale_libraries"] = lane4aKernelTestReport(ingest)
	return models.Snapshot{ID: "s", CreatedAt: ingest, CollectedAt: ingest, Facts: facts}
}

func TestR102SurfaceSummaryVerifiesAllExposureEvidence(t *testing.T) {
	now := time.Now().UTC()
	ingest := now.Add(-7 * time.Minute)
	for _, collector := range []string{"ports", "firewall", "host"} {
		for _, state := range []string{"fresh", "future", "expired", "carried", "masked"} {
			t.Run(collector+"/"+state, func(t *testing.T) {
				snap := r102ListenerSnapshot(ingest)
				opts := AnalyzeOptions{ReferenceNow: now}
				switch state {
				case "future":
					snap.Facts.CollectorReports[collector] = lane4aKernelTestReport(now)
				case "expired":
					snap.Facts.CollectorReports[collector] = lane4aKernelTestReport(now.Add(-16 * time.Minute))
				case "carried":
					snap.Facts.CollectorReports[collector].Observation.Detail = models.FormatCarriedInventoryDetail("old", ingest)
				case "masked":
					opts.CarriedCollectors = map[string]bool{collector: true}
				}
				check := func(entries []models.AttackSurfaceEntry) {
					t.Helper()
					if len(entries) != 1 || strings.Contains(entries[0].Summary, "exposed to the internet") != (state == "fresh") ||
						strings.Contains(entries[0].Summary, "unverified") != (state != "fresh") {
						t.Fatalf("summary did not reflect %s evidence: %+v", collector, entries)
					}
				}
				check(New(nil).AnalyzeWithOptions(context.Background(), "ws", baseHost(), snap, nil, models.Policy{}, nil, opts).AttackSurface)
				if state != "masked" {
					check(ComputeAttackSurface(baseHost(), snap, nil))
				}
			})
		}
	}
}

func TestR102StaleLibraryOwnershipAndFreshness(t *testing.T) {
	now := time.Now().UTC()
	ingest := now.Add(-7 * time.Minute)
	for _, tc := range []struct {
		name     string
		severity models.Severity
	}{
		{"matching sibling", models.SeverityHigh},
		{"hint alone", models.SeverityLow},
		{"wrong pid", models.SeverityLow},
		{"wrong process", models.SeverityLow},
		{"missing pid", models.SeverityLow},
		{"container pid", models.SeverityLow},
		{"carried ports", models.SeverityLow},
		{"carried stale_libraries", models.SeverityLow},
		{"future ports", models.SeverityLow},
		{"expired ports", models.SeverityLow},
		{"expired stale_libraries", models.SeverityLow},
		{"expired firewall", models.SeverityMedium},
		{"carried firewall", models.SeverityMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := r102ListenerSnapshot(ingest)
			facts := &snap.Facts
			facts.StaleLibraries = []models.StaleLibraryProcess{{
				PID: 100, Comm: "nginx", Service: "nginx.service", DeletedLibs: []string{"/usr/lib/libssl.so.3"}, ListeningPorts: []int{443},
			}}
			opts := AnalyzeOptions{ReferenceNow: now}
			analyze := func() models.Finding {
				result := New(nil).AnalyzeWithOptions(context.Background(), "ws", baseHost(), snap, nil, models.Policy{}, nil, opts)
				return mustRule(t, result.Findings, RuleServiceNeedsRestart)
			}
			previous := analyze()
			assertSeverity(t, previous, models.SeverityHigh)
			switch tc.name {
			case "matching sibling":
				other := facts.Ports[0]
				other.PID, other.Process = 50, "other"
				facts.Ports = append([]models.ListeningSocket{other}, facts.Ports...)
			case "hint alone":
				facts.Ports = nil
			case "wrong pid":
				facts.Ports[0].PID++
			case "wrong process":
				facts.Ports[0].Process = "other"
			case "missing pid":
				facts.Ports[0].PID = 0
			case "container pid":
				facts.Processes = []models.ProcessInfo{{PID: 100, InContainerNS: true, NamespaceObserved: true}}
			case "carried ports", "carried firewall", "carried stale_libraries":
				facts.CollectorReports[strings.TrimPrefix(tc.name, "carried ")].Observation.Detail = models.FormatCarriedInventoryDetail("old", ingest)
			case "future ports":
				facts.CollectorReports["ports"] = lane4aKernelTestReport(now)
			case "expired ports", "expired firewall", "expired stale_libraries":
				facts.CollectorReports[strings.TrimPrefix(tc.name, "expired ")] = lane4aKernelTestReport(now.Add(-16 * time.Minute))
			}
			finding := analyze()
			assertSeverity(t, finding, tc.severity)
			exposed := tc.severity == models.SeverityHigh
			if evidenceBool(finding.Evidence, "public_exposed") != exposed || (finding.Port == 443) != (tc.severity != models.SeverityLow) {
				t.Fatalf("port=%d evidence=%v", finding.Port, finding.Evidence)
			}
			input := GraphHostInput{Host: baseHost(), Snapshot: &snap, Findings: []models.Finding{previous}}
			paths := BuildHostRiskExplanation(input, GraphOptions{Now: now}).AttackPaths
			if len(paths) != 1 || paths[0].Kind != models.AttackPathStaleLibrary {
				t.Fatalf("expected one stale service path: %+v", paths)
			}
			node, ok := graphNodeByKind(paths[0], models.GraphNodeMisconfig)
			if !ok || node.Severity != tc.severity || (graphCountEdges(paths[0], models.GraphEdgeExposes) == 1) != exposed ||
				(graphCountEdges(paths[0], models.GraphEdgeBinds) == 1) != exposed {
				t.Fatalf("incorrect graph attribution: %+v", paths[0])
			}
			for _, entry := range ComputeAttackSurface(input.Host, snap, input.Findings) {
				if containsString(entry.FindingIDs, previous.ID) != (exposed && entry.PID == 100) {
					t.Fatalf("incorrect surface attribution: %+v", entry)
				}
			}
		})
	}
}

func TestR102ReachabilityRequiresModernPackageReport(t *testing.T) {
	now := graphTestNow()
	snap := &models.Snapshot{CreatedAt: now, CollectedAt: now, Facts: loadedSocketFacts(now)}
	snap.Facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
	req := ReachabilityRequest{Snapshot: snap, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: now}
	if d := EvaluateReachability(req); d.State != models.Reachable {
		t.Fatalf("fresh modern inventory: %+v", d)
	}
	rep := lane4aKernelTestReport(now)
	rep.Observation.Detail = models.FormatCarriedInventoryDetail("old", now)
	snap.Facts.CollectorReports["packages"] = rep
	for _, mode := range []string{"carried", "missing"} {
		if mode == "missing" {
			delete(snap.Facts.CollectorReports, "packages")
		}
		d := EvaluateReachability(req)
		if d.State != models.Unknown || d.Coverage != models.ReachabilityCoverageUnavailable || !hasReason(d, reachabilityReasonPackagesUnverified) || len(d.EvidenceHashes) != 0 {
			t.Fatalf("%s packages report: %+v", mode, d)
		}
	}
	snap.Facts.EvidenceSchemaVersion = 0
	if d := EvaluateReachability(req); d.State != models.Reachable {
		t.Fatalf("legacy inventory: %+v", d)
	}
}

func TestR102RPMIdentityIsCaseSensitiveWithoutManager(t *testing.T) {
	now := graphTestNow()
	for _, eco := range []string{"Oracle Linux:9", "ol", "oracle-linux", "Fedora:42", "Red Hat:9", "centos-stream", "Rocky Linux", "AlmaLinux", "amazon-linux", "sles-sap", "opensuse-leap"} {
		t.Run(eco, func(t *testing.T) {
			facts := loadedSocketFacts(now)
			facts.Packages[0].Ecosystem = eco
			snap := &models.Snapshot{CreatedAt: now, Facts: facts}
			for _, name := range []string{"openssl", "OpenSSL"} {
				want := name == "openssl"
				q := triageQuery{targets: []packageTarget{{name: name, ranges: []versionRange{{fixed: "4.0"}}}}}
				_, ok, _ := q.matchTargetForPackage(facts.Packages[0], &facts.Host)
				d := EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: name, Now: now})
				if ok != want || (d.State == models.Reachable) != want {
					t.Fatalf("%s triage match=%v reachability=%+v", name, ok, d)
				}
			}
		})
	}
}

func TestR103HostIdentityCannotResolveCVE(t *testing.T) {
	ingest := graphTestNow()
	now := ingest.Add(7 * time.Minute)
	bundle := &OfflineBundle{GeneratedAt: ingest, Advisories: []models.TriageAdvisory{{
		ID: "DSA-103", Aliases: []string{"CVE-2026-10301"}, Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	analyze := func(facts models.SnapshotFacts) AnalysisResult {
		return New(bundle).AnalyzeWithOptions(context.Background(), "ws", baseHost(), models.Snapshot{ID: "s", CreatedAt: ingest, CollectedAt: ingest, Facts: facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now})
	}
	for _, mode := range []string{"fresh", "expired", "missing", "carried", "future", "self qualified", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			facts := lane4aMasqueradeFacts(ingest)
			facts.Host.Distro, facts.Host.DistroVersion = "debian", "12"
			facts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"}}
			facts.CollectorReports["host"] = lane4aKernelTestReport(ingest)
			prev := mustRule(t, analyze(facts).Findings, RuleCVEPackage)
			if evidenceBool(prev.Evidence, "evidence_unverified") {
				t.Fatalf("fresh finding unverified: %+v", prev)
			}
			switch mode {
			case "expired":
				facts.CollectorReports["host"] = lane4aKernelTestReport(ingest.Add(-10 * time.Minute))
			case "missing", "self qualified", "legacy":
				delete(facts.CollectorReports, "host")
				if mode == "legacy" {
					delete(prev.Evidence, "host_identity_inferred")
					delete(prev.Evidence, "osv_ecosystem")
					prev.Evidence["ecosystem"] = "Debian"
				}
			case "future":
				facts.CollectorReports["host"] = lane4aKernelTestReport(now)
			case "carried":
				facts.CollectorReports["host"].Observation.Detail = models.FormatCarriedInventoryDetail("old", ingest)
			}
			if mode == "self qualified" {
				facts.Packages[0].Ecosystem = "Debian:12"
			}
			got := mustRule(t, analyze(facts).Findings, RuleCVEPackage)
			unverified := mode != "fresh" && mode != "self qualified"
			if evidenceBool(got.Evidence, "evidence_unverified") != unverified {
				t.Fatalf("incorrect authority: %+v", got)
			}
			facts.Host.DistroVersion = "11"
			if mode == "self qualified" {
				facts.Packages[0].Ecosystem = "Debian:11"
			}
			next := analyze(facts)
			opts := CarryForwardOptions{Host: baseHost(), ReferenceNow: now, IngestReferenceNow: ingest, CheckFreshness: true, OSVEvaluated: true}
			if mode == "legacy" {
				opts.SnapshotPackages = map[string][]models.PackageInfo{prev.SnapshotID: facts.Packages}
				opts.SnapshotDistroVersions = map[string]string{prev.SnapshotID: "12"}
			}
			CarryForwardUnverifiedFindingsWithOptions(&next, facts, map[string]models.Finding{prev.Fingerprint: prev}, opts)
			if !unverified {
				assertNoRule(t, next.Findings, RuleCVEPackage)
				return
			}
			carried := mustRule(t, next.Findings, RuleCVEPackage)
			if carried.Fingerprint != prev.Fingerprint || !evidenceBool(carried.Evidence, "evidence_unverified") {
				t.Fatalf("lost prior identity: %+v", carried)
			}
		})
	}
}

func TestR103NestedKernelEvidenceAtBothClocks(t *testing.T) {
	ingest := graphTestNow()
	now := ingest.Add(7 * time.Minute)
	for _, observed := range []time.Time{ingest, now, ingest.Add(-10 * time.Minute)} {
		facts := lane4aKernelTestFacts(ingest, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		})
		facts.Host.KernelObservation.ObservedAt = &observed
		rec := &recordingOSV{vulns: map[string][]Vulnerability{"linux@6.1.119-1": {{ID: "CVE-2026-10302", Severity: models.SeverityHigh, Fixed: "6.1.120-1"}}}}
		res := New(rec).AnalyzeWithOptions(context.Background(), "ws", baseHost(), models.Snapshot{CreatedAt: ingest, Facts: facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now})
		if observed.Equal(ingest) {
			mustRule(t, res.Findings, RuleCVEPackage)
			mustRule(t, res.Findings, RuleKernelRebootRequired)
		} else {
			assertNoRule(t, res.Findings, RuleCVEPackage)
			assertNoRule(t, res.Findings, RuleKernelRebootRequired)
			if res.KernelQuerySucceeded {
				t.Fatal("unverified running kernel marked evaluated")
			}
		}
	}
}

func TestR103LoadedArchitectureAliases(t *testing.T) {
	now := graphTestNow()
	for _, arch := range []string{"x86_64", "x64", "x86-64"} {
		facts := loadedSocketFacts(now)
		facts.LoadedLibraries[0].Architecture = arch
		snap := &models.Snapshot{CreatedAt: now, Facts: facts}
		d := EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: now})
		sockets, _, _, _, loaded := verifiedLoadedLibrarySockets(snap, facts, newFirewallIndex(facts.Firewall), nil, now, "openssl", "3.0.13", arch)
		if d.State != models.Reachable || !loaded || len(sockets) != 1 || sockets[0].PID != 100 {
			t.Errorf("%s: %+v exposed=%+v loaded=%v", arch, d, sockets, loaded)
		}
	}
}

func TestR103StaleFindingRequiresCurrentOwner(t *testing.T) {
	now := time.Now().UTC()
	snap := r102ListenerSnapshot(now)
	proc := models.StaleLibraryProcess{PID: 100, Comm: "nginx", Service: "nginx.service", DeletedLibs: []string{"/usr/lib/libssl.so.3"}}
	snap.Facts.StaleLibraries = []models.StaleLibraryProcess{proc}
	result := New(nil).AnalyzeWithOptions(context.Background(), "ws", baseHost(), snap, nil, models.Policy{}, nil, AnalyzeOptions{ReferenceNow: now})
	prior := mustRule(t, result.Findings, RuleServiceNeedsRestart)
	snap.ID = "async"
	for _, mode := range []string{"current", "missing", "other", "different pid", "reused pid", "no deleted library", "partial"} {
		t.Run(mode, func(t *testing.T) {
			cur := snap
			cur.Facts.CollectorReports = maps.Clone(snap.Facts.CollectorReports)
			cur.Facts.StaleLibraries = []models.StaleLibraryProcess{proc}
			p := &cur.Facts.StaleLibraries[0]
			switch mode {
			case "missing":
				cur.Facts.StaleLibraries = nil
			case "other":
				p.Service, p.Comm, p.PID = "other.service", "other", 200
			case "different pid":
				p.PID = 200
			case "reused pid":
				p.Service = "other.service"
			case "no deleted library":
				p.DeletedLibs = nil
			case "partial":
				rep := lane4aKernelTestReport(now)
				rep.Status, rep.Authoritative = models.CollectorStatusPartial, false
				cur.Facts.CollectorReports["stale_libraries"] = rep
			}
			input := GraphHostInput{Host: baseHost(), Snapshot: &cur, Findings: []models.Finding{prior}}
			paths := BuildHostRiskExplanation(input, GraphOptions{Now: now}).AttackPaths
			surface := ComputeAttackSurface(input.Host, cur, input.Findings)
			exposed := mode == "current"
			if len(paths) != 1 || (graphCountEdges(paths[0], models.GraphEdgeExposes) == 1) != exposed || (graphCountEdges(paths[0], models.GraphEdgeBinds) == 1) != exposed || len(surface) != 1 || containsString(surface[0].FindingIDs, prior.ID) != exposed {
				t.Fatalf("surface=%+v paths=%+v", surface, paths)
			}
		})
	}
}

func TestR104PrunedLegacyHostEvidence(t *testing.T) {
	ingest := graphTestNow()
	now := ingest.Add(7 * time.Minute)
	host := baseHost()
	fp := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "debian")
	legacy := models.Finding{HostID: host.ID, SnapshotID: "pruned", RuleID: RuleCVEPackage, Category: models.CategoryCVE, Fingerprint: fp, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-10402"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian", "evidence_snapshot_id": "pruned"}}
	for _, mode := range []string{"missing", "partial", "carried", "expired", "future", "fresh", "self qualified", "removed"} {
		t.Run(mode, func(t *testing.T) {
			facts := lane4aMasqueradeFacts(ingest)
			facts.Host.Distro, facts.Host.DistroVersion = "debian", "11"
			facts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"}}
			switch mode {
			case "missing", "self qualified", "removed":
				delete(facts.CollectorReports, "host")
				if mode == "self qualified" {
					facts.Packages[0].Ecosystem = "Debian:11"
				} else if mode == "removed" {
					facts.Packages = nil
				}
			case "partial":
				rep := lane4aKernelTestReport(ingest)
				rep.Status, rep.Authoritative = models.CollectorStatusPartial, false
				facts.CollectorReports["host"] = rep
			case "carried":
				facts.CollectorReports["host"].Observation.Detail = models.FormatCarriedInventoryDetail("old", ingest)
			case "expired":
				facts.CollectorReports["host"] = lane4aKernelTestReport(ingest.Add(-10 * time.Minute))
			case "future":
				facts.CollectorReports["host"] = lane4aKernelTestReport(now)
			}
			osv := &recordingOSV{}
			snap := models.Snapshot{ID: "current", CreatedAt: ingest, Facts: facts}
			res := New(osv).AnalyzeWithOptions(context.Background(), "ws", host, snap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now})
			if mode != "removed" && (!res.OSVEvaluated || res.OSVFailed || len(osv.packages) != 1) {
				t.Fatalf("expected successful empty lookup, packages=%+v", osv.packages)
			}
			CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{fp: legacy}, CarryForwardOptions{Host: host, ReferenceNow: now, IngestReferenceNow: ingest, CheckFreshness: true, OSVEvaluated: res.OSVEvaluated})
			if mode == "fresh" || mode == "self qualified" || mode == "removed" {
				assertNoRule(t, res.Findings, RuleCVEPackage)
				return
			}
			got := mustRule(t, res.Findings, RuleCVEPackage)
			if got.Fingerprint != fp || !evidenceBool(got.Evidence, "evidence_unverified") || got.Status != models.FindingStatusOpen {
				t.Fatalf("legacy finding lost: %+v", got)
			}
		})
	}
}

func TestR104DefaultKernelObservationClock(t *testing.T) {
	now := time.Now().UTC()
	ingest := now.Add(-7 * time.Minute)
	for _, mode := range []string{"Analyze", "ingest only", "explicit"} {
		t.Run(mode, func(t *testing.T) {
			for _, observed := range []time.Time{ingest, now, ingest.Add(-10 * time.Minute)} {
				facts := lane4aKernelTestFacts(ingest, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
					lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
					lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
				})
				facts.Host.KernelObservation.ObservedAt = &observed
				snap := models.Snapshot{CreatedAt: ingest, Facts: facts}
				a := New(&recordingOSV{vulns: map[string][]Vulnerability{"linux@6.1.119-1": {{ID: "CVE-2026-10403", Severity: models.SeverityHigh, Fixed: "6.1.120-1"}}}})
				var res AnalysisResult
				if mode == "Analyze" {
					res = a.Analyze(context.Background(), "ws", baseHost(), snap, nil, models.Policy{EnableOSV: true}, nil)
				} else {
					opts := AnalyzeOptions{IngestReferenceNow: ingest}
					if mode == "explicit" {
						opts.ReferenceNow = now
					}
					res = a.AnalyzeWithOptions(context.Background(), "ws", baseHost(), snap, nil, models.Policy{EnableOSV: true}, nil, opts)
				}
				if res.KernelQuerySucceeded != observed.Equal(ingest) {
					t.Errorf("observation %v, kernel success=%t", observed, res.KernelQuerySucceeded)
				}
				for _, rule := range []string{RuleCVEPackage, RuleKernelRebootRequired} {
					if observed.Equal(ingest) {
						mustRule(t, res.Findings, rule)
					} else {
						assertNoRule(t, res.Findings, rule)
					}
				}
			}
		})
	}
}

func TestR104OSVOutcomeArchitectureAliases(t *testing.T) {
	now := graphTestNow()
	for _, arch := range []string{"amd64", "x64", "x86-64", "x86_64", "aarch64"} {
		for _, eco := range []string{"Rocky Linux:9", ""} {
			t.Run(arch+"/"+eco, func(t *testing.T) {
				facts := lane4aMasqueradeFacts(now)
				facts.Host.Distro, facts.Host.DistroVersion = "rocky", "9"
				facts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Rocky Linux:9", Manager: "rpm"}}
				reporter := &r73StubBatchReporter{report: OSVBatchReport{PerPackage: []OSVPackageAdvisoryOutcome{{
					Name: "widget", Version: "1.0-1", Arch: arch, Ecosystem: eco, Vulns: []Vulnerability{{ID: "CVE-2026-10405", Severity: models.SeverityHigh, Fixed: "2.0-1"}},
				}}}}
				res := New(reporter).AnalyzeWithOptions(context.Background(), "ws", baseHost(), models.Snapshot{CreatedAt: now, Facts: facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now})
				if res.OSVFailed != (arch == "aarch64") {
					t.Fatalf("unexpected OSVFailed=%t, rules=%v", res.OSVFailed, ruleIDs(res.Findings))
				}
				if arch == "aarch64" {
					assertNoRule(t, res.Findings, RuleCVEPackage)
					return
				}
				f := mustRule(t, res.Findings, RuleCVEPackage)
				if !containsString(f.CVEIDs, "CVE-2026-10405") || f.Evidence["arch"] != "x86_64" {
					t.Fatalf("unexpected package evidence: %+v", f)
				}
			})
		}
	}
}

func TestR104StaleSiblingSocketOwner(t *testing.T) {
	now := time.Now().UTC()
	for _, process := range []string{"frontend", "worker"} {
		t.Run(process, func(t *testing.T) {
			snap := r102ListenerSnapshot(now)
			snap.Facts.Ports[0].Process = process
			snap.Facts.StaleLibraries = []models.StaleLibraryProcess{
				{Service: "suite.service", Comm: "worker", PID: 100, DeletedLibs: []string{"/usr/lib/libssl.so.3"}},
				{Service: "suite.service", Comm: "frontend", PID: 50, DeletedLibs: []string{"/usr/lib/libssl.so.3"}},
			}
			res := New(nil).Analyze(context.Background(), "ws", baseHost(), snap, nil, models.Policy{}, nil)
			f := mustRule(t, res.Findings, RuleServiceNeedsRestart)
			want := process == "worker"
			severity, port := models.SeverityLow, 0
			if want {
				severity, port = models.SeverityHigh, 443
			}
			if f.Severity != severity || f.Port != port || evidenceBool(f.Evidence, "public_exposed") != want {
				t.Errorf("incorrect stale finding: %+v", f)
			}
			input := GraphHostInput{Host: baseHost(), Snapshot: &snap, Findings: []models.Finding{f}}
			paths := BuildHostRiskExplanation(input, GraphOptions{Now: now}).AttackPaths
			surface := ComputeAttackSurface(input.Host, snap, input.Findings)
			if len(paths) != 1 || (graphCountEdges(paths[0], models.GraphEdgeExposes) == 1) != want || (graphCountEdges(paths[0], models.GraphEdgeBinds) == 1) != want || len(surface) != 1 || containsString(surface[0].FindingIDs, f.ID) != want {
				t.Fatalf("graph and surface disagree with ownership, paths=%+v surface=%+v", paths, surface)
			}
		})
	}
}

func TestPR88AtSignCollisionAndBlankEcoMatcherIsolation(t *testing.T) {
	now := graphTestNow()
	policy := models.DefaultPolicy("ws")
	policy.EnableOSV = true

	// 1. Package names/versions containing '@' that collide on name@version must still fail closed.
	p1 := models.PackageInfo{Name: "lib@edge", Version: "1", Arch: "amd64", Ecosystem: "Linux"}
	p2 := models.PackageInfo{Name: "lib", Version: "edge@1", Arch: "arm64", Ecosystem: "Linux"}
	if !HasPackageKeyTupleCollision([]models.PackageInfo{p1, p2}) {
		t.Fatal("expected tuple collision for lib@edge/1 vs lib/edge@1")
	}
	facts1 := lane4aMasqueradeFacts(now)
	facts1.Packages = []models.PackageInfo{p1, p2}
	snap1 := models.Snapshot{ID: "s-at-1", HostID: "h1", CreatedAt: now, CollectedAt: now, Facts: facts1}
	rep1 := &r73StubBatchReporter{
		report: OSVBatchReport{
			PackageKeyCollision: HasPackageKeyTupleCollision(facts1.Packages),
			PerPackage: []OSVPackageAdvisoryOutcome{{
				Name: "lib@edge", Version: "1", Arch: "amd64", Ecosystem: "Linux",
			}},
		},
	}
	res1 := New(rep1).AnalyzeWithOptions(context.Background(), "ws", baseHost(), snap1, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
	if !res1.OSVFailed || len(res1.IncompleteOSVPackages) == 0 {
		t.Fatalf("expected OSVFailed with incomplete entries for uncovered @-colliding tuple, got failed=%t incomplete=%v", res1.OSVFailed, res1.IncompleteOSVPackages)
	}

	// 2. Reversing inventory order for colliding '@' packages must stay order-independent and fail closed.
	a1 := models.PackageInfo{Name: "lib@edge", Version: "1", Arch: "arm64", Ecosystem: "Linux"}
	a2 := models.PackageInfo{Name: "lib", Version: "edge@1", Arch: "arm64", Ecosystem: "Linux"}
	for name, pkgs := range map[string][]models.PackageInfo{
		"forward": {a1, a2},
		"reverse": {a2, a1},
	} {
		t.Run(name, func(t *testing.T) {
			snap := snap1
			snap.Facts.Packages = pkgs
			rep := &r73StubBatchReporter{
				out: map[string][]Vulnerability{
					"lib@edge@1": {{ID: "CVE-2026-8801", Severity: models.SeverityHigh}},
				},
				report: OSVBatchReport{
					PerPackage: []OSVPackageAdvisoryOutcome{{
						Name: "lib", Version: "edge@1", Arch: "arm64", Ecosystem: "Linux",
					}},
				},
			}
			res := New(rep).AnalyzeWithOptions(context.Background(), "ws", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
			if !res.OSVFailed {
				t.Fatalf("%s: expected OSVFailed=true on residual @-colliding coarse advisory, got findings=%+v", name, res.Findings)
			}
			for _, f := range res.Findings {
				if f.RuleID == RuleCVEPackage {
					t.Fatalf("%s: unexpected CVE finding emitted on colliding residual advisory: %+v", name, f)
				}
			}
		})
	}

	// 3. BlankEcosystemMatcher.Match must not alias or mutate caller inventory.
	cands := []models.PackageInfo{{Name: "demo", Version: "1", Arch: "amd64", Ecosystem: "Linux"}}
	matcher := NewBlankEcosystemMatcher(cands, nil, baseHost(), snap1.Facts)
	got := matcher.Match("demo", "1", "amd64")
	if len(got) != 1 || got[0].Name != "demo" {
		t.Fatalf("initial match = %+v, want demo", got)
	}
	got[0].Name = "changed"
	cands[0].Name = "other"
	if again := matcher.Match("demo", "1", "amd64"); len(again) != 1 || again[0].Name != "demo" {
		t.Fatalf("subsequent match corrupted by caller mutation: %+v", again)
	}
	if NormalizeOSVEcosystem("linux") != "linux" {
		t.Fatalf("NormalizeOSVEcosystem(linux) = %q, want linux", NormalizeOSVEcosystem("linux"))
	}
}
