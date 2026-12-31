package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestOSVRegressR69ToR78(t *testing.T) {
	t.Parallel()
	// (a) GetAdvisory starts D first, package A joins and cancels, B evicts A at cap 1, D completes -> must not cache stale CRITICAL.
	pkgA := models.PackageInfo{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	pkgB := models.PackageInfo{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	d1Started := make(chan struct{})
	releaseD1 := make(chan struct{})
	var failRef atomic.Bool
	var dHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if len(req.Queries) == 1 && req.Queries[0].Package.Name == "pkg-a" && failRef.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				switch q.Package.Name {
				case "pkg-a":
					results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-FIRST-D"}}}
				case "pkg-mal":
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "OSV-MAL-EV", "summary": "bad events",
						"affected": []map[string]any{{
							"package": map[string]any{"name": "pkg-mal", "ecosystem": "Ubuntu:24.04"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "2"}, {}}}},
						}},
					}}}
				default:
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "OSV-FIRST-B", "summary": "inline b",
						"database_specific": map[string]any{"severity": "LOW"},
					}}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		if r.URL.Path == "/v1/vulns/OSV-FIRST-D" {
			if dHits.Add(1) == 1 {
				close(d1Started)
				<-releaseD1
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-FIRST-D", "summary": "stale critical",
					"database_specific": map[string]any{"severity": "CRITICAL"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "OSV-FIRST-D", "summary": "fresh low",
				"database_specific": map[string]any{"severity": "LOW"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	var releaseD1Once sync.Once
	unlockD1 := func() { releaseD1Once.Do(func() { close(releaseD1) }) }
	defer unlockD1()
	client := NewOSVClient(srv.URL, srv.Client())
	client.maxCacheEntries = 1
	advDone := make(chan struct{})
	go func() {
		_, _ = client.GetAdvisory(context.Background(), "OSV-FIRST-D")
		close(advDone)
	}()
	select {
	case <-d1Started:
	case <-advDone:
		t.Fatal("GetAdvisory finished before blocking on detail fetch")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for GetAdvisory detail fetch start")
	}
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	aDone := make(chan struct{})
	go func() {
		_, _, _ = client.QueryBatchReport(ctxA, []models.PackageInfo{pkgA})
		close(aDone)
	}()
	pkgAKey := osvCacheKey("Ubuntu:24.04", pkgA)
	attachDeadline := time.Now().Add(2 * time.Second)
	attachTicker := time.NewTicker(time.Millisecond)
	attached := false
	for time.Now().Before(attachDeadline) {
		client.mu.Lock()
		if client.activePkgVulnIDs[pkgAKey]["OSV-FIRST-D"] >= 2 {
			attached = true
		}
		client.mu.Unlock()
		if attached {
			break
		}
		<-attachTicker.C
	}
	attachTicker.Stop()
	if !attached {
		t.Fatal("timed out waiting for pkg-a to attach guard to shared detail flight")
	}
	cancelA()
	select {
	case <-aDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for canceled pkg-a query to exit")
	}
	if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgB}); err != nil {
		t.Fatalf("evict A with B: %v", err)
	}
	unlockD1()
	select {
	case <-advDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for GetAdvisory flight to finish")
	}
	failRef.Store(true)
	_, _, _ = client.RefreshBatchReport(context.Background(), []models.PackageInfo{pkgA})
	failRef.Store(false)
	freshAdv, err := client.GetAdvisory(context.Background(), "OSV-FIRST-D")
	if err != nil || freshAdv.Severity != models.SeverityLow {
		t.Fatalf("GetAdvisory-first joined flight cached stale CRITICAL: got=%+v err=%v", freshAdv, err)
	}

	// (b) Malformed event object in events:[{"introduced":"2"},{}] must fail validation and report incomplete.
	pkgMal := models.PackageInfo{Name: "pkg-mal", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	_, malRep, _ := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgMal})
	if !malRep.Incomplete() || !malRep.DetailFetchFailed {
		t.Fatalf("malformed range event report = %+v, want DetailFetchFailed and Incomplete", malRep)
	}
	if osvDetailPayloadValid("OSV-BAD-VER", osvVuln{
		ID: "OSV-BAD-VER", Affected: []osvAffected{{Versions: []string{"1.0", ""}}},
	}) {
		t.Fatal("osvDetailPayloadValid must reject empty version entry")
	}
	// R69 #4 & #5: mutually exclusive event fields and missing introduced must fail; valid limit events must succeed without inventing fixed versions.
	if osvDetailPayloadValid("OSV-MUTEX-EV", osvVuln{
		ID: "OSV-MUTEX-EV",
		Affected: []osvAffected{{
			Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "2", Fixed: "3"}}}},
		}},
	}) {
		t.Fatal("osvDetailPayloadValid must reject mutually exclusive event fields")
	}
	if osvDetailPayloadValid("OSV-NO-INTRO", osvVuln{
		ID: "OSV-NO-INTRO",
		Affected: []osvAffected{{
			Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Fixed: "3"}}}},
		}},
	}) {
		t.Fatal("osvDetailPayloadValid must reject range without introduced event")
	}
	if osvDetailPayloadValid("OSV-MIXED-CLOSE", osvVuln{
		ID: "OSV-MIXED-CLOSE",
		Affected: []osvAffected{{
			Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1"}, {Fixed: "2"}, {LastAffected: "3"}}}},
		}},
	}) {
		t.Fatal("osvDetailPayloadValid must reject range mixing fixed and last_affected")
	}
	limitVuln := osvVuln{
		ID: "OSV-LIMIT-OK",
		Affected: []osvAffected{{
			Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1.0"}, {Limit: "2.0"}}}},
		}},
	}
	if !osvDetailPayloadValid("OSV-LIMIT-OK", limitVuln) {
		t.Fatal("osvDetailPayloadValid must accept valid OSV limit event")
	}
	if ok, fixed := affectedMatchesVersion(limitVuln.Affected[0], "1.5"); !ok || fixed != "" {
		t.Fatalf("limit range v1.5 match = (%v, %q), want (true, empty fixed)", ok, fixed)
	}
	if ok, _ := affectedMatchesVersion(limitVuln.Affected[0], "2.0"); ok {
		t.Fatal("limit range v2.0 must not match at or above exclusive limit")
	}
	if fixed := osvFixedVersions(limitVuln.Affected); len(fixed) != 0 {
		t.Fatalf("osvFixedVersions for limit-only range = %+v, want empty", fixed)
	}
	// R70 #6: advisoryFromOSVVuln + triage evaluateVersionRanges must preserve exclusive limit without inventing fixed.
	limitAdv := advisoryFromOSVVuln(limitVuln, "")
	if len(limitAdv.AffectedPackages) != 1 || limitAdv.AffectedPackages[0].Limit != "2.0" || limitAdv.AffectedPackages[0].Fixed != "" {
		t.Fatalf("advisoryFromOSVVuln limit affected = %+v, want Limit=2.0 Fixed=''", limitAdv.AffectedPackages)
	}
	limitTriageRanges := []versionRange{{
		introduced: limitAdv.AffectedPackages[0].Introduced,
		fixed:      limitAdv.AffectedPackages[0].Fixed,
		limit:      limitAdv.AffectedPackages[0].Limit,
	}}
	if st, fixed, _ := evaluateVersionRanges(limitTriageRanges, "2.0"); st != versionNotAffected || fixed != "" {
		t.Fatalf("triage evaluateVersionRanges(limit=2.0, installed=2.0) = (%v, %q), want (not_affected, empty)", st, fixed)
	}
	if st, fixed, _ := evaluateVersionRanges(limitTriageRanges, "1.5"); st != versionAffected || fixed != "" {
		t.Fatalf("triage evaluateVersionRanges(limit=2.0, installed=1.5) = (%v, %q), want (affected, empty)", st, fixed)
	}
	// R71 #6: evaluateVersionRanges must evaluate matching intervals before explicit-version fallback so fix '4' survives.
	multiRangeWithVer := []versionRange{
		{introduced: "1", fixed: "2", versions: []string{"3.5"}},
		{introduced: "3", fixed: "4", versions: []string{"3.5"}},
	}
	if st, fixed, _ := evaluateVersionRanges(multiRangeWithVer, "3.5"); st != versionAffected || fixed != "4" {
		t.Fatalf("evaluateVersionRanges([1,2)+[3,4) with versions=['3.5'], installed=3.5) = (%v, %q), want (affected, '4')", st, fixed)
	}
	// R72 #2, #3, #4: standalone IncompleteKeys is incomplete; explicit versions are case-sensitive; candidate fixes validate against affected union.
	if !(OSVBatchReport{OSVEvaluated: true, IncompleteKeys: map[string]bool{"ubuntu:24.04|pkg|1.0": true}}).Incomplete() {
		t.Fatal("OSVBatchReport.Incomplete must return true when IncompleteKeys is non-empty")
	}
	caseVerAff := osvAffected{
		Package:  osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
		Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "2"}, {Fixed: "3"}}}},
		Versions: []string{"1.0+A"},
	}
	if ok, _ := affectedMatchesVersion(caseVerAff, "1.0+a"); ok {
		t.Fatal("explicit version match must be case-sensitive (1.0+A must not match 1.0+a)")
	}
	if ok, _ := affectedMatchesVersion(caseVerAff, "1.0+A"); !ok {
		t.Fatal("explicit version match must accept exact case 1.0+A")
	}
	overlapAff := osvAffected{
		Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
		Ranges: []osvRange{
			{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1"}, {Fixed: "5"}}},
			{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "2"}, {Fixed: "3"}}},
		},
	}
	if ok, fixed := affectedMatchesVersion(overlapAff, "2.5"); !ok || fixed != "5" {
		t.Fatalf("overlapping ranges [1,5)+[2,3) live match(2.5) = (%v, %q), want (true, '5')", ok, fixed)
	}
	overlapTriage := []versionRange{{introduced: "1", fixed: "5"}, {introduced: "2", fixed: "3"}}
	if st, fixed, _ := evaluateVersionRanges(overlapTriage, "2.5"); st != versionAffected || fixed != "5" {
		t.Fatalf("overlapping ranges [1,5)+[2,3) triage(2.5) = (%v, %q), want (affected, '5')", st, fixed)
	}

	// R73 #2: Case-variant duplicate IDs [1,inf) + [1,3) for installed v2 must produce Fixed='' in both OSV and OfflineBundle.
	dupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{
				{
					"id": "ghsa-dup-case", "summary": "open range",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}}}},
					}},
				},
				{
					"id": "GHSA-DUP-CASE", "summary": "fixed at 3",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}, {"fixed": "3"}}}},
					}},
				},
			},
		}}})
	}))
	defer dupSrv.Close()
	dupClient := NewOSVClient(dupSrv.URL, dupSrv.Client())
	dupPkg := models.PackageInfo{Name: "dupfix", Version: "2", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	dupOut, dupRep, dupErr := dupClient.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
	if dupErr != nil || dupRep.Incomplete() || len(dupOut["dupfix@2"]) != 1 || dupOut["dupfix@2"][0].Fixed != "" {
		t.Fatalf("OSV case-variant duplicate IDs [1,inf)+[1,3) = out:%+v rep:%+v err:%v, want Fixed=''", dupOut, dupRep, dupErr)
	}
	nowHyb := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	rawDupBundle, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "ghsa-dup-case", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1"}}},
			{ID: "GHSA-DUP-CASE", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1", Fixed: "3"}}},
		},
	})
	if err != nil {
		t.Fatalf("marshal dup bundle: %v", err)
	}
	dupBundle, err := ParseOfflineBundle(rawDupBundle)
	if err != nil {
		t.Fatalf("ParseOfflineBundle dup case: %v", err)
	}
	bDupOut, _, _, bDupErr := dupBundle.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
	if bDupErr != nil || len(bDupOut["dupfix@2"]) != 1 || bDupOut["dupfix@2"][0].Fixed != "" {
		t.Fatalf("Bundle case-variant duplicate IDs [1,inf)+[1,3) = out:%+v err:%v, want Fixed=''", bDupOut, bDupErr)
	}

	// R73 #3: Reporter with colliding foo@1 PerPackage + coarse-only bar@1 must emit findings for both foo and bar.
	hybridRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"foo@1": {{ID: "USN-FOO", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7360"}}},
			"bar@1": {{ID: "USN-BAR", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7361"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated:        true,
			PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-FOO", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7360"}}}},
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
			},
		},
	}
	hybEngine := New(hybridRep)
	hybSnap := models.Snapshot{
		ID: "snap-hyb", CreatedAt: nowHyb,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "hyb-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
				{Name: "bar", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			},
		},
	}
	hybRes := hybEngine.AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "hyb-host", Distro: "ubuntu", DistroVersion: "24.04"}, hybSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	foundPkgs := map[string]bool{}
	for _, f := range hybRes.Findings {
		if f.RuleID == RuleCVEPackage {
			if p, _ := f.Evidence["package"].(string); p != "" {
				foundPkgs[p] = true
			}
		}
	}
	if !foundPkgs["foo"] || !foundPkgs["bar"] {
		t.Fatalf("colliding foo@1 PerPackage + coarse bar@1 findings = %+v, want both foo and bar", foundPkgs)
	}

	// R74 #1: With PackageKeyCollision=true, detailed running-kernel binary outcome must not mask uncovered coarse linux source advisory.
	kCollPkgs := []models.PackageInfo{
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
	}
	kCollRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"linux-image-6.1.0-27-amd64@6.1.119-1": {{ID: "DSA-KBIN-R74", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7401"}}},
			"linux@6.1.119-1":                      {{ID: "DSA-KSRC-R74", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7402"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated:        true,
			PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-KBIN-R74", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7401"}}}},
			},
		},
	}
	kCollSnap := models.Snapshot{
		ID: "snap-kcoll", CreatedAt: nowHyb,
		Facts: lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", kCollPkgs),
	}
	kCollRes := New(kCollRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "kcoll-host", Distro: "debian", DistroVersion: "12"}, kCollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var gotKernelCVEs []string
	for _, f := range kCollRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			gotKernelCVEs = append(gotKernelCVEs, f.CVEIDs...)
		}
	}
	if !slices.Contains(gotKernelCVEs, "CVE-2026-7401") || !slices.Contains(gotKernelCVEs, "CVE-2026-7402") {
		t.Fatalf("running-kernel binary PerPackage + coarse linux source CVEs = %+v, want both CVE-2026-7401 and CVE-2026-7402", gotKernelCVEs)
	}

	// R74 #2: Hybrid bundle [1,inf) + live OSV [1,3) for case-variant duplicate ID must keep Fixed='' in both out and PerPackage.
	hybFixedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "GHSA-SPLIT-R74", "summary": "osv fixed 3",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}, {"fixed": "3"}}}},
				}},
			}},
		}}})
	}))
	defer hybFixedSrv.Close()
	rawSplitBundle, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "ghsa-split-r74", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1"}}},
		},
	})
	if err != nil {
		t.Fatalf("marshal split bundle: %v", err)
	}
	splitBundle, err := ParseOfflineBundle(rawSplitBundle)
	if err != nil {
		t.Fatalf("ParseOfflineBundle split: %v", err)
	}
	splitClient := NewOSVClient(hybFixedSrv.URL, hybFixedSrv.Client())
	splitClient.SetOfflineBundle(splitBundle, false)
	splitOut, splitRep, splitErr := splitClient.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
	if splitErr != nil || splitRep.Incomplete() || len(splitOut["dupfix@2"]) != 1 || splitOut["dupfix@2"][0].Fixed != "" {
		t.Fatalf("hybrid split bundle [1,inf)+OSV [1,3) out = %+v rep=%+v err=%v, want Fixed=''", splitOut, splitRep, splitErr)
	}
	if len(splitRep.PerPackage) != 1 || len(splitRep.PerPackage[0].Vulns) != 1 || splitRep.PerPackage[0].Vulns[0].Fixed != "" {
		t.Fatalf("hybrid split bundle [1,inf)+OSV [1,3) PerPackage = %+v, want Fixed=''", splitRep.PerPackage)
	}

	// R74 #3: OfflineBundle.GetAdvisory must aggregate duplicate canonical IDs ([1,inf) + Limit=3) so triage flags v3 as affected.
	rawDupTriage, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "ghsa-triage-dup", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "pkg", Ecosystem: "Ubuntu:24.04", Introduced: "1"}}},
			{ID: "GHSA-TRIAGE-DUP", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "pkg", Ecosystem: "Ubuntu:24.04", Introduced: "1", Limit: "3"}}},
		},
	})
	if err != nil {
		t.Fatalf("marshal dup triage bundle: %v", err)
	}
	dupTriageBundle, err := ParseOfflineBundle(rawDupTriage)
	if err != nil {
		t.Fatalf("ParseOfflineBundle dup triage: %v", err)
	}
	gotTriageAdv, err := dupTriageBundle.GetAdvisory(context.Background(), "GHSA-TRIAGE-DUP")
	if err != nil || len(gotTriageAdv.AffectedPackages) != 2 {
		t.Fatalf("GetAdvisory duplicate canonical ID = (%+v, %v), want 2 AffectedPackages", gotTriageAdv, err)
	}
	tq := newTriageQuery(models.TriageRequest{Package: "pkg"}, gotTriageAdv)
	if len(tq.targets) != 1 {
		t.Fatalf("triage targets = %+v, want 1", tq.targets)
	}
	if st, _, _ := evaluateVersionRanges(tq.targets[0].ranges, "3"); st != versionAffected {
		t.Fatalf("triage duplicate bundle advisory v3 status = %v, want affected", st)
	}
	// R70 #4 & #5: BeforeLimits accepts any greater limit (* = infinity) and combines explicit versions with OR.
	multiLim := osvAffected{
		Package:  osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
		Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1"}, {Limit: "2"}, {Limit: "4"}}}},
		Versions: []string{"5"},
	}
	if ok, _ := affectedMatchesVersion(multiLim, "3"); !ok {
		t.Fatal("BeforeLimits introduced=1,limit=2,limit=4 must match version 3")
	}
	if ok, _ := affectedMatchesVersion(multiLim, "4"); ok {
		t.Fatal("BeforeLimits introduced=1,limit=2,limit=4 must not match version 4")
	}
	if ok, _ := affectedMatchesVersion(multiLim, "5"); !ok {
		t.Fatal("explicit versions=['5'] must match via OR even when outside range limits")
	}
	starLim := osvAffected{
		Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
		Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1"}, {Limit: "2"}, {Limit: "*"}}}},
	}
	if ok, _ := affectedMatchesVersion(starLim, "9"); !ok {
		t.Fatal("BeforeLimits with wildcard '*' must treat '*' as infinity")
	}
	gitLimitVuln := osvVuln{
		ID: "OSV-GIT-LIMIT",
		Affected: []osvAffected{{
			Package:  osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:   []osvRange{{Type: "GIT", Events: []osvEvent{{Introduced: "deadbeef"}, {Limit: "*"}}}},
			Versions: []string{"1.0"},
		}},
	}
	if !osvDetailPayloadValid("OSV-GIT-LIMIT", gitLimitVuln) {
		t.Fatal("osvDetailPayloadValid must accept GIT range with limit event and explicit versions")
	}
	if ok, fixed := affectedMatchesVersion(gitLimitVuln.Affected[0], "1.0"); !ok || fixed != "" {
		t.Fatalf("GIT limit range explicit version 1.0 = (%v, %q), want (true, empty)", ok, fixed)
	}

	// R69 #2: Prior widget@1 (raw Ubuntu, osv_ecosystem Ubuntu:22.04) + empty paginated Ubuntu:22.04 widget@2 on 24.04 host must preserve v1.
	now24 := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	up22Facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "u24-hist-eco", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages:              []models.PackageInfo{{Name: "widget", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"}},
		CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(now24)},
	}
	prevW1FP := Fingerprint("u24-hist-eco", RuleCVEPackage, "package", "widget", "ubuntu")
	prevW1 := models.Finding{
		ID: "fnd-w1-u22", HostID: "u24-hist-eco", Fingerprint: prevW1FP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Title: "Vulnerable package: widget 1.0",
		CVEIDs: []string{"CVE-2026-7320"},
		Evidence: map[string]any{
			"package": "widget", "version": "1.0", "ecosystem": "Ubuntu", "osv_ecosystem": "Ubuntu:22.04", "manager": "dpkg",
		},
	}
	upRes := AnalysisResult{
		OSVFailed:             true,
		OSVEvaluated:          true,
		IncompleteOSVPackages: map[string]struct{}{OSVPackageCacheKey(up22Facts.Packages[0]): {}},
	}
	CarryForwardUnverifiedFindingsWithOptions(&upRes, up22Facts, map[string]models.Finding{prevW1FP: prevW1}, CarryForwardOptions{
		Host:         models.Host{ID: "u24-hist-eco"},
		OSVFailed:    true,
		OSVEvaluated: true,
		ReferenceNow: now24,
	})
	if len(upRes.Findings) != 1 || upRes.Findings[0].Fingerprint != prevW1FP {
		t.Fatalf("prior Ubuntu:22.04 widget@1 with incomplete Ubuntu:22.04 widget@2 on 24.04 host = %+v, want preserved v1", upRes.Findings)
	}

	// R70 #1: Pruned Ubuntu finding for p@1 (no osv_ecosystem) must be retained when p@2 has incomplete Ubuntu:22.04 lookup on 24.04 host.
	prunedPrevFP := Fingerprint("u24-hist-eco", RuleCVEPackage, "package", "p", "ubuntu")
	prunedPrev := models.Finding{
		ID: "fnd-p1-pruned", HostID: "u24-hist-eco", SnapshotID: "snap-pruned-old", Fingerprint: prunedPrevFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Title: "Vulnerable package: p 1", CVEIDs: []string{"CVE-2026-7321"},
		Evidence: map[string]any{"package": "p", "version": "1", "ecosystem": "Ubuntu", "manager": "dpkg"},
	}
	prunedFacts := up22Facts
	prunedFacts.Packages = []models.PackageInfo{{Name: "p", Version: "2", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"}}
	prunedRes := AnalysisResult{
		OSVFailed:             true,
		OSVEvaluated:          true,
		IncompleteOSVPackages: map[string]struct{}{OSVPackageCacheKey(prunedFacts.Packages[0]): {}},
	}
	CarryForwardUnverifiedFindingsWithOptions(&prunedRes, prunedFacts, map[string]models.Finding{prunedPrevFP: prunedPrev}, CarryForwardOptions{
		Host:         models.Host{ID: "u24-hist-eco"},
		OSVFailed:    true,
		OSVEvaluated: true,
		ReferenceNow: now24,
	})
	if len(prunedRes.Findings) != 1 || prunedRes.Findings[0].Fingerprint != prunedPrevFP {
		t.Fatalf("pruned Ubuntu p@1 with incomplete Ubuntu:22.04 p@2 on 24.04 host = %+v, want preserved p@1", prunedRes.Findings)
	}

	// R70 #2: Authoritative osv_ecosystem=Ubuntu:22.04 with clean 22.04 lookup must not inherit unrelated failed 24.04 lookup.
	clean22Facts := up22Facts
	clean22Facts.Packages = []models.PackageInfo{
		{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"},
		{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	clean22Res := AnalysisResult{
		OSVFailed:             true,
		OSVEvaluated:          true,
		IncompleteOSVPackages: map[string]struct{}{OSVPackageCacheKey(clean22Facts.Packages[1]): {}},
	}
	CarryForwardUnverifiedFindingsWithOptions(&clean22Res, clean22Facts, map[string]models.Finding{prevW1FP: prevW1}, CarryForwardOptions{
		Host:         models.Host{ID: "u24-hist-eco"},
		OSVFailed:    true,
		OSVEvaluated: true,
		ReferenceNow: now24,
	})
	if len(clean22Res.Findings) != 0 {
		t.Fatalf("clean Ubuntu:22.04 widget@1 inherited unrelated failed Ubuntu:24.04 lookup: %+v", clean22Res.Findings)
	}

	// R71 #1: Pruned Ubuntu p@1 must be retained when p@2 is Ubuntu:22.04 skipped as unevaluated (e.g. linux-meta) on 24.04 host.
	uneval22Res := AnalysisResult{
		OSVEvaluated:           true,
		UnevaluatedOSVPackages: map[string]struct{}{OSVPackageCacheKey(prunedFacts.Packages[0]): {}},
	}
	CarryForwardUnverifiedFindingsWithOptions(&uneval22Res, prunedFacts, map[string]models.Finding{prunedPrevFP: prunedPrev}, CarryForwardOptions{
		Host:         models.Host{ID: "u24-hist-eco"},
		OSVEvaluated: true,
		ReferenceNow: now24,
	})
	if len(uneval22Res.Findings) != 1 || uneval22Res.Findings[0].Fingerprint != prunedPrevFP {
		t.Fatalf("pruned Ubuntu p@1 with unevaluated Ubuntu:22.04 p@2 on 24.04 host = %+v, want preserved p@1", uneval22Res.Findings)
	}

	// R71 #2: Legacy finding without osv_ecosystem but with original 22.04 snapshot inventory must not inherit unrelated failed 24.04 lookup.
	hist22Prev := models.Finding{
		ID: "fnd-w1-hist22", HostID: "u24-hist-eco", SnapshotID: "snap-orig-22", Fingerprint: prevW1FP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Title: "Vulnerable package: widget 1.0", CVEIDs: []string{"CVE-2026-7322"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "Ubuntu", "manager": "dpkg"},
	}
	hist22Res := AnalysisResult{
		OSVFailed:             true,
		OSVEvaluated:          true,
		IncompleteOSVPackages: map[string]struct{}{OSVPackageCacheKey(clean22Facts.Packages[1]): {}},
	}
	CarryForwardUnverifiedFindingsWithOptions(&hist22Res, clean22Facts, map[string]models.Finding{prevW1FP: hist22Prev}, CarryForwardOptions{
		Host:         models.Host{ID: "u24-hist-eco"},
		OSVFailed:    true,
		OSVEvaluated: true,
		ReferenceNow: now24,
		SnapshotPackages: map[string][]models.PackageInfo{
			"snap-orig-22": {{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		},
		SnapshotDistroVersions: map[string]string{"snap-orig-22": "22.04"},
	})
	if len(hist22Res.Findings) != 0 {
		t.Fatalf("historical 22.04 snapshot widget@1 (no osv_ecosystem) inherited unrelated failed 24.04 lookup: %+v", hist22Res.Findings)
	}

	// (c) Delayed inline refresh A must not be falsely superseded by unrelated B and C refreshes at capacity 1.
	aBlocked := make(chan struct{})
	releaseA := make(chan struct{})
	srvSeq := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name == "seq-a" {
				close(aBlocked)
				<-releaseA
			}
			results[i] = map[string]any{"vulns": []map[string]any{{
				"id": "OSV-" + strings.ToUpper(q.Package.Name), "summary": "inline " + q.Package.Name,
				"database_specific": map[string]any{"severity": "HIGH"},
			}}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer srvSeq.Close()
	var releaseAOnce sync.Once
	unlockA := func() { releaseAOnce.Do(func() { close(releaseA) }) }
	defer unlockA()
	cSeq := NewOSVClient(srvSeq.URL, srvSeq.Client())
	cSeq.maxCacheEntries = 1
	var seqARep OSVBatchReport
	var seqAErr error
	seqADone := make(chan struct{})
	go func() {
		_, seqARep, seqAErr = cSeq.RefreshBatchReport(context.Background(), []models.PackageInfo{{Name: "seq-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}})
		close(seqADone)
	}()
	select {
	case <-aBlocked:
	case <-seqADone:
		t.Fatalf("seq-a exited before blocking: rep=%+v err=%v", seqARep, seqAErr)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for seq-a refresh block")
	}
	for _, name := range []string{"seq-b", "seq-c"} {
		if _, rep, err := cSeq.RefreshBatchReport(context.Background(), []models.PackageInfo{{Name: name, Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}); err != nil || rep.Incomplete() {
			t.Fatalf("unrelated refresh %s = rep:%+v err:%v", name, rep, err)
		}
	}
	unlockA()
	select {
	case <-seqADone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for seq-a refresh completion")
	}
	if seqAErr != nil || seqARep.Incomplete() {
		t.Fatalf("delayed inline refresh A falsely marked superseded by unrelated B/C: rep=%+v err=%v", seqARep, seqAErr)
	}
	// R75 #1: Partial PerPackage collision coverage must mark uncovered colliding Ubuntu tuple incomplete and preserve prior finding.
	r75CollPkgs := []models.PackageInfo{
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
	}
	r75CollRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"foo@1": {{ID: "USN-R75-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7501"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated:        true,
			PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
			},
		},
	}
	r75CollFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "r75-coll-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages:              r75CollPkgs,
		CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
	}
	r75CollSnap := models.Snapshot{ID: "snap-r75-coll", CreatedAt: nowHyb, Facts: r75CollFacts}
	r75CollRes := New(r75CollRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r75-coll-host", Distro: "ubuntu", DistroVersion: "24.04"}, r75CollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r75CollRes.OSVFailed {
		t.Fatalf("partial PerPackage collision coverage OSVFailed = false, want true")
	}
	if _, ok := r75CollRes.IncompleteOSVPackages[OSVPackageCacheKey(r75CollPkgs[0])]; !ok {
		t.Fatalf("IncompleteOSVPackages = %+v, want uncovered Ubuntu foo@1 key %q", r75CollRes.IncompleteOSVPackages, OSVPackageCacheKey(r75CollPkgs[0]))
	}
	r75PrevFP := Fingerprint("r75-coll-host", RuleCVEPackage, "package", "foo", "ubuntu:24.04")
	r75Prev := models.Finding{
		ID: "fnd-r75-prev", HostID: "r75-coll-host", Fingerprint: r75PrevFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Title: "Vulnerable package: foo 1", CVEIDs: []string{"CVE-2026-7501"},
		Evidence: map[string]any{"package": "foo", "version": "1", "ecosystem": "Ubuntu:24.04", "osv_ecosystem": "Ubuntu:24.04", "manager": "dpkg"},
	}
	CarryForwardUnverifiedFindingsWithOptions(&r75CollRes, r75CollFacts, map[string]models.Finding{r75PrevFP: r75Prev}, CarryForwardOptions{
		Host: models.Host{ID: "r75-coll-host", Distro: "ubuntu", DistroVersion: "24.04"}, OSVFailed: r75CollRes.OSVFailed, OSVEvaluated: r75CollRes.OSVEvaluated, ReferenceNow: nowHyb,
	})
	var r75Carried []models.Finding
	for _, f := range r75CollRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r75Carried = append(r75Carried, f)
		}
	}
	if len(r75Carried) != 1 || r75Carried[0].Fingerprint != r75PrevFP {
		t.Fatalf("partial PerPackage collision carry-forward CVE findings = %+v, want preserved Ubuntu foo@1 finding", r75Carried)
	}

	// R75 #2: Hybrid bundle [1,3)+[4,inf) + live OSV [1,5) for installed 2 must not recommend affected version 5.
	r75HybSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "GHSA-R75-HYB", "summary": "osv [1,5)",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}, {"fixed": "5"}}}},
				}},
			}},
		}}})
	}))
	defer r75HybSrv.Close()
	r75HybBundleRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "GHSA-R75-HYB", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1", Fixed: "3"},
				{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "4"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r75 hyb bundle: %v", err)
	}
	r75HybBundle, err := ParseOfflineBundle(r75HybBundleRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r75 hyb: %v", err)
	}
	r75HybClient := NewOSVClient(r75HybSrv.URL, r75HybSrv.Client())
	r75HybClient.SetOfflineBundle(r75HybBundle, false)
	r75HybOut, r75HybRep, r75HybErr := r75HybClient.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
	if r75HybErr != nil || r75HybRep.Incomplete() || len(r75HybOut["dupfix@2"]) != 1 || r75HybOut["dupfix@2"][0].Fixed != "" {
		t.Fatalf("hybrid [1,3)+[4,inf) + [1,5) out = %+v rep=%+v err=%v, want Fixed=''", r75HybOut, r75HybRep, r75HybErr)
	}
	if len(r75HybRep.PerPackage) != 1 || len(r75HybRep.PerPackage[0].Vulns) != 1 || r75HybRep.PerPackage[0].Vulns[0].Fixed != "" {
		t.Fatalf("hybrid [1,3)+[4,inf) + [1,5) PerPackage = %+v, want Fixed=''", r75HybRep.PerPackage)
	}

	// R75 #3: Alias lookup on OfflineBundle must aggregate all rows sharing canonical primary ID (indexed and unindexed).
	r75AliasAdvs := []models.TriageAdvisory{
		{ID: "ghsa-r75-alias", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "pkg", Ecosystem: "Ubuntu:24.04", Introduced: "1"}}},
		{ID: "GHSA-R75-ALIAS", Aliases: []string{"CVE-2026-7503"}, Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "pkg", Ecosystem: "Ubuntu:24.04", Introduced: "1", Limit: "3"}}},
	}
	r75AliasRaw, err := json.Marshal(OfflineBundle{GeneratedAt: nowHyb, Advisories: r75AliasAdvs})
	if err != nil {
		t.Fatalf("marshal r75 alias bundle: %v", err)
	}
	r75AliasIndexed, err := ParseOfflineBundle(r75AliasRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r75 alias: %v", err)
	}
	r75AliasUnindexed := &OfflineBundle{GeneratedAt: nowHyb, Advisories: r75AliasAdvs}
	for _, tc := range []struct {
		name   string
		bundle *OfflineBundle
	}{{"indexed", r75AliasIndexed}, {"unindexed", r75AliasUnindexed}} {
		adv, err := tc.bundle.GetAdvisory(context.Background(), "CVE-2026-7503")
		if err != nil || len(adv.AffectedPackages) != 2 {
			t.Fatalf("%s GetAdvisory(CVE-2026-7503) = (%+v, %v), want 2 AffectedPackages", tc.name, adv, err)
		}
		tq := newTriageQuery(models.TriageRequest{Package: "pkg"}, adv)
		if st, _, _ := evaluateVersionRangesForEcosystem("Ubuntu:24.04", tq.targets[0].ranges, "3"); st != versionAffected {
			t.Fatalf("%s alias triage v3 status = %v, want affected", tc.name, st)
		}
	}

	// R75 #4: Exact package-name precedence must hold across duplicate canonical bundle rows.
	r75ExactRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "ghsa-r75-pg", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "15.5"}}},
			{ID: "GHSA-R75-PG", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4"}}},
		},
	})
	if err != nil {
		t.Fatalf("marshal r75 exact bundle: %v", err)
	}
	r75ExactBundle, err := ParseOfflineBundle(r75ExactRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r75 exact: %v", err)
	}
	r75PgOut, err := r75ExactBundle.QueryBatch(context.Background(), []models.PackageInfo{{Name: "postgresql-15", Version: "15.6", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}})
	if err != nil || len(r75PgOut) != 0 {
		t.Fatalf("duplicate bundle rows exact-name precedence postgresql-15@15.6 = (%+v, %v), want empty", r75PgOut, err)
	}

	// R75 #5: Debian orders 1.0.0 < 1.0.0-alpha.1, so the union of [0,1.0.0) and [0,1.0.0-alpha.1) requires 1.0.0-alpha.1.
	r75DebRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "ghsa-r75-deb", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "debpkg", Ecosystem: "Debian:12", Introduced: "0", Fixed: "1.0.0-alpha.1"}}},
			{ID: "GHSA-R75-DEB", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "debpkg", Ecosystem: "Debian:12", Introduced: "0", Fixed: "1.0.0"}}},
		},
	})
	if err != nil {
		t.Fatalf("marshal r75 deb bundle: %v", err)
	}
	r75DebBundle, err := ParseOfflineBundle(r75DebRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r75 deb: %v", err)
	}
	r75DebOut, err := r75DebBundle.QueryBatch(context.Background(), []models.PackageInfo{{Name: "debpkg", Version: "0.9.0", Ecosystem: "Debian:12", Manager: "dpkg"}})
	if err != nil || len(r75DebOut["debpkg@0.9.0"]) != 1 || r75DebOut["debpkg@0.9.0"][0].Fixed != "1.0.0-alpha.1" {
		t.Fatalf("Debian 0.9.0 duplicate fixes [1.0.0-alpha.1, 1.0.0] = (%+v, %v), want Fixed=1.0.0-alpha.1", r75DebOut, err)
	}

	// R75 #6: Unsupported OSV range type ("UNKNOWN") must fail payload validation and mark QueryBatchReport incomplete.
	r75UnkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "OSV-R75-UNK", "summary": "unknown range type",
				"affected": []map[string]any{{
					"package": map[string]any{"name": "unkpkg", "ecosystem": "Ubuntu:24.04"},
					"ranges":  []map[string]any{{"type": "UNKNOWN", "events": []map[string]any{{"introduced": "3"}}}},
				}},
			}},
		}}})
	}))
	defer r75UnkSrv.Close()
	r75UnkClient := NewOSVClient(r75UnkSrv.URL, r75UnkSrv.Client())
	_, r75UnkRep, r75UnkErr := r75UnkClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "unkpkg", Version: "2", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}})
	if r75UnkErr != nil || !r75UnkRep.DetailFetchFailed || !r75UnkRep.Incomplete() {
		t.Fatalf("UNKNOWN range type QueryBatchReport = (rep:%+v, err:%v), want DetailFetchFailed=true and Incomplete=true", r75UnkRep, r75UnkErr)
	}

	// R76 #1: Architecture-only collision (amd64 + arm64) with only amd64 in PerPackage must mark uncovered arm64 incomplete.
	r76ArchPkgs := []models.PackageInfo{
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "foo", Version: "1", Arch: "arm64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	r76ArchRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated:        true,
			PackageKeyCollision: true,
			PerPackage:          []OSVPackageAdvisoryOutcome{{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"}},
		},
	}
	r76ArchFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages:              r76ArchPkgs,
		CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
	}
	r76ArchRes := New(r76ArchRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r76-arch", CreatedAt: nowHyb, Facts: r76ArchFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r76ArchRes.OSVFailed {
		t.Fatalf("arch-only collision partial PerPackage OSVFailed = false, want true")
	}
	r76ArmPrevFP := Fingerprint("r76-arch-host", RuleCVEPackage, "package", "foo", "ubuntu:24.04")
	r76ArmPrev := models.Finding{
		ID: "fnd-r76-arm", HostID: "r76-arch-host", Fingerprint: r76ArmPrevFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Title: "Vulnerable package: foo 1", CVEIDs: []string{"CVE-2026-7601"},
		Evidence: map[string]any{"package": "foo", "version": "1", "arch": "arm64", "ecosystem": "Ubuntu:24.04", "osv_ecosystem": "Ubuntu:24.04", "manager": "dpkg"},
	}
	CarryForwardUnverifiedFindingsWithOptions(&r76ArchRes, r76ArchFacts, map[string]models.Finding{r76ArmPrevFP: r76ArmPrev}, CarryForwardOptions{
		Host: models.Host{ID: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"}, OSVFailed: r76ArchRes.OSVFailed, OSVEvaluated: r76ArchRes.OSVEvaluated, ReferenceNow: nowHyb,
	})
	foundR76Arm := false
	for _, f := range r76ArchRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Fingerprint == r76ArmPrevFP {
			foundR76Arm = true
		}
	}
	if !foundR76Arm {
		t.Fatalf("arch-only collision carry-forward dropped prior arm64 finding: %+v", r76ArchRes.Findings)
	}

	// R76 #2: Hybrid reconciliation must retain applicable non-matching ranges from both bundle ([4,inf) + live [1,5)) and live ([4,inf) + bundle [1,5)).
	r76HybA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "GHSA-R76-DIR-A", "summary": "osv [1,5)",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}, {"fixed": "5"}}}},
				}},
			}},
		}}})
	}))
	defer r76HybA.Close()
	r76BundleARaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "ghsa-r76-dir-a", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "4"}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r76 bundle A: %v", err)
	}
	r76BundleA, err := ParseOfflineBundle(r76BundleARaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r76 A: %v", err)
	}
	r76ClientA := NewOSVClient(r76HybA.URL, r76HybA.Client())
	r76ClientA.SetOfflineBundle(r76BundleA, false)
	for pass := 0; pass < 2; pass++ {
		outA, repA, errA := r76ClientA.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
		if errA != nil || repA.Incomplete() || len(outA["dupfix@2"]) != 1 || outA["dupfix@2"][0].Fixed != "" {
			t.Fatalf("pass %d bundle [4,inf)+live [1,5) out=%+v rep=%+v err=%v, want Fixed=''", pass, outA, repA, errA)
		}
		if len(repA.PerPackage) != 1 || len(repA.PerPackage[0].Vulns) != 1 || repA.PerPackage[0].Vulns[0].Fixed != "" {
			t.Fatalf("pass %d bundle [4,inf)+live [1,5) PerPackage=%+v, want Fixed=''", pass, repA.PerPackage)
		}
	}
	r76HybB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "GHSA-R76-DIR-B", "summary": "osv [4,inf)",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "4"}}}},
				}},
			}},
		}}})
	}))
	defer r76HybB.Close()
	r76BundleBRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "ghsa-r76-dir-b", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1", Fixed: "5"}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r76 bundle B: %v", err)
	}
	r76BundleB, err := ParseOfflineBundle(r76BundleBRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r76 B: %v", err)
	}
	r76ClientB := NewOSVClient(r76HybB.URL, r76HybB.Client())
	r76ClientB.SetOfflineBundle(r76BundleB, false)
	for pass := 0; pass < 2; pass++ {
		outB, repB, errB := r76ClientB.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
		if errB != nil || repB.Incomplete() || len(outB["dupfix@2"]) != 1 || outB["dupfix@2"][0].Fixed != "" {
			t.Fatalf("pass %d bundle [1,5)+live [4,inf) out=%+v rep=%+v err=%v, want Fixed=''", pass, outB, repB, errB)
		}
		if len(repB.PerPackage) != 1 || len(repB.PerPackage[0].Vulns) != 1 || repB.PerPackage[0].Vulns[0].Fixed != "" {
			t.Fatalf("pass %d bundle [1,5)+live [4,inf) PerPackage=%+v, want Fixed=''", pass, repB.PerPackage)
		}
	}

	// R76 #3: Reintroduced kernel vulnerability (fixed 6.1.121-1, reintroduced 6.1.122-1) must not recommend reboot-only for installed 6.1.123-1.
	r76KernSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if (q.Package.Name == "linux-image-6.1.0-27-amd64" || q.Package.Name == "linux") && q.Version == "6.1.119-1" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R76-REINTRO", "summary": "reintroduced kernel bug",
					"aliases":           []string{"CVE-2026-7603"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": q.Package.Name, "ecosystem": "Debian:12"},
						"ranges": []map[string]any{{
							"type": "ECOSYSTEM",
							"events": []map[string]any{
								{"introduced": "0"}, {"fixed": "6.1.121-1"},
								{"introduced": "6.1.122-1"},
							},
						}},
					}},
				}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r76KernSrv.Close()
	r76KernPkgs := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.123-1"),
	}
	r76KernFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", r76KernPkgs)
	r76KernClient := NewOSVClient(r76KernSrv.URL, r76KernSrv.Client())
	r76KernRes := New(r76KernClient).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r76-kern-host", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "snap-r76-kern", CreatedAt: nowHyb, Facts: r76KernFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r76KernFinding *models.Finding
	for i := range r76KernRes.Findings {
		if r76KernRes.Findings[i].RuleID == RuleCVEPackage && r76KernRes.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			r76KernFinding = &r76KernRes.Findings[i]
			break
		}
	}
	if r76KernFinding == nil {
		t.Fatalf("expected running kernel CVE finding, got %+v", r76KernRes.Findings)
	}
	if r76KernFinding.RemediationCmd == "sudo reboot" {
		t.Fatalf("reintroduced kernel vulnerability falsely recommended sudo reboot: %+v", r76KernFinding)
	}
	if _, hasFixes := r76KernFinding.Evidence["advisory_fixes"]; hasFixes {
		t.Fatalf("reintroduced kernel vulnerability falsely emitted monotonic advisory_fixes: %+v", r76KernFinding.Evidence)
	}

	// R76 #5 & #6: SEMVER range [0,1.0.0) on Debian prerelease 1.0.0-alpha.1 must preserve fix 1.0.0 and survive triage advisory conversion.
	r76SemverVuln := osvVuln{
		ID: "OSV-R76-SEMVER", Summary: "semver on debian",
		DatabaseSpecific: map[string]any{"severity": "HIGH"},
		Affected: []osvAffected{{
			Package: osvAffectedPackage{Name: "debsem", Ecosystem: "Debian:12"},
			Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}}},
		}},
	}
	if ok, fixed := affectedMatchesVersionForEcosystem("Debian:12", r76SemverVuln.Affected[0], "1.0.0-alpha.1"); !ok || fixed != "1.0.0" {
		t.Fatalf("affectedMatchesVersionForEcosystem SEMVER Debian prerelease = (%v, %q), want (true, 1.0.0)", ok, fixed)
	}
	if ok, fixed := matchOSVVuln(r76SemverVuln, models.PackageInfo{Name: "debsem", Version: "1.0.0-alpha.1", Ecosystem: "Debian:12"}, "Debian:12"); !ok || fixed != "1.0.0" {
		t.Fatalf("matchOSVVuln SEMVER Debian prerelease = (%v, %q), want (true, 1.0.0)", ok, fixed)
	}
	r76SemverAdv := advisoryFromOSVVuln(r76SemverVuln, "")
	if len(r76SemverAdv.AffectedPackages) != 1 || r76SemverAdv.AffectedPackages[0].RangeType != "SEMVER" || r76SemverAdv.AffectedPackages[0].Ecosystem != "Debian:12" {
		t.Fatalf("advisoryFromOSVVuln SEMVER affected = %+v, want Ecosystem=Debian:12 RangeType=SEMVER", r76SemverAdv.AffectedPackages)
	}
	r76SemverTQ := newTriageQuery(models.TriageRequest{Package: "debsem"}, &r76SemverAdv)
	if st, fixed, _ := evaluateVersionRangesForEcosystem("Debian:12", r76SemverTQ.targets[0].ranges, "1.0.0-alpha.1"); st != versionAffected || fixed != "1.0.0" {
		t.Fatalf("triage SEMVER Debian prerelease = (%v, %q), want (affected, 1.0.0)", st, fixed)
	}
	// Distinct SEMVER and ECOSYSTEM ranges with identical bounds must not collapse during osvAffectedPackages dedup.
	r76BothRanges := osvAffectedPackages([]osvAffected{{
		Package: osvAffectedPackage{Name: "debsem", Ecosystem: "Debian:12"},
		Ranges: []osvRange{
			{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}},
			{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}},
		},
	}})
	if len(r76BothRanges) != 2 {
		t.Fatalf("osvAffectedPackages SEMVER+ECOSYSTEM dedup = %+v, want 2 distinct entries", r76BothRanges)
	}

	// R76 #7: Duplicate bundle advisory aliases must survive QueryBatch even when alias-bearing row does not match installed version.
	r76AliasScanOut, err := r75AliasIndexed.QueryBatch(context.Background(), []models.PackageInfo{{Name: "pkg", Version: "3", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}})
	if err != nil || len(r76AliasScanOut["pkg@3"]) != 1 || !slices.Contains(r76AliasScanOut["pkg@3"][0].Aliases, "CVE-2026-7503") {
		t.Fatalf("duplicate bundle QueryBatch pkg@3 aliases = (%+v, %v), want CVE-2026-7503", r76AliasScanOut, err)
	}

	// R76 #8: Indexing many duplicate primary rows sharing an alias must stay linear and expand cleanly on lookup.
	const r76DupCount = 400
	r76ManyAdvs := make([]models.TriageAdvisory, r76DupCount)
	for i := 0; i < r76DupCount; i++ {
		r76ManyAdvs[i] = models.TriageAdvisory{
			ID: "GHSA-R76-MANY", Aliases: []string{"CVE-2026-7608"}, Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "manypkg", Ecosystem: "Ubuntu:24.04", Introduced: fmt.Sprintf("%d", i), Fixed: fmt.Sprintf("%d", i+1)}},
		}
	}
	r76ManyBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: r76ManyAdvs}
	r76ManyBundle.index()
	if len(r76ManyBundle.byAlias["CVE-2026-7608"]) != 1 {
		t.Fatalf("byAlias[CVE-2026-7608] len = %d, want 1 primary ID", len(r76ManyBundle.byAlias["CVE-2026-7608"]))
	}
	gotManyAdv, err := r76ManyBundle.GetAdvisory(context.Background(), "CVE-2026-7608")
	if err != nil || len(gotManyAdv.AffectedPackages) != r76DupCount {
		t.Fatalf("GetAdvisory many duplicates = (%d pkgs, %v), want %d", len(gotManyAdv.AffectedPackages), err, r76DupCount)
	}

	// R76 #9: Equivalent Debian fixes (1.5 vs 1.5-0) must select deterministically regardless of slice order.
	r76TieA := []versionRange{
		{introduced: "0", fixed: "1.5", ecosystem: "Debian:12"},
		{introduced: "0", fixed: "1.5-0", ecosystem: "Debian:12"},
	}
	r76TieB := []versionRange{r76TieA[1], r76TieA[0]}
	_, fixTieA, _ := evaluateVersionRangesForEcosystem("Debian:12", r76TieA, "1")
	_, fixTieB, _ := evaluateVersionRangesForEcosystem("Debian:12", r76TieB, "1")
	if fixTieA != "1.5" || fixTieB != "1.5" {
		t.Fatalf("evaluateVersionRangesForEcosystem Debian tie-break = (%q, %q), want (1.5, 1.5)", fixTieA, fixTieB)
	}
	osvTieA := osvVuln{ID: "OSV-R76-TIE", Affected: []osvAffected{
		{Package: osvAffectedPackage{Name: "tiepkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.5"}}}}},
		{Package: osvAffectedPackage{Name: "tiepkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.5-0"}}}}},
	}}
	osvTieB := osvVuln{ID: "OSV-R76-TIE", Affected: []osvAffected{osvTieA.Affected[1], osvTieA.Affected[0]}}
	_, osvFixA := matchOSVVuln(osvTieA, models.PackageInfo{Name: "tiepkg", Version: "1", Ecosystem: "Debian:12"}, "Debian:12")
	_, osvFixB := matchOSVVuln(osvTieB, models.PackageInfo{Name: "tiepkg", Version: "1", Ecosystem: "Debian:12"}, "Debian:12")
	if osvFixA != "1.5" || osvFixB != "1.5" {
		t.Fatalf("matchOSVVuln Debian tie-break = (%q, %q), want (1.5, 1.5)", osvFixA, osvFixB)
	}

	// R77 #1: Concurrent readers sharing OfflineBundleMatchCache with 3 ranges + 1 unmatched live range must be race-free.
	r77RaceBundleRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "GHSA-R77-RACE", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "racepkg", Ecosystem: "Ubuntu:24.04", Introduced: "1", Fixed: "2"},
				{Name: "racepkg", Ecosystem: "Ubuntu:24.04", Introduced: "3", Fixed: "4"},
				{Name: "racepkg", Ecosystem: "Ubuntu:24.04", Introduced: "5", Fixed: "6"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r77 race bundle: %v", err)
	}
	r77RaceBundle, err := ParseOfflineBundle(r77RaceBundleRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r77 race: %v", err)
	}
	r77RaceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "GHSA-R77-RACE", "summary": "unmatched live",
				"affected": []map[string]any{{
					"package": map[string]any{"name": "racepkg", "ecosystem": "Ubuntu:24.04"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "2"}, {"fixed": "3"}}}},
				}},
			}},
		}}})
	}))
	defer r77RaceSrv.Close()
	r77RaceClient := NewOSVClient(r77RaceSrv.URL, r77RaceSrv.Client())
	r77RaceClient.SetOfflineBundle(r77RaceBundle, false)
	r77RaceCache := NewOfflineBundleMatchCache()
	r77RacePkg := models.PackageInfo{Name: "racepkg", Version: "1.5", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	r77RaceCtx := WithOfflineBundleMatchCache(context.Background(), r77RaceCache)
	if _, _, err := r77RaceClient.QueryBatchReport(r77RaceCtx, []models.PackageInfo{r77RacePkg}); err != nil {
		t.Fatalf("warm r77 race cache: %v", err)
	}
	var r77WG sync.WaitGroup
	for g := 0; g < 8; g++ {
		r77WG.Add(1)
		go func() {
			defer r77WG.Done()
			for k := 0; k < 10; k++ {
				out, rep, err := r77RaceClient.QueryBatchReport(r77RaceCtx, []models.PackageInfo{r77RacePkg})
				if err != nil || len(out["racepkg@1.5"]) != 1 || out["racepkg@1.5"][0].Fixed != "4" || len(rep.PerPackage) != 1 || len(rep.PerPackage[0].Vulns) != 1 || rep.PerPackage[0].Vulns[0].Fixed != "4" {
					t.Errorf("concurrent race query got out=%+v rep=%+v err=%v, want Fixed=4", out, rep, err)
					return
				}
			}
		}()
	}
	r77WG.Wait()

	// R77 #4: Bundled kernel advisory split into binary [0,6.1.121-1) and unmatched source linux [6.1.122-1,inf) must block reboot-only & monotonic proof.
	r77KernBundleRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "DSA-R77-KSPLIT", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7704"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.121-1"},
				{Name: "linux", Ecosystem: "Debian:12", Introduced: "6.1.122-1"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r77 kernel bundle: %v", err)
	}
	r77KernBundle, err := ParseOfflineBundle(r77KernBundleRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r77 kernel: %v", err)
	}
	r77KernOfflineClient := NewOSVClient("", nil)
	r77KernOfflineClient.SetOfflineBundle(r77KernBundle, true)
	for _, tc := range []struct {
		name string
		q    OSVQuerier
	}{{"osvclient_airgap", r77KernOfflineClient}, {"direct_bundle", r77KernBundle}} {
		res := New(tc.q).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r77-kern-host", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "snap-r77-kern", CreatedAt: nowHyb, Facts: r76KernFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var kf *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				kf = &res.Findings[i]
				break
			}
		}
		if kf == nil {
			t.Fatalf("%s: expected running kernel CVE finding, got %+v", tc.name, res.Findings)
		}
		if kf.RemediationCmd == "sudo reboot" {
			t.Fatalf("%s: split kernel source reintroduction falsely recommended sudo reboot: %+v", tc.name, kf)
		}
		if _, hasFixes := kf.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("%s: split kernel source reintroduction falsely emitted advisory_fixes: %+v", tc.name, kf.Evidence)
		}
		if nonMono, _ := kf.Evidence["fix_non_monotonic"].(bool); !nonMono {
			t.Fatalf("%s: split kernel source reintroduction missing fix_non_monotonic=true: %+v", tc.name, kf.Evidence)
		}
	}

	// R77 #5: Blank architecture inventory tuple + arm64 tuple with sole blank-arch outcome must not mask missing arm64 coverage.
	r77BlankPkgs := []models.PackageInfo{
		{Name: "foo", Version: "1", Arch: "", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "foo", Version: "1", Arch: "arm64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	r77BlankRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated:        true,
			PackageKeyCollision: true,
			PerPackage:          []OSVPackageAdvisoryOutcome{{Name: "foo", Version: "1", Arch: "", Ecosystem: "Ubuntu:24.04"}},
		},
	}
	r77BlankFacts := r76ArchFacts
	r77BlankFacts.Packages = r77BlankPkgs
	r77BlankRes := New(r77BlankRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r77-blank", CreatedAt: nowHyb, Facts: r77BlankFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r77BlankRes.OSVFailed {
		t.Fatalf("blank-arch collision partial PerPackage OSVFailed = false, want true")
	}
	CarryForwardUnverifiedFindingsWithOptions(&r77BlankRes, r77BlankFacts, map[string]models.Finding{r76ArmPrevFP: r76ArmPrev}, CarryForwardOptions{
		Host: models.Host{ID: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"}, OSVFailed: r77BlankRes.OSVFailed, OSVEvaluated: r77BlankRes.OSVEvaluated, ReferenceNow: nowHyb,
	})
	foundR77Arm := false
	for _, f := range r77BlankRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Fingerprint == r76ArmPrevFP {
			foundR77Arm = true
		}
	}
	if !foundR77Arm {
		t.Fatalf("blank-arch collision carry-forward dropped prior arm64 finding: %+v", r77BlankRes.Findings)
	}

	// R77 #6: Hybrid merge must preserve exact-name precedence (live postgresql-15 [0,15.5) over bundled postgresql-16 [0,16.4)).
	r77PgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "GHSA-R77-PG", "summary": "pg15 exact",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"name": "postgresql-15", "ecosystem": "Ubuntu:24.04"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "15.5"}}}},
				}},
			}},
		}}})
	}))
	defer r77PgSrv.Close()
	r77PgBundleRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "ghsa-r77-pg", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7706"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4"}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r77 pg bundle: %v", err)
	}
	r77PgBundle, err := ParseOfflineBundle(r77PgBundleRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r77 pg: %v", err)
	}
	r77PgClient := NewOSVClient(r77PgSrv.URL, r77PgSrv.Client())
	r77PgClient.SetOfflineBundle(r77PgBundle, false)
	r77PgPkg := models.PackageInfo{Name: "postgresql-15", Version: "15.4", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	r77PgOut, r77PgRep, r77PgErr := r77PgClient.QueryBatchReport(context.Background(), []models.PackageInfo{r77PgPkg})
	if r77PgErr != nil || len(r77PgOut["postgresql-15@15.4"]) != 1 || r77PgOut["postgresql-15@15.4"][0].Fixed != "15.5" || !slices.Contains(r77PgOut["postgresql-15@15.4"][0].Aliases, "CVE-2026-7706") {
		t.Fatalf("hybrid exact-name precedence out = (%+v, %v), want Fixed=15.5 + CVE-2026-7706", r77PgOut, r77PgErr)
	}
	if len(r77PgRep.PerPackage) != 1 || len(r77PgRep.PerPackage[0].Vulns) != 1 || r77PgRep.PerPackage[0].Vulns[0].Fixed != "15.5" || !slices.Contains(r77PgRep.PerPackage[0].Vulns[0].Aliases, "CVE-2026-7706") {
		t.Fatalf("hybrid exact-name precedence PerPackage = %+v, want Fixed=15.5 + CVE-2026-7706", r77PgRep.PerPackage)
	}

	// R77 #7: Aliases on unmatched hybrid rows must survive in both directions (cold and cached).
	r77AliasBundleARaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "ghsa-r76-dir-a", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7707"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "4"}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r77 alias bundle A: %v", err)
	}
	r77AliasBundleA, err := ParseOfflineBundle(r77AliasBundleARaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r77 alias A: %v", err)
	}
	r77AliasClientA := NewOSVClient(r76HybA.URL, r76HybA.Client())
	r77AliasClientA.SetOfflineBundle(r77AliasBundleA, false)
	for pass := 0; pass < 2; pass++ {
		outA, repA, errA := r77AliasClientA.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
		if errA != nil || len(outA["dupfix@2"]) != 1 || outA["dupfix@2"][0].Fixed != "" || !slices.Contains(outA["dupfix@2"][0].Aliases, "CVE-2026-7707") {
			t.Fatalf("pass %d unmatched bundle alias out = (%+v, %v), want Fixed='' + CVE-2026-7707", pass, outA, errA)
		}
		if len(repA.PerPackage) != 1 || len(repA.PerPackage[0].Vulns) != 1 || !slices.Contains(repA.PerPackage[0].Vulns[0].Aliases, "CVE-2026-7707") {
			t.Fatalf("pass %d unmatched bundle alias PerPackage = %+v, want CVE-2026-7707", pass, repA.PerPackage)
		}
	}
	r77AliasLiveB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "GHSA-R76-DIR-B", "summary": "osv [4,inf)", "aliases": []string{"CVE-2026-7708"},
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "4"}}}},
				}},
			}},
		}}})
	}))
	defer r77AliasLiveB.Close()
	r77AliasClientB := NewOSVClient(r77AliasLiveB.URL, r77AliasLiveB.Client())
	r77AliasClientB.SetOfflineBundle(r76BundleB, false)
	for pass := 0; pass < 2; pass++ {
		outB, repB, errB := r77AliasClientB.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
		if errB != nil || len(outB["dupfix@2"]) != 1 || outB["dupfix@2"][0].Fixed != "" || !slices.Contains(outB["dupfix@2"][0].Aliases, "CVE-2026-7708") {
			t.Fatalf("pass %d unmatched live alias out = (%+v, %v), want Fixed='' + CVE-2026-7708", pass, outB, errB)
		}
		if len(repB.PerPackage) != 1 || len(repB.PerPackage[0].Vulns) != 1 || !slices.Contains(repB.PerPackage[0].Vulns[0].Aliases, "CVE-2026-7708") {
			t.Fatalf("pass %d unmatched live alias PerPackage = %+v, want CVE-2026-7708", pass, repB.PerPackage)
		}
	}

	// R77 #8: Mixed SEMVER + ECOSYSTEM ranges on Debian 1.0.0-2 must pick 1.0.0-3 deterministically across all orderings without downgrading to 1.0.0.
	r77MixRanges := []versionRange{
		{introduced: "1.0.0-4", fixed: "1.0.0-5", ecosystem: "Debian:12", rangeType: "SEMVER"},
		{introduced: "1.0.0-6", fixed: "1.0.0", ecosystem: "Debian:12", rangeType: "SEMVER"},
		{introduced: "1.0.0-1", fixed: "1.0.0-3", ecosystem: "Debian:12"},
	}
	for _, perm := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		ordered := []versionRange{r77MixRanges[perm[0]], r77MixRanges[perm[1]], r77MixRanges[perm[2]]}
		if st, fix, _ := evaluateVersionRangesForEcosystem("Debian:12", ordered, "1.0.0-2"); st != versionAffected || fix != "1.0.0-3" {
			t.Fatalf("mixed comparator perm %v = (%v, %q), want (affected, 1.0.0-3)", perm, st, fix)
		}
	}
	r77MixAff := []osvAffected{
		{Package: osvAffectedPackage{Name: "mixpkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "1.0.0-4"}, {Fixed: "1.0.0-5"}}}}},
		{Package: osvAffectedPackage{Name: "mixpkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "1.0.0-6"}, {Fixed: "1.0.0"}}}}},
		{Package: osvAffectedPackage{Name: "mixpkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1.0.0-1"}, {Fixed: "1.0.0-3"}}}}},
	}
	for _, perm := range [][]int{{0, 1, 2}, {0, 2, 1}, {2, 1, 0}} {
		v := osvVuln{ID: "OSV-R77-MIX", Affected: []osvAffected{r77MixAff[perm[0]], r77MixAff[perm[1]], r77MixAff[perm[2]]}}
		if ok, fix := matchOSVVuln(v, models.PackageInfo{Name: "mixpkg", Version: "1.0.0-2", Ecosystem: "Debian:12"}, "Debian:12"); !ok || fix != "1.0.0-3" {
			t.Fatalf("matchOSVVuln mixed comparator perm %v = (%v, %q), want (true, 1.0.0-3)", perm, ok, fix)
		}
	}

	// R77 #9: Unsorted OSV events [fixed:3, introduced:1] must produce [1,3) with Fixed=3 for installed 2 and not match 4.
	r77Unsorted := osvVuln{
		ID: "OSV-R77-UNSORTED",
		Affected: []osvAffected{{
			Package: osvAffectedPackage{Name: "unsortpkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Fixed: "3"}, {Introduced: "1"}}}},
		}},
	}
	if ok, fix := matchOSVVuln(r77Unsorted, models.PackageInfo{Name: "unsortpkg", Version: "2", Ecosystem: "Ubuntu:24.04"}, "Ubuntu:24.04"); !ok || fix != "3" {
		t.Fatalf("unsorted events installed 2 = (%v, %q), want (true, 3)", ok, fix)
	}
	if ok, _ := matchOSVVuln(r77Unsorted, models.PackageInfo{Name: "unsortpkg", Version: "4", Ecosystem: "Ubuntu:24.04"}, "Ubuntu:24.04"); ok {
		t.Fatal("unsorted events [fixed:3, introduced:1] must not match version 4")
	}
	r77UnsortedAdv := advisoryFromOSVVuln(r77Unsorted, "")
	if len(r77UnsortedAdv.AffectedPackages) != 1 || r77UnsortedAdv.AffectedPackages[0].Introduced != "1" || r77UnsortedAdv.AffectedPackages[0].Fixed != "3" {
		t.Fatalf("advisoryFromOSVVuln unsorted events = %+v, want single [1,3)", r77UnsortedAdv.AffectedPackages)
	}

	// R78 #2: Live binary detail containing peer source linux [6.1.122-1,inf) with empty source query must retain reintroduction across cold & cached runs.
	r78PeerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "linux-image-6.1.0-27-amd64" && q.Version == "6.1.119-1" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R78-PEER", "summary": "peer source reintro in binary detail",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{
						{
							"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.121-1"}}}},
						},
						{
							"package": map[string]any{"name": "linux", "ecosystem": "Debian:12"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "6.1.122-1"}}}},
						},
					},
				}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r78PeerSrv.Close()
	r78PeerClient := NewOSVClient(r78PeerSrv.URL, r78PeerSrv.Client())
	for pass := 0; pass < 2; pass++ {
		res := New(r78PeerClient).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r78-peer-host", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "snap-r78-peer", CreatedAt: nowHyb, Facts: r76KernFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var kf *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				kf = &res.Findings[i]
				break
			}
		}
		if kf == nil {
			t.Fatalf("pass %d: expected running kernel CVE finding, got %+v", pass, res.Findings)
		}
		if kf.RemediationCmd == "sudo reboot" {
			t.Fatalf("pass %d: peer source reintro falsely recommended sudo reboot: %+v", pass, kf)
		}
		if _, hasFixes := kf.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("pass %d: peer source reintro falsely emitted advisory_fixes: %+v", pass, kf.Evidence)
		}
		if nonMono, _ := kf.Evidence["fix_non_monotonic"].(bool); !nonMono {
			t.Fatalf("pass %d: peer source reintro missing fix_non_monotonic=true: %+v", pass, kf.Evidence)
		}
	}

	// R78 #3: Equivalent RPM versions (0:1.0-1 and 1.0-1) merged during target dedup must retain reintroduction ranges.
	r78RPMSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name == "rpmreintro" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "CVE-2026-7803", "summary": "rpm reintroduced",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "rpmreintro", "ecosystem": "Red Hat:9"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0-1"}, {"introduced": "3.0-1"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r78RPMSrv.Close()
	r78RPMFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "rhel9-r78", Distro: "rhel", DistroVersion: "9"},
		Packages: []models.PackageInfo{
			{Name: "rpmreintro", Version: "0:1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "rpmreintro", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		},
		CollectorReports: map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
	}
	r78RPMRes := New(NewOSVClient(r78RPMSrv.URL, r78RPMSrv.Client())).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "rhel9-r78", Distro: "rhel", DistroVersion: "9"}, models.Snapshot{ID: "snap-r78-rpm", CreatedAt: nowHyb, Facts: r78RPMFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r78RPMFinding *models.Finding
	for i := range r78RPMRes.Findings {
		if r78RPMRes.Findings[i].RuleID == RuleCVEPackage && r78RPMRes.Findings[i].Evidence["package"] == "rpmreintro" {
			r78RPMFinding = &r78RPMRes.Findings[i]
			break
		}
	}
	if r78RPMFinding == nil {
		t.Fatalf("expected rpmreintro CVE finding, got %+v", r78RPMRes.Findings)
	}
	if nonMono, _ := r78RPMFinding.Evidence["fix_non_monotonic"].(bool); !nonMono {
		t.Fatalf("equivalent RPM versions 0:1.0-1 + 1.0-1 lost reintroduction ranges: %+v", r78RPMFinding.Evidence)
	}

	// R78 #6: Unmatched live exact postgresql-15 [0,15.5) must override bundled alias postgresql-16 [0,16.4) for postgresql-15@15.6 in both out and PerPackage.
	r78Pg156 := models.PackageInfo{Name: "postgresql-15", Version: "15.6", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	for pass := 0; pass < 2; pass++ {
		pgOut, pgRep, pgErr := r77PgClient.QueryBatchReport(context.Background(), []models.PackageInfo{r78Pg156})
		if pgErr != nil || len(pgOut["postgresql-15@15.6"]) != 0 {
			t.Fatalf("pass %d unmatched live exact override out = (%+v, %v), want empty", pass, pgOut, pgErr)
		}
		if len(pgRep.PerPackage) != 1 || len(pgRep.PerPackage[0].Vulns) != 0 {
			t.Fatalf("pass %d unmatched live exact override PerPackage = %+v, want 0 vulns", pass, pgRep.PerPackage)
		}
	}

	// R78 #7: Duplicate canonical bundle rows must preserve CVE aliases from non-exact rows when exact row matches.
	r78DupAliasRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "ghsa-r78-pg", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "15.5"}}},
			{ID: "GHSA-R78-PG", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7807"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4"}}},
		},
	})
	if err != nil {
		t.Fatalf("marshal r78 dup alias bundle: %v", err)
	}
	r78DupAliasBundle, err := ParseOfflineBundle(r78DupAliasRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r78 dup alias: %v", err)
	}
	r78Pg154 := models.PackageInfo{Name: "postgresql-15", Version: "15.4", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	r78DupOut, err := r78DupAliasBundle.QueryBatch(context.Background(), []models.PackageInfo{r78Pg154})
	if err != nil || len(r78DupOut["postgresql-15@15.4"]) != 1 || r78DupOut["postgresql-15@15.4"][0].Fixed != "15.5" || !slices.Contains(r78DupOut["postgresql-15@15.4"][0].Aliases, "CVE-2026-7807") {
		t.Fatalf("duplicate bundle rows CVE alias on alias-package row = (%+v, %v), want Fixed=15.5 + CVE-2026-7807", r78DupOut, err)
	}
	r78Meta := r78DupAliasBundle.extraMetaForAdvisory("GHSA-R78-PG", r78Pg154, false)
	if !slices.Contains(r78Meta.aliases, "CVE-2026-7807") || len(r78Meta.ranges) != 1 || r78Meta.ranges[0].fixed != "15.5" {
		t.Fatalf("extraMetaForAdvisory duplicate rows = %+v, want exact range 15.5 + CVE-2026-7807", r78Meta)
	}
}
