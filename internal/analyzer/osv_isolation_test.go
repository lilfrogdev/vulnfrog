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

func TestOSVBundleAndExplicitLow(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := osvBatchResponse{Results: make([]osvBatchResult, len(req.Queries))}
		for i, q := range req.Queries {
			switch q.Package.Name {
			case "pkg-explicit-low":
				resp.Results[i] = osvBatchResult{Vulns: []osvVuln{{
					ID:               "ghsa-r48-low",
					Summary:          "explicit low inline",
					Aliases:          []string{"CVE-2026-4820"},
					DatabaseSpecific: map[string]any{"severity": "LOW"},
				}}}
			case "pkg-default-med":
				resp.Results[i] = osvBatchResult{Vulns: []osvVuln{{
					ID:      "GHSA-R48-LOW",
					Summary: "unscored inline",
					Aliases: []string{"CVE-2026-4821"},
				}}}
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	client := NewOSVClient(srv.URL, srv.Client())
	bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{
		{
			ID:      "GHSA-R48-LOW",
			Summary: "bundle default severity",
			Aliases: []string{"CVE-2026-BUNDLE"},
			Source:  "osv",
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: "pkg-explicit-low", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
			}},
		},
		{
			ID:       "CVE-2026-4988",
			Summary:  "ubuntu sibling only",
			Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: "shared-name", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
			}},
		},
	}}
	bundle.index()
	client.SetOfflineBundle(bundle, false)

	pkgLow := models.PackageInfo{Name: "pkg-explicit-low", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	pkgDef := models.PackageInfo{Name: "pkg-default-med", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	out, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgLow, pkgDef})
	if err != nil {
		t.Fatalf("joint QueryBatchReport: %v", err)
	}
	wantAliases := []string{"CVE-2026-4820", "CVE-2026-BUNDLE"}
	gotOut := out["pkg-explicit-low@1.0"]
	if len(gotOut) != 1 || gotOut[0].Severity != models.SeverityLow || fmt.Sprint(gotOut[0].Aliases) != fmt.Sprint(wantAliases) {
		t.Fatalf("out[pkg-explicit-low@1.0] = %+v, want LOW + aliases %v", gotOut, wantAliases)
	}
	var perPkgLow *OSVPackageAdvisoryOutcome
	for i := range rep.PerPackage {
		if rep.PerPackage[i].Name == "pkg-explicit-low" {
			perPkgLow = &rep.PerPackage[i]
		}
	}
	if perPkgLow == nil || len(perPkgLow.Vulns) != 1 || perPkgLow.Vulns[0].Severity != models.SeverityLow || fmt.Sprint(perPkgLow.Vulns[0].Aliases) != fmt.Sprint(wantAliases) {
		t.Fatalf("PerPackage[pkg-explicit-low] = %+v, want LOW + aliases %v", perPkgLow, wantAliases)
	}
	sibOut, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{
		{Name: "shared-name", Version: "1.0", Ecosystem: "Alpine:v3.20"},
		{Name: "shared-name", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
	})
	if err != nil || len(sibOut["shared-name@1.0"]) != 1 || sibOut["shared-name@1.0"][0].ID != "CVE-2026-4988" {
		t.Fatalf("plain bundle QueryBatch dropped later ecosystem sibling: %+v err=%v", sibOut, err)
	}
}

func TestOSVDuplicateInlineDedupAndConservativeFix(t *testing.T) {
	t.Parallel()
	const dupCount = 300
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		copies := make([]osvVuln, dupCount)
		for i := range dupCount {
			fixed := "2.0"
			if i == dupCount-1 {
				fixed = "3.0"
			}
			copies[i] = osvVuln{
				ID:               "GHSA-R48-DUP",
				Summary:          "duplicate inline advisory",
				Aliases:          []string{fmt.Sprintf("CVE-2026-%04d", dupCount-i)},
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Name: "dup-pkg", Ecosystem: "Ubuntu:24.04"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: fixed}}}},
				}},
			}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: copies}}})
	}))
	defer srv.Close()

	client := NewOSVClient(srv.URL, srv.Client())
	pkg := models.PackageInfo{Name: "dup-pkg", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	out, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatchReport dup inline: %v", err)
	}
	got := out["dup-pkg@1.0"]
	if len(got) != 1 {
		t.Fatalf("expected 1 deduplicated vuln, got %d", len(got))
	}
	if got[0].Fixed != "3.0" || got[0].FixUnknown {
		t.Fatalf("expected conservative Fixed=3.0 FixUnknown=false, got Fixed=%q FixUnknown=%v", got[0].Fixed, got[0].FixUnknown)
	}
	if len(got[0].Aliases) != dupCount {
		t.Fatalf("unexpected sorted alias union len=%d, want %d", len(got[0].Aliases), dupCount)
	}
	if got[0].Aliases[0] != "CVE-2026-0001" || got[0].Aliases[dupCount-1] != fmt.Sprintf("CVE-2026-%04d", dupCount) {
		t.Fatalf("unexpected sorted alias bounds first=%q last=%q", got[0].Aliases[0], got[0].Aliases[len(got[0].Aliases)-1])
	}
	if len(rep.PerPackage) != 1 || len(rep.PerPackage[0].Vulns) != 1 {
		t.Fatalf("unexpected PerPackage: %+v", rep.PerPackage)
	}
}

func TestOSVIsolationDeterminismAndBundleParity(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			resp := osvBatchResponse{Results: make([]osvBatchResult, len(req.Queries))}
			for i, q := range req.Queries {
				switch q.Package.Name {
				case "iso-a":
					resp.Results[i] = osvBatchResult{Vulns: []osvVuln{{
						ID: "GHSA-ISO-X", Summary: "clean low", Aliases: []string{"CVE-2026-5001"},
						DatabaseSpecific: map[string]any{"severity": "LOW"},
					}}}
				case "iso-b":
					resp.Results[i] = osvBatchResult{
						NextPageToken: "more",
						Vulns: []osvVuln{
							{
								ID: "GHSA-ISO-X", Summary: "failed crit", Aliases: []string{"CVE-2026-5002"},
								DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
							},
							{ID: "test-y", Aliases: []string{"D1"}},
							{ID: "TEST-Y", Aliases: []string{"D2"}},
						},
					}
				case "det-fwd":
					resp.Results[i] = osvBatchResult{Vulns: []osvVuln{
						{ID: "ghsa-det-case"},
						{ID: "GHSA-DET-CASE"},
						{ID: "GHSA-DET-SUM", Summary: "z summary", DatabaseSpecific: map[string]any{"severity": "HIGH"}},
						{ID: "GHSA-DET-SUM", Details: "a details", DatabaseSpecific: map[string]any{"severity": "HIGH"}},
					}}
				case "det-rev":
					resp.Results[i] = osvBatchResult{Vulns: []osvVuln{
						{ID: "GHSA-DET-CASE"},
						{ID: "ghsa-det-case"},
						{ID: "GHSA-DET-SUM", Details: "a details", DatabaseSpecific: map[string]any{"severity": "HIGH"}},
						{ID: "GHSA-DET-SUM", Summary: "z summary", DatabaseSpecific: map[string]any{"severity": "HIGH"}},
					}}
				}
			}
			_ = json.NewEncoder(w).Encode(resp)
		case "/v1/vulns/GHSA-DET-CASE":
			_ = json.NewEncoder(w).Encode(osvVuln{ID: "GHSA-DET-CASE", Summary: "canonical uppercase", DatabaseSpecific: map[string]any{"severity": "LOW"}})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewOSVClient(srv.URL, srv.Client())
	pkgA := models.PackageInfo{Name: "iso-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	pkgB := models.PackageInfo{Name: "iso-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	outCold, _, _ := c.QueryBatchReport(context.Background(), []models.PackageInfo{pkgA, pkgB})
	if len(outCold["iso-a@1.0"]) != 1 || outCold["iso-a@1.0"][0].Severity != models.SeverityLow {
		t.Fatalf("failed/paginated iso-b contaminated clean iso-a: %+v", outCold["iso-a@1.0"])
	}
	var foundFailedMin *Vulnerability
	for i := range outCold["iso-b@1.0"] {
		if strings.EqualFold(outCold["iso-b@1.0"][i].ID, "TEST-Y") {
			foundFailedMin = &outCold["iso-b@1.0"][i]
		}
	}
	if foundFailedMin == nil || foundFailedMin.ID != "TEST-Y" || fmt.Sprint(foundFailedMin.Aliases) != "[D1 D2]" {
		t.Fatalf("failed duplicate minimal entry = %+v, want ID=TEST-Y Aliases=[D1 D2]", foundFailedMin)
	}

	cFwd := NewOSVClient(srv.URL, srv.Client())
	cRev := NewOSVClient(srv.URL, srv.Client())
	outFwd, repFwd, errFwd := cFwd.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "det-fwd", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
	outRev, repRev, errRev := cRev.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "det-rev", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
	if errFwd != nil || errRev != nil || repFwd.DetailFetchFailed || repRev.DetailFetchFailed {
		t.Fatalf("case-variant minimal detail lookup failed: fwd=(%v,%+v) rev=(%v,%+v)", errFwd, repFwd, errRev, repRev)
	}
	var sumFwd, sumRev string
	for _, v := range outFwd["det-fwd@1.0"] {
		if v.ID == "GHSA-DET-SUM" {
			sumFwd = v.Summary
		}
	}
	for _, v := range outRev["det-rev@1.0"] {
		if v.ID == "GHSA-DET-SUM" {
			sumRev = v.Summary
		}
	}
	if sumFwd != "a details" || sumRev != "a details" {
		t.Fatalf("Summary vs Details order-dependent: fwd=%q rev=%q, want \"a details\"", sumFwd, sumRev)
	}

	// Bundle duplicates must normalize aliases and produce consistent multi-arch fixes.
	b := &OfflineBundle{Advisories: []models.TriageAdvisory{
		{
			ID: "CVE-2026-5050", Summary: "dup1", Severity: models.SeverityHigh,
			Aliases: []string{"Z", "A", "Z"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "dup-b", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "1.0"},
				{Name: "dup-b", Ecosystem: "Alpine:v3.20", Introduced: "0", Fixed: "1.0_alpha1"},
			},
		},
		{
			ID: "CVE-2026-5050", Summary: "dup2", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "dup-b", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "1.0"},
			},
		},
	}}
	b.index()
	singleOut, err := b.QueryBatch(context.Background(), []models.PackageInfo{{Name: "dup-b", Version: "0.5", Ecosystem: "Ubuntu:24.04"}})
	if err != nil || len(singleOut["dup-b@0.5"]) != 1 || fmt.Sprint(singleOut["dup-b@0.5"][0].Aliases) != "[A Z]" {
		t.Fatalf("single-package bundle duplicate alias normalization failed: %+v err=%v", singleOut["dup-b@0.5"], err)
	}
	tri := []models.PackageInfo{
		{Name: "dup-b", Version: "0.5", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
		{Name: "dup-b", Version: "0.5", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
		{Name: "dup-b", Version: "0.5", Arch: "arm64", Ecosystem: "Ubuntu:24.04"},
	}
	bCache := NewOfflineBundleMatchCache()
	plainOut, err := b.queryBatchWithCache(context.Background(), tri, nil, 1)
	if err != nil {
		t.Fatalf("plain tri bundle: %v", err)
	}
	reportOut, reportOutcomes, _, err := b.queryBatchReportWithCache(context.Background(), tri, nil, 1)
	if err != nil {
		t.Fatalf("report tri bundle: %v", err)
	}
	if plainOut["dup-b@0.5"][0].Fixed != reportOut["dup-b@0.5"][0].Fixed || !plainOut["dup-b@0.5"][0].FixUnknown {
		t.Fatalf("plain vs report multi-arch mixed-eco fixed diverged: plain=%+v report=%+v", plainOut["dup-b@0.5"], reportOut["dup-b@0.5"])
	}
	revTwo := []models.PackageInfo{tri[1], tri[0]}
	revOut, err := b.queryBatchWithCache(context.Background(), revTwo, nil, 1)
	if err != nil || revOut["dup-b@0.5"][0].Fixed != plainOut["dup-b@0.5"][0].Fixed || !revOut["dup-b@0.5"][0].FixUnknown {
		t.Fatalf("reversed mixed-eco bundle fixed=%+v != forward=%+v (err=%v)", revOut["dup-b@0.5"], plainOut["dup-b@0.5"], err)
	}
	var sawUbuntuFix, sawAlpineFix bool
	for _, oc := range reportOutcomes {
		if strings.EqualFold(oc.Ecosystem, "Ubuntu:24.04") && len(oc.Vulns) == 1 && oc.Vulns[0].Fixed == "1.0" && !oc.Vulns[0].FixUnknown {
			sawUbuntuFix = true
		}
		if strings.EqualFold(oc.Ecosystem, "Alpine:v3.20") && len(oc.Vulns) == 1 && oc.Vulns[0].Fixed == "1.0_alpha1" && !oc.Vulns[0].FixUnknown {
			sawAlpineFix = true
		}
	}
	if !sawUbuntuFix || !sawAlpineFix {
		t.Fatalf("per-package exact fixes lost: %+v", reportOutcomes)
	}
	_, _ = b.queryBatchWithCache(context.Background(), []models.PackageInfo{tri[1]}, bCache, 1)
	partWarmB, err := b.queryBatchWithCache(context.Background(), tri[:2], bCache, 1)
	if err != nil || partWarmB["dup-b@0.5"][0].Fixed != plainOut["dup-b@0.5"][0].Fixed {
		t.Fatalf("partially warm bundle fixed=%+v != cold fixed=%+v (err=%v)", partWarmB["dup-b@0.5"], plainOut["dup-b@0.5"], err)
	}

	const capLimit = 2
	var sevX atomic.Value
	sevX.Store("LOW")
	var detailFetches atomic.Int32
	capSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			res := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "cap-a" {
					if sevX.Load() == "LOW" {
						res[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-CAP-OLD"}}}
						continue
					}
					vulns := make([]osvVuln, 0, capLimit+1)
					for j := 0; j < capLimit; j++ {
						vulns = append(vulns, osvVuln{ID: fmt.Sprintf("OSV-CAP-%03d", j)})
					}
					vulns = append(vulns, osvVuln{ID: "OSV-CAP-X"})
					res[i] = osvBatchResult{Vulns: vulns}
				} else {
					res[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-CAP-X"}}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
		default:
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			detailFetches.Add(1)
			sev := "MEDIUM"
			if id == "OSV-CAP-X" {
				sev = sevX.Load().(string)
			}
			_ = json.NewEncoder(w).Encode(osvVuln{ID: id, Summary: "detail", DatabaseSpecific: map[string]any{"severity": sev}})
		}
	}))
	defer capSrv.Close()
	capClient := NewOSVClient(capSrv.URL, capSrv.Client())
	capClient.detailLimit = capLimit
	pkgCapB := []models.PackageInfo{{Name: "cap-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
	pkgCapA := []models.PackageInfo{{Name: "cap-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
	keyA := osvCacheKey(osvEcosystem(pkgCapA[0]), pkgCapA[0])
	if _, rep, err := capClient.QueryBatchReport(context.Background(), pkgCapA); err != nil || rep.Incomplete() {
		t.Fatalf("prime cap-a = (%+v, %v)", rep, err)
	}
	if _, err := capClient.GetAdvisory(context.Background(), "OSV-CAP-000"); err != nil {
		t.Fatalf("prime first refresh detail: %v", err)
	}
	if _, _, err := capClient.QueryBatchReport(context.Background(), pkgCapB); err != nil {
		t.Fatalf("prime cap-b: %v", err)
	}
	if adv, err := capClient.GetAdvisory(context.Background(), "OSV-CAP-X"); err != nil || adv.Severity != models.SeverityLow {
		t.Fatalf("prime GetAdvisory = (%+v, %v), want LOW", adv, err)
	}
	capClient.mu.RLock()
	primedA := capClient.cache.entries[keyA] != nil
	capClient.mu.RUnlock()
	if !primedA {
		t.Fatal("cap-a missing before refresh")
	}
	sevX.Store("CRITICAL")
	detailFetches.Store(0)
	outCapA, repCapA, err := capClient.RefreshBatchReport(context.Background(), pkgCapA)
	if err != nil || !repCapA.DetailCapTruncated || !repCapA.DetailsTruncated || !repCapA.Incomplete() || repCapA.DetailFetchFailed {
		t.Fatalf("refresh cap-a = (%+v, %v), want DetailCapTruncated=true", repCapA, err)
	}
	if got := outCapA["cap-a@1.0"]; len(got) != capLimit+1 || got[capLimit].ID != "OSV-CAP-X" || got[capLimit].Summary != "" {
		t.Fatalf("refresh cap-a = %+v, want truncated X", got)
	}
	if gotFetches := detailFetches.Load(); gotFetches != capLimit {
		t.Fatalf("refresh cap-a fetched %d details, want %d", gotFetches, capLimit)
	}
	capClient.mu.RLock()
	cachedA := capClient.cache.entries[keyA] != nil
	cachedB := capClient.cache.entries[osvCacheKey(osvEcosystem(pkgCapB[0]), pkgCapB[0])] != nil
	rawX := capClient.rawDetails.entries["OSV-CAP-X"] != nil
	advisoryX := capClient.advisoryCache.entries["OSV-CAP-X"] != nil
	capClient.mu.RUnlock()
	if cachedA || cachedB || rawX || advisoryX {
		t.Fatalf("capped refresh retained A=%v B=%v raw X=%v advisory X=%v", cachedA, cachedB, rawX, advisoryX)
	}
	outCapB, repCapB, err := capClient.QueryBatchReport(context.Background(), pkgCapB)
	if err != nil || repCapB.Incomplete() || len(outCapB["cap-b@1.0"]) != 1 || outCapB["cap-b@1.0"][0].Severity != models.SeverityCritical {
		t.Fatalf("post-capped-refresh cap-b = (%+v, %+v, %v), want CRITICAL", outCapB["cap-b@1.0"], repCapB, err)
	}
	if adv, err := capClient.GetAdvisory(context.Background(), "OSV-CAP-X"); err != nil || adv.Severity != models.SeverityCritical {
		t.Fatalf("post-capped-refresh GetAdvisory = (%+v, %v), want CRITICAL", adv, err)
	}

	// Offline bundle plain and report queries must retain compatible third-party alias matches alongside official tuples.
	tpBundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-TP-ALIAS", Summary: "alias match", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "openssl", Ecosystem: "Ubuntu:24.04", Versions: []string{"2.0"}},
			{Name: "libssl3", Ecosystem: "", Versions: []string{"1.0"}},
		},
	}}}
	tpBundle.index()
	tpPkgs := []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "Ubuntu"},
		{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "lp-ppa-test"},
	}
	tpPlain, err := tpBundle.QueryBatch(context.Background(), tpPkgs)
	if err != nil {
		t.Fatalf("tpPlain QueryBatch: %v", err)
	}
	tpRepOut, tpOutcomes, _, err := tpBundle.QueryBatchReport(context.Background(), tpPkgs)
	if err != nil {
		t.Fatalf("tpRep QueryBatchReport: %v", err)
	}
	if len(tpPlain["openssl@1.0"]) != 1 || len(tpRepOut["openssl@1.0"]) != 1 || len(tpOutcomes) != 1 || len(tpOutcomes[0].Vulns) != 1 {
		t.Fatalf("third-party plain/report parity failed: plain=%+v repOut=%+v outcomes=%+v", tpPlain, tpRepOut, tpOutcomes)
	}

	// Public CarryForwardUnverifiedFindings wrapper must clear stale suppression state when shifting a fingerprint.
	supHost := models.Host{ID: "sup-clear-host", Hostname: "sup-clear-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	supPrevFP := Fingerprint(supHost.ID, RuleCVEPackage, "package", "openssl", "ubuntu:24.04")
	supObj := models.Suppression{ID: "sup-upper", WorkspaceID: models.DefaultWorkspaceID, HostID: supHost.ID, Fingerprint: supPrevFP}
	supPrev := map[string]models.Finding{
		supPrevFP: {
			Fingerprint: supPrevFP,
			HostID:      supHost.ID,
			RuleID:      RuleCVEPackage,
			Category:    models.CategoryCVE,
			Status:      models.FindingStatusSuppressed,
			Suppression: &supObj,
			Evidence:    map[string]any{"package": "OpenSSL", "version": "1.0", "ecosystem": "Ubuntu:24.04"},
		},
	}
	supFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
	}
	supAn := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@1.0": {{ID: "USN-2026-CLR", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7201"}}},
	}})
	supRes := supAn.Analyze(context.Background(), models.DefaultWorkspaceID, supHost, models.Snapshot{ID: "s-clr", HostID: supHost.ID, Facts: supFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{supObj})
	CarryForwardUnverifiedFindings(&supRes, supFacts, supPrev, false, false)
	var shiftedCVE *models.Finding
	for i := range supRes.Findings {
		if supRes.Findings[i].RuleID == RuleCVEPackage {
			shiftedCVE = &supRes.Findings[i]
			break
		}
	}
	if shiftedCVE == nil || shiftedCVE.Fingerprint == supPrevFP || shiftedCVE.Status != models.FindingStatusOpen || shiftedCVE.Suppression != nil {
		t.Fatalf("public CarryForwardUnverifiedFindings left stale suppression on shifted finding: %+v", shiftedCVE)
	}

	// Delayed minimal response carrying a retired batch alias must not cache after a newer refresh retires it.
	alInFlight := make(chan struct{})
	alRelease := make(chan struct{})
	var alReleaseOnce sync.Once
	unlockAl := func() { alReleaseOnce.Do(func() { close(alRelease) }) }
	var alDelayed atomic.Bool
	alDelayed.Store(true)
	alSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if len(req.Queries) == 1 && req.Queries[0].Package.Name == "al-a" && alDelayed.CompareAndSwap(true, false) {
				close(alInFlight)
				<-alRelease
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{
					{Vulns: []osvVuln{{ID: "OSV-2026-AL", Aliases: []string{"CVE-2026-1001"}}}},
				}})
				return
			}
			res := make([]osvBatchResult, len(req.Queries))
			for i := range req.Queries {
				res[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-2026-AL"}}}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
		case "/v1/vulns/OSV-2026-AL":
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID: "OSV-2026-AL", Summary: "fresh", Aliases: []string{"CVE-2026-1002"},
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer alSrv.Close()
	defer unlockAl()
	alClient := NewOSVClient(alSrv.URL, alSrv.Client())
	alDone := make(chan OSVBatchReport, 1)
	go func() {
		_, rep, _ := alClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "al-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
		alDone <- rep
	}()
	<-alInFlight
	if _, _, err := alClient.RefreshBatchReport(context.Background(), []models.PackageInfo{{Name: "al-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}); err != nil {
		t.Fatalf("refresh al-b: %v", err)
	}
	unlockAl()
	if alRep := <-alDone; !alRep.DetailFetchFailed {
		t.Fatalf("delayed minimal alias report = %+v, want DetailFetchFailed=true", alRep)
	}
	freshAlOut, freshAlRep, err := alClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "al-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
	if err != nil || freshAlRep.Incomplete() || len(freshAlOut["al-a@1.0"]) != 1 || fmt.Sprint(freshAlOut["al-a@1.0"][0].Aliases) != "[CVE-2026-1002]" {
		t.Fatalf("subsequent al-a query = (%+v, %+v, %v), want only [CVE-2026-1002] without retired alias", freshAlOut["al-a@1.0"], freshAlRep, err)
	}

	// Only the exact version inherits a historical suppression when package OSV is authoritative.
	verHost := models.Host{ID: "ver-hist-host", Hostname: "ver-hist-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	verFactsBoth := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{
			{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		},
	}
	verResBoth := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@1.0": {{ID: "USN-CURL-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7301"}}},
		"curl@2.0": {{ID: "USN-CURL-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7302"}}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, verHost, models.Snapshot{ID: "s-vb", HostID: verHost.ID, Facts: verFactsBoth}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	var v1Hist, v2Hist models.Finding
	for _, f := range verResBoth.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "1.0" {
			v1Hist = f
		} else if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "2.0" {
			v2Hist = f
		}
	}
	if v1Hist.Fingerprint == "" || v2Hist.Fingerprint == "" || v1Hist.Fingerprint == v2Hist.Fingerprint {
		t.Fatalf("expected distinct v1/v2 findings: v1=%+v v2=%+v", v1Hist, v2Hist)
	}
	v1Sup := models.Suppression{ID: "sup-curl-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: verHost.ID, Fingerprint: v1Hist.Fingerprint}
	// After v1 removed and clean scan, v2 alone becoming vulnerable must NOT inherit v1's ver:1.0 suppression.
	verFactsV2Only := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
	}
	verResV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@2.0": {{ID: "USN-CURL-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7302"}}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, verHost, models.Snapshot{ID: "s-v2", HostID: verHost.ID, Facts: verFactsV2Only}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{v1Sup})
	CarryForwardUnverifiedFindingsWithOptions(&verResV2, verFactsV2Only, nil, CarryForwardOptions{
		Host: verHost, OSVEvaluated: true, Suppressions: []models.Suppression{v1Sup}, ApplySuppressions: true,
		SuppressedHistory: map[string]models.Finding{v1Hist.Fingerprint: v1Hist},
	})
	var gotV2 *models.Finding
	for i := range verResV2.Findings {
		if verResV2.Findings[i].RuleID == RuleCVEPackage {
			gotV2 = &verResV2.Findings[i]
		}
	}
	if gotV2 == nil || gotV2.Fingerprint == v1Hist.Fingerprint || gotV2.Status != models.FindingStatusOpen {
		t.Fatalf("v2 alone inherited v1 ver:1.0 suppression: %+v (v1FP=%s)", gotV2, v1Hist.Fingerprint)
	}
	// Replacing vulnerable v2 with vulnerable v1 alone while KernelQuerySucceeded=false must restore v1's exact historical suppression.
	verFactsV1Only := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: time.Now().UTC()},
		},
	}
	verResV1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@1.0": {{ID: "USN-CURL-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7301"}}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, verHost, models.Snapshot{ID: "s-v1", HostID: verHost.ID, Facts: verFactsV1Only}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{v1Sup})
	CarryForwardUnverifiedFindingsWithOptions(&verResV1, verFactsV1Only, map[string]models.Finding{gotV2.Fingerprint: *gotV2}, CarryForwardOptions{
		Host: verHost, OSVEvaluated: true, KernelQuerySucceeded: false,
		Suppressions: []models.Suppression{v1Sup}, ApplySuppressions: true,
		SuppressedHistory: map[string]models.Finding{v1Hist.Fingerprint: v1Hist},
	})
	var gotV1 *models.Finding
	for i := range verResV1.Findings {
		if verResV1.Findings[i].RuleID == RuleCVEPackage {
			gotV1 = &verResV1.Findings[i]
		}
	}
	if gotV1 == nil || gotV1.Fingerprint != v1Hist.Fingerprint || gotV1.Status != models.FindingStatusSuppressed {
		t.Fatalf("returning v1 with KernelQuerySucceeded=false lost exact historical suppression: %+v (want FP=%s suppressed)", gotV1, v1Hist.Fingerprint)
	}
	// Unrelated package OSV failure (OSVFailed=true, OSVEvaluated=false, IncompleteOSVPackages={zlib}) must still let authoritative curl@1.0 restore its exact historical suppression.
	verResV1Partial := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@1.0": {{ID: "USN-CURL-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7301"}}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, verHost, models.Snapshot{ID: "s-v1p", HostID: verHost.ID, Facts: verFactsV1Only}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{v1Sup})
	verResV1Partial.IncompleteOSVPackages = map[string]struct{}{OSVPackageCacheKey(models.PackageInfo{Name: "zlib", Version: "1.0", Ecosystem: "Ubuntu:24.04"}): {}}
	CarryForwardUnverifiedFindingsWithOptions(&verResV1Partial, verFactsV1Only, map[string]models.Finding{gotV2.Fingerprint: *gotV2}, CarryForwardOptions{
		Host: verHost, OSVFailed: true, OSVEvaluated: false, KernelQuerySucceeded: false,
		Suppressions: []models.Suppression{v1Sup}, ApplySuppressions: true,
		SuppressedHistory: map[string]models.Finding{v1Hist.Fingerprint: v1Hist},
	})
	var gotV1P *models.Finding
	for i := range verResV1Partial.Findings {
		if verResV1Partial.Findings[i].RuleID == RuleCVEPackage {
			gotV1P = &verResV1Partial.Findings[i]
		}
	}
	if gotV1P == nil || gotV1P.Fingerprint != v1Hist.Fingerprint || gotV1P.Status != models.FindingStatusSuppressed {
		t.Fatalf("returning v1 with unrelated zlib OSV failure lost exact historical suppression: %+v (want FP=%s suppressed)", gotV1P, v1Hist.Fingerprint)
	}

	// Cross-family fixes must preserve ecosystem provenance regardless of source or order.
	tri3Bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-5055", Summary: "tri3", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "dup-b", Ecosystem: "Ubuntu:22.04", Introduced: "0", Fixed: "2.0"},
			{Name: "dup-b", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0"},
			{Name: "dup-b", Ecosystem: "Alpine:v3.20", Introduced: "0", Fixed: "3.0"},
		},
	}}}
	tri3Bundle.index()
	pU22 := models.PackageInfo{Name: "dup-b", Version: "0.5", Ecosystem: "Ubuntu:22.04"}
	pU24 := models.PackageInfo{Name: "dup-b", Version: "0.5", Ecosystem: "Ubuntu:24.04"}
	pAlp := models.PackageInfo{Name: "dup-b", Version: "0.5", Ecosystem: "Alpine:v3.20"}
	ord1, err1 := tri3Bundle.QueryBatch(context.Background(), []models.PackageInfo{pU22, pU24, pAlp})
	ord2, err2 := tri3Bundle.QueryBatch(context.Background(), []models.PackageInfo{pU22, pAlp, pU24})
	if err1 != nil || err2 != nil || len(ord1["dup-b@0.5"]) != 1 || len(ord2["dup-b@0.5"]) != 1 || !ord1["dup-b@0.5"][0].FixUnknown || !ord2["dup-b@0.5"][0].FixUnknown {
		t.Fatalf("3-tuple mixed-family coarse fix order-dependent: ord1=%+v (err=%v) ord2=%+v (err=%v)", ord1["dup-b@0.5"], err1, ord2["dup-b@0.5"], err2)
	}
	hybridBundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-HYBRID", Summary: "hybrid", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dup-b", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
	}}}
	hybridSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		res := make([]osvBatchResult, len(req.Queries))
		for i, q := range req.Queries {
			if strings.EqualFold(q.Package.Ecosystem, "Alpine:v3.20") {
				res[i] = osvBatchResult{Vulns: []osvVuln{{
					ID: "CVE-2026-HYBRID", Summary: "hybrid",
					DatabaseSpecific: map[string]any{"severity": "HIGH"},
					Affected: []osvAffected{{
						Package: osvAffectedPackage{Name: "dup-b", Ecosystem: "Alpine:v3.20"},
						Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "3.0"}}}},
					}},
				}}}
			}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
	}))
	defer hybridSrv.Close()
	hybridClient := NewOSVClient(hybridSrv.URL, hybridSrv.Client())
	hybridClient.SetOfflineBundle(hybridBundle, false)
	hybOut, hybRep, err := hybridClient.QueryBatchReport(context.Background(), []models.PackageInfo{pU24, pAlp})
	if err != nil || len(hybOut["dup-b@0.5"]) != 1 || !hybOut["dup-b@0.5"][0].FixUnknown || hybOut["dup-b@0.5"][0].Fixed != "" {
		t.Fatalf("hybrid bundle+live coarse fix = (%+v, err=%v), want FixUnknown=true Fixed=\"\"", hybOut["dup-b@0.5"], err)
	}
	var hybU24OK, hybAlpOK bool
	for _, oc := range hybRep.PerPackage {
		if strings.EqualFold(oc.Ecosystem, "Ubuntu:24.04") && len(oc.Vulns) == 1 && oc.Vulns[0].Fixed == "2.0" && !oc.Vulns[0].FixUnknown {
			hybU24OK = true
		}
		if strings.EqualFold(oc.Ecosystem, "Alpine:v3.20") && len(oc.Vulns) == 1 && oc.Vulns[0].Fixed == "3.0" && !oc.Vulns[0].FixUnknown {
			hybAlpOK = true
		}
	}
	if !hybU24OK || !hybAlpOK {
		t.Fatalf("hybrid exact PerPackage fixes lost: %+v", hybRep.PerPackage)
	}

	// Expired hybrid bundle (airgap=false) must report Incomplete()=true and preserve prior bundle-only findings source-wide.
	expSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		res := make([]osvBatchResult, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "other-pag" {
				res[i] = osvBatchResult{NextPageToken: "next-page"}
			}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
	}))
	defer expSrv.Close()
	expBundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-EXP-HYB", Summary: "bundle only", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
	}}}
	expClient := NewOSVClient(expSrv.URL, expSrv.Client())
	expClient.SetOfflineBundle(expBundle, false)
	expHost := models.Host{ID: "exp-hyb-host", Hostname: "exp-hyb-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	expFacts := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "other-pag", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		},
	}
	expRes1 := New(expClient).Analyze(context.Background(), models.DefaultWorkspaceID, expHost, models.Snapshot{ID: "s-exp1", HostID: expHost.ID, Facts: expFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	prevExp := map[string]models.Finding{}
	for _, f := range expRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			prevExp[f.Fingerprint] = f
		}
	}
	if len(prevExp) != 1 {
		t.Fatalf("expected 1 bundle-only finding before expiry, got %d", len(prevExp))
	}
	expClient.SetOfflineBundleValidator(func() bool { return false })
	expClient.ClearCache()
	// Expiry-only case (no other-pag pagination) must independently report Incomplete()=true and preserve the prior finding.
	expOnlyFacts := expFacts
	expOnlyFacts.Packages = expFacts.Packages[:1]
	_, expOnlyRep, err := expClient.QueryBatchReport(context.Background(), expOnlyFacts.Packages)
	if err != nil || !expOnlyRep.BundleExpired || !expOnlyRep.Incomplete() || len(expOnlyRep.IncompleteKeys) != 0 {
		t.Fatalf("expiry-only hybrid report = (%+v, %v), want BundleExpired=true Incomplete()=true IncompleteKeys=0", expOnlyRep, err)
	}
	expOnlyRes := New(expClient).Analyze(context.Background(), models.DefaultWorkspaceID, expHost, models.Snapshot{ID: "s-exp-only", HostID: expHost.ID, Facts: expOnlyFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	if !expOnlyRes.OSVFailed || len(expOnlyRes.IncompleteOSVPackages) != 0 {
		t.Fatalf("expiry-only hybrid analysis = (OSVFailed=%v IncompleteOSVPackages=%v), want source-wide failure", expOnlyRes.OSVFailed, expOnlyRes.IncompleteOSVPackages)
	}
	CarryForwardUnverifiedFindingsWithOptions(&expOnlyRes, expOnlyFacts, prevExp, CarryForwardOptions{
		Host: expHost, OSVFailed: expOnlyRes.OSVFailed, OSVEvaluated: expOnlyRes.OSVEvaluated,
	})
	carriedExpOnly := 0
	for _, f := range expOnlyRes.Findings {
		if f.RuleID == RuleCVEPackage {
			carriedExpOnly++
		}
	}
	if carriedExpOnly != 1 {
		t.Fatalf("expiry-only hybrid carry-forward dropped prior bundle-only finding: %+v", expOnlyRes.Findings)
	}
	// Mixed-failure case (expiry + unrelated pagination) must still remain source-wide incomplete.
	expClient.ClearCache()
	_, expRep, err := expClient.QueryBatchReport(context.Background(), expFacts.Packages)
	if err != nil || !expRep.BundleExpired || !expRep.Incomplete() {
		t.Fatalf("expired hybrid report = (%+v, %v), want BundleExpired=true Incomplete()=true", expRep, err)
	}
	expRes2 := New(expClient).Analyze(context.Background(), models.DefaultWorkspaceID, expHost, models.Snapshot{ID: "s-exp2", HostID: expHost.ID, Facts: expFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	if !expRes2.OSVFailed || len(expRes2.IncompleteOSVPackages) != 0 {
		t.Fatalf("expired hybrid analysis = (OSVFailed=%v IncompleteOSVPackages=%v), want source-wide failure", expRes2.OSVFailed, expRes2.IncompleteOSVPackages)
	}
	CarryForwardUnverifiedFindingsWithOptions(&expRes2, expFacts, prevExp, CarryForwardOptions{
		Host: expHost, OSVFailed: expRes2.OSVFailed, OSVEvaluated: expRes2.OSVEvaluated,
	})
	carriedExp := 0
	for _, f := range expRes2.Findings {
		if f.RuleID == RuleCVEPackage {
			carriedExp++
		}
	}
	if carriedExp != 1 {
		t.Fatalf("expired hybrid carry-forward dropped prior bundle-only finding: %+v", expRes2.Findings)
	}

	// Metadata-less packages (empty Manager & Ecosystem) must preserve effective OSV lookup identity for partial restoration.
	noMetaHost := models.Host{ID: "nometa-host", Hostname: "nometa-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	noMetaBoth := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
		},
		Packages: []models.PackageInfo{
			{Name: "curl", Version: "1.0"},
			{Name: "curl", Version: "2.0"},
		},
	}
	nmBothRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@1.0": {{ID: "CVE-2026-7401", Severity: models.SeverityHigh}},
		"curl@2.0": {{ID: "CVE-2026-7402", Severity: models.SeverityHigh}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-nmb", HostID: noMetaHost.ID, Facts: noMetaBoth}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	var nmV1, nmV2 models.Finding
	for _, f := range nmBothRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "1.0" {
			nmV1 = f
		} else if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "2.0" {
			nmV2 = f
		}
	}
	if nmV1.Fingerprint == "" || nmV2.Fingerprint == "" || nmV1.Fingerprint == nmV2.Fingerprint {
		t.Fatalf("metadata-less v1/v2 findings missing or collided: v1=%+v v2=%+v", nmV1, nmV2)
	}
	nmSup := models.Suppression{ID: "sup-nm-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: noMetaHost.ID, Fingerprint: nmV1.Fingerprint}
	for _, ecoVal := range []string{"", " "} {
		nmFactsV1 := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			},
			Packages: []models.PackageInfo{{Name: "curl", Version: "1.0", Ecosystem: ecoVal}},
		}
		nmResV1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "CVE-2026-7401", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-nmv1", HostID: noMetaHost.ID, Facts: nmFactsV1}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{nmSup})
		nmResV1.IncompleteOSVPackages = map[string]struct{}{OSVPackageCacheKey(models.PackageInfo{Name: "zlib", Version: "1.0", Ecosystem: "Ubuntu:24.04"}): {}}
		CarryForwardUnverifiedFindingsWithOptions(&nmResV1, nmFactsV1, map[string]models.Finding{nmV2.Fingerprint: nmV2}, CarryForwardOptions{
			Host: noMetaHost, OSVFailed: true, OSVEvaluated: false, KernelQuerySucceeded: false,
			Suppressions: []models.Suppression{nmSup}, ApplySuppressions: true,
			SuppressedHistory: map[string]models.Finding{nmV1.Fingerprint: nmV1},
		})
		var gotNMV1 *models.Finding
		for i := range nmResV1.Findings {
			if nmResV1.Findings[i].RuleID == RuleCVEPackage {
				gotNMV1 = &nmResV1.Findings[i]
			}
		}
		if gotNMV1 == nil || gotNMV1.Fingerprint != nmV1.Fingerprint || gotNMV1.Status != models.FindingStatusSuppressed {
			t.Fatalf("metadata-less (eco=%q) returning v1 with unrelated zlib failure = %+v, want restored suppressed FP %s", ecoVal, gotNMV1, nmV1.Fingerprint)
		}
	}

	// Exposed metadata-less nginx@1.0 upgrading to nginx@2.0 with empty paginated OSV must preserve both RuleCVEPackage and RuleToxicPublicService.
	nmToxPagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		res := make([]osvBatchResult, len(req.Queries))
		for i := range req.Queries {
			res[i] = osvBatchResult{NextPageToken: "page-2"}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
	}))
	defer nmToxPagSrv.Close()
	nmToxFacts1 := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Ports: []models.ListeningSocket{
			{Port: 443, Protocol: "tcp", BindAddress: "0.0.0.0", Process: "nginx", Public: true},
		},
		Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0"}},
	}
	nmToxRes1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"nginx@1.0": {{ID: "CVE-2026-7450", Severity: models.SeverityHigh}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-nmtox1", HostID: noMetaHost.ID, Facts: nmToxFacts1}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	prevNMTox := map[string]models.Finding{}
	var sawPkg1, sawTox1 bool
	for _, f := range nmToxRes1.Findings {
		prevNMTox[f.Fingerprint] = f
		if f.RuleID == RuleCVEPackage {
			sawPkg1 = true
		} else if f.RuleID == RuleToxicPublicService {
			sawTox1 = true
		}
	}
	if !sawPkg1 || !sawTox1 {
		t.Fatalf("initial metadata-less exposed nginx findings missing pkg=%v tox=%v", sawPkg1, sawTox1)
	}
	for _, upgCase := range []struct {
		name     string
		eco      string
		nonEmpty bool
	}{
		{"empty_blank", "", false},
		{"empty_explicit_linux", "Linux", false},
		{"nonempty_explicit_linux", "Linux", true},
	} {
		pagSrvCase := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			res := make([]osvBatchResult, len(req.Queries))
			for i := range req.Queries {
				if upgCase.nonEmpty {
					res[i] = osvBatchResult{
						NextPageToken: "page-2",
						Vulns: []osvVuln{{
							ID:               "CVE-2026-7451",
							Summary:          "partial low",
							DatabaseSpecific: map[string]any{"severity": "LOW"},
						}},
					}
				} else {
					res[i] = osvBatchResult{NextPageToken: "page-2"}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
		}))
		nmToxFacts2 := nmToxFacts1
		nmToxFacts2.Packages = []models.PackageInfo{{Name: "nginx", Version: "2.0", Ecosystem: upgCase.eco}}
		nmToxRes2 := New(NewOSVClient(pagSrvCase.URL, pagSrvCase.Client())).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-nmtox2-" + upgCase.name, HostID: noMetaHost.ID, Facts: nmToxFacts2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		pagSrvCase.Close()
		CarryForwardUnverifiedFindingsWithOptions(&nmToxRes2, nmToxFacts2, prevNMTox, CarryForwardOptions{
			Host: noMetaHost, OSVFailed: nmToxRes2.OSVFailed, OSVEvaluated: nmToxRes2.OSVEvaluated,
		})
		var pkgCount, toxCount int
		var pkgVer string
		for _, f := range nmToxRes2.Findings {
			if f.RuleID == RuleCVEPackage {
				pkgCount++
				pkgVer = graphEvidenceString(f.Evidence, "version")
			} else if f.RuleID == RuleToxicPublicService {
				toxCount++
			}
		}
		if pkgCount != 1 || pkgVer != "1.0" || toxCount != 1 {
			t.Fatalf("incomplete metadata-less upgrade (%s) = (pkgCount=%d pkgVer=%q toxCount=%d), want (1, 1.0, 1): %+v", upgCase.name, pkgCount, pkgVer, toxCount, nmToxRes2.Findings)
		}
	}

	// Implicit and explicit Linux versions must keep separate fingerprints and suppressions.
	linBothFacts := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{
			{Name: "curl", Version: "1.0"},
			{Name: "curl", Version: "2.0", Ecosystem: "Linux"},
		},
	}
	linBothRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@1.0": {{ID: "CVE-2026-7511", Severity: models.SeverityHigh}},
		"curl@2.0": {{ID: "CVE-2026-7512", Severity: models.SeverityHigh}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-linboth", HostID: noMetaHost.ID, Facts: linBothFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	linFPs := map[string]string{}
	for _, f := range linBothRes.Findings {
		if f.RuleID == RuleCVEPackage {
			linFPs[graphEvidenceString(f.Evidence, "version")] = f.Fingerprint
		}
	}
	if len(linFPs) != 2 || linFPs["1.0"] == linFPs["2.0"] {
		t.Fatalf("implicit/explicit Linux coinstalled fingerprints collided: %+v", linFPs)
	}
	linSoleV1Facts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{Name: "curl", Version: "1.0"}},
	}
	linSoleV1Res := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@1.0": {{ID: "CVE-2026-7511", Severity: models.SeverityHigh}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-lins1", HostID: noMetaHost.ID, Facts: linSoleV1Facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	var linV1Finding models.Finding
	for _, f := range linSoleV1Res.Findings {
		if f.RuleID == RuleCVEPackage {
			linV1Finding = f
		}
	}
	if linV1Finding.Fingerprint == "" {
		t.Fatal("missing implicit curl@1.0 finding")
	}
	linV1Sup := models.Suppression{ID: "sup-lin-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: noMetaHost.ID, Fingerprint: linV1Finding.Fingerprint}
	linV1Finding.Status = models.FindingStatusSuppressed
	linV1Finding.Suppression = &linV1Sup
	linRetainV1Facts := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
		},
		Packages: []models.PackageInfo{
			{Name: "curl", Version: "1.0", Ecosystem: "Linux"},
			{Name: "curl", Version: "2.0"},
		},
	}
	linRetainRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@2.0": {{ID: "CVE-2026-7512", Severity: models.SeverityHigh}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-linret", HostID: noMetaHost.ID, Facts: linRetainV1Facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{linV1Sup})
	CarryForwardUnverifiedFindingsWithOptions(&linRetainRes, linRetainV1Facts, map[string]models.Finding{linV1Finding.Fingerprint: linV1Finding}, CarryForwardOptions{
		Host: noMetaHost, OSVEvaluated: true, Suppressions: []models.Suppression{linV1Sup}, ApplySuppressions: true, SuppressionNow: time.Now().UTC(),
	})
	var gotLinV2 *models.Finding
	for i := range linRetainRes.Findings {
		if linRetainRes.Findings[i].RuleID == RuleCVEPackage {
			gotLinV2 = &linRetainRes.Findings[i]
		}
	}
	if gotLinV2 == nil || gotLinV2.Fingerprint == linV1Finding.Fingerprint || gotLinV2.Status != models.FindingStatusOpen {
		t.Fatalf("implicit v2 inherited suppressed explicit-Linux v1 suppression: %+v (v1FP=%s)", gotLinV2, linV1Finding.Fingerprint)
	}

	// Equivalent RPM zero-epoch targets (0:1.0 vs 1.0) must merge into one target with merged CVEs instead of emitting duplicate fingerprints.
	rpmEpochFacts := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4"},
		Packages: []models.PackageInfo{
			{Name: "curl", Version: "0:1.0", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
			{Name: "curl", Version: "1.0", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
		},
	}
	rpmEpochRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@0:1.0": {{ID: "RHSA-2026-E1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7521"}}},
		"curl@1.0":   {{ID: "RHSA-2026-E2", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-7522"}}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-rpmep", HostID: noMetaHost.ID, Facts: rpmEpochFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	var rpmEpochCVEs []models.Finding
	for _, f := range rpmEpochRes.Findings {
		if f.RuleID == RuleCVEPackage {
			rpmEpochCVEs = append(rpmEpochCVEs, f)
		}
	}
	if len(rpmEpochCVEs) != 1 || !slices.Contains(rpmEpochCVEs[0].CVEIDs, "CVE-2026-7521") || !slices.Contains(rpmEpochCVEs[0].CVEIDs, "CVE-2026-7522") {
		t.Fatalf("equivalent RPM 0:1.0 and 1.0 emitted %d findings (%+v), want 1 merged finding with both CVEs", len(rpmEpochCVEs), rpmEpochCVEs)
	}

	// Equivalent ecosystem spellings must keep coinstalled versions and suppressions separate.
	for _, tc := range []struct {
		name, eco1, eco2 string
	}{
		{"blank_vs_space", "", " "},
		{"alpine_alias", "Alpine:3.20", "Alpine:v3.20"},
	} {
		eqFactsBoth := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "1.0", Ecosystem: tc.eco1},
				{Name: "curl", Version: "2.0", Ecosystem: tc.eco2},
			},
		}
		eqResBoth := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "CVE-2026-7501", Severity: models.SeverityHigh}},
			"curl@2.0": {{ID: "CVE-2026-7502", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-eqb-" + tc.name, HostID: noMetaHost.ID, Facts: eqFactsBoth}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var eqV1, eqV2 models.Finding
		for _, f := range eqResBoth.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "1.0" {
				eqV1 = f
			} else if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "2.0" {
				eqV2 = f
			}
		}
		if eqV1.Fingerprint == "" || eqV2.Fingerprint == "" || !evidenceBool(eqV1.Evidence, "version_disambiguated") || !evidenceBool(eqV2.Evidence, "version_disambiguated") {
			t.Fatalf("%s coinstalled versions missing version_disambiguated: v1=%+v v2=%+v", tc.name, eqV1, eqV2)
		}
		eqSup := models.Suppression{ID: "sup-eq-" + tc.name, WorkspaceID: models.DefaultWorkspaceID, HostID: noMetaHost.ID, Fingerprint: eqV1.Fingerprint}
		eqFactsV2 := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "curl", Version: "2.0", Ecosystem: tc.eco2}},
		}
		eqResV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@2.0": {{ID: "CVE-2026-7502", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-eqv2-" + tc.name, HostID: noMetaHost.ID, Facts: eqFactsV2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{eqSup})
		CarryForwardUnverifiedFindingsWithOptions(&eqResV2, eqFactsV2, nil, CarryForwardOptions{
			Host: noMetaHost, OSVEvaluated: true, Suppressions: []models.Suppression{eqSup}, ApplySuppressions: true,
			SuppressedHistory: map[string]models.Finding{eqV1.Fingerprint: eqV1},
		})
		var gotEqV2 *models.Finding
		for i := range eqResV2.Findings {
			if eqResV2.Findings[i].RuleID == RuleCVEPackage {
				gotEqV2 = &eqResV2.Findings[i]
			}
		}
		if gotEqV2 == nil || gotEqV2.Fingerprint == eqV1.Fingerprint || gotEqV2.Status != models.FindingStatusOpen {
			t.Fatalf("%s sole v2 inherited v1 suppression: %+v (v1FP=%s)", tc.name, gotEqV2, eqV1.Fingerprint)
		}
	}

	// Equivalent ecosystem spellings preserve single-version suppressions regardless of kernel closure.
	for _, kernelOK := range []bool{false, true} {
		dirNow := time.Now().UTC().Truncate(time.Second)
		dirHost := models.Host{ID: "dir-alp-host", Hostname: "dir-alp-host", OS: "linux", Distro: "alpine", DistroVersion: "3.20", Kernel: "6.6.32-0-lts", Arch: "x86_64"}
		mkDirFacts := func(curlPkg models.PackageInfo) models.SnapshotFacts {
			facts := models.SnapshotFacts{
				Host: models.HostMetadata{OS: "linux", Distro: "alpine", DistroVersion: "3.20", Kernel: "6.6.32-0-lts", KernelVersion: "6.6.32-0-lts", Arch: "x86_64"},
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: dirNow},
				},
				Packages: []models.PackageInfo{curlPkg},
			}
			if kernelOK {
				obs := &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &dirNow}
				facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
				facts.AgentCapabilities = []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture}
				facts.Host.KernelObservation = obs
				facts.Host.KernelLivepatch = &models.KernelLivepatchInfo{State: models.ObservationStateAbsent}
				facts.CollectorReports = map[string]models.CollectorReport{
					"host":     lane4aKernelTestReport(dirNow, models.CapabilityKernelPosture),
					"packages": lane4aKernelTestReport(dirNow),
				}
				facts.Packages = append(facts.Packages, models.PackageInfo{
					Name: "linux-lts", Version: "6.6.32-r0", Arch: "x86_64", Ecosystem: "Alpine:v3.20", Manager: "apk",
				})
			}
			return facts
		}
		dirFacts1 := mkDirFacts(models.PackageInfo{Name: "curl", Version: "1.0", Ecosystem: "Alpine:3.20", Manager: "apk"})
		dirRes1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "CVE-2026-7601", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, dirHost, models.Snapshot{ID: "s-dir1", HostID: dirHost.ID, CreatedAt: dirNow, CollectedAt: dirNow, Facts: dirFacts1}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var dir1 models.Finding
		for _, f := range dirRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				dir1 = f
			}
		}
		if dir1.Fingerprint == "" {
			t.Fatal("expected initial curl@1.0 Alpine:3.20 finding")
		}
		dirSup := models.Suppression{ID: "sup-dir-alp", WorkspaceID: models.DefaultWorkspaceID, HostID: dirHost.ID, Fingerprint: dir1.Fingerprint}
		ApplySuppressions(dirRes1.Findings, dirHost.ID, []models.Suppression{dirSup}, dirNow)
		dir1.Status = models.FindingStatusSuppressed
		dir1.Suppression = &dirSup
		dirFacts2 := mkDirFacts(models.PackageInfo{Name: "curl", Version: "2.0", Ecosystem: "Alpine:v3.20", Manager: "apk"})
		dirRes2 := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@2.0": {{ID: "CVE-2026-7602", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, dirHost, models.Snapshot{ID: "s-dir2", HostID: dirHost.ID, CreatedAt: dirNow, CollectedAt: dirNow, Facts: dirFacts2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{dirSup})
		CarryForwardUnverifiedFindingsWithOptions(&dirRes2, dirFacts2, map[string]models.Finding{dir1.Fingerprint: dir1}, CarryForwardOptions{
			Host: dirHost, OSVEvaluated: true, KernelQuerySucceeded: kernelOK, ReferenceNow: dirNow,
			Suppressions: []models.Suppression{dirSup}, ApplySuppressions: true, SuppressionNow: dirNow,
		})
		var gotDir2 *models.Finding
		for i := range dirRes2.Findings {
			if dirRes2.Findings[i].RuleID == RuleCVEPackage {
				gotDir2 = &dirRes2.Findings[i]
			}
		}
		if gotDir2 == nil || gotDir2.Evidence["version"] != "2.0" || gotDir2.Fingerprint != dir1.Fingerprint || gotDir2.Status != models.FindingStatusSuppressed {
			t.Fatalf("direct Alpine:3.20->Alpine:v3.20 upgrade (kernelOK=%v) = %+v, want v2.0 suppressed with FP=%s", kernelOK, gotDir2, dir1.Fingerprint)
		}
	}
}

func TestOSVAirgapWithoutBundleMarksOSVUnavailable(t *testing.T) {
	t.Parallel()
	agNow := time.Now().UTC()
	agHost := models.Host{ID: "ag-host", Hostname: "ag-host", Distro: "ubuntu", DistroVersion: "24.04"}
	agFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "ag-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: agNow},
		},
	}
	client := NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(nil, true)
	pol := models.DefaultPolicy(models.DefaultWorkspaceID)
	pol.EnableOSV = true
	res := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, agHost, models.Snapshot{ID: "s-ag", HostID: agHost.ID, CreatedAt: agNow, CollectedAt: agNow, Facts: agFacts}, nil, pol, nil)
	if res.OSVFailed || res.OSVEvaluated || !res.OSVUnavailable {
		t.Fatalf("airgap flags = failed:%v evaluated:%v unavailable:%v, want false/false/true", res.OSVFailed, res.OSVEvaluated, res.OSVUnavailable)
	}
	prevFP := Fingerprint(agHost.ID, RuleCVEPackage, "package", "curl", "ubuntu:24.04")
	prev := models.Finding{
		Fingerprint: prevFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-7701"},
		Evidence: map[string]any{"package": "curl", "version": "1.0", "ecosystem": "Ubuntu:24.04", "evidence_snapshot_id": "s-prev"},
	}
	CarryForwardUnverifiedFindingsWithOptions(&res, agFacts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
		Host: agHost, ReferenceNow: agNow, CheckFreshness: true,
		OSVFailed: res.OSVFailed, OSVEvaluated: res.OSVEvaluated, OSVUnavailable: res.OSVUnavailable, KernelQuerySucceeded: res.KernelQuerySucceeded,
	})
	var got *models.Finding
	for i := range res.Findings {
		if res.Findings[i].RuleID == RuleCVEPackage {
			got = &res.Findings[i]
		}
	}
	if got == nil || got.Fingerprint != prevFP || got.Evidence["evidence_carried_forward"] != true {
		t.Fatalf("airgap without bundle dropped non-kernel CVE: %+v", res.Findings)
	}
}

func TestOSVLegacyMetadataLessFindingPriorInventory(t *testing.T) {
	t.Parallel()
	legNow := time.Now().UTC()
	legHost := models.Host{ID: "leg-lin-host", Hostname: "leg-lin-host", Distro: "ubuntu", DistroVersion: "24.04"}
	prevPkgs := []models.PackageInfo{{Name: "nginx", Version: "1.0"}}
	prevFP := Fingerprint(legHost.ID, RuleCVEPackage, "package", "nginx", "")
	prevFnd := models.Finding{
		Fingerprint: prevFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-7710"},
		Evidence: map[string]any{"package": "nginx", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "s-leg1"},
	}
	facts2 := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "leg-lin-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{Name: "nginx", Version: "2.0", Ecosystem: "Linux"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: legNow},
		},
	}
	pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"OSV-LEG-2","summary":"partial","aliases":["CVE-2026-7711"],"database_specific":{"severity":"MEDIUM"}}],"next_page_token":"tok"}]}`))
	}))
	defer pagSrv.Close()
	res2 := New(NewOSVClient(pagSrv.URL, pagSrv.Client())).Analyze(context.Background(), models.DefaultWorkspaceID, legHost, models.Snapshot{ID: "s-leg2", HostID: legHost.ID, CreatedAt: legNow, CollectedAt: legNow, Facts: facts2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&res2, facts2, map[string]models.Finding{prevFP: prevFnd}, CarryForwardOptions{
		Host: legHost, ReferenceNow: legNow, OSVFailed: res2.OSVFailed, OSVEvaluated: res2.OSVEvaluated,
		PreviousPackages: prevPkgs,
	})
	var cves []models.Finding
	for _, f := range res2.Findings {
		if f.RuleID == RuleCVEPackage {
			cves = append(cves, f)
		}
	}
	if len(cves) != 1 || cves[0].Fingerprint != prevFP || cves[0].Evidence["version"] != "1.0" || cves[0].Evidence["evidence_carried_forward"] != true {
		t.Fatalf("legacy metadata-less upgrade findings = %+v, want sole carried v1.0", cves)
	}
}

func TestOSVAirgapWithoutBundlePreservesOfflineFinding(t *testing.T) {
	t.Parallel()
	tpNow := time.Now().UTC()
	tpHost := models.Host{ID: "tp-ag-host", Hostname: "tp-ag-host", Distro: "ubuntu", DistroVersion: "24.04"}
	tpFacts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "tp-ag-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{
			Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "lp-ppa-test",
		}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: tpNow},
		},
	}
	if OSVQueryEligible(tpFacts.Packages[0]) {
		t.Fatal("expected lp-ppa-test package to be OSV-ineligible")
	}
	agClient := NewOSVClient("http://127.0.0.1:1", nil)
	agClient.SetOfflineBundle(nil, true)
	pol := models.DefaultPolicy(models.DefaultWorkspaceID)
	pol.EnableOSV = true
	res := New(agClient).Analyze(context.Background(), models.DefaultWorkspaceID, tpHost, models.Snapshot{ID: "s-tpag", HostID: tpHost.ID, CreatedAt: tpNow, CollectedAt: tpNow, Facts: tpFacts}, nil, pol, nil)
	if res.OSVFailed || !res.OSVUnavailable {
		t.Fatalf("third-party airgap flags = failed:%v unavailable:%v, want false/true", res.OSVFailed, res.OSVUnavailable)
	}
	prevFP := Fingerprint(tpHost.ID, RuleCVEPackage, "package", "widget", "ubuntu:24.04")
	prev := models.Finding{
		Fingerprint: prevFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-7801"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "Ubuntu:24.04"},
	}
	CarryForwardUnverifiedFindingsWithOptions(&res, tpFacts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
		Host: tpHost, ReferenceNow: tpNow, CheckFreshness: true,
		OSVFailed: res.OSVFailed, OSVEvaluated: res.OSVEvaluated, OSVUnavailable: res.OSVUnavailable,
	})
	var kept bool
	for _, f := range res.Findings {
		if f.Fingerprint == prevFP {
			kept = true
		}
	}
	if !kept {
		t.Fatalf("third-party-only airgap host dropped offline advisory finding: %+v", res.Findings)
	}
}

func TestOSVCachedDetailInvalidationDuringBatch(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"refresh sibling", "clear cache"} {
		t.Run(action, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			var sharedCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/querybatch":
					var req osvBatchRequest
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					priorityTestWriteOSVBatch(t, w, req, func(q osvQuerySpec) osvBatchResult {
						if q.Package.Name == "slow" {
							return osvBatchResult{Vulns: []osvVuln{{ID: "OSV-SLOW"}}}
						}
						return osvBatchResult{Vulns: []osvVuln{{ID: "OSV-SHARED"}}}
					})
				case "/v1/vulns/OSV-SLOW":
					close(started)
					<-release
					_ = json.NewEncoder(w).Encode(osvVuln{ID: "OSV-SLOW", Summary: "slow"})
				case "/v1/vulns/OSV-SHARED":
					_ = json.NewEncoder(w).Encode(osvVuln{ID: "OSV-SHARED", Summary: fmt.Sprintf("revision %d", sharedCalls.Add(1))})
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			defer unblock()
			client := NewOSVClient(srv.URL, srv.Client())
			client.maxCacheEntries = 1
			client.detailLimit = 1
			owner := models.PackageInfo{Name: "owner", Version: "1", Ecosystem: "Ubuntu"}
			slow := models.PackageInfo{Name: "slow", Version: "1", Ecosystem: "Ubuntu"}
			target := models.PackageInfo{Name: "target", Version: "1", Ecosystem: "Ubuntu"}
			key := osvCacheKey(osvEcosystem(target), target)
			if _, rep, err := client.QueryBatchReport(t.Context(), []models.PackageInfo{owner}); err != nil || rep.Incomplete() {
				t.Fatalf("prime shared detail = %+v, err=%v", rep, err)
			}
			type result struct {
				report OSVBatchReport
				err    error
			}
			done := make(chan result, 1)
			go func() {
				_, rep, err := client.QueryBatchReport(t.Context(), []models.PackageInfo{slow, target})
				done <- result{rep, err}
			}()
			select {
			case <-started:
			case early := <-done:
				t.Fatalf("batch completed before slow fetch: %+v", early)
			}
			client.mu.RLock()
			active := client.activePkgVulnIDs[key]["OSV-SHARED"]
			held := client.detailEpochs.active["OSV-SHARED"]
			evicted := client.rawDetails.entries["OSV-SHARED"] == nil
			client.mu.RUnlock()
			if active != 1 || held != 1 || !evicted || sharedCalls.Load() != 1 {
				t.Fatalf("snapshot after history eviction: active=%d held=%d evicted=%v calls=%d", active, held, evicted, sharedCalls.Load())
			}
			if action == "refresh sibling" {
				if _, rep, err := client.RefreshBatchReport(t.Context(), []models.PackageInfo{owner}); err != nil || rep.Incomplete() {
					t.Fatalf("refresh sibling = %+v, err=%v", rep, err)
				}
			} else {
				client.ClearCache()
			}
			unblock()
			got := <-done
			if got.err != nil || !got.report.DetailFetchFailed || got.report.DetailCapTruncated || !got.report.IncompleteKeys[OSVPackageCacheKey(target)] {
				t.Fatalf("stale snapshot report = %+v, err=%v", got.report, got.err)
			}
			client.mu.RLock()
			cached := client.cache.entries[key] != nil
			owners, epochs := len(client.activePkgVulnIDs), len(client.detailEpochs.active)
			client.mu.RUnlock()
			if cached || owners != 0 || epochs != 0 {
				t.Fatalf("stale snapshot cached=%v active owners=%d detail epochs=%d", cached, owners, epochs)
			}
		})
	}
}

func TestOSVInvalidatedOwnerDoesNotSpendDetailBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		refresh bool
	}{
		{name: "ordinary", refresh: false},
		{name: "refresh", refresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			var details atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/querybatch" {
					var req osvBatchRequest
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					if len(req.Queries) == 1 {
						_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{}}})
						return
					}
					close(started)
					<-release
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{
						{Vulns: []osvVuln{{ID: "OSV-OBSOLETE"}, {ID: "osv-shared"}}},
						{Vulns: []osvVuln{{ID: "OSV-SHARED"}}},
					}})
					return
				}
				details.Add(1)
				if r.URL.Path != "/v1/vulns/OSV-SHARED" {
					t.Errorf("unexpected detail GET %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(osvVuln{ID: "OSV-SHARED", Summary: "shared"})
			}))
			defer srv.Close()
			defer unblock()
			client := NewOSVClient(srv.URL, srv.Client())
			client.detailLimit = 1
			pkgs := []models.PackageInfo{
				{Name: "obsolete", Version: "1", Ecosystem: "Ubuntu"},
				{Name: "current", Version: "1", Ecosystem: "Ubuntu"},
			}
			done := make(chan OSVBatchReport, 1)
			go func() {
				var (
					rep OSVBatchReport
					err error
				)
				if tc.refresh {
					_, rep, err = client.RefreshBatchReport(t.Context(), pkgs)
				} else {
					_, rep, err = client.QueryBatchReport(t.Context(), pkgs)
				}
				if err != nil {
					t.Errorf("%s query: %v", tc.name, err)
				}
				done <- rep
			}()
			<-started
			if _, rep, err := client.RefreshBatchReport(t.Context(), pkgs[:1]); err != nil || rep.Incomplete() {
				t.Fatalf("refresh = %+v, err=%v", rep, err)
			}
			unblock()
			rep := <-done
			if !rep.DetailFetchFailed || rep.DetailCapTruncated || !rep.IncompleteKeys[OSVPackageCacheKey(pkgs[0])] || len(rep.IncompleteKeys) != 1 || details.Load() != 1 {
				t.Fatalf("superseded owner report = %+v, details=%d", rep, details.Load())
			}
		})
	}
}

func TestOSVFullCacheBatchInlineAndMinimal(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/querybatch" {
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
				case "inline-x":
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "OSV-FC-X", "summary": "inline x",
						"database_specific": map[string]any{"severity": "MEDIUM"},
					}}}
				case "minimal-y":
					results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-FC-Y"}}}
				default:
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "OSV-FC-" + q.Package.Name, "summary": "seed",
						"database_specific": map[string]any{"severity": "LOW"},
					}}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		if r.URL.Path == "/v1/vulns/OSV-FC-Y" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "OSV-FC-Y", "summary": "detail y",
				"aliases":           []string{"CVE-2026-7810"},
				"database_specific": map[string]any{"severity": "HIGH"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	client := NewOSVClient(srv.URL, srv.Client())
	client.maxCacheEntries = 2
	seed1 := models.PackageInfo{Name: "seed1", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	seed2 := models.PackageInfo{Name: "seed2", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{seed1, seed2}); err != nil {
		t.Fatalf("seed full cache: %v", err)
	}
	pkgX := models.PackageInfo{Name: "inline-x", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	pkgY := models.PackageInfo{Name: "minimal-y", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	out, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgX, pkgY})
	if err != nil || rep.DetailFetchFailed || rep.Incomplete() {
		t.Fatalf("full cache batch rep=%+v err=%v, want complete without DetailFetchFailed", rep, err)
	}
	if len(out["inline-x@1.0"]) != 1 || len(out["minimal-y@1.0"]) != 1 {
		t.Fatalf("full cache batch out=%+v, want both packages", out)
	}
}
