package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func lane4aKernelTestReport(now time.Time, caps ...string) models.CollectorReport {
	obs := now.Add(-30 * time.Second)
	return models.CollectorReport{
		Status:          models.CollectorStatusComplete,
		StartedAt:       now.Add(-2 * time.Minute),
		CollectedAt:     now.Add(-time.Minute),
		Authoritative:   true,
		CoverageVersion: models.CurrentCoverageVersion,
		SchemaVersion:   models.CurrentObservationSchemaVersion,
		Capabilities:    caps,
		Observation: &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &obs,
		},
	}
}

func lane4aKernelTestFacts(now time.Time, runningRelease, runningBuild string, packages []models.PackageInfo) models.SnapshotFacts {
	obs := now.Add(-30 * time.Second)
	return models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
		Host: models.HostMetadata{
			Hostname:          "web1",
			OS:                "linux",
			Distro:            "debian",
			DistroVersion:     "12.5",
			Kernel:            runningRelease,
			KernelVersion:     "Linux version " + runningRelease,
			KernelBuild:       runningBuild,
			Arch:              "amd64",
			KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obs},
			KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
		},
		Packages: packages,
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		CollectorReports: map[string]models.CollectorReport{
			"host":     lane4aKernelTestReport(now, models.CapabilityKernelPosture),
			"packages": lane4aKernelTestReport(now),
		},
	}
}

func lane4aDebianKernelPackage(name, version string) models.PackageInfo {
	return models.PackageInfo{Name: name, Version: version, Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"}
}

func TestAnalyzeRunningKernelSourceMappingAndReboot(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_kernel", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	rec := &recordingOSV{vulns: map[string][]Vulnerability{
		"linux@6.1.119-1": {{
			ID:       "DSA-5678-1",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2024-9999"},
			Fixed:    "6.1.120-1",
		}},
	}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	res := New(rec).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)

	if len(rec.packages) != 2 {
		t.Fatalf("queried packages = %+v, want running image and source package", rec.packages)
	}
	queriedKeys := map[string]models.PackageInfo{}
	for _, pkg := range rec.packages {
		queriedKeys[pkgKey(pkg)] = pkg
	}
	running, ok := queriedKeys["linux-image-6.1.0-27-amd64@6.1.119-1"]
	if !ok || running.Ecosystem != "Debian:12" {
		t.Fatalf("running package query = %+v", running)
	}
	source, ok := queriedKeys["linux@6.1.119-1"]
	if !ok || source.Ecosystem != "Debian:12" {
		t.Fatalf("source package query = %+v", source)
	}
	if _, ok := queriedKeys["linux-image-6.1.0-28-amd64@6.1.120-1"]; ok {
		t.Fatalf("installed non-running kernel package was queried: %+v", rec.packages)
	}

	cves := ruleFindings(res.Findings, RuleCVEPackage)
	if len(cves) != 1 {
		t.Fatalf("cve findings = %d, want 1 canonical running kernel finding: %+v", len(cves), cves)
	}
	cve := cves[0]
	assertSeverity(t, cve, models.SeverityHigh)
	if cve.Evidence["package"] != "linux-image-6.1.0-27-amd64" || cve.Evidence["version"] != "6.1.119-1" || cve.Evidence["ecosystem"] != "Debian:12" {
		t.Fatalf("canonical package evidence = %+v", cve.Evidence)
	}
	if cve.Evidence["kernel_package"] != true || cve.Evidence["source_package"] != "linux" || cve.Evidence["manager"] != "dpkg" {
		t.Fatalf("kernel metadata = %+v", cve.Evidence)
	}
	if cve.Evidence["running_kernel"] != "6.1.0-27-amd64" || cve.Evidence["running_kernel_version"] != "6.1.119-1" || cve.Evidence["running_kernel_build"] != "6.1.119-1" {
		t.Fatalf("running kernel metadata = %+v", cve.Evidence)
	}
	if cve.Evidence["kernel_reboot_required"] != true || cve.Evidence["installed_kernel_version"] != "6.1.120-1" {
		t.Fatalf("reboot metadata = %+v", cve.Evidence)
	}
	if !strings.Contains(strings.ToLower(cve.Remediation), "reboot") || cve.RemediationCmd != "sudo reboot" {
		t.Fatalf("remediation = %q / %q, want reboot guidance", cve.Remediation, cve.RemediationCmd)
	}
	fixes, ok := cve.Evidence["advisory_fixes"].([]models.PackageFixRequirement)
	if !ok || len(fixes) != 2 {
		t.Fatalf("advisory_fixes = %#v, want DSA and CVE requirements", cve.Evidence["advisory_fixes"])
	}
	fixByID := map[string]models.PackageFixRequirement{}
	for _, fix := range fixes {
		fixByID[fix.AdvisoryID] = fix
	}
	for _, id := range []string{"DSA-5678-1", "CVE-2024-9999"} {
		fix, ok := fixByID[id]
		if !ok {
			t.Fatalf("advisory_fixes missing %s: %+v", id, fixes)
		}
		if fix.Ecosystem != "Debian:12" || fix.PackageName != "linux-image-6.1.0-27-amd64" || fix.Manager != "dpkg" ||
			fix.Arch != "amd64" || fix.RequiredFixedVersion != "6.1.120-1" || fix.AdvisorySourceIdentity != "linux" {
			t.Fatalf("advisory fix %s = %+v", id, fix)
		}
	}
	if !res.OSVEvaluated || !res.KernelQuerySucceeded || res.OSVFailed {
		t.Fatalf("result flags = osvEvaluated:%t kernelQuerySucceeded:%t osvFailed:%t", res.OSVEvaluated, res.KernelQuerySucceeded, res.OSVFailed)
	}

	reboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityHigh)
	if reboot.Category != models.CategoryExposure || reboot.Port != 0 {
		t.Fatalf("reboot finding = %+v", reboot)
	}
	if !reflect.DeepEqual(reboot.Controls, []string{"SI-2", "RA-5"}) {
		t.Fatalf("reboot controls = %v", reboot.Controls)
	}
	if reboot.Fingerprint != Fingerprint("host_1", RuleKernelRebootRequired) {
		t.Fatalf("reboot fingerprint = %q", reboot.Fingerprint)
	}
	if reboot.Evidence["installed_kernel_version"] != "6.1.120-1" || reboot.Evidence["running_kernel_version"] != "6.1.119-1" {
		t.Fatalf("reboot evidence = %+v", reboot.Evidence)
	}
	if reboot.Evidence["evidence_snapshot_id"] != "snap_kernel" || reboot.Evidence["evidence_observed_at"] != now.Format(time.RFC3339Nano) {
		t.Fatalf("reboot provenance = %+v", reboot.Evidence)
	}
}

func TestAnalyzeKernelRebootIndependentOfOSV(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_kernel", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = false
	res := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
	reboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityMedium)
	assertNoRule(t, res.Findings, RuleCVEPackage)
	if res.OSVEvaluated || res.KernelQuerySucceeded || res.OSVFailed {
		t.Fatalf("disabled OSV flags = evaluated:%t kernel:%t failed:%t", res.OSVEvaluated, res.KernelQuerySucceeded, res.OSVFailed)
	}

	policy.EnableOSV = true
	failing := New(&fakeOSV{err: errors.New("osv unavailable")}).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
	reboot = mustRule(t, failing.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityMedium)
	if failing.OSVEvaluated || failing.KernelQuerySucceeded || !failing.OSVFailed {
		t.Fatalf("failed OSV flags = evaluated:%t kernel:%t failed:%t", failing.OSVEvaluated, failing.KernelQuerySucceeded, failing.OSVFailed)
	}
}

func TestOSVPackagesForHostWithOptionsUnknownKeepsPackages(t *testing.T) {
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	host := models.Host{ID: "host_1", DistroVersion: "12.5"}
	facts := models.SnapshotFacts{Packages: packages}
	out, assessment, aliases := OSVPackagesForHostWithOptions(packages, host, facts, time.Time{}, nil)
	if assessment.RunningPackage != nil || assessment.RebootObservation.State != models.ObservationStateUnknown {
		t.Fatalf("assessment = %+v, want unknown", assessment)
	}
	if len(out) != 2 || out[0].Name != "linux-image-6.1.0-27-amd64" || out[1].Name != "linux-image-6.1.0-28-amd64" {
		t.Fatalf("out = %+v, want untouched packages", out)
	}
	if len(aliases) != 0 {
		t.Fatalf("aliases = %+v, want empty", aliases)
	}
	if out[0].Ecosystem != "Debian:12" || out[1].Ecosystem != "Debian:12" {
		t.Fatalf("ecosystems = %+v, want distro release normalized", out)
	}
}

func TestOSVQueryBatchParallelConcurrency(t *testing.T) {
	var batchCalls atomic.Int32
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var maxQueries atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		active := inFlight.Add(1)
		decremented := false
		release := func() {
			if !decremented {
				decremented = true
				inFlight.Add(-1)
			}
		}
		defer release()
		for {
			peak := maxInFlight.Load()
			if active <= peak || maxInFlight.CompareAndSwap(peak, active) {
				break
			}
		}

		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		for {
			peak := maxQueries.Load()
			queries := int32(len(payload.Queries))
			if queries <= peak || maxQueries.CompareAndSwap(peak, queries) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)

		results := make([]osvBatchResult, len(payload.Queries))
		for i, query := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-" + query.Package.Name,
				Summary:          "summary " + query.Package.Name,
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		// Release before writing response bytes so the client cannot issue the next batch first.
		release()
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
			t.Errorf("encode batch response: %v", err)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 650)
	for i := 0; i < 650; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if got := batchCalls.Load(); got != 7 {
		t.Fatalf("batch calls = %d, want 7", got)
	}
	if got := maxInFlight.Load(); got < 2 || got > osvBatchWorkers {
		t.Fatalf("max in-flight batches = %d, want 2..%d", got, osvBatchWorkers)
	}
	if got := maxQueries.Load(); got > osvBatchSize {
		t.Fatalf("max queries per batch = %d, want <= %d", got, osvBatchSize)
	}
	if len(vulns) != len(pkgs) {
		t.Fatalf("vulns = %d packages, want %d", len(vulns), len(pkgs))
	}
	for i, pkg := range pkgs {
		list := vulns[pkgKey(pkg)]
		if len(list) != 1 || list[0].ID != "CVE-"+pkg.Name {
			t.Fatalf("package %d vulns = %+v, want CVE-%s", i, list, pkg.Name)
		}
	}
}

func TestOSVQueryBatchParallelDetailsAndCache(t *testing.T) {
	var batchCalls atomic.Int32
	var detailCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			results := make([]osvBatchResult, len(payload.Queries))
			for i, query := range payload.Queries {
				results[i] = osvBatchResult{Vulns: []osvVuln{
					{
						ID:               "CVE-A-" + query.Package.Name,
						Summary:          "batch summary " + query.Package.Name,
						DatabaseSpecific: map[string]any{"severity": "HIGH"},
					},
					{ID: "CVE-B-" + query.Package.Name},
				}}
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
				t.Errorf("encode batch response: %v", err)
			}
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			detailCalls.Add(1)
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(osvVuln{
				ID:               id,
				Summary:          "detail " + id,
				DatabaseSpecific: map[string]any{"severity": "LOW"},
			}); err != nil {
				t.Errorf("encode detail response: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 120)
	for i := 0; i < 120; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if got := batchCalls.Load(); got != 2 {
		t.Fatalf("batch calls = %d, want 2", got)
	}
	if got := detailCalls.Load(); got != osvDetailLimit {
		t.Fatalf("detail calls = %d, want %d", got, osvDetailLimit)
	}
	if len(vulns) != len(pkgs) {
		t.Fatalf("vulns = %d packages, want %d", len(vulns), len(pkgs))
	}

	first := vulns[pkgKey(pkgs[0])]
	if len(first) != 2 || first[0].ID != "CVE-A-pkg-000" || first[1].ID != "CVE-B-pkg-000" {
		t.Fatalf("first package vulns = %+v, want [CVE-A-pkg-000 CVE-B-pkg-000]", first)
	}
	if first[0].Summary != "batch summary pkg-000" || first[0].Severity != models.SeverityHigh {
		t.Fatalf("batch vuln = %+v", first[0])
	}
	if first[1].Summary != "detail CVE-B-pkg-000" || first[1].Severity != models.SeverityLow {
		t.Fatalf("detail vuln = %+v", first[1])
	}

	last := vulns[pkgKey(pkgs[len(pkgs)-1])]
	if len(last) != 2 || last[1].Summary != "" {
		t.Fatalf("last package vulns = %+v, want undetailed CVE-B entry", last)
	}

	cached, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("cached QueryBatch error: %v", err)
	}
	if len(cached) != len(pkgs) {
		t.Fatalf("cached vulns = %d packages, want %d", len(cached), len(pkgs))
	}
	if got := batchCalls.Load(); got != 2 {
		t.Fatalf("cached batch calls = %d, want 2", got)
	}
	if got := detailCalls.Load(); got != osvDetailLimit {
		t.Fatalf("cached detail calls = %d, want %d", got, osvDetailLimit)
	}
}

func TestOSVQueryBatchParallelFailure(t *testing.T) {
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i, query := range payload.Queries {
			if query.Package.Name == "pkg-150" {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-" + query.Package.Name,
				Summary:          "summary " + query.Package.Name,
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
			t.Errorf("encode batch response: %v", err)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 250)
	for i := 0; i < 250; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err == nil {
		t.Fatal("QueryBatch error = nil, want failed batch propagated")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("QueryBatch error = %v, want HTTP 500", err)
	}
	if vulns == nil {
		t.Fatal("QueryBatch vulns = nil, want non-nil map")
	}
	if calls := batchCalls.Load(); calls < 1 || calls > 3 {
		t.Fatalf("batch calls = %d, want 1..3", calls)
	}
}

// Regression: many chunks + an early failure must not deadlock the producer.
func TestOSVQueryBatchManyChunksFailureNoDeadlock(t *testing.T) {
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		for _, query := range payload.Queries {
			if query.Package.Name == "pkg-100" {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i, query := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-" + query.Package.Name,
				Summary:          "summary " + query.Package.Name,
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
			t.Errorf("encode batch response: %v", err)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 1001)
	for i := 0; i < 1001; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := NewOSVClient(server.URL, server.Client())
	start := time.Now()
	vulns, err := client.QueryBatch(ctx, pkgs)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("QueryBatch error = nil, want failed batch propagated")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("QueryBatch error = %v, want HTTP 500", err)
	}
	if elapsed >= 4*time.Second {
		t.Fatalf("QueryBatch took %s, want prompt return well under the 5s deadline", elapsed)
	}
	if vulns == nil {
		t.Fatal("QueryBatch vulns = nil, want non-nil map")
	}
	if calls := batchCalls.Load(); calls < 1 {
		t.Fatalf("batch calls = %d, want >= 1", calls)
	}
}

func TestOSVQueryBatchResultCountMismatch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delta int
	}{
		{"fewer results", -1},
		{"more results", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
					http.NotFound(w, r)
					return
				}
				call := calls.Add(1)
				var payload osvBatchRequest
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Errorf("decode batch request: %v", err)
					return
				}
				results := make([]osvBatchResult, len(payload.Queries))
				for i, query := range payload.Queries {
					if call > 1 {
						results[i] = osvBatchResult{Vulns: []osvVuln{{
							ID:               "CVE-" + query.Package.Name,
							Summary:          "real " + query.Package.Name,
							DatabaseSpecific: map[string]any{"severity": "HIGH"},
						}}}
					}
				}
				if call == 1 {
					if tc.delta < 0 {
						results = results[:len(results)+tc.delta]
					} else {
						for i := 0; i < tc.delta; i++ {
							results = append(results, osvBatchResult{})
						}
					}
				}
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
					t.Errorf("encode batch response: %v", err)
				}
			}))
			defer server.Close()

			pkgs := []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}}
			client := NewOSVClient(server.URL, server.Client())

			_, err := client.QueryBatch(context.Background(), pkgs)
			if err == nil {
				t.Fatal("QueryBatch error = nil, want result count mismatch")
			}
			if !strings.Contains(err.Error(), "result count mismatch") {
				t.Fatalf("QueryBatch error = %v, want result count mismatch", err)
			}

			vulns, err := client.QueryBatch(context.Background(), pkgs)
			if err != nil {
				t.Fatalf("healthy QueryBatch error: %v", err)
			}
			if got := calls.Load(); got != 2 {
				t.Fatalf("batch calls = %d, want 2: mismatch response must not be cached", got)
			}
			list := vulns[pkgKey(pkgs[0])]
			if len(list) != 1 || list[0].ID != "CVE-openssl" {
				t.Fatalf("vulns = %+v, want CVE-openssl", list)
			}
		})
	}
}

func TestAnalyzeSetsOSVFailedOnBatchResultCountMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvBatchResponse{}); err != nil {
			t.Errorf("encode batch response: %v", err)
		}
	}))
	defer server.Close()

	facts := models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(NewOSVClient(server.URL, server.Client())).Analyze(
		context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_1", Facts: facts}, nil, policy, nil)
	if !result.OSVFailed {
		t.Fatal("OSVFailed = false, want true on result count mismatch")
	}
}

func TestOSVQueryBatchMismatchDoesNotNegativeCache(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{}})
			return
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i, q := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-" + q.Package.Name,
				Summary:          "vuln",
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"},
		{Name: "curl", Version: "8.0.0", Ecosystem: "Ubuntu"},
	}
	client := NewOSVClient(server.URL, server.Client())
	if _, err := client.QueryBatch(context.Background(), pkgs); err == nil {
		t.Fatal("first QueryBatch error = nil, want mismatch error")
	}
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("retry QueryBatch error: %v", err)
	}
	if len(vulns[pkgKey(pkgs[0])]) != 1 || len(vulns[pkgKey(pkgs[1])]) != 1 {
		t.Fatalf("mismatched chunk was negatively cached: %+v", vulns)
	}
}

func TestOSVQueryBatchContextCanceled(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}))
	defer server.Close()
	defer close(release)

	pkgs := make([]models.PackageInfo, 0, 250)
	for i := 0; i < 250; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	client := NewOSVClient(server.URL, server.Client())
	done := make(chan error, 1)
	go func() {
		_, err := client.QueryBatch(ctx, pkgs)
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("no batch request started")
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("QueryBatch error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("QueryBatch did not return after context cancellation")
	}
}

func TestOSVLRUEvictionPromotesRecentKey(t *testing.T) {
	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	var c lruTTLCache[string, int]
	c.put("k1", 1, exp, 2)
	c.put("k2", 2, exp, 2)
	if v, ok := c.get("k1", now); !ok || v != 1 {
		t.Fatalf("get(k1) = (%d,%v), want (1,true)", v, ok)
	}
	// k1 was just touched, so k2 must be evicted when inserting k3 at cap=2.
	c.put("k3", 3, exp, 2)
	if _, ok := c.get("k2", now); ok {
		t.Fatal("expected k2 to be evicted as LRU")
	}
	if v, ok := c.get("k1", now); !ok || v != 1 {
		t.Fatalf("k1 should remain after promotion, got (%d,%v)", v, ok)
	}
	if v, ok := c.get("k3", now); !ok || v != 3 {
		t.Fatalf("k3 should be present, got (%d,%v)", v, ok)
	}
}

func TestOSVEcosystemMatching(t *testing.T) {
	cases := []struct {
		affected string
		query    string
		want     bool
	}{
		{"Ubuntu:24.04:LTS", "Ubuntu:24.04", true},
		{"Ubuntu:Pro:24.04:LTS", "Ubuntu:24.04", true},
		{"Ubuntu:Pro:FIPS:22.04:LTS", "Ubuntu:22.04", true},
		{"Ubuntu:16.04:LTS", "Ubuntu:24.04", false},
		{"Ubuntu:22.04:LTS", "Ubuntu:24.04", false},
		{"Ubuntu:24.04:LTS", "Ubuntu", true},
		{"Linux", "Ubuntu:24.04", false},
		{"", "Ubuntu:24.04", true},
		{"Ubuntu:24.04", "", true},
		{"Alpine:v3.20", "Alpine:3.20", true},
		{"Alpine:v3.19", "Alpine:3.20", false},
		{"Debian:12", "Debian:12", true},
		{"Debian:11", "Debian:12", false},
	}
	for _, tc := range cases {
		if got := osvEcosystemMatches(tc.affected, tc.query); got != tc.want {
			t.Fatalf("osvEcosystemMatches(%q, %q) = %v, want %v", tc.affected, tc.query, got, tc.want)
		}
	}
}

func kernelMultiReleaseAdvisory() osvVuln {
	return osvVuln{
		ID:      "UBUNTU-CVE-2015-7837",
		Summary: "multi-release Ubuntu kernel advisory",
		Affected: []osvAffected{
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:16.04:LTS", Name: "linux"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "4.4.0-93.116"}}}},
			},
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:20.04:LTS", Name: "linux-oracle"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "5.4.0-1145.155"}}}},
			},
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-oracle"},
				Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{
					{Introduced: "0"},
					{Fixed: "6.8.0-1025.26"},
				}}},
			},
		},
	}
}

func kernelOpenVersionsAdvisory() osvVuln {
	return osvVuln{
		ID:      "UBUNTU-CVE-2016-8660",
		Summary: "open-ended Ubuntu kernel advisory with version list",
		Affected: []osvAffected{
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:16.04:LTS", Name: "linux"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "4.4.0-93.116"}}}},
			},
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:20.04:LTS", Name: "linux-oracle"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "5.4.0-1145.155"}}}},
			},
			{
				Package:  osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-oracle"},
				Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
				Versions: []string{"6.5.0-1010.10", "6.8.0-1071.75"},
			},
		},
	}
}

func TestMatchOSVVulnKernelSeriesRejectsNewerRelease(t *testing.T) {
	vuln := kernelMultiReleaseAdvisory()
	pkg := models.PackageInfo{Name: "linux-oracle", Version: "7.0", Ecosystem: "Ubuntu:24.04"}
	if matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04"); matched {
		t.Fatalf("%s: linux-oracle 7.0 on Ubuntu:24.04 matched (fixed %q), want no match", vuln.ID, fixed)
	}
	pkg.Ecosystem = "Ubuntu"
	if matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu"); matched {
		t.Fatalf("%s: linux-oracle 7.0 on bare Ubuntu matched (fixed %q), want no match", vuln.ID, fixed)
	}
}

func TestMatchOSVVulnOpenEndedRangeStaysOpen(t *testing.T) {
	affected := osvAffected{
		Package:  osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: "openssl"},
		Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
		Versions: []string{"1.2.0"},
	}
	if matched, _ := affectedMatchesVersion(affected, "1.3.0"); !matched {
		t.Fatal("open-ended range introduced:0 must stay open for 1.3.0 even when versions only lists 1.2.0")
	}
	vuln := kernelOpenVersionsAdvisory()
	pkg := models.PackageInfo{Name: "linux-oracle", Version: "7.0", Ecosystem: "Ubuntu:24.04"}
	if matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04"); !matched || fixed != "" {
		t.Fatalf("open-ended advisory = (%v, %q), want (true, \"\")", matched, fixed)
	}
}

func TestMatchOSVVulnFixedComesOnlyFromMatchingRelease(t *testing.T) {
	vuln := kernelMultiReleaseAdvisory()
	pkg := models.PackageInfo{Name: "linux-oracle", Version: "6.8.0-1015.16", Ecosystem: "Ubuntu:24.04"}
	matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04")
	if !matched {
		t.Fatal("linux-oracle 6.8.0-1015.16 did not match Ubuntu:24.04:LTS advisory")
	}
	if fixed != "6.8.0-1025.26" {
		t.Fatalf("fixed = %q, want 6.8.0-1025.26", fixed)
	}
	pkg.Version = "6.8.0-1025.26"
	if matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04"); matched {
		t.Fatalf("patched 6.8.0-1025.26 matched (fixed %q), want no match", fixed)
	}
}

func TestOSVQueryBatchMultiReleaseKernelAdvisories(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{kernelMultiReleaseAdvisory()}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	pkg := models.PackageInfo{Name: "linux-oracle", Version: "7.0", Ecosystem: "Ubuntu:24.04"}
	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if got := len(vulns[pkgKey(pkg)]); got != 0 {
		t.Fatalf("linux-oracle 7.0 vulns = %d, want 0", got)
	}

	client.ClearCache()
	pkg.Version = "6.8.0-1015.16"
	vulns, err = client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	list := vulns[pkgKey(pkg)]
	if len(list) != 1 || list[0].Fixed != "6.8.0-1025.26" {
		t.Fatalf("linux-oracle 6.8.0-1015.16 vulns = %+v, want one with fixed 6.8.0-1025.26", list)
	}

	client.ClearCache()
	pkg.Version = "6.8.0-1025.26"
	vulns, err = client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if got := len(vulns[pkgKey(pkg)]); got != 0 {
		t.Fatalf("linux-oracle 6.8.0-1025.26 vulns = %d, want 0", got)
	}
}

func TestOSVQueryBatchRetainsUnvalidatedMinimalAndSkipsCacheOnDetailFailure(t *testing.T) {
	var failSecond atomic.Bool
	failSecond.Store(true)
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			batchCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
				Vulns: []osvVuln{
					{ID: "CVE-2024-REJECTED"},
					{ID: "CVE-2024-VALID"},
				},
			}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2024-REJECTED":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID:      "CVE-2024-REJECTED",
				Summary: "already fixed",
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "openssl"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "3.0.10"}}}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2024-VALID":
			if failSecond.Load() {
				http.Error(w, "temporary error", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID:      "CVE-2024-VALID",
				Summary: "real openssl vulnerability",
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "openssl"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "3.0.20"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.15", Ecosystem: "Ubuntu:24.04"}
	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("first QueryBatch error: %v", err)
	}
	first := vulns[pkgKey(pkg)]
	if len(first) != 1 || first[0].ID != "CVE-2024-VALID" {
		t.Fatalf("first vulns = %+v, want unvalidated CVE-2024-VALID retained", first)
	}

	failSecond.Store(false)
	vulns, err = client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("second QueryBatch error: %v", err)
	}
	if got := batchCalls.Load(); got != 2 {
		t.Fatalf("batch calls = %d, want 2 (incomplete result must not be cached)", got)
	}
	second := vulns[pkgKey(pkg)]
	if len(second) != 1 || second[0].ID != "CVE-2024-VALID" || second[0].Fixed != "3.0.20" {
		t.Fatalf("second vulns = %+v, want detailed CVE-2024-VALID with fixed 3.0.20", second)
	}
}

func TestOSVQueryBatchSkipsLinuxMetaSource(t *testing.T) {
	var queries atomic.Int32
	var seenMeta atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i, q := range payload.Queries {
			queries.Add(1)
			if q.Package.Name == "linux-oracle" {
				seenMeta.Store(true)
			}
			results[i] = osvBatchResult{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "linux-oracle", Version: "6.8.0-1015.16", Ecosystem: "Ubuntu:24.04", Source: "linux-meta-oracle"},
		{Name: "linux-meta", Version: "1.0", Ecosystem: "Ubuntu:24.04", Source: "linux-meta"},
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04", Source: "openssl"},
	}
	client := NewOSVClient(server.URL, server.Client())
	if _, err := client.QueryBatch(context.Background(), pkgs); err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if seenMeta.Load() {
		t.Fatal("linux-meta source package was queried against OSV")
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("queries = %d, want 1", got)
	}
}

func TestOSVVersionRangeDebianSemantics(t *testing.T) {
	affected := func(introduced, fixed string) osvAffected {
		return osvAffected{
			Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-oracle"},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: introduced}, {Fixed: fixed}}}},
		}
	}
	cases := []struct {
		name      string
		installed string
		intro     string
		fixed     string
		wantMatch bool
		wantFixed string
	}{
		{"epoch newer installed", "1:2.0-1", "1:1.0-1", "1:2.0-1", false, ""},
		{"epoch before introduced", "2.0-1", "1:1.0-1", "1:2.0-1", false, ""},
		{"epoch within range", "1:1.5-1", "1:1.0-1", "1:2.0-1", true, "1:2.0-1"},
		{"tilde prerelease vulnerable", "6.8.0-1015.16~24.04.1", "0", "6.8.0-1015.16", true, "6.8.0-1015.16"},
		{"tilde prerelease patched at fixed", "6.8.0-1015.16", "0", "6.8.0-1015.16", false, ""},
		{"multi-digit within range", "6.8.0-1015.16", "6.8.0-1000.1", "6.8.0-2000.1", true, "6.8.0-2000.1"},
		{"multi-digit below introduced", "6.8.0-999.10", "6.8.0-1000.1", "6.8.0-2000.1", false, ""},
		{"multi-digit patched over fixed", "6.8.0-1015.16", "6.8.0-900.1", "6.8.0-999.10", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matched, fixed := affectedMatchesVersion(affected(tc.intro, tc.fixed), tc.installed)
			if matched != tc.wantMatch || fixed != tc.wantFixed {
				t.Fatalf("affectedMatchesVersion(%q) = (%v, %q), want (%v, %q)", tc.installed, matched, fixed, tc.wantMatch, tc.wantFixed)
			}
		})
	}
}

func TestOSVRedHatMultiSegmentEcosystem(t *testing.T) {
	if osvEcosystemMatches("Red Hat:Enterprise Linux:8", "Red Hat:Enterprise Linux:9") {
		t.Fatal("Red Hat 8 and Red Hat 9 ecosystems matched")
	}
	if !osvEcosystemMatches("Red Hat:Enterprise Linux:9", "Red Hat:enterprise_linux:9::appstream") {
		t.Fatal("Red Hat 9 ecosystem variants did not match")
	}
}

func TestOSVOpenRangeMatchesAnyEpochWithoutFix(t *testing.T) {
	affected := osvAffected{
		Package:  osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: "openssl"},
		Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
		Versions: []string{"1:1.0"},
	}
	if matched, _ := affectedMatchesVersion(affected, "2.0"); !matched {
		t.Fatal("older epoch version 2.0 should remain affected")
	}
	if matched, _ := affectedMatchesVersion(affected, "2:1.0"); !matched {
		t.Fatal("open-ended range without fixed/last_affected should remain affected for 2:1.0")
	}
}

func TestOSVGITOnlyRangeDoesNotMatchVersion(t *testing.T) {
	affected := osvAffected{
		Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: "openssl"},
		Ranges: []osvRange{{
			Type:   "GIT",
			Events: []osvEvent{{Introduced: "0"}, {Fixed: "abc123"}},
		}},
	}
	if matched, _ := affectedMatchesVersion(affected, "1.0"); matched {
		t.Fatal("GIT-only affected entry should not match a package version")
	}
}

func TestOSVSeverityUbuntuLabel(t *testing.T) {
	v := osvVuln{Severity: []osvSeverityScore{{Type: "Ubuntu", Score: "low"}}}
	if got := osvSeverity(v); got != models.SeverityLow {
		t.Fatalf("osvSeverity = %q, want low", got)
	}
}

func TestEPSSBatchCircuitBreakerShortCircuitsAfterThreeFailures(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	engine := NewTriageEngine(TriageOptions{EPSSBaseURL: srv.URL, HTTPClient: srv.Client()})
	cves := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		cves = append(cves, fmt.Sprintf("CVE-2026-%04d", i+1))
	}
	scores := engine.LookupEPSSBatch(context.Background(), cves, true)
	if len(scores) != 0 {
		t.Fatalf("scores = %+v, want empty on 502", scores)
	}
	// 500 CVEs / 50 per chunk = 10 chunks; breaker opens at 3 failures so remaining chunks skip.
	if got := hits.Load(); got < 3 || got >= 10 {
		t.Fatalf("EPSS circuit breaker hit count = %d, want between 3 and 9", got)
	}
}

func TestOSVExactPackageNameBeforeAlias(t *testing.T) {
	for _, order := range [][]models.AdvisoryAffectedPackage{
		{
			{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4-0ubuntu0.24.04.1"},
			{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0"},
		},
		{
			{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0"},
			{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4-0ubuntu0.24.04.1"},
		},
	} {
		pkg := models.PackageInfo{Name: "postgresql-15", Version: "15.5-0ubuntu0.24.04.1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		vuln := osvVuln{
			ID:      "CVE-2025-9001",
			Summary: "postgresql advisory",
			Affected: []osvAffected{
				{Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: order[0].Name}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: osvEvents(order[0].Introduced, order[0].Fixed)}}},
				{Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: order[1].Name}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: osvEvents(order[1].Introduced, order[1].Fixed)}}},
			},
		}
		matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04")
		if !matched || fixed != "" {
			t.Fatalf("matchOSVVuln = (%v, %q), want (true, \"\") without borrowed postgresql-16 fix", matched, fixed)
		}

		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID:               "CVE-2025-9001",
			Summary:          "postgresql advisory",
			Severity:         models.SeverityHigh,
			Source:           "osv",
			AffectedPackages: order,
		}}}
		vulns, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("QueryBatch error: %v", err)
		}
		got := vulns[pkgKey(pkg)]
		if len(got) != 1 || got[0].Fixed != "" {
			t.Fatalf("bundle vulns = %+v, want one unfixed vulnerability", got)
		}
	}
}

func osvEvents(introduced, fixed string) []osvEvent {
	events := []osvEvent{{Introduced: introduced}}
	if fixed != "" {
		events = append(events, osvEvent{Fixed: fixed})
	}
	return events
}

func TestOSVQueryBatchSkipsThirdPartyDebPackages(t *testing.T) {
	var mu sync.Mutex
	var queried []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		mu.Lock()
		for _, query := range payload.Queries {
			queried = append(queried, query.Package.Name+"@"+query.Version)
		}
		mu.Unlock()
		results := make([]osvBatchResult, len(payload.Queries))
		for i, query := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-2025-" + query.Package.Name,
				Summary:          "fixture",
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "nodejs", Version: "18.19.1+dfsg-6ubuntu5", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "openssl", Version: "1.1.1f-1ubuntu2.22+esm1", Ecosystem: "Ubuntu:20.04", Manager: "dpkg"},
		{Name: "curl", Version: "7.88.1-10+deb12u8", Ecosystem: "Debian:12", Manager: "dpkg"},
	}
	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(queried) != 3 {
		t.Fatalf("queried = %v, want 3 official packages", queried)
	}
	for _, q := range queried {
		if q == "nodejs@22.24.0-1nodesource1" {
			t.Fatalf("queried = %v, must skip third-party nodejs", queried)
		}
	}
	if _, ok := vulns["nodejs@22.24.0-1nodesource1"]; ok {
		t.Fatalf("third-party nodejs received OSV matches: %+v", vulns)
	}
	for _, pkg := range pkgs[1:] {
		if len(vulns[pkgKey(pkg)]) == 0 {
			t.Fatalf("expected vulnerabilities for %s", pkgKey(pkg))
		}
	}
}

func TestOSVQueryBatchMarksFixUnknownOnDetailFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
				Vulns: []osvVuln{{ID: "CVE-2025-UNKNOWN"}},
			}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2025-UNKNOWN":
			http.Error(w, "detail unavailable", http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}
	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	got := vulns[pkgKey(pkg)]
	if len(got) != 1 || got[0].ID != "CVE-2025-UNKNOWN" || !got[0].FixUnknown || got[0].Fixed != "" {
		t.Fatalf("vulns = %+v, want CVE-2025-UNKNOWN with FixUnknown=true and no fixed version", got)
	}
}

func TestOSVQueryBatchPartialAffectedMissingMarksFixUnknown(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"CVE-2025-PARTIAL","summary":"partial record","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}]}`)
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}
	vulns, err := NewOSVClient(server.URL, server.Client()).QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	got := vulns[pkgKey(pkg)]
	if len(got) != 1 || got[0].ID != "CVE-2025-PARTIAL" || !got[0].FixUnknown {
		t.Fatalf("vulns = %+v, want CVE-2025-PARTIAL with FixUnknown=true", got)
	}
}

func TestOSVQueryBatchDoesNotMarkFixUnknownWhenDetailPresent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
				Vulns: []osvVuln{{ID: "CVE-2025-NOFIX"}},
			}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2025-NOFIX":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID:      "CVE-2025-NOFIX",
				Summary: "known unfixed",
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "openssl"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}
	vulns, err := NewOSVClient(server.URL, server.Client()).QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	got := vulns[pkgKey(pkg)]
	if len(got) != 1 || got[0].FixUnknown || got[0].Fixed != "" {
		t.Fatalf("vulns = %+v, want known unfixed with FixUnknown=false", got)
	}
}

func TestOfflineBundleDoesNotBorrowAdvisoryFixedVersions(t *testing.T) {
	bundle := &OfflineBundle{
		Advisories: []models.TriageAdvisory{{
			ID:            "CVE-2025-8888",
			Summary:       "multi-package advisory",
			Severity:      models.SeverityHigh,
			Source:        "osv",
			FixedVersions: []string{"3.0.13"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.13"},
				{Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0"},
			},
		}},
	}
	bundle.index()
	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "curl", Version: "7.88.1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	vulns, err := bundle.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	opensslVulns := vulns[pkgKey(pkgs[0])]
	if len(opensslVulns) != 1 || opensslVulns[0].Fixed != "3.0.13" {
		t.Fatalf("openssl vulns = %+v, want fixed 3.0.13", opensslVulns)
	}
	curlVulns := vulns[pkgKey(pkgs[1])]
	if len(curlVulns) != 1 || curlVulns[0].Fixed != "" {
		t.Fatalf("curl vulns = %+v, must not borrow advisory-wide fixed version", curlVulns)
	}
}

func TestOfflineBundleSkipsThirdPartyDebAdvisories(t *testing.T) {
	bundle := &OfflineBundle{
		Advisories: []models.TriageAdvisory{{
			ID:       "CVE-2025-7777",
			Summary:  "unfixed Ubuntu nodejs advisory",
			Severity: models.SeverityHigh,
			Source:   "osv",
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name:       "nodejs",
				Ecosystem:  "Ubuntu:24.04",
				Introduced: "0",
			}},
		}},
	}
	bundle.index()

	thirdParty := models.PackageInfo{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	official := models.PackageInfo{Name: "nodejs", Version: "18.19.1+dfsg-6ubuntu5", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	vulns, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{thirdParty, official})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if _, ok := vulns[pkgKey(thirdParty)]; ok {
		t.Fatalf("third-party nodejs matched Ubuntu advisory: %+v", vulns)
	}
	if list := vulns[pkgKey(official)]; len(list) != 1 || list[0].ID != "CVE-2025-7777" {
		t.Fatalf("official nodejs vulns = %+v, want CVE-2025-7777", vulns[pkgKey(official)])
	}
}

func TestOSVCacheKeyStructuredNoCollision(t *testing.T) {
	if osvCacheKey("Go", models.PackageInfo{Name: "a|b", Version: "1"}) ==
		osvCacheKey("Go|a", models.PackageInfo{Name: "b", Version: "1"}) {
		t.Fatal("structured cache keys collided across ecosystem/name boundary")
	}
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		writeOSVBatchVulns(t, w, payload)
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "a|b", Version: "1", Ecosystem: "Go"},
		{Name: "b", Version: "1", Ecosystem: "Go|a"},
	}
	client := NewOSVClient(server.URL, server.Client())
	for round := 0; round < 2; round++ {
		vulns, err := client.QueryBatch(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("QueryBatch round %d: %v", round, err)
		}
		for _, pkg := range pkgs {
			got := vulns[pkgKey(pkg)]
			if len(got) != 1 || got[0].ID != "CVE-"+pkg.Name {
				t.Fatalf("round %d %s vulns = %+v, want CVE-%s", round, pkgKey(pkg), got, pkg.Name)
			}
		}
	}
	if got := batchCalls.Load(); got != 1 {
		t.Fatalf("batch calls = %d, want 1 (second round should be cached)", got)
	}
}

type osvBatchCallResult struct {
	vulns map[string][]Vulnerability
	err   error
}

func awaitOSVBatchResult(t *testing.T, ch <-chan osvBatchCallResult) osvBatchCallResult {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for QueryBatch result")
		return osvBatchCallResult{}
	}
}

func writeOSVBatchVulns(t *testing.T, w http.ResponseWriter, payload osvBatchRequest) {
	t.Helper()
	results := make([]osvBatchResult, len(payload.Queries))
	for i, q := range payload.Queries {
		results[i] = osvBatchResult{Vulns: []osvVuln{{
			ID:               "CVE-" + q.Package.Name,
			Summary:          "summary " + q.Package.Name,
			DatabaseSpecific: map[string]any{"severity": "HIGH"},
		}}}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
		t.Errorf("encode batch response: %v", err)
	}
}

func waitForOSVBatchFlightWaiters(t *testing.T, client *OSVClient, key osvPackageKey, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		client.mu.RLock()
		flight := client.pkgInFlight[key]
		got := 0
		if flight != nil {
			got = flight.waiters
		}
		client.mu.RUnlock()
		if got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("batch flight waiters for %+v did not reach %d", key, want)
}

func waitForNoOSVBatchFlights(t *testing.T, client *OSVClient) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		client.mu.RLock()
		n := len(client.pkgInFlight)
		client.mu.RUnlock()
		if n == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("OSV batch flights did not drain")
}

func TestOSVQueryBatchCoalescesColdMisses(t *testing.T) {
	t.Run("identical sets hit OSV once", func(t *testing.T) {
		var batchCalls atomic.Int32
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()
		defer releaseAll()

		pkgs := []models.PackageInfo{
			{Name: "alpha", Version: "1", Ecosystem: "Go"},
			{Name: "beta", Version: "2", Ecosystem: "Go"},
		}
		client := NewOSVClient(server.URL, server.Client())
		run := func(ch chan<- osvBatchCallResult) {
			vulns, err := client.QueryBatch(context.Background(), pkgs)
			ch <- osvBatchCallResult{vulns: vulns, err: err}
		}
		c1 := make(chan osvBatchCallResult, 1)
		c2 := make(chan osvBatchCallResult, 1)
		go run(c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("no batch request started")
		}
		go run(c2)
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs[0]), 2)
		releaseAll()
		for i, ch := range []chan osvBatchCallResult{c1, c2} {
			res := awaitOSVBatchResult(t, ch)
			if res.err != nil {
				t.Fatalf("caller %d error: %v", i, res.err)
			}
			for _, pkg := range pkgs {
				list := res.vulns[pkgKey(pkg)]
				if len(list) != 1 || list[0].ID != "CVE-"+pkg.Name {
					t.Fatalf("caller %d %s vulns = %+v", i, pkgKey(pkg), list)
				}
			}
		}
		if got := batchCalls.Load(); got != 1 {
			t.Fatalf("batch calls = %d, want 1", got)
		}
	})

	t.Run("overlapping sets share in-flight packages", func(t *testing.T) {
		var mu sync.Mutex
		queried := map[string]int{}
		started := make(chan struct{}, 4)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			mu.Lock()
			for _, q := range payload.Queries {
				queried[q.Package.Name]++
			}
			mu.Unlock()
			started <- struct{}{}
			<-release
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()
		defer releaseAll()

		pkgs1 := []models.PackageInfo{
			{Name: "alpha", Version: "1", Ecosystem: "Go"},
			{Name: "beta", Version: "2", Ecosystem: "Go"},
		}
		pkgs2 := []models.PackageInfo{
			{Name: "beta", Version: "2", Ecosystem: "Go"},
			{Name: "gamma", Version: "3", Ecosystem: "Go"},
		}
		client := NewOSVClient(server.URL, server.Client())
		c1 := make(chan osvBatchCallResult, 1)
		go func() {
			vulns, err := client.QueryBatch(context.Background(), pkgs1)
			c1 <- osvBatchCallResult{vulns: vulns, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("first batch request did not start")
		}
		c2 := make(chan osvBatchCallResult, 1)
		go func() {
			vulns, err := client.QueryBatch(context.Background(), pkgs2)
			c2 <- osvBatchCallResult{vulns: vulns, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("second batch request did not start")
		}
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs1[1]), 2)
		releaseAll()
		res1 := awaitOSVBatchResult(t, c1)
		res2 := awaitOSVBatchResult(t, c2)
		if res1.err != nil || res2.err != nil {
			t.Fatalf("errors: c1=%v c2=%v", res1.err, res2.err)
		}
		for _, pkg := range pkgs1 {
			if list := res1.vulns[pkgKey(pkg)]; len(list) != 1 || list[0].ID != "CVE-"+pkg.Name {
				t.Fatalf("caller 1 %s vulns = %+v", pkgKey(pkg), list)
			}
		}
		for _, pkg := range pkgs2 {
			if list := res2.vulns[pkgKey(pkg)]; len(list) != 1 || list[0].ID != "CVE-"+pkg.Name {
				t.Fatalf("caller 2 %s vulns = %+v", pkgKey(pkg), list)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		for _, name := range []string{"alpha", "beta", "gamma"} {
			if got := queried[name]; got != 1 {
				t.Fatalf("package %s queried %d times, want 1 (%v)", name, got, queried)
			}
		}
	})

	t.Run("one caller cancel keeps flight for remaining waiter", func(t *testing.T) {
		var batchCalls atomic.Int32
		started := make(chan struct{}, 1)
		canceledRequest := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				select {
				case canceledRequest <- struct{}{}:
				default:
				}
				return
			}
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()
		defer releaseAll()

		pkgs := []models.PackageInfo{{Name: "alpha", Version: "1", Ecosystem: "Go"}}
		client := NewOSVClient(server.URL, server.Client())
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		c1 := make(chan osvBatchCallResult, 1)
		go func() {
			vulns, err := client.QueryBatch(ctx1, pkgs)
			c1 <- osvBatchCallResult{vulns: vulns, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("batch request did not start")
		}
		c2 := make(chan osvBatchCallResult, 1)
		go func() {
			vulns, err := client.QueryBatch(context.Background(), pkgs)
			c2 <- osvBatchCallResult{vulns: vulns, err: err}
		}()
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs[0]), 2)
		cancel1()
		res1 := awaitOSVBatchResult(t, c1)
		if !errors.Is(res1.err, context.Canceled) {
			t.Fatalf("canceled caller error = %v, want context.Canceled", res1.err)
		}
		releaseAll()
		res2 := awaitOSVBatchResult(t, c2)
		if res2.err != nil {
			t.Fatalf("remaining caller error: %v", res2.err)
		}
		if list := res2.vulns[pkgKey(pkgs[0])]; len(list) != 1 || list[0].ID != "CVE-alpha" {
			t.Fatalf("remaining caller vulns = %+v", list)
		}
		select {
		case <-canceledRequest:
			t.Fatal("remaining waiter lost its in-flight request")
		default:
		}
		if got := batchCalls.Load(); got != 1 {
			t.Fatalf("batch calls = %d, want 1", got)
		}
	})

	t.Run("all callers cancel aborts flight and does not cache", func(t *testing.T) {
		var batchCalls atomic.Int32
		var block atomic.Bool
		block.Store(true)
		started := make(chan struct{}, 1)
		aborted := make(chan struct{}, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			if block.Load() {
				select {
				case started <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				aborted <- struct{}{}
				return
			}
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()

		pkgs := []models.PackageInfo{{Name: "alpha", Version: "1", Ecosystem: "Go"}}
		client := NewOSVClient(server.URL, server.Client())
		ctx1, cancel1 := context.WithCancel(context.Background())
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel1()
		defer cancel2()
		c1 := make(chan osvBatchCallResult, 1)
		c2 := make(chan osvBatchCallResult, 1)
		run := func(ctx context.Context, ch chan<- osvBatchCallResult) {
			vulns, err := client.QueryBatch(ctx, pkgs)
			ch <- osvBatchCallResult{vulns: vulns, err: err}
		}
		go run(ctx1, c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("batch request did not start")
		}
		go run(ctx2, c2)
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs[0]), 2)
		cancel1()
		cancel2()
		if res := awaitOSVBatchResult(t, c1); !errors.Is(res.err, context.Canceled) {
			t.Fatalf("caller 1 error = %v, want context.Canceled", res.err)
		}
		if res := awaitOSVBatchResult(t, c2); !errors.Is(res.err, context.Canceled) {
			t.Fatalf("caller 2 error = %v, want context.Canceled", res.err)
		}
		select {
		case <-aborted:
		case <-time.After(2 * time.Second):
			t.Fatal("canceled flight did not abort the batch request")
		}
		waitForNoOSVBatchFlights(t, client)
		client.mu.RLock()
		_, cached := client.cache.entries[osvCacheKey("Go", pkgs[0])]
		client.mu.RUnlock()
		if cached {
			t.Fatal("canceled lookup was cached")
		}
		block.Store(false)
		vulns, err := client.QueryBatch(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("retry QueryBatch error: %v", err)
		}
		if list := vulns[pkgKey(pkgs[0])]; len(list) != 1 || list[0].ID != "CVE-alpha" {
			t.Fatalf("retry vulns = %+v", list)
		}
		if got := batchCalls.Load(); got != 2 {
			t.Fatalf("batch calls = %d, want 2", got)
		}
	})

	t.Run("failed lookup propagates error and does not cache", func(t *testing.T) {
		var batchCalls atomic.Int32
		var fail atomic.Bool
		fail.Store(true)
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			call := batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			if call == 1 {
				started <- struct{}{}
				<-release
			}
			if fail.Load() {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()
		defer releaseAll()

		pkgs := []models.PackageInfo{{Name: "alpha", Version: "1", Ecosystem: "Go"}}
		client := NewOSVClient(server.URL, server.Client())
		c1 := make(chan osvBatchCallResult, 1)
		c2 := make(chan osvBatchCallResult, 1)
		run := func(ch chan<- osvBatchCallResult) {
			vulns, err := client.QueryBatch(context.Background(), pkgs)
			ch <- osvBatchCallResult{vulns: vulns, err: err}
		}
		go run(c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("batch request did not start")
		}
		go run(c2)
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs[0]), 2)
		releaseAll()
		for i, ch := range []chan osvBatchCallResult{c1, c2} {
			res := awaitOSVBatchResult(t, ch)
			if res.err == nil || !strings.Contains(res.err.Error(), "500") {
				t.Fatalf("caller %d error = %v, want HTTP 500", i, res.err)
			}
		}
		if got := batchCalls.Load(); got != 1 {
			t.Fatalf("batch calls = %d, want 1", got)
		}
		client.mu.RLock()
		_, cached := client.cache.entries[osvCacheKey("Go", pkgs[0])]
		client.mu.RUnlock()
		if cached {
			t.Fatal("failed lookup was cached")
		}
		fail.Store(false)
		vulns, err := client.QueryBatch(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("retry QueryBatch error: %v", err)
		}
		if list := vulns[pkgKey(pkgs[0])]; len(list) != 1 || list[0].ID != "CVE-alpha" {
			t.Fatalf("retry vulns = %+v", list)
		}
		if got := batchCalls.Load(); got != 2 {
			t.Fatalf("batch calls = %d, want 2", got)
		}
	})
}

type advisoryCallResult struct {
	advisory *models.TriageAdvisory
	err      error
}

func awaitAdvisoryResult(t *testing.T, ch <-chan advisoryCallResult) advisoryCallResult {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for GetAdvisory result")
		return advisoryCallResult{}
	}
}

func waitForDetailFlightWaiters(t *testing.T, client *OSVClient, key string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		client.detailFlights.mu.Lock()
		call := client.detailFlights.calls[key]
		got := 0
		if call != nil {
			got = call.waiters
		}
		client.detailFlights.mu.Unlock()
		if got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("detail flight waiters for %q did not reach %d", key, want)
}

func waitForNoDetailFlights(t *testing.T, client *OSVClient) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		client.detailFlights.mu.Lock()
		n := len(client.detailFlights.calls)
		client.detailFlights.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("detail flights did not drain")
}

func TestOSVDetailCoalescingAndCancellation(t *testing.T) {
	const cveID = "CVE-2026-9001"
	writeDetail := func(w http.ResponseWriter, id string) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvVuln{ID: id, Summary: "detail " + id, DatabaseSpecific: map[string]any{"severity": "HIGH"}}); err != nil {
			t.Errorf("encode detail: %v", err)
		}
	}

	t.Run("fetchDetail coalesces concurrent callers", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()
		defer releaseAll()

		client := NewOSVClient(server.URL, server.Client())
		type detailResult struct {
			vuln osvVuln
			err  error
		}
		ch := make(chan detailResult, 2)
		run := func() {
			v, err := client.fetchDetail(context.Background(), cveID)
			ch <- detailResult{v, err}
		}
		go run()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("detail request did not start")
		}
		go run()
		waitForDetailFlightWaiters(t, client, cveID, 2)
		releaseAll()
		for i := 0; i < 2; i++ {
			select {
			case res := <-ch:
				if res.err != nil || res.vuln.ID != cveID {
					t.Fatalf("caller %d = %+v, %v", i, res.vuln, res.err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for fetchDetail")
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("detail calls = %d, want 1", got)
		}
		waitForNoDetailFlights(t, client)
	})

	t.Run("GetAdvisory coalesces and caches claimed detail", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()
		defer releaseAll()

		client := NewOSVClient(server.URL, server.Client())
		c1 := make(chan advisoryCallResult, 1)
		c2 := make(chan advisoryCallResult, 1)
		run := func(ch chan<- advisoryCallResult) {
			advisory, err := client.GetAdvisory(context.Background(), cveID)
			ch <- advisoryCallResult{advisory: advisory, err: err}
		}
		go run(c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("detail request did not start")
		}
		go run(c2)
		waitForDetailFlightWaiters(t, client, cveID, 2)
		releaseAll()
		for i, ch := range []chan advisoryCallResult{c1, c2} {
			res := awaitAdvisoryResult(t, ch)
			if res.err != nil || res.advisory == nil || res.advisory.ID != cveID {
				t.Fatalf("caller %d = %+v, %v", i, res.advisory, res.err)
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("detail calls = %d, want 1", got)
		}
		third, err := client.GetAdvisory(context.Background(), cveID)
		if err != nil || third == nil || third.ID != cveID {
			t.Fatalf("cached GetAdvisory = %+v, %v", third, err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("detail calls after cached advisory = %d, want 1", got)
		}
	})

	t.Run("one waiter cancel keeps detail flight alive", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{}, 1)
		canceledRequest := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				select {
				case canceledRequest <- struct{}{}:
				default:
				}
				return
			}
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()
		defer releaseAll()

		client := NewOSVClient(server.URL, server.Client())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c1 := make(chan advisoryCallResult, 1)
		c2 := make(chan advisoryCallResult, 1)
		go func() {
			advisory, err := client.GetAdvisory(ctx, cveID)
			c1 <- advisoryCallResult{advisory: advisory, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("detail request did not start")
		}
		go func() {
			advisory, err := client.GetAdvisory(context.Background(), cveID)
			c2 <- advisoryCallResult{advisory: advisory, err: err}
		}()
		waitForDetailFlightWaiters(t, client, cveID, 2)
		cancel()
		res1 := awaitAdvisoryResult(t, c1)
		if !errors.Is(res1.err, context.Canceled) {
			t.Fatalf("canceled caller error = %v, want context.Canceled", res1.err)
		}
		releaseAll()
		res2 := awaitAdvisoryResult(t, c2)
		if res2.err != nil || res2.advisory == nil || res2.advisory.ID != cveID {
			t.Fatalf("remaining caller = %+v, %v", res2.advisory, res2.err)
		}
		select {
		case <-canceledRequest:
			t.Fatal("remaining waiter lost its detail request")
		default:
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("detail calls = %d, want 1", got)
		}
	})

	t.Run("all waiters cancel aborts detail flight and does not cache", func(t *testing.T) {
		var calls atomic.Int32
		var block atomic.Bool
		block.Store(true)
		started := make(chan struct{}, 1)
		aborted := make(chan struct{}, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			if block.Load() {
				select {
				case started <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				aborted <- struct{}{}
				return
			}
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		ctx1, cancel1 := context.WithCancel(context.Background())
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel1()
		defer cancel2()
		c1 := make(chan advisoryCallResult, 1)
		c2 := make(chan advisoryCallResult, 1)
		run := func(ctx context.Context, ch chan<- advisoryCallResult) {
			advisory, err := client.GetAdvisory(ctx, cveID)
			ch <- advisoryCallResult{advisory: advisory, err: err}
		}
		go run(ctx1, c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("detail request did not start")
		}
		go run(ctx2, c2)
		waitForDetailFlightWaiters(t, client, cveID, 2)
		cancel1()
		cancel2()
		for i, ch := range []chan advisoryCallResult{c1, c2} {
			res := awaitAdvisoryResult(t, ch)
			if !errors.Is(res.err, context.Canceled) {
				t.Fatalf("caller %d error = %v, want context.Canceled", i, res.err)
			}
		}
		select {
		case <-aborted:
		case <-time.After(2 * time.Second):
			t.Fatal("canceled detail flight did not abort request")
		}
		waitForNoDetailFlights(t, client)
		client.mu.RLock()
		_, cached := client.advisoryCache.entries[strings.ToUpper(cveID)]
		client.mu.RUnlock()
		if cached {
			t.Fatal("canceled advisory lookup was cached")
		}
		block.Store(false)
		advisory, err := client.GetAdvisory(context.Background(), cveID)
		if err != nil || advisory == nil || advisory.ID != cveID {
			t.Fatalf("retry GetAdvisory = %+v, %v", advisory, err)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("detail calls = %d, want 2", got)
		}
	})

	t.Run("failed detail propagates and does not cache", func(t *testing.T) {
		var calls atomic.Int32
		var fail atomic.Bool
		fail.Store(true)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			if fail.Load() {
				http.Error(w, "detail unavailable", http.StatusInternalServerError)
				return
			}
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		if _, err := client.GetAdvisory(context.Background(), cveID); err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("failed GetAdvisory error = %v, want HTTP 500", err)
		}
		client.mu.RLock()
		_, cached := client.advisoryCache.entries[cveID]
		client.mu.RUnlock()
		if cached {
			t.Fatal("failed advisory lookup was cached")
		}
		fail.Store(false)
		advisory, err := client.GetAdvisory(context.Background(), cveID)
		if err != nil || advisory == nil || advisory.ID != cveID {
			t.Fatalf("retry GetAdvisory = %+v, %v", advisory, err)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("detail calls = %d, want 2", got)
		}
	})
}

func TestOfflineBundleCompactIndexAndMatchCache(t *testing.T) {
	t.Run("direct id overrides alias", func(t *testing.T) {
		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{
			{ID: "CVE-2026-0100", Summary: "direct", Severity: models.SeverityHigh, Aliases: []string{"GHSA-AAAA"}},
			{ID: "CVE-2026-0200", Summary: "alias collision", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-0100"}},
		}}
		bundle.index()
		direct, err := bundle.GetAdvisory(context.Background(), "CVE-2026-0100")
		if err != nil || direct.ID != "CVE-2026-0100" || direct.Summary != "direct" {
			t.Fatalf("direct id lookup = %+v, %v", direct, err)
		}
		alias, err := bundle.GetAdvisory(context.Background(), "ghsa-aaaa")
		if err != nil || alias.ID != "CVE-2026-0100" {
			t.Fatalf("alias lookup = %+v, %v", alias, err)
		}
	})

	t.Run("snapshot and returned advisory are immutable", func(t *testing.T) {
		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID:            "CVE-2026-0300",
			Summary:       "original",
			Severity:      models.SeverityHigh,
			Aliases:       []string{"GHSA-0300"},
			FixedVersions: []string{"1.2.3"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name:       "openssl",
				Ecosystem:  "Ubuntu:24.04",
				Introduced: "0",
				Fixed:      "1.2.4",
				Versions:   []string{"1.2.3"},
			}},
		}}}
		bundle.index()
		bundle.Advisories[0].ID = "CVE-MUTATED"
		bundle.Advisories[0].Summary = "mutated"
		bundle.Advisories[0].AffectedPackages[0].Name = "mutated-pkg"
		got, err := bundle.GetAdvisory(context.Background(), "CVE-2026-0300")
		if err != nil || got.ID != "CVE-2026-0300" || got.Summary != "original" || got.AffectedPackages[0].Name != "openssl" {
			t.Fatalf("snapshot lookup = %+v, %v", got, err)
		}
		if _, err := bundle.GetAdvisory(context.Background(), "CVE-MUTATED"); err == nil {
			t.Fatal("mutated source advisory became visible")
		}
		got.Summary = "hacked"
		got.Aliases[0] = "hacked"
		got.FixedVersions[0] = "hacked"
		got.AffectedPackages[0].Name = "hacked"
		got.AffectedPackages[0].Versions[0] = "hacked"
		again, err := bundle.GetAdvisory(context.Background(), "CVE-2026-0300")
		if err != nil || again.Summary != "original" || again.Aliases[0] != "GHSA-0300" ||
			again.FixedVersions[0] != "1.2.3" || again.AffectedPackages[0].Name != "openssl" ||
			again.AffectedPackages[0].Versions[0] != "1.2.3" {
			t.Fatalf("returned advisory was mutable: %+v, %v", again, err)
		}
	})

	t.Run("match cache parity and generation invalidation", func(t *testing.T) {
		bundle1 := &OfflineBundle{Advisories: []models.TriageAdvisory{
			{
				ID: "CVE-2026-0400", Summary: "openssl vuln", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.2"}},
			},
			{
				ID: "CVE-2026-0401", Summary: "curl vuln", Severity: models.SeverityMedium,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "8.6.0"}},
			},
		}}
		bundle1.index()
		pkgs := []models.PackageInfo{
			{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04"},
			{Name: "curl", Version: "8.5.0", Ecosystem: "Debian:12"},
			{Name: "bash", Version: "5.2", Ecosystem: "Ubuntu:24.04"},
		}
		want, err := bundle1.QueryBatch(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("uncached QueryBatch: %v", err)
		}
		cache := NewOfflineBundleMatchCache()
		ctx := WithOfflineBundleMatchCache(context.Background(), cache)
		got, err := bundle1.queryBatchWithCache(ctx, pkgs, cache, 1)
		if err != nil {
			t.Fatalf("cached QueryBatch: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("cached output = %+v, want %+v", got, want)
		}
		list := got[pkgKey(pkgs[0])]
		if len(list) != 1 {
			t.Fatalf("openssl vulns = %+v", list)
		}
		list[0].ID = "MUTATED"
		again, err := bundle1.queryBatchWithCache(ctx, pkgs, cache, 1)
		if err != nil {
			t.Fatalf("second cached QueryBatch: %v", err)
		}
		if again[pkgKey(pkgs[0])][0].ID != "CVE-2026-0400" {
			t.Fatalf("cached vuln was mutated: %+v", again[pkgKey(pkgs[0])])
		}

		bundle2 := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-0499", Summary: "replacement", Severity: models.SeverityCritical,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.2"}},
		}}}
		bundle2.index()
		got2, err := bundle2.queryBatchWithCache(ctx, pkgs, cache, 2)
		if err != nil {
			t.Fatalf("next generation QueryBatch: %v", err)
		}
		openssl := got2[pkgKey(pkgs[0])]
		if len(openssl) != 1 || openssl[0].ID != "CVE-2026-0499" {
			t.Fatalf("generation 2 openssl vulns = %+v, want CVE-2026-0499", openssl)
		}
		if list := got2[pkgKey(pkgs[1])]; len(list) != 0 {
			t.Fatalf("generation 2 leaked stale curl match: %+v", list)
		}
		if list := got2[pkgKey(pkgs[2])]; len(list) != 0 {
			t.Fatalf("generation 2 unexpected bash match: %+v", list)
		}

		bundleOther := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-0555", Summary: "other bundle gen 1", Severity: models.SeverityLow,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.2"}},
		}}}
		bundleOther.index()
		gotOther, err := bundleOther.queryBatchWithCache(ctx, pkgs, cache, 1)
		if err != nil {
			t.Fatalf("other bundle gen 1 QueryBatch: %v", err)
		}
		if list := gotOther[pkgKey(pkgs[0])]; len(list) != 1 || list[0].ID != "CVE-2026-0555" {
			t.Fatalf("other bundle at gen 1 collided with first bundle: %+v", list)
		}
	})
}

func TestOSVGetAdvisoryPreservesRawDetailExpiryAndCanceledQuerySkipsNetwork(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := NewOSVClient(srv.URL, srv.Client())
	origExp := time.Now().Add(2 * time.Minute)
	client.mu.Lock()
	client.rawDetails.put("CVE-2026-9999", osvVuln{ID: "CVE-2026-9999", Summary: "cached detail"}, origExp, client.cacheLimit())
	client.mu.Unlock()

	adv, err := client.GetAdvisory(context.Background(), "CVE-2026-9999")
	if err != nil || adv == nil || adv.Summary != "cached detail" {
		t.Fatalf("GetAdvisory = %+v, %v", adv, err)
	}
	client.mu.Lock()
	_, advExp, ok := client.advisoryCache.getWithExpiry("CVE-2026-9999", time.Now())
	client.mu.Unlock()
	if !ok || !advExp.Equal(origExp) {
		t.Fatalf("advisoryCache expiry = %v (ok=%v), want %v", advExp, ok, origExp)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.QueryBatch(canceledCtx, []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled QueryBatch err = %v, want context.Canceled", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for cached detail and canceled QueryBatch, got %d", hits.Load())
	}

	batchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{ID: "CVE-2026-9998"}}}}})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer batchSrv.Close()
	batchClient := NewOSVClient(batchSrv.URL, batchSrv.Client())
	detailExp := time.Now().Add(90 * time.Second)
	batchClient.mu.Lock()
	batchClient.rawDetails.put("CVE-2026-9998", osvVuln{
		ID: "CVE-2026-9998",
		Affected: []osvAffected{{
			Package:  osvAffectedPackage{Name: "openssl", Ecosystem: "Ubuntu:24.04"},
			Versions: []string{"1.0.0"},
		}},
	}, detailExp, batchClient.cacheLimit())
	batchClient.mu.Unlock()
	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04"}
	if _, err := batchClient.QueryBatch(context.Background(), []models.PackageInfo{pkg}); err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	batchClient.mu.Lock()
	_, pkgExp, ok := batchClient.cache.getWithExpiry(osvCacheKey("Ubuntu:24.04", pkg), time.Now())
	batchClient.mu.Unlock()
	if !ok || !pkgExp.Equal(detailExp) {
		t.Fatalf("package cache expiry = %v (ok=%v), want %v", pkgExp, ok, detailExp)
	}
}

func TestOSVBatchCoalescingSkippedForeignChunkRetriesIndependently(t *testing.T) {
	// Ensure >= osvBatchWorkers+1 chunks so an early chunk failure leaves the final chunk unscheduled.
	const totalPkgs = (osvBatchWorkers + 1) * osvBatchSize
	pkgsA := make([]models.PackageInfo, totalPkgs)
	for i := 0; i < totalPkgs; i++ {
		pkgsA[i] = models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%04d", i),
			Version:   "1.0.0",
			Ecosystem: "Go",
		}
	}
	targetPkg := pkgsA[totalPkgs-1]

	started := make(chan struct{}, osvBatchWorkers+2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }

	var targetCalls atomic.Int32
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
		hasTarget := false
		for _, q := range req.Queries {
			if q.Package.Name == targetPkg.Name {
				hasTarget = true
				break
			}
		}
		if hasTarget {
			targetCalls.Add(1)
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == targetPkg.Name {
					results[i] = osvBatchResult{Vulns: []osvVuln{{
						ID:       "CVE-2026-TARGET",
						Summary:  "target vulnerability",
						Severity: []osvSeverityScore{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
					}}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
			return
		}
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		http.Error(w, "chunk failure", http.StatusInternalServerError)
	}))
	defer srv.Close()
	defer releaseAll()

	client := NewOSVClient(srv.URL, srv.Client())
	resA := make(chan osvBatchCallResult, 1)
	resB := make(chan osvBatchCallResult, 1)
	go func() {
		v, err := client.QueryBatch(context.Background(), pkgsA)
		resA <- osvBatchCallResult{vulns: v, err: err}
	}()
	// Wait until all initial workers are occupied on chunks 0..osvBatchWorkers-1 so chunk 4 stays queued.
	for i := 0; i < osvBatchWorkers; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d/%d batch workers started", i, osvBatchWorkers)
		}
	}
	go func() {
		v, err := client.QueryBatch(context.Background(), []models.PackageInfo{targetPkg})
		resB <- osvBatchCallResult{vulns: v, err: err}
	}()
	waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", targetPkg), 2)
	releaseAll()

	gotA := awaitOSVBatchResult(t, resA)
	if gotA.err == nil {
		t.Fatal("caller A unexpectedly succeeded after chunk failure")
	}
	gotB := awaitOSVBatchResult(t, resB)
	if gotB.err != nil {
		t.Fatalf("caller B inherited unrelated foreign chunk error: %v", gotB.err)
	}
	if list := gotB.vulns[pkgKey(targetPkg)]; len(list) != 1 || list[0].ID != "CVE-2026-TARGET" {
		t.Fatalf("caller B vulns = %+v, want CVE-2026-TARGET", list)
	}
	if targetCalls.Load() != 1 {
		t.Fatalf("target package OSV batch calls = %d, want 1", targetCalls.Load())
	}
}

func TestOfflineBundleMatchCacheBoundsAndReloadEviction(t *testing.T) {
	mkBundle := func(advCount int) *OfflineBundle {
		advs := make([]models.TriageAdvisory, advCount)
		for i := 0; i < advCount; i++ {
			advs[i] = models.TriageAdvisory{
				ID:       fmt.Sprintf("CVE-2026-%04d", i),
				Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name:       "shared-pkg",
					Ecosystem:  "Ubuntu",
					Introduced: "0",
					Fixed:      "9.0.0",
				}},
			}
		}
		b := &OfflineBundle{Advisories: advs}
		b.index()
		return b
	}

	b1 := mkBundle(2)
	cache := &OfflineBundleMatchCache{maxEntries: 3, maxVulns: 4}
	pkgs := []models.PackageInfo{
		{Name: "zero-1", Version: "1.0", Ecosystem: "Ubuntu"},
		{Name: "zero-2", Version: "1.0", Ecosystem: "Ubuntu"},
		{Name: "zero-3", Version: "1.0", Ecosystem: "Ubuntu"},
		{Name: "zero-4", Version: "1.0", Ecosystem: "Ubuntu"},
	}
	if _, err := b1.queryBatchWithCache(context.Background(), pkgs, cache, 1); err != nil {
		t.Fatalf("queryBatchWithCache zero-match cap: %v", err)
	}
	cache.mu.Lock()
	gotEntries, gotVulns := len(cache.entries.entries), cache.storedVulns
	cache.mu.Unlock()
	if gotEntries != 3 || gotVulns != 0 {
		t.Fatalf("after 4 zero-match entries: len=%d storedVulns=%d, want 3/0", gotEntries, gotVulns)
	}

	// Each shared-pkg version matches 2 vulns; 3 distinct versions would total 6 > maxVulns(4), so oldest evicts to <= 4.
	vulnPkgs := []models.PackageInfo{
		{Name: "shared-pkg", Version: "1.0", Ecosystem: "Ubuntu"},
		{Name: "shared-pkg", Version: "2.0", Ecosystem: "Ubuntu"},
		{Name: "shared-pkg", Version: "3.0", Ecosystem: "Ubuntu"},
	}
	res, err := b1.queryBatchWithCache(context.Background(), vulnPkgs, cache, 1)
	if err != nil {
		t.Fatalf("queryBatchWithCache vuln cap: %v", err)
	}
	for _, p := range vulnPkgs {
		if len(res[pkgKey(p)]) != 2 {
			t.Fatalf("matched %s = %d, want 2", p.Version, len(res[pkgKey(p)]))
		}
	}
	cache.mu.Lock()
	gotEntries, gotVulns = len(cache.entries.entries), cache.storedVulns
	cache.mu.Unlock()
	if gotEntries > 3 || gotVulns > 4 || gotVulns != gotEntries*2 {
		t.Fatalf("after vuln-weight cap: len=%d storedVulns=%d, want len<=3 storedVulns<=4 exact accounting", gotEntries, gotVulns)
	}

	// Oversized single match (> maxVulns) on a new generation evicts stale entries without caching itself.
	bBig := mkBundle(5)
	bigRes, err := bBig.queryBatchWithCache(context.Background(), []models.PackageInfo{{Name: "shared-pkg", Version: "1.0", Ecosystem: "Ubuntu"}}, cache, 2)
	if err != nil {
		t.Fatalf("queryBatchWithCache oversized: %v", err)
	}
	if len(bigRes[pkgKey(models.PackageInfo{Name: "shared-pkg", Version: "1.0", Ecosystem: "Ubuntu"})]) != 5 {
		t.Fatalf("oversized result len = %d, want 5", len(bigRes[pkgKey(models.PackageInfo{Name: "shared-pkg", Version: "1.0", Ecosystem: "Ubuntu"})]))
	}
	cache.mu.Lock()
	gotEntries, gotVulns = len(cache.entries.entries), cache.storedVulns
	cache.mu.Unlock()
	if gotEntries != 0 || gotVulns != 0 {
		t.Fatalf("after oversized new-generation entry: len=%d storedVulns=%d, want 0/0", gotEntries, gotVulns)
	}

	// Bundle generation advance clears stale entries, and a late stale-generation write must not wipe it.
	if _, err := b1.queryBatchWithCache(context.Background(), []models.PackageInfo{{Name: "zero-1", Version: "1.0", Ecosystem: "Ubuntu"}}, cache, 3); err != nil {
		t.Fatalf("queryBatchWithCache gen reload: %v", err)
	}
	if _, err := b1.queryBatchWithCache(context.Background(), []models.PackageInfo{{Name: "zero-2", Version: "1.0", Ecosystem: "Ubuntu"}}, cache, 1); err != nil {
		t.Fatalf("queryBatchWithCache stale gen: %v", err)
	}
	cache.mu.Lock()
	gotEntries, gotVulns = len(cache.entries.entries), cache.storedVulns
	activeGen := cache.activeBundleGen
	cache.mu.Unlock()
	if gotEntries != 1 || gotVulns != 0 || activeGen != 3 || cache.Len() != 1 {
		t.Fatalf("after stale generation write: len=%d storedVulns=%d activeGen=%d, want 1/0/3", gotEntries, gotVulns, activeGen)
	}
}

func TestOSVClientCanEvaluateQueriesAndEligibility(t *testing.T) {
	var nilClient *OSVClient
	if nilClient.CanEvaluateQueries() {
		t.Fatal("nil client reported query capability")
	}
	online := NewOSVClient("http://example.invalid", nil)
	if !online.CanEvaluateQueries() {
		t.Fatal("online client cannot evaluate queries")
	}
	airgapNoBundle := NewOSVClient("http://example.invalid", nil)
	airgapNoBundle.SetOfflineBundle(nil, true)
	if airgapNoBundle.CanEvaluateQueries() {
		t.Fatal("airgap client without bundle reported query capability")
	}
	bundle := &OfflineBundle{}
	airgapBundle := NewOSVClient("http://example.invalid", nil)
	airgapBundle.SetOfflineBundle(bundle, true)
	if !airgapBundle.CanEvaluateQueries() {
		t.Fatal("valid airgap bundle cannot evaluate queries")
	}
	airgapBundle.SetOfflineBundleValidator(func() bool { return false })
	if airgapBundle.CanEvaluateQueries() {
		t.Fatal("expired airgap bundle reported query capability")
	}
	online.SetOfflineBundle(nil, false)
	if !online.CanEvaluateQueries() {
		t.Fatal("online client with nil bundle cannot evaluate queries")
	}

	for _, tc := range []struct {
		name string
		pkg  models.PackageInfo
		want bool
	}{
		{"normal", models.PackageInfo{Name: "openssl", Version: "3.0.0", Ecosystem: "Debian:12"}, true},
		{"empty name", models.PackageInfo{Name: "  ", Version: "1.0"}, false},
		{"third party deb", models.PackageInfo{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "NodeSource"}, false},
		{"linux meta source", models.PackageInfo{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-meta"}, false},
		{"linux meta variant", models.PackageInfo{Name: "linux-oracle", Version: "6.8.0-1015.16", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-meta-oracle"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := osvQueryEligible(tc.pkg); got != tc.want {
				t.Fatalf("osvQueryEligible(%+v) = %t, want %t", tc.pkg, got, tc.want)
			}
		})
	}
}

func TestMergeVulnerabilitiesDuplicateMergesAliasesAndFixes(t *testing.T) {
	merged := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-1", Severity: models.SeverityMedium, Aliases: []string{"ALIAS-B", "CVE-2024-1"}, Fixed: "1.2.3"}},
		[]Vulnerability{{ID: "CVE-2024-1", Summary: "summary", Severity: models.SeverityHigh, Aliases: []string{"ALIAS-A", "CVE-2024-1"}, Fixed: "1.2.10"}},
	)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want one vulnerability", merged)
	}
	vuln := merged[0]
	if vuln.Summary != "summary" || vuln.Severity != models.SeverityHigh || vuln.Fixed != "1.2.10" || vuln.FixUnknown {
		t.Fatalf("merged vuln = %+v", vuln)
	}
	if !reflect.DeepEqual(vuln.Aliases, []string{"ALIAS-A", "ALIAS-B", "CVE-2024-1"}) {
		t.Fatalf("merged aliases = %v", vuln.Aliases)
	}

	preserveSummary := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-2", Summary: "first", Fixed: "2.0"}},
		[]Vulnerability{{ID: "CVE-2024-2", Summary: "second", Fixed: "1.0"}},
	)
	if len(preserveSummary) != 1 || preserveSummary[0].Summary != "first" || preserveSummary[0].Fixed != "2.0" {
		t.Fatalf("preserve summary/higher fixed = %+v", preserveSummary)
	}

	irreconcilable := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-3", Fixed: "1.0"}},
		[]Vulnerability{{ID: "CVE-2024-3", Fixed: "bad version"}},
	)
	if len(irreconcilable) != 1 || irreconcilable[0].Fixed != "" || !irreconcilable[0].FixUnknown {
		t.Fatalf("irreconcilable fixed = %+v, want unknown", irreconcilable)
	}

	stickyUnknown := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-4", FixUnknown: true}},
		[]Vulnerability{{ID: "CVE-2024-4", Fixed: "3.0"}},
	)
	if len(stickyUnknown) != 1 || stickyUnknown[0].Fixed != "" || !stickyUnknown[0].FixUnknown {
		t.Fatalf("sticky unknown merge = %+v", stickyUnknown)
	}
	stickyUnknownReverse := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-4", Fixed: "3.0"}},
		[]Vulnerability{{ID: "CVE-2024-4", FixUnknown: true}},
	)
	if len(stickyUnknownReverse) != 1 || stickyUnknownReverse[0].Fixed != "" || !stickyUnknownReverse[0].FixUnknown {
		t.Fatalf("reverse sticky unknown merge = %+v", stickyUnknownReverse)
	}

	defaultMerged := mergeVulnerabilities(
		[]Vulnerability{{ID: "CVE-2024-5", Fixed: "1.0"}},
		[]Vulnerability{{ID: "CVE-2024-5", Fixed: "2.0"}},
	)
	if len(defaultMerged) != 1 || defaultMerged[0].Fixed != "2.0" {
		t.Fatalf("default merged fixed = %+v", defaultMerged)
	}
}

func TestMergeVulnerabilitiesThreeWayOrderIndependentStickyUnknown(t *testing.T) {
	entries := []Vulnerability{
		{ID: "CVE-2024-10", Summary: "beta", Severity: models.SeverityMedium, Aliases: []string{"Z"}, Fixed: "1.2.3"},
		{ID: "CVE-2024-10", Summary: "alpha", Severity: models.SeverityHigh, Aliases: []string{"A"}, Fixed: "bad version"},
		{ID: "CVE-2024-10", Summary: "gamma", Severity: models.SeverityCritical, Aliases: []string{"M"}, Fixed: "1.2.10"},
	}
	permutations := [][]int{
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0},
	}
	for _, perm := range permutations {
		merged := mergeVulnerabilitiesForEcosystem("debian", nil, []Vulnerability{
			entries[perm[0]], entries[perm[1]], entries[perm[2]],
		})
		if len(merged) != 1 || !merged[0].FixUnknown || merged[0].Fixed != "" {
			t.Fatalf("permutation %v merged = %+v, want sticky unknown fix", perm, merged)
		}
		got := merged[0]
		if got.Summary != "alpha" || got.Severity != models.SeverityCritical ||
			!reflect.DeepEqual(got.Aliases, []string{"A", "M", "Z"}) {
			t.Fatalf("permutation %v non-deterministic merge = %+v", perm, got)
		}
	}
}

func TestOfflineBundleDuplicateAdvisoryIDsMergeOrderIndependent(t *testing.T) {
	advisories := []models.TriageAdvisory{
		{
			ID: "CVE-2026-9001", Summary: "second", Severity: models.SeverityHigh, Aliases: []string{"ALIAS-A"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "1.5",
			}},
		},
		{
			ID: "CVE-2026-9001", Summary: "first", Severity: models.SeverityMedium, Aliases: []string{"ALIAS-B"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0",
			}},
		},
	}
	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{advisories[order[0]], advisories[order[1]]}}
		bundle.index()
		vulns, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("order %v QueryBatch: %v", order, err)
		}
		got := vulns[pkgKey(pkg)]
		if len(got) != 1 {
			t.Fatalf("order %v vulns = %+v, want one merged vulnerability", order, got)
		}
		if got[0].ID != "CVE-2026-9001" || got[0].Summary != "first" || got[0].Severity != models.SeverityHigh ||
			got[0].Fixed != "2.0" || got[0].FixUnknown {
			t.Fatalf("order %v merged vuln = %+v", order, got[0])
		}
		if !reflect.DeepEqual(got[0].Aliases, []string{"ALIAS-A", "ALIAS-B"}) {
			t.Fatalf("order %v aliases = %v, want merged aliases", order, got[0].Aliases)
		}
	}
}

func TestAnalyzeAdvisoryFixesAndRebootRemediation(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_kernel", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	key := "linux-image-6.1.0-27-amd64@6.1.119-1"
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	t.Run("duplicate advisory keeps higher fix and blocks reboot-only", func(t *testing.T) {
		rec := &recordingOSV{vulns: map[string][]Vulnerability{
			key: {
				{ID: "DSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1"}, Fixed: "6.1.120-1"},
				{ID: "CVE-2024-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1"}, Fixed: "6.1.121-1"},
			},
		}}
		res := New(rec).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		cve := mustRule(t, res.Findings, RuleCVEPackage)
		fixes, ok := cve.Evidence["advisory_fixes"].([]models.PackageFixRequirement)
		if !ok || len(fixes) != 2 {
			t.Fatalf("advisory_fixes = %#v, want DSA and CVE", cve.Evidence["advisory_fixes"])
		}
		fixByID := map[string]string{}
		for _, fix := range fixes {
			fixByID[fix.AdvisoryID] = fix.RequiredFixedVersion
		}
		if fixByID["DSA-1"] != "6.1.120-1" || fixByID["CVE-2024-1"] != "6.1.121-1" {
			t.Fatalf("reconciled fixes = %v, want higher CVE fix", fixByID)
		}
		if strings.Contains(strings.ToLower(cve.Remediation), "already installed") || cve.RemediationCmd == "sudo reboot" {
			t.Fatalf("newer kernel fix recommended reboot-only: %q / %q", cve.Remediation, cve.RemediationCmd)
		}
	})

	t.Run("all vulnerabilities satisfied recommends reboot-only", func(t *testing.T) {
		rec := &recordingOSV{vulns: map[string][]Vulnerability{
			key: {
				{ID: "DSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1"}, Fixed: "6.1.120-1"},
				{ID: "DSA-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-2"}, Fixed: "6.1.120-1"},
			},
		}}
		res := New(rec).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		cve := mustRule(t, res.Findings, RuleCVEPackage)
		if !strings.Contains(strings.ToLower(cve.Remediation), "already installed") || cve.RemediationCmd != "sudo reboot" {
			t.Fatalf("satisfied fixes remediation = %q / %q, want reboot-only", cve.Remediation, cve.RemediationCmd)
		}
	})

	t.Run("unknown or missing fix prevents reboot-only and advisory fixes", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			extra Vulnerability
		}{
			{"fix unknown", Vulnerability{ID: "DSA-3", Severity: models.SeverityHigh, FixUnknown: true}},
			{"fix empty", Vulnerability{ID: "DSA-4", Severity: models.SeverityHigh}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := &recordingOSV{vulns: map[string][]Vulnerability{
					key: {
						{ID: "DSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1"}, Fixed: "6.1.120-1"},
						tc.extra,
					},
				}}
				res := New(rec).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
				cve := mustRule(t, res.Findings, RuleCVEPackage)
				if _, ok := cve.Evidence["advisory_fixes"]; ok {
					t.Fatalf("incomplete advisory_fixes emitted = %#v", cve.Evidence["advisory_fixes"])
				}
				if strings.Contains(strings.ToLower(cve.Remediation), "already installed") || cve.RemediationCmd == "sudo reboot" {
					t.Fatalf("unknown fix recommended reboot-only: %q / %q", cve.Remediation, cve.RemediationCmd)
				}
			})
		}
	})

	t.Run("irreconcilable advisory fixes mark fix status unknown", func(t *testing.T) {
		rec := &recordingOSV{vulns: map[string][]Vulnerability{
			key: {
				{ID: "DSA-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-5"}, Fixed: "6.1.120-1"},
				{ID: "CVE-2024-5", Severity: models.SeverityHigh, Fixed: "bad version!"},
			},
		}}
		res := New(rec).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		cve := mustRule(t, res.Findings, RuleCVEPackage)
		if _, ok := cve.Evidence["advisory_fixes"]; ok {
			t.Fatalf("irreconcilable advisory_fixes emitted = %#v", cve.Evidence["advisory_fixes"])
		}
		if cve.Evidence["fix_status"] != "unknown" {
			t.Fatalf("fix_status = %v, want unknown", cve.Evidence["fix_status"])
		}
		if strings.Contains(strings.ToLower(cve.Remediation), "already installed") || cve.RemediationCmd == "sudo reboot" {
			t.Fatalf("irreconcilable fixes recommended reboot-only: %q / %q", cve.Remediation, cve.RemediationCmd)
		}
	})
}

func TestAnalyzeProductionOSVClientKernelQueryCoverage(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	key := "linux-image-6.1.0-27-amd64@6.1.119-1"
	prevFP := Fingerprint("host_1", RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian")
	prev := models.Finding{
		Fingerprint: prevFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2024-0001"},
		Evidence: map[string]any{
			"package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1",
			"kernel_package": true, "running": true,
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	t.Run("linux-meta filtered", func(t *testing.T) {
		var queried []string
		var mu sync.Mutex
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			mu.Lock()
			for _, q := range payload.Queries {
				queried = append(queried, q.Package.Name+"@"+q.Version+"|"+q.Package.Ecosystem)
			}
			mu.Unlock()
			results := make([]osvBatchResult, len(payload.Queries))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		}))
		defer server.Close()

		packages := []models.PackageInfo{
			{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux-meta"},
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
			{Name: "openssl", Version: "3.0.0", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"},
		}
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
		snap := models.Snapshot{ID: "snap_meta", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
		client := NewOSVClient(server.URL, server.Client())
		res := New(client).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		if res.OSVFailed || !res.OSVEvaluated || res.KernelQuerySucceeded {
			t.Fatalf("flags = failed:%t evaluated:%t kernel:%t, want failed:false evaluated:true kernel:false", res.OSVFailed, res.OSVEvaluated, res.KernelQuerySucceeded)
		}
		mu.Lock()
		for _, query := range queried {
			if strings.HasPrefix(query, key+"|") {
				t.Errorf("linux-meta source kernel package was queried: %v", queried)
			}
		}
		mu.Unlock()

		CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
			Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
			OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, KernelQuerySucceeded: res.KernelQuerySucceeded,
		})
		carried := mustRule(t, res.Findings, RuleCVEPackage)
		if carried.Fingerprint != prevFP || carried.Evidence["evidence_snapshot_id"] != "snap_prev" || carried.Evidence["evidence_carried_forward"] != true {
			t.Fatalf("kernel CVE not carried forward = %+v", carried)
		}
	})

	t.Run("unconfigured airgap", func(t *testing.T) {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			http.Error(w, "unexpected network query", http.StatusInternalServerError)
		}))
		defer server.Close()

		packages := []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		}
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
		snap := models.Snapshot{ID: "snap_airgap", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
		client := NewOSVClient(server.URL, server.Client())
		client.SetOfflineBundle(nil, true)
		if client.CanEvaluateQueries() {
			t.Fatal("unconfigured airgap client reported query capability")
		}
		res := New(client).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		if res.OSVFailed || res.OSVEvaluated || res.KernelQuerySucceeded {
			t.Fatalf("flags = failed:%t evaluated:%t kernel:%t, want all false", res.OSVFailed, res.OSVEvaluated, res.KernelQuerySucceeded)
		}
		if calls.Load() != 0 {
			t.Fatalf("unconfigured airgap made %d network calls", calls.Load())
		}
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
			Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
			OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, KernelQuerySucceeded: res.KernelQuerySucceeded,
		})
		carried := mustRule(t, res.Findings, RuleCVEPackage)
		if carried.Fingerprint != prevFP || carried.Evidence["evidence_snapshot_id"] != "snap_prev" || carried.Evidence["evidence_carried_forward"] != true {
			t.Fatalf("airgap kernel CVE not carried forward = %+v", carried)
		}
	})
}

func TestAnalyzeNonRunningKernelCVEOnlyTagsKernelPackage(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-27-cloud-amd64", "6.1.119-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_cloud", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	rec := &recordingOSV{vulns: map[string][]Vulnerability{
		"linux-image-6.1.0-27-cloud-amd64@6.1.119-1": {{
			ID: "CVE-2024-7777", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-7777"}, Fixed: "6.1.120-1",
		}},
	}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	res := New(rec).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
	cve := mustRule(t, res.Findings, RuleCVEPackage)
	if cve.Evidence["package"] != "linux-image-6.1.0-27-cloud-amd64" {
		t.Fatalf("cve package = %v", cve.Evidence["package"])
	}
	if cve.Evidence["kernel_package"] != true || cve.Evidence["running"] != false {
		t.Fatalf("non-running kernel evidence = %+v", cve.Evidence)
	}
	reboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityMedium)
	CarryForwardUnverifiedFindingsWithOptions(&res, facts, nil, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	reboot = mustRule(t, res.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityMedium)
}

func TestReconcileEquivalentFixedVersionsOrderIndependent(t *testing.T) {
	leftFirst := mergeVulnerabilitiesForEcosystem("Debian:12",
		[]Vulnerability{{ID: "DSA-1", Severity: models.SeverityHigh, Fixed: "1.5"}},
		[]Vulnerability{{ID: "DSA-1", Severity: models.SeverityHigh, Fixed: "1.5-0"}},
	)
	rightFirst := mergeVulnerabilitiesForEcosystem("Debian:12",
		[]Vulnerability{{ID: "DSA-1", Severity: models.SeverityHigh, Fixed: "1.5-0"}},
		[]Vulnerability{{ID: "DSA-1", Severity: models.SeverityHigh, Fixed: "1.5"}},
	)
	if len(leftFirst) != 1 || len(rightFirst) != 1 {
		t.Fatalf("merged counts = %d/%d, want 1", len(leftFirst), len(rightFirst))
	}
	if leftFirst[0].Fixed != rightFirst[0].Fixed || leftFirst[0].Fixed != "1.5" {
		t.Fatalf("equivalent fixed versions order-dependent: left=%q right=%q", leftFirst[0].Fixed, rightFirst[0].Fixed)
	}

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_tie", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	a := Vulnerability{ID: "DSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9001"}, Fixed: "6.1.120"}
	b := Vulnerability{ID: "DSA-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9001"}, Fixed: "6.1.120-0"}
	run := func(list []Vulnerability) []models.PackageFixRequirement {
		rec := &recordingOSV{vulns: map[string][]Vulnerability{"linux-image-6.1.0-27-amd64@6.1.119-1": list}}
		res := New(rec).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		cve := mustRule(t, res.Findings, RuleCVEPackage)
		fixes, _ := cve.Evidence["advisory_fixes"].([]models.PackageFixRequirement)
		return fixes
	}
	ab := run([]Vulnerability{a, b})
	ba := run([]Vulnerability{b, a})
	if !reflect.DeepEqual(ab, ba) {
		t.Fatalf("advisory_fixes order-dependent:\nab=%+v\nba=%+v", ab, ba)
	}
	for _, fix := range ab {
		if fix.AdvisoryID == "CVE-2026-9001" && fix.RequiredFixedVersion != "6.1.120" {
			t.Fatalf("shared CVE alias tie-break = %q, want 6.1.120", fix.RequiredFixedVersion)
		}
	}
}

func TestOfflineBundleMatchPackageLinearAllocations(t *testing.T) {
	makeBundle := func(count int) *OfflineBundle {
		advisories := make([]models.TriageAdvisory, count)
		idx := make([]int, count)
		for i := 0; i < count; i++ {
			advisories[i] = models.TriageAdvisory{
				ID:       fmt.Sprintf("DSA-%04d", i),
				Severity: models.SeverityMedium,
				Aliases:  []string{fmt.Sprintf("CVE-2026-%04d", i)},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name:       "openssl",
					Ecosystem:  "Debian:12",
					Introduced: "0",
					Fixed:      "3.0.99",
				}},
			}
			idx[i] = i
		}
		return &OfflineBundle{advisories: advisories, byPackage: map[string][]int{"openssl": idx}}
	}
	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.1", Ecosystem: "Debian:12"}
	b128 := makeBundle(128)
	b256 := makeBundle(256)
	alloc128 := testing.AllocsPerRun(5, func() {
		matched, _ := b128.matchPackage(pkg, nil)
		if len(matched) != 128 {
			t.Fatalf("matched = %d, want 128", len(matched))
		}
	})
	alloc256 := testing.AllocsPerRun(5, func() {
		matched, _ := b256.matchPackage(pkg, nil)
		if len(matched) != 256 {
			t.Fatalf("matched = %d, want 256", len(matched))
		}
	})
	if alloc128 <= 0 || alloc256/alloc128 > 2.4 {
		t.Fatalf("matchPackage alloc scaling non-linear: 128=%.0f 256=%.0f ratio=%.2f", alloc128, alloc256, alloc256/alloc128)
	}
}
