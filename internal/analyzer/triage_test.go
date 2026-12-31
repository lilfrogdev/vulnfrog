package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type stubAdvisoryFetcher struct {
	advisory *models.TriageAdvisory
	err      error
	calls    atomic.Int32
}

func (s *stubAdvisoryFetcher) GetAdvisory(_ context.Context, _ string) (*models.TriageAdvisory, error) {
	s.calls.Add(1)
	return s.advisory, s.err
}

func TestOSVGetAdvisory(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/GHSA-test-1234" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"id":"GHSA-test-1234",
			"details":"A detailed description of the advisory.",
			"aliases":["CVE-2024-9999"],
			"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[
				{"package":{"ecosystem":"Ubuntu","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.13-0ubuntu3.2"}]}]},
				{"package":{"ecosystem":"Ubuntu","name":"libssl3"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.13-0ubuntu3.2"}]}]}
			]
		}`)
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	first, err := client.GetAdvisory(context.Background(), "GHSA-test-1234")
	if err != nil {
		t.Fatalf("GetAdvisory error: %v", err)
	}
	if first.ID != "GHSA-test-1234" || first.Source != "osv" {
		t.Fatalf("advisory identity = %+v", first)
	}
	if first.Summary == "" || !strings.Contains(first.Summary, "detailed description") {
		t.Fatalf("summary fallback = %q", first.Summary)
	}
	if first.Severity != models.SeverityCritical || first.CVSSScore != 9.8 {
		t.Fatalf("severity = %s score = %v, want critical/9.8", first.Severity, first.CVSSScore)
	}
	if first.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" || first.AttackVector != "network" {
		t.Fatalf("vector = %q attack = %q", first.CVSSVector, first.AttackVector)
	}
	if len(first.FixedVersions) != 1 || first.FixedVersions[0] != "3.0.13-0ubuntu3.2" {
		t.Fatalf("fixed versions = %v", first.FixedVersions)
	}
	if len(first.AffectedPackages) != 2 {
		t.Fatalf("affected packages = %+v", first.AffectedPackages)
	}
	if !containsString(first.Aliases, "CVE-2024-9999") {
		t.Fatalf("aliases = %v", first.Aliases)
	}

	second, err := client.GetAdvisory(context.Background(), "ghsa-test-1234")
	if err != nil {
		t.Fatalf("cached GetAdvisory error: %v", err)
	}
	if second.ID != "GHSA-test-1234" {
		t.Fatalf("cached advisory = %+v", second)
	}
	if calls.Load() != 1 {
		t.Fatalf("detail calls = %d, want 1 (cache)", calls.Load())
	}
}

func TestOSVAdvisoryAuthGatedAndVersions(t *testing.T) {
	cases := []struct {
		name     string
		vector   string
		pkg      string
		wantAuth bool
	}{
		{"privileged ssh", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H", "openssh-server", true},
		{"high privilege ssh", "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H", "openssh", true},
		{"anonymous ssh", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "openssh-server", false},
		{"privileged non-ssh", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H", "nginx", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"id":"CVE-2025-8888","summary":"auth fixture","severity":[{"type":"CVSS_V3","score":%q}],"affected":[{"package":{"ecosystem":"Ubuntu","name":%q},"versions":["9.0p1","9.2p1"]}]}`, tc.vector, tc.pkg)
			}))
			defer server.Close()

			advisory, err := NewOSVClient(server.URL, server.Client()).GetAdvisory(context.Background(), "CVE-2025-8888")
			if err != nil {
				t.Fatalf("GetAdvisory error: %v", err)
			}
			if advisory.AuthGated != tc.wantAuth {
				t.Fatalf("AuthGated = %v, want %v", advisory.AuthGated, tc.wantAuth)
			}
			if len(advisory.AffectedPackages) != 1 || len(advisory.AffectedPackages[0].Versions) != 2 {
				t.Fatalf("affected packages = %+v, want versions preserved", advisory.AffectedPackages)
			}
		})
	}
}

func TestTriageKEVEPSSEnrichment(t *testing.T) {
	var kevCalls, epssCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			kevCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2025-9999","dateAdded":"2025-01-02"}]}`)
		case "/epss":
			epssCalls.Add(1)
			if r.URL.Query().Get("cve") != "CVE-2025-9999" {
				t.Errorf("epss query = %q", r.URL.Query().Get("cve"))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":[{"epss":"0.52","percentile":"0.98"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	fetcher := &stubAdvisoryFetcher{advisory: &models.TriageAdvisory{
		ID:               "GHSA-aaaa-bbbb",
		Aliases:          []string{"CVE-2025-9999"},
		Summary:          "stub advisory",
		Severity:         models.SeverityHigh,
		CVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		AttackVector:     "network",
		FixedVersions:    []string{"1.2.3"},
		Source:           "osv",
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "example", Fixed: "1.2.3"}},
	}}
	engine := NewTriageEngine(TriageOptions{
		OSV:              fetcher,
		HTTPClient:       server.Client(),
		KEVURL:           server.URL + "/kev.json",
		EPSSBaseURL:      server.URL + "/epss",
		StaticAdvisories: map[string]models.TriageAdvisory{},
	})

	hosts := []TriageHostInput{{Host: models.Host{ID: "h1", Hostname: "web1", Status: models.HostStatusOnline}, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{}}}}
	first, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-9999"}, hosts)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if first.Advisory == nil {
		t.Fatal("expected advisory")
	}
	if !first.Advisory.KEV || first.Advisory.KEVDateAdded != "2025-01-02" {
		t.Fatalf("KEV enrichment = %+v", first.Advisory)
	}
	if first.Advisory.EPSSScore != 0.52 || first.Advisory.EPSSPercentile != 0.98 {
		t.Fatalf("EPSS enrichment = %+v", first.Advisory)
	}

	if _, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-9999"}, hosts); err != nil {
		t.Fatalf("second Evaluate error: %v", err)
	}
	if kevCalls.Load() != 1 || epssCalls.Load() != 1 {
		t.Fatalf("enrichment calls kev=%d epss=%d, want 1/1", kevCalls.Load(), epssCalls.Load())
	}
}

func TestTriageGracefulOfflineFallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	fetcher := &stubAdvisoryFetcher{advisory: &models.TriageAdvisory{
		ID:           "CVE-2025-1111",
		Summary:      "stub",
		Severity:     models.SeverityHigh,
		AttackVector: "network",
		Source:       "osv",
	}}
	engine := NewTriageEngine(TriageOptions{
		OSV:              fetcher,
		HTTPClient:       server.Client(),
		KEVURL:           server.URL + "/kev.json",
		EPSSBaseURL:      server.URL + "/epss",
		StaticAdvisories: map[string]models.TriageAdvisory{},
	})
	hosts := []TriageHostInput{{Host: models.Host{ID: "h1", Hostname: "web1"}, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{}}}}
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-1111"}, hosts)
	if err != nil {
		t.Fatalf("Evaluate error = %v, want nil graceful fallback", err)
	}
	if response.Advisory == nil || response.Advisory.KEV || response.Advisory.EPSSScore != 0 {
		t.Fatalf("fallback advisory = %+v, want no KEV/EPSS", response.Advisory)
	}
}

func TestTriageVerdicts(t *testing.T) {
	exposedFacts := func(hostname, version string) models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: hostname},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			Processes: []models.ProcessInfo{
				{PID: 100, Comm: "sshd", Args: "/usr/sbin/sshd -D"},
			},
			Packages: []models.PackageInfo{{Name: "openssh-server", Version: version, Ecosystem: "Ubuntu", Manager: "dpkg"}},
		}
	}

	exposed := exposedFacts("exposed", "1:9.6p1-3ubuntu13.2")
	exposed.SSH = models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"}

	keyOnly := exposedFacts("key-only", "1:9.6p1-3ubuntu13.2")
	keyOnly.SSH = models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no"}

	internal := exposedFacts("internal", "1:9.6p1-3ubuntu13.2")
	internal.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 22, Process: "sshd", Public: false}}

	stopped := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "stopped"},
		Packages: []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
		},
	}

	absent := models.SnapshotFacts{
		Host:  models.HostMetadata{Hostname: "absent"},
		Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
		},
	}

	patched := exposedFacts("patched", "1:9.6p1-3ubuntu13.3")
	patched.CollectorReports = map[string]models.CollectorReport{
		"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
	}

	hosts := []TriageHostInput{
		{Host: models.Host{ID: "h_exposed", Hostname: "exposed"}, Snapshot: &models.Snapshot{Facts: exposed}},
		{Host: models.Host{ID: "h_key", Hostname: "key-only"}, Snapshot: &models.Snapshot{Facts: keyOnly}},
		{Host: models.Host{ID: "h_internal", Hostname: "internal"}, Snapshot: &models.Snapshot{Facts: internal}},
		{Host: models.Host{ID: "h_stopped", Hostname: "stopped"}, Snapshot: &models.Snapshot{Facts: stopped}},
		{Host: models.Host{ID: "h_absent", Hostname: "absent"}, Snapshot: &models.Snapshot{Facts: absent}},
		{Host: models.Host{ID: "h_patched", Hostname: "patched"}, Snapshot: &models.Snapshot{Facts: patched}},
		{Host: models.Host{ID: "h_nosnapshot", Hostname: "nosnap"}},
	}

	engine := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: testStaticAdvisories()})
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "cve-2024-6387"}, hosts)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if response.Advisory == nil || response.Advisory.ID != "CVE-2024-6387" {
		t.Fatalf("advisory = %+v", response.Advisory)
	}
	if response.Advisory.AuthGated {
		t.Fatal("regreSSHion must not be marked auth-gated")
	}
	if len(response.Hosts) != 7 {
		t.Fatalf("hosts = %d, want 7", len(response.Hosts))
	}

	wantOrder := []string{"exposed", "key-only", "internal", "stopped", "nosnap", "absent", "patched"}
	for i, want := range wantOrder {
		if response.Hosts[i].Hostname != want {
			t.Fatalf("host order = %v, want %v", hostnames(response.Hosts), wantOrder)
		}
	}
	wantVerdicts := []models.TriageVerdict{
		models.VerdictExploitableNow,
		models.VerdictExploitableNow,
		models.VerdictInternalOnly,
		models.VerdictPresentMitigated,
		models.VerdictUnknown,
		models.VerdictNotAffected,
		models.VerdictNotAffected,
	}
	for i, want := range wantVerdicts {
		if response.Hosts[i].Verdict != want {
			t.Fatalf("host %s verdict = %s, want %s", response.Hosts[i].Hostname, response.Hosts[i].Verdict, want)
		}
	}
	summary := response.Summary
	if summary.TotalHosts != 7 || summary.ExploitableNow != 2 || summary.InternalOnly != 1 || summary.PresentMitigated != 1 || summary.Unknown != 1 || summary.NotAffected != 2 {
		t.Fatalf("summary = %+v", summary)
	}

	exposedResult := response.Hosts[0]
	if !containsString(exposedResult.Amplifiers, "high_epss") || !containsString(exposedResult.Amplifiers, "public_unblocked") {
		t.Fatalf("exposed amplifiers = %v", exposedResult.Amplifiers)
	}
	if containsString(exposedResult.Amplifiers, "kev") {
		t.Fatalf("unexpected kev amplifier: %v", exposedResult.Amplifiers)
	}
	if !strings.Contains(exposedResult.Remediation, "apt-get") {
		t.Fatalf("remediation = %q", exposedResult.Remediation)
	}
	if len(exposedResult.MatchedAssets) == 0 {
		t.Fatal("expected matched assets")
	}

	if !containsFold(exposedResult.Reasons, "exposed") {
		t.Fatalf("exposed reasons = %v", exposedResult.Reasons)
	}
	if !containsFold(response.Hosts[2].Reasons, "loopback") {
		t.Fatalf("internal reasons = %v", response.Hosts[2].Reasons)
	}
	if len(response.Hosts[3].MatchedAssets) == 0 {
		t.Fatal("expected stopped host matched assets")
	}
	if !containsFold(response.Hosts[6].Reasons, "already patched") {
		t.Fatalf("patched reasons = %v", response.Hosts[6].Reasons)
	}
}

func TestTriageAuthGatedSSHMitigation(t *testing.T) {
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "auth-gated"},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		Packages: []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no", EffectiveObserved: true},
		CollectorReports: map[string]models.CollectorReport{
			"ssh": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
		},
	}

	advisory := testStaticAdvisories()["CVE-2024-6387"]
	advisory.AuthGated = true
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2024-6387": advisory},
	})
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{hostInput("auth-gated", facts)})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	result := response.Hosts[0]
	if result.Verdict != models.VerdictPresentMitigated {
		t.Fatalf("verdict = %s, want present_mitigated (%v)", result.Verdict, result.Reasons)
	}
	if !containsFold(result.Reasons, "hardened") {
		t.Fatalf("reasons = %v, want hardened SSH mitigation", result.Reasons)
	}
}

func TestTriageMultiRangeAdvisory(t *testing.T) {
	advisory := models.TriageAdvisory{
		ID:            "CVE-2025-4242",
		Summary:       "multi-range advisory",
		Severity:      models.SeverityCritical,
		AttackVector:  "network",
		Source:        "static",
		FixedVersions: []string{"2.0.0", "3.5.0"},
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "example", Introduced: "1.0.0", Fixed: "2.0.0"},
			{Name: "example", Introduced: "3.0.0", Fixed: "3.5.0"},
			{Name: "exact-only", Versions: []string{"1.0.0", "1.0.1"}},
		},
	}
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-4242": advisory},
	})

	facts := func(version string) models.SnapshotFacts {
		return models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8443, Process: "example", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			Packages: []models.PackageInfo{{Name: "example", Version: version, Ecosystem: "Ubuntu", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			},
		}
	}
	hosts := []TriageHostInput{
		hostInput("range-two", facts("3.2.0")),
		hostInput("range-one", facts("1.5.0")),
		hostInput("gap", facts("2.5.0")),
		hostInput("patched", facts("3.6.0")),
		hostInput("below", facts("0.9.0")),
	}

	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-4242"}, hosts)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	results := map[string]models.TriageHostResult{}
	for _, result := range response.Hosts {
		results[result.Hostname] = result
	}

	rangeTwo := results["range-two"]
	if rangeTwo.Verdict != models.VerdictExploitableNow {
		t.Fatalf("range-two verdict = %s, want exploitable_now (%v)", rangeTwo.Verdict, rangeTwo.Reasons)
	}
	if len(rangeTwo.MatchedAssets) == 0 || rangeTwo.MatchedAssets[0].FixedVersion != "3.5.0" {
		t.Fatalf("range-two assets = %+v, want fixed 3.5.0", rangeTwo.MatchedAssets)
	}
	if results["range-one"].Verdict != models.VerdictExploitableNow {
		t.Fatalf("range-one verdict = %s, want exploitable_now", results["range-one"].Verdict)
	}
	if results["gap"].Verdict != models.VerdictNotAffected || !containsFold(results["gap"].Reasons, "already patched") {
		t.Fatalf("gap result = %s %v, want patched not affected", results["gap"].Verdict, results["gap"].Reasons)
	}
	if results["patched"].Verdict != models.VerdictNotAffected || !containsFold(results["patched"].Reasons, "already patched") {
		t.Fatalf("patched result = %s %v, want patched not affected", results["patched"].Verdict, results["patched"].Reasons)
	}
	if results["below"].Verdict != models.VerdictNotAffected || !containsFold(results["below"].Reasons, "predates") {
		t.Fatalf("below result = %s %v, want not affected below introduced", results["below"].Verdict, results["below"].Reasons)
	}
}

func TestTriageExactVersionList(t *testing.T) {
	advisory := models.TriageAdvisory{
		ID:           "CVE-2025-4343",
		Summary:      "exact versions advisory",
		Severity:     models.SeverityHigh,
		AttackVector: "network",
		Source:       "static",
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "exact-only", Versions: []string{"1.0.0"}},
		},
	}
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-4343": advisory},
	})
	facts := func(version string) models.SnapshotFacts {
		return models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8443, Process: "exact-only", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			Packages: []models.PackageInfo{{Name: "exact-only", Version: version, Ecosystem: "Ubuntu", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			},
		}
	}
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-4343"}, []TriageHostInput{
		hostInput("exact", facts("1.0.0")),
		hostInput("other", facts("2.0.0")),
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	results := map[string]models.TriageHostResult{}
	for _, result := range response.Hosts {
		results[result.Hostname] = result
	}
	if results["exact"].Verdict != models.VerdictExploitableNow {
		t.Fatalf("exact verdict = %s, want exploitable_now", results["exact"].Verdict)
	}
	if results["other"].Verdict != models.VerdictNotAffected {
		t.Fatalf("other verdict = %s, want not_affected", results["other"].Verdict)
	}
}

func TestTriageVersionsWithRangeUnion(t *testing.T) {
	status, fixed, _ := evaluateVersionRanges([]versionRange{{
		introduced: "0",
		fixed:      "1:8.9p1-3ubuntu0.10",
		versions:   []string{"1:8.9p1-3ubuntu0.1", "1:8.9p1-3ubuntu0.9"},
	}}, "1:8.9p1-3ubuntu0.8")
	if status != versionAffected || fixed != "1:8.9p1-3ubuntu0.10" {
		t.Fatalf("intermediate build = (%v, %q), want affected/fixed=1:8.9p1-3ubuntu0.10", status, fixed)
	}
	status, fixed, _ = evaluateVersionRanges([]versionRange{{
		introduced: "0",
		fixed:      "1:8.9p1-3ubuntu0.10",
		versions:   []string{"1:8.9p1-3ubuntu0.1", "1:8.9p1-3ubuntu0.9"},
	}}, "1:8.9p1-3ubuntu0.10")
	if status != versionPatched || fixed != "1:8.9p1-3ubuntu0.10" {
		t.Fatalf("patched build = (%v, %q), want patched/fixed=1:8.9p1-3ubuntu0.10", status, fixed)
	}
}

func TestTriageEngineHasNoImplicitStaticAdvisories(t *testing.T) {
	engine := NewTriageEngine(TriageOptions{})
	if len(engine.static) != 0 {
		t.Fatalf("static advisories = %d, want 0", len(engine.static))
	}
	if _, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, nil); err == nil {
		t.Fatal("expected production engine to fail loading an unknown CVE offline")
	}
}

func testStaticAdvisories() map[string]models.TriageAdvisory {
	fixtures := map[string]models.TriageAdvisory{}
	fixtures["CVE-2024-6387"] = models.TriageAdvisory{
		ID:             "CVE-2024-6387",
		Aliases:        []string{"CVE-2024-6387"},
		Summary:        "OpenSSH regreSSHion: unauthenticated remote code execution in sshd",
		Severity:       models.SeverityCritical,
		CVSSScore:      8.1,
		CVSSVector:     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		AttackVector:   "network",
		KEV:            false,
		EPSSScore:      0.41,
		EPSSPercentile: 0.97,
		FixedVersions:  []string{"1:9.6p1-3ubuntu13.3"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{
			Name:       "openssh-server",
			Ecosystem:  "Ubuntu",
			Introduced: "4.4p1",
			Fixed:      "1:9.6p1-3ubuntu13.3",
		}},
		Source: "static",
	}
	fixtures["CVE-2024-3094"] = models.TriageAdvisory{
		ID:             "CVE-2024-3094",
		Aliases:        []string{"CVE-2024-3094"},
		Summary:        "XZ Utils / liblzma supply chain backdoor",
		Severity:       models.SeverityCritical,
		CVSSScore:      10.0,
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		AttackVector:   "network",
		KEV:            true,
		KEVDateAdded:   "2024-03-29",
		EPSSScore:      0.94,
		EPSSPercentile: 0.999,
		FixedVersions:  []string{"5.6.1+really5.4.5-1"},
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "xz-utils", Ecosystem: "Debian", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
			{Name: "liblzma5", Ecosystem: "Debian", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
			{Name: "xz-utils", Ecosystem: "Ubuntu", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
			{Name: "liblzma5", Ecosystem: "Ubuntu", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
		},
		Source: "static",
	}
	return fixtures
}

func TestTriageKEVSingleflight(t *testing.T) {
	var kevCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			kevCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2025-7777","dateAdded":"2025-02-03"}]}`)
		case "/epss":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	fetcher := &stubAdvisoryFetcher{advisory: &models.TriageAdvisory{
		ID:           "CVE-2025-7777",
		Summary:      "concurrent advisory",
		Severity:     models.SeverityHigh,
		AttackVector: "network",
		Source:       "osv",
	}}
	engine := NewTriageEngine(TriageOptions{
		OSV:              fetcher,
		HTTPClient:       server.Client(),
		KEVURL:           server.URL + "/kev.json",
		EPSSBaseURL:      server.URL + "/epss",
		StaticAdvisories: map[string]models.TriageAdvisory{},
	})

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-7777"}, nil)
			if err != nil {
				t.Errorf("Evaluate error: %v", err)
				return
			}
			if response.Advisory == nil || !response.Advisory.KEV {
				t.Errorf("advisory KEV = %+v, want enriched", response.Advisory)
			}
		}()
	}
	wg.Wait()
	if kevCalls.Load() != 1 {
		t.Fatalf("kev calls = %d, want 1", kevCalls.Load())
	}
}

func TestTriageZeroDay(t *testing.T) {
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{}})

	t.Run("package version_lt", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: "nginx", Version: "1.24.0", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nginx", VersionLT: "1.25.0"}, []TriageHostInput{hostInput("zero-package", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		result := response.Hosts[0]
		if result.Verdict != models.VerdictExploitableNow {
			t.Fatalf("verdict = %s, want exploitable_now (%v)", result.Verdict, result.Reasons)
		}
		if !hasAssetKind(result.MatchedAssets, "package") {
			t.Fatalf("assets = %+v", result.MatchedAssets)
		}
	})

	t.Run("image", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "nginx", Public: true, ContainerName: "web"}},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
				ID: "c1", Name: "web", Image: "nginx:1.25", State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
			}}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Image: "nginx"}, []TriageHostInput{hostInput("zero-image", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		result := response.Hosts[0]
		if result.Verdict != models.VerdictExploitableNow {
			t.Fatalf("verdict = %s, want exploitable_now (%v)", result.Verdict, result.Reasons)
		}
		if !hasAssetKind(result.MatchedAssets, "container") {
			t.Fatalf("assets = %+v", result.MatchedAssets)
		}
	})

	t.Run("service", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Services: []models.ServiceInfo{{Unit: "redis-server.service", ActiveState: "active", Process: "redis-server"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, Process: "redis-server", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Service: "redis"}, []TriageHostInput{hostInput("zero-service", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		result := response.Hosts[0]
		if result.Verdict != models.VerdictExploitableNow {
			t.Fatalf("verdict = %s, want exploitable_now (%v)", result.Verdict, result.Reasons)
		}
		if !hasAssetKind(result.MatchedAssets, "service") {
			t.Fatalf("assets = %+v", result.MatchedAssets)
		}
	})

	t.Run("port", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9090, Process: "app", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Port: 9090}, []TriageHostInput{hostInput("zero-port", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		result := response.Hosts[0]
		if result.Verdict != models.VerdictExploitableNow {
			t.Fatalf("verdict = %s, want exploitable_now (%v)", result.Verdict, result.Reasons)
		}
	})

	t.Run("container interior package", func(t *testing.T) {
		facts := models.SnapshotFacts{
			ContainerPackages: []models.ContainerPackageInfo{{
				ContainerID: "c1", ContainerName: "web", Image: "nginx:1.25",
				Name: "openssl", Version: "3.0.12", Ecosystem: "Alpine", Manager: "apk",
			}},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
				ID: "c1", Name: "web", Image: "nginx:1.25", State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
			}}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "nginx", Public: true, ContainerName: "web", ContainerID: "c1"}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "openssl", VersionLT: "3.0.13"}, []TriageHostInput{hostInput("zero-container", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		result := response.Hosts[0]
		if result.Verdict != models.VerdictExploitableNow {
			t.Fatalf("verdict = %s, want exploitable_now (%v)", result.Verdict, result.Reasons)
		}
		if !hasAssetKind(result.MatchedAssets, "container_package") {
			t.Fatalf("assets = %+v", result.MatchedAssets)
		}
		if !strings.Contains(result.Remediation, "container image") {
			t.Fatalf("remediation = %q", result.Remediation)
		}
	})
}

func TestTriageValidationAndFallback(t *testing.T) {
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{}})
	if _, err := engine.Evaluate(context.Background(), models.TriageRequest{}, nil); err == nil {
		t.Fatal("expected zero-day validation error")
	}

	if _, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-0000"}, nil); err == nil {
		t.Fatal("expected offline advisory error")
	}

	failing := &stubAdvisoryFetcher{err: fmt.Errorf("osv unavailable")}
	failingServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer failingServer.Close()
	fetcherEngine := NewTriageEngine(TriageOptions{
		OSV:              failing,
		HTTPClient:       failingServer.Client(),
		KEVURL:           failingServer.URL + "/kev.json",
		EPSSBaseURL:      failingServer.URL + "/epss",
		StaticAdvisories: map[string]models.TriageAdvisory{},
	})
	if _, err := fetcherEngine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-0001"}, nil); err == nil {
		t.Fatal("expected advisory lookup error without package fallback")
	}

	facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "nginx", Version: "1.24.0", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
	}
	response, err := fetcherEngine.Evaluate(context.Background(), models.TriageRequest{
		CVEID: "CVE-2025-0001", Package: "nginx", VersionLT: "1.25.0",
	}, []TriageHostInput{hostInput("fallback", facts)})
	if err != nil {
		t.Fatalf("fallback Evaluate error: %v", err)
	}
	if len(response.Warnings) != 1 {
		t.Fatalf("warnings = %v", response.Warnings)
	}
	if response.Advisory == nil || response.Advisory.Source != "zero_day" {
		t.Fatalf("fallback advisory = %+v", response.Advisory)
	}
	if response.Hosts[0].Verdict != models.VerdictExploitableNow {
		t.Fatalf("fallback verdict = %s (%v)", response.Hosts[0].Verdict, response.Hosts[0].Reasons)
	}
}

func TestComparePackageVersion(t *testing.T) {
	cases := []struct {
		installed string
		target    string
		want      int
	}{
		{"1:9.6p1-3ubuntu13.2", "1:9.6p1-3ubuntu13.3", -1},
		{"1:9.6p1-3ubuntu13.3", "1:9.6p1-3ubuntu13.3", 0},
		{"3.0.13-0ubuntu3.2", "3.0.13-0ubuntu3.2", 0},
		{"1.2.3", "1.2.10", -1},
		{"1.2.10", "1.2.3", 1},
		{"1.0~rc1", "1.0", -1},
		{"5.6.1+really5.4.5-1", "5.6.1+really5.4.5-1", 0},
		{"9.6p1", "9.6", 1},
		{"2.0", "1:0.1", -1},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3-rc.1", "1.2.3", -1},
		{"1.2.3", "1.2.3-rc.1", 1},
		{"1.2.3-alpha.1", "1.2.3-beta.1", -1},
		{"1.2.3-beta.1", "1.2.3", -1},
		{"1.2.3-rc.1", "1.2.3-rc.2", -1},
		{"1.2.3_alpha1", "1.2.3", -1},
		{"1.2.3_rc1", "1.2.3", -1},
		{"1.2.3_rc1", "1.2.3_beta1", 1},
		{"1.2.3-r0", "1.2.3", 0},
		{"1.2.3-r1", "1.2.3-r0", 1},
		{"1.2.3-r1", "1.2.3", 1},
	}
	for _, tc := range cases {
		got := comparePackageVersion(tc.installed, tc.target)
		if normalizeSign(got) != tc.want {
			t.Fatalf("comparePackageVersion(%q, %q) = %d, want %d", tc.installed, tc.target, got, tc.want)
		}
	}
}

func TestTriageOfflineBundleAccessor(t *testing.T) {
	var nilEngine *TriageEngine
	if nilEngine.OfflineBundle() != nil {
		t.Fatal("nil engine bundle must be nil")
	}
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	if engine.OfflineBundle() != nil {
		t.Fatal("engine without bundle returned non-nil")
	}
	bundle := &OfflineBundle{}
	engine.SetOfflineBundle(bundle)
	if engine.OfflineBundle() != bundle {
		t.Fatal("OfflineBundle did not return loaded bundle")
	}
}

func TestTriageAttachesReachabilityWithoutChangingVerdict(t *testing.T) {
	baseFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1"},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 100, Process: "sshd", Public: true},
			},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			Packages: []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg", Arch: "amd64"}},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
			LoadedLibraries: []models.LoadedLibrary{{
				PID: 100, ProcessStart: 1, PackageName: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Architecture: "amd64", Provenance: "dpkg_owner",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
			},
		}
	}
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: testStaticAdvisories()})

	resp, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
		hostInput("verified", baseFacts()),
	})
	if err != nil {
		t.Fatalf("Evaluate verified error: %v", err)
	}
	verified := resp.Hosts[0]
	if verified.Verdict != models.VerdictExploitableNow {
		t.Fatalf("verified verdict = %s, want exploitable_now", verified.Verdict)
	}
	if verified.Reachability == nil || verified.Reachability.State != models.Reachable ||
		verified.Reachability.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("verified reachability = %+v, want reachable/exposed", verified.Reachability)
	}

	unknownFacts := baseFacts()
	delete(unknownFacts.CollectorReports, "loaded_libraries")
	unknownFacts.LoadedLibraries = nil
	resp, err = engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
		hostInput("unknown", unknownFacts),
		{Host: models.Host{ID: "h_nosnap", Hostname: "nosnap"}},
	})
	if err != nil {
		t.Fatalf("Evaluate unknown error: %v", err)
	}
	results := map[string]models.TriageHostResult{}
	for _, result := range resp.Hosts {
		results[result.Hostname] = result
	}
	unknown := results["unknown"]
	if unknown.Verdict != models.VerdictExploitableNow {
		t.Fatalf("unknown reachability downgraded verdict to %s", unknown.Verdict)
	}
	if unknown.Reachability == nil || unknown.Reachability.State != models.Unknown ||
		unknown.Reachability.Coverage != models.ReachabilityCoverageUnavailable {
		t.Fatalf("unknown reachability = %+v", unknown.Reachability)
	}
	noSnap := results["nosnap"]
	if noSnap.Verdict != models.VerdictUnknown || noSnap.Reachability == nil || noSnap.Reachability.State != models.Unknown {
		t.Fatalf("no-snapshot result = %+v reachability = %+v", noSnap, noSnap.Reachability)
	}
	if !containsString(noSnap.Reachability.Reasons, "missing_snapshot") {
		t.Fatalf("no-snapshot reasons = %v", noSnap.Reachability.Reasons)
	}
}

func TestTriageMixedHostAndContainerInventoryReachability(t *testing.T) {
	now := time.Now().UTC()
	advisoryEngine := func() *TriageEngine {
		advisory := testStaticAdvisories()["CVE-2024-6387"]
		return NewTriageEngine(TriageOptions{
			OfflineOnly:      true,
			StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2024-6387": advisory},
		})
	}
	baseFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "mixed"},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 100, Process: "sshd", Public: true},
			},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
			Packages: []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg", Arch: "amd64"}},
			ContainerPackages: []models.ContainerPackageInfo{{
				ContainerID: "c1", ContainerName: "web", Image: "ubuntu:24.04",
				Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg",
			}},
			LoadedLibraries: []models.LoadedLibrary{{
				PID: 100, ProcessStart: 1, PackageName: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Architecture: "amd64", Provenance: "dpkg_owner",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			},
		}
	}

	// Host package is reachable; the container asset is unknown. Reachable must win.
	hostAndContainer := baseFacts()
	resp, err := advisoryEngine().Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
		hostInput("mixed-host", hostAndContainer),
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	got := resp.Hosts[0]
	if got.Reachability == nil || got.Reachability.State != models.Reachable || got.Reachability.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("mixed reachability = %+v, want reachable/exposed", got.Reachability)
	}

	// Container-only inventory cannot be proven non-observable from host /proc evidence.
	containerOnly := baseFacts()
	containerOnly.Packages = nil
	containerOnly.LoadedLibraries = nil
	containerOnly.CollectorReports["loaded_libraries"] = models.CollectorReport{
		Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now,
	}
	resp, err = advisoryEngine().Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
		hostInput("mixed-container", containerOnly),
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	got = resp.Hosts[0]
	if got.Reachability == nil || got.Reachability.State != models.Unknown {
		t.Fatalf("container reachability = %+v, want unknown", got.Reachability)
	}
	if !hasReason(*got.Reachability, "container_workload_scope_unsupported") {
		t.Fatalf("container reasons = %v, want container_workload_scope_unsupported", got.Reachability.Reasons)
	}
	if !hasAssetKind(got.MatchedAssets, "container_package") {
		t.Fatalf("container asset missing: %+v", got.MatchedAssets)
	}

	// Absent host scope plus container workload is unknown, never not_observed.
	if hasReason(*got.Reachability, "not_observed_in_complete_runtime_scope") {
		t.Fatalf("container scope produced not_observed: %v", got.Reachability.Reasons)
	}
}

func TestTriageSSHMitigationRequiresResolvedConfig(t *testing.T) {
	advisory := testStaticAdvisories()["CVE-2024-6387"]
	advisory.AuthGated = true
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2024-6387": advisory},
	})
	baseFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "ssh-scope"},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 100, Process: "sshd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "fw", Active: false},
			Packages: []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no", EffectiveObserved: true},
			CollectorReports: map[string]models.CollectorReport{
				"ssh": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			},
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*models.SSHConfig)
	}{
		{"match_blocks", func(ssh *models.SSHConfig) { ssh.HasMatchBlocks = true }},
		{"unreadable_includes", func(ssh *models.SSHConfig) { ssh.UnreadableIncludes = []string{"/etc/ssh/sshd_config.d/extra.conf"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts()
			tc.mutate(&facts.SSH)
			resp, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
				hostInput(tc.name, facts),
			})
			if err != nil {
				t.Fatalf("Evaluate error: %v", err)
			}
			result := resp.Hosts[0]
			if result.Verdict == models.VerdictPresentMitigated {
				t.Fatalf("incomplete SSH config produced mitigation verdict: %+v", result)
			}
			if strings.Contains(strings.ToLower(strings.Join(result.Reasons, " ")), "hardened") {
				t.Fatalf("incomplete SSH config claimed hardening: %v", result.Reasons)
			}
		})
	}
}

func TestTriageSSHMitigationRequiresAuthoritativeSSHCollector(t *testing.T) {
	advisory := testStaticAdvisories()["CVE-2024-6387"]
	advisory.AuthGated = true
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2024-6387": advisory},
	})
	baseFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "ssh-auth"},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 100, Process: "sshd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "fw", Active: false},
			Packages: []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no", EffectiveObserved: true},
			CollectorReports: map[string]models.CollectorReport{
				"ssh": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
			},
		}
	}
	resp, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
		hostInput("authoritative", baseFacts()),
	})
	if err != nil {
		t.Fatalf("Evaluate authoritative error: %v", err)
	}
	if resp.Hosts[0].Verdict != models.VerdictPresentMitigated {
		t.Fatalf("authoritative hardened SSH verdict = %s, want present_mitigated", resp.Hosts[0].Verdict)
	}
	for _, status := range []string{models.CollectorStatusSkipped, models.CollectorStatusPartial, models.CollectorStatusUnsupported} {
		facts := baseFacts()
		facts.CollectorReports["ssh"] = models.CollectorReport{Status: status, Authoritative: status != models.CollectorStatusPartial, CoverageVersion: 1}
		resp, err = engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
			hostInput("nonauth-"+status, facts),
		})
		if err != nil {
			t.Fatalf("Evaluate %s error: %v", status, err)
		}
		if resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("SSH collector %s produced present_mitigated verdict", status)
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*models.SnapshotFacts)
	}{
		{"truncated_report", func(f *models.SnapshotFacts) {
			f.CollectorReports["ssh"] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, Truncated: true}
		}},
		{"missing_report", func(f *models.SnapshotFacts) { delete(f.CollectorReports, "ssh") }},
		{"missing_provenance", func(f *models.SnapshotFacts) {
			f.SSH.EffectiveObserved = false
			f.SSH.ExplicitDirectives = nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts()
			tc.mutate(&facts)
			resp, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
				hostInput(tc.name, facts),
			})
			if err != nil {
				t.Fatalf("Evaluate error: %v", err)
			}
			if resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
				t.Fatalf("%s produced present_mitigated verdict", tc.name)
			}
		})
	}
}

func TestTriageNodePostureDoesNotInferStoppedPackage(t *testing.T) {
	advisory := testStaticAdvisories()["CVE-2024-6387"]
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2024-6387": advisory},
	})
	facts := models.SnapshotFacts{
		Host:           models.HostMetadata{Hostname: "node-posture"},
		CollectionMode: models.CollectionModeNodePosture,
		Packages:       []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
			"ports":     {Status: models.CollectorStatusUnsupported, Authoritative: false},
			"firewall":  {Status: models.CollectorStatusUnsupported, Authoritative: false},
			"ssh":       {Status: models.CollectorStatusUnsupported, Authoritative: false},
			"docker":    {Status: models.CollectorStatusUnsupported, Authoritative: false},
			"processes": {Status: models.CollectorStatusUnsupported, Authoritative: false},
			"services":  {Status: models.CollectorStatusUnsupported, Authoritative: false},
		},
	}
	resp, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2024-6387"}, []TriageHostInput{
		hostInput("node-posture", facts),
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	result := resp.Hosts[0]
	if result.Verdict == models.VerdictPresentMitigated {
		t.Fatalf("node-posture verdict = %s, must not claim package is not running", result.Verdict)
	}
	if result.Verdict != models.VerdictInternalOnly {
		t.Fatalf("node-posture verdict = %s, want internal_only", result.Verdict)
	}
	if containsFold(result.Reasons, "no owning process") {
		t.Fatalf("node-posture reasons inferred stopped asset: %v", result.Reasons)
	}
}

func TestTriageMultiarchPreservesArchitectureAndDeduplicatesHashes(t *testing.T) {
	now := time.Now().UTC()
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "multiarch"},
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
			{Name: "openssl", Version: "3.0.13", Arch: "arm64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		},
		LoadedLibraries: []models.LoadedLibrary{
			{PID: 100, ProcessStart: 1, Device: "8:1", Inode: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner"},
			{PID: 200, ProcessStart: 1, Device: "8:2", Inode: 2, PackageName: "openssl", Version: "3.0.13", Architecture: "arm64", Provenance: "dpkg_owner"},
		},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		},
	}
	resp, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "openssl", VersionLT: "3.0.14"}, []TriageHostInput{
		hostInput("multiarch", facts),
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	got := resp.Hosts[0]
	if got.Reachability == nil || got.Reachability.State != models.Reachable {
		t.Fatalf("multiarch reachability = %+v, want reachable", got.Reachability)
	}
	if len(got.Reachability.EvidenceHashes) != 2 {
		t.Fatalf("multiarch hashes = %v, want 2 deduplicated hashes", got.Reachability.EvidenceHashes)
	}
	if got.Reachability.EvidenceHashes[0] >= got.Reachability.EvidenceHashes[1] {
		t.Fatalf("multiarch hashes not sorted: %v", got.Reachability.EvidenceHashes)
	}
}

func TestAggregateReachabilityDecisionsDeduplicatesHashes(t *testing.T) {
	decision := models.ReachabilityDecision{
		State:          models.Reachable,
		HighestStage:   models.ReachabilityStageExposed,
		Coverage:       models.ReachabilityCoverageComplete,
		Reasons:        []string{"verified_loaded_library"},
		EvidenceHashes: []string{"sha256:b", "sha256:a"},
	}
	got := aggregateReachabilityDecisions([]models.ReachabilityDecision{decision, decision})
	if len(got.EvidenceHashes) != 2 || got.EvidenceHashes[0] != "sha256:a" || got.EvidenceHashes[1] != "sha256:b" {
		t.Fatalf("hashes = %v, want sorted unique [sha256:a sha256:b]", got.EvidenceHashes)
	}
	if len(got.Reasons) != 1 {
		t.Fatalf("reasons = %v, want deduplicated", got.Reasons)
	}
}

func hostInput(hostname string, facts models.SnapshotFacts) TriageHostInput {
	return TriageHostInput{
		Host:     models.Host{ID: "h_" + hostname, Hostname: hostname, Status: models.HostStatusOnline},
		Snapshot: &models.Snapshot{ID: "snap_" + hostname, Facts: facts},
	}
}

func hasAssetKind(assets []models.TriageMatchedAsset, kind string) bool {
	for _, asset := range assets {
		if asset.Kind == kind {
			return true
		}
	}
	return false
}

func hostnames(results []models.TriageHostResult) []string {
	out := make([]string, 0, len(results))
	for _, result := range results {
		out = append(out, result.Hostname)
	}
	return out
}

func normalizeSign(value int) int {
	switch {
	case value < 0:
		return -1
	case value > 0:
		return 1
	default:
		return 0
	}
}

func containsFold(values []string, want string) bool {
	want = strings.ToLower(want)
	for _, value := range values {
		if strings.Contains(strings.ToLower(value), want) {
			return true
		}
	}
	return false
}

func TestTriageEPSSCacheStaysBounded(t *testing.T) {
	const limit = 8
	const inserts = 64
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/epss" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"epss":"0.52","percentile":"0.98"}]}`)
	}))
	defer server.Close()

	engine := NewTriageEngine(TriageOptions{
		HTTPClient:  server.Client(),
		EPSSBaseURL: server.URL + "/epss",
	})
	engine.maxEPSSCacheEntries = limit
	for i := 0; i < inserts; i++ {
		cve := fmt.Sprintf("CVE-2026-%04d", 1000+i)
		score, percentile, found := engine.epssLookup(context.Background(), cve)
		if !found || score != 0.52 || percentile != 0.98 {
			t.Fatalf("epssLookup(%s) = %v/%v/%v", cve, score, percentile, found)
		}
	}
	if calls.Load() != inserts {
		t.Errorf("epss calls = %d, want %d", calls.Load(), inserts)
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.epss) > limit {
		t.Errorf("epss entries = %d, want <= %d", len(engine.epss), limit)
	}
}

func TestTriageEPSSRejectsInvalidCVEIDs(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"epss":"0.5","percentile":"0.9"}]}`)
	}))
	defer server.Close()

	engine := NewTriageEngine(TriageOptions{
		HTTPClient:  server.Client(),
		EPSSBaseURL: server.URL + "/epss",
	})
	for _, id := range []string{
		"NOT-A-CVE-123",
		"CVE-2026-abc",
		"CVE-2026-123",
		"CVE-26-1234",
		"GHSA-aaaa-bbbb",
		"",
	} {
		if _, _, found := engine.epssLookup(context.Background(), id); found {
			t.Errorf("epssLookup(%q) found a score, want rejected", id)
		}
	}
	if calls.Load() != 0 {
		t.Errorf("epss calls = %d, want 0 for invalid CVE IDs", calls.Load())
	}
	engine.mu.Lock()
	if len(engine.epss) != 0 {
		t.Errorf("epss entries = %d, want 0", len(engine.epss))
	}
	engine.mu.Unlock()

	score, _, found := engine.epssLookup(context.Background(), "cve-2026-1234")
	if !found || score != 0.5 {
		t.Fatalf("lowercase valid CVE lookup = %v/%v", score, found)
	}
	engine.epssLookup(context.Background(), "CVE-2026-1234")
	if calls.Load() != 1 {
		t.Errorf("epss calls = %d, want 1 (case-normalized cache hit)", calls.Load())
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if _, ok := engine.epss["CVE-2026-1234"]; !ok {
		t.Error("normalized CVE ID was not cached")
	}
}

func TestTriageRefreshKEVConditionalRequests(t *testing.T) {
	var mu sync.Mutex
	phase := 0
	etag := `"v1"`
	lastModified := "Wed, 01 Jan 2025 00:00:00 GMT"
	var calls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/kev.json" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		mu.Lock()
		current := phase
		currentETag, currentLastModified := etag, lastModified
		mu.Unlock()
		switch current {
		case 0:
			w.Header().Set("ETag", currentETag)
			w.Header().Set("Last-Modified", currentLastModified)
			_, _ = io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2025-0001","dateAdded":"2025-01-01"}]}`)
		case 1:
			if got := r.Header.Get("If-None-Match"); got != currentETag {
				t.Errorf("If-None-Match = %q, want %q", got, currentETag)
			}
			if got := r.Header.Get("If-Modified-Since"); got != currentLastModified {
				t.Errorf("If-Modified-Since = %q, want %q", got, currentLastModified)
			}
			w.WriteHeader(http.StatusNotModified)
		default:
			if got := r.Header.Get("If-None-Match"); got != currentETag {
				t.Errorf("second If-None-Match = %q, want %q", got, currentETag)
			}
			w.Header().Set("ETag", `"v2"`)
			w.Header().Set("Last-Modified", "Thu, 02 Jan 2025 00:00:00 GMT")
			_, _ = io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2025-0002","dateAdded":"2025-01-02"}]}`)
		}
		mu.Lock()
		if current < 2 {
			phase++
		}
		mu.Unlock()
	}))
	defer server.Close()

	engine := NewTriageEngine(TriageOptions{
		HTTPClient:       server.Client(),
		KEVURL:           server.URL + "/kev.json",
		EPSSBaseURL:      server.URL + "/epss",
		StaticAdvisories: map[string]models.TriageAdvisory{},
	})

	modified, err := engine.RefreshKEV(context.Background())
	if err != nil || !modified {
		t.Fatalf("first RefreshKEV = %v/%v, want true/nil", modified, err)
	}
	if !engine.IsKEV("CVE-2025-0001") {
		t.Fatal("first feed CVE missing from KEV cache")
	}

	modified, err = engine.RefreshKEV(context.Background())
	if err != nil || modified {
		t.Fatalf("304 RefreshKEV = %v/%v, want false/nil", modified, err)
	}
	if !engine.IsKEV("CVE-2025-0001") {
		t.Fatal("KEV cache was dropped after 304 Not Modified")
	}

	modified, err = engine.RefreshKEV(context.Background())
	if err != nil || !modified {
		t.Fatalf("third RefreshKEV = %v/%v, want true/nil", modified, err)
	}
	if !engine.IsKEV("CVE-2025-0002") || engine.IsKEV("CVE-2025-0001") {
		t.Fatal("200 OK feed did not replace the KEV cache")
	}

	before := calls.Load()
	offline := NewTriageEngine(TriageOptions{OfflineOnly: true, KEVURL: server.URL + "/kev.json", HTTPClient: server.Client()})
	if modified, err := offline.RefreshKEV(context.Background()); modified || err != nil {
		t.Fatalf("offline RefreshKEV = %v/%v, want false/nil", modified, err)
	}
	if calls.Load() != before {
		t.Fatalf("offline RefreshKEV made %d network calls", calls.Load()-before)
	}
}

func TestTriageLookupEPSSBatch(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	omitCVE := false
	var lastQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/epss" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		calls++
		query := r.URL.Query().Get("cve")
		lastQuery = query
		omit := omitCVE
		mu.Unlock()
		ids := strings.Split(query, ",")
		var rows []string
		for i, id := range ids {
			score := fmt.Sprintf("0.%02d", i+10)
			if omit && len(ids) == 1 {
				rows = append(rows, fmt.Sprintf(`{"epss":%q,"percentile":"0.90"}`, score))
				continue
			}
			rows = append(rows, fmt.Sprintf(`{"cve":%q,"epss":%q,"percentile":"0.90"}`, id, score))
		}
		_, _ = io.WriteString(w, `{"data":[`+strings.Join(rows, ",")+`]}`)
	}))
	defer server.Close()

	engine := NewTriageEngine(TriageOptions{HTTPClient: server.Client(), EPSSBaseURL: server.URL + "/epss"})
	batch := engine.LookupEPSSBatch(context.Background(), []string{"CVE-2025-0001", "cve-2025-0002", "CVE-2025-0001", "not-a-cve"}, false)
	if len(batch) != 2 {
		t.Fatalf("batch = %+v, want 2 entries", batch)
	}
	if batch["CVE-2025-0001"].Score != 0.10 || batch["CVE-2025-0002"].Score != 0.11 {
		t.Fatalf("batch scores = %+v", batch)
	}
	mu.Lock()
	if calls != 1 || lastQuery != "CVE-2025-0001,CVE-2025-0002" {
		t.Fatalf("epss calls = %d query = %q, want 1 deduped batch", calls, lastQuery)
	}
	mu.Unlock()

	engine.LookupEPSSBatch(context.Background(), []string{"CVE-2025-0001", "CVE-2025-0002"}, false)
	mu.Lock()
	if calls != 1 {
		t.Fatalf("cached batch made %d calls, want 1", calls)
	}
	mu.Unlock()

	engine.LookupEPSSBatch(context.Background(), []string{"CVE-2025-0001"}, true)
	mu.Lock()
	if calls != 2 {
		t.Fatalf("forceRefresh calls = %d, want 2", calls)
	}
	mu.Unlock()

	mu.Lock()
	before := calls
	mu.Unlock()
	offline := NewTriageEngine(TriageOptions{OfflineOnly: true, HTTPClient: server.Client(), EPSSBaseURL: server.URL + "/epss"})
	if got := offline.LookupEPSSBatch(context.Background(), []string{"CVE-2025-0001"}, false); len(got) != 0 {
		t.Fatalf("offline batch = %+v, want empty", got)
	}
	mu.Lock()
	if calls != before {
		t.Fatalf("offline batch made %d network calls", calls-before)
	}
	mu.Unlock()

	mu.Lock()
	omitCVE = true
	mu.Unlock()
	single := NewTriageEngine(TriageOptions{HTTPClient: server.Client(), EPSSBaseURL: server.URL + "/epss"})
	got := single.LookupEPSSBatch(context.Background(), []string{"CVE-2025-0003"}, false)
	if got["CVE-2025-0003"].Score != 0.10 {
		t.Fatalf("single-CVE fallback = %+v", got)
	}
}

func TestTriageEPSSBatchCacheStaysBounded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rows []string
		for i, id := range strings.Split(r.URL.Query().Get("cve"), ",") {
			rows = append(rows, fmt.Sprintf(`{"cve":%q,"epss":"0.%02d","percentile":"0.90"}`, id, i+10))
		}
		_, _ = io.WriteString(w, `{"data":[`+strings.Join(rows, ",")+`]}`)
	}))
	defer server.Close()

	engine := NewTriageEngine(TriageOptions{HTTPClient: server.Client(), EPSSBaseURL: server.URL + "/epss"})
	engine.maxEPSSCacheEntries = 4
	ids := make([]string, 0, 12)
	for i := 0; i < 12; i++ {
		ids = append(ids, fmt.Sprintf("CVE-2025-%04d", i))
	}
	engine.LookupEPSSBatch(context.Background(), ids, false)
	engine.mu.Lock()
	entries := len(engine.epss)
	engine.mu.Unlock()
	if entries > 4 {
		t.Fatalf("epss cache entries = %d, want <= 4", entries)
	}
}

func TestOSVRefreshBatchBypassesCacheAndDedupes(t *testing.T) {
	var mu sync.Mutex
	batchCalls := 0
	queryCount := 0
	published := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload struct {
			Queries []struct {
				Version string `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
		}
		mu.Lock()
		batchCalls++
		queryCount = len(payload.Queries)
		fresh := published
		mu.Unlock()
		vulns := `{"id":"CVE-2024-OLD","summary":"old advisory","affected":[{"package":{"ecosystem":"Ubuntu","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.9.9"}]}]}]}`
		if fresh {
			vulns += `,{"id":"CVE-2024-NEW","summary":"new advisory","affected":[{"package":{"ecosystem":"Ubuntu","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.9.9"}]}]}]}`
		}
		results := make([]string, len(payload.Queries))
		for i := range results {
			results[i] = `{"vulns":[` + vulns + `]}`
		}
		_, _ = io.WriteString(w, `{"results":[`+strings.Join(results, ",")+`]}`)
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"},
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"},
		{Name: "nginx", Version: "1.20.0", Ecosystem: "Ubuntu"},
	}

	first, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if !hasVulnID(first["openssl@3.0.0"], "CVE-2024-OLD") {
		t.Fatalf("first result = %+v", first)
	}
	mu.Lock()
	if batchCalls != 1 || queryCount != 2 {
		t.Fatalf("first batch calls = %d queries = %d, want 1/2 deduped", batchCalls, queryCount)
	}
	published = true
	mu.Unlock()

	if _, err := client.QueryBatch(context.Background(), pkgs); err != nil {
		t.Fatalf("cached QueryBatch error: %v", err)
	}
	mu.Lock()
	if batchCalls != 1 {
		t.Fatalf("cached QueryBatch calls = %d, want 1", batchCalls)
	}
	mu.Unlock()

	refreshed, err := client.RefreshBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("RefreshBatch error: %v", err)
	}
	if !hasVulnID(refreshed["openssl@3.0.0"], "CVE-2024-NEW") {
		t.Fatalf("refreshed result = %+v, want newly published CVE", refreshed)
	}
	mu.Lock()
	if batchCalls != 2 || queryCount != 2 {
		t.Fatalf("refresh calls = %d queries = %d, want 2/2", batchCalls, queryCount)
	}
	mu.Unlock()

	cached, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("post-refresh QueryBatch error: %v", err)
	}
	if !hasVulnID(cached["openssl@3.0.0"], "CVE-2024-NEW") {
		t.Fatalf("post-refresh cached result = %+v", cached)
	}
	mu.Lock()
	if batchCalls != 2 {
		t.Fatalf("post-refresh batch calls = %d, want 2", batchCalls)
	}
	mu.Unlock()

	bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
		ID:               "CVE-2023-0001",
		Summary:          "bundled advisory",
		Severity:         models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu", Introduced: "0", Fixed: "9.9.9"}},
	}}}
	airgapped := NewOSVClient(server.URL, server.Client())
	airgapped.SetOfflineBundle(bundle, true)
	mu.Lock()
	before := batchCalls
	mu.Unlock()
	bundled, err := airgapped.RefreshBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("airgap RefreshBatch error: %v", err)
	}
	if !hasVulnID(bundled["openssl@3.0.0"], "CVE-2023-0001") {
		t.Fatalf("airgap result = %+v", bundled)
	}
	mu.Lock()
	defer mu.Unlock()
	if batchCalls != before {
		t.Fatalf("airgap RefreshBatch made %d network calls", batchCalls-before)
	}
}

func TestOSVFetchDetailsMixedCacheRace(t *testing.T) {
	var detailCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
			http.NotFound(w, r)
			return
		}
		detailCalls.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%q,"summary":"detail","database_specific":{"severity":"HIGH"}}`, id)
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	ctx := context.Background()
	if primed := client.fetchDetails(ctx, []string{"GHSA-cached"}); len(primed) != 1 {
		t.Fatalf("primed details = %+v, want one cached entry", primed)
	}

	// Uncached first so its goroutine races the cache-hit map write on older code.
	got := client.fetchDetails(ctx, []string{"GHSA-fresh", "GHSA-cached"})
	if len(got) != 2 {
		t.Fatalf("mixed details = %+v, want cached and fresh", got)
	}
	if _, ok := got["GHSA-cached"]; !ok {
		t.Fatal("missing cached detail")
	}
	if _, ok := got["GHSA-fresh"]; !ok {
		t.Fatal("missing fresh detail")
	}
	if detailCalls.Load() != 2 {
		t.Fatalf("detail calls = %d, want 2 (one cached, one fetched)", detailCalls.Load())
	}
}

func TestOSVRefreshBatchPropagatesHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.RefreshBatch(context.Background(), []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}})
	if err == nil {
		t.Fatal("RefreshBatch error = nil, want HTTP 500 propagated")
	}
	if len(vulns) != 0 {
		t.Fatalf("RefreshBatch vulns = %+v, want empty", vulns)
	}
}

func hasVulnID(vulns []Vulnerability, id string) bool {
	for _, vuln := range vulns {
		if vuln.ID == id {
			return true
		}
	}
	return false
}

func TestTriageContainerThirdPartyAndVersionLTOverrideEcosystem(t *testing.T) {
	advisory := models.TriageAdvisory{
		ID:           "CVE-2025-6666",
		Summary:      "ubuntu nodejs advisory",
		Severity:     models.SeverityHigh,
		AttackVector: "network",
		Source:       "static",
		AffectedPackages: []models.AdvisoryAffectedPackage{{
			Name: "nodejs", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "18.19.1+dfsg-6ubuntu5",
		}},
	}
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-6666": advisory},
	})

	thirdPartyFacts := models.SnapshotFacts{
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "c1", ContainerName: "web", Image: "ubuntu:24.04",
			Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "ThirdParty", Manager: "dpkg",
		}},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
			ID: "c1", Name: "web", Image: "ubuntu:24.04", State: "running",
		}}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
		},
	}
	officialFacts := models.SnapshotFacts{
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "c2", ContainerName: "api", Image: "ubuntu:24.04",
			Name: "nodejs", Version: "18.19.1+dfsg-6ubuntu4", Ecosystem: "Ubuntu", Manager: "dpkg",
		}},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
			ID: "c2", Name: "api", Image: "ubuntu:24.04", State: "running",
		}}},
	}
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-6666"}, []TriageHostInput{
		hostInput("third-party-container", thirdPartyFacts),
		hostInput("official-container", officialFacts),
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	results := map[string]models.TriageHostResult{}
	for _, result := range response.Hosts {
		results[result.Hostname] = result
	}
	if got := results["third-party-container"]; got.Verdict != models.VerdictNotAffected || len(got.MatchedAssets) != 0 {
		t.Fatalf("third-party container nodejs flagged: verdict=%s assets=%+v", got.Verdict, got.MatchedAssets)
	}
	if got := results["official-container"]; got.Verdict == models.VerdictNotAffected || !hasAssetKind(got.MatchedAssets, "container_package") {
		t.Fatalf("official container nodejs not flagged: verdict=%s assets=%+v", got.Verdict, got.MatchedAssets)
	}

	overrideFacts := models.SnapshotFacts{
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "c3", ContainerName: "edge", Image: "ubuntu:24.04",
			Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "ThirdParty", Manager: "dpkg",
		}},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
			ID: "c3", Name: "edge", Image: "ubuntu:24.04", State: "running",
		}}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
		},
	}
	overridden, err := engine.Evaluate(context.Background(), models.TriageRequest{
		CVEID: "CVE-2025-6666", Package: "nodejs", VersionLT: "99.0",
	}, []TriageHostInput{hostInput("override-container", overrideFacts)})
	if err != nil {
		t.Fatalf("override Evaluate error: %v", err)
	}
	if got := overridden.Hosts[0]; got.Verdict != models.VerdictNotAffected || len(got.MatchedAssets) != 0 {
		t.Fatalf("override dropped container ecosystem filtering: verdict=%s assets=%+v reasons=%v", got.Verdict, got.MatchedAssets, got.Reasons)
	}
	overrideOfficialFacts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{
			Name: "nodejs", Version: "18.19.1+dfsg-6ubuntu4", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}},
	}
	overriddenOfficial, err := engine.Evaluate(context.Background(), models.TriageRequest{
		CVEID: "CVE-2025-6666", Package: "nodejs", VersionLT: "18.19.1+dfsg-6ubuntu5",
	}, []TriageHostInput{hostInput("override-official", overrideOfficialFacts)})
	if err != nil {
		t.Fatalf("override official Evaluate error: %v", err)
	}
	if got := overriddenOfficial.Hosts[0]; got.Verdict == models.VerdictNotAffected || !hasAssetKind(got.MatchedAssets, "package") {
		t.Fatalf("override dropped official package: verdict=%s assets=%+v reasons=%v", got.Verdict, got.MatchedAssets, got.Reasons)
	}
}

func TestTriageMultiPackageNoFixBorrowingAndPatchedAssetRemediation(t *testing.T) {
	advisory := models.TriageAdvisory{
		ID:            "CVE-2025-7778",
		Summary:       "multi-package advisory",
		Severity:      models.SeverityHigh,
		AttackVector:  "network",
		Source:        "static",
		FixedVersions: []string{"15.8-0ubuntu0.22.04.1"},
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "15.8-0ubuntu0.22.04.1"},
			{Name: "redis-server", Ecosystem: "Ubuntu:24.04", Introduced: "0"},
		},
	}
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-7778": advisory},
	})
	// Patched postgresql-15 comes first; affected redis-server has no fix and must not borrow the advisory fix.
	facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "postgresql-15", Version: "15.8-0ubuntu0.22.04.1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "redis-server", Version: "6.0.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		},
	}
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-7778"}, []TriageHostInput{hostInput("host", facts)})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	got := response.Hosts[0]
	if strings.Contains(got.Remediation, "apt-get install --only-upgrade") {
		t.Fatalf("remediation borrowed unrelated fix or patched asset: %q", got.Remediation)
	}
	if !strings.Contains(got.Remediation, "No distribution patch is available yet for redis-server 6.0.0") {
		t.Fatalf("remediation = %q", got.Remediation)
	}

	containerAdvisory := models.TriageAdvisory{
		ID:           "CVE-2025-7779",
		Summary:      "unfixed container package",
		Severity:     models.SeverityHigh,
		AttackVector: "network",
		Source:       "static",
		AffectedPackages: []models.AdvisoryAffectedPackage{{
			Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0",
		}},
	}
	containerEngine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-7779": containerAdvisory},
	})
	containerFacts := models.SnapshotFacts{
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "c1", ContainerName: "web", Image: "ubuntu:24.04",
			Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu", Manager: "dpkg",
		}},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
			ID: "c1", Name: "web", Image: "ubuntu:24.04", State: "running",
		}}},
	}
	containerResponse, err := containerEngine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-7779"}, []TriageHostInput{hostInput("container-host", containerFacts)})
	if err != nil {
		t.Fatalf("container Evaluate error: %v", err)
	}
	containerGot := containerResponse.Hosts[0]
	want := "No distribution patch is available yet for openssl 3.0.12 in container image ubuntu:24.04; monitor upstream advisories or restrict exposure."
	if containerGot.Remediation != want {
		t.Fatalf("container remediation = %q, want %q", containerGot.Remediation, want)
	}
}

func TestFilterRangesForPackageEcosystems(t *testing.T) {
	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.13", Ecosystem: "Ubuntu", Manager: "dpkg"}
	ranges := []versionRange{
		{introduced: "0", fixed: "3.0.13-0ubuntu0.22.04.1", ecosystem: "Ubuntu:22.04"},
		{introduced: "0", fixed: "3.0.13-0+deb12u1", ecosystem: "Debian:12"},
		{introduced: "0", fixed: "3.0.13-0ubuntu0.24.04.1", ecosystem: "Ubuntu:24.04"},
	}
	got, keep := filterRangesForPackage(ranges, pkg, "24.04.1 LTS")
	if !keep || len(got) != 1 || got[0].ecosystem != "Ubuntu:24.04" {
		t.Fatalf("filtered ranges = %+v (keep=%v), want only Ubuntu:24.04", got, keep)
	}

	thirdParty := models.PackageInfo{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: models.EcosystemThirdParty, Manager: "dpkg", Origin: "NodeSource"}
	thirdPartyRanges := []versionRange{
		{introduced: "0", fixed: "99.0", ecosystem: "Alpine:v3.20"},
		{introduced: "0", fixed: "99.0"},
	}
	got, keep = filterRangesForPackage(thirdPartyRanges, thirdParty, "24.04.1 LTS")
	if !keep || len(got) != 1 || got[0].ecosystem != "" {
		t.Fatalf("third-party filtered ranges = %+v (keep=%v), want only ecosystem-independent range", got, keep)
	}

	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	facts := models.SnapshotFacts{Packages: []models.PackageInfo{thirdParty}}
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nodejs", VersionLT: "99.0"}, []TriageHostInput{hostInput("third-party", facts)})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if got := response.Hosts[0]; got.Verdict == models.VerdictNotAffected || len(got.MatchedAssets) == 0 {
		t.Fatalf("third-party package missed zero-day query: verdict=%s assets=%+v", got.Verdict, got.MatchedAssets)
	}
}

func TestTriageExactPackageNameBeforeAlias(t *testing.T) {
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
		advisory := models.TriageAdvisory{
			ID:               "CVE-2025-9001",
			Summary:          "postgresql advisory",
			Severity:         models.SeverityHigh,
			AttackVector:     "network",
			Source:           "static",
			AffectedPackages: order,
		}
		engine := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-9001": advisory}})
		facts := models.SnapshotFacts{Packages: []models.PackageInfo{{
			Name: "postgresql-15", Version: "15.5-0ubuntu0.24.04.1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}}}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-9001"}, []TriageHostInput{hostInput("pg", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		got := response.Hosts[0]
		if got.Verdict == models.VerdictNotAffected || len(got.MatchedAssets) == 0 {
			t.Fatalf("postgresql-15 not flagged: verdict=%s assets=%+v", got.Verdict, got.MatchedAssets)
		}
		if got.MatchedAssets[0].FixedVersion != "" {
			t.Fatalf("postgresql-15 borrowed fixed version %q from postgresql-16", got.MatchedAssets[0].FixedVersion)
		}
		if strings.Contains(got.Remediation, "apt-get install --only-upgrade") {
			t.Fatalf("postgresql-15 remediation borrowed fix: %q", got.Remediation)
		}
	}
}

func TestTriageUnfixableRemediationAndThirdPartyPackages(t *testing.T) {
	unfixable := models.TriageAdvisory{
		ID:           "CVE-2025-5555",
		Summary:      "unfixed distro package",
		Severity:     models.SeverityHigh,
		AttackVector: "network",
		Source:       "static",
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "openssh-server", Ecosystem: "Ubuntu", Introduced: "0"},
			{Name: "nodejs", Ecosystem: "Ubuntu", Introduced: "0"},
		},
	}
	engine := NewTriageEngine(TriageOptions{
		OfflineOnly:      true,
		StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-5555": unfixable},
	})

	sshFacts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
	}
	thirdPartyFacts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{
			Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "NodeSource",
		}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
		},
	}
	officialFacts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "nodejs", Version: "18.19.1+dfsg-6ubuntu5", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
	}

	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-5555"}, []TriageHostInput{
		hostInput("ssh-host", sshFacts),
		hostInput("third-party", thirdPartyFacts),
		hostInput("official", officialFacts),
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	results := map[string]models.TriageHostResult{}
	for _, result := range response.Hosts {
		results[result.Hostname] = result
	}

	ssh := results["ssh-host"]
	if strings.Contains(ssh.Remediation, "apt-get install --only-upgrade") {
		t.Fatalf("unfixable remediation emitted upgrade command: %q", ssh.Remediation)
	}
	if !strings.Contains(ssh.Remediation, "No distribution patch is available yet for openssh-server 1:9.6p1-3ubuntu13.2") {
		t.Fatalf("unfixable remediation = %q", ssh.Remediation)
	}

	thirdParty := results["third-party"]
	if thirdParty.Verdict != models.VerdictNotAffected || len(thirdParty.MatchedAssets) != 0 {
		t.Fatalf("third-party nodejs flagged: verdict=%s assets=%+v", thirdParty.Verdict, thirdParty.MatchedAssets)
	}
	official := results["official"]
	if official.Verdict == models.VerdictNotAffected || !hasAssetKind(official.MatchedAssets, "package") {
		t.Fatalf("official nodejs not flagged: verdict=%s assets=%+v", official.Verdict, official.MatchedAssets)
	}
}

func TestTriageAliasMatchingRespectsEcosystemAndVersionLTPreservesUnqualified(t *testing.T) {
	advisory := models.TriageAdvisory{
		ID:           "CVE-2025-9101",
		Summary:      "openssl cross-distro alias ordering",
		Severity:     models.SeverityHigh,
		AttackVector: "network",
		Source:       "static",
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "libssl3", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3.0.15-1~deb12u1"},
			{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.13-0ubuntu3.5"},
		},
	}
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-9101": advisory}})
	facts := models.SnapshotFacts{Packages: []models.PackageInfo{{
		Name: "libssl3t64", Version: "3.0.13-0ubuntu3.1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
	}}}
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-9101"}, []TriageHostInput{hostInput("ubuntu-host", facts)})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if got := response.Hosts[0]; got.Verdict == models.VerdictNotAffected || len(got.MatchedAssets) == 0 || got.MatchedAssets[0].FixedVersion != "3.0.13-0ubuntu3.5" {
		t.Fatalf("Ubuntu libssl3t64 missed Ubuntu alias after Debian alias: %+v", got)
	}

	for _, order := range [][]models.AdvisoryAffectedPackage{
		{
			{Name: "libssl3", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.13-0ubuntu3.1"},
			{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.13-0ubuntu3.5"},
		},
		{
			{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.13-0ubuntu3.5"},
			{Name: "libssl3", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.13-0ubuntu3.1"},
		},
	} {
		multiAlias := models.TriageAdvisory{
			ID:               "CVE-2025-9103",
			Summary:          "multi-alias same-ecosystem ordering",
			Severity:         models.SeverityHigh,
			AttackVector:     "network",
			Source:           "static",
			AffectedPackages: order,
		}
		multiEngine := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-9103": multiAlias}})
		resp, err := multiEngine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-9103"}, []TriageHostInput{hostInput("ubuntu-host", facts)})
		if err != nil {
			t.Fatalf("Evaluate multi-alias error: %v", err)
		}
		if got := resp.Hosts[0]; got.Verdict == models.VerdictNotAffected || len(got.MatchedAssets) == 0 || got.MatchedAssets[0].FixedVersion != "3.0.13-0ubuntu3.5" {
			t.Fatalf("multi-alias order %+v gave wrong result: %+v", order, got)
		}
	}

	mixed := models.TriageAdvisory{
		ID:           "CVE-2025-9102",
		Summary:      "mixed qualified and unqualified ranges",
		Severity:     models.SeverityHigh,
		AttackVector: "network",
		Source:       "static",
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "nodejs", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "18.19.1+dfsg-6ubuntu6"},
			{Name: "nodejs", Introduced: "0", Fixed: "22.25.0"},
		},
	}
	mixedEngine := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2025-9102": mixed}})
	thirdPartyFacts := models.SnapshotFacts{Packages: []models.PackageInfo{{
		Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: models.EcosystemThirdParty, Manager: "dpkg", Origin: "NodeSource",
	}}}
	mixedResp, err := mixedEngine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2025-9102", Package: "nodejs", VersionLT: "22.25.0"}, []TriageHostInput{hostInput("tp-host", thirdPartyFacts)})
	if err != nil {
		t.Fatalf("Evaluate mixed error: %v", err)
	}
	if got := mixedResp.Hosts[0]; got.Verdict == models.VerdictNotAffected || len(got.MatchedAssets) == 0 {
		t.Fatalf("VersionLT override dropped unqualified range: %+v", got)
	}
}

func TestEvaluateVersionRangesCaseSensitiveExactVersions(t *testing.T) {
	ranges := []versionRange{{versions: []string{"1.0+A"}}}
	status, _, _ := evaluateVersionRanges(ranges, "1.0+A")
	if status != versionAffected {
		t.Fatalf("exact version status = %v, want affected", status)
	}
	status, _, _ = evaluateVersionRanges(ranges, "1.0+a")
	if status != versionNotAffected {
		t.Fatalf("case-mismatched version status = %v, want not affected", status)
	}
}

func TestTriageStandaloneDockerServiceAndPackageGuard(t *testing.T) {
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})

	t.Run("docker package CLI does not match daemon", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: "docker.io", Version: "24.0", Ecosystem: "Ubuntu", Manager: "dpkg", Arch: "amd64"}},
			Services: []models.ServiceInfo{{Unit: "docker.service", ActiveState: "active", Process: "dockerd"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, Process: "dockerd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "docker", VersionLT: "99.0"}, []TriageHostInput{hostInput("docker-pkg", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		if response.Hosts[0].Verdict != models.VerdictNotAffected || len(response.Hosts[0].MatchedAssets) != 0 {
			t.Fatalf("docker CLI package matched daemon: verdict=%s assets=%+v", response.Hosts[0].Verdict, response.Hosts[0].MatchedAssets)
		}
	})

	t.Run("standalone docker service active internal", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Services:  []models.ServiceInfo{{Unit: "docker.service", ActiveState: "active", Process: "dockerd"}},
			Processes: []models.ProcessInfo{{PID: 100, Comm: "dockerd"}},
			Firewall:  models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Service: "docker"}, []TriageHostInput{hostInput("docker-service-internal", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		result := response.Hosts[0]
		if result.Verdict != models.VerdictInternalOnly || !hasAssetKind(result.MatchedAssets, "service") {
			t.Fatalf("docker service verdict=%s assets=%+v, want internal_only service", result.Verdict, result.MatchedAssets)
		}
	})

	t.Run("standalone docker service exposed", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Services:  []models.ServiceInfo{{Unit: "docker.service", ActiveState: "active", Process: "dockerd"}},
			Processes: []models.ProcessInfo{{PID: 100, Comm: "dockerd"}},
			Ports:     []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, Process: "dockerd", Public: true}},
			Firewall:  models.FirewallPosture{Backend: "ufw", Active: false},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Service: "docker"}, []TriageHostInput{hostInput("docker-service-exposed", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		result := response.Hosts[0]
		if result.Verdict != models.VerdictExploitableNow {
			t.Fatalf("docker service verdict=%s, want exploitable_now (%v)", result.Verdict, result.Reasons)
		}
	})

	t.Run("docker-proxy is not docker daemon", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Services:  []models.ServiceInfo{{Unit: "docker.service", ActiveState: "active", Process: "dockerd"}},
			Processes: []models.ProcessInfo{{PID: 100, Comm: "dockerd"}},
			Ports:     []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "docker-proxy", ContainerName: "web", Public: true}},
			Firewall:  models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		}
		response, err := engine.Evaluate(context.Background(), models.TriageRequest{Service: "docker"}, []TriageHostInput{hostInput("docker-proxy-internal", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		result := response.Hosts[0]
		if result.Verdict != models.VerdictInternalOnly {
			t.Fatalf("docker-proxy verdict=%s, want internal_only (%v)", result.Verdict, result.Reasons)
		}
	})
}

func TestTriageRejectsConflictingAndAmbiguousContainerSockets(t *testing.T) {
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	request := models.TriageRequest{Package: "openssl", VersionLT: "3.0.13"}
	baseFacts := func(containers []models.DockerContainer, containerID, containerName string, socket models.ListeningSocket) models.SnapshotFacts {
		return models.SnapshotFacts{
			ContainerPackages: []models.ContainerPackageInfo{{
				ContainerID: containerID, ContainerName: containerName, Image: "ubuntu:24.04",
				Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu", Manager: "dpkg",
			}},
			Docker:   models.DockerPosture{Available: true, Containers: containers},
			Ports:    []models.ListeningSocket{socket},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
	}
	t.Run("conflicting id and name", func(t *testing.T) {
		containers := []models.DockerContainer{
			{ID: "web1234567890abcdef", Name: "web", Image: "ubuntu:24.04", State: "running"},
			{ID: "other1234567890abcdef", Name: "other", Image: "ubuntu:24.04", State: "running"},
		}
		socket := models.ListeningSocket{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "nginx", Public: true,
			ContainerID: "web1234567890abcdef", ContainerName: "other",
		}
		facts := baseFacts(containers, "web1234567890abcdef", "web", socket)
		response, err := engine.Evaluate(context.Background(), request, []TriageHostInput{hostInput("conflict-socket", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		if response.Hosts[0].Verdict == models.VerdictExploitableNow {
			t.Fatalf("conflicting socket promoted to exploitable_now (%v)", response.Hosts[0].Reasons)
		}
	})

	t.Run("ambiguous id prefix", func(t *testing.T) {
		containers := []models.DockerContainer{
			{ID: "abcdef111111", Name: "one", Image: "ubuntu:24.04", State: "running"},
			{ID: "abcdef222222", Name: "two", Image: "ubuntu:24.04", State: "running"},
		}
		socket := models.ListeningSocket{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "nginx", Public: true,
			ContainerID: "abcdef",
		}
		facts := baseFacts(containers, "abcdef111111", "one", socket)
		response, err := engine.Evaluate(context.Background(), request, []TriageHostInput{hostInput("ambiguous-socket", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		if response.Hosts[0].Verdict == models.VerdictExploitableNow {
			t.Fatalf("ambiguous socket promoted to exploitable_now (%v)", response.Hosts[0].Reasons)
		}
	})
}
