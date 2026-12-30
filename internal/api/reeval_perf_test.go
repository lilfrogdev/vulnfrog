package api

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func newReevalOfflineBundleServer(t *testing.T, bundlePath string, key *ecdsa.PrivateKey, maxAge time.Duration, now func() time.Time) (*Server, *analyzer.OSVClient, *sqlite.SQLiteStore) {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	osvClient := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{OSV: osvClient, OfflineOnly: true})
	s := NewServer(Options{
		Store:                  st,
		Auth:                   auth.NewLocalAdminAuth(st, "test-session-secret", false),
		Analyzer:               analyzer.New(osvClient),
		Triage:                 triage,
		OSVClient:              osvClient,
		AirgapMode:             true,
		OfflineBundlePath:      bundlePath,
		OfflineBundlePubKey:    &key.PublicKey,
		OfflineBundleMaxAge:    maxAge,
		Now:                    now,
		DisableRateLimit:       true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	return s, osvClient, st
}

func reevalBundleJSON(t *testing.T, advisories ...map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"generated_at": "2026-01-01T00:00:00Z",
		"advisories":   advisories,
		"kev_cves":     map[string]string{},
		"epss_scores":  map[string]any{},
	})
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	return raw
}

func reevalAdvisoryJSON(id, summary, pkgName, ecosystem, introduced, fixed, severity string) map[string]any {
	return map[string]any{
		"id":       id,
		"summary":  summary,
		"severity": severity,
		"affected_packages": []map[string]any{{
			"name":       pkgName,
			"ecosystem":  ecosystem,
			"introduced": introduced,
			"fixed":      fixed,
		}},
	}
}

func seedReevalFleetHost(t *testing.T, st *sqlite.SQLiteStore, hostID, hostname string, at time.Time, packages []models.PackageInfo) {
	t.Helper()
	now := at
	if now.IsZero() {
		now = time.Now().UTC().Truncate(time.Second)
	}
	snapID := "snap_" + hostID
	host := models.Host{
		ID: hostID, WorkspaceID: models.DefaultWorkspaceID, Hostname: hostname,
		OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Kernel: "6.8", Arch: "amd64",
		Status: models.HostStatusOnline, LatestSnapshotID: snapID, Revision: 1,
		CreatedAt: now, LastHeartbeatAt: now,
	}
	if err := st.UpsertHost(context.Background(), host); err != nil {
		t.Fatalf("upsert host %s: %v", hostID, err)
	}
	snap := models.Snapshot{
		ID: snapID, WorkspaceID: models.DefaultWorkspaceID, HostID: hostID,
		CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Kernel: "6.8", Arch: "amd64"},
			Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{}},
			Packages: packages,
			Ports:    []models.ListeningSocket{},
			TLSCerts: []models.TLSCertInfo{},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			},
		},
	}
	if err := st.CreateSnapshot(context.Background(), snap); err != nil {
		t.Fatalf("create snapshot %s: %v", snapID, err)
	}
}

func offlineMatchCacheSize(t *testing.T, cache *analyzer.OfflineBundleMatchCache) int {
	t.Helper()
	if cache == nil {
		t.Fatal("offline match cache is nil")
	}
	return cache.Len()
}

func sortedStrings(values []string) []string {
	out := append([]string(nil), values...)
	slices.Sort(out)
	return out
}

func hostOpenFindings(t *testing.T, st *sqlite.SQLiteStore, hostID string) []models.Finding {
	t.Helper()
	findings, err := st.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{
		HostIDs: []string{hostID},
		Status:  models.FindingStatusOpen,
	})
	if err != nil {
		t.Fatalf("list findings for %s: %v", hostID, err)
	}
	return findings
}

func hostHasFindingCVE(t *testing.T, st *sqlite.SQLiteStore, hostID, cveID string) bool {
	t.Helper()
	for _, finding := range hostOpenFindings(t, st, hostID) {
		for _, cve := range finding.CVEIDs {
			if strings.EqualFold(cve, cveID) {
				return true
			}
		}
	}
	return false
}

func TestReevalOfflineBundleMatchCacheParityAndReuse(t *testing.T) {
	t.Parallel()
	key := newScanSigningKey(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAt := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	now := signedAt.Add(10 * time.Minute)
	bundleData := reevalBundleJSON(t,
		reevalAdvisoryJSON("CVE-2026-9001", "openssl vuln", "openssl", "Ubuntu:24.04", "0", "3.0.2", "high"),
		reevalAdvisoryJSON("CVE-2026-9002", "bash vuln", "bash", "Ubuntu:24.04", "0", "5.2.1", "medium"),
	)
	writeScanSignedBundle(t, key, bundlePath, bundleData, signedAt)

	s, _, st := newReevalOfflineBundleServer(t, bundlePath, key, time.Hour, func() time.Time { return now })
	seedReevalFleetHost(t, st, "hst_perf_a", "perf-a", now, []models.PackageInfo{
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"},
		{Name: "bash", Version: "5.2", Ecosystem: "Ubuntu", Manager: "apt"},
	})
	seedReevalFleetHost(t, st, "hst_perf_b", "perf-b", now, []models.PackageInfo{
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"},
		{Name: "curl", Version: "8.5.0", Ecosystem: "Ubuntu", Manager: "apt"},
	})
	if _, err := s.reloadOfflineBundleIfChanged(); err != nil {
		t.Fatalf("load bundle: %v", err)
	}
	// Skip RefreshBatch so the only bundle matching is per-host analysis.
	s.osvClient = nil

	ctx := context.Background()
	pass := &advisoryPass{}
	res, failure, err := s.reevaluateWorkspace(ctx, models.DefaultWorkspaceID, true, pass)
	if err != nil || failure != "" {
		t.Fatalf("reevaluation err=%v failure=%q", err, failure)
	}
	if res.HostsEvaluated != 2 || !res.OfflineBundleUsed {
		t.Fatalf("result = %+v, want 2 hosts with offline bundle used", res)
	}
	if entries := offlineMatchCacheSize(t, pass.offlineCache); entries != 3 {
		t.Fatalf("offline match cache entries = %d, want 3 unique packages shared across 2 hosts", entries)
	}

	bundle, err := analyzer.LoadOfflineBundle(bundlePath)
	if err != nil {
		t.Fatalf("reload bundle: %v", err)
	}
	freshOSV := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	freshOSV.SetOfflineBundle(bundle, true)
	expectedAnalyzer := analyzer.New(freshOSV)
	policy, err := s.loadWorkspacePolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	suppressions, err := st.ListSuppressions(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list suppressions: %v", err)
	}
	for _, hostID := range []string{"hst_perf_a", "hst_perf_b"} {
		host, err := st.GetHost(ctx, models.DefaultWorkspaceID, hostID)
		if err != nil {
			t.Fatalf("get host %s: %v", hostID, err)
		}
		snap, err := st.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, hostID)
		if err != nil {
			t.Fatalf("get snapshot %s: %v", hostID, err)
		}
		expected := expectedAnalyzer.AnalyzeWithOptions(ctx, models.DefaultWorkspaceID, *host, *snap, nil, *policy, suppressions, analyzer.AnalyzeOptions{SkipAttackSurface: true, SkipDrift: true, ReferenceNow: now})
		if len(expected.Findings) == 0 {
			t.Fatalf("host %s expected no findings, want bundle-derived findings", hostID)
		}
		findings := hostOpenFindings(t, st, hostID)
		if len(findings) != len(expected.Findings) {
			t.Fatalf("host %s findings = %d, want %d", hostID, len(findings), len(expected.Findings))
		}
		gotByFP := make(map[string]models.Finding, len(findings))
		for _, finding := range findings {
			gotByFP[finding.Fingerprint] = finding
		}
		for _, want := range expected.Findings {
			got, ok := gotByFP[want.Fingerprint]
			if !ok {
				t.Fatalf("host %s missing finding %s", hostID, want.Fingerprint)
			}
			if got.RuleID != want.RuleID || got.Category != want.Category || got.Severity != want.Severity ||
				got.Title != want.Title || !slices.Equal(sortedStrings(got.CVEIDs), sortedStrings(want.CVEIDs)) {
				t.Fatalf("host %s finding mismatch: got=%+v want=%+v", hostID, got, want)
			}
		}
		storedHost, err := st.GetHost(ctx, models.DefaultWorkspaceID, hostID)
		if err != nil {
			t.Fatalf("get stored host %s: %v", hostID, err)
		}
		if storedHost.PostureScore != expected.PostureScore {
			t.Fatalf("host %s posture score = %d, want %d", hostID, storedHost.PostureScore, expected.PostureScore)
		}
	}
}

func TestReevalOfflineBundleExpiryMidPassAndReloadGeneration(t *testing.T) {
	t.Parallel()
	key := newScanSigningKey(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAt := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	const maxAge = time.Hour
	writeScanSignedBundle(t, key, bundlePath, reevalBundleJSON(t,
		reevalAdvisoryJSON("CVE-2026-9100", "alpha vuln", "openssl", "Ubuntu:24.04", "0", "3.0.2", "high"),
	), signedAt)

	var nowMu sync.Mutex
	nowFn := func() time.Time { return signedAt.Add(10 * time.Minute) }
	setNow := func(fn func() time.Time) {
		nowMu.Lock()
		nowFn = fn
		nowMu.Unlock()
	}
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return nowFn()
	}
	s, osvClient, st := newReevalOfflineBundleServer(t, bundlePath, key, maxAge, getNow)
	packages := []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"}}
	seedReevalFleetHost(t, st, "hst_exp_a", "exp-a", signedAt, packages)
	seedReevalFleetHost(t, st, "hst_exp_b", "exp-b", signedAt, packages)
	ctx := context.Background()

	if _, failure, err := s.reevaluateWorkspace(ctx, models.DefaultWorkspaceID, true, &advisoryPass{}); err != nil || failure != "" {
		t.Fatalf("fresh reevaluation err=%v failure=%q", err, failure)
	}
	for _, hostID := range []string{"hst_exp_a", "hst_exp_b"} {
		if !hostHasFindingCVE(t, st, hostID, "CVE-2026-9100") {
			t.Fatalf("host %s missing fresh bundle finding", hostID)
		}
	}

	// Reload, kernel freshness and RefreshBatch precede expiry during analysis.
	var calls atomic.Int32
	setNow(func() time.Time {
		if calls.Add(1) <= 3 {
			return signedAt.Add(10 * time.Minute)
		}
		return signedAt.Add(maxAge + time.Minute)
	})
	pass := &advisoryPass{}
	if _, failure, err := s.reevaluateWorkspace(ctx, models.DefaultWorkspaceID, true, pass); err != nil {
		t.Fatalf("mid-pass reevaluation error: %v", err)
	} else if failure != "OSV lookup failed" {
		t.Fatalf("mid-pass failure = %q, want OSV lookup failed", failure)
	}
	if calls.Load() < 4 {
		t.Fatalf("expiry was not observed during analysis (currentTime calls=%d)", calls.Load())
	}
	if entries := offlineMatchCacheSize(t, pass.offlineCache); entries == 0 {
		t.Fatal("RefreshBatch did not populate pass offline bundle match cache before expiry")
	}
	for _, hostID := range []string{"hst_exp_a", "hst_exp_b"} {
		if !hostHasFindingCVE(t, st, hostID, "CVE-2026-9100") {
			t.Fatalf("host %s lost carried forward finding after mid-pass expiry", hostID)
		}
	}
	if adv := s.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || !strings.Contains(adv.LastError, "expired") {
		t.Fatalf("advisory health after mid-pass expiry = %+v, want degraded expiry", adv)
	}

	cacheCtx := analyzer.WithOfflineBundleMatchCache(ctx, pass.offlineCache)
	if vulns, err := osvClient.QueryBatch(cacheCtx, packages); err == nil || !strings.Contains(err.Error(), "expired") || len(vulns) != 0 {
		t.Fatalf("expired QueryBatch = %+v, %v; want expiry error and no findings", vulns, err)
	}
	if _, err := osvClient.GetAdvisory(cacheCtx, "CVE-2026-9100"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired GetAdvisory error = %v, want expiry", err)
	}

	newSignedAt := signedAt.Add(2 * time.Hour)
	writeScanSignedBundle(t, key, bundlePath, reevalBundleJSON(t,
		reevalAdvisoryJSON("CVE-2026-9200", "beta vuln", "openssl", "Ubuntu:24.04", "0", "3.0.2", "critical"),
	), newSignedAt)
	setNow(func() time.Time { return newSignedAt.Add(10 * time.Minute) })
	if _, err := s.reloadOfflineBundleIfChanged(); err != nil {
		t.Fatalf("reload replacement bundle: %v", err)
	}
	vulns, err := osvClient.QueryBatch(cacheCtx, packages)
	if err != nil {
		t.Fatalf("QueryBatch after reload: %v", err)
	}
	list := vulns["openssl@3.0.0"]
	if len(list) != 1 || list[0].ID != "CVE-2026-9200" {
		t.Fatalf("QueryBatch after reload = %+v, want CVE-2026-9200 without stale generation match", list)
	}
}
