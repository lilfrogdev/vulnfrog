package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func covWaitPast(deadline time.Time) {
	if wait := time.Until(deadline); wait > 0 {
		time.Sleep(wait)
	}
}

func newR90OfflineOSV(now time.Time) *analyzer.OSVClient {
	bundle := &analyzer.OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R90-TOX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9000"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
			{ID: "USN-R90-TOX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9001"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Ubuntu:22.04", Introduced: "0", Fixed: "2.0"}}},
		},
	}
	client := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(bundle, true)
	return client
}

func makeR90ToxFacts(ts time.Time, distro, dver, eco string, includeNginx bool) models.SnapshotFacts {
	f := covBaseFacts(ts)
	f.Host.Hostname = "r90-toxic-eco-host"
	f.Host.Distro = distro
	f.Host.DistroVersion = dver
	f.Host.Arch = "amd64"
	f.Firewall = models.FirewallPosture{Active: false}
	if includeNginx {
		f.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: eco, Manager: "dpkg"}}
		f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: 100, Public: true}}
		f.Processes = []models.ProcessInfo{{PID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx"}}
	} else {
		f.Packages = []models.PackageInfo{{Name: "cleanpkg", Version: "1.0", Arch: "amd64", Ecosystem: eco, Manager: "dpkg"}}
	}
	return f
}

func TestSuppressionDoesNotTransferAcrossCleanScanBetweenCaseVariants(t *testing.T) {
	t.Parallel()
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	hostID, token := env.enrollNamedHost("case-sup-host")
	ctx := context.Background()

	// Scan 1: sole OpenSSL@1.0, then suppress its fingerprint.
	f1 := covBaseFacts(clock.Now())
	f1.Host.Hostname = "case-sup-host"
	f1.Host.Distro = "ubuntu"
	f1.Host.DistroVersion = "24.04"
	f1.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f1, clock.Now(), false)
	cves1 := covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage)
	if len(cves1) != 1 {
		t.Fatalf("scan 1 cves = %+v, want 1", cves1)
	}
	upperFP := cves1[0].Fingerprint
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID:          "sup-upper-only",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Fingerprint: upperFP,
		Reason:      "accepted for OpenSSL",
		CreatedBy:   "tester",
		CreatedAt:   clock.Now(),
	}); err != nil {
		t.Fatalf("CreateSuppression: %v", err)
	}

	// Scan 2: authoritative clean scan resolves OpenSSL@1.0.
	clock.Advance(time.Minute)
	f2 := covBaseFacts(clock.Now())
	f2.Host.Hostname = "case-sup-host"
	f2.Host.Distro = "ubuntu"
	f2.Host.DistroVersion = "24.04"
	f2.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f2, clock.Now(), false)
	if got := covGetFinding(t, env, cves1[0].ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("scan 2 OpenSSL status = %q, want resolved", got.Status)
	}

	// Scan 3: sole lowercase openssl@1.0 must NOT inherit OpenSSL@1.0's active suppression.
	clock.Advance(time.Minute)
	f3 := covBaseFacts(clock.Now())
	f3.Host.Hostname = "case-sup-host"
	f3.Host.Distro = "ubuntu"
	f3.Host.DistroVersion = "24.04"
	f3.Packages = []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f3, clock.Now(), false)
	var lowerFound *models.Finding
	for _, f := range covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage) {
		if f.Status != models.FindingStatusResolved {
			fc := f
			lowerFound = &fc
		}
	}
	if lowerFound == nil || lowerFound.Status != models.FindingStatusOpen || lowerFound.Fingerprint == upperFP {
		t.Fatalf("scan 3 lowercase openssl finding = %+v (upperFP=%s), want open finding with distinct fingerprint", lowerFound, upperFP)
	}

	// Reevaluation must keep lowercase openssl open and not transfer OpenSSL's suppression.
	clock.Advance(time.Minute)
	if _, err := env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("ReevaluateWorkspace: %v", err)
	}
	if got := covGetFinding(t, env, lowerFound.ID); got.Status != models.FindingStatusOpen || got.Fingerprint == upperFP {
		t.Fatalf("post-reeval lowercase openssl finding = %+v, want open with distinct fingerprint", got)
	}

	// Scan 4: when OpenSSL@1.0 itself returns, it must still retain its own suppression.
	clock.Advance(time.Minute)
	f4 := covBaseFacts(clock.Now())
	f4.Host.Hostname = "case-sup-host"
	f4.Host.Distro = "ubuntu"
	f4.Host.DistroVersion = "24.04"
	f4.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f4, clock.Now(), false)
	if got := covGetFinding(t, env, cves1[0].ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != upperFP {
		t.Fatalf("scan 4 returning OpenSSL finding = %+v, want suppressed with original FP %s", got, upperFP)
	}

	// Scan 5: returning alongside lowercase sibling must still restore OpenSSL's original suppression while keeping lowercase open.
	clock.Advance(time.Minute)
	f5Clean := covBaseFacts(clock.Now())
	f5Clean.Host.Hostname = "case-sup-host"
	f5Clean.Host.Distro = "ubuntu"
	f5Clean.Host.DistroVersion = "24.04"
	f5Clean.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token, f5Clean, clock.Now(), false)
	clock.Advance(time.Minute)
	f5Both := covBaseFacts(clock.Now())
	f5Both.Host.Hostname = "case-sup-host"
	f5Both.Host.Distro = "ubuntu"
	f5Both.Host.DistroVersion = "24.04"
	f5Both.Packages = []models.PackageInfo{
		{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, env, token, f5Both, clock.Now(), false)
	if got := covGetFinding(t, env, cves1[0].ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != upperFP {
		t.Fatalf("scan 5 coinstalled OpenSSL finding = %+v, want suppressed with original FP %s", got, upperFP)
	}
	foundOpenLower := false
	for _, f := range covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "openssl" && f.Status == models.FindingStatusOpen && f.Fingerprint != upperFP {
			foundOpenLower = true
		}
	}
	if !foundOpenLower {
		t.Fatalf("scan 5 coinstalled lowercase openssl not open with distinct FP: %+v", covFindingsByRule(t, env, hostID, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionCaseDisambiguatedSoleReturnRestoresSuppression(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// Disambiguated-to-sole return: suppress case:OpenSSL when coinstalled, resolve both, then reinstall OpenSSL alone.
	host2, token2 := env.enrollNamedHost("case-disambig-return-host")
	clock.Advance(time.Minute)
	g1 := covBaseFacts(clock.Now())
	g1.Host.Hostname = "case-disambig-return-host"
	g1.Host.Distro = "ubuntu"
	g1.Host.DistroVersion = "24.04"
	g1.Packages = []models.PackageInfo{
		{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, env, token2, g1, clock.Now(), false)
	var upper2 models.Finding
	for _, f := range covFindingsByRule(t, env, host2, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "OpenSSL" {
			upper2 = f
		}
	}
	if upper2.ID == "" {
		t.Fatalf("host2 missing OpenSSL finding")
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-case-upper2", WorkspaceID: models.DefaultWorkspaceID, HostID: host2,
		Fingerprint: upper2.Fingerprint, Reason: "accepted case:OpenSSL", CreatedBy: "tester", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("UpsertSuppression host2: %v", err)
	}
	clock.Advance(time.Minute)
	g2 := covBaseFacts(clock.Now())
	g2.Host.Hostname = "case-disambig-return-host"
	g2.Host.Distro = "ubuntu"
	g2.Host.DistroVersion = "24.04"
	g2.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token2, g2, clock.Now(), false)
	clock.Advance(time.Minute)
	g3 := covBaseFacts(clock.Now())
	g3.Host.Hostname = "case-disambig-return-host"
	g3.Host.Distro = "ubuntu"
	g3.Host.DistroVersion = "24.04"
	g3.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token2, g3, clock.Now(), false)
	if got := covGetFinding(t, env, upper2.ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != upper2.Fingerprint {
		t.Fatalf("host2 sole returning OpenSSL = %+v, want suppressed with restored case FP %s", got, upper2.Fingerprint)
	}

}

func TestSuppressionActiveFingerprintRiskAcceptancePreservesOwnership(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// Active fingerprint risk acceptance must also preserve historical ownership across a clean scan.
	host3, token3 := env.enrollNamedHost("case-ra-host")
	clock.Advance(time.Minute)
	r1 := covBaseFacts(clock.Now())
	r1.Host.Hostname = "case-ra-host"
	r1.Host.Distro = "ubuntu"
	r1.Host.DistroVersion = "24.04"
	r1.Packages = []models.PackageInfo{
		{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	osv.vulns["zlib@1.0"] = []analyzer.Vulnerability{{ID: "USN-2026-ZLIB", Severity: models.SeverityMedium, Aliases: []string{"CVE-2026-7199"}, Fixed: "1.1"}}
	covIngest(t, env, token3, r1, clock.Now(), false)
	var r1OpenSSL models.Finding
	for _, f := range covFindingsByRule(t, env, host3, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "OpenSSL" {
			r1OpenSSL = f
		}
	}
	if r1OpenSSL.ID == "" {
		t.Fatalf("host3 scan 1 missing OpenSSL finding")
	}
	raFP := r1OpenSSL.Fingerprint
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-upper-fp",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host3,
			TargetType:    models.RiskAcceptanceTargetFingerprint,
			TargetValue:   raFP,
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "accepted OpenSSL risk",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(24 * time.Hour),
			CreatedAt:     clock.Now(),
			UpdatedAt:     clock.Now(),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:  models.DefaultWorkspaceID,
			AcceptanceID: "ra-upper-fp",
			Fingerprint:  raFP,
			HostID:       host3,
		}},
		Now: clock.Now(),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic: %v", err)
	}
	// Also seed an expired acceptance to verify ListActiveRiskAcceptanceFingerprints excludes expired rows.
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-expired-fp",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host3,
			TargetType:    models.RiskAcceptanceTargetFingerprint,
			TargetValue:   "expired-fp",
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "expired acceptance",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(-time.Hour),
			CreatedAt:     clock.Now().Add(-2 * time.Hour),
			UpdatedAt:     clock.Now().Add(-2 * time.Hour),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:  models.DefaultWorkspaceID,
			AcceptanceID: "ra-expired-fp",
			Fingerprint:  "expired-fp",
			HostID:       host3,
		}},
		Now: clock.Now().Add(-2 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic expired: %v", err)
	}
	activeRAFPs, err := env.store.ListActiveRiskAcceptanceFingerprints(ctx, models.DefaultWorkspaceID, host3, clock.Now())
	if err != nil || len(activeRAFPs) != 1 || activeRAFPs[0].Fingerprint != raFP {
		t.Fatalf("ListActiveRiskAcceptanceFingerprints = (%+v, %v), want only active %s", activeRAFPs, err, raFP)
	}
	clock.Advance(time.Minute)
	r2 := covBaseFacts(clock.Now())
	r2.Host.Hostname = "case-ra-host"
	r2.Host.Distro = "ubuntu"
	r2.Host.DistroVersion = "24.04"
	r2.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token3, r2, clock.Now(), false)
	// After r2 resolves both OpenSSL and unrelated zlib, fingerprint filter must return only exact matching rows.
	posResolved, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{
		HostID:       host3,
		Status:       models.FindingStatusResolved,
		Category:     models.CategoryCVE,
		RuleID:       analyzer.RuleCVEPackage,
		Fingerprints: []string{raFP},
	})
	if err != nil || len(posResolved) != 1 || posResolved[0].Fingerprint != raFP {
		t.Fatalf("positive fingerprint-filtered resolved query = (%+v, %v), want 1 row (%s)", posResolved, err, raFP)
	}
	negResolved, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{
		HostID:       host3,
		Status:       models.FindingStatusResolved,
		Category:     models.CategoryCVE,
		RuleID:       analyzer.RuleCVEPackage,
		Fingerprints: []string{"nonexistent-fp"},
	})
	if err != nil || len(negResolved) != 0 {
		t.Fatalf("negative fingerprint-filtered resolved query = (%+v, %v), want 0 rows", negResolved, err)
	}
	clock.Advance(time.Minute)
	r3 := covBaseFacts(clock.Now())
	r3.Host.Hostname = "case-ra-host"
	r3.Host.Distro = "ubuntu"
	r3.Host.DistroVersion = "24.04"
	r3.Packages = []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token3, r3, clock.Now(), false)
	var host3OpenLower int
	for _, f := range covFindingsByRule(t, env, host3, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusResolved {
			continue
		}
		if f.Evidence["package"] != "openssl" || f.Status != models.FindingStatusOpen || f.Fingerprint == raFP {
			t.Fatalf("host3 scan 3 unexpected unresolved finding: %+v (raFP=%s)", f, raFP)
		}
		host3OpenLower++
	}
	if host3OpenLower != 1 {
		t.Fatalf("host3 scan 3 open lowercase findings = %d, want 1", host3OpenLower)
	}
	clock.Advance(time.Minute)
	r4 := covBaseFacts(clock.Now())
	r4.Host.Hostname = "case-ra-host"
	r4.Host.Distro = "ubuntu"
	r4.Host.DistroVersion = "24.04"
	r4.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token3, r4, clock.Now(), false)
	if got := covGetFinding(t, env, r1OpenSSL.ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != raFP {
		t.Fatalf("host3 scan 4 returning OpenSSL lost risk acceptance: %+v (want suppressed FP %s)", got, raFP)
	}

}

func TestSuppressionCVERiskAcceptancePreservesCaseOwnership(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// CVE-targeted risk acceptance with coverage fingerprint must preserve historical case-disambiguated ownership.
	osv.vulns["LibSSL@1.0"] = []analyzer.Vulnerability{{ID: "CVE-2026-7101", Severity: models.SeverityHigh, Fixed: "1.1"}}
	osv.vulns["libssl@1.0"] = []analyzer.Vulnerability{{ID: "CVE-2026-7102", Severity: models.SeverityHigh, Fixed: "1.1"}}
	host4, token4 := env.enrollNamedHost("case-cve-ra-host")
	clock.Advance(time.Minute)
	c1 := covBaseFacts(clock.Now())
	c1.Host.Hostname = "case-cve-ra-host"
	c1.Host.Distro = "ubuntu"
	c1.Host.DistroVersion = "24.04"
	c1.Packages = []models.PackageInfo{
		{Name: "LibSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, env, token4, c1, clock.Now(), false)
	var c1Upper models.Finding
	for _, f := range covFindingsByRule(t, env, host4, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "LibSSL" {
			c1Upper = f
		}
	}
	if c1Upper.ID == "" {
		t.Fatalf("host4 missing LibSSL finding")
	}
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-cve-upper",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host4,
			TargetType:    models.RiskAcceptanceTargetCVE,
			TargetValue:   "CVE-2026-7101",
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "accepted LibSSL CVE",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(24 * time.Hour),
			CreatedAt:     clock.Now(),
			UpdatedAt:     clock.Now(),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:  models.DefaultWorkspaceID,
			AcceptanceID: "ra-cve-upper",
			Fingerprint:  c1Upper.Fingerprint,
			HostID:       host4,
			CVEID:        "CVE-2026-7101",
		}},
		Now: clock.Now(),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic CVE-targeted: %v", err)
	}
	clock.Advance(time.Minute)
	c2 := covBaseFacts(clock.Now())
	c2.Host.Hostname = "case-cve-ra-host"
	c2.Host.Distro = "ubuntu"
	c2.Host.DistroVersion = "24.04"
	c2.Packages = []models.PackageInfo{{Name: "curl", Version: "8.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token4, c2, clock.Now(), false)
	if got := covGetFinding(t, env, c1Upper.ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host4 scan 2 LibSSL status = %q, want resolved before restoration check", got.Status)
	}
	clock.Advance(time.Minute)
	c3 := covBaseFacts(clock.Now())
	c3.Host.Hostname = "case-cve-ra-host"
	c3.Host.Distro = "ubuntu"
	c3.Host.DistroVersion = "24.04"
	c3.Packages = []models.PackageInfo{{Name: "LibSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token4, c3, clock.Now(), false)
	if got := covGetFinding(t, env, c1Upper.ID); got.Status != models.FindingStatusSuppressed || got.Fingerprint != c1Upper.Fingerprint {
		t.Fatalf("host4 returning LibSSL lost CVE-targeted risk acceptance: %+v (want suppressed FP %s)", got, c1Upper.Fingerprint)
	}

}

func TestSuppressionExplicitLinuxRiskAcceptanceSurvivesBlankMetadata(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// Explicit-Linux risk acceptance must survive rescan when package metadata fields become blank (osv_ecosystem fallback).
	osv.vulns["curl@1.0"] = []analyzer.Vulnerability{{ID: "CVE-2026-7110", Severity: models.SeverityHigh, Fixed: "1.1"}}
	host5, token5 := env.enrollNamedHost("linux-ra-host")
	clock.Advance(time.Minute)
	l1 := covBaseFacts(clock.Now())
	l1.Host.Hostname = "linux-ra-host"
	l1.Host.Distro = "ubuntu"
	l1.Host.DistroVersion = "24.04"
	l1.Packages = []models.PackageInfo{{Name: "curl", Version: "1.0", Ecosystem: "Linux"}}
	covIngest(t, env, token5, l1, clock.Now(), false)
	l1CVEs := covFindingsByRule(t, env, host5, analyzer.RuleCVEPackage)
	if len(l1CVEs) != 1 {
		t.Fatalf("host5 scan 1 findings = %+v, want 1", l1CVEs)
	}
	_, _, _, l1PID := models.ExtractFindingProductIdentity(l1CVEs[0])
	if l1PID != "pkg:linux/curl@1.0" {
		t.Fatalf("host5 scan 1 productID = %q, want pkg:linux/curl@1.0", l1PID)
	}
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-linux-curl",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host5,
			TargetType:    models.RiskAcceptanceTargetCVE,
			TargetValue:   "CVE-2026-7110",
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "accepted linux curl",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(24 * time.Hour),
			CreatedAt:     clock.Now(),
			UpdatedAt:     clock.Now(),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:    models.DefaultWorkspaceID,
			AcceptanceID:   "ra-linux-curl",
			Fingerprint:    l1CVEs[0].Fingerprint,
			HostID:         host5,
			CVEID:          "CVE-2026-7110",
			PackageName:    "curl",
			PackageVersion: "1.0",
			Ecosystem:      "Linux",
			ProductID:      l1PID,
		}},
		Now: clock.Now(),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic linux curl: %v", err)
	}
	clock.Advance(time.Minute)
	l2 := covBaseFacts(clock.Now())
	l2.Host.Hostname = "linux-ra-host"
	l2.Host.Distro = "ubuntu"
	l2.Host.DistroVersion = "24.04"
	l2.Packages = []models.PackageInfo{{Name: "curl", Version: "1.0"}}
	covIngest(t, env, token5, l2, clock.Now(), false)
	gotL2 := covGetFinding(t, env, l1CVEs[0].ID)
	_, _, _, l2PID := models.ExtractFindingProductIdentity(gotL2)
	if gotL2.Status != models.FindingStatusSuppressed || l2PID != "pkg:linux/curl@1.0" {
		t.Fatalf("host5 blank-metadata rescan status=%q pid=%q, want suppressed pkg:linux/curl@1.0", gotL2.Status, l2PID)
	}

}

func TestSuppressionAirgapIngestWithoutBundlePreservesNonKernelCVE(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	ctx := context.Background()
	// Airgap ingest without offline bundle must preserve prior non-kernel CVE finding on unchanged authoritative inventory.
	agClient := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	agClient.SetOfflineBundle(nil, true)
	agEnv := newEvidenceCoverageEnv(t, agClient, func(o *api.Options) {
		o.Now = clock.Now
		o.AirgapMode = true
	})
	host6, token6 := agEnv.enrollNamedHost("airgap-preserve-host")
	clock.Advance(time.Minute)
	agFacts := covBaseFacts(clock.Now())
	agFacts.Host.Hostname = "airgap-preserve-host"
	agFacts.Host.Distro = "ubuntu"
	agFacts.Host.DistroVersion = "24.04"
	agFacts.Packages = []models.PackageInfo{{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	seedFP := analyzer.Fingerprint(host6, analyzer.RuleCVEPackage, "package", "curl", "ubuntu:24.04")
	seedFinding := models.Finding{
		ID: "fnd-airgap-curl", WorkspaceID: models.DefaultWorkspaceID, HostID: host6,
		Fingerprint: seedFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: curl 1.0", CVEIDs: []string{"CVE-2026-7120"},
		Evidence: map[string]any{"package": "curl", "version": "1.0", "ecosystem": "Ubuntu:24.04", "arch": "amd64"},
	}
	if _, err := agEnv.store.UpsertFindings(ctx, models.DefaultWorkspaceID, host6, []models.Finding{seedFinding}, clock.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("seed airgap finding: %v", err)
	}
	covIngest(t, agEnv, token6, agFacts, clock.Now(), false)
	if got := covGetFinding(t, agEnv, seedFinding.ID); got.Status != models.FindingStatusOpen {
		t.Fatalf("airgap ingest without bundle changed non-kernel CVE status to %q, want open", got.Status)
	}

}

func TestSuppressionLegacyImplicitLinuxDoesNotTransferToUbuntu(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// Legacy implicit-Linux suppression resolved during a clean Ubuntu scan must not transfer to a later Ubuntu finding.
	host7, token7 := env.enrollNamedHost("legacy-linux-sup-host")
	clock.Advance(time.Minute)
	ls1 := covBaseFacts(clock.Now())
	ls1.Host.Hostname = "legacy-linux-sup-host"
	ls1.Host.Distro = "ubuntu"
	ls1.Host.DistroVersion = "24.04"
	ls1.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0"}}
	covIngest(t, env, token7, ls1, clock.Now(), false)
	snaps7, err := env.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host7, 10)
	if err != nil || len(snaps7) == 0 {
		t.Fatalf("host7 snapshots err=%v len=%d", err, len(snaps7))
	}
	legFP := analyzer.Fingerprint(host7, analyzer.RuleCVEPackage, "package", "widget", "")
	legFinding := models.Finding{
		ID: "fnd-leg-widget", WorkspaceID: models.DefaultWorkspaceID, HostID: host7, SnapshotID: snaps7[0].ID,
		Fingerprint: legFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: widget 1.0", CVEIDs: []string{"CVE-2026-7130"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": snaps7[0].ID},
	}
	if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, host7, []models.Finding{legFinding}, clock.Now()); err != nil {
		t.Fatalf("seed legacy widget finding: %v", err)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-leg-widget", WorkspaceID: models.DefaultWorkspaceID, HostID: host7,
		Fingerprint: legFP, Reason: "suppress legacy implicit linux", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress legacy widget: %v", err)
	}
	clock.Advance(time.Minute)
	ls2 := covBaseFacts(clock.Now())
	ls2.Host.Hostname = "legacy-linux-sup-host"
	ls2.Host.Distro = "ubuntu"
	ls2.Host.DistroVersion = "24.04"
	ls2.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Manager: "dpkg"}}
	covIngest(t, env, token7, ls2, clock.Now(), false)
	if got := covGetFinding(t, env, legFinding.ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host7 clean Ubuntu scan status = %q, want resolved", got.Status)
	}
	clock.Advance(time.Minute)
	osv.vulns["widget@1.0"] = []analyzer.Vulnerability{{ID: "USN-7131", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7131"}}}
	ls3 := covBaseFacts(clock.Now())
	ls3.Host.Hostname = "legacy-linux-sup-host"
	ls3.Host.Distro = "ubuntu"
	ls3.Host.DistroVersion = "24.04"
	ls3.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Manager: "dpkg"}}
	covIngest(t, env, token7, ls3, clock.Now(), false)
	var gotUbWidget *models.Finding
	for _, f := range covFindingsByRule(t, env, host7, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotUbWidget = &fc
		}
	}
	if gotUbWidget == nil || gotUbWidget.Fingerprint == legFP {
		t.Fatalf("host7 Ubuntu widget inherited legacy Linux suppression: findings=%+v", covFindingsByRule(t, env, host7, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionLegacyMetadataLessNginxAsyncAndReevalRecoversEcosystem(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	ctx := context.Background()
	// Async ingest and reevaluation of legacy metadata-less nginx 1.0 -> paginated Linux 2.0 must not duplicate and must persist recovered osv_ecosystem.
	pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"OSV-ASYNC-2","summary":"partial","aliases":["CVE-2026-7140"],"database_specific":{"severity":"MEDIUM"}}],"next_page_token":"tok"}]}`))
	}))
	defer pagSrv.Close()
	pagOSV := analyzer.NewOSVClient(pagSrv.URL, pagSrv.Client())
	asyncEnv := newEvidenceCoverageEnv(t, pagOSV, func(o *api.Options) {
		o.Now = clock.Now
		o.OSVClient = pagOSV
	})
	host8, token8 := asyncEnv.enrollNamedHost("async-legacy-nginx-host")
	clock.Advance(time.Minute)
	as1 := covBaseFacts(clock.Now())
	as1.Host.Hostname = "async-legacy-nginx-host"
	as1.Host.Distro = "ubuntu"
	as1.Host.DistroVersion = "24.04"
	as1.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0"}}
	covIngest(t, asyncEnv, token8, as1, clock.Now(), false)
	snaps8, err := asyncEnv.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host8, 10)
	if err != nil || len(snaps8) == 0 {
		t.Fatalf("host8 snapshots err=%v len=%d", err, len(snaps8))
	}
	ngFP := analyzer.Fingerprint(host8, analyzer.RuleCVEPackage, "package", "nginx", "")
	ngSeed := models.Finding{
		ID: "fnd-leg-nginx", WorkspaceID: models.DefaultWorkspaceID, HostID: host8, SnapshotID: snaps8[0].ID,
		Fingerprint: ngFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: nginx 1.0", CVEIDs: []string{"CVE-2026-7139"},
		Evidence: map[string]any{"package": "nginx", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": snaps8[0].ID},
	}
	if _, err := asyncEnv.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host8, []models.Finding{ngSeed}, clock.Now()); err != nil {
		t.Fatalf("seed legacy nginx finding: %v", err)
	}
	clock.Advance(time.Minute)
	as2 := covBaseFacts(clock.Now())
	as2.Host.Hostname = "async-legacy-nginx-host"
	as2.Host.Distro = "ubuntu"
	as2.Host.DistroVersion = "24.04"
	as2.Packages = []models.PackageInfo{{Name: "nginx", Version: "2.0", Ecosystem: "Linux"}}
	covIngest(t, asyncEnv, token8, as2, clock.Now(), true)
	ngAfterAsync := covFindingsByRule(t, asyncEnv, host8, analyzer.RuleCVEPackage)
	var openNG []models.Finding
	for _, f := range ngAfterAsync {
		if f.Status == models.FindingStatusOpen {
			openNG = append(openNG, f)
		}
	}
	if len(openNG) != 1 || openNG[0].Fingerprint != ngFP || openNG[0].Evidence["version"] != "1.0" || openNG[0].Evidence["osv_ecosystem"] != "Linux" {
		t.Fatalf("async legacy nginx upgrade open findings = %+v, want sole carried v1.0 with osv_ecosystem=Linux", openNG)
	}

	// Reevaluation on snap2 with a legacy metadata-less finding (no osv_ecosystem) must also recover snap1 identity and avoid duplication.
	if _, err := asyncEnv.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host8, []models.Finding{ngSeed}, clock.Now()); err != nil {
		t.Fatalf("re-seed legacy nginx finding for reeval: %v", err)
	}
	if _, err := asyncEnv.apiServer.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("ReevaluateWorkspace: %v", err)
	}
	openNG = nil
	for _, f := range covFindingsByRule(t, asyncEnv, host8, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			openNG = append(openNG, f)
		}
	}
	if len(openNG) != 1 || openNG[0].Fingerprint != ngFP || openNG[0].Evidence["version"] != "1.0" || openNG[0].Evidence["osv_ecosystem"] != "Linux" {
		t.Fatalf("reeval legacy nginx upgrade open findings = %+v, want sole carried v1.0 with osv_ecosystem=Linux", openNG)
	}

}

func TestSuppressionLegacyBlankEcoDpkgDoesNotTransferOnUbuntuUpgrade(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// Legacy blank-eco dpkg suppression from Ubuntu 22.04 must recover Ubuntu:22.04 after upgrade to 24.04 and not suppress 24.04.
	host9, token9 := env.enrollNamedHost("ubuntu-upgrade-sup-host")
	clock.Advance(time.Minute)
	u1 := covBaseFacts(clock.Now())
	u1.Host.Hostname = "ubuntu-upgrade-sup-host"
	u1.Host.Distro = "ubuntu"
	u1.Host.DistroVersion = "22.04"
	u1.Packages = []models.PackageInfo{{Name: "libdemo", Version: "1.0", Arch: "amd64", Manager: "dpkg"}}
	covIngest(t, env, token9, u1, clock.Now(), false)
	snaps9, err := env.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host9, 10)
	if err != nil || len(snaps9) == 0 {
		t.Fatalf("host9 snapshots err=%v len=%d", err, len(snaps9))
	}
	u22FP := analyzer.Fingerprint(host9, analyzer.RuleCVEPackage, "package", "libdemo", "")
	u22Seed := models.Finding{
		ID: "fnd-u22-libdemo", WorkspaceID: models.DefaultWorkspaceID, HostID: host9, SnapshotID: snaps9[0].ID,
		Fingerprint: u22FP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: libdemo 1.0", CVEIDs: []string{"CVE-2026-7150"},
		Evidence: map[string]any{"package": "libdemo", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": snaps9[0].ID},
	}
	if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host9, []models.Finding{u22Seed}, clock.Now()); err != nil {
		t.Fatalf("seed u22 libdemo finding: %v", err)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-u22-libdemo", WorkspaceID: models.DefaultWorkspaceID, HostID: host9,
		Fingerprint: u22FP, Reason: "suppress Ubuntu 22.04 libdemo", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress u22 libdemo: %v", err)
	}
	clock.Advance(time.Minute)
	u2 := covBaseFacts(clock.Now())
	u2.Host.Hostname = "ubuntu-upgrade-sup-host"
	u2.Host.Distro = "ubuntu"
	u2.Host.DistroVersion = "24.04"
	u2.Packages = []models.PackageInfo{{Name: "libdemo", Version: "1.0", Arch: "amd64", Manager: "dpkg"}}
	covIngest(t, env, token9, u2, clock.Now(), false)
	if got := covGetFinding(t, env, u22Seed.ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host9 clean 24.04 scan status = %q, want resolved", got.Status)
	}
	clock.Advance(time.Minute)
	osv.vulns["libdemo@1.0"] = []analyzer.Vulnerability{{ID: "USN-7151", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7151"}}}
	u3 := covBaseFacts(clock.Now())
	u3.Host.Hostname = "ubuntu-upgrade-sup-host"
	u3.Host.Distro = "ubuntu"
	u3.Host.DistroVersion = "24.04"
	u3.Packages = []models.PackageInfo{{Name: "libdemo", Version: "1.0", Arch: "amd64", Manager: "dpkg"}}
	covIngest(t, env, token9, u3, clock.Now(), false)
	var gotU24 *models.Finding
	for _, f := range covFindingsByRule(t, env, host9, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotU24 = &fc
		}
	}
	if gotU24 == nil || gotU24.Fingerprint == u22FP {
		t.Fatalf("host9 Ubuntu 24.04 libdemo inherited Ubuntu 22.04 suppression: %+v", covFindingsByRule(t, env, host9, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionUnqualifiedUbuntuEcosystemDoesNotRestoreOnUpgrade(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// Unqualified raw ecosystem "Ubuntu" suppressed on 22.04 must persist qualified identity and not restore on 24.04.
	host10, token10 := env.enrollNamedHost("ubuntu-raw-eco-sup-host")
	osv.vulns["libraw@1.0"] = []analyzer.Vulnerability{{ID: "USN-7160", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7160"}}}
	clock.Advance(time.Minute)
	raw1 := covBaseFacts(clock.Now())
	raw1.Host.Hostname = "ubuntu-raw-eco-sup-host"
	raw1.Host.Distro = "ubuntu"
	raw1.Host.DistroVersion = "22.04"
	raw1.Packages = []models.PackageInfo{{Name: "libraw", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token10, raw1, clock.Now(), false)
	raw1CVEs := covFindingsByRule(t, env, host10, analyzer.RuleCVEPackage)
	if len(raw1CVEs) != 1 || raw1CVEs[0].Evidence["osv_ecosystem"] != "Ubuntu:22.04" {
		t.Fatalf("host10 scan 1 findings = %+v, want osv_ecosystem=Ubuntu:22.04", raw1CVEs)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-u22-libraw", WorkspaceID: models.DefaultWorkspaceID, HostID: host10,
		Fingerprint: raw1CVEs[0].Fingerprint, Reason: "suppress Ubuntu 22.04 libraw", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress u22 libraw: %v", err)
	}
	clock.Advance(time.Minute)
	delete(osv.vulns, "libraw@1.0")
	raw2 := covBaseFacts(clock.Now())
	raw2.Host.Hostname = "ubuntu-raw-eco-sup-host"
	raw2.Host.Distro = "ubuntu"
	raw2.Host.DistroVersion = "24.04"
	raw2.Packages = []models.PackageInfo{{Name: "libraw", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token10, raw2, clock.Now(), false)
	if got := covGetFinding(t, env, raw1CVEs[0].ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host10 clean 24.04 scan status = %q, want resolved", got.Status)
	}
	clock.Advance(time.Minute)
	osv.vulns["libraw@1.0"] = []analyzer.Vulnerability{{ID: "USN-7161", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7161"}}}
	raw3 := covBaseFacts(clock.Now())
	raw3.Host.Hostname = "ubuntu-raw-eco-sup-host"
	raw3.Host.Distro = "ubuntu"
	raw3.Host.DistroVersion = "24.04"
	raw3.Packages = []models.PackageInfo{{Name: "libraw", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token10, raw3, clock.Now(), false)
	var gotRaw3 *models.Finding
	for _, f := range covFindingsByRule(t, env, host10, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotRaw3 = &fc
		}
	}
	if gotRaw3 == nil || gotRaw3.Fingerprint == raw1CVEs[0].Fingerprint {
		t.Fatalf("host10 Ubuntu 24.04 libraw restored 22.04 suppression: %+v", covFindingsByRule(t, env, host10, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionLegacyUnqualifiedUbuntuFindingDoesNotSuppressUpgrade(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// Pre-existing legacy finding with unqualified "Ubuntu" (no osv_ecosystem) must load original 22.04 release metadata and not suppress 24.04.
	host11, token11 := env.enrollNamedHost("ubuntu-legacy-raw-eco-host")
	delete(osv.vulns, "liblegacy@1.0")
	clock.Advance(time.Minute)
	uLeg1 := covBaseFacts(clock.Now())
	uLeg1.Host.Hostname = "ubuntu-legacy-raw-eco-host"
	uLeg1.Host.Distro = "ubuntu"
	uLeg1.Host.DistroVersion = "22.04"
	uLeg1.Packages = []models.PackageInfo{{Name: "liblegacy", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token11, uLeg1, clock.Now(), false)
	snaps11, err := env.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host11, 10)
	if err != nil || len(snaps11) == 0 {
		t.Fatalf("host11 snapshots err=%v len=%d", err, len(snaps11))
	}
	uLegFP := analyzer.Fingerprint(host11, analyzer.RuleCVEPackage, "package", "liblegacy", "ubuntu")
	uLegSeed := models.Finding{
		ID: "fnd-u22-liblegacy", WorkspaceID: models.DefaultWorkspaceID, HostID: host11, SnapshotID: snaps11[0].ID,
		Fingerprint: uLegFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: liblegacy 1.0", CVEIDs: []string{"CVE-2026-7170"},
		Evidence: map[string]any{"package": "liblegacy", "version": "1.0", "ecosystem": "Ubuntu", "evidence_snapshot_id": snaps11[0].ID},
	}
	if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host11, []models.Finding{uLegSeed}, clock.Now()); err != nil {
		t.Fatalf("seed u22 liblegacy finding: %v", err)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-u22-liblegacy", WorkspaceID: models.DefaultWorkspaceID, HostID: host11,
		Fingerprint: uLegFP, Reason: "suppress legacy Ubuntu 22.04 liblegacy", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress u22 liblegacy: %v", err)
	}
	clock.Advance(time.Minute)
	uLeg2 := covBaseFacts(clock.Now())
	uLeg2.Host.Hostname = "ubuntu-legacy-raw-eco-host"
	uLeg2.Host.Distro = "ubuntu"
	uLeg2.Host.DistroVersion = "24.04"
	uLeg2.Packages = []models.PackageInfo{{Name: "liblegacy", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token11, uLeg2, clock.Now(), false)
	if got := covGetFinding(t, env, uLegSeed.ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host11 clean 24.04 scan status = %q, want resolved", got.Status)
	}
	clock.Advance(time.Minute)
	osv.vulns["liblegacy@1.0"] = []analyzer.Vulnerability{{ID: "USN-7171", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7171"}}}
	uLeg3 := covBaseFacts(clock.Now())
	uLeg3.Host.Hostname = "ubuntu-legacy-raw-eco-host"
	uLeg3.Host.Distro = "ubuntu"
	uLeg3.Host.DistroVersion = "24.04"
	uLeg3.Packages = []models.PackageInfo{{Name: "liblegacy", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	covIngest(t, env, token11, uLeg3, clock.Now(), false)
	var gotULeg3 *models.Finding
	for _, f := range covFindingsByRule(t, env, host11, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotULeg3 = &fc
		}
	}
	if gotULeg3 == nil || gotULeg3.Fingerprint == uLegFP {
		t.Fatalf("host11 Ubuntu 24.04 liblegacy restored legacy 22.04 suppression: %+v", covFindingsByRule(t, env, host11, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionHeadPersistedPPARecoversThirdPartyOrigin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// HEAD-persisted raw Debian:12 PPA finding must recover ThirdParty origin from snap1 and survive a mixed live-only rescan.
	ppaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []json.RawMessage `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i := range results {
			results[i] = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer ppaSrv.Close()
	ppaClock := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
	ppaEnv := newEvidenceCoverageEnv(t, analyzer.NewOSVClient(ppaSrv.URL, ppaSrv.Client()), func(o *api.Options) { o.Now = func() time.Time { return ppaClock } })
	host12, token12 := ppaEnv.enrollNamedHost("debian-ppa-live-host")
	ppaF1 := covBaseFacts(ppaClock)
	ppaF1.Host.Hostname = "debian-ppa-live-host"
	ppaF1.Host.Distro = "debian"
	ppaF1.Host.DistroVersion = "12"
	ppaF1.Packages = []models.PackageInfo{
		{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"},
		{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"},
	}
	covIngest(t, ppaEnv, token12, ppaF1, ppaClock, false)
	snaps12, err := ppaEnv.store.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host12, 10)
	if err != nil || len(snaps12) == 0 {
		t.Fatalf("host12 snapshots err=%v len=%d", err, len(snaps12))
	}
	ppaHeadFP := analyzer.Fingerprint(host12, analyzer.RuleCVEPackage, "package", "widget", "debian:12")
	ppaHeadSeed := models.Finding{
		ID: "fnd-head-ppa-widget", WorkspaceID: models.DefaultWorkspaceID, HostID: host12, SnapshotID: snaps12[0].ID,
		Fingerprint: ppaHeadFP, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Vulnerable package: widget 1.0", CVEIDs: []string{"CVE-2026-7180"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12", "evidence_snapshot_id": snaps12[0].ID},
	}
	if _, err := ppaEnv.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host12, []models.Finding{ppaHeadSeed}, ppaClock); err != nil {
		t.Fatalf("seed head PPA widget finding: %v", err)
	}
	ppaClock = ppaClock.Add(time.Minute)
	ppaF2 := covBaseFacts(ppaClock)
	ppaF2.Host.Hostname = "debian-ppa-live-host"
	ppaF2.Host.Distro = "debian"
	ppaF2.Host.DistroVersion = "12"
	ppaF2.Packages = ppaF1.Packages
	covIngest(t, ppaEnv, token12, ppaF2, ppaClock, false)
	gotPPA12 := covGetFinding(t, ppaEnv, ppaHeadSeed.ID)
	if gotPPA12.Status != models.FindingStatusOpen || gotPPA12.Evidence["osv_ecosystem"] != models.EcosystemThirdParty {
		t.Fatalf("host12 mixed live-only rescan PPA finding = status:%q ev:%+v, want open with osv_ecosystem=ThirdParty", gotPPA12.Status, gotPPA12.Evidence)
	}

}

func TestSuppressionResolvedCoinstalledDoesNotTransferToLaterVersion(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// Resolving a suppressed v1 while coinstalled with v2 must persist version_disambiguated onto the resolved row so later v2 stays open.
	host13, token13 := env.enrollNamedHost("resolved-coinst-sup-host")
	clock.Advance(time.Minute)
	osv.vulns["libco@1.0"] = []analyzer.Vulnerability{{ID: "USN-CO-7190", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7190"}}}
	co1 := covBaseFacts(clock.Now())
	co1.Host.Hostname = "resolved-coinst-sup-host"
	co1.Host.Distro = "ubuntu"
	co1.Host.DistroVersion = "24.04"
	co1.Packages = []models.PackageInfo{{Name: "libco", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token13, co1, clock.Now(), false)
	co1CVEs := covFindingsByRule(t, env, host13, analyzer.RuleCVEPackage)
	if len(co1CVEs) != 1 {
		t.Fatalf("host13 scan 1 CVEs = %+v, want 1", co1CVEs)
	}
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-co-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: host13,
		Fingerprint: co1CVEs[0].Fingerprint, Reason: "suppress sole v1", CreatedAt: clock.Now(),
	}); err != nil {
		t.Fatalf("suppress co v1: %v", err)
	}
	clock.Advance(time.Minute)
	delete(osv.vulns, "libco@1.0")
	co2 := covBaseFacts(clock.Now())
	co2.Host.Hostname = "resolved-coinst-sup-host"
	co2.Host.Distro = "ubuntu"
	co2.Host.DistroVersion = "24.04"
	co2.Packages = []models.PackageInfo{
		{Name: "libco", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "libco", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, env, token13, co2, clock.Now(), false)
	resCo1 := covGetFinding(t, env, co1CVEs[0].ID)
	if resCo1.Status != models.FindingStatusResolved || resCo1.Evidence["version_disambiguated"] != true {
		t.Fatalf("host13 resolved coinstalled v1 = status:%q ev:%+v, want resolved with version_disambiguated=true", resCo1.Status, resCo1.Evidence)
	}
	clock.Advance(time.Minute)
	co3 := covBaseFacts(clock.Now())
	co3.Host.Hostname = "resolved-coinst-sup-host"
	co3.Host.Distro = "ubuntu"
	co3.Host.DistroVersion = "24.04"
	co3.Packages = []models.PackageInfo{{Name: "libco", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token13, co3, clock.Now(), false)
	clock.Advance(time.Minute)
	osv.vulns["libco@2.0"] = []analyzer.Vulnerability{{ID: "USN-CO-7191", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7191"}}}
	co4 := covBaseFacts(clock.Now())
	co4.Host.Hostname = "resolved-coinst-sup-host"
	co4.Host.Distro = "ubuntu"
	co4.Host.DistroVersion = "24.04"
	co4.Packages = []models.PackageInfo{{Name: "libco", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token13, co4, clock.Now(), false)
	var gotCo4 *models.Finding
	for _, f := range covFindingsByRule(t, env, host13, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotCo4 = &fc
		}
	}
	if gotCo4 == nil || gotCo4.Fingerprint == co1CVEs[0].Fingerprint {
		t.Fatalf("host13 v2 inherited resolved coinstalled v1 suppression: %+v", covFindingsByRule(t, env, host13, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionConcurrentResolvedCaseVariantKeepsLowercaseOpen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// Concurrent suppression of resolved OpenSSL@1 while lowercase openssl@1 is blocked in OSV must trigger reconciliation retry and keep openssl open.
	blockStarted := make(chan struct{})
	releaseBlock := make(chan struct{})
	var blockLower atomic.Bool
	var upperVuln atomic.Bool
	upperVuln.Store(true)
	concSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			case "OpenSSL":
				if upperVuln.Load() {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "USN-CASE-UP", "summary": "upper vuln", "aliases": []string{"CVE-2026-7210"},
						"database_specific": map[string]any{"severity": "HIGH"},
					}}}
				} else {
					results[i] = map[string]any{}
				}
			case "openssl":
				if blockLower.CompareAndSwap(true, false) {
					close(blockStarted)
					<-releaseBlock
				}
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-CASE-LO", "summary": "lower vuln", "aliases": []string{"CVE-2026-7211"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			default:
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer concSrv.Close()
	var releaseBlockOnce sync.Once
	unlockBlock := func() { releaseBlockOnce.Do(func() { close(releaseBlock) }) }
	defer unlockBlock()
	concClock := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	concOSV := analyzer.NewOSVClient(concSrv.URL, concSrv.Client())
	concEnv := newEvidenceCoverageEnv(t, concOSV, func(o *api.Options) { o.Now = func() time.Time { return concClock } })
	host14, token14 := concEnv.enrollNamedHost("concurrent-sup-race-host")
	cs1 := covBaseFacts(concClock)
	cs1.Host.Hostname = "concurrent-sup-race-host"
	cs1.Host.Distro = "ubuntu"
	cs1.Host.DistroVersion = "24.04"
	cs1.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, concEnv, token14, cs1, concClock, false)
	upCVEs := covFindingsByRule(t, concEnv, host14, analyzer.RuleCVEPackage)
	if len(upCVEs) != 1 {
		t.Fatalf("host14 OpenSSL scan 1 = %+v, want 1", upCVEs)
	}
	concUpperFP := upCVEs[0].Fingerprint
	// Resolve OpenSSL@1 cleanly (no suppression yet).
	upperVuln.Store(false)
	concOSV.ClearCache()
	concClock = concClock.Add(time.Minute)
	cs2 := covBaseFacts(concClock)
	cs2.Host.Hostname = "concurrent-sup-race-host"
	cs2.Host.Distro = "ubuntu"
	cs2.Host.DistroVersion = "24.04"
	cs2.Packages = cs1.Packages
	covIngest(t, concEnv, token14, cs2, concClock, false)
	if got := covGetFinding(t, concEnv, upCVEs[0].ID); got.Status != models.FindingStatusResolved {
		t.Fatalf("host14 OpenSSL clean status = %q, want resolved", got.Status)
	}
	// Start lowercase openssl@1 ingest blocked inside OSV, then suppress concUpperFP concurrently before releasing OSV.
	blockLower.Store(true)
	concClock = concClock.Add(time.Minute)
	cs3 := covBaseFacts(concClock)
	cs3.Host.Hostname = "concurrent-sup-race-host"
	cs3.Host.Distro = "ubuntu"
	cs3.Host.DistroVersion = "24.04"
	cs3.Packages = []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	ingestDone := make(chan error, 1)
	go func() {
		_, err := covIngestSyncErr(concEnv, token14, cs3, concClock)
		ingestDone <- err
	}()
	select {
	case <-blockStarted:
	case err := <-ingestDone:
		t.Fatalf("host14 ingest exited before blocking in OSV: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("host14 timed out waiting for OSV block")
	}
	if err := concEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-conc-upper", WorkspaceID: models.DefaultWorkspaceID, HostID: host14,
		Fingerprint: concUpperFP, Reason: "suppress resolved OpenSSL concurrently", CreatedAt: concClock,
	}); err != nil {
		t.Fatalf("concurrent UpsertSuppression: %v", err)
	}
	unlockBlock()
	select {
	case err := <-ingestDone:
		if err != nil {
			t.Fatalf("host14 concurrent ingest failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("host14 timed out waiting for concurrent ingest")
	}
	var gotLower *models.Finding
	for _, f := range covFindingsByRule(t, concEnv, host14, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			gotLower = &fc
		}
	}
	if gotLower == nil || gotLower.Fingerprint == concUpperFP {
		t.Fatalf("host14 concurrent suppression applied to lowercase openssl: %+v", covFindingsByRule(t, concEnv, host14, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionExpiryWithConcurrentPermanentSuppression(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// R69 #1 & R70 #3/#10/#11: Suppression A expiring during OSV + concurrent permanent suppression B must commit A open (verified before read-path expiry).
	var expBlock atomic.Bool
	var expReleaseMu sync.Mutex
	expStarted := make(chan struct{})
	expRelease := make(chan struct{})
	releaseExp := func() {
		expReleaseMu.Lock()
		ch := expRelease
		expRelease = nil
		expReleaseMu.Unlock()
		if ch != nil {
			close(ch)
		}
	}
	getExpRelease := func() chan struct{} {
		expReleaseMu.Lock()
		defer expReleaseMu.Unlock()
		return expRelease
	}
	expSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name == "pkg-a" && expBlock.CompareAndSwap(true, false) {
				close(expStarted)
				if ch := getExpRelease(); ch != nil {
					<-ch
				}
			}
			switch q.Package.Name {
			case "pkg-a":
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-EXP-A", "summary": "vuln a", "aliases": []string{"CVE-2026-7301"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			case "pkg-b":
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-EXP-B", "summary": "vuln b", "aliases": []string{"CVE-2026-7302"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			default:
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer expSrv.Close()
	defer releaseExp()
	expOSV := analyzer.NewOSVClient(expSrv.URL, expSrv.Client())
	expEnv := newEvidenceCoverageEnv(t, expOSV)
	host15, token15 := expEnv.enrollNamedHost("exp-retry-host")
	baseNow := time.Now().UTC()
	e1 := covBaseFacts(baseNow)
	e1.Host.Hostname = "exp-retry-host"
	e1.Host.Distro = "ubuntu"
	e1.Host.DistroVersion = "24.04"
	e1.Packages = []models.PackageInfo{
		{Name: "pkg-a", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "pkg-b", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, expEnv, token15, e1, baseNow, false)
	var fpA, fpB, idA, idB string
	for _, f := range covFindingsByRule(t, expEnv, host15, analyzer.RuleCVEPackage) {
		switch f.Evidence["package"] {
		case "pkg-a":
			fpA, idA = f.Fingerprint, f.ID
		case "pkg-b":
			fpB, idB = f.Fingerprint, f.ID
		}
	}
	if fpA == "" || fpB == "" {
		t.Fatalf("host15 missing initial findings: fpA=%q fpB=%q", fpA, fpB)
	}
	expAt := time.Now().UTC().Add(40 * time.Millisecond)
	if err := expEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-exp-a", WorkspaceID: models.DefaultWorkspaceID, HostID: host15,
		Fingerprint: fpA, Reason: "short-lived A", ExpiresAt: &expAt, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed expiring suppression A: %v", err)
	}
	expOSV.ClearCache()
	expBlock.Store(true)
	e2Now := time.Now().UTC()
	e2 := covBaseFacts(e2Now)
	e2.Host.Hostname = "exp-retry-host"
	e2.Host.Distro = "ubuntu"
	e2.Host.DistroVersion = "24.04"
	e2.Packages = e1.Packages
	type syncIngestRes struct {
		counts models.SeverityCounts
		err    error
	}
	expIngestDone := make(chan syncIngestRes, 1)
	go func() {
		counts, err := covIngestSyncErr(expEnv, token15, e2, e2Now)
		expIngestDone <- syncIngestRes{counts: counts, err: err}
	}()
	select {
	case <-expStarted:
	case res := <-expIngestDone:
		t.Fatalf("host15 sync ingest exited before blocking in OSV: %+v", res)
	case <-time.After(10 * time.Second):
		t.Fatal("host15 timed out waiting for sync OSV block")
	}
	covWaitPast(expAt.Add(5 * time.Millisecond))
	if err := expEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-perm-b", WorkspaceID: models.DefaultWorkspaceID, HostID: host15,
		Fingerprint: fpB, Reason: "permanent B", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("concurrent permanent suppression B: %v", err)
	}
	releaseExp()
	var syncRes syncIngestRes
	select {
	case syncRes = <-expIngestDone:
	case <-time.After(10 * time.Second):
		t.Fatal("host15 timed out waiting for sync ingest")
	}
	if syncRes.err != nil {
		t.Fatalf("host15 sync retry ingest failed: %v", syncRes.err)
	}
	// Verify committed finding_counts directly from commit transaction before read-path expiry runs.
	if syncRes.counts.High != 1 {
		t.Fatalf("host15 sync committed finding_counts.high = %d, want 1 (A committed open, B suppressed)", syncRes.counts.High)
	}
	if h, err := expEnv.store.GetHost(ctx, models.DefaultWorkspaceID, host15); err != nil || h.FindingCounts.High != 1 {
		t.Fatalf("host15 sync committed host FindingCounts = (%+v, %v), want High=1 before read-path expiry", h, err)
	}
	if gotA := covGetFinding(t, expEnv, idA); gotA.Status != models.FindingStatusOpen {
		t.Fatalf("host15 sync retry resurrected expired suppression A: status=%q", gotA.Status)
	}
	if gotB := covGetFinding(t, expEnv, idB); gotB.Status != models.FindingStatusSuppressed {
		t.Fatalf("host15 sync retry missed permanent suppression B: status=%q", gotB.Status)
	}

	// Same expiry + concurrent suppression scenario in ReevaluateWorkspace.
	if err := expEnv.store.DeleteSuppressionByFingerprint(ctx, models.DefaultWorkspaceID, fpB); err != nil {
		t.Fatalf("delete sup-perm-b: %v", err)
	}
	expAt2 := time.Now().UTC().Add(40 * time.Millisecond)
	if err := expEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-exp-a", WorkspaceID: models.DefaultWorkspaceID, HostID: host15,
		Fingerprint: fpA, Reason: "short-lived A reeval", ExpiresAt: &expAt2, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("re-seed expiring suppression A for reeval: %v", err)
	}
	expStarted = make(chan struct{})
	expReleaseMu.Lock()
	expRelease = make(chan struct{})
	expReleaseMu.Unlock()
	expOSV.ClearCache()
	expBlock.Store(true)
	reevalDone := make(chan error, 1)
	go func() {
		_, err := expEnv.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID)
		reevalDone <- err
	}()
	select {
	case <-expStarted:
	case err := <-reevalDone:
		t.Fatalf("host15 reeval exited before blocking in OSV: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("host15 timed out waiting for reeval OSV block")
	}
	covWaitPast(expAt2.Add(5 * time.Millisecond))
	if err := expEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-perm-b-reeval", WorkspaceID: models.DefaultWorkspaceID, HostID: host15,
		Fingerprint: fpB, Reason: "permanent B reeval", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("concurrent permanent suppression B (reeval): %v", err)
	}
	releaseExp()
	select {
	case err := <-reevalDone:
		if err != nil {
			t.Fatalf("ReevaluateWorkspace with expiring A + permanent B: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("host15 timed out waiting for reeval")
	}
	// GetHost reads committed host counts directly without running expireStaleSuppressions.
	if h, err := expEnv.store.GetHost(ctx, models.DefaultWorkspaceID, host15); err != nil || h.FindingCounts.High != 1 {
		t.Fatalf("host15 reeval committed host FindingCounts = (%+v, %v), want High=1 before read-path expiry", h, err)
	}
	if gotA := covGetFinding(t, expEnv, idA); gotA.Status != models.FindingStatusOpen {
		t.Fatalf("host15 reeval retry resurrected expired suppression A: status=%q", gotA.Status)
	}
	if gotB := covGetFinding(t, expEnv, idB); gotB.Status != models.FindingStatusSuppressed {
		t.Fatalf("host15 reeval retry missed permanent suppression B: status=%q", gotB.Status)
	}

}

func TestSuppressionCVEOnlyRiskAcceptanceReconcilesWithoutStateChanged(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &covClock{now: base}
	osv := &covOSV{vulns: map[string][]analyzer.Vulnerability{
		"OpenSSL@1.0": {{ID: "USN-2026-UPPER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7101"}, Fixed: "1.1"}},
		"openssl@1.0": {{ID: "USN-2026-LOWER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7102"}, Fixed: "1.1"}},
	}}
	env := newEvidenceCoverageEnv(t, osv, func(o *api.Options) {
		o.Now = clock.Now
	})
	ctx := context.Background()
	// R69 #3: CVE-only risk acceptance with empty coverage fingerprint must reconcile without ErrSuppressionStateChanged.
	osv.vulns["cve-only-pkg@1.0"] = []analyzer.Vulnerability{{ID: "CVE-2026-7310", Severity: models.SeverityHigh, Fixed: "1.1"}}
	host16, token16 := env.enrollNamedHost("cve-only-ra-host")
	clock.Advance(time.Minute)
	if _, err := env.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID:            "ra-cve-only-wild",
			WorkspaceID:   models.DefaultWorkspaceID,
			HostID:        host16,
			TargetType:    models.RiskAcceptanceTargetCVE,
			TargetValue:   "CVE-2026-7310",
			Owner:         "tester",
			ApproverID:    "approver",
			Status:        models.RiskAcceptanceStatusActive,
			Justification: "accepted by CVE only",
			VEXStatus:     "not_affected",
			ExpiresAt:     clock.Now().Add(24 * time.Hour),
			CreatedAt:     clock.Now(),
			UpdatedAt:     clock.Now(),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID:  models.DefaultWorkspaceID,
			AcceptanceID: "ra-cve-only-wild",
			HostID:       host16,
			CVEID:        "CVE-2026-7310",
		}},
		Now: clock.Now(),
	}); err != nil {
		t.Fatalf("CreateRiskAcceptanceAtomic CVE-only wildcard: %v", err)
	}
	cWild := covBaseFacts(clock.Now())
	cWild.Host.Hostname = "cve-only-ra-host"
	cWild.Host.Distro = "ubuntu"
	cWild.Host.DistroVersion = "24.04"
	cWild.Packages = []models.PackageInfo{{Name: "cve-only-pkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, env, token16, cWild, clock.Now(), false)
	wildCVEs := covFindingsByRule(t, env, host16, analyzer.RuleCVEPackage)
	if len(wildCVEs) != 1 || wildCVEs[0].Status != models.FindingStatusSuppressed {
		t.Fatalf("host16 CVE-only wildcard risk acceptance findings = %+v, want 1 suppressed", wildCVEs)
	}

}

func TestSuppressionBidirectionalParityDetectsMidOSVDeletion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// R72 #1: Bidirectional suppression parity must detect deletion of a resolved version-specific suppression mid-OSV.
	var delBlock atomic.Bool
	delStarted := make(chan struct{})
	delRelease := make(chan struct{})
	var delReleaseOnce sync.Once
	unlockDel := func() { delReleaseOnce.Do(func() { close(delRelease) }) }
	var delVuln atomic.Bool
	delVuln.Store(true)
	delSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Version string `json:"version"`
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "delpkg" && q.Version == "1.0" && delBlock.CompareAndSwap(true, false) {
				close(delStarted)
				<-delRelease
			}
			if q.Package.Name == "delpkg" && delVuln.Load() {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-DEL-" + q.Version, "summary": "del vuln", "aliases": []string{"CVE-2026-7350"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer delSrv.Close()
	defer unlockDel()
	delClock := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)
	delOSV := analyzer.NewOSVClient(delSrv.URL, delSrv.Client())
	delEnv := newEvidenceCoverageEnv(t, delOSV, func(o *api.Options) { o.Now = func() time.Time { return delClock } })
	host17, token17 := delEnv.enrollNamedHost("del-parity-host")
	d1 := covBaseFacts(delClock)
	d1.Host.Hostname = "del-parity-host"
	d1.Host.Distro = "ubuntu"
	d1.Host.DistroVersion = "24.04"
	d1.Packages = []models.PackageInfo{
		{Name: "delpkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "delpkg", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	covIngest(t, delEnv, token17, d1, delClock, false)
	var fpV1, fpV2 string
	for _, f := range covFindingsByRule(t, delEnv, host17, analyzer.RuleCVEPackage) {
		switch f.Evidence["version"] {
		case "1.0":
			fpV1 = f.Fingerprint
		case "2.0":
			fpV2 = f.Fingerprint
		}
	}
	if fpV1 == "" || fpV2 == "" || fpV1 == fpV2 {
		t.Fatalf("host17 missing distinct v1/v2 FPs: v1=%q v2=%q", fpV1, fpV2)
	}
	if err := delEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-del-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: host17, Fingerprint: fpV1, Reason: "v1", CreatedAt: delClock,
	}); err != nil {
		t.Fatalf("suppress v1: %v", err)
	}
	if err := delEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-del-v2", WorkspaceID: models.DefaultWorkspaceID, HostID: host17, Fingerprint: fpV2, Reason: "v2", CreatedAt: delClock,
	}); err != nil {
		t.Fatalf("suppress v2: %v", err)
	}
	// Resolve both cleanly while both suppressions are active.
	delVuln.Store(false)
	delOSV.ClearCache()
	delClock = delClock.Add(time.Minute)
	d2 := covBaseFacts(delClock)
	d2.Host.Hostname = "del-parity-host"
	d2.Host.Distro = "ubuntu"
	d2.Host.DistroVersion = "24.04"
	d2.Packages = d1.Packages
	covIngest(t, delEnv, token17, d2, delClock, false)
	// Return sole delpkg@1.0; delete v1's suppression mid-OSV while v2's suppression remains active.
	delVuln.Store(true)
	delOSV.ClearCache()
	delBlock.Store(true)
	delClock = delClock.Add(time.Minute)
	d3 := covBaseFacts(delClock)
	d3.Host.Hostname = "del-parity-host"
	d3.Host.Distro = "ubuntu"
	d3.Host.DistroVersion = "24.04"
	d3.Packages = []models.PackageInfo{{Name: "delpkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	delDone := make(chan error, 1)
	go func() {
		_, err := covIngestSyncErr(delEnv, token17, d3, delClock)
		delDone <- err
	}()
	select {
	case <-delStarted:
	case err := <-delDone:
		t.Fatalf("host17 ingest exited before OSV block: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("host17 timed out waiting for OSV block")
	}
	if err := delEnv.store.DeleteSuppressionByFingerprint(ctx, models.DefaultWorkspaceID, fpV1); err != nil {
		t.Fatalf("delete v1 suppression mid-OSV: %v", err)
	}
	unlockDel()
	select {
	case err := <-delDone:
		if err != nil {
			t.Fatalf("host17 ingest after mid-OSV suppression deletion failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("host17 timed out waiting for ingest completion")
	}
	var openV1 *models.Finding
	for _, f := range covFindingsByRule(t, delEnv, host17, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen {
			fc := f
			openV1 = &fc
		}
	}
	if openV1 == nil || openV1.Fingerprint == fpV1 || openV1.Fingerprint == fpV2 {
		t.Fatalf("host17 returning v1 after mid-OSV suppression deletion = %+v (want fresh FP != stale fpV1=%s and != fpV2=%s)", openV1, fpV1, fpV2)
	}

	// R78 #5: Suppression expiring during SQLite writer wait must return ErrSuppressionStateChanged instead of committing stale suppressed status.
	writerNow := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)
	supExpAt := writerNow.Add(50 * time.Millisecond)
	hWriter, err := delEnv.store.GetHost(ctx, models.DefaultWorkspaceID, host17)
	if err != nil {
		t.Fatalf("GetHost writer-wait: %v", err)
	}
	writerFP := openV1.Fingerprint
	if err := delEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-writer-exp", WorkspaceID: models.DefaultWorkspaceID, HostID: host17,
		Fingerprint: writerFP, Reason: "writer wait expiry test", ExpiresAt: &supExpAt, CreatedAt: writerNow,
	}); err != nil {
		t.Fatalf("UpsertSuppression writer-wait: %v", err)
	}
	if _, _, err := delEnv.store.CommitHostAnalysisWithOrigin(ctx, models.DefaultWorkspaceID, host17, hWriter.Revision, models.OriginAdvisory, "", []models.Finding{*openV1}, nil, writerNow, store.CommitAnalysisOptions{
		KnownActiveSuppressionFPs: map[string]struct{}{writerFP: {}},
		EnforceSuppressionParity:  true,
		Now:                       func() time.Time { return supExpAt.Add(time.Second) },
	}); !errors.Is(err, store.ErrSuppressionStateChanged) {
		t.Fatalf("CommitHostAnalysisWithOrigin after writer-wait expiry err = %v, want ErrSuppressionStateChanged", err)
	}

}

func TestSuppressionDirectOfflineBundlePreservesSplitKernelReintroductions(t *testing.T) {
	t.Parallel()
	// R78 #8: Direct OfflineBundle passed through Options.OSVQuerier must preserve kernel split-source reintroductions through trackedOSVQuerier.
	kNow := time.Date(2026, 12, 29, 17, 5, 0, 0, time.UTC)
	splitKernRaw, err := json.Marshal(analyzer.OfflineBundle{
		GeneratedAt: kNow,
		Advisories: []models.TriageAdvisory{{
			ID: "DSA-R78-DIRECT-BUNDLE", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7808"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.121-1"},
				{Name: "linux", Ecosystem: "Debian:12", Introduced: "6.1.122-1"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("marshal split kernel bundle: %v", err)
	}
	splitKernBundle, err := analyzer.ParseOfflineBundle(splitKernRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle split kernel: %v", err)
	}
	kbEnv := newEvidenceCoverageEnv(t, splitKernBundle, func(o *api.Options) { o.Now = func() time.Time { return kNow } })
	kbHostID, kbToken := kbEnv.enrollNamedHost("r78-direct-bundle-kern")
	kbFacts := covBaseFacts(kNow)
	kbFacts.Host.Hostname = "r78-direct-bundle-kern"
	kbFacts.Packages = []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.123-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	}
	covIngest(t, kbEnv, kbToken, kbFacts, kNow, false)
	var kbKernelFinding *models.Finding
	for _, f := range covFindingsByRule(t, kbEnv, kbHostID, analyzer.RuleCVEPackage) {
		if f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			fc := f
			kbKernelFinding = &fc
			break
		}
	}
	if kbKernelFinding == nil {
		t.Fatal("expected running kernel CVE finding via direct OfflineBundle OSVQuerier")
	}
	if kbKernelFinding.RemediationCmd == "sudo reboot" {
		t.Fatalf("direct OfflineBundle wrapped by trackedOSVQuerier falsely recommended sudo reboot: %+v", kbKernelFinding)
	}
	if _, hasFixes := kbKernelFinding.Evidence["advisory_fixes"]; hasFixes {
		t.Fatalf("direct OfflineBundle wrapped by trackedOSVQuerier falsely emitted advisory_fixes: %+v", kbKernelFinding.Evidence)
	}
	if nonMono, _ := kbKernelFinding.Evidence["fix_non_monotonic"].(bool); !nonMono {
		t.Fatalf("direct OfflineBundle wrapped by trackedOSVQuerier missing fix_non_monotonic=true: %+v", kbKernelFinding.Evidence)
	}

}

func TestSuppressionStaleIngestDoesNotResolveNewerReevaluationCVE(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// R80 #1: Stale ingest blocked in OSV must not resolve a newer CVE committed by ReevaluateWorkspace on the same snapshot.
	var r80BlockIngest atomic.Bool
	var r80ServeCVE atomic.Bool
	r80Started := make(chan struct{})
	r80Release := make(chan struct{})
	var r80ReleaseOnce sync.Once
	unlockR80 := func() { r80ReleaseOnce.Do(func() { close(r80Release) }) }
	r80Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name == "r80pkg" && r80BlockIngest.CompareAndSwap(true, false) {
				close(r80Started)
				<-r80Release
				results[i] = map[string]any{"vulns": []any{}}
				continue
			}
			if q.Package.Name == "r80pkg" && r80ServeCVE.Load() {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-R80-RACE", "summary": "r80 race cve", "aliases": []string{"CVE-2026-8001"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
				continue
			}
			results[i] = map[string]any{"vulns": []any{}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r80Srv.Close()
	defer unlockR80()
	r80OSV := analyzer.NewOSVClient(r80Srv.URL, r80Srv.Client())
	r80Env := newEvidenceCoverageEnv(t, r80OSV, func(o *api.Options) {
		o.OSVClient = r80OSV
	})
	r80HostID, r80Token := r80Env.enrollNamedHost("r80-stale-ingest-host")
	r80Now := time.Now().UTC()
	r80BlockIngest.Store(true)
	r80Facts := covBaseFacts(r80Now)
	r80Facts.Host.Hostname = "r80-stale-ingest-host"
	r80Facts.Host.Distro = "ubuntu"
	r80Facts.Host.DistroVersion = "24.04"
	r80Facts.Packages = []models.PackageInfo{{Name: "r80pkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	r80IngestErr := make(chan error, 1)
	go func() {
		_, err := covIngestSyncErr(r80Env, r80Token, r80Facts, r80Now)
		r80IngestErr <- err
	}()
	select {
	case <-r80Started:
	case err := <-r80IngestErr:
		t.Fatalf("r80 ingest exited before OSV block: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("r80 timed out waiting for ingest OSV block")
	}
	r80ServeCVE.Store(true)
	if _, err := r80Env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("r80 ReevaluateWorkspace: %v", err)
	}
	var preUnlockID string
	for _, f := range covFindingsByRule(t, r80Env, r80HostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-8001") {
			preUnlockID = f.ID
		}
	}
	if preUnlockID == "" {
		t.Fatalf("r80 ReevaluateWorkspace did not commit open CVE-2026-8001: %+v", covFindingsByRule(t, r80Env, r80HostID, analyzer.RuleCVEPackage))
	}
	unlockR80()
	select {
	case err := <-r80IngestErr:
		if err != nil {
			t.Fatalf("r80 stale ingest after reeval failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("r80 timed out waiting for stale ingest")
	}
	if got := covGetFinding(t, r80Env, preUnlockID); got.Status != models.FindingStatusOpen {
		t.Fatalf("r80 stale ingest resolved newer CVE-2026-8001: status=%q", got.Status)
	}

}

func TestSuppressionPreCommitExpiryGenerationGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// R81 #1: Pre-commit suppression expiry reconciliation must detect a changed generation and force full reanalysis instead of committing a stale clean OSV response.
	var r81BlockIngest atomic.Bool
	var r81ServeCVE atomic.Bool
	r81Started := make(chan struct{})
	r81Release := make(chan struct{})
	var r81ReleaseOnce sync.Once
	unlockR81 := func() { r81ReleaseOnce.Do(func() { close(r81Release) }) }
	r81Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name == "r81pkg" && r81BlockIngest.CompareAndSwap(true, false) {
				close(r81Started)
				<-r81Release
				results[i] = map[string]any{"vulns": []any{}}
				continue
			}
			if q.Package.Name == "r81pkg" && r81ServeCVE.Load() {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "USN-R81-RACE", "summary": "r81 race cve", "aliases": []string{"CVE-2026-8101"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
				continue
			}
			results[i] = map[string]any{"vulns": []any{}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r81Srv.Close()
	defer unlockR81()
	r81Clock := &covClock{now: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)}
	r81OSV := analyzer.NewOSVClient(r81Srv.URL, r81Srv.Client())
	r81Env := newEvidenceCoverageEnv(t, r81OSV, func(o *api.Options) {
		o.OSVClient = r81OSV
		o.Now = r81Clock.Now
	})
	r81HostID, r81Token := r81Env.enrollNamedHost("r81-exp-gen-race-host")
	r81ExpAt := r81Clock.Now().Add(time.Minute)
	if err := r81Env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-r81-unrelated", WorkspaceID: models.DefaultWorkspaceID, HostID: r81HostID,
		Fingerprint: "fp-unrelated-r81", Reason: "unrelated expiring suppression", ExpiresAt: &r81ExpAt, CreatedAt: r81Clock.Now(),
	}); err != nil {
		t.Fatalf("seed r81 expiring suppression: %v", err)
	}
	r81BlockIngest.Store(true)
	r81Now := r81Clock.Now()
	r81Facts := covBaseFacts(r81Now)
	r81Facts.Host.Hostname = "r81-exp-gen-race-host"
	r81Facts.Host.Distro = "ubuntu"
	r81Facts.Host.DistroVersion = "24.04"
	r81Facts.Packages = []models.PackageInfo{{Name: "r81pkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	r81IngestErr := make(chan error, 1)
	go func() {
		_, err := covIngestSyncErr(r81Env, r81Token, r81Facts, r81Now)
		r81IngestErr <- err
	}()
	select {
	case <-r81Started:
	case err := <-r81IngestErr:
		t.Fatalf("r81 ingest exited before OSV block: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("r81 timed out waiting for ingest OSV block")
	}
	r81ServeCVE.Store(true)
	if _, err := r81Env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("r81 ReevaluateWorkspace: %v", err)
	}
	var r81PreID string
	for _, f := range covFindingsByRule(t, r81Env, r81HostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-8101") {
			r81PreID = f.ID
		}
	}
	if r81PreID == "" {
		t.Fatalf("r81 ReevaluateWorkspace did not commit open CVE-2026-8101: %+v", covFindingsByRule(t, r81Env, r81HostID, analyzer.RuleCVEPackage))
	}
	r81Clock.Advance(2 * time.Minute)
	unlockR81()
	select {
	case err := <-r81IngestErr:
		if err != nil {
			t.Fatalf("r81 ingest failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("r81 timed out waiting for ingest")
	}
	if got := covGetFinding(t, r81Env, r81PreID); got.Status != models.FindingStatusOpen {
		t.Fatalf("r81 expiry reconciliation defeated generation guard and resolved CVE-2026-8101: status=%q", got.Status)
	}

}

func TestSuppressionGenerationTriggeredReanalysisRecordsAdvisoryFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// R82 #3: Failed OSV lookup during generation-triggered reanalysis in ReevaluateWorkspace must record advisory failure instead of reporting fresh health.
	r82ReevalStarted := make(chan struct{})
	r82ReevalRelease := make(chan struct{})
	var r82ReevalOnce sync.Once
	unlockR82Reeval := func() { r82ReevalOnce.Do(func() { close(r82ReevalRelease) }) }
	defer unlockR82Reeval()
	var r82Stage atomic.Int32
	r82HealthQuerier := &r82RetryFailQuerier{
		onQuery: func() (map[string][]analyzer.Vulnerability, analyzer.OSVBatchReport, error) {
			switch r82Stage.Add(1) {
			case 1:
				// Initial ingest succeeds cleanly.
				return map[string][]analyzer.Vulnerability{}, analyzer.OSVBatchReport{OSVEvaluated: true}, nil
			case 2:
				// Initial ReevaluateWorkspace analysis blocks so test can bump case_generation, then succeeds cleanly.
				close(r82ReevalStarted)
				<-r82ReevalRelease
				return map[string][]analyzer.Vulnerability{}, analyzer.OSVBatchReport{OSVEvaluated: true}, nil
			default:
				// Generation-triggered reanalysis fails OSV.
				return nil, analyzer.OSVBatchReport{OSVErr: errors.New("osv retry failed")}, errors.New("osv retry failed")
			}
		},
	}
	r82HealthEnv := newEvidenceCoverageEnv(t, r82HealthQuerier)
	r82HealthHost, r82HealthToken := r82HealthEnv.enrollNamedHost("r82-reeval-health-host")
	r82HealthNow := time.Now().UTC()
	r82HealthFacts := covBaseFacts(r82HealthNow)
	r82HealthFacts.Host.Hostname = "r82-reeval-health-host"
	r82HealthFacts.Host.Distro = "ubuntu"
	r82HealthFacts.Host.DistroVersion = "24.04"
	r82HealthFacts.Packages = []models.PackageInfo{{Name: "r82healthpkg", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, r82HealthEnv, r82HealthToken, r82HealthFacts, r82HealthNow, false)
	r82ReevalErr := make(chan error, 1)
	go func() {
		_, err := r82HealthEnv.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID)
		r82ReevalErr <- err
	}()
	select {
	case <-r82ReevalStarted:
	case err := <-r82ReevalErr:
		t.Fatalf("r82 reeval exited before blocking: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("r82 timed out waiting for reeval initial analysis block")
	}
	if _, err := r82HealthEnv.store.SetHostTags(ctx, models.DefaultWorkspaceID, r82HealthHost, map[string]string{"env": "prod"}, time.Now().UTC()); err != nil {
		t.Fatalf("r82 SetHostTags: %v", err)
	}
	unlockR82Reeval()
	select {
	case err := <-r82ReevalErr:
		if err != nil {
			t.Fatalf("r82 ReevaluateWorkspace failed unexpectedly: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("r82 timed out waiting for reeval")
	}
	if gotCalls := r82Stage.Load(); gotCalls < 3 {
		t.Fatalf("R82 #3 expected generation-triggered reanalysis retry (>=3 calls), got %d", gotCalls)
	}
	r82HealthSnap := r82HealthEnv.srv.AdvisoryHealth()
	if r82HealthSnap.Status != models.AdvisoryStatusDegraded || r82HealthSnap.LastError == "" {
		t.Fatalf("R82 #3 advisory health reported %+v after failed generation-triggered reanalysis, want degraded with LastError", r82HealthSnap)
	}

}

func TestSuppressionFailedRefreshPreservesKernelCVEWithoutRebootGuidance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// R83 #3: Failed refresh + empty ordinary lookup must preserve carried kernel CVE (requiring 6.1.130-1) AND keep kernel-reboot-required neutral without sudo reboot.
	var r83Mode atomic.Int32 // 0=ingest CVE requiring 6.1.130-1, 1=500 refresh failure, 2=empty ordinary lookup
	var r83RefreshHits atomic.Int32
	r83Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mode := r83Mode.Load()
		if mode == 1 {
			r83RefreshHits.Add(1)
			r83Mode.Store(2)
			http.Error(w, "refresh outage", http.StatusInternalServerError)
			return
		}
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if mode == 0 && q.Package.Name == "linux-image-6.1.0-27-amd64" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R83-130", "summary": "needs 6.1.130-1", "aliases": []string{"CVE-2026-8303"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.130-1"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r83Srv.Close()
	r83OSV := analyzer.NewOSVClient(r83Srv.URL, r83Srv.Client())
	r83Env := newEvidenceCoverageEnv(t, r83OSV, func(o *api.Options) { o.OSVClient = r83OSV })
	r83HostID, r83Token := r83Env.enrollNamedHost("r83-reboot-refresh-host")
	r83Now := time.Now().UTC()
	r83Facts := covBaseFacts(r83Now)
	r83Facts.Host.Hostname = "r83-reboot-refresh-host"
	r83Facts.Host.Distro = "debian"
	r83Facts.Host.DistroVersion = "12"
	r83Facts.Host.Arch = "amd64"
	r83Facts.Host.Kernel = "6.1.0-27-amd64"
	r83Facts.Host.KernelVersion = "6.1.0-27-amd64"
	r83Facts.Host.KernelBuild = "6.1.119-1"
	r83Facts.Packages = []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	}
	covIngest(t, r83Env, r83Token, r83Facts, r83Now, false)
	r83Mode.Store(1)
	if _, err := r83Env.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("r83 ReevaluateWorkspace: %v", err)
	}
	if r83RefreshHits.Load() == 0 {
		t.Fatalf("R83 #3 refresh HTTP 500 path never executed")
	}
	var r83FoundCVE bool
	for _, f := range covFindingsByRule(t, r83Env, r83HostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-8303") {
			r83FoundCVE = true
		}
	}
	if !r83FoundCVE {
		t.Fatalf("R83 #3 failed refresh dropped CVE-2026-8303: %+v", covFindingsByRule(t, r83Env, r83HostID, analyzer.RuleCVEPackage))
	}
	rebootsR83 := covFindingsByRule(t, r83Env, r83HostID, analyzer.RuleKernelRebootRequired)
	if len(rebootsR83) != 1 || rebootsR83[0].RemediationCmd != "" || strings.Contains(strings.ToLower(rebootsR83[0].Title), "patched") {
		t.Fatalf("R83 #3 failed refresh persisted patched/sudo reboot guidance: %+v", rebootsR83)
	}

}

func TestSuppressionR90DoesNotTransferAcrossEcosystems(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// R90 #6: Suppressing Debian:12 toxic nginx finding, resolving on clean scan, then replacing with Ubuntu:22.04 nginx must not inherit suppression.
	r90Now := time.Now().UTC()
	r90Bundle := &analyzer.OfflineBundle{
		GeneratedAt: r90Now,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R90-TOX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9000"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
			{ID: "USN-R90-TOX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9001"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Ubuntu:22.04", Introduced: "0", Fixed: "2.0"}}},
		},
	}
	r90OSV := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	r90OSV.SetOfflineBundle(r90Bundle, true)
	r90Env := newEvidenceCoverageEnv(t, r90OSV)
	r90HostID, r90Token := r90Env.enrollNamedHost("r90-toxic-eco-host")
	makeR90ToxFacts := func(ts time.Time, distro, dver, eco string, includeNginx bool) models.SnapshotFacts {
		f := covBaseFacts(ts)
		f.Host.Hostname = "r90-toxic-eco-host"
		f.Host.Distro = distro
		f.Host.DistroVersion = dver
		f.Host.Arch = "amd64"
		f.Firewall = models.FirewallPosture{Active: false}
		if includeNginx {
			f.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: eco, Manager: "dpkg"}}
			f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: 100, Public: true}}
			f.Processes = []models.ProcessInfo{{PID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx"}}
		} else {
			f.Packages = []models.PackageInfo{{Name: "cleanpkg", Version: "1.0", Arch: "amd64", Ecosystem: eco, Manager: "dpkg"}}
		}
		return f
	}
	covIngest(t, r90Env, r90Token, makeR90ToxFacts(r90Now, "debian", "12", "Debian:12", true), r90Now, false)
	debTox := covFindingsByRule(t, r90Env, r90HostID, analyzer.RuleToxicPublicService)
	if len(debTox) != 1 {
		t.Fatalf("R90 #6 initial Debian toxic findings = %+v, want 1", debTox)
	}
	if err := r90Env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-r90-tox-api", WorkspaceID: models.DefaultWorkspaceID, HostID: r90HostID,
		Fingerprint: debTox[0].Fingerprint, Reason: "accepted debian risk", CreatedAt: r90Now,
	}); err != nil {
		t.Fatalf("R90 #6 UpsertSuppression: %v", err)
	}
	// Resolve Debian toxic finding on clean scan, then report Ubuntu:22.04 nginx@1.0.
	covIngest(t, r90Env, r90Token, makeR90ToxFacts(r90Now.Add(time.Minute), "debian", "12", "Debian:12", false), r90Now.Add(time.Minute), false)
	covIngest(t, r90Env, r90Token, makeR90ToxFacts(r90Now.Add(2*time.Minute), "ubuntu", "22.04", "Ubuntu:22.04", true), r90Now.Add(2*time.Minute), false)
	var ubuOpenTox int
	for _, f := range covFindingsByRule(t, r90Env, r90HostID, analyzer.RuleToxicPublicService) {
		if f.Status == models.FindingStatusResolved {
			continue
		}
		if f.Fingerprint == debTox[0].Fingerprint || f.Status == models.FindingStatusSuppressed {
			t.Fatalf("R90 #6 Ubuntu toxic finding inherited resolved Debian suppression: %+v", f)
		}
		ubuOpenTox++
	}
	if ubuOpenTox != 1 {
		t.Fatalf("R90 #6 expected 1 open rekeyed Ubuntu toxic finding, got %d", ubuOpenTox)
	}

}

func TestSuppressionR91EqualSeverityPaginatedKEVPositivePersists(t *testing.T) {
	t.Parallel()
	// R91 #5: Equal-severity paginated KEV positive from static triage must persist during reconciliation.
	var r91KevScan atomic.Int32
	r91KevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name != "widget" {
				results[i] = map[string]any{"vulns": []any{}}
				continue
			}
			if r91KevScan.Load() == 0 {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R91-9120", "summary": "high non-kev", "aliases": []string{"CVE-2026-9120"},
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			} else {
				results[i] = map[string]any{
					"next_page_token": "page-2",
					"vulns": []map[string]any{{
						"id": "DSA-R91-9121", "summary": "high kev", "aliases": []string{"CVE-2026-9121"},
						"database_specific": map[string]any{"severity": "HIGH"},
					}},
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r91KevSrv.Close()
	r91KevOSV := analyzer.NewOSVClient(r91KevSrv.URL, r91KevSrv.Client())
	r91KevEnv := newEvidenceCoverageEnv(t, r91KevOSV, func(o *api.Options) {
		o.OSVClient = r91KevOSV
		o.Triage = analyzer.NewTriageEngine(analyzer.TriageOptions{
			OfflineOnly: true,
			StaticAdvisories: map[string]models.TriageAdvisory{
				"CVE-2026-9120": {ID: "CVE-2026-9120", KEV: true},
				"CVE-2026-9121": {ID: "CVE-2026-9121", KEV: true},
			},
		})
	})
	r91KevHostID, r91KevToken := r91KevEnv.enrollNamedHost("r91-kev-paginated-host")
	r91Now := time.Now().UTC()
	r91KevFacts := covBaseFacts(r91Now)
	r91KevFacts.Host.Hostname = "r91-kev-paginated-host"
	r91KevFacts.Host.Distro = "debian"
	r91KevFacts.Host.DistroVersion = "12"
	r91KevFacts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, r91KevEnv, r91KevToken, r91KevFacts, r91Now, false)
	r91KevScan.Store(1)
	r91KevOSV.ClearCache()
	covIngest(t, r91KevEnv, r91KevToken, r91KevFacts, r91Now.Add(time.Minute), false)
	var r91SawKEV bool
	for _, f := range covFindingsByRule(t, r91KevEnv, r91KevHostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-9121") && (f.KEV || f.Evidence["kev"] == true) {
			r91SawKEV = true
		}
	}
	if !r91SawKEV {
		t.Fatalf("R91 #5 equal-severity paginated KEV positive lost: %+v", covFindingsByRule(t, r91KevEnv, r91KevHostID, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionR91EmptyVersionIngestPreservesOpenFinding(t *testing.T) {
	t.Parallel()
	r91Now := time.Now().UTC()
	// R91 #6: Ingesting empty-version widget after Debian widget@1.0 must preserve the open finding instead of resolving it.
	r91EmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name == "widget" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R91-6-API", "summary": "version-dependent", "aliases": []string{"CVE-2026-9106"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r91EmptySrv.Close()
	r91EmptyOSV := analyzer.NewOSVClient(r91EmptySrv.URL, r91EmptySrv.Client())
	r91EmptyEnv := newEvidenceCoverageEnv(t, r91EmptyOSV, func(o *api.Options) { o.OSVClient = r91EmptyOSV })
	r91EmptyHostID, r91EmptyToken := r91EmptyEnv.enrollNamedHost("r91-empty-ver-host")
	r91EmptyF1 := covBaseFacts(r91Now)
	r91EmptyF1.Host.Hostname = "r91-empty-ver-host"
	r91EmptyF1.Host.Distro = "debian"
	r91EmptyF1.Host.DistroVersion = "12"
	r91EmptyF1.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, r91EmptyEnv, r91EmptyToken, r91EmptyF1, r91Now, false)
	r91EmptyF2 := covBaseFacts(r91Now.Add(time.Minute))
	r91EmptyF2.Host.Hostname = "r91-empty-ver-host"
	r91EmptyF2.Host.Distro = "debian"
	r91EmptyF2.Host.DistroVersion = "12"
	r91EmptyF2.Packages = []models.PackageInfo{{Name: "widget", Version: "", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, r91EmptyEnv, r91EmptyToken, r91EmptyF2, r91Now.Add(time.Minute), false)
	var r91EmptyOpen bool
	for _, f := range covFindingsByRule(t, r91EmptyEnv, r91EmptyHostID, analyzer.RuleCVEPackage) {
		if f.Status == models.FindingStatusOpen && slices.Contains(f.CVEIDs, "CVE-2026-9106") {
			r91EmptyOpen = true
		}
	}
	if !r91EmptyOpen {
		t.Fatalf("R91 #6 empty-version ingest falsely resolved widget@1.0 finding: %+v", covFindingsByRule(t, r91EmptyEnv, r91EmptyHostID, analyzer.RuleCVEPackage))
	}

}

func TestSuppressionR91CaseVariantToxicSuppressionDoesNotTransfer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r91Now := time.Now().UTC()
	// R91 #9: Replacing active suppressed Nginx@1.0-1 toxic finding directly with nginx@1.0-1 on Red Hat:9 must persist open rekeyed toxic finding.
	r91CaseBundle := &analyzer.OfflineBundle{
		GeneratedAt: r91Now,
		Advisories: []models.TriageAdvisory{
			{ID: "RHSA-R91-9U", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9109"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Nginx", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
			{ID: "RHSA-R91-9L", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9109"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
		},
	}
	r91CaseOSV := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	r91CaseOSV.SetOfflineBundle(r91CaseBundle, true)
	r91CaseEnv := newEvidenceCoverageEnv(t, r91CaseOSV, func(o *api.Options) { o.OSVClient = r91CaseOSV })
	r91CaseHostID, r91CaseToken := r91CaseEnv.enrollNamedHost("r91-case-tox-host")
	makeR91CaseFacts := func(ts time.Time, pkgName string) models.SnapshotFacts {
		f := covBaseFacts(ts)
		f.Host.Hostname = "r91-case-tox-host"
		f.Host.Distro = "rhel"
		f.Host.DistroVersion = "9"
		f.Host.Arch = "x86_64"
		f.Firewall = models.FirewallPosture{Active: false}
		f.Packages = []models.PackageInfo{{Name: pkgName, Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
		f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: 100, Public: true}}
		f.Processes = []models.ProcessInfo{{PID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx"}}
		return f
	}
	covIngest(t, r91CaseEnv, r91CaseToken, makeR91CaseFacts(r91Now, "Nginx"), r91Now, false)
	upperTox := covFindingsByRule(t, r91CaseEnv, r91CaseHostID, analyzer.RuleToxicPublicService)
	if len(upperTox) != 1 {
		t.Fatalf("R91 #9 initial Nginx toxic findings = %+v, want 1", upperTox)
	}
	if err := r91CaseEnv.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-r91-9-api", WorkspaceID: models.DefaultWorkspaceID, HostID: r91CaseHostID,
		Fingerprint: upperTox[0].Fingerprint, Reason: "accepted Nginx risk", CreatedAt: r91Now,
	}); err != nil {
		t.Fatalf("R91 #9 UpsertSuppression: %v", err)
	}
	covIngest(t, r91CaseEnv, r91CaseToken, makeR91CaseFacts(r91Now.Add(time.Minute), "nginx"), r91Now.Add(time.Minute), false)
	var r91LowerOpenTox int
	for _, f := range covFindingsByRule(t, r91CaseEnv, r91CaseHostID, analyzer.RuleToxicPublicService) {
		if f.Status == models.FindingStatusResolved {
			continue
		}
		if f.Fingerprint == upperTox[0].Fingerprint || f.Status == models.FindingStatusSuppressed {
			t.Fatalf("R91 #9 lowercase nginx toxic finding inherited active Nginx suppression: %+v", f)
		}
		r91LowerOpenTox++
	}
	if r91LowerOpenTox != 1 {
		t.Fatalf("R91 #9 expected 1 open rekeyed lowercase nginx toxic finding, got %d", r91LowerOpenTox)
	}

}

func TestSuppressionR92LegacySnapshotsAndSchema0ReportsNeverResolve(t *testing.T) {
	t.Parallel()
	r91Now := time.Now().UTC()
	// R92 #1: Consecutive schema-0 legacy snapshots after an authoritative OpenSSL@1.0 ingest must never resolve the open finding.
	r92LegBundle := &analyzer.OfflineBundle{GeneratedAt: r91Now, Advisories: []models.TriageAdvisory{{
		ID: "USN-R92-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9201"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "OpenSSL", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
	}}}
	r92LegOSV := analyzer.NewOSVClient("http://127.0.0.1:1", nil)
	r92LegOSV.SetOfflineBundle(r92LegBundle, true)
	r92LegEnv := newEvidenceCoverageEnv(t, r92LegOSV, func(o *api.Options) { o.OSVClient = r92LegOSV })
	r92LegHostID, r92LegToken := r92LegEnv.enrollNamedHost("r92-legacy-downgrade-host")
	r92LegAuth := covBaseFacts(r91Now)
	r92LegAuth.Host.Hostname = "r92-legacy-downgrade-host"
	r92LegAuth.Host.Distro = "ubuntu"
	r92LegAuth.Host.DistroVersion = "24.04"
	r92LegAuth.Packages = []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	covIngest(t, r92LegEnv, r92LegToken, r92LegAuth, r91Now, false)
	r92LegInit := covFindingsByRule(t, r92LegEnv, r92LegHostID, analyzer.RuleCVEPackage)
	if len(r92LegInit) != 1 || r92LegInit[0].Status != models.FindingStatusOpen {
		t.Fatalf("R92 #1 initial authoritative OpenSSL findings = %+v, want 1 open", r92LegInit)
	}
	for step := 1; step <= 2; step++ {
		legFacts := models.SnapshotFacts{
			Host: models.HostMetadata{
				Hostname: "r92-legacy-downgrade-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04",
				Arch: "amd64", AgentVersion: "0.21.5",
			},
		}
		covIngest(t, r92LegEnv, r92LegToken, legFacts, r91Now.Add(time.Duration(step)*time.Minute), false)
		got := covGetFinding(t, r92LegEnv, r92LegInit[0].ID)
		if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("R92 #1 legacy snapshot #%d falsely resolved OpenSSL finding: %+v", step, got)
		}
	}

	// R93 #1: Schema-0 packages report marked complete with Authoritative=false, 24h-old CollectedAt, or nonempty Error must never resolve findings.
	for _, tc := range []struct {
		name string
		rep  models.CollectorReport
	}{
		{"non_authoritative", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: false}},
		{"stale_24h", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r91Now.Add(-24 * time.Hour)}},
		{"nonempty_error", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, Error: "dpkg query failed"}},
	} {
		r93Env1 := newEvidenceCoverageEnv(t, r92LegOSV, func(o *api.Options) { o.OSVClient = r92LegOSV })
		h1, tok1 := r93Env1.enrollNamedHost("r93-1-" + tc.name)
		f1 := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r93-1-" + tc.name, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		}
		covIngest(t, r93Env1, tok1, f1, r91Now, false)
		init1 := covFindingsByRule(t, r93Env1, h1, analyzer.RuleCVEPackage)
		if len(init1) != 1 || init1[0].Status != models.FindingStatusOpen {
			t.Fatalf("R93 #1 %s initial = %+v, want 1 open", tc.name, init1)
		}
		f2 := models.SnapshotFacts{
			Host:             f1.Host,
			CollectorReports: map[string]models.CollectorReport{"packages": tc.rep},
		}
		covIngest(t, r93Env1, tok1, f2, r91Now.Add(time.Minute), false)
		got := covGetFinding(t, r93Env1, init1[0].ID)
		if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("R93 #1 %s schema-0 report falsely resolved finding: %+v", tc.name, got)
		}
	}

}

func TestSuppressionR93IncompleteCollectorReportsPreserveFindings(t *testing.T) {
	t.Parallel()
	r90Now := time.Now().UTC()
	r90OSV := newR90OfflineOSV(r90Now)
	// R93 #2: Complete authoritative ports report with PortsCompleteFamilies=false or omitted must preserve exp-public-port and toxic-public-service-cve.
	r93False := false
	for _, tc := range []struct {
		name string
		pf   *bool
	}{
		{"false", &r93False},
		{"omitted", nil},
	} {
		r93Env2 := newEvidenceCoverageEnv(t, r90OSV)
		h2, tok2 := r93Env2.enrollNamedHost("r93-2-" + tc.name)
		f2a := makeR90ToxFacts(r90Now, "debian", "12", "Debian:12", true)
		f2a.Host.Hostname = "r93-2-" + tc.name
		covIngest(t, r93Env2, tok2, f2a, r90Now, false)
		initExp := covFindingsByRule(t, r93Env2, h2, analyzer.RuleExposurePublicPort)
		initTox := covFindingsByRule(t, r93Env2, h2, analyzer.RuleToxicPublicService)
		if len(initExp) != 1 || len(initTox) != 1 {
			t.Fatalf("R93 #2 %s initial exp=%d tox=%d, want 1/1", tc.name, len(initExp), len(initTox))
		}
		f2b := makeR90ToxFacts(r90Now.Add(time.Minute), "debian", "12", "Debian:12", true)
		f2b.Host.Hostname = "r93-2-" + tc.name
		f2b.Ports = nil
		pRep := f2b.CollectorReports["ports"]
		pRep.PortsCompleteFamilies = tc.pf
		f2b.CollectorReports["ports"] = pRep
		covIngest(t, r93Env2, tok2, f2b, r90Now.Add(time.Minute), false)
		if got := covGetFinding(t, r93Env2, initExp[0].ID); got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("R93 #2 %s resolved exp-public-port without complete families: %+v", tc.name, got)
		}
		if got := covGetFinding(t, r93Env2, initTox[0].ID); got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("R93 #2 %s resolved toxic-public-service-cve without complete families: %+v", tc.name, got)
		}
	}

}

func TestSuppressionR93DisjointArchSuppressionsDoNotTransfer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r90Now := time.Now().UTC()
	r90OSV := newR90OfflineOSV(r90Now)
	// R93 #3: Active suppressions must never transfer across disjoint single<->multiarch inventories for package or toxic findings.
	for _, tc := range []struct {
		name   string
		first  []models.PackageInfo
		second []models.PackageInfo
	}{
		{
			"single_to_multi",
			[]models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			[]models.PackageInfo{
				{Name: "nginx", Version: "1.0", Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "nginx", Version: "1.0", Arch: "armhf", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
		},
		{
			"multi_to_single",
			[]models.PackageInfo{
				{Name: "nginx", Version: "1.0", Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "nginx", Version: "1.0", Arch: "armhf", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
			[]models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		},
	} {
		r93Env3 := newEvidenceCoverageEnv(t, r90OSV)
		h3, tok3 := r93Env3.enrollNamedHost("r93-3-" + tc.name)
		f3a := makeR90ToxFacts(r90Now, "debian", "12", "Debian:12", true)
		f3a.Host.Hostname = "r93-3-" + tc.name
		f3a.Packages = tc.first
		covIngest(t, r93Env3, tok3, f3a, r90Now, false)
		pkgInit := covFindingsByRule(t, r93Env3, h3, analyzer.RuleCVEPackage)
		toxInit := covFindingsByRule(t, r93Env3, h3, analyzer.RuleToxicPublicService)
		if len(pkgInit) != 1 || len(toxInit) != 1 {
			t.Fatalf("R93 #3 %s initial pkg=%d tox=%d, want 1/1", tc.name, len(pkgInit), len(toxInit))
		}
		for idxSup, fp := range []string{pkgInit[0].Fingerprint, toxInit[0].Fingerprint} {
			if err := r93Env3.store.UpsertSuppression(ctx, models.Suppression{
				ID: fmt.Sprintf("sup-r93-3-%s-%d", tc.name, idxSup), WorkspaceID: models.DefaultWorkspaceID,
				HostID: h3, Fingerprint: fp, Reason: "accepted arch risk", CreatedAt: r90Now,
			}); err != nil {
				t.Fatalf("R93 #3 %s UpsertSuppression: %v", tc.name, err)
			}
		}
		f3b := makeR90ToxFacts(r90Now.Add(time.Minute), "debian", "12", "Debian:12", true)
		f3b.Host.Hostname = "r93-3-" + tc.name
		f3b.Packages = tc.second
		covIngest(t, r93Env3, tok3, f3b, r90Now.Add(time.Minute), false)
		var openPkg, openTox int
		for _, f := range covFindingsByRule(t, r93Env3, h3, analyzer.RuleCVEPackage) {
			if f.Status == models.FindingStatusResolved {
				continue
			}
			if f.Fingerprint == pkgInit[0].Fingerprint || f.Status == models.FindingStatusSuppressed {
				t.Fatalf("R93 #3 %s package finding inherited disjoint arch suppression: %+v", tc.name, f)
			}
			openPkg++
		}
		for _, f := range covFindingsByRule(t, r93Env3, h3, analyzer.RuleToxicPublicService) {
			if f.Status == models.FindingStatusResolved {
				continue
			}
			if f.Fingerprint == toxInit[0].Fingerprint || f.Status == models.FindingStatusSuppressed {
				t.Fatalf("R93 #3 %s toxic finding inherited disjoint arch suppression: %+v", tc.name, f)
			}
			openTox++
		}
		if openPkg != 1 || openTox != 1 {
			t.Fatalf("R93 #3 %s expected 1 open rekeyed pkg & toxic finding, got pkg=%d tox=%d", tc.name, openPkg, openTox)
		}
	}

}

func TestSuppressionR94InvalidReportsAndRefreshFailureFixStatus(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// R94 #7: Current-schema ingest reports with CoverageVersion:99 or missing CollectedAt must not replace persisted packages with empty inventory.
	now94 := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name string
		rep  models.CollectorReport
	}{
		{"bad_coverage_ver", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now94.Add(time.Minute), CoverageVersion: 99}},
		{"missing_collected_at", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion}},
	} {
		r94Env7 := newEvidenceCoverageEnv(t, nil)
		h7, tok7 := r94Env7.enrollNamedHost("r94-7-" + tc.name)
		f7a := covBaseFacts(now94)
		f7a.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		f7a.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		covIngest(t, r94Env7, tok7, f7a, now94, false)
		f7b := covBaseFacts(now94.Add(time.Minute))
		f7b.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		f7b.Packages = nil
		f7b.CollectorReports["packages"] = tc.rep
		covIngest(t, r94Env7, tok7, f7b, now94.Add(time.Minute), false)
		latestSnap7, err := r94Env7.store.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, h7)
		if err != nil || latestSnap7 == nil || len(latestSnap7.Facts.Packages) != 1 {
			t.Fatalf("R94 #7 %s replaced persisted packages with empty inventory: snap=%+v err=%v", tc.name, latestSnap7, err)
		}
	}

	// R94 #13: After refresh HTTP 500 followed by successful ordinary lookup, BOTH new and existing findings must mark fix_status=unknown identically.
	var r94RefMode atomic.Int32 // 0=ingest clean on hostNew & vulnerable on hostOld; 1=refresh 500; 2=ordinary lookup returns fixed CVE for both
	var r94RefHits atomic.Int32
	r94RefSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mode := r94RefMode.Load()
		if mode == 1 {
			r94RefHits.Add(1)
			r94RefMode.Store(2)
			http.Error(w, "refresh failed", http.StatusInternalServerError)
			return
		}
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "widget" && (mode == 2 || (mode == 0 && r94RefHits.Load() == 0)) {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R94-13", "summary": "fixed in 2.0", "aliases": []string{"CVE-2026-9413"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r94RefSrv.Close()
	r94RefOSV := analyzer.NewOSVClient(r94RefSrv.URL, r94RefSrv.Client())
	r94RefEnv := newEvidenceCoverageEnv(t, r94RefOSV, func(o *api.Options) { o.OSVClient = r94RefOSV })
	hOld, tokOld := r94RefEnv.enrollNamedHost("r94-13-old")
	hNew, tokNew := r94RefEnv.enrollNamedHost("r94-13-new")
	f13 := covBaseFacts(now94)
	f13.Packages = []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	covIngest(t, r94RefEnv, tokOld, f13, now94, false)
	r94RefMode.Store(9) // empty during initial ingest for hNew so finding is brand-new on reeval
	covIngest(t, r94RefEnv, tokNew, f13, now94, false)
	r94RefMode.Store(1)
	if _, err := r94RefEnv.srv.ReevaluateWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("R94 #13 ReevaluateWorkspace: %v", err)
	}
	if r94RefHits.Load() == 0 {
		t.Fatal("R94 #13 refresh 500 path never executed")
	}
	for _, tc := range []struct {
		label  string
		hostID string
	}{
		{"existing", hOld},
		{"new", hNew},
	} {
		fs := covFindingsByRule(t, r94RefEnv, tc.hostID, analyzer.RuleCVEPackage)
		if len(fs) != 1 || fs[0].Evidence["fix_status"] != "unknown" || fs[0].Evidence["fixed_version"] != nil || fs[0].Evidence["fix_available"] != nil {
			t.Fatalf("R94 #13 %s host finding = %+v, want fix_status=unknown without fixed_version", tc.label, fs)
		}
	}
}
