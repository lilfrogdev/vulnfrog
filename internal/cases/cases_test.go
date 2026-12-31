package cases

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func finding(id string, category models.FindingCategory, rule string, severity models.Severity, evidence map[string]any) models.Finding {
	return models.Finding{
		ID:          id,
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		SnapshotID:  "snap_1",
		Fingerprint: "fp_" + id,
		RuleID:      rule,
		Category:    category,
		Severity:    severity,
		Status:      models.FindingStatusOpen,
		Evidence:    evidence,
	}
}

func TestComputeCaseKeyDeterministicAndCanonical(t *testing.T) {
	t.Parallel()
	target := models.CaseTarget{
		Kind:        models.CaseKindPackage,
		Ecosystem:   " Debian ",
		Manager:     " APT ",
		PackageName: " OpenSSL ",
		Arch:        " AMD64 ",
	}
	key1, hex1, err := ComputeCaseKey("ws_1", "host_1", target)
	if err != nil {
		t.Fatalf("ComputeCaseKey: %v", err)
	}
	if len(key1) != 32 || hex1 != strings.ToLower(hex1) || len(hex1) != 64 {
		t.Fatalf("unexpected key %x / %s", key1, hex1)
	}
	canonicalSame := models.CaseTarget{
		Kind:        models.CaseKindPackage,
		Ecosystem:   "debian",
		Manager:     "apt",
		PackageName: "openssl",
		Arch:        "amd64",
	}
	key2, hex2, err := ComputeCaseKey("ws_1", "host_1", canonicalSame)
	if err != nil {
		t.Fatalf("ComputeCaseKey canonical: %v", err)
	}
	if !bytes.Equal(key1, key2) || hex1 != hex2 {
		t.Fatal("case key changed after canonicalization")
	}
	// Irrelevant fields are excluded per kind.
	withExtra := canonicalSame
	withExtra.ImageID = "sha256:" + strings.Repeat("d", 64)
	withExtra.Protocol = "tcp"
	withExtra.Port = 443
	withExtra.Fingerprint = "ignored"
	key3, hex3, err := ComputeCaseKey("ws_1", "host_1", withExtra)
	if err != nil {
		t.Fatalf("ComputeCaseKey extra: %v", err)
	}
	if hex1 != hex3 || !bytes.Equal(key1, key3) {
		t.Fatal("irrelevant target fields changed package key")
	}

	keyOtherHost, _, _ := ComputeCaseKey("ws_1", "host_2", canonicalSame)
	if bytes.Equal(key1, keyOtherHost) {
		t.Fatal("host change did not change key")
	}
	keyOtherPkg, _, _ := ComputeCaseKey("ws_1", "host_1", models.CaseTarget{
		Kind: models.CaseKindPackage, Ecosystem: "debian", Manager: "apt", PackageName: "curl", Arch: "amd64",
	})
	if bytes.Equal(key1, keyOtherPkg) {
		t.Fatal("package change did not change key")
	}
	if _, _, err := ComputeCaseKey("", "host_1", canonicalSame); err == nil {
		t.Fatal("expected error for empty workspace")
	}
	if _, _, err := ComputeCaseKey("ws_1", "host_1", models.CaseTarget{Kind: "bogus"}); err == nil {
		t.Fatal("expected error for invalid kind")
	}
	tooBig := models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: strings.Repeat("a", models.MaxCaseTargetJSONBytes+10)}
	if _, _, err := ComputeCaseKey("ws_1", "host_1", tooBig); err == nil {
		t.Fatal("expected error for oversized target")
	}

	// Key bytes must match direct domain-separated construction.
	_, targetJSON, _ := canonicalTargetJSON(canonicalSame)
	buf := append([]byte(CaseKeyDomain), 0, 0, 0, 4)
	buf = append(buf, "ws_1"...)
	buf = append(buf, 0, 0, 0, 6)
	buf = append(buf, "host_1"...)
	buf = append(buf, 0, 0, 0, 7)
	buf = append(buf, "package"...)
	buf = appendLenPrefixed(buf, targetJSON)
	want := sha256.Sum256(buf)
	if !bytes.Equal(key1, want[:]) {
		t.Fatalf("case key does not match domain construction")
	}
}

func TestFindingHashesDeterministic(t *testing.T) {
	t.Parallel()
	hash1 := ComputeFindingTargetHash(`{"kind":"package"}`)
	hash2 := ComputeFindingTargetHash(`{"kind":"package"}`)
	if len(hash1) != 32 || !bytes.Equal(hash1, hash2) {
		t.Fatal("target hash is not deterministic 32-byte digest")
	}
	if bytes.Equal(hash1, ComputeFindingTargetHash(`{"kind":"port"}`)) {
		t.Fatal("target hash ignored input change")
	}
	f1 := finding("f1", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{"package": "openssl", "version": "1.0"})
	f2 := f1
	f2.Evidence = map[string]any{"version": "1.0", "package": "openssl"}
	e1 := ComputeFindingEvidenceHash(f1)
	e2 := ComputeFindingEvidenceHash(f2)
	if len(e1) != 32 || !bytes.Equal(e1, e2) {
		t.Fatal("evidence hash is not deterministic across map insertion order")
	}
	f2.Evidence["version"] = "2.0"
	if bytes.Equal(e1, ComputeFindingEvidenceHash(f2)) {
		t.Fatal("evidence hash ignored evidence change")
	}
}

func TestGroupHostFindingsDeterministicGroupingAndExclusions(t *testing.T) {
	t.Parallel()
	snap := &models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "1.0", Ecosystem: "debian:12", Manager: "apt", Arch: "amd64"},
				{Name: "curl", Version: "2.0", Ecosystem: "debian:12", Manager: "apt", Arch: "amd64"},
			},
			Docker: models.DockerPosture{Containers: []models.DockerContainer{
				{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: "sha256:" + strings.Repeat("a", 64)},
			}},
		},
	}
	pkgA := finding("f_pkg_a", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "OpenSSL", "version": "1.0", "ecosystem": "Debian:12", "fixed_version": "2.0", "vulnerabilities": []string{"CVE-2", "CVE-1"},
	})
	pkgB := finding("f_pkg_b", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityCritical, map[string]any{
		"package": "openssl", "version": "1.1", "ecosystem": "debian:12", "vulnerabilities": []string{"CVE-3"},
	})
	pkgB.Hostname = "different-hostname"
	pkgB.SnapshotID = "snap_other"
	pkgB.Title = "different title"

	curl := finding("f_curl", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityMedium, map[string]any{
		"package": "curl", "version": "2.0", "ecosystem": "debian:12",
	})
	containerA := finding("f_cnt_a", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "version": "1.0", "ecosystem": "debian:12", "image_id": "sha256:" + strings.Repeat("a", 64),
	})
	containerB := finding("f_cnt_b", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityLow, map[string]any{
		"package": "libssl", "version": "1.0", "ecosystem": "debian:12", "image_id": "sha256:" + strings.Repeat("b", 64),
	})
	sshRoot := finding("f_ssh_root", models.CategorySSH, analyzer.RuleSSHRootLogin, models.SeverityHigh, map[string]any{
		"permit_root_login": "yes",
	})
	sshPassword := finding("f_ssh_pass", models.CategorySSH, analyzer.RuleSSHPasswordAuth, models.SeverityMedium, map[string]any{
		"password_authentication": "yes",
	})
	tlsA1 := finding("f_tls_a1", models.CategoryTLS, analyzer.RuleTLSLegacyProtocol, models.SeverityHigh, map[string]any{
		"source": "probe", "target": "example.com:443", "tls_version": "TLS 1.1",
	})
	tlsA2 := finding("f_tls_a2", models.CategoryTLS, analyzer.RuleTLSWeakKey, models.SeverityHigh, map[string]any{
		"source": "PROBE", "target": " EXAMPLE.COM:443 ",
	})
	tlsB := finding("f_tls_b", models.CategoryTLS, analyzer.RuleCryptoNoPQCKex, models.SeverityHigh, map[string]any{
		"source": "probe", "target": "other.example.com:443", "protocol": "tls",
	})
	portA1 := finding("f_port_a1", models.CategoryExposure, analyzer.RuleExposureSensitive, models.SeverityCritical, map[string]any{
		"port": 5432, "protocol": "TCP", "bind_address": "0.0.0.0",
	})
	portA1.Port = 5432
	portA2 := finding("f_port_a2", models.CategoryExposure, analyzer.RuleExposurePublicPort, models.SeverityMedium, map[string]any{
		"port": 5432, "protocol": "tcp", "bind_address": "::",
	})
	portB := finding("f_port_b", models.CategoryExposure, analyzer.RuleExposurePublicPort, models.SeverityLow, map[string]any{
		"port": 8080, "protocol": "tcp", "bind_address": "0.0.0.0",
	})
	fallbackA := finding("f_fb_a", models.CategoryDocker, analyzer.RuleDockerPrivileged, models.SeverityHigh, map[string]any{"container": "web"})
	fallbackB := finding("f_fb_b", models.CategoryToxicCombo, analyzer.RuleToxicPublicService, models.SeverityCritical, map[string]any{
		"package": "openssl", "port": 443,
	})
	resolved := finding("f_resolved", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityCritical, map[string]any{
		"package": "curl", "ecosystem": "debian:12",
	})
	resolved.Status = models.FindingStatusResolved
	suppressed := finding("f_suppressed", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityLow, map[string]any{
		"package": "curl", "ecosystem": "debian:12",
	})
	suppressed.Status = models.FindingStatusSuppressed

	paths := []models.AttackPath{
		{ID: "path_shared", FindingIDs: []string{"f_pkg_a", "f_ssh_root"}},
		{ID: "path_unrelated", FindingIDs: []string{"f_resolved"}},
	}

	findings := []models.Finding{
		pkgA, pkgB, curl, containerA, containerB, sshRoot, sshPassword,
		tlsA1, tlsA2, tlsB, portA1, portA2, portB, fallbackA, fallbackB,
		resolved, suppressed,
	}
	grouped, err := GroupHostFindings("ws_1", "host_1", findings, snap, paths)
	if err != nil {
		t.Fatalf("GroupHostFindings: %v", err)
	}
	reversed := append([]models.Finding(nil), findings...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	groupedReversed, err := GroupHostFindings("ws_1", "host_1", reversed, snap, paths)
	if err != nil {
		t.Fatalf("GroupHostFindings reversed: %v", err)
	}
	if len(grouped) != len(groupedReversed) {
		t.Fatalf("group count unstable: %d vs %d", len(grouped), len(groupedReversed))
	}

	kinds := map[models.CaseKind][]GroupedCase{}
	for i := range grouped {
		if grouped[i].CaseKeyHex != groupedReversed[i].CaseKeyHex ||
			grouped[i].MemberHashHex != groupedReversed[i].MemberHashHex ||
			strings.Join(grouped[i].FindingIDs, ",") != strings.Join(groupedReversed[i].FindingIDs, ",") {
			t.Fatalf("group ordering/member hash depends on input order at %d", i)
		}
		if i > 0 && grouped[i-1].CaseKeyHex > grouped[i].CaseKeyHex {
			t.Fatal("groups not sorted by case key hex")
		}
		if len(grouped[i].CaseKey) != 32 || len(grouped[i].MemberHash) != 32 {
			t.Fatal("missing key or member hash bytes")
		}
		for j := 1; j < len(grouped[i].FindingIDs); j++ {
			if grouped[i].FindingIDs[j-1] >= grouped[i].FindingIDs[j] {
				t.Fatal("members not sorted by finding ID")
			}
		}
		kinds[grouped[i].Kind] = append(kinds[grouped[i].Kind], grouped[i])
	}

	// Package: two findings for same canonical package group, curl separate.
	if got := len(kinds[models.CaseKindPackage]); got != 2 {
		t.Fatalf("package groups = %d, want 2", got)
	}
	for _, g := range kinds[models.CaseKindPackage] {
		if g.Target.PackageName == "openssl" {
			if len(g.Findings) != 2 || g.Severity != models.SeverityCritical {
				t.Fatalf("openssl group findings=%d severity=%s", len(g.Findings), g.Severity)
			}
			if len(g.AttackPathIDs) != 1 || g.AttackPathIDs[0] != "path_shared" {
				t.Fatalf("openssl attack paths = %v", g.AttackPathIDs)
			}
			if g.Target.Manager != "apt" || g.Target.Arch != "amd64" {
				t.Fatalf("package metadata not resolved: %+v", g.Target)
			}
		}
		if g.Target.PackageName == "curl" {
			if len(g.Findings) != 2 || g.Severity != models.SeverityMedium {
				t.Fatalf("curl group findings=%d severity=%s", len(g.Findings), g.Severity)
			}
			if len(g.AttackPathIDs) != 0 {
				t.Fatalf("unrelated attack path attached: %v", g.AttackPathIDs)
			}
		}
	}

	if got := len(kinds[models.CaseKindContainerPackage]); got != 2 {
		t.Fatalf("container package groups = %d, want 2", got)
	}
	if got := len(kinds[models.CaseKindSSH]); got != 1 || len(kinds[models.CaseKindSSH][0].Findings) != 2 {
		t.Fatalf("ssh groups = %d, findings = %v", got, kinds[models.CaseKindSSH])
	}
	if len(kinds[models.CaseKindSSH][0].AttackPathIDs) != 1 || kinds[models.CaseKindSSH][0].AttackPathIDs[0] != "path_shared" {
		t.Fatalf("ssh attack path association wrong: %v", kinds[models.CaseKindSSH][0].AttackPathIDs)
	}
	if got := len(kinds[models.CaseKindTLS]); got != 2 {
		t.Fatalf("tls groups = %d, want 2", got)
	}
	if got := len(kinds[models.CaseKindPort]); got != 2 {
		t.Fatalf("port groups = %d, want 2", got)
	}
	if got := len(kinds[models.CaseKindFallback]); got != 2 {
		t.Fatalf("fallback groups = %d, want 2", got)
	}
	totalFindings := 0
	for _, groups := range kinds {
		for _, g := range groups {
			for _, id := range g.FindingIDs {
				if id == "f_resolved" {
					t.Fatal("resolved finding included in grouping")
				}
			}
			totalFindings += len(g.Findings)
		}
	}
	if totalFindings != len(findings)-1 {
		t.Fatalf("grouped findings = %d, want %d", totalFindings, len(findings)-1)
	}
	// Attack path with findings in two cases must appear in both without merging them.
	if len(kinds[models.CaseKindPackage]) == 0 || len(kinds[models.CaseKindSSH]) == 0 {
		t.Fatal("missing expected groups")
	}
}

func TestGroupHostFindingsLargeInventoryAndMetadataConflicts(t *testing.T) {
	t.Parallel()
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)
	digestC := "sha256:" + strings.Repeat("c", 64)
	digestD := "sha256:" + strings.Repeat("d", 64)
	digestE := "sha256:" + strings.Repeat("e", 64)
	bgDigest := func(i int) string {
		return "sha256:" + strings.Repeat("0", 60) + fmt.Sprintf("%04x", i+1)
	}

	packages := []models.PackageInfo{
		{Name: "samepkg", Version: "1.0", Ecosystem: "debian:12", Manager: "apt", Arch: "amd64"},
		{Name: "SamePkg", Version: "1.1", Ecosystem: " Debian:12 ", Manager: "APT", Arch: " AMD64 "},
		{Name: "conflictpkg", Version: "1.0", Ecosystem: "debian:12", Manager: "apt", Arch: "amd64"},
		{Name: "conflictpkg", Version: "2.0", Ecosystem: "alpine", Manager: "apk", Arch: "arm64"},
	}
	for i := 0; i < 1200; i++ {
		packages = append(packages, models.PackageInfo{
			Name: fmt.Sprintf("noise-pkg-%04d", i), Version: "1.0", Ecosystem: "debian:12", Manager: "apt", Arch: "amd64",
		})
	}

	containers := []models.DockerContainer{
		{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: digestA, State: "running"},
		{ID: "cid2", Name: "api", Image: "nginx:latest", ImageID: digestB, State: "running"},
		{ID: "cid3", Name: "worker", Image: "alpine:3.20", ImageID: digestC, State: "running"},
		{ID: "shared-1", Name: "shared", Image: "shared:latest", ImageID: digestD, State: "running"},
		{ID: "shared-2", Name: "shared", Image: "shared:latest", ImageID: digestB, State: "running"},
		{ID: "mm1", Name: "canary", Image: "conflict:e", ImageID: digestE, State: "running"},
		{ID: "mm2", Name: "mirror", Image: "conflict:e", ImageID: digestE, State: "running"},
	}
	for i := 0; i < 800; i++ {
		containers = append(containers, models.DockerContainer{
			ID: fmt.Sprintf("bg-%04d", i), Name: fmt.Sprintf("bg-container-%04d", i),
			Image: "busybox:latest", ImageID: bgDigest(i), State: "running",
		})
	}

	containerPackages := []models.ContainerPackageInfo{
		{ContainerID: "cid1", ContainerName: "web", Image: digestA, Name: "libssl", Version: "3.0.0", Ecosystem: "debian:12", Manager: "dpkg", Arch: "amd64"},
		{ContainerID: "cid3", ContainerName: "worker", Image: digestC, Name: "libssl", Version: "3.0.0", Ecosystem: "alpine:v3.20", Manager: "apk", Arch: "arm64"},
		{ContainerID: "mm1", ContainerName: "canary", Image: digestE, Name: "libssl", Version: "3.0.0", Ecosystem: "debian:12", Manager: "dpkg", Arch: "amd64"},
		{ContainerID: "mm2", ContainerName: "mirror", Image: digestE, Name: "libssl", Version: "3.0.0", Ecosystem: "alpine:v3.20", Manager: "apk", Arch: "arm64"},
	}
	for i := 0; i < 1500; i++ {
		idx := i % 800
		containerPackages = append(containerPackages, models.ContainerPackageInfo{
			ContainerID: fmt.Sprintf("bg-%04d", idx), ContainerName: fmt.Sprintf("bg-container-%04d", idx),
			Image: bgDigest(idx), Name: fmt.Sprintf("bg-pkg-%04d", i), Version: "1.0", Ecosystem: "debian:12", Manager: "dpkg", Arch: "amd64",
		})
	}

	snap := &models.Snapshot{Facts: models.SnapshotFacts{
		Packages:          packages,
		Docker:            models.DockerPosture{Available: true, Containers: containers},
		ContainerPackages: containerPackages,
	}}

	fHostSame := finding("f_host_same", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{"package": "SamePkg"})
	fHostConflict := finding("f_host_conflict", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{"package": "conflictpkg"})
	fContainerID := finding("f_container_id", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "container_id": "cid1", "image_id": digestA,
	})
	fContainerConflict := finding("f_container_conflict", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "ecosystem": "debian",
		"image_id": digestE,
	})
	fContainerNameAmbig := finding("f_container_name_ambig", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "container_name": "shared",
	})
	fContainerImageAmbig := finding("f_container_image_ambig", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "image": "shared:latest",
	})
	fContainerMissing := finding("f_container_missing", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "container_id": "missing", "image_id": digestA,
	})
	findings := []models.Finding{fHostSame, fHostConflict, fContainerID, fContainerConflict, fContainerNameAmbig, fContainerImageAmbig, fContainerMissing}

	sameTarget := ClassifyFindingTarget(fHostSame, snap)
	if sameTarget.Kind != models.CaseKindPackage || sameTarget.PackageName != "samepkg" ||
		sameTarget.Ecosystem != "debian:12" || sameTarget.Manager != "apt" || sameTarget.Arch != "amd64" {
		t.Fatalf("same package metadata target = %+v", sameTarget)
	}
	conflictTarget := ClassifyFindingTarget(fHostConflict, snap)
	if conflictTarget.Kind != models.CaseKindPackage || conflictTarget.PackageName != "conflictpkg" ||
		conflictTarget.Ecosystem != "" || conflictTarget.Manager != "" || conflictTarget.Arch != "" {
		t.Fatalf("conflicting host metadata target = %+v", conflictTarget)
	}
	cidTarget := ClassifyFindingTarget(fContainerID, snap)
	if cidTarget.Kind != models.CaseKindContainerPackage || cidTarget.ImageID != digestA || cidTarget.PackageName != "libssl" ||
		cidTarget.Ecosystem != "debian:12" || cidTarget.Manager != "dpkg" || cidTarget.Arch != "amd64" {
		t.Fatalf("container id target = %+v", cidTarget)
	}
	containerConflictTarget := ClassifyFindingTarget(fContainerConflict, snap)
	if containerConflictTarget.Kind != models.CaseKindContainerPackage || containerConflictTarget.ImageID != digestE ||
		containerConflictTarget.PackageName != "libssl" || containerConflictTarget.Ecosystem != "debian" ||
		containerConflictTarget.Manager != "" || containerConflictTarget.Arch != "" {
		t.Fatalf("conflicting container metadata target = %+v", containerConflictTarget)
	}
	for _, f := range []models.Finding{fContainerNameAmbig, fContainerImageAmbig, fContainerMissing} {
		if target := ClassifyFindingTarget(f, snap); target.Kind != models.CaseKindFallback || target.Fingerprint != strings.TrimSpace(f.Fingerprint) {
			t.Fatalf("ambiguous container finding %s target = %+v", f.ID, target)
		}
	}

	grouped, err := GroupHostFindings("ws_1", "host_1", findings, snap, nil)
	if err != nil {
		t.Fatalf("GroupHostFindings large inventory: %v", err)
	}
	if len(grouped) != len(findings) {
		t.Fatalf("grouped cases = %d, want %d", len(grouped), len(findings))
	}
	byKey := make(map[string]GroupedCase, len(grouped))
	for _, g := range grouped {
		byKey[g.CaseKeyHex] = g
	}
	for _, f := range findings {
		canonical, targetJSON, err := canonicalTargetJSON(ClassifyFindingTarget(f, snap))
		if err != nil {
			t.Fatalf("canonical target %s: %v", f.ID, err)
		}
		_, _, key, keyHex, err := computeCaseKeyWithTarget("ws_1", "host_1", ClassifyFindingTarget(f, snap))
		if err != nil {
			t.Fatalf("case key %s: %v", f.ID, err)
		}
		g, ok := byKey[keyHex]
		if !ok {
			t.Fatalf("finding %s key %s not grouped", f.ID, keyHex)
		}
		if !bytes.Equal(g.CaseKey, key) || g.TargetJSON != targetJSON || g.Target != canonical {
			t.Fatalf("finding %s grouped target mismatch: got %+v want %+v", f.ID, g.Target, canonical)
		}
	}
}

func TestParseAdvisoryFixValueFastPathMatchesFallback(t *testing.T) {
	t.Parallel()
	item := map[string]any{
		"advisory_id": "CVE-1", "ecosystem": "debian", "package_name": "openssl",
		"manager": "apt", "arch": "amd64", "required_fixed_version": "3.0.0", "source_identity": "dsa",
	}
	fast := parseAdvisoryFixValue([]any{item, nil})
	mapped := parseAdvisoryFixValue([]map[string]any{item})
	if len(fast) != 1 || len(mapped) != 1 || fast[0] != mapped[0] {
		t.Fatalf("[]any fast path = %+v, []map = %+v", fast, mapped)
	}
	type fixStruct struct {
		AdvisoryID           string `json:"advisory_id"`
		Ecosystem            string `json:"ecosystem"`
		PackageName          string `json:"package_name"`
		RequiredFixedVersion string `json:"required_fixed_version"`
	}
	fallback := parseAdvisoryFixValue([]any{fixStruct{AdvisoryID: "CVE-2", Ecosystem: "debian", PackageName: "curl", RequiredFixedVersion: "1.0.0"}})
	if len(fallback) != 1 || fallback[0].AdvisoryID != "CVE-2" || fallback[0].PackageName != "curl" {
		t.Fatalf("struct fallback = %+v", fallback)
	}
}

func TestClassifyFindingTargetKinds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		f     models.Finding
		snap  *models.Snapshot
		kind  models.CaseKind
		check func(t *testing.T, target models.CaseTarget)
	}{
		{
			name: "container evidence",
			f: finding("f1", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"container_image": "sha256:" + strings.Repeat("a", 64), "package": "openssl", "ecosystem": "debian", "arch": "amd64",
			}),
			kind: models.CaseKindContainerPackage,
			check: func(t *testing.T, target models.CaseTarget) {
				if target.ImageID != "sha256:"+strings.Repeat("a", 64) || target.PackageName != "openssl" || target.Ecosystem != "debian" || target.Arch != "amd64" {
					t.Fatalf("unexpected container target: %+v", target)
				}
			},
		},
		{
			name: "container fallback to package without image",
			f: finding("f2", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"container_image": "", "package": "openssl", "ecosystem": "debian",
			}),
			kind: models.CaseKindPackage,
		},
		{
			name: "ssh protocol evidence",
			f: finding("f3", models.CategoryTLS, analyzer.RuleCryptoNoPQCKex, models.SeverityMedium, map[string]any{
				"protocol": "ssh",
			}),
			kind: models.CaseKindSSH,
			check: func(t *testing.T, target models.CaseTarget) {
				if target.SSHFamily != "sshd" || target.ConfigID != "sshd" {
					t.Fatalf("unexpected ssh target: %+v", target)
				}
			},
		},
		{
			name: "tls crypto rule evidence",
			f: finding("f4", models.CategoryTLS, analyzer.RuleCryptoNoPQCKex, models.SeverityMedium, map[string]any{
				"protocol": "tls", "source": "Probe", "target": "API.Example.COM:443",
			}),
			kind: models.CaseKindTLS,
			check: func(t *testing.T, target models.CaseTarget) {
				if target.TLSSource != "probe" || target.TLSEndpoint != "api.example.com:443" {
					t.Fatalf("unexpected tls target: %+v", target)
				}
			},
		},
		{
			name: "port from firewall",
			f: finding("f5", models.CategoryFirewall, analyzer.RuleFirewallInactive, models.SeverityHigh, map[string]any{
				"protocol": "TCP", "port": 22.0, "bind_scope": "0.0.0.0",
			}),
			kind: models.CaseKindPort,
			check: func(t *testing.T, target models.CaseTarget) {
				if target.Port != 22 || target.Protocol != "tcp" || target.BindScope != "wildcard" || target.NetNamespace != "host" {
					t.Fatalf("unexpected port target: %+v", target)
				}
			},
		},
		{
			name: "fallback excludes package evidence on toxic combo",
			f: finding("f6", models.CategoryToxicCombo, analyzer.RuleToxicPublicService, models.SeverityCritical, map[string]any{
				"package": "openssl", "port": 443,
			}),
			kind: models.CaseKindFallback,
			check: func(t *testing.T, target models.CaseTarget) {
				if target.Fingerprint != "fp_f6" {
					t.Fatalf("unexpected fallback target: %+v", target)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := ClassifyFindingTarget(tc.f, tc.snap)
			if target.Kind != tc.kind {
				t.Fatalf("kind = %q, want %q (%+v)", target.Kind, tc.kind, target)
			}
			if tc.check != nil {
				tc.check(t, target)
			}
		})
	}
}

func TestClassifyContainerFindingsFailClosed(t *testing.T) {
	t.Parallel()
	snap := &models.Snapshot{Facts: models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{{
			ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: "sha256:" + strings.Repeat("a", 64),
		}}},
	}}
	tests := []struct {
		name string
		f    models.Finding
		snap *models.Snapshot
		kind models.CaseKind
	}{
		{
			name: "container rule without identity falls back",
			f: finding("f1", models.CategoryCVE, "container-cve", models.SeverityHigh, map[string]any{
				"package": "openssl", "ecosystem": "debian",
			}),
			kind: models.CaseKindFallback,
		},
		{
			name: "container id without image evidence falls back",
			f: finding("f2", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"container_id": "cid1", "package": "openssl", "ecosystem": "debian",
			}),
			kind: models.CaseKindFallback,
		},
		{
			name: "container source with tag only falls back",
			f: finding("f3", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"source": "container", "image": "nginx:latest", "package": "openssl", "ecosystem": "debian",
			}),
			kind: models.CaseKindFallback,
		},
		{
			name: "container id resolves snapshot image",
			f: finding("f4", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"container_id": "cid1", "package": "openssl", "ecosystem": "debian",
			}),
			snap: snap,
			kind: models.CaseKindContainerPackage,
		},
		{
			name: "conflicting container identity falls back",
			f: finding("f5", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"container_id": "cid1", "container_name": "other", "package": "openssl", "ecosystem": "debian",
			}),
			snap: snap,
			kind: models.CaseKindFallback,
		},
		{
			name: "container package flag alone falls back",
			f: finding("f6", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"container_package": true, "package": "openssl", "ecosystem": "debian",
			}),
			kind: models.CaseKindFallback,
		},
		{
			name: "nested advisory image id resolves container target",
			f: finding("f7", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"package": "openssl", "ecosystem": "debian",
				"advisory_fixes": []any{map[string]any{"advisory_id": "CVE-1", "image_id": "sha256:" + strings.Repeat("a", 64)}},
			}),
			kind: models.CaseKindContainerPackage,
		},
		{
			name: "nested advisory image id conflict falls back",
			f: finding("f8", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"package": "openssl", "ecosystem": "debian", "image_id": "sha256:" + strings.Repeat("a", 64),
				"advisories": []any{map[string]any{"advisory_id": "CVE-1", "container_image": "sha256:" + strings.Repeat("d", 64)}},
			}),
			kind: models.CaseKindFallback,
		},
		{
			name: "nested advisory container id signals container fallback",
			f: finding("f9", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"package": "openssl", "ecosystem": "debian",
				"advisory_fixes": []any{map[string]any{"advisory_id": "CVE-1", "container_id": "cid1"}},
			}),
			kind: models.CaseKindFallback,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target := ClassifyFindingTarget(tc.f, tc.snap)
			if target.Kind != tc.kind {
				t.Fatalf("kind = %q, want %q (%+v)", target.Kind, tc.kind, target)
			}
			if tc.kind == models.CaseKindContainerPackage && target.ImageID != "sha256:"+strings.Repeat("a", 64) {
				t.Fatalf("resolved image id = %q, want digest A", target.ImageID)
			}
		})
	}
}

func TestCompareEcosystemVersionComparators(t *testing.T) {
	t.Parallel()
	type cmpCase struct {
		ecosystem string
		left      string
		right     string
		want      int
	}
	cases := []cmpCase{
		// Debian / Ubuntu
		{"debian", "1.0~rc1-1", "1.0-1", -1},
		{"debian", "1.0~rc1", "1.0", -1},
		{"debian", "1:1.0-1", "2.0-1", 1},
		{"debian", "1.0", "1.0-1", -1},
		{"ubuntu:22.04", "1.0-1", "1.0-1.1", -1},
		{"debian", "1.10-1", "1.9-9", 1},
		// Alpine
		{"alpine", "1.0-r2", "1.0-r1", 1},
		{"alpine", "1.2.3-r0", "1.2.3-r1", -1},
		{"alpine", "1.2.3_rc1-r0", "1.2.3-r0", -1},
		{"alpine", "1.2.3_p1-r0", "1.2.3-r0", 1},
		{"alpine:3.19", "1.10.0-r0", "1.9.9-r0", 1},
		// RPM family
		{"rhel", "1.0A", "1.0a", -1},
		{"rhel", "1.0~rc1-1", "1.0-1", -1},
		{"fedora", "1.0^git1-1", "1.0-1", 1},
		{"centos", "1.0^git1-1", "1.0.1-1", -1},
		{"rocky", "2.0-1", "1.99-1", 1},
		{"almalinux", "1.0-2.el9", "1.0-1.el9", 1},
		{"amazon", "1.10-1", "1.9-1", 1},
		{"suse", "1.0-1", "1.0-1", 0},
		// SemVer / Go / npm / Cargo
		{"go", "v1.2.3", "1.2.3", 0},
		{"npm", "1.2.3-rc.1", "1.2.3", -1},
		{"cargo", "1.10.0", "1.9.9", 1},
		{"semver", "1.2.3+build", "1.2.3", 0},
		{"go", "1.2.3-2", "1.2.3-10", -1},
		{"npm", "1.2.3-alpha", "1.2.3-alpha.1", -1},
		// PyPI
		{"pypi", "1.0", "1.0.1", -1},
		{"pypi", "1.0rc1", "1.0", -1},
		{"pypi", "1.0a1", "1.0b1", -1},
		{"pypi", "1.0.post1", "1.0", 1},
		{"pypi", "1.0rc1.dev1", "1.0rc1", -1},
		{"pypi", "1.0rc1", "1.0rc1.post1.dev1", -1},
		{"pypi", "1.0rc1.post1.dev1", "1.0rc1.post1", -1},
		{"pypi", "1.0rc1.post1", "1.0rc2", -1},
		{"pypi", "1.0.dev1", "1.0rc2", -1},
		{"pypi", "1.0.dev1", "1.0a1", -1},
		{"pypi", "1.0a1", "1.0b1", -1},
		{"pypi", "1.0b1", "1.0rc1.dev1", -1},
		{"pypi", "1.0rc1.dev1", "1.0rc1", -1},
		{"pypi", "1.0rc1", "1.0rc1.post1.dev1", -1},
		{"pypi", "1.0rc1.post1.dev1", "1.0rc1.post1", -1},
		{"pypi", "1.0rc1.post1", "1.0rc2", -1},
		{"pypi", "1.0rc2", "1.0", -1},
		{"pypi", "1.0", "1.0.post1.dev1", -1},
		{"pypi", "1.0.post1.dev1", "1.0.post1", -1},
		{"pypi", "1.0.dev1", "1.0", -1},
		{"pypi", "1!0.1", "9.9", 1},
		{"pypi", "1.0rc1", "1.0rc-2", -1},
		{"pypi", "1.0rc-2", "1.0rc2", 0},
		{"pypi", "1.0rc.2", "1.0rc2", 0},
		{"pypi", "1.0rc_2", "1.0rc2", 0},
		{"pypi", "1.0rc2.post1", "1.0rc2", 1},
		{"pypi", "1.0", "1.0.post-1", -1},
		{"pypi", "1.0.post-1", "1.0.post1", 0},
		// Maven
		{"maven", "1.0-alpha", "1.0", -1},
		{"maven", "1.0-SNAPSHOT", "1.0", -1},
		{"maven", "1.0-sp", "1.0", 1},
		{"maven", "1.0", "1.0-foo", -1},
		{"maven", "1.0-sp", "1.0-foo", -1},
		{"maven", "1.0-ga", "1.0", 0},
		{"maven", "1.0-final", "1.0", 0},
		{"maven", "1.0.1", "1.0", 1},
		{"maven", "1.0-rc1", "1.0", -1},
		{"maven", "1.0.0-rc1", "1.0", -1},
		{"maven", "1.0.0-rc1", "1.0.0", -1},
		{"maven", "1.0.0", "1.0", 0},
		{"maven", "1.0", "1", 0},
		{"maven", "1.0-alpha-1", "1.0-beta-1", -1},
		{"maven", "1.0-beta-1", "1.0-rc-1", -1},
		{"maven", "1.0-rc-1", "1.0", -1},
		{"maven", "1.0", "1.0-sp-1", -1},
		{"maven", "1.0-sp1", "1.0", 1},
		{"maven", "1.0", "1.0-1", -1},
		{"maven", "1.0-1", "1.0.1", -1},
		{"maven", "1.0-1", "1.0.0-1", 0},
		{"maven", "1.0-alpha", "1.0-beta", -1},
		{"maven", "1.0-beta", "1.0-rc1", -1},
		{"maven", "1.0-rc1", "1.0-snapshot", -1},
		{"maven", "1.0-snapshot", "1.0", -1},
		{"maven", "1.0", "1.0.0", 0},
		{"maven", "1.0-ga", "1.0.0", 0},
		{"maven", "1.0-sp", "1.0-foo", -1},
		{"maven", "1.0.RC2", "1.0-RC2", 0},
		{"maven", "1.0.RC2", "1.0-RC3", -1},
		{"maven", "1.0.RC2", "1.0.RC3", -1},
		{"maven", "1.0-beta", "1.0.RC2", -1},
		{"maven", "1.0-RC3", "1.0-snapshot", -1},
		{"maven", "1.0", "1.0.Final", 0},
		{"maven", "1.0.Final", "1.0-ga", 0},
		{"maven", "1.0.Alpha1", "1.0-beta", -1},
		{"maven", "1.0.SNAPSHOT", "1.0", -1},
		{"maven", "1.0", "1.0.SP1", -1},
	}
	for _, tc := range cases {
		got, err := CompareEcosystemVersion(tc.ecosystem, tc.left, tc.right)
		if err != nil {
			t.Fatalf("CompareEcosystemVersion(%s, %s, %s): %v", tc.ecosystem, tc.left, tc.right, err)
		}
		if got != tc.want {
			t.Fatalf("CompareEcosystemVersion(%s, %s, %s) = %d, want %d", tc.ecosystem, tc.left, tc.right, got, tc.want)
		}
		reverse, err := CompareEcosystemVersion(tc.ecosystem, tc.right, tc.left)
		if err != nil {
			t.Fatalf("reverse compare: %v", err)
		}
		if reverse != -tc.want {
			t.Fatalf("reverse CompareEcosystemVersion(%s, %s, %s) = %d, want %d", tc.ecosystem, tc.right, tc.left, reverse, -tc.want)
		}
	}

	chains := map[string][]string{
		"pypi": {
			"1.0.dev1", "1.0a1", "1.0b1", "1.0rc1.dev1", "1.0rc1", "1.0rc1.post1",
			"1.0rc-2", "1.0rc2.post1", "1.0", "1.0.post1.dev1", "1.0.post-1",
		},
		"maven": {
			"1.0-alpha", "1.0-beta", "1.0.RC2", "1.0-RC3", "1.0-snapshot", "1.0", "1.0-1", "1.0.1",
		},
	}
	for ecosystem, chain := range chains {
		for i := 0; i < len(chain); i++ {
			for j := i + 1; j < len(chain); j++ {
				if got, err := CompareEcosystemVersion(ecosystem, chain[i], chain[j]); err != nil || got >= 0 {
					t.Fatalf("%s chain %s < %s = %d, %v", ecosystem, chain[i], chain[j], got, err)
				}
				if got, err := CompareEcosystemVersion(ecosystem, chain[j], chain[i]); err != nil || got <= 0 {
					t.Fatalf("%s chain %s > %s = %d, %v", ecosystem, chain[j], chain[i], got, err)
				}
			}
		}
	}
	for _, equalPair := range [][2]string{
		{"1.0-1", "1.0.0-1"}, {"1.0", "1.0-ga"}, {"1.0", "1.0.0"}, {"1.0.Final", "1.0-ga"},
		{"1.0.RC2", "1.0-RC2"}, {"1.0.0", "1.0-ga"},
	} {
		if got, err := CompareEcosystemVersion("maven", equalPair[0], equalPair[1]); err != nil || got != 0 {
			t.Fatalf("maven equality %s == %s = %d, %v", equalPair[0], equalPair[1], got, err)
		}
		if got, err := CompareEcosystemVersion("maven", equalPair[1], equalPair[0]); err != nil || got != 0 {
			t.Fatalf("maven equality %s == %s = %d, %v", equalPair[1], equalPair[0], got, err)
		}
	}
	for _, equalPair := range [][2]string{
		{"1.0rc-2", "1.0rc2"}, {"1.0rc.2", "1.0rc2"}, {"1.0rc_2", "1.0rc2"},
		{"1.0.post-1", "1.0.post1"},
	} {
		if got, err := CompareEcosystemVersion("pypi", equalPair[0], equalPair[1]); err != nil || got != 0 {
			t.Fatalf("pypi equality %s == %s = %d, %v", equalPair[0], equalPair[1], got, err)
		}
		if got, err := CompareEcosystemVersion("pypi", equalPair[1], equalPair[0]); err != nil || got != 0 {
			t.Fatalf("pypi equality %s == %s = %d, %v", equalPair[1], equalPair[0], got, err)
		}
	}

	for _, tc := range []struct{ eco, left, right string }{
		{"pypi", "1.2.3+local1", "1.2.3"},
		{"pypi", "1.2.3", "1.2.3+local1"},
	} {
		if _, err := CompareEcosystemVersion(tc.eco, tc.left, tc.right); err == nil || !strings.Contains(err.Error(), "local") {
			t.Fatalf("CompareEcosystemVersion(%s, %s, %s) error = %v, want local version rejection", tc.eco, tc.left, tc.right, err)
		}
	}

	for _, eco := range []string{"debian", "debian:12", "Ubuntu:22.04", "alpine:v3.19", "rhel", "go", "npm", "pypi", "cargo", "maven", "semver"} {
		if !SupportedVersionEcosystem(eco) {
			t.Fatalf("SupportedVersionEcosystem(%q) = false", eco)
		}
	}
	for _, eco := range []string{"", "unknown", "linux", "windows", "golang"} {
		if SupportedVersionEcosystem(eco) {
			t.Fatalf("SupportedVersionEcosystem(%q) = true", eco)
		}
		if _, err := CompareEcosystemVersion(eco, "1.0", "1.0"); err == nil {
			t.Fatalf("unsupported ecosystem %q did not error", eco)
		}
	}
	badVersions := []struct{ left, right string }{
		{"", "1.0"},
		{"1.0", ""},
		{"1.0 ", "1.0"},
		{"1.0\n", "1.0"},
		{strings.Repeat("1", maxVersionStringLength+1), "1.0"},
		{"1.0", "1.0\x00"},
	}
	for _, tc := range badVersions {
		if _, err := CompareEcosystemVersion("debian", tc.left, tc.right); err == nil {
			t.Fatalf("malformed version accepted: %q vs %q", tc.left, tc.right)
		}
	}
}

func TestFreezePredicatesPackageMultiAdvisory(t *testing.T) {
	t.Parallel()
	f := finding("f_cve", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "openssl", "version": "1.0.0", "ecosystem": "debian", "fixed_version": "3.0.0",
	})
	f.CVEIDs = []string{"CVE-2026-0002", "CVE-2026-0001"}
	c := models.Case{
		WorkspaceID: "ws_1", ID: "case_1", HostID: "host_1", Kind: models.CaseKindPackage,
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian", PackageName: "openssl", Arch: "amd64"},
	}
	set, err := FreezePredicates(c, []models.Finding{f}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates: %v", err)
	}
	if len(set.Predicates) != 1 || set.Predicates[0].UnsupportedReason != "incomplete_advisory_fixes" {
		t.Fatalf("expected incomplete_advisory_fixes, got %+v", set.Predicates)
	}

	advisories := map[string][]PackageAdvisoryFix{
		"f_cve": {
			{AdvisoryID: "CVE-2026-0002", Ecosystem: "debian", PackageName: "openssl", Arch: "amd64", RequiredFixedVersion: "3.0.0", AdvisorySourceIdentity: "dsa"},
			{AdvisoryID: "CVE-2026-0001", Ecosystem: "debian", PackageName: "openssl", Arch: "amd64", RequiredFixedVersion: "2.0.0", AdvisorySourceIdentity: "dsa"},
		},
	}
	set, err = FreezePredicates(c, []models.Finding{f}, nil, advisories)
	if err != nil {
		t.Fatalf("FreezePredicates advisories: %v", err)
	}
	pred := set.Predicates[0]
	if pred.UnsupportedReason != "" || len(pred.Package) != 2 {
		t.Fatalf("expected both advisory fixes, got %+v", pred)
	}
	if pred.Package[0].AdvisoryID != "CVE-2026-0001" || pred.Package[1].AdvisoryID != "CVE-2026-0002" {
		t.Fatalf("advisory fixes not sorted: %+v", pred.Package)
	}
	if pred.Package[0].RequiredFixedVersion != "2.0.0" || pred.Package[1].RequiredFixedVersion != "3.0.0" {
		t.Fatalf("unexpected fixed versions: %+v", pred.Package)
	}

	// Single advisory with fixed_version freezes a requirement.
	single := f
	single.CVEIDs = []string{"CVE-2026-0001"}
	single.Evidence = map[string]any{
		"package": "openssl", "ecosystem": "debian", "fixed_version": "2.0.0",
	}
	singleSet, err := FreezePredicates(c, []models.Finding{single}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates single: %v", err)
	}
	if len(singleSet.Predicates) != 1 || len(singleSet.Predicates[0].Package) != 1 ||
		singleSet.Predicates[0].Package[0].RequiredFixedVersion != "2.0.0" {
		t.Fatalf("single advisory freeze failed: %+v", singleSet.Predicates)
	}

	// Unknown fix status and unsupported ecosystem block cleanly.
	unknownFix := single
	unknownFix.Evidence = map[string]any{"package": "openssl", "ecosystem": "debian", "fix_status": "unknown"}
	unknownSet, err := FreezePredicates(c, []models.Finding{unknownFix}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates unknown fix: %v", err)
	}
	if unknownSet.Predicates[0].UnsupportedReason != "unresolved_fix" {
		t.Fatalf("unknown fix reason = %q", unknownSet.Predicates[0].UnsupportedReason)
	}
	badEco := single
	badEco.Evidence = map[string]any{"package": "openssl", "ecosystem": "mystery", "fixed_version": "2.0.0"}
	badEcoSet, err := FreezePredicates(c, []models.Finding{badEco}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates bad eco: %v", err)
	}
	if badEcoSet.Predicates[0].UnsupportedReason != "unsupported_ecosystem" {
		t.Fatalf("bad ecosystem reason = %q", badEcoSet.Predicates[0].UnsupportedReason)
	}

	// Deterministic JSON across finding order and duplicate suppression.
	other := finding("f_other", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityMedium, map[string]any{
		"package": "curl", "ecosystem": "debian", "fixed_version": "1.5.0",
	})
	multiCase := c
	multiCase.Target.PackageName = "openssl"
	setA, err := FreezePredicates(multiCase, []models.Finding{f, other, f}, nil, advisories)
	if err != nil {
		t.Fatalf("FreezePredicates multi A: %v", err)
	}
	setB, err := FreezePredicates(multiCase, []models.Finding{other, f}, nil, advisories)
	if err != nil {
		t.Fatalf("FreezePredicates multi B: %v", err)
	}
	jsonA, _ := json.Marshal(setA)
	jsonB, _ := json.Marshal(setB)
	if !bytes.Equal(jsonA, jsonB) {
		t.Fatalf("frozen predicates not deterministic:\n%s\n%s", jsonA, jsonB)
	}
}

func TestFreezePredicatesFamilies(t *testing.T) {
	t.Parallel()
	snap := &models.Snapshot{Facts: models.SnapshotFacts{
		TLSCerts: []models.TLSCertInfo{{Source: "probe", Target: "api.example.com:443"}},
	}}
	sshFindings := []models.Finding{
		finding("f_ssh_root", models.CategorySSH, analyzer.RuleSSHRootLogin, models.SeverityHigh, map[string]any{}),
		finding("f_ssh_pass", models.CategorySSH, analyzer.RuleSSHPasswordAuth, models.SeverityMedium, map[string]any{}),
		finding("f_ssh_x11", models.CategorySSH, ruleSSHX11Forward, models.SeverityLow, map[string]any{}),
		finding("f_ssh_tries", models.CategorySSH, ruleSSHMaxAuthTries, models.SeverityLow, map[string]any{}),
		finding("f_ssh_pqc", models.CategorySSH, analyzer.RuleCryptoNoPQCKex, models.SeverityMedium, map[string]any{"protocol": "ssh"}),
	}
	sshCase := models.Case{Kind: models.CaseKindSSH, Target: models.CaseTarget{Kind: models.CaseKindSSH, SSHFamily: "sshd", ConfigID: "sshd"}}
	set, err := FreezePredicates(sshCase, sshFindings, snap, nil)
	if err != nil {
		t.Fatalf("FreezePredicates ssh: %v", err)
	}
	if len(set.Predicates) != len(sshFindings) {
		t.Fatalf("ssh predicate count = %d", len(set.Predicates))
	}
	wantDirectives := map[string]string{
		"f_ssh_root":  "permit_root_login",
		"f_ssh_pass":  "password_authentication",
		"f_ssh_x11":   "x11_forwarding",
		"f_ssh_tries": "max_auth_tries",
		"f_ssh_pqc":   "ssh_pqc_kex",
	}
	for _, pred := range set.Predicates {
		if pred.SSH == nil {
			t.Fatalf("missing ssh spec: %+v", pred)
		}
		if got := wantDirectives[pred.FindingID]; got != pred.SSH.Directive {
			t.Fatalf("directive for %s = %q, want %q", pred.FindingID, pred.SSH.Directive, got)
		}
	}
	unknownSSH := finding("f_ssh_unknown", models.CategorySSH, "ssh-weird", models.SeverityLow, map[string]any{})
	set, err = FreezePredicates(sshCase, []models.Finding{unknownSSH}, snap, nil)
	if err != nil {
		t.Fatalf("FreezePredicates unknown ssh: %v", err)
	}
	if set.Predicates[0].UnsupportedReason != "unsupported_ssh_rule" {
		t.Fatalf("unknown ssh reason = %q", set.Predicates[0].UnsupportedReason)
	}

	tlsFindings := []models.Finding{
		finding("f_tls_legacy", models.CategoryTLS, analyzer.RuleTLSLegacyProtocol, models.SeverityHigh, map[string]any{"source": "probe", "target": "api.example.com:443"}),
		finding("f_tls_weak", models.CategoryTLS, analyzer.RuleTLSWeakKey, models.SeverityHigh, map[string]any{"source": "probe", "target": "api.example.com:443"}),
		finding("f_tls_pqc", models.CategoryTLS, analyzer.RuleCryptoNoPQCKex, models.SeverityMedium, map[string]any{"source": "probe", "target": "api.example.com:443", "protocol": "tls"}),
		finding("f_tls_exp", models.CategoryTLS, analyzer.RuleTLSExpiringSoon, models.SeverityMedium, map[string]any{"source": "probe", "target": "api.example.com:443"}),
		finding("f_tls_self", models.CategoryTLS, analyzer.RuleTLSSelfSigned, models.SeverityLow, map[string]any{"source": "probe", "target": "api.example.com:443"}),
	}
	tlsCase := models.Case{Kind: models.CaseKindTLS, Target: models.CaseTarget{Kind: models.CaseKindTLS, TLSSource: "probe", TLSEndpoint: "api.example.com:443"}}
	set, err = FreezePredicates(tlsCase, tlsFindings, snap, nil)
	if err != nil {
		t.Fatalf("FreezePredicates tls: %v", err)
	}
	for _, pred := range set.Predicates {
		if pred.TLS == nil || pred.TLS.Endpoint != "api.example.com:443" || pred.TLS.Source != "probe" {
			t.Fatalf("bad tls predicate: %+v", pred)
		}
		switch pred.FindingID {
		case "f_tls_legacy":
			if pred.TLS.RequireMinTLS != "TLS 1.2" {
				t.Fatalf("legacy min tls = %q", pred.TLS.RequireMinTLS)
			}
		case "f_tls_weak":
			if !pred.TLS.RequireNoWeak {
				t.Fatal("weak predicate missing RequireNoWeak")
			}
		case "f_tls_pqc":
			if !pred.TLS.RequirePQCKex {
				t.Fatal("pqc predicate missing RequirePQCKex")
			}
		case "f_tls_exp":
			if !pred.TLS.RequireValid || pred.TLS.MinDaysValid != 14 {
				t.Fatalf("expiring predicate = %+v", pred.TLS)
			}
		case "f_tls_self":
			if !pred.TLS.RequireValid || pred.TLS.MinDaysValid != 0 {
				t.Fatalf("self-signed predicate = %+v", pred.TLS)
			}
		}
	}
	unknownTLS := finding("f_tls_unknown", models.CategoryTLS, "tls-weird", models.SeverityLow, map[string]any{"source": "probe", "target": "api.example.com:443"})
	set, err = FreezePredicates(tlsCase, []models.Finding{unknownTLS}, snap, nil)
	if err != nil {
		t.Fatalf("FreezePredicates unknown tls: %v", err)
	}
	if set.Predicates[0].UnsupportedReason != "unsupported_tls_rule" {
		t.Fatalf("unknown tls reason = %q", set.Predicates[0].UnsupportedReason)
	}
}

func TestFreezePredicatesPortAndFallback(t *testing.T) {
	t.Parallel()
	portFinding := finding("f_port", models.CategoryExposure, analyzer.RuleExposureSensitive, models.SeverityCritical, map[string]any{
		"port": 5432, "protocol": "tcp", "bind_address": "0.0.0.0",
	})
	portFinding.Port = 5432
	portCase := models.Case{Kind: models.CaseKindPort, Target: models.CaseTarget{Kind: models.CaseKindPort, Protocol: "tcp", Port: 5432, NetNamespace: "host", BindScope: "public"}}
	set, err := FreezePredicates(portCase, []models.Finding{portFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates port: %v", err)
	}
	if len(set.Predicates) != 1 || set.Predicates[0].Port == nil {
		t.Fatalf("bad port predicate: %+v", set.Predicates)
	}
	spec := set.Predicates[0].Port
	if spec.Protocol != "tcp" || spec.Port != 5432 || spec.NetNamespace != "host" || spec.BindScope != "public" {
		t.Fatalf("port spec = %+v", spec)
	}

	fbFinding := finding("f_fb", models.CategoryDocker, analyzer.RuleDockerPrivileged, models.SeverityHigh, map[string]any{})
	fbCase := models.Case{Kind: models.CaseKindFallback, Target: models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: "fp_fb"}}
	set, err = FreezePredicates(fbCase, []models.Finding{fbFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates fallback: %v", err)
	}
	if len(set.Predicates) != 1 || set.Predicates[0].UnsupportedReason != "unsupported_case_family" {
		t.Fatalf("fallback predicate = %+v", set.Predicates)
	}
	if _, err := FreezePredicates(fbCase, nil, nil, nil); err == nil {
		t.Fatal("expected error for no active findings")
	}
}

func TestMemberHashCoversCVEIdentityAndSuppression(t *testing.T) {
	t.Parallel()
	base := finding("f_pkg", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "openssl", "version": "1.0", "ecosystem": "debian", "fixed_version": "2.0",
		"vulnerabilities": []string{"CVE-2026-0001"},
	})
	base.CVEIDs = []string{"CVE-2026-0001"}
	withExtraCVE := base
	withExtraCVE.CVEIDs = []string{"CVE-2026-0001", "CVE-2026-0002"}
	withExtraEvidenceCVE := base
	withExtraEvidenceCVE.Evidence = map[string]any{
		"package": "openssl", "version": "1.0", "ecosystem": "debian", "fixed_version": "2.0",
		"vulnerabilities": []string{"CVE-2026-0001", "CVE-2026-0002"},
	}
	suppressed := base
	suppressed.Status = models.FindingStatusSuppressed

	if base.ID != withExtraCVE.ID || base.Fingerprint != withExtraCVE.Fingerprint || base.RuleID != withExtraCVE.RuleID {
		t.Fatal("test fixture must keep finding identity/fingerprint identical")
	}
	baseHash := memberHash([]models.Finding{base})
	if bytes.Equal(baseHash, memberHash([]models.Finding{withExtraCVE})) {
		t.Fatal("member hash ignored added CVE ID with identical package fingerprint")
	}
	if bytes.Equal(baseHash, memberHash([]models.Finding{withExtraEvidenceCVE})) {
		t.Fatal("member hash ignored added evidence vulnerability ID with identical package fingerprint")
	}
	if bytes.Equal(baseHash, memberHash([]models.Finding{suppressed})) {
		t.Fatal("member hash ignored finding suppression status")
	}
}

func TestMemberHashCoversFrozenAdvisoryInputs(t *testing.T) {
	t.Parallel()
	base := finding("f_pkg", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package":   "openssl",
		"ecosystem": "debian",
		"advisory_fixes": []any{map[string]any{
			"advisory_id":              "CVE-2026-0001",
			"ecosystem":                "debian",
			"package_name":             "openssl",
			"manager":                  "apt",
			"arch":                     "amd64",
			"image_id":                 "sha256:" + strings.Repeat("a", 64),
			"required_fixed_version":   "3.0.0",
			"applicable_range":         "<3.0.0",
			"advisory_source_identity": "dsa-1",
		}},
	})
	base.CVEIDs = []string{"CVE-2026-0001"}
	baseHash := memberHash([]models.Finding{base})
	mutations := map[string]func(map[string]any){
		"required_fixed_version":   func(m map[string]any) { m["required_fixed_version"] = "3.0.1" },
		"applicable_range":         func(m map[string]any) { m["applicable_range"] = "<2.0.0" },
		"advisory_source_identity": func(m map[string]any) { m["advisory_source_identity"] = "dsa-2" },
		"manager":                  func(m map[string]any) { m["manager"] = "pip" },
		"image_id":                 func(m map[string]any) { m["image_id"] = "sha256:" + strings.Repeat("b", 64) },
	}
	for name, mutate := range mutations {
		findingCopy := base
		evidenceCopy := map[string]any{"package": "openssl", "ecosystem": "debian"}
		fixes := []any{map[string]any{
			"advisory_id":              "CVE-2026-0001",
			"ecosystem":                "debian",
			"package_name":             "openssl",
			"manager":                  "apt",
			"arch":                     "amd64",
			"image_id":                 "sha256:" + strings.Repeat("a", 64),
			"required_fixed_version":   "3.0.0",
			"applicable_range":         "<3.0.0",
			"advisory_source_identity": "dsa-1",
		}}
		mutate(fixes[0].(map[string]any))
		evidenceCopy["advisory_fixes"] = fixes
		findingCopy.Evidence = evidenceCopy
		if bytes.Equal(baseHash, memberHash([]models.Finding{findingCopy})) {
			t.Fatalf("member hash ignored %s change", name)
		}
	}
}

func TestFreezePredicatesPreservesNestedAdvisoryManagerAndImage(t *testing.T) {
	t.Parallel()
	f := finding("f_pkg", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package":   "openssl",
		"ecosystem": "debian",
		"advisory_fixes": []any{map[string]any{
			"advisory_id":            "CVE-2026-0001",
			"ecosystem":              "debian",
			"package_name":           "openssl",
			"manager":                "pip",
			"image_id":               "sha256:" + strings.Repeat("e", 64),
			"required_fixed_version": "3.0.0",
		}},
	})
	f.CVEIDs = []string{"CVE-2026-0001"}
	c := models.Case{
		Kind:   models.CaseKindContainerPackage,
		Target: models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: "sha256:" + strings.Repeat("c", 64), Ecosystem: "debian", PackageName: "openssl", Manager: "apt"},
	}
	set, err := FreezePredicates(c, []models.Finding{f}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates: %v", err)
	}
	req := set.Predicates[0].Package[0]
	if req.Manager != "pip" || req.ImageID != "sha256:"+strings.Repeat("e", 64) {
		t.Fatalf("nested advisory fields not preserved: %+v", req)
	}
	mutated := f
	mutated.Evidence = map[string]any{
		"package":   "openssl",
		"ecosystem": "debian",
		"advisory_fixes": []any{map[string]any{
			"advisory_id":            "CVE-2026-0001",
			"ecosystem":              "debian",
			"package_name":           "openssl",
			"manager":                "apt",
			"image_id":               "sha256:" + strings.Repeat("d", 64),
			"required_fixed_version": "3.0.0",
		}},
	}
	mutatedSet, err := FreezePredicates(c, []models.Finding{mutated}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates mutated: %v", err)
	}
	changedReq := mutatedSet.Predicates[0].Package[0]
	if changedReq.Manager == req.Manager || changedReq.ImageID == req.ImageID {
		t.Fatalf("frozen predicates ignored nested advisory change: %+v vs %+v", req, changedReq)
	}
}

func TestFreezePredicatesPopulatesManagerImageAndPolicyWindow(t *testing.T) {
	t.Parallel()
	pkgFinding := finding("f_pkg", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "openssl", "ecosystem": "debian", "fixed_version": "3.0.0",
	})
	pkgFinding.CVEIDs = []string{"CVE-2026-0001"}
	pkgCase := models.Case{
		Kind:   models.CaseKindPackage,
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian", PackageName: "openssl", Manager: " APT ", Arch: "amd64"},
	}
	set, err := FreezePredicates(pkgCase, []models.Finding{pkgFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates package: %v", err)
	}
	req := set.Predicates[0].Package[0]
	if req.Manager != "apt" {
		t.Fatalf("frozen manager = %q, want apt", req.Manager)
	}

	containerFinding := finding("f_cnt", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "ecosystem": "debian", "fixed_version": "3.0.0",
	})
	containerFinding.CVEIDs = []string{"CVE-2026-0002"}
	containerCase := models.Case{
		Kind:   models.CaseKindContainerPackage,
		Target: models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: "sha256:" + strings.Repeat("a", 64), Ecosystem: "debian", PackageName: "libssl"},
	}
	set, err = FreezePredicates(containerCase, []models.Finding{containerFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates container: %v", err)
	}
	if got := set.Predicates[0].Package[0].ImageID; got != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("frozen image id = %q, want digest A", got)
	}

	tlsFinding := finding("f_tls_exp", models.CategoryTLS, analyzer.RuleTLSExpiringSoon, models.SeverityMedium, map[string]any{
		"source": "probe", "target": "api.example.com:443",
	})
	tlsCase := models.Case{Kind: models.CaseKindTLS, Target: models.CaseTarget{Kind: models.CaseKindTLS, TLSSource: "probe", TLSEndpoint: "api.example.com:443"}}
	set, err = FreezePredicatesWithPolicy(tlsCase, []models.Finding{tlsFinding}, nil, nil, models.Policy{CertHighDays: 30, CertWarnDays: 14})
	if err != nil {
		t.Fatalf("FreezePredicatesWithPolicy tls: %v", err)
	}
	if got := set.Predicates[0].TLS.MinDaysValid; got != 30 {
		t.Fatalf("MinDaysValid = %d, want 30", got)
	}
}

func TestImageOnlyFindingResolvesTaggedPackage(t *testing.T) {
	t.Parallel()
	snap := &models.Snapshot{Facts: models.SnapshotFacts{
		Docker:            models.DockerPosture{Containers: []models.DockerContainer{{ID: "cid", Name: "web", ImageID: containerImageID()}}},
		ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "cid", Image: "alpine:3.20", Name: "openssl", Ecosystem: "alpine", Manager: "apk", Arch: "amd64"}},
	}}
	f := finding("image", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{"package": "openssl", "image_id": strings.Repeat("c", 64)})
	if got := ClassifyFindingTarget(f, snap); got.Kind != models.CaseKindContainerPackage || got.ImageID != containerImageID() || got.Ecosystem != "alpine" || got.Manager != "apk" || got.Arch != "amd64" {
		t.Fatalf("target: %+v", got)
	}
	f.Evidence["image_id"] = "sha256:latest"
	if got := ClassifyFindingTarget(f, snap); got.Kind != models.CaseKindFallback {
		t.Fatalf("malformed image target: %+v", got)
	}
}

func TestParseAdvisoryFixValueJSONNumberParity(t *testing.T) {
	t.Parallel()
	rawEvidence := map[string]any{
		"package":   "openssl",
		"ecosystem": "debian",
		"advisory_fixes": []any{map[string]any{
			"advisory_id":   "CVE-2026-0001",
			"ecosystem":     "debian",
			"package_name":  "openssl",
			"manager":       "apt",
			"arch":          "amd64",
			"fixed_version": json.Number("2"),
		}},
	}
	encoded, err := json.Marshal(rawEvidence)
	if err != nil {
		t.Fatalf("marshal evidence: %v", err)
	}
	var roundTripped map[string]any
	if err := json.Unmarshal(encoded, &roundTripped); err != nil {
		t.Fatalf("unmarshal evidence: %v", err)
	}

	jsonNumberFinding := finding("f_fix", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, rawEvidence)
	jsonNumberFinding.CVEIDs = []string{"CVE-2026-0001"}
	roundTripFinding := jsonNumberFinding
	roundTripFinding.Evidence = roundTripped
	c := models.Case{
		Kind: models.CaseKindPackage,
		Target: models.CaseTarget{
			Kind: models.CaseKindPackage, Ecosystem: "debian", PackageName: "openssl", Manager: "apt", Arch: "amd64",
		},
	}
	setA, err := FreezePredicates(c, []models.Finding{jsonNumberFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates json.Number: %v", err)
	}
	setB, err := FreezePredicates(c, []models.Finding{roundTripFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates round tripped: %v", err)
	}
	if !reflect.DeepEqual(setA, setB) {
		t.Fatalf("json.Number predicate mismatch:\njson.Number=%+v\nroundTrip=%+v", setA, setB)
	}
	if len(setA.Predicates) != 1 || setA.Predicates[0].UnsupportedReason != "unresolved_fix" {
		t.Fatalf("json.Number predicate = %+v, want unresolved_fix", setA.Predicates)
	}
	hashA := memberHash([]models.Finding{jsonNumberFinding})
	hashB := memberHash([]models.Finding{roundTripFinding})
	if !bytes.Equal(hashA, hashB) {
		t.Fatalf("json.Number member hash mismatch: %x vs %x", hashA, hashB)
	}
}

func TestContainerImageMetadataSingleImageScalability(t *testing.T) {
	const (
		findingCount = 500
		packageCount = 512
	)
	digest := "sha256:" + strings.Repeat("a", 64)
	build := func(ambiguous bool) (*models.Snapshot, []models.Finding) {
		pkgs := make([]models.ContainerPackageInfo, 0, packageCount)
		for i := 0; i < packageCount; i++ {
			eco, manager, arch := "debian:12", "dpkg", "amd64"
			if ambiguous && i%2 == 1 {
				eco, manager, arch = "alpine:v3.20", "apk", "arm64"
			}
			pkgs = append(pkgs, models.ContainerPackageInfo{
				ContainerID: "cid_shared", ContainerName: "web", Image: "app:latest",
				Name: "libssl", Version: fmt.Sprintf("1.%d", i),
				Ecosystem: eco, Manager: manager, Arch: arch,
			})
		}
		snap := &models.Snapshot{Facts: models.SnapshotFacts{
			Docker: models.DockerPosture{Containers: []models.DockerContainer{{
				ID: "cid_shared", Name: "web", Image: "app:latest", ImageID: digest,
			}}},
			ContainerPackages: pkgs,
		}}
		findings := make([]models.Finding, 0, findingCount)
		for i := 0; i < findingCount; i++ {
			findings = append(findings, finding(fmt.Sprintf("f_%03d", i), models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"package": "libssl", "image_id": digest,
			}))
		}
		return snap, findings
	}

	t.Run("consistent metadata resolves every finding", func(t *testing.T) {
		snap, findings := build(false)
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		idx := newSnapshotIndex(snap)
		for _, f := range findings {
			target := classifyFindingTargetWithIndex(f, idx)
			if target.Kind != models.CaseKindContainerPackage || target.ImageID != digest ||
				target.PackageName != "libssl" || target.Ecosystem != "debian:12" ||
				target.Manager != "dpkg" || target.Arch != "amd64" {
				t.Fatalf("finding %s target = %+v", f.ID, target)
			}
		}
		elapsed := time.Since(start)
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 2<<20 {
			t.Fatalf("classification allocated %d bytes for %d findings, want <= %d", allocated, findingCount, 2<<20)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("classification took %s for %d findings, want <= 2s", elapsed, findingCount)
		}
	})

	t.Run("conflicting metadata stays ambiguous", func(t *testing.T) {
		snap, findings := build(true)
		idx := newSnapshotIndex(snap)
		for _, f := range findings {
			target := classifyFindingTargetWithIndex(f, idx)
			if target.Kind != models.CaseKindContainerPackage || target.ImageID != digest ||
				target.PackageName != "libssl" || target.Ecosystem != "" ||
				target.Manager != "" || target.Arch != "" {
				t.Fatalf("ambiguous finding %s target = %+v", f.ID, target)
			}
		}
	})
}

func TestContainerImageSharedImageManyContainersScalability(t *testing.T) {
	const containerCount = 250
	digest := "sha256:" + strings.Repeat("a", 64)
	build := func(ambiguous bool) (*models.Snapshot, []models.Finding) {
		containers := make([]models.DockerContainer, 0, containerCount)
		pkgs := make([]models.ContainerPackageInfo, 0, containerCount)
		findings := make([]models.Finding, 0, containerCount)
		for i := 0; i < containerCount; i++ {
			cid := fmt.Sprintf("cid_%d", i)
			cname := fmt.Sprintf("cname_%d", i)
			containers = append(containers, models.DockerContainer{
				ID: cid, Name: cname, Image: "app:latest", ImageID: digest, State: "running",
			})
			ecosystem, manager, arch := "debian:12", "dpkg", "amd64"
			if ambiguous && i%2 == 1 {
				ecosystem, manager, arch = "alpine:v3.20", "apk", "arm64"
			}
			pkgs = append(pkgs, models.ContainerPackageInfo{
				ContainerID: cid, ContainerName: cname, Image: digest,
				Name: "libssl", Version: fmt.Sprintf("1.%d", i),
				Ecosystem: ecosystem, Manager: manager, Arch: arch,
			})
			findings = append(findings, finding(fmt.Sprintf("f_%03d", i), models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"package": "libssl", "image_id": digest, "container_id": cid, "container_name": cname,
			}))
		}
		snap := &models.Snapshot{Facts: models.SnapshotFacts{
			Docker:            models.DockerPosture{Available: true, Containers: containers},
			ContainerPackages: pkgs,
		}}
		return snap, findings
	}

	t.Run("consistent metadata resolves and groups shared image containers", func(t *testing.T) {
		snap, findings := build(false)
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		idx := newSnapshotIndex(snap)
		for _, f := range findings {
			target := classifyFindingTargetWithIndex(f, idx)
			if target.Kind != models.CaseKindContainerPackage || target.ImageID != digest ||
				target.PackageName != "libssl" || target.Ecosystem != "debian:12" ||
				target.Manager != "dpkg" || target.Arch != "amd64" {
				t.Fatalf("finding %s target = %+v", f.ID, target)
			}
		}
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
			t.Fatalf("classification allocated %d bytes for %d findings, want <= %d", allocated, containerCount, 1<<20)
		}
		if len(idx.imageMatcherCache) != 1 || len(idx.imageMetaCache) != 1 {
			t.Fatalf("image caches = matcher %d meta %d, want 1 each", len(idx.imageMatcherCache), len(idx.imageMetaCache))
		}
		if len(idx.containerMatcherCache) > 1 || len(idx.containerImageMetaCache) > 1 || len(idx.containerPackageMetaCache) > 1 {
			t.Fatalf("container caches = matcher %d image %d package %d, want <= 1 each",
				len(idx.containerMatcherCache), len(idx.containerImageMetaCache), len(idx.containerPackageMetaCache))
		}
		imageMatcher := idx.imageMatcherCache[digest]
		if len(imageMatcher.ids) != containerCount || len(imageMatcher.names) != containerCount {
			t.Fatalf("image matcher set sizes = %d ids, %d names, want %d each", len(imageMatcher.ids), len(imageMatcher.names), containerCount)
		}
		grouped, err := groupHostFindingsWithIndex("ws_1", "host_1", findings, nil, idx)
		if err != nil {
			t.Fatalf("groupHostFindingsWithIndex: %v", err)
		}
		if len(grouped) != 1 || len(grouped[0].Findings) != containerCount {
			t.Fatalf("grouped cases = %d, want 1 with %d findings", len(grouped), containerCount)
		}
		wantTarget := models.CaseTarget{
			Kind: models.CaseKindContainerPackage, ImageID: digest,
			Ecosystem: "debian:12", PackageName: "libssl", Arch: "amd64",
		}
		if grouped[0].Target != wantTarget {
			t.Fatalf("grouped target = %+v, want %+v", grouped[0].Target, wantTarget)
		}
	})

	t.Run("ambiguous metadata stays ambiguous across shared image containers", func(t *testing.T) {
		snap, findings := build(true)
		idx := newSnapshotIndex(snap)
		for _, f := range findings {
			target := classifyFindingTargetWithIndex(f, idx)
			if target.Kind != models.CaseKindContainerPackage || target.ImageID != digest ||
				target.PackageName != "libssl" || target.Ecosystem != "" ||
				target.Manager != "" || target.Arch != "" {
				t.Fatalf("finding %s target = %+v", f.ID, target)
			}
		}
		if len(idx.imageMatcherCache) != 1 || len(idx.imageMetaCache) != 1 {
			t.Fatalf("image caches = matcher %d meta %d, want 1 each", len(idx.imageMatcherCache), len(idx.imageMetaCache))
		}
		grouped, err := groupHostFindingsWithIndex("ws_1", "host_1", findings, nil, idx)
		if err != nil {
			t.Fatalf("groupHostFindingsWithIndex: %v", err)
		}
		if len(grouped) != 1 || len(grouped[0].Findings) != containerCount {
			t.Fatalf("grouped cases = %d, want 1 with %d findings", len(grouped), containerCount)
		}
		wantTarget := models.CaseTarget{
			Kind: models.CaseKindContainerPackage, ImageID: digest, PackageName: "libssl",
		}
		if grouped[0].Target != wantTarget {
			t.Fatalf("grouped target = %+v, want %+v", grouped[0].Target, wantTarget)
		}
	})
}

func TestContainerImageRefResolutionCacheScalability(t *testing.T) {
	const containerCount = 250
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)
	build := func(ambiguous bool) (*models.Snapshot, []models.Finding) {
		containers := make([]models.DockerContainer, 0, containerCount)
		pkgs := make([]models.ContainerPackageInfo, 0, containerCount)
		findings := make([]models.Finding, 0, containerCount)
		for i := 0; i < containerCount; i++ {
			cid := fmt.Sprintf("cid_%d", i)
			cname := fmt.Sprintf("cname_%d", i)
			imageID := digestA
			if ambiguous && i == 0 {
				imageID = digestB
			}
			containers = append(containers, models.DockerContainer{
				ID: cid, Name: cname, Image: "nginx:1.25", ImageID: imageID, State: "running",
			})
			pkgs = append(pkgs, models.ContainerPackageInfo{
				ContainerID: cid, ContainerName: cname, Image: imageID,
				Name: "libssl", Version: fmt.Sprintf("1.%d", i),
				Ecosystem: "debian:12", Manager: "dpkg", Arch: "amd64",
			})
			findings = append(findings, finding(fmt.Sprintf("f_%03d", i), models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
				"package": "libssl", "image": "nginx:1.25",
			}))
		}
		snap := &models.Snapshot{Facts: models.SnapshotFacts{
			Docker:            models.DockerPosture{Available: true, Containers: containers},
			ContainerPackages: pkgs,
		}}
		return snap, findings
	}

	t.Run("shared image ref resolves once with cached digest", func(t *testing.T) {
		snap, findings := build(false)
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		idx := newSnapshotIndex(snap)
		for _, f := range findings {
			target := classifyFindingTargetWithIndex(f, idx)
			if target.Kind != models.CaseKindContainerPackage || target.ImageID != digestA ||
				target.PackageName != "libssl" || target.Ecosystem != "debian:12" ||
				target.Manager != "dpkg" || target.Arch != "amd64" {
				t.Fatalf("finding %s target = %+v", f.ID, target)
			}
		}
		elapsed := time.Since(start)
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
			t.Fatalf("classification allocated %d bytes for %d findings, want <= %d", allocated, containerCount, 1<<20)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("classification took %s for %d findings, want <= 2s", elapsed, containerCount)
		}
		if len(idx.imageRefResolvedCache) != 1 {
			t.Fatalf("image ref cache size = %d, want 1", len(idx.imageRefResolvedCache))
		}
		if resolved, ok := idx.resolveImageByRef("nginx:1.25"); !ok || resolved != digestA {
			t.Fatalf("resolveImageByRef = %q, %v, want %q, true", resolved, ok, digestA)
		}
		if len(idx.imageRefResolvedCache) != 1 {
			t.Fatalf("image ref cache grew to %d entries", len(idx.imageRefResolvedCache))
		}
	})

	t.Run("ambiguous image ref is cached as unresolved", func(t *testing.T) {
		snap, findings := build(true)
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		idx := newSnapshotIndex(snap)
		for _, f := range findings {
			target := classifyFindingTargetWithIndex(f, idx)
			if target.Kind != models.CaseKindFallback || target.Fingerprint != strings.TrimSpace(f.Fingerprint) {
				t.Fatalf("finding %s target = %+v, want fallback", f.ID, target)
			}
		}
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
			t.Fatalf("classification allocated %d bytes for %d findings, want <= %d", allocated, containerCount, 1<<20)
		}
		if len(idx.imageRefResolvedCache) != 1 {
			t.Fatalf("image ref cache size = %d, want 1", len(idx.imageRefResolvedCache))
		}
		if resolved, ok := idx.resolveImageByRef("nginx:1.25"); ok || resolved != "" {
			t.Fatalf("resolveImageByRef = %q, %v, want empty, false", resolved, ok)
		}
		if len(idx.imageRefResolvedCache) != 1 {
			t.Fatalf("image ref cache grew to %d entries", len(idx.imageRefResolvedCache))
		}
	})
}

func TestContainerImageDistinctImagesSharedPackageScalability(t *testing.T) {
	const imageCount = 250
	ambiguousDigest := "sha256:" + strings.Repeat("f", 64)
	digestFor := func(i int) string {
		return fmt.Sprintf("sha256:%064x", i+1)
	}
	ecoFor := func(i int) string { return fmt.Sprintf("eco:%03d", i) }
	mgrFor := func(i int) string { return fmt.Sprintf("mgr:%03d", i) }
	archFor := func(i int) string { return fmt.Sprintf("arch:%03d", i) }

	containers := make([]models.DockerContainer, 0, imageCount+1)
	pkgs := make([]models.ContainerPackageInfo, 0, imageCount+2)
	findings := make([]models.Finding, 0, imageCount+1)
	for i := 0; i < imageCount; i++ {
		cid := fmt.Sprintf("cid_%03d", i)
		cname := fmt.Sprintf("cname_%03d", i)
		digest := digestFor(i)
		containers = append(containers, models.DockerContainer{
			ID: cid, Name: cname, Image: fmt.Sprintf("app:%03d", i), ImageID: digest, State: "running",
		})
		pkgs = append(pkgs, models.ContainerPackageInfo{
			ContainerID: cid, ContainerName: cname, Image: digest,
			Name: "libssl", Version: "3.0.0",
			Ecosystem: ecoFor(i), Manager: mgrFor(i), Arch: archFor(i),
		})
		findings = append(findings, finding(fmt.Sprintf("f_%03d", i), models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
			"package": "libssl", "image_id": digest,
		}))
	}
	containers = append(containers, models.DockerContainer{
		ID: "cid_ambiguous", Name: "cname_ambiguous", Image: "app:ambiguous", ImageID: ambiguousDigest, State: "running",
	})
	pkgs = append(pkgs,
		models.ContainerPackageInfo{
			ContainerID: "cid_ambiguous", ContainerName: "cname_ambiguous", Image: ambiguousDigest,
			Name: "libssl", Version: "1.0.0", Ecosystem: "debian:12", Manager: "dpkg", Arch: "amd64",
		},
		models.ContainerPackageInfo{
			ContainerID: "cid_ambiguous", ContainerName: "cname_ambiguous", Image: ambiguousDigest,
			Name: "libssl", Version: "1.0.0", Ecosystem: "alpine:v3.20", Manager: "apk", Arch: "arm64",
		},
	)
	findings = append(findings, finding("f_ambiguous", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "image_id": ambiguousDigest,
	}))
	snap := &models.Snapshot{Facts: models.SnapshotFacts{
		Docker:            models.DockerPosture{Available: true, Containers: containers},
		ContainerPackages: pkgs,
	}}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	idx := newSnapshotIndex(snap)
	for i, f := range findings {
		target := classifyFindingTargetWithIndex(f, idx)
		if target.Kind != models.CaseKindContainerPackage || target.PackageName != "libssl" {
			t.Fatalf("finding %s target = %+v", f.ID, target)
		}
		if i == imageCount {
			if target.ImageID != ambiguousDigest || target.Ecosystem != "" || target.Manager != "" || target.Arch != "" {
				t.Fatalf("ambiguous finding target = %+v", target)
			}
			continue
		}
		if target.ImageID != digestFor(i) || target.Ecosystem != ecoFor(i) ||
			target.Manager != mgrFor(i) || target.Arch != archFor(i) {
			t.Fatalf("finding %s target = %+v", f.ID, target)
		}
	}
	elapsed := time.Since(start)
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 2<<20 {
		t.Fatalf("classification allocated %d bytes for %d findings, want <= %d", allocated, len(findings), 2<<20)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("classification took %s for %d findings, want <= 2s", elapsed, len(findings))
	}
	if len(idx.containerPackageMetaCache) != imageCount+1 {
		t.Fatalf("package metadata cache size = %d, want %d", len(idx.containerPackageMetaCache), imageCount+1)
	}
}

func TestSnapshotIndexLazyContainerIndexes(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	const containerPackageCount = 1000
	containers := make([]models.DockerContainer, 0, containerPackageCount)
	containerPackages := make([]models.ContainerPackageInfo, 0, containerPackageCount)
	for i := 0; i < containerPackageCount; i++ {
		cid := fmt.Sprintf("cid_%04d", i)
		cname := fmt.Sprintf("cname_%04d", i)
		containers = append(containers, models.DockerContainer{
			ID: cid, Name: cname, Image: "app:latest", ImageID: digest, State: "running",
		})
		containerPackages = append(containerPackages, models.ContainerPackageInfo{
			ContainerID: cid, ContainerName: cname, Image: digest,
			Name: "libssl", Version: "3.0.0", Ecosystem: "debian:12", Manager: "dpkg", Arch: "amd64",
		})
	}
	snap := &models.Snapshot{Facts: models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.0", Ecosystem: "debian:12", Manager: "apt", Arch: "amd64"},
		},
		Docker:            models.DockerPosture{Available: true, Containers: containers},
		ContainerPackages: containerPackages,
	}}
	idx := newSnapshotIndex(snap)
	if idx.hostPackagesByName != nil || idx.hostPackageMeta != nil {
		t.Fatal("snapshot index eagerly built host package maps")
	}
	noContainerMaps := func() {
		t.Helper()
		if idx.containersByID != nil || idx.containersByName != nil || idx.containersByImageID != nil || idx.containersByImageRef != nil {
			t.Fatal("snapshot index built container maps before use")
		}
		if idx.containerPackagesByName != nil || idx.containerPackagesByContainerID != nil ||
			idx.containerPackagesByContainerName != nil || idx.containerPackagesByImage != nil ||
			idx.containerPackagesByCIDPkg != nil || idx.containerPackagesByCNamePkg != nil ||
			idx.containerPackagesByImagePkg != nil {
			t.Fatal("snapshot index built container package maps before use")
		}
	}
	noContainerMaps()
	if ecosystem, manager, arch := idx.resolveHostPackageMetadata("openssl"); ecosystem != "debian:12" || manager != "apt" || arch != "amd64" {
		t.Fatalf("host metadata = %q, %q, %q", ecosystem, manager, arch)
	}
	if idx.hostPackagesByName == nil || idx.hostPackageMeta == nil {
		t.Fatal("host package maps not built on host metadata lookup")
	}
	noContainerMaps()

	f := finding("f_host", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "openssl", "ecosystem": "debian:12", "fixed_version": "3.0.0",
	})
	f.CVEIDs = []string{"CVE-2026-0001"}
	c := models.Case{
		Kind: models.CaseKindPackage,
		Target: models.CaseTarget{
			Kind: models.CaseKindPackage, Ecosystem: "debian:12", PackageName: "openssl", Manager: "apt", Arch: "amd64",
		},
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	set, err := FreezePredicatesWithPolicy(c, []models.Finding{f}, snap, nil, models.Policy{CertWarnDays: 14})
	if err != nil {
		t.Fatalf("FreezePredicatesWithPolicy: %v", err)
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<10 {
		t.Fatalf("host-only freeze allocated %d bytes with %d container packages, want <= %d", allocated, containerPackageCount, 64<<10)
	}
	if len(set.Predicates) != 1 || set.Predicates[0].Package == nil || len(set.Predicates[0].Package) != 1 {
		t.Fatalf("predicates = %+v", set.Predicates)
	}

	if idx.hasUnattributedContainerPackages() {
		t.Fatal("unexpected unattributed container package")
	}
	if len(idx.containerPackagesByName["libssl"]) != containerPackageCount {
		t.Fatalf("container package name index size = %d, want %d", len(idx.containerPackagesByName["libssl"]), containerPackageCount)
	}
	if idx.containerPackagesByContainerID != nil || idx.containerPackagesByContainerName != nil ||
		idx.containerPackagesByImage != nil || idx.containerPackagesByCIDPkg != nil ||
		idx.containerPackagesByCNamePkg != nil || idx.containerPackagesByImagePkg != nil {
		t.Fatal("container package name index built unrelated container package maps")
	}
}

func TestParseAdvisoryFixValueRejectsNonFiniteAndCyclic(t *testing.T) {
	t.Parallel()
	assertRejected := func(t *testing.T, raw []any) {
		t.Helper()
		if got := parseAdvisoryFixValue(raw); got != nil {
			t.Fatalf("parseAdvisoryFixValue = %+v, want nil", got)
		}
		f := finding("f_fix", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
			"package": "openssl", "ecosystem": "debian", "advisory_fixes": raw,
		})
		f.CVEIDs = []string{"CVE-2026-0001"}
		c := models.Case{
			Kind: models.CaseKindPackage,
			Target: models.CaseTarget{
				Kind: models.CaseKindPackage, Ecosystem: "debian", PackageName: "openssl",
			},
		}
		set, err := FreezePredicates(c, []models.Finding{f}, nil, nil)
		if err != nil {
			t.Fatalf("FreezePredicates: %v", err)
		}
		if len(set.Predicates) != 1 || set.Predicates[0].UnsupportedReason != "unresolved_fix" {
			t.Fatalf("predicate = %+v, want unresolved_fix", set.Predicates)
		}
	}

	for _, tc := range []struct {
		name  string
		value any
	}{
		{"NaN", math.NaN()},
		{"positive infinity", math.Inf(1)},
		{"negative infinity", math.Inf(-1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []any{map[string]any{
				"advisory_id":            "CVE-2026-0001",
				"ecosystem":              "debian",
				"package_name":           "openssl",
				"manager":                "apt",
				"arch":                   "amd64",
				"required_fixed_version": "3.0.0",
				"score":                  tc.value,
			}}
			if _, err := json.Marshal(raw); err == nil {
				t.Fatal("expected json.Marshal to reject nonfinite float")
			}
			assertRejected(t, raw)
		})
	}

	t.Run("cyclic map in slice", func(t *testing.T) {
		cyclic := map[string]any{
			"advisory_id":            "CVE-2026-0001",
			"ecosystem":              "debian",
			"package_name":           "openssl",
			"manager":                "apt",
			"arch":                   "amd64",
			"required_fixed_version": "3.0.0",
		}
		cyclic["self"] = cyclic
		raw := []any{cyclic}
		if _, err := json.Marshal(raw); err == nil {
			t.Fatal("expected json.Marshal to reject cyclic map")
		}
		assertRejected(t, raw)
	})

	t.Run("cyclic slice in map", func(t *testing.T) {
		cyclicSlice := make([]any, 1)
		cyclicSlice[0] = cyclicSlice
		raw := []any{map[string]any{
			"advisory_id":            "CVE-2026-0001",
			"ecosystem":              "debian",
			"package_name":           "openssl",
			"required_fixed_version": "3.0.0",
			"nested":                 cyclicSlice,
		}}
		if _, err := json.Marshal(raw); err == nil {
			t.Fatal("expected json.Marshal to reject cyclic slice")
		}
		assertRejected(t, raw)
	})
}
