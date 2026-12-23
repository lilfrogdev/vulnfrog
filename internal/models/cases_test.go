package models

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCasePermissionsCatalogAndRoles(t *testing.T) {
	newPerms := []string{PermCasesLinkChange, PermScansEvaluate}

	for _, p := range newPerms {
		if !contains(AllPermissions(), p) {
			t.Fatalf("AllPermissions missing %s", p)
		}
		if contains(ReadOnlyPermissions(), p) {
			t.Fatalf("ReadOnlyPermissions unexpectedly contains %s", p)
		}
	}

	owner, _ := SystemRolePermissions(SystemRoleOwner)
	admin, _ := SystemRolePermissions(SystemRoleAdmin)
	member, _ := SystemRolePermissions(SystemRoleMember)
	viewer, _ := SystemRolePermissions(SystemRoleViewer)

	for _, p := range newPerms {
		if !contains(owner, p) {
			t.Fatalf("owner missing %s", p)
		}
		if !contains(admin, p) {
			t.Fatalf("admin missing %s", p)
		}
		if contains(member, p) {
			t.Fatalf("member unexpectedly contains %s", p)
		}
		if contains(viewer, p) {
			t.Fatalf("viewer unexpectedly contains %s", p)
		}
		if contains(ReadOnlyPermissions(), p) {
			t.Fatalf("ReadOnlyPermissions contains %s", p)
		}
	}

	writeScopes := PermissionsForScopes([]string{"write"})
	adminScopes := PermissionsForScopes([]string{"admin"})
	explicitLink := PermissionsForScopes([]string{PermCasesLinkChange})
	explicitEval := PermissionsForScopes([]string{PermScansEvaluate})

	if contains(writeScopes, PermCasesLinkChange) || contains(writeScopes, PermScansEvaluate) {
		t.Fatal("write scope unexpectedly includes case/scans permissions")
	}
	for _, p := range newPerms {
		if !contains(adminScopes, p) {
			t.Fatalf("admin scope missing %s", p)
		}
		if !contains(AllPermissions(), p) {
			t.Fatalf("AllPermissions missing %s", p)
		}
	}
	if !contains(explicitLink, PermCasesLinkChange) {
		t.Fatal("explicit cases:link_change scope missing")
	}
	if !contains(explicitEval, PermScansEvaluate) {
		t.Fatal("explicit scans:evaluate scope missing")
	}

	// New permissions classify as write scopes.
	for _, p := range newPerms {
		scopes := ScopesFromPermissions([]string{p})
		if !contains(scopes, "write") {
			t.Fatalf("ScopesFromPermissions(%s) = %v, want write", p, scopes)
		}
		if contains(scopes, "read") {
			t.Fatalf("ScopesFromPermissions(%s) = %v, unexpected read", p, scopes)
		}
	}
}

func TestDigestValidation(t *testing.T) {
	validCommit := []string{
		"sha1:" + strings.Repeat("a", 40),
		"sha256:" + strings.Repeat("0", 64),
	}
	for _, d := range validCommit {
		if !ValidCommitDigest(d) {
			t.Fatalf("ValidCommitDigest(%q) = false, want true", d)
		}
	}
	invalidCommit := []string{
		"",
		"sha1:" + strings.Repeat("A", 40),
		"sha1:" + strings.Repeat("a", 39),
		"sha256:" + strings.Repeat("a", 63),
		"sha256:" + strings.Repeat("g", 64),
		"sha512:" + strings.Repeat("a", 128),
		strings.Repeat("a", 40),
	}
	for _, d := range invalidCommit {
		if ValidCommitDigest(d) {
			t.Fatalf("ValidCommitDigest(%q) = true, want false", d)
		}
	}

	if !ValidArtifactDigest("") {
		t.Fatal("empty artifact digest should be allowed")
	}
	validArtifact := []string{
		"sha256:" + strings.Repeat("f", 64),
		"sha384:" + strings.Repeat("a", 96),
		"sha512:" + strings.Repeat("0", 128),
	}
	for _, d := range validArtifact {
		if !ValidArtifactDigest(d) {
			t.Fatalf("ValidArtifactDigest(%q) = false, want true", d)
		}
	}
	invalidArtifact := []string{
		"sha1:" + strings.Repeat("a", 40),
		"sha256:" + strings.Repeat("A", 64),
		"sha256:" + strings.Repeat("a", 65),
		"sha384:" + strings.Repeat("a", 95),
		"sha512:" + strings.Repeat("z", 128),
	}
	for _, d := range invalidArtifact {
		if ValidArtifactDigest(d) {
			t.Fatalf("ValidArtifactDigest(%q) = true, want false", d)
		}
	}
}

func TestCaseStateAndResolutionValidation(t *testing.T) {
	states := []CaseState{
		CaseStateOpen, CaseStateInvestigating, CaseStateChangeProposed,
		CaseStateDeployed, CaseStateVerificationBlocked, CaseStateVerified,
		CaseStateClosed, CaseStateAcceptedRisk,
	}
	for _, s := range states {
		if !ValidCaseState(s) {
			t.Fatalf("ValidCaseState(%q) = false, want true", s)
		}
	}
	if ValidCaseState("bogus") || ValidCaseState("") {
		t.Fatal("invalid case state accepted")
	}
	if IsActiveCaseState(CaseStateClosed) {
		t.Fatal("closed case must not be active")
	}
	if !IsActiveCaseState(CaseStateVerified) {
		t.Fatal("verified case must be active")
	}
	if IsActiveCaseState("bogus") {
		t.Fatal("invalid case state must not be active")
	}

	for _, k := range []string{CaseResolutionManual, CaseResolutionFalsePositive, CaseResolutionMitigated, CaseResolutionWontFix} {
		if !ValidManualResolutionKind(k) {
			t.Fatalf("ValidManualResolutionKind(%q) = false, want true", k)
		}
	}
	for _, k := range []string{CaseResolutionVerified, "", "other"} {
		if ValidManualResolutionKind(k) {
			t.Fatalf("ValidManualResolutionKind(%q) = true, want false", k)
		}
	}
}

func TestCaseKindAndScopeValidation(t *testing.T) {
	for _, k := range []CaseKind{CaseKindPackage, CaseKindContainerPackage, CaseKindPort, CaseKindSSH, CaseKindTLS, CaseKindFallback} {
		if !ValidCaseKind(k) {
			t.Fatalf("ValidCaseKind(%q) = false", k)
		}
	}
	if ValidCaseKind("other") {
		t.Fatal("invalid case kind accepted")
	}
	for _, s := range []MaintenanceWindowScope{MaintenanceScopeWorkspace, MaintenanceScopeHost, MaintenanceScopeTags} {
		if !ValidMaintenanceWindowScope(s) {
			t.Fatalf("ValidMaintenanceWindowScope(%q) = false", s)
		}
	}
	if ValidMaintenanceWindowScope("other") {
		t.Fatal("invalid maintenance scope accepted")
	}
}

func TestCaseOpenedDeliveryAndEvidenceMetaJSON(t *testing.T) {
	if DeliveryKindCaseOpened != "case_opened" {
		t.Fatalf("unexpected case opened delivery kind %q", DeliveryKindCaseOpened)
	}
	meta := SnapshotEvidenceMeta{
		WorkspaceID:        "ws-1",
		SnapshotID:         "snap-1",
		HostID:             "host-1",
		CollectorsJSON:     "{}",
		OSVFailed:          true,
		OSVOutcomeRecorded: true,
		CollectedAtPresent: true,
		CreatedMs:          123,
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"osv_outcome_recorded":true`) || !strings.Contains(string(raw), `"collected_at_present":true`) {
		t.Fatalf("missing new evidence meta fields in json: %s", raw)
	}
	var decoded SnapshotEvidenceMeta
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded != meta {
		t.Fatalf("round trip mismatch: %+v", decoded)
	}
	zeroRaw, err := json.Marshal(SnapshotEvidenceMeta{WorkspaceID: "ws-1", SnapshotID: "snap-1", HostID: "host-1", CollectorsJSON: "{}"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(zeroRaw), "osv_outcome_recorded") || strings.Contains(string(zeroRaw), "collected_at_present") {
		t.Fatalf("zero evidence meta fields should be omitted: %s", zeroRaw)
	}
}

func TestProofClosureAndFixRequirementJSON(t *testing.T) {
	firstSeen := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	finding := CaseProofClosureFinding{
		FindingID:   "f-1",
		Fingerprint: "fp-1",
		RuleID:      "rule-1",
		Category:    CategoryCVE,
		Title:       "title",
		Severity:    SeverityHigh,
		CVEs:        []string{"CVE-2026-0001"},
		FirstSeenAt: firstSeen,
		HostID:      "host-1",
		Hostname:    "host.example",
	}
	raw, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	var decoded CaseProofClosureFinding
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.FindingID != finding.FindingID || decoded.Category != finding.Category ||
		decoded.Severity != finding.Severity || !decoded.FirstSeenAt.Equal(firstSeen) ||
		len(decoded.CVEs) != 1 || decoded.CVEs[0] != "CVE-2026-0001" {
		t.Fatalf("closure finding round trip mismatch: %+v", decoded)
	}
	if MaxProofClosureFindingsJSONBytes != 64<<10 {
		t.Fatalf("unexpected closure findings limit %d", MaxProofClosureFindingsJSONBytes)
	}

	req := PackageFixRequirement{
		AdvisoryID:           "adv-1",
		Ecosystem:            "npm",
		PackageName:          "pkg",
		Manager:              "npm",
		ImageID:              "sha256:" + strings.Repeat("a", 64),
		RequiredFixedVersion: "1.2.3",
	}
	reqRaw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reqRaw), `"manager":"npm"`) || !strings.Contains(string(reqRaw), `"image_id":"sha256:`) {
		t.Fatalf("missing optional fix requirement target fields: %s", reqRaw)
	}

	proofRaw, err := json.Marshal(CaseProof{ClosureFindingsJSON: `[{"finding_id":"f-1"}]`})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(proofRaw), "ClosureFindingsJSON") || strings.Contains(string(proofRaw), "finding_id") {
		t.Fatalf("closure findings json must not serialize on CaseProof: %s", proofRaw)
	}
}
