package ocsf

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var testNow = time.Date(2026, 12, 27, 4, 0, 0, 0, time.UTC)

func testFinding(category models.FindingCategory, cves []string, sev models.Severity) models.Finding {
	return models.Finding{
		ID:          "f_test_1",
		WorkspaceID: "ws_test",
		HostID:      "host_1",
		Hostname:    "web-01",
		Fingerprint: "fp_test_1",
		RuleID:      "rule_test_1",
		Category:    category,
		Severity:    sev,
		Status:      models.FindingStatusOpen,
		Title:       "Test finding " + string(category),
		Description: "A test finding description",
		Evidence: map[string]any{
			"package":   "openssl",
			"version":   "3.0.13",
			"ecosystem": "ubuntu",
			"arch":      "amd64",
		},
		Remediation: "Update openssl",
		CVEIDs:      cves,
		Controls:    []string{"cis:1.1.1"},
		KEV:         true,
		FirstSeenAt: testNow.Add(-48 * time.Hour),
		LastSeenAt:  testNow.Add(-1 * time.Hour),
	}
}

func testRuntimeEvent(sev models.Severity) models.RuntimeEvent {
	return models.RuntimeEvent{
		ID:             "re_test_1",
		WorkspaceID:    "ws_test",
		HostID:         "host_1",
		Hostname:       "web-01",
		Timestamp:      testNow,
		Kind:           models.RuntimeKindExec,
		Severity:       sev,
		RuleID:         "runtime_rule_1",
		RuleTitle:      "Suspicious shell execution",
		MITRETechnique: "T1059",
		PID:            4242,
		PPID:           1000,
		UID:            1000,
		Comm:           "sh",
		Exe:            "/bin/sh",
		Args:           "sh -c echo hello",
		ContainerID:    "ctr_123",
		DestIP:         "10.0.0.5",
		DestPort:       443,
		FilePath:       "/tmp/payload.sh",
		SensorMode:     models.RuntimeModeCoreEBPF,
	}
}

func testCase(findingID string) models.Case {
	return models.Case{
		WorkspaceID:        "ws_test",
		ID:                 "case_1",
		HostID:             "host_1",
		Hostname:           "web-01",
		CaseKeyHex:         "deadbeef",
		Episode:            2,
		Kind:               models.CaseKindPackage,
		Target:             models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl", Ecosystem: "ubuntu"},
		State:              models.CaseStateInvestigating,
		Severity:           models.SeverityHigh,
		CreatedMs:          testNow.Add(-2 * time.Hour).UnixMilli(),
		UpdatedMs:          testNow.Add(-10 * time.Minute).UnixMilli(),
		LastSeenMs:         testNow.Add(-5 * time.Minute).UnixMilli(),
		AcknowledgedBy:     "user_1",
		ActiveFindingCount: 1,
	}
}

func testProof() *models.CaseProof {
	return &models.CaseProof{
		WorkspaceID:         "ws_test",
		ID:                  "proof_1",
		CaseID:              "case_1",
		ChangeID:            "change_1",
		SnapshotID:          "snap_1",
		HostRevision:        7,
		PredicateVersion:    2,
		VerifierVersion:     "verifier-1",
		ObservedMs:          testNow.Add(-2 * time.Minute).UnixMilli(),
		VerifiedMs:          testNow.Add(-1 * time.Minute).UnixMilli(),
		MemberHashHex:       "aabb",
		EvidenceHashHex:     "ccdd",
		PayloadHashHex:      "eeff",
		SignatureB64:        "c2ln",
		SigningKeyID:        "key-1",
		GovernanceEventID:   "evt-governance-1",
		GovernanceSeq:       42,
		GovernanceEntryHex:  "1234",
		ClosureFindingsJSON: `[{"finding_id":"f_test_1","fingerprint":"fp_test_1","rule_id":"rule_test_1","category":"cve","title":"Patched","severity":"high","cves":["CVE-2024-12345"],"first_seen_at":"2026-12-25T04:00:00Z","host_id":"host_1","hostname":"web-01"}]`,
	}
}

func testComplianceFrameworkControl() compliance.FrameworkControlResult {
	return compliance.FrameworkControlResult{
		ControlID:      "AC-1",
		Section:        "Access Control",
		Title:          "Policy and Procedures",
		Description:    "Maintain access control policy",
		EvidenceMode:   compliance.EvidenceModeAutomated,
		Status:         compliance.FrameworkStatusFail,
		EvidenceFields: []string{"fips_enabled", "auditd_active"},
		Remediation:    "Enable FIPS mode",
		PassedHosts:    1,
		FailedHosts:    2,
		UnknownHosts:   0,
		ManualHosts:    0,
		HostEvidence: []compliance.HostControlEvidence{
			{HostID: "host_1", Hostname: "web-01", Status: compliance.FrameworkStatusFail, Summary: "FIPS disabled"},
		},
	}
}

func TestMapFindingVulnerabilityClass2002(t *testing.T) {
	f := testFinding(models.CategoryCVE, []string{"CVE-2024-0001", "GHSA-aaaa-bbbb", "CVE-2023-12345", "cve-2024-0001"}, models.SeverityCritical)
	f.Evidence["fix_available"] = true
	ev := MapFinding(f, "ws_test", testNow)
	if ev.ClassUID != ClassUIDVulnerabilityFinding || ev.CategoryUID != CategoryUIDFindings {
		t.Fatalf("class_uid=%d category_uid=%d", ev.ClassUID, ev.CategoryUID)
	}
	if ev.TypeUID != 200201 {
		t.Fatalf("type_uid=%d want 200201", ev.TypeUID)
	}
	if ev.Finding != nil || ev.FindingInfo == nil {
		t.Fatal("2002 must emit finding_info without finding")
	}
	if len(ev.Vulnerabilities) != 2 {
		t.Fatalf("vulnerabilities len=%d", len(ev.Vulnerabilities))
	}
	if ev.Vulnerabilities[0].CVE.UID != "CVE-2023-12345" || ev.Vulnerabilities[1].CVE.UID != "CVE-2024-0001" {
		t.Fatalf("cves not sorted: %+v", ev.Vulnerabilities)
	}
	for _, v := range ev.Vulnerabilities {
		if !v.IsExploitAvailable {
			t.Fatal("KEV finding must set is_exploit_available")
		}
		if v.Remediation == nil || v.Remediation.Desc != f.Remediation {
			t.Fatalf("remediation=%+v", v.Remediation)
		}
		if len(v.AffectedPackages) != 1 || v.AffectedPackages[0].Name != "openssl" || v.AffectedPackages[0].Version != "3.0.13" {
			t.Fatalf("affected packages=%+v", v.AffectedPackages)
		}
	}
	advisories, _ := ev.Unmapped["advisory_ids"].([]string)
	if len(advisories) != 1 || advisories[0] != "GHSA-AAAA-BBBB" {
		t.Fatalf("advisory_ids=%#v", ev.Unmapped["advisory_ids"])
	}
	if err := ValidateEvent(ev); err != nil {
		t.Fatalf("ValidateEvent: %v", err)
	}
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		t.Fatalf("MarshalDeterministic: %v", err)
	}
	raw2, err := MarshalDeterministic(ev)
	if err != nil || !bytes.Equal(raw, raw2) {
		t.Fatal("serialization must be deterministic")
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["finding_info"]; !ok {
		t.Fatal("2002 JSON must include finding_info")
	}
	if _, ok := decoded["vulnerabilities"]; !ok {
		t.Fatal("2002 JSON must include vulnerabilities")
	}
}

func TestMapFindingNonCVEFallbackTo2001(t *testing.T) {
	f := testFinding(models.CategoryCVE, []string{"GHSA-aaaa-bbbb", "GO-2024-0001"}, models.SeverityHigh)
	f.Evidence["vulnerabilities"] = []string{"GHSA-aaaa-bbbb", "GO-2024-0001"}
	ev := MapFinding(f, "ws_test", testNow)
	if ev.ClassUID != ClassUIDSecurityFinding || ev.TypeUID != 200101 {
		t.Fatalf("class_uid=%d type_uid=%d", ev.ClassUID, ev.TypeUID)
	}
	if ev.Finding == nil || ev.FindingInfo != nil || len(ev.FindingInfoList) != 0 {
		t.Fatal("2001 must use finding object and never finding_info")
	}
	if ev.Finding.UID == "" || ev.Finding.Title == "" || ev.Finding.Desc == "" || len(ev.Finding.Types) == 0 || ev.Finding.CreatedTime <= 0 || ev.Finding.ModifiedTime <= 0 {
		t.Fatalf("finding object missing required fields: %+v", ev.Finding)
	}
	if ev.StateID != stateIDNew || ev.State != "New" {
		t.Fatalf("state=%d/%q", ev.StateID, ev.State)
	}
	if len(ev.Resources) == 0 || ev.Compliance == nil {
		t.Fatal("2001 requires resources and compliance")
	}
	advisories, _ := ev.Unmapped["advisory_ids"].([]string)
	if len(advisories) != 2 || advisories[0] != "GHSA-AAAA-BBBB" || advisories[1] != "GO-2024-0001" {
		t.Fatalf("advisory_ids=%#v", ev.Unmapped["advisory_ids"])
	}
	if err := ValidateEvent(ev); err != nil {
		t.Fatalf("ValidateEvent: %v", err)
	}
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["finding_info"]; ok {
		t.Fatal("class 2001 must not emit top-level finding_info")
	}
	if _, ok := decoded["finding"]; !ok {
		t.Fatal("class 2001 must emit finding object")
	}
	if _, ok := decoded["state_id"]; !ok {
		t.Fatal("class 2001 must emit state_id")
	}
	if _, ok := decoded["state"]; !ok {
		t.Fatal("class 2001 must emit state")
	}
}

func TestOCSF130StructuredObjectsAndEnums(t *testing.T) {
	vulnEv := MapFinding(testFinding(models.CategoryCVE, []string{"CVE-2024-0001"}, models.SeverityHigh), "ws_test", testNow)
	raw, err := MarshalDeterministic(vulnEv)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	vulns, ok := decoded["vulnerabilities"].([]any)
	if !ok || len(vulns) != 1 {
		t.Fatalf("vulnerabilities=%#v", decoded["vulnerabilities"])
	}
	vuln := vulns[0].(map[string]any)
	remediation, ok := vuln["remediation"].(map[string]any)
	if !ok {
		t.Fatalf("remediation must be an object, got %#v", vuln["remediation"])
	}
	if remediation["desc"] != "Update openssl" {
		t.Fatalf("remediation desc=%#v", remediation["desc"])
	}
	pkgs, ok := vuln["affected_packages"].([]any)
	if !ok || len(pkgs) != 1 {
		t.Fatalf("affected_packages=%#v", vuln["affected_packages"])
	}
	pkg := pkgs[0].(map[string]any)
	if pkg["version"] != "3.0.13" {
		t.Fatalf("package version=%#v", pkg["version"])
	}

	runtimeEv := MapRuntimeEvent(testRuntimeEvent(models.SeverityHigh), "ws_test")
	rraw, err := MarshalDeterministic(runtimeEv)
	if err != nil {
		t.Fatal(err)
	}
	var rdecoded map[string]any
	if err := json.Unmarshal(rraw, &rdecoded); err != nil {
		t.Fatal(err)
	}
	findingInfo := rdecoded["finding_info"].(map[string]any)
	attacks, ok := findingInfo["attacks"].([]any)
	if !ok || len(attacks) != 1 {
		t.Fatalf("attacks=%#v", findingInfo["attacks"])
	}
	attack := attacks[0].(map[string]any)
	technique, ok := attack["technique"].(map[string]any)
	if !ok {
		t.Fatalf("technique must be an object, got %#v", attack["technique"])
	}
	if technique["uid"] != "T1059" || technique["name"] != "T1059" {
		t.Fatalf("technique=%#v", technique)
	}

	f := testFinding(models.CategoryCVE, []string{"CVE-2024-0001"}, models.SeverityHigh)
	delete(f.Evidence, "version")
	noVersionEv := MapFinding(f, "ws_test", testNow)
	if noVersionEv.Vulnerabilities[0].AffectedPackages[0].Version != "unknown" {
		t.Fatalf("missing package version fallback=%q", noVersionEv.Vulnerabilities[0].AffectedPackages[0].Version)
	}
	if err := ValidateEvent(noVersionEv); err != nil {
		t.Fatalf("fallback package version must validate: %v", err)
	}

	baseEvents := map[string]Event{
		"2002": MapFinding(testFinding(models.CategoryCVE, []string{"CVE-2024-0001"}, models.SeverityHigh), "ws_test", testNow),
		"2003": MapComplianceControl(models.ComplianceControlAssessment{ControlID: "1.1", Family: "access_control", Status: models.ControlOutcomeFail, OpenFindings: 3}, "ws_test", testNow),
		"2004": MapRuntimeEvent(testRuntimeEvent(models.SeverityHigh), "ws_test"),
	}
	for classID, ev := range baseEvents {
		if ev.StatusID != findingStatusIDNew || ev.Status != "New" {
			t.Fatalf("%s status=%d/%q", classID, ev.StatusID, ev.Status)
		}
		for id, label := range map[int]string{
			findingStatusIDUnknown:    "Unknown",
			findingStatusIDNew:        "New",
			findingStatusIDInProgress: "In Progress",
			findingStatusIDSuppressed: "Suppressed",
			findingStatusIDResolved:   "Resolved",
			findingStatusIDOther:      "Other",
		} {
			allowed := ev
			allowed.StatusID = id
			allowed.Status = label
			if err := ValidateEvent(allowed); err != nil {
				t.Fatalf("%s rejected valid status %d/%q: %v", classID, id, label, err)
			}
		}
		for _, bad := range []struct {
			id    int
			label string
		}{
			{5, "Archived"},
			{1, "Success"},
			{2, "Failure"},
			{6, "Bogus"},
			{99, "New"},
		} {
			rejected := ev
			rejected.StatusID = bad.id
			rejected.Status = bad.label
			if err := ValidateEvent(rejected); err == nil {
				t.Fatalf("%s accepted invalid finding status %d/%q", classID, bad.id, bad.label)
			}
		}
	}
}

func TestMapFindingNonCVEAndSuppressedStates(t *testing.T) {
	f := testFinding(models.CategoryExposure, nil, models.SeverityMedium)
	ev := MapFinding(f, "ws_test", testNow)
	if ev.ClassUID != ClassUIDSecurityFinding {
		t.Fatalf("class_uid=%d", ev.ClassUID)
	}
	f.Status = models.FindingStatusSuppressed
	ev = MapFinding(f, "ws_test", testNow)
	if ev.StateID != stateIDSuppressed || ev.State != "Suppressed" {
		t.Fatalf("state=%d/%q", ev.StateID, ev.State)
	}
	f.Status = models.FindingStatusResolved
	f.ResolvedAt = &testNow
	ev = MapFinding(f, "ws_test", testNow)
	if ev.StateID != stateIDResolved || ev.State != "Resolved" {
		t.Fatalf("state=%d/%q", ev.StateID, ev.State)
	}
	if err := ValidateEvent(ev); err != nil {
		t.Fatal(err)
	}
}

func TestMapRuntimeEventClass2004(t *testing.T) {
	re := testRuntimeEvent(models.SeverityHigh)
	ev := MapRuntimeEvent(re, "ws_test")
	if ev.ClassUID != ClassUIDDetectionFinding || ev.TypeUID != 200401 {
		t.Fatalf("class_uid=%d type_uid=%d", ev.ClassUID, ev.TypeUID)
	}
	if ev.FindingInfo == nil || ev.FindingInfo.Analytic == nil {
		t.Fatal("2004 requires finding_info and analytic")
	}
	if ev.FindingInfo.Analytic.UID != re.RuleID || ev.FindingInfo.Analytic.TypeID != 1 || ev.FindingInfo.Analytic.Name == "" {
		t.Fatalf("analytic=%+v", ev.FindingInfo.Analytic)
	}
	if len(ev.FindingInfo.Attacks) != 1 {
		t.Fatalf("attacks=%+v", ev.FindingInfo.Attacks)
	}
	if ev.FindingInfo.Attacks[0].Technique == nil || ev.FindingInfo.Attacks[0].Technique.UID != "T1059" || ev.FindingInfo.Attacks[0].Technique.Name != "T1059" {
		t.Fatalf("attack technique=%+v", ev.FindingInfo.Attacks[0].Technique)
	}
	if ev.StatusID != findingStatusIDNew || ev.Status != "New" {
		t.Fatalf("status=%d/%q", ev.StatusID, ev.Status)
	}
	if len(ev.Evidences) != 1 {
		t.Fatalf("evidences=%d", len(ev.Evidences))
	}
	e := ev.Evidences[0]
	if e.Process == nil || e.Process.PID != 4242 || e.Process.CmdLine == "" {
		t.Fatalf("process evidence=%+v", e.Process)
	}
	if e.File == nil || e.File.Path != "/tmp/payload.sh" {
		t.Fatalf("file evidence=%+v", e.File)
	}
	if e.DstEndpoint == nil || e.DstEndpoint.IP != "10.0.0.5" || e.DstEndpoint.Port != 443 {
		t.Fatalf("network evidence=%+v", e.DstEndpoint)
	}
	if e.Container == nil || e.Container.UID != "ctr_123" {
		t.Fatalf("container evidence=%+v", e.Container)
	}
	if ev.Device == nil || ev.Device.UID != re.HostID || ev.Device.Hostname != re.Hostname {
		t.Fatalf("device=%+v", ev.Device)
	}
	if err := ValidateEvent(ev); err != nil {
		t.Fatalf("ValidateEvent: %v", err)
	}
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["finding_info"]; !ok {
		t.Fatal("missing finding_info")
	}
	if _, ok := decoded["evidences"]; !ok {
		t.Fatal("missing evidences")
	}
	if _, ok := decoded["device"]; !ok {
		t.Fatal("missing device")
	}
	if _, ok := decoded["attacks"]; ok {
		t.Fatal("attacks must live under finding_info, not top-level")
	}
}

func TestMapCaseClass2005(t *testing.T) {
	c := testCase("f_test_1")
	ev := MapCase(c, testProof(), "ws_test")
	if ev.ClassUID != ClassUIDIncidentFinding || ev.TypeUID != 200501 {
		t.Fatalf("class_uid=%d type_uid=%d", ev.ClassUID, ev.TypeUID)
	}
	if len(ev.FindingInfoList) == 0 {
		t.Fatal("finding_info_list must be non-empty")
	}
	if ev.StatusID != incidentStatusInProg || ev.Status != "In Progress" {
		t.Fatalf("status=%d/%q", ev.StatusID, ev.Status)
	}
	if ev.PriorityID != 3 || ev.Priority != "High" {
		t.Fatalf("priority=%d/%q", ev.PriorityID, ev.Priority)
	}
	if ev.Assignee == nil && ev.AssigneeGroup == nil {
		t.Fatal("assignee or assignee_group required")
	}
	if ev.Assignee == nil || ev.Assignee.UID != "user_1" {
		t.Fatalf("assignee=%+v", ev.Assignee)
	}
	if ev.Unmapped["case_key"] != "deadbeef" || ev.Unmapped["episode"] != 2 || ev.Unmapped["kind"] != "package" {
		t.Fatalf("unmapped=%#v", ev.Unmapped)
	}
	proofAny, ok := ev.Unmapped["proof"].(map[string]any)
	if !ok || proofAny["id"] != "proof_1" {
		t.Fatalf("proof summary=%#v", ev.Unmapped["proof"])
	}
	if err := ValidateEvent(ev); err != nil {
		t.Fatalf("ValidateEvent: %v", err)
	}
	c.AcknowledgedBy = ""
	ev = MapCase(c, nil, "ws_test")
	if ev.AssigneeGroup == nil {
		t.Fatal("assignee_group fallback required")
	}
	if _, ok := ev.Unmapped["proof"]; ok {
		t.Fatal("proof summary must be absent without proof")
	}
	if err := ValidateEvent(ev); err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	list, ok := decoded["finding_info_list"].([]any)
	if !ok || len(list) == 0 {
		t.Fatal("finding_info_list must be a non-empty array")
	}
	if _, ok := decoded["status_id"]; !ok {
		t.Fatal("missing status_id")
	}
	if _, ok := decoded["priority_id"]; !ok {
		t.Fatal("missing priority_id")
	}
	if _, ok := decoded["assignee"]; !ok {
		if _, ok := decoded["assignee_group"]; !ok {
			t.Fatal("missing assignee and assignee_group")
		}
	}
}

func TestMapComplianceClasses2003(t *testing.T) {
	a := models.ComplianceControlAssessment{ControlID: "1.1", Family: "access_control", Status: models.ControlOutcomeFail, OpenFindings: 3}
	ev := MapComplianceControl(a, "ws_test", testNow)
	if ev.ClassUID != ClassUIDComplianceFinding || ev.TypeUID != 200301 {
		t.Fatalf("class_uid=%d type_uid=%d", ev.ClassUID, ev.TypeUID)
	}
	if ev.FindingInfo == nil || ev.Compliance == nil || len(ev.Resources) == 0 {
		t.Fatal("2003 requires finding_info, compliance, resources")
	}
	if ev.Compliance.Control != "1.1" || ev.Compliance.Status != "Fail" || ev.Compliance.StatusID != complianceStatusFail {
		t.Fatalf("compliance=%+v", ev.Compliance)
	}
	if err := ValidateEvent(ev); err != nil {
		t.Fatalf("ValidateEvent control: %v", err)
	}
	fw := testComplianceFrameworkControl()
	fwev := MapComplianceFrameworkControl("nist_800_53", fw, "ws_test", testNow)
	if fwev.ClassUID != ClassUIDComplianceFinding {
		t.Fatalf("class_uid=%d", fwev.ClassUID)
	}
	if fwev.Compliance == nil || len(fwev.Compliance.Standards) != 1 || fwev.Compliance.Standards[0] != "nist_800_53" {
		t.Fatalf("standards=%+v", fwev.Compliance)
	}
	if fwev.Compliance.Control != "AC-1" || fwev.Compliance.Status != "Fail" {
		t.Fatalf("compliance=%+v", fwev.Compliance)
	}
	if len(fwev.Resources) < 2 || fwev.Resources[1].UID != "host_1" {
		t.Fatalf("resources=%+v", fwev.Resources)
	}
	if err := ValidateEvent(fwev); err != nil {
		t.Fatalf("ValidateEvent framework: %v", err)
	}
	notApplicable := MapComplianceControl(models.ComplianceControlAssessment{ControlID: "2.1", Family: "x", Status: models.ControlOutcomeNotApplicable}, "ws_test", testNow)
	if err := ValidateEvent(notApplicable); err != nil {
		t.Fatalf("not applicable ValidateEvent: %v", err)
	}
}

func TestValidateEventRejectsInvalidSchemas(t *testing.T) {
	base := MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow)
	baseRaw, _ := json.Marshal(base)
	var baseMap map[string]any
	_ = json.Unmarshal(baseRaw, &baseMap)

	cases := []struct {
		name   string
		mutate func(ev *Event)
	}{
		{"wrong_metadata_version", func(ev *Event) { ev.Metadata.Version = "1.2.0" }},
		{"missing_product", func(ev *Event) { ev.Metadata.Product.Name = "" }},
		{"zero_time", func(ev *Event) { ev.Time = 0 }},
		{"wrong_category", func(ev *Event) { ev.CategoryUID = 1 }},
		{"wrong_class", func(ev *Event) { ev.ClassUID = 2999 }},
		{"wrong_type_uid", func(ev *Event) { ev.TypeUID = 200199 }},
		{"missing_severity", func(ev *Event) { ev.Severity = "" }},
		{"bad_status", func(ev *Event) { ev.Status = "Nope" }},
		{"2001_with_finding_info", func(ev *Event) {
			ev.FindingInfo = &FindingInfo{UID: "x", Title: "x", Types: []string{"x"}, CreatedTime: 1, ModifiedTime: 1}
		}},
		{"2001_missing_finding", func(ev *Event) { ev.Finding = nil }},
		{"2001_missing_state", func(ev *Event) { ev.StateID = 0; ev.State = "" }},
		{"2001_bad_state", func(ev *Event) { ev.State = "Bogus" }},
		{"2001_missing_compliance", func(ev *Event) { ev.Compliance = nil }},
		{"2001_missing_resources", func(ev *Event) { ev.Resources = nil }},
		{"2002_missing_vulnerabilities", func(ev *Event) {
			ev.ClassUID = ClassUIDVulnerabilityFinding
			ev.TypeUID = 200201
			ev.Finding = nil
			ev.StateID = 0
			ev.State = ""
			ev.Compliance = nil
			ev.FindingInfo = &FindingInfo{UID: "x", Title: "x", Types: []string{"x"}, CreatedTime: 1, ModifiedTime: 1}
		}},
		{"2003_missing_compliance", func(ev *Event) {
			ev.ClassUID = ClassUIDComplianceFinding
			ev.TypeUID = 200301
			ev.Finding = nil
			ev.StateID = 0
			ev.State = ""
			ev.Compliance = nil
			ev.FindingInfo = &FindingInfo{UID: "x", Title: "x", Types: []string{"x"}, CreatedTime: 1, ModifiedTime: 1}
		}},
		{"2004_missing_evidences", func(ev *Event) {
			ev.ClassUID = ClassUIDDetectionFinding
			ev.TypeUID = 200401
			ev.Finding = nil
			ev.StateID = 0
			ev.State = ""
			ev.Compliance = nil
			ev.FindingInfo = &FindingInfo{UID: "x", Title: "x", Types: []string{"x"}, CreatedTime: 1, ModifiedTime: 1, Analytic: &Analytic{UID: "a", Name: "a", TypeID: 1}}
			ev.Device = &Device{UID: "d", TypeID: 1}
		}},
		{"2005_empty_finding_list", func(ev *Event) {
			ev.ClassUID = ClassUIDIncidentFinding
			ev.TypeUID = 200501
			ev.StatusID = incidentStatusNew
			ev.Status = "New"
			ev.PriorityID = 1
			ev.Finding = nil
			ev.StateID = 0
			ev.State = ""
			ev.Compliance = nil
			ev.Resources = nil
		}},
		{"2005_missing_assignee", func(ev *Event) {
			ev.ClassUID = ClassUIDIncidentFinding
			ev.TypeUID = 200501
			ev.StatusID = incidentStatusNew
			ev.Status = "New"
			ev.PriorityID = 1
			ev.Finding = nil
			ev.StateID = 0
			ev.State = ""
			ev.Compliance = nil
			ev.Resources = nil
			ev.FindingInfoList = []FindingInfo{{UID: "c", Title: "c", Types: []string{"case"}, CreatedTime: 1, ModifiedTime: 1}}
		}},
	}
	if len(baseMap) == 0 {
		t.Fatal("fixture setup")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := base
			tc.mutate(&ev)
			if err := ValidateEvent(ev); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestDeepSecretScrubbing(t *testing.T) {
	f := testFinding(models.CategoryExposure, nil, models.SeverityHigh)
	f.Title = "Leaked token ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	f.RemediationCmd = "curl -H 'Authorization: Bearer supersecrettoken123456' --password=hunter2 https://user:topsecret@example.com/api?token=querysecret123"
	f.Evidence = map[string]any{
		"package": "openssl",
		"nested": map[string]any{
			"command": "mysql -u root --password=dbpassword123 -p" + "s3cr3t",
			"url":     "https://admin:urlpassword@db.example.com/connect?api_key=keysecret123",
			"pem":     "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----",
			"list":    []any{"Authorization: Bearer listsecret123456", map[string]any{"inner": "token=innersecret123"}},
		},
	}
	ev := MapFinding(f, "ws_test", testNow)
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, secretValue := range []string{
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"supersecrettoken123456",
		"hunter2",
		"topsecret",
		"querysecret123",
		"dbpassword123",
		"s3cr3t",
		"urlpassword",
		"keysecret123",
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
		"listsecret123456",
		"innersecret123",
	} {
		if strings.Contains(text, secretValue) {
			t.Fatalf("scrubbed event leaked secret %q in %s", secretValue, text)
		}
	}
	if !strings.Contains(text, collectorsRedacted()) {
		t.Fatalf("expected redaction marker in output: %s", text)
	}
	re := testRuntimeEvent(models.SeverityHigh)
	re.Args = "curl -u admin:runtimepass123 https://user:secret@example.com/?token=abc123"
	rev := MapRuntimeEvent(re, "ws_test")
	rraw, err := MarshalDeterministic(rev)
	if err != nil {
		t.Fatal(err)
	}
	rtext := string(rraw)
	for _, leaked := range []string{"runtimepass123", "user:secret", "abc123"} {
		if strings.Contains(rtext, leaked) {
			t.Fatalf("runtime event leaked %q", leaked)
		}
	}
	if rev.Evidences[0].Process == nil || !strings.Contains(rev.Evidences[0].Process.CmdLine, collectorsRedacted()) {
		t.Fatalf("runtime cmdline not scrubbed: %+v", rev.Evidences[0].Process)
	}
}

func TestSensitiveMapKeyOpaqueValueScrubbing(t *testing.T) {
	f := testFinding(models.CategoryExposure, nil, models.SeverityHigh)
	f.Evidence = map[string]any{
		"password": "plainpasswordvalue",
		"pass":     "plainpassvalue",
		"secret":   "plainsecretvalue",
		"token":    "plaintokenvalue",
		"nested": map[string]any{
			"api_key":       "opaqueapikeyvalue",
			"Authorization": "opaqueauthvalue",
			"private_key":   "opaqueprivatekeyvalue",
			"cookie":        "opaquecookievalue",
			"shared_key":    "opaquesharedkeyvalue",
			"access_key":    "opaqueaccesskeyvalue",
			"session_id":    "opaquesessionid",
			"signing_key":   "opaquesigningkeyvalue",
		},
		"list": []any{
			map[string]any{
				"credential": "opaquecredentialvalue",
				"bearer":     "opaquebearervalue",
				"password":   987654321,
			},
		},
		"safe": "safevalue",
	}
	ev := MapFinding(f, "ws_test", testNow)
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, leaked := range []string{
		"plainpasswordvalue",
		"plainpassvalue",
		"plainsecretvalue",
		"plaintokenvalue",
		"opaqueapikeyvalue",
		"opaqueauthvalue",
		"opaqueprivatekeyvalue",
		"opaquecookievalue",
		"opaquesharedkeyvalue",
		"opaqueaccesskeyvalue",
		"opaquesessionid",
		"opaquesigningkeyvalue",
		"opaquecredentialvalue",
		"opaquebearervalue",
		"987654321",
	} {
		if strings.Contains(text, leaked) {
			t.Fatalf("sensitive key scrubbing leaked %q in %s", leaked, text)
		}
	}
	if !strings.Contains(text, collectorsRedacted()) {
		t.Fatalf("expected redaction marker in %s", text)
	}
	if !strings.Contains(text, "safevalue") {
		t.Fatalf("non-sensitive value was unexpectedly removed: %s", text)
	}
}

func TestSensitiveKeyRedactsNestedStructures(t *testing.T) {
	type nestedSecret struct {
		Label string
		Inner struct{ Value string }
	}
	f := testFinding(models.CategoryExposure, nil, models.SeverityHigh)
	f.Evidence = map[string]any{
		"password": map[string]any{
			"nested": map[string]any{"leaf": "nested-leaf-secret"},
			"list":   []any{"list-secret-1", map[string]any{"deep": "list-deep-secret"}},
			"count":  424242,
		},
		"secret": []any{
			map[string]any{"inner": "slice-secret-value"},
		},
		"credential": nestedSecret{Label: "struct-secret-label", Inner: struct{ Value string }{Value: "struct-inner-secret"}},
		"safe":       "safe-visible-value",
	}
	ev := MapFinding(f, "ws_test", testNow)
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, leaked := range []string{
		"nested-leaf-secret",
		"list-secret-1",
		"list-deep-secret",
		"424242",
		"slice-secret-value",
		"struct-secret-label",
		"struct-inner-secret",
	} {
		if strings.Contains(text, leaked) {
			t.Fatalf("sensitive key nested redaction leaked %q in %s", leaked, text)
		}
	}
	if !strings.Contains(text, collectorsRedacted()) {
		t.Fatalf("expected redaction marker in %s", text)
	}
	if !strings.Contains(text, "safe-visible-value") {
		t.Fatalf("non-sensitive value was unexpectedly removed: %s", text)
	}
}

func TestOCSF130RuntimeFileTypeAndAttackShape(t *testing.T) {
	ev := MapRuntimeEvent(testRuntimeEvent(models.SeverityHigh), "ws_test")
	if ev.Evidences[0].File == nil || ev.Evidences[0].File.TypeID != fileTypeRegular {
		t.Fatalf("evidence file type_id=%+v", ev.Evidences[0].File)
	}
	if ev.Evidences[0].Process == nil || ev.Evidences[0].Process.File == nil || ev.Evidences[0].Process.File.TypeID != fileTypeRegular {
		t.Fatalf("process file type_id missing: %+v", ev.Evidences[0].Process)
	}
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	findingInfo := decoded["finding_info"].(map[string]any)
	attacks := findingInfo["attacks"].([]any)
	attack := attacks[0].(map[string]any)
	if _, ok := attack["technique_id"]; ok {
		t.Fatalf("attack must not include unsupported technique_id: %#v", attack)
	}
	if _, ok := attack["technique"].(map[string]any); !ok {
		t.Fatalf("attack technique missing: %#v", attack)
	}
	invalidFile := ev
	invalidEvidences := append([]Evidence(nil), ev.Evidences...)
	invalidFileCopy := *ev.Evidences[0].File
	invalidFileCopy.TypeID = 0
	invalidEvidences[0].File = &invalidFileCopy
	invalidFile.Evidences = invalidEvidences
	if err := ValidateEvent(invalidFile); err == nil {
		t.Fatal("file without type_id must be rejected")
	}
	statusArchived := ev
	statusArchived.StatusID = 5
	statusArchived.Status = "Archived"
	if err := ValidateEvent(statusArchived); err == nil {
		t.Fatal("finding status_id 5/Archived must be rejected")
	}
}

func collectorsRedacted() string {
	return "[REDACTED]"
}

func TestSinkConfigValidationAndSSRF(t *testing.T) {
	validHTTP := map[string]string{"url": "https://sink.example.com/ingest", "token": "tok"}
	for _, kind := range []models.SIEMSinkKind{
		models.SIEMSinkSplunkHEC,
		models.SIEMSinkSentinel,
		models.SIEMSinkGoogleSecOps,
		models.SIEMSinkDatadog,
		models.SIEMSinkElastic,
	} {
		if err := ValidateSinkConfig(kind, validHTTP); err != nil {
			t.Fatalf("valid %s config rejected: %v", kind, err)
		}
	}
	syslogValid := map[string]string{"host": "127.0.0.1", "port": "6514"}
	if err := ValidateSinkConfig(models.SIEMSinkSyslogCEF, syslogValid); err != nil {
		t.Fatalf("valid syslog config rejected: %v", err)
	}

	bad := []struct {
		name string
		kind models.SIEMSinkKind
		cfg  map[string]string
	}{
		{"unsupported_kind", "kafka", validHTTP},
		{"missing_url", models.SIEMSinkSplunkHEC, map[string]string{"token": "tok"}},
		{"metadata_ip", models.SIEMSinkSplunkHEC, map[string]string{"url": "https://169.254.169.254/latest/meta-data", "token": "tok"}},
		{"metadata_host", models.SIEMSinkSentinel, map[string]string{"url": "https://metadata.google.internal/v1", "token": "tok"}},
		{"metadata_ipv6", models.SIEMSinkDatadog, map[string]string{"url": "https://[fd00:ec2::254]/x", "api_key": "k"}},
		{"userinfo_url", models.SIEMSinkElastic, map[string]string{"url": "https://user:pass@example.com/x", "api_key": "k"}},
		{"http_default_rejected", models.SIEMSinkSplunkHEC, map[string]string{"url": "http://127.0.0.1:8088/x", "token": "tok"}},
		{"http_public_rejected", models.SIEMSinkSplunkHEC, map[string]string{"url": "http://93.184.216.34/x", "token": "tok", "allow_insecure_http": "true"}},
		{"http_metadata_rejected", models.SIEMSinkSplunkHEC, map[string]string{"url": "http://169.254.169.254/x", "token": "tok", "allow_insecure_http": "true"}},
		{"bad_bool", models.SIEMSinkSplunkHEC, map[string]string{"url": "https://sink.example.com", "allow_insecure_http": "yes"}},
		{"control_chars", models.SIEMSinkSplunkHEC, map[string]string{"url": "https://sink.example.com", "token": "bad\r\nheader"}},
		{"syslog_missing_host", models.SIEMSinkSyslogCEF, map[string]string{"port": "6514"}},
		{"syslog_metadata_ip", models.SIEMSinkSyslogCEF, map[string]string{"host": "169.254.169.254"}},
		{"syslog_public_plaintext", models.SIEMSinkSyslogCEF, map[string]string{"host": "93.184.216.34", "allow_plaintext_tcp": "true"}},
		{"syslog_bad_port", models.SIEMSinkSyslogCEF, map[string]string{"host": "127.0.0.1", "port": "70000"}},
		{"syslog_bad_framing", models.SIEMSinkSyslogCEF, map[string]string{"host": "127.0.0.1", "framing": "json"}},
		{"syslog_bad_facility", models.SIEMSinkSyslogCEF, map[string]string{"host": "127.0.0.1", "facility": "99"}},
		{"syslog_bad_bool", models.SIEMSinkSyslogCEF, map[string]string{"host": "127.0.0.1", "allow_plaintext_tcp": "maybe"}},
		{"syslog_url_host", models.SIEMSinkSyslogCEF, map[string]string{"host": "https://sink.example.com"}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSinkConfig(tc.kind, tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	allowedHTTP := map[string]string{"url": "http://127.0.0.1:8088/x", "token": "tok", "allow_insecure_http": "true"}
	if err := ValidateSinkConfig(models.SIEMSinkSplunkHEC, allowedHTTP); err != nil {
		t.Fatalf("loopback http with opt-in rejected: %v", err)
	}
	allowedSyslog := map[string]string{"host": "127.0.0.1", "allow_plaintext_tcp": "true"}
	if err := ValidateSinkConfig(models.SIEMSinkSyslogCEF, allowedSyslog); err != nil {
		t.Fatalf("loopback plaintext syslog rejected: %v", err)
	}
	// Private and loopback classification helpers must reject public and metadata addresses.
	if plaintextAddrAllowed(mustAddr("8.8.8.8")) || plaintextAddrAllowed(mustAddr("169.254.169.254")) || plaintextAddrAllowed(mustAddr("100.64.0.1")) {
		t.Fatal("public, metadata, or CGNAT address allowed for plaintext")
	}
	for _, raw := range []string{"127.0.0.1", "::1", "10.1.2.3", "172.16.0.5", "192.168.1.10", "fd00::1"} {
		if !plaintextAddrAllowed(mustAddr(raw)) {
			t.Fatalf("private or loopback address %s rejected", raw)
		}
	}
}

func mustAddr(raw string) netip.Addr {
	a, err := netip.ParseAddr(raw)
	if err != nil {
		panic("bad addr " + raw)
	}
	return a
}

func TestSinkConfigMaskingAndCredentialTransferGuard(t *testing.T) {
	existing := map[string]string{
		"url":   "https://sink.example.com/ingest?token=urlsecret123",
		"token": "supersecret-token-1234",
	}
	masked := MaskSinkConfig(models.SIEMSinkSplunkHEC, existing)
	if masked["token"] == existing["token"] {
		t.Fatal("token was not masked")
	}
	if !strings.HasPrefix(masked["token"], secret.MaskedPrefix) && masked["token"] != secret.Masked {
		t.Fatalf("unexpected masked token format: %q", masked["token"])
	}
	if strings.Contains(masked["url"], "urlsecret123") {
		t.Fatalf("url secret not sanitized: %q", masked["url"])
	}
	if existing["token"] != "supersecret-token-1234" || strings.Contains(existing["url"], "REDACTED") {
		t.Fatal("MaskSinkConfig mutated input config")
	}

	incomingSame := map[string]string{
		"url":   masked["url"],
		"token": masked["token"],
	}
	merged, err := MergeSinkConfig(models.SIEMSinkSplunkHEC, existing, incomingSame)
	if err != nil {
		t.Fatalf("MergeSinkConfig same destination: %v", err)
	}
	if merged["token"] != existing["token"] {
		t.Fatalf("masked token was not resolved to existing value: %q", merged["token"])
	}
	if merged["url"] != existing["url"] {
		t.Fatalf("sanitized url was not restored: %q", merged["url"])
	}

	incomingMoved := map[string]string{
		"url":   "https://attacker.example.com/ingest",
		"token": masked["token"],
	}
	if _, err := MergeSinkConfig(models.SIEMSinkSplunkHEC, existing, incomingMoved); err == nil {
		t.Fatal("masked credential transferred to changed destination must be rejected")
	}
	incomingMovedFresh := map[string]string{
		"url":   "https://attacker.example.com/ingest",
		"token": "fresh-token-5678",
	}
	if _, err := MergeSinkConfig(models.SIEMSinkSplunkHEC, existing, incomingMovedFresh); err != nil {
		t.Fatalf("fresh credential with changed destination should be allowed: %v", err)
	}
	if _, err := MergeSinkConfig(models.SIEMSinkSplunkHEC, map[string]string{"url": "https://sink.example.com/ingest"}, map[string]string{"url": "https://sink.example.com/ingest", "token": secret.Masked}); err == nil {
		t.Fatal("masked credential with no existing value must be rejected")
	}
	incomingPartial := map[string]string{"sourcetype": "_json"}
	mergedPartial, err := MergeSinkConfig(models.SIEMSinkSplunkHEC, existing, incomingPartial)
	if err != nil {
		t.Fatalf("partial update failed: %v", err)
	}
	if mergedPartial["token"] != existing["token"] || mergedPartial["sourcetype"] != "_json" {
		t.Fatalf("partial merge result=%#v", mergedPartial)
	}
}

func TestMergeSinkConfigDestinationChangesDiscardCredentials(t *testing.T) {
	existing := map[string]string{
		"url":          "https://sink.example.com/ingest",
		"endpoint":     "https://endpoint.example.com/v1",
		"dce_endpoint": "https://dce.example.com/v1",
		"dcr_id":       "dcr-1",
		"stream_name":  "stream-1",
		"host":         "sink.example.com",
		"port":         "8443",
		"index":        "idx-1",
		"token":        "stored-token-1234",
		"api_key":      "stored-api-key-1234",
		"shared_key":   "stored-shared-key-1234",
	}
	changes := map[string]string{
		"url":          "https://changed.example.com/ingest",
		"endpoint":     "https://endpoint2.example.com/v1",
		"dce_endpoint": "https://dce2.example.com/v1",
		"dcr_id":       "dcr-2",
		"stream_name":  "stream-2",
		"host":         "changed.example.com",
		"port":         "9443",
		"index":        "idx-2",
	}
	for field, value := range changes {
		t.Run(field, func(t *testing.T) {
			merged, err := MergeSinkConfig(models.SIEMSinkSplunkHEC, existing, map[string]string{field: value})
			if err != nil {
				t.Fatalf("merge failed: %v", err)
			}
			for _, credential := range []string{"token", "api_key", "shared_key"} {
				if _, ok := merged[credential]; ok {
					t.Fatalf("%s change inherited stored credential %s", field, credential)
				}
			}
			if merged[field] != value {
				t.Fatalf("%s=%q want %q", field, merged[field], value)
			}
			maskedMerge, err := MergeSinkConfig(models.SIEMSinkSplunkHEC, existing, map[string]string{field: value, "token": secret.Masked})
			if err == nil {
				t.Fatalf("%s change accepted masked credential into changed destination: %#v", field, maskedMerge)
			}
			if !strings.Contains(strings.ToLower(err.Error()), "fresh") {
				t.Fatalf("%s change error must require fresh credentials: %v", field, err)
			}
		})
	}
	syslogExisting := map[string]string{
		"host":     "127.0.0.1",
		"port":     "6514",
		"token":    "stored-token-1234",
		"password": "stored-password-1234",
	}
	for _, incoming := range []map[string]string{
		{"host": "127.0.0.2"},
		{"port": "6515"},
	} {
		merged, err := MergeSinkConfig(models.SIEMSinkSyslogCEF, syslogExisting, incoming)
		if err != nil {
			t.Fatalf("syslog merge failed: %v", err)
		}
		for _, credential := range []string{"token", "password"} {
			if _, ok := merged[credential]; ok {
				t.Fatalf("syslog destination change inherited stored credential %s", credential)
			}
		}
	}
}

func TestMergeSinkConfigRejectsInheritedURLSecretsOnDestinationChange(t *testing.T) {
	existing := map[string]string{
		"url":     "https://es.example.com/ingest?token=urlsecret123",
		"api_key": "stored-api-key-1234",
		"index":   "idx-1",
	}
	for _, incoming := range []map[string]string{
		{"index": "idx-2"},
		{"index": "idx-2", "url": "https://es.example.com/ingest?token=REDACTED"},
	} {
		merged, err := MergeSinkConfig(models.SIEMSinkElastic, existing, incoming)
		if err == nil {
			t.Fatalf("destination change with embedded url secret succeeded: %#v", merged)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "fresh") {
			t.Fatalf("error must require fresh url: %v", err)
		}
		if merged != nil && strings.Contains(merged["url"], "urlsecret123") {
			t.Fatalf("merged config retained embedded url secret: %#v", merged)
		}
	}
	fresh, err := MergeSinkConfig(models.SIEMSinkElastic, existing, map[string]string{
		"index":   "idx-2",
		"url":     "https://es.example.com/ingest",
		"api_key": "fresh-api-key-5678",
	})
	if err != nil {
		t.Fatalf("fresh url with changed destination rejected: %v", err)
	}
	if strings.Contains(fresh["url"], "urlsecret123") || strings.Contains(fresh["url"], "REDACTED") {
		t.Fatalf("fresh merge retained url secret: %#v", fresh)
	}
	if fresh["api_key"] != "fresh-api-key-5678" || fresh["index"] != "idx-2" {
		t.Fatalf("fresh merge=%#v", fresh)
	}
	sentinelExisting := map[string]string{
		"url":          "https://sentinel.example.com/api/logs",
		"dce_endpoint": "https://dce.example.com/v1?token=dcesecret123",
		"stream_name":  "stream-1",
	}
	if merged, err := MergeSinkConfig(models.SIEMSinkSentinel, sentinelExisting, map[string]string{"stream_name": "stream-2"}); err == nil {
		t.Fatalf("sentinel destination change inherited dce endpoint secret: %#v", merged)
	}
}

func TestSentinelHMACStrictFIPSKeyFloor(t *testing.T) {
	ev := MapFinding(testFinding(models.CategoryCVE, []string{"CVE-2024-0001"}, models.SeverityHigh), "ws_test", testNow)
	srv, capture := newCaptureTLSServer(t, 202, ``)
	for _, rawKey := range [][]byte{
		[]byte("0123456789abcdef"),
		[]byte("0123456789abcdef0123456789abcdef"),
	} {
		cfg := map[string]string{
			"url":          srv.URL + "/api/logs",
			"shared_key":   base64.StdEncoding.EncodeToString(rawKey),
			"workspace_id": "log-ws-1",
		}
		if err := ValidateSinkConfig(models.SIEMSinkSentinel, cfg); err != nil {
			t.Fatalf("valid %d-byte key rejected: %v", len(rawKey), err)
		}
		headers, err := signedSentinelHeaders(cfg, []byte("[]"))
		if err != nil {
			t.Fatalf("valid %d-byte signing failed: %v", len(rawKey), err)
		}
		if !strings.HasPrefix(headers.Get("Authorization"), "SharedKey log-ws-1:") {
			t.Fatalf("authorization=%q", headers.Get("Authorization"))
		}
		sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSentinel, Enabled: true, Config: cfg}
		if err := DeliverEvent(context.Background(), sink, ev); err != nil {
			t.Fatalf("valid %d-byte delivery failed: %v", len(rawKey), err)
		}
		req := capture.last(t)
		if !strings.HasPrefix(req.Headers.Get("Authorization"), "SharedKey log-ws-1:") {
			t.Fatalf("delivered authorization=%q", req.Headers.Get("Authorization"))
		}
	}
	invalidKeys := []struct {
		name      string
		sharedKey string
	}{
		{"short_8", base64.StdEncoding.EncodeToString([]byte("12345678"))},
		{"short_13", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), 13))},
		{"below_policy_14", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("b"), 14))},
		{"below_policy_15", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("c"), 15))},
		{"invalid_base64", "not-base64!!!"},
	}
	for _, tc := range invalidKeys {
		t.Run(tc.name, func(t *testing.T) {
			cfg := map[string]string{
				"url":          "https://workspace.example.com/api/logs",
				"shared_key":   tc.sharedKey,
				"workspace_id": "log-ws-1",
			}
			if err := ValidateSinkConfig(models.SIEMSinkSentinel, cfg); err == nil {
				t.Fatal("expected validation error for short or invalid shared_key")
			}
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("signedSentinelHeaders panicked: %v", recovered)
					}
				}()
				if _, err := signedSentinelHeaders(cfg, []byte("[]")); err == nil {
					t.Fatal("expected delivery signing error for short or invalid shared_key")
				}
			}()
			sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSentinel, Enabled: true, Config: cfg}
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("DeliverEvent panicked: %v", recovered)
					}
				}()
				if err := DeliverEvent(context.Background(), sink, ev); err == nil {
					t.Fatal("expected delivery error for short or invalid shared_key")
				}
			}()
		})
	}
	missingWorkspace := map[string]string{
		"url":        "https://workspace.example.com/api/logs",
		"shared_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("d"), 16)),
	}
	if err := ValidateSinkConfig(models.SIEMSinkSentinel, missingWorkspace); err == nil {
		t.Fatal("expected error when sentinel shared_key omits workspace_id")
	}
}

// --- TLS helper ---

func testTLSBundle(t *testing.T, dnsNames []string, ips []net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vulnfrog-ocsf-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "vulnfrog-ocsf-test-leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return leafCert, roots
}

func overrideClientRoots(t *testing.T, roots *x509.CertPool) {
	t.Helper()
	original := clientTLSConfig
	clientTLSConfig = func() *tls.Config {
		cfg := netutil.ClientTLSConfig()
		cfg.RootCAs = roots
		return cfg
	}
	t.Cleanup(func() { clientTLSConfig = original })
}

type capturedHTTP struct {
	Method  string
	Path    string
	Query   string
	Headers http.Header
	Body    []byte
}

type captureState struct {
	mu   sync.Mutex
	reqs []capturedHTTP
}

func (c *captureState) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	c.reqs = append(c.reqs, capturedHTTP{
		Method:  r.Method,
		Path:    r.URL.Path,
		Query:   r.URL.RawQuery,
		Headers: r.Header.Clone(),
		Body:    body,
	})
	c.mu.Unlock()
}

func (c *captureState) last(t *testing.T) capturedHTTP {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.reqs) == 0 {
		t.Fatal("no HTTP request captured")
	}
	return c.reqs[len(c.reqs)-1]
}

func (c *captureState) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.reqs)
}

func newCaptureTLSServer(t *testing.T, status int, respBody string) (*httptest.Server, *captureState) {
	t.Helper()
	cert, roots := testTLSBundle(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
	capture := &captureState{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capture.record(r)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, respBody)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	overrideClientRoots(t, roots)
	return srv, capture
}

func TestHTTPTLSinksDeliverWithPinnedTLS(t *testing.T) {
	ev := MapFinding(testFinding(models.CategoryCVE, []string{"CVE-2024-0001"}, models.SeverityHigh), "ws_test", testNow)
	t.Run("splunk_hec", func(t *testing.T) {
		srv, capture := newCaptureTLSServer(t, 200, `{"text":"ok"}`)
		sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSplunkHEC, Enabled: true, Config: map[string]string{
			"url":   srv.URL + "/services/collector/event",
			"token": "splunk-token-123",
		}}
		if err := DeliverEvent(context.Background(), sink, ev); err != nil {
			t.Fatalf("deliver: %v", err)
		}
		req := capture.last(t)
		if req.Method != http.MethodPost || req.Path != "/services/collector/event" {
			t.Fatalf("method/path=%s %s", req.Method, req.Path)
		}
		if req.Headers.Get("Authorization") != "Splunk splunk-token-123" {
			t.Fatalf("authorization=%q", req.Headers.Get("Authorization"))
		}
		if req.Headers.Get("Content-Type") != "application/json" {
			t.Fatalf("content-type=%q", req.Headers.Get("Content-Type"))
		}
		var wrapper struct {
			Event map[string]any `json:"event"`
		}
		if err := json.Unmarshal(req.Body, &wrapper); err != nil {
			t.Fatalf("decode splunk body: %v", err)
		}
		if wrapper.Event["class_uid"].(float64) != 2002 {
			t.Fatalf("splunk event class=%v", wrapper.Event["class_uid"])
		}
	})
	t.Run("sentinel_bearer", func(t *testing.T) {
		srv, capture := newCaptureTLSServer(t, 202, ``)
		sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSentinel, Enabled: true, Config: map[string]string{
			"url":      srv.URL + "/api/logs",
			"token":    "sentinel-token-123",
			"log_type": "VulnfrogOCSF",
		}}
		if err := DeliverEvent(context.Background(), sink, ev); err != nil {
			t.Fatalf("deliver: %v", err)
		}
		req := capture.last(t)
		if req.Headers.Get("Authorization") != "Bearer sentinel-token-123" || req.Headers.Get("Log-Type") != "VulnfrogOCSF" {
			t.Fatalf("headers=%v", req.Headers)
		}
		var arr []map[string]any
		if err := json.Unmarshal(req.Body, &arr); err != nil || len(arr) != 1 || arr[0]["class_uid"].(float64) != 2002 {
			t.Fatalf("sentinel body=%s err=%v", string(req.Body), err)
		}
	})
	t.Run("sentinel_shared_key_signature", func(t *testing.T) {
		srv, capture := newCaptureTLSServer(t, 200, ``)
		key := []byte("0123456789abcdef")
		sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSentinel, Enabled: true, Config: map[string]string{
			"url":          srv.URL + "/api/logs",
			"shared_key":   base64.StdEncoding.EncodeToString(key),
			"workspace_id": "log-ws-1",
		}}
		if err := DeliverEvent(context.Background(), sink, ev); err != nil {
			t.Fatalf("deliver: %v", err)
		}
		req := capture.last(t)
		auth := req.Headers.Get("Authorization")
		if !strings.HasPrefix(auth, "SharedKey log-ws-1:") {
			t.Fatalf("authorization=%q", auth)
		}
		date := req.Headers.Get("x-ms-date")
		stringToSign := "POST\n" + strconv.Itoa(len(req.Body)) + "\napplication/json\nx-ms-date:" + date + "\n/api/logs"
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(stringToSign))
		want := "SharedKey log-ws-1:" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if auth != want {
			t.Fatalf("signature mismatch got %q want %q", auth, want)
		}
	})
	t.Run("google_secops", func(t *testing.T) {
		srv, capture := newCaptureTLSServer(t, 200, ``)
		sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkGoogleSecOps, Enabled: true, Config: map[string]string{
			"url":   srv.URL + "/v1/ingest",
			"token": "google-token-123",
		}}
		if err := DeliverEvent(context.Background(), sink, ev); err != nil {
			t.Fatalf("deliver: %v", err)
		}
		req := capture.last(t)
		if req.Headers.Get("Authorization") != "Bearer google-token-123" {
			t.Fatalf("authorization=%q", req.Headers.Get("Authorization"))
		}
		var body map[string]any
		if err := json.Unmarshal(req.Body, &body); err != nil || body["class_uid"].(float64) != 2002 {
			t.Fatalf("google body=%s err=%v", string(req.Body), err)
		}
	})
	t.Run("datadog", func(t *testing.T) {
		srv, capture := newCaptureTLSServer(t, 202, ``)
		sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkDatadog, Enabled: true, Config: map[string]string{
			"url":     srv.URL + "/api/v2/logs",
			"api_key": "datadog-api-key-123",
			"app_key": "datadog-app-key-456",
		}}
		if err := DeliverEvent(context.Background(), sink, ev); err != nil {
			t.Fatalf("deliver: %v", err)
		}
		req := capture.last(t)
		if req.Headers.Get("DD-API-KEY") != "datadog-api-key-123" || req.Headers.Get("DD-APPLICATION-KEY") != "datadog-app-key-456" {
			t.Fatalf("headers=%v", req.Headers)
		}
		var arr []map[string]any
		if err := json.Unmarshal(req.Body, &arr); err != nil || len(arr) != 1 || arr[0]["class_uid"].(float64) != 2002 {
			t.Fatalf("datadog body=%s err=%v", string(req.Body), err)
		}
	})
	t.Run("elastic", func(t *testing.T) {
		srv, capture := newCaptureTLSServer(t, 201, ``)
		sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkElastic, Enabled: true, Config: map[string]string{
			"url":     srv.URL,
			"api_key": "elastic-api-key-123",
			"index":   "ocsf-events",
		}}
		if err := DeliverEvent(context.Background(), sink, ev); err != nil {
			t.Fatalf("deliver: %v", err)
		}
		req := capture.last(t)
		if req.Path != "/ocsf-events/_doc" {
			t.Fatalf("path=%q", req.Path)
		}
		if req.Headers.Get("Authorization") != "ApiKey elastic-api-key-123" {
			t.Fatalf("authorization=%q", req.Headers.Get("Authorization"))
		}
		var body map[string]any
		if err := json.Unmarshal(req.Body, &body); err != nil || body["class_uid"].(float64) != 2002 {
			t.Fatalf("elastic body=%s err=%v", string(req.Body), err)
		}
	})
}

func TestSinkRedirectsDisabled(t *testing.T) {
	cert, roots := testTLSBundle(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/target")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	overrideClientRoots(t, roots)
	sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSplunkHEC, Enabled: true, Config: map[string]string{
		"url":   srv.URL + "/redirect",
		"token": "tok",
	}}
	ev := MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow)
	err := DeliverEvent(context.Background(), sink, ev)
	if err == nil {
		t.Fatal("redirect response must fail delivery")
	}
	if !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected status error, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != "/redirect" {
		t.Fatalf("redirect was followed: %v", paths)
	}
}

func TestHTTPPlaintextLoopbackAndPublicRejection(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	ev := MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow)
	sink := models.SIEMExportSink{ID: "s1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSplunkHEC, Enabled: true, Config: map[string]string{
		"url":                 srv.URL + "/ingest",
		"token":               "tok",
		"allow_insecure_http": "true",
	}}
	if err := DeliverEvent(context.Background(), sink, ev); err != nil {
		t.Fatalf("loopback plaintext delivery failed: %v", err)
	}
	mu.Lock()
	if hits != 1 {
		t.Fatalf("hits=%d", hits)
	}
	mu.Unlock()
	sink.Config["allow_insecure_http"] = "false"
	if err := DeliverEvent(context.Background(), sink, ev); err == nil {
		t.Fatal("plaintext HTTP without opt-in must fail")
	}
	publicSink := models.SIEMExportSink{ID: "s2", WorkspaceID: "ws_test", Kind: models.SIEMSinkSplunkHEC, Enabled: true, Config: map[string]string{
		"url":                 "http://93.184.216.34/ingest",
		"token":               "tok",
		"allow_insecure_http": "true",
	}}
	if err := DeliverEvent(context.Background(), publicSink, ev); err == nil {
		t.Fatal("plaintext HTTP to public IP must fail")
	}
	metadataSink := models.SIEMExportSink{ID: "s3", WorkspaceID: "ws_test", Kind: models.SIEMSinkSplunkHEC, Enabled: true, Config: map[string]string{
		"url":   "https://169.254.169.254/latest/meta-data",
		"token": "tok",
	}}
	if err := DeliverEvent(context.Background(), metadataSink, ev); err == nil {
		t.Fatal("metadata SSRF target must fail")
	}
}

func TestMaskSinkConfigDoesNotMutateSensitiveKeys(t *testing.T) {
	cfg := map[string]string{"host": "127.0.0.1", "port": "6514", "framing": "octet"}
	masked := MaskSinkConfig(models.SIEMSinkSyslogCEF, cfg)
	if masked["host"] != "127.0.0.1" || masked["port"] != "6514" || masked["framing"] != "octet" {
		t.Fatalf("non-sensitive syslog config changed: %#v", masked)
	}
	if secret.IsMasked("127.0.0.1", "", 8) {
		t.Fatal("host incorrectly treated as masked credential")
	}
}

// --- syslog / CEF tests ---

func readOctetSyslogFrame(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(r)
	var lenBuf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == ' ' {
			break
		}
		lenBuf = append(lenBuf, b)
		if len(lenBuf) > 12 {
			return nil, fmt.Errorf("octet length prefix too long")
		}
	}
	n, err := strconv.Atoi(string(lenBuf))
	if err != nil || n <= 0 || n > MaxEventBytes+1024 {
		return nil, fmt.Errorf("invalid octet length %q", string(lenBuf))
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(br, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func TestFormatSyslogCEFDeterministicAndEscaping(t *testing.T) {
	re := testRuntimeEvent(models.SeverityHigh)
	re.RuleTitle = `Suspicious | pipe = equals \ slash` + "\n" + `next`
	ev := MapRuntimeEvent(re, "ws_test")
	cfg := map[string]string{"host": "127.0.0.1", "port": "6514"}
	frame1, err := FormatSyslogCEF(ev, cfg)
	if err != nil {
		t.Fatalf("FormatSyslogCEF: %v", err)
	}
	frame2, err := FormatSyslogCEF(ev, cfg)
	if err != nil || !bytes.Equal(frame1, frame2) {
		t.Fatal("syslog formatting must be deterministic")
	}
	prefixEnd := bytes.IndexByte(frame1, ' ')
	if prefixEnd <= 0 {
		t.Fatalf("missing octet-count prefix: %q", string(frame1))
	}
	n, err := strconv.Atoi(string(frame1[:prefixEnd]))
	if err != nil {
		t.Fatalf("invalid prefix: %q", string(frame1[:prefixEnd]))
	}
	payload := frame1[prefixEnd+1:]
	if n != len(payload) {
		t.Fatalf("octet count %d != payload len %d", n, len(payload))
	}
	text := string(payload)
	if !strings.HasPrefix(text, "<11>1 ") {
		t.Fatalf("unexpected syslog header: %q", text[:20])
	}
	if strings.ContainsAny(text, "\r\n") {
		t.Fatal("formatted frame must not contain raw CR/LF")
	}
	if !strings.Contains(text, "CEF:0|Vulnfrog|Vulnfrog|") {
		t.Fatalf("missing CEF header: %s", text)
	}
	if !strings.Contains(text, `Suspicious \| pipe \= equals \\ slash\nnext`) {
		t.Fatalf("missing escaped title: %s", text)
	}
	if !strings.Contains(text, "cs1Label=OCSFClassUID cs1=2004") {
		t.Fatalf("missing class extension: %s", text)
	}
	if !strings.Contains(text, "rt="+strconv.FormatInt(ev.Time, 10)) {
		t.Fatalf("missing rt extension: %s", text)
	}

	lfCfg := map[string]string{"host": "127.0.0.1", "framing": "lf"}
	lfFrame, err := FormatSyslogCEF(ev, lfCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(lfFrame, []byte("\n")) || bytes.HasSuffix(lfFrame, []byte("\n\n")) {
		t.Fatalf("lf framing invalid: %q", string(lfFrame))
	}
	if strings.HasPrefix(string(lfFrame), strconv.Itoa(len(lfFrame)-1)+" ") {
		t.Fatal("lf framing must not include octet prefix")
	}
	facilityCfg := map[string]string{"host": "127.0.0.1", "facility": "4"}
	facFrame, err := FormatSyslogCEF(ev, facilityCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(facFrame), "<35>1 ") {
		t.Fatalf("facility PRI wrong: %s", string(facFrame))
	}
	if _, err := FormatSyslogCEF(ev, map[string]string{"host": "127.0.0.1", "framing": "bogus"}); err == nil {
		t.Fatal("invalid framing must error")
	}
	if got := cefEscapeExtension(`a\b|c=d` + "\r\nline"); got != `a\\b\|c\=d\nline` {
		t.Fatalf("extension escaping=%q", got)
	}
	if got := cefEscapeHeader(`a\b|c` + "\nline"); got != `a\\b\|c\nline` {
		t.Fatalf("header escaping=%q", got)
	}
}

func startTLSSyslogServer(t *testing.T, cert tls.Certificate, acceptCount int) (string, string, <-chan []byte) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	frames := make(chan []byte, acceptCount)
	go func() {
		for i := 0; i < acceptCount; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				frame, err := readOctetSyslogFrame(c)
				if err != nil {
					return
				}
				frames <- frame
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), strconv.Itoa(addr.Port), frames
}

func waitFrame(t *testing.T, frames <-chan []byte) []byte {
	t.Helper()
	select {
	case frame := <-frames:
		return frame
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for syslog frame")
		return nil
	}
}

func TestSyslogCEFDeliversOverTLS(t *testing.T) {
	cert, roots := testTLSBundle(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	overrideClientRoots(t, roots)
	host, port, frames := startTLSSyslogServer(t, cert, 1)
	ev := MapRuntimeEvent(testRuntimeEvent(models.SeverityHigh), "ws_test")
	sink := models.SIEMExportSink{ID: "syslog1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSyslogCEF, Enabled: true, Config: map[string]string{
		"host": host,
		"port": port,
	}}
	if err := DeliverEvent(context.Background(), sink, ev); err != nil {
		t.Fatalf("syslog TLS delivery failed: %v", err)
	}
	frame := waitFrame(t, frames)
	text := string(frame)
	if !strings.HasPrefix(text, "<") || !strings.Contains(text, "CEF:0|Vulnfrog|Vulnfrog|") {
		t.Fatalf("unexpected frame: %s", text)
	}
	if !strings.Contains(text, "cs1=2004") {
		t.Fatalf("missing class extension: %s", text)
	}
}

func TestSyslogCEFTLSVerifiesServerName(t *testing.T) {
	cert, roots := testTLSBundle(t, []string{"syslog.other"}, nil)
	overrideClientRoots(t, roots)
	host, port, _ := startTLSSyslogServer(t, cert, 2)
	ev := MapRuntimeEvent(testRuntimeEvent(models.SeverityHigh), "ws_test")
	badSink := models.SIEMExportSink{ID: "syslog1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSyslogCEF, Enabled: true, Config: map[string]string{
		"host": host,
		"port": port,
	}}
	if err := DeliverEvent(context.Background(), badSink, ev); err == nil {
		t.Fatal("TLS delivery with mismatched ServerName must fail")
	}
	overrideSink := models.SIEMExportSink{ID: "syslog1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSyslogCEF, Enabled: true, Config: map[string]string{
		"host":            host,
		"port":            port,
		"tls_server_name": "syslog.other",
	}}
	if err := DeliverEvent(context.Background(), overrideSink, ev); err == nil {
		t.Fatal("tls_server_name config must not override the destination hostname")
	}
}

func TestSyslogCEFTLSUsesDestinationHostname(t *testing.T) {
	cert, roots := testTLSBundle(t, []string{"syslog.other"}, []net.IP{net.ParseIP("127.0.0.1")})
	overrideClientRoots(t, roots)
	host, port, frames := startTLSSyslogServer(t, cert, 1)
	ev := MapRuntimeEvent(testRuntimeEvent(models.SeverityHigh), "ws_test")
	sink := models.SIEMExportSink{ID: "syslog1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSyslogCEF, Enabled: true, Config: map[string]string{
		"host":            host,
		"port":            port,
		"tls_server_name": "syslog.other",
	}}
	if err := DeliverEvent(context.Background(), sink, ev); err != nil {
		t.Fatalf("TLS delivery must verify against destination hostname: %v", err)
	}
	frame := waitFrame(t, frames)
	if !strings.Contains(string(frame), "CEF:0|Vulnfrog|") {
		t.Fatalf("unexpected frame: %s", string(frame))
	}
}

func TestSyslogCEFPlaintextRequiresOptInAndPrivateTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	frames := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		frame, err := readOctetSyslogFrame(conn)
		if err != nil {
			return
		}
		frames <- frame
	}()
	addr := ln.Addr().(*net.TCPAddr)
	host := addr.IP.String()
	port := strconv.Itoa(addr.Port)
	ev := MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow)
	sink := models.SIEMExportSink{ID: "syslog1", WorkspaceID: "ws_test", Kind: models.SIEMSinkSyslogCEF, Enabled: true, Config: map[string]string{
		"host":                host,
		"port":                port,
		"allow_plaintext_tcp": "true",
	}}
	if err := DeliverEvent(context.Background(), sink, ev); err != nil {
		t.Fatalf("plaintext loopback syslog failed: %v", err)
	}
	frame := waitFrame(t, frames)
	if !strings.Contains(string(frame), "CEF:0|Vulnfrog|") {
		t.Fatalf("unexpected frame: %s", string(frame))
	}
	publicSink := models.SIEMExportSink{ID: "syslog2", WorkspaceID: "ws_test", Kind: models.SIEMSinkSyslogCEF, Enabled: true, Config: map[string]string{
		"host":                "93.184.216.34",
		"port":                "6514",
		"allow_plaintext_tcp": "true",
	}}
	if err := DeliverEvent(context.Background(), publicSink, ev); err == nil {
		t.Fatal("plaintext syslog to public IP must fail")
	}
	noOptIn := models.SIEMExportSink{ID: "syslog3", WorkspaceID: "ws_test", Kind: models.SIEMSinkSyslogCEF, Enabled: true, Config: map[string]string{
		"host": host,
		"port": port,
	}}
	if err := ValidateSinkConfig(models.SIEMSinkSyslogCEF, noOptIn.Config); err != nil {
		t.Fatalf("TLS syslog config should validate: %v", err)
	}
}

// --- Outbox dispatcher tests ---

type stubDeliveryRecord struct {
	workspaceID string
	sinkID      string
	deliveredAt *time.Time
	lastError   string
}

type stubSIEMStore struct {
	store.Store
	mu              sync.Mutex
	sinks           map[string]models.SIEMExportSink
	items           []models.DeliveryOutboxItem
	dedupe          map[string]struct{}
	deliveryRecords []stubDeliveryRecord
	enqueueErr      error
	recordErr       error
	lookupErr       error
}

func newStubSIEMStore() *stubSIEMStore {
	return &stubSIEMStore{
		sinks:  map[string]models.SIEMExportSink{},
		dedupe: map[string]struct{}{},
	}
}

func (s *stubSIEMStore) addSink(sink models.SIEMExportSink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sinks[sink.WorkspaceID+"\x00"+sink.ID] = sink
}

func (s *stubSIEMStore) EnqueueDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enqueueErr != nil {
		return false, s.enqueueErr
	}
	key := item.WorkspaceID + "\x00" + item.DedupeKey
	if _, ok := s.dedupe[key]; ok {
		return false, nil
	}
	s.dedupe[key] = struct{}{}
	s.items = append(s.items, item)
	return true, nil
}

func (s *stubSIEMStore) GetSIEMSink(ctx context.Context, workspaceID, sinkID string) (*models.SIEMExportSink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lookupErr != nil {
		return nil, s.lookupErr
	}
	sink, ok := s.sinks[workspaceID+"\x00"+sinkID]
	if !ok {
		return nil, models.ErrNotFound
	}
	copied := sink
	return &copied, nil
}

func (s *stubSIEMStore) RecordSIEMSinkDelivery(ctx context.Context, workspaceID, sinkID string, deliveredAt *time.Time, lastError string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recordErr != nil {
		return s.recordErr
	}
	var copiedTime *time.Time
	if deliveredAt != nil {
		v := deliveredAt.UTC()
		copiedTime = &v
	}
	s.deliveryRecords = append(s.deliveryRecords, stubDeliveryRecord{
		workspaceID: workspaceID,
		sinkID:      sinkID,
		deliveredAt: copiedTime,
		lastError:   lastError,
	})
	if sink, ok := s.sinks[workspaceID+"\x00"+sinkID]; ok {
		sink.LastDeliveredAt = copiedTime
		sink.LastError = lastError
		s.sinks[workspaceID+"\x00"+sinkID] = sink
	}
	return nil
}

func (s *stubSIEMStore) snapshotItems() []models.DeliveryOutboxItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]models.DeliveryOutboxItem(nil), s.items...)
}

func (s *stubSIEMStore) snapshotRecords() []stubDeliveryRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]stubDeliveryRecord(nil), s.deliveryRecords...)
}

func TestEnqueueEventsFiltersBySeverityTypeEnabledAndWorkspace(t *testing.T) {
	st := newStubSIEMStore()
	highFinding := MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow)
	lowFinding := MapFinding(testFinding(models.CategoryTLS, nil, models.SeverityLow), "ws_test", testNow)
	highRuntime := MapRuntimeEvent(testRuntimeEvent(models.SeverityHigh), "ws_test")
	infoCompliance := MapComplianceControl(models.ComplianceControlAssessment{ControlID: "1.1", Family: "access_control", Status: models.ControlOutcomePass}, "ws_test", testNow)
	sinks := []models.SIEMExportSink{
		{ID: "splunk", WorkspaceID: "ws_test", Name: "Splunk", Kind: models.SIEMSinkSplunkHEC, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"url": "https://splunk.example.com", "token": "t"}},
		{ID: "datadog", WorkspaceID: "ws_test", Name: "Datadog", Kind: models.SIEMSinkDatadog, Enabled: true, MinSeverity: models.SeverityInfo, EventTypes: []string{"finding"}, Config: map[string]string{"url": "https://dd.example.com", "api_key": "k"}},
		{ID: "disabled", WorkspaceID: "ws_test", Name: "Disabled", Kind: models.SIEMSinkElastic, Enabled: false, Config: map[string]string{"url": "https://es.example.com", "api_key": "k"}},
		{ID: "other-ws", WorkspaceID: "ws_other", Name: "Other", Kind: models.SIEMSinkSplunkHEC, Enabled: true, Config: map[string]string{"url": "https://other.example.com", "token": "t"}},
	}
	events := []Event{highFinding, lowFinding, highRuntime, infoCompliance}
	inserted, err := EnqueueEvents(context.Background(), st, "ws_test", sinks, events, testNow)
	if err != nil {
		t.Fatalf("EnqueueEvents: %v", err)
	}
	if inserted != 4 {
		t.Fatalf("inserted=%d want 4", inserted)
	}
	items := st.snapshotItems()
	if len(items) != 4 {
		t.Fatalf("queued=%d", len(items))
	}
	bySink := map[string]int{}
	keys := map[string]struct{}{}
	for _, item := range items {
		if item.Kind != models.DeliveryKindSIEMExport {
			t.Fatalf("kind=%q", item.Kind)
		}
		if item.WorkspaceID != "ws_test" {
			t.Fatalf("workspace=%q", item.WorkspaceID)
		}
		if item.DedupeKey == "" {
			t.Fatal("missing dedupe key")
		}
		if _, dup := keys[item.DedupeKey]; dup {
			t.Fatalf("duplicate dedupe key %q", item.DedupeKey)
		}
		keys[item.DedupeKey] = struct{}{}
		var payload OutboxPayload
		if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		bySink[payload.SinkID]++
		var ev Event
		if err := json.Unmarshal(payload.EventJSON, &ev); err != nil {
			t.Fatalf("decode event json: %v", err)
		}
		if err := ValidateEvent(ev); err != nil {
			t.Fatalf("queued event invalid: %v", err)
		}
	}
	if bySink["splunk"] != 2 || bySink["datadog"] != 2 || bySink["disabled"] != 0 || bySink["other-ws"] != 0 {
		t.Fatalf("per sink counts=%v", bySink)
	}
	inserted, err = EnqueueEvents(context.Background(), st, "ws_test", sinks, events, testNow)
	if err != nil || inserted != 0 {
		t.Fatalf("second enqueue inserted=%d err=%v", inserted, err)
	}
	// A second fresh store must produce the exact same deterministic dedupe keys.
	st2 := newStubSIEMStore()
	if _, err := EnqueueEvents(context.Background(), st2, "ws_test", sinks, events, testNow); err != nil {
		t.Fatal(err)
	}
	for _, item := range st2.snapshotItems() {
		if _, ok := keys[item.DedupeKey]; !ok {
			t.Fatalf("dedupe key not deterministic: %q", item.DedupeKey)
		}
	}
	// Invalid events fail enqueue instead of persisting broken payloads.
	bad := highFinding
	bad.Metadata.Version = "0.0.1"
	if _, err := EnqueueEvents(context.Background(), newStubSIEMStore(), "ws_test", sinks, []Event{bad}, testNow); err == nil {
		t.Fatal("invalid event must fail enqueue")
	}
}

func TestDeliverOutboxItemSuccessAndScrubbedFailure(t *testing.T) {
	ev := MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow)
	srv, capture := newCaptureTLSServer(t, 200, `ok`)
	st := newStubSIEMStore()
	sink := models.SIEMExportSink{
		ID:          "splunk",
		WorkspaceID: "ws_test",
		Name:        "Splunk",
		Kind:        models.SIEMSinkSplunkHEC,
		Enabled:     true,
		Config:      map[string]string{"url": srv.URL + "/services/collector/event", "token": "splunk-token"},
	}
	st.addSink(sink)
	inserted, err := EnqueueEvents(context.Background(), st, "ws_test", []models.SIEMExportSink{sink}, []Event{ev}, testNow)
	if err != nil || inserted != 1 {
		t.Fatalf("enqueue inserted=%d err=%v", inserted, err)
	}
	items := st.snapshotItems()
	if err := DeliverOutboxItem(context.Background(), st, items[0]); err != nil {
		t.Fatalf("DeliverOutboxItem success: %v", err)
	}
	if capture.count() != 1 {
		t.Fatalf("capture count=%d", capture.count())
	}
	records := st.snapshotRecords()
	if len(records) != 1 || records[0].deliveredAt == nil || records[0].lastError != "" {
		t.Fatalf("success record=%+v", records)
	}

	failSrv, _ := newCaptureTLSServerWithHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "failed https://user:pass@example.com/x?token=supersecret123456 Authorization: Bearer supersecret123456")
	}))
	stFail := newStubSIEMStore()
	failSink := models.SIEMExportSink{
		ID:          "splunk",
		WorkspaceID: "ws_test",
		Name:        "Splunk",
		Kind:        models.SIEMSinkSplunkHEC,
		Enabled:     true,
		Config:      map[string]string{"url": failSrv.URL + "/services/collector/event", "token": "splunk-token"},
	}
	stFail.addSink(failSink)
	if _, err := EnqueueEvents(context.Background(), stFail, "ws_test", []models.SIEMExportSink{failSink}, []Event{ev}, testNow); err != nil {
		t.Fatal(err)
	}
	failItem := stFail.snapshotItems()[0]
	err = DeliverOutboxItem(context.Background(), stFail, failItem)
	if err == nil {
		t.Fatal("expected delivery error for 500 response")
	}
	if strings.Contains(err.Error(), "supersecret123456") || strings.Contains(err.Error(), "user:pass") {
		t.Fatalf("delivery error leaked secret: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("delivery error not scrubbed: %v", err)
	}
	failRecords := stFail.snapshotRecords()
	if len(failRecords) != 1 || failRecords[0].deliveredAt != nil || failRecords[0].lastError == "" {
		t.Fatalf("failure record=%+v", failRecords)
	}
	if strings.Contains(failRecords[0].lastError, "supersecret123456") || strings.Contains(failRecords[0].lastError, "user:pass") {
		t.Fatalf("recorded last_error leaked secret: %q", failRecords[0].lastError)
	}
}

func newCaptureTLSServerWithHandler(t *testing.T, handler http.Handler) (*httptest.Server, *captureState) {
	t.Helper()
	cert, roots := testTLSBundle(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	overrideClientRoots(t, roots)
	return srv, nil
}

func TestDeliverOutboxItemRejectsInvalidPayloadAndMissingSink(t *testing.T) {
	st := newStubSIEMStore()
	if err := DeliverOutboxItem(context.Background(), st, models.DeliveryOutboxItem{WorkspaceID: "ws_test", Kind: models.DeliveryKindSIEMExport, PayloadJSON: "not-json"}); err == nil {
		t.Fatal("invalid payload must fail")
	}
	item := models.DeliveryOutboxItem{
		WorkspaceID: "ws_test",
		Kind:        models.DeliveryKindSIEMExport,
		PayloadJSON: `{"sink_id":"missing","event_json":{"class_uid":2001}}`,
	}
	if err := DeliverOutboxItem(context.Background(), st, item); err == nil {
		t.Fatal("missing sink must fail")
	}
	records := st.snapshotRecords()
	if len(records) == 0 || records[0].lastError == "" {
		t.Fatalf("missing sink failure not recorded: %+v", records)
	}
	if err := DeliverOutboxItem(context.Background(), st, models.DeliveryOutboxItem{WorkspaceID: "ws_test", Kind: "alert", PayloadJSON: "{}"}); err == nil {
		t.Fatal("unexpected kind must fail")
	}
}

func TestEnqueueEventsAllowsSameEventAfterSinkDestinationChange(t *testing.T) {
	ev := MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow)
	st := newStubSIEMStore()
	original := models.SIEMExportSink{
		ID:          "elastic",
		WorkspaceID: "ws_test",
		Name:        "Elastic",
		Kind:        models.SIEMSinkElastic,
		Enabled:     true,
		Config:      map[string]string{"url": "https://es1.example.com", "index": "idx-1", "api_key": "key-1"},
	}
	inserted, err := EnqueueEvents(context.Background(), st, "ws_test", []models.SIEMExportSink{original}, []Event{ev}, testNow)
	if err != nil || inserted != 1 {
		t.Fatalf("first enqueue inserted=%d err=%v", inserted, err)
	}
	first := st.snapshotItems()[0]
	inserted, err = EnqueueEvents(context.Background(), st, "ws_test", []models.SIEMExportSink{original}, []Event{ev}, testNow)
	if err != nil || inserted != 0 {
		t.Fatalf("duplicate enqueue inserted=%d err=%v", inserted, err)
	}
	changed := original
	changed.Config = map[string]string{"url": "https://es2.example.com", "index": "idx-1", "api_key": "key-1"}
	inserted, err = EnqueueEvents(context.Background(), st, "ws_test", []models.SIEMExportSink{changed}, []Event{ev}, testNow)
	if err != nil || inserted != 1 {
		t.Fatalf("enqueue after destination change inserted=%d err=%v", inserted, err)
	}
	items := st.snapshotItems()
	if len(items) != 2 {
		t.Fatalf("queued=%d want 2", len(items))
	}
	second := items[1]
	if first.DedupeKey == second.DedupeKey {
		t.Fatalf("dedupe key unchanged after destination change: %q", first.DedupeKey)
	}
	var payload OutboxPayload
	if err := json.Unmarshal([]byte(second.PayloadJSON), &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.SinkDestHash != SinkDestinationHash(changed.Kind, changed.Config) {
		t.Fatalf("payload sink_dest_hash=%q", payload.SinkDestHash)
	}
}

func TestDeliverOutboxItemBlocksQueuedEventAfterDestinationChange(t *testing.T) {
	ev := MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow)
	srv, capture := newCaptureTLSServer(t, 200, `ok`)
	st := newStubSIEMStore()
	original := models.SIEMExportSink{
		ID:          "elastic",
		WorkspaceID: "ws_test",
		Name:        "Elastic",
		Kind:        models.SIEMSinkElastic,
		Enabled:     true,
		Config:      map[string]string{"url": srv.URL, "index": "idx-1", "api_key": "key-1"},
	}
	st.addSink(original)
	inserted, err := EnqueueEvents(context.Background(), st, "ws_test", []models.SIEMExportSink{original}, []Event{ev}, testNow)
	if err != nil || inserted != 1 {
		t.Fatalf("enqueue inserted=%d err=%v", inserted, err)
	}
	item := st.snapshotItems()[0]
	var payload OutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.SinkDestHash == "" || payload.SinkDestHash != SinkDestinationHash(original.Kind, original.Config) {
		t.Fatalf("payload sink_dest_hash=%q", payload.SinkDestHash)
	}
	changed := original
	changed.Config = map[string]string{"url": srv.URL, "index": "idx-2", "api_key": "key-1"}
	st.addSink(changed)
	err = DeliverOutboxItem(context.Background(), st, item)
	if !errors.Is(err, ErrSinkDestinationChanged) {
		t.Fatalf("DeliverOutboxItem error = %v, want ErrSinkDestinationChanged", err)
	}
	if capture.count() != 0 {
		t.Fatalf("queued event delivered to changed destination: count=%d", capture.count())
	}
	records := st.snapshotRecords()
	if len(records) != 1 || records[0].deliveredAt != nil || !strings.Contains(records[0].lastError, "destination changed") {
		t.Fatalf("delivery failure record=%+v", records)
	}
}

func TestProductionSourcesContainNoInsecureTLSOrProhibitedDashes(t *testing.T) {
	for _, name := range []string{"mapper.go", "sinks.go", "syslog_cef.go", "dispatcher.go"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(data)
		if strings.Contains(text, "InsecureSkipVerify") {
			t.Fatalf("%s must not reference InsecureSkipVerify", name)
		}
		if strings.ContainsAny(text, "\u2014\u2013") {
			t.Fatalf("%s contains a prohibited em or en dash", name)
		}
	}
}

// Golden OCSF 1.3.0 fixtures for all five findings classes.
const (
	golden2001 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.21.1"},"logged_time":1798344000000},"time":1798344000000,"category_uid":2,"category_name":"Findings","class_uid":2001,"class_name":"Security Finding","activity_id":1,"activity_name":"Create","type_uid":200101,"severity_id":4,"severity":"High","status_id":1,"status":"Success","finding":{"uid":"f_test_1","title":"Test finding exposure","desc":"A test finding description","types":["exposure"],"created_time":1798171200000,"modified_time":1798340400000,"first_seen_time":1798171200000,"last_seen_time":1798340400000},"state_id":1,"state":"New","resources":[{"uid":"host_1","name":"web-01","type":"host","hostname":"web-01"}],"compliance":{"standards":["cis:1.1.1"],"control":"rule_test_1","status_id":3,"status":"Fail","status_detail":"finding status=open state=Open"},"unmapped":{"category":"exposure","evidence":{"arch":"amd64","ecosystem":"ubuntu","package":"openssl","version":"3.0.13"},"finding_status":"open","fingerprint":"fp_test_1","host_id":"host_1","hostname":"web-01","kev":true,"rule_id":"rule_test_1","workspace_id":"ws_test"}}`
	golden2002 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.21.1"},"logged_time":1798344000000},"time":1798344000000,"category_uid":2,"category_name":"Findings","class_uid":2002,"class_name":"Vulnerability Finding","activity_id":1,"activity_name":"Create","type_uid":200201,"severity_id":4,"severity":"High","status_id":1,"status":"New","finding_info":{"uid":"f_test_1","title":"Test finding cve","desc":"A test finding description","types":["cve"],"created_time":1798171200000,"modified_time":1798340400000,"first_seen_time":1798171200000,"last_seen_time":1798340400000},"resources":[{"uid":"host_1","name":"web-01","type":"host","hostname":"web-01"}],"vulnerabilities":[{"cve":{"uid":"CVE-2024-0001"},"title":"CVE-2024-0001","desc":"A test finding description","severity":"High","is_exploit_available":true,"remediation":{"desc":"Update openssl"},"affected_packages":[{"name":"openssl","version":"3.0.13","architecture":"amd64","package_manager":"ubuntu"}]}],"unmapped":{"category":"cve","evidence":{"arch":"amd64","ecosystem":"ubuntu","package":"openssl","version":"3.0.13"},"finding_status":"open","fingerprint":"fp_test_1","host_id":"host_1","hostname":"web-01","kev":true,"rule_id":"rule_test_1","workspace_id":"ws_test"}}`
	golden2003 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.21.1"},"logged_time":1798344000000},"time":1798344000000,"category_uid":2,"category_name":"Findings","class_uid":2003,"class_name":"Compliance Finding","activity_id":1,"activity_name":"Create","type_uid":200301,"severity_id":4,"severity":"High","status_id":1,"status":"New","finding_info":{"uid":"1.1","title":"Compliance control 1.1","desc":"Control 1.1 in family access_control has status fail with 3 open findings","types":["Compliance"],"created_time":1798344000000,"modified_time":1798344000000,"first_seen_time":1798344000000,"last_seen_time":1798344000000},"resources":[{"uid":"ws_test","name":"ws_test","type":"workspace"}],"compliance":{"standards":["access_control"],"control":"1.1","status_id":3,"status":"Fail","status_detail":"assessment_status=fail open_findings=3"},"unmapped":{"assessment_status":"fail","control_id":"1.1","family":"access_control","open_findings":3,"workspace_id":"ws_test"}}`
	golden2004 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.21.1"},"logged_time":1798344000000},"time":1798344000000,"category_uid":2,"category_name":"Findings","class_uid":2004,"class_name":"Detection Finding","activity_id":1,"activity_name":"Create","type_uid":200401,"severity_id":4,"severity":"High","status_id":1,"status":"New","finding_info":{"uid":"re_test_1","title":"Suspicious shell execution","desc":"Runtime exec detection from process sh","types":["exec","runtime"],"created_time":1798344000000,"modified_time":1798344000000,"first_seen_time":1798344000000,"last_seen_time":1798344000000,"analytic":{"uid":"runtime_rule_1","name":"Suspicious shell execution","type_id":1,"type":"Rule"},"attacks":[{"technique":{"uid":"T1059","name":"T1059"}}]},"evidences":[{"process":{"name":"sh","cmd_line":"sh -c echo hello","pid":4242,"file":{"name":"sh","path":"/bin/sh","type_id":1}},"file":{"name":"payload.sh","path":"/tmp/payload.sh","type_id":1},"src_endpoint":{"hostname":"web-01"},"dst_endpoint":{"ip":"10.0.0.5","port":443},"container":{"uid":"ctr_123","name":"ctr_123"},"data":{"kind":"exec","mitre_technique":"T1059","ppid":1000,"rule_id":"runtime_rule_1","rule_title":"Suspicious shell execution","uid":1000}}],"device":{"uid":"host_1","hostname":"web-01","name":"web-01","type_id":1,"type":"Server"},"unmapped":{"host_id":"host_1","hostname":"web-01","kind":"exec","mitre_technique":"T1059","sensor_mode":"core_ebpf","workspace_id":"ws_test"}}`
	golden2005 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.21.1"},"logged_time":1798343400000},"time":1798343400000,"category_uid":2,"category_name":"Findings","class_uid":2005,"class_name":"Incident Finding","activity_id":1,"activity_name":"Create","type_uid":200501,"severity_id":4,"severity":"High","status_id":2,"status":"In Progress","finding_info_list":[{"uid":"case_1","title":"Package case: openssl (episode 2)","desc":"Package case: openssl (episode 2)","types":["package"],"created_time":1798336800000,"modified_time":1798343400000,"first_seen_time":1798336800000,"last_seen_time":1798343700000}],"priority_id":3,"priority":"High","assignee":{"uid":"user_1","name":"user_1","type":"User"},"unmapped":{"acknowledged_by":"user_1","case_key":"deadbeef","episode":2,"host_id":"host_1","hostname":"web-01","kind":"package","state":"investigating","target":{"ecosystem":"ubuntu","kind":"package","package_name":"openssl"},"workspace_id":"ws_test"}}`
)

func TestGoldenFixturesAllClasses(t *testing.T) {
	fixtures := map[string]struct {
		ev   Event
		want string
	}{
		"2001": {MapFinding(testFinding(models.CategoryExposure, nil, models.SeverityHigh), "ws_test", testNow), golden2001},
		"2002": {MapFinding(testFinding(models.CategoryCVE, []string{"CVE-2024-0001"}, models.SeverityHigh), "ws_test", testNow), golden2002},
		"2003": {MapComplianceControl(models.ComplianceControlAssessment{ControlID: "1.1", Family: "access_control", Status: models.ControlOutcomeFail, OpenFindings: 3}, "ws_test", testNow), golden2003},
		"2004": {MapRuntimeEvent(testRuntimeEvent(models.SeverityHigh), "ws_test"), golden2004},
		"2005": {MapCase(testCase("f_test_1"), nil, "ws_test"), golden2005},
	}
	for classID, tc := range fixtures {
		t.Run(classID, func(t *testing.T) {
			if err := ValidateEvent(tc.ev); err != nil {
				t.Fatalf("ValidateEvent: %v", err)
			}
			got, err := MarshalDeterministic(tc.ev)
			if err != nil {
				t.Fatalf("MarshalDeterministic: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("golden mismatch for class %s\ngot:  %s\nwant: %s", classID, string(got), tc.want)
			}
			var decoded Event
			if err := json.Unmarshal([]byte(tc.want), &decoded); err != nil {
				t.Fatalf("golden fixture is not valid event JSON: %v", err)
			}
			if err := ValidateEvent(decoded); err != nil {
				t.Fatalf("golden fixture failed schema validation: %v", err)
			}
			var generic map[string]any
			if err := json.Unmarshal([]byte(tc.want), &generic); err != nil {
				t.Fatalf("golden fixture is not valid JSON: %v", err)
			}
			for _, required := range []string{"metadata", "time", "category_uid", "class_uid", "activity_id", "type_uid", "severity_id", "severity", "status_id", "status"} {
				if _, ok := generic[required]; !ok {
					t.Fatalf("golden fixture missing required top-level field %q", required)
				}
			}
		})
	}
}

func TestMapFindingPerAdvisoryFixAvailability(t *testing.T) {
	f := testFinding(models.CategoryCVE, []string{"CVE-2026-98761", "CVE-2026-98762"}, models.SeverityHigh)
	f.Evidence["fix_available"] = false
	f.Evidence["advisory_fixes"] = []models.PackageFixRequirement{{
		AdvisoryID: "CVE-2026-98761", Ecosystem: "Red Hat:9", PackageName: "Widget", RequiredFixedVersion: "2.0-1",
	}}
	ev := MapFinding(f, "ws_test", testNow)
	if len(ev.Vulnerabilities) != 2 {
		t.Fatalf("vulnerabilities = %d, want 2", len(ev.Vulnerabilities))
	}
	byID := map[string]bool{}
	for _, v := range ev.Vulnerabilities {
		byID[v.CVE.UID] = v.IsFixAvailable
	}
	if !byID["CVE-2026-98761"] || byID["CVE-2026-98762"] {
		t.Fatalf("per-advisory IsFixAvailable = %+v, want CVE-2026-98761=true CVE-2026-98762=false", byID)
	}
	// R94 #6: Reconciling carried unfixed A with fresh fixed B must export A=false and B=true identically to joint evaluation.
	debHost := models.Host{ID: "h-r94-ocsf", Hostname: "r94-ocsf", OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}
	debFacts := models.SnapshotFacts{
		Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: testNow, CoverageVersion: models.CurrentCoverageVersion}},
	}
	bA := &analyzer.OfflineBundle{GeneratedAt: testNow, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R94-OCSF-A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9461"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0"}},
	}}}
	bB := &analyzer.OfflineBundle{GeneratedAt: testNow, Advisories: []models.TriageAdvisory{
		{ID: "DSA-R94-OCSF-A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9461"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0"}}},
		{ID: "DSA-R94-OCSF-B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9462"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
	}}
	resA := analyzer.New(bA).AnalyzeWithOptions(context.Background(), "ws_test", debHost, models.Snapshot{ID: "s-a", HostID: debHost.ID, Facts: debFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: testNow})
	prev := map[string]models.Finding{}
	for _, f0 := range resA.Findings {
		if f0.RuleID == analyzer.RuleCVEPackage {
			prev[f0.Fingerprint] = f0
		}
	}
	resB := analyzer.New(bB).AnalyzeWithOptions(context.Background(), "ws_test", debHost, models.Snapshot{ID: "s-b", HostID: debHost.ID, Facts: debFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: testNow.Add(time.Minute)})
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&resB, debFacts, prev, analyzer.CarryForwardOptions{Host: debHost, OSVEvaluated: resB.OSVEvaluated, ReferenceNow: testNow.Add(time.Minute)})
	for _, mf := range resB.Findings {
		if mf.RuleID != analyzer.RuleCVEPackage {
			continue
		}
		mev := MapFinding(mf, "ws_test", testNow.Add(time.Minute))
		gotFix := map[string]bool{}
		for _, v := range mev.Vulnerabilities {
			gotFix[v.CVE.UID] = v.IsFixAvailable
		}
		if gotFix["CVE-2026-9461"] || !gotFix["CVE-2026-9462"] {
			t.Fatalf("R94 #6 reconciled OCSF IsFixAvailable = %+v, want CVE-2026-9461=false CVE-2026-9462=true", gotFix)
		}
	}
}
