package ocsf

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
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

func TestProductionSourcesContainNoInsecureTLSOrProhibitedDashes(t *testing.T) {
	for _, name := range []string{"mapper.go"} {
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
	golden2001 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.23.0"},"logged_time":1798344000000},"time":1798344000000,"category_uid":2,"category_name":"Findings","class_uid":2001,"class_name":"Security Finding","activity_id":1,"activity_name":"Create","type_uid":200101,"severity_id":4,"severity":"High","status_id":1,"status":"Success","finding":{"uid":"f_test_1","title":"Test finding exposure","desc":"A test finding description","types":["exposure"],"created_time":1798171200000,"modified_time":1798340400000,"first_seen_time":1798171200000,"last_seen_time":1798340400000},"state_id":1,"state":"New","resources":[{"uid":"host_1","name":"web-01","type":"host","hostname":"web-01"}],"compliance":{"standards":["cis:1.1.1"],"control":"rule_test_1","status_id":3,"status":"Fail","status_detail":"finding status=open state=Open"},"unmapped":{"category":"exposure","evidence":{"arch":"amd64","ecosystem":"ubuntu","package":"openssl","version":"3.0.13"},"finding_status":"open","fingerprint":"fp_test_1","host_id":"host_1","hostname":"web-01","kev":true,"rule_id":"rule_test_1","workspace_id":"ws_test"}}`
	golden2002 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.23.0"},"logged_time":1798344000000},"time":1798344000000,"category_uid":2,"category_name":"Findings","class_uid":2002,"class_name":"Vulnerability Finding","activity_id":1,"activity_name":"Create","type_uid":200201,"severity_id":4,"severity":"High","status_id":1,"status":"New","finding_info":{"uid":"f_test_1","title":"Test finding cve","desc":"A test finding description","types":["cve"],"created_time":1798171200000,"modified_time":1798340400000,"first_seen_time":1798171200000,"last_seen_time":1798340400000},"resources":[{"uid":"host_1","name":"web-01","type":"host","hostname":"web-01"}],"vulnerabilities":[{"cve":{"uid":"CVE-2024-0001"},"title":"CVE-2024-0001","desc":"A test finding description","severity":"High","is_exploit_available":true,"remediation":{"desc":"Update openssl"},"affected_packages":[{"name":"openssl","version":"3.0.13","architecture":"amd64","package_manager":"ubuntu"}]}],"unmapped":{"category":"cve","evidence":{"arch":"amd64","ecosystem":"ubuntu","package":"openssl","version":"3.0.13"},"finding_status":"open","fingerprint":"fp_test_1","host_id":"host_1","hostname":"web-01","kev":true,"rule_id":"rule_test_1","workspace_id":"ws_test"}}`
	golden2003 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.23.0"},"logged_time":1798344000000},"time":1798344000000,"category_uid":2,"category_name":"Findings","class_uid":2003,"class_name":"Compliance Finding","activity_id":1,"activity_name":"Create","type_uid":200301,"severity_id":4,"severity":"High","status_id":1,"status":"New","finding_info":{"uid":"1.1","title":"Compliance control 1.1","desc":"Control 1.1 in family access_control has status fail with 3 open findings","types":["Compliance"],"created_time":1798344000000,"modified_time":1798344000000,"first_seen_time":1798344000000,"last_seen_time":1798344000000},"resources":[{"uid":"ws_test","name":"ws_test","type":"workspace"}],"compliance":{"standards":["access_control"],"control":"1.1","status_id":3,"status":"Fail","status_detail":"assessment_status=fail open_findings=3"},"unmapped":{"assessment_status":"fail","control_id":"1.1","family":"access_control","open_findings":3,"workspace_id":"ws_test"}}`
	golden2004 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.23.0"},"logged_time":1798344000000},"time":1798344000000,"category_uid":2,"category_name":"Findings","class_uid":2004,"class_name":"Detection Finding","activity_id":1,"activity_name":"Create","type_uid":200401,"severity_id":4,"severity":"High","status_id":1,"status":"New","finding_info":{"uid":"re_test_1","title":"Suspicious shell execution","desc":"Runtime exec detection from process sh","types":["exec","runtime"],"created_time":1798344000000,"modified_time":1798344000000,"first_seen_time":1798344000000,"last_seen_time":1798344000000,"analytic":{"uid":"runtime_rule_1","name":"Suspicious shell execution","type_id":1,"type":"Rule"},"attacks":[{"technique":{"uid":"T1059","name":"T1059"}}]},"evidences":[{"process":{"name":"sh","cmd_line":"sh -c echo hello","pid":4242,"file":{"name":"sh","path":"/bin/sh","type_id":1}},"file":{"name":"payload.sh","path":"/tmp/payload.sh","type_id":1},"src_endpoint":{"hostname":"web-01"},"dst_endpoint":{"ip":"10.0.0.5","port":443},"container":{"uid":"ctr_123","name":"ctr_123"},"data":{"kind":"exec","mitre_technique":"T1059","ppid":1000,"rule_id":"runtime_rule_1","rule_title":"Suspicious shell execution","uid":1000}}],"device":{"uid":"host_1","hostname":"web-01","name":"web-01","type_id":1,"type":"Server"},"unmapped":{"host_id":"host_1","hostname":"web-01","kind":"exec","mitre_technique":"T1059","sensor_mode":"core_ebpf","workspace_id":"ws_test"}}`
	golden2005 = `{"metadata":{"version":"1.3.0","product":{"name":"Vulnfrog","vendor_name":"Vulnfrog","version":"0.23.0"},"logged_time":1798343400000},"time":1798343400000,"category_uid":2,"category_name":"Findings","class_uid":2005,"class_name":"Incident Finding","activity_id":1,"activity_name":"Create","type_uid":200501,"severity_id":4,"severity":"High","status_id":2,"status":"In Progress","finding_info_list":[{"uid":"case_1","title":"Package case: openssl (episode 2)","desc":"Package case: openssl (episode 2)","types":["package"],"created_time":1798336800000,"modified_time":1798343400000,"first_seen_time":1798336800000,"last_seen_time":1798343700000}],"priority_id":3,"priority":"High","assignee":{"uid":"user_1","name":"user_1","type":"User"},"unmapped":{"acknowledged_by":"user_1","case_key":"deadbeef","episode":2,"host_id":"host_1","hostname":"web-01","kind":"package","state":"investigating","target":{"ecosystem":"ubuntu","kind":"package","package_name":"openssl"},"workspace_id":"ws_test"}}`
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
