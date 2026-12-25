package compliance

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func customSLAPolicy() models.Policy {
	policy := testPolicy()
	policy.SLADays = &models.SLAPolicy{
		KEV:      5,
		Critical: 10,
		High:     12,
		Medium:   20,
		Low:      30,
		DueSoon:  2,
	}
	return policy
}

func TestBuildSummaryCustomSLAPolicyAndDueSoonWindow(t *testing.T) {
	findings := []models.Finding{
		{
			ID: "f-crit-due-soon", HostID: "h-db", Fingerprint: "BBBB0001CCCC",
			RuleID: analyzer.RuleComplianceEmptyPassword, Category: models.CategoryCompliance,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Title: "Critical due soon", Controls: []string{"IA-5"},
			FirstSeenAt: testNow.Add(-9 * 24 * time.Hour),
		},
		{
			ID: "f-med-overdue", HostID: "h-db", Fingerprint: "BBBB0002CCCC",
			RuleID: analyzer.RuleComplianceAuditdInactive, Category: models.CategoryCompliance,
			Severity: models.SeverityMedium, Status: models.FindingStatusOpen,
			Title: "Medium overdue", Controls: []string{"AU-2"},
			FirstSeenAt: testNow.Add(-21 * 24 * time.Hour),
		},
		{
			ID: "f-high-on-track", HostID: "h-db", Fingerprint: "BBBB0003CCCC",
			RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "High on track", Controls: []string{"RA-5"},
			FirstSeenAt: testNow.Add(-5 * 24 * time.Hour),
		},
	}

	summary := BuildSummary(testHosts(), nil, findings, customSLAPolicy(), testNow, nil)
	if summary.SLA.TotalOpen != 3 || summary.SLA.Overdue != 1 || summary.SLA.DueSoon != 1 || summary.SLA.OnTrack != 1 {
		t.Fatalf("SLA breakdown = %+v, want total 3 overdue 1 due-soon 1 on-track 1", summary.SLA)
	}
	byID := make(map[string]models.ComplianceSLAItem, len(summary.SLAItems))
	for _, item := range summary.SLAItems {
		byID[item.FindingID] = item
	}
	if item := byID["f-crit-due-soon"]; item.SLADays != 10 || item.SLAStatus != models.SLAStatusDueSoon || !item.SLADueAt.Equal(testNow.Add(24*time.Hour)) {
		t.Fatalf("critical custom SLA item = %+v", item)
	}
	if item := byID["f-med-overdue"]; item.SLADays != 20 || item.SLAStatus != models.SLAStatusOverdue || !item.SLADueAt.Equal(testNow.Add(-24*time.Hour)) {
		t.Fatalf("medium custom SLA item = %+v", item)
	}
	if item := byID["f-high-on-track"]; item.SLADays != 12 || item.SLAStatus != models.SLAStatusOnTrack || !item.SLADueAt.Equal(testNow.Add(7*24*time.Hour)) {
		t.Fatalf("high custom SLA item = %+v", item)
	}
}

func TestBuildPOAMRowsWithPolicyUsesCustomSLA(t *testing.T) {
	findings := []models.Finding{{
		ID: "f-crit", HostID: "h-db", Fingerprint: "CCCC0001DDDD",
		RuleID: analyzer.RuleComplianceEmptyPassword, Category: models.CategoryCompliance,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Title: "Critical finding", Controls: []string{"IA-5"},
		FirstSeenAt: testNow.Add(-5 * 24 * time.Hour),
	}}
	policy := customSLAPolicy()

	customRows := BuildPOAMRowsWithPolicy(testHosts(), findings, &policy, testNow, nil)
	if len(customRows) != 1 {
		t.Fatalf("custom rows = %d, want 1", len(customRows))
	}
	if customRows[0].SLADays != 10 || !customRows[0].SLADueAt.Equal(testNow.Add(5*24*time.Hour)) {
		t.Fatalf("custom poam row = %+v", customRows[0])
	}
	defaultRows := BuildPOAMRows(testHosts(), findings, testNow, nil)
	if len(defaultRows) != 1 || defaultRows[0].SLADays != 30 || !defaultRows[0].SLADueAt.Equal(testNow.Add(25*24*time.Hour)) {
		t.Fatalf("default poam rows = %+v", defaultRows)
	}
}

func TestBuildPOAMRowsWithClosuresAndPolicy(t *testing.T) {
	policy := customSLAPolicy()
	closure := testVerifiedClosure()
	if closure.SLADueAt != nil {
		t.Fatal("test closure unexpectedly has SLADueAt")
	}

	rows := BuildPOAMRowsWithClosuresAndPolicy(testHosts(), nil, []VerifiedClosure{closure}, &policy, testNow, nil)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	row := rows[0]
	if !row.Item.SLADueAt.Equal(testNow.Add(-80 * 24 * time.Hour)) {
		t.Fatalf("closure custom SLADueAt = %v, want %v", row.Item.SLADueAt, testNow.Add(-80*24*time.Hour))
	}
	if row.CaseID != closure.CaseID || row.ChangeRef != closure.ChangeRef ||
		row.ProofPayloadHash != closure.ProofPayloadHash || row.SigningKeyID != closure.SigningKeyID ||
		row.GovernanceSeq != closure.GovernanceSeq || row.GovernanceEntryHash != closure.GovernanceEntryHash {
		t.Fatalf("closure proof metadata altered: %+v", row)
	}
	if row.VerifiedAt == nil || !row.VerifiedAt.Equal(closure.VerifiedAt.UTC()) {
		t.Fatalf("verified at altered: %v", row.VerifiedAt)
	}

	fixedDue := testNow.Add(-1000 * time.Hour)
	immutable := testVerifiedClosure()
	immutable.SLADueAt = &fixedDue
	rows = BuildPOAMRowsWithClosuresAndPolicy(testHosts(), nil, []VerifiedClosure{immutable}, &policy, testNow, nil)
	if len(rows) != 1 || !rows[0].Item.SLADueAt.Equal(fixedDue.UTC()) {
		t.Fatalf("existing closure SLADueAt was overwritten: %+v", rows)
	}
	if rows[0].ProofPayloadHash != immutable.ProofPayloadHash || rows[0].GovernanceEntryHash != immutable.GovernanceEntryHash {
		t.Fatalf("immutable closure proof evidence altered: %+v", rows[0])
	}
}

func oscalMetadataProps(t *testing.T, data []byte) map[string]string {
	t.Helper()
	var doc struct {
		AssessmentResults struct {
			Metadata struct {
				Props []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"props"`
			} `json:"metadata"`
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse oscal: %v", err)
	}
	props := make(map[string]string, len(doc.AssessmentResults.Metadata.Props))
	for _, prop := range doc.AssessmentResults.Metadata.Props {
		props[prop.Name] = prop.Value
	}
	return props
}

func TestBuildOSCALAssessmentResultsCustomSLAMetadata(t *testing.T) {
	policy := customSLAPolicy()
	data, err := BuildOSCALAssessmentResults(testHosts(), testSnapshots(), testFindings(), policy, testNow, isKEV)
	if err != nil {
		t.Fatalf("build oscal: %v", err)
	}
	props := oscalMetadataProps(t, data)
	if props["baseline"] != models.BaselineFedRAMPModerate {
		t.Errorf("baseline prop = %q, want %q", props["baseline"], models.BaselineFedRAMPModerate)
	}
	want := map[string]string{
		"sla-custom":        "true",
		"sla-kev-days":      "5",
		"sla-critical-days": "10",
		"sla-high-days":     "12",
		"sla-medium-days":   "20",
		"sla-low-days":      "30",
		"sla-due-soon-days": "2",
	}
	for name, value := range want {
		if props[name] != value {
			t.Errorf("%s = %q, want %q", name, props[name], value)
		}
	}

	defaultData, err := BuildOSCALAssessmentResults(testHosts(), testSnapshots(), testFindings(), testPolicy(), testNow, isKEV)
	if err != nil {
		t.Fatalf("build default oscal: %v", err)
	}
	defaultProps := oscalMetadataProps(t, defaultData)
	if defaultProps["baseline"] != models.BaselineFedRAMPModerate {
		t.Errorf("default baseline prop = %q", defaultProps["baseline"])
	}
	for name, value := range map[string]string{
		"sla-custom":        "false",
		"sla-kev-days":      "15",
		"sla-critical-days": "30",
		"sla-high-days":     "30",
		"sla-medium-days":   "90",
		"sla-low-days":      "180",
		"sla-due-soon-days": "7",
	} {
		if defaultProps[name] != value {
			t.Errorf("default %s = %q, want %q", name, defaultProps[name], value)
		}
	}
}

func TestDefaultAndValidatePOAMColumns(t *testing.T) {
	want := []string{
		"poam_id", "controls", "weakness_name", "asset_identifier", "severity", "kev",
		"original_detection_date", "scheduled_completion_date", "sla_status", "status",
		"remediation_plan", "deviation_rationale",
	}
	got := DefaultPOAMColumns()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DefaultPOAMColumns = %v, want %v", got, want)
	}
	got[0] = "mutated"
	if DefaultPOAMColumns()[0] != "poam_id" {
		t.Fatal("DefaultPOAMColumns returned shared slice")
	}

	if cols, err := ValidatePOAMColumns(nil); err != nil || cols != nil {
		t.Fatalf("nil columns = %v, %v, want nil, nil", cols, err)
	}
	normalized, err := ValidatePOAMColumns([]string{" POAM_ID ", "Severity", "weakness_name"})
	if err != nil {
		t.Fatalf("validate normalized: %v", err)
	}
	if !reflect.DeepEqual(normalized, []string{"poam_id", "severity", "weakness_name"}) {
		t.Fatalf("normalized = %v", normalized)
	}
	for name, cols := range map[string][]string{
		"unknown":   {"poam_id", "owner"},
		"duplicate": {"poam_id", " POAM_ID"},
		"empty":     {"poam_id", "  "},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ValidatePOAMColumns(cols); err == nil {
				t.Fatalf("ValidatePOAMColumns(%v) succeeded, want error", cols)
			}
		})
	}
}

func TestRenderPOAMCSVWithColumns(t *testing.T) {
	rows := BuildPOAMRows(testHosts(), testFindings(), testNow, isKEV)
	rows = append([]models.ComplianceSLAItem(nil), rows...)
	rows[0].Title = "=cmd|' /C calc'!A0"
	rows[0].Hostname = "+host"
	rows[0].Remediation = "@sum"
	rows[0].DeviationNote = "\t=2+2"

	var defaultBuf bytes.Buffer
	if err := RenderPOAMCSV(&defaultBuf, rows); err != nil {
		t.Fatalf("render default: %v", err)
	}
	var nilBuf bytes.Buffer
	if err := RenderPOAMCSVWithColumns(&nilBuf, rows, nil); err != nil {
		t.Fatalf("render nil columns: %v", err)
	}
	if nilBuf.String() != defaultBuf.String() {
		t.Fatalf("nil column output diverged from default CSV:\n%s\n---\n%s", nilBuf.String(), defaultBuf.String())
	}

	var defaultColsBuf bytes.Buffer
	if err := RenderPOAMCSVWithColumns(&defaultColsBuf, rows, DefaultPOAMColumns()); err != nil {
		t.Fatalf("render default columns: %v", err)
	}
	if defaultColsBuf.String() != defaultBuf.String() {
		t.Fatalf("default columns output diverged from default CSV:\n%s\n---\n%s", defaultColsBuf.String(), defaultBuf.String())
	}

	cols := []string{"weakness_name", " poam_id ", "kev"}
	var buf bytes.Buffer
	if err := RenderPOAMCSVWithColumns(&buf, rows, cols); err != nil {
		t.Fatalf("render projected: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse projected: %v", err)
	}
	if len(records) != len(rows)+1 {
		t.Fatalf("records = %d, want %d", len(records), len(rows)+1)
	}
	wantHeader := []string{"Weakness Name", "POA&M ID", "KEV"}
	if !reflect.DeepEqual(records[0], wantHeader) {
		t.Fatalf("header = %v, want %v", records[0], wantHeader)
	}
	for i, record := range records[1:] {
		if len(record) != 3 {
			t.Fatalf("record %d columns = %d, want 3", i, len(record))
		}
		row := rows[i]
		if record[0] != sanitizeCSVCell(row.Title) || record[1] != sanitizeCSVCell(row.POAMID) {
			t.Errorf("record %d projected values = %v", i, record)
		}
		wantKEV := "No"
		if row.KEV {
			wantKEV = "Yes"
		}
		if record[2] != wantKEV {
			t.Errorf("record %d kev = %q, want %q", i, record[2], wantKEV)
		}
	}
	if records[1][0] != "'=cmd|' /C calc'!A0" {
		t.Errorf("formula sanitization changed: %q", records[1][0])
	}

	if err := RenderPOAMCSVWithColumns(&bytes.Buffer{}, rows, []string{"bogus"}); err == nil {
		t.Fatal("unknown column succeeded, want error")
	}
}

func TestRenderPOAMCSVWithClosuresAndColumns(t *testing.T) {
	closure := testVerifiedClosure()
	closure.Title = "=evil closure"
	closure.Remediation = "@bad"
	rows := BuildPOAMRowsWithClosures(testHosts(), testFindings(), []VerifiedClosure{closure}, testNow, isKEV)

	var defaultBuf bytes.Buffer
	if err := RenderPOAMCSVWithClosures(&defaultBuf, rows); err != nil {
		t.Fatalf("render default closures: %v", err)
	}
	var nilBuf bytes.Buffer
	if err := RenderPOAMCSVWithClosuresAndColumns(&nilBuf, rows, nil); err != nil {
		t.Fatalf("render nil closure columns: %v", err)
	}
	if nilBuf.String() != defaultBuf.String() {
		t.Fatalf("nil closure columns diverged from default CSV closure output")
	}

	cols := []string{"poam_id", "status", "weakness_name", "deviation_rationale"}
	var buf bytes.Buffer
	if err := RenderPOAMCSVWithClosuresAndColumns(&buf, rows, cols); err != nil {
		t.Fatalf("render projected closures: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse projected closures: %v", err)
	}
	if !reflect.DeepEqual(records[0], []string{"POA&M ID", "Status", "Weakness Name", "Deviation Rationale"}) {
		t.Fatalf("header = %v", records[0])
	}
	if len(records) != len(rows)+1 {
		t.Fatalf("records = %d, want %d", len(records), len(rows)+1)
	}
	verifiedRecord := records[len(records)-1]
	if len(verifiedRecord) != 4 {
		t.Fatalf("verified record columns = %d, want 4", len(verifiedRecord))
	}
	if verifiedRecord[1] != "verified" {
		t.Errorf("verified status = %q, want verified", verifiedRecord[1])
	}
	if verifiedRecord[2] != "'=evil closure" {
		t.Errorf("closure title not sanitized: %q", verifiedRecord[2])
	}
	if verifiedRecord[0] != "POAM-AAAA0008" {
		t.Errorf("verified poam id = %q", verifiedRecord[0])
	}

	if err := RenderPOAMCSVWithClosuresAndColumns(&bytes.Buffer{}, rows, []string{"poam_id", "poam_id"}); err == nil {
		t.Fatal("duplicate column succeeded, want error")
	}
}

func TestProjectPOAMRow(t *testing.T) {
	row := models.ComplianceSLAItem{
		POAMID:        "POAM-ABCD1234",
		Hostname:      "db-01",
		Severity:      models.SeverityHigh,
		Title:         "Weakness",
		Controls:      []string{"SC-7", "CM-7"},
		KEV:           true,
		FirstSeenAt:   testNow.Add(-10 * 24 * time.Hour),
		SLADueAt:      testNow.Add(20 * 24 * time.Hour),
		SLAStatus:     models.SLAStatusKEVUrgent,
		Status:        models.FindingStatusOpen,
		Remediation:   "Fix it",
		DeviationNote: "Compensating control",
	}
	projected, err := ProjectPOAMRow(row, []string{"POAM_ID", "controls", "kev", "original_detection_date", "scheduled_completion_date", "weakness_name"})
	if err != nil {
		t.Fatalf("ProjectPOAMRow: %v", err)
	}
	if len(projected) != 6 {
		t.Fatalf("projected keys = %v, want 6 entries", projected)
	}
	if projected["poam_id"] != "POAM-ABCD1234" || projected["weakness_name"] != "Weakness" {
		t.Errorf("projected strings = %+v", projected)
	}
	if !reflect.DeepEqual(projected["controls"], []string{"SC-7", "CM-7"}) {
		t.Errorf("projected controls = %#v", projected["controls"])
	}
	if projected["kev"] != true {
		t.Errorf("projected kev = %#v, want true", projected["kev"])
	}
	if projected["original_detection_date"] != "2026-11-27" || projected["scheduled_completion_date"] != "2026-12-27" {
		t.Errorf("projected dates = %v / %v", projected["original_detection_date"], projected["scheduled_completion_date"])
	}
	if _, ok := projected["severity"]; ok {
		t.Error("unrequested severity key present")
	}
	if _, err := ProjectPOAMRow(row, []string{"unknown"}); err == nil {
		t.Fatal("unknown column succeeded, want error")
	}
	if _, err := ProjectPOAMRow(row, []string{"poam_id", "POAM_ID"}); err == nil {
		t.Fatal("duplicate column succeeded, want error")
	}
}

func TestProjectPOAMRowEmptyColumns(t *testing.T) {
	projected, err := ProjectPOAMRow(models.ComplianceSLAItem{POAMID: "POAM-1"}, nil)
	if err != nil {
		t.Fatalf("ProjectPOAMRow nil: %v", err)
	}
	if len(projected) != 0 {
		t.Fatalf("projected = %v, want empty map", projected)
	}
}

func TestBuildOSCALAssessmentResultsWithClosuresCustomSLAPolicy(t *testing.T) {
	policy := customSLAPolicy()
	data, err := BuildOSCALAssessmentResultsWithClosures(
		testHosts(), testSnapshots(), nil, []VerifiedClosure{testVerifiedClosure()}, policy, testNow, nil,
	)
	if err != nil {
		t.Fatalf("build oscal closures: %v", err)
	}
	props := oscalMetadataProps(t, data)
	if props["baseline"] != models.BaselineFedRAMPModerate {
		t.Errorf("baseline = %q", props["baseline"])
	}
	if props["sla-custom"] != "true" || props["sla-critical-days"] != "10" || props["sla-due-soon-days"] != "2" {
		t.Errorf("custom closure SLA props = %v", props)
	}
}
