package vex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type stubPageCall struct {
	workspaceID string
	afterMs     int64
	afterID     string
	limit       int
}

type stubStore struct {
	store.Store
	findings                []models.Finding
	findingsErr             error
	findingFilter           store.FindingFilter
	listFindingsCalls       int
	pages                   [][]models.CaseProof
	pageCalls               []stubPageCall
	pagesErr                error
	acceptances             []models.RiskAcceptance
	acceptancesErr          error
	workspaceCoverages      []models.RiskAcceptanceCoverage
	workspaceCoveragesErr   error
	workspaceCoveragesCalls int
	batchCalls              int
	batchParams             store.RiskAcceptanceBatchCreateParams
	batchErr                error
	batchResult             *store.RiskAcceptanceBatchResult
	auditCalled             bool
	builtAudit              store.GovernanceAuditAppendParams
	buildAuditErr           error
}

func (s *stubStore) ListWorkspaceVerifiedProofsPage(ctx context.Context, workspaceID string, afterVerifiedMs int64, afterID string, limit int) ([]models.CaseProof, error) {
	s.pageCalls = append(s.pageCalls, stubPageCall{workspaceID: workspaceID, afterMs: afterVerifiedMs, afterID: afterID, limit: limit})
	if s.pagesErr != nil {
		return nil, s.pagesErr
	}
	idx := len(s.pageCalls) - 1
	if idx < len(s.pages) {
		return s.pages[idx], nil
	}
	return []models.CaseProof{}, nil
}

func (s *stubStore) ListRiskAcceptances(ctx context.Context, workspaceID string) ([]models.RiskAcceptance, error) {
	if s.acceptancesErr != nil {
		return nil, s.acceptancesErr
	}
	return append([]models.RiskAcceptance(nil), s.acceptances...), nil
}

func (s *stubStore) ListWorkspaceRiskAcceptanceCoverages(ctx context.Context, workspaceID string) ([]models.RiskAcceptanceCoverage, error) {
	s.workspaceCoveragesCalls++
	if s.workspaceCoveragesErr != nil {
		return nil, s.workspaceCoveragesErr
	}
	return append([]models.RiskAcceptanceCoverage(nil), s.workspaceCoverages...), nil
}

func (s *stubStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	s.listFindingsCalls++
	s.findingFilter = filter
	if s.findingsErr != nil {
		return nil, s.findingsErr
	}
	out := make([]models.Finding, 0, len(s.findings))
	for _, f := range s.findings {
		if filter.Status != "" && f.Status != filter.Status {
			continue
		}
		if filter.HostID != "" && f.HostID != filter.HostID {
			continue
		}
		out = append(out, f)
	}
	return out, nil
}

func (s *stubStore) CreateRiskAcceptancesBatchAtomic(ctx context.Context, params store.RiskAcceptanceBatchCreateParams) (*store.RiskAcceptanceBatchResult, error) {
	s.batchCalls++
	s.batchParams = params
	if s.batchErr != nil {
		return nil, s.batchErr
	}
	if params.BuildAudit != nil {
		s.auditCalled = true
		built, err := params.BuildAudit(nil, nil, params.Now)
		if err != nil {
			return nil, err
		}
		s.builtAudit = built
	}
	if s.batchResult != nil {
		return s.batchResult, nil
	}
	res := &store.RiskAcceptanceBatchResult{}
	hosts := make(map[string]struct{})
	for _, item := range params.Items {
		res.Acceptances = append(res.Acceptances, item.Acceptance)
		for _, cov := range item.Coverages {
			if cov.HostID != "" {
				hosts[cov.HostID] = struct{}{}
			}
		}
	}
	for host := range hosts {
		res.AffectedHosts = append(res.AffectedHosts, host)
	}
	return res, nil
}

func testNow() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

func policyWithMaxSuppression(hours int) *models.Policy {
	p := models.DefaultPolicy("ws_1")
	p.MaxSuppressionHours = &hours
	return &p
}

func baseAcceptance(now time.Time) models.RiskAcceptance {
	return models.RiskAcceptance{
		ID:                "ra_1",
		WorkspaceID:       "ws_1",
		TargetType:        models.RiskAcceptanceTargetCVE,
		TargetValue:       "CVE-2026-1234",
		Owner:             "alice",
		ApproverID:        "bob",
		JustificationCode: JustificationComponentNotPresent,
		Justification:     "component is not present on the host",
		VEXStatus:         VEXStatusNotAffected,
		Status:            models.RiskAcceptanceStatusActive,
		ExpiresAt:         now.Add(24 * time.Hour),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
}

func validOpenVEXDocument() Document {
	return Document{
		Context:   OpenVEXContext,
		ID:        "https://example.test/vex/doc-1",
		Author:    "Vulnfrog",
		Timestamp: "2026-01-02T03:04:05Z",
		Version:   1,
		Statements: []Statement{{
			Vulnerability: Vulnerability{Name: "CVE-2026-1111"},
			Products:      []Product{{ID: "pkg:deb/openssl@3.0.1"}},
			Status:        VEXStatusNotAffected,
			Justification: JustificationComponentNotPresent,
		}},
	}
}

func cloneDocument(doc Document) Document {
	out := doc
	out.Statements = make([]Statement, len(doc.Statements))
	for i, stmt := range doc.Statements {
		stmt.Vulnerability.Aliases = append([]string(nil), stmt.Vulnerability.Aliases...)
		stmt.Products = make([]Product, len(stmt.Products))
		for j, product := range doc.Statements[i].Products {
			product.Subcomponents = append([]Subcomponent(nil), product.Subcomponents...)
			stmt.Products[j] = product
		}
		out.Statements[i] = stmt
	}
	return out
}

func marshalDocument(t *testing.T, doc Document) []byte {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	return raw
}

func TestEffectiveMaxDuration(t *testing.T) {
	if got := EffectiveMaxDuration(nil); got != MaxRiskAcceptanceDuration {
		t.Fatalf("nil policy max = %s, want %s", got, MaxRiskAcceptanceDuration)
	}
	if got := EffectiveMaxDuration(policyWithMaxSuppression(24)); got != 24*time.Hour {
		t.Fatalf("24h policy max = %s, want 24h", got)
	}
	if got := EffectiveMaxDuration(policyWithMaxSuppression(0)); got != MaxRiskAcceptanceDuration {
		t.Fatalf("0h policy max = %s, want %s", got, MaxRiskAcceptanceDuration)
	}
	if got := EffectiveMaxDuration(policyWithMaxSuppression(8760)); got != MaxRiskAcceptanceDuration {
		t.Fatalf("8760h policy max = %s, want %s", got, MaxRiskAcceptanceDuration)
	}
	if got := EffectiveMaxDuration(policyWithMaxSuppression(99999)); got != MaxRiskAcceptanceDuration {
		t.Fatalf("out of range policy max = %s, want %s", got, MaxRiskAcceptanceDuration)
	}
}

func TestValidateRiskAcceptanceValidCases(t *testing.T) {
	now := testNow()
	cases := []struct {
		name   string
		mutate func(*models.RiskAcceptance)
		policy *models.Policy
	}{
		{name: "not_affected_official", mutate: func(r *models.RiskAcceptance) {}},
		{name: "not_affected_impact_only", mutate: func(r *models.RiskAcceptance) {
			r.JustificationCode = ""
			r.ImpactStatement = "Not reachable from untrusted networks"
		}},
		{name: "accepted_business_risk", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusAffected
			r.JustificationCode = JustificationAcceptedBusinessRisk
			r.ImpactStatement = "Business owner accepts the residual risk"
		}},
		{name: "affected_without_code", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusAffected
			r.JustificationCode = ""
		}},
		{name: "under_investigation", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusUnderInvestigation
			r.JustificationCode = ""
		}},
		{name: "finding_target", mutate: func(r *models.RiskAcceptance) {
			r.TargetType = models.RiskAcceptanceTargetFinding
			r.TargetValue = "fnd_1"
		}},
		{name: "fingerprint_target", mutate: func(r *models.RiskAcceptance) {
			r.TargetType = models.RiskAcceptanceTargetFingerprint
			r.TargetValue = "fp_abc"
		}},
		{name: "policy_cap_exact", mutate: func(r *models.RiskAcceptance) {
			r.ExpiresAt = now.Add(24 * time.Hour)
		}, policy: policyWithMaxSuppression(24)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ra := baseAcceptance(now)
			tc.mutate(&ra)
			if err := ValidateRiskAcceptance(ra, tc.policy, now); err != nil {
				t.Fatalf("ValidateRiskAcceptance: %v", err)
			}
		})
	}
}

func TestValidateRiskAcceptanceRejections(t *testing.T) {
	now := testNow()
	cases := []struct {
		name   string
		mutate func(*models.RiskAcceptance)
		policy *models.Policy
	}{
		{name: "invalid_target_type", mutate: func(r *models.RiskAcceptance) { r.TargetType = "package" }},
		{name: "empty_target_value", mutate: func(r *models.RiskAcceptance) { r.TargetValue = "   " }},
		{name: "invalid_cve_value", mutate: func(r *models.RiskAcceptance) { r.TargetValue = "CVE-26-1" }},
		{name: "non_cve_under_cve_target", mutate: func(r *models.RiskAcceptance) { r.TargetValue = "GHSA-aaaa-bbbb-cccc" }},
		{name: "missing_owner", mutate: func(r *models.RiskAcceptance) { r.Owner = " " }},
		{name: "missing_approver", mutate: func(r *models.RiskAcceptance) { r.ApproverID = "" }},
		{name: "short_justification", mutate: func(r *models.RiskAcceptance) { r.Justification = "short" }},
		{name: "blank_justification", mutate: func(r *models.RiskAcceptance) { r.Justification = "        " }},
		{name: "long_justification", mutate: func(r *models.RiskAcceptance) { r.Justification = strings.Repeat("a", 2049) }},
		{name: "zero_expiry", mutate: func(r *models.RiskAcceptance) { r.ExpiresAt = time.Time{} }},
		{name: "past_expiry", mutate: func(r *models.RiskAcceptance) { r.ExpiresAt = now.Add(-time.Minute) }},
		{name: "equal_now_expiry", mutate: func(r *models.RiskAcceptance) { r.ExpiresAt = now }},
		{name: "over_default_max", mutate: func(r *models.RiskAcceptance) {
			r.ExpiresAt = now.Add(MaxRiskAcceptanceDuration + time.Second)
		}},
		{name: "over_policy_cap", mutate: func(r *models.RiskAcceptance) {
			r.ExpiresAt = now.Add(48 * time.Hour)
		}, policy: policyWithMaxSuppression(24)},
		{name: "empty_status", mutate: func(r *models.RiskAcceptance) { r.VEXStatus = "" }},
		{name: "invalid_status", mutate: func(r *models.RiskAcceptance) { r.VEXStatus = "bogus" }},
		{name: "user_declared_fixed", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusFixed
			r.JustificationCode = ""
		}},
		{name: "accepted_business_risk_not_affected", mutate: func(r *models.RiskAcceptance) {
			r.JustificationCode = JustificationAcceptedBusinessRisk
		}},
		{name: "not_affected_missing_both", mutate: func(r *models.RiskAcceptance) {
			r.JustificationCode = ""
			r.ImpactStatement = ""
		}},
		{name: "not_affected_unknown_justification", mutate: func(r *models.RiskAcceptance) {
			r.JustificationCode = "made_up_reason"
			r.ImpactStatement = "Impact statement present"
		}},
		{name: "affected_official_justification", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusAffected
		}},
		{name: "fixed_official_justification", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusFixed
		}},
		{name: "under_investigation_official_justification", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusUnderInvestigation
		}},
		{name: "fixed_accepted_business_risk", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusFixed
			r.JustificationCode = JustificationAcceptedBusinessRisk
		}},
		{name: "under_investigation_accepted_business_risk", mutate: func(r *models.RiskAcceptance) {
			r.VEXStatus = VEXStatusUnderInvestigation
			r.JustificationCode = JustificationAcceptedBusinessRisk
		}},
		{name: "unknown_justification_code", mutate: func(r *models.RiskAcceptance) { r.JustificationCode = "made_up_reason" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ra := baseAcceptance(now)
			tc.mutate(&ra)
			if err := ValidateRiskAcceptance(ra, tc.policy, now); err == nil {
				t.Fatalf("ValidateRiskAcceptance unexpectedly accepted %+v", ra)
			}
		})
	}
}

func TestEffectiveStatusAndIsActiveAt(t *testing.T) {
	now := testNow()
	expires := now.Add(time.Hour)
	ra := baseAcceptance(now)
	ra.ExpiresAt = expires
	if got := EffectiveStatus(ra, now); got != models.RiskAcceptanceStatusActive {
		t.Fatalf("before expiry status = %s, want active", got)
	}
	if !IsActiveAt(ra, expires.Add(-time.Nanosecond)) {
		t.Fatal("acceptance should be active one nanosecond before expiry")
	}
	if got := EffectiveStatus(ra, expires); got != models.RiskAcceptanceStatusExpired {
		t.Fatalf("at expiry status = %s, want expired", got)
	}
	if got := EffectiveStatus(ra, expires.Add(time.Second)); got != models.RiskAcceptanceStatusExpired {
		t.Fatalf("after expiry status = %s, want expired", got)
	}
	if IsActiveAt(ra, expires) {
		t.Fatal("acceptance must not be active at expiry boundary")
	}
	revoked := ra
	revoked.Status = models.RiskAcceptanceStatusRevoked
	if got := EffectiveStatus(revoked, expires.Add(time.Hour)); got != models.RiskAcceptanceStatusRevoked {
		t.Fatalf("revoked status = %s, want revoked", got)
	}
	if IsActiveAt(revoked, now) {
		t.Fatal("revoked acceptance must not be active")
	}
	expired := ra
	expired.Status = models.RiskAcceptanceStatusExpired
	if got := EffectiveStatus(expired, now); got != models.RiskAcceptanceStatusExpired {
		t.Fatalf("explicit expired status = %s, want expired", got)
	}
}

func TestBuildCoveragesForFindings(t *testing.T) {
	now := testNow()
	f1 := models.Finding{
		ID:          "fnd_1",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_1",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-0002", "CVE-2026-0001", "CVE-2026-0001"},
		Evidence: map[string]any{
			"package":   "openssl",
			"version":   "3.0.1",
			"ecosystem": "deb",
		},
	}
	f2 := models.Finding{
		ID:          "fnd_2",
		WorkspaceID: "ws_1",
		HostID:      "host_2",
		Fingerprint: "fp_2",
		Category:    models.CategoryCVE,
		CVEIDs:      []string{"CVE-2026-0001"},
		Evidence: map[string]any{
			"package_name":    "curl",
			"package_version": "8.0.0",
			"ecosystem":       "deb",
			"product_id":      "pkg:deb/curl@8.0.0",
		},
	}
	ra := baseAcceptance(now)
	ra.TargetValue = "CVE-2026-0001"
	cov := BuildCoveragesForFindings("ws_1", "ra_1", ra, []models.Finding{f1, f2})
	if len(cov) != 2 {
		t.Fatalf("cve coverages = %d, want 2: %+v", len(cov), cov)
	}
	if cov[0].CVEID != "CVE-2026-0001" || cov[0].Fingerprint != "fp_1" || cov[0].HostID != "host_1" ||
		cov[0].PackageName != "openssl" || cov[0].PackageVersion != "3.0.1" || cov[0].Ecosystem != "deb" ||
		cov[0].ProductID != "pkg:deb/openssl@3.0.1" || cov[0].WorkspaceID != "ws_1" || cov[0].AcceptanceID != "ra_1" {
		t.Fatalf("unexpected first coverage %+v", cov[0])
	}
	if cov[1].Fingerprint != "fp_2" || cov[1].ProductID != "pkg:deb/curl@8.0.0" || cov[1].PackageName != "curl" {
		t.Fatalf("unexpected second coverage %+v", cov[1])
	}
	raFingerprint := ra
	raFingerprint.TargetType = models.RiskAcceptanceTargetFingerprint
	raFingerprint.TargetValue = "fp_1"
	cov = BuildCoveragesForFindings("ws_1", "ra_1", raFingerprint, []models.Finding{f1, f2})
	if len(cov) != 2 || cov[0].CVEID != "CVE-2026-0001" || cov[1].CVEID != "CVE-2026-0002" {
		t.Fatalf("fingerprint coverages = %+v, want both CVEs sorted", cov)
	}
	raFinding := ra
	raFinding.TargetType = models.RiskAcceptanceTargetFinding
	raFinding.TargetValue = "fnd_1"
	cov = BuildCoveragesForFindings("ws_1", "ra_1", raFinding, []models.Finding{f1, f2})
	if len(cov) != 2 || cov[0].Fingerprint != "fp_1" || cov[1].Fingerprint != "fp_1" {
		t.Fatalf("finding coverages = %+v", cov)
	}
	raHost := ra
	raHost.HostID = "host_2"
	cov = BuildCoveragesForFindings("ws_1", "ra_1", raHost, []models.Finding{f1, f2})
	if len(cov) != 1 || cov[0].HostID != "host_2" || cov[0].ProductID != "pkg:deb/curl@8.0.0" {
		t.Fatalf("host-filtered coverages = %+v", cov)
	}
	raHost.HostID = "host_missing"
	if cov = BuildCoveragesForFindings("ws_1", "ra_1", raHost, []models.Finding{f1, f2}); len(cov) != 0 {
		t.Fatalf("host mismatch coverages = %+v, want none", cov)
	}
	noCVEFinding := models.Finding{
		ID:          "fnd_nocve",
		WorkspaceID: "ws_1",
		HostID:      "host_3",
		Fingerprint: "fp_nocve",
		Evidence:    map[string]any{"package": "openssl", "version": "3.0.1", "ecosystem": "deb"},
	}
	raFingerprint.TargetValue = "fp_nocve"
	cov = BuildCoveragesForFindings("ws_1", "ra_1", raFingerprint, []models.Finding{noCVEFinding})
	if len(cov) != 1 || cov[0].Fingerprint != "fp_nocve" || cov[0].HostID != "host_3" || cov[0].CVEID != "" ||
		cov[0].PackageName != "openssl" || cov[0].PackageVersion != "3.0.1" || cov[0].Ecosystem != "deb" ||
		cov[0].ProductID != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("no-CVE fingerprint coverages = %+v, want one non-CVE coverage", cov)
	}
	raFinding.TargetType = models.RiskAcceptanceTargetFinding
	raFinding.TargetValue = "fnd_nocve"
	cov = BuildCoveragesForFindings("ws_1", "ra_1", raFinding, []models.Finding{noCVEFinding})
	if len(cov) != 1 || cov[0].Fingerprint != "fp_nocve" || cov[0].CVEID != "" || cov[0].ProductID != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("no-CVE finding coverages = %+v, want one non-CVE coverage", cov)
	}
	raCVENoMatch := ra
	raCVENoMatch.TargetValue = "CVE-2026-9999"
	if cov = BuildCoveragesForFindings("ws_1", "ra_1", raCVENoMatch, []models.Finding{noCVEFinding}); len(cov) != 0 {
		t.Fatalf("no-CVE CVE-target coverages = %+v, want none", cov)
	}
}

func TestParseAndValidateOpenVEXValid(t *testing.T) {
	doc := validOpenVEXDocument()
	doc.Role = "vendor"
	doc.Tooling = "vulnfrog"
	doc.Statements = []Statement{
		{
			Vulnerability:   Vulnerability{Name: "CVE-2026-1111"},
			Products:        []Product{{ID: "pkg:deb/openssl@3.0.1", Subcomponents: []Subcomponent{{ID: "pkg:deb/libssl@3.0.1"}}}},
			Status:          VEXStatusNotAffected,
			Justification:   JustificationComponentNotPresent,
			ImpactStatement: "Component absent",
		},
		{
			Vulnerability:   Vulnerability{Name: "CVE-2026-2222"},
			Products:        []Product{{ID: "pkg:deb/openssl@3.0.1"}, {ID: "pkg:deb/openssl@3.0.2"}},
			Status:          VEXStatusNotAffected,
			ImpactStatement: "Reachability blocked by policy",
		},
		{
			Vulnerability:   Vulnerability{Name: "CVE-2026-3333"},
			Products:        []Product{{ID: "pkg:deb/openssl@3.0.1"}},
			Status:          VEXStatusAffected,
			ActionStatement: "Upgrade openssl",
		},
		{
			Vulnerability: Vulnerability{Name: "CVE-2026-4444"},
			Products:      []Product{{ID: "pkg:deb/openssl@3.0.1"}},
			Status:        VEXStatusFixed,
		},
		{
			Vulnerability: Vulnerability{Name: "CVE-2026-5555"},
			Products:      []Product{{ID: "pkg:deb/openssl@3.0.1"}},
			Status:        VEXStatusUnderInvestigation,
		},
	}
	raw := marshalDocument(t, doc)
	parsed, err := ParseAndValidateOpenVEX(raw)
	if err != nil {
		t.Fatalf("ParseAndValidateOpenVEX: %v", err)
	}
	if parsed.Context != OpenVEXContext || len(parsed.Statements) != 5 {
		t.Fatalf("parsed document = %+v", parsed)
	}
}

func TestParseAndValidateOpenVEXRejections(t *testing.T) {
	valid := validOpenVEXDocument()
	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "empty", raw: nil},
		{name: "too_large", raw: bytes.Repeat([]byte(" "), MaxOpenVEXBytes+1)},
		{name: "duplicate_top_level_key", raw: []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/1","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-1111"},"products":[{"@id":"pkg:deb/openssl@3.0.1"}],"status":"fixed"}]}`)},
		{name: "duplicate_nested_key", raw: []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/1","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-1111"},"products":[{"@id":"pkg:deb/openssl@3.0.1","identifiers":{"purl":"pkg:deb/openssl@3.0.1","purl":"pkg:deb/openssl@3.0.1"}}],"status":"fixed"}]}`)},
		{name: "case_variant_duplicate_key", raw: []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/1","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-1111"},"products":[{"@id":"pkg:deb/openssl@3.0.1"}],"status":"fixed","Status":"affected"}]}`)},
		{name: "unknown_top_level_field", raw: []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/1","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"unexpected":true,"statements":[]}`)},
		{name: "unknown_statement_field", raw: []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/1","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-1111"},"products":[{"@id":"pkg:deb/openssl@3.0.1"}],"status":"fixed","unexpected":true}]}`)},
		{name: "unknown_product_field", raw: []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/1","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-1111"},"products":[{"@id":"pkg:deb/openssl@3.0.1","unexpected":1}],"status":"fixed"}]}`)},
		{name: "trailing_object", raw: append(marshalDocument(t, valid), []byte(`{}`)...)},
		{name: "trailing_garbage", raw: append(marshalDocument(t, valid), []byte(` trailing`)...)},
		{name: "trailing_array_token", raw: append(marshalDocument(t, valid), []byte(`]`)...)},
		{name: "wrong_context", raw: func() []byte {
			d := cloneDocument(valid)
			d.Context = "https://openvex.dev/ns/v0.1.0"
			return marshalDocument(t, d)
		}()},
		{name: "missing_id", raw: func() []byte {
			d := cloneDocument(valid)
			d.ID = " "
			return marshalDocument(t, d)
		}()},
		{name: "missing_author", raw: func() []byte {
			d := cloneDocument(valid)
			d.Author = ""
			return marshalDocument(t, d)
		}()},
		{name: "invalid_timestamp", raw: func() []byte {
			d := cloneDocument(valid)
			d.Timestamp = "not-a-time"
			return marshalDocument(t, d)
		}()},
		{name: "invalid_last_updated", raw: func() []byte {
			d := cloneDocument(valid)
			d.LastUpdated = "yesterday"
			return marshalDocument(t, d)
		}()},
		{name: "version_zero", raw: func() []byte {
			d := cloneDocument(valid)
			d.Version = 0
			return marshalDocument(t, d)
		}()},
		{name: "empty_statements", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements = nil
			return marshalDocument(t, d)
		}()},
		{name: "invalid_status", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Status = "not_real"
			return marshalDocument(t, d)
		}()},
		{name: "missing_vuln_name", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Vulnerability.Name = ""
			return marshalDocument(t, d)
		}()},
		{name: "empty_products", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Products = nil
			return marshalDocument(t, d)
		}()},
		{name: "missing_product_id", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Products[0].ID = ""
			return marshalDocument(t, d)
		}()},
		{name: "duplicate_product_id_in_statement", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Products = append(d.Statements[0].Products, Product{ID: "Pkg:deb/openssl@3.0.1"})
			return marshalDocument(t, d)
		}()},
		{name: "missing_subcomponent_id", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Products[0].Subcomponents = []Subcomponent{{ID: " "}}
			return marshalDocument(t, d)
		}()},
		{name: "not_affected_missing_justification_and_impact", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Justification = ""
			return marshalDocument(t, d)
		}()},
		{name: "not_affected_invalid_justification", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Justification = "made_up_reason"
			return marshalDocument(t, d)
		}()},
		{name: "not_affected_accepted_business_risk", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Justification = JustificationAcceptedBusinessRisk
			return marshalDocument(t, d)
		}()},
		{name: "not_affected_blank_impact", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Justification = ""
			d.Statements[0].ImpactStatement = "   "
			return marshalDocument(t, d)
		}()},
		{name: "affected_missing_action", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Status = VEXStatusAffected
			d.Statements[0].Justification = ""
			return marshalDocument(t, d)
		}()},
		{name: "affected_blank_action", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Status = VEXStatusAffected
			d.Statements[0].Justification = ""
			d.Statements[0].ActionStatement = "  "
			return marshalDocument(t, d)
		}()},
		{name: "affected_justification_forbidden", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Status = VEXStatusAffected
			d.Statements[0].ActionStatement = "Upgrade"
			return marshalDocument(t, d)
		}()},
		{name: "fixed_justification_forbidden", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Status = VEXStatusFixed
			return marshalDocument(t, d)
		}()},
		{name: "under_investigation_justification_forbidden", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Status = VEXStatusUnderInvestigation
			return marshalDocument(t, d)
		}()},
		{name: "conflicting_status", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements = append(d.Statements, Statement{
				Vulnerability:   Vulnerability{Name: "CVE-2026-1111"},
				Products:        []Product{{ID: "pkg:deb/openssl@3.0.1"}},
				Status:          VEXStatusAffected,
				ActionStatement: "Upgrade",
			})
			return marshalDocument(t, d)
		}()},
		{name: "conflicting_justification", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements = append(d.Statements, Statement{
				Vulnerability: Vulnerability{Name: "CVE-2026-1111"},
				Products:      []Product{{ID: "pkg:deb/openssl@3.0.1"}},
				Status:        VEXStatusNotAffected,
				Justification: JustificationVulnerableCodeNotPresent,
			})
			return marshalDocument(t, d)
		}()},
		{name: "conflicting_impact", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements[0].Justification = ""
			d.Statements[0].ImpactStatement = "first impact"
			d.Statements = append(d.Statements, Statement{
				Vulnerability:   Vulnerability{Name: "CVE-2026-1111"},
				Products:        []Product{{ID: "pkg:deb/openssl@3.0.1"}},
				Status:          VEXStatusNotAffected,
				ImpactStatement: "second impact",
			})
			return marshalDocument(t, d)
		}()},
		{name: "duplicate_statement", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements = append(d.Statements, d.Statements[0])
			return marshalDocument(t, d)
		}()},
		{name: "normalized_conflict_case", raw: func() []byte {
			d := cloneDocument(valid)
			d.Statements = append(d.Statements, Statement{
				Vulnerability: Vulnerability{Name: "cve-2026-1111"},
				Products:      []Product{{ID: " PKG:DEB/openssl@3.0.1 "}},
				Status:        VEXStatusFixed,
			})
			return marshalDocument(t, d)
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAndValidateOpenVEX(tc.raw); err == nil {
				t.Fatalf("ParseAndValidateOpenVEX unexpectedly accepted %s", tc.name)
			}
		})
	}
}

func TestParseAndValidateOpenVEXStatementLimit(t *testing.T) {
	d := validOpenVEXDocument()
	d.Statements = make([]Statement, 0, MaxOpenVEXStatements+1)
	for i := 0; i < MaxOpenVEXStatements+1; i++ {
		d.Statements = append(d.Statements, Statement{
			Vulnerability: Vulnerability{Name: fmt.Sprintf("CVE-2026-%05d", i+10000)},
			Products:      []Product{{ID: "pkg:deb/openssl@3.0.1"}},
			Status:        VEXStatusFixed,
		})
	}
	raw := marshalDocument(t, d)
	if len(raw) <= MaxOpenVEXBytes {
		if _, err := ParseAndValidateOpenVEX(raw); err == nil {
			t.Fatal("statement limit was not enforced")
		}
	}
}

func TestGenerateOpenVEXDeterministicAndStatuses(t *testing.T) {
	now := testNow()
	ws := "ws_vex"
	base := "https://vex.example.test/"
	fOpen := models.Finding{
		ID:          "fnd_open",
		WorkspaceID: ws,
		HostID:      "host_1",
		Fingerprint: "fp_open",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-1001"},
		Evidence: map[string]any{
			"package":   "openssl",
			"version":   "3.0.1",
			"ecosystem": "deb",
		},
		Remediation: "Upgrade openssl to 3.0.2",
	}
	fResolved := models.Finding{
		ID:          "fnd_resolved",
		WorkspaceID: ws,
		HostID:      "host_1",
		Fingerprint: "fp_resolved",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusResolved,
		CVEIDs:      []string{"CVE-2026-2002"},
		Evidence: map[string]any{
			"package":   "curl",
			"version":   "8.0.0",
			"ecosystem": "deb",
		},
		Remediation: "Upgrade curl",
	}
	fFixed := models.Finding{
		ID:          "fnd_fixed",
		WorkspaceID: ws,
		HostID:      "host_1",
		Fingerprint: "fp_fixed",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusResolved,
		CVEIDs:      []string{"CVE-2026-3003"},
		Evidence: map[string]any{
			"package":   "zlib",
			"version":   "1.0.0",
			"ecosystem": "deb",
		},
	}
	fSuppressed := models.Finding{
		ID:          "fnd_suppressed",
		WorkspaceID: ws,
		HostID:      "host_1",
		Fingerprint: "fp_suppressed",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-4004"},
		Evidence: map[string]any{
			"package":   "bash",
			"version":   "5.2",
			"ecosystem": "deb",
		},
		Remediation: "Upgrade bash",
	}
	fImpact := models.Finding{
		ID:          "fnd_impact",
		WorkspaceID: ws,
		HostID:      "host_2",
		Fingerprint: "fp_impact",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-6006"},
		Evidence: map[string]any{
			"package":   "busybox",
			"version":   "1.36.0",
			"ecosystem": "deb",
		},
		Remediation: "Upgrade busybox",
	}
	fBusiness := models.Finding{
		ID:          "fnd_business",
		WorkspaceID: ws,
		HostID:      "host_2",
		Fingerprint: "fp_business",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-7007"},
		Evidence: map[string]any{
			"package":   "nginx",
			"version":   "1.24.0",
			"ecosystem": "deb",
		},
		Remediation: "Business accepts risk until Q4",
	}
	fInvestigating := models.Finding{
		ID:          "fnd_investigating",
		WorkspaceID: ws,
		HostID:      "host_2",
		Fingerprint: "fp_investigating",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-8008"},
		Evidence: map[string]any{
			"package":   "sudo",
			"version":   "1.9.0",
			"ecosystem": "deb",
		},
		Remediation: "Upgrade sudo",
	}
	notAffected := baseAcceptance(now)
	notAffected.ID = "ra_na"
	notAffected.WorkspaceID = ws
	notAffected.TargetValue = "CVE-2026-4004"
	expired := baseAcceptance(now)
	expired.ID = "ra_expired"
	expired.WorkspaceID = ws
	expired.TargetValue = "CVE-2026-5005"
	expired.ExpiresAt = now
	revoked := baseAcceptance(now)
	revoked.ID = "ra_revoked"
	revoked.WorkspaceID = ws
	revoked.TargetValue = "CVE-2026-5006"
	revoked.Status = models.RiskAcceptanceStatusRevoked
	impactOnly := baseAcceptance(now)
	impactOnly.ID = "ra_impact"
	impactOnly.WorkspaceID = ws
	impactOnly.TargetValue = "CVE-2026-6006"
	impactOnly.JustificationCode = ""
	impactOnly.ImpactStatement = "Not reachable from untrusted networks"
	businessRisk := baseAcceptance(now)
	businessRisk.ID = "ra_business"
	businessRisk.WorkspaceID = ws
	businessRisk.TargetValue = "CVE-2026-7007"
	businessRisk.VEXStatus = VEXStatusAffected
	businessRisk.JustificationCode = JustificationAcceptedBusinessRisk
	businessRisk.ImpactStatement = "Business accepts risk until Q4"
	investigating := baseAcceptance(now)
	investigating.ID = "ra_investigating"
	investigating.WorkspaceID = ws
	investigating.TargetValue = "CVE-2026-8008"
	investigating.VEXStatus = VEXStatusUnderInvestigation
	investigating.JustificationCode = ""
	closure, err := json.Marshal([]models.CaseProofClosureFinding{{
		FindingID:   fFixed.ID,
		Fingerprint: fFixed.Fingerprint,
		HostID:      fFixed.HostID,
		CVEs:        []string{"CVE-2026-3003", "GHSA-aaaa-bbbb-cccc"},
	}})
	if err != nil {
		t.Fatalf("marshal closure: %v", err)
	}
	proof := models.CaseProof{ID: "prf_1", WorkspaceID: ws, CaseID: "case_1", ClosureFindingsJSON: string(closure)}
	coverages := []models.RiskAcceptanceCoverage{
		{
			WorkspaceID: ws, AcceptanceID: notAffected.ID, Fingerprint: fSuppressed.Fingerprint, HostID: fSuppressed.HostID,
			CVEID: notAffected.TargetValue, PackageName: "bash", PackageVersion: "5.2", Ecosystem: "deb", ProductID: "pkg:deb/bash@5.2",
		},
		{
			WorkspaceID: ws, AcceptanceID: impactOnly.ID, Fingerprint: fImpact.Fingerprint, HostID: fImpact.HostID,
			CVEID: impactOnly.TargetValue, PackageName: "busybox", PackageVersion: "1.36.0", Ecosystem: "deb", ProductID: "pkg:deb/busybox@1.36.0",
		},
		{
			WorkspaceID: ws, AcceptanceID: businessRisk.ID, Fingerprint: fBusiness.Fingerprint, HostID: fBusiness.HostID,
			CVEID: businessRisk.TargetValue, PackageName: "nginx", PackageVersion: "1.24.0", Ecosystem: "deb", ProductID: "pkg:deb/nginx@1.24.0",
		},
		{
			WorkspaceID: ws, AcceptanceID: investigating.ID, Fingerprint: fInvestigating.Fingerprint, HostID: fInvestigating.HostID,
			CVEID: investigating.TargetValue, PackageName: "sudo", PackageVersion: "1.9.0", Ecosystem: "deb", ProductID: "pkg:deb/sudo@1.9.0",
		},
	}
	opts := GenerateOptions{
		WorkspaceID:     ws,
		BaseURL:         base,
		Author:          "Security Team",
		Role:            "vendor",
		Now:             now,
		Findings:        []models.Finding{fOpen, fResolved, fFixed, fSuppressed, fImpact, fBusiness, fInvestigating},
		RiskAcceptances: []models.RiskAcceptance{notAffected, expired, revoked, impactOnly, businessRisk, investigating},
		Proofs:          []models.CaseProof{proof},
		Coverages:       coverages,
	}
	doc, err := GenerateOpenVEX(opts)
	if err != nil {
		t.Fatalf("GenerateOpenVEX: %v", err)
	}
	if doc.Context != OpenVEXContext || doc.Author != "Security Team" || doc.Version != 1 {
		t.Fatalf("unexpected document header: %+v", doc)
	}
	if doc.Timestamp != now.Format(time.RFC3339) {
		t.Fatalf("timestamp = %q", doc.Timestamp)
	}
	prefix := "https://vex.example.test/vex/" + ws + "/"
	if !strings.HasPrefix(doc.ID, prefix) || len(doc.ID) != len(prefix)+16 {
		t.Fatalf("@id = %q, want prefix %q plus 16 hex chars", doc.ID, prefix)
	}
	raw := marshalDocument(t, *doc)
	if _, err := ParseAndValidateOpenVEX(raw); err != nil {
		t.Fatalf("generated document invalid: %v", err)
	}
	byCVE := make(map[string]Statement)
	for _, stmt := range doc.Statements {
		byCVE[stmt.Vulnerability.Name] = stmt
	}
	if stmt, ok := byCVE["CVE-2026-1001"]; !ok || stmt.Status != VEXStatusAffected || stmt.ActionStatement != "Upgrade openssl to 3.0.2" ||
		len(stmt.Products) != 1 || stmt.Products[0].ID != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("open finding statement = %+v", stmt)
	}
	if _, ok := byCVE["CVE-2026-2002"]; ok {
		t.Fatal("resolved unverified finding must not generate a fixed statement")
	}
	if stmt, ok := byCVE["CVE-2026-3003"]; !ok || stmt.Status != VEXStatusFixed ||
		len(stmt.Products) != 1 || stmt.Products[0].ID != "pkg:deb/zlib@1.0.0" {
		t.Fatalf("proof fixed statement = %+v", stmt)
	}
	if stmt, ok := byCVE["CVE-2026-4004"]; !ok || stmt.Status != VEXStatusNotAffected ||
		stmt.Justification != JustificationComponentNotPresent {
		t.Fatalf("not_affected statement = %+v", stmt)
	}
	if _, ok := byCVE["CVE-2026-5005"]; ok {
		t.Fatal("expired acceptance must not generate statement")
	}
	if _, ok := byCVE["CVE-2026-5006"]; ok {
		t.Fatal("revoked acceptance must not generate statement")
	}
	if stmt, ok := byCVE["CVE-2026-6006"]; !ok || stmt.Status != VEXStatusNotAffected ||
		stmt.Justification != "" || stmt.ImpactStatement != "Not reachable from untrusted networks" {
		t.Fatalf("impact-only statement = %+v", stmt)
	}
	if stmt, ok := byCVE["CVE-2026-7007"]; !ok || stmt.Status != VEXStatusAffected ||
		stmt.ActionStatement != "Business accepts risk until Q4" {
		t.Fatalf("business risk statement = %+v", stmt)
	}
	if stmt, ok := byCVE["CVE-2026-8008"]; !ok || stmt.Status != VEXStatusUnderInvestigation {
		t.Fatalf("under investigation statement = %+v", stmt)
	}
	doc2, err := GenerateOpenVEX(opts)
	if err != nil {
		t.Fatalf("second GenerateOpenVEX: %v", err)
	}
	raw2 := marshalDocument(t, *doc2)
	if !bytes.Equal(raw, raw2) || doc.ID != doc2.ID {
		t.Fatal("GenerateOpenVEX output is not deterministic")
	}
	if _, err := GenerateOpenVEX(GenerateOptions{WorkspaceID: ws, BaseURL: base, Now: now}); err == nil {
		t.Fatal("GenerateOpenVEX with no inputs should fail")
	}
}

func TestLoadAllVerifiedProofsPaginatesUntilEmpty(t *testing.T) {
	stub := &stubStore{
		pages: [][]models.CaseProof{
			{{ID: "prf_1", VerifiedMs: 300}, {ID: "prf_2", VerifiedMs: 200}},
			{{ID: "prf_3", VerifiedMs: 100}},
			{},
		},
	}
	proofs, err := LoadAllVerifiedProofs(context.Background(), stub, "ws_1")
	if err != nil {
		t.Fatalf("LoadAllVerifiedProofs: %v", err)
	}
	if len(proofs) != 3 || proofs[0].ID != "prf_1" || proofs[2].ID != "prf_3" {
		t.Fatalf("proofs = %+v", proofs)
	}
	if len(stub.pageCalls) != 3 {
		t.Fatalf("page calls = %d, want 3 (loops past short page until empty)", len(stub.pageCalls))
	}
	if stub.pageCalls[0].afterMs != 0 || stub.pageCalls[0].afterID != "" {
		t.Fatalf("first cursor = %+v", stub.pageCalls[0])
	}
	if stub.pageCalls[1].afterMs != 200 || stub.pageCalls[1].afterID != "prf_2" {
		t.Fatalf("second cursor = %+v", stub.pageCalls[1])
	}
	if stub.pageCalls[2].afterMs != 100 || stub.pageCalls[2].afterID != "prf_3" {
		t.Fatalf("third cursor = %+v", stub.pageCalls[2])
	}
	if _, err := LoadAllVerifiedProofs(context.Background(), nil, "ws_1"); err == nil {
		t.Fatal("nil store should fail")
	}
	if _, err := LoadAllVerifiedProofs(context.Background(), stub, " "); err == nil {
		t.Fatal("empty workspace should fail")
	}
	stub.pagesErr = errors.New("page failed")
	if _, err := LoadAllVerifiedProofs(context.Background(), stub, "ws_1"); err == nil {
		t.Fatal("page error should propagate")
	}
}

func TestGenerateOpenVEXLoadsAllProofPagesFromStore(t *testing.T) {
	now := testNow()
	closure1, _ := json.Marshal([]models.CaseProofClosureFinding{{FindingID: "fnd_1", Fingerprint: "fp_1", HostID: "host_1", CVEs: []string{"CVE-2026-9101"}}})
	closure2, _ := json.Marshal([]models.CaseProofClosureFinding{{FindingID: "fnd_2", Fingerprint: "fp_2", HostID: "host_2", CVEs: []string{"CVE-2026-9102"}}})
	stub := &stubStore{
		pages: [][]models.CaseProof{
			{{ID: "prf_1", VerifiedMs: 2, ClosureFindingsJSON: string(closure1)}},
			{{ID: "prf_2", VerifiedMs: 1, ClosureFindingsJSON: string(closure2)}},
		},
	}
	doc, err := GenerateOpenVEX(GenerateOptions{
		Context:     context.Background(),
		Store:       stub,
		WorkspaceID: "ws_1",
		BaseURL:     "https://vex.example.test",
		Now:         now,
		Findings: []models.Finding{
			{
				ID:          "fnd_1",
				WorkspaceID: "ws_1",
				HostID:      "host_1",
				Fingerprint: "fp_1",
				Status:      models.FindingStatusResolved,
				CVEIDs:      []string{"CVE-2026-9101"},
				Evidence:    map[string]any{"package": "openssl", "version": "3.0.1", "ecosystem": "deb"},
			},
			{
				ID:          "fnd_2",
				WorkspaceID: "ws_1",
				HostID:      "host_2",
				Fingerprint: "fp_2",
				Status:      models.FindingStatusResolved,
				CVEIDs:      []string{"CVE-2026-9102"},
				Evidence:    map[string]any{"package": "curl", "version": "8.0.0", "ecosystem": "deb"},
			},
		},
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX via store: %v", err)
	}
	if len(stub.pageCalls) != 3 {
		t.Fatalf("page calls = %d, want 3", len(stub.pageCalls))
	}
	if stub.workspaceCoveragesCalls != 1 {
		t.Fatalf("workspace coverage calls = %d, want 1", stub.workspaceCoveragesCalls)
	}
	if len(doc.Statements) != 2 {
		t.Fatalf("statements = %+v, want both pages of proofs", doc.Statements)
	}
	if doc.Statements[0].Vulnerability.Name != "CVE-2026-9101" || doc.Statements[1].Vulnerability.Name != "CVE-2026-9102" {
		t.Fatalf("unexpected statements: %+v", doc.Statements)
	}
}

func importFixture() (models.Finding, time.Time) {
	now := testNow()
	finding := models.Finding{
		ID:          "fnd_1",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_1",
		Category:    models.CategoryCVE,
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-1111", "CVE-2026-2222"},
		Evidence: map[string]any{
			"package":   "openssl",
			"version":   "3.0.1",
			"ecosystem": "deb",
		},
	}
	return finding, now
}

func TestImportOpenVEXMatchesExactlyAndCommitsAtomically(t *testing.T) {
	finding, now := importFixture()
	expires := now.Add(24 * time.Hour)
	doc := validOpenVEXDocument()
	doc.ID = "https://example.test/vex/import-1"
	doc.Statements = []Statement{
		{
			Vulnerability: Vulnerability{Name: "CVE-2026-1111"},
			Products:      []Product{{ID: "pkg:deb/openssl@3.0.1"}},
			Status:        VEXStatusNotAffected,
			Justification: JustificationVulnerableCodeNotPresent,
		},
		{
			Vulnerability:   Vulnerability{Name: "CVE-2026-2222"},
			Products:        []Product{{ID: "pkg:deb/openssl@3.0.1"}},
			Status:          VEXStatusNotAffected,
			ImpactStatement: "Not reachable from untrusted networks",
		},
	}
	raw := marshalDocument(t, doc)
	stub := &stubStore{findings: []models.Finding{finding}}
	res, err := ImportOpenVEX(context.Background(), stub, ImportOptions{
		WorkspaceID:   "ws_1",
		Owner:         "alice",
		ApproverID:    "bob",
		ApproverEmail: "bob@example.test",
		ExpiresAt:     expires,
		Now:           now,
		Data:          raw,
	})
	if err != nil {
		t.Fatalf("ImportOpenVEX: %v", err)
	}
	if stub.batchCalls != 1 {
		t.Fatalf("batch calls = %d, want 1", stub.batchCalls)
	}
	if stub.listFindingsCalls != 1 || stub.findingFilter.Status != "" {
		t.Fatalf("ListFindings calls = %d filter = %+v", stub.listFindingsCalls, stub.findingFilter)
	}
	if res == nil || res.Count != 2 || res.Imported != 2 || len(res.Acceptances) != 2 || len(res.Coverages) != 2 {
		t.Fatalf("result = %+v", res)
	}
	if res.Document == nil || res.Document.ID != doc.ID {
		t.Fatalf("result document = %+v", res.Document)
	}
	seenCodes := make(map[string]bool)
	seenImpact := false
	byID := make(map[string]models.RiskAcceptance)
	for _, ra := range res.Acceptances {
		if ra.WorkspaceID != "ws_1" || ra.Owner != "alice" || ra.ApproverID != "bob" || ra.ApproverEmail != "bob@example.test" {
			t.Fatalf("acceptance metadata = %+v", ra)
		}
		if ra.TargetType != models.RiskAcceptanceTargetCVE || ra.VEXStatus != VEXStatusNotAffected ||
			ra.Status != models.RiskAcceptanceStatusActive || !ra.ExpiresAt.Equal(expires) {
			t.Fatalf("acceptance fields = %+v", ra)
		}
		if ra.ID == "" || len([]rune(ra.Justification)) < 8 {
			t.Fatalf("acceptance id/justification = %+v", ra)
		}
		byID[ra.ID] = ra
		if ra.JustificationCode == JustificationVulnerableCodeNotPresent && ra.TargetValue == "CVE-2026-1111" {
			seenCodes[ra.JustificationCode] = true
		}
		if ra.TargetValue == "CVE-2026-2222" {
			if ra.JustificationCode != "" || ra.ImpactStatement != "Not reachable from untrusted networks" {
				t.Fatalf("impact-only acceptance = %+v", ra)
			}
			seenImpact = true
		}
	}
	if !seenCodes[JustificationVulnerableCodeNotPresent] || !seenImpact {
		t.Fatalf("acceptances missing expected fields: %+v", res.Acceptances)
	}
	for _, cov := range res.Coverages {
		ra, ok := byID[cov.AcceptanceID]
		if !ok {
			t.Fatalf("coverage points at unknown acceptance: %+v", cov)
		}
		if cov.WorkspaceID != "ws_1" || cov.Fingerprint != "fp_1" || cov.HostID != "host_1" ||
			cov.PackageName != "openssl" || cov.PackageVersion != "3.0.1" || cov.Ecosystem != "deb" ||
			cov.ProductID != "pkg:deb/openssl@3.0.1" || cov.CVEID != ra.TargetValue {
			t.Fatalf("unexpected coverage %+v for acceptance %+v", cov, ra)
		}
	}
	if len(stub.batchParams.Items) != 2 {
		t.Fatalf("batch items = %d, want 2", len(stub.batchParams.Items))
	}
	if stub.batchParams.Audit == nil {
		t.Fatal("batch params missing audit")
	}
	if !stub.auditCalled || stub.builtAudit.WorkspaceID != "ws_1" || stub.builtAudit.PayloadJSON == "" ||
		stub.builtAudit.OutboxID == "" {
		t.Fatalf("built audit = %+v called=%v", stub.builtAudit, stub.auditCalled)
	}
	if len(res.AffectedHosts) != 1 || res.AffectedHosts[0] != "host_1" {
		t.Fatalf("affected hosts = %+v", res.AffectedHosts)
	}
}

func TestImportOpenVEXRejections(t *testing.T) {
	finding, now := importFixture()
	expires := now.Add(24 * time.Hour)
	validRaw := marshalDocument(t, validOpenVEXDocument())
	validDoc := validOpenVEXDocument()
	validDoc.Statements[0].Vulnerability.Name = "CVE-2026-1111"
	matchingRaw := marshalDocument(t, validDoc)
	cases := []struct {
		name string
		opts ImportOptions
		stub *stubStore
	}{
		{name: "missing_workspace", opts: ImportOptions{Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "missing_owner", opts: ImportOptions{WorkspaceID: "ws_1", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "blank_owner", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "  ", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "missing_approver", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ExpiresAt: expires, Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "zero_expiry", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "past_expiry", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: now.Add(-time.Hour), Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "expiry_at_now", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: now, Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "expiry_over_default_max", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: now.Add(MaxRiskAcceptanceDuration + time.Second), Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "expiry_over_policy_cap", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: now.Add(48 * time.Hour), Policy: policyWithMaxSuppression(24), Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "missing_document", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "invalid_document", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: append(validRaw, []byte(" trailing")...)}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "unmatched_cve", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Vulnerability.Name = "CVE-2026-9999"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "unmatched_product_version", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Products[0].ID = "pkg:deb/openssl@3.0.2"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "unmatched_product_name", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Products[0].ID = "pkg:deb/curl@3.0.1"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "unmatched_ecosystem", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Products[0].ID = "pkg:rpm/openssl@3.0.1"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "unmatched_namespace", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Products[0].ID = "pkg:deb/vendor/openssl@3.0.1"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "non_purl_product", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Products[0].ID = "openssl"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "unversioned_product", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Products[0].ID = "pkg:deb/openssl"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "invalid_cve_name", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Vulnerability.Name = "GHSA-aaaa-bbbb-cccc"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "no_not_affected_statements", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements[0].Status = VEXStatusAffected
			d.Statements[0].Justification = ""
			d.Statements[0].ActionStatement = "Upgrade"
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "second_statement_unmatched", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: func() []byte {
			d := cloneDocument(validDoc)
			d.Statements = append(d.Statements, Statement{
				Vulnerability: Vulnerability{Name: "CVE-2026-2222"},
				Products:      []Product{{ID: "pkg:deb/openssl@9.9.9"}},
				Status:        VEXStatusNotAffected,
				Justification: JustificationComponentNotPresent,
			})
			return marshalDocument(t, d)
		}()}, stub: &stubStore{findings: []models.Finding{finding}}},
		{name: "ambiguous_metadata", opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: matchingRaw}, stub: &stubStore{findings: []models.Finding{finding, {
			ID:          "fnd_2",
			WorkspaceID: "ws_1",
			HostID:      "host_2",
			Fingerprint: "fp_2",
			Category:    models.CategoryCVE,
			Status:      models.FindingStatusOpen,
			CVEIDs:      []string{"CVE-2026-1111"},
			Evidence: map[string]any{
				"product_id":      "pkg:deb/openssl@3.0.1",
				"package_name":    "curl",
				"package_version": "3.0.1",
				"ecosystem":       "deb",
			},
		}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ImportOpenVEX(context.Background(), tc.stub, tc.opts)
			if err == nil {
				t.Fatalf("ImportOpenVEX unexpectedly accepted %s: %+v", tc.name, res)
			}
			if tc.stub.batchCalls != 0 {
				t.Fatalf("batch was called %d times on rejected import %s", tc.stub.batchCalls, tc.name)
			}
		})
	}
	directOpts := ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Document: &validDoc}
	if validDoc.Statements[0].Vulnerability.Name != "CVE-2026-1111" {
		t.Fatal("test setup expected updated vulnerability name")
	}
	if _, err := ImportOpenVEX(context.Background(), &stubStore{findings: []models.Finding{finding}}, directOpts); err != nil {
		t.Fatalf("Document pointer import failed: %v", err)
	}
	policyOpts := ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: now.Add(24 * time.Hour), Policy: policyWithMaxSuppression(24), Now: now, Data: matchingRaw}
	if _, err := ImportOpenVEX(context.Background(), &stubStore{findings: []models.Finding{finding}}, policyOpts); err != nil {
		t.Fatalf("exact policy cap import failed: %v", err)
	}
}

func TestImportOpenVEXStoreErrorRollsBack(t *testing.T) {
	finding, now := importFixture()
	doc := validOpenVEXDocument()
	doc.Statements[0].Vulnerability.Name = "CVE-2026-1111"
	stub := &stubStore{findings: []models.Finding{finding}, batchErr: errors.New("transaction failed")}
	res, err := ImportOpenVEX(context.Background(), stub, ImportOptions{
		WorkspaceID: "ws_1",
		Owner:       "alice",
		ApproverID:  "bob",
		ExpiresAt:   now.Add(time.Hour),
		Now:         now,
		Data:        marshalDocument(t, doc),
	})
	if err == nil || res != nil {
		t.Fatalf("ImportOpenVEX result=%+v err=%v, want nil result and error", res, err)
	}
	if stub.batchCalls != 1 {
		t.Fatalf("batch calls = %d, want 1", stub.batchCalls)
	}
}

func TestNotificationEffectiveMaxMatchesPolicy(t *testing.T) {
	policy := policyWithMaxSuppression(12)
	if got := EffectiveMaxDuration(policy); got != time.Duration(notification.EffectiveMaxSuppressionHours(policy))*time.Hour {
		t.Fatalf("EffectiveMaxDuration = %s, notification max = %d", got, notification.EffectiveMaxSuppressionHours(policy))
	}
}

func TestBuildCoveragesUsesSharedCanonicalProductIdentity(t *testing.T) {
	now := testNow()
	finding := models.Finding{
		ID:          "fnd_shared",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_shared",
		CVEIDs:      []string{"CVE-2026-0001"},
		Evidence: map[string]any{
			"pkg":               "openssl",
			"pkg_version":       "3.0.1",
			"package_ecosystem": "deb",
		},
	}
	name, version, ecosystem, productID := models.ExtractFindingProductIdentity(finding)
	if name != "openssl" || version != "3.0.1" || ecosystem != "deb" ||
		productID != models.CanonicalProductID("deb", "openssl", "3.0.1") {
		t.Fatalf("shared identity extraction = %q %q %q %q", name, version, ecosystem, productID)
	}
	if got := findingVEXProductID(finding); got != productID {
		t.Fatalf("findingVEXProductID = %q, want shared %q", got, productID)
	}
	ra := baseAcceptance(now)
	ra.TargetValue = "CVE-2026-0001"
	coverages := BuildCoveragesForFindings("ws_1", "ra_1", ra, []models.Finding{finding})
	if len(coverages) != 1 {
		t.Fatalf("coverages = %+v, want 1", coverages)
	}
	if coverages[0].PackageName != name || coverages[0].PackageVersion != version ||
		coverages[0].Ecosystem != ecosystem || coverages[0].ProductID != productID {
		t.Fatalf("coverage identity = %+v, want shared identity", coverages[0])
	}
	explicit := finding
	explicit.Evidence = map[string]any{
		"package_name":    "@scope/pkg",
		"package_version": "1.0.0",
		"ecosystem":       "npm",
		"productId":       "pkg:npm/@scope/pkg@1.0.0",
	}
	_, _, _, explicitPID := models.ExtractFindingProductIdentity(explicit)
	if explicitPID != "pkg:npm/@scope/pkg@1.0.0" || findingVEXProductID(explicit) != explicitPID {
		t.Fatalf("explicit productId identity = %q / %q", explicitPID, findingVEXProductID(explicit))
	}
}

func TestGenerateOpenVEXNoCartesianProduct(t *testing.T) {
	now := testNow()
	findingA := models.Finding{
		ID:          "fnd_a",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_a",
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-1111"},
		Evidence:    map[string]any{"package": "openssl", "version": "3.0.1", "ecosystem": "deb"},
		Remediation: "Upgrade openssl",
	}
	findingB := models.Finding{
		ID:          "fnd_b",
		WorkspaceID: "ws_1",
		HostID:      "host_2",
		Fingerprint: "fp_b",
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-1111"},
		Evidence:    map[string]any{"package": "curl", "version": "8.0.0", "ecosystem": "deb"},
		Remediation: "Upgrade curl",
	}
	ra := baseAcceptance(now)
	ra.ID = "ra_exact"
	ra.TargetValue = "CVE-2026-1111"
	coverages := []models.RiskAcceptanceCoverage{
		{
			WorkspaceID: "ws_1", AcceptanceID: ra.ID, Fingerprint: "fp_a", HostID: "host_1",
			CVEID: "CVE-2026-1111", PackageName: "openssl", PackageVersion: "3.0.1",
			Ecosystem: "deb", ProductID: "pkg:deb/openssl@3.0.1",
		},
		{
			WorkspaceID: "ws_1", AcceptanceID: ra.ID, Fingerprint: "fp_stale", HostID: "host_3",
			CVEID: "CVE-2026-1111", PackageName: "nginx", PackageVersion: "1.0.0",
			Ecosystem: "deb", ProductID: "pkg:deb/nginx@1.0.0",
		},
	}
	doc, err := GenerateOpenVEX(GenerateOptions{
		WorkspaceID:     "ws_1",
		Now:             now,
		Findings:        []models.Finding{findingA, findingB},
		RiskAcceptances: []models.RiskAcceptance{ra},
		Coverages:       coverages,
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX: %v", err)
	}
	var notAffectedProducts []string
	affectedProducts := make(map[string]bool)
	for _, stmt := range doc.Statements {
		if stmt.Vulnerability.Name != "CVE-2026-1111" {
			continue
		}
		switch stmt.Status {
		case VEXStatusNotAffected:
			for _, product := range stmt.Products {
				notAffectedProducts = append(notAffectedProducts, product.ID)
			}
		case VEXStatusAffected:
			for _, product := range stmt.Products {
				affectedProducts[product.ID] = true
			}
		}
	}
	if len(notAffectedProducts) != 1 || notAffectedProducts[0] != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("not_affected products = %v, want only exact covered product", notAffectedProducts)
	}
	if !affectedProducts["pkg:deb/curl@8.0.0"] {
		t.Fatalf("affected products = %v, want uncovered finding preserved", affectedProducts)
	}
}

func TestGenerateOpenVEXOpenRecurrenceBeatsHistoricalProof(t *testing.T) {
	now := testNow()
	firstSeen := now.Add(-48 * time.Hour)
	oldFinding := models.Finding{
		ID:          "fnd_old",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_recurring",
		Status:      models.FindingStatusResolved,
		CVEIDs:      []string{"CVE-2026-2222"},
		Evidence:    map[string]any{"package": "openssl", "version": "3.0.1", "ecosystem": "deb"},
		FirstSeenAt: firstSeen,
	}
	recurrence := models.Finding{
		ID:          "fnd_recurrence",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_recurring",
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-2222"},
		Evidence:    map[string]any{"package": "openssl", "version": "3.0.1", "ecosystem": "deb"},
		FirstSeenAt: firstSeen.Add(24 * time.Hour),
		Remediation: "Upgrade openssl",
	}
	closure, err := json.Marshal([]models.CaseProofClosureFinding{{
		FindingID:   oldFinding.ID,
		Fingerprint: oldFinding.Fingerprint,
		HostID:      oldFinding.HostID,
		FirstSeenAt: oldFinding.FirstSeenAt,
		CVEs:        oldFinding.CVEIDs,
	}})
	if err != nil {
		t.Fatalf("marshal closure: %v", err)
	}
	doc, err := GenerateOpenVEX(GenerateOptions{
		WorkspaceID: "ws_1",
		Now:         now,
		Findings:    []models.Finding{oldFinding, recurrence},
		Proofs:      []models.CaseProof{{ID: "prf_old", ClosureFindingsJSON: string(closure)}},
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX: %v", err)
	}
	if len(doc.Statements) != 1 {
		t.Fatalf("statements = %+v, want single affected statement", doc.Statements)
	}
	stmt := doc.Statements[0]
	if stmt.Vulnerability.Name != "CVE-2026-2222" || stmt.Status != VEXStatusAffected ||
		len(stmt.Products) != 1 || stmt.Products[0].ID != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("recurrence statement = %+v, want affected", stmt)
	}
}

func TestGenerateOpenVEXProofRequiresExactCorrelation(t *testing.T) {
	now := testNow()
	firstSeen := now.Add(-72 * time.Hour)
	resolved := models.Finding{
		ID:          "fnd_resolved",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_resolved",
		Status:      models.FindingStatusResolved,
		CVEIDs:      []string{"CVE-2026-3333"},
		Evidence:    map[string]any{"package": "curl", "version": "8.0.0", "ecosystem": "deb"},
		FirstSeenAt: firstSeen,
	}
	base := models.CaseProofClosureFinding{
		FindingID:   resolved.ID,
		Fingerprint: resolved.Fingerprint,
		HostID:      resolved.HostID,
		FirstSeenAt: resolved.FirstSeenAt,
		CVEs:        resolved.CVEIDs,
	}
	mismatches := []struct {
		name string
		cf   models.CaseProofClosureFinding
	}{
		{name: "finding_id", cf: func() models.CaseProofClosureFinding {
			cf := base
			cf.FindingID = "fnd_other"
			return cf
		}()},
		{name: "host_id", cf: func() models.CaseProofClosureFinding {
			cf := base
			cf.HostID = "host_other"
			return cf
		}()},
		{name: "fingerprint", cf: func() models.CaseProofClosureFinding {
			cf := base
			cf.Fingerprint = "fp_other"
			return cf
		}()},
		{name: "first_seen_ms", cf: func() models.CaseProofClosureFinding {
			cf := base
			cf.FirstSeenAt = cf.FirstSeenAt.Add(time.Millisecond)
			return cf
		}()},
	}
	for _, tc := range mismatches {
		t.Run(tc.name, func(t *testing.T) {
			closure, err := json.Marshal([]models.CaseProofClosureFinding{tc.cf})
			if err != nil {
				t.Fatalf("marshal closure: %v", err)
			}
			if doc, err := GenerateOpenVEX(GenerateOptions{
				WorkspaceID: "ws_1",
				Now:         now,
				Findings:    []models.Finding{resolved},
				Proofs:      []models.CaseProof{{ID: "prf_mismatch", ClosureFindingsJSON: string(closure)}},
			}); err == nil {
				t.Fatalf("mismatched proof correlated: %+v", doc)
			}
		})
	}
	exactClosure, err := json.Marshal([]models.CaseProofClosureFinding{base})
	if err != nil {
		t.Fatalf("marshal exact closure: %v", err)
	}
	doc, err := GenerateOpenVEX(GenerateOptions{
		WorkspaceID: "ws_1",
		Now:         now,
		Findings:    []models.Finding{resolved},
		Proofs:      []models.CaseProof{{ID: "prf_exact", ClosureFindingsJSON: string(exactClosure)}},
	})
	if err != nil {
		t.Fatalf("exact proof correlation failed: %v", err)
	}
	if len(doc.Statements) != 1 || doc.Statements[0].Status != VEXStatusFixed ||
		doc.Statements[0].Products[0].ID != "pkg:deb/curl@8.0.0" {
		t.Fatalf("exact proof statement = %+v", doc.Statements)
	}
}

func TestCanonicalProductIdentityPreservesDistinctions(t *testing.T) {
	base := "pkg:deb/OpenSSL@3.0.1?arch=amd64#bin"
	if got := canonicalProductIdentityKey(" PKG:DEB/OpenSSL@3.0.1?arch=amd64#bin "); got != base {
		t.Fatalf("canonical key = %q, want %q", got, base)
	}
	for _, variant := range []string{
		"pkg:deb/openssl@3.0.1?arch=amd64#bin",
		"pkg:deb/OpenSSL@3.0.1?arch=arm64#bin",
		"pkg:deb/OpenSSL@3.0.1?arch=amd64#sbin",
		"pkg:deb/OpenSSL@3.0.1",
		"pkg:deb/vendor/OpenSSL@3.0.1?arch=amd64#bin",
	} {
		if canonicalProductIdentityKey(variant) == canonicalProductIdentityKey(base) {
			t.Fatalf("canonical key collided for %q", variant)
		}
	}
	doc := validOpenVEXDocument()
	doc.Statements[0].Status = VEXStatusFixed
	doc.Statements[0].Justification = ""
	doc.Statements[0].Products = []Product{
		{ID: "pkg:deb/OpenSSL@3.0.1?arch=amd64#bin"},
		{ID: "pkg:deb/openssl@3.0.1?arch=arm64#bin"},
	}
	if _, err := ParseAndValidateOpenVEX(marshalDocument(t, doc)); err != nil {
		t.Fatalf("distinct product identities rejected: %v", err)
	}
}

func TestGenerateOpenVEXZeroCoverageAcceptanceEmitsNothing(t *testing.T) {
	now := testNow()
	finding := models.Finding{
		ID: "fnd_1", WorkspaceID: "ws_1", HostID: "host_1", Fingerprint: "fp_1",
		Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-1111"},
		Evidence: map[string]any{"package": "openssl", "version": "3.0.1", "ecosystem": "deb"},
	}
	ra := baseAcceptance(now)
	ra.ID = "ra_zero"
	ra.WorkspaceID = "ws_1"
	ra.TargetValue = "CVE-2026-1111"
	doc, err := GenerateOpenVEX(GenerateOptions{
		WorkspaceID: "ws_1", Now: now,
		Findings: []models.Finding{finding}, RiskAcceptances: []models.RiskAcceptance{ra},
		Coverages: []models.RiskAcceptanceCoverage{},
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX: %v", err)
	}
	if len(doc.Statements) != 1 || doc.Statements[0].Status != VEXStatusAffected {
		t.Fatalf("statements = %+v, want only affected without coverage", doc.Statements)
	}
	stub := &stubStore{
		findings:           []models.Finding{finding},
		acceptances:        []models.RiskAcceptance{ra},
		workspaceCoverages: []models.RiskAcceptanceCoverage{},
	}
	doc, err = GenerateOpenVEX(GenerateOptions{Store: stub, WorkspaceID: "ws_1", Now: now})
	if err != nil {
		t.Fatalf("GenerateOpenVEX via store: %v", err)
	}
	if stub.workspaceCoveragesCalls != 1 {
		t.Fatalf("workspace coverage calls = %d, want 1", stub.workspaceCoveragesCalls)
	}
	if len(doc.Statements) != 1 || doc.Statements[0].Status != VEXStatusAffected {
		t.Fatalf("store statements = %+v, want only affected without persisted coverage", doc.Statements)
	}
	stub.workspaceCoverages = []models.RiskAcceptanceCoverage{{
		WorkspaceID: "ws_1", AcceptanceID: ra.ID, Fingerprint: finding.Fingerprint, HostID: finding.HostID,
		CVEID: "CVE-2026-1111", PackageName: "openssl", PackageVersion: "3.0.1", Ecosystem: "deb", ProductID: "pkg:deb/openssl@3.0.1",
	}}
	doc, err = GenerateOpenVEX(GenerateOptions{Store: stub, WorkspaceID: "ws_1", Now: now})
	if err != nil {
		t.Fatalf("GenerateOpenVEX with persisted coverages: %v", err)
	}
	if stub.workspaceCoveragesCalls != 2 {
		t.Fatalf("workspace coverage calls = %d, want 2", stub.workspaceCoveragesCalls)
	}
	if len(doc.Statements) != 1 || doc.Statements[0].Status != VEXStatusNotAffected ||
		doc.Statements[0].Products[0].ID != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("persisted coverage statements = %+v", doc.Statements)
	}
}

func TestGenerateOpenVEXPreservesProductIdentityInStatements(t *testing.T) {
	now := testNow()
	productAmd64 := "pkg:deb/openssl@3.0.1?arch=amd64#bin"
	productArm64 := "pkg:deb/openssl@3.0.1?arch=arm64#bin"
	productCase := "pkg:deb/OpenSSL@3.0.1?arch=amd64#bin"
	makeFinding := func(id, host, fp, product string) models.Finding {
		return models.Finding{
			ID: id, WorkspaceID: "ws_1", HostID: host, Fingerprint: fp,
			Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-1111"},
			Evidence: map[string]any{
				"product_id": product, "package_name": "openssl", "package_version": "3.0.1", "ecosystem": "deb",
			},
			Remediation: "Upgrade openssl",
		}
	}
	fAmd64 := makeFinding("fnd_amd64", "host_1", "fp_amd64", productAmd64)
	fArm64 := makeFinding("fnd_arm64", "host_2", "fp_arm64", productArm64)
	fCase := makeFinding("fnd_case", "host_3", "fp_case", productCase)
	ra := baseAcceptance(now)
	ra.ID = "ra_amd64"
	ra.TargetValue = "CVE-2026-1111"
	coverages := []models.RiskAcceptanceCoverage{{
		WorkspaceID: "ws_1", AcceptanceID: ra.ID, Fingerprint: fAmd64.Fingerprint, HostID: fAmd64.HostID,
		CVEID: "CVE-2026-1111", PackageName: "openssl", PackageVersion: "3.0.1", Ecosystem: "deb", ProductID: productAmd64,
	}}
	doc, err := GenerateOpenVEX(GenerateOptions{
		WorkspaceID: "ws_1", Now: now,
		Findings: []models.Finding{fAmd64, fArm64, fCase}, RiskAcceptances: []models.RiskAcceptance{ra}, Coverages: coverages,
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX: %v", err)
	}
	var notAffected, affected []string
	for _, stmt := range doc.Statements {
		for _, product := range stmt.Products {
			if stmt.Status == VEXStatusNotAffected {
				notAffected = append(notAffected, product.ID)
			} else if stmt.Status == VEXStatusAffected {
				affected = append(affected, product.ID)
			}
		}
	}
	if len(notAffected) != 1 || notAffected[0] != productAmd64 {
		t.Fatalf("not_affected products = %v, want %q", notAffected, productAmd64)
	}
	if len(affected) != 2 ||
		!((affected[0] == productArm64 && affected[1] == productCase) || (affected[0] == productCase && affected[1] == productArm64)) {
		t.Fatalf("affected products = %v, want %q and %q", affected, productArm64, productCase)
	}
}

func TestGenerateOpenVEXProofRecurrencePreservesProductIdentity(t *testing.T) {
	now := testNow()
	firstSeen := now.Add(-48 * time.Hour)
	productAmd64 := "pkg:deb/openssl@3.0.1?arch=amd64#bin"
	productArm64 := "pkg:deb/openssl@3.0.1?arch=arm64#bin"
	resolved := models.Finding{
		ID: "fnd_resolved", WorkspaceID: "ws_1", HostID: "host_1", Fingerprint: "fp_resolved",
		Status: models.FindingStatusResolved, CVEIDs: []string{"CVE-2026-2222"},
		Evidence: map[string]any{"product_id": productAmd64}, FirstSeenAt: firstSeen,
	}
	recurrence := models.Finding{
		ID: "fnd_recurrence", WorkspaceID: "ws_1", HostID: "host_1", Fingerprint: "fp_recurrence",
		Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-2222"},
		Evidence: map[string]any{"product_id": productArm64}, FirstSeenAt: firstSeen.Add(24 * time.Hour),
		Remediation: "Upgrade openssl",
	}
	closure, err := json.Marshal([]models.CaseProofClosureFinding{{
		FindingID: resolved.ID, Fingerprint: resolved.Fingerprint, HostID: resolved.HostID,
		FirstSeenAt: resolved.FirstSeenAt, CVEs: resolved.CVEIDs,
	}})
	if err != nil {
		t.Fatalf("marshal closure: %v", err)
	}
	doc, err := GenerateOpenVEX(GenerateOptions{
		WorkspaceID: "ws_1", Now: now,
		Findings: []models.Finding{resolved, recurrence},
		Proofs:   []models.CaseProof{{ID: "prf_1", ClosureFindingsJSON: string(closure)}},
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX: %v", err)
	}
	var fixed, affected []string
	for _, stmt := range doc.Statements {
		for _, product := range stmt.Products {
			switch stmt.Status {
			case VEXStatusFixed:
				fixed = append(fixed, product.ID)
			case VEXStatusAffected:
				affected = append(affected, product.ID)
			}
		}
	}
	if len(fixed) != 1 || fixed[0] != productAmd64 {
		t.Fatalf("fixed products = %v, want %q", fixed, productAmd64)
	}
	if len(affected) != 1 || affected[0] != productArm64 {
		t.Fatalf("affected products = %v, want %q", affected, productArm64)
	}
}

func TestImportOpenVEXPreservesProductIdentity(t *testing.T) {
	now := testNow()
	expires := now.Add(24 * time.Hour)
	makeFinding := func(product string) models.Finding {
		return models.Finding{
			ID: "fnd_1", WorkspaceID: "ws_1", HostID: "host_1", Fingerprint: "fp_1",
			Category: models.CategoryCVE, Status: models.FindingStatusOpen,
			CVEIDs: []string{"CVE-2026-1111"},
			Evidence: map[string]any{
				"product_id": product, "package_name": "openssl", "package_version": "3.0.1", "ecosystem": "deb",
			},
		}
	}
	makeDoc := func(product string) []byte {
		doc := validOpenVEXDocument()
		doc.Statements[0].Vulnerability.Name = "CVE-2026-1111"
		doc.Statements[0].Products[0].ID = product
		doc.Statements[0].Justification = JustificationVulnerableCodeNotPresent
		return marshalDocument(t, doc)
	}
	baseProduct := "pkg:deb/openssl@3.0.1?arch=amd64#bin"
	mismatches := []string{
		"pkg:deb/openssl@3.0.1?arch=arm64#bin",
		"pkg:deb/openssl@3.0.1?arch=amd64#sbin",
		"pkg:deb/OpenSSL@3.0.1?arch=amd64#bin",
	}
	for _, product := range mismatches {
		stub := &stubStore{findings: []models.Finding{makeFinding(baseProduct)}}
		res, err := ImportOpenVEX(context.Background(), stub, ImportOptions{
			WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now,
			Data: makeDoc(product),
		})
		if err == nil || res != nil || stub.batchCalls != 0 {
			t.Fatalf("identity mismatch %q accepted: res=%+v err=%v", product, res, err)
		}
	}
	stub := &stubStore{findings: []models.Finding{makeFinding(baseProduct)}}
	res, err := ImportOpenVEX(context.Background(), stub, ImportOptions{
		WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now,
		Data: makeDoc("PKG:DEB/openssl@3.0.1?arch=amd64#bin"),
	})
	if err != nil {
		t.Fatalf("matching product identity import failed: %v", err)
	}
	if len(res.Coverages) != 1 || res.Coverages[0].ProductID != baseProduct {
		t.Fatalf("imported coverages = %+v", res.Coverages)
	}
}

func TestImportOpenVEXFindingsProvidedFailsClosed(t *testing.T) {
	finding, now := importFixture()
	expires := now.Add(24 * time.Hour)
	doc := validOpenVEXDocument()
	doc.Statements[0].Vulnerability.Name = "CVE-2026-1111"
	raw := marshalDocument(t, doc)
	cases := []struct {
		name string
		opts ImportOptions
	}{
		{
			name: "provided_empty_slice",
			opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: raw, Findings: []models.Finding{}, FindingsProvided: true},
		},
		{
			name: "provided_nil",
			opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: raw, FindingsProvided: true},
		},
		{
			name: "explicit_non_nil_empty",
			opts: ImportOptions{WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: raw, Findings: []models.Finding{}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubStore{findings: []models.Finding{finding}}
			res, err := ImportOpenVEX(context.Background(), stub, tc.opts)
			if err == nil || res != nil {
				t.Fatalf("ImportOpenVEX accepted empty caller projection: res=%+v err=%v", res, err)
			}
			if stub.listFindingsCalls != 0 || stub.batchCalls != 0 {
				t.Fatalf("list calls=%d batch calls=%d, want 0", stub.listFindingsCalls, stub.batchCalls)
			}
		})
	}
	stub := &stubStore{findings: []models.Finding{finding}}
	res, err := ImportOpenVEX(context.Background(), stub, ImportOptions{
		WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now, Data: raw,
	})
	if err != nil {
		t.Fatalf("ImportOpenVEX with reload failed: %v", err)
	}
	if stub.listFindingsCalls != 1 || res == nil || res.Imported != 1 {
		t.Fatalf("reload import calls=%d res=%+v", stub.listFindingsCalls, res)
	}
}

func TestImportOpenVEXStrictCanonicalVersionedIdentity(t *testing.T) {
	now := testNow()
	expires := now.Add(24 * time.Hour)
	finding := models.Finding{
		ID:          "fnd_npm",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_npm",
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-1111"},
		Evidence: map[string]any{
			"package_name":    "@scope/pkg",
			"package_version": "1.0.0",
			"ecosystem":       "npm",
		},
	}
	baseDoc := validOpenVEXDocument()
	baseDoc.Statements[0].Vulnerability.Name = "CVE-2026-1111"
	baseDoc.Statements[0].Justification = JustificationVulnerableCodeNotPresent
	mismatchDoc := cloneDocument(baseDoc)
	mismatchDoc.Statements[0].Products[0].ID = "pkg:npm/pkg@1.0.0"
	stub := &stubStore{findings: []models.Finding{finding}}
	if res, err := ImportOpenVEX(context.Background(), stub, ImportOptions{
		WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now,
		Data: marshalDocument(t, mismatchDoc),
	}); err == nil || res != nil || stub.batchCalls != 0 {
		t.Fatalf("namespace mismatch accepted: res=%+v err=%v calls=%d", res, err, stub.batchCalls)
	}
	matchDoc := cloneDocument(baseDoc)
	matchDoc.Statements[0].Products[0].ID = "pkg:npm/@scope/pkg@1.0.0"
	matchedStub := &stubStore{findings: []models.Finding{finding}}
	res, err := ImportOpenVEX(context.Background(), matchedStub, ImportOptions{
		WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob", ExpiresAt: expires, Now: now,
		Data: marshalDocument(t, matchDoc),
	})
	if err != nil {
		t.Fatalf("canonical identity import failed: %v", err)
	}
	if len(res.Coverages) != 1 || res.Coverages[0].ProductID != "pkg:npm/@scope/pkg@1.0.0" {
		t.Fatalf("imported coverages = %+v", res.Coverages)
	}
}

func TestGenerateOpenVEXStaleCoveragePinsInvalidate(t *testing.T) {
	now := testNow()
	makeFinding := func(mutate func(*models.Finding)) models.Finding {
		f := models.Finding{
			ID: "fnd_pin", WorkspaceID: "ws_1", HostID: "host_1", Fingerprint: "fp_pin",
			Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-1111"},
			Evidence: map[string]any{
				"package_name": "openssl", "package_version": "3.0.1",
				"ecosystem": "deb", "product_id": "pkg:deb/openssl@3.0.1",
			},
			Remediation: "Upgrade openssl",
		}
		if mutate != nil {
			mutate(&f)
		}
		return f
	}
	ra := baseAcceptance(now)
	ra.ID = "ra_pins"
	ra.WorkspaceID = "ws_1"
	ra.TargetValue = "CVE-2026-1111"
	ra.HostID = "host_1"
	cov := models.RiskAcceptanceCoverage{
		WorkspaceID: "ws_1", AcceptanceID: ra.ID, Fingerprint: "fp_pin", HostID: "host_1",
		CVEID: "CVE-2026-1111", PackageName: "openssl", PackageVersion: "3.0.1",
		Ecosystem: "deb", ProductID: "pkg:deb/openssl@3.0.1",
	}
	cases := []struct {
		name       string
		mutate     func(*models.Finding)
		wantStatus string
	}{
		{name: "matching_pins", wantStatus: VEXStatusNotAffected},
		{name: "version_changed_same_product_id", mutate: func(f *models.Finding) {
			f.Evidence["package_version"] = "3.0.2"
		}, wantStatus: VEXStatusAffected},
		{name: "package_changed_same_product_id", mutate: func(f *models.Finding) {
			f.Evidence["package_name"] = "openssl-tools"
		}, wantStatus: VEXStatusAffected},
		{name: "ecosystem_changed_same_product_id", mutate: func(f *models.Finding) {
			f.Evidence["ecosystem"] = "rpm"
		}, wantStatus: VEXStatusAffected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			finding := makeFinding(tc.mutate)
			doc, err := GenerateOpenVEX(GenerateOptions{
				WorkspaceID: "ws_1", Now: now,
				Findings: []models.Finding{finding}, RiskAcceptances: []models.RiskAcceptance{ra},
				Coverages: []models.RiskAcceptanceCoverage{cov},
			})
			if err != nil {
				t.Fatalf("GenerateOpenVEX: %v", err)
			}
			if len(doc.Statements) != 1 {
				t.Fatalf("statements = %+v, want 1", doc.Statements)
			}
			stmt := doc.Statements[0]
			if stmt.Vulnerability.Name != "CVE-2026-1111" || stmt.Status != tc.wantStatus ||
				len(stmt.Products) != 1 || stmt.Products[0].ID != "pkg:deb/openssl@3.0.1" {
				t.Fatalf("statement = %+v, want status %s", stmt, tc.wantStatus)
			}
		})
	}
}

func TestGenerateOpenVEXHostAcceptanceDoesNotMaskOtherHost(t *testing.T) {
	now := testNow()
	makeFinding := func(id, host, fp string) models.Finding {
		return models.Finding{
			ID: id, WorkspaceID: "ws_1", HostID: host, Fingerprint: fp,
			Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-1111"},
			Evidence: map[string]any{
				"package_name": "openssl", "package_version": "3.0.1", "ecosystem": "deb",
			},
			Remediation: "Upgrade openssl",
		}
	}
	f1 := makeFinding("fnd_1", "host_1", "fp_1")
	f2 := makeFinding("fnd_2", "host_2", "fp_2")
	ra1 := baseAcceptance(now)
	ra1.ID = "ra_host1"
	ra1.WorkspaceID = "ws_1"
	ra1.TargetValue = "CVE-2026-1111"
	ra1.HostID = "host_1"
	cov1 := models.RiskAcceptanceCoverage{
		WorkspaceID: "ws_1", AcceptanceID: ra1.ID, Fingerprint: "fp_1", HostID: "host_1",
		CVEID: "CVE-2026-1111", PackageName: "openssl", PackageVersion: "3.0.1",
		Ecosystem: "deb", ProductID: "pkg:deb/openssl@3.0.1",
	}
	doc, err := GenerateOpenVEX(GenerateOptions{
		WorkspaceID: "ws_1", Now: now,
		Findings: []models.Finding{f1, f2}, RiskAcceptances: []models.RiskAcceptance{ra1},
		Coverages: []models.RiskAcceptanceCoverage{cov1},
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX: %v", err)
	}
	if len(doc.Statements) != 1 || doc.Statements[0].Status != VEXStatusAffected ||
		doc.Statements[0].Vulnerability.Name != "CVE-2026-1111" ||
		len(doc.Statements[0].Products) != 1 || doc.Statements[0].Products[0].ID != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("uncovered host statements = %+v, want affected", doc.Statements)
	}
	ra2 := baseAcceptance(now)
	ra2.ID = "ra_host2"
	ra2.WorkspaceID = "ws_1"
	ra2.TargetValue = "CVE-2026-1111"
	ra2.HostID = "host_2"
	cov2 := models.RiskAcceptanceCoverage{
		WorkspaceID: "ws_1", AcceptanceID: ra2.ID, Fingerprint: "fp_2", HostID: "host_2",
		CVEID: "CVE-2026-1111", PackageName: "openssl", PackageVersion: "3.0.1",
		Ecosystem: "deb", ProductID: "pkg:deb/openssl@3.0.1",
	}
	doc, err = GenerateOpenVEX(GenerateOptions{
		WorkspaceID: "ws_1", Now: now,
		Findings:        []models.Finding{f1, f2},
		RiskAcceptances: []models.RiskAcceptance{ra1, ra2},
		Coverages:       []models.RiskAcceptanceCoverage{cov1, cov2},
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX all covered: %v", err)
	}
	if len(doc.Statements) != 1 || doc.Statements[0].Status != VEXStatusNotAffected ||
		len(doc.Statements[0].Products) != 1 || doc.Statements[0].Products[0].ID != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("fully covered statements = %+v, want not_affected", doc.Statements)
	}
}

func TestEvidenceOnlyCVEAlignmentUsesSharedExtraction(t *testing.T) {
	now := testNow()
	finding := models.Finding{
		ID: "fnd_evidence_cve", WorkspaceID: "ws_1", HostID: "host_1", Fingerprint: "fp_evidence",
		Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"package_name": "openssl", "package_version": "3.0.1", "ecosystem": "deb",
			"cveID": "CVE-2026-4242",
		},
		Remediation: "Upgrade openssl",
	}
	got := models.ExtractFindingCVEs(finding)
	if len(got) != 1 || got[0] != "CVE-2026-4242" {
		t.Fatalf("shared evidence CVEs = %v, want CVE-2026-4242", got)
	}
	doc, err := GenerateOpenVEX(GenerateOptions{
		WorkspaceID: "ws_1", Now: now, Findings: []models.Finding{finding},
	})
	if err != nil {
		t.Fatalf("GenerateOpenVEX: %v", err)
	}
	if len(doc.Statements) != 1 || doc.Statements[0].Vulnerability.Name != "CVE-2026-4242" ||
		doc.Statements[0].Status != VEXStatusAffected ||
		len(doc.Statements[0].Products) != 1 || doc.Statements[0].Products[0].ID != "pkg:deb/openssl@3.0.1" {
		t.Fatalf("evidence-only statements = %+v, want affected CVE-2026-4242", doc.Statements)
	}
	importDoc := validOpenVEXDocument()
	importDoc.Statements[0].Vulnerability.Name = "CVE-2026-4242"
	importDoc.Statements[0].Products[0].ID = "pkg:deb/openssl@3.0.1"
	importDoc.Statements[0].Justification = JustificationVulnerableCodeNotPresent
	stub := &stubStore{findings: []models.Finding{finding}}
	res, err := ImportOpenVEX(context.Background(), stub, ImportOptions{
		WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob",
		ExpiresAt: now.Add(24 * time.Hour), Now: now,
		Data: marshalDocument(t, importDoc),
	})
	if err != nil {
		t.Fatalf("ImportOpenVEX evidence-only CVE: %v", err)
	}
	if res == nil || len(res.Coverages) != 1 || res.Coverages[0].CVEID != "CVE-2026-4242" {
		t.Fatalf("evidence-only import coverages = %+v", res)
	}
}

func TestImportOpenVEXAcceptsEquivalentPURLCasingAcrossFindings(t *testing.T) {
	now := testNow()
	makeFinding := func(id, host, fp, pid string) models.Finding {
		return models.Finding{
			ID: id, WorkspaceID: "ws_1", HostID: host, Fingerprint: fp,
			Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-1111"},
			Evidence: map[string]any{
				"product_id": pid, "package_name": "openssl", "package_version": "3.0.1", "ecosystem": "deb",
			},
		}
	}
	findings := []models.Finding{
		makeFinding("fnd_upper", "host_1", "fp_upper", "pkg:DEB/openssl@3.0.1"),
		makeFinding("fnd_lower", "host_2", "fp_lower", "pkg:deb/openssl@3.0.1"),
	}
	doc := validOpenVEXDocument()
	doc.Statements[0].Vulnerability.Name = "CVE-2026-1111"
	doc.Statements[0].Products[0].ID = "pkg:deb/openssl@3.0.1"
	doc.Statements[0].Justification = JustificationVulnerableCodeNotPresent
	stub := &stubStore{findings: findings}
	res, err := ImportOpenVEX(context.Background(), stub, ImportOptions{
		WorkspaceID: "ws_1", Owner: "alice", ApproverID: "bob",
		ExpiresAt: now.Add(24 * time.Hour), Now: now,
		Data: marshalDocument(t, doc),
	})
	if err != nil {
		t.Fatalf("ImportOpenVEX equivalent PURL casing: %v", err)
	}
	if stub.batchCalls != 1 || res == nil || res.Count != 1 || len(res.Coverages) != 2 {
		t.Fatalf("equivalent casing import calls=%d res=%+v", stub.batchCalls, res)
	}
}
