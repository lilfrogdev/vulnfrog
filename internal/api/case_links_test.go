package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func seedCaseForLinksTest(t *testing.T, env *testEnv, workspaceID string) string {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	host := models.Host{
		ID:             "hst_clk_" + workspaceID,
		WorkspaceID:    workspaceID,
		Hostname:       "clk-host",
		OS:             "linux",
		AgentTokenHash: "hclk_" + workspaceID,
	}
	if err := env.store.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	finding := models.Finding{
		ID:          "fnd_clk_" + workspaceID,
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		Fingerprint: "fp_clk_" + workspaceID,
		RuleID:      "cve-pkg",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "OpenSSL vulnerability",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.UpsertFindings(ctx, workspaceID, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
	hstate, err := env.store.GetHostCaseState(ctx, workspaceID, host.ID)
	if err != nil {
		t.Fatalf("GetHostCaseState: %v", err)
	}
	key := make([]byte, 32)
	key[0] = 0x11
	caseID := "cas_clk_" + workspaceID
	c := models.Case{
		WorkspaceID: workspaceID,
		ID:          caseID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		CaseKey:     key,
		Episode:     1,
		Kind:        models.CaseKindPackage,
		Target:      models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl"},
		TargetJSON:  `{"kind":"package","package_name":"openssl"}`,
		State:       models.CaseStateOpen,
		Severity:    models.SeverityHigh,
		Version:     0,
		MemberHash:  key,
		CreatedMs:   now.UnixMilli(),
		UpdatedMs:   now.UnixMilli(),
		LastSeenMs:  now.UnixMilli(),
	}
	cf := models.CaseFinding{
		WorkspaceID: workspaceID,
		CaseID:      caseID,
		FindingID:   finding.ID,
		Fingerprint: finding.Fingerprint,
		RuleID:      finding.RuleID,
		Category:    finding.Category,
		TargetHash:  key,
		FirstSeenMs: now.UnixMilli(),
		LastSeenMs:  now.UnixMilli(),
		Active:      true,
	}
	if err := env.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            workspaceID,
		HostID:                 host.ID,
		ExpectedHostRevision:   hstate.Revision,
		ExpectedCaseGeneration: hstate.CaseGeneration,
		NowMs:                  now.UnixMilli(),
		UpsertCases:            []models.Case{c},
		CaseFindings:           map[string][]models.CaseFinding{caseID: {cf}},
	}); err != nil {
		t.Fatalf("ApplyHostCaseReconciliation: %v", err)
	}
	return caseID
}

func TestCaseExternalLinksAPICRUDValidationRBACAndAudit(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()

	caseID := seedCaseForLinksTest(t, env, models.DefaultWorkspaceID)

	// 1. RBAC: findings:read can GET links but cannot POST/DELETE.
	_, readKey := createTestAPIKey(t, env, "clk-reader", []string{models.PermFindingsRead})
	var listResp struct {
		Links []models.CaseExternalLink `json:"links"`
	}
	resp := env.request(http.MethodGet, "/api/v1/cases/"+caseID+"/links", nil, readKey, &listResp)
	requireStatus(t, resp, http.StatusOK)
	if len(listResp.Links) != 0 {
		t.Fatalf("initial links = %+v, want empty", listResp.Links)
	}
	resp = env.request(http.MethodPost, "/api/v1/cases/"+caseID+"/links", map[string]any{
		"provider":     "jira",
		"external_id":  "SEC-1",
		"external_url": "https://jira.example.com/browse/SEC-1",
	}, readKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	// 2. Validation rejects javascript:, data:, file:, userinfo, control chars, and unknown fields.
	for _, badBody := range []map[string]any{
		{"provider": "jira", "external_id": "SEC-1", "external_url": "javascript:alert(1)"},
		{"provider": "jira", "external_id": "SEC-1", "external_url": "data:text/html,<script>alert(1)</script>"},
		{"provider": "jira", "external_id": "SEC-1", "external_url": "file:///etc/passwd"},
		{"provider": "jira", "external_id": "SEC-1", "external_url": "https://user:pass@jira.example.com/SEC-1"},
		{"provider": "jira!", "external_id": "SEC-1", "external_url": "https://jira.example.com/SEC-1"},
		{"provider": "jira", "external_id": "", "external_url": "https://jira.example.com/SEC-1"},
		{"provider": "jira", "external_id": "SEC-1", "external_url": "https://jira.example.com/SEC-1", "title": "bad\x00title"},
		{"provider": "jira", "external_id": "SEC-1", "external_url": "https://jira.example.com/SEC-1", "unknown_field": "nope"},
	} {
		resp = env.request(http.MethodPost, "/api/v1/cases/"+caseID+"/links", badBody, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}

	// Non-existent case returns 404.
	resp = env.request(http.MethodPost, "/api/v1/cases/cas_missing/links", map[string]any{
		"provider":     "linear",
		"external_id":  "ENG-99",
		"external_url": "https://linear.app/acme/issue/ENG-99",
	}, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	// 3. Create link with PermCasesLinkChange + PermFindingsRead.
	_, linkKey := createTestAPIKey(t, env, "clk-linker", []string{models.PermFindingsRead, models.PermCasesLinkChange})
	var created struct {
		Link models.CaseExternalLink `json:"link"`
	}
	resp = env.request(http.MethodPost, "/api/v1/cases/"+caseID+"/links", map[string]any{
		"provider":     "Jira",
		"external_id":  "SEC-101",
		"external_url": "https://jira.example.com/browse/SEC-101",
		"title":        "Upgrade OpenSSL",
		"status":       "in_progress",
		"metadata":     map[string]string{"board": "secops"},
	}, linkKey, &created)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(created.Link.ID, "clk_") || created.Link.Provider != "jira" || created.Link.ExternalID != "SEC-101" || created.Link.Metadata["board"] != "secops" {
		t.Fatalf("unexpected created link: %+v", created.Link)
	}

	// Duplicate (provider, external_id) returns 409 Conflict.
	resp = env.request(http.MethodPost, "/api/v1/cases/"+caseID+"/links", map[string]any{
		"provider":     "jira",
		"external_id":  "SEC-101",
		"external_url": "https://jira.example.com/browse/SEC-101",
	}, linkKey, nil)
	requireStatus(t, resp, http.StatusConflict)

	// List returns the created link.
	resp = env.request(http.MethodGet, "/api/v1/cases/"+caseID+"/links", nil, readKey, &listResp)
	requireStatus(t, resp, http.StatusOK)
	if len(listResp.Links) != 1 || listResp.Links[0].ID != created.Link.ID {
		t.Fatalf("listed links = %+v", listResp.Links)
	}

	// Cross-workspace delete returns 404.
	var createdWS struct {
		Workspace models.Workspace `json:"workspace"`
	}
	resp = env.request(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "Links Other", "slug": "links-other"}, "", &createdWS)
	requireStatus(t, resp, http.StatusCreated)
	if createdWS.Workspace.ID == "" {
		t.Fatalf("expected created workspace id, got %+v", createdWS)
	}
	resp = env.request(http.MethodDelete, "/api/v1/cases/"+caseID+"/links/"+created.Link.ID+"?workspace="+createdWS.Workspace.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	// Delete succeeds and records governance audit entries.
	resp = env.request(http.MethodDelete, "/api/v1/cases/"+caseID+"/links/"+created.Link.ID, nil, linkKey, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodDelete, "/api/v1/cases/"+caseID+"/links/"+created.Link.ID, nil, linkKey, nil)
	requireStatus(t, resp, http.StatusNotFound)

	snap, err := env.store.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("GetGovernanceChainSnapshot: %v", err)
	}
	if snap.HeadSeq < 2 {
		t.Fatalf("governance chain head_seq = %d, want >= 2 for create/delete", snap.HeadSeq)
	}
}
