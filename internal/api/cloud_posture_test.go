package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type cloudPostureSnapshotEnvelope struct {
	Snapshot models.CloudPostureSnapshot `json:"snapshot"`
}

type cloudPostureListEnvelope struct {
	Snapshots []models.CloudPostureSnapshot `json:"snapshots"`
	Limit     int                           `json:"limit"`
	Offset    int                           `json:"offset"`
}

type cloudPostureAccountTest struct {
	SnapshotID   string                        `json:"snapshot_id"`
	Provider     string                        `json:"provider"`
	AccountID    string                        `json:"account_id"`
	Region       string                        `json:"region"`
	CollectedAt  time.Time                     `json:"collected_at"`
	ReceivedAt   time.Time                     `json:"received_at"`
	Coverage     models.CloudCollectorCoverage `json:"coverage"`
	AssetCount   int                           `json:"asset_count"`
	FindingCount int                           `json:"finding_count"`
	ContentHash  string                        `json:"content_hash"`
	Drift        models.CloudPostureDrift      `json:"drift"`
}

type cloudPostureResponseTest struct {
	WorkspaceID        string                    `json:"workspace_id"`
	GeneratedAt        time.Time                 `json:"generated_at"`
	AccountCount       int                       `json:"account_count"`
	TotalAssets        int                       `json:"total_assets"`
	TotalFindings      int                       `json:"total_findings"`
	ByProvider         map[string]int            `json:"by_provider"`
	BySeverity         map[string]int            `json:"by_severity"`
	IncompleteCoverage int                       `json:"incomplete_coverage"`
	CoverageCaveats    []string                  `json:"coverage_caveats"`
	Accounts           []cloudPostureAccountTest `json:"accounts"`
	AttackPaths        []models.AttackPath       `json:"attack_paths"`
}

func cloudPostureCanonicalBody(id, accountID, region, collectedAt string, partial bool) map[string]any {
	coverage := map[string]any{
		"collector":     "aws-cspm",
		"status":        "complete",
		"authoritative": true,
		"domains": map[string]string{
			"ec2_sg": "observed", "iam": "observed", "imds_eks": "observed", "kms": "observed", "s3": "observed",
		},
	}
	if partial {
		coverage = map[string]any{
			"collector":       "aws-cspm",
			"status":          "partial",
			"authoritative":   false,
			"domains":         map[string]string{"ec2_sg": "observed", "s3": "observed", "kms": "unknown"},
			"unknown_domains": []string{"kms"},
		}
	}
	findings := []any{
		map[string]any{
			"id": "cf-sg-1", "rule_id": "AWS-EC2-001", "severity": "critical", "domain": "ec2_sg",
			"resource_id": "sg-open", "resource_type": "aws_ec2_security_group", "title": "Open security group",
			"description": "Security group allows ingress from the world", "remediation": "Restrict ingress",
			"finding_fingerprint": "fp-sg-1", "status": "open",
			"evidence": map[string]any{
				"open_cidrs": []string{"0.0.0.0/0"}, "all_ports": true, "api_token": "supersecret",
			},
		},
		map[string]any{
			"id": "cf-imds-1", "rule_id": "AWS-IMDS-001", "severity": "high", "domain": "imds_eks",
			"resource_id": "i-0abc123", "resource_type": "aws_ec2_instance", "title": "IMDSv1 enabled",
			"finding_fingerprint": "fp-imds-1", "status": "open",
			"evidence": map[string]any{"instance_id": "i-0abc123", "http_tokens": "optional"},
		},
	}
	if partial {
		findings = append(findings, map[string]any{
			"id": "cf-new-1", "rule_id": "AWS-S3-002", "severity": "medium", "domain": "s3",
			"resource_id": "bucket-1", "resource_type": "aws_s3_bucket", "title": "Bucket lacks logging",
			"finding_fingerprint": "fp-new-1", "status": "open",
		})
	}
	assets := []any{
		map[string]any{
			"id": "sg-open", "provider": "aws", "account_id": accountID, "region": region,
			"kind": "security_group", "name": "open-sg", "public_exposed": true,
			"risk_flags": []string{"public_ingress"},
		},
		map[string]any{
			"id": "vm-1", "provider": "aws", "account_id": accountID, "region": region,
			"kind": "vm_instance", "name": "web-1", "instance_id": "i-0abc123", "public_exposed": true,
			"private_ips": []string{"10.0.1.10"}, "public_ips": []string{"203.0.113.10"},
			"labels": map[string]string{
				"role_arn": "arn:aws:iam::" + accountID + ":role/AdminRole", "password": "plainpass",
			},
		},
		map[string]any{
			"id": "role-1", "provider": "aws", "account_id": accountID, "region": region,
			"kind": "iam_role", "name": "AdminRole",
			"arn_or_uri": "arn:aws:iam::" + accountID + ":role/AdminRole",
			"risk_flags": []string{"overprivileged", "wildcard_policy"},
		},
	}
	return map[string]any{
		"id": id, "workspace_id": "ws_spoofed", "provider": "aws", "account_id": accountID, "region": region,
		"collected_at": collectedAt, "coverage": coverage, "assets": assets, "findings": findings,
	}
}

func cloudPosturePluginScanJSON() []byte {
	return []byte(`{
		"schema":"vulnfrog.scan.v1", "scanner":"aws-cspm",
		"collector_report":{"status":"complete","authoritative":true,"collected_at":"2026-06-01T12:00:00Z",
			"domains":{"s3":"observed","ec2_sg":"observed","iam":"observed"}},
		"summary":{"account_id":"123456789012","complete":true,"authoritative":true,"finding_count":2},
		"findings":[
			{"rule_id":"AWS-S3-001","fingerprint":"plugin-fp","resource":"arn:aws:s3:::plugin-bucket",
			 "resource_type":"aws_s3_bucket","severity":"high","title":"Public bucket",
			 "evidence":{"bucket_name":"plugin-bucket","public_acl":true,"apiToken":"supersecret"}},
			{"rule_id":"AWS-EC2-001","resource":"sg-plugin","resource_type":"aws_ec2_security_group",
			 "severity":"critical","evidence":{"open_cidrs":["0.0.0.0/0"]}}
		]
	}`)
}

func seedCloudHostFixture(t *testing.T, env *testEnv) string {
	t.Helper()
	hostID, _ := env.enrollHost()
	resp := env.request(http.MethodPut, "/api/v1/hosts/"+hostID+"/tags", map[string]any{
		"tags": map[string]string{
			"cloud.provider": "aws", "cloud.account_id": "123456789012", "cloud.instance_id": "i-0abc123",
		},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	ctx := context.Background()
	_, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{{
		ID: "fnd_cloud_host", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Hostname: "prod-1",
		Fingerprint: "fp-host-cloud", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Critical nginx package",
		CVEIDs: []string{"CVE-2026-1111"}, KEV: true,
		Evidence: map[string]any{"exposed": true, "reachable": true},
	}}, time.Now().UTC())
	if err != nil {
		t.Fatalf("seed host finding: %v", err)
	}
	return hostID
}

func TestCloudPostureIngestCanonicalPluginAndAudit(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID

	before, err := env.store.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_canonical", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), "")
	requireStatus(t, resp, http.StatusCreated)
	if bytes.Contains(raw, []byte("supersecret")) || bytes.Contains(raw, []byte("plainpass")) {
		t.Fatalf("ingest response leaked secrets: %s", raw)
	}
	var created cloudPostureSnapshotEnvelope
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decode ingest response: %v: %s", err, raw)
	}
	snap := created.Snapshot
	if snap.ID != "cps_canonical" || snap.WorkspaceID != ws || snap.Provider != "aws" || snap.AccountID != "123456789012" || snap.Region != "us-east-1" {
		t.Fatalf("unexpected snapshot scope: %+v", snap)
	}
	if snap.ReceivedAt.IsZero() || !snap.CollectedAt.Equal(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected snapshot timestamps: %+v", snap)
	}
	if len(snap.ContentHash) != 64 || snap.ContentHash != models.ComputeCloudPostureContentHash(snap) {
		t.Fatalf("unexpected content hash: %q", snap.ContentHash)
	}
	if snap.Findings[0].Evidence["api_token"] != secret.RedactedValue || snap.Assets[1].Labels["password"] != secret.RedactedValue {
		t.Fatalf("secrets were not scrubbed: %+v / %+v", snap.Findings[0].Evidence, snap.Assets[1].Labels)
	}
	after, err := env.store.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil || after.HeadSeq != before.HeadSeq+1 {
		t.Fatalf("governance head=%d want %d err=%v", after.HeadSeq, before.HeadSeq+1, err)
	}
	audit, err := env.logStore.Query(ctx, ws, models.LogQuery{Source: "audit", Category: "cloud_posture.ingest", Limit: 10})
	if err != nil || len(audit.Events) != 1 {
		t.Fatalf("audit events=%d err=%v", len(audit.Events), err)
	}
	if audit.Events[0].Fields["resource_type"] != "cloud_posture_snapshot" || audit.Events[0].Fields["resource_id"] != "cps_canonical" || audit.Events[0].Fields["outcome"] != "success" {
		t.Fatalf("unexpected audit fields: %+v", audit.Events[0].Fields)
	}
	resp = env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_canonical", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), "", nil)
	requireStatus(t, resp, http.StatusConflict)

	resp, raw = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/cloud/snapshots?region=us-east-1", cloudPosturePluginScanJSON(), "", map[string]string{"Content-Type": "application/json"})
	requireStatus(t, resp, http.StatusCreated)
	if bytes.Contains(raw, []byte("supersecret")) {
		t.Fatalf("plugin ingest response leaked secret: %s", raw)
	}
	var plugin cloudPostureSnapshotEnvelope
	if err := json.Unmarshal(raw, &plugin); err != nil {
		t.Fatalf("decode plugin response: %v: %s", err, raw)
	}
	ps := plugin.Snapshot
	if ps.ID == "" || !strings.HasPrefix(ps.ID, "cps_") || ps.WorkspaceID != ws || ps.Provider != "aws" || ps.AccountID != "123456789012" || ps.Region != "us-east-1" {
		t.Fatalf("unexpected plugin snapshot: %+v", ps)
	}
	if ps.AssetCount != 2 || ps.FindingCount != 2 || len(ps.ContentHash) != 64 {
		t.Fatalf("unexpected plugin counts: %+v", ps)
	}
	if ps.Findings[0].Evidence["apiToken"] != secret.RedactedValue {
		t.Fatalf("plugin evidence secret not scrubbed: %+v", ps.Findings[0].Evidence)
	}
	foundBucket := false
	for _, asset := range ps.Assets {
		if asset.Kind == models.CloudAssetKindStorageBucket && asset.Name == "plugin-bucket" {
			foundBucket = true
		}
	}
	if !foundBucket {
		t.Fatalf("plugin scan derived assets missing bucket: %+v", ps.Assets)
	}
	afterPlugin, err := env.store.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil || afterPlugin.HeadSeq != before.HeadSeq+2 {
		t.Fatalf("governance head=%d want %d err=%v", afterPlugin.HeadSeq, before.HeadSeq+2, err)
	}
}

func TestCloudPostureRBACWorkspaceIsolationAndValidation(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	reader := env.createScopedKey(t, "cloud-reader", []string{models.PermHostsRead})
	enroller := env.createScopedKey(t, "cloud-enroller", []string{models.PermHostsEnroll})

	resp := env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_rbac", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), reader, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_rbac", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), enroller, nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodGet, "/api/v1/cloud/snapshots", nil, enroller, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodGet, "/api/v1/cloud/snapshots/cps_rbac", nil, enroller, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodGet, "/api/v1/cloud/posture", nil, enroller, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodDelete, "/api/v1/cloud/snapshots/cps_rbac", nil, reader, nil)
	requireStatus(t, resp, http.StatusForbidden)

	var list cloudPostureListEnvelope
	resp = env.request(http.MethodGet, "/api/v1/cloud/snapshots?provider=aws&account_id=123456789012&limit=10&offset=0", nil, reader, &list)
	requireStatus(t, resp, http.StatusOK)
	if len(list.Snapshots) != 1 || list.Snapshots[0].ID != "cps_rbac" || list.Limit != 10 || list.Offset != 0 {
		t.Fatalf("unexpected list response: %+v", list)
	}
	var got cloudPostureSnapshotEnvelope
	resp = env.request(http.MethodGet, "/api/v1/cloud/snapshots/cps_rbac", nil, reader, &got)
	requireStatus(t, resp, http.StatusOK)
	if got.Snapshot.ID != "cps_rbac" || got.Snapshot.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("unexpected snapshot detail: %+v", got.Snapshot)
	}
	for _, path := range []string{
		"/api/v1/cloud/snapshots?provider=invalid",
		"/api/v1/cloud/snapshots?limit=0",
		"/api/v1/cloud/snapshots?limit=201",
		"/api/v1/cloud/snapshots?limit=abc",
		"/api/v1/cloud/snapshots?offset=-1",
		"/api/v1/cloud/snapshots?offset=nope",
		"/api/v1/cloud/snapshots/%20bad",
		"/api/v1/cloud/posture?provider=invalid",
	} {
		resp = env.request(http.MethodGet, path, nil, reader, nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}
	resp = env.request(http.MethodDelete, "/api/v1/cloud/snapshots/%20bad", nil, enroller, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	minted := mintDelegatedGrantREST(t, env.testEnv, env.client, "", map[string]any{
		"child_subject": "cloud-worker", "allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead}, "ttl": "5m",
	})
	resp = env.request(http.MethodGet, "/api/v1/cloud/posture", nil, minted.Token, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodPost, "/api/v1/cloud/snapshots", map[string]any{}, minted.Token, nil)
	requireStatus(t, resp, http.StatusForbidden)

	other := env.createWorkspace(t, "Team Cloud", "teamcloud")
	_, foreign, err := env.auth.CreateAPIKey(context.Background(), other, "foreign-cloud", []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp = env.request(http.MethodGet, "/api/v1/cloud/snapshots", nil, foreign, &list)
	requireStatus(t, resp, http.StatusOK)
	if len(list.Snapshots) != 0 {
		t.Fatalf("foreign workspace listed snapshots: %+v", list.Snapshots)
	}
	resp = env.request(http.MethodGet, "/api/v1/cloud/snapshots/cps_rbac", nil, foreign, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.request(http.MethodDelete, "/api/v1/cloud/snapshots/cps_rbac", nil, foreign, nil)
	requireStatus(t, resp, http.StatusNotFound)
	var foreignPosture cloudPostureResponseTest
	resp = env.request(http.MethodGet, "/api/v1/cloud/posture", nil, foreign, &foreignPosture)
	requireStatus(t, resp, http.StatusOK)
	if foreignPosture.AccountCount != 0 || len(foreignPosture.Accounts) != 0 || len(foreignPosture.AttackPaths) != 0 || foreignPosture.WorkspaceID != other {
		t.Fatalf("foreign workspace posture leaked data: %+v", foreignPosture)
	}
	var foreignCreated cloudPostureSnapshotEnvelope
	resp = env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_foreign", "999999999999", "us-west-2", "2026-06-01T10:00:00Z", false), foreign, &foreignCreated)
	requireStatus(t, resp, http.StatusCreated)
	if foreignCreated.Snapshot.WorkspaceID != other {
		t.Fatalf("foreign snapshot workspace = %q, want %q", foreignCreated.Snapshot.WorkspaceID, other)
	}

	var del map[string]any
	resp = env.request(http.MethodDelete, "/api/v1/cloud/snapshots/cps_rbac", nil, enroller, &del)
	requireStatus(t, resp, http.StatusOK)
	if del["ok"] != true || del["deleted"] != "cps_rbac" {
		t.Fatalf("unexpected delete response: %+v", del)
	}
	resp = env.request(http.MethodGet, "/api/v1/cloud/snapshots/cps_rbac", nil, reader, nil)
	requireStatus(t, resp, http.StatusNotFound)
	audit, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(audit.Events)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cloud_posture.ingest", "cloud_posture.delete"} {
		if !bytes.Contains(encoded, []byte(want)) {
			t.Errorf("audit log missing %s: %s", want, encoded)
		}
	}
}

func TestCloudPostureCaseTokenRejected(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	ctx := context.Background()
	workspaceID := models.DefaultWorkspaceID
	var webhookResp struct {
		Webhook models.Webhook `json:"webhook"`
	}
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "cloud-case-agent", "url": "https://hooks.example.com/agent", "enabled": true,
		"include_mcp_token": true, "events": []string{models.WebhookEventCaseOpened}, "min_severity": "info",
	}, "", &webhookResp)
	requireStatus(t, resp, http.StatusCreated)
	_, agentToken := env.enrollNamedHost("cloud-case-host")
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	foundCase := env.findPackageCase("", "openssl")
	webhook, err := env.store.GetWebhook(ctx, workspaceID, webhookResp.Webhook.ID)
	if err != nil {
		t.Fatalf("load webhook: %v", err)
	}
	caseToken, _, err := env.auth.MintCaseWebhookMCPToken(ctx, workspaceID, *webhook, foundCase.ID, foundCase.Version, "", models.WebhookEventCaseOpened, "https://hub.test/mcp", time.Minute)
	if err != nil {
		t.Fatalf("mint case token: %v", err)
	}
	if !strings.HasPrefix(caseToken, "vfo_") {
		t.Fatalf("case token = %q, want vfo_ prefix", caseToken)
	}
	resp = env.wsRequest(&http.Client{}, http.MethodGet, "/api/v1/cloud/posture", nil, caseToken, "", nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_case", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), caseToken, "", nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.wsRequest(&http.Client{}, http.MethodDelete, "/api/v1/cloud/snapshots/cps_case", nil, caseToken, "", nil)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestCloudPostureBodyCap(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	payload := []byte(`{"provider":"aws","account_id":"123","coverage":{"error":"` + strings.Repeat("x", models.MaxCloudPostureJSONBytes) + `"}}`)
	resp, _ := env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/cloud/snapshots", payload, "", nil)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)
}

func TestCloudPostureDriftAndCorrelatedPaths(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID := seedCloudHostFixture(t, env)

	resp := env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_prev", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_curr", "123456789012", "us-east-1", "2026-06-01T12:00:00Z", true), "", nil)
	requireStatus(t, resp, http.StatusCreated)

	var posture cloudPostureResponseTest
	resp = env.request(http.MethodGet, "/api/v1/cloud/posture?provider=aws", nil, "", &posture)
	requireStatus(t, resp, http.StatusOK)
	if posture.WorkspaceID != models.DefaultWorkspaceID || posture.AccountCount != 1 || posture.TotalAssets != 3 || posture.TotalFindings != 3 {
		t.Fatalf("unexpected posture summary: %+v", posture)
	}
	if posture.ByProvider["aws"] != 1 || posture.BySeverity["critical"] < 1 || posture.BySeverity["high"] < 1 || posture.BySeverity["medium"] < 1 {
		t.Fatalf("unexpected posture breakdowns: provider=%v severity=%v", posture.ByProvider, posture.BySeverity)
	}
	if posture.IncompleteCoverage != 1 || len(posture.CoverageCaveats) == 0 {
		t.Fatalf("incomplete coverage not reported: %+v", posture)
	}
	if !strings.Contains(posture.CoverageCaveats[0], "partial") || !strings.Contains(posture.CoverageCaveats[0], "kms") {
		t.Fatalf("unexpected coverage caveat: %v", posture.CoverageCaveats)
	}
	if len(posture.Accounts) != 1 {
		t.Fatalf("accounts = %+v", posture.Accounts)
	}
	account := posture.Accounts[0]
	if account.SnapshotID != "cps_curr" || account.Provider != "aws" || account.AccountID != "123456789012" || account.ContentHash == "" {
		t.Fatalf("unexpected account posture: %+v", account)
	}
	if account.Drift.PreviousSnapshotID != "cps_prev" || account.Drift.CurrentSnapshotID != "cps_curr" || !account.Drift.Changed {
		t.Fatalf("unexpected drift: %+v", account.Drift)
	}
	if !strings.Contains(account.Drift.CoverageCaveat, "partial") || len(account.Drift.AddedFindingFingerprints) != 1 || account.Drift.AddedFindingFingerprints[0] != "fp-new-1" {
		t.Fatalf("unexpected drift detail: %+v", account.Drift)
	}
	foundCloudPath := false
	for _, path := range posture.AttackPaths {
		if path.Kind == models.AttackPathPublicCloudNetworkToVulnHost && path.HostID == hostID && path.Hostname == "prod-1" {
			foundCloudPath = true
			if !strings.Contains(path.Summary, "coverage caveat") {
				t.Fatalf("cloud path missing coverage caveat: %s", path.Summary)
			}
		}
	}
	if !foundCloudPath {
		t.Fatalf("missing correlated cloud attack path: %+v", posture.AttackPaths)
	}

	var list cloudPostureListEnvelope
	resp = env.request(http.MethodGet, "/api/v1/cloud/snapshots?provider=aws&limit=1", nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if len(list.Snapshots) != 1 || list.Snapshots[0].ID != "cps_curr" || list.Limit != 1 {
		t.Fatalf("unexpected snapshot list: %+v", list)
	}
}

func TestAttackPathsCloudPostureMerge(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID := seedCloudHostFixture(t, env)

	var before models.AttackPathsResponse
	resp := env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &before)
	requireStatus(t, resp, http.StatusOK)
	for _, path := range before.Paths {
		if path.Kind == models.AttackPathPublicCloudNetworkToVulnHost {
			t.Fatalf("cloud path present without cloud snapshots: %+v", path)
		}
	}
	resp = env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_attack", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), "", nil)
	requireStatus(t, resp, http.StatusCreated)

	var merged models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &merged)
	requireStatus(t, resp, http.StatusOK)
	foundCloud := false
	seen := make(map[string]bool)
	affected := make(map[string]bool)
	critical, high := 0, 0
	for _, path := range merged.Paths {
		if seen[path.ID] {
			t.Fatalf("duplicate attack path %q", path.ID)
		}
		seen[path.ID] = true
		affected[path.HostID] = true
		switch path.Severity {
		case models.SeverityCritical:
			critical++
		case models.SeverityHigh:
			high++
		}
		if path.Kind == models.AttackPathPublicCloudNetworkToVulnHost && path.HostID == hostID {
			foundCloud = true
		}
	}
	if !foundCloud {
		t.Fatalf("merged attack paths missing cloud path: %+v", merged.Paths)
	}
	if merged.TotalPaths != len(merged.Paths) || merged.CriticalPaths != critical || merged.HighPaths != high || merged.AffectedHosts != len(affected) {
		t.Fatalf("totals not recomputed: response=%+v computed paths=%d critical=%d high=%d affected=%d", merged, len(merged.Paths), critical, high, len(affected))
	}

	var filtered models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?host_id="+hostID, nil, "", &filtered)
	requireStatus(t, resp, http.StatusOK)
	foundFiltered := false
	for _, path := range filtered.Paths {
		if path.Kind == models.AttackPathPublicCloudNetworkToVulnHost && path.HostID == hostID {
			foundFiltered = true
		}
	}
	if !foundFiltered {
		t.Fatalf("host filter excluded matching cloud path: %+v", filtered.Paths)
	}
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?host_id=missing-host", nil, "", &filtered)
	requireStatus(t, resp, http.StatusOK)
	if len(filtered.Paths) != 0 || filtered.TotalPaths != 0 {
		t.Fatalf("host filter leaked cloud paths: %+v", filtered)
	}
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?tag=cloud.provider=aws", nil, "", &filtered)
	requireStatus(t, resp, http.StatusOK)
	foundFiltered = false
	for _, path := range filtered.Paths {
		if path.Kind == models.AttackPathPublicCloudNetworkToVulnHost && path.HostID == hostID {
			foundFiltered = true
		}
	}
	if !foundFiltered {
		t.Fatalf("tag filter excluded matching cloud path: %+v", filtered.Paths)
	}
}

type cloudPostureFailingStore struct {
	store.Store
	saveErr error
}

func (s *cloudPostureFailingStore) SaveCloudPostureSnapshot(ctx context.Context, snap models.CloudPostureSnapshot) error {
	if s.saveErr != nil {
		return s.saveErr
	}
	return s.Store.SaveCloudPostureSnapshot(ctx, snap)
}

type cloudPostureCountingStore struct {
	store.Store
	latestPairs   int
	legacyLatest  int
	listSnapshots int
	listHosts     int
	listFindings  int
	latestSnaps   int
	listClusters  int
}

func (s *cloudPostureCountingStore) LatestCloudPosturePairsByAccount(ctx context.Context, workspaceID, provider string) ([]store.CloudPostureAccountPair, error) {
	s.latestPairs++
	return s.Store.LatestCloudPosturePairsByAccount(ctx, workspaceID, provider)
}

func (s *cloudPostureCountingStore) LatestCloudPostureByAccount(ctx context.Context, workspaceID, provider string) ([]models.CloudPostureSnapshot, error) {
	s.legacyLatest++
	return s.Store.LatestCloudPostureByAccount(ctx, workspaceID, provider)
}

func (s *cloudPostureCountingStore) ListCloudPostureSnapshots(ctx context.Context, workspaceID string, filter store.CloudPostureFilter) ([]models.CloudPostureSnapshot, error) {
	s.listSnapshots++
	return s.Store.ListCloudPostureSnapshots(ctx, workspaceID, filter)
}

func (s *cloudPostureCountingStore) ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error) {
	s.listHosts++
	return s.Store.ListHosts(ctx, workspaceID)
}

func (s *cloudPostureCountingStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	s.listFindings++
	return s.Store.ListFindings(ctx, workspaceID, filter)
}

func (s *cloudPostureCountingStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	s.latestSnaps++
	return s.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func (s *cloudPostureCountingStore) ListK8sClusters(ctx context.Context, workspaceID string, limit int) ([]store.K8sPostureSnapshot, error) {
	s.listClusters++
	return s.Store.ListK8sClusters(ctx, workspaceID, limit)
}

func cloudPostureClusterBody(id, provider, account, region, cluster string) map[string]any {
	return map[string]any{
		"id": id, "provider": provider, "account_id": account, "region": region,
		"collected_at": "2026-06-01T10:00:00Z",
		"coverage": map[string]any{
			"collector": provider + "-cspm", "status": "complete", "authoritative": true,
			"domains": map[string]string{"eks": "observed", "s3": "observed"},
		},
		"assets": []any{map[string]any{
			"id": "cluster-1", "provider": provider, "account_id": account, "region": region,
			"kind": "k8s_cluster", "name": cluster, "cluster_name": cluster, "public_exposed": true,
		}},
		"findings": []any{},
	}
}

func cloudPosturePublicBucketBody(id, account string) map[string]any {
	return map[string]any{
		"id": id, "provider": "aws", "account_id": account, "region": "us-east-1",
		"collected_at": "2026-06-01T10:00:00Z",
		"coverage": map[string]any{
			"collector": "aws-cspm", "status": "complete", "authoritative": true,
			"domains": map[string]string{"s3": "observed"},
		},
		"assets": []any{map[string]any{
			"id": "bucket-public", "provider": "aws", "account_id": account, "region": "us-east-1",
			"kind": "storage_bucket", "name": "public-bucket", "public_exposed": true,
		}},
		"findings": []any{},
	}
}

func cloudPostureStoredSnapshot(id, account string, collected time.Time) models.CloudPostureSnapshot {
	return models.CloudPostureSnapshot{
		ID: id, WorkspaceID: models.DefaultWorkspaceID, Provider: models.CloudProviderAWS,
		AccountID: account, Region: "us-east-1", CollectedAt: collected, ReceivedAt: collected,
		Coverage: models.CloudCollectorCoverage{
			Collector: "aws-cspm", Status: models.CloudCoverageComplete, Authoritative: true,
			Domains: map[string]string{"s3": "observed"},
		},
	}
}

func seedSharedIPCloudHost(t *testing.T, env *testEnv, hostID, hostname, ip, envTag string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	host := models.Host{
		ID: hostID, WorkspaceID: models.DefaultWorkspaceID, Hostname: hostname, IPs: []string{ip},
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
		Tags: map[string]string{
			"cloud.provider": models.CloudProviderAWS, "cloud.account_id": "123456789012", "env": envTag,
		},
	}
	if err := env.store.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed host %s: %v", hostID, err)
	}
	_, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{{
		ID: "fnd_" + hostID, WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Hostname: hostname,
		Fingerprint: "fp_" + hostID, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Critical nginx package",
		CVEIDs: []string{"CVE-2026-1111"}, KEV: true,
		Evidence: map[string]any{"exposed": true, "reachable": true},
	}}, now)
	if err != nil {
		t.Fatalf("seed host finding %s: %v", hostID, err)
	}
}

func assertNoHostLinkedClusterPaths(t *testing.T, paths []models.AttackPath) int {
	t.Helper()
	clusterPaths := 0
	for _, path := range paths {
		if path.Kind != models.AttackPathPublicCloudStorageExposure {
			continue
		}
		hasCluster := false
		for _, node := range path.Nodes {
			if node.Kind == models.GraphNodeCloudK8s {
				hasCluster = true
			}
			if node.Kind == models.GraphNodeHost {
				t.Fatalf("cluster path fabricated host node: %+v", path.Nodes)
			}
		}
		if !hasCluster {
			continue
		}
		clusterPaths++
		for _, edge := range path.Edges {
			if edge.Relation == models.GraphEdgeMatchesHost {
				t.Fatalf("cluster path fabricated host edge: %+v", edge)
			}
		}
	}
	return clusterPaths
}

func TestCloudPostureEmptySkipsFleetAndSinglePairQuery(t *testing.T) {
	t.Parallel()
	counting := &cloudPostureCountingStore{}
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		counting.Store = st
		return counting
	})
	var posture cloudPostureResponseTest
	resp := env.request(http.MethodGet, "/api/v1/cloud/posture", nil, "", &posture)
	requireStatus(t, resp, http.StatusOK)
	if posture.AccountCount != 0 || len(posture.Accounts) != 0 || len(posture.AttackPaths) != 0 {
		t.Fatalf("unexpected empty posture: %+v", posture)
	}
	if counting.latestPairs != 3 || counting.legacyLatest != 0 || counting.listSnapshots != 0 {
		t.Fatalf("posture pair queries = pairs:%d legacy:%d list:%d", counting.latestPairs, counting.legacyLatest, counting.listSnapshots)
	}
	if counting.listHosts != 0 || counting.listFindings != 0 || counting.latestSnaps != 0 || counting.listClusters != 0 {
		t.Fatalf("empty posture loaded fleet: hosts:%d findings:%d snapshots:%d clusters:%d",
			counting.listHosts, counting.listFindings, counting.latestSnaps, counting.listClusters)
	}
}

func TestCloudPostureCrossProviderClusterAmbiguity(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	host := models.Host{
		ID: "hst_cluster_generic", WorkspaceID: models.DefaultWorkspaceID, Hostname: "cluster-host",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
		Tags: map[string]string{"k8s.cluster": "prod"},
	}
	if err := env.store.UpsertHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	resp := env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureClusterBody("cps_cluster_aws", "aws", "123456789012", "us-east-1", "prod"), "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureClusterBody("cps_cluster_gcp", "gcp", "gcp-project", "us-central1", "prod"), "", nil)
	requireStatus(t, resp, http.StatusCreated)

	var posture cloudPostureResponseTest
	resp = env.request(http.MethodGet, "/api/v1/cloud/posture", nil, "", &posture)
	requireStatus(t, resp, http.StatusOK)
	if got := assertNoHostLinkedClusterPaths(t, posture.AttackPaths); got != 2 {
		t.Fatalf("unfiltered cluster paths = %d, want 2: %+v", got, posture.AttackPaths)
	}
	var awsPosture cloudPostureResponseTest
	resp = env.request(http.MethodGet, "/api/v1/cloud/posture?provider=aws", nil, "", &awsPosture)
	requireStatus(t, resp, http.StatusOK)
	if awsPosture.AccountCount != 1 || len(awsPosture.Accounts) != 1 || awsPosture.Accounts[0].Provider != models.CloudProviderAWS {
		t.Fatalf("provider filter accounts = %+v", awsPosture)
	}
	if got := assertNoHostLinkedClusterPaths(t, awsPosture.AttackPaths); got != 1 {
		t.Fatalf("aws cluster paths = %d, want 1: %+v", got, awsPosture.AttackPaths)
	}
	for _, path := range awsPosture.AttackPaths {
		matches := path.HostTags["cloud.provider"] == models.CloudProviderAWS || strings.HasPrefix(path.HostID, "cloud:aws:")
		for _, node := range path.Nodes {
			if node.Metadata["provider"] == models.CloudProviderAWS {
				matches = true
			}
		}
		if !matches {
			t.Fatalf("provider filter leaked path: %+v", path)
		}
	}
}

func TestAttackPathsSharedIPAmbiguityUnderFilters(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	seedSharedIPCloudHost(t, env, "hst_a", "prod-host", "10.0.1.10", "prod")
	seedSharedIPCloudHost(t, env, "hst_b", "staging-host", "10.0.1.10", "staging")
	resp := env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_shared_ip", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), "", nil)
	requireStatus(t, resp, http.StatusCreated)
	for _, path := range []string{
		"/api/v1/attack-paths",
		"/api/v1/attack-paths?host_id=hst_a",
		"/api/v1/attack-paths?tag=env=prod",
	} {
		var response models.AttackPathsResponse
		resp = env.request(http.MethodGet, path, nil, "", &response)
		requireStatus(t, resp, http.StatusOK)
		for _, attackPath := range response.Paths {
			if attackPath.Kind == models.AttackPathPublicCloudNetworkToVulnHost {
				t.Fatalf("%s fabricated IP-linked cloud path: %+v", path, attackPath)
			}
		}
	}
}

func TestAttackPathsStandaloneCloudStorageWithZeroHosts(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	resp := env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPosturePublicBucketBody("cps_public_bucket", "123456789012"), "", nil)
	requireStatus(t, resp, http.StatusCreated)
	for _, path := range []string{
		"/api/v1/attack-paths?tag=cloud.provider=aws",
		"/api/v1/attack-paths?host_id=cloud:aws:123456789012",
	} {
		var response models.AttackPathsResponse
		resp = env.request(http.MethodGet, path, nil, "", &response)
		requireStatus(t, resp, http.StatusOK)
		found := false
		for _, attackPath := range response.Paths {
			if attackPath.Kind == models.AttackPathPublicCloudStorageExposure && attackPath.HostID == "cloud:aws:123456789012" {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s missing public storage exposure path: %+v", path, response.Paths)
		}
	}
}

func TestCloudPostureSnapshotInvalidIDAndStoreErrors(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	for _, badID := range []string{"report.1", "snap/1"} {
		resp := env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody(badID, "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}
	resp := env.request(http.MethodGet, "/api/v1/cloud/snapshots/report.1", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodDelete, "/api/v1/cloud/snapshots/report.1", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	failing := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		return &cloudPostureFailingStore{Store: st, saveErr: errors.New("database unavailable")}
	})
	resp = failing.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_db_fail", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), "", nil)
	requireStatus(t, resp, http.StatusInternalServerError)
}

func TestAttackPathsFilteredHostSnapshotIPsPreserveAmbiguity(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	seedSharedIPCloudHost(t, env, "hst_a", "prod-host", "10.0.1.10", "prod")
	seedSharedIPCloudHost(t, env, "hst_b", "staging-host", "10.0.9.9", "staging")
	ctx := context.Background()
	now := time.Now().UTC()
	snap := models.Snapshot{
		ID: "snap_hst_b_snapshot_ip", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_b",
		CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: "staging-host", IPs: []string{"10.0.1.10"}}},
	}
	if err := env.store.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("create hst_b snapshot: %v", err)
	}
	resp := env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_snapshot_ip_ambiguity", "123456789012", "us-east-1", "2026-06-01T10:00:00Z", false), "", nil)
	requireStatus(t, resp, http.StatusCreated)
	for _, path := range []string{
		"/api/v1/attack-paths",
		"/api/v1/attack-paths?host_id=hst_a",
		"/api/v1/attack-paths?tag=env=prod",
	} {
		var response models.AttackPathsResponse
		resp = env.request(http.MethodGet, path, nil, "", &response)
		requireStatus(t, resp, http.StatusOK)
		for _, attackPath := range response.Paths {
			if attackPath.Kind == models.AttackPathPublicCloudNetworkToVulnHost {
				t.Fatalf("%s fabricated IP-linked cloud path: %+v", path, attackPath)
			}
		}
	}
}

func TestCloudPostureProviderFilterAvoidsGlobalCapAndPreservesClusterAmbiguity(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	base := time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 199; i++ {
		snap := cloudPostureStoredSnapshot(fmt.Sprintf("cps_azure_%03d", i), fmt.Sprintf("sub-%03d", i), base.Add(time.Duration(i)*time.Minute))
		snap.Provider = models.CloudProviderAzure
		snap.Coverage.Collector = "azure-cspm"
		if err := env.store.SaveCloudPostureSnapshot(ctx, snap); err != nil {
			t.Fatalf("seed azure snapshot %s: %v", snap.ID, err)
		}
	}
	now := time.Now().UTC()
	host := models.Host{
		ID: "hst_cluster_generic_cap", WorkspaceID: models.DefaultWorkspaceID, Hostname: "cluster-host",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
		Tags: map[string]string{"k8s.cluster": "prod"},
	}
	if err := env.store.UpsertHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	resp := env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureClusterBody("cps_cluster_aws_cap", "aws", "123456789012", "us-east-1", "prod"), "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureClusterBody("cps_cluster_gcp_cap", "gcp", "gcp-project", "us-central1", "prod"), "", nil)
	requireStatus(t, resp, http.StatusCreated)

	var gcpPosture cloudPostureResponseTest
	resp = env.request(http.MethodGet, "/api/v1/cloud/posture?provider=gcp", nil, "", &gcpPosture)
	requireStatus(t, resp, http.StatusOK)
	if gcpPosture.AccountCount != 1 || len(gcpPosture.Accounts) != 1 || gcpPosture.Accounts[0].Provider != models.CloudProviderGCP || gcpPosture.Accounts[0].AccountID != "gcp-project" {
		t.Fatalf("gcp provider filter accounts = %+v", gcpPosture)
	}
	if got := assertNoHostLinkedClusterPaths(t, gcpPosture.AttackPaths); got != 1 {
		t.Fatalf("gcp cluster paths = %d, want 1: %+v", got, gcpPosture.AttackPaths)
	}
	var awsPosture cloudPostureResponseTest
	resp = env.request(http.MethodGet, "/api/v1/cloud/posture?provider=aws", nil, "", &awsPosture)
	requireStatus(t, resp, http.StatusOK)
	if awsPosture.AccountCount != 1 || len(awsPosture.Accounts) != 1 || awsPosture.Accounts[0].Provider != models.CloudProviderAWS || awsPosture.Accounts[0].AccountID != "123456789012" {
		t.Fatalf("aws provider filter accounts = %+v", awsPosture)
	}
	if got := assertNoHostLinkedClusterPaths(t, awsPosture.AttackPaths); got != 1 {
		t.Fatalf("aws cluster paths = %d, want 1: %+v", got, awsPosture.AttackPaths)
	}
}

func TestCloudPostureProviderFilterAvoidsPathBudgetStarvation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	collected := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	awsSnap := cloudPostureStoredSnapshot("cps_aws_500_buckets", "123456789012", collected)
	awsAssets := make([]models.CloudAsset, 0, 500)
	for i := 0; i < 500; i++ {
		awsAssets = append(awsAssets, models.CloudAsset{
			ID: fmt.Sprintf("aws-bucket-%03d", i), Provider: models.CloudProviderAWS, AccountID: "123456789012",
			Region: "us-east-1", Kind: models.CloudAssetKindStorageBucket,
			Name: fmt.Sprintf("aws-public-bucket-%03d", i), PublicExposed: true,
		})
	}
	awsSnap.Assets = awsAssets
	if err := env.store.SaveCloudPostureSnapshot(ctx, awsSnap); err != nil {
		t.Fatalf("seed aws bucket snapshot: %v", err)
	}
	gcpSnap := models.CloudPostureSnapshot{
		ID: "cps_gcp_public_bucket", WorkspaceID: models.DefaultWorkspaceID,
		Provider: models.CloudProviderGCP, AccountID: "gcp-project", Region: "us-central1",
		CollectedAt: collected, ReceivedAt: collected,
		Coverage: models.CloudCollectorCoverage{
			Collector: "gcp-cspm", Status: models.CloudCoverageComplete, Authoritative: true,
			Domains: map[string]string{"s3": "observed"},
		},
		Assets: []models.CloudAsset{{
			ID: "gcp-public-bucket", Provider: models.CloudProviderGCP, AccountID: "gcp-project",
			Region: "us-central1", Kind: models.CloudAssetKindStorageBucket,
			Name: "gcp-public-bucket", PublicExposed: true,
		}},
	}
	if err := env.store.SaveCloudPostureSnapshot(ctx, gcpSnap); err != nil {
		t.Fatalf("seed gcp bucket snapshot: %v", err)
	}
	var posture cloudPostureResponseTest
	resp := env.request(http.MethodGet, "/api/v1/cloud/posture?provider=gcp", nil, "", &posture)
	requireStatus(t, resp, http.StatusOK)
	if posture.AccountCount != 1 || len(posture.Accounts) != 1 || posture.Accounts[0].Provider != models.CloudProviderGCP {
		t.Fatalf("gcp provider filter accounts = %+v", posture)
	}
	found := false
	for _, path := range posture.AttackPaths {
		if path.Kind == models.AttackPathPublicCloudStorageExposure && path.HostID == "cloud:gcp:gcp-project" {
			found = true
		}
	}
	if !found {
		t.Fatalf("provider=gcp missing gcp bucket path: %+v", posture.AttackPaths)
	}
}

func TestAttackPathsProviderFilterAvoidsPathBudgetStarvation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	collected := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	awsSnap := cloudPostureStoredSnapshot("cps_aws_500_buckets_attack", "123456789012", collected)
	awsAssets := make([]models.CloudAsset, 0, 500)
	for i := 0; i < 500; i++ {
		awsAssets = append(awsAssets, models.CloudAsset{
			ID: fmt.Sprintf("attack-aws-bucket-%03d", i), Provider: models.CloudProviderAWS, AccountID: "123456789012",
			Region: "us-east-1", Kind: models.CloudAssetKindStorageBucket,
			Name: fmt.Sprintf("attack-aws-public-%03d", i), PublicExposed: true,
		})
	}
	awsSnap.Assets = awsAssets
	if err := env.store.SaveCloudPostureSnapshot(ctx, awsSnap); err != nil {
		t.Fatalf("seed aws bucket snapshot: %v", err)
	}
	gcpSnap := models.CloudPostureSnapshot{
		ID: "cps_gcp_public_bucket_attack", WorkspaceID: models.DefaultWorkspaceID,
		Provider: models.CloudProviderGCP, AccountID: "proj-1", Region: "us-central1",
		CollectedAt: collected, ReceivedAt: collected,
		Coverage: models.CloudCollectorCoverage{
			Collector: "gcp-cspm", Status: models.CloudCoverageComplete, Authoritative: true,
			Domains: map[string]string{"s3": "observed"},
		},
		Assets: []models.CloudAsset{{
			ID: "gcp-public-bucket", Provider: models.CloudProviderGCP, AccountID: "proj-1",
			Region: "us-central1", Kind: models.CloudAssetKindStorageBucket,
			Name: "gcp-public-bucket", PublicExposed: true,
		}},
	}
	if err := env.store.SaveCloudPostureSnapshot(ctx, gcpSnap); err != nil {
		t.Fatalf("seed gcp bucket snapshot: %v", err)
	}
	for _, path := range []string{
		"/api/v1/attack-paths?tag=cloud.provider=gcp",
		"/api/v1/attack-paths?host_id=cloud:gcp:proj-1",
	} {
		var response models.AttackPathsResponse
		resp := env.request(http.MethodGet, path, nil, "", &response)
		requireStatus(t, resp, http.StatusOK)
		found := false
		for _, attackPath := range response.Paths {
			if attackPath.Kind == models.AttackPathPublicCloudStorageExposure && attackPath.HostID == "cloud:gcp:proj-1" {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s missing gcp bucket path: %+v", path, response.Paths)
		}
	}
}

func TestCloudPostureSnapshotHistoricalBackfillNot404(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	base := time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 200; i++ {
		snap := cloudPostureStoredSnapshot(fmt.Sprintf("cps_new_%03d", i), "123456789012", base.Add(time.Duration(i)*time.Minute))
		if err := env.store.SaveCloudPostureSnapshot(ctx, snap); err != nil {
			t.Fatalf("seed snapshot %s: %v", snap.ID, err)
		}
	}
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/cloud/snapshots", cloudPostureCanonicalBody("cps_backfill", "123456789012", "us-east-1", "2025-01-01T00:00:00Z", false), "")
	requireStatus(t, resp, http.StatusCreated)
	var created cloudPostureSnapshotEnvelope
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decode backfill response: %v: %s", err, raw)
	}
	if created.Snapshot.ID != "cps_backfill" || created.Snapshot.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("unexpected backfill snapshot: %+v", created.Snapshot)
	}
	audit, err := env.logStore.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Category: "cloud_posture.ingest", Limit: 10})
	if err != nil || len(audit.Events) != 1 || audit.Events[0].Fields["resource_id"] != "cps_backfill" {
		t.Fatalf("backfill audit events=%d err=%v", len(audit.Events), err)
	}
}
