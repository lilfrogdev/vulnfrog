package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pluginhost"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	cloudPostureURI = "vulnfrog://cloud/posture"
)

func cloudCompleteCoverage() models.CloudCollectorCoverage {
	return models.CloudCollectorCoverage{
		Collector:     "aws-cspm",
		Status:        models.CloudCoverageComplete,
		Authoritative: true,
		Domains: map[string]string{
			"iam": "observed", "s3": "observed", "ec2_sg": "observed",
			"kms": "observed", "imds_eks": "observed",
		},
		Capabilities: []string{"aws-iam", "aws-s3"},
	}
}

func cloudTestSnapshot(id, provider, account string, collected time.Time) models.CloudPostureSnapshot {
	return models.CloudPostureSnapshot{
		ID:          id,
		WorkspaceID: models.DefaultWorkspaceID,
		Provider:    provider,
		AccountID:   account,
		Region:      "us-east-1",
		CollectedAt: collected,
		ReceivedAt:  collected.Add(time.Second),
		Coverage:    cloudCompleteCoverage(),
	}
}

func saveCloudTestSnapshot(t *testing.T, st store.Store, snap models.CloudPostureSnapshot) {
	t.Helper()
	if err := st.SaveCloudPostureSnapshot(context.Background(), snap); err != nil {
		t.Fatalf("SaveCloudPostureSnapshot(%s): %v", snap.ID, err)
	}
}

func seedCloudAttackPathHost(t *testing.T, st store.Store, accountID, instanceID string) models.Host {
	t.Helper()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	host := models.Host{
		ID: "hst_cloud_corr", WorkspaceID: ws, Hostname: "cloud-web-1", OS: "linux",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
		Tags: map[string]string{
			"cloud.provider":    models.CloudProviderAWS,
			"cloud.account_id":  accountID,
			"cloud.instance_id": instanceID,
		},
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	snap := models.Snapshot{
		ID: "snap_cloud_corr", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: host.Hostname, OS: "linux"},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", User: "www-data", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "allow"},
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
		ID: "fnd_cloud_corr", WorkspaceID: ws, HostID: host.ID, Hostname: host.Hostname,
		Fingerprint: "fnd_cloud_corr", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Title: "Vulnerable nginx", Description: "Public nginx is vulnerable.",
		Remediation: "Upgrade nginx.", Service: "nginx", Port: 443,
		CVEIDs: []string{"CVE-2026-1111"}, KEV: true,
		Evidence:    map[string]any{"package": "nginx", "exposed": true},
		FirstSeenAt: now, LastSeenAt: now,
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("ReplaceHostFindings: %v", err)
	}
	return host
}

func TestCloudResourceBuiltInToolCountAndExtraURIs(t *testing.T) {
	t.Parallel()
	s, _, _ := newTestServer(t)
	defer s.Close()
	if got := len(s.toolList()); got != 48 {
		t.Fatalf("built-in tool count = %d, want 48", got)
	}
	for _, raw := range []string{
		cloudPostureURI,
		cloudSnapshotURIBase + "cps_1",
	} {
		ref, rpcErr := parseResourceURI(raw)
		if rpcErr != nil || ref.canonical != raw {
			t.Fatalf("parseResourceURI(%q) = %+v, err=%+v", raw, ref, rpcErr)
		}
	}
}

func TestCloudPostureResourceSummaryCoverageDriftAndAttackPaths(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	host := seedCloudAttackPathHost(t, st, "123456789012", "i-cloudvm")

	prev := cloudTestSnapshot("cps_prev", models.CloudProviderAWS, "123456789012", now.Add(-2*time.Hour))
	prev.Assets = []models.CloudAsset{{
		ID: "bucket-old", Provider: models.CloudProviderAWS, AccountID: "123456789012",
		Region: "us-east-1", Kind: models.CloudAssetKindStorageBucket, Name: "old-bucket",
	}}
	prev.Findings = []models.CloudFinding{{
		RuleID: "AWS-S3-001", Severity: models.SeverityHigh, Domain: "s3",
		ResourceID: "bucket-old", ResourceType: "aws_s3_bucket",
		Title: "Old finding", FindingFingerprint: "fp-old", Status: "open",
	}}
	saveCloudTestSnapshot(t, st, prev)

	curr := cloudTestSnapshot("cps_curr", models.CloudProviderAWS, "123456789012", now.Add(-time.Hour))
	curr.Assets = []models.CloudAsset{
		{
			ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123456789012", Region: "us-east-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true,
			ARNOrURI: "arn:aws:ec2:us-east-1:123456789012:security-group/sg-open",
		},
		{
			ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123456789012", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "cloud-web-1", InstanceID: "i-cloudvm",
			PublicIPs: []string{"203.0.113.10"}, PrivateIPs: []string{"10.0.1.10"},
			Labels: map[string]string{"password": "plainpass", "token": "ghp_1234567890abcdef", "security_group_ids": "sg-open"},
		},
		{
			ID: "role-1", Provider: models.CloudProviderAWS, AccountID: "123456789012", Region: "us-east-1",
			Kind: models.CloudAssetKindIAMRole, Name: "AdminRole",
			ARNOrURI:  "arn:aws:iam::123456789012:role/AdminRole",
			RiskFlags: []string{"overprivileged"},
			Labels:    map[string]string{"attached_policy": "AdministratorAccess"},
		},
		{
			ID: "bucket-new", Provider: models.CloudProviderAWS, AccountID: "123456789012", Region: "us-east-1",
			Kind: models.CloudAssetKindStorageBucket, Name: "new-bucket",
		},
	}
	curr.Findings = []models.CloudFinding{
		{
			ID: "cloud-sg-finding", RuleID: "AWS-EC2-001", Severity: models.SeverityCritical,
			Domain: "ec2_sg", ResourceID: "sg-open", ResourceType: "aws_ec2_security_group",
			Title: "token=ghp_1234567890abcdef", Description: "Open security group",
			Evidence: map[string]any{"open_cidrs": []string{"0.0.0.0/0"}, "secret": "plainpass"},
			Status:   "open",
		},
		{
			ID: "cloud-vm-finding", RuleID: "AWS-IMDS-001", Severity: models.SeverityHigh,
			Domain: "imds_eks", ResourceID: "i-cloudvm", ResourceType: "aws_ec2_instance",
			Title: "Instance metadata v1", Evidence: map[string]any{"instance_id": "i-cloudvm"},
			FindingFingerprint: "fp-new", Status: "open",
		},
	}
	saveCloudTestSnapshot(t, st, curr)

	partial := cloudTestSnapshot("cps_partial", models.CloudProviderGCP, "gcp-project-1", now.Add(-30*time.Minute))
	partial.Region = "us-central1"
	partial.Coverage = models.CloudCollectorCoverage{
		Collector: "gcp-cspm", Status: models.CloudCoveragePartial, Authoritative: false,
		Error: "token=ghp_1234567890abcdef", UnknownDomains: []string{"kms"},
		Domains: map[string]string{"s3": "observed", "kms": "unknown"},
	}
	partial.Assets = []models.CloudAsset{{
		ID: "bucket-gcp", Provider: models.CloudProviderGCP, AccountID: "gcp-project-1",
		Region: "us-central1", Kind: models.CloudAssetKindStorageBucket,
		Name: "gcp-bucket", PublicExposed: true,
	}}
	partial.Findings = []models.CloudFinding{{
		RuleID: "GCP-S3-001", Severity: models.SeverityCritical, Domain: "s3",
		ResourceID: "bucket-gcp", ResourceType: "gcp_storage_bucket",
		Title: "Public GCP bucket", FindingFingerprint: "fp-gcp", Status: "open",
	}}
	saveCloudTestSnapshot(t, st, partial)

	token := createKey(t, a, "cloud-reader", models.PermHostsRead, models.PermFindingsRead)
	rec := evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil)
	result := evResultMap(t, rec)
	text := readResourceText(t, result)
	if strings.Contains(text, "plainpass") || strings.Contains(text, "ghp_1234567890abcdef") {
		t.Fatalf("cloud posture leaked secrets: %s", text)
	}
	if !strings.Contains(text, secret.RedactedValue) {
		t.Fatal("cloud posture missing redaction marker")
	}
	content := readResourceContent(t, result)
	if content["resource_uri"] != cloudPostureURI {
		t.Fatalf("resource_uri = %v", content["resource_uri"])
	}
	if content["incomplete_coverage"] != true {
		t.Fatalf("incomplete_coverage = %v, want true", content["incomplete_coverage"])
	}
	caveats := asSlice(t, content["coverage_caveats"])
	if len(caveats) == 0 || !strings.Contains(fmt.Sprint(caveats), "partial") || !strings.Contains(fmt.Sprint(caveats), "kms") {
		t.Fatalf("coverage caveats = %v", caveats)
	}
	accounts := asSlice(t, content["accounts"])
	if len(accounts) != 2 {
		t.Fatalf("accounts = %d, want 2", len(accounts))
	}
	var awsSummary map[string]any
	for _, raw := range accounts {
		acct := asMap(t, raw)
		if acct["account_id"] == "123456789012" {
			awsSummary = acct
		}
		if acct["coverage"] == nil || acct["asset_count"] == nil || acct["finding_count"] == nil || acct["content_hash"] == "" {
			t.Fatalf("incomplete account summary: %+v", acct)
		}
	}
	if awsSummary == nil || awsSummary["id"] != "cps_curr" {
		t.Fatalf("missing latest AWS summary: %+v", awsSummary)
	}
	if awsSummary["asset_count"] != float64(4) || awsSummary["finding_count"] != float64(2) {
		t.Fatalf("AWS summary counts = asset %v finding %v", awsSummary["asset_count"], awsSummary["finding_count"])
	}
	drift := asMap(t, awsSummary["drift"])
	if drift["previous_snapshot_id"] != "cps_prev" || drift["current_snapshot_id"] != "cps_curr" || drift["changed"] != true {
		t.Fatalf("drift = %+v", drift)
	}
	if !strings.Contains(fmt.Sprint(drift["added_finding_fingerprints"]), "fp-new") ||
		!strings.Contains(fmt.Sprint(drift["added_asset_ids"]), "bucket-new") ||
		!strings.Contains(fmt.Sprint(drift["removed_asset_ids"]), "bucket-old") {
		t.Fatalf("drift details = %+v", drift)
	}
	paths := asSlice(t, content["attack_paths"])
	if len(paths) == 0 {
		t.Fatal("missing correlated cloud attack paths")
	}
	foundHostPath := false
	for _, raw := range paths {
		path := asMap(t, raw)
		if path["kind"] == models.AttackPathPublicCloudNetworkToVulnHost && path["host_id"] == host.ID {
			foundHostPath = true
		}
	}
	if !foundHostPath {
		t.Fatalf("missing correlated cloud-to-host path: %v", paths)
	}
}

func TestCloudSnapshotResourceReadRedactionAndAudit(t *testing.T) {
	t.Parallel()
	logs, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	s, st, a := newTestServerWithLogStore(t, logs)
	defer s.Close()
	ctx := context.Background()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	snap := cloudTestSnapshot("cps_secret", models.CloudProviderAWS, "123456789012", now)
	snap.Assets = []models.CloudAsset{{
		ID: "bucket-secret", Provider: models.CloudProviderAWS, AccountID: "123456789012",
		Region: "us-east-1", Kind: models.CloudAssetKindStorageBucket, Name: "secret-bucket",
		Labels: map[string]string{"password": "plainpass", "tag": "ghp_1234567890abcdef"},
	}}
	snap.Findings = []models.CloudFinding{{
		RuleID: "AWS-S3-001", Severity: models.SeverityHigh, Domain: "s3",
		ResourceID: "bucket-secret", ResourceType: "aws_s3_bucket",
		Title: "token=ghp_1234567890abcdef", Description: "secret=plainpass",
		FindingFingerprint: "fp-secret", Status: "open",
		Evidence: map[string]any{"apiToken": "plainpass", "note": "token=ghp_1234567890abcdef"},
	}}
	saveCloudTestSnapshot(t, st, snap)
	token := createKey(t, a, "cloud-reader", models.PermHostsRead)
	head := func() int64 {
		t.Helper()
		snapshot, err := st.GetGovernanceChainSnapshot(ctx, ws)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot.HeadSeq
	}
	before := head()
	snapURI := cloudSnapshotURIBase + "cps_secret"
	rec := evRequest(t, s, token, "resources/read", map[string]any{"uri": snapURI}, nil)
	result := evResultMap(t, rec)
	text := readResourceText(t, result)
	if strings.Contains(text, "plainpass") || strings.Contains(text, "ghp_1234567890abcdef") {
		t.Fatalf("snapshot read leaked secrets: %s", text)
	}
	if !strings.Contains(text, secret.RedactedValue) {
		t.Fatal("snapshot read missing redaction marker")
	}
	content := readResourceContent(t, result)
	if content["id"] != "cps_secret" || content["workspace_id"] != ws || content["provider"] != models.CloudProviderAWS {
		t.Fatalf("snapshot content = %+v", content)
	}
	if len(asSlice(t, content["assets"])) != 1 || len(asSlice(t, content["findings"])) != 1 {
		t.Fatalf("snapshot not full: %+v", content)
	}
	evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil))
	if head() != before+2 {
		t.Fatalf("governance head = %d, want %d", head(), before+2)
	}
	audit, err := logs.Query(ctx, ws, models.LogQuery{Source: "audit", Category: "mcp.resource.cloud.read", Limit: 10})
	if err != nil || len(audit.Events) != 2 {
		t.Fatalf("cloud audit events = %d, err=%v", len(audit.Events), err)
	}
	resourceIDs := map[string]bool{}
	for _, event := range audit.Events {
		if event.Fields["resource_type"] != "mcp_resource" || event.Fields["outcome"] != "success" {
			t.Fatalf("cloud audit fields = %+v", event.Fields)
		}
		resourceIDs[event.Fields["resource_id"]] = true
	}
	if !resourceIDs[cloudPostureURI] || !resourceIDs[snapURI] {
		t.Fatalf("cloud audit resource ids = %v", resourceIDs)
	}
	before = head()
	evExpectError(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudSnapshotURIBase + "cps_missing"}, nil), -32602, "Resource not found")
	if head() != before {
		t.Fatal("not found snapshot recorded success audit")
	}
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_cloud_other", Name: "Other"}); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureSystemRoles(ctx, "ws_cloud_other"); err != nil {
		t.Fatal(err)
	}
	foreign := cloudTestSnapshot("cps_foreign", models.CloudProviderAWS, "999999999999", now)
	foreign.WorkspaceID = "ws_cloud_other"
	saveCloudTestSnapshot(t, st, foreign)
	before = head()
	evExpectError(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudSnapshotURIBase + "cps_foreign"}, nil), -32602, "Resource not found")
	if head() != before {
		t.Fatal("foreign snapshot recorded success audit")
	}
	big := cloudTestSnapshot("cps_big", models.CloudProviderAWS, "123456789012", now.Add(time.Hour))
	big.Findings = []models.CloudFinding{{
		RuleID: "AWS-S3-001", Severity: models.SeverityHigh, Domain: "s3",
		ResourceID: "bucket-big", ResourceType: "aws_s3_bucket",
		Title: "Big finding", Description: strings.Repeat("x", 600<<10),
		FindingFingerprint: "fp-big", Status: "open",
	}}
	saveCloudTestSnapshot(t, st, big)
	before = head()
	evExpectError(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudSnapshotURIBase + "cps_big"}, nil),
		errCodeLimitExceeded, "resource response exceeds 512 KiB limit; narrow scope or use REST export")
	if head() != before {
		t.Fatal("oversized snapshot recorded success audit")
	}
}

func TestCloudResourceAuditWithoutLogStore(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	ctx := context.Background()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	saveCloudTestSnapshot(t, st, cloudTestSnapshot("cps_nolog", models.CloudProviderAWS, "123456789012", now))
	token := createKey(t, a, "cloud-reader", models.PermHostsRead)
	before, err := st.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil))
	evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudSnapshotURIBase + "cps_nolog"}, nil))
	after, err := st.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	if after.HeadSeq != before.HeadSeq+2 {
		t.Fatalf("governance head = %d, want %d", after.HeadSeq, before.HeadSeq+2)
	}
}

func TestCloudResourceCaseTokenMissingPermissionAndDelegation(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	ctx := context.Background()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	saveCloudTestSnapshot(t, st, cloudTestSnapshot("cps_auth", models.CloudProviderAWS, "123456789012", now))
	seedCaseResourceFixture(t, st, ws, "hst_auth", "case_auth", "fnd_auth", models.CategoryExposure)
	caseToken := mintCaseTokenForTest(t, st, a, ws, "case_auth", "whk_cloud_auth", "", models.WebhookDelegatorDeclarative, "", "")
	for _, method := range []string{"resources/list", "resources/templates/list"} {
		raw, err := json.Marshal(evResultMap(t, evRequest(t, s, caseToken, method, nil, nil)))
		if err != nil || bytes.Contains(raw, []byte(cloudPostureURI)) || bytes.Contains(raw, []byte("cloud/snapshots")) {
			t.Fatalf("case token %s leaked cloud URIs: %s", method, raw)
		}
	}
	for _, uri := range []string{cloudPostureURI, cloudSnapshotURIBase + "cps_auth"} {
		evExpectError(t, evRequest(t, s, caseToken, "resources/read", map[string]any{"uri": uri}, nil), errCodeForbidden, caseTokenForbiddenMessage)
	}

	findingsOnly := createKey(t, a, "findings-only", models.PermFindingsRead)
	for _, method := range []string{"resources/list", "resources/templates/list"} {
		raw, err := json.Marshal(evResultMap(t, evRequest(t, s, findingsOnly, method, nil, nil)))
		if err != nil || bytes.Contains(raw, []byte(cloudPostureURI)) || bytes.Contains(raw, []byte("cloud/snapshots")) {
			t.Fatalf("missing hosts:read %s leaked cloud URIs: %s", method, raw)
		}
	}
	for _, uri := range []string{cloudPostureURI, cloudSnapshotURIBase + "cps_auth"} {
		evExpectError(t, evRequest(t, s, findingsOnly, "resources/read", map[string]any{"uri": uri}, nil),
			errCodeForbidden, "Forbidden: missing permission hosts:read")
	}

	admin := createKey(t, a, "parent", auth.ScopeAdmin)
	scope := models.DelegationResourceScope{HostIDs: []string{"hst_auth"}, CaseIDs: []string{"case_auth"}}
	m := delegatedMCPGrant(t, a, admin, nil, []string{models.PermHostsRead, models.PermFindingsRead}, scope, 3)
	p, err := a.VerifyDelegatedGrantToken(ctx, m.Token)
	if err != nil || canReadCloudResource(p) {
		t.Fatalf("unexpected delegated cloud access: %v", err)
	}
	uris := []string{cloudPostureURI, cloudSnapshotURIBase + "cps_auth"}
	for _, uri := range uris {
		resp := evRequest(t, s, m.Token, "resources/read", map[string]any{"uri": uri}, nil)
		evExpectError(t, resp, errCodeForbidden, "")
		if bytes.Contains(resp.Body.Bytes(), []byte("123456789012")) {
			t.Fatal("delegated denial included cloud data")
		}
	}
	resp := evRequest(t, s, m.Token, "resources/read", map[string]any{"uri": cloudPostureURI}, map[string]string{"X-Workspace-ID": "other"})
	if resp.Code != http.StatusForbidden {
		t.Fatalf("cross-workspace cloud status = %d", resp.Code)
	}
	checkMCPGrant(t, st, m, 0, len(uris)+1)
}

func TestCloudResourcePaginationAndCursorBinding(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	defer s.Close()
	provider := pluginTestProviderWithTool("cloudpage", "cloudpage_tool", models.PermFindingsRead)
	provider.resources = []pluginhost.MCPResourceDecl{
		{URI: "vulnfrog://plugins/cloudpage/one", Name: "One", Perm: models.PermFindingsRead},
		{URI: "vulnfrog://plugins/cloudpage/two", Name: "Two", Perm: models.PermFindingsRead},
	}
	pluginTestRegisterOK(t, s, provider)
	token := createKey(t, a, "cloud-pager", models.PermFindingsRead, models.PermHostsRead)
	want := []string{
		lessonsURI,
		cloudPostureURI,
		"vulnfrog://plugins/cloudpage/one",
		"vulnfrog://plugins/cloudpage/two",
	}
	for _, limit := range []int{1, 2} {
		var got []string
		cursor := ""
		pages := 0
		for {
			params := map[string]any{"limit": limit}
			if cursor != "" {
				params["cursor"] = cursor
			}
			page := evResultMap(t, evRequest(t, s, token, "resources/list", params, nil))
			for _, raw := range asSlice(t, page["resources"]) {
				got = append(got, asMap(t, raw)["uri"].(string))
			}
			pages++
			cursor, _ = page["nextCursor"].(string)
			if cursor == "" {
				break
			}
			if pages > 10 {
				t.Fatalf("limit %d pagination did not terminate", limit)
			}
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("limit %d order = %v, want %v", limit, got, want)
		}
	}
	first := evResultMap(t, evRequest(t, s, token, "resources/list", map[string]any{"limit": 1}, nil))
	next, _ := first["nextCursor"].(string)
	if next == "" {
		t.Fatal("missing cursor after first page")
	}
	other := createKey(t, a, "hosts-only", models.PermHostsRead)
	evExpectError(t, evRequest(t, s, other, "resources/list", map[string]any{"limit": 1, "cursor": next}, nil),
		-32602, "Invalid params: invalid cursor")
}

func TestCloudPostureResourceCapsAttackPathsAtSizeLimit(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	now := time.Now().UTC().Truncate(time.Second)
	snap := cloudTestSnapshot("cps_many", models.CloudProviderAWS, "123456789012", now)
	assets := make([]models.CloudAsset, 0, 450)
	for i := 0; i < 450; i++ {
		assets = append(assets, models.CloudAsset{
			ID: fmt.Sprintf("bucket-%03d", i), Provider: models.CloudProviderAWS, AccountID: "123456789012",
			Region: "us-east-1", Kind: models.CloudAssetKindStorageBucket,
			Name: strings.Repeat("b", 1024) + fmt.Sprintf("-%03d", i), PublicExposed: true,
		})
	}
	snap.Assets = assets
	saveCloudTestSnapshot(t, st, snap)
	token := createKey(t, a, "cloud-reader", models.PermHostsRead)
	rec := evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil)
	if rec.Body.Len() > maxResourceResponseBytes {
		t.Fatalf("cloud posture response = %d bytes, want <= %d", rec.Body.Len(), maxResourceResponseBytes)
	}
	content := readResourceContent(t, evResultMap(t, rec))
	if content["attack_paths_truncated"] != true {
		t.Fatalf("attack_paths_truncated = %v, want true", content["attack_paths_truncated"])
	}
	total := int(content["attack_path_total"].(float64))
	listed := len(asSlice(t, content["attack_paths"]))
	if total == 0 || listed >= total {
		t.Fatalf("attack paths total/listed = %d/%d, want capped", total, listed)
	}
	second := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil)))
	firstJSON, _ := json.Marshal(content["attack_paths"])
	secondJSON, _ := json.Marshal(second["attack_paths"])
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("capped attack paths not deterministic")
	}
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

type cloudPostureInjectStore struct {
	store.Store
	onPairs func() error
	calls   int
}

func (s *cloudPostureInjectStore) LatestCloudPosturePairsByAccount(ctx context.Context, workspaceID, provider string) ([]store.CloudPostureAccountPair, error) {
	if s.calls == 0 && s.onPairs != nil {
		s.calls++
		if err := s.onPairs(); err != nil {
			return nil, err
		}
	}
	return s.Store.LatestCloudPosturePairsByAccount(ctx, workspaceID, provider)
}

type cloudPostureStaticPairsStore struct {
	store.Store
	pairs []store.CloudPostureAccountPair
}

func (s *cloudPostureStaticPairsStore) LatestCloudPosturePairsByAccount(context.Context, string, string) ([]store.CloudPostureAccountPair, error) {
	return s.pairs, nil
}

func TestCloudPostureResourceEmptySkipsFleetQueries(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	counting := &cloudPostureCountingStore{Store: st}
	s.store = counting
	token := createKey(t, a, "cloud-empty", models.PermHostsRead, models.PermFindingsRead)
	content := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil)))
	if len(asSlice(t, content["accounts"])) != 0 || len(asSlice(t, content["attack_paths"])) != 0 || content["account_count"] != float64(0) {
		t.Fatalf("unexpected empty cloud posture: %+v", content)
	}
	if counting.latestPairs != 1 || counting.legacyLatest != 0 || counting.listSnapshots != 0 {
		t.Fatalf("posture pair queries = pairs:%d legacy:%d list:%d", counting.latestPairs, counting.legacyLatest, counting.listSnapshots)
	}
	if counting.listHosts != 0 || counting.listFindings != 0 || counting.latestSnaps != 0 || counting.listClusters != 0 {
		t.Fatalf("empty cloud posture queried fleet: hosts:%d findings:%d snapshots:%d clusters:%d",
			counting.listHosts, counting.listFindings, counting.latestSnaps, counting.listClusters)
	}
}

func TestCloudPostureResourceAtomicDriftAndAdvertisedURIs(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	saveCloudTestSnapshot(t, st, cloudTestSnapshot("cps_a", models.CloudProviderAWS, "123456789012", now.Add(-2*time.Hour)))
	saveCloudTestSnapshot(t, st, cloudTestSnapshot("cps_b", models.CloudProviderAWS, "123456789012", now.Add(-time.Hour)))
	cSnap := cloudTestSnapshot("cps_c", models.CloudProviderAWS, "123456789012", now)
	injected := false
	s.store = &cloudPostureInjectStore{Store: st, onPairs: func() error {
		if injected {
			return nil
		}
		injected = true
		return st.SaveCloudPostureSnapshot(ctx, cSnap)
	}}
	token := createKey(t, a, "cloud-drift", models.PermHostsRead)
	content := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil)))
	accounts := asSlice(t, content["accounts"])
	if len(accounts) != 1 {
		t.Fatalf("accounts = %d, want 1: %v", len(accounts), accounts)
	}
	acct := asMap(t, accounts[0])
	if acct["id"] != "cps_c" {
		t.Fatalf("latest snapshot = %v, want cps_c", acct["id"])
	}
	drift := asMap(t, acct["drift"])
	if drift["previous_snapshot_id"] != "cps_b" || drift["current_snapshot_id"] != "cps_c" {
		t.Fatalf("drift inverted: %+v", drift)
	}
	uri, _ := acct["snapshot_uri"].(string)
	if uri != cloudSnapshotURIBase+"cps_c" {
		t.Fatalf("snapshot_uri = %q, want latest valid URI", uri)
	}
	for _, raw := range accounts {
		summary := asMap(t, raw)
		advertised, _ := summary["snapshot_uri"].(string)
		if advertised == "" {
			t.Fatalf("missing advertised snapshot_uri: %+v", summary)
		}
		snapContent := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": advertised}, nil)))
		if snapContent["id"] != summary["id"] {
			t.Fatalf("advertised uri %s returned %v, want %v", advertised, snapContent["id"], summary["id"])
		}
	}
}

func TestCloudPostureResourceOmitsUnreadableSnapshotURI(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	now := time.Now().UTC().Truncate(time.Second)
	saveCloudTestSnapshot(t, st, cloudTestSnapshot("cps_normal_sized", models.CloudProviderAWS, "999999999999", now.Add(-time.Hour)))
	big := cloudTestSnapshot("cps_oversized_snapshot", models.CloudProviderAWS, "123456789012", now)
	big.Findings = []models.CloudFinding{{
		RuleID: "AWS-S3-001", Severity: models.SeverityHigh, Domain: "s3",
		ResourceID: "bucket-big", ResourceType: "aws_s3_bucket",
		Title: "Big finding", Description: strings.Repeat("x", 600<<10),
		FindingFingerprint: "fp-big", Status: "open",
	}}
	saveCloudTestSnapshot(t, st, big)
	token := createKey(t, a, "cloud-uri-cap", models.PermHostsRead)
	rec := evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil)
	if rec.Body.Len() > maxResourceResponseBytes {
		t.Fatalf("cloud posture response = %d bytes, want <= %d", rec.Body.Len(), maxResourceResponseBytes)
	}
	content := readResourceContent(t, evResultMap(t, rec))
	accounts := asSlice(t, content["accounts"])
	if len(accounts) != 2 {
		t.Fatalf("accounts = %d, want 2", len(accounts))
	}
	var normalSummary, bigSummary map[string]any
	for _, raw := range accounts {
		summary := asMap(t, raw)
		switch summary["id"] {
		case "cps_normal_sized":
			normalSummary = summary
		case "cps_oversized_snapshot":
			bigSummary = summary
		}
	}
	if normalSummary == nil || bigSummary == nil {
		t.Fatalf("missing account summaries: %v", accounts)
	}
	if _, exists := bigSummary["snapshot_uri"]; exists {
		t.Fatalf("oversized snapshot advertised unreadable URI: %+v", bigSummary)
	}
	if bigSummary["snapshot_uri_omitted_reason"] != "exceeds_512kib_mcp_limit" {
		t.Fatalf("oversized omission reason = %v", bigSummary["snapshot_uri_omitted_reason"])
	}
	normalURI, _ := normalSummary["snapshot_uri"].(string)
	if normalURI != cloudSnapshotURIBase+"cps_normal_sized" {
		t.Fatalf("normal snapshot_uri = %v", normalSummary["snapshot_uri"])
	}
	snapContent := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": normalURI}, nil)))
	if snapContent["id"] != "cps_normal_sized" {
		t.Fatalf("advertised uri returned %v", snapContent["id"])
	}
	for _, size := range []int{522988, 523200, 523600} {
		boundary := cloudTestSnapshot(fmt.Sprintf("cps_boundary_%d", size), models.CloudProviderAWS, fmt.Sprintf("777777%06d", size), now)
		boundary.Findings = []models.CloudFinding{{
			RuleID: "AWS-S3-001", Severity: models.SeverityHigh, Domain: "s3",
			ResourceID: "bucket-boundary", ResourceType: "aws_s3_bucket",
			Title: "Boundary finding", Description: strings.Repeat("x", size),
			FindingFingerprint: "fp-boundary", Status: "open",
		}}
		saveCloudTestSnapshot(t, st, boundary)
		savedBoundary, err := st.GetCloudPostureSnapshot(t.Context(), models.DefaultWorkspaceID, boundary.ID)
		if err != nil {
			t.Fatal(err)
		}
		boundaryURI := cloudSnapshotURIBase + boundary.ID
		if cloudSnapshotReadableWithinMCPCap(boundaryURI, *savedBoundary) {
			body, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      strings.Repeat("x", maxModernRPCIDBytes-2),
				"method":  "resources/read",
				"params":  map[string]any{"uri": boundaryURI},
			})
			req := evRawRequest(t, s, token, string(body), evModernHeaders("resources/read", boundaryURI))
			if req.Code != http.StatusOK || strings.Contains(req.Body.String(), `"error"`) {
				t.Fatalf("advertised boundary URI (size=%d) failed modern 256-byte ID read: status=%d body=%s", size, req.Code, req.Body.String()[:min(256, req.Body.Len())])
			}
		}
	}
}

func TestCloudPostureResourceOmitsInvalidSnapshotURI(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	now := time.Now().UTC().Truncate(time.Second)
	invalid := cloudTestSnapshot("bad.id", models.CloudProviderAWS, "123456789012", now)
	s.store = &cloudPostureStaticPairsStore{Store: st, pairs: []store.CloudPostureAccountPair{{Latest: invalid}}}
	token := createKey(t, a, "cloud-invalid-uri", models.PermHostsRead)
	content := readResourceContent(t, evResultMap(t, evRequest(t, s, token, "resources/read", map[string]any{"uri": cloudPostureURI}, nil)))
	accounts := asSlice(t, content["accounts"])
	if len(accounts) != 1 {
		t.Fatalf("accounts = %d, want 1", len(accounts))
	}
	if _, exists := asMap(t, accounts[0])["snapshot_uri"]; exists {
		t.Fatalf("invalid snapshot id advertised URI: %+v", accounts[0])
	}
}
