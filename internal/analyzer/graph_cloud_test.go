package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func cloudGraphTestSnapshot(provider, accountID string) models.CloudPostureSnapshot {
	now := graphTestNow()
	return models.CloudPostureSnapshot{
		ID:          "cps_cloud_1",
		WorkspaceID: "ws_1",
		Provider:    provider,
		AccountID:   accountID,
		Region:      "us-east-1",
		CollectedAt: now,
		ReceivedAt:  now.Add(time.Minute),
		Coverage: models.CloudCollectorCoverage{
			Collector:     "aws-cspm",
			Status:        models.CloudCoverageComplete,
			Authoritative: true,
			Domains: map[string]string{
				"iam": "observed", "s3": "observed", "ec2_sg": "observed",
				"kms": "observed", "imds_eks": "observed",
			},
			Capabilities: []string{"aws-iam", "aws-s3"},
		},
	}
}

func cloudGraphTestVulnHost(tags map[string]string, ips ...string) CloudGraphHostInput {
	host := graphTestHost("host_1", "web-1", tags)
	host.IPs = append([]string(nil), ips...)
	finding := graphTestFinding("finding-host-cve", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
	finding.CVEIDs = []string{"CVE-2026-1111"}
	finding.KEV = true
	finding.Evidence["exposed"] = true
	snapshot := graphTestSnapshot("snap-host-1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "nginx", Public: true},
	}, models.FirewallPosture{Active: true, DefaultInbound: "allow"})
	return CloudGraphHostInput{Host: host, Snapshot: snapshot, Findings: []models.Finding{finding}}
}

func cloudGraphTestCoreFixture() (CloudAttackPathInput, models.CloudPostureSnapshot) {
	snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123456789012")
	snapshot.Assets = []models.CloudAsset{
		{
			ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123456789012", Region: "us-east-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true,
			ARNOrURI: "arn:aws:ec2:us-east-1:123456789012:security-group/sg-open",
		},
		{
			ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123456789012", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "web-1", InstanceID: "i-0abc123",
			PublicIPs: []string{"203.0.113.10"}, PrivateIPs: []string{"10.0.1.10"},
			Labels: map[string]string{
				"role_arn":           "arn:aws:iam::123456789012:role/AdminRole",
				"security_group_ids": "sg-open",
			},
		},
		{
			ID: "role-1", Provider: models.CloudProviderAWS, AccountID: "123456789012", Region: "us-east-1",
			Kind: models.CloudAssetKindIAMRole, Name: "AdminRole",
			ARNOrURI:  "arn:aws:iam::123456789012:role/AdminRole",
			RiskFlags: []string{"overprivileged", "wildcard_policy"},
			Labels:    map[string]string{"attached_policy": "AdministratorAccess"},
		},
	}
	snapshot.Findings = []models.CloudFinding{
		{
			ID: "cloud-sg-finding", RuleID: "AWS-EC2-001", Severity: models.SeverityCritical,
			Domain: "ec2_sg", ResourceID: "sg-open", ResourceType: "aws_ec2_security_group",
			Evidence: map[string]any{"open_cidrs": []string{"0.0.0.0/0"}, "all_ports": true},
			Status:   "open", AccountID: "123456789012",
		},
		{
			ID: "cloud-imds-finding", RuleID: "AWS-IMDS-001", Severity: models.SeverityHigh,
			Domain: "imds_eks", ResourceID: "i-0abc123", ResourceType: "aws_ec2_instance",
			Evidence: map[string]any{"instance_id": "i-0abc123", "http_tokens": "optional"},
			Status:   "open", AccountID: "123456789012",
		},
	}
	host := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":    models.CloudProviderAWS,
		"cloud.account_id":  "123456789012",
		"cloud.instance_id": "i-0abc123",
	})
	input := CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{snapshot},
		Hosts:       []CloudGraphHostInput{host},
	}
	return input, snapshot
}

func TestCloudAttackPathsNetworkToHostAndStrictLinkage(t *testing.T) {
	input, _ := cloudGraphTestCoreFixture()
	opts := GraphOptions{Now: graphTestNow()}
	paths := BuildCloudAttackPaths(input, opts)
	path, ok := graphPathByKind(paths, models.AttackPathPublicCloudNetworkToVulnHost)
	if !ok {
		t.Fatalf("missing public_cloud_network_to_vuln_host path: %+v", paths)
	}
	if path.HostID != "host_1" || path.Hostname != "web-1" {
		t.Fatalf("path host=%s/%s", path.HostID, path.Hostname)
	}
	networkNode, ok := graphNodeByKind(path, models.GraphNodeCloudNetwork)
	if !ok {
		t.Fatal("missing cloud_network node")
	}
	vmNode, ok := graphNodeByKind(path, models.GraphNodeCloudVM)
	if !ok {
		t.Fatal("missing cloud_vm node")
	}
	hostNode, ok := graphNodeByKind(path, models.GraphNodeHost)
	if !ok {
		t.Fatal("missing host node")
	}
	if !graphK8sPathHasEdge(path, "internet", networkNode.ID, models.GraphEdgeAllowsIngress) ||
		!graphK8sPathHasEdge(path, networkNode.ID, vmNode.ID, models.GraphEdgeAllowsIngress) ||
		!graphK8sPathHasEdge(path, vmNode.ID, hostNode.ID, models.GraphEdgeMatchesHost) {
		t.Fatalf("unexpected network path edges: %+v", path.Edges)
	}
	if !graphK8sPathHasEdge(path, vmNode.ID, "cloud_iam:aws:123456789012:role-1", models.GraphEdgeAssumesIdentity) {
		t.Fatalf("missing optional iam pivot edge: %+v", path.Edges)
	}
	for _, id := range []string{"finding-host-cve", "cloud-sg-finding", "cloud-imds-finding"} {
		found := false
		for _, findingID := range path.FindingIDs {
			if findingID == id {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("path missing finding %s: %v", id, path.FindingIDs)
		}
	}
	if vmNode.Metadata["match_linkage"] != "instance_id" || hostNode.Metadata["matched_cloud_linkage"] != "instance_id" {
		t.Fatalf("match linkage metadata=%v/%v", vmNode.Metadata, hostNode.Metadata)
	}
	scope, _ := networkNode.Metadata["exposure_scope"].(string)
	if scope != "public_cloud_network" {
		t.Fatalf("exposure_scope=%q", scope)
	}
	if path.PriorityVersion != PriorityScoreVersion || path.PriorityScore <= 0 || path.Score <= 0 {
		t.Fatalf("priority missing: score=%d priority=%d version=%q", path.Score, path.PriorityScore, path.PriorityVersion)
	}
	if _, ok := graphK8sNodeByID(path, "cve:CVE-2026-1111"); !ok {
		t.Fatal("missing host CVE node")
	}

	// Contradicting provider tag blocks instance-id linkage.
	contradicting, _ := cloudGraphTestCoreFixture()
	contradicting.Hosts[0].Host.Tags["cloud.provider"] = models.CloudProviderGCP
	if got := BuildCloudAttackPaths(contradicting, opts); hasCloudPathKind(got, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatal("provider contradiction still linked")
	}
	contradicting, _ = cloudGraphTestCoreFixture()
	contradicting.Hosts[0].Host.Tags["cloud.account_id"] = "999999999999"
	if got := BuildCloudAttackPaths(contradicting, opts); hasCloudPathKind(got, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatal("account contradiction still linked")
	}

	// Missing provider and account tags do not contradict an exact instance-id match.
	missingTags, _ := cloudGraphTestCoreFixture()
	missingTags.Hosts[0].Host.Tags = map[string]string{"cloud.instance_id": "i-0abc123"}
	if got := BuildCloudAttackPaths(missingTags, opts); !hasCloudPathKind(got, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatal("exact instance id without provider tags did not link")
	}

	// Unrelated host with no tags, IPs or instance ids is never guessed.
	unmatched, _ := cloudGraphTestCoreFixture()
	unmatched.Hosts[0].Host.Tags = map[string]string{"env": "prod"}
	unmatched.Hosts[0].Host.IPs = []string{"198.51.100.5"}
	if got := BuildCloudAttackPaths(unmatched, opts); hasCloudPathKind(got, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatal("unmatched host was guessed")
	}
}

func TestCloudAttackPathsIPAndClusterLinkageRules(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	ipInput := func(hostTags map[string]string, hostIPs ...string) CloudAttackPathInput {
		snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
		snapshot.Assets = []models.CloudAsset{
			{ID: "sg", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindSecurityGroup, Name: "sg", PublicExposed: true},
			{ID: "vm-ip", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindVMInstance, Name: "vm-ip", PublicIPs: []string{"203.0.113.42"},
				Labels: map[string]string{"security_group_ids": "sg"}},
		}
		return CloudAttackPathInput{
			WorkspaceID: "ws_1",
			Snapshots:   []models.CloudPostureSnapshot{snapshot},
			Hosts:       []CloudGraphHostInput{cloudGraphTestVulnHost(hostTags, hostIPs...)},
		}
	}
	linked := ipInput(map[string]string{"cloud.provider": "aws", "cloud.account_id": "123"}, "203.0.113.42")
	if got := BuildCloudAttackPaths(linked, opts); !hasCloudPathKind(got, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatal("unique IP with provider and account match did not link")
	}
	noAccount := ipInput(map[string]string{"cloud.provider": "aws"}, "203.0.113.42")
	if got := BuildCloudAttackPaths(noAccount, opts); hasCloudPathKind(got, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatal("IP linked without explicit provider and account tags")
	}
	shared := ipInput(map[string]string{"cloud.provider": "aws", "cloud.account_id": "123"}, "203.0.113.42")
	second := cloudGraphTestVulnHost(map[string]string{"cloud.provider": "aws", "cloud.account_id": "123"}, "203.0.113.42")
	second.Host.ID, second.Host.Hostname = "host_2", "web-2"
	shared.Hosts = append(shared.Hosts, second)
	if got := BuildCloudAttackPaths(shared, opts); hasCloudPathKind(got, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatal("ambiguous shared IP linked")
	}

	clusterSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	clusterSnap.Assets = []models.CloudAsset{{
		ID: "eks-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindK8sCluster, Name: "prod", ClusterName: "prod", PublicExposed: true,
	}}
	clusterHost := cloudGraphTestVulnHost(map[string]string{"k8s.cluster": "prod"})
	clusterInput := CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{clusterSnap},
		Hosts: []CloudGraphHostInput{clusterHost}, K8sClusterNames: []string{"prod"},
	}
	paths := BuildCloudAttackPaths(clusterInput, opts)
	path, ok := graphPathByKind(paths, models.AttackPathPublicCloudStorageExposure)
	if !ok {
		t.Fatalf("missing cluster exposure path: %+v", paths)
	}
	k8sNode, ok := graphNodeByKind(path, models.GraphNodeCloudK8s)
	if !ok {
		t.Fatal("missing cloud_k8s node")
	}
	if k8sNode.Metadata["workspace_k8s_cluster"] != true {
		t.Fatalf("workspace cluster metadata=%v", k8sNode.Metadata)
	}
	hostNode, ok := graphNodeByKind(path, models.GraphNodeHost)
	if !ok || !graphK8sPathHasEdge(path, k8sNode.ID, hostNode.ID, models.GraphEdgeMatchesHost) {
		t.Fatalf("cluster host linkage missing: nodes=%+v edges=%+v", path.Nodes, path.Edges)
	}
	if clusterHostNode, ok := graphK8sNodeByID(path, hostNode.ID); !ok || clusterHostNode.Metadata["matched_cloud_linkage"] != "cluster_name" {
		t.Fatalf("cluster linkage metadata=%v", hostNode.Metadata)
	}
}

func TestCloudAttackPathsHostIMDSEscalation(t *testing.T) {
	input, _ := cloudGraphTestCoreFixture()
	opts := GraphOptions{Now: graphTestNow()}
	paths := BuildCloudAttackPaths(input, opts)
	path, ok := graphPathByKind(paths, models.AttackPathHostIMDSToOverprivilegedIAM)
	if !ok {
		t.Fatalf("missing host_imds_to_overprivileged_cloud_iam path: %+v", paths)
	}
	vmNode, ok := graphNodeByKind(path, models.GraphNodeCloudVM)
	if !ok {
		t.Fatal("missing cloud_vm node")
	}
	iamNode, ok := graphNodeByKind(path, models.GraphNodeCloudIAM)
	if !ok {
		t.Fatal("missing cloud_iam node")
	}
	hostNode, ok := graphNodeByKind(path, models.GraphNodeHost)
	if !ok {
		t.Fatal("missing host node")
	}
	if !graphK8sPathHasEdge(path, vmNode.ID, hostNode.ID, models.GraphEdgeMatchesHost) ||
		!graphK8sPathHasEdge(path, hostNode.ID, iamNode.ID, models.GraphEdgeAssumesIdentity) {
		t.Fatalf("unexpected imds path edges: %+v", path.Edges)
	}
	if vmNode.Metadata["imds_v1"] != true || iamNode.Metadata["overprivileged"] != true {
		t.Fatalf("imds metadata=%v iam=%v", vmNode.Metadata, iamNode.Metadata)
	}
	if !strings.Contains(path.Summary, "IMDSv1") || !strings.Contains(path.Title, "cloud identity") {
		t.Fatalf("unexpected imds summary/title: %q / %q", path.Title, path.Summary)
	}
	if path.PriorityVersion != PriorityScoreVersion || path.PriorityScore <= 0 {
		t.Fatalf("priority missing: %+v", path)
	}

	// A host without compromise or without IMDS/broad identity produces no path.
	noHostRisk, _ := cloudGraphTestCoreFixture()
	noHostRisk.Hosts[0].Findings = nil
	noHostRisk.Hosts[0].Snapshot = graphTestSnapshot("snap-clean", nil, models.FirewallPosture{})
	if got := BuildCloudAttackPaths(noHostRisk, opts); hasCloudPathKind(got, models.AttackPathHostIMDSToOverprivilegedIAM) {
		t.Fatal("path generated for uncompromised host")
	}
	noIMDS, _ := cloudGraphTestCoreFixture()
	for i := range noIMDS.Snapshots[0].Assets {
		noIMDS.Snapshots[0].Assets[i].RiskFlags = nil
		noIMDS.Snapshots[0].Assets[i].Labels = nil
		if noIMDS.Snapshots[0].Assets[i].Kind == models.CloudAssetKindVMInstance {
			noIMDS.Snapshots[0].Assets[i].Labels = nil
		}
	}
	noIMDS.Snapshots[0].Findings = noIMDS.Snapshots[0].Findings[:1]
	if got := BuildCloudAttackPaths(noIMDS, opts); hasCloudPathKind(got, models.AttackPathHostIMDSToOverprivilegedIAM) {
		t.Fatal("path generated without IMDSv1 or broad service account")
	}

	// Public or wildcard KMS access is a valid impact target when IAM is absent.
	kmsSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	kmsSnap.Assets = []models.CloudAsset{
		{ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "vm-1", InstanceID: "i-0abc123",
			RiskFlags: []string{"imds_v1"}},
		{ID: "kms-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindKMSKey, Name: "wildcard-key", RiskFlags: []string{"wildcard_policy"}},
	}
	kmsHost := cloudGraphTestVulnHost(map[string]string{"cloud.instance_id": "i-0abc123"})
	kmsPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{kmsSnap},
		Hosts: []CloudGraphHostInput{kmsHost},
	}, opts)
	kmsPath, ok := graphPathByKind(kmsPaths, models.AttackPathHostIMDSToOverprivilegedIAM)
	if !ok {
		t.Fatalf("missing KMS target path: %+v", kmsPaths)
	}
	if _, ok := graphNodeByKind(kmsPath, models.GraphNodeCloudKMS); !ok || graphCountEdges(kmsPath, models.GraphEdgeProtectsKey) == 0 {
		t.Fatalf("KMS target missing: nodes=%+v edges=%+v", kmsPath.Nodes, kmsPath.Edges)
	}
}

func TestCloudAttackPathsPublicExposureCoverageAndDeterminism(t *testing.T) {
	now := graphTestNow()
	snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	snapshot.Coverage = models.CloudCollectorCoverage{
		Collector: "aws-cspm", Status: models.CloudCoveragePartial, Authoritative: false,
		Error: "kms unavailable", Domains: map[string]string{
			"s3": "observed", "kms": "unknown", "imds_eks": "unknown",
		},
		UnknownDomains: []string{"kms", "imds_eks"},
	}
	snapshot.Assets = []models.CloudAsset{
		{ID: "bucket-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindStorageBucket, Name: "public-bucket", PublicExposed: true},
		{ID: "kms-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindKMSKey, Name: "wildcard-key", RiskFlags: []string{"wildcard_policy"}},
		{ID: "eks-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindK8sCluster, Name: "prod-cluster", ClusterName: "prod-cluster",
			PublicExposed: true},
	}
	snapshot.Findings = []models.CloudFinding{
		{ID: "s3-finding", RuleID: "AWS-S3-001", Severity: models.SeverityCritical, Domain: "s3",
			ResourceID: "public-bucket", ResourceType: "aws_s3_bucket", Status: "open",
			Remediation: "block public access"},
		{ID: "kms-finding", RuleID: "AWS-KMS-002", Severity: models.SeverityHigh, Domain: "kms",
			ResourceID: "wildcard-key", ResourceType: "aws_kms_key", Status: "open",
			Evidence: map[string]any{"wildcard_statement_count": 1}},
		{ID: "eks-finding", RuleID: "AWS-EKS-001", Severity: models.SeverityCritical, Domain: "imds_eks",
			ResourceID: "prod-cluster", ResourceType: "aws_eks_cluster", Status: "open"},
	}
	input := CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{snapshot},
		Hosts:       []CloudGraphHostInput{cloudGraphTestVulnHost(nil)},
	}
	opts := GraphOptions{Now: now}
	paths := BuildCloudAttackPaths(input, opts)
	if len(paths) != 3 {
		t.Fatalf("paths len=%d, want 3: %+v", len(paths), paths)
	}
	byNodeKind := map[string]models.AttackPath{}
	for _, path := range paths {
		if path.Kind != models.AttackPathPublicCloudStorageExposure {
			t.Fatalf("unexpected kind %s", path.Kind)
		}
		if path.PriorityVersion != PriorityScoreVersion || path.PriorityScore <= 0 {
			t.Fatalf("priority missing: %+v", path)
		}
		if !strings.Contains(path.Summary, "coverage caveat") || !strings.Contains(path.Summary, "kms") {
			t.Fatalf("coverage caveat missing in summary: %q", path.Summary)
		}
		hasCaveatRemediation := false
		for _, text := range path.Remediation {
			if strings.Contains(text, "coverage caveat") {
				hasCaveatRemediation = true
			}
		}
		if !hasCaveatRemediation {
			t.Fatalf("coverage caveat missing in remediation: %v", path.Remediation)
		}
		internet, ok := graphK8sNodeByID(path, "internet")
		if !ok || internet.Metadata["exposure_scope"] == "" || internet.Metadata["coverage_caveat"] == "" ||
			internet.Metadata["coverage_complete"] != false {
			t.Fatalf("internet metadata=%v", internet.Metadata)
		}
		for _, node := range path.Nodes {
			switch node.Kind {
			case models.GraphNodeCloudStorage, models.GraphNodeCloudKMS, models.GraphNodeCloudK8s:
				byNodeKind[node.Kind] = path
				if node.Metadata["exposure_scope"] == "" || node.Metadata["coverage_caveat"] == "" {
					t.Fatalf("cloud node metadata=%v", node.Metadata)
				}
			}
		}
	}
	storagePath, ok := byNodeKind[models.GraphNodeCloudStorage]
	if !ok || graphCountEdges(storagePath, models.GraphEdgeExposesStorage) != 1 {
		t.Fatalf("storage path missing: %+v", storagePath)
	}
	kmsPath, ok := byNodeKind[models.GraphNodeCloudKMS]
	if !ok || graphCountEdges(kmsPath, models.GraphEdgeProtectsKey) != 1 {
		t.Fatalf("kms path missing: %+v", kmsPath)
	}
	k8sPath, ok := byNodeKind[models.GraphNodeCloudK8s]
	if !ok || graphCountEdges(k8sPath, models.GraphEdgeExposesCluster) != 1 {
		t.Fatalf("k8s path missing: %+v", k8sPath)
	}
	caveats := CloudCoverageCaveats([]models.CloudPostureSnapshot{snapshot})
	if len(caveats) == 0 || !strings.Contains(caveats[0], "kms") || !strings.Contains(caveats[0], "partial") {
		t.Fatalf("coverage caveats=%v", caveats)
	}
	complete := snapshot
	complete.Coverage = cloudGraphTestSnapshot(models.CloudProviderAWS, "123").Coverage
	if got := CloudCoverageCaveats([]models.CloudPostureSnapshot{complete}); len(got) != 0 {
		t.Fatalf("complete snapshot caveats=%v", got)
	}

	// Deterministic output regardless of slice ordering.
	reversed := input
	reversed.Snapshots = []models.CloudPostureSnapshot{snapshot}
	reversed.Snapshots[0].Assets = []models.CloudAsset{snapshot.Assets[2], snapshot.Assets[1], snapshot.Assets[0]}
	reversed.Snapshots[0].Findings = []models.CloudFinding{snapshot.Findings[2], snapshot.Findings[1], snapshot.Findings[0]}
	firstJSON, err := json.Marshal(paths)
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := json.Marshal(BuildCloudAttackPaths(reversed, opts))
	if err != nil {
		t.Fatal(err)
	}
	if string(firstJSON) != string(secondJSON) {
		t.Fatalf("non-deterministic output:\n%s\n%s", firstJSON, secondJSON)
	}

	// Cancellation returns no paths.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := BuildCloudAttackPaths(input, GraphOptions{Context: ctx, Now: now}); len(got) != 0 {
		t.Fatalf("canceled context returned %d paths", len(got))
	}

	// Hard bound of 500 paths.
	bounded := CloudAttackPathInput{WorkspaceID: "ws_1"}
	for i := range 505 {
		snap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
		snap.ID = fmt.Sprintf("cps_%03d", i)
		snap.Assets = []models.CloudAsset{{
			ID: fmt.Sprintf("bucket-%03d", i), Provider: models.CloudProviderAWS, AccountID: "123",
			Region: "us-east-1", Kind: models.CloudAssetKindStorageBucket, Name: fmt.Sprintf("bucket-%03d", i),
			PublicExposed: true,
		}}
		bounded.Snapshots = append(bounded.Snapshots, snap)
	}
	boundedPaths := BuildCloudAttackPaths(bounded, opts)
	if len(boundedPaths) > 500 || len(boundedPaths) == 0 {
		t.Fatalf("bounded paths=%d, want 1..500", len(boundedPaths))
	}
}

func hasCloudPathKind(paths []models.AttackPath, kind string) bool {
	_, ok := graphPathByKind(paths, kind)
	return ok
}

func TestCloudAttackPathsJSONNumberEvidence(t *testing.T) {
	role := models.CloudAsset{
		ID: "role-json", Provider: models.CloudProviderAWS, AccountID: "123",
		Kind: models.CloudAssetKindIAMRole, Name: "service-role",
	}
	roleFinding := models.CloudFinding{
		ID: "role-json-finding", RuleID: "AWS-IAM-900", ResourceID: "role-json",
		ResourceType: "aws_iam_role", Domain: "iam", Status: "open",
		Evidence: map[string]any{"wildcard_statement_count": json.Number("1")},
	}
	if !cloudIAMAssetOverprivileged(role, []models.CloudFinding{roleFinding}) {
		t.Fatal("json.Number wildcard_statement_count did not mark IAM role overprivileged")
	}
	zeroFinding := roleFinding
	zeroFinding.Evidence = map[string]any{"wildcard_statement_count": json.Number("0")}
	if cloudIAMAssetOverprivileged(role, []models.CloudFinding{zeroFinding}) {
		t.Fatal("zero json.Number wildcard_statement_count marked IAM role overprivileged")
	}

	snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	snapshot.Assets = []models.CloudAsset{{
		ID: "kms-json", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindKMSKey, Name: "ops-key",
	}}
	snapshot.Findings = []models.CloudFinding{{
		ID: "kms-json-finding", RuleID: "AWS-KMS-900", Severity: models.SeverityHigh,
		Domain: "kms", ResourceID: "kms-json", ResourceType: "aws_kms_key", Status: "open",
		Evidence: map[string]any{"wildcard_statement_count": json.Number("2")},
	}}
	paths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{snapshot},
	}, GraphOptions{Now: graphTestNow()})
	path, ok := graphPathByKind(paths, models.AttackPathPublicCloudStorageExposure)
	if !ok {
		t.Fatalf("json.Number KMS finding did not produce path: %+v", paths)
	}
	if _, ok := graphNodeByKind(path, models.GraphNodeCloudKMS); !ok {
		t.Fatal("missing cloud_kms node")
	}
}

func TestCloudAttackPathsNoAccountWideSecurityGroupBroadcast(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	snapshot.Assets = []models.CloudAsset{
		{ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true},
		{ID: "vm-private", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "private-vm", InstanceID: "i-private",
			PrivateIPs: []string{"10.0.0.5"}},
		{ID: "vm-mismatch", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "mismatch-vm", InstanceID: "i-mismatch",
			PrivateIPs: []string{"10.0.0.6"}, PublicExposed: true,
			Labels: map[string]string{"security_group_ids": "sg-other"}},
	}
	input := CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{snapshot},
	}
	for _, instance := range []struct{ hostID, instanceID string }{
		{"host_private", "i-private"},
		{"host_mismatch", "i-mismatch"},
	} {
		host := cloudGraphTestVulnHost(map[string]string{
			"cloud.provider":    models.CloudProviderAWS,
			"cloud.account_id":  "123",
			"cloud.instance_id": instance.instanceID,
		})
		host.Host.ID = instance.hostID
		host.Host.Hostname = instance.hostID
		input.Hosts = []CloudGraphHostInput{host}
		if got := BuildCloudAttackPaths(input, opts); hasCloudPathKind(got, models.AttackPathPublicCloudNetworkToVulnHost) {
			t.Fatalf("open SG linked to unrelated target for %s: %+v", instance.instanceID, got)
		}
	}

	lbSnapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	lbSnapshot.Assets = []models.CloudAsset{
		{ID: "lb-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindLoadBalancer, Name: "front-lb", PublicExposed: true,
			Labels: map[string]string{"target_instance_id": "i-backend"}},
		{ID: "vm-backend", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "backend", InstanceID: "i-backend",
			PrivateIPs: []string{"10.0.1.7"}},
	}
	backendHost := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":    models.CloudProviderAWS,
		"cloud.account_id":  "123",
		"cloud.instance_id": "i-backend",
	})
	lbInput := CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{lbSnapshot},
		Hosts: []CloudGraphHostInput{backendHost},
	}
	lbPaths := BuildCloudAttackPaths(lbInput, opts)
	lbPath, ok := graphPathByKind(lbPaths, models.AttackPathPublicCloudNetworkToVulnHost)
	if !ok {
		t.Fatalf("explicit load balancer to VM association did not link: %+v", lbPaths)
	}
	if _, ok := graphNodeByKind(lbPath, models.GraphNodeCloudLB); !ok {
		t.Fatalf("missing cloud_lb node: %+v", lbPath.Nodes)
	}
	if _, ok := graphNodeByKind(lbPath, models.GraphNodeCloudVM); !ok {
		t.Fatalf("missing cloud_vm node: %+v", lbPath.Nodes)
	}
}

func TestCloudAttackPathsNoAccountWideIAMFallback(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	build := func(vmLabels map[string]string) []models.AttackPath {
		snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
		snapshot.Assets = []models.CloudAsset{
			{ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindVMInstance, Name: "vm-1", InstanceID: "i-vm-1",
				RiskFlags: []string{"imds_v1"}, Labels: vmLabels},
			{ID: "role-admin", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindIAMRole, Name: "AdminRole",
				ARNOrURI:  "arn:aws:iam::123:role/AdminRole",
				RiskFlags: []string{"overprivileged", "wildcard_policy"}},
		}
		snapshot.Findings = []models.CloudFinding{{
			ID: "imds-finding", RuleID: "AWS-IMDS-001", Severity: models.SeverityHigh,
			Domain: "imds_eks", ResourceID: "i-vm-1", ResourceType: "aws_ec2_instance",
			Evidence: map[string]any{"instance_id": "i-vm-1"}, Status: "open",
		}}
		host := cloudGraphTestVulnHost(map[string]string{
			"cloud.provider":    models.CloudProviderAWS,
			"cloud.account_id":  "123",
			"cloud.instance_id": "i-vm-1",
		})
		return BuildCloudAttackPaths(CloudAttackPathInput{
			WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{snapshot},
			Hosts: []CloudGraphHostInput{host},
		}, opts)
	}
	for _, labels := range []map[string]string{
		nil,
		{"role_arn": "arn:aws:iam::123:role/ReadOnly"},
		{"iam_role": "ReadOnlyRole"},
	} {
		paths := build(labels)
		if hasCloudPathKind(paths, models.AttackPathHostIMDSToOverprivilegedIAM) {
			t.Fatalf("fabricated IAM linkage for labels %v: %+v", labels, paths)
		}
	}

	snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	snapshot.Assets = []models.CloudAsset{
		{ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "vm-1", InstanceID: "i-vm-1",
			RiskFlags: []string{"imds_v1"},
			Labels: map[string]string{
				"role_arn":         "arn:aws:iam::123:role/SharedRoleA",
				"instance_profile": "arn:aws:iam::123:role/SharedRoleB",
			}},
		{ID: "role-a", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindIAMRole, Name: "Shared",
			ARNOrURI:  "arn:aws:iam::123:role/SharedRoleA",
			RiskFlags: []string{"overprivileged", "wildcard_policy"}},
		{ID: "role-b", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindIAMRole, Name: "Shared",
			ARNOrURI:  "arn:aws:iam::123:role/SharedRoleB",
			RiskFlags: []string{"overprivileged", "wildcard_policy"}},
	}
	host := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":    models.CloudProviderAWS,
		"cloud.account_id":  "123",
		"cloud.instance_id": "i-vm-1",
	})
	paths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{snapshot},
		Hosts: []CloudGraphHostInput{host},
	}, opts)
	count := 0
	for _, path := range paths {
		if path.Kind != models.AttackPathHostIMDSToOverprivilegedIAM {
			continue
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeCloudIAM); !ok {
			t.Fatalf("missing IAM node: %+v", path.Nodes)
		}
		count++
	}
	if count != 2 {
		t.Fatalf("explicit IAM paths=%d, want 2 with distinct dedupe keys: %+v", count, paths)
	}
}

func TestCloudAttackPathsCrossCloudClusterNoLink(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	clusterSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	clusterSnap.Assets = []models.CloudAsset{{
		ID: "eks-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindK8sCluster, Name: "prod", ClusterName: "prod", PublicExposed: true,
	}}
	for _, tags := range []map[string]string{
		{"cloud.provider": models.CloudProviderGCP, "k8s.cluster": "prod"},
		{"gke.cluster": "prod"},
	} {
		host := cloudGraphTestVulnHost(tags)
		paths := BuildCloudAttackPaths(CloudAttackPathInput{
			WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{clusterSnap},
			Hosts: []CloudGraphHostInput{host},
		}, opts)
		path, ok := graphPathByKind(paths, models.AttackPathPublicCloudStorageExposure)
		if !ok {
			t.Fatalf("missing cluster exposure path for tags %v: %+v", tags, paths)
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeHost); ok {
			t.Fatalf("cross-cloud cluster linked host for tags %v: %+v", tags, path)
		}
		if graphCountEdges(path, models.GraphEdgeMatchesHost) != 0 {
			t.Fatalf("cross-cloud cluster has matches_host edge for tags %v: %+v", tags, path.Edges)
		}
	}

	gcpSnap := cloudGraphTestSnapshot(models.CloudProviderGCP, "proj-1")
	gcpSnap.ID = "cps_gcp"
	gcpSnap.Assets = []models.CloudAsset{{
		ID: "gke-1", Provider: models.CloudProviderGCP, AccountID: "proj-1", Region: "us-east1",
		Kind: models.CloudAssetKindK8sCluster, Name: "prod", ClusterName: "prod", PublicExposed: true,
	}}
	ambiguousHost := cloudGraphTestVulnHost(map[string]string{"k8s.cluster": "prod"})
	ambiguousPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{clusterSnap, gcpSnap},
		Hosts: []CloudGraphHostInput{ambiguousHost},
	}, opts)
	for _, path := range ambiguousPaths {
		if path.Kind == models.AttackPathPublicCloudStorageExposure {
			if _, ok := graphNodeByKind(path, models.GraphNodeHost); ok {
				t.Fatalf("ambiguous cluster ownership linked host: %+v", path)
			}
		}
	}

	awsHost := cloudGraphTestVulnHost(map[string]string{"cloud.provider": models.CloudProviderAWS, "k8s.cluster": "prod"})
	awsPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{clusterSnap, gcpSnap},
		Hosts: []CloudGraphHostInput{awsHost},
	}, opts)
	matched := 0
	for _, path := range awsPaths {
		if path.Kind != models.AttackPathPublicCloudStorageExposure {
			continue
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeHost); ok {
			matched++
			if !strings.Contains(path.Title, "aws/123") {
				t.Fatalf("provider tag linked wrong cluster: %q", path.Title)
			}
		}
	}
	if matched != 1 {
		t.Fatalf("provider-scoped cluster matches=%d, want 1: %+v", matched, awsPaths)
	}
}

func TestCloudAttackPathsRiskEvaluationFixes(t *testing.T) {
	exposedEntry := &cloudHostEntry{
		id: "host_exp", hostname: "host_exp",
		input: CloudGraphHostInput{
			Host: graphTestHost("host_exp", "host_exp", nil),
			Snapshot: graphTestSnapshot("snap_exp", nil, models.FirewallPosture{
				Active: true, DefaultInbound: "deny",
			}),
			Findings: []models.Finding{
				graphTestFinding("exp-finding", RuleExposurePublicPort, models.CategoryExposure, models.SeverityHigh, "nginx", 443),
			},
		},
	}
	exposedRisk := evaluateCloudHostRisk(exposedEntry, GraphOptions{})
	if !exposedRisk.exposedListener || !exposedRisk.path1Eligible {
		t.Fatalf("exposure finding was overwritten: %+v", exposedRisk)
	}

	allowSnap := graphTestSnapshot("snap_allow", []models.ListeningSocket{
		{Protocol: "tcp", Port: 22, Public: true},
	}, models.FirewallPosture{
		Active: true, DefaultInbound: "deny",
		Rules: []models.FirewallRule{{Action: "allow", Direction: "inbound", Protocol: "tcp", Port: "22", From: "0.0.0.0/0"}},
	})
	if ports := cloudHostExposedSensitivePorts(allowSnap); len(ports) != 1 || ports[0] != 22 {
		t.Fatalf("explicit allow on default deny ports=%v, want [22]", ports)
	}
	denySnap := graphTestSnapshot("snap_deny", []models.ListeningSocket{
		{Protocol: "tcp", Port: 22, BindAddress: "203.0.113.5", Public: true},
	}, models.FirewallPosture{
		Active: true, DefaultInbound: "allow",
		Rules: []models.FirewallRule{{Action: "deny", Direction: "inbound", Protocol: "tcp", Port: "22", From: "0.0.0.0/0"}},
	})
	if ports := cloudHostExposedSensitivePorts(denySnap); len(ports) != 0 {
		t.Fatalf("explicit deny on default allow ports=%v, want none", ports)
	}

	dockerEntry := &cloudHostEntry{
		id: "host_docker", hostname: "host_docker",
		input: CloudGraphHostInput{
			Host: graphTestHost("host_docker", "host_docker", nil),
			Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
				Docker: models.DockerPosture{Containers: []models.DockerContainer{{ID: "c1", Name: "agent", DockerSock: true}}},
			}},
		},
	}
	dockerRisk := evaluateCloudHostRisk(dockerEntry, GraphOptions{})
	if !dockerRisk.privileged || !dockerRisk.rootPrivileged {
		t.Fatalf("docker socket container not privileged: %+v", dockerRisk)
	}

	lowFinding := graphTestFinding("low-cve", RuleCVEPackage, models.CategoryCVE, models.SeverityLow, "pkg", 0)
	lowFinding.CVEIDs = []string{"CVE-2026-9999"}
	lowEntry := &cloudHostEntry{
		id: "host_low", hostname: "host_low",
		input: CloudGraphHostInput{
			Host:     graphTestHost("host_low", "host_low", nil),
			Snapshot: graphTestSnapshot("snap_low", nil, models.FirewallPosture{}),
			Findings: []models.Finding{lowFinding},
		},
	}
	lowRisk := evaluateCloudHostRisk(lowEntry, GraphOptions{})
	if len(lowRisk.vulnFindings) != 0 || lowRisk.path1Eligible || lowRisk.compromised {
		t.Fatalf("low unexposed CVE manufactured risk: %+v", lowRisk)
	}

	highFinding := graphTestFinding("high-cve", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "pkg", 0)
	highFinding.CVEIDs = []string{"CVE-2026-8888"}
	highEntry := &cloudHostEntry{
		id: "host_high", hostname: "host_high",
		input: CloudGraphHostInput{
			Host:     graphTestHost("host_high", "host_high", nil),
			Snapshot: graphTestSnapshot("snap_high", nil, models.FirewallPosture{}),
			Findings: []models.Finding{highFinding},
		},
	}
	highRisk := evaluateCloudHostRisk(highEntry, GraphOptions{})
	if len(highRisk.vulnFindings) == 0 || !highRisk.path1Eligible {
		t.Fatalf("high severity CVE dropped: %+v", highRisk)
	}
}

func TestCloudAttackPathsBoundsAndAssetIPAmbiguity(t *testing.T) {
	hosts := make([]CloudGraphHostInput, 0, maxCloudGraphHosts+2)
	for i := 0; i < maxCloudGraphHosts+2; i++ {
		host := graphTestHost(fmt.Sprintf("host-%05d", i), fmt.Sprintf("host-%05d", i), nil)
		hosts = append(hosts, CloudGraphHostInput{Host: host})
	}
	idx := newCloudHostIndex(CloudAttackPathInput{WorkspaceID: "ws_1", Hosts: hosts}, nil, GraphOptions{})
	if len(idx.entries) != maxCloudGraphHosts {
		t.Fatalf("host index entries=%d, want %d", len(idx.entries), maxCloudGraphHosts)
	}

	clusterSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	clusterSnap.Assets = []models.CloudAsset{{
		ID: "eks-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindK8sCluster, Name: "prod", ClusterName: "prod", PublicExposed: true,
	}}
	clusterHosts := make([]CloudGraphHostInput, 0, 200)
	for i := 0; i < 200; i++ {
		clusterHost := graphTestHost(fmt.Sprintf("cluster-host-%03d", i), fmt.Sprintf("cluster-host-%03d", i),
			map[string]string{"k8s.cluster": "prod"})
		clusterHosts = append(clusterHosts, CloudGraphHostInput{Host: clusterHost})
	}
	paths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{clusterSnap},
		Hosts: clusterHosts,
	}, GraphOptions{Now: graphTestNow()})
	clusterPath, ok := graphPathByKind(paths, models.AttackPathPublicCloudStorageExposure)
	if !ok {
		t.Fatalf("missing cluster exposure path: %+v", paths)
	}
	if len(clusterPath.Nodes) > maxCloudPathNodes || len(clusterPath.Edges) > maxCloudPathEdges {
		t.Fatalf("cluster path not capped: nodes=%d edges=%d", len(clusterPath.Nodes), len(clusterPath.Edges))
	}

	ipSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	ipSnap.Assets = []models.CloudAsset{
		{ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true},
		{ID: "vm-a", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "vm-a", PrivateIPs: []string{"10.9.0.5"},
			Labels: map[string]string{"security_group_ids": "sg-open"}},
		{ID: "vm-b", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "vm-b", PrivateIPs: []string{"10.9.0.5"},
			Labels: map[string]string{"security_group_ids": "sg-open"}},
	}
	ipHost := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":   models.CloudProviderAWS,
		"cloud.account_id": "123",
	})
	ipHost.Host.IPs = []string{"10.9.0.5"}
	ipPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{ipSnap},
		Hosts: []CloudGraphHostInput{ipHost},
	}, GraphOptions{Now: graphTestNow()})
	if hasCloudPathKind(ipPaths, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("ambiguous asset private IP still linked: %+v", ipPaths)
	}

	dedupeSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	dedupeSnap.Assets = []models.CloudAsset{{
		ID: "vm-dedupe", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindVMInstance, Name: "vm", InstanceID: "i-dedupe",
		PublicIPs: []string{"203.0.113.7"}, PrivateIPs: []string{"10.9.0.7"}, ClusterName: "prod",
	}}
	dedupeHost := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":    models.CloudProviderAWS,
		"cloud.account_id":  "123",
		"cloud.instance_id": "i-dedupe",
	})
	dedupeView := newCloudSnapshotView(dedupeSnap)
	dedupeIdx := newCloudHostIndex(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{dedupeSnap},
		Hosts: []CloudGraphHostInput{dedupeHost},
	}, []cloudSnapshotView{dedupeView}, GraphOptions{})
	matches := matchCloudAssetToHosts(dedupeSnap.Assets[0], dedupeIdx, &dedupeView)
	if len(matches) != 1 || matches[0].linkage != "instance_id" {
		t.Fatalf("dedupe precedence matches=%+v, want instance_id", matches)
	}
}

func TestCloudAttackPathsDisplayNameAndFindingBleed(t *testing.T) {
	kms := models.CloudAsset{
		ID: "kms-1", Kind: models.CloudAssetKindKMSKey, Name: "wildcard-backup-key",
		ARNOrURI: "arn:aws:kms:us-east-1:123:key/wildcard", Labels: map[string]string{"description": "wildcard"},
	}
	if cloudKMSAssetWildcard(kms, nil) {
		t.Fatal("KMS display name or arbitrary label triggered wildcard")
	}
	iam := models.CloudAsset{
		ID: "role-1", Kind: models.CloudAssetKindIAMRole, Name: "admin-helper",
		ARNOrURI: "arn:aws:iam::123:role/admin-helper",
	}
	if cloudIAMAssetOverprivileged(iam, nil) {
		t.Fatal("IAM display name triggered overprivileged")
	}
	if cloudBroadIdentityValue("arn:aws:iam::123:role/admin-reader") {
		t.Fatal("admin substring triggered broad identity")
	}
	for _, value := range []string{"AdministratorAccess", "roles/owner", "owner", "*"} {
		if !cloudBroadIdentityValue(value) {
			t.Fatalf("structured policy value %q not broad", value)
		}
	}
	bucket := models.CloudAsset{
		ID: "bucket-note", Kind: models.CloudAssetKindStorageBucket, Name: "notes",
		Labels: map[string]string{"note": "0.0.0.0/0"},
	}
	if cloudPublicAssetFlags(bucket) || cloudStorageAssetPublic(bucket, nil) {
		t.Fatal("arbitrary label CIDR value marked asset public")
	}

	snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	snapshot.Assets = []models.CloudAsset{
		{ID: "bucket-1", Provider: models.CloudProviderAWS, AccountID: "123", Kind: models.CloudAssetKindStorageBucket, Name: "default"},
		{ID: "sg-1", Provider: models.CloudProviderAWS, AccountID: "123", Kind: models.CloudAssetKindSecurityGroup, Name: "default"},
		{ID: "eks-1", Provider: models.CloudProviderAWS, AccountID: "123", Kind: models.CloudAssetKindK8sCluster, Name: "default", ClusterName: "default"},
	}
	snapshot.Findings = []models.CloudFinding{{
		ID: "bucket-default-finding", RuleID: "AWS-S3-001", Severity: models.SeverityCritical,
		Domain: "s3", ResourceID: "default", ResourceType: "aws_s3_bucket", Status: "open",
		Evidence: map[string]any{"bucket_name": "default"},
	}}
	view := newCloudSnapshotView(snapshot)
	byID := make(map[string]models.CloudAsset)
	for _, asset := range view.assets {
		byID[asset.ID] = asset
	}
	bucketMatches := findingsForAsset(byID["bucket-1"], &view)
	if len(bucketMatches) != 1 || bucketMatches[0].ID != "bucket-default-finding" {
		t.Fatalf("bucket findings=%+v, want bucket finding", bucketMatches)
	}
	if got := findingsForAsset(byID["sg-1"], &view); len(got) != 0 {
		t.Fatalf("bucket finding bled into security group: %+v", got)
	}
	if got := findingsForAsset(byID["eks-1"], &view); len(got) != 0 {
		t.Fatalf("bucket finding bled into EKS cluster: %+v", got)
	}
}

func TestCloudAttackPathsCoverageScrubAndDedupe(t *testing.T) {
	snapshot := cloudGraphTestSnapshot(models.CloudProviderAWS, "AKIAIOSFODNN7EXAMPLE")
	snapshot.Coverage = models.CloudCollectorCoverage{
		Collector: "aws-cspm", Status: models.CloudCoveragePartial,
		Error:          "collector token=ghp_abcdefghijklmnopqrstuvwx",
		UnknownDomains: []string{"iam", "ghp_zyxwvutsrqponmlkjihgfedcba"},
	}
	caveat := cloudCoverageCaveatFor(snapshot)
	if strings.Contains(caveat, "ghp_abcdefghijklmnopqrstuvwx") ||
		strings.Contains(caveat, "ghp_zyxwvutsrqponmlkjihgfedcba") ||
		strings.Contains(caveat, "AKIAIOSFODNN7EXAMPLE") ||
		!strings.Contains(caveat, "[REDACTED]") {
		t.Fatalf("coverage caveat not scrubbed: %q", caveat)
	}
	caveats := CloudCoverageCaveats([]models.CloudPostureSnapshot{snapshot})
	if len(caveats) != 1 || strings.Contains(caveats[0], "ghp_") || strings.Contains(caveats[0], "AKIA") {
		t.Fatalf("coverage caveats not scrubbed: %v", caveats)
	}

	parts := newGraphPathParts()
	cloudAddCloudFinding(parts, models.CloudFinding{ID: "finding-id", FindingFingerprint: "finding-fp"})
	if _, ok := parts.findings["finding-id"]; !ok {
		t.Fatal("missing cloud finding ID")
	}
	if _, ok := parts.findings["finding-fp"]; ok {
		t.Fatal("fingerprint added despite finding ID")
	}
	partsNoID := newGraphPathParts()
	cloudAddCloudFinding(partsNoID, models.CloudFinding{FindingFingerprint: "only-fp"})
	if _, ok := partsNoID.findings["only-fp"]; !ok {
		t.Fatal("missing fingerprint fallback without finding ID")
	}
}

func TestCloudAttackPathsCrossAccountDedupeAndPhaseStarvation(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	var snapshots []models.CloudPostureSnapshot
	for _, account := range []string{"111", "222"} {
		snap := cloudGraphTestSnapshot(models.CloudProviderAWS, account)
		snap.ID = "cps_lb_" + account
		snap.Assets = []models.CloudAsset{{
			ID: "lb-1", Provider: models.CloudProviderAWS, AccountID: account, Region: "us-east-1",
			Kind: models.CloudAssetKindLoadBalancer, Name: "shared-lb", PublicExposed: true,
			InstanceID: "i-shared",
		}}
		snapshots = append(snapshots, snap)
	}
	host := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":    models.CloudProviderAWS,
		"cloud.instance_id": "i-shared",
	})
	accountPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: snapshots, Hosts: []CloudGraphHostInput{host},
	}, opts)
	networkPaths := 0
	for _, path := range accountPaths {
		if path.Kind == models.AttackPathPublicCloudNetworkToVulnHost {
			networkPaths++
		}
	}
	if networkPaths != 2 {
		t.Fatalf("cross-account network paths=%d, want 2: %+v", networkPaths, accountPaths)
	}

	bucketSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "aaa")
	bucketSnap.ID = "cps_buckets"
	assets := make([]models.CloudAsset, 0, maxCloudGraphAssets)
	for i := 0; i < maxCloudGraphAssets; i++ {
		assets = append(assets, models.CloudAsset{
			ID: fmt.Sprintf("bucket-%03d", i), Provider: models.CloudProviderAWS, AccountID: "aaa",
			Region: "us-east-1", Kind: models.CloudAssetKindStorageBucket,
			Name: fmt.Sprintf("bucket-%03d", i), PublicExposed: true,
		})
	}
	bucketSnap.Assets = assets

	chainSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "bbb")
	chainSnap.ID = "cps_chain"
	chainSnap.Assets = []models.CloudAsset{
		{ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "bbb", Region: "us-east-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true},
		{ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "bbb", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "web-1", InstanceID: "i-chain",
			RiskFlags: []string{"imds_v1"},
			Labels: map[string]string{
				"security_group_ids": "sg-open",
				"role_arn":           "arn:aws:iam::bbb:role/ChainAdmin",
			}},
		{ID: "role-1", Provider: models.CloudProviderAWS, AccountID: "bbb", Region: "us-east-1",
			Kind: models.CloudAssetKindIAMRole, Name: "ChainAdmin",
			ARNOrURI:  "arn:aws:iam::bbb:role/ChainAdmin",
			RiskFlags: []string{"overprivileged", "wildcard_policy"}},
	}
	chainSnap.Findings = []models.CloudFinding{{
		ID: "chain-imds", RuleID: "AWS-IMDS-001", Severity: models.SeverityHigh,
		Domain: "imds_eks", ResourceID: "i-chain", ResourceType: "aws_ec2_instance",
		Evidence: map[string]any{"instance_id": "i-chain"}, Status: "open",
	}}
	chainHost := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":    models.CloudProviderAWS,
		"cloud.account_id":  "bbb",
		"cloud.instance_id": "i-chain",
	})
	phasePaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{bucketSnap, chainSnap},
		Hosts:       []CloudGraphHostInput{chainHost},
	}, opts)
	if !hasCloudPathKind(phasePaths, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("bucket paths starved network path: len=%d", len(phasePaths))
	}
	if !hasCloudPathKind(phasePaths, models.AttackPathHostIMDSToOverprivilegedIAM) {
		t.Fatalf("bucket paths starved IMDS path: len=%d", len(phasePaths))
	}
	if len(phasePaths) > maxCloudGraphPaths {
		t.Fatalf("phase paths=%d, want <= %d", len(phasePaths), maxCloudGraphPaths)
	}
}

func cloudTestPathsHaveEdge(paths []models.AttackPath, from, to string) bool {
	for _, path := range paths {
		for _, edge := range path.Edges {
			if edge.From == from && edge.To == to {
				return true
			}
		}
	}
	return false
}

func TestCloudAttackPathsTruncationAndHostAmbiguity(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	hostTags := map[string]string{
		"cloud.provider":   models.CloudProviderAWS,
		"cloud.account_id": "123",
	}

	assets := make([]models.CloudAsset, 0, maxCloudGraphAssets+1)
	for i := 0; i <= maxCloudGraphAssets; i++ {
		asset := models.CloudAsset{
			ID: fmt.Sprintf("vm-%05d", i), Provider: models.CloudProviderAWS, AccountID: "123",
			Region: "us-east-1", Kind: models.CloudAssetKindVMInstance,
			Name: fmt.Sprintf("vm-%05d", i),
		}
		if i == 0 || i == maxCloudGraphAssets {
			asset.PrivateIPs = []string{"10.0.1.50"}
			if i == 0 {
				asset.PublicExposed = true
			}
		}
		assets = append(assets, asset)
	}
	assetSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	assetSnap.Assets = assets
	assetHost := cloudGraphTestVulnHost(hostTags, "10.0.1.50")
	assetPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{assetSnap},
		Hosts: []CloudGraphHostInput{assetHost},
	}, opts)
	if hasCloudPathKind(assetPaths, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("truncated asset duplicate IP fabricated path: %+v", assetPaths)
	}

	hostInputs := make([]CloudGraphHostInput, 0, maxCloudGraphHosts+1)
	firstHost := cloudGraphTestVulnHost(hostTags, "10.0.1.51")
	firstHost.Host.ID = "host-00000"
	firstHost.Host.Hostname = "host-00000"
	hostInputs = append(hostInputs, firstHost)
	for i := 1; i < maxCloudGraphHosts; i++ {
		id := fmt.Sprintf("host-%05d", i)
		hostInputs = append(hostInputs, CloudGraphHostInput{Host: graphTestHost(id, id, nil)})
	}
	lastHost := graphTestHost("host-05000", "host-05000", hostTags)
	lastHost.IPs = []string{"10.0.1.51"}
	hostInputs = append(hostInputs, CloudGraphHostInput{Host: lastHost})
	hostSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	hostSnap.Assets = []models.CloudAsset{{
		ID: "vm-ip", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindVMInstance, Name: "vm-ip", PublicExposed: true,
		PrivateIPs: []string{"10.0.1.51"},
	}}
	hostPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{hostSnap},
		Hosts: hostInputs,
	}, opts)
	if hasCloudPathKind(hostPaths, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("truncated host duplicate IP fabricated path: %+v", hostPaths)
	}

	filterSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	filterSnap.Assets = []models.CloudAsset{{
		ID: "vm-ip", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindVMInstance, Name: "vm-ip", PublicExposed: true,
		PrivateIPs: []string{"10.0.1.10"},
	}}
	filterHost := cloudGraphTestVulnHost(hostTags, "10.0.1.10")
	filterHost.Host.ID = "hst_a"
	filterHost.Host.Hostname = "hst_a"
	otherHost := graphTestHost("hst_b", "hst_b", hostTags)
	otherHost.IPs = []string{"10.0.1.10"}
	sameOnly := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{filterSnap},
		Hosts:                []CloudGraphHostInput{filterHost},
		AllHostsForAmbiguity: []models.Host{filterHost.Host},
	}, opts)
	if !hasCloudPathKind(sameOnly, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("deduped host marked its own IP ambiguous: %+v", sameOnly)
	}
	withOther := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{filterSnap},
		Hosts:                []CloudGraphHostInput{filterHost},
		AllHostsForAmbiguity: []models.Host{filterHost.Host, otherHost},
	}, opts)
	if hasCloudPathKind(withOther, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("all-hosts ambiguity ignored: %+v", withOther)
	}
}

func TestCloudAttackPathsCrossCloudAccountAndProviderClusterTags(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	awsSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	awsSnap.Assets = []models.CloudAsset{{
		ID: "eks-aws", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindK8sCluster, Name: "prod", ClusterName: "prod", PublicExposed: true,
	}}
	gcpSnap := cloudGraphTestSnapshot(models.CloudProviderGCP, "proj-1")
	gcpSnap.ID = "cps_gcp"
	gcpSnap.Assets = []models.CloudAsset{{
		ID: "gke-gcp", Provider: models.CloudProviderGCP, AccountID: "proj-1", Region: "us-east1",
		Kind: models.CloudAssetKindK8sCluster, Name: "prod", ClusterName: "prod", PublicExposed: true,
	}}

	gcpAccountHost := cloudGraphTestVulnHost(map[string]string{
		"gcp.project_id": "proj-1",
		"k8s.cluster":    "prod",
	})
	gcpAccountPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{awsSnap},
		Hosts: []CloudGraphHostInput{gcpAccountHost},
	}, opts)
	for _, path := range gcpAccountPaths {
		if path.Kind != models.AttackPathPublicCloudStorageExposure {
			continue
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeHost); ok ||
			graphCountEdges(path, models.GraphEdgeMatchesHost) != 0 {
			t.Fatalf("cross-cloud account tag linked AWS cluster: %+v", path)
		}
	}

	vmSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	vmSnap.Assets = []models.CloudAsset{{
		ID: "vm-cross", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
		Kind: models.CloudAssetKindVMInstance, Name: "vm-cross", InstanceID: "i-cross", PublicExposed: true,
	}}
	vmHost := cloudGraphTestVulnHost(map[string]string{
		"gcp.project_id":    "proj-1",
		"cloud.instance_id": "i-cross",
	})
	vmPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{vmSnap},
		Hosts: []CloudGraphHostInput{vmHost},
	}, opts)
	if hasCloudPathKind(vmPaths, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("cross-cloud account tag linked AWS VM: %+v", vmPaths)
	}

	eksHost := cloudGraphTestVulnHost(map[string]string{"eks.cluster": "prod"})
	eksPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{awsSnap, gcpSnap},
		Hosts: []CloudGraphHostInput{eksHost},
	}, opts)
	matched := 0
	for _, path := range eksPaths {
		if path.Kind != models.AttackPathPublicCloudStorageExposure {
			continue
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeHost); ok {
			matched++
			if !strings.Contains(path.Title, "aws/123") {
				t.Fatalf("eks cluster tag linked wrong cluster: %q", path.Title)
			}
		}
	}
	if matched != 1 {
		t.Fatalf("eks provider cluster matches=%d, want 1: %+v", matched, eksPaths)
	}

	genericHost := cloudGraphTestVulnHost(map[string]string{"k8s.cluster": "prod"})
	genericPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{awsSnap, gcpSnap},
		Hosts: []CloudGraphHostInput{genericHost},
	}, opts)
	for _, path := range genericPaths {
		if path.Kind == models.AttackPathPublicCloudStorageExposure {
			if _, ok := graphNodeByKind(path, models.GraphNodeHost); ok {
				t.Fatalf("generic cluster tag linked ambiguous cluster: %+v", path)
			}
		}
	}
}

func TestCloudAttackPathsUnrelatedSecurityGroupNeverAttachesPublicVM(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	snap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	snap.Assets = []models.CloudAsset{
		{
			ID: "sg-other", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-other", PublicExposed: true,
			Labels: map[string]string{"target_instance_id": "i-other"},
		},
		{
			ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "web-1", InstanceID: "i-0abc123",
			PublicExposed: true, PrivateIPs: []string{"10.0.1.10"},
		},
	}
	host := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":    models.CloudProviderAWS,
		"cloud.account_id":  "123",
		"cloud.instance_id": "i-0abc123",
	})
	paths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{snap},
		Hosts: []CloudGraphHostInput{host},
	}, opts)
	sgID := cloudAssetNodeID(snap.Assets[0])
	vmID := cloudAssetNodeID(snap.Assets[1])
	if cloudTestPathsHaveEdge(paths, sgID, vmID) {
		t.Fatalf("unrelated security group attached to public VM: %+v", paths)
	}
	direct := false
	for _, path := range paths {
		if path.Kind != models.AttackPathPublicCloudNetworkToVulnHost {
			continue
		}
		if graphK8sPathHasEdge(path, "internet", vmID, models.GraphEdgeAllowsIngress) &&
			graphK8sPathHasEdge(path, vmID, "host:host_1", models.GraphEdgeMatchesHost) {
			direct = true
		}
	}
	if !direct {
		t.Fatalf("missing direct public VM path: %+v", paths)
	}

	mismatchSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	mismatchSnap.Assets = []models.CloudAsset{
		{
			ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true,
			Labels: map[string]string{"target_instance_id": "i-other"},
		},
		{
			ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "web-1", InstanceID: "i-0abc123",
			PublicExposed: true, Labels: map[string]string{"security_group_ids": "sg-open"},
		},
	}
	mismatchPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{mismatchSnap},
		Hosts: []CloudGraphHostInput{host},
	}, opts)
	if cloudTestPathsHaveEdge(mismatchPaths, cloudAssetNodeID(mismatchSnap.Assets[0]), cloudAssetNodeID(mismatchSnap.Assets[1])) {
		t.Fatalf("mismatched network declaration attached: %+v", mismatchPaths)
	}
}

func TestCloudAttackPathsAmbiguousIdentityDisplayName(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	build := func(vmLabels map[string]string) []models.AttackPath {
		snap := cloudGraphTestSnapshot(models.CloudProviderGCP, "proj-1")
		snap.Assets = []models.CloudAsset{
			{
				ID: "sg-open", Provider: models.CloudProviderGCP, AccountID: "proj-1",
				Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true,
			},
			{
				ID: "vm-1", Provider: models.CloudProviderGCP, AccountID: "proj-1",
				Kind: models.CloudAssetKindVMInstance, Name: "vm-1", InstanceID: "i-vm-1", Labels: vmLabels,
			},
			{
				ID: "sa-1", Provider: models.CloudProviderGCP, AccountID: "proj-1",
				Kind: models.CloudAssetKindServiceAccount, Name: "app-sa",
				ARNOrURI: "deployer-a@proj-1.iam.gserviceaccount.com",
				Labels:   map[string]string{"email": "deployer-a@proj-1.iam.gserviceaccount.com"},
			},
			{
				ID: "sa-2", Provider: models.CloudProviderGCP, AccountID: "proj-1",
				Kind: models.CloudAssetKindServiceAccount, Name: "app-sa",
				ARNOrURI: "deployer-b@proj-1.iam.gserviceaccount.com",
				Labels:   map[string]string{"email": "deployer-b@proj-1.iam.gserviceaccount.com"},
			},
		}
		host := cloudGraphTestVulnHost(map[string]string{
			"cloud.provider":    models.CloudProviderGCP,
			"cloud.account_id":  "proj-1",
			"cloud.instance_id": "i-vm-1",
		})
		return BuildCloudAttackPaths(CloudAttackPathInput{
			WorkspaceID: "ws_1", Snapshots: []models.CloudPostureSnapshot{snap},
			Hosts: []CloudGraphHostInput{host},
		}, opts)
	}
	identityEdges := func(paths []models.AttackPath) []models.GraphEdge {
		out := make([]models.GraphEdge, 0)
		for _, path := range paths {
			for _, edge := range path.Edges {
				if edge.Relation == models.GraphEdgeAssumesIdentity {
					out = append(out, edge)
				}
			}
		}
		return out
	}
	ambiguousPaths := build(map[string]string{
		"security_group_ids": "sg-open",
		"service_account":    "app-sa",
	})
	if edges := identityEdges(ambiguousPaths); len(edges) != 0 {
		t.Fatalf("ambiguous service account name fabricated edges: %+v", edges)
	}

	canonicalPaths := build(map[string]string{
		"security_group_ids":    "sg-open",
		"service_account_email": "deployer-a@proj-1.iam.gserviceaccount.com",
	})
	edges := identityEdges(canonicalPaths)
	if len(edges) != 1 || edges[0].To != "cloud_iam:gcp:proj-1:sa-1" {
		t.Fatalf("canonical service account email mismatch: %+v", edges)
	}
}

func TestCloudAttackPathsCVENodeCatalogMetadata(t *testing.T) {
	input, _ := cloudGraphTestCoreFixture()
	input.Hosts[0].Findings[0].KEV = false
	delete(input.Hosts[0].Findings[0].Evidence, "kev")
	delete(input.Hosts[0].Findings[0].Evidence, "epss_score")
	opts := GraphOptions{
		Now: graphTestNow(),
		IsKEV: func(cve string) bool {
			return cve == "CVE-2026-1111"
		},
		EPSSScore: func(cve string) float64 {
			if cve == "CVE-2026-1111" {
				return 0.91
			}
			return 0
		},
	}
	paths := BuildCloudAttackPaths(input, opts)
	path, ok := graphPathByKind(paths, models.AttackPathPublicCloudNetworkToVulnHost)
	if !ok {
		t.Fatalf("missing network path: %+v", paths)
	}
	node, ok := graphK8sNodeByID(path, "cve:CVE-2026-1111")
	if !ok {
		t.Fatalf("missing CVE node: %+v", path.Nodes)
	}
	if node.Metadata["kev"] != true {
		t.Fatalf("cve node missing kev metadata: %+v", node.Metadata)
	}
	epss, ok := node.Metadata["epss_score"].(float64)
	if !ok || epss < 0.9 || epss > 0.92 {
		t.Fatalf("cve node epss metadata=%v", node.Metadata["epss_score"])
	}
}

func TestCloudAttackPathsMixedProviderTagsBlockIPAndIMDS(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	build := func(hostTags map[string]string) []models.AttackPath {
		snap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
		snap.Assets = []models.CloudAsset{
			{
				ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true,
			},
			{
				ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindVMInstance, Name: "web-1", InstanceID: "i-vm-1",
				PublicIPs: []string{"203.0.113.10"},
				Labels: map[string]string{
					"security_group_ids": "sg-open",
					"role_arn":           "arn:aws:iam::123:role/AdminRole",
				},
				RiskFlags: []string{"imds_v1"},
			},
			{
				ID: "role-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindIAMRole, Name: "AdminRole",
				ARNOrURI:  "arn:aws:iam::123:role/AdminRole",
				RiskFlags: []string{"overprivileged", "wildcard_policy"},
			},
		}
		host := cloudGraphTestVulnHost(hostTags, "203.0.113.10")
		return BuildCloudAttackPaths(CloudAttackPathInput{
			WorkspaceID: "ws_1",
			Snapshots:   []models.CloudPostureSnapshot{snap},
			Hosts:       []CloudGraphHostInput{host},
		}, opts)
	}
	baseline := build(map[string]string{
		"cloud.provider": models.CloudProviderAWS,
		"aws.account_id": "123",
	})
	if !hasCloudPathKind(baseline, models.AttackPathPublicCloudNetworkToVulnHost) ||
		!hasCloudPathKind(baseline, models.AttackPathHostIMDSToOverprivilegedIAM) {
		t.Fatalf("baseline fixture missing network or imds path: %+v", baseline)
	}
	contradicting := build(map[string]string{
		"cloud.provider": models.CloudProviderAWS,
		"aws.account_id": "123",
		"gcp.project_id": "proj-1",
	})
	if hasCloudPathKind(contradicting, models.AttackPathPublicCloudNetworkToVulnHost) ||
		hasCloudPathKind(contradicting, models.AttackPathHostIMDSToOverprivilegedIAM) {
		t.Fatalf("mixed provider tags still produced paths: %+v", contradicting)
	}
}

func TestCloudAttackPathsProviderClusterTagsRestrictAllProviders(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	clusterSnapshot := func(provider, accountID, id, region string) models.CloudPostureSnapshot {
		snap := cloudGraphTestSnapshot(provider, accountID)
		snap.ID = id
		snap.Region = region
		snap.Assets = []models.CloudAsset{{
			ID: id + "-cluster", Provider: provider, AccountID: accountID, Region: region,
			Kind: models.CloudAssetKindK8sCluster, Name: "prod", ClusterName: "prod", PublicExposed: true,
		}}
		return snap
	}
	awsSnap := clusterSnapshot(models.CloudProviderAWS, "123", "cps_aws", "us-east-1")
	gcpSnap := clusterSnapshot(models.CloudProviderGCP, "proj-1", "cps_gcp", "us-east1")
	azureSnap := clusterSnapshot(models.CloudProviderAzure, "sub-1", "cps_azure", "eastus")
	host := cloudGraphTestVulnHost(map[string]string{
		"k8s.cluster": "prod",
		"eks.cluster": "prod",
	})
	paths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{awsSnap, gcpSnap, azureSnap},
		Hosts:       []CloudGraphHostInput{host},
	}, opts)
	linked := make(map[string]int)
	for _, path := range paths {
		if path.Kind != models.AttackPathPublicCloudStorageExposure {
			continue
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeHost); !ok {
			continue
		}
		switch {
		case strings.Contains(path.Title, "aws/123"):
			linked["aws"]++
		case strings.Contains(path.Title, "gcp/proj-1"):
			linked["gcp"]++
		case strings.Contains(path.Title, "azure/sub-1"):
			linked["azure"]++
		default:
			t.Fatalf("unexpected cluster host link: %q", path.Title)
		}
	}
	if linked["aws"] != 1 || linked["gcp"] != 0 || linked["azure"] != 0 {
		t.Fatalf("provider cluster tags linked wrong clusters: %v paths=%+v", linked, paths)
	}

	singleGCP := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{gcpSnap},
		Hosts:       []CloudGraphHostInput{host},
	}, opts)
	exposure, ok := graphPathByKind(singleGCP, models.AttackPathPublicCloudStorageExposure)
	if !ok {
		t.Fatalf("missing single-cloud gcp cluster path: %+v", singleGCP)
	}
	if _, ok := graphNodeByKind(exposure, models.GraphNodeHost); ok ||
		graphCountEdges(exposure, models.GraphEdgeMatchesHost) != 0 {
		t.Fatalf("eks cluster tag linked single-cloud gcp cluster: %+v", exposure)
	}
}

func TestCloudAttackPathsScopedInstanceIDTagNoCrossProvider(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	snap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	snap.Assets = []models.CloudAsset{
		{
			ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true,
			Labels: map[string]string{"target_instance_id": "1234567890"},
		},
		{
			ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindVMInstance, Name: "web-1", InstanceID: "1234567890", PublicExposed: true,
			Labels:    map[string]string{"role_arn": "arn:aws:iam::123:role/AdminRole"},
			RiskFlags: []string{"imds_v1"},
		},
		{
			ID: "role-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
			Kind: models.CloudAssetKindIAMRole, Name: "AdminRole",
			ARNOrURI:  "arn:aws:iam::123:role/AdminRole",
			RiskFlags: []string{"overprivileged", "wildcard_policy"},
		},
	}
	hostFor := func(tags map[string]string) CloudGraphHostInput {
		return cloudGraphTestVulnHost(tags)
	}
	scopedHost := hostFor(map[string]string{"gcp.instance_id": "1234567890"})
	view := newCloudSnapshotView(snap)
	idx := newCloudHostIndex(CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{snap},
		Hosts:       []CloudGraphHostInput{scopedHost},
	}, []cloudSnapshotView{view}, opts)
	var vm models.CloudAsset
	for _, asset := range view.assets {
		if asset.Kind == models.CloudAssetKindVMInstance {
			vm = asset
		}
	}
	if matches := matchCloudAssetToHosts(vm, idx, &view); len(matches) != 0 {
		t.Fatalf("gcp instance tag matched aws vm: %+v", matches)
	}
	paths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{snap},
		Hosts:       []CloudGraphHostInput{scopedHost},
	}, opts)
	if hasCloudPathKind(paths, models.AttackPathPublicCloudNetworkToVulnHost) ||
		hasCloudPathKind(paths, models.AttackPathHostIMDSToOverprivilegedIAM) {
		t.Fatalf("gcp instance tag produced aws paths: %+v", paths)
	}
	awsHost := hostFor(map[string]string{"aws.instance_id": "1234567890"})
	awsPaths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{snap},
		Hosts:       []CloudGraphHostInput{awsHost},
	}, opts)
	if !hasCloudPathKind(awsPaths, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("aws instance tag did not match aws vm: %+v", awsPaths)
	}
}

func TestCloudAttackPathsConflictingSecurityGroupDeclarationBlocksIngress(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	build := func(vmSecurityGroups string) []models.AttackPath {
		snap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
		snap.Assets = []models.CloudAsset{
			{
				ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true,
				Labels: map[string]string{"target_instance_id": "i-0abc123"},
			},
			{
				ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Region: "us-east-1",
				Kind: models.CloudAssetKindVMInstance, Name: "web-1", InstanceID: "i-0abc123",
				Labels: map[string]string{"security_group_ids": vmSecurityGroups},
			},
		}
		host := cloudGraphTestVulnHost(map[string]string{
			"cloud.provider":    models.CloudProviderAWS,
			"cloud.account_id":  "123",
			"cloud.instance_id": "i-0abc123",
		})
		return BuildCloudAttackPaths(CloudAttackPathInput{
			WorkspaceID: "ws_1",
			Snapshots:   []models.CloudPostureSnapshot{snap},
			Hosts:       []CloudGraphHostInput{host},
		}, opts)
	}
	baseline := build("sg-open")
	baseSGID := cloudAssetNodeID(models.CloudAsset{ID: "sg-open", Provider: models.CloudProviderAWS, AccountID: "123", Kind: models.CloudAssetKindSecurityGroup})
	baseVMID := cloudAssetNodeID(models.CloudAsset{ID: "vm-1", Provider: models.CloudProviderAWS, AccountID: "123", Kind: models.CloudAssetKindVMInstance})
	if !cloudTestPathsHaveEdge(baseline, baseSGID, baseVMID) {
		t.Fatalf("baseline explicit security group association missing: %+v", baseline)
	}
	conflicting := build("sg-closed")
	if cloudTestPathsHaveEdge(conflicting, baseSGID, baseVMID) {
		t.Fatalf("conflicting reverse security group declaration produced ingress edge: %+v", conflicting)
	}
	if hasCloudPathKind(conflicting, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("conflicting security group still produced network path: %+v", conflicting)
	}
}

func TestCloudAttackPathsPreCapAmbiguousDisplayNameNoIdentityEdge(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	snap := cloudGraphTestSnapshot(models.CloudProviderGCP, "proj-1")
	assets := []models.CloudAsset{
		{
			ID: "000-sg-open", Provider: models.CloudProviderGCP, AccountID: "proj-1",
			Kind: models.CloudAssetKindSecurityGroup, Name: "open-sg", PublicExposed: true,
		},
		{
			ID: "001-vm-1", Provider: models.CloudProviderGCP, AccountID: "proj-1",
			Kind: models.CloudAssetKindVMInstance, Name: "vm-1", InstanceID: "i-vm-1",
			Labels: map[string]string{
				"security_group_ids": "000-sg-open",
				"service_account":    "app-sa",
			},
		},
		{
			ID: "002-sa-1", Provider: models.CloudProviderGCP, AccountID: "proj-1",
			Kind: models.CloudAssetKindServiceAccount, Name: "app-sa",
			ARNOrURI: "sa-1@proj-1.iam.gserviceaccount.com",
			Labels:   map[string]string{"email": "sa-1@proj-1.iam.gserviceaccount.com"},
		},
	}
	for i := 0; i < 498; i++ {
		assets = append(assets, models.CloudAsset{
			ID: fmt.Sprintf("%03d-filler-%03d", 3+i, i), Provider: models.CloudProviderGCP, AccountID: "proj-1",
			Kind: models.CloudAssetKindKMSKey, Name: "filler",
		})
	}
	assets = append(assets, models.CloudAsset{
		ID: "999-sa-2", Provider: models.CloudProviderGCP, AccountID: "proj-1",
		Kind: models.CloudAssetKindServiceAccount, Name: "app-sa",
		ARNOrURI: "sa-2@proj-1.iam.gserviceaccount.com",
		Labels:   map[string]string{"email": "sa-2@proj-1.iam.gserviceaccount.com"},
	})
	if len(assets) != maxCloudGraphAssets+2 {
		t.Fatalf("fixture assets=%d, want %d", len(assets), maxCloudGraphAssets+2)
	}
	snap.Assets = assets
	host := cloudGraphTestVulnHost(map[string]string{
		"cloud.provider":    models.CloudProviderGCP,
		"cloud.account_id":  "proj-1",
		"cloud.instance_id": "i-vm-1",
	})
	paths := BuildCloudAttackPaths(CloudAttackPathInput{
		WorkspaceID: "ws_1",
		Snapshots:   []models.CloudPostureSnapshot{snap},
		Hosts:       []CloudGraphHostInput{host},
	}, opts)
	if !hasCloudPathKind(paths, models.AttackPathPublicCloudNetworkToVulnHost) {
		t.Fatalf("missing network path for fixture: %+v", paths)
	}
	identityEdges := 0
	for _, path := range paths {
		for _, edge := range path.Edges {
			if edge.Relation == models.GraphEdgeAssumesIdentity {
				identityEdges++
			}
		}
	}
	if identityEdges != 0 {
		t.Fatalf("pre-cap ambiguous display name fabricated %d assumes_identity edges: %+v", identityEdges, paths)
	}
}

func TestCloudAttackPathsFiltersBeforeBudgetAndSnapshotCap(t *testing.T) {
	opts := GraphOptions{Now: graphTestNow()}
	awsSnap := cloudGraphTestSnapshot(models.CloudProviderAWS, "123")
	awsSnap.ID = "cps_aws_buckets"
	awsAssets := make([]models.CloudAsset, 0, maxCloudGraphAssets)
	for i := 0; i < maxCloudGraphAssets; i++ {
		awsAssets = append(awsAssets, models.CloudAsset{
			ID: fmt.Sprintf("aws-bucket-%03d", i), Provider: models.CloudProviderAWS, AccountID: "123",
			Kind: models.CloudAssetKindStorageBucket, Name: fmt.Sprintf("aws-bucket-%03d", i), PublicExposed: true,
		})
	}
	awsSnap.Assets = awsAssets
	gcpSnap := cloudGraphTestSnapshot(models.CloudProviderGCP, "proj-1")
	gcpSnap.ID = "cps_gcp_bucket"
	gcpSnap.Assets = []models.CloudAsset{{
		ID: "gcp-bucket-1", Provider: models.CloudProviderGCP, AccountID: "proj-1",
		Kind: models.CloudAssetKindStorageBucket, Name: "gcp-bucket-1", PublicExposed: true,
	}}
	cases := []struct {
		name           string
		filterProvider string
		filterHostID   string
		filterTags     map[string]string
	}{
		{name: "provider", filterProvider: "gcp"},
		{name: "tags", filterTags: map[string]string{"cloud.provider": "gcp"}},
		{name: "host_id", filterHostID: "cloud:gcp:proj-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			paths := BuildCloudAttackPaths(CloudAttackPathInput{
				WorkspaceID:    "ws_1",
				Snapshots:      []models.CloudPostureSnapshot{awsSnap, gcpSnap},
				FilterProvider: tc.filterProvider,
				FilterHostID:   tc.filterHostID,
				FilterTags:     tc.filterTags,
			}, opts)
			if len(paths) != 1 || paths[0].Kind != models.AttackPathPublicCloudStorageExposure {
				t.Fatalf("filtered paths=%d: %+v", len(paths), paths)
			}
			if paths[0].HostID != "cloud:gcp:proj-1" || !strings.Contains(paths[0].Title, "gcp-bucket-1") {
				t.Fatalf("wrong filtered path: %+v", paths[0])
			}
		})
	}

	t.Run("snapshot_cap_provider", func(t *testing.T) {
		snaps := make([]models.CloudPostureSnapshot, 0, maxCloudGraphSnapshots+1)
		for i := 0; i < maxCloudGraphSnapshots; i++ {
			account := fmt.Sprintf("acct-%03d", i)
			snap := cloudGraphTestSnapshot(models.CloudProviderAWS, account)
			snap.ID = fmt.Sprintf("cps_aws_%03d", i)
			snap.Assets = []models.CloudAsset{{
				ID: fmt.Sprintf("aws-bucket-%03d", i), Provider: models.CloudProviderAWS, AccountID: account,
				Kind: models.CloudAssetKindStorageBucket, Name: fmt.Sprintf("aws-bucket-%03d", i), PublicExposed: true,
			}}
			snaps = append(snaps, snap)
		}
		cappedGCP := cloudGraphTestSnapshot(models.CloudProviderGCP, "proj-capped")
		cappedGCP.ID = "cps_gcp_capped"
		cappedGCP.Assets = []models.CloudAsset{{
			ID: "gcp-capped-bucket", Provider: models.CloudProviderGCP, AccountID: "proj-capped",
			Kind: models.CloudAssetKindStorageBucket, Name: "gcp-capped-bucket", PublicExposed: true,
		}}
		snaps = append(snaps, cappedGCP)
		paths := BuildCloudAttackPaths(CloudAttackPathInput{
			WorkspaceID:    "ws_1",
			Snapshots:      snaps,
			FilterProvider: "gcp",
		}, opts)
		if len(paths) != 1 || paths[0].Kind != models.AttackPathPublicCloudStorageExposure ||
			!strings.Contains(paths[0].Title, "gcp-capped-bucket") {
			t.Fatalf("filtered provider snapshot dropped by cap: paths=%d %+v", len(paths), paths)
		}
	})

	t.Run("provider_filter_keeps_cross_cloud_cluster_ambiguity", func(t *testing.T) {
		clusterSnap := func(provider, accountID, id string) models.CloudPostureSnapshot {
			snap := cloudGraphTestSnapshot(provider, accountID)
			snap.ID = id
			snap.Assets = []models.CloudAsset{{
				ID: id + "-cluster", Provider: provider, AccountID: accountID,
				Kind: models.CloudAssetKindK8sCluster, Name: "prod", ClusterName: "prod", PublicExposed: true,
			}}
			return snap
		}
		clusterAWS := clusterSnap(models.CloudProviderAWS, "123", "cps_cluster_aws")
		clusterGCP := clusterSnap(models.CloudProviderGCP, "proj-1", "cps_cluster_gcp")
		genericHost := cloudGraphTestVulnHost(map[string]string{"k8s.cluster": "prod"})
		paths := BuildCloudAttackPaths(CloudAttackPathInput{
			WorkspaceID:    "ws_1",
			Snapshots:      []models.CloudPostureSnapshot{clusterAWS, clusterGCP},
			Hosts:          []CloudGraphHostInput{genericHost},
			FilterProvider: "gcp",
		}, opts)
		exposure, ok := graphPathByKind(paths, models.AttackPathPublicCloudStorageExposure)
		if !ok {
			t.Fatalf("missing gcp cluster exposure path: %+v", paths)
		}
		if _, ok := graphNodeByKind(exposure, models.GraphNodeHost); ok ||
			graphCountEdges(exposure, models.GraphEdgeMatchesHost) != 0 {
			t.Fatalf("filtered provider forgot cross-cloud cluster owner: %+v", exposure)
		}
	})
}
