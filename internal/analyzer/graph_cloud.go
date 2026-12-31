package analyzer

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	maxCloudGraphSnapshots = 500
	maxCloudGraphAssets    = 500
	maxCloudGraphFindings  = 500
	maxCloudGraphPaths     = 500
	maxCloudGraphHosts     = 5000
	maxCloudPathNodes      = 128
	maxCloudPathEdges      = 256
)

type CloudGraphHostInput struct {
	Host     models.Host
	Snapshot *models.Snapshot
	Findings []models.Finding
}

type CloudAttackPathInput struct {
	WorkspaceID          string
	Snapshots            []models.CloudPostureSnapshot
	Hosts                []CloudGraphHostInput
	AllHostsForAmbiguity []models.Host
	K8sClusterNames      []string
	FilterProvider       string
	FilterHostID         string
	FilterTags           map[string]string
}

type cloudSnapshotView struct {
	snapshot           models.CloudPostureSnapshot
	assets             []models.CloudAsset
	findings           []models.CloudFinding
	findingIndex       map[string][]models.CloudFinding
	ambiguousIPs       map[string]struct{}
	iamCanonicalCounts map[string]int
	iamDisplayCounts   map[string]int
	coverageCaveat     string
}

type cloudClusterTag struct {
	name     string
	provider string
}

type cloudClusterOwner struct {
	provider string
	account  string
}

type cloudHostEntry struct {
	input        CloudGraphHostInput
	id           string
	hostname     string
	provider     string
	account      string
	tags         map[string]string
	instanceIDs  []cloudInstanceTag
	clusterNames []cloudClusterTag
	ips          []string
}

type cloudInstanceTag struct {
	id       string
	provider string
}

type cloudHostIndex struct {
	entries       []*cloudHostEntry
	byInstanceID  map[string][]*cloudHostEntry
	byIP          map[string][]*cloudHostEntry
	byCluster     map[string][]*cloudHostEntry
	clusterOwners map[string][]cloudClusterOwner
	ambiguousIPs  map[string]struct{}
}

type cloudHostMatch struct {
	host    *cloudHostEntry
	linkage string
}

type cloudHostRisk struct {
	entry           *cloudHostEntry
	vulnFindings    []models.Finding
	usedFindings    []models.Finding
	cves            []string
	kev             bool
	epss            float64
	exposedPorts    []int
	exposedListener bool
	privileged      bool
	path1Eligible   bool
	compromised     bool
	rootPrivileged  bool
	missingDefense  bool
	highestSeverity models.Severity
}

type cloudPathCollector struct {
	opts         GraphOptions
	paths        []models.AttackPath
	seen         map[string]struct{}
	filterHostID string
	filterTags   map[string]string
}

func (c *cloudPathCollector) canceled() bool {
	return c.opts.Context != nil && c.opts.Context.Err() != nil
}

func (c *cloudPathCollector) full() bool {
	return len(c.paths) >= maxCloudGraphPaths
}

func (c *cloudPathCollector) add(path models.AttackPath) {
	if c.canceled() || path.ID == "" || !c.matchesFilters(path) || c.full() {
		return
	}
	if _, ok := c.seen[path.ID]; ok {
		return
	}
	c.seen[path.ID] = struct{}{}
	c.paths = append(c.paths, path)
}

func (c *cloudPathCollector) matchesFilters(path models.AttackPath) bool {
	if c.filterHostID != "" {
		if path.HostID != c.filterHostID && !strings.EqualFold(path.Hostname, c.filterHostID) {
			return false
		}
	}
	if len(c.filterTags) > 0 && !models.MatchHostTags(path.HostTags, c.filterTags) {
		return false
	}
	return true
}

func BuildCloudAttackPaths(input CloudAttackPathInput, opts GraphOptions) []models.AttackPath {
	filterProvider := strings.ToLower(strings.TrimSpace(input.FilterProvider))
	collector := &cloudPathCollector{
		opts:         opts,
		paths:        make([]models.AttackPath, 0),
		seen:         make(map[string]struct{}),
		filterHostID: strings.TrimSpace(input.FilterHostID),
		filterTags:   input.FilterTags,
	}
	if collector.canceled() {
		return []models.AttackPath{}
	}
	views := buildCloudSnapshotViews(input, opts)
	if len(views) == 0 {
		return []models.AttackPath{}
	}
	hostIndex := newCloudHostIndex(input, views, opts)
	risks := cloudHostRisks(hostIndex, opts)
	for i := range views {
		if collector.canceled() || collector.full() {
			break
		}
		if filterProvider != "" && views[i].snapshot.Provider != filterProvider {
			continue
		}
		buildCloudNetworkToHostPaths(input, &views[i], hostIndex, risks, collector)
	}
	for i := range views {
		if collector.canceled() || collector.full() {
			break
		}
		if filterProvider != "" && views[i].snapshot.Provider != filterProvider {
			continue
		}
		buildCloudHostIMDSPaths(&views[i], hostIndex, risks, collector)
	}
	for i := range views {
		if collector.canceled() || collector.full() {
			break
		}
		if filterProvider != "" && views[i].snapshot.Provider != filterProvider {
			continue
		}
		buildCloudStorageExposurePaths(input, &views[i], hostIndex, collector)
	}
	if collector.canceled() {
		return []models.AttackPath{}
	}
	sortGraphAttackPaths(collector.paths)
	if len(collector.paths) > maxCloudGraphPaths {
		collector.paths = collector.paths[:maxCloudGraphPaths]
	}
	return collector.paths
}

func CloudCoverageCaveats(snapshots []models.CloudPostureSnapshot) []string {
	out := make([]string, 0)
	seen := make(map[string]struct{})
	for _, snapshot := range snapshots {
		if snapshot.Coverage.IsComplete() {
			continue
		}
		caveat := secret.ScrubSecrets(cloudCoverageCaveatFor(snapshot))
		if caveat == "" {
			continue
		}
		if _, ok := seen[caveat]; ok {
			continue
		}
		seen[caveat] = struct{}{}
		out = append(out, caveat)
	}
	sort.Strings(out)
	return out
}

func cloudCoverageCaveatFor(snapshot models.CloudPostureSnapshot) string {
	coverage := snapshot.Coverage
	if coverage.IsComplete() {
		return ""
	}
	status := models.NormalizeCloudCoverageStatus(coverage.Status, coverage.Truncated)
	if status == models.CloudCoverageComplete {
		status = models.CloudCoveragePartial
	}
	identity := strings.TrimSpace(snapshot.Provider) + "/" + strings.TrimSpace(snapshot.AccountID)
	if strings.Trim(strings.TrimSpace(snapshot.Provider)+strings.TrimSpace(snapshot.AccountID), "/") == "" {
		identity = strings.TrimSpace(snapshot.ID)
	}
	if identity == "" {
		identity = "unknown"
	}
	identity = secret.ScrubSecrets(identity)
	parts := []string{"cloud posture coverage for " + identity + " is " + secret.ScrubSecrets(status)}
	if coverage.Truncated {
		parts = append(parts, "truncated=true")
	}
	if !coverage.Authoritative {
		parts = append(parts, "authoritative=false")
	}
	if len(coverage.UnknownDomains) > 0 {
		unknowns := make([]string, 0, len(coverage.UnknownDomains))
		for _, domain := range coverage.UnknownDomains {
			domain = secret.ScrubSecrets(strings.ToLower(strings.TrimSpace(domain)))
			if domain != "" {
				unknowns = append(unknowns, domain)
			}
		}
		sort.Strings(unknowns)
		unknowns = cloudUniqueStrings(unknowns)
		if len(unknowns) > 0 {
			parts = append(parts, "unknown domains: "+strings.Join(unknowns, ", "))
		}
	}
	badDomains := make([]string, 0)
	for domain, raw := range coverage.Domains {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "ok", "complete", "observed":
		default:
			key := secret.ScrubSecrets(strings.ToLower(strings.TrimSpace(domain)))
			badDomains = append(badDomains, key+"="+models.NormalizeCloudCoverageStatus(raw, false))
		}
	}
	if len(badDomains) > 0 {
		sort.Strings(badDomains)
		parts = append(parts, "incomplete domains: "+strings.Join(cloudUniqueStrings(badDomains), ", "))
	}
	if text := secret.ScrubSecrets(strings.TrimSpace(coverage.Error)); text != "" {
		parts = append(parts, "collector error: "+text)
	}
	parts = append(parts, "findings in incomplete or unobserved domains were not confirmed resolved and posture is not clean for missing domains")
	return secret.ScrubSecrets(strings.Join(parts, "; "))
}

func cloudUniqueStrings(values []string) []string {
	if len(values) == 0 {
		return values
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if len(out) == 0 || out[len(out)-1] != value {
			out = append(out, value)
		}
	}
	return out
}

func buildCloudSnapshotViews(input CloudAttackPathInput, opts GraphOptions) []cloudSnapshotView {
	snapshots := make([]models.CloudPostureSnapshot, 0, len(input.Snapshots))
	for _, snapshot := range input.Snapshots {
		if opts.Context != nil && opts.Context.Err() != nil {
			return nil
		}
		if input.WorkspaceID != "" && snapshot.WorkspaceID != "" && snapshot.WorkspaceID != input.WorkspaceID {
			continue
		}
		snapshots = append(snapshots, snapshot)
	}
	sort.SliceStable(snapshots, func(i, j int) bool {
		left, right := snapshots[i], snapshots[j]
		if left.Provider != right.Provider {
			return left.Provider < right.Provider
		}
		if left.AccountID != right.AccountID {
			return left.AccountID < right.AccountID
		}
		if !left.CollectedAt.Equal(right.CollectedAt) {
			return left.CollectedAt.After(right.CollectedAt)
		}
		if !left.ReceivedAt.Equal(right.ReceivedAt) {
			return left.ReceivedAt.After(right.ReceivedAt)
		}
		return left.ID > right.ID
	})
	if filterProvider := strings.ToLower(strings.TrimSpace(input.FilterProvider)); filterProvider != "" {
		matching := make([]models.CloudPostureSnapshot, 0, len(snapshots))
		others := make([]models.CloudPostureSnapshot, 0, len(snapshots))
		for _, snapshot := range snapshots {
			if strings.ToLower(strings.TrimSpace(snapshot.Provider)) == filterProvider {
				matching = append(matching, snapshot)
			} else {
				others = append(others, snapshot)
			}
		}
		snapshots = append(matching, others...)
	}
	if len(snapshots) > maxCloudGraphSnapshots {
		snapshots = snapshots[:maxCloudGraphSnapshots]
	}
	views := make([]cloudSnapshotView, 0, len(snapshots))
	for _, snapshot := range snapshots {
		if opts.Context != nil && opts.Context.Err() != nil {
			return nil
		}
		views = append(views, newCloudSnapshotView(snapshot))
	}
	return views
}

func newCloudSnapshotView(snapshot models.CloudPostureSnapshot) cloudSnapshotView {
	view := cloudSnapshotView{snapshot: snapshot}
	view.snapshot.Provider = strings.ToLower(strings.TrimSpace(view.snapshot.Provider))
	view.snapshot.AccountID = strings.TrimSpace(view.snapshot.AccountID)
	view.snapshot.Region = strings.TrimSpace(view.snapshot.Region)
	if !snapshot.Coverage.IsComplete() {
		view.coverageCaveat = cloudCoverageCaveatFor(snapshot)
	}
	assets := append([]models.CloudAsset(nil), snapshot.Assets...)
	for i := range assets {
		assets[i].Provider = strings.ToLower(strings.TrimSpace(assets[i].Provider))
		if assets[i].Provider == "" {
			assets[i].Provider = view.snapshot.Provider
		}
		assets[i].AccountID = strings.TrimSpace(assets[i].AccountID)
		if assets[i].AccountID == "" {
			assets[i].AccountID = view.snapshot.AccountID
		}
		assets[i].Region = strings.TrimSpace(assets[i].Region)
		if assets[i].Region == "" {
			assets[i].Region = view.snapshot.Region
		}
	}
	sort.SliceStable(assets, func(i, j int) bool {
		if assets[i].ID != assets[j].ID {
			return assets[i].ID < assets[j].ID
		}
		if assets[i].Kind != assets[j].Kind {
			return assets[i].Kind < assets[j].Kind
		}
		return assets[i].Name < assets[j].Name
	})
	ambiguousIPs := cloudAmbiguousAssetIPs(assets)
	iamCanonicalCounts := make(map[string]int)
	iamDisplayCounts := make(map[string]int)
	for _, asset := range assets {
		if asset.Kind != models.CloudAssetKindIAMRole && asset.Kind != models.CloudAssetKindServiceAccount {
			continue
		}
		for _, value := range cloudIAMCanonicalIdentifiers(asset) {
			iamCanonicalCounts[value]++
		}
		for _, value := range cloudIAMDisplayNames(asset) {
			iamDisplayCounts[value]++
		}
	}
	if len(assets) > maxCloudGraphAssets {
		assets = assets[:maxCloudGraphAssets]
	}
	view.assets = assets
	view.ambiguousIPs = ambiguousIPs
	view.iamCanonicalCounts = iamCanonicalCounts
	view.iamDisplayCounts = iamDisplayCounts
	findings := append([]models.CloudFinding(nil), snapshot.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return cloudFindingSortKey(findings[i]) < cloudFindingSortKey(findings[j])
	})
	if len(findings) > maxCloudGraphFindings {
		findings = findings[:maxCloudGraphFindings]
	}
	view.findings = findings
	view.findingIndex = make(map[string][]models.CloudFinding)
	addIndex := func(key string, finding models.CloudFinding) {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			return
		}
		existing := view.findingIndex[key]
		for _, item := range existing {
			if cloudFindingKey(item) == cloudFindingKey(finding) {
				return
			}
		}
		view.findingIndex[key] = append(existing, finding)
	}
	for _, finding := range findings {
		for _, key := range cloudFindingIndexKeys(finding) {
			addIndex(key, finding)
		}
	}
	return view
}

func cloudFindingIndexKeys(finding models.CloudFinding) []string {
	keys := []string{finding.ResourceID}
	if resource := strings.TrimSpace(finding.ResourceID); resource != "" {
		if idx := strings.LastIndex(resource, "/"); idx >= 0 && idx+1 < len(resource) {
			keys = append(keys, resource[idx+1:])
		}
		if idx := strings.LastIndex(resource, ":"); idx >= 0 && idx+1 < len(resource) {
			keys = append(keys, resource[idx+1:])
		}
	}
	for _, key := range []string{"bucket_name", "cluster_name", "key_id", "group_id", "group_name",
		"instance_id", "policy_arn", "policy_name", "user_name", "role_name", "arn", "resource",
		"resource_id", "name", "id"} {
		if value := strings.TrimSpace(cloudEvidenceText(finding.Evidence, key)); value != "" {
			keys = append(keys, value)
		}
	}
	return keys
}

func cloudFindingAssetKind(finding models.CloudFinding) string {
	token := strings.ToLower(strings.TrimSpace(finding.ResourceType))
	token = strings.NewReplacer("-", "_", " ", "_", "/", "_", ":", "_").Replace(token)
	switch token {
	case models.CloudAssetKindIAMRole, "aws_iam_role":
		return models.CloudAssetKindIAMRole
	case models.CloudAssetKindServiceAccount, "gcp_service_account", "gcp_iam_service_account", "azure_managed_identity":
		return models.CloudAssetKindServiceAccount
	case models.CloudAssetKindStorageBucket, "aws_s3_bucket", "s3_bucket", "gcp_storage_bucket", "gcp_gcs_bucket",
		"azure_storage_container", "azure_blob_container":
		return models.CloudAssetKindStorageBucket
	case models.CloudAssetKindSecurityGroup, "aws_ec2_security_group", "aws_security_group", "azure_network_security_group", "azure_nsg":
		return models.CloudAssetKindSecurityGroup
	case models.CloudAssetKindFirewallRule, "gcp_compute_firewall", "gcp_firewall_rule", "gcp_vpc_firewall", "azure_nsg_rule":
		return models.CloudAssetKindFirewallRule
	case models.CloudAssetKindKMSKey, "aws_kms_key", "gcp_kms_key", "gcp_kms_crypto_key", "azure_key_vault_key":
		return models.CloudAssetKindKMSKey
	case models.CloudAssetKindVMInstance, "aws_ec2_instance", "gcp_compute_instance", "azure_virtual_machine", "azure_vm":
		return models.CloudAssetKindVMInstance
	case models.CloudAssetKindK8sCluster, "aws_eks_cluster", "gcp_gke_cluster", "azure_aks_cluster":
		return models.CloudAssetKindK8sCluster
	case models.CloudAssetKindLoadBalancer, "aws_load_balancer", "gcp_load_balancer", "azure_load_balancer":
		return models.CloudAssetKindLoadBalancer
	}
	switch strings.ToLower(strings.TrimSpace(finding.Domain)) {
	case "s3":
		return models.CloudAssetKindStorageBucket
	case "kms":
		return models.CloudAssetKindKMSKey
	case "ec2_sg":
		return models.CloudAssetKindSecurityGroup
	}
	rule := strings.ToUpper(strings.TrimSpace(finding.RuleID))
	switch {
	case strings.HasPrefix(rule, "AWS-S3-"):
		return models.CloudAssetKindStorageBucket
	case strings.HasPrefix(rule, "AWS-EC2-"):
		return models.CloudAssetKindSecurityGroup
	case strings.HasPrefix(rule, "AWS-KMS-"):
		return models.CloudAssetKindKMSKey
	case strings.HasPrefix(rule, "AWS-EKS-"):
		return models.CloudAssetKindK8sCluster
	case strings.HasPrefix(rule, "AWS-IMDS-"):
		return models.CloudAssetKindVMInstance
	case strings.HasPrefix(rule, "AWS-IAM-"):
		return models.CloudAssetKindIAMRole
	}
	return ""
}

func cloudFindingCompatibleWithAsset(finding models.CloudFinding, asset models.CloudAsset) bool {
	kind := cloudFindingAssetKind(finding)
	if kind == "" {
		return true
	}
	if kind == models.CloudAssetKindIAMRole || kind == models.CloudAssetKindServiceAccount {
		return asset.Kind == models.CloudAssetKindIAMRole || asset.Kind == models.CloudAssetKindServiceAccount
	}
	if kind == models.CloudAssetKindSecurityGroup && asset.Kind == models.CloudAssetKindFirewallRule {
		return true
	}
	if kind == models.CloudAssetKindFirewallRule && asset.Kind == models.CloudAssetKindSecurityGroup {
		return true
	}
	return asset.Kind == kind
}

func cloudFindingSortKey(finding models.CloudFinding) string {
	return strings.Join([]string{
		strings.TrimSpace(finding.FindingFingerprint),
		strings.ToLower(strings.TrimSpace(finding.RuleID)),
		strings.TrimSpace(finding.ID),
		strings.TrimSpace(finding.ResourceID),
	}, "\x00")
}

func cloudFindingKey(finding models.CloudFinding) string {
	if fingerprint := strings.TrimSpace(finding.FindingFingerprint); fingerprint != "" {
		return "fp:" + fingerprint
	}
	if id := strings.TrimSpace(finding.ID); id != "" {
		return "id:" + id
	}
	return "rule:" + strings.TrimSpace(finding.RuleID) + "|" + strings.TrimSpace(finding.ResourceID)
}

func cloudFindingActive(finding models.CloudFinding) bool {
	switch strings.ToLower(strings.TrimSpace(finding.Status)) {
	case "resolved", "suppressed", "closed", "ignored":
		return false
	default:
		return true
	}
}

func cloudEvidenceText(evidence map[string]any, key string) string {
	if evidence == nil {
		return ""
	}
	if value, ok := evidence[key].(string); ok {
		return value
	}
	return ""
}

func cloudEvidenceNumber(evidence map[string]any, key string) float64 {
	if evidence == nil {
		return 0
	}
	switch value := evidence[key].(type) {
	case json.Number:
		if parsed, err := value.Float64(); err == nil {
			return parsed
		}
	case float64:
		return value
	case float32:
		return float64(value)
	case int:
		return float64(value)
	case int64:
		return float64(value)
	case string:
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
			return parsed
		}
	}
	return 0
}

func cloudAssetIdentifiers(asset models.CloudAsset) []string {
	candidates := []string{asset.ID, asset.ARNOrURI, asset.Name, asset.InstanceID, asset.ClusterName}
	for key, value := range asset.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		switch lowerKey {
		case "instance_id", "arn", "arn_or_uri", "role_arn", "bucket_name", "cluster_name",
			"key_id", "group_id", "name", "id", "resource_id":
			candidates = append(candidates, value)
		}
	}
	return candidates
}

func findingsForAsset(asset models.CloudAsset, view *cloudSnapshotView) []models.CloudFinding {
	if view == nil || len(view.findingIndex) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]models.CloudFinding, 0)
	for _, identifier := range cloudAssetIdentifiers(asset) {
		key := strings.ToLower(strings.TrimSpace(identifier))
		if key == "" {
			continue
		}
		for _, finding := range view.findingIndex[key] {
			if !cloudFindingActive(finding) || !cloudFindingCompatibleWithAsset(finding, asset) {
				continue
			}
			findingKey := cloudFindingKey(finding)
			if _, ok := seen[findingKey]; ok {
				continue
			}
			seen[findingKey] = struct{}{}
			out = append(out, finding)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return cloudFindingSortKey(out[i]) < cloudFindingSortKey(out[j]) })
	return out
}

func cloudClusterKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func cloudAmbiguousHostIPs(input CloudAttackPathInput) map[string]struct{} {
	byHost := make(map[string]map[string]struct{})
	anonymous := 0
	add := func(host models.Host, snapshot *models.Snapshot) {
		if input.WorkspaceID != "" && host.WorkspaceID != "" && host.WorkspaceID != input.WorkspaceID {
			return
		}
		ips := cloudHostCanonicalIPs(host, snapshot)
		if len(ips) == 0 {
			return
		}
		key := strings.TrimSpace(host.ID)
		if key == "" {
			anonymous++
			key = fmt.Sprintf("anonymous:%d", anonymous)
		}
		set := byHost[key]
		if set == nil {
			set = make(map[string]struct{}, len(ips))
			byHost[key] = set
		}
		for _, ip := range ips {
			set[ip] = struct{}{}
		}
	}
	for _, hostInput := range input.Hosts {
		add(hostInput.Host, hostInput.Snapshot)
	}
	for _, host := range input.AllHostsForAmbiguity {
		add(host, nil)
	}
	counts := make(map[string]int)
	for _, ips := range byHost {
		for ip := range ips {
			counts[ip]++
		}
	}
	out := make(map[string]struct{})
	for ip, count := range counts {
		if count > 1 {
			out[ip] = struct{}{}
		}
	}
	return out
}

func cloudAddClusterOwner(owners map[string][]cloudClusterOwner, clusterName, provider, account string) {
	key := cloudClusterKey(clusterName)
	if key == "" {
		return
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	account = strings.TrimSpace(account)
	for _, existing := range owners[key] {
		if existing.provider == provider && strings.EqualFold(existing.account, account) {
			return
		}
	}
	owners[key] = append(owners[key], cloudClusterOwner{provider: provider, account: account})
}

func newCloudHostIndex(input CloudAttackPathInput, views []cloudSnapshotView, opts GraphOptions) *cloudHostIndex {
	clusterOwners := make(map[string][]cloudClusterOwner)
	for _, snapshot := range input.Snapshots {
		if input.WorkspaceID != "" && snapshot.WorkspaceID != "" && snapshot.WorkspaceID != input.WorkspaceID {
			continue
		}
		snapshotProvider := strings.ToLower(strings.TrimSpace(snapshot.Provider))
		snapshotAccount := strings.TrimSpace(snapshot.AccountID)
		for _, asset := range snapshot.Assets {
			if asset.Kind != models.CloudAssetKindK8sCluster {
				continue
			}
			provider := strings.ToLower(strings.TrimSpace(asset.Provider))
			if provider == "" {
				provider = snapshotProvider
			}
			account := strings.TrimSpace(asset.AccountID)
			if account == "" {
				account = snapshotAccount
			}
			cloudAddClusterOwner(clusterOwners, asset.ClusterName, provider, account)
		}
	}
	for _, view := range views {
		for _, asset := range view.assets {
			if asset.Kind == models.CloudAssetKindK8sCluster {
				cloudAddClusterOwner(clusterOwners, asset.ClusterName, asset.Provider, asset.AccountID)
			}
		}
	}
	idx := &cloudHostIndex{
		entries:       make([]*cloudHostEntry, 0, min(len(input.Hosts), maxCloudGraphHosts)),
		byInstanceID:  make(map[string][]*cloudHostEntry),
		byIP:          make(map[string][]*cloudHostEntry),
		byCluster:     make(map[string][]*cloudHostEntry),
		clusterOwners: clusterOwners,
		ambiguousIPs:  cloudAmbiguousHostIPs(input),
	}
	for i, hostInput := range input.Hosts {
		if i >= maxCloudGraphHosts || len(idx.entries) >= maxCloudGraphHosts {
			break
		}
		if opts.Context != nil && opts.Context.Err() != nil {
			break
		}
		host := hostInput.Host
		if input.WorkspaceID != "" && host.WorkspaceID != "" && host.WorkspaceID != input.WorkspaceID {
			continue
		}
		if host.ID == "" {
			continue
		}
		tags := cloudHostTags(host, hostInput.Snapshot)
		hostname := strings.TrimSpace(host.Hostname)
		if hostname == "" && hostInput.Snapshot != nil {
			hostname = strings.TrimSpace(hostInput.Snapshot.Facts.Host.Hostname)
		}
		if hostname == "" {
			hostname = host.ID
		}
		provider := cloudHostProviderTag(tags)
		entry := &cloudHostEntry{
			input:    hostInput,
			id:       host.ID,
			hostname: hostname,
			provider: provider,
			account:  cloudHostAccountForProvider(tags, provider),
			tags:     tags,
			ips:      cloudHostCanonicalIPs(host, hostInput.Snapshot),
		}
		entry.instanceIDs = cloudHostInstanceIDs(host, tags)
		entry.clusterNames = cloudHostClusterNames(tags)
		idx.entries = append(idx.entries, entry)
		for _, instanceID := range entry.instanceIDs {
			key := strings.ToLower(strings.TrimSpace(instanceID.id))
			if key != "" {
				idx.byInstanceID[key] = append(idx.byInstanceID[key], entry)
			}
		}
		for _, ip := range entry.ips {
			idx.byIP[ip] = append(idx.byIP[ip], entry)
		}
		for _, cluster := range entry.clusterNames {
			key := cloudClusterKey(cluster.name)
			if key != "" {
				idx.byCluster[key] = append(idx.byCluster[key], entry)
			}
		}
	}
	sort.SliceStable(idx.entries, func(i, j int) bool {
		if idx.entries[i].id != idx.entries[j].id {
			return idx.entries[i].id < idx.entries[j].id
		}
		return idx.entries[i].hostname < idx.entries[j].hostname
	})
	return idx
}

func cloudHostTags(host models.Host, snapshot *models.Snapshot) map[string]string {
	out := make(map[string]string)
	if snapshot != nil {
		for key, value := range snapshot.Tags {
			out[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	for key, value := range host.Tags {
		out[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	return out
}

func cloudHostTagValue(tags map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(tags[strings.ToLower(key)]); value != "" {
			return value
		}
	}
	return ""
}

func cloudHostProviderTag(tags map[string]string) string {
	return strings.ToLower(cloudHostTagValue(tags, "cloud.provider", "provider"))
}

func cloudHostAccountForProvider(tags map[string]string, provider string) string {
	if value := cloudHostTagValue(tags, "cloud.account_id", "account_id"); value != "" {
		return value
	}
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case models.CloudProviderAWS:
		return cloudHostTagValue(tags, "aws.account_id")
	case models.CloudProviderGCP:
		return cloudHostTagValue(tags, "gcp.project_id")
	case models.CloudProviderAzure:
		return cloudHostTagValue(tags, "azure.subscription_id")
	}
	return ""
}

func cloudHostAccountContradicts(tags map[string]string, asset models.CloudAsset) bool {
	accountID := strings.TrimSpace(asset.AccountID)
	for _, key := range []string{"cloud.account_id", "account_id"} {
		if value := cloudHostTagValue(tags, key); value != "" && !strings.EqualFold(value, accountID) {
			return true
		}
	}
	provider := strings.ToLower(strings.TrimSpace(asset.Provider))
	for _, tag := range []struct {
		key      string
		provider string
	}{
		{"aws.account_id", models.CloudProviderAWS},
		{"gcp.project_id", models.CloudProviderGCP},
		{"azure.subscription_id", models.CloudProviderAzure},
	} {
		value := cloudHostTagValue(tags, tag.key)
		if value == "" {
			continue
		}
		if provider != tag.provider || !strings.EqualFold(value, accountID) {
			return true
		}
	}
	return false
}

func cloudHostProviderContradicts(tags map[string]string, provider string) bool {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if explicit := cloudHostProviderTag(tags); explicit != "" && !strings.EqualFold(explicit, provider) {
		return true
	}
	if provider != models.CloudProviderAWS && cloudHostTagValue(tags, "aws.account_id", "aws.instance_id", "eks.cluster") != "" {
		return true
	}
	if provider != models.CloudProviderGCP && cloudHostTagValue(tags, "gcp.project_id", "gcp.instance_id", "gke.cluster") != "" {
		return true
	}
	if provider != models.CloudProviderAzure && cloudHostTagValue(tags, "azure.subscription_id", "azure.vm_id", "aks.cluster") != "" {
		return true
	}
	return false
}

func cloudHostInstanceIDs(host models.Host, tags map[string]string) []cloudInstanceTag {
	seen := make(map[string]struct{})
	out := make([]cloudInstanceTag, 0, 6)
	add := func(value, provider string) {
		value = strings.TrimSpace(value)
		provider = strings.ToLower(strings.TrimSpace(provider))
		if value == "" {
			return
		}
		key := strings.ToLower(value) + "\x00" + provider
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, cloudInstanceTag{id: value, provider: provider})
	}
	add(host.ID, "")
	for _, key := range []string{"cloud.instance_id", "instance_id", "cloud_instance_id"} {
		add(tags[key], "")
	}
	add(tags["aws.instance_id"], models.CloudProviderAWS)
	add(tags["gcp.instance_id"], models.CloudProviderGCP)
	add(tags["azure.vm_id"], models.CloudProviderAzure)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].id != out[j].id {
			return out[i].id < out[j].id
		}
		return out[i].provider < out[j].provider
	})
	return out
}

func cloudHostInstanceMatches(entry *cloudHostEntry, instanceID, provider string) bool {
	target := strings.ToLower(strings.TrimSpace(instanceID))
	provider = strings.ToLower(strings.TrimSpace(provider))
	for _, item := range entry.instanceIDs {
		if strings.ToLower(strings.TrimSpace(item.id)) != target {
			continue
		}
		if item.provider != "" && item.provider != provider {
			continue
		}
		return true
	}
	return false
}

func cloudHostClusterNames(tags map[string]string) []cloudClusterTag {
	seen := make(map[string]struct{})
	out := make([]cloudClusterTag, 0, 5)
	add := func(value, provider string) {
		value = strings.TrimSpace(value)
		provider = strings.ToLower(strings.TrimSpace(provider))
		if value == "" {
			return
		}
		key := cloudClusterKey(value) + "\x00" + provider
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, cloudClusterTag{name: value, provider: provider})
	}
	add(tags["k8s.cluster"], "")
	add(tags["cluster_name"], "")
	add(tags["eks.cluster"], models.CloudProviderAWS)
	add(tags["gke.cluster"], models.CloudProviderGCP)
	add(tags["aks.cluster"], models.CloudProviderAzure)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].name != out[j].name {
			return out[i].name < out[j].name
		}
		return out[i].provider < out[j].provider
	})
	return out
}

func cloudHostCanonicalIPs(host models.Host, snapshot *models.Snapshot) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0)
	add := func(raw string) {
		if ip, ok := canonicalCloudIP(raw); ok {
			if _, exists := seen[ip]; exists {
				return
			}
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	for _, raw := range host.IPs {
		add(raw)
	}
	if snapshot != nil {
		for _, raw := range snapshot.Facts.Host.IPs {
			add(raw)
		}
	}
	sort.Strings(out)
	return out
}

func canonicalCloudIP(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "[]")
	if idx := strings.LastIndex(raw, "%"); idx >= 0 {
		raw = raw[:idx]
	}
	if raw == "" {
		return "", false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() || addr.IsMulticast() {
		return "", false
	}
	return addr.String(), true
}

func cloudAssetCanonicalIPs(asset models.CloudAsset) map[string]string {
	out := make(map[string]string)
	for _, raw := range asset.PublicIPs {
		if ip, ok := canonicalCloudIP(raw); ok {
			out[ip] = "public_ip"
		}
	}
	for _, raw := range asset.PrivateIPs {
		if ip, ok := canonicalCloudIP(raw); ok {
			if _, exists := out[ip]; !exists {
				out[ip] = "private_ip"
			}
		}
	}
	return out
}

func cloudAmbiguousAssetIPs(assets []models.CloudAsset) map[string]struct{} {
	counts := make(map[string]int)
	for _, asset := range assets {
		for ip := range cloudAssetCanonicalIPs(asset) {
			counts[ip]++
		}
	}
	out := make(map[string]struct{})
	for ip, count := range counts {
		if count > 1 {
			out[ip] = struct{}{}
		}
	}
	return out
}

func cloudLinkageRank(linkage string) int {
	switch linkage {
	case "instance_id":
		return 4
	case "public_ip":
		return 3
	case "private_ip":
		return 2
	case "cluster_name":
		return 1
	}
	return 0
}

func cloudHostProviderHint(tags map[string]string) string {
	if provider := cloudHostProviderTag(tags); provider != "" {
		return provider
	}
	providers := make(map[string]struct{}, 3)
	add := func(provider, key string) {
		if cloudHostTagValue(tags, key) != "" {
			providers[provider] = struct{}{}
		}
	}
	add(models.CloudProviderAWS, "aws.account_id")
	add(models.CloudProviderGCP, "gcp.project_id")
	add(models.CloudProviderAzure, "azure.subscription_id")
	add(models.CloudProviderAWS, "eks.cluster")
	add(models.CloudProviderGCP, "gke.cluster")
	add(models.CloudProviderAzure, "aks.cluster")
	if len(providers) == 1 {
		for provider := range providers {
			return provider
		}
	}
	return ""
}

func cloudHostClusterAmbiguous(entry *cloudHostEntry, asset models.CloudAsset, owners []cloudClusterOwner) bool {
	if entry == nil || cloudHostProviderContradicts(entry.tags, asset.Provider) || cloudHostAccountContradicts(entry.tags, asset) {
		return true
	}
	providerHint := cloudHostProviderHint(entry.tags)
	compatible := 0
	var matched cloudClusterOwner
	for _, owner := range owners {
		if providerHint != "" && !strings.EqualFold(providerHint, owner.provider) {
			continue
		}
		accountTag := cloudHostAccountForProvider(entry.tags, owner.provider)
		if accountTag != "" && !strings.EqualFold(accountTag, owner.account) {
			continue
		}
		compatible++
		matched = owner
	}
	if compatible != 1 {
		return true
	}
	return !strings.EqualFold(matched.provider, asset.Provider) || !strings.EqualFold(matched.account, asset.AccountID)
}

func matchCloudAssetToHosts(asset models.CloudAsset, idx *cloudHostIndex, view *cloudSnapshotView) []cloudHostMatch {
	if idx == nil || asset.InstanceID == "" && len(asset.PublicIPs) == 0 && len(asset.PrivateIPs) == 0 && asset.ClusterName == "" {
		return nil
	}
	best := make(map[string]cloudHostMatch)
	add := func(entry *cloudHostEntry, linkage string) {
		if entry == nil {
			return
		}
		existing, ok := best[entry.id]
		if !ok || cloudLinkageRank(linkage) > cloudLinkageRank(existing.linkage) {
			best[entry.id] = cloudHostMatch{host: entry, linkage: linkage}
		}
	}
	if asset.InstanceID != "" {
		for _, entry := range idx.byInstanceID[strings.ToLower(strings.TrimSpace(asset.InstanceID))] {
			if !cloudHostInstanceMatches(entry, asset.InstanceID, asset.Provider) {
				continue
			}
			if entry.provider != "" && !strings.EqualFold(entry.provider, asset.Provider) {
				continue
			}
			if cloudHostProviderContradicts(entry.tags, asset.Provider) || cloudHostAccountContradicts(entry.tags, asset) {
				continue
			}
			add(entry, "instance_id")
		}
	}
	for ip, linkage := range cloudAssetCanonicalIPs(asset) {
		if view != nil {
			if _, ambiguous := view.ambiguousIPs[ip]; ambiguous {
				continue
			}
		}
		if _, ambiguous := idx.ambiguousIPs[ip]; ambiguous {
			continue
		}
		entries := idx.byIP[ip]
		if len(entries) != 1 {
			continue
		}
		entry := entries[0]
		if entry.provider == "" || !strings.EqualFold(entry.provider, asset.Provider) {
			continue
		}
		if cloudHostProviderContradicts(entry.tags, asset.Provider) || cloudHostAccountContradicts(entry.tags, asset) {
			continue
		}
		accountTag := cloudHostAccountForProvider(entry.tags, asset.Provider)
		if accountTag == "" || !strings.EqualFold(accountTag, asset.AccountID) {
			continue
		}
		add(entry, linkage)
	}
	if asset.ClusterName != "" {
		owners := idx.clusterOwners[cloudClusterKey(asset.ClusterName)]
		for _, entry := range idx.byCluster[cloudClusterKey(asset.ClusterName)] {
			tagCompatible := false
			for _, cluster := range entry.clusterNames {
				if !strings.EqualFold(cluster.name, asset.ClusterName) {
					continue
				}
				if cluster.provider != "" && !strings.EqualFold(cluster.provider, asset.Provider) {
					continue
				}
				tagCompatible = true
				break
			}
			if !tagCompatible {
				continue
			}
			if entry.provider != "" && !strings.EqualFold(entry.provider, asset.Provider) {
				continue
			}
			if cloudHostProviderContradicts(entry.tags, asset.Provider) || cloudHostAccountContradicts(entry.tags, asset) {
				continue
			}
			if cloudHostClusterAmbiguous(entry, asset, owners) {
				continue
			}
			add(entry, "cluster_name")
		}
	}
	matches := make([]cloudHostMatch, 0, len(best))
	for _, match := range best {
		matches = append(matches, match)
	}
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].host.id < matches[j].host.id })
	return matches
}

func cloudHostRisks(idx *cloudHostIndex, opts GraphOptions) map[string]cloudHostRisk {
	out := make(map[string]cloudHostRisk)
	if idx == nil {
		return out
	}
	for _, entry := range idx.entries {
		if opts.Context != nil && opts.Context.Err() != nil {
			break
		}
		out[entry.id] = evaluateCloudHostRisk(entry, opts)
	}
	return out
}

func evaluateCloudHostRisk(entry *cloudHostEntry, opts GraphOptions) cloudHostRisk {
	risk := cloudHostRisk{entry: entry, highestSeverity: models.SeverityInfo}
	findings := append([]models.Finding(nil), entry.input.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		left, right := findings[i], findings[j]
		if models.SeverityRank(left.Severity) != models.SeverityRank(right.Severity) {
			return models.SeverityRank(left.Severity) > models.SeverityRank(right.Severity)
		}
		if left.RuleID != right.RuleID {
			return left.RuleID < right.RuleID
		}
		return left.ID < right.ID
	})
	if len(findings) > maxCloudGraphFindings {
		findings = findings[:maxCloudGraphFindings]
	}
	cveSet := make(map[string]struct{})
	used := make(map[string]struct{})
	addUsed := func(finding models.Finding) {
		key := finding.ID
		if key == "" {
			key = finding.Fingerprint
		}
		if key == "" {
			key = finding.RuleID
		}
		if _, ok := used[key]; ok {
			return
		}
		used[key] = struct{}{}
		risk.usedFindings = append(risk.usedFindings, finding)
	}
	for _, finding := range findings {
		if finding.Status != "" && finding.Status != models.FindingStatusOpen {
			continue
		}
		if finding.ResolvedAt != nil {
			continue
		}
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		if finding.RuleID == models.RuleExternalDecoyAlert && !evidenceBool(finding.Evidence, "corroborated") {
			continue
		}
		cves := graphFindingCVEs(finding)
		kev := finding.KEV || evidenceBool(finding.Evidence, "kev")
		if !kev && opts.IsKEV != nil {
			for _, cve := range cves {
				if opts.IsKEV(cve) {
					kev = true
					break
				}
			}
		}
		epss := cloudEvidenceNumber(finding.Evidence, "epss_score")
		if opts.EPSSScore != nil {
			for _, cve := range cves {
				if score := opts.EPSSScore(cve); score > epss {
					epss = score
				}
			}
		}
		isCVE := finding.Category == models.CategoryCVE || finding.RuleID == RuleCVEPackage ||
			finding.RuleID == RuleToxicPublicService || len(cves) > 0
		reachable := evidenceBool(finding.Evidence, "reachable") || evidenceBool(finding.Evidence, "exposed") ||
			finding.Reachability != nil && finding.Reachability.State == models.Reachable
		highRisk := models.SeverityRank(finding.Severity) >= models.SeverityRank(models.SeverityHigh)
		if isCVE && (highRisk || kev || reachable) {
			risk.vulnFindings = append(risk.vulnFindings, finding)
			addUsed(finding)
			for _, cve := range cves {
				cveSet[cve] = struct{}{}
			}
			risk.kev = risk.kev || kev
			if epss > risk.epss {
				risk.epss = epss
			}
			if models.SeverityRank(finding.Severity) > models.SeverityRank(risk.highestSeverity) {
				risk.highestSeverity = finding.Severity
			}
		}
		exposureFinding := false
		switch finding.RuleID {
		case RuleDockerPrivileged, RuleDockerSockMount, RuleDockerRootUser, RuleToxicPublicDocker:
			risk.privileged = true
			addUsed(finding)
		case RuleExposureSensitive, RuleExposurePublicPort, RuleToxicPublicService, RuleToxicPublicSSH:
			exposureFinding = true
			addUsed(finding)
		case RuleSSHRootLogin, RuleSSHPasswordAuth, RuleSSHEmptyPasswords:
			addUsed(finding)
		case RuleFirewallInactive, RuleFirewallDefaultAllow, RuleComplianceAuditdInactive,
			RuleComplianceFapolicydInactive, RuleComplianceMACDisabled:
			risk.missingDefense = true
			addUsed(finding)
		}
		if exposureFinding {
			risk.exposedListener = true
		}
	}
	risk.cves = make([]string, 0, len(cveSet))
	for cve := range cveSet {
		risk.cves = append(risk.cves, cve)
	}
	sort.Strings(risk.cves)
	if entry.input.Snapshot != nil {
		risk.exposedPorts = cloudHostExposedSensitivePorts(entry.input.Snapshot)
		risk.exposedListener = risk.exposedListener || len(risk.exposedPorts) > 0
		for _, container := range entry.input.Snapshot.Facts.Docker.Containers {
			if container.Privileged || container.DockerSock || container.RunningAsRoot {
				risk.privileged = true
				break
			}
		}
		if entry.input.Snapshot.Facts.Compliance != nil && len(entry.input.Snapshot.Facts.Compliance.ExtraUID0Accounts) > 0 {
			risk.rootPrivileged = true
		}
	}
	if risk.privileged {
		risk.rootPrivileged = true
		if models.SeverityRank(risk.highestSeverity) < models.SeverityRank(models.SeverityHigh) {
			risk.highestSeverity = models.SeverityHigh
		}
	}
	if risk.exposedListener {
		if models.SeverityRank(risk.highestSeverity) < models.SeverityRank(models.SeverityHigh) {
			risk.highestSeverity = models.SeverityHigh
		}
	}
	if risk.kev && models.SeverityRank(risk.highestSeverity) < models.SeverityRank(models.SeverityCritical) {
		risk.highestSeverity = models.SeverityCritical
	}
	risk.path1Eligible = len(risk.vulnFindings) > 0 || risk.exposedListener
	risk.compromised = len(risk.vulnFindings) > 0 || risk.exposedListener || risk.privileged
	return risk
}

func cloudHostExposedSensitivePorts(snapshot *models.Snapshot) []int {
	if snapshot == nil {
		return nil
	}
	fwIdx := newFirewallIndex(snapshot.Facts.Firewall)
	seen := make(map[int]struct{})
	for _, socket := range snapshot.Facts.Ports {
		if socket.Port <= 0 || !cloudSensitivePort(socket.Port) {
			continue
		}
		if fwIdx.status(socket) != FirewallStatusExposed {
			continue
		}
		seen[socket.Port] = struct{}{}
	}
	out := make([]int, 0, len(seen))
	for port := range seen {
		out = append(out, port)
	}
	sort.Ints(out)
	return out
}

func cloudSensitivePort(port int) bool {
	switch port {
	case 22, 1433, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 6443, 9200, 10250, 11211, 27017:
		return true
	}
	_, ok := sensitivePortServiceLabels[port]
	return ok
}

func cloudAddHostFinding(parts *graphPathParts, finding models.Finding) {
	id := strings.TrimSpace(finding.ID)
	if id == "" {
		id = strings.TrimSpace(finding.Fingerprint)
	}
	if id != "" {
		parts.findings[id] = struct{}{}
	}
	if text := strings.TrimSpace(finding.Remediation); text != "" {
		parts.addRemediation(text)
	}
}

func cloudAddCloudFinding(parts *graphPathParts, finding models.CloudFinding) {
	if id := strings.TrimSpace(finding.ID); id != "" {
		parts.findings[id] = struct{}{}
	} else if fp := strings.TrimSpace(finding.FindingFingerprint); fp != "" {
		parts.findings[fp] = struct{}{}
	}
	if text := strings.TrimSpace(finding.Remediation); text != "" {
		parts.addRemediation(text)
	}
}

func cloudMergeMetadata(base map[string]any, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for key, value := range base {
		out[key] = value
	}
	for key, value := range extra {
		out[key] = value
	}
	return out
}

func cloudCoverageMetadata(coverage models.CloudCollectorCoverage, caveat string) map[string]any {
	meta := map[string]any{
		"coverage_status":        models.NormalizeCloudCoverageStatus(coverage.Status, coverage.Truncated),
		"coverage_complete":      coverage.IsComplete(),
		"coverage_authoritative": coverage.Authoritative,
		"coverage_truncated":     coverage.Truncated,
	}
	if len(coverage.UnknownDomains) > 0 {
		unknowns := make([]string, 0, len(coverage.UnknownDomains))
		for _, domain := range coverage.UnknownDomains {
			domain = strings.ToLower(strings.TrimSpace(domain))
			if domain != "" {
				unknowns = append(unknowns, domain)
			}
		}
		sort.Strings(unknowns)
		meta["coverage_unknown_domains"] = cloudUniqueStrings(unknowns)
	}
	if caveat != "" {
		meta["coverage_caveat"] = caveat
	}
	return meta
}

func cloudAssetNodeKind(asset models.CloudAsset) string {
	switch asset.Kind {
	case models.CloudAssetKindVMInstance:
		return models.GraphNodeCloudVM
	case models.CloudAssetKindLoadBalancer:
		return models.GraphNodeCloudLB
	case models.CloudAssetKindIAMRole, models.CloudAssetKindServiceAccount:
		return models.GraphNodeCloudIAM
	case models.CloudAssetKindStorageBucket:
		return models.GraphNodeCloudStorage
	case models.CloudAssetKindKMSKey:
		return models.GraphNodeCloudKMS
	case models.CloudAssetKindK8sCluster:
		return models.GraphNodeCloudK8s
	default:
		return models.GraphNodeCloudNetwork
	}
}

func cloudAssetNodeID(asset models.CloudAsset) string {
	prefix := "cloud_asset"
	switch cloudAssetNodeKind(asset) {
	case models.GraphNodeCloudVM:
		prefix = "cloud_vm"
	case models.GraphNodeCloudNetwork:
		prefix = "cloud_network"
	case models.GraphNodeCloudLB:
		prefix = "cloud_lb"
	case models.GraphNodeCloudIAM:
		prefix = "cloud_iam"
	case models.GraphNodeCloudStorage:
		prefix = "cloud_storage"
	case models.GraphNodeCloudKMS:
		prefix = "cloud_kms"
	case models.GraphNodeCloudK8s:
		prefix = "cloud_k8s"
	}
	return prefix + ":" + strings.ToLower(strings.TrimSpace(asset.Provider)) + ":" +
		strings.TrimSpace(asset.AccountID) + ":" + strings.TrimSpace(asset.ID)
}

func cloudAssetLabel(asset models.CloudAsset) string {
	for _, value := range []string{asset.Name, asset.ARNOrURI, asset.InstanceID, asset.ClusterName, asset.ID} {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return "cloud asset"
}

func cloudAssetNode(asset models.CloudAsset, scope string, coverageMeta map[string]any, extra map[string]any) models.GraphNode {
	metadata := map[string]any{
		"provider":       asset.Provider,
		"account_id":     asset.AccountID,
		"region":         asset.Region,
		"asset_id":       asset.ID,
		"asset_kind":     asset.Kind,
		"public_exposed": asset.PublicExposed,
		"exposure_scope": scope,
	}
	if asset.ARNOrURI != "" {
		metadata["arn_or_uri"] = asset.ARNOrURI
	}
	if asset.InstanceID != "" {
		metadata["instance_id"] = asset.InstanceID
	}
	if asset.ClusterName != "" {
		metadata["cluster_name"] = asset.ClusterName
	}
	if len(asset.PublicIPs) > 0 {
		metadata["public_ips"] = append([]string(nil), asset.PublicIPs...)
	}
	if len(asset.PrivateIPs) > 0 {
		metadata["private_ips"] = append([]string(nil), asset.PrivateIPs...)
	}
	if len(asset.RiskFlags) > 0 {
		metadata["risk_flags"] = append([]string(nil), asset.RiskFlags...)
	}
	if len(asset.Labels) > 0 {
		labels := make(map[string]string, len(asset.Labels))
		for key, value := range asset.Labels {
			labels[key] = value
		}
		metadata["labels"] = labels
	}
	metadata = cloudMergeMetadata(metadata, coverageMeta)
	metadata = cloudMergeMetadata(metadata, extra)
	return models.GraphNode{
		ID:       cloudAssetNodeID(asset),
		Kind:     cloudAssetNodeKind(asset),
		Label:    cloudAssetLabel(asset),
		Metadata: metadata,
	}
}

func cloudInternetNode(scope string, coverageMeta map[string]any) models.GraphNode {
	metadata := map[string]any{"exposure_scope": scope}
	metadata = cloudMergeMetadata(metadata, coverageMeta)
	return models.GraphNode{
		ID:       "internet",
		Kind:     models.GraphNodeInternet,
		Label:    "Internet",
		Metadata: metadata,
	}
}

func cloudHostNode(entry *cloudHostEntry, linkage, assetID, scope string, coverageMeta map[string]any) models.GraphNode {
	metadata := map[string]any{
		"hostname":       entry.hostname,
		"exposure_scope": scope,
	}
	if linkage != "" {
		metadata["matched_cloud_linkage"] = linkage
	}
	if assetID != "" {
		metadata["matched_cloud_asset_id"] = assetID
	}
	if len(entry.input.Host.Tags) > 0 {
		metadata["tags"] = cloneGraphTags(entry.input.Host.Tags)
	}
	metadata = cloudMergeMetadata(metadata, coverageMeta)
	return models.GraphNode{
		ID:       "host:" + entry.id,
		Kind:     models.GraphNodeHost,
		Label:    entry.hostname,
		Metadata: metadata,
	}
}

func finalizeCloudAttackPath(parts *graphPathParts, host models.Host, hostname, kind, dedupeKey, title, summary, blastRadius string, severity models.Severity, score int) models.AttackPath {
	nodes := make([]models.GraphNode, 0, len(parts.nodes))
	for _, node := range parts.nodes {
		nodes = append(nodes, node)
	}
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	edges := make([]models.GraphEdge, 0, len(parts.edges))
	for _, edge := range parts.edges {
		edges = append(edges, edge)
	}
	sort.SliceStable(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].To != edges[j].To {
			return edges[i].To < edges[j].To
		}
		return edges[i].Relation < edges[j].Relation
	})
	findingIDs := make([]string, 0, len(parts.findings))
	for id := range parts.findings {
		if id != "" {
			findingIDs = append(findingIDs, id)
		}
	}
	sort.Strings(findingIDs)
	remediation := make([]string, 0, len(parts.remediation))
	for text := range parts.remediation {
		if strings.TrimSpace(text) != "" {
			remediation = append(remediation, text)
		}
	}
	sort.Strings(remediation)
	hostID := strings.TrimSpace(host.ID)
	if hostID == "" {
		hostID = "cloud"
	}
	if strings.TrimSpace(hostname) == "" {
		hostname = strings.TrimSpace(host.Hostname)
	}
	if hostname == "" {
		hostname = hostID
	}
	priorityScore, priorityVersion, _ := ComputeAttackPathPriority(score, host)
	return models.AttackPath{
		ID:              "ap_" + Fingerprint(hostID, kind, dedupeKey)[:16],
		HostID:          hostID,
		Hostname:        hostname,
		HostTags:        cloneGraphTags(host.Tags),
		Severity:        severity,
		Score:           score,
		PriorityScore:   priorityScore,
		PriorityVersion: priorityVersion,
		Kind:            kind,
		Title:           title,
		Summary:         summary,
		BlastRadius:     blastRadius,
		Nodes:           nodes,
		Edges:           edges,
		FindingIDs:      findingIDs,
		Remediation:     remediation,
	}
}

func cloudPathSeverity(severity models.Severity, internetExposed, kev bool, epss float64, rootPrivileged, missingDefense bool) (int, models.Severity) {
	score := graphScore(graphScoreInput{
		Severity:        severity,
		InternetExposed: internetExposed,
		KEV:             kev,
		EPSS:            epss,
		RootPrivileged:  rootPrivileged,
		MissingDefense:  missingDefense,
	})
	pathSeverity := graphSeverity(score, false, kev, severity == models.SeverityCritical && internetExposed)
	if models.SeverityRank(pathSeverity) < models.SeverityRank(severity) {
		pathSeverity = severity
	}
	return score, pathSeverity
}

func cloudAddNode(parts *graphPathParts, node models.GraphNode) string {
	if node.ID == "" {
		return ""
	}
	if _, ok := parts.nodes[node.ID]; !ok && len(parts.nodes) >= maxCloudPathNodes {
		return ""
	}
	return parts.addNode(node)
}

func cloudAddEdge(parts *graphPathParts, from, to, relation string) {
	if from == "" || to == "" || relation == "" {
		return
	}
	if _, ok := parts.nodes[from]; !ok {
		return
	}
	if _, ok := parts.nodes[to]; !ok {
		return
	}
	key := from + "\x00" + to + "\x00" + relation
	if _, ok := parts.edges[key]; !ok && len(parts.edges) >= maxCloudPathEdges {
		return
	}
	parts.addEdge(from, to, relation)
}

func cloudPublicAssetFlags(asset models.CloudAsset) bool {
	if asset.PublicExposed {
		return true
	}
	for _, flag := range asset.RiskFlags {
		lower := strings.ToLower(strings.TrimSpace(flag))
		if lower == "" {
			continue
		}
		if strings.Contains(lower, "public") || strings.Contains(lower, "exposed") ||
			strings.Contains(lower, "0.0.0.0/0") || strings.Contains(lower, "::/0") ||
			strings.Contains(lower, "open_ingress") || lower == "open" || lower == "wildcard" ||
			strings.Contains(lower, "wildcard") {
			return true
		}
	}
	for key, value := range asset.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		lowerValue := strings.ToLower(strings.TrimSpace(value))
		if (strings.Contains(lowerKey, "public") || strings.Contains(lowerKey, "exposed")) &&
			(lowerValue == "true" || lowerValue == "1" || lowerValue == "yes" || lowerValue == "open") {
			return true
		}
	}
	return false
}

func cloudPolicyLabelKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, token := range []string{"policy", "statement", "principal", "action", "permission", "attached"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func cloudStructuredPolicyValue(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return false
	}
	if lower == "*" || strings.Contains(lower, "\"*\"") || strings.Contains(lower, ":*") {
		return true
	}
	if strings.Contains(lower, "administratoraccess") || strings.Contains(lower, "roles/owner") {
		return true
	}
	return lower == "owner" || strings.HasSuffix(lower, "/owner") || strings.HasSuffix(lower, ":owner")
}

func cloudAssetHasRuleFlag(asset models.CloudAsset, needles ...string) bool {
	for _, flag := range asset.RiskFlags {
		lower := strings.ToLower(strings.TrimSpace(flag))
		for _, needle := range needles {
			if strings.Contains(lower, needle) {
				return true
			}
		}
	}
	for key, value := range asset.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		if !strings.Contains(lowerKey, "rule") && !strings.Contains(lowerKey, "check") && !strings.Contains(lowerKey, "flag") {
			continue
		}
		lowerValue := strings.ToLower(strings.TrimSpace(value))
		for _, needle := range needles {
			if strings.Contains(lowerValue, needle) {
				return true
			}
		}
	}
	return false
}

func cloudAssetOpenIngress(asset models.CloudAsset, linked []models.CloudFinding) bool {
	switch asset.Kind {
	case models.CloudAssetKindSecurityGroup, models.CloudAssetKindFirewallRule:
		if cloudPublicAssetFlags(asset) || cloudAssetHasRuleFlag(asset, "ec2-001", "public_ingress", "world_cidr") {
			return true
		}
		for _, finding := range linked {
			if strings.EqualFold(finding.RuleID, "AWS-EC2-001") ||
				evidenceBool(finding.Evidence, "all_ports") && cloudEvidenceHasWorldCIDR(finding.Evidence) {
				return true
			}
		}
	case models.CloudAssetKindLoadBalancer:
		return cloudPublicAssetFlags(asset)
	case models.CloudAssetKindVMInstance:
		return cloudPublicAssetFlags(asset)
	}
	return false
}

func cloudEvidenceHasWorldCIDR(evidence map[string]any) bool {
	if evidence == nil {
		return false
	}
	for _, key := range []string{"open_cidrs", "public_access_cidrs", "cidrs", "ip_ranges", "ipv6_ranges"} {
		for _, value := range graphEvidenceStrings(evidence, key) {
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "0.0.0.0/0", "::/0", "::0/0":
				return true
			}
		}
	}
	for _, key := range []string{"cidr", "cidr_ipv4", "cidr_ipv6"} {
		switch strings.ToLower(strings.TrimSpace(graphEvidenceString(evidence, key))) {
		case "0.0.0.0/0", "::/0", "::0/0":
			return true
		}
	}
	return false
}

func cloudStorageAssetPublic(asset models.CloudAsset, linked []models.CloudFinding) bool {
	if cloudPublicAssetFlags(asset) || cloudAssetHasRuleFlag(asset, "s3-001") {
		return true
	}
	for key, value := range asset.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		lowerValue := strings.ToLower(strings.TrimSpace(value))
		if (strings.Contains(lowerKey, "public_acl") || strings.Contains(lowerKey, "public_policy") ||
			strings.Contains(lowerKey, "public_bucket")) && (lowerValue == "true" || lowerValue == "1" || lowerValue == "yes") {
			return true
		}
	}
	for _, finding := range linked {
		if strings.EqualFold(finding.RuleID, "AWS-S3-001") ||
			evidenceBool(finding.Evidence, "public_acl") || evidenceBool(finding.Evidence, "public_policy") ||
			evidenceBool(finding.Evidence, "public_bucket_policy") {
			return true
		}
	}
	return false
}

func cloudKMSAssetWildcard(asset models.CloudAsset, linked []models.CloudFinding) bool {
	if cloudPublicAssetFlags(asset) || cloudAssetHasRuleFlag(asset, "kms-002") {
		return true
	}
	for _, flag := range asset.RiskFlags {
		lower := strings.ToLower(strings.TrimSpace(flag))
		if strings.Contains(lower, "wildcard") || strings.Contains(lower, "admin") || strings.Contains(lower, "overpriv") {
			return true
		}
	}
	for key, value := range asset.Labels {
		if !cloudPolicyLabelKey(key) && !strings.Contains(strings.ToLower(key), "principal") {
			continue
		}
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		lowerValue := strings.ToLower(strings.TrimSpace(value))
		if cloudStructuredPolicyValue(lowerValue) || strings.Contains(lowerKey, "principal") && strings.Contains(lowerValue, "*") {
			return true
		}
	}
	for _, finding := range linked {
		if strings.EqualFold(finding.RuleID, "AWS-KMS-002") ||
			cloudEvidenceNumber(finding.Evidence, "wildcard_statement_count") > 0 ||
			evidenceBool(finding.Evidence, "public_exposed") {
			return true
		}
	}
	return false
}

func cloudK8sAssetPublic(asset models.CloudAsset, linked []models.CloudFinding) bool {
	if cloudPublicAssetFlags(asset) || cloudAssetHasRuleFlag(asset, "eks-001") {
		return true
	}
	for key, value := range asset.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		lowerValue := strings.ToLower(strings.TrimSpace(value))
		if (strings.Contains(lowerKey, "endpoint_public") || strings.Contains(lowerKey, "public_access")) &&
			(lowerValue == "true" || lowerValue == "1" || lowerValue == "yes") {
			return true
		}
	}
	for _, finding := range linked {
		if strings.EqualFold(finding.RuleID, "AWS-EKS-001") {
			return true
		}
		if evidenceBool(finding.Evidence, "endpoint_public_access") && cloudEvidenceHasWorldCIDR(finding.Evidence) {
			return true
		}
	}
	return false
}

func cloudNetworkAssetForPath(asset models.CloudAsset) bool {
	return asset.Kind == models.CloudAssetKindSecurityGroup || asset.Kind == models.CloudAssetKindFirewallRule ||
		asset.Kind == models.CloudAssetKindLoadBalancer
}

func cloudSameAccountScope(left, right models.CloudAsset) bool {
	if !strings.EqualFold(strings.TrimSpace(left.Provider), strings.TrimSpace(right.Provider)) {
		return false
	}
	if strings.TrimSpace(left.AccountID) != strings.TrimSpace(right.AccountID) {
		return false
	}
	if strings.TrimSpace(left.Region) != "" && strings.TrimSpace(right.Region) != "" &&
		!strings.EqualFold(strings.TrimSpace(left.Region), strings.TrimSpace(right.Region)) {
		return false
	}
	return true
}

func cloudLabelTokensMatchIDs(tokens, ids []string) bool {
	for _, token := range tokens {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if id != "" && strings.EqualFold(token, id) {
				return true
			}
		}
	}
	return false
}

func cloudExplicitNetworkAssociation(network, target models.CloudAsset) bool {
	if cloudNetworkAssociationContradicts(network, target) {
		return false
	}
	targetIDs := cloudAssetIdentifiers(target)
	networkIDs := cloudAssetIdentifiers(network)
	attachmentDeclared := false
	attachmentMatched := false
	resourceMatched := false
	for key, value := range network.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		tokens := cloudLabelTokens(value)
		if len(tokens) == 0 {
			continue
		}
		switch lowerKey {
		case "instance_id", "instance_ids", "target_instance_id", "target_instance_ids", "backend_instance_id",
			"backend_instance_ids", "attached_instance_id", "attached_instance_ids", "attached_to",
			"target_id", "target_ids", "vm_id", "vm_ids", "target", "targets", "member_ids", "members":
			attachmentDeclared = true
			if cloudLabelTokensMatchIDs(tokens, targetIDs) {
				attachmentMatched = true
			}
		case "resource_id", "arn":
			if cloudLabelTokensMatchIDs(tokens, targetIDs) {
				resourceMatched = true
			}
		}
	}
	if attachmentDeclared {
		return attachmentMatched
	}
	if resourceMatched {
		return true
	}
	for key, value := range target.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		switch lowerKey {
		case "security_group_ids", "security_groups", "security_group", "sg_ids", "sg_id",
			"firewall", "firewall_id", "firewall_ids", "network", "network_id", "network_ids",
			"load_balancer", "load_balancer_arn", "load_balancer_id", "load_balancer_ids":
			if cloudLabelTokensMatchIDs(cloudLabelTokens(value), networkIDs) {
				return true
			}
		}
	}
	return false
}

func cloudTargetDeclaresNetworkAssociation(target models.CloudAsset) bool {
	for key, value := range target.Labels {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "security_group_ids", "security_groups", "security_group", "sg_ids", "sg_id",
			"firewall", "firewall_id", "firewall_ids", "network", "network_id", "network_ids",
			"load_balancer", "load_balancer_arn", "load_balancer_id", "load_balancer_ids":
			if len(cloudLabelTokens(value)) > 0 {
				return true
			}
		}
	}
	return false
}

func cloudTargetHasExplicitNetworkAssociation(view *cloudSnapshotView, target models.CloudAsset) bool {
	if cloudTargetDeclaresNetworkAssociation(target) {
		return true
	}
	if view == nil {
		return false
	}
	for _, asset := range view.assets {
		if !cloudNetworkAssetForPath(asset) || !cloudSameAccountScope(asset, target) {
			continue
		}
		if cloudExplicitNetworkAssociation(asset, target) {
			return true
		}
	}
	return false
}

func cloudNetworkAssociationContradicts(network, target models.CloudAsset) bool {
	networkIDs := cloudAssetIdentifiers(network)
	var keys map[string]struct{}
	switch network.Kind {
	case models.CloudAssetKindLoadBalancer:
		keys = map[string]struct{}{"load_balancer": {}, "load_balancer_arn": {}, "load_balancer_id": {}, "load_balancer_ids": {}}
	case models.CloudAssetKindSecurityGroup, models.CloudAssetKindFirewallRule:
		keys = map[string]struct{}{
			"security_group_ids": {}, "security_groups": {}, "security_group": {}, "sg_ids": {}, "sg_id": {},
			"firewall": {}, "firewall_id": {}, "firewall_ids": {}, "network": {}, "network_id": {}, "network_ids": {},
		}
	default:
		return false
	}
	declared := false
	for key, value := range target.Labels {
		if _, ok := keys[strings.ToLower(strings.TrimSpace(key))]; !ok {
			continue
		}
		tokens := cloudLabelTokens(value)
		if len(tokens) == 0 {
			continue
		}
		declared = true
		for _, token := range tokens {
			for _, id := range networkIDs {
				if strings.TrimSpace(id) != "" && strings.EqualFold(token, strings.TrimSpace(id)) {
					return false
				}
			}
		}
	}
	return declared
}

func cloudLabelTokens(value string) []string {
	parts := strings.FieldsFunc(value, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\t', '\n', '\r':
			return true
		}
		return false
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.Trim(part, `"'[]{} `)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func buildCloudNetworkToHostPaths(input CloudAttackPathInput, view *cloudSnapshotView, hostIndex *cloudHostIndex, risks map[string]cloudHostRisk, collector *cloudPathCollector) {
	if view == nil || hostIndex == nil || collector.canceled() || collector.full() {
		return
	}
	scope := "public_cloud_network"
	coverageMeta := cloudCoverageMetadata(view.snapshot.Coverage, view.coverageCaveat)
	networkAssets := make([]models.CloudAsset, 0)
	for _, asset := range view.assets {
		if collector.canceled() || collector.full() {
			return
		}
		if !cloudNetworkAssetForPath(asset) {
			continue
		}
		linked := findingsForAsset(asset, view)
		if cloudAssetOpenIngress(asset, linked) {
			networkAssets = append(networkAssets, asset)
		}
	}
	targetAssets := make([]models.CloudAsset, 0)
	for _, asset := range view.assets {
		if asset.Kind == models.CloudAssetKindVMInstance || asset.Kind == models.CloudAssetKindLoadBalancer ||
			asset.Kind == models.CloudAssetKindK8sCluster {
			targetAssets = append(targetAssets, asset)
		}
	}
	buildPath := func(network, target models.CloudAsset, hostMatch cloudHostMatch, risk cloudHostRisk) {
		if collector.canceled() || collector.full() {
			return
		}
		parts := newGraphPathParts()
		cloudAddNode(parts, cloudInternetNode(scope, coverageMeta))
		networkMeta := map[string]any{
			"linkage":                 "open_ingress",
			"matched_target_asset_id": target.ID,
		}
		networkNode := cloudAssetNode(network, scope, coverageMeta, networkMeta)
		networkID := cloudAddNode(parts, networkNode)
		cloudAddEdge(parts, "internet", networkID, models.GraphEdgeAllowsIngress)
		targetID := networkID
		if target.ID != network.ID || target.Kind != network.Kind {
			targetNode := cloudAssetNode(target, scope, coverageMeta, map[string]any{
				"matched_host_id": hostMatch.host.id,
				"match_linkage":   hostMatch.linkage,
			})
			targetID = cloudAddNode(parts, targetNode)
			cloudAddEdge(parts, networkID, targetID, models.GraphEdgeAllowsIngress)
		}
		hostNode := cloudHostNode(hostMatch.host, hostMatch.linkage, target.ID, scope, coverageMeta)
		hostID := cloudAddNode(parts, hostNode)
		cloudAddEdge(parts, targetID, hostID, models.GraphEdgeMatchesHost)
		for _, finding := range findingsForAsset(network, view) {
			cloudAddCloudFinding(parts, finding)
		}
		for _, finding := range findingsForAsset(target, view) {
			cloudAddCloudFinding(parts, finding)
		}
		for _, finding := range risk.usedFindings {
			cloudAddHostFinding(parts, finding)
		}
		attachCloudHostWeaknesses(parts, hostID, risk, collector.opts)
		iamAssets := cloudIAMAssetsForVM(view, target, true)
		imdsV1 := cloudVMHasIMDSv1(target, findingsForAsset(target, view))
		pivotParts := make([]string, 0)
		if imdsV1 {
			pivotParts = append(pivotParts, "imds_v1")
			parts.addRemediation("Require IMDSv2 on cloud VM instances and disable IMDSv1.")
		}
		for _, iam := range iamAssets {
			if collector.canceled() || collector.full() {
				return
			}
			iamLinked := findingsForAsset(iam, view)
			iamNode := cloudAssetNode(iam, scope, coverageMeta, map[string]any{
				"pivot":               "iam_instance_profile",
				"overprivileged":      cloudIAMAssetOverprivileged(iam, iamLinked),
				"matched_instance_id": target.InstanceID,
			})
			iamID := cloudAddNode(parts, iamNode)
			cloudAddEdge(parts, targetID, iamID, models.GraphEdgeAssumesIdentity)
			for _, finding := range iamLinked {
				cloudAddCloudFinding(parts, finding)
			}
			pivotParts = append(pivotParts, "iam:"+cloudAssetLabel(iam))
			parts.addRemediation("Restrict the instance profile role to least privilege and remove wildcard IAM permissions.")
		}
		if imdsV1 && len(iamAssets) == 0 {
			imdsID := cloudAddNode(parts, models.GraphNode{
				ID:       "misconfig:imds_v1:" + cloudAssetNodeID(target),
				Kind:     models.GraphNodeMisconfig,
				Label:    "IMDSv1 enabled on " + cloudAssetLabel(target),
				Severity: models.SeverityHigh,
				Metadata: cloudMergeMetadata(map[string]any{
					"rule_id":        "AWS-IMDS-001",
					"imds_v1":        true,
					"exposure_scope": scope,
				}, coverageMeta),
			})
			cloudAddEdge(parts, targetID, imdsID, models.GraphEdgeWeakenedBy)
		}
		severity := risk.highestSeverity
		if models.SeverityRank(severity) < models.SeverityRank(models.SeverityHigh) {
			severity = models.SeverityHigh
		}
		for _, finding := range findingsForAsset(network, view) {
			if models.SeverityRank(finding.Severity) > models.SeverityRank(severity) {
				severity = finding.Severity
			}
		}
		score, pathSeverity := cloudPathSeverity(severity, true, risk.kev, risk.epss, risk.rootPrivileged, risk.missingDefense)
		var summaryParts []string
		summaryParts = append(summaryParts, fmt.Sprintf("%s exposes %s to %s via %s (matched to host %s by %s)",
			cloudAssetLabel(network), cloudAssetLabel(target), view.snapshot.Provider, scope,
			hostMatch.host.hostname, hostMatch.linkage))
		if len(risk.cves) > 0 {
			summaryParts = append(summaryParts, "host CVEs: "+cappedJoin(risk.cves, 3))
		}
		if len(risk.exposedPorts) > 0 {
			ports := make([]string, 0, len(risk.exposedPorts))
			for _, port := range risk.exposedPorts {
				ports = append(ports, strconv.Itoa(port))
			}
			summaryParts = append(summaryParts, "sensitive exposed ports: "+strings.Join(ports, ", "))
		}
		if len(pivotParts) > 0 {
			summaryParts = append(summaryParts, "pivot: "+strings.Join(pivotParts, ", "))
		}
		if view.coverageCaveat != "" {
			summaryParts = append(summaryParts, "coverage caveat: "+view.coverageCaveat)
			parts.addRemediation("Resolve cloud posture coverage caveat: " + view.coverageCaveat)
		}
		title := fmt.Sprintf("Public cloud network path to vulnerable host %s", hostMatch.host.hostname)
		if models.SeverityRank(pathSeverity) < models.SeverityRank(models.SeverityHigh) {
			pathSeverity = models.SeverityHigh
		}
		path := finalizeCloudAttackPath(parts, hostMatch.host.input.Host, hostMatch.host.hostname,
			models.AttackPathPublicCloudNetworkToVulnHost,
			"cloudnet:"+network.Provider+"|"+network.AccountID+"|"+network.ID+"|"+
				target.Provider+"|"+target.AccountID+"|"+target.ID+"|"+hostMatch.host.id,
			title, strings.Join(summaryParts, "; "),
			fmt.Sprintf("Remote access from public cloud network to %s via %s", hostMatch.host.hostname, cloudAssetLabel(target)),
			pathSeverity, score)
		collector.add(path)
	}
	networkCount := 0
	for _, network := range networkAssets {
		if collector.canceled() || collector.full() {
			return
		}
		networkCount++
		if networkCount > maxCloudGraphAssets {
			return
		}
		if network.Kind == models.CloudAssetKindLoadBalancer {
			for _, match := range matchCloudAssetToHosts(network, hostIndex, view) {
				risk, ok := risks[match.host.id]
				if !ok || !risk.path1Eligible {
					continue
				}
				buildPath(network, network, match, risk)
				if collector.full() {
					return
				}
			}
		}
		candidates := make([]models.CloudAsset, 0)
		for _, target := range targetAssets {
			if target.ID == network.ID && target.Kind == network.Kind {
				continue
			}
			if !cloudSameAccountScope(network, target) {
				continue
			}
			if cloudNetworkAssociationContradicts(network, target) || !cloudExplicitNetworkAssociation(network, target) {
				continue
			}
			candidates = append(candidates, target)
		}
		for _, target := range candidates {
			if collector.canceled() || collector.full() {
				return
			}
			matches := matchCloudAssetToHosts(target, hostIndex, view)
			for _, match := range matches {
				risk, ok := risks[match.host.id]
				if !ok || !risk.path1Eligible {
					continue
				}
				buildPath(network, target, match, risk)
				if collector.full() {
					return
				}
			}
		}
	}
	for _, asset := range view.assets {
		if collector.canceled() || collector.full() {
			return
		}
		if asset.Kind != models.CloudAssetKindVMInstance || !cloudPublicAssetFlags(asset) {
			continue
		}
		if cloudTargetHasExplicitNetworkAssociation(view, asset) {
			continue
		}
		for _, match := range matchCloudAssetToHosts(asset, hostIndex, view) {
			risk, ok := risks[match.host.id]
			if !ok || !risk.path1Eligible {
				continue
			}
			buildPath(asset, asset, match, risk)
			if collector.full() {
				return
			}
		}
	}
}

func attachCloudHostWeaknesses(parts *graphPathParts, hostID string, risk cloudHostRisk, opts GraphOptions) {
	for _, finding := range risk.vulnFindings {
		cves := graphFindingCVEs(finding)
		if len(cves) == 0 {
			node := graphMisconfigNode(finding.RuleID, finding.Title, finding.Severity, map[string]any{
				"service": finding.Service,
				"port":    finding.Port,
			})
			id := cloudAddNode(parts, node)
			cloudAddEdge(parts, hostID, id, models.GraphEdgeWeakenedBy)
			continue
		}
		kev := finding.KEV || evidenceBool(finding.Evidence, "kev")
		epss := cloudEvidenceNumber(finding.Evidence, "epss_score")
		for _, cve := range cves {
			cveKEV := kev
			if !cveKEV && opts.IsKEV != nil && opts.IsKEV(cve) {
				cveKEV = true
			}
			cveEPSS := epss
			if opts.EPSSScore != nil {
				if score := opts.EPSSScore(cve); score > cveEPSS {
					cveEPSS = score
				}
			}
			node := graphCVENode(cve, finding.Severity, cveKEV, cveEPSS)
			id := cloudAddNode(parts, node)
			cloudAddEdge(parts, hostID, id, models.GraphEdgeVulnerableTo)
		}
	}
	for _, port := range risk.exposedPorts {
		id := cloudAddNode(parts, models.GraphNode{
			ID:       fmt.Sprintf("misconfig:exposed-listener:%d", port),
			Kind:     models.GraphNodeMisconfig,
			Label:    fmt.Sprintf("Sensitive exposed listener on port %d", port),
			Severity: models.SeverityHigh,
			Metadata: map[string]any{
				"port":      port,
				"sensitive": true,
				"rule_id":   "exposed-sensitive-listener",
			},
		})
		cloudAddEdge(parts, hostID, id, models.GraphEdgeWeakenedBy)
	}
	if risk.privileged {
		id := cloudAddNode(parts, models.GraphNode{
			ID:       "misconfig:privileged-container",
			Kind:     models.GraphNodeMisconfig,
			Label:    "Privileged or root container runtime",
			Severity: models.SeverityHigh,
			Metadata: map[string]any{
				"privileged": true,
				"rule_id":    "container-privileged-or-root",
			},
		})
		cloudAddEdge(parts, hostID, id, models.GraphEdgeWeakenedBy)
	}
}

func cloudBlockedIdentityValues(asset models.CloudAsset) []string {
	keys := []string{"service_account", "service_account_email", "iam_role", "role", "role_arn",
		"instance_profile", "instance_profile_arn"}
	values := make([]string, 0)
	for key, value := range asset.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		for _, target := range keys {
			if lowerKey == target {
				if value = strings.TrimSpace(value); value != "" {
					values = append(values, value)
				}
			}
		}
	}
	sort.Strings(values)
	return values
}

func cloudBroadIdentityValue(value string) bool {
	return cloudStructuredPolicyValue(value)
}

func cloudVMHasBroadServiceAccount(asset models.CloudAsset) (bool, string) {
	for _, value := range cloudBlockedIdentityValues(asset) {
		if cloudBroadIdentityValue(value) {
			return true, value
		}
	}
	for _, flag := range asset.RiskFlags {
		lower := strings.ToLower(strings.TrimSpace(flag))
		if strings.Contains(lower, "broad_service_account") || strings.Contains(lower, "overprivileged") ||
			strings.Contains(lower, "wildcard") || lower == "admin" {
			return true, strings.TrimSpace(flag)
		}
	}
	return false, ""
}

func cloudVMHasIMDSv1(asset models.CloudAsset, linked []models.CloudFinding) bool {
	if cloudAssetHasRuleFlag(asset, "imds-001", "imdsv1", "imds_v1", "imds-v1") {
		return true
	}
	for _, flag := range asset.RiskFlags {
		lower := strings.ToLower(strings.TrimSpace(flag))
		if lower == "imds_v1" || lower == "imdsv1" || lower == "imds-v1" || strings.Contains(lower, "imdsv1") ||
			strings.Contains(lower, "imds_v1") {
			return true
		}
	}
	for key, value := range asset.Labels {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		lowerValue := strings.ToLower(strings.TrimSpace(value))
		switch lowerKey {
		case "http_tokens", "imds_http_tokens":
			if lowerValue != "" && lowerValue != "required" {
				return true
			}
		case "imds_v1", "imdsv1":
			if lowerValue == "true" || lowerValue == "1" || lowerValue == "yes" {
				return true
			}
		case "require_imdsv2":
			if lowerValue == "false" || lowerValue == "0" || lowerValue == "no" {
				return true
			}
		}
	}
	for _, finding := range linked {
		if !cloudFindingActive(finding) {
			continue
		}
		if strings.EqualFold(finding.RuleID, "AWS-IMDS-001") {
			return true
		}
		if evidenceBool(finding.Evidence, "imds_v1") {
			return true
		}
		if tokens := strings.ToLower(strings.TrimSpace(graphEvidenceString(finding.Evidence, "http_tokens"))); tokens != "" && tokens != "required" {
			return true
		}
	}
	return false
}

func cloudIAMAssetOverprivileged(asset models.CloudAsset, linked []models.CloudFinding) bool {
	if cloudPublicAssetFlags(asset) || cloudAssetHasRuleFlag(asset, "iam-003") {
		return true
	}
	for _, flag := range asset.RiskFlags {
		lower := strings.ToLower(strings.TrimSpace(flag))
		if strings.Contains(lower, "overpriv") || strings.Contains(lower, "wildcard") ||
			lower == "admin" || lower == "privileged" || strings.Contains(lower, "owner") {
			return true
		}
	}
	for key, value := range asset.Labels {
		if !cloudPolicyLabelKey(key) && !strings.Contains(strings.ToLower(key), "principal") {
			continue
		}
		if cloudStructuredPolicyValue(value) {
			return true
		}
	}
	for _, finding := range linked {
		if !cloudFindingActive(finding) {
			continue
		}
		if strings.EqualFold(finding.RuleID, "AWS-IAM-003") {
			return true
		}
		if cloudEvidenceNumber(finding.Evidence, "wildcard_statement_count") > 0 {
			return true
		}
	}
	return false
}

func cloudNormalizeIdentityValues(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		normalized := strings.ToLower(strings.TrimSpace(value))
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	sort.Strings(out)
	return out
}

func cloudIdentityListContains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func cloudIdentityLeaf(value string) string {
	value = strings.TrimRight(strings.TrimSpace(value), "/")
	if value == "" {
		return ""
	}
	if idx := strings.LastIndexAny(value, "/:"); idx >= 0 && idx+1 < len(value) {
		return strings.TrimSpace(value[idx+1:])
	}
	return ""
}

func cloudIAMCanonicalIdentifiers(iam models.CloudAsset) []string {
	values := []string{iam.ID, iam.ARNOrURI}
	for key, value := range iam.Labels {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "arn", "arn_or_uri", "role_arn", "id", "resource_id", "email", "service_account_email", "client_email":
			values = append(values, value)
		}
	}
	return cloudNormalizeIdentityValues(values)
}

func cloudIAMDisplayNames(iam models.CloudAsset) []string {
	values := []string{iam.Name, cloudIdentityLeaf(iam.ARNOrURI), cloudIdentityLeaf(iam.ID)}
	for key, value := range iam.Labels {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "name", "display_name", "role", "role_name", "service_account", "service_account_name":
			values = append(values, value, cloudIdentityLeaf(value))
		case "arn", "role_arn":
			values = append(values, cloudIdentityLeaf(value))
		}
	}
	return cloudNormalizeIdentityValues(values)
}

func cloudIAMAssetsForVM(view *cloudSnapshotView, vm models.CloudAsset, explicitOnly bool) []models.CloudAsset {
	if view == nil {
		return nil
	}
	iamAssets := make([]models.CloudAsset, 0)
	for _, asset := range view.assets {
		if asset.Kind != models.CloudAssetKindIAMRole && asset.Kind != models.CloudAssetKindServiceAccount {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(asset.Provider), strings.TrimSpace(vm.Provider)) ||
			strings.TrimSpace(asset.AccountID) != strings.TrimSpace(vm.AccountID) {
			continue
		}
		iamAssets = append(iamAssets, asset)
	}
	sort.SliceStable(iamAssets, func(i, j int) bool { return iamAssets[i].ID < iamAssets[j].ID })
	canonicalCounts := view.iamCanonicalCounts
	displayCounts := view.iamDisplayCounts
	explicit := make([]models.CloudAsset, 0)
	vmIdentityValues := cloudBlockedIdentityValues(vm)
	for _, finding := range findingsForAsset(vm, view) {
		for _, key := range []string{"role_arn", "iam_role", "instance_profile", "instance_profile_arn",
			"service_account", "service_account_email"} {
			if value := strings.TrimSpace(cloudEvidenceText(finding.Evidence, key)); value != "" {
				vmIdentityValues = append(vmIdentityValues, value)
			}
		}
	}
	for _, iam := range iamAssets {
		matched := false
		canonicalIDs := cloudIAMCanonicalIdentifiers(iam)
		displayNames := cloudIAMDisplayNames(iam)
		for _, identity := range vmIdentityValues {
			normalized := strings.ToLower(strings.TrimSpace(identity))
			if normalized == "" {
				continue
			}
			if count := canonicalCounts[normalized]; count > 0 {
				if count == 1 && cloudIdentityListContains(canonicalIDs, normalized) {
					matched = true
					break
				}
				continue
			}
			if displayCounts[normalized] == 1 && cloudIdentityListContains(displayNames, normalized) {
				matched = true
				break
			}
		}
		if !matched {
			for key, value := range iam.Labels {
				lowerKey := strings.ToLower(strings.TrimSpace(key))
				switch lowerKey {
				case "instance_id", "instance_ids", "attached_to", "attached_instance", "target", "targets",
					"member_ids", "instances", "resource_id":
					if cloudLabelTokensMatchIDs(cloudLabelTokens(value), cloudAssetIdentifiers(vm)) {
						matched = true
					}
				}
				if matched {
					break
				}
			}
		}
		if matched {
			explicit = append(explicit, iam)
		}
	}
	if len(explicit) > 0 {
		return explicit
	}
	_ = explicitOnly
	return nil
}

func cloudSyntheticHost(asset models.CloudAsset, workspaceID string) models.Host {
	provider := strings.ToLower(strings.TrimSpace(asset.Provider))
	accountID := strings.TrimSpace(asset.AccountID)
	id := "cloud:" + provider + ":" + accountID
	hostname := provider + "/" + accountID
	if provider == "" && accountID == "" {
		id = "cloud:unknown"
		hostname = "unknown"
	}
	return models.Host{
		ID:          id,
		WorkspaceID: workspaceID,
		Hostname:    hostname,
		Tags: map[string]string{
			"cloud.provider":   provider,
			"cloud.account_id": accountID,
		},
	}
}

func buildCloudHostIMDSPaths(view *cloudSnapshotView, hostIndex *cloudHostIndex, risks map[string]cloudHostRisk, collector *cloudPathCollector) {
	if view == nil || hostIndex == nil || collector.canceled() || collector.full() {
		return
	}
	scope := "host_imds_privilege_escalation"
	coverageMeta := cloudCoverageMetadata(view.snapshot.Coverage, view.coverageCaveat)
	for _, asset := range view.assets {
		if collector.canceled() || collector.full() {
			return
		}
		if asset.Kind != models.CloudAssetKindVMInstance {
			continue
		}
		linked := findingsForAsset(asset, view)
		imdsV1 := cloudVMHasIMDSv1(asset, linked)
		broadIdentity, broadValue := cloudVMHasBroadServiceAccount(asset)
		if !imdsV1 && !broadIdentity {
			continue
		}
		for _, match := range matchCloudAssetToHosts(asset, hostIndex, view) {
			if collector.canceled() || collector.full() {
				return
			}
			risk, ok := risks[match.host.id]
			if !ok || !risk.compromised {
				continue
			}
			targets := cloudHostImpactTargets(view, asset, broadIdentity, broadValue)
			for _, target := range targets {
				if collector.canceled() || collector.full() {
					return
				}
				buildCloudHostIMDSPath(view, asset, linked, match, risk, target, imdsV1, broadIdentity,
					broadValue, scope, coverageMeta, collector)
			}
		}
	}
}

type cloudImpactTarget struct {
	asset      models.CloudAsset
	synthetic  bool
	kind       string
	identifier string
	linked     []models.CloudFinding
	severity   models.Severity
	imdsTarget bool
}

func cloudHostImpactTargets(view *cloudSnapshotView, vm models.CloudAsset, broadIdentity bool, broadValue string) []cloudImpactTarget {
	targets := make([]cloudImpactTarget, 0)
	iamAssets := cloudIAMAssetsForVM(view, vm, true)
	seen := make(map[string]struct{})
	for _, iam := range iamAssets {
		iamLinked := findingsForAsset(iam, view)
		overprivileged := cloudIAMAssetOverprivileged(iam, iamLinked)
		if broadIdentity && broadValue != "" {
			for _, id := range cloudAssetIdentifiers(iam) {
				if strings.EqualFold(strings.TrimSpace(id), strings.TrimSpace(broadValue)) {
					overprivileged = true
				}
			}
		}
		if !overprivileged {
			continue
		}
		key := "iam:" + iam.ID
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, cloudImpactTarget{
			asset: iam, kind: "iam", identifier: cloudAssetLabel(iam), linked: iamLinked,
			severity: models.SeverityCritical,
		})
	}
	if len(targets) == 0 && broadIdentity && broadValue != "" {
		synthetic := models.CloudAsset{
			ID:        "synthetic:" + cloudAssetIDToken(vm.Provider, vm.AccountID, "iam_role", broadValue),
			Provider:  vm.Provider,
			AccountID: vm.AccountID,
			Region:    vm.Region,
			Kind:      models.CloudAssetKindIAMRole,
			Name:      broadValue,
			ARNOrURI:  broadValue,
			Labels:    map[string]string{"identity": broadValue},
			RiskFlags: []string{"overprivileged", "wildcard_policy"},
		}
		targets = append(targets, cloudImpactTarget{
			asset: synthetic, synthetic: true, kind: "iam", identifier: broadValue,
			severity: models.SeverityCritical,
		})
	}
	if len(targets) > 0 {
		sort.SliceStable(targets, func(i, j int) bool { return targets[i].identifier < targets[j].identifier })
		return targets
	}
	for _, candidate := range view.assets {
		if !strings.EqualFold(strings.TrimSpace(candidate.Provider), strings.TrimSpace(vm.Provider)) ||
			strings.TrimSpace(candidate.AccountID) != strings.TrimSpace(vm.AccountID) {
			continue
		}
		linked := findingsForAsset(candidate, view)
		switch candidate.Kind {
		case models.CloudAssetKindKMSKey:
			if cloudKMSAssetWildcard(candidate, linked) {
				key := "kms:" + candidate.ID
				if _, ok := seen[key]; !ok {
					seen[key] = struct{}{}
					targets = append(targets, cloudImpactTarget{
						asset: candidate, kind: "kms", identifier: cloudAssetLabel(candidate),
						linked: linked, severity: models.SeverityHigh, imdsTarget: true,
					})
				}
			}
		case models.CloudAssetKindStorageBucket:
			if cloudStorageAssetPublic(candidate, linked) {
				key := "storage:" + candidate.ID
				if _, ok := seen[key]; !ok {
					seen[key] = struct{}{}
					targets = append(targets, cloudImpactTarget{
						asset: candidate, kind: "storage", identifier: cloudAssetLabel(candidate),
						linked: linked, severity: models.SeverityCritical, imdsTarget: true,
					})
				}
			}
		}
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].kind != targets[j].kind {
			return targets[i].kind < targets[j].kind
		}
		return targets[i].identifier < targets[j].identifier
	})
	return targets
}

func cloudAssetIDToken(provider, accountID, kind, value string) string {
	return Fingerprint(provider, accountID, kind, value)
}

func buildCloudHostIMDSPath(view *cloudSnapshotView, vm models.CloudAsset, vmFindings []models.CloudFinding,
	match cloudHostMatch, risk cloudHostRisk, target cloudImpactTarget, imdsV1, broadIdentity bool,
	broadValue, scope string, coverageMeta map[string]any, collector *cloudPathCollector) {
	parts := newGraphPathParts()
	vmExtra := map[string]any{
		"matched_host_id": match.host.id,
		"match_linkage":   match.linkage,
		"imds_v1":         imdsV1,
		"broad_identity":  broadIdentity,
		"exposure_scope":  scope,
	}
	if broadIdentity && broadValue != "" {
		vmExtra["broad_identity_value"] = broadValue
	}
	vmID := cloudAddNode(parts, cloudAssetNode(vm, scope, coverageMeta, vmExtra))
	hostID := cloudAddNode(parts, cloudHostNode(match.host, match.linkage, vm.ID, scope, coverageMeta))
	cloudAddEdge(parts, vmID, hostID, models.GraphEdgeMatchesHost)
	for _, finding := range vmFindings {
		cloudAddCloudFinding(parts, finding)
	}
	for _, finding := range risk.usedFindings {
		cloudAddHostFinding(parts, finding)
	}
	attachCloudHostWeaknesses(parts, hostID, risk, collector.opts)
	targetNode := cloudAssetNode(target.asset, scope, coverageMeta, map[string]any{
		"overprivileged": target.kind == "iam" || cloudAssetNodeKind(target.asset) == models.GraphNodeCloudKMS ||
			cloudAssetNodeKind(target.asset) == models.GraphNodeCloudStorage,
		"matched_instance_id": vm.InstanceID,
	})
	targetID := cloudAddNode(parts, targetNode)
	switch target.kind {
	case "iam":
		cloudAddEdge(parts, hostID, targetID, models.GraphEdgeAssumesIdentity)
		parts.addRemediation("Scope the cloud IAM role or service account to least privilege and remove wildcard or administrator policies.")
	case "kms":
		cloudAddEdge(parts, hostID, targetID, models.GraphEdgeProtectsKey)
		parts.addRemediation("Remove public or wildcard principals from the KMS key policy.")
	case "storage":
		cloudAddEdge(parts, hostID, targetID, models.GraphEdgeExposesStorage)
		parts.addRemediation("Enable cloud storage public access blocks and remove public bucket policies or ACLs.")
	}
	for _, finding := range target.linked {
		cloudAddCloudFinding(parts, finding)
	}
	if imdsV1 {
		parts.addRemediation("Require IMDSv2 on cloud VM instances and disable IMDSv1.")
	}
	if broadIdentity {
		parts.addRemediation("Replace broad VM service account or instance profile permissions with least privilege.")
	}
	if view.coverageCaveat != "" {
		parts.addRemediation("Resolve cloud posture coverage caveat: " + view.coverageCaveat)
	}
	severity := risk.highestSeverity
	if models.SeverityRank(severity) < models.SeverityRank(models.SeverityHigh) {
		severity = models.SeverityHigh
	}
	if models.SeverityRank(target.severity) > models.SeverityRank(severity) {
		severity = target.severity
	}
	score, pathSeverity := cloudPathSeverity(severity, risk.exposedListener || risk.path1Eligible && len(risk.exposedPorts) > 0,
		risk.kev, risk.epss, risk.rootPrivileged, risk.missingDefense)
	summaryParts := []string{fmt.Sprintf("Host %s is exposed to cloud metadata or instance identity escalation via %s (matched by %s)",
		match.host.hostname, cloudAssetLabel(vm), match.linkage)}
	if imdsV1 {
		summaryParts = append(summaryParts, "IMDSv1 is permitted")
	}
	if broadIdentity {
		summaryParts = append(summaryParts, "broad VM service account: "+broadValue)
	}
	if len(risk.cves) > 0 {
		summaryParts = append(summaryParts, "host CVEs: "+cappedJoin(risk.cves, 3))
	}
	if len(risk.exposedPorts) > 0 {
		ports := make([]string, 0, len(risk.exposedPorts))
		for _, port := range risk.exposedPorts {
			ports = append(ports, strconv.Itoa(port))
		}
		summaryParts = append(summaryParts, "sensitive exposed ports: "+strings.Join(ports, ", "))
	}
	if risk.privileged {
		summaryParts = append(summaryParts, "privileged or root container present")
	}
	summaryParts = append(summaryParts, "impact target: "+target.identifier)
	if view.coverageCaveat != "" {
		summaryParts = append(summaryParts, "coverage caveat: "+view.coverageCaveat)
	}
	title := fmt.Sprintf("Compromised host %s can escalate to cloud identity %s", match.host.hostname, target.identifier)
	if target.kind == "kms" {
		title = fmt.Sprintf("Compromised host %s can reach public or wildcard KMS key %s", match.host.hostname, target.identifier)
	} else if target.kind == "storage" {
		title = fmt.Sprintf("Compromised host %s can reach publicly exposed cloud storage %s", match.host.hostname, target.identifier)
	}
	path := finalizeCloudAttackPath(parts, match.host.input.Host, match.host.hostname,
		models.AttackPathHostIMDSToOverprivilegedIAM,
		"imds:"+vm.Provider+"|"+vm.AccountID+"|"+vm.ID+"|"+match.host.id+"|"+target.kind+":"+target.asset.ID,
		title, strings.Join(summaryParts, "; "),
		fmt.Sprintf("Cloud account %s/%s credentials and resources reachable from %s", vm.Provider, vm.AccountID, match.host.hostname),
		pathSeverity, score)
	collector.add(path)
}

func buildCloudStorageExposurePaths(input CloudAttackPathInput, view *cloudSnapshotView, hostIndex *cloudHostIndex, collector *cloudPathCollector) {
	if view == nil || collector.canceled() || collector.full() {
		return
	}
	coverageMeta := cloudCoverageMetadata(view.snapshot.Coverage, view.coverageCaveat)
	for _, asset := range view.assets {
		if collector.canceled() || collector.full() {
			return
		}
		var scope, title, summary, blast, remediation string
		var severity models.Severity
		var relation string
		linked := findingsForAsset(asset, view)
		switch asset.Kind {
		case models.CloudAssetKindStorageBucket:
			if !cloudStorageAssetPublic(asset, linked) {
				continue
			}
			scope = "public_cloud_storage"
			severity = models.SeverityCritical
			relation = models.GraphEdgeExposesStorage
			remediation = "Enable cloud storage public access blocks and remove public bucket policies or ACLs."
			title = fmt.Sprintf("Publicly exposed cloud storage bucket %s in %s/%s", cloudAssetLabel(asset), asset.Provider, asset.AccountID)
			summary = fmt.Sprintf("Cloud storage bucket %s is publicly readable or writable (exposure scope: %s)", cloudAssetLabel(asset), scope)
			blast = fmt.Sprintf("Public read or write access to data stored in %s", cloudAssetLabel(asset))
		case models.CloudAssetKindKMSKey:
			if !cloudKMSAssetWildcard(asset, linked) {
				continue
			}
			scope = "public_cloud_kms"
			severity = models.SeverityHigh
			relation = models.GraphEdgeProtectsKey
			remediation = "Remove public or wildcard principals from the KMS key policy."
			title = fmt.Sprintf("Wildcard or public KMS key %s in %s/%s", cloudAssetLabel(asset), asset.Provider, asset.AccountID)
			summary = fmt.Sprintf("Cloud KMS key %s allows wildcard or public access (exposure scope: %s)", cloudAssetLabel(asset), scope)
			blast = fmt.Sprintf("Public or wildcard cryptographic access to data protected by %s", cloudAssetLabel(asset))
		case models.CloudAssetKindK8sCluster:
			if !cloudK8sAssetPublic(asset, linked) {
				continue
			}
			scope = "public_cloud_kubernetes"
			severity = models.SeverityCritical
			relation = models.GraphEdgeExposesCluster
			remediation = "Enable the private Kubernetes API endpoint and restrict public access CIDRs to trusted networks."
			title = fmt.Sprintf("Publicly exposed Kubernetes API server %s in %s/%s", cloudAssetLabel(asset), asset.Provider, asset.AccountID)
			summary = fmt.Sprintf("Cloud Kubernetes cluster %s exposes its API server publicly (exposure scope: %s)", cloudAssetLabel(asset), scope)
			blast = fmt.Sprintf("Public Kubernetes API access to cluster %s", cloudAssetLabel(asset))
		default:
			continue
		}
		for _, finding := range linked {
			if models.SeverityRank(finding.Severity) > models.SeverityRank(severity) {
				severity = finding.Severity
			}
		}
		parts := newGraphPathParts()
		cloudAddNode(parts, cloudInternetNode(scope, coverageMeta))
		extra := map[string]any{
			"exposure_scope": scope,
			"public_exposed": true,
		}
		if asset.Kind == models.CloudAssetKindK8sCluster && len(input.K8sClusterNames) > 0 {
			for _, name := range input.K8sClusterNames {
				if strings.TrimSpace(name) == strings.TrimSpace(asset.ClusterName) {
					extra["workspace_k8s_cluster"] = true
					break
				}
			}
		}
		assetNodeID := cloudAddNode(parts, cloudAssetNode(asset, scope, coverageMeta, extra))
		cloudAddEdge(parts, "internet", assetNodeID, relation)
		for _, finding := range linked {
			cloudAddCloudFinding(parts, finding)
		}
		if asset.Kind == models.CloudAssetKindK8sCluster && hostIndex != nil {
			for _, match := range matchCloudAssetToHosts(asset, hostIndex, view) {
				hostID := cloudAddNode(parts, cloudHostNode(match.host, match.linkage, asset.ID, scope, coverageMeta))
				cloudAddEdge(parts, assetNodeID, hostID, models.GraphEdgeMatchesHost)
			}
		}
		parts.addRemediation(remediation)
		if view.coverageCaveat != "" {
			summary += "; coverage caveat: " + view.coverageCaveat
			parts.addRemediation("Resolve cloud posture coverage caveat: " + view.coverageCaveat)
		}
		score, pathSeverity := cloudPathSeverity(severity, true, false, 0, false, false)
		host := cloudSyntheticHost(asset, input.WorkspaceID)
		path := finalizeCloudAttackPath(parts, host, host.Hostname, models.AttackPathPublicCloudStorageExposure,
			"cloudexposure:"+asset.Kind+":"+asset.Provider+":"+asset.AccountID+":"+asset.ID,
			title, summary, blast, pathSeverity, score)
		collector.add(path)
	}
}
