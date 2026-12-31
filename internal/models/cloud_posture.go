package models

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	CloudProviderAWS   = "aws"
	CloudProviderGCP   = "gcp"
	CloudProviderAzure = "azure"

	CloudCoverageComplete  = "complete"
	CloudCoveragePartial   = "partial"
	CloudCoverageSkipped   = "skipped"
	CloudCoverageTruncated = "truncated"

	CloudAssetKindIAMRole        = "iam_role"
	CloudAssetKindServiceAccount = "service_account"
	CloudAssetKindStorageBucket  = "storage_bucket"
	CloudAssetKindSecurityGroup  = "security_group"
	CloudAssetKindFirewallRule   = "firewall_rule"
	CloudAssetKindKMSKey         = "kms_key"
	CloudAssetKindVMInstance     = "vm_instance"
	CloudAssetKindK8sCluster     = "k8s_cluster"
	CloudAssetKindLoadBalancer   = "load_balancer"

	GraphNodeCloudNetwork = "cloud_network"
	GraphNodeCloudVM      = "cloud_vm"
	GraphNodeCloudIAM     = "cloud_iam"
	GraphNodeCloudStorage = "cloud_storage"
	GraphNodeCloudKMS     = "cloud_kms"
	GraphNodeCloudK8s     = "cloud_k8s"
	GraphNodeCloudLB      = "cloud_lb"

	GraphEdgeAllowsIngress   = "allows_ingress"
	GraphEdgeMatchesHost     = "matches_host"
	GraphEdgeAssumesIdentity = "assumes_identity"
	GraphEdgeExposesStorage  = "exposes_storage"
	GraphEdgeProtectsKey     = "protects_key"
	GraphEdgeExposesCluster  = "exposes_cluster"

	AttackPathPublicCloudNetworkToVulnHost = "public_cloud_network_to_vuln_host"
	AttackPathHostIMDSToOverprivilegedIAM  = "host_imds_to_overprivileged_cloud_iam"
	AttackPathPublicCloudStorageExposure   = "public_cloud_storage_exposure"

	MaxCloudPostureJSONBytes    = 4 << 20
	MaxCloudAssetsPerSnapshot   = 5000
	MaxCloudFindingsPerSnapshot = 5000
)

var (
	ErrCloudPostureTooLarge = errors.New("cloud posture snapshot exceeds persistence size limit")
	ErrInvalidCloudPosture  = errors.New("invalid cloud posture snapshot")
)

const MaxCloudSnapshotIDLen = 128

func ValidCloudSnapshotID(id string) bool {
	if id == "" || len(id) > MaxCloudSnapshotIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

type CloudCollectorCoverage struct {
	Collector      string            `json:"collector"`
	Status         string            `json:"status"`
	Authoritative  bool              `json:"authoritative"`
	Truncated      bool              `json:"truncated"`
	Error          string            `json:"error,omitempty"`
	Domains        map[string]string `json:"domains,omitempty"`
	UnknownDomains []string          `json:"unknown_domains,omitempty"`
	Capabilities   []string          `json:"capabilities,omitempty"`
}

func isCompleteCloudDomainStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "ok", "observed", CloudCoverageComplete:
		return true
	}
	return false
}

func (c CloudCollectorCoverage) IsComplete() bool {
	if c.Status != CloudCoverageComplete || !c.Authoritative || c.Truncated || len(c.UnknownDomains) != 0 || strings.TrimSpace(c.Error) != "" {
		return false
	}
	for _, status := range c.Domains {
		if !isCompleteCloudDomainStatus(status) {
			return false
		}
	}
	return true
}

type CloudAsset struct {
	ID            string            `json:"id"`
	Provider      string            `json:"provider"`
	AccountID     string            `json:"account_id"`
	Region        string            `json:"region,omitempty"`
	Kind          string            `json:"kind"`
	Name          string            `json:"name,omitempty"`
	ARNOrURI      string            `json:"arn_or_uri,omitempty"`
	PublicExposed bool              `json:"public_exposed"`
	PrivateIPs    []string          `json:"private_ips,omitempty"`
	PublicIPs     []string          `json:"public_ips,omitempty"`
	InstanceID    string            `json:"instance_id,omitempty"`
	ClusterName   string            `json:"cluster_name,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	RiskFlags     []string          `json:"risk_flags,omitempty"`
}

type CloudFinding struct {
	ID                 string         `json:"id,omitempty"`
	RuleID             string         `json:"rule_id"`
	Severity           Severity       `json:"severity"`
	Domain             string         `json:"domain"`
	ResourceID         string         `json:"resource_id"`
	ResourceType       string         `json:"resource_type"`
	Title              string         `json:"title"`
	Description        string         `json:"description,omitempty"`
	Remediation        string         `json:"remediation,omitempty"`
	Evidence           map[string]any `json:"evidence,omitempty"`
	FindingFingerprint string         `json:"finding_fingerprint"`
	Controls           []string       `json:"controls,omitempty"`
	Status             string         `json:"status,omitempty"`
	Collector          string         `json:"collector,omitempty"`
	AccountID          string         `json:"account_id,omitempty"`
}

func (f *CloudFinding) UnmarshalJSON(raw []byte) error {
	type canonical CloudFinding
	var wire struct {
		canonical
		Resource    string `json:"resource"`
		Fingerprint string `json:"fingerprint"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&wire); err != nil {
		return err
	}
	*f = CloudFinding(wire.canonical)
	f.ResourceID = cmp.Or(f.ResourceID, wire.Resource)
	f.FindingFingerprint = cmp.Or(f.FindingFingerprint, wire.Fingerprint)
	return nil
}

type CloudPostureSnapshot struct {
	ID           string                 `json:"id"`
	WorkspaceID  string                 `json:"workspace_id"`
	Provider     string                 `json:"provider"`
	AccountID    string                 `json:"account_id"`
	Region       string                 `json:"region,omitempty"`
	CollectedAt  time.Time              `json:"collected_at"`
	ReceivedAt   time.Time              `json:"received_at"`
	Coverage     CloudCollectorCoverage `json:"coverage"`
	AssetCount   int                    `json:"asset_count"`
	FindingCount int                    `json:"finding_count"`
	Assets       []CloudAsset           `json:"assets,omitempty"`
	Findings     []CloudFinding         `json:"findings,omitempty"`
	ContentHash  string                 `json:"content_hash"`
}

type CloudPostureDrift struct {
	PreviousSnapshotID          string   `json:"previous_snapshot_id"`
	CurrentSnapshotID           string   `json:"current_snapshot_id"`
	Changed                     bool     `json:"changed"`
	AddedFindingFingerprints    []string `json:"added_finding_fingerprints"`
	ResolvedFindingFingerprints []string `json:"resolved_finding_fingerprints"`
	AddedAssetIDs               []string `json:"added_asset_ids"`
	RemovedAssetIDs             []string `json:"removed_asset_ids"`
	CoverageRegressed           bool     `json:"coverage_regressed"`
	CoverageCaveat              string   `json:"coverage_caveat,omitempty"`
}

func ValidCloudProvider(provider string) bool {
	return provider == CloudProviderAWS || provider == CloudProviderGCP || provider == CloudProviderAzure
}

func ValidCloudAssetKind(kind string) bool {
	switch kind {
	case CloudAssetKindIAMRole, CloudAssetKindServiceAccount, CloudAssetKindStorageBucket,
		CloudAssetKindSecurityGroup, CloudAssetKindFirewallRule, CloudAssetKindKMSKey,
		CloudAssetKindVMInstance, CloudAssetKindK8sCluster, CloudAssetKindLoadBalancer:
		return true
	}
	return false
}

func ValidCloudCoverageStatus(status string) bool {
	switch status {
	case CloudCoverageComplete, CloudCoveragePartial, CloudCoverageSkipped, CloudCoverageTruncated:
		return true
	}
	return false
}

func NormalizeCloudCoverageStatus(status string, truncated bool) string {
	if truncated {
		return CloudCoverageTruncated
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "ok", CloudCoverageComplete:
		return CloudCoverageComplete
	case CloudCoverageSkipped:
		return CloudCoverageSkipped
	case CloudCoverageTruncated:
		return CloudCoverageTruncated
	default:
		return CloudCoveragePartial
	}
}

func sensitiveCloudKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	compact := strings.Map(func(r rune) rune {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, key)
	switch compact {
	case "httptokens", "imdshttptokens":
		return false
	}
	for _, suffix := range []string{"_enabled", "_present", "_count", "_created_at", "_age_days"} {
		if strings.HasSuffix(lower, suffix) {
			return false
		}
	}
	for _, name := range []string{"password", "passwd", "secret", "token", "privatekey", "accesskey", "apikey", "authorization", "cookie", "credential"} {
		if strings.Contains(compact, name) {
			return true
		}
	}
	return compact == "auth" || compact == "pwd" || compact == "pass"
}

type cloudScrubber struct {
	err error
}

func invalidCloudControl(r rune, allowWhitespace bool) bool {
	if !unicode.IsControl(r) {
		return false
	}
	return !allowWhitespace || (r != '\t' && r != '\n' && r != '\r')
}

func (c *cloudScrubber) text(value string) string {
	value = secret.ScrubSecrets(value)
	if !utf8.ValidString(value) || strings.IndexFunc(value, func(r rune) bool { return invalidCloudControl(r, false) }) >= 0 {
		c.err = fmt.Errorf("%w: invalid cloud posture text", ErrInvalidCloudPosture)
	}
	return value
}

func (c *cloudScrubber) prose(value string) string {
	value = secret.ScrubSecrets(value)
	if !utf8.ValidString(value) || strings.IndexFunc(value, func(r rune) bool { return invalidCloudControl(r, true) }) >= 0 {
		c.err = fmt.Errorf("%w: invalid cloud posture text", ErrInvalidCloudPosture)
	}
	return value
}

func (c *cloudScrubber) fields(fields ...*string) {
	for _, field := range fields {
		*field = c.text(*field)
	}
}

func (c *cloudScrubber) proseFields(fields ...*string) {
	for _, field := range fields {
		*field = c.prose(*field)
	}
}

func (c *cloudScrubber) list(values []string) []string {
	out := slices.Clone(values)
	for i := range out {
		out[i] = c.text(out[i])
	}
	return out
}

func (c *cloudScrubber) entries(values map[string]string, redact bool) map[string]string {
	if values == nil {
		return nil
	}
	out := make(map[string]string, len(values))
	for k, v := range values {
		if redact && sensitiveCloudKey(k) {
			v = secret.RedactedValue
		}
		out[c.text(k)] = c.text(v)
	}
	if len(out) != len(values) {
		c.err = fmt.Errorf("%w: duplicate cloud metadata key after redaction", ErrInvalidCloudPosture)
	}
	return out
}

func (c *cloudScrubber) scrubJSON(v any) any {
	switch value := v.(type) {
	case string:
		return c.prose(value)
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			if sensitiveCloudKey(k) {
				item = secret.RedactedValue
			}
			out[c.text(k)] = c.scrubJSON(item)
		}
		if len(out) != len(value) {
			c.err = fmt.Errorf("%w: duplicate cloud evidence key after redaction", ErrInvalidCloudPosture)
		}
		return out
	case []any:
		for i, item := range value {
			value[i] = c.scrubJSON(item)
		}
	}
	return v
}

func (c *cloudScrubber) evidence(evidence map[string]any) map[string]any {
	if evidence == nil {
		return nil
	}
	// Canonicalize typed maps and slices before walking the JSON values.
	raw, err := json.Marshal(evidence)
	var data map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err != nil || dec.Decode(&data) != nil {
		c.err = fmt.Errorf("%w: invalid cloud finding evidence", ErrInvalidCloudPosture)
		return nil
	}
	return c.scrubJSON(data).(map[string]any)
}

func scrubCloudSnapshot(s *CloudPostureSnapshot) error {
	var c cloudScrubber
	c.fields(&s.ID, &s.WorkspaceID, &s.Provider, &s.AccountID, &s.Region, &s.ContentHash)
	coverage := &s.Coverage
	c.fields(&coverage.Collector, &coverage.Status)
	c.proseFields(&coverage.Error)
	coverage.Domains = c.entries(coverage.Domains, false)
	coverage.UnknownDomains = c.list(coverage.UnknownDomains)
	coverage.Capabilities = c.list(coverage.Capabilities)
	s.Assets = slices.Clone(s.Assets)
	for i := range s.Assets {
		a := &s.Assets[i]
		c.fields(&a.ID, &a.Provider, &a.AccountID, &a.Region, &a.Kind, &a.Name, &a.ARNOrURI, &a.InstanceID, &a.ClusterName)
		a.PrivateIPs = c.list(a.PrivateIPs)
		a.PublicIPs = c.list(a.PublicIPs)
		a.RiskFlags = c.list(a.RiskFlags)
		a.Labels = c.entries(a.Labels, true)
	}
	s.Findings = slices.Clone(s.Findings)
	for i := range s.Findings {
		f := &s.Findings[i]
		c.fields(&f.ID, &f.RuleID, (*string)(&f.Severity), &f.Domain, &f.ResourceID, &f.ResourceType,
			&f.FindingFingerprint, &f.Status, &f.Collector, &f.AccountID)
		c.proseFields(&f.Title, &f.Description, &f.Remediation)
		f.Controls = c.list(f.Controls)
		f.Evidence = c.evidence(f.Evidence)
	}
	return c.err
}

func ScrubCloudPostureSnapshot(s *CloudPostureSnapshot) {
	if s != nil {
		_ = scrubCloudSnapshot(s)
	}
}

func cloudToken(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func trimCompactCloudStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func normalizeCloudContent(s *CloudPostureSnapshot) error {
	if len(s.Assets) > MaxCloudAssetsPerSnapshot || len(s.Findings) > MaxCloudFindingsPerSnapshot {
		return ErrCloudPostureTooLarge
	}
	if err := scrubCloudSnapshot(s); err != nil {
		return err
	}
	s.Provider = cloudToken(s.Provider)
	s.AccountID = strings.TrimSpace(s.AccountID)
	s.Region = strings.TrimSpace(s.Region)
	if !ValidCloudProvider(s.Provider) || s.AccountID == "" || len(s.AccountID) > 512 || len(s.Region) > 512 {
		return fmt.Errorf("%w: invalid cloud provider, account or region", ErrInvalidCloudPosture)
	}
	c := &s.Coverage
	if s.AssetCount > len(s.Assets) || s.FindingCount > len(s.Findings) {
		c.Truncated = true
	}
	c.Status = NormalizeCloudCoverageStatus(c.Status, c.Truncated)
	c.Truncated = c.Status == CloudCoverageTruncated
	for k, v := range c.Domains {
		c.Domains[k] = cloudToken(v)
		if isCompleteCloudDomainStatus(c.Domains[k]) {
			c.Domains[k] = CloudCoverageComplete
		}
	}
	c.UnknownDomains = trimCompactCloudStrings(c.UnknownDomains)
	c.Capabilities = trimCompactCloudStrings(c.Capabilities)
	if c.Status == CloudCoverageComplete && !c.IsComplete() {
		c.Status = CloudCoveragePartial
	}
	for i := range s.Assets {
		a := &s.Assets[i]
		a.ID = strings.TrimSpace(a.ID)
		a.Provider = cmp.Or(cloudToken(a.Provider), s.Provider)
		a.AccountID = cmp.Or(strings.TrimSpace(a.AccountID), s.AccountID)
		a.Region = cmp.Or(strings.TrimSpace(a.Region), s.Region)
		a.Kind = cloudToken(a.Kind)
		if a.ID == "" || !ValidCloudAssetKind(a.Kind) || a.Provider != s.Provider || a.AccountID != s.AccountID {
			return fmt.Errorf("%w: invalid cloud asset at index %d", ErrInvalidCloudPosture, i)
		}
		a.PrivateIPs = trimCompactCloudStrings(a.PrivateIPs)
		a.PublicIPs = trimCompactCloudStrings(a.PublicIPs)
		a.RiskFlags = trimCompactCloudStrings(a.RiskFlags)
	}
	for i := range s.Findings {
		f := &s.Findings[i]
		f.RuleID = strings.TrimSpace(f.RuleID)
		f.ResourceID = strings.TrimSpace(f.ResourceID)
		f.AccountID = cmp.Or(strings.TrimSpace(f.AccountID), s.AccountID)
		f.Severity = Severity(cloudToken(string(f.Severity)))
		if f.Severity == "" || f.Severity == "informational" {
			f.Severity = SeverityInfo
		}
		if SeverityRank(f.Severity) == 0 || f.AccountID != s.AccountID {
			return fmt.Errorf("%w: invalid cloud finding at index %d", ErrInvalidCloudPosture, i)
		}
		f.Status = cmp.Or(cloudToken(f.Status), "open")
		f.FindingFingerprint = strings.TrimSpace(f.FindingFingerprint)
		if f.FindingFingerprint == "" {
			if f.RuleID == "" && f.ID == "" {
				return fmt.Errorf("%w: missing cloud finding identity at index %d", ErrInvalidCloudPosture, i)
			}
			identity := []string{s.Provider, s.AccountID, s.Region, cmp.Or(f.RuleID, f.ID), f.ResourceType, cmp.Or(f.ResourceID, f.ID)}
			raw, _ := json.Marshal(identity)
			f.FindingFingerprint = cloudDigest(raw)
		}
		f.Controls = trimCompactCloudStrings(f.Controls)
	}
	s.AssetCount, s.FindingCount = len(s.Assets), len(s.Findings)
	return nil
}

func cloudDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func sortedCloudRecords[T any](records []T) []json.RawMessage {
	rows := make([]json.RawMessage, len(records))
	for i, record := range records {
		rows[i], _ = json.Marshal(record)
	}
	slices.SortFunc(rows, func(a, b json.RawMessage) int { return bytes.Compare(a, b) })
	return rows
}

func cloudContentHash(s CloudPostureSnapshot) string {
	content := struct {
		Provider  string                 `json:"provider"`
		AccountID string                 `json:"account_id"`
		Region    string                 `json:"region"`
		Coverage  CloudCollectorCoverage `json:"coverage"`
		Assets    []json.RawMessage      `json:"assets"`
		Findings  []json.RawMessage      `json:"findings"`
	}{s.Provider, s.AccountID, s.Region, s.Coverage, sortedCloudRecords(s.Assets), sortedCloudRecords(s.Findings)}
	raw, _ := json.Marshal(content)
	return cloudDigest(raw)
}

func ComputeCloudPostureContentHash(s CloudPostureSnapshot) string {
	s.ID, s.WorkspaceID, s.ContentHash = "", "", ""
	if normalizeCloudContent(&s) != nil {
		return ""
	}
	return cloudContentHash(s)
}

func NormalizeAndValidateCloudSnapshot(s *CloudPostureSnapshot) error {
	if s == nil {
		return fmt.Errorf("%w: missing cloud posture snapshot", ErrInvalidCloudPosture)
	}
	if err := normalizeCloudContent(s); err != nil {
		return err
	}
	s.ContentHash = cloudContentHash(*s)
	raw, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("%w: invalid cloud posture JSON", ErrInvalidCloudPosture)
	}
	if len(raw) > MaxCloudPostureJSONBytes {
		return ErrCloudPostureTooLarge
	}
	return nil
}

type cloudScan struct {
	CloudPostureSnapshot
	RawCoverage json.RawMessage `json:"coverage"`
	RawAssets   json.RawMessage `json:"assets"`
	RawFindings json.RawMessage `json:"findings"`
	Schema      string          `json:"schema"`
	Scanner     string          `json:"scanner"`
	Report      *struct {
		CloudCollectorCoverage
		CollectedAt time.Time `json:"collected_at"`
		Observation *struct {
			ObservedAt time.Time `json:"observed_at"`
		} `json:"observation"`
	} `json:"collector_report"`
	Summary struct {
		AccountID      string   `json:"account_id"`
		ProjectID      string   `json:"project_id"`
		SubscriptionID string   `json:"subscription_id"`
		Region         string   `json:"region"`
		UnknownDomains []string `json:"unknown_domains"`
		Status         string   `json:"status"`
		Authoritative  *bool    `json:"authoritative"`
		Complete       *bool    `json:"complete"`
		Truncated      bool     `json:"truncated"`
		FindingCount   *int     `json:"finding_count"`
	} `json:"summary"`
}

// Stop before allocating a large slice for a scan containing many small records.
func decodeCloudRecords[T any](raw json.RawMessage, limit int) ([]T, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('[') {
		return nil, fmt.Errorf("%w: expected a cloud scan array", ErrInvalidCloudPosture)
	}
	out := make([]T, 0)
	for dec.More() {
		if len(out) >= limit {
			return nil, ErrCloudPostureTooLarge
		}
		var item T
		if err := dec.Decode(&item); err != nil {
			return nil, fmt.Errorf("%w: invalid cloud scan record", ErrInvalidCloudPosture)
		}
		out = append(out, item)
	}
	return out, nil
}

func mergeCloudCoverageStatus(a, b string) string {
	aEmpty, bEmpty := strings.TrimSpace(a) == "", strings.TrimSpace(b) == ""
	if aEmpty {
		return b
	}
	if bEmpty {
		return a
	}
	na := NormalizeCloudCoverageStatus(a, false)
	nb := NormalizeCloudCoverageStatus(b, false)
	if na == CloudCoverageTruncated || nb == CloudCoverageTruncated {
		return CloudCoverageTruncated
	}
	if na == CloudCoverageSkipped || nb == CloudCoverageSkipped {
		return CloudCoverageSkipped
	}
	if na == CloudCoveragePartial || nb == CloudCoveragePartial {
		return CloudCoveragePartial
	}
	return CloudCoverageComplete
}

func (scan *cloudScan) importCoverage() {
	c := &scan.Coverage
	hasTopCoverage := len(bytes.TrimSpace(scan.RawCoverage)) > 0 && !bytes.Equal(bytes.TrimSpace(scan.RawCoverage), []byte("null"))
	if report := scan.Report; report != nil {
		rep := report.CloudCollectorCoverage
		for k, status := range rep.Domains {
			if status == "observed" {
				rep.Domains[k] = CloudCoverageComplete
			}
		}
		if scan.CollectedAt.IsZero() {
			scan.CollectedAt = report.CollectedAt
			if scan.CollectedAt.IsZero() && report.Observation != nil {
				scan.CollectedAt = report.Observation.ObservedAt
			}
		}
		if !hasTopCoverage {
			*c = rep
		} else {
			c.Collector = cmp.Or(c.Collector, rep.Collector)
			c.Truncated = c.Truncated || rep.Truncated ||
				NormalizeCloudCoverageStatus(c.Status, c.Truncated) == CloudCoverageTruncated ||
				NormalizeCloudCoverageStatus(rep.Status, rep.Truncated) == CloudCoverageTruncated
			c.Status = mergeCloudCoverageStatus(c.Status, rep.Status)
			if c.Truncated {
				c.Status = CloudCoverageTruncated
			}
			c.Authoritative = c.Authoritative && rep.Authoritative
			c.Error = cmp.Or(strings.TrimSpace(c.Error), strings.TrimSpace(rep.Error))
			if len(rep.Domains) > 0 {
				if c.Domains == nil {
					c.Domains = make(map[string]string, len(rep.Domains))
				}
				for k, v := range rep.Domains {
					if prev, ok := c.Domains[k]; !ok || isCompleteCloudDomainStatus(prev) {
						c.Domains[k] = v
					}
				}
			}
			c.UnknownDomains = append(c.UnknownDomains, rep.UnknownDomains...)
			c.Capabilities = append(c.Capabilities, rep.Capabilities...)
		}
	}
	summary := scan.Summary
	c.Collector = cmp.Or(c.Collector, scan.Scanner)
	c.UnknownDomains = append(c.UnknownDomains, summary.UnknownDomains...)
	c.Truncated = c.Truncated || NormalizeCloudCoverageStatus(summary.Status, summary.Truncated) == CloudCoverageTruncated
	if summary.Status != "" {
		c.Status = mergeCloudCoverageStatus(c.Status, summary.Status)
	}
	if c.Truncated {
		c.Status = CloudCoverageTruncated
	}
	if summary.Authoritative != nil && !*summary.Authoritative || summary.Complete != nil && !*summary.Complete {
		c.Authoritative = false
	}
	if summary.FindingCount != nil && *summary.FindingCount != len(scan.Findings) {
		c.Truncated = true
		c.Status = CloudCoverageTruncated
	}
}

func ParseCloudPluginScanJSON(raw []byte, defaultProvider, defaultAccount, defaultRegion string) (*CloudPostureSnapshot, error) {
	if len(raw) > MaxCloudPostureJSONBytes {
		return nil, ErrCloudPostureTooLarge
	}
	var scan cloudScan
	if !utf8.Valid(raw) || json.Unmarshal(raw, &scan) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, fmt.Errorf("%w: invalid cloud scan JSON", ErrInvalidCloudPosture)
	}
	s := &scan.CloudPostureSnapshot
	if len(bytes.TrimSpace(scan.RawCoverage)) > 0 && !bytes.Equal(bytes.TrimSpace(scan.RawCoverage), []byte("null")) {
		if json.Unmarshal(scan.RawCoverage, &s.Coverage) != nil {
			return nil, fmt.Errorf("%w: invalid cloud coverage JSON", ErrInvalidCloudPosture)
		}
	}
	if scan.Schema != "" && scan.Schema != "vulnfrog.scan.v1" {
		return nil, fmt.Errorf("%w: unsupported cloud scan schema", ErrInvalidCloudPosture)
	}
	var err error
	s.Assets, err = decodeCloudRecords[CloudAsset](scan.RawAssets, MaxCloudAssetsPerSnapshot)
	if err != nil {
		return nil, err
	}
	s.Findings, err = decodeCloudRecords[CloudFinding](scan.RawFindings, MaxCloudFindingsPerSnapshot)
	if err != nil {
		return nil, err
	}
	plugin := scan.Schema == "vulnfrog.scan.v1" || scan.Report != nil || scan.Scanner != ""
	hasSummary := scan.Summary.Status != "" || scan.Summary.Authoritative != nil || scan.Summary.Complete != nil ||
		scan.Summary.Truncated || scan.Summary.FindingCount != nil || len(scan.Summary.UnknownDomains) > 0
	if plugin || hasSummary {
		scan.importCoverage()
	}
	if plugin {
		scanner := cloudToken(cmp.Or(scan.Scanner, s.Coverage.Collector))
		provider := strings.TrimSuffix(strings.TrimPrefix(scanner, "cloud-"), "-cspm")
		if ValidCloudProvider(provider) {
			if s.Provider != "" && cloudToken(s.Provider) != provider {
				return nil, fmt.Errorf("%w: cloud scan provider mismatch", ErrInvalidCloudPosture)
			}
			s.Provider = provider
		}
		account := cmp.Or(scan.Summary.AccountID, scan.Summary.ProjectID, scan.Summary.SubscriptionID)
		if account != "" && s.AccountID != "" && account != s.AccountID {
			return nil, fmt.Errorf("%w: cloud scan account mismatch", ErrInvalidCloudPosture)
		}
		s.AccountID = cmp.Or(s.AccountID, account)
		s.Region = cmp.Or(s.Region, scan.Summary.Region)
		if s.AccountID == "" {
			for _, finding := range s.Findings {
				if finding.AccountID != "" {
					s.AccountID = finding.AccountID
					break
				}
			}
		}
	}
	s.Provider = cmp.Or(s.Provider, defaultProvider)
	s.AccountID = cmp.Or(s.AccountID, defaultAccount)
	s.Region = cmp.Or(s.Region, defaultRegion)
	if plugin && s.Assets == nil {
		s.Assets = cloudReportedAssets(s.Findings)
	}
	if err := NormalizeAndValidateCloudSnapshot(s); err != nil {
		return nil, err
	}
	result := *s
	return &result, nil
}

func reportedAssetKind(f CloudFinding) string {
	kind := cloudToken(f.ResourceType)
	if ValidCloudAssetKind(kind) {
		return kind
	}
	switch kind {
	case "aws_iam_role":
		return CloudAssetKindIAMRole
	case "gcp_service_account", "gcp_iam_service_account", "azure_managed_identity":
		return CloudAssetKindServiceAccount
	case "aws_s3_bucket", "s3_bucket", "gcp_storage_bucket", "gcp_gcs_bucket", "azure_storage_container", "azure_blob_container":
		return CloudAssetKindStorageBucket
	case "aws_ec2_security_group", "aws_security_group", "azure_network_security_group", "azure_nsg":
		return CloudAssetKindSecurityGroup
	case "gcp_compute_firewall", "gcp_firewall_rule", "gcp_vpc_firewall", "azure_nsg_rule":
		return CloudAssetKindFirewallRule
	case "aws_kms_key", "gcp_kms_key", "gcp_kms_crypto_key", "azure_key_vault_key":
		return CloudAssetKindKMSKey
	case "aws_ec2_instance", "gcp_compute_instance", "azure_virtual_machine", "azure_vm":
		return CloudAssetKindVMInstance
	case "aws_eks_cluster", "gcp_gke_cluster", "azure_aks_cluster":
		return CloudAssetKindK8sCluster
	case "aws_load_balancer", "gcp_load_balancer", "azure_load_balancer":
		return CloudAssetKindLoadBalancer
	case "":
		switch f.RuleID {
		case "AWS-S3-001", "AWS-S3-002", "AWS-S3-003":
			return CloudAssetKindStorageBucket
		case "AWS-EC2-001", "AWS-EC2-002":
			return CloudAssetKindSecurityGroup
		case "AWS-KMS-001", "AWS-KMS-002":
			return CloudAssetKindKMSKey
		case "AWS-IMDS-001":
			return CloudAssetKindVMInstance
		case "AWS-EKS-001", "AWS-EKS-002":
			return CloudAssetKindK8sCluster
		}
	}
	return ""
}

func cloudEvidenceNumber(evidence map[string]any, key string) float64 {
	if evidence == nil {
		return 0
	}
	switch v := evidence[key].(type) {
	case json.Number:
		f, _ := v.Float64()
		return f
	case float64:
		return v
	case float32:
		return float64(v)
	case int:
		return float64(v)
	case int64:
		return float64(v)
	}
	return 0
}

func cloudEvidenceStrings(evidence map[string]any, keys ...string) []string {
	var out []string
	for _, key := range keys {
		switch raw := evidence[key].(type) {
		case string:
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				out = append(out, trimmed)
			}
		case []string:
			for _, item := range raw {
				if trimmed := strings.TrimSpace(item); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		case []any:
			for _, item := range raw {
				if s, ok := item.(string); ok {
					if trimmed := strings.TrimSpace(s); trimmed != "" {
						out = append(out, trimmed)
					}
				}
			}
		}
	}
	return out
}

func cloudResourceLeaf(raw, marker string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if idx := strings.LastIndex(raw, marker); idx >= 0 {
		return strings.TrimSpace(raw[idx+len(marker):])
	}
	return raw
}

func cloudReportedAssets(findings []CloudFinding) []CloudAsset {
	byID := make(map[string]CloudAsset)
	for _, f := range findings {
		kind, id := reportedAssetKind(f), strings.TrimSpace(f.ResourceID)
		if kind == "" || id == "" {
			continue
		}
		switch id {
		case "unknown-bucket", "unknown-security-group", "unknown-kms-key", "unknown-instance", "unknown-eks-cluster":
			continue
		}
		a, exists := byID[id]
		if exists && a.Kind != kind {
			byID[id] = CloudAsset{}
			continue
		}
		a.ID, a.Kind = id, kind
		if strings.HasPrefix(id, "arn:") || strings.Contains(id, "://") {
			a.ARNOrURI = id
		}
		if region, _ := f.Evidence["region"].(string); a.Region == "" && strings.TrimSpace(region) != "" {
			a.Region = strings.TrimSpace(region)
		}
		for _, field := range []string{"public_exposed", "public_acl", "public_bucket_policy", "endpoint_public_access", "public_access"} {
			if value, ok := f.Evidence[field].(bool); ok && value {
				a.PublicExposed = true
			}
		}
		for _, field := range []string{"name", "bucket_name", "group_name", "cluster_name"} {
			if name, _ := f.Evidence[field].(string); name != "" && (a.Name == "" || name < a.Name) {
				a.Name = name
			}
		}
		a.PrivateIPs = append(a.PrivateIPs, cloudEvidenceStrings(f.Evidence, "private_ip", "private_ips")...)
		a.PublicIPs = append(a.PublicIPs, cloudEvidenceStrings(f.Evidence, "public_ip", "public_ips")...)
		switch kind {
		case CloudAssetKindVMInstance:
			if inst, _ := f.Evidence["instance_id"].(string); strings.TrimSpace(inst) != "" {
				a.InstanceID = cloudResourceLeaf(inst, ":instance/")
				if strings.Contains(a.InstanceID, "/") {
					a.InstanceID = cloudResourceLeaf(a.InstanceID, "/")
				}
			} else if a.InstanceID == "" {
				a.InstanceID = cloudResourceLeaf(id, "/")
			}
			if tok, _ := f.Evidence["http_tokens"].(string); strings.EqualFold(strings.TrimSpace(tok), "optional") || strings.EqualFold(f.RuleID, "AWS-IMDS-001") {
				a.RiskFlags = append(a.RiskFlags, "imds_v1")
			}
		case CloudAssetKindK8sCluster:
			if name, _ := f.Evidence["cluster_name"].(string); strings.TrimSpace(name) != "" {
				a.ClusterName = strings.TrimSpace(name)
			} else if a.ClusterName == "" {
				a.ClusterName = cmp.Or(a.Name, cloudResourceLeaf(id, "/"))
			}
			if strings.EqualFold(f.RuleID, "AWS-EKS-001") || a.PublicExposed {
				a.PublicExposed = true
				a.RiskFlags = append(a.RiskFlags, "public_api")
			}
		case CloudAssetKindSecurityGroup, CloudAssetKindFirewallRule:
			if strings.EqualFold(f.RuleID, "AWS-EC2-001") || len(cloudEvidenceStrings(f.Evidence, "open_cidrs", "public_cidrs")) > 0 || cloudEvidenceNumber(f.Evidence, "exposed_rule_count") > 0 {
				a.PublicExposed = true
				a.RiskFlags = append(a.RiskFlags, "public_ingress")
			}
		case CloudAssetKindStorageBucket:
			if strings.EqualFold(f.RuleID, "AWS-S3-001") || a.PublicExposed {
				a.PublicExposed = true
				a.RiskFlags = append(a.RiskFlags, "public_exposed")
			}
		case CloudAssetKindKMSKey:
			if strings.EqualFold(f.RuleID, "AWS-KMS-002") || cloudEvidenceNumber(f.Evidence, "wildcard_statement_count") > 0 {
				a.PublicExposed = true
				a.RiskFlags = append(a.RiskFlags, "wildcard_principal")
			}
		case CloudAssetKindIAMRole, CloudAssetKindServiceAccount:
			if strings.EqualFold(f.RuleID, "AWS-IAM-003") || cloudEvidenceNumber(f.Evidence, "wildcard_statement_count") > 0 {
				a.RiskFlags = append(a.RiskFlags, "overprivileged", "wildcard_policy")
			}
		}
		byID[id] = a
	}
	var assets []CloudAsset
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		if a := byID[id]; a.Kind != "" {
			assets = append(assets, a)
		}
	}
	return assets
}

func (c CloudCollectorCoverage) Caveat() string {
	if c.IsComplete() {
		return ""
	}
	status := NormalizeCloudCoverageStatus(c.Status, c.Truncated)
	if status == CloudCoverageComplete {
		status = CloudCoveragePartial
	}
	domains := slices.Clone(c.UnknownDomains)
	for k, state := range c.Domains {
		if !isCompleteCloudDomainStatus(state) {
			domains = append(domains, k)
		}
	}
	slices.Sort(domains)
	var reasons []string
	if !c.Authoritative {
		reasons = append(reasons, "non-authoritative collection")
	}
	if strings.TrimSpace(c.Error) != "" {
		reasons = append(reasons, "collector error")
	}
	if len(domains) != 0 {
		reasons = append(reasons, "unknown or incomplete domains include "+secret.ScrubSecrets(strings.Join(slices.Compact(domains), ", ")))
	}
	if len(reasons) != 0 {
		status += " (" + strings.Join(reasons, ", ") + ")"
	}
	return "Cloud coverage is " + status + ". Missing evidence cannot confirm removal or resolution."
}

func cloudIDs(s *CloudPostureSnapshot) (findings, assets map[string]bool) {
	findings, assets = make(map[string]bool), make(map[string]bool)
	if s != nil {
		for _, f := range s.Findings {
			if f.FindingFingerprint != "" {
				findings[f.FindingFingerprint] = true
			}
		}
		for _, a := range s.Assets {
			if a.ID != "" {
				assets[a.ID] = true
			}
		}
	}
	return findings, assets
}

func cloudDifference(a, b map[string]bool) []string {
	diff := []string{}
	for id := range a {
		if !b[id] {
			diff = append(diff, id)
		}
	}
	slices.Sort(diff)
	return diff
}

func cloudCoverageRank(c CloudCollectorCoverage) int {
	if c.IsComplete() {
		return 3
	}
	switch NormalizeCloudCoverageStatus(c.Status, c.Truncated) {
	case CloudCoveragePartial:
		return 2
	case CloudCoverageTruncated:
		return 1
	default:
		return 0
	}
}

func cloudIncompleteDomainCount(c CloudCollectorCoverage) int {
	seen := make(map[string]bool)
	for _, d := range c.UnknownDomains {
		if trimmed := cloudToken(d); trimmed != "" {
			seen[trimmed] = true
		}
	}
	for k, state := range c.Domains {
		if !isCompleteCloudDomainStatus(state) {
			seen[cloudToken(k)] = true
		}
	}
	return len(seen)
}

func ComputeCloudPostureDrift(prev, curr *CloudPostureSnapshot) CloudPostureDrift {
	d := CloudPostureDrift{
		AddedFindingFingerprints:    []string{},
		ResolvedFindingFingerprints: []string{},
		AddedAssetIDs:               []string{},
		RemovedAssetIDs:             []string{},
	}
	if prev != nil {
		d.PreviousSnapshotID = prev.ID
	}
	if curr == nil {
		d.CoverageCaveat = "No current cloud snapshot is available."
		d.CoverageRegressed = prev != nil && prev.Coverage.IsComplete()
		d.Changed = d.CoverageRegressed
		return d
	}
	d.CurrentSnapshotID = curr.ID
	if prev != nil && (prev.WorkspaceID != curr.WorkspaceID || prev.Provider != curr.Provider || prev.AccountID != curr.AccountID || prev.Region != curr.Region) {
		d.CoverageCaveat = "Cloud snapshots have different scopes and cannot be compared."
		return d
	}
	for _, s := range []*CloudPostureSnapshot{prev, curr} {
		if s != nil && (s.AssetCount > len(s.Assets) || s.FindingCount > len(s.Findings)) {
			d.CoverageCaveat = "Cloud drift requires full snapshots."
			return d
		}
	}
	before, oldAssets := cloudIDs(prev)
	after, newAssets := cloudIDs(curr)
	d.AddedFindingFingerprints = cloudDifference(after, before)
	d.AddedAssetIDs = cloudDifference(newAssets, oldAssets)
	coverage := curr.Coverage
	coverage.UnknownDomains = slices.Clone(curr.Coverage.UnknownDomains)
	if prev != nil {
		for domain := range prev.Coverage.Domains {
			if _, present := coverage.Domains[domain]; !present {
				coverage.UnknownDomains = append(coverage.UnknownDomains, domain)
			}
		}
	}
	if coverage.IsComplete() {
		d.ResolvedFindingFingerprints = cloudDifference(before, after)
		d.RemovedAssetIDs = cloudDifference(oldAssets, newAssets)
	} else {
		if prev != nil {
			d.CoverageRegressed = cloudCoverageRank(coverage) < cloudCoverageRank(prev.Coverage) ||
				(prev.Coverage.Authoritative && !coverage.Authoritative) ||
				cloudIncompleteDomainCount(coverage) > cloudIncompleteDomainCount(prev.Coverage)
		}
		d.CoverageCaveat = coverage.Caveat()
	}
	hashChanged := prev != nil && prev.ContentHash != "" && curr.ContentHash != "" && prev.ContentHash != curr.ContentHash
	d.Changed = hashChanged || d.CoverageRegressed || len(d.AddedFindingFingerprints)+len(d.ResolvedFindingFingerprints)+len(d.AddedAssetIDs)+len(d.RemovedAssetIDs) > 0
	return d
}
