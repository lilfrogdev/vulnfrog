package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	PluginAPIVersion    = "vulnfrog.plugin/v1"
	PluginName          = "aws"
	PluginVersion       = "v0.1.0"
	MinVulnFrogVersion  = "v0.22.0"
	PluginLicense       = "Apache-2.0"
	PluginDescription   = "Read-only AWS CSPM snapshot and live SigV4 evaluator plugin for VulnFrog"
	CollectorName       = "aws-cspm"
	FindingSchema       = "vulnfrog.finding.v1"
	CollectorSchema     = 2
	ObservationSchema   = 1
	MaxSnapshotFileSize = 16 << 20
	MaxResponseBodySize = 4 << 20
)

var pluginCapabilities = []string{"aws-iam", "aws-s3", "aws-ec2-sg", "aws-kms", "aws-imds-eks"}

var domainOrder = []string{"iam", "s3", "ec2_sg", "kms", "imds_eks"}

var domainCapability = map[string]string{
	"iam":      "aws-iam",
	"s3":       "aws-s3",
	"ec2_sg":   "aws-ec2-sg",
	"kms":      "aws-kms",
	"imds_eks": "aws-imds-eks",
}

type Descriptor struct {
	APIVersion         string              `json:"api_version"`
	Name               string              `json:"name"`
	Version            string              `json:"version"`
	MinVulnFrogVersion string              `json:"min_vulnfrog_version"`
	License            string              `json:"license"`
	Description        string              `json:"description"`
	Capabilities       Capabilities        `json:"capabilities"`
	CLICommands        []CLICommand        `json:"cli_commands,omitempty"`
	Scanners           []Scanner           `json:"scanners,omitempty"`
	MCPTools           []MCPTool           `json:"mcp_tools,omitempty"`
	MCPResources       []MCPResource       `json:"mcp_resources,omitempty"`
	EgressDomains      []string            `json:"egress_domains,omitempty"`
	AllowedEnvVars     []string            `json:"allowed_env_vars,omitempty"`
	SupportsAirgap     bool                `json:"supports_airgap,omitempty"`
	Artifacts          map[string]Artifact `json:"artifacts"`
}

type Capabilities struct {
	CLICommands    []CLICommand  `json:"cli_commands"`
	Scanners       []Scanner     `json:"scanners"`
	MCPTools       []MCPTool     `json:"mcp_tools"`
	MCPResources   []MCPResource `json:"mcp_resources"`
	EgressDomains  []string      `json:"egress_domains"`
	AllowedEnvVars []string      `json:"allowed_env_vars"`
	SupportsAirgap bool          `json:"supports_airgap"`
}

type CLICommand struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
	Usage   string `json:"usage"`
}

type Scanner struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Capabilities []string `json:"capabilities"`
}

type MCPTool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	ReadOnly    bool        `json:"read_only"`
	Perm        string      `json:"perm"`
	InputSchema InputSchema `json:"input_schema"`
}

type MCPResource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mime_type"`
	Perm        string `json:"perm"`
}

type InputSchema struct {
	Type                 string                    `json:"type"`
	Properties           map[string]SchemaProperty `json:"properties"`
	AdditionalProperties bool                      `json:"additionalProperties"`
}

type SchemaProperty struct {
	Type  string          `json:"type"`
	Items *SchemaProperty `json:"items,omitempty"`
}

type Artifact struct {
	Bin    string `json:"bin"`
	SHA256 string `json:"sha256"`
}

func DescriptorForPlugin() Descriptor {
	cliCommands := []CLICommand{{
		Name:    "aws",
		Summary: "Run read-only AWS CSPM posture evaluation",
		Usage:   "vulnfrog plugin run aws -- [--snapshot file.json | --live --region us-east-1] [--json]",
	}}
	scanners := []Scanner{{
		Name:         "aws-cspm",
		Description:  "Read-only AWS CSPM checks across IAM, S3, EC2 SG, KMS, and IMDS/EKS",
		Capabilities: append([]string(nil), pluginCapabilities...),
	}}
	mcpTools := []MCPTool{{
		Name:        "aws_scan_account",
		Description: "Evaluate AWS account security posture (IAM, S3, EC2 security groups, KMS, IMDS/EKS) from an offline snapshot or read-only AWS APIs",
		ReadOnly:    true,
		Perm:        "compliance:read",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]SchemaProperty{
				"snapshot_file": {Type: "string"},
				"snapshot":      {Type: "object"},
				"live":          {Type: "boolean"},
				"region":        {Type: "string"},
				"endpoint_url":  {Type: "string"},
				"checks":        {Type: "array", Items: &SchemaProperty{Type: "string"}},
			},
			AdditionalProperties: false,
		},
	}}
	mcpResources := []MCPResource{{
		URI:         "vulnfrog://plugins/aws/posture",
		Name:        "AWS CSPM Posture",
		Description: "Read-only AWS CSPM posture summary",
		MimeType:    "application/json",
		Perm:        "compliance:read",
	}}
	egressDomains := []string{
		"sts.amazonaws.com",
		"iam.amazonaws.com",
		"s3.amazonaws.com",
		"ec2.amazonaws.com",
		"kms.amazonaws.com",
		"eks.amazonaws.com",
	}
	allowedEnvVars := []string{
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"AWS_REGION",
		"AWS_DEFAULT_REGION",
		"AWS_ENDPOINT_URL",
	}
	artifacts := map[string]Artifact{
		"linux/amd64":  {Bin: "vulnfrog-plugin-aws-linux-amd64", SHA256: ""},
		"linux/arm64":  {Bin: "vulnfrog-plugin-aws-linux-arm64", SHA256: ""},
		"darwin/arm64": {Bin: "vulnfrog-plugin-aws-darwin-arm64", SHA256: ""},
	}
	return Descriptor{
		APIVersion:         PluginAPIVersion,
		Name:               PluginName,
		Version:            PluginVersion,
		MinVulnFrogVersion: MinVulnFrogVersion,
		License:            PluginLicense,
		Description:        PluginDescription,
		CLICommands:        cliCommands,
		Scanners:           scanners,
		MCPTools:           mcpTools,
		MCPResources:       mcpResources,
		EgressDomains:      egressDomains,
		AllowedEnvVars:     allowedEnvVars,
		SupportsAirgap:     true,
		Artifacts:          artifacts,
		Capabilities: Capabilities{
			CLICommands:    cliCommands,
			Scanners:       scanners,
			MCPTools:       mcpTools,
			MCPResources:   mcpResources,
			EgressDomains:  egressDomains,
			AllowedEnvVars: allowedEnvVars,
			SupportsAirgap: true,
		},
	}
}

type Finding struct {
	SchemaVersion string         `json:"schema_version"`
	Schema        string         `json:"schema"`
	ID            string         `json:"id"`
	Fingerprint   string         `json:"fingerprint"`
	RuleID        string         `json:"rule_id"`
	Title         string         `json:"title"`
	Description   string         `json:"description"`
	Severity      string         `json:"severity"`
	Category      string         `json:"category"`
	Status        string         `json:"status"`
	Collector     string         `json:"collector"`
	Domain        string         `json:"domain"`
	AccountID     string         `json:"account_id,omitempty"`
	Resource      string         `json:"resource"`
	ResourceType  string         `json:"resource_type"`
	Evidence      map[string]any `json:"evidence,omitempty"`
	Remediation   string         `json:"remediation"`
	Controls      []string       `json:"controls"`
}

type Observation struct {
	State         string     `json:"state"`
	Reason        string     `json:"reason,omitempty"`
	SchemaVersion int        `json:"schema_version,omitempty"`
	ObservedAt    *time.Time `json:"observed_at,omitempty"`
	Basis         string     `json:"basis,omitempty"`
	Detail        string     `json:"detail,omitempty"`
	Authoritative bool       `json:"authoritative"`
}

type CollectorReport struct {
	Collector       string            `json:"collector"`
	Status          string            `json:"status"`
	Error           string            `json:"error,omitempty"`
	Authoritative   bool              `json:"authoritative"`
	Truncated       bool              `json:"truncated,omitempty"`
	SchemaVersion   int               `json:"schema_version"`
	CoverageVersion int               `json:"coverage_version,omitempty"`
	StartedAt       *time.Time        `json:"started_at,omitempty"`
	CollectedAt     *time.Time        `json:"collected_at,omitempty"`
	Capabilities    []string          `json:"capabilities,omitempty"`
	Observation     *Observation      `json:"observation,omitempty"`
	Domains         map[string]string `json:"domains,omitempty"`
}

type Summary struct {
	AccountID      string         `json:"account_id,omitempty"`
	Status         string         `json:"status"`
	FindingCount   int            `json:"finding_count"`
	BySeverity     map[string]int `json:"by_severity"`
	ByCheck        map[string]int `json:"by_check"`
	UnknownDomains []string       `json:"unknown_domains"`
	Authoritative  bool           `json:"authoritative"`
	Complete       bool           `json:"complete"`
}

type ScanResult struct {
	SchemaVersion   string          `json:"schema_version"`
	Schema          string          `json:"schema"`
	Scanner         string          `json:"scanner"`
	Findings        []Finding       `json:"findings"`
	CollectorReport CollectorReport `json:"collector_report"`
	Summary         Summary         `json:"summary"`
}

type AccountSnapshot struct {
	AccountID        string            `json:"account_id,omitempty"`
	Region           string            `json:"region,omitempty"`
	CollectedAt      *time.Time        `json:"collected_at,omitempty"`
	IAM              *IAMSnapshot      `json:"iam,omitempty"`
	S3               *S3Snapshot       `json:"s3,omitempty"`
	EC2SG            *EC2SGSnapshot    `json:"ec2_sg,omitempty"`
	KMS              *KMSSnapshot      `json:"kms,omitempty"`
	IMDSEKS          *IMDSEKSSnapshot  `json:"imds_eks,omitempty"`
	CollectionErrors map[string]string `json:"collection_errors,omitempty"`
}

type SectionStatus struct {
	Error           string `json:"error,omitempty"`
	CollectionError string `json:"collection_error,omitempty"`
	Unavailable     bool   `json:"unavailable,omitempty"`
	AccessDenied    bool   `json:"access_denied,omitempty"`
	Truncated       bool   `json:"truncated,omitempty"`
}

func (s SectionStatus) issue() string {
	if s.Truncated {
		return "pagination limit reached (truncated)"
	}
	if s.Error != "" {
		return s.Error
	}
	if s.CollectionError != "" {
		return s.CollectionError
	}
	if s.AccessDenied {
		return "access denied"
	}
	if s.Unavailable {
		return "unavailable"
	}
	return ""
}

func (s SectionStatus) isTruncated() bool {
	return s.Truncated
}

type IAMSnapshot struct {
	AccountSummary AccountSummary `json:"account_summary"`
	Users          []IAMUser      `json:"users"`
	Policies       []IAMPolicy    `json:"policies,omitempty"`
	SectionStatus
}

type AccountSummary struct {
	AccountID             string `json:"account_id,omitempty"`
	RootAccessKeysPresent bool   `json:"root_access_keys_present"`
	RootMFAEnabled        bool   `json:"root_mfa_enabled"`
}

type IAMUser struct {
	UserName     string         `json:"user_name"`
	ARN          string         `json:"arn,omitempty"`
	ConsoleLogin bool           `json:"console_login"`
	MFAEnabled   bool           `json:"mfa_enabled"`
	AccessKeys   []IAMAccessKey `json:"access_keys,omitempty"`
}

type IAMAccessKey struct {
	AccessKeyID string     `json:"access_key_id"`
	Status      string     `json:"status,omitempty"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	AgeDays     *int       `json:"age_days,omitempty"`
}

type IAMPolicy struct {
	PolicyName string          `json:"policy_name,omitempty"`
	ARN        string          `json:"arn,omitempty"`
	AttachedTo []string        `json:"attached_to,omitempty"`
	Statements []IAMStatement  `json:"statements,omitempty"`
	Document   json.RawMessage `json:"document,omitempty"`
}

func (p *IAMPolicy) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias IAMPolicy
	var out alias
	if v, ok := firstRaw(raw, "policy_name", "name"); ok {
		_ = json.Unmarshal(v, &out.PolicyName)
	}
	if v, ok := firstRaw(raw, "arn", "policy_arn"); ok {
		_ = json.Unmarshal(v, &out.ARN)
	}
	if v, ok := firstRaw(raw, "attached_to"); ok && !isNull(v) {
		_ = json.Unmarshal(v, &out.AttachedTo)
	}
	if v, ok := firstRaw(raw, "statements"); ok && !isNull(v) {
		_ = json.Unmarshal(v, &out.Statements)
	}
	if v, ok := firstRaw(raw, "document", "policy_document", "policy"); ok {
		out.Document = append(json.RawMessage(nil), v...)
	}
	*p = IAMPolicy(out)
	return nil
}

type IAMStatement struct {
	Effect    string         `json:"effect"`
	Action    StringList     `json:"action,omitempty"`
	Resource  StringList     `json:"resource,omitempty"`
	Condition map[string]any `json:"condition,omitempty"`
}

type StringList []string

func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" || trimmed == "" {
		*s = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var one string
		if err := json.Unmarshal(data, &one); err != nil {
			return err
		}
		*s = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

type S3Snapshot struct {
	Buckets []S3Bucket `json:"buckets"`
	SectionStatus
}

type S3PublicAccessBlock struct {
	BlockPublicAcls       bool `json:"block_public_acls"`
	IgnorePublicAcls      bool `json:"ignore_public_acls"`
	BlockPublicPolicy     bool `json:"block_public_policy"`
	RestrictPublicBuckets bool `json:"restrict_public_buckets"`
}

func (p *S3PublicAccessBlock) allTrue() bool {
	return p != nil && p.BlockPublicAcls && p.IgnorePublicAcls && p.BlockPublicPolicy && p.RestrictPublicBuckets
}

type S3Encryption struct {
	Algorithm string `json:"algorithm,omitempty"`
	KMSKeyID  string `json:"kms_key_id,omitempty"`
}

func (e *S3Encryption) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "\"") {
		var algorithm string
		if err := json.Unmarshal(data, &algorithm); err != nil {
			return err
		}
		e.Algorithm = algorithm
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if v, ok := firstRaw(raw, "algorithm", "sse_algorithm", "type"); ok {
		_ = json.Unmarshal(v, &e.Algorithm)
	}
	if v, ok := firstRaw(raw, "kms_key_id", "kms_master_key_id", "key_id", "key_arn"); ok {
		_ = json.Unmarshal(v, &e.KMSKeyID)
	}
	return nil
}

func decodeS3EncryptionField(v json.RawMessage, encryption **S3Encryption, direct *string) {
	trimmed := strings.TrimSpace(string(v))
	if trimmed == "" || trimmed == "null" {
		return
	}
	if strings.HasPrefix(trimmed, "\"") {
		var alg string
		if json.Unmarshal(v, &alg) == nil && alg != "" {
			*direct = alg
		}
		return
	}
	if strings.HasPrefix(trimmed, "{") {
		var enc S3Encryption
		if json.Unmarshal(v, &enc) == nil {
			if strings.TrimSpace(enc.Algorithm) != "" || strings.TrimSpace(enc.KMSKeyID) != "" {
				*encryption = &enc
			}
		}
	}
}

type S3Bucket struct {
	Name                 string               `json:"name"`
	ARN                  string               `json:"arn,omitempty"`
	Region               string               `json:"region,omitempty"`
	PublicAccessBlock    *S3PublicAccessBlock `json:"public_access_block,omitempty"`
	PublicACL            bool                 `json:"public_acl,omitempty"`
	PublicPolicy         bool                 `json:"public_policy,omitempty"`
	Encryption           *S3Encryption        `json:"encryption,omitempty"`
	ServerSideEncryption string               `json:"server_side_encryption,omitempty"`
	SSEAlgorithm         string               `json:"sse_algorithm,omitempty"`
	HTTPSOnly            bool                 `json:"https_only"`
	AccessLogging        bool                 `json:"access_logging"`
}

func (b *S3Bucket) encryptionAlgorithm() string {
	if b.Encryption != nil && strings.TrimSpace(b.Encryption.Algorithm) != "" {
		return strings.TrimSpace(b.Encryption.Algorithm)
	}
	if strings.TrimSpace(b.ServerSideEncryption) != "" {
		return strings.TrimSpace(b.ServerSideEncryption)
	}
	return strings.TrimSpace(b.SSEAlgorithm)
}

func (b *S3Bucket) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias S3Bucket
	var out alias
	if v, ok := firstRaw(raw, "name", "bucket_name"); ok {
		if err := json.Unmarshal(v, &out.Name); err != nil {
			return err
		}
	}
	decodeOptional(raw, "arn", &out.ARN)
	decodeOptional(raw, "region", &out.Region)
	if v, ok := firstRaw(raw, "public_access_block", "publicAccessBlock"); ok && !isNull(v) {
		var pab S3PublicAccessBlock
		if err := json.Unmarshal(v, &pab); err != nil {
			return err
		}
		out.PublicAccessBlock = &pab
	}
	decodeOptionalAny(raw, []string{"public_acl", "acl_public"}, &out.PublicACL)
	decodeOptionalAny(raw, []string{"public_policy", "policy_public", "public_bucket_policy"}, &out.PublicPolicy)
	if v, ok := raw["encryption"]; ok && !isNull(v) {
		decodeS3EncryptionField(v, &out.Encryption, &out.ServerSideEncryption)
	}
	if v, ok := firstRaw(raw, "server_side_encryption", "default_encryption", "encryption_algorithm"); ok {
		decodeS3EncryptionField(v, &out.Encryption, &out.ServerSideEncryption)
	}
	if v, ok := firstRaw(raw, "sse_algorithm"); ok {
		if json.Unmarshal(v, &out.SSEAlgorithm) != nil {
			decodeS3EncryptionField(v, &out.Encryption, &out.ServerSideEncryption)
		}
	}
	decodeOptionalAny(raw, []string{"https_only", "https_only_transport", "enforce_https"}, &out.HTTPSOnly)
	decodeOptionalAny(raw, []string{"access_logging", "access_logging_enabled", "logging_enabled"}, &out.AccessLogging)
	*b = S3Bucket(out)
	return nil
}

type EC2SGSnapshot struct {
	SecurityGroups []SecurityGroup `json:"security_groups"`
	SectionStatus
}

type SecurityGroupsSnapshot = EC2SGSnapshot

type SecurityGroup struct {
	GroupID   string              `json:"group_id"`
	GroupName string              `json:"group_name,omitempty"`
	ARN       string              `json:"arn,omitempty"`
	IsDefault bool                `json:"is_default,omitempty"`
	Ingress   []SecurityGroupRule `json:"ingress,omitempty"`
	Egress    []SecurityGroupRule `json:"egress,omitempty"`
}

func (g *SecurityGroup) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias SecurityGroup
	var out alias
	if v, ok := firstRaw(raw, "group_id", "id"); ok {
		if err := json.Unmarshal(v, &out.GroupID); err != nil {
			return err
		}
	}
	if v, ok := firstRaw(raw, "group_name", "name"); ok {
		if err := json.Unmarshal(v, &out.GroupName); err != nil {
			return err
		}
	}
	decodeOptional(raw, "arn", &out.ARN)
	decodeOptionalAny(raw, []string{"is_default", "default"}, &out.IsDefault)
	if v, ok := firstRaw(raw, "ingress", "ingress_rules", "ip_permissions"); ok && !isNull(v) {
		if err := json.Unmarshal(v, &out.Ingress); err != nil {
			return err
		}
	}
	if v, ok := firstRaw(raw, "egress", "egress_rules", "ip_permissions_egress"); ok && !isNull(v) {
		if err := json.Unmarshal(v, &out.Egress); err != nil {
			return err
		}
	}
	*g = SecurityGroup(out)
	return nil
}

func (s *EC2SGSnapshot) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias EC2SGSnapshot
	var out alias
	if v, ok := firstRaw(raw, "security_groups", "groups"); ok && !isNull(v) {
		if err := json.Unmarshal(v, &out.SecurityGroups); err != nil {
			return err
		}
	}
	if v, ok := raw["error"]; ok {
		_ = json.Unmarshal(v, &out.Error)
	}
	if v, ok := raw["collection_error"]; ok {
		_ = json.Unmarshal(v, &out.CollectionError)
	}
	decodeOptionalAny(raw, []string{"unavailable"}, &out.Unavailable)
	decodeOptionalAny(raw, []string{"access_denied"}, &out.AccessDenied)
	decodeOptionalAny(raw, []string{"truncated"}, &out.Truncated)
	*s = EC2SGSnapshot(out)
	return nil
}

type SecurityGroupRule struct {
	Protocol   string   `json:"protocol"`
	FromPort   int      `json:"from_port"`
	ToPort     int      `json:"to_port"`
	IPRanges   []string `json:"ip_ranges,omitempty"`
	IPv6Ranges []string `json:"ipv6_ranges,omitempty"`
	CIDR       string   `json:"cidr,omitempty"`
	CIDRIPv4   string   `json:"cidr_ipv4,omitempty"`
	CIDRIPv6   string   `json:"cidr_ipv6,omitempty"`
}

func (r *SecurityGroupRule) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias SecurityGroupRule
	var out alias
	if v, ok := firstRaw(raw, "protocol", "ip_protocol"); ok {
		if err := json.Unmarshal(v, &out.Protocol); err != nil {
			return err
		}
	}
	decodeOptionalInt(raw, []string{"from_port", "fromPort"}, &out.FromPort)
	decodeOptionalInt(raw, []string{"to_port", "toPort"}, &out.ToPort)
	if v, ok := firstRaw(raw, "ip_ranges", "ipv4_ranges"); ok && !isNull(v) {
		var ranges StringList
		if err := json.Unmarshal(v, &ranges); err != nil {
			// Accept API-style objects with cidr_ip fields.
			var objs []map[string]string
			if err2 := json.Unmarshal(v, &objs); err2 != nil {
				return err
			}
			for _, obj := range objs {
				for _, key := range []string{"cidr_ip", "cidr", "cidrIp"} {
					if obj[key] != "" {
						ranges = append(ranges, obj[key])
						break
					}
				}
			}
		}
		out.IPRanges = ranges
	}
	if v, ok := firstRaw(raw, "ipv6_ranges"); ok && !isNull(v) {
		var ranges StringList
		if err := json.Unmarshal(v, &ranges); err != nil {
			return err
		}
		out.IPv6Ranges = ranges
	}
	decodeOptional(raw, "cidr", &out.CIDR)
	decodeOptional(raw, "cidr_ipv4", &out.CIDRIPv4)
	decodeOptional(raw, "cidr_ipv6", &out.CIDRIPv6)
	*r = SecurityGroupRule(out)
	return nil
}

func (r SecurityGroupRule) allRanges() []string {
	var out []string
	out = append(out, r.IPRanges...)
	out = append(out, r.IPv6Ranges...)
	if r.CIDR != "" {
		out = append(out, r.CIDR)
	}
	if r.CIDRIPv4 != "" {
		out = append(out, r.CIDRIPv4)
	}
	if r.CIDRIPv6 != "" {
		out = append(out, r.CIDRIPv6)
	}
	return out
}

type KMSSnapshot struct {
	Keys []KMSKey `json:"keys"`
	SectionStatus
}

type KMSKey struct {
	KeyID                string          `json:"key_id"`
	ARN                  string          `json:"arn,omitempty"`
	KeyManager           string          `json:"key_manager,omitempty"`
	KeySpec              string          `json:"key_spec,omitempty"`
	KeyUsage             string          `json:"key_usage,omitempty"`
	RotationEnabled      bool            `json:"rotation_enabled"`
	RotationPeriodInDays int             `json:"rotation_period_in_days,omitempty"`
	Policy               json.RawMessage `json:"policy,omitempty"`
	PolicyDocument       json.RawMessage `json:"policy_document,omitempty"`
	Statements           []IAMStatement  `json:"statements,omitempty"`
}

func (k *KMSKey) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias KMSKey
	var out alias
	if v, ok := firstRaw(raw, "key_id", "id", "key_arn"); ok {
		if err := json.Unmarshal(v, &out.KeyID); err != nil {
			return err
		}
	}
	decodeOptional(raw, "arn", &out.ARN)
	// Decode fields with aliases without recursion by calling json.Unmarshal on raw values.
	if v, ok := firstRaw(raw, "key_manager", "manager"); ok {
		_ = json.Unmarshal(v, &out.KeyManager)
	}
	if v, ok := firstRaw(raw, "key_spec", "spec"); ok {
		_ = json.Unmarshal(v, &out.KeySpec)
	}
	decodeOptional(raw, "key_usage", &out.KeyUsage)
	decodeOptionalAny(raw, []string{"rotation_enabled", "auto_rotation_enabled", "automatic_rotation_enabled", "enable_key_rotation", "key_rotation_enabled"}, &out.RotationEnabled)
	decodeOptionalInt(raw, []string{"rotation_period_in_days", "rotation_period_days"}, &out.RotationPeriodInDays)
	if v, ok := firstRaw(raw, "policy", "policy_document", "key_policy"); ok {
		out.Policy = append(json.RawMessage(nil), v...)
	}
	if v, ok := raw["statements"]; ok && !isNull(v) {
		_ = json.Unmarshal(v, &out.Statements)
	}
	*k = KMSKey(out)
	return nil
}

type IMDSEKSSnapshot struct {
	Instances   []EC2Instance `json:"instances,omitempty"`
	EKSClusters []EKSCluster  `json:"eks_clusters,omitempty"`
	SectionStatus
}

func (s *IMDSEKSSnapshot) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias IMDSEKSSnapshot
	var out alias
	if v, ok := firstRaw(raw, "instances", "ec2_instances"); ok && !isNull(v) {
		if err := json.Unmarshal(v, &out.Instances); err != nil {
			return err
		}
	}
	if v, ok := firstRaw(raw, "eks_clusters", "clusters"); ok && !isNull(v) {
		if err := json.Unmarshal(v, &out.EKSClusters); err != nil {
			return err
		}
	}
	if v, ok := raw["error"]; ok {
		_ = json.Unmarshal(v, &out.Error)
	}
	if v, ok := raw["collection_error"]; ok {
		_ = json.Unmarshal(v, &out.CollectionError)
	}
	decodeOptionalAny(raw, []string{"unavailable"}, &out.Unavailable)
	decodeOptionalAny(raw, []string{"access_denied"}, &out.AccessDenied)
	decodeOptionalAny(raw, []string{"truncated"}, &out.Truncated)
	*s = IMDSEKSSnapshot(out)
	return nil
}

type EC2Instance struct {
	InstanceID      string                   `json:"instance_id"`
	ARN             string                   `json:"arn,omitempty"`
	HTTPTokens      string                   `json:"http_tokens,omitempty"`
	MetadataOptions *InstanceMetadataOptions `json:"metadata_options,omitempty"`
}

type InstanceMetadataOptions struct {
	HTTPTokens string `json:"http_tokens,omitempty"`
}

func (i *EC2Instance) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias EC2Instance
	var out alias
	if v, ok := firstRaw(raw, "instance_id", "id"); ok {
		if err := json.Unmarshal(v, &out.InstanceID); err != nil {
			return err
		}
	}
	decodeOptional(raw, "arn", &out.ARN)
	if v, ok := firstRaw(raw, "http_tokens", "imds_http_tokens"); ok {
		_ = json.Unmarshal(v, &out.HTTPTokens)
	}
	if v, ok := firstRaw(raw, "metadata_options", "metadataOptions"); ok && !isNull(v) {
		var mo InstanceMetadataOptions
		if err := json.Unmarshal(v, &mo); err != nil {
			return err
		}
		out.MetadataOptions = &mo
	}
	*i = EC2Instance(out)
	return nil
}

func (i EC2Instance) tokens() string {
	if strings.TrimSpace(i.HTTPTokens) != "" {
		return strings.TrimSpace(i.HTTPTokens)
	}
	if i.MetadataOptions != nil {
		return strings.TrimSpace(i.MetadataOptions.HTTPTokens)
	}
	return ""
}

type EKSCluster struct {
	Name                   string                `json:"name"`
	ARN                    string                `json:"arn,omitempty"`
	EndpointPublicAccess   bool                  `json:"endpoint_public_access"`
	PublicAccessCIDRs      []string              `json:"public_access_cidrs,omitempty"`
	EndpointPrivateAccess  bool                  `json:"endpoint_private_access"`
	EncryptionEnabled      bool                  `json:"encryption_enabled"`
	SecretsEncryption      bool                  `json:"secrets_encryption_enabled,omitempty"`
	EncryptionConfig       []EKSEncryptionConfig `json:"encryption_config,omitempty"`
	EnabledClusterLogTypes []string              `json:"enabled_cluster_log_types,omitempty"`
	AuditLoggingEnabled    bool                  `json:"audit_logging_enabled,omitempty"`
}

type EKSEncryptionConfig struct {
	KeyARN string `json:"key_arn,omitempty"`
}

func (e *EKSEncryptionConfig) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias EKSEncryptionConfig
	var out alias
	if v, ok := firstRaw(raw, "key_arn", "keyArn"); ok {
		_ = json.Unmarshal(v, &out.KeyARN)
	}
	if v, ok := raw["provider"]; ok && !isNull(v) {
		var prov struct {
			KeyARN string `json:"key_arn"`
		}
		if json.Unmarshal(v, &prov) == nil && prov.KeyARN != "" {
			out.KeyARN = prov.KeyARN
		}
	}
	*e = EKSEncryptionConfig(out)
	return nil
}

func (c *EKSCluster) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias EKSCluster
	var out alias
	if v, ok := firstRaw(raw, "name", "cluster_name"); ok {
		if err := json.Unmarshal(v, &out.Name); err != nil {
			return err
		}
	}
	decodeOptional(raw, "arn", &out.ARN)
	decodeOptionalAny(raw, []string{"endpoint_public_access", "public_access"}, &out.EndpointPublicAccess)
	if v, ok := firstRaw(raw, "public_access_cidrs", "publicAccessCidrs"); ok && !isNull(v) {
		var list StringList
		if err := json.Unmarshal(v, &list); err != nil {
			return err
		}
		out.PublicAccessCIDRs = list
	}
	decodeOptionalAny(raw, []string{"endpoint_private_access", "private_access"}, &out.EndpointPrivateAccess)
	decodeOptionalAny(raw, []string{"encryption_enabled", "secrets_encryption", "secrets_encryption_enabled"}, &out.EncryptionEnabled)
	if v, ok := firstRaw(raw, "encryption_config", "encryption_configs"); ok && !isNull(v) {
		trimmed := strings.TrimSpace(string(v))
		if strings.HasPrefix(trimmed, "{") {
			var one EKSEncryptionConfig
			if err := json.Unmarshal(v, &one); err != nil {
				return err
			}
			out.EncryptionConfig = []EKSEncryptionConfig{one}
		} else {
			var configs []EKSEncryptionConfig
			if err := json.Unmarshal(v, &configs); err != nil {
				return err
			}
			out.EncryptionConfig = configs
		}
	}
	if v, ok := firstRaw(raw, "enabled_cluster_log_types", "enabled_log_types"); ok && !isNull(v) {
		var list StringList
		if err := json.Unmarshal(v, &list); err != nil {
			return err
		}
		out.EnabledClusterLogTypes = list
	}
	decodeOptionalAny(raw, []string{"audit_logging_enabled", "audit_log_enabled", "control_plane_logging"}, &out.AuditLoggingEnabled)
	*c = EKSCluster(out)
	return nil
}

func (c EKSCluster) secretsEncryptionEnabled() bool {
	if c.EncryptionEnabled || c.SecretsEncryption {
		return true
	}
	for _, cfg := range c.EncryptionConfig {
		if strings.TrimSpace(cfg.KeyARN) != "" {
			return true
		}
	}
	return false
}

func (c EKSCluster) auditLoggingEnabled() bool {
	if c.AuditLoggingEnabled {
		return true
	}
	for _, entry := range c.EnabledClusterLogTypes {
		if strings.EqualFold(strings.TrimSpace(entry), "audit") {
			return true
		}
	}
	return false
}

type ScanRequest struct {
	SnapshotFile string          `json:"snapshot_file,omitempty"`
	Snapshot     json.RawMessage `json:"snapshot,omitempty"`
	SnapshotJSON json.RawMessage `json:"snapshot_json,omitempty"`
	Live         bool            `json:"live,omitempty"`
	Region       string          `json:"region,omitempty"`
	EndpointURL  string          `json:"endpoint_url,omitempty"`
	Checks       []string        `json:"checks,omitempty"`
	AirgapMode   bool            `json:"airgap_mode,omitempty"`
	Airgap       bool            `json:"airgap,omitempty"`
}

func firstRaw(raw map[string]json.RawMessage, keys ...string) (json.RawMessage, bool) {
	for _, key := range keys {
		if v, ok := raw[key]; ok && !isNull(v) {
			return v, true
		}
	}
	return nil, false
}

func isNull(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

func decodeOptional(raw map[string]json.RawMessage, key string, dst any) {
	if v, ok := raw[key]; ok && !isNull(v) {
		_ = json.Unmarshal(v, dst)
	}
}

func decodeOptionalAny(raw map[string]json.RawMessage, keys []string, dst any) {
	if v, ok := firstRaw(raw, keys...); ok {
		_ = json.Unmarshal(v, dst)
	}
}

func decodeOptionalInt(raw map[string]json.RawMessage, keys []string, dst *int) {
	if v, ok := firstRaw(raw, keys...); ok {
		_ = json.Unmarshal(v, dst)
	}
}

func parseFlexibleTime(raw json.RawMessage) (*time.Time, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			utc := t.UTC()
			return &utc, nil
		}
	}
	return nil, fmt.Errorf("invalid timestamp %q", s)
}

func (k *IAMAccessKey) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias IAMAccessKey
	var out alias
	if v, ok := firstRaw(raw, "access_key_id", "key_id", "id"); ok {
		if err := json.Unmarshal(v, &out.AccessKeyID); err != nil {
			return err
		}
	}
	decodeOptional(raw, "status", &out.Status)
	if v, ok := firstRaw(raw, "created_at", "create_date"); ok {
		t, err := parseFlexibleTime(v)
		if err != nil {
			return err
		}
		out.CreatedAt = t
	}
	if v, ok := firstRaw(raw, "age_days"); ok {
		var days int
		if err := json.Unmarshal(v, &days); err != nil {
			return err
		}
		out.AgeDays = &days
	}
	*k = IAMAccessKey(out)
	return nil
}

func (u *IAMUser) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias IAMUser
	var out alias
	if v, ok := firstRaw(raw, "user_name", "username", "name"); ok {
		if err := json.Unmarshal(v, &out.UserName); err != nil {
			return err
		}
	}
	decodeOptional(raw, "arn", &out.ARN)
	decodeOptionalAny(raw, []string{"console_login", "console_login_enabled", "has_console_login", "password_enabled"}, &out.ConsoleLogin)
	decodeOptionalAny(raw, []string{"mfa_enabled", "mfa_active"}, &out.MFAEnabled)
	if v, ok := firstRaw(raw, "access_keys"); ok && !isNull(v) {
		if err := json.Unmarshal(v, &out.AccessKeys); err != nil {
			return err
		}
	}
	*u = IAMUser(out)
	return nil
}
