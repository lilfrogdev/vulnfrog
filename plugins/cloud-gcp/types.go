package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	PluginAPIVersion    = "vulnfrog.plugin/v1"
	PluginName          = "gcp"
	PluginVersion       = "v0.1.0"
	MinVulnFrogVersion  = "v0.22.0"
	PluginLicense       = "Apache-2.0"
	PluginDescription   = "Read-only GCP CSPM posture evaluator plugin for VulnFrog"
	CollectorName       = "gcp-cspm"
	FindingSchema       = "vulnfrog.finding.v1"
	ScanSchema          = "vulnfrog.scan.v1"
	CollectorSchema     = 2
	ObservationSchema   = 1
	MaxSnapshotFileSize = 16 << 20
	MaxAPIResponseBytes = 4 << 20
	MaxTokenRespBytes   = 1 << 20
	MaxCredFileSize     = 256 << 10
	PostureResourceURI  = "vulnfrog://plugins/gcp/posture"
	MCPResourceMimeType = "application/json"
)

var pluginCapabilities = []string{"gcp-iam", "gcp-gcs", "gcp-vpc-fw", "gcp-kms", "gcp-gke-imds"}

var domainOrder = []string{"iam", "gcs", "vpc_fw", "kms", "gke_imds"}

var domainCapability = map[string]string{
	"iam":      "gcp-iam",
	"gcs":      "gcp-gcs",
	"vpc_fw":   "gcp-vpc-fw",
	"kms":      "gcp-kms",
	"gke_imds": "gcp-gke-imds",
}

type Descriptor struct {
	APIVersion         string              `json:"api_version"`
	Name               string              `json:"name"`
	Version            string              `json:"version"`
	MinVulnFrogVersion string              `json:"min_vulnfrog_version"`
	License            string              `json:"license"`
	Description        string              `json:"description"`
	Capabilities       Capabilities        `json:"capabilities"`
	CLICommands        []CLICommand        `json:"cli_commands"`
	Scanners           []Scanner           `json:"scanners"`
	MCPTools           []MCPTool           `json:"mcp_tools"`
	MCPResources       []MCPResource       `json:"mcp_resources"`
	EgressDomains      []string            `json:"egress_domains"`
	AllowedEnvVars     []string            `json:"allowed_env_vars"`
	SupportsAirgap     bool                `json:"supports_airgap"`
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
	Name        string         `json:"name"`
	Description string         `json:"description"`
	ReadOnly    bool           `json:"read_only"`
	Perm        string         `json:"perm"`
	InputSchema map[string]any `json:"input_schema"`
}

type MCPResource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mime_type"`
	Perm        string `json:"perm"`
}

type Artifact struct {
	Bin    string `json:"bin"`
	SHA256 string `json:"sha256"`
}

func DescriptorForPlugin() Descriptor {
	cliCommands := []CLICommand{{
		Name:    "gcp",
		Summary: "Run read-only GCP CSPM posture evaluation",
		Usage:   "vulnfrog plugin run gcp -- [--snapshot file.json | --live --project PROJECT_ID] [--json]",
	}}
	scanners := []Scanner{{
		Name:        "gcp-cspm",
		Description: "Read-only GCP CSPM checks across IAM, GCS, VPC Firewall, KMS, and GKE/IMDS",
		Capabilities: []string{
			"gcp-iam", "gcp-gcs", "gcp-vpc-fw", "gcp-kms", "gcp-gke-imds",
		},
	}}
	mcpTools := []MCPTool{{
		Name:        "gcp_scan_project",
		Description: "Evaluate GCP project security posture (IAM, GCS, VPC Firewall, KMS, GKE/IMDS) from an offline snapshot or read-only GCP APIs",
		ReadOnly:    true,
		Perm:        "hosts:read",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"snapshot_file": map[string]any{"type": "string"},
				"snapshot":      map[string]any{"type": "object"},
				"live":          map[string]any{"type": "boolean"},
				"project_id":    map[string]any{"type": "string"},
				"location":      map[string]any{"type": "string"},
				"checks": map[string]any{
					"type":  "array",
					"items": map[string]any{"type": "string"},
				},
			},
			"additionalProperties": false,
		},
	}}
	mcpResources := []MCPResource{{
		URI:         PostureResourceURI,
		Name:        "GCP CSPM Posture",
		Description: "Read-only GCP CSPM posture summary",
		MimeType:    MCPResourceMimeType,
		Perm:        "hosts:read",
	}}
	egressDomains := []string{
		"oauth2.googleapis.com",
		"www.googleapis.com",
		"cloudresourcemanager.googleapis.com",
		"iam.googleapis.com",
		"storage.googleapis.com",
		"compute.googleapis.com",
		"cloudkms.googleapis.com",
		"container.googleapis.com",
	}
	allowedEnvVars := []string{
		"GOOGLE_APPLICATION_CREDENTIALS",
		"GCP_SERVICE_ACCOUNT_JSON",
		"GCP_ACCESS_TOKEN",
		"GCP_PROJECT",
		"GOOGLE_CLOUD_PROJECT",
	}
	artifacts := map[string]Artifact{
		"linux/amd64":  {Bin: "vulnfrog-plugin-gcp-linux-amd64", SHA256: ""},
		"linux/arm64":  {Bin: "vulnfrog-plugin-gcp-linux-arm64", SHA256: ""},
		"darwin/arm64": {Bin: "vulnfrog-plugin-gcp-darwin-arm64", SHA256: ""},
	}
	capabilities := Capabilities{
		CLICommands:    append([]CLICommand(nil), cliCommands...),
		Scanners:       cloneScanners(scanners),
		MCPTools:       append([]MCPTool(nil), mcpTools...),
		MCPResources:   append([]MCPResource(nil), mcpResources...),
		EgressDomains:  append([]string(nil), egressDomains...),
		AllowedEnvVars: append([]string(nil), allowedEnvVars...),
		SupportsAirgap: true,
	}
	return Descriptor{
		APIVersion:         PluginAPIVersion,
		Name:               PluginName,
		Version:            PluginVersion,
		MinVulnFrogVersion: MinVulnFrogVersion,
		License:            PluginLicense,
		Description:        PluginDescription,
		Capabilities:       capabilities,
		CLICommands:        append([]CLICommand(nil), cliCommands...),
		Scanners:           cloneScanners(scanners),
		MCPTools:           append([]MCPTool(nil), mcpTools...),
		MCPResources:       append([]MCPResource(nil), mcpResources...),
		EgressDomains:      append([]string(nil), egressDomains...),
		AllowedEnvVars:     append([]string(nil), allowedEnvVars...),
		SupportsAirgap:     true,
		Artifacts:          artifacts,
	}
}

func cloneScanners(in []Scanner) []Scanner {
	out := make([]Scanner, len(in))
	for i, s := range in {
		s.Capabilities = append([]string(nil), s.Capabilities...)
		out[i] = s
	}
	return out
}

type Finding struct {
	SchemaVersion string         `json:"schema_version"`
	Schema        string         `json:"schema,omitempty"`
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
	ProjectID     string         `json:"project_id,omitempty"`
	Resource      string         `json:"resource"`
	ResourceType  string         `json:"resource_type"`
	Evidence      map[string]any `json:"evidence,omitempty"`
	Remediation   string         `json:"remediation"`
	Controls      []string       `json:"controls"`
	ObservedAt    string         `json:"observed_at"`
}

type Observation struct {
	State         string     `json:"state"`
	Reason        string     `json:"reason"`
	SchemaVersion int        `json:"schema_version"`
	ObservedAt    *time.Time `json:"observed_at"`
	Detail        string     `json:"detail,omitempty"`
}

type CollectorReport struct {
	Collector       string            `json:"collector,omitempty"`
	Status          string            `json:"status"`
	Error           string            `json:"error"`
	Authoritative   bool              `json:"authoritative"`
	Truncated       bool              `json:"truncated"`
	SchemaVersion   int               `json:"schema_version"`
	CoverageVersion int               `json:"coverage_version"`
	StartedAt       time.Time         `json:"started_at"`
	CollectedAt     time.Time         `json:"collected_at"`
	Capabilities    []string          `json:"capabilities,omitempty"`
	Observation     *Observation      `json:"observation"`
	Domains         map[string]string `json:"domains,omitempty"`
}

type Summary struct {
	ProjectID      string         `json:"project_id,omitempty"`
	Status         string         `json:"status"`
	FindingCount   int            `json:"finding_count"`
	BySeverity     map[string]int `json:"by_severity"`
	ByCheck        map[string]int `json:"by_check"`
	UnknownDomains []string       `json:"unknown_domains"`
	Authoritative  bool           `json:"authoritative"`
	Complete       bool           `json:"complete"`
	Truncated      bool           `json:"truncated"`
}

type ScanResult struct {
	SchemaVersion   string          `json:"schema_version"`
	Schema          string          `json:"schema"`
	Scanner         string          `json:"scanner"`
	Findings        []Finding       `json:"findings"`
	CollectorReport CollectorReport `json:"collector_report"`
	Report          CollectorReport `json:"report"`
	Summary         Summary         `json:"summary"`
}

type StringList []string

func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		*s = nil
		return nil
	}
	switch trimmed[0] {
	case '"':
		var one string
		if err := json.Unmarshal(trimmed, &one); err != nil {
			return err
		}
		*s = []string{one}
		return nil
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return err
		}
		out := make([]string, 0, len(items))
		for _, item := range items {
			t := bytes.TrimSpace(item)
			if len(t) == 0 || string(t) == "null" {
				continue
			}
			if t[0] == '"' {
				var str string
				if err := json.Unmarshal(t, &str); err != nil {
					return err
				}
				out = append(out, str)
				continue
			}
			var num json.Number
			if err := json.Unmarshal(t, &num); err == nil {
				out = append(out, num.String())
			}
		}
		*s = out
		return nil
	default:
		var num json.Number
		if err := json.Unmarshal(trimmed, &num); err == nil {
			*s = []string{num.String()}
			return nil
		}
		return fmt.Errorf("expected string or array of strings")
	}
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
	if msg := strings.TrimSpace(s.Error); msg != "" {
		return msg
	}
	if msg := strings.TrimSpace(s.CollectionError); msg != "" {
		return msg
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

func (s SectionStatus) denied() bool {
	if s.AccessDenied {
		return true
	}
	return looksDenied(s.Error) || looksDenied(s.CollectionError)
}

func looksDenied(msg string) bool {
	lower := strings.ToLower(msg)
	for _, needle := range []string{"403", "401", "permission_denied", "permission denied", "access denied", "accessdenied", "unauthorized", "forbidden"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

type IAMBinding struct {
	Role      string         `json:"role"`
	Members   StringList     `json:"members"`
	Condition map[string]any `json:"condition,omitempty"`
}

func (b *IAMBinding) UnmarshalJSON(data []byte) error {
	type alias IAMBinding
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(out.Role) == "" {
		decodeOptionalAny(raw, []string{"Role"}, &out.Role)
	}
	if len(out.Members) == 0 {
		if v, ok := firstRaw(raw, "member", "Member"); ok {
			var list StringList
			if err := json.Unmarshal(v, &list); err == nil {
				out.Members = list
			}
		}
	}
	*b = IAMBinding(out)
	return nil
}

type ProjectSnapshot struct {
	ProjectID        string            `json:"project_id,omitempty"`
	Location         string            `json:"location,omitempty"`
	CollectedAt      *time.Time        `json:"collected_at,omitempty"`
	IAM              *IAMSnapshot      `json:"iam,omitempty"`
	GCS              *GCSSnapshot      `json:"gcs,omitempty"`
	VPCFW            *VPCFWSnapshot    `json:"vpc_fw,omitempty"`
	KMS              *KMSSnapshot      `json:"kms,omitempty"`
	GKEIMDS          *GKEIMDSSnapshot  `json:"gke_imds,omitempty"`
	CollectionErrors map[string]string `json:"collection_errors,omitempty"`
}

type GCPSnapshot = ProjectSnapshot
type Snapshot = ProjectSnapshot

func (s *ProjectSnapshot) UnmarshalJSON(data []byte) error {
	type alias ProjectSnapshot
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	decodeOptionalAny(raw, []string{"projectId"}, &out.ProjectID)
	decodeTimeAlias(raw, []string{"collectedAt"}, &out.CollectedAt)
	if out.IAM == nil {
		if v, ok := raw["iam"]; ok && !isNull(v) {
			_ = json.Unmarshal(v, &out.IAM)
		}
	}
	if out.GCS == nil {
		if v, ok := firstRaw(raw, "storage"); ok {
			var sec GCSSnapshot
			if json.Unmarshal(v, &sec) == nil {
				out.GCS = &sec
			}
		} else if v, ok := raw["buckets"]; ok && !isNull(v) {
			var buckets []GCSBucket
			if json.Unmarshal(v, &buckets) == nil {
				out.GCS = &GCSSnapshot{Buckets: buckets}
			}
		}
	}
	if out.VPCFW == nil {
		if v, ok := firstRaw(raw, "vpc", "vpc_firewall", "vpcFirewall", "vpc-firewall"); ok && !isNull(v) {
			var sec VPCFWSnapshot
			if json.Unmarshal(v, &sec) == nil {
				out.VPCFW = &sec
			}
		} else if v, ok := firstRaw(raw, "firewalls", "firewall_rules"); ok && !isNull(v) {
			var rules []FirewallRule
			if json.Unmarshal(v, &rules) == nil {
				out.VPCFW = &VPCFWSnapshot{FirewallRules: rules}
			}
		}
	}
	if out.GKEIMDS == nil {
		if v, ok := firstRaw(raw, "gke-imds", "gkeImds", "gke", "gke_and_imds"); ok && !isNull(v) {
			var sec GKEIMDSSnapshot
			if json.Unmarshal(v, &sec) == nil {
				out.GKEIMDS = &sec
			}
		}
	}
	if v, ok := raw["imds"]; ok && !isNull(v) {
		var extra GKEIMDSSnapshot
		if json.Unmarshal(v, &extra) == nil && len(extra.Instances) > 0 {
			if out.GKEIMDS == nil {
				out.GKEIMDS = &GKEIMDSSnapshot{Instances: extra.Instances, SectionStatus: extra.SectionStatus}
			} else if len(out.GKEIMDS.Instances) == 0 {
				out.GKEIMDS.Instances = extra.Instances
			}
		}
	}
	if out.GKEIMDS == nil {
		if v, ok := firstRaw(raw, "clusters", "gke_clusters"); ok && !isNull(v) {
			var list []GKECluster
			if json.Unmarshal(v, &list) == nil {
				out.GKEIMDS = &GKEIMDSSnapshot{Clusters: list}
			}
		}
		if v, ok := firstRaw(raw, "instances", "compute_instances"); ok && !isNull(v) {
			var list []ComputeInstance
			if json.Unmarshal(v, &list) == nil {
				if out.GKEIMDS == nil {
					out.GKEIMDS = &GKEIMDSSnapshot{}
				}
				out.GKEIMDS.Instances = list
			}
		}
	}
	if out.CollectionErrors == nil {
		var ce map[string]string
		if v, ok := firstRaw(raw, "collectionErrors"); ok && json.Unmarshal(v, &ce) == nil {
			out.CollectionErrors = ce
		}
	}
	*s = ProjectSnapshot(out)
	return nil
}

func (s *ProjectSnapshot) section(domain string) issueSection {
	if s == nil {
		return nil
	}
	switch domain {
	case "iam":
		if s.IAM == nil {
			return nil
		}
		return s.IAM
	case "gcs":
		if s.GCS == nil {
			return nil
		}
		return s.GCS
	case "vpc_fw":
		if s.VPCFW == nil {
			return nil
		}
		return s.VPCFW
	case "kms":
		if s.KMS == nil {
			return nil
		}
		return s.KMS
	case "gke_imds":
		if s.GKEIMDS == nil {
			return nil
		}
		return s.GKEIMDS
	}
	return nil
}

type issueSection interface {
	issue() string
	isTruncated() bool
	sectionStatus() SectionStatus
}

type IAMSnapshot struct {
	Bindings        []IAMBinding        `json:"bindings"`
	ServiceAccounts []ServiceAccount    `json:"service_accounts"`
	Keys            []ServiceAccountKey `json:"keys,omitempty"`
	SectionStatus
}

func (s *IAMSnapshot) sectionStatus() SectionStatus { return s.SectionStatus }

func (s *IAMSnapshot) UnmarshalJSON(data []byte) error {
	type alias IAMSnapshot
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	out.Bindings = decodeBindingsFromRaw(raw, out.Bindings)
	if len(out.ServiceAccounts) == 0 {
		if v, ok := firstRaw(raw, "serviceAccounts", "accounts"); ok && !isNull(v) {
			_ = json.Unmarshal(v, &out.ServiceAccounts)
		}
	}
	if len(out.Keys) == 0 {
		if v, ok := firstRaw(raw, "service_account_keys", "serviceAccountKeys"); ok && !isNull(v) {
			_ = json.Unmarshal(v, &out.Keys)
		}
	}
	*s = IAMSnapshot(out)
	return nil
}

type ServiceAccount struct {
	Email    string              `json:"email"`
	Name     string              `json:"name,omitempty"`
	UniqueID string              `json:"unique_id,omitempty"`
	Keys     []ServiceAccountKey `json:"keys,omitempty"`
}

func (s *ServiceAccount) UnmarshalJSON(data []byte) error {
	type alias ServiceAccount
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	decodeOptionalAny(raw, []string{"uniqueId", "unique_id", "id"}, &out.UniqueID)
	*s = ServiceAccount(out)
	return nil
}

type ServiceAccountKey struct {
	Name            string     `json:"name,omitempty"`
	KeyID           string     `json:"key_id,omitempty"`
	KeyType         string     `json:"key_type,omitempty"`
	Status          string     `json:"status,omitempty"`
	Disabled        bool       `json:"disabled"`
	SystemManaged   bool       `json:"system_managed,omitempty"`
	CreatedAt       *time.Time `json:"valid_after_time,omitempty"`
	ValidBeforeTime *time.Time `json:"valid_before_time,omitempty"`
	AgeDays         *int       `json:"age_days,omitempty"`
}

func (k *ServiceAccountKey) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var out ServiceAccountKey
	decodeOptionalAny(raw, []string{"name", "key_name"}, &out.Name)
	decodeOptionalAny(raw, []string{"key_id", "keyId", "id"}, &out.KeyID)
	decodeOptionalAny(raw, []string{"key_type", "keyType"}, &out.KeyType)
	decodeOptionalAny(raw, []string{"status", "state"}, &out.Status)
	decodeOptionalAny(raw, []string{"disabled"}, &out.Disabled)
	decodeOptionalAny(raw, []string{"system_managed", "systemManaged"}, &out.SystemManaged)
	var um *bool
	if v, ok := firstRaw(raw, "user_managed", "userManaged"); ok {
		var b bool
		if json.Unmarshal(v, &b) == nil {
			um = &b
		}
	}
	if um != nil && !*um {
		out.KeyType = "SYSTEM_MANAGED"
	}
	if out.KeyID == "" && out.Name != "" {
		if idx := strings.LastIndex(out.Name, "/"); idx >= 0 && idx+1 < len(out.Name) {
			out.KeyID = out.Name[idx+1:]
		}
	}
	for _, key := range []string{"valid_after_time", "validAfterTime", "created_at", "createdAt"} {
		if v, ok := raw[key]; ok && !isNull(v) {
			t, err := parseFlexibleTime(v)
			if err != nil {
				return err
			}
			out.CreatedAt = t
			break
		}
	}
	for _, key := range []string{"valid_before_time", "validBeforeTime", "expires_at", "expiresAt"} {
		if v, ok := raw[key]; ok && !isNull(v) {
			t, err := parseFlexibleTime(v)
			if err != nil {
				return err
			}
			out.ValidBeforeTime = t
			break
		}
	}
	if v, ok := firstRaw(raw, "age_days", "ageDays"); ok && !isNull(v) {
		var d int
		if json.Unmarshal(v, &d) == nil {
			out.AgeDays = &d
		}
	}
	*k = out
	return nil
}

type GCSSnapshot struct {
	Buckets []GCSBucket `json:"buckets"`
	SectionStatus
}

func (s *GCSSnapshot) sectionStatus() SectionStatus { return s.SectionStatus }

func (s *GCSSnapshot) UnmarshalJSON(data []byte) error {
	type alias GCSSnapshot
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(out.Buckets) == 0 {
		if v, ok := firstRaw(raw, "items"); ok && !isNull(v) {
			_ = json.Unmarshal(v, &out.Buckets)
		}
	}
	*s = GCSSnapshot(out)
	return nil
}

type GCSBucket struct {
	Name                     string       `json:"name"`
	Location                 string       `json:"location,omitempty"`
	Bindings                 []IAMBinding `json:"bindings,omitempty"`
	PublicACL                bool         `json:"public_acl,omitempty"`
	UniformBucketLevelAccess bool         `json:"uniform_bucket_level_access"`
	PublicAccessPrevention   string       `json:"public_access_prevention,omitempty"`
	DefaultKMSKeyName        string       `json:"default_kms_key_name,omitempty"`
}

func (b *GCSBucket) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var out GCSBucket
	decodeOptionalAny(raw, []string{"name", "bucket", "bucket_name"}, &out.Name)
	decodeOptionalAny(raw, []string{"location", "Location"}, &out.Location)
	out.Bindings = decodeBindingsFromRaw(raw, nil)
	decodeOptionalAny(raw, []string{"public_acl", "publicACL", "public_acl_enabled"}, &out.PublicACL)
	var pubBool bool
	if decodeOptionalAny(raw, []string{"public"}, &pubBool); pubBool {
		out.PublicACL = true
	}
	if v, ok := firstRaw(raw, "acl"); ok && !isNull(v) {
		var entries []map[string]any
		if json.Unmarshal(v, &entries) == nil {
			for _, e := range entries {
				ent, _ := e["entity"].(string)
				if isPublicPrincipal(strings.TrimSpace(ent)) {
					out.PublicACL = true
				}
			}
		} else {
			var list StringList
			if json.Unmarshal(v, &list) == nil {
				for _, item := range list {
					if isPublicPrincipal(strings.TrimSpace(item)) {
						out.PublicACL = true
					}
				}
			}
		}
	}
	// UBLA can appear as nested object, direct object, or direct bool.
	if v, ok := firstRaw(raw, "iam_configuration", "iamConfiguration"); ok && !isNull(v) {
		var cfg map[string]json.RawMessage
		if json.Unmarshal(v, &cfg) == nil {
			out.UniformBucketLevelAccess = decodeUBLA(cfg["uniform_bucket_level_access"], cfg["uniformBucketLevelAccess"], cfg["uniform_bucket_level_access_enabled"])
			decodeOptionalAny(cfg, []string{"public_access_prevention", "publicAccessPrevention"}, &out.PublicAccessPrevention)
			if kmsV, ok := firstRaw(cfg, "default_kms_key_name", "defaultKmsKeyName"); ok {
				_ = json.Unmarshal(kmsV, &out.DefaultKMSKeyName)
			}
		}
	}
	if v, ok := firstRaw(raw, "uniform_bucket_level_access", "uniformBucketLevelAccess", "uniform_bucket_level_access_enabled"); ok {
		out.UniformBucketLevelAccess = decodeUBLA(v)
	}
	decodeOptionalAny(raw, []string{"public_access_prevention", "publicAccessPrevention"}, &out.PublicAccessPrevention)
	if v, ok := raw["encryption"]; ok && !isNull(v) {
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) > 0 && trimmed[0] == '"' {
			_ = json.Unmarshal(trimmed, &out.DefaultKMSKeyName)
		} else if trimmed[0] == '{' {
			var enc map[string]json.RawMessage
			if json.Unmarshal(trimmed, &enc) == nil {
				decodeOptionalAny(enc, []string{"default_kms_key_name", "defaultKmsKeyName"}, &out.DefaultKMSKeyName)
			}
		}
	}
	if out.DefaultKMSKeyName == "" {
		decodeOptionalAny(raw, []string{"default_kms_key_name", "defaultKmsKeyName", "kms_key_name", "cmek_key_name"}, &out.DefaultKMSKeyName)
	}
	*b = out
	return nil
}

func decodeUBLA(vals ...json.RawMessage) bool {
	for _, v := range vals {
		t := bytes.TrimSpace(v)
		if len(t) == 0 || string(t) == "null" {
			continue
		}
		var b bool
		if json.Unmarshal(t, &b) == nil {
			return b
		}
		if t[0] == '{' {
			var m map[string]json.RawMessage
			if json.Unmarshal(t, &m) == nil {
				for _, k := range []string{"enabled", "Enabled"} {
					if ev, ok := m[k]; ok {
						if json.Unmarshal(ev, &b) == nil {
							return b
						}
					}
				}
			}
		}
	}
	return false
}

func isPublicPrincipal(member string) bool {
	m := strings.TrimSpace(member)
	return m == "allUsers" || m == "allAuthenticatedUsers"
}

type VPCFWSnapshot struct {
	FirewallRules []FirewallRule `json:"firewall_rules"`
	SectionStatus
}

func (s *VPCFWSnapshot) sectionStatus() SectionStatus { return s.SectionStatus }

func (s *VPCFWSnapshot) UnmarshalJSON(data []byte) error {
	type alias VPCFWSnapshot
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(out.FirewallRules) == 0 {
		if v, ok := firstRaw(raw, "rules", "firewalls", "firewallRules", "items"); ok && !isNull(v) {
			_ = json.Unmarshal(v, &out.FirewallRules)
		}
	}
	*s = VPCFWSnapshot(out)
	return nil
}

type FirewallRule struct {
	Name         string            `json:"name"`
	SelfLink     string            `json:"self_link,omitempty"`
	Network      string            `json:"network,omitempty"`
	Direction    string            `json:"direction"`
	Disabled     bool              `json:"disabled"`
	Allowed      []FirewallAllowed `json:"allowed"`
	Denied       []FirewallAllowed `json:"denied,omitempty"`
	SourceRanges StringList        `json:"source_ranges"`
}

func (r *FirewallRule) UnmarshalJSON(data []byte) error {
	type alias FirewallRule
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	decodeOptionalAny(raw, []string{"selfLink"}, &out.SelfLink)
	decodeOptionalAny(raw, []string{"sourceRanges", "source_cidrs"}, &out.SourceRanges)
	var action string
	decodeOptionalAny(raw, []string{"action"}, &action)
	isAllowAction := !strings.EqualFold(strings.TrimSpace(action), "deny")
	if len(out.Allowed) == 0 && len(out.Denied) == 0 && isAllowAction {
		var proto string
		decodeOptionalAny(raw, []string{"protocol", "ip_protocol", "ipProtocol", "IPProtocol"}, &proto)
		var ports StringList
		if v, ok := raw["ports"]; ok && !isNull(v) {
			_ = json.Unmarshal(v, &ports)
		}
		if proto != "" || len(ports) > 0 {
			out.Allowed = []FirewallAllowed{{IPProtocol: proto, Ports: ports}}
		}
	}
	*r = FirewallRule(out)
	return nil
}

type FirewallAllowed struct {
	IPProtocol string     `json:"IPProtocol"`
	Ports      StringList `json:"ports,omitempty"`
}

func (a *FirewallAllowed) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var out FirewallAllowed
	decodeOptionalAny(raw, []string{"IPProtocol", "ip_protocol", "ipProtocol", "protocol"}, &out.IPProtocol)
	if v, ok := firstRaw(raw, "ports", "port_ranges", "portRanges"); ok && !isNull(v) {
		_ = json.Unmarshal(v, &out.Ports)
	}
	*a = out
	return nil
}

type KMSSnapshot struct {
	Keys []KMSKey `json:"keys"`
	SectionStatus
}

func (s *KMSSnapshot) sectionStatus() SectionStatus { return s.SectionStatus }

func (s *KMSSnapshot) UnmarshalJSON(data []byte) error {
	type alias KMSSnapshot
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(out.Keys) == 0 {
		if v, ok := firstRaw(raw, "crypto_keys", "cryptoKeys", "items"); ok && !isNull(v) {
			_ = json.Unmarshal(v, &out.Keys)
		}
	}
	*s = KMSSnapshot(out)
	return nil
}

type KMSKey struct {
	Name                  string       `json:"name"`
	Purpose               string       `json:"purpose,omitempty"`
	State                 string       `json:"state,omitempty"`
	RotationPeriod        string       `json:"rotation_period,omitempty"`
	RotationPeriodSeconds *float64     `json:"rotation_period_seconds,omitempty"`
	NextRotationTime      string       `json:"next_rotation_time,omitempty"`
	Bindings              []IAMBinding `json:"bindings,omitempty"`
}

func (k *KMSKey) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var out KMSKey
	decodeOptionalAny(raw, []string{"name", "key", "key_name", "resource"}, &out.Name)
	decodeOptionalAny(raw, []string{"purpose"}, &out.Purpose)
	decodeOptionalAny(raw, []string{"state"}, &out.State)
	out.Bindings = decodeBindingsFromRaw(raw, nil)
	decodeOptionalAny(raw, []string{"next_rotation_time", "nextRotationTime"}, &out.NextRotationTime)
	if v, ok := firstRaw(raw, "rotation_period_seconds", "rotationPeriodSeconds", "rotation_period_in_seconds"); ok && !isNull(v) {
		if sec, ok := parseDurationSeconds(v); ok {
			out.RotationPeriodSeconds = &sec
			out.RotationPeriod = strings.TrimSpace(string(bytes.TrimSpace(v)))
			if strings.HasPrefix(out.RotationPeriod, "\"") {
				_ = json.Unmarshal(v, &out.RotationPeriod)
			}
		}
	}
	if v, ok := firstRaw(raw, "rotation_period_days", "rotationPeriodDays"); ok && !isNull(v) {
		var days float64
		if json.Unmarshal(v, &days) == nil {
			sec := days * 86400
			out.RotationPeriodSeconds = &sec
			out.RotationPeriod = fmt.Sprintf("%gs", sec)
		}
	}
	if v, ok := firstRaw(raw, "rotation_period", "rotationPeriod"); ok && !isNull(v) {
		var s string
		if json.Unmarshal(v, &s) == nil {
			out.RotationPeriod = s
			if sec, ok := parseDurationSeconds(v); ok {
				out.RotationPeriodSeconds = &sec
			} else {
				out.RotationPeriodSeconds = nil
			}
		} else if sec, ok := parseDurationSeconds(v); ok {
			out.RotationPeriodSeconds = &sec
			out.RotationPeriod = fmt.Sprintf("%gs", sec)
		}
	}
	*k = out
	return nil
}

func parseDurationSeconds(v json.RawMessage) (float64, bool) {
	trimmed := strings.TrimSpace(string(v))
	if trimmed == "" || trimmed == "null" {
		return 0, false
	}
	var s string
	if strings.HasPrefix(trimmed, "\"") {
		if err := json.Unmarshal(v, &s); err != nil {
			return 0, false
		}
		s = strings.TrimSpace(s)
	} else {
		s = trimmed
	}
	if s == "" {
		return 0, false
	}
	mult := 1.0
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, "ms") {
		mult = 0.001
		s = s[:len(s)-2]
	} else if strings.HasSuffix(lower, "s") {
		s = s[:len(s)-1]
	} else if strings.HasSuffix(lower, "m") {
		mult = 60
		s = s[:len(s)-1]
	} else if strings.HasSuffix(lower, "h") {
		mult = 3600
		s = s[:len(s)-1]
	} else if strings.HasSuffix(lower, "d") {
		mult = 86400
		s = s[:len(s)-1]
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || f < 0 {
		return 0, false
	}
	return f * mult, true
}

type GKEIMDSSnapshot struct {
	Clusters  []GKECluster      `json:"clusters"`
	Instances []ComputeInstance `json:"instances"`
	SectionStatus
}

func (s *GKEIMDSSnapshot) sectionStatus() SectionStatus { return s.SectionStatus }

func (s *GKEIMDSSnapshot) UnmarshalJSON(data []byte) error {
	type alias GKEIMDSSnapshot
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(out.Clusters) == 0 {
		if v, ok := firstRaw(raw, "gke_clusters", "gkeClusters", "items"); ok && !isNull(v) {
			_ = json.Unmarshal(v, &out.Clusters)
		}
	}
	if len(out.Instances) == 0 {
		if v, ok := firstRaw(raw, "compute_instances", "computeInstances"); ok && !isNull(v) {
			_ = json.Unmarshal(v, &out.Instances)
		}
	}
	*s = GKEIMDSSnapshot(out)
	return nil
}

type GKECluster struct {
	Name                            string   `json:"name"`
	SelfLink                        string   `json:"self_link,omitempty"`
	Location                        string   `json:"location,omitempty"`
	LegacyABACEnabled               bool     `json:"legacy_abac_enabled"`
	MasterAuthorizedNetworksEnabled bool     `json:"master_authorized_networks_enabled"`
	MasterAuthorizedNetworksCIDRs   []string `json:"master_authorized_networks_cidrs,omitempty"`
	EnablePrivateEndpoint           bool     `json:"enable_private_endpoint"`
	EndpointPublicAccess            *bool    `json:"endpoint_public_access,omitempty"`
	WorkloadPool                    string   `json:"workload_pool,omitempty"`
	WorkloadIdentityEnabled         *bool    `json:"workload_identity_enabled,omitempty"`
}

func (c *GKECluster) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var out GKECluster
	decodeOptionalAny(raw, []string{"name", "cluster_name"}, &out.Name)
	decodeOptionalAny(raw, []string{"self_link", "selfLink"}, &out.SelfLink)
	decodeOptionalAny(raw, []string{"location"}, &out.Location)
	out.LegacyABACEnabled = decodeLegacyABAC(raw)
	out.MasterAuthorizedNetworksEnabled = decodeAuthorizedNetworksEnabled(raw)
	out.MasterAuthorizedNetworksCIDRs = decodeAuthorizedNetworksCIDRs(raw)
	decodeOptionalAny(raw, []string{"endpoint_public_access", "endpointPublicAccess"}, &out.EndpointPublicAccess)
	out.EnablePrivateEndpoint = decodePrivateEndpoint(raw)
	if v, ok := firstRaw(raw, "workload_identity_config", "workloadIdentityConfig"); ok && !isNull(v) {
		var cfg map[string]json.RawMessage
		if json.Unmarshal(v, &cfg) == nil {
			decodeOptionalAny(cfg, []string{"workload_pool", "workloadPool"}, &out.WorkloadPool)
		}
	}
	if out.WorkloadPool == "" {
		decodeOptionalAny(raw, []string{"workload_pool", "workloadPool"}, &out.WorkloadPool)
	}
	if v, ok := firstRaw(raw, "workload_identity_enabled", "workloadIdentityEnabled"); ok && !isNull(v) {
		var b bool
		if json.Unmarshal(v, &b) == nil {
			out.WorkloadIdentityEnabled = &b
		}
	}
	*c = out
	return nil
}

func decodeLegacyABAC(raw map[string]json.RawMessage) bool {
	for _, key := range []string{"legacy_abac", "legacyAbac"} {
		if v, ok := raw[key]; ok && !isNull(v) {
			t := bytes.TrimSpace(v)
			if len(t) > 0 && t[0] == '{' {
				var m map[string]json.RawMessage
				if json.Unmarshal(t, &m) == nil {
					var b bool
					decodeOptionalAny(m, []string{"enabled"}, &b)
					if b {
						return true
					}
				}
				continue
			}
			var b bool
			if json.Unmarshal(t, &b) == nil && b {
				return true
			}
		}
	}
	var b bool
	decodeOptionalAny(raw, []string{"legacy_abac_enabled", "legacyABACEnabled"}, &b)
	return b
}

func decodeAuthorizedNetworksEnabled(raw map[string]json.RawMessage) bool {
	for _, key := range []string{"master_authorized_networks_config", "masterAuthorizedNetworksConfig", "master_authorized_networks", "masterAuthorizedNetworks"} {
		if v, ok := raw[key]; ok && !isNull(v) {
			t := bytes.TrimSpace(v)
			if len(t) > 0 && t[0] == '{' {
				var m map[string]json.RawMessage
				if json.Unmarshal(t, &m) == nil {
					var b bool
					decodeOptionalAny(m, []string{"enabled"}, &b)
					return b
				}
			} else {
				var b bool
				if json.Unmarshal(t, &b) == nil {
					return b
				}
			}
		}
	}
	var b bool
	decodeOptionalAny(raw, []string{"master_authorized_networks_enabled", "masterAuthorizedNetworksEnabled", "authorized_networks_enabled"}, &b)
	return b
}

func decodeAuthorizedNetworksCIDRs(raw map[string]json.RawMessage) []string {
	var out []string
	appendFromList := func(listRaw json.RawMessage) {
		var blocks []json.RawMessage
		if json.Unmarshal(listRaw, &blocks) != nil {
			var strs StringList
			if json.Unmarshal(listRaw, &strs) == nil {
				out = append(out, strs...)
			}
			return
		}
		for _, br := range blocks {
			bt := bytes.TrimSpace(br)
			if len(bt) == 0 {
				continue
			}
			if bt[0] == '"' {
				var s string
				if json.Unmarshal(bt, &s) == nil {
					out = append(out, s)
				}
				continue
			}
			var m map[string]json.RawMessage
			if json.Unmarshal(bt, &m) == nil {
				var c string
				decodeOptionalAny(m, []string{"cidr_block", "cidrBlock", "cidr"}, &c)
				if c != "" {
					out = append(out, c)
				}
			}
		}
	}
	for _, key := range []string{"master_authorized_networks_config", "masterAuthorizedNetworksConfig", "master_authorized_networks", "masterAuthorizedNetworks"} {
		if v, ok := raw[key]; ok && !isNull(v) {
			var m map[string]json.RawMessage
			if json.Unmarshal(v, &m) == nil {
				if lv, ok := firstRaw(m, "cidr_blocks", "cidrBlocks"); ok {
					appendFromList(lv)
				}
			}
		}
	}
	if len(out) == 0 {
		if lv, ok := firstRaw(raw, "master_authorized_networks_cidrs", "authorized_networks_cidrs", "master_authorized_cidrs"); ok {
			appendFromList(lv)
		}
	}
	return normalizeStrings(out)
}

func decodePrivateEndpoint(raw map[string]json.RawMessage) bool {
	for _, key := range []string{"private_cluster_config", "privateClusterConfig"} {
		if v, ok := raw[key]; ok && !isNull(v) {
			var m map[string]json.RawMessage
			if json.Unmarshal(v, &m) == nil {
				var b bool
				decodeOptionalAny(m, []string{"enable_private_endpoint", "enablePrivateEndpoint"}, &b)
				if b {
					return true
				}
			}
		}
	}
	var b bool
	decodeOptionalAny(raw, []string{"enable_private_endpoint", "enablePrivateEndpoint", "private_endpoint_enabled"}, &b)
	return b
}

type ComputeInstance struct {
	Name                   string   `json:"name"`
	SelfLink               string   `json:"self_link,omitempty"`
	ID                     string   `json:"id,omitempty"`
	DisableLegacyEndpoints string   `json:"disable_legacy_endpoints"`
	Scopes                 []string `json:"scopes"`
}

func (in *ComputeInstance) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var out ComputeInstance
	decodeOptionalAny(raw, []string{"name", "instance_name", "instance_id"}, &out.Name)
	decodeOptionalAny(raw, []string{"self_link", "selfLink"}, &out.SelfLink)
	if v, ok := raw["id"]; ok && !isNull(v) {
		var s string
		if json.Unmarshal(v, &s) == nil {
			out.ID = s
		} else {
			var n json.Number
			if json.Unmarshal(v, &n) == nil {
				out.ID = n.String()
			}
		}
	}
	if out.Name == "" {
		out.Name = out.ID
	}
	if v, ok := raw["metadata"]; ok && !isNull(v) {
		t := bytes.TrimSpace(v)
		if len(t) > 0 && t[0] == '{' {
			var m map[string]json.RawMessage
			if json.Unmarshal(t, &m) == nil {
				if itemsV, ok := m["items"]; ok && !isNull(itemsV) {
					var items []struct {
						Key   string          `json:"key"`
						Value json.RawMessage `json:"value"`
					}
					if json.Unmarshal(itemsV, &items) == nil {
						for _, item := range items {
							if strings.TrimSpace(item.Key) == "disable-legacy-endpoints" {
								out.DisableLegacyEndpoints = metadataValueString(item.Value)
							}
						}
					}
				} else if dl, ok := m["disable-legacy-endpoints"]; ok {
					out.DisableLegacyEndpoints = metadataValueString(dl)
				}
			}
		}
	}
	if v, ok := firstRaw(raw, "disable_legacy_endpoints", "disableLegacyEndpoints"); ok && !isNull(v) {
		out.DisableLegacyEndpoints = metadataValueString(v)
	}
	scopeSet := map[string]bool{}
	addScopes := func(listRaw json.RawMessage) {
		var list StringList
		if json.Unmarshal(listRaw, &list) == nil {
			for _, s := range list {
				s = strings.TrimSpace(s)
				if s != "" && !scopeSet[s] {
					scopeSet[s] = true
					out.Scopes = append(out.Scopes, s)
				}
			}
		}
	}
	if v, ok := firstRaw(raw, "service_accounts", "serviceAccounts"); ok && !isNull(v) {
		var sas []map[string]json.RawMessage
		if json.Unmarshal(v, &sas) == nil {
			for _, sa := range sas {
				if sv, ok := sa["scopes"]; ok {
					addScopes(sv)
				}
			}
		}
	}
	if v, ok := raw["scopes"]; ok && !isNull(v) {
		addScopes(v)
	}
	sort.Strings(out.Scopes)
	*in = out
	return nil
}

func metadataValueString(raw json.RawMessage) string {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(t, &s) == nil {
		return s
	}
	var b bool
	if json.Unmarshal(t, &b) == nil {
		return strconv.FormatBool(b)
	}
	return ""
}

type ScanRequest struct {
	SnapshotFile string          `json:"snapshot_file,omitempty"`
	Snapshot     json.RawMessage `json:"snapshot,omitempty"`
	SnapshotJSON json.RawMessage `json:"snapshot_json,omitempty"`
	Live         bool            `json:"live,omitempty"`
	ProjectID    string          `json:"project_id,omitempty"`
	Project      string          `json:"project,omitempty"`
	Location     string          `json:"location,omitempty"`
	Checks       []string        `json:"checks,omitempty"`
	AirgapMode   bool            `json:"airgap_mode,omitempty"`
	Airgap       bool            `json:"airgap,omitempty"`
}

func decodeBindingsFromRaw(raw map[string]json.RawMessage, existing []IAMBinding) []IAMBinding {
	if v, ok := firstRaw(raw, "bindings"); ok && !isNull(v) {
		var list []IAMBinding
		if json.Unmarshal(v, &list) == nil {
			return list
		}
	}
	for _, key := range []string{"iam_policy", "iamPolicy", "policy", "iam", "bucket_policy", "bucketPolicy"} {
		v, ok := raw[key]
		if !ok || isNull(v) {
			continue
		}
		t := bytes.TrimSpace(v)
		if len(t) == 0 {
			continue
		}
		if t[0] == '[' {
			var list []IAMBinding
			if json.Unmarshal(t, &list) == nil {
				return list
			}
			continue
		}
		var m map[string]json.RawMessage
		if json.Unmarshal(t, &m) == nil {
			if bv, ok := firstRaw(m, "bindings"); ok && !isNull(bv) {
				var list []IAMBinding
				if json.Unmarshal(bv, &list) == nil {
					return list
				}
			}
		}
	}
	return existing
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

func decodeOptionalAny(raw map[string]json.RawMessage, keys []string, dst any) {
	if v, ok := firstRaw(raw, keys...); ok {
		_ = json.Unmarshal(v, dst)
	}
}

func decodeTimeAlias(raw map[string]json.RawMessage, keys []string, dst **time.Time) {
	if v, ok := firstRaw(raw, keys...); ok {
		if t, err := parseFlexibleTime(v); err == nil {
			*dst = t
		}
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
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			utc := t.UTC()
			return &utc, nil
		}
	}
	return nil, fmt.Errorf("invalid timestamp")
}

func normalizeStrings(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sortStrings(out)
	return out
}

func sortStrings(values []string) {
	sort.Strings(values)
}
