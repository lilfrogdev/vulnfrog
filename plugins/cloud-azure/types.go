package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	PluginAPIVersion    = "vulnfrog.plugin/v1"
	PluginName          = "azure"
	PluginVersion       = "v0.1.0"
	MinVulnFrogVersion  = "v0.22.0"
	PluginLicense       = "Apache-2.0"
	PluginDescription   = "Read-only Azure CSPM posture evaluator plugin for VulnFrog"
	CollectorName       = "azure-cspm"
	FindingSchema       = "vulnfrog.finding.v1"
	CollectorSchema     = 2
	ObservationSchema   = 1
	MaxSnapshotFileSize = 16 << 20
	MaxResponseBodySize = 4 << 20
	MaxTokenBodySize    = 1 << 20
	ResourceURI         = "vulnfrog://plugins/azure/posture"
	ResourceName        = "Azure CSPM Posture"
	ResourceDescription = "Read-only Azure CSPM posture summary"
	ResourceMimeType    = "application/json"
	ToolName            = "azure_scan_subscription"
	ToolPermission      = "hosts:read"
	maxTextBytes        = 512
)

var pluginCapabilities = []string{"azure-rbac", "azure-storage", "azure-nsg", "azure-keyvault", "azure-aks-imds"}

var domainOrder = []string{"rbac", "storage", "nsg", "keyvault", "aks_imds"}

var domainCapability = map[string]string{
	"rbac":     "azure-rbac",
	"storage":  "azure-storage",
	"nsg":      "azure-nsg",
	"keyvault": "azure-keyvault",
	"aks_imds": "azure-aks-imds",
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
		Name:    "azure",
		Summary: "Run read-only Azure CSPM posture evaluation",
		Usage:   "vulnfrog plugin run azure -- [--snapshot file.json | --live --subscription SUBSCRIPTION_ID] [--json]",
	}}
	scanners := []Scanner{{
		Name:         "azure-cspm",
		Description:  "Read-only Azure CSPM checks across RBAC, Storage, NSG, Key Vault, and AKS/IMDS",
		Capabilities: append([]string(nil), pluginCapabilities...),
	}}
	mcpTools := []MCPTool{{
		Name:        ToolName,
		Description: "Evaluate Azure subscription security posture (RBAC, Storage, NSG, Key Vault, AKS/IMDS) from an offline snapshot or read-only Azure ARM APIs",
		ReadOnly:    true,
		Perm:        ToolPermission,
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]SchemaProperty{
				"snapshot_file":   {Type: "string"},
				"snapshot":        {Type: "object"},
				"live":            {Type: "boolean"},
				"subscription_id": {Type: "string"},
				"checks":          {Type: "array", Items: &SchemaProperty{Type: "string"}},
			},
			AdditionalProperties: false,
		},
	}}
	mcpResources := []MCPResource{{
		URI:         ResourceURI,
		Name:        ResourceName,
		Description: ResourceDescription,
		MimeType:    ResourceMimeType,
		Perm:        ToolPermission,
	}}
	egressDomains := []string{"login.microsoftonline.com", "management.azure.com"}
	allowedEnvVars := []string{
		"AZURE_TENANT_ID",
		"AZURE_CLIENT_ID",
		"AZURE_CLIENT_SECRET",
		"AZURE_SUBSCRIPTION_ID",
		"AZURE_ACCESS_TOKEN",
	}
	artifacts := map[string]Artifact{
		"linux/amd64":  {Bin: "vulnfrog-plugin-azure-linux-amd64", SHA256: ""},
		"linux/arm64":  {Bin: "vulnfrog-plugin-azure-linux-arm64", SHA256: ""},
		"darwin/arm64": {Bin: "vulnfrog-plugin-azure-darwin-arm64", SHA256: ""},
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
	ObservedAt    string         `json:"observed_at,omitempty"`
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
	Error           string            `json:"error"`
	Authoritative   bool              `json:"authoritative"`
	Truncated       bool              `json:"truncated"`
	SchemaVersion   int               `json:"schema_version"`
	CoverageVersion int               `json:"coverage_version,omitempty"`
	StartedAt       *time.Time        `json:"started_at,omitempty"`
	CollectedAt     *time.Time        `json:"collected_at,omitempty"`
	Capabilities    []string          `json:"capabilities,omitempty"`
	Observation     *Observation      `json:"observation,omitempty"`
	Domains         map[string]string `json:"domains,omitempty"`
}

type Summary struct {
	SubscriptionID string         `json:"subscription_id,omitempty"`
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
	Report          CollectorReport `json:"report"`
	Summary         Summary         `json:"summary"`
}

type ScanRequest struct {
	SnapshotFile   string          `json:"snapshot_file,omitempty"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	SnapshotJSON   json.RawMessage `json:"snapshot_json,omitempty"`
	Live           bool            `json:"live,omitempty"`
	SubscriptionID string          `json:"subscription_id,omitempty"`
	Checks         []string        `json:"checks,omitempty"`
	AirgapMode     bool            `json:"airgap_mode,omitempty"`
	Airgap         bool            `json:"airgap,omitempty"`
}

type SubscriptionSnapshot struct {
	SubscriptionID   string            `json:"subscription_id,omitempty"`
	TenantID         string            `json:"tenant_id,omitempty"`
	CollectedAt      *time.Time        `json:"collected_at,omitempty"`
	RBAC             *RBACSnapshot     `json:"rbac,omitempty"`
	Storage          *StorageSnapshot  `json:"storage,omitempty"`
	NSG              *NSGSnapshot      `json:"nsg,omitempty"`
	KeyVault         *KeyVaultSnapshot `json:"keyvault,omitempty"`
	AKSIMDS          *AKSIMDSSnapshot  `json:"aks_imds,omitempty"`
	CollectionErrors map[string]string `json:"collection_errors,omitempty"`
}

func (s *SubscriptionSnapshot) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias SubscriptionSnapshot
	var out alias
	decodeStringAny(raw, []string{"subscription_id", "subscriptionId"}, &out.SubscriptionID)
	decodeStringAny(raw, []string{"tenant_id", "tenantId"}, &out.TenantID)
	if v, ok := firstRaw(raw, "collected_at", "collectedAt"); ok {
		t, err := parseFlexibleTime(v)
		if err != nil {
			return err
		}
		out.CollectedAt = t
	}
	for key, dst := range map[string]any{"rbac": &out.RBAC, "storage": &out.Storage, "nsg": &out.NSG, "keyvault": &out.KeyVault, "aks_imds": &out.AKSIMDS} {
		if v, ok := raw[key]; ok && !isNull(v) {
			if err := json.Unmarshal(v, dst); err != nil {
				return err
			}
		}
	}
	if out.KeyVault == nil {
		if v, ok := firstRaw(raw, "key_vault", "keyVault"); ok {
			var section KeyVaultSnapshot
			if err := json.Unmarshal(v, &section); err != nil {
				return err
			}
			out.KeyVault = &section
		}
	}
	if out.NSG == nil {
		if v, ok := firstRaw(raw, "network_security_groups", "networkSecurityGroups"); ok {
			var section NSGSnapshot
			if err := json.Unmarshal(v, &section); err != nil {
				return err
			}
			out.NSG = &section
		}
	}
	if out.AKSIMDS == nil {
		if v, ok := firstRaw(raw, "aksImds", "aks", "aks-imds"); ok {
			var section AKSIMDSSnapshot
			if err := json.Unmarshal(v, &section); err != nil {
				return err
			}
			out.AKSIMDS = &section
		}
	}
	if v, ok := firstRaw(raw, "collection_errors", "collectionErrors"); ok {
		if err := json.Unmarshal(v, &out.CollectionErrors); err != nil {
			return err
		}
	}
	*s = SubscriptionSnapshot(out)
	return nil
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

func (s SectionStatus) isAccessDenied() bool {
	return s.AccessDenied
}

type RBACSnapshot struct {
	RoleAssignments []RoleAssignment `json:"role_assignments"`
	SectionStatus
}

func (s *RBACSnapshot) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias RBACSnapshot
	var out alias
	if v, ok := firstRaw(raw, "role_assignments", "roleAssignments", "assignments"); ok {
		if err := json.Unmarshal(v, &out.RoleAssignments); err != nil {
			return err
		}
	}
	decodeSectionStatus(raw, &out.SectionStatus)
	*s = RBACSnapshot(out)
	return nil
}

type RoleAssignment struct {
	ID                   string `json:"id,omitempty"`
	PrincipalID          string `json:"principal_id,omitempty"`
	PrincipalType        string `json:"principal_type,omitempty"`
	PrincipalDisplayName string `json:"principal_display_name,omitempty"`
	RoleDefinitionID     string `json:"role_definition_id,omitempty"`
	RoleDefinitionName   string `json:"role_definition_name,omitempty"`
	Scope                string `json:"scope,omitempty"`
	Guest                bool   `json:"guest,omitempty"`
}

func (r *RoleAssignment) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	merged := withProperties(raw)
	type alias RoleAssignment
	var out alias
	decodeStringAny(merged, []string{"id", "assignment_id", "assignmentId"}, &out.ID)
	decodeStringAny(merged, []string{"principal_id", "principalId"}, &out.PrincipalID)
	decodeStringAny(merged, []string{"principal_type", "principalType"}, &out.PrincipalType)
	decodeStringAny(merged, []string{"principal_display_name", "principalDisplayName", "display_name"}, &out.PrincipalDisplayName)
	decodeStringAny(merged, []string{"role_definition_id", "roleDefinitionId", "roleDefinitionID"}, &out.RoleDefinitionID)
	decodeStringAny(merged, []string{"role_definition_name", "roleDefinitionName", "role_name", "roleName"}, &out.RoleDefinitionName)
	if out.RoleDefinitionName == "" {
		decodeStringAny(merged, []string{"role", "role_definition", "roleDefinition"}, &out.RoleDefinitionName)
	}
	decodeStringAny(merged, []string{"scope"}, &out.Scope)
	decodeBoolAny(merged, []string{"guest", "is_guest", "isGuest"}, &out.Guest)
	*r = RoleAssignment(out)
	return nil
}

type StorageSnapshot struct {
	Accounts []StorageAccount `json:"accounts"`
	SectionStatus
}

func (s *StorageSnapshot) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias StorageSnapshot
	var out alias
	if v, ok := firstRaw(raw, "accounts", "storage_accounts", "storageAccounts"); ok {
		if err := json.Unmarshal(v, &out.Accounts); err != nil {
			return err
		}
	}
	decodeSectionStatus(raw, &out.SectionStatus)
	*s = StorageSnapshot(out)
	return nil
}

type NetworkACL struct {
	DefaultAction string     `json:"defaultAction,omitempty"`
	Bypass        string     `json:"bypass,omitempty"`
	IPRules       StringList `json:"ipRules,omitempty"`
}

func (n *NetworkACL) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias NetworkACL
	var out alias
	decodeStringAny(raw, []string{"defaultAction", "default_action"}, &out.DefaultAction)
	decodeStringAny(raw, []string{"bypass"}, &out.Bypass)
	if v, ok := firstRaw(raw, "ipRules", "ip_rules"); ok {
		var list StringList
		if err := json.Unmarshal(v, &list); err == nil {
			out.IPRules = list
		} else {
			// Real Azure ARM responses return IPRule objects: [{"value":"203.0.113.1","action":"Allow"}].
			var objs []struct {
				Value   string `json:"value"`
				IPRange string `json:"ipAddressOrRange"`
			}
			if err2 := json.Unmarshal(v, &objs); err2 != nil {
				return err
			}
			for _, obj := range objs {
				val := strings.TrimSpace(obj.Value)
				if val == "" {
					val = strings.TrimSpace(obj.IPRange)
				}
				if val != "" {
					out.IPRules = append(out.IPRules, val)
				}
			}
		}
	}
	*n = NetworkACL(out)
	return nil
}

type StorageAccount struct {
	ID                    string      `json:"id,omitempty"`
	Name                  string      `json:"name,omitempty"`
	Location              string      `json:"location,omitempty"`
	AllowBlobPublicAccess *bool       `json:"allowBlobPublicAccess,omitempty"`
	SupportsHTTPSOnly     *bool       `json:"supportsHttpsTrafficOnly,omitempty"`
	MinimumTLSVersion     string      `json:"minimumTlsVersion,omitempty"`
	PublicNetworkAccess   string      `json:"publicNetworkAccess,omitempty"`
	NetworkACL            *NetworkACL `json:"networkAcls,omitempty"`
}

func (a *StorageAccount) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	merged := withProperties(raw)
	type alias StorageAccount
	var out alias
	decodeStringAny(merged, []string{"id"}, &out.ID)
	decodeStringAny(merged, []string{"name"}, &out.Name)
	decodeStringAny(merged, []string{"location"}, &out.Location)
	decodeBoolPtr(merged, []string{"allowBlobPublicAccess", "allow_blob_public_access"}, &out.AllowBlobPublicAccess)
	decodeBoolPtr(merged, []string{"supportsHttpsTrafficOnly", "supports_https_traffic_only", "supportsHttpsOnly", "https_only"}, &out.SupportsHTTPSOnly)
	decodeStringAny(merged, []string{"minimumTlsVersion", "minimum_tls_version", "minTlsVersion"}, &out.MinimumTLSVersion)
	decodeStringAny(merged, []string{"publicNetworkAccess", "public_network_access"}, &out.PublicNetworkAccess)
	if v, ok := firstRaw(merged, "networkAcls", "network_acls", "networkAcl", "network_acl"); ok {
		var acl NetworkACL
		if err := json.Unmarshal(v, &acl); err != nil {
			return err
		}
		out.NetworkACL = &acl
	}
	var flatDefaultAction string
	decodeStringAny(merged, []string{"network_default_action", "networkDefaultAction", "network_acl_default_action"}, &flatDefaultAction)
	if flatDefaultAction != "" {
		if out.NetworkACL == nil {
			out.NetworkACL = &NetworkACL{DefaultAction: flatDefaultAction}
		} else if strings.TrimSpace(out.NetworkACL.DefaultAction) == "" {
			out.NetworkACL.DefaultAction = flatDefaultAction
		}
	}
	*a = StorageAccount(out)
	return nil
}

type NSGSnapshot struct {
	NetworkSecurityGroups []NetworkSecurityGroup `json:"network_security_groups"`
	SectionStatus
}

func (s *NSGSnapshot) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias NSGSnapshot
	var out alias
	if v, ok := firstRaw(raw, "network_security_groups", "networkSecurityGroups", "nsgs", "security_groups"); ok {
		if err := json.Unmarshal(v, &out.NetworkSecurityGroups); err != nil {
			return err
		}
	}
	decodeSectionStatus(raw, &out.SectionStatus)
	*s = NSGSnapshot(out)
	return nil
}

type NetworkSecurityGroup struct {
	ID            string    `json:"id,omitempty"`
	Name          string    `json:"name,omitempty"`
	Location      string    `json:"location,omitempty"`
	SecurityRules []NSGRule `json:"security_rules"`
}

func (g *NetworkSecurityGroup) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	merged := withProperties(raw)
	type alias NetworkSecurityGroup
	var out alias
	decodeStringAny(merged, []string{"id"}, &out.ID)
	decodeStringAny(merged, []string{"name"}, &out.Name)
	decodeStringAny(merged, []string{"location"}, &out.Location)
	if v, ok := firstRaw(merged, "security_rules", "securityRules", "rules"); ok {
		if err := json.Unmarshal(v, &out.SecurityRules); err != nil {
			return err
		}
	}
	*g = NetworkSecurityGroup(out)
	return nil
}

type NSGRule struct {
	Name                  string     `json:"name,omitempty"`
	Priority              int        `json:"priority,omitempty"`
	Direction             string     `json:"direction,omitempty"`
	Access                string     `json:"access,omitempty"`
	Protocol              string     `json:"protocol,omitempty"`
	SourceAddressPrefix   string     `json:"source_address_prefix,omitempty"`
	SourceAddressPrefixes StringList `json:"source_address_prefixes,omitempty"`
	DestinationPortRange  string     `json:"destination_port_range,omitempty"`
	DestinationPortRanges StringList `json:"destination_port_ranges,omitempty"`
}

func (r *NSGRule) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	merged := withProperties(raw)
	type alias NSGRule
	var out alias
	decodeStringAny(merged, []string{"name"}, &out.Name)
	decodeIntAny(merged, []string{"priority"}, &out.Priority)
	decodeStringAny(merged, []string{"direction"}, &out.Direction)
	decodeStringAny(merged, []string{"access"}, &out.Access)
	decodeStringAny(merged, []string{"protocol"}, &out.Protocol)
	decodeStringAny(merged, []string{"source_address_prefix", "sourceAddressPrefix"}, &out.SourceAddressPrefix)
	if v, ok := firstRaw(merged, "source_address_prefixes", "sourceAddressPrefixes"); ok {
		if err := json.Unmarshal(v, &out.SourceAddressPrefixes); err != nil {
			return err
		}
	}
	decodeStringAny(merged, []string{"destination_port_range", "destinationPortRange"}, &out.DestinationPortRange)
	if v, ok := firstRaw(merged, "destination_port_ranges", "destinationPortRanges"); ok {
		if err := json.Unmarshal(v, &out.DestinationPortRanges); err != nil {
			return err
		}
	}
	*r = NSGRule(out)
	return nil
}

func (r NSGRule) sourcePrefixes() []string {
	out := append([]string(nil), r.SourceAddressPrefixes...)
	if strings.TrimSpace(r.SourceAddressPrefix) != "" {
		out = append(out, r.SourceAddressPrefix)
	}
	return out
}

func (r NSGRule) destinationPorts() []string {
	out := append([]string(nil), r.DestinationPortRanges...)
	if strings.TrimSpace(r.DestinationPortRange) != "" {
		out = append(out, r.DestinationPortRange)
	}
	return out
}

type KeyVaultSnapshot struct {
	Vaults []KeyVault `json:"vaults"`
	SectionStatus
}

func (s *KeyVaultSnapshot) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias KeyVaultSnapshot
	var out alias
	if v, ok := firstRaw(raw, "vaults", "key_vaults", "keyVaults"); ok {
		if err := json.Unmarshal(v, &out.Vaults); err != nil {
			return err
		}
	}
	decodeSectionStatus(raw, &out.SectionStatus)
	*s = KeyVaultSnapshot(out)
	return nil
}

type KeyVault struct {
	ID                      string                 `json:"id,omitempty"`
	Name                    string                 `json:"name,omitempty"`
	Location                string                 `json:"location,omitempty"`
	EnableSoftDelete        *bool                  `json:"enableSoftDelete,omitempty"`
	EnablePurgeProtection   *bool                  `json:"enablePurgeProtection,omitempty"`
	EnableRBACAuthorization *bool                  `json:"enableRbacAuthorization,omitempty"`
	PublicNetworkAccess     string                 `json:"publicNetworkAccess,omitempty"`
	NetworkACL              *NetworkACL            `json:"networkAcls,omitempty"`
	AccessPolicies          []KeyVaultAccessPolicy `json:"accessPolicies,omitempty"`
}

func (v *KeyVault) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	merged := withProperties(raw)
	type alias KeyVault
	var out alias
	decodeStringAny(merged, []string{"id"}, &out.ID)
	decodeStringAny(merged, []string{"name"}, &out.Name)
	decodeStringAny(merged, []string{"location"}, &out.Location)
	decodeBoolPtr(merged, []string{"enableSoftDelete", "enable_soft_delete"}, &out.EnableSoftDelete)
	decodeBoolPtr(merged, []string{"enablePurgeProtection", "enable_purge_protection"}, &out.EnablePurgeProtection)
	decodeBoolPtr(merged, []string{"enableRbacAuthorization", "enableRBACAuthorization", "enable_rbac_authorization"}, &out.EnableRBACAuthorization)
	decodeStringAny(merged, []string{"publicNetworkAccess", "public_network_access"}, &out.PublicNetworkAccess)
	if v, ok := firstRaw(merged, "networkAcls", "network_acls", "networkAcl", "network_acl"); ok {
		var acl NetworkACL
		if err := json.Unmarshal(v, &acl); err != nil {
			return err
		}
		out.NetworkACL = &acl
	}
	var flatDefaultAction string
	decodeStringAny(merged, []string{"network_default_action", "networkDefaultAction", "network_acl_default_action"}, &flatDefaultAction)
	if flatDefaultAction != "" {
		if out.NetworkACL == nil {
			out.NetworkACL = &NetworkACL{DefaultAction: flatDefaultAction}
		} else if strings.TrimSpace(out.NetworkACL.DefaultAction) == "" {
			out.NetworkACL.DefaultAction = flatDefaultAction
		}
	}
	if v, ok := firstRaw(merged, "accessPolicies", "access_policies"); ok {
		if err := json.Unmarshal(v, &out.AccessPolicies); err != nil {
			return err
		}
	}
	*v = KeyVault(out)
	return nil
}

type KeyVaultAccessPolicy struct {
	ObjectID    string              `json:"object_id,omitempty"`
	TenantID    string              `json:"tenant_id,omitempty"`
	Permissions KeyVaultPermissions `json:"permissions,omitempty"`
}

func (p *KeyVaultAccessPolicy) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias KeyVaultAccessPolicy
	var out alias
	decodeStringAny(raw, []string{"object_id", "objectId"}, &out.ObjectID)
	decodeStringAny(raw, []string{"tenant_id", "tenantId"}, &out.TenantID)
	if v, ok := firstRaw(raw, "permissions"); ok {
		if err := json.Unmarshal(v, &out.Permissions); err != nil {
			return err
		}
	}
	if v, ok := firstRaw(raw, "key_permissions", "keyPermissions"); ok {
		var list StringList
		if err := json.Unmarshal(v, &list); err != nil {
			return err
		}
		out.Permissions.Keys = append(out.Permissions.Keys, list...)
	}
	if v, ok := firstRaw(raw, "secret_permissions", "secretPermissions"); ok {
		var list StringList
		if err := json.Unmarshal(v, &list); err != nil {
			return err
		}
		out.Permissions.Secrets = append(out.Permissions.Secrets, list...)
	}
	if v, ok := firstRaw(raw, "certificate_permissions", "certificatePermissions"); ok {
		var list StringList
		if err := json.Unmarshal(v, &list); err != nil {
			return err
		}
		out.Permissions.Certificates = append(out.Permissions.Certificates, list...)
	}
	if v, ok := firstRaw(raw, "storage_permissions", "storagePermissions"); ok {
		var list StringList
		if err := json.Unmarshal(v, &list); err != nil {
			return err
		}
		out.Permissions.Storage = append(out.Permissions.Storage, list...)
	}
	*p = KeyVaultAccessPolicy(out)
	return nil
}

type KeyVaultPermissions struct {
	Keys         StringList `json:"keys,omitempty"`
	Secrets      StringList `json:"secrets,omitempty"`
	Certificates StringList `json:"certificates,omitempty"`
	Storage      StringList `json:"storage,omitempty"`
	All          bool       `json:"all,omitempty"`
}

func (p *KeyVaultPermissions) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	if trimmed[0] == '"' || trimmed[0] == '[' {
		var list StringList
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		p.Secrets = list
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	decodeStringListAny(raw, []string{"keys", "keyPermissions", "key_permissions"}, &p.Keys)
	decodeStringListAny(raw, []string{"secrets", "secretPermissions", "secret_permissions"}, &p.Secrets)
	decodeStringListAny(raw, []string{"certificates", "certificatePermissions", "certificate_permissions"}, &p.Certificates)
	decodeStringListAny(raw, []string{"storage", "storagePermissions", "storage_permissions"}, &p.Storage)
	decodeBoolAny(raw, []string{"all"}, &p.All)
	return nil
}

func (p KeyVaultPermissions) grantsBroadAccess() bool {
	if p.All {
		return true
	}
	for _, group := range [][]string{p.Keys, p.Secrets, p.Certificates, p.Storage} {
		hasList, hasGet := false, false
		for _, raw := range group {
			perm := strings.ToLower(strings.TrimSpace(raw))
			switch perm {
			case "all", "write", "delete", "purge", "restore", "recover", "backup", "set", "create", "update", "import", "release":
				return true
			case "list":
				hasList = true
			case "get":
				hasGet = true
			}
		}
		if hasList && hasGet {
			return true
		}
	}
	return false
}

type AKSIMDSSnapshot struct {
	Clusters []AKSCluster     `json:"clusters,omitempty"`
	VMs      []VirtualMachine `json:"vms,omitempty"`
	SectionStatus
}

func (s *AKSIMDSSnapshot) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	type alias AKSIMDSSnapshot
	var out alias
	if v, ok := firstRaw(raw, "clusters", "aks_clusters", "aksClusters", "managed_clusters"); ok {
		if err := json.Unmarshal(v, &out.Clusters); err != nil {
			return err
		}
	}
	if v, ok := firstRaw(raw, "vms", "virtual_machines", "virtualMachines", "instances", "vm_instances"); ok {
		if err := json.Unmarshal(v, &out.VMs); err != nil {
			return err
		}
	}
	decodeSectionStatus(raw, &out.SectionStatus)
	*s = AKSIMDSSnapshot(out)
	return nil
}

type APIServerAccessProfile struct {
	EnablePrivateCluster *bool      `json:"enablePrivateCluster,omitempty"`
	AuthorizedIPRanges   StringList `json:"authorizedIpRanges,omitempty"`
}

func (p *APIServerAccessProfile) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if v, ok := firstRaw(raw, "enablePrivateCluster", "enable_private_cluster", "privateCluster", "private_cluster"); ok {
		var b bool
		if err := json.Unmarshal(v, &b); err == nil {
			p.EnablePrivateCluster = &b
		}
	}
	if v, ok := firstRaw(raw, "authorizedIpRanges", "authorizedIPRanges", "authorized_ip_ranges"); ok {
		if err := json.Unmarshal(v, &p.AuthorizedIPRanges); err != nil {
			return err
		}
	}
	return nil
}

type AKSCluster struct {
	ID                     string                  `json:"id,omitempty"`
	Name                   string                  `json:"name,omitempty"`
	Location               string                  `json:"location,omitempty"`
	EnableRBAC             *bool                   `json:"enableRBAC,omitempty"`
	EnablePrivateCluster   *bool                   `json:"enablePrivateCluster,omitempty"`
	AuthorizedIPRanges     StringList              `json:"authorizedIpRanges,omitempty"`
	DisableLocalAccounts   *bool                   `json:"disableLocalAccounts,omitempty"`
	APIServerAccessProfile *APIServerAccessProfile `json:"apiServerAccessProfile,omitempty"`
}

func (c *AKSCluster) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	merged := withProperties(raw)
	type alias AKSCluster
	var out alias
	decodeStringAny(merged, []string{"id"}, &out.ID)
	decodeStringAny(merged, []string{"name"}, &out.Name)
	decodeStringAny(merged, []string{"location"}, &out.Location)
	decodeBoolPtr(merged, []string{"enableRBAC", "enable_rbac", "rbac_enabled", "rbacEnabled"}, &out.EnableRBAC)
	decodeBoolPtr(merged, []string{"enablePrivateCluster", "enable_private_cluster", "privateCluster", "private_cluster"}, &out.EnablePrivateCluster)
	if v, ok := firstRaw(merged, "authorizedIpRanges", "authorizedIPRanges", "authorized_ip_ranges"); ok {
		if err := json.Unmarshal(v, &out.AuthorizedIPRanges); err != nil {
			return err
		}
	}
	decodeBoolPtr(merged, []string{"disableLocalAccounts", "disable_local_accounts", "local_accounts_disabled"}, &out.DisableLocalAccounts)
	if v, ok := firstRaw(merged, "apiServerAccessProfile", "api_server_access_profile"); ok {
		var profile APIServerAccessProfile
		if err := json.Unmarshal(v, &profile); err != nil {
			return err
		}
		out.APIServerAccessProfile = &profile
	}
	if out.APIServerAccessProfile != nil {
		if out.APIServerAccessProfile.EnablePrivateCluster != nil {
			out.EnablePrivateCluster = out.APIServerAccessProfile.EnablePrivateCluster
		}
		if len(out.APIServerAccessProfile.AuthorizedIPRanges) > 0 {
			out.AuthorizedIPRanges = append(StringList(nil), out.APIServerAccessProfile.AuthorizedIPRanges...)
		}
	}
	*c = AKSCluster(out)
	return nil
}

type VMUserAssignedIdentity struct {
	PrincipalID string `json:"principal_id,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
}

type VMIdentity struct {
	Type                   string                            `json:"type,omitempty"`
	PrincipalID            string                            `json:"principal_id,omitempty"`
	TenantID               string                            `json:"tenant_id,omitempty"`
	UserAssignedIdentities map[string]VMUserAssignedIdentity `json:"user_assigned_identities,omitempty"`
}

func (i *VMIdentity) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	if trimmed[0] == '"' {
		return json.Unmarshal(trimmed, &i.Type)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	decodeStringAny(raw, []string{"type"}, &i.Type)
	decodeStringAny(raw, []string{"principal_id", "principalId"}, &i.PrincipalID)
	decodeStringAny(raw, []string{"tenant_id", "tenantId"}, &i.TenantID)
	if v, ok := firstRaw(raw, "user_assigned_identities", "userAssignedIdentities"); ok {
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) > 0 && trimmed[0] == '[' {
			var list []json.RawMessage
			if err := json.Unmarshal(trimmed, &list); err != nil {
				return err
			}
			i.UserAssignedIdentities = make(map[string]VMUserAssignedIdentity, len(list))
			for idx, entry := range list {
				var key string
				var identity VMUserAssignedIdentity
				if json.Unmarshal(entry, &key) == nil {
					i.UserAssignedIdentities[key] = identity
					continue
				}
				var obj map[string]json.RawMessage
				if json.Unmarshal(entry, &obj) == nil {
					decodeStringAny(obj, []string{"id", "resource_id", "resourceId"}, &key)
					decodeStringAny(obj, []string{"principal_id", "principalId"}, &identity.PrincipalID)
					decodeStringAny(obj, []string{"client_id", "clientId"}, &identity.ClientID)
				}
				if key == "" {
					key = fmt.Sprintf("user-assigned-%d", idx)
				}
				i.UserAssignedIdentities[key] = identity
			}
			return nil
		}
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(v, &entries); err != nil {
			return err
		}
		i.UserAssignedIdentities = make(map[string]VMUserAssignedIdentity, len(entries))
		for key, entry := range entries {
			var obj map[string]json.RawMessage
			var identity VMUserAssignedIdentity
			if json.Unmarshal(entry, &obj) == nil {
				decodeStringAny(obj, []string{"principal_id", "principalId"}, &identity.PrincipalID)
				decodeStringAny(obj, []string{"client_id", "clientId"}, &identity.ClientID)
			}
			i.UserAssignedIdentities[key] = identity
		}
	}
	return nil
}

func (i *VMIdentity) hasManagedIdentity() bool {
	if i == nil {
		return false
	}
	normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.TrimSpace(i.Type)))
	if normalized != "" && normalized != "none" {
		return true
	}
	if strings.TrimSpace(i.PrincipalID) != "" || len(i.UserAssignedIdentities) > 0 {
		return true
	}
	return false
}

func (i *VMIdentity) principalIDs() []string {
	if i == nil {
		return nil
	}
	var out []string
	if id := strings.TrimSpace(i.PrincipalID); id != "" {
		out = append(out, id)
	}
	for key, identity := range i.UserAssignedIdentities {
		id := strings.TrimSpace(identity.PrincipalID)
		if id == "" {
			id = strings.TrimSpace(key)
		}
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

type VMMetadataOptions struct {
	HTTPTokens string `json:"http_tokens,omitempty"`
}

func (m *VMMetadataOptions) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	decodeStringAny(raw, []string{"http_tokens", "httpTokens"}, &m.HTTPTokens)
	return nil
}

type VirtualMachine struct {
	ID                  string             `json:"id,omitempty"`
	Name                string             `json:"name,omitempty"`
	Location            string             `json:"location,omitempty"`
	Identity            *VMIdentity        `json:"identity,omitempty"`
	IdentityType        string             `json:"identity_type,omitempty"`
	ManagedIdentity     bool               `json:"managed_identity,omitempty"`
	PrincipalID         string             `json:"principal_id,omitempty"`
	RoleAssignments     []RoleAssignment   `json:"role_assignments,omitempty"`
	Roles               StringList         `json:"roles,omitempty"`
	Privileged          bool               `json:"privileged,omitempty"`
	MetadataOptions     *VMMetadataOptions `json:"metadata_options,omitempty"`
	IMDSExposed         bool               `json:"imds_exposed,omitempty"`
	IMDSRestricted      *bool              `json:"imds_restricted,omitempty"`
	IMDSAllowedNetworks StringList         `json:"imds_allowed_networks,omitempty"`
}

func decodeVMIdentityRaw(raw json.RawMessage, out *VirtualMachine) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	if trimmed[0] == '{' || trimmed[0] == '"' {
		var identity VMIdentity
		if err := json.Unmarshal(raw, &identity); err != nil {
			return err
		}
		if out.Identity == nil {
			out.Identity = &identity
		} else if identity.Type != "" && out.Identity.Type == "" {
			out.Identity.Type = identity.Type
		}
		return nil
	}
	var flag bool
	if json.Unmarshal(raw, &flag) == nil && flag {
		out.ManagedIdentity = true
	}
	return nil
}

func (v *VirtualMachine) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	merged := withProperties(raw)
	type alias VirtualMachine
	var out alias
	decodeStringAny(merged, []string{"id"}, &out.ID)
	decodeStringAny(merged, []string{"name"}, &out.Name)
	decodeStringAny(merged, []string{"location"}, &out.Location)
	if rawIdentity, ok := firstRaw(merged, "identity"); ok {
		if err := decodeVMIdentityRaw(rawIdentity, (*VirtualMachine)(&out)); err != nil {
			return err
		}
	}
	if rawIdentity, ok := firstRaw(merged, "managed_identity", "managedIdentity"); ok {
		if err := decodeVMIdentityRaw(rawIdentity, (*VirtualMachine)(&out)); err != nil {
			return err
		}
	}
	decodeStringAny(merged, []string{"identity_type", "identityType"}, &out.IdentityType)
	decodeBoolAny(merged, []string{"managed_identity", "managedIdentity"}, &out.ManagedIdentity)
	decodeStringAny(merged, []string{"principal_id", "principalId"}, &out.PrincipalID)
	if val, ok := firstRaw(merged, "role_assignments", "roleAssignments", "assignments"); ok {
		if err := json.Unmarshal(val, &out.RoleAssignments); err != nil {
			var list StringList
			if err2 := json.Unmarshal(val, &list); err2 != nil {
				return err
			}
			out.Roles = append(out.Roles, list...)
		}
	}
	if val, ok := firstRaw(merged, "roles", "assigned_roles", "assignedRoles", "privileged_roles", "privilegedRoles"); ok {
		if err := json.Unmarshal(val, &out.Roles); err != nil {
			var list []RoleAssignment
			if err2 := json.Unmarshal(val, &list); err2 != nil {
				return err
			}
			out.RoleAssignments = append(out.RoleAssignments, list...)
		}
	}
	decodeBoolAny(merged, []string{"privileged", "has_privileged_role", "hasPrivilegedRole", "privileged_identity_scope", "privilegedIdentityScope"}, &out.Privileged)
	if val, ok := firstRaw(merged, "metadata_options", "metadataOptions"); ok {
		var opts VMMetadataOptions
		if err := json.Unmarshal(val, &opts); err != nil {
			return err
		}
		out.MetadataOptions = &opts
	}
	decodeBoolAny(merged, []string{"imds_exposed", "imdsExposed", "metadata_exposed", "metadataExposed", "metadata_unrestricted", "imds_unrestricted", "unrestricted_imds", "imds_v1_enabled", "imdsV1Enabled"}, &out.IMDSExposed)
	if val, ok := firstRaw(merged, "imds_restricted", "imdsRestricted", "metadata_restricted", "metadataRestricted"); ok {
		var restricted bool
		if err := json.Unmarshal(val, &restricted); err == nil {
			out.IMDSRestricted = &restricted
		}
	}
	if val, ok := firstRaw(merged, "imds_allowed_networks", "imdsAllowedNetworks", "allowed_metadata_networks", "allowedMetadataNetworks"); ok {
		if err := json.Unmarshal(val, &out.IMDSAllowedNetworks); err != nil {
			return err
		}
	}
	*v = VirtualMachine(out)
	return nil
}

func (v VirtualMachine) hasManagedIdentity() bool {
	if v.ManagedIdentity {
		return true
	}
	if normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.TrimSpace(v.IdentityType))); normalized != "" && normalized != "none" {
		return true
	}
	if v.Identity != nil && v.Identity.hasManagedIdentity() {
		return true
	}
	return strings.TrimSpace(v.PrincipalID) != ""
}

func (v VirtualMachine) principalIDs() []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	add(v.PrincipalID)
	for _, id := range v.Identity.principalIDs() {
		add(id)
	}
	return out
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

func decodeSectionStatus(raw map[string]json.RawMessage, dst *SectionStatus) {
	decodeStringAny(raw, []string{"error"}, &dst.Error)
	decodeStringAny(raw, []string{"collection_error", "collectionError"}, &dst.CollectionError)
	decodeBoolAny(raw, []string{"unavailable"}, &dst.Unavailable)
	decodeBoolAny(raw, []string{"access_denied", "accessDenied"}, &dst.AccessDenied)
	decodeBoolAny(raw, []string{"truncated"}, &dst.Truncated)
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

func withProperties(raw map[string]json.RawMessage) map[string]json.RawMessage {
	propsRaw, ok := raw["properties"]
	if !ok || isNull(propsRaw) {
		return raw
	}
	var props map[string]json.RawMessage
	if json.Unmarshal(propsRaw, &props) != nil {
		return raw
	}
	merged := make(map[string]json.RawMessage, len(raw)+len(props))
	for k, v := range props {
		merged[k] = v
	}
	for k, v := range raw {
		if k != "properties" {
			merged[k] = v
		}
	}
	return merged
}

func decodeStringAny(raw map[string]json.RawMessage, keys []string, dst *string) {
	if v, ok := firstRaw(raw, keys...); ok {
		_ = json.Unmarshal(v, dst)
	}
}

func decodeBoolAny(raw map[string]json.RawMessage, keys []string, dst *bool) {
	if v, ok := firstRaw(raw, keys...); ok {
		_ = json.Unmarshal(v, dst)
	}
}

func decodeBoolPtr(raw map[string]json.RawMessage, keys []string, dst **bool) {
	if v, ok := firstRaw(raw, keys...); ok {
		var b bool
		if json.Unmarshal(v, &b) == nil {
			*dst = &b
		}
	}
}

func boolPointer(v bool) *bool {
	return &v
}

func decodeIntAny(raw map[string]json.RawMessage, keys []string, dst *int) {
	if v, ok := firstRaw(raw, keys...); ok {
		_ = json.Unmarshal(v, dst)
	}
}

func decodeStringListAny(raw map[string]json.RawMessage, keys []string, dst *StringList) {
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
