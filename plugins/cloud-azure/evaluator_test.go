package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func evaluateForTest(t *testing.T, snapshot *SubscriptionSnapshot, checks ...string) *ScanResult {
	t.Helper()
	result, err := EvaluateSnapshot(snapshot, EvaluateOptions{Checks: checks, Now: testNow})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	return result
}

func TestCompleteCleanSnapshotReport(t *testing.T) {
	result := evaluateForTest(t, cleanFixture())
	if len(result.Findings) != 0 {
		t.Fatalf("findings = %d, want 0: %+v", len(result.Findings), result.Findings)
	}
	if result.SchemaVersion != FindingSchema || result.Schema != "vulnfrog.scan.v1" || result.Scanner != CollectorName {
		t.Fatalf("unexpected scan header: %+v", result)
	}
	report := result.CollectorReport
	if report.Status != "complete" || !report.Authoritative || report.Truncated || report.Error != "" {
		t.Fatalf("unexpected complete collector report: %+v", report)
	}
	if report.Collector != CollectorName || report.SchemaVersion != CollectorSchema || report.CoverageVersion != 1 {
		t.Fatalf("unexpected collector report metadata: %+v", report)
	}
	if report.Observation == nil {
		t.Fatalf("missing observation")
	}
	obs := report.Observation
	if obs.State != "present" || obs.Reason != "" || obs.SchemaVersion != ObservationSchema || !obs.Authoritative {
		t.Fatalf("unexpected observation: %+v", obs)
	}
	if obs.ObservedAt == nil || !obs.ObservedAt.Equal(testNow) {
		t.Fatalf("observation observed_at = %v, want %v", obs.ObservedAt, testNow)
	}
	if !reflect.DeepEqual(report, result.Report) {
		t.Fatalf("report and collector_report differ: %+v vs %+v", report, result.Report)
	}
	for _, domain := range domainOrder {
		if report.Domains[domain] != "observed" {
			t.Fatalf("domains[%s] = %q, want observed", domain, report.Domains[domain])
		}
	}
	if result.Summary.Status != "complete" || !result.Summary.Authoritative || !result.Summary.Complete || result.Summary.FindingCount != 0 {
		t.Fatalf("unexpected summary: %+v", result.Summary)
	}
	if result.Summary.UnknownDomains == nil || len(result.Summary.UnknownDomains) != 0 {
		t.Fatalf("unknown domains = %#v, want empty slice", result.Summary.UnknownDomains)
	}
	if len(result.Summary.BySeverity) != 5 || result.Summary.BySeverity["critical"] != 0 {
		t.Fatalf("by severity = %v", result.Summary.BySeverity)
	}
	for _, check := range pluginCapabilities {
		if _, ok := result.Summary.ByCheck[check]; !ok {
			t.Fatalf("by_check missing %q: %v", check, result.Summary.ByCheck)
		}
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal raw result: %v", err)
	}
	if !bytes.Equal(raw["collector_report"], raw["report"]) {
		t.Fatalf("collector_report and report JSON differ:\n%s\n%s", raw["collector_report"], raw["report"])
	}
	if !strings.Contains(string(data), `"truncated":false`) {
		t.Fatalf("JSON result missing truncated false: %s", data)
	}
}

func TestAllRulesDeterministicFindings(t *testing.T) {
	snapshot := findingFixture()
	result := evaluateForTest(t, snapshot)
	assertRules(t, result,
		RuleAKS001, RuleAKS002, RuleAKS003, RuleIMDS001,
		RuleKV001, RuleKV002, RuleKV003,
		RuleNSG001, RuleRBAC001,
		RuleStorage001, RuleStorage002, RuleStorage003,
	)
	if len(result.Findings) != 12 {
		t.Fatalf("findings = %d, want 12", len(result.Findings))
	}
	if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative {
		t.Fatalf("report = %+v", result.CollectorReport)
	}
	seenFingerprints := map[string]bool{}
	prevRule, prevResource, prevFP := "", "", ""
	for _, finding := range result.Findings {
		if finding.SchemaVersion != FindingSchema || finding.Schema != FindingSchema {
			t.Fatalf("finding schema = %q/%q", finding.SchemaVersion, finding.Schema)
		}
		if finding.ID == "" || !strings.HasPrefix(finding.ID, "azure-") {
			t.Fatalf("invalid finding id: %q", finding.ID)
		}
		if len(finding.Fingerprint) != 64 {
			t.Fatalf("fingerprint length = %d, want 64", len(finding.Fingerprint))
		}
		if _, err := hex.DecodeString(finding.Fingerprint); err != nil {
			t.Fatalf("fingerprint is not hex: %v", err)
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{testSubscriptionID, finding.RuleID, finding.Resource}, "|")))
		if want := hex.EncodeToString(sum[:]); finding.Fingerprint != want {
			t.Fatalf("fingerprint = %s, want %s", finding.Fingerprint, want)
		}
		if seenFingerprints[finding.Fingerprint] {
			t.Fatalf("duplicate fingerprint %s", finding.Fingerprint)
		}
		seenFingerprints[finding.Fingerprint] = true
		if finding.Title == "" || finding.Description == "" || finding.Remediation == "" {
			t.Fatalf("incomplete finding text: %+v", finding)
		}
		if finding.Category != "compliance" || finding.Status != "open" || finding.Collector != CollectorName {
			t.Fatalf("unexpected finding metadata: %+v", finding)
		}
		if finding.AccountID != testSubscriptionID {
			t.Fatalf("account_id = %q", finding.AccountID)
		}
		if len(finding.Controls) == 0 {
			t.Fatalf("finding %s missing controls", finding.RuleID)
		}
		meta, ok := ruleTable[finding.RuleID]
		if !ok {
			t.Fatalf("rule %s missing metadata", finding.RuleID)
		}
		if finding.Severity != meta.Severity || finding.Domain != meta.Check {
			t.Fatalf("rule %s severity/domain = %q/%q, want %q/%q", finding.RuleID, finding.Severity, finding.Domain, meta.Severity, meta.Check)
		}
		if finding.ObservedAt != testNow.Format(time.RFC3339) {
			t.Fatalf("observed_at = %q, want %q", finding.ObservedAt, testNow.Format(time.RFC3339))
		}
		if _, err := time.Parse(time.RFC3339, finding.ObservedAt); err != nil {
			t.Fatalf("observed_at not RFC3339: %v", err)
		}
		if len(finding.Evidence) == 0 {
			t.Fatalf("finding %s missing evidence", finding.RuleID)
		}
		if prevRule > finding.RuleID {
			t.Fatalf("findings not sorted by rule: %s before %s", prevRule, finding.RuleID)
		}
		if finding.RuleID == prevRule && prevResource > finding.Resource {
			t.Fatalf("findings not sorted by resource")
		}
		if finding.RuleID == prevRule && finding.Resource == prevResource && prevFP > finding.Fingerprint {
			t.Fatalf("findings not sorted by fingerprint")
		}
		prevRule, prevResource, prevFP = finding.RuleID, finding.Resource, finding.Fingerprint
	}

	// Reverse input ordering and verify evaluation remains byte-identical.
	reordered := findingFixture()
	reversed := make([]StorageAccount, len(reordered.Storage.Accounts))
	for i := range reordered.Storage.Accounts {
		reversed[len(reordered.Storage.Accounts)-1-i] = reordered.Storage.Accounts[i]
	}
	reordered.Storage.Accounts = reversed
	reordered.RBAC.RoleAssignments = append([]RoleAssignment{{
		ID:                 "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Authorization/roleAssignments/reader-z",
		PrincipalID:        "reader-user",
		PrincipalType:      "User",
		RoleDefinitionName: "Reader",
		Scope:              "/subscriptions/" + testSubscriptionID,
	}}, reordered.RBAC.RoleAssignments...)
	firstData, _ := json.Marshal(result.Findings)
	second := evaluateForTest(t, reordered)
	secondData, _ := json.Marshal(second.Findings)
	if !bytes.Equal(firstData, secondData) {
		t.Fatalf("findings are not deterministic across input order")
	}
}

func TestRBACRuleVariants(t *testing.T) {
	ownerGUID := "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	contributorGUID := "b24988ac-6180-42a0-ab88-20f7382dd24c"
	uaaGUID := "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
	cases := []struct {
		name       string
		assignment RoleAssignment
		want       []string
	}{
		{
			name:       "owner name at subscription scope",
			assignment: RoleAssignment{RoleDefinitionName: "Owner", PrincipalType: "User", Scope: "/subscriptions/" + testSubscriptionID},
			want:       []string{RuleRBAC001},
		},
		{
			name:       "contributor guid at resource group scope for user",
			assignment: RoleAssignment{RoleDefinitionID: "/providers/Microsoft.Authorization/roleDefinitions/" + contributorGUID, PrincipalType: "User", Scope: "/subscriptions/" + testSubscriptionID + "/resourceGroups/rg"},
			want:       nil,
		},
		{
			name:       "contributor guid at resource group scope for service principal",
			assignment: RoleAssignment{RoleDefinitionID: "/providers/Microsoft.Authorization/roleDefinitions/" + contributorGUID, PrincipalType: "ServicePrincipal", Scope: "/subscriptions/" + testSubscriptionID + "/resourceGroups/rg"},
			want:       []string{RuleRBAC001},
		},
		{
			name:       "user access administrator guid at management group scope",
			assignment: RoleAssignment{RoleDefinitionID: uaaGUID, PrincipalType: "User", Scope: "/providers/Microsoft.Management/managementGroups/mg-root"},
			want:       []string{RuleRBAC001},
		},
		{
			name:       "owner guid at root scope",
			assignment: RoleAssignment{RoleDefinitionID: ownerGUID, PrincipalType: "User", Scope: "/"},
			want:       []string{RuleRBAC001},
		},
		{
			name:       "guest flag at resource group scope",
			assignment: RoleAssignment{RoleDefinitionName: "Owner", PrincipalType: "User", Scope: "/subscriptions/" + testSubscriptionID + "/resourceGroups/rg", Guest: true},
			want:       []string{RuleRBAC001},
		},
		{
			name:       "guest principal type at resource group scope",
			assignment: RoleAssignment{RoleDefinitionName: "Owner", PrincipalType: "Guest", Scope: "/subscriptions/" + testSubscriptionID + "/resourceGroups/rg"},
			want:       []string{RuleRBAC001},
		},
		{
			name:       "external guest display name at resource group scope",
			assignment: RoleAssignment{RoleDefinitionName: "Owner", PrincipalType: "User", PrincipalDisplayName: "partner_example.com#EXT#@contoso.onmicrosoft.com", Scope: "/subscriptions/" + testSubscriptionID + "/resourceGroups/rg"},
			want:       []string{RuleRBAC001},
		},
		{
			name:       "reader at subscription scope is not privileged",
			assignment: RoleAssignment{RoleDefinitionName: "Reader", PrincipalType: "ServicePrincipal", Scope: "/subscriptions/" + testSubscriptionID},
			want:       nil,
		},
		{
			name:       "owner at resource group scope for user",
			assignment: RoleAssignment{RoleDefinitionName: "Owner", PrincipalType: "User", Scope: "/subscriptions/" + testSubscriptionID + "/resourceGroups/rg"},
			want:       nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := cleanFixture()
			snapshot.RBAC = &RBACSnapshot{RoleAssignments: []RoleAssignment{tc.assignment}}
			result := evaluateForTest(t, snapshot, "azure-rbac")
			assertRules(t, result, tc.want...)
		})
	}
}

func TestStorageRuleVariants(t *testing.T) {
	cases := []struct {
		name    string
		account StorageAccount
		want    []string
	}{
		{
			name:    "public blob access only",
			account: StorageAccount{Name: "publicblob", AllowBlobPublicAccess: bp(true), SupportsHTTPSOnly: bp(true), MinimumTLSVersion: "TLS1_2", PublicNetworkAccess: "Disabled", NetworkACL: &NetworkACL{DefaultAction: "Deny"}},
			want:    []string{RuleStorage001},
		},
		{
			name:    "https traffic disabled",
			account: StorageAccount{Name: "nohttps", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(false), MinimumTLSVersion: "TLS1_2", PublicNetworkAccess: "Disabled", NetworkACL: &NetworkACL{DefaultAction: "Deny"}},
			want:    []string{RuleStorage002},
		},
		{
			name:    "tls 1.0",
			account: StorageAccount{Name: "tls10", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(true), MinimumTLSVersion: "TLS1_0", PublicNetworkAccess: "Disabled", NetworkACL: &NetworkACL{DefaultAction: "Deny"}},
			want:    []string{RuleStorage002},
		},
		{
			name:    "tls 1.1",
			account: StorageAccount{Name: "tls11", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(true), MinimumTLSVersion: "TLS1_1", PublicNetworkAccess: "Disabled", NetworkACL: &NetworkACL{DefaultAction: "Deny"}},
			want:    []string{RuleStorage002},
		},
		{
			name:    "tls missing",
			account: StorageAccount{Name: "tlsmissing", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(true), PublicNetworkAccess: "Disabled", NetworkACL: &NetworkACL{DefaultAction: "Deny"}},
			want:    []string{RuleStorage002},
		},
		{
			name:    "tls 1.3",
			account: StorageAccount{Name: "tls13", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(true), MinimumTLSVersion: "TLS1_3", PublicNetworkAccess: "Disabled", NetworkACL: &NetworkACL{DefaultAction: "Deny"}},
			want:    nil,
		},
		{
			name:    "public network enabled with allow default action",
			account: StorageAccount{Name: "publicnet", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(true), MinimumTLSVersion: "TLS1_2", PublicNetworkAccess: "Enabled", NetworkACL: &NetworkACL{DefaultAction: "Allow"}},
			want:    []string{RuleStorage003},
		},
		{
			name:    "public network empty with no acl defaults to allowed",
			account: StorageAccount{Name: "defaultnet", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(true), MinimumTLSVersion: "TLS1_2"},
			want:    []string{RuleStorage003},
		},
		{
			name:    "public network enabled with deny default action",
			account: StorageAccount{Name: "denynet", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(true), MinimumTLSVersion: "TLS1_2", PublicNetworkAccess: "Enabled", NetworkACL: &NetworkACL{DefaultAction: "Deny"}},
			want:    nil,
		},
		{
			name:    "public network disabled with allow default action",
			account: StorageAccount{Name: "disablednet", AllowBlobPublicAccess: bp(false), SupportsHTTPSOnly: bp(true), MinimumTLSVersion: "TLS1_2", PublicNetworkAccess: "Disabled", NetworkACL: &NetworkACL{DefaultAction: "Allow"}},
			want:    nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := cleanFixture()
			snapshot.Storage = &StorageSnapshot{Accounts: []StorageAccount{tc.account}}
			result := evaluateForTest(t, snapshot, "azure-storage")
			assertRules(t, result, tc.want...)
		})
	}
}

func TestNSGRuleVariants(t *testing.T) {
	cases := []struct {
		name string
		rule NSGRule
		want []string
	}{
		{
			name: "wildcard source ssh",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "*", DestinationPortRange: "22"},
			want: []string{RuleNSG001},
		},
		{
			name: "internet source rdp",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "Internet", DestinationPortRange: "3389"},
			want: []string{RuleNSG001},
		},
		{
			name: "any source postgres",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "Any", DestinationPortRange: "5432"},
			want: []string{RuleNSG001},
		},
		{
			name: "ipv4 any range covering sensitive ports",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "0.0.0.0/0", DestinationPortRange: "1-1024"},
			want: []string{RuleNSG001},
		},
		{
			name: "ipv6 any docker port",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "::/0", DestinationPortRange: "2375"},
			want: []string{RuleNSG001},
		},
		{
			name: "wildcard destination port",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "*", DestinationPortRange: "*"},
			want: []string{RuleNSG001},
		},
		{
			name: "source prefixes array with internet",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefixes: []string{"10.0.0.0/8", "Internet"}, DestinationPortRange: "1433"},
			want: []string{RuleNSG001},
		},
		{
			name: "destination port ranges array",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "*", DestinationPortRanges: []string{"3306", "6379"}},
			want: []string{RuleNSG001},
		},
		{
			name: "deny rule is ignored",
			rule: NSGRule{Direction: "Inbound", Access: "Deny", SourceAddressPrefix: "*", DestinationPortRange: "22"},
			want: nil,
		},
		{
			name: "outbound allow is ignored",
			rule: NSGRule{Direction: "Outbound", Access: "Allow", SourceAddressPrefix: "*", DestinationPortRange: "22"},
			want: nil,
		},
		{
			name: "restricted source is ignored",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "10.0.0.0/8", DestinationPortRange: "22"},
			want: nil,
		},
		{
			name: "non-sensitive port range",
			rule: NSGRule{Direction: "Inbound", Access: "Allow", SourceAddressPrefix: "*", DestinationPortRange: "4000-5000"},
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := cleanFixture()
			snapshot.NSG = &NSGSnapshot{NetworkSecurityGroups: []NetworkSecurityGroup{{
				ID:            "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Network/networkSecurityGroups/nsg-test",
				Name:          "nsg-test",
				SecurityRules: []NSGRule{tc.rule},
			}}}
			result := evaluateForTest(t, snapshot, "azure-nsg")
			assertRules(t, result, tc.want...)
		})
	}
}

func TestKeyVaultRuleVariants(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*KeyVault)
		want   []string
	}{
		{name: "clean vault", mutate: func(v *KeyVault) {}, want: nil},
		{name: "soft delete disabled", mutate: func(v *KeyVault) { v.EnableSoftDelete = bp(false) }, want: []string{RuleKV001}},
		{name: "purge protection disabled", mutate: func(v *KeyVault) { v.EnablePurgeProtection = bp(false) }, want: []string{RuleKV001}},
		{
			name: "rbac disabled with all permissions",
			mutate: func(v *KeyVault) {
				v.EnableRBACAuthorization = bp(false)
				v.AccessPolicies = []KeyVaultAccessPolicy{{ObjectID: "obj-1", Permissions: KeyVaultPermissions{Secrets: StringList{"all"}}}}
			},
			want: []string{RuleKV002},
		},
		{
			name: "rbac disabled with list and get",
			mutate: func(v *KeyVault) {
				v.EnableRBACAuthorization = bp(false)
				v.AccessPolicies = []KeyVaultAccessPolicy{{ObjectID: "obj-2", Permissions: KeyVaultPermissions{Keys: StringList{"list", "get"}}}}
			},
			want: []string{RuleKV002},
		},
		{
			name: "rbac disabled with narrow policy",
			mutate: func(v *KeyVault) {
				v.EnableRBACAuthorization = bp(false)
				v.AccessPolicies = []KeyVaultAccessPolicy{{ObjectID: "obj-3", Permissions: KeyVaultPermissions{Secrets: StringList{"get"}}}}
			},
			want: nil,
		},
		{
			name: "rbac enabled with broad policy",
			mutate: func(v *KeyVault) {
				v.AccessPolicies = []KeyVaultAccessPolicy{{ObjectID: "obj-4", Permissions: KeyVaultPermissions{Certificates: StringList{"all"}}}}
			},
			want: nil,
		},
		{
			name: "public network enabled default allow",
			mutate: func(v *KeyVault) {
				v.PublicNetworkAccess = "Enabled"
				v.NetworkACL = &NetworkACL{DefaultAction: "Allow"}
			},
			want: []string{RuleKV003},
		},
		{
			name:   "public network empty default allow",
			mutate: func(v *KeyVault) { v.PublicNetworkAccess = ""; v.NetworkACL = nil },
			want:   []string{RuleKV003},
		},
		{
			name: "public network enabled with deny acl",
			mutate: func(v *KeyVault) {
				v.PublicNetworkAccess = "Enabled"
				v.NetworkACL = &NetworkACL{DefaultAction: "Deny"}
			},
			want: nil,
		},
		{
			name: "public network disabled with allow acl",
			mutate: func(v *KeyVault) {
				v.PublicNetworkAccess = "Disabled"
				v.NetworkACL = &NetworkACL{DefaultAction: "Allow"}
			},
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := cleanFixture()
			vault := cleanKeyVault()
			tc.mutate(&vault)
			snapshot.KeyVault = &KeyVaultSnapshot{Vaults: []KeyVault{vault}}
			result := evaluateForTest(t, snapshot, "azure-keyvault")
			assertRules(t, result, tc.want...)
		})
	}
}

func TestAKSRuleVariants(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*AKSCluster)
		want   []string
	}{
		{name: "clean cluster", mutate: func(c *AKSCluster) {}, want: nil},
		{name: "rbac disabled", mutate: func(c *AKSCluster) { c.EnableRBAC = bp(false) }, want: []string{RuleAKS001}},
		{
			name:   "public api server without authorized ranges",
			mutate: func(c *AKSCluster) { c.EnablePrivateCluster = bp(false) },
			want:   []string{RuleAKS002},
		},
		{
			name: "public api server with restricted ranges",
			mutate: func(c *AKSCluster) {
				c.EnablePrivateCluster = bp(false)
				c.AuthorizedIPRanges = StringList{"10.0.0.0/8"}
			},
			want: nil,
		},
		{
			name: "public api server allowing every address",
			mutate: func(c *AKSCluster) {
				c.EnablePrivateCluster = bp(false)
				c.AuthorizedIPRanges = StringList{"0.0.0.0/0"}
			},
			want: []string{RuleAKS002},
		},
		{
			name: "private cluster ignores open ranges",
			mutate: func(c *AKSCluster) {
				c.EnablePrivateCluster = bp(true)
				c.AuthorizedIPRanges = StringList{"0.0.0.0/0"}
			},
			want: nil,
		},
		{name: "local accounts enabled", mutate: func(c *AKSCluster) { c.DisableLocalAccounts = bp(false) }, want: []string{RuleAKS003}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := cleanFixture()
			cluster := cleanAKSCluster()
			tc.mutate(&cluster)
			snapshot.AKSIMDS = &AKSIMDSSnapshot{Clusters: []AKSCluster{cluster}, VMs: []VirtualMachine{cleanVM()}}
			result := evaluateForTest(t, snapshot, "azure-aks-imds")
			assertRules(t, result, tc.want...)
		})
	}
}

func TestIMDSRuleVariants(t *testing.T) {
	cases := []struct {
		name string
		vm   VirtualMachine
		rbac []RoleAssignment
		want []string
	}{
		{
			name: "clean restricted identity",
			vm:   cleanVM(),
			want: nil,
		},
		{
			name: "no identity and no exposure",
			vm:   VirtualMachine{ID: "/vm/plain", Name: "plain"},
			want: nil,
		},
		{
			name: "identity with privileged role assignment",
			vm: VirtualMachine{
				ID: "/vm/privileged", Name: "privileged",
				Identity:        &VMIdentity{Type: "SystemAssigned", PrincipalID: "vm-priv"},
				RoleAssignments: []RoleAssignment{{RoleDefinitionName: "Owner", Scope: "/subscriptions/" + testSubscriptionID}},
				IMDSRestricted:  bp(true),
			},
			want: []string{RuleIMDS001},
		},
		{
			name: "identity matched to rbac snapshot privileged assignment",
			vm: VirtualMachine{
				ID: "/vm/correlated", Name: "correlated",
				Identity:       &VMIdentity{Type: "UserAssigned", PrincipalID: "vm-corr"},
				IMDSRestricted: bp(true),
			},
			rbac: []RoleAssignment{{PrincipalID: "vm-corr", RoleDefinitionID: "b24988ac-6180-42a0-ab88-20f7382dd24c", PrincipalType: "ServicePrincipal", Scope: "/subscriptions/" + testSubscriptionID}},
			want: []string{RuleIMDS001},
		},
		{
			name: "unrestricted metadata exposure without identity",
			vm:   VirtualMachine{ID: "/vm/exposed", Name: "exposed", IMDSExposed: true},
			want: []string{RuleIMDS001},
		},
		{
			name: "explicitly unrestricted imds",
			vm: VirtualMachine{
				ID: "/vm/unrestricted", Name: "unrestricted",
				Identity:       &VMIdentity{Type: "SystemAssigned", PrincipalID: "vm-u"},
				IMDSRestricted: bp(false),
			},
			want: []string{RuleIMDS001},
		},
		{
			name: "open allowed metadata network",
			vm: VirtualMachine{
				ID: "/vm/open", Name: "open",
				Identity:            &VMIdentity{Type: "SystemAssigned", PrincipalID: "vm-o"},
				IMDSRestricted:      bp(true),
				IMDSAllowedNetworks: StringList{"10.0.0.0/8", "0.0.0.0/0"},
			},
			want: []string{RuleIMDS001},
		},
		{
			name: "privileged role list marks identity",
			vm: VirtualMachine{
				ID: "/vm/roles", Name: "roles",
				Identity:       &VMIdentity{Type: "UserAssigned", PrincipalID: "vm-roles"},
				Roles:          StringList{"Owner"},
				IMDSRestricted: bp(true),
			},
			want: []string{RuleIMDS001},
		},
		{
			name: "privileged flag marks identity",
			vm: VirtualMachine{
				ID: "/vm/flag", Name: "flag",
				Identity:       &VMIdentity{Type: "SystemAssigned", PrincipalID: "vm-flag"},
				Privileged:     true,
				IMDSRestricted: bp(true),
			},
			want: []string{RuleIMDS001},
		},
		{
			name: "optional metadata tokens expose imds",
			vm: VirtualMachine{
				ID: "/vm/meta", Name: "meta",
				Identity:        &VMIdentity{Type: "SystemAssigned", PrincipalID: "vm-meta"},
				MetadataOptions: &VMMetadataOptions{HTTPTokens: "optional"},
				IMDSRestricted:  bp(true),
			},
			want: []string{RuleIMDS001},
		},
		{
			name: "user assigned identity without privileges is clean",
			vm: VirtualMachine{
				ID: "/vm/userassigned", Name: "userassigned",
				Identity: &VMIdentity{
					Type: "UserAssigned",
					UserAssignedIdentities: map[string]VMUserAssignedIdentity{
						"/subscriptions/x/userAssignedIdentities/id1": {PrincipalID: "vm-u1"},
					},
				},
				IMDSRestricted: bp(true),
			},
			want: nil,
		},
		{
			name: "identity with broad non-privileged assignment",
			vm: VirtualMachine{
				ID: "/vm/reader", Name: "reader",
				Identity:        &VMIdentity{Type: "SystemAssigned", PrincipalID: "vm-r"},
				RoleAssignments: []RoleAssignment{{RoleDefinitionName: "Reader", Scope: "/subscriptions/" + testSubscriptionID}},
				IMDSRestricted:  bp(true),
			},
			want: []string{RuleIMDS001},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := cleanFixture()
			if tc.rbac != nil {
				snapshot.RBAC = &RBACSnapshot{RoleAssignments: tc.rbac}
			}
			snapshot.AKSIMDS = &AKSIMDSSnapshot{Clusters: []AKSCluster{cleanAKSCluster()}, VMs: []VirtualMachine{tc.vm}}
			result := evaluateForTest(t, snapshot, "azure-aks-imds")
			assertRules(t, result, tc.want...)
		})
	}
}

func TestCollectorReportStates(t *testing.T) {
	t.Run("partial missing section", func(t *testing.T) {
		snapshot := cleanFixture()
		snapshot.Storage = nil
		result := evaluateForTest(t, snapshot)
		assertPartialReport(t, result, "partial", false)
		if result.CollectorReport.Domains["storage"] != "unknown" {
			t.Fatalf("domains[storage] = %q", result.CollectorReport.Domains["storage"])
		}
		if !strings.Contains(result.CollectorReport.Error, "storage") {
			t.Fatalf("error = %q", result.CollectorReport.Error)
		}
	})

	t.Run("partial collection error suppresses domain findings", func(t *testing.T) {
		snapshot := findingFixture()
		snapshot.CollectionErrors = map[string]string{"storage": "collection failed: upstream 500"}
		result := evaluateForTest(t, snapshot)
		assertPartialReport(t, result, "partial", false)
		for _, rule := range rulesOf(result) {
			if strings.HasPrefix(rule, "AZURE-STORAGE-") {
				t.Fatalf("unexpected storage finding %s for errored domain", rule)
			}
		}
		if !strings.Contains(result.CollectorReport.Error, "upstream 500") {
			t.Fatalf("error = %q", result.CollectorReport.Error)
		}
		if result.CollectorReport.Domains["storage"] != "unknown" {
			t.Fatalf("domains[storage] = %q", result.CollectorReport.Domains["storage"])
		}
	})

	t.Run("partial section error", func(t *testing.T) {
		snapshot := cleanFixture()
		snapshot.NSG.SectionStatus = SectionStatus{Error: "api failed"}
		result := evaluateForTest(t, snapshot)
		assertPartialReport(t, result, "partial", false)
		if result.CollectorReport.Domains["nsg"] != "unknown" {
			t.Fatalf("domains[nsg] = %q", result.CollectorReport.Domains["nsg"])
		}
	})

	t.Run("truncated report", func(t *testing.T) {
		snapshot := findingFixture()
		snapshot.Storage.Truncated = true
		result := evaluateForTest(t, snapshot)
		assertPartialReport(t, result, "truncated", true)
		if result.CollectorReport.Domains["storage"] != "unknown" {
			t.Fatalf("domains[storage] = %q", result.CollectorReport.Domains["storage"])
		}
		for _, rule := range rulesOf(result) {
			if strings.HasPrefix(rule, "AZURE-STORAGE-") {
				t.Fatalf("unexpected storage finding %s for truncated domain", rule)
			}
		}
		data, _ := json.Marshal(result)
		if !strings.Contains(string(data), `"truncated":true`) {
			t.Fatalf("JSON missing truncated true")
		}
		if !strings.Contains(result.CollectorReport.Error, "truncated") {
			t.Fatalf("error = %q", result.CollectorReport.Error)
		}
	})

	t.Run("unavailable when nothing observed", func(t *testing.T) {
		snapshot := &SubscriptionSnapshot{SubscriptionID: testSubscriptionID, CollectedAt: testCollectedAt()}
		result := evaluateForTest(t, snapshot)
		if result.CollectorReport.Status != "unavailable" || result.CollectorReport.Authoritative || result.CollectorReport.Truncated {
			t.Fatalf("report = %+v", result.CollectorReport)
		}
		obs := result.CollectorReport.Observation
		if obs == nil || obs.State != "unknown" || obs.Reason != "partial" || obs.Authoritative {
			t.Fatalf("observation = %+v", obs)
		}
		if result.CollectorReport.Error == "" {
			t.Fatalf("expected coverage error detail")
		}
		for _, domain := range domainOrder {
			if result.CollectorReport.Domains[domain] != "unknown" {
				t.Fatalf("domains[%s] = %q", domain, result.CollectorReport.Domains[domain])
			}
		}
		if result.Findings == nil || len(result.Findings) != 0 {
			t.Fatalf("findings = %#v", result.Findings)
		}
	})

	t.Run("denied when all failures are access denied", func(t *testing.T) {
		snapshot := cleanFixture()
		snapshot.RBAC.SectionStatus = SectionStatus{AccessDenied: true}
		snapshot.Storage.SectionStatus = SectionStatus{AccessDenied: true}
		snapshot.NSG.SectionStatus = SectionStatus{AccessDenied: true}
		snapshot.KeyVault.SectionStatus = SectionStatus{AccessDenied: true}
		snapshot.AKSIMDS.SectionStatus = SectionStatus{AccessDenied: true}
		result := evaluateForTest(t, snapshot)
		if result.CollectorReport.Status != "unavailable" || result.CollectorReport.Authoritative {
			t.Fatalf("report = %+v", result.CollectorReport)
		}
		obs := result.CollectorReport.Observation
		if obs == nil || obs.State != "unknown" || obs.Reason != "denied" || obs.Authoritative {
			t.Fatalf("observation = %+v", obs)
		}
		for _, domain := range domainOrder {
			if result.CollectorReport.Domains[domain] != "unknown" {
				t.Fatalf("domains[%s] = %q", domain, result.CollectorReport.Domains[domain])
			}
		}
	})

	t.Run("all skipped", func(t *testing.T) {
		enabled := map[string]bool{}
		for _, domain := range domainOrder {
			enabled[domain] = false
		}
		report, unknown := buildCollectorReport(cleanFixture(), enabled, testNow)
		if report.Status != "skipped" || report.Authoritative || report.Truncated {
			t.Fatalf("report = %+v", report)
		}
		obs := report.Observation
		if obs == nil || obs.State != "unknown" || obs.Reason != "skipped" || obs.Authoritative {
			t.Fatalf("observation = %+v", obs)
		}
		if len(unknown) != len(domainOrder) {
			t.Fatalf("unknown = %v", unknown)
		}
		for _, domain := range domainOrder {
			if report.Domains[domain] != "skipped" {
				t.Fatalf("domains[%s] = %q", domain, report.Domains[domain])
			}
		}
	})

	t.Run("filtered checks are partial", func(t *testing.T) {
		result := evaluateForTest(t, cleanFixture(), "azure-rbac")
		assertPartialReport(t, result, "partial", false)
		if result.CollectorReport.Domains["rbac"] != "observed" {
			t.Fatalf("domains[rbac] = %q", result.CollectorReport.Domains["rbac"])
		}
		for _, domain := range []string{"storage", "nsg", "keyvault", "aks_imds"} {
			if result.CollectorReport.Domains[domain] != "skipped" {
				t.Fatalf("domains[%s] = %q", domain, result.CollectorReport.Domains[domain])
			}
		}
		if len(result.Summary.UnknownDomains) != 4 {
			t.Fatalf("unknown domains = %v", result.Summary.UnknownDomains)
		}
	})

	t.Run("extra collection errors make report partial", func(t *testing.T) {
		snapshot := cleanFixture()
		snapshot.CollectionErrors = map[string]string{"tenant": "inventory error"}
		result := evaluateForTest(t, snapshot)
		assertPartialReport(t, result, "partial", false)
		if !strings.Contains(result.CollectorReport.Error, "tenant: inventory error") {
			t.Fatalf("error = %q", result.CollectorReport.Error)
		}
	})
}

func assertPartialReport(t *testing.T, result *ScanResult, reason string, truncated bool) {
	t.Helper()
	report := result.CollectorReport
	if report.Status != "partial" || report.Authoritative || report.Truncated != truncated {
		t.Fatalf("report status=%s auth=%t truncated=%t, want partial/non-authoritative/truncated=%t", report.Status, report.Authoritative, report.Truncated, truncated)
	}
	obs := report.Observation
	if obs == nil || obs.State != "unknown" || obs.Reason != reason || obs.Authoritative {
		t.Fatalf("observation = %+v, want unknown/%s", obs, reason)
	}
	if report.Error == "" {
		t.Fatalf("expected error detail on non-authoritative report")
	}
	if result.Summary.Authoritative || result.Summary.Complete || result.Summary.Status != "partial" {
		t.Fatalf("unexpected summary: %+v", result.Summary)
	}
	if !reflect.DeepEqual(report, result.Report) {
		t.Fatalf("report and collector_report differ")
	}
}

func TestParseChecks(t *testing.T) {
	all, err := parseChecks(nil)
	if err != nil {
		t.Fatalf("parseChecks(nil): %v", err)
	}
	for _, domain := range domainOrder {
		if !all[domain] {
			t.Fatalf("default checks missing %s", domain)
		}
	}
	cases := map[string]string{
		"azure-rbac":     "rbac",
		"rbac":           "rbac",
		"azure-storage":  "storage",
		"storage":        "storage",
		"azure-nsg":      "nsg",
		"nsg":            "nsg",
		"azure-keyvault": "keyvault",
		"key-vault":      "keyvault",
		"azure-aks-imds": "aks_imds",
		"aks-imds":       "aks_imds",
		"imds":           "aks_imds",
	}
	for input, want := range cases {
		enabled, err := parseChecks([]string{input})
		if err != nil {
			t.Fatalf("parseChecks(%q): %v", input, err)
		}
		if !enabled[want] || len(enabled) != 1 {
			t.Fatalf("parseChecks(%q) = %v, want only %s", input, enabled, want)
		}
	}
	if _, err := parseChecks([]string{"azure-unknown"}); err == nil || !strings.Contains(err.Error(), "unknown check") {
		t.Fatalf("unknown check error = %v", err)
	}
}

func TestSnapshotUnmarshalARMShapeAndAliases(t *testing.T) {
	raw := `{
		"subscriptionId": "11111111-2222-3333-4444-555555555555",
		"collectedAt": "2026-01-02T03:04:05Z",
		"collection_errors": {"nsg": "temporary failure"},
		"rbac": {
			"roleAssignments": [{
				"id": "/subscriptions/sub/providers/Microsoft.Authorization/roleAssignments/1",
				"properties": {
					"principalId": "p1",
					"principalType": "ServicePrincipal",
					"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c",
					"scope": "/subscriptions/sub"
				}
			}]
		},
		"storage": {
			"storageAccounts": [{
				"id": "/subscriptions/sub/providers/Microsoft.Storage/storageAccounts/a1",
				"name": "a1",
				"location": "westus",
				"properties": {
					"allowBlobPublicAccess": true,
					"supportsHttpsTrafficOnly": false,
					"minimumTlsVersion": "TLS1_1",
					"publicNetworkAccess": "Enabled",
					"networkAcls": {"defaultAction": "Allow"}
				}
			}]
		},
		"nsg": {
			"networkSecurityGroups": [{
				"id": "/subscriptions/sub/providers/Microsoft.Network/networkSecurityGroups/g1",
				"name": "g1",
				"properties": {
					"securityRules": [{
						"name": "r1",
						"properties": {
							"direction": "Inbound",
							"access": "Allow",
							"sourceAddressPrefix": "*",
							"destinationPortRange": "22"
						}
					}]
				}
			}]
		},
		"keyvault": {
			"vaults": [{
				"id": "/subscriptions/sub/providers/Microsoft.KeyVault/vaults/v1",
				"name": "v1",
				"properties": {
					"enableSoftDelete": true,
					"enablePurgeProtection": false,
					"enableRbacAuthorization": false,
					"publicNetworkAccess": "Enabled",
					"networkAcls": {"defaultAction": "Allow"},
					"accessPolicies": [{
						"objectId": "o1",
						"permissions": {"secrets": ["all"]}
					}]
				}
			}]
		},
		"aksImds": {
			"clusters": [{
				"id": "/subscriptions/sub/providers/Microsoft.ContainerService/managedClusters/c1",
				"name": "c1",
				"properties": {
					"enableRBAC": false,
					"disableLocalAccounts": false,
					"apiServerAccessProfile": {
						"enablePrivateCluster": false,
						"authorizedIpRanges": ["0.0.0.0/0"]
					}
				}
			}],
			"virtualMachines": [{
				"id": "/subscriptions/sub/providers/Microsoft.Compute/virtualMachines/vm1",
				"name": "vm1",
				"identity": {"type": "SystemAssigned", "principalId": "vm-principal"},
				"imdsExposed": true
			}]
		}
	}`
	var snapshot SubscriptionSnapshot
	if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if snapshot.SubscriptionID != testSubscriptionID || snapshot.CollectedAt == nil || !snapshot.CollectedAt.Equal(testNow) {
		t.Fatalf("unexpected header: %+v", snapshot)
	}
	if snapshot.CollectionErrors["nsg"] != "temporary failure" {
		t.Fatalf("collection errors = %v", snapshot.CollectionErrors)
	}
	if len(snapshot.RBAC.RoleAssignments) != 1 || snapshot.RBAC.RoleAssignments[0].PrincipalID != "p1" || snapshot.RBAC.RoleAssignments[0].PrincipalType != "ServicePrincipal" {
		t.Fatalf("rbac decode = %+v", snapshot.RBAC)
	}
	if _, ok := builtinRoleNames[roleDefinitionGUID(snapshot.RBAC.RoleAssignments[0].RoleDefinitionID)]; !ok {
		t.Fatalf("role definition id not parsed")
	}
	account := snapshot.Storage.Accounts[0]
	if account.AllowBlobPublicAccess == nil || !*account.AllowBlobPublicAccess || account.SupportsHTTPSOnly == nil || *account.SupportsHTTPSOnly {
		t.Fatalf("storage booleans = %+v", account)
	}
	if account.MinimumTLSVersion != "TLS1_1" || account.NetworkACL == nil || account.NetworkACL.DefaultAction != "Allow" {
		t.Fatalf("storage props = %+v", account)
	}
	rule := snapshot.NSG.NetworkSecurityGroups[0].SecurityRules[0]
	if rule.Name != "r1" || rule.Direction != "Inbound" || rule.SourceAddressPrefix != "*" || rule.DestinationPortRange != "22" {
		t.Fatalf("nsg rule = %+v", rule)
	}
	vault := snapshot.KeyVault.Vaults[0]
	if vault.EnableSoftDelete == nil || !*vault.EnableSoftDelete || vault.EnablePurgeProtection == nil || *vault.EnablePurgeProtection || vault.EnableRBACAuthorization == nil || *vault.EnableRBACAuthorization {
		t.Fatalf("vault booleans = %+v", vault)
	}
	if len(vault.AccessPolicies) != 1 || !vault.AccessPolicies[0].Permissions.grantsBroadAccess() {
		t.Fatalf("vault policies = %+v", vault.AccessPolicies)
	}
	cluster := snapshot.AKSIMDS.Clusters[0]
	if cluster.EnableRBAC == nil || *cluster.EnableRBAC || cluster.EnablePrivateCluster == nil || *cluster.EnablePrivateCluster || cluster.DisableLocalAccounts == nil || *cluster.DisableLocalAccounts {
		t.Fatalf("cluster booleans = %+v", cluster)
	}
	if len(cluster.AuthorizedIPRanges) != 1 || cluster.AuthorizedIPRanges[0] != "0.0.0.0/0" {
		t.Fatalf("cluster ranges = %v", cluster.AuthorizedIPRanges)
	}
	vm := snapshot.AKSIMDS.VMs[0]
	if !vm.hasManagedIdentity() || !vm.IMDSExposed || len(vm.principalIDs()) != 1 || vm.principalIDs()[0] != "vm-principal" {
		t.Fatalf("vm = %+v", vm)
	}
	result, err := EvaluateSnapshot(&snapshot, EvaluateOptions{Now: testNow})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	if result.CollectorReport.Status != "partial" || result.CollectorReport.Observation.Reason != "partial" {
		t.Fatalf("report = %+v", result.CollectorReport)
	}
	if len(result.Findings) == 0 {
		t.Fatalf("expected findings from ARM shaped snapshot")
	}
}

func TestVMIdentityAliasesUnmarshal(t *testing.T) {
	raw := `{
		"id": "/vm/alias",
		"name": "alias",
		"managed_identity": {"type": "UserAssigned", "userAssignedIdentities": [
			"/subscriptions/x/userAssignedIdentities/id1",
			{"id": "/subscriptions/x/userAssignedIdentities/id2", "principalId": "p2"}
		]},
		"privileged_roles": ["Contributor"],
		"metadata_options": {"httpTokens": "optional"},
		"imds_restricted": false,
		"imds_allowed_networks": ["0.0.0.0/0"]
	}`
	var vm VirtualMachine
	if err := json.Unmarshal([]byte(raw), &vm); err != nil {
		t.Fatalf("unmarshal vm: %v", err)
	}
	if !vm.hasManagedIdentity() || vm.Identity == nil || vm.Identity.Type != "UserAssigned" {
		t.Fatalf("identity decode = %+v", vm.Identity)
	}
	if len(vm.Identity.UserAssignedIdentities) != 2 || vm.Identity.principalIDs() == nil {
		t.Fatalf("user assigned identities = %+v", vm.Identity.UserAssignedIdentities)
	}
	ids := vm.principalIDs()
	if len(ids) != 2 {
		t.Fatalf("principal ids = %v", ids)
	}
	if len(vm.Roles) != 1 || vm.Roles[0] != "Contributor" {
		t.Fatalf("roles = %v", vm.Roles)
	}
	if vm.MetadataOptions == nil || vm.MetadataOptions.HTTPTokens != "optional" {
		t.Fatalf("metadata options = %+v", vm.MetadataOptions)
	}
	if vm.IMDSRestricted == nil || *vm.IMDSRestricted {
		t.Fatalf("imds restricted = %v", vm.IMDSRestricted)
	}
	if !containsOpenNetwork(vm.IMDSAllowedNetworks) {
		t.Fatalf("allowed networks = %v", vm.IMDSAllowedNetworks)
	}
	result := evaluateForTest(t, func() *SubscriptionSnapshot {
		s := cleanFixture()
		s.AKSIMDS = &AKSIMDSSnapshot{Clusters: []AKSCluster{cleanAKSCluster()}, VMs: []VirtualMachine{vm}}
		return s
	}(), "azure-aks-imds")
	assertRules(t, result, RuleIMDS001)
}

func TestRound1ReviewRegressions(t *testing.T) {
	// Real Azure ARM ipRules object array + omitted-when-false Key Vault / AKS fields + ICMP NSG rule.
	raw := `{
		"subscription_id": "11111111-2222-3333-4444-555555555555",
		"collected_at": "2026-01-02T03:04:05Z",
		"rbac": {"role_assignments": []},
		"storage": {
			"accounts": [{
				"id": "/subscriptions/sub/providers/Microsoft.Storage/storageAccounts/starm",
				"name": "starm",
				"properties": {
					"allowBlobPublicAccess": false,
					"supportsHttpsTrafficOnly": true,
					"minimumTlsVersion": "TLS1_2",
					"publicNetworkAccess": "Enabled",
					"networkAcls": {
						"defaultAction": "Deny",
						"bypass": "AzureServices",
						"ipRules": [{"value": "203.0.113.1", "action": "Allow"}]
					}
				}
			}]
		},
		"nsg": {
			"network_security_groups": [{
				"id": "/subscriptions/sub/providers/Microsoft.Network/networkSecurityGroups/nsg-icmp",
				"name": "nsg-icmp",
				"security_rules": [{
					"name": "allow-icmp",
					"direction": "Inbound",
					"access": "Allow",
					"protocol": "Icmp",
					"source_address_prefix": "Internet",
					"destination_port_range": "*"
				}]
			}]
		},
		"keyvault": {
			"vaults": [{
				"id": "/subscriptions/sub/providers/Microsoft.KeyVault/vaults/kvarm",
				"name": "kvarm",
				"properties": {
					"enableSoftDelete": true,
					"publicNetworkAccess": "Disabled",
					"networkAcls": {"defaultAction": "Deny", "ipRules": [{"value": "203.0.113.2"}]},
					"accessPolicies": [{"objectId": "obj-1", "permissions": {"secrets": ["all"]}}]
				}
			}]
		},
		"aks_imds": {
			"clusters": [{
				"id": "/subscriptions/sub/providers/Microsoft.ContainerService/managedClusters/aksarm",
				"name": "aksarm",
				"properties": {"enableRBAC": true}
			}],
			"vms": []
		}
	}`
	var snap SubscriptionSnapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		t.Fatalf("unmarshal real ARM snapshot: %v", err)
	}
	if len(snap.Storage.Accounts[0].NetworkACL.IPRules) != 1 || snap.Storage.Accounts[0].NetworkACL.IPRules[0] != "203.0.113.1" {
		t.Fatalf("storage ipRules = %v", snap.Storage.Accounts[0].NetworkACL.IPRules)
	}
	result, err := EvaluateSnapshot(&snap, EvaluateOptions{Now: testNow})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	assertRules(t, result, RuleKV001, RuleKV002, RuleAKS002, RuleAKS003)

	// Flat snapshot aliases must be honored without false positives or false negatives.
	flat := `{
		"subscription_id": "11111111-2222-3333-4444-555555555555",
		"collected_at": "2026-01-02T03:04:05Z",
		"rbac": {"role_assignments": []},
		"storage": {"accounts": [{"name": "stflat", "allow_blob_public_access": false, "supports_https_traffic_only": true, "minimum_tls_version": "TLS1_2", "public_network_access": "Enabled", "network_default_action": "Deny"}]},
		"nsg": {"network_security_groups": []},
		"keyvault": {"vaults": [{"name": "kvflat", "enable_soft_delete": true, "enable_purge_protection": true, "enable_rbac_authorization": false, "public_network_access": "Enabled", "network_default_action": "Deny", "access_policies": [{"object_id": "obj-1", "secret_permissions": ["all"]}]}]},
		"aks_imds": {"clusters": [], "vms": [{"name": "vmflat", "identity_type": "SystemAssigned", "privileged_identity_scope": true, "imds_restricted": true}]}
	}`
	var flatSnap SubscriptionSnapshot
	if err := json.Unmarshal([]byte(flat), &flatSnap); err != nil {
		t.Fatalf("unmarshal flat snapshot: %v", err)
	}
	flatRes, err := EvaluateSnapshot(&flatSnap, EvaluateOptions{Now: testNow})
	if err != nil {
		t.Fatalf("EvaluateSnapshot flat: %v", err)
	}
	assertRules(t, flatRes, RuleKV002, RuleIMDS001)
}
