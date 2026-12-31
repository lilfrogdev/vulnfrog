package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	RuleRBAC001    = "AZURE-RBAC-001"
	RuleStorage001 = "AZURE-STORAGE-001"
	RuleStorage002 = "AZURE-STORAGE-002"
	RuleStorage003 = "AZURE-STORAGE-003"
	RuleNSG001     = "AZURE-NSG-001"
	RuleKV001      = "AZURE-KV-001"
	RuleKV002      = "AZURE-KV-002"
	RuleKV003      = "AZURE-KV-003"
	RuleAKS001     = "AZURE-AKS-001"
	RuleAKS002     = "AZURE-AKS-002"
	RuleAKS003     = "AZURE-AKS-003"
	RuleIMDS001    = "AZURE-IMDS-001"
)

var builtinRoleNames = map[string]string{
	"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
	"b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
	"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
}

type ruleMetadata struct {
	ID          string
	Domain      string
	Check       string
	Severity    string
	Title       string
	Description string
	Remediation string
	Controls    []string
}

var ruleTable = map[string]ruleMetadata{
	RuleRBAC001: {
		ID:          RuleRBAC001,
		Domain:      "rbac",
		Check:       "azure-rbac",
		Severity:    "critical",
		Title:       "Privileged Azure role assigned at broad scope or to a service or guest principal",
		Description: "A privileged Azure RBAC role (Owner, Contributor, or User Access Administrator) is assigned at subscription or management group scope, or to a service principal or guest principal.",
		Remediation: "Apply least privilege, assign privileged roles only to eligible users at the narrowest scope, and replace service principal or guest assignments with controlled alternatives.",
		Controls:    []string{"AC-2", "AC-3", "AC-6"},
	},
	RuleStorage001: {
		ID:          RuleStorage001,
		Domain:      "storage",
		Check:       "azure-storage",
		Severity:    "critical",
		Title:       "Azure storage account allows public blob access",
		Description: "The storage account property allowBlobPublicAccess is enabled, allowing anonymous read access to public containers and blobs.",
		Remediation: "Set allowBlobPublicAccess to false and review container access levels.",
		Controls:    []string{"AC-3", "SC-7", "SC-28"},
	},
	RuleStorage002: {
		ID:          RuleStorage002,
		Domain:      "storage",
		Check:       "azure-storage",
		Severity:    "high",
		Title:       "Azure storage account permits non-TLS 1.2 traffic",
		Description: "The storage account disables HTTPS-only traffic or configures a minimum TLS version lower than TLS 1.2.",
		Remediation: "Set supportsHttpsTrafficOnly to true and minimumTlsVersion to TLS1_2 or higher.",
		Controls:    []string{"SC-8", "SC-13", "SC-28"},
	},
	RuleStorage003: {
		ID:          RuleStorage003,
		Domain:      "storage",
		Check:       "azure-storage",
		Severity:    "high",
		Title:       "Azure storage account public network access allows unrestricted networks",
		Description: "Public network access is enabled while the storage network ACL default action allows all networks.",
		Remediation: "Disable public network access or set networkAcls.defaultAction to Deny and allow only trusted networks.",
		Controls:    []string{"SC-7", "AC-3"},
	},
	RuleNSG001: {
		ID:          RuleNSG001,
		Domain:      "nsg",
		Check:       "azure-nsg",
		Severity:    "critical",
		Title:       "Azure NSG exposes sensitive management or database ports to the internet",
		Description: "An inbound Allow network security group rule permits unrestricted source access to sensitive administrative or database ports or all ports.",
		Remediation: "Restrict inbound rules to trusted source ranges and remove rules allowing Any or Internet access to sensitive ports.",
		Controls:    []string{"SC-7", "AC-3"},
	},
	RuleKV001: {
		ID:          RuleKV001,
		Domain:      "keyvault",
		Check:       "azure-keyvault",
		Severity:    "high",
		Title:       "Azure Key Vault lacks soft-delete or purge protection",
		Description: "The key vault disables soft-delete or purge protection, allowing key, secret, or certificate data to be permanently lost or purged.",
		Remediation: "Enable soft-delete and purge protection on the key vault.",
		Controls:    []string{"CP-9", "SC-28"},
	},
	RuleKV002: {
		ID:          RuleKV002,
		Domain:      "keyvault",
		Check:       "azure-keyvault",
		Severity:    "high",
		Title:       "Azure Key Vault uses broad access policies without RBAC authorization",
		Description: "RBAC authorization is disabled and an access policy grants broad key, secret, or certificate permissions including write, delete, purge, or list and get.",
		Remediation: "Enable Azure RBAC authorization and replace broad access policies with least-privilege role assignments.",
		Controls:    []string{"AC-3", "AC-6", "SC-12"},
	},
	RuleKV003: {
		ID:          RuleKV003,
		Domain:      "keyvault",
		Check:       "azure-keyvault",
		Severity:    "high",
		Title:       "Azure Key Vault public network access permits unrestricted networks",
		Description: "Public network access is enabled while the key vault network ACL default action does not deny access.",
		Remediation: "Disable public network access or set networkAcls.defaultAction to Deny and allow only trusted networks.",
		Controls:    []string{"SC-7", "AC-3"},
	},
	RuleAKS001: {
		ID:          RuleAKS001,
		Domain:      "aks_imds",
		Check:       "azure-aks-imds",
		Severity:    "critical",
		Title:       "Azure AKS cluster has Kubernetes RBAC disabled",
		Description: "The AKS cluster disables Kubernetes role-based access control, allowing overly broad permissions to cluster resources.",
		Remediation: "Enable Kubernetes RBAC on the AKS cluster.",
		Controls:    []string{"AC-2", "AC-3", "AC-6"},
	},
	RuleAKS002: {
		ID:          RuleAKS002,
		Domain:      "aks_imds",
		Check:       "azure-aks-imds",
		Severity:    "critical",
		Title:       "Azure AKS API server is publicly exposed without IP restrictions",
		Description: "The AKS API server is not private and has no authorized IP ranges or allows all networks with 0.0.0.0/0.",
		Remediation: "Enable private cluster mode or restrict the API server to trusted authorized IP ranges.",
		Controls:    []string{"SC-7", "AC-3"},
	},
	RuleAKS003: {
		ID:          RuleAKS003,
		Domain:      "aks_imds",
		Check:       "azure-aks-imds",
		Severity:    "high",
		Title:       "Azure AKS cluster allows local accounts",
		Description: "The AKS cluster does not disable local accounts, leaving static cluster credentials enabled.",
		Remediation: "Set disableLocalAccounts to true and use Azure AD or managed identity authentication.",
		Controls:    []string{"IA-2", "AC-2", "AC-6"},
	},
	RuleIMDS001: {
		ID:          RuleIMDS001,
		Domain:      "aks_imds",
		Check:       "azure-aks-imds",
		Severity:    "high",
		Title:       "Azure VM managed identity has privileged scope or unrestricted IMDS exposure",
		Description: "A virtual machine with a managed identity holds overly broad or privileged role assignments, or its IMDS metadata exposure is unrestricted.",
		Remediation: "Apply least-privilege role assignments to VM managed identities and restrict access to the instance metadata service.",
		Controls:    []string{"AC-6", "SC-7", "CM-6"},
	},
}

type EvaluateOptions struct {
	Checks []string
	Now    time.Time
}

type evaluator struct {
	subscriptionID string
	now            time.Time
	rbac           *RBACSnapshot
	findings       []Finding
}

func EvaluateSnapshot(snapshot *SubscriptionSnapshot, opts EvaluateOptions) (*ScanResult, error) {
	if snapshot == nil {
		return nil, fmt.Errorf("snapshot is required")
	}
	enabled, err := parseChecks(opts.Checks)
	if err != nil {
		return nil, err
	}
	subscriptionID := strings.TrimSpace(snapshot.SubscriptionID)
	if subscriptionID == "" {
		subscriptionID = "unknown"
	}
	now := opts.Now
	if snapshot.CollectedAt != nil && !snapshot.CollectedAt.IsZero() {
		now = snapshot.CollectedAt.UTC()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	ev := &evaluator{subscriptionID: subscriptionID, now: now, rbac: snapshot.RBAC}
	if domainAvailable(snapshot, "rbac") && snapshot.RBAC != nil && snapshot.RBAC.issue() == "" && enabled["rbac"] {
		ev.evalRBAC(snapshot.RBAC)
	}
	if domainAvailable(snapshot, "storage") && snapshot.Storage != nil && snapshot.Storage.issue() == "" && enabled["storage"] {
		ev.evalStorage(snapshot.Storage)
	}
	if domainAvailable(snapshot, "nsg") && snapshot.NSG != nil && snapshot.NSG.issue() == "" && enabled["nsg"] {
		ev.evalNSG(snapshot.NSG)
	}
	if domainAvailable(snapshot, "keyvault") && snapshot.KeyVault != nil && snapshot.KeyVault.issue() == "" && enabled["keyvault"] {
		ev.evalKeyVault(snapshot.KeyVault)
	}
	if domainAvailable(snapshot, "aks_imds") && snapshot.AKSIMDS != nil && snapshot.AKSIMDS.issue() == "" && enabled["aks_imds"] {
		ev.evalAKSIMDS(snapshot.AKSIMDS)
	}
	sort.Slice(ev.findings, func(i, j int) bool {
		if ev.findings[i].RuleID != ev.findings[j].RuleID {
			return ev.findings[i].RuleID < ev.findings[j].RuleID
		}
		if ev.findings[i].Resource != ev.findings[j].Resource {
			return ev.findings[i].Resource < ev.findings[j].Resource
		}
		return ev.findings[i].Fingerprint < ev.findings[j].Fingerprint
	})
	findings := ev.findings
	if findings == nil {
		findings = []Finding{}
	}
	report, unknown := buildCollectorReport(snapshot, enabled, now)
	summary := buildSummary(subscriptionID, report, unknown, findings)
	return &ScanResult{
		SchemaVersion:   FindingSchema,
		Schema:          "vulnfrog.scan.v1",
		Scanner:         CollectorName,
		Findings:        findings,
		CollectorReport: report,
		Report:          report,
		Summary:         summary,
	}, nil
}

func domainAvailable(snapshot *SubscriptionSnapshot, domain string) bool {
	if snapshot == nil || snapshot.CollectionErrors == nil {
		return true
	}
	return strings.TrimSpace(snapshot.CollectionErrors[domain]) == ""
}

func (e *evaluator) add(ruleID, resource, resourceType string, evidence map[string]any) {
	meta, ok := ruleTable[ruleID]
	if !ok {
		return
	}
	fp := findingFingerprint(e.subscriptionID, ruleID, resource)
	e.findings = append(e.findings, Finding{
		SchemaVersion: FindingSchema,
		Schema:        FindingSchema,
		ID:            "azure-" + strings.ToLower(ruleID) + "-" + fp[:16],
		Fingerprint:   fp,
		RuleID:        ruleID,
		Title:         meta.Title,
		Description:   meta.Description,
		Severity:      meta.Severity,
		Category:      "compliance",
		Status:        "open",
		Collector:     CollectorName,
		Domain:        meta.Check,
		AccountID:     e.subscriptionID,
		Resource:      resource,
		ResourceType:  resourceType,
		Evidence:      evidence,
		Remediation:   meta.Remediation,
		Controls:      append([]string(nil), meta.Controls...),
		ObservedAt:    e.now.Format(time.RFC3339),
	})
}

func findingFingerprint(subscriptionID, ruleID, resource string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{subscriptionID, ruleID, resource}, "|")))
	return hex.EncodeToString(sum[:])
}

func parseChecks(checks []string) (map[string]bool, error) {
	enabled := map[string]bool{
		"rbac": true, "storage": true, "nsg": true, "keyvault": true, "aks_imds": true,
	}
	if len(checks) == 0 {
		return enabled, nil
	}
	updated := map[string]bool{}
	for _, raw := range checks {
		name := strings.ToLower(strings.TrimSpace(raw))
		var domain string
		switch name {
		case "azure-rbac", "rbac", "rbac-security":
			domain = "rbac"
		case "azure-storage", "storage", "storage-security":
			domain = "storage"
		case "azure-nsg", "nsg", "network-security-groups", "network_security_groups":
			domain = "nsg"
		case "azure-keyvault", "azure-key-vault", "keyvault", "key-vault", "kv":
			domain = "keyvault"
		case "azure-aks-imds", "aks-imds", "aks_imds", "aks", "imds", "aks-imds-security":
			domain = "aks_imds"
		default:
			return nil, fmt.Errorf("unknown check %q", raw)
		}
		updated[domain] = true
	}
	return updated, nil
}

func roleDefinitionGUID(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if i := strings.LastIndex(trimmed, "/"); i >= 0 {
		trimmed = trimmed[i+1:]
	}
	return strings.ToLower(trimmed)
}

func isPrivilegedRole(a RoleAssignment) bool {
	if _, ok := builtinRoleNames[roleDefinitionGUID(a.RoleDefinitionID)]; ok {
		return true
	}
	if _, ok := builtinRoleNames[roleDefinitionGUID(a.RoleDefinitionName)]; ok {
		return true
	}
	name := strings.ToLower(strings.Join(strings.Fields(a.RoleDefinitionName), " "))
	switch name {
	case "owner", "contributor", "user access administrator":
		return true
	}
	return false
}

func isBroadScope(scope string) bool {
	trimmed := strings.TrimSpace(scope)
	if trimmed == "" || trimmed == "/" {
		return true
	}
	lower := strings.ToLower(strings.Trim(trimmed, "/"))
	segments := strings.Split(lower, "/")
	if len(segments) == 2 && segments[0] == "subscriptions" && segments[1] != "" {
		return true
	}
	if len(segments) == 4 && segments[0] == "providers" && segments[1] == "microsoft.management" && segments[2] == "managementgroups" && segments[3] != "" {
		return true
	}
	return false
}

func isServiceOrGuestPrincipal(a RoleAssignment) bool {
	if a.Guest {
		return true
	}
	if strings.Contains(strings.ToUpper(a.PrincipalDisplayName), "#EXT#") {
		return true
	}
	normalized := strings.ToLower(strings.TrimSpace(a.PrincipalType))
	normalized = strings.NewReplacer("_", "", "-", "", " ", "").Replace(normalized)
	switch normalized {
	case "serviceprincipal", "guest", "guestuser", "foreigngroup", "externaluser":
		return true
	}
	return false
}

func (e *evaluator) evalRBAC(s *RBACSnapshot) {
	for _, assignment := range s.RoleAssignments {
		if !isPrivilegedRole(assignment) {
			continue
		}
		broadScope := isBroadScope(assignment.Scope)
		broadPrincipal := isServiceOrGuestPrincipal(assignment)
		if !broadScope && !broadPrincipal {
			continue
		}
		var reasons []string
		if broadScope {
			reasons = append(reasons, "subscription_or_management_group_scope")
		}
		if broadPrincipal {
			reasons = append(reasons, "service_principal_or_guest_principal")
		}
		resource := strings.TrimSpace(assignment.ID)
		if resource == "" {
			resource = strings.TrimSpace(assignment.Scope) + "|" + roleDefinitionGUID(assignment.RoleDefinitionID) + "|" + strings.TrimSpace(assignment.PrincipalID)
			if resource == "||" {
				resource = "unknown-role-assignment"
			}
		}
		e.add(RuleRBAC001, resource, "azure_role_assignment", map[string]any{
			"principal_id":           assignment.PrincipalID,
			"principal_type":         assignment.PrincipalType,
			"principal_display_name": assignment.PrincipalDisplayName,
			"role_definition_id":     assignment.RoleDefinitionID,
			"role_definition_name":   assignment.RoleDefinitionName,
			"scope":                  assignment.Scope,
			"reasons":                reasons,
		})
	}
}

func (e *evaluator) evalStorage(s *StorageSnapshot) {
	for _, account := range s.Accounts {
		resource := strings.TrimSpace(account.ID)
		if resource == "" {
			resource = strings.TrimSpace(account.Name)
		}
		if resource == "" {
			resource = "unknown-storage-account"
		}
		if account.AllowBlobPublicAccess != nil && *account.AllowBlobPublicAccess {
			e.add(RuleStorage001, resource, "azure_storage_account", map[string]any{
				"account_name":             account.Name,
				"location":                 account.Location,
				"allow_blob_public_access": true,
			})
		}
		httpsEnabled := boolValue(account.SupportsHTTPSOnly, true)
		tlsVersion := strings.TrimSpace(account.MinimumTLSVersion)
		if !httpsEnabled || !tlsVersionAtLeast12(tlsVersion) {
			e.add(RuleStorage002, resource, "azure_storage_account", map[string]any{
				"account_name":                account.Name,
				"location":                    account.Location,
				"supports_https_traffic_only": httpsEnabled,
				"minimum_tls_version":         tlsVersion,
			})
		}
		publicEnabled := !strings.EqualFold(strings.TrimSpace(account.PublicNetworkAccess), "Disabled")
		defaultAction := networkACLDefaultAction(account.NetworkACL)
		defaultAllow := !strings.EqualFold(defaultAction, "Deny")
		if publicEnabled && defaultAllow {
			e.add(RuleStorage003, resource, "azure_storage_account", map[string]any{
				"account_name":               account.Name,
				"location":                   account.Location,
				"public_network_access":      effectivePublicNetworkAccess(account.PublicNetworkAccess),
				"network_acl_default_action": defaultAction,
			})
		}
	}
}

func boolValue(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}

func networkACLDefaultAction(acl *NetworkACL) string {
	if acl == nil {
		return "Allow"
	}
	action := strings.TrimSpace(acl.DefaultAction)
	if action == "" {
		return "Allow"
	}
	return action
}

func effectivePublicNetworkAccess(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "Enabled"
	}
	return trimmed
}

func tlsVersionAtLeast12(raw string) bool {
	value := strings.ToUpper(strings.TrimSpace(raw))
	if value == "" {
		return false
	}
	value = strings.ReplaceAll(value, ".", "_")
	value = strings.ReplaceAll(value, " ", "")
	if strings.HasPrefix(value, "TLSV") {
		value = strings.TrimPrefix(value, "TLSV")
	} else if strings.HasPrefix(value, "TLS") {
		value = strings.TrimPrefix(value, "TLS")
	}
	parts := strings.Split(value, "_")
	if len(parts) < 2 {
		return false
	}
	major, errMajor := strconv.Atoi(parts[0])
	minor, errMinor := strconv.Atoi(parts[1])
	if errMajor != nil || errMinor != nil {
		return false
	}
	return major > 1 || (major == 1 && minor >= 2)
}

func (e *evaluator) evalNSG(s *NSGSnapshot) {
	sensitive := []int{22, 3389, 5432, 3306, 1433, 6379, 2375}
	for _, group := range s.NetworkSecurityGroups {
		resource := strings.TrimSpace(group.ID)
		if resource == "" {
			resource = strings.TrimSpace(group.Name)
		}
		if resource == "" {
			resource = "unknown-nsg"
		}
		allPorts := false
		portSet := map[int]bool{}
		sourceSet := map[string]bool{}
		ruleSet := map[string]bool{}
		matchedRules := 0
		for _, rule := range group.SecurityRules {
			direction := strings.ToLower(strings.TrimSpace(rule.Direction))
			if direction != "" && direction != "inbound" {
				continue
			}
			access := strings.ToLower(strings.TrimSpace(rule.Access))
			if access != "" && access != "allow" {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(rule.Protocol))
			if proto == "icmp" || proto == "icmpv6" || proto == "esp" || proto == "ah" || proto == "1" || proto == "58" || proto == "50" || proto == "51" {
				continue
			}
			openSources := matchingWorldSources(rule.sourcePrefixes())
			if len(openSources) == 0 {
				continue
			}
			ruleAll, rulePorts := matchSensitivePorts(rule.destinationPorts(), sensitive)
			if !ruleAll && len(rulePorts) == 0 {
				continue
			}
			matchedRules++
			if ruleAll {
				allPorts = true
			}
			for _, port := range rulePorts {
				portSet[port] = true
			}
			for _, source := range openSources {
				sourceSet[source] = true
			}
			ruleName := strings.TrimSpace(rule.Name)
			if ruleName == "" {
				ruleName = fmt.Sprintf("priority-%d", rule.Priority)
			}
			ruleSet[ruleName] = true
		}
		if !allPorts && len(portSet) == 0 {
			continue
		}
		ports := sortedInts(portSet)
		e.add(RuleNSG001, resource, "azure_network_security_group", map[string]any{
			"nsg_name":           group.Name,
			"location":           group.Location,
			"all_ports":          allPorts,
			"exposed_ports":      ports,
			"open_sources":       sortedKeys(sourceSet),
			"matched_rule_names": sortedKeys(ruleSet),
			"matched_rule_count": matchedRules,
		})
	}
}

func matchingWorldSources(sources []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range sources {
		source := strings.TrimSpace(raw)
		lower := strings.ToLower(source)
		switch lower {
		case "*", "internet", "any", "0.0.0.0/0", "::/0", "::0/0":
			if lower == "*" || lower == "internet" || lower == "any" {
				source = lower
			} else if lower == "::0/0" {
				source = "::/0"
			} else {
				source = lower
			}
			if !seen[source] {
				seen[source] = true
				out = append(out, source)
			}
		}
	}
	sort.Strings(out)
	return out
}

func matchSensitivePorts(specs []string, sensitive []int) (bool, []int) {
	matched := map[int]bool{}
	all := false
	for _, raw := range specs {
		spec := strings.TrimSpace(raw)
		if spec == "" {
			continue
		}
		lower := strings.ToLower(spec)
		if lower == "*" || lower == "any" {
			all = true
			for _, port := range sensitive {
				matched[port] = true
			}
			continue
		}
		if strings.Contains(spec, "-") {
			parts := strings.SplitN(spec, "-", 2)
			from, errFrom := strconv.Atoi(strings.TrimSpace(parts[0]))
			to, errTo := strconv.Atoi(strings.TrimSpace(parts[1]))
			if errFrom != nil || errTo != nil {
				continue
			}
			if from > to {
				from, to = to, from
			}
			for _, port := range sensitive {
				if from <= port && port <= to {
					matched[port] = true
				}
			}
			continue
		}
		port, err := strconv.Atoi(spec)
		if err != nil {
			continue
		}
		for _, sensitivePort := range sensitive {
			if port == sensitivePort {
				matched[port] = true
			}
		}
	}
	out := make([]int, 0, len(matched))
	for port := range matched {
		out = append(out, port)
	}
	sort.Ints(out)
	return all, out
}

func sortedInts(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func (e *evaluator) evalKeyVault(s *KeyVaultSnapshot) {
	for _, vault := range s.Vaults {
		resource := strings.TrimSpace(vault.ID)
		if resource == "" {
			resource = strings.TrimSpace(vault.Name)
		}
		if resource == "" {
			resource = "unknown-key-vault"
		}
		// Real ARM omits enablePurgeProtection and enableRbacAuthorization when disabled.
		softDeleteDisabled := vault.EnableSoftDelete != nil && !*vault.EnableSoftDelete
		purgeDisabled := vault.EnablePurgeProtection == nil || !*vault.EnablePurgeProtection
		if softDeleteDisabled || purgeDisabled {
			e.add(RuleKV001, resource, "azure_key_vault", map[string]any{
				"vault_name":               vault.Name,
				"location":                 vault.Location,
				"soft_delete_enabled":      vault.EnableSoftDelete == nil || *vault.EnableSoftDelete,
				"purge_protection_enabled": vault.EnablePurgeProtection != nil && *vault.EnablePurgeProtection,
			})
		}
		rbacDisabled := vault.EnableRBACAuthorization == nil || !*vault.EnableRBACAuthorization
		if rbacDisabled {
			var broadObjects []string
			for _, policy := range vault.AccessPolicies {
				if policy.Permissions.grantsBroadAccess() {
					if id := strings.TrimSpace(policy.ObjectID); id != "" {
						broadObjects = append(broadObjects, id)
					}
				}
			}
			if len(broadObjects) > 0 {
				sort.Strings(broadObjects)
				e.add(RuleKV002, resource, "azure_key_vault", map[string]any{
					"vault_name":                 vault.Name,
					"rbac_authorization_enabled": false,
					"broad_policy_count":         len(broadObjects),
					"broad_policy_object_ids":    broadObjects,
				})
			}
		}
		publicEnabled := !strings.EqualFold(strings.TrimSpace(vault.PublicNetworkAccess), "Disabled")
		defaultAction := networkACLDefaultAction(vault.NetworkACL)
		defaultDeny := strings.EqualFold(defaultAction, "Deny")
		if publicEnabled && !defaultDeny {
			e.add(RuleKV003, resource, "azure_key_vault", map[string]any{
				"vault_name":                 vault.Name,
				"location":                   vault.Location,
				"public_network_access":      effectivePublicNetworkAccess(vault.PublicNetworkAccess),
				"network_acl_default_action": defaultAction,
			})
		}
	}
}

func normalizeCIDRs(cidrs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range cidrs {
		cidr := strings.TrimSpace(raw)
		if cidr == "" || seen[cidr] {
			continue
		}
		seen[cidr] = true
		out = append(out, cidr)
	}
	sort.Strings(out)
	return out
}

func containsStringFold(values []string, targets ...string) bool {
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		for _, target := range targets {
			if strings.EqualFold(trimmed, target) {
				return true
			}
		}
	}
	return false
}

func (e *evaluator) evalAKSIMDS(s *AKSIMDSSnapshot) {
	for _, cluster := range s.Clusters {
		resource := strings.TrimSpace(cluster.ID)
		if resource == "" {
			resource = strings.TrimSpace(cluster.Name)
		}
		if resource == "" {
			resource = "unknown-aks-cluster"
		}
		if cluster.EnableRBAC != nil && !*cluster.EnableRBAC {
			e.add(RuleAKS001, resource, "azure_aks_cluster", map[string]any{
				"cluster_name": cluster.Name,
				"location":     cluster.Location,
				"enable_rbac":  false,
			})
		}
		if cluster.EnablePrivateCluster == nil || !*cluster.EnablePrivateCluster {
			ranges := normalizeCIDRs(cluster.AuthorizedIPRanges)
			open := len(ranges) == 0 || containsStringFold(ranges, "0.0.0.0/0", "::/0", "*")
			if open {
				effective := ranges
				if len(effective) == 0 {
					effective = []string{"0.0.0.0/0"}
				}
				e.add(RuleAKS002, resource, "azure_aks_cluster", map[string]any{
					"cluster_name":           cluster.Name,
					"location":               cluster.Location,
					"enable_private_cluster": false,
					"authorized_ip_ranges":   effective,
					"unrestricted":           true,
				})
			}
		}
		if cluster.DisableLocalAccounts == nil || !*cluster.DisableLocalAccounts {
			e.add(RuleAKS003, resource, "azure_aks_cluster", map[string]any{
				"cluster_name":           cluster.Name,
				"location":               cluster.Location,
				"disable_local_accounts": false,
			})
		}
	}
	for _, vm := range s.VMs {
		e.evalVM(vm)
	}
}

func isPrivilegedRoleName(raw string) bool {
	if _, ok := builtinRoleNames[roleDefinitionGUID(raw)]; ok {
		return true
	}
	name := strings.ToLower(strings.Join(strings.Fields(raw), " "))
	switch name {
	case "owner", "contributor", "user access administrator":
		return true
	}
	return false
}

func (e *evaluator) evalVM(vm VirtualMachine) {
	identity := vm.hasManagedIdentity()
	principalIDs := vm.principalIDs()
	metadataExposed := vm.MetadataOptions != nil && !strings.EqualFold(strings.TrimSpace(vm.MetadataOptions.HTTPTokens), "required")
	unrestrictedIMDS := vm.IMDSExposed || metadataExposed ||
		(vm.IMDSRestricted != nil && !*vm.IMDSRestricted) ||
		containsOpenNetwork(vm.IMDSAllowedNetworks)
	if !identity && !unrestrictedIMDS {
		return
	}
	var privilegedAssignments []string
	if vm.Privileged {
		privilegedAssignments = append(privilegedAssignments, "privileged-role-assignment@vm")
	}
	for _, role := range vm.Roles {
		if isPrivilegedRoleName(role) {
			privilegedAssignments = append(privilegedAssignments, strings.TrimSpace(role)+"@vm")
		}
	}
	for _, assignment := range vm.RoleAssignments {
		if isPrivilegedRole(assignment) || isBroadScope(assignment.Scope) {
			privilegedAssignments = append(privilegedAssignments, roleAssignmentLabel(assignment))
		}
	}
	if e.rbac != nil && len(principalIDs) > 0 {
		principalSet := map[string]bool{}
		for _, id := range principalIDs {
			principalSet[strings.ToLower(strings.TrimSpace(id))] = true
		}
		for _, assignment := range e.rbac.RoleAssignments {
			if !principalSet[strings.ToLower(strings.TrimSpace(assignment.PrincipalID))] {
				continue
			}
			if isPrivilegedRole(assignment) || isBroadScope(assignment.Scope) {
				privilegedAssignments = append(privilegedAssignments, roleAssignmentLabel(assignment))
			}
		}
	}
	privilegedAssignments = uniqueSorted(privilegedAssignments)
	privileged := len(privilegedAssignments) > 0
	if !privileged && !unrestrictedIMDS {
		return
	}
	var reasons []string
	if privileged {
		reasons = append(reasons, "privileged_managed_identity")
	}
	if unrestrictedIMDS {
		reasons = append(reasons, "unrestricted_imds_exposure")
	}
	resource := strings.TrimSpace(vm.ID)
	if resource == "" {
		resource = strings.TrimSpace(vm.Name)
	}
	if resource == "" {
		resource = "unknown-vm"
	}
	identityType := strings.TrimSpace(vm.IdentityType)
	if identityType == "" && vm.Identity != nil {
		identityType = strings.TrimSpace(vm.Identity.Type)
	}
	pids := uniqueSorted(principalIDs)
	if pids == nil {
		pids = []string{}
	}
	if privilegedAssignments == nil {
		privilegedAssignments = []string{}
	}
	e.add(RuleIMDS001, resource, "azure_virtual_machine", map[string]any{
		"vm_name":                    vm.Name,
		"location":                   vm.Location,
		"managed_identity":           identity,
		"identity_type":              identityType,
		"principal_ids":              pids,
		"privileged_assignments":     privilegedAssignments,
		"unrestricted_imds_exposure": unrestrictedIMDS,
		"reasons":                    reasons,
	})
}

func roleAssignmentLabel(assignment RoleAssignment) string {
	role := strings.TrimSpace(assignment.RoleDefinitionName)
	if role == "" {
		if name, ok := builtinRoleNames[roleDefinitionGUID(assignment.RoleDefinitionID)]; ok {
			role = name
		} else {
			role = roleDefinitionGUID(assignment.RoleDefinitionID)
		}
	}
	scope := strings.TrimSpace(assignment.Scope)
	if scope == "" {
		scope = "unknown-scope"
	}
	return role + "@" + scope
}

func containsOpenNetwork(values []string) bool {
	for _, raw := range values {
		value := strings.ToLower(strings.TrimSpace(raw))
		switch value {
		case "*", "any", "internet", "0.0.0.0/0", "::/0", "::0/0":
			return true
		}
	}
	return false
}

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

type domainCoverage struct {
	observed  bool
	skipped   bool
	denied    bool
	truncated bool
	reason    string
}

type issueProvider interface {
	issue() string
}

type accessDeniedProvider interface {
	isAccessDenied() bool
}

func sectionFor(snapshot *SubscriptionSnapshot, domain string) issueProvider {
	switch domain {
	case "rbac":
		if snapshot.RBAC == nil {
			return nil
		}
		return snapshot.RBAC
	case "storage":
		if snapshot.Storage == nil {
			return nil
		}
		return snapshot.Storage
	case "nsg":
		if snapshot.NSG == nil {
			return nil
		}
		return snapshot.NSG
	case "keyvault":
		if snapshot.KeyVault == nil {
			return nil
		}
		return snapshot.KeyVault
	case "aks_imds":
		if snapshot.AKSIMDS == nil {
			return nil
		}
		return snapshot.AKSIMDS
	}
	return nil
}

func sectionIssue(section issueProvider) string {
	if section == nil {
		return "not observed"
	}
	return strings.TrimSpace(section.issue())
}

func isDomainName(name string) bool {
	for _, domain := range domainOrder {
		if name == domain {
			return true
		}
	}
	return false
}

func buildCollectorReport(snapshot *SubscriptionSnapshot, enabled map[string]bool, now time.Time) (CollectorReport, []string) {
	domainState := map[string]domainCoverage{}
	unknown := []string{}
	observedCount := 0
	partialObservedCount := 0
	skippedCount := 0
	deniedCount := 0
	nonSkipFailures := 0
	anyTruncated := false
	var reasons []string
	var extraErrors []string
	for _, domain := range domainOrder {
		cov := domainCoverage{}
		if enabled != nil && !enabled[domain] {
			cov.skipped = true
			cov.reason = "skipped"
			skippedCount++
			domainState[domain] = cov
			unknown = append(unknown, domain)
			reasons = append(reasons, domain+": skipped")
			continue
		}
		section := sectionFor(snapshot, domain)
		sectionTruncated := false
		if truncated, ok := section.(interface{ isTruncated() bool }); ok && truncated.isTruncated() {
			anyTruncated = true
			sectionTruncated = true
			cov.truncated = true
		}
		accessDenied := false
		if denied, ok := section.(accessDeniedProvider); ok && denied.isAccessDenied() {
			accessDenied = true
		}
		if msg := strings.TrimSpace(snapshot.CollectionErrors[domain]); msg != "" {
			cov.reason = msg
			if sectionTruncated {
				partialObservedCount++
			}
		} else if section == nil {
			cov.reason = "not observed"
		} else if issue := sectionIssue(section); issue != "" {
			cov.reason = issue
			if sectionTruncated {
				partialObservedCount++
			}
			if accessDenied && issue == "access denied" {
				cov.denied = true
			}
		} else {
			cov.observed = true
			observedCount++
		}
		domainState[domain] = cov
		if !cov.observed {
			nonSkipFailures++
			if cov.denied {
				deniedCount++
			}
			unknown = append(unknown, domain)
			if cov.reason != "" {
				reasons = append(reasons, domain+": "+truncateText(cov.reason, 160))
			} else {
				reasons = append(reasons, domain+": not observed")
			}
		}
	}
	for key, raw := range snapshot.CollectionErrors {
		if isDomainName(key) {
			continue
		}
		msg := strings.TrimSpace(raw)
		if msg != "" {
			extraErrors = append(extraErrors, key+": "+truncateText(msg, 160))
		}
	}
	sort.Strings(extraErrors)
	if anyTruncated {
		reasons = append(reasons, "pagination limit reached (truncated)")
	}
	reasons = append(reasons, extraErrors...)
	allSkipped := skippedCount == len(domainOrder)
	status := "unavailable"
	authoritative := false
	if observedCount == len(domainOrder) && len(extraErrors) == 0 && len(unknown) == 0 && !anyTruncated {
		status = "complete"
		authoritative = true
	} else if allSkipped {
		status = "skipped"
	} else if observedCount > 0 || partialObservedCount > 0 {
		status = "partial"
	}
	errorMessage := ""
	if !authoritative {
		detail := strings.Join(reasons, "; ")
		if detail == "" {
			detail = "unknown domains: " + strings.Join(unknown, ", ")
		}
		errorMessage = truncateText("Azure CSPM collection incomplete; unknown domains: "+strings.Join(unknown, ", ")+"; "+detail, 1024)
	}
	state := "present"
	reason := ""
	if !authoritative {
		state = "unknown"
		switch {
		case anyTruncated:
			reason = "truncated"
		case allSkipped:
			reason = "skipped"
		case observedCount == 0 && partialObservedCount == 0 && nonSkipFailures > 0 && deniedCount == nonSkipFailures && len(extraErrors) == 0:
			reason = "denied"
		default:
			reason = "partial"
		}
	}
	observedAt := snapshot.CollectedAt
	if observedAt == nil || observedAt.IsZero() {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		t := now.UTC()
		observedAt = &t
	} else {
		utc := observedAt.UTC()
		observedAt = &utc
	}
	obs := &Observation{
		State:         state,
		Reason:        reason,
		SchemaVersion: ObservationSchema,
		ObservedAt:    observedAt,
		Basis:         "snapshot",
		Detail:        truncateText(strings.Join(unknown, ","), 240),
		Authoritative: authoritative,
	}
	if authoritative {
		obs.Detail = ""
	}
	domains := make(map[string]string, len(domainOrder))
	for _, domain := range domainOrder {
		switch {
		case domainState[domain].observed:
			domains[domain] = "observed"
		case domainState[domain].skipped:
			domains[domain] = "skipped"
		default:
			domains[domain] = "unknown"
		}
	}
	report := CollectorReport{
		Collector:       CollectorName,
		Status:          status,
		Error:           errorMessage,
		Authoritative:   authoritative,
		Truncated:       anyTruncated,
		SchemaVersion:   CollectorSchema,
		CoverageVersion: 1,
		CollectedAt:     observedAt,
		Capabilities:    append([]string(nil), pluginCapabilities...),
		Observation:     obs,
		Domains:         domains,
	}
	return report, unknown
}

func buildSummary(subscriptionID string, report CollectorReport, unknown []string, findings []Finding) Summary {
	if unknown == nil {
		unknown = []string{}
	}
	bySeverity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	byCheck := map[string]int{}
	for _, check := range pluginCapabilities {
		byCheck[check] = 0
	}
	for _, finding := range findings {
		bySeverity[finding.Severity]++
		byCheck[finding.Domain]++
	}
	unknownDomains := make([]string, len(unknown))
	copy(unknownDomains, unknown)
	return Summary{
		SubscriptionID: subscriptionID,
		Status:         report.Status,
		FindingCount:   len(findings),
		BySeverity:     bySeverity,
		ByCheck:        byCheck,
		UnknownDomains: unknownDomains,
		Authoritative:  report.Authoritative,
		Complete:       report.Authoritative,
	}
}

func truncateText(value string, maxLen int) string {
	if maxLen <= 0 || len(value) <= maxLen {
		return value
	}
	return value[:maxLen]
}
