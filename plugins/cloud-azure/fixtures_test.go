package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

const (
	testSubscriptionID = "11111111-2222-3333-4444-555555555555"
	testTenantID       = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

func bp(v bool) *bool {
	return &v
}

func testCollectedAt() *time.Time {
	t := testNow
	return &t
}

func cleanStorageAccount() StorageAccount {
	return StorageAccount{
		ID:                    "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Storage/storageAccounts/cleanstorage",
		Name:                  "cleanstorage",
		Location:              "eastus",
		AllowBlobPublicAccess: bp(false),
		SupportsHTTPSOnly:     bp(true),
		MinimumTLSVersion:     "TLS1_2",
		PublicNetworkAccess:   "Disabled",
		NetworkACL:            &NetworkACL{DefaultAction: "Deny"},
	}
}

func cleanKeyVault() KeyVault {
	return KeyVault{
		ID:                      "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.KeyVault/vaults/cleankv",
		Name:                    "cleankv",
		Location:                "eastus",
		EnableSoftDelete:        bp(true),
		EnablePurgeProtection:   bp(true),
		EnableRBACAuthorization: bp(true),
		PublicNetworkAccess:     "Disabled",
		NetworkACL:              &NetworkACL{DefaultAction: "Deny"},
	}
}

func cleanAKSCluster() AKSCluster {
	return AKSCluster{
		ID:                   "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.ContainerService/managedClusters/cleanaks",
		Name:                 "cleanaks",
		Location:             "eastus",
		EnableRBAC:           bp(true),
		EnablePrivateCluster: bp(true),
		DisableLocalAccounts: bp(true),
	}
}

func cleanVM() VirtualMachine {
	return VirtualMachine{
		ID:             "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Compute/virtualMachines/cleanvm",
		Name:           "cleanvm",
		Location:       "eastus",
		Identity:       &VMIdentity{Type: "SystemAssigned", PrincipalID: "clean-principal"},
		IMDSRestricted: bp(true),
	}
}

func cleanFixture() *SubscriptionSnapshot {
	return &SubscriptionSnapshot{
		SubscriptionID: testSubscriptionID,
		TenantID:       testTenantID,
		CollectedAt:    testCollectedAt(),
		RBAC: &RBACSnapshot{
			RoleAssignments: []RoleAssignment{{
				ID:                 "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Authorization/roleAssignments/reader-1",
				PrincipalID:        "user-principal",
				PrincipalType:      "User",
				RoleDefinitionName: "Reader",
				Scope:              "/subscriptions/" + testSubscriptionID + "/resourceGroups/rg-clean",
			}},
		},
		Storage: &StorageSnapshot{Accounts: []StorageAccount{cleanStorageAccount()}},
		NSG: &NSGSnapshot{NetworkSecurityGroups: []NetworkSecurityGroup{{
			ID:   "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Network/networkSecurityGroups/nsg-clean",
			Name: "nsg-clean",
			SecurityRules: []NSGRule{{
				Name:                 "allow-https-internal",
				Direction:            "Inbound",
				Access:               "Allow",
				Protocol:             "Tcp",
				SourceAddressPrefix:  "10.0.0.0/8",
				DestinationPortRange: "443",
			}},
		}}},
		KeyVault: &KeyVaultSnapshot{Vaults: []KeyVault{cleanKeyVault()}},
		AKSIMDS: &AKSIMDSSnapshot{
			Clusters: []AKSCluster{cleanAKSCluster()},
			VMs:      []VirtualMachine{cleanVM()},
		},
	}
}

func findingFixture() *SubscriptionSnapshot {
	return &SubscriptionSnapshot{
		SubscriptionID: testSubscriptionID,
		TenantID:       testTenantID,
		CollectedAt:    testCollectedAt(),
		RBAC: &RBACSnapshot{
			RoleAssignments: []RoleAssignment{{
				ID:                 "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Authorization/roleAssignments/owner-1",
				PrincipalID:        "user-owner",
				PrincipalType:      "User",
				RoleDefinitionName: "Owner",
				Scope:              "/subscriptions/" + testSubscriptionID,
			}},
		},
		Storage: &StorageSnapshot{Accounts: []StorageAccount{{
			ID:                    "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Storage/storageAccounts/openstorage",
			Name:                  "openstorage",
			Location:              "eastus",
			AllowBlobPublicAccess: bp(true),
			SupportsHTTPSOnly:     bp(false),
			MinimumTLSVersion:     "TLS1_0",
			PublicNetworkAccess:   "Enabled",
			NetworkACL:            &NetworkACL{DefaultAction: "Allow"},
		}}},
		NSG: &NSGSnapshot{NetworkSecurityGroups: []NetworkSecurityGroup{{
			ID:   "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Network/networkSecurityGroups/nsg-open",
			Name: "nsg-open",
			SecurityRules: []NSGRule{{
				Name:                 "allow-ssh",
				Direction:            "Inbound",
				Access:               "Allow",
				Protocol:             "Tcp",
				SourceAddressPrefix:  "*",
				DestinationPortRange: "22",
			}},
		}}},
		KeyVault: &KeyVaultSnapshot{Vaults: []KeyVault{{
			ID:                      "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.KeyVault/vaults/kv-open",
			Name:                    "kv-open",
			Location:                "eastus",
			EnableSoftDelete:        bp(false),
			EnablePurgeProtection:   bp(false),
			EnableRBACAuthorization: bp(false),
			PublicNetworkAccess:     "Enabled",
			NetworkACL:              &NetworkACL{DefaultAction: "Allow"},
			AccessPolicies: []KeyVaultAccessPolicy{{
				ObjectID:    "obj-1",
				Permissions: KeyVaultPermissions{Secrets: StringList{"all"}},
			}},
		}}},
		AKSIMDS: &AKSIMDSSnapshot{
			Clusters: []AKSCluster{{
				ID:                   "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.ContainerService/managedClusters/aks-open",
				Name:                 "aks-open",
				Location:             "eastus",
				EnableRBAC:           bp(false),
				EnablePrivateCluster: bp(false),
				DisableLocalAccounts: bp(false),
			}},
			VMs: []VirtualMachine{{
				ID:       "/subscriptions/" + testSubscriptionID + "/providers/Microsoft.Compute/virtualMachines/vm-open",
				Name:     "vm-open",
				Location: "eastus",
				Identity: &VMIdentity{Type: "SystemAssigned", PrincipalID: "vm-principal"},
				RoleAssignments: []RoleAssignment{{
					PrincipalID:        "vm-principal",
					RoleDefinitionName: "Owner",
					Scope:              "/subscriptions/" + testSubscriptionID,
				}},
				IMDSRestricted: bp(true),
			}},
		},
	}
}

func rulesOf(result *ScanResult) []string {
	out := make([]string, 0, len(result.Findings))
	for _, finding := range result.Findings {
		out = append(out, finding.RuleID)
	}
	sort.Strings(out)
	return out
}

func assertRules(t *testing.T, result *ScanResult, want ...string) {
	t.Helper()
	got := rulesOf(result)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("rules = %v, want %v", got, want)
	}
}

func certPoolFor(servers ...*httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, server := range servers {
		pool.AddCert(server.Certificate())
	}
	return pool
}

func assertTLS12(t *testing.T, state *tls.ConnectionState) {
	t.Helper()
	if state == nil || state.Version < tls.VersionTLS12 {
		t.Fatalf("connection did not use TLS 1.2 or higher: %+v", state)
	}
}
