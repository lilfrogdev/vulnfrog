package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

func CollectLiveSnapshot(ctx context.Context, client *AzureClient) (*SubscriptionSnapshot, error) {
	if client == nil {
		return nil, fmt.Errorf("Azure client is required")
	}
	if client.airgap {
		return nil, fmt.Errorf("%w: live Azure collection refused", ErrAirgapBlocked)
	}
	if _, err := client.ensureToken(ctx); err != nil {
		return nil, err
	}
	now := client.now().UTC()
	snapshot := &SubscriptionSnapshot{
		SubscriptionID:   client.SubscriptionID(),
		CollectedAt:      &now,
		CollectionErrors: map[string]string{},
	}

	assignments, truncated, err := collectLiveRBAC(ctx, client)
	if err != nil {
		if isAccessDenied(err) {
			snapshot.RBAC = &RBACSnapshot{SectionStatus: SectionStatus{AccessDenied: true}}
		} else {
			snapshot.CollectionErrors["rbac"] = client.sanitize(err.Error())
		}
	} else {
		section := &RBACSnapshot{RoleAssignments: assignments}
		if truncated {
			section.Truncated = true
		}
		snapshot.RBAC = section
	}

	accounts, truncated, err := collectLiveStorage(ctx, client)
	if err != nil {
		if isAccessDenied(err) {
			snapshot.Storage = &StorageSnapshot{SectionStatus: SectionStatus{AccessDenied: true}}
		} else {
			snapshot.CollectionErrors["storage"] = client.sanitize(err.Error())
		}
	} else {
		section := &StorageSnapshot{Accounts: accounts}
		if truncated {
			section.Truncated = true
		}
		snapshot.Storage = section
	}

	nsgs, truncated, err := collectLiveNSG(ctx, client)
	if err != nil {
		if isAccessDenied(err) {
			snapshot.NSG = &NSGSnapshot{SectionStatus: SectionStatus{AccessDenied: true}}
		} else {
			snapshot.CollectionErrors["nsg"] = client.sanitize(err.Error())
		}
	} else {
		section := &NSGSnapshot{NetworkSecurityGroups: nsgs}
		if truncated {
			section.Truncated = true
		}
		snapshot.NSG = section
	}

	vaults, truncated, err := collectLiveKeyVault(ctx, client)
	if err != nil {
		if isAccessDenied(err) {
			snapshot.KeyVault = &KeyVaultSnapshot{SectionStatus: SectionStatus{AccessDenied: true}}
		} else {
			snapshot.CollectionErrors["keyvault"] = client.sanitize(err.Error())
		}
	} else {
		section := &KeyVaultSnapshot{Vaults: vaults}
		if truncated {
			section.Truncated = true
		}
		snapshot.KeyVault = section
	}

	clusters, clusterTruncated, clusterErr := collectLiveAKS(ctx, client)
	vms, vmTruncated, vmErr := collectLiveVMs(ctx, client)
	aksimds := &AKSIMDSSnapshot{Clusters: clusters, VMs: vms}
	switch {
	case clusterErr != nil || vmErr != nil:
		if isAccessDenied(clusterErr) || isAccessDenied(vmErr) {
			aksimds.SectionStatus = SectionStatus{AccessDenied: true}
		} else {
			msg := "AKS collection failed"
			if clusterErr != nil {
				msg = "AKS collection failed: " + client.sanitize(clusterErr.Error())
			} else {
				msg = "VM collection failed: " + client.sanitize(vmErr.Error())
			}
			aksimds.SectionStatus = SectionStatus{Error: msg}
		}
	default:
		if clusterTruncated || vmTruncated {
			aksimds.SectionStatus = SectionStatus{Truncated: true}
		}
	}
	snapshot.AKSIMDS = aksimds
	return snapshot, nil
}

func subscriptionPath(client *AzureClient, suffix string) string {
	return "/subscriptions/" + url.PathEscape(client.SubscriptionID()) + suffix
}

func armListURL(client *AzureClient, path, apiVersion string) string {
	query := url.Values{}
	query.Set("api-version", apiVersion)
	return client.armURL(path, query)
}

func collectLiveRBAC(ctx context.Context, client *AzureClient) ([]RoleAssignment, bool, error) {
	var out []RoleAssignment
	listURL := armListURL(client, subscriptionPath(client, "/providers/Microsoft.Authorization/roleAssignments"), "2022-04-01")
	truncated, err := client.collectARM(ctx, listURL, func(raw json.RawMessage) error {
		var assignment RoleAssignment
		if err := json.Unmarshal(raw, &assignment); err != nil {
			return fmt.Errorf("parse Azure role assignment: %w", err)
		}
		if strings.TrimSpace(assignment.RoleDefinitionName) == "" {
			if name, ok := builtinRoleNames[roleDefinitionGUID(assignment.RoleDefinitionID)]; ok {
				assignment.RoleDefinitionName = name
			}
		}
		out = append(out, assignment)
		return nil
	})
	return out, truncated, err
}

func collectLiveStorage(ctx context.Context, client *AzureClient) ([]StorageAccount, bool, error) {
	var out []StorageAccount
	listURL := armListURL(client, subscriptionPath(client, "/providers/Microsoft.Storage/storageAccounts"), "2023-01-01")
	truncated, err := client.collectARM(ctx, listURL, func(raw json.RawMessage) error {
		var account StorageAccount
		if err := json.Unmarshal(raw, &account); err != nil {
			return fmt.Errorf("parse Azure storage account: %w", err)
		}
		if account.AllowBlobPublicAccess == nil {
			account.AllowBlobPublicAccess = boolPointer(false)
		}
		if account.SupportsHTTPSOnly == nil {
			account.SupportsHTTPSOnly = boolPointer(true)
		}
		out = append(out, account)
		return nil
	})
	return out, truncated, err
}

func collectLiveNSG(ctx context.Context, client *AzureClient) ([]NetworkSecurityGroup, bool, error) {
	var out []NetworkSecurityGroup
	listURL := armListURL(client, subscriptionPath(client, "/providers/Microsoft.Network/networkSecurityGroups"), "2023-02-01")
	truncated, err := client.collectARM(ctx, listURL, func(raw json.RawMessage) error {
		var group NetworkSecurityGroup
		if err := json.Unmarshal(raw, &group); err != nil {
			return fmt.Errorf("parse Azure network security group: %w", err)
		}
		out = append(out, group)
		return nil
	})
	return out, truncated, err
}

func collectLiveKeyVault(ctx context.Context, client *AzureClient) ([]KeyVault, bool, error) {
	var out []KeyVault
	listURL := armListURL(client, subscriptionPath(client, "/providers/Microsoft.KeyVault/vaults"), "2023-02-01")
	truncated, err := client.collectARM(ctx, listURL, func(raw json.RawMessage) error {
		var vault KeyVault
		if err := json.Unmarshal(raw, &vault); err != nil {
			return fmt.Errorf("parse Azure key vault: %w", err)
		}
		if vault.EnableSoftDelete == nil {
			vault.EnableSoftDelete = boolPointer(false)
		}
		if vault.EnablePurgeProtection == nil {
			vault.EnablePurgeProtection = boolPointer(false)
		}
		if vault.EnableRBACAuthorization == nil {
			vault.EnableRBACAuthorization = boolPointer(false)
		}
		out = append(out, vault)
		return nil
	})
	return out, truncated, err
}

func collectLiveAKS(ctx context.Context, client *AzureClient) ([]AKSCluster, bool, error) {
	var out []AKSCluster
	listURL := armListURL(client, subscriptionPath(client, "/providers/Microsoft.ContainerService/managedClusters"), "2023-05-01")
	truncated, err := client.collectARM(ctx, listURL, func(raw json.RawMessage) error {
		var cluster AKSCluster
		if err := json.Unmarshal(raw, &cluster); err != nil {
			return fmt.Errorf("parse Azure AKS cluster: %w", err)
		}
		if cluster.EnableRBAC == nil {
			cluster.EnableRBAC = boolPointer(false)
		}
		if cluster.EnablePrivateCluster == nil {
			cluster.EnablePrivateCluster = boolPointer(false)
		}
		if cluster.DisableLocalAccounts == nil {
			cluster.DisableLocalAccounts = boolPointer(false)
		}
		out = append(out, cluster)
		return nil
	})
	return out, truncated, err
}

func collectLiveVMs(ctx context.Context, client *AzureClient) ([]VirtualMachine, bool, error) {
	var out []VirtualMachine
	listURL := armListURL(client, subscriptionPath(client, "/providers/Microsoft.Compute/virtualMachines"), "2023-03-01")
	truncated, err := client.collectARM(ctx, listURL, func(raw json.RawMessage) error {
		var vm VirtualMachine
		if err := json.Unmarshal(raw, &vm); err != nil {
			return fmt.Errorf("parse Azure virtual machine: %w", err)
		}
		out = append(out, vm)
		return nil
	})
	return out, truncated, err
}
