package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	liveTokenValue  = "LIVE-TOKEN-VALUE"
	liveSecretValue = "live-secret-value"
)

func TestLiveCollectionAllDomains(t *testing.T) {
	var tokenHits atomic.Int32
	var armHits atomic.Int32
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertTLS12(t, r.TLS)
		if r.Method == http.MethodPost && r.URL.Path == "/"+testTenantID+"/oauth2/v2.0/token" {
			if err := r.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.Form.Get("client_secret") != liveSecretValue {
				t.Errorf("unexpected client secret")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			tokenHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"`+liveTokenValue+`","token_type":"Bearer","expires_in":3600}`)
			return
		}
		if r.Method != http.MethodGet {
			t.Errorf("unexpected ARM method %s", r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+liveTokenValue {
			t.Errorf("missing bearer token on %s", r.URL.Path)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("api-version") == "" {
			t.Errorf("missing api-version on %s", r.URL.Path)
			http.Error(w, "missing api-version", http.StatusBadRequest)
			return
		}
		armHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		subscriptionPrefix := "/subscriptions/" + testSubscriptionID
		switch {
		case r.URL.Path == subscriptionPrefix+"/providers/Microsoft.Authorization/roleAssignments":
			_, _ = io.WriteString(w, `{"value":[{
				"id":"`+subscriptionPrefix+`/providers/Microsoft.Authorization/roleAssignments/ra-1",
				"properties":{
					"principalId":"sp-1",
					"principalType":"ServicePrincipal",
					"roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c",
					"scope":"`+subscriptionPrefix+`/resourceGroups/rg-live"
				}
			}]}`)
		case r.URL.Path == subscriptionPrefix+"/providers/Microsoft.Storage/storageAccounts":
			_, _ = io.WriteString(w, `{"value":[{
				"id":"`+subscriptionPrefix+`/providers/Microsoft.Storage/storageAccounts/livestorage",
				"name":"livestorage",
				"location":"eastus",
				"properties":{
					"allowBlobPublicAccess":true,
					"supportsHttpsTrafficOnly":false,
					"minimumTlsVersion":"TLS1_0",
					"publicNetworkAccess":"Enabled",
					"networkAcls":{"defaultAction":"Allow"}
				}
			}]}`)
		case r.URL.Path == subscriptionPrefix+"/providers/Microsoft.Network/networkSecurityGroups":
			_, _ = io.WriteString(w, `{"value":[{
				"id":"`+subscriptionPrefix+`/providers/Microsoft.Network/networkSecurityGroups/nsg-live",
				"name":"nsg-live",
				"location":"eastus",
				"properties":{"securityRules":[{
					"name":"allow-ssh",
					"properties":{
						"direction":"Inbound",
						"access":"Allow",
						"protocol":"Tcp",
						"sourceAddressPrefix":"Internet",
						"destinationPortRange":"22"
					}
				}]}
			}]}`)
		case r.URL.Path == subscriptionPrefix+"/providers/Microsoft.KeyVault/vaults":
			_, _ = io.WriteString(w, `{"value":[{
				"id":"`+subscriptionPrefix+`/providers/Microsoft.KeyVault/vaults/kv-live",
				"name":"kv-live",
				"location":"eastus",
				"properties":{
					"enableSoftDelete":false,
					"enablePurgeProtection":false,
					"enableRbacAuthorization":false,
					"publicNetworkAccess":"Enabled",
					"networkAcls":{"defaultAction":"Allow"},
					"accessPolicies":[{
						"tenantId":"`+testTenantID+`",
						"objectId":"obj-1",
						"permissions":{"secrets":["all"]}
					}]
				}
			}]}`)
		case r.URL.Path == subscriptionPrefix+"/providers/Microsoft.ContainerService/managedClusters":
			_, _ = io.WriteString(w, `{"value":[{
				"id":"`+subscriptionPrefix+`/providers/Microsoft.ContainerService/managedClusters/aks-live",
				"name":"aks-live",
				"location":"eastus",
				"properties":{
					"enableRBAC":false,
					"disableLocalAccounts":false,
					"apiServerAccessProfile":{
						"enablePrivateCluster":false,
						"authorizedIpRanges":[]
					}
				}
			}]}`)
		case r.URL.Path == subscriptionPrefix+"/providers/Microsoft.Compute/virtualMachines":
			_, _ = io.WriteString(w, `{"value":[{
				"id":"`+subscriptionPrefix+`/providers/Microsoft.Compute/virtualMachines/vm-live",
				"name":"vm-live",
				"location":"eastus",
				"identity":{"type":"SystemAssigned","principalId":"vm-principal-1"}
			}]}`)
		default:
			t.Errorf("unexpected ARM path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewAzureClient(ClientOptions{
		TenantID:           testTenantID,
		ClientID:           "live-client-id",
		ClientSecret:       liveSecretValue,
		SubscriptionID:     testSubscriptionID,
		Now:                func() time.Time { return testNow },
		allowTestEndpoints: true,
		tokenBaseURL:       server.URL,
		armBaseURL:         server.URL,
		rootCAs:            certPoolFor(server),
	})
	if err != nil {
		t.Fatalf("NewAzureClient: %v", err)
	}
	snapshot, err := CollectLiveSnapshot(context.Background(), client)
	if err != nil {
		t.Fatalf("CollectLiveSnapshot: %v", err)
	}
	if snapshot.SubscriptionID != testSubscriptionID || snapshot.CollectedAt == nil || !snapshot.CollectedAt.Equal(testNow) {
		t.Fatalf("unexpected snapshot header: %+v", snapshot)
	}
	if len(snapshot.CollectionErrors) != 0 {
		t.Fatalf("collection errors = %v", snapshot.CollectionErrors)
	}
	if snapshot.RBAC == nil || len(snapshot.RBAC.RoleAssignments) != 1 || snapshot.RBAC.RoleAssignments[0].RoleDefinitionName != "Contributor" {
		t.Fatalf("rbac snapshot = %+v", snapshot.RBAC)
	}
	if snapshot.Storage == nil || len(snapshot.Storage.Accounts) != 1 || snapshot.Storage.Accounts[0].AllowBlobPublicAccess == nil || !*snapshot.Storage.Accounts[0].AllowBlobPublicAccess {
		t.Fatalf("storage snapshot = %+v", snapshot.Storage)
	}
	if snapshot.NSG == nil || len(snapshot.NSG.NetworkSecurityGroups) != 1 || len(snapshot.NSG.NetworkSecurityGroups[0].SecurityRules) != 1 {
		t.Fatalf("nsg snapshot = %+v", snapshot.NSG)
	}
	if snapshot.KeyVault == nil || len(snapshot.KeyVault.Vaults) != 1 || snapshot.KeyVault.Vaults[0].EnablePurgeProtection == nil || *snapshot.KeyVault.Vaults[0].EnablePurgeProtection {
		t.Fatalf("keyvault snapshot = %+v", snapshot.KeyVault)
	}
	if snapshot.AKSIMDS == nil || len(snapshot.AKSIMDS.Clusters) != 1 || len(snapshot.AKSIMDS.VMs) != 1 {
		t.Fatalf("aks/imds snapshot = %+v", snapshot.AKSIMDS)
	}
	if snapshot.AKSIMDS.Clusters[0].EnableRBAC == nil || *snapshot.AKSIMDS.Clusters[0].EnableRBAC {
		t.Fatalf("cluster enableRBAC not decoded: %+v", snapshot.AKSIMDS.Clusters[0])
	}
	if !snapshot.AKSIMDS.VMs[0].hasManagedIdentity() {
		t.Fatalf("vm identity not decoded: %+v", snapshot.AKSIMDS.VMs[0])
	}
	if snapshot.RBAC.Truncated || snapshot.Storage.Truncated || snapshot.NSG.Truncated || snapshot.KeyVault.Truncated || snapshot.AKSIMDS.Truncated {
		t.Fatalf("no section should be truncated")
	}

	if tokenHits.Load() != 1 {
		t.Fatalf("token hits = %d, want 1", tokenHits.Load())
	}
	if armHits.Load() != 6 {
		t.Fatalf("ARM hits = %d, want 6", armHits.Load())
	}
	result, err := EvaluateSnapshot(snapshot, EvaluateOptions{Now: testNow})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative {
		t.Fatalf("report = %+v", result.CollectorReport)
	}
	assertRules(t, result,
		RuleRBAC001,
		RuleStorage001, RuleStorage002, RuleStorage003,
		RuleNSG001,
		RuleKV001, RuleKV002, RuleKV003,
		RuleAKS001, RuleAKS002, RuleAKS003,
	)
	if len(result.Findings) != 11 {
		t.Fatalf("findings = %d, want 11", len(result.Findings))
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	serialized := string(data)
	for _, secret := range []string{liveSecretValue, liveTokenValue, "Bearer "} {
		if strings.Contains(serialized, secret) {
			t.Fatalf("result JSON leaked secret %q", secret)
		}
	}
}

func TestLivePaginationTruncation(t *testing.T) {
	cases := []struct {
		name      string
		suffix    string
		truncated func(*SubscriptionSnapshot) bool
	}{
		{name: "rbac", suffix: "roleAssignments", truncated: func(s *SubscriptionSnapshot) bool { return s.RBAC != nil && s.RBAC.Truncated }},
		{name: "storage", suffix: "storageAccounts", truncated: func(s *SubscriptionSnapshot) bool { return s.Storage != nil && s.Storage.Truncated }},
		{name: "nsg", suffix: "networkSecurityGroups", truncated: func(s *SubscriptionSnapshot) bool { return s.NSG != nil && s.NSG.Truncated }},
		{name: "keyvault", suffix: "vaults", truncated: func(s *SubscriptionSnapshot) bool { return s.KeyVault != nil && s.KeyVault.Truncated }},
		{name: "aks", suffix: "managedClusters", truncated: func(s *SubscriptionSnapshot) bool { return s.AKSIMDS != nil && s.AKSIMDS.Truncated }},
		{name: "vms", suffix: "virtualMachines", truncated: func(s *SubscriptionSnapshot) bool { return s.AKSIMDS != nil && s.AKSIMDS.Truncated }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var targetHits atomic.Int32
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assertTLS12(t, r.TLS)
				if r.Method != http.MethodGet {
					http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
					return
				}
				if strings.HasSuffix(r.URL.Path, tc.suffix) || strings.HasPrefix(r.URL.Path, "/paginate/"+tc.name) {
					targetHits.Add(1)
					_, _ = io.WriteString(w, `{"value":[],"nextLink":"`+server.URL+`/paginate/`+tc.name+`"}`)
					return
				}
				_, _ = io.WriteString(w, `{"value":[]}`)
			}))
			defer server.Close()
			client := newStaticARMClient(t, server.URL, "ARM-TOKEN", certPoolFor(server))
			snapshot, err := CollectLiveSnapshot(context.Background(), client)
			if err != nil {
				t.Fatalf("CollectLiveSnapshot: %v", err)
			}
			if !tc.truncated(snapshot) {
				t.Fatalf("section was not marked truncated: %+v", snapshot)
			}
			if targetHits.Load() != maxLivePages {
				t.Fatalf("paginated request hits = %d, want %d", targetHits.Load(), maxLivePages)
			}
			result, err := EvaluateSnapshot(snapshot, EvaluateOptions{Now: testNow})
			if err != nil {
				t.Fatalf("EvaluateSnapshot: %v", err)
			}
			if result.CollectorReport.Status != "partial" || !result.CollectorReport.Truncated || result.CollectorReport.Authoritative {
				t.Fatalf("report = %+v", result.CollectorReport)
			}
			obs := result.CollectorReport.Observation
			if obs == nil || obs.State != "unknown" || obs.Reason != "truncated" || obs.Authoritative {
				t.Fatalf("observation = %+v", obs)
			}
		})
	}
}

func TestLiveAccessDeniedDomain(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertTLS12(t, r.TLS)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if strings.HasSuffix(r.URL.Path, "roleAssignments") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":{"code":"AuthorizationFailed","message":"client lacks permission"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"value":[]}`)
	}))
	defer server.Close()
	client := newStaticARMClient(t, server.URL, "ARM-TOKEN", certPoolFor(server))
	snapshot, err := CollectLiveSnapshot(context.Background(), client)
	if err != nil {
		t.Fatalf("CollectLiveSnapshot: %v", err)
	}
	if snapshot.RBAC == nil || !snapshot.RBAC.AccessDenied {
		t.Fatalf("rbac section = %+v, want access denied", snapshot.RBAC)
	}
	if len(snapshot.CollectionErrors) != 0 {
		t.Fatalf("unexpected collection errors: %v", snapshot.CollectionErrors)
	}
	result, err := EvaluateSnapshot(snapshot, EvaluateOptions{Now: testNow})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	if result.CollectorReport.Status != "partial" || result.CollectorReport.Authoritative {
		t.Fatalf("report = %+v", result.CollectorReport)
	}
	if result.CollectorReport.Domains["rbac"] != "unknown" || result.CollectorReport.Observation.Reason != "partial" {
		t.Fatalf("report = %+v observation=%+v", result.CollectorReport, result.CollectorReport.Observation)
	}
	if !strings.Contains(result.CollectorReport.Error, "rbac") {
		t.Fatalf("error = %q", result.CollectorReport.Error)
	}
}

func TestLiveTokenFailureHidesSecrets(t *testing.T) {
	tokenServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid_client_`+liveSecretValue+`"}`)
	}))
	defer tokenServer.Close()
	armServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"value":[]}`)
	}))
	defer armServer.Close()
	client, err := NewAzureClient(ClientOptions{
		TenantID:           testTenantID,
		ClientID:           "live-client-id",
		ClientSecret:       liveSecretValue,
		SubscriptionID:     testSubscriptionID,
		allowTestEndpoints: true,
		tokenBaseURL:       tokenServer.URL,
		armBaseURL:         armServer.URL,
		rootCAs:            certPoolFor(tokenServer, armServer),
	})
	if err != nil {
		t.Fatalf("NewAzureClient: %v", err)
	}
	_, err = CollectLiveSnapshot(context.Background(), client)
	if err == nil {
		t.Fatalf("expected token failure")
	}
	if strings.Contains(err.Error(), liveSecretValue) {
		t.Fatalf("live error leaked secret: %s", err.Error())
	}
}
