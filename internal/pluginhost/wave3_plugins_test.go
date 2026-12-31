package pluginhost

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/extension"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"gopkg.in/yaml.v3"
)

func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	requireOK(t, err)
	return dir
}

func buildAndInstallWave3Plugin(t *testing.T, pluginSrcRel, pluginDir string, keyRing *Keyring, packKey *PackOptions) (*InstallResult, Manifest) {
	t.Helper()
	srcDir, err := filepath.Abs(pluginSrcRel)
	requireOK(t, err)
	rawManifest, err := os.ReadFile(filepath.Join(srcDir, ManifestFileName))
	requireOK(t, err)
	origManifest, err := ParseManifest(rawManifest)
	requireOK(t, err)
	for _, wantPlatform := range []string{"linux/amd64", "linux/arm64", "darwin/arm64"} {
		if _, ok := origManifest.Artifacts[wantPlatform]; !ok {
			t.Fatalf("%s manifest missing platform %q", origManifest.Name, wantPlatform)
		}
	}

	stageDir := realTempDir(t)
	platform := CurrentPlatform()
	binName := "vulnfrog-plugin-" + origManifest.Name + "-" + strings.ReplaceAll(platform, "/", "-")
	if art, ok := origManifest.Artifacts[platform]; ok && art.Bin != "" {
		binName = art.Bin
	}
	binOut := filepath.Join(stageDir, binName)
	buildCmd := exec.Command("go", "build", "-o", binOut, ".")
	buildCmd.Dir = srcDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFIPS140=v1.0.0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build plugin %s: %v\n%s", origManifest.Name, err, out)
	}

	stageManifest := origManifest
	stageManifest.Artifacts = map[string]PlatformArtifact{
		platform: {Bin: binName},
	}
	manifestBytes, err := yaml.Marshal(stageManifest)
	requireOK(t, err)
	requireOK(t, os.WriteFile(filepath.Join(stageDir, ManifestFileName), manifestBytes, 0o600))

	bundlePath := filepath.Join(realTempDir(t), origManifest.Name+".tar.gz")
	pack := *packKey
	pack.SourceDir = stageDir
	pack.OutputPath = bundlePath
	packed, err := PackBundle(pack)
	requireOK(t, err)
	if packed.Name != origManifest.Name || packed.SignerKeyID == "" {
		t.Fatalf("unexpected pack result for %s: %+v", origManifest.Name, packed)
	}

	installed, err := InstallOfflineBundle(InstallOptions{
		BundlePath:             bundlePath,
		PluginDir:              pluginDir,
		Keyring:                keyRing,
		AirgapMode:             true,
		CurrentVulnfrogVersion: "v0.23.0",
	})
	requireOK(t, err)
	return installed, origManifest
}

func callVerifiedReadResource(t *testing.T, p *LoadedPlugin, uri string) (map[string]any, *struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}) {
	t.Helper()
	reqBytes, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "mcp/read_resource",
		Params:  map[string]any{"uri": uri},
	})
	requireOK(t, err)
	raw, stderr, err := p.execute(t.Context(), []string{RPCFlag}, bytes.NewReader(append(reqBytes, '\n')), MaxMCPResponseBytes)
	if err != nil {
		t.Fatalf("%s mcp/read_resource(%q) exec error: %v (stderr=%s)", p.entry.Name, uri, err, stderr)
	}
	line := bytes.TrimSpace(raw)
	if bytes.ContainsAny(line, "\r\n") {
		t.Fatalf("%s mcp/read_resource returned multi-line output: %q", p.entry.Name, string(line))
	}
	var resp rpcResponse
	requireOK(t, json.Unmarshal(line, &resp))
	if resp.JSONRPC != "2.0" || resp.ID != 1 {
		t.Fatalf("%s invalid JSON-RPC envelope: %+v", p.entry.Name, resp)
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	var out map[string]any
	requireOK(t, json.Unmarshal(resp.Result, &out))
	return out, nil
}

func TestWave3PluginsEndToEndSignedHost(t *testing.T) {
	ctx := t.Context()
	key := signingKey(t)
	ring, err := NewKeyring(&key.PublicKey)
	requireOK(t, err)
	pluginDir := filepath.Join(realTempDir(t), "plugins")
	packBase := PackOptions{SignKey: key}

	specs := []struct {
		srcRel   string
		name     string
		scanner  string
		tool     string
		resource string
	}{
		{"../../plugins/cloud-gcp", "gcp", "gcp-cspm", "gcp_scan_project", "vulnfrog://plugins/gcp/posture"},
		{"../../plugins/cloud-azure", "azure", "azure-cspm", "azure_scan_subscription", "vulnfrog://plugins/azure/posture"},
		{"../../plugins/iac", "iac", "iac-static", "iac_scan_path", "vulnfrog://plugins/iac/findings"},
	}

	entries := make(map[string]LockEntry, len(specs))
	hubPins := make(map[string]HubPluginPin, len(specs))
	for _, sp := range specs {
		inst, _ := buildAndInstallWave3Plugin(t, sp.srcRel, pluginDir, ring, &packBase)
		if inst.Entry.Name != sp.name || inst.Entry.UnsignedDev || inst.Entry.SignerKeyID == "" {
			t.Fatalf("unexpected lock entry for %s: %+v", sp.name, inst.Entry)
		}
		entries[sp.name] = inst.Entry
		hubPins[sp.name] = HubPluginPin{
			Name:    sp.name,
			Version: inst.Entry.Version,
			SHA256:  inst.Entry.SHA256,
		}
		v, err := VerifyInstalledPlugin(VerifyOptions{
			PluginDir:              pluginDir,
			PluginName:             sp.name,
			Keyring:                ring,
			CurrentVulnfrogVersion: "v0.23.0",
		})
		requireOK(t, err)
		if !v.matches(inst.Entry) {
			t.Fatalf("verified metadata mismatch for %s", sp.name)
		}
	}

	verifiedAll, err := VerifyAllInstalled(pluginDir, VerifyOptions{
		Keyring:                ring,
		CurrentVulnfrogVersion: "v0.23.0",
	})
	requireOK(t, err)
	if len(verifiedAll) != 3 {
		t.Fatalf("expected 3 verified plugins, got %d", len(verifiedAll))
	}

	host, err := NewHost(HostOptions{
		Mode:                   ModeCLI,
		PluginDir:              pluginDir,
		Keyring:                ring,
		AirgapMode:             true,
		CurrentVulnfrogVersion: "v0.23.0",
	})
	requireOK(t, err)
	loadedList, err := host.LoadAll(ctx)
	requireOK(t, err)
	if len(loadedList) != 3 {
		t.Fatalf("expected 3 loaded plugins, got %d", len(loadedList))
	}
	loaded := make(map[string]*LoadedPlugin, len(loadedList))
	registry := extension.NewRegistry()
	for _, p := range loadedList {
		loaded[p.LockEntry().Name] = p
		requireOK(t, registry.RegisterModule(p.Module()))
	}

	// Verify hub mode pinning also loads all 3 signed plugins cleanly.
	hubHost, err := NewHostForTest(t, HostOptions{
		Mode:                   ModeHub,
		PluginDir:              pluginDir,
		Keyring:                ring,
		AirgapMode:             true,
		CurrentVulnfrogVersion: "v0.23.0",
		TrustOpts:              &releaseverify.FileTrustOptions{},
		HubPins:                hubPins,
	})
	requireOK(t, err)
	hubLoaded, err := hubHost.LoadAll(ctx)
	requireOK(t, err)
	if len(hubLoaded) != 3 {
		t.Fatalf("expected 3 hub-pinned plugins, got %d", len(hubLoaded))
	}

	for _, sp := range specs {
		p := loaded[sp.name]
		provider := p.MCPProvider()
		perm, _, _, ok := provider.ToolPolicy(sp.tool)
		if !ok || perm != models.PermHostsRead {
			t.Fatalf("%s tool %s policy = (%q, %v), want %q", sp.name, sp.tool, perm, ok, models.PermHostsRead)
		}
		rperm, _, _, rok := provider.ResourcePolicy(sp.resource)
		if !rok || rperm != models.PermHostsRead {
			t.Fatalf("%s resource %s policy = (%q, %v), want %q", sp.name, sp.resource, rperm, rok, models.PermHostsRead)
		}
		resOut, rpcErr := callVerifiedReadResource(t, p, sp.resource)
		if rpcErr != nil || resOut == nil {
			t.Fatalf("%s mcp/read_resource failed: %+v", sp.name, rpcErr)
		}
		if _, badErr := callVerifiedReadResource(t, p, "vulnfrog://plugins/"+sp.name+"/undeclared"); badErr == nil || badErr.Code != -32602 {
			t.Fatalf("%s accepted undeclared resource URI: %+v", sp.name, badErr)
		}
	}

	t.Run("gcp_offline_and_airgap_fail_closed", func(t *testing.T) {
		snapPath := filepath.Join(realTempDir(t), "gcp-snapshot.json")
		gcpSnap := `{
  "project_id": "demo-prod-123",
  "collected_at": "2026-12-31T12:00:00Z",
  "iam": {
    "bindings": [
      {"role": "roles/owner", "members": ["serviceAccount:app@demo-prod-123.iam.gserviceaccount.com"]},
      {"role": "roles/viewer", "members": ["allUsers"]}
    ],
    "service_accounts": [
      {"email": "app@demo-prod-123.iam.gserviceaccount.com", "keys": [
        {"key_id": "k1", "key_type": "USER_MANAGED", "valid_after_time": "2026-01-01T00:00:00Z"}
      ]}
    ]
  },
  "gcs": {
    "buckets": [
      {"name": "public-data-bucket", "uniform_bucket_level_access": false, "public_access_prevention": "inherited", "bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}
    ]
  },
  "vpc_fw": {
    "firewall_rules": [
      {"name": "allow-ssh-world", "direction": "INGRESS", "source_ranges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}
    ]
  },
  "kms": {
    "keys": [
      {"name": "projects/demo-prod-123/locations/global/keyRings/r1/cryptoKeys/k1", "purpose": "ENCRYPT_DECRYPT", "bindings": [{"role": "roles/cloudkms.admin", "members": ["allUsers"]}]}
    ]
  },
  "gke_imds": {
    "clusters": [
      {"name": "prod-gke", "legacy_abac_enabled": true, "masterAuthorizedNetworksConfig": {"enabled": true, "cidrBlocks": [{"cidrBlock": "0.0.0.0/0"}]}}
    ],
    "instances": [
      {"name": "vm-1", "disable_legacy_endpoints": "false", "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}
    ]
  }
}`
		requireOK(t, os.WriteFile(snapPath, []byte(gcpSnap), 0o600))

		collector, ok := registry.LookupCollector("gcp-cspm")
		if !ok {
			t.Fatal("missing gcp-cspm collector")
		}
		collected, err := collector.Collect(ctx, extension.CollectorTarget{
			TargetID: "demo-prod-123",
			Options:  map[string]string{"snapshot_file": snapPath},
		})
		requireOK(t, err)
		if collected.Report.Status != models.CollectorStatusComplete || !collected.Report.Authoritative {
			t.Fatalf("gcp collector report not complete/authoritative: %+v", collected.Report)
		}
		if collected.Report.Observation == nil || models.ValidateObservation(*collected.Report.Observation) != nil {
			t.Fatalf("gcp observation invalid: %+v", collected.Report.Observation)
		}
		var scan ScanRunResult
		requireOK(t, json.Unmarshal(collected.Payload, &scan))
		if scan.SchemaVersion != FindingSchemaVersion {
			t.Fatalf("unexpected GCP schema_version: %q", scan.SchemaVersion)
		}
		var gcpRules []string
		for _, f := range scan.Findings {
			gcpRules = append(gcpRules, f.RuleID)
		}
		for _, wantRule := range []string{
			"GCP-IAM-001", "GCP-IAM-002", "GCP-IAM-003",
			"GCP-GCS-001", "GCP-GCS-002", "GCP-GCS-003",
			"GCP-VPC-001", "GCP-KMS-001", "GCP-KMS-002",
			"GCP-GKE-001", "GCP-GKE-002", "GCP-GKE-003", "GCP-GKE-004",
		} {
			if !slices.Contains(gcpRules, wantRule) {
				t.Fatalf("missing expected GCP rule %s in %v", wantRule, gcpRules)
			}
		}

		p := loaded["gcp"]
		res, err := p.MCPProvider().CallToolWithWorkspace(ctx, "ws-1", "gcp_scan_project", json.RawMessage(`{"snapshot_file":`+mustQuoteJSON(t, snapPath)+`}`))
		requireOK(t, err)
		if res == nil {
			t.Fatal("nil gcp_scan_project result")
		}

		// Airgap mode must fail closed on live calls via both MCP and scan/run.
		if _, err := p.MCPProvider().CallToolWithWorkspace(ctx, "ws-1", "gcp_scan_project", json.RawMessage(`{"live":true,"project_id":"demo-prod-123"}`)); err == nil || !strings.Contains(strings.ToLower(err.Error()), "airgap") {
			t.Fatalf("expected airgap refusal on live gcp_scan_project, got %v", err)
		}
		if _, err := collector.Collect(ctx, extension.CollectorTarget{Options: map[string]string{"live": "true", "project_id": "demo-prod-123"}}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "airgap") {
			t.Fatalf("expected airgap refusal on live gcp-cspm collect, got %v", err)
		}
	})

	t.Run("azure_offline_and_airgap_fail_closed", func(t *testing.T) {
		snapPath := filepath.Join(realTempDir(t), "azure-snapshot.json")
		azureSnap := `{
  "subscription_id": "00000000-0000-0000-0000-000000000001",
  "collected_at": "2026-12-31T12:00:00Z",
  "rbac": {
    "role_assignments": [
      {"id": "/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Authorization/roleAssignments/ra1", "role_name": "Owner", "scope": "/subscriptions/00000000-0000-0000-0000-000000000001", "principal_id": "sp-1", "principal_type": "ServicePrincipal"}
    ]
  },
  "storage": {
    "accounts": [
      {"id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/stpub", "name": "stpub", "allow_blob_public_access": true, "supports_https_traffic_only": false, "minimum_tls_version": "TLS1_0", "public_network_access": "Enabled", "network_default_action": "Allow"}
    ]
  },
  "nsg": {
    "network_security_groups": [
      {"id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg1", "name": "nsg1", "security_rules": [
        {"name": "allow-rdp", "direction": "Inbound", "access": "Allow", "source_address_prefix": "Internet", "destination_port_range": "3389"}
      ]}
    ]
  },
  "keyvault": {
    "vaults": [
      {"id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv1", "name": "kv1", "enable_soft_delete": false, "enable_purge_protection": false, "enable_rbac_authorization": false, "public_network_access": "Enabled", "network_default_action": "Allow", "access_policies": [{"object_id": "obj1", "secret_permissions": ["all"]}]}
    ]
  },
  "aks_imds": {
    "clusters": [
      {"id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/aks1", "name": "aks1", "enable_rbac": false, "enable_private_cluster": false, "disable_local_accounts": false}
    ],
    "vms": [
      {"id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1", "name": "vm1", "identity_type": "SystemAssigned", "privileged_identity_scope": true, "imds_unrestricted": true}
    ]
  }
}`
		requireOK(t, os.WriteFile(snapPath, []byte(azureSnap), 0o600))

		collector, ok := registry.LookupCollector("azure-cspm")
		if !ok {
			t.Fatal("missing azure-cspm collector")
		}
		collected, err := collector.Collect(ctx, extension.CollectorTarget{
			TargetID: "00000000-0000-0000-0000-000000000001",
			Options:  map[string]string{"snapshot_file": snapPath},
		})
		requireOK(t, err)
		if collected.Report.Status != models.CollectorStatusComplete || !collected.Report.Authoritative {
			t.Fatalf("azure collector report not complete/authoritative: %+v", collected.Report)
		}
		if collected.Report.Observation == nil || models.ValidateObservation(*collected.Report.Observation) != nil {
			t.Fatalf("azure observation invalid: %+v", collected.Report.Observation)
		}
		var scan ScanRunResult
		requireOK(t, json.Unmarshal(collected.Payload, &scan))
		if scan.SchemaVersion != FindingSchemaVersion {
			t.Fatalf("unexpected Azure schema_version: %q", scan.SchemaVersion)
		}
		var azureRules []string
		for _, f := range scan.Findings {
			azureRules = append(azureRules, f.RuleID)
		}
		for _, wantRule := range []string{
			"AZURE-RBAC-001",
			"AZURE-STORAGE-001", "AZURE-STORAGE-002", "AZURE-STORAGE-003",
			"AZURE-NSG-001",
			"AZURE-KV-001", "AZURE-KV-002", "AZURE-KV-003",
			"AZURE-AKS-001", "AZURE-AKS-002", "AZURE-AKS-003",
			"AZURE-IMDS-001",
		} {
			if !slices.Contains(azureRules, wantRule) {
				t.Fatalf("missing expected Azure rule %s in %v", wantRule, azureRules)
			}
		}

		p := loaded["azure"]
		res, err := p.MCPProvider().CallToolWithWorkspace(ctx, "ws-1", "azure_scan_subscription", json.RawMessage(`{"snapshot_file":`+mustQuoteJSON(t, snapPath)+`}`))
		requireOK(t, err)
		if res == nil {
			t.Fatal("nil azure_scan_subscription result")
		}

		if _, err := p.MCPProvider().CallToolWithWorkspace(ctx, "ws-1", "azure_scan_subscription", json.RawMessage(`{"live":true,"subscription_id":"00000000-0000-0000-0000-000000000001"}`)); err == nil || !strings.Contains(strings.ToLower(err.Error()), "airgap") {
			t.Fatalf("expected airgap refusal on live azure_scan_subscription, got %v", err)
		}
		if _, err := collector.Collect(ctx, extension.CollectorTarget{Options: map[string]string{"live": "true", "subscription_id": "00000000-0000-0000-0000-000000000001"}}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "airgap") {
			t.Fatalf("expected airgap refusal on live azure-cspm collect, got %v", err)
		}
	})

	t.Run("iac_airgap_native_and_sarif_and_containment", func(t *testing.T) {
		iacDir := realTempDir(t)
		requireOK(t, os.WriteFile(filepath.Join(iacDir, "main.tf"), []byte(`resource "aws_s3_bucket" "pub" { acl = "public-read" }
resource "google_compute_firewall" "ssh" { source_ranges = ["0.0.0.0/0"] allow { protocol = "tcp" ports = ["22"] } }
resource "azurerm_key_vault" "kv" { purge_protection_enabled = false }
`), 0o600))
		requireOK(t, os.WriteFile(filepath.Join(iacDir, "pod.yaml"), []byte(`apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
spec:
  hostNetwork: true
  containers:
    - name: app
      securityContext:
        privileged: true
        runAsUser: 0
`), 0o600))

		collector, ok := registry.LookupCollector("iac-static")
		if !ok {
			t.Fatal("missing iac-static collector")
		}
		collected, err := collector.Collect(ctx, extension.CollectorTarget{
			HostRoot: iacDir,
			TargetID: "infra-repo",
		})
		requireOK(t, err)
		if collected.Report.Status != models.CollectorStatusComplete || !collected.Report.Authoritative {
			t.Fatalf("iac collector report not complete/authoritative: %+v", collected.Report)
		}
		if collected.Report.Observation == nil || models.ValidateObservation(*collected.Report.Observation) != nil {
			t.Fatalf("iac observation invalid: %+v", collected.Report.Observation)
		}
		var scan ScanRunResult
		requireOK(t, json.Unmarshal(collected.Payload, &scan))
		if scan.SchemaVersion != FindingSchemaVersion || len(scan.Findings) < 6 {
			t.Fatalf("expected >=6 IaC findings across TF+K8s, got %d", len(scan.Findings))
		}
		var rules []string
		for _, f := range scan.Findings {
			rules = append(rules, f.RuleID)
			if f.Evidence["file_line"] == nil || f.Evidence["file_line"] == "" {
				t.Fatalf("IaC finding missing file_line provenance: %+v", f)
			}
		}
		for _, wantRule := range []string{"IAC-TF-AWS-001", "IAC-TF-GCP-002", "IAC-TF-AZURE-003", "IAC-K8S-001", "IAC-K8S-002", "IAC-K8S-003"} {
			if !slices.Contains(rules, wantRule) {
				t.Fatalf("missing expected rule %s in %v", wantRule, rules)
			}
		}

		p := loaded["iac"]
		mcpArgs, err := json.Marshal(map[string]any{"path": ".", "root": iacDir})
		requireOK(t, err)
		res, err := p.MCPProvider().CallToolWithWorkspace(ctx, "ws-1", "iac_scan_path", mcpArgs)
		requireOK(t, err)
		if res == nil {
			t.Fatal("nil iac_scan_path result")
		}

		// Path traversal outside root must be rejected.
		escapeArgs, err := json.Marshal(map[string]any{"path": "../escape", "root": iacDir})
		requireOK(t, err)
		if _, err := p.MCPProvider().CallToolWithWorkspace(ctx, "ws-1", "iac_scan_path", escapeArgs); err == nil {
			t.Fatal("expected iac_scan_path to reject path traversal")
		}

		// CLI SARIF 2.1.0 output via signed CLI command proxy.
		cmd, ok := registry.LookupCommand("iac")
		if !ok {
			t.Fatal("missing iac CLI command")
		}
		var stdout, stderr bytes.Buffer
		rc := cmd.Run(ctx, []string{"--path", iacDir, "--format", "sarif"}, extension.IOStreams{Out: &stdout, ErrOut: &stderr})
		if rc != 0 {
			t.Fatalf("iac CLI sarif exit=%d stderr=%s", rc, stderr.String())
		}
		var sarifDoc struct {
			Schema  string `json:"$schema"`
			Version string `json:"version"`
			Runs    []struct {
				Results []any `json:"results"`
			} `json:"runs"`
		}
		requireOK(t, json.Unmarshal(stdout.Bytes(), &sarifDoc))
		if sarifDoc.Version != "2.1.0" || len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) < 6 {
			t.Fatalf("unexpected SARIF output: %+v", sarifDoc)
		}
	})
}

func mustQuoteJSON(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	requireOK(t, err)
	return string(b)
}
