package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/pluginhost"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"gopkg.in/yaml.v3"
)

const pluginTestWazuhExport = `[
  {"id":"000","name":"manager","ip":"10.0.0.1","status":"active","os":{"name":"Ubuntu","platform":"ubuntu","arch":"amd64"}},
  {"id":"001","name":"web-1","ip":"10.0.0.10","status":"active","groups":["web","prod"],"os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04","arch":"amd64"}},
  {"id":"002","name":"win-1","ip":"10.0.0.20","status":"active","os":{"name":"Windows","platform":"windows","arch":"amd64"}}
]`

const pluginTestAWSFixture = `{
  "account_id":"123456789012",
  "region":"us-east-1",
  "collected_at":"2026-01-15T00:00:00Z",
  "iam":{
    "account_summary":{"account_id":"123456789012","root_access_keys_present":true,"root_mfa_enabled":false},
    "users":[
      {"user_name":"alice","arn":"arn:aws:iam::123456789012:user/alice","console_login":true,"mfa_enabled":false,"access_keys":[{"access_key_id":"AKIAALICE","status":"Active","created_at":"2025-12-01T00:00:00Z"}]},
      {"user_name":"bob","arn":"arn:aws:iam::123456789012:user/bob","console_login":false,"mfa_enabled":true,"access_keys":[{"access_key_id":"AKIABOB","status":"Active","created_at":"2025-09-01T00:00:00Z"}]},
      {"user_name":"carol","arn":"arn:aws:iam::123456789012:user/carol","console_login":true,"mfa_enabled":true,"access_keys":[{"access_key_id":"AKIACAROL","status":"Active","created_at":"2025-12-20T00:00:00Z"}]},
      {"user_name":"dave","mfa_enabled":false,"access_keys":[{"access_key_id":"AKIADAVID","status":"Inactive","created_at":"2024-01-01T00:00:00Z"}]}
    ],
    "policies":[
      {"policy_name":"admin-star","arn":"arn:aws:iam::123456789012:policy/admin-star","statements":[{"effect":"Allow","action":["*"],"resource":["*"]}]},
      {"policy_name":"scoped","arn":"arn:aws:iam::123456789012:policy/scoped","statements":[{"effect":"Allow","action":["s3:GetObject"],"resource":["*"]}]}
    ]
  },
  "s3":{"buckets":[
    {"name":"public-bucket","public_access_block":{"block_public_acls":true},"public_acl":true},
    {"name":"kms-bucket","public_access_block":{"block_public_acls":true,"ignore_public_acls":true,"block_public_policy":true,"restrict_public_buckets":true},"public_acl":true,"public_policy":true,"encryption":{"algorithm":"aws:kms","kms_key_id":"key-1"},"https_only":true,"access_logging":true},
    {"name":"no-log-bucket","public_access_block":{"block_public_acls":true,"ignore_public_acls":true,"block_public_policy":true,"restrict_public_buckets":true},"server_side_encryption":"AES256","https_only":true,"access_logging":false}
  ]},
  "ec2_sg":{"security_groups":[
    {"group_id":"sg-open","group_name":"open","ingress":[{"protocol":"tcp","from_port":0,"to_port":65535,"ip_ranges":["0.0.0.0/0"]}]},
    {"group_id":"sg-ipv6","group_name":"ipv6","ingress":[{"protocol":"tcp","from_port":6379,"to_port":6379,"ipv6_ranges":["::/0"]}]},
    {"group_id":"sg-default","group_name":"default","is_default":true,"ingress":[{"protocol":"tcp","from_port":80,"to_port":80,"ip_ranges":["0.0.0.0/0"]}],"egress":[{"protocol":"-1","ip_ranges":["0.0.0.0/0"]}]},
    {"group_id":"sg-clean","group_name":"clean","ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"ip_ranges":["10.0.0.0/8"]}]}
  ]},
  "kms":{"keys":[
    {"key_id":"key-customer-no-rotate","arn":"arn:aws:kms:us-east-1:123456789012:key/key-customer-no-rotate","key_manager":"CUSTOMER","key_spec":"SYMMETRIC_DEFAULT","rotation_enabled":false},
    {"key_id":"key-wildcard-policy","arn":"arn:aws:kms:us-east-1:123456789012:key/key-wildcard-policy","key_manager":"CUSTOMER","key_spec":"SYMMETRIC_DEFAULT","rotation_enabled":true,"policy":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}]}},
    {"key_id":"key-aws-managed","arn":"arn:aws:kms:us-east-1:123456789012:key/key-aws-managed","key_manager":"AWS","key_spec":"SYMMETRIC_DEFAULT","rotation_enabled":false,"rotation_period_in_days":0,"policy":{"Statement":[{"Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}]}},
    {"key_id":"key-conditional","arn":"arn:aws:kms:us-east-1:123456789012:key/key-conditional","key_manager":"CUSTOMER","key_spec":"SYMMETRIC_DEFAULT","rotation_enabled":true,"policy":{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:Decrypt","Resource":"*","Condition":{"StringEquals":{"aws:SourceAccount":"123456789012"}}}]}},
    {"key_id":"key-asymmetric","arn":"arn:aws:kms:us-east-1:123456789012:key/key-asymmetric","key_manager":"CUSTOMER","key_spec":"RSA_2048","key_usage":"SIGN_VERIFY","rotation_enabled":false,"rotation_period_in_days":0}
  ]},
  "imds_eks":{
    "instances":[
      {"instance_id":"i-optional","http_tokens":"optional"},
      {"instance_id":"i-required","http_tokens":"required"},
      {"instance_id":"i-missing"}
    ],
    "eks_clusters":[
      {"name":"prod-public","arn":"arn:aws:eks:us-east-1:123456789012:cluster/prod-public","endpoint_public_access":true,"public_access_cidrs":["0.0.0.0/0"],"endpoint_private_access":false,"encryption_enabled":false,"audit_logging_enabled":false},
      {"name":"secure","arn":"arn:aws:eks:us-east-1:123456789012:cluster/secure","endpoint_public_access":true,"public_access_cidrs":["10.0.0.0/8"],"endpoint_private_access":true,"encryption_enabled":true,"enabled_cluster_log_types":["api","audit"]},
      {"name":"partial-logs","arn":"arn:aws:eks:us-east-1:123456789012:cluster/partial-logs","endpoint_public_access":false,"endpoint_private_access":true,"encryption_config":[{"key_arn":"arn:aws:kms:us-east-1:123456789012:key/key-1"}],"enabled_cluster_log_types":["api","authenticator"]}
    ]
  }
}`

func clearPluginTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("VULNFROG_PLUGIN_DIR", "")
	t.Setenv("VULNFROG_PLUGIN_PUBKEY", "")
	t.Setenv("VULNFROG_AIRGAP_MODE", "")
	t.Setenv("XDG_DATA_HOME", t.TempDir())
}

func runPluginTestCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runBinary("vulnfrog", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writePluginTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func pluginTestKeypair(t *testing.T, dir string) (privPath, pubPath, keyID string) {
	t.Helper()
	privPEM, pubPEM, id, err := keymaterial.GenerateP256KeyPair("plugin")
	if err != nil {
		t.Fatalf("generate plugin keypair: %v", err)
	}
	privPath = filepath.Join(dir, "plugin.key")
	pubPath = filepath.Join(dir, "plugin.pub.pem")
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return privPath, pubPath, id
}

func stagePluginFixture(t *testing.T, pluginName string, mutate func(*pluginhost.Manifest)) (string, string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	srcDir := filepath.Join(filepath.Clean(filepath.Join(wd, "..", "..")), "plugins", pluginName)
	raw, err := os.ReadFile(filepath.Join(srcDir, "plugin.yaml"))
	if err != nil {
		t.Fatalf("read %s manifest: %v", pluginName, err)
	}
	var manifest pluginhost.Manifest
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse %s manifest: %v", pluginName, err)
	}
	platform := pluginhost.CurrentPlatform()
	artifact, ok := manifest.Artifacts[platform]
	if !ok {
		t.Skipf("plugin %s does not support test platform %s", pluginName, platform)
	}
	if mutate != nil {
		mutate(&manifest)
	}
	stage := t.TempDir()
	binPath := filepath.Join(stage, artifact.Bin)
	build := exec.Command("go", "build", "-trimpath", "-o", binPath, ".")
	build.Dir = srcDir
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build plugin %s: %v\n%s", pluginName, err, out)
	}
	if err := os.Chmod(binPath, 0o755); err != nil {
		t.Fatalf("chmod plugin binary: %v", err)
	}
	artifact.SHA256 = ""
	manifest.Artifacts = map[string]pluginhost.PlatformArtifact{platform: artifact}
	manifestData, err := yaml.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal staged manifest: %v", err)
	}
	if _, err := pluginhost.ParseManifest(manifestData); err != nil {
		t.Fatalf("validate staged %s manifest: %v", pluginName, err)
	}
	manifestPath := filepath.Join(stage, pluginhost.ManifestFileName)
	if err := os.WriteFile(manifestPath, manifestData, 0o644); err != nil {
		t.Fatalf("write staged manifest: %v", err)
	}
	return stage, manifestPath
}

func decodePluginJSON(t *testing.T, raw string, dst any) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		t.Fatalf("decode JSON output: %v\n%s", err, raw)
	}
}

func assertWazuhPlanJSON(t *testing.T, raw string) {
	t.Helper()
	var plan struct {
		Coverage struct {
			TotalAgents        int `json:"total_agents"`
			SupportedLinux     int `json:"supported_linux"`
			LinuxReady         int `json:"linux_ready"`
			SkippedManager     int `json:"skipped_manager"`
			UnsupportedWindows int `json:"unsupported_windows"`
		} `json:"coverage"`
		Parity         []json.RawMessage `json:"parity"`
		SupportedHosts []struct {
			Hostname string `json:"hostname"`
		} `json:"supported_hosts"`
		UnsupportedHosts []json.RawMessage `json:"unsupported_hosts"`
	}
	decodePluginJSON(t, raw, &plan)
	if plan.Coverage.TotalAgents != 3 || plan.Coverage.SkippedManager != 1 || plan.Coverage.SupportedLinux != 1 ||
		plan.Coverage.LinuxReady != 1 || plan.Coverage.UnsupportedWindows != 1 {
		t.Fatalf("unexpected Wazuh coverage: %+v", plan.Coverage)
	}
	if len(plan.Parity) != 10 || len(plan.SupportedHosts) != 1 || len(plan.UnsupportedHosts) != 1 || plan.SupportedHosts[0].Hostname != "web-1" {
		t.Fatalf("unexpected Wazuh plan shapes: parity=%d supported=%+v unsupported=%d", len(plan.Parity), plan.SupportedHosts, len(plan.UnsupportedHosts))
	}
}

func TestPluginMigrateWazuhLifecycle(t *testing.T) {
	clearPluginTestEnv(t)
	dir := t.TempDir()
	privPath, pubPath, keyID := pluginTestKeypair(t, dir)
	stage, _ := stagePluginFixture(t, "migrate-wazuh", nil)
	bundle := filepath.Join(dir, "migrate-wazuh.tar.gz")
	pluginDir := filepath.Join(dir, "plugins")
	exportPath := filepath.Join(dir, "agents.json")
	writePluginTestFile(t, exportPath, pluginTestWazuhExport)

	code, out, errOut := runPluginTestCLI(t, "plugin", "pack", stage, "--sign-key", privPath, "-o", bundle, "--json")
	if code != 0 {
		t.Fatalf("pack code=%d stderr=%q", code, errOut)
	}
	var pack struct {
		Name         string            `json:"name"`
		Version      string            `json:"version"`
		OutputPath   string            `json:"output_path"`
		BundleSHA256 string            `json:"bundle_sha256"`
		SignerKeyID  string            `json:"signer_key_id"`
		Artifacts    map[string]string `json:"artifacts"`
	}
	decodePluginJSON(t, out, &pack)
	bundleBytes, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	bundleSum := sha256.Sum256(bundleBytes)
	if pack.Name != "migrate-wazuh" || pack.Version != "v0.1.0" || pack.SignerKeyID != keyID ||
		pack.BundleSHA256 != hex.EncodeToString(bundleSum[:]) || len(pack.Artifacts) != 1 {
		t.Fatalf("unexpected pack result: %+v", pack)
	}

	code, out, errOut = runPluginTestCLI(t, "plugin", "install", "--offline", bundle, "--pubkey", pubPath, "--plugin-dir", pluginDir, "--json")
	if code != 0 {
		t.Fatalf("install code=%d stderr=%q", code, errOut)
	}
	var installed struct {
		PluginDir   string `json:"plugin_dir"`
		Name        string `json:"name"`
		Version     string `json:"version"`
		Platform    string `json:"platform"`
		SHA256      string `json:"sha256"`
		SignerKeyID string `json:"signer_key_id"`
	}
	decodePluginJSON(t, out, &installed)
	if installed.Name != "migrate-wazuh" || installed.Version != "v0.1.0" || installed.Platform != pluginhost.CurrentPlatform() ||
		installed.SignerKeyID != keyID || installed.SHA256 != pack.Artifacts[pluginhost.CurrentPlatform()] ||
		installed.PluginDir != pluginDir {
		t.Fatalf("unexpected install result: %+v", installed)
	}

	code, out, errOut = runPluginTestCLI(t, "plugin", "list", "--plugin-dir", pluginDir, "--json")
	if code != 0 {
		t.Fatalf("list code=%d stderr=%q", code, errOut)
	}
	var listed struct {
		PluginDir string `json:"plugin_dir"`
		Plugins   []struct {
			Name        string `json:"name"`
			Version     string `json:"version"`
			Platform    string `json:"platform"`
			SignerKeyID string `json:"signer_key_id"`
			SHA256      string `json:"sha256"`
			InstalledAt string `json:"installed_at"`
		} `json:"plugins"`
	}
	decodePluginJSON(t, out, &listed)
	if listed.PluginDir != pluginDir || len(listed.Plugins) != 1 {
		t.Fatalf("unexpected list result: %+v", listed)
	}
	got := listed.Plugins[0]
	if got.Name != "migrate-wazuh" || got.Version != "v0.1.0" || got.Platform != pluginhost.CurrentPlatform() ||
		got.SignerKeyID != keyID || got.SHA256 != installed.SHA256 || got.InstalledAt == "" {
		t.Fatalf("unexpected listed plugin: %+v", got)
	}

	code, out, errOut = runPluginTestCLI(t, "plugin", "verify", "--pubkey", pubPath, "--plugin-dir", pluginDir, "--json")
	if code != 0 {
		t.Fatalf("verify code=%d stderr=%q", code, errOut)
	}
	var verified struct {
		PluginDir string `json:"plugin_dir"`
		Status    string `json:"status"`
		Verified  int    `json:"verified"`
		Plugins   []struct {
			Name        string `json:"name"`
			Version     string `json:"version"`
			SignerKeyID string `json:"signer_key_id"`
		} `json:"plugins"`
	}
	decodePluginJSON(t, out, &verified)
	if verified.Status != "verified" || verified.Verified != 1 || len(verified.Plugins) != 1 ||
		verified.Plugins[0].Name != "migrate-wazuh" || verified.Plugins[0].SignerKeyID != keyID {
		t.Fatalf("unexpected verify result: %+v", verified)
	}

	code, out, errOut = runPluginTestCLI(t, "plugin", "run", "migrate-wazuh", "--pubkey", pubPath, "--plugin-dir", pluginDir, "--", "--export-file", exportPath, "--json")
	if code != 0 {
		t.Fatalf("plugin run code=%d stderr=%q", code, errOut)
	}
	assertWazuhPlanJSON(t, out)

	t.Setenv("VULNFROG_PLUGIN_DIR", pluginDir)
	code, _, errOut = runPluginTestCLI(t, "migrate-wazuh", "--export-file", exportPath, "--json")
	if code == 0 || !strings.Contains(errOut, "VULNFROG_PLUGIN_PUBKEY") {
		t.Fatalf("direct dispatch without pubkey code=%d stderr=%q", code, errOut)
	}

	t.Setenv("VULNFROG_PLUGIN_PUBKEY", pubPath)
	code, out, errOut = runPluginTestCLI(t, "migrate-wazuh", "--export-file", exportPath, "--json")
	if code != 0 {
		t.Fatalf("direct dispatch code=%d stderr=%q", code, errOut)
	}
	assertWazuhPlanJSON(t, out)

	code, out, errOut = runPluginTestCLI(t, "plugin", "remove", "migrate-wazuh", "--plugin-dir", pluginDir, "--json")
	if code != 0 {
		t.Fatalf("remove code=%d stderr=%q", code, errOut)
	}
	var removed struct {
		PluginDir string `json:"plugin_dir"`
		Removed   string `json:"removed"`
	}
	decodePluginJSON(t, out, &removed)
	if removed.Removed != "migrate-wazuh" || removed.PluginDir != pluginDir {
		t.Fatalf("unexpected remove result: %+v", removed)
	}
	code, out, errOut = runPluginTestCLI(t, "plugin", "list", "--plugin-dir", pluginDir, "--json")
	if code != 0 {
		t.Fatalf("list after remove code=%d stderr=%q", code, errOut)
	}
	var empty struct {
		Plugins []json.RawMessage `json:"plugins"`
	}
	decodePluginJSON(t, out, &empty)
	if len(empty.Plugins) != 0 {
		t.Fatalf("plugins remain after remove: %s", out)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "migrate-wazuh")); !os.IsNotExist(err) {
		t.Fatalf("plugin directory still exists after remove: %v", err)
	}
}

func TestPluginCloudAWSCSPMLifecycle(t *testing.T) {
	clearPluginTestEnv(t)
	dir := t.TempDir()
	privPath, pubPath, keyID := pluginTestKeypair(t, dir)
	_, manifestPath := stagePluginFixture(t, "cloud-aws", nil)
	bundle := filepath.Join(dir, "aws.tar.gz")
	pluginDir := filepath.Join(dir, "plugins")
	fixturePath := filepath.Join(dir, "snapshot.json")
	writePluginTestFile(t, fixturePath, pluginTestAWSFixture)

	code, out, errOut := runPluginTestCLI(t, "plugin", "pack", manifestPath, "--sign-key", privPath, "--out", bundle, "--json")
	if code != 0 {
		t.Fatalf("pack code=%d stderr=%q", code, errOut)
	}
	var pack struct {
		Name        string `json:"name"`
		Version     string `json:"version"`
		SignerKeyID string `json:"signer_key_id"`
	}
	decodePluginJSON(t, out, &pack)
	if pack.Name != "aws" || pack.Version != "v0.1.0" || pack.SignerKeyID != keyID {
		t.Fatalf("unexpected pack result: %+v", pack)
	}
	code, out, errOut = runPluginTestCLI(t, "plugin", "install", "--offline", bundle, "--pubkey", pubPath, "--plugin-dir", pluginDir, "--airgap", "--json")
	if code != 0 {
		t.Fatalf("install code=%d stderr=%q", code, errOut)
	}
	var installed struct {
		Name        string `json:"name"`
		SignerKeyID string `json:"signer_key_id"`
	}
	decodePluginJSON(t, out, &installed)
	if installed.Name != "aws" || installed.SignerKeyID != keyID {
		t.Fatalf("unexpected install result: %+v", installed)
	}

	code, out, errOut = runPluginTestCLI(t, "plugin", "run", "aws", "--pubkey", pubPath, "--plugin-dir", pluginDir, "--", "--snapshot", fixturePath, "--json")
	if code != 0 {
		t.Fatalf("plugin run aws code=%d stderr=%q", code, errOut)
	}
	var result struct {
		SchemaVersion string `json:"schema_version"`
		Schema        string `json:"schema"`
		Scanner       string `json:"scanner"`
		Findings      []struct {
			ID          string   `json:"id"`
			Fingerprint string   `json:"fingerprint"`
			RuleID      string   `json:"rule_id"`
			Severity    string   `json:"severity"`
			Category    string   `json:"category"`
			Status      string   `json:"status"`
			Collector   string   `json:"collector"`
			Resource    string   `json:"resource"`
			Controls    []string `json:"controls"`
		} `json:"findings"`
		CollectorReport struct {
			Status        string `json:"status"`
			Authoritative bool   `json:"authoritative"`
		} `json:"collector_report"`
		Summary struct {
			AccountID      string         `json:"account_id"`
			Status         string         `json:"status"`
			FindingCount   int            `json:"finding_count"`
			BySeverity     map[string]int `json:"by_severity"`
			ByCheck        map[string]int `json:"by_check"`
			UnknownDomains []string       `json:"unknown_domains"`
			Authoritative  bool           `json:"authoritative"`
			Complete       bool           `json:"complete"`
		} `json:"summary"`
	}
	decodePluginJSON(t, out, &result)
	if result.SchemaVersion != "vulnfrog.finding.v1" || result.Schema != "vulnfrog.scan.v1" || result.Scanner != "aws-cspm" {
		t.Fatalf("unexpected AWS result header: schema_version=%q schema=%q scanner=%q", result.SchemaVersion, result.Schema, result.Scanner)
	}
	if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative ||
		!result.Summary.Authoritative || !result.Summary.Complete || result.Summary.Status != "complete" ||
		result.Summary.AccountID != "123456789012" || len(result.Summary.UnknownDomains) != 0 || len(result.Findings) != 18 || result.Summary.FindingCount != 18 {
		t.Fatalf("unexpected AWS completeness/findings: report=%+v summary=%+v findings=%d", result.CollectorReport, result.Summary, len(result.Findings))
	}
	wantRuleCounts := map[string]int{
		"AWS-IAM-001": 1, "AWS-IAM-002": 2, "AWS-IAM-003": 1,
		"AWS-S3-001": 1, "AWS-S3-002": 1, "AWS-S3-003": 2,
		"AWS-EC2-001": 2, "AWS-EC2-002": 1,
		"AWS-KMS-001": 1, "AWS-KMS-002": 1,
		"AWS-IMDS-001": 2, "AWS-EKS-001": 1, "AWS-EKS-002": 2,
	}
	gotRules := map[string]int{}
	seenFP := map[string]bool{}
	for _, f := range result.Findings {
		gotRules[f.RuleID]++
		if f.Status != "open" || f.Category != "compliance" || f.Collector != "aws-cspm" || len(f.Fingerprint) != 24 || seenFP[f.Fingerprint] {
			t.Fatalf("unexpected canonical finding: %+v", f)
		}
		if len(f.Controls) == 0 || !strings.HasPrefix(f.ID, "aws-") {
			t.Fatalf("finding missing controls or canonical id: %+v", f)
		}
		seenFP[f.Fingerprint] = true
	}
	if !reflect.DeepEqual(gotRules, wantRuleCounts) {
		t.Fatalf("rule counts = %v, want %v", gotRules, wantRuleCounts)
	}
	if result.Summary.BySeverity["critical"] != 6 || result.Summary.BySeverity["high"] != 9 || result.Summary.BySeverity["medium"] != 3 {
		t.Fatalf("severity summary = %v", result.Summary.BySeverity)
	}
	if result.Summary.ByCheck["aws-iam"] != 4 || result.Summary.ByCheck["aws-s3"] != 4 ||
		result.Summary.ByCheck["aws-ec2-sg"] != 3 || result.Summary.ByCheck["aws-kms"] != 2 || result.Summary.ByCheck["aws-imds-eks"] != 5 {
		t.Fatalf("check summary = %v", result.Summary.ByCheck)
	}
}

func TestPluginSecurityFailClosed(t *testing.T) {
	clearPluginTestEnv(t)
	dir := t.TempDir()
	privPath, pubPath, _ := pluginTestKeypair(t, dir)
	stage, _ := stagePluginFixture(t, "migrate-wazuh", nil)
	exportPath := filepath.Join(dir, "agents.json")
	writePluginTestFile(t, exportPath, pluginTestWazuhExport)

	unsignedBundle := filepath.Join(dir, "unsigned.tar.gz")
	code, _, errOut := runPluginTestCLI(t, "plugin", "pack", stage, "-o", unsignedBundle)
	if code == 0 || !strings.Contains(errOut, "--sign-key") {
		t.Fatalf("unsigned pack without opt-in code=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "pack", stage, "--allow-unsigned-dev", "-o", unsignedBundle)
	if code != 0 {
		t.Fatalf("unsigned dev pack code=%d stderr=%q", code, errOut)
	}
	unsignedDir := filepath.Join(dir, "unsigned-plugins")
	code, _, errOut = runPluginTestCLI(t, "plugin", "install", "--offline", unsignedBundle, "--plugin-dir", unsignedDir)
	if code == 0 || !strings.Contains(errOut, "--pubkey") {
		t.Fatalf("unsigned install without opt-in code=%d stderr=%q", code, errOut)
	}
	code, out, errOut := runPluginTestCLI(t, "plugin", "install", "--offline", unsignedBundle, "--allow-unsigned-dev", "--plugin-dir", unsignedDir, "--json")
	if code != 0 {
		t.Fatalf("unsigned dev install code=%d stderr=%q", code, errOut)
	}
	var unsignedInstalled struct {
		SignerKeyID string `json:"signer_key_id"`
		UnsignedDev bool   `json:"unsigned_dev"`
	}
	decodePluginJSON(t, out, &unsignedInstalled)
	if !unsignedInstalled.UnsignedDev || unsignedInstalled.SignerKeyID != "unsigned-dev" {
		t.Fatalf("unsigned install metadata = %+v", unsignedInstalled)
	}
	code, _, _ = runPluginTestCLI(t, "plugin", "verify", "--plugin-dir", unsignedDir, "--json")
	if code != 1 {
		t.Fatalf("unsigned verify without opt-in code=%d, want 1", code)
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "verify", "--plugin-dir", unsignedDir, "--allow-unsigned-dev", "--json")
	if code != 0 {
		t.Fatalf("unsigned verify with opt-in code=%d stderr=%q", code, errOut)
	}
	code, _, _ = runPluginTestCLI(t, "plugin", "verify", "--plugin-dir", unsignedDir, "--pubkey", pubPath, "--allow-unsigned-dev", "--json")
	if code != 1 {
		t.Fatalf("unsigned verify with pubkey code=%d, want 1", code)
	}
	code, _, _ = runPluginTestCLI(t, "plugin", "run", "migrate-wazuh", "--plugin-dir", unsignedDir, "--", "--export-file", exportPath, "--json")
	if code == 0 {
		t.Fatal("unsigned plugin run without opt-in must fail")
	}

	signedBundle := filepath.Join(dir, "signed.tar.gz")
	code, _, errOut = runPluginTestCLI(t, "plugin", "pack", stage, "--sign-key", privPath, "-o", signedBundle)
	if code != 0 {
		t.Fatalf("signed pack code=%d stderr=%q", code, errOut)
	}
	signedDir := filepath.Join(dir, "signed-plugins")
	code, _, _ = runPluginTestCLI(t, "plugin", "install", "--offline", signedBundle, "--plugin-dir", signedDir)
	if code == 0 {
		t.Fatal("signed install without pubkey must fail")
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "install", "--offline", signedBundle, "--pubkey", pubPath, "--plugin-dir", signedDir)
	if code != 0 {
		t.Fatalf("signed install code=%d stderr=%q", code, errOut)
	}

	for _, airgap := range []bool{false, true} {
		args := []string{"plugin", "install", "--offline", "https://example.com/plugin.tar.gz", "--pubkey", pubPath, "--plugin-dir", signedDir}
		if airgap {
			args = append(args, "--airgap")
		}
		code, _, errOut = runPluginTestCLI(t, args...)
		if code == 0 || !strings.Contains(strings.ToLower(errOut), "offline") || !strings.Contains(strings.ToLower(errOut), "airgap") {
			t.Fatalf("online URL install airgap=%v code=%d stderr=%q", airgap, code, errOut)
		}
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "install", "--offline", "--pubkey", pubPath, "--plugin-dir", signedDir, "https://example.com/plugin.tar.gz")
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "offline") {
		t.Fatalf("positional online URL code=%d stderr=%q", code, errOut)
	}

	lock, err := pluginhost.LoadLockfile(filepath.Join(signedDir, pluginhost.LockfileName))
	if err != nil {
		t.Fatalf("load lockfile: %v", err)
	}
	binPath := lock.Plugins["migrate-wazuh"].BinPath
	f, err := os.OpenFile(binPath, os.O_WRONLY|os.O_APPEND, 0o755)
	if err != nil {
		t.Fatalf("open installed binary for tamper: %v", err)
	}
	if _, err := f.Write([]byte("tampered")); err != nil {
		_ = f.Close()
		t.Fatalf("tamper binary: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close tampered binary: %v", err)
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "verify", "--pubkey", pubPath, "--plugin-dir", signedDir, "--json")
	if code != 1 || !strings.Contains(strings.ToLower(errOut), "checksum") {
		t.Fatalf("tampered verify code=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "run", "migrate-wazuh", "--pubkey", pubPath, "--plugin-dir", signedDir, "--", "--export-file", exportPath, "--json")
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "checksum") {
		t.Fatalf("tampered run code=%d stderr=%q", code, errOut)
	}
}

func TestPluginShadowingAndUnknownCommand(t *testing.T) {
	clearPluginTestEnv(t)
	dir := t.TempDir()
	privPath, pubPath, _ := pluginTestKeypair(t, dir)
	stage, _ := stagePluginFixture(t, "migrate-wazuh", func(m *pluginhost.Manifest) {
		m.Capabilities.CLICommands = append(m.Capabilities.CLICommands,
			pluginhost.CLICommandSpec{Name: "version"},
			pluginhost.CLICommandSpec{Name: "help"},
		)
	})
	bundle := filepath.Join(dir, "shadow.tar.gz")
	pluginDir := filepath.Join(dir, "plugins")
	code, _, errOut := runPluginTestCLI(t, "plugin", "pack", stage, "--sign-key", privPath, "-o", bundle)
	if code != 0 {
		t.Fatalf("pack shadow fixture code=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "install", "--offline", bundle, "--pubkey", pubPath, "--plugin-dir", pluginDir)
	if code != 0 {
		t.Fatalf("install shadow fixture code=%d stderr=%q", code, errOut)
	}
	t.Setenv("VULNFROG_PLUGIN_DIR", pluginDir)
	t.Setenv("VULNFROG_PLUGIN_PUBKEY", pubPath)

	code, out, errOut := runPluginTestCLI(t, "version", "--json")
	var builtInVersion struct {
		Version string `json:"version"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &builtInVersion) != nil || builtInVersion.Version != version.Version || strings.Contains(out, "migrate-wazuh") {
		t.Fatalf("built-in version shadowed or broken code=%d out=%q stderr=%q", code, out, errOut)
	}
	code, out, errOut = runPluginTestCLI(t, "help")
	if code != 0 || !strings.Contains(out, "vulnfrog - command line client") || strings.Contains(out, "migrate-wazuh") {
		t.Fatalf("built-in help shadowed or broken code=%d out=%q stderr=%q", code, out, errOut)
	}

	code, out, errOut = runPluginTestCLI(t, "definitely-not-a-command", "arg")
	wantErr := "vulnfrog: unknown command \"definitely-not-a-command\"\nrun 'vulnfrog help' for usage\n"
	if code != 2 || out != "" || errOut != wantErr {
		t.Fatalf("unknown command contract code=%d out=%q stderr=%q, want stderr=%q", code, out, errOut, wantErr)
	}

	t.Setenv("VULNFROG_PLUGIN_DIR", t.TempDir())
	t.Setenv("VULNFROG_PLUGIN_PUBKEY", "")
	code, out, errOut = runPluginTestCLI(t, "still-not-a-command")
	if code != 2 || out != "" || errOut != "vulnfrog: unknown command \"still-not-a-command\"\nrun 'vulnfrog help' for usage\n" {
		t.Fatalf("unknown command without plugins code=%d out=%q stderr=%q", code, out, errOut)
	}
}

func TestPluginHubConfigValidation(t *testing.T) {
	t.Setenv("VULNFROG_AIRGAP_MODE", "")
	writeCfg := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "server.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		return path
	}
	digest := strings.Repeat("a", 64)
	allowBlock := "    allow:\n      - name: aws\n        version: v0.1.0\n        sha256: " + digest + "\n        perm: compliance:read\n        allowed_env:\n          - AWS_REGION\n"
	for _, dir := range []string{"/tmp/vulnfrog/plugins", "/var/lib/vulnfrog/plugins"} {
		body := "server:\n  plugins:\n    dir: " + dir + "\n    pubkey_file: /etc/vulnfrog/plugins.pub.pem\n" + allowBlock
		if _, err := config.LoadHubConfig(writeCfg(t, body)); err == nil || !strings.Contains(strings.ToLower(err.Error()), "untrusted") {
			t.Fatalf("unsafe plugin dir %q err=%v", dir, err)
		}
	}
	unsignedBody := "server:\n  plugins:\n    dir: /usr/libexec/vulnfrog/plugins\n    pubkey_file: /etc/vulnfrog/plugins.pub.pem\n    allow_unsigned_dev: true\n"
	if _, err := config.LoadHubConfig(writeCfg(t, unsignedBody)); err == nil || !strings.Contains(err.Error(), "allow_unsigned_dev") {
		t.Fatalf("allow_unsigned_dev err=%v", err)
	}
	missingPubBody := "server:\n  plugins:\n    dir: /usr/libexec/vulnfrog/plugins\n" + allowBlock
	if _, err := config.LoadHubConfig(writeCfg(t, missingPubBody)); err == nil || !strings.Contains(err.Error(), "pubkey_file") {
		t.Fatalf("missing pubkey_file err=%v", err)
	}
	forbiddenEnvBody := "server:\n  plugins:\n    dir: /usr/libexec/vulnfrog/plugins\n    pubkey_file: /etc/vulnfrog/plugins.pub.pem\n    allow:\n      - name: aws\n        sha256: " + digest + "\n        allowed_env:\n          - VULNFROG_API_KEY\n"
	if _, err := config.LoadHubConfig(writeCfg(t, forbiddenEnvBody)); err == nil || !strings.Contains(err.Error(), "forbidden env var") {
		t.Fatalf("forbidden env var err=%v", err)
	}
	validBody := "server:\n  plugins:\n    dir: /usr/libexec/vulnfrog/plugins\n    pubkey_file: /etc/vulnfrog/plugins.pub.pem\n    default_timeout: 15s\n" + allowBlock
	cfg, err := config.LoadHubConfig(writeCfg(t, validBody))
	if err != nil {
		t.Fatalf("valid hub plugin config rejected: %v", err)
	}
	if cfg.Plugins.Dir != "/usr/libexec/vulnfrog/plugins" || cfg.Plugins.PubKeyFile != "/etc/vulnfrog/plugins.pub.pem" ||
		len(cfg.Plugins.Allow) != 1 || cfg.Plugins.Allow[0].Name != "aws" || cfg.Plugins.Allow[0].SHA256 != digest {
		t.Fatalf("unexpected valid hub plugin config: %+v", cfg.Plugins)
	}
	badVersionBody := "server:\n  plugins:\n    dir: /usr/libexec/vulnfrog/plugins\n    pubkey_file: /etc/vulnfrog/plugins.pub.pem\n    allow:\n      - name: aws\n        version: not-semver\n        sha256: " + digest + "\n"
	if _, err := config.LoadHubConfig(writeCfg(t, badVersionBody)); err == nil || !strings.Contains(err.Error(), "semver") {
		t.Fatalf("invalid plugin version err=%v", err)
	}
	trimPermsBody := "server:\n  plugins:\n    dir: /usr/libexec/vulnfrog/plugins\n    pubkey_file: /etc/vulnfrog/plugins.pub.pem\n    allow:\n      - name: aws\n        version: v0.1.0\n        sha256: " + digest + "\n        any_perms:\n          - \" compliance:read \"\n        all_perms:\n          - \" findings:read \"\n"
	trimCfg, err := config.LoadHubConfig(writeCfg(t, trimPermsBody))
	if err != nil {
		t.Fatalf("trim perms config rejected: %v", err)
	}
	trimmed := trimCfg.Plugins.Allow[0]
	if !reflect.DeepEqual(trimmed.AnyPerms, []string{"compliance:read"}) || !reflect.DeepEqual(trimmed.AllPerms, []string{"findings:read"}) {
		t.Fatalf("perms not trimmed: any=%q all=%q", trimmed.AnyPerms, trimmed.AllPerms)
	}
}

func TestPluginAirgapAndRPCFlags(t *testing.T) {
	clearPluginTestEnv(t)
	dir := t.TempDir()
	privPath, pubPath, _ := pluginTestKeypair(t, dir)
	_, manifestPath := stagePluginFixture(t, "cloud-aws", nil)
	bundle := filepath.Join(dir, "aws.tar.gz")
	pluginDir := filepath.Join(dir, "plugins")
	code, _, errOut := runPluginTestCLI(t, "plugin", "pack", manifestPath, "--sign-key", privPath, "--out", bundle)
	if code != 0 {
		t.Fatalf("pack aws code=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "install", "--offline", bundle, "--pubkey", pubPath, "--plugin-dir", pluginDir)
	if code != 0 {
		t.Fatalf("install aws code=%d stderr=%q", code, errOut)
	}

	var hits atomic.Int64
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer mock.Close()

	t.Setenv("VULNFROG_AIRGAP_MODE", "true")
	code, _, errOut = runPluginTestCLI(t, "plugin", "run", "aws", "--pubkey", pubPath, "--plugin-dir", pluginDir, "--", "--live", "--endpoint-url", mock.URL, "--json")
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "airgap") {
		t.Fatalf("plugin run airgap code=%d stderr=%q", code, errOut)
	}
	if hits.Load() != 0 {
		t.Fatalf("plugin run airgap made %d HTTP requests", hits.Load())
	}

	t.Setenv("VULNFROG_PLUGIN_DIR", pluginDir)
	t.Setenv("VULNFROG_PLUGIN_PUBKEY", pubPath)
	code, _, errOut = runPluginTestCLI(t, "aws", "--live", "--endpoint-url", mock.URL, "--json")
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "airgap") {
		t.Fatalf("direct dispatch airgap code=%d stderr=%q", code, errOut)
	}
	if hits.Load() != 0 {
		t.Fatalf("direct dispatch airgap made %d HTTP requests", hits.Load())
	}

	t.Setenv("VULNFROG_AIRGAP_MODE", "")
	code, _, errOut = runPluginTestCLI(t, "plugin", "run", "aws", "--pubkey", pubPath, "--plugin-dir", pluginDir, "--airgap", "--", "--live", "--endpoint-url", mock.URL, "--json")
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "airgap") {
		t.Fatalf("plugin run --airgap code=%d stderr=%q", code, errOut)
	}
	if hits.Load() != 0 {
		t.Fatalf("plugin run --airgap made %d HTTP requests", hits.Load())
	}

	for _, arg := range []string{"-vulnfrog-plugin-rpc", "--vulnfrog-plugin-rpc=true"} {
		code, _, errOut = runPluginTestCLI(t, "plugin", "run", "aws", "--pubkey", pubPath, "--plugin-dir", pluginDir, "--", arg)
		if code != 2 || !strings.Contains(errOut, "reserved plugin RPC flag") {
			t.Fatalf("reserved RPC flag %q code=%d stderr=%q", arg, code, errOut)
		}
	}
}

func TestPluginInstallAirgapFailClosed(t *testing.T) {
	clearPluginTestEnv(t)
	dir := t.TempDir()
	privPath, pubPath, _ := pluginTestKeypair(t, dir)
	stage, _ := stagePluginFixture(t, "cloud-aws", func(m *pluginhost.Manifest) {
		m.Capabilities.SupportsAirgap = false
	})
	bundle := filepath.Join(dir, "aws-no-airgap.tar.gz")
	pluginDir := filepath.Join(dir, "plugins")
	code, _, errOut := runPluginTestCLI(t, "plugin", "pack", stage, "--sign-key", privPath, "--out", bundle)
	if code != 0 {
		t.Fatalf("pack code=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runPluginTestCLI(t, "plugin", "install", "--offline", bundle, "--pubkey", pubPath, "--plugin-dir", pluginDir, "--airgap")
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "airgap") {
		t.Fatalf("install non-airgap plugin with --airgap code=%d stderr=%q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, pluginhost.LockfileName)); !os.IsNotExist(err) {
		t.Fatalf("lockfile exists after failed airgap install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "aws")); !os.IsNotExist(err) {
		t.Fatalf("plugin dir exists after failed airgap install: %v", err)
	}
}

func TestPluginHubLoaderHelper(t *testing.T) {
	ctx := context.Background()
	empty := config.DefaultHubConfig()
	empty.Plugins.Dir = "/tmp/vulnfrog/plugins"
	empty.Plugins.PubKeyFile = "/tmp/vulnfrog/plugins.pub.pem"
	providers, err := loadHubPluginProviders(ctx, empty)
	if err != nil || providers != nil {
		t.Fatalf("empty allow providers=%v err=%v, want nil, nil", providers, err)
	}
	untrusted := config.DefaultHubConfig()
	untrusted.Plugins = config.PluginsConfig{
		Dir:        "/tmp/vulnfrog/plugins",
		PubKeyFile: "/etc/vulnfrog/plugins.pub.pem",
		Allow: []config.AllowedPluginConfig{{
			Name:    "aws",
			Version: "v0.1.0",
			SHA256:  strings.Repeat("a", 64),
			Perm:    "compliance:read",
		}},
	}
	if _, err := loadHubPluginProviders(ctx, untrusted); err == nil || !strings.Contains(strings.ToLower(err.Error()), "untrusted") {
		t.Fatalf("untrusted hub plugin dir err=%v", err)
	}
}

func TestPluginHubStartupRejectsMissingKeyring(t *testing.T) {
	clearHubEnv(t)
	t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.yaml")
	writePluginTestFile(t, cfgPath, `server:
  plugins:
    pubkey_file: /etc/vulnfrog/nonexistent-test-plugin-keyring.pem
    allow:
      - name: aws
        sha256: `+strings.Repeat("a", 64)+"\n")
	var out, errOut bytes.Buffer
	code := runServerServe([]string{"--config", cfgPath, "--db", dir}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "load hub plugin keyring") {
		t.Fatalf("server startup code = %d, stderr = %q", code, errOut.String())
	}
}
