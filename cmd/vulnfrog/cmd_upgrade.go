package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"gopkg.in/yaml.v3"
)

const (
	maxUpgradeDownload    = 128 << 20
	minCLIBinaryBytes     = 64
	upgradeClientTimeout  = 2 * time.Minute
	defaultAgentMirrorDir = "/var/lib/vulnfrog/agent-bin"
)

var (
	cliUpgradeLookPath      = exec.LookPath
	cliUpgradeRunCmd        = func(name string, args ...string) error { return exec.Command(name, args...).Run() }
	upgradeServerConfigPath = "/etc/vulnfrog/server.yaml"
	upgradeMirrorAgentNames = []string{"vulnfrog-agent-linux-amd64", "vulnfrog-agent-linux-arm64"}
)

func verifyUpgradeCosignSignature(ctx context.Context, client *http.Client, source string, sums []byte, required bool, target version.Semver, hasTarget bool, allowPlainHTTP bool) (bool, []byte, error) {
	if !required && !strings.HasPrefix(source, "https://github.com/lilfrogdev/vulnfrog/releases/") {
		return false, nil, nil
	}
	cosign, err := cliUpgradeLookPath("cosign")
	if err != nil {
		if required {
			return false, nil, fmt.Errorf("cosign required: %w", err)
		}
		return false, nil, nil
	}
	bundle, err := fetchReleaseAssetBounded(ctx, client, appendChecksumSuffix(source, ".sigstore.json"), releaseverify.MaxChecksumsBytes, allowPlainHTTP)
	if err != nil {
		return false, nil, fmt.Errorf("fetch signature bundle: %w", err)
	}
	dir, err := os.MkdirTemp("", "vulnfrog-signature-*")
	if err != nil {
		return false, nil, err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "SHA256SUMS")
	sig := file + ".sigstore.json"
	if err := os.WriteFile(file, sums, 0600); err != nil {
		return false, nil, err
	}
	if err := os.WriteFile(sig, bundle, 0600); err != nil {
		return false, nil, err
	}
	identityFlag, identityValue := releaseverify.CosignCertificateIdentity(target, hasTarget)
	args := []string{"verify-blob", "--bundle", sig, identityFlag, identityValue, "--certificate-oidc-issuer", releaseverify.CosignOIDCIssuer, file}
	if err := cliUpgradeRunCmd(cosign, args...); err != nil {
		return false, nil, fmt.Errorf("cosign verification failed: %w", err)
	}
	return true, bundle, nil
}

var cliUpgradeGOOS = runtime.GOOS
var cliUpgradeGOARCH = runtime.GOARCH

type agentMirrorResult struct {
	Dir          string   `json:"dir"`
	Version      string   `json:"version"`
	Generation   string   `json:"generation"`
	Assets       []string `json:"assets"`
	SignedECDSA  bool     `json:"signed_ecdsa"`
	SignedCosign bool     `json:"signed_cosign"`
	PublishedAt  string   `json:"published_at"`
}

type mirrorCurrentPointer struct {
	Generation       string `json:"generation"`
	Version          string `json:"version"`
	PublishedAt      string `json:"published_at"`
	SHA256SUMSSHA256 string `json:"sha256sums_sha256"`
	SignedECDSA      bool   `json:"signed_ecdsa"`
	SignedCosign     bool   `json:"signed_cosign"`
}

func (a *cliApp) cmdUpgrade(args []string, g globalFlags) int {
	p := a.newParser("upgrade", &g)
	fs := p.fs
	versionFlag := fs.String("version", "latest", "target version (latest or vX.Y.Z)")
	downloadURL := fs.String("download-url", "", "release download base URL or direct asset URL")
	checksumsURL := fs.String("checksums-url", "", "override SHA256SUMS URL")
	explicitSHA := fs.String("sha256", "", "explicit expected SHA-256 digest")
	targetFlag := fs.String("target", "", "path to the vulnfrog binary to replace")
	dryRun := fs.Bool("dry-run", false, "verify the download without replacing the target")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification")
	verify := fs.Bool("verify-signature", false, "require Cosign verification of SHA256SUMS")
	restart := fs.Bool("restart", false, "restart active vulnfrog-server on Linux after upgrading")
	mirrorAgents := fs.Bool("mirror-agents", false, "download, verify, and publish agent binaries to the agent mirror")
	agentMirrorDirFlag := fs.String("agent-mirror-dir", "", "agent mirror directory (default /var/lib/vulnfrog/agent-bin)")
	releasePubkeyFlag := fs.String("release-pubkey", "", "ECDSA P-256 release public key PEM or file path to verify SHA256SUMS.sig")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("upgrade: unexpected argument %q", pos[0])
	}
	shaArg := strings.TrimSpace(*explicitSHA)
	releasePubKeyFlagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "release-pubkey" {
			releasePubKeyFlagSet = true
		}
	})
	envPubKey, envPubKeySet := os.LookupEnv("VULNFROG_RELEASE_PUBKEY")
	pubKeyConfigured := releasePubKeyFlagSet || envPubKeySet
	releasePubkeySpec := ""
	switch {
	case releasePubKeyFlagSet:
		releasePubkeySpec = strings.TrimSpace(*releasePubkeyFlag)
	case envPubKeySet:
		releasePubkeySpec = strings.TrimSpace(envPubKey)
	}
	if pubKeyConfigured && releasePubkeySpec == "" {
		return a.usagef("upgrade: release public key is configured but empty")
	}
	if *verify && shaArg != "" {
		return a.usagef("upgrade: --verify-signature cannot be combined with --sha256")
	}
	if *mirrorAgents && shaArg != "" {
		return a.usagef("upgrade: --mirror-agents cannot be combined with --sha256")
	}
	if pubKeyConfigured && shaArg != "" {
		return a.usagef("upgrade: --release-pubkey cannot be combined with --sha256")
	}
	if rawMirrorDir := strings.TrimSpace(*agentMirrorDirFlag); rawMirrorDir != "" {
		if err := validateAgentMirrorDirPath(config.ExpandEnvVars(rawMirrorDir)); err != nil {
			return a.usagef("upgrade: %v", err)
		}
	}
	mirrorDir := ""
	if *mirrorAgents {
		resolvedMirrorDir, err := resolveAgentMirrorDir(*agentMirrorDirFlag)
		if err != nil {
			return a.usagef("upgrade: %v", err)
		}
		mirrorDir = resolvedMirrorDir
	}
	cfg, err := a.resolve(g)
	if err != nil {
		return a.errf("upgrade: %v", err)
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return a.errf("upgrade: %v", err)
	}
	signatureVerified := false
	if !supportedUpgradePlatform(cliUpgradeGOOS, cliUpgradeGOARCH) {
		fmt.Fprintf(a.stderr, "upgrade: unsupported platform %s/%s\n", cliUpgradeGOOS, cliUpgradeGOARCH)
		return 1
	}
	asset := fmt.Sprintf("vulnfrog-%s-%s", cliUpgradeGOOS, cliUpgradeGOARCH)
	if cliUpgradeGOOS == "windows" {
		asset += ".exe"
	}
	targetVersion := normalizeUpgradeVersion(*versionFlag)
	var explicitSemver version.Semver
	hasExplicitSemver := false
	if targetVersion != "latest" {
		if parsedVersion, err := version.ParseSemver(targetVersion); err == nil {
			explicitSemver = parsedVersion
			hasExplicitSemver = true
		}
	}

	targetPath := strings.TrimSpace(*targetFlag)
	if targetPath == "" {
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(a.stderr, "upgrade: resolve executable: %v\n", err)
			return 1
		}
		targetPath = exe
	}
	if resolved, err := filepath.EvalSymlinks(targetPath); err == nil {
		targetPath = resolved
	}

	releaseBase := releaseBaseURL(targetVersion)
	assetURL := resolveUpgradeAssetURL(*downloadURL, releaseBase, asset)
	checksums := strings.TrimSpace(*checksumsURL)
	if checksums == "" {
		checksums = appendURLPath(checksumBaseURL(*downloadURL, releaseBase, asset), "SHA256SUMS")
	}

	expected := strings.ToLower(shaArg)
	if *insecure && expected == "" {
		fmt.Fprintln(a.stderr, "upgrade: --insecure requires --sha256; refusing to auto-trust SHA256SUMS fetched over an unverified TLS connection")
		return 1
	}

	if expected != "" && !validSHA256Hex(expected) {
		fmt.Fprintf(a.stderr, "upgrade: invalid SHA-256 digest %q\n", expected)
		return 1
	}
	ctx := context.Background()
	allowPlainHTTP := expected != ""
	var checksumsTag string
	captureReleaseTagFromURLString(checksums, &checksumsTag)
	checksumsClient := upgradeHTTPClientWithTag(*insecure, allowPlainHTTP, &checksumsTag, tlsMinVer)
	client := upgradeHTTPClientWithTag(*insecure, allowPlainHTTP, nil, tlsMinVer)

	if err := validateUpgradeURL(assetURL, allowPlainHTTP); err != nil {
		fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
		return 1
	}

	var frozenSemver version.Semver
	hasFrozenSemver := false
	var sumsRaw, sumsSigRaw, bundleRaw []byte
	if expected == "" {
		if err := validateUpgradeURL(checksums, allowPlainHTTP); err != nil {
			fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
			return 1
		}
		raw, err := fetchReleaseAssetBounded(ctx, checksumsClient, checksums, releaseverify.MaxChecksumsBytes, allowPlainHTTP)
		if err != nil {
			fmt.Fprintf(a.stderr, "upgrade: fetch checksums: %v\n", err)
			return 1
		}
		sumsRaw = raw
		headerSemver, hasHeader, err := releaseverify.ExtractSignedReleaseHeader(sumsRaw)
		if err != nil {
			fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
			return 1
		}
		var redirectSemver version.Semver
		hasRedirect := false
		if checksumsTag != "" {
			parsed, err := version.ParseSemver(checksumsTag)
			if err != nil {
				fmt.Fprintf(a.stderr, "upgrade: invalid release tag %q: %v\n", checksumsTag, err)
				return 1
			}
			redirectSemver, hasRedirect = parsed, true
		}
		frozenSemver, hasFrozenSemver, err = resolveUpgradeReleaseVersion(targetVersion, explicitSemver, hasExplicitSemver, redirectSemver, hasRedirect, headerSemver, hasHeader)
		if err != nil {
			fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
			return 1
		}
		if *mirrorAgents && !hasFrozenSemver {
			fmt.Fprintln(a.stderr, "upgrade: --mirror-agents requires an exact release version")
			return 1
		}
		if pubKeyConfigured {
			pub, err := releaseverify.LoadReleasePublicKey(releasePubkeySpec, releaseverify.FileTrustOptions{})
			if err != nil {
				return a.errf("upgrade: %v", err)
			}
			sig, err := fetchReleaseAssetBounded(ctx, client, appendChecksumSuffix(checksums, ".sig"), releaseverify.MaxReleaseSigBytes, allowPlainHTTP)
			if err != nil {
				return a.errf("upgrade: fetch release signature: %v", err)
			}
			if err := releaseverify.VerifyECDSASignature(pub, sumsRaw, sig); err != nil {
				return a.errf("upgrade: %v", err)
			}
			if *mirrorAgents && !hasHeader {
				fmt.Fprintln(a.stderr, "upgrade: --mirror-agents requires a # vulnfrog-release header in ECDSA-signed SHA256SUMS")
				return 1
			}
			sumsSigRaw = sig
			signatureVerified = true
		} else {
			verified, bundle, err := verifyUpgradeCosignSignature(ctx, client, checksums, sumsRaw, *verify || *mirrorAgents, frozenSemver, hasFrozenSemver, allowPlainHTTP)
			if err != nil {
				return a.errf("upgrade: %v", err)
			}
			if verified {
				signatureVerified = true
				bundleRaw = bundle
			}
		}
		expected, err = releaseverify.ParseSHA256SumsStrict(raw, asset)
		if err != nil {
			fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
			return 1
		}
	}

	stageDir := filepath.Dir(targetPath)
	if *dryRun {
		stageDir = os.TempDir()
	}
	tmpPath, computed, size, err := downloadCLIBinary(ctx, client, assetURL, stageDir, allowPlainHTTP)
	if err != nil {
		fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
		return 1
	}
	defer func() { _ = os.Remove(tmpPath) }()

	if !sha256Equal(expected, computed) {
		fmt.Fprintf(a.stderr, "upgrade: checksum mismatch: expected %s, got %s\n", expected, computed)
		return 1
	}

	var mirrorResult *agentMirrorResult
	if *mirrorAgents {
		if !hasFrozenSemver {
			fmt.Fprintln(a.stderr, "upgrade: --mirror-agents requires an exact release version")
			return 1
		}
		result, err := mirrorAgentBinariesWithWarn(ctx, client, checksums, sumsRaw, sumsSigRaw, bundleRaw, frozenSemver.ExactTag(), mirrorDir, *dryRun, allowPlainHTTP, a.stderr)
		if err != nil {
			fmt.Fprintf(a.stderr, "upgrade: mirror agents: %v\n", err)
			return 1
		}
		mirrorResult = result
	}

	restarted := false
	if !*dryRun {
		if err := replaceUpgradeExecutable(cliUpgradeGOOS, tmpPath, targetPath); err != nil {
			return a.errf("upgrade: replace %s: %v", targetPath, err)
		}
		if *restart {
			if cliUpgradeGOOS != "linux" {
				fmt.Fprintln(a.stderr, "restart skipped: systemd restart requires Linux")
			} else if cliUpgradeRunCmd("systemctl", "is-active", "--quiet", "vulnfrog-server") == nil {
				if err := cliUpgradeRunCmd("systemctl", "restart", "vulnfrog-server"); err != nil {
					return a.errf("upgrade: installed but restart failed: %v", err)
				}
				restarted = true
			} else {
				fmt.Fprintln(a.stderr, "vulnfrog-server not restarted: not active")
			}
		}
	}
	if g.JSON {
		payload := map[string]any{"current_version": version.Version, "target_version": targetVersion, "asset": asset, "download_url": assetURL, "target": targetPath, "sha256": computed, "signature_verified": signatureVerified, "dry_run": *dryRun, "restarted": restarted}
		if mirrorResult != nil {
			payload["agent_mirror"] = mirrorResult
		}
		if err := writeJSONOut(a.stdout, payload); err != nil {
			return a.errf("upgrade: %v", err)
		}
		return 0
	}
	if *dryRun {
		fmt.Fprintf(a.stdout, "verified %s (%d bytes)\ndry-run: target not modified\n", assetURL, size)
	} else {
		fmt.Fprintf(a.stdout, "upgraded %s -> %s (%s)\n", version.Version, targetVersion, targetPath)
	}
	fmt.Fprintf(a.stdout, "verified sha256: %s\n", computed)
	if mirrorResult != nil {
		if *dryRun {
			fmt.Fprintf(a.stdout, "agent mirror dry-run: verified %d assets for %s (generation %s)\n", len(mirrorResult.Assets), mirrorResult.Version, mirrorResult.Generation)
		} else {
			fmt.Fprintf(a.stdout, "mirrored agents %s to %s (generation %s)\n", mirrorResult.Version, mirrorResult.Dir, mirrorResult.Generation)
		}
	}
	return 0
}

func resolveUpgradeReleaseVersion(targetVersion string, explicit version.Semver, hasExplicit bool, redirect version.Semver, hasRedirect bool, header version.Semver, hasHeader bool) (version.Semver, bool, error) {
	if targetVersion != "latest" {
		if !hasExplicit {
			if hasRedirect || hasHeader {
				return version.Semver{}, false, fmt.Errorf("conflicting release versions: --version %s does not match release metadata", targetVersion)
			}
		} else {
			if hasRedirect && redirect.ExactTag() != explicit.ExactTag() {
				return version.Semver{}, false, fmt.Errorf("conflicting release versions: --version %s does not match resolved tag %s", explicit.ExactTag(), redirect.ExactTag())
			}
			if hasHeader && header.ExactTag() != explicit.ExactTag() {
				return version.Semver{}, false, fmt.Errorf("conflicting release versions: --version %s does not match SHA256SUMS release header %s", explicit.ExactTag(), header.ExactTag())
			}
		}
	}
	if hasRedirect && hasHeader && redirect.ExactTag() != header.ExactTag() {
		return version.Semver{}, false, fmt.Errorf("conflicting release versions: redirect tag %s does not match SHA256SUMS release header %s", redirect.ExactTag(), header.ExactTag())
	}
	switch {
	case hasExplicit:
		return explicit, true, nil
	case hasRedirect:
		return redirect, true, nil
	case hasHeader:
		return header, true, nil
	default:
		return version.Semver{}, false, nil
	}
}

func resolveAgentMirrorDir(flagValue string) (string, error) {
	raw := strings.TrimSpace(config.ExpandEnvVars(strings.TrimSpace(flagValue)))
	if raw == "" {
		if envVal, ok := os.LookupEnv("VULNFROG_AGENT_BINARY_DIR"); ok {
			raw = strings.TrimSpace(config.ExpandEnvVars(envVal))
		}
	}
	if raw == "" {
		raw = agentBinaryDirFromServerConfig()
	}
	if raw == "" {
		raw = defaultAgentMirrorDir
	}
	return normalizeAgentMirrorDir(raw)
}

func agentBinaryDirFromServerConfig() string {
	raw, err := os.ReadFile(upgradeServerConfigPath)
	if err != nil {
		return ""
	}
	var wrapper struct {
		Server *struct {
			AgentBinaryDir string `yaml:"agent_binary_dir"`
		} `yaml:"server"`
		AgentBinaryDir string `yaml:"agent_binary_dir"`
	}
	if err := yaml.Unmarshal(raw, &wrapper); err != nil {
		return ""
	}
	dir := strings.TrimSpace(wrapper.AgentBinaryDir)
	if wrapper.Server != nil && strings.TrimSpace(wrapper.Server.AgentBinaryDir) != "" {
		dir = strings.TrimSpace(wrapper.Server.AgentBinaryDir)
	}
	return strings.TrimSpace(config.ExpandEnvVars(dir))
}

func normalizeAgentMirrorDir(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("agent mirror directory is empty")
	}
	if err := validateAgentMirrorDirPath(raw); err != nil {
		return "", err
	}
	return filepath.Clean(raw), nil
}

func validateAgentMirrorDirPath(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("agent mirror directory must not be empty")
	}
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("agent mirror directory %q contains control characters", raw)
	}
	for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("agent mirror directory %q must not contain '..' segments", raw)
		}
	}
	if runtime.GOOS == "windows" {
		if !filepath.IsAbs(raw) {
			return fmt.Errorf("agent mirror directory %q must be absolute", raw)
		}
		clean := filepath.Clean(raw)
		volume := filepath.VolumeName(clean)
		if clean == string(filepath.Separator) || clean == volume+string(filepath.Separator) {
			return fmt.Errorf("agent mirror directory %q must not be the filesystem root", raw)
		}
		return nil
	}
	if !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("agent mirror directory %q must be absolute", raw)
	}
	if strings.Contains(raw, "\\") {
		return fmt.Errorf("agent mirror directory %q contains an unsupported separator", raw)
	}
	if path.Clean(raw) == "/" {
		return fmt.Errorf("agent mirror directory %q must not be the filesystem root", raw)
	}
	return nil
}

func mirrorAgentBinaries(ctx context.Context, client *http.Client, checksumsURL string, sumsRaw, sigRaw, bundleRaw []byte, versionStr, mirrorDir string, dryRun, allowPlainHTTP bool) (*agentMirrorResult, error) {
	return mirrorAgentBinariesWithWarn(ctx, client, checksumsURL, sumsRaw, sigRaw, bundleRaw, versionStr, mirrorDir, dryRun, allowPlainHTTP, os.Stderr)
}

func mirrorAgentBinariesWithWarn(ctx context.Context, client *http.Client, checksumsURL string, sumsRaw, sigRaw, bundleRaw []byte, versionStr, mirrorDir string, dryRun, allowPlainHTTP bool, warn io.Writer) (*agentMirrorResult, error) {
	parsedVersion, err := version.ParseSemver(versionStr)
	if err != nil || parsedVersion.ExactTag() != versionStr {
		return nil, fmt.Errorf("mirror requires an exact release version, got %q", versionStr)
	}
	digests := make(map[string]string, len(upgradeMirrorAgentNames))
	for _, name := range upgradeMirrorAgentNames {
		digest, err := releaseverify.ParseSHA256SumsStrict(sumsRaw, name)
		if err != nil {
			return nil, err
		}
		digests[name] = digest
	}
	tempDir, err := os.MkdirTemp("", "vulnfrog-agent-mirror-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tempDir)
	baseURL := siblingReleaseBaseURL(checksumsURL)
	binaries := make(map[string]string, len(upgradeMirrorAgentNames))
	for _, name := range upgradeMirrorAgentNames {
		assetURL := appendURLPath(baseURL, name)
		binPath, err := downloadMirrorAgentBinary(ctx, client, assetURL, name, digests[name], tempDir, allowPlainHTTP)
		if err != nil {
			return nil, err
		}
		binaries[name] = binPath
	}
	haveSig := len(sigRaw) > 0
	if !haveSig {
		data, found, err := fetchOptionalReleaseAsset(ctx, client, appendChecksumSuffix(checksumsURL, ".sig"), releaseverify.MaxReleaseSigBytes, allowPlainHTTP)
		if err != nil {
			return nil, fmt.Errorf("fetch SHA256SUMS.sig: %w", err)
		}
		if found && len(data) > 0 {
			sigRaw = data
			haveSig = true
		}
	}
	haveBundle := len(bundleRaw) > 0
	if !haveBundle {
		data, found, err := fetchOptionalReleaseAsset(ctx, client, appendChecksumSuffix(checksumsURL, ".sigstore.json"), releaseverify.MaxChecksumsBytes, allowPlainHTTP)
		if err != nil {
			return nil, fmt.Errorf("fetch SHA256SUMS.sigstore.json: %w", err)
		}
		if found && len(data) > 0 {
			bundleRaw = data
			haveBundle = true
		}
	}
	sumsDigest := sha256.Sum256(sumsRaw)
	sumsSHA := hex.EncodeToString(sumsDigest[:])
	assets := make([]string, 0, len(upgradeMirrorAgentNames)+4)
	assets = append(assets, upgradeMirrorAgentNames...)
	assets = append(assets, "SHA256SUMS")
	if haveSig {
		assets = append(assets, "SHA256SUMS.sig")
	}
	if haveBundle {
		assets = append(assets, "SHA256SUMS.sigstore.json")
	}
	assets = append(assets, "agent-mirror.json")

	if dryRun {
		genID := newMirrorGenerationID(sumsSHA)
		publishedAt := time.Now().UTC().Format(time.RFC3339Nano)
		manifest := releaseverify.MirrorManifest{Version: versionStr, PublishedAt: publishedAt, Generation: genID, SHA256SUMSSHA256: sumsSHA}
		manifestBytes, err := marshalMirrorJSON(manifest)
		if err != nil {
			return nil, err
		}
		stageDir, err := os.MkdirTemp(tempDir, "stage-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(stageDir)
		for _, name := range upgradeMirrorAgentNames {
			if err := copyMirrorFilePlain(filepath.Join(stageDir, name), binaries[name]); err != nil {
				return nil, err
			}
		}
		if err := writeMirrorFilePlain(filepath.Join(stageDir, "SHA256SUMS"), sumsRaw); err != nil {
			return nil, err
		}
		if haveSig {
			if err := writeMirrorFilePlain(filepath.Join(stageDir, "SHA256SUMS.sig"), sigRaw); err != nil {
				return nil, err
			}
		}
		if haveBundle {
			if err := writeMirrorFilePlain(filepath.Join(stageDir, "SHA256SUMS.sigstore.json"), bundleRaw); err != nil {
				return nil, err
			}
		}
		if err := writeMirrorFilePlain(filepath.Join(stageDir, "agent-mirror.json"), manifestBytes); err != nil {
			return nil, err
		}
		return &agentMirrorResult{Dir: mirrorDir, Version: versionStr, Generation: genID, Assets: append([]string(nil), assets...), SignedECDSA: haveSig, SignedCosign: haveBundle, PublishedAt: publishedAt}, nil
	}

	mirrorFD, releaseLock, err := acquireUpgradeMirrorLock(mirrorDir)
	if err != nil {
		return nil, err
	}
	defer releaseLock()
	releasesFD, err := openOrCreateMirrorDirAt(mirrorFD, "releases")
	if err != nil {
		return nil, err
	}
	defer mirrorCloseFD(releasesFD)
	if err := mirrorSecureDirFD(releasesFD); err != nil {
		return nil, err
	}
	existing, err := readMirrorCurrentPointer(mirrorFD)
	if err != nil {
		return nil, err
	}
	prevGen := ""
	if existing != nil {
		prevGen = strings.TrimSpace(existing.Generation)
	}
	genID := newMirrorGenerationID(sumsSHA)
	if err := releaseverify.ValidateGenerationID(genID); err != nil {
		return nil, err
	}
	publishedAt := time.Now().UTC().Format(time.RFC3339Nano)
	if existing != nil && existing.SHA256SUMSSHA256 == sumsSHA && existing.SignedECDSA == haveSig && existing.SignedCosign == haveBundle && strings.TrimSpace(existing.PublishedAt) != "" {
		publishedAt = existing.PublishedAt
	}
	manifest := releaseverify.MirrorManifest{Version: versionStr, PublishedAt: publishedAt, Generation: genID, SHA256SUMSSHA256: sumsSHA}
	manifestBytes, err := marshalMirrorJSON(manifest)
	if err != nil {
		return nil, err
	}
	current := mirrorCurrentPointer{Generation: genID, Version: versionStr, PublishedAt: publishedAt, SHA256SUMSSHA256: sumsSHA, SignedECDSA: haveSig, SignedCosign: haveBundle}
	currentBytes, err := marshalMirrorJSON(current)
	if err != nil {
		return nil, err
	}
	stagingName := ".staging-" + randomMirrorHex(8)
	stagingFD, err := mirrorCreateDirAt(releasesFD, stagingName)
	if err != nil {
		return nil, err
	}
	cleanupStaging := true
	defer func() {
		if cleanupStaging {
			_ = removeMirrorTreeAt(releasesFD, stagingName)
		}
	}()
	writeStaging := func() error {
		for _, name := range upgradeMirrorAgentNames {
			if err := mirrorCopyFileAt(stagingFD, name, binaries[name]); err != nil {
				return err
			}
		}
		if err := mirrorWriteFileAt(stagingFD, "SHA256SUMS", sumsRaw); err != nil {
			return err
		}
		if haveSig {
			if err := mirrorWriteFileAt(stagingFD, "SHA256SUMS.sig", sigRaw); err != nil {
				return err
			}
		}
		if haveBundle {
			if err := mirrorWriteFileAt(stagingFD, "SHA256SUMS.sigstore.json", bundleRaw); err != nil {
				return err
			}
		}
		if err := mirrorWriteFileAt(stagingFD, "agent-mirror.json", manifestBytes); err != nil {
			return err
		}
		return mirrorFsyncFD(stagingFD)
	}()
	mirrorCloseFD(stagingFD)
	if writeStaging != nil {
		return nil, writeStaging
	}
	if err := mirrorRenameAt(releasesFD, stagingName, releasesFD, genID); err != nil {
		return nil, err
	}
	cleanupStaging = false
	if err := mirrorFsyncFD(releasesFD); err != nil {
		_ = removeMirrorTreeAt(releasesFD, genID)
		return nil, err
	}
	tmpCurrent := ".current.json.tmp-" + randomMirrorHex(8)
	if err := mirrorWriteFileAt(mirrorFD, tmpCurrent, currentBytes); err != nil {
		_ = removeMirrorTreeAt(releasesFD, genID)
		return nil, err
	}
	if err := mirrorRenameAt(mirrorFD, tmpCurrent, mirrorFD, "current.json"); err != nil {
		_ = mirrorUnlinkAt(mirrorFD, tmpCurrent, false)
		_ = removeMirrorTreeAt(releasesFD, genID)
		return nil, err
	}
	if err := mirrorFsyncFD(mirrorFD); err != nil {
		return nil, err
	}
	if err := pruneMirrorGenerationsWithWarn(releasesFD, genID, prevGen, warn); err != nil && warn != nil {
		fmt.Fprintf(warn, "upgrade: warning: prune agent mirror generations: %v\n", err)
	}
	return &agentMirrorResult{Dir: mirrorDir, Version: versionStr, Generation: genID, Assets: append([]string(nil), assets...), SignedECDSA: haveSig, SignedCosign: haveBundle, PublishedAt: publishedAt}, nil
}

func marshalMirrorJSON(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func siblingReleaseBaseURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" {
		if idx := strings.LastIndex(rawURL, "/"); idx > 0 {
			return rawURL[:idx]
		}
		return rawURL
	}
	u.Path = path.Dir(strings.TrimRight(u.Path, "/"))
	if u.Path == "." {
		u.Path = ""
	}
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}

func appendChecksumSuffix(raw, suffix string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return raw + suffix
	}
	u.Path += suffix
	if u.RawPath != "" {
		u.RawPath += suffix
	}
	return u.String()
}

func newMirrorGenerationID(sumsSHA string) string {
	short := sumsSHA
	if len(short) > 8 {
		short = short[:8]
	}
	return fmt.Sprintf("gen-%d-%s-%s", time.Now().UnixNano(), short, randomMirrorHex(3))
}

func randomMirrorHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func openOrCreateMirrorDirAt(parentFD int, name string) (int, error) {
	fd, err := mirrorOpenDirAt(parentFD, name)
	if err == nil {
		return fd, nil
	}
	if !mirrorErrNotExist(err) {
		return -1, fmt.Errorf("open %s: %w", name, err)
	}
	return mirrorCreateDirAt(parentFD, name)
}

func readMirrorCurrentPointer(mirrorFD int) (*mirrorCurrentPointer, error) {
	f, err := releaseverify.OpenFileAtNoFollow(mirrorFD, "current.json", os.O_RDONLY, 0)
	if err != nil {
		if mirrorErrNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open current.json: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("current.json must be a regular file")
	}
	raw, err := releaseverify.ReadAllBounded(f, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("read current.json: %w", err)
	}
	var current mirrorCurrentPointer
	if err := json.Unmarshal(raw, &current); err != nil {
		return nil, fmt.Errorf("parse current.json: %w", err)
	}
	return &current, nil
}

func pruneMirrorGenerations(releasesFD int, currentGen, prevGen string) error {
	return pruneMirrorGenerationsWithWarn(releasesFD, currentGen, prevGen, os.Stderr)
}

func pruneMirrorGenerationsWithWarn(releasesFD int, currentGen, prevGen string, warn io.Writer) error {
	names, err := mirrorListDirAt(releasesFD)
	if err != nil {
		return err
	}
	keep := map[string]bool{currentGen: true}
	if prevGen != "" {
		keep[prevGen] = true
	}
	for _, name := range names {
		if keep[name] || !strings.HasPrefix(name, "gen-") || releaseverify.ValidateGenerationID(name) != nil {
			continue
		}
		isDir, err := mirrorDirEntryIsDirAt(releasesFD, name)
		if err != nil {
			if warn != nil {
				fmt.Fprintf(warn, "upgrade: warning: inspect agent mirror generation %s: %v\n", name, err)
			}
			continue
		}
		if !isDir {
			continue
		}
		if err := removeMirrorTreeAt(releasesFD, name); err != nil {
			if warn != nil {
				fmt.Fprintf(warn, "upgrade: warning: prune agent mirror generation %s: %v\n", name, err)
			}
		}
	}
	return nil
}

func removeMirrorTreeAt(parentFD int, name string) error {
	dirFD, err := mirrorOpenDirAt(parentFD, name)
	if err != nil {
		if mirrorErrNotExist(err) {
			return nil
		}
		return err
	}
	children, err := mirrorListDirAt(dirFD)
	if err != nil {
		mirrorCloseFD(dirFD)
		return err
	}
	for _, child := range children {
		if err := mirrorUnlinkAt(dirFD, child, false); err != nil && !mirrorErrNotExist(err) {
			mirrorCloseFD(dirFD)
			return err
		}
	}
	mirrorCloseFD(dirFD)
	if err := mirrorUnlinkAt(parentFD, name, true); err != nil && !mirrorErrNotExist(err) {
		return err
	}
	return nil
}

func mirrorWriteFileAt(dirFD int, name string, data []byte) error {
	f, err := releaseverify.OpenFileAtNoFollow(dirFD, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if err := mirrorSecureFile(f); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func mirrorCopyFileAt(dirFD int, name, srcPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := releaseverify.OpenFileAtNoFollow(dirFD, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if err := mirrorSecureFile(dst); err != nil {
		_ = dst.Close()
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		return err
	}
	return dst.Close()
}

func writeMirrorFilePlain(dest string, data []byte) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func copyMirrorFilePlain(dest, srcPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if err := dst.Chmod(0o644); err != nil {
		_ = dst.Close()
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		return err
	}
	return dst.Close()
}

func downloadMirrorAgentBinary(ctx context.Context, client *http.Client, sourceURL, assetName, expectedHex, dir string, allowPlainHTTP bool) (string, error) {
	if err := validateUpgradeURL(sourceURL, allowPlainHTTP); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return "", fmt.Errorf("download %s: %s: %s", sourceURL, resp.Status, strings.TrimSpace(string(body)))
	}
	tmpFile, err := os.CreateTemp(dir, ".vulnfrog-agent-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmpFile.Name()
	installed := false
	defer func() {
		if !installed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	hasher := sha256.New()
	size, err := io.Copy(tmpFile, io.TeeReader(io.LimitReader(resp.Body, maxUpgradeDownload+1), hasher))
	if err != nil {
		return "", fmt.Errorf("download %s: %w", sourceURL, err)
	}
	if size > maxUpgradeDownload {
		return "", fmt.Errorf("download %s: exceeds %d byte limit", sourceURL, int64(maxUpgradeDownload))
	}
	if size < 4 {
		return "", fmt.Errorf("download %s: binary too small (%d bytes)", sourceURL, size)
	}
	header := make([]byte, 4)
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(tmpFile, header); err != nil {
		return "", fmt.Errorf("read binary header: %w", err)
	}
	if header[0] != 0x7f || header[1] != 'E' || header[2] != 'L' || header[3] != 'F' {
		return "", fmt.Errorf("downloaded agent %s is not a valid Linux ELF executable", assetName)
	}
	if err := tmpFile.Sync(); err != nil {
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", err
	}
	installed = true
	computed := hex.EncodeToString(hasher.Sum(nil))
	if !sha256Equal(expectedHex, computed) {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("checksum mismatch for %s: expected %s, got %s", assetName, expectedHex, computed)
	}
	return tmpPath, nil
}

func replaceUpgradeExecutable(goos, tmpPath, targetPath string) error {
	if goos != "windows" {
		if err := os.Chmod(tmpPath, 0755); err != nil {
			return err
		}
		return os.Rename(tmpPath, targetPath)
	}
	info, err := os.Stat(targetPath)
	if errors.Is(err, os.ErrNotExist) {
		return os.Rename(tmpPath, targetPath)
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("target is not a regular file")
	}
	old := targetPath + ".old"
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(targetPath, old); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return errors.Join(err, os.Rename(old, targetPath))
	}
	_ = os.Remove(old)
	return nil
}
func normalizeUpgradeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == "latest" {
		return "latest"
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	return v
}

func releaseBaseURL(targetVersion string) string {
	if targetVersion == "latest" {
		return "https://github.com/lilfrogdev/vulnfrog/releases/latest/download"
	}
	return "https://github.com/lilfrogdev/vulnfrog/releases/download/" + targetVersion
}

func resolveUpgradeAssetURL(override, base, asset string) string {
	override = strings.TrimRight(strings.TrimSpace(override), "/")
	if override == "" {
		return appendURLPath(base, asset)
	}
	if u, err := url.Parse(override); err == nil && u.Scheme != "" {
		if path.Base(strings.TrimRight(u.Path, "/")) == asset {
			return u.String()
		}
		return appendURLPath(override, asset)
	}
	if strings.HasSuffix(override, asset) {
		return override
	}
	return override + "/" + asset
}

func checksumBaseURL(override, base, asset string) string {
	override = strings.TrimRight(strings.TrimSpace(override), "/")
	if override == "" {
		return base
	}
	if u, err := url.Parse(override); err == nil && u.Scheme != "" {
		if path.Base(strings.TrimRight(u.Path, "/")) == asset {
			u.Path = path.Dir(strings.TrimRight(u.Path, "/"))
			return u.String()
		}
		return u.String()
	}
	if strings.HasSuffix(override, asset) {
		if idx := strings.LastIndex(override, "/"); idx > 0 {
			return override[:idx]
		}
	}
	return override
}

func appendURLPath(raw, segment string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return strings.TrimRight(raw, "/") + "/" + segment
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + segment
	u.RawPath = ""
	return u.String()
}

func supportedUpgradePlatform(goos, goarch string) bool {
	if goos != "linux" && goos != "darwin" && goos != "windows" {
		return false
	}
	return goarch == "amd64" || goarch == "arm64"
}

func upgradeHTTPClient(insecure, allowPlainHTTP bool, tlsMinVersion ...uint16) *http.Client {
	minVer := uint16(tls.VersionTLS12)
	if len(tlsMinVersion) > 0 && tlsMinVersion[0] != 0 {
		minVer = tlsMinVersion[0]
	}
	tlsConfig := netutil.ClientTLSConfigWithMinVersion(minVer)
	if insecure {
		tlsConfig.InsecureSkipVerify = true
	}
	return &http.Client{
		Timeout:   upgradeClientTimeout,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("upgrade: stopped after 10 redirects")
			}
			if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme == "http" {
				return fmt.Errorf("upgrade: refusing HTTPS->HTTP redirect to %s", req.URL.Redacted())
			}
			return validateUpgradeURL(req.URL.String(), allowPlainHTTP)
		},
	}
}

func upgradeHTTPClientWithTag(insecure, allowPlainHTTP bool, releaseTag *string, tlsMinVersion ...uint16) *http.Client {
	client := upgradeHTTPClient(insecure, allowPlainHTTP, tlsMinVersion...)
	baseCheck := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := baseCheck(req, via); err != nil {
			return err
		}
		if releaseTag != nil {
			for _, previous := range via {
				if previous != nil && previous.URL != nil {
					captureReleaseTagFromPath(previous.URL.Path, releaseTag)
				}
			}
			if req != nil && req.URL != nil {
				captureReleaseTagFromPath(req.URL.Path, releaseTag)
			}
		}
		return nil
	}
	return client
}

func captureReleaseTagFromURLString(raw string, out *string) {
	if out == nil || raw == "" {
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	captureReleaseTagFromPath(u.Path, out)
}

func captureReleaseTagFromPath(p string, out *string) {
	if out == nil {
		return
	}
	const marker = "/releases/download/"
	search := p
	for {
		idx := strings.Index(search, marker)
		if idx < 0 {
			return
		}
		rest := search[idx+len(marker):]
		seg := rest
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			seg = rest[:slash]
		}
		if strings.HasPrefix(seg, "v") {
			if _, err := version.ParseSemver(seg); err == nil {
				*out = seg
			}
		}
		if len(seg) >= len(rest) {
			return
		}
		search = rest[len(seg):]
	}
}

func validateUpgradeURL(raw string, allowPlainHTTP bool) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse URL %q: %w", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q in %q", parsed.Scheme, raw)
	}
	if parsed.Host == "" {
		return fmt.Errorf("missing host in %q", raw)
	}
	if parsed.Scheme == "http" && !allowPlainHTTP && !netutil.IsLoopbackHost(parsed.Hostname()) {
		return fmt.Errorf("upgrade: refusing plaintext http URL %q (use https or pass --sha256)", parsed.Redacted())
	}
	return nil
}

func fetchReleaseAssetBounded(ctx context.Context, client *http.Client, sourceURL string, limit int64, allowPlainHTTP bool) ([]byte, error) {
	data, found, err := fetchOptionalReleaseAsset(ctx, client, sourceURL, limit, allowPlainHTTP)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%s: 404 Not Found", sourceURL)
	}
	return data, nil
}

func fetchOptionalReleaseAsset(ctx context.Context, client *http.Client, sourceURL string, limit int64, allowPlainHTTP bool) ([]byte, bool, error) {
	if err := validateUpgradeURL(sourceURL, allowPlainHTTP); err != nil {
		return nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return nil, false, fmt.Errorf("%s: %s: %s", sourceURL, resp.Status, strings.TrimSpace(string(body)))
	}
	data, err := releaseverify.ReadAllBounded(resp.Body, limit)
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", sourceURL, err)
	}
	if len(data) == 0 {
		return nil, false, fmt.Errorf("%s: empty response", sourceURL)
	}
	return data, true, nil
}

func validSHA256Hex(digest string) bool {
	if len(digest) != 64 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func sha256Equal(expectedHex, computedHex string) bool {
	expected, expectedErr := hex.DecodeString(expectedHex)
	computed, computedErr := hex.DecodeString(computedHex)
	if expectedErr != nil || computedErr != nil {
		return false
	}
	return subtle.ConstantTimeCompare(expected, computed) == 1
}

func verifyCLIUpgradeMagic(goos string, header []byte) error {
	if goos == "windows" {
		if len(header) >= 2 && string(header[:2]) == "MZ" {
			return nil
		}
		return errors.New("downloaded binary is not a valid PE executable")
	}
	if len(header) < 4 {
		return errors.New("downloaded binary is too short to identify")
	}
	switch goos {
	case "linux":
		if header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F' {
			return nil
		}
		return errors.New("downloaded binary is not a valid ELF executable")
	case "darwin":
		if isMachOMagic([4]byte{header[0], header[1], header[2], header[3]}) {
			return nil
		}
		return errors.New("downloaded binary is not a valid Mach-O executable")
	default:
		return fmt.Errorf("unsupported platform %s", goos)
	}
}

func isMachOMagic(magic [4]byte) bool {
	switch magic {
	case [4]byte{0xcf, 0xfa, 0xed, 0xfe},
		[4]byte{0xfe, 0xed, 0xfa, 0xcf},
		[4]byte{0xce, 0xfa, 0xed, 0xfe},
		[4]byte{0xfe, 0xed, 0xfa, 0xce},
		[4]byte{0xca, 0xfe, 0xba, 0xbe},
		[4]byte{0xbe, 0xba, 0xfe, 0xca}:
		return true
	}
	return false
}

func downloadCLIBinary(ctx context.Context, client *http.Client, sourceURL, dir string, allowPlainHTTP bool) (tmpPath, digest string, size int64, err error) {
	if err := validateUpgradeURL(sourceURL, allowPlainHTTP); err != nil {
		return "", "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return "", "", 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return "", "", 0, fmt.Errorf("download %s: %s: %s", sourceURL, resp.Status, strings.TrimSpace(string(body)))
	}

	tmpFile, err := os.CreateTemp(dir, ".vulnfrog-upgrade-*")
	if err != nil {
		return "", "", 0, err
	}
	tmpPath = tmpFile.Name()
	cleanupPath := tmpPath
	installed := false
	defer func() {
		if !installed {
			_ = tmpFile.Close()
			_ = os.Remove(cleanupPath)
		}
	}()

	hasher := sha256.New()
	size, err = io.Copy(tmpFile, io.TeeReader(io.LimitReader(resp.Body, maxUpgradeDownload+1), hasher))
	if err != nil {
		return "", "", 0, fmt.Errorf("download %s: %w", sourceURL, err)
	}
	if size > maxUpgradeDownload {
		return "", "", 0, fmt.Errorf("download %s: exceeds %d byte limit", sourceURL, int64(maxUpgradeDownload))
	}
	if size < minCLIBinaryBytes {
		return "", "", 0, fmt.Errorf("download %s: binary too small (%d bytes)", sourceURL, size)
	}

	header := make([]byte, 4)
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return "", "", 0, err
	}
	if _, err := io.ReadFull(tmpFile, header); err != nil {
		return "", "", 0, fmt.Errorf("read binary header: %w", err)
	}
	if err := verifyCLIUpgradeMagic(cliUpgradeGOOS, header); err != nil {
		return "", "", 0, err
	}
	if err := tmpFile.Sync(); err != nil {
		return "", "", 0, err
	}
	if err := tmpFile.Close(); err != nil {
		return "", "", 0, err
	}
	installed = true
	return tmpPath, hex.EncodeToString(hasher.Sum(nil)), size, nil
}
