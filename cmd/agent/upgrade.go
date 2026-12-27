package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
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
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	maxUpgradeDownload       = 128 << 20
	maxChecksumsBytes        = 256 << 10
	maxUpgradeBundleBytes    = 256 << 10
	maxSmokeTestOutputBytes  = 4 << 10
	maxUpgradeConfigBytes    = 1 << 20
	minAgentBinaryBytes      = 64
	upgradeClientTimeout     = 2 * time.Minute
	upgradeMetadataTimeout   = 15 * time.Second
	upgradeDownloadTimeout   = 90 * time.Second
	upgradeSmokeTimeout      = 5 * time.Second
	upgradeCosignTimeout     = 20 * time.Second
	upgradeRestartTimeout    = 30 * time.Second
	upgradeServiceTimeout    = 10 * time.Second
	upgradeLockFileName      = "upgrade.lock"
	upgradeStateFileName     = "state.json"
	upgradeCosignCacheSubdir = "cosign-cache"
)

var upgradeWaveDelays = map[string]time.Duration{
	"canary":   0,
	"standard": 24 * time.Hour,
	"late":     72 * time.Hour,
}

var defaultUpgradeConfigPath = "/etc/vulnfrog/agent.yaml"
var defaultUpgradeStateDir = "/var/lib/vulnfrog-agent-upgrade"
var defaultManagedAgentTarget = "/usr/local/bin/vulnfrog-agent"
var agentReleaseBaseURL = releaseBaseURL
var errUpgradeNotFound = errors.New("404 Not Found")

var defaultAgentUpgradeRunCmd = func(name string, args ...string) error { return exec.Command(name, args...).Run() }
var agentUpgradeRunCmd = defaultAgentUpgradeRunCmd
var agentUpgradeLookPath = exec.LookPath
var agentUpgradeGOOS = runtime.GOOS
var agentUpgradeCurrentVersion = version.Version
var agentUpgradeNow = time.Now
var agentUpgradeHealthPollInterval = 500 * time.Millisecond
var agentUpgradeSmokeTest = defaultAgentUpgradeSmokeTest
var agentUpgradeServiceInspect = defaultAgentUpgradeServiceInspect
var agentUpgradeInspectTarget = defaultManagedAgentTarget
var agentUpgradeSystemctlIsActive = defaultAgentUpgradeSystemctlIsActive
var agentUpgradeSystemctlRestart = defaultAgentUpgradeSystemctlRestart
var agentUpgradeStrictPathChecks = defaultUpgradeStrictPathChecks()
var agentUpgradeEnforceOwnership = defaultUpgradeEnforceOwnership()

type agentUpgradeServiceStatus struct {
	Active            bool
	MainPID           int
	NRestarts         int
	StartMono         uint64
	ExeStaleOrDeleted bool
}

type failedReleaseRecord struct {
	Version  string    `json:"version"`
	FailedAt time.Time `json:"failed_at"`
	Reason   string    `json:"reason"`
}

type pendingUpgradeTx struct {
	FromVersion     string    `json:"from_version"`
	ToVersion       string    `json:"to_version"`
	TargetPath      string    `json:"target_path"`
	BackupPath      string    `json:"backup_path"`
	BinarySHA256    string    `json:"binary_sha256"`
	StartedAt       time.Time `json:"started_at"`
	PreMainPID      int       `json:"pre_main_pid,omitempty"`
	PreStartMono    uint64    `json:"pre_start_mono,omitempty"`
	RollbackPending bool      `json:"rollback_pending,omitempty"`
}

type upgradeState struct {
	FailedDigests map[string]failedReleaseRecord `json:"failed_digests,omitempty"`
	PendingTx     *pendingUpgradeTx              `json:"pending_tx,omitempty"`
}

func newUpgradeState() *upgradeState {
	return &upgradeState{FailedDigests: map[string]failedReleaseRecord{}}
}

func (s *upgradeState) recordFailure(digest, versionLabel, reason string) {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if s == nil || digest == "" {
		return
	}
	if s.FailedDigests == nil {
		s.FailedDigests = map[string]failedReleaseRecord{}
	}
	s.FailedDigests[digest] = failedReleaseRecord{
		Version:  versionLabel,
		FailedAt: agentUpgradeNow().UTC(),
		Reason:   reason,
	}
}

func loadUpgradeState(stateDir string) (*upgradeState, error) {
	state := newUpgradeState()
	raw, err := os.ReadFile(filepath.Join(stateDir, upgradeStateFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return state, nil
	}
	if err := json.Unmarshal(raw, state); err != nil {
		return nil, err
	}
	if state.FailedDigests == nil {
		state.FailedDigests = map[string]failedReleaseRecord{}
	}
	return state, nil
}

func saveUpgradeState(stateDir string, state *upgradeState) error {
	if state == nil {
		return errors.New("upgrade state is nil")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(stateDir, ".state.json-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, filepath.Join(stateDir, upgradeStateFileName)); err != nil {
		return err
	}
	cleanup = false
	return releaseverify.SyncDir(stateDir)
}

func runUpgrade(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)
	versionFlag := fs.String("version", "latest", "target version (latest or vX.Y.Z)")
	downloadURL := fs.String("download-url", "", "release download base URL or direct asset URL")
	checksumsURL := fs.String("checksums-url", "", "override SHA256SUMS URL")
	explicitSHA := fs.String("sha256", "", "explicit expected SHA-256 digest")
	targetFlag := fs.String("target", "", "path to the agent binary to replace")
	dryRun := fs.Bool("dry-run", false, "verify the download without replacing the target")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification")
	tlsMinVersion := fs.String("tls-min-version", "", "minimum TLS version for upgrade HTTPS connections (1.2 or 1.3)")
	verify := fs.Bool("verify-signature", false, "require Cosign verification of SHA256SUMS")
	restart := fs.Bool("restart", false, "restart vulnfrog-agent after upgrading")
	configPath := fs.String("config", defaultUpgradeConfigPath, "agent configuration for server discovery")
	fromServer := fs.Bool("from-server", false, "strictly fetch from the configured server /agent/ mirror")
	auto := fs.Bool("auto", false, "Linux-only non-interactive auto-upgrade mode")
	releasePubKeyFlag := fs.String("release-pubkey", "", "ECDSA P-256 release public key PEM file path or inline PEM")
	waveFlag := fs.String("wave", "", "auto-upgrade rollout wave (canary, standard, late)")
	allowDowngrade := fs.Bool("allow-downgrade", false, "allow a manual downgrade")
	rollbackOnFail := fs.Bool("rollback-on-fail", false, "roll back if post-restart health verification fails")
	healthTimeout := fs.Duration("health-timeout", 15*time.Second, "post-restart health stability window")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "upgrade: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	set := setFlags(fs)
	if *healthTimeout <= 0 {
		fmt.Fprintln(stderr, "upgrade: --health-timeout must be greater than zero")
		return 2
	}
	if set["wave"] {
		if _, err := config.ValidateAutoUpgradeWave(*waveFlag); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 2
		}
	}
	if *auto {
		*fromServer = true
		*rollbackOnFail = true
	}
	if *rollbackOnFail {
		if set["restart"] && !*restart {
			fmt.Fprintln(stderr, "upgrade: --rollback-on-fail implies --restart; refusing --restart=false")
			return 2
		}
		*restart = true
	}
	tlsMinOverride := ""
	if set["tls-min-version"] {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(*tlsMinVersion)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 2
		}
		tlsMinOverride = normalized
	}
	tlsEnvOverride := ""
	if envTLS, envTLSMinSet := os.LookupEnv("VULNFROG_AGENT_TLS_MIN_VERSION"); envTLSMinSet {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(envTLS)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: VULNFROG_AGENT_TLS_MIN_VERSION: %v\n", err)
			return 1
		}
		tlsEnvOverride = normalized
	}
	if !supportedUpgradePlatform(runtime.GOOS, runtime.GOARCH) {
		fmt.Fprintf(stderr, "upgrade: unsupported platform %s/%s\n", runtime.GOOS, runtime.GOARCH)
		return 1
	}
	asset := fmt.Sprintf("vulnfrog-agent-%s-%s", runtime.GOOS, runtime.GOARCH)
	targetVersion := normalizeUpgradeVersion(*versionFlag)
	expected := strings.ToLower(strings.TrimSpace(*explicitSHA))

	if *auto {
		if agentUpgradeGOOS != "linux" {
			fmt.Fprintf(stderr, "upgrade: --auto requires Linux (got %s)\n", agentUpgradeGOOS)
			return 1
		}
		if *insecure {
			fmt.Fprintln(stderr, "upgrade: --auto cannot be combined with --insecure")
			return 2
		}
		if set["sha256"] || expected != "" {
			fmt.Fprintln(stderr, "upgrade: --auto cannot be combined with --sha256")
			return 2
		}
		if *allowDowngrade {
			fmt.Fprintln(stderr, "upgrade: --auto cannot be combined with --allow-downgrade")
			return 2
		}
		if set["download-url"] || strings.TrimSpace(*downloadURL) != "" {
			fmt.Fprintln(stderr, "upgrade: --auto cannot be combined with --download-url")
			return 2
		}
		if set["checksums-url"] || strings.TrimSpace(*checksumsURL) != "" {
			fmt.Fprintln(stderr, "upgrade: --auto cannot be combined with --checksums-url")
			return 2
		}
		if set["version"] && targetVersion != "latest" {
			fmt.Fprintln(stderr, "upgrade: --auto cannot be combined with an explicit --version")
			return 2
		}
		if set["target"] {
			fmt.Fprintln(stderr, "upgrade: --auto cannot be combined with --target")
			return 2
		}
	}
	if *fromServer && !*auto {
		if *insecure {
			fmt.Fprintln(stderr, "upgrade: --from-server cannot be combined with --insecure")
			return 2
		}
		if set["sha256"] || expected != "" {
			fmt.Fprintln(stderr, "upgrade: --from-server cannot be combined with --sha256")
			return 2
		}
		if set["download-url"] || strings.TrimSpace(*downloadURL) != "" {
			fmt.Fprintln(stderr, "upgrade: --from-server cannot be combined with --download-url")
			return 2
		}
		if set["checksums-url"] || strings.TrimSpace(*checksumsURL) != "" {
			fmt.Fprintln(stderr, "upgrade: --from-server cannot be combined with --checksums-url")
			return 2
		}
		if set["version"] && targetVersion != "latest" {
			fmt.Fprintln(stderr, "upgrade: --from-server cannot be combined with an explicit --version")
			return 2
		}
	}
	if *rollbackOnFail && (set["sha256"] || expected != "") {
		fmt.Fprintln(stderr, "upgrade: --rollback-on-fail cannot be combined with --sha256; cryptographic verification is required")
		return 2
	}
	if *insecure && expected == "" {
		fmt.Fprintln(stderr, "upgrade: --insecure requires --sha256; refusing to auto-trust SHA256SUMS fetched over an unverified TLS connection")
		return 1
	}
	if *verify && expected != "" {
		fmt.Fprintln(stderr, "upgrade: --verify-signature cannot be combined with --sha256")
		return 2
	}
	if expected != "" && !validSHA256Hex(expected) {
		fmt.Fprintf(stderr, "upgrade: invalid SHA-256 digest %q\n", expected)
		return 1
	}
	if expected == "" && strings.TrimSpace(*checksumsURL) != "" {
		if err := validateUpgradeURL(strings.TrimSpace(*checksumsURL), false); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
	}
	ctx := context.Background()
	allowPlainHTTP := expected != ""
	explicitConfig := set["config"]
	isDirectUpgrade := strings.TrimSpace(*downloadURL) != "" || targetVersion != "latest" || *verify || strings.TrimSpace(*checksumsURL) != "" || expected != ""
	hasExplicitTLSMin := tlsMinOverride != "" || tlsEnvOverride != ""
	ignoreConfigPermErr := !explicitConfig && isDirectUpgrade && hasExplicitTLSMin
	trustOptsStrict := releaseverify.FileTrustOptions{
		RequireTrustedPath: agentUpgradeStrictPathChecks,
		EnforceOwnership:   agentUpgradeEnforceOwnership,
	}
	cfg := config.DefaultAgentConfig()
	configLoaded := false
	if *auto {
		if strings.TrimSpace(*configPath) == "" {
			fmt.Fprintf(stderr, "upgrade: cannot load config %q: empty path\n", *configPath)
			return 1
		}
		raw, err := releaseverify.ReadRegularFileNoFollow(*configPath, maxUpgradeConfigBytes, trustOptsStrict)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: cannot load config %q: %v\n", *configPath, err)
			return 1
		}
		loaded, err := config.LoadAgentConfigFromBytesWithEnv(raw)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: cannot load config %q: %v\n", *configPath, err)
			return 1
		}
		cfg = loaded
		configLoaded = true
	} else if *configPath == "" {
		if explicitConfig {
			fmt.Fprintf(stderr, "upgrade: cannot load config %q: empty path\n", *configPath)
			return 1
		}
	} else if loaded, err := config.LoadAgentConfig(*configPath); err != nil {
		if explicitConfig || (!errors.Is(err, os.ErrNotExist) && !(ignoreConfigPermErr && errors.Is(err, os.ErrPermission))) {
			if !explicitConfig && isDirectUpgrade && !hasExplicitTLSMin && errors.Is(err, os.ErrPermission) {
				fmt.Fprintf(stderr, "upgrade: cannot load config %q: %v (run with permission to read it or pass --tls-min-version explicitly)\n", *configPath, err)
			} else {
				fmt.Fprintf(stderr, "upgrade: cannot load config %q: %v\n", *configPath, err)
			}
			return 1
		}
	} else {
		cfg = loaded
		configLoaded = true
	}
	if *auto && !cfg.AutoUpgrade {
		fmt.Fprintln(stdout, "auto-upgrade disabled in agent config (set auto_upgrade: true to opt in)")
		return 0
	}
	tlsMinRaw := cfg.TLSMinVersion
	if tlsEnvOverride != "" {
		tlsMinRaw = tlsEnvOverride
	}
	if tlsMinOverride != "" {
		tlsMinRaw = tlsMinOverride
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(tlsMinRaw)
	if err != nil {
		fmt.Fprintf(stderr, "upgrade: %v\n", err)
		return 2
	}
	pubKeySpec, pubKeySet := resolveUpgradeReleasePubKey(strings.TrimSpace(*releasePubKeyFlag), set["release-pubkey"], cfg)
	if pubKeySet && (set["sha256"] || expected != "") {
		fmt.Fprintln(stderr, "upgrade: --sha256 cannot be combined with a configured release public key; cryptographic signature verification is required")
		return 2
	}
	serverURL := upgradeConfiguredServerURL(cfg, configLoaded)
	hubBaseForClassify := hubBaseURLFromServer(serverURL)
	hubBase := ""
	if serverURL != "" && validateUpgradeURL(serverURL, allowPlainHTTP) == nil {
		if normalized, err := netutil.ValidateBaseURL(serverURL); err == nil {
			hubBase = appendURLPath(normalized, "agent")
		}
	}
	hubKeyStrict := *fromServer
	if !hubKeyStrict && hubBaseForClassify != "" {
		downloadOverride := strings.TrimSpace(*downloadURL)
		checksumsOverride := strings.TrimSpace(*checksumsURL)
		if downloadOverride != "" {
			hubKeyStrict = isHubMirrorURL(resolveUpgradeAssetURL(downloadOverride, "", asset), hubBaseForClassify)
		}
		if !hubKeyStrict && checksumsOverride != "" {
			hubKeyStrict = isHubMirrorURL(checksumsOverride, hubBaseForClassify)
		}
		if !hubKeyStrict && hubBase != "" && downloadOverride == "" && checksumsOverride == "" && !set["checksums-url"] && targetVersion == "latest" && !*verify && expected == "" {
			hubKeyStrict = true
		}
	}
	var releasePub *ecdsa.PublicKey
	if pubKeySet {
		opts := releaseverify.FileTrustOptions{}
		if hubKeyStrict {
			opts = trustOptsStrict
		}
		pub, err := releaseverify.LoadReleasePublicKey(pubKeySpec, opts)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: load release public key: %v\n", err)
			return 1
		}
		releasePub = pub
	}
	var currentSemver version.Semver
	currentSemverReady := false
	loadCurrentSemver := func() error {
		if currentSemverReady {
			return nil
		}
		parsed, err := version.ParseSemver(agentUpgradeCurrentVersion)
		if err != nil {
			return fmt.Errorf("invalid current agent version %q: %w", agentUpgradeCurrentVersion, err)
		}
		currentSemver = parsed
		currentSemverReady = true
		return nil
	}
	if *fromServer || *rollbackOnFail {
		if err := loadCurrentSemver(); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
	}
	targetPath := ""
	if *auto {
		abs, err := filepath.Abs(defaultManagedAgentTarget)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: resolve managed target: %v\n", err)
			return 1
		}
		targetPath = filepath.Clean(abs)
	} else {
		targetPath = strings.TrimSpace(*targetFlag)
		if targetPath == "" {
			exe, err := os.Executable()
			if err != nil {
				fmt.Fprintf(stderr, "upgrade: resolve executable: %v\n", err)
				return 1
			}
			targetPath = exe
		}
		canonical, err := canonicalizeUpgradeTarget(targetPath)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: resolve target: %v\n", err)
			return 1
		}
		targetPath = canonical
	}
	stageDir := filepath.Dir(targetPath)
	if *dryRun {
		stageDir = os.TempDir()
	}
	managedTarget := false
	if canonicalTarget, err := canonicalizeUpgradeTarget(targetPath); err == nil {
		if canonicalDefault, err := canonicalizeUpgradeTarget(defaultManagedAgentTarget); err == nil {
			managedTarget = canonicalTarget == canonicalDefault
		}
	}
	needsLock := !*dryRun && (*auto || *fromServer || *rollbackOnFail || managedTarget)
	if needsLock {
		releaseLock, acquired, err := acquireUpgradeLock(defaultUpgradeStateDir)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		if !acquired {
			fmt.Fprintln(stdout, "another upgrade is already in progress")
			return 0
		}
		defer releaseLock()
	}
	state := newUpgradeState()
	if *auto || *rollbackOnFail {
		loaded, err := loadUpgradeState(defaultUpgradeStateDir)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: load upgrade state: %v\n", err)
			return 1
		}
		state = loaded
	}
	if *rollbackOnFail && !*dryRun {
		code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, *healthTimeout)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return code
		}
	}
	if *auto && !*dryRun {
		if err := verifyManagedUpgradeTarget(targetPath); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		active, err := agentUpgradeSystemctlIsActive()
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: check vulnfrog-agent service: %v\n", err)
			return 1
		}
		if !active {
			fmt.Fprintln(stdout, "vulnfrog-agent is not active; skipping automatic upgrade")
			return 0
		}
	}

	var (
		hintSemver         version.Semver
		hasHint            bool
		tmpPath            string
		computed           string
		size               int64
		assetURL           string
		targetVersionLabel = targetVersion
		hubAuthenticated   bool
	)
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	if *fromServer {
		server := serverURL
		if server == "" {
			fmt.Fprintln(stderr, "upgrade: server_url is required for --from-server")
			return 1
		}
		baseServer, err := netutil.ValidateBaseURL(server)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: invalid server_url: %v\n", err)
			return 1
		}
		if err := validateUpgradeURL(baseServer, false); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		serverBase := appendURLPath(baseServer, "agent")
		client := strictMirrorHTTPClient(tlsMinVer)
		meta, err := fetchAgentVersionMeta(ctx, client, appendURLPath(serverBase, "version"))
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		hintSemver, err = validateAgentVersionMeta(meta)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		hasHint = true
		targetVersionLabel = hintSemver.Canonical()
		if *auto && !currentSemver.IsPrerelease() && hintSemver.IsPrerelease() {
			fmt.Fprintf(stdout, "skipping prerelease %s on stable %s\n", hintSemver.Canonical(), currentSemver.Canonical())
			return 0
		}
		if !*allowDowngrade && !*dryRun {
			cmp := version.CompareSemver(hintSemver, currentSemver)
			if cmp == 0 {
				fmt.Fprintf(stdout, "already up to date (%s)\n", hintSemver.Canonical())
				return 0
			}
			if cmp < 0 {
				fmt.Fprintf(stderr, "upgrade: refusing downgrade from %s to %s\n", currentSemver.Canonical(), hintSemver.Canonical())
				return 1
			}
		}
		if *auto || set["wave"] {
			wave, err := resolveUpgradeWave(*waveFlag, set["wave"], cfg)
			if err != nil {
				fmt.Fprintf(stderr, "upgrade: %v\n", err)
				return 2
			}
			delay := upgradeWaveDelays[wave]
			if delay > 0 {
				published, err := time.Parse(time.RFC3339, strings.TrimSpace(meta.PublishedAt))
				if err != nil {
					fmt.Fprintf(stdout, "deferring upgrade to %s: wave %s requires a valid published_at timestamp\n", hintSemver.Canonical(), wave)
					return 0
				}
				if agentUpgradeNow().Sub(published) < delay {
					fmt.Fprintf(stdout, "deferring upgrade to %s: wave %s requires %s after publication\n", hintSemver.Canonical(), wave, delay)
					return 0
				}
			}
		}
		sumsURL, err := withGenerationQuery(appendURLPath(serverBase, "SHA256SUMS"), meta.Generation)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		assetURL, err = withGenerationQuery(appendURLPath(serverBase, asset), meta.Generation)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		sumsRaw, err := fetchSumsWithContext(ctx, client, sumsURL)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: fetch checksums: %v\n", err)
			return 1
		}
		if releasePub != nil {
			headerSemver, err := verifyECDSASums(ctx, client, sumsURL, sumsRaw, releasePub)
			if err != nil {
				fmt.Fprintf(stderr, "upgrade: %v\n", err)
				return 1
			}
			if version.CompareSemver(headerSemver, hintSemver) != 0 {
				fmt.Fprintf(stderr, "upgrade: signed release header %s does not match server version %s\n", headerSemver.Canonical(), hintSemver.Canonical())
				return 1
			}
			if !*allowDowngrade && version.CompareSemver(headerSemver, currentSemver) <= 0 {
				fmt.Fprintf(stderr, "upgrade: signed release header %s is not newer than current version %s\n", headerSemver.Canonical(), currentSemver.Canonical())
				return 1
			}
		} else {
			if _, err := verifySHA256SumsWithCosign(ctx, client, sumsURL, sumsRaw, hintSemver, true, true, *auto, *dryRun); err != nil {
				fmt.Fprintf(stderr, "upgrade: %v\n", err)
				return 1
			}
		}
		digest, err := releaseverify.ParseSHA256SumsStrict(sumsRaw, asset)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		expected = digest
		if *auto && state != nil {
			if rec, ok := state.FailedDigests[expected]; ok {
				fmt.Fprintf(stdout, "skipping previously failed release %s (%s)\n", rec.Version, expected)
				return 0
			}
		}
		downloadCtx, cancel := context.WithTimeout(ctx, upgradeDownloadTimeout)
		tmpPath, computed, size, err = downloadAgentBinary(downloadCtx, client, assetURL, stageDir, false)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
	} else {
		isHubSource := false
		if hubBase != "" && strings.TrimSpace(*downloadURL) == "" && !set["checksums-url"] && !set["sha256"] && targetVersion == "latest" && !*verify {
			hubClient := strictMirrorHTTPClient(tlsMinVer)
			meta, versionErr := fetchAgentVersionMeta(ctx, hubClient, appendURLPath(hubBase, "version"))
			if versionErr != nil {
				if !errors.Is(versionErr, errUpgradeNotFound) {
					fmt.Fprintf(stderr, "upgrade: %v\n", versionErr)
					return 1
				}
			} else {
				parsed, err := validateAgentVersionMeta(meta)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				hintSemver = parsed
				hasHint = true
				targetVersionLabel = hintSemver.Canonical()
				if !*allowDowngrade && !*dryRun {
					if err := loadCurrentSemver(); err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
					cmp := version.CompareSemver(hintSemver, currentSemver)
					if cmp == 0 {
						fmt.Fprintf(stdout, "already up to date (%s)\n", hintSemver.Canonical())
						return 0
					}
					if cmp < 0 {
						fmt.Fprintf(stderr, "upgrade: refusing downgrade from %s to %s\n", currentSemver.Canonical(), hintSemver.Canonical())
						return 1
					}
				}
				sumsURL, err := withGenerationQuery(appendURLPath(hubBase, "SHA256SUMS"), meta.Generation)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				assetCandidate, err := withGenerationQuery(appendURLPath(hubBase, asset), meta.Generation)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				sumsRaw, err := fetchSumsWithContext(ctx, hubClient, sumsURL)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: fetch checksums: %v\n", err)
					return 1
				}
				if releasePub != nil {
					headerSemver, err := verifyECDSASums(ctx, hubClient, sumsURL, sumsRaw, releasePub)
					if err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
					if version.CompareSemver(headerSemver, hintSemver) != 0 {
						fmt.Fprintf(stderr, "upgrade: signed release header %s does not match server version %s\n", headerSemver.Canonical(), hintSemver.Canonical())
						return 1
					}
				} else {
					if _, err := verifySHA256SumsWithCosign(ctx, hubClient, sumsURL, sumsRaw, hintSemver, true, true, *auto, *dryRun); err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
				}
				digest, err := releaseverify.ParseSHA256SumsStrict(sumsRaw, asset)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				expected = digest
				assetURL = assetCandidate
				downloadCtx, cancel := context.WithTimeout(ctx, upgradeDownloadTimeout)
				tmpPath, computed, size, err = downloadAgentBinary(downloadCtx, hubClient, assetURL, stageDir, false)
				cancel()
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				isHubSource = true
				hubAuthenticated = true
			}
		}
		base := ""
		checksums := ""
		if !isHubSource {
			base = agentReleaseBaseURL(targetVersion)
			assetURL = resolveUpgradeAssetURL(*downloadURL, base, asset)
			checksums = strings.TrimSpace(*checksumsURL)
			if checksums == "" {
				checksums = appendURLPath(checksumBaseURL(*downloadURL, base, asset), "SHA256SUMS")
			}
		}
		explicitHub := !isHubSource && hubBaseForClassify != "" && (isHubMirrorURL(assetURL, hubBaseForClassify) || isHubMirrorURL(checksums, hubBaseForClassify))
		if explicitHub {
			if *insecure {
				fmt.Fprintln(stderr, "upgrade: --insecure cannot be used with a Hub mirror source")
				return 2
			}
			if set["sha256"] || expected != "" {
				fmt.Fprintln(stderr, "upgrade: --sha256 cannot be used with a Hub mirror source; cryptographic signature verification is required")
				return 2
			}
			if releasePub == nil {
				if _, err := agentUpgradeLookPath("cosign"); err != nil {
					fmt.Fprintf(stderr, "upgrade: cosign required: %v\n", err)
					return 1
				}
			}
			hubClient := strictMirrorHTTPClient(tlsMinVer)
			if releasePub != nil {
				if targetVersion != "latest" {
					parsed, err := version.ParseSemver(targetVersion)
					if err != nil {
						fmt.Fprintf(stderr, "upgrade: invalid version %q: %v\n", targetVersion, err)
						return 1
					}
					hintSemver = parsed
					hasHint = true
				}
				sumsRaw, err := fetchSumsWithContext(ctx, hubClient, checksums)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: fetch checksums: %v\n", err)
					return 1
				}
				headerSemver, err := verifyECDSASums(ctx, hubClient, checksums, sumsRaw, releasePub)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				if hasHint && version.CompareSemver(headerSemver, hintSemver) != 0 {
					fmt.Fprintf(stderr, "upgrade: signed release header %s does not match requested version %s\n", headerSemver.Canonical(), hintSemver.Canonical())
					return 1
				}
				hintSemver = headerSemver
				hasHint = true
				targetVersionLabel = headerSemver.Canonical()
				if err := loadCurrentSemver(); err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				if !*allowDowngrade && !*dryRun && version.CompareSemver(headerSemver, currentSemver) <= 0 {
					fmt.Fprintf(stderr, "upgrade: signed release header %s is not newer than current version %s\n", headerSemver.Canonical(), currentSemver.Canonical())
					return 1
				}
				digest, err := releaseverify.ParseSHA256SumsStrict(sumsRaw, asset)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				expected = digest
				downloadCtx, cancel := context.WithTimeout(ctx, upgradeDownloadTimeout)
				tmpPath, computed, size, err = downloadAgentBinary(downloadCtx, hubClient, assetURL, stageDir, false)
				cancel()
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
			} else {
				if targetVersion != "latest" {
					parsed, err := version.ParseSemver(targetVersion)
					if err != nil {
						fmt.Fprintf(stderr, "upgrade: invalid version %q: %v\n", targetVersion, err)
						return 1
					}
					hintSemver = parsed
					hasHint = true
					targetVersionLabel = hintSemver.Canonical()
				} else {
					meta, err := fetchAgentVersionMeta(ctx, hubClient, appendURLPath(hubBaseForClassify, "version"))
					if err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
					parsed, err := validateAgentVersionMeta(meta)
					if err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
					hintSemver = parsed
					hasHint = true
					targetVersionLabel = hintSemver.Canonical()
					if !*allowDowngrade && !*dryRun {
						if err := loadCurrentSemver(); err != nil {
							fmt.Fprintf(stderr, "upgrade: %v\n", err)
							return 1
						}
						cmp := version.CompareSemver(hintSemver, currentSemver)
						if cmp == 0 {
							fmt.Fprintf(stdout, "already up to date (%s)\n", hintSemver.Canonical())
							return 0
						}
						if cmp < 0 {
							fmt.Fprintf(stderr, "upgrade: refusing downgrade from %s to %s\n", currentSemver.Canonical(), hintSemver.Canonical())
							return 1
						}
					}
					checksums, err = withGenerationQuery(checksums, meta.Generation)
					if err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
					assetURL, err = withGenerationQuery(assetURL, meta.Generation)
					if err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
				}
				sumsRaw, err := fetchSumsWithContext(ctx, hubClient, checksums)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: fetch checksums: %v\n", err)
					return 1
				}
				if _, err := verifySHA256SumsWithCosign(ctx, hubClient, checksums, sumsRaw, hintSemver, true, true, *auto, *dryRun); err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				digest, err := releaseverify.ParseSHA256SumsStrict(sumsRaw, asset)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				expected = digest
				downloadCtx, cancel := context.WithTimeout(ctx, upgradeDownloadTimeout)
				tmpPath, computed, size, err = downloadAgentBinary(downloadCtx, hubClient, assetURL, stageDir, false)
				cancel()
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
			}
			isHubSource = true
			hubAuthenticated = true
		}
		if !isHubSource {
			client := upgradeHTTPClientRejectingHub(*insecure, allowPlainHTTP, hubBaseForClassify, tlsMinVer)
			if targetVersion != "latest" {
				if parsed, err := version.ParseSemver(targetVersion); err == nil {
					hintSemver = parsed
					hasHint = true
				}
			}
			if expected == "" {
				if err := validateUpgradeURL(checksums, allowPlainHTTP); err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				sumsRaw, err := fetchSumsWithContext(ctx, client, checksums)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: fetch checksums: %v\n", err)
					return 1
				}
				if releasePub != nil {
					headerSemver, err := verifyECDSASums(ctx, client, checksums, sumsRaw, releasePub)
					if err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
					if hasHint {
						if version.CompareSemver(headerSemver, hintSemver) != 0 {
							fmt.Fprintf(stderr, "upgrade: signed release header %s does not match requested version %s\n", headerSemver.Canonical(), hintSemver.Canonical())
							return 1
						}
					} else {
						hintSemver = headerSemver
						hasHint = true
					}
				} else if *verify || *rollbackOnFail {
					if _, err := verifySHA256SumsWithCosign(ctx, client, checksums, sumsRaw, hintSemver, hasHint, true, false, *dryRun); err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
				} else {
					if _, err := verifySHA256SumsWithCosign(ctx, client, checksums, sumsRaw, hintSemver, hasHint, false, false, *dryRun); err != nil {
						fmt.Fprintf(stderr, "upgrade: %v\n", err)
						return 1
					}
				}
				digest, err := releaseverify.ParseSHA256SumsStrict(sumsRaw, asset)
				if err != nil {
					fmt.Fprintf(stderr, "upgrade: %v\n", err)
					return 1
				}
				expected = digest
			}
			downloadCtx, cancel := context.WithTimeout(ctx, upgradeDownloadTimeout)
			tmpPath, computed, size, err = downloadAgentBinary(downloadCtx, client, assetURL, stageDir, allowPlainHTTP)
			cancel()
			if err != nil {
				fmt.Fprintf(stderr, "upgrade: %v\n", err)
				return 1
			}
		}
	}

	if !sha256Equal(expected, computed) {
		fmt.Fprintf(stderr, "upgrade: checksum mismatch: expected %s, got %s\n", expected, computed)
		return 1
	}
	if *dryRun {
		fmt.Fprintf(stdout, "verified %s (%d bytes)\n", assetURL, size)
		fmt.Fprintf(stdout, "target: %s\n", targetPath)
		fmt.Fprintf(stdout, "expected sha256: %s\n", expected)
		fmt.Fprintf(stdout, "computed sha256: %s\n", computed)
		fmt.Fprintln(stdout, "dry-run: target not modified")
		return 0
	}
	authenticated := *auto || *fromServer || *rollbackOnFail || hubAuthenticated
	if authenticated {
		if err := loadCurrentSemver(); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return failUpgradeSmoke(*auto, state, computed, targetVersionLabel, "set executable mode", err, stderr)
		}
		smokeCtx, cancel := context.WithTimeout(ctx, upgradeSmokeTimeout)
		out, err := agentUpgradeSmokeTest(smokeCtx, tmpPath)
		cancel()
		if err != nil {
			return failUpgradeSmoke(*auto, state, computed, targetVersionLabel, "smoke test", err, stderr)
		}
		stagedSemver, err := version.ExtractAgentVersionOutput(out)
		if err != nil {
			return failUpgradeSmoke(*auto, state, computed, targetVersionLabel, "parse smoke test version", err, stderr)
		}
		if !*allowDowngrade && version.CompareSemver(stagedSemver, currentSemver) <= 0 {
			return failUpgradeSmoke(*auto, state, computed, targetVersionLabel, "staged binary version", fmt.Errorf("%s is not newer than current version %s", stagedSemver.Canonical(), currentSemver.Canonical()), stderr)
		}
		if hasHint && version.CompareSemver(stagedSemver, hintSemver) != 0 {
			return failUpgradeSmoke(*auto, state, computed, targetVersionLabel, "staged binary version", fmt.Errorf("%s does not match expected version %s", stagedSemver.Canonical(), hintSemver.Canonical()), stderr)
		}
	}
	if *auto {
		raw, err := releaseverify.ReadRegularFileNoFollow(*configPath, maxUpgradeConfigBytes, trustOptsStrict)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: cannot reload config %q: %v\n", *configPath, err)
			return 1
		}
		reloaded, err := config.LoadAgentConfigFromBytesWithEnv(raw)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: cannot reload config %q: %v\n", *configPath, err)
			return 1
		}
		if !reloaded.AutoUpgrade {
			fmt.Fprintln(stdout, "auto-upgrade disabled in agent config (set auto_upgrade: true to opt in)")
			return 0
		}
		if reloaded.UpgradePubKeyConfigured != cfg.UpgradePubKeyConfigured ||
			strings.TrimSpace(reloaded.UpgradePubKey) != strings.TrimSpace(cfg.UpgradePubKey) ||
			reloaded.AutoUpgradeWave != cfg.AutoUpgradeWave {
			fmt.Fprintln(stderr, "upgrade: agent upgrade trust or wave policy changed concurrently; aborting swap")
			return 1
		}
	}
	if !*rollbackOnFail {
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			fmt.Fprintf(stderr, "upgrade: set executable mode: %v\n", err)
			return 1
		}
		if err := os.Rename(tmpPath, targetPath); err != nil {
			fmt.Fprintf(stderr, "upgrade: replace %s: %v\n", targetPath, err)
			return 1
		}
		if err := releaseverify.SyncDir(filepath.Dir(targetPath)); err != nil {
			fmt.Fprintf(stderr, "upgrade: sync %s: %v\n", filepath.Dir(targetPath), err)
			return 1
		}
		if *restart {
			if agentUpgradeGOOS != "linux" {
				fmt.Fprintln(stderr, "restart skipped: systemd restart requires Linux")
			} else {
				active, activeErr := agentUpgradeSystemctlIsActive()
				if activeErr == nil && active {
					if err := agentUpgradeSystemctlRestart(); err != nil {
						fmt.Fprintf(stderr, "upgrade: installed but restart failed: %v\n", err)
						return 1
					}
				} else {
					fmt.Fprintln(stderr, "vulnfrog-agent not restarted: not active")
				}
			}
		}
		fmt.Fprintf(stdout, "upgraded %s -> %s (%s)\n", version.Version, targetVersionLabel, targetPath)
		fmt.Fprintf(stdout, "verified sha256: %s\n", computed)
		return 0
	}
	backupPath := targetPath + ".prev"
	if err := createUpgradeBackup(targetPath, backupPath); err != nil {
		fmt.Fprintf(stderr, "upgrade: backup %s: %v\n", targetPath, err)
		return 1
	}
	origInspectTarget := agentUpgradeInspectTarget
	agentUpgradeInspectTarget = targetPath
	defer func() { agentUpgradeInspectTarget = origInspectTarget }()
	var prePID int
	var preStartMono uint64
	if preStatus, err := agentUpgradeServiceInspect(); err == nil && preStatus.Active && preStatus.MainPID > 0 {
		prePID = preStatus.MainPID
		preStartMono = preStatus.StartMono
	}
	state.PendingTx = &pendingUpgradeTx{
		FromVersion:  currentSemver.Canonical(),
		ToVersion:    targetVersionLabel,
		TargetPath:   targetPath,
		BackupPath:   backupPath,
		BinarySHA256: computed,
		StartedAt:    agentUpgradeNow().UTC(),
		PreMainPID:   prePID,
		PreStartMono: preStartMono,
	}
	if err := saveUpgradeState(defaultUpgradeStateDir, state); err != nil {
		state.PendingTx = nil
		fmt.Fprintf(stderr, "upgrade: save upgrade state: %v\n", err)
		return 1
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		state.PendingTx = nil
		_ = saveUpgradeState(defaultUpgradeStateDir, state)
		fmt.Fprintf(stderr, "upgrade: set executable mode: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		state.PendingTx = nil
		_ = saveUpgradeState(defaultUpgradeStateDir, state)
		fmt.Fprintf(stderr, "upgrade: replace %s: %v\n", targetPath, err)
		return 1
	}
	healthErr := releaseverify.SyncDir(filepath.Dir(targetPath))
	if healthErr == nil {
		if err := agentUpgradeSystemctlRestart(); err != nil {
			healthErr = fmt.Errorf("restart failed: %w", err)
		} else if err := verifyAgentUpgradeHealthSince(*healthTimeout, agentUpgradeHealthPollInterval, prePID, preStartMono); err != nil {
			healthErr = fmt.Errorf("health check failed: %w", err)
		}
	}
	if healthErr != nil {
		if rollbackErr := performRollback(state, defaultUpgradeStateDir, targetPath, backupPath, computed, targetVersionLabel, healthErr); rollbackErr != nil {
			fmt.Fprintf(stderr, "upgrade: %v; rollback failed: %v\n", healthErr, rollbackErr)
			return 1
		}
		fmt.Fprintf(stderr, "upgrade: %v; rolled back to previous binary\n", healthErr)
		return 1
	}
	state.PendingTx = nil
	if err := saveUpgradeState(defaultUpgradeStateDir, state); err != nil {
		fmt.Fprintf(stderr, "upgrade: save upgrade state: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "upgraded %s -> %s (%s)\n", version.Version, targetVersionLabel, targetPath)
	fmt.Fprintf(stdout, "verified sha256: %s\n", computed)
	return 0
}

func failUpgradeSmoke(auto bool, state *upgradeState, computed, versionLabel, stage string, err error, stderr io.Writer) int {
	reason := fmt.Sprintf("%s: %v", stage, err)
	if auto && state != nil {
		state.recordFailure(computed, versionLabel, reason)
		if saveErr := saveUpgradeState(defaultUpgradeStateDir, state); saveErr != nil {
			fmt.Fprintf(stderr, "upgrade: %s; save state: %v\n", reason, saveErr)
			return 1
		}
	}
	fmt.Fprintf(stderr, "upgrade: %s\n", reason)
	return 1
}

func canonicalizeUpgradeTarget(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	}
	parent := filepath.Dir(abs)
	if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
		return filepath.Clean(filepath.Join(resolvedParent, filepath.Base(abs))), nil
	}
	return filepath.Clean(abs), nil
}

func upgradeConfiguredServerURL(cfg config.AgentConfig, configLoaded bool) string {
	if configLoaded {
		return strings.TrimSpace(cfg.ServerURL)
	}
	return strings.TrimSpace(os.Getenv("VULNFROG_SERVER_URL"))
}

func hubBaseURLFromServer(server string) string {
	trimmed := strings.TrimSpace(server)
	if trimmed == "" {
		return ""
	}
	normalized, err := netutil.ValidateBaseURL(trimmed)
	if err == nil {
		return appendURLPath(normalized, "agent")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return (&url.URL{Scheme: scheme, Host: parsed.Host, Path: "/agent"}).String()
}

func effectiveURLPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

func sameURLOrigin(a, b *url.URL) bool {
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectiveURLPort(a) == effectiveURLPort(b)
}

func isHubMirrorURL(rawURL, hubBase string) bool {
	if hubBase == "" || strings.TrimSpace(rawURL) == "" {
		return false
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return false
	}
	base, err := url.Parse(hubBase)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return false
	}
	if !sameURLOrigin(parsed, base) {
		return false
	}
	clean := path.Clean("/" + strings.TrimPrefix(parsed.Path, "/"))
	basePath := path.Clean("/" + strings.TrimPrefix(base.Path, "/"))
	if clean == basePath || strings.HasPrefix(clean, basePath+"/") {
		return true
	}
	return clean == "/agent" || strings.HasPrefix(clean, "/agent/")
}

func fetchAgentVersionMeta(ctx context.Context, client *http.Client, versionURL string) (releaseverify.AgentVersionResponse, error) {
	metaCtx, cancel := context.WithTimeout(ctx, upgradeMetadataTimeout)
	raw, err := fetchChecksumsBounded(metaCtx, client, versionURL, releaseverify.MaxVersionMetaBytes)
	cancel()
	if err != nil {
		return releaseverify.AgentVersionResponse{}, fmt.Errorf("fetch server version: %w", err)
	}
	var meta releaseverify.AgentVersionResponse
	if err := json.Unmarshal(raw, &meta); err != nil {
		return releaseverify.AgentVersionResponse{}, fmt.Errorf("parse server version: %w", err)
	}
	return meta, nil
}

func validateAgentVersionMeta(meta releaseverify.AgentVersionResponse) (version.Semver, error) {
	parsed, err := version.ParseSemver(meta.Version)
	if err != nil {
		return version.Semver{}, fmt.Errorf("invalid server version %q: %w", meta.Version, err)
	}
	if meta.Generation != "" {
		if err := releaseverify.ValidateGenerationID(meta.Generation); err != nil {
			return version.Semver{}, err
		}
	}
	return parsed, nil
}

func fetchSumsWithContext(ctx context.Context, client *http.Client, sumsURL string) ([]byte, error) {
	sumsCtx, cancel := context.WithTimeout(ctx, upgradeMetadataTimeout)
	defer cancel()
	return fetchChecksumsBounded(sumsCtx, client, sumsURL, releaseverify.MaxChecksumsBytes)
}

func verifyECDSASums(ctx context.Context, client *http.Client, sumsURL string, sumsRaw []byte, pub *ecdsa.PublicKey) (version.Semver, error) {
	sigURL, err := appendURLSuffix(sumsURL, ".sig")
	if err != nil {
		return version.Semver{}, err
	}
	sigCtx, cancel := context.WithTimeout(ctx, upgradeMetadataTimeout)
	sigRaw, err := fetchChecksumsBounded(sigCtx, client, sigURL, releaseverify.MaxReleaseSigBytes)
	cancel()
	if err != nil {
		return version.Semver{}, fmt.Errorf("fetch release signature: %w", err)
	}
	if err := releaseverify.VerifyECDSASignature(pub, sumsRaw, sigRaw); err != nil {
		return version.Semver{}, err
	}
	headerSemver, ok, err := releaseverify.ExtractSignedReleaseHeader(sumsRaw)
	if err != nil {
		return version.Semver{}, err
	}
	if !ok {
		return version.Semver{}, errors.New("SHA256SUMS is missing signed vulnfrog-release header")
	}
	return headerSemver, nil
}

func resolveUpgradeReleasePubKey(flagSpec string, flagSet bool, cfg config.AgentConfig) (string, bool) {
	if flagSet {
		return strings.TrimSpace(flagSpec), true
	}
	if env, ok := os.LookupEnv("VULNFROG_RELEASE_PUBKEY"); ok {
		return strings.TrimSpace(env), true
	}
	if cfg.UpgradePubKeyConfigured || strings.TrimSpace(cfg.UpgradePubKey) != "" {
		return strings.TrimSpace(cfg.UpgradePubKey), true
	}
	return "", false
}

func resolveUpgradeWave(flagVal string, flagSet bool, cfg config.AgentConfig) (string, error) {
	raw := cfg.AutoUpgradeWave
	if envWave, ok := os.LookupEnv("VULNFROG_AUTO_UPGRADE_WAVE"); ok && strings.TrimSpace(envWave) != "" {
		raw = envWave
	}
	if flagSet {
		raw = flagVal
	}
	return config.ValidateAutoUpgradeWave(raw)
}

func recoverPendingTx(state *upgradeState, stateDir, targetPath string, healthTimeout time.Duration) (int, error) {
	tx := state.PendingTx
	if tx == nil {
		return 0, nil
	}
	effectiveTarget := targetPath
	if strings.TrimSpace(tx.TargetPath) != "" {
		effectiveTarget = tx.TargetPath
	}
	targetSHA, err := fileSHA256OrEmpty(effectiveTarget)
	if err != nil {
		return 1, fmt.Errorf("hash managed target: %w", err)
	}
	backupSHA, err := fileSHA256OrEmpty(tx.BackupPath)
	if err != nil {
		return 1, fmt.Errorf("hash upgrade backup: %w", err)
	}
	if tx.RollbackPending {
		if tx.BinarySHA256 != "" && targetSHA == tx.BinarySHA256 {
			if restoreErr := atomicRestoreBackup(tx.BackupPath, effectiveTarget); restoreErr != nil {
				if saveErr := saveUpgradeState(stateDir, state); saveErr != nil {
					return 1, fmt.Errorf("pending rollback restore failed (%v); save state: %w", restoreErr, saveErr)
				}
				return 1, fmt.Errorf("pending rollback restore failed: %w", restoreErr)
			}
		}
		if recoveryErr := restartAndVerifyAgentService(); recoveryErr != nil {
			if saveErr := saveUpgradeState(stateDir, state); saveErr != nil {
				return 1, fmt.Errorf("pending rollback service recovery failed (%v); save state: %w", recoveryErr, saveErr)
			}
			return 1, fmt.Errorf("pending rollback service recovery failed: %w", recoveryErr)
		}
		state.PendingTx = nil
		if err := saveUpgradeState(stateDir, state); err != nil {
			return 1, fmt.Errorf("save upgrade state: %w", err)
		}
		return 0, nil
	}
	if tx.BinarySHA256 != "" && targetSHA == tx.BinarySHA256 {
		origInspectTarget := agentUpgradeInspectTarget
		agentUpgradeInspectTarget = effectiveTarget
		healthy, healthErr := inspectAndVerifyPendingUpgrade(healthTimeout, tx.PreMainPID, tx.PreStartMono)
		agentUpgradeInspectTarget = origInspectTarget
		if healthy {
			state.PendingTx = nil
			if err := saveUpgradeState(stateDir, state); err != nil {
				return 1, fmt.Errorf("save upgrade state: %w", err)
			}
			return 0, nil
		}
		if healthErr == nil {
			healthErr = errors.New("vulnfrog-agent health verification failed")
		}
		if rollbackErr := performRollback(state, stateDir, effectiveTarget, tx.BackupPath, tx.BinarySHA256, tx.ToVersion, healthErr); rollbackErr != nil {
			return 1, fmt.Errorf("pending upgrade failed health verification (%v); rollback failed: %v", healthErr, rollbackErr)
		}
		return 1, fmt.Errorf("pending upgrade to %s failed health verification (%v); restored previous binary", tx.ToVersion, healthErr)
	}
	if backupSHA != "" && targetSHA == backupSHA {
		state.PendingTx = nil
		if err := saveUpgradeState(stateDir, state); err != nil {
			return 1, fmt.Errorf("save upgrade state: %w", err)
		}
		return 0, nil
	}
	active, activeErr := agentUpgradeSystemctlIsActive()
	if activeErr == nil && active {
		state.PendingTx = nil
		if err := saveUpgradeState(stateDir, state); err != nil {
			return 1, fmt.Errorf("save upgrade state: %w", err)
		}
		return 0, nil
	}
	return 1, errors.New("unresolved pending transaction with modified target binary; manual intervention required")
}

func restartAndVerifyAgentService() error {
	if err := agentUpgradeSystemctlRestart(); err != nil {
		return fmt.Errorf("restart vulnfrog-agent: %w", err)
	}
	active, err := agentUpgradeSystemctlIsActive()
	if err != nil {
		return fmt.Errorf("check vulnfrog-agent active state: %w", err)
	}
	if !active {
		return errors.New("vulnfrog-agent is not active after restart")
	}
	return nil
}

func performRollback(state *upgradeState, stateDir, targetPath, backupPath, failedSHA, versionLabel string, cause error) error {
	if state == nil {
		return errors.New("upgrade state is nil")
	}
	state.recordFailure(failedSHA, versionLabel, cause.Error())
	if state.PendingTx == nil {
		state.PendingTx = &pendingUpgradeTx{
			ToVersion:    versionLabel,
			TargetPath:   targetPath,
			BackupPath:   backupPath,
			BinarySHA256: strings.ToLower(strings.TrimSpace(failedSHA)),
			StartedAt:    agentUpgradeNow().UTC(),
		}
	}
	state.PendingTx.RollbackPending = true
	if err := saveUpgradeState(stateDir, state); err != nil {
		return fmt.Errorf("save rollback state: %w", err)
	}
	if restoreErr := atomicRestoreBackup(backupPath, targetPath); restoreErr != nil {
		return fmt.Errorf("rollback restore failed: %w", restoreErr)
	}
	if recoveryErr := restartAndVerifyAgentService(); recoveryErr != nil {
		return fmt.Errorf("rollback service recovery failed: %w", recoveryErr)
	}
	state.PendingTx = nil
	if err := saveUpgradeState(stateDir, state); err != nil {
		return fmt.Errorf("save upgrade state: %w", err)
	}
	return nil
}

func inspectAndVerifyPendingUpgrade(healthTimeout time.Duration, prePID int, preStartMono uint64) (bool, error) {
	status, inspectErr := agentUpgradeServiceInspect()
	unrestarted := prePID > 0 && status.MainPID == prePID && (preStartMono == 0 || status.StartMono <= preStartMono)
	if inspectErr != nil || !status.Active || status.MainPID <= 0 || status.ExeStaleOrDeleted || unrestarted {
		if err := agentUpgradeSystemctlRestart(); err != nil {
			if inspectErr != nil {
				return false, fmt.Errorf("service inspection failed (%v) and restart failed: %w", inspectErr, err)
			}
			return false, fmt.Errorf("restart failed: %w", err)
		}
		if err := verifyAgentUpgradeHealthSince(healthTimeout, agentUpgradeHealthPollInterval, prePID, preStartMono); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := verifyAgentUpgradeHealthSince(healthTimeout, agentUpgradeHealthPollInterval, prePID, preStartMono); err != nil {
		return false, err
	}
	return true, nil
}

func verifyAgentUpgradeHealth(window, pollInterval time.Duration) error {
	return verifyAgentUpgradeHealthSince(window, pollInterval, 0, 0)
}

func verifyAgentUpgradeHealthSince(window, pollInterval time.Duration, prePID int, preStartMono uint64) error {
	if pollInterval <= 0 {
		pollInterval = 500 * time.Millisecond
	}
	deadline := time.Now().Add(window)
	var basePID, baseRestarts int
	first := true
	for {
		status, err := agentUpgradeServiceInspect()
		if err != nil {
			return err
		}
		if !status.Active {
			return errors.New("vulnfrog-agent is not active")
		}
		if status.ExeStaleOrDeleted {
			return errors.New("vulnfrog-agent executable is stale or deleted")
		}
		if status.MainPID <= 0 {
			return fmt.Errorf("vulnfrog-agent MainPID is missing or invalid (%d)", status.MainPID)
		}
		if prePID > 0 && status.MainPID == prePID && (preStartMono == 0 || status.StartMono <= preStartMono) {
			return errors.New("vulnfrog-agent did not restart into the new binary")
		}
		if first {
			basePID = status.MainPID
			baseRestarts = status.NRestarts
			first = false
		} else {
			if status.MainPID != basePID {
				return fmt.Errorf("vulnfrog-agent MainPID changed during health window (%d -> %d)", basePID, status.MainPID)
			}
			if status.NRestarts > baseRestarts {
				return fmt.Errorf("vulnfrog-agent restarted during health window (NRestarts %d -> %d)", baseRestarts, status.NRestarts)
			}
		}
		if !time.Now().Before(deadline) {
			break
		}
		sleep := pollInterval
		if remaining := time.Until(deadline); remaining < sleep {
			sleep = remaining
		}
		if sleep > 0 {
			time.Sleep(sleep)
		}
	}
	return nil
}

func fileSHA256OrEmpty(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func createUpgradeBackup(targetPath, backupPath string) error {
	src, err := os.Open(targetPath)
	if err != nil {
		return err
	}
	defer src.Close()
	tmpPath := targetPath + ".prev.tmp"
	_ = os.Remove(tmpPath)
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = dst.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	if err := dst.Chmod(0o755); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, backupPath); err != nil {
		return err
	}
	cleanup = false
	return releaseverify.SyncDir(filepath.Dir(targetPath))
}

func atomicRestoreBackup(backupPath, targetPath string) error {
	if strings.TrimSpace(backupPath) == "" {
		return errors.New("backup path is empty")
	}
	info, err := os.Lstat(backupPath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("backup %s must be a regular non-symlink file", backupPath)
	}
	src, err := os.Open(backupPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".vulnfrog-agent-rollback-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, src); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return releaseverify.SyncDir(dir)
}

func verifyManagedUpgradeTarget(targetPath string) error {
	if strings.TrimSpace(targetPath) == "" {
		return errors.New("managed agent target path is empty")
	}
	clean := filepath.Clean(targetPath)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("managed agent target %q must be an absolute path", targetPath)
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("managed agent target %s: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("managed agent target %s must not be a symlink", clean)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("managed agent target %s must be a regular file", clean)
	}
	parent := filepath.Dir(clean)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("managed agent target directory %s: %w", parent, err)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.Mode().IsDir() {
		return fmt.Errorf("managed agent target directory %s must be a real directory", parent)
	}
	if agentUpgradeEnforceOwnership {
		if !upgradePathOwnedByRootNoGroupWrite(parentInfo) {
			return fmt.Errorf("managed agent target directory %s must be owned by root and not group- or world-writable", parent)
		}
		if !upgradePathOwnedByRootNoGroupWrite(info) {
			return fmt.Errorf("managed agent target %s must be owned by root and not group- or world-writable", clean)
		}
	}
	return nil
}

func defaultAgentUpgradeSystemctlIsActive() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upgradeServiceTimeout)
	defer cancel()
	err := runUpgradeCommand(ctx, "systemctl", "is-active", "--quiet", "vulnfrog-agent")
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 3 {
		return false, nil
	}
	return false, fmt.Errorf("systemctl is-active: %w", err)
}

func defaultAgentUpgradeSystemctlRestart() error {
	ctx, cancel := context.WithTimeout(context.Background(), upgradeRestartTimeout)
	defer cancel()
	if err := runUpgradeCommand(ctx, "systemctl", "restart", "vulnfrog-agent"); err != nil {
		return fmt.Errorf("systemctl restart vulnfrog-agent: %w", err)
	}
	return nil
}

func agentUpgradeRunCmdOverridden() bool {
	if agentUpgradeRunCmd == nil {
		return false
	}
	return reflect.ValueOf(agentUpgradeRunCmd).Pointer() != reflect.ValueOf(defaultAgentUpgradeRunCmd).Pointer()
}

func runUpgradeCommand(ctx context.Context, name string, args ...string) error {
	if agentUpgradeRunCmdOverridden() {
		return agentUpgradeRunCmd(name, args...)
	}
	return exec.CommandContext(ctx, name, args...).Run()
}

func runCosignVerify(ctx context.Context, cosignPath string, args []string, env []string) error {
	if agentUpgradeRunCmdOverridden() {
		return agentUpgradeRunCmd(cosignPath, args...)
	}
	cmd := exec.CommandContext(ctx, cosignPath, args...)
	cmd.Env = env
	return cmd.Run()
}

func defaultAgentUpgradeSmokeTest(ctx context.Context, path string) (string, error) {
	if err := os.Chmod(path, 0o755); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out := &boundedOutputWriter{limit: maxSmokeTestOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "", err
	}
	if out.overflow {
		return "", fmt.Errorf("version output exceeds %d bytes", maxSmokeTestOutputBytes)
	}
	return out.buf.String(), nil
}

type boundedOutputWriter struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *boundedOutputWriter) Write(p []byte) (int, error) {
	if remaining := w.limit - w.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			_, _ = w.buf.Write(p[:remaining])
			w.overflow = true
		} else {
			_, _ = w.buf.Write(p)
		}
	} else if len(p) > 0 {
		w.overflow = true
	}
	return len(p), nil
}

func defaultAgentUpgradeServiceInspect() (agentUpgradeServiceStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upgradeServiceTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", "vulnfrog-agent", "--property=ActiveState,MainPID,NRestarts,ExecMainStartTimestampMonotonic", "--no-pager").Output()
	if err != nil {
		return agentUpgradeServiceStatus{}, fmt.Errorf("systemctl show: %w", err)
	}
	var status agentUpgradeServiceStatus
	for _, line := range strings.Split(string(out), "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "ActiveState":
			status.Active = val == "active"
		case "MainPID":
			if n, err := strconv.Atoi(val); err == nil {
				status.MainPID = n
			}
		case "NRestarts":
			if n, err := strconv.Atoi(val); err == nil {
				status.NRestarts = n
			}
		case "ExecMainStartTimestampMonotonic":
			if n, err := strconv.ParseUint(val, 10, 64); err == nil {
				status.StartMono = n
			}
		}
	}
	if status.MainPID <= 0 {
		return status, fmt.Errorf("vulnfrog-agent MainPID is missing or invalid (%d)", status.MainPID)
	}
	if runtime.GOOS == "linux" {
		exePath := fmt.Sprintf("/proc/%d/exe", status.MainPID)
		link, err := os.Readlink(exePath)
		if err != nil {
			// Under CapabilityBoundingSet=, /proc/<pid>/exe returns EACCES against daemon capabilities.
			if errors.Is(err, os.ErrPermission) {
				return status, nil
			}
			return status, fmt.Errorf("inspect vulnfrog-agent executable %s: %w", exePath, err)
		}
		if strings.HasSuffix(link, " (deleted)") {
			status.ExeStaleOrDeleted = true
			return status, nil
		}
		inspectTarget := agentUpgradeInspectTarget
		if strings.TrimSpace(inspectTarget) == "" {
			inspectTarget = defaultManagedAgentTarget
		}
		targetInfo, err := os.Stat(inspectTarget)
		if err != nil {
			return status, fmt.Errorf("stat agent target %s: %w", inspectTarget, err)
		}
		exeInfo, err := os.Stat(exePath)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				return status, nil
			}
			return status, fmt.Errorf("stat vulnfrog-agent executable %s: %w", exePath, err)
		}
		if !os.SameFile(targetInfo, exeInfo) {
			status.ExeStaleOrDeleted = true
		}
	}
	return status, nil
}

func validateTrustedCosignPath(cosignPath string) error {
	if strings.TrimSpace(cosignPath) == "" {
		return errors.New("cosign path is empty")
	}
	clean := filepath.Clean(cosignPath)
	if clean == "/usr/bin/cosign" || clean == "/usr/local/bin/cosign" {
		return nil
	}
	if !agentUpgradeStrictPathChecks {
		return nil
	}
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("cosign path %q must be absolute", cosignPath)
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("cosign path %q must be a regular non-symlink file", cosignPath)
	}
	if !upgradePathOwnedByRootNoGroupWrite(info) {
		return fmt.Errorf("cosign path %q must be owned by root and not group- or world-writable", cosignPath)
	}
	parent := filepath.Dir(clean)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.Mode().IsDir() || !upgradePathOwnedByRootNoGroupWrite(parentInfo) {
		return fmt.Errorf("cosign directory %q must be a root-owned non-writable directory", parent)
	}
	return nil
}

func upgradeCosignEnvironment(dryRun bool) ([]string, func(), error) {
	base := os.Environ()
	cleanup := func() {}
	var home, cache string
	if dryRun {
		tmp, err := os.MkdirTemp("", "vulnfrog-upgrade-cosign-*")
		if err != nil {
			return nil, nil, err
		}
		cleanup = func() { _ = os.RemoveAll(tmp) }
		home = tmp
		cache = tmp
	} else {
		home = defaultUpgradeStateDir
		cache = filepath.Join(defaultUpgradeStateDir, upgradeCosignCacheSubdir)
		_ = os.MkdirAll(cache, 0o700)
	}
	env := make([]string, 0, len(base)+2)
	for _, kv := range base {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "XDG_CACHE_HOME=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home, "XDG_CACHE_HOME="+cache)
	return env, cleanup, nil
}

func verifySHA256SumsWithCosign(ctx context.Context, client *http.Client, checksumsURL string, sums []byte, targetSemver version.Semver, hasTarget, required, strictAuto, dryRun bool) (bool, error) {
	if !required && !strings.HasPrefix(checksumsURL, "https://github.com/lilfrogdev/vulnfrog/releases/") {
		return false, nil
	}
	cosign, err := agentUpgradeLookPath("cosign")
	if err != nil {
		if required {
			return false, fmt.Errorf("cosign required: %w", err)
		}
		return false, nil
	}
	if strictAuto {
		if err := validateTrustedCosignPath(cosign); err != nil {
			return false, err
		}
	}
	sigURL, err := appendURLSuffix(checksumsURL, ".sigstore.json")
	if err != nil {
		return false, err
	}
	bundleCtx, cancel := context.WithTimeout(ctx, upgradeMetadataTimeout)
	bundle, err := fetchChecksumsBounded(bundleCtx, client, sigURL, maxUpgradeBundleBytes)
	cancel()
	if err != nil {
		return false, fmt.Errorf("fetch signature bundle: %w", err)
	}
	dir, err := os.MkdirTemp("", "vulnfrog-signature-*")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "SHA256SUMS")
	sig := file + ".sigstore.json"
	if err := os.WriteFile(file, sums, 0o600); err != nil {
		return false, err
	}
	if err := os.WriteFile(sig, bundle, 0o600); err != nil {
		return false, err
	}
	flagName, flagVal := releaseverify.CosignCertificateIdentity(targetSemver, hasTarget)
	args := []string{
		"verify-blob",
		"--bundle", sig,
		flagName, flagVal,
		"--certificate-oidc-issuer", releaseverify.CosignOIDCIssuer,
		file,
	}
	verifyCtx, vcancel := context.WithTimeout(ctx, upgradeCosignTimeout)
	defer vcancel()
	env, cleanup, err := upgradeCosignEnvironment(dryRun)
	if err != nil {
		return false, err
	}
	defer cleanup()
	if err := runCosignVerify(verifyCtx, cosign, args, env); err != nil {
		return false, fmt.Errorf("cosign verification failed: %w", err)
	}
	return true, nil
}

func strictMirrorHTTPClient(tlsMinVersion ...uint16) *http.Client {
	minVer := uint16(tls.VersionTLS12)
	if len(tlsMinVersion) > 0 && tlsMinVersion[0] != 0 {
		minVer = tlsMinVersion[0]
	}
	return &http.Client{
		Timeout:   upgradeClientTimeout,
		Transport: &http.Transport{TLSClientConfig: netutil.ClientTLSConfigWithMinVersion(minVer)},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("upgrade: refusing redirect in strict mirror mode")
		},
	}
}

func fetchChecksumsBounded(ctx context.Context, client *http.Client, sourceURL string, limit int64) ([]byte, error) {
	if err := validateUpgradeURL(sourceURL, false); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("fetch %s: %w", sourceURL, errUpgradeNotFound)
		}
		return nil, fmt.Errorf("%s: %s: %s", sourceURL, resp.Status, strings.TrimSpace(string(body)))
	}
	return releaseverify.ReadAllBounded(resp.Body, limit)
}

func appendURLSuffix(raw, suffix string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parse URL %q: %w", raw, err)
	}
	if u.Scheme == "" {
		return raw + suffix, nil
	}
	u.Path += suffix
	if u.RawPath != "" {
		u.RawPath += suffix
	}
	return u.String(), nil
}

func withGenerationQuery(raw, gen string) (string, error) {
	if gen == "" {
		return raw, nil
	}
	if err := releaseverify.ValidateGenerationID(gen); err != nil {
		return "", err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parse URL %q: %w", raw, err)
	}
	q := u.Query()
	q.Set("gen", gen)
	u.RawQuery = q.Encode()
	return u.String(), nil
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
	if goos != "linux" && goos != "darwin" {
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

func upgradeHTTPClientRejectingHub(insecure, allowPlainHTTP bool, hubBase string, tlsMinVersion ...uint16) *http.Client {
	client := upgradeHTTPClient(insecure, allowPlainHTTP, tlsMinVersion...)
	baseCheck := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if hubBase != "" && isHubMirrorURL(req.URL.String(), hubBase) {
			return fmt.Errorf("upgrade: refusing redirect into Hub /agent/ mirror %s without Hub authentication", req.URL.Redacted())
		}
		return baseCheck(req, via)
	}
	return client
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

func fetchChecksums(ctx context.Context, client *http.Client, sourceURL string) ([]byte, error) {
	return fetchChecksumsBounded(ctx, client, sourceURL, maxChecksumsBytes)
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

func verifyBinaryMagic(goos string, header []byte) error {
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

func downloadAgentBinary(ctx context.Context, client *http.Client, sourceURL, dir string, allowPlainHTTP bool) (tmpPath, digest string, size int64, err error) {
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
		if resp.StatusCode == http.StatusNotFound {
			return "", "", 0, fmt.Errorf("download %s: %w", sourceURL, errUpgradeNotFound)
		}
		return "", "", 0, fmt.Errorf("download %s: %s: %s", sourceURL, resp.Status, strings.TrimSpace(string(body)))
	}

	tmpFile, err := os.CreateTemp(dir, ".vulnfrog-agent-upgrade-*")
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
	if size <= minAgentBinaryBytes {
		return "", "", 0, fmt.Errorf("download %s: binary too small (%d bytes)", sourceURL, size)
	}

	header := make([]byte, 4)
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return "", "", 0, err
	}
	if _, err := io.ReadFull(tmpFile, header); err != nil {
		return "", "", 0, fmt.Errorf("read binary header: %w", err)
	}
	if err := verifyBinaryMagic(runtime.GOOS, header); err != nil {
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
