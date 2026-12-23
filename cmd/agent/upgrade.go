package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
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
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	maxUpgradeDownload   = 128 << 20
	maxChecksumsBytes    = 256 << 10
	minAgentBinaryBytes  = 64
	upgradeClientTimeout = 2 * time.Minute
)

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

	targetPath := strings.TrimSpace(*targetFlag)
	if targetPath == "" {
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: resolve executable: %v\n", err)
			return 1
		}
		targetPath = exe
	}
	if resolved, err := filepath.EvalSymlinks(targetPath); err == nil {
		targetPath = resolved
	}

	expected := strings.ToLower(strings.TrimSpace(*explicitSHA))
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
	isDirectUpgrade := strings.TrimSpace(*downloadURL) != "" || targetVersion != "latest" || *verify
	hasExplicitTLSMin := tlsMinOverride != "" || tlsEnvOverride != ""
	// Tolerate permission errors only for direct upgrades with an explicit TLS minimum.
	ignoreConfigPermErr := !explicitConfig && isDirectUpgrade && hasExplicitTLSMin
	cfg := config.DefaultAgentConfig()
	configLoaded := false
	if *configPath == "" {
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
	client := upgradeHTTPClient(*insecure, allowPlainHTTP, tlsMinVer)

	serverBase := ""
	if strings.TrimSpace(*downloadURL) == "" && targetVersion == "latest" && !*verify {
		server := strings.TrimSpace(os.Getenv("VULNFROG_SERVER_URL"))
		if configLoaded {
			server = strings.TrimSpace(cfg.ServerURL)
		}
		if server != "" && validateUpgradeURL(server, allowPlainHTTP) == nil {
			serverBase = appendURLPath(server, "agent")
		}
	}
	base := serverBase
	if base == "" {
		base = agentReleaseBaseURL(targetVersion)
	}
	assetURL := resolveUpgradeAssetURL(*downloadURL, base, asset)
	stageDir := filepath.Dir(targetPath)
	if *dryRun {
		stageDir = os.TempDir()
	}
	tmpPath, computed, size, err := downloadAgentBinary(ctx, client, assetURL, stageDir, allowPlainHTTP)
	if serverBase != "" && errors.Is(err, errUpgradeNotFound) {
		base = agentReleaseBaseURL(targetVersion)
		assetURL = appendURLPath(base, asset)
		tmpPath, computed, size, err = downloadAgentBinary(ctx, client, assetURL, stageDir, allowPlainHTTP)
	}
	if err != nil {
		fmt.Fprintf(stderr, "upgrade: %v\n", err)
		return 1
	}
	defer os.Remove(tmpPath)
	checksums := strings.TrimSpace(*checksumsURL)
	if checksums == "" {
		checksums = appendURLPath(checksumBaseURL(*downloadURL, base, asset), "SHA256SUMS")
	}
	if expected == "" {
		if err := validateUpgradeURL(checksums, allowPlainHTTP); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		raw, err := fetchChecksums(ctx, client, checksums)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: fetch checksums: %v\n", err)
			return 1
		}
		if _, err := verifyUpgradeSignature(ctx, client, checksums, raw, *verify); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
		}
		expected, err = parseSHA256Sums(raw, asset)
		if err != nil {
			fmt.Fprintf(stderr, "upgrade: %v\n", err)
			return 1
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

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		fmt.Fprintf(stderr, "upgrade: set executable mode: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		fmt.Fprintf(stderr, "upgrade: replace %s: %v\n", targetPath, err)
		return 1
	}
	if *restart {
		if agentUpgradeGOOS != "linux" {
			fmt.Fprintln(stderr, "restart skipped: systemd restart requires Linux")
		} else if agentUpgradeRunCmd("systemctl", "is-active", "--quiet", "vulnfrog-agent") == nil {
			if err := agentUpgradeRunCmd("systemctl", "restart", "vulnfrog-agent"); err != nil {
				fmt.Fprintf(stderr, "upgrade: installed but restart failed: %v\n", err)
				return 1
			}
		} else {
			fmt.Fprintln(stderr, "vulnfrog-agent not restarted: not active")
		}
	}
	fmt.Fprintf(stdout, "upgraded %s -> %s (%s)\n", version.Version, targetVersion, targetPath)
	fmt.Fprintf(stdout, "verified sha256: %s\n", computed)
	return 0
}

var defaultUpgradeConfigPath = "/etc/vulnfrog/agent.yaml"
var agentReleaseBaseURL = releaseBaseURL
var errUpgradeNotFound = errors.New("404 Not Found")
var (
	agentUpgradeLookPath = exec.LookPath
	agentUpgradeRunCmd   = func(name string, args ...string) error { return exec.Command(name, args...).Run() }
	agentUpgradeGOOS     = runtime.GOOS
)

func verifyUpgradeSignature(ctx context.Context, client *http.Client, source string, sums []byte, required bool) (bool, error) {
	if !required && !strings.HasPrefix(source, "https://github.com/lilfrogdev/vulnfrog/releases/") {
		return false, nil
	}
	cosign, err := agentUpgradeLookPath("cosign")
	if err != nil {
		if required {
			return false, fmt.Errorf("cosign required: %w", err)
		}
		return false, nil
	}
	u, err := url.Parse(source)
	if err != nil {
		return false, err
	}
	u.Path += ".sigstore.json"
	if u.RawPath != "" {
		u.RawPath += ".sigstore.json"
	}
	bundle, err := fetchChecksums(ctx, client, u.String())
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
	if err := os.WriteFile(file, sums, 0600); err != nil {
		return false, err
	}
	if err := os.WriteFile(sig, bundle, 0600); err != nil {
		return false, err
	}
	if err := agentUpgradeRunCmd(cosign, "verify-blob", "--bundle", sig, "--certificate-identity-regexp", `^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$`, "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", file); err != nil {
		return false, fmt.Errorf("cosign verification failed: %w", err)
	}
	return true, nil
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

// appendURLPath adds segment to raw's path without corrupting an existing query string.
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
	// Checksum files are only trusted over verified TLS or loopback plaintext.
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
		return nil, fmt.Errorf("%s: %s: %s", sourceURL, resp.Status, strings.TrimSpace(string(body)))
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxChecksumsBytes))
}

func parseSHA256Sums(data []byte, assetName string) (string, error) {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if path.Base(name) != assetName {
			continue
		}
		digest := strings.ToLower(fields[0])
		if !validSHA256Hex(digest) {
			return "", fmt.Errorf("malformed SHA-256 digest for %s", assetName)
		}
		return digest, nil
	}
	return "", fmt.Errorf("%s is not listed in SHA256SUMS", assetName)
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
