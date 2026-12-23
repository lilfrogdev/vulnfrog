package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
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

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	maxUpgradeDownload   = 128 << 20
	maxChecksumsBytes    = 256 << 10
	minCLIBinaryBytes    = 64
	upgradeClientTimeout = 2 * time.Minute
)

var (
	cliUpgradeLookPath = exec.LookPath
	cliUpgradeRunCmd   = func(name string, args ...string) error { return exec.Command(name, args...).Run() }
)

func verifyUpgradeSignature(ctx context.Context, client *http.Client, source string, sums []byte, required bool) (bool, error) {
	if !required && !strings.HasPrefix(source, "https://github.com/lilfrogdev/vulnfrog/releases/") {
		return false, nil
	}
	cosign, err := cliUpgradeLookPath("cosign")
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
	if err := cliUpgradeRunCmd(cosign, "verify-blob", "--bundle", sig, "--certificate-identity-regexp", `^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$`, "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", file); err != nil {
		return false, fmt.Errorf("cosign verification failed: %w", err)
	}
	return true, nil
}

var cliUpgradeGOOS = runtime.GOOS
var cliUpgradeGOARCH = runtime.GOARCH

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
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("upgrade: unexpected argument %q", pos[0])
	}
	if *verify && strings.TrimSpace(*explicitSHA) != "" {
		return a.usagef("upgrade: --verify-signature cannot be combined with --sha256")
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

	expected := strings.ToLower(strings.TrimSpace(*explicitSHA))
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
	client := upgradeHTTPClient(*insecure, allowPlainHTTP, tlsMinVer)

	if err := validateUpgradeURL(assetURL, allowPlainHTTP); err != nil {
		fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
		return 1
	}

	if expected == "" {
		if err := validateUpgradeURL(checksums, allowPlainHTTP); err != nil {
			fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
			return 1
		}
		raw, err := fetchChecksums(ctx, client, checksums)
		if err != nil {
			fmt.Fprintf(a.stderr, "upgrade: fetch checksums: %v\n", err)
			return 1
		}
		signatureVerified, err = verifyUpgradeSignature(ctx, client, checksums, raw, *verify)
		if err != nil {
			return a.errf("upgrade: %v", err)
		}
		expected, err = parseSHA256Sums(raw, asset)
		if err != nil {
			fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
			return 1
		}
	}

	tmpPath, computed, size, err := downloadCLIBinary(ctx, client, assetURL, filepath.Dir(targetPath), allowPlainHTTP)
	if err != nil {
		fmt.Fprintf(a.stderr, "upgrade: %v\n", err)
		return 1
	}
	defer func() { _ = os.Remove(tmpPath) }()

	if !sha256Equal(expected, computed) {
		fmt.Fprintf(a.stderr, "upgrade: checksum mismatch: expected %s, got %s\n", expected, computed)
		return 1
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
		if err := writeJSONOut(a.stdout, map[string]any{"current_version": version.Version, "target_version": targetVersion, "asset": asset, "download_url": assetURL, "target": targetPath, "sha256": computed, "signature_verified": signatureVerified, "dry_run": *dryRun, "restarted": restarted}); err != nil {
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
	return 0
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
	if len(tlsMinVersion) > 0 {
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
