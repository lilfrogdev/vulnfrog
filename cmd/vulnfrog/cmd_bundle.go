package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/config"
)

func (a *cliApp) cmdBundle(args []string, g globalFlags) int {
	if len(args) == 0 {
		a.printBundleUsage(a.stdout)
		return 0
	}
	switch args[0] {
	case "help", "-h", "--help":
		a.printBundleUsage(a.stdout)
		return 0
	case "keygen":
		return a.cmdBundleKeygen(args[1:], g)
	case "sign":
		return a.cmdBundleSign(args[1:], g)
	case "verify":
		return a.cmdBundleVerify(args[1:], g)
	default:
		fmt.Fprintf(a.stderr, "vulnfrog bundle: unknown subcommand %q\n", args[0])
		a.printBundleUsage(a.stderr)
		return 2
	}
}

func (a *cliApp) printBundleUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog bundle <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  keygen   generate a P-256 signing key pair")
	fmt.Fprintln(w, "  sign     sign an offline advisory bundle")
	fmt.Fprintln(w, "  verify   verify a signed offline advisory bundle")
}

func parseBundleSubcommand(fs *flag.FlagSet, args []string) ([]string, int, bool) {
	valueFlags := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if boolFlag, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && boolFlag.IsBoolFlag() {
			return
		}
		valueFlags[f.Name] = true
	})
	flagArgs, positional := splitFlagsAndPositionals(args, valueFlags)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0, false
		}
		return nil, 2, false
	}
	return positional, 0, true
}

func (a *cliApp) cmdBundleKeygen(args []string, g globalFlags) int {
	fs := flag.NewFlagSet("vulnfrog bundle keygen", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	privateKeyPath := fs.String("private-key", "", "path to write the P-256 private key PEM")
	bundlePubKeyPath := fs.String("bundle-pubkey", "", "path to write the P-256 public key PEM")
	force := fs.Bool("force", false, "overwrite existing key files")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	pos, code, ok := parseBundleSubcommand(fs, args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("bundle keygen: unexpected argument %q", pos[0])
	}
	privPath := strings.TrimSpace(*privateKeyPath)
	pubPath := strings.TrimSpace(*bundlePubKeyPath)
	if privPath == "" || pubPath == "" {
		return a.usagef("bundle keygen: --private-key and --bundle-pubkey are required")
	}
	same, err := sameResolvedPath(privPath, pubPath)
	if err != nil {
		return a.errf("bundle keygen: %v", err)
	}
	if same {
		return a.usagef("bundle keygen: --private-key and --bundle-pubkey must be different files")
	}
	if *force {
		for _, p := range []string{privPath, pubPath} {
			if info, err := os.Stat(p); err == nil && info.IsDir() {
				return a.errf("bundle keygen: %s is a directory", p)
			}
		}
	}

	privPEM, pubPEM, keyID, err := analyzer.GenerateBundleKeyPair()
	if err != nil {
		return a.errf("bundle keygen: %v", err)
	}

	if *force {
		if err := keygenForce(privPath, pubPath, privPEM, pubPEM); err != nil {
			return a.errf("bundle keygen: %v", err)
		}
	} else {
		if err := writePrivateFileExclusive(privPath, privPEM); err != nil {
			return a.errf("bundle keygen: create private key %s: %v (use --force to overwrite)", privPath, err)
		}
		if err := writeNewFileExclusive(pubPath, pubPEM, 0o644); err != nil {
			_ = os.Remove(privPath)
			return a.errf("bundle keygen: create public key %s: %v (use --force to overwrite)", pubPath, err)
		}
	}

	if g.JSON || *jsonOut {
		if err := writeJSONOut(a.stdout, struct {
			Alg          string `json:"alg"`
			KeyID        string `json:"key_id"`
			PrivateKey   string `json:"private_key"`
			BundlePubKey string `json:"bundle_pubkey"`
		}{
			Alg:          analyzer.BundleSignatureAlg,
			KeyID:        keyID,
			PrivateKey:   privPath,
			BundlePubKey: pubPath,
		}); err != nil {
			return a.errf("bundle keygen: %v", err)
		}
		return 0
	}

	fmt.Fprintln(a.stdout, "bundle key pair generated")
	fmt.Fprintf(a.stdout, "  alg:           %s\n", analyzer.BundleSignatureAlg)
	fmt.Fprintf(a.stdout, "  key_id:        %s\n", keyID)
	fmt.Fprintf(a.stdout, "  private_key:   %s\n", privPath)
	fmt.Fprintf(a.stdout, "  bundle_pubkey: %s\n", pubPath)
	return 0
}

func (a *cliApp) cmdBundleSign(args []string, g globalFlags) int {
	fs := flag.NewFlagSet("vulnfrog bundle sign", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	privateKeyPath := fs.String("private-key", "", "path to the P-256 private key PEM")
	outputPath := fs.String("output", "", "path to write the signature envelope (default <bundle>.sig)")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	pos, code, ok := parseBundleSubcommand(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("bundle sign: expected exactly one <bundle-file>")
	}
	bundleFile := strings.TrimSpace(pos[0])
	privPath := strings.TrimSpace(*privateKeyPath)
	if privPath == "" {
		return a.usagef("bundle sign: --private-key is required")
	}
	sigPath := strings.TrimSpace(*outputPath)
	if sigPath == "" {
		sigPath = analyzer.DefaultBundleSignaturePath(bundleFile)
	}
	for _, target := range []string{bundleFile, privPath} {
		same, err := sameResolvedPath(sigPath, target)
		if err != nil {
			return a.errf("bundle sign: %v", err)
		}
		if same {
			return a.usagef("bundle sign: --output must not refer to the bundle file or private key")
		}
	}

	privKey, err := analyzer.LoadBundlePrivateKey(privPath)
	if err != nil {
		return a.errf("bundle sign: %v", err)
	}
	sigBytes, envelope, err := analyzer.SignOfflineBundleFile(bundleFile, privKey, time.Now().UTC())
	if err != nil {
		return a.errf("bundle sign: %v", err)
	}
	if err := writeFileAtomic(sigPath, append(sigBytes, '\n'), 0o644); err != nil {
		return a.errf("bundle sign: write signature: %v", err)
	}

	if g.JSON || *jsonOut {
		if err := writeJSONOut(a.stdout, struct {
			Bundle       string `json:"bundle"`
			Signature    string `json:"signature"`
			Alg          string `json:"alg"`
			KeyID        string `json:"key_id"`
			SignedAt     string `json:"signed_at"`
			BundleSHA256 string `json:"bundle_sha256"`
		}{
			Bundle:       bundleFile,
			Signature:    sigPath,
			Alg:          envelope.Manifest.Alg,
			KeyID:        envelope.Manifest.KeyID,
			SignedAt:     envelope.Manifest.SignedAt,
			BundleSHA256: envelope.Manifest.BundleSHA256,
		}); err != nil {
			return a.errf("bundle sign: %v", err)
		}
		return 0
	}

	fmt.Fprintln(a.stdout, "bundle signed")
	fmt.Fprintf(a.stdout, "  bundle:        %s\n", bundleFile)
	fmt.Fprintf(a.stdout, "  signature:     %s\n", sigPath)
	fmt.Fprintf(a.stdout, "  alg:           %s\n", envelope.Manifest.Alg)
	fmt.Fprintf(a.stdout, "  key_id:        %s\n", envelope.Manifest.KeyID)
	fmt.Fprintf(a.stdout, "  signed_at:     %s\n", envelope.Manifest.SignedAt)
	fmt.Fprintf(a.stdout, "  bundle_sha256: %s\n", envelope.Manifest.BundleSHA256)
	return 0
}

func (a *cliApp) cmdBundleVerify(args []string, g globalFlags) int {
	fs := flag.NewFlagSet("vulnfrog bundle verify", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	bundlePubKeyPath := fs.String("bundle-pubkey", "", "path to the P-256 public key or keyring PEM (default VULNFROG_BUNDLE_PUBKEY)")
	sigPathFlag := fs.String("sig", "", "path to the signature envelope (default <bundle>.sig)")
	bundleMaxAge := fs.String("bundle-max-age", "", "maximum age of signed bundle (Go duration, 0 disables; default VULNFROG_OFFLINE_BUNDLE_MAX_AGE)")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	pos, code, ok := parseBundleSubcommand(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("bundle verify: expected exactly one <bundle-file>")
	}
	bundleFile := strings.TrimSpace(pos[0])
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	pubKeyPath := strings.TrimSpace(*bundlePubKeyPath)
	if set["bundle-pubkey"] {
		if pubKeyPath == "" {
			return a.usagef("bundle verify: --bundle-pubkey must not be empty")
		}
	} else if pubKeyPath == "" {
		pubKeyPath = strings.TrimSpace(os.Getenv("VULNFROG_BUNDLE_PUBKEY"))
	}
	if pubKeyPath == "" {
		return a.usagef("bundle verify: --bundle-pubkey is required (or set VULNFROG_BUNDLE_PUBKEY)")
	}
	sigPath := strings.TrimSpace(*sigPathFlag)
	if sigPath == "" {
		sigPath = analyzer.DefaultBundleSignaturePath(bundleFile)
	}
	var maxAge time.Duration
	if env, envSet := os.LookupEnv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE"); envSet {
		parsed, err := config.ParseOfflineBundleMaxAge(env)
		if err != nil {
			return a.usagef("bundle verify: invalid VULNFROG_OFFLINE_BUNDLE_MAX_AGE: %v", err)
		}
		maxAge = parsed
	}
	if set["bundle-max-age"] {
		parsed, err := config.ParseOfflineBundleMaxAge(*bundleMaxAge)
		if err != nil {
			return a.usagef("bundle verify: invalid --bundle-max-age: %v", err)
		}
		maxAge = parsed
	}

	verified, err := analyzer.LoadOfflineBundleWithOptions(bundleFile, analyzer.BundleLoadOptions{
		PublicKeyPath:    pubKeyPath,
		SignaturePath:    sigPath,
		RequireSignature: true,
		MaxAge:           maxAge,
	})
	if err != nil {
		fmt.Fprintf(a.stderr, "vulnfrog bundle verify: %v\n", err)
		return 1
	}
	if verified == nil || verified.Manifest == nil || verified.Bundle == nil {
		fmt.Fprintln(a.stderr, "vulnfrog bundle verify: verified bundle is missing manifest or content")
		return 1
	}
	manifest := verified.Manifest
	advisories := len(verified.Bundle.Advisories)
	kevCVEs := len(verified.Bundle.KEVCVEs)
	epssScores := len(verified.Bundle.EPSSScores)
	expiresAt := ""
	if !verified.ExpiresAt.IsZero() {
		expiresAt = verified.ExpiresAt.UTC().Format(time.RFC3339)
	}

	if g.JSON || *jsonOut {
		if err := writeJSONOut(a.stdout, struct {
			Status       string `json:"status"`
			Bundle       string `json:"bundle"`
			Signature    string `json:"signature"`
			Alg          string `json:"alg"`
			KeyID        string `json:"key_id"`
			SignedAt     string `json:"signed_at"`
			ExpiresAt    string `json:"expires_at,omitempty"`
			BundleSHA256 string `json:"bundle_sha256"`
			Advisories   int    `json:"advisories"`
			KEVCVEs      int    `json:"kev_cves"`
			EPSSScores   int    `json:"epss_scores"`
		}{
			Status:       "verified",
			Bundle:       bundleFile,
			Signature:    sigPath,
			Alg:          manifest.Alg,
			KeyID:        manifest.KeyID,
			SignedAt:     manifest.SignedAt,
			ExpiresAt:    expiresAt,
			BundleSHA256: verified.BundleSHA256,
			Advisories:   advisories,
			KEVCVEs:      kevCVEs,
			EPSSScores:   epssScores,
		}); err != nil {
			return a.errf("bundle verify: %v", err)
		}
		return 0
	}

	fmt.Fprintln(a.stdout, "status: verified")
	fmt.Fprintf(a.stdout, "  bundle:        %s\n", bundleFile)
	fmt.Fprintf(a.stdout, "  signature:     %s\n", sigPath)
	fmt.Fprintf(a.stdout, "  alg:           %s\n", manifest.Alg)
	fmt.Fprintf(a.stdout, "  key_id:        %s\n", manifest.KeyID)
	fmt.Fprintf(a.stdout, "  signed_at:     %s\n", manifest.SignedAt)
	if expiresAt != "" {
		fmt.Fprintf(a.stdout, "  expires_at:    %s\n", expiresAt)
	}
	fmt.Fprintf(a.stdout, "  bundle_sha256: %s\n", verified.BundleSHA256)
	fmt.Fprintf(a.stdout, "  advisories:    %d\n", advisories)
	fmt.Fprintf(a.stdout, "  kev_cves:      %d\n", kevCVEs)
	fmt.Fprintf(a.stdout, "  epss_scores:   %d\n", epssScores)
	return 0
}

func resolveCanonicalPath(p string) (string, error) {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Abs(real)
	}
	vol := filepath.VolumeName(p)
	var cur, rest string
	if filepath.IsAbs(p) {
		cur = vol + string(os.PathSeparator)
		rest = strings.TrimLeft(p[len(vol):], `/\`)
	} else {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		cur = cwd
		if real, err := filepath.EvalSymlinks(cwd); err == nil {
			cur = real
		}
		rest = p
	}
	segments := strings.FieldsFunc(rest, func(r rune) bool {
		return r == os.PathSeparator || r == '/'
	})
	sep := string(os.PathSeparator)
	for _, seg := range segments {
		if seg == "." {
			continue
		}
		next := cur
		if !strings.HasSuffix(next, sep) {
			next += sep
		}
		next += seg
		if real, err := filepath.EvalSymlinks(next); err == nil {
			cur = real
		} else {
			cur = next
		}
	}
	return cur, nil
}

func sameResolvedPath(a, b string) (bool, error) {
	if infoA, errA := os.Stat(a); errA == nil {
		if infoB, errB := os.Stat(b); errB == nil && os.SameFile(infoA, infoB) {
			return true, nil
		}
	}
	ca, err := resolveCanonicalPath(a)
	if err != nil {
		return false, err
	}
	cb, err := resolveCanonicalPath(b)
	if err != nil {
		return false, err
	}
	if ca == cb {
		return true, nil
	}
	if infoA, errA := os.Stat(ca); errA == nil {
		if infoB, errB := os.Stat(cb); errB == nil && os.SameFile(infoA, infoB) {
			return true, nil
		}
	}
	return false, nil
}

func writePrivateTemp(dir, pattern string, data []byte) (string, error) {
	f, err := createPrivateTempFile(dir, pattern)
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func resolveTargetDirAndBase(path string) (string, string, error) {
	resolved, err := resolveCanonicalPath(path)
	if err != nil {
		return "", "", err
	}
	return filepath.Dir(resolved), filepath.Base(resolved), nil
}

func keygenForce(privPath, pubPath string, privPEM, pubPEM []byte) error {
	privDir, privBase, err := resolveTargetDirAndBase(privPath)
	if err != nil {
		return fmt.Errorf("resolve private key path: %w", err)
	}
	privTmp, err := writePrivateTemp(privDir, "."+privBase+".tmp-*", privPEM)
	if err != nil {
		return fmt.Errorf("stage private key: %w", err)
	}
	pubTmp, err := stageTempFile(pubPath, pubPEM, 0o644)
	if err != nil {
		_ = os.Remove(privTmp)
		return fmt.Errorf("stage public key: %w", err)
	}

	var backupPath string
	hadExistingPriv := false
	if _, err := os.Lstat(privPath); err == nil {
		hadExistingPriv = true
		backup, err := createPrivateTempFile(privDir, "."+privBase+".bak-*")
		if err != nil {
			_ = os.Remove(privTmp)
			_ = os.Remove(pubTmp)
			return fmt.Errorf("backup private key: %w", err)
		}
		backupPath = backup.Name()
		if err := backup.Close(); err != nil {
			_ = os.Remove(backupPath)
			_ = os.Remove(privTmp)
			_ = os.Remove(pubTmp)
			return fmt.Errorf("backup private key: %w", err)
		}
		if err := os.Rename(privPath, backupPath); err != nil {
			_ = os.Remove(backupPath)
			_ = os.Remove(privTmp)
			_ = os.Remove(pubTmp)
			return fmt.Errorf("backup private key: %w", err)
		}
	} else if !os.IsNotExist(err) {
		_ = os.Remove(privTmp)
		_ = os.Remove(pubTmp)
		return fmt.Errorf("inspect private key: %w", err)
	}

	if err := os.Rename(privTmp, privPath); err != nil {
		_ = os.Remove(privTmp)
		_ = os.Remove(pubTmp)
		if backupPath != "" {
			_ = os.Rename(backupPath, privPath)
		}
		return fmt.Errorf("write private key: %w", err)
	}
	if privInfo, err1 := os.Stat(privPath); err1 == nil {
		if pubInfo, err2 := os.Stat(pubPath); err2 == nil && os.SameFile(privInfo, pubInfo) {
			_ = os.Remove(pubTmp)
			_ = os.Remove(privPath)
			if backupPath != "" {
				_ = os.Rename(backupPath, privPath)
			}
			return errors.New("--private-key and --bundle-pubkey refer to the same file")
		}
	}
	if err := os.Rename(pubTmp, pubPath); err != nil {
		_ = os.Remove(pubTmp)
		if hadExistingPriv {
			_ = os.Remove(privPath)
			_ = os.Rename(backupPath, privPath)
		} else {
			_ = os.Remove(privPath)
		}
		return fmt.Errorf("write public key: %w", err)
	}
	if backupPath != "" {
		_ = os.Remove(backupPath)
	}
	return nil
}

func writeNewFileExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func stageTempFile(path string, data []byte, perm os.FileMode) (string, error) {
	dir, base, err := resolveTargetDirAndBase(path)
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return "", err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmpPath, err := stageTempFile(path, data, perm)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
