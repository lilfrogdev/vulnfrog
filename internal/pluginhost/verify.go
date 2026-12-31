package pluginhost

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type Keyring struct {
	keys []*ecdsa.PublicKey
	ids  []string
}

func NewKeyring(keys ...*ecdsa.PublicKey) (*Keyring, error) {
	if len(keys) < 1 || len(keys) > MaxKeyringKeys {
		return nil, fmt.Errorf("expected 1 to %d plugin public keys", MaxKeyringKeys)
	}
	r := &Keyring{}
	for _, key := range keys {
		if err := keymaterial.ValidatePublicKey(key, "plugin"); err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return nil, err
		}
		// Store an independent key so the caller cannot mutate a trust decision.
		pub, err := keymaterial.ParsePublicKeyDER(der, "plugin")
		if err != nil {
			return nil, err
		}
		id, err := keymaterial.KeyID(pub, "plugin")
		if err != nil {
			return nil, err
		}
		if slices.Contains(r.ids, id) {
			return nil, errors.New("duplicate plugin public key")
		}
		r.keys = append(r.keys, pub)
		r.ids = append(r.ids, id)
	}
	return r, nil
}

func ParseKeyringPEM(pemBytes []byte) (*Keyring, error) {
	const end = "-----END PUBLIC KEY-----"
	if len(pemBytes) > releaseverify.MaxReleasePubKeyBytes {
		return nil, errors.New("plugin keyring too large")
	}
	var keys []*ecdsa.PublicKey
	for rest := bytes.TrimSpace(pemBytes); len(rest) != 0; {
		i := bytes.Index(rest, []byte(end))
		if i < 0 || len(keys) == MaxKeyringKeys {
			return nil, errors.New("invalid or oversized plugin keyring")
		}
		block := rest[:i+len(end)]
		pub, err := keymaterial.ParsePublicKeyPEM(block, "plugin", releaseverify.MaxReleasePubKeyBytes)
		if err != nil {
			return nil, err
		}
		keys = append(keys, pub)
		rest = bytes.TrimSpace(rest[len(block):])
	}
	return NewKeyring(keys...)
}

func LoadKeyringFile(path string, opts releaseverify.FileTrustOptions) (*Keyring, error) {
	if !opts.RequireTrustedPath {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		path = abs
	}
	data, err := releaseverify.ReadRegularFileNoFollow(path, releaseverify.MaxReleasePubKeyBytes, opts)
	if err != nil {
		return nil, err
	}
	return ParseKeyringPEM(data)
}

func (r *Keyring) Len() int {
	if r == nil {
		return 0
	}
	return len(r.keys)
}

func (r *Keyring) KeyIDs() []string {
	if r == nil {
		return nil
	}
	return slices.Clone(r.ids)
}

func (r *Keyring) VerifySignature(message, sigRaw []byte) (string, error) {
	if r.Len() == 0 {
		return "", errors.New("plugin signature requires a trusted keyring")
	}
	for i, key := range r.keys {
		if releaseverify.VerifyECDSASignature(key, message, sigRaw) == nil {
			return r.ids[i], nil
		}
	}
	return "", errors.New("plugin signature verification failed")
}

const signedHeader = "# vulnfrog-plugin: "

func ExtractSignedPluginHeader(sums []byte) (name string, ver version.Semver, rawVer string, err error) {
	for raw := range strings.SplitSeq(string(sums), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		comment, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
		if !ok || !strings.HasPrefix(strings.TrimSpace(comment), "vulnfrog-plugin:") {
			continue
		}
		value, ok := strings.CutPrefix(line, signedHeader)
		if name != "" || !ok {
			return "", version.Semver{}, "", errors.New("duplicate or malformed vulnfrog-plugin header")
		}
		name, rawVer, ok = strings.Cut(value, "@")
		if !ok || ValidatePluginName(name) != nil {
			return "", version.Semver{}, "", errors.New("invalid signed plugin identity")
		}
		ver, err = pluginVersion(rawVer)
		if err != nil {
			return "", version.Semver{}, "", err
		}
	}
	if name == "" {
		return "", version.Semver{}, "", errors.New("missing vulnfrog-plugin header")
	}
	return name, ver, rawVer, nil
}

type VerifyOptions struct {
	PluginDir, PluginName, Platform, CurrentVulnfrogVersion string
	Keyring                                                 *Keyring
	TrustOpts                                               releaseverify.FileTrustOptions
	AllowUnsignedDev                                        bool
	Mode                                                    Mode
	HubPin                                                  *HubPluginPin
	allowTestTrust                                          bool
}

type VerifyResult struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Platform    string   `json:"platform"`
	BinPath     string   `json:"bin_path"`
	SHA256      string   `json:"sha256"`
	SignerKeyID string   `json:"signer_key_id,omitempty"`
	UnsignedDev bool     `json:"unsigned_dev,omitempty"`
	Manifest    Manifest `json:"manifest"`
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func verifyMetadata(opts VerifyOptions, files map[string][]byte) (*VerifyResult, error) {
	sums := files[ChecksumsFileName]
	sig, signed := files[SignatureFileName]
	var signer string
	if signed || opts.Keyring != nil || !opts.AllowUnsignedDev || opts.Mode != ModeCLI {
		if !signed {
			return nil, errors.New("missing plugin signature")
		}
		id, err := opts.Keyring.VerifySignature(sums, sig)
		if err != nil {
			return nil, err
		}
		signer = id
	}
	name, _, tag, err := ExtractSignedPluginHeader(sums)
	if err != nil {
		return nil, err
	}
	if opts.PluginName != "" && name != opts.PluginName {
		return nil, errors.New("signed plugin name does not match requested plugin")
	}
	data := files[ManifestFileName]
	digest, err := releaseverify.ParseSHA256SumsStrict(sums, ManifestFileName)
	if err != nil || digest != shaHex(data) {
		return nil, errors.New("plugin manifest checksum mismatch")
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil, err
	}
	if name != m.Name || tag != m.Version {
		return nil, errors.New("signed plugin identity does not match manifest")
	}
	if m.MinVulnfrogVersion != "" {
		if strings.TrimSpace(opts.CurrentVulnfrogVersion) == "" {
			return nil, errors.New("plugin requires current vulnfrog version to satisfy min_vulnfrog_version")
		}
		minimum, err := version.ParseSemver(m.MinVulnfrogVersion)
		if err != nil {
			return nil, fmt.Errorf("invalid min_vulnfrog_version: %w", err)
		}
		current, err := version.ParseSemver(opts.CurrentVulnfrogVersion)
		if err != nil {
			return nil, fmt.Errorf("invalid current vulnfrog version: %w", err)
		}
		if version.CompareSemver(current, minimum) < 0 {
			return nil, fmt.Errorf("plugin requires vulnfrog %s or newer", m.MinVulnfrogVersion)
		}
	}
	if opts.Platform == "" {
		opts.Platform = CurrentPlatform()
	}
	a, ok := m.Artifacts[opts.Platform]
	if !ok {
		return nil, fmt.Errorf("plugin does not support %q", opts.Platform)
	}
	hash, err := releaseverify.ParseSHA256SumsStrict(sums, a.Bin)
	if err != nil || hash != a.SHA256 {
		return nil, errors.New("plugin binary checksum does not match manifest")
	}
	if pin := opts.HubPin; pin != nil && (pin.Name != name || (pin.Version != "" && pin.Version != tag) || pin.SHA256 != hash) {
		return nil, errors.New("plugin does not match hub pin")
	}
	return &VerifyResult{
		Name: name, Version: tag, Platform: opts.Platform, Manifest: m,
		BinPath: filepath.Join(opts.PluginDir, name, a.Bin), SHA256: hash,
		SignerKeyID: signer, UnsignedDev: !signed,
	}, nil
}

func pluginDir(dir string, trust releaseverify.FileTrustOptions) (string, error) {
	if dir == "" || strings.IndexFunc(dir, unicode.IsControl) >= 0 {
		return "", errors.New("invalid plugin directory")
	}
	if trust.RequireTrustedPath {
		if !filepath.IsAbs(dir) || slices.Contains(strings.Split(filepath.ToSlash(dir), "/"), "..") ||
			releaseverify.IsUnsafeTrustPath(filepath.ToSlash(filepath.Clean(dir))) {
			return "", errors.New("untrusted plugin directory")
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if filepath.Dir(abs) == abs {
		return "", errors.New("plugin directory must not be the filesystem root")
	}
	return abs, nil
}

func (opts *VerifyOptions) prepare() error {
	if opts.Mode == "" {
		opts.Mode = ModeCLI
	}
	if err := validateMode(opts.Mode, opts.AllowUnsignedDev); err != nil {
		return err
	}
	if opts.Mode == ModeHub && !opts.allowTestTrust {
		opts.TrustOpts = hubTrust()
	}
	dir, err := pluginDir(opts.PluginDir, opts.TrustOpts)
	opts.PluginDir = dir
	return err
}

func VerifyInstalledPluginForTest(tb interface{ Helper() }, opts VerifyOptions) (*VerifyResult, error) {
	if tb == nil {
		return nil, errors.New("verify test helper requires a testing handle")
	}
	tb.Helper()
	opts.allowTestTrust = true
	return VerifyInstalledPlugin(opts)
}

func VerifyInstalledPlugin(opts VerifyOptions) (*VerifyResult, error) {
	if err := opts.prepare(); err != nil {
		return nil, err
	}
	v, err := verifyInstalled(opts)
	if err != nil {
		return nil, err
	}
	lf, err := loadLockfile(filepath.Join(opts.PluginDir, LockfileName), opts.TrustOpts)
	if err != nil {
		return nil, err
	}
	if entry, exists := lf.Plugins[v.Name]; exists && !v.matches(entry) {
		return nil, errors.New("plugin does not match lockfile")
	}
	return v, nil
}

var metadataLimits = map[string]int64{
	ManifestFileName:  maxManifestBytes,
	ChecksumsFileName: releaseverify.MaxChecksumsBytes,
	SignatureFileName: releaseverify.MaxReleaseSigBytes,
}

func verifyInstalled(opts VerifyOptions) (*VerifyResult, error) {
	if err := ValidatePluginName(opts.PluginName); err != nil {
		return nil, err
	}
	files := make(map[string][]byte)
	for name, limit := range metadataLimits {
		path := filepath.Join(opts.PluginDir, opts.PluginName, name)
		data, err := releaseverify.ReadRegularFileNoFollow(path, limit, opts.TrustOpts)
		if name == SignatureFileName && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files[name] = data
	}
	verified, err := verifyMetadata(opts, files)
	if err != nil {
		return nil, err
	}
	f, err := openAndVerifyBinary(opts.PluginDir, verified.Name, filepath.Base(verified.BinPath), verified.SHA256, opts.TrustOpts)
	if err != nil {
		return nil, err
	}
	return verified, f.Close()
}

func (v *VerifyResult) matches(e LockEntry) bool {
	return v.Name == e.Name && v.Platform == e.Platform && v.Version == e.Version && v.SHA256 == e.SHA256 &&
		e.BinPath == v.BinPath && v.SignerKeyID == e.SignerKeyID && v.UnsignedDev == e.UnsignedDev
}

func VerifyAllInstalled(dir string, opts VerifyOptions) ([]VerifyResult, error) {
	opts.PluginDir = dir
	if err := opts.prepare(); err != nil {
		return nil, err
	}
	lf, err := loadLockfile(filepath.Join(opts.PluginDir, LockfileName), opts.TrustOpts)
	if err != nil {
		return nil, err
	}
	results := make([]VerifyResult, 0, len(lf.Plugins))
	for _, name := range slices.Sorted(maps.Keys(lf.Plugins)) {
		opts.PluginName = name
		v, err := verifyInstalled(opts)
		if err != nil {
			return nil, fmt.Errorf("verify plugin %q: %w", name, err)
		}
		if !v.matches(lf.Plugins[name]) {
			return nil, fmt.Errorf("plugin %q does not match lockfile", name)
		}
		results = append(results, *v)
	}
	return results, nil
}
