package pluginhost

import (
	"archive/tar"
	"compress/gzip"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"gopkg.in/yaml.v3"
)

type PackOptions struct {
	SourceDir, ManifestPath, SignKeyPath string
	SignKey                              *ecdsa.PrivateKey
	OutputPath                           string
	AllowUnsignedDev                     bool
}

type PackResult struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	OutputPath   string            `json:"output_path"`
	BundleSHA256 string            `json:"bundle_sha256"`
	SignerKeyID  string            `json:"signer_key_id,omitempty"`
	Artifacts    map[string]string `json:"artifacts"`
}

func (opts PackOptions) signingKey() (*ecdsa.PrivateKey, error) {
	if opts.SignKeyPath != "" {
		if opts.SignKey != nil {
			return nil, errors.New("specify a single plugin signing key")
		}
		path, err := filepath.Abs(opts.SignKeyPath)
		if err != nil {
			return nil, err
		}
		const limit = 16 << 10
		data, err := releaseverify.ReadRegularFileNoFollow(path, limit, releaseverify.FileTrustOptions{})
		if err != nil {
			return nil, err
		}
		defer clear(data)
		return keymaterial.ParsePrivateKeyPEM(data, "plugin", limit)
	}
	if opts.SignKey == nil && opts.AllowUnsignedDev {
		return nil, nil
	}
	if err := keymaterial.ValidatePrivateKey(opts.SignKey, "plugin"); err != nil {
		return nil, err
	}
	return opts.SignKey, nil
}

func PackBundle(opts PackOptions) (*PackResult, error) {
	if opts.OutputPath == "" {
		return nil, errors.New("missing plugin bundle output path")
	}
	key, err := opts.signingKey()
	if err != nil {
		return nil, err
	}
	if opts.ManifestPath == "" {
		opts.ManifestPath = filepath.Join(opts.SourceDir, ManifestFileName)
	}
	if opts.SourceDir == "" {
		opts.SourceDir = filepath.Dir(opts.ManifestPath)
	}
	source, err := filepath.Abs(opts.SourceDir)
	if err != nil {
		return nil, err
	}
	path, err := filepath.Abs(opts.ManifestPath)
	if err != nil {
		return nil, err
	}
	data, err := releaseverify.ReadRegularFileNoFollow(path, maxManifestBytes, releaseverify.FileTrustOptions{})
	if err != nil {
		return nil, err
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil, err
	}
	out := &PackResult{Name: m.Name, Version: m.Version, OutputPath: opts.OutputPath, Artifacts: make(map[string]string)}
	files := make(map[string][]byte)
	digests := make(map[string]string)
	remaining := int64(maxBundleBytes)
	for platform, a := range m.Artifacts {
		if _, ok := files[a.Bin]; !ok {
			b, err := releaseverify.ReadRegularFileNoFollow(filepath.Join(source, a.Bin), remaining, releaseverify.FileTrustOptions{})
			if err != nil {
				return nil, err
			}
			if len(b) == 0 {
				return nil, fmt.Errorf("empty plugin binary %q", a.Bin)
			}
			remaining -= int64(len(b))
			files[a.Bin] = b
			digests[a.Bin] = shaHex(b)
		}
		if a.SHA256 != "" && a.SHA256 != digests[a.Bin] {
			return nil, fmt.Errorf("plugin binary checksum mismatch for %q", a.Bin)
		}
		a.SHA256 = digests[a.Bin]
		m.Artifacts[platform] = a
		out.Artifacts[platform] = a.SHA256
	}
	manifest, err := yaml.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(manifest) > maxManifestBytes {
		return nil, errors.New("packed manifest too large")
	}
	files[ManifestFileName] = manifest
	digests[ManifestFileName] = shaHex(manifest)
	var sums strings.Builder
	fmt.Fprintf(&sums, "%s%s@%s\n", signedHeader, m.Name, m.Version)
	for _, filename := range slices.Sorted(maps.Keys(digests)) {
		fmt.Fprintf(&sums, "%s  %s\n", digests[filename], filename)
	}
	if sums.Len() > releaseverify.MaxChecksumsBytes {
		return nil, errors.New("plugin checksums too large")
	}
	files[ChecksumsFileName] = []byte(sums.String())
	if key != nil {
		hash := sha256.Sum256(files[ChecksumsFileName])
		// A nil entropy source selects deterministic RFC 6979 signing in Go.
		sig, err := key.Sign(nil, hash[:], crypto.SHA256)
		if err != nil {
			return nil, err
		}
		if err := releaseverify.VerifyECDSASignature(&key.PublicKey, files[ChecksumsFileName], sig); err != nil {
			return nil, err
		}
		files[SignatureFileName] = sig
		out.SignerKeyID, err = keymaterial.KeyID(&key.PublicKey, "plugin")
		if err != nil {
			return nil, err
		}
	}
	if len(files) > maxBundleEntries {
		return nil, errors.New("too many plugin bundle entries")
	}
	hash := sha256.New()
	_, err = atomicWrite(opts.OutputPath, func(f *os.File) error {
		return writeArchive(io.MultiWriter(f, hash), files)
	})
	if err != nil {
		return nil, err
	}
	out.BundleSHA256 = hex.EncodeToString(hash.Sum(nil))
	return out, nil
}

type boundedWriter struct {
	w         io.Writer
	remaining int
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		return 0, errors.New("plugin archive exceeds 128 MiB")
	}
	w.remaining -= len(p)
	return w.w.Write(p)
}

func writeArchive(dst io.Writer, files map[string][]byte) error {
	gz := gzip.NewWriter(dst)
	tw := tar.NewWriter(&boundedWriter{w: gz, remaining: maxBundleBytes})
	for _, filename := range slices.Sorted(maps.Keys(files)) {
		mode := int64(0o755)
		if _, ok := metadataLimits[filename]; ok {
			mode = 0o644
		}
		data := files[filename]
		header := tar.Header{Name: filename, Size: int64(len(data)), Mode: mode, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(&header); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}
