package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	cryptoAssetsMaxCABundleBytes    = 4 << 20
	cryptoAssetsMaxProcPIDs         = 512
	cryptoAssetsMaxTotalMapsBytes   = 16 << 20
	cryptoAssetsMaxMapsBytes        = 2 << 20
	cryptoAssetsMaxMapsLines        = 8192
	cryptoAssetsMaxPathRunes        = 4096
	cryptoAssetsMaxDeviceRunes      = 64
	cryptoAssetsMaxNamespaceRunes   = 128
	cryptoAssetsMaxVersionRunes     = 256
	cryptoAssetsMaxNameRunes        = 1024
	cryptoAssetsMaxCommRunes        = 256
	cryptoAssetsMaxDpkgListBytes    = 2 << 20
	cryptoAssetsMaxDpkgTotalBytes   = 16 << 20
	cryptoAssetsMaxDpkgLineBytes    = 256 << 10
	cryptoAssetsSymlinkReadBufBytes = 4096
)

var defaultCryptoAssetCASourcePaths = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

var defaultCryptoAssetCATargetPaths = []string{
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/certs/ca-certificates.crt",
	"/var/lib/ca-certificates/ca-bundle.pem",
	"/usr/share/pki/ca-trust-legacy/ca-bundle.trust.crt",
	"/etc/ca-certificates/extracted/tls-ca-bundle.pem",
}

type cryptoAssetsCollectOptions struct {
	rootDir       string
	caSourcePaths []string
	caTargetPaths []string
	procRoot      string
	selfPID       int
	dpkgInfoDir   string
	hostArch      string
	procs         []models.ProcessInfo
	packages      []models.PackageInfo
	now           time.Time
	onAfterMaps   func(pid int)
}

func defaultCryptoAssetsCollectOptions() cryptoAssetsCollectOptions {
	return cryptoAssetsCollectOptions{
		rootDir:     "/",
		procRoot:    "/proc",
		selfPID:     os.Getpid(),
		dpkgInfoDir: "/var/lib/dpkg/info",
		now:         time.Now().UTC(),
	}
}

func CollectCryptoAssets(ctx context.Context, procs []models.ProcessInfo, packages []models.PackageInfo, hostArch string) (models.CryptoAssetEvidence, error) {
	opts := defaultCryptoAssetsCollectOptions()
	opts.hostArch = hostArch
	opts.procs = procs
	opts.packages = packages
	return collectCryptoAssetsWithOptions(ctx, opts)
}

var scanHostCryptoLibraries = func(context.Context, cryptoAssetsCollectOptions) ([]models.LoadedCryptoLibrary, bool, error) {
	return nil, false, nil
}

func cryptoLibraryFamilyAndVersion(base string) (string, string) {
	families := []struct {
		prefix string
		family string
	}{
		{"libcrypto", "libcrypto"},
		{"libssl", "libssl"},
		{"libgnutls", "libgnutls"},
		{"libnss3", "libnss3"},
		{"libmbedcrypto", "libmbedcrypto"},
	}
	for _, candidate := range families {
		prefix := candidate.prefix + ".so"
		if !strings.HasPrefix(base, prefix) {
			continue
		}
		rest := base[len(prefix):]
		if rest != "" && !strings.HasPrefix(rest, ".") {
			continue
		}
		if version, ok := explicitCryptoFilenameVersion(rest); ok {
			return candidate.family, version
		}
		return candidate.family, ""
	}
	return "", ""
}

func explicitCryptoFilenameVersion(suffix string) (string, bool) {
	if !strings.HasPrefix(suffix, ".") {
		return "", false
	}
	parts := strings.Split(suffix[1:], ".")
	if len(parts) != 2 && len(parts) != 3 {
		return "", false
	}
	for _, part := range parts {
		if part == "" {
			return "", false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return "", false
			}
		}
	}
	return strings.Join(parts, "."), true
}

func sanitizeCryptoAssetText(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	s = strings.TrimSpace(s)
	var b strings.Builder
	count := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func cryptoAssetsEncodedSize(libJSON, anchorJSON [][]byte, total int, libTruncated, anchorTruncated bool) int {
	size := 2
	first := true
	appendSlice := func(prefix string, items [][]byte) {
		if len(items) == 0 {
			return
		}
		if !first {
			size++
		}
		first = false
		size += len(prefix)
		for i, item := range items {
			if i > 0 {
				size++
			}
			size += len(item)
		}
		size++
	}
	appendScalar := func(raw string) {
		if !first {
			size++
		}
		first = false
		size += len(raw)
	}
	appendSlice(`"loaded_libs":[`, libJSON)
	appendSlice(`"trust_anchors":[`, anchorJSON)
	if total > 0 {
		appendScalar(`"trust_anchor_total":` + strconv.Itoa(total))
	}
	if libTruncated {
		appendScalar(`"loaded_libs_truncated":true`)
	}
	if anchorTruncated {
		appendScalar(`"trust_anchors_truncated":true`)
	}
	return size
}

func finalizeCryptoAssets(evidence *models.CryptoAssetEvidence, limits ...int) error {
	if evidence == nil {
		return nil
	}
	maxLibs := models.MaxCryptoLoadedLibs
	maxAnchors := models.MaxCryptoTrustAnchors
	maxBytes := models.MaxCryptoAssetsJSONBytes
	if len(limits) > 0 {
		maxLibs = limits[0]
	}
	if len(limits) > 1 {
		maxAnchors = limits[1]
	}
	if len(limits) > 2 {
		maxBytes = limits[2]
	}
	if maxBytes < 0 {
		maxBytes = 0
	}

	sort.SliceStable(evidence.LoadedLibs, func(i, j int) bool {
		a, b := evidence.LoadedLibs[i], evidence.LoadedLibs[j]
		if a.Library != b.Library {
			return a.Library < b.Library
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.Inode != b.Inode {
			return a.Inode < b.Inode
		}
		if a.NamespaceID != b.NamespaceID {
			return a.NamespaceID < b.NamespaceID
		}
		if a.Deleted != b.Deleted {
			return !a.Deleted
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.Provenance != b.Provenance {
			return a.Provenance < b.Provenance
		}
		if a.ProcessCount != b.ProcessCount {
			return a.ProcessCount < b.ProcessCount
		}
		for i := 0; i < len(a.SamplePIDs) && i < len(b.SamplePIDs); i++ {
			if a.SamplePIDs[i] != b.SamplePIDs[i] {
				return a.SamplePIDs[i] < b.SamplePIDs[i]
			}
		}
		return len(a.SamplePIDs) < len(b.SamplePIDs)
	})
	sort.SliceStable(evidence.TrustAnchors, func(i, j int) bool {
		a, b := evidence.TrustAnchors[i], evidence.TrustAnchors[j]
		if a.SHA256 != b.SHA256 {
			return a.SHA256 < b.SHA256
		}
		if a.SourcePath != b.SourcePath {
			return a.SourcePath < b.SourcePath
		}
		return a.Subject < b.Subject
	})

	total := evidence.TrustAnchorTotal
	if total < len(evidence.TrustAnchors) {
		total = len(evidence.TrustAnchors)
	}
	libTruncatedBase := evidence.LoadedLibsTruncated || len(evidence.LoadedLibs) > maxLibs
	if len(evidence.LoadedLibs) > maxLibs {
		evidence.LoadedLibs = evidence.LoadedLibs[:maxLibs]
	}
	anchorTruncatedBase := evidence.TrustAnchorsTruncated || len(evidence.TrustAnchors) > maxAnchors || total > len(evidence.TrustAnchors)
	if len(evidence.TrustAnchors) > maxAnchors {
		evidence.TrustAnchors = evidence.TrustAnchors[:maxAnchors]
	}
	if total > len(evidence.TrustAnchors) {
		anchorTruncatedBase = true
	}

	libJSON := make([][]byte, len(evidence.LoadedLibs))
	for i := range evidence.LoadedLibs {
		raw, err := json.Marshal(evidence.LoadedLibs[i])
		if err != nil {
			return statusError(models.CollectorStatusUnavailable, err)
		}
		libJSON[i] = raw
	}
	anchorJSON := make([][]byte, len(evidence.TrustAnchors))
	for i := range evidence.TrustAnchors {
		raw, err := json.Marshal(evidence.TrustAnchors[i])
		if err != nil {
			return statusError(models.CollectorStatusUnavailable, err)
		}
		anchorJSON[i] = raw
	}
	libTruncated := func(n int) bool { return libTruncatedBase || n < len(libJSON) }
	anchorTruncated := func(n int) bool { return anchorTruncatedBase || n < len(anchorJSON) || total > n }
	sizeFor := func(nLibs, nAnchors int) int {
		return cryptoAssetsEncodedSize(libJSON[:nLibs], anchorJSON[:nAnchors], total, libTruncated(nLibs), anchorTruncated(nAnchors))
	}

	keptLibs := 0
	for keptLibs < len(libJSON) && sizeFor(keptLibs+1, 0) <= maxBytes {
		keptLibs++
	}
	keptAnchors := 0
	for keptAnchors < len(anchorJSON) && sizeFor(keptLibs, keptAnchors+1) <= maxBytes {
		keptAnchors++
	}
	if keptLibs == 0 {
		evidence.LoadedLibs = nil
	} else {
		evidence.LoadedLibs = evidence.LoadedLibs[:keptLibs]
	}
	if keptAnchors == 0 {
		evidence.TrustAnchors = nil
	} else {
		evidence.TrustAnchors = evidence.TrustAnchors[:keptAnchors]
	}
	evidence.TrustAnchorTotal = total
	evidence.LoadedLibsTruncated = libTruncated(keptLibs)
	evidence.TrustAnchorsTruncated = anchorTruncated(keptAnchors)
	if evidence.LoadedLibsTruncated || evidence.TrustAnchorsTruncated {
		return truncatedStatusError(models.CollectorStatusPartial, errors.New("crypto asset evidence truncated"))
	}
	return nil
}
