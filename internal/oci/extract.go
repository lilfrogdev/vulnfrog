package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const (
	mediaTypeOCIIndex           = "application/vnd.oci.image.index.v1+json"
	mediaTypeDockerManifestList = "application/vnd.docker.distribution.manifest.list.v2+json"
	mediaTypeOCIManifest        = "application/vnd.oci.image.manifest.v1+json"
	mediaTypeDockerManifest     = "application/vnd.docker.distribution.manifest.v2+json"
	maxVFSWarningMessages       = 200
	maxTrackedFiles             = 4096
	maxTrackedDirEntries        = 16384
)

type imageProvider interface {
	fetchManifest(ctx context.Context, reference string, maxBytes int64) ([]byte, string, string, error)
	openBlob(ctx context.Context, digest string, maxCompressed int64) (io.ReadCloser, int64, error)
}

type ociPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant"`
}

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations"`
	Platform    *ociPlatform      `json:"platform"`
}

type manifestDocument struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Manifests     []ociDescriptor `json:"manifests"`
	Config        ociDescriptor   `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
}

type extractResult struct {
	meta           ImageMetadata
	pkgs           []ImagePackage
	removed        []ImagePackage
	partial        bool
	warnings       []string
	digestVerified bool
}

type ExtractedInventory struct {
	Meta            ImageMetadata  `json:"meta"`
	Packages        []ImagePackage `json:"packages"`
	RemovedPackages []ImagePackage `json:"removed_packages,omitempty"`
	Partial         bool           `json:"partial,omitempty"`
	Warnings        []string       `json:"warnings,omitempty"`
	DigestVerified  bool           `json:"digest_verified"`
}

type ImageExtractor interface {
	ExtractImage(ctx context.Context, rawRef string, platform string, limits ExtractLimits) (ExtractedInventory, error)
}

func inventoryFromExtractResult(res extractResult) ExtractedInventory {
	return ExtractedInventory{
		Meta:            res.meta,
		Packages:        res.pkgs,
		RemovedPackages: res.removed,
		Partial:         res.partial,
		Warnings:        res.warnings,
		DigestVerified:  res.digestVerified,
	}
}

func parseManifestDocument(data []byte) (manifestDocument, bool, error) {
	var doc manifestDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return manifestDocument{}, false, errors.New("oci: manifest is malformed")
	}
	if doc.SchemaVersion != 0 && doc.SchemaVersion != 2 {
		return manifestDocument{}, false, errors.New("oci: unsupported manifest schema version")
	}
	media := strings.ToLower(strings.TrimSpace(doc.MediaType))
	isIndex := media == mediaTypeOCIIndex || media == mediaTypeDockerManifestList || len(doc.Manifests) > 0
	if isIndex {
		if len(doc.Manifests) == 0 {
			return manifestDocument{}, true, errors.New("oci: manifest index has no manifests")
		}
		for _, desc := range doc.Manifests {
			if _, err := parseSHA256Digest(desc.Digest); err != nil {
				return manifestDocument{}, true, errors.New("oci: manifest index contains invalid digest")
			}
			if desc.Size < 0 {
				return manifestDocument{}, true, errors.New("oci: manifest index contains invalid size")
			}
		}
		if doc.MediaType == "" {
			doc.MediaType = mediaTypeOCIIndex
		}
		return doc, true, nil
	}
	if _, err := parseSHA256Digest(doc.Config.Digest); err != nil {
		return manifestDocument{}, false, errors.New("oci: manifest config descriptor is invalid")
	}
	if doc.Config.Size < 0 {
		return manifestDocument{}, false, errors.New("oci: manifest config size is invalid")
	}
	for _, desc := range doc.Layers {
		if _, err := parseSHA256Digest(desc.Digest); err != nil {
			return manifestDocument{}, false, errors.New("oci: manifest layer descriptor is invalid")
		}
		if desc.Size < 0 {
			return manifestDocument{}, false, errors.New("oci: manifest layer size is invalid")
		}
	}
	if doc.MediaType == "" {
		doc.MediaType = mediaTypeOCIManifest
	}
	return doc, false, nil
}

func parseRequestedPlatform(raw string) (ociPlatform, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ociPlatform{OS: "linux", Architecture: "amd64"}, false, nil
	}
	parts := strings.Split(raw, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return ociPlatform{}, false, errors.New("oci: platform must be os/arch or os/arch/variant")
	}
	p := ociPlatform{OS: strings.ToLower(strings.TrimSpace(parts[0])), Architecture: strings.ToLower(strings.TrimSpace(parts[1]))}
	if len(parts) == 3 {
		p.Variant = strings.ToLower(strings.TrimSpace(parts[2]))
	}
	if p.OS == "" || p.Architecture == "" {
		return ociPlatform{}, false, errors.New("oci: platform must include os and architecture")
	}
	return p, true, nil
}

func selectDescriptor(descs []ociDescriptor, want ociPlatform, explicit bool) (ociDescriptor, error) {
	if len(descs) == 0 {
		return ociDescriptor{}, errors.New("oci: no manifest descriptors available")
	}
	best := -1
	bestScore := -1
	anyPlatform := false
	for i, desc := range descs {
		if _, err := parseSHA256Digest(desc.Digest); err != nil {
			continue
		}
		if desc.Platform == nil {
			continue
		}
		anyPlatform = true
		osName := strings.ToLower(strings.TrimSpace(desc.Platform.OS))
		arch := strings.ToLower(strings.TrimSpace(desc.Platform.Architecture))
		if osName != want.OS || arch != want.Architecture {
			continue
		}
		variant := strings.ToLower(strings.TrimSpace(desc.Platform.Variant))
		if want.Variant != "" && variant != want.Variant {
			continue
		}
		score := 1
		if want.Variant != "" && variant == want.Variant {
			score = 3
		} else if want.Variant == "" && variant == "" {
			score = 2
		}
		if score > bestScore {
			bestScore = score
			best = i
		}
	}
	if best >= 0 {
		return descs[best], nil
	}
	if !explicit || !anyPlatform {
		for _, desc := range descs {
			if _, err := parseSHA256Digest(desc.Digest); err == nil {
				return desc, nil
			}
		}
	}
	return ociDescriptor{}, errors.New("oci: no manifest matches requested platform")
}

func resolveManifestDocument(ctx context.Context, provider imageProvider, data []byte, mediaHint, digest string, limits ExtractLimits, want ociPlatform, explicit bool, depth int) (manifestDocument, string, string, error) {
	doc, isIndex, err := parseManifestDocument(data)
	if err != nil {
		return manifestDocument{}, "", "", err
	}
	mediaType := strings.TrimSpace(doc.MediaType)
	if mediaType == "" {
		mediaType = strings.TrimSpace(mediaHint)
	}
	if !isIndex {
		return doc, mediaType, digest, nil
	}
	if depth >= limits.MaxIndexNestingDepth {
		return manifestDocument{}, "", "", fmt.Errorf("oci: manifest index nesting exceeds %d", limits.MaxIndexNestingDepth)
	}
	desc, err := selectDescriptor(doc.Manifests, want, explicit)
	if err != nil {
		return manifestDocument{}, "", "", err
	}
	childData, childHint, childDigest, err := provider.fetchManifest(ctx, desc.Digest, limits.MaxManifestBytes)
	if err != nil {
		return manifestDocument{}, "", "", err
	}
	if desc.Size > 0 && int64(len(childData)) != desc.Size {
		return manifestDocument{}, "", "", errors.New("oci: manifest descriptor size mismatch")
	}
	return resolveManifestDocument(ctx, provider, childData, childHint, childDigest, limits, want, explicit, depth+1)
}

type configMeta struct {
	OS           string
	Arch         string
	Variant      string
	User         string
	ExposedPorts []string
	Labels       map[string]string
	Created      *time.Time
}

func parseImageConfig(data []byte) (configMeta, error) {
	var raw struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
		Variant      string `json:"variant"`
		Created      string `json:"created"`
		Config       struct {
			User         string                     `json:"User"`
			ExposedPorts map[string]json.RawMessage `json:"ExposedPorts"`
			Labels       map[string]string          `json:"Labels"`
		} `json:"config"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return configMeta{}, errors.New("oci: image config is malformed")
	}
	meta := configMeta{
		OS:      sanitizeText(raw.OS, 64),
		Arch:    sanitizeText(raw.Architecture, 64),
		Variant: sanitizeText(raw.Variant, 64),
		User:    sanitizeText(raw.Config.User, 256),
	}
	if raw.Created != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, raw.Created); err == nil {
			utc := parsed.UTC()
			meta.Created = &utc
		}
	}
	if len(raw.Config.ExposedPorts) > 0 {
		ports := make([]string, 0, len(raw.Config.ExposedPorts))
		for port := range raw.Config.ExposedPorts {
			port = sanitizeText(port, 128)
			if port != "" {
				ports = append(ports, port)
			}
		}
		sort.Strings(ports)
		if len(ports) > 128 {
			ports = ports[:128]
		}
		meta.ExposedPorts = ports
	}
	meta.Labels = sanitizeLabels(raw.Config.Labels)
	return meta, nil
}

func platformMatchesConfig(cfg configMeta, want ociPlatform) bool {
	if !strings.EqualFold(strings.TrimSpace(cfg.OS), want.OS) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Arch), want.Architecture) {
		return false
	}
	if want.Variant != "" && !strings.EqualFold(strings.TrimSpace(cfg.Variant), want.Variant) {
		return false
	}
	return true
}

func validateRequestedPlatform(want ociPlatform, explicit bool, cfg configMeta) error {
	if !explicit || platformMatchesConfig(cfg, want) {
		return nil
	}
	got := cfg.OS + "/" + cfg.Arch
	if cfg.Variant != "" {
		got += "/" + cfg.Variant
	}
	req := want.OS + "/" + want.Architecture
	if want.Variant != "" {
		req += "/" + want.Variant
	}
	return fmt.Errorf("oci: image config platform %q does not match requested platform %q", got, req)
}

func sanitizeLabels(labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	keys := make([]string, 0, len(labels))
	for original := range labels {
		keys = append(keys, original)
	}
	sort.Strings(keys)
	out := make(map[string]string, min(len(keys), 64))
	for _, original := range keys {
		if len(out) >= 64 {
			break
		}
		if sensitiveLabelKey(original) {
			continue
		}
		key := sanitizeText(original, 256)
		if key == "" || sensitiveLabelKey(key) {
			continue
		}
		out[key] = sanitizeText(labels[original], 256)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sensitiveLabelKey(key string) bool {
	lower := strings.ToLower(key)
	for _, marker := range []string{"secret", "token", "password", "key", "auth", "credential", "cookie"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func extractImage(ctx context.Context, provider imageProvider, initialData []byte, mediaHint, initialDigest, reference string, limits ExtractLimits, platform string) (extractResult, error) {
	wantPlatform, explicit, err := parseRequestedPlatform(platform)
	if err != nil {
		return extractResult{}, err
	}
	doc, mediaType, manifestDigest, err := resolveManifestDocument(ctx, provider, initialData, mediaHint, initialDigest, limits, wantPlatform, explicit, 0)
	if err != nil {
		return extractResult{}, err
	}
	if doc.Config.Size > limits.MaxConfigBytes {
		return extractResult{}, fmt.Errorf("oci: image config exceeds %d bytes", limits.MaxConfigBytes)
	}
	configData, err := readBlobVerified(ctx, provider, doc.Config.Digest, doc.Config.Size, limits.MaxConfigBytes)
	if err != nil {
		return extractResult{}, err
	}
	cfg, err := parseImageConfig(configData)
	if err != nil {
		return extractResult{}, err
	}
	if err := validateRequestedPlatform(wantPlatform, explicit, cfg); err != nil {
		return extractResult{}, err
	}
	meta := ImageMetadata{
		Reference:    reference,
		Digest:       manifestDigest,
		MediaType:    mediaType,
		OS:           cfg.OS,
		Arch:         cfg.Arch,
		Variant:      cfg.Variant,
		User:         cfg.User,
		ExposedPorts: cfg.ExposedPorts,
		Labels:       cfg.Labels,
		Created:      cfg.Created,
	}
	if initialDigest != "" && initialDigest != manifestDigest {
		meta.IndexDigest = initialDigest
	}
	if len(doc.Layers) > limits.MaxLayers {
		return extractResult{}, fmt.Errorf("oci: layer count exceeds %d", limits.MaxLayers)
	}
	state := newExtractState(limits)
	for i, layerDesc := range doc.Layers {
		if err := ctx.Err(); err != nil {
			return extractResult{}, err
		}
		if layerDesc.Size > limits.MaxCompressedLayerBytes {
			return extractResult{}, fmt.Errorf("oci: layer %d exceeds %d bytes", i, limits.MaxCompressedLayerBytes)
		}
		if layerDesc.Size > 0 && state.totalCompressed+layerDesc.Size > limits.MaxTotalCompressedBytes {
			return extractResult{}, fmt.Errorf("oci: total compressed layer bytes exceed %d", limits.MaxTotalCompressedBytes)
		}
		body, _, err := provider.openBlob(ctx, layerDesc.Digest, limits.MaxCompressedLayerBytes)
		if err != nil {
			return extractResult{}, err
		}
		computed, err := state.processLayer(ctx, body, layerDesc.Digest, layerDesc.Size, i)
		_ = body.Close()
		if err != nil {
			return extractResult{}, err
		}
		meta.LayerDigests = append(meta.LayerDigests, computed)
	}
	result := state.finalize(meta)
	result.digestVerified = true
	return result, nil
}

func readBlobVerified(ctx context.Context, provider imageProvider, digest string, descSize, maxBytes int64) ([]byte, error) {
	if _, err := parseSHA256Digest(digest); err != nil {
		return nil, err
	}
	if descSize > maxBytes {
		return nil, fmt.Errorf("oci: blob exceeds %d bytes", maxBytes)
	}
	body, _, err := provider.openBlob(ctx, digest, maxBytes)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, errors.New("oci: blob read failed")
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("oci: blob exceeds %d bytes", maxBytes)
	}
	sum := sha256.Sum256(data)
	computed := "sha256:" + hex.EncodeToString(sum[:])
	if computed != digest {
		return nil, errors.New("oci: blob digest mismatch")
	}
	if descSize > 0 && int64(len(data)) != descSize {
		return nil, errors.New("oci: blob size does not match descriptor")
	}
	return data, nil
}

type vfsEntry struct {
	layerIndex   int
	layerDigest  string
	size         int64
	retained     bool
	retainedSize int64
}

type osReleaseInfo struct {
	distro  string
	version string
}

type extractState struct {
	limits                ExtractLimits
	vfs                   map[string]vfsEntry
	tracked               map[string]struct{}
	dirIndex              map[string]map[string]struct{}
	sourcePackages        map[string][]ImagePackage
	osReleases            map[string]osReleaseInfo
	detachedPaths         map[string]struct{}
	removed               []ImagePackage
	warnings              []string
	seenWarnings          map[string]struct{}
	partial               bool
	activePkgCount        int
	retainedBytes         int64
	totalCompressed       int64
	totalUncompressed     int64
	totalEntries          int
	binariesInspected     int
	dirEntryCount         int
	warnedBinaryCap       bool
	warnedPackageCap      bool
	warnedRetainedCap     bool
	warnedRemovedCap      bool
	warnedEntriesCap      bool
	warnedBinSizeCap      bool
	warnedFileSizeCap     bool
	warnedTrackedFilesCap bool
	warnedDirIndexCap     bool
}

func newExtractState(limits ExtractLimits) *extractState {
	return &extractState{
		limits:         limits,
		vfs:            map[string]vfsEntry{},
		tracked:        map[string]struct{}{},
		dirIndex:       map[string]map[string]struct{}{},
		sourcePackages: map[string][]ImagePackage{},
		osReleases:     map[string]osReleaseInfo{},
		seenWarnings:   map[string]struct{}{},
	}
}

func (st *extractState) warn(msg string) {
	st.partial = true
	if _, dup := st.seenWarnings[msg]; dup {
		return
	}
	if len(st.warnings) >= st.limits.MaxWarnings {
		return
	}
	st.seenWarnings[msg] = struct{}{}
	st.warnings = append(st.warnings, msg)
}

type stagedFile struct {
	path      string
	size      int64
	kind      sourceKind
	packages  []ImagePackage
	osRelease osReleaseInfo
}

type stagedLayer struct {
	dirs         []string
	opaqueDirs   []string
	whiteouts    []string
	nonRegular   []string
	files        []stagedFile
	entryCount   int
	packageCount int
	warnings     []string
	seenWarnings map[string]struct{}
	partial      bool
}

func (s *stagedLayer) warn(msg string, max int) {
	s.partial = true
	if s.seenWarnings == nil {
		s.seenWarnings = map[string]struct{}{}
	}
	if _, dup := s.seenWarnings[msg]; dup {
		return
	}
	if len(s.warnings) >= max {
		return
	}
	s.seenWarnings[msg] = struct{}{}
	s.warnings = append(s.warnings, msg)
}

type limitedHashReader struct {
	ctx        context.Context
	r          io.Reader
	h          hash.Hash
	layerLimit int64
	totalLimit int64
	layerUsed  int64
	totalUsed  int64
}

var errCompressedLimit = errors.New("compressed layer limit exceeded")

func (r *limitedHashReader) Read(p []byte) (int, error) {
	if r.ctx != nil {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
	}
	if r.layerUsed > r.layerLimit || r.totalUsed > r.totalLimit {
		return 0, errCompressedLimit
	}
	allowedLayer := r.layerLimit - r.layerUsed
	allowedTotal := r.totalLimit - r.totalUsed
	allowed := allowedLayer
	if allowedTotal < allowed {
		allowed = allowedTotal
	}
	maxRead := len(p)
	if int64(maxRead) > allowed+1 {
		maxRead = int(allowed + 1)
	}
	if maxRead <= 0 {
		return 0, nil
	}
	n, err := r.r.Read(p[:maxRead])
	if n > 0 {
		if int64(n) > allowed {
			return 0, errCompressedLimit
		}
		_, _ = r.h.Write(p[:n])
		r.layerUsed += int64(n)
		r.totalUsed += int64(n)
	}
	return n, err
}

type uncompressedLimitReader struct {
	ctx        context.Context
	r          io.Reader
	layerLimit int64
	totalLimit int64
	layerUsed  int64
	totalUsed  int64
}

var errUncompressedLimit = errors.New("uncompressed layer limit exceeded")

func (r *uncompressedLimitReader) Read(p []byte) (int, error) {
	if r.ctx != nil {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
	}
	if r.layerUsed > r.layerLimit || r.totalUsed > r.totalLimit {
		return 0, errUncompressedLimit
	}
	allowedLayer := r.layerLimit - r.layerUsed
	allowedTotal := r.totalLimit - r.totalUsed
	allowed := allowedLayer
	if allowedTotal < allowed {
		allowed = allowedTotal
	}
	maxRead := len(p)
	if int64(maxRead) > allowed+1 {
		maxRead = int(allowed + 1)
	}
	if maxRead <= 0 {
		return 0, nil
	}
	n, err := r.r.Read(p[:maxRead])
	if n > 0 {
		if int64(n) > allowed {
			return 0, errUncompressedLimit
		}
		r.layerUsed += int64(n)
		r.totalUsed += int64(n)
	}
	return n, err
}

func (st *extractState) processLayer(ctx context.Context, body io.Reader, expectedDigest string, sizeHint int64, layerIndex int) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if sizeHint > st.limits.MaxCompressedLayerBytes {
		return "", fmt.Errorf("oci: layer %d exceeds %d bytes", layerIndex, st.limits.MaxCompressedLayerBytes)
	}
	hasher := sha256.New()
	compressed := &limitedHashReader{
		ctx:        ctx,
		r:          body,
		h:          hasher,
		layerLimit: st.limits.MaxCompressedLayerBytes,
		totalLimit: st.limits.MaxTotalCompressedBytes - st.totalCompressed,
	}
	var prefix [4]byte
	prefixLen := 0
	for prefixLen < len(prefix) {
		n, err := compressed.Read(prefix[prefixLen:])
		prefixLen += n
		if err != nil {
			if err == io.EOF {
				break
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", ctxErr
			}
			if errors.Is(err, errCompressedLimit) {
				return "", fmt.Errorf("oci: layer %d exceeds compressed byte limit", layerIndex)
			}
			return "", errors.New("oci: layer read failed")
		}
		if n == 0 && err == nil {
			break
		}
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	zstd := prefixLen == 4 && prefix[0] == 0x28 && prefix[1] == 0xb5 && prefix[2] == 0x2f && prefix[3] == 0xfd
	if zstd {
		staged := &stagedLayer{}
		staged.warn(fmt.Sprintf("zstd layer %d is unsupported and was skipped", layerIndex), st.limits.MaxWarnings)
		for {
			_, err := io.Copy(io.Discard, compressed)
			if err == nil {
				break
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", ctxErr
			}
			if errors.Is(err, errCompressedLimit) {
				return "", fmt.Errorf("oci: layer %d exceeds compressed byte limit", layerIndex)
			}
			return "", errors.New("oci: layer read failed")
		}
		computed := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
		if expectedDigest != "" && computed != expectedDigest {
			return "", errors.New("oci: layer digest mismatch")
		}
		st.totalCompressed += compressed.layerUsed
		if err := st.commitLayer(staged, layerIndex, computed, ctx); err != nil {
			return "", err
		}
		return computed, nil
	}
	gzipped := prefixLen >= 2 && prefix[0] == 0x1f && prefix[1] == 0x8b
	combined := io.MultiReader(bytes.NewReader(prefix[:prefixLen]), compressed)
	var rawReader io.Reader = combined
	var gz *gzip.Reader
	if gzipped {
		var err error
		gz, err = gzip.NewReader(combined)
		if err != nil {
			return "", fmt.Errorf("oci: layer %d is not a valid gzip stream", layerIndex)
		}
		rawReader = gz
	}
	uncompressed := &uncompressedLimitReader{
		ctx:        ctx,
		r:          rawReader,
		layerLimit: st.limits.MaxUncompressedLayerBytes,
		totalLimit: st.limits.MaxTotalUncompressedBytes - st.totalUncompressed,
	}
	staged, err := st.stageTar(ctx, uncompressed, layerIndex)
	if err != nil {
		if gz != nil {
			_ = gz.Close()
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		if errors.Is(err, errUncompressedLimit) {
			return "", fmt.Errorf("oci: layer %d exceeds uncompressed byte limit", layerIndex)
		}
		return "", err
	}
	if _, err := io.Copy(io.Discard, uncompressed); err != nil {
		if gz != nil {
			_ = gz.Close()
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		if errors.Is(err, errUncompressedLimit) {
			return "", fmt.Errorf("oci: layer %d exceeds uncompressed byte limit", layerIndex)
		}
		return "", fmt.Errorf("oci: layer %d decompression failed", layerIndex)
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", ctxErr
			}
			return "", fmt.Errorf("oci: layer %d gzip validation failed", layerIndex)
		}
	}
	if _, err := io.Copy(io.Discard, compressed); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		if errors.Is(err, errCompressedLimit) {
			return "", fmt.Errorf("oci: layer %d exceeds compressed byte limit", layerIndex)
		}
		return "", errors.New("oci: layer read failed")
	}
	computed := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	if expectedDigest != "" && computed != expectedDigest {
		return "", errors.New("oci: layer digest mismatch")
	}
	st.totalCompressed += compressed.layerUsed
	st.totalUncompressed += uncompressed.layerUsed
	if err := st.commitLayer(staged, layerIndex, computed, ctx); err != nil {
		return "", err
	}
	return computed, nil
}

func normalizeTarPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty tar path")
	}
	if len(raw) > 4096 {
		return "", errors.New("tar path is too long")
	}
	if strings.IndexByte(raw, 0) >= 0 {
		return "", errors.New("tar path contains NUL")
	}
	if strings.Contains(raw, "\\") {
		return "", errors.New("tar path contains backslash")
	}
	if strings.HasPrefix(raw, "/") {
		return "", errors.New("tar path must be relative")
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && ((trimmed[0] >= 'A' && trimmed[0] <= 'Z') || (trimmed[0] >= 'a' && trimmed[0] <= 'z')) && trimmed[1] == ':' {
		return "", errors.New("tar path contains a drive letter")
	}
	raw = strings.TrimRight(raw, "/")
	if raw == "" || raw == "." || raw == "./" {
		return "/", nil
	}
	var parts []string
	for _, part := range strings.Split(raw, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return "", errors.New("tar path contains traversal")
		}
		if strings.Contains(part, ":") && len(part) == 2 && ((part[0] >= 'A' && part[0] <= 'Z') || (part[0] >= 'a' && part[0] <= 'z')) {
			return "", errors.New("tar path contains a drive letter")
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return "/", nil
	}
	return "/" + strings.Join(parts, "/"), nil
}

func joinVirtualPath(dir, name string) string {
	if dir == "/" || dir == "" {
		return "/" + name
	}
	return strings.TrimRight(dir, "/") + "/" + name
}

func (st *extractState) stageTar(ctx context.Context, unc *uncompressedLimitReader, layerIndex int) (*stagedLayer, error) {
	staged := &stagedLayer{}
	tarReader := tar.NewReader(unc)
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		hdr, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			if errors.Is(err, errUncompressedLimit) {
				return nil, err
			}
			return nil, fmt.Errorf("oci: layer %d contains a corrupt tar stream", layerIndex)
		}
		if hdr == nil {
			continue
		}
		nextCount := staged.entryCount + 1
		if nextCount > st.limits.MaxEntriesPerLayer || st.totalEntries+nextCount > st.limits.MaxTotalEntries {
			if !st.warnedEntriesCap {
				st.warnedEntriesCap = true
				staged.warn("tar entry limit reached; remaining entries were skipped", st.limits.MaxWarnings)
			} else {
				staged.partial = true
			}
			break
		}
		staged.entryCount = nextCount
		if hdr.Size < 0 {
			return nil, errors.New("oci: layer tar entry has invalid size")
		}
		vpath, err := normalizeTarPath(hdr.Name)
		if err != nil {
			return nil, fmt.Errorf("oci: layer %d rejected tar path: %w", layerIndex, err)
		}
		base := pathBase(vpath)
		if strings.HasPrefix(base, ".wh.") {
			dir := path.Dir(vpath)
			if dir == "." || dir == "" {
				dir = "/"
			}
			target := strings.TrimPrefix(base, ".wh.")
			if target == ".wh..opq" {
				staged.opaqueDirs = append(staged.opaqueDirs, dir)
			} else if target != "" && target != "." && target != ".." {
				staged.whiteouts = append(staged.whiteouts, joinVirtualPath(dir, target))
			}
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			staged.dirs = append(staged.dirs, vpath)
		case tar.TypeReg, tar.TypeRegA:
			file, err := st.stageRegularFile(tarReader, hdr, vpath, staged, layerIndex)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				return nil, err
			}
			staged.files = append(staged.files, file)
		default:
			staged.nonRegular = append(staged.nonRegular, vpath)
		}
	}
	return staged, nil
}

func (st *extractState) stageRegularFile(tr *tar.Reader, hdr *tar.Header, vpath string, staged *stagedLayer, layerIndex int) (stagedFile, error) {
	kind := classifyPath(vpath)
	file := stagedFile{path: vpath, size: hdr.Size, kind: kind}
	if kind != sourceUnknown {
		if hdr.Size > st.limits.MaxFileBytes {
			staged.warn(fmt.Sprintf("file exceeds size limit and was skipped: %s", vpath), st.limits.MaxWarnings)
			return file, nil
		}
		remaining := st.limits.MaxPackages - staged.packageCount
		if remaining < 0 {
			remaining = 0
		}
		if kind != sourceOSRelease && remaining <= 0 && hdr.Size > 0 {
			if _, err := io.CopyN(io.Discard, tr, hdr.Size); err != nil {
				return stagedFile{}, fmt.Errorf("oci: layer %d truncated tar entry", layerIndex)
			}
			staged.warn("package limit reached; additional packages were skipped", st.limits.MaxWarnings)
			return file, nil
		}
		buf := make([]byte, hdr.Size)
		if hdr.Size > 0 {
			if _, err := io.ReadFull(tr, buf); err != nil {
				return stagedFile{}, fmt.Errorf("oci: layer %d truncated tar entry", layerIndex)
			}
		}
		var parsed []ImagePackage
		var limitHit bool
		switch kind {
		case sourceOSRelease:
			file.osRelease.distro, file.osRelease.version = parseOSRelease(buf)
		case sourceDpkgStatus, sourceDpkgStatusD:
			parsed, limitHit = parseDpkgStatusFileBudget(buf, vpath, remaining)
		case sourceApkInstalled:
			parsed, limitHit = parseApkInstalledBudget(buf, vpath, remaining)
		case sourceRpmDB:
			pkgs, rpmPartial, rpmWarnings := parseRPMDatabaseBudget(vpath, buf, remaining)
			parsed = pkgs
			for _, warning := range rpmWarnings {
				staged.warn(warning, st.limits.MaxWarnings)
			}
			if rpmPartial && len(rpmWarnings) == 0 {
				staged.partial = true
			}
		case sourceGoMod:
			parsed, limitHit = parseGoModBudget(buf, vpath, remaining)
		case sourcePackageLock:
			var lockWarnings []string
			parsed, limitHit, lockWarnings = parsePackageLockBudgetDetailed(buf, vpath, remaining)
			for _, warning := range lockWarnings {
				staged.warn(warning, st.limits.MaxWarnings)
			}
		case sourceRequirements:
			parsed, limitHit = parseRequirementsBudget(buf, vpath, remaining)
		case sourceDistMetadata, sourceEggMetadata:
			parsed, limitHit = parseDistMetadataBudget(buf, vpath, remaining)
		}
		if limitHit {
			staged.warn("package limit reached; additional packages were skipped", st.limits.MaxWarnings)
		}
		if len(parsed) > 0 {
			if len(parsed) > remaining {
				parsed = parsed[:remaining]
				staged.warn("package limit reached; additional packages were skipped", st.limits.MaxWarnings)
			}
			staged.packageCount += len(parsed)
			file.packages = parsed
		}
		return file, nil
	}
	peekLen := int64(4)
	if hdr.Size < peekLen {
		peekLen = hdr.Size
	}
	peek := make([]byte, peekLen)
	if peekLen > 0 {
		if _, err := io.ReadFull(tr, peek); err != nil {
			return stagedFile{}, fmt.Errorf("oci: layer %d truncated tar entry", layerIndex)
		}
	}
	if peekLen == 4 && bytes.Equal(peek, []byte{0x7f, 'E', 'L', 'F'}) {
		if hdr.Size > st.limits.MaxBinaryBytes {
			if !st.warnedBinSizeCap {
				st.warnedBinSizeCap = true
				staged.warn("ELF binary exceeds maximum size and was skipped", st.limits.MaxWarnings)
			} else {
				staged.partial = true
			}
			return file, nil
		}
		if st.binariesInspected >= st.limits.MaxBinaries {
			if !st.warnedBinaryCap {
				st.warnedBinaryCap = true
				staged.warn("binary inspection limit reached; additional binaries were skipped", st.limits.MaxWarnings)
			} else {
				staged.partial = true
			}
			return file, nil
		}
		remaining := st.limits.MaxPackages - staged.packageCount
		if remaining < 0 {
			remaining = 0
		}
		if remaining <= 0 {
			if hdr.Size > peekLen {
				if _, err := io.CopyN(io.Discard, tr, hdr.Size-peekLen); err != nil {
					return stagedFile{}, fmt.Errorf("oci: layer %d truncated tar entry", layerIndex)
				}
			}
			staged.warn("package limit reached; additional packages were skipped", st.limits.MaxWarnings)
			return file, nil
		}
		st.binariesInspected++
		data := make([]byte, hdr.Size)
		copy(data, peek)
		if hdr.Size > peekLen {
			if _, err := io.ReadFull(tr, data[peekLen:]); err != nil {
				return stagedFile{}, fmt.Errorf("oci: layer %d truncated tar entry", layerIndex)
			}
		}
		parsed, limitHit := parseGoELFWithBudget(data, vpath, remaining)
		if limitHit {
			staged.warn("package limit reached; additional packages were skipped", st.limits.MaxWarnings)
		}
		if len(parsed) > 0 {
			if len(parsed) > remaining {
				parsed = parsed[:remaining]
				staged.warn("package limit reached; additional packages were skipped", st.limits.MaxWarnings)
			}
			staged.packageCount += len(parsed)
			file.packages = parsed
		}
	} else if hdr.Size > st.limits.MaxFileBytes {
		if !st.warnedFileSizeCap {
			st.warnedFileSizeCap = true
			staged.warn("file exceeds size limit and was skipped", st.limits.MaxWarnings)
		} else {
			staged.partial = true
		}
	}
	return file, nil
}

func (st *extractState) commitLayer(staged *stagedLayer, layerIndex int, layerDigest string, ctxs ...context.Context) error {
	var ctx context.Context
	if len(ctxs) > 0 {
		ctx = ctxs[0]
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, warning := range staged.warnings {
		st.warn(warning)
	}
	if staged.partial {
		st.partial = true
	}
	for i, dir := range staged.opaqueDirs {
		if i&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		st.removeUnder(dir, false, "whiteout", true, layerIndex, layerDigest)
	}
	for i, target := range staged.whiteouts {
		if i&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		st.removeUnder(target, true, "whiteout", true, layerIndex, layerDigest)
	}
	for i, dir := range staged.dirs {
		if i&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		st.removeExact(dir, "replaced", false, layerIndex, layerDigest)
	}
	for i, p := range staged.nonRegular {
		if i&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		st.removeUnder(p, true, "replaced", false, layerIndex, layerDigest)
	}
	for i, file := range staged.files {
		if i&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if isPackageDBKind(file.kind) {
			st.commitDBFile(file, layerIndex, layerDigest)
			continue
		}
		if !isTrackedFile(file) {
			if st.hasTrackedUnder(file.path, true) {
				st.removeUnder(file.path, true, "overwritten", false, layerIndex, layerDigest)
			}
			continue
		}
		st.removeUnder(file.path, true, "overwritten", false, layerIndex, layerDigest)
		if !st.trackPath(file.path) {
			continue
		}
		stored := false
		if len(file.packages) > 0 {
			prepared := preparePackages(file.packages, file.path, layerIndex, layerDigest)
			prepared = st.capActivePackages(prepared)
			if len(prepared) > 0 {
				st.sourcePackages[file.path] = prepared
				st.activePkgCount += len(prepared)
				stored = true
			}
		}
		if file.kind == sourceOSRelease && (file.osRelease.distro != "" || file.osRelease.version != "") {
			st.osReleases[file.path] = file.osRelease
			stored = true
		}
		if !stored {
			st.untrackPath(file.path)
			continue
		}
		st.putVFS(file, layerIndex, layerDigest)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	st.totalEntries += staged.entryCount
	return nil
}

func isTrackedFile(file stagedFile) bool {
	if len(file.packages) > 0 {
		return true
	}
	return file.kind == sourceOSRelease && (file.osRelease.distro != "" || file.osRelease.version != "")
}

func (st *extractState) commitDBFile(file stagedFile, layerIndex int, layerDigest string) {
	old := st.sourcePackages[file.path]
	if len(old) > 0 {
		st.activePkgCount -= len(old)
	}
	delete(st.sourcePackages, file.path)
	st.removeDescendants(file.path, "overwritten", false, layerIndex, layerDigest)
	if prev, ok := st.vfs[file.path]; ok {
		if prev.retained {
			st.retainedBytes -= prev.retainedSize
		}
		delete(st.vfs, file.path)
	}
	newPkgs := preparePackages(file.packages, file.path, layerIndex, layerDigest)
	newKeys := make(map[string]struct{}, len(newPkgs))
	for _, pkg := range newPkgs {
		newKeys[packageKey(pkg)] = struct{}{}
	}
	for _, oldPkg := range old {
		if _, remains := newKeys[packageKey(oldPkg)]; remains {
			continue
		}
		st.recordRemoved(oldPkg, "db_update", false, layerIndex, layerDigest)
	}
	newPkgs = st.capActivePackages(newPkgs)
	if len(newPkgs) == 0 {
		st.untrackPath(file.path)
		return
	}
	if !st.trackPath(file.path) {
		return
	}
	st.sourcePackages[file.path] = newPkgs
	st.activePkgCount += len(newPkgs)
	st.putVFS(file, layerIndex, layerDigest)
}

func packageKey(pkg ImagePackage) string {
	return pkg.Name + "\x00" + pkg.Version + "\x00" + pkg.Arch + "\x00" + pkg.Manager + "\x00" + pkg.Ecosystem
}

func preparePackages(pkgs []ImagePackage, location string, layerIndex int, layerDigest string) []ImagePackage {
	if len(pkgs) == 0 {
		return nil
	}
	out := make([]ImagePackage, len(pkgs))
	for i, pkg := range pkgs {
		pkg.Location = location
		pkg.LayerIndex = layerIndex
		pkg.LayerDigest = layerDigest
		pkg.DeletedByWhiteout = false
		pkg.RemovedReason = ""
		pkg.RemovedLayerIndex = 0
		pkg.RemovedLayerDigest = ""
		out[i] = pkg
	}
	return out
}

func (st *extractState) capActivePackages(pkgs []ImagePackage) []ImagePackage {
	if len(pkgs) == 0 {
		return nil
	}
	remaining := st.limits.MaxPackages - st.activePkgCount
	if remaining < 0 {
		remaining = 0
	}
	if len(pkgs) > remaining {
		pkgs = pkgs[:remaining]
		if !st.warnedPackageCap {
			st.warnedPackageCap = true
			st.warn("package limit reached; additional packages were skipped")
		} else {
			st.partial = true
		}
	}
	return pkgs
}

func (st *extractState) putVFS(file stagedFile, layerIndex int, layerDigest string) {
	if prev, ok := st.vfs[file.path]; ok {
		if prev.retained {
			st.retainedBytes -= prev.retainedSize
		}
		delete(st.vfs, file.path)
	}
	entry := vfsEntry{layerIndex: layerIndex, layerDigest: layerDigest, size: file.size}
	var addRetained int64
	if file.kind != sourceUnknown {
		if st.retainedBytes+file.size > st.limits.MaxRetainedBytes {
			if !st.warnedRetainedCap {
				st.warnedRetainedCap = true
				st.warn("retained byte limit reached; metadata retention was truncated")
			} else {
				st.partial = true
			}
			if _, ok := st.sourcePackages[file.path]; ok {
				if st.detachedPaths == nil {
					st.detachedPaths = map[string]struct{}{}
				}
				st.detachedPaths[file.path] = struct{}{}
			} else if _, ok := st.osReleases[file.path]; ok {
				if st.detachedPaths == nil {
					st.detachedPaths = map[string]struct{}{}
				}
				st.detachedPaths[file.path] = struct{}{}
			}
			st.untrackPath(file.path)
			return
		}
		entry.retained = true
		entry.retainedSize = file.size
		addRetained = file.size
	}
	if !st.trackPath(file.path) {
		return
	}
	st.retainedBytes += addRetained
	st.vfs[file.path] = entry
}

func pathAncestors(p string) []string {
	if p == "" || p == "/" {
		return nil
	}
	var dirs []string
	for {
		idx := strings.LastIndexByte(p, '/')
		if idx <= 0 {
			dirs = append(dirs, "/")
			return dirs
		}
		p = p[:idx]
		dirs = append(dirs, p)
	}
}

func (st *extractState) trackPath(p string) bool {
	if p == "" {
		return false
	}
	if st.tracked == nil {
		st.tracked = map[string]struct{}{}
	}
	if _, ok := st.tracked[p]; ok {
		delete(st.detachedPaths, p)
		return true
	}
	if len(st.tracked) >= maxTrackedFiles {
		if !st.warnedTrackedFilesCap {
			st.warnedTrackedFilesCap = true
			st.warn("tracked file limit reached; additional paths were not indexed")
		} else {
			st.partial = true
		}
		return false
	}
	if p == "/" {
		st.tracked[p] = struct{}{}
		return true
	}
	dirs := pathAncestors(p)
	if st.dirEntryCount+len(dirs) > maxTrackedDirEntries {
		if !st.warnedDirIndexCap {
			st.warnedDirIndexCap = true
			st.warn("directory index entry limit reached; additional paths were not indexed")
		} else {
			st.partial = true
		}
		return false
	}
	if st.dirIndex == nil {
		st.dirIndex = map[string]map[string]struct{}{}
	}
	st.tracked[p] = struct{}{}
	delete(st.detachedPaths, p)
	for _, dir := range dirs {
		set := st.dirIndex[dir]
		if set == nil {
			set = map[string]struct{}{}
			st.dirIndex[dir] = set
		}
		if _, ok := set[p]; !ok {
			set[p] = struct{}{}
			st.dirEntryCount++
		}
	}
	return true
}

func (st *extractState) untrackPath(p string) {
	if st.tracked == nil {
		return
	}
	if _, ok := st.tracked[p]; !ok {
		return
	}
	delete(st.tracked, p)
	if p == "/" {
		return
	}
	for _, dir := range pathAncestors(p) {
		set := st.dirIndex[dir]
		if set == nil {
			continue
		}
		if _, ok := set[p]; ok {
			delete(set, p)
			if st.dirEntryCount > 0 {
				st.dirEntryCount--
			}
		}
		if len(set) == 0 {
			delete(st.dirIndex, dir)
		}
	}
}

func (st *extractState) ensureTracked() {
	if st.tracked == nil {
		st.tracked = map[string]struct{}{}
	}
	if st.dirIndex == nil {
		st.dirIndex = map[string]map[string]struct{}{}
	}
	if len(st.tracked) == 0 && len(st.vfs) > 0 {
		for p := range st.vfs {
			st.trackPath(p)
		}
	}
}

func (st *extractState) recordRemoved(pkg ImagePackage, reason string, deletedByWhiteout bool, layerIndex int, layerDigest string) {
	if len(st.removed) >= st.limits.MaxPackages {
		if !st.warnedRemovedCap {
			st.warnedRemovedCap = true
			st.warn("removed package limit reached; additional removals were skipped")
		} else {
			st.partial = true
		}
		return
	}
	pkg.DeletedByWhiteout = deletedByWhiteout
	pkg.RemovedReason = reason
	pkg.RemovedLayerIndex = layerIndex
	pkg.RemovedLayerDigest = layerDigest
	st.removed = append(st.removed, pkg)
}

func pathUnder(p, prefix string, includeSelf bool) bool {
	if prefix == "" {
		prefix = "/"
	}
	if prefix == "/" {
		if includeSelf {
			return true
		}
		return p != "/"
	}
	if p == prefix {
		return includeSelf
	}
	return strings.HasPrefix(p, prefix+"/")
}

func normalizeVirtualPrefix(prefix string) string {
	prefix = strings.TrimRight(prefix, "/")
	if prefix == "" {
		return "/"
	}
	return prefix
}

func (st *extractState) collectRemovedPaths(prefix string, includeSelf bool) []string {
	st.ensureTracked()
	prefix = normalizeVirtualPrefix(prefix)
	paths := make([]string, 0)
	if includeSelf {
		if _, ok := st.tracked[prefix]; ok {
			paths = append(paths, prefix)
		}
	}
	if prefix == "/" {
		for p := range st.dirIndex["/"] {
			paths = append(paths, p)
		}
	} else {
		for p := range st.dirIndex[prefix] {
			paths = append(paths, p)
		}
	}
	for p := range st.detachedPaths {
		if pathUnder(p, prefix, includeSelf) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	if len(paths) > 1 {
		out := paths[:1]
		for _, p := range paths[1:] {
			if p != out[len(out)-1] {
				out = append(out, p)
			}
		}
		paths = out
	}
	return paths
}

func (st *extractState) hasTrackedUnder(prefix string, includeSelf bool) bool {
	st.ensureTracked()
	prefix = normalizeVirtualPrefix(prefix)
	if includeSelf {
		if _, ok := st.tracked[prefix]; ok {
			return true
		}
	}
	if prefix == "/" {
		if len(st.dirIndex["/"]) > 0 {
			return true
		}
	} else if len(st.dirIndex[prefix]) > 0 {
		return true
	}
	for p := range st.detachedPaths {
		if pathUnder(p, prefix, includeSelf) {
			return true
		}
	}
	return false
}

func (st *extractState) removeUnder(prefix string, includeSelf bool, reason string, deletedByWhiteout bool, layerIndex int, layerDigest string) {
	paths := st.collectRemovedPaths(prefix, includeSelf)
	for _, p := range paths {
		st.removePath(p, reason, deletedByWhiteout, layerIndex, layerDigest)
	}
}

func (st *extractState) removeDescendants(prefix string, reason string, deletedByWhiteout bool, layerIndex int, layerDigest string) {
	paths := st.collectRemovedPaths(prefix, false)
	for _, p := range paths {
		st.removePath(p, reason, deletedByWhiteout, layerIndex, layerDigest)
	}
}

func (st *extractState) removeExact(path string, reason string, deletedByWhiteout bool, layerIndex int, layerDigest string) {
	st.removePath(path, reason, deletedByWhiteout, layerIndex, layerDigest)
}

func (st *extractState) removePath(p string, reason string, deletedByWhiteout bool, layerIndex int, layerDigest string) {
	if pkgs, ok := st.sourcePackages[p]; ok {
		for _, pkg := range pkgs {
			st.recordRemoved(pkg, reason, deletedByWhiteout, layerIndex, layerDigest)
		}
		st.activePkgCount -= len(pkgs)
		delete(st.sourcePackages, p)
	}
	if entry, ok := st.vfs[p]; ok {
		if entry.retained {
			st.retainedBytes -= entry.retainedSize
		}
		delete(st.vfs, p)
	}
	delete(st.osReleases, p)
	delete(st.detachedPaths, p)
	st.untrackPath(p)
}

func (st *extractState) finalize(meta ImageMetadata) extractResult {
	if info, ok := st.osReleases["/etc/os-release"]; ok {
		meta.Distro, meta.DistroVer = info.distro, info.version
	} else if info, ok := st.osReleases["/usr/lib/os-release"]; ok {
		meta.Distro, meta.DistroVer = info.distro, info.version
	}
	rpmEco := rpmEcosystemForDistro(meta.Distro)
	for p, pkgs := range st.sourcePackages {
		for i := range pkgs {
			if pkgs[i].Manager == "rpm" {
				pkgs[i].Ecosystem = rpmEco
			}
			if meta.Distro == "ubuntu" && pkgs[i].Manager == "dpkg" && pkgs[i].Ecosystem == "Debian" {
				lowerV := strings.ToLower(pkgs[i].Version)
				lowerO := strings.ToLower(pkgs[i].Origin)
				if !strings.Contains(lowerV, "deb") && !strings.HasPrefix(lowerO, "debian") {
					pkgs[i].Ecosystem = "Ubuntu"
				}
			}
		}
		st.sourcePackages[p] = pkgs
	}
	for i := range st.removed {
		if st.removed[i].Manager == "rpm" {
			st.removed[i].Ecosystem = rpmEco
		}
	}
	paths := make([]string, 0, len(st.sourcePackages))
	for p := range st.sourcePackages {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	active := make([]ImagePackage, 0, st.activePkgCount)
	for _, p := range paths {
		active = append(active, st.sourcePackages[p]...)
	}
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].Location != active[j].Location {
			return active[i].Location < active[j].Location
		}
		if active[i].Name != active[j].Name {
			return active[i].Name < active[j].Name
		}
		if active[i].Version != active[j].Version {
			return active[i].Version < active[j].Version
		}
		return active[i].Ecosystem < active[j].Ecosystem
	})
	removed := append([]ImagePackage(nil), st.removed...)
	sort.SliceStable(removed, func(i, j int) bool {
		if removed[i].RemovedLayerIndex != removed[j].RemovedLayerIndex {
			return removed[i].RemovedLayerIndex < removed[j].RemovedLayerIndex
		}
		if removed[i].Location != removed[j].Location {
			return removed[i].Location < removed[j].Location
		}
		if removed[i].Name != removed[j].Name {
			return removed[i].Name < removed[j].Name
		}
		return removed[i].Version < removed[j].Version
	})
	warnings := append([]string(nil), st.warnings...)
	if st.partial && len(warnings) == 0 {
		warnings = append(warnings, "image extraction was incomplete")
	}
	return extractResult{
		meta:     meta,
		pkgs:     active,
		removed:  removed,
		partial:  st.partial,
		warnings: warnings,
	}
}

func localBlobName(digest string) (string, error) {
	if _, err := parseSHA256Digest(digest); err != nil {
		return "", err
	}
	return "blobs/sha256/" + strings.TrimPrefix(digest, "sha256:"), nil
}

func readRootFile(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("oci: %s is not a regular file", name)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("oci: %s exceeds %d bytes", name, maxBytes)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("oci: %s exceeds %d bytes", name, maxBytes)
	}
	return data, nil
}

type localLayoutProvider struct {
	root *os.Root
}

func (p *localLayoutProvider) fetchManifest(ctx context.Context, reference string, maxBytes int64) ([]byte, string, string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, "", "", err
		}
	}
	name, err := localBlobName(reference)
	if err != nil {
		return nil, "", "", err
	}
	return p.readBlob(name, reference, maxBytes)
}

func (p *localLayoutProvider) readBlob(name, digest string, maxBytes int64) ([]byte, string, string, error) {
	info, err := p.root.Lstat(name)
	if err != nil {
		return nil, "", "", errors.New("oci: referenced blob is missing")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, "", "", errors.New("oci: referenced blob is not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, "", "", fmt.Errorf("oci: blob exceeds %d bytes", maxBytes)
	}
	f, err := p.root.Open(name)
	if err != nil {
		return nil, "", "", errors.New("oci: referenced blob cannot be opened")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", "", errors.New("oci: blob read failed")
	}
	if int64(len(data)) > maxBytes {
		return nil, "", "", fmt.Errorf("oci: blob exceeds %d bytes", maxBytes)
	}
	sum := sha256.Sum256(data)
	computed := "sha256:" + hex.EncodeToString(sum[:])
	if digest != "" && computed != digest {
		return nil, "", "", errors.New("oci: blob digest mismatch")
	}
	return data, "", computed, nil
}

func (p *localLayoutProvider) openBlob(ctx context.Context, digest string, maxCompressed int64) (io.ReadCloser, int64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
	}
	name, err := localBlobName(digest)
	if err != nil {
		return nil, 0, err
	}
	info, err := p.root.Lstat(name)
	if err != nil {
		return nil, 0, errors.New("oci: blob is missing")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, 0, errors.New("oci: blob is not a regular file")
	}
	if maxCompressed > 0 && info.Size() > maxCompressed {
		return nil, 0, fmt.Errorf("oci: layer blob exceeds %d bytes", maxCompressed)
	}
	f, err := p.root.Open(name)
	if err != nil {
		return nil, 0, errors.New("oci: blob cannot be opened")
	}
	return f, info.Size(), nil
}

type localIndexFile struct {
	SchemaVersion int             `json:"schemaVersion"`
	Manifests     []ociDescriptor `json:"manifests"`
}

func loadLocalIndex(data []byte) (localIndexFile, error) {
	var idx localIndexFile
	if err := json.Unmarshal(data, &idx); err != nil {
		return localIndexFile{}, errors.New("oci: index.json is malformed")
	}
	if idx.SchemaVersion != 0 && idx.SchemaVersion != 2 {
		return localIndexFile{}, errors.New("oci: unsupported index.json schema version")
	}
	if len(idx.Manifests) == 0 {
		return localIndexFile{}, errors.New("oci: index.json contains no manifests")
	}
	for _, desc := range idx.Manifests {
		if _, err := parseSHA256Digest(desc.Digest); err != nil {
			return localIndexFile{}, errors.New("oci: index.json contains invalid digest")
		}
	}
	return idx, nil
}

func validateOCILayoutMarker(data []byte) error {
	var marker struct {
		ImageLayoutVersion string `json:"imageLayoutVersion"`
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		return errors.New("oci: oci-layout is malformed")
	}
	if marker.ImageLayoutVersion == "" || marker.ImageLayoutVersion != "1.0.0" {
		return errors.New("oci: unsupported oci-layout version")
	}
	return nil
}

func layoutReference(desc ociDescriptor) string {
	if desc.Annotations != nil {
		if ref := strings.TrimSpace(desc.Annotations["org.opencontainers.image.ref.name"]); ref != "" {
			return sanitizeText(ref, 512)
		}
	}
	return "oci-layout"
}

func ExtractLocalOCI(ctx context.Context, sourcePath, platform string, limits ExtractLimits) (ExtractedInventory, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ExtractedInventory{}, err
	}
	sourcePath = strings.TrimSpace(sourcePath)
	if sourcePath == "" {
		return ExtractedInventory{}, errors.New("oci: local OCI source path is required")
	}
	info, err := os.Stat(sourcePath)
	if err != nil {
		return ExtractedInventory{}, errors.New("oci: local OCI source is unavailable")
	}
	lim := normalizeLimits(limits)
	if info.IsDir() {
		return extractLocalLayout(ctx, sourcePath, platform, lim)
	}
	if !info.Mode().IsRegular() {
		return ExtractedInventory{}, errors.New("oci: local OCI source must be a directory or regular file")
	}
	index, err := openArchiveIndex(sourcePath, lim)
	if err != nil {
		return ExtractedInventory{}, err
	}
	defer index.file.Close()
	if _, ok := index.entries["index.json"]; !ok {
		if _, docker := index.entries["manifest.json"]; docker {
			return ExtractedInventory{}, errors.New("oci: Docker save manifest.json archives lack a verified OCI manifest digest")
		}
		return ExtractedInventory{}, errors.New("oci: archive is not an OCI image layout archive")
	}
	return extractOCIArchive(ctx, index, platform, lim)
}

func extractLocalLayout(ctx context.Context, dir, platform string, limits ExtractLimits) (ExtractedInventory, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ExtractedInventory{}, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ExtractedInventory{}, errors.New("oci: cannot open layout directory")
	}
	defer root.Close()
	if data, err := readRootFile(root, "oci-layout", 1<<20); err == nil {
		if err := validateOCILayoutMarker(data); err != nil {
			return ExtractedInventory{}, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ExtractedInventory{}, errors.New("oci: cannot read oci-layout")
	}
	indexData, err := readRootFile(root, "index.json", limits.MaxManifestBytes)
	if err != nil {
		return ExtractedInventory{}, errors.New("oci: cannot read index.json")
	}
	idx, err := loadLocalIndex(indexData)
	if err != nil {
		return ExtractedInventory{}, err
	}
	want, explicit, err := parseRequestedPlatform(platform)
	if err != nil {
		return ExtractedInventory{}, err
	}
	desc, err := selectDescriptor(idx.Manifests, want, explicit)
	if err != nil {
		return ExtractedInventory{}, err
	}
	provider := &localLayoutProvider{root: root}
	manifestData, manifestType, digest, err := provider.fetchManifest(ctx, desc.Digest, limits.MaxManifestBytes)
	if err != nil {
		return ExtractedInventory{}, err
	}
	if desc.Size > 0 && int64(len(manifestData)) != desc.Size {
		return ExtractedInventory{}, errors.New("oci: manifest descriptor size mismatch")
	}
	extracted, err := extractImage(ctx, provider, manifestData, manifestType, digest, layoutReference(desc), limits, platform)
	if err != nil {
		return ExtractedInventory{}, err
	}
	return inventoryFromExtractResult(extracted), nil
}

func ScanLocalLayout(ctx context.Context, dir string, opts ScanOptions) (ScanReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ScanReport{}, err
	}
	limits := normalizeLimits(opts.Limits)
	inv, err := extractLocalLayout(ctx, dir, opts.Platform, limits)
	if err != nil {
		return ScanReport{}, err
	}
	return evaluateInventory(ctx, inv, opts, limits)
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type archiveRegion struct {
	offset int64
	size   int64
}

type archiveIndex struct {
	file    *os.File
	entries map[string]archiveRegion
	size    int64
}

func normalizeArchiveName(raw string) (string, error) {
	if raw == "" || len(raw) > 4096 || strings.IndexByte(raw, 0) >= 0 || strings.Contains(raw, "\\") || strings.HasPrefix(raw, "/") {
		return "", errors.New("invalid archive entry name")
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && ((trimmed[0] >= 'A' && trimmed[0] <= 'Z') || (trimmed[0] >= 'a' && trimmed[0] <= 'z')) && trimmed[1] == ':' {
		return "", errors.New("archive entry contains a drive letter")
	}
	raw = strings.TrimRight(raw, "/")
	if raw == "" || raw == "." || raw == "./" {
		return "", nil
	}
	var parts []string
	for _, part := range strings.Split(raw, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return "", errors.New("archive entry contains traversal")
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return strings.Join(parts, "/"), nil
}

func openArchiveIndex(tarPath string, limits ExtractLimits) (*archiveIndex, error) {
	f, err := os.Open(tarPath)
	if err != nil {
		return nil, errors.New("oci: cannot open archive")
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("oci: archive must be a regular file")
	}
	if info.Size() <= 0 || info.Size() > limits.MaxOuterArchiveBytes {
		f.Close()
		return nil, fmt.Errorf("oci: archive exceeds %d bytes", limits.MaxOuterArchiveBytes)
	}
	cr := &countingReader{r: f}
	tr := tar.NewReader(cr)
	entries := map[string]archiveRegion{}
	entryCount := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			f.Close()
			return nil, errors.New("oci: archive is not a valid tar")
		}
		entryCount++
		if entryCount > 200000 {
			f.Close()
			return nil, errors.New("oci: archive entry count exceeds limit")
		}
		if hdr == nil || hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if hdr.Size < 0 {
			f.Close()
			return nil, errors.New("oci: archive entry has invalid size")
		}
		name, err := normalizeArchiveName(hdr.Name)
		if err != nil {
			f.Close()
			return nil, errors.New("oci: archive contains an invalid entry path")
		}
		if name == "" {
			continue
		}
		offset := cr.n
		if offset < 0 || hdr.Size > info.Size()-offset {
			f.Close()
			return nil, errors.New("oci: archive entry is truncated")
		}
		entries[name] = archiveRegion{offset: offset, size: hdr.Size}
	}
	return &archiveIndex{file: f, entries: entries, size: info.Size()}, nil
}

func (a *archiveIndex) region(name string) (archiveRegion, error) {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimPrefix(name, "/")
	reg, ok := a.entries[name]
	if !ok {
		return archiveRegion{}, errors.New("oci: archive entry is missing")
	}
	return reg, nil
}

func (a *archiveIndex) read(name string, maxBytes int64) ([]byte, error) {
	reg, err := a.region(name)
	if err != nil {
		return nil, err
	}
	if reg.size > maxBytes {
		return nil, fmt.Errorf("oci: archive entry exceeds %d bytes", maxBytes)
	}
	sr := io.NewSectionReader(a.file, reg.offset, reg.size)
	data, err := io.ReadAll(io.LimitReader(sr, maxBytes+1))
	if err != nil {
		return nil, errors.New("oci: archive entry read failed")
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("oci: archive entry exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func (a *archiveIndex) open(name string, maxCompressed int64) (io.ReadCloser, int64, error) {
	reg, err := a.region(name)
	if err != nil {
		return nil, 0, err
	}
	if maxCompressed > 0 && reg.size > maxCompressed {
		return nil, 0, fmt.Errorf("oci: layer blob exceeds %d bytes", maxCompressed)
	}
	return io.NopCloser(io.NewSectionReader(a.file, reg.offset, reg.size)), reg.size, nil
}

type archiveProvider struct {
	index *archiveIndex
}

func (p *archiveProvider) fetchManifest(ctx context.Context, reference string, maxBytes int64) ([]byte, string, string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, "", "", err
		}
	}
	if _, err := parseSHA256Digest(reference); err != nil {
		return nil, "", "", err
	}
	name := "blobs/sha256/" + strings.TrimPrefix(reference, "sha256:")
	data, err := p.index.read(name, maxBytes)
	if err != nil {
		return nil, "", "", err
	}
	sum := sha256.Sum256(data)
	computed := "sha256:" + hex.EncodeToString(sum[:])
	if computed != reference {
		return nil, "", "", errors.New("oci: blob digest mismatch")
	}
	return data, "", computed, nil
}

func (p *archiveProvider) openBlob(ctx context.Context, digest string, maxCompressed int64) (io.ReadCloser, int64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
	}
	if _, err := parseSHA256Digest(digest); err != nil {
		return nil, 0, err
	}
	name := "blobs/sha256/" + strings.TrimPrefix(digest, "sha256:")
	return p.index.open(name, maxCompressed)
}

func extractOCIArchive(ctx context.Context, index *archiveIndex, platform string, limits ExtractLimits) (ExtractedInventory, error) {
	if markerData, err := index.read("oci-layout", 1<<20); err == nil {
		if err := validateOCILayoutMarker(markerData); err != nil {
			return ExtractedInventory{}, err
		}
	}
	indexData, err := index.read("index.json", limits.MaxManifestBytes)
	if err != nil {
		return ExtractedInventory{}, err
	}
	idx, err := loadLocalIndex(indexData)
	if err != nil {
		return ExtractedInventory{}, err
	}
	want, explicit, err := parseRequestedPlatform(platform)
	if err != nil {
		return ExtractedInventory{}, err
	}
	desc, err := selectDescriptor(idx.Manifests, want, explicit)
	if err != nil {
		return ExtractedInventory{}, err
	}
	provider := &archiveProvider{index: index}
	manifestData, manifestType, digest, err := provider.fetchManifest(ctx, desc.Digest, limits.MaxManifestBytes)
	if err != nil {
		return ExtractedInventory{}, err
	}
	if desc.Size > 0 && int64(len(manifestData)) != desc.Size {
		return ExtractedInventory{}, errors.New("oci: manifest descriptor size mismatch")
	}
	reference := layoutReference(desc)
	if reference == "oci-layout" {
		reference = "oci-archive"
	}
	extracted, err := extractImage(ctx, provider, manifestData, manifestType, digest, reference, limits, platform)
	if err != nil {
		return ExtractedInventory{}, err
	}
	return inventoryFromExtractResult(extracted), nil
}

func ScanLocalArchive(ctx context.Context, tarPath string, opts ScanOptions) (ScanReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ScanReport{}, err
	}
	limits := normalizeLimits(opts.Limits)
	index, err := openArchiveIndex(tarPath, limits)
	if err != nil {
		return ScanReport{}, err
	}
	defer index.file.Close()
	_, hasOCIIndex := index.entries["index.json"]
	_, hasDockerManifest := index.entries["manifest.json"]
	if hasOCIIndex {
		inv, err := extractOCIArchive(ctx, index, opts.Platform, limits)
		if err != nil {
			return ScanReport{}, err
		}
		return evaluateInventory(ctx, inv, opts, limits)
	}
	if !hasDockerManifest {
		return ScanReport{}, errors.New("oci: archive is neither an OCI layout nor a Docker save archive")
	}
	return scanDockerArchive(ctx, index, opts, limits)
}

func scanDockerArchive(ctx context.Context, index *archiveIndex, opts ScanOptions, limits ExtractLimits) (ScanReport, error) {
	manifestData, err := index.read("manifest.json", limits.MaxManifestBytes)
	if err != nil {
		return ScanReport{}, err
	}
	type dockerArchiveEntry struct {
		Config   string   `json:"Config"`
		RepoTags []string `json:"RepoTags"`
		Layers   []string `json:"Layers"`
	}
	var entries []dockerArchiveEntry
	if err := json.Unmarshal(manifestData, &entries); err != nil || len(entries) == 0 {
		return ScanReport{}, errors.New("oci: Docker archive manifest.json is malformed")
	}
	want, explicit, err := parseRequestedPlatform(opts.Platform)
	if err != nil {
		return ScanReport{}, err
	}
	var chosen dockerArchiveEntry
	var cfg configMeta
	if !explicit {
		chosen = entries[0]
		configName, err := normalizeArchiveName(chosen.Config)
		if err != nil || configName == "" {
			return ScanReport{}, errors.New("oci: Docker archive config entry is invalid")
		}
		configData, err := index.read(configName, limits.MaxConfigBytes)
		if err != nil {
			return ScanReport{}, err
		}
		cfg, err = parseImageConfig(configData)
		if err != nil {
			return ScanReport{}, err
		}
	} else {
		found := false
		for _, entry := range entries {
			configName, err := normalizeArchiveName(entry.Config)
			if err != nil || configName == "" {
				return ScanReport{}, errors.New("oci: Docker archive config entry is invalid")
			}
			configData, err := index.read(configName, limits.MaxConfigBytes)
			if err != nil {
				return ScanReport{}, err
			}
			entryCfg, err := parseImageConfig(configData)
			if err != nil {
				return ScanReport{}, err
			}
			if platformMatchesConfig(entryCfg, want) {
				chosen = entry
				cfg = entryCfg
				found = true
				break
			}
		}
		if !found {
			return ScanReport{}, errors.New("oci: Docker archive does not contain requested platform")
		}
	}
	reference := "docker-archive"
	if len(chosen.RepoTags) > 0 && strings.TrimSpace(chosen.RepoTags[0]) != "" {
		reference = sanitizeText(chosen.RepoTags[0], 512)
	}
	meta := ImageMetadata{
		Reference:    reference,
		OS:           cfg.OS,
		Arch:         cfg.Arch,
		Variant:      cfg.Variant,
		User:         cfg.User,
		ExposedPorts: cfg.ExposedPorts,
		Labels:       cfg.Labels,
		Created:      cfg.Created,
	}
	if len(chosen.Layers) > limits.MaxLayers {
		return ScanReport{}, fmt.Errorf("oci: layer count exceeds %d", limits.MaxLayers)
	}
	state := newExtractState(limits)
	for i, rawLayer := range chosen.Layers {
		if err := ctx.Err(); err != nil {
			return ScanReport{}, err
		}
		layerName, err := normalizeArchiveName(rawLayer)
		if err != nil || layerName == "" {
			return ScanReport{}, errors.New("oci: Docker archive layer entry is invalid")
		}
		body, _, err := index.open(layerName, limits.MaxCompressedLayerBytes)
		if err != nil {
			return ScanReport{}, err
		}
		computed, err := state.processLayer(ctx, body, "", 0, i)
		_ = body.Close()
		if err != nil {
			return ScanReport{}, err
		}
		meta.LayerDigests = append(meta.LayerDigests, computed)
	}
	extracted := state.finalize(meta)
	extracted.digestVerified = false
	report, err := evaluateExtracted(ctx, extracted, opts, limits)
	if err != nil {
		return ScanReport{}, err
	}
	report.DigestVerified = false
	report.CorrelationStatus = CorrelationStatusUncorrelated
	report.CorrelationReason = "docker_save_missing_verified_manifest_digest"
	return report, nil
}
