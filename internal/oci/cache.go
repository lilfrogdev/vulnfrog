package oci

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrHubScanDisabled    = errors.New("oci: hub digest-keyed scanning is not enabled")
	ErrAirgapPullDisabled = errors.New("oci: remote image pulls are disabled in airgap mode")
	ErrRegistryNotAllowed = errors.New("oci: registry is not in the approved allowlist")
	ErrRepositoryDenied   = errors.New("oci: repository access is not authorized for workspace")
	ErrRepositoryRequired = errors.New("oci: repository is required for digest-keyed OCI operations")
	ErrDigestRequired     = errors.New("oci: verified sha256 manifest digest is required for digest-keyed caching")
	ErrPlatformRequired   = errors.New("oci: target platform is required for digest-keyed caching")
	ErrCacheMiss          = errors.New("oci: cached digest inventory not found")
	ErrProvenanceMismatch = errors.New("oci: extracted inventory provenance does not match cache key")
)

var errCacheCapacity = errors.New("oci: inventory exceeds cache capacity")

type DigestCacheKey struct {
	WorkspaceID    string `json:"workspace_id"`
	Registry       string `json:"registry"`
	ManifestDigest string `json:"manifest_digest"`
	Platform       string `json:"platform"`
}

type RepositoryAuthorizer func(ctx context.Context, workspaceID, registry, repository string) error

type HubScannerConfig struct {
	Enabled                 bool
	AirgapMode              bool
	AllowedRegistries       []string
	AllowedRepositories     map[string][]string
	AuthorizeRepository     RepositoryAuthorizer
	Auth                    *AuthStore
	WorkspaceAuth           map[string]*AuthStore
	AllowGlobalAuthFallback bool
	TLSMinVersion           uint16
	AllowPrivate            bool
	AllowLoopback           bool
	TrustedAuthRealms       []string
	ClientTimeout           time.Duration
	MaxCacheEntries         int
	MaxCachedPackages       int
	MaxAliasesPerEntry      int
	CacheTTL                time.Duration
	MaxConcurrentPulls      int
	Now                     func() time.Time
	PullerFactory           func(registry string, auth *AuthStore) (ImageExtractor, error)
}

type ReevaluateRequest struct {
	WorkspaceID string
	Registry    string
	Repository  string
	Digest      string
	Platform    string
}

type DigestCacheStats struct {
	Entries        int    `json:"entries"`
	Aliases        int    `json:"aliases"`
	CachedPackages int    `json:"cached_packages"`
	CacheHits      uint64 `json:"cache_hits"`
	CacheMisses    uint64 `json:"cache_misses"`
	Evictions      uint64 `json:"evictions"`
	Expirations    uint64 `json:"expirations"`
	Pulls          uint64 `json:"pulls"`
}

type HubScanner struct {
	cfg               HubScannerConfig
	pullerFactory     func(registry string, auth *AuthStore) (ImageExtractor, error)
	airgap            atomic.Bool
	allowedRegistries map[string]struct{}

	mu             sync.Mutex
	entries        map[DigestCacheKey]*scanCacheEntry
	aliases        map[DigestCacheKey]*digestAlias
	order          *list.List
	cachedPackages int
	stats          DigestCacheStats
	inFlight       map[scanFlightKey]*scanFlight
	pullSem        chan struct{}
}

type scanCacheEntry struct {
	key             DigestCacheKey
	inv             ExtractedInventory
	authorizedRepos map[string]struct{}
	aliases         []DigestCacheKey
	expiresAt       time.Time
	lru             *list.Element
}

type digestAlias struct {
	canonical       DigestCacheKey
	authorizedRepos map[string]struct{}
}

type scanFlightKey struct {
	WorkspaceID     string
	Registry        string
	Repository      string
	RequestedDigest string
	Platform        string
}

type scanFlight struct {
	done chan struct{}
	inv  ExtractedInventory
	err  error
}

type referenceImageExtractor interface {
	ExtractImageRef(ctx context.Context, ref Reference, platform string, limits ExtractLimits) (ExtractedInventory, error)
}

func validPlatformToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		if i > 0 && (c == '.' || c == '-') {
			continue
		}
		return false
	}
	return true
}

func NormalizePlatform(osName, arch, variant string) string {
	osName = strings.ToLower(strings.TrimSpace(osName))
	arch = strings.ToLower(strings.TrimSpace(arch))
	variant = strings.ToLower(strings.TrimSpace(variant))
	if !validPlatformToken(osName) || !validPlatformToken(arch) {
		return ""
	}
	if variant != "" {
		if !validPlatformToken(variant) {
			return ""
		}
		return osName + "/" + arch + "/" + variant
	}
	return osName + "/" + arch
}

func ParseCanonicalPlatform(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: platform is required", ErrPlatformRequired)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || c >= 0x80 {
			return "", fmt.Errorf("%w: platform contains whitespace or control characters", ErrPlatformRequired)
		}
	}
	parts := strings.Split(raw, "/")
	if len(parts) != 2 && len(parts) != 3 {
		return "", fmt.Errorf("%w: platform must be os/arch or os/arch/variant", ErrPlatformRequired)
	}
	for _, part := range parts {
		if !validPlatformToken(part) {
			return "", fmt.Errorf("%w: platform must be canonical lowercase os/arch[/variant]", ErrPlatformRequired)
		}
	}
	return raw, nil
}

// ValidateHubRegistryHost rejects single-label hosts that ParseReference cannot recognize as registries.
func ValidateHubRegistryHost(raw string) (string, error) {
	host, err := normalizeRegistryHost(raw)
	if err != nil {
		return "", err
	}
	if !isRegistryComponent(host) {
		return "", fmt.Errorf("oci: registry host %q must be fully qualified, localhost, or include a port", host)
	}
	return host, nil
}

func validateWorkspaceID(raw string) (string, error) {
	ws := strings.TrimSpace(raw)
	if ws == "" {
		return "", errors.New("oci: workspace id is required")
	}
	if len(ws) > 128 {
		return "", errors.New("oci: workspace id exceeds 128 bytes")
	}
	for i := 0; i < len(ws); i++ {
		if ws[i] < 0x20 || ws[i] == 0x7f {
			return "", errors.New("oci: workspace id contains control characters")
		}
	}
	return ws, nil
}

func normalizeDigest(raw string) (string, error) {
	digest := strings.ToLower(strings.TrimSpace(raw))
	if digest == "" {
		return "", fmt.Errorf("%w: digest is required", ErrDigestRequired)
	}
	if !ociDigestPattern.MatchString(digest) {
		return "", fmt.Errorf("%w: digest must match sha256:<64 lowercase hex>", ErrDigestRequired)
	}
	return digest, nil
}

func validateRepository(raw string) (string, error) {
	repo := strings.TrimSpace(raw)
	if repo == "" {
		return "", ErrRepositoryRequired
	}
	if len(repo) > 4096 || strings.ContainsAny(repo, " \t\r\n\\") || strings.Contains(repo, "//") {
		return "", fmt.Errorf("%w: invalid repository", ErrRepositoryRequired)
	}
	if strings.HasPrefix(repo, "/") || strings.HasSuffix(repo, "/") {
		return "", fmt.Errorf("%w: invalid repository", ErrRepositoryRequired)
	}
	for _, part := range strings.Split(repo, "/") {
		if len(part) == 0 || len(part) > 255 || !ociRepoComponent.MatchString(part) {
			return "", fmt.Errorf("%w: invalid repository", ErrRepositoryRequired)
		}
	}
	return repo, nil
}

func ValidateDigestCacheKey(key DigestCacheKey) (DigestCacheKey, error) {
	ws, err := validateWorkspaceID(key.WorkspaceID)
	if err != nil {
		return DigestCacheKey{}, err
	}
	registry, err := ValidateHubRegistryHost(key.Registry)
	if err != nil {
		return DigestCacheKey{}, fmt.Errorf("%w: %v", ErrRegistryNotAllowed, err)
	}
	digest, err := normalizeDigest(key.ManifestDigest)
	if err != nil {
		return DigestCacheKey{}, err
	}
	platform, err := ParseCanonicalPlatform(key.Platform)
	if err != nil {
		return DigestCacheKey{}, err
	}
	return DigestCacheKey{
		WorkspaceID:    ws,
		Registry:       registry,
		ManifestDigest: digest,
		Platform:       platform,
	}, nil
}

func validateTarget(workspaceID, registry, repository, digest, platform string) (DigestCacheKey, string, error) {
	ws, err := validateWorkspaceID(workspaceID)
	if err != nil {
		return DigestCacheKey{}, "", err
	}
	reg, err := ValidateHubRegistryHost(registry)
	if err != nil {
		return DigestCacheKey{}, "", fmt.Errorf("%w: %v", ErrRegistryNotAllowed, err)
	}
	repo, err := validateRepository(repository)
	if err != nil {
		return DigestCacheKey{}, "", err
	}
	dig, err := normalizeDigest(digest)
	if err != nil {
		return DigestCacheKey{}, "", err
	}
	plat, err := ParseCanonicalPlatform(platform)
	if err != nil {
		return DigestCacheKey{}, "", err
	}
	return DigestCacheKey{
		WorkspaceID:    ws,
		Registry:       reg,
		ManifestDigest: dig,
		Platform:       plat,
	}, repo, nil
}

func NewHubScanner(cfg HubScannerConfig) (*HubScanner, error) {
	if cfg.MaxCacheEntries <= 0 {
		cfg.MaxCacheEntries = 256
	} else if cfg.MaxCacheEntries > 4096 {
		cfg.MaxCacheEntries = 4096
	}
	if cfg.MaxCachedPackages <= 0 {
		cfg.MaxCachedPackages = 200000
	} else if cfg.MaxCachedPackages > 2000000 {
		cfg.MaxCachedPackages = 2000000
	}
	if cfg.MaxAliasesPerEntry <= 0 {
		cfg.MaxAliasesPerEntry = 16
	} else if cfg.MaxAliasesPerEntry > 64 {
		cfg.MaxAliasesPerEntry = 64
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 24 * time.Hour
	} else if cfg.CacheTTL > 7*24*time.Hour {
		cfg.CacheTTL = 7 * 24 * time.Hour
	}
	if cfg.MaxConcurrentPulls <= 0 {
		cfg.MaxConcurrentPulls = 4
	} else if cfg.MaxConcurrentPulls > 16 {
		cfg.MaxConcurrentPulls = 16
	}
	if cfg.ClientTimeout <= 0 {
		cfg.ClientTimeout = defaultClientTimeout
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedRegistries))
	for _, raw := range cfg.AllowedRegistries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		host, err := ValidateHubRegistryHost(raw)
		if err != nil {
			return nil, fmt.Errorf("oci: invalid allowed registry %q: %w", raw, err)
		}
		allowed[host] = struct{}{}
	}
	if len(cfg.AllowedRepositories) > 0 {
		cloned := make(map[string][]string, len(cfg.AllowedRepositories))
		for workspace, entries := range cfg.AllowedRepositories {
			cloned[workspace] = append([]string(nil), entries...)
		}
		cfg.AllowedRepositories = cloned
	}
	if len(cfg.WorkspaceAuth) > 0 {
		cloned := make(map[string]*AuthStore, len(cfg.WorkspaceAuth))
		for workspace, store := range cfg.WorkspaceAuth {
			cloned[workspace] = store
		}
		cfg.WorkspaceAuth = cloned
	}
	cfg.TrustedAuthRealms = append([]string(nil), cfg.TrustedAuthRealms...)
	cfg.AllowedRegistries = append([]string(nil), cfg.AllowedRegistries...)
	h := &HubScanner{
		cfg:               cfg,
		allowedRegistries: allowed,
		entries:           map[DigestCacheKey]*scanCacheEntry{},
		aliases:           map[DigestCacheKey]*digestAlias{},
		order:             list.New(),
		inFlight:          map[scanFlightKey]*scanFlight{},
		pullSem:           make(chan struct{}, cfg.MaxConcurrentPulls),
	}
	h.airgap.Store(cfg.AirgapMode)
	if cfg.PullerFactory != nil {
		h.pullerFactory = cfg.PullerFactory
	} else {
		h.pullerFactory = defaultHubPullerFactory(cfg)
	}
	return h, nil
}

func defaultHubPullerFactory(cfg HubScannerConfig) func(string, *AuthStore) (ImageExtractor, error) {
	return func(registry string, auth *AuthStore) (ImageExtractor, error) {
		return NewRegistryClient(ClientOptions{
			Auth:              auth,
			TLSMinVersion:     cfg.TLSMinVersion,
			AllowPrivate:      cfg.AllowPrivate,
			AllowLoopback:     cfg.AllowLoopback,
			TrustedAuthRealms: cfg.TrustedAuthRealms,
			Timeout:           cfg.ClientTimeout,
		})
	}
}

func (h *HubScanner) SetAirgapMode(enabled bool) {
	if h != nil {
		h.airgap.Store(enabled)
	}
}

func (h *HubScanner) AirgapMode() bool {
	if h == nil {
		return false
	}
	return h.airgap.Load()
}

func (h *HubScanner) enforceAirgap(opts *ScanOptions) {
	if h.AirgapMode() {
		opts.Offline = true
		opts.OSV = nil
	}
}

func (h *HubScanner) IsRegistryAllowed(registry string) bool {
	if h == nil || len(h.allowedRegistries) == 0 {
		return false
	}
	host, err := ValidateHubRegistryHost(registry)
	if err != nil {
		return false
	}
	_, ok := h.allowedRegistries[host]
	return ok
}

func (h *HubScanner) hasExplicitPolicy(workspaceID string) bool {
	if h == nil {
		return false
	}
	if h.cfg.AuthorizeRepository != nil {
		return true
	}
	for _, entry := range h.cfg.AllowedRepositories[workspaceID] {
		if strings.TrimSpace(entry) != "" {
			return true
		}
	}
	return false
}

func (h *HubScanner) wouldUseCredential(workspaceID, registry string) bool {
	host, err := normalizeRegistryHost(registry)
	if err != nil {
		return false
	}
	if h.cfg.WorkspaceAuth != nil {
		if store := h.cfg.WorkspaceAuth[workspaceID]; store != nil {
			if _, _, _, ok := store.Lookup(host); ok {
				return true
			}
		}
		if !h.cfg.AllowGlobalAuthFallback {
			return false
		}
	}
	if h.cfg.Auth != nil {
		if _, _, _, ok := h.cfg.Auth.Lookup(host); ok {
			return true
		}
	}
	return false
}

func repositoryAllowed(entries []string, registry, repository string) bool {
	target := registry + "/" + repository
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		slash := strings.Index(entry, "/")
		if slash <= 0 || slash >= len(entry)-1 {
			continue
		}
		host, err := normalizeRegistryHost(entry[:slash])
		if err != nil {
			continue
		}
		rest := entry[slash+1:]
		if strings.HasSuffix(rest, "/*") {
			prefix := host + "/" + strings.TrimSuffix(rest, "*")
			if strings.HasPrefix(target, prefix) && len(target) > len(prefix) {
				return true
			}
			continue
		}
		if host+"/"+rest == target {
			return true
		}
	}
	return false
}

func (h *HubScanner) authorizeWorkspaceRepo(ctx context.Context, workspaceID, registry, repository string) error {
	if len(h.cfg.AllowedRepositories) > 0 {
		if !repositoryAllowed(h.cfg.AllowedRepositories[workspaceID], registry, repository) {
			return ErrRepositoryDenied
		}
	}
	if h.cfg.AuthorizeRepository != nil {
		if err := h.cfg.AuthorizeRepository(ctx, workspaceID, registry, repository); err != nil {
			return fmt.Errorf("%w: %v", ErrRepositoryDenied, err)
		}
	}
	if h.wouldUseCredential(workspaceID, registry) && !h.hasExplicitPolicy(workspaceID) {
		return ErrRepositoryDenied
	}
	return nil
}

func (h *HubScanner) resolveScopedAuth(workspaceID, registry string) (*AuthStore, error) {
	host, err := normalizeRegistryHost(registry)
	if err != nil || !h.IsRegistryAllowed(host) {
		return nil, ErrRegistryNotAllowed
	}
	ws, err := validateWorkspaceID(workspaceID)
	if err != nil {
		return nil, err
	}
	store := func(username, password, identity string) *AuthStore {
		scoped := NewAuthStore()
		scoped.creds[host] = authCredential{Username: username, Password: password, IdentityToken: identity}
		return scoped
	}
	if h.cfg.WorkspaceAuth != nil {
		if wsStore := h.cfg.WorkspaceAuth[ws]; wsStore != nil {
			if user, pass, identity, ok := wsStore.Lookup(host); ok {
				if !h.hasExplicitPolicy(ws) {
					return nil, ErrRepositoryDenied
				}
				return store(user, pass, identity), nil
			}
		}
		if !h.cfg.AllowGlobalAuthFallback {
			return nil, nil
		}
	}
	if h.cfg.Auth != nil {
		if user, pass, identity, ok := h.cfg.Auth.Lookup(host); ok {
			if !h.hasExplicitPolicy(ws) {
				return nil, ErrRepositoryDenied
			}
			return store(user, pass, identity), nil
		}
	}
	return nil, nil
}

func (h *HubScanner) nowTime() time.Time {
	if h.cfg.Now != nil {
		return h.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func cloneImageMetadata(meta ImageMetadata) ImageMetadata {
	out := meta
	if meta.ExposedPorts != nil {
		out.ExposedPorts = append([]string(nil), meta.ExposedPorts...)
	}
	if meta.LayerDigests != nil {
		out.LayerDigests = append([]string(nil), meta.LayerDigests...)
	}
	if meta.Labels != nil {
		labels := make(map[string]string, len(meta.Labels))
		for key, value := range meta.Labels {
			labels[key] = value
		}
		out.Labels = labels
	}
	if meta.Created != nil {
		created := *meta.Created
		out.Created = &created
	}
	return out
}

func cloneInventory(inv ExtractedInventory) ExtractedInventory {
	out := inv
	out.Meta = cloneImageMetadata(inv.Meta)
	if inv.Packages != nil {
		out.Packages = append([]ImagePackage(nil), inv.Packages...)
	}
	if inv.RemovedPackages != nil {
		out.RemovedPackages = append([]ImagePackage(nil), inv.RemovedPackages...)
	}
	if inv.Warnings != nil {
		out.Warnings = append([]string(nil), inv.Warnings...)
	}
	return out
}

func inventoryPackageCount(inv ExtractedInventory) int {
	return len(inv.Packages) + len(inv.RemovedPackages)
}

func restoredMeta(meta ImageMetadata, key DigestCacheKey, repository, matchedIndexDigest string) ImageMetadata {
	out := cloneImageMetadata(meta)
	out.Registry = key.Registry
	out.Repository = repository
	out.Reference = key.Registry + "/" + repository + "@" + key.ManifestDigest
	out.IndexDigest = matchedIndexDigest
	return out
}

func validateInventoryProvenance(key DigestCacheKey, repository string, inv ExtractedInventory, allowIndexKey bool) (DigestCacheKey, string, error) {
	if !inv.DigestVerified {
		return DigestCacheKey{}, "", ErrProvenanceMismatch
	}
	meta := inv.Meta
	if meta.Registry != key.Registry || meta.Repository != repository {
		return DigestCacheKey{}, "", ErrProvenanceMismatch
	}
	if _, err := parseSHA256Digest(meta.Digest); err != nil {
		return DigestCacheKey{}, "", ErrProvenanceMismatch
	}
	platform := NormalizePlatform(meta.OS, meta.Arch, meta.Variant)
	if platform == "" || platform != key.Platform {
		return DigestCacheKey{}, "", ErrProvenanceMismatch
	}
	if meta.IndexDigest != "" {
		if _, err := parseSHA256Digest(meta.IndexDigest); err != nil || meta.IndexDigest == meta.Digest {
			return DigestCacheKey{}, "", ErrProvenanceMismatch
		}
	}
	requested := key.ManifestDigest
	aliasDigest := ""
	switch {
	case requested == meta.Digest:
	case allowIndexKey && meta.IndexDigest != "" && meta.IndexDigest == requested && meta.IndexDigest != meta.Digest:
		aliasDigest = requested
	default:
		return DigestCacheKey{}, "", ErrProvenanceMismatch
	}
	canonicalKey := key
	canonicalKey.ManifestDigest = meta.Digest
	return canonicalKey, aliasDigest, nil
}

func (h *HubScanner) sweepExpiredLocked(now time.Time) {
	for key, entry := range h.entries {
		if !now.Before(entry.expiresAt) {
			h.removeEntryLocked(key)
			h.stats.Expirations++
		}
	}
	for aliasKey, alias := range h.aliases {
		if _, ok := h.entries[alias.canonical]; !ok {
			delete(h.aliases, aliasKey)
		}
	}
}

func (h *HubScanner) removeEntryLocked(key DigestCacheKey) bool {
	entry, ok := h.entries[key]
	if !ok {
		return false
	}
	if entry.lru != nil {
		h.order.Remove(entry.lru)
		entry.lru = nil
	}
	for _, aliasKey := range entry.aliases {
		if alias, ok := h.aliases[aliasKey]; ok && alias.canonical == key {
			delete(h.aliases, aliasKey)
		}
	}
	h.cachedPackages -= inventoryPackageCount(entry.inv)
	if h.cachedPackages < 0 {
		h.cachedPackages = 0
	}
	delete(h.entries, key)
	return true
}

func (h *HubScanner) touchLocked(entry *scanCacheEntry) {
	if entry.lru != nil {
		h.order.MoveToFront(entry.lru)
	}
}

func (h *HubScanner) lookupLocked(key DigestCacheKey, repository string, now time.Time) (*scanCacheEntry, string, bool) {
	if entry, ok := h.entries[key]; ok && entry.expiresAt.After(now) {
		if _, ok := entry.authorizedRepos[repository]; ok {
			h.touchLocked(entry)
			return entry, "", true
		}
	}
	if alias, ok := h.aliases[key]; ok {
		if entry, ok := h.entries[alias.canonical]; ok && entry.expiresAt.After(now) {
			if _, ok := alias.authorizedRepos[repository]; ok {
				h.touchLocked(entry)
				return entry, key.ManifestDigest, true
			}
		}
	}
	return nil, "", false
}

func removeAliasKey(aliases []DigestCacheKey, target DigestCacheKey) []DigestCacheKey {
	for i, alias := range aliases {
		if alias == target {
			out := append(aliases[:i], aliases[i+1:]...)
			return out
		}
	}
	return aliases
}

func (h *HubScanner) registerAliasLocked(entry *scanCacheEntry, canonicalKey, aliasKey DigestCacheKey, repository string) {
	if aliasKey.ManifestDigest == "" || aliasKey.ManifestDigest == canonicalKey.ManifestDigest {
		return
	}
	if existing, ok := h.aliases[aliasKey]; ok {
		if existing.canonical == canonicalKey {
			existing.authorizedRepos[repository] = struct{}{}
			return
		}
		if old, ok := h.entries[existing.canonical]; ok {
			old.aliases = removeAliasKey(old.aliases, aliasKey)
		}
		delete(h.aliases, aliasKey)
	}
	if len(entry.aliases) >= h.cfg.MaxAliasesPerEntry {
		return
	}
	entry.aliases = append(entry.aliases, aliasKey)
	h.aliases[aliasKey] = &digestAlias{
		canonical:       canonicalKey,
		authorizedRepos: map[string]struct{}{repository: {}},
	}
	entry.authorizedRepos[repository] = struct{}{}
}

func (h *HubScanner) storeInventoryLocked(key DigestCacheKey, repository string, inv ExtractedInventory, allowIndexKey, registerInventoryIndexAlias bool, now time.Time) error {
	canonicalKey, aliasDigest, err := validateInventoryProvenance(key, repository, inv, allowIndexKey)
	if err != nil {
		return err
	}
	pkgCount := inventoryPackageCount(inv)
	if pkgCount > h.cfg.MaxCachedPackages {
		return errCacheCapacity
	}
	existing := h.entries[canonicalKey]
	existingPkg := 0
	if existing != nil {
		existingPkg = inventoryPackageCount(existing.inv)
	}
	entryTotal := len(h.entries)
	if existing == nil {
		entryTotal++
	}
	pkgTotal := h.cachedPackages - existingPkg + pkgCount
	for (entryTotal > h.cfg.MaxCacheEntries || pkgTotal > h.cfg.MaxCachedPackages) && h.order.Len() > 0 {
		var victim *list.Element
		for elem := h.order.Back(); elem != nil; elem = elem.Prev() {
			if elem.Value.(DigestCacheKey) != canonicalKey {
				victim = elem
				break
			}
		}
		if victim == nil {
			break
		}
		victimKey := victim.Value.(DigestCacheKey)
		h.removeEntryLocked(victimKey)
		h.stats.Evictions++
		entryTotal = len(h.entries)
		if existing == nil {
			entryTotal++
		}
		pkgTotal = h.cachedPackages - existingPkg + pkgCount
	}
	if entryTotal > h.cfg.MaxCacheEntries || pkgTotal > h.cfg.MaxCachedPackages {
		return errCacheCapacity
	}
	if existing == nil {
		entry := &scanCacheEntry{
			key:             canonicalKey,
			inv:             cloneInventory(inv),
			authorizedRepos: map[string]struct{}{repository: {}},
			expiresAt:       now.Add(h.cfg.CacheTTL),
		}
		entry.lru = h.order.PushFront(canonicalKey)
		h.entries[canonicalKey] = entry
		h.cachedPackages += pkgCount
		existing = entry
	} else {
		h.cachedPackages -= existingPkg
		existing.inv = cloneInventory(inv)
		existing.expiresAt = now.Add(h.cfg.CacheTTL)
		existing.authorizedRepos[repository] = struct{}{}
		h.cachedPackages += pkgCount
		h.touchLocked(existing)
	}
	if aliasDigest != "" {
		aliasKey := canonicalKey
		aliasKey.ManifestDigest = aliasDigest
		h.registerAliasLocked(existing, canonicalKey, aliasKey, repository)
	}
	if registerInventoryIndexAlias && inv.Meta.IndexDigest != "" && inv.Meta.IndexDigest != inv.Meta.Digest {
		aliasKey := canonicalKey
		aliasKey.ManifestDigest = inv.Meta.IndexDigest
		h.registerAliasLocked(existing, canonicalKey, aliasKey, repository)
	}
	return nil
}

func (h *HubScanner) putInventoryPrepared(key DigestCacheKey, repository string, inv ExtractedInventory, registerIndexAlias bool) error {
	now := h.nowTime()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepExpiredLocked(now)
	return h.storeInventoryLocked(key, repository, inv, false, registerIndexAlias, now)
}

func (h *HubScanner) PutInventory(key DigestCacheKey, repository string, inv ExtractedInventory) error {
	if h == nil || !h.cfg.Enabled {
		return ErrHubScanDisabled
	}
	validated, err := ValidateDigestCacheKey(key)
	if err != nil {
		return err
	}
	repo, err := validateRepository(repository)
	if err != nil {
		return err
	}
	if !h.IsRegistryAllowed(validated.Registry) {
		return ErrRegistryNotAllowed
	}
	if err := h.authorizeWorkspaceRepo(context.Background(), validated.WorkspaceID, validated.Registry, repo); err != nil {
		return err
	}
	return h.putInventoryPrepared(validated, repo, inv, true)
}

func (h *HubScanner) PreloadLocalOCI(ctx context.Context, workspaceID, registry, repository, sourcePath, platform string, limits ExtractLimits) (DigestCacheKey, error) {
	if h == nil || !h.cfg.Enabled {
		return DigestCacheKey{}, ErrHubScanDisabled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return DigestCacheKey{}, err
	}
	ws, err := validateWorkspaceID(workspaceID)
	if err != nil {
		return DigestCacheKey{}, err
	}
	reg, err := ValidateHubRegistryHost(registry)
	if err != nil {
		return DigestCacheKey{}, fmt.Errorf("%w: %v", ErrRegistryNotAllowed, err)
	}
	repo, err := validateRepository(repository)
	if err != nil {
		return DigestCacheKey{}, err
	}
	plat, err := ParseCanonicalPlatform(platform)
	if err != nil {
		return DigestCacheKey{}, err
	}
	if !h.IsRegistryAllowed(reg) {
		return DigestCacheKey{}, ErrRegistryNotAllowed
	}
	if err := h.authorizeWorkspaceRepo(ctx, ws, reg, repo); err != nil {
		return DigestCacheKey{}, err
	}
	inv, err := ExtractLocalOCI(ctx, sourcePath, plat, limits)
	if err != nil {
		return DigestCacheKey{}, err
	}
	if !inv.DigestVerified {
		return DigestCacheKey{}, ErrProvenanceMismatch
	}
	inv.Meta.Registry = reg
	inv.Meta.Repository = repo
	key := DigestCacheKey{
		WorkspaceID:    ws,
		Registry:       reg,
		ManifestDigest: inv.Meta.Digest,
		Platform:       plat,
	}
	validated, err := ValidateDigestCacheKey(key)
	if err != nil {
		return DigestCacheKey{}, ErrProvenanceMismatch
	}
	if err := h.putInventoryPrepared(validated, repo, inv, true); err != nil {
		return DigestCacheKey{}, err
	}
	return validated, nil
}

func (h *HubScanner) runDigestPull(ctx context.Context, key DigestCacheKey, repository string, opts ScanOptions) (ExtractedInventory, error) {
	if h.AirgapMode() {
		return ExtractedInventory{}, ErrAirgapPullDisabled
	}
	select {
	case h.pullSem <- struct{}{}:
		defer func() { <-h.pullSem }()
	case <-ctx.Done():
		return ExtractedInventory{}, ctx.Err()
	}
	if h.AirgapMode() {
		return ExtractedInventory{}, ErrAirgapPullDisabled
	}
	ref := key.Registry + "/" + repository + "@" + key.ManifestDigest
	parsed, err := ParseReference(ref)
	if err != nil {
		return ExtractedInventory{}, err
	}
	if parsed.Registry != key.Registry || parsed.Repository != repository || parsed.Digest != key.ManifestDigest {
		return ExtractedInventory{}, fmt.Errorf("%w: pull reference identity mismatch", ErrProvenanceMismatch)
	}
	auth, err := h.resolveScopedAuth(key.WorkspaceID, key.Registry)
	if err != nil {
		return ExtractedInventory{}, err
	}
	puller, err := h.pullerFactory(key.Registry, auth)
	if err != nil {
		return ExtractedInventory{}, err
	}
	if puller == nil {
		return ExtractedInventory{}, errors.New("oci: registry puller is nil")
	}
	h.mu.Lock()
	h.stats.Pulls++
	h.mu.Unlock()
	var inv ExtractedInventory
	if extractor, ok := puller.(referenceImageExtractor); ok {
		inv, err = extractor.ExtractImageRef(ctx, parsed, key.Platform, opts.Limits)
	} else {
		inv, err = puller.ExtractImage(ctx, ref, key.Platform, opts.Limits)
	}
	if err != nil {
		return ExtractedInventory{}, err
	}
	now := h.nowTime()
	h.mu.Lock()
	h.sweepExpiredLocked(now)
	err = h.storeInventoryLocked(key, repository, inv, true, false, now)
	h.mu.Unlock()
	if err != nil && !errors.Is(err, errCacheCapacity) {
		return ExtractedInventory{}, err
	}
	return inv, nil
}

func (h *HubScanner) ScanDigest(ctx context.Context, key DigestCacheKey, repository string, opts ScanOptions) (ScanReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ScanReport{}, err
	}
	if h == nil || !h.cfg.Enabled {
		return ScanReport{}, ErrHubScanDisabled
	}
	validated, repo, err := validateTarget(key.WorkspaceID, key.Registry, repository, key.ManifestDigest, key.Platform)
	if err != nil {
		return ScanReport{}, err
	}
	if !h.IsRegistryAllowed(validated.Registry) {
		return ScanReport{}, ErrRegistryNotAllowed
	}
	if err := h.authorizeWorkspaceRepo(ctx, validated.WorkspaceID, validated.Registry, repo); err != nil {
		return ScanReport{}, err
	}
	h.enforceAirgap(&opts)
	now := h.nowTime()
	flightKey := scanFlightKey{
		WorkspaceID:     validated.WorkspaceID,
		Registry:        validated.Registry,
		Repository:      repo,
		RequestedDigest: validated.ManifestDigest,
		Platform:        validated.Platform,
	}
	h.mu.Lock()
	h.sweepExpiredLocked(now)
	entry, matchedIndex, hit := h.lookupLocked(validated, repo, now)
	if hit {
		inv := cloneInventory(entry.inv)
		h.stats.CacheHits++
		h.mu.Unlock()
		h.enforceAirgap(&opts)
		inv.Meta = restoredMeta(inv.Meta, validated, repo, matchedIndex)
		report, err := evaluateInventory(ctx, inv, opts, normalizeLimits(opts.Limits))
		if err != nil {
			return ScanReport{}, err
		}
		report.CacheHit = true
		report.AdvisoryReevaluated = true
		return report, nil
	}
	h.stats.CacheMisses++
	if h.AirgapMode() {
		h.mu.Unlock()
		return ScanReport{}, ErrAirgapPullDisabled
	}
	existing := h.inFlight[flightKey]
	if existing == nil {
		call := &scanFlight{done: make(chan struct{})}
		h.inFlight[flightKey] = call
		h.mu.Unlock()
		pulled, pullErr := h.runDigestPull(ctx, validated, repo, opts)
		h.mu.Lock()
		call.inv = pulled
		call.err = pullErr
		if h.inFlight[flightKey] == call {
			delete(h.inFlight, flightKey)
		}
		close(call.done)
		h.mu.Unlock()
		if pullErr != nil {
			return ScanReport{}, pullErr
		}
		inv := cloneInventory(pulled)
		h.enforceAirgap(&opts)
		matched := ""
		if inv.Meta.Digest != validated.ManifestDigest {
			matched = validated.ManifestDigest
		}
		inv.Meta = restoredMeta(inv.Meta, validated, repo, matched)
		report, err := evaluateInventory(ctx, inv, opts, normalizeLimits(opts.Limits))
		if err != nil {
			return ScanReport{}, err
		}
		return report, nil
	}
	h.mu.Unlock()
	if err := h.authorizeWorkspaceRepo(ctx, validated.WorkspaceID, validated.Registry, repo); err != nil {
		return ScanReport{}, err
	}
	select {
	case <-existing.done:
		if existing.err != nil {
			return ScanReport{}, existing.err
		}
		inv := cloneInventory(existing.inv)
		h.enforceAirgap(&opts)
		matched := ""
		if inv.Meta.Digest != validated.ManifestDigest {
			matched = validated.ManifestDigest
		}
		inv.Meta = restoredMeta(inv.Meta, validated, repo, matched)
		report, err := evaluateInventory(ctx, inv, opts, normalizeLimits(opts.Limits))
		if err != nil {
			return ScanReport{}, err
		}
		return report, nil
	case <-ctx.Done():
		return ScanReport{}, ctx.Err()
	}
}

func (h *HubScanner) ReevaluateCached(ctx context.Context, req ReevaluateRequest, opts ScanOptions) (ScanReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ScanReport{}, err
	}
	if h == nil || !h.cfg.Enabled {
		return ScanReport{}, ErrHubScanDisabled
	}
	key, repo, err := validateTarget(req.WorkspaceID, req.Registry, req.Repository, req.Digest, req.Platform)
	if err != nil {
		return ScanReport{}, err
	}
	if !h.IsRegistryAllowed(key.Registry) {
		return ScanReport{}, ErrRegistryNotAllowed
	}
	if err := h.authorizeWorkspaceRepo(ctx, key.WorkspaceID, key.Registry, repo); err != nil {
		return ScanReport{}, err
	}
	h.enforceAirgap(&opts)
	now := h.nowTime()
	h.mu.Lock()
	h.sweepExpiredLocked(now)
	entry, matchedIndex, ok := h.lookupLocked(key, repo, now)
	if !ok {
		h.stats.CacheMisses++
		h.mu.Unlock()
		return ScanReport{}, ErrCacheMiss
	}
	inv := cloneInventory(entry.inv)
	h.stats.CacheHits++
	h.mu.Unlock()
	h.enforceAirgap(&opts)
	inv.Meta = restoredMeta(inv.Meta, key, repo, matchedIndex)
	report, err := evaluateInventory(ctx, inv, opts, normalizeLimits(opts.Limits))
	if err != nil {
		return ScanReport{}, err
	}
	report.CacheHit = true
	report.AdvisoryReevaluated = true
	return report, nil
}

func (h *HubScanner) CacheStats() DigestCacheStats {
	if h == nil {
		return DigestCacheStats{}
	}
	now := h.nowTime()
	h.mu.Lock()
	h.sweepExpiredLocked(now)
	stats := h.stats
	stats.Entries = len(h.entries)
	stats.Aliases = len(h.aliases)
	stats.CachedPackages = h.cachedPackages
	h.mu.Unlock()
	return stats
}
