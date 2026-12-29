package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const offlineBundleMaxBytes = 64 << 20

type OfflineEPSS struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

type OfflineBundle struct {
	GeneratedAt time.Time               `json:"generated_at"`
	Advisories  []models.TriageAdvisory `json:"advisories"`
	KEVCVEs     map[string]string       `json:"kev_cves"`
	EPSSScores  map[string]OfflineEPSS  `json:"epss_scores"`
	advisories  []models.TriageAdvisory
	byID        map[string]uint32
	byPackage   map[string][]int
}

type offlineBundleMatchKey struct {
	bundle     *OfflineBundle
	bundleGen  uint64
	ecosystem  string
	name       string
	version    string
	thirdParty bool
}

const offlineBundleMatchMaxVulns = 65536

var offlineBundleCacheForever = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

type OfflineBundleMatchCache struct {
	mu              sync.Mutex
	entries         lruTTLCache[offlineBundleMatchKey, []Vulnerability]
	activeBundle    *OfflineBundle
	activeBundleGen uint64
	storedVulns     int
	maxEntries      int
	maxVulns        int
}

func NewOfflineBundleMatchCache() *OfflineBundleMatchCache {
	return &OfflineBundleMatchCache{
		maxEntries: osvMaxCacheEntries,
		maxVulns:   offlineBundleMatchMaxVulns,
	}
}

func (c *OfflineBundleMatchCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries.entries)
}

func (c *OfflineBundleMatchCache) limits() (int, int) {
	maxEntries := c.maxEntries
	if maxEntries <= 0 {
		maxEntries = osvMaxCacheEntries
	}
	maxVulns := c.maxVulns
	if maxVulns <= 0 {
		maxVulns = offlineBundleMatchMaxVulns
	}
	return maxEntries, maxVulns
}

func (c *OfflineBundleMatchCache) putLocked(key offlineBundleMatchKey, vulns []Vulnerability) {
	maxEntries, maxVulns := c.limits()
	if c.activeBundle != nil && key.bundleGen > 0 && c.activeBundleGen > 0 && key.bundleGen < c.activeBundleGen {
		return
	}
	if c.activeBundle != key.bundle || c.activeBundleGen != key.bundleGen {
		c.entries = lruTTLCache[offlineBundleMatchKey, []Vulnerability]{}
		c.storedVulns = 0
		c.activeBundle = key.bundle
		c.activeBundleGen = key.bundleGen
	}
	if len(vulns) > maxVulns {
		return
	}
	if prev, ok := c.entries.get(key, time.Time{}); ok {
		c.storedVulns -= len(prev)
	}
	c.entries.put(key, vulns, offlineBundleCacheForever, maxEntries+1)
	c.storedVulns += len(vulns)
	for len(c.entries.entries) > maxEntries || c.storedVulns > maxVulns {
		evicted, ok := c.entries.evictOldest()
		if !ok {
			c.storedVulns = 0
			break
		}
		c.storedVulns -= len(evicted)
	}
}

type offlineBundleMatchCacheKey struct{}

func WithOfflineBundleMatchCache(ctx context.Context, cache *OfflineBundleMatchCache) context.Context {
	return context.WithValue(ctx, offlineBundleMatchCacheKey{}, cache)
}

func offlineBundleMatchCacheFromContext(ctx context.Context) *OfflineBundleMatchCache {
	cache, _ := ctx.Value(offlineBundleMatchCacheKey{}).(*OfflineBundleMatchCache)
	return cache
}

type rawBundle struct {
	GeneratedAt time.Time               `json:"generated_at"`
	Advisories  []models.TriageAdvisory `json:"advisories"`
	KEVCVEs     json.RawMessage         `json:"kev_cves"`
	EPSSScores  json.RawMessage         `json:"epss_scores"`
}

func ParseOfflineBundle(data []byte) (*OfflineBundle, error) {
	var raw rawBundle
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse offline bundle: %w", err)
	}
	bundle := &OfflineBundle{
		GeneratedAt: raw.GeneratedAt,
		Advisories:  raw.Advisories,
		KEVCVEs:     make(map[string]string),
		EPSSScores:  make(map[string]OfflineEPSS),
	}
	kev, err := parseKEVList(raw.KEVCVEs)
	if err != nil {
		return nil, err
	}
	for id, date := range kev {
		if key := normalizeBundleID(id); key != "" {
			bundle.KEVCVEs[key] = date
		}
	}
	epss, err := parseEPSSList(raw.EPSSScores)
	if err != nil {
		return nil, err
	}
	for id, entry := range epss {
		if key := normalizeBundleID(id); key != "" {
			bundle.EPSSScores[key] = entry
		}
	}
	bundle.index()
	return bundle, nil
}

func LoadOfflineBundle(path string) (*OfflineBundle, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, offlineBundleMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > offlineBundleMaxBytes {
		return nil, fmt.Errorf("offline bundle exceeds %d bytes", offlineBundleMaxBytes)
	}
	return ParseOfflineBundle(data)
}

func parseKEVList(raw json.RawMessage) (map[string]string, error) {
	out := make(map[string]string)
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return out, nil
	}
	switch trimmed[0] {
	case '{':
		var entries map[string]string
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("parse kev_cves map: %w", err)
		}
		for id, date := range entries {
			out[id] = date
		}
	case '[':
		var entries []string
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("parse kev_cves list: %w", err)
		}
		for _, id := range entries {
			if strings.TrimSpace(id) != "" {
				out[id] = ""
			}
		}
	default:
		return nil, fmt.Errorf("kev_cves must be an object or array")
	}
	return out, nil
}

func parseEPSSList(raw json.RawMessage) (map[string]OfflineEPSS, error) {
	out := make(map[string]OfflineEPSS)
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return out, nil
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("epss_scores must be an object")
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("parse epss_scores: %w", err)
	}
	for id, entry := range entries {
		var structEntry OfflineEPSS
		if err := json.Unmarshal(entry, &structEntry); err == nil {
			out[id] = structEntry
			continue
		}
		var score float64
		if err := json.Unmarshal(entry, &score); err != nil {
			return nil, fmt.Errorf("parse epss_scores entry %q: %w", id, err)
		}
		out[id] = OfflineEPSS{Score: score}
	}
	return out, nil
}

func normalizeBundleID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func (b *OfflineBundle) index() {
	b.advisories = make([]models.TriageAdvisory, len(b.Advisories))
	for i, advisory := range b.Advisories {
		b.advisories[i] = cloneTriageAdvisory(advisory)
	}
	b.byID = make(map[string]uint32, len(b.advisories)*2)
	b.byPackage = make(map[string][]int)
	for i, advisory := range b.advisories {
		for _, affected := range advisory.AffectedPackages {
			name := normalizePackageName(affected.Name)
			add := func(key string) {
				ids := b.byPackage[key]
				if len(ids) == 0 || ids[len(ids)-1] != i {
					b.byPackage[key] = append(ids, i)
				}
			}
			add(name)
			if aliases := packageAliases(name); len(aliases) > 0 {
				add(aliases[0])
			}

			for j := 0; j+4 <= len(name); j++ {
				add("contains:" + name[j:j+4])
			}
		}
		if id := normalizeBundleID(advisory.ID); id != "" {
			b.byID[id] = uint32(i)
		}
	}
	for i, advisory := range b.advisories {
		for _, affected := range advisory.AffectedPackages {
			name := normalizePackageName(affected.Name)
			if len(name) < 4 {
				continue
			}
			key := "anchor:" + b.rarestPackageGram(name)
			ids := b.byPackage[key]
			if len(ids) == 0 || ids[len(ids)-1] != i {
				b.byPackage[key] = append(ids, i)
			}
		}
		for _, alias := range advisory.Aliases {
			if id := normalizeBundleID(alias); id != "" {
				if _, ok := b.byID[id]; !ok {
					b.byID[id] = uint32(i)
				}
			}
		}
	}
}

func (b *OfflineBundle) lookupAdvisory(id string) (models.TriageAdvisory, bool) {
	if b == nil {
		return models.TriageAdvisory{}, false
	}
	if b.byID != nil {
		idx, ok := b.byID[id]
		if ok && int(idx) < len(b.advisories) {
			return b.advisories[idx], true
		}
		return models.TriageAdvisory{}, false
	}
	for _, advisory := range b.Advisories {
		if normalizeBundleID(advisory.ID) == id {
			return advisory, true
		}
	}
	for _, advisory := range b.Advisories {
		for _, alias := range advisory.Aliases {
			if normalizeBundleID(alias) == id {
				return advisory, true
			}
		}
	}
	return models.TriageAdvisory{}, false
}

func (b *OfflineBundle) rarestPackageGram(name string) string {
	rarest := name[:4]
	for j := 1; j+4 <= len(name); j++ {
		gram := name[j : j+4]
		if len(b.byPackage["contains:"+gram]) < len(b.byPackage["contains:"+rarest]) {
			rarest = gram
		}
	}
	return rarest
}

func (b *OfflineBundle) appendCandidates(ids []int, name string) []int {
	name = normalizePackageName(name)
	ids = append(ids, b.byPackage[name]...)
	if aliases := packageAliases(name); len(aliases) > 0 && aliases[0] != name {
		ids = append(ids, b.byPackage[aliases[0]]...)
	}
	if len(name) >= 4 {
		ids = append(ids, b.byPackage["contains:"+b.rarestPackageGram(name)]...)
		for j := 0; j+4 <= len(name); j++ {
			ids = append(ids, b.byPackage["anchor:"+name[j:j+4]]...)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// QueryBatch matches packages against the bundled advisories without any network access.
func (b *OfflineBundle) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error) {
	return b.queryBatchWithCache(ctx, pkgs, nil, 0)
}

func (b *OfflineBundle) queryBatchWithCache(ctx context.Context, pkgs []models.PackageInfo, cache *OfflineBundleMatchCache, bundleGen uint64) (map[string][]Vulnerability, error) {
	out := make(map[string][]Vulnerability)
	if b == nil || len(pkgs) == 0 {
		return out, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return out, err
		}
	}
	origBundle := b
	if b.byPackage == nil && len(b.Advisories) > 0 {
		copyBundle := *b
		copyBundle.index()
		b = &copyBundle
	}

	type pkgMatch struct {
		key string
		pkg models.PackageInfo
		mk  offlineBundleMatchKey
	}
	seen := make(map[string]struct{}, len(pkgs))
	matches := make([]pkgMatch, 0, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		key := pkgKey(pkg)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		matches = append(matches, pkgMatch{
			key: key,
			pkg: pkg,
			mk: offlineBundleMatchKey{
				bundle:     origBundle,
				bundleGen:  bundleGen,
				ecosystem:  strings.ToLower(osvEcosystem(pkg)),
				name:       pkg.Name,
				version:    pkg.Version,
				thirdParty: models.IsThirdPartyDebPackage(pkg),
			},
		})
	}

	var candidateBuf []int
	if cache == nil {
		for _, match := range matches {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return out, err
				}
			}
			var vulns []Vulnerability
			vulns, candidateBuf = b.matchPackage(match.pkg, candidateBuf)
			if len(vulns) > 0 {
				out[match.key] = vulns
			}
		}
		return out, nil
	}

	var misses []pkgMatch
	cache.mu.Lock()
	for _, match := range matches {
		if vulns, ok := cache.entries.get(match.mk, time.Time{}); ok {
			if len(vulns) > 0 {
				out[match.key] = cloneVulnerabilities(vulns)
			}
		} else {
			misses = append(misses, match)
		}
	}
	cache.mu.Unlock()
	computed := make([][]Vulnerability, len(misses))
	for i, match := range misses {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return out, err
			}
		}
		computed[i], candidateBuf = b.matchPackage(match.pkg, candidateBuf)
	}
	cache.mu.Lock()
	for i, match := range misses {
		cache.putLocked(match.mk, computed[i])
	}
	cache.mu.Unlock()
	for i, match := range misses {
		if len(computed[i]) > 0 {
			out[match.key] = cloneVulnerabilities(computed[i])
		}
	}
	return out, nil
}

func (b *OfflineBundle) matchPackage(pkg models.PackageInfo, candidateBuf []int) ([]Vulnerability, []int) {
	firstID := ""
	var pkgSeen map[string]struct{}
	var out []Vulnerability
	candidates := b.appendCandidates(candidateBuf[:0], pkg.Name)
	candidateBuf = candidates
	for _, i := range candidates {
		advisory := b.advisories[i]
		vuln, ok := matchBundleAdvisory(advisory, pkg)
		if !ok {
			continue
		}
		if vuln.ID != "" {
			if firstID == "" {
				firstID = vuln.ID
			} else if vuln.ID == firstID {
				continue
			} else if pkgSeen == nil {
				pkgSeen = map[string]struct{}{firstID: {}, vuln.ID: {}}
			} else {
				if _, dup := pkgSeen[vuln.ID]; dup {
					continue
				}
				pkgSeen[vuln.ID] = struct{}{}
			}
		}
		out = append(out, vuln)
	}
	return out, candidateBuf
}

func (b *OfflineBundle) matchPackageLossless(pkg models.PackageInfo, candidateBuf []int) ([]Vulnerability, []int) {
	var out []Vulnerability
	var indexByID map[string]int
	var aliasesByIdx []map[string]struct{}
	candidates := b.appendCandidates(candidateBuf[:0], pkg.Name)
	candidateBuf = candidates
	for _, i := range candidates {
		advisory := b.advisories[i]
		vuln, ok := matchBundleAdvisory(advisory, pkg)
		if !ok {
			continue
		}
		if vuln.ID != "" {
			if indexByID == nil {
				indexByID = make(map[string]int, 4)
			}
			if idx, dup := indexByID[vuln.ID]; dup {
				if len(vuln.Aliases) > 0 {
					seen := aliasesByIdx[idx]
					if seen == nil {
						seen = make(map[string]struct{}, len(out[idx].Aliases)+len(vuln.Aliases))
						for _, alias := range out[idx].Aliases {
							seen[alias] = struct{}{}
						}
						aliasesByIdx[idx] = seen
					}
					for _, alias := range vuln.Aliases {
						if _, exists := seen[alias]; !exists {
							seen[alias] = struct{}{}
							out[idx].Aliases = append(out[idx].Aliases, alias)
						}
					}
				}
				out[idx].FixUnknown = out[idx].FixUnknown || vuln.FixUnknown
				continue
			}
			indexByID[vuln.ID] = len(out)
		}
		if len(vuln.Aliases) > 0 {
			vuln.Aliases = append([]string(nil), vuln.Aliases...)
		}
		out = append(out, vuln)
		aliasesByIdx = append(aliasesByIdx, nil)
	}
	return out, candidateBuf
}

func (b *OfflineBundle) QueryBatchReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, []OSVPackageAdvisoryOutcome, bool, error) {
	return b.queryBatchReportWithCache(ctx, pkgs, nil, 0)
}

func (b *OfflineBundle) queryBatchReportWithCache(ctx context.Context, pkgs []models.PackageInfo, cache *OfflineBundleMatchCache, bundleGen uint64) (map[string][]Vulnerability, []OSVPackageAdvisoryOutcome, bool, error) {
	if b == nil || len(pkgs) == 0 {
		return make(map[string][]Vulnerability), nil, false, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return make(map[string][]Vulnerability), nil, false, err
		}
	}
	collision := detectPackageKeyCollision(pkgs)
	out, err := b.queryBatchWithCache(ctx, pkgs, cache, bundleGen)
	if err != nil {
		return out, nil, collision, err
	}
	if b.byPackage == nil && len(b.Advisories) > 0 {
		copyBundle := *b
		copyBundle.index()
		b = &copyBundle
	}
	type pkgMatch struct {
		pkg     models.PackageInfo
		outcome OSVPackageAdvisoryOutcome
	}
	seen := make(map[string]struct{}, len(pkgs))
	matches := make([]pkgMatch, 0, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		ecosystem := osvEcosystem(pkg)
		arch := strings.ToLower(strings.TrimSpace(pkg.Arch))
		tupleKey := osvTupleKey(ecosystem, pkg.Name, pkg.Version, arch)
		if _, ok := seen[tupleKey]; ok {
			continue
		}
		seen[tupleKey] = struct{}{}
		matches = append(matches, pkgMatch{
			pkg: pkg,
			outcome: OSVPackageAdvisoryOutcome{
				Name:      pkg.Name,
				Version:   pkg.Version,
				Arch:      arch,
				Ecosystem: ecosystem,
			},
		})
	}
	outcomes := make([]OSVPackageAdvisoryOutcome, len(matches))
	var candidateBuf []int
	for idx, match := range matches {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return out, nil, collision, err
			}
		}
		var vulns []Vulnerability
		vulns, candidateBuf = b.matchPackageLossless(match.pkg, candidateBuf)
		outcome := match.outcome
		outcome.Vulns = cloneVulnerabilities(vulns)
		outcomes[idx] = outcome
	}
	return out, outcomes, collision, nil
}

func matchBundleAdvisory(advisory models.TriageAdvisory, pkg models.PackageInfo) (Vulnerability, bool) {
	if strings.TrimSpace(advisory.ID) == "" {
		return Vulnerability{}, false
	}
	thirdParty := models.IsThirdPartyDebPackage(pkg)
	pkgEcoNorm := strings.ToLower(normalizeEcosystem(osvEcosystem(pkg)))
	pkgName := normalizePackageName(pkg.Name)
	var exactRanges, aliasRanges []versionRange
	for _, affected := range advisory.AffectedPackages {
		exact := pkgName != "" && pkgName == normalizePackageName(affected.Name)
		if !exact && (len(exactRanges) > 0 || !packageMatches(pkg.Name, affected.Name)) {
			continue
		}
		if affected.Ecosystem != "" {
			if thirdParty {
				continue
			}
			if !bundleEcosystemMatches(affected.Ecosystem, pkgEcoNorm) {
				continue
			}
		}
		r := versionRange{
			introduced:   affected.Introduced,
			fixed:        affected.Fixed,
			lastAffected: affected.LastAffected,
			versions:     affected.Versions,
		}
		if exact {
			exactRanges = append(exactRanges, r)
		} else {
			aliasRanges = append(aliasRanges, r)
		}
	}
	ranges := exactRanges
	if len(ranges) == 0 {
		ranges = aliasRanges
	}
	if len(ranges) == 0 {
		return Vulnerability{}, false
	}
	status, fixed, _ := evaluateVersionRanges(ranges, pkg.Version)
	if status != versionAffected {
		return Vulnerability{}, false
	}
	severity := advisory.Severity
	if severity == "" {
		severity = models.SeverityMedium
	}
	return Vulnerability{
		ID:       advisory.ID,
		Summary:  advisory.Summary,
		Severity: severity,
		Aliases:  append([]string(nil), advisory.Aliases...),
		Fixed:    fixed,
	}, true
}

func bundleEcosystemMatches(affectedRaw, pkgNorm string) bool {
	return osvEcosystemMatches(affectedRaw, pkgNorm)
}

// GetAdvisory returns a bundled advisory enriched with bundled KEV/EPSS data, without network access.
func (b *OfflineBundle) GetAdvisory(ctx context.Context, vulnID string) (*models.TriageAdvisory, error) {
	if b == nil {
		return nil, fmt.Errorf("offline bundle is not configured")
	}
	id := normalizeBundleID(vulnID)
	if id == "" {
		return nil, fmt.Errorf("empty advisory id")
	}
	advisory, ok := b.lookupAdvisory(id)
	if !ok {
		return nil, fmt.Errorf("advisory %s was not found in offline bundle", strings.TrimSpace(vulnID))
	}
	out := cloneTriageAdvisory(advisory)
	cveID := advisoryCVEID(&out)
	if cveID == "" && strings.HasPrefix(id, "CVE-") {
		cveID = id
	}
	if cveID != "" {
		if date, ok := b.LookupKEV(cveID); ok {
			out.KEV = true
			if out.KEVDateAdded == "" {
				out.KEVDateAdded = date
			}
		}
		if score, percentile, ok := b.LookupEPSS(cveID); ok {
			out.EPSSScore = score
			out.EPSSPercentile = percentile
		}
	}
	if out.Source == "" {
		out.Source = "offline_bundle"
	}
	return &out, nil
}

func (b *OfflineBundle) LookupKEV(cveID string) (string, bool) {
	if b == nil {
		return "", false
	}
	id := normalizeBundleID(cveID)
	if id == "" {
		return "", false
	}
	date, ok := b.KEVCVEs[id]
	return date, ok
}

func (b *OfflineBundle) LookupEPSS(cveID string) (score, percentile float64, ok bool) {
	if b == nil {
		return 0, 0, false
	}
	id := normalizeBundleID(cveID)
	if id == "" {
		return 0, 0, false
	}
	entry, ok := b.EPSSScores[id]
	return entry.Score, entry.Percentile, ok
}
