package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

const offlineBundleMaxBytes = 64 << 20

type OfflineEPSS struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

type bundlePkgEcoKey struct {
	key     string
	ecoHead string
}

type OfflineBundle struct {
	GeneratedAt      time.Time               `json:"generated_at"`
	Advisories       []models.TriageAdvisory `json:"advisories"`
	KEVCVEs          map[string]string       `json:"kev_cves"`
	EPSSScores       map[string]OfflineEPSS  `json:"epss_scores"`
	advisories       []models.TriageAdvisory
	invalidRangeErr  error
	byID             map[string][]int
	byAlias          map[string][]string
	byAliasRows      map[string][]int
	byPackage        map[string][]int
	byPackageEco     map[bundlePkgEcoKey][]int
	byContains       map[string][]int
	byContainsEco    map[bundlePkgEcoKey][]int
	byAnchor         map[string][]int
	byAnchorEco      map[bundlePkgEcoKey][]int
	coveredEcoBases  map[string]struct{}
	coveredEcoAnyRel map[string]struct{}
	coveredEcoExact  map[string]struct{}
	source           *OfflineBundle
}

// ErrUnsupportedBundleRangeType is returned when an offline bundle contains an unsupported version range type.
var ErrUnsupportedBundleRangeType = errors.New("unsupported offline bundle range type")

func validOfflineRangeType(rt string) bool {
	rt = strings.TrimSpace(rt)
	return rt == "" || strings.EqualFold(rt, "ECOSYSTEM") || strings.EqualFold(rt, "SEMVER")
}

func validateBundleAdvisories(advisories []models.TriageAdvisory) error {
	for _, adv := range advisories {
		for _, aff := range adv.AffectedPackages {
			if !validOfflineRangeType(aff.RangeType) {
				return fmt.Errorf("offline bundle: %w %q for advisory %q", ErrUnsupportedBundleRangeType, aff.RangeType, adv.ID)
			}
		}
	}
	return nil
}

func (b *OfflineBundle) validate() error {
	if b == nil {
		return nil
	}
	if b.byPackage != nil && len(b.advisories) == len(b.Advisories) {
		return b.invalidRangeErr
	}
	return validateBundleAdvisories(b.Advisories)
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
	if err := validateBundleAdvisories(raw.Advisories); err != nil {
		return nil, fmt.Errorf("parse %w", err)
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
	b.invalidRangeErr = validateBundleAdvisories(b.advisories)
	b.byID = make(map[string][]int, len(b.advisories))
	b.byAlias = make(map[string][]string)
	b.byAliasRows = nil
	aliasPrimSeen := make(map[[2]string]struct{})
	b.byPackage = make(map[string][]int)
	b.byPackageEco = make(map[bundlePkgEcoKey][]int)
	b.byContains = make(map[string][]int)
	b.byContainsEco = make(map[bundlePkgEcoKey][]int)
	b.byAnchor = make(map[string][]int)
	b.byAnchorEco = make(map[bundlePkgEcoKey][]int)
	b.coveredEcoBases = make(map[string]struct{})
	b.coveredEcoAnyRel = make(map[string]struct{})
	b.coveredEcoExact = make(map[string]struct{})
	for i, advisory := range b.advisories {
		hasAdvID := strings.TrimSpace(advisory.ID) != ""
		for _, affected := range advisory.AffectedPackages {
			if hasAdvID && strings.TrimSpace(affected.Name) != "" && strings.TrimSpace(affected.Ecosystem) != "" {
				if base, rel := osvEcosystemParts(affected.Ecosystem); base != "" {
					if rel == "" {
						b.coveredEcoBases[base] = struct{}{}
					} else {
						b.coveredEcoAnyRel[base] = struct{}{}
						b.coveredEcoExact[base+":"+rel] = struct{}{}
					}
				}
			}
			name := normalizePackageName(affected.Name)
			ecoHead, _ := osvEcosystemParts(affected.Ecosystem)
			add := func(key string) {
				ids := b.byPackage[key]
				if len(ids) == 0 || ids[len(ids)-1] != i {
					b.byPackage[key] = append(ids, i)
				}
				ek := bundlePkgEcoKey{key: key, ecoHead: ecoHead}
				eids := b.byPackageEco[ek]
				if len(eids) == 0 || eids[len(eids)-1] != i {
					b.byPackageEco[ek] = append(eids, i)
				}
			}
			add(name)
			if aliases := packageAliases(name); len(aliases) > 0 {
				add(aliases[0])
			}

			for j := 0; j+4 <= len(name); j++ {
				gram := name[j : j+4]
				ids := b.byContains[gram]
				if len(ids) == 0 || ids[len(ids)-1] != i {
					b.byContains[gram] = append(ids, i)
				}
				ek := bundlePkgEcoKey{key: gram, ecoHead: ecoHead}
				eids := b.byContainsEco[ek]
				if len(eids) == 0 || eids[len(eids)-1] != i {
					b.byContainsEco[ek] = append(eids, i)
				}
			}
		}
		if id := normalizeBundleID(advisory.ID); id != "" {
			b.byID[id] = append(b.byID[id], i)
		}
	}
	for i, advisory := range b.advisories {
		for _, affected := range advisory.AffectedPackages {
			name := normalizePackageName(affected.Name)
			if len(name) < 4 {
				continue
			}
			ecoHead, _ := osvEcosystemParts(affected.Ecosystem)
			gram := b.rarestPackageGram(name)
			ids := b.byAnchor[gram]
			if len(ids) == 0 || ids[len(ids)-1] != i {
				b.byAnchor[gram] = append(ids, i)
			}
			ek := bundlePkgEcoKey{key: gram, ecoHead: ecoHead}
			eids := b.byAnchorEco[ek]
			if len(eids) == 0 || eids[len(eids)-1] != i {
				b.byAnchorEco[ek] = append(eids, i)
			}
		}
		primID := normalizeBundleID(advisory.ID)
		for _, alias := range advisory.Aliases {
			if id := normalizeBundleID(alias); id != "" {
				if id == primID {
					continue
				}
				if primID != "" {
					pair := [2]string{id, primID}
					if _, dup := aliasPrimSeen[pair]; !dup {
						aliasPrimSeen[pair] = struct{}{}
						b.byAlias[id] = append(b.byAlias[id], primID)
					}
				} else {
					if b.byAliasRows == nil {
						b.byAliasRows = make(map[string][]int)
					}
					rows := b.byAliasRows[id]
					if len(rows) == 0 || rows[len(rows)-1] != i {
						b.byAliasRows[id] = append(rows, i)
					}
				}
			}
		}
	}
}

func mergeBundleTriageAdvisories(src []models.TriageAdvisory, indices []int) models.TriageAdvisory {
	if len(indices) == 1 {
		return src[indices[0]]
	}
	merged := cloneTriageAdvisory(src[indices[0]])
	mergedDef := merged.Severity == ""
	aliasSet := make(map[string]struct{}, len(merged.Aliases))
	var aliases []string
	for _, a := range merged.Aliases {
		if t := strings.TrimSpace(a); t != "" {
			if _, dup := aliasSet[t]; !dup {
				aliasSet[t] = struct{}{}
				aliases = append(aliases, t)
			}
		}
	}
	fixSet := make(map[string]struct{}, len(merged.FixedVersions))
	var fixedVers []string
	for _, fv := range merged.FixedVersions {
		if t := strings.TrimSpace(fv); t != "" {
			if _, dup := fixSet[t]; !dup {
				fixSet[t] = struct{}{}
				fixedVers = append(fixedVers, t)
			}
		}
	}
	for _, idx := range indices[1:] {
		adv := src[idx]
		if merged.ID == "" || (adv.ID != "" && adv.ID < merged.ID) {
			merged.ID = adv.ID
		}
		if merged.Summary == "" || (adv.Summary != "" && adv.Summary < merged.Summary) {
			merged.Summary = adv.Summary
		}
		advDef := adv.Severity == ""
		if shouldUpgradeVulnerabilitySeverity(merged.Severity, mergedDef, adv.Severity, advDef) {
			merged.Severity = adv.Severity
			mergedDef = advDef
		} else if mergedDef == advDef && adv.Severity != "" &&
			models.SeverityRank(adv.Severity) == models.SeverityRank(merged.Severity) &&
			adv.Severity < merged.Severity {
			merged.Severity = adv.Severity
		}
		if adv.CVSSScore > merged.CVSSScore {
			merged.CVSSScore = adv.CVSSScore
			if adv.CVSSVector != "" {
				merged.CVSSVector = adv.CVSSVector
			}
			if adv.AttackVector != "" {
				merged.AttackVector = adv.AttackVector
			}
		} else if merged.CVSSVector == "" && adv.CVSSVector != "" {
			merged.CVSSVector = adv.CVSSVector
		}
		if merged.AttackVector == "" && adv.AttackVector != "" {
			merged.AttackVector = adv.AttackVector
		}
		if adv.KEV {
			merged.KEV = true
			if adv.KEVDateAdded != "" && (merged.KEVDateAdded == "" || adv.KEVDateAdded < merged.KEVDateAdded) {
				merged.KEVDateAdded = adv.KEVDateAdded
			}
		}
		if adv.EPSSScore > merged.EPSSScore {
			merged.EPSSScore = adv.EPSSScore
		}
		if adv.EPSSPercentile > merged.EPSSPercentile {
			merged.EPSSPercentile = adv.EPSSPercentile
		}
		merged.AuthGated = merged.AuthGated && adv.AuthGated
		for _, a := range adv.Aliases {
			if t := strings.TrimSpace(a); t != "" {
				if _, dup := aliasSet[t]; !dup {
					aliasSet[t] = struct{}{}
					aliases = append(aliases, t)
				}
			}
		}
		for _, fv := range adv.FixedVersions {
			if t := strings.TrimSpace(fv); t != "" {
				if _, dup := fixSet[t]; !dup {
					fixSet[t] = struct{}{}
					fixedVers = append(fixedVers, t)
				}
			}
		}
		for _, ap := range adv.AffectedPackages {
			apCopy := ap
			apCopy.Versions = append([]string(nil), ap.Versions...)
			merged.AffectedPackages = append(merged.AffectedPackages, apCopy)
		}
	}
	if len(aliases) > 1 {
		slices.Sort(aliases)
	}
	merged.Aliases = aliases
	if len(fixedVers) > 1 {
		slices.Sort(fixedVers)
	}
	merged.FixedVersions = fixedVers
	return merged
}

func (b *OfflineBundle) lookupAdvisory(id string) (models.TriageAdvisory, bool) {
	if b == nil {
		return models.TriageAdvisory{}, false
	}
	if b.byID != nil {
		if indices := b.byID[id]; len(indices) > 0 {
			return mergeBundleTriageAdvisories(b.advisories, indices), true
		}
		prims := b.byAlias[id]
		extraRows := b.byAliasRows[id]
		if len(prims) == 0 && len(extraRows) == 0 {
			return models.TriageAdvisory{}, false
		}
		if len(prims) == 1 && len(extraRows) == 0 {
			return mergeBundleTriageAdvisories(b.advisories, b.byID[prims[0]]), true
		}
		if len(prims) == 0 {
			return mergeBundleTriageAdvisories(b.advisories, extraRows), true
		}
		total := len(extraRows)
		for _, p := range prims {
			total += len(b.byID[p])
		}
		indices := make([]int, 0, total)
		for _, p := range prims {
			indices = append(indices, b.byID[p]...)
		}
		indices = append(indices, extraRows...)
		slices.Sort(indices)
		return mergeBundleTriageAdvisories(b.advisories, indices), true
	}
	var primary, byAlias []int
	for i, advisory := range b.Advisories {
		if normalizeBundleID(advisory.ID) == id {
			primary = append(primary, i)
			continue
		}
		for _, alias := range advisory.Aliases {
			if normalizeBundleID(alias) == id {
				byAlias = append(byAlias, i)
				break
			}
		}
	}
	if len(primary) > 0 {
		return mergeBundleTriageAdvisories(b.Advisories, primary), true
	}
	if len(byAlias) > 0 {
		expanded := make([]int, 0, len(byAlias))
		seen := make(map[int]struct{}, len(byAlias))
		matchedPrims := make(map[string]struct{}, len(byAlias))
		for _, i := range byAlias {
			if pid := normalizeBundleID(b.Advisories[i].ID); pid != "" {
				matchedPrims[pid] = struct{}{}
			}
			if _, dup := seen[i]; !dup {
				seen[i] = struct{}{}
				expanded = append(expanded, i)
			}
		}
		if len(matchedPrims) > 0 {
			for i, advisory := range b.Advisories {
				if _, ok := matchedPrims[normalizeBundleID(advisory.ID)]; ok {
					if _, dup := seen[i]; !dup {
						seen[i] = struct{}{}
						expanded = append(expanded, i)
					}
				}
			}
		}
		slices.Sort(expanded)
		return mergeBundleTriageAdvisories(b.Advisories, expanded), true
	}
	return models.TriageAdvisory{}, false
}

func (b *OfflineBundle) rarestPackageGram(name string) string {
	rarest := name[:4]
	rarestLen := len(b.byContains[rarest])
	for j := 1; j+4 <= len(name); j++ {
		gram := name[j : j+4]
		if n := len(b.byContains[gram]); n < rarestLen {
			rarest = gram
			rarestLen = n
		}
	}
	return rarest
}

func (b *OfflineBundle) appendCandidatesForEcosystem(ids []int, name, ecosystem string) []int {
	name = normalizePackageName(name)
	ecoHead, _ := osvEcosystemParts(ecosystem)
	appendFrom := func(all map[string][]int, byEco map[bundlePkgEcoKey][]int, key string) {
		if ecoHead == "" || byEco == nil {
			ids = append(ids, all[key]...)
			return
		}
		ids = append(ids, byEco[bundlePkgEcoKey{key: key, ecoHead: ecoHead}]...)
		ids = append(ids, byEco[bundlePkgEcoKey{key: key, ecoHead: ""}]...)
	}
	appendFrom(b.byPackage, b.byPackageEco, name)
	if aliases := packageAliasGroupNormalized(name); len(aliases) > 0 && aliases[0] != name {
		appendFrom(b.byPackage, b.byPackageEco, aliases[0])
	}
	if len(name) >= 4 {
		appendFrom(b.byContains, b.byContainsEco, b.rarestPackageGram(name))
		for j := 0; j+4 <= len(name); j++ {
			appendFrom(b.byAnchor, b.byAnchorEco, name[j:j+4])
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
	if b == nil {
		return out, nil
	}
	if err := b.validate(); err != nil {
		return out, err
	}
	if len(pkgs) == 0 {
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
		eco string
		pkg models.PackageInfo
		mk  offlineBundleMatchKey
	}
	seen := make(map[offlineBundleMatchKey]struct{}, len(pkgs))
	matches := make([]pkgMatch, 0, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" || isLinuxMetaSource(pkg.Source) {
			continue
		}
		eco := osvEcosystem(pkg)
		mk := offlineBundleMatchKey{
			bundle:     origBundle,
			bundleGen:  bundleGen,
			ecosystem:  strings.ToLower(eco),
			name:       pkg.Name,
			version:    pkg.Version,
			thirdParty: models.IsThirdPartyDebPackage(pkg),
		}
		if _, ok := seen[mk]; ok {
			continue
		}
		seen[mk] = struct{}{}
		matches = append(matches, pkgMatch{
			key: pkgKey(pkg),
			eco: eco,
			pkg: pkg,
			mk:  mk,
		})
	}

	var candidateBuf []int
	acc := newVulnMapAccumulator(out)
	if cache == nil {
		for _, match := range matches {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					acc.flush()
					return out, err
				}
			}
			var vulns []Vulnerability
			vulns, candidateBuf = b.matchPackage(match.pkg, candidateBuf)
			if len(vulns) > 0 {
				acc.add(match.key, match.eco, vulns)
			}
		}
		acc.flush()
		return out, nil
	}

	resultsByIdx := make([][]Vulnerability, len(matches))
	hasResult := make([]bool, len(matches))
	inconclusiveIdx := make([]bool, len(matches))
	var missIdx []int
	cache.mu.Lock()
	for i, match := range matches {
		if vulns, ok := cache.entries.get(match.mk, time.Time{}); ok {
			resultsByIdx[i] = cloneVulnerabilities(vulns)
			hasResult[i] = true
		} else {
			missIdx = append(missIdx, i)
		}
	}
	cache.mu.Unlock()
	computedCount := 0
	var cancelErr error
	for n, idx := range missIdx {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				cancelErr = err
				break
			}
		}
		resultsByIdx[idx], inconclusiveIdx[idx], candidateBuf = b.matchPackageChecked(matches[idx].pkg, candidateBuf)
		hasResult[idx] = true
		computedCount = n + 1
	}
	if computedCount > 0 {
		cache.mu.Lock()
		for n := 0; n < computedCount; n++ {
			idx := missIdx[n]
			if !inconclusiveIdx[idx] {
				cache.putLocked(matches[idx].mk, resultsByIdx[idx])
			}
		}
		cache.mu.Unlock()
	}
	// Merge in deterministic input order so cold, partially warm, and fully warm results are identical.
	for i, match := range matches {
		if hasResult[i] && len(resultsByIdx[i]) > 0 {
			acc.add(match.key, match.eco, resultsByIdx[i])
		}
	}
	acc.flush()
	if cancelErr != nil {
		return out, cancelErr
	}
	return out, nil
}

func (b *OfflineBundle) matchPackage(pkg models.PackageInfo, candidateBuf []int) ([]Vulnerability, []int) {
	vulns, _, buf := b.matchPackageChecked(pkg, candidateBuf)
	return vulns, buf
}

func (b *OfflineBundle) matchPackageChecked(pkg models.PackageInfo, candidateBuf []int) ([]Vulnerability, bool, []int) {
	ecosystem := osvEcosystem(pkg)
	candidates := b.appendCandidatesForEcosystem(candidateBuf[:0], pkg.Name, ecosystem)
	candidateBuf = candidates
	type bundleCand struct {
		advisory    models.TriageAdvisory
		exactRanges []versionRange
		aliasRanges []versionRange
	}
	var order []string
	grouped := make(map[string][]bundleCand)
	for _, i := range candidates {
		advisory := b.advisories[i]
		exactRanges, aliasRanges := bundleAdvisoryVersionRanges(advisory, pkg)
		if len(exactRanges) == 0 && len(aliasRanges) == 0 {
			continue
		}
		canonID := strings.ToUpper(strings.TrimSpace(advisory.ID))
		if canonID == "" {
			continue
		}
		if _, exists := grouped[canonID]; !exists {
			order = append(order, canonID)
		}
		grouped[canonID] = append(grouped[canonID], bundleCand{advisory: advisory, exactRanges: exactRanges, aliasRanges: aliasRanges})
	}
	if len(order) == 0 {
		return nil, false, candidateBuf
	}
	out := make([]Vulnerability, 0, len(order))
	inconclusive := false
	pkgVer := strings.TrimSpace(pkg.Version)
	for _, canonID := range order {
		items := grouped[canonID]
		// Apply exact-package-name precedence across the entire canonical advisory group.
		anyExact := false
		for _, it := range items {
			if len(it.exactRanges) > 0 {
				anyExact = true
				break
			}
		}
		rangesFor := func(it bundleCand) []versionRange {
			if anyExact {
				return it.exactRanges
			}
			return it.aliasRanges
		}
		allGroupAliases := func() []string {
			var list []string
			if b.byID != nil {
				for _, idx := range b.byID[canonID] {
					list = append(list, b.advisories[idx].Aliases...)
				}
			} else {
				for _, it := range items {
					list = append(list, it.advisory.Aliases...)
				}
			}
			return unionSortedAliases(list)
		}
		if len(items) == 1 {
			ranges := rangesFor(items[0])
			status, fixed, _, inc := evaluateVersionRangesChecked(ecosystem, ranges, pkgVer)
			if inc {
				inconclusive = true
			}
			if status == versionUnknown {
				inconclusive = true
				continue
			}
			if status != versionAffected {
				continue
			}
			if inc {
				fixed = ""
			}
			v := bundleVulnerabilityFromAdvisory(items[0].advisory, fixed)
			if inc {
				v.FixUnknown = true
			}
			v.Aliases = allGroupAliases()
			v.affectedRanges = cloneVersionRanges(ranges)
			v.matchedVersion = pkgVer
			v.aliasMatched = !anyExact
			out = append(out, v)
			continue
		}
		totalRanges := 0
		for _, it := range items {
			totalRanges += len(rangesFor(it))
		}
		if totalRanges == 0 {
			continue
		}
		combinedRanges := make([]versionRange, 0, totalRanges)
		for _, it := range items {
			combinedRanges = append(combinedRanges, rangesFor(it)...)
		}
		status, fixed, _, combInc := evaluateVersionRangesChecked(ecosystem, combinedRanges, pkgVer)
		if combInc {
			inconclusive = true
		}
		if status == versionUnknown {
			inconclusive = true
			continue
		}
		if status != versionAffected {
			continue
		}
		if combInc {
			fixed = ""
		}
		var merged Vulnerability
		haveMerged := false
		itemInc := combInc
		for _, it := range items {
			r := rangesFor(it)
			if len(r) == 0 {
				continue
			}
			st, _, _, inc := evaluateVersionRangesChecked(ecosystem, r, pkgVer)
			if inc {
				inconclusive = true
				itemInc = true
			}
			if st == versionUnknown {
				inconclusive = true
				itemInc = true
				continue
			}
			if st != versionAffected {
				continue
			}
			vuln := bundleVulnerabilityFromAdvisory(it.advisory, fixed)
			if !haveMerged {
				merged = vuln
				haveMerged = true
				continue
			}
			if merged.ID == "" || (vuln.ID != "" && vuln.ID < merged.ID) {
				merged.ID = vuln.ID
			}
			if merged.Summary == "" || (vuln.Summary != "" && vuln.Summary < merged.Summary) {
				merged.Summary = vuln.Summary
			}
			if shouldUpgradeVulnerabilitySeverity(merged.Severity, merged.severityDefaulted, vuln.Severity, vuln.severityDefaulted) {
				merged.Severity = vuln.Severity
				merged.severityDefaulted = vuln.severityDefaulted
			} else if merged.severityDefaulted == vuln.severityDefaulted &&
				vuln.Severity != "" &&
				models.SeverityRank(vuln.Severity) == models.SeverityRank(merged.Severity) &&
				vuln.Severity < merged.Severity {
				merged.Severity = vuln.Severity
			}
		}
		if !haveMerged {
			continue
		}
		if itemInc {
			merged.Fixed = ""
			merged.FixUnknown = true
		}
		merged.Aliases = allGroupAliases()
		merged.affectedRanges = cloneVersionRanges(combinedRanges)
		merged.matchedVersion = pkgVer
		merged.aliasMatched = !anyExact
		out = append(out, merged)
	}
	return out, inconclusive, candidateBuf
}

func (b *OfflineBundle) QueryBatchReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, []OSVPackageAdvisoryOutcome, bool, error) {
	return b.queryBatchReportWithCache(ctx, pkgs, nil, 0)
}

// CanEvaluateQueries reports whether this offline bundle is non-nil and usable for evaluation.
func (b *OfflineBundle) CanEvaluateQueries() bool {
	return b != nil
}

// Indexed returns an immutable indexed copy of b when unindexed advisories exist, or b itself if already indexed or nil.
func (b *OfflineBundle) Indexed() *OfflineBundle {
	if b == nil {
		return nil
	}
	if b.byPackage != nil && len(b.advisories) == len(b.Advisories) {
		return b
	}
	copyBundle := *b
	copyBundle.index()
	copyBundle.source = b
	return &copyBundle
}

// QueryBatchOSVReport adapts OfflineBundle to analyzer.OSVBatchReport so wrapped callers retain per-package outcomes and bundle metadata.
func (b *OfflineBundle) QueryBatchOSVReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, OSVBatchReport, error) {
	if b == nil {
		return map[string][]Vulnerability{}, OSVBatchReport{}, nil
	}
	indexed := b.Indexed()
	if err := indexed.validate(); err != nil {
		return map[string][]Vulnerability{}, OSVBatchReport{
			BundleEvaluated: true,
			BundleErr:       err,
		}, err
	}
	filtered := make([]models.PackageInfo, 0, len(pkgs))
	filteredCount := 0
	for _, pkg := range pkgs {
		if isLinuxMetaSource(pkg.Source) {
			filteredCount++
			continue
		}
		filtered = append(filtered, pkg)
	}
	out, outcomes, collision, incompleteKeys, err := indexed.queryBatchReportWithCacheStatus(ctx, filtered, offlineBundleMatchCacheFromContext(ctx), 0)
	report := OSVBatchReport{
		BundleEvaluated:          true,
		BundleErr:                err,
		FilteredPackageCount:     filteredCount,
		PackageKeyCollision:      collision,
		PerPackage:               outcomes,
		IncompleteKeys:           incompleteKeys,
		ComparatorIncompleteKeys: incompleteKeys,
	}
	if err == nil {
		report.bundle = indexed
	}
	return out, report, err
}

func (b *OfflineBundle) queryBatchReportWithCache(ctx context.Context, pkgs []models.PackageInfo, cache *OfflineBundleMatchCache, bundleGen uint64) (map[string][]Vulnerability, []OSVPackageAdvisoryOutcome, bool, error) {
	out, outcomes, collision, _, err := b.queryBatchReportWithCacheStatus(ctx, pkgs, cache, bundleGen)
	return out, outcomes, collision, err
}

func (b *OfflineBundle) queryBatchReportWithCacheStatus(ctx context.Context, pkgs []models.PackageInfo, cache *OfflineBundleMatchCache, bundleGen uint64) (map[string][]Vulnerability, []OSVPackageAdvisoryOutcome, bool, map[string]bool, error) {
	out := make(map[string][]Vulnerability)
	if b == nil {
		return out, nil, false, nil, nil
	}
	if err := b.validate(); err != nil {
		return out, nil, false, nil, err
	}
	if len(pkgs) == 0 {
		return out, nil, false, nil, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return out, nil, false, nil, err
		}
	}
	filtered := make([]models.PackageInfo, 0, len(pkgs))
	for _, pkg := range pkgs {
		if isLinuxMetaSource(pkg.Source) {
			continue
		}
		filtered = append(filtered, pkg)
	}
	pkgs = filtered
	if len(pkgs) == 0 {
		return out, nil, false, nil, nil
	}
	collision := detectPackageKeyCollision(pkgs)
	origBundle := b
	if b.byPackage == nil && len(b.Advisories) > 0 {
		copyBundle := *b
		copyBundle.index()
		copyBundle.source = origBundle
		b = &copyBundle
	}

	type bundleTupleKey struct {
		eco     string
		name    string
		version string
		arch    string
	}
	type tupleMatch struct {
		firstMK  int
		extraMKs []int
		outcome  OSVPackageAdvisoryOutcome
	}
	seenTuple := make(map[bundleTupleKey]int, len(pkgs))
	seenMK := make(map[offlineBundleMatchKey]int, len(pkgs))
	uniqueMKs := make([]offlineBundleMatchKey, 0, len(pkgs))
	uniquePkgs := make([]models.PackageInfo, 0, len(pkgs))
	uniqueEcos := make([]string, 0, len(pkgs))
	matches := make([]tupleMatch, 0, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		ecosystem := osvEcosystem(pkg)
		ecoLower := lowerEcoFast(strings.TrimSpace(ecosystem))
		arch := lowerEcoFast(strings.TrimSpace(pkg.Arch))
		tupleKey := bundleTupleKey{
			eco:     ecoLower,
			name:    pkg.Name,
			version: pkg.Version,
			arch:    purl.CanonicalArch(arch),
		}
		thirdParty := models.IsThirdPartyDebPackage(pkg)
		mk := offlineBundleMatchKey{
			bundle:     origBundle,
			bundleGen:  bundleGen,
			ecosystem:  ecoLower,
			name:       pkg.Name,
			version:    pkg.Version,
			thirdParty: thirdParty,
		}
		mkIdx, exists := seenMK[mk]
		if !exists {
			mkIdx = len(uniqueMKs)
			seenMK[mk] = mkIdx
			uniqueMKs = append(uniqueMKs, mk)
			uniquePkgs = append(uniquePkgs, pkg)
			uniqueEcos = append(uniqueEcos, ecosystem)
		}
		if prevIdx, ok := seenTuple[tupleKey]; ok {
			if matches[prevIdx].firstMK != mkIdx && !slices.Contains(matches[prevIdx].extraMKs, mkIdx) {
				matches[prevIdx].extraMKs = append(matches[prevIdx].extraMKs, mkIdx)
			}
			continue
		}
		seenTuple[tupleKey] = len(matches)
		matches = append(matches, tupleMatch{
			firstMK: mkIdx,
			outcome: OSVPackageAdvisoryOutcome{
				Name:      pkg.Name,
				Version:   pkg.Version,
				Arch:      arch,
				Ecosystem: ecosystem,
			},
		})
	}

	vulnsByMK := make([][]Vulnerability, len(uniqueMKs))
	matchedMK := make([]bool, len(uniqueMKs))
	inconclusiveMK := make([]bool, len(uniqueMKs))
	var incompleteKeys map[string]bool
	markInconclusive := func(pkg models.PackageInfo) {
		if incompleteKeys == nil {
			incompleteKeys = make(map[string]bool)
		}
		incompleteKeys[OSVPackageCacheKey(pkg)] = true
	}
	populateOut := func() {
		acc := newVulnMapAccumulator(out)
		for i := range uniqueMKs {
			if matchedMK[i] && len(vulnsByMK[i]) > 0 {
				acc.add(pkgKey(uniquePkgs[i]), uniqueEcos[i], vulnsByMK[i])
			}
		}
		acc.flush()
	}
	buildOutcomes := func() []OSVPackageAdvisoryOutcome {
		outcomes := make([]OSVPackageAdvisoryOutcome, 0, len(matches))
		for _, match := range matches {
			if !matchedMK[match.firstMK] {
				continue
			}
			allMatched := true
			for _, idx := range match.extraMKs {
				if !matchedMK[idx] {
					allMatched = false
					break
				}
			}
			if !allMatched {
				continue
			}
			outcome := match.outcome
			if len(match.extraMKs) == 0 {
				outcome.Vulns = cloneVulnerabilities(vulnsByMK[match.firstMK])
			} else {
				b := newVulnSliceBuilder(len(vulnsByMK[match.firstMK]))
				b.addAll(match.outcome.Ecosystem, vulnsByMK[match.firstMK])
				for _, idx := range match.extraMKs {
					b.addAll(match.outcome.Ecosystem, vulnsByMK[idx])
				}
				outcome.Vulns = cloneVulnerabilities(b.finish())
			}
			outcomes = append(outcomes, outcome)
		}
		return outcomes
	}

	var candidateBuf []int
	if cache == nil {
		for i, pkg := range uniquePkgs {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					populateOut()
					return out, buildOutcomes(), collision, incompleteKeys, err
				}
			}
			vulnsByMK[i], inconclusiveMK[i], candidateBuf = b.matchPackageChecked(pkg, candidateBuf)
			matchedMK[i] = true
			if inconclusiveMK[i] {
				markInconclusive(pkg)
			}
		}
	} else {
		var missIdx []int
		cache.mu.Lock()
		for i, mk := range uniqueMKs {
			if vulns, ok := cache.entries.get(mk, time.Time{}); ok {
				vulnsByMK[i] = vulns
				matchedMK[i] = true
			} else {
				missIdx = append(missIdx, i)
			}
		}
		cache.mu.Unlock()
		completedMisses := 0
		var cancelErr error
		for _, idx := range missIdx {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					cancelErr = err
					break
				}
			}
			vulnsByMK[idx], inconclusiveMK[idx], candidateBuf = b.matchPackageChecked(uniquePkgs[idx], candidateBuf)
			matchedMK[idx] = true
			if inconclusiveMK[idx] {
				markInconclusive(uniquePkgs[idx])
			}
			completedMisses++
		}
		if completedMisses > 0 {
			cache.mu.Lock()
			for _, idx := range missIdx[:completedMisses] {
				if !inconclusiveMK[idx] {
					cache.putLocked(uniqueMKs[idx], vulnsByMK[idx])
				}
			}
			cache.mu.Unlock()
		}
		if cancelErr != nil {
			populateOut()
			return out, buildOutcomes(), collision, incompleteKeys, cancelErr
		}
	}

	populateOut()
	return out, buildOutcomes(), collision, incompleteKeys, nil
}

// HasAdvisoryID reports whether b contains any advisory matching advID by ID or alias.
func (b *OfflineBundle) HasAdvisoryID(advID string) bool {
	if b == nil {
		return false
	}
	id := normalizeBundleID(advID)
	if id == "" {
		return false
	}
	if b.byID != nil {
		return len(b.byID[id]) > 0 || len(b.byAlias[id]) > 0 || len(b.byAliasRows[id]) > 0
	}
	for _, adv := range b.Advisories {
		if normalizeBundleID(adv.ID) == id {
			return true
		}
		for _, alias := range adv.Aliases {
			if normalizeBundleID(alias) == id {
				return true
			}
		}
	}
	return false
}

// AdvisoryAppliesToPackage reports whether b contains an advisory matching advID (by ID or alias)
// with at least one AffectedPackages entry applicable to pkg's name/alias and ecosystem/third-party status.
func (b *OfflineBundle) AdvisoryAppliesToPackage(advID string, pkg models.PackageInfo) bool {
	if b == nil || strings.TrimSpace(pkg.Name) == "" {
		return false
	}
	id := normalizeBundleID(advID)
	if id == "" {
		return false
	}
	if b.byID != nil {
		if indices := b.byID[id]; len(indices) > 0 {
			for _, idx := range indices {
				er, ar := bundleAdvisoryVersionRanges(b.advisories[idx], pkg)
				if len(er) > 0 || len(ar) > 0 {
					return true
				}
			}
		}
		for _, primID := range b.byAlias[id] {
			for _, idx := range b.byID[primID] {
				er, ar := bundleAdvisoryVersionRanges(b.advisories[idx], pkg)
				if len(er) > 0 || len(ar) > 0 {
					return true
				}
			}
		}
		for _, idx := range b.byAliasRows[id] {
			er, ar := bundleAdvisoryVersionRanges(b.advisories[idx], pkg)
			if len(er) > 0 || len(ar) > 0 {
				return true
			}
		}
		return false
	}
	for _, adv := range b.Advisories {
		matchedID := normalizeBundleID(adv.ID) == id
		if !matchedID {
			for _, alias := range adv.Aliases {
				if normalizeBundleID(alias) == id {
					matchedID = true
					break
				}
			}
		}
		if !matchedID {
			continue
		}
		er, ar := bundleAdvisoryVersionRanges(adv, pkg)
		if len(er) > 0 || len(ar) > 0 {
			return true
		}
	}
	return false
}

// AdvisorySatisfiedByReplacements reports whether every replacement version in reps satisfies b's current bounds for advID on origPkg.
func (b *OfflineBundle) AdvisorySatisfiedByReplacements(advID string, origPkg models.PackageInfo, reps []models.PackageInfo) bool {
	if b == nil || len(reps) == 0 || strings.TrimSpace(origPkg.Name) == "" {
		return false
	}
	id := normalizeBundleID(advID)
	if id == "" {
		return false
	}
	var exactRanges, aliasRanges []versionRange
	collect := func(adv models.TriageAdvisory) {
		er, ar := bundleAdvisoryVersionRanges(adv, origPkg)
		exactRanges = append(exactRanges, er...)
		aliasRanges = append(aliasRanges, ar...)
	}
	if b.byID != nil {
		seenIdx := make(map[int]struct{}, 2)
		visit := func(idx int) {
			if _, dup := seenIdx[idx]; dup {
				return
			}
			seenIdx[idx] = struct{}{}
			collect(b.advisories[idx])
		}
		for _, idx := range b.byID[id] {
			visit(idx)
		}
		for _, primID := range b.byAlias[id] {
			for _, idx := range b.byID[primID] {
				visit(idx)
			}
		}
		for _, idx := range b.byAliasRows[id] {
			visit(idx)
		}
	} else {
		for _, adv := range b.Advisories {
			matchedID := normalizeBundleID(adv.ID) == id
			if !matchedID {
				for _, alias := range adv.Aliases {
					if normalizeBundleID(alias) == id {
						matchedID = true
						break
					}
				}
			}
			if matchedID {
				collect(adv)
			}
		}
	}
	ranges := exactRanges
	if len(ranges) == 0 {
		ranges = aliasRanges
	}
	if len(ranges) == 0 {
		return false
	}
	ecosystem := osvEcosystem(origPkg)
	for _, rep := range reps {
		repVer := strings.TrimSpace(rep.Version)
		if repVer == "" {
			return false
		}
		status, _, _, inc := evaluateVersionRangesChecked(ecosystem, ranges, repVer)
		if inc || status == versionAffected || status == versionUnknown {
			return false
		}
		if hasAffectedVersionAtOrAbove(ecosystem, ecosystem, ranges, repVer) {
			return false
		}
	}
	return true
}

// CoversPackageEcosystem reports whether b contains at least one usable advisory applicable to pkg's ecosystem or third-party status.
func (b *OfflineBundle) CoversPackageEcosystem(pkg models.PackageInfo) bool {
	if b == nil || strings.TrimSpace(pkg.Name) == "" {
		return false
	}
	if models.IsThirdPartyDebPackage(pkg) {
		return b.CoversThirdPartyPackage(pkg)
	}
	pkgEcoNorm := strings.ToLower(normalizeEcosystem(osvEcosystem(pkg)))
	pkgCaseSens := isCaseSensitivePackageEcosystem(pkgEcoNorm, pkg.Manager)
	pkgTrim := strings.TrimSpace(pkg.Name)
	wildcardNameMatches := func(affName string) bool {
		affTrim := strings.TrimSpace(affName)
		if affTrim == "" || pkgTrim == "" {
			return false
		}
		if pkgCaseSens {
			if pkgTrim == affTrim {
				return true
			}
			if strings.EqualFold(pkgTrim, affTrim) {
				return false
			}
		}
		return packageMatches(pkg.Name, affName)
	}
	pkgBase, pkgRel := osvEcosystemParts(pkgEcoNorm)
	if b.byID != nil {
		_, base := b.coveredEcoBases[pkgBase]
		_, scoped := b.coveredEcoAnyRel[pkgBase]
		_, exact := b.coveredEcoExact[pkgBase+":"+pkgRel]
		if exact || (scoped && pkgRel == "") || (base && !scoped) {
			return true
		}
		if b.byPackage != nil {
			candidates := b.appendCandidatesForEcosystem(nil, pkg.Name, "")
			for _, idx := range candidates {
				adv := b.advisories[idx]
				if strings.TrimSpace(adv.ID) == "" {
					continue
				}
				for _, aff := range adv.AffectedPackages {
					if strings.TrimSpace(aff.Ecosystem) != "" || strings.TrimSpace(aff.Name) == "" {
						continue
					}
					if wildcardNameMatches(aff.Name) {
						return true
					}
				}
			}
		}
		return false
	}
	src := b.Advisories
	if len(b.advisories) > 0 {
		src = b.advisories
	}
	var base, scoped bool
	for _, adv := range src {
		if strings.TrimSpace(adv.ID) == "" {
			continue
		}
		for _, aff := range adv.AffectedPackages {
			if strings.TrimSpace(aff.Name) == "" {
				continue
			}
			if strings.TrimSpace(aff.Ecosystem) == "" {
				if wildcardNameMatches(aff.Name) {
					return true
				}
				continue
			}
			affBase, affRel := osvEcosystemParts(aff.Ecosystem)
			if affBase != pkgBase {
				continue
			}
			if affRel == "" {
				base = true
			} else if pkgRel == "" || pkgRel == affRel {
				return true
			} else {
				scoped = true
			}
		}
	}
	return base && !scoped
}

// CoversThirdPartyPackage reports whether b contains any unscoped advisory entry applicable to a third-party deb package.
func (b *OfflineBundle) CoversThirdPartyPackage(pkg models.PackageInfo) bool {
	if b == nil || !models.IsThirdPartyDebPackage(pkg) || strings.TrimSpace(pkg.Name) == "" {
		return false
	}
	if b.byPackage != nil {
		candidates := b.appendCandidatesForEcosystem(nil, pkg.Name, "")
		for _, idx := range candidates {
			exactRanges, aliasRanges := bundleAdvisoryVersionRanges(b.advisories[idx], pkg)
			if len(exactRanges) > 0 || len(aliasRanges) > 0 {
				return true
			}
		}
		return false
	}
	for _, adv := range b.Advisories {
		exactRanges, aliasRanges := bundleAdvisoryVersionRanges(adv, pkg)
		if len(exactRanges) > 0 || len(aliasRanges) > 0 {
			return true
		}
	}
	return false
}

func bundleAdvisoryVersionRanges(advisory models.TriageAdvisory, pkg models.PackageInfo) ([]versionRange, []versionRange) {
	if strings.TrimSpace(advisory.ID) == "" {
		return nil, nil
	}
	thirdParty := models.IsThirdPartyDebPackage(pkg)
	pkgEco := osvEcosystem(pkg)
	pkgEcoNorm := strings.ToLower(normalizeEcosystem(pkgEco))
	pkgTrim := strings.TrimSpace(pkg.Name)
	pkgName := normalizePackageName(pkg.Name)
	pkgCaseSens := isCaseSensitivePackageEcosystem(pkgEcoNorm, pkg.Manager)
	var exactRanges, aliasRanges []versionRange
	for _, affected := range advisory.AffectedPackages {
		caseSens := pkgCaseSens || isCaseSensitivePackageEcosystem(affected.Ecosystem, "")
		affTrim := strings.TrimSpace(affected.Name)
		var exact bool
		if caseSens {
			exact = pkgTrim != "" && pkgTrim == affTrim
		} else {
			exact = pkgName != "" && pkgName == normalizePackageName(affected.Name)
		}
		if !exact {
			if len(exactRanges) > 0 {
				continue
			}
			if caseSens && strings.EqualFold(affTrim, pkgTrim) && affTrim != pkgTrim {
				continue
			}
			if !packageMatches(pkg.Name, affected.Name) {
				continue
			}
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
			limit:        affected.Limit,
			versions:     affected.Versions,
			ecosystem:    affected.Ecosystem,
			rangeType:    affected.RangeType,
		}
		if exact {
			exactRanges = append(exactRanges, r)
		} else {
			aliasRanges = append(aliasRanges, r)
		}
	}
	if len(exactRanges) > 0 {
		return exactRanges, nil
	}
	return nil, aliasRanges
}

func (b *OfflineBundle) extraMetaForAdvisoryOrAliases(primaryID string, ids []string, pkg models.PackageInfo, aliasMatched bool) unmatchedAdvisoryMeta {
	if b == nil || len(ids) == 0 {
		return unmatchedAdvisoryMeta{}
	}
	primaryCanonID := normalizeBundleID(primaryID)
	seenIdx := make(map[int]struct{}, len(ids)*2)
	var src []models.TriageAdvisory
	var indices []int
	addIdx := func(idx int) {
		if _, dup := seenIdx[idx]; dup {
			return
		}
		seenIdx[idx] = struct{}{}
		indices = append(indices, idx)
	}
	if b.byID != nil {
		src = b.advisories
		for _, rawID := range ids {
			cid := normalizeBundleID(rawID)
			if cid == "" {
				continue
			}
			for _, idx := range b.byID[cid] {
				addIdx(idx)
			}
			for _, primID := range b.byAlias[cid] {
				for _, idx := range b.byID[primID] {
					addIdx(idx)
				}
			}
			for _, idx := range b.byAliasRows[cid] {
				addIdx(idx)
			}
		}
	} else {
		want := make(map[string]struct{}, len(ids))
		for _, rawID := range ids {
			if cid := normalizeBundleID(rawID); cid != "" {
				want[cid] = struct{}{}
			}
		}
		if len(want) == 0 {
			return unmatchedAdvisoryMeta{}
		}
		src = b.Advisories
		for i, adv := range src {
			if _, ok := want[normalizeBundleID(adv.ID)]; ok {
				addIdx(i)
				continue
			}
			for _, alias := range adv.Aliases {
				if _, ok := want[normalizeBundleID(alias)]; ok {
					addIdx(i)
					break
				}
			}
		}
	}
	if len(indices) == 0 {
		return unmatchedAdvisoryMeta{}
	}
	var exactRanges, aliasRanges []versionRange
	var allAliases []string
	for _, idx := range indices {
		adv := src[idx]
		if primaryCanonID != "" && normalizeBundleID(adv.ID) == primaryCanonID {
			allAliases = append(allAliases, adv.Aliases...)
		}
		er, ar := bundleAdvisoryVersionRanges(adv, pkg)
		if len(er) > 0 {
			exactRanges = append(exactRanges, er...)
		} else if len(ar) > 0 && len(exactRanges) == 0 {
			aliasRanges = append(aliasRanges, ar...)
		}
	}
	mergedAliases := unionSortedAliases(allAliases)
	if len(exactRanges) > 0 {
		return unmatchedAdvisoryMeta{
			ranges:     exactRanges,
			aliases:    mergedAliases,
			exactMatch: true,
		}
	}
	if len(aliasRanges) > 0 && aliasMatched {
		return unmatchedAdvisoryMeta{
			ranges:  aliasRanges,
			aliases: mergedAliases,
		}
	}
	if len(mergedAliases) > 0 {
		return unmatchedAdvisoryMeta{aliases: mergedAliases}
	}
	return unmatchedAdvisoryMeta{}
}

func (b *OfflineBundle) extraMetaForAdvisory(id string, pkg models.PackageInfo, aliasMatched bool) unmatchedAdvisoryMeta {
	if b == nil {
		return unmatchedAdvisoryMeta{}
	}
	canonID := normalizeBundleID(id)
	if canonID == "" {
		return unmatchedAdvisoryMeta{}
	}
	var src []models.TriageAdvisory
	var indices []int
	if b.byID != nil {
		indices = b.byID[canonID]
		src = b.advisories
	} else {
		src = b.Advisories
		for i, adv := range src {
			if normalizeBundleID(adv.ID) == canonID {
				indices = append(indices, i)
			}
		}
	}
	if len(indices) == 0 {
		return unmatchedAdvisoryMeta{}
	}
	var exactRanges, aliasRanges []versionRange
	var allAliases []string
	for _, idx := range indices {
		adv := src[idx]
		allAliases = append(allAliases, adv.Aliases...)
		er, ar := bundleAdvisoryVersionRanges(adv, pkg)
		if len(er) > 0 {
			exactRanges = append(exactRanges, er...)
		} else if len(ar) > 0 && len(exactRanges) == 0 {
			aliasRanges = append(aliasRanges, ar...)
		}
	}
	mergedAliases := unionSortedAliases(allAliases)
	if len(exactRanges) > 0 {
		return unmatchedAdvisoryMeta{
			ranges:     exactRanges,
			aliases:    mergedAliases,
			exactMatch: true,
		}
	}
	if len(aliasRanges) > 0 && aliasMatched {
		return unmatchedAdvisoryMeta{
			ranges:  aliasRanges,
			aliases: mergedAliases,
		}
	}
	// Preserve canonical advisory aliases without letting alias-package ranges override an exact package match.
	return unmatchedAdvisoryMeta{
		aliases: mergedAliases,
	}
}

func bundleVulnerabilityFromAdvisory(advisory models.TriageAdvisory, fixed string) Vulnerability {
	severity := advisory.Severity
	defaulted := false
	if severity == "" {
		severity = models.SeverityMedium
		defaulted = true
	}
	return Vulnerability{
		ID:                advisory.ID,
		Summary:           advisory.Summary,
		Severity:          severity,
		severityDefaulted: defaulted,
		Aliases:           append([]string(nil), advisory.Aliases...),
		Fixed:             fixed,
	}
}

func matchBundleAdvisory(advisory models.TriageAdvisory, pkg models.PackageInfo) (Vulnerability, bool) {
	exactRanges, aliasRanges := bundleAdvisoryVersionRanges(advisory, pkg)
	ranges := exactRanges
	if len(ranges) == 0 {
		ranges = aliasRanges
	}
	if len(ranges) == 0 {
		return Vulnerability{}, false
	}
	status, fixed, _ := evaluateVersionRangesForEcosystem(osvEcosystem(pkg), ranges, pkg.Version)
	if status != versionAffected {
		return Vulnerability{}, false
	}
	v := bundleVulnerabilityFromAdvisory(advisory, fixed)
	v.affectedRanges = cloneVersionRanges(ranges)
	v.matchedVersion = strings.TrimSpace(pkg.Version)
	v.aliasMatched = len(exactRanges) == 0
	return v, true
}

func bundleEcosystemMatches(affectedRaw, pkgNorm string) bool {
	return osvEcosystemMatches(affectedRaw, pkgNorm)
}

// GetAdvisory returns a bundled advisory enriched with bundled KEV/EPSS data, without network access.
func (b *OfflineBundle) GetAdvisory(ctx context.Context, vulnID string) (*models.TriageAdvisory, error) {
	if b == nil {
		return nil, fmt.Errorf("offline bundle is not configured")
	}
	if err := b.validate(); err != nil {
		return nil, err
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
