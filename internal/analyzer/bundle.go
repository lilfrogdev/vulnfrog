package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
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
	byID        map[string]models.TriageAdvisory
	byPackage   map[string][]int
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
	b.byID = make(map[string]models.TriageAdvisory, len(b.Advisories)*2)
	b.byPackage = make(map[string][]int)
	for i, advisory := range b.Advisories {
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
			b.byID[id] = advisory
		}
	}
	for i, advisory := range b.Advisories {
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
					b.byID[id] = advisory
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
		advisory, ok := b.byID[id]
		return advisory, ok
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
	out := make(map[string][]Vulnerability)
	if b == nil || len(pkgs) == 0 {
		return out, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return out, err
		}
	}
	if b.byPackage == nil && len(b.Advisories) > 0 {
		copyBundle := *b
		copyBundle.index()
		b = &copyBundle
	}
	seen := make(map[string]struct{}, len(pkgs))
	var candidateBuf []int
	for _, pkg := range pkgs {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return out, err
			}
		}
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		key := pkgKey(pkg)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		firstID := ""
		var pkgSeen map[string]struct{}
		candidates := b.appendCandidates(candidateBuf[:0], pkg.Name)
		candidateBuf = candidates
		for _, i := range candidates {
			advisory := b.Advisories[i]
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
			out[key] = append(out[key], vuln)
		}
	}
	return out, nil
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
