package externalscan

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type cdxMetadata struct {
	Component *cdxComponent `json:"component"`
}

type cdxBOM struct {
	BOMFormat       string             `json:"bomFormat"`
	SpecVersion     string             `json:"specVersion"`
	Metadata        *cdxMetadata       `json:"metadata"`
	Components      []cdxComponent     `json:"components"`
	Vulnerabilities []cdxVulnerability `json:"vulnerabilities"`
}

type cdxComponent struct {
	BOMRef     string         `json:"bom-ref"`
	Type       string         `json:"type"`
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	Hashes     []cdxHash      `json:"hashes"`
	Properties []cdxProperty  `json:"properties"`
	Components []cdxComponent `json:"components"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxVulnerability struct {
	ID             string            `json:"id"`
	Ratings        []cdxRating       `json:"ratings"`
	Affects        []cdxAffect       `json:"affects"`
	Recommendation string            `json:"recommendation"`
	CWEs           []json.RawMessage `json:"cwes"`
	Advisories     []json.RawMessage `json:"advisories"`
	Analysis       *cdxAnalysis      `json:"analysis"`
}

type cdxRating struct {
	Source   *cdxSource `json:"source"`
	Score    *float64   `json:"score"`
	Severity string     `json:"severity"`
	Method   string     `json:"method"`
	Vector   string     `json:"vector"`
}

type cdxSource struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type cdxAffect struct {
	Ref      string `json:"ref"`
	Versions []struct {
		Version string `json:"version"`
		Status  string `json:"status"`
	} `json:"versions"`
}

type cdxAnalysis struct {
	State         string `json:"state"`
	Justification string `json:"justification"`
	Detail        string `json:"detail"`
}

type cdxComponentPkg struct {
	Namespace    string
	Name         string
	Version      string
	Ecosystem    string
	OSVEcosystem string
	Arch         string
	Type         string
	Reliable     bool
}

type cdxParseResult struct {
	Findings           []finding
	ComponentsAssessed int
	Complete           bool
	Warnings           []string
	UsedOfflineBundle  bool
}

type cdxQueryEntry struct {
	key   string
	nvKey string
	pkg   cdxComponentPkg
}

func parseCycloneDX(ctx context.Context, raw []byte, opts EvaluateOptions) (*cdxParseResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var bom cdxBOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, fmt.Errorf("%w: malformed CycloneDX: %v", ErrInvalidInput, err)
	}
	if bom.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("%w: bomFormat must be CycloneDX", ErrInvalidInput)
	}
	switch bom.SpecVersion {
	case "1.4", "1.5", "1.6":
	default:
		return nil, fmt.Errorf("%w: unsupported CycloneDX specVersion %q", ErrUnsupportedFormat, bom.SpecVersion)
	}
	if len(bom.Vulnerabilities) > MaxVulnerabilities {
		return nil, fmt.Errorf("%w: vulnerabilities exceed %d", ErrLimitExceeded, MaxVulnerabilities)
	}
	evalComponents, refOnlyComponents, err := collectCDXComponents(&bom)
	if err != nil {
		return nil, err
	}
	out := &cdxParseResult{ComponentsAssessed: len(evalComponents)}
	compByRef, allPkgs, err := indexCDXComponents(refOnlyComponents, evalComponents)
	if err != nil {
		return nil, err
	}

	if len(bom.Vulnerabilities) > 0 {
		return evaluateCDXSupplied(ctx, bom.Vulnerabilities, compByRef, opts, out)
	}

	if err := evaluateCDXOffline(ctx, allPkgs, opts, out); err != nil {
		return nil, err
	}
	return out, nil
}

func collectCDXComponents(bom *cdxBOM) ([]*cdxComponent, []*cdxComponent, error) {
	var evalComponents []*cdxComponent
	var refOnlyComponents []*cdxComponent
	totalComponents := 0
	var flatten func(list []cdxComponent) error
	flatten = func(list []cdxComponent) error {
		for i := range list {
			c := &list[i]
			if totalComponents >= MaxComponents {
				return fmt.Errorf("%w: components exceed %d", ErrLimitExceeded, MaxComponents)
			}
			totalComponents++
			evalComponents = append(evalComponents, c)
			if len(c.Components) > 0 {
				if err := flatten(c.Components); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		root := bom.Metadata.Component
		if totalComponents >= MaxComponents {
			return nil, nil, fmt.Errorf("%w: components exceed %d", ErrLimitExceeded, MaxComponents)
		}
		totalComponents++
		if isMetadataSubjectDescriptor(root, componentPkg(root)) {
			refOnlyComponents = append(refOnlyComponents, root)
		} else {
			evalComponents = append(evalComponents, root)
		}
		if len(root.Components) > 0 {
			if err := flatten(root.Components); err != nil {
				return nil, nil, err
			}
		}
	}
	if err := flatten(bom.Components); err != nil {
		return nil, nil, err
	}
	return evalComponents, refOnlyComponents, nil
}

func indexCDXComponents(refOnlyComponents, evalComponents []*cdxComponent) (map[string]*cdxComponentPkg, []cdxComponentPkg, error) {
	compByRef := make(map[string]*cdxComponentPkg, len(refOnlyComponents)+len(evalComponents))
	indexRef := func(c *cdxComponent, pkg *cdxComponentPkg) error {
		ref := strings.TrimSpace(c.BOMRef)
		if ref == "" {
			return nil
		}
		if _, dup := compByRef[ref]; dup {
			return fmt.Errorf("%w: duplicate CycloneDX bom-ref %q", ErrInvalidInput, sanitizeField(ref, 128))
		}
		compByRef[ref] = pkg
		return nil
	}
	for _, c := range refOnlyComponents {
		pkg := componentPkg(c)
		if err := indexRef(c, &pkg); err != nil {
			return nil, nil, err
		}
	}
	allPkgs := make([]cdxComponentPkg, len(evalComponents))
	for i, c := range evalComponents {
		allPkgs[i] = componentPkg(c)
		if err := indexRef(c, &allPkgs[i]); err != nil {
			return nil, nil, err
		}
	}
	return compByRef, allPkgs, nil
}

func evaluateCDXSupplied(ctx context.Context, vulnerabilities []cdxVulnerability, compByRef map[string]*cdxComponentPkg, opts EvaluateOptions, out *cdxParseResult) (*cdxParseResult, error) {
	out.Complete = true
	unknownSeverityWarned := false
	for _, v := range vulnerabilities {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id := sanitizeField(v.ID, 128)
		if id == "" {
			return nil, fmt.Errorf("%w: vulnerability missing id", ErrInvalidInput)
		}
		if len(v.Affects) > MaxVulnerabilities {
			return nil, fmt.Errorf("%w: vulnerability affects references exceed %d", ErrLimitExceeded, MaxVulnerabilities)
		}
		sev := cdxSeverity(v.Ratings)
		if sev == "" {
			out.Complete = false
			if !unknownSeverityWarned {
				unknownSeverityWarned = true
				out.Warnings = append(out.Warnings, "CycloneDX vulnerability has unknown severity")
			}
		}
		kev := isKEVID(opts, id)
		appendFinding := func(f finding) error {
			if len(out.Findings) >= MaxVulnerabilities {
				return fmt.Errorf("%w: expanded findings exceed %d", ErrLimitExceeded, MaxVulnerabilities)
			}
			out.Findings = append(out.Findings, f)
			return nil
		}
		if len(v.Affects) == 0 {
			if err := appendFinding(finding{
				ID: id, RuleID: id, Severity: sev, KEV: kev,
				Reason: policyReason(sev, kev),
			}); err != nil {
				return nil, err
			}
			continue
		}
		seenRefs := map[string]struct{}{}
		resolved := 0
		for _, affect := range v.Affects {
			ref := strings.TrimSpace(affect.Ref)
			if ref == "" {
				continue
			}
			if _, dup := seenRefs[ref]; dup {
				continue
			}
			seenRefs[ref] = struct{}{}
			pkg, ok := compByRef[ref]
			if !ok {
				continue
			}
			resolved++
			if err := appendFinding(findingFromCDX(id, sev, kev, *pkg)); err != nil {
				return nil, err
			}
		}
		if resolved == 0 {
			if err := appendFinding(finding{
				ID: id, RuleID: id, Severity: sev, KEV: kev,
				Reason: "affected component reference missing or unresolved",
			}); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func evaluateCDXOffline(ctx context.Context, allPkgs []cdxComponentPkg, opts EvaluateOptions, out *cdxParseResult) error {
	if len(allPkgs) == 0 {
		out.Complete = false
		out.Warnings = append(out.Warnings, "SBOM contains no components or supplied vulnerabilities")
		return nil
	}
	if opts.OfflineBundle == nil {
		out.Complete = false
		out.Warnings = append(out.Warnings, "inventory-only SBOM has no supplied vulnerabilities and no verified advisory bundle is available")
		return nil
	}
	if !opts.BundleVerified {
		out.Complete = false
		out.Warnings = append(out.Warnings, "offline advisory bundle is not signature-verified; inventory evaluation requires a verified bundle")
		return nil
	}

	scannedEcos := map[string]struct{}{}
	for _, pkg := range allPkgs {
		if eco := componentFullEcosystem(pkg); eco != "" {
			scannedEcos[eco] = struct{}{}
		}
	}
	uncoveredWarned := false
	if uncovered := uncoveredEcosystems(opts.OfflineBundle, scannedEcos); len(uncovered) > 0 {
		out.Complete = false
		uncoveredWarned = true
		out.Warnings = append(out.Warnings, "advisory bundle lacks coverage for scanned ecosystem(s): "+strings.Join(uncovered, ", "))
	}

	entriesByKey := make(map[string]struct{}, len(allPkgs))
	entries := make([]cdxQueryEntry, 0, len(allPkgs))
	skipped := 0
	for _, pkg := range allPkgs {
		if pkg.Name == "" || pkg.Version == "" || !supportedCDXEcosystem(pkg) {
			skipped++
			continue
		}
		key := cdxComponentKey(pkg)
		if _, dup := entriesByKey[key]; dup {
			continue
		}
		entriesByKey[key] = struct{}{}
		entries = append(entries, cdxQueryEntry{key: key, nvKey: pkg.Name + "@" + pkg.Version, pkg: pkg})
	}
	if skipped > 0 {
		out.Complete = false
		out.Warnings = append(out.Warnings, fmt.Sprintf("%d component(s) could not be evaluated against advisories", skipped))
	}
	if len(entries) == 0 {
		out.Complete = false
		out.Warnings = append(out.Warnings, "SBOM components lack usable package identity for advisory lookup")
		return nil
	}

	batches := batchCDXQueryEntries(entries)
	findingsByKey := make(map[string][]finding, len(entries))
	totalFindings := 0
	for _, batch := range batches {
		if err := ctx.Err(); err != nil {
			return err
		}
		queryPkgs := make([]models.PackageInfo, 0, len(batch))
		byNV := make(map[string]int, len(batch))
		for _, idx := range batch {
			entry := entries[idx]
			eco := componentFullEcosystem(entry.pkg)
			queryPkgs = append(queryPkgs, models.PackageInfo{
				Name: entry.pkg.Name, Version: entry.pkg.Version, Arch: entry.pkg.Arch, Ecosystem: eco, Manager: entry.pkg.Type,
			})
			byNV[entry.nvKey] = idx
		}
		vulnsByKey, err := opts.OfflineBundle.QueryBatch(ctx, queryPkgs)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			out.Complete = false
			out.Warnings = append(out.Warnings, "advisory bundle query failed")
			return nil
		}
		out.UsedOfflineBundle = true
		for nv, vulns := range vulnsByKey {
			idx, ok := byNV[nv]
			if !ok {
				continue
			}
			entry := entries[idx]
			pkg := entry.pkg
			for _, vuln := range vulns {
				if totalFindings >= MaxVulnerabilities {
					return fmt.Errorf("%w: expanded findings exceed %d", ErrLimitExceeded, MaxVulnerabilities)
				}
				totalFindings++
				sev := vuln.Severity
				if sev == models.SeverityInfo {
					sev = models.SeverityLow
				}
				kev := isKEVID(opts, vuln.ID)
				if !kev {
					for _, alias := range vuln.Aliases {
						if isKEVID(opts, alias) {
							kev = true
							break
						}
					}
				}
				findingsByKey[entry.key] = append(findingsByKey[entry.key], finding{
					ID:           sanitizeField(vuln.ID, 128),
					RuleID:       sanitizeField(vuln.ID, 128),
					Severity:     sev,
					KEV:          kev,
					PackageName:  pkg.Name,
					Version:      pkg.Version,
					FixedVersion: sanitizeField(vuln.Fixed, 256),
					Ecosystem:    pkg.Ecosystem,
					Arch:         pkg.Arch,
					ReliablePkg:  pkg.Reliable,
					Reason:       policyReason(sev, kev),
				})
			}
		}
	}

	keys := make([]string, 0, len(findingsByKey))
	for key := range findingsByKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, f := range findingsByKey[key] {
			if len(out.Findings) >= MaxVulnerabilities {
				return fmt.Errorf("%w: expanded findings exceed %d", ErrLimitExceeded, MaxVulnerabilities)
			}
			out.Findings = append(out.Findings, f)
		}
	}
	out.Complete = skipped == 0 && !uncoveredWarned
	return nil
}

func batchCDXQueryEntries(entries []cdxQueryEntry) [][]int {
	const maxQueryBatch = 256
	nextBatch := make(map[string]int)
	var batches [][]int
	for i, entry := range entries {
		bi := nextBatch[entry.nvKey]
		for {
			if bi == len(batches) {
				batches = append(batches, nil)
			}
			if len(batches[bi]) < maxQueryBatch {
				break
			}
			bi++
		}
		batches[bi] = append(batches[bi], i)
		nextBatch[entry.nvKey] = bi + 1
	}
	return batches
}

func uncoveredEcosystems(bundle *analyzer.OfflineBundle, ecos map[string]struct{}) []string {
	if len(ecos) == 0 {
		return nil
	}
	covered := map[string]struct{}{}
	if bundle != nil {
		for _, advisory := range bundle.Advisories {
			for _, affected := range advisory.AffectedPackages {
				if strings.TrimSpace(affected.Ecosystem) == "" {
					continue
				}
				covered[osvEcosystemName(affected.Ecosystem)] = struct{}{}
			}
		}
	}
	var uncovered []string
	for eco := range ecos {
		if _, ok := covered[eco]; !ok {
			uncovered = append(uncovered, eco)
		}
	}
	sort.Strings(uncovered)
	return uncovered
}

func isMetadataSubjectDescriptor(c *cdxComponent, pkg cdxComponentPkg) bool {
	switch strings.ToLower(strings.TrimSpace(c.Type)) {
	case "container", "operating-system", "file", "platform", "device":
	default:
		return false
	}
	if supportedCDXEcosystem(pkg) {
		return false
	}
	if pkg.Ecosystem != "" && pkg.Ecosystem != "oci" {
		return false
	}
	if rawPURL := strings.TrimSpace(c.PURL); rawPURL != "" {
		purl, err := ParsePURL(rawPURL)
		if err != nil || purl.Ecosystem() != "oci" {
			return false
		}
	}
	return true
}

func supportedCDXEcosystem(pkg cdxComponentPkg) bool {
	eco := canonicalEcosystem(pkg.Ecosystem)
	if eco == "" {
		eco = canonicalEcosystem(pkg.OSVEcosystem)
	}
	switch eco {
	case "ubuntu", "debian", "alpine", "rpm", "golang", "npm", "pypi",
		"cargo", "maven", "nuget", "gem", "composer":
		return true
	}
	return false
}

func componentFullEcosystem(pkg cdxComponentPkg) string {
	if eco := osvEcosystemName(pkg.OSVEcosystem); eco != "" {
		return eco
	}
	return osvEcosystemName(pkg.Ecosystem)
}

func cdxComponentKey(pkg cdxComponentPkg) string {
	eco := componentFullEcosystem(pkg)
	return strings.Join([]string{eco, pkg.Namespace, pkg.Name, pkg.Version, strings.ToLower(strings.TrimSpace(pkg.Arch))}, "\x00")
}

func findingFromCDX(id string, sev models.Severity, kev bool, pkg cdxComponentPkg) finding {
	return finding{
		ID:          id,
		RuleID:      id,
		Severity:    sev,
		KEV:         kev,
		PackageName: pkg.Name,
		Version:     pkg.Version,
		Ecosystem:   pkg.Ecosystem,
		Arch:        pkg.Arch,
		ReliablePkg: pkg.Reliable,
		Reason:      policyReason(sev, kev),
	}
}

func componentPkg(c *cdxComponent) cdxComponentPkg {
	pkg := cdxComponentPkg{Type: sanitizeField(c.Type, 64)}
	if strings.TrimSpace(c.PURL) != "" {
		if purl, err := ParsePURL(c.PURL); err == nil {
			pkg.Namespace = sanitizeField(purl.Namespace, 256)
			pkg.Name = purlPackageName(purl)
			pkg.Version = purl.Version
			pkg.Ecosystem = purl.Ecosystem()
			pkg.OSVEcosystem = osvEcosystemForPURL(purl)
			pkg.Arch = purl.Arch()
		}
	}
	if pkg.Name == "" {
		pkg.Name = sanitizeField(c.Name, 256)
	}
	if pkg.Version == "" {
		pkg.Version = sanitizeField(c.Version, 256)
	}
	if pkg.Arch == "" {
		for _, prop := range c.Properties {
			if strings.EqualFold(prop.Name, "arch") || strings.EqualFold(prop.Name, "architecture") {
				pkg.Arch = sanitizeField(prop.Value, 64)
				break
			}
		}
	}
	if pkg.Ecosystem == "" {
		for _, prop := range c.Properties {
			if strings.EqualFold(prop.Name, "ecosystem") || strings.EqualFold(prop.Name, "vulnfrog:ecosystem") {
				pkg.Ecosystem = canonicalEcosystem(prop.Value)
				pkg.OSVEcosystem = osvEcosystemName(prop.Value)
				break
			}
		}
	}
	pkg.Ecosystem = canonicalEcosystem(pkg.Ecosystem)
	pkg.Reliable = pkg.Name != "" && pkg.Version != "" && pkg.Ecosystem != ""
	return pkg
}

func cdxSeverity(ratings []cdxRating) models.Severity {
	var best models.Severity
	for _, rating := range ratings {
		var sev models.Severity
		raw := strings.TrimSpace(rating.Severity)
		if strings.EqualFold(raw, "unknown") {
			sev = ""
		} else if token := parseSeverityToken(raw); token != "" {
			sev = token
		} else if rating.Score != nil {
			sev = severityFromScore(*rating.Score)
		}
		if models.SeverityRank(sev) > models.SeverityRank(best) {
			best = sev
		}
	}
	return best
}

func isKEVID(opts EvaluateOptions, id string) bool {
	if opts.IsKEV == nil {
		return false
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	return opts.IsKEV(id)
}
