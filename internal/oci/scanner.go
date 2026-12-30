package oci

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
)

const maxQueryBatchSize = 256

func EvaluatePackages(ctx context.Context, meta ImageMetadata, pkgs []ImagePackage, removed []ImagePackage, opts ScanOptions) (ScanReport, error) {
	limits := normalizeLimits(opts.Limits)
	return evaluatePackages(ctx, meta, pkgs, removed, opts, limits, false, nil, false)
}

func evaluateExtracted(ctx context.Context, extracted extractResult, opts ScanOptions, limits ExtractLimits) (ScanReport, error) {
	return evaluatePackages(ctx, extracted.meta, extracted.pkgs, extracted.removed, opts, limits, extracted.partial, extracted.warnings, extracted.digestVerified)
}

func evaluateInventory(ctx context.Context, inv ExtractedInventory, opts ScanOptions, limits ExtractLimits) (ScanReport, error) {
	return evaluatePackages(ctx, inv.Meta, inv.Packages, inv.RemovedPackages, opts, limits, inv.Partial, inv.Warnings, inv.DigestVerified)
}

type queryEntry struct {
	pkgIndex int
	pkg      ImagePackage
	osvEco   string
	key      string
}

func evaluatePackages(ctx context.Context, meta ImageMetadata, pkgs []ImagePackage, removed []ImagePackage, opts ScanOptions, limits ExtractLimits, initialPartial bool, initialWarnings []string, digestVerified bool) (ScanReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ScanReport{}, err
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	meta.Labels = sanitizeLabels(meta.Labels)
	report := ScanReport{
		Image:           meta,
		ScannedAt:       now,
		Complete:        true,
		Packages:        []ImagePackage{},
		Vulnerabilities: []ImageVulnerability{},
		FindingOrigin:   FindingOriginOCIImage,
		DigestVerified:  digestVerified,
		Limitations: []string{
			"OCI image findings represent immutable image layers (finding_origin=oci_image), not live host or container filesystem observations.",
			"Lockfile entries do not prove runtime module loading, and package.json ranges do not establish installed versions.",
		},
	}
	seenWarnings := map[string]struct{}{}
	warn := func(msg string) {
		report.Complete = false
		report.Partial = true
		if msg == "" {
			return
		}
		if _, dup := seenWarnings[msg]; dup {
			return
		}
		if len(report.Warnings) >= limits.MaxWarnings {
			return
		}
		seenWarnings[msg] = struct{}{}
		report.Warnings = append(report.Warnings, msg)
	}
	if initialPartial {
		report.Complete = false
		report.Partial = true
	}
	if len(initialWarnings) > 0 {
		for _, warning := range initialWarnings {
			warn(warning)
		}
	} else if initialPartial {
		warn("image extraction was incomplete")
	}

	active := make([]ImagePackage, 0, len(pkgs))
	if len(pkgs) > limits.MaxPackages {
		active = append(active, pkgs[:limits.MaxPackages]...)
		warn("package limit reached; additional packages were skipped")
	} else {
		active = append(active, pkgs...)
	}
	report.Packages = active
	if len(removed) > limits.MaxPackages {
		report.RemovedPackages = append([]ImagePackage(nil), removed[:limits.MaxPackages]...)
		warn("removed package limit reached; additional removals were skipped")
	} else if len(removed) > 0 {
		report.RemovedPackages = append([]ImagePackage(nil), removed...)
	}

	type packageAudit struct {
		pkg       ImagePackage
		supported bool
		osvEco    string
	}
	audits := make([]packageAudit, len(active))
	unsupportedWarned := map[string]struct{}{}
	missingWarned := false
	for i, pkg := range active {
		rawEco := strings.TrimSpace(pkg.Ecosystem)
		canonical := canonicalPackageEcosystem(rawEco)
		supported := false
		switch canonical {
		case "ubuntu", "debian", "alpine", "rpm", "golang", "npm", "pypi":
			supported = true
		}
		if !supported {
			key := strings.ToLower(rawEco)
			if _, warned := unsupportedWarned[key]; !warned {
				unsupportedWarned[key] = struct{}{}
				if rawEco == "" {
					warn("package with empty ecosystem cannot be audited")
				} else {
					warn("unsupported package ecosystem: " + sanitizeText(rawEco, 64))
				}
			}
			audits[i] = packageAudit{pkg: pkg, supported: false}
			continue
		}
		if strings.TrimSpace(pkg.Name) == "" || strings.TrimSpace(pkg.Version) == "" {
			if !missingWarned {
				missingWarned = true
				warn("package with missing name or version cannot be audited")
			}
			audits[i] = packageAudit{pkg: pkg, supported: false}
			continue
		}
		osvEco := osvEcosystemForImagePackage(pkg, meta)
		if osvEco == "" {
			key := strings.ToLower(rawEco)
			if _, warned := unsupportedWarned[key]; !warned {
				unsupportedWarned[key] = struct{}{}
				if rawEco == "" {
					warn("package with empty ecosystem cannot be audited")
				} else {
					warn("unsupported package ecosystem: " + sanitizeText(rawEco, 64))
				}
			}
			audits[i] = packageAudit{pkg: pkg, supported: false}
			continue
		}
		audits[i] = packageAudit{pkg: pkg, supported: true, osvEco: osvEco}
	}

	var entries []queryEntry
	for i, audit := range audits {
		if !audit.supported {
			continue
		}
		key := strings.ToLower(audit.pkg.Name) + "@" + strings.ToLower(audit.pkg.Version)
		entries = append(entries, queryEntry{
			pkgIndex: i,
			pkg:      audit.pkg,
			osvEco:   audit.osvEco,
			key:      key,
		})
	}
	batches := batchQueryEntries(entries)
	resultsByEntry := make([][]analyzer.Vulnerability, len(entries))
	queryPkgToEntry := make(map[int]int, len(entries))
	for i, entry := range entries {
		queryPkgToEntry[entry.pkgIndex] = i
	}

	bundleSource := opts.OfflineBundle.Indexed()
	var directOSVBundle *analyzer.OfflineBundle
	if direct, ok := opts.OSV.(*analyzer.OfflineBundle); ok {
		directOSVBundle = direct.Indexed()
	}
	var bundleFailed bool
	var osvFailed bool
	var thirdPartyWarned bool
	var unassessedWarned bool
	if opts.Offline && bundleSource == nil {
		warn("offline scan has no advisory bundle")
	}
	if !opts.Offline && opts.OSV == nil && bundleSource == nil {
		warn("no advisory source is available")
	}
	bundleOnlyUncoveredEcos := map[string]struct{}{}
	for _, batch := range batches {
		if err := ctx.Err(); err != nil {
			return ScanReport{}, err
		}
		queryPkgs := make([]models.PackageInfo, 0, len(batch))
		hasNonMeta := false
		var thirdPartyDebPkgs []models.PackageInfo
		for _, idx := range batch {
			entry := entries[idx]
			pkgModel := imagePackageToModel(entry.pkg, entry.osvEco)
			queryPkgs = append(queryPkgs, pkgModel)
			if !analyzer.IsLinuxMetaSource(pkgModel.Source) {
				hasNonMeta = true
				if models.IsThirdPartyDebPackage(pkgModel) {
					thirdPartyDebPkgs = append(thirdPartyDebPkgs, pkgModel)
				}
			}
		}
		batchBundleOK := false
		var bundleRep analyzer.OSVBatchReport
		if bundleSource != nil {
			if err := ctx.Err(); err != nil {
				return ScanReport{}, err
			}
			var vulns map[string][]analyzer.Vulnerability
			var err error
			vulns, bundleRep, err = bundleSource.QueryBatchOSVReport(ctx, queryPkgs)
			if len(vulns) > 0 || len(bundleRep.PerPackage) > 0 {
				if applyBatchResults(entries, batch, resultsByEntry, vulns, bundleSource, &bundleRep) {
					if !bundleFailed {
						bundleFailed = true
						warn("advisory bundle returned unmatched vulnerability outcomes")
					}
				}
			}
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ScanReport{}, ctxErr
				}
				if !bundleFailed {
					bundleFailed = true
					warn("advisory bundle query failed")
				}
			} else if bundleRep.Incomplete() {
				if !bundleFailed {
					bundleFailed = true
					warn("advisory bundle query incomplete")
				}
			} else {
				batchBundleOK = true
			}
		}
		var (
			liveRep    analyzer.OSVBatchReport
			hasLiveRep bool
		)
		if !opts.Offline && opts.OSV != nil {
			if err := ctx.Err(); err != nil {
				return ScanReport{}, err
			}
			var (
				vulns map[string][]analyzer.Vulnerability
				err   error
			)
			if reporter, ok := opts.OSV.(analyzer.OSVBatchReporter); ok {
				vulns, liveRep, err = reporter.QueryBatchReport(ctx, queryPkgs)
				hasLiveRep = true
			} else if _, ok := opts.OSV.(*analyzer.OfflineBundle); ok {
				if directOSVBundle != nil {
					vulns, liveRep, err = directOSVBundle.QueryBatchOSVReport(ctx, queryPkgs)
					hasLiveRep = true
				}
			} else {
				vulns, err = opts.OSV.QueryBatch(ctx, queryPkgs)
			}
			var bundleForRanges *analyzer.OfflineBundle
			if batchBundleOK {
				bundleForRanges = bundleSource
			}
			var repPtr *analyzer.OSVBatchReport
			if hasLiveRep {
				repPtr = &liveRep
			}
			if len(vulns) > 0 || repPtr != nil || bundleForRanges != nil {
				if applyBatchResults(entries, batch, resultsByEntry, vulns, bundleForRanges, repPtr) {
					if !osvFailed {
						osvFailed = true
						warn("OSV batch query returned unmatched vulnerability outcomes")
					}
				}
			}
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ScanReport{}, ctxErr
				}
				if !osvFailed {
					osvFailed = true
					warn("OSV batch query failed")
				}
			} else if liveRep.Incomplete() {
				if !osvFailed {
					osvFailed = true
					warn("OSV batch query incomplete")
				}
			}
		}
		if len(thirdPartyDebPkgs) > 0 && !thirdPartyWarned {
			for _, tp := range thirdPartyDebPkgs {
				covered := (batchBundleOK && bundleRep.CoversThirdPartyPackage(tp)) ||
					(hasLiveRep && liveRep.BundleEvaluated && liveRep.CoversThirdPartyPackage(tp))
				if !covered {
					thirdPartyWarned = true
					warn("third-party package(s) lack applicable offline advisory bundle coverage")
					break
				}
			}
		}
		liveRan := false
		if !opts.Offline && opts.OSV != nil {
			if hasLiveRep {
				liveRan = liveRep.OSVEvaluated
			} else if checker, ok := opts.OSV.(analyzer.OSVCapabilityChecker); !ok || checker.CanEvaluateQueries() {
				liveRan = true
			}
		}
		embeddedBundleOK := hasLiveRep && liveRep.BundleEvaluated && liveRep.BundleErr == nil && !liveRep.BundleExpired
		if hasNonMeta && !liveRan && (batchBundleOK || embeddedBundleOK) {
			for _, pkgModel := range queryPkgs {
				if analyzer.IsLinuxMetaSource(pkgModel.Source) || models.IsThirdPartyDebPackage(pkgModel) {
					continue
				}
				covered := (batchBundleOK && bundleRep.CoversPackageEcosystem(pkgModel)) ||
					(embeddedBundleOK && liveRep.CoversPackageEcosystem(pkgModel))
				if !covered {
					ecoLabel := strings.TrimSpace(pkgModel.Ecosystem)
					if ecoLabel == "" {
						ecoLabel = osvEcosystemName(pkgModel.Ecosystem)
					}
					bundleOnlyUncoveredEcos[ecoLabel] = struct{}{}
				}
			}
		}
		if hasNonMeta && !batchBundleOK && !opts.Offline && opts.OSV != nil && !unassessedWarned {
			if hasLiveRep && !liveRep.OSVEvaluated && !liveRep.BundleEvaluated {
				unassessedWarned = true
				warn("no advisory source evaluated one or more package batches")
			} else if !hasLiveRep {
				if checker, ok := opts.OSV.(analyzer.OSVCapabilityChecker); ok && !checker.CanEvaluateQueries() {
					unassessedWarned = true
					warn("no advisory source is available")
				}
			}
		}
	}

	if len(bundleOnlyUncoveredEcos) > 0 {
		uncovered := make([]string, 0, len(bundleOnlyUncoveredEcos))
		for eco := range bundleOnlyUncoveredEcos {
			uncovered = append(uncovered, eco)
		}
		sort.Strings(uncovered)
		warn("advisory bundle lacks coverage for scanned ecosystem(s): " + strings.Join(uncovered, ", "))
	}
	if opts.IsKEV == nil {
		warn("KEV coverage is unavailable")
	}

	findingsCapped := false
	for pkgIndex, audit := range audits {
		if err := ctx.Err(); err != nil {
			return ScanReport{}, err
		}
		entryIdx, ok := queryPkgToEntry[pkgIndex]
		if !ok {
			continue
		}
		vulns := resultsByEntry[entryIdx]
		for _, vuln := range vulns {
			if strings.TrimSpace(vuln.ID) == "" {
				continue
			}
			finding := ImageVulnerability{
				VulnID:            sanitizeText(vuln.ID, 128),
				Severity:          vuln.Severity,
				Summary:           sanitizeText(vuln.Summary, 1024),
				FixedVersion:      sanitizeText(vuln.Fixed, 256),
				FixUnknown:        vuln.FixUnknown,
				Package:           audit.pkg.Name,
				Version:           audit.pkg.Version,
				Ecosystem:         audit.pkg.Ecosystem,
				Manager:           audit.pkg.Manager,
				Location:          audit.pkg.Location,
				LayerIndex:        audit.pkg.LayerIndex,
				LayerDigest:       audit.pkg.LayerDigest,
				DeletedByWhiteout: audit.pkg.DeletedByWhiteout,
				FindingOrigin:     FindingOriginOCIImage,
			}
			finding.Aliases = uniqueStrings(sanitizeTextList(vuln.Aliases, 128, 128))
			var cveIDs []string
			if isCVEID(finding.VulnID) {
				cveIDs = append(cveIDs, finding.VulnID)
			}
			for _, alias := range finding.Aliases {
				if isCVEID(alias) {
					cveIDs = append(cveIDs, alias)
				}
			}
			finding.CVEIDs = uniqueStrings(cveIDs)
			if opts.IsKEV != nil {
				ids := append([]string{finding.VulnID}, finding.Aliases...)
				for _, id := range ids {
					if opts.IsKEV(id) {
						finding.KEV = true
						break
					}
				}
				if !finding.KEV {
					for _, id := range finding.CVEIDs {
						if opts.IsKEV(id) {
							finding.KEV = true
							break
						}
					}
				}
			}
			if opts.EPSS != nil {
				ids := append([]string{finding.VulnID}, finding.Aliases...)
				for _, id := range ids {
					if score, percentile, ok := opts.EPSS(id); ok {
						finding.EPSSScore = score
						finding.EPSSPercentile = percentile
						break
					}
				}
			}
			if opts.VEX != nil {
				vexIDs := append([]string{finding.VulnID}, finding.CVEIDs...)
				vexIDs = append(vexIDs, finding.Aliases...)
				if suppression, suppressed := opts.VEX.match(vexIDs, meta.Digest, audit.pkg, audit.osvEco, meta.DistroVer); suppressed {
					if len(report.VEXSuppressed) >= limits.MaxFindings {
						if !findingsCapped {
							findingsCapped = true
							warn("finding limit reached; additional vulnerabilities were skipped")
						}
						continue
					}
					report.VEXSuppressed = append(report.VEXSuppressed, suppression)
					continue
				}
			}
			if len(report.Vulnerabilities) >= limits.MaxFindings {
				if !findingsCapped {
					findingsCapped = true
					warn("finding limit reached; additional vulnerabilities were skipped")
				}
				continue
			}
			report.Vulnerabilities = append(report.Vulnerabilities, finding)
		}
	}
	sort.SliceStable(report.Vulnerabilities, func(i, j int) bool {
		a, b := report.Vulnerabilities[i], report.Vulnerabilities[j]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.VulnID != b.VulnID {
			return a.VulnID < b.VulnID
		}
		return a.LayerIndex < b.LayerIndex
	})
	sort.SliceStable(report.VEXSuppressed, func(i, j int) bool {
		a, b := report.VEXSuppressed[i], report.VEXSuppressed[j]
		if a.VulnID != b.VulnID {
			return a.VulnID < b.VulnID
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.Version < b.Version
	})

	summary := ScanSummary{
		TotalPackages:   len(report.Packages),
		RemovedPackages: len(report.RemovedPackages),
		TotalVulns:      len(report.Vulnerabilities),
		VEXSuppressed:   len(report.VEXSuppressed),
	}
	for _, vuln := range report.Vulnerabilities {
		switch vuln.Severity {
		case models.SeverityCritical:
			summary.Critical++
		case models.SeverityHigh:
			summary.High++
		case models.SeverityMedium:
			summary.Medium++
		case models.SeverityLow, models.SeverityInfo:
			summary.Low++
		}
		if vuln.KEV {
			summary.KEVCount++
		}
	}
	report.Summary = summary
	if report.Complete && report.Partial {
		report.Complete = false
	}
	return report, nil
}

func batchQueryEntries(entries []queryEntry) [][]int {
	nextBatch := map[string]int{}
	var batches [][]int
	for i, entry := range entries {
		bi := nextBatch[entry.key]
		for {
			if bi == len(batches) {
				batches = append(batches, nil)
			}
			if len(batches[bi]) < maxQueryBatchSize {
				break
			}
			bi++
		}
		batches[bi] = append(batches[bi], i)
		nextBatch[entry.key] = bi + 1
	}
	return batches
}

func imagePackageToModel(pkg ImagePackage, osvEco string) models.PackageInfo {
	return models.PackageInfo{
		Name:      pkg.Name,
		Version:   pkg.Version,
		Arch:      pkg.Arch,
		Ecosystem: osvEco,
		Manager:   pkg.Manager,
		Source:    pkg.Source,
		Origin:    pkg.Origin,
	}
}

func applyBatchResults(entries []queryEntry, batch []int, resultsByEntry [][]analyzer.Vulnerability, vulns map[string][]analyzer.Vulnerability, bundle *analyzer.OfflineBundle, report *analyzer.OSVBatchReport) bool {
	var consumedOutcomes []bool
	if report != nil && len(report.PerPackage) > 0 {
		consumedOutcomes = make([]bool, len(report.PerPackage))
	}
	consumedCoarseIDs := make(map[string]map[string]struct{})
	consumedRPMCoarseIDs := make(map[string]map[string]struct{})
	consumedDetailedIDs := make(map[string]map[string]struct{})
	consumedDetailedRPMIDs := make(map[string]map[string]struct{})
	exactPkgKey := func(rawKey string) string {
		rawKey = strings.TrimSpace(rawKey)
		idx := strings.LastIndexByte(rawKey, '@')
		if idx < 0 {
			return strings.ToLower(rawKey)
		}
		return strings.ToLower(strings.TrimSpace(rawKey[:idx])) + "@" + strings.TrimSpace(rawKey[idx+1:])
	}
	rpmCanonKey := func(rawKey string) string {
		rawKey = strings.TrimSpace(rawKey)
		idx := strings.LastIndexByte(rawKey, '@')
		if idx < 0 {
			return rawKey
		}
		return strings.TrimSpace(rawKey[:idx]) + "@" + strings.TrimPrefix(strings.TrimSpace(rawKey[idx+1:]), "0:")
	}
	recordIDs := func(dst map[string]map[string]struct{}, key string, list []analyzer.Vulnerability) {
		k := exactPkgKey(key)
		if k == "" || len(list) == 0 {
			return
		}
		set := dst[k]
		if set == nil {
			set = make(map[string]struct{}, len(list))
			dst[k] = set
		}
		for _, v := range list {
			analyzer.AddVulnerabilityIdentities(set, v)
		}
	}
	recordRPMIDs := func(dst map[string]map[string]struct{}, key string, list []analyzer.Vulnerability) {
		k := rpmCanonKey(key)
		if k == "" || len(list) == 0 {
			return
		}
		set := dst[k]
		if set == nil {
			set = make(map[string]struct{}, len(list))
			dst[k] = set
		}
		for _, v := range list {
			analyzer.AddVulnerabilityIdentities(set, v)
		}
	}
	recordConsumed := func(rawKey string, isRPM bool, list []analyzer.Vulnerability) {
		if isRPM {
			recordRPMIDs(consumedRPMCoarseIDs, rawKey, list)
			return
		}
		recordIDs(consumedCoarseIDs, rawKey, list)
	}
	recordDetailedConsumed := func(rawKey string, isRPM bool, list []analyzer.Vulnerability) {
		recordConsumed(rawKey, isRPM, list)
		recordRPMIDs(consumedDetailedRPMIDs, rawKey, list)
		if !isRPM {
			recordIDs(consumedDetailedIDs, rawKey, list)
		}
	}
	matchedPerPkgByBatch := make([]bool, len(batch))
	perPkgFoundByBatch := make([][]analyzer.Vulnerability, len(batch))
	batchRPMKeys := make(map[string]bool, len(batch))
	batchKeySeen := make(map[string]bool, len(batch))
	batchRPMCanonAllRPM := make(map[string]bool, len(batch))
	batchRPMCanonSeen := make(map[string]bool, len(batch))
	batchPkgs := make([]models.PackageInfo, len(batch))
	for bi, idx := range batch {
		entry := entries[idx]
		pkgInfo := imagePackageToModel(entry.pkg, entry.osvEco)
		batchPkgs[bi] = pkgInfo
		rawKey := entry.pkg.Name + "@" + entry.pkg.Version
		ek := exactPkgKey(rawKey)
		rk := rpmCanonKey(rawKey)
		entryRPM := analyzer.IsRPMEcosystem(entry.osvEco)
		if !batchKeySeen[ek] {
			batchKeySeen[ek] = true
			batchRPMKeys[ek] = entryRPM
		} else if !entryRPM {
			batchRPMKeys[ek] = false
		}
		if !batchRPMCanonSeen[rk] {
			batchRPMCanonSeen[rk] = true
			batchRPMCanonAllRPM[rk] = entryRPM
		} else if !entryRPM {
			batchRPMCanonAllRPM[rk] = false
		}
	}
	// Resolve blank-ecosystem outcomes against canonical batch inventory regardless of reporter flags.
	var blankEcoAllowed map[int]string
	if report != nil && len(report.PerPackage) > 0 {
		for oi, oc := range report.PerPackage {
			if strings.TrimSpace(oc.Ecosystem) != "" {
				continue
			}
			ocArch := strings.TrimSpace(oc.Arch)
			uniqueEco := ""
			uniqueTP := false
			ambiguous := false
			for _, bp := range batchPkgs {
				bpEco := analyzer.EffectiveOSVEcosystem(bp)
				bpRPM := analyzer.IsRPMEcosystem(bpEco)
				if bpRPM {
					if oc.Name != bp.Name {
						continue
					}
				} else if !strings.EqualFold(oc.Name, bp.Name) {
					continue
				}
				verMatch := oc.Version == bp.Version || (bpRPM && strings.TrimPrefix(oc.Version, "0:") == strings.TrimPrefix(bp.Version, "0:"))
				if !verMatch {
					continue
				}
				if ocArch != "" && !strings.EqualFold(ocArch, strings.TrimSpace(bp.Arch)) {
					continue
				}
				canonEco := strings.ToLower(strings.TrimSpace(bpEco))
				tp := models.IsThirdPartyDebPackage(bp)
				if uniqueEco == "" {
					uniqueEco = canonEco
					uniqueTP = tp
				} else if uniqueEco != canonEco || uniqueTP != tp {
					ambiguous = true
					break
				}
			}
			if !ambiguous && uniqueEco != "" {
				if blankEcoAllowed == nil {
					blankEcoAllowed = make(map[int]string)
				}
				blankEcoAllowed[oi] = uniqueEco
			}
		}
	}
	for bi := range batch {
		perPkgFoundByBatch[bi], matchedPerPkgByBatch[bi] = lookupReportPackageVulns(report, batchPkgs[bi], blankEcoAllowed, consumedOutcomes, recordDetailedConsumed)
	}
	rejectedIDsByKey := make(map[string]map[string]struct{})
	rejectedRPMIDsByKey := make(map[string]map[string]struct{})
	unconsumedPositive := false
	if report != nil {
		for i, oc := range report.PerPackage {
			if len(oc.Vulns) > 0 && !consumedOutcomes[i] {
				unconsumedPositive = true
				rawKey := oc.Name + "@" + oc.Version
				recordRPMIDs(rejectedRPMIDsByKey, rawKey, oc.Vulns)
				if !analyzer.IsRPMEcosystem(oc.Ecosystem) {
					recordIDs(rejectedIDsByKey, rawKey, oc.Vulns)
				}
			}
		}
	}
	for bi, idx := range batch {
		entry := entries[idx]
		pkgInfo := batchPkgs[bi]
		entryRPM := analyzer.IsRPMEcosystem(entry.osvEco)
		found := perPkgFoundByBatch[bi]
		if !matchedPerPkgByBatch[bi] && (report == nil || !report.CoarseCollisionDiscarded) {
			var matchedKey string
			found, matchedKey, _ = lookupBatchVulnsWithKey(vulns, entry.pkg.Name, entry.pkg.Version, entryRPM)
			if matchedKey != "" && len(found) > 0 {
				ek := exactPkgKey(matchedKey)
				rk := rpmCanonKey(matchedKey)
				var rej, det, rejRPM, detRPM map[string]struct{}
				if entryRPM {
					rejRPM = rejectedRPMIDsByKey[rk]
					detRPM = consumedDetailedRPMIDs[rk]
				} else {
					rej = rejectedIDsByKey[ek]
					det = consumedDetailedIDs[ek]
					rejRPM = rejectedRPMIDsByKey[rk]
					detRPM = consumedDetailedRPMIDs[rk]
				}
				if len(rej) > 0 || len(det) > 0 || len(rejRPM) > 0 || len(detRPM) > 0 {
					var filtered []analyzer.Vulnerability
					for _, v := range found {
						if !analyzer.VulnerabilityMatchesIdentitySet(rej, v) &&
							!analyzer.VulnerabilityMatchesIdentitySet(det, v) &&
							!analyzer.VulnerabilityMatchesIdentitySet(rejRPM, v) &&
							!analyzer.VulnerabilityMatchesIdentitySet(detRPM, v) {
							filtered = append(filtered, v)
						}
					}
					found = filtered
				}
				recordConsumed(matchedKey, entryRPM, found)
			}
		}
		if len(found) == 0 && len(resultsByEntry[idx]) == 0 {
			continue
		}
		resultsByEntry[idx] = analyzer.MergePackageVulnerabilities(entry.osvEco, pkgInfo, bundle, report, resultsByEntry[idx], found)
	}
	if !unconsumedPositive && (report == nil || !report.CoarseCollisionDiscarded) {
		for mapKey, mapVulns := range vulns {
			if len(mapVulns) == 0 {
				continue
			}
			ek := exactPkgKey(mapKey)
			rk := rpmCanonKey(mapKey)
			consumed := consumedCoarseIDs[ek]
			rejected := rejectedIDsByKey[ek]
			consumedRPM := consumedRPMCoarseIDs[rk]
			rejectedRPM := rejectedRPMIDsByKey[rk]
			for _, v := range mapVulns {
				if strings.TrimSpace(v.ID) == "" && len(v.Aliases) == 0 {
					unconsumedPositive = true
					break
				}
				if analyzer.VulnerabilityMatchesIdentitySet(consumed, v) || analyzer.VulnerabilityMatchesIdentitySet(rejected, v) {
					continue
				}
				if analyzer.VulnerabilityMatchesIdentitySet(consumedRPM, v) || analyzer.VulnerabilityMatchesIdentitySet(rejectedRPM, v) {
					continue
				}
				unconsumedPositive = true
				break
			}
			if unconsumedPositive {
				break
			}
		}
	}
	return unconsumedPositive
}

func lookupReportPackageVulns(report *analyzer.OSVBatchReport, pkg models.PackageInfo, blankEcoAllowed map[int]string, consumedOutcomes []bool, recordConsumed func(rawKey string, isRPM bool, list []analyzer.Vulnerability)) ([]analyzer.Vulnerability, bool) {
	if report == nil || len(report.PerPackage) == 0 {
		return nil, false
	}
	pkgEco := analyzer.EffectiveOSVEcosystem(pkg)
	pkgEcoLower := strings.ToLower(strings.TrimSpace(pkgEco))
	pkgArch := strings.TrimSpace(pkg.Arch)
	isRPM := analyzer.IsRPMEcosystem(pkgEco)
	matchVer := func(a, b string) bool {
		if a == b {
			return true
		}
		if isRPM {
			return strings.TrimPrefix(a, "0:") == strings.TrimPrefix(b, "0:")
		}
		return false
	}
	matchEco := func(oi int, rawEco string) bool {
		rawEco = strings.TrimSpace(rawEco)
		if rawEco == "" {
			allowed, ok := blankEcoAllowed[oi]
			return ok && allowed == pkgEcoLower
		}
		return strings.EqualFold(analyzer.EffectiveOSVEcosystem(models.PackageInfo{Ecosystem: rawEco}), pkgEco)
	}
	var exactMatched, fallbackMatched bool
	var exactVulns, fallbackVulns []analyzer.Vulnerability
	var exactIdxs, fallbackIdxs []int
	for i, oc := range report.PerPackage {
		if !matchEco(i, oc.Ecosystem) || !matchVer(oc.Version, pkg.Version) {
			continue
		}
		exactName := oc.Name == pkg.Name
		if !exactName {
			if isRPM || analyzer.IsRPMEcosystem(oc.Ecosystem) || !strings.EqualFold(oc.Name, pkg.Name) {
				continue
			}
		}
		ocArch := strings.TrimSpace(oc.Arch)
		exactArch := strings.EqualFold(ocArch, pkgArch)
		if !exactArch && ocArch != "" {
			continue
		}
		if exactName {
			exactMatched = true
			exactIdxs = append(exactIdxs, i)
			if len(oc.Vulns) > 0 {
				exactVulns = analyzer.MergePackageVulnerabilities(pkgEco, pkg, nil, nil, exactVulns, oc.Vulns)
			}
		} else {
			fallbackMatched = true
			fallbackIdxs = append(fallbackIdxs, i)
			if len(oc.Vulns) > 0 {
				fallbackVulns = analyzer.MergePackageVulnerabilities(pkgEco, pkg, nil, nil, fallbackVulns, oc.Vulns)
			}
		}
	}
	markIdxs := func(idxs []int) {
		for _, idx := range idxs {
			if idx < len(consumedOutcomes) {
				consumedOutcomes[idx] = true
			}
			if recordConsumed != nil {
				oc := report.PerPackage[idx]
				ocRPM := isRPM || analyzer.IsRPMEcosystem(oc.Ecosystem)
				recordConsumed(oc.Name+"@"+oc.Version, ocRPM, oc.Vulns)
				recordConsumed(pkg.Name+"@"+pkg.Version, ocRPM, oc.Vulns)
			}
		}
	}
	if exactMatched {
		markIdxs(exactIdxs)
		return exactVulns, true
	}
	if fallbackMatched {
		markIdxs(fallbackIdxs)
		return fallbackVulns, true
	}
	return nil, false
}

func lookupBatchVulnsWithKey(vulns map[string][]analyzer.Vulnerability, name, version string, caseSensitive bool) ([]analyzer.Vulnerability, string, bool) {
	exactKey := name + "@" + version
	if found, ok := vulns[exactKey]; ok {
		return found, exactKey, true
	}
	for mapKey, value := range vulns {
		idx := strings.LastIndex(mapKey, "@")
		if idx <= 0 || idx+1 >= len(mapKey) {
			continue
		}
		mapName := mapKey[:idx]
		mapVer := mapKey[idx+1:]
		if caseSensitive {
			if mapName != name {
				continue
			}
			if strings.TrimPrefix(mapVer, "0:") == strings.TrimPrefix(version, "0:") {
				return value, mapKey, true
			}
			continue
		}
		if mapVer != version {
			continue
		}
		if strings.EqualFold(mapName, name) {
			return value, mapKey, true
		}
	}
	return nil, "", false
}

func isCVEID(id string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(id)), "CVE-")
}

func uniqueStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeTextList(values []string, maxLen, maxItems int) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(values), maxItems))
	for _, value := range values {
		if len(out) >= maxItems {
			break
		}
		clean := sanitizeText(value, maxLen)
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func osvEcosystemForImagePackage(pkg ImagePackage, meta ImageMetadata) string {
	osvEco := osvEcosystemName(pkg.Ecosystem)
	if osvEco == "" || strings.Contains(osvEco, ":") || strings.TrimSpace(meta.DistroVer) == "" {
		return osvEco
	}
	pkgModel := models.PackageInfo{
		Name:      pkg.Name,
		Version:   pkg.Version,
		Arch:      pkg.Arch,
		Ecosystem: osvEco,
		Manager:   pkg.Manager,
		Origin:    pkg.Origin,
	}
	if models.IsThirdPartyDebPackage(pkgModel) {
		return osvEco
	}
	if qualified := analyzer.NormalizeHostPackageEcosystem(pkgModel, models.HostMetadata{
		Distro:        meta.Distro,
		DistroVersion: meta.DistroVer,
	}); qualified != "" {
		return qualified
	}
	return osvEco
}

func osvEcosystemName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	base, release, hasRelease := strings.Cut(raw, ":")
	canonical := canonicalPackageEcosystem(base)
	release = strings.TrimSpace(release)
	switch canonical {
	case "ubuntu":
		if hasRelease && release != "" {
			return "Ubuntu:" + release
		}
		return "Ubuntu"
	case "debian":
		if hasRelease && release != "" {
			return "Debian:" + release
		}
		return "Debian"
	case "alpine":
		if hasRelease && release != "" {
			if !strings.HasPrefix(strings.ToLower(release), "v") {
				release = "v" + release
			}
			return "Alpine:" + release
		}
		return "Alpine"
	case "rpm":
		name := rpmOSVEcosystemName(base)
		if name == "" {
			return ""
		}
		if hasRelease && release != "" {
			return name + ":" + release
		}
		return name
	case "golang":
		return "Go"
	case "npm":
		return "npm"
	case "pypi":
		return "PyPI"
	default:
		return raw
	}
}

func rpmOSVEcosystemName(raw string) string {
	return pkgversion.RPMDistribution(raw)
}
