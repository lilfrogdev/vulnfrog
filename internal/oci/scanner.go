package oci

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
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
	scannedEcos := map[string]struct{}{}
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
		osvEco := osvEcosystemName(rawEco)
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
		scannedEcos[osvEco] = struct{}{}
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

	bundleSource := opts.OfflineBundle
	var bundleFailed bool
	var osvFailed bool
	if opts.Offline && bundleSource == nil {
		warn("offline scan has no advisory bundle")
	}
	if !opts.Offline && opts.OSV == nil && bundleSource == nil {
		warn("no advisory source is available")
	}
	for _, batch := range batches {
		if err := ctx.Err(); err != nil {
			return ScanReport{}, err
		}
		queryPkgs := make([]models.PackageInfo, 0, len(batch))
		for _, idx := range batch {
			entry := entries[idx]
			queryPkgs = append(queryPkgs, models.PackageInfo{
				Name:      entry.pkg.Name,
				Version:   entry.pkg.Version,
				Arch:      entry.pkg.Arch,
				Ecosystem: entry.osvEco,
				Manager:   entry.pkg.Manager,
			})
		}
		if bundleSource != nil {
			if err := ctx.Err(); err != nil {
				return ScanReport{}, err
			}
			vulns, err := bundleSource.QueryBatch(ctx, queryPkgs)
			if len(vulns) > 0 {
				applyBatchResults(entries, batch, resultsByEntry, vulns)
			}
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ScanReport{}, ctxErr
				}
				if !bundleFailed {
					bundleFailed = true
					warn("advisory bundle query failed")
				}
			}
		}
		if !opts.Offline && opts.OSV != nil {
			if err := ctx.Err(); err != nil {
				return ScanReport{}, err
			}
			vulns, err := opts.OSV.QueryBatch(ctx, queryPkgs)
			if len(vulns) > 0 {
				applyBatchResults(entries, batch, resultsByEntry, vulns)
			}
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ScanReport{}, ctxErr
				}
				if !osvFailed {
					osvFailed = true
					warn("OSV batch query failed")
				}
			}
		}
	}

	if (opts.Offline || opts.OSV == nil) && bundleSource != nil {
		covered := map[string]struct{}{}
		for _, advisory := range bundleSource.Advisories {
			for _, affected := range advisory.AffectedPackages {
				if strings.TrimSpace(affected.Ecosystem) == "" {
					continue
				}
				covered[osvEcosystemName(affected.Ecosystem)] = struct{}{}
			}
		}
		var uncovered []string
		for eco := range scannedEcos {
			if _, ok := covered[eco]; !ok {
				uncovered = append(uncovered, eco)
			}
		}
		sort.Strings(uncovered)
		if len(uncovered) > 0 {
			warn("advisory bundle lacks coverage for scanned ecosystem(s): " + strings.Join(uncovered, ", "))
		}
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
				if suppression, suppressed := opts.VEX.match(vexIDs, meta.Digest, audit.pkg); suppressed {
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

func applyBatchResults(entries []queryEntry, batch []int, resultsByEntry [][]analyzer.Vulnerability, vulns map[string][]analyzer.Vulnerability) {
	for _, idx := range batch {
		entry := entries[idx]
		found, ok := lookupBatchVulns(vulns, entry.pkg.Name, entry.pkg.Version)
		if !ok || len(found) == 0 {
			continue
		}
		resultsByEntry[idx] = mergeVulnerabilityLists(resultsByEntry[idx], found)
	}
}

func lookupBatchVulns(vulns map[string][]analyzer.Vulnerability, name, version string) ([]analyzer.Vulnerability, bool) {
	if found, ok := vulns[name+"@"+version]; ok {
		return found, true
	}
	for mapKey, value := range vulns {
		idx := strings.LastIndex(mapKey, "@")
		if idx <= 0 || idx+1 >= len(mapKey) {
			continue
		}
		if mapKey[idx+1:] != version {
			continue
		}
		if strings.EqualFold(mapKey[:idx], name) {
			return value, true
		}
	}
	return nil, false
}

func mergeVulnerabilityLists(dst, src []analyzer.Vulnerability) []analyzer.Vulnerability {
	for _, incoming := range src {
		if incoming.ID == "" {
			dst = append(dst, incoming)
			continue
		}
		idx := -1
		for i := range dst {
			if dst[i].ID == incoming.ID {
				idx = i
				break
			}
		}
		if idx < 0 {
			clone := incoming
			clone.Aliases = append([]string(nil), incoming.Aliases...)
			dst = append(dst, clone)
			continue
		}
		current := &dst[idx]
		if current.Summary == "" {
			current.Summary = incoming.Summary
		}
		if current.Fixed == "" {
			current.Fixed = incoming.Fixed
		}
		if current.Severity == "" || models.SeverityRank(incoming.Severity) > models.SeverityRank(current.Severity) {
			current.Severity = incoming.Severity
		}
		if current.FixUnknown && !incoming.FixUnknown {
			current.FixUnknown = false
		}
		current.Aliases = uniqueStrings(append(append([]string(nil), current.Aliases...), incoming.Aliases...))
	}
	return dst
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
	switch canonicalRPMDistro(raw) {
	case "redhat":
		return "Red Hat"
	case "fedora":
		return "Fedora"
	case "centos":
		return "CentOS"
	case "rocky":
		return "Rocky Linux"
	case "almalinux":
		return "AlmaLinux"
	case "suse":
		return "SUSE"
	case "amazon":
		return "Amazon Linux"
	case "oracle":
		return "Oracle Linux"
	default:
		return ""
	}
}
