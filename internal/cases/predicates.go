package cases

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/kernelposture"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

const (
	CurrentPredicateVersion   = 1
	maxAdvisoryNormalizeDepth = 16
)

type PackageAdvisoryFix = models.PackageFixRequirement

func predicateID(family models.CaseKind, f models.Finding) string {
	return fmt.Sprintf("%s:%s", family, f.ID)
}

func normalizeRequirement(req models.PackageFixRequirement) models.PackageFixRequirement {
	caseSens := req.CaseSensitive || analyzer.IsRPMEcosystem(req.Ecosystem) || analyzer.IsRPMEcosystem(req.Manager)
	pkgName := canonicalText(req.PackageName)
	if caseSens {
		pkgName = strings.TrimSpace(req.PackageName)
	}
	return models.PackageFixRequirement{
		AdvisoryID:             strings.TrimSpace(req.AdvisoryID),
		Ecosystem:              canonicalText(req.Ecosystem),
		Comparator:             canonicalText(req.Comparator),
		PackageName:            pkgName,
		CaseSensitive:          caseSens,
		Manager:                canonicalText(req.Manager),
		Arch:                   canonicalText(req.Arch),
		ImageID:                canonicalImageID(req.ImageID),
		ApplicableRange:        strings.TrimSpace(req.ApplicableRange),
		RequiredFixedVersion:   strings.TrimSpace(req.RequiredFixedVersion),
		AdvisorySourceIdentity: strings.TrimSpace(req.AdvisorySourceIdentity),
	}
}

func resolveHostFindingEcosystem(evidence map[string]any, fallbackEco, manager string, idx *snapshotIndex) string {
	rawEco := canonicalText(evidenceString(evidence, "ecosystem"))
	osvEco := canonicalText(evidenceString(evidence, "osv_ecosystem"))
	eco := rawEco
	if osvEco != "" && (rawEco == "" ||
		osvEco == canonicalText(models.EcosystemThirdParty) ||
		(strings.Contains(osvEco, ":") && (!strings.Contains(rawEco, ":") || pkgversion.NormalizeEcosystem(osvEco) == pkgversion.NormalizeEcosystem(rawEco)))) {
		eco = osvEco
	}
	if eco == "" {
		eco = canonicalText(fallbackEco)
	}
	if idx != nil && eco != "" && eco != canonicalText(models.EcosystemThirdParty) && !strings.Contains(eco, ":") {
		if qualified := canonicalText(analyzer.NormalizeHostPackageEcosystem(models.PackageInfo{
			Ecosystem: eco,
			Manager:   manager,
		}, idx.facts.Host)); qualified != "" && strings.Contains(qualified, ":") {
			eco = qualified
		}
	}
	return eco
}

func sortAndDedupRequirements(reqs []models.PackageFixRequirement) []models.PackageFixRequirement {
	out := make([]models.PackageFixRequirement, len(reqs))
	copy(out, reqs)
	sort.Slice(out, func(i, j int) bool {
		if out[i].AdvisoryID != out[j].AdvisoryID {
			return out[i].AdvisoryID < out[j].AdvisoryID
		}
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Comparator != out[j].Comparator {
			return out[i].Comparator < out[j].Comparator
		}
		if out[i].PackageName != out[j].PackageName {
			return out[i].PackageName < out[j].PackageName
		}
		if out[i].CaseSensitive != out[j].CaseSensitive {
			return !out[i].CaseSensitive && out[j].CaseSensitive
		}
		if out[i].Manager != out[j].Manager {
			return out[i].Manager < out[j].Manager
		}
		if out[i].Arch != out[j].Arch {
			return out[i].Arch < out[j].Arch
		}
		if out[i].ImageID != out[j].ImageID {
			return out[i].ImageID < out[j].ImageID
		}
		if out[i].RequiredFixedVersion != out[j].RequiredFixedVersion {
			return out[i].RequiredFixedVersion < out[j].RequiredFixedVersion
		}
		if out[i].ApplicableRange != out[j].ApplicableRange {
			return out[i].ApplicableRange < out[j].ApplicableRange
		}
		return out[i].AdvisorySourceIdentity < out[j].AdvisorySourceIdentity
	})
	dedup := out[:0]
	for _, req := range out {
		if len(dedup) > 0 && dedup[len(dedup)-1] == req {
			continue
		}
		dedup = append(dedup, req)
	}
	return dedup
}

func advisoryFixToRequirement(fix PackageAdvisoryFix) models.PackageFixRequirement {
	return models.PackageFixRequirement(fix)
}

func parseLegacyAdvisoriesStrict(raw any) ([]PackageAdvisoryFix, bool) {
	if raw == nil {
		return nil, true
	}
	switch typed := raw.(type) {
	case []string:
		return nil, true
	case []any:
		allStrings := true
		for _, item := range typed {
			if _, ok := item.(string); !ok {
				allStrings = false
				break
			}
		}
		if allStrings {
			return nil, true
		}
	}
	fixes, _, valid := parseAdvisoryFixValueStrict(raw)
	if !valid {
		return nil, false
	}
	return fixes, true
}

func evidenceArches(evidence map[string]any) []string {
	if evidence == nil {
		return nil
	}
	raw, exists := evidence["arches"]
	if !exists || raw == nil {
		return nil
	}
	seen := make(map[string]struct{}, 2)
	var out []string
	add := func(s string) {
		a := canonicalText(s)
		if a == "" {
			return
		}
		if _, dup := seen[a]; dup {
			return
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	switch typed := raw.(type) {
	case []string:
		for _, s := range typed {
			add(s)
		}
	case []any:
		for _, item := range typed {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	}
	sort.Strings(out)
	return out
}

func validRequiredFixedVersion(eco, ver string) bool {
	v := strings.TrimSpace(ver)
	if v == "" || v == "0" || v == "*" {
		return false
	}
	if strings.TrimSpace(eco) != "" && SupportedVersionEcosystem(eco) {
		if _, err := pkgversion.CompareEcosystem(eco, v, v); err != nil {
			return false
		}
	}
	return true
}

func validatePackageProofMetadata(evidence map[string]any) (fixComparator string, nonMonotonic bool, fixAvailableFalse bool, invalidReason string) {
	if evidence == nil {
		return "", false, false, ""
	}
	if rawComp, exists := evidence["fix_comparator"]; exists {
		s, ok := rawComp.(string)
		if !ok {
			return "", false, false, "unsupported_version_comparator"
		}
		fixComparator = canonicalText(s)
		if fixComparator != "" && fixComparator != "mixed" && !SupportedVersionEcosystem(fixComparator) {
			return fixComparator, false, false, "unsupported_version_comparator"
		}
	}
	if rawNonMono, exists := evidence["fix_non_monotonic"]; exists {
		b, ok := rawNonMono.(bool)
		if !ok {
			return fixComparator, true, false, "non_monotonic_fix"
		}
		nonMonotonic = b
	}
	if rawAvail, exists := evidence["fix_available"]; exists {
		b, ok := rawAvail.(bool)
		if !ok {
			return fixComparator, nonMonotonic, true, "unresolved_fix"
		}
		if !b {
			fixAvailableFalse = true
		}
	}
	if rawStatus, exists := evidence["fix_status"]; exists {
		if _, ok := rawStatus.(string); !ok {
			return fixComparator, nonMonotonic, fixAvailableFalse, "unresolved_fix"
		}
	}
	if rawFixed, exists := evidence["fixed_version"]; exists {
		if _, ok := rawFixed.(string); !ok {
			return fixComparator, nonMonotonic, fixAvailableFalse, "unresolved_fix"
		}
	}
	return fixComparator, nonMonotonic, fixAvailableFalse, ""
}

func advisoryFixFromMap(raw map[string]any) PackageAdvisoryFix {
	fix, _ := advisoryFixFromMapChecked(raw, false)
	return fix
}

func advisoryFixFromMapChecked(raw map[string]any, strict bool) (PackageAdvisoryFix, bool) {
	if raw == nil {
		return PackageAdvisoryFix{}, false
	}
	readStr := func(keys ...string) (string, bool) {
		val := ""
		seen := false
		for _, k := range keys {
			v, exists := raw[k]
			if !exists {
				continue
			}
			s, ok := v.(string)
			if !ok {
				if strict {
					return "", false
				}
				continue
			}
			trimmed := strings.TrimSpace(s)
			if !seen {
				val = trimmed
				seen = true
			} else if strict && trimmed != val {
				return "", false
			}
		}
		return val, true
	}
	var caseSens bool
	if rawCS, exists := raw["case_sensitive"]; exists {
		if b, ok := rawCS.(bool); ok {
			caseSens = b
		} else if strict {
			return PackageAdvisoryFix{}, false
		}
	}
	advID, ok := readStr("advisory_id", "cve_id", "id", "advisory")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	eco, ok := readStr("ecosystem")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	comp, ok := readStr("comparator", "fix_comparator")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	pkgName, ok := readStr("package_name", "package", "name")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	mgr, ok := readStr("manager")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	arch, ok := readStr("arch")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	imgID, ok := readStr("image_id", "container_image")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	appRange, ok := readStr("applicable_range", "range")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	reqFix, ok := readStr("required_fixed_version", "fixed_version", "fix_version")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	srcID, ok := readStr("advisory_source_identity", "source_identity", "source")
	if !ok {
		return PackageAdvisoryFix{}, false
	}
	return PackageAdvisoryFix{
		AdvisoryID:             advID,
		Ecosystem:              eco,
		Comparator:             comp,
		PackageName:            pkgName,
		CaseSensitive:          caseSens,
		Manager:                mgr,
		Arch:                   arch,
		ImageID:                imgID,
		ApplicableRange:        appRange,
		RequiredFixedVersion:   reqFix,
		AdvisorySourceIdentity: srcID,
	}, true
}

func isJSONNormalizedValue(value any, depth int) bool {
	if depth > maxAdvisoryNormalizeDepth {
		return false
	}
	switch typed := value.(type) {
	case nil, string, bool:
		return true
	case float64:
		return !math.IsNaN(typed) && !math.IsInf(typed, 0)
	case map[string]any:
		return isJSONNormalizedMap(typed, depth+1)
	case []any:
		for _, item := range typed {
			if !isJSONNormalizedValue(item, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isJSONNormalizedMap(m map[string]any, depth int) bool {
	if depth > maxAdvisoryNormalizeDepth {
		return false
	}
	for _, value := range m {
		if !isJSONNormalizedValue(value, depth) {
			return false
		}
	}
	return true
}

func parseAdvisoryFixValue(raw any) []PackageAdvisoryFix {
	fixes, _, _ := parseAdvisoryFixValueChecked(raw, false)
	return fixes
}

func parseAdvisoryFixValueStrict(raw any) ([]PackageAdvisoryFix, bool, bool) {
	return parseAdvisoryFixValueChecked(raw, true)
}

func parseAdvisoryFixValueChecked(raw any, strict bool) ([]PackageAdvisoryFix, bool, bool) {
	if raw == nil {
		if strict {
			return nil, true, false
		}
		return nil, false, true
	}
	switch typed := raw.(type) {
	case []PackageAdvisoryFix:
		if len(typed) == 0 {
			return nil, true, false
		}
		return append([]PackageAdvisoryFix(nil), typed...), true, true
	case []map[string]any:
		if len(typed) == 0 {
			return nil, true, false
		}
		out := make([]PackageAdvisoryFix, 0, len(typed))
		for _, item := range typed {
			if item == nil {
				if strict {
					return nil, true, false
				}
				continue
			}
			fix, ok := advisoryFixFromMapChecked(item, strict)
			if !ok {
				return nil, true, false
			}
			out = append(out, fix)
		}
		if len(out) == 0 {
			return nil, true, false
		}
		return out, true, true
	case map[string]any:
		if len(typed) == 0 {
			return nil, true, false
		}
		fix, ok := advisoryFixFromMapChecked(typed, strict)
		if !ok {
			return nil, true, false
		}
		return []PackageAdvisoryFix{fix}, true, true
	case []any:
		if len(typed) == 0 {
			return nil, true, false
		}
		out := make([]PackageAdvisoryFix, 0, len(typed))
		allMaps := true
		for _, item := range typed {
			if item == nil {
				if strict {
					return nil, true, false
				}
				continue
			}
			mapped, ok := item.(map[string]any)
			if !ok || !isJSONNormalizedMap(mapped, 0) {
				allMaps = false
				break
			}
			if mapped == nil {
				if strict {
					return nil, true, false
				}
				continue
			}
			fix, ok := advisoryFixFromMapChecked(mapped, strict)
			if !ok {
				return nil, true, false
			}
			out = append(out, fix)
		}
		if allMaps {
			if len(out) == 0 {
				return nil, true, false
			}
			return out, true, true
		}
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, true, false
	}
	var generic any
	if err := json.Unmarshal(encoded, &generic); err != nil {
		return nil, true, false
	}
	switch typed := generic.(type) {
	case []any:
		if len(typed) == 0 {
			return nil, true, false
		}
		out := make([]PackageAdvisoryFix, 0, len(typed))
		for _, item := range typed {
			if item == nil {
				if strict {
					return nil, true, false
				}
				continue
			}
			mapped, ok := item.(map[string]any)
			if !ok || mapped == nil {
				return nil, true, false
			}
			fix, ok := advisoryFixFromMapChecked(mapped, strict)
			if !ok {
				return nil, true, false
			}
			out = append(out, fix)
		}
		if len(out) == 0 {
			return nil, true, false
		}
		return out, true, true
	case map[string]any:
		if len(typed) == 0 {
			return nil, true, false
		}
		fix, ok := advisoryFixFromMapChecked(typed, strict)
		if !ok {
			return nil, true, false
		}
		return []PackageAdvisoryFix{fix}, true, true
	}
	return nil, true, false
}

type packageRequirementDefaults struct {
	Ecosystem     string
	Comparator    string
	PackageName   string
	CaseSensitive bool
	Manager       string
	Arch          string
	ImageID       string
}

func applyRequirementDefaults(req models.PackageFixRequirement, defaults packageRequirementDefaults) models.PackageFixRequirement {
	if strings.TrimSpace(req.Ecosystem) == "" {
		req.Ecosystem = defaults.Ecosystem
	}
	if strings.TrimSpace(req.Comparator) == "" {
		req.Comparator = defaults.Comparator
	}
	if defaults.CaseSensitive || analyzer.IsRPMEcosystem(req.Ecosystem) || analyzer.IsRPMEcosystem(req.Manager) || analyzer.IsRPMEcosystem(defaults.Ecosystem) || analyzer.IsRPMEcosystem(defaults.Manager) {
		req.CaseSensitive = true
	}
	if strings.TrimSpace(req.PackageName) == "" {
		req.PackageName = defaults.PackageName
	}
	if strings.TrimSpace(req.Manager) == "" {
		req.Manager = defaults.Manager
	}
	if strings.TrimSpace(req.Arch) == "" {
		req.Arch = defaults.Arch
	}
	if strings.TrimSpace(req.ImageID) == "" {
		req.ImageID = defaults.ImageID
	}
	return normalizeRequirement(req)
}

func requirementConflictsWithTarget(req models.PackageFixRequirement, targetPkg string, targetCaseSens bool, targetEco, targetMgr, targetArch, targetImageID string, isContainer bool) bool {
	if reqMgr, tMgr := canonicalText(req.Manager), canonicalText(targetMgr); reqMgr != "" && tMgr != "" && reqMgr != tMgr {
		return true
	}
	if reqArch, tArch := purl.CanonicalArch(req.Arch), purl.CanonicalArch(targetArch); reqArch != "" && tArch != "" && reqArch != tArch {
		return true
	}
	if reqImg, tImg := canonicalImageID(req.ImageID), canonicalImageID(targetImageID); isContainer && reqImg != "" && tImg != "" && reqImg != tImg {
		return true
	}
	if reqEco, tEco := canonicalText(req.Ecosystem), canonicalText(targetEco); reqEco != "" && tEco != "" {
		tp := canonicalText(models.EcosystemThirdParty)
		if (reqEco == tp) != (tEco == tp) {
			return true
		}
		reqBase := pkgversion.NormalizeEcosystem(reqEco)
		tBase := pkgversion.NormalizeEcosystem(tEco)
		if reqBase != tBase {
			return true
		}
		_, reqRel, reqHasRel := strings.Cut(reqEco, ":")
		_, tRel, tHasRel := strings.Cut(tEco, ":")
		if reqHasRel && tHasRel {
			if reqBase == "alpine" {
				reqRel = strings.TrimPrefix(reqRel, "v")
				tRel = strings.TrimPrefix(tRel, "v")
			}
			if reqRel != tRel {
				return true
			}
		}
	}
	reqPkg := strings.TrimSpace(req.PackageName)
	tPkg := strings.TrimSpace(targetPkg)
	if reqPkg != "" && tPkg != "" {
		sameKernelTrack := false
		if !isContainer && kernelposture.IsKernelImagePackageName(reqPkg) && kernelposture.IsKernelImagePackageName(tPkg) {
			ra, ta := purl.CanonicalArch(req.Arch), purl.CanonicalArch(targetArch)
			if ra == "" {
				ra = ta
			}
			if ta == "" {
				ta = ra
			}
			sameKernelTrack = kernelposture.SameKernelTrack(
				models.PackageInfo{Name: tPkg, Ecosystem: targetEco, Arch: ta},
				models.PackageInfo{Name: reqPkg, Ecosystem: req.Ecosystem, Arch: ra},
			)
		}
		if !sameKernelTrack {
			if req.CaseSensitive || targetCaseSens {
				if reqPkg != tPkg {
					return true
				}
			} else if !strings.EqualFold(reqPkg, tPkg) {
				return true
			}
		}
	}
	return false
}

func normalizedAdvisoryRequirementsForFinding(f models.Finding, target models.CaseTarget) []models.PackageFixRequirement {
	evidence := f.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	manager := canonicalText(evidenceString(evidence, "manager"))
	if manager == "" {
		manager = canonicalText(target.Manager)
	}
	ecosystem := resolveHostFindingEcosystem(evidence, target.Ecosystem, manager, nil)
	caseSensitive := evidenceBool(evidence, "case_disambiguated") || target.CaseSensitive || analyzer.IsRPMEcosystem(ecosystem) || analyzer.IsRPMEcosystem(manager)
	rawPkg := strings.TrimSpace(evidenceString(evidence, "package", "package_name", "name"))
	pkgName := canonicalText(rawPkg)
	if caseSensitive {
		pkgName = rawPkg
		if pkgName == "" {
			pkgName = strings.TrimSpace(target.PackageName)
		}
	} else if pkgName == "" {
		pkgName = canonicalText(target.PackageName)
	}
	arch := canonicalText(evidenceString(evidence, "arch"))
	if arch == "" {
		arch = canonicalText(target.Arch)
	}
	imageID := canonicalImageID(evidenceString(evidence, "image_id", "container_image"))
	if imageID == "" {
		imageID = canonicalImageID(target.ImageID)
	}
	defaults := packageRequirementDefaults{
		Ecosystem:     ecosystem,
		PackageName:   pkgName,
		CaseSensitive: caseSensitive,
		Manager:       manager,
		Arch:          arch,
		ImageID:       imageID,
	}
	reqs := make([]models.PackageFixRequirement, 0)
	if rawFixes, hasFixes := evidence["advisory_fixes"]; hasFixes {
		if fixes, _, valid := parseAdvisoryFixValueStrict(rawFixes); valid {
			for _, fix := range fixes {
				reqs = append(reqs, applyRequirementDefaults(advisoryFixToRequirement(fix), defaults))
			}
		}
	}
	if legacyFixes, ok := parseLegacyAdvisoriesStrict(evidence["advisories"]); ok {
		for _, fix := range legacyFixes {
			reqs = append(reqs, applyRequirementDefaults(advisoryFixToRequirement(fix), defaults))
		}
	}
	return sortAndDedupRequirements(reqs)
}

func freezePackagePredicates(c models.Case, finding models.Finding, idx *snapshotIndex, advisoriesByFinding map[string][]PackageAdvisoryFix) []models.FrozenPredicate {
	predicate := models.FrozenPredicate{
		ID:        predicateID(c.Kind, finding),
		Family:    string(c.Kind),
		FindingID: finding.ID,
		RuleID:    finding.RuleID,
	}
	evidence := finding.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	rawPkgName := strings.TrimSpace(evidenceString(evidence, "package", "package_name", "name"))
	rawEcoHint := evidenceString(evidence, "osv_ecosystem", "ecosystem")
	rawMgrHint := canonicalText(evidenceString(evidence, "manager"))
	if rawMgrHint == "" {
		rawMgrHint = canonicalText(c.Target.Manager)
	}
	caseSensitive := evidenceBool(evidence, "case_disambiguated") || c.Target.CaseSensitive ||
		analyzer.IsRPMEcosystem(rawEcoHint) || analyzer.IsRPMEcosystem(c.Target.Ecosystem) || analyzer.IsRPMEcosystem(rawMgrHint)
	pkgName := canonicalText(rawPkgName)
	if caseSensitive {
		pkgName = rawPkgName
		if pkgName == "" {
			pkgName = strings.TrimSpace(c.Target.PackageName)
		}
	} else if pkgName == "" {
		pkgName = canonicalText(c.Target.PackageName)
	}
	imageID := canonicalImageID(evidenceString(evidence, "image_id", "container_image"))
	if imageID == "" {
		imageID = canonicalImageID(c.Target.ImageID)
	}
	kind := c.Kind
	if kind == "" {
		kind = c.Target.Kind
	}
	var snapEco, snapManager, snapArch string
	if kind == models.CaseKindContainerPackage {
		containerID := canonicalText(evidenceString(evidence, "container_id"))
		containerName := canonicalText(evidenceString(evidence, "container_name", "container"))
		snapEco, snapManager, snapArch = idx.resolveContainerPackageMetadataWithCase(pkgName, imageID, containerID, containerName, caseSensitive)
	} else {
		snapEco, snapManager, snapArch = idx.resolveHostPackageMetadataWithCase(pkgName, caseSensitive)
	}
	manager := canonicalText(evidenceString(evidence, "manager"))
	if manager == "" {
		manager = canonicalText(c.Target.Manager)
	}
	if manager == "" {
		manager = snapManager
	}
	var ecosystem string
	if kind == models.CaseKindContainerPackage {
		ecosystem = canonicalText(evidenceString(evidence, "ecosystem"))
		if ecosystem == "" {
			ecosystem = canonicalText(c.Target.Ecosystem)
		}
		if ecosystem == "" {
			ecosystem = snapEco
		}
	} else {
		fallbackEco := canonicalText(c.Target.Ecosystem)
		if fallbackEco == "" {
			fallbackEco = snapEco
		}
		ecosystem = resolveHostFindingEcosystem(evidence, fallbackEco, manager, idx)
		if ecosystem == "" {
			ecosystem = snapEco
		}
	}
	if !caseSensitive && (analyzer.IsRPMEcosystem(ecosystem) || analyzer.IsRPMEcosystem(manager)) {
		caseSensitive = true
		if rawPkgName != "" {
			pkgName = rawPkgName
		} else if strings.TrimSpace(c.Target.PackageName) != "" {
			pkgName = strings.TrimSpace(c.Target.PackageName)
		}
	}
	multiArches := evidenceArches(evidence)
	archFallback := canonicalText(evidenceString(evidence, "arch"))
	if len(multiArches) > 1 {
		archFallback = ""
	} else {
		if archFallback == "" && len(multiArches) == 1 {
			archFallback = multiArches[0]
		}
		if archFallback == "" {
			archFallback = canonicalText(c.Target.Arch)
		}
		if archFallback == "" {
			archFallback = snapArch
		}
	}

	fixComparator, nonMonotonic, fixAvailableFalse, metaInvalidReason := validatePackageProofMetadata(evidence)
	defaultComparator := fixComparator
	if defaultComparator == "mixed" {
		defaultComparator = ""
	}
	defaults := packageRequirementDefaults{
		Ecosystem:     ecosystem,
		Comparator:    defaultComparator,
		PackageName:   pkgName,
		CaseSensitive: caseSensitive,
		Manager:       manager,
		Arch:          archFallback,
		ImageID:       imageID,
	}
	rawFixes, explicitFixesPresent := evidence["advisory_fixes"]
	explicitFixesValid := true
	if explicitFixesPresent {
		_, _, explicitFixesValid = parseAdvisoryFixValueStrict(rawFixes)
	}
	_, legacyAdvisoriesValid := parseLegacyAdvisoriesStrict(evidence["advisories"])
	explicit := normalizedAdvisoryRequirementsForFinding(finding, c.Target)
	if advisoriesByFinding != nil {
		for _, fix := range advisoriesByFinding[finding.ID] {
			explicit = append(explicit, applyRequirementDefaults(advisoryFixToRequirement(fix), defaults))
		}
	}
	for i := range explicit {
		if kind != models.CaseKindContainerPackage && explicit[i].Ecosystem != "" &&
			explicit[i].Ecosystem != canonicalText(models.EcosystemThirdParty) &&
			!strings.Contains(explicit[i].Ecosystem, ":") &&
			strings.Contains(ecosystem, ":") &&
			pkgversion.NormalizeEcosystem(explicit[i].Ecosystem) == pkgversion.NormalizeEcosystem(ecosystem) {
			explicit[i].Ecosystem = ecosystem
		}
		explicit[i] = applyRequirementDefaults(explicit[i], defaults)
	}
	var multiArchSet map[string]struct{}
	if len(multiArches) > 1 {
		multiArchSet = make(map[string]struct{}, len(multiArches))
		for _, a := range multiArches {
			multiArchSet[purl.CanonicalArch(a)] = struct{}{}
		}
	}
	for _, req := range explicit {
		// Preserve conflicting manager/image_id on frozen predicates for explicit verification reason codes; reject conflicting package/ecosystem/arch identities here.
		if requirementConflictsWithTarget(req, pkgName, caseSensitive, ecosystem, "", archFallback, "", kind == models.CaseKindContainerPackage) {
			return []models.FrozenPredicate{{
				ID:                predicate.ID,
				Family:            predicate.Family,
				FindingID:         predicate.FindingID,
				RuleID:            predicate.RuleID,
				UnsupportedReason: "target_identity_mismatch",
			}}
		}
		if len(multiArchSet) > 0 && req.Arch != "" {
			if _, ok := multiArchSet[purl.CanonicalArch(req.Arch)]; !ok {
				return []models.FrozenPredicate{{
					ID:                predicate.ID,
					Family:            predicate.Family,
					FindingID:         predicate.FindingID,
					RuleID:            predicate.RuleID,
					UnsupportedReason: "target_identity_mismatch",
				}}
			}
		}
	}

	advisorySet := make(map[string]struct{})
	for _, id := range finding.CVEIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			advisorySet[trimmed] = struct{}{}
		}
	}
	for _, id := range evidenceStrings(evidence, "vulnerabilities", "cve_ids", "cveids", "advisories") {
		advisorySet[id] = struct{}{}
	}
	for _, id := range []string{evidenceString(evidence, "cve", "cve_id")} {
		if id != "" {
			advisorySet[id] = struct{}{}
		}
	}
	for _, req := range explicit {
		if req.AdvisoryID != "" {
			advisorySet[req.AdvisoryID] = struct{}{}
		}
	}

	unsupported := func(reason string) []models.FrozenPredicate {
		predicate.UnsupportedReason = reason
		predicate.Package = nil
		return []models.FrozenPredicate{predicate}
	}

	if metaInvalidReason != "" {
		return unsupported(metaInvalidReason)
	}
	if (explicitFixesPresent && !explicitFixesValid) || !legacyAdvisoriesValid {
		return unsupported("unresolved_fix")
	}
	if fixAvailableFalse {
		return unsupported("unresolved_fix")
	}
	fixStatus := canonicalText(evidenceString(evidence, "fix_status"))
	fixedVersion := strings.TrimSpace(evidenceString(evidence, "fixed_version"))
	if fixStatus == "unknown" {
		return unsupported("unresolved_fix")
	}
	if nonMonotonic {
		return unsupported("non_monotonic_fix")
	}
	if fixComparator == "mixed" {
		for _, req := range explicit {
			if strings.TrimSpace(req.Comparator) == "" {
				return unsupported("unsupported_version_comparator")
			}
		}
	}
	reqs := append([]models.PackageFixRequirement(nil), explicit...)
	if len(reqs) == 0 {
		if explicitFixesPresent {
			return unsupported("unresolved_fix")
		}
		if fixComparator == "mixed" {
			return unsupported("unsupported_version_comparator")
		}
		if fixedVersion == "" {
			return unsupported("unresolved_fix")
		}
		if len(advisorySet) > 1 {
			return unsupported("incomplete_advisory_fixes")
		}
		advisoryID := ""
		for id := range advisorySet {
			advisoryID = id
		}
		if advisoryID == "" {
			advisoryID = finding.RuleID
		}
		reqArches := []string{archFallback}
		if len(multiArches) > 1 {
			reqArches = multiArches
		}
		for _, reqArch := range reqArches {
			reqs = append(reqs, normalizeRequirement(models.PackageFixRequirement{
				AdvisoryID:             advisoryID,
				Ecosystem:              ecosystem,
				Comparator:             fixComparator,
				PackageName:            pkgName,
				CaseSensitive:          caseSensitive,
				Manager:                manager,
				Arch:                   reqArch,
				ImageID:                imageID,
				ApplicableRange:        strings.TrimSpace(evidenceString(evidence, "applicable_range")),
				RequiredFixedVersion:   fixedVersion,
				AdvisorySourceIdentity: strings.TrimSpace(evidenceString(evidence, "advisory_source_identity")),
			}))
		}
	} else {
		if len(multiArches) > 1 {
			expanded := make([]models.PackageFixRequirement, 0, len(reqs)*len(multiArches))
			for _, req := range reqs {
				if req.Arch != "" {
					expanded = append(expanded, req)
					continue
				}
				for _, a := range multiArches {
					cp := req
					cp.Arch = a
					expanded = append(expanded, cp)
				}
			}
			reqs = expanded
			coveredByArch := make(map[string]map[string]struct{}, len(reqs))
			for _, req := range reqs {
				if req.AdvisoryID != "" && req.Arch != "" {
					if coveredByArch[req.AdvisoryID] == nil {
						coveredByArch[req.AdvisoryID] = make(map[string]struct{}, len(multiArches))
					}
					coveredByArch[req.AdvisoryID][purl.CanonicalArch(req.Arch)] = struct{}{}
				}
			}
			requiredIDs := advisorySet
			if len(requiredIDs) == 0 {
				requiredIDs = make(map[string]struct{}, len(coveredByArch))
				for id := range coveredByArch {
					requiredIDs[id] = struct{}{}
				}
			}
			for id := range requiredIDs {
				for _, a := range multiArches {
					if _, ok := coveredByArch[id][purl.CanonicalArch(a)]; !ok {
						return unsupported("incomplete_advisory_fixes")
					}
				}
			}
		} else if len(advisorySet) > 1 {
			covered := make(map[string]struct{})
			for _, req := range reqs {
				if req.AdvisoryID != "" {
					covered[req.AdvisoryID] = struct{}{}
				}
			}
			for id := range advisorySet {
				if _, ok := covered[id]; !ok {
					return unsupported("incomplete_advisory_fixes")
				}
			}
		}
	}

	reqs = sortAndDedupRequirements(reqs)
	for _, req := range reqs {
		if req.PackageName == "" {
			return unsupported("unresolved_fix")
		}
		if !SupportedVersionEcosystem(req.Ecosystem) {
			return unsupported("unsupported_ecosystem")
		}
		if req.Comparator != "" && !SupportedVersionEcosystem(req.Comparator) {
			return unsupported("unsupported_version_comparator")
		}
		cmpEco := req.Ecosystem
		if req.Comparator != "" {
			cmpEco = req.Comparator
		}
		if !validRequiredFixedVersion(cmpEco, req.RequiredFixedVersion) {
			return unsupported("unresolved_fix")
		}
	}
	predicate.Package = reqs
	return []models.FrozenPredicate{predicate}
}

func freezePortPredicates(c models.Case, finding models.Finding) []models.FrozenPredicate {
	predicate := models.FrozenPredicate{
		ID:        predicateID(c.Kind, finding),
		Family:    string(c.Kind),
		FindingID: finding.ID,
		RuleID:    finding.RuleID,
	}
	evidence := finding.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	port := finding.Port
	if port == 0 {
		port = evidenceInt(evidence, "port")
	}
	if port == 0 && c.Target.Kind == models.CaseKindPort {
		port = c.Target.Port
	}
	protocol := canonicalProtocol(evidenceString(evidence, "protocol"))
	if protocol == "" && c.Target.Kind == models.CaseKindPort {
		protocol = canonicalProtocol(c.Target.Protocol)
	}
	netNamespace := canonicalText(evidenceString(evidence, "net_namespace"))
	if netNamespace == "" && c.Target.Kind == models.CaseKindPort {
		netNamespace = canonicalText(c.Target.NetNamespace)
	}
	if netNamespace == "" {
		netNamespace = "host"
	}
	rawScope := evidenceString(evidence, "bind_scope")
	var bindScope string
	if rawScope != "" {
		bindScope = NormalizeBindScope(rawScope, evidenceBool(evidence, "public") || canonicalText(rawScope) == "public")
	} else if c.Target.Kind == models.CaseKindPort && canonicalText(c.Target.BindScope) != "" {
		targetScope := canonicalText(c.Target.BindScope)
		bindScope = NormalizeBindScope(targetScope, targetScope == "public")
	} else {
		bindScope = NormalizeBindScope(evidenceString(evidence, "bind_address"), evidenceBool(evidence, "public"))
	}
	if port <= 0 {
		predicate.UnsupportedReason = "invalid_port_predicate"
		return []models.FrozenPredicate{predicate}
	}
	predicate.Port = &models.PortPredicateSpec{
		Protocol:     protocol,
		Port:         port,
		NetNamespace: netNamespace,
		BindScope:    bindScope,
	}
	return []models.FrozenPredicate{predicate}
}

func freezeSSHPredicates(c models.Case, finding models.Finding) []models.FrozenPredicate {
	predicate := models.FrozenPredicate{
		ID:        predicateID(c.Kind, finding),
		Family:    string(c.Kind),
		FindingID: finding.ID,
		RuleID:    finding.RuleID,
	}
	evidence := finding.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	configID := canonicalConfigID(evidenceString(evidence, "config_id"))
	if configID == "sshd" && c.Target.ConfigID != "" {
		configID = canonicalConfigID(c.Target.ConfigID)
	}
	rule := canonicalText(finding.RuleID)
	spec := &models.SSHPredicateSpec{RuleID: finding.RuleID, ConfigID: configID}
	switch rule {
	case analyzer.RuleSSHRootLogin:
		spec.Directive = "permit_root_login"
		spec.Expected = "no|prohibit-password"
	case analyzer.RuleSSHPasswordAuth:
		spec.Directive = "password_authentication"
		spec.Expected = "no"
	case analyzer.RuleSSHEmptyPasswords:
		spec.Directive = "permit_empty_passwords"
		spec.Expected = "no"
	case ruleSSHX11Forward:
		spec.Directive = "x11_forwarding"
		spec.Expected = "no"
	case ruleSSHMaxAuthTries:
		spec.Directive = "max_auth_tries"
		spec.Expected = "<=4"
	case analyzer.RuleCryptoNoPQCKex:
		spec.Directive = "ssh_pqc_kex"
		spec.Expected = "true"
	default:
		predicate.SSH = spec
		predicate.UnsupportedReason = "unsupported_ssh_rule"
		return []models.FrozenPredicate{predicate}
	}
	predicate.SSH = spec
	return []models.FrozenPredicate{predicate}
}

func freezeTLSPredicates(c models.Case, finding models.Finding, policy models.Policy) []models.FrozenPredicate {
	predicate := models.FrozenPredicate{
		ID:        predicateID(c.Kind, finding),
		Family:    string(c.Kind),
		FindingID: finding.ID,
		RuleID:    finding.RuleID,
	}
	evidence := finding.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	source := canonicalText(evidenceString(evidence, "source", "tls_source"))
	if source == "" && c.Target.Kind == models.CaseKindTLS {
		source = canonicalText(c.Target.TLSSource)
	}
	endpoint := canonicalEndpoint(evidenceString(evidence, "target", "endpoint", "tls_endpoint"))
	if endpoint == "" && c.Target.Kind == models.CaseKindTLS {
		endpoint = canonicalEndpoint(c.Target.TLSEndpoint)
	}
	if endpoint == "" {
		endpoint = canonicalEndpoint(finding.Service)
	}
	spec := &models.TLSPredicateSpec{
		Source:   source,
		Endpoint: endpoint,
		RuleID:   finding.RuleID,
	}
	rule := canonicalText(finding.RuleID)
	switch rule {
	case analyzer.RuleTLSLegacyProtocol:
		spec.RequireMinTLS = "TLS 1.2"
	case analyzer.RuleTLSWeakKey:
		spec.RequireNoWeak = true
	case analyzer.RuleCryptoNoPQCKex:
		spec.RequirePQCKex = true
	case analyzer.RuleTLSExpired, analyzer.RuleTLSExpiringSoon, "tls-expiring":
		spec.RequireValid = true
		high := policy.CertHighDays
		warn := policy.CertWarnDays
		if high <= 0 {
			high = 7
		}
		if warn <= 0 {
			warn = 14
		}
		if warn < high {
			warn = high
		}
		spec.MinDaysValid = warn
	case analyzer.RuleTLSSelfSigned:
		spec.RequireValid = true
	default:
		predicate.TLS = spec
		predicate.UnsupportedReason = "unsupported_tls_rule"
		return []models.FrozenPredicate{predicate}
	}
	predicate.TLS = spec
	return []models.FrozenPredicate{predicate}
}

func FreezePredicates(c models.Case, findings []models.Finding, snap *models.Snapshot, advisoriesByFinding map[string][]PackageAdvisoryFix) (models.FrozenPredicateSet, error) {
	return FreezePredicatesWithPolicy(c, findings, snap, advisoriesByFinding, models.Policy{CertWarnDays: 14})
}

func FreezePredicatesWithPolicy(c models.Case, findings []models.Finding, snap *models.Snapshot, advisoriesByFinding map[string][]PackageAdvisoryFix, policy models.Policy) (models.FrozenPredicateSet, error) {
	active := make([]models.Finding, 0, len(findings))
	seen := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		if !activeFinding(finding) {
			continue
		}
		if _, ok := seen[finding.ID]; ok {
			continue
		}
		seen[finding.ID] = struct{}{}
		active = append(active, finding)
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i].ID != active[j].ID {
			return active[i].ID < active[j].ID
		}
		return active[i].RuleID < active[j].RuleID
	})
	if len(active) == 0 {
		return models.FrozenPredicateSet{}, errors.New("no active findings to freeze predicates from")
	}
	kind := c.Kind
	if kind == "" {
		kind = c.Target.Kind
	}
	if !models.ValidCaseKind(kind) {
		return models.FrozenPredicateSet{}, fmt.Errorf("invalid case kind %q", kind)
	}
	out := models.FrozenPredicateSet{
		Version:  CurrentPredicateVersion,
		CaseKind: kind,
	}
	var snapIdx *snapshotIndex
	if snap != nil && (kind == models.CaseKindPackage || kind == models.CaseKindContainerPackage) {
		snapIdx = newSnapshotIndex(snap)
	}
	for _, finding := range active {
		switch kind {
		case models.CaseKindPackage, models.CaseKindContainerPackage:
			c.Kind = kind
			out.Predicates = append(out.Predicates, freezePackagePredicates(c, finding, snapIdx, advisoriesByFinding)...)
		case models.CaseKindPort:
			out.Predicates = append(out.Predicates, freezePortPredicates(c, finding)...)
		case models.CaseKindSSH:
			out.Predicates = append(out.Predicates, freezeSSHPredicates(c, finding)...)
		case models.CaseKindTLS:
			out.Predicates = append(out.Predicates, freezeTLSPredicates(c, finding, policy)...)
		default:
			out.Predicates = append(out.Predicates, models.FrozenPredicate{
				ID:                predicateID(models.CaseKindFallback, finding),
				Family:            string(models.CaseKindFallback),
				FindingID:         finding.ID,
				RuleID:            finding.RuleID,
				UnsupportedReason: "unsupported_case_family",
			})
		}
	}
	sort.Slice(out.Predicates, func(i, j int) bool {
		if out.Predicates[i].ID != out.Predicates[j].ID {
			return out.Predicates[i].ID < out.Predicates[j].ID
		}
		return out.Predicates[i].Family < out.Predicates[j].Family
	})
	encoded, err := json.Marshal(out)
	if err != nil {
		return models.FrozenPredicateSet{}, fmt.Errorf("marshal frozen predicates: %w", err)
	}
	if len(encoded) > models.MaxCasePredicatesJSONBytes {
		return models.FrozenPredicateSet{}, fmt.Errorf("frozen predicates JSON exceeds %d bytes", models.MaxCasePredicatesJSONBytes)
	}
	return out, nil
}
