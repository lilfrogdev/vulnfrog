package cases

import (
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/kernelposture"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

func ecosystemMatches(required, installed string) bool {
	req := canonicalText(required)
	pkg := canonicalText(installed)
	if req == pkg {
		return true
	}
	if req != "" && !isGenericPackageEcosystem(req) && isGenericPackageEcosystem(pkg) {
		return false
	}
	tp := canonicalText(models.EcosystemThirdParty)
	if req == tp || pkg == tp {
		return false
	}
	reqBase := pkgversion.NormalizeEcosystem(req)
	pkgBase := pkgversion.NormalizeEcosystem(pkg)
	if reqBase == "" || pkgBase == "" || reqBase != pkgBase {
		return false
	}
	_, reqRel, reqHasRel := strings.Cut(req, ":")
	_, pkgRel, pkgHasRel := strings.Cut(pkg, ":")
	if !reqHasRel {
		return true
	}
	if !pkgHasRel {
		return false
	}
	if reqBase == "alpine" {
		reqRel = strings.TrimPrefix(reqRel, "v")
		pkgRel = strings.TrimPrefix(pkgRel, "v")
	}
	return reqRel == pkgRel
}

func isGenericPackageEcosystem(eco string) bool {
	base, _, _ := strings.Cut(canonicalText(eco), ":")
	switch base {
	case "", "linux", "dpkg", "apt", "deb", "rpm", "dnf", "yum", "zypper", "apk":
		return true
	}
	return false
}

func ecosystemIncompatible(required, installed string) bool {
	req := canonicalText(required)
	pkg := canonicalText(installed)
	if req == "" || pkg == "" || isGenericPackageEcosystem(pkg) {
		return false
	}
	if req == pkg {
		return false
	}
	tp := canonicalText(models.EcosystemThirdParty)
	if req == tp || pkg == tp {
		return true
	}
	reqBase := pkgversion.NormalizeEcosystem(req)
	pkgBase := pkgversion.NormalizeEcosystem(pkg)
	if reqBase == "" || pkgBase == "" || reqBase != pkgBase {
		return true
	}
	_, reqRel, reqHasRel := strings.Cut(req, ":")
	_, pkgRel, pkgHasRel := strings.Cut(pkg, ":")
	if reqHasRel && pkgHasRel {
		if reqBase == "alpine" {
			reqRel = strings.TrimPrefix(reqRel, "v")
			pkgRel = strings.TrimPrefix(pkgRel, "v")
		}
		return reqRel != pkgRel
	}
	return false
}

func packageAmbiguityReason(req models.PackageFixRequirement, name, ecosystem, manager, arch, expectedManager string) string {
	if req.CaseSensitive {
		if strings.TrimSpace(name) != strings.TrimSpace(req.PackageName) {
			return ""
		}
	} else if canonicalText(name) != canonicalText(req.PackageName) {
		return ""
	}
	pkgMgr := canonicalText(manager)
	if expectedManager != "" && pkgMgr != "" && pkgMgr != expectedManager {
		return ""
	}
	pkgArch := purl.CanonicalArch(arch)
	if req.Arch != "" && pkgArch != "" && pkgArch != purl.CanonicalArch(req.Arch) {
		return ""
	}
	if ecosystemIncompatible(req.Ecosystem, ecosystem) {
		return ""
	}
	if expectedManager != "" && pkgMgr == "" {
		return "ambiguous_package_manager"
	}
	if canonicalText(req.Ecosystem) != "" && !ecosystemMatches(req.Ecosystem, ecosystem) {
		return "ambiguous_package_identity"
	}
	if req.Arch != "" && pkgArch == "" {
		return "ambiguous_package_identity"
	}
	return ""
}

func packageMatches(req models.PackageFixRequirement, name, ecosystem, arch string) bool {
	if req.CaseSensitive {
		if strings.TrimSpace(name) != strings.TrimSpace(req.PackageName) {
			return false
		}
	} else if canonicalText(name) != canonicalText(req.PackageName) {
		return false
	}
	if !ecosystemMatches(req.Ecosystem, ecosystem) {
		return false
	}
	if req.Arch != "" && purl.CanonicalArch(arch) != purl.CanonicalArch(req.Arch) {
		return false
	}
	return true
}

func validateContainerInventory(facts models.SnapshotFacts) string {
	type namedContainer struct {
		id, imageID, image string
	}
	seenIDs := make(map[string]struct{}, len(facts.Docker.Containers))
	seenNames := make(map[string]namedContainer, len(facts.Docker.Containers))
	for _, container := range facts.Docker.Containers {
		id := canonicalText(container.ID)
		name := canonicalText(container.Name)
		imageID := canonicalImageID(container.ImageID)
		image := canonicalText(container.Image)
		if id != "" {
			if _, duplicate := seenIDs[id]; duplicate {
				return "ambiguous_container_inventory"
			}
			seenIDs[id] = struct{}{}
		}
		if name != "" {
			if prior, duplicate := seenNames[name]; duplicate {
				if prior.id != id || prior.imageID != imageID || prior.image != image {
					return "ambiguous_container_inventory"
				}
			} else {
				seenNames[name] = namedContainer{id: id, imageID: imageID, image: image}
			}
		}
	}
	return ""
}

func matchContainerPackage(expectedImageID string, pkg models.ContainerPackageInfo, idx *snapshotIndex) (bool, string) {
	target := canonicalImageID(expectedImageID)
	pkgID := canonicalText(pkg.ContainerID)
	pkgName := canonicalText(pkg.ContainerName)
	if pkgID == "" && pkgName == "" {
		return false, "unattributed_container_package"
	}
	if idx == nil {
		idx = newSnapshotIndexFromFacts(models.SnapshotFacts{})
	}
	if pkgID != "" {
		if pkgName != "" {
			for _, i := range idx.containerIndicesByName(pkgName) {
				if canonicalText(idx.facts.Docker.Containers[i].ID) != pkgID {
					return false, "container_identity_mismatch"
				}
			}
		}
		matched := idx.containerIndicesByID(pkgID)
		if len(matched) == 0 {
			return false, unresolvedContainerPackageReason(pkg, target)
		}
		match := idx.facts.Docker.Containers[matched[len(matched)-1]]
		if pkgName != "" && canonicalText(match.Name) != pkgName {
			return false, "container_identity_mismatch"
		}
		if skip, errReason := containerPackageImageConflict(pkg, match, target); errReason != "" {
			return false, errReason
		} else if skip {
			return false, ""
		}
		return true, ""
	}
	candidates := idx.containerIndicesByName(pkgName)
	if len(candidates) == 0 {
		return false, unresolvedContainerPackageReason(pkg, target)
	}
	if len(candidates) > 1 {
		return false, "ambiguous_container_mapping"
	}
	if skip, errReason := containerPackageImageConflict(pkg, idx.facts.Docker.Containers[candidates[0]], target); errReason != "" {
		return false, errReason
	} else if skip {
		return false, ""
	}
	return true, ""
}

func unresolvedContainerPackageReason(pkg models.ContainerPackageInfo, target string) string {
	if isContainerImageDigest(pkg.Image) && target != "" && canonicalImageID(pkg.Image) != canonicalImageID(target) {
		return ""
	}
	return "unresolved_container_package"
}

func containerPackageImageConflict(pkg models.ContainerPackageInfo, container models.DockerContainer, expectedImageID string) (bool, string) {
	if pkgName := canonicalText(pkg.ContainerName); pkgName != "" && canonicalText(container.Name) != "" && pkgName != canonicalText(container.Name) {
		return false, "container_identity_mismatch"
	}
	if pkgImage := canonicalText(pkg.Image); pkgImage != "" {
		if isContainerImageDigest(pkgImage) {
			if canonicalImageID(pkgImage) != canonicalImageID(container.ImageID) {
				return false, "container_identity_mismatch"
			}
		} else if containerImage := canonicalText(container.Image); containerImage != "" && pkgImage != containerImage &&
			canonicalImageID(pkg.Image) != canonicalImageID(container.ImageID) {
			return false, "container_identity_mismatch"
		}
	}
	if !isContainerImageDigest(expectedImageID) || !isContainerImageDigest(container.ImageID) {
		return false, "container_identity_mismatch"
	}
	if canonicalImageID(container.ImageID) != canonicalImageID(expectedImageID) {
		if canonicalText(container.State) == "running" {
			return true, ""
		}
		return false, "container_identity_mismatch"
	}
	return false, ""
}

func effectivePackageRequirement(req models.PackageFixRequirement, target models.CaseTarget) models.PackageFixRequirement {
	effReq := req
	if target.CaseSensitive || analyzer.IsRPMEcosystem(target.Ecosystem) || analyzer.IsRPMEcosystem(target.Manager) || analyzer.IsRPMEcosystem(effReq.Ecosystem) || analyzer.IsRPMEcosystem(effReq.Manager) {
		effReq.CaseSensitive = true
	}
	if strings.TrimSpace(effReq.Arch) == "" && strings.TrimSpace(target.Arch) != "" {
		effReq.Arch = canonicalText(target.Arch)
	}
	if tEco := canonicalText(target.Ecosystem); tEco != "" {
		rEco := canonicalText(effReq.Ecosystem)
		if rEco == "" || (strings.Contains(tEco, ":") && !strings.Contains(rEco, ":") && pkgversion.NormalizeEcosystem(rEco) == pkgversion.NormalizeEcosystem(tEco)) {
			effReq.Ecosystem = tEco
		}
	}
	return effReq
}

func evaluatePackagePredicate(pred models.FrozenPredicate, family string, in VerificationInput, obs FreshEvidenceObservation, idx *snapshotIndex) models.VerificationResult {
	c := in.Case
	if len(pred.Package) == 0 {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unresolved_fix"}
	}
	if obs.OSVFailed {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "osv_unavailable"}
	}
	if idx == nil {
		idx = newSnapshotIndexFromFacts(obs.Facts)
	}
	reqs := append([]models.PackageFixRequirement(nil), pred.Package...)
	sort.Slice(reqs, func(i, j int) bool {
		if reqs[i].AdvisoryID != reqs[j].AdvisoryID {
			return reqs[i].AdvisoryID < reqs[j].AdvisoryID
		}
		if reqs[i].Ecosystem != reqs[j].Ecosystem {
			return reqs[i].Ecosystem < reqs[j].Ecosystem
		}
		if reqs[i].Comparator != reqs[j].Comparator {
			return reqs[i].Comparator < reqs[j].Comparator
		}
		if reqs[i].PackageName != reqs[j].PackageName {
			return reqs[i].PackageName < reqs[j].PackageName
		}
		if reqs[i].Arch != reqs[j].Arch {
			return reqs[i].Arch < reqs[j].Arch
		}
		return reqs[i].RequiredFixedVersion < reqs[j].RequiredFixedVersion
	})
	ambiguous := false
	refs := make([]models.EvidenceRef, 0)
	var kernelAssessment kernelposture.Assessment
	kernelAssessed := false
	for _, req := range reqs {
		cmpEco := req.Ecosystem
		if strings.TrimSpace(req.Comparator) != "" {
			cmpEco = req.Comparator
		}
		if !SupportedVersionEcosystem(req.Ecosystem) || !SupportedVersionEcosystem(cmpEco) {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_version_comparator"}
		}
		if strings.TrimSpace(req.PackageName) == "" || !validRequiredFixedVersion(cmpEco, req.RequiredFixedVersion) {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unresolved_fix"}
		}
		versions := make(map[string]struct{})
		reqManager := canonicalText(req.Manager)
		targetManager := canonicalText(c.Target.Manager)
		managerMismatch := reqManager != "" && targetManager != "" && reqManager != targetManager
		if family != string(models.CaseKindContainerPackage) {
			if c.Kind != models.CaseKindPackage || canonicalImageID(req.ImageID) != "" || canonicalImageID(c.Target.ImageID) != "" {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "container_target_mismatch"}, refs)
			}
			if managerMismatch {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_manager_mismatch"}, refs)
			}
		}
		if requirementConflictsWithTarget(req, c.Target.PackageName, c.Target.CaseSensitive || analyzer.IsRPMEcosystem(c.Target.Ecosystem) || analyzer.IsRPMEcosystem(c.Target.Manager), c.Target.Ecosystem, c.Target.Manager, c.Target.Arch, c.Target.ImageID, family == string(models.CaseKindContainerPackage)) {
			reason := "target_identity_mismatch"
			if family == string(models.CaseKindContainerPackage) &&
				canonicalImageID(req.ImageID) != "" && canonicalImageID(c.Target.ImageID) != "" &&
				canonicalImageID(req.ImageID) != canonicalImageID(c.Target.ImageID) {
				reason = "container_identity_mismatch"
			} else if managerMismatch {
				reason = "package_manager_mismatch"
			}
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: reason}, refs)
		}
		effReq := effectivePackageRequirement(req, c.Target)
		if family != string(models.CaseKindContainerPackage) && kernelposture.IsKernelImagePackageName(req.PackageName) {
			if in.Change.DeployedMs == nil || obs.Facts.Host.KernelObservation == nil ||
				obs.Facts.Host.KernelObservation.ObservedAt == nil || obs.Facts.Host.KernelObservation.ObservedAt.IsZero() ||
				obs.Facts.Host.KernelObservation.ObservedAt.UnixMilli() < *in.Change.DeployedMs {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "predeployment_kernel_observation"}, refs)
			}
			if !kernelAssessed {
				nested := obs.Facts.Host.KernelObservation
				atIngest, _ := models.EvaluateResourceObservation(nested, obs.SnapshotIngestedAt, in.FreshnessBudget, in.ClockSkewTolerance, true)
				atEval, _ := models.EvaluateResourceObservation(nested, in.Now, in.FreshnessBudget+in.ClockSkewTolerance, in.ClockSkewTolerance, true)
				if atIngest != models.ObservationStatePresent || atEval != models.ObservationStatePresent {
					return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "running_kernel_unverified"}, refs)
				}
				kernelAssessment = kernelposture.Evaluate(models.Host{ID: obs.HostID}, obs.Facts, obs.SnapshotIngestedAt, nil)
				kernelAssessed = true
			}
			assessment := kernelAssessment
			if assessment.RebootObservation.State == models.ObservationStateUnknown || assessment.RunningPackage == nil {
				reason := "running_kernel_unverified"
				if assessment.Livepatched {
					reason = "kernel_livepatched"
				} else if assessment.RebootObservation.Reason == models.ObservationReasonAmbiguous {
					reason = "running_kernel_ambiguous"
				}
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: reason}, refs)
			}
			running := *assessment.RunningPackage
			runningEco := analyzer.NormalizeHostPackageEcosystem(running, obs.Facts.Host)
			expectedManager := reqManager
			if expectedManager == "" {
				expectedManager = targetManager
			}
			if expectedManager != "" && canonicalText(running.Manager) != expectedManager {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_manager_mismatch"}, refs)
			}
			reqArch := effReq.Arch
			if reqArch == "" {
				reqArch = c.Target.Arch
			}
			exact := packageMatches(effReq, running.Name, runningEco, running.Arch)
			if !exact {
				trackArch := reqArch
				if trackArch == "" {
					trackArch = running.Arch
				}
				reqPkg := models.PackageInfo{Name: effReq.PackageName, Ecosystem: effReq.Ecosystem, Arch: trackArch}
				exact = kernelposture.SameKernelTrack(reqPkg, running) && ecosystemMatches(effReq.Ecosystem, runningEco)
			}
			if !exact {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "running_kernel_mismatch"}, refs)
			}
			ref := makeEvidenceRef("kernel", "host", canonicalText(running.Name),
				strings.TrimSpace(obs.Facts.Host.Kernel),
				strings.TrimSpace(obs.Facts.Host.KernelBuild),
				canonicalText(running.Name), strings.TrimSpace(running.Version))
			refs = append(refs, ref)
			cmp, err := CompareEcosystemVersion(cmpEco, running.Version, req.RequiredFixedVersion)
			if err != nil {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_version_comparator"}, refs)
			}
			if cmp < 0 {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "running_kernel_below_fix"}, refs)
			}
			continue
		}
		if family == string(models.CaseKindContainerPackage) {
			reqImageID := canonicalImageID(req.ImageID)
			targetImageID := canonicalImageID(c.Target.ImageID)
			if reqImageID != "" && targetImageID != "" && reqImageID != targetImageID {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "container_identity_mismatch"}, refs)
			}
			expectedImageID := reqImageID
			if expectedImageID == "" {
				expectedImageID = targetImageID
			}
			if expectedImageID == "" {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "missing_container_image_id"}, refs)
			}
			if !isContainerImageDigest(expectedImageID) {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_container_image_id"}, refs)
			}
			if managerMismatch {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_manager_mismatch"}, refs)
			}
			expectedManager := reqManager
			if expectedManager == "" {
				expectedManager = targetManager
			}
			if reason := idx.containerInventoryError(); reason != "" {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: reason}, refs)
			}
			hasUnattributed := idx.hasUnattributedContainerPackages()
			matchedPkgs := make([]int, 0)
			visitPkg := func(pkgIdx int) string {
				pkg := idx.facts.ContainerPackages[pkgIdx]
				if hasUnattributed && canonicalText(pkg.ContainerID) == "" && canonicalText(pkg.ContainerName) == "" {
					return "unattributed_container_package"
				}
				if ambReason := packageAmbiguityReason(effReq, pkg.Name, pkg.Ecosystem, pkg.Manager, pkg.Arch, expectedManager); ambReason != "" {
					matched, reason := matchContainerPackage(expectedImageID, pkg, idx)
					if reason != "" {
						return reason
					}
					if matched {
						return ambReason
					}
					return ""
				}
				if expectedManager != "" && canonicalText(pkg.Manager) != expectedManager {
					return ""
				}
				if !packageMatches(effReq, pkg.Name, pkg.Ecosystem, pkg.Arch) {
					return ""
				}
				matched, reason := matchContainerPackage(expectedImageID, pkg, idx)
				if reason != "" {
					return reason
				}
				if matched {
					matchedPkgs = append(matchedPkgs, pkgIdx)
				}
				return ""
			}
			if hasUnattributed {
				for pkgIdx := range idx.facts.ContainerPackages {
					if reason := visitPkg(pkgIdx); reason != "" {
						return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: reason}, refs)
					}
				}
			} else {
				for _, pkgIdx := range idx.containerPackageIndicesByName(canonicalText(req.PackageName)) {
					if reason := visitPkg(pkgIdx); reason != "" {
						return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: reason}, refs)
					}
				}
			}
			if expectedManager == "" && len(matchedPkgs) > 1 {
				managers := make(map[string]struct{})
				matchedVersions := make(map[string]struct{})
				for _, pkgIdx := range matchedPkgs {
					pkg := idx.facts.ContainerPackages[pkgIdx]
					managers[canonicalText(pkg.Manager)] = struct{}{}
					matchedVersions[strings.TrimSpace(pkg.Version)] = struct{}{}
				}
				if len(managers) > 1 && len(matchedVersions) > 1 {
					return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ambiguous_package_manager"}, refs)
				}
			}
			for _, pkgIdx := range matchedPkgs {
				pkg := idx.facts.ContainerPackages[pkgIdx]
				versions[strings.TrimSpace(pkg.Version)] = struct{}{}
				refs = append(refs, makeEvidenceRef("package", "container_packages", canonicalText(pkg.Name),
					"container_package", canonicalText(pkg.ContainerID), canonicalText(pkg.ContainerName),
					canonicalText(pkg.Image), canonicalText(pkg.Name), strings.TrimSpace(pkg.Version),
					canonicalText(pkg.Ecosystem), canonicalText(pkg.Arch), canonicalText(pkg.Manager)))
			}
		} else {
			expectedManager := reqManager
			if expectedManager == "" {
				expectedManager = targetManager
			}
			matched := make([]int, 0)
			ambiguousReason := ""
			for _, pkgIdx := range idx.hostPackageIndices(canonicalText(effReq.PackageName)) {
				pkg := idx.facts.Packages[pkgIdx]
				rawEco := strings.TrimSpace(pkg.Ecosystem)
				pkgEco := analyzer.NormalizeHostPackageEcosystem(pkg, obs.Facts.Host)
				ambEco := analyzer.ResolveConcreteHostPackageEcosystem(pkg, obs.Facts.Host)
				if rawEco != "" && isGenericPackageEcosystem(rawEco) {
					ambEco = rawEco
				}
				if ambReason := packageAmbiguityReason(effReq, pkg.Name, ambEco, pkg.Manager, pkg.Arch, expectedManager); ambReason != "" {
					if ambiguousReason == "" || ambReason == "ambiguous_package_manager" {
						ambiguousReason = ambReason
					}
					continue
				}
				if expectedManager != "" && canonicalText(pkg.Manager) != expectedManager {
					continue
				}
				if !packageMatches(effReq, pkg.Name, pkgEco, pkg.Arch) {
					continue
				}
				matched = append(matched, pkgIdx)
			}
			if ambiguousReason != "" {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: ambiguousReason}, refs)
			}
			if expectedManager == "" && len(matched) > 1 {
				managers := make(map[string]struct{})
				matchedVersions := make(map[string]struct{})
				for _, pkgIdx := range matched {
					pkg := idx.facts.Packages[pkgIdx]
					managers[canonicalText(pkg.Manager)] = struct{}{}
					matchedVersions[strings.TrimSpace(pkg.Version)] = struct{}{}
				}
				if len(managers) > 1 && len(matchedVersions) > 1 {
					return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ambiguous_package_manager"}, refs)
				}
			}
			for _, pkgIdx := range matched {
				pkg := idx.facts.Packages[pkgIdx]
				versions[strings.TrimSpace(pkg.Version)] = struct{}{}
				refs = append(refs, makeEvidenceRef("package", "packages", canonicalText(pkg.Name),
					"package", canonicalText(pkg.Name), strings.TrimSpace(pkg.Version),
					canonicalText(pkg.Ecosystem), canonicalText(pkg.Arch), canonicalText(pkg.Manager)))
			}
		}
		if len(versions) == 0 {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_absent_not_proven"}
		}
		sortedVersions := make([]string, 0, len(versions))
		for version := range versions {
			sortedVersions = append(sortedVersions, version)
		}
		sort.Strings(sortedVersions)
		below := false
		for _, version := range sortedVersions {
			if version == "" {
				return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_version_missing"}
			}
			cmp, err := CompareEcosystemVersion(cmpEco, version, req.RequiredFixedVersion)
			if err != nil {
				return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_version_comparator"}
			}
			if cmp < 0 {
				below = true
			}
		}
		if below {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "package_version_below_fix"}, refs)
		}
		if len(sortedVersions) > 1 {
			ambiguous = true
		}
	}
	if ambiguous {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ambiguous_package_identity"}, refs)
	}
	return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
}
