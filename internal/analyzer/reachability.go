package analyzer

import (
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	reachabilityReasonMissingSnapshot      = "missing_snapshot"
	reachabilityReasonCoverageUnavailable  = "loaded_libraries_coverage_unavailable"
	reachabilityReasonCoveragePartial      = "loaded_libraries_coverage_partial"
	reachabilityReasonSONAMEOnly           = "soname_only_unverified_ownership"
	reachabilityReasonNotObserved          = "not_observed_in_complete_runtime_scope"
	reachabilityReasonPackagesUnverified   = "packages_collector_not_authoritative"
	reachabilityReasonMissingTarget        = "missing_package_target"
	reachabilityReasonStale                = "stale_loaded_libraries_evidence"
	reachabilityReasonDeleted              = "deleted_library_mapping_unverified"
	reachabilityReasonVersionMismatch      = "package_version_mismatch_unverified"
	reachabilityReasonUnverifiedPID        = "unverified_process_identity"
	reachabilityReasonUnverifiedProv       = "unverified_ownership_provenance"
	reachabilityReasonAmbiguousOwnership   = "ambiguous_loaded_library_ownership"
	reachabilityReasonMissingReferenceTime = "missing_reference_time"
	reachabilityReasonFutureTimestamp      = "collector_timestamp_in_future"
	reachabilityReasonStalePackages        = "stale_packages_evidence"
	reachabilityReasonUnsupportedPkgCover  = "unsupported_package_coverage_version"
)

type ReachabilityRequest struct {
	Snapshot       *models.Snapshot
	PackageName    string
	PackageVersion string
	Architecture   string
	Service        string
	Ports          []int
	Exposed        bool
	RuntimeSignals []models.RuntimeEvent
	Now            time.Time
	Index          *reachabilityIndex
}

type reachabilityIndex struct {
	fwIdx         firewallIndex
	packages      map[string][]models.PackageInfo
	portsByPID    map[int][]models.ListeningSocket
	libsByPackage map[string][]models.LoadedLibrary
	unnamedLibs   []models.LoadedLibrary
	sonameLibs    []models.LoadedLibrary
}

func newReachabilityIndex(facts models.SnapshotFacts) *reachabilityIndex {
	x := &reachabilityIndex{
		fwIdx:         newFirewallIndex(facts.Firewall),
		packages:      make(map[string][]models.PackageInfo),
		portsByPID:    make(map[int][]models.ListeningSocket),
		libsByPackage: make(map[string][]models.LoadedLibrary),
	}
	addPkg := func(name, version, arch string) {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			return
		}
		x.packages[key] = append(x.packages[key], models.PackageInfo{Name: name, Version: version, Arch: arch})
	}
	for _, pkg := range facts.Packages {
		addPkg(pkg.Name, pkg.Version, pkg.Arch)
	}
	for _, socket := range facts.Ports {
		if socket.PID > 0 {
			x.portsByPID[socket.PID] = append(x.portsByPID[socket.PID], socket)
		}
	}
	for _, lib := range facts.LoadedLibraries {
		key := strings.ToLower(strings.TrimSpace(lib.PackageName))
		if strings.EqualFold(strings.TrimSpace(lib.Provenance), "elf_soname_only") {
			x.sonameLibs = append(x.sonameLibs, lib)
		}
		if key == "" {
			x.unnamedLibs = append(x.unnamedLibs, lib)
			continue
		}
		x.libsByPackage[key] = append(x.libsByPackage[key], lib)
	}
	return x
}

func (x *reachabilityIndex) packageLookup(name string) (version, arch string) {
	if x == nil {
		return "", ""
	}
	for _, pkg := range x.packages[strings.ToLower(strings.TrimSpace(name))] {
		return pkg.Version, pkg.Arch
	}
	return "", ""
}

func (x *reachabilityIndex) packagePresent(name, arch string) bool {
	if x == nil {
		return false
	}
	for _, pkg := range x.packages[strings.ToLower(strings.TrimSpace(name))] {
		if archCompatible(pkg.Arch, arch) {
			return true
		}
	}
	return false
}

func (x *reachabilityIndex) packageHasMultipleVersions(name string) bool {
	if x == nil {
		return false
	}
	first := ""
	for _, pkg := range x.packages[strings.ToLower(strings.TrimSpace(name))] {
		version := strings.TrimSpace(pkg.Version)
		if version == "" {
			continue
		}
		if first == "" {
			first = version
			continue
		}
		if !strings.EqualFold(first, version) {
			return true
		}
	}
	return false
}

func EvaluateReachability(req ReachabilityRequest) models.ReachabilityDecision {
	decision := models.ReachabilityDecision{
		VerdictVersion: models.ReachabilityVerdictVersion,
		Coverage:       models.ReachabilityCoverageUnavailable,
		State:          models.Unknown,
		HighestStage:   models.ReachabilityStageDeclared,
	}
	if req.Snapshot == nil {
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonMissingSnapshot, reachabilityReasonCoverageUnavailable)
		return decision
	}

	snap := req.Snapshot
	facts := snap.Facts
	rawLib, hasRawLib := facts.RawCollectorReport("loaded_libraries")
	decision.ObservedAt = reachabilityObservedAt(snap, rawLib, hasRawLib)
	decision.Coverage = loadedLibrariesCoverage(facts)

	target := strings.TrimSpace(req.PackageName)
	if target == "" {
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonMissingTarget)
		if decision.Coverage == models.ReachabilityCoverageUnavailable {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoverageUnavailable)
		}
		return decision
	}

	idx := req.Index
	if idx == nil {
		idx = newReachabilityIndex(facts)
	}
	if idx.packagePresent(target, req.Architecture) {
		decision.HighestStage = models.ReachabilityStagePresent
	}

	now := req.Now
	rawPkgs, hasRawPkgs := facts.RawCollectorReport("packages")
	packagesAuthoritative := rawCollectorComplete(facts, "packages")
	if hasRawPkgs && !validCoverageVersion(rawPkgs.CoverageVersion) {
		decision.State = models.Unknown
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonUnsupportedPkgCover)
		switch decision.Coverage {
		case models.ReachabilityCoverageUnavailable:
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoverageUnavailable)
		case models.ReachabilityCoveragePartial:
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoveragePartial)
		}
		return decision
	}

	if loadedLibrariesStale(snap, rawLib, hasRawLib, now) {
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonStale)
		if decision.Coverage == models.ReachabilityCoverageUnavailable {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoverageUnavailable)
		} else if decision.Coverage == models.ReachabilityCoveragePartial {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoveragePartial)
		}
		if !packagesAuthoritative {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
		}
		return decision
	}
	if !now.IsZero() && (reportTimestampFuture(rawLib, hasRawLib, now) || reportTimestampFuture(rawPkgs, hasRawPkgs, now)) {
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonFutureTimestamp)
		if decision.Coverage == models.ReachabilityCoverageUnavailable {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoverageUnavailable)
		} else if decision.Coverage == models.ReachabilityCoveragePartial {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoveragePartial)
		}
		if !packagesAuthoritative {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
		}
		return decision
	}
	if !now.IsZero() && packagesFreshnessStale(rawPkgs, hasRawPkgs, now) {
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonStalePackages)
		if decision.Coverage == models.ReachabilityCoverageUnavailable {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoverageUnavailable)
		} else if decision.Coverage == models.ReachabilityCoveragePartial {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoveragePartial)
		}
		if !packagesAuthoritative {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
		}
		return decision
	}

	rawLibUsable := hasRawLib && rawLoadedReportUsable(rawLib)
	var matched []models.LoadedLibrary
	sonameOnly := false
	rejectedProvenance := false
	deletedRejected := false
	versionMismatch := false
	unverifiedPID := false
	ambiguousMatch := false

	consider := func(lib models.LoadedLibrary) {
		if !strings.EqualFold(strings.TrimSpace(lib.PackageName), target) {
			return
		}
		if lib.Deleted {
			deletedRejected = true
			return
		}
		if !verifiedOwnershipProvenance(lib.Provenance) {
			rejectedProvenance = true
			if isSonameOnlyProvenance(lib.Provenance) {
				sonameOnly = true
			}
			return
		}
		if req.PackageVersion != "" {
			if strings.TrimSpace(lib.Version) == "" {
				ambiguousMatch = true
				return
			}
			if !strings.EqualFold(strings.TrimSpace(lib.Version), strings.TrimSpace(req.PackageVersion)) {
				versionMismatch = true
				return
			}
		}
		if req.Architecture != "" && strings.TrimSpace(lib.Architecture) == "" {
			ambiguousMatch = true
			return
		}
		if !archCompatible(lib.Architecture, req.Architecture) {
			return
		}
		if lib.PID <= 0 || lib.ProcessStart == 0 {
			unverifiedPID = true
			return
		}
		if !rawLibUsable {
			return
		}
		matched = append(matched, lib)
	}
	for _, lib := range idx.libsByPackage[strings.ToLower(target)] {
		consider(lib)
	}
	for _, lib := range idx.unnamedLibs {
		if !strings.EqualFold(strings.TrimSpace(lib.PackageName), target) {
			if sonameOnlyMatch(lib, target, req.Architecture) {
				sonameOnly = true
			}
			continue
		}
		consider(lib)
	}
	for _, lib := range idx.sonameLibs {
		if strings.EqualFold(strings.TrimSpace(lib.PackageName), target) {
			continue
		}
		if sonameOnlyMatch(lib, target, req.Architecture) {
			sonameOnly = true
		}
	}

	if len(matched) > 0 {
		if req.PackageVersion == "" && idx.packageHasMultipleVersions(target) {
			decision.State = models.Unknown
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonAmbiguousOwnership)
			switch decision.Coverage {
			case models.ReachabilityCoverageUnavailable:
				decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoverageUnavailable)
			case models.ReachabilityCoveragePartial:
				decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoveragePartial)
			}
			return decision
		}
		decision.State = models.Reachable
		decision.HighestStage = models.ReachabilityStageLoaded
		decision.Reasons = appendUnique(decision.Reasons, "verified_loaded_library")
		seenHashes := make(map[string]struct{}, len(matched))
		hashes := make([]string, 0, len(matched))
		pids := make(map[int]struct{}, len(matched))
		for _, lib := range matched {
			hash := models.LoadedLibraryEvidenceHash(lib)
			if _, ok := seenHashes[hash]; ok {
				continue
			}
			seenHashes[hash] = struct{}{}
			hashes = append(hashes, hash)
			pids[lib.PID] = struct{}{}
		}
		sort.Strings(hashes)
		if len(hashes) > models.MaxLoadedLibraries {
			hashes = hashes[:models.MaxLoadedLibraries]
		}
		decision.EvidenceHashes = hashes

		listening := false
		exposed := false
		portsAuthoritative := rawCollectorAuthoritativeCurrent(facts, "ports", now)
		firewallAuthoritative := rawCollectorAuthoritativeCurrent(facts, "firewall", now)
		if portsAuthoritative {
			for pid := range pids {
				for _, socket := range idx.portsByPID[pid] {
					listening = true
					if firewallAuthoritative && idx.fwIdx.status(socket) == FirewallStatusExposed {
						exposed = true
					}
				}
			}
		}
		if listening {
			decision.HighestStage = models.ReachabilityStageListening
			decision.Reasons = appendUnique(decision.Reasons, "listening_socket_observed")
		}
		if exposed {
			decision.HighestStage = models.ReachabilityStageExposed
			decision.Reasons = appendUnique(decision.Reasons, "public_exposure_observed")
		}
		if runtimeSignalMatches(req.RuntimeSignals, matched, rawLib.StartedAt, decision.ObservedAt, facts.Processes) {
			decision.HighestStage = models.ReachabilityStageRuntimeSignal
			decision.Reasons = appendUnique(decision.Reasons, "runtime_signal_correlated")
		}
		return decision
	}

	if deletedRejected || versionMismatch || unverifiedPID || rejectedProvenance || sonameOnly || ambiguousMatch {
		decision.State = models.Unknown
		if deletedRejected {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonDeleted)
		}
		if versionMismatch {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonVersionMismatch)
		}
		if unverifiedPID {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonUnverifiedPID)
		}
		if rejectedProvenance {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonUnverifiedProv)
		}
		if sonameOnly {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonSONAMEOnly)
		}
		if ambiguousMatch {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonAmbiguousOwnership)
		}
		if now.IsZero() {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonMissingReferenceTime)
		}
		switch decision.Coverage {
		case models.ReachabilityCoverageUnavailable:
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoverageUnavailable)
		case models.ReachabilityCoveragePartial:
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoveragePartial)
		}
		if !packagesAuthoritative {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
		}
		return decision
	}

	if decision.Coverage == models.ReachabilityCoverageComplete && packagesAuthoritative {
		if now.IsZero() {
			decision.State = models.Unknown
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonMissingReferenceTime)
			return decision
		}
		if ambiguousLoadedLibraryOwnership(facts.LoadedLibraries) {
			decision.State = models.Unknown
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonAmbiguousOwnership)
			return decision
		}
		decision.State = models.NotObserved
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonNotObserved)
		return decision
	}

	switch decision.Coverage {
	case models.ReachabilityCoveragePartial:
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoveragePartial)
	case models.ReachabilityCoverageUnavailable:
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonCoverageUnavailable)
	}
	if now.IsZero() {
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonMissingReferenceTime)
	}
	if !packagesAuthoritative {
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
	}
	return decision
}

func reachabilityObservedAt(snap *models.Snapshot, raw models.CollectorReport, hasRaw bool) time.Time {
	if hasRaw && !raw.CollectedAt.IsZero() {
		return raw.CollectedAt
	}
	if snap != nil && !snap.CollectedAt.IsZero() {
		return snap.CollectedAt
	}
	return time.Time{}
}

func loadedLibrariesStale(snap *models.Snapshot, raw models.CollectorReport, hasRaw bool, now time.Time) bool {
	if now.IsZero() {
		return false
	}
	cutoff := now.Add(-models.DefaultMaxFreshnessAge)
	if hasRaw && (raw.CollectedAt.IsZero() || raw.CollectedAt.Before(cutoff)) {
		return true
	}
	if snap != nil && !snap.CollectedAt.IsZero() && snap.CollectedAt.Before(cutoff) {
		return true
	}
	return false
}

func loadedLibrariesCoverage(facts models.SnapshotFacts) string {
	raw, ok := facts.RawCollectorReport("loaded_libraries")
	if !ok || !validCoverageVersion(raw.CoverageVersion) {
		return models.ReachabilityCoverageUnavailable
	}
	status := strings.ToLower(strings.TrimSpace(raw.Status))
	if status == models.CollectorStatusPartial || raw.Truncated {
		return models.ReachabilityCoveragePartial
	}
	if status == models.CollectorStatusComplete &&
		raw.Authoritative &&
		!raw.Truncated &&
		validCoverageVersion(raw.CoverageVersion) {
		return models.ReachabilityCoverageComplete
	}
	return models.ReachabilityCoverageUnavailable
}

func validCoverageVersion(version int) bool {
	return version >= 1 && version <= models.CurrentCoverageVersion
}

func reportTimestampFuture(raw models.CollectorReport, hasRaw bool, now time.Time) bool {
	if !hasRaw || now.IsZero() || raw.CollectedAt.IsZero() {
		return false
	}
	return raw.CollectedAt.After(now.Add(models.DefaultMaxClockSkew))
}

func packagesFreshnessStale(raw models.CollectorReport, hasRaw bool, now time.Time) bool {
	if !hasRaw || now.IsZero() {
		return false
	}
	if raw.CollectedAt.IsZero() {
		return true
	}
	return now.Sub(raw.CollectedAt) > models.DefaultMaxFreshnessAge
}

func ambiguousLoadedLibraryOwnership(libs []models.LoadedLibrary) bool {
	for _, lib := range libs {
		if lib.Deleted || strings.TrimSpace(lib.PackageName) == "" || !verifiedOwnershipProvenance(lib.Provenance) {
			return true
		}
	}
	return false
}

func rawLoadedReportUsable(raw models.CollectorReport) bool {
	status := strings.ToLower(strings.TrimSpace(raw.Status))
	return (status == models.CollectorStatusComplete || status == models.CollectorStatusPartial) &&
		validCoverageVersion(raw.CoverageVersion)
}

func rawCollectorAuthoritativeCurrent(facts models.SnapshotFacts, name string, now time.Time) bool {
	if !rawCollectorComplete(facts, name) {
		return false
	}
	if now.IsZero() {
		return true
	}
	raw, ok := facts.RawCollectorReport(name)
	if !ok || raw.CollectedAt.IsZero() {
		return false
	}
	if raw.CollectedAt.After(now.Add(models.DefaultMaxClockSkew)) {
		return false
	}
	return now.Sub(raw.CollectedAt) <= models.DefaultMaxFreshnessAge
}

func rawCollectorComplete(facts models.SnapshotFacts, name string) bool {
	raw, ok := facts.RawCollectorReport(name)
	if !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(raw.Status), models.CollectorStatusComplete) &&
		raw.Authoritative &&
		!raw.Truncated &&
		validCoverageVersion(raw.CoverageVersion)
}

func verifiedOwnershipProvenance(provenance string) bool {
	switch strings.ToLower(strings.TrimSpace(provenance)) {
	case "elf_build_id+dpkg_owner", "dpkg_owner", "verified_package_owner":
		return true
	default:
		return false
	}
}

func isSonameOnlyProvenance(provenance string) bool {
	switch strings.ToLower(strings.TrimSpace(provenance)) {
	case "", "elf_soname_only", "elf_build_id":
		return true
	default:
		return false
	}
}

func archCompatible(libArch, reqArch string) bool {
	if reqArch != "" && libArch != "" && !strings.EqualFold(strings.TrimSpace(libArch), strings.TrimSpace(reqArch)) {
		return false
	}
	return true
}

func libMatchesTarget(lib models.LoadedLibrary, target, arch string) bool {
	if !strings.EqualFold(strings.TrimSpace(lib.PackageName), target) {
		return false
	}
	return archCompatible(lib.Architecture, arch) && verifiedOwnershipProvenance(lib.Provenance) &&
		!lib.Deleted && lib.PID > 0 && lib.ProcessStart > 0
}

func sonameOnlyMatch(lib models.LoadedLibrary, target, arch string) bool {
	if !archCompatible(lib.Architecture, arch) {
		return false
	}
	provenance := strings.ToLower(strings.TrimSpace(lib.Provenance))
	if strings.EqualFold(strings.TrimSpace(lib.PackageName), target) && isSonameOnlyProvenance(provenance) {
		return true
	}
	if provenance != "elf_soname_only" {
		return false
	}
	soname := strings.ToLower(strings.TrimSpace(lib.SONAME))
	if soname == "" {
		return false
	}
	lowerTarget := strings.ToLower(target)
	if soname == lowerTarget {
		return true
	}
	if strings.HasPrefix(soname, lowerTarget+".") || strings.HasPrefix(lowerTarget, soname+".") {
		return true
	}
	base := soname
	if idx := strings.Index(base, ".so"); idx > 0 {
		base = base[:idx]
	}
	pkg := lowerTarget
	if idx := strings.Index(pkg, ".so"); idx > 0 {
		pkg = pkg[:idx]
	}
	if base != "" && (strings.HasPrefix(base, pkg) || strings.HasPrefix(pkg, base)) {
		return true
	}
	trimmedBase := strings.TrimPrefix(base, "lib")
	trimmedTarget := strings.TrimPrefix(pkg, "lib")
	return len(trimmedBase) >= 3 && len(trimmedTarget) >= 3 &&
		(strings.Contains(trimmedTarget, trimmedBase) || strings.Contains(trimmedBase, trimmedTarget))
}

func packageLookupInSnapshot(facts models.SnapshotFacts, name string) (version, arch string) {
	return newReachabilityIndex(facts).packageLookup(name)
}

func packagePresentInSnapshot(facts models.SnapshotFacts, name, arch string) bool {
	return newReachabilityIndex(facts).packagePresent(name, arch)
}

func runtimeSignalMatches(events []models.RuntimeEvent, matched []models.LoadedLibrary, obsStart, obsAt time.Time, processes []models.ProcessInfo) bool {
	if len(events) == 0 || len(matched) == 0 || obsAt.IsZero() {
		return false
	}
	skew := models.DefaultMaxClockSkew
	freshCutoff := obsAt.Add(-models.DefaultMaxFreshnessAge)
	for _, event := range events {
		if event.PID == 0 || event.Timestamp.IsZero() {
			continue
		}
		if event.Timestamp.After(obsAt.Add(skew)) || event.Timestamp.Before(freshCutoff) {
			continue
		}
		if !obsStart.IsZero() && event.Timestamp.Before(obsStart.Add(-skew)) {
			continue
		}
		if !runtimeEventPIDMatches(matched, int(event.PID)) {
			continue
		}
		if !runtimeEventCommMatches(processes, int(event.PID), event.Comm) {
			continue
		}
		return true
	}
	return false
}

func runtimeEventPIDMatches(matched []models.LoadedLibrary, pid int) bool {
	for _, lib := range matched {
		if lib.PID == pid && lib.ProcessStart > 0 {
			return true
		}
	}
	return false
}

func runtimeEventCommMatches(processes []models.ProcessInfo, pid int, comm string) bool {
	comm = strings.TrimSpace(comm)
	if comm == "" {
		return false
	}
	for _, process := range processes {
		if process.PID != pid {
			continue
		}
		return strings.EqualFold(strings.TrimSpace(process.Comm), comm)
	}
	return false
}

func reachabilityEventRecent(timestamp, now time.Time) bool {
	if timestamp.IsZero() || now.IsZero() {
		return false
	}
	if timestamp.After(now.Add(models.DefaultMaxClockSkew)) {
		return false
	}
	return now.Sub(timestamp) <= 24*time.Hour
}

func appendUnique(values []string, additions ...string) []string {
	for _, addition := range additions {
		if addition == "" {
			continue
		}
		found := false
		for _, existing := range values {
			if existing == addition {
				found = true
				break
			}
		}
		if !found {
			values = append(values, addition)
		}
	}
	return values
}
