package analyzer

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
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
	CaseSensitive  bool
	Service        string
	Ports          []int
	Exposed        bool
	RuntimeSignals []models.RuntimeEvent
	Now            time.Time
	Index          *reachabilityIndex
}

type reachabilityPackage struct {
	name      string
	version   string
	arch      string
	ecosystem string
	manager   string
}

type reachabilityIndex struct {
	fwIdx              firewallIndex
	packages           map[string][]reachabilityPackage
	portsByPID         map[int][]models.ListeningSocket
	libsByPackage      map[string][]models.LoadedLibrary
	sonameLibs         []models.LoadedLibrary
	processes          []models.ProcessInfo
	containerNSPIDs    map[int]struct{}
	processCommOnce    sync.Once
	processCommByPID   map[int]string
	ambiguousOwnership bool
	containerInv       *containerInventory
}

func newReachabilityIndex(facts models.SnapshotFacts) *reachabilityIndex {
	return newReachabilityIndexWithFirewall(facts, newFirewallIndex(facts.Firewall))
}

func newReachabilityIndexWithFirewall(facts models.SnapshotFacts, fwIdx firewallIndex) *reachabilityIndex {
	return newReachabilityIndexParts(facts, fwIdx, containerNamespacePIDSet(facts.Processes), nil)
}

func newReachabilityIndexForSnapshot(facts models.SnapshotFacts, idx *snapshotIndex) *reachabilityIndex {
	if idx == nil {
		return newReachabilityIndex(facts)
	}
	return newReachabilityIndexParts(facts, idx.fwIdx, idx.containerNSPIDs, &idx.containerInv)
}

func newReachabilityIndexParts(facts models.SnapshotFacts, fwIdx firewallIndex, containerNSPIDs map[int]struct{}, sharedInv *containerInventory) *reachabilityIndex {
	x := &reachabilityIndex{
		fwIdx:              fwIdx,
		packages:           make(map[string][]reachabilityPackage, len(facts.Packages)),
		portsByPID:         make(map[int][]models.ListeningSocket, len(facts.Ports)),
		libsByPackage:      make(map[string][]models.LoadedLibrary, len(facts.LoadedLibraries)),
		processes:          facts.Processes,
		containerNSPIDs:    containerNSPIDs,
		ambiguousOwnership: ambiguousLoadedLibraryOwnership(facts.LoadedLibraries),
	}
	if len(facts.Docker.Containers) > 0 {
		if sharedInv != nil {
			x.containerInv = sharedInv
		} else {
			inv := newContainerInventory(facts.Docker.Containers)
			x.containerInv = &inv
		}
	}
	if len(facts.Packages) > 0 {
		all := make([]reachabilityPackage, len(facts.Packages))
		next := 0
		for _, pkg := range facts.Packages {
			key := strings.ToLower(strings.TrimSpace(pkg.Name))
			if key == "" {
				continue
			}
			val := reachabilityPackage{
				name:      strings.TrimSpace(pkg.Name),
				version:   pkg.Version,
				arch:      pkg.Arch,
				ecosystem: pkg.Ecosystem,
				manager:   pkg.Manager,
			}
			if existing, ok := x.packages[key]; ok {
				x.packages[key] = append(existing, val)
				continue
			}
			if next < len(all) {
				slot := all[next : next+1 : next+1]
				slot[0] = val
				next++
				x.packages[key] = slot
			} else {
				x.packages[key] = []reachabilityPackage{val}
			}
		}
	}
	for _, socket := range facts.Ports {
		if socket.PID > 0 {
			x.portsByPID[socket.PID] = append(x.portsByPID[socket.PID], socket)
		}
	}
	for _, lib := range facts.LoadedLibraries {
		if strings.EqualFold(strings.TrimSpace(lib.Provenance), "elf_soname_only") {
			x.sonameLibs = append(x.sonameLibs, lib)
		}
		key := strings.ToLower(strings.TrimSpace(lib.PackageName))
		if key == "" {
			continue
		}
		x.libsByPackage[key] = append(x.libsByPackage[key], lib)
	}
	return x
}

func (x *reachabilityIndex) socketIsContainerOwned(socket models.ListeningSocket) bool {
	if hasExplicitContainerIdentity(socket) {
		return true
	}
	if socket.PID > 0 {
		if _, inCtrNS := x.containerNSPIDs[socket.PID]; inCtrNS {
			return true
		}
	}
	if x.containerInv == nil {
		return false
	}
	return x.containerInv.owned(socket)
}

func (x *reachabilityIndex) runtimeProcessComms() map[int]string {
	x.processCommOnce.Do(func() {
		if len(x.processes) == 0 {
			return
		}
		comms := make(map[int]string, len(x.processes))
		for _, process := range x.processes {
			if _, ok := comms[process.PID]; !ok {
				comms[process.PID] = process.Comm
			}
		}
		x.processCommByPID = comms
	})
	return x.processCommByPID
}

func (x *reachabilityIndex) packageLookup(name string) (version, arch string) {
	return x.packageLookupWithCase(name, false)
}

func (x *reachabilityIndex) packageLookupWithCase(name string, caseSensitive bool) (version, arch string) {
	if x == nil {
		return "", ""
	}
	trimmed := strings.TrimSpace(name)
	for _, pkg := range x.packages[strings.ToLower(trimmed)] {
		isRPM := IsRPMEcosystem(pkg.ecosystem) || IsRPMEcosystem(pkg.manager)
		if (caseSensitive || isRPM) && pkg.name != "" && pkg.name != trimmed {
			continue
		}
		return pkg.version, pkg.arch
	}
	return "", ""
}

func (x *reachabilityIndex) packagePresent(name, arch string) bool {
	return x.packagePresentWithCase(name, arch, false)
}

func (x *reachabilityIndex) packagePresentWithCase(name, arch string, caseSensitive bool) bool {
	if x == nil {
		return false
	}
	trimmed := strings.TrimSpace(name)
	for _, pkg := range x.packages[strings.ToLower(trimmed)] {
		isRPM := IsRPMEcosystem(pkg.ecosystem) || IsRPMEcosystem(pkg.manager)
		if (caseSensitive || isRPM) && pkg.name != "" && pkg.name != trimmed {
			continue
		}
		if archCompatible(pkg.arch, arch) {
			return true
		}
	}
	return false
}

func (x *reachabilityIndex) packageHasMultipleVersions(name string) bool {
	return x.packageHasMultipleVersionsWithCase(name, false)
}

func (x *reachabilityIndex) packageHasMultipleVersionsWithCase(name string, caseSensitive bool) bool {
	if x == nil {
		return false
	}
	trimmed := strings.TrimSpace(name)
	first := ""
	for _, pkg := range x.packages[strings.ToLower(trimmed)] {
		isRPM := IsRPMEcosystem(pkg.ecosystem) || IsRPMEcosystem(pkg.manager)
		if (caseSensitive || isRPM) && pkg.name != "" && pkg.name != trimmed {
			continue
		}
		version := strings.TrimSpace(pkg.version)
		if version == "" {
			continue
		}
		if first == "" {
			first = version
			continue
		}
		if first != version {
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
	decision.Coverage = loadedLibrariesCoverageAt(snap, facts, req.Now)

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
	caseSens := req.CaseSensitive
	if !caseSens {
		for _, pkg := range idx.packages[strings.ToLower(target)] {
			if IsRPMEcosystem(pkg.ecosystem) || IsRPMEcosystem(pkg.manager) {
				caseSens = true
				break
			}
		}
	}
	if idx.packagePresentWithCase(target, req.Architecture, caseSens) {
		decision.HighestStage = models.ReachabilityStagePresent
	}

	now := req.Now
	rawPkgs, hasRawPkgs := facts.RawCollectorReport("packages")
	packagesAuthoritative := rawCollectorComplete(facts, "packages") && (!hasRawPkgs || rawReportObservationValid(facts, rawPkgs, now))
	if hasRawPkgs && !validCoverageVersion(rawPkgs.CoverageVersion) {
		decision.State = models.Unknown
		decision.Coverage = models.ReachabilityCoverageUnavailable
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonUnsupportedPkgCover, reachabilityReasonCoverageUnavailable)
		return decision
	}

	if (hasRawLib && (!rawReportObservationValid(facts, rawLib, now) || reportTimestampsInverted(rawLib) || rawReportCarried(rawLib))) || loadedLibrariesStale(snap, rawLib, hasRawLib, now) {
		decision.Coverage = models.ReachabilityCoverageUnavailable
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonStale, reachabilityReasonCoverageUnavailable)
		if !packagesAuthoritative {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
		}
		return decision
	}
	if !now.IsZero() && (reportTimestampFuture(rawLib, hasRawLib, now) || reportTimestampFuture(rawPkgs, hasRawPkgs, now)) {
		decision.Coverage = models.ReachabilityCoverageUnavailable
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonFutureTimestamp, reachabilityReasonCoverageUnavailable)
		if !packagesAuthoritative {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
		}
		return decision
	}
	if snap != nil && !snap.CreatedAt.IsZero() && !now.IsZero() && !snap.CreatedAt.Equal(now) {
		if (hasRawLib && (!rawReportObservationValid(facts, rawLib, snap.CreatedAt) || reportTimestampFuture(rawLib, true, snap.CreatedAt))) ||
			(hasRawPkgs && (!rawReportObservationValid(facts, rawPkgs, snap.CreatedAt) || reportTimestampFuture(rawPkgs, true, snap.CreatedAt))) {
			decision.Coverage = models.ReachabilityCoverageUnavailable
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonFutureTimestamp, reachabilityReasonCoverageUnavailable)
			if !packagesAuthoritative {
				decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
			}
			return decision
		}
	}
	if (hasRawPkgs && reportTimestampsInverted(rawPkgs)) || (!now.IsZero() && packagesFreshnessStale(rawPkgs, hasRawPkgs, now)) {
		decision.Coverage = models.ReachabilityCoverageUnavailable
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonStalePackages, reachabilityReasonCoverageUnavailable)
		if !packagesAuthoritative {
			decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified)
		}
		return decision
	}
	if (!hasRawPkgs && facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion) ||
		(hasRawPkgs && !rawPackagesReportUsableForReachability(facts, rawPkgs, snap, now)) {
		decision.State = models.Unknown
		decision.Coverage = models.ReachabilityCoverageUnavailable
		decision.Reasons = appendUnique(decision.Reasons, reachabilityReasonPackagesUnverified, reachabilityReasonCoverageUnavailable)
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
		libPkg := strings.TrimSpace(lib.PackageName)
		if caseSens {
			if libPkg != target {
				return
			}
		} else if !strings.EqualFold(libPkg, target) {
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
			if strings.TrimSpace(lib.Version) != strings.TrimSpace(req.PackageVersion) {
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
		if _, inCtrNS := idx.containerNSPIDs[lib.PID]; inCtrNS {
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
	for _, lib := range idx.sonameLibs {
		libPkg := strings.TrimSpace(lib.PackageName)
		if caseSens {
			if libPkg != "" && libPkg != target {
				continue
			}
		} else if strings.EqualFold(libPkg, target) {
			continue
		}
		if sonameOnlyMatch(lib, target, req.Architecture) {
			sonameOnly = true
		}
	}

	if len(matched) > 0 {
		if req.PackageVersion == "" && idx.packageHasMultipleVersionsWithCase(target, caseSens) {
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
		portsAuthoritative := rawCollectorAuthoritativeCurrentWithSnap(snap, facts, "ports", now)
		firewallAuthoritative := rawCollectorAuthoritativeCurrentWithSnap(snap, facts, "firewall", now)
		if portsAuthoritative {
			for pid := range pids {
				for _, socket := range idx.portsByPID[pid] {
					if idx.socketIsContainerOwned(socket) {
						continue
					}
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
		if len(req.RuntimeSignals) > 0 && runtimeSignalMatches(req.RuntimeSignals, pids, rawLib.StartedAt, decision.ObservedAt, idx.runtimeProcessComms()) {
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
		if idx.ambiguousOwnership {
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
	if hasRaw {
		if raw.CollectedAt.IsZero() || raw.CollectedAt.Before(cutoff) {
			return true
		}
		if !raw.StartedAt.IsZero() && raw.StartedAt.Before(cutoff) {
			return true
		}
	}
	if snap != nil && !snap.CollectedAt.IsZero() && snap.CollectedAt.Before(cutoff) {
		return true
	}
	return false
}

func rawReportObservationValid(facts models.SnapshotFacts, raw models.CollectorReport, now time.Time) bool {
	if raw.Observation == nil {
		return true
	}
	if err := models.ValidateObservation(*raw.Observation); err != nil {
		return false
	}
	requireObservedAt := models.ObservationRequiresTimestamp(facts, raw, raw.Observation)
	state, _ := models.EvaluateResourceObservation(raw.Observation, now, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, requireObservedAt)
	return state != models.ObservationStateUnknown
}

func loadedLibrariesCoverage(facts models.SnapshotFacts) string {
	return loadedLibrariesCoverageAt(nil, facts, time.Time{})
}

func reportTimestampsInverted(raw models.CollectorReport) bool {
	return !raw.StartedAt.IsZero() && !raw.CollectedAt.IsZero() && raw.CollectedAt.Before(raw.StartedAt)
}

func loadedLibrariesCoverageAt(snap *models.Snapshot, facts models.SnapshotFacts, now time.Time) string {
	raw, ok := facts.RawCollectorReport("loaded_libraries")
	if !ok || !validCoverageVersion(raw.CoverageVersion) || reportTimestampsInverted(raw) || rawReportCarried(raw) || !rawReportObservationValid(facts, raw, now) ||
		loadedLibrariesStale(snap, raw, true, now) || (!now.IsZero() && reportTimestampFuture(raw, true, now)) {
		return models.ReachabilityCoverageUnavailable
	}
	status := strings.ToLower(strings.TrimSpace(raw.Status))
	if status == models.CollectorStatusPartial {
		if strings.TrimSpace(raw.Error) != "" {
			return models.ReachabilityCoverageUnavailable
		}
		return models.ReachabilityCoveragePartial
	}
	if status == models.CollectorStatusComplete &&
		raw.Authoritative &&
		strings.TrimSpace(raw.Error) == "" &&
		validCoverageVersion(raw.CoverageVersion) {
		if raw.Truncated {
			return models.ReachabilityCoveragePartial
		}
		return models.ReachabilityCoverageComplete
	}
	return models.ReachabilityCoverageUnavailable
}

func validCoverageVersion(version int) bool {
	return version >= 1 && version <= models.CurrentCoverageVersion
}

func reportTimestampFuture(raw models.CollectorReport, hasRaw bool, now time.Time) bool {
	if !hasRaw || now.IsZero() {
		return false
	}
	skewCutoff := now.Add(models.DefaultMaxClockSkew)
	if !raw.CollectedAt.IsZero() && raw.CollectedAt.After(skewCutoff) {
		return true
	}
	return !raw.StartedAt.IsZero() && raw.StartedAt.After(skewCutoff)
}

func packagesFreshnessStale(raw models.CollectorReport, hasRaw bool, now time.Time) bool {
	if !hasRaw || now.IsZero() {
		return false
	}
	if raw.CollectedAt.IsZero() {
		return true
	}
	if !raw.StartedAt.IsZero() && (raw.StartedAt.After(now.Add(models.DefaultMaxClockSkew)) || now.Sub(raw.StartedAt) > models.DefaultMaxFreshnessAge) {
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

func rawReportCarried(raw models.CollectorReport) bool {
	return raw.Observation.IsCarriedInventory()
}

func rawPackagesReportUsableForReachability(facts models.SnapshotFacts, raw models.CollectorReport, snap *models.Snapshot, now time.Time) bool {
	if rawReportCarried(raw) || reportTimestampsInverted(raw) || !rawReportObservationValid(facts, raw, now) {
		return false
	}
	status := strings.ToLower(strings.TrimSpace(raw.Status))
	switch status {
	case models.CollectorStatusComplete:
		if !raw.Authoritative || raw.Truncated || strings.TrimSpace(raw.Error) != "" {
			return false
		}
	case models.CollectorStatusPartial:
		if strings.TrimSpace(raw.Error) != "" {
			return false
		}
	default:
		return false
	}
	if !now.IsZero() && packagesFreshnessStale(raw, true, now) {
		return false
	}
	if snap != nil && !snap.CreatedAt.IsZero() && !now.IsZero() && !snap.CreatedAt.Equal(now) {
		if !rawReportObservationValid(facts, raw, snap.CreatedAt) || reportTimestampFuture(raw, true, snap.CreatedAt) {
			return false
		}
	}
	return true
}

func rawLoadedReportUsable(raw models.CollectorReport) bool {
	if rawReportCarried(raw) || reportTimestampsInverted(raw) || !validCoverageVersion(raw.CoverageVersion) {
		return false
	}
	status := strings.ToLower(strings.TrimSpace(raw.Status))
	if status == models.CollectorStatusPartial {
		return strings.TrimSpace(raw.Error) == ""
	}
	return status == models.CollectorStatusComplete && raw.Authoritative && strings.TrimSpace(raw.Error) == ""
}

func rawCollectorAuthoritativeCurrent(facts models.SnapshotFacts, name string, now time.Time) bool {
	return rawCollectorAuthoritativeCurrentWithSnap(nil, facts, name, now)
}

func rawCollectorAuthoritativeCurrentWithSnap(snap *models.Snapshot, facts models.SnapshotFacts, name string, now time.Time) bool {
	if !rawCollectorComplete(facts, name) {
		return false
	}
	raw, ok := facts.RawCollectorReport(name)
	if !ok || rawReportCarried(raw) {
		return false
	}
	checkAt := func(ref time.Time) bool {
		if !rawReportObservationValid(facts, raw, ref) {
			return false
		}
		if ref.IsZero() {
			return true
		}
		if raw.CollectedAt.IsZero() {
			return false
		}
		if !raw.StartedAt.IsZero() && (raw.StartedAt.After(raw.CollectedAt) || raw.StartedAt.After(ref.Add(models.DefaultMaxClockSkew)) || ref.Sub(raw.StartedAt) > models.DefaultMaxFreshnessAge) {
			return false
		}
		if raw.CollectedAt.After(ref.Add(models.DefaultMaxClockSkew)) {
			return false
		}
		return ref.Sub(raw.CollectedAt) <= models.DefaultMaxFreshnessAge
	}
	if !checkAt(now) {
		return false
	}
	if snap != nil && !snap.CreatedAt.IsZero() && !now.IsZero() && !snap.CreatedAt.Equal(now) {
		if !checkAt(snap.CreatedAt) {
			return false
		}
	}
	return true
}

func rawCollectorComplete(facts models.SnapshotFacts, name string) bool {
	raw, ok := facts.RawCollectorReport(name)
	if !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(raw.Status), models.CollectorStatusComplete) &&
		raw.Authoritative &&
		!rawReportCarried(raw) &&
		!raw.Truncated &&
		strings.TrimSpace(raw.Error) == "" &&
		!reportTimestampsInverted(raw) &&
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
	if reqArch != "" && libArch != "" && purl.CanonicalArch(libArch) != purl.CanonicalArch(reqArch) {
		return false
	}
	return true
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

func runtimeSignalMatches(events []models.RuntimeEvent, pids map[int]struct{}, obsStart, obsAt time.Time, processCommByPID map[int]string) bool {
	if len(events) == 0 || len(pids) == 0 || obsAt.IsZero() {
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
		if _, ok := pids[int(event.PID)]; !ok {
			continue
		}
		if !runtimeEventCommMatches(processCommByPID, int(event.PID), event.Comm) {
			continue
		}
		return true
	}
	return false
}

func runtimeEventCommMatches(processCommByPID map[int]string, pid int, comm string) bool {
	comm = strings.TrimSpace(comm)
	if comm == "" {
		return false
	}
	first, ok := processCommByPID[pid]
	if !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(first), comm)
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
