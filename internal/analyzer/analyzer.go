package analyzer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/kernelposture"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
)

const (
	RuleFirewallInactive     = "fw-inactive"
	RuleFirewallDefaultAllow = "fw-default-allow"
	RuleExposureSensitive    = "exp-sensitive-port"
	RuleExposureFirewalled   = "exp-bound-public-firewalled"
	RuleExposurePublicPort   = "exp-public-port"
	RuleSSHRootLogin         = "ssh-root-login"
	RuleSSHPasswordAuth      = "ssh-password-auth"
	RuleSSHEmptyPasswords    = "ssh-empty-passwords"
	RuleDockerPrivileged     = "docker-privileged"
	RuleDockerSockMount      = "docker-sock-mount"
	RuleDockerRootUser       = "docker-root-user"
	RuleDockerHostNamespace  = "docker-host-ns"
	RuleTLSExpired           = "tls-expired"
	RuleTLSExpiringSoon      = "tls-expiring-soon"
	RuleTLSSelfSigned        = "tls-self-signed"
	RuleTLSLegacyProtocol    = "tls-legacy-protocol"
	RuleTLSWeakKey           = "tls-weak-key"
	RuleCryptoNoPQCKex       = "crypto-no-pqc-kex"
	RuleCVEPackage           = "cve-pkg"
	RuleToxicPublicDocker    = "toxic-public-docker-root-or-priv"
	RuleToxicPublicService   = "toxic-public-service-cve"
	RuleToxicPublicSSH       = "toxic-public-ssh-root-password"
	RuleServiceNeedsRestart  = "service-needs-restart"
	RuleProcessMasquerade    = "posture-process-masquerade"
	RuleProcessFileless      = "posture-process-fileless"
	RuleContainerLdSoPreload = "container-ld-so-preload-present"
	RuleKernelRebootRequired = "kernel-reboot-required"
)

type Analyzer struct {
	osv OSVQuerier
}

func New(osv OSVQuerier) *Analyzer {
	return &Analyzer{osv: osv}
}

type AnalysisResult struct {
	Findings             []models.Finding
	AttackSurface        []models.AttackSurfaceEntry
	Drift                []models.DriftEvent
	FIMLogEvents         []models.SecurityLogEvent
	PostureScore         int
	FindingCounts        models.SeverityCounts
	OSVFailed            bool
	OSVEvaluated         bool
	KernelQuerySucceeded bool
}

type findingSpec struct {
	RuleID           string
	Category         models.FindingCategory
	Severity         models.Severity
	Title            string
	Description      string
	Evidence         map[string]any
	Remediation      string
	RemediationCmd   string
	ToxicFactors     []string
	CVEIDs           []string
	Port             int
	Service          string
	FingerprintParts []string
}

func Fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:24]
}

func uniquePackageArch(installed []models.PackageInfo) string {
	arch := ""
	for _, p := range installed {
		a := strings.TrimSpace(p.Arch)
		if a == "" {
			return ""
		}
		if arch == "" {
			arch = a
		} else if !strings.EqualFold(arch, a) {
			return ""
		}
	}
	return arch
}

func CountOpenFindings(findings []models.Finding) models.SeverityCounts {
	var counts models.SeverityCounts
	for _, finding := range findings {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		switch finding.Severity {
		case models.SeverityCritical:
			counts.Critical++
		case models.SeverityHigh:
			counts.High++
		case models.SeverityMedium:
			counts.Medium++
		case models.SeverityLow:
			counts.Low++
		case models.SeverityInfo:
			counts.Info++
		}
	}
	return counts
}

func ComputePostureScore(findings []models.Finding) int {
	open := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.Status == models.FindingStatusOpen {
			open = append(open, finding)
		}
	}
	if len(open) == 0 {
		return 100
	}

	var directCritical, directHigh, directMedium, directLow int
	var runtimeCritical, runtimeHigh, runtimeMedium, runtimeLow int
	var cveExposedCritical, cveExposedHigh, cveExposedMedium, cveExposedLow int
	var compCritical, compHigh, compMedium, compLow int
	var toxic int
	var unexposedRaw, unexposedUnfixableRaw float64
	var unexposedUnfixableCritical int

	for _, finding := range open {
		if finding.Category == models.CategoryToxicCombo {
			toxic++
			continue
		}
		if finding.Category == models.CategoryCompliance {
			switch finding.Severity {
			case models.SeverityCritical:
				compCritical++
			case models.SeverityHigh:
				compHigh++
			case models.SeverityMedium:
				compMedium++
			case models.SeverityLow:
				compLow++
			}
			continue
		}
		if finding.Category == models.CategoryRuntime {
			switch finding.Severity {
			case models.SeverityCritical:
				runtimeCritical++
			case models.SeverityHigh:
				runtimeHigh++
			case models.SeverityMedium:
				runtimeMedium++
			case models.SeverityLow:
				runtimeLow++
			}
			continue
		}
		if finding.Category != models.CategoryCVE {
			switch finding.Severity {
			case models.SeverityCritical:
				directCritical++
			case models.SeverityHigh:
				directHigh++
			case models.SeverityMedium:
				directMedium++
			case models.SeverityLow:
				directLow++
			}
			continue
		}
		if evidenceBool(finding.Evidence, "exposed") {
			switch finding.Severity {
			case models.SeverityCritical:
				cveExposedCritical++
			case models.SeverityHigh:
				cveExposedHigh++
			case models.SeverityMedium:
				cveExposedMedium++
			case models.SeverityLow:
				cveExposedLow++
			}
			continue
		}
		if isUnfixableBackgroundCVE(finding) {
			switch finding.Severity {
			case models.SeverityCritical:
				unexposedUnfixableRaw += 0.6
				unexposedUnfixableCritical++
			case models.SeverityHigh:
				unexposedUnfixableRaw += 0.3
			case models.SeverityMedium:
				unexposedUnfixableRaw += 0.15
			case models.SeverityLow:
				unexposedUnfixableRaw += 0.05
			}
			continue
		}
		switch finding.Severity {
		case models.SeverityCritical:
			unexposedRaw += 3.0
		case models.SeverityHigh:
			unexposedRaw += 1.5
		case models.SeverityMedium:
			unexposedRaw += 0.5
		case models.SeverityLow:
			unexposedRaw += 0.2
		}
	}

	penalty := 0
	penalty += diminishingPenalty(toxic, []int{28, 18, 12}, 8, 0)
	penalty += diminishingPenalty(directCritical, []int{18, 13, 10}, 9, 0)
	penalty += diminishingPenalty(directHigh, []int{10, 7, 5}, 3, 0)
	penalty += diminishingPenalty(directMedium, []int{4, 3, 2}, 1, 16)
	penalty += diminishingPenalty(directLow, []int{1}, 1, 6)
	penalty += diminishingPenalty(runtimeCritical, []int{24, 16, 12}, 8, 0)
	penalty += diminishingPenalty(runtimeHigh, []int{14, 10, 6}, 4, 0)
	penalty += diminishingPenalty(runtimeMedium, []int{6, 4}, 2, 16)
	penalty += diminishingPenalty(runtimeLow, []int{2}, 1, 6)
	penalty += diminishingPenalty(cveExposedCritical, []int{14, 10}, 6, 36)
	penalty += diminishingPenalty(cveExposedHigh, []int{8, 5}, 3, 22)
	penalty += diminishingPenalty(cveExposedMedium, []int{3, 2}, 1, 8)
	penalty += diminishingPenalty(cveExposedLow, []int{1}, 1, 3)
	penalty += diminishingPenalty(compCritical, []int{15, 10}, 6, 25)
	penalty += diminishingPenalty(compHigh, []int{7, 5}, 3, 14)
	penalty += diminishingPenalty(compMedium, []int{3, 2}, 1, 8)
	penalty += diminishingPenalty(compLow, []int{1}, 1, 3)
	if unexposedRaw > 0 || unexposedUnfixableRaw > 0 {
		const maxUnfixableEffective = 5.6765
		unfixableEff := 0.0
		if unexposedUnfixableRaw > 0 {
			unfixableEff = maxUnfixableEffective * (1.0 - math.Exp(-unexposedUnfixableRaw/12.0))
		}
		combined := unexposedRaw + unfixableEff
		penalty += int(math.Round(18.0 * (1.0 - math.Exp(-combined/14.0))))
	}
	if unexposedUnfixableCritical > 0 {
		minCriticalPenalty := min(unexposedUnfixableCritical, 3)
		if penalty < minCriticalPenalty {
			penalty = minCriticalPenalty
		}
	}

	score := 100 - penalty
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func ComputePostureScoreForSnapshot(findings []models.Finding, snap *models.Snapshot) int {
	score := ComputePostureScore(findings)
	if snap == nil {
		return score
	}
	return nodePostureScore(snap.Facts, findings, score)
}

func nodePostureScore(facts models.SnapshotFacts, findings []models.Finding, score int) int {
	if facts.CollectionMode != models.CollectionModeNodePosture {
		return score
	}
	for _, required := range []string{"packages", "ports", "firewall", "ssh", "compliance"} {
		if !rawCollectorComplete(facts, required) {
			return 0
		}
	}
	return score
}

func diminishingPenalty(count int, weights []int, tail, cap int) int {
	total := 0
	for i := 0; i < count; i++ {
		if i < len(weights) {
			total += weights[i]
		} else {
			total += tail
		}
	}
	if cap > 0 && total > cap {
		total = cap
	}
	return total
}

func evidenceBool(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	switch typed := evidence[key].(type) {
	case bool:
		return typed
	case string:
		return isYes(typed)
	}
	return false
}

func evidenceFloat(evidence map[string]any, key string) float64 {
	if evidence == nil {
		return 0
	}
	switch typed := evidence[key].(type) {
	case float64:
		return typed
	case float32:
		return float64(typed)
	case int:
		return float64(typed)
	case int64:
		return float64(typed)
	}
	return 0
}

func evidenceHasValue(evidence map[string]any, key, value string) bool {
	if evidence == nil {
		return false
	}
	typed, ok := evidence[key].(string)
	return ok && strings.EqualFold(strings.TrimSpace(typed), value)
}

func isUnfixableBackgroundCVE(finding models.Finding) bool {
	if evidenceBool(finding.Evidence, "exposed") ||
		finding.KEV || evidenceBool(finding.Evidence, "kev") ||
		evidenceFloat(finding.Evidence, "epss_score") >= 0.1 {
		return false
	}
	if evidenceHasValue(finding.Evidence, "fix_status", "unknown") {
		return false
	}
	fixAvailable, hasFixAvailable := finding.Evidence["fix_available"].(bool)
	if hasFixAvailable && !fixAvailable {
		return true
	}
	pkgName, _ := finding.Evidence["package"].(string)
	fixedVersion, _ := finding.Evidence["fixed_version"].(string)
	return strings.TrimSpace(pkgName) != "" &&
		strings.TrimSpace(fixedVersion) == "" &&
		!(hasFixAvailable && fixAvailable)
}

// FindingCollectors maps a finding to the collector domains that must be authoritative to resolve it.
func FindingCollectors(f models.Finding) []string {
	if f.RuleID == RuleServiceNeedsRestart {
		return []string{"stale_libraries"}
	}
	switch f.RuleID {
	case RuleProcessMasquerade, RuleProcessFileless:
		return []string{"processes"}
	case RuleContainerLdSoPreload:
		return []string{"docker"}
	case RuleKernelRebootRequired:
		return []string{"host", "packages"}
	}
	if f.Category == models.CategoryCVE && evidenceBool(f.Evidence, "kernel_package") {
		return []string{"host", "packages"}
	}
	switch f.Category {
	case models.CategoryFirewall:
		return []string{"firewall"}
	case models.CategoryExposure:
		switch f.RuleID {
		case RuleExposureSensitive, RuleExposureFirewalled, RuleExposurePublicPort:
			return []string{"ports", "firewall"}
		}
		return nil
	case models.CategorySSH:
		if f.RuleID == RuleCryptoNoPQCKex {
			return []string{"compliance"}
		}
		return []string{"ssh"}
	case models.CategoryDocker:
		return []string{"docker"}
	case models.CategoryTLS:
		return []string{"tls"}
	case models.CategoryCVE:
		return []string{"packages"}
	case models.CategoryToxicCombo:
		switch f.RuleID {
		case RuleToxicPublicDocker:
			return []string{"ports", "firewall", "docker"}
		case RuleToxicPublicService:
			if graphEvidenceString(f.Evidence, "exposure_linkage") == ExposureLinkageLoadedLibrary {
				return []string{"ports", "firewall", "packages", "loaded_libraries"}
			}
			return []string{"ports", "firewall", "packages"}
		case RuleToxicPublicSSH:
			return []string{"ports", "firewall", "ssh"}
		}
		return []string{"ports", "firewall", "packages"}
	case models.CategoryCompliance:
		return []string{"compliance"}
	case models.CategoryFIM:
		return []string{"fim"}
	}
	return nil
}

type CarryForwardOptions struct {
	Host                 models.Host
	IncludeFIMTransition bool
	OSVFailed            bool
	OSVEvaluated         bool
	KernelQuerySucceeded bool
	ReferenceNow         time.Time
	CheckFreshness       bool
	CarriedCollectors    map[string]bool
	Suppressions         []models.Suppression
	ApplySuppressions    bool
	SuppressionNow       time.Time
}

// CarryForwardUnverifiedFindings keeps prior findings a pass could not re-derive or re-query.
func CarryForwardUnverifiedFindings(res *AnalysisResult, facts models.SnapshotFacts, previous map[string]models.Finding, includeFIMTransition, osvFailed bool) {
	CarryForwardUnverifiedFindingsWithOptions(res, facts, previous, CarryForwardOptions{
		IncludeFIMTransition: includeFIMTransition,
		OSVFailed:            osvFailed,
	})
}

func CarryForwardUnverifiedFindingsWithOptions(res *AnalysisResult, facts models.SnapshotFacts, previous map[string]models.Finding, opts CarryForwardOptions) {
	if res == nil {
		return
	}
	refNow := opts.ReferenceNow
	changed := false

	kernelAssessment := kernelposture.Evaluate(opts.Host, facts, refNow, opts.CarriedCollectors)
	kernelCollectorsOK := kernelPostureCollectorsVerified(facts, opts)
	kernelPostureAuthoritative := kernelCollectorsOK &&
		kernelAssessment.RebootObservation.Reason == "" &&
		(kernelAssessment.RebootObservation.State == models.ObservationStatePresent ||
			kernelAssessment.RebootObservation.State == models.ObservationStateAbsent)
	kernelCVEClosure := opts.OSVEvaluated && !opts.OSVFailed && opts.KernelQuerySucceeded && kernelPostureAuthoritative

	var fimByPath map[string]models.FIMEntry
	fimEntries := func() map[string]models.FIMEntry {
		if fimByPath == nil {
			fimByPath = fimEntryMap(facts.FIM)
		}
		return fimByPath
	}

	if len(previous) > 0 {
		for i := range res.Findings {
			emitted := res.Findings[i]
			prev, ok := previous[emitted.Fingerprint]
			if !ok {
				continue
			}
			protect := false
			if emitted.RuleID == RuleCVEPackage && evidenceBool(prev.Evidence, "kernel_package") {
				protect = !kernelCVEClosure
			}
			if !protect && emitted.RuleID == RuleFIMLdSoPreloadPresent && fimPreloadObservationUntrusted(facts, fimEntries(), refNow) {
				protect = true
			}
			if !protect && emitted.RuleID == RuleFIMCriticalFileChanged {
				protect = opts.IncludeFIMTransition || fimTransitionUntrusted(facts, fimEntries(), prev, opts)
			}
			if !protect {
				switch emitted.RuleID {
				case RuleProcessMasquerade, RuleProcessFileless:
					protect = !processInspectionCollectorVerified(facts, opts)
				case RuleContainerLdSoPreload:
					protect = !containerPreloadCollectorVerified(facts, opts) || !containerPreloadEmissionTrusted(emitted, facts, refNow)
				case RuleKernelRebootRequired:
					protect = !kernelCollectorsOK
				case RuleFIMLdSoPreloadPresent:
					protect = !fimCollectorVerifiedForCarry(facts, opts)
				default:
					for _, collector := range FindingCollectors(emitted) {
						if collectorUnverifiedForCarry(facts, collector, opts) {
							protect = true
							break
						}
					}
				}
			}
			if protect {
				res.Findings[i] = cloneCarriedFinding(prev)
				changed = true
			}
		}
	}

	present := make(map[string]struct{}, len(res.Findings))
	for _, finding := range res.Findings {
		present[finding.Fingerprint] = struct{}{}
	}
	if len(previous) > 0 {
		fingerprints := make([]string, 0, len(previous))
		for fingerprint := range previous {
			if _, ok := present[fingerprint]; ok {
				continue
			}
			fingerprints = append(fingerprints, fingerprint)
		}
		sort.Strings(fingerprints)

		for _, fingerprint := range fingerprints {
			prev, ok := previous[fingerprint]
			if !ok {
				continue
			}
			carry := shouldCarryForwardFinding(prev, facts, opts, kernelAssessment, kernelCollectorsOK, kernelPostureAuthoritative, kernelCVEClosure, fimEntries)
			if !carry {
				continue
			}
			res.Findings = append(res.Findings, cloneCarriedFinding(prev))
			changed = true
		}
	}

	upgradeKernelRebootSeverity(res.Findings, facts, kernelAssessment)
	if opts.ApplySuppressions {
		ApplySuppressions(res.Findings, opts.Host.ID, opts.Suppressions, opts.SuppressionNow)
		res.FindingCounts = CountOpenFindings(res.Findings)
		res.PostureScore = nodePostureScore(facts, res.Findings, ComputePostureScore(res.Findings))
		return
	}
	if changed {
		res.FindingCounts = CountOpenFindings(res.Findings)
		res.PostureScore = nodePostureScore(facts, res.Findings, ComputePostureScore(res.Findings))
	}
}

func upgradeKernelRebootSeverity(findings []models.Finding, facts models.SnapshotFacts, assessment kernelposture.Assessment) {
	highKernelCVE := false
	for _, finding := range findings {
		if finding.Category != models.CategoryCVE || !evidenceBool(finding.Evidence, "kernel_package") ||
			!evidenceBool(finding.Evidence, "running") ||
			models.SeverityRank(finding.Severity) < models.SeverityRank(models.SeverityHigh) {
			continue
		}
		if !kernelCVEMatchesCurrentKernel(finding.Evidence, facts, assessment) {
			continue
		}
		highKernelCVE = true
		break
	}
	if !highKernelCVE {
		return
	}
	for i := range findings {
		if findings[i].RuleID == RuleKernelRebootRequired &&
			models.SeverityRank(findings[i].Severity) < models.SeverityRank(models.SeverityHigh) {
			findings[i].Severity = models.SeverityHigh
		}
	}
}

func kernelCVEMatchesCurrentKernel(evidence map[string]any, facts models.SnapshotFacts, assessment kernelposture.Assessment) bool {
	if evidence == nil || assessment.RunningPackage == nil || assessment.RebootObservation.State == models.ObservationStateUnknown {
		return false
	}
	cveKernel, ok := evidence["running_kernel"].(string)
	cveKernel = strings.TrimSpace(cveKernel)
	currentKernel := strings.TrimSpace(facts.Host.Kernel)
	if !ok || cveKernel == "" || currentKernel == "" || cveKernel != currentKernel {
		return false
	}
	cveVersion, ok := evidence["running_kernel_version"].(string)
	cveVersion = strings.TrimSpace(cveVersion)
	currentVersion := strings.TrimSpace(assessment.RunningPackage.Version)
	if !ok || cveVersion == "" || currentVersion == "" || cveVersion != currentVersion {
		return false
	}
	cveBuild, _ := evidence["running_kernel_build"].(string)
	cveBuild = strings.TrimSpace(cveBuild)
	currentBuild := strings.TrimSpace(assessment.RunningBuild)
	if currentBuild == "" {
		currentBuild = strings.TrimSpace(facts.Host.KernelBuild)
	}
	if (cveBuild != "" || currentBuild != "") && cveBuild != currentBuild {
		return false
	}
	return true
}

func shouldCarryForwardFinding(
	prev models.Finding,
	facts models.SnapshotFacts,
	opts CarryForwardOptions,
	kernelAssessment kernelposture.Assessment,
	kernelCollectorsOK bool,
	kernelPostureAuthoritative bool,
	kernelCVEClosure bool,
	fimEntries func() map[string]models.FIMEntry,
) bool {
	refNow := opts.ReferenceNow
	if opts.IncludeFIMTransition && prev.RuleID == RuleFIMCriticalFileChanged {
		return true
	}
	if prev.RuleID == RuleToxicPublicService && graphEvidenceString(prev.Evidence, "exposure_linkage") == ExposureLinkageLoadedLibrary {
		now := refNow
		if now.IsZero() {
			now = time.Now().UTC()
		}
		for _, collector := range []string{"ports", "firewall", "packages", "loaded_libraries"} {
			ok, _ := models.EvaluateCollectorAuthority(facts, collector, models.CollectorAuthorityOptions{
				ReferenceNow:      now,
				RequireRawReport:  true,
				CarriedCollectors: opts.CarriedCollectors,
			})
			if !ok {
				return true
			}
		}
		return opts.OSVFailed
	}
	switch prev.RuleID {
	case RuleProcessMasquerade, RuleProcessFileless:
		if !processInspectionCollectorVerified(facts, opts) {
			return true
		}
		return liveProcessCarryRequired(prev, facts, refNow)
	case RuleContainerLdSoPreload:
		if !containerPreloadCollectorVerified(facts, opts) {
			return true
		}
		return containerPreloadCarryRequired(prev, facts, refNow)
	case RuleFIMLdSoPreloadPresent:
		if !fimCollectorVerifiedForCarry(facts, opts) {
			return true
		}
		return !fimPreloadVerifiedAbsent(facts, fimEntries(), refNow)
	case RuleFIMCriticalFileChanged:
		return fimTransitionUntrusted(facts, fimEntries(), prev, opts)
	case RuleKernelRebootRequired:
		if !kernelCollectorsOK || !kernelPostureAuthoritative {
			return true
		}
		return !(kernelAssessment.RebootObservation.State == models.ObservationStateAbsent && kernelAssessment.RebootObservation.Reason == "")
	case RuleCVEPackage:
		if evidenceBool(prev.Evidence, "kernel_package") {
			return !kernelCVEClosure
		}
	}
	if opts.OSVFailed && (prev.Category == models.CategoryCVE || prev.RuleID == RuleToxicPublicService) {
		return true
	}
	for _, collector := range FindingCollectors(prev) {
		if collectorUnverifiedForCarry(facts, collector, opts) {
			return true
		}
	}
	return false
}

func strictCollectorAuthority(facts models.SnapshotFacts, collector string, refNow time.Time, carried map[string]bool, requireSchema int, capability string) bool {
	ok, _ := models.EvaluateCollectorAuthority(facts, collector, models.CollectorAuthorityOptions{
		ReferenceNow:       refNow,
		RequireRawReport:   true,
		RequireSchemaVer:   requireSchema,
		RequiredCapability: capability,
		CarriedCollectors:  carried,
	})
	return ok
}

func processInspectionCollectorVerified(facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	return strictCollectorAuthority(facts, "processes", opts.ReferenceNow, opts.CarriedCollectors,
		models.CurrentEvidenceSchemaVersion, models.CapabilityProcessExeInspection)
}

func containerPreloadCollectorVerified(facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	return strictCollectorAuthority(facts, "docker", opts.ReferenceNow, opts.CarriedCollectors,
		models.CurrentEvidenceSchemaVersion, models.CapabilityContainerPreloadCheck)
}

func kernelPostureCollectorsVerified(facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	if !strictCollectorAuthority(facts, "host", opts.ReferenceNow, opts.CarriedCollectors,
		models.CurrentEvidenceSchemaVersion, models.CapabilityKernelPosture) {
		return false
	}
	return strictCollectorAuthority(facts, "packages", opts.ReferenceNow, opts.CarriedCollectors, 0, "")
}

func collectorUnverifiedForCarry(facts models.SnapshotFacts, collector string, opts CarryForwardOptions) bool {
	if opts.CarriedCollectors != nil && opts.CarriedCollectors[collector] {
		return true
	}
	rep, hasRep := facts.RawCollectorReport(collector)
	strict := opts.CheckFreshness ||
		facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion ||
		(hasRep && rep.Observation != nil)
	if strict {
		return !strictCollectorAuthority(facts, collector, opts.ReferenceNow, opts.CarriedCollectors, 0, "")
	}
	if hasRep && rep.Truncated {
		return true
	}
	return !facts.CollectorAuthoritative(collector)
}

func fimCollectorVerifiedForCarry(facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	if opts.CarriedCollectors != nil && opts.CarriedCollectors["fim"] {
		return false
	}
	rep, hasRep := facts.RawCollectorReport("fim")
	strict := opts.CheckFreshness ||
		facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion ||
		(hasRep && rep.Observation != nil)
	if strict {
		return strictCollectorAuthority(facts, "fim", opts.ReferenceNow, opts.CarriedCollectors, 0, "")
	}
	if hasRep && rep.Truncated {
		return false
	}
	return facts.CollectorAuthoritative("fim")
}

func liveProcessCarryRequired(prev models.Finding, facts models.SnapshotFacts, refNow time.Time) bool {
	pid := evidenceInt(prev.Evidence, "pid")
	if pid <= 0 {
		return true
	}
	prevTicks := evidenceUint64(prev.Evidence, "start_time_ticks")
	var matched *models.ProcessInfo
	for i := range facts.Processes {
		if facts.Processes[i].PID == pid {
			matched = &facts.Processes[i]
			break
		}
	}
	if matched == nil {
		return false
	}
	if matched.StartTimeTicks == 0 || matched.ExeObservation == nil {
		return true
	}
	state, _ := models.EvaluateResourceObservation(matched.ExeObservation, refNow, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, true)
	if state == models.ObservationStateUnknown {
		return true
	}
	if prevTicks > 0 && matched.StartTimeTicks != prevTicks {
		return false
	}
	return state != models.ObservationStatePresent && state != models.ObservationStateAbsent
}

func containerPreloadObservationState(ctr models.DockerContainer, refNow time.Time) (string, string) {
	return models.EvaluateResourceObservation(ctr.PreloadObservation, refNow, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, true)
}

func containerPreloadEmissionTrusted(emitted models.Finding, facts models.SnapshotFacts, refNow time.Time) bool {
	fullID, _ := emitted.Evidence["container_full_id"].(string)
	runtimeName, _ := emitted.Evidence["container_runtime"].(string)
	ctr, ok := resolveUniqueAuthoritativeContainer(facts.Docker.Containers, fullID, runtimeName)
	if !ok {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(ctr.State), "running") {
		return false
	}
	state, reason := containerPreloadObservationState(ctr, refNow)
	return state == models.ObservationStatePresent && reason == ""
}

func containerPreloadCarryRequired(prev models.Finding, facts models.SnapshotFacts, refNow time.Time) bool {
	fullID, _ := prev.Evidence["container_full_id"].(string)
	runtimeName, _ := prev.Evidence["container_runtime"].(string)
	ctr, ok := resolveUniqueAuthoritativeContainer(facts.Docker.Containers, fullID, runtimeName)
	if !ok {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(ctr.State), "running") {
		return true
	}
	state, reason := containerPreloadObservationState(ctr, refNow)
	return !(state == models.ObservationStateAbsent && reason == "")
}

func fimEntryUntrusted(facts models.SnapshotFacts, entries map[string]models.FIMEntry, path string, refNow time.Time) bool {
	entry, ok := entries[path]
	if !ok {
		return true
	}
	state := fimEntryEffectiveState(entry, ok, refNow, facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion)
	return state == "unknown" || state == "unmonitored"
}

func fimTransitionUntrusted(facts models.SnapshotFacts, entries map[string]models.FIMEntry, prev models.Finding, opts CarryForwardOptions) bool {
	if !fimCollectorVerifiedForCarry(facts, opts) {
		return true
	}
	path, _ := prev.Evidence["path"].(string)
	if strings.TrimSpace(path) == "" {
		return true
	}
	return fimEntryUntrusted(facts, entries, path, opts.ReferenceNow)
}

func fimPreloadVerifiedAbsent(facts models.SnapshotFacts, entries map[string]models.FIMEntry, refNow time.Time) bool {
	entry, ok := entries[ldSoPreloadPath]
	if !ok {
		return false
	}
	return fimEntryEffectiveState(entry, ok, refNow, facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion) == "absent"
}

func fimPreloadObservationUntrusted(facts models.SnapshotFacts, entries map[string]models.FIMEntry, refNow time.Time) bool {
	return fimEntryUntrusted(facts, entries, ldSoPreloadPath, refNow)
}

func cloneCarriedFinding(prev models.Finding) models.Finding {
	out := prev
	evidence := make(map[string]any, len(prev.Evidence)+1)
	for key, value := range prev.Evidence {
		evidence[key] = value
	}
	evidence["evidence_carried_forward"] = true
	out.Evidence = evidence
	out.CVEIDs = append([]string(nil), prev.CVEIDs...)
	out.Controls = append([]string(nil), prev.Controls...)
	out.ToxicFactors = append([]string(nil), prev.ToxicFactors...)
	if prev.Suppression != nil {
		suppression := *prev.Suppression
		out.Suppression = &suppression
	}
	return out
}

func evidenceInt(evidence map[string]any, key string) int {
	if evidence == nil {
		return 0
	}
	switch value := evidence[key].(type) {
	case int:
		return value
	case int32:
		return int(value)
	case int64:
		return int(value)
	case uint:
		return int(value)
	case uint64:
		return int(value)
	case float64:
		return int(value)
	case float32:
		return int(value)
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(value))
		if err == nil {
			return parsed
		}
	}
	return 0
}

func evidenceUint64(evidence map[string]any, key string) uint64 {
	if evidence == nil {
		return 0
	}
	switch value := evidence[key].(type) {
	case uint64:
		return value
	case uint:
		return uint64(value)
	case int:
		if value > 0 {
			return uint64(value)
		}
	case int64:
		if value > 0 {
			return uint64(value)
		}
	case float64:
		if value > 0 {
			return uint64(value)
		}
	case float32:
		if value > 0 {
			return uint64(value)
		}
	case string:
		parsed, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		if err == nil {
			return parsed
		}
	}
	return 0
}

func stampEvidenceProvenance(evidence map[string]any, snapshotID string, observedAt time.Time) {
	if evidence == nil {
		return
	}
	if !observedAt.IsZero() {
		evidence["evidence_observed_at"] = observedAt.UTC().Format(time.RFC3339Nano)
	}
	evidence["evidence_snapshot_id"] = snapshotID
}

type AnalyzeOptions struct {
	SkipAttackSurface bool
	SkipDrift         bool
	SkipFIM           bool
	ReferenceNow      time.Time
	CarriedCollectors map[string]bool
}

func (a *Analyzer) Analyze(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, prev *models.Snapshot, policy models.Policy, suppressions []models.Suppression) AnalysisResult {
	return a.AnalyzeWithOptions(ctx, workspaceID, host, snap, prev, policy, suppressions, AnalyzeOptions{})
}
func (a *Analyzer) AnalyzeWithOptions(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, prev *models.Snapshot, policy models.Policy, suppressions []models.Suppression, opts AnalyzeOptions) AnalysisResult {
	if a == nil {
		a = &Analyzer{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()
	refNow := opts.ReferenceNow
	if refNow.IsZero() && !snap.CreatedAt.IsZero() {
		refNow = snap.CreatedAt
	}
	observedAt := snap.CollectedAt
	if observedAt.IsZero() {
		observedAt = refNow
	}
	if observedAt.IsZero() {
		observedAt = now
	}
	facts := snap.Facts
	hostname := host.Hostname
	idx := newSnapshotIndex(facts, true)
	var reachIdx *reachabilityIndex
	if hostname == "" {
		hostname = facts.Host.Hostname
	}
	findings := make([]models.Finding, 0)

	makeFinding := func(spec findingSpec) models.Finding {
		parts := make([]string, 0, len(spec.FingerprintParts)+2)
		parts = append(parts, host.ID, spec.RuleID)
		parts = append(parts, spec.FingerprintParts...)
		evidence := spec.Evidence
		if evidence == nil {
			evidence = map[string]any{}
		}
		stampEvidenceProvenance(evidence, snap.ID, observedAt)
		return models.Finding{
			ID:             id.New("fnd"),
			WorkspaceID:    workspaceID,
			HostID:         host.ID,
			Hostname:       hostname,
			SnapshotID:     snap.ID,
			Fingerprint:    Fingerprint(parts...),
			RuleID:         spec.RuleID,
			Category:       spec.Category,
			Severity:       spec.Severity,
			Status:         models.FindingStatusOpen,
			Title:          spec.Title,
			Description:    spec.Description,
			Evidence:       evidence,
			Remediation:    spec.Remediation,
			RemediationCmd: spec.RemediationCmd,
			ToxicFactors:   spec.ToxicFactors,
			CVEIDs:         spec.CVEIDs,
			Controls:       ControlsForRule(spec.RuleID, string(spec.Category)),
			Port:           spec.Port,
			Service:        spec.Service,
			FirstSeenAt:    now,
			LastSeenAt:     now,
		}
	}
	add := func(spec findingSpec) models.Finding {
		finding := makeFinding(spec)
		findings = append(findings, finding)
		return finding
	}

	firewall := facts.Firewall
	sockets := groupedSockets(facts.Ports, idx.fwIdx)
	extraSensitive := sensitivePortSet(policy.AdditionalSensitivePorts)

	// An unavailable or partial firewall collector cannot prove the firewall is inactive.
	firewallUnavailable := !facts.CollectorAuthoritative("firewall") && !firewall.Active
	if !firewall.Active && !firewallUnavailable {
		severity := models.SeverityHigh
		sensitive := make([]string, 0)
		for _, socket := range sockets {
			if socket.Public && isSensitivePortWithAdditional(socket.Port, extraSensitive) {
				sensitive = append(sensitive, fmt.Sprintf("%d/%s", socket.Port, normalizeProtocol(socket.Protocol)))
			}
		}
		if len(sensitive) > 0 {
			severity = models.SeverityCritical
		}
		add(findingSpec{
			RuleID:      RuleFirewallInactive,
			Category:    models.CategoryFirewall,
			Severity:    severity,
			Title:       "Host firewall is inactive",
			Description: "No host firewall is enforcing inbound policy, so every publicly bound service is reachable from the network.",
			Evidence: map[string]any{
				"backend":         firewall.Backend,
				"default_inbound": firewall.DefaultInbound,
				"sensitive_ports": sensitive,
			},
			Remediation:    "Enable the host firewall and deny inbound traffic unless it is explicitly required.",
			RemediationCmd: firewallEnableCommand(firewall.Backend),
		})
	} else if firewall.Active && idx.fwIdx.effectiveDefaultAllow() {
		add(findingSpec{
			RuleID:      RuleFirewallDefaultAllow,
			Category:    models.CategoryFirewall,
			Severity:    models.SeverityHigh,
			Title:       "Firewall default inbound policy is allow",
			Description: "The firewall is active but permits all inbound traffic by default, which defeats its purpose.",
			Evidence: map[string]any{
				"backend":         firewall.Backend,
				"default_inbound": firewall.DefaultInbound,
				"rule_count":      len(firewall.Rules),
			},
			Remediation:    "Change the default inbound policy to deny, then allow only required ports.",
			RemediationCmd: firewallDefaultDenyCommand(firewall.Backend),
		})
	}

	sshPort := facts.SSH.Port
	if sshPort == 0 {
		sshPort = 22
	}
	sshSocket, sshFound := findSSHSocket(facts.Ports, sshPort, idx.fwIdx)
	sshExposed := sshFound && idx.fwIdx.status(sshSocket) == FirewallStatusExposed
	passwordAuth := isYes(facts.SSH.PasswordAuthentication)

	exposurePorts := make([]models.ListeningSocket, 0, len(facts.Ports))
	for _, socket := range facts.Ports {
		if isTailscaleSocket(socket) && !idx.socketIsContainerOwned(socket) {
			continue
		}
		exposurePorts = append(exposurePorts, socket)
	}
	for _, socket := range groupedSockets(exposurePorts, idx.fwIdx) {
		status := idx.fwIdx.status(socket)
		if isSensitivePortWithAdditional(socket.Port, extraSensitive) {
			attribution, standardService := classifySensitivePort(socket, extraSensitive)
			service := strings.TrimSpace(socket.Process)
			if service == "" {
				service = fmt.Sprintf("port-%d", socket.Port)
			}
			switch status {
			case FirewallStatusExposed:
				scope := classifyExposureScope(socket, host, facts, idx.fwIdx, now, true)
				evidence := exposureEvidence(socket, status, firewall)
				evidence["service_attribution"] = attribution
				if standardService != "" {
					evidence["standard_port_service"] = standardService
				}
				applyExposureScopeEvidence(evidence, scope, status, true)
				title := fmt.Sprintf("Sensitive service port %d exposed on %s", socket.Port, exposureScopePhrase(scope))
				description := fmt.Sprintf("%s is bound on port %d with exposure scope %s.", service, socket.Port, scope)
				if scope == ExposureScopePublicHostIP {
					title = fmt.Sprintf("Sensitive service port %d exposed to the internet", socket.Port)
					description = fmt.Sprintf("%s is bound publicly on port %d and the host firewall permits inbound access; the host interface has a public IP. Upstream cloud security groups or network routers are not observable from the host.", service, socket.Port)
				}
				add(findingSpec{
					RuleID:           RuleExposureSensitive,
					Category:         models.CategoryExposure,
					Severity:         models.SeverityCritical,
					Title:            title,
					Description:      description,
					Evidence:         evidence,
					Remediation:      "Bind the service to localhost or restrict the port to trusted source addresses.",
					RemediationCmd:   fmt.Sprintf("sudo ufw deny %d/%s", socket.Port, normalizeProtocol(socket.Protocol)),
					Port:             socket.Port,
					Service:          service,
					FingerprintParts: []string{"port", fmt.Sprintf("%d", socket.Port), normalizeProtocol(socket.Protocol)},
				})
			case FirewallStatusBlocked, FirewallStatusRestricted:
				scope := classifyExposureScope(socket, host, facts, idx.fwIdx, now, false)
				evidence := exposureEvidence(socket, status, firewall)
				evidence["service_attribution"] = attribution
				if standardService != "" {
					evidence["standard_port_service"] = standardService
				}
				applyExposureScopeEvidence(evidence, scope, status, false)
				severity := models.SeverityLow
				title := fmt.Sprintf("Sensitive service port %d is blocked by the host firewall", socket.Port)
				if status == FirewallStatusRestricted {
					severity = models.SeverityMedium
					title = fmt.Sprintf("Sensitive service port %d is restricted by the host firewall", socket.Port)
				}
				add(findingSpec{
					RuleID:           RuleExposureFirewalled,
					Category:         models.CategoryExposure,
					Severity:         severity,
					Title:            title,
					Description:      fmt.Sprintf("%s listens on port %d, but the host firewall blocks or restricts inbound access to this listener (exposure scope %s). A future firewall change could expose it.", service, socket.Port, scope),
					Evidence:         evidence,
					Remediation:      "Bind the service to localhost where possible and keep restrictive firewall rules in place.",
					Port:             socket.Port,
					Service:          service,
					FingerprintParts: []string{"port", fmt.Sprintf("%d", socket.Port), normalizeProtocol(socket.Protocol)},
				})
			}
			continue
		}

		if status != FirewallStatusExposed {
			continue
		}
		if socket.Port == sshPort || socket.Port == 22 {
			continue
		}
		scope := classifyExposureScope(socket, host, facts, idx.fwIdx, now, true)
		if socket.Port == 80 || socket.Port == 443 {
			service := portServiceName(socket.Port)
			evidence := exposureEvidence(socket, status, firewall)
			applyExposureScopeEvidence(evidence, scope, status, true)
			title := fmt.Sprintf("Web port %d exposed on %s", socket.Port, exposureScopePhrase(scope))
			description := fmt.Sprintf("Port %d is reachable on %s. Confirm that access is intentional and hardened.", socket.Port, exposureScopePhrase(scope))
			if scope == ExposureScopePublicHostIP {
				title = fmt.Sprintf("Web port %d exposed to the internet", socket.Port)
				description = fmt.Sprintf("Port %d is reachable from the internet. Confirm that public web access is intentional and hardened.", socket.Port)
			}
			add(findingSpec{
				RuleID:           RuleExposurePublicPort,
				Category:         models.CategoryExposure,
				Severity:         models.SeverityLow,
				Title:            title,
				Description:      description,
				Evidence:         evidence,
				Remediation:      "Restrict the port to trusted networks if public access is not required.",
				Port:             socket.Port,
				Service:          service,
				FingerprintParts: []string{"port", fmt.Sprintf("%d", socket.Port), normalizeProtocol(socket.Protocol)},
			})
			continue
		}
		if isWellKnownPort(socket.Port) {
			continue
		}
		service := socket.Process
		if service == "" {
			service = "unknown"
		}
		evidence := exposureEvidence(socket, status, firewall)
		applyExposureScopeEvidence(evidence, scope, status, true)
		title := fmt.Sprintf("Non-standard port %d exposed on %s", socket.Port, exposureScopePhrase(scope))
		description := fmt.Sprintf("Port %d (%s) is reachable on %s and does not correspond to a standard public service.", socket.Port, service, exposureScopePhrase(scope))
		if scope == ExposureScopePublicHostIP {
			title = fmt.Sprintf("Non-standard port %d exposed to the internet", socket.Port)
			description = fmt.Sprintf("Port %d (%s) is reachable from the internet and does not correspond to a standard public service.", socket.Port, service)
		}
		add(findingSpec{
			RuleID:           RuleExposurePublicPort,
			Category:         models.CategoryExposure,
			Severity:         models.SeverityMedium,
			Title:            title,
			Description:      description,
			Evidence:         evidence,
			Remediation:      "Close the port or restrict it to known source addresses.",
			RemediationCmd:   fmt.Sprintf("sudo ufw deny %d/%s", socket.Port, normalizeProtocol(socket.Protocol)),
			Port:             socket.Port,
			Service:          service,
			FingerprintParts: []string{"port", fmt.Sprintf("%d", socket.Port), normalizeProtocol(socket.Protocol)},
		})
	}

	if facts.SSH.Present || sshFound {
		if isYes(facts.SSH.PermitRootLogin) {
			severity := models.SeverityHigh
			if sshExposed && passwordAuth {
				severity = models.SeverityCritical
			}
			add(findingSpec{
				RuleID:      RuleSSHRootLogin,
				Category:    models.CategorySSH,
				Severity:    severity,
				Title:       "SSH permits root login",
				Description: "The SSH daemon allows direct root logins, increasing the impact of a compromised credential.",
				Evidence: map[string]any{
					"permit_root_login":      facts.SSH.PermitRootLogin,
					"password_auth":          facts.SSH.PasswordAuthentication,
					"ssh_publicly_reachable": sshExposed,
					"port":                   sshPort,
				},
				Remediation:      "Set PermitRootLogin to no and use a non-root account with sudo.",
				RemediationCmd:   `sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sudo systemctl reload sshd`,
				Port:             sshPort,
				Service:          "ssh",
				FingerprintParts: []string{"ssh-root-login"},
			})
		}
		if passwordAuth {
			severity := models.SeverityMedium
			if sshExposed {
				severity = models.SeverityHigh
			}
			add(findingSpec{
				RuleID:      RuleSSHPasswordAuth,
				Category:    models.CategorySSH,
				Severity:    severity,
				Title:       "SSH password authentication is enabled",
				Description: "SSH accepts passwords, which are vulnerable to guessing and replay attacks compared with key-based authentication.",
				Evidence: map[string]any{
					"password_authentication": facts.SSH.PasswordAuthentication,
					"root_login":              facts.SSH.PermitRootLogin,
					"ssh_publicly_reachable":  sshExposed,
					"port":                    sshPort,
				},
				Remediation:      "Disable password authentication and require SSH keys.",
				RemediationCmd:   `sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && sudo systemctl reload sshd`,
				Port:             sshPort,
				Service:          "ssh",
				FingerprintParts: []string{"ssh-password-auth"},
			})
		}
		if isYes(facts.SSH.PermitEmptyPasswords) {
			add(findingSpec{
				RuleID:      RuleSSHEmptyPasswords,
				Category:    models.CategorySSH,
				Severity:    models.SeverityCritical,
				Title:       "SSH permits empty passwords",
				Description: "SSH accounts can authenticate with empty passwords, allowing unauthenticated access.",
				Evidence: map[string]any{
					"permit_empty_passwords": facts.SSH.PermitEmptyPasswords,
					"port":                   sshPort,
				},
				Remediation:      "Set PermitEmptyPasswords to no and audit accounts for empty passwords.",
				RemediationCmd:   `sudo sed -i 's/^#\?PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && sudo systemctl reload sshd`,
				Port:             sshPort,
				Service:          "ssh",
				FingerprintParts: []string{"ssh-empty-passwords"},
			})
		}
	}

	for _, container := range facts.Docker.Containers {
		key := containerKey(container)
		evidence := map[string]any{
			"container_id":    container.ID,
			"container":       container.Name,
			"image":           container.Image,
			"privileged":      container.Privileged,
			"docker_sock":     container.DockerSock,
			"running_as_root": container.RunningAsRoot,
		}
		if container.Privileged {
			add(findingSpec{
				RuleID:           RuleDockerPrivileged,
				Category:         models.CategoryDocker,
				Severity:         models.SeverityHigh,
				Title:            "Privileged Docker container running",
				Description:      fmt.Sprintf("Container %q runs with extended privileges, weakening container isolation.", container.Name),
				Evidence:         evidence,
				Remediation:      "Remove the privileged flag and grant only the specific capabilities the workload needs.",
				Service:          container.Name,
				FingerprintParts: []string{"container", key},
			})
		}
		if container.DockerSock {
			add(findingSpec{
				RuleID:           RuleDockerSockMount,
				Category:         models.CategoryDocker,
				Severity:         models.SeverityCritical,
				Title:            "Docker container has access to the Docker socket",
				Description:      fmt.Sprintf("Container %q mounts the Docker socket, giving it effective control over the host.", container.Name),
				Evidence:         evidence,
				Remediation:      "Remove the Docker socket mount and use a restricted API proxy if control is required.",
				Service:          container.Name,
				FingerprintParts: []string{"container", key},
			})
		}
		if container.RunningAsRoot {
			add(findingSpec{
				RuleID:           RuleDockerRootUser,
				Category:         models.CategoryDocker,
				Severity:         models.SeverityMedium,
				Title:            "Docker container runs as root",
				Description:      fmt.Sprintf("Container %q runs as the root user, increasing the impact of a container compromise.", container.Name),
				Evidence:         evidence,
				Remediation:      "Set a non-root USER in the container image or via the container runtime.",
				Service:          container.Name,
				FingerprintParts: []string{"container", key},
			})
		}
		if container.HostNetwork || container.HostPID || container.HostIPC {
			namespaces := make([]string, 0, 3)
			if container.HostNetwork {
				namespaces = append(namespaces, "network")
			}
			if container.HostPID {
				namespaces = append(namespaces, "pid")
			}
			if container.HostIPC {
				namespaces = append(namespaces, "ipc")
			}
			add(findingSpec{
				RuleID:           RuleDockerHostNamespace,
				Category:         models.CategoryDocker,
				Severity:         models.SeverityHigh,
				Title:            "Docker container shares host namespaces",
				Description:      fmt.Sprintf("Container %q shares the host %s namespace, weakening isolation from the host.", container.Name, strings.Join(namespaces, ", ")),
				Evidence:         evidence,
				ToxicFactors:     namespaces,
				Remediation:      "Remove host namespace sharing unless it is strictly required.",
				Service:          container.Name,
				FingerprintParts: []string{"container", key},
			})
		}
	}

	evaluateContainerPreloadFindings(host, snap, facts.Docker.Containers, refNow, opts.CarriedCollectors, add)
	evaluateProcessMasqueradeFindings(facts, host, snap, refNow, opts.CarriedCollectors, add)

	addStaleLibraryFindings(facts, idx.fwIdx, add)

	certHighDays, certWarnDays := certWindows(policy)
	for _, cert := range facts.TLSCerts {
		if cert.Error != "" {
			continue
		}
		port := certTargetPort(cert.Target)
		public := port != 0 && idx.publicPorts[port]
		evidence := map[string]any{
			"source":         cert.Source,
			"target":         cert.Target,
			"issuer":         cert.Issuer,
			"days_remaining": cert.DaysRemaining,
			"not_after":      cert.NotAfter.Format(time.RFC3339),
			"expired":        cert.Expired,
			"self_signed":    cert.SelfSigned,
			"public":         public,
		}
		certParts := []string{cert.Source, cert.Target, cert.Subject}
		if cert.Expired || cert.DaysRemaining < 0 {
			add(findingSpec{
				RuleID:           RuleTLSExpired,
				Category:         models.CategoryTLS,
				Severity:         models.SeverityHigh,
				Title:            "TLS certificate is expired",
				Description:      fmt.Sprintf("The certificate for %s is expired, so clients cannot validate the service.", certLabel(cert)),
				Evidence:         evidence,
				Remediation:      "Renew and deploy the certificate.",
				RemediationCmd:   "sudo certbot renew --force-renewal",
				Service:          cert.Target,
				FingerprintParts: certParts,
			})
		} else if cert.DaysRemaining <= certHighDays {
			add(findingSpec{
				RuleID:           RuleTLSExpiringSoon,
				Category:         models.CategoryTLS,
				Severity:         models.SeverityHigh,
				Title:            "TLS certificate expires soon",
				Description:      fmt.Sprintf("The certificate for %s expires in %d day(s).", certLabel(cert), cert.DaysRemaining),
				Evidence:         evidence,
				Remediation:      "Renew and deploy the certificate before it expires.",
				RemediationCmd:   "sudo certbot renew",
				Service:          cert.Target,
				FingerprintParts: certParts,
			})
		} else if cert.DaysRemaining <= certWarnDays {
			add(findingSpec{
				RuleID:           RuleTLSExpiringSoon,
				Category:         models.CategoryTLS,
				Severity:         models.SeverityMedium,
				Title:            "TLS certificate expires soon",
				Description:      fmt.Sprintf("The certificate for %s expires in %d day(s).", certLabel(cert), cert.DaysRemaining),
				Evidence:         evidence,
				Remediation:      "Renew and deploy the certificate before it expires.",
				RemediationCmd:   "sudo certbot renew",
				Service:          cert.Target,
				FingerprintParts: certParts,
			})
		}
		if cert.SelfSigned {
			severity := models.SeverityLow
			if public {
				severity = models.SeverityMedium
			}
			add(findingSpec{
				RuleID:           RuleTLSSelfSigned,
				Category:         models.CategoryTLS,
				Severity:         severity,
				Title:            "TLS certificate is self-signed",
				Description:      fmt.Sprintf("The certificate for %s is self-signed, so clients cannot trust it without a custom trust store.", certLabel(cert)),
				Evidence:         evidence,
				Remediation:      "Replace the self-signed certificate with one from a trusted CA.",
				Service:          cert.Target,
				FingerprintParts: certParts,
			})
		}
		if IsLegacyTLSVersion(cert.TLSVersion) {
			add(findingSpec{
				RuleID:      RuleTLSLegacyProtocol,
				Category:    models.CategoryTLS,
				Severity:    models.SeverityHigh,
				Title:       fmt.Sprintf("TLS listener %s negotiates a legacy protocol", certLabel(cert)),
				Description: fmt.Sprintf("The endpoint %s completed a handshake using %s, which is deprecated and no longer considered secure.", certLabel(cert), cert.TLSVersion),
				Evidence: map[string]any{
					"target":       cert.Target,
					"tls_version":  cert.TLSVersion,
					"cipher_suite": cert.CipherSuite,
					"source":       cert.Source,
				},
				Remediation:      "Disable TLS 1.0 and TLS 1.1 and require TLS 1.2 or later.",
				Service:          cert.Target,
				FingerprintParts: []string{"tls-legacy-protocol", cert.Target},
			})
		}
		if reason := WeakKeyReason(cert); reason != "" {
			add(findingSpec{
				RuleID:      RuleTLSWeakKey,
				Category:    models.CategoryTLS,
				Severity:    models.SeverityHigh,
				Title:       fmt.Sprintf("TLS certificate for %s uses weak cryptography", certLabel(cert)),
				Description: fmt.Sprintf("The certificate for %s uses cryptography that is below current minimum strength: %s.", certLabel(cert), reason),
				Evidence: map[string]any{
					"target":          cert.Target,
					"public_key_algo": cert.PublicKeyAlgo,
					"public_key_bits": cert.PublicKeyBits,
					"signature_algo":  cert.SignatureAlgo,
					"reason":          reason,
					"source":          cert.Source,
				},
				Remediation:      "Reissue the certificate with at least a 2048-bit RSA or 256-bit ECDSA key and a SHA-256 or stronger signature.",
				Service:          cert.Target,
				FingerprintParts: []string{"tls-weak-key", cert.Target},
			})
		}
		liveHandshake := cert.Source == "probe" && (cert.TLSVersion != "" || cert.KeyExchange != "")
		if liveHandshake && !cert.PQCKeyExchange {
			add(findingSpec{
				RuleID:      RuleCryptoNoPQCKex,
				Category:    models.CategoryTLS,
				Severity:    pqcKexSeverity(policy),
				Title:       fmt.Sprintf("TLS listener %s does not negotiate post-quantum key exchange", certLabel(cert)),
				Description: fmt.Sprintf("The endpoint %s completed a classical key exchange, so recorded traffic could be decrypted by a future quantum computer.", certLabel(cert)),
				Evidence: map[string]any{
					"protocol":     "tls",
					"target":       cert.Target,
					"tls_version":  cert.TLSVersion,
					"key_exchange": cert.KeyExchange,
					"cipher_suite": cert.CipherSuite,
				},
				Remediation:      "Enable a post-quantum hybrid key exchange group (for example X25519MLKEM768) on the TLS listener.",
				Service:          cert.Target,
				FingerprintParts: []string{"crypto-no-pqc-kex", "tls", cert.Target},
			})
		}
	}

	if facts.Compliance != nil && len(facts.Compliance.SSHKexAlgorithms) > 0 && !facts.Compliance.SSHPQCKex {
		add(findingSpec{
			RuleID:      RuleCryptoNoPQCKex,
			Category:    models.CategorySSH,
			Severity:    pqcKexSeverity(policy),
			Title:       "SSH does not negotiate post-quantum key exchange",
			Description: "The SSH daemon offers no post-quantum hybrid key exchange, so recorded sessions could be decrypted by a future quantum computer.",
			Evidence: map[string]any{
				"protocol":           "ssh",
				"ssh_kex_algorithms": append([]string(nil), facts.Compliance.SSHKexAlgorithms...),
			},
			Remediation:      "Enable a post-quantum hybrid key exchange algorithm in the SSH daemon configuration and reload sshd.",
			Service:          "ssh",
			FingerprintParts: []string{"crypto-no-pqc-kex", "ssh"},
		})
	}

	type cveExposure struct {
		finding models.Finding
		socket  models.ListeningSocket
		exposed bool
	}
	var cveFindings []cveExposure
	runningKernelHigh := false
	queryPackages, kernelAssessment, kernelSourceAlias := OSVPackagesForHostWithOptions(facts.Packages, host, facts, refNow, opts.CarriedCollectors)
	runningResolved := kernelRunningResolved(kernelAssessment)
	var runningPkg models.PackageInfo
	canonicalRunningKey := ""
	if runningResolved {
		runningPkg = normalizedKernelPackage(*kernelAssessment.RunningPackage, host, facts)
		canonicalRunningKey = pkgKey(runningPkg)
	}
	osvCanEval := a.osv != nil
	if checker, ok := a.osv.(OSVCapabilityChecker); ok {
		osvCanEval = checker.CanEvaluateQueries()
	}
	hasEligibleQueries := slices.ContainsFunc(queryPackages, osvQueryEligible)
	runningKernelEligible := kernelAssessment.RunningPackage != nil &&
		slices.ContainsFunc(queryPackages, func(p models.PackageInfo) bool {
			return p.Name == kernelAssessment.RunningPackage.Name && p.Version == kernelAssessment.RunningPackage.Version && osvQueryEligible(p)
		})
	osvFailed := false
	var vulnsByPackage map[string][]Vulnerability
	if policy.EnableOSV && osvCanEval && len(queryPackages) > 0 {
		var err error
		vulnsByPackage, err = a.osv.QueryBatch(ctx, queryPackages)
		if err != nil {
			osvFailed = true
		}
		for sourceKey, aliasPkg := range kernelSourceAlias {
			sourceVulns, ok := vulnsByPackage[sourceKey]
			if !ok {
				continue
			}
			delete(vulnsByPackage, sourceKey)
			if len(sourceVulns) == 0 {
				continue
			}
			canonicalKey := pkgKey(aliasPkg)
			vulnsByPackage[canonicalKey] = mergeVulnerabilitiesForEcosystem(aliasPkg.Ecosystem, vulnsByPackage[canonicalKey], sourceVulns)
		}
	}
	if len(vulnsByPackage) > 0 {
		reachIdx = newReachabilityIndexWithFirewall(facts, idx.fwIdx)
		packages := make(map[string][]models.PackageInfo, len(facts.Packages)+len(queryPackages))
		rawPackagesByKey := make(map[string][]models.PackageInfo, len(facts.Packages))
		queryEcosystemsByKey := make(map[string]string, len(queryPackages))
		for _, pkg := range facts.Packages {
			key := pkgKey(pkg)
			packages[key] = append(packages[key], pkg)
			rawPackagesByKey[key] = append(rawPackagesByKey[key], pkg)
		}
		for _, pkg := range queryPackages {
			key := pkgKey(pkg)
			if _, ok := queryEcosystemsByKey[key]; !ok {
				queryEcosystemsByKey[key] = pkg.Ecosystem
			}
			if runningResolved && key == canonicalRunningKey {
				packages[key] = []models.PackageInfo{runningPkg}
				continue
			}
			if kernelposture.IsKernelImagePackage(pkg) {
				if len(packages[key]) == 0 {
					packages[key] = []models.PackageInfo{pkg}
				}
				continue
			}
			if !slices.Contains(packages[key], pkg) {
				packages[key] = append(packages[key], pkg)
			}
		}
		keys := make([]string, 0, len(vulnsByPackage))
		for key := range vulnsByPackage {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			vulns := vulnsByPackage[key]
			if len(vulns) == 0 {
				continue
			}
			installed := packages[key]
			var pkg models.PackageInfo
			if runningResolved && key == canonicalRunningKey {
				pkg = runningPkg
				installed = []models.PackageInfo{runningPkg}
			} else if len(installed) > 0 {
				pkg = installed[0]
			} else {
				name, version, _ := strings.Cut(key, "@")
				pkg = models.PackageInfo{Name: name, Version: version}
				installed = []models.PackageInfo{pkg}
			}
			if runningResolved && key != canonicalRunningKey &&
				kernelposture.IsKernelImagePackage(pkg) &&
				kernelposture.SameKernelTrack(pkg, *kernelAssessment.RunningPackage) {
				continue
			}
			isConfirmedRunningKernel := kernelAssessment.RunningPackage != nil &&
				(kernelAssessment.RebootObservation.State == models.ObservationStatePresent ||
					kernelAssessment.RebootObservation.State == models.ObservationStateAbsent) &&
				strings.EqualFold(pkg.Name, kernelAssessment.RunningPackage.Name) &&
				pkg.Version == kernelAssessment.RunningPackage.Version &&
				(kernelAssessment.RunningPackage.Arch == "" || pkg.Arch == "" || strings.EqualFold(pkg.Arch, kernelAssessment.RunningPackage.Arch))
			kernelPkg := isConfirmedRunningKernel || kernelposture.IsKernelImagePackage(pkg)
			severity := highestVulnerabilitySeverity(vulns)
			if isConfirmedRunningKernel && models.SeverityRank(severity) >= models.SeverityRank(models.SeverityHigh) {
				runningKernelHigh = true
			}
			cveIDs := vulnerabilityCVEIDs(vulns)
			fixed := firstFixedVersion(vulns)
			fixUnknown := fixed == "" && hasUnknownFixStatus(vulns)
			evidence := map[string]any{
				"package":         pkg.Name,
				"version":         pkg.Version,
				"ecosystem":       pkg.Ecosystem,
				"vulnerabilities": vulnIDs(vulns),
			}
			if arch := uniquePackageArch(installed); arch != "" {
				evidence["arch"] = arch
			}
			resolution := resolveHostPackageExposure(&snap, facts, idx.fwIdx, reachIdx, now, pkg.Name, installed)
			socket, exposed := resolution.socket, resolution.exposed
			if resolution.linkedVersion != "" {
				evidence["version"] = resolution.linkedVersion
			}
			if resolution.linkedArch != "" {
				evidence["arch"] = resolution.linkedArch
			}
			running := idx.packageRunning(pkg.Name)
			if socket.Port != 0 || resolution.loaded {
				running = true
			}
			if isConfirmedRunningKernel {
				running = true
			} else if kernelposture.IsKernelImagePackage(pkg) {
				running = false
			}
			evidence["exposed"] = exposed
			evidence["running"] = running
			if exposed {
				scope := classifyExposureScope(socket, host, facts, idx.fwIdx, now, true)
				evidence["exposure_linkage"] = resolution.linkage
				evidence["port"] = socket.Port
				evidence["protocol"] = normalizeProtocol(socket.Protocol)
				evidence["bind_address"] = socket.BindAddress
				evidence["process"] = socket.Process
				if resolution.linkage == ExposureLinkageLoadedLibrary {
					evidence["listener"] = observedListenerName(socket)
				}
				if socket.PID > 0 {
					evidence["pid"] = socket.PID
				}
				applyExposureScopeEvidence(evidence, scope, FirewallStatusExposed, true)
			}
			if kernelPkg {
				evidence["kernel_package"] = true
			}
			if isConfirmedRunningKernel && kernelAssessment.RunningPackage != nil {
				if source := strings.TrimSpace(kernelAssessment.RunningPackage.Source); source != "" {
					evidence["source_package"] = source
				}
				evidence["manager"] = pkg.Manager
				runningKernel := strings.TrimSpace(facts.Host.Kernel)
				if runningKernel == "" {
					runningKernel = strings.TrimSpace(host.Kernel)
				}
				evidence["running_kernel"] = runningKernel
				evidence["running_kernel_version"] = kernelAssessment.RunningPackage.Version
				evidence["running_kernel_build"] = kernelAssessment.RunningBuild
				if kernelAssessment.RebootRequired {
					evidence["kernel_reboot_required"] = true
					if kernelAssessment.InstalledLatest != nil {
						evidence["installed_kernel_version"] = kernelAssessment.InstalledLatest.Version
					}
				}
			}
			remediation := fmt.Sprintf("No distribution patch is available yet for %s %s; monitor upstream advisories or restrict exposure.", pkg.Name, pkg.Version)
			remediationCmd := ""
			switch {
			case fixed != "":
				evidence["fixed_version"] = fixed
				evidence["fix_available"] = true
				remediation = fmt.Sprintf("Update %s to a patched version.", pkg.Name)
				remediationCmd = packageUpgradeCommand(pkg)
			case !fixUnknown:
				evidence["fix_available"] = false
			default:
				evidence["fix_status"] = "unknown"
				remediation = fmt.Sprintf("Advisory fix information for %s %s could not be fully retrieved; verify distribution advisories or restrict exposure.", pkg.Name, pkg.Version)
			}
			fixEcosystem := pkg.Ecosystem
			if normalized, ok := queryEcosystemsByKey[key]; ok {
				fixEcosystem = normalized
			}
			if isConfirmedRunningKernel && kernelAssessment.RebootRequired && kernelAssessment.InstalledLatest != nil && len(vulns) > 0 {
				allSatisfied := true
				for _, vuln := range vulns {
					if vuln.FixUnknown || strings.TrimSpace(vuln.Fixed) == "" {
						allSatisfied = false
						break
					}
					cmp, err := pkgversion.CompareEcosystem(fixEcosystem, kernelAssessment.InstalledLatest.Version, vuln.Fixed)
					if err != nil || cmp < 0 {
						allSatisfied = false
						break
					}
				}
				if allSatisfied {
					remediation = fmt.Sprintf("Kernel %s is already installed with the fix; reboot the host to boot the installed kernel.", kernelAssessment.InstalledLatest.Version)
					remediationCmd = "sudo reboot"
				}
			}
			if kernelPkg && len(vulns) > 0 {
				allFixed := true
				for _, vuln := range vulns {
					if vuln.FixUnknown || strings.TrimSpace(vuln.Fixed) == "" {
						allFixed = false
						break
					}
				}
				if allFixed {
					fixes := make([]models.PackageFixRequirement, 0, len(vulns)*2)
					seen := make(map[string]int, len(vulns)*2)
					irreconcilable := false
					addFix := func(advisoryID, fixedVersion string) {
						advisoryID = strings.TrimSpace(advisoryID)
						if advisoryID == "" {
							return
						}
						if strings.HasPrefix(strings.ToUpper(advisoryID), "CVE-") {
							advisoryID = strings.ToUpper(advisoryID)
						}
						key := strings.ToUpper(advisoryID)
						if idx, ok := seen[key]; ok {
							existing := fixes[idx].RequiredFixedVersion
							cmp, err := pkgversion.CompareEcosystem(fixEcosystem, existing, fixedVersion)
							if err != nil {
								irreconcilable = true
								return
							}
							if cmp < 0 || (cmp == 0 && fixedVersion < existing) {
								fixes[idx].RequiredFixedVersion = fixedVersion
							}
							return
						}
						seen[key] = len(fixes)
						fixes = append(fixes, models.PackageFixRequirement{
							AdvisoryID:             advisoryID,
							Ecosystem:              fixEcosystem,
							PackageName:            pkg.Name,
							Manager:                pkg.Manager,
							Arch:                   pkg.Arch,
							RequiredFixedVersion:   fixedVersion,
							AdvisorySourceIdentity: pkg.Source,
						})
					}
					for _, vuln := range vulns {
						addFix(vuln.ID, vuln.Fixed)
						if irreconcilable {
							break
						}
						for _, alias := range vuln.Aliases {
							if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(alias)), "CVE-") {
								addFix(alias, vuln.Fixed)
								if irreconcilable {
									break
								}
							}
						}
						if irreconcilable {
							break
						}
					}
					if irreconcilable {
						evidence["fix_status"] = "unknown"
						delete(evidence, "advisory_fixes")
					} else if len(fixes) > 0 {
						sort.Slice(fixes, func(i, j int) bool {
							return fixes[i].AdvisoryID < fixes[j].AdvisoryID
						})
						evidence["advisory_fixes"] = fixes
					}
				}
			}
			fpEcosystem := pkg.Ecosystem
			if rawPkg, ok := findRawPackageForFingerprint(rawPackagesByKey, key, pkg, facts.Packages); ok {
				fpEcosystem = rawPkg.Ecosystem
			}
			finding := add(findingSpec{
				RuleID:           RuleCVEPackage,
				Category:         models.CategoryCVE,
				Severity:         severity,
				Title:            fmt.Sprintf("Vulnerable package: %s %s", pkg.Name, pkg.Version),
				Description:      fmt.Sprintf("%s %s has %d known vulnerability(ies), including %s.", pkg.Name, pkg.Version, len(vulns), cappedJoin(cveIDs, 3)),
				Evidence:         evidence,
				Remediation:      remediation,
				RemediationCmd:   remediationCmd,
				CVEIDs:           cveIDs,
				Service:          pkg.Name,
				FingerprintParts: []string{"package", strings.ToLower(pkg.Name), strings.ToLower(fpEcosystem)},
			})
			var reachPorts []int
			if socket.Port > 0 {
				reachPorts = []int{socket.Port}
			}
			decisions := make([]models.ReachabilityDecision, 0, len(installed))
			for _, candidate := range installed {
				decisions = append(decisions, EvaluateReachability(ReachabilityRequest{
					Snapshot:       &snap,
					PackageName:    pkg.Name,
					PackageVersion: pkg.Version,
					Architecture:   candidate.Arch,
					Service:        pkg.Name,
					Ports:          reachPorts,
					Exposed:        exposed,
					Now:            now,
					Index:          reachIdx,
				}))
			}
			reachability := aggregateReachabilityDecisions(decisions)
			finding.Reachability = &reachability
			findings[len(findings)-1].Reachability = &reachability
			cveFindings = append(cveFindings, cveExposure{finding, socket, exposed})
		}
	}

	if kernelAssessment.RebootRequired && kernelAssessment.RebootObservation.State == models.ObservationStatePresent {
		severity := models.SeverityMedium
		if runningKernelHigh {
			severity = models.SeverityHigh
		}
		evidence := map[string]any{
			"running_kernel_build":   kernelAssessment.RunningBuild,
			"kernel_reboot_required": true,
		}
		runningKernel := strings.TrimSpace(facts.Host.Kernel)
		if runningKernel == "" {
			runningKernel = strings.TrimSpace(host.Kernel)
		}
		evidence["running_kernel"] = runningKernel
		if kernelAssessment.RunningPackage != nil {
			evidence["running_kernel_version"] = kernelAssessment.RunningPackage.Version
		}
		if kernelAssessment.InstalledLatest != nil {
			evidence["installed_kernel_version"] = kernelAssessment.InstalledLatest.Version
		}
		description := "The running kernel is older than the installed kernel package; reboot to activate the patched kernel."
		if kernelAssessment.RunningPackage != nil && kernelAssessment.InstalledLatest != nil {
			description = fmt.Sprintf("Running kernel %s (%s) is older than installed kernel package %s %s; reboot to activate the patched kernel.", runningKernel, kernelAssessment.RunningPackage.Version, kernelAssessment.InstalledLatest.Name, kernelAssessment.InstalledLatest.Version)
		}
		add(findingSpec{
			RuleID:         RuleKernelRebootRequired,
			Category:       models.CategoryExposure,
			Severity:       severity,
			Title:          "Kernel reboot required to activate patched kernel",
			Description:    description,
			Evidence:       evidence,
			Remediation:    "Reboot the host to boot the installed patched kernel.",
			RemediationCmd: "sudo reboot",
		})
	}
	osvEvaluated := policy.EnableOSV && osvCanEval && len(queryPackages) > 0 && hasEligibleQueries && !osvFailed
	kernelQuerySucceeded := osvEvaluated && kernelAssessment.RunningPackage != nil &&
		(kernelAssessment.RebootObservation.State == models.ObservationStatePresent ||
			kernelAssessment.RebootObservation.State == models.ObservationStateAbsent) &&
		runningKernelEligible

	toxicDockerSeen := make(map[string]struct{})
	for _, socket := range facts.Ports {
		if idx.fwIdx.status(socket) != FirewallStatusExposed {
			continue
		}
		res := idx.containerResolutionForSocket(socket)
		if res.state != containerMatchFound {
			continue
		}
		container := res.container
		if !container.Privileged && !container.DockerSock && !container.RunningAsRoot {
			continue
		}
		key := containerKey(container)
		if _, seen := toxicDockerSeen[key]; seen {
			continue
		}
		toxicDockerSeen[key] = struct{}{}
		factors := []string{"public_port", "firewall_allows"}
		if container.Privileged {
			factors = append(factors, "privileged")
		}
		if container.DockerSock {
			factors = append(factors, "docker_sock")
		}
		if container.RunningAsRoot {
			factors = append(factors, "root_user")
		}
		scope := classifyExposureScope(socket, host, facts, idx.fwIdx, now, true)
		title := fmt.Sprintf("Network-exposed risky Docker container %q", container.Name)
		description := fmt.Sprintf("Container %q is exposed on port %d with exposure scope %s while running with privileges that turn a service compromise into host compromise.", container.Name, socket.Port, scope)
		if scope == ExposureScopePublicHostIP {
			title = fmt.Sprintf("Internet-exposed risky Docker container %q", container.Name)
			description = fmt.Sprintf("Container %q is reachable on port %d from the internet while running with privileges that turn a service compromise into host compromise.", container.Name, socket.Port)
		}
		evidence := map[string]any{
			"port":            socket.Port,
			"container":       container.Name,
			"container_id":    container.ID,
			"image":           container.Image,
			"privileged":      container.Privileged,
			"docker_sock":     container.DockerSock,
			"running_as_root": container.RunningAsRoot,
		}
		applyExposureScopeEvidence(evidence, scope, FirewallStatusExposed, true)
		add(findingSpec{
			RuleID:           RuleToxicPublicDocker,
			Category:         models.CategoryToxicCombo,
			Severity:         models.SeverityCritical,
			Title:            title,
			Description:      description,
			Evidence:         evidence,
			Remediation:      "Remove privileged access and socket mounts, run as a non-root user, and restrict the public port.",
			ToxicFactors:     factors,
			Port:             socket.Port,
			Service:          container.Name,
			FingerprintParts: []string{"container", key, fmt.Sprintf("%d", socket.Port)},
		})
	}

	for _, entry := range cveFindings {
		cve := entry.finding
		if models.SeverityRank(cve.Severity) < models.SeverityRank(models.SeverityHigh) {
			continue
		}
		socket, ok := entry.socket, entry.exposed
		if !ok {
			continue
		}
		factors := []string{"public_exposure", "high_or_critical_cve", "vulnerable_service"}
		scope := graphEvidenceString(cve.Evidence, "exposure_scope")
		evidence := cve.Evidence
		linkage := graphEvidenceString(evidence, "exposure_linkage")
		toxicEvidence := map[string]any{
			"package":          cve.Service,
			"port":             socket.Port,
			"protocol":         normalizeProtocol(socket.Protocol),
			"bind_address":     socket.BindAddress,
			"cve_ids":          cve.CVEIDs,
			"process":          socket.Process,
			"category":         string(models.CategoryCVE),
			"exposure_linkage": linkage,
			"exposure_scope":   scope,
		}
		if socket.PID > 0 {
			toxicEvidence["pid"] = socket.PID
		}
		if ver := graphEvidenceString(evidence, "version"); ver != "" {
			toxicEvidence["version"] = ver
		}
		if arch := graphEvidenceString(evidence, "arch"); arch != "" {
			toxicEvidence["arch"] = arch
		}
		applyExposureScopeEvidence(toxicEvidence, scope, FirewallStatusExposed, true)
		title := fmt.Sprintf("Network-exposed service %s has a high or critical vulnerability", cve.Service)
		description := fmt.Sprintf("%s is exposed on %s/%d (exposure scope %s) and has a known high or critical vulnerability (%s).", cve.Service, normalizeProtocol(socket.Protocol), socket.Port, scope, cappedJoin(cve.CVEIDs, 3))
		if scope == ExposureScopePublicHostIP {
			title = fmt.Sprintf("Internet-exposed service %s has a high or critical vulnerability", cve.Service)
			description = fmt.Sprintf("%s is reachable from the internet through port %d and has a known high or critical vulnerability (%s).", cve.Service, socket.Port, cappedJoin(cve.CVEIDs, 3))
		}
		if linkage == ExposureLinkageLoadedLibrary {
			listener := observedListenerName(socket)
			toxicEvidence["listener"] = listener
			title = fmt.Sprintf("Network-exposed service %s loads vulnerable package %s", listener, cve.Service)
			description = fmt.Sprintf("Service %s on %s/%d (exposure scope %s) loads vulnerable package %s, which has a known high or critical vulnerability (%s).", listener, normalizeProtocol(socket.Protocol), socket.Port, scope, cve.Service, cappedJoin(cve.CVEIDs, 3))
			if scope == ExposureScopePublicHostIP {
				title = fmt.Sprintf("Internet-exposed service %s loads vulnerable package %s", listener, cve.Service)
				description = fmt.Sprintf("Internet-facing service %s on port %d loads vulnerable package %s, which has a known high or critical vulnerability (%s).", listener, socket.Port, cve.Service, cappedJoin(cve.CVEIDs, 3))
			}
		}
		add(findingSpec{
			RuleID:           RuleToxicPublicService,
			Category:         models.CategoryToxicCombo,
			Severity:         models.SeverityCritical,
			Title:            title,
			Description:      description,
			Evidence:         toxicEvidence,
			Remediation:      "Patch the vulnerable service or restrict public access immediately.",
			ToxicFactors:     factors,
			CVEIDs:           append([]string(nil), cve.CVEIDs...),
			Port:             socket.Port,
			Service:          cve.Service,
			FingerprintParts: []string{"package", strings.ToLower(cve.Service), fmt.Sprintf("%d", socket.Port)},
		})
	}

	if sshExposed && isYes(facts.SSH.PermitRootLogin) && passwordAuth {
		scope := classifyExposureScope(sshSocket, host, facts, idx.fwIdx, now, true)
		sshEvidence := map[string]any{
			"port":                    sshPort,
			"permit_root_login":       facts.SSH.PermitRootLogin,
			"password_authentication": facts.SSH.PasswordAuthentication,
			"process":                 sshSocket.Process,
		}
		applyExposureScopeEvidence(sshEvidence, scope, FirewallStatusExposed, true)
		title := "SSH allows root password login on an exposed listener"
		description := fmt.Sprintf("SSH is reachable on %s, permits root login, and accepts passwords, making brute-force compromise of the host likely.", exposureScopePhrase(scope))
		if scope == ExposureScopePublicHostIP {
			title = "Internet-exposed SSH allows root password login"
			description = "SSH is reachable from the internet, permits root login, and accepts passwords, making brute-force compromise of the host likely."
		}
		add(findingSpec{
			RuleID:           RuleToxicPublicSSH,
			Category:         models.CategoryToxicCombo,
			Severity:         models.SeverityCritical,
			Title:            title,
			Description:      description,
			Evidence:         sshEvidence,
			Remediation:      "Disable root login and password authentication, and restrict SSH to trusted addresses.",
			RemediationCmd:   `sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/; s/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && sudo systemctl reload sshd`,
			ToxicFactors:     []string{"public_ssh", "permit_root_login", "password_auth"},
			Port:             sshPort,
			Service:          "ssh",
			FingerprintParts: []string{"ssh-root-password"},
		})
	}

	if facts.Compliance != nil {
		findings = append(findings, EvaluateComplianceFindings(workspaceID, host, snap, policy, suppressions)...)
	}

	var fimLogs []models.SecurityLogEvent
	if !opts.SkipFIM {
		var fimFindings []models.Finding
		fimFindings, _, fimLogs = EvaluateFIMWithOptions(workspaceID, host, snap, prev, suppressions, refNow, opts.CarriedCollectors)
		findings = append(findings, fimFindings...)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		left := models.SeverityRank(findings[i].Severity)
		right := models.SeverityRank(findings[j].Severity)
		if left != right {
			return left > right
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].Title != findings[j].Title {
			return findings[i].Title < findings[j].Title
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})

	ApplySuppressions(findings, host.ID, suppressions, now)
	var surface []models.AttackSurfaceEntry
	if !opts.SkipAttackSurface {
		surface = computeAttackSurface(host, snap, findings, idx, now)
	}
	var drift []models.DriftEvent
	if prev != nil && !opts.SkipDrift {
		drift = ComputeDrift(workspaceID, host, *prev, snap)
		fimTrusted := (opts.CarriedCollectors == nil || !opts.CarriedCollectors["fim"]) &&
			fimSnapshotCollectorAuthoritative(snap.Facts, refNow) &&
			fimSnapshotCollectorAuthoritative(prev.Facts, prev.CreatedAt)
		if !fimTrusted {
			filtered := make([]models.DriftEvent, 0, len(drift))
			for _, event := range drift {
				if strings.HasPrefix(event.Kind, "fim_") {
					continue
				}
				filtered = append(filtered, event)
			}
			drift = filtered
		}
	}
	counts := CountOpenFindings(findings)
	return AnalysisResult{
		Findings:             findings,
		AttackSurface:        surface,
		Drift:                drift,
		FIMLogEvents:         fimLogs,
		PostureScore:         ComputePostureScoreForSnapshot(findings, &snap),
		FindingCounts:        counts,
		OSVFailed:            osvFailed,
		OSVEvaluated:         osvEvaluated,
		KernelQuerySucceeded: kernelQuerySucceeded,
	}
}

func groupedSockets(ports []models.ListeningSocket, fwIdx firewallIndex) []models.ListeningSocket {
	index := make(map[string]int, len(ports))
	out := make([]models.ListeningSocket, 0, len(ports))
	for _, socket := range ports {
		key := fmt.Sprintf("%s/%d", normalizeProtocol(socket.Protocol), socket.Port)
		if existing, ok := index[key]; ok {
			socketRank := firewallStatusRank(fwIdx.status(socket))
			existingRank := firewallStatusRank(fwIdx.status(out[existing]))
			if socketRank > existingRank || (socketRank == existingRank && !out[existing].Public && socket.Public) {
				out[existing] = socket
			}
			continue
		}
		index[key] = len(out)
		out = append(out, socket)
	}
	return out
}

func exposureEvidence(socket models.ListeningSocket, status string, firewall models.FirewallPosture) map[string]any {
	evidence := map[string]any{
		"port":             socket.Port,
		"protocol":         normalizeProtocol(socket.Protocol),
		"bind_address":     socket.BindAddress,
		"process":          socket.Process,
		"firewall_status":  status,
		"firewall_backend": firewall.Backend,
	}
	if socket.PID > 0 {
		evidence["pid"] = socket.PID
	}
	if socket.ContainerName != "" {
		evidence["container"] = socket.ContainerName
	}
	if socket.ContainerID != "" {
		evidence["container_id"] = socket.ContainerID
	}
	return evidence
}

func firewallEnableCommand(backend string) string {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "firewalld":
		return "sudo systemctl enable --now firewalld"
	case "nftables", "nft":
		return "sudo systemctl enable --now nftables"
	case "iptables":
		return "sudo iptables -P INPUT DROP"
	default:
		return "sudo ufw enable"
	}
}

func firewallDefaultDenyCommand(backend string) string {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "firewalld":
		return "sudo firewall-cmd --permanent --set-target=DROP && sudo firewall-cmd --reload"
	case "nftables", "nft":
		return "sudo nft add rule inet filter input drop"
	case "iptables":
		return "sudo iptables -P INPUT DROP"
	default:
		return "sudo ufw default deny incoming"
	}
}

func certWindows(policy models.Policy) (int, int) {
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
	return high, warn
}

func certLabel(cert models.TLSCertInfo) string {
	switch {
	case cert.Target != "":
		return cert.Target
	case cert.Subject != "":
		return cert.Subject
	default:
		return cert.Source
	}
}

// IsLegacyTLSVersion reports whether version is a deprecated TLS protocol.
func IsLegacyTLSVersion(version string) bool {
	switch strings.ToUpper(strings.TrimSpace(version)) {
	case "TLS 1.0", "TLS 1.1":
		return true
	}
	return false
}

// WeakKeyReason returns a human-readable reason when the certificate key or
// signature algorithm is below current minimum strength, or "" when it is not.
func WeakKeyReason(cert models.TLSCertInfo) string {
	algo := strings.ToUpper(strings.TrimSpace(cert.PublicKeyAlgo))
	if strings.Contains(algo, "RSA") && cert.PublicKeyBits > 0 && cert.PublicKeyBits < 2048 {
		return fmt.Sprintf("RSA key size %d bits is below 2048-bit minimum", cert.PublicKeyBits)
	}
	if strings.Contains(algo, "ECDSA") && cert.PublicKeyBits > 0 && cert.PublicKeyBits < 256 {
		return fmt.Sprintf("ECDSA key size %d bits is below 256-bit minimum", cert.PublicKeyBits)
	}
	signature := strings.ToUpper(cert.SignatureAlgo)
	for _, weak := range []string{"SHA1", "MD5", "MD2"} {
		if strings.Contains(signature, weak) {
			return fmt.Sprintf("signature algorithm %s uses the weak %s hash", cert.SignatureAlgo, weak)
		}
	}
	return ""
}

func isYes(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "yes", "true", "on", "1":
		return true
	}
	return false
}

func containerKey(container models.DockerContainer) string {
	if container.Name != "" {
		return container.Name
	}
	return container.ID
}

// OSVPackagesForHost normalizes package ecosystems with the host OS release.
func OSVPackagesForHost(pkgs []models.PackageInfo, host models.Host, facts models.SnapshotFacts) []models.PackageInfo {
	out, _, _ := OSVPackagesForHostWithOptions(pkgs, host, facts, time.Time{}, nil)
	return out
}

func OSVPackagesForHostWithOptions(pkgs []models.PackageInfo, host models.Host, facts models.SnapshotFacts, refNow time.Time, carried map[string]bool) ([]models.PackageInfo, kernelposture.Assessment, map[string]models.PackageInfo) {
	normalized := normalizePackagesForOSV(pkgs, host, facts)
	assessment := kernelposture.Evaluate(host, facts, refNow, carried)
	aliases := make(map[string]models.PackageInfo)
	if !kernelRunningResolved(assessment) {
		return normalized, assessment, aliases
	}
	running := normalizedKernelPackage(*assessment.RunningPackage, host, facts)
	out := make([]models.PackageInfo, 0, len(normalized)+2)
	for _, pkg := range normalized {
		if kernelposture.IsKernelImagePackage(pkg) && kernelposture.SameKernelTrack(pkg, running) {
			continue
		}
		out = append(out, pkg)
	}
	if !osvQueryEligible(running) {
		return out, assessment, aliases
	}
	out = append(out, running)
	source := strings.TrimSpace(running.Source)
	if source != "" && !strings.EqualFold(source, running.Name) && !isLinuxMetaSource(source) {
		sourcePkg := running
		sourcePkg.Name = source
		if osvQueryEligible(sourcePkg) {
			out = append(out, sourcePkg)
			aliases[pkgKey(sourcePkg)] = running
		}
	}
	return out, assessment, aliases
}

func normalizePackagesForOSV(pkgs []models.PackageInfo, host models.Host, facts models.SnapshotFacts) []models.PackageInfo {
	version := osvHostDistroVersion(host, facts)
	var out []models.PackageInfo
	for i, pkg := range pkgs {
		ecosystem := pkg.Ecosystem
		if models.IsThirdPartyDebPackage(pkg) {
			ecosystem = models.EcosystemThirdParty
		} else if version != "" {
			if normalized := normalizedPackageEcosystem(pkg, version); normalized != "" {
				ecosystem = normalized
			}
		}
		if ecosystem != pkg.Ecosystem {
			if out == nil {
				out = make([]models.PackageInfo, len(pkgs))
				copy(out, pkgs)
			}
			out[i].Ecosystem = ecosystem
		}
	}
	if out == nil {
		return pkgs
	}
	return out
}

func osvHostDistroVersion(host models.Host, facts models.SnapshotFacts) string {
	version := strings.TrimSpace(host.DistroVersion)
	if version == "" {
		version = strings.TrimSpace(facts.Host.DistroVersion)
	}
	return version
}

func normalizedKernelPackage(pkg models.PackageInfo, host models.Host, facts models.SnapshotFacts) models.PackageInfo {
	if models.IsThirdPartyDebPackage(pkg) {
		pkg.Ecosystem = models.EcosystemThirdParty
		return pkg
	}
	if version := osvHostDistroVersion(host, facts); version != "" {
		if normalized := normalizedPackageEcosystem(pkg, version); normalized != "" {
			pkg.Ecosystem = normalized
		}
	}
	return pkg
}

func kernelRunningResolved(assessment kernelposture.Assessment) bool {
	if assessment.RunningPackage == nil || assessment.Livepatched || assessment.CustomKernel {
		return false
	}
	return assessment.RebootObservation.State == models.ObservationStatePresent ||
		assessment.RebootObservation.State == models.ObservationStateAbsent
}

func packageEcosystemWithRelease(pkg models.PackageInfo, hostVersion string) string {
	if models.IsThirdPartyDebPackage(pkg) {
		return pkg.Ecosystem
	}
	return normalizedPackageEcosystem(pkg, hostVersion)
}

func normalizedPackageEcosystem(pkg models.PackageInfo, hostVersion string) string {
	ecosystem := strings.TrimSpace(pkg.Ecosystem)
	if ecosystem == "" {
		ecosystem = strings.TrimSpace(pkg.Manager)
	}
	if ecosystem == "" || strings.Contains(ecosystem, ":") {
		return pkg.Ecosystem
	}
	switch strings.ToLower(ecosystem) {
	case "ubuntu", "apt", "dpkg", "deb":
		if release := releaseSegment(hostVersion, 2); release != "" {
			return "Ubuntu:" + release
		}
	case "debian":
		if release := releaseSegment(hostVersion, 1); release != "" {
			return "Debian:" + release
		}
	case "alpine", "apk":
		if release := releaseSegment(hostVersion, 2); release != "" {
			return "Alpine:v" + release
		}
	}
	return pkg.Ecosystem
}

func releaseSegment(version string, count int) string {
	parts := strings.FieldsFunc(version, func(r rune) bool { return !unicode.IsDigit(r) })
	if len(parts) == 0 {
		return ""
	}
	if count <= 0 {
		count = 1
	}
	if len(parts) > count {
		parts = parts[:count]
	}
	return strings.Join(parts, ".")
}

func packageUpgradeCommand(pkg models.PackageInfo) string {
	manager := strings.ToLower(strings.TrimSpace(pkg.Manager))
	ecosystem := strings.ToLower(strings.TrimSpace(pkg.Ecosystem))
	switch {
	case manager == "apk" || strings.HasPrefix(ecosystem, "alpine"):
		return fmt.Sprintf("sudo apk update && sudo apk upgrade %s", pkg.Name)
	case manager == "rpm" || manager == "dnf" || manager == "yum" || strings.HasPrefix(ecosystem, "red hat") || strings.HasPrefix(ecosystem, "rhel") || strings.HasPrefix(ecosystem, "centos") || strings.HasPrefix(ecosystem, "fedora"):
		return fmt.Sprintf("sudo dnf upgrade -y %s", pkg.Name)
	default:
		return fmt.Sprintf("sudo apt-get update && sudo apt-get install --only-upgrade %s", pkg.Name)
	}
}

func cappedJoin(values []string, limit int) string {
	if limit <= 0 || len(values) <= limit {
		return strings.Join(values, ", ")
	}
	return strings.Join(values[:limit], ", ") + fmt.Sprintf(" (+%d more)", len(values)-limit)
}

func highestVulnerabilitySeverity(vulns []Vulnerability) models.Severity {
	highest := models.SeverityInfo
	for _, vuln := range vulns {
		if models.SeverityRank(vuln.Severity) > models.SeverityRank(highest) {
			highest = vuln.Severity
		}
	}
	if highest == models.SeverityInfo {
		return models.SeverityMedium
	}
	return highest
}

func vulnerabilityCVEIDs(vulns []Vulnerability) []string {
	seen := make(map[string]struct{}, len(vulns))
	ids := make([]string, 0, len(vulns))
	for _, vuln := range vulns {
		found := false
		for _, alias := range vuln.Aliases {
			if !strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
				continue
			}
			value := strings.ToUpper(alias)
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			ids = append(ids, value)
			found = true
		}
		if found || vuln.ID == "" {
			continue
		}
		value := strings.ToUpper(vuln.ID)
		if strings.HasPrefix(value, "CVE-") {
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			ids = append(ids, value)
			continue
		}
		if _, ok := seen[vuln.ID]; ok {
			continue
		}
		seen[vuln.ID] = struct{}{}
		ids = append(ids, vuln.ID)
	}
	sort.Strings(ids)
	return ids
}

func findRawPackageForFingerprint(rawByKey map[string][]models.PackageInfo, key string, pkg models.PackageInfo, all []models.PackageInfo) (models.PackageInfo, bool) {
	if candidates := rawByKey[key]; len(candidates) > 0 {
		for _, cand := range candidates {
			if pkg.Arch == "" || cand.Arch == "" || strings.EqualFold(cand.Arch, pkg.Arch) {
				return cand, true
			}
		}
		return candidates[0], true
	}
	for _, cand := range all {
		if !strings.EqualFold(strings.TrimSpace(cand.Name), strings.TrimSpace(pkg.Name)) {
			continue
		}
		if pkg.Arch != "" && cand.Arch != "" && !strings.EqualFold(cand.Arch, pkg.Arch) {
			continue
		}
		return cand, true
	}
	return models.PackageInfo{}, false
}

func firstFixedVersion(vulns []Vulnerability) string {
	for _, vuln := range vulns {
		if vuln.Fixed != "" {
			return vuln.Fixed
		}
	}
	return ""
}

func hasUnknownFixStatus(vulns []Vulnerability) bool {
	for _, vuln := range vulns {
		if vuln.FixUnknown {
			return true
		}
	}
	return false
}

func vulnIDs(vulns []Vulnerability) []string {
	ids := make([]string, 0, len(vulns))
	for _, vuln := range vulns {
		if vuln.ID != "" {
			ids = append(ids, vuln.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

func ApplySuppressions(findings []models.Finding, hostID string, suppressions []models.Suppression, now time.Time) {
	hostSup := map[string]int{}
	wildcardSup := map[string]int{}
	for i := len(suppressions) - 1; i >= 0; i-- {
		s := suppressions[i]
		if s.ExpiresAt != nil && !s.ExpiresAt.After(now) {
			continue
		}
		if s.HostID == "" {
			wildcardSup[s.Fingerprint] = i
		} else if s.HostID == hostID {
			hostSup[hostID+"\x00"+s.Fingerprint] = i
		}
	}
	for i := range findings {
		f := &findings[i]
		f.Status = models.FindingStatusOpen
		f.Suppression = nil
		j, ok := wildcardSup[f.Fingerprint]
		if k, found := hostSup[hostID+"\x00"+f.Fingerprint]; found && (!ok || k < j) {
			j, ok = k, true
		}
		if ok {
			s := suppressions[j]
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &s
		}
	}
}

type socketKey struct {
	proto string
	port  int
}
type snapshotIndex struct {
	fwIdx                                  firewallIndex
	publicPorts                            map[int]bool
	containers                             []models.DockerContainer
	containerInv                           containerInventory
	running                                []string
	runningContainerPkgs                   map[string]struct{}
	runningIndexed                         bool
	runningByGram                          map[uint16][]int
	containerPkgIndexed                    bool
	runningContainerPkgList                []string
	containerPkgExact                      map[string]struct{}
	containerPkgByAliasPostings            map[string][]int
	containerPkgByGram, containerPkgAnchor map[uint32][]int
}

func newSnapshotIndex(f models.SnapshotFacts, full bool) *snapshotIndex {
	return newSnapshotIndexWithFirewall(f, full, newFirewallIndex(f.Firewall))
}

func newSnapshotIndexWithFirewall(f models.SnapshotFacts, full bool, fwIdx firewallIndex) *snapshotIndex {
	x := &snapshotIndex{fwIdx: fwIdx, containers: f.Docker.Containers, containerInv: newContainerInventory(f.Docker.Containers)}
	if !full {
		return x
	}
	x.publicPorts = map[int]bool{}
	x.runningContainerPkgs = map[string]struct{}{}
	add := func(s string) { x.running = append(x.running, strings.ToLower(strings.TrimSpace(s))) }
	for _, p := range f.Processes {
		add(p.Comm + " " + p.Args)
	}
	for _, s := range f.Services {
		if serviceActiveState(s.ActiveState) {
			add(s.Unit + " " + s.Process + " " + s.Description)
		}
	}
	for _, c := range x.containers {
		if containerRunningState(c.State) {
			add(c.Name + " " + c.Image)
		}
	}
	for _, p := range f.ContainerPackages {
		if res := x.containerInv.resolveExplicit(p.ContainerID, p.ContainerName); res.state == containerMatchFound && containerRunningState(res.container.State) {
			x.runningContainerPkgs[strings.ToLower(p.Name)] = struct{}{}
		}
	}
	for _, s := range f.Ports {
		if s.Process != "" || s.PID != 0 {
			add(s.Process + " " + s.ContainerName)
		}
		if s.Public {
			x.publicPorts[s.Port] = true
		}
	}
	return x
}
func (x *snapshotIndex) containerIndex(name, id string) int {
	best := len(x.containers)
	if name != "" {
		if i, count := x.containerInv.matchName(name); count > 0 && i >= 0 {
			best = min(best, i)
		}
	}
	if id != "" {
		if i, ok := x.containerInv.matchIDUnique(id); ok && i >= 0 {
			best = min(best, i)
		}
	}
	return best
}
func (x *snapshotIndex) containerResolutionForSocket(s models.ListeningSocket) containerResolution {
	return x.containerInv.resolveSocket(s)
}
func (x *snapshotIndex) containerForSocket(s models.ListeningSocket) (models.DockerContainer, bool) {
	res := x.containerResolutionForSocket(s)
	return res.container, res.state == containerMatchFound
}
func (x *snapshotIndex) socketIsContainerOwned(s models.ListeningSocket) bool {
	return x.containerInv.owned(s)
}
func packageServiceKeywords(name string) []string {
	if isClientOrToolPackage(name) {
		return nil
	}
	switch {
	case strings.Contains(name, "openssh"):
		return []string{"ssh"}
	case strings.Contains(name, "nginx"):
		return []string{"nginx"}
	case strings.Contains(name, "postgres"):
		return []string{"postgres"}
	case strings.Contains(name, "redis"):
		return []string{"redis"}
	case strings.Contains(name, "mariadb"):
		return []string{"maria", "mysql"}
	case strings.Contains(name, "mysql"):
		return []string{"mysql", "mariadb"}
	case strings.Contains(name, "mongo"):
		return []string{"mongo"}
	case strings.Contains(name, "apache") || strings.Contains(name, "httpd"):
		return []string{"apache", "httpd"}
	case strings.Contains(name, "elasticsearch"):
		return []string{"elasticsearch"}
	}
	return nil
}

func certServesPort(port int, certs []models.TLSCertInfo) bool {
	for _, cert := range certs {
		if certTargetPort(cert.Target) == port {
			return true
		}
	}
	return false
}

func (x *snapshotIndex) packageRunning(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	if _, ok := x.runningContainerPkgs[name]; ok {
		return true
	}
	norm := normalizePackageName(name)
	if norm == "" {
		return false
	}
	if !isClientOrToolPackage(norm) {
		x.ensureRunningIndex()
		for _, keyword := range processKeywords(norm) {
			if k := strings.ToLower(strings.TrimSpace(keyword)); len(k) >= 2 && x.runningContains(k) {
				return true
			}
		}
		if len(norm) >= 2 && x.runningContains(norm) {
			return true
		}
	}
	x.ensureContainerPkgIndex()
	nt := norm
	if _, ok := x.containerPkgExact[nt]; ok {
		return true
	}
	if group := packageAliasGroup(nt); len(group) > 0 {
		for _, alias := range group {
			for _, i := range x.containerPkgByAliasPostings[alias] {
				if packageMatches(x.runningContainerPkgList[i], name) {
					return true
				}
			}
		}
	} else {
		for _, i := range x.containerPkgByAliasPostings[nt] {
			if packageMatches(x.runningContainerPkgList[i], name) {
				return true
			}
		}
	}
	if len(nt) >= 4 {
		var best []int
		missingGram := false
		for j := 0; j+4 <= len(nt); j++ {
			g := uint32(nt[j])<<24 | uint32(nt[j+1])<<16 | uint32(nt[j+2])<<8 | uint32(nt[j+3])
			if slices.ContainsFunc(x.containerPkgAnchor[g], func(i int) bool { return packageMatches(x.runningContainerPkgList[i], name) }) {
				return true
			}
			ids := x.containerPkgByGram[g]
			if len(ids) == 0 {
				missingGram = true
				continue
			}
			if best == nil || len(ids) < len(best) {
				best = ids
			}
		}
		if !missingGram && slices.ContainsFunc(best, func(i int) bool { return packageMatches(x.runningContainerPkgList[i], name) }) {
			return true
		}
	}
	return false
}

func addPosting[K comparable](m map[K][]int, key K, i int) {
	ids := m[key]
	if len(ids) == 0 || ids[len(ids)-1] != i {
		m[key] = append(ids, i)
	}
}

func (x *snapshotIndex) runningContains(needle string) bool {
	best := []int(nil)
	for j := 0; j+2 <= len(needle); j++ {
		ids := x.runningByGram[uint16(needle[j])<<8|uint16(needle[j+1])]
		if len(ids) == 0 {
			return false
		}
		if best == nil || len(ids) < len(best) {
			best = ids
		}
	}
	return slices.ContainsFunc(best, func(i int) bool { return strings.Contains(x.running[i], needle) })
}

func (x *snapshotIndex) ensureRunningIndex() {
	if x.runningIndexed {
		return
	}
	x.runningIndexed = true
	x.runningByGram = make(map[uint16][]int)
	for i, v := range x.running {
		for j := 0; j+2 <= len(v); j++ {
			addPosting(x.runningByGram, uint16(v[j])<<8|uint16(v[j+1]), i)
		}
	}
	x.ensureContainerPkgIndex()
}

func (x *snapshotIndex) ensureContainerPkgIndex() {
	if x.containerPkgIndexed {
		return
	}
	x.containerPkgIndexed = true
	if len(x.runningContainerPkgs) == 0 {
		return
	}
	x.containerPkgExact = make(map[string]struct{}, len(x.runningContainerPkgs))
	x.containerPkgByAliasPostings = map[string][]int{}
	x.containerPkgByGram = map[uint32][]int{}
	x.containerPkgAnchor = map[uint32][]int{}
	for raw := range x.runningContainerPkgs {
		np := normalizePackageName(raw)
		if np == "" {
			continue
		}
		if _, seen := x.containerPkgExact[np]; seen {
			continue
		}
		x.containerPkgExact[np] = struct{}{}
		i := len(x.runningContainerPkgList)
		x.runningContainerPkgList = append(x.runningContainerPkgList, raw)
		if group := packageAliasGroup(np); len(group) > 0 {
			for _, alias := range group {
				if packageMatches(np, alias) {
					x.containerPkgByAliasPostings[alias] = append(x.containerPkgByAliasPostings[alias], i)
				}
			}
		} else {
			x.containerPkgByAliasPostings[np] = append(x.containerPkgByAliasPostings[np], i)
		}
		for j := 0; j+4 <= len(np); j++ {
			addPosting(x.containerPkgByGram, uint32(np[j])<<24|uint32(np[j+1])<<16|uint32(np[j+2])<<8|uint32(np[j+3]), i)
		}
		if len(np) >= 4 {
			rarest := uint32(np[0])<<24 | uint32(np[1])<<16 | uint32(np[2])<<8 | uint32(np[3])
			for j := 4; j+4 <= len(np); j++ {
				g := uint32(np[j])<<24 | uint32(np[j+1])<<16 | uint32(np[j+2])<<8 | uint32(np[j+3])
				if len(x.containerPkgByGram[g]) < len(x.containerPkgByGram[rarest]) {
					rarest = g
				}
			}
			x.containerPkgAnchor[rarest] = append(x.containerPkgAnchor[rarest], i)
		}
	}
}

func staleServiceKey(service, comm string) string {
	key := strings.TrimSpace(strings.ToLower(service))
	key = strings.TrimSuffix(key, ".service")
	if key == "" {
		key = strings.TrimSpace(strings.ToLower(comm))
	}
	if key == "" {
		return "unknown"
	}
	return key
}

type staleServiceGroup struct {
	key     string
	service string
	unit    string
	comm    string
	user    string
	pids    map[int]struct{}
	libs    map[string]struct{}
	ports   map[int]struct{}
}

// addStaleLibraryFindings emits one finding per daemon, not per worker PID.
func addStaleLibraryFindings(facts models.SnapshotFacts, fwIdx firewallIndex, add func(findingSpec) models.Finding) {
	if len(facts.StaleLibraries) == 0 {
		return
	}
	groups := make(map[string]*staleServiceGroup, len(facts.StaleLibraries))
	processes := append([]models.StaleLibraryProcess(nil), facts.StaleLibraries...)
	sort.SliceStable(processes, func(i, j int) bool { return processes[i].PID < processes[j].PID })
	for _, proc := range processes {
		key := staleServiceKey(proc.Service, proc.Comm)
		group, ok := groups[key]
		if !ok {
			group = &staleServiceGroup{
				key:   key,
				pids:  make(map[int]struct{}),
				libs:  make(map[string]struct{}),
				ports: make(map[int]struct{}),
			}
			groups[key] = group
		}
		if group.service == "" {
			group.service = strings.TrimSpace(proc.Service)
		}
		if group.unit == "" {
			group.unit = strings.TrimSpace(proc.Service)
		}
		if group.comm == "" {
			group.comm = strings.TrimSpace(proc.Comm)
		}
		if group.user == "" {
			group.user = strings.TrimSpace(proc.User)
		}
		if proc.PID > 0 {
			group.pids[proc.PID] = struct{}{}
		}
		for _, lib := range proc.DeletedLibs {
			if lib = strings.TrimSpace(lib); lib != "" {
				group.libs[lib] = struct{}{}
			}
		}
		for _, port := range proc.ListeningPorts {
			if port > 0 {
				group.ports[port] = struct{}{}
			}
		}
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		group := groups[key]
		pids := make([]int, 0, len(group.pids))
		for pid := range group.pids {
			pids = append(pids, pid)
		}
		sort.Ints(pids)
		pidSet := make(map[int]struct{}, len(pids))
		for _, pid := range pids {
			pidSet[pid] = struct{}{}
		}
		deletedLibs := make([]string, 0, len(group.libs))
		criticalLibs := make([]string, 0)
		for lib := range group.libs {
			deletedLibs = append(deletedLibs, lib)
		}
		sort.Strings(deletedLibs)
		for _, lib := range deletedLibs {
			if isSecurityCriticalSharedLibrary(lib) {
				criticalLibs = append(criticalLibs, lib)
			}
		}

		listening := len(group.ports) > 0
		publicExposed := false
		publicPorts := make(map[int]struct{})
		for _, socket := range facts.Ports {
			_, knownPort := group.ports[socket.Port]
			if !knownPort && !staleSocketMatches(socket, group, pidSet) {
				continue
			}
			listening = true
			if socket.Port > 0 {
				group.ports[socket.Port] = struct{}{}
			}
			if fwIdx.status(socket) == FirewallStatusExposed {
				publicExposed = true
				if socket.Port > 0 {
					publicPorts[socket.Port] = struct{}{}
				}
			}
		}
		listeningPorts := make([]int, 0, len(group.ports))
		for port := range group.ports {
			listeningPorts = append(listeningPorts, port)
		}
		sort.Ints(listeningPorts)
		port := 0
		if len(publicPorts) > 0 {
			for _, candidate := range listeningPorts {
				if _, ok := publicPorts[candidate]; ok {
					port = candidate
					break
				}
			}
		} else if len(listeningPorts) > 0 {
			port = listeningPorts[0]
		}

		service := strings.TrimSpace(group.service)
		if strings.HasSuffix(strings.ToLower(service), ".service") {
			service = service[:len(service)-len(".service")]
		}
		if service == "" {
			service = strings.TrimSpace(group.comm)
		}
		if service == "" {
			service = key
		}
		unit := strings.TrimSpace(group.unit)
		remediation := ""
		remediationCmd := ""
		if unit != "" {
			remediation = fmt.Sprintf("Restart %s so it reloads patched shared libraries from disk.", unit)
			remediationCmd = fmt.Sprintf("sudo systemctl restart %s", unit)
		} else {
			pidText := "unknown"
			if len(pids) > 0 {
				parts := make([]string, 0, len(pids))
				for _, pid := range pids {
					parts = append(parts, strconv.Itoa(pid))
				}
				pidText = strings.Join(parts, ", ")
			}
			remediation = fmt.Sprintf("Restart the %s process (PIDs %s) so it reloads patched shared libraries from disk.", service, pidText)
		}

		severity := models.SeverityLow
		switch {
		case publicExposed && len(criticalLibs) > 0:
			severity = models.SeverityHigh
		case publicExposed:
			severity = models.SeverityMedium
		case listening:
			severity = models.SeverityMedium
		}

		add(findingSpec{
			RuleID:      RuleServiceNeedsRestart,
			Category:    models.CategoryExposure,
			Severity:    severity,
			Title:       fmt.Sprintf("Service %s needs restart to drop deleted shared libraries", service),
			Description: fmt.Sprintf("%s has %d deleted shared library mapping(s) still loaded, including %s, so it keeps running outdated code until restarted.", service, len(deletedLibs), cappedJoin(deletedLibs, 4)),
			Evidence: map[string]any{
				"service":                service,
				"unit":                   group.unit,
				"comm":                   group.comm,
				"user":                   group.user,
				"pids":                   pids,
				"listening_ports":        listeningPorts,
				"public_exposed":         publicExposed,
				"deleted_libs":           deletedLibs,
				"security_critical_libs": criticalLibs,
			},
			Remediation:      remediation,
			RemediationCmd:   remediationCmd,
			Port:             port,
			Service:          service,
			FingerprintParts: []string{"stale-libs", key},
		})
	}
}

func staleSocketMatches(socket models.ListeningSocket, group *staleServiceGroup, pids map[int]struct{}) bool {
	if socket.PID > 0 {
		_, ok := pids[socket.PID]
		return ok
	}
	process := strings.ToLower(strings.TrimSpace(socket.Process))
	if process == "" {
		return false
	}
	process = strings.TrimSuffix(process, ".service")
	if process == group.key || process == strings.ToLower(strings.TrimSpace(group.comm)) {
		return true
	}
	return process == strings.TrimSuffix(strings.ToLower(strings.TrimSpace(group.service)), ".service")
}

func isSecurityCriticalSharedLibrary(path string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(path)))
	prefixes := []string{
		"libssl", "libcrypto", "libc.", "libc-", "libgnutls", "libssh", "libpam",
		"libsystemd", "libz.", "libxml2", "libnss", "libkrb5", "libcurl",
		"libgcrypt", "libexpat", "libsqlite",
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}
