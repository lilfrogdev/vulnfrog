package analyzer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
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
	"github.com/lilfrogdev/vulnfrog/internal/purl"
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
	Findings                     []models.Finding
	AttackSurface                []models.AttackSurfaceEntry
	Drift                        []models.DriftEvent
	FIMLogEvents                 []models.SecurityLogEvent
	PostureScore                 int
	FindingCounts                models.SeverityCounts
	OSVFailed                    bool
	OSVEvaluated                 bool
	OSVUnavailable               bool
	KernelQuerySucceeded         bool
	IncompleteOSVPackages        map[string]struct{}
	UnevaluatedOSVPackages       map[string]struct{}
	comparatorIncompletePackages map[string]struct{}
	ResolvedEvidencePatches      map[string]map[string]any
	evaluatedBundle              *OfflineBundle
	bundleOnlyEval               bool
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
		} else if purl.CanonicalArch(arch) != purl.CanonicalArch(a) {
			return ""
		}
	}
	return arch
}

func uniquePackageManager(installed []models.PackageInfo) string {
	mgr := ""
	for _, p := range installed {
		m := strings.TrimSpace(p.Manager)
		if m == "" {
			return ""
		}
		if mgr == "" {
			mgr = m
		} else if !strings.EqualFold(mgr, m) {
			return ""
		}
	}
	return mgr
}

func uniquePackageArches(installed []models.PackageInfo) []string {
	seen := make(map[string]struct{}, len(installed))
	out := make([]string, 0, len(installed))
	for _, p := range installed {
		a := strings.ToLower(strings.TrimSpace(p.Arch))
		if a == "" {
			return nil
		}
		canonical := purl.CanonicalArch(a)
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, a)
	}
	sort.Strings(out)
	return out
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
	var direct, runtime, comp [4]int
	var cveT1, cveT2, cveT3f, cveT3u, cveT4f, cveT4u [4]int
	var toxic int
	anyOpen := false

	for _, finding := range findings {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		anyOpen = true
		if finding.Category == models.CategoryToxicCombo {
			toxic++
			continue
		}
		slot := severitySlot(finding.Severity)
		if finding.Category == models.CategoryCompliance {
			if slot >= 0 {
				comp[slot]++
			}
			continue
		}
		if finding.Category == models.CategoryRuntime {
			if slot >= 0 {
				runtime[slot]++
			}
			continue
		}
		if finding.Category != models.CategoryCVE {
			if slot >= 0 {
				direct[slot]++
			}
			continue
		}
		if slot < 0 {
			continue
		}
		if isExposedLoadedLibraryUnfixableCVE(finding) {
			cveT2[slot]++
			continue
		}
		if evidenceBool(finding.Evidence, "exposed") {
			cveT1[slot]++
			continue
		}
		if isVerifiedDormantCVE(finding) {
			if isUnfixableBackgroundCVE(finding) {
				cveT4u[slot]++
				continue
			}
			cveT4f[slot]++
			continue
		}
		if isUnfixableBackgroundCVE(finding) {
			cveT3u[slot]++
			continue
		}
		cveT3f[slot]++
	}
	if !anyOpen {
		return 100
	}

	penalty := 0
	penalty += diminishingPenalty(toxic, []int{28, 18, 12}, 8, 0)
	penalty += monotonicCategoryPenalty(direct, directWeights, directTails, directCaps, directCapCounts)
	penalty += monotonicCategoryPenalty(runtime, runtimeWeights, runtimeTails, runtimeCaps, runtimeCapCounts)
	penalty += monotonicCategoryPenalty(comp, compWeights, compTails, compCaps, compCapCounts)
	penalty = computeCVEPenalty(penalty, cveT1, cveT2, cveT3f, cveT3u, cveT4f, cveT4u)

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
	if count <= 0 {
		return 0
	}
	total := 0
	for i := 0; i < count && i < len(weights); i++ {
		total += weights[i]
		if cap > 0 && total >= cap {
			return cap
		}
	}
	if count > len(weights) && tail > 0 {
		rem := count - len(weights)
		if cap > 0 {
			need := (cap - total + tail - 1) / tail
			if rem >= need {
				return cap
			}
		}
		total += rem * tail
	}
	if cap > 0 && total > cap {
		return cap
	}
	return total
}

var (
	directWeights   = [4][]int{{1}, {4, 3, 2}, {10, 7, 5}, {18, 13, 10}}
	directTails     = [4]int{1, 1, 3, 9}
	directCaps      = [4]int{6, 16, 28, 45}
	directCapCounts = [4]int{6, 10, 5, 4}

	runtimeWeights   = [4][]int{{2}, {6, 4}, {14, 10, 6}, {24, 16, 12}}
	runtimeTails     = [4]int{1, 2, 4, 8}
	runtimeCaps      = [4]int{6, 16, 30, 52}
	runtimeCapCounts = [4]int{5, 5, 3, 3}

	compWeights   = [4][]int{{1}, {3, 2}, {7, 5}, {15, 10}}
	compTails     = [4]int{1, 1, 3, 6}
	compCaps      = [4]int{3, 8, 14, 25}
	compCapCounts = [4]int{3, 5, 3, 2}

	tier1Weights   = [4][]int{{1}, {3, 2}, {8, 5}, {14, 10}}
	tier1Tails     = [4]int{1, 1, 3, 6}
	tier1Caps      = [4]int{3, 8, 22, 36}
	tier1CapCounts = [4]int{3, 5, 5, 4}

	tier2Weights   = [4][]int{{1}, {1}, {3, 2}, {6, 4}}
	tier2Tails     = [4]int{0, 1, 1, 2}
	tier2Caps      = [4]int{1, 3, 8, 12}
	tier2CapCounts = [4]int{1, 3, 5, 3}
)

func severitySlot(severity models.Severity) int {
	switch severity {
	case models.SeverityLow:
		return 0
	case models.SeverityMedium:
		return 1
	case models.SeverityHigh:
		return 2
	case models.SeverityCritical:
		return 3
	}
	return -1
}

func monotonicCategoryPenalty(counts [4]int, weights [4][]int, tails [4]int, caps [4]int, capCounts [4]int) int {
	nonzero := 0
	only := 0
	for i, count := range counts {
		if count > 0 {
			nonzero++
			only = i
		}
	}
	if nonzero == 0 {
		return 0
	}
	if nonzero == 1 {
		return diminishingPenalty(counts[only], weights[only], tails[only], caps[only])
	}
	var capAbove [4]int
	for i := 2; i >= 0; i-- {
		capAbove[i] = capAbove[i+1] + capCounts[i+1]
	}
	var pref [4][11]int
	for i := 0; i < 4; i++ {
		for k := 1; k < capCounts[i]; k++ {
			w := tails[i]
			if k-1 < len(weights[i]) {
				w = weights[i][k-1]
			}
			pref[i][k] = pref[i][k-1] + w
		}
	}
	const inf = int(^uint(0) >> 1)
	var dp [24]int
	var next [24]int
	for i := range dp {
		dp[i] = inf
	}
	dp[0] = 0
	curMax := 0
	for i := 0; i < 4; i++ {
		for j := range next {
			next[j] = inf
		}
		nextMax := 0
		if i < 3 {
			nextMax = capAbove[i]
		}
		for carryIn := 0; carryIn <= curMax; carryIn++ {
			base := dp[carryIn]
			if base == inf {
				continue
			}
			avail := counts[i] + carryIn
			if i == 3 {
				cost := base + diminishingPenalty(avail, weights[3], tails[3], caps[3])
				if cost < next[0] {
					next[0] = cost
				}
				continue
			}
			limit := min(avail, capCounts[i]-1)
			if avail <= nextMax {
				for keep := 0; keep <= limit; keep++ {
					carryOut := avail - keep
					cost := base + pref[i][keep]
					if cost < next[carryOut] {
						next[carryOut] = cost
					}
				}
			} else {
				if base < next[nextMax] {
					next[nextMax] = base
				}
				for keep := avail - nextMax + 1; keep <= limit; keep++ {
					carryOut := avail - keep
					cost := base + pref[i][keep]
					if cost < next[carryOut] {
						next[carryOut] = cost
					}
				}
			}
			if avail >= capCounts[i] {
				total := base + caps[i]
				maxCarry := min(avail-capCounts[i], nextMax)
				for carryOut := 0; carryOut <= maxCarry; carryOut++ {
					if total < next[carryOut] {
						next[carryOut] = total
					}
				}
			}
		}
		prevMax := curMax
		dp = next
		if i < 3 {
			curMax = min(nextMax, counts[i]+prevMax)
		}
	}
	return dp[0]
}

func computeCVEPenalty(basePenalty int, t1, t2, t3f, t3u, t4f, t4u [4]int) int {
	best := math.MaxInt
	var p2Saturated [4]int
	var p2SaturatedReady [4]bool
	getP2Saturated := func(level int) int {
		if !p2SaturatedReady[level] {
			d2 := t2
			for k := 0; k <= level; k++ {
				d2[k] = 0
			}
			d2[level] = tier2CapCounts[level]
			p2Saturated[level] = min(12, monotonicCategoryPenalty(d2, tier2Weights, tier2Tails, tier2Caps, tier2CapCounts))
			p2SaturatedReady[level] = true
		}
		return p2Saturated[level]
	}
	for s1 := -1; s1 <= 3; s1++ {
		c1, c2, c3f, c3u, c4f, c4u := t1, t2, t3f, t3u, t4f, t4u
		if s1 >= 0 {
			availT1 := 0
			for k := 0; k <= s1; k++ {
				availT1 += c1[k] + c2[k] + c3f[k] + c3u[k] + c4f[k] + c4u[k]
			}
			if availT1 < tier1CapCounts[s1] {
				continue
			}
			for k := 0; k <= s1; k++ {
				c1[k], c2[k], c3f[k], c3u[k], c4f[k], c4u[k] = 0, 0, 0, 0, 0, 0
			}
			c1[s1] = tier1CapCounts[s1]
		}
		p1 := monotonicCategoryPenalty(c1, tier1Weights, tier1Tails, tier1Caps, tier1CapCounts)
		if basePenalty+p1 >= best {
			continue
		}
		for s2 := -1; s2 <= 3; s2++ {
			if s2 != -1 && s2 <= s1 {
				continue
			}
			var d3f, d3u, d4f, d4u [4]int
			var p2 int
			if s2 >= 0 {
				availT2 := 0
				for k := s1 + 1; k <= s2; k++ {
					availT2 += c2[k] + c3u[k] + c4u[k]
				}
				if availT2 < tier2CapCounts[s2] {
					continue
				}
				d3f, d4f = c3f, c4f
				d3u, d4u = t3u, t4u
				for k := 0; k <= s2; k++ {
					d3u[k], d4u[k] = 0, 0
				}
				p2 = getP2Saturated(s2)
			} else {
				d3f, d3u, d4f, d4u = c3f, c3u, c4f, c4u
				p2 = min(12, monotonicCategoryPenalty(c2, tier2Weights, tier2Tails, tier2Caps, tier2CapCounts))
			}
			if basePenalty+p1+p2 >= best {
				continue
			}
			if cand := evalRawCVEParts(basePenalty, p1, p2, d3f, d3u, d4f, d4u); cand < best {
				best = cand
			}
		}
	}
	return best
}

func evalRawCVEParts(basePenalty, p1, p2 int, t3f, t3u, t4f, t4u [4]int) int {
	unexposedRaw := 3.0*float64(t3f[3]) + 1.5*float64(t3f[2]) + 0.5*float64(t3f[1]) + 0.2*float64(t3f[0])
	subRaw := 0.6*float64(t3u[3]) + 0.3*float64(t3u[2]) + 0.15*float64(t3u[1]) + 0.05*float64(t3u[0]) +
		0.75*float64(t4f[3]) + 0.35*float64(t4f[2]) + 0.12*float64(t4f[1]) + 0.05*float64(t4f[0]) +
		0.15*float64(t4u[3]) + 0.075*float64(t4u[2]) + 0.0375*float64(t4u[1]) + 0.0125*float64(t4u[0])
	unexp := 0
	if unexposedRaw > 0 || subRaw > 0 {
		subEff := 0.0
		if subRaw > 0 {
			subEff = 5.6765 * (1.0 - math.Exp(-subRaw/12.0))
		}
		unexp = int(math.Round(18.0 * (1.0 - math.Exp(-(unexposedRaw+subEff)/14.0))))
	}
	total := basePenalty + p1 + p2 + unexp
	minCrit := min(t3u[3], 3)
	if t4f[3]+t4u[3] > 0 && minCrit < 1 {
		minCrit = 1
	}
	if total < minCrit {
		total = minCrit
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

func evidenceFlagSetOrMalformed(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	raw, exists := evidence[key]
	if !exists {
		return false
	}
	if raw == nil {
		return true
	}
	switch typed := raw.(type) {
	case bool:
		return typed
	case string:
		s := strings.TrimSpace(typed)
		if strings.EqualFold(s, "false") || strings.EqualFold(s, "no") || strings.EqualFold(s, "off") || s == "0" {
			return false
		}
		return true
	default:
		return true
	}
}

func evidenceHighEPSS(evidence map[string]any) bool {
	if evidence == nil {
		return false
	}
	raw, exists := evidence["epss_score"]
	if !exists {
		return false
	}
	if raw == nil {
		return true
	}
	var v float64
	switch typed := raw.(type) {
	case float64:
		v = typed
	case float32:
		v = float64(typed)
	case int:
		v = float64(typed)
	case int8:
		v = float64(typed)
	case int16:
		v = float64(typed)
	case int32:
		v = float64(typed)
	case int64:
		v = float64(typed)
	case uint:
		v = float64(typed)
	case uint8:
		v = float64(typed)
	case uint16:
		v = float64(typed)
	case uint32:
		v = float64(typed)
	case uint64:
		v = float64(typed)
	case json.Number:
		s := strings.TrimSpace(string(typed))
		if strings.HasPrefix(s, "-") {
			return true
		}
		parsed, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return true
		}
		v = parsed
	case string:
		s := strings.TrimSpace(typed)
		if strings.HasPrefix(s, "-") {
			return true
		}
		parsed, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return true
		}
		v = parsed
	default:
		return true
	}
	return math.IsNaN(v) || math.IsInf(v, 0) || math.Signbit(v) || v < 0 || v >= 0.1
}

func evidenceHasMalformedOrUnknownFixStatus(evidence map[string]any) bool {
	raw, exists := evidence["fix_status"]
	if !exists {
		return false
	}
	s, ok := raw.(string)
	return !ok || strings.EqualFold(strings.TrimSpace(s), "unknown")
}

func evidenceHasFixedVersionOrMalformed(evidence map[string]any) bool {
	raw, exists := evidence["fixed_version"]
	if !exists {
		return false
	}
	s, ok := raw.(string)
	return !ok || strings.TrimSpace(s) != ""
}

func evidenceHasValue(evidence map[string]any, key, value string) bool {
	if evidence == nil {
		return false
	}
	typed, ok := evidence[key].(string)
	return ok && strings.EqualFold(strings.TrimSpace(typed), value)
}

func isHighRiskExploitCVE(finding models.Finding) bool {
	return finding.KEV ||
		evidenceFlagSetOrMalformed(finding.Evidence, "kev") ||
		evidenceHighEPSS(finding.Evidence)
}

func isExposedLoadedLibraryUnfixableCVE(finding models.Finding) bool {
	if !evidenceBool(finding.Evidence, "exposed") {
		return false
	}
	if !evidenceHasValue(finding.Evidence, "exposure_linkage", ExposureLinkageLoadedLibrary) {
		return false
	}
	if isHighRiskExploitCVE(finding) ||
		evidenceHasMalformedOrUnknownFixStatus(finding.Evidence) ||
		evidenceHasFixedVersionOrMalformed(finding.Evidence) {
		return false
	}
	fixAvailable, hasFixAvailable := finding.Evidence["fix_available"].(bool)
	if !hasFixAvailable || fixAvailable {
		return false
	}
	return true
}

func isVerifiedDormantCVE(finding models.Finding) bool {
	if evidenceFlagSetOrMalformed(finding.Evidence, "exposed") ||
		evidenceFlagSetOrMalformed(finding.Evidence, "running") {
		return false
	}
	if finding.Reachability == nil ||
		finding.Reachability.State != models.NotObserved ||
		finding.Reachability.Coverage != models.ReachabilityCoverageComplete {
		return false
	}
	if isHighRiskExploitCVE(finding) || evidenceHasMalformedOrUnknownFixStatus(finding.Evidence) {
		return false
	}
	if raw, exists := finding.Evidence["fixed_version"]; exists {
		if _, ok := raw.(string); !ok {
			return false
		}
	}
	if raw, exists := finding.Evidence["fix_available"]; exists {
		fixAvailable, ok := raw.(bool)
		if !ok || (!fixAvailable && evidenceHasFixedVersionOrMalformed(finding.Evidence)) {
			return false
		}
	}
	return true
}

func isUnfixableBackgroundCVE(finding models.Finding) bool {
	epss := evidenceFloat(finding.Evidence, "epss_score")
	if evidenceBool(finding.Evidence, "exposed") ||
		finding.KEV || evidenceBool(finding.Evidence, "kev") ||
		math.IsNaN(epss) || epss >= 0.1 {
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
	if f.Category == models.CategoryCVE && (evidenceBool(f.Evidence, "kernel_package") || evidenceBool(f.Evidence, "host_identity_inferred")) {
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
			collectors := []string{"ports", "firewall", "packages"}
			if graphEvidenceString(f.Evidence, "exposure_linkage") == ExposureLinkageLoadedLibrary {
				collectors = append(collectors, "loaded_libraries")
			}
			if evidenceBool(f.Evidence, "host_identity_inferred") {
				collectors = append(collectors, "host")
			}
			return collectors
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
	Host                   models.Host
	IncludeFIMTransition   bool
	OSVFailed              bool
	OSVEvaluated           bool
	OSVUnavailable         bool
	KernelQuerySucceeded   bool
	ReferenceNow           time.Time
	IngestReferenceNow     time.Time
	CheckFreshness         bool
	CarriedCollectors      map[string]bool
	Suppressions           []models.Suppression
	ApplySuppressions      bool
	SuppressionNow         time.Time
	SuppressedHistory      map[string]models.Finding
	PreviousPackages       []models.PackageInfo
	PreviousSnapshotID     string
	PreviousDistroVersion  string
	SnapshotPackages       map[string][]models.PackageInfo
	SnapshotDistroVersions map[string]string
	SnapshotDistros        map[string]string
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
	opts.OSVUnavailable = opts.OSVUnavailable || res.OSVUnavailable
	refNow := opts.ReferenceNow
	changed := false

	kernelAssessment := kernelposture.EvaluateAt(opts.Host, facts, opts.IngestReferenceNow, refNow, opts.CarriedCollectors)
	kernelCollectorsOK := kernelPostureCollectorsVerified(facts, opts)
	kernelPostureAuthoritative := kernelCollectorsOK &&
		kernelAssessment.RebootObservation.Reason == "" &&
		(kernelAssessment.RebootObservation.State == models.ObservationStatePresent ||
			kernelAssessment.RebootObservation.State == models.ObservationStateAbsent)
	kernelOSVOK := !opts.OSVUnavailable && (!opts.OSVFailed || len(res.IncompleteOSVPackages) > 0)
	kernelCVEClosure := (opts.OSVEvaluated || len(res.IncompleteOSVPackages) > 0) && kernelOSVOK && opts.KernelQuerySucceeded && kernelPostureAuthoritative

	var fimByPath map[string]models.FIMEntry
	fimEntries := func() map[string]models.FIMEntry {
		if fimByPath == nil {
			fimByPath = fimEntryMap(facts.FIM)
		}
		return fimByPath
	}

	prevKeys := make([]string, 0, len(previous))
	for fp := range previous {
		prevKeys = append(prevKeys, fp)
	}
	sort.Strings(prevKeys)
	hostVer := osvHostDistroVersion(opts.Host, facts)
	ecoResolver := carryEcoResolver{
		hostID:         strings.TrimSpace(opts.Host.ID),
		hostDistro:     osvHostDistro(opts.Host, facts),
		hostVer:        hostVer,
		prevPkgs:       opts.PreviousPackages,
		prevSnapID:     strings.TrimSpace(opts.PreviousSnapshotID),
		prevDistroVer:  strings.TrimSpace(opts.PreviousDistroVersion),
		snapPkgs:       opts.SnapshotPackages,
		snapDistroVers: opts.SnapshotDistroVersions,
		snapDistros:    opts.SnapshotDistros,
	}
	installedIdx := newCarryInstalledIndex(facts.Packages, res.IncompleteOSVPackages, res.UnevaluatedOSVPackages, opts.Host, facts, hostVer)
	if collectorUnverifiedForCarry(facts, "host", opts) {
		installedIdx.untrustedHostPackages = make(map[string][]models.PackageInfo)
		for _, p := range facts.Packages {
			if !strings.Contains(p.Ecosystem, ":") {
				name := strings.TrimSpace(p.Name)
				installedIdx.untrustedHostPackages[name] = append(installedIdx.untrustedHostPackages[name], p)
			}
		}
	}
	bundleCtx := carryBundleContext{bundle: res.evaluatedBundle, bundleOnly: res.bundleOnlyEval, facts: facts, kernelAssessment: kernelAssessment}
	activeSupFPs := activeSuppressionFPSet(opts.Host.ID, opts.Suppressions, opts.SuppressionNow)

	matchedPrev := make(map[string]struct{}, len(previous))
	matchedPrevForEmitted := make([]string, len(res.Findings))
	matchedPassC := make([]bool, len(res.Findings))
	protectEmitted := make([]bool, len(res.Findings))
	bundleLossOnlyProtect := make([]bool, len(res.Findings))
	type prevCVEKey struct{ pkg, ver, eco string }
	var prevHasCaseDisambig map[carryNameEcoKey]bool
	var prevCaseNames map[carryNameEcoKey]map[string]struct{}
	var suppressedCaseNames map[carryNameEcoKey]map[string]struct{}
	var supHistByKey map[prevCVEKey][]string
	var supHistByNameEco map[carryNameEcoKey][]string
	type toxicSupKey struct {
		svc  string
		pkg  string
		port int
		eco  string
	}
	var supHistToxicBySvcPortEco map[toxicSupKey][]string
	if len(opts.SuppressedHistory) > 0 && len(res.Findings) > 0 {
		supHistKeys := make([]string, 0, len(opts.SuppressedHistory))
		for fp := range opts.SuppressedHistory {
			supHistKeys = append(supHistKeys, fp)
		}
		sort.Strings(supHistKeys)
		suppressedCaseNames = make(map[carryNameEcoKey]map[string]struct{}, len(opts.SuppressedHistory))
		supHistByKey = make(map[prevCVEKey][]string, len(opts.SuppressedHistory))
		supHistByNameEco = make(map[carryNameEcoKey][]string, len(opts.SuppressedHistory))
		supHistToxicBySvcPortEco = make(map[toxicSupKey][]string)
		for _, fp := range supHistKeys {
			hist := opts.SuppressedHistory[fp]
			if hist.RuleID == RuleToxicPublicService {
				hSvc := strings.ToLower(strings.TrimSpace(hist.Service))
				hPkg := strings.TrimSpace(graphEvidenceString(hist.Evidence, "package"))
				if hPkg == "" {
					hPkg = strings.TrimSpace(hist.Service)
				}
				hEco := ecoResolver.canonicalEcoFor(hist, false)
				if hSvc != "" && hEco != "" {
					tk := toxicSupKey{hSvc, hPkg, hist.Port, hEco}
					supHistToxicBySvcPortEco[tk] = append(supHistToxicBySvcPortEco[tk], fp)
				}
				continue
			}
			if hist.RuleID != RuleCVEPackage {
				continue
			}
			hName := strings.TrimSpace(graphEvidenceString(hist.Evidence, "package"))
			if hName == "" {
				continue
			}
			hEco := ecoResolver.canonicalEcoFor(hist, false)
			if hEco == "" {
				continue
			}
			lk := carryNameEcoKey{strings.ToLower(hName), hEco}
			if suppressedCaseNames[lk] == nil {
				suppressedCaseNames[lk] = make(map[string]struct{}, 1)
			}
			suppressedCaseNames[lk][hName] = struct{}{}
			if hVer := strings.TrimSpace(graphEvidenceString(hist.Evidence, "version")); hVer != "" {
				pk := prevCVEKey{hName, canonicalVersionForCarry(hVer, hEco), hEco}
				supHistByKey[pk] = append(supHistByKey[pk], fp)
				if !cveFindingVersionDisambiguated(hist, opts.Host.ID, hostVer) && ecoResolver.findingHistoricalVersionCount(hist, false) <= 1 {
					nk := carryNameEcoKey{hName, hEco}
					supHistByNameEco[nk] = append(supHistByNameEco[nk], fp)
				}
			}
		}
	}
	targetOSVIncomplete := make([]bool, len(res.Findings))
	if len(previous) > 0 && len(res.Findings) > 0 {
		type prevToxicKey struct {
			svc  string
			pkg  string
			port int
			ver  string
			eco  string
		}
		prevToxicByKey := make(map[prevToxicKey][]string)
		// Index previous RuleCVEPackage findings by (pkg, canonical ver, eco) and (pkg, eco) so Pass A/B/C and case preservation run in O(N).
		prevCVEByKey := make(map[prevCVEKey][]string, len(prevKeys))
		prevCVEByNameEco := make(map[carryNameEcoKey][]string, len(prevKeys))
		prevHasCaseDisambig = make(map[carryNameEcoKey]bool, len(prevKeys))
		prevCaseNames = make(map[carryNameEcoKey]map[string]struct{}, len(prevKeys))
		for _, fp := range prevKeys {
			prev := previous[fp]
			switch prev.RuleID {
			case RuleToxicPublicService:
				pSvc := strings.ToLower(strings.TrimSpace(prev.Service))
				pPkg := strings.TrimSpace(graphEvidenceString(prev.Evidence, "package"))
				if pPkg == "" {
					pPkg = strings.TrimSpace(prev.Service)
				}
				pVer := strings.TrimSpace(graphEvidenceString(prev.Evidence, "version"))
				if pSvc == "" || pVer == "" {
					continue
				}
				pEco := ecoResolver.canonicalEco(prev)
				tk := prevToxicKey{pSvc, pPkg, prev.Port, canonicalVersionForCarry(pVer, pEco), pEco}
				prevToxicByKey[tk] = append(prevToxicByKey[tk], fp)
			case RuleCVEPackage:
				pName := strings.TrimSpace(graphEvidenceString(prev.Evidence, "package"))
				pVer := strings.TrimSpace(graphEvidenceString(prev.Evidence, "version"))
				if pName == "" || pVer == "" {
					continue
				}
				pEco := ecoResolver.canonicalEco(prev)
				pk := prevCVEKey{pName, canonicalVersionForCarry(pVer, pEco), pEco}
				prevCVEByKey[pk] = append(prevCVEByKey[pk], fp)
				nk := carryNameEcoKey{pName, pEco}
				prevCVEByNameEco[nk] = append(prevCVEByNameEco[nk], fp)
				if evidenceBool(prev.Evidence, "case_disambiguated") {
					prevHasCaseDisambig[nk] = true
				}
				lk := carryNameEcoKey{strings.ToLower(pName), pEco}
				if prevCaseNames[lk] == nil {
					prevCaseNames[lk] = make(map[string]struct{}, 1)
				}
				prevCaseNames[lk][pName] = struct{}{}
			}
		}
		for i, emitted := range res.Findings {
			prev, ok := previous[emitted.Fingerprint]
			if !ok || cvePackageIdentityConflict(emitted, prev, &ecoResolver) {
				continue
			}
			if (emitted.RuleID == RuleCVEPackage || emitted.RuleID == RuleToxicPublicService) &&
				prev.RuleID == emitted.RuleID &&
				prevFindingIsSuppressed(prev, activeSupFPs) &&
				findingArchConflictResolved(emitted, prev, installedIdx, &ecoResolver) {
				continue
			}
			if emitted.RuleID == RuleCVEPackage && prev.RuleID == RuleCVEPackage {
				eArch := purl.CanonicalArch(graphEvidenceString(emitted.Evidence, "arch"))
				pArch := purl.CanonicalArch(graphEvidenceString(prev.Evidence, "arch"))
				if eArch != "" && pArch != "" && eArch != pArch {
					eName := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
					eVer := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "version"))
					eEco := ecoResolver.canonicalEcoCurrent(emitted)
					hasMatchingArch := false
					for _, fp := range prevCVEByKey[prevCVEKey{eName, canonicalVersionForCarry(eVer, eEco), eEco}] {
						if purl.CanonicalArch(graphEvidenceString(previous[fp].Evidence, "arch")) == eArch {
							hasMatchingArch = true
							break
						}
					}
					if hasMatchingArch {
						continue
					}
				}
			}
			if emitted.RuleID == RuleToxicPublicService && prev.RuleID == RuleToxicPublicService {
				eSvc := strings.ToLower(strings.TrimSpace(emitted.Service))
				ePkg := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
				if ePkg == "" {
					ePkg = strings.TrimSpace(emitted.Service)
				}
				pPkg := strings.TrimSpace(graphEvidenceString(prev.Evidence, "package"))
				if pPkg == "" {
					pPkg = strings.TrimSpace(prev.Service)
				}
				if ePkg != "" && pPkg != "" && ePkg != pPkg {
					continue
				}
				eVer := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "version"))
				pVer := strings.TrimSpace(graphEvidenceString(prev.Evidence, "version"))
				eEco := ecoResolver.canonicalEcoCurrent(emitted)
				pEco := ecoResolver.canonicalEco(prev)
				if ecoResolver.originUnresolved(prev, true) ||
					(eEco != "" && pEco != "" && eEco != pEco) ||
					(eEco != "" && pEco == "" && eEco != "linux") ||
					(eEco == "" && pEco != "" && pEco != "linux") {
					continue
				}
				eArch := purl.CanonicalArch(graphEvidenceString(emitted.Evidence, "arch"))
				pArch := purl.CanonicalArch(graphEvidenceString(prev.Evidence, "arch"))
				distinctVer := eVer != "" && pVer != "" && canonicalVersionForCarry(eVer, eEco) != canonicalVersionForCarry(pVer, pEco)
				distinctArch := eArch != "" && pArch != "" && eArch != pArch
				if eSvc != "" && (distinctVer || distinctArch) {
					cands := prevToxicByKey[prevToxicKey{eSvc, ePkg, emitted.Port, canonicalVersionForCarry(eVer, eEco), eEco}]
					if distinctVer && len(cands) > 0 {
						continue
					}
					if distinctArch {
						hasMatchingArch := false
						for _, fp := range cands {
							if purl.CanonicalArch(graphEvidenceString(previous[fp].Evidence, "arch")) == eArch {
								hasMatchingArch = true
								break
							}
						}
						if hasMatchingArch {
							continue
						}
					}
				}
			}
			matchedPrevForEmitted[i] = emitted.Fingerprint
			matchedPrev[emitted.Fingerprint] = struct{}{}
		}
		// Re-match RuleCVEPackage and RuleToxicPublicService findings whose fingerprint shifted across disambiguation.
		for i, emitted := range res.Findings {
			if matchedPrevForEmitted[i] != "" {
				continue
			}
			if emitted.RuleID == RuleToxicPublicService {
				eSvc := strings.ToLower(strings.TrimSpace(emitted.Service))
				ePkg := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
				if ePkg == "" {
					ePkg = strings.TrimSpace(emitted.Service)
				}
				eVer := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "version"))
				if eSvc == "" || eVer == "" {
					continue
				}
				eEco := ecoResolver.canonicalEcoCurrent(emitted)
				eArch := purl.CanonicalArch(graphEvidenceString(emitted.Evidence, "arch"))
				cands := prevToxicByKey[prevToxicKey{eSvc, ePkg, emitted.Port, canonicalVersionForCarry(eVer, eEco), eEco}]
				picked := ""
				for _, fp := range cands {
					if _, used := matchedPrev[fp]; used {
						continue
					}
					if findingArchConflictResolved(emitted, previous[fp], installedIdx, &ecoResolver) {
						continue
					}
					pArch := purl.CanonicalArch(graphEvidenceString(previous[fp].Evidence, "arch"))
					if eArch != "" && pArch == eArch {
						picked = fp
						break
					}
					if picked == "" {
						picked = fp
					}
				}
				if picked != "" {
					matchedPrevForEmitted[i] = picked
					matchedPrev[picked] = struct{}{}
				}
				continue
			}
			if emitted.RuleID != RuleCVEPackage {
				continue
			}
			eName := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
			eVer := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "version"))
			if eName == "" || eVer == "" {
				continue
			}
			eEco := ecoResolver.canonicalEcoCurrent(emitted)
			eArch := purl.CanonicalArch(graphEvidenceString(emitted.Evidence, "arch"))
			cands := prevCVEByKey[prevCVEKey{eName, canonicalVersionForCarry(eVer, eEco), eEco}]
			picked := ""
			for _, fp := range cands {
				if _, used := matchedPrev[fp]; used {
					continue
				}
				if findingArchConflictResolved(emitted, previous[fp], installedIdx, &ecoResolver) {
					continue
				}
				pArch := purl.CanonicalArch(graphEvidenceString(previous[fp].Evidence, "arch"))
				if eArch != "" && pArch == eArch {
					picked = fp
					break
				}
				if picked == "" {
					picked = fp
				}
			}
			if picked != "" {
				matchedPrevForEmitted[i] = picked
				matchedPrev[picked] = struct{}{}
			}
		}
		// Keep fail-closed carry-forward only for true single-version in-place upgrades.
		for i, emitted := range res.Findings {
			if matchedPrevForEmitted[i] != "" || emitted.RuleID != RuleCVEPackage {
				continue
			}
			if installedIdx.findingVersionCount(emitted, &ecoResolver) != 1 {
				continue
			}
			// Give unique exact historical suppression matches precedence over cross-version Pass C when package evidence is authoritative.
			if len(supHistByKey) > 0 {
				eName := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
				eVer := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "version"))
				if eName != "" && eVer != "" {
					eEco := ecoResolver.canonicalEcoCurrent(emitted)
					var matchedHist string
					histCount := 0
					for _, fp := range supHistByKey[prevCVEKey{eName, canonicalVersionForCarry(eVer, eEco), eEco}] {
						if suppressedHistoryConflict(emitted, opts.SuppressedHistory[fp], installedIdx, &ecoResolver) {
							continue
						}
						matchedHist = fp
						histCount++
					}
					if histCount == 1 {
						if _, inPrev := previous[matchedHist]; !inPrev {
							authoritative := !cveFindingOSVIncomplete(emitted, opts, res.IncompleteOSVPackages, res.UnevaluatedOSVPackages, installedIdx, &ecoResolver, bundleCtx)
							if evidenceBool(emitted.Evidence, "kernel_package") {
								authoritative = authoritative && kernelCVEClosure
							} else {
								authoritative = authoritative && (opts.OSVEvaluated || (!opts.OSVFailed && !opts.OSVUnavailable) || len(res.IncompleteOSVPackages) > 0)
							}
							if authoritative {
								continue
							}
						}
					}
				}
			}
			var candFP string
			eName := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
			eEco := ecoResolver.canonicalEcoCurrent(emitted)
			if prev, ok := previous[emitted.Fingerprint]; ok && prev.RuleID == RuleCVEPackage {
				if _, used := matchedPrev[emitted.Fingerprint]; !used &&
					!(prevFindingIsSuppressed(prev, activeSupFPs) && findingArchConflictResolved(emitted, prev, installedIdx, &ecoResolver)) &&
					cvePackageSameNameAndEco(emitted, prev, &ecoResolver) &&
					!installedIdx.hasFindingVersion(prev, &ecoResolver) &&
					!cveFindingVersionDisambiguated(prev, opts.Host.ID, hostVer) &&
					ecoResolver.findingHistoricalVersionCount(prev, true) <= 1 {
					candFP = emitted.Fingerprint
				}
			}
			if candFP == "" {
				if cands := prevCVEByNameEco[carryNameEcoKey{eName, eEco}]; len(cands) == 1 {
					fp := cands[0]
					if _, used := matchedPrev[fp]; !used &&
						!(prevFindingIsSuppressed(previous[fp], activeSupFPs) && findingArchConflictResolved(emitted, previous[fp], installedIdx, &ecoResolver)) &&
						!installedIdx.hasFindingVersion(previous[fp], &ecoResolver) &&
						!cveFindingVersionDisambiguated(previous[fp], opts.Host.ID, hostVer) &&
						ecoResolver.findingHistoricalVersionCount(previous[fp], true) <= 1 {
						candFP = fp
					}
				}
			}
			if candFP == "" {
				continue
			}
			matchedPrevForEmitted[i] = candFP
			matchedPrev[candFP] = struct{}{}
			matchedPassC[i] = true
		}

		for i, emitted := range res.Findings {
			prevFP := matchedPrevForEmitted[i]
			if prevFP == "" {
				continue
			}
			prev := previous[prevFP]
			protect := false
			untrustedProtect := false
			prevBundleLoss := false
			if emitted.RuleID == RuleCVEPackage && evidenceBool(prev.Evidence, "kernel_package") {
				prevBundleLoss = cveFindingBundleCoverageLost(prev, opts, installedIdx, &ecoResolver, bundleCtx)
				osvInc := !kernelCVEClosure ||
					cveFindingOSVIncomplete(prev, opts, res.IncompleteOSVPackages, res.UnevaluatedOSVPackages, installedIdx, &ecoResolver, carryBundleContext{}) ||
					cveFindingOSVIncomplete(emitted, opts, res.IncompleteOSVPackages, res.UnevaluatedOSVPackages, installedIdx, &ecoResolver, bundleCtx)
				targetOSVIncomplete[i] = osvInc
				untrustedProtect = osvInc
				protect = untrustedProtect || prevBundleLoss
			} else if prev.Category == models.CategoryCVE || prev.RuleID == RuleToxicPublicService {
				prevBundleLoss = cveFindingBundleCoverageLost(prev, opts, installedIdx, &ecoResolver, bundleCtx)
				osvInc := cveFindingOSVIncomplete(prev, opts, res.IncompleteOSVPackages, res.UnevaluatedOSVPackages, installedIdx, &ecoResolver, carryBundleContext{}) ||
					cveFindingOSVIncomplete(emitted, opts, res.IncompleteOSVPackages, res.UnevaluatedOSVPackages, installedIdx, &ecoResolver, bundleCtx)
				targetOSVIncomplete[i] = osvInc
				untrustedProtect = osvInc
				protect = untrustedProtect || prevBundleLoss
			}
			if !untrustedProtect && emitted.RuleID == RuleFIMLdSoPreloadPresent && fimPreloadObservationUntrusted(facts, fimEntries(), opts) {
				untrustedProtect = true
				protect = true
			}
			if !untrustedProtect && emitted.RuleID == RuleFIMCriticalFileChanged {
				if opts.IncludeFIMTransition || fimTransitionUntrusted(facts, fimEntries(), prev, opts) {
					untrustedProtect = true
					protect = true
				}
			}
			if !untrustedProtect {
				switch emitted.RuleID {
				case RuleProcessMasquerade, RuleProcessFileless:
					untrustedProtect = !processInspectionCollectorVerified(facts, opts)
				case RuleContainerLdSoPreload:
					untrustedProtect = !containerPreloadCollectorVerified(facts, opts) || !containerPreloadEmissionTrusted(emitted, facts, opts)
				case RuleKernelRebootRequired:
					untrustedProtect = !kernelPostureAuthoritative
				case RuleFIMLdSoPreloadPresent:
					untrustedProtect = !fimCollectorVerifiedForCarry(facts, opts)
				default:
					for _, collector := range FindingCollectors(emitted) {
						if collectorUnverifiedForCarry(facts, collector, opts) {
							untrustedProtect = true
							break
						}
					}
				}
				if untrustedProtect {
					protect = true
				}
			}
			protectEmitted[i] = protect
			bundleLossOnlyProtect[i] = prevBundleLoss && !untrustedProtect
		}
	}

	carryUnmatched := make(map[string]bool, len(previous))
	for _, fp := range prevKeys {
		if _, matched := matchedPrev[fp]; matched {
			continue
		}
		if prev, ok := previous[fp]; ok && shouldCarryForwardFinding(prev, facts, opts, res.IncompleteOSVPackages, res.UnevaluatedOSVPackages, installedIdx, &ecoResolver, bundleCtx, kernelAssessment, kernelCollectorsOK, kernelPostureAuthoritative, kernelCVEClosure, fimEntries) {
			carryUnmatched[fp] = true
		}
	}

	// Retain prior fingerprints for matched RuleCVEPackage, carried findings, and all prior RuleCVEPackage/RuleToxicPublicService keys.
	retainedFPs := make(map[string]struct{}, len(previous))
	for i, emitted := range res.Findings {
		if prevFP := matchedPrevForEmitted[i]; prevFP != "" && (protectEmitted[i] || emitted.RuleID == RuleCVEPackage || emitted.RuleID == RuleToxicPublicService) {
			retainedFPs[previous[prevFP].Fingerprint] = struct{}{}
		}
	}
	for fp, prev := range previous {
		if carryUnmatched[fp] || prev.RuleID == RuleCVEPackage || prev.RuleID == RuleToxicPublicService {
			retainedFPs[fp] = struct{}{}
		}
	}
	reservedFPs := make(map[string]struct{}, len(retainedFPs)+len(opts.SuppressedHistory)+len(res.Findings))
	for fp := range retainedFPs {
		reservedFPs[fp] = struct{}{}
	}
	for fp := range opts.SuppressedHistory {
		reservedFPs[fp] = struct{}{}
	}
	for i, emitted := range res.Findings {
		if !protectEmitted[i] && (matchedPrevForEmitted[i] == "" || matchedPassC[i]) {
			reservedFPs[emitted.Fingerprint] = struct{}{}
		}
	}

	baseMergeAuth := protectedMergeAuthority{
		packagesAuth:   !collectorUnverifiedForCarry(facts, "packages", opts),
		portsAuth:      !collectorUnverifiedForCarry(facts, "ports", opts) && portsCompleteFamiliesForCarry(facts),
		firewallAuth:   !collectorUnverifiedForCarry(facts, "firewall", opts),
		processesAuth:  !collectorUnverifiedForCarry(facts, "processes", opts),
		loadedLibsAuth: !collectorUnverifiedForCarry(facts, "loaded_libraries", opts),
	}
	var compIncompleteCanon map[osvPackageKey]struct{}
	if len(res.comparatorIncompletePackages) > 0 {
		compIncompleteCanon = buildIncompleteCanonIndexForHost(res.comparatorIncompletePackages, opts.Host, facts)
	}

	if (len(previous) > 0 || len(opts.SuppressedHistory) > 0) && len(res.Findings) > 0 {
		writtenFPs := make(map[string]struct{}, len(res.Findings))
		outFindings := make([]models.Finding, 0, len(res.Findings))
		for i, emitted := range res.Findings {
			if protectEmitted[i] {
				changed = true
				carried := cloneCarriedFindingWithEco(previous[matchedPrevForEmitted[i]], installedIdx, &ecoResolver)
				distinctArch := findingArchConflictResolved(emitted, carried, installedIdx, &ecoResolver)
				isProtectedCVEOrToxic := (emitted.RuleID == RuleCVEPackage || emitted.RuleID == RuleToxicPublicService) && carried.RuleID == emitted.RuleID
				compInc := false
				if !bundleLossOnlyProtect[i] && isProtectedCVEOrToxic && len(res.comparatorIncompletePackages) > 0 {
					compInc = cveFindingMatchesComparatorIncomplete(emitted, res.comparatorIncompletePackages, compIncompleteCanon, &installedIdx, opts.Host, facts, &ecoResolver)
				}
				confirmedPkgAuth := baseMergeAuth.packagesAuth &&
					(emitted.RuleID != RuleToxicPublicService || (!collectorUnverifiedForCarry(facts, "ports", opts) && !collectorUnverifiedForCarry(facts, "firewall", opts)))
				emittedKEV := emitted.KEV || evidenceBool(emitted.Evidence, "kev")
				carriedKEV := carried.KEV || evidenceBool(carried.Evidence, "kev")
				hasNewAdv := findingHasUnseenAdvisoryID(emitted, carried)
				sameVersionMerge := !matchedPassC[i] && !distinctArch
				confirmedIncompleteMerge := !bundleLossOnlyProtect[i] && isProtectedCVEOrToxic && confirmedPkgAuth && targetOSVIncomplete[i] && len(res.IncompleteOSVPackages) > 0 &&
					(compInc ||
						models.SeverityRank(emitted.Severity) > models.SeverityRank(carried.Severity) ||
						(emittedKEV && (!carriedKEV || hasNewAdv)) ||
						(models.SeverityRank(emitted.Severity) == models.SeverityRank(carried.Severity) && hasNewAdv) ||
						(sameVersionMerge && hasNewAdv))
				if !bundleLossOnlyProtect[i] && isProtectedCVEOrToxic && targetOSVIncomplete[i] && carried.RuleID == RuleCVEPackage {
					invalidateFindingIncompleteFixProof(&carried)
				}
				if isProtectedCVEOrToxic && (bundleLossOnlyProtect[i] || confirmedIncompleteMerge) {
					splitDistinctVersion := matchedPassC[i] || distinctArch
					if !splitDistinctVersion && emitted.RuleID == RuleToxicPublicService {
						cVer := strings.TrimSpace(graphEvidenceString(carried.Evidence, "version"))
						eVer := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "version"))
						cEco := ecoResolver.canonicalEco(carried)
						eEco := ecoResolver.canonicalEcoCurrent(emitted)
						if (cVer != "" && eVer != "" && canonicalVersionForCarry(cVer, cEco) != canonicalVersionForCarry(eVer, eEco)) ||
							(cEco != "" && eEco != "" && cEco != eEco) {
							splitDistinctVersion = true
						}
					}
					if !splitDistinctVersion {
						auth := baseMergeAuth
						auth.incomplete = confirmedIncompleteMerge
						carried = mergeProtectedCVEFinding(carried, emitted, auth)
					} else {
						if confirmedIncompleteMerge {
							invalidateFindingIncompleteFixProof(&emitted)
						}
						if _, dup := writtenFPs[carried.Fingerprint]; !dup {
							writtenFPs[carried.Fingerprint] = struct{}{}
							reservedFPs[carried.Fingerprint] = struct{}{}
							outFindings = append(outFindings, carried)
						}
						origFP := emitted.Fingerprint
						if emitted.RuleID == RuleCVEPackage {
							eName := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
							eEco := ecoResolver.canonicalEcoCurrent(emitted)
							if eName != "" && !evidenceBool(emitted.Evidence, "case_disambiguated") {
								needCase := evidenceBool(carried.Evidence, "case_disambiguated") || prevHasCaseDisambig[carryNameEcoKey{eName, eEco}]
								if !needCase {
									for otherName := range prevCaseNames[carryNameEcoKey{strings.ToLower(eName), eEco}] {
										if otherName != eName {
											needCase = true
											break
										}
									}
								}
								if !needCase {
									for otherName := range suppressedCaseNames[carryNameEcoKey{strings.ToLower(eName), eEco}] {
										if otherName != eName {
											needCase = true
											break
										}
									}
								}
								if needCase {
									if caseFP, shifted := cveCaseDisambiguatedFingerprint(emitted, opts.Host.ID, hostVer); shifted {
										emitted.Fingerprint = caseFP
										if emitted.Evidence == nil {
											emitted.Evidence = make(map[string]any, 2)
										}
										emitted.Evidence["case_disambiguated"] = true
									}
								}
							}
						}
						_, blocked := retainedFPs[emitted.Fingerprint]
						if !blocked && (emitted.RuleID == RuleCVEPackage || emitted.RuleID == RuleToxicPublicService) {
							if prev, ok := previous[emitted.Fingerprint]; ok && prevFindingIsSuppressed(prev, activeSupFPs) && findingArchConflictResolved(emitted, prev, installedIdx, &ecoResolver) {
								blocked = true
								reservedFPs[emitted.Fingerprint] = struct{}{}
							}
						}
						if !blocked && (emitted.RuleID == RuleCVEPackage || emitted.RuleID == RuleToxicPublicService) {
							if hist, ok := opts.SuppressedHistory[emitted.Fingerprint]; ok && suppressedHistoryConflict(emitted, hist, installedIdx, &ecoResolver) {
								blocked = true
							}
						}
						if _, dup := writtenFPs[emitted.Fingerprint]; dup {
							blocked = true
						}
						if blocked || emitted.Fingerprint == carried.Fingerprint {
							if emitted.RuleID == RuleToxicPublicService {
								emitted.Fingerprint = rekeyedToxicServiceFingerprint(emitted, opts.Host.ID, hostVer, reservedFPs)
								emitted.ID = ""
							} else {
								var usedCase bool
								emitted.Fingerprint, usedCase = rekeyedCVEFingerprint(emitted, opts.Host.ID, hostVer, reservedFPs)
								emitted.ID = ""
								if emitted.Evidence == nil {
									emitted.Evidence = make(map[string]any, 2)
								}
								if usedCase {
									emitted.Evidence["case_disambiguated"] = true
								}
								emitted.Evidence["version_disambiguated"] = true
							}
						}
						if emitted.Fingerprint != origFP {
							if emitted.Suppression == nil || emitted.Suppression.Fingerprint != emitted.Fingerprint {
								emitted.Status = models.FindingStatusOpen
								emitted.Suppression = nil
							}
						}
						if _, dup := writtenFPs[emitted.Fingerprint]; !dup {
							writtenFPs[emitted.Fingerprint] = struct{}{}
							reservedFPs[emitted.Fingerprint] = struct{}{}
							outFindings = append(outFindings, emitted)
						}
						continue
					}
				}
				if carried.RuleID == RuleCVEPackage && bundleCtx.bundle != nil && carriedFixProofObsoleteForBundle(carried, opts.Host, facts, &ecoResolver, bundleCtx.bundle) {
					invalidateFindingIncompleteFixProof(&carried)
				}
				if _, dup := writtenFPs[carried.Fingerprint]; dup {
					continue
				}
				writtenFPs[carried.Fingerprint] = struct{}{}
				outFindings = append(outFindings, carried)
				continue
			}
			origFP := emitted.Fingerprint
			if emitted.RuleID == RuleToxicPublicService {
				if prevFP := matchedPrevForEmitted[i]; prevFP != "" {
					wantFP := previous[prevFP].Fingerprint
					if emitted.Fingerprint != wantFP {
						emitted.Fingerprint = wantFP
						changed = true
					}
				} else {
					restoredToxicFP := false
					eSvc := strings.ToLower(strings.TrimSpace(emitted.Service))
					ePkg := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
					if ePkg == "" {
						ePkg = strings.TrimSpace(emitted.Service)
					}
					eEco := ecoResolver.canonicalEcoCurrent(emitted)
					if eSvc != "" && eEco != "" && len(supHistToxicBySvcPortEco) > 0 {
						var candFP string
						candCount := 0
						for _, fp := range supHistToxicBySvcPortEco[toxicSupKey{eSvc, ePkg, emitted.Port, eEco}] {
							if suppressedHistoryConflict(emitted, opts.SuppressedHistory[fp], installedIdx, &ecoResolver) {
								continue
							}
							candFP = fp
							candCount++
						}
						if candCount == 1 {
							_, inRetained := retainedFPs[candFP]
							_, alreadyWritten := writtenFPs[candFP]
							if !inRetained && !alreadyWritten {
								if emitted.Fingerprint != candFP {
									emitted.Fingerprint = candFP
									changed = true
								}
								reservedFPs[emitted.Fingerprint] = struct{}{}
								restoredToxicFP = true
							}
						}
					}
					if !restoredToxicFP {
						_, blocked := retainedFPs[emitted.Fingerprint]
						if !blocked {
							if prev, ok := previous[emitted.Fingerprint]; ok && prevFindingIsSuppressed(prev, activeSupFPs) &&
								(findingArchConflictResolved(emitted, prev, installedIdx, &ecoResolver) ||
									(prevFP != emitted.Fingerprint && cvePackageIdentityConflict(emitted, prev, &ecoResolver))) {
								blocked = true
								reservedFPs[emitted.Fingerprint] = struct{}{}
							}
						}
						if !blocked {
							if hist, ok := opts.SuppressedHistory[emitted.Fingerprint]; ok && suppressedHistoryConflict(emitted, hist, installedIdx, &ecoResolver) {
								blocked = true
							}
						}
						if _, dup := writtenFPs[emitted.Fingerprint]; dup {
							blocked = true
						}
						if blocked {
							emitted.Fingerprint = rekeyedToxicServiceFingerprint(emitted, opts.Host.ID, hostVer, reservedFPs)
							emitted.ID = ""
							reservedFPs[emitted.Fingerprint] = struct{}{}
							changed = true
						} else {
							reservedFPs[emitted.Fingerprint] = struct{}{}
						}
					}
				}
			} else if emitted.RuleID == RuleCVEPackage {
				prevFP := matchedPrevForEmitted[i]
				if prevFP != "" && !matchedPassC[i] {
					wantFP := previous[prevFP].Fingerprint
					if emitted.Fingerprint != wantFP {
						emitted.Fingerprint = wantFP
						changed = true
					}
					prevCase := evidenceBool(previous[prevFP].Evidence, "case_disambiguated")
					if prevCase && !evidenceBool(emitted.Evidence, "case_disambiguated") {
						if emitted.Evidence == nil {
							emitted.Evidence = make(map[string]any, 1)
						}
						emitted.Evidence["case_disambiguated"] = true
						changed = true
					}
					prevVerDisambig := cveFindingVersionDisambiguated(previous[prevFP], opts.Host.ID, hostVer) ||
						ecoResolver.findingHistoricalVersionCount(previous[prevFP], true) > 1
					if (prevVerDisambig || installedIdx.findingVersionCount(emitted, &ecoResolver) > 1) && !evidenceBool(emitted.Evidence, "version_disambiguated") {
						if emitted.Evidence == nil {
							emitted.Evidence = make(map[string]any, 1)
						}
						emitted.Evidence["version_disambiguated"] = true
						changed = true
					}
				} else {
					// Restore a unique historical suppressed fingerprint for returning packages, or preserve an unversioned
					// previous primary fingerprint across authoritative single-version upgrades with equivalent canonical ecosystems.
					eName := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
					eEco := ecoResolver.canonicalEcoCurrent(emitted)
					prevSingleVer := ecoResolver.prevVersionCount(eName, eEco) <= 1
					restoredHistFP := false
					if prevFP != "" && matchedPassC[i] &&
						ecoResolver.findingHistoricalVersionCount(previous[prevFP], true) <= 1 &&
						!cveFindingVersionDisambiguated(previous[prevFP], opts.Host.ID, hostVer) {
						if _, alreadyWritten := writtenFPs[prevFP]; !alreadyWritten {
							if emitted.Fingerprint != prevFP {
								emitted.Fingerprint = prevFP
								changed = true
							}
							prevCase := evidenceBool(previous[prevFP].Evidence, "case_disambiguated")
							if prevCase && !evidenceBool(emitted.Evidence, "case_disambiguated") {
								if emitted.Evidence == nil {
									emitted.Evidence = make(map[string]any, 1)
								}
								emitted.Evidence["case_disambiguated"] = true
								changed = true
							}
							if evidenceBool(emitted.Evidence, "version_disambiguated") {
								delete(emitted.Evidence, "version_disambiguated")
								changed = true
							}
							reservedFPs[emitted.Fingerprint] = struct{}{}
							restoredHistFP = true
						}
					}
					if !restoredHistFP && prevFP == "" && eName != "" && len(supHistByKey) > 0 {
						eVer := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "version"))
						var candFP string
						if eVer != "" {
							candCount := 0
							for _, fp := range supHistByKey[prevCVEKey{eName, canonicalVersionForCarry(eVer, eEco), eEco}] {
								if suppressedHistoryConflict(emitted, opts.SuppressedHistory[fp], installedIdx, &ecoResolver) {
									continue
								}
								candFP = fp
								candCount++
							}
							if candCount != 1 {
								candFP = ""
							}
						}
						if candFP == "" && installedIdx.findingVersionCount(emitted, &ecoResolver) == 1 && prevSingleVer {
							candCount := 0
							for _, fp := range supHistByNameEco[carryNameEcoKey{eName, eEco}] {
								hist := opts.SuppressedHistory[fp]
								if suppressedHistoryConflict(emitted, hist, installedIdx, &ecoResolver) {
									continue
								}
								if ecoResolver.findingHistoricalVersionCount(hist, false) > 1 ||
									installedIdx.hasFindingVersionFor(hist, &ecoResolver, false) {
									continue
								}
								candFP = fp
								candCount++
							}
							if candCount != 1 {
								candFP = ""
							}
						}
						if candFP != "" {
							_, inRetained := retainedFPs[candFP]
							_, alreadyWritten := writtenFPs[candFP]
							if !inRetained && !alreadyWritten {
								if emitted.Fingerprint != candFP {
									emitted.Fingerprint = candFP
									changed = true
								}
								histCase := evidenceBool(opts.SuppressedHistory[candFP].Evidence, "case_disambiguated")
								if histCase && !evidenceBool(emitted.Evidence, "case_disambiguated") {
									if emitted.Evidence == nil {
										emitted.Evidence = make(map[string]any, 1)
									}
									emitted.Evidence["case_disambiguated"] = true
									changed = true
								}
								histVerDisambig := cveFindingVersionDisambiguated(opts.SuppressedHistory[candFP], opts.Host.ID, hostVer) ||
									ecoResolver.findingHistoricalVersionCount(opts.SuppressedHistory[candFP], false) > 1 ||
									ecoResolver.prevVersionCount(eName, eEco) > 1
								if (histVerDisambig || installedIdx.findingVersionCount(emitted, &ecoResolver) > 1) && !evidenceBool(emitted.Evidence, "version_disambiguated") {
									if emitted.Evidence == nil {
										emitted.Evidence = make(map[string]any, 1)
									}
									emitted.Evidence["version_disambiguated"] = true
									changed = true
								}
								reservedFPs[emitted.Fingerprint] = struct{}{}
								restoredHistFP = true
							}
						}
					}
					if !restoredHistFP {
						_, fpRetainedByPrev := retainedFPs[emitted.Fingerprint]
						ownsHistoricalSupFP := false
						if !fpRetainedByPrev {
							if hist, ok := opts.SuppressedHistory[emitted.Fingerprint]; ok && !suppressedHistoryConflict(emitted, hist, installedIdx, &ecoResolver) {
								ownsHistoricalSupFP = true
								if (cveFindingVersionDisambiguated(hist, opts.Host.ID, hostVer) ||
									ecoResolver.findingHistoricalVersionCount(hist, false) > 1 ||
									ecoResolver.prevVersionCount(eName, eEco) > 1) && !evidenceBool(emitted.Evidence, "version_disambiguated") {
									if emitted.Evidence == nil {
										emitted.Evidence = make(map[string]any, 1)
									}
									emitted.Evidence["version_disambiguated"] = true
									changed = true
								}
							}
						}
						if eName != "" && !evidenceBool(emitted.Evidence, "case_disambiguated") && !ownsHistoricalSupFP {
							var needCase bool
							if prevFP != "" && matchedPassC[i] {
								needCase = evidenceBool(previous[prevFP].Evidence, "case_disambiguated")
							} else {
								eEco := ecoResolver.canonicalEcoCurrent(emitted)
								needCase = prevHasCaseDisambig[carryNameEcoKey{eName, eEco}]
								if !needCase {
									for otherName := range prevCaseNames[carryNameEcoKey{strings.ToLower(eName), eEco}] {
										if otherName != eName {
											needCase = true
											break
										}
									}
								}
								if !needCase {
									for otherName := range suppressedCaseNames[carryNameEcoKey{strings.ToLower(eName), eEco}] {
										if otherName != eName {
											needCase = true
											break
										}
									}
								}
							}
							if needCase {
								if caseFP, shifted := cveCaseDisambiguatedFingerprint(emitted, opts.Host.ID, hostVer); shifted {
									emitted.Fingerprint = caseFP
									if emitted.Evidence == nil {
										emitted.Evidence = make(map[string]any, 1)
									}
									emitted.Evidence["case_disambiguated"] = true
									changed = true
								}
							}
						}
						_, blocked := retainedFPs[emitted.Fingerprint]
						if prevFP != "" && emitted.Fingerprint == prevFP &&
							(!matchedPassC[i] || (ecoResolver.findingHistoricalVersionCount(previous[prevFP], true) <= 1 && !cveFindingVersionDisambiguated(previous[prevFP], opts.Host.ID, hostVer))) {
							blocked = false
						}
						if !blocked {
							if prev, ok := previous[emitted.Fingerprint]; ok && prevFindingIsSuppressed(prev, activeSupFPs) &&
								(findingArchConflictResolved(emitted, prev, installedIdx, &ecoResolver) ||
									(prevFP != emitted.Fingerprint && cvePackageIdentityConflict(emitted, prev, &ecoResolver))) {
								blocked = true
								reservedFPs[emitted.Fingerprint] = struct{}{}
							}
						}
						if !blocked {
							if hist, ok := opts.SuppressedHistory[emitted.Fingerprint]; ok && suppressedHistoryConflict(emitted, hist, installedIdx, &ecoResolver) {
								blocked = true
							}
						}
						_, dup := writtenFPs[emitted.Fingerprint]
						if blocked || dup {
							var usedCase bool
							emitted.Fingerprint, usedCase = rekeyedCVEFingerprint(emitted, opts.Host.ID, hostVer, reservedFPs)
							emitted.ID = ""
							if usedCase {
								if emitted.Evidence == nil {
									emitted.Evidence = make(map[string]any, 2)
								}
								emitted.Evidence["case_disambiguated"] = true
							}
							if emitted.Evidence == nil {
								emitted.Evidence = make(map[string]any, 1)
							}
							emitted.Evidence["version_disambiguated"] = true
							reservedFPs[emitted.Fingerprint] = struct{}{}
							changed = true
						} else {
							reservedFPs[emitted.Fingerprint] = struct{}{}
						}
					}
				}
			}
			if emitted.Fingerprint != origFP {
				if emitted.Suppression == nil || emitted.Suppression.Fingerprint != emitted.Fingerprint {
					emitted.Status = models.FindingStatusOpen
					emitted.Suppression = nil
				}
			}
			writtenFPs[emitted.Fingerprint] = struct{}{}
			outFindings = append(outFindings, emitted)
		}
		res.Findings = outFindings
	}

	recordResolvedPatch := func(f models.Finding, allowPrevFallback bool) {
		if f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService {
			return
		}
		var patch map[string]any
		if _, rawEco := ecoResolver.resolveLegacy(f, allowPrevFallback); rawEco != "" &&
			strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem")) == "" {
			patch = map[string]any{"osv_ecosystem": rawEco}
		}
		if f.RuleID == RuleCVEPackage && !evidenceBool(f.Evidence, "version_disambiguated") {
			pName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
			pEco := ecoResolver.canonicalEcoFor(f, allowPrevFallback)
			if pName != "" && pEco != "" && (installedIdx.findingVersionCountFor(f, &ecoResolver, allowPrevFallback) > 1 || ecoResolver.findingHistoricalVersionCount(f, allowPrevFallback) > 1) {
				if patch == nil {
					patch = make(map[string]any, 1)
				}
				patch["version_disambiguated"] = true
			}
		}
		if len(patch) > 0 {
			if res.ResolvedEvidencePatches == nil {
				res.ResolvedEvidencePatches = make(map[string]map[string]any)
			}
			res.ResolvedEvidencePatches[f.Fingerprint] = patch
		}
	}
	for _, fingerprint := range prevKeys {
		if !carryUnmatched[fingerprint] {
			if _, matched := matchedPrev[fingerprint]; !matched {
				if prev, ok := previous[fingerprint]; ok {
					recordResolvedPatch(prev, true)
				}
			}
			continue
		}
		carried := cloneCarriedFindingWithEco(previous[fingerprint], installedIdx, &ecoResolver)
		if carried.RuleID == RuleCVEPackage {
			if (len(res.comparatorIncompletePackages) > 0 && cveFindingMatchesComparatorIncomplete(carried, res.comparatorIncompletePackages, compIncompleteCanon, &installedIdx, opts.Host, facts, &ecoResolver)) ||
				(opts.OSVFailed && cveFindingHasIncompleteOSVLookup(carried, opts, res.IncompleteOSVPackages, installedIdx, &ecoResolver, facts)) ||
				(bundleCtx.bundle != nil && carriedFixProofObsoleteForBundle(carried, opts.Host, facts, &ecoResolver, bundleCtx.bundle)) {
				invalidateFindingIncompleteFixProof(&carried)
			}
		}
		res.Findings = append(res.Findings, carried)
		changed = true
	}
	if opts.OSVFailed {
		for i := range res.Findings {
			if res.Findings[i].RuleID != RuleCVEPackage {
				continue
			}
			if cveFindingHasIncompleteOSVLookup(res.Findings[i], opts, res.IncompleteOSVPackages, installedIdx, &ecoResolver, facts) {
				invalidateFindingIncompleteFixProof(&res.Findings[i])
				changed = true
			}
		}
	}
	for _, hist := range opts.SuppressedHistory {
		recordResolvedPatch(hist, false)
	}

	if reconcileKernelRebootFinding(res.Findings, facts, kernelAssessment, opts, installedIdx, &ecoResolver, bundleCtx) {
		changed = true
	}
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

func applyNeutralKernelRebootWording(f *models.Finding, runningKernel string, assessment kernelposture.Assessment) {
	if f == nil {
		return
	}
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	} else {
		ev := make(map[string]any, len(f.Evidence)+1)
		for k, v := range f.Evidence {
			ev[k] = v
		}
		f.Evidence = ev
	}
	f.Evidence["installed_kernel_verified_patched"] = false
	f.Title = "Running kernel is older than installed kernel"
	f.Description = "The running kernel is older than the installed kernel package; the installed kernel is not verified to resolve all active kernel advisories."
	if assessment.RunningPackage != nil && assessment.InstalledLatest != nil {
		f.Description = fmt.Sprintf("Running kernel %s (%s) is older than installed kernel package %s %s; the installed kernel is not verified to resolve all active kernel advisories.", runningKernel, assessment.RunningPackage.Version, assessment.InstalledLatest.Name, assessment.InstalledLatest.Version)
	}
	f.Remediation = "Verify that the installed kernel resolves active advisories, or install a patched kernel package before rebooting."
	f.RemediationCmd = ""
}

func extractPackageFixRequirements(ev map[string]any) ([]models.PackageFixRequirement, bool, bool) {
	if ev == nil {
		return nil, false, false
	}
	raw, exists := ev["advisory_fixes"]
	if !exists {
		return nil, false, false
	}
	if raw == nil {
		return nil, true, false
	}
	switch typed := raw.(type) {
	case []models.PackageFixRequirement:
		if len(typed) == 0 {
			return nil, true, false
		}
		out := make([]models.PackageFixRequirement, len(typed))
		copy(out, typed)
		return out, true, true
	case []map[string]any:
		if len(typed) == 0 {
			return nil, true, false
		}
		out := make([]models.PackageFixRequirement, 0, len(typed))
		for _, m := range typed {
			req, ok := strictPackageFixRequirementFromMap(m)
			if !ok {
				return nil, true, false
			}
			out = append(out, req)
		}
		return out, true, true
	case []any:
		if len(typed) == 0 {
			return nil, true, false
		}
		out := make([]models.PackageFixRequirement, 0, len(typed))
		for _, item := range typed {
			m, ok := item.(map[string]any)
			if !ok || m == nil {
				return nil, true, false
			}
			req, ok := strictPackageFixRequirementFromMap(m)
			if !ok {
				return nil, true, false
			}
			out = append(out, req)
		}
		return out, true, true
	}
	return nil, true, false
}

func strictPackageFixRequirementFromMap(m map[string]any) (models.PackageFixRequirement, bool) {
	if m == nil {
		return models.PackageFixRequirement{}, false
	}
	readStr := func(keys ...string) (string, bool) {
		val := ""
		seen := false
		for _, k := range keys {
			raw, exists := m[k]
			if !exists {
				continue
			}
			s, ok := raw.(string)
			if !ok {
				return "", false
			}
			trimmed := strings.TrimSpace(s)
			if !seen {
				val = trimmed
				seen = true
			} else if trimmed != val {
				return "", false
			}
		}
		return val, true
	}
	var caseSens bool
	if rawCS, exists := m["case_sensitive"]; exists {
		b, ok := rawCS.(bool)
		if !ok {
			return models.PackageFixRequirement{}, false
		}
		caseSens = b
	}
	advID, ok := readStr("advisory_id", "cve_id", "id", "advisory")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	eco, ok := readStr("ecosystem")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	comp, ok := readStr("comparator", "fix_comparator")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	pkgName, ok := readStr("package_name", "package", "name")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	mgr, ok := readStr("manager")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	arch, ok := readStr("arch")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	imgID, ok := readStr("image_id", "container_image")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	appRange, ok := readStr("applicable_range", "range")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	reqFix, ok := readStr("required_fixed_version", "fixed_version", "fix_version")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	srcID, ok := readStr("advisory_source_identity", "source_identity", "source")
	if !ok {
		return models.PackageFixRequirement{}, false
	}
	return models.PackageFixRequirement{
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

func activeSuppressionFPSet(hostID string, suppressions []models.Suppression, now time.Time) map[string]struct{} {
	if len(suppressions) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := make(map[string]struct{}, len(suppressions))
	for _, s := range suppressions {
		if s.HostID != "" && s.HostID != hostID {
			continue
		}
		if s.ExpiresAt != nil && !s.ExpiresAt.After(now) {
			continue
		}
		if fp := strings.TrimSpace(s.Fingerprint); fp != "" {
			out[fp] = struct{}{}
		}
	}
	return out
}

func prevFindingIsSuppressed(prev models.Finding, activeSupFPs map[string]struct{}) bool {
	if prev.Status == models.FindingStatusSuppressed || prev.Suppression != nil {
		return true
	}
	if len(activeSupFPs) > 0 {
		_, ok := activeSupFPs[prev.Fingerprint]
		return ok
	}
	return false
}

func findingEvidenceArches(ev map[string]any) []string {
	if ev == nil {
		return nil
	}
	if raw, exists := ev["arches"]; exists && raw != nil {
		seen := make(map[string]struct{}, 2)
		var out []string
		add := func(s string) {
			a := strings.ToLower(strings.TrimSpace(s))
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
		if len(out) > 0 {
			sort.Strings(out)
			return out
		}
	}
	if a := strings.ToLower(strings.TrimSpace(graphEvidenceString(ev, "arch"))); a != "" {
		return []string{a}
	}
	return nil
}

func archSetsConflict(a, b map[string]struct{}) bool {
	return len(a) > 0 && len(b) > 0 && !maps.Equal(a, b)
}

func findingArchSetResolved(f models.Finding, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver, isCurrent, allowPrevFallback bool) map[string]struct{} {
	if arches := findingEvidenceArches(f.Evidence); len(arches) > 0 {
		set := make(map[string]struct{}, len(arches))
		for _, a := range arches {
			set[purl.CanonicalArch(a)] = struct{}{}
		}
		return set
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		pkgName = strings.TrimSpace(f.Service)
	}
	if pkgName == "" {
		return nil
	}
	ver := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if isCurrent {
		eco := ""
		if ecoResolver != nil {
			eco = ecoResolver.canonicalEcoCurrent(f)
		}
		canonVer := canonicalVersionForCarry(ver, eco)
		if set := installedIdx.archesByNameVerEco[carryNameVerEcoKey{pkgName, canonVer, eco}]; len(set) > 0 {
			return set
		}
		if ver == "" {
			if set := installedIdx.archesByNameEco[carryNameEcoKey{pkgName, eco}]; len(set) > 0 {
				return set
			}
		}
		return nil
	}
	if ecoResolver != nil {
		return ecoResolver.historicalArchesFor(f, allowPrevFallback)
	}
	return nil
}

func findingArchConflictResolved(emitted, prev models.Finding, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver) bool {
	eSet := findingArchSetResolved(emitted, installedIdx, ecoResolver, true, false)
	pSet := findingArchSetResolved(prev, installedIdx, ecoResolver, false, true)
	return archSetsConflict(eSet, pSet)
}

func findingHasUnseenAdvisoryID(emitted, carried models.Finding) bool {
	seen := make(map[string]struct{}, len(carried.CVEIDs)+4)
	for _, id := range findingPriorAdvisoryIDs(carried) {
		seen[strings.ToUpper(strings.TrimSpace(id))] = struct{}{}
	}
	for _, id := range findingPriorAdvisoryIDs(emitted) {
		if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
			if _, ok := seen[upper]; !ok {
				return true
			}
		}
	}
	return false
}

type protectedMergeAuthority struct {
	packagesAuth   bool
	portsAuth      bool
	firewallAuth   bool
	processesAuth  bool
	loadedLibsAuth bool
	incomplete     bool
}

func invalidateFindingIncompleteFixProof(f *models.Finding) {
	if f == nil {
		return
	}
	ev := make(map[string]any, len(f.Evidence)+1)
	for k, v := range f.Evidence {
		ev[k] = v
	}
	ev["fix_status"] = "unknown"
	delete(ev, "advisory_fixes")
	delete(ev, "fixed_version")
	delete(ev, "fix_available")
	f.Evidence = ev
	if f.RuleID == RuleCVEPackage {
		pkgName := strings.TrimSpace(graphEvidenceString(ev, "package"))
		if pkgName == "" {
			pkgName = strings.TrimSpace(f.Service)
		}
		pkgVer := strings.TrimSpace(graphEvidenceString(ev, "version"))
		subject := pkgName
		if pkgVer != "" {
			subject = pkgName + " " + pkgVer
		}
		if f.RemediationCmd == "sudo reboot" || evidenceBool(ev, "kernel_package") {
			f.Remediation = fmt.Sprintf("Advisory fix information for %s could not be conclusively verified; verify distribution kernel advisories and reboot once patched.", subject)
		} else {
			f.Remediation = fmt.Sprintf("Advisory fix information for %s could not be conclusively verified; verify distribution advisories or restrict exposure.", subject)
		}
		f.RemediationCmd = ""
	}
}

func portsCompleteFamiliesForCarry(facts models.SnapshotFacts) bool {
	if rep, ok := facts.RawCollectorReport("ports"); ok {
		if rep.PortsCompleteFamilies != nil {
			return *rep.PortsCompleteFamilies
		}
		if facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion ||
			rep.SchemaVersion >= models.CurrentEvidenceSchemaVersion ||
			rep.Observation != nil {
			return false
		}
	}
	return true
}

func carriedFixProofObsoleteForBundle(f models.Finding, host models.Host, facts models.SnapshotFacts, ecoResolver *carryEcoResolver, bundle *OfflineBundle) bool {
	if bundle == nil || f.Evidence == nil {
		return false
	}
	priorIDs := findingPriorAdvisoryIDs(f)
	if len(priorIDs) == 0 {
		return false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		pkgName = strings.TrimSpace(f.Service)
	}
	if pkgName == "" {
		return false
	}
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	pkgArch := strings.TrimSpace(graphEvidenceString(f.Evidence, "arch"))
	mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	eco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
	if eco == "" {
		eco = strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	}
	if eco == "" && ecoResolver != nil {
		eco = ecoResolver.canonicalEco(f)
	}
	checkPkg := models.PackageInfo{Name: pkgName, Version: pkgVer, Arch: pkgArch, Ecosystem: eco, Manager: mgr}
	hostDistro := osvHostDistro(host, facts)
	hostVer := osvHostDistroVersion(host, facts)
	if (hostDistro != "" || hostVer != "") && !strings.EqualFold(eco, models.EcosystemThirdParty) {
		if norm := normalizedPackageEcosystemForHost(checkPkg, hostDistro, hostVer); norm != "" {
			checkPkg.Ecosystem = norm
		}
	}
	var targetCands []models.PackageInfo
	targetCands = append(targetCands, checkPkg)
	if src := strings.TrimSpace(graphEvidenceString(f.Evidence, "source_package")); src != "" && !strings.EqualFold(src, pkgName) && !isLinuxMetaSource(src) {
		srcPkg := checkPkg
		srcPkg.Name = src
		targetCands = append(targetCands, srcPkg)
	}
	if evidenceBool(f.Evidence, "kernel_package") || kernelposture.IsKernelImagePackageName(pkgName) {
		checkCanonEco := strings.ToLower(strings.TrimSpace(osvEcosystem(checkPkg)))
		for _, p := range facts.Packages {
			if !kernelposture.IsKernelImagePackage(p) {
				continue
			}
			np := p
			if (hostDistro != "" || hostVer != "") && !models.IsThirdPartyDebPackage(np) {
				if norm := normalizedPackageEcosystemForHost(np, hostDistro, hostVer); norm != "" {
					np.Ecosystem = norm
				}
			}
			if strings.ToLower(strings.TrimSpace(osvEcosystem(np))) != checkCanonEco {
				continue
			}
			pCheck := checkPkg
			if pCheck.Arch == "" {
				pCheck.Arch = np.Arch
			}
			if !kernelposture.SameKernelTrack(pCheck, np) {
				continue
			}
			targetCands = append(targetCands, np)
			if src := strings.TrimSpace(np.Source); src != "" && !strings.EqualFold(src, np.Name) && !isLinuxMetaSource(src) {
				sp := np
				sp.Name = src
				targetCands = append(targetCands, sp)
			}
		}
	}
	fixes, fixesPresent, fixesValid := extractPackageFixRequirements(f.Evidence)
	if fixesPresent && !fixesValid {
		return true
	}
	scalarFix := strings.TrimSpace(graphEvidenceString(f.Evidence, "fixed_version"))
	for _, id := range priorIDs {
		var recVers []string
		if fixesPresent {
			for _, fx := range fixes {
				if strings.EqualFold(strings.TrimSpace(fx.AdvisoryID), id) {
					if v := strings.TrimSpace(fx.RequiredFixedVersion); v != "" {
						recVers = append(recVers, v)
					}
				}
			}
		} else if scalarFix != "" {
			recVers = []string{scalarFix}
		}
		if len(recVers) == 0 {
			continue
		}
		for _, tp := range targetCands {
			if !bundle.AdvisoryAppliesToPackage(id, tp) {
				continue
			}
			for _, v := range recVers {
				if !bundle.AdvisorySatisfiedByReplacements(id, tp, []models.PackageInfo{{Version: v}}) {
					return true
				}
			}
		}
	}
	return false
}

func cveFindingMatchesComparatorIncomplete(f models.Finding, compKeys map[string]struct{}, compCanon map[osvPackageKey]struct{}, installedIdx *carryInstalledIndex, host models.Host, facts models.SnapshotFacts, ecoResolver *carryEcoResolver) bool {
	if len(compKeys) == 0 || (f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService) {
		return false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if pkgName == "" {
		return false
	}
	hostDistro := osvHostDistro(host, facts)
	hostVer := osvHostDistroVersion(host, facts)
	if hostVer == "" && ecoResolver != nil {
		hostVer = ecoResolver.hostVer
	}
	eco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
	if eco == "" {
		eco = strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	}
	mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	checkPkg := func(p models.PackageInfo) bool {
		if _, ok := compKeys[OSVPackageCacheKey(p)]; ok {
			return true
		}
		if _, ok := compCanon[osvCanonUnmatchedKey(osvEcosystem(p), p.Name, p.Version)]; ok {
			return true
		}
		return false
	}
	checkWithNorm := func(p models.PackageInfo) bool {
		if checkPkg(p) {
			return true
		}
		if (hostDistro != "" || hostVer != "") && !models.IsThirdPartyDebPackage(p) {
			if norm := normalizedPackageEcosystemForHost(p, hostDistro, hostVer); norm != "" {
				np := p
				np.Ecosystem = norm
				if checkPkg(np) {
					return true
				}
			}
		}
		return false
	}
	pkg := models.PackageInfo{Name: pkgName, Version: pkgVer, Ecosystem: eco, Manager: mgr}
	if pkgVer != "" {
		if checkWithNorm(pkg) {
			return true
		}
		if src := strings.TrimSpace(graphEvidenceString(f.Evidence, "source_package")); src != "" && !strings.EqualFold(src, pkgName) && !isLinuxMetaSource(src) {
			sp := pkg
			sp.Name = src
			if checkWithNorm(sp) {
				return true
			}
		}
	}
	// When the historical version is absent (or empty), also match comparator-incomplete replacement versions for the same package or kernel track.
	if installedIdx == nil || pkgVer == "" || !installedIdx.hasFindingVersion(f, ecoResolver) {
		fCanonEco := ""
		if ecoResolver != nil {
			fCanonEco = ecoResolver.canonicalEco(f)
		}
		if fCanonEco == "" {
			fCanonEco = canonicalEvidenceEcoForHostDistro(eco, hostDistro, hostVer)
		}
		isKern := evidenceBool(f.Evidence, "kernel_package") || kernelposture.IsKernelImagePackageName(pkgName)
		pkgArch := strings.TrimSpace(graphEvidenceString(f.Evidence, "arch"))
		pkgCheck := models.PackageInfo{Name: pkgName, Version: pkgVer, Arch: pkgArch, Ecosystem: eco, Manager: mgr}
		for _, p := range facts.Packages {
			np := p
			if (hostDistro != "" || hostVer != "") && !models.IsThirdPartyDebPackage(np) {
				if norm := normalizedPackageEcosystemForHost(np, hostDistro, hostVer); norm != "" {
					np.Ecosystem = norm
				}
			}
			sameName := strings.TrimSpace(p.Name) == pkgName
			sameKernTrack := false
			if !sameName && isKern && kernelposture.IsKernelImagePackage(p) {
				pc := pkgCheck
				if pc.Arch == "" {
					pc.Arch = p.Arch
				}
				sameKernTrack = kernelposture.SameKernelTrack(pc, np)
			}
			if !sameName && !sameKernTrack {
				continue
			}
			pCanonEco := canonicalEvidenceEcoForHostDistro(osvEcosystem(np), hostDistro, hostVer)
			if fCanonEco != "" && pCanonEco != "" && pCanonEco != fCanonEco {
				continue
			}
			if checkWithNorm(p) || checkWithNorm(np) {
				return true
			}
			if src := strings.TrimSpace(np.Source); src != "" && !strings.EqualFold(src, np.Name) && !isLinuxMetaSource(src) {
				sp := np
				sp.Name = src
				if checkWithNorm(sp) {
					return true
				}
			}
		}
	}
	return false
}

func mergeProtectedCVEFinding(carried, emitted models.Finding, auth protectedMergeAuthority) models.Finding {
	extractVulns := func(ev map[string]any) []string {
		if ev == nil {
			return nil
		}
		switch raw := ev["vulnerabilities"].(type) {
		case []string:
			return append([]string(nil), raw...)
		case []any:
			out := make([]string, 0, len(raw))
			for _, item := range raw {
				if s, ok := item.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
		return nil
	}
	carriedVulns := extractVulns(carried.Evidence)
	emittedVulns := extractVulns(emitted.Evidence)
	seenVuln := make(map[string]struct{}, len(carriedVulns)+len(emittedVulns))
	mergedVulns := make([]string, 0, len(carriedVulns)+len(emittedVulns))
	for _, id := range carriedVulns {
		if u := strings.ToUpper(strings.TrimSpace(id)); u != "" {
			if _, dup := seenVuln[u]; !dup {
				seenVuln[u] = struct{}{}
				mergedVulns = append(mergedVulns, strings.TrimSpace(id))
			}
		}
	}
	addedVuln := false
	for _, id := range emittedVulns {
		if u := strings.ToUpper(strings.TrimSpace(id)); u != "" {
			if _, dup := seenVuln[u]; !dup {
				seenVuln[u] = struct{}{}
				mergedVulns = append(mergedVulns, strings.TrimSpace(id))
				addedVuln = true
			}
		}
	}
	seenCVE := make(map[string]struct{}, len(carried.CVEIDs)+len(emitted.CVEIDs))
	mergedCVEs := make([]string, 0, len(carried.CVEIDs)+len(emitted.CVEIDs))
	for _, id := range carried.CVEIDs {
		if u := strings.ToUpper(strings.TrimSpace(id)); u != "" {
			if _, dup := seenCVE[u]; !dup {
				seenCVE[u] = struct{}{}
				mergedCVEs = append(mergedCVEs, strings.TrimSpace(id))
			}
		}
	}
	addedCVE := false
	for _, id := range emitted.CVEIDs {
		if u := strings.ToUpper(strings.TrimSpace(id)); u != "" {
			if _, dup := seenCVE[u]; !dup {
				seenCVE[u] = struct{}{}
				mergedCVEs = append(mergedCVEs, strings.TrimSpace(id))
				addedCVE = true
			}
		}
	}
	higherSev := models.SeverityRank(emitted.Severity) > models.SeverityRank(carried.Severity)
	addedKEV := (emitted.KEV || evidenceBool(emitted.Evidence, "kev")) && !(carried.KEV || evidenceBool(carried.Evidence, "kev"))
	origCarriedCVEIDs := append([]string(nil), carried.CVEIDs...)
	sort.Strings(mergedVulns)
	sort.Strings(mergedCVEs)
	carried.CVEIDs = mergedCVEs
	if higherSev {
		carried.Severity = emitted.Severity
	}
	if addedKEV {
		carried.KEV = true
	}
	ev := make(map[string]any, len(carried.Evidence)+3)
	for k, v := range carried.Evidence {
		ev[k] = v
	}
	if addedKEV {
		ev["kev"] = true
	}
	if len(mergedVulns) > 0 {
		ev["vulnerabilities"] = mergedVulns
	}
	pkgName := strings.TrimSpace(graphEvidenceString(ev, "package"))
	if pkgName == "" {
		pkgName = strings.TrimSpace(carried.Service)
	}
	pkgVer := strings.TrimSpace(graphEvidenceString(ev, "version"))
	carriedWasUnfixable := false
	if fixAvail, ok := ev["fix_available"].(bool); ok && !fixAvail {
		carriedWasUnfixable = true
	}
	carriedFixes, hasCarriedFixes, carriedFixesValid := extractPackageFixRequirements(ev)
	emittedFixes, hasEmittedFixes, emittedFixesValid := extractPackageFixRequirements(emitted.Evidence)
	if (hasCarriedFixes && !carriedFixesValid) || (hasEmittedFixes && !emittedFixesValid) {
		ev["fix_status"] = "unknown"
		delete(ev, "advisory_fixes")
		delete(ev, "fixed_version")
		delete(ev, "fix_available")
	}
	carriedFixedRaw := strings.TrimSpace(graphEvidenceString(ev, "fixed_version"))
	emittedFixedRaw := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "fixed_version"))
	carriedHasFix := carriedFixedRaw != "" || len(carriedFixes) > 0
	emittedHasFix := emittedFixedRaw != "" || len(emittedFixes) > 0
	if auth.incomplete {
		ev["fix_status"] = "unknown"
		delete(ev, "advisory_fixes")
		delete(ev, "fixed_version")
		delete(ev, "fix_available")
		if carried.RuleID == RuleCVEPackage {
			subject := pkgName
			if pkgVer != "" {
				subject = pkgName + " " + pkgVer
			}
			carried.Remediation = fmt.Sprintf("Advisory fix information for %s could not be conclusively verified; verify distribution advisories or restrict exposure.", subject)
			carried.RemediationCmd = ""
		}
	}
	if evidenceBool(emitted.Evidence, "fix_non_monotonic") {
		ev["fix_non_monotonic"] = true
		delete(ev, "advisory_fixes")
	}
	if strings.EqualFold(graphEvidenceString(emitted.Evidence, "fix_status"), "unknown") {
		ev["fix_status"] = "unknown"
		delete(ev, "advisory_fixes")
		delete(ev, "fixed_version")
		delete(ev, "fix_available")
	}
	normComp := func(c string) string {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" {
			return "ecosystem"
		}
		return c
	}
	carriedCompRaw := strings.TrimSpace(graphEvidenceString(ev, "fix_comparator"))
	emittedCompRaw := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "fix_comparator"))
	if carriedHasFix && emittedHasFix {
		cComp := normComp(carriedCompRaw)
		eComp := normComp(emittedCompRaw)
		if cComp == "mixed" || eComp == "mixed" || cComp != eComp {
			ev["fix_comparator"] = "mixed"
		} else if eComp == "semver" {
			ev["fix_comparator"] = "semver"
		}
	} else if emittedCompRaw != "" && !carriedHasFix {
		ev["fix_comparator"] = emittedCompRaw
	}
	emittedUnfixable := false
	if !auth.incomplete {
		if fixAvail, ok := emitted.Evidence["fix_available"].(bool); ok && !fixAvail {
			emittedUnfixable = true
		}
	}
	synthesizeFixesFromScalar := func(srcEv map[string]any, srcCVEIDs []string, fixedVer, compRaw string) []models.PackageFixRequirement {
		if fixedVer == "" {
			return nil
		}
		eco := strings.TrimSpace(graphEvidenceString(srcEv, "osv_ecosystem"))
		if eco == "" {
			eco = strings.TrimSpace(graphEvidenceString(srcEv, "ecosystem"))
		}
		mgr := strings.TrimSpace(graphEvidenceString(srcEv, "manager"))
		src := strings.TrimSpace(graphEvidenceString(srcEv, "source_package"))
		arches := findingEvidenceArches(srcEv)
		if len(arches) == 0 {
			arches = []string{""}
		}
		comp := ""
		if compRaw != "" && !strings.EqualFold(compRaw, "mixed") {
			comp = compRaw
		}
		idSet := make(map[string]string)
		addID := func(id string) {
			id = strings.TrimSpace(id)
			if id == "" {
				return
			}
			upper := strings.ToUpper(id)
			if strings.HasPrefix(upper, "CVE-") {
				id = upper
			}
			if _, ok := idSet[upper]; !ok {
				idSet[upper] = id
			}
		}
		for _, id := range srcCVEIDs {
			addID(id)
		}
		for _, id := range extractVulns(srcEv) {
			addID(id)
		}
		if len(idSet) == 0 {
			return nil
		}
		out := make([]models.PackageFixRequirement, 0, len(idSet)*len(arches))
		for _, id := range idSet {
			for _, arch := range arches {
				out = append(out, models.PackageFixRequirement{
					AdvisoryID:             id,
					Ecosystem:              eco,
					Comparator:             comp,
					PackageName:            pkgName,
					CaseSensitive:          IsRPMEcosystem(eco) || IsRPMEcosystem(mgr),
					Manager:                mgr,
					Arch:                   arch,
					RequiredFixedVersion:   fixedVer,
					AdvisorySourceIdentity: src,
				})
			}
		}
		return out
	}
	if !auth.incomplete && !evidenceBool(ev, "fix_non_monotonic") && !strings.EqualFold(graphEvidenceString(ev, "fix_status"), "unknown") {
		effCarriedFixes := carriedFixes
		if len(effCarriedFixes) == 0 && !carriedWasUnfixable && carriedFixedRaw != "" {
			effCarriedFixes = synthesizeFixesFromScalar(carried.Evidence, origCarriedCVEIDs, carriedFixedRaw, carriedCompRaw)
		}
		effEmittedFixes := emittedFixes
		if len(effEmittedFixes) == 0 && !emittedUnfixable && emittedFixedRaw != "" {
			effEmittedFixes = synthesizeFixesFromScalar(emitted.Evidence, emitted.CVEIDs, emittedFixedRaw, emittedCompRaw)
		}
		byKey := make(map[string]models.PackageFixRequirement, len(effCarriedFixes)+len(effEmittedFixes))
		irreconcilable := false
		mergeReq := func(req models.PackageFixRequirement) {
			idKey := strings.ToUpper(strings.TrimSpace(req.AdvisoryID))
			if idKey == "" {
				return
			}
			key := idKey + "\x00" + purl.CanonicalArch(req.Arch)
			if cur, ok := byKey[key]; ok {
				if cur.Comparator != req.Comparator {
					irreconcilable = true
					return
				}
				cmpEco := req.Ecosystem
				if req.Comparator != "" {
					cmpEco = req.Comparator
				}
				if cmpEco == "" {
					cmpEco = cur.Ecosystem
				}
				cmp, err := pkgversion.CompareEcosystem(cmpEco, cur.RequiredFixedVersion, req.RequiredFixedVersion)
				if err != nil {
					irreconcilable = true
					return
				}
				if cmp < 0 || (cmp == 0 && req.RequiredFixedVersion < cur.RequiredFixedVersion) {
					req.CaseSensitive = req.CaseSensitive || cur.CaseSensitive
					byKey[key] = req
				} else {
					cur.CaseSensitive = cur.CaseSensitive || req.CaseSensitive
					byKey[key] = cur
				}
			} else {
				byKey[key] = req
			}
		}
		for _, cf := range effCarriedFixes {
			mergeReq(cf)
			if irreconcilable {
				break
			}
		}
		if !irreconcilable {
			for _, ef := range effEmittedFixes {
				mergeReq(ef)
				if irreconcilable {
					break
				}
			}
		}
		if irreconcilable {
			delete(ev, "advisory_fixes")
			delete(ev, "fixed_version")
			delete(ev, "fix_available")
			ev["fix_status"] = "unknown"
		} else {
			mergedFixes := make([]models.PackageFixRequirement, 0, len(byKey))
			coveredIDs := make(map[string]struct{}, len(byKey))
			isMixedComp := strings.EqualFold(graphEvidenceString(ev, "fix_comparator"), "mixed")
			for _, req := range byKey {
				if isMixedComp && strings.TrimSpace(req.Comparator) == "" && strings.TrimSpace(req.Ecosystem) != "" {
					req.Comparator = req.Ecosystem
				}
				mergedFixes = append(mergedFixes, req)
				if idKey := strings.ToUpper(strings.TrimSpace(req.AdvisoryID)); idKey != "" {
					coveredIDs[idKey] = struct{}{}
				}
			}
			sort.Slice(mergedFixes, func(i, j int) bool {
				if mergedFixes[i].AdvisoryID != mergedFixes[j].AdvisoryID {
					return mergedFixes[i].AdvisoryID < mergedFixes[j].AdvisoryID
				}
				return mergedFixes[i].Arch < mergedFixes[j].Arch
			})
			retainedIDs := make(map[string]struct{}, len(mergedVulns)+len(carried.CVEIDs))
			for _, id := range mergedVulns {
				if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
					retainedIDs[upper] = struct{}{}
				}
			}
			for _, id := range carried.CVEIDs {
				if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
					retainedIDs[upper] = struct{}{}
				}
			}
			allCovered := !carriedWasUnfixable && !emittedUnfixable
			if len(retainedIDs) > 0 && len(mergedFixes) > 0 {
				allCovered = true
				for id := range retainedIDs {
					if _, ok := coveredIDs[id]; !ok {
						allCovered = false
						break
					}
				}
			}
			if len(mergedFixes) > 0 && (!evidenceBool(ev, "kernel_package") || allCovered) {
				ev["advisory_fixes"] = mergedFixes
			} else {
				delete(ev, "advisory_fixes")
			}
			if !allCovered {
				ev["fix_available"] = false
				delete(ev, "fixed_version")
				if carried.RuleID == RuleCVEPackage {
					if len(mergedFixes) > 0 {
						carried.Remediation = fmt.Sprintf("Update %s to address advisories with available fixes; other advisories on %s %s do not have a distribution patch yet.", pkgName, pkgName, pkgVer)
						if emitted.RemediationCmd != "" && emitted.RemediationCmd != "sudo reboot" {
							carried.RemediationCmd = emitted.RemediationCmd
						} else if carried.RemediationCmd == "sudo reboot" {
							carried.RemediationCmd = ""
						}
					} else {
						carried.Remediation = fmt.Sprintf("No distribution patch is available yet for %s %s; monitor upstream advisories or restrict exposure.", pkgName, pkgVer)
						carried.RemediationCmd = ""
					}
				}
			} else if emittedFixedRaw != "" {
				if carriedFixedRaw == "" {
					ev["fixed_version"] = emittedFixedRaw
					ev["fix_available"] = true
					if carried.RuleID == RuleCVEPackage && carriedWasUnfixable {
						if emitted.RemediationCmd == "sudo reboot" {
							carried.Remediation = fmt.Sprintf("Update %s to a patched version and reboot the host.", pkgName)
							carried.RemediationCmd = ""
						} else if strings.TrimSpace(emitted.Remediation) != "" {
							carried.Remediation = emitted.Remediation
							carried.RemediationCmd = emitted.RemediationCmd
						}
					}
				} else if carriedFixedRaw != emittedFixedRaw {
					if strings.EqualFold(graphEvidenceString(ev, "fix_comparator"), "mixed") {
						if _, hasFixes := ev["advisory_fixes"]; !hasFixes {
							delete(ev, "fixed_version")
						}
					} else {
						cmpEco := strings.TrimSpace(graphEvidenceString(ev, "fix_comparator"))
						if cmpEco == "" {
							cmpEco = strings.TrimSpace(graphEvidenceString(ev, "osv_ecosystem"))
						}
						if cmpEco == "" {
							cmpEco = strings.TrimSpace(graphEvidenceString(ev, "ecosystem"))
						}
						if cmp, err := pkgversion.CompareEcosystem(cmpEco, carriedFixedRaw, emittedFixedRaw); err == nil {
							if cmp < 0 {
								ev["fixed_version"] = emittedFixedRaw
							}
						} else {
							delete(ev, "fixed_version")
							delete(ev, "advisory_fixes")
							ev["fix_status"] = "unknown"
						}
					}
				}
			}
		}
	} else {
		delete(ev, "advisory_fixes")
	}
	if carried.RemediationCmd == "sudo reboot" &&
		(emitted.RemediationCmd != "sudo reboot" || emittedUnfixable || evidenceBool(ev, "fix_non_monotonic") || strings.EqualFold(graphEvidenceString(ev, "fix_status"), "unknown")) {
		carried.Remediation = fmt.Sprintf("Update %s to a patched version and reboot the host.", pkgName)
		carried.RemediationCmd = ""
	}
	if carried.RuleID == RuleToxicPublicService {
		ev["cve_ids"] = append([]string(nil), carried.CVEIDs...)
		needLibs := graphEvidenceString(ev, "exposure_linkage") == ExposureLinkageLoadedLibrary ||
			graphEvidenceString(emitted.Evidence, "exposure_linkage") == ExposureLinkageLoadedLibrary
		expAuth := auth.portsAuth && auth.firewallAuth && auth.processesAuth && (!needLibs || auth.loadedLibsAuth)
		if expAuth {
			if emitted.Port > 0 {
				carried.Port = emitted.Port
			}
			if strings.TrimSpace(emitted.Title) != "" {
				carried.Title = emitted.Title
			}
			if emitted.Evidence != nil {
				if auth.packagesAuth {
					if prevObs := graphEvidenceString(ev, "evidence_observed_at"); prevObs != "" && prevObs != graphEvidenceString(emitted.Evidence, "evidence_observed_at") {
						if _, set := ev["prior_evidence_observed_at"]; !set {
							ev["prior_evidence_observed_at"] = prevObs
						}
					}
					if prevSnap := graphEvidenceString(ev, "evidence_snapshot_id"); prevSnap != "" && prevSnap != graphEvidenceString(emitted.Evidence, "evidence_snapshot_id") {
						if _, set := ev["prior_evidence_snapshot_id"]; !set {
							ev["prior_evidence_snapshot_id"] = prevSnap
						}
					}
					for _, k := range []string{"evidence_observed_at", "evidence_snapshot_id"} {
						if val, ok := emitted.Evidence[k]; ok {
							ev[k] = val
						}
					}
				}
				for _, k := range []string{
					"port", "protocol", "bind_address", "process", "exposure_linkage",
					"exposure_scope", "exposure_public", "firewall_status",
				} {
					if val, ok := emitted.Evidence[k]; ok {
						ev[k] = val
					}
				}
				for _, optKey := range []string{"pid", "listener", "linked_arch", "exposure_note", "upstream_firewall_unverified"} {
					if val, ok := emitted.Evidence[optKey]; ok {
						ev[optKey] = val
					} else {
						delete(ev, optKey)
					}
				}
			}
		}
		scope := graphEvidenceString(ev, "exposure_scope")
		linkage := graphEvidenceString(ev, "exposure_linkage")
		proto := graphEvidenceString(ev, "protocol")
		if proto == "" {
			proto = "tcp"
		}
		svc := strings.TrimSpace(carried.Service)
		if svc == "" {
			svc = pkgName
		}
		cveText := cappedJoin(carried.CVEIDs, 3)
		if linkage == ExposureLinkageLoadedLibrary {
			listener := graphEvidenceString(ev, "listener")
			if scope == ExposureScopePublicHostIP {
				carried.Description = fmt.Sprintf("Internet-facing service %s on port %d loads vulnerable package %s, which has a known high or critical vulnerability (%s).", listener, carried.Port, svc, cveText)
			} else {
				carried.Description = fmt.Sprintf("Service %s on %s/%d (exposure scope %s) loads vulnerable package %s, which has a known high or critical vulnerability (%s).", listener, proto, carried.Port, scope, svc, cveText)
			}
		} else if scope == ExposureScopePublicHostIP {
			carried.Description = fmt.Sprintf("%s is reachable from the internet through port %d and has a known high or critical vulnerability (%s).", svc, carried.Port, cveText)
		} else {
			carried.Description = fmt.Sprintf("%s is exposed on %s/%d (exposure scope %s) and has a known high or critical vulnerability (%s).", svc, proto, carried.Port, scope, cveText)
		}
	} else if carried.RuleID == RuleCVEPackage {
		needLibs := graphEvidenceString(ev, "exposure_linkage") == ExposureLinkageLoadedLibrary ||
			graphEvidenceString(emitted.Evidence, "exposure_linkage") == ExposureLinkageLoadedLibrary
		runtimeAuth := auth.processesAuth && auth.portsAuth && (!needLibs || auth.loadedLibsAuth)
		expAuth := auth.portsAuth && auth.firewallAuth && auth.processesAuth && (!needLibs || auth.loadedLibsAuth)
		reachAuth := auth.packagesAuth && auth.portsAuth && auth.firewallAuth && auth.processesAuth && auth.loadedLibsAuth
		if reachAuth {
			if emitted.Reachability != nil {
				r := *emitted.Reachability
				r.Reasons = append([]string(nil), r.Reasons...)
				r.EvidenceHashes = append([]string(nil), r.EvidenceHashes...)
				carried.Reachability = &r
			} else {
				carried.Reachability = nil
			}
		}
		if emitted.Evidence != nil {
			if auth.packagesAuth && runtimeAuth && expAuth {
				if prevObs := graphEvidenceString(ev, "evidence_observed_at"); prevObs != "" && prevObs != graphEvidenceString(emitted.Evidence, "evidence_observed_at") {
					if _, set := ev["prior_evidence_observed_at"]; !set {
						ev["prior_evidence_observed_at"] = prevObs
					}
				}
				if prevSnap := graphEvidenceString(ev, "evidence_snapshot_id"); prevSnap != "" && prevSnap != graphEvidenceString(emitted.Evidence, "evidence_snapshot_id") {
					if _, set := ev["prior_evidence_snapshot_id"]; !set {
						ev["prior_evidence_snapshot_id"] = prevSnap
					}
				}
				for _, k := range []string{"evidence_observed_at", "evidence_snapshot_id"} {
					if val, ok := emitted.Evidence[k]; ok {
						ev[k] = val
					}
				}
			}
			if runtimeAuth {
				if val, ok := emitted.Evidence["running"]; ok {
					ev["running"] = val
				}
			}
			if expAuth {
				if val, ok := emitted.Evidence["exposed"]; ok {
					ev["exposed"] = val
				}
				for _, optKey := range []string{
					"pid", "process", "port", "protocol", "bind_address", "listener", "linked_arch",
					"exposure_linkage", "exposure_scope", "exposure_note",
					"upstream_firewall_unverified", "exposure_public", "firewall_status",
				} {
					if val, ok := emitted.Evidence[optKey]; ok {
						ev[optKey] = val
					} else {
						delete(ev, optKey)
					}
				}
			}
		}
		if (addedVuln || addedCVE) && pkgName != "" && len(mergedVulns) > 0 {
			carried.Description = fmt.Sprintf("%s %s has %d known vulnerability(ies), including %s.", pkgName, pkgVer, len(mergedVulns), cappedJoin(carried.CVEIDs, 3))
		}
	}
	carried.Evidence = ev
	if auth.incomplete || strings.EqualFold(graphEvidenceString(ev, "fix_status"), "unknown") {
		invalidateFindingIncompleteFixProof(&carried)
	}
	return carried
}

func reconcileKernelRebootFinding(findings []models.Finding, facts models.SnapshotFacts, assessment kernelposture.Assessment, opts CarryForwardOptions, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver, bundleCtx carryBundleContext) bool {
	changed := false
	bundleLatestUncovered := false
	if bundleCtx.bundleOnly && assessment.InstalledLatest != nil {
		if bundleCtx.bundle == nil {
			bundleLatestUncovered = true
		} else {
			latestNorm := normalizedKernelPackage(*assessment.InstalledLatest, opts.Host, facts)
			if !bundleCtx.bundle.CoversPackageEcosystem(latestNorm) {
				bundleLatestUncovered = true
			} else if src := strings.TrimSpace(latestNorm.Source); src != "" && !strings.EqualFold(src, latestNorm.Name) && !isLinuxMetaSource(src) {
				sp := latestNorm
				sp.Name = src
				if !bundleCtx.bundle.CoversPackageEcosystem(sp) {
					bundleLatestUncovered = true
				}
			}
		}
	}
	installedPkgNames := make(map[string]struct{}, len(facts.Packages))
	for _, p := range facts.Packages {
		if n := strings.TrimSpace(p.Name); n != "" {
			installedPkgNames[n] = struct{}{}
		}
	}
	for i := range findings {
		f := &findings[i]
		if f.RuleID != RuleCVEPackage || !evidenceBool(f.Evidence, "kernel_package") || !evidenceBool(f.Evidence, "running") {
			continue
		}
		pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
		if pkgName == "" {
			pkgName = strings.TrimSpace(f.Service)
		}
		_, pkgStillInstalled := installedPkgNames[pkgName]
		hasRebootGuidance := f.RemediationCmd == "sudo reboot" ||
			strings.Contains(strings.ToLower(f.Remediation), "already installed") ||
			evidenceBool(f.Evidence, "kernel_reboot_required") ||
			strings.TrimSpace(graphEvidenceString(f.Evidence, "installed_kernel_version")) != ""
		matchesCurrent := kernelCVEMatchesCurrentKernel(f.Evidence, facts, assessment)
		runningChangedABI := !matchesCurrent && assessment.RunningPackage != nil &&
			pkgName != "" && !strings.EqualFold(strings.TrimSpace(assessment.RunningPackage.Name), pkgName)
		uninstalledTarget := pkgName != "" && (!pkgStillInstalled || runningChangedABI) && !matchesCurrent &&
			(strings.Contains(f.RemediationCmd, pkgName) || strings.Contains(f.Remediation, pkgName))
		if !hasRebootGuidance && !uninstalledTarget {
			continue
		}
		currentInstalled := ""
		if assessment.RebootRequired && assessment.RebootObservation.State == models.ObservationStatePresent && assessment.InstalledLatest != nil {
			currentInstalled = strings.TrimSpace(assessment.InstalledLatest.Version)
		}
		recordedInstalled := strings.TrimSpace(graphEvidenceString(f.Evidence, "installed_kernel_version"))
		stale := uninstalledTarget ||
			!matchesCurrent ||
			currentInstalled == "" ||
			recordedInstalled != currentInstalled ||
			!opts.KernelQuerySucceeded || opts.OSVFailed || opts.OSVUnavailable ||
			bundleLatestUncovered ||
			cveFindingBundleCoverageLost(*f, opts, installedIdx, ecoResolver, bundleCtx) ||
			evidenceBool(f.Evidence, "fix_non_monotonic") ||
			strings.EqualFold(graphEvidenceString(f.Evidence, "fix_status"), "unknown")
		if !stale {
			continue
		}
		if hasRebootGuidance {
			ev := make(map[string]any, len(f.Evidence))
			for k, v := range f.Evidence {
				ev[k] = v
			}
			if currentInstalled != "" {
				ev["kernel_reboot_required"] = true
				ev["installed_kernel_version"] = currentInstalled
			} else {
				delete(ev, "kernel_reboot_required")
				delete(ev, "installed_kernel_version")
			}
			f.Evidence = ev
		}
		if (!pkgStillInstalled || runningChangedABI) && !matchesCurrent {
			trackTarget := "the running kernel track"
			if assessment.RunningPackage != nil {
				if src := strings.TrimSpace(assessment.RunningPackage.Source); src != "" && !isLinuxMetaSource(src) {
					trackTarget = fmt.Sprintf("the running kernel track (%s)", src)
				} else if rn := strings.TrimSpace(assessment.RunningPackage.Name); rn != "" {
					trackTarget = fmt.Sprintf("the running kernel track (%s)", rn)
				}
			}
			f.Remediation = fmt.Sprintf("Update %s to a patched version and reboot the host.", trackTarget)
			f.RemediationCmd = ""
		} else if f.RemediationCmd == "sudo reboot" || strings.Contains(strings.ToLower(f.Remediation), "already installed") {
			f.Remediation = fmt.Sprintf("Update %s to a patched version and reboot the host.", pkgName)
			f.RemediationCmd = ""
		}
		changed = true
	}
	highKernelCVE := false
	unsatisfiedKernelCVE := false
	for _, finding := range findings {
		if finding.Category != models.CategoryCVE || !evidenceBool(finding.Evidence, "kernel_package") ||
			!evidenceBool(finding.Evidence, "running") {
			continue
		}
		if kernelCVEMatchesCurrentKernel(finding.Evidence, facts, assessment) {
			if models.SeverityRank(finding.Severity) >= models.SeverityRank(models.SeverityHigh) {
				highKernelCVE = true
			}
			if finding.RemediationCmd != "sudo reboot" || evidenceBool(finding.Evidence, "fix_non_monotonic") ||
				strings.EqualFold(graphEvidenceString(finding.Evidence, "fix_status"), "unknown") {
				unsatisfiedKernelCVE = true
			}
			continue
		}
		if assessment.InstalledLatest != nil &&
			kernelFindingSameTrackAs(finding, *assessment.InstalledLatest, opts.Host, facts, ecoResolver) &&
			!kernelFindingSatisfiedByPackage(finding, *assessment.InstalledLatest, opts.Host, facts, ecoResolver, bundleCtx) {
			unsatisfiedKernelCVE = true
		}
	}
	unverifiedReboot := unsatisfiedKernelCVE || bundleLatestUncovered || !opts.KernelQuerySucceeded || opts.OSVFailed || opts.OSVUnavailable
	if unverifiedReboot {
		for i := range findings {
			f := &findings[i]
			if f.RuleID != RuleCVEPackage || !evidenceBool(f.Evidence, "kernel_package") || !evidenceBool(f.Evidence, "running") {
				continue
			}
			if f.RemediationCmd != "sudo reboot" && !strings.Contains(strings.ToLower(f.Remediation), "already installed") {
				continue
			}
			onCurrentTrack := kernelCVEMatchesCurrentKernel(f.Evidence, facts, assessment) ||
				(assessment.InstalledLatest != nil && kernelFindingSameTrackAs(*f, *assessment.InstalledLatest, opts.Host, facts, ecoResolver))
			if !onCurrentTrack {
				continue
			}
			pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
			if pkgName == "" {
				pkgName = strings.TrimSpace(f.Service)
			}
			f.Remediation = fmt.Sprintf("Update %s to a patched version and reboot the host.", pkgName)
			f.RemediationCmd = ""
			changed = true
		}
	}
	if !highKernelCVE && !unverifiedReboot {
		return changed
	}
	runningKernel := strings.TrimSpace(facts.Host.Kernel)
	if runningKernel == "" {
		runningKernel = strings.TrimSpace(opts.Host.Kernel)
	}
	for i := range findings {
		if findings[i].RuleID != RuleKernelRebootRequired {
			continue
		}
		if highKernelCVE && models.SeverityRank(findings[i].Severity) < models.SeverityRank(models.SeverityHigh) {
			findings[i].Severity = models.SeverityHigh
			changed = true
		}
		if unverifiedReboot {
			applyNeutralKernelRebootWording(&findings[i], runningKernel, assessment)
			changed = true
		}
	}
	return changed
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

type carryBundleContext struct {
	bundle           *OfflineBundle
	bundleOnly       bool
	facts            models.SnapshotFacts
	kernelAssessment kernelposture.Assessment
}

func shouldCarryForwardFinding(
	prev models.Finding,
	facts models.SnapshotFacts,
	opts CarryForwardOptions,
	incompleteOSVPackages map[string]struct{},
	unevaluatedOSVPackages map[string]struct{},
	installedIdx carryInstalledIndex,
	ecoResolver *carryEcoResolver,
	bundleCtx carryBundleContext,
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
		reqSchema := 0
		if facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion {
			reqSchema = facts.EvidenceSchemaVersion
		}
		for _, collector := range []string{"ports", "firewall", "packages", "loaded_libraries"} {
			effOpts := opts
			if effOpts.ReferenceNow.IsZero() {
				effOpts.ReferenceNow = now
			}
			if !strictCollectorAuthorityBoth(facts, collector, effOpts, reqSchema, "") {
				return true
			}
		}
		if !portsCompleteFamiliesForCarry(facts) {
			return true
		}
		if toxicServiceExposureAuthoritativelyAbsent(prev, facts, opts) {
			return false
		}
		return cveFindingOSVIncomplete(prev, opts, incompleteOSVPackages, unevaluatedOSVPackages, installedIdx, ecoResolver, bundleCtx)
	}
	switch prev.RuleID {
	case RuleProcessMasquerade, RuleProcessFileless:
		if !processInspectionCollectorVerified(facts, opts) {
			return true
		}
		return liveProcessCarryRequired(prev, facts, opts)
	case RuleContainerLdSoPreload:
		if !containerPreloadCollectorVerified(facts, opts) {
			return true
		}
		return containerPreloadCarryRequired(prev, facts, opts)
	case RuleFIMLdSoPreloadPresent:
		if !fimCollectorVerifiedForCarry(facts, opts) {
			return true
		}
		return !fimPreloadVerifiedAbsent(facts, fimEntries(), opts)
	case RuleFIMCriticalFileChanged:
		return fimTransitionUntrusted(facts, fimEntries(), prev, opts)
	case RuleKernelRebootRequired:
		if !kernelCollectorsOK || !kernelPostureAuthoritative {
			return true
		}
		return !(kernelAssessment.RebootObservation.State == models.ObservationStateAbsent && kernelAssessment.RebootObservation.Reason == "")
	case RuleCVEPackage:
		if evidenceBool(prev.Evidence, "kernel_package") {
			return !kernelCVEClosure || cveFindingOSVIncomplete(prev, opts, incompleteOSVPackages, unevaluatedOSVPackages, installedIdx, ecoResolver, bundleCtx)
		}
	case RuleToxicPublicService:
		if toxicServiceExposureAuthoritativelyAbsent(prev, facts, opts) {
			return false
		}
	}
	if (prev.Category == models.CategoryCVE || prev.RuleID == RuleToxicPublicService) &&
		cveFindingOSVIncomplete(prev, opts, incompleteOSVPackages, unevaluatedOSVPackages, installedIdx, ecoResolver, bundleCtx) {
		return true
	}
	for _, collector := range FindingCollectors(prev) {
		if collector == "host" && evidenceBool(prev.Evidence, "host_identity_inferred") {
			continue
		}
		if collectorUnverifiedForCarry(facts, collector, opts) {
			return true
		}
	}
	return false
}

func toxicServiceExposureAuthoritativelyAbsent(prev models.Finding, facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	portsRep, hasPortsRep := facts.RawCollectorReport("ports")
	if !hasPortsRep || portsRep.PortsCompleteFamilies == nil || !*portsRep.PortsCompleteFamilies {
		return false
	}
	if _, hasFWRep := facts.RawCollectorReport("firewall"); !hasFWRep {
		return false
	}
	if collectorUnverifiedForCarry(facts, "ports", opts) {
		return false
	}
	if collectorUnverifiedForCarry(facts, "firewall", opts) || collectorUnverifiedForCarry(facts, "processes", opts) {
		return false
	}
	linkage := graphEvidenceString(prev.Evidence, "exposure_linkage")
	if linkage == ExposureLinkageLoadedLibrary && collectorUnverifiedForCarry(facts, "loaded_libraries", opts) {
		return false
	}
	if len(facts.Ports) == 0 {
		return true
	}
	fwIdx := newFirewallIndex(facts.Firewall)
	pkgName := strings.TrimSpace(graphEvidenceString(prev.Evidence, "package"))
	if pkgName == "" {
		pkgName = strings.TrimSpace(prev.Service)
	}
	listener := strings.ToLower(strings.TrimSpace(graphEvidenceString(prev.Evidence, "listener")))
	for _, sock := range facts.Ports {
		if fwIdx.status(sock) != FirewallStatusExposed {
			continue
		}
		if prev.Port > 0 && sock.Port != prev.Port {
			continue
		}
		proc := strings.TrimSpace(sock.Process)
		if proc == "" {
			return false
		}
		if pkgName != "" && packageBindsSocket(pkgName, sock, false, nil) {
			return false
		}
		if linkage == ExposureLinkageLoadedLibrary && listener != "" && strings.EqualFold(observedListenerName(sock), listener) {
			return false
		}
		if collectorUnverifiedForCarry(facts, "loaded_libraries", opts) {
			return false
		}
		for _, lib := range facts.LoadedLibraries {
			if (sock.PID > 0 && lib.PID == sock.PID) || sock.PID == 0 {
				libPkg := strings.TrimSpace(lib.PackageName)
				if pkgName == "" || libPkg == "" || strings.EqualFold(libPkg, pkgName) || packageMatches(libPkg, pkgName) {
					return false
				}
			}
		}
	}
	return true
}

func matchesUnresolvedEcoFamily(eco, mgr, recoveredEco, candEco string) bool {
	baseHead := canonicalEvidenceEcoForHost(eco, "")
	if baseHead == "" && recoveredEco != "" {
		baseHead = recoveredEco
	}
	debFamily := eco == "" && ecosystemCanBeThirdPartyDeb(mgr)
	debOrTP := ecosystemCanBeThirdPartyDeb(eco)
	if baseHead == "" && !debFamily {
		return true
	}
	if debFamily {
		return candEco == "ubuntu" || strings.HasPrefix(candEco, "ubuntu:") ||
			candEco == "debian" || strings.HasPrefix(candEco, "debian:") ||
			candEco == "dpkg" || candEco == strings.ToLower(models.EcosystemThirdParty)
	}
	if candEco == baseHead || strings.HasPrefix(candEco, baseHead+":") {
		return true
	}
	return debOrTP && candEco == strings.ToLower(models.EcosystemThirdParty)
}

func cveFindingMatchesUnevaluated(f models.Finding, unevaluatedPkgs map[string]struct{}, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver) bool {
	if len(unevaluatedPkgs) == 0 || (f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService) {
		return false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if pkgName == "" || pkgVer == "" {
		return false
	}
	hostVer := ""
	if ecoResolver != nil {
		hostVer = ecoResolver.hostVer
	}
	eco := strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	osvEco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
	recoveredEco := ""
	if ecoResolver != nil {
		recoveredEco = ecoResolver.canonicalEco(f)
	}
	authoritativeOSVEco := osvEco != "" && (eco == "" || strings.EqualFold(osvEco, models.EcosystemThirdParty) || (ecosystemNeedsHostVersion(eco) && strings.Contains(osvEco, ":")))
	hasAuthoritativeHistEco := authoritativeOSVEco || (recoveredEco != "" && !ecosystemNeedsHostVersion(recoveredEco))
	lookupEco := eco
	if authoritativeOSVEco {
		lookupEco = osvEco
	} else if hasAuthoritativeHistEco && (eco == "" || ecosystemNeedsHostVersion(eco)) {
		lookupEco = recoveredEco
	} else if lookupEco == "" && mgr == "" {
		lookupEco = osvEco
	}
	pkg := models.PackageInfo{Name: pkgName, Version: pkgVer, Ecosystem: lookupEco, Manager: mgr}
	if _, hit := unevaluatedPkgs[OSVPackageCacheKey(pkg)]; hit {
		return true
	}
	if osvEco != "" && osvEco != lookupEco {
		alt := pkg
		alt.Ecosystem = osvEco
		if _, hit := unevaluatedPkgs[OSVPackageCacheKey(alt)]; hit {
			return true
		}
	}
	if installedIdx.hasUnevaluatedForFindingVersion(f, ecoResolver) {
		return true
	}
	if ecoResolver != nil && ecoResolver.originUnresolved(f, true) {
		tpEco := strings.ToLower(models.EcosystemThirdParty)
		tpPkg := models.PackageInfo{Name: pkgName, Version: pkgVer, Ecosystem: models.EcosystemThirdParty}
		if _, hit := unevaluatedPkgs[OSVPackageCacheKey(tpPkg)]; hit {
			return true
		}
		if installedIdx.unevaluatedByNameVerEco[carryNameVerEcoKey{pkgName, pkgVer, tpEco}] {
			return true
		}
		if _, installedTPVer := installedIdx.versionsByNameEco[carryNameEcoKey{pkgName, tpEco}][pkgVer]; !installedTPVer &&
			installedIdx.hasUnevaluatedForNameCanonEco(pkgName, tpEco) {
			return true
		}
	}
	if osvEco == "" && (recoveredEco == "" || ecosystemNeedsHostVersion(recoveredEco)) {
		if eco == "" && mgr == "" && recoveredEco == "" && installedIdx.unevaluatedByNameVer[carryNameVerKey{pkgName, pkgVer}] {
			return true
		}
		for uEco := range installedIdx.unevaluatedEcosByName[pkgName] {
			if !matchesUnresolvedEcoFamily(eco, mgr, recoveredEco, uEco) {
				continue
			}
			canonVer := canonicalVersionForCarry(pkgVer, uEco)
			if installedIdx.unevaluatedByNameVerEco[carryNameVerEcoKey{pkgName, canonVer, uEco}] {
				return true
			}
			if _, installedInEco := installedIdx.versionsByNameEco[carryNameEcoKey{pkgName, uEco}][canonVer]; !installedInEco {
				return true
			}
		}
	}
	if !installedIdx.hasFindingVersion(f, ecoResolver) {
		if recoveredEco != "" && installedIdx.hasUnevaluatedForNameCanonEco(pkgName, recoveredEco) {
			return true
		}
		if !hasAuthoritativeHistEco && (installedIdx.hasUnevaluatedForNameEco(pkgName, lookupEco, hostVer) ||
			installedIdx.hasUnevaluatedForNameEco(pkgName, osvEcosystem(pkg), hostVer)) {
			return true
		}
	}
	return false
}

func findingPriorAdvisoryIDs(f models.Finding) []string {
	seen := make(map[string]struct{}, len(f.CVEIDs)+2)
	var out []string
	addID := func(raw string) {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if f.Evidence != nil {
		switch raw := f.Evidence["vulnerabilities"].(type) {
		case []string:
			for _, id := range raw {
				addID(id)
			}
		case []any:
			for _, item := range raw {
				if s, ok := item.(string); ok {
					addID(s)
				}
			}
		}
	}
	for _, id := range f.CVEIDs {
		addID(id)
	}
	return out
}

func cveFindingBundleCoverageLost(f models.Finding, opts CarryForwardOptions, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver, bundleCtx carryBundleContext) bool {
	if bundleCtx.bundle == nil && !bundleCtx.bundleOnly {
		return false
	}
	if f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService {
		return false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if pkgName == "" {
		return false
	}
	hostVer := ""
	if ecoResolver != nil {
		hostVer = ecoResolver.hostVer
	}
	eco := strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	osvEco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
	recoveredEco := ""
	if ecoResolver != nil {
		recoveredEco = ecoResolver.canonicalEco(f)
	}
	tpLower := strings.ToLower(models.EcosystemThirdParty)
	isThirdParty := strings.EqualFold(osvEco, models.EcosystemThirdParty) ||
		strings.EqualFold(eco, models.EcosystemThirdParty) ||
		recoveredEco == tpLower
	if !isThirdParty && ecoResolver != nil && ecoResolver.originUnresolved(f, true) && len(installedIdx.versionsByNameEco[carryNameEcoKey{pkgName, tpLower}]) > 0 {
		isThirdParty = true
	}
	if !bundleCtx.bundleOnly && !isThirdParty {
		return false
	}
	canonEco := recoveredEco
	if isThirdParty {
		canonEco = tpLower
	} else if canonEco == "" && osvEco != "" {
		canonEco = canonicalEvidenceEcoForHost(osvEco, hostVer)
	} else if canonEco == "" && eco != "" {
		canonEco = canonicalEvidenceEcoForHost(eco, hostVer)
	}
	stillInstalled := installedIdx.hasFindingVersion(f, ecoResolver)
	if !stillInstalled && canonEco != "" && len(installedIdx.versionsByNameEco[carryNameEcoKey{pkgName, canonEco}]) > 0 {
		stillInstalled = true
	}
	lookupEco := eco
	if isThirdParty {
		lookupEco = models.EcosystemThirdParty
	} else if osvEco != "" {
		lookupEco = osvEco
	} else if recoveredEco != "" && (lookupEco == "" || ecosystemNeedsHostVersion(lookupEco)) {
		lookupEco = recoveredEco
	}
	var sameTrackReps []models.PackageInfo
	runningChangedABI := f.RuleID == RuleCVEPackage && evidenceBool(f.Evidence, "kernel_package") &&
		evidenceBool(f.Evidence, "running") && bundleCtx.kernelAssessment.RunningPackage != nil &&
		!strings.EqualFold(strings.TrimSpace(bundleCtx.kernelAssessment.RunningPackage.Name), pkgName)
	if (!stillInstalled || runningChangedABI) && f.RuleID == RuleCVEPackage && evidenceBool(f.Evidence, "kernel_package") {
		prevArch := strings.TrimSpace(graphEvidenceString(f.Evidence, "arch"))
		if prevArch == "" {
			prevArch = strings.TrimSpace(opts.Host.Arch)
			if prevArch == "" {
				prevArch = strings.TrimSpace(bundleCtx.facts.Host.Arch)
			}
		}
		prevPkg := models.PackageInfo{
			Name:      pkgName,
			Version:   pkgVer,
			Arch:      prevArch,
			Ecosystem: lookupEco,
			Manager:   mgr,
			Source:    strings.TrimSpace(graphEvidenceString(f.Evidence, "source_package")),
		}
		considerCand := func(cand models.PackageInfo) {
			if !kernelposture.IsKernelImagePackage(cand) {
				return
			}
			candTP := models.IsThirdPartyDebPackage(cand)
			if candTP != isThirdParty {
				return
			}
			candNorm := normalizedKernelPackage(cand, opts.Host, bundleCtx.facts)
			if candTP {
				candNorm.Ecosystem = models.EcosystemThirdParty
			}
			candCanonEco := canonicalEvidenceEcoForHost(osvEcosystem(candNorm), hostVer)
			if candTP {
				candCanonEco = tpLower
			}
			if canonEco != "" && candCanonEco != "" && candCanonEco != canonEco {
				return
			}
			pCheck := prevPkg
			if pCheck.Arch == "" {
				pCheck.Arch = candNorm.Arch
			}
			if kernelposture.SameKernelTrack(pCheck, candNorm) {
				sameTrackReps = append(sameTrackReps, candNorm)
			}
		}
		if bundleCtx.kernelAssessment.RunningPackage != nil {
			considerCand(*bundleCtx.kernelAssessment.RunningPackage)
		}
		if len(sameTrackReps) == 0 && !evidenceBool(f.Evidence, "running") {
			for _, cand := range bundleCtx.facts.Packages {
				considerCand(cand)
			}
		}
		if len(sameTrackReps) > 0 {
			stillInstalled = true
		}
	}
	if !stillInstalled {
		return false
	}
	if bundleCtx.bundle == nil {
		return true
	}
	priorIDs := findingPriorAdvisoryIDs(f)
	if len(priorIDs) == 0 {
		return true
	}
	checkPkg := models.PackageInfo{Name: pkgName, Version: pkgVer, Ecosystem: lookupEco, Manager: mgr}
	hostDistro := osvHostDistro(opts.Host, bundleCtx.facts)
	if !isThirdParty && (hostDistro != "" || hostVer != "") {
		if normalized := normalizedPackageEcosystemForHost(checkPkg, hostDistro, hostVer); normalized != "" {
			checkPkg.Ecosystem = normalized
		}
	}
	var srcPkg models.PackageInfo
	if src := strings.TrimSpace(graphEvidenceString(f.Evidence, "source_package")); src != "" && !strings.EqualFold(src, pkgName) && !isLinuxMetaSource(src) {
		srcPkg = checkPkg
		srcPkg.Name = src
	}
	if len(sameTrackReps) > 0 {
		for _, id := range priorIDs {
			covered := false
			for _, rep := range sameTrackReps {
				if bundleCtx.bundle.AdvisoryAppliesToPackage(id, rep) {
					covered = true
					break
				}
				if src := strings.TrimSpace(rep.Source); src != "" && !strings.EqualFold(src, rep.Name) && !isLinuxMetaSource(src) {
					repSrc := rep
					repSrc.Name = src
					if bundleCtx.bundle.AdvisoryAppliesToPackage(id, repSrc) {
						covered = true
						break
					}
				}
			}
			if covered {
				continue
			}
			if bundleCtx.bundle.AdvisoryAppliesToPackage(id, checkPkg) {
				if bundleCtx.bundle.AdvisorySatisfiedByReplacements(id, checkPkg, sameTrackReps) &&
					kernelReplacementSatisfiesPriorFix(f, id, sameTrackReps, checkPkg.Ecosystem) {
					continue
				}
				return true
			}
			if srcPkg.Name != "" && bundleCtx.bundle.AdvisoryAppliesToPackage(id, srcPkg) {
				if bundleCtx.bundle.AdvisorySatisfiedByReplacements(id, srcPkg, sameTrackReps) &&
					kernelReplacementSatisfiesPriorFix(f, id, sameTrackReps, checkPkg.Ecosystem) {
					continue
				}
				return true
			}
			return true
		}
		return false
	}
	for _, id := range priorIDs {
		if bundleCtx.bundle.AdvisoryAppliesToPackage(id, checkPkg) {
			continue
		}
		if srcPkg.Name != "" && bundleCtx.bundle.AdvisoryAppliesToPackage(id, srcPkg) {
			continue
		}
		return true
	}
	return false
}

func kernelFindingDistinctVulnCount(f models.Finding) int {
	seen := make(map[string]struct{}, 2)
	add := func(raw string) {
		if u := strings.ToUpper(strings.TrimSpace(raw)); u != "" {
			seen[u] = struct{}{}
		}
	}
	if f.Evidence != nil {
		switch raw := f.Evidence["vulnerabilities"].(type) {
		case []string:
			for _, id := range raw {
				add(id)
			}
		case []any:
			for _, item := range raw {
				if s, ok := item.(string); ok {
					add(s)
				}
			}
		}
	}
	if len(seen) > 0 {
		return len(seen)
	}
	for _, id := range f.CVEIDs {
		add(id)
	}
	return len(seen)
}

func kernelFindingSameTrackAs(f models.Finding, target models.PackageInfo, host models.Host, facts models.SnapshotFacts, ecoResolver *carryEcoResolver) bool {
	if !kernelposture.IsKernelImagePackage(target) {
		return false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		pkgName = strings.TrimSpace(f.Service)
	}
	if pkgName == "" {
		return false
	}
	hostVer := osvHostDistroVersion(host, facts)
	eco := strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	osvEco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
	recoveredEco := ""
	if ecoResolver != nil {
		recoveredEco = ecoResolver.canonicalEco(f)
	}
	tpLower := strings.ToLower(models.EcosystemThirdParty)
	fTP := strings.EqualFold(osvEco, models.EcosystemThirdParty) ||
		strings.EqualFold(eco, models.EcosystemThirdParty) ||
		recoveredEco == tpLower
	targetTP := models.IsThirdPartyDebPackage(target)
	if fTP != targetTP {
		return false
	}
	fCanonEco := recoveredEco
	if fTP {
		fCanonEco = tpLower
	} else if fCanonEco == "" && osvEco != "" {
		fCanonEco = canonicalEvidenceEcoForHost(osvEco, hostVer)
	} else if fCanonEco == "" && eco != "" {
		fCanonEco = canonicalEvidenceEcoForHost(eco, hostVer)
	}
	targetNorm := normalizedKernelPackage(target, host, facts)
	if targetTP {
		targetNorm.Ecosystem = models.EcosystemThirdParty
	}
	targetCanonEco := canonicalEvidenceEcoForHost(osvEcosystem(targetNorm), hostVer)
	if targetTP {
		targetCanonEco = tpLower
	}
	if fCanonEco != "" && targetCanonEco != "" && fCanonEco != targetCanonEco {
		return false
	}
	prevArch := strings.TrimSpace(graphEvidenceString(f.Evidence, "arch"))
	if prevArch == "" {
		prevArch = targetNorm.Arch
	}
	lookupEco := osvEco
	if lookupEco == "" {
		lookupEco = eco
	}
	prevPkg := models.PackageInfo{
		Name:      pkgName,
		Version:   strings.TrimSpace(graphEvidenceString(f.Evidence, "version")),
		Arch:      prevArch,
		Ecosystem: lookupEco,
		Manager:   mgr,
		Source:    strings.TrimSpace(graphEvidenceString(f.Evidence, "source_package")),
	}
	return kernelposture.SameKernelTrack(prevPkg, targetNorm)
}

func kernelFindingSatisfiedByPackage(f models.Finding, target models.PackageInfo, host models.Host, facts models.SnapshotFacts, ecoResolver *carryEcoResolver, bundleCtx carryBundleContext) bool {
	priorIDs := findingPriorAdvisoryIDs(f)
	if len(priorIDs) == 0 {
		return false
	}
	defaultEco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
	if defaultEco == "" {
		defaultEco = strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	}
	if defaultEco == "" && ecoResolver != nil {
		defaultEco = ecoResolver.canonicalEco(f)
	}
	if defaultEco == "" {
		defaultEco = osvEcosystem(normalizedKernelPackage(target, host, facts))
	}
	reps := []models.PackageInfo{target}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		pkgName = strings.TrimSpace(f.Service)
	}
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	checkPkg := models.PackageInfo{Name: pkgName, Version: pkgVer, Ecosystem: defaultEco, Manager: mgr}
	hostDistro := osvHostDistro(host, facts)
	hostVer := osvHostDistroVersion(host, facts)
	if (hostDistro != "" || hostVer != "") && !strings.EqualFold(defaultEco, models.EcosystemThirdParty) {
		if norm := normalizedPackageEcosystemForHost(checkPkg, hostDistro, hostVer); norm != "" {
			checkPkg.Ecosystem = norm
		}
	}
	var srcPkg models.PackageInfo
	if src := strings.TrimSpace(graphEvidenceString(f.Evidence, "source_package")); src != "" && !strings.EqualFold(src, pkgName) && !isLinuxMetaSource(src) {
		srcPkg = checkPkg
		srcPkg.Name = src
	}
	for _, id := range priorIDs {
		if !kernelReplacementSatisfiesPriorFix(f, id, reps, defaultEco) {
			return false
		}
		if bundleCtx.bundle != nil {
			if bundleCtx.bundle.AdvisoryAppliesToPackage(id, checkPkg) {
				if !bundleCtx.bundle.AdvisorySatisfiedByReplacements(id, checkPkg, reps) {
					return false
				}
			} else if srcPkg.Name != "" && bundleCtx.bundle.AdvisoryAppliesToPackage(id, srcPkg) {
				if !bundleCtx.bundle.AdvisorySatisfiedByReplacements(id, srcPkg, reps) {
					return false
				}
			}
		}
	}
	return true
}

func kernelReplacementSatisfiesPriorFix(f models.Finding, id string, reps []models.PackageInfo, defaultEco string) bool {
	if len(reps) == 0 || f.Evidence == nil {
		return false
	}
	if rawAvail, exists := f.Evidence["fix_available"]; exists {
		fixAvail, ok := rawAvail.(bool)
		if !ok || !fixAvail {
			return false
		}
	}
	if rawNonMono, exists := f.Evidence["fix_non_monotonic"]; exists {
		nonMono, ok := rawNonMono.(bool)
		if !ok || nonMono {
			return false
		}
	}
	if rawStatus, exists := f.Evidence["fix_status"]; exists {
		status, ok := rawStatus.(string)
		if !ok || strings.EqualFold(strings.TrimSpace(status), "unknown") {
			return false
		}
	}
	findingComp := ""
	if rawComp, exists := f.Evidence["fix_comparator"]; exists {
		s, ok := rawComp.(string)
		if !ok {
			return false
		}
		findingComp = strings.TrimSpace(s)
		if findingComp != "" && !strings.EqualFold(findingComp, "mixed") && !pkgversion.SupportedEcosystem(findingComp) {
			return false
		}
	}
	if rawFixed, exists := f.Evidence["fixed_version"]; exists {
		if _, ok := rawFixed.(string); !ok {
			return false
		}
	}
	reqMatchesRep := func(fx models.PackageFixRequirement, rep models.PackageInfo) bool {
		if strings.TrimSpace(fx.ImageID) != "" {
			return false
		}
		if fxMgr := strings.TrimSpace(fx.Manager); fxMgr != "" {
			if strings.TrimSpace(rep.Manager) == "" || !strings.EqualFold(fxMgr, strings.TrimSpace(rep.Manager)) {
				return false
			}
		}
		if fxArch := strings.TrimSpace(fx.Arch); fxArch != "" {
			if strings.TrimSpace(rep.Arch) == "" || purl.CanonicalArch(fxArch) != purl.CanonicalArch(rep.Arch) {
				return false
			}
		}
		if fxEco := strings.TrimSpace(fx.Ecosystem); fxEco != "" {
			repEco := strings.TrimSpace(rep.Ecosystem)
			if repEco == "" || !strings.Contains(repEco, ":") {
				if strings.TrimSpace(defaultEco) != "" {
					repEco = strings.TrimSpace(defaultEco)
				}
			}
			if repEco == "" {
				return false
			}
			if strings.EqualFold(fxEco, models.EcosystemThirdParty) != strings.EqualFold(repEco, models.EcosystemThirdParty) {
				return false
			}
			if !strings.EqualFold(fxEco, models.EcosystemThirdParty) {
				fxBase := pkgversion.NormalizeEcosystem(fxEco)
				repBase := pkgversion.NormalizeEcosystem(repEco)
				if fxBase == "" || fxBase != repBase {
					return false
				}
				_, fxRel, fxHasRel := strings.Cut(strings.ToLower(fxEco), ":")
				_, repRel, repHasRel := strings.Cut(strings.ToLower(repEco), ":")
				if fxHasRel {
					if !repHasRel {
						return false
					}
					if fxBase == "alpine" {
						fxRel = strings.TrimPrefix(fxRel, "v")
						repRel = strings.TrimPrefix(repRel, "v")
					}
					if fxRel != repRel {
						return false
					}
				}
			}
		}
		if fxPkg := strings.TrimSpace(fx.PackageName); fxPkg != "" {
			if kernelposture.IsKernelImagePackageName(fxPkg) {
				trackArch := strings.TrimSpace(fx.Arch)
				if trackArch == "" {
					trackArch = strings.TrimSpace(rep.Arch)
				}
				trackEco := strings.TrimSpace(fx.Ecosystem)
				if trackEco == "" {
					trackEco = strings.TrimSpace(defaultEco)
				}
				if !kernelposture.SameKernelTrack(models.PackageInfo{Name: fxPkg, Ecosystem: trackEco, Arch: trackArch}, rep) {
					return false
				}
			} else if fx.CaseSensitive || IsRPMEcosystem(fx.Ecosystem) || IsRPMEcosystem(defaultEco) {
				if fxPkg != strings.TrimSpace(rep.Name) {
					return false
				}
			} else if !strings.EqualFold(fxPkg, strings.TrimSpace(rep.Name)) {
				return false
			}
		}
		return true
	}
	fixes, fixesPresent, fixesValid := extractPackageFixRequirements(f.Evidence)
	if fixesPresent {
		if !fixesValid || len(fixes) == 0 {
			return false
		}
		matched := 0
		for _, fx := range fixes {
			if !strings.EqualFold(strings.TrimSpace(fx.AdvisoryID), strings.TrimSpace(id)) {
				continue
			}
			matched++
			reqVer := strings.TrimSpace(fx.RequiredFixedVersion)
			if reqVer == "" || reqVer == "0" || reqVer == "*" {
				return false
			}
			reqEco := defaultEco
			if strings.TrimSpace(fx.Comparator) != "" {
				reqEco = strings.TrimSpace(fx.Comparator)
			} else if strings.EqualFold(findingComp, "mixed") {
				return false
			} else if findingComp != "" {
				reqEco = findingComp
			} else if strings.TrimSpace(fx.Ecosystem) != "" {
				reqEco = strings.TrimSpace(fx.Ecosystem)
			}
			if _, err := pkgversion.CompareEcosystem(reqEco, reqVer, reqVer); err != nil {
				return false
			}
			for _, rep := range reps {
				if !reqMatchesRep(fx, rep) {
					return false
				}
				cmp, err := pkgversion.CompareEcosystem(reqEco, rep.Version, reqVer)
				if err != nil || cmp < 0 {
					return false
				}
			}
		}
		return matched > 0
	}
	if kernelFindingDistinctVulnCount(f) > 1 {
		return false
	}
	if strings.EqualFold(findingComp, "mixed") {
		return false
	}
	reqVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "fixed_version"))
	if reqVer == "" || reqVer == "0" || reqVer == "*" {
		return false
	}
	reqEco := defaultEco
	if findingComp != "" {
		reqEco = findingComp
	}
	if _, err := pkgversion.CompareEcosystem(reqEco, reqVer, reqVer); err != nil {
		return false
	}
	findingMgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	for _, rep := range reps {
		if findingMgr != "" && (strings.TrimSpace(rep.Manager) == "" || !strings.EqualFold(findingMgr, strings.TrimSpace(rep.Manager))) {
			return false
		}
		cmp, err := pkgversion.CompareEcosystem(reqEco, rep.Version, reqVer)
		if err != nil || cmp < 0 {
			return false
		}
	}
	return true
}

func cveFindingHasIncompleteOSVLookup(f models.Finding, opts CarryForwardOptions, incompletePkgs map[string]struct{}, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver, facts models.SnapshotFacts) bool {
	if !opts.OSVFailed {
		return false
	}
	scopedOpts := opts
	scopedOpts.OSVUnavailable = false
	return cveFindingOSVIncomplete(f, scopedOpts, incompletePkgs, nil, installedIdx, ecoResolver, carryBundleContext{facts: facts})
}

func cveFindingOSVIncomplete(f models.Finding, opts CarryForwardOptions, incompletePkgs, unevaluatedPkgs map[string]struct{}, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver, bundleCtx carryBundleContext) bool {
	if opts.OSVUnavailable {
		return true
	}
	if installedIdx.untrustedHostPackages != nil {
		name := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
		if name == "" {
			name = strings.TrimSpace(f.Service)
		}
		eco := graphEvidenceString(f.Evidence, "osv_ecosystem")
		if eco == "" {
			eco = ecoResolver.canonicalEco(f)
			if eco == "" {
				eco = graphEvidenceString(f.Evidence, "ecosystem")
			}
		}
		unqualified := ecosystemNeedsHostVersion(eco)
		mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
		for _, p := range installedIdx.untrustedHostPackages[name] {
			if unqualified && strings.TrimSpace(p.Ecosystem) != "" && !models.IsThirdPartyDebPackage(p) &&
				osvEcosystemMatches(eco, p.Ecosystem) {
				return true
			}
			if eco == "" && ecosystemNeedsHostVersion(mgr) && !models.IsThirdPartyDebPackage(p) &&
				strings.EqualFold(strings.TrimSpace(p.Manager), mgr) {
				return true
			}
			if PackageRequiresHostIdentity(p, eco, ecoResolver.hostDistro) {
				return true
			}
		}
	}
	if cveFindingMatchesUnevaluated(f, unevaluatedPkgs, installedIdx, ecoResolver) {
		return true
	}
	if cveFindingBundleCoverageLost(f, opts, installedIdx, ecoResolver, bundleCtx) {
		return true
	}
	if !opts.OSVFailed {
		return false
	}
	if len(incompletePkgs) == 0 {
		return true
	}
	if f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService {
		return true
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if pkgName == "" || pkgVer == "" {
		return true
	}
	hostVer := ""
	if ecoResolver != nil {
		hostVer = ecoResolver.hostVer
	}
	eco := strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	osvEco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
	recoveredEco := ""
	if ecoResolver != nil {
		recoveredEco = ecoResolver.canonicalEco(f)
	}
	authoritativeOSVEco := osvEco != "" && (eco == "" || strings.EqualFold(osvEco, models.EcosystemThirdParty) || (ecosystemNeedsHostVersion(eco) && strings.Contains(osvEco, ":")))
	hasAuthoritativeHistEco := authoritativeOSVEco || (recoveredEco != "" && !ecosystemNeedsHostVersion(recoveredEco))
	lookupEco := eco
	if authoritativeOSVEco {
		lookupEco = osvEco
	} else if hasAuthoritativeHistEco && (eco == "" || ecosystemNeedsHostVersion(eco)) {
		lookupEco = recoveredEco
	} else if lookupEco == "" && mgr == "" {
		lookupEco = osvEco
	}
	if eco == "" && mgr == "" && osvEco == "" {
		if ecoResolver == nil || recoveredEco == "" {
			return true
		}
		lookupEco = recoveredEco
		eco = recoveredEco
	}
	pkg := models.PackageInfo{Name: pkgName, Version: pkgVer, Ecosystem: lookupEco, Manager: mgr}
	if _, failed := incompletePkgs[OSVPackageCacheKey(pkg)]; failed {
		return true
	}
	if _, failed := installedIdx.incompleteByCanon[osvCanonUnmatchedKey(osvEcosystem(pkg), pkg.Name, pkg.Version)]; failed {
		return true
	}
	if osvEco != "" && osvEco != lookupEco {
		alt := pkg
		alt.Ecosystem = osvEco
		if _, failed := incompletePkgs[OSVPackageCacheKey(alt)]; failed {
			return true
		}
		if _, failed := installedIdx.incompleteByCanon[osvCanonUnmatchedKey(osvEcosystem(alt), alt.Name, alt.Version)]; failed {
			return true
		}
	}
	if !hasAuthoritativeHistEco && !models.IsThirdPartyDebPackage(pkg) {
		hostDistro := osvHostDistro(opts.Host, bundleCtx.facts)
		if hostDistro != "" || hostVer != "" {
			if normalized := normalizedPackageEcosystemForHost(pkg, hostDistro, hostVer); normalized != "" {
				normPkg := pkg
				normPkg.Ecosystem = normalized
				if _, failed := incompletePkgs[OSVPackageCacheKey(normPkg)]; failed {
					return true
				}
				if _, failed := installedIdx.incompleteByCanon[osvCanonUnmatchedKey(osvEcosystem(normPkg), normPkg.Name, normPkg.Version)]; failed {
					return true
				}
			}
		}
	}
	// Match canonical RPM 0: and Alpine:3.20/v3.20 spellings for the installed finding version.
	if installedIdx.hasIncompleteForFindingVersion(f, ecoResolver) {
		return true
	}
	// Conservatively retain matching incomplete lookups when historical release/origin identity is unresolved.
	if osvEco == "" && (recoveredEco == "" || ecosystemNeedsHostVersion(recoveredEco)) && len(installedIdx.incompleteEcosByName[pkgName]) > 0 {
		for incEco := range installedIdx.incompleteEcosByName[pkgName] {
			if !matchesUnresolvedEcoFamily(eco, mgr, recoveredEco, incEco) {
				continue
			}
			canonVer := canonicalVersionForCarry(pkgVer, incEco)
			if installedIdx.incompleteByNameVerEco[carryNameVerEcoKey{pkgName, canonVer, incEco}] {
				return true
			}
			if _, installedInEco := installedIdx.versionsByNameEco[carryNameEcoKey{pkgName, incEco}][canonVer]; !installedInEco {
				return true
			}
		}
	}
	// Protect replaced packages whose upgraded installed version had an empty paginated/incomplete lookup.
	if !installedIdx.hasFindingVersion(f, ecoResolver) {
		if recoveredEco != "" && (installedIdx.hasIncompleteForNameCanonEco(pkgName, recoveredEco) ||
			installedIdx.hasIncompleteForNameLookupCanonEco(pkgName, recoveredEco)) {
			return true
		}
		if !hasAuthoritativeHistEco && (installedIdx.hasIncompleteForNameEco(pkgName, lookupEco, hostVer) ||
			installedIdx.hasIncompleteForNameLookupEco(pkgName, osvEcosystem(pkg), hostVer)) {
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

func strictCollectorAuthorityBoth(facts models.SnapshotFacts, collector string, opts CarryForwardOptions, requireSchema int, capability string) bool {
	if !strictCollectorAuthority(facts, collector, opts.ReferenceNow, opts.CarriedCollectors, requireSchema, capability) {
		return false
	}
	if !opts.IngestReferenceNow.IsZero() && !opts.IngestReferenceNow.Equal(opts.ReferenceNow) {
		if !strictCollectorAuthority(facts, collector, opts.IngestReferenceNow, opts.CarriedCollectors, requireSchema, capability) {
			return false
		}
	}
	return true
}

func processInspectionCollectorVerified(facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	return strictCollectorAuthorityBoth(facts, "processes", opts,
		models.CurrentEvidenceSchemaVersion, models.CapabilityProcessExeInspection)
}

func containerPreloadCollectorVerified(facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	return strictCollectorAuthorityBoth(facts, "docker", opts,
		models.CurrentEvidenceSchemaVersion, models.CapabilityContainerPreloadCheck)
}

func kernelPostureCollectorsVerified(facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	if !strictCollectorAuthorityBoth(facts, "host", opts,
		models.CurrentEvidenceSchemaVersion, models.CapabilityKernelPosture) {
		return false
	}
	reqSchema := 0
	if facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion {
		reqSchema = facts.EvidenceSchemaVersion
	}
	return strictCollectorAuthorityBoth(facts, "packages", opts, reqSchema, "")
}

func rawReportValidForLegacyCarry(rep models.CollectorReport, refNow time.Time) bool {
	return rep.LegacyAuthoritativeAt(refNow)
}

func rawReportValidForLegacyCarryBoth(rep models.CollectorReport, opts CarryForwardOptions) bool {
	if !rawReportValidForLegacyCarry(rep, opts.ReferenceNow) {
		return false
	}
	if !opts.IngestReferenceNow.IsZero() && !opts.IngestReferenceNow.Equal(opts.ReferenceNow) {
		if !rawReportValidForLegacyCarry(rep, opts.IngestReferenceNow) {
			return false
		}
	}
	return true
}

func collectorUnverifiedForCarry(facts models.SnapshotFacts, collector string, opts CarryForwardOptions) bool {
	if opts.CarriedCollectors != nil && opts.CarriedCollectors[collector] {
		return true
	}
	if collector == "ports" && !portsCompleteFamiliesForCarry(facts) {
		return true
	}
	rep, hasRep := facts.RawCollectorReport(collector)
	strict := opts.CheckFreshness ||
		facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion ||
		(hasRep && (rep.SchemaVersion >= models.CurrentEvidenceSchemaVersion || rep.Observation != nil))
	if strict {
		reqSchema := 0
		if facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion {
			reqSchema = facts.EvidenceSchemaVersion
		}
		return !strictCollectorAuthorityBoth(facts, collector, opts, reqSchema, "")
	}
	if hasRep {
		return !rawReportValidForLegacyCarryBoth(rep, opts)
	}
	return true
}

func fimCollectorVerifiedForCarry(facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	if opts.CarriedCollectors != nil && opts.CarriedCollectors["fim"] {
		return false
	}
	rep, hasRep := facts.RawCollectorReport("fim")
	strict := opts.CheckFreshness ||
		facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion ||
		(hasRep && (rep.SchemaVersion >= models.CurrentEvidenceSchemaVersion || rep.Observation != nil))
	if strict {
		reqSchema := 0
		if facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion {
			reqSchema = facts.EvidenceSchemaVersion
		}
		return strictCollectorAuthorityBoth(facts, "fim", opts, reqSchema, "")
	}
	if hasRep {
		return rawReportValidForLegacyCarryBoth(rep, opts)
	}
	return false
}

func liveProcessCarryRequired(prev models.Finding, facts models.SnapshotFacts, opts CarryForwardOptions) bool {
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
	state, _ := observationAtBoth(matched.ExeObservation, opts.ReferenceNow, opts.IngestReferenceNow, true)
	if state == models.ObservationStateUnknown {
		return true
	}
	if prevTicks > 0 && matched.StartTimeTicks != prevTicks {
		return false
	}
	return state != models.ObservationStatePresent && state != models.ObservationStateAbsent
}

func observationAtBoth(obs *models.Observation, now, ingest time.Time, requireTime bool) (string, string) {
	state, reason := models.EvaluateResourceObservation(obs, now, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, requireTime)
	if state == models.ObservationStateUnknown || ingest.IsZero() || ingest.Equal(now) {
		return state, reason
	}
	return models.EvaluateResourceObservation(obs, ingest, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, requireTime)
}

func containerPreloadObservationStateBoth(ctr models.DockerContainer, opts CarryForwardOptions) (string, string) {
	return observationAtBoth(ctr.PreloadObservation, opts.ReferenceNow, opts.IngestReferenceNow, true)
}

func containerPreloadEmissionTrusted(emitted models.Finding, facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	fullID, _ := emitted.Evidence["container_full_id"].(string)
	runtimeName, _ := emitted.Evidence["container_runtime"].(string)
	ctr, ok := resolveUniqueAuthoritativeContainer(facts.Docker.Containers, fullID, runtimeName)
	if !ok {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(ctr.State), "running") {
		return false
	}
	state, reason := containerPreloadObservationStateBoth(ctr, opts)
	return state == models.ObservationStatePresent && reason == ""
}

func containerPreloadCarryRequired(prev models.Finding, facts models.SnapshotFacts, opts CarryForwardOptions) bool {
	fullID, _ := prev.Evidence["container_full_id"].(string)
	runtimeName, _ := prev.Evidence["container_runtime"].(string)
	ctr, ok := resolveUniqueAuthoritativeContainer(facts.Docker.Containers, fullID, runtimeName)
	if !ok {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(ctr.State), "running") {
		return true
	}
	state, reason := containerPreloadObservationStateBoth(ctr, opts)
	return !(state == models.ObservationStateAbsent && reason == "")
}

func fimEntryUntrusted(facts models.SnapshotFacts, entries map[string]models.FIMEntry, path string, opts CarryForwardOptions) bool {
	entry, ok := entries[path]
	if !ok {
		return true
	}
	state := fimEntryEffectiveState(entry, ok, opts.ReferenceNow, opts.IngestReferenceNow, fimModernSchema(facts))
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
	return fimEntryUntrusted(facts, entries, path, opts)
}

func fimPreloadVerifiedAbsent(facts models.SnapshotFacts, entries map[string]models.FIMEntry, opts CarryForwardOptions) bool {
	entry, ok := entries[ldSoPreloadPath]
	if !ok {
		return false
	}
	return fimEntryEffectiveState(entry, ok, opts.ReferenceNow, opts.IngestReferenceNow, fimModernSchema(facts)) == "absent"
}

func fimPreloadObservationUntrusted(facts models.SnapshotFacts, entries map[string]models.FIMEntry, opts CarryForwardOptions) bool {
	return fimEntryUntrusted(facts, entries, ldSoPreloadPath, opts)
}

func canonicalEvidenceEcoForHost(eco, hostVer string) string {
	return canonicalEvidenceEcoForHostDistro(eco, "", hostVer)
}

func canonicalEvidenceEcoForHostDistro(eco, hostDistro, hostVer string) string {
	trimmed := strings.TrimSpace(eco)
	if trimmed == "" {
		return ""
	}
	if hostDistro != "" {
		if normalized := normalizedPackageEcosystemForHost(models.PackageInfo{Ecosystem: trimmed}, hostDistro, hostVer); normalized != "" {
			trimmed = normalized
		}
	} else if hostVer != "" {
		if normalized := normalizedPackageEcosystem(models.PackageInfo{Ecosystem: trimmed}, hostVer); normalized != "" {
			trimmed = normalized
		}
	}
	if canonical := normalizeEcosystem(trimmed); canonical != "" {
		trimmed = canonical
	}
	return strings.ToLower(trimmed)
}

// IsRPMEcosystem reports whether eco belongs to an RPM-versioned distribution family.
func IsRPMEcosystem(eco string) bool {
	switch pkgversion.NormalizeEcosystem(eco) {
	case "rpm", "dnf", "yum", "zypper":
		return true
	}
	return pkgversion.RPMDistribution(eco) != ""
}

func canonicalVersionForCarry(ver, eco string) string {
	ver = strings.TrimSpace(ver)
	if ver == "" || !strings.HasPrefix(ver, "0:") {
		return ver
	}
	if IsRPMEcosystem(eco) {
		return strings.TrimPrefix(ver, "0:")
	}
	return ver
}

type carryEcoResolver struct {
	hostID         string
	hostDistro     string
	hostVer        string
	prevPkgs       []models.PackageInfo
	prevSnapID     string
	prevDistroVer  string
	snapPkgs       map[string][]models.PackageInfo
	snapDistroVers map[string]string
	snapDistros    map[string]string
	prevByName     map[string][]models.PackageInfo
	prevIndexed    bool
	prevVerCounts  map[carryNameEcoKey]int
	prevVerBuilt   bool
	snapVerCounts  map[string]map[carryNameEcoKey]int
	snapByNameIdx  map[string]map[string][]models.PackageInfo
}

func buildVersionCountIndex(pkgs []models.PackageInfo, hostDistro, hostVer string) map[carryNameEcoKey]int {
	byKey := make(map[carryNameEcoKey]map[string]struct{}, len(pkgs))
	for _, p := range pkgs {
		n := strings.TrimSpace(p.Name)
		v := strings.TrimSpace(p.Version)
		if n == "" || v == "" {
			continue
		}
		pe := canonicalEvidenceEcoForHostDistro(effectivePackageEvidenceEcosystemForHost(p, hostDistro, hostVer), hostDistro, hostVer)
		k := carryNameEcoKey{n, pe}
		if byKey[k] == nil {
			byKey[k] = make(map[string]struct{}, 1)
		}
		byKey[k][canonicalVersionForCarry(v, pe)] = struct{}{}
	}
	counts := make(map[carryNameEcoKey]int, len(byKey))
	for k, vers := range byKey {
		counts[k] = len(vers)
	}
	return counts
}

func (r *carryEcoResolver) prevVersionCount(pkgName, canonEco string) int {
	if r == nil || len(r.prevPkgs) == 0 || pkgName == "" || canonEco == "" {
		return 0
	}
	if !r.prevVerBuilt {
		r.prevVerBuilt = true
		prevHostVer := r.prevDistroVer
		if prevHostVer == "" {
			prevHostVer = r.hostVer
		}
		r.prevVerCounts = buildVersionCountIndex(r.prevPkgs, r.hostDistro, prevHostVer)
	}
	return r.prevVerCounts[carryNameEcoKey{pkgName, canonEco}]
}

func (r *carryEcoResolver) snapVersionCount(origSnapID, pkgName, canonEco string) int {
	if r == nil || origSnapID == "" || pkgName == "" || canonEco == "" || len(r.snapPkgs) == 0 {
		return 0
	}
	pkgs, ok := r.snapPkgs[origSnapID]
	if !ok || len(pkgs) == 0 {
		return 0
	}
	if r.snapVerCounts == nil {
		r.snapVerCounts = make(map[string]map[carryNameEcoKey]int, len(r.snapPkgs))
	}
	counts, built := r.snapVerCounts[origSnapID]
	if !built {
		snapHostVer := ""
		if r.snapDistroVers != nil {
			snapHostVer = strings.TrimSpace(r.snapDistroVers[origSnapID])
		}
		if snapHostVer == "" {
			snapHostVer = r.hostVer
		}
		counts = buildVersionCountIndex(pkgs, r.hostDistro, snapHostVer)
		r.snapVerCounts[origSnapID] = counts
	}
	return counts[carryNameEcoKey{pkgName, canonEco}]
}

func (r *carryEcoResolver) historicalArchesFor(f models.Finding, allowPrevFallback bool) map[string]struct{} {
	if r == nil {
		return nil
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		pkgName = strings.TrimSpace(f.Service)
	}
	if pkgName == "" {
		return nil
	}
	origSnapID := strings.TrimSpace(graphEvidenceString(f.Evidence, "evidence_snapshot_id"))
	if origSnapID == "" {
		origSnapID = strings.TrimSpace(f.SnapshotID)
	}
	cands, found := r.historicalCandidatesFor(pkgName, origSnapID, allowPrevFallback)
	if !found || len(cands) == 0 {
		return nil
	}
	candHostVer := r.snapshotDistroVersionFor(origSnapID, allowPrevFallback)
	fEco := r.canonicalEcoFor(f, allowPrevFallback)
	fVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	out := make(map[string]struct{}, len(cands))
	for _, p := range cands {
		a := purl.CanonicalArch(p.Arch)
		if a == "" {
			continue
		}
		pEco := canonicalEvidenceEcoForHostDistro(effectivePackageEvidenceEcosystemForHost(p, r.hostDistro, candHostVer), r.hostDistro, candHostVer)
		if fEco != "" && pEco != "" && fEco != pEco {
			continue
		}
		if fVer != "" {
			pVer := strings.TrimSpace(p.Version)
			if pVer != fVer && canonicalVersionForCarry(pVer, pEco) != canonicalVersionForCarry(fVer, pEco) {
				continue
			}
		}
		out[a] = struct{}{}
	}
	return out
}

func (r *carryEcoResolver) findingHistoricalVersionCount(f models.Finding, allowPrevFallback bool) int {
	if r == nil || f.RuleID != RuleCVEPackage {
		return 0
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		return 0
	}
	canonEco := r.canonicalEcoFor(f, allowPrevFallback)
	if canonEco == "" {
		return 0
	}
	best := 0
	if allowPrevFallback {
		best = r.prevVersionCount(pkgName, canonEco)
	}
	origSnapID := strings.TrimSpace(graphEvidenceString(f.Evidence, "evidence_snapshot_id"))
	if origSnapID == "" {
		origSnapID = strings.TrimSpace(f.SnapshotID)
	}
	if origSnapID != "" {
		if sc := r.snapVersionCount(origSnapID, pkgName, canonEco); sc > best {
			best = sc
		}
	}
	return best
}

func ecosystemNeedsHostVersion(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, ":") {
		return false
	}
	switch strings.ToLower(trimmed) {
	case "ubuntu", "apt", "dpkg", "deb", "debian", "alpine", "apk",
		"red hat", "redhat", "rhel", "oracle", "oracle linux", "ol",
		"centos", "centos linux", "centos stream",
		"rocky", "rocky linux", "rockylinux",
		"almalinux", "alma", "alma linux",
		"fedora",
		"amazon", "amazon linux", "amazonlinux", "amzn",
		"suse", "sles", "suse linux", "suse linux enterprise",
		"opensuse", "opensuse leap", "opensuse-leap", "opensuse tumbleweed", "opensuse-tumbleweed",
		"rpm", "dnf", "yum", "zypper":
		return true
	default:
		return false
	}
}

func ecosystemCanBeThirdPartyDeb(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	head, _, _ := strings.Cut(strings.ToLower(trimmed), ":")
	switch strings.TrimSpace(head) {
	case "ubuntu", "debian", "apt", "dpkg", "deb":
		return true
	default:
		return false
	}
}

// FindingNeedsReleaseSnapshot reports whether a stored CVE/toxic finding needs original snapshot metadata for release, origin, or coinstallation recovery.
func FindingNeedsReleaseSnapshot(f models.Finding) bool {
	if f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService {
		return false
	}
	if strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem")) != "" {
		return false
	}
	if f.RuleID == RuleCVEPackage && !evidenceBool(f.Evidence, "version_disambiguated") {
		return true
	}
	eco := strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	return eco == "" || ecosystemNeedsHostVersion(eco) || ecosystemCanBeThirdPartyDeb(eco)
}

func (r *carryEcoResolver) canonicalEcoCurrent(f models.Finding) string {
	hostDistro := ""
	hostVer := ""
	if r != nil {
		hostDistro = r.hostDistro
		hostVer = r.hostVer
	}
	if eco := findingCanonicalEcoForHost(f.Evidence, hostDistro, hostVer); eco != "" {
		return eco
	}
	return r.canonicalEcoFor(f, false)
}

func (r *carryEcoResolver) canonicalEco(f models.Finding) string {
	return r.canonicalEcoFor(f, true)
}

func (r *carryEcoResolver) canonicalEcoFor(f models.Finding, allowPrevFallback bool) string {
	canon, _ := r.resolveLegacy(f, allowPrevFallback)
	return canon
}

func (r *carryEcoResolver) resolveLegacy(f models.Finding, allowPrevFallback bool) (string, string) {
	hostVer := ""
	if r != nil {
		hostVer = r.hostVer
	}
	origSnapID := strings.TrimSpace(graphEvidenceString(f.Evidence, "evidence_snapshot_id"))
	if origSnapID == "" {
		origSnapID = strings.TrimSpace(f.SnapshotID)
	}
	candHostVer := ""
	hasSnapDistroVer := false
	if r != nil && origSnapID != "" && r.snapDistroVers != nil {
		if sv, ok := r.snapDistroVers[origSnapID]; ok {
			candHostVer = strings.TrimSpace(sv)
			hasSnapDistroVer = true
		}
	}
	if !hasSnapDistroVer && r != nil && r.prevDistroVer != "" && allowPrevFallback &&
		(r.prevSnapID == "" || origSnapID == "" || origSnapID == r.prevSnapID) {
		candHostVer = r.prevDistroVer
		hasSnapDistroVer = true
	}
	// Leave historical release identity unresolved when an explicit snapshot's release version is unavailable.
	if !hasSnapDistroVer && origSnapID == "" {
		candHostVer = hostVer
	}
	if r != nil && refinedRPMFamily(r.snapDistros[origSnapID]) != "" && graphEvidenceString(f.Evidence, "ecosystem") == "Red Hat" &&
		graphEvidenceString(f.Evidence, "osv_ecosystem") == "" {
		distro := r.snapDistros[origSnapID]
		name := graphEvidenceString(f.Evidence, "package")
		candidates, _ := r.historicalCandidatesFor(name, origSnapID, false)
		if len(candidates) == 1 {
			raw := candidates[0]
			arch := purl.CanonicalArch(graphEvidenceString(f.Evidence, "arch"))
			if raw.Manager == "rpm" && raw.Ecosystem == "Red Hat" && raw.Version == graphEvidenceString(f.Evidence, "version") &&
				(arch == "" || arch == purl.CanonicalArch(raw.Arch)) {
				qualified := normalizedPackageEcosystemForHost(raw, distro, candHostVer)
				return canonicalEvidenceEcoForHost(qualified, candHostVer), qualified
			}
		}
	}
	if eco := findingCanonicalEcoForHost(f.Evidence, r.hostDistro, candHostVer); eco != "" {
		rawEco := strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
		rawEcoOrMgr := rawEco
		if rawEcoOrMgr == "" {
			rawEcoOrMgr = strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
		}
		osvEco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
		if osvEco == "" && ecosystemCanBeThirdPartyDeb(rawEcoOrMgr) {
			tpEco, tpRaw, resolved, unresolved := r.resolveHistoricalThirdParty(f, origSnapID, rawEcoOrMgr, eco, candHostVer, allowPrevFallback)
			if unresolved {
				return "", ""
			}
			if resolved {
				return tpEco, tpRaw
			}
		}
		if osvEco == "" && candHostVer != "" {
			if rawEco == "" {
				if mgr := strings.TrimSpace(graphEvidenceString(f.Evidence, "manager")); mgr != "" {
					return eco, effectivePackageEvidenceEcosystemForHost(models.PackageInfo{Manager: mgr}, r.hostDistro, candHostVer)
				}
			} else if ecosystemNeedsHostVersion(rawEco) {
				if qualified := normalizedPackageEcosystemForHost(models.PackageInfo{Ecosystem: rawEco}, r.hostDistro, candHostVer); qualified != "" && strings.Contains(qualified, ":") {
					return eco, qualified
				}
			}
		}
		return eco, ""
	}
	if r == nil || (f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService) {
		return "", ""
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		return "", ""
	}
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	var cands []models.PackageInfo
	foundInSnap := false
	if origSnapID != "" && r.snapPkgs != nil {
		if pkgs, ok := r.snapPkgs[origSnapID]; ok {
			foundInSnap = true
			if r.snapByNameIdx == nil {
				r.snapByNameIdx = make(map[string]map[string][]models.PackageInfo, len(r.snapPkgs))
			}
			byName, indexed := r.snapByNameIdx[origSnapID]
			if !indexed {
				byName = make(map[string][]models.PackageInfo, len(pkgs))
				for _, p := range pkgs {
					if n := strings.TrimSpace(p.Name); n != "" {
						byName[n] = append(byName[n], p)
					}
				}
				r.snapByNameIdx[origSnapID] = byName
			}
			cands = byName[pkgName]
		}
	}
	if !foundInSnap && allowPrevFallback && len(r.prevPkgs) > 0 && (r.prevSnapID == "" || origSnapID == "" || origSnapID == r.prevSnapID) {
		if !r.prevIndexed {
			r.prevIndexed = true
			r.prevByName = make(map[string][]models.PackageInfo, len(r.prevPkgs))
			for _, p := range r.prevPkgs {
				if n := strings.TrimSpace(p.Name); n != "" {
					r.prevByName[n] = append(r.prevByName[n], p)
				}
			}
		}
		cands = r.prevByName[pkgName]
	}
	if len(cands) > 0 {
		arch := strings.TrimSpace(graphEvidenceString(f.Evidence, "arch"))
		uniqueEco := func(requireArch bool) (string, string, bool) {
			foundCanon := ""
			foundRaw := ""
			for _, p := range cands {
				rawEff := effectivePackageEvidenceEcosystemForHost(p, r.hostDistro, candHostVer)
				if candHostVer != "" && ecosystemNeedsHostVersion(rawEff) {
					if qualified := normalizedPackageEcosystemForHost(models.PackageInfo{Ecosystem: rawEff}, r.hostDistro, candHostVer); qualified != "" && strings.Contains(qualified, ":") {
						rawEff = qualified
					}
				}
				pEco := canonicalEvidenceEcoForHostDistro(rawEff, r.hostDistro, candHostVer)
				if pEco == "" {
					continue
				}
				if pkgVer != "" {
					pVer := strings.TrimSpace(p.Version)
					if pVer != pkgVer && canonicalVersionForCarry(pVer, pEco) != canonicalVersionForCarry(pkgVer, pEco) {
						continue
					}
				}
				if requireArch && purl.CanonicalArch(p.Arch) != purl.CanonicalArch(arch) {
					continue
				}
				if foundCanon == "" {
					foundCanon = pEco
					foundRaw = rawEff
				} else if foundCanon != pEco {
					return "", "", true
				} else if rawEff < foundRaw {
					foundRaw = rawEff
				}
			}
			return foundCanon, foundRaw, false
		}
		if arch != "" {
			if eco, raw, ambiguous := uniqueEco(true); eco != "" || ambiguous {
				return eco, raw
			}
		}
		if eco, raw, ambiguous := uniqueEco(false); eco != "" || ambiguous {
			return eco, raw
		}
	}
	if f.RuleID == RuleCVEPackage {
		hid := strings.TrimSpace(f.HostID)
		if hid == "" {
			hid = r.hostID
		}
		if hid != "" {
			lowerName := strings.ToLower(pkgName)
			if f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, "linux") ||
				f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, "linux", "case:"+pkgName) ||
				(pkgVer != "" && (f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, "linux", "ver:"+pkgVer) ||
					f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, "linux", "case:"+pkgName, "ver:"+pkgVer))) {
				return "linux", "Linux"
			}
		}
	}
	return "", ""
}

func (r *carryEcoResolver) historicalCandidatesFor(pkgName, origSnapID string, allowPrevFallback bool) ([]models.PackageInfo, bool) {
	if r == nil || pkgName == "" {
		return nil, false
	}
	if origSnapID != "" && r.snapPkgs != nil {
		if pkgs, ok := r.snapPkgs[origSnapID]; ok {
			if r.snapByNameIdx == nil {
				r.snapByNameIdx = make(map[string]map[string][]models.PackageInfo, len(r.snapPkgs))
			}
			byName, indexed := r.snapByNameIdx[origSnapID]
			if !indexed {
				byName = make(map[string][]models.PackageInfo, len(pkgs))
				for _, p := range pkgs {
					if n := strings.TrimSpace(p.Name); n != "" {
						byName[n] = append(byName[n], p)
					}
				}
				r.snapByNameIdx[origSnapID] = byName
			}
			return byName[pkgName], true
		}
	}
	if allowPrevFallback && len(r.prevPkgs) > 0 && (r.prevSnapID == "" || origSnapID == "" || origSnapID == r.prevSnapID) {
		if !r.prevIndexed {
			r.prevIndexed = true
			r.prevByName = make(map[string][]models.PackageInfo, len(r.prevPkgs))
			for _, p := range r.prevPkgs {
				if n := strings.TrimSpace(p.Name); n != "" {
					r.prevByName[n] = append(r.prevByName[n], p)
				}
			}
		}
		return r.prevByName[pkgName], true
	}
	return nil, false
}

func (r *carryEcoResolver) originUnresolved(f models.Finding, allowPrevFallback bool) bool {
	if r == nil || (f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService) {
		return false
	}
	if strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem")) != "" {
		return false
	}
	rawEco := strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	if rawEco == "" {
		rawEco = strings.TrimSpace(graphEvidenceString(f.Evidence, "manager"))
	}
	if !ecosystemCanBeThirdPartyDeb(rawEco) {
		return false
	}
	origSnapID := strings.TrimSpace(graphEvidenceString(f.Evidence, "evidence_snapshot_id"))
	if origSnapID == "" {
		origSnapID = strings.TrimSpace(f.SnapshotID)
	}
	candHostVer := r.snapshotDistroVersionFor(origSnapID, allowPrevFallback)
	canonEco := findingCanonicalEco(f.Evidence, candHostVer)
	_, _, _, unresolved := r.resolveHistoricalThirdParty(f, origSnapID, rawEco, canonEco, candHostVer, allowPrevFallback)
	return unresolved
}

func (r *carryEcoResolver) snapshotDistroVersionFor(origSnapID string, allowPrevFallback bool) string {
	if r == nil {
		return ""
	}
	if origSnapID != "" && r.snapDistroVers != nil {
		if sv, ok := r.snapDistroVers[origSnapID]; ok {
			return strings.TrimSpace(sv)
		}
	}
	if r.prevDistroVer != "" && allowPrevFallback && (r.prevSnapID == "" || origSnapID == "" || origSnapID == r.prevSnapID) {
		return r.prevDistroVer
	}
	if origSnapID == "" {
		return r.hostVer
	}
	return ""
}

func (r *carryEcoResolver) resolveHistoricalThirdParty(f models.Finding, origSnapID, rawEco, canonEco, candHostVer string, allowPrevFallback bool) (string, string, bool, bool) {
	if r == nil || (f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService) {
		return "", "", false, false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	cands, hasSnap := r.historicalCandidatesFor(pkgName, origSnapID, allowPrevFallback)
	if !hasSnap {
		if origSnapID != "" {
			return "", "", false, true
		}
		return "", "", false, false
	}
	if len(cands) == 0 {
		return "", "", false, origSnapID != ""
	}
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	arch := strings.TrimSpace(graphEvidenceString(f.Evidence, "arch"))
	qualifiedOfficial := rawEco
	if candHostVer != "" && ecosystemNeedsHostVersion(rawEco) {
		if qualified := normalizedPackageEcosystemForHost(models.PackageInfo{Ecosystem: rawEco}, r.hostDistro, candHostVer); qualified != "" && strings.Contains(qualified, ":") {
			qualifiedOfficial = qualified
		}
	}
	check := func(requireArch bool) (tpCount, offCount int) {
		for _, p := range cands {
			if pkgVer != "" && strings.TrimSpace(p.Version) != pkgVer {
				continue
			}
			if requireArch && purl.CanonicalArch(p.Arch) != purl.CanonicalArch(arch) {
				continue
			}
			pRawEco := strings.TrimSpace(p.Ecosystem)
			if pRawEco != "" {
				pRawCanon := canonicalEvidenceEcoForHostDistro(pRawEco, r.hostDistro, candHostVer)
				if !strings.EqualFold(pRawEco, rawEco) && pRawCanon != canonEco {
					continue
				}
			} else if !ecosystemCanBeThirdPartyDeb(p.Manager) {
				continue
			}
			if models.IsThirdPartyDebPackage(p) {
				tpCount++
			} else {
				offCount++
			}
		}
		return tpCount, offCount
	}
	if arch != "" {
		if tpCount, offCount := check(true); tpCount+offCount > 0 {
			if tpCount > 0 && offCount > 0 {
				return "", "", false, true
			}
			if tpCount > 0 {
				return strings.ToLower(models.EcosystemThirdParty), models.EcosystemThirdParty, true, false
			}
			return canonEco, qualifiedOfficial, true, false
		}
	}
	if tpCount, offCount := check(false); tpCount+offCount > 0 {
		if tpCount > 0 && offCount > 0 {
			return "", "", false, true
		}
		if tpCount > 0 {
			return strings.ToLower(models.EcosystemThirdParty), models.EcosystemThirdParty, true, false
		}
		return canonEco, qualifiedOfficial, true, false
	}
	return "", "", false, origSnapID != ""
}

func effectivePackageEvidenceEcosystemForHost(p models.PackageInfo, hostDistro, hostVer string) string {
	if models.IsThirdPartyDebPackage(p) {
		return models.EcosystemThirdParty
	}
	if eco := strings.TrimSpace(p.Ecosystem); eco != "" {
		if (hostDistro != "" || hostVer != "") && !strings.Contains(eco, ":") &&
			(ecosystemNeedsHostVersion(eco) || canonicalDistroEcosystemForHostManager(eco, hostDistro) != "") {
			if normalized := normalizedPackageEcosystemForHost(p, hostDistro, hostVer); normalized != "" {
				return normalized
			}
		}
		return eco
	}
	norm := p
	if strings.TrimSpace(norm.Manager) != "" {
		if models.IsThirdPartyDebPackage(norm) {
			norm.Ecosystem = models.EcosystemThirdParty
		} else if hostDistro != "" || hostVer != "" {
			if normalized := normalizedPackageEcosystemForHost(norm, hostDistro, hostVer); normalized != "" {
				norm.Ecosystem = normalized
			}
		}
	}
	return strings.TrimSpace(osvEcosystem(norm))
}

func findingCanonicalEco(evidence map[string]any, hostVer string) string {
	return findingCanonicalEcoForHost(evidence, "", hostVer)
}

func findingCanonicalEcoForHost(evidence map[string]any, hostDistro, hostVer string) string {
	eco := strings.TrimSpace(graphEvidenceString(evidence, "ecosystem"))
	osvEco := strings.TrimSpace(graphEvidenceString(evidence, "osv_ecosystem"))
	if osvEco != "" && (eco == "" || strings.EqualFold(osvEco, models.EcosystemThirdParty) || (ecosystemNeedsHostVersion(eco) && strings.Contains(osvEco, ":"))) {
		eco = osvEco
	}
	if eco == "" {
		if mgr := strings.TrimSpace(graphEvidenceString(evidence, "manager")); mgr != "" {
			if hostDistro != "" {
				eco = effectivePackageEvidenceEcosystemForHost(models.PackageInfo{Manager: mgr}, hostDistro, hostVer)
			} else {
				eco = effectivePackageEvidenceEcosystem(models.PackageInfo{Manager: mgr}, hostVer)
			}
		}
	}
	return canonicalEvidenceEcoForHostDistro(eco, hostDistro, hostVer)
}

func cvePackageSameNameAndEco(a, b models.Finding, ecoResolver *carryEcoResolver) bool {
	if a.RuleID != RuleCVEPackage || b.RuleID != RuleCVEPackage {
		return false
	}
	pkgA := strings.TrimSpace(graphEvidenceString(a.Evidence, "package"))
	pkgB := strings.TrimSpace(graphEvidenceString(b.Evidence, "package"))
	if pkgA == "" || pkgB == "" || pkgA != pkgB {
		return false
	}
	return ecoResolver.canonicalEcoCurrent(a) == ecoResolver.canonicalEco(b)
}

func cveFingerprintProvesNonEmptyEco(unknown, known models.Finding, knownEco string, ecoResolver *carryEcoResolver) bool {
	if unknown.RuleID != RuleCVEPackage || known.RuleID != RuleCVEPackage || unknown.Fingerprint == "" || knownEco == "" {
		return false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(unknown.Evidence, "package"))
	if pkgName == "" {
		return false
	}
	hid := strings.TrimSpace(unknown.HostID)
	if hid == "" {
		hid = strings.TrimSpace(known.HostID)
	}
	if hid == "" && ecoResolver != nil {
		hid = ecoResolver.hostID
	}
	if hid == "" {
		return false
	}
	lowerName := strings.ToLower(pkgName)
	ver := strings.TrimSpace(graphEvidenceString(unknown.Evidence, "version"))
	rawKnown := strings.ToLower(strings.TrimSpace(graphEvidenceString(known.Evidence, "ecosystem")))
	headKnown, _, _ := strings.Cut(knownEco, ":")
	for _, candEco := range []string{knownEco, rawKnown, headKnown} {
		if candEco == "" {
			continue
		}
		if unknown.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco) ||
			unknown.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName) ||
			(ver != "" && (unknown.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "ver:"+ver) ||
				unknown.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver))) {
			return true
		}
	}
	return false
}

func cvePackageIdentityConflict(a, b models.Finding, ecoResolver *carryEcoResolver) bool {
	if a.RuleID != RuleCVEPackage || b.RuleID != RuleCVEPackage {
		return false
	}
	pkgA := strings.TrimSpace(graphEvidenceString(a.Evidence, "package"))
	pkgB := strings.TrimSpace(graphEvidenceString(b.Evidence, "package"))
	if pkgA != "" && pkgB != "" && strings.EqualFold(pkgA, pkgB) && pkgA != pkgB {
		return true
	}
	if ecoResolver.originUnresolved(b, true) {
		return true
	}
	ecoA := ecoResolver.canonicalEcoCurrent(a)
	ecoB := ecoResolver.canonicalEco(b)
	if ecoA != ecoB {
		switch {
		case ecoA != "" && ecoB != "":
			return true
		case ecoA != "" && !cveFingerprintProvesNonEmptyEco(b, a, ecoA, ecoResolver):
			return true
		case ecoB != "" && !cveFingerprintProvesNonEmptyEco(a, b, ecoB, ecoResolver):
			return true
		}
	}
	canonEco := ecoA
	if canonEco == "" {
		canonEco = ecoB
	}
	verA := canonicalVersionForCarry(graphEvidenceString(a.Evidence, "version"), canonEco)
	verB := canonicalVersionForCarry(graphEvidenceString(b.Evidence, "version"), canonEco)
	return verA != "" && verB != "" && verA != verB
}

func effectivePackageEvidenceEcosystem(p models.PackageInfo, hostVer string) string {
	if models.IsThirdPartyDebPackage(p) {
		return models.EcosystemThirdParty
	}
	if eco := strings.TrimSpace(p.Ecosystem); eco != "" {
		return eco
	}
	norm := p
	if strings.TrimSpace(norm.Manager) != "" {
		if models.IsThirdPartyDebPackage(norm) {
			norm.Ecosystem = models.EcosystemThirdParty
		} else if hostVer != "" {
			if normalized := normalizedPackageEcosystem(norm, hostVer); normalized != "" {
				norm.Ecosystem = normalized
			}
		}
	}
	return strings.TrimSpace(osvEcosystem(norm))
}

type carryNameEcoKey struct{ pkg, eco string }
type carryNameVerEcoKey struct{ pkg, ver, eco string }

type carryNameVerKey struct{ name, ver string }

type carryInstalledIndex struct {
	untrustedHostPackages     map[string][]models.PackageInfo
	versionsByNameEco         map[carryNameEcoKey]map[string]struct{}
	archesByNameEco           map[carryNameEcoKey]map[string]struct{}
	archesByNameVerEco        map[carryNameVerEcoKey]map[string]struct{}
	incompleteByCanon         map[osvPackageKey]struct{}
	incompleteByNameEco       map[carryNameEcoKey]bool
	incompleteByNameLookupEco map[carryNameEcoKey]bool
	incompleteByNameVerEco    map[carryNameVerEcoKey]bool
	incompleteEcosByName      map[string]map[string]struct{}
	unevaluatedByNameEco      map[carryNameEcoKey]bool
	unevaluatedByNameVerEco   map[carryNameVerEcoKey]bool
	unevaluatedByNameVer      map[carryNameVerKey]bool
	unevaluatedEcosByName     map[string]map[string]struct{}
}

func newCarryInstalledIndex(pkgs []models.PackageInfo, incompletePkgs, unevaluatedPkgs map[string]struct{}, host models.Host, facts models.SnapshotFacts, hostVer string) carryInstalledIndex {
	idx := carryInstalledIndex{
		versionsByNameEco:  make(map[carryNameEcoKey]map[string]struct{}, len(pkgs)),
		archesByNameEco:    make(map[carryNameEcoKey]map[string]struct{}, len(pkgs)),
		archesByNameVerEco: make(map[carryNameVerEcoKey]map[string]struct{}, len(pkgs)),
	}
	if len(incompletePkgs) > 0 {
		idx.incompleteByCanon = buildIncompleteCanonIndexForHost(incompletePkgs, host, facts)
		idx.incompleteByNameEco = make(map[carryNameEcoKey]bool)
		idx.incompleteByNameLookupEco = make(map[carryNameEcoKey]bool)
		idx.incompleteByNameVerEco = make(map[carryNameVerEcoKey]bool)
		idx.incompleteEcosByName = make(map[string]map[string]struct{})
	}
	if len(unevaluatedPkgs) > 0 {
		idx.unevaluatedByNameEco = make(map[carryNameEcoKey]bool)
		idx.unevaluatedByNameVerEco = make(map[carryNameVerEcoKey]bool)
		idx.unevaluatedByNameVer = make(map[carryNameVerKey]bool)
		idx.unevaluatedEcosByName = make(map[string]map[string]struct{})
	}
	hostDistro := osvHostDistro(host, facts)
	for _, p := range pkgs {
		name := strings.TrimSpace(p.Name)
		ver := strings.TrimSpace(p.Version)
		if name == "" {
			continue
		}
		pEffEco := effectivePackageEvidenceEcosystemForHost(p, hostDistro, hostVer)
		eco := canonicalEvidenceEcoForHostDistro(pEffEco, hostDistro, hostVer)
		canonVer := canonicalVersionForCarry(ver, eco)
		k := carryNameEcoKey{name, eco}
		if ver != "" {
			if idx.versionsByNameEco[k] == nil {
				idx.versionsByNameEco[k] = make(map[string]struct{}, 1)
			}
			idx.versionsByNameEco[k][canonVer] = struct{}{}
		}
		if a := purl.CanonicalArch(p.Arch); a != "" {
			if idx.archesByNameEco[k] == nil {
				idx.archesByNameEco[k] = make(map[string]struct{}, 1)
			}
			idx.archesByNameEco[k][a] = struct{}{}
			vk := carryNameVerEcoKey{name, canonVer, eco}
			if idx.archesByNameVerEco[vk] == nil {
				idx.archesByNameVerEco[vk] = make(map[string]struct{}, 1)
			}
			idx.archesByNameVerEco[vk][a] = struct{}{}
		}
		if len(incompletePkgs) > 0 {
			failed := false
			lookupPkg := p
			if _, ok := incompletePkgs[OSVPackageCacheKey(p)]; ok {
				failed = true
			} else if _, ok := idx.incompleteByCanon[osvCanonUnmatchedKey(osvEcosystem(p), p.Name, p.Version)]; ok {
				failed = true
			} else if (hostDistro != "" || hostVer != "") && !models.IsThirdPartyDebPackage(p) {
				if normalized := normalizedPackageEcosystemForHost(p, hostDistro, hostVer); normalized != "" {
					np := p
					np.Ecosystem = normalized
					if _, ok := incompletePkgs[OSVPackageCacheKey(np)]; ok {
						failed = true
						lookupPkg = np
					} else if _, ok := idx.incompleteByCanon[osvCanonUnmatchedKey(osvEcosystem(np), np.Name, np.Version)]; ok {
						failed = true
						lookupPkg = np
					}
				}
			}
			if failed {
				idx.incompleteByNameEco[k] = true
				idx.incompleteByNameVerEco[carryNameVerEcoKey{name, canonVer, eco}] = true
				if idx.incompleteEcosByName[name] == nil {
					idx.incompleteEcosByName[name] = make(map[string]struct{}, 1)
				}
				idx.incompleteEcosByName[name][eco] = struct{}{}
				lookupEco := canonicalEvidenceEcoForHostDistro(osvEcosystem(lookupPkg), hostDistro, hostVer)
				idx.incompleteByNameLookupEco[carryNameEcoKey{name, lookupEco}] = true
			}
		}
		if len(unevaluatedPkgs) > 0 {
			uneval := false
			if _, ok := unevaluatedPkgs[OSVPackageCacheKey(p)]; ok {
				uneval = true
			} else if models.IsThirdPartyDebPackage(p) {
				tp := p
				tp.Ecosystem = models.EcosystemThirdParty
				if _, ok := unevaluatedPkgs[OSVPackageCacheKey(tp)]; ok {
					uneval = true
				}
			} else if hostDistro != "" || hostVer != "" {
				if normalized := normalizedPackageEcosystemForHost(p, hostDistro, hostVer); normalized != "" {
					np := p
					np.Ecosystem = normalized
					if _, ok := unevaluatedPkgs[OSVPackageCacheKey(np)]; ok {
						uneval = true
					}
				}
			}
			if uneval {
				idx.unevaluatedByNameEco[k] = true
				idx.unevaluatedByNameVerEco[carryNameVerEcoKey{name, canonVer, eco}] = true
				idx.unevaluatedByNameVer[carryNameVerKey{name, ver}] = true
				if canonVer != ver {
					idx.unevaluatedByNameVer[carryNameVerKey{name, canonVer}] = true
				}
				if idx.unevaluatedEcosByName[name] == nil {
					idx.unevaluatedEcosByName[name] = make(map[string]struct{}, 1)
				}
				idx.unevaluatedEcosByName[name][eco] = struct{}{}
			}
		}
	}
	return idx
}

func (idx carryInstalledIndex) hasFindingVersion(f models.Finding, ecoResolver *carryEcoResolver) bool {
	return idx.hasFindingVersionFor(f, ecoResolver, true)
}

func (idx carryInstalledIndex) hasFindingVersionFor(f models.Finding, ecoResolver *carryEcoResolver, allowPrevFallback bool) bool {
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if pkgName == "" || pkgVer == "" {
		return false
	}
	eco := ecoResolver.canonicalEcoFor(f, allowPrevFallback)
	_, ok := idx.versionsByNameEco[carryNameEcoKey{pkgName, eco}][canonicalVersionForCarry(pkgVer, eco)]
	return ok
}

func (idx carryInstalledIndex) hasIncompleteForFindingVersion(f models.Finding, ecoResolver *carryEcoResolver) bool {
	if len(idx.incompleteByNameVerEco) == 0 {
		return false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if pkgName == "" || pkgVer == "" {
		return false
	}
	eco := ecoResolver.canonicalEco(f)
	return idx.incompleteByNameVerEco[carryNameVerEcoKey{pkgName, canonicalVersionForCarry(pkgVer, eco), eco}]
}

func (idx carryInstalledIndex) findingVersionCount(f models.Finding, ecoResolver *carryEcoResolver) int {
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		return 0
	}
	eco := ecoResolver.canonicalEcoCurrent(f)
	return len(idx.versionsByNameEco[carryNameEcoKey{pkgName, eco}])
}

func (idx carryInstalledIndex) findingVersionCountFor(f models.Finding, ecoResolver *carryEcoResolver, allowPrevFallback bool) int {
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		return 0
	}
	eco := ecoResolver.canonicalEcoFor(f, allowPrevFallback)
	return len(idx.versionsByNameEco[carryNameEcoKey{pkgName, eco}])
}

func (idx carryInstalledIndex) hasUnevaluatedForFindingVersion(f models.Finding, ecoResolver *carryEcoResolver) bool {
	if len(idx.unevaluatedByNameVerEco) == 0 {
		return false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	pkgVer := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if pkgName == "" || pkgVer == "" {
		return false
	}
	eco := ecoResolver.canonicalEco(f)
	return idx.unevaluatedByNameVerEco[carryNameVerEcoKey{pkgName, canonicalVersionForCarry(pkgVer, eco), eco}]
}

func (idx carryInstalledIndex) hasUnevaluatedForNameEco(pkgName, eco, hostVer string) bool {
	if len(idx.unevaluatedByNameEco) == 0 {
		return false
	}
	return idx.unevaluatedByNameEco[carryNameEcoKey{strings.TrimSpace(pkgName), canonicalEvidenceEcoForHost(eco, hostVer)}]
}

func (idx carryInstalledIndex) hasUnevaluatedForNameCanonEco(pkgName, canonEco string) bool {
	if len(idx.unevaluatedByNameEco) == 0 || canonEco == "" {
		return false
	}
	return idx.unevaluatedByNameEco[carryNameEcoKey{strings.TrimSpace(pkgName), canonEco}]
}

func (idx carryInstalledIndex) hasIncompleteForNameEco(pkgName, eco, hostVer string) bool {
	if len(idx.incompleteByNameEco) == 0 {
		return false
	}
	return idx.incompleteByNameEco[carryNameEcoKey{strings.TrimSpace(pkgName), canonicalEvidenceEcoForHost(eco, hostVer)}]
}

func (idx carryInstalledIndex) hasIncompleteForNameCanonEco(pkgName, canonEco string) bool {
	if len(idx.incompleteByNameEco) == 0 || canonEco == "" {
		return false
	}
	return idx.incompleteByNameEco[carryNameEcoKey{strings.TrimSpace(pkgName), canonEco}]
}

func (idx carryInstalledIndex) hasIncompleteForNameLookupEco(pkgName, lookupEco, hostVer string) bool {
	if len(idx.incompleteByNameLookupEco) == 0 {
		return false
	}
	return idx.incompleteByNameLookupEco[carryNameEcoKey{strings.TrimSpace(pkgName), canonicalEvidenceEcoForHost(lookupEco, hostVer)}]
}

func (idx carryInstalledIndex) hasIncompleteForNameLookupCanonEco(pkgName, canonEco string) bool {
	if len(idx.incompleteByNameLookupEco) == 0 || canonEco == "" {
		return false
	}
	return idx.incompleteByNameLookupEco[carryNameEcoKey{strings.TrimSpace(pkgName), canonEco}]
}

func cveFingerprintEcoCandidates(eco, hostVer string) [3]string {
	var out [3]string
	n := 0
	add := func(cand string) {
		for i := 0; i < n; i++ {
			if out[i] == cand {
				return
			}
		}
		if n < len(out) {
			out[n] = cand
			n++
		}
	}
	rawLower := strings.ToLower(strings.TrimSpace(eco))
	canonLower := canonicalEvidenceEcoForHost(eco, hostVer)
	if rawLower != "" {
		add(rawLower)
	}
	if canonLower != "" {
		add(canonLower)
	}
	add("")
	return out
}

func cveFindingVersionDisambiguated(f models.Finding, hostID, hostVer string) bool {
	if evidenceBool(f.Evidence, "version_disambiguated") {
		return true
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	ver := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	if pkgName == "" || ver == "" {
		return false
	}
	hid := strings.TrimSpace(f.HostID)
	if hid == "" {
		hid = strings.TrimSpace(hostID)
	}
	eco := graphEvidenceString(f.Evidence, "ecosystem")
	if strings.TrimSpace(eco) == "" {
		eco = graphEvidenceString(f.Evidence, "osv_ecosystem")
	}
	lowerName := strings.ToLower(pkgName)
	rawLower := strings.ToLower(strings.TrimSpace(eco))
	canonLower := canonicalEvidenceEcoForHost(eco, hostVer)
	cands := cveFingerprintEcoCandidates(eco, hostVer)
	for i, candEco := range cands {
		if i > 0 && candEco == "" && cands[i-1] == "" {
			continue
		}
		if f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "ver:"+ver) ||
			f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver) {
			return true
		}
		if rawLower != "" && (f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "ver:"+ver, "eco:"+rawLower) ||
			f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver, "eco:"+rawLower)) {
			return true
		}
		if canonLower != "" && canonLower != rawLower && (f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "ver:"+ver, "eco:"+canonLower) ||
			f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver, "eco:"+canonLower)) {
			return true
		}
	}
	return false
}

func suppressedHistoryConflict(emitted, hist models.Finding, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver) bool {
	if emitted.RuleID == RuleToxicPublicService && hist.RuleID == RuleToxicPublicService {
		eEco := ecoResolver.canonicalEcoCurrent(emitted)
		hEco := ecoResolver.canonicalEcoFor(hist, false)
		if ecoResolver.originUnresolved(hist, false) ||
			(eEco != "" && hEco != "" && eEco != hEco) ||
			(eEco != "" && hEco == "" && eEco != "linux") ||
			(eEco == "" && hEco != "" && hEco != "linux") {
			return true
		}
		pkgA := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
		pkgB := strings.TrimSpace(graphEvidenceString(hist.Evidence, "package"))
		if pkgA != "" && pkgB != "" && pkgA != pkgB {
			return true
		}
		eArches := findingArchSetResolved(emitted, installedIdx, ecoResolver, true, false)
		hArches := findingArchSetResolved(hist, installedIdx, ecoResolver, false, false)
		if archSetsConflict(eArches, hArches) {
			return true
		}
		return false
	}
	if emitted.RuleID != RuleCVEPackage || hist.RuleID != RuleCVEPackage {
		return false
	}
	pkgA := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "package"))
	pkgB := strings.TrimSpace(graphEvidenceString(hist.Evidence, "package"))
	eEco := ecoResolver.canonicalEcoCurrent(emitted)
	hEco := ecoResolver.canonicalEcoFor(hist, false)
	if pkgA == "" || pkgB == "" || pkgA != pkgB || eEco != hEco {
		return true
	}
	eArches := findingArchSetResolved(emitted, installedIdx, ecoResolver, true, false)
	hArches := findingArchSetResolved(hist, installedIdx, ecoResolver, false, false)
	if archSetsConflict(eArches, hArches) {
		return true
	}
	eVer := strings.TrimSpace(graphEvidenceString(emitted.Evidence, "version"))
	hVer := strings.TrimSpace(graphEvidenceString(hist.Evidence, "version"))
	if eVer == "" || hVer == "" || canonicalVersionForCarry(eVer, eEco) == canonicalVersionForCarry(hVer, eEco) {
		return false
	}
	hostID, hostVer := "", ""
	if ecoResolver != nil {
		hostID, hostVer = ecoResolver.hostID, ecoResolver.hostVer
	}
	if cveFindingVersionDisambiguated(hist, hostID, hostVer) ||
		ecoResolver.findingHistoricalVersionCount(hist, false) > 1 ||
		ecoResolver.prevVersionCount(pkgA, eEco) > 1 {
		return true
	}
	return installedIdx.hasFindingVersionFor(hist, ecoResolver, false) || installedIdx.findingVersionCount(emitted, ecoResolver) != 1
}

func cveCaseDisambiguatedFingerprint(f models.Finding, hostID, hostVer string) (string, bool) {
	if evidenceBool(f.Evidence, "case_disambiguated") {
		return f.Fingerprint, false
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		return f.Fingerprint, false
	}
	hid := strings.TrimSpace(f.HostID)
	if hid == "" {
		hid = strings.TrimSpace(hostID)
	}
	ver := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	eco := graphEvidenceString(f.Evidence, "ecosystem")
	if strings.TrimSpace(eco) == "" {
		eco = graphEvidenceString(f.Evidence, "osv_ecosystem")
	}
	lowerName := strings.ToLower(pkgName)
	cands := cveFingerprintEcoCandidates(eco, hostVer)
	rawLower := strings.ToLower(strings.TrimSpace(eco))
	canonLower := canonicalEvidenceEcoForHost(eco, hostVer)
	for i, candEco := range cands {
		if i > 0 && candEco == "" && cands[i-1] == "" {
			continue
		}
		if f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco) {
			return Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName), true
		}
		if rawLower != "" && f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "eco:"+rawLower) {
			return Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "eco:"+rawLower), true
		}
		if canonLower != "" && canonLower != rawLower && f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "eco:"+canonLower) {
			return Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "eco:"+canonLower), true
		}
		if ver != "" {
			if f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "ver:"+ver) {
				return Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver), true
			}
			if rawLower != "" && f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "ver:"+ver, "eco:"+rawLower) {
				return Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver, "eco:"+rawLower), true
			}
			if canonLower != "" && canonLower != rawLower && f.Fingerprint == Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "ver:"+ver, "eco:"+canonLower) {
				return Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver, "eco:"+canonLower), true
			}
		}
	}
	return Fingerprint(hid, RuleCVEPackage, f.Fingerprint, "case:"+pkgName), true
}

func rekeyedCVEFingerprint(f models.Finding, hostID, hostVer string, occupied map[string]struct{}) (string, bool) {
	hid := strings.TrimSpace(f.HostID)
	if hid == "" {
		hid = strings.TrimSpace(hostID)
	}
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	ver := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	rawEco := graphEvidenceString(f.Evidence, "ecosystem")
	if strings.TrimSpace(rawEco) == "" {
		rawEco = graphEvidenceString(f.Evidence, "osv_ecosystem")
	}
	eco := strings.ToLower(strings.TrimSpace(rawEco))
	lowerName := strings.ToLower(pkgName)
	unused := func(cand string) bool {
		_, used := occupied[cand]
		return !used
	}
	if pkgName != "" && ver != "" {
		cands := cveFingerprintEcoCandidates(rawEco, hostVer)
		for i, candEco := range cands {
			if i > 0 && candEco == "" && cands[i-1] == "" {
				continue
			}
			if Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco) == f.Fingerprint {
				if cand := Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver); unused(cand) {
					return cand, true
				}
			}
			if Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName) == f.Fingerprint {
				if cand := Fingerprint(hid, RuleCVEPackage, "package", lowerName, candEco, "case:"+pkgName, "ver:"+ver); unused(cand) {
					return cand, true
				}
			}
		}
	}
	arch := strings.ToLower(strings.TrimSpace(graphEvidenceString(f.Evidence, "arch")))
	baseParts := []string{hid, RuleCVEPackage, f.Fingerprint, "case:" + pkgName, "ver:" + ver, "eco:" + eco}
	if arch != "" {
		baseParts = append(baseParts, "arch:"+arch)
	} else if arches := findingEvidenceArches(f.Evidence); len(arches) > 0 {
		baseParts = append(baseParts, "arches:"+strings.Join(arches, ","))
	}
	cand := Fingerprint(baseParts...)
	for i := 1; ; i++ {
		if unused(cand) {
			return cand, true
		}
		cand = Fingerprint(append(append([]string(nil), baseParts...), strconv.Itoa(i))...)
	}
}

func rekeyedToxicServiceFingerprint(f models.Finding, hostID, hostVer string, occupied map[string]struct{}) string {
	hid := strings.TrimSpace(f.HostID)
	if hid == "" {
		hid = strings.TrimSpace(hostID)
	}
	ver := strings.TrimSpace(graphEvidenceString(f.Evidence, "version"))
	pkgName := strings.TrimSpace(graphEvidenceString(f.Evidence, "package"))
	if pkgName == "" {
		pkgName = strings.TrimSpace(f.Service)
	}
	eco := strings.TrimSpace(graphEvidenceString(f.Evidence, "osv_ecosystem"))
	if eco == "" {
		eco = strings.TrimSpace(graphEvidenceString(f.Evidence, "ecosystem"))
	}
	canonEco := canonicalEvidenceEcoForHost(eco, hostVer)
	arch := strings.ToLower(strings.TrimSpace(graphEvidenceString(f.Evidence, "arch")))
	parts := []string{hid, RuleToxicPublicService, f.Fingerprint, "ver:" + ver}
	if pkgName != "" {
		parts = append(parts, "pkg:"+pkgName)
	}
	if canonEco != "" {
		parts = append(parts, "eco:"+canonEco)
	}
	if arch != "" {
		parts = append(parts, "arch:"+arch)
	} else if arches := findingEvidenceArches(f.Evidence); len(arches) > 0 {
		parts = append(parts, "arches:"+strings.Join(arches, ","))
	}
	cand := Fingerprint(parts...)
	for i := 1; ; i++ {
		if _, used := occupied[cand]; !used {
			return cand
		}
		cand = Fingerprint(append(append([]string(nil), parts...), strconv.Itoa(i))...)
	}
}

func cloneCarriedFinding(prev models.Finding) models.Finding {
	out := prev
	evidence := make(map[string]any, len(prev.Evidence)+3)
	for key, value := range prev.Evidence {
		evidence[key] = value
	}
	evidence["evidence_carried_forward"] = true
	evidence["evidence_unverified"] = true
	out.Evidence = evidence
	out.CVEIDs = append([]string(nil), prev.CVEIDs...)
	out.Controls = append([]string(nil), prev.Controls...)
	out.ToxicFactors = append([]string(nil), prev.ToxicFactors...)
	if prev.Suppression != nil {
		suppression := *prev.Suppression
		out.Suppression = &suppression
	}
	qualifyCarriedFindingClaims(&out)
	return out
}

func qualifyCarriedFindingClaims(f *models.Finding) {
	if f == nil {
		return
	}
	alreadyQualified := func(s string) bool {
		l := strings.ToLower(s)
		return strings.Contains(l, "carried") || strings.Contains(l, "unverified") || strings.Contains(l, "previously observed") || strings.Contains(l, "previously appeared")
	}
	switch f.RuleID {
	case RuleExposurePublicPort, RuleExposureSensitive:
		if !alreadyQualified(f.Title) {
			switch {
			case strings.Contains(f.Title, "exposed to the internet"):
				f.Title = strings.Replace(f.Title, "exposed to the internet", "previously observed exposed (unverified carried evidence)", 1)
			case strings.Contains(f.Title, "exposed on "):
				f.Title = strings.Replace(f.Title, "exposed on ", "previously observed exposed on ", 1) + " (unverified carried evidence)"
			default:
				f.Title += " (unverified carried evidence)"
			}
		}
		if !alreadyQualified(f.Description) {
			desc := strings.Replace(f.Description, "is reachable from the internet", "was previously observed reachable (carried-forward evidence; current listener and firewall state unverified)", 1)
			desc = strings.Replace(desc, "is reachable on ", "was previously observed reachable on ", 1)
			desc = strings.Replace(desc, "is bound publicly on ", "was previously observed bound publicly on ", 1)
			desc = strings.Replace(desc, "is bound on ", "was previously observed bound on ", 1)
			if !alreadyQualified(desc) {
				desc += " (carried-forward evidence; current state unverified)."
			}
			f.Description = desc
		}
	case RuleExposureFirewalled:
		if !alreadyQualified(f.Title) {
			switch {
			case strings.Contains(f.Title, "is blocked by the host firewall"):
				f.Title = strings.Replace(f.Title, "is blocked by the host firewall", "previously appeared blocked by the host firewall (unverified carried evidence)", 1)
			case strings.Contains(f.Title, "is restricted by the host firewall"):
				f.Title = strings.Replace(f.Title, "is restricted by the host firewall", "previously appeared restricted by the host firewall (unverified carried evidence)", 1)
			default:
				f.Title += " (unverified carried evidence)"
			}
		}
		if !alreadyQualified(f.Description) {
			desc := strings.Replace(f.Description, " listens on ", " was previously observed on ", 1)
			desc = strings.Replace(desc, "the host firewall blocks or restricts inbound access", "prior firewall rules appeared to block or restrict inbound access, but current port or firewall evidence is unverified", 1)
			if !alreadyQualified(desc) {
				desc += " (carried-forward evidence; current state unverified)."
			}
			f.Description = desc
		}
	case RuleToxicPublicService, RuleToxicPublicSSH, RuleToxicPublicDocker:
		if !alreadyQualified(f.Title) {
			switch {
			case strings.HasPrefix(f.Title, "Internet-exposed "):
				f.Title = "Previously observed exposed " + strings.TrimPrefix(f.Title, "Internet-exposed ") + " (unverified carried evidence)"
			case strings.HasPrefix(f.Title, "Network-exposed "):
				f.Title = "Previously observed exposed " + strings.TrimPrefix(f.Title, "Network-exposed ") + " (unverified carried evidence)"
			default:
				f.Title += " (unverified carried evidence)"
			}
		}
		if !alreadyQualified(f.Description) {
			desc := strings.Replace(f.Description, "is reachable from the internet", "was previously observed reachable (carried-forward evidence; current state unverified)", 1)
			desc = strings.Replace(desc, "is reachable on ", "was previously observed reachable on ", 1)
			desc = strings.Replace(desc, "is exposed on ", "was previously observed exposed on ", 1)
			if !alreadyQualified(desc) {
				desc += " (carried-forward evidence; current state unverified)."
			}
			f.Description = desc
		}
	}
}

func cloneCarriedFindingWithEco(prev models.Finding, installedIdx carryInstalledIndex, ecoResolver *carryEcoResolver) models.Finding {
	carried := cloneCarriedFinding(prev)
	if prev.RuleID == RuleCVEPackage || prev.RuleID == RuleToxicPublicService {
		if _, rawEco := ecoResolver.resolveLegacy(prev, true); rawEco != "" {
			carried.Evidence["osv_ecosystem"] = rawEco
		}
	}
	if prev.RuleID == RuleCVEPackage && !evidenceBool(carried.Evidence, "version_disambiguated") {
		pName := strings.TrimSpace(graphEvidenceString(prev.Evidence, "package"))
		pEco := ecoResolver.canonicalEco(prev)
		if pName != "" && pEco != "" && (installedIdx.findingVersionCountFor(prev, ecoResolver, true) > 1 || ecoResolver.findingHistoricalVersionCount(prev, true) > 1) {
			carried.Evidence["version_disambiguated"] = true
		}
	}
	return carried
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
	SkipAttackSurface  bool
	SkipDrift          bool
	SkipFIM            bool
	ReferenceNow       time.Time
	IngestReferenceNow time.Time
	CarriedCollectors  map[string]bool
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
	freshNow := opts.ReferenceNow
	if freshNow.IsZero() {
		freshNow = now
	}
	if snap.CreatedAt.IsZero() || (!opts.IngestReferenceNow.IsZero() && opts.IngestReferenceNow.Before(snap.CreatedAt)) {
		snap.CreatedAt = opts.IngestReferenceNow
	}
	observedAt := snap.CollectedAt
	if observedAt.IsZero() {
		observedAt = snap.CreatedAt
	}
	if observedAt.IsZero() {
		observedAt = freshNow
	}
	facts := snap.Facts
	hostname := host.Hostname
	idx := newSnapshotIndex(facts, true)
	var reachIdx *reachabilityIndex
	if hostname == "" {
		hostname = facts.Host.Hostname
	}
	findings := make([]models.Finding, 0)

	collectorCarriedSource := func(col string) (bool, string, time.Time) {
		if raw, ok := facts.RawCollectorReport(col); ok && raw.Observation != nil {
			if srcID, srcAt, isCarried := models.ParseCarriedInventoryDetail(raw.Observation.Detail); isCarried {
				if srcID == "" && prev != nil {
					srcID = prev.ID
				}
				if srcAt.IsZero() && prev != nil {
					srcAt = prev.CollectedAt
					if srcAt.IsZero() {
						srcAt = prev.CreatedAt
					}
				}
				return true, srcID, srcAt
			}
			if raw.Observation.Detail == "downgraded_legacy_snapshot" {
				return false, "", time.Time{}
			}
		}
		if opts.CarriedCollectors != nil && opts.CarriedCollectors[col] {
			if prev != nil {
				prevAt := prev.CollectedAt
				if prevAt.IsZero() {
					prevAt = prev.CreatedAt
				}
				if prevRep, ok := prev.Facts.RawCollectorReport(col); ok && !prevRep.CollectedAt.IsZero() {
					prevAt = prevRep.CollectedAt
				}
				return true, prev.ID, prevAt
			}
			return true, "", time.Time{}
		}
		return false, "", time.Time{}
	}
	collectorIsCarried := func(col string) bool {
		ok, _, _ := collectorCarriedSource(col)
		return ok
	}
	collectorIsDowngraded := func(col string) bool {
		if raw, ok := facts.RawCollectorReport(col); ok && raw.Observation != nil && raw.Observation.Detail == "downgraded_legacy_snapshot" {
			return true
		}
		return false
	}
	ingestNow := snap.CreatedAt
	collectorFreshForAnalysis := func(col string) bool {
		if collectorIsCarried(col) || collectorIsDowngraded(col) {
			return false
		}
		return triagePositiveCollectorFresh(facts, &snap, col, freshNow)
	}
	portsFreshForAnalysis := collectorFreshForAnalysis("ports")
	pkgsFreshForAnalysis := collectorFreshForAnalysis("packages")
	dockerFreshForAnalysis := collectorFreshForAnalysis("docker")
	loadedLibsFreshForAnalysis := collectorFreshForAnalysis("loaded_libraries")
	exposureCarried := make(map[string]bool, 7)
	for _, col := range []string{"host", "firewall", "ports", "packages", "docker", "loaded_libraries", "stale_libraries"} {
		if collectorIsCarried(col) || collectorIsDowngraded(col) || (opts.CarriedCollectors != nil && opts.CarriedCollectors[col]) {
			exposureCarried[col] = true
		}
	}
	runtimeCarried := make(map[string]bool, 3)
	for _, col := range []string{"processes", "services", "ports"} {
		if !collectorFreshForAnalysis(col) {
			runtimeCarried[col] = true
		}
	}
	hostRuntimeIdx := newHostRuntimeSnapshotIndexFrom(idx, facts, &snap, freshNow, runtimeCarried)

	makeFinding := func(spec findingSpec) models.Finding {
		parts := make([]string, 0, len(spec.FingerprintParts)+2)
		parts = append(parts, host.ID, spec.RuleID)
		parts = append(parts, spec.FingerprintParts...)
		evidence := spec.Evidence
		if evidence == nil {
			evidence = map[string]any{}
		}
		stampEvidenceProvenance(evidence, snap.ID, observedAt)
		f := models.Finding{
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
		deps := FindingCollectors(f)
		if f.RuleID == RuleFirewallInactive {
			if sens, ok := evidence["sensitive_ports"].([]string); ok && len(sens) > 0 {
				deps = append(append([]string(nil), deps...), "ports")
			}
		}
		var usedCarried []string
		var usedUnverified bool
		var srcSnapID string
		var srcObservedAt time.Time
		for _, col := range deps {
			carried, idVal, atVal := collectorCarriedSource(col)
			if !carried {
				if !collectorFreshForAnalysis(col) || (col == "host" && !triageCollectorAuthoritativeFresh(facts, &snap, "host", freshNow)) {
					usedUnverified = true
				}
				continue
			}
			usedCarried = append(usedCarried, col)
			usedUnverified = true
			if idVal != "" && (srcSnapID == "" || (!atVal.IsZero() && (srcObservedAt.IsZero() || atVal.Before(srcObservedAt)))) {
				srcSnapID = idVal
			}
			if !atVal.IsZero() && (srcObservedAt.IsZero() || atVal.Before(srcObservedAt)) {
				srcObservedAt = atVal
			}
		}
		if len(usedCarried) > 0 {
			evidence["evidence_carried_forward"] = true
			evidence["evidence_unverified"] = true
			evidence["carried_collectors"] = usedCarried
			if srcSnapID != "" {
				evidence["evidence_snapshot_id"] = srcSnapID
			}
			if !srcObservedAt.IsZero() {
				evidence["evidence_observed_at"] = srcObservedAt.UTC().Format(time.RFC3339Nano)
			}
		} else if usedUnverified {
			evidence["evidence_unverified"] = true
		}
		return f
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
				scope := classifyExposureScopeWithOptions(socket, host, facts, idx.fwIdx, freshNow, ingestNow, exposureCarried, true)
				evidence := exposureEvidence(socket, status, firewall)
				evidence["service_attribution"] = attribution
				if standardService != "" {
					evidence["standard_port_service"] = standardService
				}
				applyExposureScopeEvidence(evidence, scope, status, true)
				title := fmt.Sprintf("Sensitive service port %d exposed on %s", socket.Port, exposureScopePhrase(scope))
				description := fmt.Sprintf("%s is bound on port %d with exposure scope %s.", service, socket.Port, scope)
				if !portsFreshForAnalysis {
					title = fmt.Sprintf("Sensitive service port %d potentially exposed on %s (unverified port evidence)", socket.Port, exposureScopePhrase(scope))
					description = fmt.Sprintf("%s was previously observed on port %d (stale or carried-forward port inventory; current listener state unverified) with exposure scope %s.", service, socket.Port, scope)
				} else if scope == ExposureScopePublicHostIP {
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
				scope := classifyExposureScopeWithOptions(socket, host, facts, idx.fwIdx, freshNow, ingestNow, exposureCarried, false)
				evidence := exposureEvidence(socket, status, firewall)
				evidence["service_attribution"] = attribution
				if standardService != "" {
					evidence["standard_port_service"] = standardService
				}
				applyExposureScopeEvidence(evidence, scope, status, false)
				severity := models.SeverityLow
				title := fmt.Sprintf("Sensitive service port %d is blocked by the host firewall", socket.Port)
				description := fmt.Sprintf("%s listens on port %d, but the host firewall blocks or restricts inbound access to this listener (exposure scope %s). A future firewall change could expose it.", service, socket.Port, scope)
				if status == FirewallStatusRestricted {
					severity = models.SeverityMedium
					title = fmt.Sprintf("Sensitive service port %d is restricted by the host firewall", socket.Port)
				}
				if scope == ExposureScopeUnverifiedFirewall {
					if status == FirewallStatusRestricted {
						title = fmt.Sprintf("Sensitive service port %d appears restricted by cached host firewall rules (unverified firewall)", socket.Port)
					} else {
						title = fmt.Sprintf("Sensitive service port %d appears blocked by cached host firewall rules (unverified firewall)", socket.Port)
					}
					description = fmt.Sprintf("%s listens on port %d and cached firewall rules appear to block or restrict inbound access, but host firewall evidence is stale or unverified (exposure scope %s).", service, socket.Port, scope)
				}
				if !portsFreshForAnalysis {
					title = fmt.Sprintf("Sensitive service port %d previously observed behind firewall (unverified port evidence)", socket.Port)
					description = fmt.Sprintf("%s was previously observed on port %d (stale or carried-forward port inventory; current listener state unverified, exposure scope %s).", service, socket.Port, scope)
				}
				add(findingSpec{
					RuleID:           RuleExposureFirewalled,
					Category:         models.CategoryExposure,
					Severity:         severity,
					Title:            title,
					Description:      description,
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
		scope := classifyExposureScopeWithOptions(socket, host, facts, idx.fwIdx, freshNow, ingestNow, exposureCarried, true)
		if socket.Port == 80 || socket.Port == 443 {
			service := portServiceName(socket.Port)
			evidence := exposureEvidence(socket, status, firewall)
			applyExposureScopeEvidence(evidence, scope, status, true)
			title := fmt.Sprintf("Web port %d exposed on %s", socket.Port, exposureScopePhrase(scope))
			description := fmt.Sprintf("Port %d is reachable on %s. Confirm that access is intentional and hardened.", socket.Port, exposureScopePhrase(scope))
			if !portsFreshForAnalysis {
				title = fmt.Sprintf("Web port %d potentially exposed on %s (unverified port evidence)", socket.Port, exposureScopePhrase(scope))
				description = fmt.Sprintf("Port %d was previously observed (stale or carried-forward port inventory; current listener state unverified) on %s.", socket.Port, exposureScopePhrase(scope))
			} else if scope == ExposureScopePublicHostIP {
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
		if !portsFreshForAnalysis {
			title = fmt.Sprintf("Non-standard port %d potentially exposed on %s (unverified port evidence)", socket.Port, exposureScopePhrase(scope))
			description = fmt.Sprintf("Port %d (%s) was previously observed (stale or carried-forward port inventory; current listener state unverified) on %s.", socket.Port, service, exposureScopePhrase(scope))
		} else if scope == ExposureScopePublicHostIP {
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

	evaluateContainerPreloadFindings(host, snap, facts.Docker.Containers, freshNow, opts.CarriedCollectors, add)
	evaluateProcessMasqueradeFindings(facts, host, snap, freshNow, opts.CarriedCollectors, add)

	canLink, canExpose := staleLibrarySocketEvidence(&snap, freshNow, exposureCarried, portsFreshForAnalysis)
	addStaleLibraryFindings(facts, idx, canLink, canExpose, add)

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
		finding       models.Finding
		socket        models.ListeningSocket
		exposed       bool
		normEcosystem string
	}
	var cveFindings []cveExposure
	runningKernelHigh := false
	runningKernelRebootRemediationBlocked := false
	queryPackages, kernelAssessment, kernelSourceAlias := OSVPackagesForSnapshot(host, snap, freshNow, exposureCarried)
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
	runningKernelEligible := false
	if kernelAssessment.RunningPackage != nil {
		runNorm := normalizedKernelPackage(*kernelAssessment.RunningPackage, host, facts)
		runEco := osvEcosystem(runNorm)
		runArch := purl.CanonicalArch(runNorm.Arch)
		runningKernelEligible = osvQueryEligible(runNorm) && slices.ContainsFunc(queryPackages, func(p models.PackageInfo) bool {
			return p.Name == runNorm.Name && p.Version == runNorm.Version &&
				strings.EqualFold(osvEcosystem(p), runEco) &&
				purl.CanonicalArch(p.Arch) == runArch &&
				osvQueryEligible(p)
		})
	}
	osvFailed := false
	var incompleteByCanon map[osvPackageKey]struct{}
	var incompleteOSVPackages map[string]struct{}
	var unevaluatedOSVPackages map[string]struct{}
	var comparatorIncompletePackages map[string]struct{}
	var vulnsByPackage map[string][]Vulnerability
	var osvReport OSVBatchReport
	var hasOSVReport bool
	var collidingEcoKeys map[string]bool
	var activeBundle *OfflineBundle
	if policy.EnableOSV && osvCanEval && len(queryPackages) > 0 {
		var err error
		if reporter, ok := a.osv.(OSVBatchReporter); ok {
			vulnsByPackage, osvReport, err = reporter.QueryBatchReport(ctx, queryPackages)
			hasOSVReport = true
		} else if bundle, ok := a.osv.(*OfflineBundle); ok {
			vulnsByPackage, osvReport, err = bundle.QueryBatchOSVReport(ctx, queryPackages)
			hasOSVReport = true
		} else {
			vulnsByPackage, err = a.osv.QueryBatch(ctx, queryPackages)
			collidingEcoKeys = packageKeyEcosystemCollisions(queryPackages)
			if len(collidingEcoKeys) > 0 {
				osvFailed = true
			}
		}
		if err != nil {
			osvFailed = true
		}
		if hasOSVReport && osvReport.Incomplete() {
			osvFailed = true
		}
		if hasOSVReport && len(osvReport.PerPackage) == 0 {
			collidingEcoKeys = packageKeyEcosystemCollisions(queryPackages)
			if len(collidingEcoKeys) > 0 {
				osvFailed = true
			}
		}
		canonOutcomeEco := func(rawEco string) string {
			rawEco = NormalizeOutcomeEcosystemForHost(strings.TrimSpace(rawEco), host, facts)
			if rawEco == "" {
				return ""
			}
			norm := strings.TrimSpace(osvEcosystem(models.PackageInfo{Ecosystem: rawEco}))
			if norm == "" {
				norm = rawEco
			}
			return strings.ToLower(norm)
		}
		canonOutcomePkgKey := func(name, version, rawEco string) string {
			normEco := ""
			if qualified := NormalizeOutcomeEcosystemForHost(strings.TrimSpace(rawEco), host, facts); qualified != "" {
				normEco = osvEcosystem(models.PackageInfo{Ecosystem: qualified})
			}
			return name + "@" + canonicalVersionForCarry(version, normEco)
		}
		if osvFailed && hasOSVReport && (osvReport.OSVEvaluated || osvReport.BundleEvaluated) &&
			!osvReport.BundleExpired &&
			(osvReport.BundleErr == nil || osvReport.OSVEvaluated) &&
			!osvReport.CoarseCollisionDiscarded &&
			!((osvReport.PackageKeyCollision || len(collidingEcoKeys) > 0) && len(osvReport.PerPackage) == 0) &&
			len(osvReport.IncompleteKeys) > 0 {
			incompleteOSVPackages = make(map[string]struct{}, len(osvReport.IncompleteKeys)+len(kernelSourceAlias))
			for k := range osvReport.IncompleteKeys {
				incompleteOSVPackages[k] = struct{}{}
				if rawEco, rest, ok := strings.Cut(k, "\x00"); ok {
					if kName, kVer, ok := strings.Cut(rest, "\x00"); ok {
						if normEco := NormalizeOutcomeEcosystemForHost(rawEco, host, facts); normEco != "" && !strings.EqualFold(normEco, rawEco) {
							incompleteOSVPackages[OSVPackageCacheKey(models.PackageInfo{Name: kName, Version: kVer, Ecosystem: normEco})] = struct{}{}
						}
					}
				}
			}
			initCanonIncomplete := buildIncompleteCanonIndexForHost(incompleteOSVPackages, host, facts)
			for _, qp := range queryPackages {
				if !osvQueryEligible(qp) {
					continue
				}
				if aliasPkg, ok := kernelSourceAlias[pkgKey(qp)]; ok &&
					canonOutcomeEco(osvEcosystem(qp)) == canonOutcomeEco(osvEcosystem(aliasPkg)) {
					_, exactFailed := incompleteOSVPackages[OSVPackageCacheKey(qp)]
					_, canonFailed := initCanonIncomplete[osvCanonUnmatchedKey(osvEcosystem(qp), qp.Name, qp.Version)]
					if exactFailed || canonFailed {
						incompleteOSVPackages[OSVPackageCacheKey(aliasPkg)] = struct{}{}
					}
				}
			}
			if len(osvReport.ComparatorIncompleteKeys) > 0 {
				comparatorIncompletePackages = make(map[string]struct{}, len(osvReport.ComparatorIncompleteKeys)+len(kernelSourceAlias))
				for k := range osvReport.ComparatorIncompleteKeys {
					comparatorIncompletePackages[k] = struct{}{}
					if rawEco, rest, ok := strings.Cut(k, "\x00"); ok {
						if kName, kVer, ok := strings.Cut(rest, "\x00"); ok {
							if normEco := NormalizeOutcomeEcosystemForHost(rawEco, host, facts); normEco != "" && !strings.EqualFold(normEco, rawEco) {
								comparatorIncompletePackages[OSVPackageCacheKey(models.PackageInfo{Name: kName, Version: kVer, Ecosystem: normEco})] = struct{}{}
							}
						}
					}
				}
				compCanon := buildIncompleteCanonIndexForHost(comparatorIncompletePackages, host, facts)
				for _, qp := range queryPackages {
					if !osvQueryEligible(qp) {
						continue
					}
					if aliasPkg, ok := kernelSourceAlias[pkgKey(qp)]; ok &&
						canonOutcomeEco(osvEcosystem(qp)) == canonOutcomeEco(osvEcosystem(aliasPkg)) {
						_, exactFailed := comparatorIncompletePackages[OSVPackageCacheKey(qp)]
						_, canonFailed := compCanon[osvCanonUnmatchedKey(osvEcosystem(qp), qp.Name, qp.Version)]
						if exactFailed || canonFailed {
							comparatorIncompletePackages[OSVPackageCacheKey(aliasPkg)] = struct{}{}
						}
					}
				}
			}
		}
		// Mark uncovered eligible colliding tuples incomplete so partial PerPackage coverage cannot resolve prior findings.
		if hasOSVReport && len(osvReport.PerPackage) > 0 {
			colliding := packageKeyTupleCollisions(queryPackages)
			if len(colliding) > 0 {
				type coveredTuple struct{ key, eco, arch string }
				coveredExact := make(map[coveredTuple]bool, len(osvReport.PerPackage))
				coveredAnyArch := make(map[coveredTuple]bool, len(osvReport.PerPackage))
				hasBlankArchInInventory := make(map[coveredTuple]bool)
				for _, qp := range queryPackages {
					if !osvQueryEligible(qp) {
						continue
					}
					k := pkgKey(qp)
					if !colliding[k] {
						continue
					}
					if strings.TrimSpace(qp.Arch) == "" {
						e := canonOutcomeEco(osvEcosystem(qp))
						ck := canonOutcomePkgKey(qp.Name, qp.Version, osvEcosystem(qp))
						hasBlankArchInInventory[coveredTuple{ck, e, ""}] = true
					}
				}
				for _, oc := range osvReport.PerPackage {
					if strings.TrimSpace(oc.Name) == "" {
						continue
					}
					e := canonOutcomeEco(oc.Ecosystem)
					ck := canonOutcomePkgKey(oc.Name, oc.Version, oc.Ecosystem)
					a := purl.CanonicalArch(oc.Arch)
					coveredExact[coveredTuple{ck, e, a}] = true
					if a == "" {
						coveredAnyArch[coveredTuple{ck, e, ""}] = true
					}
				}
				globalFailure := osvFailed && len(incompleteOSVPackages) == 0
				for _, qp := range queryPackages {
					if !osvQueryEligible(qp) {
						continue
					}
					k := pkgKey(qp)
					if !colliding[k] {
						continue
					}
					e := canonOutcomeEco(osvEcosystem(qp))
					ck := canonOutcomePkgKey(qp.Name, qp.Version, osvEcosystem(qp))
					a := purl.CanonicalArch(qp.Arch)
					if coveredExact[coveredTuple{ck, e, a}] || (!hasBlankArchInInventory[coveredTuple{ck, e, ""}] && coveredAnyArch[coveredTuple{ck, e, ""}]) {
						continue
					}
					osvFailed = true
					if !globalFailure {
						if incompleteOSVPackages == nil {
							incompleteOSVPackages = make(map[string]struct{})
						}
						incompleteOSVPackages[OSVPackageCacheKey(qp)] = struct{}{}
						if aliasPkg, ok := kernelSourceAlias[k]; ok && canonOutcomeEco(osvEcosystem(qp)) == canonOutcomeEco(osvEcosystem(aliasPkg)) {
							incompleteOSVPackages[OSVPackageCacheKey(aliasPkg)] = struct{}{}
						}
					}
				}
			}
		}
		if hasOSVReport {
			if osvReport.BundleEvaluated && osvReport.BundleErr == nil && !osvReport.BundleExpired {
				if osvReport.bundle != nil {
					activeBundle = osvReport.bundle
				} else if directBundle, ok := a.osv.(*OfflineBundle); ok {
					activeBundle = directBundle
				}
			}
			for _, qp := range queryPackages {
				if strings.TrimSpace(qp.Name) == "" {
					continue
				}
				excludedBoth := isLinuxMetaSource(qp.Source)
				bundleCoversTP := false
				if osvReport.BundleEvaluated && osvReport.BundleErr == nil && !osvReport.BundleExpired {
					if activeBundle != nil {
						bundleCoversTP = activeBundle.CoversThirdPartyPackage(qp)
					} else {
						bundleCoversTP = true
					}
				}
				excludedLiveOnly := !osvQueryEligible(qp) && !bundleCoversTP
				if !excludedBoth && !excludedLiveOnly {
					continue
				}
				if unevaluatedOSVPackages == nil {
					unevaluatedOSVPackages = make(map[string]struct{})
				}
				unevaluatedOSVPackages[OSVPackageCacheKey(qp)] = struct{}{}
			}
		}
		if !(hasOSVReport && len(osvReport.PerPackage) > 0) {
			for sourceKey, aliasPkg := range kernelSourceAlias {
				if collidingEcoKeys[sourceKey] {
					continue
				}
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
	}
	if len(vulnsByPackage) > 0 || (hasOSVReport && len(osvReport.PerPackage) > 0) {
		reachIdx = newReachabilityIndexForSnapshot(facts, idx)
		type pkgNameVerKey struct{ name, version string }
		packages := make(map[string][]models.PackageInfo, len(facts.Packages))
		rawPackagesByKey := make(map[string][]models.PackageInfo, len(facts.Packages))
		rawHasAt := false
		for _, pkg := range facts.Packages {
			if strings.IndexByte(pkg.Name, '@') >= 0 || strings.IndexByte(pkg.Version, '@') >= 0 {
				rawHasAt = true
				break
			}
		}
		var rawByNameVer map[pkgNameVerKey][]models.PackageInfo
		if !rawHasAt {
			rawByNameVer = make(map[pkgNameVerKey][]models.PackageInfo, len(facts.Packages))
		}
		factsKeys := make([]string, len(facts.Packages))
		queryEcosystemsByKey := make(map[string]string, len(queryPackages))
		var fallbackThirdPartyEco map[string]string
		for i, pkg := range facts.Packages {
			key := pkgKey(pkg)
			factsKeys[i] = key
			if existing := packages[key]; existing == nil {
				packages[key] = facts.Packages[i : i+1 : i+1]
			} else {
				packages[key] = append(existing, pkg)
			}
			if existing := rawPackagesByKey[key]; existing == nil {
				rawPackagesByKey[key] = facts.Packages[i : i+1 : i+1]
			} else {
				rawPackagesByKey[key] = append(existing, pkg)
			}
			if !rawHasAt {
				nv := pkgNameVerKey{pkg.Name, pkg.Version}
				if existing := rawByNameVer[nv]; existing == nil {
					rawByNameVer[nv] = facts.Packages[i : i+1 : i+1]
				} else {
					rawByNameVer[nv] = append(existing, pkg)
				}
			}
		}
		for i, pkg := range queryPackages {
			var key string
			if i < len(facts.Packages) && facts.Packages[i].Name == pkg.Name && facts.Packages[i].Version == pkg.Version {
				key = factsKeys[i]
			} else {
				key = pkgKey(pkg)
			}
			if osvQueryEligible(pkg) {
				if _, ok := queryEcosystemsByKey[key]; !ok {
					queryEcosystemsByKey[key] = osvEcosystem(pkg)
				}
			} else if strings.EqualFold(strings.TrimSpace(pkg.Ecosystem), models.EcosystemThirdParty) {
				if fallbackThirdPartyEco == nil {
					fallbackThirdPartyEco = make(map[string]string)
				}
				fallbackThirdPartyEco[key] = models.EcosystemThirdParty
			}
			if runningResolved && runningKernelEligible && key == canonicalRunningKey &&
				osvQueryEligible(pkg) && strings.EqualFold(osvEcosystem(pkg), osvEcosystem(runningPkg)) {
				packages[key] = []models.PackageInfo{runningPkg}
				continue
			}
			if kernelposture.IsKernelImagePackage(pkg) {
				if len(packages[key]) == 0 {
					packages[key] = queryPackages[i : i+1 : i+1]
				}
				continue
			}
			existing := packages[key]
			if existing == nil {
				packages[key] = queryPackages[i : i+1 : i+1]
			} else if !slices.Contains(existing, pkg) {
				packages[key] = append(existing, pkg)
			}
		}
		type cveEvalTarget struct {
			key          string
			pkg          models.PackageInfo
			installed    []models.PackageInfo
			vulns        []Vulnerability
			fixEcosystem string
		}
		collHostDistro := osvHostDistro(host, facts)
		collHostVer := osvHostDistroVersion(host, facts)
		type ecoKey struct{ key, eco string }
		type ecoArchKey struct{ key, eco, arch string }
		matchRawInstalled := func(key, eco string) []models.PackageInfo {
			var out []models.PackageInfo
			for _, cand := range rawPackagesByKey[key] {
				normCand := cand
				if models.IsThirdPartyDebPackage(normCand) {
					normCand.Ecosystem = models.EcosystemThirdParty
				} else if collHostDistro != "" || collHostVer != "" {
					if normalized := normalizedPackageEcosystemForHost(normCand, collHostDistro, collHostVer); normalized != "" {
						normCand.Ecosystem = normalized
					}
				}
				if !osvQueryEligible(normCand) {
					continue
				}
				if eco == "" || strings.EqualFold(osvEcosystem(normCand), eco) || strings.EqualFold(cand.Ecosystem, eco) {
					out = append(out, cand)
				}
			}
			return out
		}
		var targets []cveEvalTarget
		appendCoarseTarget := func(key string, vulns []Vulnerability) {
			if len(vulns) == 0 {
				return
			}
			installed := packages[key]
			hasNamedInv := false
			for _, cand := range installed {
				if strings.TrimSpace(cand.Name) != "" {
					hasNamedInv = true
					break
				}
			}
			if keyName, _, _ := splitPkgKey(key); !hasNamedInv && strings.TrimSpace(keyName) == "" {
				osvFailed = true
				incompleteOSVPackages = nil
				return
			}
			queriedEco := queryEcosystemsByKey[key]
			if queriedEco == "" && fallbackThirdPartyEco != nil {
				queriedEco = fallbackThirdPartyEco[key]
			}
			var pkg models.PackageInfo
			if runningResolved && runningKernelEligible && key == canonicalRunningKey &&
				(queriedEco == "" || strings.EqualFold(queriedEco, osvEcosystem(runningPkg))) {
				pkg = runningPkg
				installed = []models.PackageInfo{runningPkg}
			} else if rawMatched := matchRawInstalled(key, queriedEco); len(rawMatched) > 0 {
				installed = rawMatched
				pkg = selectDeterministicPackage(installed)
			} else if len(installed) > 0 {
				if queriedEco != "" {
					var eligible []models.PackageInfo
					queriedLower := strings.ToLower(queriedEco)
					wantThirdParty := strings.EqualFold(queriedEco, models.EcosystemThirdParty)
					for _, cand := range installed {
						if wantThirdParty {
							if strings.EqualFold(strings.TrimSpace(cand.Ecosystem), models.EcosystemThirdParty) {
								eligible = append(eligible, cand)
							}
							continue
						}
						if !osvQueryEligible(cand) {
							continue
						}
						candEco := strings.ToLower(osvEcosystem(cand))
						if candEco == queriedLower ||
							strings.HasPrefix(queriedLower, candEco+":") ||
							strings.HasPrefix(candEco, queriedLower+":") {
							eligible = append(eligible, cand)
						}
					}
					if len(eligible) > 0 {
						installed = eligible
					}
				}
				pkg = selectDeterministicPackage(installed)
			} else {
				osvFailed = true
				incompleteOSVPackages = nil
				return
			}
			fixEco := osvEcosystem(pkg)
			if queriedEco != "" {
				fixEco = queriedEco
			}
			if !models.IsThirdPartyDebPackage(pkg) && (collHostDistro != "" || collHostVer != "") && (fixEco == "" || !strings.Contains(fixEco, ":")) {
				if normalized := normalizedPackageEcosystemForHost(models.PackageInfo{Name: pkg.Name, Version: pkg.Version, Ecosystem: fixEco, Manager: pkg.Manager, Origin: pkg.Origin}, collHostDistro, collHostVer); normalized != "" {
					fixEco = normalized
				}
			}
			targets = append(targets, cveEvalTarget{key: key, pkg: pkg, installed: installed, vulns: vulns, fixEcosystem: fixEco})
		}
		if hasOSVReport && len(osvReport.PerPackage) > 0 {
			canonOutcomeEco := func(rawEco string) string {
				rawEco = strings.TrimSpace(rawEco)
				if rawEco == "" {
					return ""
				}
				norm := strings.TrimSpace(osvEcosystem(models.PackageInfo{Ecosystem: rawEco}))
				if norm == "" {
					norm = rawEco
				}
				return lowerEcoFast(norm)
			}
			canonOutcomePkgKey := func(name, version, rawEco string) string {
				normEco := ""
				if strings.TrimSpace(rawEco) != "" {
					normEco = osvEcosystem(models.PackageInfo{Ecosystem: rawEco})
				}
				return name + "@" + canonicalVersionForCarry(version, normEco)
			}
			// Match exact (key, eco, arch) directly against existing per-key slices without building full-host maps.
			var (
				queryByKey          map[string][]models.PackageInfo
				rawByCanonEco       map[ecoKey][]models.PackageInfo
				rawByCanonEcoArch   map[ecoArchKey][]models.PackageInfo
				queryByCanonEco     map[ecoKey][]models.PackageInfo
				queryByCanonEcoArch map[ecoArchKey][]models.PackageInfo
				pkgByCanonEco       map[ecoKey][]models.PackageInfo
				pkgByCanonEcoArch   map[ecoArchKey][]models.PackageInfo
				canonIdxReady       bool
			)
			rawLookup := func(name, version string) []models.PackageInfo {
				if !rawHasAt && strings.IndexByte(name, '@') < 0 && strings.IndexByte(version, '@') < 0 {
					return rawByNameVer[pkgNameVerKey{name, version}]
				}
				return rawPackagesByKey[name+"@"+version]
			}
			matchRawExact := func(name, version, ecoLower, arch string, requireArch bool) []models.PackageInfo {
				rawList := rawLookup(name, version)
				if len(rawList) == 0 {
					return nil
				}
				matchCand := func(cand models.PackageInfo) bool {
					normCand := cand
					if models.IsThirdPartyDebPackage(normCand) {
						normCand.Ecosystem = models.EcosystemThirdParty
					} else if collHostDistro != "" || collHostVer != "" {
						if normalized := normalizedPackageEcosystemForHost(normCand, collHostDistro, collHostVer); normalized != "" {
							normCand.Ecosystem = normalized
						}
					}
					if !osvQueryEligible(normCand) {
						return false
					}
					if requireArch && purl.CanonicalArch(cand.Arch) != arch {
						return false
					}
					if ecoLower == "" {
						return true
					}
					if lowerEcoFast(strings.TrimSpace(osvEcosystem(normCand))) == ecoLower {
						return true
					}
					if rawEco := lowerEcoFast(strings.TrimSpace(cand.Ecosystem)); rawEco != "" && rawEco == ecoLower {
						return true
					}
					return false
				}
				if len(rawList) == 1 {
					if matchCand(rawList[0]) {
						return rawList
					}
					return nil
				}
				var out []models.PackageInfo
				for _, cand := range rawList {
					if matchCand(cand) {
						out = append(out, cand)
					}
				}
				return out
			}
			matchQueryExact := func(key, ecoLower, arch string, requireArch bool) []models.PackageInfo {
				if queryByKey == nil {
					queryByKey = make(map[string][]models.PackageInfo, len(queryPackages))
					for i, qp := range queryPackages {
						if !osvQueryEligible(qp) && !strings.EqualFold(strings.TrimSpace(qp.Ecosystem), models.EcosystemThirdParty) {
							continue
						}
						qk := pkgKey(qp)
						if existing := queryByKey[qk]; existing == nil {
							queryByKey[qk] = queryPackages[i : i+1 : i+1]
						} else {
							queryByKey[qk] = append(existing, qp)
						}
					}
				}
				list := queryByKey[key]
				if len(list) == 0 {
					return nil
				}
				matchCand := func(qp models.PackageInfo) bool {
					if requireArch && purl.CanonicalArch(qp.Arch) != arch {
						return false
					}
					return lowerEcoFast(strings.TrimSpace(osvEcosystem(qp))) == ecoLower
				}
				if len(list) == 1 {
					if matchCand(list[0]) {
						return list
					}
					return nil
				}
				var out []models.PackageInfo
				for _, qp := range list {
					if matchCand(qp) {
						out = append(out, qp)
					}
				}
				return out
			}
			matchPkgExact := func(key, ecoLower, arch string, requireArch bool) []models.PackageInfo {
				list := packages[key]
				if len(list) == 0 || ecoLower == "" {
					return nil
				}
				matchCand := func(cand models.PackageInfo) bool {
					if !osvQueryEligible(cand) {
						return false
					}
					if requireArch && purl.CanonicalArch(cand.Arch) != arch {
						return false
					}
					if lowerEcoFast(strings.TrimSpace(osvEcosystem(cand))) == ecoLower {
						return true
					}
					if rawEco := lowerEcoFast(strings.TrimSpace(cand.Ecosystem)); rawEco != "" && rawEco == ecoLower {
						return true
					}
					return false
				}
				if len(list) == 1 {
					if matchCand(list[0]) {
						return list
					}
					return nil
				}
				var out []models.PackageInfo
				for _, cand := range list {
					if matchCand(cand) {
						out = append(out, cand)
					}
				}
				return out
			}
			ensureCanonOutcomeIndexes := func() {
				if canonIdxReady {
					return
				}
				canonIdxReady = true
				rawByCanonEco = make(map[ecoKey][]models.PackageInfo, len(rawPackagesByKey))
				rawByCanonEcoArch = make(map[ecoArchKey][]models.PackageInfo, len(rawPackagesByKey))
				for _, rawList := range rawPackagesByKey {
					for _, cand := range rawList {
						normCand := cand
						if models.IsThirdPartyDebPackage(normCand) {
							normCand.Ecosystem = models.EcosystemThirdParty
						} else if collHostDistro != "" || collHostVer != "" {
							if normalized := normalizedPackageEcosystemForHost(normCand, collHostDistro, collHostVer); normalized != "" {
								normCand.Ecosystem = normalized
							}
						}
						if !osvQueryEligible(normCand) {
							continue
						}
						normEcoStr := osvEcosystem(normCand)
						if strings.TrimSpace(normEcoStr) == "" {
							continue
						}
						archLower := purl.CanonicalArch(cand.Arch)
						ck := canonOutcomePkgKey(cand.Name, cand.Version, normEcoStr)
						ce := canonOutcomeEco(normEcoStr)
						rawByCanonEco[ecoKey{ck, ce}] = append(rawByCanonEco[ecoKey{ck, ce}], cand)
						rawByCanonEcoArch[ecoArchKey{ck, ce, archLower}] = append(rawByCanonEcoArch[ecoArchKey{ck, ce, archLower}], cand)
					}
				}
				queryByCanonEco = make(map[ecoKey][]models.PackageInfo, len(queryPackages))
				queryByCanonEcoArch = make(map[ecoArchKey][]models.PackageInfo, len(queryPackages))
				for _, qp := range queryPackages {
					if !osvQueryEligible(qp) && !strings.EqualFold(strings.TrimSpace(qp.Ecosystem), models.EcosystemThirdParty) {
						continue
					}
					ecoStr := osvEcosystem(qp)
					archLower := purl.CanonicalArch(qp.Arch)
					ck := canonOutcomePkgKey(qp.Name, qp.Version, ecoStr)
					ce := canonOutcomeEco(ecoStr)
					queryByCanonEco[ecoKey{ck, ce}] = append(queryByCanonEco[ecoKey{ck, ce}], qp)
					queryByCanonEcoArch[ecoArchKey{ck, ce, archLower}] = append(queryByCanonEcoArch[ecoArchKey{ck, ce, archLower}], qp)
				}
				pkgByCanonEco = make(map[ecoKey][]models.PackageInfo, len(packages))
				pkgByCanonEcoArch = make(map[ecoArchKey][]models.PackageInfo, len(packages))
				for _, pkgList := range packages {
					for _, cand := range pkgList {
						if !osvQueryEligible(cand) {
							continue
						}
						normEcoStr := osvEcosystem(cand)
						if strings.TrimSpace(normEcoStr) == "" {
							continue
						}
						archLower := purl.CanonicalArch(cand.Arch)
						ck := canonOutcomePkgKey(cand.Name, cand.Version, normEcoStr)
						ce := canonOutcomeEco(normEcoStr)
						pkgByCanonEco[ecoKey{ck, ce}] = append(pkgByCanonEco[ecoKey{ck, ce}], cand)
						pkgByCanonEcoArch[ecoArchKey{ck, ce, archLower}] = append(pkgByCanonEcoArch[ecoArchKey{ck, ce, archLower}], cand)
					}
				}
			}
			type coveredInvTuple struct {
				name       string
				version    string
				canonEco   string
				arch       string
				thirdParty bool
			}
			invTupleFor := func(cand models.PackageInfo) coveredInvTuple {
				normCand := cand
				tp := models.IsThirdPartyDebPackage(normCand)
				if tp {
					normCand.Ecosystem = models.EcosystemThirdParty
				} else if collHostDistro != "" || collHostVer != "" {
					if normalized := normalizedPackageEcosystemForHost(normCand, collHostDistro, collHostVer); normalized != "" {
						normCand.Ecosystem = normalized
					}
				}
				return coveredInvTuple{
					name:       cand.Name,
					version:    cand.Version,
					canonEco:   canonOutcomeEco(osvEcosystem(normCand)),
					arch:       purl.CanonicalArch(cand.Arch),
					thirdParty: tp,
				}
			}
			grouped := make(map[ecoKey]*cveEvalTarget, len(vulnsByPackage))
			groupedVulns := make(map[ecoKey]*vulnSliceBuilder, len(vulnsByPackage))
			installedSeenByEco := make(map[ecoKey]map[models.PackageInfo]struct{}, len(vulnsByPackage))
			var coveredSourceKeys map[string]struct{}
			var coveredInv map[coveredInvTuple]struct{}
			var canonMatchedVulnIDsByRawKey map[string]map[string]struct{}
			var rpmMatchedVulnIDsByCanonKey map[string]map[string]struct{}
			recordOutcomeIDs := func(name, ver, normEco string, vulns []Vulnerability, extraRPM bool) {
				if len(vulns) == 0 {
					return
				}
				rk := name + "@" + ver
				if canonMatchedVulnIDsByRawKey == nil {
					canonMatchedVulnIDsByRawKey = make(map[string]map[string]struct{})
				}
				if canonMatchedVulnIDsByRawKey[rk] == nil {
					canonMatchedVulnIDsByRawKey[rk] = make(map[string]struct{}, len(vulns))
				}
				for _, v := range vulns {
					AddVulnerabilityIdentities(canonMatchedVulnIDsByRawKey[rk], v)
				}
				if extraRPM || IsRPMEcosystem(normEco) {
					rpmKey := name + "@" + strings.TrimPrefix(strings.TrimSpace(ver), "0:")
					if rpmMatchedVulnIDsByCanonKey == nil {
						rpmMatchedVulnIDsByCanonKey = make(map[string]map[string]struct{})
					}
					if rpmMatchedVulnIDsByCanonKey[rpmKey] == nil {
						rpmMatchedVulnIDsByCanonKey[rpmKey] = make(map[string]struct{}, len(vulns))
					}
					for _, v := range vulns {
						AddVulnerabilityIdentities(rpmMatchedVulnIDsByCanonKey[rpmKey], v)
					}
				}
			}
			var blankEcoMatcher *BlankEcosystemMatcher
			for _, outcome := range osvReport.PerPackage {
				if strings.TrimSpace(outcome.Name) == "" {
					if len(outcome.Vulns) > 0 {
						osvFailed = true
						incompleteOSVPackages = nil
					}
					continue
				}
				rawKey := ""
				getRawKey := func() string {
					if rawKey == "" {
						rawKey = outcome.Name + "@" + outcome.Version
					}
					return rawKey
				}
				key := ""
				keyName := outcome.Name
				keyVer := outcome.Version
				getKey := func() string {
					if key == "" {
						key = getRawKey()
					}
					return key
				}
				eco := NormalizeOutcomeEcosystemForHost(strings.TrimSpace(outcome.Ecosystem), host, facts)
				arch := purl.CanonicalArch(outcome.Arch)
				outCanonEco := ""
				outCanonKey := ""
				if eco != "" {
					outCanonEco = canonOutcomeEco(eco)
				}
				usedSourceAlias := false
				matchedSourceKey := ""
				if len(kernelSourceAlias) > 0 {
					rk := getRawKey()
					matchedSourceKey = rk
					if sk, aliasPkg, ok := ResolveKernelSourceAlias(kernelSourceAlias, outcome.Name, outcome.Version, eco); ok &&
						(eco != "" || !HasBlankEcoSourceConflict(facts.Packages, aliasPkg, host, facts, outcome.Name, outcome.Version, arch)) {
						aliasOK := purl.CanonicalArch(aliasPkg.Arch) == arch
						if !aliasOK && arch == "" {
							if eco == "" {
								aliasOK = len(rawLookup(outcome.Name, outcome.Version)) == 0
							} else if len(matchRawExact(outcome.Name, outcome.Version, lowerEcoFast(eco), "", false)) == 0 {
								if outCanonEco == "" {
									aliasOK = true
								} else {
									ensureCanonOutcomeIndexes()
									outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
									aliasOK = len(rawByCanonEco[ecoKey{outCanonKey, outCanonEco}]) == 0
								}
							}
						}
						if aliasOK {
							matchedSourceKey = sk
							key = pkgKey(aliasPkg)
							keyName = aliasPkg.Name
							keyVer = aliasPkg.Version
							eco = osvEcosystem(aliasPkg)
							outCanonEco = canonOutcomeEco(eco)
							outCanonKey = canonOutcomePkgKey(aliasPkg.Name, aliasPkg.Version, eco)
							if arch == "" {
								arch = purl.CanonicalArch(aliasPkg.Arch)
							}
							usedSourceAlias = true
						}
					}
				}
				ecoLower := lowerEcoFast(eco)
				var matched []models.PackageInfo
				if eco == "" && !usedSourceAlias {
					if blankEcoMatcher == nil {
						cands := facts.Packages
						if runningResolved && runningKernelEligible {
							hasRun := false
							for _, fp := range cands {
								if fp == runningPkg {
									hasRun = true
									break
								}
							}
							if !hasRun {
								cands = append(append([]models.PackageInfo(nil), facts.Packages...), runningPkg)
							}
						}
						blankEcoMatcher = NewBlankEcosystemMatcher(cands, kernelSourceAlias, host, facts)
					}
					matched = blankEcoMatcher.Match(outcome.Name, outcome.Version, arch)
				} else if runningResolved && runningKernelEligible &&
					(getKey() == canonicalRunningKey || (outCanonEco != "" && canonOutcomePkgKey(outcome.Name, outcome.Version, eco) == canonOutcomePkgKey(runningPkg.Name, runningPkg.Version, osvEcosystem(runningPkg)))) &&
					(eco == "" || canonOutcomeEco(osvEcosystem(runningPkg)) == outCanonEco) &&
					(arch == "" || purl.CanonicalArch(runningPkg.Arch) == arch) {
					matched = []models.PackageInfo{runningPkg}
				} else if arch != "" {
					matched = matchRawExact(keyName, keyVer, ecoLower, arch, true)
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = rawByCanonEcoArch[ecoArchKey{outCanonKey, outCanonEco, arch}]
					}
					if len(matched) == 0 {
						matched = matchQueryExact(getKey(), ecoLower, arch, true)
					}
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = queryByCanonEcoArch[ecoArchKey{outCanonKey, outCanonEco, arch}]
					}
					if len(matched) == 0 {
						matched = matchPkgExact(getKey(), ecoLower, arch, true)
					}
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = pkgByCanonEcoArch[ecoArchKey{outCanonKey, outCanonEco, arch}]
					}
				} else {
					matched = matchRawExact(keyName, keyVer, ecoLower, "", true)
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = rawByCanonEcoArch[ecoArchKey{outCanonKey, outCanonEco, ""}]
					}
					if len(matched) == 0 {
						matched = matchRawExact(keyName, keyVer, ecoLower, "", false)
					}
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = rawByCanonEco[ecoKey{outCanonKey, outCanonEco}]
					}
					if len(matched) == 0 {
						matched = matchQueryExact(getKey(), ecoLower, "", true)
					}
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = queryByCanonEcoArch[ecoArchKey{outCanonKey, outCanonEco, ""}]
					}
					if len(matched) == 0 {
						matched = matchQueryExact(getKey(), ecoLower, "", false)
					}
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = queryByCanonEco[ecoKey{outCanonKey, outCanonEco}]
					}
					if len(matched) == 0 {
						matched = matchPkgExact(getKey(), ecoLower, "", true)
					}
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = pkgByCanonEcoArch[ecoArchKey{outCanonKey, outCanonEco, ""}]
					}
					if len(matched) == 0 {
						matched = matchPkgExact(getKey(), ecoLower, "", false)
					}
					if len(matched) == 0 && outCanonEco != "" {
						ensureCanonOutcomeIndexes()
						if outCanonKey == "" {
							outCanonKey = canonOutcomePkgKey(outcome.Name, outcome.Version, eco)
						}
						matched = pkgByCanonEco[ecoKey{outCanonKey, outCanonEco}]
					}
				}
				if len(matched) == 0 {
					if len(outcome.Vulns) > 0 {
						osvFailed = true
						incompleteOSVPackages = nil
						recordOutcomeIDs(outcome.Name, outcome.Version, eco, outcome.Vulns, IsRPMEcosystem(outcome.Ecosystem))
					}
					continue
				}
				if usedSourceAlias {
					if coveredSourceKeys == nil {
						coveredSourceKeys = make(map[string]struct{})
					}
					rk := getRawKey()
					coveredSourceKeys[matchedSourceKey] = struct{}{}
					if rk == matchedSourceKey {
						coveredSourceKeys[rk] = struct{}{}
					} else if ap, hasRaw := kernelSourceAlias[rk]; hasRaw &&
						(outCanonEco == "" || canonOutcomeEco(osvEcosystem(ap)) == outCanonEco) {
						coveredSourceKeys[rk] = struct{}{}
					}
				} else {
					if coveredInv == nil {
						coveredInv = make(map[coveredInvTuple]struct{}, len(osvReport.PerPackage))
					}
					for _, cand := range matched {
						coveredInv[invTupleFor(cand)] = struct{}{}
					}
				}
				if len(outcome.Vulns) == 0 {
					continue
				}
				matchedRPM := IsRPMEcosystem(outcome.Ecosystem)
				if !matchedRPM {
					for _, cand := range matched {
						if IsRPMEcosystem(osvEcosystem(cand)) {
							matchedRPM = true
							break
						}
					}
				}
				recordOutcomeIDs(outcome.Name, outcome.Version, eco, outcome.Vulns, matchedRPM)
				if usedSourceAlias && matchedSourceKey != getRawKey() {
					if sn, sv, ok := splitPkgKey(matchedSourceKey); ok {
						recordOutcomeIDs(sn, sv, eco, outcome.Vulns, matchedRPM)
					}
				}
				repPkg := selectDeterministicPackage(matched)
				targetKey := pkgKey(repPkg)
				targetFixEco := eco
				if targetFixEco == "" {
					if models.IsThirdPartyDebPackage(repPkg) {
						targetFixEco = models.EcosystemThirdParty
					} else {
						targetFixEco = osvEcosystem(repPkg)
					}
				} else if normEco := strings.TrimSpace(osvEcosystem(models.PackageInfo{Ecosystem: targetFixEco})); normEco != "" {
					targetFixEco = normEco
				}
				if !models.IsThirdPartyDebPackage(repPkg) && (collHostDistro != "" || collHostVer != "") && (targetFixEco == "" || !strings.Contains(targetFixEco, ":")) {
					if normalized := normalizedPackageEcosystemForHost(models.PackageInfo{Name: repPkg.Name, Version: repPkg.Version, Ecosystem: targetFixEco, Manager: repPkg.Manager, Origin: repPkg.Origin}, collHostDistro, collHostVer); normalized != "" {
						targetFixEco = normalized
					}
				}
				targetEK := ecoKey{targetKey, strings.ToLower(targetFixEco)}
				t := grouped[targetEK]
				if t == nil {
					seen := make(map[models.PackageInfo]struct{}, len(matched))
					dedup := make([]models.PackageInfo, 0, len(matched))
					for _, cand := range matched {
						if _, dup := seen[cand]; !dup {
							seen[cand] = struct{}{}
							dedup = append(dedup, cand)
						}
					}
					t = &cveEvalTarget{key: targetKey, installed: dedup, fixEcosystem: targetFixEco}
					grouped[targetEK] = t
					installedSeenByEco[targetEK] = seen
					groupedVulns[targetEK] = newVulnSliceBuilder(len(outcome.Vulns))
				} else {
					seen := installedSeenByEco[targetEK]
					for _, cand := range matched {
						if _, dup := seen[cand]; !dup {
							seen[cand] = struct{}{}
							t.installed = append(t.installed, cand)
						}
					}
				}
				groupedVulns[targetEK].addAll(targetFixEco, outcome.Vulns)
			}
			var collKeys map[string]bool
			var handledCoarseSources map[string]bool
			filterConsumedCoarse := func(key string, list []Vulnerability) []Vulnerability {
				if len(list) == 0 {
					return list
				}
				excludedIDs := canonMatchedVulnIDsByRawKey[key]
				var rpmExcludedIDs map[string]struct{}
				if kn, kv, ok := splitPkgKey(key); ok {
					rpmExcludedIDs = rpmMatchedVulnIDsByCanonKey[kn+"@"+strings.TrimPrefix(strings.TrimSpace(kv), "0:")]
				}
				if len(excludedIDs) == 0 && len(rpmExcludedIDs) == 0 {
					return list
				}
				var filtered []Vulnerability
				for _, v := range list {
					if !VulnerabilityMatchesIdentitySet(excludedIDs, v) &&
						!VulnerabilityMatchesIdentitySet(rpmExcludedIDs, v) {
						filtered = append(filtered, v)
					}
				}
				return filtered
			}
			if !osvReport.CoarseCollisionDiscarded && len(vulnsByPackage) > 0 {
				collKeys = packageKeyEcosystemCollisions(queryPackages)
				if len(kernelSourceAlias) > 0 {
					sourceKeys := make([]string, 0, len(kernelSourceAlias))
					for sourceKey := range kernelSourceAlias {
						sourceKeys = append(sourceKeys, sourceKey)
					}
					sort.Strings(sourceKeys)
					for _, sourceKey := range sourceKeys {
						if collKeys[sourceKey] {
							continue
						}
						if _, covered := coveredSourceKeys[sourceKey]; covered {
							continue
						}
						aliasPkg := kernelSourceAlias[sourceKey]
						sourceVulns := filterConsumedCoarse(sourceKey, vulnsByPackage[sourceKey])
						if len(sourceVulns) == 0 {
							continue
						}
						if handledCoarseSources == nil {
							handledCoarseSources = make(map[string]bool)
						}
						handledCoarseSources[sourceKey] = true
						key := pkgKey(aliasPkg)
						eco := osvEcosystem(aliasPkg)
						ecoLower := strings.ToLower(eco)
						ek := ecoKey{key, ecoLower}
						if grouped[ek] == nil {
							var inst []models.PackageInfo
							if runningResolved && runningKernelEligible && key == canonicalRunningKey && strings.EqualFold(osvEcosystem(runningPkg), eco) {
								inst = []models.PackageInfo{runningPkg}
							} else {
								inst = []models.PackageInfo{aliasPkg}
							}
							grouped[ek] = &cveEvalTarget{key: key, installed: inst, fixEcosystem: eco}
							installedSeenByEco[ek] = map[models.PackageInfo]struct{}{inst[0]: {}}
							groupedVulns[ek] = newVulnSliceBuilder(len(sourceVulns))
						}
						groupedVulns[ek].addAll(eco, sourceVulns)
					}
				}
			}
			ecoKeys := make([]ecoKey, 0, len(grouped))
			for ek := range grouped {
				ecoKeys = append(ecoKeys, ek)
			}
			sort.Slice(ecoKeys, func(i, j int) bool {
				if ecoKeys[i].key != ecoKeys[j].key {
					return ecoKeys[i].key < ecoKeys[j].key
				}
				return ecoKeys[i].eco < ecoKeys[j].eco
			})
			targets = make([]cveEvalTarget, 0, len(ecoKeys))
			for _, ek := range ecoKeys {
				t := grouped[ek]
				t.pkg = selectDeterministicPackage(t.installed)
				t.vulns = groupedVulns[ek].finish()
				targets = append(targets, *t)
			}
			if !osvReport.CoarseCollisionDiscarded && len(vulnsByPackage) > 0 {
				var coarseKeys []string
				for key := range vulnsByPackage {
					if handledCoarseSources[key] {
						continue
					}
					if collKeys[key] {
						if len(filterConsumedCoarse(key, vulnsByPackage[key])) > 0 {
							osvFailed = true
							if len(incompleteOSVPackages) > 0 {
								for _, cand := range packages[key] {
									incompleteOSVPackages[OSVPackageCacheKey(cand)] = struct{}{}
								}
								if aliasPkg, hasAlias := kernelSourceAlias[key]; hasAlias {
									incompleteOSVPackages[OSVPackageCacheKey(aliasPkg)] = struct{}{}
								} else if kName, kVer, ok := splitPkgKey(key); ok {
									if _, aliasPkg, ok := ResolveKernelSourceAlias(kernelSourceAlias, kName, kVer, ""); ok {
										incompleteOSVPackages[OSVPackageCacheKey(aliasPkg)] = struct{}{}
									}
								}
							}
						}
						continue
					}
					if _, coveredSrc := coveredSourceKeys[key]; coveredSrc {
						if len(filterConsumedCoarse(key, vulnsByPackage[key])) > 0 {
							osvFailed = true
							incompleteOSVPackages = nil
						}
						continue
					}
					coarseKeys = append(coarseKeys, key)
				}
				sort.Strings(coarseKeys)
				for _, key := range coarseKeys {
					cands := packages[key]
					vulns := filterConsumedCoarse(key, vulnsByPackage[key])
					if len(cands) == 0 {
						if len(vulns) > 0 {
							osvFailed = true
							incompleteOSVPackages = nil
						}
						continue
					}
					var uncovered []models.PackageInfo
					for _, cand := range cands {
						if _, covered := coveredInv[invTupleFor(cand)]; !covered {
							uncovered = append(uncovered, cand)
						}
					}
					if len(uncovered) == 0 {
						if len(vulns) > 0 {
							osvFailed = true
							incompleteOSVPackages = nil
						}
						continue
					}
					if len(vulns) == 0 {
						continue
					}
					if len(uncovered) == len(cands) {
						appendCoarseTarget(key, vulns)
						continue
					}
					rep := selectDeterministicPackage(uncovered)
					fixEco := osvEcosystem(rep)
					if qe := queryEcosystemsByKey[key]; qe != "" && !models.IsThirdPartyDebPackage(rep) {
						fixEco = qe
					}
					targets = append(targets, cveEvalTarget{key: key, pkg: rep, installed: uncovered, vulns: vulns, fixEcosystem: fixEco})
				}
			}
		} else {
			keys := make([]string, 0, len(vulnsByPackage))
			for key := range vulnsByPackage {
				if collidingEcoKeys[key] {
					continue
				}
				keys = append(keys, key)
			}
			sort.Strings(keys)
			targets = make([]cveEvalTarget, 0, len(keys))
			for _, key := range keys {
				appendCoarseTarget(key, vulnsByPackage[key])
			}
		}
		// Reconcile unmatched ranges, peer ranges, and aliases across self and confirmed kernel source/binary identities.
		reconcileReport := osvReport
		if reconcileReport.bundle == nil {
			if directBundle, ok := a.osv.(*OfflineBundle); ok {
				reconcileReport.bundle = directBundle
			}
		}
		type kernelAliasPair struct {
			sourcePkg models.PackageInfo
			aliasPkg  models.PackageInfo
		}
		var pairsByAliasKey map[string][]kernelAliasPair
		if len(kernelSourceAlias) > 0 {
			sourceKeys := make([]string, 0, len(kernelSourceAlias))
			for sourceKey := range kernelSourceAlias {
				sourceKeys = append(sourceKeys, sourceKey)
			}
			sort.Strings(sourceKeys)
			pairsByAliasKey = make(map[string][]kernelAliasPair, len(sourceKeys))
			for _, sourceKey := range sourceKeys {
				aliasPkg := kernelSourceAlias[sourceKey]
				sourceName, sourceVer, ok := splitPkgKey(sourceKey)
				if !ok || strings.TrimSpace(sourceName) == "" {
					continue
				}
				srcPkg := models.PackageInfo{
					Name: sourceName, Version: sourceVer, Arch: aliasPkg.Arch,
					Ecosystem: aliasPkg.Ecosystem, Manager: aliasPkg.Manager,
					Origin: aliasPkg.Origin,
				}
				ak := pkgKey(aliasPkg)
				pairsByAliasKey[ak] = append(pairsByAliasKey[ak], kernelAliasPair{sourcePkg: srcPkg, aliasPkg: aliasPkg})
			}
		}
		// Include installed same-track kernel binaries as peers of the confirmed running kernel target.
		var runningTrackPeers []models.PackageInfo
		if runningResolved {
			seenPeer := make(map[models.PackageInfo]struct{})
			addTrackPeer := func(p models.PackageInfo) {
				np := normalizedKernelPackage(p, host, facts)
				if _, dup := seenPeer[np]; !dup {
					seenPeer[np] = struct{}{}
					runningTrackPeers = append(runningTrackPeers, np)
				}
				if src := strings.TrimSpace(np.Source); src != "" && !strings.EqualFold(src, np.Name) && !isLinuxMetaSource(src) {
					sp := np
					sp.Name = src
					if _, dup := seenPeer[sp]; !dup {
						seenPeer[sp] = struct{}{}
						runningTrackPeers = append(runningTrackPeers, sp)
					}
				}
			}
			for _, fp := range facts.Packages {
				if kernelposture.IsKernelImagePackage(fp) && kernelposture.SameKernelTrack(fp, runningPkg) {
					addTrackPeer(fp)
				}
			}
			if kernelAssessment.InstalledLatest != nil {
				addTrackPeer(*kernelAssessment.InstalledLatest)
			}
		}
		if len(runningTrackPeers) > 0 && len(targets) > 0 {
			synth := make([]OSVPackageAdvisoryOutcome, 0, len(reconcileReport.PerPackage)+len(targets))
			synth = append(synth, reconcileReport.PerPackage...)
			for _, t := range targets {
				if len(t.vulns) == 0 {
					continue
				}
				ecoStr := t.fixEcosystem
				normP := normalizedKernelPackage(t.pkg, host, facts)
				if models.IsThirdPartyDebPackage(normP) {
					ecoStr = models.EcosystemThirdParty
				} else if normEco := osvEcosystem(normP); normEco != "" && (ecoStr == "" || ecosystemNeedsHostVersion(ecoStr)) {
					ecoStr = normEco
				}
				synth = append(synth, OSVPackageAdvisoryOutcome{
					Name:      t.pkg.Name,
					Version:   t.pkg.Version,
					Arch:      t.pkg.Arch,
					Ecosystem: ecoStr,
					Vulns:     t.vulns,
				})
			}
			reconcileReport.PerPackage = synth
		}
		if len(reconcileReport.unmatchedByKey) > 0 || len(pairsByAliasKey) > 0 || len(runningTrackPeers) > 0 {
			filteredTargets := targets[:0]
			for i := range targets {
				t := targets[i]
				if len(t.vulns) > 0 {
					eco := t.fixEcosystem
					if eco == "" {
						eco = osvEcosystem(t.pkg)
					}
					var peers []models.PackageInfo
					seenTargetPeer := make(map[models.PackageInfo]struct{})
					for _, pair := range pairsByAliasKey[t.key] {
						if strings.EqualFold(osvEcosystem(pair.aliasPkg), normalizeEcosystem(eco)) {
							for _, pp := range []models.PackageInfo{pair.sourcePkg, pair.aliasPkg} {
								if _, dup := seenTargetPeer[pp]; !dup {
									seenTargetPeer[pp] = struct{}{}
									peers = append(peers, pp)
								}
							}
						}
					}
					if runningResolved && t.key == canonicalRunningKey && canonicalEvidenceEcoForHost(osvEcosystem(runningPkg), collHostVer) == canonicalEvidenceEcoForHost(eco, collHostVer) {
						for _, pp := range runningTrackPeers {
							if models.IsThirdPartyDebPackage(pp) || strings.TrimSpace(pp.Ecosystem) == "" || canonicalEvidenceEcoForHost(osvEcosystem(pp), collHostVer) == canonicalEvidenceEcoForHost(eco, collHostVer) {
								if _, dup := seenTargetPeer[pp]; !dup {
									seenTargetPeer[pp] = struct{}{}
									peers = append(peers, pp)
								}
							}
						}
					}
					t.vulns = reconcileReport.ReconcilePackageVulnerabilities(eco, t.pkg, peers, t.vulns)
				}
				if len(t.vulns) > 0 {
					filteredTargets = append(filteredTargets, t)
				}
			}
			targets = filteredTargets
		}
		rawFPIdx := newRawFingerprintIndex(rawPackagesByKey, host, facts)
		legacyRPM := legacyRPMFingerprintPackages(host, facts)
		hostVer := osvHostDistroVersion(host, facts)
		if len(targets) > 1 {
			type cveSameVerKey struct{ name, version, canonEco string }
			mergedSameVer := make(map[cveSameVerKey]int, len(targets))
			var mergedInstalledSeen map[int]map[models.PackageInfo]struct{}
			deduped := make([]cveEvalTarget, 0, len(targets))
			for _, target := range targets {
				targetEco := target.fixEcosystem
				if targetEco == "" {
					targetEco = osvEcosystem(target.pkg)
				}
				canonEco := canonicalEvidenceEcoForHost(targetEco, hostVer)
				canonVer := canonicalVersionForCarry(strings.TrimSpace(target.pkg.Version), canonEco)
				svk := cveSameVerKey{strings.TrimSpace(target.pkg.Name), canonVer, canonEco}
				if idx, ok := mergedSameVer[svk]; ok {
					existing := deduped[idx]
					// Prefer official over third-party without mixing PPA installed architectures into official targets.
					if models.IsThirdPartyDebPackage(existing.pkg) && !models.IsThirdPartyDebPackage(target.pkg) {
						target.vulns = mergeVulnerabilitiesForEcosystem(target.fixEcosystem, target.vulns, existing.vulns)
						deduped[idx] = target
						delete(mergedInstalledSeen, idx)
						continue
					}
					if models.IsThirdPartyDebPackage(existing.pkg) != models.IsThirdPartyDebPackage(target.pkg) {
						deduped[idx].vulns = mergeVulnerabilitiesForEcosystem(existing.fixEcosystem, existing.vulns, target.vulns)
						continue
					}
					rep := selectDeterministicPackage([]models.PackageInfo{existing.pkg, target.pkg})
					repIsTarget := rep == target.pkg && (existing.pkg != target.pkg || strings.ToLower(target.fixEcosystem) < strings.ToLower(existing.fixEcosystem))
					mergeEco := existing.fixEcosystem
					if repIsTarget {
						mergeEco = target.fixEcosystem
						deduped[idx].key = target.key
						deduped[idx].fixEcosystem = target.fixEcosystem
					}
					deduped[idx].vulns = mergeVulnerabilitiesForEcosystem(mergeEco, existing.vulns, target.vulns)
					deduped[idx].pkg = rep
					if mergedInstalledSeen == nil {
						mergedInstalledSeen = make(map[int]map[models.PackageInfo]struct{})
					}
					seen := mergedInstalledSeen[idx]
					if seen == nil {
						seen = make(map[models.PackageInfo]struct{}, len(deduped[idx].installed)+len(target.installed))
						for _, inst := range deduped[idx].installed {
							seen[inst] = struct{}{}
						}
						mergedInstalledSeen[idx] = seen
					}
					for _, inst := range target.installed {
						if _, dup := seen[inst]; !dup {
							seen[inst] = struct{}{}
							deduped[idx].installed = append(deduped[idx].installed, inst)
						}
					}
					continue
				}
				mergedSameVer[svk] = len(deduped)
				deduped = append(deduped, target)
			}
			targets = deduped
		}
		type cveBaseFPKey struct{ exactName, fpEco string }
		type cveBaseNameVerKey struct{ exactName, fpEco, version string }
		activeTargets := targets[:0]
		for _, target := range targets {
			if runningResolved && target.key != canonicalRunningKey &&
				kernelposture.IsKernelImagePackage(target.pkg) &&
				kernelposture.SameKernelTrack(target.pkg, *kernelAssessment.RunningPackage) {
				continue
			}
			activeTargets = append(activeTargets, target)
		}
		targets = activeTargets
		targetFPEcos := make([]string, len(targets))
		targetCanonEcos := make([]string, len(targets))
		var emittedRawBaseCount map[cveBaseFPKey]int
		var emittedVerByRawBase map[cveBaseFPKey]map[string]struct{}
		var emittedCaseByRawBase map[cveBaseFPKey]map[string]struct{}
		var installedBaseFPCount map[cveBaseFPKey]int
		var installedCaseVariants map[cveBaseFPKey]map[string]struct{}
		var ecoCountByBaseVer map[cveBaseNameVerKey]int
		var distinctCanonEcosByBaseFP map[cveBaseFPKey]map[string]struct{}
		if len(targets) > 0 {
			targetLowerNames := make(map[string]struct{}, len(targets))
			targetHostDistro := osvHostDistro(host, facts)
			for i, target := range targets {
				if strings.EqualFold(strings.TrimSpace(target.fixEcosystem), models.EcosystemThirdParty) || models.IsThirdPartyDebPackage(target.pkg) {
					targetCanonEcos[i] = strings.ToLower(models.EcosystemThirdParty)
				} else {
					evEco := strings.TrimSpace(target.pkg.Ecosystem)
					if evEco == "" {
						if target.fixEcosystem != "" {
							evEco = target.fixEcosystem
						} else {
							evEco = effectivePackageEvidenceEcosystemForHost(target.pkg, targetHostDistro, hostVer)
						}
					}
					targetCanonEcos[i] = canonicalEvidenceEcoForHostDistro(evEco, targetHostDistro, hostVer)
				}
				resolvedFP := false
				if rawCands := rawPackagesByKey[target.key]; len(rawCands) > 0 {
					targetTP := models.IsThirdPartyDebPackage(target.pkg)
					instArches := make(map[string]struct{}, len(target.installed))
					for _, inst := range target.installed {
						instArches[purl.CanonicalArch(inst.Arch)] = struct{}{}
					}
					for _, cand := range rawCands {
						if models.IsThirdPartyDebPackage(cand) != targetTP {
							continue
						}
						candCanon := strings.ToLower(models.EcosystemThirdParty)
						if !models.IsThirdPartyDebPackage(cand) {
							candEvEco := strings.TrimSpace(cand.Ecosystem)
							if candEvEco == "" {
								candEvEco = effectivePackageEvidenceEcosystemForHost(cand, targetHostDistro, hostVer)
							}
							candCanon = canonicalEvidenceEcoForHostDistro(candEvEco, targetHostDistro, hostVer)
						}
						if targetCanonEcos[i] != "" && candCanon != "" && candCanon != targetCanonEcos[i] {
							continue
						}
						candArch := purl.CanonicalArch(cand.Arch)
						if len(instArches) > 0 && candArch != "" {
							if _, ok := instArches[candArch]; !ok {
								if _, hasEmpty := instArches[""]; !hasEmpty {
									continue
								}
							}
						}
						targetFPEcos[i] = cand.Ecosystem
						resolvedFP = true
						break
					}
				}
				if !resolvedFP {
					targetFPEcos[i] = rawFPIdx.resolveFPEcosystem(target.key, target.pkg, target.fixEcosystem)
				}
				lowerName := strings.ToLower(strings.TrimSpace(target.pkg.Name))
				if raw, ok := legacyRPM[lowerName]; ok && raw.Name == target.pkg.Name && raw.Version == target.pkg.Version &&
					raw.Ecosystem == targetFPEcos[i] && purl.CanonicalArch(raw.Arch) == purl.CanonicalArch(target.pkg.Arch) {
					targetFPEcos[i] = "Red Hat"
				}
				targetLowerNames[lowerName] = struct{}{}
			}
			if len(targets) > 1 || len(facts.Packages) > 1 {
				baseCount := make(map[cveBaseFPKey]int, len(targets))
				anyBaseCollision := false
				for i, target := range targets {
					fpk := cveBaseFPKey{strings.ToLower(target.pkg.Name), strings.ToLower(targetFPEcos[i])}
					baseCount[fpk]++
					if baseCount[fpk] > 1 {
						anyBaseCollision = true
					}
				}
				emittedRawBaseCount = baseCount
				if anyBaseCollision {
					emittedVerByRawBase = make(map[cveBaseFPKey]map[string]struct{}, len(targets))
					emittedCaseByRawBase = make(map[cveBaseFPKey]map[string]struct{}, len(targets))
					ecoCountByBaseVer = make(map[cveBaseNameVerKey]int, len(targets))
					distinctCanonEcosByBaseFP = make(map[cveBaseFPKey]map[string]struct{}, len(targets))
					for i, target := range targets {
						exactName := strings.TrimSpace(target.pkg.Name)
						lowerName := strings.ToLower(target.pkg.Name)
						lowerFPEco := strings.ToLower(targetFPEcos[i])
						ver := strings.TrimSpace(target.pkg.Version)
						fpk := cveBaseFPKey{lowerName, lowerFPEco}
						if emittedCaseByRawBase[fpk] == nil {
							emittedCaseByRawBase[fpk] = make(map[string]struct{}, 1)
						}
						emittedCaseByRawBase[fpk][exactName] = struct{}{}
						if distinctCanonEcosByBaseFP[fpk] == nil {
							distinctCanonEcosByBaseFP[fpk] = make(map[string]struct{}, 1)
						}
						distinctCanonEcosByBaseFP[fpk][targetCanonEcos[i]] = struct{}{}
						ecoCountByBaseVer[cveBaseNameVerKey{exactName, lowerFPEco, ver}]++
						canonVer := canonicalVersionForCarry(ver, targetCanonEcos[i])
						if emittedVerByRawBase[fpk] == nil {
							emittedVerByRawBase[fpk] = make(map[string]struct{}, 1)
						}
						emittedVerByRawBase[fpk][canonVer] = struct{}{}
					}
				}
				// Track installed sibling versions in evidence without changing standalone legacy fingerprints.
				runningMatchesInstalled := false
				var installedSameTrackVersions map[string]struct{}
				if runningResolved && kernelAssessment.RunningPackage != nil {
					installedSameTrackVersions = make(map[string]struct{})
					runEco := osvEcosystem(runningPkg)
					for _, instPkg := range facts.Packages {
						if !kernelposture.IsKernelImagePackage(instPkg) || !kernelposture.SameKernelTrack(instPkg, *kernelAssessment.RunningPackage) {
							continue
						}
						if !strings.EqualFold(instPkg.Name, kernelAssessment.RunningPackage.Name) {
							continue
						}
						installedSameTrackVersions[strings.TrimSpace(instPkg.Version)] = struct{}{}
						if strings.TrimSpace(instPkg.Version) == strings.TrimSpace(kernelAssessment.RunningPackage.Version) {
							runningMatchesInstalled = true
						} else if cmp, err := pkgversion.CompareEcosystem(runEco, instPkg.Version, kernelAssessment.RunningPackage.Version); err == nil && cmp == 0 {
							runningMatchesInstalled = true
						}
					}
				}
				synthesizedSingleKernel := runningResolved && !runningMatchesInstalled && len(installedSameTrackVersions) <= 1
				scanInstalled := func(yield func(models.PackageInfo, string)) {
					for _, instPkg := range facts.Packages {
						lowerName := strings.ToLower(strings.TrimSpace(instPkg.Name))
						if _, ok := targetLowerNames[lowerName]; !ok {
							continue
						}
						instNorm := instPkg
						if models.IsThirdPartyDebPackage(instNorm) {
							instNorm.Ecosystem = models.EcosystemThirdParty
						} else if targetHostDistro != "" || hostVer != "" {
							if normalized := normalizedPackageEcosystemForHost(instNorm, targetHostDistro, hostVer); normalized != "" {
								instNorm.Ecosystem = normalized
							}
						}
						instFixEco := osvEcosystem(instNorm)
						if runningResolved && kernelAssessment.RunningPackage != nil &&
							kernelposture.IsKernelImagePackage(instPkg) &&
							kernelposture.SameKernelTrack(instPkg, *kernelAssessment.RunningPackage) {
							if strings.EqualFold(instPkg.Name, kernelAssessment.RunningPackage.Name) {
								if cmp, err := pkgversion.CompareEcosystem(instFixEco, instPkg.Version, kernelAssessment.RunningPackage.Version); err == nil && cmp == 0 {
									continue
								}
							}
							if synthesizedSingleKernel && pkgKey(instPkg) != canonicalRunningKey {
								continue
							}
						}
						instCanonEco := canonicalEvidenceEcoForHostDistro(effectivePackageEvidenceEcosystemForHost(instPkg, targetHostDistro, hostVer), targetHostDistro, hostVer)
						if strings.EqualFold(strings.TrimSpace(instFixEco), models.EcosystemThirdParty) || models.IsThirdPartyDebPackage(instPkg) {
							instCanonEco = strings.ToLower(models.EcosystemThirdParty)
						}
						yield(instPkg, instCanonEco)
					}
				}
				installedCaseFirst := make(map[cveBaseFPKey]string, len(targets))
				installedVerFirst := make(map[cveBaseFPKey]string, len(targets))
				hasCaseCollision := false
				hasVersionCollision := false
				observeInstalled := func(pkg models.PackageInfo, canonEco string) {
					exactName := strings.TrimSpace(pkg.Name)
					lbk := cveBaseFPKey{strings.ToLower(exactName), canonEco}
					if prev, ok := installedCaseFirst[lbk]; ok {
						if prev != exactName {
							hasCaseCollision = true
						}
					} else {
						installedCaseFirst[lbk] = exactName
					}
					bk := cveBaseFPKey{exactName, canonEco}
					canonVer := canonicalVersionForCarry(strings.TrimSpace(pkg.Version), canonEco)
					if prev, ok := installedVerFirst[bk]; ok {
						if prev != canonVer {
							hasVersionCollision = true
						}
					} else {
						installedVerFirst[bk] = canonVer
					}
				}
				for i, target := range targets {
					observeInstalled(target.pkg, targetCanonEcos[i])
				}
				scanInstalled(observeInstalled)
				if hasCaseCollision || hasVersionCollision {
					installedBaseFPCount = make(map[cveBaseFPKey]int, len(targets))
					installedCaseVariants = make(map[cveBaseFPKey]map[string]struct{}, len(targets))
					seenInstalledVer := make(map[cveBaseNameVerKey]struct{}, len(targets))
					recordInstalledVer := func(pkg models.PackageInfo, canonEco string) {
						exactName := strings.TrimSpace(pkg.Name)
						bk := cveBaseFPKey{exactName, canonEco}
						lbk := cveBaseFPKey{strings.ToLower(exactName), canonEco}
						if installedCaseVariants[lbk] == nil {
							installedCaseVariants[lbk] = make(map[string]struct{}, 1)
						}
						installedCaseVariants[lbk][exactName] = struct{}{}
						canonVer := canonicalVersionForCarry(strings.TrimSpace(pkg.Version), canonEco)
						vk := cveBaseNameVerKey{exactName, canonEco, canonVer}
						if _, dup := seenInstalledVer[vk]; !dup {
							seenInstalledVer[vk] = struct{}{}
							installedBaseFPCount[bk]++
						}
					}
					for i, target := range targets {
						recordInstalledVer(target.pkg, targetCanonEcos[i])
					}
					scanInstalled(recordInstalledVer)
				}
			}
		}
		reachSnap := snap
		effectiveReachIdx := reachIdx
		if !pkgsFreshForAnalysis || !portsFreshForAnalysis || !loadedLibsFreshForAnalysis {
			maskedFacts := facts
			maskedReports := make(map[string]models.CollectorReport, len(facts.CollectorReports)+3)
			for k, v := range facts.CollectorReports {
				maskedReports[k] = v
			}
			markCarriedReport := func(col string) {
				rep := maskedReports[col]
				rep.Authoritative = false
				rep.Status = models.CollectorStatusUnavailable
				at := freshNow
				rep.Observation = &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at}
				maskedReports[col] = rep
			}
			if !loadedLibsFreshForAnalysis {
				maskedFacts.LoadedLibraries = nil
				markCarriedReport("loaded_libraries")
			}
			if !portsFreshForAnalysis {
				maskedFacts.Ports = nil
				markCarriedReport("ports")
			}
			if !pkgsFreshForAnalysis {
				markCarriedReport("packages")
			}
			maskedFacts.CollectorReports = maskedReports
			reachSnap.Facts = maskedFacts
			effectiveReachIdx = newReachabilityIndexForSnapshot(maskedFacts, idx)
		}
		for targetIdx, target := range targets {
			pkg, installed, vulns := target.pkg, target.installed, target.vulns
			runningEco := ""
			if runningResolved {
				runningEco = osvEcosystem(runningPkg)
			} else if kernelAssessment.RunningPackage != nil {
				runningEco = osvEcosystem(*kernelAssessment.RunningPackage)
			}
			targetEco := target.fixEcosystem
			if targetEco == "" {
				targetEco = osvEcosystem(pkg)
			}
			isConfirmedRunningKernel := kernelAssessment.RunningPackage != nil &&
				(kernelAssessment.RebootObservation.State == models.ObservationStatePresent ||
					kernelAssessment.RebootObservation.State == models.ObservationStateAbsent) &&
				strings.EqualFold(pkg.Name, kernelAssessment.RunningPackage.Name) &&
				pkg.Version == kernelAssessment.RunningPackage.Version &&
				(runningEco == "" || targetEco == "" || canonicalEvidenceEcoForHost(targetEco, hostVer) == canonicalEvidenceEcoForHost(runningEco, hostVer)) &&
				(kernelAssessment.RunningPackage.Arch == "" || pkg.Arch == "" || purl.CanonicalArch(pkg.Arch) == purl.CanonicalArch(kernelAssessment.RunningPackage.Arch))
			kernelPkg := isConfirmedRunningKernel || kernelposture.IsKernelImagePackage(pkg)
			severity := highestVulnerabilitySeverity(vulns)
			if isConfirmedRunningKernel && models.SeverityRank(severity) >= models.SeverityRank(models.SeverityHigh) {
				runningKernelHigh = true
			}
			cveIDs := vulnerabilityCVEIDs(vulns)
			evEco := strings.TrimSpace(pkg.Ecosystem)
			if evEco == "" && strings.TrimSpace(pkg.Manager) != "" && target.fixEcosystem != "" {
				evEco = target.fixEcosystem
			}
			evidence := map[string]any{
				"package":         pkg.Name,
				"version":         pkg.Version,
				"ecosystem":       evEco,
				"vulnerabilities": vulnIDs(vulns),
			}
			if targetEco != "" && ((evEco == "" && strings.TrimSpace(pkg.Manager) == "") ||
				(ecosystemNeedsHostVersion(evEco) && strings.Contains(targetEco, ":")) ||
				ecosystemCanBeThirdPartyDeb(evEco) ||
				(strings.EqualFold(targetEco, models.EcosystemThirdParty) && !strings.EqualFold(evEco, models.EcosystemThirdParty))) {
				evidence["osv_ecosystem"] = targetEco
			}
			for _, raw := range rawPackagesByKey[target.key] {
				if PackageRequiresHostIdentity(raw, targetEco, collHostDistro) {
					evidence["host_identity_inferred"] = true
					break
				}
			}
			installedArches := uniquePackageArches(installed)
			if len(installedArches) == 1 {
				evidence["arch"] = installedArches[0]
			} else if len(installedArches) > 1 {
				evidence["arches"] = installedArches
			}
			var resolution packageExposureResolution
			if pkgsFreshForAnalysis && (portsFreshForAnalysis || loadedLibsFreshForAnalysis) {
				resolution = resolveHostPackageExposure(&reachSnap, reachSnap.Facts, idx.fwIdx, effectiveReachIdx, freshNow, pkg.Name, installed)
			}
			socket, exposed := resolution.socket, resolution.exposed
			if !pkgsFreshForAnalysis || !portsFreshForAnalysis {
				exposed = false
			}
			displayVersion := pkg.Version
			if resolution.linkedVersion != "" {
				displayVersion = resolution.linkedVersion
				evidence["version"] = displayVersion
			} else if resolution.linkedPkg != nil && strings.TrimSpace(resolution.linkedPkg.Version) != "" {
				displayVersion = strings.TrimSpace(resolution.linkedPkg.Version)
				evidence["version"] = displayVersion
			}
			linkedArch := strings.TrimSpace(resolution.linkedArch)
			if linkedArch == "" && resolution.linkedPkg != nil {
				linkedArch = strings.TrimSpace(resolution.linkedPkg.Arch)
			}
			if linkedArch != "" {
				if len(installed) > 1 {
					evidence["linked_arch"] = linkedArch
				} else {
					evidence["arch"] = linkedArch
				}
			}
			if resolution.linkedPkg != nil {
				linkedEco := strings.TrimSpace(resolution.linkedPkg.Ecosystem)
				if linkedEco == "" && strings.TrimSpace(resolution.linkedPkg.Manager) != "" && target.fixEcosystem != "" {
					linkedEco = target.fixEcosystem
				}
				evidence["ecosystem"] = linkedEco
				if targetEco != "" && ((linkedEco == "" && strings.TrimSpace(resolution.linkedPkg.Manager) == "") ||
					(ecosystemNeedsHostVersion(linkedEco) && strings.Contains(targetEco, ":")) ||
					ecosystemCanBeThirdPartyDeb(linkedEco) ||
					(strings.EqualFold(targetEco, models.EcosystemThirdParty) && !strings.EqualFold(linkedEco, models.EcosystemThirdParty))) {
					evidence["osv_ecosystem"] = targetEco
				} else {
					delete(evidence, "osv_ecosystem")
				}
			}
			running := pkgsFreshForAnalysis && hostRuntimeIdx.packageRunning(pkg.Name)
			if pkgsFreshForAnalysis && ((portsFreshForAnalysis && socket.Port != 0) || resolution.loaded) {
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
				scope := classifyExposureScopeWithOptions(socket, host, facts, idx.fwIdx, freshNow, ingestNow, exposureCarried, true)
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
			fixEcosystem := target.fixEcosystem
			if fixEcosystem == "" {
				fixEcosystem = pkg.Ecosystem
			}
			nonMonotonicFix := false
			var scalarComparator string
			mixedScalarComparator := false
			for _, vuln := range vulns {
				if strings.TrimSpace(vuln.Fixed) == "" {
					continue
				}
				comp, mixed := vulnFixComparator(fixEcosystem, vuln)
				proofEco := fixEcosystem
				if !mixed && comp != "" {
					proofEco = comp
				}
				if len(vuln.affectedRanges) > 0 && hasAffectedVersionAtOrAbove(fixEcosystem, proofEco, vuln.affectedRanges, vuln.Fixed) {
					nonMonotonicFix = true
				}
				if mixed {
					mixedScalarComparator = true
				} else {
					normComp := comp
					if normComp == "" {
						normComp = "ecosystem"
					}
					if scalarComparator == "" {
						scalarComparator = normComp
					} else if scalarComparator != normComp {
						mixedScalarComparator = true
					}
				}
			}
			if nonMonotonicFix {
				evidence["fix_non_monotonic"] = true
			}
			if mixedScalarComparator {
				evidence["fix_comparator"] = "mixed"
			} else if scalarComparator == "semver" {
				evidence["fix_comparator"] = "semver"
			}
			scalarFixed, allFixed, anyFixed, anyFixUnknown := aggregatePackageFixEvidence(fixEcosystem, vulns, nonMonotonicFix, scalarComparator, mixedScalarComparator)
			remediation := fmt.Sprintf("No distribution patch is available yet for %s %s; monitor upstream advisories or restrict exposure.", pkg.Name, displayVersion)
			remediationCmd := ""
			switch {
			case allFixed:
				if scalarFixed != "" {
					evidence["fixed_version"] = scalarFixed
				}
				evidence["fix_available"] = true
				remediation = fmt.Sprintf("Update %s to a patched version.", pkg.Name)
				remediationCmd = packageUpgradeCommand(pkg)
			case anyFixUnknown:
				evidence["fix_status"] = "unknown"
				remediation = fmt.Sprintf("Advisory fix information for %s %s could not be fully retrieved; verify distribution advisories or restrict exposure.", pkg.Name, displayVersion)
			case anyFixed:
				evidence["fix_available"] = false
				remediation = fmt.Sprintf("Update %s to address advisories with available fixes; other advisories on %s %s do not have a distribution patch yet.", pkg.Name, pkg.Name, displayVersion)
				remediationCmd = packageUpgradeCommand(pkg)
			default:
				evidence["fix_available"] = false
			}
			pkgIncomplete := func(p models.PackageInfo, ecoOverride string) bool {
				if !osvFailed || len(incompleteOSVPackages) == 0 {
					return false
				}
				if incompleteByCanon == nil {
					incompleteByCanon = buildIncompleteCanonIndexForHost(incompleteOSVPackages, host, facts)
				}
				if _, failed := incompleteOSVPackages[OSVPackageCacheKey(p)]; failed {
					return true
				}
				if _, failed := incompleteByCanon[osvCanonUnmatchedKey(osvEcosystem(p), p.Name, p.Version)]; failed {
					return true
				}
				if ecoOverride != "" {
					if _, failed := incompleteOSVPackages[OSVPackageCacheKey(models.PackageInfo{
						Name: p.Name, Version: p.Version, Ecosystem: ecoOverride, Manager: p.Manager,
					})]; failed {
						return true
					}
					if _, failed := incompleteByCanon[osvCanonUnmatchedKey(ecoOverride, p.Name, p.Version)]; failed {
						return true
					}
				}
				return false
			}
			targetOSVFailed := osvFailed && len(incompleteOSVPackages) == 0
			if osvFailed && len(incompleteOSVPackages) > 0 {
				if pkgIncomplete(pkg, fixEcosystem) {
					targetOSVFailed = true
				} else {
					for _, cand := range installed {
						if pkgIncomplete(cand, fixEcosystem) {
							targetOSVFailed = true
							break
						}
					}
				}
			}
			if targetOSVFailed {
				evidence["fix_status"] = "unknown"
			}
			if isConfirmedRunningKernel && kernelAssessment.RebootRequired && kernelAssessment.InstalledLatest != nil && len(vulns) > 0 {
				latestCovered := true
				osvSourceRanNow := !hasOSVReport || osvReport.OSVEvaluated || osvReport.BundleEvaluated
				if !policy.EnableOSV || !osvCanEval || len(queryPackages) == 0 || !hasEligibleQueries || !osvSourceRanNow || !runningKernelEligible {
					latestCovered = false
				} else if osvFailed && len(incompleteOSVPackages) == 0 {
					latestCovered = false
				} else if kernelAssessment.RunningPackage != nil {
					runNorm := normalizedKernelPackage(*kernelAssessment.RunningPackage, host, facts)
					if osvFailed && len(incompleteOSVPackages) > 0 {
						if pkgIncomplete(runNorm, osvEcosystem(runNorm)) {
							latestCovered = false
						} else if src := strings.TrimSpace(runNorm.Source); src != "" && !strings.EqualFold(src, runNorm.Name) && !isLinuxMetaSource(src) {
							runSrc := runNorm
							runSrc.Name = src
							if pkgIncomplete(runSrc, osvEcosystem(runSrc)) {
								latestCovered = false
							}
						}
					}
					if latestCovered && hasOSVReport && osvReport.BundleEvaluated && !osvReport.OSVEvaluated {
						if activeBundle == nil || osvReport.BundleErr != nil || osvReport.BundleExpired || !activeBundle.CoversPackageEcosystem(runNorm) {
							latestCovered = false
						} else if src := strings.TrimSpace(runNorm.Source); src != "" && !strings.EqualFold(src, runNorm.Name) && !isLinuxMetaSource(src) {
							runSrc := runNorm
							runSrc.Name = src
							if !activeBundle.CoversPackageEcosystem(runSrc) {
								latestCovered = false
							}
						}
					}
				}
				latestNorm := normalizedKernelPackage(*kernelAssessment.InstalledLatest, host, facts)
				latestPeers := []models.PackageInfo{latestNorm}
				if src := strings.TrimSpace(latestNorm.Source); src != "" && !strings.EqualFold(src, latestNorm.Name) && !isLinuxMetaSource(src) {
					sp := latestNorm
					sp.Name = src
					latestPeers = append(latestPeers, sp)
				}
				if latestCovered && osvFailed && len(incompleteOSVPackages) > 0 {
					for _, lp := range latestPeers {
						if pkgIncomplete(lp, osvEcosystem(lp)) {
							latestCovered = false
							break
						}
					}
				}
				for _, lp := range latestPeers {
					if !latestCovered {
						break
					}
					lpEco := osvEcosystem(lp)
					lpTP := models.IsThirdPartyDebPackage(lp)
					for _, otherT := range targets {
						if len(otherT.vulns) == 0 {
							continue
						}
						if !strings.EqualFold(strings.TrimSpace(otherT.pkg.Name), strings.TrimSpace(lp.Name)) {
							continue
						}
						if canonicalVersionForCarry(otherT.pkg.Version, lpEco) != canonicalVersionForCarry(lp.Version, lpEco) {
							continue
						}
						if models.IsThirdPartyDebPackage(otherT.pkg) != lpTP {
							continue
						}
						if !lpTP && canonicalEvidenceEcoForHost(otherT.fixEcosystem, hostVer) != canonicalEvidenceEcoForHost(lpEco, hostVer) {
							continue
						}
						if strings.TrimSpace(otherT.pkg.Arch) != "" && strings.TrimSpace(lp.Arch) != "" &&
							purl.CanonicalArch(otherT.pkg.Arch) != purl.CanonicalArch(lp.Arch) {
							continue
						}
						latestCovered = false
						break
					}
					if !latestCovered {
						break
					}
				}
				if latestCovered && hasOSVReport && osvReport.BundleEvaluated && !osvReport.OSVEvaluated {
					if osvReport.BundleErr != nil || osvReport.BundleExpired || activeBundle == nil {
						latestCovered = false
					} else {
						for _, lp := range latestPeers {
							if !activeBundle.CoversPackageEcosystem(lp) {
								latestCovered = false
								break
							}
						}
						if latestCovered {
							if bundleOut, bundleRep, err := activeBundle.QueryBatchOSVReport(ctx, latestPeers); err != nil || bundleRep.Incomplete() || len(bundleOut) > 0 {
								latestCovered = false
							}
						}
					}
				} else if latestCovered && !osvQueryEligible(latestNorm) {
					if activeBundle == nil || !hasOSVReport || !osvReport.BundleEvaluated || osvReport.BundleErr != nil || osvReport.BundleExpired {
						latestCovered = false
					} else {
						for _, lp := range latestPeers {
							if !activeBundle.CoversPackageEcosystem(lp) {
								latestCovered = false
								break
							}
						}
						if latestCovered {
							if bundleOut, bundleRep, err := activeBundle.QueryBatchOSVReport(ctx, latestPeers); err != nil || bundleRep.Incomplete() || len(bundleOut) > 0 {
								latestCovered = false
							}
						}
					}
				} else if latestCovered && hasOSVReport && len(osvReport.PerPackage) > 0 {
					for _, lp := range latestPeers {
						lpEco := osvEcosystem(lp)
						for _, oc := range osvReport.PerPackage {
							if len(oc.Vulns) == 0 || oc.Name != lp.Name {
								continue
							}
							if canonicalVersionForCarry(oc.Version, lpEco) != canonicalVersionForCarry(lp.Version, lpEco) {
								continue
							}
							ocEco := NormalizeOutcomeEcosystemForHost(strings.TrimSpace(oc.Ecosystem), host, facts)
							if ocEco != "" && !osvEcosystemMatches(ocEco, lpEco) {
								continue
							}
							if strings.TrimSpace(oc.Arch) != "" && strings.TrimSpace(lp.Arch) != "" &&
								purl.CanonicalArch(oc.Arch) != purl.CanonicalArch(lp.Arch) {
								continue
							}
							latestCovered = false
							break
						}
						if !latestCovered {
							break
						}
					}
					if latestCovered && activeBundle != nil && osvReport.BundleEvaluated && osvReport.BundleErr == nil && !osvReport.BundleExpired {
						if bundleOut, bundleRep, err := activeBundle.QueryBatchOSVReport(ctx, latestPeers); err != nil || bundleRep.Incomplete() || len(bundleOut) > 0 {
							latestCovered = false
						}
					}
				}
				if targetOSVFailed || !latestCovered {
					runningKernelRebootRemediationBlocked = true
				} else {
					allSatisfied := true
					for _, vuln := range vulns {
						if vuln.FixUnknown || strings.TrimSpace(vuln.Fixed) == "" {
							allSatisfied = false
							break
						}
						if len(vuln.affectedRanges) > 0 && versionRangesMatchAnyForEcosystem(fixEcosystem, vuln.affectedRanges, kernelAssessment.InstalledLatest.Version) {
							allSatisfied = false
							break
						}
						cmpEco := fixEcosystem
						if comp, mixed := vulnFixComparator(fixEcosystem, vuln); mixed {
							allSatisfied = false
							break
						} else if comp != "" {
							cmpEco = comp
						}
						cmp, err := pkgversion.CompareEcosystem(cmpEco, kernelAssessment.InstalledLatest.Version, vuln.Fixed)
						if err != nil || cmp < 0 {
							allSatisfied = false
							break
						}
					}
					if allSatisfied {
						remediation = fmt.Sprintf("Kernel %s is already installed with the fix; reboot the host to boot the installed kernel.", kernelAssessment.InstalledLatest.Version)
						remediationCmd = "sudo reboot"
					} else {
						runningKernelRebootRemediationBlocked = true
					}
				}
			}
			if !targetOSVFailed && len(vulns) > 0 && !nonMonotonicFix {
				emitPerAdvisoryFixes := allFixed || (!kernelPkg && anyFixed && !anyFixUnknown)
				if emitPerAdvisoryFixes {
					fixArches := uniquePackageArches(installed)
					if len(fixArches) == 0 {
						fixArches = []string{uniquePackageArch(installed)}
					}
					fixMgr := uniquePackageManager(installed)
					fixes := make([]models.PackageFixRequirement, 0, len(vulns)*2*len(fixArches))
					seen := make(map[string]int, len(vulns)*2*len(fixArches))
					irreconcilable := false
					addFix := func(advisoryID, fixedVersion, comparator string) {
						advisoryID = strings.TrimSpace(advisoryID)
						if advisoryID == "" {
							return
						}
						if strings.HasPrefix(strings.ToUpper(advisoryID), "CVE-") {
							advisoryID = strings.ToUpper(advisoryID)
						}
						for _, fixArch := range fixArches {
							key := strings.ToUpper(advisoryID) + "\x00" + purl.CanonicalArch(fixArch)
							if idx, ok := seen[key]; ok {
								if fixes[idx].Comparator != comparator {
									irreconcilable = true
									return
								}
								existing := fixes[idx].RequiredFixedVersion
								cmpEco := fixEcosystem
								if comparator != "" {
									cmpEco = comparator
								}
								cmp, err := pkgversion.CompareEcosystem(cmpEco, existing, fixedVersion)
								if err != nil {
									irreconcilable = true
									return
								}
								if cmp < 0 || (cmp == 0 && fixedVersion < existing) {
									fixes[idx].RequiredFixedVersion = fixedVersion
								}
								continue
							}
							seen[key] = len(fixes)
							fixes = append(fixes, models.PackageFixRequirement{
								AdvisoryID:             advisoryID,
								Ecosystem:              fixEcosystem,
								Comparator:             comparator,
								PackageName:            pkg.Name,
								CaseSensitive:          IsRPMEcosystem(fixEcosystem) || IsRPMEcosystem(pkg.Manager),
								Manager:                fixMgr,
								Arch:                   fixArch,
								RequiredFixedVersion:   fixedVersion,
								AdvisorySourceIdentity: pkg.Source,
							})
						}
					}
					for _, vuln := range vulns {
						if vuln.FixUnknown || strings.TrimSpace(vuln.Fixed) == "" {
							continue
						}
						comp, mixed := vulnFixComparator(fixEcosystem, vuln)
						if mixed {
							if allFixed {
								irreconcilable = true
								break
							}
							continue
						}
						if mixedScalarComparator && comp == "" {
							comp = fixEcosystem
						}
						addFix(vuln.ID, vuln.Fixed, comp)
						if irreconcilable {
							break
						}
						for _, alias := range vuln.Aliases {
							if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(alias)), "CVE-") {
								addFix(alias, vuln.Fixed, comp)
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
							if fixes[i].AdvisoryID != fixes[j].AdvisoryID {
								return fixes[i].AdvisoryID < fixes[j].AdvisoryID
							}
							return fixes[i].Arch < fixes[j].Arch
						})
						evidence["advisory_fixes"] = fixes
					}
				}
			}
			if targetOSVFailed || strings.EqualFold(graphEvidenceString(evidence, "fix_status"), "unknown") {
				evidence["fix_status"] = "unknown"
				delete(evidence, "fixed_version")
				delete(evidence, "fix_available")
				delete(evidence, "advisory_fixes")
				subject := pkg.Name
				if displayVersion != "" {
					subject = pkg.Name + " " + displayVersion
				}
				if kernelPkg {
					remediation = fmt.Sprintf("Advisory fix information for %s could not be conclusively verified; verify distribution kernel advisories and reboot once patched.", subject)
				} else {
					remediation = fmt.Sprintf("Advisory fix information for %s could not be fully retrieved; verify distribution advisories or restrict exposure.", subject)
				}
				remediationCmd = ""
			}
			fpEcosystem := targetFPEcos[targetIdx]
			exactName := strings.TrimSpace(pkg.Name)
			lowerRawName := strings.ToLower(pkg.Name)
			lowerName := strings.ToLower(exactName)
			lowerFPEco := strings.ToLower(fpEcosystem)
			fpParts := []string{"package", lowerRawName, lowerFPEco}
			canonEco := targetCanonEcos[targetIdx]
			rawBaseKey := cveBaseFPKey{lowerRawName, lowerFPEco}
			rawBaseCollides := emittedRawBaseCount != nil && emittedRawBaseCount[rawBaseKey] > 1
			if rawBaseCollides || installedCaseVariants != nil {
				lbk := cveBaseFPKey{lowerName, canonEco}
				emittedCaseCollision := rawBaseCollides && len(emittedCaseByRawBase[rawBaseKey]) > 1
				installedCaseCollision := installedCaseVariants != nil && len(installedCaseVariants[lbk]) > 1
				if emittedCaseCollision {
					fpParts = append(fpParts, "case:"+exactName)
				}
				if emittedCaseCollision || installedCaseCollision {
					evidence["case_disambiguated"] = true
					if fixes, ok := evidence["advisory_fixes"].([]models.PackageFixRequirement); ok {
						for fi := range fixes {
							fixes[fi].CaseSensitive = true
						}
					}
				}
			}
			if rawBaseCollides || installedBaseFPCount != nil {
				bk := cveBaseFPKey{exactName, canonEco}
				ver := strings.TrimSpace(pkg.Version)
				if rawBaseCollides && len(emittedVerByRawBase[rawBaseKey]) > 1 {
					fpParts = append(fpParts, "ver:"+ver)
					evidence["version_disambiguated"] = true
				} else if installedBaseFPCount != nil && installedBaseFPCount[bk] > 1 {
					evidence["version_disambiguated"] = true
				}
				ecoDisambig := rawBaseCollides && (ecoCountByBaseVer[cveBaseNameVerKey{exactName, lowerFPEco, ver}] > 1 ||
					(distinctCanonEcosByBaseFP != nil && len(distinctCanonEcosByBaseFP[rawBaseKey]) > 1))
				if ecoDisambig {
					ecoTag := strings.ToLower(strings.TrimSpace(target.fixEcosystem))
					if ecoTag == "" {
						ecoTag = canonEco
					}
					if ecoTag != "" {
						fpParts = append(fpParts, "eco:"+ecoTag)
					}
				}
			}
			cveTitle := fmt.Sprintf("Vulnerable package: %s %s", pkg.Name, displayVersion)
			cveDesc := fmt.Sprintf("%s %s has %d known vulnerability(ies), including %s.", pkg.Name, displayVersion, len(vulns), cappedJoin(cveIDs, 3))
			if !pkgsFreshForAnalysis {
				evidence["evidence_unverified"] = true
				cveTitle = fmt.Sprintf("Potentially vulnerable package: %s %s (unverified package evidence)", pkg.Name, displayVersion)
				cveDesc = fmt.Sprintf("%s %s was observed in stale or unverified package inventory and matches %d known vulnerability(ies), including %s.", pkg.Name, displayVersion, len(vulns), cappedJoin(cveIDs, 3))
			}
			finding := add(findingSpec{
				RuleID:           RuleCVEPackage,
				Category:         models.CategoryCVE,
				Severity:         severity,
				Title:            cveTitle,
				Description:      cveDesc,
				Evidence:         evidence,
				Remediation:      remediation,
				RemediationCmd:   remediationCmd,
				CVEIDs:           cveIDs,
				Service:          pkg.Name,
				FingerprintParts: fpParts,
			})
			var reachPorts []int
			if socket.Port > 0 {
				reachPorts = []int{socket.Port}
			}
			var reachability models.ReachabilityDecision
			if len(installed) == 1 {
				candidate := installed[0]
				candVer := candidate.Version
				if candVer == "" {
					candVer = pkg.Version
				}
				reachability = aggregateReachabilityDecision(EvaluateReachability(ReachabilityRequest{
					Snapshot:       &reachSnap,
					PackageName:    pkg.Name,
					PackageVersion: candVer,
					Architecture:   candidate.Arch,
					CaseSensitive:  IsRPMEcosystem(fixEcosystem) || IsRPMEcosystem(pkg.Manager) || IsRPMEcosystem(candidate.Ecosystem) || IsRPMEcosystem(candidate.Manager),
					Service:        pkg.Name,
					Ports:          reachPorts,
					Exposed:        exposed,
					Now:            freshNow,
					Index:          effectiveReachIdx,
				}))
			} else {
				decisions := make([]models.ReachabilityDecision, 0, len(installed))
				for _, candidate := range installed {
					candVer := candidate.Version
					if candVer == "" {
						candVer = pkg.Version
					}
					decisions = append(decisions, EvaluateReachability(ReachabilityRequest{
						Snapshot:       &reachSnap,
						PackageName:    pkg.Name,
						PackageVersion: candVer,
						Architecture:   candidate.Arch,
						CaseSensitive:  IsRPMEcosystem(fixEcosystem) || IsRPMEcosystem(pkg.Manager) || IsRPMEcosystem(candidate.Ecosystem) || IsRPMEcosystem(candidate.Manager),
						Service:        pkg.Name,
						Ports:          reachPorts,
						Exposed:        exposed,
						Now:            freshNow,
						Index:          effectiveReachIdx,
					}))
				}
				reachability = aggregateReachabilityDecisions(decisions)
			}
			finding.Reachability = &reachability
			findings[len(findings)-1].Reachability = &reachability
			cveFindings = append(cveFindings, cveExposure{finding, socket, exposed, fixEcosystem})
		}
	}

	osvSourceRan := !hasOSVReport || osvReport.OSVEvaluated || osvReport.BundleEvaluated
	hasNamedQueries := slices.ContainsFunc(queryPackages, func(p models.PackageInfo) bool {
		return strings.TrimSpace(p.Name) != ""
	})
	osvEvaluated := policy.EnableOSV && osvCanEval && len(queryPackages) > 0 && hasEligibleQueries && !osvFailed && osvSourceRan
	osvPartialEvaluated := policy.EnableOSV && osvCanEval && len(queryPackages) > 0 && hasEligibleQueries && (!osvFailed || len(incompleteOSVPackages) > 0) && osvSourceRan
	osvUnavailable := policy.EnableOSV && hasNamedQueries && (!osvCanEval || (hasEligibleQueries && hasOSVReport && !osvSourceRan && !osvFailed))
	runningKernelOSVFailed := osvFailed && len(incompleteOSVPackages) == 0
	if osvFailed && len(incompleteOSVPackages) > 0 && kernelAssessment.RunningPackage != nil {
		if incompleteByCanon == nil {
			incompleteByCanon = buildIncompleteCanonIndexForHost(incompleteOSVPackages, host, facts)
		}
		runNorm := normalizedKernelPackage(*kernelAssessment.RunningPackage, host, facts)
		_, exactFailed := incompleteOSVPackages[OSVPackageCacheKey(runNorm)]
		_, canonFailed := incompleteByCanon[osvCanonUnmatchedKey(osvEcosystem(runNorm), runNorm.Name, runNorm.Version)]
		runningKernelOSVFailed = exactFailed || canonFailed
		if !runningKernelOSVFailed {
			if src := strings.TrimSpace(runNorm.Source); src != "" && !strings.EqualFold(src, runNorm.Name) && !isLinuxMetaSource(src) {
				runSrc := runNorm
				runSrc.Name = src
				_, srcExact := incompleteOSVPackages[OSVPackageCacheKey(runSrc)]
				_, srcCanon := incompleteByCanon[osvCanonUnmatchedKey(osvEcosystem(runSrc), runSrc.Name, runSrc.Version)]
				runningKernelOSVFailed = srcExact || srcCanon
			}
		}
	}
	bundleOnlyEval := hasOSVReport && osvReport.BundleEvaluated && !osvReport.OSVEvaluated
	bundleRunningCovered := true
	if bundleOnlyEval && kernelAssessment.RunningPackage != nil {
		if activeBundle == nil {
			bundleRunningCovered = false
		} else {
			runNorm := normalizedKernelPackage(*kernelAssessment.RunningPackage, host, facts)
			if !activeBundle.CoversPackageEcosystem(runNorm) {
				bundleRunningCovered = false
			} else if src := strings.TrimSpace(runNorm.Source); src != "" && !strings.EqualFold(src, runNorm.Name) && !isLinuxMetaSource(src) {
				sp := runNorm
				sp.Name = src
				if !activeBundle.CoversPackageEcosystem(sp) {
					bundleRunningCovered = false
				}
			}
		}
	}
	kernelQuerySucceeded := osvPartialEvaluated && !runningKernelOSVFailed && bundleRunningCovered && kernelAssessment.RunningPackage != nil &&
		(kernelAssessment.RebootObservation.State == models.ObservationStatePresent ||
			kernelAssessment.RebootObservation.State == models.ObservationStateAbsent) &&
		runningKernelEligible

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
		installedKernelVerifiedPatched := false
		if policy.EnableOSV && osvCanEval && osvSourceRan && kernelQuerySucceeded && !runningKernelRebootRemediationBlocked && kernelAssessment.InstalledLatest != nil {
			latestNorm := normalizedKernelPackage(*kernelAssessment.InstalledLatest, host, facts)
			latestPeers := []models.PackageInfo{latestNorm}
			if src := strings.TrimSpace(latestNorm.Source); src != "" && !strings.EqualFold(src, latestNorm.Name) && !isLinuxMetaSource(src) {
				sp := latestNorm
				sp.Name = src
				latestPeers = append(latestPeers, sp)
			}
			if hasOSVReport && osvReport.BundleEvaluated && !osvReport.OSVEvaluated && osvReport.BundleErr == nil && !osvReport.BundleExpired && activeBundle != nil {
				allCovered := len(latestPeers) > 0
				for _, lp := range latestPeers {
					if !activeBundle.CoversPackageEcosystem(lp) {
						allCovered = false
						break
					}
				}
				if allCovered {
					if bundleOut, bundleRep, err := activeBundle.QueryBatchOSVReport(ctx, latestPeers); err == nil && !bundleRep.Incomplete() && len(bundleOut) == 0 {
						installedKernelVerifiedPatched = true
					}
				}
			} else if hasOSVReport && !osvFailed && len(osvReport.PerPackage) > 0 {
				allEvaluatedClean := true
				for _, lp := range latestPeers {
					if !osvQueryEligible(lp) {
						allEvaluatedClean = false
						break
					}
					lpEco := osvEcosystem(lp)
					matchedLP := false
					for _, oc := range osvReport.PerPackage {
						ocEco := NormalizeOutcomeEcosystemForHost(strings.TrimSpace(oc.Ecosystem), host, facts)
						if oc.Name == lp.Name &&
							canonicalVersionForCarry(oc.Version, lpEco) == canonicalVersionForCarry(lp.Version, lpEco) &&
							(ocEco == "" || osvEcosystemMatches(ocEco, lpEco)) &&
							(strings.TrimSpace(oc.Arch) == "" || strings.TrimSpace(lp.Arch) == "" || purl.CanonicalArch(oc.Arch) == purl.CanonicalArch(lp.Arch)) {
							matchedLP = true
							if len(oc.Vulns) > 0 {
								allEvaluatedClean = false
								break
							}
						}
					}
					if !matchedLP || !allEvaluatedClean {
						allEvaluatedClean = false
						break
					}
				}
				if allEvaluatedClean && activeBundle != nil && osvReport.BundleEvaluated && osvReport.BundleErr == nil && !osvReport.BundleExpired {
					if bundleOut, bundleRep, err := activeBundle.QueryBatchOSVReport(ctx, latestPeers); err != nil || bundleRep.Incomplete() || len(bundleOut) > 0 {
						allEvaluatedClean = false
					}
				}
				installedKernelVerifiedPatched = allEvaluatedClean
			}
		}
		title := "Kernel reboot required to activate patched kernel"
		description := "The running kernel is older than the installed kernel package; reboot to activate the patched kernel."
		if kernelAssessment.RunningPackage != nil && kernelAssessment.InstalledLatest != nil {
			description = fmt.Sprintf("Running kernel %s (%s) is older than installed kernel package %s %s; reboot to activate the patched kernel.", runningKernel, kernelAssessment.RunningPackage.Version, kernelAssessment.InstalledLatest.Name, kernelAssessment.InstalledLatest.Version)
		}
		remediation := "Reboot the host to boot the installed patched kernel."
		remediationCmd := "sudo reboot"
		rebootFinding := add(findingSpec{
			RuleID:         RuleKernelRebootRequired,
			Category:       models.CategoryExposure,
			Severity:       severity,
			Title:          title,
			Description:    description,
			Evidence:       evidence,
			Remediation:    remediation,
			RemediationCmd: remediationCmd,
		})
		if !installedKernelVerifiedPatched {
			applyNeutralKernelRebootWording(&findings[len(findings)-1], runningKernel, kernelAssessment)
			_ = rebootFinding
		}
	}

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
		scope := classifyExposureScopeWithOptions(socket, host, facts, idx.fwIdx, freshNow, ingestNow, exposureCarried, true)
		title := fmt.Sprintf("Network-exposed risky Docker container %q", container.Name)
		description := fmt.Sprintf("Container %q is exposed on port %d with exposure scope %s while running with privileges that turn a service compromise into host compromise.", container.Name, socket.Port, scope)
		if !portsFreshForAnalysis || !dockerFreshForAnalysis {
			title = fmt.Sprintf("Potentially exposed risky Docker container %q (unverified port or container evidence)", container.Name)
			description = fmt.Sprintf("Container %q was previously observed on port %d (stale or carried-forward port/container inventory; exposure scope %s) while configured with elevated privileges.", container.Name, socket.Port, scope)
		} else if scope == ExposureScopePublicHostIP {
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

	type toxicServicePortKey struct {
		service string
		port    int
	}
	bestToxicByPort := make(map[toxicServicePortKey]cveExposure, len(cveFindings))
	toxicPortOrder := make([]toxicServicePortKey, 0, len(cveFindings))
	for _, entry := range cveFindings {
		if models.SeverityRank(entry.finding.Severity) < models.SeverityRank(models.SeverityHigh) || !entry.exposed {
			continue
		}
		k := toxicServicePortKey{strings.ToLower(entry.finding.Service), entry.socket.Port}
		if prev, exists := bestToxicByPort[k]; exists {
			if models.SeverityRank(entry.finding.Severity) > models.SeverityRank(prev.finding.Severity) {
				bestToxicByPort[k] = entry
			}
			continue
		}
		bestToxicByPort[k] = entry
		toxicPortOrder = append(toxicPortOrder, k)
	}
	for _, k := range toxicPortOrder {
		entry := bestToxicByPort[k]
		cve := entry.finding
		socket := entry.socket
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
		if evidenceBool(evidence, "host_identity_inferred") {
			toxicEvidence["host_identity_inferred"] = true
		}
		if ver := graphEvidenceString(evidence, "version"); ver != "" {
			toxicEvidence["version"] = ver
		}
		if arch := graphEvidenceString(evidence, "arch"); arch != "" {
			toxicEvidence["arch"] = arch
		} else if arches := findingEvidenceArches(evidence); len(arches) > 1 {
			toxicEvidence["arches"] = arches
		}
		if linkedArch := graphEvidenceString(evidence, "linked_arch"); linkedArch != "" {
			toxicEvidence["linked_arch"] = linkedArch
		}
		if rawEco := graphEvidenceString(evidence, "ecosystem"); rawEco != "" {
			toxicEvidence["ecosystem"] = rawEco
			if osvEco := graphEvidenceString(evidence, "osv_ecosystem"); osvEco != "" {
				toxicEvidence["osv_ecosystem"] = osvEco
			}
		} else if osvEco := graphEvidenceString(evidence, "osv_ecosystem"); osvEco != "" {
			toxicEvidence["osv_ecosystem"] = osvEco
		} else if entry.normEcosystem != "" {
			toxicEvidence["ecosystem"] = entry.normEcosystem
		}
		applyExposureScopeEvidence(toxicEvidence, scope, FirewallStatusExposed, true)
		title := fmt.Sprintf("Network-exposed service %s has a high or critical vulnerability", cve.Service)
		description := fmt.Sprintf("%s is exposed on %s/%d (exposure scope %s) and has a known high or critical vulnerability (%s).", cve.Service, normalizeProtocol(socket.Protocol), socket.Port, scope, cappedJoin(cve.CVEIDs, 3))
		if !portsFreshForAnalysis {
			title = fmt.Sprintf("Potentially exposed service %s has a high or critical vulnerability (unverified port evidence)", cve.Service)
			description = fmt.Sprintf("%s was previously observed on %s/%d (stale or carried-forward port inventory; exposure scope %s) and has a known high or critical vulnerability (%s).", cve.Service, normalizeProtocol(socket.Protocol), socket.Port, scope, cappedJoin(cve.CVEIDs, 3))
		} else if scope == ExposureScopePublicHostIP {
			title = fmt.Sprintf("Internet-exposed service %s has a high or critical vulnerability", cve.Service)
			description = fmt.Sprintf("%s is reachable from the internet through port %d and has a known high or critical vulnerability (%s).", cve.Service, socket.Port, cappedJoin(cve.CVEIDs, 3))
		}
		if linkage == ExposureLinkageLoadedLibrary {
			listener := observedListenerName(socket)
			toxicEvidence["listener"] = listener
			title = fmt.Sprintf("Network-exposed service %s loads vulnerable package %s", listener, cve.Service)
			description = fmt.Sprintf("Service %s on %s/%d (exposure scope %s) loads vulnerable package %s, which has a known high or critical vulnerability (%s).", listener, normalizeProtocol(socket.Protocol), socket.Port, scope, cve.Service, cappedJoin(cve.CVEIDs, 3))
			if !portsFreshForAnalysis {
				title = fmt.Sprintf("Potentially exposed service %s loads vulnerable package %s (unverified port evidence)", listener, cve.Service)
				description = fmt.Sprintf("Service %s was previously observed on %s/%d (stale or carried-forward port inventory; exposure scope %s) and loads vulnerable package %s (%s).", listener, normalizeProtocol(socket.Protocol), socket.Port, scope, cve.Service, cappedJoin(cve.CVEIDs, 3))
			} else if scope == ExposureScopePublicHostIP {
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
		scope := classifyExposureScopeWithOptions(sshSocket, host, facts, idx.fwIdx, freshNow, ingestNow, exposureCarried, true)
		sshEvidence := map[string]any{
			"port":                    sshPort,
			"permit_root_login":       facts.SSH.PermitRootLogin,
			"password_authentication": facts.SSH.PasswordAuthentication,
			"process":                 sshSocket.Process,
		}
		applyExposureScopeEvidence(sshEvidence, scope, FirewallStatusExposed, true)
		title := "SSH allows root password login on an exposed listener"
		description := fmt.Sprintf("SSH is reachable on %s, permits root login, and accepts passwords, making brute-force compromise of the host likely.", exposureScopePhrase(scope))
		if !portsFreshForAnalysis || !collectorFreshForAnalysis("ssh") {
			title = "SSH potentially allows root password login on an exposed listener (unverified port or SSH evidence)"
			description = fmt.Sprintf("SSH was previously observed on %s (stale or carried-forward port/SSH inventory; current state unverified), permits root login, and accepts passwords.", exposureScopePhrase(scope))
		} else if scope == ExposureScopePublicHostIP {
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
		fimFindings, _, fimLogs = EvaluateFIMWithOptions(workspaceID, host, snap, prev, suppressions, freshNow, opts.CarriedCollectors)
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
		surface = computeAttackSurface(host, snap, findings, idx, freshNow, exposureCarried)
	}
	var drift []models.DriftEvent
	if prev != nil && !opts.SkipDrift {
		drift = computeDrift(workspaceID, host, *prev, snap, freshNow, opts.CarriedCollectors)
	}
	counts := CountOpenFindings(findings)
	return AnalysisResult{
		Findings:                     findings,
		AttackSurface:                surface,
		Drift:                        drift,
		FIMLogEvents:                 fimLogs,
		PostureScore:                 ComputePostureScoreForSnapshot(findings, &snap),
		FindingCounts:                counts,
		OSVFailed:                    osvFailed,
		OSVEvaluated:                 osvEvaluated,
		OSVUnavailable:               osvUnavailable,
		KernelQuerySucceeded:         kernelQuerySucceeded,
		IncompleteOSVPackages:        incompleteOSVPackages,
		UnevaluatedOSVPackages:       unevaluatedOSVPackages,
		comparatorIncompletePackages: comparatorIncompletePackages,
		evaluatedBundle:              activeBundle,
		bundleOnlyEval:               bundleOnlyEval,
	}
}

func groupedSockets(ports []models.ListeningSocket, fwIdx firewallIndex) []models.ListeningSocket {
	index := make(map[socketKey]int, len(ports))
	out := make([]models.ListeningSocket, 0, len(ports))
	for _, socket := range ports {
		key := socketKey{proto: normalizeProtocol(socket.Protocol), port: socket.Port}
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

// NormalizePackagesForOSV normalizes package ecosystems with the host OS release without kernel filtering.
func NormalizePackagesForOSV(pkgs []models.PackageInfo, host models.Host, facts models.SnapshotFacts) []models.PackageInfo {
	return normalizePackagesForOSV(pkgs, host, facts)
}

// OSVPackagesForHost normalizes package ecosystems with the host OS release.
func OSVPackagesForHost(pkgs []models.PackageInfo, host models.Host, facts models.SnapshotFacts) []models.PackageInfo {
	out, _, _ := OSVPackagesForHostWithOptions(pkgs, host, facts, time.Time{}, nil)
	return out
}

func OSVPackagesForHostWithOptions(pkgs []models.PackageInfo, host models.Host, facts models.SnapshotFacts, refNow time.Time, carried map[string]bool) ([]models.PackageInfo, kernelposture.Assessment, map[string]models.PackageInfo) {
	return osvPackagesForHostAt(pkgs, host, facts, time.Time{}, refNow, carried)
}

func OSVPackagesForSnapshot(host models.Host, snap models.Snapshot, now time.Time, carried map[string]bool) ([]models.PackageInfo, kernelposture.Assessment, map[string]models.PackageInfo) {
	return osvPackagesForHostAt(snap.Facts.Packages, host, snap.Facts, snap.CreatedAt, now, carried)
}

func osvPackagesForHostAt(pkgs []models.PackageInfo, host models.Host, facts models.SnapshotFacts, ingestedAt, now time.Time, carried map[string]bool) ([]models.PackageInfo, kernelposture.Assessment, map[string]models.PackageInfo) {
	normalized := normalizePackagesForOSV(pkgs, host, facts)
	assessment := kernelposture.EvaluateAt(host, facts, ingestedAt, now, carried)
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
	distro := osvHostDistro(host, facts)
	version := osvHostDistroVersion(host, facts)
	var out []models.PackageInfo
	for i, pkg := range pkgs {
		ecosystem := pkg.Ecosystem
		if models.IsThirdPartyDebPackage(pkg) {
			ecosystem = models.EcosystemThirdParty
		} else if distro != "" || version != "" {
			if normalized := normalizedPackageEcosystemForHost(pkg, distro, version); normalized != "" {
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

func osvHostDistro(host models.Host, facts models.SnapshotFacts) string {
	distro := strings.TrimSpace(host.Distro)
	if distro == "" {
		distro = strings.TrimSpace(facts.Host.Distro)
	}
	return distro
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
	if distro, version := osvHostDistro(host, facts), osvHostDistroVersion(host, facts); distro != "" || version != "" {
		if normalized := normalizedPackageEcosystemForHost(pkg, distro, version); normalized != "" {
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
	inferred := managerFromEcosystem(pkg.Ecosystem)
	switch {
	case manager == "apk" || inferred == "apk":
		return fmt.Sprintf("sudo apk update && sudo apk upgrade %s", pkg.Name)
	case manager == "zypper" || inferred == "zypper":
		return fmt.Sprintf("sudo zypper update %s", pkg.Name)
	case IsRPMEcosystem(manager) || inferred == "rpm":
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
	var highest models.Severity
	for _, vuln := range vulns {
		if vuln.Severity == "" {
			continue
		}
		if highest == "" || models.SeverityRank(vuln.Severity) > models.SeverityRank(highest) {
			highest = vuln.Severity
		}
	}
	if highest == "" {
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

func selectDeterministicPackage(pkgs []models.PackageInfo) models.PackageInfo {
	best := pkgs[0]
	for _, cand := range pkgs[1:] {
		bestArch := strings.ToLower(strings.TrimSpace(best.Arch))
		candArch := strings.ToLower(strings.TrimSpace(cand.Arch))
		if (bestArch == "") != (candArch == "") {
			if candArch != "" {
				best = cand
			}
			continue
		}
		if candArch != bestArch {
			if candArch < bestArch {
				best = cand
			}
			continue
		}
		bestEco := strings.ToLower(strings.TrimSpace(best.Ecosystem))
		candEco := strings.ToLower(strings.TrimSpace(cand.Ecosystem))
		if candEco != bestEco {
			if candEco < bestEco {
				best = cand
			}
			continue
		}
		bestMgr := strings.ToLower(strings.TrimSpace(best.Manager))
		candMgr := strings.ToLower(strings.TrimSpace(cand.Manager))
		if candMgr != bestMgr {
			if candMgr < bestMgr {
				best = cand
			}
			continue
		}
		if strings.TrimSpace(cand.Version) < strings.TrimSpace(best.Version) {
			best = cand
		}
	}
	return best
}

func ecosystemMatchesHostDistro(eco string, pkg models.PackageInfo, host models.Host, facts models.SnapshotFacts) bool {
	distro := strings.TrimSpace(facts.Host.Distro)
	if distro == "" {
		distro = strings.TrimSpace(host.Distro)
	}
	if distro == "" {
		return strings.TrimSpace(pkg.Manager) == ""
	}
	distroLower := strings.ToLower(distro)
	ecoHead, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(eco)), ":")
	switch {
	case strings.Contains(distroLower, "ubuntu"), strings.Contains(distroLower, "debian"),
		strings.Contains(distroLower, "raspbian"), strings.Contains(distroLower, "kali"),
		strings.Contains(distroLower, "mint"), strings.Contains(distroLower, "pop"),
		strings.Contains(distroLower, "elementary"), strings.Contains(distroLower, "zorin"),
		strings.Contains(distroLower, "devuan"):
		return ecoHead == "ubuntu" || ecoHead == "debian"
	case strings.Contains(distroLower, "red hat"), strings.Contains(distroLower, "redhat"),
		strings.Contains(distroLower, "rhel"), strings.Contains(distroLower, "centos"),
		strings.Contains(distroLower, "rocky"), strings.Contains(distroLower, "alma"),
		strings.Contains(distroLower, "fedora"), strings.Contains(distroLower, "oracle"),
		strings.Contains(distroLower, "amazon"), strings.Contains(distroLower, "amzn"),
		strings.Contains(distroLower, "suse"), strings.Contains(distroLower, "sles"):
		return ecoHead == "red hat" || ecoHead == "oracle linux" || ecoHead == "centos" || ecoHead == "fedora" ||
			ecoHead == "rocky linux" || ecoHead == "almalinux" || ecoHead == "amazon linux" ||
			ecoHead == "suse" || ecoHead == "opensuse"
	case strings.Contains(distroLower, "alpine"):
		return ecoHead == "alpine"
	case strings.Contains(distroLower, "arch"):
		return ecoHead == "arch linux" || ecoHead == "arch"
	}
	native := osvEcosystem(models.PackageInfo{Ecosystem: distro})
	nativeHead, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(native)), ":")
	return nativeHead != "" && ecoHead == nativeHead
}

type rawFPBucketKey struct {
	thirdParty bool
	eco        string
	arch       string
}

type rawFPKeyIndex struct {
	literal  map[rawFPBucketKey]models.PackageInfo
	exact    map[rawFPBucketKey]models.PackageInfo
	norm     map[rawFPBucketKey]models.PackageInfo
	prefix   map[rawFPBucketKey]models.PackageInfo
	emptyEco map[rawFPBucketKey]models.PackageInfo
	anyByTP  map[rawFPBucketKey]models.PackageInfo
}

func refinedRPMFamily(distro string) string {
	switch pkgversion.NormalizeEcosystem(distro) {
	case "oracle", "fedora", "amazon", "suse", "opensuse":
		return pkgversion.RPMDistribution(distro)
	}
	return ""
}

func legacyRPMFingerprintPackages(host models.Host, facts models.SnapshotFacts) map[string]models.PackageInfo {
	distro := refinedRPMFamily(osvHostDistro(host, facts))
	if distro == "" || (facts.Host.Distro != "" && pkgversion.RPMDistribution(facts.Host.Distro) != distro) {
		return nil
	}
	var eligible map[string]models.PackageInfo
	for _, p := range facts.Packages {
		if p.RPMDistroRefined && p.Manager == "rpm" && p.Ecosystem == distro && p.Source == "" && p.Origin == "" {
			if eligible == nil {
				eligible = make(map[string]models.PackageInfo)
			}
			eligible[strings.ToLower(p.Name)] = p
		}
	}
	if eligible != nil {
		for _, p := range facts.Packages {
			key := strings.ToLower(strings.TrimSpace(p.Name))
			if selected, ok := eligible[key]; ok && selected != p {
				delete(eligible, key)
			}
		}
	}
	return eligible
}

type rawFingerprintIndex struct {
	rawByKey map[string][]models.PackageInfo
	host     models.Host
	facts    models.SnapshotFacts
	hostVer  string
	byKey    map[string]*rawFPKeyIndex
}

func newRawFingerprintIndex(rawByKey map[string][]models.PackageInfo, host models.Host, facts models.SnapshotFacts) *rawFingerprintIndex {
	return &rawFingerprintIndex{
		rawByKey: rawByKey,
		host:     host,
		facts:    facts,
		hostVer:  osvHostDistroVersion(host, facts),
	}
}

func (idx *rawFingerprintIndex) resolveFPEcosystem(key string, pkg models.PackageInfo, fixEcosystem string) string {
	fpEcosystem := pkg.Ecosystem
	lookupPkg := pkg
	if fixEcosystem != "" {
		lookupPkg.Ecosystem = fixEcosystem
	}
	if rawPkg, ok := idx.findRaw(key, lookupPkg); ok {
		fpEcosystem = rawPkg.Ecosystem
	}
	return fpEcosystem
}

func (idx *rawFingerprintIndex) buildKeyIndex(key string, candidates []models.PackageInfo) *rawFPKeyIndex {
	ki := &rawFPKeyIndex{
		literal:  make(map[rawFPBucketKey]models.PackageInfo, len(candidates)),
		exact:    make(map[rawFPBucketKey]models.PackageInfo, len(candidates)*2),
		norm:     make(map[rawFPBucketKey]models.PackageInfo, len(candidates)),
		prefix:   make(map[rawFPBucketKey]models.PackageInfo, len(candidates)),
		emptyEco: make(map[rawFPBucketKey]models.PackageInfo, 4),
		anyByTP:  make(map[rawFPBucketKey]models.PackageInfo, 4),
	}
	put := func(m map[rawFPBucketKey]models.PackageInfo, tp bool, eco, arch string, cand models.PackageInfo) {
		bk := rawFPBucketKey{thirdParty: tp, eco: eco, arch: arch}
		if cur, ok := m[bk]; !ok {
			m[bk] = cand
		} else {
			m[bk] = selectDeterministicPackage([]models.PackageInfo{cur, cand})
		}
	}
	putBothArch := func(m map[rawFPBucketKey]models.PackageInfo, tp bool, eco, archLower string, cand models.PackageInfo) {
		put(m, tp, eco, archLower, cand)
		put(m, tp, eco, "\x00any", cand)
	}
	for _, cand := range candidates {
		tp := models.IsThirdPartyDebPackage(cand)
		archLower := purl.CanonicalArch(cand.Arch)
		putBothArch(ki.anyByTP, tp, "", archLower, cand)
		rawEco := strings.ToLower(strings.TrimSpace(cand.Ecosystem))
		if rawEco == "" {
			putBothArch(ki.emptyEco, tp, "", archLower, cand)
		} else {
			putBothArch(ki.literal, tp, rawEco, archLower, cand)
			putBothArch(ki.exact, tp, rawEco, archLower, cand)
			if osvEco := strings.ToLower(strings.TrimSpace(osvEcosystem(cand))); osvEco != "" && osvEco != rawEco {
				putBothArch(ki.exact, tp, osvEco, archLower, cand)
			}
			putBothArch(ki.prefix, tp, rawEco, archLower, cand)
		}
		normCand := cand
		if tp {
			normCand.Ecosystem = models.EcosystemThirdParty
		} else if idxDistro := osvHostDistro(idx.host, idx.facts); idxDistro != "" || idx.hostVer != "" {
			if normalized := normalizedPackageEcosystemForHost(normCand, idxDistro, idx.hostVer); normalized != "" {
				normCand.Ecosystem = normalized
			}
		}
		if normEco := strings.ToLower(strings.TrimSpace(osvEcosystem(normCand))); normEco != "" {
			putBothArch(ki.norm, tp, normEco, archLower, cand)
		}
	}
	return ki
}

func (idx *rawFingerprintIndex) findRaw(key string, pkg models.PackageInfo) (models.PackageInfo, bool) {
	candidates := idx.rawByKey[key]
	if len(candidates) <= 4 {
		return findRawPackageForFingerprint(idx.rawByKey, key, pkg, idx.host, idx.facts)
	}
	if idx.byKey == nil {
		idx.byKey = make(map[string]*rawFPKeyIndex)
	}
	ki := idx.byKey[key]
	if ki == nil {
		ki = idx.buildKeyIndex(key, candidates)
		idx.byKey[key] = ki
	}
	tp := models.IsThirdPartyDebPackage(pkg)
	pkgEco := strings.ToLower(strings.TrimSpace(pkg.Ecosystem))
	pkgArch := purl.CanonicalArch(pkg.Arch)
	pickArch := func(m map[rawFPBucketKey]models.PackageInfo, eco string, exactOnly bool) (models.PackageInfo, bool) {
		if exactOnly {
			v, ok := m[rawFPBucketKey{thirdParty: tp, eco: eco, arch: pkgArch}]
			return v, ok
		}
		if pkgArch == "" {
			v, ok := m[rawFPBucketKey{thirdParty: tp, eco: eco, arch: "\x00any"}]
			return v, ok
		}
		v1, ok1 := m[rawFPBucketKey{thirdParty: tp, eco: eco, arch: pkgArch}]
		v2, ok2 := m[rawFPBucketKey{thirdParty: tp, eco: eco, arch: ""}]
		if ok1 && ok2 {
			return selectDeterministicPackage([]models.PackageInfo{v1, v2}), true
		}
		if ok1 {
			return v1, true
		}
		return v2, ok2
	}
	pickPrefix := func(exactOnly bool) (models.PackageInfo, bool) {
		if pkgEco == "" {
			return models.PackageInfo{}, false
		}
		var best models.PackageInfo
		found := false
		for i := 0; i < len(pkgEco); i++ {
			if pkgEco[i] != ':' {
				continue
			}
			pref := pkgEco[:i]
			if cand, ok := pickArch(ki.prefix, pref, exactOnly); ok {
				if !found {
					best = cand
					found = true
				} else {
					best = selectDeterministicPackage([]models.PackageInfo{best, cand})
				}
			}
		}
		return best, found
	}
	for _, exactOnly := range []bool{true, false} {
		if pkgEco != "" {
			if best, ok := pickArch(ki.literal, pkgEco, exactOnly); ok {
				return best, true
			}
			if best, ok := pickArch(ki.exact, pkgEco, exactOnly); ok {
				return best, true
			}
			if best, ok := pickArch(ki.norm, pkgEco, exactOnly); ok {
				return best, true
			}
			if best, ok := pickPrefix(exactOnly); ok {
				return best, true
			}
			if best, ok := pickArch(ki.emptyEco, "", exactOnly); ok {
				return best, true
			}
		} else {
			if best, ok := pickArch(ki.anyByTP, "", exactOnly); ok {
				return best, true
			}
		}
	}
	if pkgEco == "" {
		if best, ok := ki.anyByTP[rawFPBucketKey{thirdParty: tp, eco: "", arch: "\x00any"}]; ok {
			return best, true
		}
	}
	if best, ok := ki.emptyEco[rawFPBucketKey{thirdParty: tp, eco: "", arch: "\x00any"}]; ok {
		return best, true
	}
	return findRawPackageForFingerprint(idx.rawByKey, key, pkg, idx.host, idx.facts)
}

func resolveCVEPackageFPEcosystem(rawByKey map[string][]models.PackageInfo, key string, pkg models.PackageInfo, fixEcosystem string, host models.Host, facts models.SnapshotFacts) string {
	fpEcosystem := strings.TrimSpace(pkg.Ecosystem)
	lookupPkg := pkg
	if fixEcosystem != "" {
		lookupPkg.Ecosystem = fixEcosystem
	}
	if rawPkg, ok := findRawPackageForFingerprint(rawByKey, key, lookupPkg, host, facts); ok {
		fpEcosystem = strings.TrimSpace(rawPkg.Ecosystem)
	}
	return fpEcosystem
}

func findRawPackageForFingerprint(rawByKey map[string][]models.PackageInfo, key string, pkg models.PackageInfo, host models.Host, facts models.SnapshotFacts) (models.PackageInfo, bool) {
	literalEco := func(cand models.PackageInfo) bool {
		return pkg.Ecosystem != "" && cand.Ecosystem != "" && strings.EqualFold(cand.Ecosystem, pkg.Ecosystem)
	}
	exactEco := func(cand models.PackageInfo) bool {
		return pkg.Ecosystem != "" && cand.Ecosystem != "" &&
			(strings.EqualFold(cand.Ecosystem, pkg.Ecosystem) || strings.EqualFold(osvEcosystem(cand), pkg.Ecosystem))
	}
	normEco := func(cand models.PackageInfo) bool {
		if pkg.Ecosystem == "" {
			return false
		}
		norm := NormalizePackagesForOSV([]models.PackageInfo{cand}, host, facts)
		return len(norm) == 1 && strings.EqualFold(osvEcosystem(norm[0]), pkg.Ecosystem)
	}
	prefixEco := func(cand models.PackageInfo) bool {
		return pkg.Ecosystem != "" && cand.Ecosystem != "" &&
			strings.HasPrefix(strings.ToLower(pkg.Ecosystem), strings.ToLower(strings.TrimSpace(cand.Ecosystem))+":")
	}
	exactArch := func(cand models.PackageInfo) bool {
		return purl.CanonicalArch(cand.Arch) == purl.CanonicalArch(pkg.Arch)
	}
	archMatches := func(cand models.PackageInfo) bool {
		return pkg.Arch == "" || cand.Arch == "" || purl.CanonicalArch(cand.Arch) == purl.CanonicalArch(pkg.Arch)
	}
	pickBest := func(candidates []models.PackageInfo, pred func(models.PackageInfo) bool) (models.PackageInfo, bool) {
		var best models.PackageInfo
		found := false
		for _, cand := range candidates {
			if !pred(cand) {
				continue
			}
			if !found {
				best = cand
				found = true
				continue
			}
			best = selectDeterministicPackage([]models.PackageInfo{best, cand})
		}
		return best, found
	}
	thirdPartyMatch := func(cand models.PackageInfo) bool {
		return models.IsThirdPartyDebPackage(cand) == models.IsThirdPartyDebPackage(pkg)
	}
	if candidates := rawByKey[key]; len(candidates) > 0 {
		for _, matchArch := range []func(models.PackageInfo) bool{exactArch, archMatches} {
			for _, matchEco := range []func(models.PackageInfo) bool{
				literalEco,
				exactEco,
				normEco,
				prefixEco,
				func(cand models.PackageInfo) bool { return pkg.Ecosystem == "" || cand.Ecosystem == "" },
			} {
				if best, ok := pickBest(candidates, func(c models.PackageInfo) bool { return thirdPartyMatch(c) && matchEco(c) && matchArch(c) }); ok {
					return best, true
				}
			}
		}
		if pkg.Ecosystem == "" {
			if best, ok := pickBest(candidates, thirdPartyMatch); ok {
				return best, true
			}
		}
		if best, ok := pickBest(candidates, func(c models.PackageInfo) bool { return thirdPartyMatch(c) && c.Ecosystem == "" }); ok {
			return best, true
		}
	}
	nameMatch := func(c models.PackageInfo) bool {
		return strings.EqualFold(strings.TrimSpace(c.Name), strings.TrimSpace(pkg.Name)) && thirdPartyMatch(c)
	}
	versionMatch := func(c models.PackageInfo) bool {
		cv := strings.TrimSpace(c.Version)
		pv := strings.TrimSpace(pkg.Version)
		if cv == "" || pv == "" {
			return false
		}
		if cv == pv {
			return true
		}
		_, cRest, cHas := strings.Cut(cv, ":")
		_, pRest, pHas := strings.Cut(pv, ":")
		return (cHas && cRest == pv) || (pHas && pRest == cv) || (cHas && pHas && cRest == pRest)
	}
	for _, matchVer := range []func(models.PackageInfo) bool{versionMatch, func(models.PackageInfo) bool { return true }} {
		for _, matchArch := range []func(models.PackageInfo) bool{exactArch, archMatches} {
			for _, matchEco := range []func(models.PackageInfo) bool{
				literalEco,
				exactEco,
				normEco,
				prefixEco,
				func(cand models.PackageInfo) bool { return pkg.Ecosystem == "" || cand.Ecosystem == "" },
			} {
				if best, ok := pickBest(facts.Packages, func(c models.PackageInfo) bool { return nameMatch(c) && matchVer(c) && matchEco(c) && matchArch(c) }); ok {
					return best, true
				}
			}
		}
	}
	return models.PackageInfo{}, false
}

func vulnFixComparator(fixEcosystem string, vuln Vulnerability) (string, bool) {
	if strings.TrimSpace(vuln.Fixed) == "" || len(vuln.affectedRanges) == 0 {
		return "", false
	}
	baseEco := normalizedComparatorKey(fixEcosystem)
	pkgIsSemver := baseEco == "semver" || baseEco == "go" || baseEco == "npm" || baseEco == "cargo"
	hasSemver, hasEco := false, false
	for _, r := range vuln.affectedRanges {
		if len(r.versions) > 0 && r.introduced == "" && r.fixed == "" && r.lastAffected == "" && r.limit == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(r.rangeType), "SEMVER") {
			hasSemver = true
		} else {
			hasEco = true
		}
	}
	if pkgIsSemver || !hasSemver {
		return "", false
	}
	if hasEco {
		return "", true
	}
	return "semver", false
}

func aggregatePackageFixEvidence(fixEcosystem string, vulns []Vulnerability, nonMonotonicFix bool, scalarComparator string, mixedScalarComparator bool) (scalarFixed string, allFixed bool, anyFixed bool, anyFixUnknown bool) {
	if len(vulns) == 0 {
		return "", false, false, false
	}
	allFixed = true
	for _, vuln := range vulns {
		if vuln.FixUnknown {
			anyFixUnknown = true
			allFixed = false
			continue
		}
		if strings.TrimSpace(vuln.Fixed) != "" {
			anyFixed = true
		} else {
			allFixed = false
		}
	}
	if !allFixed || nonMonotonicFix || mixedScalarComparator {
		return "", allFixed, anyFixed, anyFixUnknown
	}
	cmpEco := fixEcosystem
	if scalarComparator == "semver" {
		cmpEco = "semver"
	}
	best := ""
	for _, vuln := range vulns {
		f := strings.TrimSpace(vuln.Fixed)
		if f == "" {
			return "", allFixed, anyFixed, anyFixUnknown
		}
		if best == "" {
			best = f
			continue
		}
		if best == f {
			continue
		}
		cmp, err := pkgversion.CompareEcosystem(cmpEco, f, best)
		if err != nil {
			return "", allFixed, anyFixed, anyFixUnknown
		}
		if cmp > 0 {
			best = f
		}
	}
	if best != "" {
		for _, vuln := range vulns {
			if len(vuln.affectedRanges) > 0 && versionRangesMatchAnyForEcosystem(fixEcosystem, vuln.affectedRanges, best) {
				return "", allFixed, anyFixed, anyFixUnknown
			}
		}
	}
	return best, allFixed, anyFixed, anyFixUnknown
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
	if len(suppressions) == 0 {
		for i := range findings {
			findings[i].Status = models.FindingStatusOpen
			findings[i].Suppression = nil
		}
		return
	}
	var hostSup map[string]int
	var wildcardSup map[string]int
	for i := len(suppressions) - 1; i >= 0; i-- {
		s := suppressions[i]
		if s.ExpiresAt != nil && !s.ExpiresAt.After(now) {
			continue
		}
		if s.HostID == "" {
			if wildcardSup == nil {
				wildcardSup = make(map[string]int)
			}
			wildcardSup[s.Fingerprint] = i
		} else if s.HostID == hostID {
			if hostSup == nil {
				hostSup = make(map[string]int, len(suppressions))
			}
			hostSup[s.Fingerprint] = i
		}
	}
	for i := range findings {
		f := &findings[i]
		f.Status = models.FindingStatusOpen
		f.Suppression = nil
		j, ok := wildcardSup[f.Fingerprint]
		if k, found := hostSup[f.Fingerprint]; found && (!ok || k < j) {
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
	containerNSPIDs                        map[int]struct{}
	running                                []string
	runningContainerPkgs                   map[string]struct{}
	runningIndexed                         bool
	runningByGram                          map[uint16][]int
	containerPkgIndexed                    bool
	runningContainerPkgList                []string
	containerPkgExact                      map[string]struct{}
	unverifiedServices                     []string
	containerPkgByAliasPostings            map[string][]int
	containerPkgByGram, containerPkgAnchor map[uint32][]int
}

func newSnapshotIndex(f models.SnapshotFacts, full bool) *snapshotIndex {
	return newSnapshotIndexWithFirewall(f, full, newFirewallIndex(f.Firewall))
}

func containerNamespacePIDSet(procs []models.ProcessInfo) map[int]struct{} {
	var out map[int]struct{}
	for _, p := range procs {
		if p.InContainerNS && p.PID > 0 {
			if out == nil {
				out = make(map[int]struct{})
			}
			out[p.PID] = struct{}{}
		}
	}
	return out
}

func newSnapshotIndexWithFirewall(f models.SnapshotFacts, full bool, fwIdx firewallIndex) *snapshotIndex {
	x := &snapshotIndex{
		fwIdx:           fwIdx,
		containers:      f.Docker.Containers,
		containerInv:    newContainerInventory(f.Docker.Containers),
		containerNSPIDs: containerNamespacePIDSet(f.Processes),
	}
	if !full {
		return x
	}
	x.running = make([]string, 0, len(f.Processes)+len(f.Services)+len(f.Docker.Containers)+len(f.Ports))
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
			if x.runningContainerPkgs == nil {
				x.runningContainerPkgs = make(map[string]struct{}, len(f.ContainerPackages))
			}
			x.runningContainerPkgs[strings.ToLower(p.Name)] = struct{}{}
		}
	}
	for _, s := range f.Ports {
		if s.Process != "" || s.PID != 0 {
			add(s.Process + " " + s.ContainerName)
		}
		if s.Public {
			if x.publicPorts == nil {
				x.publicPorts = make(map[int]bool, len(f.Ports))
			}
			x.publicPorts[s.Port] = true
		}
	}
	return x
}

func newHostRuntimeSnapshotIndex(f models.SnapshotFacts, snap *models.Snapshot, now time.Time, fwIdx firewallIndex, carried map[string]bool) *snapshotIndex {
	base := &snapshotIndex{
		fwIdx:           fwIdx,
		containers:      f.Docker.Containers,
		containerInv:    newContainerInventory(f.Docker.Containers),
		containerNSPIDs: containerNamespacePIDSet(f.Processes),
	}
	return newHostRuntimeSnapshotIndexFrom(base, f, snap, now, carried)
}

func newHostRuntimeSnapshotIndexFrom(base *snapshotIndex, f models.SnapshotFacts, snap *models.Snapshot, now time.Time, carried map[string]bool) *snapshotIndex {
	x := &snapshotIndex{
		fwIdx:           base.fwIdx,
		containers:      f.Docker.Containers,
		containerInv:    base.containerInv,
		containerNSPIDs: base.containerNSPIDs,
		running:         make([]string, 0, len(f.Processes)+len(f.Services)+len(f.Ports)),
	}
	add := func(s string) { x.running = append(x.running, strings.ToLower(strings.TrimSpace(s))) }
	if !carried["processes"] && triagePositiveCollectorFresh(f, snap, "processes", now) {
		for _, p := range f.Processes {
			if p.InContainerNS {
				continue
			}
			add(p.Comm + " " + p.Args)
		}
	}
	if !carried["services"] && triagePositiveCollectorFresh(f, snap, "services", now) {
		for _, s := range f.Services {
			text := strings.ToLower(strings.TrimSpace(s.Unit + " " + s.Process + " " + s.Description))
			if serviceActiveState(s.ActiveState) {
				add(text)
			} else if !serviceExplicitlyInactive(s.ActiveState) && text != "" {
				x.unverifiedServices = append(x.unverifiedServices, text)
			}
		}
	}
	if !carried["ports"] && triagePositiveCollectorFresh(f, snap, "ports", now) {
		for _, s := range f.Ports {
			if x.socketIsContainerOwned(s) || strings.TrimSpace(s.ContainerName) != "" || strings.TrimSpace(s.ContainerID) != "" {
				continue
			}
			if s.Process != "" || s.PID != 0 {
				add(s.Process)
			}
			if s.Public {
				if x.publicPorts == nil {
					x.publicPorts = make(map[int]bool, len(f.Ports))
				}
				x.publicPorts[s.Port] = true
			}
		}
	}
	return x
}

func (x *snapshotIndex) packageHasUnverifiedService(name string) bool {
	if len(x.unverifiedServices) == 0 {
		return false
	}
	norm := normalizePackageName(strings.ToLower(strings.TrimSpace(name)))
	if norm == "" || isClientOrToolPackage(norm) {
		return false
	}
	matchesToken := func(tok string) bool {
		if len(tok) < 2 {
			return false
		}
		for _, svc := range x.unverifiedServices {
			if strings.Contains(svc, tok) {
				return true
			}
		}
		return false
	}
	for _, keyword := range processKeywords(norm) {
		if matchesToken(strings.ToLower(strings.TrimSpace(keyword))) {
			return true
		}
	}
	return matchesToken(norm)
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
	if s.PID > 0 {
		if _, inCtrNS := x.containerNSPIDs[s.PID]; inCtrNS {
			return true
		}
	}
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
	pids    map[int]models.StaleLibraryProcess
	libs    map[string]struct{}
	ports   map[int]struct{}
}

// addStaleLibraryFindings emits one finding per daemon, not per worker PID.
func addStaleLibraryFindings(facts models.SnapshotFacts, idx *snapshotIndex, canLink, canExpose bool, add func(findingSpec) models.Finding) {
	if len(facts.StaleLibraries) == 0 {
		return
	}
	groups := make(map[string]*staleServiceGroup, len(facts.StaleLibraries))
	processes := append([]models.StaleLibraryProcess(nil), facts.StaleLibraries...)
	sort.SliceStable(processes, func(i, j int) bool { return processes[i].PID < processes[j].PID })
	for _, proc := range processes {
		if !hasDeletedLibrary(proc) {
			continue
		}
		key := staleServiceKey(proc.Service, proc.Comm)
		group, ok := groups[key]
		if !ok {
			group = &staleServiceGroup{
				key:   key,
				pids:  make(map[int]models.StaleLibraryProcess),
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
			group.pids[proc.PID] = proc
		}
		for _, lib := range proc.DeletedLibs {
			if lib = strings.TrimSpace(lib); lib != "" {
				group.libs[lib] = struct{}{}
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

		publicExposed := false
		publicPorts := make(map[int]struct{})
		for _, socket := range facts.Ports {
			if !canLink || !staleSocketMatches(socket, group.pids[socket.PID]) || idx.socketIsContainerOwned(socket) {
				continue
			}
			group.ports[socket.Port] = struct{}{}
			if canExpose && idx.fwIdx.status(socket) == FirewallStatusExposed {
				publicExposed = true
				publicPorts[socket.Port] = struct{}{}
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
		case len(listeningPorts) > 0:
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

func hasDeletedLibrary(proc models.StaleLibraryProcess) bool {
	return slices.ContainsFunc(proc.DeletedLibs, func(path string) bool { return strings.TrimSpace(path) != "" })
}

func staleLibrarySocketEvidence(snap *models.Snapshot, now time.Time, carried map[string]bool, portsFresh bool) (canLink, canExpose bool) {
	if snap == nil || !portsFresh || carried["ports"] || carried["stale_libraries"] ||
		!triageCollectorAuthoritativeFresh(snap.Facts, snap, "stale_libraries", now) ||
		!snap.Facts.CollectorAuthoritativeAt("ports", now) || !snap.Facts.CollectorAuthoritativeAt("ports", snap.CreatedAt) {
		return false, false
	}
	return true, !carried["firewall"] && triageCollectorAuthoritativeFresh(snap.Facts, snap, "firewall", now)
}

func staleSocketMatches(socket models.ListeningSocket, proc models.StaleLibraryProcess) bool {
	if socket.Port <= 0 || socket.PID <= 0 || socket.PID != proc.PID || hasExplicitContainerIdentity(socket) || staleServiceKey(proc.Service, proc.Comm) == "unknown" {
		return false
	}
	process := normalizeProcessName(socket.Process)
	return process == "" || process == normalizeProcessName(proc.Comm) || (proc.Comm == "" && process == normalizeProcessName(proc.Service))
}

func staleFindingOwnsSocket(f models.Finding, socket models.ListeningSocket, current []models.StaleLibraryProcess) bool {
	if evidenceBool(f.Evidence, "evidence_unverified") || evidenceBool(f.Evidence, "evidence_carried_forward") {
		return false
	}
	service := f.Service
	if service == "" {
		service = graphEvidenceString(f.Evidence, "service")
	}
	comm := graphEvidenceString(f.Evidence, "comm")
	if !slices.Contains(graphEvidenceInts(f.Evidence, "pids"), socket.PID) {
		return false
	}
	key := staleServiceKey(service, comm)
	for _, proc := range current {
		if proc.PID == socket.PID && key == staleServiceKey(proc.Service, proc.Comm) && hasDeletedLibrary(proc) &&
			staleSocketMatches(socket, proc) {
			return true
		}
	}
	return false
}

// NormalizeOutcomeEcosystemForHost qualifies an unqualified distro ecosystem using host release metadata when the distro matches the host.
func NormalizeOutcomeEcosystemForHost(rawEco string, host models.Host, facts models.SnapshotFacts) string {
	rawEco = strings.TrimSpace(rawEco)
	if rawEco == "" || strings.Contains(rawEco, ":") {
		return rawEco
	}
	hostDistro := strings.ToLower(strings.TrimSpace(host.Distro))
	if hostDistro == "" {
		hostDistro = strings.ToLower(strings.TrimSpace(facts.Host.Distro))
	}
	if hostDistro == "" {
		return rawEco
	}
	if mapped := canonicalDistroEcosystemForHostManager(rawEco, hostDistro); mapped != "" {
		rawEco = mapped
	}
	hostVer := osvHostDistroVersion(host, facts)
	if hostVer == "" {
		return rawEco
	}
	base, _ := osvEcosystemParts(rawEco)
	hostBase, _ := osvEcosystemParts(hostDistro)
	if base == "" || base != hostBase {
		return rawEco
	}
	if normalized := normalizedPackageEcosystemForHost(models.PackageInfo{Ecosystem: rawEco}, hostDistro, hostVer); normalized != "" {
		return normalized
	}
	return rawEco
}

// HasBlankEcoSourceConflict reports whether any installed candidate matches (name, version, arch) with a different ecosystem or third-party status than aliasPkg.
func HasBlankEcoSourceConflict(candidates []models.PackageInfo, aliasPkg models.PackageInfo, host models.Host, facts models.SnapshotFacts, name, version, arch string) bool {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	archLower := purl.CanonicalArch(arch)
	if name == "" || version == "" || len(candidates) == 0 {
		return false
	}
	hostDistro := osvHostDistro(host, facts)
	hostVer := osvHostDistroVersion(host, facts)
	tagFor := func(cand models.PackageInfo) (string, string, bool) {
		normCand := cand
		tp := models.IsThirdPartyDebPackage(normCand)
		if tp {
			normCand.Ecosystem = models.EcosystemThirdParty
		} else if hostDistro != "" || hostVer != "" {
			if normalized := normalizedPackageEcosystemForHost(normCand, hostDistro, hostVer); normalized != "" {
				normCand.Ecosystem = normalized
			}
		}
		candEco := osvEcosystem(normCand)
		canonEco := strings.ToLower(strings.TrimSpace(candEco))
		if tp {
			canonEco = strings.ToLower(models.EcosystemThirdParty)
		}
		return candEco, canonEco, tp
	}
	_, aliasCanonEco, aliasTP := tagFor(aliasPkg)
	for _, cand := range candidates {
		if strings.TrimSpace(cand.Name) != name || isLinuxMetaSource(cand.Source) {
			continue
		}
		candEco, candCanonEco, candTP := tagFor(cand)
		if canonicalVersionForCarry(cand.Version, candEco) != canonicalVersionForCarry(version, candEco) {
			continue
		}
		candArch := purl.CanonicalArch(cand.Arch)
		if archLower != "" && candArch != "" && candArch != archLower {
			continue
		}
		if candCanonEco != aliasCanonEco || candTP != aliasTP {
			return true
		}
	}
	return false
}

type blankEcoIndexedCand struct {
	pkg        models.PackageInfo
	candEco    string
	canonEco   string
	canonVer   string
	archLower  string
	thirdParty bool
}

type blankEcoAliasEntry struct {
	sourceVer  string
	aliasPkg   models.PackageInfo
	aliasEco   string
	canonEco   string
	archLower  string
	thirdParty bool
}

type blankEcoNameVerKey struct {
	name string
	ver  string
}

// BlankEcosystemMatcher pre-indexes package inventory by (name, canonical version) so blank-ecosystem outcome resolution runs in O(1) time.
type BlankEcosystemMatcher struct {
	byNameVerExact      map[blankEcoNameVerKey][]blankEcoIndexedCand
	byNameVerRPM        map[blankEcoNameVerKey][]blankEcoIndexedCand
	aliasByNameVerExact map[blankEcoNameVerKey][]blankEcoAliasEntry
	aliasByNameVerRPM   map[blankEcoNameVerKey][]blankEcoAliasEntry
}

// NewBlankEcosystemMatcher builds an O(1)-lookup matcher for blank-ecosystem advisory outcomes.
func NewBlankEcosystemMatcher(candidates []models.PackageInfo, kernelSourceAlias map[string]models.PackageInfo, host models.Host, facts models.SnapshotFacts) *BlankEcosystemMatcher {
	hostDistro := osvHostDistro(host, facts)
	hostVer := osvHostDistroVersion(host, facts)
	tagFor := func(cand models.PackageInfo) (string, string, bool) {
		normCand := cand
		tp := models.IsThirdPartyDebPackage(normCand)
		if tp {
			normCand.Ecosystem = models.EcosystemThirdParty
		} else if hostDistro != "" || hostVer != "" {
			if normalized := normalizedPackageEcosystemForHost(normCand, hostDistro, hostVer); normalized != "" {
				normCand.Ecosystem = normalized
			}
		}
		candEco := osvEcosystem(normCand)
		canonEco := strings.ToLower(strings.TrimSpace(candEco))
		if tp {
			canonEco = strings.ToLower(models.EcosystemThirdParty)
		}
		return candEco, canonEco, tp
	}
	exactBuf := make([]blankEcoIndexedCand, 0, len(candidates))
	m := &BlankEcosystemMatcher{
		byNameVerExact: make(map[blankEcoNameVerKey][]blankEcoIndexedCand, len(candidates)),
	}
	for _, cand := range candidates {
		name := strings.TrimSpace(cand.Name)
		ver := strings.TrimSpace(cand.Version)
		if name == "" || ver == "" || isLinuxMetaSource(cand.Source) {
			continue
		}
		candEco, canonEco, tp := tagFor(cand)
		entry := blankEcoIndexedCand{
			pkg:        cand,
			candEco:    candEco,
			canonEco:   canonEco,
			canonVer:   canonicalVersionForCarry(ver, candEco),
			archLower:  purl.CanonicalArch(cand.Arch),
			thirdParty: tp,
		}
		if IsRPMEcosystem(candEco) {
			if m.byNameVerRPM == nil {
				m.byNameVerRPM = make(map[blankEcoNameVerKey][]blankEcoIndexedCand)
			}
			k := blankEcoNameVerKey{name, entry.canonVer}
			m.byNameVerRPM[k] = append(m.byNameVerRPM[k], entry)
		} else {
			k := blankEcoNameVerKey{name, ver}
			if existing := m.byNameVerExact[k]; existing == nil {
				idx := len(exactBuf)
				exactBuf = append(exactBuf, entry)
				m.byNameVerExact[k] = exactBuf[idx : idx+1 : idx+1]
			} else {
				m.byNameVerExact[k] = append(existing, entry)
			}
		}
	}
	if len(kernelSourceAlias) > 0 {
		for sk, ap := range kernelSourceAlias {
			sn, sv, ok := splitPkgKey(sk)
			sn = strings.TrimSpace(sn)
			sv = strings.TrimSpace(sv)
			if !ok || sn == "" || sv == "" {
				continue
			}
			aliasEco, canonEco, tp := tagFor(ap)
			entry := blankEcoAliasEntry{
				sourceVer:  sv,
				aliasPkg:   ap,
				aliasEco:   aliasEco,
				canonEco:   canonEco,
				archLower:  purl.CanonicalArch(ap.Arch),
				thirdParty: tp,
			}
			if IsRPMEcosystem(aliasEco) {
				if m.aliasByNameVerRPM == nil {
					m.aliasByNameVerRPM = make(map[blankEcoNameVerKey][]blankEcoAliasEntry)
				}
				k := blankEcoNameVerKey{sn, canonicalVersionForCarry(sv, aliasEco)}
				m.aliasByNameVerRPM[k] = append(m.aliasByNameVerRPM[k], entry)
			} else {
				if m.aliasByNameVerExact == nil {
					m.aliasByNameVerExact = make(map[blankEcoNameVerKey][]blankEcoAliasEntry)
				}
				k := blankEcoNameVerKey{sn, sv}
				m.aliasByNameVerExact[k] = append(m.aliasByNameVerExact[k], entry)
			}
		}
	}
	return m
}

// Match resolves a blank-ecosystem outcome against pre-indexed candidates, failing closed on ecosystem ambiguity.
func (m *BlankEcosystemMatcher) Match(name, version, arch string) []models.PackageInfo {
	if m == nil {
		return nil
	}
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	archLower := purl.CanonicalArch(arch)
	if name == "" || version == "" {
		return nil
	}
	exactCands := m.byNameVerExact[blankEcoNameVerKey{name, version}]
	var rpmCands []blankEcoIndexedCand
	if m.byNameVerRPM != nil {
		rpmCands = m.byNameVerRPM[blankEcoNameVerKey{name, strings.TrimPrefix(version, "0:")}]
	}
	if len(exactCands) == 0 && len(rpmCands) == 0 {
		return nil
	}
	if len(exactCands) == 1 && len(rpmCands) == 0 && len(m.aliasByNameVerExact) == 0 && len(m.aliasByNameVerRPM) == 0 {
		c := exactCands[0]
		if archLower == "" || c.archLower == archLower {
			return []models.PackageInfo{c.pkg}
		}
		return nil
	}
	var exactArchMatches, anyArchMatches []blankEcoIndexedCand
	visit := func(cands []blankEcoIndexedCand) {
		for _, c := range cands {
			if archLower != "" {
				if c.archLower == archLower {
					exactArchMatches = append(exactArchMatches, c)
				}
				continue
			}
			if c.archLower == "" {
				exactArchMatches = append(exactArchMatches, c)
			}
			anyArchMatches = append(anyArchMatches, c)
		}
	}
	visit(exactCands)
	visit(rpmCands)
	checkPool := exactArchMatches
	if archLower == "" {
		checkPool = anyArchMatches
	}
	if len(checkPool) == 0 {
		return nil
	}
	firstEco := checkPool[0].canonEco
	firstTP := checkPool[0].thirdParty
	for _, c := range checkPool[1:] {
		if c.canonEco != firstEco || c.thirdParty != firstTP {
			return nil
		}
	}
	var exactAliases, rpmAliases []blankEcoAliasEntry
	if m.aliasByNameVerExact != nil {
		exactAliases = m.aliasByNameVerExact[blankEcoNameVerKey{name, version}]
	}
	if m.aliasByNameVerRPM != nil {
		rpmAliases = m.aliasByNameVerRPM[blankEcoNameVerKey{name, strings.TrimPrefix(version, "0:")}]
	}
	if len(exactAliases) > 0 || len(rpmAliases) > 0 {
		var matchedAlias *blankEcoAliasEntry
		matches := 0
		exactHit := false
		visitAlias := func(aliases []blankEcoAliasEntry) {
			for i := range aliases {
				if exactHit {
					return
				}
				al := &aliases[i]
				if al.sourceVer == version {
					matchedAlias = al
					matches = 1
					exactHit = true
					return
				}
				matches++
				if matches > 1 {
					matchedAlias = nil
					return
				}
				matchedAlias = al
			}
		}
		visitAlias(exactAliases)
		visitAlias(rpmAliases)
		if matches == 1 && matchedAlias != nil {
			if archLower == "" || matchedAlias.archLower == "" || matchedAlias.archLower == archLower {
				if matchedAlias.canonEco != firstEco || matchedAlias.thirdParty != firstTP {
					return nil
				}
			}
		}
	}
	selected := exactArchMatches
	if len(selected) == 0 && archLower == "" {
		selected = anyArchMatches
	}
	out := make([]models.PackageInfo, 0, len(selected))
	for _, c := range selected {
		out = append(out, c.pkg)
	}
	return out
}

func canonicalDistroEcosystemForHostManager(alias, hostDistro string) string {
	hostBase := pkgversion.NormalizeEcosystem(hostDistro)
	switch strings.ToLower(strings.TrimSpace(alias)) {
	case "rpm", "dnf", "yum", "zypper":
		return pkgversion.RPMDistribution(hostBase)
	case "dpkg", "apt", "deb":
		switch hostBase {
		case "debian":
			return "Debian"
		case "ubuntu":
			return "Ubuntu"
		}
	case "apk":
		return "Alpine"
	}
	return ""
}

func normalizedPackageEcosystemForHost(pkg models.PackageInfo, hostDistro, hostVersion string) string {
	if models.IsThirdPartyDebPackage(pkg) {
		return models.EcosystemThirdParty
	}
	hostVer := strings.TrimSpace(hostVersion)
	distro := strings.ToLower(strings.TrimSpace(hostDistro))
	norm := pkg
	rawEco := strings.TrimSpace(norm.Ecosystem)
	if rawEco == "" {
		if mapped := canonicalDistroEcosystemForHostManager(norm.Manager, distro); mapped != "" {
			norm.Ecosystem = mapped
		}
	} else if !strings.Contains(rawEco, ":") {
		if mapped := canonicalDistroEcosystemForHostManager(rawEco, distro); mapped != "" {
			norm.Ecosystem = mapped
		} else if strings.EqualFold(rawEco, "Red Hat") && strings.EqualFold(strings.TrimSpace(norm.Manager), "rpm") && distro != "" {
			if mapped := refinedRPMFamily(distro); mapped != "" {
				norm.Ecosystem = mapped
			}
		}
	}
	if hostVer != "" {
		eco := strings.TrimSpace(norm.Ecosystem)
		if eco != "" && !strings.Contains(eco, ":") {
			ecoBase := pkgversion.NormalizeEcosystem(eco)
			hostBase := pkgversion.NormalizeEcosystem(distro)
			hostMatches := distro == "" || hostBase == ecoBase ||
				(ecoBase == "rhel" && (hostBase == "centos" || hostBase == "rocky" || hostBase == "almalinux"))
			if hostMatches {
				switch ecoBase {
				case "ubuntu":
					if rel := releaseSegment(hostVer, 2); rel != "" {
						norm.Ecosystem = "Ubuntu:" + rel
					}
				case "debian":
					if rel := releaseSegment(hostVer, 1); rel != "" {
						norm.Ecosystem = "Debian:" + rel
					}
				case "alpine":
					if rel := releaseSegment(hostVer, 2); rel != "" {
						norm.Ecosystem = "Alpine:v" + rel
					}
				case "rhel", "oracle", "centos", "rocky", "almalinux", "fedora", "amazon":
					if rel := releaseSegment(hostVer, 1); rel != "" {
						norm.Ecosystem = eco + ":" + rel
					}
				case "suse", "opensuse":
					if rel := releaseSegment(hostVer, 2); rel != "" {
						norm.Ecosystem = eco + ":" + rel
					}
				}
			}
		}
	}
	return norm.Ecosystem
}

func PackageRequiresHostIdentity(pkg models.PackageInfo, affected, distro string) bool {
	raw := strings.TrimSpace(pkg.Ecosystem)
	base, release := osvEcosystemParts(affected)
	if base == "" || base == "linux" || strings.Contains(raw, ":") || models.IsThirdPartyDebPackage(pkg) || (release == "" && !ecosystemNeedsHostVersion(base)) {
		return false
	}
	if raw == "" {
		raw = strings.TrimSpace(pkg.Manager)
	}
	if strings.EqualFold(raw, "apk") {
		return pkgversion.NormalizeEcosystem(affected) == "alpine"
	}
	return needsHostIdentity(pkg, raw, "", affected)
}

// NormalizeHostPackageEcosystem resolves a host package's release-qualified or third-party ecosystem identity.
func NormalizeHostPackageEcosystem(pkg models.PackageInfo, host models.HostMetadata) string {
	if models.IsThirdPartyDebPackage(pkg) {
		return models.EcosystemThirdParty
	}
	norm := pkg
	norm.Ecosystem = normalizedPackageEcosystemForHost(norm, host.Distro, host.DistroVersion)
	if eco := strings.TrimSpace(osvEcosystem(norm)); eco != "" {
		return eco
	}
	return strings.TrimSpace(norm.Ecosystem)
}

// ResolveConcreteHostPackageEcosystem returns empty when a blank or generic package ecosystem cannot be resolved from host distro.
func ResolveConcreteHostPackageEcosystem(pkg models.PackageInfo, host models.HostMetadata) string {
	if models.IsThirdPartyDebPackage(pkg) {
		return models.EcosystemThirdParty
	}
	rawEco := strings.TrimSpace(pkg.Ecosystem)
	rawBase, _, hasColon := strings.Cut(strings.ToLower(rawEco), ":")
	switch rawBase {
	case "linux":
		return ""
	case "", "dpkg", "apt", "deb", "rpm", "dnf", "yum", "zypper", "apk":
		if hasColon {
			return ""
		}
		alias := strings.TrimSpace(pkg.Manager)
		if alias == "" && rawBase != "" {
			alias = rawBase
		}
		if alias == "" {
			return ""
		}
		if canonicalDistroEcosystemForHostManager(alias, host.Distro) == "" {
			return ""
		}
	}
	resolved := NormalizeHostPackageEcosystem(pkg, host)
	resBase, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(resolved)), ":")
	switch resBase {
	case "", "linux", "dpkg", "apt", "deb", "rpm", "dnf", "yum", "zypper", "apk":
		return ""
	}
	return resolved
}

// MatchBlankEcosystemOutcome matches a blank-ecosystem outcome across official, third-party, and kernel source alias candidates, failing closed on ecosystem ambiguity.
func MatchBlankEcosystemOutcome(candidates []models.PackageInfo, kernelSourceAlias map[string]models.PackageInfo, host models.Host, facts models.SnapshotFacts, name, version, arch string) []models.PackageInfo {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	archLower := purl.CanonicalArch(arch)
	if name == "" || version == "" || len(candidates) == 0 {
		return nil
	}
	hostDistro := osvHostDistro(host, facts)
	hostVer := osvHostDistroVersion(host, facts)
	type candMatch struct {
		pkg        models.PackageInfo
		canonEco   string
		thirdParty bool
	}
	tagFor := func(cand models.PackageInfo) (string, string, bool) {
		normCand := cand
		tp := models.IsThirdPartyDebPackage(normCand)
		if tp {
			normCand.Ecosystem = models.EcosystemThirdParty
		} else if hostDistro != "" || hostVer != "" {
			if normalized := normalizedPackageEcosystemForHost(normCand, hostDistro, hostVer); normalized != "" {
				normCand.Ecosystem = normalized
			}
		}
		candEco := osvEcosystem(normCand)
		canonEco := strings.ToLower(strings.TrimSpace(candEco))
		if tp {
			canonEco = strings.ToLower(models.EcosystemThirdParty)
		}
		return candEco, canonEco, tp
	}
	var exactArchMatches, anyArchMatches []candMatch
	for _, cand := range candidates {
		if strings.TrimSpace(cand.Name) != name || isLinuxMetaSource(cand.Source) {
			continue
		}
		candEco, canonEco, tp := tagFor(cand)
		if canonicalVersionForCarry(cand.Version, candEco) != canonicalVersionForCarry(version, candEco) {
			continue
		}
		m := candMatch{pkg: cand, canonEco: canonEco, thirdParty: tp}
		candArch := purl.CanonicalArch(cand.Arch)
		if archLower != "" {
			if candArch == archLower {
				exactArchMatches = append(exactArchMatches, m)
			}
			continue
		}
		if candArch == "" {
			exactArchMatches = append(exactArchMatches, m)
		}
		anyArchMatches = append(anyArchMatches, m)
	}
	checkPool := exactArchMatches
	if archLower == "" {
		checkPool = anyArchMatches
	}
	if len(checkPool) == 0 {
		return nil
	}
	firstEco := checkPool[0].canonEco
	firstTP := checkPool[0].thirdParty
	for _, m := range checkPool[1:] {
		if m.canonEco != firstEco || m.thirdParty != firstTP {
			return nil
		}
	}
	if _, aliasPkg, ok := ResolveKernelSourceAlias(kernelSourceAlias, name, version, ""); ok {
		aliasArch := purl.CanonicalArch(aliasPkg.Arch)
		if archLower == "" || aliasArch == "" || aliasArch == archLower {
			_, aliasEco, aliasTP := tagFor(aliasPkg)
			if aliasEco != firstEco || aliasTP != firstTP {
				return nil
			}
		}
	}
	selected := exactArchMatches
	if len(selected) == 0 && archLower == "" {
		selected = anyArchMatches
	}
	out := make([]models.PackageInfo, 0, len(selected))
	for _, m := range selected {
		out = append(out, m.pkg)
	}
	return out
}

// ResolveKernelSourceAlias resolves a kernel source outcome against kernelSourceAlias using the candidate's ecosystem for RPM-only epoch normalization, failing closed on ambiguity.
func ResolveKernelSourceAlias(kernelSourceAlias map[string]models.PackageInfo, name, version, eco string) (string, models.PackageInfo, bool) {
	if len(kernelSourceAlias) == 0 {
		return "", models.PackageInfo{}, false
	}
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	eco = strings.TrimSpace(eco)
	if name == "" || version == "" {
		return "", models.PackageInfo{}, false
	}
	wantCanonEco := ""
	if eco != "" {
		norm := strings.TrimSpace(osvEcosystem(models.PackageInfo{Ecosystem: eco}))
		if norm == "" {
			norm = eco
		}
		wantCanonEco = strings.ToLower(norm)
	}
	rawKey := name + "@" + version
	if ap, ok := kernelSourceAlias[rawKey]; ok {
		candCanonEco := strings.ToLower(strings.TrimSpace(osvEcosystem(ap)))
		if wantCanonEco == "" || candCanonEco == wantCanonEco {
			return rawKey, ap, true
		}
	}
	var (
		matchedSK string
		matchedAP models.PackageInfo
		matches   int
	)
	for sk, ap := range kernelSourceAlias {
		sn, sv, ok := splitPkgKey(sk)
		if !ok || strings.TrimSpace(sn) != name {
			continue
		}
		candEco := osvEcosystem(ap)
		candCanonEco := strings.ToLower(strings.TrimSpace(candEco))
		if wantCanonEco != "" && candCanonEco != wantCanonEco {
			continue
		}
		if canonicalVersionForCarry(sv, candEco) != canonicalVersionForCarry(version, candEco) {
			continue
		}
		matches++
		if matches > 1 {
			return "", models.PackageInfo{}, false
		}
		matchedSK = sk
		matchedAP = ap
	}
	if matches == 1 {
		return matchedSK, matchedAP, true
	}
	return "", models.PackageInfo{}, false
}

func splitPkgKey(key string) (name, ver string, ok bool) {
	idx := strings.LastIndexByte(key, '@')
	if idx < 0 {
		return key, "", false
	}
	return key[:idx], key[idx+1:], true
}

func buildIncompleteCanonIndexForHost(keys map[string]struct{}, host models.Host, facts models.SnapshotFacts) map[osvPackageKey]struct{} {
	if len(keys) == 0 {
		return nil
	}
	out := make(map[osvPackageKey]struct{}, len(keys))
	for raw := range keys {
		eco, rest, ok := strings.Cut(raw, "\x00")
		if !ok {
			continue
		}
		name, ver, ok := strings.Cut(rest, "\x00")
		if !ok {
			continue
		}
		out[osvCanonUnmatchedKey(eco, name, ver)] = struct{}{}
		if normEco := NormalizeOutcomeEcosystemForHost(eco, host, facts); normEco != "" && !strings.EqualFold(normEco, eco) {
			out[osvCanonUnmatchedKey(normEco, name, ver)] = struct{}{}
		}
	}
	return out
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
