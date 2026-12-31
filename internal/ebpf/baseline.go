package ebpf

import (
	"cmp"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	RuleBaselineDeviation = "runtime-baseline-deviation"
	RuleKernelModuleLoad  = "runtime-kernel-module-load"
	RulePreloadWrite      = "runtime-preload-write"
	RulePtraceInjection   = "runtime-ptrace-injection"
	RuleRawSocket         = "runtime-raw-socket"

	maxBaselinePIDs  = 512
	maxBaselineHosts = 4096
)

type BaselineConfig struct {
	MinObservations    int64
	MinLearningWindow  time.Duration
	MaxProcessEntries  int
	MaxEgressEntries   int
	MaxProfilesPerHost int
}

func (c BaselineConfig) Normalized() BaselineConfig {
	if c.MinObservations <= 0 {
		c.MinObservations = models.DefaultEBPFBaselineMinObservations
	}
	if c.MinLearningWindow <= 0 {
		c.MinLearningWindow = models.DefaultEBPFBaselineMinLearningWindow
	}
	if c.MaxProcessEntries <= 0 || c.MaxProcessEntries > models.MaxEBPFBaselineProcessEntries {
		c.MaxProcessEntries = models.MaxEBPFBaselineProcessEntries
	}
	if c.MaxEgressEntries <= 0 || c.MaxEgressEntries > models.MaxEBPFBaselineEgressEntries {
		c.MaxEgressEntries = models.MaxEBPFBaselineEgressEntries
	}
	if c.MaxProfilesPerHost <= 0 || c.MaxProfilesPerHost > models.MaxEBPFBaselinesPerHost {
		c.MaxProfilesPerHost = models.MaxEBPFBaselinesPerHost
	}
	return c
}

func baselineField(s string) string {
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		s = secret.ScrubSecrets(s)
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return boundedIdentityKey(secret.ScrubSecrets(s), models.MaxEBPFBaselineFieldBytes)
}

func baselineName(s string) string {
	return strings.ToLower(strings.TrimSpace(baselineField(s)))
}

func baselineComm(s string) string {
	s = baselineName(s)
	if i := strings.LastIndexAny(s, "-_.: "); i > 0 && isDigits(s[i+1:]) {
		return s[:i]
	}
	if i := strings.LastIndexByte(s, '['); i > 0 && strings.HasSuffix(s, "]") && isDigits(s[i+1:len(s)-1]) {
		return s[:i]
	}
	if base := strings.TrimRight(s, "0123456789"); base != "" && len(s)-len(base) >= 4 {
		return base
	}
	return s
}

func volatileSuffix(s string) bool {
	if isDigits(s) {
		return true
	}
	hexOnly, digit, consonants := true, false, true
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digit = true
			continue
		}
		if c < 'a' || c > 'z' {
			return false
		}
		hexOnly = hexOnly && c <= 'f'
		consonants = consonants && !strings.ContainsRune("aeiou", c)
	}
	if len(s) == 5 {
		switch s {
		case "https", "httpd", "nginx", "mysql", "redis", "proxy":
			return false
		}
	}
	return len(s) >= 6 && hexOnly || (len(s) == 5 || len(s) >= 8 && len(s) <= 10) && (digit || consonants || hexOnly)
}

func stableWorkloadName(s string) string {
	for {
		i := strings.LastIndexAny(s, "-_")
		if i <= 0 || !volatileSuffix(s[i+1:]) {
			break
		}
		s = s[:i]
	}
	if len(s) >= 12 && strings.Trim(s, "0123456789abcdef") == "" {
		return ""
	}
	return s
}

func NormalizeWorkloadKey(evt *models.RuntimeEvent) (workloadKey string, containerScope string) {
	if evt == nil {
		return "", ""
	}
	comm := baselineComm(evt.Comm)
	exe := strings.TrimSuffix(strings.TrimSpace(baselineField(evt.Exe)), " (deleted)")
	if exe != "" {
		exe = path.Clean(exe)
	}
	if !hasRealContainerID(evt.ContainerID) && evt.ContainerName == "" && evt.PodName == "" && evt.ImageDigest == "" {
		if exe != "" {
			comm += ":" + exe
		}
		return baselineField("host:" + comm), "host"
	}
	id := baselineName(evt.ContainerID)
	withoutID := func(s string) string {
		if hasRealContainerID(id) {
			s = strings.ReplaceAll(s, id, "")
		}
		return strings.Trim(s, "-_")
	}
	containerScope = "container"
	if ns := withoutID(baselineName(evt.PodNamespace)); ns != "" {
		containerScope = baselineField("k8s:" + ns)
	}
	pod := stableWorkloadName(withoutID(baselineName(evt.PodName)))
	container := stableWorkloadName(withoutID(baselineName(evt.ContainerName)))
	image, _, _ := strings.Cut(baselineName(evt.ImageDigest), "@sha256:")
	var parts []string
	if pod != "" {
		parts = append(parts, "pod/"+pod)
	}
	if container != "" {
		parts = append(parts, "container/"+container)
	}
	if len(parts) == 0 {
		if image = withoutID(image); image != "" && !strings.HasPrefix(image, "sha256:") {
			parts = append(parts, "image/"+image)
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "proc/"+withoutID(comm)+":"+withoutID(exe))
	}
	return baselineField(containerScope + ":" + strings.Join(parts, "/")), containerScope
}

func ClassifyDestScope(destIP string) string {
	raw := strings.TrimSpace(destIP)
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback():
		return "loopback"
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return "link_local"
	case addr.IsPrivate():
		return "private"
	case IsPublicIP(addr.String()):
		return "public"
	default:
		return "unknown"
	}
}

func IsNonSuppressibleRule(ruleID string, severity models.Severity) bool {
	if severity == models.SeverityCritical {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(ruleID)) {
	case RuleCanaryAccess, RuleMemfdExec, RuleKernelModuleLoad, RuleContainerEscape,
		RulePreloadPersistence, RulePreloadWrite, RulePtraceInjection, RuleRawSocket,
		RuleReverseShell, RuleProcessMasquerade, RuleOffensiveTooling, RuleAgenticAttackChain,
		RuleCryptoMiner, RuleCredentialAccess, RuleUnexpectedPrivEsc:
		return true
	}
	return false
}

func IsEventNonSuppressible(evt *models.RuntimeEvent, match DetectionMatch) bool {
	if IsNonSuppressibleRule(match.RuleID, match.Severity) || evt == nil || evt.ExeDeleted ||
		isUntrustedMaliciousExe(evt) || isPersistenceWritePath(evt.FilePath, evt.OpenFlags) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(match.RuleID)) {
	case RuleSuspiciousOutbound:
		return evt.DestPort == 9001 || evt.DestPort == 9030
	case RuleSuspiciousDNS:
		for _, name := range binaryNames(evt) {
			if _, found := dnsTunnelBinaries[strings.TrimSuffix(name, " (deleted)")]; found {
				return true
			}
		}
	}
	return false
}

func BaselineDeviationMatch(evt *models.RuntimeEvent, kind string) (DetectionMatch, bool) {
	match := DetectionMatch{
		RuleID: RuleBaselineDeviation, Severity: models.SeverityMedium, MITRETechnique: "T1059",
		Title:       "Unexpected process in workload",
		Description: "Process identity differs from the approved workload baseline.",
		Remediation: "Review the process, parent and workload deployment history.",
	}
	if kind == "egress" {
		match.MITRETechnique = "T1071"
		match.Title = "Unexpected public connection from workload"
		match.Description = "The process connected to a public port outside the approved workload baseline."
		match.Remediation = "Review the process and destination before allowing this connection."
	}
	escalated := evt != nil && (evt.ExeDeleted || isUntrustedMaliciousExe(evt))
	if escalated {
		match.Severity = models.SeverityHigh
	}
	return match, escalated
}

type BaselineEvalResult struct {
	WorkloadKey        string
	ContainerScope     string
	BaselineID         string
	BaselineStatus     models.EBPFBaselineStatus
	Profile            *models.EBPFBaseline
	ProfileModified    bool
	SuppressedPrimary  bool
	SuppressedRuleIDs  []string
	Deviation          *DetectionMatch
	DeviationKind      string
	DeviationEscalated bool
	DeviationEvidence  map[string]any
	PoisonedEvent      bool
	CapacityExceeded   bool
	ObservedLearning   bool
	ObservedProcess    *models.EBPFBaselineProcessEntry
	ObservedEgress     *models.EBPFBaselineEgressEntry
}

func exactSliceCopy[T any](src []T) []T {
	if src == nil {
		return nil
	}
	dst := make([]T, len(src))
	copy(dst, src)
	return dst
}

func CloneEBPFBaseline(src *models.EBPFBaseline) *models.EBPFBaseline {
	if src == nil {
		return nil
	}
	b := *src
	b.Processes = exactSliceCopy(src.Processes)
	b.Egress = exactSliceCopy(src.Egress)
	if src.LastCriticalAlertAt != nil {
		b.LastCriticalAlertAt = new(*src.LastCriticalAlertAt)
	}
	if src.PromotedAt != nil {
		b.PromotedAt = new(*src.PromotedAt)
	}
	if src.FrozenAt != nil {
		b.FrozenAt = new(*src.FrozenAt)
	}
	if src.BatchDelta != nil {
		d := *src.BatchDelta
		d.ProcessDeltas = exactSliceCopy(src.BatchDelta.ProcessDeltas)
		d.EgressDeltas = exactSliceCopy(src.BatchDelta.EgressDeltas)
		b.BatchDelta = &d
	}
	return &b
}

func meetsBaselineThreshold(b *models.EBPFBaseline, cfg BaselineConfig) bool {
	return !b.Poisoned && b.CriticalAlertCount == 0 && b.ObservationCount >= cfg.MinObservations && b.ObservedSpan() >= cfg.MinLearningWindow
}

func CanPromoteEBPFBaseline(b *models.EBPFBaseline, cfg BaselineConfig) error {
	if b == nil || b.Status != models.EBPFBaselineStatusCandidate {
		return errors.New("ebpf baseline is not a candidate")
	}
	if !meetsBaselineThreshold(b, cfg.Normalized()) {
		return errors.New("ebpf baseline does not meet clean observation requirements")
	}
	return nil
}

func compareProcess(a, b models.EBPFBaselineProcessEntry) int {
	return cmp.Or(cmp.Compare(a.Comm, b.Comm), cmp.Compare(a.ExePath, b.ExePath),
		cmp.Compare(a.ParentComm, b.ParentComm), cmp.Compare(a.UID, b.UID), cmp.Compare(a.ContainerScope, b.ContainerScope))
}

func compareEgress(a, b models.EBPFBaselineEgressEntry) int {
	return cmp.Or(cmp.Compare(a.Comm, b.Comm), cmp.Compare(a.DstPort, b.DstPort),
		cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.DstScope, b.DstScope))
}

// MergeActiveBaselineCounters accepts counters only for approved tuples in sorted snapshots.
func MergeActiveBaselineCounters(current, next *models.EBPFBaseline) bool {
	if next.BatchDelta != nil {
		return mergeActiveBaselineDelta(current, next)
	}
	changed := false
	for i := range current.Processes {
		p := &current.Processes[i]
		if j, ok := slices.BinarySearchFunc(next.Processes, *p, compareProcess); ok && next.Processes[j].Count > p.Count {
			p.Count, p.LastSeenAt = next.Processes[j].Count, maxTime(p.LastSeenAt, next.Processes[j].LastSeenAt)
			changed = true
		}
	}
	for i := range current.Egress {
		e := &current.Egress[i]
		if j, ok := slices.BinarySearchFunc(next.Egress, *e, compareEgress); ok && next.Egress[j].Count > e.Count {
			e.Count, e.LastSeenAt = next.Egress[j].Count, maxTime(e.LastSeenAt, next.Egress[j].LastSeenAt)
			changed = true
		}
	}
	if changed {
		current.UpdatedAt = maxTime(current.UpdatedAt, next.UpdatedAt)
	}
	return changed
}

func mergeActiveBaselineDelta(current, next *models.EBPFBaseline) bool {
	d := next.BatchDelta
	changed := false
	for _, dp := range d.ProcessDeltas {
		if dp.Count <= 0 {
			continue
		}
		if i, ok := slices.BinarySearchFunc(current.Processes, dp, compareProcess); ok {
			p := &current.Processes[i]
			p.Count += dp.Count
			p.LastSeenAt = maxTime(p.LastSeenAt, dp.LastSeenAt)
			changed = true
		}
	}
	for _, de := range d.EgressDeltas {
		if de.Count <= 0 {
			continue
		}
		if i, ok := slices.BinarySearchFunc(current.Egress, de, compareEgress); ok {
			e := &current.Egress[i]
			e.Count += de.Count
			e.LastSeenAt = maxTime(e.LastSeenAt, de.LastSeenAt)
			changed = true
		}
	}
	if changed {
		current.UpdatedAt = maxTime(current.UpdatedAt, next.UpdatedAt)
	}
	return changed
}

// MergeLearningBaselineDelta merges one batch's deltas into an existing learning/candidate row losslessly.
func MergeLearningBaselineDelta(current, next *models.EBPFBaseline) {
	d := next.BatchDelta
	cfg := BaselineConfig{
		MinObservations:   d.MinObservations,
		MinLearningWindow: d.MinLearningWindow,
		MaxProcessEntries: d.MaxProcessEntries,
		MaxEgressEntries:  d.MaxEgressEntries,
	}.Normalized()
	for _, dp := range d.ProcessDeltas {
		if dp.Count <= 0 {
			continue
		}
		if i, ok := slices.BinarySearchFunc(current.Processes, dp, compareProcess); ok {
			p := &current.Processes[i]
			p.Count += dp.Count
			p.FirstSeenAt = firstObservation(p.FirstSeenAt, dp.FirstSeenAt)
			p.LastSeenAt = maxTime(p.LastSeenAt, dp.LastSeenAt)
		} else if len(current.Processes) < cfg.MaxProcessEntries {
			current.Processes = append(current.Processes, dp)
			slices.SortFunc(current.Processes, compareProcess)
		} else {
			current.ProcessesTruncated = true
		}
	}
	for _, de := range d.EgressDeltas {
		if de.Count <= 0 {
			continue
		}
		if i, ok := slices.BinarySearchFunc(current.Egress, de, compareEgress); ok {
			e := &current.Egress[i]
			e.Count += de.Count
			e.FirstSeenAt = firstObservation(e.FirstSeenAt, de.FirstSeenAt)
			e.LastSeenAt = maxTime(e.LastSeenAt, de.LastSeenAt)
		} else if len(current.Egress) < cfg.MaxEgressEntries {
			current.Egress = append(current.Egress, de)
			slices.SortFunc(current.Egress, compareEgress)
		} else {
			current.EgressTruncated = true
		}
	}
	if d.ObservationDelta > 0 {
		current.ObservationCount += d.ObservationDelta
	}
	if next.ProcessesTruncated {
		current.ProcessesTruncated = true
	}
	if next.EgressTruncated {
		current.EgressTruncated = true
	}
	if !next.FirstObservedAt.IsZero() {
		current.FirstObservedAt = firstObservation(current.FirstObservedAt, next.FirstObservedAt)
	}
	current.LastObservedAt = maxTime(current.LastObservedAt, next.LastObservedAt)
	current.UpdatedAt = maxTime(current.UpdatedAt, next.UpdatedAt)
	switch {
	case d.CriticalAlertDelta > 0:
		current.Poisoned = true
		current.CriticalAlertCount += d.CriticalAlertDelta
		if next.LastCriticalAlertAt != nil && (current.LastCriticalAlertAt == nil || !next.LastCriticalAlertAt.Before(*current.LastCriticalAlertAt)) {
			current.LastCriticalAlertAt = new(*next.LastCriticalAlertAt)
			if next.PoisonedReason != "" {
				current.PoisonedReason = next.PoisonedReason
			}
		}
		if current.PoisonedReason == "" {
			current.PoisonedReason = next.PoisonedReason
		}
		current.Status = models.EBPFBaselineStatusLearning
	case current.Poisoned || current.CriticalAlertCount > 0:
		current.Poisoned = true
		current.Status = models.EBPFBaselineStatusLearning
	case next.Poisoned || next.CriticalAlertCount > 0:
		current.Poisoned = true
		current.CriticalAlertCount = max(int64(1), next.CriticalAlertCount)
		if next.LastCriticalAlertAt != nil {
			current.LastCriticalAlertAt = new(*next.LastCriticalAlertAt)
		}
		current.PoisonedReason = next.PoisonedReason
		current.Status = models.EBPFBaselineStatusLearning
	case meetsBaselineThreshold(current, cfg):
		current.Status = models.EBPFBaselineStatusCandidate
	}
}

func SanitizeEBPFBaseline(b *models.EBPFBaseline, cfg BaselineConfig) {
	if b == nil {
		return
	}
	cfg = cfg.Normalized()
	b.WorkloadKey = baselineField(b.WorkloadKey)
	b.ContainerScope = baselineField(b.ContainerScope)
	b.PoisonedReason = baselineField(b.PoisonedReason)
	b.PromotedBy = baselineField(b.PromotedBy)
	b.FrozenBy = baselineField(b.FrozenBy)
	if len(b.Processes) > cfg.MaxProcessEntries {
		b.Processes = exactSliceCopy(b.Processes[:cfg.MaxProcessEntries])
		b.ProcessesTruncated = true
	} else if cap(b.Processes) > cfg.MaxProcessEntries {
		b.Processes = exactSliceCopy(b.Processes)
	}
	if len(b.Egress) > cfg.MaxEgressEntries {
		b.Egress = exactSliceCopy(b.Egress[:cfg.MaxEgressEntries])
		b.EgressTruncated = true
	} else if cap(b.Egress) > cfg.MaxEgressEntries {
		b.Egress = exactSliceCopy(b.Egress)
	}
	if b.Processes == nil {
		b.Processes = []models.EBPFBaselineProcessEntry{}
	}
	if b.Egress == nil {
		b.Egress = []models.EBPFBaselineEgressEntry{}
	}
	for i := range b.Processes {
		p := &b.Processes[i]
		p.Comm, p.ExePath = baselineField(p.Comm), baselineField(p.ExePath)
		p.ParentComm, p.ContainerScope = baselineField(p.ParentComm), baselineField(p.ContainerScope)
	}
	for i := range b.Egress {
		e := &b.Egress[i]
		e.Comm, e.Proto, e.DstScope = baselineField(e.Comm), baselineField(e.Proto), baselineField(e.DstScope)
	}
	slices.SortFunc(b.Processes, compareProcess)
	slices.SortFunc(b.Egress, compareEgress)
	if b.BatchDelta != nil {
		if len(b.BatchDelta.ProcessDeltas) > cfg.MaxProcessEntries {
			b.BatchDelta.ProcessDeltas = exactSliceCopy(b.BatchDelta.ProcessDeltas[:cfg.MaxProcessEntries])
		} else if cap(b.BatchDelta.ProcessDeltas) > cfg.MaxProcessEntries {
			b.BatchDelta.ProcessDeltas = exactSliceCopy(b.BatchDelta.ProcessDeltas)
		}
		if len(b.BatchDelta.EgressDeltas) > cfg.MaxEgressEntries {
			b.BatchDelta.EgressDeltas = exactSliceCopy(b.BatchDelta.EgressDeltas[:cfg.MaxEgressEntries])
		} else if cap(b.BatchDelta.EgressDeltas) > cfg.MaxEgressEntries {
			b.BatchDelta.EgressDeltas = exactSliceCopy(b.BatchDelta.EgressDeltas)
		}
		for i := range b.BatchDelta.ProcessDeltas {
			p := &b.BatchDelta.ProcessDeltas[i]
			p.Comm, p.ExePath = baselineField(p.Comm), baselineField(p.ExePath)
			p.ParentComm, p.ContainerScope = baselineField(p.ParentComm), baselineField(p.ContainerScope)
		}
		for i := range b.BatchDelta.EgressDeltas {
			e := &b.BatchDelta.EgressDeltas[i]
			e.Comm, e.Proto, e.DstScope = baselineField(e.Comm), baselineField(e.Proto), baselineField(e.DstScope)
		}
		slices.SortFunc(b.BatchDelta.ProcessDeltas, compareProcess)
		slices.SortFunc(b.BatchDelta.EgressDeltas, compareEgress)
	}
}

func baselinePoisonReason(evt *models.RuntimeEvent, matches []DetectionMatch) string {
	if cleanCanaryPath(evt.FilePath) == "/etc/ld.so.preload" && IsWriteOpenFlags(evt.OpenFlags) {
		return RulePreloadWrite
	}
	for _, m := range matches {
		if IsNonSuppressibleRule(m.RuleID, m.Severity) {
			return cmp.Or(strings.TrimSpace(baselineField(m.RuleID)), "critical")
		}
	}
	if IsNonSuppressibleRule(evt.RuleID, evt.Severity) {
		return cmp.Or(strings.TrimSpace(baselineField(evt.RuleID)), "critical")
	}
	return ""
}

func firstObservation(first, now time.Time) time.Time {
	if first.IsZero() || !now.IsZero() && now.Before(first) {
		return now
	}
	return first
}

func EvaluateBaselineProfile(profile *models.EBPFBaseline, evt *models.RuntimeEvent, parentComm string, matches []DetectionMatch, cfg BaselineConfig, now time.Time) BaselineEvalResult {
	key, scope := NormalizeWorkloadKey(evt)
	r := BaselineEvalResult{WorkloadKey: key, ContainerScope: scope}
	if evt == nil {
		return r
	}
	if now.IsZero() {
		now = evt.Timestamp
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	cfg = cfg.Normalized()
	b := CloneEBPFBaseline(profile)
	if b == nil {
		sum := sha256.Sum256([]byte(strings.Join([]string{evt.WorkspaceID, evt.HostID, key, now.Format(time.RFC3339Nano)}, "\x00")))
		b = &models.EBPFBaseline{
			ID: "ebl_" + hex.EncodeToString(sum[:12]), WorkspaceID: evt.WorkspaceID, HostID: evt.HostID,
			WorkloadKey: key, ContainerScope: scope, Status: models.EBPFBaselineStatusLearning,
			Processes: []models.EBPFBaselineProcessEntry{}, Egress: []models.EBPFBaselineEgressEntry{}, CreatedAt: now,
		}
	}
	r.Profile, r.BaselineID, r.BaselineStatus = b, b.ID, b.Status
	if b.WorkspaceID != "" && b.WorkspaceID != evt.WorkspaceID || b.HostID != "" && b.HostID != evt.HostID {
		return r
	}
	p := models.EBPFBaselineProcessEntry{
		Comm: baselineField(evt.Comm), ExePath: baselineField(evt.Exe), ParentComm: baselineField(parentComm),
		UID: evt.UID, ContainerScope: scope, FirstSeenAt: now, LastSeenAt: now, Count: 1,
	}
	e := models.EBPFBaselineEgressEntry{
		Comm: p.Comm, DstPort: evt.DestPort, Proto: "tcp", DstScope: ClassifyDestScope(evt.DestIP),
		FirstSeenAt: now, LastSeenAt: now, Count: 1,
	}
	switch b.Status {
	case models.EBPFBaselineStatusLearning, models.EBPFBaselineStatusCandidate:
		if reason := baselinePoisonReason(evt, matches); reason != "" {
			b.Poisoned, b.PoisonedReason, b.LastCriticalAlertAt = true, reason, &now
			b.CriticalAlertCount++
			b.Status, b.UpdatedAt = models.EBPFBaselineStatusLearning, now
			r.PoisonedEvent, r.ProfileModified, r.BaselineStatus = true, true, b.Status
			return r
		}
		if evt.ExeDeleted || isUntrustedMaliciousExe(evt) || p.Comm == "" {
			return r
		}
		switch evt.Kind {
		case models.RuntimeKindExec:
			i := slices.IndexFunc(b.Processes, func(entry models.EBPFBaselineProcessEntry) bool { return compareProcess(entry, p) == 0 })
			switch {
			case i >= 0:
				entry := &b.Processes[i]
				entry.Count++
				entry.FirstSeenAt = firstObservation(entry.FirstSeenAt, now)
				entry.LastSeenAt = maxTime(entry.LastSeenAt, now)
				r.ObservedProcess = &p
			case len(b.Processes) < cfg.MaxProcessEntries:
				b.Processes = append(b.Processes, p)
				slices.SortFunc(b.Processes, compareProcess)
				r.ObservedProcess = &p
			default:
				b.ProcessesTruncated = true
			}
		case models.RuntimeKindNetConnect:
			i := slices.IndexFunc(b.Egress, func(entry models.EBPFBaselineEgressEntry) bool { return compareEgress(entry, e) == 0 })
			switch {
			case i >= 0:
				entry := &b.Egress[i]
				entry.Count++
				entry.FirstSeenAt = firstObservation(entry.FirstSeenAt, now)
				entry.LastSeenAt = maxTime(entry.LastSeenAt, now)
				r.ObservedEgress = &e
			case len(b.Egress) < cfg.MaxEgressEntries:
				b.Egress = append(b.Egress, e)
				slices.SortFunc(b.Egress, compareEgress)
				r.ObservedEgress = &e
			default:
				b.EgressTruncated = true
			}
		default:
			return r
		}
		b.ObservationCount++
		b.FirstObservedAt = firstObservation(b.FirstObservedAt, now)
		b.LastObservedAt = maxTime(b.LastObservedAt, now)
		b.UpdatedAt = now
		if meetsBaselineThreshold(b, cfg) {
			b.Status = models.EBPFBaselineStatusCandidate
		}
		r.ObservedLearning = true
		r.ProfileModified, r.BaselineStatus = true, b.Status
	case models.EBPFBaselineStatusActive, models.EBPFBaselineStatusFrozen:
		r.evaluateApproved(evt, p, e, parentComm, matches, now)
	}
	return r
}

func (r *BaselineEvalResult) evaluateApproved(evt *models.RuntimeEvent, p models.EBPFBaselineProcessEntry, e models.EBPFBaselineEgressEntry, parentComm string, matches []DetectionMatch, now time.Time) {
	b := r.Profile
	active := b.Status == models.EBPFBaselineStatusActive
	unsafeExe := evt.ExeDeleted || isUntrustedMaliciousExe(evt)
	var exact bool
	switch evt.Kind {
	case models.RuntimeKindExec, models.RuntimeKindFileOpen, models.RuntimeKindNetBind:
		seen := false
		for i := range b.Processes {
			entry := &b.Processes[i]
			if entry.Comm != p.Comm || entry.ExePath != p.ExePath || entry.UID != p.UID || entry.ContainerScope != p.ContainerScope {
				continue
			}
			if entry.ParentComm == "" || p.ParentComm == "" {
				seen = true
			}
			if entry.ParentComm == p.ParentComm && !unsafeExe {
				seen, exact = true, true
				if active {
					entry.Count++
					entry.LastSeenAt = maxTime(entry.LastSeenAt, now)
					r.ObservedProcess = &p
				}
				break
			}
		}
		if evt.Kind == models.RuntimeKindExec && (!seen || unsafeExe) {
			r.DeviationKind = "process"
		}
	case models.RuntimeKindNetConnect:
		if !unsafeExe {
			for i := range b.Egress {
				entry := &b.Egress[i]
				if compareEgress(*entry, e) == 0 {
					exact = true
					if active {
						entry.Count++
						entry.LastSeenAt = maxTime(entry.LastSeenAt, now)
						r.ObservedEgress = &e
					}
					break
				}
			}
		}
		if (!exact || unsafeExe) && e.DstScope == "public" {
			r.DeviationKind = "egress"
		}
	}
	if r.DeviationKind != "" {
		m, escalated := BaselineDeviationMatch(evt, r.DeviationKind)
		r.Deviation, r.DeviationEscalated = &m, escalated
		r.DeviationEvidence = map[string]any{
			"baseline_id": b.ID, "baseline_status": string(b.Status), "workload_key": r.WorkloadKey,
			"container_scope": r.ContainerScope, "deviation_kind": r.DeviationKind, "comm": p.Comm,
			"deviation_escalated": escalated,
		}
		if r.DeviationKind == "process" {
			r.DeviationEvidence["exe_path"], r.DeviationEvidence["parent_comm"], r.DeviationEvidence["uid"] = p.ExePath, p.ParentComm, p.UID
		} else {
			r.DeviationEvidence["dst_port"], r.DeviationEvidence["dst_scope"], r.DeviationEvidence["proto"] = e.DstPort, e.DstScope, e.Proto
			if p.ExePath != "" {
				r.DeviationEvidence["exe_path"] = p.ExePath
			}
		}
	}
	if !exact {
		return
	}
	if active {
		b.UpdatedAt, r.ProfileModified = maxTime(b.UpdatedAt, now), true
	}
	if b.Poisoned || b.CriticalAlertCount != 0 || b.WorkloadKey != "" && b.WorkloadKey != r.WorkloadKey ||
		b.ContainerScope != "" && b.ContainerScope != r.ContainerScope {
		return
	}
	// A redacted or lossy identity cannot prove an exact match.
	if p.Comm == "" || p.Comm != evt.Comm || strings.Contains(p.Comm, secret.RedactedValue) {
		return
	}
	if evt.Kind != models.RuntimeKindNetConnect && (p.ExePath != evt.Exe || p.ParentComm != parentComm ||
		strings.Contains(p.ExePath, secret.RedactedValue) || strings.Contains(p.ParentComm, secret.RedactedValue)) {
		return
	}
	for i, m := range matches {
		rule := strings.ToLower(strings.TrimSpace(m.RuleID))
		primary := m.RuleID == evt.RuleID || evt.RuleID == "" && i == 0
		if rule == "" || IsEventNonSuppressible(evt, m) || primary && evt.Severity == models.SeverityCritical {
			continue
		}
		switch rule {
		case RuleUnexpectedBind:
			if evt.Kind != models.RuntimeKindNetBind {
				continue
			}
		case RuleAgenticReconBurst, RuleAgenticExploitLoop:
			if evt.Kind != models.RuntimeKindExec {
				continue
			}
		case RuleSuspiciousOutbound, RuleSuspiciousDNS:
			if evt.Kind != models.RuntimeKindNetConnect {
				continue
			}
		}
		if primary {
			r.SuppressedPrimary = true
		}
		r.SuppressedRuleIDs = append(r.SuppressedRuleIDs, m.RuleID)
	}
}

type baselineHostKey struct {
	workspace, host string
}

type baselineHostPIDs struct {
	key   baselineHostKey
	pids  map[uint32]string
	order []uint32
}

type BaselineEngine struct {
	cfg   BaselineConfig
	mu    sync.Mutex
	hosts map[baselineHostKey]*list.Element
	order list.List
}

type BaselineEvaluator = BaselineEngine

func NewBaselineEngine(cfg BaselineConfig) *BaselineEngine {
	return &BaselineEngine{cfg: cfg.Normalized(), hosts: make(map[baselineHostKey]*list.Element)}
}

func (e *BaselineEngine) ResolveParentComm(evt *models.RuntimeEvent) string {
	if evt == nil || evt.PPID == 0 {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if h := e.hosts[baselineHostKey{evt.WorkspaceID, evt.HostID}]; h != nil {
		return h.Value.(*baselineHostPIDs).pids[evt.PPID]
	}
	return ""
}

func (e *BaselineEngine) TrackExecPID(evt *models.RuntimeEvent) {
	if evt == nil || evt.Kind != models.RuntimeKindExec || evt.PID == 0 || evt.HostID == "" {
		return
	}
	key := baselineHostKey{evt.WorkspaceID, evt.HostID}
	comm := baselineField(evt.Comm)
	e.mu.Lock()
	defer e.mu.Unlock()
	h := e.hostLocked(key)
	if _, ok := h.pids[evt.PID]; ok {
		i := slices.Index(h.order, evt.PID)
		h.order = slices.Delete(h.order, i, i+1)
	} else if len(h.order) >= maxBaselinePIDs {
		delete(h.pids, h.order[0])
		h.order = h.order[1:]
	}
	h.order = append(h.order, evt.PID)
	h.pids[evt.PID] = comm
}

func (e *BaselineEngine) hostLocked(key baselineHostKey) *baselineHostPIDs {
	if elem := e.hosts[key]; elem != nil {
		e.order.MoveToBack(elem)
		return elem.Value.(*baselineHostPIDs)
	}
	if e.order.Len() >= maxBaselineHosts {
		old := e.order.Remove(e.order.Front()).(*baselineHostPIDs)
		delete(e.hosts, old.key)
	}
	h := &baselineHostPIDs{key: key, pids: make(map[uint32]string)}
	if e.hosts == nil {
		e.hosts = make(map[baselineHostKey]*list.Element)
	}
	e.hosts[key] = e.order.PushBack(h)
	return h
}

// StageHost isolates PID observations until the caller commits a serialized host batch.
func (e *BaselineEngine) StageHost(workspaceID, hostID string, cfg BaselineConfig) (*BaselineEngine, func()) {
	key := baselineHostKey{workspaceID, hostID}
	draft := NewBaselineEngine(cfg)
	copyHost := func(to, from *BaselineEngine) {
		from.mu.Lock()
		defer from.mu.Unlock()
		if elem := from.hosts[key]; elem != nil {
			src := elem.Value.(*baselineHostPIDs)
			to.mu.Lock()
			defer to.mu.Unlock()
			dst := to.hostLocked(key)
			dst.pids, dst.order = maps.Clone(src.pids), slices.Clone(src.order)
		}
	}
	copyHost(draft, e)
	return draft, func() { copyHost(e, draft) }
}

func (e *BaselineEngine) ResetHost(hostID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for key, elem := range e.hosts {
		if key.host == hostID {
			e.order.Remove(elem)
			delete(e.hosts, key)
		}
	}
}

func (e *BaselineEngine) ResetWorkspace(workspaceID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for key, elem := range e.hosts {
		if key.workspace == workspaceID {
			e.order.Remove(elem)
			delete(e.hosts, key)
		}
	}
}

func (e *BaselineEngine) ObserveEvent(profile *models.EBPFBaseline, evt *models.RuntimeEvent, matches []DetectionMatch, now time.Time) BaselineEvalResult {
	parent := e.ResolveParentComm(evt)
	e.TrackExecPID(evt)
	return EvaluateBaselineProfile(profile, evt, parent, matches, e.cfg, now)
}
