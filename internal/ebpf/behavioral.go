package ebpf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	StageAuthBurst        = "auth_burst"
	StageReconBurst       = "recon_burst"
	StageExploitLoop      = "exploit_loop"
	StageOffensiveTool    = "offensive_tool"
	StageCredentialAccess = "credential_access"
	StageCanaryAccess     = "canary_access"
	StageOutboundC2       = "outbound_c2"
	StageReverseShell     = "reverse_shell"
	StageContainerEscape  = "container_escape"
	StagePrivEsc          = "privesc"
	StageFilelessExec     = "fileless_exec"
	StageResourceHijack   = "resource_hijack"
	StageMasquerade       = "masquerade"
	StagePersistence      = "persistence"
)

const (
	killChainWindow       = 5 * time.Minute
	maxEventsPerHost      = 512
	maxLineageEntries     = 1024
	reconWindow           = 30 * time.Second
	exploitWindow         = 30 * time.Second
	reconProbeThreshold   = 6
	exploitEventThreshold = 8
	reconAlertCooldown    = 30 * time.Second
	exploitAlertCooldown  = 30 * time.Second
)

const (
	summaryWindow              = 5 * time.Minute
	summaryReconProbeThreshold = 8
	summaryReconRootNonRoutine = 3
	summaryExploitCountMin     = 12
	summaryExploitDistinctMin  = 3
	summaryAlertCooldown       = 5 * time.Minute
	maxSummarySessionsPerHost  = 128
	maxSummaryLabelsPerSession = 64
	maxSummaryTargetsTracked   = 4
	maxStageContributors       = 4
	maxSummaryWorkloadBytes    = 64
	maxStageDetailBytes        = 256
	maxWindowTargetBytes       = 256
	maxSyntheticLongBytes      = 2048
	maxSyntheticShortBytes     = 128
)

const (
	dedupTTL                  = 15 * time.Minute
	maxDedupIDsPerHost        = 16384
	maxPendingEventsPerHost   = 1024
	maxPendingFindingsPerHost = 4096
	maxRuntimeEventIDBytes    = 128
	maxScopedDedupHosts       = 4096
)

// maxTrackedHosts is a var so tests can lower it without a full 4096-host sweep.
var maxTrackedHosts = 4096

const (
	eventKindRecon   = "recon"
	eventKindExploit = "exploit"
)

// BehavioralAlert carries a correlated detection and the raw event that produced it.
type BehavioralAlert struct {
	Match    DetectionMatch
	Event    models.RuntimeEvent
	Evidence map[string]any
}

type windowEntry struct {
	at     time.Time
	uid    uint32
	kind   string
	label  string
	target string
}

type pidLineageEntry struct {
	ppid  uint32
	at    time.Time
	obsID uint64
}

type stageContributor struct {
	obsID                                   uint64
	at                                      time.Time
	pid, ppid, uid                          uint32
	containerID, cgroupUnit, ruleID, detail string
}

type stageVisit struct {
	ruleID       string
	stage        string
	at           time.Time
	detail       string
	contributors []stageContributor
}

type behaviorSessionKey struct {
	workload string
	uid      uint32
}

type sessionSummary struct {
	lastSeen                  time.Time
	reconLabels               map[string]time.Time
	exploitLabels             map[string]time.Time
	exploitTimes              []time.Time
	exploitTargets            map[string]time.Time
	exploitMixedAt            time.Time
	lastSummaryRecon          time.Time
	lastSummaryExploit        time.Time
	suppressBurstReconUntil   time.Time
	suppressBurstExploitUntil time.Time
}

type hostBehavior struct {
	mu             sync.Mutex
	evicted        atomic.Bool
	lastSeenUnix   atomic.Int64
	workspaceID    string
	head, count    int
	lastSeen       time.Time
	lastPruneRef   time.Time
	events         []windowEntry
	stages         map[string]stageVisit
	lineage        map[uint32]pidLineageEntry
	lastReconAlert map[uint32]time.Time
	lastExploit    map[uint32]time.Time
	lastChainAlert time.Time
	summaries      map[behaviorSessionKey]*sessionSummary
	evictionsDelta int64
}

type dedupOrderEntry struct {
	id string
	at time.Time
}

type scopedDedupHost struct {
	entries   map[string]time.Time
	order     []dedupOrderEntry
	head      int
	lastTouch time.Time
}

// PendingRuntimeFindings stores scrubbed findings awaiting durable persistence.
type PendingRuntimeFindings struct {
	StoredAt time.Time
	Findings []models.Finding
}

type scopedPendingHost struct {
	entries       map[string]PendingRuntimeFindings
	order         []string
	totalFindings int
	lastTouch     time.Time
}

// BehavioralEngine correlates per-host sliding windows into kill-chain alerts.
type BehavioralEngine struct {
	mu               sync.RWMutex
	hosts            map[string]*hostBehavior
	lastSweep        time.Time
	lastDedupSweep   time.Time
	lastPendingSweep time.Time
	nextObsID        atomic.Uint64
	summaryEvictions atomic.Int64
	dedup            map[string]*scopedDedupHost
	pending          map[string]*scopedPendingHost
}

// NewBehavioralEngine returns an empty, ready-to-use behavioral engine.
func NewBehavioralEngine() *BehavioralEngine {
	return &BehavioralEngine{
		hosts:   make(map[string]*hostBehavior),
		dedup:   make(map[string]*scopedDedupHost),
		pending: make(map[string]*scopedPendingHost),
	}
}

var reconProbeBinaries = map[string]struct{}{
	"whoami": {}, "id": {}, "uname": {}, "ip": {}, "ifconfig": {}, "ss": {},
	"netstat": {}, "find": {}, "ps": {}, "env": {}, "printenv": {},
	"crontab": {}, "getent": {}, "lsblk": {}, "arp": {},
}

var exploitLoopBinaries = map[string]struct{}{
	"curl": {}, "wget": {}, "python": {}, "python3": {}, "perl": {}, "php": {},
	"nc": {}, "ncat": {}, "socat": {}, "bash": {}, "sh": {},
}

var routineRootReconProbes = map[string]struct{}{
	"env": {}, "find": {}, "id": {}, "ps": {}, "ss": {}, "uname": {},
}

var agentCollectorBinaries = map[string]struct{}{
	"ps": {}, "ss": {}, "uname": {}, "systemctl": {}, "ufw": {},
	"iptables": {}, "ip6tables": {}, "nft": {}, "dpkg-query": {},
	"rpm": {}, "apk": {}, "docker": {}, "openssl": {},
	"journalctl": {}, "sshd": {}, "auditctl": {},
}

func isAgentCollectorChild(evt *models.RuntimeEvent, selfPID uint32) bool {
	if selfPID == 0 || evt == nil || evt.PPID != selfPID {
		return false
	}
	isExec := evt.Kind == models.RuntimeKindExec
	isPasswdOpen := evt.Kind == models.RuntimeKindFileOpen && isPasswdPath(evt.FilePath)
	if !isExec && !isPasswdOpen {
		return false
	}
	cleanExe := cleanExePath(evt.Exe)
	if evt.Exe != "" && !trustedBinaryPath(cleanExe) {
		return false
	}
	name := baseName(cleanExe)
	if cleanExe != "" && isPythonInterpreterName(name) {
		return isAgentUFWCollectorArgs(evt.Args)
	}
	if name == "" {
		name = baseName(evt.Comm)
	}
	_, ok := agentCollectorBinaries[name]
	return ok
}

func isAgentUFWCollectorArgs(args string) bool {
	if args == "" || isTruncatedOrControlArgs(args) || strings.ContainsAny(args, ";&|$`<>(){}[]*?'\"\\") || strings.Contains(args, "..") {
		return false
	}
	fields := strings.Fields(args)
	if len(fields) != 3 && len(fields) != 4 {
		return false
	}
	interp := fields[0]
	if !isPythonInterpreterName(path.Base(interp)) || (strings.Contains(interp, "/") && !trustedBinaryPath(interp)) {
		return false
	}
	if (fields[1] != "/usr/sbin/ufw" && fields[1] != "/sbin/ufw") || fields[2] != "status" {
		return false
	}
	return len(fields) == 3 || fields[3] == "verbose" || fields[3] == "numbered"
}

// IsBehavioralCandidate reports whether evt is a recon probe or exploit-loop tool.
func IsBehavioralCandidate(evt *models.RuntimeEvent) bool {
	if evt == nil {
		return false
	}
	return reconProbeName(evt) != "" || exploitToolName(evt) != ""
}

type sensorEventAction int

const (
	sensorActionDrop sensorEventAction = iota
	sensorActionAlert
	sensorActionBehavioral
	sensorActionBaseline
)

func classifySensorEvent(evt *models.RuntimeEvent, selfPID uint32, canaries []string) sensorEventAction {
	return classifySensorEventWithContext(evt, selfPID, canaries, EvalContext{})
}

func classifySensorEventWithContext(evt *models.RuntimeEvent, selfPID uint32, canaries []string, ctx EvalContext) sensorEventAction {
	if evt == nil {
		return sensorActionDrop
	}
	if selfPID != 0 && evt.PID == selfPID {
		return sensorActionDrop
	}
	if _, _, ok := evaluateCanaryAccessNormalized(evt, canaries); ok {
		return sensorActionAlert
	}
	if _, ok := EvaluateEventWithContext(evt, nil, ctx); ok {
		return sensorActionAlert
	}
	if isAgentCollectorChild(evt, selfPID) {
		return sensorActionDrop
	}
	if IsBehavioralCandidate(evt) {
		return sensorActionBehavioral
	}
	if evt.Kind == models.RuntimeKindExec {
		return sensorActionBaseline
	}
	return sensorActionDrop
}

// ObserveRuntime feeds a runtime event into the per-host sliding windows.
func (e *BehavioralEngine) ObserveRuntime(hostID string, evt models.RuntimeEvent, allowlist []string, canaryPaths []string, now time.Time) []BehavioralAlert {
	return e.ObserveRuntimeWithContext(hostID, evt, allowlist, canaryPaths, now, EvalContext{})
}

func (e *BehavioralEngine) ObserveRuntimeWithContext(hostID string, evt models.RuntimeEvent, allowlist, canaryPaths []string, now time.Time, ctx EvalContext) []BehavioralAlert {
	if e == nil {
		return nil
	}
	ingestNow := resolveIngestNow(now)
	if isExpiredObservation(evt.Timestamp, ingestNow) {
		return e.historicalCanaryAlerts(evt, canaryPaths)
	}
	obsID := e.nextObsID.Add(1)
	h := e.lockHost(hostID, ingestNow)
	pruneRef := h.advanceClock(ingestNow)
	if ctx.HostID == "" {
		ctx.HostID = hostID
	}
	alerts := e.observeRuntimeLocked(h, evt, allowlist, canaryPaths, obsID, ingestNow, pruneRef, ctx)
	delta := h.evictionsDelta
	h.evictionsDelta = 0
	h.mu.Unlock()
	if delta != 0 {
		e.summaryEvictions.Add(delta)
	}
	return alerts
}

// ObserveAuthBurstScoped records an authentication-failure burst scoped to a workspace.
func (e *BehavioralEngine) ObserveAuthBurstScoped(workspaceID, hostID, hostname, srcIP string, failedCount int, now time.Time) []BehavioralAlert {
	if e == nil || hostID == "" || failedCount <= 0 {
		return nil
	}
	ingestNow := resolveIngestNow(now)
	h := e.lockHost(hostID, ingestNow)
	if workspaceID != "" && h.workspaceID != "" && h.workspaceID != workspaceID {
		h.resetLocked(workspaceID)
	} else if workspaceID != "" && h.workspaceID == "" {
		h.workspaceID = workspaceID
	}
	obsID := e.nextObsID.Add(1)
	pruneRef := h.advanceClock(ingestNow)
	base := models.RuntimeEvent{HostID: hostID, Hostname: hostname, Timestamp: ingestNow, Kind: StageAuthBurst}
	stage := stageVisit{stage: StageAuthBurst, ruleID: StageAuthBurst, detail: fmt.Sprintf("src_ip=%s failed=%d", srcIP, failedCount)}
	alert := e.recordStagesLocked(h, []stageVisit{stage}, obsID, ingestNow, pruneRef, base)
	delta := h.evictionsDelta
	h.evictionsDelta = 0
	h.mu.Unlock()
	if delta != 0 {
		e.summaryEvictions.Add(delta)
	}
	if alert != nil {
		return []BehavioralAlert{*alert}
	}
	return nil
}

// ObserveAuthBurst records an authentication-failure burst as a kill-chain stage.
func (e *BehavioralEngine) ObserveAuthBurst(hostID, hostname, srcIP string, failedCount int, now time.Time) []BehavioralAlert {
	return e.ObserveAuthBurstScoped("", hostID, hostname, srcIP, failedCount, now)
}

// ResetHost invalidates behavioral state for a moved or deleted host.
func (e *BehavioralEngine) ResetHost(hostID string) {
	if e == nil || hostID == "" {
		return
	}
	e.mu.Lock()
	if h, ok := e.hosts[hostID]; ok {
		h.evicted.Store(true)
		delete(e.hosts, hostID)
	}
	for k := range e.dedup {
		if _, id, ok := strings.Cut(k, "\x00"); ok && id == hostID {
			delete(e.dedup, k)
		}
	}
	for k := range e.pending {
		if _, id, ok := strings.Cut(k, "\x00"); ok && id == hostID {
			delete(e.pending, k)
		}
	}
	e.mu.Unlock()
}

// ResetWorkspace invalidates behavioral state for all hosts in a deleted workspace.
func (e *BehavioralEngine) ResetWorkspace(workspaceID string) {
	if e == nil || workspaceID == "" {
		return
	}
	e.mu.Lock()
	for id, h := range e.hosts {
		h.mu.Lock()
		match := h.workspaceID == workspaceID
		h.mu.Unlock()
		if match {
			h.evicted.Store(true)
			delete(e.hosts, id)
		}
	}
	for k := range e.dedup {
		if ws, _, ok := strings.Cut(k, "\x00"); ok && ws == workspaceID {
			delete(e.dedup, k)
		}
	}
	for k := range e.pending {
		if ws, _, ok := strings.Cut(k, "\x00"); ok && ws == workspaceID {
			delete(e.pending, k)
		}
	}
	e.mu.Unlock()
}

// HasHost reports whether behavioral state is currently tracked for hostID.
func (e *BehavioralEngine) HasHost(hostID string) bool {
	if e == nil || hostID == "" {
		return false
	}
	e.mu.RLock()
	_, ok := e.hosts[hostID]
	e.mu.RUnlock()
	return ok
}

// SummaryEvictions reports the number of summary sessions evicted at capacity.
func (e *BehavioralEngine) SummaryEvictions() int64 {
	if e == nil {
		return 0
	}
	return e.summaryEvictions.Load()
}

func resolveIngestNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now
}

func isExpiredObservation(ts, ingestNow time.Time) bool {
	return !ts.IsZero() && ts.Before(ingestNow.Add(-killChainWindow))
}

func resolveEventTimestamp(evt models.RuntimeEvent, ingestNow time.Time) time.Time {
	ts := evt.Timestamp
	if ts.IsZero() || ts.After(ingestNow.Add(time.Minute)) {
		return ingestNow
	}
	return ts
}

func (e *BehavioralEngine) historicalCanaryAlerts(evt models.RuntimeEvent, canaryPaths []string) []BehavioralAlert {
	if evt.RuleID == RuleCanaryAccess {
		return nil
	}
	eventTS := evt.Timestamp
	match, matched, ok := EvaluateCanaryAccess(&evt, canaryPaths)
	if !ok {
		return nil
	}
	evt.Timestamp = eventTS
	return []BehavioralAlert{{
		Match: match,
		Event: evt,
		Evidence: map[string]any{
			"canary_path":     matched,
			"file_path":       evt.FilePath,
			"comm":            evt.Comm,
			"exe":             evt.Exe,
			"pid":             evt.PID,
			"uid":             evt.UID,
			"historical":      true,
			"event_timestamp": eventTS.UTC().Format(time.RFC3339Nano),
		},
	}}
}

func (h *hostBehavior) advanceClock(ingestNow time.Time) time.Time {
	if ingestNow.After(h.lastSeen) {
		h.lastSeen = ingestNow
		h.lastSeenUnix.Store(ingestNow.UnixNano())
	}
	pruneRef := ingestNow
	if h.lastPruneRef.After(pruneRef) {
		pruneRef = h.lastPruneRef
	} else {
		h.lastPruneRef = pruneRef
	}
	h.prune(pruneRef)
	return pruneRef
}

func (e *BehavioralEngine) observeRuntimeLocked(h *hostBehavior, evt models.RuntimeEvent, allowlist []string, canaryPaths []string, obsID uint64, ingestNow, pruneRef time.Time, ctx EvalContext) []BehavioralAlert {
	eventTS := resolveEventTimestamp(evt, ingestNow)
	evt.Timestamp = eventTS
	if ctx.Now.IsZero() {
		ctx.Now = ingestNow
	}
	if evt.PID != 0 && !eventTS.Before(pruneRef.Add(-killChainWindow)) {
		h.recordLineage(evt.PID, pidLineageEntry{ppid: evt.PPID, at: eventTS, obsID: obsID})
	}
	summaryInWindow := !eventTS.Before(pruneRef.Add(-summaryWindow))
	unscopedPatterns, scopedPatterns := partitionAllowlist(allowlist)
	m := newAllowlistMatcher(&evt)
	allowlisted := m.matchesPatterns(unscopedPatterns)

	var alerts []BehavioralAlert
	var stages []stageVisit
	suppressed := func(ruleID string) bool {
		return m.matchesPatterns(scopedPatterns[ruleID]) || ctx.exceptionFor(&evt, ruleID) != nil
	}
	addStage := func(stage, ruleID, detail string) {
		for i := range stages {
			if stages[i].stage == stage {
				if stages[i].ruleID == RuleSuspiciousDNS {
					stages[i].ruleID = ruleID
				}
				return
			}
		}
		stages = append(stages, stageVisit{stage: stage, ruleID: ruleID, detail: detail})
	}

	canaryPath := ""
	canaryMatched := false
	if evt.RuleID == RuleCanaryAccess {
		canaryPath = evt.FilePath
		canaryMatched = true
	} else if match, matched, ok := EvaluateCanaryAccess(&evt, canaryPaths); ok {
		canaryPath = matched
		canaryMatched = true
		alerts = append(alerts, BehavioralAlert{
			Match: match,
			Event: evt,
			Evidence: map[string]any{
				"canary_path": matched,
				"file_path":   evt.FilePath,
				"comm":        evt.Comm,
				"exe":         evt.Exe,
				"pid":         evt.PID,
				"uid":         evt.UID,
			},
		})
	}
	if canaryMatched {
		addStage(StageCanaryAccess, RuleCanaryAccess, canaryDetail(canaryPath, evt.FilePath))
	}

	if !allowlisted {
		if probe := reconProbeName(&evt); probe != "" && !suppressed(RuleAgenticReconBurst) {
			probe = strings.Clone(probe)
			h.addEvent(windowEntry{at: eventTS, uid: evt.UID, kind: eventKindRecon, label: probe})
			if summaryInWindow {
				key := behaviorSessionKey{workload: summaryWorkload(&evt), uid: evt.UID}
				sess := h.summaryFor(key, pruneRef)
				updateSummaryLabel(sess.reconLabels, probe, eventTS, pruneRef)
				burstFired := false
				if !pruneRef.Before(sess.suppressBurstReconUntil) && h.reconAlertAllowed(evt.UID, pruneRef) {
					distinct, count := h.reconStats(eventTS, evt.UID)
					if distinct != nil {
						match := ruleCatalog[RuleAgenticReconBurst]
						alerts = append(alerts, BehavioralAlert{
							Match: match,
							Event: syntheticEvent(evt, match, eventTS),
							Evidence: map[string]any{
								"uid":             evt.UID,
								"distinct_probes": distinct,
								"probe_count":     count,
								"window_seconds":  int(reconWindow.Seconds()),
							},
						})
						h.lastReconAlert[evt.UID] = pruneRef
						capAlertTimes(h.lastReconAlert)
						sess.lastSummaryRecon = maxTime(sess.lastSummaryRecon, pruneRef)
						addStage(StageReconBurst, RuleAgenticReconBurst, fmt.Sprintf("uid=%d probes=%d", evt.UID, len(distinct)))
						burstFired = true
					}
				}
				if !burstFired && summaryReconQualifies(sess, evt.UID, pruneRef) && summaryAlertAllowed(sess.lastSummaryRecon, pruneRef) {
					names := sortedLabelNames(sess.reconLabels)
					match := ruleCatalog[RuleAgenticReconBurst]
					alerts = append(alerts, BehavioralAlert{
						Match: match,
						Event: syntheticEvent(evt, match, eventTS),
						Evidence: map[string]any{
							"uid":             evt.UID,
							"distinct_probes": names,
							"probe_count":     len(names),
							"window_seconds":  int(summaryWindow.Seconds()),
							"tracking_mode":   "summary_5m",
							"workload":        key.workload,
						},
					})
					sess.lastSummaryRecon = pruneRef
					sess.suppressBurstReconUntil = pruneRef.Add(reconAlertCooldown)
					addStage(StageReconBurst, RuleAgenticReconBurst, fmt.Sprintf("uid=%d probes=%d", evt.UID, len(names)))
				}
			}
		}

		if tool := exploitToolName(&evt); tool != "" && !suppressed(RuleAgenticExploitLoop) {
			target := boundedIdentityKey(benignLocalScriptTarget(&evt, tool), maxWindowTargetBytes)
			h.addEvent(windowEntry{at: eventTS, uid: evt.UID, kind: eventKindExploit, label: strings.Clone(tool), target: target})
			if summaryInWindow {
				key := behaviorSessionKey{workload: summaryWorkload(&evt), uid: evt.UID}
				sess := h.summaryFor(key, pruneRef)
				updateSummaryLabel(sess.exploitLabels, tool, eventTS, pruneRef)
				sess.exploitTimes = updateExploitTimes(sess.exploitTimes, eventTS, pruneRef)
				recordExploitTarget(sess, target, eventTS, pruneRef)
				burstFired := false
				if !pruneRef.Before(sess.suppressBurstExploitUntil) && h.exploitAlertAllowed(evt.UID, pruneRef) {
					count, tools := h.exploitStats(eventTS, evt.UID)
					if tools != nil {
						match := ruleCatalog[RuleAgenticExploitLoop]
						alerts = append(alerts, BehavioralAlert{
							Match: match,
							Event: syntheticEvent(evt, match, eventTS),
							Evidence: map[string]any{
								"uid":            evt.UID,
								"event_count":    count,
								"tools":          tools,
								"window_seconds": int(exploitWindow.Seconds()),
							},
						})
						h.lastExploit[evt.UID] = pruneRef
						capAlertTimes(h.lastExploit)
						sess.lastSummaryExploit = maxTime(sess.lastSummaryExploit, pruneRef)
						addStage(StageExploitLoop, RuleAgenticExploitLoop, fmt.Sprintf("uid=%d events=%d", evt.UID, count))
						burstFired = true
					}
				}
				if !burstFired && summaryExploitQualifies(sess) && summaryAlertAllowed(sess.lastSummaryExploit, pruneRef) {
					names := sortedLabelNames(sess.exploitLabels)
					match := ruleCatalog[RuleAgenticExploitLoop]
					alerts = append(alerts, BehavioralAlert{
						Match: match,
						Event: syntheticEvent(evt, match, eventTS),
						Evidence: map[string]any{
							"uid":            evt.UID,
							"event_count":    len(sess.exploitTimes),
							"tools":          names,
							"window_seconds": int(summaryWindow.Seconds()),
							"tracking_mode":  "summary_5m",
							"workload":       key.workload,
						},
					})
					sess.lastSummaryExploit = pruneRef
					sess.suppressBurstExploitUntil = pruneRef.Add(exploitAlertCooldown)
					addStage(StageExploitLoop, RuleAgenticExploitLoop, fmt.Sprintf("uid=%d events=%d", evt.UID, len(sess.exploitTimes)))
				}
			}
		}

		// Re-evaluate pre-tagged DNS against the host's current resolver configuration.
		checkDNS := evt.RuleID == RuleSuspiciousDNS && evt.Kind == models.RuntimeKindNetConnect && len(ctx.HostDNSResolvers) > 0
		if !checkDNS && evt.RuleID != "" && evt.RuleID != RuleCanaryAccess && !suppressed(evt.RuleID) {
			if stage, ok := stageForRule(evt.RuleID); ok {
				addStage(stage, evt.RuleID, stageDetail(&evt))
			}
		}
		for _, match := range EvaluateAllMatchesWithContext(&evt, allowlist, ctx) {
			if stage, ok := stageForRule(match.RuleID); ok && stage != StageCanaryAccess {
				addStage(stage, match.RuleID, stageDetail(&evt))
			}
		}
	}

	if alert := e.recordStagesLocked(h, stages, obsID, eventTS, pruneRef, evt); alert != nil {
		alerts = append(alerts, *alert)
	}
	return alerts
}

func truncateUTF8(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func boundedOwnedString(s string, limit int) string {
	if s == "" {
		return ""
	}
	return strings.Clone(truncateUTF8(s, limit))
}

func boundedIdentityKey(s string, limit int) string {
	if s == "" {
		return ""
	}
	if len(s) <= limit {
		return strings.Clone(s)
	}
	sum := sha256.Sum256([]byte(s))
	digest := hex.EncodeToString(sum[:8])
	if limit <= len(digest)+1 {
		return digest[:limit]
	}
	return strings.Clone(truncateUTF8(s, limit-len(digest)-1)) + "#" + digest
}

func summaryWorkload(evt *models.RuntimeEvent) string {
	if evt != nil && hasRealContainerID(evt.ContainerID) {
		return boundedIdentityKey(strings.TrimSpace(evt.ContainerID), maxSummaryWorkloadBytes)
	}
	return "host"
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (h *hostBehavior) summaryFor(key behaviorSessionKey, pruneRef time.Time) *sessionSummary {
	if h.summaries == nil {
		h.summaries = make(map[behaviorSessionKey]*sessionSummary)
	}
	if sess, ok := h.summaries[key]; ok {
		if pruneRef.After(sess.lastSeen) {
			sess.lastSeen = pruneRef
		}
		return sess
	}
	if len(h.summaries) >= maxSummarySessionsPerHost {
		cutoff := pruneRef.Add(-summaryWindow)
		for k, s := range h.summaries {
			if s.lastSeen.Before(cutoff) {
				delete(h.summaries, k)
			}
		}
	}
	if len(h.summaries) >= maxSummarySessionsPerHost {
		var victimKey behaviorSessionKey
		var victim *sessionSummary
		for k, s := range h.summaries {
			if victim == nil || s.lastSeen.Before(victim.lastSeen) ||
				(s.lastSeen.Equal(victim.lastSeen) && (k.workload < victimKey.workload ||
					(k.workload == victimKey.workload && k.uid < victimKey.uid))) {
				victimKey, victim = k, s
			}
		}
		if victim != nil {
			delete(h.summaries, victimKey)
			h.evictionsDelta++
		}
	}
	sess := &sessionSummary{
		lastSeen:       pruneRef,
		reconLabels:    make(map[string]time.Time),
		exploitLabels:  make(map[string]time.Time),
		exploitTargets: make(map[string]time.Time),
	}
	h.summaries[key] = sess
	return sess
}

func updateSummaryLabel(m map[string]time.Time, label string, at, pruneRef time.Time) {
	if m == nil {
		return
	}
	cutoff := pruneRef.Add(-summaryWindow)
	if at.Before(cutoff) {
		return
	}
	for k, ts := range m {
		if ts.Before(cutoff) {
			delete(m, k)
		}
	}
	if existing, ok := m[label]; ok {
		m[label] = maxTime(existing, at)
		return
	}
	if len(m) >= maxSummaryLabelsPerSession {
		var victimKey string
		var victimAt time.Time
		first := true
		for k, ts := range m {
			if first || ts.Before(victimAt) || (ts.Equal(victimAt) && k < victimKey) {
				victimKey, victimAt, first = k, ts, false
			}
		}
		delete(m, victimKey)
	}
	m[label] = at
}

func updateExploitTimes(times []time.Time, eventTS, pruneRef time.Time) []time.Time {
	cutoff := pruneRef.Add(-summaryWindow)
	if eventTS.Before(cutoff) {
		return times
	}
	kept := times[:0]
	for _, ts := range times {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, eventTS)
	sort.Slice(kept, func(i, j int) bool { return kept[i].Before(kept[j]) })
	if len(kept) > summaryExploitCountMin {
		kept = kept[len(kept)-summaryExploitCountMin:]
	}
	out := make([]time.Time, len(kept))
	copy(out, kept)
	return out
}

func recordExploitTarget(sess *sessionSummary, target string, eventTS, pruneRef time.Time) {
	cutoff := pruneRef.Add(-summaryWindow)
	if eventTS.Before(cutoff) {
		return
	}
	target = boundedOwnedString(target, maxWindowTargetBytes)
	if sess.exploitTargets == nil {
		sess.exploitTargets = make(map[string]time.Time)
	}
	for k, ts := range sess.exploitTargets {
		if ts.Before(cutoff) {
			delete(sess.exploitTargets, k)
		}
	}
	if !sess.exploitMixedAt.IsZero() && sess.exploitMixedAt.Before(cutoff) {
		sess.exploitMixedAt = time.Time{}
	}
	if target == "" {
		sess.exploitMixedAt = maxTime(sess.exploitMixedAt, eventTS)
		return
	}
	if existing, ok := sess.exploitTargets[target]; ok {
		sess.exploitTargets[target] = maxTime(existing, eventTS)
		return
	}
	if len(sess.exploitTargets) < maxSummaryTargetsTracked {
		sess.exploitTargets[target] = eventTS
		return
	}
	var victimKey string
	var victimAt time.Time
	first := true
	for k, ts := range sess.exploitTargets {
		if first || ts.Before(victimAt) || (ts.Equal(victimAt) && k < victimKey) {
			victimKey, victimAt, first = k, ts, false
		}
	}
	delete(sess.exploitTargets, victimKey)
	sess.exploitMixedAt = maxTime(sess.exploitMixedAt, victimAt)
	sess.exploitTargets[target] = eventTS
}

func summaryReconQualifies(sess *sessionSummary, uid uint32, pruneRef time.Time) bool {
	cutoff := pruneRef.Add(-summaryWindow)
	distinct := 0
	nonRoutine := 0
	for label, ts := range sess.reconLabels {
		if ts.Before(cutoff) {
			delete(sess.reconLabels, label)
			continue
		}
		distinct++
		if _, ok := routineRootReconProbes[label]; !ok {
			nonRoutine++
		}
	}
	if distinct < summaryReconProbeThreshold {
		return false
	}
	if uid == 0 && nonRoutine < summaryReconRootNonRoutine {
		return false
	}
	return true
}

func summaryExploitQualifies(sess *sessionSummary) bool {
	if len(sess.exploitTimes) < summaryExploitCountMin {
		return false
	}
	if len(sess.exploitLabels) < summaryExploitDistinctMin {
		return false
	}
	return !(sess.exploitMixedAt.IsZero() && len(sess.exploitTargets) == 1)
}

func summaryAlertAllowed(last, pruneRef time.Time) bool {
	return last.IsZero() || pruneRef.Sub(last) >= summaryAlertCooldown
}

func sortedLabelNames(m map[string]time.Time) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (e *BehavioralEngine) lockHost(id string, ingestNow time.Time) *hostBehavior {
	for {
		e.mu.RLock()
		h := e.hosts[id]
		sweep := e.lastSweep.IsZero() || ingestNow.Sub(e.lastSweep) >= time.Second
		e.mu.RUnlock()
		if h == nil || sweep {
			e.mu.Lock()
			if e.hosts == nil {
				e.hosts = make(map[string]*hostBehavior)
			}
			h = e.host(id, ingestNow)
			e.pruneHostsLocked(ingestNow, id)
			e.mu.Unlock()
		}
		h.mu.Lock()
		if h.evicted.Load() {
			h.mu.Unlock()
			continue
		}
		if ingestNow.After(h.lastSeen) {
			h.lastSeen = ingestNow
			h.lastSeenUnix.Store(ingestNow.UnixNano())
		}
		return h
	}
}

func (e *BehavioralEngine) host(hostID string, ts time.Time) *hostBehavior {
	h := e.hosts[hostID]
	if h == nil {
		h = newHostBehavior("")
		h.lastSeenUnix.Store(ts.UnixNano())
		e.hosts[hostID] = h
	}
	return h
}

func newHostBehavior(workspaceID string) *hostBehavior {
	return &hostBehavior{
		workspaceID:    workspaceID,
		stages:         make(map[string]stageVisit),
		lastReconAlert: make(map[uint32]time.Time),
		lastExploit:    make(map[uint32]time.Time),
		summaries:      make(map[behaviorSessionKey]*sessionSummary),
	}
}

func (h *hostBehavior) resetLocked(workspaceID string) {
	h.workspaceID = workspaceID
	h.head = 0
	h.count = 0
	h.events = nil
	h.stages = make(map[string]stageVisit)
	h.lineage = nil
	h.lastReconAlert = make(map[uint32]time.Time)
	h.lastExploit = make(map[uint32]time.Time)
	h.lastChainAlert = time.Time{}
	h.lastPruneRef = time.Time{}
	h.summaries = make(map[behaviorSessionKey]*sessionSummary)
	h.evictionsDelta = 0
}

func (h *hostBehavior) recordLineage(pid uint32, entry pidLineageEntry) {
	if h.lineage == nil {
		h.lineage = make(map[uint32]pidLineageEntry)
	}
	if old, ok := h.lineage[pid]; ok && (old.at.After(entry.at) || (old.at.Equal(entry.at) && old.obsID >= entry.obsID)) {
		return
	}
	h.lineage[pid] = entry
	if len(h.lineage) > maxLineageEntries {
		oldest := pid
		for candidate, item := range h.lineage {
			current := h.lineage[oldest]
			if item.at.Before(current.at) || (item.at.Equal(current.at) && item.obsID < current.obsID) {
				oldest = candidate
			}
		}
		delete(h.lineage, oldest)
	}
}

func pidAncestry(c stageContributor, lineage map[uint32]pidLineageEntry) ([9]uint32, int) {
	var chain [9]uint32
	n := 0
	pid := c.pid
	for pid > 2 && n < len(chain) && !slices.Contains(chain[:n], pid) {
		chain[n] = pid
		n++
		if n == 1 && c.ppid != 0 {
			pid = c.ppid
		} else {
			pid = lineage[pid].ppid
		}
	}
	return chain, n
}

func workloadLink(a, b stageContributor, lineage map[uint32]pidLineageEntry) string {
	if a.pid != 0 && b.pid != 0 {
		if a.pid == b.pid {
			return "same_pid"
		}
		if a.pid == b.ppid || b.pid == a.ppid {
			return "parent_child"
		}
		left, n := pidAncestry(a, lineage)
		right, m := pidAncestry(b, lineage)
		for _, pid := range left[:n] {
			if slices.Contains(right[:m], pid) {
				return "shared_ancestor"
			}
		}
	}
	aInContainer := hasRealContainerID(a.containerID)
	bInContainer := hasRealContainerID(b.containerID)
	if aInContainer || bInContainer {
		if aInContainer && bInContainer && a.containerID == b.containerID {
			return "same_container"
		}
		return ""
	}
	if a.cgroupUnit != "" && b.cgroupUnit != "" {
		if a.cgroupUnit == b.cgroupUnit {
			return "same_cgroup_unit"
		}
		return ""
	}
	if a.uid != 0 && a.uid == b.uid {
		return "same_uid"
	}
	if a.pid != 0 && b.pid != 0 && a.uid == 0 && b.uid == 0 &&
		a.cgroupUnit == "" && b.cgroupUnit == "" &&
		a.ruleID != RuleSuspiciousDNS && b.ruleID != RuleSuspiciousDNS {
		return "same_root_context"
	}
	return ""
}

func contributorsLinked(stageA string, a stageContributor, stageB string, b stageContributor, lineage map[uint32]pidLineageEntry) (bool, string) {
	if a.obsID == 0 || b.obsID == 0 || a.obsID == b.obsID {
		return false, ""
	}
	if stageA == StageAuthBurst || stageB == StageAuthBurst {
		if stageA == stageB {
			return false, ""
		}
		return true, "escalation_bridge:auth_burst"
	}
	basis := workloadLink(a, b, lineage)
	if stageA == StagePrivEsc || stageB == StagePrivEsc {
		if (a.uid != b.uid && (a.uid == 0 || b.uid == 0)) || basis != "" {
			return true, "escalation_bridge:priv_esc"
		}
	}
	aInContainer := hasRealContainerID(a.containerID)
	bInContainer := hasRealContainerID(b.containerID)
	bothContainers := aInContainer && bInContainer
	if stageA == StageContainerEscape || stageB == StageContainerEscape {
		if aInContainer != bInContainer || basis != "" {
			return true, "escalation_bridge:container_escape"
		}
	}
	if basis != "" {
		return true, basis
	}
	if bothContainers || (a.cgroupUnit != "" && b.cgroupUnit != "") {
		return false, ""
	}
	missingA := a.pid == 0 && a.cgroupUnit == ""
	missingB := b.pid == 0 && b.cgroupUnit == ""
	if !missingA && !missingB {
		return false, ""
	}
	if (stageA == StageOutboundC2 && a.ruleID == RuleSuspiciousDNS && !missingB) ||
		(stageB == StageOutboundC2 && b.ruleID == RuleSuspiciousDNS && !missingA) {
		return false, ""
	}
	return true, "host_window_fallback"
}

type chainComponent struct {
	stages        map[string]stageContributor
	bases         map[string]struct{}
	alreadyLinked bool
}

func (h *hostBehavior) linkedComponent(obsID uint64) chainComponent {
	type node struct {
		stage       string
		contributor *stageContributor
	}
	nodes := make([]node, 0, len(h.stages))
	queue := make([]int, 0, len(h.stages))
	for stage, visit := range h.stages {
		for i := range visit.contributors {
			c := &visit.contributors[i]
			if c.obsID == obsID {
				queue = append(queue, len(nodes))
			}
			nodes = append(nodes, node{stage, c})
		}
	}
	seen := make([]bool, len(nodes))
	for _, i := range queue {
		seen[i] = true
	}
	component := chainComponent{stages: make(map[string]stageContributor), bases: make(map[string]struct{})}
	priorStages := make(map[string]bool)
	for head := 0; head < len(queue); head++ {
		a := nodes[queue[head]]
		c := a.contributor
		if c.obsID != obsID {
			priorStages[a.stage] = true
		}
		if prev, ok := component.stages[a.stage]; !ok || c.at.After(prev.at) || (c.at.Equal(prev.at) && c.obsID > prev.obsID) {
			component.stages[a.stage] = *c
		}
		for j, b := range nodes {
			linked, basis := contributorsLinked(a.stage, *c, b.stage, *b.contributor, h.lineage)
			if !linked {
				continue
			}
			component.bases[basis] = struct{}{}
			if c.obsID != obsID && b.contributor.obsID != obsID && a.stage != b.stage {
				component.alreadyLinked = true
			}
			if !seen[j] {
				seen[j] = true
				queue = append(queue, j)
			}
		}
	}
	component.alreadyLinked = component.alreadyLinked && len(priorStages) == len(component.stages)
	return component
}

func (e *BehavioralEngine) recordStagesLocked(h *hostBehavior, stages []stageVisit, obsID uint64, eventTS, pruneRef time.Time, base models.RuntimeEvent) *BehavioralAlert {
	if len(stages) == 0 || eventTS.Before(pruneRef.Add(-killChainWindow)) {
		return nil
	}
	c := stageContributor{obsID: obsID, at: eventTS, pid: base.PID, ppid: base.PPID, uid: base.UID,
		cgroupUnit: boundedIdentityKey(base.CgroupUnit, maxSyntheticShortBytes)}
	// An oversized container label is not a reliable container identity.
	if len(base.ContainerID) <= maxSyntheticShortBytes {
		c.containerID = strings.Clone(base.ContainerID)
	}
	for _, s := range stages {
		c.ruleID = s.ruleID
		c.detail = boundedOwnedString(s.detail, maxStageDetailBytes)
		h.mergeStageContributors(s.stage, []stageContributor{c})
	}
	if len(h.stages) < 2 {
		return nil
	}
	component := h.linkedComponent(obsID)
	// A link always spans two distinct observations.
	if len(component.stages) < 2 || len(component.bases) == 0 {
		return nil
	}
	if component.alreadyLinked && !h.lastChainAlert.IsZero() && pruneRef.Sub(h.lastChainAlert) < killChainWindow {
		return nil
	}
	match := ruleCatalog[RuleAgenticAttackChain]
	h.lastChainAlert = pruneRef
	return &BehavioralAlert{Match: match, Event: syntheticEvent(base, match, eventTS), Evidence: chainEvidence(component)}
}

// pruneHostsLocked drops idle hosts and enforces the tracked-host cap without locking per-host mutexes under e.mu.
func (e *BehavioralEngine) pruneHostsLocked(ref time.Time, keepID string) {
	e.sweepScopedLocked(ref)
	if e.lastSweep.IsZero() || (!ref.Before(e.lastSweep) && ref.Sub(e.lastSweep) >= time.Second) {
		cutoff := ref.Add(-killChainWindow)
		for id, h := range e.hosts {
			if id != keepID && h.lastSeenUnix.Load() < cutoff.UnixNano() {
				h.evicted.Store(true)
				delete(e.hosts, id)
			}
		}
		if ref.After(e.lastSweep) {
			e.lastSweep = ref
		}
	}
	for len(e.hosts) > maxTrackedHosts {
		var oldestID string
		var oldest int64
		var victim *hostBehavior
		for id, h := range e.hosts {
			if id == keepID {
				continue
			}
			if seen := h.lastSeenUnix.Load(); victim == nil || seen < oldest {
				oldestID, oldest, victim = id, seen, h
			}
		}
		if victim == nil {
			break
		}
		victim.evicted.Store(true)
		delete(e.hosts, oldestID)
	}
}

func (h *hostBehavior) addEvent(entry windowEntry) {
	entry.target = boundedOwnedString(entry.target, maxWindowTargetBytes)
	if h.count == len(h.events) && h.count < maxEventsPerHost {
		grown := make([]windowEntry, min(maxEventsPerHost, max(4, 2*h.count)))
		n := copy(grown, h.events[h.head:])
		copy(grown[n:], h.events[:h.head])
		h.head = 0
		h.events = grown
	}
	h.events[(h.head+h.count)%len(h.events)] = entry
	if h.count == maxEventsPerHost {
		h.head = (h.head + 1) % len(h.events)
	} else {
		h.count++
	}
}

func (h *hostBehavior) prune(ref time.Time) {
	cutoff := ref.Add(-killChainWindow)
	for pid, entry := range h.lineage {
		if entry.at.Before(cutoff) {
			delete(h.lineage, pid)
		}
	}
	for h.count > 0 && h.events[h.head].at.Before(cutoff) {
		h.events[h.head] = windowEntry{}
		h.head = (h.head + 1) % len(h.events)
		h.count--
	}
	for stage, visit := range h.stages {
		visit.contributors = slices.DeleteFunc(visit.contributors, func(c stageContributor) bool {
			return c.at.Before(cutoff)
		})
		if len(visit.contributors) == 0 {
			delete(h.stages, stage)
			continue
		}
		h.stages[stage] = visit
	}
	for uid, at := range h.lastReconAlert {
		if at.Before(cutoff) {
			delete(h.lastReconAlert, uid)
		}
	}
	for uid, at := range h.lastExploit {
		if at.Before(cutoff) {
			delete(h.lastExploit, uid)
		}
	}
	summaryCutoff := ref.Add(-summaryWindow)
	for key, sess := range h.summaries {
		if sess.lastSeen.Before(summaryCutoff) {
			delete(h.summaries, key)
			continue
		}
		for label, ts := range sess.reconLabels {
			if ts.Before(summaryCutoff) {
				delete(sess.reconLabels, label)
			}
		}
		for label, ts := range sess.exploitLabels {
			if ts.Before(summaryCutoff) {
				delete(sess.exploitLabels, label)
			}
		}
		for target, ts := range sess.exploitTargets {
			if ts.Before(summaryCutoff) {
				delete(sess.exploitTargets, target)
			}
		}
		if len(sess.exploitTimes) > 0 {
			keptTimes := sess.exploitTimes[:0]
			for _, ts := range sess.exploitTimes {
				if !ts.Before(summaryCutoff) {
					keptTimes = append(keptTimes, ts)
				}
			}
			sess.exploitTimes = keptTimes
		}
		if !sess.exploitMixedAt.IsZero() && sess.exploitMixedAt.Before(summaryCutoff) {
			sess.exploitMixedAt = time.Time{}
		}
	}
}

// capAlertTimes evicts the oldest entries so an alert map stays memory-bounded.
func capAlertTimes(m map[uint32]time.Time) {
	if len(m) <= maxEventsPerHost {
		return
	}
	type uidTime struct {
		uid uint32
		at  time.Time
	}
	entries := make([]uidTime, 0, len(m))
	for uid, at := range m {
		entries = append(entries, uidTime{uid: uid, at: at})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].at.Before(entries[j].at) })
	for _, e := range entries[:len(entries)-maxEventsPerHost] {
		delete(m, e.uid)
	}
}

func boundStageVisit(visit stageVisit) stageVisit {
	if len(visit.contributors) > maxStageContributors {
		sort.Slice(visit.contributors, func(i, j int) bool {
			if visit.contributors[i].at.Equal(visit.contributors[j].at) {
				return visit.contributors[i].obsID < visit.contributors[j].obsID
			}
			return visit.contributors[i].at.Before(visit.contributors[j].at)
		})
		trimmed := make([]stageContributor, maxStageContributors)
		copy(trimmed, visit.contributors[len(visit.contributors)-maxStageContributors:])
		visit.contributors = trimmed
	}
	if len(visit.contributors) > 0 {
		latest := visit.contributors[0]
		for _, c := range visit.contributors[1:] {
			if c.at.After(latest.at) || (c.at.Equal(latest.at) && c.obsID > latest.obsID) {
				latest = c
			}
		}
		visit.at, visit.detail, visit.ruleID = latest.at, latest.detail, latest.ruleID
	}
	return visit
}

func (h *hostBehavior) mergeStageContributors(stage string, contributors []stageContributor) {
	if h.stages == nil {
		h.stages = make(map[string]stageVisit)
	}
	visit, ok := h.stages[stage]
	if !ok {
		visit = stageVisit{stage: stage}
	}
	for _, incoming := range contributors {
		found := false
		for i := range visit.contributors {
			if visit.contributors[i].obsID == incoming.obsID {
				visit.contributors[i].at = maxTime(visit.contributors[i].at, incoming.at)
				found = true
				break
			}
		}
		if !found {
			visit.contributors = append(visit.contributors, incoming)
		}
	}
	visit = boundStageVisit(visit)
	h.stages[stage] = visit
}

func (h *hostBehavior) reconStats(anchor time.Time, uid uint32) ([]string, int) {
	start := anchor.Add(-reconWindow)
	distinct := make(map[string]struct{})
	count := 0
	for i := 0; i < h.count; i++ {
		e := h.events[(h.head+i)%len(h.events)]
		if e.kind != eventKindRecon || e.uid != uid {
			continue
		}
		if e.at.Before(start) || e.at.After(anchor) {
			continue
		}
		count++
		distinct[e.label] = struct{}{}
	}
	if len(distinct) < reconProbeThreshold {
		return nil, count
	}
	if uid == 0 {
		nonRoutine := 0
		for name := range distinct {
			if _, ok := routineRootReconProbes[name]; !ok {
				nonRoutine++
			}
		}
		if nonRoutine < 2 {
			return nil, count
		}
	}
	names := make([]string, 0, len(distinct))
	for name := range distinct {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, count
}

func (h *hostBehavior) exploitStats(anchor time.Time, uid uint32) (int, []string) {
	start := anchor.Add(-exploitWindow)
	tools := make(map[string]struct{})
	count := 0
	uniformTarget := ""
	mixedTarget := false
	for i := 0; i < h.count; i++ {
		e := h.events[(h.head+i)%len(h.events)]
		if e.kind != eventKindExploit || e.uid != uid {
			continue
		}
		if e.at.Before(start) || e.at.After(anchor) {
			continue
		}
		count++
		tools[e.label] = struct{}{}
		if e.target == "" {
			mixedTarget = true
			continue
		}
		if uniformTarget == "" {
			uniformTarget = e.target
		} else if uniformTarget != e.target {
			mixedTarget = true
		}
	}
	if count < exploitEventThreshold {
		return count, nil
	}
	if !mixedTarget && uniformTarget != "" {
		return count, nil
	}
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	return count, names
}

func (h *hostBehavior) reconAlertAllowed(uid uint32, ts time.Time) bool {
	last, ok := h.lastReconAlert[uid]
	return !ok || ts.Sub(last) >= reconAlertCooldown
}

func (h *hostBehavior) exploitAlertAllowed(uid uint32, ts time.Time) bool {
	last, ok := h.lastExploit[uid]
	return !ok || ts.Sub(last) >= exploitAlertCooldown
}

// SanitizeRuntimeEventID strips control characters and bounds an event ID to 128 UTF-8 bytes.
func SanitizeRuntimeEventID(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxRuntimeEventIDBytes))
	for _, r := range raw {
		if unicode.IsControl(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxRuntimeEventIDBytes {
			break
		}
		b.WriteRune(r)
	}
	if b.Cap() > b.Len() {
		return strings.Clone(b.String())
	}
	return b.String()
}

func scopedHostKey(workspaceID, hostID string) string {
	return workspaceID + "\x00" + hostID
}

// BehavioralBatchTx stages behavioral mutations until log append commits them.
type BehavioralBatchTx struct {
	engine      *BehavioralEngine
	workspaceID string
	hostID      string
	scopeKey    string
	ingestNow   time.Time
	draft       *hostBehavior
	baseObsID   uint64
	batchSeen   map[string]struct{}
	seenObsIDs  map[string]struct{}
	committed   bool
	rolledBack  bool
}

// BeginRuntimeBatch starts a staged behavioral transaction for one workspace host.
func (e *BehavioralEngine) BeginRuntimeBatch(workspaceID, hostID string, ingestNow time.Time) *BehavioralBatchTx {
	if ingestNow.IsZero() {
		ingestNow = time.Now().UTC()
	}
	return &BehavioralBatchTx{
		engine:      e,
		workspaceID: workspaceID,
		hostID:      hostID,
		scopeKey:    scopedHostKey(workspaceID, hostID),
		ingestNow:   ingestNow,
		batchSeen:   make(map[string]struct{}),
		seenObsIDs:  make(map[string]struct{}),
	}
}

func (tx *BehavioralBatchTx) referenceNow() time.Time {
	if tx == nil || tx.ingestNow.IsZero() {
		return time.Now().UTC()
	}
	return tx.ingestNow
}

// IsCommittedDuplicate reports whether eventID was committed or already seen in this batch.
func (tx *BehavioralBatchTx) IsCommittedDuplicate(eventID string) bool {
	if tx == nil || eventID == "" {
		return false
	}
	eventID = SanitizeRuntimeEventID(eventID)
	if eventID == "" {
		return false
	}
	if _, ok := tx.batchSeen[eventID]; ok {
		return true
	}
	if tx.engine == nil {
		return false
	}
	now := tx.referenceNow()
	tx.engine.mu.Lock()
	defer tx.engine.mu.Unlock()
	return tx.engine.dedupHasLocked(tx.scopeKey, eventID, now)
}

// MarkBatchSeen records eventID within this batch transaction.
func (tx *BehavioralBatchTx) MarkBatchSeen(eventID string) {
	if tx == nil || eventID == "" {
		return
	}
	eventID = SanitizeRuntimeEventID(eventID)
	if eventID == "" {
		return
	}
	if tx.batchSeen == nil {
		tx.batchSeen = make(map[string]struct{})
	}
	tx.batchSeen[eventID] = struct{}{}
}

// GetPendingFindings returns scrubbed findings awaiting durable persistence for eventID.
func (tx *BehavioralBatchTx) GetPendingFindings(eventID string) (PendingRuntimeFindings, bool) {
	if tx == nil || tx.engine == nil || eventID == "" {
		return PendingRuntimeFindings{}, false
	}
	eventID = SanitizeRuntimeEventID(eventID)
	if eventID == "" {
		return PendingRuntimeFindings{}, false
	}
	now := tx.referenceNow()
	tx.engine.mu.Lock()
	defer tx.engine.mu.Unlock()
	tx.engine.sweepScopedLocked(now)
	ph := tx.engine.pending[tx.scopeKey]
	if ph == nil {
		return PendingRuntimeFindings{}, false
	}
	pending, ok := ph.entries[eventID]
	if !ok {
		return PendingRuntimeFindings{}, false
	}
	if pending.StoredAt.Before(now.Add(-dedupTTL)) {
		delete(ph.entries, eventID)
		ph.totalFindings -= len(pending.Findings)
		if ph.totalFindings < 0 {
			ph.totalFindings = 0
		}
		if len(ph.entries) == 0 {
			delete(tx.engine.pending, tx.scopeKey)
		}
		return PendingRuntimeFindings{}, false
	}
	ph.lastTouch = maxTime(ph.lastTouch, now)
	return PendingRuntimeFindings{StoredAt: pending.StoredAt, Findings: cloneFindings(pending.Findings)}, true
}

// ObserveRuntime evaluates an event against the staged draft without mutating live state.
func (tx *BehavioralBatchTx) ObserveRuntime(evt models.RuntimeEvent, allowlist, canaryPaths []string, ingestNow time.Time) []BehavioralAlert {
	return tx.ObserveRuntimeWithContext(evt, allowlist, canaryPaths, ingestNow, EvalContext{})
}

func (tx *BehavioralBatchTx) ObserveRuntimeWithContext(evt models.RuntimeEvent, allowlist, canaryPaths []string, ingestNow time.Time, ctx EvalContext) []BehavioralAlert {
	if tx == nil || tx.engine == nil || tx.rolledBack {
		return nil
	}
	ingest := ingestNow
	if ingest.IsZero() {
		ingest = tx.referenceNow()
	}
	ingest = resolveIngestNow(ingest)
	if isExpiredObservation(evt.Timestamp, ingest) {
		return tx.engine.historicalCanaryAlerts(evt, canaryPaths)
	}
	if evt.ID != "" {
		id := SanitizeRuntimeEventID(evt.ID)
		if id != "" {
			if _, seen := tx.seenObsIDs[id]; seen {
				return nil
			}
			now := tx.referenceNow()
			tx.engine.mu.Lock()
			dup := tx.engine.dedupHasLocked(tx.scopeKey, id, now)
			tx.engine.mu.Unlock()
			if dup {
				return nil
			}
			if tx.seenObsIDs == nil {
				tx.seenObsIDs = make(map[string]struct{})
			}
			tx.seenObsIDs[id] = struct{}{}
		}
	}
	tx.ensureDraft()
	obsID := tx.engine.nextObsID.Add(1)
	pruneRef := tx.draft.advanceClock(ingest)
	if ctx.HostID == "" {
		ctx.HostID = tx.hostID
	}
	return tx.engine.observeRuntimeLocked(tx.draft, evt, allowlist, canaryPaths, obsID, ingest, pruneRef, ctx)
}

func (tx *BehavioralBatchTx) ensureDraft() {
	if tx.draft != nil {
		return
	}
	e := tx.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	tx.baseObsID = e.nextObsID.Load()
	var src *hostBehavior
	if e.hosts != nil {
		src = e.hosts[tx.hostID]
	}
	if src != nil {
		src.mu.Lock()
		tx.draft = cloneHostForBatch(src, tx.workspaceID, tx.ingestNow)
		src.mu.Unlock()
		return
	}
	tx.draft = cloneHostForBatch(nil, tx.workspaceID, tx.ingestNow)
}

func cloneHostForBatch(src *hostBehavior, workspaceID string, ingestNow time.Time) *hostBehavior {
	if src != nil && src.workspaceID != "" && src.workspaceID != workspaceID {
		d := newHostBehavior(workspaceID)
		d.lastSeen = ingestNow
		d.lastSeenUnix.Store(ingestNow.UnixNano())
		return d
	}
	ws := workspaceID
	if src != nil && src.workspaceID != "" {
		if ws == "" {
			ws = src.workspaceID
		}
	}
	d := newHostBehavior(ws)
	d.lastSeen = ingestNow
	if src != nil {
		d.lastSeen = maxTime(src.lastSeen, ingestNow)
		d.lastPruneRef = src.lastPruneRef
		d.lastChainAlert = src.lastChainAlert
		d.lineage = maps.Clone(src.lineage)
		d.events = make([]windowEntry, 0, src.count)
		for i := 0; i < src.count; i++ {
			d.events = append(d.events, src.events[(src.head+i)%len(src.events)])
		}
		d.count = len(d.events)
		for stage, visit := range src.stages {
			cloned := visit
			cloned.contributors = append([]stageContributor(nil), visit.contributors...)
			d.stages[stage] = cloned
		}
		for uid, at := range src.lastReconAlert {
			d.lastReconAlert[uid] = at
		}
		for uid, at := range src.lastExploit {
			d.lastExploit[uid] = at
		}
		for key, sess := range src.summaries {
			d.summaries[key] = cloneSessionSummary(sess)
		}
	}
	if !d.lastSeen.IsZero() {
		d.lastSeenUnix.Store(d.lastSeen.UnixNano())
	}
	return d
}

func cloneSessionSummary(src *sessionSummary) *sessionSummary {
	if src == nil {
		return nil
	}
	dst := &sessionSummary{
		lastSeen:                  src.lastSeen,
		reconLabels:               make(map[string]time.Time, len(src.reconLabels)),
		exploitLabels:             make(map[string]time.Time, len(src.exploitLabels)),
		exploitTimes:              append([]time.Time(nil), src.exploitTimes...),
		exploitTargets:            make(map[string]time.Time, len(src.exploitTargets)),
		exploitMixedAt:            src.exploitMixedAt,
		lastSummaryRecon:          src.lastSummaryRecon,
		lastSummaryExploit:        src.lastSummaryExploit,
		suppressBurstReconUntil:   src.suppressBurstReconUntil,
		suppressBurstExploitUntil: src.suppressBurstExploitUntil,
	}
	for k, v := range src.reconLabels {
		dst.reconLabels[k] = v
	}
	for k, v := range src.exploitLabels {
		dst.exploitLabels[k] = v
	}
	for k, v := range src.exploitTargets {
		dst.exploitTargets[k] = v
	}
	return dst
}

// CommitAfterLogAppend publishes the staged draft and commits pending/dedup state.
func (tx *BehavioralBatchTx) CommitAfterLogAppend(freshPending map[string][]models.Finding) {
	if tx == nil || tx.engine == nil || tx.rolledBack || tx.committed {
		return
	}
	e := tx.engine
	now := tx.referenceNow()
	e.mu.Lock()
	e.sweepScopedLocked(now)
	if tx.draft != nil {
		draft := tx.draft
		if live := e.hosts[tx.hostID]; live != nil && live != draft {
			live.mu.Lock()
			if live.workspaceID == "" || live.workspaceID == tx.workspaceID {
				for pid, entry := range live.lineage {
					if entry.obsID > tx.baseObsID {
						draft.recordLineage(pid, entry)
					}
				}
				if auth, ok := live.stages[StageAuthBurst]; ok {
					newer := make([]stageContributor, 0, len(auth.contributors))
					for _, c := range auth.contributors {
						if c.obsID > tx.baseObsID {
							newer = append(newer, c)
						}
					}
					if len(newer) > 0 {
						draft.mergeStageContributors(StageAuthBurst, newer)
					}
				}
				draft.lastChainAlert = maxTime(draft.lastChainAlert, live.lastChainAlert)
				draft.lastPruneRef = maxTime(draft.lastPruneRef, live.lastPruneRef)
				draft.lastSeen = maxTime(draft.lastSeen, live.lastSeen)
				for uid, at := range live.lastReconAlert {
					draft.lastReconAlert[uid] = maxTime(draft.lastReconAlert[uid], at)
				}
				for uid, at := range live.lastExploit {
					draft.lastExploit[uid] = maxTime(draft.lastExploit[uid], at)
				}
				if !draft.lastSeen.IsZero() {
					draft.lastSeenUnix.Store(draft.lastSeen.UnixNano())
				} else if liveSeen := live.lastSeenUnix.Load(); liveSeen > 0 {
					draft.lastSeenUnix.Store(liveSeen)
				}
			}
			live.evicted.Store(true)
			live.mu.Unlock()
		}
		if tx.workspaceID != "" && draft.workspaceID == "" {
			draft.workspaceID = tx.workspaceID
		}
		draft.prune(draft.lastPruneRef)
		if e.hosts == nil {
			e.hosts = make(map[string]*hostBehavior)
		}
		e.hosts[tx.hostID] = draft
		if draft.evictionsDelta != 0 {
			e.summaryEvictions.Add(draft.evictionsDelta)
			draft.evictionsDelta = 0
		}
		e.pruneHostsLocked(now, tx.hostID)
	}
	rawIDs := make([]string, 0, len(freshPending))
	for rawID := range freshPending {
		rawIDs = append(rawIDs, rawID)
	}
	sort.Strings(rawIDs)
	for _, rawID := range rawIDs {
		findings := freshPending[rawID]
		id := SanitizeRuntimeEventID(rawID)
		if id == "" {
			continue
		}
		if len(findings) > 0 {
			e.storePendingLocked(tx.scopeKey, id, cloneFindings(findings), now)
		} else {
			e.addDedupLocked(tx.scopeKey, id, now)
		}
	}
	e.mu.Unlock()
	tx.committed = true
}

// CommitFindingsPersisted moves persisted event IDs from pending into committed dedup.
func (tx *BehavioralBatchTx) CommitFindingsPersisted(eventIDs []string) {
	if tx == nil || tx.engine == nil || tx.rolledBack || len(eventIDs) == 0 {
		return
	}
	e := tx.engine
	now := tx.referenceNow()
	e.mu.Lock()
	e.sweepScopedLocked(now)
	for _, rawID := range eventIDs {
		id := SanitizeRuntimeEventID(rawID)
		if id == "" {
			continue
		}
		if ph := e.pending[tx.scopeKey]; ph != nil {
			if pending, ok := ph.entries[id]; ok {
				delete(ph.entries, id)
				ph.totalFindings -= len(pending.Findings)
				if ph.totalFindings < 0 {
					ph.totalFindings = 0
				}
				ph.lastTouch = maxTime(ph.lastTouch, now)
			}
		}
		e.addDedupLocked(tx.scopeKey, id, now)
	}
	e.mu.Unlock()
}

// Rollback discards the staged draft without mutating engine state.
func (tx *BehavioralBatchTx) Rollback() {
	if tx == nil || tx.committed {
		return
	}
	tx.draft = nil
	tx.batchSeen = nil
	tx.seenObsIDs = nil
	tx.rolledBack = true
}

func scopedSweepDue(last, now time.Time) bool {
	if last.IsZero() {
		return true
	}
	return !now.Before(last) && now.Sub(last) >= time.Second
}

func (e *BehavioralEngine) sweepScopedLocked(now time.Time) {
	e.sweepDedupLocked(now)
	e.sweepPendingLocked(now)
}

func (e *BehavioralEngine) sweepDedupLocked(now time.Time) {
	if !scopedSweepDue(e.lastDedupSweep, now) {
		return
	}
	cutoff := now.Add(-dedupTTL)
	for key, dh := range e.dedup {
		if dh == nil {
			delete(e.dedup, key)
			continue
		}
		dh.pruneExpiredLocked(cutoff)
		if len(dh.entries) == 0 {
			delete(e.dedup, key)
		}
	}
	e.lastDedupSweep = maxTime(e.lastDedupSweep, now)
}

func (e *BehavioralEngine) sweepPendingLocked(now time.Time) {
	if !scopedSweepDue(e.lastPendingSweep, now) {
		return
	}
	cutoff := now.Add(-dedupTTL)
	for key, ph := range e.pending {
		if ph == nil {
			delete(e.pending, key)
			continue
		}
		ph.pruneExpired(cutoff)
		if len(ph.entries) == 0 {
			delete(e.pending, key)
		}
	}
	e.lastPendingSweep = maxTime(e.lastPendingSweep, now)
}

func (dh *scopedDedupHost) pruneExpiredLocked(cutoff time.Time) {
	for dh.head < len(dh.order) {
		entry := dh.order[dh.head]
		at, ok := dh.entries[entry.id]
		if !ok || !at.Equal(entry.at) {
			dh.head++
			continue
		}
		if !at.Before(cutoff) {
			break
		}
		delete(dh.entries, entry.id)
		dh.head++
	}
	dh.compactOrderMaybe()
}

func (dh *scopedDedupHost) evictOldestLocked() bool {
	for dh.head < len(dh.order) {
		entry := dh.order[dh.head]
		dh.head++
		at, ok := dh.entries[entry.id]
		if !ok || !at.Equal(entry.at) {
			continue
		}
		delete(dh.entries, entry.id)
		return true
	}
	return false
}

func (dh *scopedDedupHost) compactOrderMaybe() {
	if len(dh.order) < 2*maxDedupIDsPerHost && dh.head <= 1024 {
		return
	}
	if len(dh.order) < 2*maxDedupIDsPerHost && dh.head*2 < len(dh.order) {
		return
	}
	kept := make([]dedupOrderEntry, 0, len(dh.entries))
	for i := dh.head; i < len(dh.order); i++ {
		entry := dh.order[i]
		if at, ok := dh.entries[entry.id]; ok && at.Equal(entry.at) {
			kept = append(kept, entry)
		}
	}
	dh.order = kept
	dh.head = 0
}

func (e *BehavioralEngine) dedupHasLocked(scopeKey, eventID string, now time.Time) bool {
	e.sweepScopedLocked(now)
	if e.dedup == nil {
		return false
	}
	dh := e.dedup[scopeKey]
	if dh == nil {
		return false
	}
	at, ok := dh.entries[eventID]
	if !ok {
		return false
	}
	if at.Before(now.Add(-dedupTTL)) {
		delete(dh.entries, eventID)
		if len(dh.entries) == 0 {
			delete(e.dedup, scopeKey)
		}
		return false
	}
	dh.lastTouch = maxTime(dh.lastTouch, now)
	return true
}

func (e *BehavioralEngine) addDedupLocked(scopeKey, eventID string, now time.Time) {
	if eventID == "" {
		return
	}
	e.sweepScopedLocked(now)
	if e.dedup == nil {
		e.dedup = make(map[string]*scopedDedupHost)
	}
	dh := e.dedup[scopeKey]
	if dh == nil {
		if len(e.dedup) >= maxScopedDedupHosts {
			e.evictOldestDedupScopeLocked()
		}
		dh = &scopedDedupHost{entries: make(map[string]time.Time)}
		e.dedup[scopeKey] = dh
	}
	dh.lastTouch = maxTime(dh.lastTouch, now)
	cutoff := now.Add(-dedupTTL)
	dh.pruneExpiredLocked(cutoff)
	if at, ok := dh.entries[eventID]; ok {
		if at.Before(now) {
			dh.entries[eventID] = now
			dh.order = append(dh.order, dedupOrderEntry{id: eventID, at: now})
		}
		dh.compactOrderMaybe()
		return
	}
	for len(dh.entries) >= maxDedupIDsPerHost {
		if !dh.evictOldestLocked() {
			break
		}
	}
	dh.entries[eventID] = now
	dh.order = append(dh.order, dedupOrderEntry{id: eventID, at: now})
	dh.compactOrderMaybe()
}

func (e *BehavioralEngine) evictOldestDedupScopeLocked() {
	var victimKey string
	var victimTouch time.Time
	first := true
	for key, dh := range e.dedup {
		if first || dh.lastTouch.Before(victimTouch) || (dh.lastTouch.Equal(victimTouch) && key < victimKey) {
			victimKey, victimTouch, first = key, dh.lastTouch, false
		}
	}
	if !first {
		delete(e.dedup, victimKey)
	}
}

func (e *BehavioralEngine) storePendingLocked(scopeKey, eventID string, findings []models.Finding, now time.Time) {
	if eventID == "" {
		return
	}
	e.sweepScopedLocked(now)
	if e.pending == nil {
		e.pending = make(map[string]*scopedPendingHost)
	}
	ph := e.pending[scopeKey]
	if ph == nil {
		if len(e.pending) >= maxScopedDedupHosts {
			e.evictOldestPendingScopeLocked()
		}
		ph = &scopedPendingHost{entries: make(map[string]PendingRuntimeFindings)}
		e.pending[scopeKey] = ph
	}
	ph.lastTouch = maxTime(ph.lastTouch, now)
	cutoff := now.Add(-dedupTTL)
	ph.pruneExpired(cutoff)
	if old, ok := ph.entries[eventID]; ok {
		delete(ph.entries, eventID)
		ph.totalFindings -= len(old.Findings)
	}
	if len(findings) > maxPendingFindingsPerHost {
		findings = findings[:maxPendingFindingsPerHost]
	}
	for (len(ph.entries) >= maxPendingEventsPerHost || ph.totalFindings+len(findings) > maxPendingFindingsPerHost) && len(ph.entries) > 0 {
		victimID := ph.oldestPendingID()
		if victimID == "" {
			break
		}
		old := ph.entries[victimID]
		delete(ph.entries, victimID)
		ph.totalFindings -= len(old.Findings)
	}
	ph.entries[eventID] = PendingRuntimeFindings{StoredAt: now, Findings: findings}
	ph.totalFindings += len(findings)
	ph.order = append(ph.order, eventID)
	ph.compactOrderIfNeeded()
}

func (ph *scopedPendingHost) pruneExpired(cutoff time.Time) {
	for id, pending := range ph.entries {
		if pending.StoredAt.Before(cutoff) {
			delete(ph.entries, id)
			ph.totalFindings -= len(pending.Findings)
		}
	}
	if ph.totalFindings < 0 {
		ph.totalFindings = 0
	}
	ph.compactOrderIfNeeded()
}

func (ph *scopedPendingHost) compactOrderIfNeeded() {
	if len(ph.order) <= 2*maxPendingEventsPerHost {
		return
	}
	seen := make(map[string]struct{}, len(ph.entries))
	compacted := make([]string, 0, len(ph.entries))
	for _, id := range ph.order {
		if _, ok := ph.entries[id]; !ok {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		compacted = append(compacted, id)
	}
	ph.order = compacted
}

func (ph *scopedPendingHost) oldestPendingID() string {
	if len(ph.entries) == 0 {
		return ""
	}
	pos := make(map[string]int, len(ph.order))
	for i, id := range ph.order {
		pos[id] = i
	}
	var victimID string
	var victimAt time.Time
	victimPos := 0
	for id, pending := range ph.entries {
		idx, ok := pos[id]
		if !ok {
			idx = len(ph.order)
		}
		if victimID == "" || pending.StoredAt.Before(victimAt) ||
			(pending.StoredAt.Equal(victimAt) && idx < victimPos) {
			victimID, victimAt, victimPos = id, pending.StoredAt, idx
		}
	}
	return victimID
}

func (e *BehavioralEngine) evictOldestPendingScopeLocked() {
	var victimKey string
	var victimTouch time.Time
	first := true
	for key, ph := range e.pending {
		if first || ph.lastTouch.Before(victimTouch) || (ph.lastTouch.Equal(victimTouch) && key < victimKey) {
			victimKey, victimTouch, first = key, ph.lastTouch, false
		}
	}
	if !first {
		delete(e.pending, victimKey)
	}
}

func cloneFindings(findings []models.Finding) []models.Finding {
	if findings == nil {
		return nil
	}
	out := make([]models.Finding, len(findings))
	for i := range findings {
		out[i] = cloneFinding(findings[i])
	}
	return out
}

func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.Clone(s)
	}
	return out
}

func cloneFinding(f models.Finding) models.Finding {
	out := f
	out.ID = strings.Clone(f.ID)
	out.WorkspaceID = strings.Clone(f.WorkspaceID)
	out.HostID = strings.Clone(f.HostID)
	out.Hostname = strings.Clone(f.Hostname)
	out.SnapshotID = strings.Clone(f.SnapshotID)
	out.Fingerprint = strings.Clone(f.Fingerprint)
	out.RuleID = strings.Clone(f.RuleID)
	out.Category = models.FindingCategory(strings.Clone(string(f.Category)))
	out.Severity = models.Severity(strings.Clone(string(f.Severity)))
	out.Status = models.FindingStatus(strings.Clone(string(f.Status)))
	out.Title = strings.Clone(f.Title)
	out.Description = strings.Clone(f.Description)
	out.Remediation = strings.Clone(f.Remediation)
	out.RemediationCmd = strings.Clone(f.RemediationCmd)
	out.SLAStatus = strings.Clone(f.SLAStatus)
	out.Service = strings.Clone(f.Service)
	if f.Evidence != nil {
		out.Evidence = cloneAnyMap(f.Evidence)
	}
	out.ToxicFactors = cloneStringSlice(f.ToxicFactors)
	out.CVEIDs = cloneStringSlice(f.CVEIDs)
	out.Controls = cloneStringSlice(f.Controls)
	if f.SLADueAt != nil {
		due := *f.SLADueAt
		out.SLADueAt = &due
	}
	if f.ResolvedAt != nil {
		resolved := *f.ResolvedAt
		out.ResolvedAt = &resolved
	}
	if f.Suppression != nil {
		sup := *f.Suppression
		sup.ID = strings.Clone(sup.ID)
		sup.WorkspaceID = strings.Clone(sup.WorkspaceID)
		sup.HostID = strings.Clone(sup.HostID)
		sup.Fingerprint = strings.Clone(sup.Fingerprint)
		sup.Reason = strings.Clone(sup.Reason)
		sup.CreatedBy = strings.Clone(sup.CreatedBy)
		if f.Suppression.ExpiresAt != nil {
			expires := *f.Suppression.ExpiresAt
			sup.ExpiresAt = &expires
		}
		out.Suppression = &sup
	}
	if f.Reachability != nil {
		reach := *f.Reachability
		reach.State = models.Reachability(strings.Clone(string(reach.State)))
		reach.HighestStage = strings.Clone(reach.HighestStage)
		reach.Coverage = strings.Clone(reach.Coverage)
		reach.VerdictVersion = strings.Clone(reach.VerdictVersion)
		reach.Reasons = cloneStringSlice(f.Reachability.Reasons)
		reach.EvidenceHashes = cloneStringSlice(f.Reachability.EvidenceHashes)
		out.Reachability = &reach
	}
	return out
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[strings.Clone(k)] = cloneAnyValue(v)
	}
	return out
}

func cloneAnyValue(v any) any {
	switch typed := v.(type) {
	case string:
		return strings.Clone(typed)
	case map[string]any:
		return cloneAnyMap(typed)
	case map[string]string:
		out := make(map[string]string, len(typed))
		for k, val := range typed {
			out[strings.Clone(k)] = strings.Clone(val)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = cloneAnyValue(item)
		}
		return out
	case []string:
		return cloneStringSlice(typed)
	case []int:
		return append([]int(nil), typed...)
	case []float64:
		return append([]float64(nil), typed...)
	case []bool:
		return append([]bool(nil), typed...)
	default:
		return v
	}
}

func reconProbeName(evt *models.RuntimeEvent) string {
	if evt == nil {
		return ""
	}
	if evt.Kind == models.RuntimeKindFileOpen {
		if isPasswdPath(evt.FilePath) {
			return "/etc/passwd"
		}
		return ""
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec {
		return ""
	}
	for _, name := range binaryNames(evt) {
		if _, ok := reconProbeBinaries[name]; ok {
			return name
		}
	}
	if sudoRequestsList(strings.Fields(evt.Args), binaryNames(evt)) {
		return "sudo -l"
	}
	args := strings.ToLower(evt.Args)
	if strings.Contains(args, "/etc/passwd") || isPasswdPath(evt.FilePath) {
		return "/etc/passwd"
	}
	return ""
}

// sudoArgOptions are sudo short options that consume the following argument.
var sudoArgOptions = map[byte]struct{}{
	'u': {}, 'g': {}, 'C': {}, 'D': {}, 'R': {}, 'T': {},
	'h': {}, 'p': {}, 'r': {}, 't': {}, 'U': {},
}

// sudoLongArgOptions are the long forms of sudoArgOptions.
var sudoLongArgOptions = map[string]struct{}{
	"user": {}, "group": {}, "close-from": {}, "chdir": {}, "chroot": {},
	"host": {}, "prompt": {}, "role": {}, "type": {}, "other-user": {},
}

// sudoRequestsList reports whether a sudo invocation's own options request the
// privilege listing (-l/--list), ignoring options belonging to the wrapped command.
func sudoRequestsList(fields []string, binaries []string) bool {
	start := -1
	for i, field := range fields {
		if baseName(field) == "sudo" {
			start = i + 1
			break
		}
	}
	if start < 0 {
		isSudo := false
		for _, name := range binaries {
			if name == "sudo" {
				isSudo = true
				break
			}
		}
		if !isSudo {
			return false
		}
		start = 0
	}
	fields = fields[start:]

	for i := 0; i < len(fields); i++ {
		tok := strings.Trim(fields[i], "\"'`()[]{}<>,;|&")
		if tok == "" {
			continue
		}
		if tok == "--" {
			return false
		}
		if strings.HasPrefix(tok, "--") {
			opt, _, hasValue := strings.Cut(tok[2:], "=")
			if opt == "list" {
				return true
			}
			if !hasValue {
				if _, takesArg := sudoLongArgOptions[opt]; takesArg {
					i++
				}
			}
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			return false
		}
		for j := 1; j < len(tok); j++ {
			c := tok[j]
			if c == 'l' {
				return true
			}
			if _, takesArg := sudoArgOptions[c]; takesArg {
				if j == len(tok)-1 {
					i++ // the option value is the next token
				}
				break
			}
		}
	}
	return false
}

func isLoopbackIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	return err == nil && addr.Unmap().IsLoopback()
}

func exploitToolName(evt *models.RuntimeEvent) string {
	if evt == nil || (evt.Kind == models.RuntimeKindNetConnect && isLoopbackIP(evt.DestIP)) {
		return ""
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec && evt.Kind != models.RuntimeKindNetConnect {
		return ""
	}
	if isTrustedRootMaintenanceExec(evt) {
		return ""
	}
	if isBenignCurlHeadProbe(evt) || isBenignPythonVersionProbe(evt) {
		return ""
	}
	for _, name := range binaryNames(evt) {
		if _, ok := exploitLoopBinaries[name]; ok {
			return name
		}
		if isPythonInterpreterName(name) {
			if name == "python" {
				return "python"
			}
			return "python3"
		}
		if isPerlInterpreterName(name) {
			return "perl"
		}
	}
	return ""
}

func isPositiveDecimal(s string) bool {
	if !isDigits(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return true
		}
	}
	return false
}

func isBenignCurlHeadProbe(evt *models.RuntimeEvent) bool {
	if evt == nil || (evt.Kind != "" && evt.Kind != models.RuntimeKindExec && evt.Kind != models.RuntimeKindNetConnect) {
		return false
	}
	exe := strings.TrimSuffix(strings.TrimSpace(evt.Exe), " (deleted)")
	if exe != "" {
		if !trustedBinaryPath(exe) || baseName(exe) != "curl" {
			return false
		}
	} else if baseName(evt.Comm) != "curl" {
		return false
	}
	raw := evt.Args
	if raw == "" || isTruncatedOrControlArgs(raw) || strings.ContainsAny(raw, ";|&`$<>(){}[]*?") {
		return false
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return false
	}
	if baseName(fields[0]) == "curl" {
		if strings.Contains(fields[0], "/") && !trustedBinaryPath(fields[0]) {
			return false
		}
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return false
	}
	hasHead := false
	var positional []string
	for i := 0; i < len(fields); i++ {
		tok := fields[i]
		switch {
		case tok == "--head":
			hasHead = true
		case tok == "--silent" || tok == "--show-error" || tok == "--fail":
		case tok == "-m" || tok == "--max-time" || tok == "--connect-timeout":
			i++
			if i >= len(fields) || !isPositiveDecimal(fields[i]) {
				return false
			}
		case strings.HasPrefix(tok, "-m="):
			if !isPositiveDecimal(strings.TrimPrefix(tok, "-m=")) {
				return false
			}
		case strings.HasPrefix(tok, "--max-time="):
			if !isPositiveDecimal(strings.TrimPrefix(tok, "--max-time=")) {
				return false
			}
		case strings.HasPrefix(tok, "--connect-timeout="):
			if !isPositiveDecimal(strings.TrimPrefix(tok, "--connect-timeout=")) {
				return false
			}
		case strings.HasPrefix(tok, "-m") && !strings.HasPrefix(tok, "--"):
			if !isPositiveDecimal(strings.TrimPrefix(tok, "-m")) {
				return false
			}
		case tok == "-o" || tok == "--output":
			i++
			if i >= len(fields) || fields[i] != "/dev/null" {
				return false
			}
		case strings.HasPrefix(tok, "-o="):
			if strings.TrimPrefix(tok, "-o=") != "/dev/null" {
				return false
			}
		case strings.HasPrefix(tok, "--output="):
			if strings.TrimPrefix(tok, "--output=") != "/dev/null" {
				return false
			}
		case strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--"):
			bundle := tok[1:]
			if bundle == "" {
				return false
			}
			for j := 0; j < len(bundle); j++ {
				switch bundle[j] {
				case 'f', 's', 'S':
				case 'I':
					hasHead = true
				default:
					return false
				}
			}
		case strings.HasPrefix(tok, "-"):
			return false
		default:
			positional = append(positional, tok)
		}
	}
	if !hasHead || len(positional) != 1 {
		return false
	}
	u, err := url.Parse(positional[0])
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Hostname() == "" {
		return false
	}
	_, err = netip.ParseAddr(u.Hostname())
	return err != nil
}

var benignPythonVersionSnippets = map[string]struct{}{
	`import platform;print(platform.python_version())`:                                                {},
	`import sys;print(sys.version)`:                                                                   {},
	`import sys;print(sys.version_info)`:                                                              {},
	`import sys;print(sys.executable)`:                                                                {},
	`import sys;print(f"{sys.version_info.major}.{sys.version_info.minor}")`:                          {},
	`import sys;print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")`: {},
	`import sys;print(".".join(map(str,sys.version_info[:3])))`:                                       {},
}

func normalizePythonSnippet(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	s = strings.Join(strings.Fields(s), " ")
	for {
		prev := s
		s = strings.ReplaceAll(s, "; ", ";")
		s = strings.ReplaceAll(s, "( ", "(")
		s = strings.ReplaceAll(s, " )", ")")
		if s == prev {
			return s
		}
	}
}

func isBenignPythonVersionProbe(evt *models.RuntimeEvent) bool {
	if evt == nil || (evt.Kind != "" && evt.Kind != models.RuntimeKindExec) {
		return false
	}
	exe := strings.TrimSuffix(strings.TrimSpace(evt.Exe), " (deleted)")
	if exe != "" {
		if !trustedBinaryPath(exe) || !isPythonInterpreterName(baseName(exe)) {
			return false
		}
	} else if !isPythonInterpreterName(baseName(evt.Comm)) {
		return false
	}
	raw := evt.Args
	if raw == "" || isTruncatedOrControlArgs(raw) {
		return false
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return false
	}
	if isPythonInterpreterName(baseName(fields[0])) {
		if strings.Contains(fields[0], "/") && !trustedBinaryPath(fields[0]) {
			return false
		}
		fields = fields[1:]
	}
	if len(fields) == 1 && (fields[0] == "--version" || fields[0] == "-V") {
		return true
	}
	i := 0
	for i < len(fields) {
		switch fields[i] {
		case "-I", "-S", "-s", "-E", "-B", "-u":
			i++
			continue
		}
		break
	}
	if i >= len(fields) || fields[i] != "-c" || i+1 >= len(fields) {
		return false
	}
	snippet := normalizePythonSnippet(strings.Join(fields[i+1:], " "))
	_, ok := benignPythonVersionSnippets[snippet]
	return ok
}

var maintenanceScriptPrefixes = []string{
	"/usr/lib/update-notifier/",
	"/usr/lib/needrestart/",
	"/usr/lib/apt/",
	"/usr/share/unattended-upgrades/",
	"/usr/lib/ubuntu-advantage/",
}

func isTrustedMaintenanceScript(raw string) bool {
	if raw == "" || !strings.HasPrefix(raw, "/") || raw != path.Clean(raw) {
		return false
	}
	for _, prefix := range maintenanceScriptPrefixes {
		if strings.HasPrefix(raw, prefix) && len(raw) > len(prefix) {
			return true
		}
	}
	switch raw {
	case "/usr/sbin/needrestart", "/usr/bin/unattended-upgrade":
		return true
	}
	return false
}

func isMaintenanceInterpreterName(name string) bool {
	return isRootMaintenanceInterpreter(name)
}

func isMaintenanceShellName(name string) bool {
	return name == "sh" || name == "dash" || name == "bash"
}

func isSafeMaintenanceArg(arg string) bool {
	if arg == "" {
		return false
	}
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '-', '_', '.', '/', ':', '=', '+', ',':
			continue
		}
		return false
	}
	return true
}

func isSafeMaintenanceArgStrict(arg string) bool {
	return isSafeMaintenanceArg(arg) && !strings.Contains(arg, "..") && !strings.ContainsAny(arg, ">|&")
}

func isTrustedMaintenanceScriptToken(s string) bool {
	return isTrustedMaintenanceScript(s) && isSafeMaintenanceArg(s) && !strings.Contains(s, "..")
}

func isTrustedMaintenanceShellCommand(raw string) bool {
	cmd := strings.TrimSpace(raw)
	if cmd == "" {
		return false
	}
	tokens := strings.Fields(cmd)
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		if tok == "&&" || tok == "||" || tok == "2>/dev/null" {
			continue
		}
		if strings.ContainsAny(tok, "`$;|&<>(){}[]*?\"'\\") {
			return false
		}
	}
	if len(tokens) >= 2 && tokens[len(tokens)-2] == "||" && tokens[len(tokens)-1] == "true" {
		tokens = tokens[:len(tokens)-2]
	}
	if len(tokens) > 0 && tokens[len(tokens)-1] == "2>/dev/null" {
		tokens = tokens[:len(tokens)-1]
	}
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		if tok == "||" || tok == "2>/dev/null" {
			return false
		}
	}
	if len(tokens) == 2 && (tokens[0] == "touch" || tokens[0] == "/usr/bin/touch") &&
		tokens[1] == "/var/lib/apt/periodic/update-success-stamp" {
		return true
	}
	if tokens[0] == "test" {
		if len(tokens) < 5 || tokens[1] != "-x" || tokens[3] != "&&" {
			return false
		}
		script := tokens[2]
		if !isTrustedMaintenanceScriptToken(script) || tokens[4] != script {
			return false
		}
		return validRootMaintenanceScriptArgs(script, tokens[5:])
	}
	script := tokens[0]
	if !isTrustedMaintenanceScriptToken(script) {
		return false
	}
	return validRootMaintenanceScriptArgs(script, tokens[1:])
}

func isTrustedMaintenanceInterpreterArgs(identity, interp string, rest []string) bool {
	i := 0
	for i < len(rest) && strings.HasPrefix(rest[i], "-") {
		if !isInterpreterLeadingFlag(interp, rest[i]) {
			return false
		}
		i++
	}
	if i >= len(rest) {
		return false
	}
	script := rest[i]
	i++
	if script == "/usr/share/debconf/frontend" {
		if !rootMaintenanceCorroborated(identity, interp, script) {
			return false
		}
		if i >= len(rest) {
			return false
		}
		target := rest[i]
		if !isTrustedMaintenanceScriptToken(target) {
			return false
		}
		i++
		script = target
	} else if !isTrustedMaintenanceScriptToken(script) {
		return false
	} else if !rootMaintenanceCorroborated(identity, interp, script) {
		return false
	}
	return validRootMaintenanceScriptArgs(script, rest[i:])
}

func isTrustedInitramfsSyntaxPath(raw string) bool {
	if raw == "" || !isSafeMaintenanceArgStrict(raw) || !strings.HasPrefix(raw, "/") || raw != path.Clean(raw) {
		return false
	}
	for _, prefix := range []string{"/usr/share/initramfs-tools/", "/etc/initramfs-tools/", "/usr/lib/initramfs-tools/"} {
		if strings.HasPrefix(raw, prefix) && len(raw) > len(prefix) {
			return true
		}
	}
	return false
}

func isTrustedMaintenanceShellArgs(rest []string) bool {
	if len(rest) == 2 && rest[0] == "-n" {
		return isTrustedInitramfsSyntaxPath(rest[1])
	}
	if len(rest) == 0 || rest[0] != "-c" {
		return false
	}
	i := 1
	if i < len(rest) && rest[i] == "--" {
		i++
	}
	if i >= len(rest) {
		return false
	}
	return isTrustedMaintenanceShellCommand(strings.Join(rest[i:], " "))
}

func shellInlineCommand(args string) (string, bool) {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return "", false
	}
	rest := fields
	if isMaintenanceShellName(baseName(fields[0])) {
		if strings.Contains(fields[0], "/") && !trustedBinaryPath(fields[0]) {
			return "", false
		}
		rest = fields[1:]
	} else if !strings.HasPrefix(fields[0], "-") {
		return "", false
	}
	if len(rest) < 2 || rest[0] != "-c" {
		return "", false
	}
	i := 1
	if rest[i] == "--" {
		i++
	}
	if i >= len(rest) {
		return "", false
	}
	return strings.Join(rest[i:], " "), true
}

func stripPostInvokeSuffix(s string) string {
	for {
		s = strings.TrimSpace(s)
		switch {
		case strings.HasSuffix(s, "|| true"):
			s = strings.TrimSuffix(s, "|| true")
		case strings.HasSuffix(s, "2>/dev/null"):
			s = strings.TrimSuffix(s, "2>/dev/null")
		case strings.HasSuffix(s, "> /dev/null"):
			s = strings.TrimSuffix(s, "> /dev/null")
		case strings.HasSuffix(s, ">/dev/null"):
			s = strings.TrimSuffix(s, ">/dev/null")
		default:
			return s
		}
	}
}

func isPackageKitReason(tok string) bool {
	if tok == "" || len(tok) > 32 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

var packageKitPostInvokeNoopSuffixes = []string{
	"; /bin/echo > /dev/null",
	"; /bin/echo >/dev/null",
	"; echo > /dev/null",
	"; echo >/dev/null",
	"; true",
}

var packageKitPostInvokeGuards = map[string]struct{}{
	"test -e /usr/bin/gdbus":                                                       {},
	"test -x /usr/bin/gdbus":                                                       {},
	"test -S /var/run/dbus/system_bus_socket":                                      {},
	"test -r /var/run/dbus/system_bus_socket":                                      {},
	"test -e /var/run/dbus/system_bus_socket":                                      {},
	"test -S /run/dbus/system_bus_socket":                                          {},
	"test -r /run/dbus/system_bus_socket":                                          {},
	"test -e /run/dbus/system_bus_socket":                                          {},
	"test -e /usr/share/dbus-1/system-services/org.freedesktop.PackageKit.service": {},
}

func isTrustedPackageKitGuard(clause string) bool {
	if strings.HasPrefix(clause, "/usr/bin/test ") {
		clause = "test " + strings.TrimPrefix(clause, "/usr/bin/test ")
	}
	_, ok := packageKitPostInvokeGuards[clause]
	return ok
}

func isTrustedPackageKitPostInvoke(raw string) bool {
	cmd := strings.TrimSpace(raw)
	if cmd == "" || hasControlChar(cmd) || strings.Contains(cmd, "..") {
		return false
	}
	if strings.ContainsAny(cmd, "`$(){}*?[]'\"\\") {
		return false
	}
	if strings.HasPrefix(cmd, "if ") {
		parts := strings.Split(cmd, ";")
		if len(parts) != 3 {
			return false
		}
		if strings.TrimSpace(parts[0]) != "if test -r /var/run/dbus/system_bus_socket -a -x /usr/bin/gdbus" {
			return false
		}
		thenPart := strings.TrimSpace(parts[1])
		if !strings.HasPrefix(thenPart, "then ") || strings.TrimSpace(parts[2]) != "fi" {
			return false
		}
		return isTrustedPackageKitGdbusCall(strings.TrimSpace(strings.TrimPrefix(thenPart, "then ")))
	}
	core := cmd
	for _, suffix := range packageKitPostInvokeNoopSuffixes {
		if strings.HasSuffix(core, suffix) {
			core = strings.TrimSpace(strings.TrimSuffix(core, suffix))
			break
		}
	}
	if core == "" || strings.ContainsAny(core, ";|`$(){}*?[]'\"\\") {
		return false
	}
	clauses := strings.Split(core, "&&")
	for _, guard := range clauses[:len(clauses)-1] {
		if !isTrustedPackageKitGuard(strings.Join(strings.Fields(guard), " ")) {
			return false
		}
	}
	return isTrustedPackageKitGdbusCall(strings.TrimSpace(clauses[len(clauses)-1]))
}

func isTrustedPackageKitGdbusCall(inner string) bool {
	inner = stripPostInvokeSuffix(strings.TrimSpace(inner))
	if inner == "" || strings.ContainsAny(inner, ";&|<>`$") {
		return false
	}
	tokens := strings.Fields(inner)
	if len(tokens) < 3 {
		return false
	}
	if tokens[0] != "gdbus" && tokens[0] != "/usr/bin/gdbus" {
		return false
	}
	if tokens[1] != "call" {
		return false
	}
	rest := tokens[2:]
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	seenSystem, seenDest, seenPath, seenMethod := false, false, false, false
	var positional []string
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--system":
			seenSystem = true
		case "--dest":
			if i+1 >= len(rest) || rest[i+1] != "org.freedesktop.PackageKit" {
				return false
			}
			seenDest = true
			i++
		case "--object-path":
			if i+1 >= len(rest) || rest[i+1] != "/org/freedesktop/PackageKit" {
				return false
			}
			seenPath = true
			i++
		case "--timeout":
			if i+1 >= len(rest) || !isDigits(rest[i+1]) {
				return false
			}
			i++
		case "--method":
			if i+1 >= len(rest) || rest[i+1] != "org.freedesktop.PackageKit.StateHasChanged" {
				return false
			}
			seenMethod = true
			i++
		default:
			if strings.HasPrefix(rest[i], "-") {
				return false
			}
			positional = append(positional, rest[i])
		}
	}
	if !seenSystem || !seenDest || !seenPath || !seenMethod {
		return false
	}
	return len(positional) == 1 && isPackageKitReason(positional[0])
}

func isTrustedRootMaintenanceExec(evt *models.RuntimeEvent) bool {
	if evt == nil || evt.UID != 0 {
		return false
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec {
		return false
	}
	rawArgs := evt.Args
	if rawArgs == "" || isTruncatedOrControlArgs(rawArgs) {
		return false
	}
	args := strings.TrimSpace(rawArgs)
	if args == "" {
		return false
	}
	processName := ""
	if exe := strings.TrimSpace(evt.Exe); exe != "" {
		exe = strings.TrimSuffix(exe, " (deleted)")
		if !trustedBinaryPath(exe) {
			return false
		}
		processName = baseName(exe)
	} else {
		processName = baseName(evt.Comm)
	}
	isShell := isMaintenanceShellName(processName)
	isInterp := isMaintenanceInterpreterName(processName)
	if !isShell && !isInterp {
		return false
	}
	if isShell {
		if cmd, ok := shellInlineCommand(args); ok && isTrustedPackageKitPostInvoke(cmd) {
			return true
		}
	}
	if strings.ContainsAny(rawArgs, "'\"\\;`$<(){}*?[]") || strings.Contains(rawArgs, "..") {
		return false
	}
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return false
	}
	firstBase := baseName(fields[0])
	if isMaintenanceInterpreterName(firstBase) {
		if strings.Contains(fields[0], "/") && !trustedBinaryPath(fields[0]) {
			return false
		}
		if !isInterp {
			return false
		}
		return isTrustedMaintenanceInterpreterArgs(processName, firstBase, fields[1:])
	}
	if isMaintenanceShellName(firstBase) {
		if strings.Contains(fields[0], "/") && !trustedBinaryPath(fields[0]) {
			return false
		}
		if !isShell {
			return false
		}
		return isTrustedMaintenanceShellArgs(fields[1:])
	}
	if isInterp {
		return isTrustedMaintenanceInterpreterArgs(processName, processName, fields)
	}
	if isShell {
		return isTrustedMaintenanceShellArgs(fields)
	}
	return false
}

var benignLocalScriptMarkers = []string{
	"http://", "https://", "://", "/dev/tcp/", "/dev/udp/", "/dev/shm/",
	"/etc/shadow", "/etc/gshadow", "base64", "stratum+",
	";", "|", "&", "`", "$(", "<", ">", "*", "?", "..",
}

var benignLocalScriptVolatilePrefixes = []string{
	"/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:", "/run/", "/proc/", "/dev/",
}

func benignScriptFlagAllowed(tool, flag string) bool {
	switch tool {
	case "python", "python3":
		switch flag {
		case "-u", "-B", "-O", "-OO", "-E", "-I", "-s", "-S":
			return true
		}
	case "perl":
		switch flag {
		case "-w", "-T", "--":
			return true
		}
	case "php":
		return flag == "-n"
	}
	return false
}

func benignLocalScriptPathSafe(lower string) bool {
	for _, prefix := range benignLocalScriptVolatilePrefixes {
		if strings.Contains(lower, prefix) {
			return false
		}
	}
	return true
}

func benignLocalScriptTokenSafe(tok string) bool {
	lower := strings.ToLower(tok)
	if !benignLocalScriptPathSafe(lower) {
		return false
	}
	if _, val, ok := strings.Cut(tok, "="); ok && val != "" {
		if !benignLocalScriptPathSafe(strings.ToLower(val)) {
			return false
		}
	}
	for _, marker := range benignLocalScriptMarkers {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}

func isInterpreterExecFlag(flag string) bool {
	switch flag {
	case "-c", "-e", "-E", "-m", "-r", "--command", "--eval":
		return true
	}
	return false
}

func benignScriptExtensionMatches(script, tool string) bool {
	lower := strings.ToLower(script)
	switch tool {
	case "python", "python3":
		return strings.HasSuffix(lower, ".py")
	case "perl":
		return strings.HasSuffix(lower, ".pl")
	case "php":
		return strings.HasSuffix(lower, ".php")
	case "sh", "bash":
		return strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".bash")
	}
	return false
}

func benignLocalScriptTarget(evt *models.RuntimeEvent, tool string) string {
	if evt == nil || tool == "" {
		return ""
	}
	switch tool {
	case "python", "python3", "perl", "php", "bash", "sh":
	default:
		return ""
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec {
		return ""
	}
	rawArgs := evt.Args
	if isTruncatedOrControlArgs(rawArgs) {
		return ""
	}
	args := strings.TrimSpace(rawArgs)
	if args == "" {
		return ""
	}
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return ""
	}
	i := 0
	switch {
	case scriptArgv0Matches(fields[0], tool):
		i = 1
	case evt.Exe != "" && fields[0] == strings.TrimSuffix(strings.TrimSpace(evt.Exe), " (deleted)"):
		i = 1
	default:
		if !strings.HasPrefix(fields[0], "/") ||
			fields[0] != path.Clean(fields[0]) ||
			!benignScriptExtensionMatches(fields[0], tool) ||
			(len(fields) > 1 && isInterpreterExecFlag(fields[1])) {
			return ""
		}
		i = 0
	}
	for i < len(fields) && strings.HasPrefix(fields[i], "-") {
		if !benignScriptFlagAllowed(tool, fields[i]) {
			return ""
		}
		i++
	}
	if i >= len(fields) {
		return ""
	}
	script := fields[i]
	i++
	if !strings.HasPrefix(script, "/") || script != path.Clean(script) || script == "/" {
		return ""
	}
	if evt.UID == 0 && (script == "/usr/share/debconf/frontend" || isTrustedMaintenanceScriptToken(script)) {
		return ""
	}
	if !benignLocalScriptTokenSafe(script) {
		return ""
	}
	for _, arg := range fields[i:] {
		if !benignLocalScriptTokenSafe(arg) {
			return ""
		}
	}
	return tool + ":" + script
}

func scriptArgv0Matches(raw, tool string) bool {
	base := baseName(raw)
	if base == tool {
		return true
	}
	switch tool {
	case "python3":
		return isExactOrVersioned(base, "python3")
	case "perl":
		return isPerl5Versioned(base)
	}
	return false
}

func StageForRule(ruleID string) (string, bool) {
	return stageForRule(ruleID)
}

func stageForRule(ruleID string) (string, bool) {
	switch ruleID {
	case RuleOffensiveTooling:
		return StageOffensiveTool, true
	case RuleCredentialAccess:
		return StageCredentialAccess, true
	case RuleCanaryAccess:
		return StageCanaryAccess, true
	case RuleSuspiciousOutbound, RuleSuspiciousDNS:
		return StageOutboundC2, true
	case RuleReverseShell, RuleUnexpectedBind:
		return StageReverseShell, true
	case RuleContainerEscape:
		return StageContainerEscape, true
	case RuleUnexpectedPrivEsc:
		return StagePrivEsc, true
	case RuleMemfdExec:
		return StageFilelessExec, true
	case RuleCryptoMiner:
		return StageResourceHijack, true
	case RuleProcessMasquerade:
		return StageMasquerade, true
	case RulePreloadPersistence:
		return StagePersistence, true
	}
	return "", false
}

func stageDetail(evt *models.RuntimeEvent) string {
	if evt == nil {
		return ""
	}
	if evt.Comm != "" {
		return boundedOwnedString(evt.Comm, maxStageDetailBytes)
	}
	if evt.Exe != "" {
		return boundedOwnedString(evt.Exe, maxStageDetailBytes)
	}
	return boundedOwnedString(evt.FilePath, maxStageDetailBytes)
}

func canaryDetail(canaryPath, filePath string) string {
	if canaryPath != "" {
		return boundedOwnedString(canaryPath, maxStageDetailBytes)
	}
	return boundedOwnedString(filePath, maxStageDetailBytes)
}

func chainEvidence(component chainComponent) map[string]any {
	details := make(map[string]string, len(component.stages))
	contributors := make(map[string]any, len(component.stages))
	for stage, c := range component.stages {
		details[stage] = c.detail
		contributors[stage] = map[string]any{
			"pid": c.pid, "ppid": c.ppid, "uid": c.uid,
			"cgroup_unit": c.cgroupUnit, "rule_id": c.ruleID,
		}
	}
	return map[string]any{
		"stages":             slices.Sorted(maps.Keys(component.stages)),
		"stage_count":        len(component.stages),
		"stage_details":      details,
		"window_seconds":     int(killChainWindow.Seconds()),
		"correlation_basis":  slices.Sorted(maps.Keys(component.bases)),
		"stage_contributors": contributors,
	}
}

func syntheticEvent(evt models.RuntimeEvent, match DetectionMatch, ts time.Time) models.RuntimeEvent {
	out := evt
	if out.Timestamp.IsZero() {
		out.Timestamp = ts
	}
	out.RuleID = match.RuleID
	out.RuleTitle = match.Title
	out.MITRETechnique = match.MITRETechnique
	out.Severity = match.Severity
	out.Args = boundedOwnedString(out.Args, maxSyntheticLongBytes)
	out.Exe = boundedOwnedString(out.Exe, maxSyntheticLongBytes)
	out.FilePath = boundedOwnedString(out.FilePath, maxSyntheticLongBytes)
	out.Comm = boundedOwnedString(out.Comm, maxSyntheticShortBytes)
	out.ContainerID = boundedOwnedString(out.ContainerID, maxSyntheticShortBytes)
	out.CgroupUnit = boundedOwnedString(out.CgroupUnit, maxSyntheticShortBytes)
	out.ParentComm = boundedOwnedString(out.ParentComm, maxSyntheticShortBytes)
	out.ParentExe = boundedOwnedString(out.ParentExe, 256)
	out.AncestorExes = slices.Clone(out.AncestorExes[:min(4, len(out.AncestorExes))])
	for i, exe := range out.AncestorExes {
		out.AncestorExes[i] = boundedOwnedString(exe, 256)
	}
	out.DestIP = boundedOwnedString(out.DestIP, maxSyntheticShortBytes)
	out.SensorMode = boundedOwnedString(out.SensorMode, maxSyntheticShortBytes)
	return out
}
