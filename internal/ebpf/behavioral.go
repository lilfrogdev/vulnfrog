package ebpf

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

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
)

const (
	killChainWindow       = 5 * time.Minute
	maxEventsPerHost      = 512
	reconWindow           = 30 * time.Second
	exploitWindow         = 30 * time.Second
	reconProbeThreshold   = 6
	exploitEventThreshold = 8
	reconAlertCooldown    = 30 * time.Second
	exploitAlertCooldown  = 30 * time.Second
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
	at    time.Time
	uid   uint32
	kind  string
	label string
}

type stageVisit struct {
	stage  string
	at     time.Time
	detail string
}

type hostBehavior struct {
	lastSeen       time.Time
	events         []windowEntry
	stages         map[string]stageVisit
	lastReconAlert map[uint32]time.Time
	lastExploit    map[uint32]time.Time
	lastChainAlert time.Time
}

// BehavioralEngine correlates per-host sliding windows into kill-chain alerts.
type BehavioralEngine struct {
	mu        sync.Mutex
	hosts     map[string]*hostBehavior
	lastSweep time.Time
}

// NewBehavioralEngine returns an empty, ready-to-use behavioral engine.
func NewBehavioralEngine() *BehavioralEngine {
	return &BehavioralEngine{hosts: make(map[string]*hostBehavior)}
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

// IsBehavioralCandidate reports whether evt is a recon probe or exploit-loop tool.
func IsBehavioralCandidate(evt *models.RuntimeEvent) bool {
	if evt == nil {
		return false
	}
	return reconProbeName(evt) != "" || exploitToolName(evt) != ""
}

// ObserveRuntime feeds a runtime event into the per-host sliding windows.
func (e *BehavioralEngine) ObserveRuntime(hostID string, evt models.RuntimeEvent, allowlist []string, canaryPaths []string, now time.Time) []BehavioralAlert {
	if e == nil {
		return nil
	}
	allowlisted := MatchesAllowlist(&evt, allowlist)
	ts := resolveEventTime(evt, now)

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.hosts == nil {
		e.hosts = make(map[string]*hostBehavior)
	}
	h := e.host(hostID)
	if ts.After(h.lastSeen) {
		h.lastSeen = ts
	}
	e.pruneHostsLocked(ts, hostID)
	h.prune(h.lastSeen)

	var alerts []BehavioralAlert
	var stages []stageVisit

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
		stages = append(stages, stageVisit{stage: StageCanaryAccess, detail: canaryDetail(canaryPath, evt.FilePath)})
	}

	if !allowlisted {
		if probe := reconProbeName(&evt); probe != "" {
			h.addEvent(windowEntry{at: ts, uid: evt.UID, kind: eventKindRecon, label: probe})
			distinct, count := h.reconStats(ts, evt.UID)
			if len(distinct) >= reconProbeThreshold && h.reconAlertAllowed(evt.UID, ts) {
				match := ruleCatalog[RuleAgenticReconBurst]
				alerts = append(alerts, BehavioralAlert{
					Match: match,
					Event: syntheticEvent(evt, match, ts),
					Evidence: map[string]any{
						"uid":             evt.UID,
						"distinct_probes": distinct,
						"probe_count":     count,
						"window_seconds":  int(reconWindow.Seconds()),
					},
				})
				h.lastReconAlert[evt.UID] = ts
				capAlertTimes(h.lastReconAlert)
				stages = append(stages, stageVisit{
					stage:  StageReconBurst,
					detail: fmt.Sprintf("uid=%d probes=%d", evt.UID, len(distinct)),
				})
			}
		}

		if tool := exploitToolName(&evt); tool != "" {
			h.addEvent(windowEntry{at: ts, uid: evt.UID, kind: eventKindExploit, label: tool})
			count, tools := h.exploitStats(ts, evt.UID)
			if count >= exploitEventThreshold && h.exploitAlertAllowed(evt.UID, ts) {
				match := ruleCatalog[RuleAgenticExploitLoop]
				alerts = append(alerts, BehavioralAlert{
					Match: match,
					Event: syntheticEvent(evt, match, ts),
					Evidence: map[string]any{
						"uid":            evt.UID,
						"event_count":    count,
						"tools":          tools,
						"window_seconds": int(exploitWindow.Seconds()),
					},
				})
				h.lastExploit[evt.UID] = ts
				capAlertTimes(h.lastExploit)
				stages = append(stages, stageVisit{
					stage:  StageExploitLoop,
					detail: fmt.Sprintf("uid=%d events=%d", evt.UID, count),
				})
			}
		}

		if stage, ok := stageForRule(evt.RuleID); ok && stage != StageCanaryAccess {
			stages = append(stages, stageVisit{stage: stage, detail: stageDetail(&evt)})
		}
		if evt.RuleID == "" && isOffensiveTooling(&evt) {
			stages = append(stages, stageVisit{stage: StageOffensiveTool, detail: stageDetail(&evt)})
		}
	}

	if alert := e.recordStagesLocked(h, stages, ts, syntheticEvent(evt, ruleCatalog[RuleAgenticAttackChain], ts)); alert != nil {
		alerts = append(alerts, *alert)
	}
	return alerts
}

// ObserveAuthBurst records an authentication-failure burst as a kill-chain stage.
func (e *BehavioralEngine) ObserveAuthBurst(hostID, hostname, srcIP string, failedCount int, now time.Time) []BehavioralAlert {
	if e == nil || hostID == "" || failedCount <= 0 {
		return nil
	}
	ts := now
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.hosts == nil {
		e.hosts = make(map[string]*hostBehavior)
	}
	h := e.host(hostID)
	if ts.After(h.lastSeen) {
		h.lastSeen = ts
	}
	e.pruneHostsLocked(ts, hostID)
	h.prune(h.lastSeen)

	base := models.RuntimeEvent{HostID: hostID, Hostname: hostname, Timestamp: ts, Kind: StageAuthBurst}
	stage := stageVisit{stage: StageAuthBurst, detail: fmt.Sprintf("src_ip=%s failed=%d", srcIP, failedCount)}
	if alert := e.recordStagesLocked(h, []stageVisit{stage}, ts, syntheticEvent(base, ruleCatalog[RuleAgenticAttackChain], ts)); alert != nil {
		return []BehavioralAlert{*alert}
	}
	return nil
}

func (e *BehavioralEngine) host(hostID string) *hostBehavior {
	h := e.hosts[hostID]
	if h == nil {
		h = &hostBehavior{
			stages:         make(map[string]stageVisit),
			lastReconAlert: make(map[uint32]time.Time),
			lastExploit:    make(map[uint32]time.Time),
		}
		e.hosts[hostID] = h
	}
	return h
}

// recordStagesLocked adds stages and emits a chain alert when at least two remain active.
func (e *BehavioralEngine) recordStagesLocked(h *hostBehavior, stages []stageVisit, ts time.Time, base models.RuntimeEvent) *BehavioralAlert {
	newStage := false
	for _, s := range stages {
		if h.recordStage(h.lastSeen, s.stage, s.detail) {
			newStage = true
		}
	}
	if len(h.stages) < 2 {
		return nil
	}
	if !newStage && !h.lastChainAlert.IsZero() && ts.Sub(h.lastChainAlert) < killChainWindow {
		return nil
	}
	match := ruleCatalog[RuleAgenticAttackChain]
	base.RuleID = match.RuleID
	base.RuleTitle = match.Title
	base.MITRETechnique = match.MITRETechnique
	base.Severity = match.Severity
	h.lastChainAlert = ts
	return &BehavioralAlert{Match: match, Event: base, Evidence: chainEvidence(h)}
}

// pruneHostsLocked drops idle hosts and enforces the tracked-host cap.
func (e *BehavioralEngine) pruneHostsLocked(ref time.Time, keepID string) {
	if e.lastSweep.IsZero() || (!ref.Before(e.lastSweep) && ref.Sub(e.lastSweep) >= time.Second) {
		cutoff := ref.Add(-killChainWindow)
		for id, h := range e.hosts {
			if h.lastSeen.Before(cutoff) {
				delete(e.hosts, id)
			}
		}
		if ref.After(e.lastSweep) {
			e.lastSweep = ref
		}
	}
	for len(e.hosts) > maxTrackedHosts {
		var oldestID string
		var oldest time.Time
		for id, h := range e.hosts {
			if id == keepID {
				continue
			}
			if oldestID == "" || h.lastSeen.Before(oldest) {
				oldestID, oldest = id, h.lastSeen
			}
		}
		if oldestID == "" {
			break
		}
		delete(e.hosts, oldestID)
	}
}

func (h *hostBehavior) addEvent(entry windowEntry) {
	h.events = append(h.events, entry)
	if len(h.events) > maxEventsPerHost {
		h.events = append(h.events[:0], h.events[len(h.events)-maxEventsPerHost:]...)
	}
}

func (h *hostBehavior) prune(ref time.Time) {
	cutoff := ref.Add(-killChainWindow)
	if len(h.events) > 0 {
		drop := 0
		for drop < len(h.events) && h.events[drop].at.Before(cutoff) {
			drop++
		}
		if drop > 0 {
			h.events = append(h.events[:0], h.events[drop:]...)
		}
	}
	for stage, visit := range h.stages {
		if visit.at.Before(cutoff) {
			delete(h.stages, stage)
		}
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

func (h *hostBehavior) recordStage(ref time.Time, stage, detail string) bool {
	if h.stages == nil {
		h.stages = make(map[string]stageVisit)
	}
	_, existed := h.stages[stage]
	h.stages[stage] = stageVisit{stage: stage, at: ref, detail: detail}
	return !existed
}

func (h *hostBehavior) reconStats(anchor time.Time, uid uint32) ([]string, int) {
	start := anchor.Add(-reconWindow)
	distinct := make(map[string]struct{})
	count := 0
	for _, e := range h.events {
		if e.kind != eventKindRecon || e.uid != uid {
			continue
		}
		if e.at.Before(start) || e.at.After(anchor) {
			continue
		}
		count++
		distinct[e.label] = struct{}{}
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
	for _, e := range h.events {
		if e.kind != eventKindExploit || e.uid != uid {
			continue
		}
		if e.at.Before(start) || e.at.After(anchor) {
			continue
		}
		count++
		tools[e.label] = struct{}{}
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

func exploitToolName(evt *models.RuntimeEvent) string {
	if evt == nil {
		return ""
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec && evt.Kind != models.RuntimeKindNetConnect {
		return ""
	}
	for _, name := range binaryNames(evt) {
		if _, ok := exploitLoopBinaries[name]; ok {
			return name
		}
	}
	return ""
}

func stageForRule(ruleID string) (string, bool) {
	switch ruleID {
	case RuleOffensiveTooling:
		return StageOffensiveTool, true
	case RuleCredentialAccess:
		return StageCredentialAccess, true
	case RuleCanaryAccess:
		return StageCanaryAccess, true
	case RuleSuspiciousOutbound:
		return StageOutboundC2, true
	case RuleReverseShell:
		return StageReverseShell, true
	case RuleContainerEscape:
		return StageContainerEscape, true
	case RuleUnexpectedPrivEsc:
		return StagePrivEsc, true
	}
	return "", false
}

func stageDetail(evt *models.RuntimeEvent) string {
	if evt.Comm != "" {
		return evt.Comm
	}
	if evt.Exe != "" {
		return evt.Exe
	}
	return evt.FilePath
}

func canaryDetail(canaryPath, filePath string) string {
	if canaryPath != "" {
		return canaryPath
	}
	return filePath
}

func chainEvidence(h *hostBehavior) map[string]any {
	stages := make([]string, 0, len(h.stages))
	details := make(map[string]string, len(h.stages))
	for stage, visit := range h.stages {
		stages = append(stages, stage)
		details[stage] = visit.detail
	}
	sort.Strings(stages)
	return map[string]any{
		"stages":         stages,
		"stage_count":    len(stages),
		"stage_details":  details,
		"window_seconds": int(killChainWindow.Seconds()),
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
	return out
}

func resolveEventTime(evt models.RuntimeEvent, now time.Time) time.Time {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !evt.Timestamp.IsZero() &&
		!evt.Timestamp.Before(now.Add(-killChainWindow)) &&
		!evt.Timestamp.After(now.Add(time.Minute)) {
		return evt.Timestamp
	}
	return now
}
