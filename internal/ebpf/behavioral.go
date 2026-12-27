package ebpf

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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
	at     time.Time
	uid    uint32
	kind   string
	label  string
	target string
}

type stageVisit struct {
	stage  string
	at     time.Time
	detail string
}

type hostBehavior struct {
	mu             sync.Mutex
	evicted        atomic.Bool
	lastSeenUnix   atomic.Int64
	head, count    int
	lastSeen       time.Time
	events         []windowEntry
	stages         map[string]stageVisit
	lastReconAlert map[uint32]time.Time
	lastExploit    map[uint32]time.Time
	lastChainAlert time.Time
}

// BehavioralEngine correlates per-host sliding windows into kill-chain alerts.
type BehavioralEngine struct {
	mu        sync.RWMutex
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
	if evt.Exe != "" && !trustedBinaryPath(strings.TrimSuffix(strings.TrimSpace(evt.Exe), " (deleted)")) {
		return false
	}
	name := baseName(evt.Exe)
	if name == "" {
		name = baseName(evt.Comm)
	}
	_, ok := agentCollectorBinaries[name]
	return ok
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
	if evt == nil {
		return sensorActionDrop
	}
	if selfPID != 0 && evt.PID == selfPID {
		return sensorActionDrop
	}
	if _, _, ok := evaluateCanaryAccessNormalized(evt, canaries); ok {
		return sensorActionAlert
	}
	if _, ok := EvaluateEvent(evt); ok {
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
	if e == nil {
		return nil
	}
	unscopedPatterns, scopedPatterns := partitionAllowlist(allowlist)
	m := newAllowlistMatcher(&evt)
	allowlisted := m.matchesPatterns(unscopedPatterns)
	ts := resolveEventTime(evt, now)

	h := e.lockHost(hostID, ts)
	defer h.mu.Unlock()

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
		if probe := reconProbeName(&evt); probe != "" && !m.matchesPatterns(scopedPatterns[RuleAgenticReconBurst]) {
			h.addEvent(windowEntry{at: ts, uid: evt.UID, kind: eventKindRecon, label: probe})
			distinct, count := h.reconStats(ts, evt.UID)
			if distinct != nil {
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

		if tool := exploitToolName(&evt); tool != "" && !m.matchesPatterns(scopedPatterns[RuleAgenticExploitLoop]) {
			h.addEvent(windowEntry{at: ts, uid: evt.UID, kind: eventKindExploit, label: tool, target: benignLocalScriptTarget(&evt, tool)})
			count, tools := h.exploitStats(ts, evt.UID)
			if tools != nil {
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
		if evt.RuleID == "" {
			if v := newEvalView(&evt); v.isOffensiveTooling() && !m.matchesPatterns(scopedPatterns[RuleOffensiveTooling]) {
				stages = append(stages, stageVisit{stage: StageOffensiveTool, detail: stageDetail(&evt)})
			}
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

	h := e.lockHost(hostID, ts)
	defer h.mu.Unlock()

	base := models.RuntimeEvent{HostID: hostID, Hostname: hostname, Timestamp: ts, Kind: StageAuthBurst}
	stage := stageVisit{stage: StageAuthBurst, detail: fmt.Sprintf("src_ip=%s failed=%d", srcIP, failedCount)}
	if alert := e.recordStagesLocked(h, []stageVisit{stage}, ts, syntheticEvent(base, ruleCatalog[RuleAgenticAttackChain], ts)); alert != nil {
		return []BehavioralAlert{*alert}
	}
	return nil
}

func (e *BehavioralEngine) lockHost(id string, ts time.Time) *hostBehavior {
	for {
		e.mu.RLock()
		h := e.hosts[id]
		sweep := e.lastSweep.IsZero() || ts.Sub(e.lastSweep) >= time.Second
		e.mu.RUnlock()
		if h == nil || sweep {
			e.mu.Lock()
			if e.hosts == nil {
				e.hosts = make(map[string]*hostBehavior)
			}
			h = e.host(id, ts)
			e.pruneHostsLocked(ts, id)
			e.mu.Unlock()
		}
		h.mu.Lock()
		if h.evicted.Load() {
			h.mu.Unlock()
			continue
		}
		if ts.After(h.lastSeen) {
			h.lastSeen = ts
			h.lastSeenUnix.Store(ts.UnixNano())
		}
		h.prune(h.lastSeen)
		return h
	}
}

func (e *BehavioralEngine) host(hostID string, ts time.Time) *hostBehavior {
	h := e.hosts[hostID]
	if h == nil {
		h = &hostBehavior{
			stages:         make(map[string]stageVisit),
			lastReconAlert: make(map[uint32]time.Time),
			lastExploit:    make(map[uint32]time.Time),
		}
		h.lastSeenUnix.Store(ts.UnixNano())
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

// pruneHostsLocked drops idle hosts and enforces the tracked-host cap without locking per-host mutexes under e.mu.
func (e *BehavioralEngine) pruneHostsLocked(ref time.Time, keepID string) {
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
	for h.count > 0 && h.events[h.head].at.Before(cutoff) {
		h.events[h.head] = windowEntry{}
		h.head = (h.head + 1) % len(h.events)
		h.count--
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
	if !h.reconAlertAllowed(uid, anchor) {
		return nil, 0
	}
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
	if !h.exploitAlertAllowed(uid, anchor) {
		return 0, nil
	}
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
