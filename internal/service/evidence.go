package service

import (
	"fmt"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/metrics"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	AgentUnchangedSnapshotCeiling       = 30 * time.Minute
	DefaultRuntimeStallThreshold        = 35 * time.Minute
	DefaultDropBurstThreshold     int64 = 100
	DefaultSustainedDropWindows         = 2
)

type EvidenceInput struct {
	Summaries                         map[string]store.HostSnapshotSummary
	Now                               time.Time
	StaleThreshold                    time.Duration
	Hosts                             []models.Host
	Snapshots                         map[string]*models.Snapshot
	JobStats                          models.AnalysisJobStats
	AnalysisPendingOverride           *int
	Advisory                          AdvisoryHealth
	Outbox                            models.DeliveryOutboxStats
	LogUploadPending, LogUploadFailed int
	RuntimeOverseer                   map[string]models.HostRuntimeOverseerStatus
}

func HasCollectorGap(facts models.SnapshotFacts) bool { return store.HasCollectorGap(facts) }

func ComputeEvidenceConfidence(in EvidenceInput) models.EvidenceConfidence {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	if in.StaleThreshold <= 0 {
		in.StaleThreshold = DefaultStaleSnapshotThreshold
	}
	c := models.EvidenceConfidence{
		TotalHosts: len(in.Hosts), AnalysisPending: in.JobStats.Pending + in.JobStats.Running,
		AnalysisFailed: in.JobStats.Failed, OldestPendingSeconds: in.JobStats.OldestPendingSeconds,
		AdvisoryStatus: in.Advisory.Status, AdvisoryLastRefreshAt: in.Advisory.LastRefreshAt, AdvisoryLastError: in.Advisory.LastError,
		OutboxPending: in.Outbox.Pending + in.Outbox.Leased, OutboxDeadLetter: in.Outbox.DeadLetter,
		LogUploadPending: in.LogUploadPending, LogUploadFailed: in.LogUploadFailed,
	}
	if c.AdvisoryStatus == "" {
		c.AdvisoryStatus = models.AdvisoryStatusFresh
	}
	if in.AnalysisPendingOverride != nil {
		c.AnalysisPending = max(c.AnalysisPending, *in.AnalysisPendingOverride)
	}
	var hasActiveRuntimeDrops bool
	for _, h := range in.Hosts {
		if h.AwaitingFirstSnapshot() {
			c.AwaitingFirstSnapshot++
			continue
		}
		c.ObservedHosts++
		st, hasOverseer := in.RuntimeOverseer[h.ID]
		hasOverseerSnapshot := hasOverseer && (st.Active || st.LastObservedAt != nil)
		if hasOverseer {
			if st.RuntimeStalled {
				c.RuntimeStalledHosts++
			}
			if st.RuntimeSustainedDrops {
				c.RuntimeSustainedDropHosts++
			}
			if st.RuntimeSustainedDrops || st.LastEventsDroppedDelta > 0 || st.LastDeliveryDroppedDelta > 0 {
				hasActiveRuntimeDrops = true
			}
		}
		summary := in.Summaries[h.ID]
		if snap := in.Snapshots[h.ID]; snap != nil {
			summary = store.HostSnapshotSummary{LatestCollectedAt: snap.CollectedAt, HasCollectorGap: HasCollectorGap(snap.Facts)}
			if r := snap.Facts.RuntimeSensor; r != nil {
				summary.RuntimeEventsDropped = r.EventsDropped
				summary.RuntimeDeliveryDropped = r.DeliveryDropped
			}
		}
		ts := summary.LatestCollectedAt
		if ts.IsZero() && h.LastSnapshotAt != nil {
			ts = *h.LastSnapshotAt
		}
		if !ts.IsZero() && in.Now.Sub(ts) > in.StaleThreshold {
			c.StaleHosts++
		}
		if summary.HasCollectorGap {
			c.CollectorGaps++
		}
		if !hasOverseerSnapshot && (summary.RuntimeEventsDropped > 0 || summary.RuntimeDeliveryDropped > 0) {
			hasActiveRuntimeDrops = true
		}
		c.RuntimeCaptureDropped += summary.RuntimeEventsDropped
		c.RuntimeDeliveryDropped += summary.RuntimeDeliveryDropped
	}
	c.Reasons = evidenceReasons(c, hasActiveRuntimeDrops)
	switch {
	case c.ObservedHosts == 0:
		c.Level = models.EvidenceLevelInsufficient
	case c.AnalysisFailed > 0, c.ObservedHosts*2 < c.TotalHosts, c.StaleHosts == c.ObservedHosts, c.CollectorGaps == c.ObservedHosts, len(c.Reasons) >= 3,
		c.RuntimeStalledHosts > 0 && c.RuntimeStalledHosts == c.ObservedHosts,
		c.RuntimeSustainedDropHosts > 0 && c.RuntimeSustainedDropHosts == c.ObservedHosts,
		c.AdvisoryStatus == models.AdvisoryStatusDegraded && (c.AnalysisPending > 0 || c.CollectorGaps > 0 || c.StaleHosts > 0):
		c.Level = models.EvidenceLevelLow
	case len(c.Reasons) > 0:
		c.Level = models.EvidenceLevelDegraded
	default:
		c.Level = models.EvidenceLevelHigh
	}
	return c
}

func evidenceReasons(c models.EvidenceConfidence, hasActiveRuntimeDrops bool) []string {
	var reasons []string
	add := func(n int, noun, suffix string) {
		if n <= 0 {
			return
		}
		if n != 1 {
			noun += "s"
		}
		reasons = append(reasons, fmt.Sprintf("%d %s%s", n, noun, suffix))
	}
	if c.TotalHosts == 0 {
		reasons = append(reasons, "no hosts enrolled")
	}
	add(c.AwaitingFirstSnapshot, "host", " awaiting first snapshot")
	if c.StaleHosts == 1 {
		reasons = append(reasons, "1 host has stale snapshots")
	} else if c.StaleHosts > 1 {
		reasons = append(reasons, fmt.Sprintf("%d hosts have stale snapshots", c.StaleHosts))
	}
	if c.CollectorGaps == 1 {
		reasons = append(reasons, "1 host has incomplete collector coverage")
	} else if c.CollectorGaps > 1 {
		reasons = append(reasons, fmt.Sprintf("%d hosts have incomplete collector coverage", c.CollectorGaps))
	}
	add(c.AnalysisPending, "analysis job", " pending")
	add(c.AnalysisFailed, "analysis job", " failed")
	switch c.AdvisoryStatus {
	case models.AdvisoryStatusDegraded:
		reasons = append(reasons, "advisory refresh degraded")
	case models.AdvisoryStatusStale:
		reasons = append(reasons, "advisory data is stale")
	}
	if c.RuntimeSustainedDropHosts > 0 || hasActiveRuntimeDrops {
		reasons = append(reasons, "runtime telemetry dropped events")
	}
	if c.RuntimeStalledHosts == 1 {
		reasons = append(reasons, "1 host has stalled runtime sensor")
	} else if c.RuntimeStalledHosts > 1 {
		reasons = append(reasons, fmt.Sprintf("%d hosts have stalled runtime sensors", c.RuntimeStalledHosts))
	}
	if c.RuntimeSustainedDropHosts == 1 {
		reasons = append(reasons, "1 host has sustained runtime telemetry drops")
	} else if c.RuntimeSustainedDropHosts > 1 {
		reasons = append(reasons, fmt.Sprintf("%d hosts have sustained runtime telemetry drops", c.RuntimeSustainedDropHosts))
	}
	add(c.OutboxDeadLetter, "dead-letter delivery outbox item", "")
	add(c.LogUploadFailed, "failed log upload", "")
	return reasons
}

func ComputePipelineEvidenceLevel(ready bool, jobStats models.AnalysisJobStats, advisoryStatus string, outboxDeadLetter, logUploadFailed int) string {
	if !ready || jobStats.Failed > 0 {
		return models.EvidenceLevelLow
	}
	if jobStats.Pending+jobStats.Running > 0 || advisoryStatus == models.AdvisoryStatusDegraded || advisoryStatus == models.AdvisoryStatusStale || outboxDeadLetter > 0 || logUploadFailed > 0 {
		return models.EvidenceLevelDegraded
	}
	return models.EvidenceLevelHigh
}

type RuntimeOverseerConfig struct {
	StallThreshold       time.Duration
	DropBurstThreshold   int64
	SustainedDropWindows int
}

func DefaultRuntimeOverseerConfig() RuntimeOverseerConfig {
	return RuntimeOverseerConfig{
		StallThreshold:       DefaultRuntimeStallThreshold,
		DropBurstThreshold:   DefaultDropBurstThreshold,
		SustainedDropWindows: DefaultSustainedDropWindows,
	}
}

func (c RuntimeOverseerConfig) withDefaults() RuntimeOverseerConfig {
	d := DefaultRuntimeOverseerConfig()
	if c.StallThreshold <= 0 {
		c.StallThreshold = d.StallThreshold
	}
	if c.DropBurstThreshold <= 0 {
		c.DropBurstThreshold = d.DropBurstThreshold
	}
	if c.SustainedDropWindows <= 0 {
		c.SustainedDropWindows = d.SustainedDropWindows
	}
	return c
}

type runtimeHostOverseerState struct {
	status                      models.HostRuntimeOverseerStatus
	hostStatus                  models.HostStatus
	agentUptimeSeconds          int64
	hasUptime                   bool
	lastHeartbeatAt             *time.Time
	lastRawCollectedAt          *time.Time
	hasBaseline                 bool
	awaitingPostRestartSnapshot bool
}

type RuntimeWatchdogOverseer struct {
	mu      sync.RWMutex
	cfg     RuntimeOverseerConfig
	states  map[string]map[string]*runtimeHostOverseerState
	metrics *metrics.Registry
}

func NewRuntimeWatchdogOverseer(cfg RuntimeOverseerConfig, regs ...*metrics.Registry) *RuntimeWatchdogOverseer {
	o := &RuntimeWatchdogOverseer{
		cfg:    cfg.withDefaults(),
		states: make(map[string]map[string]*runtimeHostOverseerState),
	}
	if len(regs) > 0 {
		o.metrics = regs[0]
	}
	return o
}

func (o *RuntimeWatchdogOverseer) SetMetrics(reg *metrics.Registry) {
	o.mu.Lock()
	o.metrics = reg
	o.syncCurrentMetricsLocked()
	o.mu.Unlock()
}

func timePtr(t time.Time) *time.Time {
	c := t
	return &c
}

func (o *RuntimeWatchdogOverseer) signalLocked(signal string) {
	if o.metrics != nil {
		o.metrics.IncRuntimeOverseerSignal(signal)
	}
}

func (o *RuntimeWatchdogOverseer) syncCurrentMetricsLocked() {
	if o.metrics == nil {
		return
	}
	stalled, sustained := 0, 0
	for _, ws := range o.states {
		for _, st := range ws {
			if st.status.RuntimeStalled {
				stalled++
			}
			if st.status.RuntimeSustainedDrops {
				sustained++
			}
		}
	}
	o.metrics.SetRuntimeOverseerHosts(stalled, sustained)
}

func (o *RuntimeWatchdogOverseer) stateLocked(workspaceID, hostID string) *runtimeHostOverseerState {
	ws := o.states[workspaceID]
	if ws == nil {
		ws = make(map[string]*runtimeHostOverseerState)
		o.states[workspaceID] = ws
	}
	st := ws[hostID]
	if st == nil {
		st = &runtimeHostOverseerState{hostStatus: models.HostStatusOnline}
		ws[hostID] = st
	}
	return st
}

func (o *RuntimeWatchdogOverseer) ObserveSnapshot(workspaceID, hostID string, collectedAt time.Time, agentUptimeSeconds int64, sensor *models.RuntimeSensorStatus) {
	o.ObserveSnapshotWithRawCollectedAt(workspaceID, hostID, collectedAt, collectedAt, agentUptimeSeconds, sensor)
}

func (o *RuntimeWatchdogOverseer) ObserveSnapshotWithRawCollectedAt(workspaceID, hostID string, collectedAt, rawCollectedAt time.Time, agentUptimeSeconds int64, sensor *models.RuntimeSensorStatus) {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := o.stateLocked(workspaceID, hostID)
	// Ignore retried duplicate or out-of-order older snapshots before mutating baseline state.
	if st.status.LastObservedAt != nil && !collectedAt.After(*st.status.LastObservedAt) {
		return
	}
	if st.lastRawCollectedAt != nil && !rawCollectedAt.IsZero() && !rawCollectedAt.After(*st.lastRawCollectedAt) {
		return
	}
	st.hostStatus = models.HostStatusOnline
	st.status.LastObservedAt = timePtr(collectedAt)
	if !rawCollectedAt.IsZero() {
		st.lastRawCollectedAt = timePtr(rawCollectedAt)
	}
	if sensor == nil || !sensor.Enabled || !sensor.Active {
		st.status.Active = false
		st.status.RuntimeStalled = false
		st.status.RuntimeSustainedDrops = false
		st.status.SustainedDropWindows = 0
		st.status.LastEventsCapturedDelta = 0
		st.status.LastEventsDroppedDelta = 0
		st.status.LastDeliveryDroppedDelta = 0
		st.hasBaseline = false
		st.awaitingPostRestartSnapshot = false
		o.syncCurrentMetricsLocked()
		return
	}
	st.status.Active = true
	currCap, currDrop, currDeliv := sensor.EventsCaptured, sensor.EventsDropped, sensor.DeliveryDropped
	if !st.hasBaseline || st.awaitingPostRestartSnapshot {
		st.hasBaseline = true
		st.awaitingPostRestartSnapshot = false
		st.status.RuntimeStalled = false
		st.status.RuntimeSustainedDrops = false
		st.applyBaselineLocked(collectedAt, currCap, currDrop, currDeliv)
		if currDrop+currDeliv >= o.cfg.DropBurstThreshold {
			st.status.RuntimeSustainedDrops = true
			st.status.SustainedDropWindows = 1
			o.signalLocked("sustained_drops")
		}
		if agentUptimeSeconds > 0 {
			st.agentUptimeSeconds = agentUptimeSeconds
			st.hasUptime = true
		}
		o.syncCurrentMetricsLocked()
		return
	}
	counterReset := currCap < st.status.EventsCaptured || currDrop < st.status.EventsDropped || currDeliv < st.status.DeliveryDropped
	uptimeReset := agentUptimeSeconds > 0 && st.hasUptime && agentUptimeSeconds < st.agentUptimeSeconds
	if counterReset || uptimeReset {
		st.status.CounterResets++
		st.status.LastResetAt = timePtr(collectedAt)
		st.status.RuntimeStalled = false
		st.status.RuntimeSustainedDrops = false
		st.applyBaselineLocked(collectedAt, currCap, currDrop, currDeliv)
		o.signalLocked("counter_reset")
		if currDrop+currDeliv >= o.cfg.DropBurstThreshold {
			st.status.RuntimeSustainedDrops = true
			st.status.SustainedDropWindows = 1
			o.signalLocked("sustained_drops")
		}
		if agentUptimeSeconds > 0 {
			st.agentUptimeSeconds = agentUptimeSeconds
			st.hasUptime = true
		} else {
			// Clear stale pre-restart uptime so the next post-restart heartbeat does not double-reset.
			st.agentUptimeSeconds = 0
			st.hasUptime = false
		}
		o.syncCurrentMetricsLocked()
		return
	}
	capDelta := currCap - st.status.EventsCaptured
	dropDelta := currDrop - st.status.EventsDropped
	delivDelta := currDeliv - st.status.DeliveryDropped
	st.status.LastEventsCapturedDelta = capDelta
	st.status.LastEventsDroppedDelta = dropDelta
	st.status.LastDeliveryDroppedDelta = delivDelta
	if capDelta > 0 {
		if st.status.LastProgressAt == nil || collectedAt.After(*st.status.LastProgressAt) {
			st.status.LastProgressAt = timePtr(collectedAt)
		}
		st.status.RuntimeStalled = false
	}
	if dropDelta > 0 || delivDelta > 0 {
		st.status.SustainedDropWindows++
		if dropDelta+delivDelta >= o.cfg.DropBurstThreshold || st.status.SustainedDropWindows >= o.cfg.SustainedDropWindows {
			if !st.status.RuntimeSustainedDrops {
				st.status.RuntimeSustainedDrops = true
				o.signalLocked("sustained_drops")
			}
		}
	} else {
		st.status.SustainedDropWindows = 0
		st.status.RuntimeSustainedDrops = false
	}
	st.status.EventsCaptured = currCap
	st.status.EventsDropped = currDrop
	st.status.DeliveryDropped = currDeliv
	if agentUptimeSeconds > 0 {
		st.agentUptimeSeconds = agentUptimeSeconds
		st.hasUptime = true
	}
	o.evaluateLocked(st, st.hostStatus, collectedAt)
	o.syncCurrentMetricsLocked()
}

func (st *runtimeHostOverseerState) applyBaselineLocked(at time.Time, captured, dropped, deliveryDropped int64) {
	st.status.EventsCaptured = captured
	st.status.EventsDropped = dropped
	st.status.DeliveryDropped = deliveryDropped
	st.status.LastEventsCapturedDelta = 0
	st.status.LastEventsDroppedDelta = 0
	st.status.LastDeliveryDroppedDelta = 0
	st.status.SustainedDropWindows = 0
	st.status.LastProgressAt = timePtr(at)
}

func (o *RuntimeWatchdogOverseer) ObserveHeartbeat(workspaceID, hostID string, at time.Time, agentUptimeSeconds int64) {
	var ptr *int64
	if agentUptimeSeconds > 0 {
		u := agentUptimeSeconds
		ptr = &u
	}
	o.ObserveHeartbeatOptionalUptime(workspaceID, hostID, at, ptr)
}

func (o *RuntimeWatchdogOverseer) ObserveHeartbeatOptionalUptime(workspaceID, hostID string, at time.Time, agentUptimeSeconds *int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := o.stateLocked(workspaceID, hostID)
	st.hostStatus = models.HostStatusOnline
	st.lastHeartbeatAt = timePtr(at)
	if agentUptimeSeconds != nil && *agentUptimeSeconds >= 0 {
		u := *agentUptimeSeconds
		restarted := st.hasUptime && u < st.agentUptimeSeconds
		st.agentUptimeSeconds = u
		st.hasUptime = true
		if restarted && st.status.Active && st.hasBaseline {
			st.status.CounterResets++
			st.status.LastResetAt = timePtr(at)
			bootAt := at.Add(-time.Duration(u) * time.Second)
			postRestartSnapObserved := st.status.LastObservedAt != nil && !st.status.LastObservedAt.Before(bootAt)
			if !postRestartSnapObserved {
				st.status.LastProgressAt = timePtr(at)
				st.status.LastEventsCapturedDelta = 0
				st.status.LastEventsDroppedDelta = 0
				st.status.LastDeliveryDroppedDelta = 0
				st.status.SustainedDropWindows = 0
				st.status.RuntimeSustainedDrops = false
				st.status.RuntimeStalled = false
				st.awaitingPostRestartSnapshot = true
			} else {
				st.status.LastEventsCapturedDelta = 0
				st.status.LastEventsDroppedDelta = 0
				st.status.LastDeliveryDroppedDelta = 0
				st.status.SustainedDropWindows = 0
				st.status.RuntimeSustainedDrops = false
				st.status.RuntimeStalled = false
				if st.status.EventsDropped+st.status.DeliveryDropped >= o.cfg.DropBurstThreshold {
					st.status.RuntimeSustainedDrops = true
					st.status.SustainedDropWindows = 1
					o.signalLocked("sustained_drops")
				}
			}
			o.signalLocked("counter_reset")
		}
	}
	o.evaluateLocked(st, st.hostStatus, at)
	o.syncCurrentMetricsLocked()
}

func (o *RuntimeWatchdogOverseer) evaluateLocked(st *runtimeHostOverseerState, hostStatus models.HostStatus, now time.Time) {
	if hostStatus != "" {
		st.hostStatus = hostStatus
	}
	stalled := st.status.Active && st.hostStatus != models.HostStatusOffline && st.status.LastProgressAt != nil &&
		!st.status.LastProgressAt.IsZero() && now.Sub(*st.status.LastProgressAt) > o.cfg.StallThreshold
	if stalled {
		if !st.status.RuntimeStalled {
			st.status.RuntimeStalled = true
			o.signalLocked("stalled")
		}
		return
	}
	st.status.RuntimeStalled = false
}

func (o *RuntimeWatchdogOverseer) statusLocked(st *runtimeHostOverseerState) models.HostRuntimeOverseerStatus {
	out := st.status
	switch {
	case out.RuntimeStalled:
		out.Reason = "active runtime sensor made no capture progress past cadence stall threshold"
	case out.RuntimeSustainedDrops:
		out.Reason = "runtime telemetry drops sustained above threshold"
	default:
		out.Reason = ""
	}
	return out
}

func (o *RuntimeWatchdogOverseer) EvaluateHost(workspaceID, hostID string, hostStatus models.HostStatus, now time.Time) (models.HostRuntimeOverseerStatus, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	ws := o.states[workspaceID]
	if ws == nil {
		return models.HostRuntimeOverseerStatus{}, false
	}
	st := ws[hostID]
	if st == nil {
		return models.HostRuntimeOverseerStatus{}, false
	}
	o.evaluateLocked(st, hostStatus, now)
	out := o.statusLocked(st)
	o.syncCurrentMetricsLocked()
	return out, true
}

func (o *RuntimeWatchdogOverseer) SnapshotWorkspace(workspaceID string, hosts []models.Host, now time.Time) map[string]models.HostRuntimeOverseerStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make(map[string]models.HostRuntimeOverseerStatus)
	ws := o.states[workspaceID]
	for _, h := range hosts {
		if ws == nil {
			break
		}
		st := ws[h.ID]
		if st == nil {
			continue
		}
		o.evaluateLocked(st, h.Status, now)
		out[h.ID] = o.statusLocked(st)
	}
	o.syncCurrentMetricsLocked()
	return out
}

func (o *RuntimeWatchdogOverseer) DeleteHost(workspaceID, hostID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	ws := o.states[workspaceID]
	if ws == nil {
		return
	}
	delete(ws, hostID)
	if len(ws) == 0 {
		delete(o.states, workspaceID)
	}
	o.syncCurrentMetricsLocked()
}

func (o *RuntimeWatchdogOverseer) DeleteWorkspace(workspaceID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.states, workspaceID)
	o.syncCurrentMetricsLocked()
}
