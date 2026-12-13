package service

import (
	"fmt"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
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
	for _, h := range in.Hosts {
		if h.AwaitingFirstSnapshot() {
			c.AwaitingFirstSnapshot++
			continue
		}
		c.ObservedHosts++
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
		c.RuntimeCaptureDropped += summary.RuntimeEventsDropped
		c.RuntimeDeliveryDropped += summary.RuntimeDeliveryDropped
	}
	c.Reasons = evidenceReasons(c)
	switch {
	case c.ObservedHosts == 0:
		c.Level = models.EvidenceLevelInsufficient
	case c.AnalysisFailed > 0, c.ObservedHosts*2 < c.TotalHosts, c.StaleHosts == c.ObservedHosts, c.CollectorGaps == c.ObservedHosts, len(c.Reasons) >= 3,
		c.AdvisoryStatus == models.AdvisoryStatusDegraded && (c.AnalysisPending > 0 || c.CollectorGaps > 0 || c.StaleHosts > 0):
		c.Level = models.EvidenceLevelLow
	case len(c.Reasons) > 0:
		c.Level = models.EvidenceLevelDegraded
	default:
		c.Level = models.EvidenceLevelHigh
	}
	return c
}

func evidenceReasons(c models.EvidenceConfidence) []string {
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
	if c.RuntimeCaptureDropped > 0 || c.RuntimeDeliveryDropped > 0 {
		reasons = append(reasons, "runtime telemetry dropped events")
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
