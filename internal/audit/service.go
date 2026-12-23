package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	DefaultLeaseDuration = time.Minute
	DefaultRetryBackoff  = 5 * time.Second
)

type ServiceOptions struct {
	Store         store.Store
	LogStore      logstore.LogStore
	LeaseDuration time.Duration
	RetryBackoff  time.Duration
	OnOutboxWake  func()
	Now           func() time.Time
}

type Service struct {
	store         store.Store
	logStore      logstore.LogStore
	leaseDuration time.Duration
	retryBackoff  time.Duration
	onOutboxWake  func()
	now           func() time.Time
}

func NewService(opts ServiceOptions) *Service {
	s := &Service{
		store:         opts.Store,
		logStore:      opts.LogStore,
		leaseDuration: opts.LeaseDuration,
		retryBackoff:  opts.RetryBackoff,
		onOutboxWake:  opts.OnOutboxWake,
		now:           opts.Now,
	}
	if s.leaseDuration <= 0 {
		s.leaseDuration = DefaultLeaseDuration
	}
	if s.retryBackoff <= 0 {
		s.retryBackoff = DefaultRetryBackoff
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

type outboxPayload struct {
	ID          string            `json:"id"`
	HostID      string            `json:"host_id,omitempty"`
	Hostname    string            `json:"hostname,omitempty"`
	TimestampMs int64             `json:"timestamp_ms,omitempty"`
	Timestamp   time.Time         `json:"timestamp,omitempty"`
	Source      string            `json:"source,omitempty"`
	Category    string            `json:"category"`
	Severity    models.Severity   `json:"severity"`
	Actor       string            `json:"actor"`
	SrcIP       string            `json:"src_ip,omitempty"`
	Process     string            `json:"process"`
	Message     string            `json:"message"`
	Fields      map[string]string `json:"fields,omitempty"`
}

func PrepareGovernanceAuditEvent(event models.SecurityLogEvent, now time.Time, leaseDuration time.Duration) (models.SecurityLogEvent, store.GovernanceAuditAppendParams, error) {
	event = NormalizeAndScrubEvent(event, now)
	payloadHash, err := ComputePayloadHash(event)
	if err != nil {
		return event, store.GovernanceAuditAppendParams{}, err
	}
	data, err := json.Marshal(outboxPayload{
		ID:          event.ID,
		HostID:      event.HostID,
		Hostname:    event.Hostname,
		TimestampMs: event.Timestamp.UnixMilli(),
		Timestamp:   event.Timestamp,
		Source:      event.Source,
		Category:    event.Category,
		Severity:    event.Severity,
		Actor:       event.Actor,
		SrcIP:       event.SrcIP,
		Process:     event.Process,
		Message:     event.Message,
		Fields:      event.Fields,
	})
	if err != nil {
		return event, store.GovernanceAuditAppendParams{}, err
	}
	if leaseDuration <= 0 {
		leaseDuration = DefaultLeaseDuration
	}
	return event, store.GovernanceAuditAppendParams{
		WorkspaceID:   event.WorkspaceID,
		EventID:       event.ID,
		EventTimeMs:   event.Timestamp.UnixMilli(),
		PayloadHash:   payloadHash,
		OutboxID:      id.New("dlv"),
		PayloadJSON:   string(data),
		LeaseDuration: leaseDuration,
	}, nil
}

func (s *Service) PrepareGovernanceAudit(event models.SecurityLogEvent) (models.SecurityLogEvent, store.GovernanceAuditAppendParams, error) {
	return PrepareGovernanceAuditEvent(event, s.now(), s.leaseDuration)
}

func (s *Service) DeliverRecorded(ctx context.Context, event models.SecurityLogEvent, res *store.GovernanceAuditAppendResult) (*models.GovernanceChainEntry, error) {
	if s == nil || s.logStore == nil || res == nil {
		return nil, nil
	}
	if res.AlreadyDelivered || !res.LeaseAcquired {
		return &res.Entry, nil
	}

	deliverTimeout := min(s.leaseDuration/2, 15*time.Second)
	if deliverTimeout <= 0 {
		deliverTimeout = s.leaseDuration
	}
	deliverCtx, cancelDeliver := context.WithTimeout(context.WithoutCancel(ctx), deliverTimeout)
	defer cancelDeliver()
	appendErr := s.logStore.Append(deliverCtx, event.WorkspaceID, []models.SecurityLogEvent{event})
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if appendErr == nil {
		if err := s.store.MarkDeliverySucceededFenced(saveCtx, res.OutboxID, res.Attempts, s.now()); err != nil && !errors.Is(err, store.ErrNotFound) {
			log.Printf("audit: mark delivery succeeded failed for %s: %v", res.OutboxID, collectors.ScrubSecrets(err.Error()))
		}
		return &res.Entry, nil
	}
	if _, err := s.store.MarkDeliveryRetryOrDeadLetterFenced(saveCtx, res.OutboxID, res.Attempts, collectors.ScrubSecrets(appendErr.Error()), s.now().Add(s.retryBackoff), s.now()); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("audit: schedule delivery retry failed for %s: %v", res.OutboxID, collectors.ScrubSecrets(err.Error()))
	}
	if s.onOutboxWake != nil {
		s.onOutboxWake()
	}
	return &res.Entry, appendErr
}

func (s *Service) Record(ctx context.Context, event models.SecurityLogEvent) (*models.GovernanceChainEntry, error) {
	if s == nil || s.logStore == nil {
		return nil, nil
	}
	if s.store == nil {
		event = NormalizeAndScrubEvent(event, s.now())
		err := s.logStore.Append(ctx, event.WorkspaceID, []models.SecurityLogEvent{event})
		return nil, err
	}
	normEvent, params, err := s.PrepareGovernanceAudit(event)
	if err != nil {
		return nil, err
	}
	params.Now = s.now()
	recordCtx, cancelRecord := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelRecord()
	res, err := s.store.AppendGovernanceAudit(recordCtx, params)
	if err != nil {
		return nil, err
	}
	return s.DeliverRecorded(ctx, normEvent, res)
}

func (s *Service) DeliverOutboxItem(ctx context.Context, item models.DeliveryOutboxItem) error {
	if s == nil || s.logStore == nil {
		return errors.New("audit store unavailable")
	}
	var p outboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
		return err
	}
	if p.ID == "" {
		return errors.New("audit outbox payload missing event id")
	}
	if item.DedupeKey != "audit:"+p.ID {
		return errors.New("audit outbox payload id does not match dedupe key")
	}
	var ts time.Time
	if p.TimestampMs > 0 {
		ts = time.UnixMilli(p.TimestampMs).UTC()
	} else {
		ts = p.Timestamp
	}
	hostname := p.Hostname
	if hostname == "" && p.TimestampMs == 0 {
		hostname = "server"
	}
	source := p.Source
	if source == "" {
		source = "audit"
	}
	var fields map[string]string
	if len(p.Fields) > 0 {
		fields = make(map[string]string, len(p.Fields))
		for k, v := range p.Fields {
			fields[k] = collectors.ScrubSecrets(v)
		}
	}
	event := models.SecurityLogEvent{
		ID:          p.ID,
		WorkspaceID: item.WorkspaceID,
		HostID:      p.HostID,
		Hostname:    hostname,
		Timestamp:   ts,
		Source:      source,
		Category:    p.Category,
		Severity:    p.Severity,
		Actor:       collectors.ScrubSecrets(p.Actor),
		SrcIP:       p.SrcIP,
		Process:     collectors.ScrubSecrets(p.Process),
		Message:     collectors.ScrubSecrets(p.Message),
		Fields:      fields,
	}
	if s.store != nil {
		entry, err := s.store.GetGovernanceChainEntryByEventID(ctx, item.WorkspaceID, event.ID)
		if err == nil {
			payloadHash, herr := ComputePayloadHash(event)
			if herr != nil {
				return herr
			}
			if event.Timestamp.UTC().Nanosecond()%1_000_000 != 0 || event.Timestamp.UTC().UnixMilli() != entry.EventTimeMs || !bytes.Equal(payloadHash[:], entry.PayloadHash) {
				return errors.New("audit outbox payload digest mismatch")
			}
		} else if errors.Is(err, store.ErrNotFound) {
			if p.TimestampMs != 0 || p.Timestamp.IsZero() || item.CreatedAt.IsZero() {
				return errors.New("audit outbox item has no matching governance chain entry")
			}
			snap, snapErr := s.store.GetGovernanceChainSnapshot(ctx, item.WorkspaceID)
			if snapErr != nil {
				return snapErr
			}
			if snap.Meta.ChainEnabledAtMs <= 0 ||
				item.CreatedAt.UTC().UnixMilli() >= snap.Meta.ChainEnabledAtMs ||
				event.Timestamp.UTC().UnixMilli() >= snap.Meta.ChainEnabledAtMs {
				return errors.New("audit outbox item has no matching governance chain entry")
			}
		} else {
			return err
		}
	}
	return s.logStore.Append(ctx, item.WorkspaceID, []models.SecurityLogEvent{event})
}

func (s *Service) RecordPruneBoundary(ctx context.Context, workspaceID string, prunedBefore time.Time, maxThroughSeq ...int64) error {
	if s == nil || s.store == nil || prunedBefore.IsZero() {
		return nil
	}
	maxSeq := int64(-1)
	if len(maxThroughSeq) > 0 {
		maxSeq = maxThroughSeq[0]
	}
	return s.store.RecordGovernancePruneBoundary(ctx, workspaceID, prunedBefore.UTC().UnixMilli(), maxSeq, s.now())
}

func (s *Service) RecordPruneBoundaryAll(ctx context.Context, prunedBefore time.Time) error {
	if s == nil || s.store == nil || prunedBefore.IsZero() {
		return nil
	}
	workspaces, err := s.store.ListGovernanceChainWorkspaceIDs(ctx)
	if err != nil {
		return err
	}
	if len(workspaces) == 0 {
		return s.RecordPruneBoundary(ctx, models.DefaultWorkspaceID, prunedBefore)
	}
	for _, ws := range workspaces {
		if err := s.RecordPruneBoundary(ctx, ws, prunedBefore); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) PruneLogs(ctx context.Context, retentionDays int) (int, error) {
	if s == nil || s.logStore == nil || retentionDays <= 0 {
		return 0, nil
	}
	now := s.now().UTC()
	maxDays := int(now.Sub(time.Unix(0, 0).UTC()) / (24 * time.Hour))
	cutoff := time.Unix(0, 0).UTC()
	if retentionDays < maxDays {
		if s.logStore.Driver() == logstore.DriverClickHouse {
			cutoff = now.AddDate(0, 0, -retentionDays).Truncate(time.Millisecond)
		} else {
			cutoff = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -retentionDays)
		}
	}

	var workspaces []string
	preHeads := map[string]int64{}
	if s.store != nil {
		list, err := s.store.ListGovernanceChainWorkspaceIDs(ctx)
		if err != nil {
			return 0, err
		}
		workspaces = append(workspaces, list...)
		if len(workspaces) == 0 {
			workspaces = []string{models.DefaultWorkspaceID}
		}
		started := make([]string, 0, len(workspaces))
		for _, ws := range workspaces {
			headSeq, err := s.store.BeginGovernancePrune(ctx, ws, now)
			if err != nil {
				rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				for _, startedWS := range started {
					_ = s.store.FinishGovernancePrune(rollbackCtx, startedWS, 0, preHeads[startedWS], false, s.now())
				}
				cancel()
				return 0, err
			}
			preHeads[ws] = headSeq
			started = append(started, ws)
		}
	}

	finish := func(cutoffs map[string]time.Time, fallback time.Time, commitAll, commitPresent bool) error {
		if s.store == nil {
			return nil
		}
		finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		all := append([]string(nil), workspaces...)
		seen := map[string]bool{}
		for _, ws := range all {
			seen[ws] = true
		}
		for ws := range cutoffs {
			if !seen[ws] {
				all = append(all, ws)
				seen[ws] = true
			}
		}
		var errs []error
		for _, ws := range all {
			maxSeq, tracked := preHeads[ws]
			if !tracked {
				maxSeq = -1
			}
			wsCutoff := fallback
			if c, ok := cutoffs[ws]; ok && !c.IsZero() {
				wsCutoff = c
			}
			_, present := cutoffs[ws]
			commit := commitAll || (commitPresent && present)
			if commit && wsCutoff.IsZero() {
				commit = false
			}
			prunedBeforeMs := int64(0)
			if commit && !wsCutoff.IsZero() {
				prunedBeforeMs = wsCutoff.UTC().UnixMilli()
			}
			if err := s.store.FinishGovernancePrune(finishCtx, ws, prunedBeforeMs, maxSeq, commit, s.now()); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}

	if pruner, ok := s.logStore.(logstore.CutoffPruner); ok {
		pruneRes, pruneErr := pruner.PruneBefore(ctx, cutoff)
		fallback := pruneRes.Cutoff
		if fallback.IsZero() {
			fallback = cutoff
		}
		var finishErr error
		if pruneErr == nil {
			finishErr = finish(pruneRes.WorkspaceCutoffs, fallback, true, false)
		} else {
			finishErr = finish(pruneRes.WorkspaceCutoffs, cutoff, false, true)
		}
		if pruneErr != nil {
			return pruneRes.Deleted, pruneErr
		}
		if finishErr != nil {
			return pruneRes.Deleted, finishErr
		}
		return pruneRes.Deleted, nil
	}
	deleted, pruneErr := s.logStore.Prune(ctx, retentionDays)
	if pruneErr == nil {
		if err := finish(nil, cutoff, true, false); err != nil {
			return deleted, err
		}
	} else {
		_ = finish(nil, time.Time{}, false, false)
	}
	return deleted, pruneErr
}
