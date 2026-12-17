package audit

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	verifyLogPageLimit     = 2000
	verifyLogPageCap       = 5000
	verifyChainPageLimit   = 1000
	verifyMaxIssues        = 100
	verifyMaxScannedEvents = 500_000
)

type VerifyOptions struct {
	Checkpoint *models.AuditCheckpoint
}

type scannedAuditDigest struct {
	timeNs            int64
	payloadHash       [32]byte
	workspaceMismatch bool
}

var errVerifyScanCap = errors.New("verify log scan cap reached")

func (s *Service) Verify(ctx context.Context, workspaceID string, opts VerifyOptions) (models.AuditVerifyResult, error) {
	for attempt := 0; attempt < 2; attempt++ {
		res, overlap, err := s.verifyOnce(ctx, workspaceID, opts, attempt == 1)
		if err != nil || !overlap {
			return res, err
		}
		if attempt == 0 {
			timer := time.NewTimer(15 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return res, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return models.AuditVerifyResult{}, nil
}

func (s *Service) verifyOnce(ctx context.Context, workspaceID string, opts VerifyOptions, lastAttempt bool) (models.AuditVerifyResult, bool, error) {
	res := models.AuditVerifyResult{
		WorkspaceID: workspaceID,
		Issues:      []models.AuditVerifyIssue{},
		VerifiedAt:  s.now(),
		Checkpoint:  models.AuditCheckpoint{WorkspaceID: workspaceID},
	}
	if s.logStore != nil {
		res.LogDriver = s.logStore.Driver()
	} else {
		res.LogDriver = "none"
	}
	if s.store == nil || s.logStore == nil {
		res.Status = models.AuditVerifyStatusInconclusive
		res.Valid = false
		res.Inconclusive = true
		if s.store == nil {
			res.Warnings = append(res.Warnings, "store unavailable")
		}
		if s.logStore == nil {
			res.Warnings = append(res.Warnings, "log store unavailable")
		}
		return res, false, nil
	}

	snap, err := s.store.GetGovernanceChainSnapshot(ctx, workspaceID)
	if err != nil {
		return res, false, err
	}
	res.HeadSeq = snap.HeadSeq
	if snap.Meta.ChainEnabledAtMs > 0 {
		t := time.UnixMilli(snap.Meta.ChainEnabledAtMs).UTC()
		res.ChainEnabledAt = &t
	}
	if snap.Meta.PrunedBeforeMs > 0 {
		t := time.UnixMilli(snap.Meta.PrunedBeforeMs).UTC()
		res.PrunedBefore = &t
	}

	totalIssues := 0
	addIssue := func(issue models.AuditVerifyIssue) {
		totalIssues++
		if len(res.Issues) < verifyMaxIssues {
			res.Issues = append(res.Issues, issue)
		}
	}

	partialScan := false
	logEvents := make(map[string]scannedAuditDigest)
	handleEvent := func(ev models.SecurityLogEvent) error {
		evTimeNs := ev.Timestamp.UTC().UnixNano()
		evPayloadHash, err := ComputePayloadHash(ev)
		if err != nil {
			return err
		}
		wsMismatch := ev.WorkspaceID != workspaceID
		if existing, ok := logEvents[ev.ID]; ok {
			if existing.timeNs == evTimeNs &&
				existing.payloadHash == evPayloadHash &&
				existing.workspaceMismatch == wsMismatch {
				return nil
			}
			addIssue(models.AuditVerifyIssue{
				Kind:    "duplicate_conflict",
				EventID: ev.ID,
				Detail:  "conflicting duplicate audit event in log store",
			})
			return nil
		}
		if len(logEvents) >= verifyMaxScannedEvents {
			partialScan = true
			res.Warnings = append(res.Warnings, "audit verification reached scanned event cap")
			return errVerifyScanCap
		}
		if wsMismatch {
			addIssue(models.AuditVerifyIssue{
				Kind:    "workspace_mismatch",
				EventID: ev.ID,
				Detail:  fmt.Sprintf("log event workspace_id %q does not match %q", ev.WorkspaceID, workspaceID),
			})
		}
		logEvents[ev.ID] = scannedAuditDigest{
			timeNs:            evTimeNs,
			payloadHash:       evPayloadHash,
			workspaceMismatch: wsMismatch,
		}
		return nil
	}

	if scanner, ok := s.logStore.(logstore.AuditScanner); ok {
		partial, warnings, err := scanner.ScanAuditEvents(ctx, workspaceID, handleEvent)
		if err != nil && !errors.Is(err, errVerifyScanCap) {
			return res, false, err
		}
		if partial {
			partialScan = true
			res.Warnings = append(res.Warnings, warnings...)
		}
	} else {
		cursor := ""
		pages := 0
		for {
			page, err := s.logStore.Query(ctx, workspaceID, models.LogQuery{
				Source: "audit",
				Limit:  verifyLogPageLimit,
				Cursor: cursor,
			})
			if err != nil {
				return res, false, err
			}
			pages++
			if page.Partial {
				partialScan = true
				res.Warnings = append(res.Warnings, page.Warnings...)
			}
			stop := false
			for _, ev := range page.Events {
				if err := handleEvent(ev); err != nil {
					if errors.Is(err, errVerifyScanCap) {
						stop = true
						break
					}
					return res, false, err
				}
			}
			if stop || !page.Truncated {
				break
			}
			if page.NextCursor == "" || page.NextCursor == cursor || pages >= verifyLogPageCap {
				partialScan = true
				res.Warnings = append(res.Warnings, "audit log scan truncated without advancing cursor")
				break
			}
			cursor = page.NextCursor
		}
	}

	snapAfter, err := s.store.GetGovernanceChainSnapshot(ctx, workspaceID)
	if err != nil {
		return res, false, err
	}
	checkNow := s.now()
	pruneOverlap := pruneMetaActive(snap.Meta, res.VerifiedAt) || pruneMetaActive(snapAfter.Meta, checkNow) ||
		snapAfter.Meta.PrunedBeforeMs != snap.Meta.PrunedBeforeMs ||
		snapAfter.Meta.PrunedThroughSeq != snap.Meta.PrunedThroughSeq ||
		snapAfter.Meta.PrunedAtMs != snap.Meta.PrunedAtMs
	if pruneOverlap {
		if !lastAttempt {
			return res, true, nil
		}
		partialScan = true
		res.Warnings = append(res.Warnings, "concurrent log retention prune overlapped verification")
	}

	expectedSeq := int64(1)
	expectedPrev := GenesisPrevHash
	var headHash [32]byte
	var checkpointEntryHash []byte
	checkpointFound := false

	afterSeq := int64(0)
	for afterSeq < snap.HeadSeq {
		rows, err := s.store.ListGovernanceChainPage(ctx, workspaceID, afterSeq, snap.HeadSeq, verifyChainPageLimit)
		if err != nil {
			return res, false, err
		}
		if len(rows) == 0 {
			break
		}
		advanced := false
		for _, row := range rows {
			if row.Seq > afterSeq {
				afterSeq = row.Seq
				advanced = true
			}
			if row.Seq != expectedSeq {
				addIssue(models.AuditVerifyIssue{
					Kind:   "seq_gap",
					Seq:    row.Seq,
					Detail: fmt.Sprintf("expected sequence %d, got %d", expectedSeq, row.Seq),
				})
			}
			if len(row.PayloadHash) != 32 || len(row.PrevHash) != 32 || len(row.EntryHash) != 32 {
				addIssue(models.AuditVerifyIssue{
					Kind:    "invalid_hash_length",
					Seq:     row.Seq,
					EventID: row.EventID,
					Detail:  "chain row hash field is not 32 bytes",
				})
			}
			if !bytes.Equal(row.PrevHash, expectedPrev[:]) {
				addIssue(models.AuditVerifyIssue{
					Kind:    "prev_hash_mismatch",
					Seq:     row.Seq,
					EventID: row.EventID,
					Detail:  "previous hash does not match chain head",
				})
			}
			var payloadHash32, prevHash32 [32]byte
			copy(payloadHash32[:], row.PayloadHash)
			copy(prevHash32[:], row.PrevHash)
			wantEntry := ComputeEntryHash(workspaceID, row.Seq, prevHash32, row.EventID, row.EventTimeMs, payloadHash32)
			if !bytes.Equal(row.EntryHash, wantEntry[:]) {
				addIssue(models.AuditVerifyIssue{
					Kind:    "entry_hash_mismatch",
					Seq:     row.Seq,
					EventID: row.EventID,
					Detail:  "recomputed entry hash does not match stored hash",
				})
			}
			if opts.Checkpoint != nil && row.Seq == opts.Checkpoint.Seq {
				checkpointEntryHash = append([]byte(nil), row.EntryHash...)
				checkpointFound = true
			}

			if ev, ok := logEvents[row.EventID]; ok {
				delete(logEvents, row.EventID)
				evTime := time.Unix(0, ev.timeNs).UTC()
				switch {
				case ev.workspaceMismatch:
				case evTime.Nanosecond()%1_000_000 != 0 || evTime.UnixMilli() != row.EventTimeMs:
					addIssue(models.AuditVerifyIssue{
						Kind:    "timestamp_mismatch",
						Seq:     row.Seq,
						EventID: row.EventID,
						Detail:  "log event timestamp does not match chain timestamp",
					})
				case !bytes.Equal(ev.payloadHash[:], row.PayloadHash):
					addIssue(models.AuditVerifyIssue{
						Kind:    "payload_hash_mismatch",
						Seq:     row.Seq,
						EventID: row.EventID,
						Detail:  "log event payload digest does not match chain payload hash",
					})
				default:
					res.VerifiedCount++
				}
			} else {
				status := snap.ActiveOutbox[row.EventID]
				switch status {
				case models.DeliveryStatusPending, models.DeliveryStatusLeased:
					res.PendingDeliveryCount++
				case models.DeliveryStatusDeadLetter:
					res.DeadLetterCount++
				default:
					if snap.Meta.PrunedBeforeMs > 0 &&
						row.EventTimeMs < snap.Meta.PrunedBeforeMs &&
						row.Seq <= snap.Meta.PrunedThroughSeq {
						res.PrunedCount++
					} else if !partialScan {
						addIssue(models.AuditVerifyIssue{
							Kind:    "missing_event",
							Seq:     row.Seq,
							EventID: row.EventID,
							Detail:  "chained audit event is missing from log store",
						})
					}
				}
			}

			copy(expectedPrev[:], row.EntryHash)
			copy(headHash[:], row.EntryHash)
			expectedSeq = row.Seq + 1
		}
		if !advanced {
			break
		}
	}
	if expectedSeq-1 != snap.HeadSeq {
		addIssue(models.AuditVerifyIssue{
			Kind:   "seq_gap",
			Seq:    expectedSeq,
			Detail: fmt.Sprintf("chain contains through sequence %d, snapshot head is %d", expectedSeq-1, snap.HeadSeq),
		})
	}
	if snap.HeadSeq > 0 && expectedSeq-1 == snap.HeadSeq {
		res.Checkpoint = models.AuditCheckpoint{
			WorkspaceID: workspaceID,
			Seq:         snap.HeadSeq,
			HeadHash:    hex.EncodeToString(headHash[:]),
		}
	}

	unmatchedIDs := make([]string, 0, len(logEvents))
	for id := range logEvents {
		unmatchedIDs = append(unmatchedIDs, id)
	}
	laterSeqs := map[string]int64{}
	if len(unmatchedIDs) > 0 {
		laterSeqs, err = s.store.LookupGovernanceChainSeqsByEventIDs(ctx, workspaceID, unmatchedIDs)
		if err != nil {
			return res, false, err
		}
	}
	sort.Slice(unmatchedIDs, func(i, j int) bool {
		a := logEvents[unmatchedIDs[i]]
		b := logEvents[unmatchedIDs[j]]
		if a.timeNs != b.timeNs {
			return a.timeNs < b.timeNs
		}
		return unmatchedIDs[i] < unmatchedIDs[j]
	})
	for _, id := range unmatchedIDs {
		ev := logEvents[id]
		if seq, ok := laterSeqs[id]; ok && seq > snap.HeadSeq {
			continue
		}
		if snap.Meta.ChainEnabledAtMs > 0 && time.Unix(0, ev.timeNs).UTC().UnixMilli() < snap.Meta.ChainEnabledAtMs {
			res.LegacyUnverifiedCount++
			continue
		}
		addIssue(models.AuditVerifyIssue{
			Kind:    "unchained_event",
			EventID: id,
			Detail:  "audit event in log store is not present in governance chain",
		})
	}

	if opts.Checkpoint != nil {
		matched := false
		switch {
		case opts.Checkpoint.WorkspaceID != "" && opts.Checkpoint.WorkspaceID != workspaceID:
			addIssue(models.AuditVerifyIssue{
				Kind:   "checkpoint_workspace_mismatch",
				Detail: "checkpoint workspace id does not match verified workspace",
			})
		case opts.Checkpoint.Seq > snap.HeadSeq:
			addIssue(models.AuditVerifyIssue{
				Kind:   "checkpoint_truncated",
				Seq:    opts.Checkpoint.Seq,
				Detail: "checkpoint sequence is beyond current chain head",
			})
		case !checkpointFound || !strings.EqualFold(hex.EncodeToString(checkpointEntryHash), opts.Checkpoint.HeadHash):
			addIssue(models.AuditVerifyIssue{
				Kind:   "checkpoint_hash_mismatch",
				Seq:    opts.Checkpoint.Seq,
				Detail: "checkpoint head hash does not match chain entry",
			})
		default:
			matched = true
		}
		res.CheckpointVerified = &matched
	}

	if totalIssues > verifyMaxIssues {
		res.Warnings = append(res.Warnings, fmt.Sprintf("audit verification recorded %d issues; showing first %d", totalIssues, verifyMaxIssues))
	}
	if res.LogDriver == logstore.DriverS3Parquet {
		res.Warnings = append(res.Warnings, "s3_parquet verification covers the local query mirror")
	}
	if res.PendingDeliveryCount > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%d audit events are pending log delivery", res.PendingDeliveryCount))
	}
	if res.DeadLetterCount > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%d audit events are dead-lettered and not yet delivered", res.DeadLetterCount))
	}
	if res.LegacyUnverifiedCount > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%d pre-upgrade audit events are outside the governance chain", res.LegacyUnverifiedCount))
	}

	switch {
	case totalIssues > 0:
		res.Status = models.AuditVerifyStatusTampered
		res.Valid = false
	case partialScan:
		res.Status = models.AuditVerifyStatusInconclusive
		res.Valid = false
		res.Inconclusive = true
	default:
		res.Status = models.AuditVerifyStatusValid
		res.Valid = true
	}
	return res, false, nil
}

func pruneMetaActive(meta models.GovernanceChainMeta, now time.Time) bool {
	if !meta.PruneActive || meta.PruneStartedAtMs <= 0 {
		return false
	}
	return now.UTC().UnixMilli()-meta.PruneStartedAtMs < store.GovernancePruneLeaseTTL.Milliseconds()
}
