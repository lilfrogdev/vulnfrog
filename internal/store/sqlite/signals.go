package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

var _ store.SignalReader = (*SQLiteStore)(nil)
var _ store.SignalNotifier = (*SQLiteStore)(nil)

func (s *SQLiteStore) OnSignalCommitted(fn func(store.SignalNotification)) func() {
	if fn == nil {
		return func() {}
	}
	s.signalObserverMu.Lock()
	s.signalObserverSeq++
	observerID := s.signalObserverSeq
	s.signalObservers = append(s.signalObservers, signalObserverEntry{id: observerID, fn: fn})
	s.signalObserverMu.Unlock()
	return func() {
		s.signalObserverMu.Lock()
		defer s.signalObserverMu.Unlock()
		for i, entry := range s.signalObservers {
			if entry.id == observerID {
				s.signalObservers = append(s.signalObservers[:i], s.signalObservers[i+1:]...)
				return
			}
		}
	}
}

func (s *SQLiteStore) notifySignals(notifications []store.SignalNotification) {
	if len(notifications) == 0 {
		return
	}
	s.signalObserverMu.RLock()
	if len(s.signalObservers) == 0 {
		s.signalObserverMu.RUnlock()
		return
	}
	observers := make([]func(store.SignalNotification), len(s.signalObservers))
	for i, entry := range s.signalObservers {
		observers[i] = entry.fn
	}
	s.signalObserverMu.RUnlock()
	for _, fn := range observers {
		for _, notification := range notifications {
			fn(notification)
		}
	}
}

func isKEVText(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return s == "true" || s == "1" || s == "yes" || s == "on"
}

func evidenceBool(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	switch v := evidence[key].(type) {
	case bool:
		return v
	case string:
		return isKEVText(v)
	}
	return false
}

func classifyFindingSignal(f models.Finding, existed bool, prevStatus models.FindingStatus, prevRank int, prevSnapshotID string, prevLastSeen time.Time, prevKEV bool, now time.Time) (string, string, bool) {
	currRank := models.SeverityRank(f.Severity)
	reopened := existed && prevStatus == models.FindingStatusResolved
	switch f.Category {
	case models.CategoryRuntime:
		if currRank < 4 {
			return "", "", false
		}
		switch {
		case !existed:
			return store.SignalKindRuntimeDetected, store.SignalChangeOpened, true
		case reopened:
			return store.SignalKindRuntimeDetected, store.SignalChangeReopened, true
		case currRank > prevRank:
			return store.SignalKindRuntimeDetected, store.SignalChangeEscalated, true
		case !prevLastSeen.IsZero() && !now.Before(prevLastSeen.Add(store.SignalRuntimeRecurrenceQuiet)):
			return store.SignalKindRuntimeDetected, store.SignalChangeRecurring, true
		}
		return "", "", false
	case models.CategoryFIM:
		if currRank < 4 {
			return "", "", false
		}
		if f.RuleID == analyzer.RuleFIMLdSoPreloadPresent {
			switch {
			case !existed:
				return store.SignalKindFIMChanged, store.SignalChangeOpened, true
			case reopened:
				return store.SignalKindFIMChanged, store.SignalChangeReopened, true
			case currRank > prevRank:
				return store.SignalKindFIMChanged, store.SignalChangeEscalated, true
			}
			return "", "", false
		}
		switch {
		case !existed:
			return store.SignalKindFIMChanged, store.SignalChangeOpened, true
		case reopened:
			return store.SignalKindFIMChanged, store.SignalChangeReopened, true
		case currRank > prevRank:
			return store.SignalKindFIMChanged, store.SignalChangeEscalated, true
		case f.SnapshotID != "" && f.SnapshotID != prevSnapshotID:
			return store.SignalKindFIMChanged, store.SignalChangeChanged, true
		}
		return "", "", false
	case models.CategoryToxicCombo:
		if currRank < 4 {
			return "", "", false
		}
		switch {
		case !existed:
			return store.SignalKindAttackPathOpened, store.SignalChangeOpened, true
		case reopened:
			return store.SignalKindAttackPathOpened, store.SignalChangeReopened, true
		}
		return "", "", false
	case models.CategoryCVE:
		currKEV := f.KEV || evidenceBool(f.Evidence, "kev")
		if currKEV {
			switch {
			case !existed:
				return store.SignalKindCVEKEV, store.SignalChangeOpened, true
			case reopened:
				return store.SignalKindCVEKEV, store.SignalChangeReopened, true
			case !prevKEV:
				return store.SignalKindCVEKEV, store.SignalChangeKEVPromoted, true
			}
			return "", "", false
		}
	}
	switch f.Category {
	case models.CategoryRuntime, models.CategoryFIM, models.CategoryToxicCombo, models.CategoryCompliance, models.CategoryLogs:
		return "", "", false
	}
	if currRank < 5 {
		return "", "", false
	}
	switch {
	case !existed:
		return store.SignalKindFindingCritical, store.SignalChangeOpened, true
	case reopened:
		return store.SignalKindFindingCritical, store.SignalChangeReopened, true
	case prevRank < 5:
		return store.SignalKindFindingCritical, store.SignalChangeEscalated, true
	}
	return "", "", false
}

func validSignalCategory(c models.FindingCategory) bool {
	switch c {
	case models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH, models.CategoryFirewall,
		models.CategoryDocker, models.CategoryCVE, models.CategoryTLS, models.CategoryCompliance,
		models.CategoryFIM, models.CategoryLogs, models.CategoryRuntime:
		return true
	}
	return false
}

func validSignalChange(change string) bool {
	switch change {
	case store.SignalChangeOpened, store.SignalChangeReopened, store.SignalChangeEscalated,
		store.SignalChangeChanged, store.SignalChangeRecurring, store.SignalChangeKEVPromoted:
		return true
	}
	return false
}

func emitSignalTx(ctx context.Context, tx sqlTxConn, workspaceID, kind, hostID string, f models.Finding, change string, now time.Time) (int64, error) {
	rank := models.SeverityRank(f.Severity)
	if !validSignalCategory(f.Category) || rank < 1 || rank > 5 || !validSignalChange(change) {
		return 0, nil
	}
	ruleID := ""
	if builtin := strings.TrimSpace(f.RuleID); store.IsBuiltinSignalRuleID(builtin) {
		ruleID = builtin
	}

	var seq int64
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO mcp_signal_heads(workspace_id, kind, head_seq, floor_seq) VALUES(?, ?, 1, 0)
		 ON CONFLICT(workspace_id, kind) DO UPDATE SET head_seq = mcp_signal_heads.head_seq + 1
		 RETURNING head_seq`,
		workspaceID, kind).Scan(&seq); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO mcp_signals(workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		workspaceID, kind, seq, id.New("evt"), formatTime(now.UTC()), hostID, f.ID, string(f.Category), rank, ruleID, change); err != nil {
		return 0, err
	}
	return seq, nil
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func querySignalHead(ctx context.Context, q rowQuerier, workspaceID, kind string) (store.SignalHead, error) {
	head := store.SignalHead{WorkspaceID: workspaceID, Kind: kind}
	err := q.QueryRowContext(ctx,
		`SELECT head_seq, floor_seq FROM mcp_signal_heads WHERE workspace_id = ? AND kind = ?`,
		workspaceID, kind).Scan(&head.HeadSeq, &head.FloorSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return head, nil
	}
	return head, err
}

func (s *SQLiteStore) GetSignalHead(ctx context.Context, workspaceID, kind string) (store.SignalHead, error) {
	return querySignalHead(ctx, s.reader(), workspaceID, kind)
}

func (s *SQLiteStore) PollSignals(ctx context.Context, q store.SignalQuery) (store.SignalPage, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultSignalPollLimit
	}
	if limit > store.MaxSignalPollLimit {
		limit = store.MaxSignalPollLimit
	}
	now := q.Now.UTC()
	if q.Now.IsZero() {
		now = time.Now().UTC()
	}
	afterSeq := int64(0)
	if q.HasCursor {
		afterSeq = q.AfterSeq
	}

	tx, err := s.reader().BeginTx(ctx, nil)
	if err != nil {
		return store.SignalPage{}, err
	}
	defer tx.Rollback()

	head, err := querySignalHead(ctx, tx, q.WorkspaceID, q.Kind)
	if err != nil {
		return store.SignalPage{}, err
	}
	if !q.HasCursor {
		return store.SignalPage{
			Records:   []store.SignalRecord{},
			HeadSeq:   head.HeadSeq,
			FloorSeq:  head.FloorSeq,
			NextSeq:   head.HeadSeq,
			HasMore:   false,
			Truncated: false,
		}, nil
	}
	page := store.SignalPage{
		Records:  []store.SignalRecord{},
		HeadSeq:  head.HeadSeq,
		FloorSeq: head.FloorSeq,
		NextSeq:  afterSeq,
	}
	if afterSeq < head.FloorSeq {
		page.Truncated = true
	}
	if afterSeq > head.HeadSeq {
		page.Truncated = true
		page.NextSeq = head.HeadSeq
		return page, nil
	}
	effectiveHead := head.HeadSeq
	if q.MaxSeq > 0 && effectiveHead > q.MaxSeq {
		effectiveHead = q.MaxSeq
	}
	page.HeadSeq = effectiveHead
	if afterSeq >= effectiveHead {
		page.NextSeq = afterSeq
		return page, nil
	}

	filters := []string{"workspace_id = ?", "kind = ?", "seq > ?"}
	filterArgs := []any{q.WorkspaceID, q.Kind, afterSeq}
	if q.MaxSeq > 0 {
		filters = append(filters, "seq <= ?")
		filterArgs = append(filterArgs, q.MaxSeq)
	}
	if q.HostID != "" {
		filters = append(filters, "host_id = ?")
		filterArgs = append(filterArgs, q.HostID)
	}
	if q.MinSeverityRank > 0 {
		filters = append(filters, "severity_rank >= ?")
		filterArgs = append(filterArgs, q.MinSeverityRank)
	}
	where := strings.Join(filters, " AND ")

	if q.HasMaxAge {
		maxAge := q.MaxAge
		if maxAge < 0 {
			maxAge = 0
		}
		minTime := formatTime(now.Add(-maxAge))
		var stale bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM mcp_signals WHERE `+where+` AND occurred_at < ?)`,
			append(filterArgs, minTime)...).Scan(&stale); err != nil {
			return store.SignalPage{}, err
		}
		if stale {
			page.Truncated = true
		}
		where += " AND occurred_at >= ?"
		filterArgs = append(filterArgs, minTime)
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind
		 FROM mcp_signals WHERE `+where+` ORDER BY seq ASC LIMIT ?`,
		append(filterArgs, limit+1)...)
	if err != nil {
		return store.SignalPage{}, err
	}
	records := make([]store.SignalRecord, 0, limit)
	for rows.Next() {
		var rec store.SignalRecord
		var occurredAt, category string
		if err := rows.Scan(&rec.WorkspaceID, &rec.Kind, &rec.Seq, &rec.EventID, &occurredAt, &rec.HostID, &rec.FindingID, &category, &rec.SeverityRank, &rec.RuleID, &rec.ChangeKind); err != nil {
			rows.Close()
			return store.SignalPage{}, err
		}
		rec.OccurredAt = parseTime(occurredAt)
		rec.Category = models.FindingCategory(category)
		records = append(records, rec)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return store.SignalPage{}, err
	}

	if len(records) > limit {
		page.HasMore = true
		records = records[:limit]
		page.NextSeq = records[limit-1].Seq
	} else {
		page.NextSeq = effectiveHead
		if page.NextSeq < afterSeq {
			page.NextSeq = afterSeq
		}
	}
	page.Records = records
	return page, nil
}

func (s *SQLiteStore) ListWorkspaceSignals(ctx context.Context, q store.WorkspaceSignalQuery) (store.WorkspaceSignalPage, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultSignalPollLimit
	}
	if limit > store.MaxSignalPollLimit {
		limit = store.MaxSignalPollLimit
	}

	tx, err := s.reader().BeginTx(ctx, nil)
	if err != nil {
		return store.WorkspaceSignalPage{}, err
	}
	defer tx.Rollback()

	var afterRowID int64
	rawAfter := strings.TrimSpace(q.AfterID)
	if rawAfter != "" {
		if parsed, perr := strconv.ParseInt(rawAfter, 10, 64); perr == nil {
			if parsed < 0 {
				return store.WorkspaceSignalPage{}, store.ErrNotFound
			}
			afterRowID = parsed
		} else {
			err := tx.QueryRowContext(ctx,
				`SELECT rowid FROM mcp_signals WHERE workspace_id = ? AND event_id = ?`,
				q.WorkspaceID, rawAfter).Scan(&afterRowID)
			if errors.Is(err, sql.ErrNoRows) {
				return store.WorkspaceSignalPage{}, store.ErrNotFound
			}
			if err != nil {
				return store.WorkspaceSignalPage{}, err
			}
		}
	}

	filters := []string{"workspace_id = ?"}
	args := []any{q.WorkspaceID}
	if afterRowID > 0 {
		filters = append(filters, "rowid > ?")
		args = append(args, afterRowID)
	}
	if len(q.Kinds) > 0 {
		for _, k := range q.Kinds {
			args = append(args, k)
		}
		filters = append(filters, "kind IN ("+sqlutil.InPlaceholders(len(q.Kinds))+")")
	}
	if strings.TrimSpace(q.HostID) != "" {
		filters = append(filters, "host_id = ?")
		args = append(args, strings.TrimSpace(q.HostID))
	}
	if q.MinSeverityRank > 0 {
		filters = append(filters, "severity_rank >= ?")
		args = append(args, q.MinSeverityRank)
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT rowid, workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind
		 FROM mcp_signals WHERE `+strings.Join(filters, " AND ")+` ORDER BY rowid ASC LIMIT ?`,
		append(args, limit+1)...)
	if err != nil {
		return store.WorkspaceSignalPage{}, err
	}
	records := make([]store.SignalRecord, 0, limit)
	for rows.Next() {
		var rec store.SignalRecord
		var occurredAt, category string
		if err := rows.Scan(&rec.RowID, &rec.WorkspaceID, &rec.Kind, &rec.Seq, &rec.EventID, &occurredAt, &rec.HostID, &rec.FindingID, &category, &rec.SeverityRank, &rec.RuleID, &rec.ChangeKind); err != nil {
			rows.Close()
			return store.WorkspaceSignalPage{}, err
		}
		rec.OccurredAt = parseTime(occurredAt)
		rec.Category = models.FindingCategory(category)
		records = append(records, rec)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return store.WorkspaceSignalPage{}, err
	}

	page := store.WorkspaceSignalPage{
		Records: records,
	}
	if len(records) > limit {
		page.HasMore = true
		page.Records = records[:limit]
	}
	if len(page.Records) > 0 {
		page.NextAfterID = strconv.FormatInt(page.Records[len(page.Records)-1].RowID, 10)
	} else if afterRowID > 0 {
		page.NextAfterID = strconv.FormatInt(afterRowID, 10)
	}
	return page, nil
}

func (s *SQLiteStore) PruneExpiredSignals(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	var total int64

	expiredBefore := formatTime(now.Add(-store.SignalRetentionDuration))
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := s.pruneSignalExpiredBatch(ctx, expiredBefore)
		if err != nil {
			return total, err
		}
		total += n
		if n < store.SignalPruneBatchSize {
			break
		}
		runtime.Gosched()
	}

	type signalKey struct {
		workspaceID string
		kind        string
	}
	rows, err := s.reader().QueryContext(ctx,
		`SELECT workspace_id, kind FROM mcp_signals GROUP BY workspace_id, kind HAVING COUNT(*) > ?`,
		store.SignalMaxPerWorkspaceKind)
	if err != nil {
		return total, err
	}
	var overCap []signalKey
	for rows.Next() {
		var key signalKey
		if err := rows.Scan(&key.workspaceID, &key.kind); err != nil {
			rows.Close()
			return total, err
		}
		overCap = append(overCap, key)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return total, err
	}

	for _, key := range overCap {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			n, err := s.pruneSignalBelowBatch(ctx, key.workspaceID, key.kind)
			if err != nil {
				return total, err
			}
			total += n
			if n < store.SignalPruneBatchSize {
				break
			}
			runtime.Gosched()
		}
	}

	wsRows, err := s.reader().QueryContext(ctx,
		`SELECT workspace_id FROM mcp_signals GROUP BY workspace_id HAVING COUNT(*) > ?`,
		store.SignalMaxPerWorkspace)
	if err != nil {
		return total, err
	}
	var overWorkspace []string
	for wsRows.Next() {
		var workspaceID string
		if err := wsRows.Scan(&workspaceID); err != nil {
			wsRows.Close()
			return total, err
		}
		overWorkspace = append(overWorkspace, workspaceID)
	}
	wsRows.Close()
	if err := wsRows.Err(); err != nil {
		return total, err
	}
	for _, workspaceID := range overWorkspace {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			n, err := s.pruneSignalWorkspaceBatch(ctx, workspaceID)
			if err != nil {
				return total, err
			}
			total += n
			if n == 0 {
				break
			}
			runtime.Gosched()
		}
	}
	return total, nil
}

func (s *SQLiteStore) pruneSignalExpiredBatch(ctx context.Context, cutoff string) (int64, error) {
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (int64, error) {
		type signalEntry struct {
			rowid       int64
			workspaceID string
			kind        string
			seq         int64
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT rowid, workspace_id, kind, seq FROM mcp_signals WHERE occurred_at < ? ORDER BY occurred_at ASC, rowid ASC LIMIT ?`,
			cutoff, store.SignalPruneBatchSize)
		if err != nil {
			return 0, err
		}
		entries := make([]signalEntry, 0, store.SignalPruneBatchSize)
		for rows.Next() {
			var e signalEntry
			if err := rows.Scan(&e.rowid, &e.workspaceID, &e.kind, &e.seq); err != nil {
				rows.Close()
				return 0, err
			}
			entries = append(entries, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
		if len(entries) == 0 {
			return 0, nil
		}

		rowids := make([]any, len(entries))
		maxSeq := map[signalHeadKey]int64{}
		for i, e := range entries {
			rowids[i] = e.rowid
			key := signalHeadKey{workspaceID: e.workspaceID, kind: e.kind}
			if e.seq > maxSeq[key] {
				maxSeq[key] = e.seq
			}
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM mcp_signals WHERE rowid IN (?`+strings.Repeat(",?", len(rowids)-1)+`)`, rowids...); err != nil {
			return 0, err
		}
		for key, seq := range maxSeq {
			if err := advanceSignalFloorTx(ctx, tx, key.workspaceID, key.kind, seq); err != nil {
				return 0, err
			}
		}
		return int64(len(entries)), nil
	})
}

type signalHeadKey struct {
	workspaceID string
	kind        string
}

func (s *SQLiteStore) pruneSignalBelowBatch(ctx context.Context, workspaceID, kind string) (int64, error) {
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (int64, error) {
		var cutoff int64
		err := tx.QueryRowContext(ctx,
			`SELECT seq FROM mcp_signals WHERE workspace_id = ? AND kind = ? ORDER BY seq DESC LIMIT 1 OFFSET ?`,
			workspaceID, kind, store.SignalMaxPerWorkspaceKind-1).Scan(&cutoff)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT rowid, seq FROM mcp_signals WHERE workspace_id = ? AND kind = ? AND seq < ? ORDER BY seq ASC LIMIT ?`,
			workspaceID, kind, cutoff, store.SignalPruneBatchSize)
		if err != nil {
			return 0, err
		}
		rowids := make([]any, 0, store.SignalPruneBatchSize)
		var maxSeq int64
		for rows.Next() {
			var rowid, seq int64
			if err := rows.Scan(&rowid, &seq); err != nil {
				rows.Close()
				return 0, err
			}
			rowids = append(rowids, rowid)
			if seq > maxSeq {
				maxSeq = seq
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
		if len(rowids) == 0 {
			return 0, nil
		}

		if _, err := tx.ExecContext(ctx,
			`DELETE FROM mcp_signals WHERE rowid IN (?`+strings.Repeat(",?", len(rowids)-1)+`)`, rowids...); err != nil {
			return 0, err
		}
		if err := advanceSignalFloorTx(ctx, tx, workspaceID, kind, maxSeq); err != nil {
			return 0, err
		}
		return int64(len(rowids)), nil
	})
}

func (s *SQLiteStore) pruneSignalWorkspaceBatch(ctx context.Context, workspaceID string) (int64, error) {
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (int64, error) {
		var count int64
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM mcp_signals WHERE workspace_id = ?`, workspaceID).Scan(&count); err != nil {
			return 0, err
		}
		excess := count - int64(store.SignalMaxPerWorkspace)
		if excess <= 0 {
			return 0, nil
		}
		limit := int64(store.SignalPruneBatchSize)
		if excess < limit {
			limit = excess
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT rowid, kind, seq FROM mcp_signals WHERE workspace_id = ? ORDER BY rowid ASC LIMIT ?`,
			workspaceID, limit)
		if err != nil {
			return 0, err
		}
		type entry struct {
			rowid int64
			kind  string
			seq   int64
		}
		entries := make([]entry, 0, limit)
		for rows.Next() {
			var e entry
			if err := rows.Scan(&e.rowid, &e.kind, &e.seq); err != nil {
				rows.Close()
				return 0, err
			}
			entries = append(entries, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
		if len(entries) == 0 {
			return 0, nil
		}

		rowids := make([]any, len(entries))
		maxSeq := map[string]int64{}
		for i, e := range entries {
			rowids[i] = e.rowid
			if e.seq > maxSeq[e.kind] {
				maxSeq[e.kind] = e.seq
			}
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM mcp_signals WHERE rowid IN (?`+strings.Repeat(",?", len(rowids)-1)+`)`, rowids...); err != nil {
			return 0, err
		}
		for kind, seq := range maxSeq {
			if err := advanceSignalFloorTx(ctx, tx, workspaceID, kind, seq); err != nil {
				return 0, err
			}
		}
		return int64(len(rowids)), nil
	})
}

func advanceSignalFloorTx(ctx context.Context, tx sqlTxConn, workspaceID, kind string, seq int64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE mcp_signal_heads SET floor_seq = MAX(floor_seq, ?) WHERE workspace_id = ? AND kind = ?`,
		seq, workspaceID, kind)
	return err
}
