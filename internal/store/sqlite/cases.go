package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

const caseSelectColumns = `c.workspace_id, c.id, c.host_id, COALESCE(h.hostname, ''), c.case_key, c.episode, c.kind, c.target_json, c.state, c.severity, c.version, c.member_hash, c.created_ms, c.updated_ms, c.last_seen_ms, c.acknowledged_by, c.acknowledged_ms, c.active_change_id, c.blocked_reason, c.accepted_until_ms, c.resolution_kind, c.resolution_reason, c.closed_ms, c.detached_ms, c.delivery_state_json, c.open_notified, c.open_notified_severity, (SELECT COUNT(*) FROM case_findings cf WHERE cf.workspace_id = c.workspace_id AND cf.case_id = c.id AND cf.active = 1), c.route_inputs_hash`

const caseSelectFrom = ` FROM cases c LEFT JOIN hosts h ON h.workspace_id = c.workspace_id AND h.id = c.host_id`

const caseSelectPageFrom = ` FROM page p CROSS JOIN cases c ON c.workspace_id = p.workspace_id AND c.id = p.id LEFT JOIN hosts h ON h.workspace_id = c.workspace_id AND h.id = c.host_id`

const caseFindingColumns = `workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active, evidence_hash`

func listCaseFindingsByCaseIDsQuery(activeOnly bool) string {
	query := `SELECT ` + caseFindingColumns + ` FROM json_each(?) req CROSS JOIN case_findings cf ON cf.workspace_id = ? AND cf.case_id = req.value`
	if activeOnly {
		query += ` WHERE cf.active = 1`
	}
	return query + ` ORDER BY cf.case_id ASC, cf.first_seen_ms ASC, cf.finding_id ASC`
}

const listCaseFindingCategoriesQuery = `SELECT cf.case_id, cf.finding_id, cf.active, cf.category, f.id IS NOT NULL, COALESCE(f.category, '')
 FROM json_each(?) req
 CROSS JOIN case_findings cf ON cf.workspace_id = ? AND cf.case_id = req.value
 LEFT JOIN findings f ON f.workspace_id = cf.workspace_id AND f.id = cf.finding_id
 ORDER BY cf.case_id ASC, cf.first_seen_ms ASC, cf.finding_id ASC`

func caseNowMs(nowMs int64) int64 {
	if nowMs > 0 {
		return nowMs
	}
	return time.Now().UTC().UnixMilli()
}

func nullableString(v string) any {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return v
}

func nullableInt64Ptr(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	out := v.Int64
	return &out
}

func scanCase(row rowScanner) (models.Case, error) {
	var c models.Case
	var hostname, kind, targetJSON, state, severity, deliveryJSON, openNotifiedSeverity string
	var caseKey, memberHash []byte
	var ackBy, activeChange, blockedReason, resKind, resReason sql.NullString
	var ackMs, acceptedUntil, closedMs, detachedMs sql.NullInt64
	err := row.Scan(&c.WorkspaceID, &c.ID, &c.HostID, &hostname, &caseKey, &c.Episode, &kind, &targetJSON, &state, &severity,
		&c.Version, &memberHash, &c.CreatedMs, &c.UpdatedMs, &c.LastSeenMs, &ackBy, &ackMs, &activeChange, &blockedReason,
		&acceptedUntil, &resKind, &resReason, &closedMs, &detachedMs, &deliveryJSON, &c.OpenNotified, &openNotifiedSeverity, &c.ActiveFindingCount, &c.RouteInputsHash)
	if err != nil {
		return c, err
	}
	c.Hostname = hostname
	c.CaseKey = caseKey
	c.CaseKeyHex = hex.EncodeToString(caseKey)
	c.Kind = models.CaseKind(kind)
	c.TargetJSON = targetJSON
	_ = json.Unmarshal([]byte(targetJSON), &c.Target)
	c.State = models.CaseState(state)
	c.Severity = models.Severity(severity)
	c.OpenNotifiedSeverity = models.Severity(openNotifiedSeverity)
	c.MemberHash = memberHash
	c.MemberHashHex = hex.EncodeToString(memberHash)
	c.AcknowledgedBy = ackBy.String
	c.AcknowledgedMs = nullInt64Ptr(ackMs)
	c.ActiveChangeID = activeChange.String
	c.BlockedReason = blockedReason.String
	c.AcceptedUntilMs = nullInt64Ptr(acceptedUntil)
	c.ResolutionKind = resKind.String
	c.ResolutionReason = resReason.String
	c.ClosedMs = nullInt64Ptr(closedMs)
	c.DetachedMs = nullInt64Ptr(detachedMs)
	c.DeliveryStateJSON = deliveryJSON
	var states map[string]models.CaseChannelDeliveryState
	if deliveryJSON != "" {
		_ = json.Unmarshal([]byte(deliveryJSON), &states)
	}
	if states == nil {
		states = map[string]models.CaseChannelDeliveryState{}
	}
	c.DeliveryState = states
	return c, nil
}

func loadCaseByIDTx(ctx context.Context, q rowQuerier, workspaceID, caseID string) (models.Case, error) {
	c, err := scanCase(q.QueryRowContext(ctx,
		`SELECT `+caseSelectColumns+caseSelectFrom+` WHERE c.workspace_id = ? AND c.id = ?`, workspaceID, caseID))
	if errors.Is(err, sql.ErrNoRows) {
		return c, store.ErrNotFound
	}
	return c, err
}

func (s *SQLiteStore) GetCase(ctx context.Context, workspaceID, caseID string) (*models.Case, error) {
	c, err := loadCaseByIDTx(ctx, s.reader(), workspaceID, caseID)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func listCasesQuery(workspaceID string, filter store.CaseFilter, cursorUpdatedMs int64, cursorID string) (string, []any) {
	where := ""
	var filterArgs []any
	if filter.HostID != "" {
		where += ` AND c.host_id = ?`
		filterArgs = append(filterArgs, filter.HostID)
	}
	if filter.State != "" {
		where += ` AND c.state = ?`
		filterArgs = append(filterArgs, string(filter.State))
	}
	if len(filter.States) > 0 {
		for _, st := range filter.States {
			filterArgs = append(filterArgs, string(st))
		}
		where += ` AND c.state IN (` + sqlutil.InPlaceholders(len(filter.States)) + `)`
	}
	if filter.Kind != "" {
		where += ` AND c.kind = ?`
		filterArgs = append(filterArgs, string(filter.Kind))
	}
	if filter.Severity != "" {
		where += ` AND c.severity = ?`
		filterArgs = append(filterArgs, string(filter.Severity))
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if filter.OrderByID {
		if filter.Cursor != "" {
			where, filterArgs = where+` AND c.id > ?`, append(filterArgs, filter.Cursor)
		}
		return `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = ?` + where + ` ORDER BY c.id ASC LIMIT ?`, append(append([]any{workspaceID}, filterArgs...), limit)
	}
	if filter.Cursor == "" {
		query := `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = ?` + where +
			` ORDER BY c.updated_ms DESC, c.id ASC LIMIT ?`
		args := append([]any{workspaceID}, filterArgs...)
		args = append(args, limit)
		return query, args
	}
	query := `WITH page(workspace_id, id, updated_ms) AS (
		SELECT workspace_id, id, updated_ms FROM (
			SELECT c.workspace_id, c.id, c.updated_ms FROM cases c WHERE c.workspace_id = ?` + where +
		` AND c.updated_ms = ? AND c.id > ? ORDER BY c.updated_ms DESC, c.id ASC LIMIT ?
		)
		UNION ALL
		SELECT workspace_id, id, updated_ms FROM (
			SELECT c.workspace_id, c.id, c.updated_ms FROM cases c WHERE c.workspace_id = ?` + where +
		` AND c.updated_ms < ? ORDER BY c.updated_ms DESC, c.id ASC LIMIT ?
		)
	)
	SELECT ` + caseSelectColumns + caseSelectPageFrom + ` ORDER BY p.updated_ms DESC, p.id ASC LIMIT ?`
	args := append([]any{workspaceID}, filterArgs...)
	args = append(args, cursorUpdatedMs, cursorID, limit)
	args = append(args, workspaceID)
	args = append(args, filterArgs...)
	args = append(args, cursorUpdatedMs, limit, limit)
	return query, args
}

func (s *SQLiteStore) ListCases(ctx context.Context, workspaceID string, filter store.CaseFilter) ([]models.Case, error) {
	var cursorUpdatedMs int64
	var cursorID string
	if filter.Cursor != "" && !filter.OrderByID {
		err := s.reader().QueryRowContext(ctx,
			`SELECT updated_ms, id FROM cases WHERE workspace_id = ? AND id = ?`, workspaceID, filter.Cursor).Scan(&cursorUpdatedMs, &cursorID)
		if errors.Is(err, sql.ErrNoRows) {
			return []models.Case{}, nil
		}
		if err != nil {
			return nil, err
		}
	}
	query, args := listCasesQuery(workspaceID, filter, cursorUpdatedMs, cursorID)
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Case{}
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func listHostCasesQuery(includeClosed bool) string {
	query := `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = ? AND c.host_id = ?`
	if !includeClosed {
		query += ` AND c.detached_ms IS NULL AND c.closed_ms IS NULL AND c.state <> 'closed'`
	}
	return query + ` ORDER BY c.updated_ms DESC, c.id ASC`
}

func (s *SQLiteStore) ListHostCases(ctx context.Context, workspaceID, hostID string, includeClosed bool) ([]models.Case, error) {
	query := listHostCasesQuery(includeClosed)
	rows, err := s.reader().QueryContext(ctx, query, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Case{}
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanCaseFinding(row rowScanner) (models.CaseFinding, error) {
	var cf models.CaseFinding
	var category string
	var active int
	var evidenceHash []byte
	err := row.Scan(&cf.WorkspaceID, &cf.CaseID, &cf.FindingID, &cf.Fingerprint, &cf.RuleID, &category,
		&cf.TargetHash, &cf.FirstSeenMs, &cf.LastSeenMs, &active, &evidenceHash)
	if err != nil {
		return cf, err
	}
	cf.Category = models.FindingCategory(category)
	cf.Active = active != 0
	if len(evidenceHash) > 0 {
		cf.EvidenceHash = evidenceHash
	}
	return cf, nil
}

func (s *SQLiteStore) ListCaseFindings(ctx context.Context, workspaceID, caseID string, activeOnly bool) ([]models.CaseFinding, error) {
	query := `SELECT ` + caseFindingColumns + ` FROM case_findings WHERE workspace_id = ? AND case_id = ?`
	if activeOnly {
		query += ` AND active = 1`
	}
	query += ` ORDER BY first_seen_ms ASC, finding_id ASC`
	rows, err := s.reader().QueryContext(ctx, query, workspaceID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.CaseFinding{}
	for rows.Next() {
		cf, err := scanCaseFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cf)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListCaseFindingsByCaseIDs(ctx context.Context, workspaceID string, caseIDs []string, activeOnly bool) (map[string][]models.CaseFinding, error) {
	out := map[string][]models.CaseFinding{}
	ids := sqlutil.NormalizeBatchIDs(caseIDs)
	if len(ids) == 0 {
		return out, nil
	}
	for _, chunk := range sqlutil.ChunkStrings(ids, batchLoadChunkSize) {
		rows, err := s.reader().QueryContext(ctx, listCaseFindingsByCaseIDsQuery(activeOnly), encodeJSON(chunk), workspaceID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			cf, err := scanCaseFinding(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out[cf.CaseID] = append(out[cf.CaseID], cf)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *SQLiteStore) ListCaseFindingCategories(ctx context.Context, workspaceID string, caseIDs []string) (map[string][]store.CaseFindingCategory, error) {
	if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
		return nil, err
	}
	out := map[string][]store.CaseFindingCategory{}
	ids := sqlutil.NormalizeBatchIDs(caseIDs)
	if len(ids) == 0 {
		return out, nil
	}
	for _, chunk := range sqlutil.ChunkStrings(ids, batchLoadChunkSize) {
		rows, err := s.reader().QueryContext(ctx, listCaseFindingCategoriesQuery, encodeJSON(chunk), workspaceID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var caseID, findingID, category, findingCategory string
			var active, findingExists int
			if err := rows.Scan(&caseID, &findingID, &active, &category, &findingExists, &findingCategory); err != nil {
				rows.Close()
				return nil, err
			}
			out[caseID] = append(out[caseID], store.CaseFindingCategory{
				CaseID:          caseID,
				FindingID:       findingID,
				Active:          active != 0,
				LinkCategory:    models.FindingCategory(category),
				FindingExists:   findingExists != 0,
				FindingCategory: models.FindingCategory(findingCategory),
			})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

const loadOpenCaseLinksQuery = `SELECT finding_id, first_seen_ms
 FROM case_findings
 WHERE workspace_id = ? AND case_id = ? AND active = 1`

const openCaseFindingsByIDsQuery = `SELECT ` + findingColumns + `, COALESCE(h.hostname, '')
 FROM json_each(?) req
 CROSS JOIN findings f ON f.workspace_id = ? AND f.id = req.value
 LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id
 WHERE f.status <> 'resolved'`

const activeCasesForFindingsQuery = `SELECT cf.finding_id, c.id
 FROM json_each(?) req
 CROSS JOIN case_findings cf ON cf.workspace_id = ? AND cf.finding_id = req.value AND cf.active = 1
 JOIN cases c ON c.workspace_id = cf.workspace_id AND c.id = cf.case_id
 WHERE c.closed_ms IS NULL AND c.detached_ms IS NULL AND c.state <> 'closed'`

const casesByIDsQuery = `SELECT ` + caseSelectColumns + `
 FROM json_each(?) req
 CROSS JOIN cases c ON c.workspace_id = ? AND c.id = req.value
 LEFT JOIN hosts h ON h.workspace_id = c.workspace_id AND h.id = c.host_id`

const activeSuppressionsByFingerprintsQuery = `SELECT sup.id, sup.workspace_id, sup.host_id, sup.fingerprint, sup.reason, sup.created_by, sup.expires_at, sup.created_at
 FROM json_each(?) req
 CROSS JOIN suppressions sup ON sup.workspace_id = ? AND sup.fingerprint = req.value
 WHERE sup.expires_at IS NULL OR sup.expires_at > ?`

func dedupeExactNonEmpty(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func (s *SQLiteStore) LoadOpenCaseFindings(ctx context.Context, workspaceID, caseID string) (store.OpenCaseFindings, error) {
	if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
		return store.OpenCaseFindings{}, err
	}
	tx, err := s.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return store.OpenCaseFindings{}, err
	}
	defer tx.Rollback()

	type caseLink struct {
		findingID   string
		firstSeenMs int64
	}
	rows, err := tx.QueryContext(ctx, loadOpenCaseLinksQuery, workspaceID, caseID)
	if err != nil {
		return store.OpenCaseFindings{}, err
	}
	var links []caseLink
	for rows.Next() {
		var link caseLink
		if err := rows.Scan(&link.findingID, &link.firstSeenMs); err != nil {
			rows.Close()
			return store.OpenCaseFindings{}, err
		}
		links = append(links, link)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return store.OpenCaseFindings{}, err
	}

	res := store.OpenCaseFindings{
		ActiveLinkCount: len(links),
		Findings:        []models.Finding{},
	}
	if len(links) == 0 {
		return res, nil
	}
	slices.SortFunc(links, func(a, b caseLink) int {
		if c := cmp.Compare(a.firstSeenMs, b.firstSeenMs); c != 0 {
			return c
		}
		return cmp.Compare(a.findingID, b.findingID)
	})

	findingIDs := make([]string, 0, len(links))
	for _, link := range links {
		if link.findingID != "" {
			findingIDs = append(findingIDs, link.findingID)
		}
	}
	byID := make(map[string]models.Finding, len(findingIDs))
	for _, chunk := range sqlutil.ChunkStrings(dedupeExactNonEmpty(findingIDs), batchLoadChunkSize) {
		fRows, err := tx.QueryContext(ctx, openCaseFindingsByIDsQuery, encodeJSON(chunk), workspaceID)
		if err != nil {
			return store.OpenCaseFindings{}, err
		}
		for fRows.Next() {
			f, err := scanFinding(fRows)
			if err != nil {
				fRows.Close()
				return store.OpenCaseFindings{}, err
			}
			byID[f.ID] = f
		}
		fRows.Close()
		if err := fRows.Err(); err != nil {
			return store.OpenCaseFindings{}, err
		}
	}

	candidates := make([]models.Finding, 0, len(byID))
	for _, link := range links {
		if f, ok := byID[link.findingID]; ok {
			candidates = append(candidates, f)
		}
	}
	if len(candidates) == 0 {
		return res, nil
	}

	fingerprints := make([]string, 0, len(candidates))
	seenFingerprints := make(map[string]struct{}, len(candidates))
	for _, f := range candidates {
		if _, ok := seenFingerprints[f.Fingerprint]; ok {
			continue
		}
		seenFingerprints[f.Fingerprint] = struct{}{}
		fingerprints = append(fingerprints, f.Fingerprint)
	}
	var sups []models.Suppression
	nowTime := time.Now().UTC()
	now := formatTime(nowTime)
	for _, chunk := range sqlutil.ChunkStrings(fingerprints, batchLoadChunkSize) {
		supRows, err := tx.QueryContext(ctx, activeSuppressionsByFingerprintsQuery, encodeJSON(chunk), workspaceID, now)
		if err != nil {
			return store.OpenCaseFindings{}, err
		}
		for supRows.Next() {
			sup, err := scanSuppression(supRows)
			if err != nil {
				supRows.Close()
				return store.OpenCaseFindings{}, err
			}
			sups = append(sups, sup)
		}
		supRows.Close()
		if err := supRows.Err(); err != nil {
			return store.OpenCaseFindings{}, err
		}
	}
	acceptances, err := loadActiveRiskAcceptances(ctx, tx, workspaceID, nowTime)
	if err != nil {
		return store.OpenCaseFindings{}, err
	}
	attachSuppressions(candidates, sups, newRiskAcceptanceIndex(acceptances), nowTime)

	for _, f := range candidates {
		if f.Status != models.FindingStatusOpen {
			continue
		}
		res.Findings = append(res.Findings, f)
		if models.SeverityRank(f.Severity) > models.SeverityRank(res.MaxSeverity) {
			res.MaxSeverity = f.Severity
		}
	}
	return res, nil
}

func (s *SQLiteStore) GetActiveCaseForFinding(ctx context.Context, workspaceID, findingID string) (*models.Case, error) {
	c, err := scanCase(s.reader().QueryRowContext(ctx,
		`SELECT `+caseSelectColumns+caseSelectFrom+`
		 JOIN case_findings cf ON cf.workspace_id = c.workspace_id AND cf.case_id = c.id
		 WHERE cf.workspace_id = ? AND cf.finding_id = ? AND cf.active = 1
		   AND c.closed_ms IS NULL AND c.detached_ms IS NULL AND c.state <> 'closed'
		 LIMIT 1`, workspaceID, findingID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *SQLiteStore) GetActiveCasesForFindings(ctx context.Context, workspaceID string, findingIDs []string) (map[string]models.Case, error) {
	out := map[string]models.Case{}
	ids := dedupeExactNonEmpty(findingIDs)
	if len(ids) == 0 {
		return out, nil
	}
	tx, err := s.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	findingCase := make(map[string]string)
	var caseIDs []string
	seenCases := make(map[string]struct{})
	for _, chunk := range sqlutil.ChunkStrings(ids, batchLoadChunkSize) {
		rows, err := tx.QueryContext(ctx, activeCasesForFindingsQuery, encodeJSON(chunk), workspaceID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var findingID, caseID string
			if err := rows.Scan(&findingID, &caseID); err != nil {
				rows.Close()
				return nil, err
			}
			if _, ok := findingCase[findingID]; ok {
				continue
			}
			findingCase[findingID] = caseID
			if _, ok := seenCases[caseID]; ok {
				continue
			}
			seenCases[caseID] = struct{}{}
			caseIDs = append(caseIDs, caseID)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(caseIDs) == 0 {
		return out, nil
	}
	hydrated := make(map[string]models.Case, len(caseIDs))
	for _, chunk := range sqlutil.ChunkStrings(caseIDs, batchLoadChunkSize) {
		rows, err := tx.QueryContext(ctx, casesByIDsQuery, encodeJSON(chunk), workspaceID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			c, err := scanCase(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			hydrated[c.ID] = c
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	for findingID, caseID := range findingCase {
		c, ok := hydrated[caseID]
		if !ok {
			continue
		}
		c.DeliveryState = maps.Clone(c.DeliveryState)
		out[findingID] = c
	}
	return out, nil
}

const listHostCaseMaxEpisodesQuery = `SELECT case_key, MAX(episode) FROM cases WHERE workspace_id = ? AND host_id = ? GROUP BY case_key`

func (s *SQLiteStore) ListHostCaseMaxEpisodes(ctx context.Context, workspaceID, hostID string) (map[string]int, error) {
	rows, err := s.reader().QueryContext(ctx, listHostCaseMaxEpisodesQuery, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var caseKey []byte
		var maxEpisode int
		if err := rows.Scan(&caseKey, &maxEpisode); err != nil {
			return nil, err
		}
		out[hex.EncodeToString(caseKey)] = maxEpisode
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetHostCaseState(ctx context.Context, workspaceID, hostID string) (*models.HostCaseState, error) {
	var st models.HostCaseState
	var pending int
	err := s.reader().QueryRowContext(ctx,
		`SELECT workspace_id, id, revision, latest_snapshot_id, case_generation, case_pending, verification_snapshot_id, verification_case_gen, evidence_epoch FROM hosts WHERE workspace_id = ? AND id = ?`,
		workspaceID, hostID).Scan(&st.WorkspaceID, &st.HostID, &st.Revision, &st.LatestSnapshotID, &st.CaseGeneration, &pending, &st.VerificationSnapshotID, &st.VerificationCaseGen, &st.EvidenceEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	st.CasePending = pending != 0
	return &st, nil
}

func (s *SQLiteStore) ListPendingCaseHosts(ctx context.Context, limit int) ([]models.HostCaseState, error) {
	return s.ListHostsWithPendingCasesAfter(ctx, "", "", limit)
}

func (s *SQLiteStore) ListHostsWithPendingCasesAfter(ctx context.Context, afterWorkspaceID, afterHostID string, limit int) ([]store.PendingCaseHost, error) {
	return s.ListHostsWithPendingCasesAtAfter(ctx, afterWorkspaceID, afterHostID, time.Now().UTC().UnixMilli(), limit)
}

type pendingExpiredMode int

const (
	pendingExpiredNone pendingExpiredMode = iota
	pendingExpiredSparse
	pendingExpiredDense
)

const pendingExpiredProbeQuery = `SELECT COUNT(*) FROM (SELECT 1 FROM cases WHERE state = 'accepted_risk' AND closed_ms IS NULL AND detached_ms IS NULL AND accepted_until_ms <= ? LIMIT ?)`

func pendingCaseHostsQuery(hasCursor bool, mode pendingExpiredMode) string {
	hostCursor := ""
	caseCursor := ""
	if hasCursor {
		hostCursor = ` AND (workspace_id, id) > (?, ?)`
		caseCursor = ` AND (c.workspace_id, c.host_id) > (?, ?)`
	}
	expiredBranch := ""
	switch mode {
	case pendingExpiredSparse:
		expiredBranch = `
		UNION
		SELECT workspace_id, host_id FROM (
			SELECT DISTINCT c.workspace_id, c.host_id FROM cases c INDEXED BY idx_cases_accepted_risk_expiry
			WHERE c.state = 'accepted_risk' AND c.closed_ms IS NULL AND c.detached_ms IS NULL AND c.accepted_until_ms <= ?
				AND EXISTS (SELECT 1 FROM hosts h WHERE h.workspace_id = c.workspace_id AND h.id = c.host_id)` + caseCursor + `
			ORDER BY c.workspace_id ASC, c.host_id ASC LIMIT ?
		)`
	case pendingExpiredDense:
		expiredBranch = `
		UNION
		SELECT workspace_id, host_id FROM (
			SELECT c.workspace_id, c.host_id FROM cases c INDEXED BY idx_cases_accepted_risk_ws_host_expiry
			WHERE c.state = 'accepted_risk' AND c.closed_ms IS NULL AND c.detached_ms IS NULL AND +c.accepted_until_ms <= ?
				AND EXISTS (SELECT 1 FROM hosts h WHERE h.workspace_id = c.workspace_id AND h.id = c.host_id)` + caseCursor + `
			GROUP BY c.workspace_id, c.host_id ORDER BY c.workspace_id ASC, c.host_id ASC LIMIT ?
		)`
	}
	return `SELECT h.workspace_id, h.id, h.revision, h.latest_snapshot_id, h.case_generation, h.case_pending,
		h.verification_snapshot_id, h.verification_case_gen, h.evidence_epoch
	FROM (
		SELECT workspace_id, host_id FROM (
			SELECT workspace_id, id AS host_id FROM hosts
			WHERE case_pending = 1` + hostCursor + `
			ORDER BY workspace_id ASC, id ASC LIMIT ?
		)
		UNION
		SELECT workspace_id, host_id FROM (
			SELECT c.workspace_id, c.host_id FROM cases c
			WHERE c.state = 'accepted_risk' AND c.closed_ms IS NULL AND c.detached_ms IS NULL AND c.accepted_until_ms IS NULL
				AND EXISTS (SELECT 1 FROM hosts h WHERE h.workspace_id = c.workspace_id AND h.id = c.host_id)` + caseCursor + `
			GROUP BY c.workspace_id, c.host_id ORDER BY c.workspace_id ASC, c.host_id ASC LIMIT ?
		)` + expiredBranch + `
	) cand
	CROSS JOIN hosts h ON h.workspace_id = cand.workspace_id AND h.id = cand.host_id
	ORDER BY h.workspace_id ASC, h.id ASC LIMIT ?`
}

func pendingCaseHostsArgs(hasCursor bool, mode pendingExpiredMode, afterWorkspaceID, afterHostID string, nowMs int64, limit int) []any {
	var args []any
	if hasCursor {
		args = append(args, afterWorkspaceID, afterHostID)
	}
	args = append(args, limit)
	if hasCursor {
		args = append(args, afterWorkspaceID, afterHostID)
	}
	args = append(args, limit)
	if mode != pendingExpiredNone {
		args = append(args, nowMs)
		if hasCursor {
			args = append(args, afterWorkspaceID, afterHostID)
		}
		args = append(args, limit)
	}
	return append(args, limit)
}

func pendingExpiredDenseHostsQuery(hasCursor, hasUpperBound bool) string {
	where := `c.state = 'accepted_risk' AND c.closed_ms IS NULL AND c.detached_ms IS NULL AND +c.accepted_until_ms <= ?
		AND EXISTS (SELECT 1 FROM hosts h WHERE h.workspace_id = c.workspace_id AND h.id = c.host_id)`
	if hasCursor {
		where += ` AND (c.workspace_id, c.host_id) > (?, ?)`
	}
	if hasUpperBound {
		where += ` AND (c.workspace_id, c.host_id) < (?, ?)`
	}
	return `SELECT h.workspace_id, h.id, h.revision, h.latest_snapshot_id, h.case_generation, h.case_pending,
		h.verification_snapshot_id, h.verification_case_gen, h.evidence_epoch
	FROM (
		SELECT c.workspace_id, c.host_id FROM cases c INDEXED BY idx_cases_accepted_risk_ws_host_expiry
		WHERE ` + where + `
		GROUP BY c.workspace_id, c.host_id ORDER BY c.workspace_id ASC, c.host_id ASC LIMIT ?
	) cand
	CROSS JOIN hosts h ON h.workspace_id = cand.workspace_id AND h.id = cand.host_id
	ORDER BY cand.workspace_id ASC, cand.host_id ASC`
}

func pendingExpiredDenseHostsArgs(hasCursor, hasUpperBound bool, afterWorkspaceID, afterHostID, upperWorkspaceID, upperHostID string, nowMs int64, limit int) []any {
	args := []any{nowMs}
	if hasCursor {
		args = append(args, afterWorkspaceID, afterHostID)
	}
	if hasUpperBound {
		args = append(args, upperWorkspaceID, upperHostID)
	}
	return append(args, limit)
}

func (s *SQLiteStore) pendingExpiredMode(ctx context.Context, nowMs int64, limit int) (pendingExpiredMode, error) {
	sparseLimit := max(limit*4, 256)
	var expiredCount int
	if err := s.reader().QueryRowContext(ctx, pendingExpiredProbeQuery, nowMs, sparseLimit+1).Scan(&expiredCount); err != nil {
		return pendingExpiredNone, err
	}
	switch {
	case expiredCount > sparseLimit:
		return pendingExpiredDense, nil
	case expiredCount > 0:
		return pendingExpiredSparse, nil
	default:
		return pendingExpiredNone, nil
	}
}

func (s *SQLiteStore) queryPendingCaseHosts(ctx context.Context, query string, args ...any) ([]store.PendingCaseHost, error) {
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.PendingCaseHost{}
	for rows.Next() {
		var st models.HostCaseState
		var pending int
		if err := rows.Scan(&st.WorkspaceID, &st.HostID, &st.Revision, &st.LatestSnapshotID, &st.CaseGeneration, &pending, &st.VerificationSnapshotID, &st.VerificationCaseGen, &st.EvidenceEpoch); err != nil {
			return nil, err
		}
		st.CasePending = pending != 0
		out = append(out, st)
	}
	return out, rows.Err()
}

func comparePendingCaseHost(a, b store.PendingCaseHost) int {
	if a.WorkspaceID != b.WorkspaceID {
		return strings.Compare(a.WorkspaceID, b.WorkspaceID)
	}
	return strings.Compare(a.HostID, b.HostID)
}

func mergePendingCaseHosts(base, expired []store.PendingCaseHost, limit int) []store.PendingCaseHost {
	out := make([]store.PendingCaseHost, 0, min(limit, len(base)+len(expired)))
	i, j := 0, 0
	for len(out) < limit && (i < len(base) || j < len(expired)) {
		var next store.PendingCaseHost
		if j >= len(expired) || (i < len(base) && comparePendingCaseHost(base[i], expired[j]) <= 0) {
			next = base[i]
			i++
		} else {
			next = expired[j]
			j++
		}
		if len(out) > 0 && out[len(out)-1].WorkspaceID == next.WorkspaceID && out[len(out)-1].HostID == next.HostID {
			continue
		}
		out = append(out, next)
	}
	return out
}

func selectPendingExpiredDenseQuery(hasCursor bool, base []store.PendingCaseHost, afterWorkspaceID, afterHostID string, nowMs int64, limit int) (string, []any) {
	bounded := len(base) == limit
	upperWorkspaceID, upperHostID := "", ""
	if bounded {
		last := base[len(base)-1]
		upperWorkspaceID, upperHostID = last.WorkspaceID, last.HostID
	}
	return pendingExpiredDenseHostsQuery(hasCursor, bounded),
		pendingExpiredDenseHostsArgs(hasCursor, bounded, afterWorkspaceID, afterHostID, upperWorkspaceID, upperHostID, nowMs, limit)
}

func (s *SQLiteStore) ListHostsWithPendingCasesAtAfter(ctx context.Context, afterWorkspaceID, afterHostID string, nowMs int64, limit int) ([]store.PendingCaseHost, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	nowMs = caseNowMs(nowMs)
	hasCursor := afterWorkspaceID != "" || afterHostID != ""
	mode, err := s.pendingExpiredMode(ctx, nowMs, limit)
	if err != nil {
		return nil, err
	}
	if mode == pendingExpiredDense {
		baseQuery := pendingCaseHostsQuery(hasCursor, pendingExpiredNone)
		baseArgs := pendingCaseHostsArgs(hasCursor, pendingExpiredNone, afterWorkspaceID, afterHostID, nowMs, limit)
		base, err := s.queryPendingCaseHosts(ctx, baseQuery, baseArgs...)
		if err != nil {
			return nil, err
		}
		expiredQuery, expiredArgs := selectPendingExpiredDenseQuery(hasCursor, base, afterWorkspaceID, afterHostID, nowMs, limit)
		expired, err := s.queryPendingCaseHosts(ctx, expiredQuery, expiredArgs...)
		if err != nil {
			return nil, err
		}
		return mergePendingCaseHosts(base, expired, limit), nil
	}
	query := pendingCaseHostsQuery(hasCursor, mode)
	args := pendingCaseHostsArgs(hasCursor, mode, afterWorkspaceID, afterHostID, nowMs, limit)
	return s.queryPendingCaseHosts(ctx, query, args...)
}

func (s *SQLiteStore) SetHostEvidenceEpoch(ctx context.Context, workspaceID, hostID, epoch string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET evidence_epoch = ? WHERE workspace_id = ? AND id = ?`, epoch, workspaceID, hostID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) SaveSnapshotEvidenceMeta(ctx context.Context, meta models.SnapshotEvidenceMeta) error {
	if strings.TrimSpace(meta.WorkspaceID) == "" || strings.TrimSpace(meta.SnapshotID) == "" || strings.TrimSpace(meta.HostID) == "" {
		return fmt.Errorf("snapshot evidence meta requires workspace_id, snapshot_id, and host_id")
	}
	collectorsBlob, collectorsRawLen, collectorsSum, err := encodeEvidenceCollectors(meta.CollectorsJSON)
	if err != nil {
		return err
	}
	createdMs := meta.CreatedMs
	if createdMs <= 0 {
		createdMs = time.Now().UTC().UnixMilli()
	}
	osvFailed := boolInt(meta.OSVFailed)
	osvRecorded := boolInt(meta.OSVOutcomeRecorded)
	collectedAtPresent := boolInt(meta.CollectedAtPresent)
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, collectors_encoding, collectors_blob, collectors_raw_len, collectors_sha256, osv_failed, osv_recorded, collected_at_present, created_ms)
		 VALUES(?, ?, ?, ?, '{}', ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, snapshot_id) DO UPDATE SET
		 host_id = excluded.host_id,
		 evidence_epoch = excluded.evidence_epoch,
		 collectors_json = excluded.collectors_json,
		 collectors_encoding = excluded.collectors_encoding,
		 collectors_blob = excluded.collectors_blob,
		 collectors_raw_len = excluded.collectors_raw_len,
		 collectors_sha256 = excluded.collectors_sha256,
		 osv_failed = excluded.osv_failed,
		 osv_recorded = excluded.osv_recorded,
		 collected_at_present = excluded.collected_at_present`,
		meta.WorkspaceID, meta.SnapshotID, meta.HostID, meta.EvidenceEpoch, evidenceEncodingZlibV1, collectorsBlob, collectorsRawLen, collectorsSum, osvFailed, osvRecorded, collectedAtPresent, createdMs)
	return err
}

func (s *SQLiteStore) UpdateSnapshotEvidenceOSVFailed(ctx context.Context, workspaceID, snapshotID string, osvFailed bool) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE snapshot_evidence_meta SET osv_failed = ?, osv_recorded = 1 WHERE workspace_id = ? AND snapshot_id = ?`,
		boolInt(osvFailed), workspaceID, snapshotID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) GetSnapshotEvidenceMeta(ctx context.Context, workspaceID, snapshotID string) (*models.SnapshotEvidenceMeta, error) {
	var meta models.SnapshotEvidenceMeta
	var osvFailed, osvRecorded, collectedAtPresent, collectorsEncoding int
	var collectorsJSON string
	var collectorsBlob []byte
	var collectorsRawLen int64
	var collectorsSHA []byte
	err := s.reader().QueryRowContext(ctx,
		`SELECT workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, collectors_encoding, collectors_blob, collectors_raw_len, collectors_sha256, osv_failed, osv_recorded, collected_at_present, created_ms
		 FROM snapshot_evidence_meta WHERE workspace_id = ? AND snapshot_id = ?`,
		workspaceID, snapshotID).Scan(&meta.WorkspaceID, &meta.SnapshotID, &meta.HostID, &meta.EvidenceEpoch,
		&collectorsJSON, &collectorsEncoding, &collectorsBlob, &collectorsRawLen, &collectorsSHA,
		&osvFailed, &osvRecorded, &collectedAtPresent, &meta.CreatedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if collectorsRawLen < 0 || collectorsRawLen > int64(maxDecodedEvidenceMetaBytes) {
		return nil, fmt.Errorf("invalid collectors_raw_len %d", collectorsRawLen)
	}
	decodedCollectors, err := decodeEvidenceCollectors(collectorsEncoding, collectorsJSON, collectorsBlob, int(collectorsRawLen), collectorsSHA)
	if err != nil {
		return nil, err
	}
	meta.CollectorsJSON = decodedCollectors
	meta.OSVFailed = osvFailed != 0
	meta.OSVOutcomeRecorded = osvRecorded != 0
	meta.CollectedAtPresent = collectedAtPresent != 0
	return &meta, nil
}

func validateCaseHashes(c models.Case, existing *models.Case) ([]byte, error) {
	if len(c.CaseKey) == 0 && existing != nil {
		// keep existing key
	} else if len(c.CaseKey) != 32 {
		return nil, fmt.Errorf("case_key must be 32 bytes")
	}
	memberHash := c.MemberHash
	if len(memberHash) == 0 && existing != nil {
		memberHash = existing.MemberHash
	}
	if len(memberHash) != 32 {
		return nil, fmt.Errorf("member_hash must be 32 bytes")
	}
	return memberHash, nil
}

func encodeCaseTarget(c models.Case, existing string) (string, error) {
	raw := c.TargetJSON
	if raw == "" {
		if c.Target != (models.CaseTarget{}) {
			b, err := json.Marshal(c.Target)
			if err != nil {
				return "", err
			}
			raw = string(b)
		} else if existing != "" {
			raw = existing
		} else {
			b, err := json.Marshal(c.Target)
			if err != nil {
				return "", err
			}
			raw = string(b)
		}
	}
	if !json.Valid([]byte(raw)) {
		return "", fmt.Errorf("target_json is not valid json")
	}
	if len(raw) > models.MaxCaseTargetJSONBytes {
		return "", fmt.Errorf("target_json exceeds %d bytes", models.MaxCaseTargetJSONBytes)
	}
	return raw, nil
}

func encodeCaseDeliveryState(c models.Case, existing string) (string, error) {
	raw := c.DeliveryStateJSON
	if raw == "" && c.DeliveryState != nil {
		b, err := json.Marshal(c.DeliveryState)
		if err != nil {
			return "", err
		}
		raw = string(b)
	}
	if raw == "" {
		if existing != "" {
			raw = existing
		} else {
			raw = "{}"
		}
	}
	if !json.Valid([]byte(raw)) {
		return "", fmt.Errorf("delivery_state_json is not valid json")
	}
	if len(raw) > models.MaxCaseDeliveryStateJSONBytes {
		return "", fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
	}
	return raw, nil
}
