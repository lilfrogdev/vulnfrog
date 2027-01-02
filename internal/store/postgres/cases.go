package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

var _ store.CaseStore = (*PostgresStore)(nil)

const (
	caseSelectColumns = `c.workspace_id, c.id, c.host_id, COALESCE(h.hostname, ''), c.case_key, c.episode, c.kind, c.target_json, c.state, c.severity, c.version, c.member_hash, c.created_ms, c.updated_ms, c.last_seen_ms, c.acknowledged_by, c.acknowledged_ms, c.active_change_id, c.blocked_reason, c.accepted_until_ms, c.resolution_kind, c.resolution_reason, c.closed_ms, c.detached_ms, c.delivery_state_json, c.open_notified, c.open_notified_severity, (SELECT COUNT(*) FROM case_findings cf WHERE cf.workspace_id = c.workspace_id AND cf.case_id = c.id AND cf.active = TRUE), c.route_inputs_hash`

	caseSelectFrom = ` FROM cases c LEFT JOIN hosts h ON h.workspace_id = c.workspace_id AND h.id = c.host_id`

	caseFindingColumns = `workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active, evidence_hash`

	caseChangeColumns = `cc.workspace_id, cc.id, cc.case_id, cc.idempotency_key, cc.request_hash, cc.kind, cc.repository_ref, cc.change_ref, cc.commit_digest, cc.artifact_digest, cc.phase, cc.actor_kind, cc.actor_id, cc.created_ms, cc.deployed_ms, cc.deployment_revision, cc.baseline_snapshot_id, cc.baseline_member_hash, cc.predicate_version, cc.predicates_json`

	maintenanceWindowColumns = `workspace_id, id, scope, host_id, selector_json, starts_ms, ends_ms, reason, created_by, created_ms, cancelled_ms, version`

	caseBatchChunkSize              = 500
	maxCaseDecodedEvidenceMetaBytes = 16384
)

func caseNowMs(nowMs int64) int64 {
	if nowMs > 0 {
		return nowMs
	}
	return time.Now().UTC().UnixMilli()
}

func caseNullableString(v string) any {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return v
}

func caseNullableInt64Ptr(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func caseNullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	out := v.Int64
	return &out
}

func caseDedupeExactNonEmpty(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		if raw == "" {
			continue
		}
		if _, ok := seen[raw]; ok {
			continue
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	return out
}

func caseDecodeAnyMap(raw string) map[string]any {
	out := map[string]any{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func scanCase(row rowScanner) (models.Case, error) {
	var c models.Case
	var hostname, kind, targetJSON, state, severity, deliveryJSON, openNotifiedSeverity string
	var caseKey, memberHash []byte
	var ackBy, activeChange, blockedReason, resKind, resReason sql.NullString
	var ackMs, acceptedUntil, closedMs, detachedMs sql.NullInt64
	var episode, activeFindingCount int64
	err := row.Scan(&c.WorkspaceID, &c.ID, &c.HostID, &hostname, &caseKey, &episode, &kind, &targetJSON, &state, &severity,
		&c.Version, &memberHash, &c.CreatedMs, &c.UpdatedMs, &c.LastSeenMs, &ackBy, &ackMs, &activeChange, &blockedReason,
		&acceptedUntil, &resKind, &resReason, &closedMs, &detachedMs, &deliveryJSON, &c.OpenNotified, &openNotifiedSeverity, &activeFindingCount, &c.RouteInputsHash)
	if err != nil {
		return c, err
	}
	c.Hostname = hostname
	c.Episode = int(episode)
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
	c.AcknowledgedMs = caseNullInt64Ptr(ackMs)
	c.ActiveChangeID = activeChange.String
	c.BlockedReason = blockedReason.String
	c.AcceptedUntilMs = caseNullInt64Ptr(acceptedUntil)
	c.ResolutionKind = resKind.String
	c.ResolutionReason = resReason.String
	c.ClosedMs = caseNullInt64Ptr(closedMs)
	c.DetachedMs = caseNullInt64Ptr(detachedMs)
	c.DeliveryStateJSON = deliveryJSON
	var states map[string]models.CaseChannelDeliveryState
	if deliveryJSON != "" {
		_ = json.Unmarshal([]byte(deliveryJSON), &states)
	}
	if states == nil {
		states = map[string]models.CaseChannelDeliveryState{}
	}
	c.DeliveryState = states
	c.ActiveFindingCount = int(activeFindingCount)
	return c, nil
}

func loadCaseByIDTx(ctx context.Context, q querier, workspaceID, caseID string) (models.Case, error) {
	c, err := scanCase(q.QueryRowContext(ctx,
		`SELECT `+caseSelectColumns+caseSelectFrom+` WHERE c.workspace_id = $1 AND c.id = $2`, workspaceID, caseID))
	if errors.Is(err, sql.ErrNoRows) {
		return c, store.ErrNotFound
	}
	if err != nil {
		return c, SanitizeError(err)
	}
	return c, nil
}

func lockCaseTx(ctx context.Context, tx *sql.Tx, workspaceID, caseID string) error {
	var one int
	err := tx.QueryRowContext(ctx,
		`SELECT 1 FROM cases WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, caseID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return SanitizeError(err)
}

func (s *PostgresStore) GetCase(ctx context.Context, workspaceID, caseID string) (*models.Case, error) {
	c, err := loadCaseByIDTx(ctx, s.db, workspaceID, caseID)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func listCasesQuery(workspaceID string, filter store.CaseFilter, cursorUpdatedMs int64, cursorID string) (string, []any) {
	where := ""
	args := []any{workspaceID}
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if filter.HostID != "" {
		where += ` AND c.host_id = ` + addArg(filter.HostID)
	}
	if filter.State != "" {
		where += ` AND c.state = ` + addArg(string(filter.State))
	}
	if len(filter.States) > 0 {
		states := make([]string, 0, len(filter.States))
		for _, st := range filter.States {
			states = append(states, string(st))
		}
		where += ` AND c.state = ANY(` + addArg(states) + `::text[])`
	}
	if filter.Kind != "" {
		where += ` AND c.kind = ` + addArg(string(filter.Kind))
	}
	if filter.Severity != "" {
		where += ` AND c.severity = ` + addArg(string(filter.Severity))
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
			where += ` AND c.id > ` + addArg(filter.Cursor)
		}
		limitParam := addArg(limit)
		return `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = $1` + where +
			` ORDER BY c.id ASC LIMIT ` + limitParam, args
	}
	if filter.Cursor == "" {
		limitParam := addArg(limit)
		return `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = $1` + where +
			` ORDER BY c.updated_ms DESC, c.id ASC LIMIT ` + limitParam, args
	}
	cu := addArg(cursorUpdatedMs)
	cu2 := addArg(cursorUpdatedMs)
	ci := addArg(cursorID)
	limitParam := addArg(limit)
	return `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = $1` + where +
		` AND (c.updated_ms < ` + cu + ` OR (c.updated_ms = ` + cu2 + ` AND c.id > ` + ci + `))` +
		` ORDER BY c.updated_ms DESC, c.id ASC LIMIT ` + limitParam, args
}

func (s *PostgresStore) ListCases(ctx context.Context, workspaceID string, filter store.CaseFilter) ([]models.Case, error) {
	var cursorUpdatedMs int64
	var cursorID string
	if filter.Cursor != "" && !filter.OrderByID {
		err := s.db.QueryRowContext(ctx,
			`SELECT updated_ms, id FROM cases WHERE workspace_id = $1 AND id = $2`, workspaceID, filter.Cursor).Scan(&cursorUpdatedMs, &cursorID)
		if errors.Is(err, sql.ErrNoRows) {
			return []models.Case{}, nil
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
	}
	query, args := listCasesQuery(workspaceID, filter, cursorUpdatedMs, cursorID)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.Case{}
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, c)
	}
	return out, SanitizeError(rows.Err())
}

func listHostCasesQuery(includeClosed bool) string {
	query := `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = $1 AND c.host_id = $2`
	if !includeClosed {
		query += ` AND c.detached_ms IS NULL AND c.closed_ms IS NULL AND c.state <> 'closed'`
	}
	return query + ` ORDER BY c.updated_ms DESC, c.id ASC`
}

func (s *PostgresStore) ListHostCases(ctx context.Context, workspaceID, hostID string, includeClosed bool) ([]models.Case, error) {
	rows, err := s.db.QueryContext(ctx, listHostCasesQuery(includeClosed), workspaceID, hostID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.Case{}
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, c)
	}
	return out, SanitizeError(rows.Err())
}

func scanCaseFinding(row rowScanner) (models.CaseFinding, error) {
	var cf models.CaseFinding
	var category string
	var evidenceHash []byte
	err := row.Scan(&cf.WorkspaceID, &cf.CaseID, &cf.FindingID, &cf.Fingerprint, &cf.RuleID, &category,
		&cf.TargetHash, &cf.FirstSeenMs, &cf.LastSeenMs, &cf.Active, &evidenceHash)
	if err != nil {
		return cf, err
	}
	cf.Category = models.FindingCategory(category)
	if len(evidenceHash) > 0 {
		cf.EvidenceHash = evidenceHash
	}
	return cf, nil
}

func (s *PostgresStore) ListCaseFindings(ctx context.Context, workspaceID, caseID string, activeOnly bool) ([]models.CaseFinding, error) {
	query := `SELECT ` + caseFindingColumns + ` FROM case_findings WHERE workspace_id = $1 AND case_id = $2`
	if activeOnly {
		query += ` AND active = TRUE`
	}
	query += ` ORDER BY first_seen_ms ASC, finding_id ASC`
	rows, err := s.db.QueryContext(ctx, query, workspaceID, caseID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.CaseFinding{}
	for rows.Next() {
		cf, err := scanCaseFinding(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, cf)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) ListCaseFindingsByCaseIDs(ctx context.Context, workspaceID string, caseIDs []string, activeOnly bool) (map[string][]models.CaseFinding, error) {
	out := map[string][]models.CaseFinding{}
	ids := sqlutil.NormalizeBatchIDs(caseIDs)
	if len(ids) == 0 {
		return out, nil
	}
	query := `SELECT ` + caseFindingColumns + ` FROM case_findings WHERE workspace_id = $1 AND case_id = ANY($2::text[])`
	if activeOnly {
		query += ` AND active = TRUE`
	}
	query += ` ORDER BY case_id ASC, first_seen_ms ASC, finding_id ASC`
	for _, chunk := range sqlutil.ChunkStrings(ids, caseBatchChunkSize) {
		rows, err := s.db.QueryContext(ctx, query, workspaceID, chunk)
		if err != nil {
			return nil, SanitizeError(err)
		}
		for rows.Next() {
			cf, err := scanCaseFinding(rows)
			if err != nil {
				rows.Close()
				return nil, SanitizeError(err)
			}
			out[cf.CaseID] = append(out[cf.CaseID], cf)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, SanitizeError(err)
		}
	}
	return out, nil
}

func (s *PostgresStore) ListCaseFindingCategories(ctx context.Context, workspaceID string, caseIDs []string) (map[string][]store.CaseFindingCategory, error) {
	if err := s.withTx(ctx, func(tx *sql.Tx) error {
		return caseReconcileExpiredSuppressions(ctx, tx, workspaceID, time.Now().UTC())
	}); err != nil {
		return nil, err
	}
	out := map[string][]store.CaseFindingCategory{}
	ids := sqlutil.NormalizeBatchIDs(caseIDs)
	if len(ids) == 0 {
		return out, nil
	}
	for _, chunk := range sqlutil.ChunkStrings(ids, caseBatchChunkSize) {
		rows, err := s.db.QueryContext(ctx,
			`SELECT cf.case_id, cf.finding_id, cf.active, cf.category, (f.id IS NOT NULL), COALESCE(f.category, '')
			 FROM case_findings cf
			 LEFT JOIN findings f ON f.workspace_id = cf.workspace_id AND f.id = cf.finding_id
			 WHERE cf.workspace_id = $1 AND cf.case_id = ANY($2::text[])
			 ORDER BY cf.case_id ASC, cf.first_seen_ms ASC, cf.finding_id ASC`, workspaceID, chunk)
		if err != nil {
			return nil, SanitizeError(err)
		}
		for rows.Next() {
			var caseID, findingID, category, findingCategory string
			var active, findingExists bool
			if err := rows.Scan(&caseID, &findingID, &active, &category, &findingExists, &findingCategory); err != nil {
				rows.Close()
				return nil, SanitizeError(err)
			}
			out[caseID] = append(out[caseID], store.CaseFindingCategory{
				CaseID:          caseID,
				FindingID:       findingID,
				Active:          active,
				LinkCategory:    models.FindingCategory(category),
				FindingExists:   findingExists,
				FindingCategory: models.FindingCategory(findingCategory),
			})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, SanitizeError(err)
		}
	}
	return out, nil
}

func scanCaseSuppression(row rowScanner) (models.Suppression, error) {
	var sup models.Suppression
	var expires sql.NullTime
	err := row.Scan(&sup.ID, &sup.WorkspaceID, &sup.HostID, &sup.Fingerprint, &sup.Reason, &sup.CreatedBy, &expires, &sup.CreatedAt)
	if err != nil {
		return sup, err
	}
	sup.ExpiresAt = nullTimePtr(expires)
	return sup, nil
}

type caseRiskAcceptance struct {
	Acceptance models.RiskAcceptance
	Coverages  []models.RiskAcceptanceCoverage
}

func caseLoadActiveRiskAcceptancesTx(ctx context.Context, tx *sql.Tx, workspaceID string, now time.Time) ([]caseRiskAcceptance, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT a.id, a.workspace_id, a.target_type, a.target_value, a.host_id, a.owner, a.approver_id, a.approver_email,
		        a.justification_code, a.justification, a.vex_status, a.impact_statement, a.status, a.expires_at, a.revoked_at,
		        a.revoked_by, a.revoke_reason, a.created_at, a.updated_at,
		        c.acceptance_id, COALESCE(c.fingerprint, ''), COALESCE(c.host_id, ''), COALESCE(c.cve_id, ''),
		        COALESCE(c.package_name, ''), COALESCE(c.package_version, ''), COALESCE(c.ecosystem, ''), COALESCE(c.product_id, '')
		 FROM risk_acceptances a
		 LEFT JOIN risk_acceptance_coverages c ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 WHERE a.workspace_id = $1 AND a.status = $2 AND a.expires_at > $3
		 ORDER BY a.created_at, a.id, c.fingerprint, c.host_id, c.cve_id`,
		workspaceID, string(models.RiskAcceptanceStatusActive), now)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	var acceptances []caseRiskAcceptance
	for rows.Next() {
		var a models.RiskAcceptance
		var targetType, status string
		var revokedAt sql.NullTime
		var covAcceptanceID sql.NullString
		var cov models.RiskAcceptanceCoverage
		err := rows.Scan(&a.ID, &a.WorkspaceID, &targetType, &a.TargetValue, &a.HostID, &a.Owner, &a.ApproverID, &a.ApproverEmail,
			&a.JustificationCode, &a.Justification, &a.VEXStatus, &a.ImpactStatement, &status, &a.ExpiresAt, &revokedAt,
			&a.RevokedBy, &a.RevokeReason, &a.CreatedAt, &a.UpdatedAt,
			&covAcceptanceID, &cov.Fingerprint, &cov.HostID, &cov.CVEID,
			&cov.PackageName, &cov.PackageVersion, &cov.Ecosystem, &cov.ProductID)
		if err != nil {
			return nil, SanitizeError(err)
		}
		a.TargetType = models.RiskAcceptanceTargetType(targetType)
		a.Status = models.RiskAcceptanceStatus(status)
		a.RevokedAt = nullTimePtr(revokedAt)
		if len(acceptances) == 0 || acceptances[len(acceptances)-1].Acceptance.ID != a.ID {
			acceptances = append(acceptances, caseRiskAcceptance{Acceptance: a})
		}
		if covAcceptanceID.Valid {
			cov.AcceptanceID, cov.WorkspaceID = covAcceptanceID.String, workspaceID
			last := &acceptances[len(acceptances)-1]
			last.Coverages = append(last.Coverages, cov)
		}
	}
	return acceptances, SanitizeError(rows.Err())
}

func caseCoverageIsZero(cov models.RiskAcceptanceCoverage) bool {
	return strings.TrimSpace(cov.Fingerprint) == "" && strings.TrimSpace(cov.CVEID) == "" && strings.TrimSpace(cov.ProductID) == ""
}

func caseNormalizeProductID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	scheme, rest, ok := strings.Cut(trimmed, ":")
	if !ok || !strings.EqualFold(scheme, "pkg") {
		return trimmed
	}
	lowerScheme := strings.ToLower(scheme)
	if i := strings.IndexAny(rest, "/?#@"); i >= 0 {
		return lowerScheme + ":" + strings.ToLower(rest[:i]) + rest[i:]
	}
	return lowerScheme + ":" + strings.ToLower(rest)
}

func caseCoveragePinsMatch(cov models.RiskAcceptanceCoverage, f models.Finding) bool {
	pkgName, pkgVersion, ecosystem, productID := models.ExtractFindingProductIdentity(f)
	if cov.PackageName != "" && cov.PackageName != pkgName {
		return false
	}
	if cov.PackageVersion != "" && cov.PackageVersion != pkgVersion {
		return false
	}
	if cov.Ecosystem != "" && !strings.EqualFold(strings.TrimSpace(cov.Ecosystem), strings.TrimSpace(ecosystem)) {
		return false
	}
	if cov.ProductID != "" && caseNormalizeProductID(cov.ProductID) != caseNormalizeProductID(productID) {
		return false
	}
	return true
}

func caseRiskAcceptanceActive(a caseRiskAcceptance, now time.Time) bool {
	acc := a.Acceptance
	if acc.Status != models.RiskAcceptanceStatusActive || acc.RevokedAt != nil {
		return false
	}
	return acc.ExpiresAt.After(now)
}

func caseDirectCoverageMatches(a caseRiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding) bool {
	acc := a.Acceptance
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	targetType := strings.ToLower(strings.TrimSpace(string(acc.TargetType)))
	if targetType != string(models.RiskAcceptanceTargetFinding) && targetType != string(models.RiskAcceptanceTargetFingerprint) {
		return false
	}
	targetValue := strings.TrimSpace(acc.TargetValue)
	targetOK := targetValue == ""
	if targetType == string(models.RiskAcceptanceTargetFingerprint) && targetValue == f.Fingerprint {
		targetOK = true
	}
	if targetType == string(models.RiskAcceptanceTargetFinding) && (targetValue == f.ID || targetValue == f.Fingerprint) {
		targetOK = true
	}
	if !targetOK {
		return false
	}
	if cov.HostID != "" && cov.HostID != f.HostID {
		return false
	}
	if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
		return false
	}
	return caseCoveragePinsMatch(cov, f)
}

func caseCVECoverageMatches(a caseRiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding, cve string) bool {
	acc := a.Acceptance
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	if strings.ToLower(strings.TrimSpace(string(acc.TargetType))) != string(models.RiskAcceptanceTargetCVE) {
		return false
	}
	cveID := strings.TrimSpace(cov.CVEID)
	if cveID == "" {
		cveID = strings.TrimSpace(acc.TargetValue)
	}
	if !strings.EqualFold(cveID, cve) {
		return false
	}
	if cov.HostID != "" && cov.HostID != f.HostID {
		return false
	}
	if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
		return false
	}
	return caseCoveragePinsMatch(cov, f)
}

func caseSyntheticRiskSuppression(a caseRiskAcceptance, f models.Finding) models.Suppression {
	expires := a.Acceptance.ExpiresAt
	reason := strings.TrimSpace(a.Acceptance.Justification)
	if reason == "" {
		reason = "risk acceptance " + a.Acceptance.ID
	}
	createdBy := strings.TrimSpace(a.Acceptance.Owner)
	if createdBy == "" {
		createdBy = a.Acceptance.ApproverID
	}
	return models.Suppression{
		ID:          a.Acceptance.ID,
		WorkspaceID: a.Acceptance.WorkspaceID,
		HostID:      a.Acceptance.HostID,
		Fingerprint: f.Fingerprint,
		Reason:      reason,
		CreatedBy:   createdBy,
		ExpiresAt:   &expires,
		CreatedAt:   a.Acceptance.CreatedAt,
	}
}

func caseRiskAcceptanceSuppressionForFinding(acceptances []caseRiskAcceptance, f models.Finding, now time.Time) (models.Suppression, bool) {
	for _, a := range acceptances {
		if !caseRiskAcceptanceActive(a, now) {
			continue
		}
		for _, cov := range a.Coverages {
			if caseCoverageIsZero(cov) {
				continue
			}
			if caseDirectCoverageMatches(a, cov, f) {
				return caseSyntheticRiskSuppression(a, f), true
			}
		}
	}
	cves := models.ExtractFindingCVEs(f)
	if len(cves) == 0 {
		return models.Suppression{}, false
	}
	firstMatch := -1
	for _, cve := range cves {
		matchIdx := -1
		for ai, a := range acceptances {
			if !caseRiskAcceptanceActive(a, now) {
				continue
			}
			for _, cov := range a.Coverages {
				if caseCoverageIsZero(cov) {
					continue
				}
				if caseCVECoverageMatches(a, cov, f, cve) {
					matchIdx = ai
					break
				}
			}
			if matchIdx >= 0 {
				break
			}
		}
		if matchIdx < 0 {
			return models.Suppression{}, false
		}
		if firstMatch < 0 {
			firstMatch = matchIdx
		}
	}
	if firstMatch < 0 {
		return models.Suppression{}, false
	}
	return caseSyntheticRiskSuppression(acceptances[firstMatch], f), true
}

func caseAttachSuppressions(findings []models.Finding, sups []models.Suppression, acceptances []caseRiskAcceptance, now time.Time) []string {
	byHost := make(map[string]models.Suppression, len(sups))
	wildcard := make(map[string]models.Suppression, len(sups))
	for _, sup := range sups {
		if sup.HostID == "" {
			wildcard[sup.Fingerprint] = sup
		} else {
			byHost[sup.HostID+"\x00"+sup.Fingerprint] = sup
		}
	}
	var reopened []string
	for i := range findings {
		if findings[i].Status == models.FindingStatusResolved {
			findings[i].Suppression = nil
			continue
		}
		if sup, ok := byHost[findings[i].HostID+"\x00"+findings[i].Fingerprint]; ok {
			supCopy := sup
			findings[i].Suppression = &supCopy
			continue
		}
		if sup, ok := wildcard[findings[i].Fingerprint]; ok {
			supCopy := sup
			findings[i].Suppression = &supCopy
			continue
		}
		if riskSup, ok := caseRiskAcceptanceSuppressionForFinding(acceptances, findings[i], now); ok {
			supCopy := riskSup
			findings[i].Suppression = &supCopy
			continue
		}
		if findings[i].Status == models.FindingStatusSuppressed {
			findings[i].Status = models.FindingStatusOpen
			reopened = append(reopened, findings[i].ID)
		}
	}
	return reopened
}

func caseReconcileExpiredSuppressions(ctx context.Context, tx *sql.Tx, workspaceID string, now time.Time) error {
	var hasExpired bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM suppressions WHERE workspace_id = $1 AND expires_at IS NOT NULL AND expires_at <= $2)
		 OR EXISTS(SELECT 1 FROM risk_acceptances WHERE workspace_id = $1 AND status = $3 AND expires_at <= $2)`,
		workspaceID, now, string(models.RiskAcceptanceStatusActive)).Scan(&hasExpired); err != nil {
		return SanitizeError(err)
	}
	if !hasExpired {
		return nil
	}
	if _, _, err := entExpireWorkspaceRiskAcceptancesTx(ctx, tx, workspaceID, now); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT id, host_id, fingerprint, evidence_json, cve_ids_json, service
		 FROM findings WHERE workspace_id = $1 AND status = $2`,
		workspaceID, string(models.FindingStatusSuppressed))
	if err != nil {
		return SanitizeError(err)
	}
	var suppressed []models.Finding
	for rows.Next() {
		var f models.Finding
		var evidenceJSON, cveIDsJSON string
		if err := rows.Scan(&f.ID, &f.HostID, &f.Fingerprint, &evidenceJSON, &cveIDsJSON, &f.Service); err != nil {
			rows.Close()
			return SanitizeError(err)
		}
		f.Status = models.FindingStatusSuppressed
		f.Evidence = caseDecodeAnyMap(evidenceJSON)
		f.CVEIDs = decodeStrings(cveIDsJSON)
		suppressed = append(suppressed, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return SanitizeError(err)
	}
	if len(suppressed) == 0 {
		return nil
	}
	supRows, err := tx.QueryContext(ctx,
		`SELECT id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at
		 FROM suppressions WHERE workspace_id = $1 AND (expires_at IS NULL OR expires_at > $2)`, workspaceID, now)
	if err != nil {
		return SanitizeError(err)
	}
	var activeSups []models.Suppression
	for supRows.Next() {
		sup, err := scanCaseSuppression(supRows)
		if err != nil {
			supRows.Close()
			return SanitizeError(err)
		}
		activeSups = append(activeSups, sup)
	}
	supRows.Close()
	if err := supRows.Err(); err != nil {
		return SanitizeError(err)
	}
	acceptances, err := caseLoadActiveRiskAcceptancesTx(ctx, tx, workspaceID, now)
	if err != nil {
		return err
	}
	byHost := make(map[string]models.Suppression, len(activeSups))
	wildcard := make(map[string]models.Suppression, len(activeSups))
	for _, sup := range activeSups {
		if sup.HostID == "" {
			wildcard[sup.Fingerprint] = sup
		} else {
			byHost[sup.HostID+"\x00"+sup.Fingerprint] = sup
		}
	}
	changedHosts := map[string]struct{}{}
	for _, f := range suppressed {
		covered := false
		if _, ok := byHost[f.HostID+"\x00"+f.Fingerprint]; ok {
			covered = true
		} else if _, ok := wildcard[f.Fingerprint]; ok {
			covered = true
		} else if _, ok := caseRiskAcceptanceSuppressionForFinding(acceptances, f, now); ok {
			covered = true
		}
		if covered {
			continue
		}
		n, err := rowsAffected(tx.ExecContext(ctx,
			`UPDATE findings SET status = $3, resolved_at = NULL WHERE workspace_id = $1 AND id = $2 AND status = $4`,
			workspaceID, f.ID, string(models.FindingStatusOpen), string(models.FindingStatusSuppressed)))
		if err != nil {
			return err
		}
		if n == 1 && f.HostID != "" {
			changedHosts[f.HostID] = struct{}{}
		}
	}
	return entApplyHostSuppressionEffects(ctx, tx, workspaceID, changedHosts, now)
}

const caseOpenFindingColumns = `f.id, f.workspace_id, f.host_id, f.snapshot_id, f.fingerprint, f.rule_id, f.category,
	f.severity, f.status, f.title, f.description, f.evidence_json, f.reachability_json, f.remediation, f.remediation_cmd,
	f.toxic_factors_json, f.cve_ids_json, f.port, f.service, f.first_seen_at, f.last_seen_at, f.resolved_at`

func scanCaseOpenFinding(row rowScanner) (models.Finding, error) {
	var f models.Finding
	var category, severity, status string
	var evidence, reachability, toxic, cves, hostname string
	var resolved sql.NullTime
	err := row.Scan(&f.ID, &f.WorkspaceID, &f.HostID, &f.SnapshotID, &f.Fingerprint, &f.RuleID, &category, &severity, &status,
		&f.Title, &f.Description, &evidence, &reachability, &f.Remediation, &f.RemediationCmd, &toxic, &cves, &f.Port, &f.Service,
		&f.FirstSeenAt, &f.LastSeenAt, &resolved, &hostname)
	if err != nil {
		return f, err
	}
	f.Category = models.FindingCategory(category)
	f.Severity = models.Severity(severity)
	f.Status = models.FindingStatus(status)
	f.Evidence = caseDecodeAnyMap(evidence)
	f.Reachability = findingsDecodeReachability(reachability)
	f.ToxicFactors = decodeStrings(toxic)
	f.CVEIDs = decodeStrings(cves)
	f.ResolvedAt = nullTimePtr(resolved)
	f.Hostname = hostname
	return f, nil
}

func (s *PostgresStore) LoadOpenCaseFindings(ctx context.Context, workspaceID, caseID string) (store.OpenCaseFindings, error) {
	nowTime := time.Now().UTC()
	return withTxResult(ctx, s, func(tx *sql.Tx) (store.OpenCaseFindings, error) {
		var res store.OpenCaseFindings
		if err := caseReconcileExpiredSuppressions(ctx, tx, workspaceID, nowTime); err != nil {
			return res, err
		}
		res.Findings = []models.Finding{}
		type caseLink struct {
			findingID   string
			firstSeenMs int64
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT finding_id, first_seen_ms FROM case_findings WHERE workspace_id = $1 AND case_id = $2 AND active = TRUE`,
			workspaceID, caseID)
		if err != nil {
			return res, SanitizeError(err)
		}
		var links []caseLink
		for rows.Next() {
			var link caseLink
			if err := rows.Scan(&link.findingID, &link.firstSeenMs); err != nil {
				rows.Close()
				return res, SanitizeError(err)
			}
			links = append(links, link)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return res, SanitizeError(err)
		}
		res.ActiveLinkCount = len(links)
		if len(links) == 0 {
			return res, nil
		}
		sort.Slice(links, func(i, j int) bool {
			if links[i].firstSeenMs != links[j].firstSeenMs {
				return links[i].firstSeenMs < links[j].firstSeenMs
			}
			return links[i].findingID < links[j].findingID
		})
		findingIDs := make([]string, 0, len(links))
		for _, link := range links {
			if link.findingID != "" {
				findingIDs = append(findingIDs, link.findingID)
			}
		}
		byID := make(map[string]models.Finding, len(findingIDs))
		for _, chunk := range sqlutil.ChunkStrings(caseDedupeExactNonEmpty(findingIDs), caseBatchChunkSize) {
			fRows, err := tx.QueryContext(ctx,
				`SELECT `+caseOpenFindingColumns+`, COALESCE(h.hostname, '')
				 FROM findings f LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id
				 WHERE f.workspace_id = $1 AND f.id = ANY($2::text[]) AND f.status <> $3`,
				workspaceID, chunk, string(models.FindingStatusResolved))
			if err != nil {
				return res, SanitizeError(err)
			}
			for fRows.Next() {
				f, err := scanCaseOpenFinding(fRows)
				if err != nil {
					fRows.Close()
					return res, SanitizeError(err)
				}
				byID[f.ID] = f
			}
			fRows.Close()
			if err := fRows.Err(); err != nil {
				return res, SanitizeError(err)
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
		for _, chunk := range sqlutil.ChunkStrings(fingerprints, caseBatchChunkSize) {
			supRows, err := tx.QueryContext(ctx,
				`SELECT id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at
				 FROM suppressions WHERE workspace_id = $1 AND fingerprint = ANY($2::text[])
				   AND (expires_at IS NULL OR expires_at > $3)`, workspaceID, chunk, nowTime)
			if err != nil {
				return res, SanitizeError(err)
			}
			for supRows.Next() {
				sup, err := scanCaseSuppression(supRows)
				if err != nil {
					supRows.Close()
					return res, SanitizeError(err)
				}
				sups = append(sups, sup)
			}
			supRows.Close()
			if err := supRows.Err(); err != nil {
				return res, SanitizeError(err)
			}
		}
		acceptances, err := caseLoadActiveRiskAcceptancesTx(ctx, tx, workspaceID, nowTime)
		if err != nil {
			return res, err
		}
		reopened := caseAttachSuppressions(candidates, sups, acceptances, nowTime)
		staleReopen := map[string]struct{}{}
		reopenedHosts := map[string]struct{}{}
		hostByFinding := make(map[string]string, len(candidates))
		for _, f := range candidates {
			hostByFinding[f.ID] = f.HostID
		}
		for _, findingID := range reopened {
			n, err := rowsAffected(tx.ExecContext(ctx,
				`UPDATE findings SET status = $3, resolved_at = NULL WHERE workspace_id = $1 AND id = $2 AND status = $4`,
				workspaceID, findingID, string(models.FindingStatusOpen), string(models.FindingStatusSuppressed)))
			if err != nil {
				return res, err
			}
			if n == 0 {
				staleReopen[findingID] = struct{}{}
			} else if hostID := hostByFinding[findingID]; hostID != "" {
				reopenedHosts[hostID] = struct{}{}
			}
		}
		if len(reopenedHosts) > 0 {
			if err := invalidateHostCaseVerificationTx(ctx, tx, workspaceID, reopenedHosts); err != nil {
				return res, err
			}
		}
		for _, f := range candidates {
			if f.Status != models.FindingStatusOpen {
				continue
			}
			if _, skip := staleReopen[f.ID]; skip {
				continue
			}
			res.Findings = append(res.Findings, f)
			if models.SeverityRank(f.Severity) > models.SeverityRank(res.MaxSeverity) {
				res.MaxSeverity = f.Severity
			}
		}
		return res, nil
	})
}

func (s *PostgresStore) GetActiveCaseForFinding(ctx context.Context, workspaceID, findingID string) (*models.Case, error) {
	c, err := scanCase(s.db.QueryRowContext(ctx,
		`SELECT `+caseSelectColumns+caseSelectFrom+`
		 JOIN case_findings cf ON cf.workspace_id = c.workspace_id AND cf.case_id = c.id
		 WHERE cf.workspace_id = $1 AND cf.finding_id = $2 AND cf.active = TRUE
		   AND c.closed_ms IS NULL AND c.detached_ms IS NULL AND c.state <> 'closed'
		 LIMIT 1`, workspaceID, findingID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &c, nil
}

func (s *PostgresStore) GetActiveCasesForFindings(ctx context.Context, workspaceID string, findingIDs []string) (map[string]models.Case, error) {
	out := map[string]models.Case{}
	ids := caseDedupeExactNonEmpty(findingIDs)
	if len(ids) == 0 {
		return out, nil
	}
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		findingCase := make(map[string]string)
		var caseIDs []string
		seenCases := make(map[string]struct{})
		for _, chunk := range sqlutil.ChunkStrings(ids, caseBatchChunkSize) {
			rows, err := tx.QueryContext(ctx,
				`SELECT cf.finding_id, c.id FROM case_findings cf
				 JOIN cases c ON c.workspace_id = cf.workspace_id AND c.id = cf.case_id
				 WHERE cf.workspace_id = $1 AND cf.finding_id = ANY($2::text[]) AND cf.active = TRUE
				   AND c.closed_ms IS NULL AND c.detached_ms IS NULL AND c.state <> 'closed'`,
				workspaceID, chunk)
			if err != nil {
				return SanitizeError(err)
			}
			for rows.Next() {
				var findingID, caseID string
				if err := rows.Scan(&findingID, &caseID); err != nil {
					rows.Close()
					return SanitizeError(err)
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
				return SanitizeError(err)
			}
		}
		if len(caseIDs) == 0 {
			return nil
		}
		hydrated := make(map[string]models.Case, len(caseIDs))
		for _, chunk := range sqlutil.ChunkStrings(caseIDs, caseBatchChunkSize) {
			rows, err := tx.QueryContext(ctx,
				`SELECT `+caseSelectColumns+caseSelectFrom+`
				 WHERE c.workspace_id = $1 AND c.id = ANY($2::text[])`, workspaceID, chunk)
			if err != nil {
				return SanitizeError(err)
			}
			for rows.Next() {
				c, err := scanCase(rows)
				if err != nil {
					rows.Close()
					return SanitizeError(err)
				}
				hydrated[c.ID] = c
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return SanitizeError(err)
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
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) ListHostCaseMaxEpisodes(ctx context.Context, workspaceID, hostID string) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT case_key, MAX(episode) FROM cases WHERE workspace_id = $1 AND host_id = $2 GROUP BY case_key`,
		workspaceID, hostID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var caseKey []byte
		var maxEpisode int64
		if err := rows.Scan(&caseKey, &maxEpisode); err != nil {
			return nil, SanitizeError(err)
		}
		out[hex.EncodeToString(caseKey)] = int(maxEpisode)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetHostCaseState(ctx context.Context, workspaceID, hostID string) (*models.HostCaseState, error) {
	var st models.HostCaseState
	err := s.db.QueryRowContext(ctx,
		`SELECT workspace_id, id, revision, latest_snapshot_id, case_generation, case_pending, verification_snapshot_id, verification_case_gen, evidence_epoch
		 FROM hosts WHERE workspace_id = $1 AND id = $2`,
		workspaceID, hostID).Scan(&st.WorkspaceID, &st.HostID, &st.Revision, &st.LatestSnapshotID, &st.CaseGeneration, &st.CasePending, &st.VerificationSnapshotID, &st.VerificationCaseGen, &st.EvidenceEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &st, nil
}

func (s *PostgresStore) ListPendingCaseHosts(ctx context.Context, limit int) ([]models.HostCaseState, error) {
	return s.ListHostsWithPendingCasesAfter(ctx, "", "", limit)
}

func (s *PostgresStore) ListHostsWithPendingCasesAfter(ctx context.Context, afterWorkspaceID, afterHostID string, limit int) ([]store.PendingCaseHost, error) {
	return s.ListHostsWithPendingCasesAtAfter(ctx, afterWorkspaceID, afterHostID, time.Now().UTC().UnixMilli(), limit)
}

func (s *PostgresStore) ListHostsWithPendingCasesAtAfter(ctx context.Context, afterWorkspaceID, afterHostID string, nowMs int64, limit int) ([]store.PendingCaseHost, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	nowMs = caseNowMs(nowMs)
	rows, err := s.db.QueryContext(ctx,
		`SELECT h.workspace_id, h.id, h.revision, h.latest_snapshot_id, h.case_generation, h.case_pending,
		        h.verification_snapshot_id, h.verification_case_gen, h.evidence_epoch
		 FROM hosts h
		 WHERE (h.case_pending
		   OR EXISTS (SELECT 1 FROM cases c WHERE c.workspace_id = h.workspace_id AND c.host_id = h.id
		     AND c.state = 'accepted_risk' AND c.closed_ms IS NULL AND c.detached_ms IS NULL
		     AND (c.accepted_until_ms IS NULL OR c.accepted_until_ms <= $3)))
		   AND (($1 = '' AND $2 = '') OR (h.workspace_id, h.id) > ($1, $2))
		 ORDER BY h.workspace_id ASC, h.id ASC LIMIT $4`, afterWorkspaceID, afterHostID, nowMs, limit)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []store.PendingCaseHost{}
	for rows.Next() {
		var st models.HostCaseState
		if err := rows.Scan(&st.WorkspaceID, &st.HostID, &st.Revision, &st.LatestSnapshotID, &st.CaseGeneration, &st.CasePending, &st.VerificationSnapshotID, &st.VerificationCaseGen, &st.EvidenceEpoch); err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, st)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) SetHostEvidenceEpoch(ctx context.Context, workspaceID, hostID, epoch string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET evidence_epoch = $1 WHERE workspace_id = $2 AND id = $3`, epoch, workspaceID, hostID)
	return notFoundIfEmpty(res, err)
}

func (s *PostgresStore) SaveSnapshotEvidenceMeta(ctx context.Context, meta models.SnapshotEvidenceMeta) error {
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
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, collectors_encoding, collectors_blob, collectors_raw_len, collectors_sha256, osv_failed, osv_recorded, collected_at_present, created_ms)
		 VALUES($1, $2, $3, $4, '{}', $5, $6, $7, $8, $9, $10, $11, $12)
		 ON CONFLICT (workspace_id, snapshot_id) DO UPDATE SET
		 host_id = EXCLUDED.host_id,
		 evidence_epoch = EXCLUDED.evidence_epoch,
		 collectors_json = EXCLUDED.collectors_json,
		 collectors_encoding = EXCLUDED.collectors_encoding,
		 collectors_blob = EXCLUDED.collectors_blob,
		 collectors_raw_len = EXCLUDED.collectors_raw_len,
		 collectors_sha256 = EXCLUDED.collectors_sha256,
		 osv_failed = EXCLUDED.osv_failed,
		 osv_recorded = EXCLUDED.osv_recorded,
		 collected_at_present = EXCLUDED.collected_at_present`,
		meta.WorkspaceID, meta.SnapshotID, meta.HostID, meta.EvidenceEpoch, evidenceEncodingZlibV1, collectorsBlob, int64(collectorsRawLen), collectorsSum,
		meta.OSVFailed, meta.OSVOutcomeRecorded, meta.CollectedAtPresent, createdMs)
	return SanitizeError(err)
}

func (s *PostgresStore) UpdateSnapshotEvidenceOSVFailed(ctx context.Context, workspaceID, snapshotID string, osvFailed bool) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE snapshot_evidence_meta SET osv_failed = $1, osv_recorded = TRUE WHERE workspace_id = $2 AND snapshot_id = $3`,
		osvFailed, workspaceID, snapshotID)
	return notFoundIfEmpty(res, err)
}

func (s *PostgresStore) GetSnapshotEvidenceMeta(ctx context.Context, workspaceID, snapshotID string) (*models.SnapshotEvidenceMeta, error) {
	var meta models.SnapshotEvidenceMeta
	var collectorsEncoding int
	var collectorsJSON string
	var collectorsBlob, collectorsSHA []byte
	var collectorsRawLen int64
	err := s.db.QueryRowContext(ctx,
		`SELECT workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, collectors_encoding, collectors_blob, collectors_raw_len, collectors_sha256, osv_failed, osv_recorded, collected_at_present, created_ms
		 FROM snapshot_evidence_meta WHERE workspace_id = $1 AND snapshot_id = $2`,
		workspaceID, snapshotID).Scan(&meta.WorkspaceID, &meta.SnapshotID, &meta.HostID, &meta.EvidenceEpoch,
		&collectorsJSON, &collectorsEncoding, &collectorsBlob, &collectorsRawLen, &collectorsSHA,
		&meta.OSVFailed, &meta.OSVOutcomeRecorded, &meta.CollectedAtPresent, &meta.CreatedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	if collectorsRawLen < 0 || collectorsRawLen > int64(maxCaseDecodedEvidenceMetaBytes) {
		return nil, fmt.Errorf("invalid collectors_raw_len %d", collectorsRawLen)
	}
	decodedCollectors, err := decodeEvidenceCollectors(collectorsEncoding, collectorsJSON, collectorsBlob, int(collectorsRawLen), collectorsSHA)
	if err != nil {
		return nil, err
	}
	meta.CollectorsJSON = decodedCollectors
	return &meta, nil
}

func validateCaseHashes(c models.Case, existing *models.Case) ([]byte, error) {
	if len(c.CaseKey) == 0 && existing != nil {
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

type activeReconciledCase struct {
	ID              string
	Version         int64
	CaseKey         []byte
	TargetJSON      string
	Severity        models.Severity
	MemberHash      []byte
	RouteInputsHash string
}

func loadActiveReconciledCasesTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) (map[string]activeReconciledCase, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, version, case_key, target_json, severity, member_hash, route_inputs_hash
		 FROM cases WHERE workspace_id = $1 AND host_id = $2 AND closed_ms IS NULL AND detached_ms IS NULL`,
		workspaceID, hostID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := map[string]activeReconciledCase{}
	for rows.Next() {
		var ac activeReconciledCase
		if err := rows.Scan(&ac.ID, &ac.Version, &ac.CaseKey, &ac.TargetJSON, &ac.Severity, &ac.MemberHash, &ac.RouteInputsHash); err != nil {
			return nil, SanitizeError(err)
		}
		out[ac.ID] = ac
	}
	return out, SanitizeError(rows.Err())
}

func upsertReconciledCaseTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, c models.Case, nowMs int64, activeCases map[string]activeReconciledCase, activeKeys map[string]struct{}) (string, error) {
	if c.Kind == "" {
		c.Kind = models.CaseKindFallback
	}
	if !models.ValidCaseKind(c.Kind) {
		return "", fmt.Errorf("invalid case kind %q", c.Kind)
	}
	if c.State != "" && !models.ValidCaseState(c.State) {
		return "", fmt.Errorf("invalid case state %q", c.State)
	}
	if c.State == models.CaseStateVerified || c.ResolutionKind == models.CaseResolutionVerified {
		return "", store.ErrInvalidTransition
	}
	var existing *activeReconciledCase
	if c.Version > 0 {
		if c.ID == "" {
			return "", store.ErrStaleCaseVersion
		}
		ac, ok := activeCases[c.ID]
		if !ok || ac.Version != c.Version {
			return "", store.ErrStaleCaseVersion
		}
		existing = &ac
	} else if c.Version < 0 {
		return "", store.ErrStaleCaseVersion
	} else {
		if c.ID != "" {
			if _, ok := activeCases[c.ID]; ok {
				return "", store.ErrStaleCaseVersion
			}
			var exists bool
			if err := tx.QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM cases WHERE workspace_id = $1 AND id = $2 AND closed_ms IS NULL AND detached_ms IS NULL)`,
				workspaceID, c.ID).Scan(&exists); err != nil {
				return "", SanitizeError(err)
			}
			if exists {
				return "", store.ErrStaleCaseVersion
			}
		}
		if len(c.CaseKey) > 0 {
			if _, ok := activeKeys[string(c.CaseKey)]; ok {
				return "", store.ErrStaleCaseVersion
			}
			var exists bool
			if err := tx.QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM cases WHERE workspace_id = $1 AND case_key = $2 AND closed_ms IS NULL AND detached_ms IS NULL)`,
				workspaceID, c.CaseKey).Scan(&exists); err != nil {
				return "", SanitizeError(err)
			}
			if exists {
				return "", store.ErrStaleCaseVersion
			}
		}
	}
	var existingCase *models.Case
	if existing != nil {
		existingCase = &models.Case{ID: existing.ID, Version: existing.Version, CaseKey: existing.CaseKey,
			TargetJSON: existing.TargetJSON, Severity: existing.Severity, MemberHash: existing.MemberHash}
	}
	memberHash, err := validateCaseHashes(c, existingCase)
	if err != nil {
		return "", err
	}
	if existing != nil {
		targetJSON, err := encodeCaseTarget(c, existing.TargetJSON)
		if err != nil {
			return "", err
		}
		severity := c.Severity
		if severity == "" {
			severity = existing.Severity
		}
		lastSeen := c.LastSeenMs
		if lastSeen <= 0 {
			lastSeen = nowMs
		}
		routeInputsHash := c.RouteInputsHash
		if routeInputsHash == "" {
			routeInputsHash = existing.RouteInputsHash
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE cases SET target_json = $1, severity = $2, version = version + 1,
			 member_hash = $3, updated_ms = $4, last_seen_ms = $5, route_inputs_hash = $6,
			 state = CASE WHEN state = 'accepted_risk' AND (accepted_until_ms IS NULL OR accepted_until_ms <= $4) THEN 'open' ELSE state END,
			 accepted_until_ms = CASE WHEN state = 'accepted_risk' AND (accepted_until_ms IS NULL OR accepted_until_ms <= $4) THEN NULL ELSE accepted_until_ms END
			 WHERE workspace_id = $7 AND id = $8 AND version = $9 AND closed_ms IS NULL AND detached_ms IS NULL`,
			targetJSON, string(severity), memberHash, nowMs, lastSeen, routeInputsHash, workspaceID, existing.ID, c.Version)
		if err != nil {
			return "", mapConflict(err)
		}
		n, err := rowsAffected(res, nil)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", store.ErrStaleCaseVersion
		}
		updated := *existing
		updated.Version = c.Version + 1
		updated.TargetJSON = targetJSON
		updated.Severity = severity
		updated.MemberHash = memberHash
		updated.RouteInputsHash = routeInputsHash
		activeCases[existing.ID] = updated
		return existing.ID, nil
	}
	targetJSON, err := encodeCaseTarget(c, "")
	if err != nil {
		return "", err
	}
	deliveryJSON, err := encodeCaseDeliveryState(c, "")
	if err != nil {
		return "", err
	}
	caseID := c.ID
	if caseID == "" {
		caseID = id.New("case")
	}
	var maxEpisode int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(episode), 0) FROM cases WHERE workspace_id = $1 AND case_key = $2`,
		workspaceID, c.CaseKey).Scan(&maxEpisode); err != nil {
		return "", SanitizeError(err)
	}
	episode := int(maxEpisode) + 1
	state := c.State
	if state == "" {
		state = models.CaseStateOpen
	}
	createdMs := c.CreatedMs
	if createdMs <= 0 {
		createdMs = nowMs
	}
	lastSeen := c.LastSeenMs
	if lastSeen <= 0 {
		lastSeen = nowMs
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO cases(workspace_id, id, host_id, case_key, episode, kind, target_json, state, severity, version, member_hash,
		 created_ms, updated_ms, last_seen_ms, acknowledged_by, acknowledged_ms, active_change_id, blocked_reason,
		 accepted_until_ms, resolution_kind, resolution_reason, closed_ms, detached_ms, delivery_state_json, open_notified, open_notified_severity, route_inputs_hash)
		 VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, NULL, NULL, $22, $23, $24, $25)`,
		workspaceID, caseID, hostID, c.CaseKey, episode, string(c.Kind), targetJSON, string(state), string(c.Severity), 1,
		memberHash, createdMs, nowMs, lastSeen, caseNullableString(c.AcknowledgedBy), caseNullableInt64Ptr(c.AcknowledgedMs),
		caseNullableString(c.ActiveChangeID), caseNullableString(c.BlockedReason), caseNullableInt64Ptr(c.AcceptedUntilMs),
		caseNullableString(c.ResolutionKind), caseNullableString(c.ResolutionReason), deliveryJSON, c.OpenNotified, string(c.OpenNotifiedSeverity), c.RouteInputsHash); err != nil {
		return "", mapConflict(err)
	}
	activeCases[caseID] = activeReconciledCase{
		ID: caseID, Version: 1, CaseKey: append([]byte(nil), c.CaseKey...),
		TargetJSON: targetJSON, Severity: c.Severity, MemberHash: append([]byte(nil), memberHash...),
		RouteInputsHash: c.RouteInputsHash,
	}
	activeKeys[string(c.CaseKey)] = struct{}{}
	return caseID, nil
}

func syncCaseFindingsTx(ctx context.Context, tx *sql.Tx, workspaceID, caseID string, findings []models.CaseFinding, nowMs int64, caseKnown bool) error {
	if !caseKnown {
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM cases WHERE workspace_id = $1 AND id = $2`, workspaceID, caseID).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return SanitizeError(err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE case_findings SET active = FALSE WHERE workspace_id = $1 AND case_id = $2 AND active = TRUE`, workspaceID, caseID); err != nil {
		return SanitizeError(err)
	}
	if len(findings) == 0 {
		return nil
	}
	type preparedCaseFinding struct {
		findingID    string
		fingerprint  string
		ruleID       string
		category     models.FindingCategory
		targetHash   []byte
		firstSeenMs  int64
		lastSeenMs   int64
		evidenceHash any
	}
	prepared := make([]preparedCaseFinding, 0, len(findings))
	findingIDs := make([]string, 0, len(findings))
	for _, f := range findings {
		if len(f.TargetHash) != 32 {
			return fmt.Errorf("case finding target_hash must be 32 bytes")
		}
		if len(f.EvidenceHash) != 0 && len(f.EvidenceHash) != 32 {
			return fmt.Errorf("case finding evidence_hash must be 32 bytes")
		}
		firstSeen := f.FirstSeenMs
		if firstSeen <= 0 {
			firstSeen = nowMs
		}
		lastSeen := f.LastSeenMs
		if lastSeen <= 0 {
			lastSeen = nowMs
		}
		var evidenceHash any
		if len(f.EvidenceHash) == 32 {
			evidenceHash = f.EvidenceHash
		}
		prepared = append(prepared, preparedCaseFinding{
			findingID: f.FindingID, fingerprint: f.Fingerprint, ruleID: f.RuleID,
			category: f.Category, targetHash: f.TargetHash, firstSeenMs: firstSeen,
			lastSeenMs: lastSeen, evidenceHash: evidenceHash,
		})
		findingIDs = append(findingIDs, f.FindingID)
	}
	for _, chunk := range sqlutil.ChunkStrings(findingIDs, 64) {
		if _, err := tx.ExecContext(ctx,
			`UPDATE case_findings SET active = FALSE
			 WHERE workspace_id = $1 AND active = TRUE AND case_id <> $2 AND finding_id = ANY($3::text[])`,
			workspaceID, caseID, chunk); err != nil {
			return SanitizeError(err)
		}
	}
	for _, f := range prepared {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active, evidence_hash)
			 VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, $10)
			 ON CONFLICT (workspace_id, case_id, finding_id) DO UPDATE SET
			 fingerprint = EXCLUDED.fingerprint,
			 rule_id = EXCLUDED.rule_id,
			 category = EXCLUDED.category,
			 target_hash = EXCLUDED.target_hash,
			 last_seen_ms = EXCLUDED.last_seen_ms,
			 active = TRUE,
			 evidence_hash = EXCLUDED.evidence_hash`,
			workspaceID, caseID, f.findingID, f.fingerprint, f.ruleID, string(f.category),
			f.targetHash, f.firstSeenMs, f.lastSeenMs, f.evidenceHash); err != nil {
			return mapConflict(err)
		}
	}
	return nil
}

func caseOutboxMaxAttemptsTx(ctx context.Context, tx *sql.Tx, workspaceID, kind string) int {
	if kind != models.DeliveryKindWebhook && kind != models.DeliveryKindCaseWebhook {
		return 5
	}
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT options_json FROM policies WHERE workspace_id = $1`, workspaceID).Scan(&raw); err != nil {
		return 5
	}
	var opts models.PolicyOptions
	if decodeStrictOptions(raw, &opts) != nil || opts.NotificationMaxAttempts == nil ||
		*opts.NotificationMaxAttempts < 1 || *opts.NotificationMaxAttempts > 10 {
		return 5
	}
	return *opts.NotificationMaxAttempts
}

func caseEnqueueOutboxItemsTx(ctx context.Context, tx *sql.Tx, items []models.DeliveryOutboxItem, workspaceID string, nowMs int64) error {
	if len(items) == 0 {
		return nil
	}
	now := time.UnixMilli(caseNowMs(nowMs)).UTC()
	seenIDs := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item.WorkspaceID == "" {
			item.WorkspaceID = workspaceID
		}
		if item.WorkspaceID != workspaceID {
			return fmt.Errorf("delivery outbox item workspace %q does not match %q", item.WorkspaceID, workspaceID)
		}
		if item.ID != "" {
			if _, dup := seenIDs[item.ID]; dup {
				return fmt.Errorf("delivery outbox item id %q is duplicated", item.ID)
			}
			seenIDs[item.ID] = struct{}{}
		}
		if item.MaxAttempts <= 0 {
			item.MaxAttempts = caseOutboxMaxAttemptsTx(ctx, tx, item.WorkspaceID, item.Kind)
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = now
		}
		if item.UpdatedAt.IsZero() {
			item.UpdatedAt = now
		}
		if item.NextAttemptAt.IsZero() {
			item.NextAttemptAt = item.CreatedAt
		}
		if _, err := enqueueDeliveryTx(ctx, tx, item); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) ApplyHostCaseReconciliation(ctx context.Context, update store.CaseReconcileHostUpdate) error {
	if update.WorkspaceID == "" || update.HostID == "" {
		return fmt.Errorf("workspace_id and host_id are required")
	}
	nowMs := caseNowMs(update.NowMs)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var revision, generation int64
		var verificationSnapshot, latestSnapshot string
		err := tx.QueryRowContext(ctx,
			`SELECT revision, case_generation, verification_snapshot_id, latest_snapshot_id FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			update.WorkspaceID, update.HostID).Scan(&revision, &generation, &verificationSnapshot, &latestSnapshot)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		snapshotOK := verificationSnapshot == update.ExpectedSnapshotID
		if !snapshotOK && verificationSnapshot == "" && latestSnapshot == update.ExpectedSnapshotID {
			snapshotOK = true
		}
		if revision != update.ExpectedHostRevision || generation != update.ExpectedCaseGeneration || !snapshotOK {
			return store.ErrStaleRevision
		}
		activeCases, err := loadActiveReconciledCasesTx(ctx, tx, update.WorkspaceID, update.HostID)
		if err != nil {
			return err
		}
		activeKeys := make(map[string]struct{}, len(activeCases))
		for _, ac := range activeCases {
			activeKeys[string(ac.CaseKey)] = struct{}{}
		}
		if update.ExpectedActiveCaseVersions != nil {
			if len(activeCases) != len(update.ExpectedActiveCaseVersions) {
				return store.ErrStaleCaseVersion
			}
			for caseID, version := range update.ExpectedActiveCaseVersions {
				got, ok := activeCases[caseID]
				if !ok || got.Version != version {
					return store.ErrStaleCaseVersion
				}
			}
		}
		knownCaseIDs := make(map[string]bool, len(activeCases))
		for caseID := range activeCases {
			knownCaseIDs[caseID] = true
		}
		for _, caseID := range update.RetireVerifiedCaseIDs {
			res, err := tx.ExecContext(ctx,
				`UPDATE cases SET state = $3, resolution_kind = $4, closed_ms = $5, updated_ms = $5, version = version + 1
				 WHERE workspace_id = $1 AND id = $2 AND state = $6 AND closed_ms IS NULL AND detached_ms IS NULL`,
				update.WorkspaceID, caseID, string(models.CaseStateClosed), models.CaseResolutionVerified, nowMs, string(models.CaseStateVerified))
			if err != nil {
				return SanitizeError(err)
			}
			n, err := rowsAffected(res, nil)
			if err != nil {
				return err
			}
			if n != 1 {
				return store.ErrStaleCaseVersion
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE case_findings SET active = FALSE WHERE workspace_id = $1 AND case_id = $2`,
				update.WorkspaceID, caseID); err != nil {
				return SanitizeError(err)
			}
			if ac, ok := activeCases[caseID]; ok {
				delete(activeKeys, string(ac.CaseKey))
			}
			delete(activeCases, caseID)
			knownCaseIDs[caseID] = true
		}
		for _, c := range update.UpsertCases {
			caseID, err := upsertReconciledCaseTx(ctx, tx, update.WorkspaceID, update.HostID, c, nowMs, activeCases, activeKeys)
			if err != nil {
				return err
			}
			knownCaseIDs[caseID] = true
		}
		caseIDs := make([]string, 0, len(update.CaseFindings))
		for caseID := range update.CaseFindings {
			caseIDs = append(caseIDs, caseID)
		}
		sort.Strings(caseIDs)
		for _, caseID := range caseIDs {
			if err := syncCaseFindingsTx(ctx, tx, update.WorkspaceID, caseID, update.CaseFindings[caseID], nowMs, knownCaseIDs[caseID]); err != nil {
				return err
			}
		}
		for _, caseID := range update.DeactivateCaseIDs {
			if _, err := tx.ExecContext(ctx,
				`UPDATE case_findings SET active = FALSE WHERE workspace_id = $1 AND case_id = $2`, update.WorkspaceID, caseID); err != nil {
				return SanitizeError(err)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE cases SET state = $3, closed_ms = $4, updated_ms = $4, version = version + 1
				 WHERE workspace_id = $1 AND id = $2 AND closed_ms IS NULL AND detached_ms IS NULL`,
				update.WorkspaceID, caseID, string(models.CaseStateClosed), nowMs); err != nil {
				return SanitizeError(err)
			}
		}
		for _, blocked := range update.BlockedUpdates {
			if blocked.ExpectedVersion < 1 || strings.TrimSpace(blocked.ActiveChangeID) == "" {
				return store.ErrStaleCaseVersion
			}
			c, err := loadCaseByIDTx(ctx, tx, update.WorkspaceID, blocked.CaseID)
			if err != nil {
				return err
			}
			if c.ClosedMs != nil || c.DetachedMs != nil {
				return store.ErrCaseDetached
			}
			if c.Version != blocked.ExpectedVersion {
				return store.ErrStaleCaseVersion
			}
			updatedMs := blocked.UpdatedMs
			if updatedMs <= 0 {
				updatedMs = nowMs
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE cases SET state = 'verification_blocked', blocked_reason = $1, updated_ms = $2, version = version + 1
				 WHERE workspace_id = $3 AND host_id = $4 AND id = $5 AND active_change_id = $6 AND version = $7
				   AND closed_ms IS NULL AND detached_ms IS NULL AND state IN ('deployed', 'verification_blocked')`,
				caseNullableString(blocked.Reason), updatedMs, update.WorkspaceID, update.HostID, blocked.CaseID,
				blocked.ActiveChangeID, blocked.ExpectedVersion)
			if err != nil {
				return SanitizeError(err)
			}
			n, err := rowsAffected(res, nil)
			if err != nil {
				return err
			}
			if n != 1 {
				return store.ErrStaleCaseVersion
			}
		}
		if err := caseEnqueueOutboxItemsTx(ctx, tx, update.OutboxItems, update.WorkspaceID, nowMs); err != nil {
			return err
		}
		for _, item := range update.OutboxItems {
			if item.Kind != models.DeliveryKindCaseOpened {
				continue
			}
			var payload struct {
				CaseID       string          `json:"case_id"`
				OpenSeverity models.Severity `json:"open_severity"`
				RouteRecheck bool            `json:"route_recheck"`
			}
			if strings.TrimSpace(item.PayloadJSON) != "" {
				if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
					return err
				}
			}
			if payload.RouteRecheck {
				continue
			}
			caseID := payload.CaseID
			if caseID == "" {
				if raw, ok := strings.CutPrefix(item.DedupeKey, "case_opened:"); ok && raw != "" {
					caseID, _, _ = strings.Cut(raw, ":severity:")
				}
			}
			if caseID == "" {
				continue
			}
			var currentSeverity models.Severity
			err := tx.QueryRowContext(ctx,
				`SELECT open_notified_severity FROM cases WHERE workspace_id = $1 AND id = $2`,
				update.WorkspaceID, caseID).Scan(&currentSeverity)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return SanitizeError(err)
			}
			nextSeverity := currentSeverity
			if payload.OpenSeverity != "" && models.SeverityRank(payload.OpenSeverity) > models.SeverityRank(currentSeverity) {
				nextSeverity = payload.OpenSeverity
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE cases SET open_notified = TRUE, open_notified_severity = $1 WHERE workspace_id = $2 AND id = $3`,
				string(nextSeverity), update.WorkspaceID, caseID); err != nil {
				return SanitizeError(err)
			}
		}
		if update.ClearCasePending {
			if _, err := tx.ExecContext(ctx,
				`UPDATE hosts SET case_pending = FALSE WHERE workspace_id = $1 AND id = $2 AND case_generation = $3`,
				update.WorkspaceID, update.HostID, update.ExpectedCaseGeneration); err != nil {
				return SanitizeError(err)
			}
		}
		return nil
	})
}

type caseLifecycleSpec struct {
	validate func(c models.Case) (bool, error)
	apply    func(ctx context.Context, tx *sql.Tx, c models.Case, nowMs int64) ([]models.DeliveryOutboxItem, error)
}

func (s *PostgresStore) runCaseLifecycleTransition(ctx context.Context, params store.CaseLifecycleTransitionParams, spec caseLifecycleSpec) (*models.Case, error) {
	nowMs := caseNowMs(params.NowMs)
	result := models.Case{}
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := lockCaseTx(ctx, tx, params.WorkspaceID, params.CaseID); err != nil {
			return err
		}
		c, err := loadCaseByIDTx(ctx, tx, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		skip, err := spec.validate(c)
		if err != nil {
			return err
		}
		if skip {
			result = c
			return nil
		}
		txNowMs := nowMs
		if c.UpdatedMs > txNowMs {
			txNowMs = c.UpdatedMs
		}
		outboxItems, err := spec.apply(ctx, tx, c, txNowMs)
		if err != nil {
			return err
		}
		if err := caseEnqueueOutboxItemsTx(ctx, tx, outboxItems, params.WorkspaceID, nowMs); err != nil {
			return err
		}
		loaded, err := loadCaseByIDTx(ctx, tx, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		result = loaded
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) AcknowledgeCase(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	return s.runCaseLifecycleTransition(ctx, params, caseLifecycleSpec{
		validate: func(c models.Case) (bool, error) {
			if c.ClosedMs != nil || c.DetachedMs != nil {
				return false, store.ErrCaseDetached
			}
			if c.Version != params.ExpectedCaseVersion {
				return false, store.ErrStaleCaseVersion
			}
			if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
				return false, store.ErrInvalidTransition
			}
			if c.State != models.CaseStateOpen && c.State != models.CaseStateInvestigating {
				return false, store.ErrInvalidTransition
			}
			if c.AcknowledgedBy == params.Actor && c.State == models.CaseStateInvestigating {
				return true, nil
			}
			return false, nil
		},
		apply: func(ctx context.Context, tx *sql.Tx, c models.Case, nowMs int64) ([]models.DeliveryOutboxItem, error) {
			deliveryJSON, channelIDs, err := caseDeliveryStateWithDesiredAction(c, "acknowledge", nowMs)
			if err != nil {
				return nil, err
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE cases SET state = $1, acknowledged_by = $2, acknowledged_ms = $3, updated_ms = $3, delivery_state_json = $4, version = version + 1
				 WHERE workspace_id = $5 AND id = $6 AND version = $7`,
				string(models.CaseStateInvestigating), params.Actor, nowMs, deliveryJSON, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion)
			if err != nil {
				return nil, SanitizeError(err)
			}
			if n, err := rowsAffected(res, nil); err != nil {
				return nil, err
			} else if n != 1 {
				return nil, store.ErrStaleCaseVersion
			}
			return caseAppendChannelOutboxItems(params.OutboxItems, c, channelIDs, params.BuildChannelOutboxItem), nil
		},
	})
}

func (s *PostgresStore) ResolveCaseManual(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	if !models.ValidManualResolutionKind(params.ResolutionKind) {
		return nil, fmt.Errorf("%w: invalid resolution kind %q", store.ErrInvalidTransition, params.ResolutionKind)
	}
	return s.runCaseLifecycleTransition(ctx, params, caseLifecycleSpec{
		validate: func(c models.Case) (bool, error) {
			if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
				return false, store.ErrInvalidTransition
			}
			if c.ClosedMs != nil || c.DetachedMs != nil {
				return false, store.ErrCaseDetached
			}
			if c.Version != params.ExpectedCaseVersion {
				return false, store.ErrStaleCaseVersion
			}
			if !models.IsActiveCaseState(c.State) {
				return false, store.ErrInvalidTransition
			}
			return false, nil
		},
		apply: func(ctx context.Context, tx *sql.Tx, c models.Case, nowMs int64) ([]models.DeliveryOutboxItem, error) {
			deliveryJSON, channelIDs, err := caseDeliveryStateWithDesiredAction(c, "resolve", nowMs)
			if err != nil {
				return nil, err
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE cases SET state = $1, resolution_kind = $2, resolution_reason = $3, closed_ms = $4, updated_ms = $4, delivery_state_json = $5, version = version + 1
				 WHERE workspace_id = $6 AND id = $7 AND version = $8`,
				string(models.CaseStateClosed), params.ResolutionKind, params.Reason, nowMs, deliveryJSON, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion)
			if err != nil {
				return nil, SanitizeError(err)
			}
			if n, err := rowsAffected(res, nil); err != nil {
				return nil, err
			} else if n != 1 {
				return nil, store.ErrStaleCaseVersion
			}
			return caseAppendChannelOutboxItems(params.OutboxItems, c, channelIDs, params.BuildChannelOutboxItem), nil
		},
	})
}

func (s *PostgresStore) AcceptCaseRisk(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	if params.AcceptedUntilMs == nil || *params.AcceptedUntilMs <= caseNowMs(params.NowMs) {
		return nil, fmt.Errorf("%w: accepted_until_ms must be in the future", store.ErrInvalidTransition)
	}
	return s.runCaseLifecycleTransition(ctx, params, caseLifecycleSpec{
		validate: func(c models.Case) (bool, error) {
			if c.ClosedMs != nil || c.DetachedMs != nil {
				return false, store.ErrCaseDetached
			}
			if c.Version != params.ExpectedCaseVersion {
				return false, store.ErrStaleCaseVersion
			}
			if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
				return false, store.ErrInvalidTransition
			}
			if !models.IsActiveCaseState(c.State) {
				return false, store.ErrInvalidTransition
			}
			return false, nil
		},
		apply: func(ctx context.Context, tx *sql.Tx, c models.Case, nowMs int64) ([]models.DeliveryOutboxItem, error) {
			if *params.AcceptedUntilMs <= nowMs {
				return nil, fmt.Errorf("%w: accepted_until_ms must be in the future", store.ErrInvalidTransition)
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE cases SET state = $1, accepted_until_ms = $2, resolution_reason = $3, updated_ms = $4, version = version + 1
				 WHERE workspace_id = $5 AND id = $6 AND version = $7`,
				string(models.CaseStateAcceptedRisk), *params.AcceptedUntilMs, params.Reason, nowMs, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion)
			if err != nil {
				return nil, SanitizeError(err)
			}
			if n, err := rowsAffected(res, nil); err != nil {
				return nil, err
			} else if n != 1 {
				return nil, store.ErrStaleCaseVersion
			}
			return params.OutboxItems, nil
		},
	})
}

func scanCaseChange(row rowScanner) (models.CaseChange, error) {
	var ch models.CaseChange
	var kind, phase string
	var artifact, baselineSnapshot, predicates sql.NullString
	var deployedMs, deploymentRevision, predicateVersion sql.NullInt64
	var baselineMemberHash []byte
	err := row.Scan(&ch.WorkspaceID, &ch.ID, &ch.CaseID, &ch.IdempotencyKey, &ch.RequestHash, &kind,
		&ch.RepositoryRef, &ch.ChangeRef, &ch.CommitDigest, &artifact, &phase, &ch.ActorKind, &ch.ActorID,
		&ch.CreatedMs, &deployedMs, &deploymentRevision, &baselineSnapshot, &baselineMemberHash, &predicateVersion, &predicates)
	if err != nil {
		return ch, err
	}
	ch.Kind = models.CaseChangeKind(kind)
	ch.ArtifactDigest = artifact.String
	ch.Phase = models.CaseChangePhase(phase)
	ch.DeployedMs = caseNullInt64Ptr(deployedMs)
	ch.DeploymentRevision = caseNullInt64Ptr(deploymentRevision)
	ch.BaselineSnapshotID = baselineSnapshot.String
	if len(baselineMemberHash) > 0 {
		ch.BaselineMemberHash = baselineMemberHash
	}
	if predicateVersion.Valid {
		v := int(predicateVersion.Int64)
		ch.PredicateVersion = &v
	}
	ch.PredicatesJSON = predicates.String
	return ch, nil
}

func caseKindPredicateFamily(kind models.CaseKind) string {
	switch kind {
	case models.CaseKindPackage:
		return "package"
	case models.CaseKindContainerPackage:
		return "container_package"
	case models.CaseKindPort:
		return "port"
	case models.CaseKindSSH:
		return "ssh"
	case models.CaseKindTLS:
		return "tls"
	default:
		return "fallback"
	}
}

func validateDeployedCaseChangeTx(ctx context.Context, tx *sql.Tx, params store.RecordCaseChangeParams, c models.Case, ch *models.CaseChange) error {
	if params.ExpectedCaseGeneration < 1 {
		return fmt.Errorf("%w: expected_case_generation must be >= 1", store.ErrInvalidTransition)
	}
	if strings.TrimSpace(params.NewEvidenceEpoch) == "" {
		return fmt.Errorf("%w: new_evidence_epoch is required", store.ErrInvalidTransition)
	}
	if ch.DeploymentRevision == nil || *ch.DeploymentRevision < 1 {
		return fmt.Errorf("%w: deployment_revision must be >= 1", store.ErrInvalidTransition)
	}
	if strings.TrimSpace(ch.BaselineSnapshotID) == "" {
		return fmt.Errorf("%w: baseline_snapshot_id is required", store.ErrInvalidTransition)
	}
	if len(ch.BaselineMemberHash) != 32 {
		return fmt.Errorf("%w: baseline_member_hash is required", store.ErrInvalidTransition)
	}
	if ch.PredicateVersion == nil || *ch.PredicateVersion != 1 {
		return fmt.Errorf("%w: predicate_version must be 1", store.ErrInvalidTransition)
	}
	if strings.TrimSpace(ch.PredicatesJSON) == "" || len(ch.PredicatesJSON) > models.MaxCasePredicatesJSONBytes || !json.Valid([]byte(ch.PredicatesJSON)) {
		return fmt.Errorf("%w: predicates_json is invalid or too large", store.ErrInvalidTransition)
	}
	var set models.FrozenPredicateSet
	if err := json.Unmarshal([]byte(ch.PredicatesJSON), &set); err != nil {
		return fmt.Errorf("%w: predicates_json is invalid", store.ErrInvalidTransition)
	}
	if set.Version != *ch.PredicateVersion || set.CaseKind != c.Kind || len(set.Predicates) == 0 {
		return fmt.Errorf("%w: frozen predicate set does not match case", store.ErrInvalidTransition)
	}
	expectedFamily := caseKindPredicateFamily(c.Kind)
	for _, pred := range set.Predicates {
		if strings.TrimSpace(pred.ID) == "" {
			return fmt.Errorf("%w: predicate id is required", store.ErrInvalidTransition)
		}
		if pred.Family != expectedFamily {
			return fmt.Errorf("%w: predicate family %q does not match case kind %q", store.ErrInvalidTransition, pred.Family, c.Kind)
		}
	}
	if !bytes.Equal(ch.BaselineMemberHash, c.MemberHash) {
		return store.ErrStaleCaseVersion
	}
	var hostRev, caseGen int64
	var latestSnap, hostEpoch string
	err := tx.QueryRowContext(ctx,
		`SELECT revision, latest_snapshot_id, case_generation, evidence_epoch FROM hosts WHERE workspace_id = $1 AND id = $2`,
		params.WorkspaceID, c.HostID).Scan(&hostRev, &latestSnap, &caseGen, &hostEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return SanitizeError(err)
	}
	if hostRev != *ch.DeploymentRevision || latestSnap != ch.BaselineSnapshotID {
		return store.ErrStaleRevision
	}
	if caseGen != params.ExpectedCaseGeneration {
		return store.ErrStaleRevision
	}
	if params.NewEvidenceEpoch == hostEpoch {
		return fmt.Errorf("%w: new_evidence_epoch reuses current epoch", store.ErrConflict)
	}
	var reused bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(
			SELECT 1 FROM case_changes cc JOIN cases c ON c.workspace_id = cc.workspace_id AND c.id = cc.case_id
			WHERE cc.workspace_id = $1 AND c.host_id = $2 AND cc.deployment_epoch = $3
		) OR EXISTS(SELECT 1 FROM snapshot_evidence_meta WHERE workspace_id = $1 AND host_id = $2 AND evidence_epoch = $3)`,
		params.WorkspaceID, c.HostID, params.NewEvidenceEpoch).Scan(&reused); err != nil {
		return SanitizeError(err)
	}
	if reused {
		return fmt.Errorf("%w: new_evidence_epoch reuses historical epoch", store.ErrConflict)
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT finding_id FROM case_findings WHERE workspace_id = $1 AND case_id = $2 AND active = TRUE`,
		params.WorkspaceID, params.CaseID)
	if err != nil {
		return SanitizeError(err)
	}
	active := map[string]bool{}
	for rows.Next() {
		var fid string
		if err := rows.Scan(&fid); err != nil {
			rows.Close()
			return SanitizeError(err)
		}
		active[fid] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return SanitizeError(err)
	}
	if len(active) == 0 {
		return fmt.Errorf("%w: case has no active findings", store.ErrStaleCaseVersion)
	}
	covered := map[string]bool{}
	for _, pred := range set.Predicates {
		if pred.FindingID == "" {
			continue
		}
		if !active[pred.FindingID] {
			return store.ErrStaleCaseVersion
		}
		covered[pred.FindingID] = true
	}
	for fid := range active {
		if !covered[fid] {
			return store.ErrStaleCaseVersion
		}
	}
	return nil
}

func hostEvidenceEpochTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) (string, error) {
	var epoch string
	err := tx.QueryRowContext(ctx, `SELECT evidence_epoch FROM hosts WHERE workspace_id = $1 AND id = $2`, workspaceID, hostID).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", SanitizeError(err)
	}
	return epoch, nil
}

func (s *PostgresStore) RecordCaseChange(ctx context.Context, params store.RecordCaseChangeParams) (*store.RecordCaseChangeResult, error) {
	nowMs := caseNowMs(params.NowMs)
	ch := params.Change
	if ch.ID == "" {
		ch.ID = id.New("chg")
	}
	if ch.CreatedMs <= 0 {
		ch.CreatedMs = nowMs
	}
	if len(ch.RequestHash) != 32 {
		return nil, fmt.Errorf("request_hash must be 32 bytes")
	}
	if strings.TrimSpace(ch.IdempotencyKey) == "" {
		return nil, fmt.Errorf("idempotency_key is required")
	}
	if !models.ValidCaseChangeKind(ch.Kind) {
		return nil, fmt.Errorf("invalid change kind %q", ch.Kind)
	}
	if !models.ValidCaseChangePhase(ch.Phase) {
		return nil, fmt.Errorf("invalid change phase %q", ch.Phase)
	}
	if !models.ValidCommitDigest(ch.CommitDigest) {
		return nil, fmt.Errorf("invalid commit digest %q", ch.CommitDigest)
	}
	if !models.ValidArtifactDigest(ch.ArtifactDigest) {
		return nil, fmt.Errorf("invalid artifact digest %q", ch.ArtifactDigest)
	}
	if len(ch.BaselineMemberHash) != 0 && len(ch.BaselineMemberHash) != 32 {
		return nil, fmt.Errorf("baseline_member_hash must be 32 bytes")
	}
	if ch.PredicatesJSON != "" {
		if !json.Valid([]byte(ch.PredicatesJSON)) || len(ch.PredicatesJSON) > models.MaxCasePredicatesJSONBytes {
			return nil, fmt.Errorf("predicates_json is invalid or too large")
		}
	}
	var result store.RecordCaseChangeResult
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var hostLock int
		hostMissing := false
		if err := tx.QueryRowContext(ctx,
			`SELECT 1 FROM hosts WHERE workspace_id = $1 AND id = (SELECT host_id FROM cases WHERE workspace_id = $1 AND id = $2) FOR UPDATE`,
			params.WorkspaceID, params.CaseID).Scan(&hostLock); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				hostMissing = true
			} else {
				return SanitizeError(err)
			}
		}
		if err := lockCaseTx(ctx, tx, params.WorkspaceID, params.CaseID); err != nil {
			return err
		}
		c, err := loadCaseByIDTx(ctx, tx, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		existing, err := scanCaseChange(tx.QueryRowContext(ctx,
			`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = $1 AND cc.case_id = $2 AND cc.idempotency_key = $3`,
			params.WorkspaceID, params.CaseID, ch.IdempotencyKey))
		if err == nil {
			if !bytes.Equal(existing.RequestHash, params.Change.RequestHash) {
				return store.ErrIdempotencyConflict
			}
			epoch, err := hostEvidenceEpochTx(ctx, tx, params.WorkspaceID, c.HostID)
			if err != nil {
				return err
			}
			result = store.RecordCaseChangeResult{Case: c, Change: existing, IdempotentHit: true, EvidenceEpoch: epoch}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return SanitizeError(err)
		}
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
			return store.ErrInvalidTransition
		}
		if c.ClosedMs != nil || c.DetachedMs != nil {
			return store.ErrCaseDetached
		}
		if c.Version != params.ExpectedCaseVersion {
			return store.ErrStaleCaseVersion
		}
		if hostMissing {
			return store.ErrNotFound
		}
		var deploymentEpoch string
		if ch.Phase == models.CaseChangePhaseDeployed {
			if err := validateDeployedCaseChangeTx(ctx, tx, params, c, &ch); err != nil {
				return err
			}
			deploymentEpoch = params.NewEvidenceEpoch
		}
		if ch.Phase == models.CaseChangePhaseDeployed && ch.DeployedMs == nil {
			ms := nowMs
			ch.DeployedMs = &ms
		}
		ch.WorkspaceID = params.WorkspaceID
		ch.CaseID = params.CaseID
		var deployedMs any
		if ch.DeployedMs != nil {
			deployedMs = *ch.DeployedMs
		}
		var deploymentRev any
		if ch.DeploymentRevision != nil {
			deploymentRev = *ch.DeploymentRevision
		}
		var predicateVersion any
		if ch.PredicateVersion != nil {
			predicateVersion = *ch.PredicateVersion
		}
		var baselineHash any
		if len(ch.BaselineMemberHash) == 32 {
			baselineHash = ch.BaselineMemberHash
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO case_changes(workspace_id, id, case_id, idempotency_key, request_hash, kind, repository_ref, change_ref,
			 commit_digest, artifact_digest, phase, actor_kind, actor_id, created_ms, deployed_ms, deployment_revision,
			 baseline_snapshot_id, baseline_member_hash, predicate_version, predicates_json, deployment_epoch)
			 VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)`,
			params.WorkspaceID, ch.ID, params.CaseID, ch.IdempotencyKey, ch.RequestHash, string(ch.Kind), ch.RepositoryRef,
			ch.ChangeRef, ch.CommitDigest, caseNullableString(ch.ArtifactDigest), string(ch.Phase), ch.ActorKind, ch.ActorID,
			ch.CreatedMs, deployedMs, deploymentRev, caseNullableString(ch.BaselineSnapshotID), baselineHash,
			predicateVersion, caseNullableString(ch.PredicatesJSON), deploymentEpoch); err != nil {
			return mapConflict(err)
		}
		epoch, err := hostEvidenceEpochTx(ctx, tx, params.WorkspaceID, c.HostID)
		if err != nil {
			return err
		}
		if ch.Phase != models.CaseChangePhaseSuperseded {
			if _, err := tx.ExecContext(ctx,
				`UPDATE case_changes SET phase = $1 WHERE workspace_id = $2 AND case_id = $3 AND id <> $4 AND phase <> $1`,
				string(models.CaseChangePhaseSuperseded), params.WorkspaceID, params.CaseID, ch.ID); err != nil {
				return SanitizeError(err)
			}
			state := string(models.CaseStateChangeProposed)
			if ch.Phase == models.CaseChangePhaseDeployed {
				state = string(models.CaseStateDeployed)
				if _, err := tx.ExecContext(ctx,
					`UPDATE hosts SET evidence_epoch = $1 WHERE workspace_id = $2 AND id = $3`,
					params.NewEvidenceEpoch, params.WorkspaceID, c.HostID); err != nil {
					return SanitizeError(err)
				}
				epoch = params.NewEvidenceEpoch
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE cases SET state = $1, active_change_id = $2, blocked_reason = NULL, updated_ms = $3, version = version + 1
				 WHERE workspace_id = $4 AND id = $5 AND version = $6`,
				state, ch.ID, nowMs, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion)
			if err != nil {
				return SanitizeError(err)
			}
			if n, err := rowsAffected(res, nil); err != nil {
				return err
			} else if n != 1 {
				return store.ErrStaleCaseVersion
			}
		}
		loaded, err := loadCaseByIDTx(ctx, tx, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		result = store.RecordCaseChangeResult{Case: loaded, Change: ch, EvidenceEpoch: epoch}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) ListCaseChanges(ctx context.Context, workspaceID, caseID string) ([]models.CaseChange, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = $1 AND cc.case_id = $2 ORDER BY cc.created_ms DESC, cc.id ASC`,
		workspaceID, caseID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.CaseChange{}
	for rows.Next() {
		ch, err := scanCaseChange(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, ch)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetCaseChangesByIDs(ctx context.Context, workspaceID string, changeIDs []string) (map[string]models.CaseChange, error) {
	out := map[string]models.CaseChange{}
	ids := sqlutil.NormalizeBatchIDs(changeIDs)
	if len(ids) == 0 {
		return out, nil
	}
	for _, chunk := range sqlutil.ChunkStrings(ids, caseBatchChunkSize) {
		rows, err := s.db.QueryContext(ctx,
			`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = $1 AND cc.id = ANY($2::text[])`,
			workspaceID, chunk)
		if err != nil {
			return nil, SanitizeError(err)
		}
		for rows.Next() {
			ch, err := scanCaseChange(rows)
			if err != nil {
				rows.Close()
				return nil, SanitizeError(err)
			}
			out[ch.ID] = ch
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, SanitizeError(err)
		}
	}
	return out, nil
}

func (s *PostgresStore) GetCaseChange(ctx context.Context, workspaceID, changeID string) (*models.CaseChange, error) {
	ch, err := scanCaseChange(s.db.QueryRowContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = $1 AND cc.id = $2`, workspaceID, changeID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &ch, nil
}

func (s *PostgresStore) GetCaseChangeByIdempotencyKey(ctx context.Context, workspaceID, caseID, idempotencyKey string) (*models.CaseChange, error) {
	ch, err := scanCaseChange(s.db.QueryRowContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = $1 AND cc.case_id = $2 AND cc.idempotency_key = $3`,
		workspaceID, caseID, idempotencyKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &ch, nil
}

func caseActionPriority(action string) int {
	switch action {
	case "trigger":
		return 1
	case "acknowledge":
		return 2
	case "resolve":
		return 3
	default:
		return 0
	}
}

func caseAppendChannelOutboxItems(items []models.DeliveryOutboxItem, c models.Case, channelIDs []string, build func(models.Case, string) *models.DeliveryOutboxItem) []models.DeliveryOutboxItem {
	if build == nil || len(channelIDs) == 0 {
		return items
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item.DedupeKey != "" {
			seen[item.DedupeKey] = struct{}{}
		}
	}
	for _, channelID := range channelIDs {
		item := build(c, channelID)
		if item == nil {
			continue
		}
		if item.DedupeKey != "" {
			if _, ok := seen[item.DedupeKey]; ok {
				continue
			}
			seen[item.DedupeKey] = struct{}{}
		}
		items = append(items, *item)
	}
	return items
}

func caseDeliveryStateWithDesiredAction(c models.Case, desired string, nowMs int64) (string, []string, error) {
	if len(c.DeliveryState) == 0 {
		if strings.TrimSpace(c.DeliveryStateJSON) != "" {
			return c.DeliveryStateJSON, nil, nil
		}
		return "{}", nil, nil
	}
	changed := false
	channelIDs := make([]string, 0, len(c.DeliveryState))
	for channelID, st := range c.DeliveryState {
		switch desired {
		case "acknowledge":
			if st.Resolved || st.Acknowledged || st.DesiredAction == "resolve" || (!st.Triggered && st.DesiredAction != "trigger") {
				continue
			}
		case "resolve":
			if st.Resolved || (!st.Triggered && !st.TriggerAttempted && st.DesiredAction != "trigger" && st.DesiredAction != "acknowledge" && st.DesiredAction != "resolve") {
				continue
			}
		default:
			return "", nil, fmt.Errorf("%w: invalid desired action %q", store.ErrInvalidTransition, desired)
		}
		st.DesiredAction = desired
		st.LastActionAtMs = nowMs
		c.DeliveryState[channelID] = st
		channelIDs = append(channelIDs, channelID)
		changed = true
	}
	sort.Strings(channelIDs)
	if !changed {
		if strings.TrimSpace(c.DeliveryStateJSON) != "" {
			return c.DeliveryStateJSON, nil, nil
		}
	} else {
		c.DeliveryStateJSON = ""
	}
	b, err := json.Marshal(c.DeliveryState)
	if err != nil {
		return "", nil, err
	}
	if len(b) > models.MaxCaseDeliveryStateJSONBytes {
		return "", nil, fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
	}
	return string(b), channelIDs, nil
}

func caseLoadDeliveryStatesTx(ctx context.Context, tx *sql.Tx, workspaceID, caseID string) (map[string]models.CaseChannelDeliveryState, error) {
	var raw string
	err := tx.QueryRowContext(ctx,
		`SELECT delivery_state_json FROM cases WHERE workspace_id = $1 AND id = $2`, workspaceID, caseID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	states := map[string]models.CaseChannelDeliveryState{}
	_ = json.Unmarshal([]byte(raw), &states)
	if states == nil {
		states = map[string]models.CaseChannelDeliveryState{}
	}
	return states, nil
}

func caseSaveDeliveryStatesTx(ctx context.Context, tx *sql.Tx, workspaceID, caseID string, states map[string]models.CaseChannelDeliveryState, nowMs int64) error {
	b, err := json.Marshal(states)
	if err != nil {
		return err
	}
	if len(b) > models.MaxCaseDeliveryStateJSONBytes {
		return fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE cases SET delivery_state_json = $1, updated_ms = $2 WHERE workspace_id = $3 AND id = $4`,
		string(b), caseNowMs(nowMs), workspaceID, caseID); err != nil {
		return SanitizeError(err)
	}
	return nil
}

func (s *PostgresStore) UpdateCaseDeliveryState(ctx context.Context, workspaceID, caseID, channelID string, state models.CaseChannelDeliveryState) error {
	if strings.TrimSpace(channelID) == "" {
		return fmt.Errorf("channel id is required")
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := lockCaseTx(ctx, tx, workspaceID, caseID); err != nil {
			return err
		}
		states, err := caseLoadDeliveryStatesTx(ctx, tx, workspaceID, caseID)
		if err != nil {
			return err
		}
		if existing, ok := states[channelID]; ok {
			state.TriggerAttempted = state.TriggerAttempted || existing.TriggerAttempted
			state.Triggered = state.Triggered || existing.Triggered
			state.Acknowledged = state.Acknowledged || existing.Acknowledged
			state.Resolved = state.Resolved || existing.Resolved
			if state.LastAction != existing.DesiredAction && caseActionPriority(existing.DesiredAction) > caseActionPriority(state.DesiredAction) {
				state.DesiredAction = existing.DesiredAction
			}
			if state.DedupKey == "" {
				state.DedupKey = existing.DedupKey
			}
		}
		states[channelID] = state
		return caseSaveDeliveryStatesTx(ctx, tx, workspaceID, caseID, states, 0)
	})
}

func (s *PostgresStore) SetCaseChannelDesiredAction(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64) (models.CaseChannelDeliveryState, error) {
	return s.SetCaseChannelDesiredActionWithOutbox(ctx, workspaceID, caseID, channelID, desiredAction, dedupKey, nowMs, nil)
}

func (s *PostgresStore) SetCaseChannelDesiredActionWithOutbox(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64, item *models.DeliveryOutboxItem) (models.CaseChannelDeliveryState, error) {
	if strings.TrimSpace(channelID) == "" {
		return models.CaseChannelDeliveryState{}, fmt.Errorf("channel id is required")
	}
	nowMs = caseNowMs(nowMs)
	var result models.CaseChannelDeliveryState
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := lockCaseTx(ctx, tx, workspaceID, caseID); err != nil {
			return err
		}
		states, err := caseLoadDeliveryStatesTx(ctx, tx, workspaceID, caseID)
		if err != nil {
			return err
		}
		cur := states[channelID]
		if desiredAction != "" && caseActionPriority(desiredAction) >= caseActionPriority(cur.DesiredAction) {
			cur.DesiredAction = desiredAction
		}
		if cur.DedupKey == "" && dedupKey != "" {
			cur.DedupKey = dedupKey
		}
		states[channelID] = cur
		if err := caseSaveDeliveryStatesTx(ctx, tx, workspaceID, caseID, states, nowMs); err != nil {
			return err
		}
		result = cur
		if item != nil {
			return caseEnqueueOutboxItemsTx(ctx, tx, []models.DeliveryOutboxItem{*item}, workspaceID, nowMs)
		}
		return nil
	})
	if err != nil {
		return models.CaseChannelDeliveryState{}, err
	}
	return result, nil
}

func scanMaintenanceWindow(row rowScanner) (models.MaintenanceWindow, error) {
	var w models.MaintenanceWindow
	var scope string
	var hostID, selector sql.NullString
	var cancelled sql.NullInt64
	err := row.Scan(&w.WorkspaceID, &w.ID, &scope, &hostID, &selector, &w.StartsMs, &w.EndsMs,
		&w.Reason, &w.CreatedBy, &w.CreatedMs, &cancelled, &w.Version)
	if err != nil {
		return w, err
	}
	w.Scope = models.MaintenanceWindowScope(scope)
	w.HostID = hostID.String
	w.SelectorJSON = selector.String
	if w.SelectorJSON != "" {
		_ = json.Unmarshal([]byte(w.SelectorJSON), &w.Selector)
	}
	w.CancelledMs = caseNullInt64Ptr(cancelled)
	return w, nil
}

func (s *PostgresStore) CreateMaintenanceWindow(ctx context.Context, win models.MaintenanceWindow) error {
	if !models.ValidMaintenanceWindowScope(win.Scope) {
		return fmt.Errorf("invalid maintenance window scope %q", win.Scope)
	}
	if win.StartsMs <= 0 || win.EndsMs <= win.StartsMs {
		return fmt.Errorf("invalid maintenance window time range")
	}
	if win.EndsMs-win.StartsMs > models.MaxMaintenanceWindowDuration.Milliseconds() {
		return fmt.Errorf("maintenance window exceeds maximum duration")
	}
	if win.Scope == models.MaintenanceScopeHost && strings.TrimSpace(win.HostID) == "" {
		return fmt.Errorf("host_id is required for host maintenance window")
	}
	if win.ID == "" {
		win.ID = id.New("mwin")
	}
	if win.CreatedMs <= 0 {
		win.CreatedMs = time.Now().UTC().UnixMilli()
	}
	if win.Version <= 0 {
		win.Version = 1
	}
	selectorJSON := win.SelectorJSON
	if selectorJSON == "" && win.Selector != nil {
		b, err := json.Marshal(win.Selector)
		if err != nil {
			return err
		}
		selectorJSON = string(b)
	}
	var selector any
	if selectorJSON != "" {
		if !json.Valid([]byte(selectorJSON)) {
			return fmt.Errorf("selector_json is not valid json")
		}
		if len(selectorJSON) > 4096 {
			return fmt.Errorf("selector_json exceeds 4096 bytes")
		}
		selector = selectorJSON
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO maintenance_windows(`+maintenanceWindowColumns+`) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		win.WorkspaceID, win.ID, string(win.Scope), caseNullableString(win.HostID), selector, win.StartsMs, win.EndsMs,
		win.Reason, win.CreatedBy, win.CreatedMs, caseNullableInt64Ptr(win.CancelledMs), win.Version)
	return mapConflict(err)
}

func (s *PostgresStore) ListMaintenanceWindows(ctx context.Context, workspaceID string, includeCancelled bool) ([]models.MaintenanceWindow, error) {
	query := `SELECT ` + maintenanceWindowColumns + ` FROM maintenance_windows WHERE workspace_id = $1`
	if !includeCancelled {
		query += ` AND cancelled_ms IS NULL`
	}
	query += ` ORDER BY starts_ms DESC, id ASC`
	rows, err := s.db.QueryContext(ctx, query, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.MaintenanceWindow{}
	for rows.Next() {
		w, err := scanMaintenanceWindow(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, w)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetMaintenanceWindow(ctx context.Context, workspaceID, windowID string) (*models.MaintenanceWindow, error) {
	w, err := scanMaintenanceWindow(s.db.QueryRowContext(ctx,
		`SELECT `+maintenanceWindowColumns+` FROM maintenance_windows WHERE workspace_id = $1 AND id = $2`, workspaceID, windowID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &w, nil
}

func (s *PostgresStore) CancelMaintenanceWindow(ctx context.Context, workspaceID, windowID string, cancelledAt time.Time) error {
	if cancelledAt.IsZero() {
		cancelledAt = time.Now().UTC()
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE maintenance_windows SET cancelled_ms = $1, version = version + 1
			 WHERE workspace_id = $2 AND id = $3 AND cancelled_ms IS NULL`,
			cancelledAt.UTC().UnixMilli(), workspaceID, windowID)
		if err != nil {
			return SanitizeError(err)
		}
		n, err := rowsAffected(res, nil)
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		var one int
		err = tx.QueryRowContext(ctx,
			`SELECT 1 FROM maintenance_windows WHERE workspace_id = $1 AND id = $2`, workspaceID, windowID).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return SanitizeError(err)
	})
}

func (s *PostgresStore) ListActiveMaintenanceWindows(ctx context.Context, workspaceID string, at time.Time) ([]models.MaintenanceWindow, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	atMs := at.UTC().UnixMilli()
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+maintenanceWindowColumns+` FROM maintenance_windows
		 WHERE workspace_id = $1 AND cancelled_ms IS NULL AND starts_ms <= $2 AND ends_ms > $2
		 ORDER BY starts_ms ASC, id ASC`,
		workspaceID, atMs)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.MaintenanceWindow{}
	for rows.Next() {
		w, err := scanMaintenanceWindow(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, w)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) RevokeCaseOAuthTokens(ctx context.Context, workspaceID, caseID string, revokedAt time.Time) error {
	if strings.TrimSpace(workspaceID) == "" || strings.TrimSpace(caseID) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = $1 WHERE workspace_id = $2 AND case_id = $3 AND revoked_at IS NULL`,
		revokedAt.UTC(), workspaceID, caseID)
	return SanitizeError(err)
}
