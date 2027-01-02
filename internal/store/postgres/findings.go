package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

var _ store.FindingsStore = (*PostgresStore)(nil)
var _ store.SignalReader = (*PostgresStore)(nil)

const findingsColumns = `f.id, f.workspace_id, f.host_id, f.snapshot_id, f.fingerprint, f.rule_id, f.category,
	f.severity, f.status, f.title, f.description, f.evidence_json, f.kev, f.reachability_json, f.remediation, f.remediation_cmd,
	f.toxic_factors_json, f.cve_ids_json, f.port, f.service, f.first_seen_at, f.last_seen_at, f.resolved_at`

const findingsSuppressionColumns = `id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at`

const findingsDriftColumns = `d.id, d.workspace_id, d.host_id, d.prev_snapshot_id, d.curr_snapshot_id, d.kind,
	d.severity, d.title, d.detail, d.metadata_json, d.created_at`

func findingsParam(args *[]any, value any) string {
	*args = append(*args, value)
	return "$" + strconv.Itoa(len(*args))
}

func findingsDecodeAnyMap(raw string) map[string]any {
	out := map[string]any{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func findingsEncodeAnyMap(value map[string]any) string {
	if value == nil {
		return "{}"
	}
	return encodeJSON(value)
}

func findingsEncodeEvidence(value map[string]any) (string, error) {
	if value == nil {
		return "{}", nil
	}
	b, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode finding evidence: %w", err)
	}
	return string(b), nil
}

func findingsEncodeReachability(r *models.ReachabilityDecision) (string, error) {
	if r == nil {
		return "", nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("encode finding reachability: %w", err)
	}
	return string(b), nil
}

func findingsNormalizeCVEEvidenceEPSS(evidence map[string]any) map[string]any {
	raw, exists := evidence["epss_score"]
	if !exists {
		return evidence
	}
	var normalized any
	switch v := raw.(type) {
	case float64:
		return evidence
	case float32:
		normalized = float64(v)
	case int:
		normalized = float64(v)
	case int8:
		normalized = float64(v)
	case int16:
		normalized = float64(v)
	case int32:
		normalized = float64(v)
	case int64:
		normalized = float64(v)
	case uint:
		normalized = float64(v)
	case uint8:
		normalized = float64(v)
	case uint16:
		normalized = float64(v)
	case uint32:
		normalized = float64(v)
	case uint64:
		normalized = float64(v)
	case json.Number:
		s := string(v)
		if s == "" {
			normalized = nil
			break
		}
		if (s[0] != '-' && (s[0] < '0' || s[0] > '9')) || !json.Valid([]byte(s)) {
			return evidence
		}
		parsed, err := strconv.ParseFloat(s, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) && math.IsInf(parsed, 0) {
				normalized = nil
				break
			}
			if !errors.Is(err, strconv.ErrRange) {
				return evidence
			}
		} else if math.IsNaN(parsed) || math.IsInf(parsed, 0) {
			return evidence
		}
		normalized = parsed
	default:
		return evidence
	}
	cloned := make(map[string]any, len(evidence))
	for k, v := range evidence {
		cloned[k] = v
	}
	cloned["epss_score"] = normalized
	return cloned
}

func findingsDecodeReachability(raw string) *models.ReachabilityDecision {
	if raw == "" {
		return nil
	}
	var d *models.ReachabilityDecision
	if err := json.Unmarshal([]byte(raw), &d); err != nil || d == nil {
		return nil
	}
	if !d.ObservedAt.IsZero() {
		d.ObservedAt = d.ObservedAt.UTC()
	}
	return d
}

func findingsSortedTagKeys(tags map[string]string) []string {
	keys := make([]string, 0, len(tags))
	for key := range tags {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func findingsIsKEVText(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return s == "true" || s == "1" || s == "yes" || s == "on"
}

func findingsEvidenceBool(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	switch v := evidence[key].(type) {
	case bool:
		return v
	case string:
		return findingsIsKEVText(v)
	}
	return false
}

func findingsMaterializedKEV(category models.FindingCategory, kev bool, evidence map[string]any) bool {
	if category != models.CategoryCVE {
		return false
	}
	if kev {
		return true
	}
	switch v := evidence["kev"].(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return findingsIsKEVText(v)
	default:
		return encodeJSON(v) == "1"
	}
}

func findingsScan(row rowScanner) (models.Finding, error) {
	var f models.Finding
	var category, severity, status string
	var evidence, reachability, toxic, cves, hostname string
	var kev bool
	var firstSeen, lastSeen time.Time
	var resolved sql.NullTime
	err := row.Scan(&f.ID, &f.WorkspaceID, &f.HostID, &f.SnapshotID, &f.Fingerprint, &f.RuleID,
		&category, &severity, &status, &f.Title, &f.Description, &evidence, &kev, &reachability, &f.Remediation,
		&f.RemediationCmd, &toxic, &cves, &f.Port, &f.Service, &firstSeen, &lastSeen, &resolved, &hostname)
	if err != nil {
		return f, err
	}
	f.Category = models.FindingCategory(category)
	f.Severity = models.Severity(severity)
	f.Status = models.FindingStatus(status)
	f.Evidence = findingsDecodeAnyMap(evidence)
	f.KEV = kev
	f.Reachability = findingsDecodeReachability(reachability)
	f.ToxicFactors = decodeStrings(toxic)
	f.CVEIDs = decodeStrings(cves)
	f.FirstSeenAt = firstSeen.UTC()
	f.LastSeenAt = lastSeen.UTC()
	f.ResolvedAt = nullTimePtr(resolved)
	f.Hostname = hostname
	return f, nil
}

func findingsScanSuppression(row rowScanner) (models.Suppression, error) {
	var sup models.Suppression
	var expires sql.NullTime
	var createdAt time.Time
	err := row.Scan(&sup.ID, &sup.WorkspaceID, &sup.HostID, &sup.Fingerprint, &sup.Reason,
		&sup.CreatedBy, &expires, &createdAt)
	if err != nil {
		return sup, err
	}
	sup.ExpiresAt = nullTimePtr(expires)
	sup.CreatedAt = createdAt.UTC()
	return sup, nil
}

func findingsScanDrift(row rowScanner) (models.DriftEvent, error) {
	var ev models.DriftEvent
	var severity, metadata, hostname string
	var createdAt time.Time
	err := row.Scan(&ev.ID, &ev.WorkspaceID, &ev.HostID, &ev.PrevSnapshotID, &ev.CurrSnapshotID,
		&ev.Kind, &severity, &ev.Title, &ev.Detail, &metadata, &createdAt, &hostname)
	if err != nil {
		return ev, err
	}
	ev.Severity = models.Severity(severity)
	ev.Metadata = findingsDecodeAnyMap(metadata)
	ev.CreatedAt = createdAt.UTC()
	ev.Hostname = hostname
	return ev, nil
}

func findingsDedupeByFingerprint(findings []models.Finding) []models.Finding {
	index := make(map[string]int, len(findings))
	out := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		if i, ok := index[f.Fingerprint]; ok {
			out[i] = f
			continue
		}
		index[f.Fingerprint] = len(out)
		out = append(out, f)
	}
	return out
}

type findingsExisting struct {
	id         string
	firstSeen  time.Time
	status     models.FindingStatus
	category   models.FindingCategory
	rank       int
	snapshotID string
	lastSeen   time.Time
	kev        bool
}

func findingsLoadExistingTx(ctx context.Context, q querier, workspaceID, hostID string) (map[string]findingsExisting, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT id, fingerprint, first_seen_at, status, category, severity_rank, snapshot_id, last_seen_at, kev
		 FROM findings WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	existing := map[string]findingsExisting{}
	for rows.Next() {
		var id, fingerprint, status, category, snapshotID string
		var firstSeen, lastSeen time.Time
		var rank int
		var kev bool
		if err := rows.Scan(&id, &fingerprint, &firstSeen, &status, &category, &rank, &snapshotID, &lastSeen, &kev); err != nil {
			return nil, SanitizeError(err)
		}
		existing[fingerprint] = findingsExisting{
			id:         id,
			firstSeen:  firstSeen.UTC(),
			status:     models.FindingStatus(status),
			category:   models.FindingCategory(category),
			rank:       rank,
			snapshotID: snapshotID,
			lastSeen:   lastSeen.UTC(),
			kev:        kev,
		}
	}
	return existing, SanitizeError(rows.Err())
}

func findingsEnsureHostExistsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, hostID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return SanitizeError(err)
}

func findingsLoadActiveSuppressions(ctx context.Context, q querier, workspaceID string, now time.Time) ([]models.Suppression, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT `+findingsSuppressionColumns+` FROM suppressions
		 WHERE workspace_id = $1 AND (expires_at IS NULL OR expires_at > $2)`, workspaceID, now)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	sups := []models.Suppression{}
	for rows.Next() {
		sup, err := findingsScanSuppression(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		sups = append(sups, sup)
	}
	return sups, SanitizeError(rows.Err())
}

func findingsSuppressionMatcher(sups []models.Suppression) func(string, string) (models.Suppression, bool) {
	byHost := make(map[string]models.Suppression)
	wildcard := make(map[string]models.Suppression)
	for _, sup := range sups {
		if sup.HostID == "" {
			wildcard[sup.Fingerprint] = sup
		} else {
			byHost[sup.HostID+"\x00"+sup.Fingerprint] = sup
		}
	}
	return func(hostID, fingerprint string) (models.Suppression, bool) {
		if sup, ok := byHost[hostID+"\x00"+fingerprint]; ok {
			return sup, true
		}
		sup, ok := wildcard[fingerprint]
		return sup, ok
	}
}

func findingsCoverageIsZero(cov findingsRiskCoverage) bool {
	return strings.TrimSpace(cov.Fingerprint) == "" && strings.TrimSpace(cov.CVEID) == "" && strings.TrimSpace(cov.ProductID) == ""
}

func findingsSameQualifiers(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func findingsProductIDsMatch(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == b {
		return true
	}
	pa, errA := purl.Parse(a)
	pb, errB := purl.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return pa.Type == pb.Type && pa.Namespace == pb.Namespace && pa.Name == pb.Name &&
		pa.Version == pb.Version && pa.Subpath == pb.Subpath && findingsSameQualifiers(pa.Qualifiers, pb.Qualifiers)
}

func findingsCoveragePinsMatch(cov findingsRiskCoverage, f models.Finding) bool {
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
	if cov.ProductID != "" && !findingsProductIDsMatch(cov.ProductID, productID) {
		return false
	}
	return true
}

type findingsRiskAcceptance struct {
	ID            string
	WorkspaceID   string
	TargetType    models.RiskAcceptanceTargetType
	TargetValue   string
	HostID        string
	Owner         string
	ApproverID    string
	Justification string
	Status        models.RiskAcceptanceStatus
	ExpiresAt     time.Time
	RevokedAt     *time.Time
	CreatedAt     time.Time
}

type findingsRiskCoverage struct {
	AcceptanceID   string
	Fingerprint    string
	HostID         string
	CVEID          string
	PackageName    string
	PackageVersion string
	Ecosystem      string
	ProductID      string
}

type findingsRiskEntry struct {
	acceptance findingsRiskAcceptance
	coverages  []findingsRiskCoverage
}

type findingsRiskCoverageRef struct {
	entryIdx int
	cov      findingsRiskCoverage
}

type findingsRiskIndex struct {
	entries     []findingsRiskEntry
	coverages   []findingsRiskCoverageRef
	byHostFP    map[string][]int
	byHostFPCVE map[string][]int
}

func findingsRiskAcceptanceActive(a findingsRiskAcceptance, now time.Time) bool {
	if a.Status != models.RiskAcceptanceStatusActive {
		return false
	}
	if a.RevokedAt != nil {
		return false
	}
	return a.ExpiresAt.After(now)
}

func findingsSyntheticRiskSuppression(a findingsRiskAcceptance, f models.Finding) models.Suppression {
	expires := a.ExpiresAt
	reason := strings.TrimSpace(a.Justification)
	if reason == "" {
		reason = "risk acceptance " + a.ID
	}
	createdBy := strings.TrimSpace(a.Owner)
	if createdBy == "" {
		createdBy = a.ApproverID
	}
	return models.Suppression{
		ID:          a.ID,
		WorkspaceID: a.WorkspaceID,
		HostID:      a.HostID,
		Fingerprint: f.Fingerprint,
		Reason:      reason,
		CreatedBy:   createdBy,
		ExpiresAt:   &expires,
		CreatedAt:   a.CreatedAt,
	}
}

func findingsLoadRiskAcceptanceIndex(ctx context.Context, q querier, workspaceID string, now time.Time) (*findingsRiskIndex, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT a.id, a.workspace_id, a.target_type, a.target_value, a.host_id, a.owner, a.approver_id,
		        a.justification, a.status, a.expires_at, a.revoked_at, a.created_at,
		        COALESCE(c.acceptance_id, ''), COALESCE(c.fingerprint, ''), COALESCE(c.host_id, ''),
		        COALESCE(c.cve_id, ''), COALESCE(c.package_name, ''), COALESCE(c.package_version, ''),
		        COALESCE(c.ecosystem, ''), COALESCE(c.product_id, '')
		 FROM risk_acceptances a
		 LEFT JOIN risk_acceptance_coverages c ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 WHERE a.workspace_id = $1 AND a.status = $2 AND a.expires_at > $3
		 ORDER BY a.created_at, a.id, c.fingerprint, c.host_id, c.cve_id`,
		workspaceID, string(models.RiskAcceptanceStatusActive), now)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	var entries []findingsRiskEntry
	for rows.Next() {
		var acc findingsRiskAcceptance
		var targetType, status string
		var expiresAt, createdAt time.Time
		var revokedAt sql.NullTime
		var cov findingsRiskCoverage
		if err := rows.Scan(&acc.ID, &acc.WorkspaceID, &targetType, &acc.TargetValue, &acc.HostID,
			&acc.Owner, &acc.ApproverID, &acc.Justification, &status, &expiresAt, &revokedAt, &createdAt,
			&cov.AcceptanceID, &cov.Fingerprint, &cov.HostID, &cov.CVEID, &cov.PackageName,
			&cov.PackageVersion, &cov.Ecosystem, &cov.ProductID); err != nil {
			return nil, SanitizeError(err)
		}
		acc.TargetType = models.RiskAcceptanceTargetType(targetType)
		acc.Status = models.RiskAcceptanceStatus(status)
		acc.ExpiresAt = expiresAt.UTC()
		acc.RevokedAt = nullTimePtr(revokedAt)
		acc.CreatedAt = createdAt.UTC()
		if len(entries) == 0 || entries[len(entries)-1].acceptance.ID != acc.ID {
			entries = append(entries, findingsRiskEntry{acceptance: acc})
		}
		if cov.AcceptanceID != "" {
			last := &entries[len(entries)-1]
			cov.HostID = strings.TrimSpace(cov.HostID)
			cov.Fingerprint = strings.TrimSpace(cov.Fingerprint)
			last.coverages = append(last.coverages, cov)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, SanitizeError(err)
	}
	idx := &findingsRiskIndex{
		entries:     entries,
		byHostFP:    map[string][]int{},
		byHostFPCVE: map[string][]int{},
	}
	for i := range entries {
		entry := entries[i]
		targetType := strings.ToLower(strings.TrimSpace(string(entry.acceptance.TargetType)))
		targetCVE := strings.ToUpper(strings.TrimSpace(entry.acceptance.TargetValue))
		for _, cov := range entry.coverages {
			if findingsCoverageIsZero(cov) {
				continue
			}
			entryIdx := len(idx.coverages)
			idx.coverages = append(idx.coverages, findingsRiskCoverageRef{entryIdx: i, cov: cov})
			baseKey := cov.HostID + "\x00" + cov.Fingerprint
			if targetType == string(models.RiskAcceptanceTargetCVE) {
				cve := strings.ToUpper(strings.TrimSpace(cov.CVEID))
				if cve == "" {
					cve = targetCVE
				}
				if cve == "" {
					continue
				}
				idx.byHostFPCVE[baseKey+"\x00"+cve] = append(idx.byHostFPCVE[baseKey+"\x00"+cve], entryIdx)
			} else {
				idx.byHostFP[baseKey] = append(idx.byHostFP[baseKey], entryIdx)
			}
		}
	}
	return idx, nil
}

func (idx *findingsRiskIndex) candidateCoverageRefs(f models.Finding) []findingsRiskCoverageRef {
	if idx == nil || len(idx.coverages) == 0 {
		return nil
	}
	hosts := []string{""}
	if f.HostID != "" {
		hosts = append(hosts, f.HostID)
	}
	fingerprints := []string{""}
	if f.Fingerprint != "" {
		fingerprints = append(fingerprints, f.Fingerprint)
	}
	seen := map[int]struct{}{}
	var out []findingsRiskCoverageRef
	add := func(items []int) {
		for _, i := range items {
			if _, ok := seen[i]; ok {
				continue
			}
			seen[i] = struct{}{}
			out = append(out, idx.coverages[i])
		}
	}
	for _, hostID := range hosts {
		for _, fp := range fingerprints {
			add(idx.byHostFP[hostID+"\x00"+fp])
		}
	}
	for _, cve := range models.ExtractFindingCVEs(f) {
		cve = strings.ToUpper(strings.TrimSpace(cve))
		if cve == "" {
			continue
		}
		for _, hostID := range hosts {
			for _, fp := range fingerprints {
				add(idx.byHostFPCVE[hostID+"\x00"+fp+"\x00"+cve])
			}
		}
	}
	return out
}

func findingsDirectCoverageMatches(a findingsRiskAcceptance, cov findingsRiskCoverage, f models.Finding) bool {
	if a.HostID != "" && a.HostID != f.HostID {
		return false
	}
	targetType := strings.ToLower(strings.TrimSpace(string(a.TargetType)))
	if targetType != string(models.RiskAcceptanceTargetFinding) && targetType != string(models.RiskAcceptanceTargetFingerprint) {
		return false
	}
	targetValue := strings.TrimSpace(a.TargetValue)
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
	return findingsCoveragePinsMatch(cov, f)
}

func findingsCVECoverageMatches(a findingsRiskAcceptance, cov findingsRiskCoverage, f models.Finding, cve string) bool {
	if a.HostID != "" && a.HostID != f.HostID {
		return false
	}
	if strings.ToLower(strings.TrimSpace(string(a.TargetType))) != string(models.RiskAcceptanceTargetCVE) {
		return false
	}
	cveID := strings.TrimSpace(cov.CVEID)
	if cveID == "" {
		cveID = strings.TrimSpace(a.TargetValue)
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
	return findingsCoveragePinsMatch(cov, f)
}

func findingsRiskSuppressionForFinding(idx *findingsRiskIndex, f models.Finding, now time.Time) (models.Suppression, bool) {
	if idx == nil {
		return models.Suppression{}, false
	}
	refs := idx.candidateCoverageRefs(f)
	if len(refs) == 0 {
		return models.Suppression{}, false
	}
	directIdx := -1
	for _, ref := range refs {
		entry := idx.entries[ref.entryIdx]
		if !findingsRiskAcceptanceActive(entry.acceptance, now) {
			continue
		}
		if !findingsDirectCoverageMatches(entry.acceptance, ref.cov, f) {
			continue
		}
		if directIdx < 0 || ref.entryIdx < directIdx {
			directIdx = ref.entryIdx
		}
	}
	if directIdx >= 0 {
		return findingsSyntheticRiskSuppression(idx.entries[directIdx].acceptance, f), true
	}
	cves := models.ExtractFindingCVEs(f)
	if len(cves) == 0 {
		return models.Suppression{}, false
	}
	firstMatch := -1
	for _, cve := range cves {
		matchIdx := -1
		for _, ref := range refs {
			entry := idx.entries[ref.entryIdx]
			if !findingsRiskAcceptanceActive(entry.acceptance, now) {
				continue
			}
			if !findingsCVECoverageMatches(entry.acceptance, ref.cov, f, cve) {
				continue
			}
			if matchIdx < 0 || ref.entryIdx < matchIdx {
				matchIdx = ref.entryIdx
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
	return findingsSyntheticRiskSuppression(idx.entries[firstMatch].acceptance, f), true
}

func findingsAttachSuppressions(ctx context.Context, q querier, workspaceID string, findings []models.Finding, now time.Time) error {
	if len(findings) == 0 {
		return nil
	}
	needsSupp := false
	for i := range findings {
		if findings[i].Status != models.FindingStatusResolved {
			needsSupp = true
			break
		}
	}
	sups, err := findingsLoadActiveSuppressions(ctx, q, workspaceID, now)
	if err != nil {
		return err
	}
	var idx *findingsRiskIndex
	if needsSupp {
		idx, err = findingsLoadRiskAcceptanceIndex(ctx, q, workspaceID, now)
		if err != nil {
			return err
		}
	}
	match := findingsSuppressionMatcher(sups)
	for i := range findings {
		if findings[i].Status == models.FindingStatusResolved {
			findings[i].Suppression = nil
			continue
		}
		if sup, ok := match(findings[i].HostID, findings[i].Fingerprint); ok {
			supCopy := sup
			findings[i].Suppression = &supCopy
			continue
		}
		if idx != nil {
			if riskSup, ok := findingsRiskSuppressionForFinding(idx, findings[i], now); ok {
				supCopy := riskSup
				findings[i].Suppression = &supCopy
				continue
			}
		}
		if findings[i].Status == models.FindingStatusSuppressed {
			findings[i].Status = models.FindingStatusOpen
		}
	}
	return nil
}

func findingsClassifySignal(f models.Finding, existed bool, prevStatus models.FindingStatus, prevRank int, prevSnapshotID string, prevLastSeen time.Time, prevKEV bool, now time.Time) (string, string, bool) {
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
		currKEV := f.KEV || findingsEvidenceBool(f.Evidence, "kev")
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

func findingsValidSignalCategory(c models.FindingCategory) bool {
	switch c {
	case models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH, models.CategoryFirewall,
		models.CategoryDocker, models.CategoryCVE, models.CategoryTLS, models.CategoryCompliance,
		models.CategoryFIM, models.CategoryLogs, models.CategoryRuntime:
		return true
	}
	return false
}

func findingsValidSignalChange(change string) bool {
	switch change {
	case store.SignalChangeOpened, store.SignalChangeReopened, store.SignalChangeEscalated,
		store.SignalChangeChanged, store.SignalChangeRecurring, store.SignalChangeKEVPromoted:
		return true
	}
	return false
}

func appendSignalsTx(ctx context.Context, tx *sql.Tx, workspaceID string, records []store.SignalRecord) ([]store.SignalNotification, error) {
	if len(records) == 0 {
		return nil, nil
	}
	if err := advisoryLockTx(ctx, tx, "mcp_signals", workspaceID); err != nil {
		return nil, err
	}
	byKind := map[string][]store.SignalRecord{}
	var kinds []string
	for _, rec := range records {
		if rec.Kind == "" || !findingsValidSignalCategory(rec.Category) || rec.SeverityRank < 1 || rec.SeverityRank > 5 || !findingsValidSignalChange(rec.ChangeKind) {
			continue
		}
		ruleID := ""
		if builtin := strings.TrimSpace(rec.RuleID); store.IsBuiltinSignalRuleID(builtin) {
			ruleID = builtin
		}
		rec.WorkspaceID = workspaceID
		rec.RuleID = ruleID
		if rec.EventID == "" {
			rec.EventID = id.New("evt")
		}
		if rec.OccurredAt.IsZero() {
			rec.OccurredAt = time.Now().UTC()
		} else {
			rec.OccurredAt = rec.OccurredAt.UTC()
		}
		if _, ok := byKind[rec.Kind]; !ok {
			kinds = append(kinds, rec.Kind)
		}
		byKind[rec.Kind] = append(byKind[rec.Kind], rec)
	}
	sort.Strings(kinds)
	notifications := make([]store.SignalNotification, 0, len(kinds))
	for _, kind := range kinds {
		group := byKind[kind]
		var head int64
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO mcp_signal_heads(workspace_id, kind, head_seq, floor_seq) VALUES ($1, $2, $3, 0)
			 ON CONFLICT (workspace_id, kind) DO UPDATE SET head_seq = mcp_signal_heads.head_seq + EXCLUDED.head_seq
			 RETURNING head_seq`, workspaceID, kind, len(group)).Scan(&head); err != nil {
			return nil, SanitizeError(err)
		}
		firstSeq := head - int64(len(group)) + 1
		for i, rec := range group {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO mcp_signals(workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
				workspaceID, kind, firstSeq+int64(i), rec.EventID, rec.OccurredAt, rec.HostID, rec.FindingID,
				string(rec.Category), rec.SeverityRank, rec.RuleID, rec.ChangeKind); err != nil {
				return nil, mapConflict(err)
			}
		}
		notifications = append(notifications, store.SignalNotification{WorkspaceID: workspaceID, Kind: kind, HeadSeq: head})
	}
	return notifications, nil
}

const findingsInsertSQL = `INSERT INTO findings(id, workspace_id, host_id, snapshot_id, fingerprint, rule_id, category,
	severity, severity_rank, status, title, description, evidence_json, kev, reachability_json, remediation, remediation_cmd,
	toxic_factors_json, cve_ids_json, port, service, first_seen_at, last_seen_at, resolved_at)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24)`

const findingsUpdateSQL = `UPDATE findings SET snapshot_id = $1, rule_id = $2, category = $3, severity = $4,
	severity_rank = $5, status = $6, title = $7, description = $8, evidence_json = $9, kev = $10,
	reachability_json = $11, remediation = $12, remediation_cmd = $13, toxic_factors_json = $14, cve_ids_json = $15,
	port = $16, service = $17, first_seen_at = $18, last_seen_at = $19, resolved_at = $20
	WHERE id = $21 AND workspace_id = $22 AND host_id = $23`

func findingsInsertArgs(f models.Finding) ([]any, error) {
	evidence, err := findingsEncodeEvidence(f.Evidence)
	if err != nil {
		return nil, err
	}
	reachability, err := findingsEncodeReachability(f.Reachability)
	if err != nil {
		return nil, err
	}
	return []any{
		f.ID, f.WorkspaceID, f.HostID, f.SnapshotID, f.Fingerprint, f.RuleID, string(f.Category),
		string(f.Severity), models.SeverityRank(f.Severity), string(f.Status), f.Title, f.Description,
		evidence, findingsMaterializedKEV(f.Category, f.KEV, f.Evidence), reachability,
		f.Remediation, f.RemediationCmd, encodeStrings(f.ToxicFactors), encodeStrings(f.CVEIDs),
		f.Port, f.Service, f.FirstSeenAt, f.LastSeenAt, nullableTimeValue(f.ResolvedAt),
	}, nil
}

func findingsUpdateArgs(f models.Finding) ([]any, error) {
	evidence, err := findingsEncodeEvidence(f.Evidence)
	if err != nil {
		return nil, err
	}
	reachability, err := findingsEncodeReachability(f.Reachability)
	if err != nil {
		return nil, err
	}
	return []any{
		f.SnapshotID, f.RuleID, string(f.Category), string(f.Severity), models.SeverityRank(f.Severity),
		string(f.Status), f.Title, f.Description, evidence,
		findingsMaterializedKEV(f.Category, f.KEV, f.Evidence), reachability,
		f.Remediation, f.RemediationCmd, encodeStrings(f.ToxicFactors), encodeStrings(f.CVEIDs), f.Port, f.Service,
		f.FirstSeenAt, f.LastSeenAt, nullableTimeValue(f.ResolvedAt), f.ID, f.WorkspaceID, f.HostID,
	}, nil
}

func findingsSyncTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, findings []models.Finding, now time.Time, resolveMissing bool) ([]models.Finding, []store.SignalNotification, error) {
	now = now.UTC()
	if err := findingsEnsureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
		return nil, nil, err
	}
	findings = findingsDedupeByFingerprint(findings)
	existing, err := findingsLoadExistingTx(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, nil, err
	}
	sups, err := findingsLoadActiveSuppressions(ctx, tx, workspaceID, now)
	if err != nil {
		return nil, nil, err
	}
	riskIdx, err := findingsLoadRiskAcceptanceIndex(ctx, tx, workspaceID, now)
	if err != nil {
		return nil, nil, err
	}
	suppressionFor := findingsSuppressionMatcher(sups)

	out := make([]models.Finding, len(findings))
	var records []store.SignalRecord
	for i, f := range findings {
		f.WorkspaceID = workspaceID
		f.HostID = hostID
		f.LastSeenAt = now
		f.ResolvedAt = nil
		f.Suppression = nil
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		if f.ToxicFactors == nil {
			f.ToxicFactors = []string{}
		}
		if f.CVEIDs == nil {
			f.CVEIDs = []string{}
		}
		if f.Category == models.CategoryCVE {
			f.Evidence = findingsNormalizeCVEEvidenceEPSS(f.Evidence)
			if f.KEV && !findingsEvidenceBool(f.Evidence, "kev") {
				cloned := make(map[string]any, len(f.Evidence)+1)
				for k, v := range f.Evidence {
					cloned[k] = v
				}
				cloned["kev"] = true
				f.Evidence = cloned
			}
		}

		ex, existed := existing[f.Fingerprint]
		if existed {
			f.ID = ex.id
			if ex.status == models.FindingStatusResolved {
				f.FirstSeenAt = now
			} else {
				f.FirstSeenAt = ex.firstSeen
			}
			if ex.lastSeen.After(f.LastSeenAt) {
				f.LastSeenAt = ex.lastSeen
			}
		} else {
			if f.ID == "" {
				f.ID = id.New("fnd")
			}
			f.FirstSeenAt = now
		}

		if sup, ok := suppressionFor(hostID, f.Fingerprint); ok {
			supCopy := sup
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &supCopy
		} else if sup, ok := findingsRiskSuppressionForFinding(riskIdx, f, now); ok {
			supCopy := sup
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &supCopy
		} else {
			f.Status = models.FindingStatusOpen
		}

		if existed {
			args, err := findingsUpdateArgs(f)
			if err != nil {
				return nil, nil, err
			}
			if _, err := tx.ExecContext(ctx, findingsUpdateSQL, args...); err != nil {
				return nil, nil, SanitizeError(err)
			}
		} else {
			args, err := findingsInsertArgs(f)
			if err != nil {
				return nil, nil, err
			}
			if _, err := tx.ExecContext(ctx, findingsInsertSQL, args...); err != nil {
				return nil, nil, mapConflict(err)
			}
		}
		if f.Status == models.FindingStatusOpen {
			if kind, change, ok := findingsClassifySignal(f, existed, ex.status, ex.rank, ex.snapshotID, ex.lastSeen, ex.kev, now); ok {
				records = append(records, store.SignalRecord{
					Kind:         kind,
					OccurredAt:   now,
					HostID:       hostID,
					FindingID:    f.ID,
					Category:     f.Category,
					SeverityRank: models.SeverityRank(f.Severity),
					RuleID:       f.RuleID,
					ChangeKind:   change,
				})
			}
		}
		out[i] = f
		delete(existing, f.Fingerprint)
	}

	notifications, err := appendSignalsTx(ctx, tx, workspaceID, records)
	if err != nil {
		return nil, nil, err
	}

	if resolveMissing {
		missing := make([]string, 0, len(existing))
		for fingerprint, ex := range existing {
			if ex.category == models.CategoryLogs || ex.category == models.CategoryRuntime {
				continue
			}
			if ex.status != models.FindingStatusOpen && ex.status != models.FindingStatusSuppressed {
				continue
			}
			missing = append(missing, fingerprint)
		}
		sort.Strings(missing)
		for _, chunk := range sqlutil.ChunkStrings(missing, 500) {
			args := []any{string(models.FindingStatusResolved), now, workspaceID, hostID, chunk}
			query := `UPDATE findings SET status = $1, resolved_at = $2
				WHERE workspace_id = $3 AND host_id = $4 AND status IN ('open', 'suppressed')
				AND category NOT IN ('logs', 'runtime') AND fingerprint = ANY($5::text[])`
			if _, err := tx.ExecContext(ctx, query, args...); err != nil {
				return nil, nil, SanitizeError(err)
			}
		}
	}
	return out, notifications, nil
}

func findingsBumpHostCaseTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE hosts SET case_generation = case_generation + 1, case_pending = TRUE,
		 verification_snapshot_id = '', verification_case_gen = 0 WHERE workspace_id = $1 AND id = $2`,
		workspaceID, hostID)
	return SanitizeError(err)
}

func upsertFindingsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, []store.SignalNotification, error) {
	return findingsSyncTx(ctx, tx, workspaceID, hostID, findings, now, false)
}

func replaceHostFindingsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, []store.SignalNotification, error) {
	return findingsSyncTx(ctx, tx, workspaceID, hostID, findings, now, true)
}

func (s *PostgresStore) ReplaceHostFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error) {
	var out []models.Finding
	var notifications []store.SignalNotification
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var err error
		out, notifications, err = replaceHostFindingsTx(ctx, tx, workspaceID, hostID, findings, now)
		if err != nil {
			return err
		}
		return findingsBumpHostCaseTx(ctx, tx, workspaceID, hostID)
	})
	if err != nil {
		return nil, err
	}
	s.notifySignals(notifications)
	return out, nil
}

func (s *PostgresStore) UpsertFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error) {
	if len(findings) == 0 {
		return []models.Finding{}, nil
	}
	var out []models.Finding
	var notifications []store.SignalNotification
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var err error
		out, notifications, err = upsertFindingsTx(ctx, tx, workspaceID, hostID, findings, now)
		if err != nil {
			return err
		}
		return findingsBumpHostCaseTx(ctx, tx, workspaceID, hostID)
	})
	if err != nil {
		return nil, err
	}
	s.notifySignals(notifications)
	return out, nil
}

func loadHostFindingsTx(ctx context.Context, q querier, workspaceID, hostID string) ([]models.Finding, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT category, severity, evidence_json, reachability_json, kev FROM findings
		 WHERE workspace_id = $1 AND host_id = $2 AND status = 'open'`, workspaceID, hostID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.Finding{}
	for rows.Next() {
		var category, severity, evidence, reachability string
		var kev bool
		if err := rows.Scan(&category, &severity, &evidence, &reachability, &kev); err != nil {
			return nil, SanitizeError(err)
		}
		ev := findingsDecodeAnyMap(evidence)
		// Numeric 1 sets the materialized KEV flag but is malformed evidence for scoring.
		_, hasKEV := ev["kev"]
		effectiveKEV := kev && (!hasKEV || findingsEvidenceBool(ev, "kev"))
		out = append(out, models.Finding{
			Status:       models.FindingStatusOpen,
			Category:     models.FindingCategory(category),
			Severity:     models.Severity(severity),
			Evidence:     ev,
			Reachability: findingsDecodeReachability(reachability),
			KEV:          effectiveKEV,
		})
	}
	return out, SanitizeError(rows.Err())
}

func findingsEscapeLike(raw string) string {
	raw = strings.ReplaceAll(raw, `\`, `\\`)
	raw = strings.ReplaceAll(raw, `%`, `\%`)
	raw = strings.ReplaceAll(raw, `_`, `\_`)
	return raw
}

func findingsWhere(workspaceID string, filter store.FindingFilter) (string, []any) {
	var b strings.Builder
	args := []any{workspaceID}
	b.WriteString(` WHERE f.workspace_id = $1`)
	if filter.HostID != "" {
		b.WriteString(` AND f.host_id = ` + findingsParam(&args, filter.HostID))
	}
	if len(filter.HostIDs) > 0 {
		b.WriteString(` AND f.host_id = ANY(` + findingsParam(&args, filter.HostIDs) + `::text[])`)
	}
	if filter.RuleID != "" {
		b.WriteString(` AND f.rule_id = ` + findingsParam(&args, filter.RuleID))
	}
	if len(filter.Fingerprints) > 0 {
		b.WriteString(` AND f.fingerprint = ANY(` + findingsParam(&args, filter.Fingerprints) + `::text[])`)
	}
	if filter.Severity != "" {
		b.WriteString(` AND f.severity = ` + findingsParam(&args, string(filter.Severity)))
	}
	if filter.Status != "" {
		b.WriteString(` AND f.status = ` + findingsParam(&args, string(filter.Status)))
	}
	if filter.ExcludeStatus != "" {
		b.WriteString(` AND f.status <> ` + findingsParam(&args, string(filter.ExcludeStatus)))
	}
	if filter.Category != "" {
		b.WriteString(` AND f.category = ` + findingsParam(&args, string(filter.Category)))
	}
	if len(filter.Categories) > 0 {
		cats := make([]string, len(filter.Categories))
		for i, c := range filter.Categories {
			cats[i] = string(c)
		}
		b.WriteString(` AND f.category = ANY(` + findingsParam(&args, cats) + `::text[])`)
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		pattern := "%" + findingsEscapeLike(q) + "%"
		p := findingsParam(&args, pattern)
		b.WriteString(` AND (f.id ILIKE ` + p + ` ESCAPE E'\\'` +
			` OR f.title ILIKE ` + p + ` ESCAPE E'\\'` +
			` OR f.description ILIKE ` + p + ` ESCAPE E'\\'` +
			` OR f.rule_id ILIKE ` + p + ` ESCAPE E'\\'` +
			` OR f.service ILIKE ` + p + ` ESCAPE E'\\'` +
			` OR f.fingerprint ILIKE ` + p + ` ESCAPE E'\\'` +
			` OR f.cve_ids_json ILIKE ` + p + ` ESCAPE E'\\')`)
	}
	for _, key := range findingsSortedTagKeys(filter.Tags) {
		value := filter.Tags[key]
		if value == "" {
			b.WriteString(` AND EXISTS (SELECT 1 FROM host_tags ht WHERE ht.workspace_id = f.workspace_id AND ht.host_id = f.host_id AND ht.key = ` + findingsParam(&args, key) + `)`)
		} else {
			k := findingsParam(&args, key)
			v := findingsParam(&args, value)
			b.WriteString(` AND EXISTS (SELECT 1 FROM host_tags ht WHERE ht.workspace_id = f.workspace_id AND ht.host_id = f.host_id AND ht.key = ` + k + ` AND ht.value = ` + v + `)`)
		}
	}
	return b.String(), args
}

func findingsQueryRows(ctx context.Context, q querier, workspaceID, whereOrder string, args []any, limit int) ([]models.Finding, error) {
	query := `SELECT ` + findingsColumns + `, COALESCE(h.hostname, '') FROM findings f
		LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id` + whereOrder
	if limit > 0 {
		query += ` LIMIT ` + findingsParam(&args, limit)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	findings := []models.Finding{}
	for rows.Next() {
		f, err := findingsScan(rows)
		if err != nil {
			rows.Close()
			return nil, SanitizeError(err)
		}
		findings = append(findings, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, SanitizeError(err)
	}
	if err := findingsAttachSuppressions(ctx, q, workspaceID, findings, time.Now().UTC()); err != nil {
		return nil, err
	}
	return findings, nil
}

type findingsSuppressionScope struct {
	hostIDs      map[string]struct{}
	fingerprints map[string]struct{}
	all          bool
}

func findingsNewSuppressionScope() *findingsSuppressionScope {
	return &findingsSuppressionScope{
		hostIDs:      map[string]struct{}{},
		fingerprints: map[string]struct{}{},
	}
}

func (sc *findingsSuppressionScope) addHost(hostID string) {
	if hostID = strings.TrimSpace(hostID); hostID != "" {
		sc.hostIDs[hostID] = struct{}{}
	}
}

func (sc *findingsSuppressionScope) addFingerprint(fingerprint string) {
	if fingerprint = strings.TrimSpace(fingerprint); fingerprint != "" {
		sc.fingerprints[fingerprint] = struct{}{}
	}
}

func findingsReconcileSuppressionStatusTx(ctx context.Context, tx *sql.Tx, workspaceID string, scope *findingsSuppressionScope, promoteOpen bool, now time.Time) (map[string]struct{}, error) {
	changed := map[string]struct{}{}
	query := `SELECT id, workspace_id, host_id, fingerprint, status, cve_ids_json, evidence_json, service
		FROM findings WHERE workspace_id = $1 AND status IN ('open', 'suppressed')`
	args := []any{workspaceID}
	if scope != nil && !scope.all {
		if len(scope.hostIDs) == 0 && len(scope.fingerprints) == 0 {
			return changed, nil
		}
		var clauses []string
		if len(scope.hostIDs) > 0 {
			hosts := make([]string, 0, len(scope.hostIDs))
			for h := range scope.hostIDs {
				hosts = append(hosts, h)
			}
			sort.Strings(hosts)
			clauses = append(clauses, `host_id = ANY(`+findingsParam(&args, hosts)+`::text[])`)
		}
		if len(scope.fingerprints) > 0 {
			fps := make([]string, 0, len(scope.fingerprints))
			for fp := range scope.fingerprints {
				fps = append(fps, fp)
			}
			sort.Strings(fps)
			clauses = append(clauses, `fingerprint = ANY(`+findingsParam(&args, fps)+`::text[])`)
		}
		query += ` AND (` + strings.Join(clauses, " OR ") + `)`
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	candidates := []models.Finding{}
	for rows.Next() {
		var f models.Finding
		var status, cves, evidence string
		if err := rows.Scan(&f.ID, &f.WorkspaceID, &f.HostID, &f.Fingerprint, &status, &cves, &evidence, &f.Service); err != nil {
			rows.Close()
			return nil, SanitizeError(err)
		}
		f.Status = models.FindingStatus(status)
		f.CVEIDs = decodeStrings(cves)
		f.Evidence = findingsDecodeAnyMap(evidence)
		candidates = append(candidates, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, SanitizeError(err)
	}
	if len(candidates) == 0 {
		return changed, nil
	}
	sups, err := findingsLoadActiveSuppressions(ctx, tx, workspaceID, now)
	if err != nil {
		return nil, err
	}
	riskIdx, err := findingsLoadRiskAcceptanceIndex(ctx, tx, workspaceID, now)
	if err != nil {
		return nil, err
	}
	matcher := findingsSuppressionMatcher(sups)
	for _, f := range candidates {
		covered := false
		if _, ok := matcher(f.HostID, f.Fingerprint); ok {
			covered = true
		} else if _, ok := findingsRiskSuppressionForFinding(riskIdx, f, now); ok {
			covered = true
		}
		desired := f.Status
		if f.Status == models.FindingStatusSuppressed && !covered {
			desired = models.FindingStatusOpen
		} else if f.Status == models.FindingStatusOpen && covered && promoteOpen {
			desired = models.FindingStatusSuppressed
		}
		if f.Status == desired {
			continue
		}
		n, err := rowsAffected(tx.ExecContext(ctx,
			`UPDATE findings SET status = $1, resolved_at = CASE WHEN $1 = 'open' THEN NULL ELSE resolved_at END
			 WHERE workspace_id = $2 AND id = $3 AND status = $4`,
			string(desired), workspaceID, f.ID, string(f.Status)))
		if err != nil {
			return nil, err
		}
		if n == 1 && f.HostID != "" {
			changed[f.HostID] = struct{}{}
		}
	}
	return changed, nil
}

func findingsApplyHostSuppressionEffectsTx(ctx context.Context, tx *sql.Tx, workspaceID string, hostIDs map[string]struct{}, now time.Time) error {
	if len(hostIDs) == 0 {
		return nil
	}
	if err := invalidateHostCaseVerificationTx(ctx, tx, workspaceID, hostIDs); err != nil {
		return err
	}
	sorted := make([]string, 0, len(hostIDs))
	for hostID := range hostIDs {
		sorted = append(sorted, hostID)
	}
	sort.Strings(sorted)
	for _, hostID := range sorted {
		var exists bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM hosts WHERE workspace_id = $1 AND id = $2)`,
			workspaceID, hostID).Scan(&exists); err != nil {
			return SanitizeError(err)
		}
		if !exists {
			continue
		}
		if err := refreshHostPostureTx(ctx, tx, workspaceID, hostID); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) findingsExpireStaleSuppressions(ctx context.Context, workspaceID string) error {
	now := time.Now().UTC()
	var expiredManual, expiredRisk bool
	if err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM suppressions WHERE workspace_id = $1 AND expires_at IS NOT NULL AND expires_at <= $3),
		        EXISTS(SELECT 1 FROM risk_acceptances WHERE workspace_id = $1 AND status = $2 AND expires_at <= $3)`,
		workspaceID, string(models.RiskAcceptanceStatusActive), now).Scan(&expiredManual, &expiredRisk); err != nil {
		return SanitizeError(err)
	}
	if !expiredManual && !expiredRisk {
		return nil
	}
	if expiredRisk {
		if _, err := s.ExpireStaleRiskAcceptances(ctx, now); err != nil {
			return err
		}
	}
	scope := findingsNewSuppressionScope()
	scope.all = expiredRisk
	if expiredManual {
		rows, err := s.db.QueryContext(ctx,
			`SELECT fingerprint, host_id FROM suppressions WHERE workspace_id = $1 AND expires_at IS NOT NULL AND expires_at <= $2`,
			workspaceID, now)
		if err != nil {
			return SanitizeError(err)
		}
		for rows.Next() {
			var fingerprint, hostID string
			if err := rows.Scan(&fingerprint, &hostID); err != nil {
				rows.Close()
				return SanitizeError(err)
			}
			scope.addFingerprint(fingerprint)
			scope.addHost(hostID)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return SanitizeError(err)
		}
	}
	if !scope.all && len(scope.hostIDs) == 0 && len(scope.fingerprints) == 0 {
		return nil
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "risk_acceptance", workspaceID); err != nil {
			return err
		}
		changed, err := findingsReconcileSuppressionStatusTx(ctx, tx, workspaceID, scope, false, now)
		if err != nil {
			return err
		}
		return findingsApplyHostSuppressionEffectsTx(ctx, tx, workspaceID, changed, now)
	})
}

func (s *PostgresStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	if filter.Status != models.FindingStatusResolved {
		if err := s.findingsExpireStaleSuppressions(ctx, workspaceID); err != nil {
			return nil, err
		}
	}
	where, args := findingsWhere(workspaceID, filter)
	where += ` ORDER BY f.severity_rank DESC, f.last_seen_at DESC`
	var out []models.Finding
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = findingsQueryRows(ctx, tx, workspaceID, where, args, filter.Limit)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) GetFindingsByIDs(ctx context.Context, workspaceID string, findingIDs []string) (map[string]models.Finding, error) {
	if err := s.findingsExpireStaleSuppressions(ctx, workspaceID); err != nil {
		return nil, err
	}
	out := map[string]models.Finding{}
	ids := sqlutil.NormalizeBatchIDs(findingIDs)
	if len(ids) == 0 {
		return out, nil
	}
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		findings := []models.Finding{}
		for _, chunk := range sqlutil.ChunkStrings(ids, 500) {
			args := []any{workspaceID, chunk}
			where := ` WHERE f.workspace_id = $1 AND f.id = ANY($2::text[])`
			found, err := findingsQueryRows(ctx, tx, workspaceID, where, args, 0)
			if err != nil {
				return err
			}
			findings = append(findings, found...)
		}
		for _, f := range findings {
			out[f.ID] = f
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) findingsWithSuppression(ctx context.Context, query string, args ...any) (*models.Finding, error) {
	var out *models.Finding
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		f, err := findingsScan(tx.QueryRowContext(ctx, query, args...))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		list := []models.Finding{f}
		if err := findingsAttachSuppressions(ctx, tx, f.WorkspaceID, list, time.Now().UTC()); err != nil {
			return err
		}
		out = &list[0]
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) GetFinding(ctx context.Context, workspaceID, findingID string) (*models.Finding, error) {
	if err := s.findingsExpireStaleSuppressions(ctx, workspaceID); err != nil {
		return nil, err
	}
	return s.findingsWithSuppression(ctx,
		`SELECT `+findingsColumns+`, COALESCE(h.hostname, '') FROM findings f
		 LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id
		 WHERE f.workspace_id = $1 AND f.id = $2`, workspaceID, findingID)
}

func (s *PostgresStore) GetFindingByFingerprint(ctx context.Context, workspaceID, fingerprint string) (*models.Finding, error) {
	if err := s.findingsExpireStaleSuppressions(ctx, workspaceID); err != nil {
		return nil, err
	}
	return s.findingsWithSuppression(ctx,
		`SELECT `+findingsColumns+`, COALESCE(h.hostname, '') FROM findings f
		 LEFT JOIN hosts h ON h.workspace_id = f.workspace_id AND h.id = f.host_id
		 WHERE f.workspace_id = $1 AND f.fingerprint = $2 ORDER BY f.last_seen_at DESC LIMIT 1`,
		workspaceID, fingerprint)
}

const findingsOverviewCountsSQL = `SELECT COUNT(*) FILTER (WHERE severity_rank = 5),
	COUNT(*) FILTER (WHERE severity_rank = 4), COUNT(*) FILTER (WHERE severity_rank = 3),
	COUNT(*) FILTER (WHERE severity_rank = 2), COUNT(*) FILTER (WHERE severity_rank = 1),
	COUNT(*) FILTER (WHERE category = 'toxic_combo') FROM findings f`

func (s *PostgresStore) GetFleetFindingOverview(ctx context.Context, workspaceID string, filter store.FindingFilter, topLimit int) (store.FleetFindingOverview, error) {
	var out store.FleetFindingOverview
	if err := s.findingsExpireStaleSuppressions(ctx, workspaceID); err != nil {
		return out, err
	}
	filter.Status = models.FindingStatusOpen
	where, args := findingsWhere(workspaceID, filter)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		c := &out.Counts
		if err := tx.QueryRowContext(ctx, findingsOverviewCountsSQL+where, args...).
			Scan(&c.Critical, &c.High, &c.Medium, &c.Low, &c.Info, &out.ToxicComboCount); err != nil {
			return SanitizeError(err)
		}
		if topLimit <= 0 {
			return nil
		}
		topWhere := where + ` AND (f.category = 'toxic_combo' OR f.severity_rank >= 4)
			ORDER BY (f.category = 'toxic_combo') DESC, f.severity_rank DESC, f.last_seen_at DESC, f.category ASC, f.id ASC`
		top, err := findingsQueryRows(ctx, tx, workspaceID, topWhere, append([]any{}, args...), topLimit)
		if err != nil {
			return err
		}
		out.TopToxicFindings = top
		return nil
	})
	if err != nil {
		return out, err
	}
	return out, nil
}

func (s *PostgresStore) ResolveFinding(ctx context.Context, workspaceID, findingID string, now time.Time) (*models.Finding, *models.Host, error) {
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := s.findingsExpireStaleSuppressions(ctx, workspaceID); err != nil {
		return nil, nil, err
	}
	var resolved models.Finding
	var host *models.Host
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var hostID string
		err := tx.QueryRowContext(ctx,
			`SELECT host_id FROM findings WHERE workspace_id = $1 AND id = $2`, workspaceID, findingID).Scan(&hostID)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		var hostname string
		err = tx.QueryRowContext(ctx,
			`SELECT hostname FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, hostID).Scan(&hostname)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		f, err := findingsScan(tx.QueryRowContext(ctx,
			`SELECT `+findingsColumns+`, $3::text FROM findings f WHERE f.workspace_id = $1 AND f.id = $2 FOR UPDATE`,
			workspaceID, findingID, hostname))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if f.Status != models.FindingStatusResolved {
			if _, err := tx.ExecContext(ctx,
				`UPDATE findings SET status = $1, resolved_at = $2 WHERE workspace_id = $3 AND id = $4`,
				string(models.FindingStatusResolved), now, workspaceID, findingID); err != nil {
				return SanitizeError(err)
			}
			f.Status = models.FindingStatusResolved
			resolvedAt := now
			f.ResolvedAt = &resolvedAt
			f.Suppression = nil
			if err := invalidateHostCaseVerificationTx(ctx, tx, workspaceID, map[string]struct{}{hostID: {}}); err != nil {
				return err
			}
			if err := refreshHostPostureTx(ctx, tx, workspaceID, hostID); err != nil {
				return err
			}
		}
		resolved = f
		h, err := loadHostByIDTx(ctx, tx, workspaceID, hostID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		host = h
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return &resolved, host, nil
}

type findingsAnalysisClock struct {
	base, start, expiry time.Time
	now                 func() time.Time
}

func findingsNewAnalysisClock(base time.Time, opts ...store.CommitAnalysisOptions) findingsAnalysisClock {
	c := findingsAnalysisClock{base: base}
	if len(opts) > 0 {
		opt := opts[0]
		c.expiry, c.now = opt.EvidenceExpiry, opt.Now
		if opt.EnforceSuppressionParity || !c.expiry.IsZero() {
			c.start = time.Now()
		}
	}
	return c
}

func (c findingsAnalysisClock) current() time.Time {
	if c.now != nil {
		if t := c.now(); !t.IsZero() {
			if t.After(c.base) {
				return t
			}
			return c.base
		}
	}
	if !c.start.IsZero() {
		return c.base.Add(time.Since(c.start))
	}
	return c.base
}

func (c findingsAnalysisClock) checkExpiry() error {
	if !c.expiry.IsZero() && c.current().After(c.expiry) {
		return store.ErrEvidenceExpired
	}
	return nil
}

func (s *PostgresStore) ResolveStaleHostFindings(ctx context.Context, workspaceID, hostID string, expectedRevision int64, snapCollectedAt time.Time, findingIDs []string, maxLastSeen time.Time, now time.Time, opts ...store.CommitAnalysisOptions) (int64, *models.Host, error) {
	if len(findingIDs) == 0 {
		return 0, nil, nil
	}
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxLastSeen = maxLastSeen.UTC()
	snapCollectedAt = snapCollectedAt.UTC()
	clock := findingsNewAnalysisClock(now, opts...)
	var host *models.Host
	var resolvedCount int64
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		resolvedCount = 0
		host = nil
		if err := clock.checkExpiry(); err != nil {
			return err
		}
		var lockedID string
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, hostID).Scan(&lockedID)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		current, err := loadHostByIDTx(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		if current == nil {
			return store.ErrNotFound
		}
		if current.Revision != expectedRevision {
			return store.ErrStaleRevision
		}
		var newest sql.NullTime
		if err := tx.QueryRowContext(ctx,
			`SELECT MAX(collected_at) FROM snapshots WHERE workspace_id = $1 AND host_id = $2`,
			workspaceID, hostID).Scan(&newest); err != nil {
			return SanitizeError(err)
		}
		if newest.Valid && (snapCollectedAt.IsZero() || newest.Time.UTC().After(snapCollectedAt)) {
			return store.ErrStaleRevision
		}
		for _, fid := range findingIDs {
			n, err := rowsAffected(tx.ExecContext(ctx,
				`UPDATE findings SET status = $1, resolved_at = $2
				 WHERE workspace_id = $3 AND host_id = $4 AND id = $5
				   AND rule_id = $6 AND category = $7
				   AND status = $8 AND last_seen_at <= $9`,
				string(models.FindingStatusResolved), now,
				workspaceID, hostID, fid,
				analyzer.RuleLogsSSHBruteforce, string(models.CategoryLogs),
				string(models.FindingStatusOpen), maxLastSeen))
			if err != nil {
				return err
			}
			resolvedCount += n
		}
		if resolvedCount > 0 {
			if err := invalidateHostCaseVerificationTx(ctx, tx, workspaceID, map[string]struct{}{hostID: {}}); err != nil {
				return err
			}
			if err := refreshHostPostureTx(ctx, tx, workspaceID, hostID); err != nil {
				return err
			}
			updated, err := loadHostByIDTx(ctx, tx, workspaceID, hostID)
			if err != nil {
				return err
			}
			host = updated
		}
		if err := clock.checkExpiry(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return resolvedCount, host, nil
}

func findingsQueryHostIDsTx(ctx context.Context, q querier, dest map[string]struct{}, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return SanitizeError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var hostID string
		if err := rows.Scan(&hostID); err != nil {
			return SanitizeError(err)
		}
		if hostID != "" {
			dest[hostID] = struct{}{}
		}
	}
	return SanitizeError(rows.Err())
}

func (s *PostgresStore) UpsertSuppression(ctx context.Context, sup models.Suppression) error {
	now := time.Now().UTC()
	if sup.ID == "" {
		sup.ID = id.New("sup")
	}
	if sup.CreatedAt.IsZero() {
		sup.CreatedAt = now
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "risk_acceptance", sup.WorkspaceID); err != nil {
			return err
		}
		hostIDs := map[string]struct{}{}
		var existingHostID string
		err := tx.QueryRowContext(ctx,
			`SELECT host_id FROM suppressions WHERE workspace_id = $1 AND fingerprint = $2`,
			sup.WorkspaceID, sup.Fingerprint).Scan(&existingHostID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return SanitizeError(err)
		}
		if existingHostID != "" {
			hostIDs[existingHostID] = struct{}{}
		}
		if err := findingsQueryHostIDsTx(ctx, tx, hostIDs,
			`SELECT DISTINCT host_id FROM findings WHERE workspace_id = $1 AND fingerprint = $2 AND status = 'suppressed'`,
			sup.WorkspaceID, sup.Fingerprint); err != nil {
			return err
		}
		if sup.ExpiresAt == nil || sup.ExpiresAt.After(now) {
			query := `SELECT DISTINCT host_id FROM findings WHERE workspace_id = $1 AND fingerprint = $2 AND status <> 'resolved'`
			args := []any{sup.WorkspaceID, sup.Fingerprint}
			if sup.HostID != "" {
				query += ` AND host_id = ` + findingsParam(&args, sup.HostID)
			}
			if err := findingsQueryHostIDsTx(ctx, tx, hostIDs, query, args...); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO suppressions(id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			 ON CONFLICT (workspace_id, fingerprint) DO UPDATE SET
			 host_id = EXCLUDED.host_id,
			 reason = EXCLUDED.reason,
			 created_by = EXCLUDED.created_by,
			 expires_at = EXCLUDED.expires_at`,
			sup.ID, sup.WorkspaceID, sup.HostID, sup.Fingerprint, sup.Reason, sup.CreatedBy,
			nullableTimeValue(sup.ExpiresAt), sup.CreatedAt); err != nil {
			return mapConflict(err)
		}
		scope := findingsNewSuppressionScope()
		scope.addFingerprint(sup.Fingerprint)
		changed, err := findingsReconcileSuppressionStatusTx(ctx, tx, sup.WorkspaceID, scope, true, now)
		if err != nil {
			return err
		}
		for hostID := range changed {
			hostIDs[hostID] = struct{}{}
		}
		return findingsApplyHostSuppressionEffectsTx(ctx, tx, sup.WorkspaceID, hostIDs, now)
	})
}

func (s *PostgresStore) ListSuppressions(ctx context.Context, workspaceID string) ([]models.Suppression, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+findingsSuppressionColumns+` FROM suppressions WHERE workspace_id = $1 ORDER BY created_at DESC`,
		workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	sups := []models.Suppression{}
	for rows.Next() {
		sup, err := findingsScanSuppression(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		sups = append(sups, sup)
	}
	return sups, SanitizeError(rows.Err())
}

func (s *PostgresStore) DeleteSuppressionByFingerprint(ctx context.Context, workspaceID, fingerprint string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "risk_acceptance", workspaceID); err != nil {
			return err
		}
		hostIDs := map[string]struct{}{}
		if err := findingsQueryHostIDsTx(ctx, tx, hostIDs,
			`SELECT DISTINCT host_id FROM findings WHERE workspace_id = $1 AND fingerprint = $2 AND status = 'suppressed'`,
			workspaceID, fingerprint); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM suppressions WHERE workspace_id = $1 AND fingerprint = $2`,
			workspaceID, fingerprint); err != nil {
			return SanitizeError(err)
		}
		now := time.Now().UTC()
		scope := findingsNewSuppressionScope()
		scope.addFingerprint(fingerprint)
		changed, err := findingsReconcileSuppressionStatusTx(ctx, tx, workspaceID, scope, false, now)
		if err != nil {
			return err
		}
		for hostID := range changed {
			hostIDs[hostID] = struct{}{}
		}
		return findingsApplyHostSuppressionEffectsTx(ctx, tx, workspaceID, hostIDs, now)
	})
}

func createDriftEventsTx(ctx context.Context, tx sqlExecutor, events []models.DriftEvent) error {
	for _, ev := range events {
		if ev.ID == "" {
			ev.ID = id.New("drift")
		}
		if ev.CreatedAt.IsZero() {
			ev.CreatedAt = time.Now().UTC()
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO drift_events(id, workspace_id, host_id, prev_snapshot_id, curr_snapshot_id, kind, severity, title, detail, metadata_json, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			ev.ID, ev.WorkspaceID, ev.HostID, ev.PrevSnapshotID, ev.CurrSnapshotID, ev.Kind,
			string(ev.Severity), ev.Title, ev.Detail, findingsEncodeAnyMap(ev.Metadata), ev.CreatedAt); err != nil {
			return mapConflict(err)
		}
	}
	return nil
}

func (s *PostgresStore) CreateDriftEvents(ctx context.Context, events []models.DriftEvent) error {
	if len(events) == 0 {
		return nil
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		return createDriftEventsTx(ctx, tx, events)
	})
}

func (s *PostgresStore) ListDriftEvents(ctx context.Context, workspaceID, hostID string, limit int) ([]models.DriftEvent, error) {
	if hostID != "" {
		return s.ListDriftEventsByHosts(ctx, workspaceID, []string{hostID}, limit)
	}
	return s.findingsListDriftEvents(ctx, workspaceID, nil, limit)
}

func (s *PostgresStore) ListDriftEventsByHosts(ctx context.Context, workspaceID string, hostIDs []string, limit int) ([]models.DriftEvent, error) {
	if len(hostIDs) == 0 {
		return []models.DriftEvent{}, nil
	}
	return s.findingsListDriftEvents(ctx, workspaceID, hostIDs, limit)
}

func (s *PostgresStore) findingsListDriftEvents(ctx context.Context, workspaceID string, hostIDs []string, limit int) ([]models.DriftEvent, error) {
	query := `SELECT ` + findingsDriftColumns + `, COALESCE(h.hostname, '') FROM drift_events d
		LEFT JOIN hosts h ON h.workspace_id = d.workspace_id AND h.id = d.host_id WHERE d.workspace_id = $1`
	args := []any{workspaceID}
	if len(hostIDs) > 0 {
		query += ` AND d.host_id = ANY(` + findingsParam(&args, hostIDs) + `::text[])`
	}
	query += ` ORDER BY d.created_at DESC`
	if limit <= 0 {
		limit = 100
	}
	query += ` LIMIT ` + findingsParam(&args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	events := []models.DriftEvent{}
	for rows.Next() {
		ev, err := findingsScanDrift(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		events = append(events, ev)
	}
	return events, SanitizeError(rows.Err())
}

func findingsQuerySignalHead(ctx context.Context, q querier, workspaceID, kind string) (store.SignalHead, error) {
	head := store.SignalHead{WorkspaceID: workspaceID, Kind: kind}
	err := q.QueryRowContext(ctx,
		`SELECT head_seq, floor_seq FROM mcp_signal_heads WHERE workspace_id = $1 AND kind = $2`,
		workspaceID, kind).Scan(&head.HeadSeq, &head.FloorSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return head, nil
	}
	return head, SanitizeError(err)
}

func (s *PostgresStore) GetSignalHead(ctx context.Context, workspaceID, kind string) (store.SignalHead, error) {
	return findingsQuerySignalHead(ctx, s.db, workspaceID, kind)
}

func (s *PostgresStore) PollSignals(ctx context.Context, q store.SignalQuery) (store.SignalPage, error) {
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
	var page store.SignalPage
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		head, err := findingsQuerySignalHead(ctx, tx, q.WorkspaceID, q.Kind)
		if err != nil {
			return err
		}
		if !q.HasCursor {
			page = store.SignalPage{
				Records:   []store.SignalRecord{},
				HeadSeq:   head.HeadSeq,
				FloorSeq:  head.FloorSeq,
				NextSeq:   head.HeadSeq,
				HasMore:   false,
				Truncated: false,
			}
			return nil
		}
		page = store.SignalPage{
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
			return nil
		}
		effectiveHead := head.HeadSeq
		if q.MaxSeq > 0 && effectiveHead > q.MaxSeq {
			effectiveHead = q.MaxSeq
		}
		page.HeadSeq = effectiveHead
		if afterSeq >= effectiveHead {
			page.NextSeq = afterSeq
			return nil
		}
		filters := []string{"workspace_id = $1", "kind = $2", "seq > $3"}
		args := []any{q.WorkspaceID, q.Kind, afterSeq}
		if q.MaxSeq > 0 {
			filters = append(filters, "seq <= "+findingsParam(&args, q.MaxSeq))
		}
		if q.HostID != "" {
			filters = append(filters, "host_id = "+findingsParam(&args, q.HostID))
		}
		if q.MinSeverityRank > 0 {
			filters = append(filters, "severity_rank >= "+findingsParam(&args, q.MinSeverityRank))
		}
		where := strings.Join(filters, " AND ")
		if q.HasMaxAge {
			maxAge := q.MaxAge
			if maxAge < 0 {
				maxAge = 0
			}
			minTime := now.Add(-maxAge)
			staleArgs := append([]any{}, args...)
			staleWhere := where + " AND occurred_at < " + findingsParam(&staleArgs, minTime)
			var stale bool
			if err := tx.QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM mcp_signals WHERE `+staleWhere+`)`, staleArgs...).Scan(&stale); err != nil {
				return SanitizeError(err)
			}
			if stale {
				page.Truncated = true
			}
			where += " AND occurred_at >= " + findingsParam(&args, minTime)
		}
		limitArg := findingsParam(&args, limit+1)
		rows, err := tx.QueryContext(ctx,
			`SELECT workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind
			 FROM mcp_signals WHERE `+where+` ORDER BY seq ASC LIMIT `+limitArg, args...)
		if err != nil {
			return SanitizeError(err)
		}
		records := make([]store.SignalRecord, 0, limit)
		for rows.Next() {
			var rec store.SignalRecord
			var occurredAt time.Time
			var category string
			if err := rows.Scan(&rec.WorkspaceID, &rec.Kind, &rec.Seq, &rec.EventID, &occurredAt,
				&rec.HostID, &rec.FindingID, &category, &rec.SeverityRank, &rec.RuleID, &rec.ChangeKind); err != nil {
				rows.Close()
				return SanitizeError(err)
			}
			rec.OccurredAt = occurredAt.UTC()
			rec.Category = models.FindingCategory(category)
			records = append(records, rec)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return SanitizeError(err)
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
		return nil
	})
	if err != nil {
		return store.SignalPage{}, err
	}
	return page, nil
}

func (s *PostgresStore) ListWorkspaceSignals(ctx context.Context, q store.WorkspaceSignalQuery) (store.WorkspaceSignalPage, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultSignalPollLimit
	}
	if limit > store.MaxSignalPollLimit {
		limit = store.MaxSignalPollLimit
	}
	var page store.WorkspaceSignalPage
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var afterRowID int64
		rawAfter := strings.TrimSpace(q.AfterID)
		if rawAfter != "" {
			if parsed, perr := strconv.ParseInt(rawAfter, 10, 64); perr == nil {
				if parsed < 0 {
					return store.ErrNotFound
				}
				afterRowID = parsed
			} else {
				err := tx.QueryRowContext(ctx,
					`SELECT row_id FROM mcp_signals WHERE workspace_id = $1 AND event_id = $2`,
					q.WorkspaceID, rawAfter).Scan(&afterRowID)
				if errors.Is(err, sql.ErrNoRows) {
					return store.ErrNotFound
				}
				if err != nil {
					return SanitizeError(err)
				}
			}
		}
		filters := []string{"workspace_id = $1"}
		args := []any{q.WorkspaceID}
		if afterRowID > 0 {
			filters = append(filters, "row_id > "+findingsParam(&args, afterRowID))
		}
		if len(q.Kinds) > 0 {
			filters = append(filters, "kind = ANY("+findingsParam(&args, q.Kinds)+"::text[])")
		}
		if strings.TrimSpace(q.HostID) != "" {
			filters = append(filters, "host_id = "+findingsParam(&args, strings.TrimSpace(q.HostID)))
		}
		if q.MinSeverityRank > 0 {
			filters = append(filters, "severity_rank >= "+findingsParam(&args, q.MinSeverityRank))
		}
		limitArg := findingsParam(&args, limit+1)
		rows, err := tx.QueryContext(ctx,
			`SELECT row_id, workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind
			 FROM mcp_signals WHERE `+strings.Join(filters, " AND ")+` ORDER BY row_id ASC LIMIT `+limitArg, args...)
		if err != nil {
			return SanitizeError(err)
		}
		records := make([]store.SignalRecord, 0, limit)
		for rows.Next() {
			var rec store.SignalRecord
			var occurredAt time.Time
			var category string
			if err := rows.Scan(&rec.RowID, &rec.WorkspaceID, &rec.Kind, &rec.Seq, &rec.EventID, &occurredAt,
				&rec.HostID, &rec.FindingID, &category, &rec.SeverityRank, &rec.RuleID, &rec.ChangeKind); err != nil {
				rows.Close()
				return SanitizeError(err)
			}
			rec.OccurredAt = occurredAt.UTC()
			rec.Category = models.FindingCategory(category)
			records = append(records, rec)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return SanitizeError(err)
		}
		page = store.WorkspaceSignalPage{Records: records}
		if len(records) > limit {
			page.HasMore = true
			page.Records = records[:limit]
		}
		if len(page.Records) > 0 {
			page.NextAfterID = strconv.FormatInt(page.Records[len(page.Records)-1].RowID, 10)
		} else if afterRowID > 0 {
			page.NextAfterID = strconv.FormatInt(afterRowID, 10)
		}
		return nil
	})
	if err != nil {
		return store.WorkspaceSignalPage{}, err
	}
	return page, nil
}

type findingsSignalHeadKey struct {
	workspaceID string
	kind        string
}

func findingsAdvanceSignalFloorTx(ctx context.Context, tx sqlExecutor, workspaceID, kind string, seq int64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE mcp_signal_heads SET floor_seq = GREATEST(floor_seq, $1) WHERE workspace_id = $2 AND kind = $3`,
		seq, workspaceID, kind)
	return SanitizeError(err)
}

func (s *PostgresStore) PruneExpiredSignals(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	var total int64
	expiredBefore := now.Add(-store.SignalRetentionDuration)
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := s.findingsPruneSignalExpiredBatch(ctx, expiredBefore)
		if err != nil {
			return total, err
		}
		total += n
		if n < store.SignalPruneBatchSize {
			break
		}
		runtime.Gosched()
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT workspace_id, kind FROM mcp_signals GROUP BY workspace_id, kind HAVING COUNT(*) > $1`,
		store.SignalMaxPerWorkspaceKind)
	if err != nil {
		return total, SanitizeError(err)
	}
	var overCap []findingsSignalHeadKey
	for rows.Next() {
		var key findingsSignalHeadKey
		if err := rows.Scan(&key.workspaceID, &key.kind); err != nil {
			rows.Close()
			return total, SanitizeError(err)
		}
		overCap = append(overCap, key)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return total, SanitizeError(err)
	}
	for _, key := range overCap {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			n, err := s.findingsPruneSignalBelowBatch(ctx, key.workspaceID, key.kind)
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
	wsRows, err := s.db.QueryContext(ctx,
		`SELECT workspace_id FROM mcp_signals GROUP BY workspace_id HAVING COUNT(*) > $1`,
		store.SignalMaxPerWorkspace)
	if err != nil {
		return total, SanitizeError(err)
	}
	var overWorkspace []string
	for wsRows.Next() {
		var workspaceID string
		if err := wsRows.Scan(&workspaceID); err != nil {
			wsRows.Close()
			return total, SanitizeError(err)
		}
		overWorkspace = append(overWorkspace, workspaceID)
	}
	wsRows.Close()
	if err := wsRows.Err(); err != nil {
		return total, SanitizeError(err)
	}
	for _, workspaceID := range overWorkspace {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			n, err := s.findingsPruneSignalWorkspaceBatch(ctx, workspaceID)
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

func findingsDeleteSignalRowIDsTx(ctx context.Context, tx *sql.Tx, rowIDs []int64) error {
	if len(rowIDs) == 0 {
		return nil
	}
	args := make([]any, len(rowIDs))
	for i, rowID := range rowIDs {
		args[i] = rowID
	}
	in := inPlaceholders(1, len(rowIDs))
	_, err := tx.ExecContext(ctx,
		`DELETE FROM mcp_signals WHERE row_id IN (SELECT row_id FROM mcp_signals WHERE row_id IN (`+in+`))`, args...)
	return SanitizeError(err)
}

func (s *PostgresStore) findingsPruneSignalExpiredBatch(ctx context.Context, cutoff time.Time) (int64, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (int64, error) {
		type entry struct {
			rowID       int64
			workspaceID string
			kind        string
			seq         int64
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT row_id, workspace_id, kind, seq FROM mcp_signals
			 WHERE occurred_at < $1 ORDER BY occurred_at ASC, row_id ASC LIMIT $2`,
			cutoff, store.SignalPruneBatchSize)
		if err != nil {
			return 0, SanitizeError(err)
		}
		entries := make([]entry, 0, store.SignalPruneBatchSize)
		for rows.Next() {
			var e entry
			if err := rows.Scan(&e.rowID, &e.workspaceID, &e.kind, &e.seq); err != nil {
				rows.Close()
				return 0, SanitizeError(err)
			}
			entries = append(entries, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, SanitizeError(err)
		}
		if len(entries) == 0 {
			return 0, nil
		}
		rowIDs := make([]int64, len(entries))
		maxSeq := map[findingsSignalHeadKey]int64{}
		for i, e := range entries {
			rowIDs[i] = e.rowID
			key := findingsSignalHeadKey{workspaceID: e.workspaceID, kind: e.kind}
			if e.seq > maxSeq[key] {
				maxSeq[key] = e.seq
			}
		}
		if err := findingsDeleteSignalRowIDsTx(ctx, tx, rowIDs); err != nil {
			return 0, err
		}
		keys := make([]findingsSignalHeadKey, 0, len(maxSeq))
		for key := range maxSeq {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].workspaceID != keys[j].workspaceID {
				return keys[i].workspaceID < keys[j].workspaceID
			}
			return keys[i].kind < keys[j].kind
		})
		for _, key := range keys {
			if err := findingsAdvanceSignalFloorTx(ctx, tx, key.workspaceID, key.kind, maxSeq[key]); err != nil {
				return 0, err
			}
		}
		return int64(len(entries)), nil
	})
}

func (s *PostgresStore) findingsPruneSignalBelowBatch(ctx context.Context, workspaceID, kind string) (int64, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (int64, error) {
		var cutoff int64
		err := tx.QueryRowContext(ctx,
			`SELECT seq FROM mcp_signals WHERE workspace_id = $1 AND kind = $2 ORDER BY seq DESC LIMIT 1 OFFSET $3`,
			workspaceID, kind, store.SignalMaxPerWorkspaceKind-1).Scan(&cutoff)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		if err != nil {
			return 0, SanitizeError(err)
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT row_id, seq FROM mcp_signals WHERE workspace_id = $1 AND kind = $2 AND seq < $3
			 ORDER BY seq ASC LIMIT $4`, workspaceID, kind, cutoff, store.SignalPruneBatchSize)
		if err != nil {
			return 0, SanitizeError(err)
		}
		rowIDs := make([]int64, 0, store.SignalPruneBatchSize)
		var maxSeq int64
		for rows.Next() {
			var rowID, seq int64
			if err := rows.Scan(&rowID, &seq); err != nil {
				rows.Close()
				return 0, SanitizeError(err)
			}
			rowIDs = append(rowIDs, rowID)
			if seq > maxSeq {
				maxSeq = seq
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, SanitizeError(err)
		}
		if len(rowIDs) == 0 {
			return 0, nil
		}
		if err := findingsDeleteSignalRowIDsTx(ctx, tx, rowIDs); err != nil {
			return 0, err
		}
		if err := findingsAdvanceSignalFloorTx(ctx, tx, workspaceID, kind, maxSeq); err != nil {
			return 0, err
		}
		return int64(len(rowIDs)), nil
	})
}

func (s *PostgresStore) findingsPruneSignalWorkspaceBatch(ctx context.Context, workspaceID string) (int64, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (int64, error) {
		var count int64
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM mcp_signals WHERE workspace_id = $1`, workspaceID).Scan(&count); err != nil {
			return 0, SanitizeError(err)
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
			`SELECT row_id, kind, seq FROM mcp_signals WHERE workspace_id = $1 ORDER BY row_id ASC LIMIT $2`,
			workspaceID, limit)
		if err != nil {
			return 0, SanitizeError(err)
		}
		type entry struct {
			rowID int64
			kind  string
			seq   int64
		}
		entries := make([]entry, 0, limit)
		for rows.Next() {
			var e entry
			if err := rows.Scan(&e.rowID, &e.kind, &e.seq); err != nil {
				rows.Close()
				return 0, SanitizeError(err)
			}
			entries = append(entries, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, SanitizeError(err)
		}
		if len(entries) == 0 {
			return 0, nil
		}
		rowIDs := make([]int64, len(entries))
		maxSeq := map[string]int64{}
		for i, e := range entries {
			rowIDs[i] = e.rowID
			if e.seq > maxSeq[e.kind] {
				maxSeq[e.kind] = e.seq
			}
		}
		if err := findingsDeleteSignalRowIDsTx(ctx, tx, rowIDs); err != nil {
			return 0, err
		}
		kinds := make([]string, 0, len(maxSeq))
		for kind := range maxSeq {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		for _, kind := range kinds {
			if err := findingsAdvanceSignalFloorTx(ctx, tx, workspaceID, kind, maxSeq[kind]); err != nil {
				return 0, err
			}
		}
		return int64(len(rowIDs)), nil
	})
}
