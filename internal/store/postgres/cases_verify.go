package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

const caseProofColumns = `workspace_id, id, case_id, change_id, snapshot_id, host_revision, predicate_version, verifier_version, observed_ms, verified_ms, member_hash, evidence_hash, payload_json, payload_hash, signature_der, signing_key_id, governance_event_id, governance_seq, governance_entry_hash, closure_findings_json`

func scanCaseProof(row rowScanner) (models.CaseProof, error) {
	var p models.CaseProof
	err := row.Scan(&p.WorkspaceID, &p.ID, &p.CaseID, &p.ChangeID, &p.SnapshotID, &p.HostRevision, &p.PredicateVersion,
		&p.VerifierVersion, &p.ObservedMs, &p.VerifiedMs, &p.MemberHash, &p.EvidenceHash, &p.PayloadJSON, &p.PayloadHash,
		&p.SignatureDER, &p.SigningKeyID, &p.GovernanceEventID, &p.GovernanceSeq, &p.GovernanceEntryHash, &p.ClosureFindingsJSON)
	if err != nil {
		return p, err
	}
	p.MemberHashHex = hex.EncodeToString(p.MemberHash)
	p.EvidenceHashHex = hex.EncodeToString(p.EvidenceHash)
	p.PayloadHashHex = hex.EncodeToString(p.PayloadHash)
	p.SignatureB64 = base64.StdEncoding.EncodeToString(p.SignatureDER)
	p.GovernanceEntryHex = hex.EncodeToString(p.GovernanceEntryHash)
	return p, nil
}

func parseCaseProofClosureFindings(raw string) ([]models.CaseProofClosureFinding, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("commit case verification: proof closure_findings_json is required")
	}
	if len(raw) > models.MaxProofClosureFindingsJSONBytes {
		return nil, fmt.Errorf("commit case verification: proof closure_findings_json exceeds %d bytes", models.MaxProofClosureFindingsJSONBytes)
	}
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "[") || !json.Valid([]byte(raw)) {
		return nil, fmt.Errorf("commit case verification: proof closure_findings_json must be a valid json array")
	}
	var out []models.CaseProofClosureFinding
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("commit case verification: proof closure_findings_json is invalid: %v", err)
	}
	if out == nil {
		out = []models.CaseProofClosureFinding{}
	}
	for _, f := range out {
		if strings.TrimSpace(f.FindingID) == "" {
			return nil, fmt.Errorf("commit case verification: closure finding_id is required")
		}
	}
	return out, nil
}

func validateCommitCaseVerificationParams(params store.CommitCaseVerificationParams) (*proof.Payload, []models.CaseProofClosureFinding, error) {
	if params.WorkspaceID == "" {
		return nil, nil, fmt.Errorf("commit case verification: workspace_id is required")
	}
	if params.CaseID == "" {
		return nil, nil, fmt.Errorf("commit case verification: case_id is required")
	}
	if params.ExpectedSnapshotID == "" {
		return nil, nil, fmt.Errorf("commit case verification: expected_snapshot_id is required")
	}
	if params.ExpectedChangeID == "" {
		return nil, nil, fmt.Errorf("commit case verification: expected_change_id is required")
	}
	if params.ExpectedCaseVersion < 1 {
		return nil, nil, fmt.Errorf("commit case verification: expected_case_version must be >= 1")
	}
	if params.ExpectedHostRev < 1 {
		return nil, nil, fmt.Errorf("commit case verification: expected_host_rev must be >= 1")
	}
	if params.ExpectedCaseGeneration < 1 {
		return nil, nil, fmt.Errorf("commit case verification: expected_case_generation must be >= 1")
	}
	if params.ExpectedEvidenceEpoch == "" {
		return nil, nil, fmt.Errorf("commit case verification: expected_evidence_epoch is required")
	}
	if len(params.ExpectedMemberHash) != 32 {
		return nil, nil, fmt.Errorf("commit case verification: expected_member_hash must be 32 bytes")
	}
	if params.SigningPublicKey == nil {
		return nil, nil, fmt.Errorf("commit case verification: signing public key is required")
	}
	proofModel := params.Proof
	if proofModel.WorkspaceID != params.WorkspaceID {
		return nil, nil, fmt.Errorf("commit case verification: proof workspace_id mismatch")
	}
	if proofModel.CaseID != params.CaseID {
		return nil, nil, fmt.Errorf("commit case verification: proof case_id mismatch")
	}
	if proofModel.ChangeID != params.ExpectedChangeID {
		return nil, nil, fmt.Errorf("commit case verification: proof change_id mismatch")
	}
	if proofModel.SnapshotID != params.ExpectedSnapshotID {
		return nil, nil, fmt.Errorf("commit case verification: proof snapshot_id mismatch")
	}
	if proofModel.HostRevision != params.ExpectedHostRev {
		return nil, nil, fmt.Errorf("commit case verification: proof host_revision mismatch")
	}
	if proofModel.PredicateVersion < 1 {
		return nil, nil, fmt.Errorf("commit case verification: proof predicate_version must be >= 1")
	}
	if proofModel.VerifierVersion == "" {
		return nil, nil, fmt.Errorf("commit case verification: proof verifier_version is required")
	}
	if proofModel.ObservedMs <= 0 {
		return nil, nil, fmt.Errorf("commit case verification: proof observed_ms must be > 0")
	}
	if proofModel.VerifiedMs <= 0 {
		return nil, nil, fmt.Errorf("commit case verification: proof verified_ms must be > 0")
	}
	if len(proofModel.MemberHash) != 32 {
		return nil, nil, fmt.Errorf("commit case verification: proof member_hash must be 32 bytes")
	}
	if len(proofModel.EvidenceHash) != 32 {
		return nil, nil, fmt.Errorf("commit case verification: proof evidence_hash must be 32 bytes")
	}
	if strings.TrimSpace(proofModel.PayloadJSON) == "" {
		return nil, nil, fmt.Errorf("commit case verification: proof payload_json is required")
	}
	if len(proofModel.PayloadJSON) > models.MaxProofPayloadJSONBytes {
		return nil, nil, fmt.Errorf("commit case verification: proof payload_json exceeds %d bytes", models.MaxProofPayloadJSONBytes)
	}
	if !json.Valid([]byte(proofModel.PayloadJSON)) {
		return nil, nil, fmt.Errorf("commit case verification: proof payload_json is not valid json")
	}
	if len(proofModel.PayloadHash) != 32 {
		return nil, nil, fmt.Errorf("commit case verification: proof payload_hash must be 32 bytes")
	}
	if len(proofModel.SignatureDER) == 0 {
		return nil, nil, fmt.Errorf("commit case verification: proof signature_der is required")
	}
	if strings.TrimSpace(proofModel.SigningKeyID) == "" {
		return nil, nil, fmt.Errorf("commit case verification: proof signing_key_id is required")
	}
	if strings.TrimSpace(proofModel.GovernanceEventID) == "" {
		return nil, nil, fmt.Errorf("commit case verification: proof governance_event_id is required")
	}
	if params.GovernanceAudit.WorkspaceID != params.WorkspaceID {
		return nil, nil, fmt.Errorf("commit case verification: governance audit workspace_id mismatch")
	}
	if params.GovernanceAudit.EventID != proofModel.GovernanceEventID {
		return nil, nil, fmt.Errorf("commit case verification: governance audit event_id mismatch")
	}
	decoded, computedHash, err := proof.Verify([]byte(proofModel.PayloadJSON), proofModel.SignatureDER, params.SigningPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("commit case verification: %w", err)
	}
	keyID, err := proof.KeyID(params.SigningPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("commit case verification: %w", err)
	}
	if keyID != proofModel.SigningKeyID {
		return nil, nil, fmt.Errorf("commit case verification: proof signing_key_id does not match public key")
	}
	if !bytes.Equal(proofModel.PayloadHash, computedHash[:]) {
		return nil, nil, fmt.Errorf("commit case verification: proof payload_hash does not match payload")
	}
	if decoded.Schema != proof.SchemaVersion {
		return nil, nil, fmt.Errorf("commit case verification: signed payload schema mismatch")
	}
	if decoded.WorkspaceID != params.WorkspaceID {
		return nil, nil, fmt.Errorf("commit case verification: signed payload workspace_id mismatch")
	}
	if decoded.CaseID != params.CaseID {
		return nil, nil, fmt.Errorf("commit case verification: signed payload case_id mismatch")
	}
	if decoded.ChangeID != params.ExpectedChangeID {
		return nil, nil, fmt.Errorf("commit case verification: signed payload change_id mismatch")
	}
	if decoded.SnapshotID != params.ExpectedSnapshotID {
		return nil, nil, fmt.Errorf("commit case verification: signed payload snapshot_id mismatch")
	}
	if decoded.HostRevision != params.ExpectedHostRev {
		return nil, nil, fmt.Errorf("commit case verification: signed payload host_revision mismatch")
	}
	if decoded.PredicateVersion != proofModel.PredicateVersion {
		return nil, nil, fmt.Errorf("commit case verification: signed payload predicate_version mismatch")
	}
	if decoded.VerifierVersion != proofModel.VerifierVersion {
		return nil, nil, fmt.Errorf("commit case verification: signed payload verifier_version mismatch")
	}
	if decoded.ObservedAtMs != proofModel.ObservedMs {
		return nil, nil, fmt.Errorf("commit case verification: signed payload observed_at_ms mismatch")
	}
	if decoded.VerifiedAtMs != proofModel.VerifiedMs {
		return nil, nil, fmt.Errorf("commit case verification: signed payload verified_at_ms mismatch")
	}
	if decoded.Result != "passed" {
		return nil, nil, fmt.Errorf("commit case verification: signed payload result mismatch")
	}
	if decoded.MemberHash != "sha256:"+hex.EncodeToString(proofModel.MemberHash) {
		return nil, nil, fmt.Errorf("commit case verification: signed payload member_hash mismatch")
	}
	if decoded.EvidenceHash != "sha256:"+hex.EncodeToString(proofModel.EvidenceHash) {
		return nil, nil, fmt.Errorf("commit case verification: signed payload evidence_hash mismatch")
	}
	if decoded.GovernanceEventID != proofModel.GovernanceEventID {
		return nil, nil, fmt.Errorf("commit case verification: signed payload governance_event_id mismatch")
	}
	closureFindings, err := parseCaseProofClosureFindings(proofModel.ClosureFindingsJSON)
	if err != nil {
		return nil, nil, err
	}
	return decoded, closureFindings, nil
}

func caseClosureCVEs(ids []string, evidence map[string]any) []string {
	for _, key := range []string{"cve", "cve_id", "cve_ids"} {
		switch value := evidence[key].(type) {
		case string:
			ids = append(ids, value)
		case []any:
			for _, entry := range value {
				switch v := entry.(type) {
				case string:
					ids = append(ids, v)
				case map[string]any:
					for _, field := range []string{"cve_id", "cveID", "cveId", "cve", "id", "advisory_id"} {
						if id, ok := v[field].(string); ok && strings.TrimSpace(id) != "" {
							ids = append(ids, id)
							break
						}
					}
				}
			}
		}
	}
	for i := range ids {
		ids[i] = strings.TrimSpace(ids[i])
	}
	slices.Sort(ids)
	return slices.Compact(slices.DeleteFunc(ids, func(id string) bool { return id == "" }))
}

type caseLockedHost struct {
	revision             int64
	latestSnapshot       string
	verificationSnapshot string
	verificationCaseGen  int64
	caseGen              int64
	evidenceEpoch        string
}

func (s *PostgresStore) CommitCaseVerification(ctx context.Context, params store.CommitCaseVerificationParams) (*store.CommitCaseVerificationResult, error) {
	decoded, closureFindings, err := validateCommitCaseVerificationParams(params)
	if err != nil {
		return nil, err
	}
	nowMs := caseNowMs(params.NowMs)
	var result store.CommitCaseVerificationResult
	err = s.withTx(ctx, func(tx *sql.Tx) error {
		var hostID string
		err := tx.QueryRowContext(ctx,
			`SELECT host_id FROM cases WHERE workspace_id = $1 AND id = $2`,
			params.WorkspaceID, params.CaseID).Scan(&hostID)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		var host caseLockedHost
		hostMissing := false
		err = tx.QueryRowContext(ctx,
			`SELECT revision, latest_snapshot_id, verification_snapshot_id, verification_case_gen, case_generation, evidence_epoch
			 FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			params.WorkspaceID, hostID).Scan(&host.revision, &host.latestSnapshot, &host.verificationSnapshot,
			&host.verificationCaseGen, &host.caseGen, &host.evidenceEpoch)
		if errors.Is(err, sql.ErrNoRows) {
			hostMissing = true
		} else if err != nil {
			return SanitizeError(err)
		}
		if err := lockCaseTx(ctx, tx, params.WorkspaceID, params.CaseID); err != nil {
			return err
		}
		c, err := loadCaseByIDTx(ctx, tx, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		frozenSet, err := loadCommitCasePreconditionsTx(ctx, tx, params, decoded, c, host, hostMissing)
		if err != nil {
			return err
		}
		if err := validateCommitClosureFindingsTx(ctx, tx, params, c, frozenSet, closureFindings); err != nil {
			return err
		}
		persisted, err := persistCommitCaseVerificationTx(ctx, tx, params, c, nowMs)
		if err != nil {
			return err
		}
		result = persisted
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func loadCommitCasePreconditionsTx(ctx context.Context, tx *sql.Tx, params store.CommitCaseVerificationParams, decoded *proof.Payload, c models.Case, host caseLockedHost, hostMissing bool) (models.FrozenPredicateSet, error) {
	var frozenSet models.FrozenPredicateSet
	if decoded.HostID != c.HostID {
		return frozenSet, fmt.Errorf("commit case verification: signed payload host_id mismatch")
	}
	if c.ClosedMs != nil || c.DetachedMs != nil {
		return frozenSet, store.ErrCaseDetached
	}
	if c.Version != params.ExpectedCaseVersion {
		return frozenSet, store.ErrStaleCaseVersion
	}
	if c.State != models.CaseStateDeployed && c.State != models.CaseStateVerificationBlocked {
		return frozenSet, store.ErrInvalidTransition
	}
	if c.ActiveChangeID != params.ExpectedChangeID {
		return frozenSet, store.ErrInvalidTransition
	}
	if !bytes.Equal(c.MemberHash, params.ExpectedMemberHash) {
		return frozenSet, store.ErrStaleCaseVersion
	}
	if !bytes.Equal(params.Proof.MemberHash, c.MemberHash) {
		return frozenSet, store.ErrConflict
	}
	if hostMissing {
		return frozenSet, store.ErrNotFound
	}
	if host.revision != params.ExpectedHostRev ||
		host.latestSnapshot != params.ExpectedSnapshotID ||
		host.verificationSnapshot != params.ExpectedSnapshotID ||
		host.verificationCaseGen != params.ExpectedCaseGeneration ||
		host.caseGen != params.ExpectedCaseGeneration ||
		host.evidenceEpoch != params.ExpectedEvidenceEpoch {
		return frozenSet, store.ErrStaleRevision
	}
	var changePhase string
	var deploymentRev, predicateVersion sql.NullInt64
	var baselineHash []byte
	var predicatesJSON sql.NullString
	err := tx.QueryRowContext(ctx,
		`SELECT phase, deployment_revision, baseline_member_hash, predicate_version, predicates_json FROM case_changes
		 WHERE workspace_id = $1 AND id = $2 AND case_id = $3`,
		params.WorkspaceID, params.ExpectedChangeID, params.CaseID).Scan(&changePhase, &deploymentRev, &baselineHash, &predicateVersion, &predicatesJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return frozenSet, store.ErrNotFound
	}
	if err != nil {
		return frozenSet, SanitizeError(err)
	}
	if changePhase != string(models.CaseChangePhaseDeployed) ||
		!deploymentRev.Valid || deploymentRev.Int64 >= params.ExpectedHostRev ||
		len(baselineHash) != 32 || !bytes.Equal(baselineHash, params.ExpectedMemberHash) {
		return frozenSet, fmt.Errorf("%w: case change is not verifiable", store.ErrInvalidTransition)
	}
	if !predicateVersion.Valid || predicateVersion.Int64 <= 0 || int(predicateVersion.Int64) != params.Proof.PredicateVersion {
		return frozenSet, fmt.Errorf("%w: case change predicate version mismatch", store.ErrInvalidTransition)
	}
	if !predicatesJSON.Valid || strings.TrimSpace(predicatesJSON.String) == "" {
		return frozenSet, fmt.Errorf("%w: case change predicates are missing", store.ErrInvalidTransition)
	}
	if err := json.Unmarshal([]byte(predicatesJSON.String), &frozenSet); err != nil {
		return frozenSet, fmt.Errorf("%w: case change predicates are invalid", store.ErrInvalidTransition)
	}
	if err := validateCommitFrozenPredicates(frozenSet, params, c, decoded); err != nil {
		return frozenSet, err
	}
	return frozenSet, nil
}

func validateCommitFrozenPredicates(frozenSet models.FrozenPredicateSet, params store.CommitCaseVerificationParams, c models.Case, decoded *proof.Payload) error {
	if frozenSet.Version != params.Proof.PredicateVersion || frozenSet.CaseKind != c.Kind || len(frozenSet.Predicates) == 0 {
		return fmt.Errorf("%w: frozen predicate set does not match case", store.ErrInvalidTransition)
	}
	if len(frozenSet.Predicates) != len(decoded.Predicates) {
		return fmt.Errorf("%w: signed predicates do not match frozen predicate set", store.ErrInvalidTransition)
	}
	deployedByID := make(map[string]models.FrozenPredicate, len(frozenSet.Predicates))
	for _, pred := range frozenSet.Predicates {
		if strings.TrimSpace(pred.ID) == "" {
			return fmt.Errorf("%w: frozen predicate id is required", store.ErrInvalidTransition)
		}
		if _, dup := deployedByID[pred.ID]; dup {
			return fmt.Errorf("%w: duplicate frozen predicate id", store.ErrInvalidTransition)
		}
		deployedByID[pred.ID] = pred
	}
	for _, got := range decoded.Predicates {
		pred, ok := deployedByID[got.ID]
		if !ok {
			return fmt.Errorf("%w: signed payload contains extraneous predicate %q", store.ErrInvalidTransition, got.ID)
		}
		if got.Family != pred.Family || got.Status != "passed" || len(got.EvidenceRefs) == 0 {
			return fmt.Errorf("%w: signed predicate %q does not match frozen predicate", store.ErrInvalidTransition, got.ID)
		}
	}
	if len(deployedByID) != len(decoded.Predicates) {
		return fmt.Errorf("%w: signed predicates do not cover frozen predicate set", store.ErrInvalidTransition)
	}
	return nil
}

type closureFindingValidationRow struct {
	cfFound      bool
	fingerprint  string
	ruleID       string
	category     models.FindingCategory
	fFound       bool
	severity     string
	title        string
	firstSeen    sql.NullTime
	cveIDsJSON   string
	evidenceJSON string
}

func loadClosureFindingValidationRowsTx(ctx context.Context, tx *sql.Tx, workspaceID, caseID string, findingIDs []string) (map[string]closureFindingValidationRow, error) {
	out := make(map[string]closureFindingValidationRow, len(findingIDs))
	for _, chunk := range sqlutil.ChunkStrings(findingIDs, caseBatchChunkSize) {
		rows, err := tx.QueryContext(ctx,
			`SELECT req.finding_id,
			        cf.finding_id, cf.fingerprint, cf.rule_id, cf.category,
			        f.id, f.severity, f.title, f.first_seen_at, f.cve_ids_json, f.evidence_json
			 FROM unnest($3::text[]) AS req(finding_id)
			 LEFT JOIN case_findings cf ON cf.workspace_id = $1 AND cf.case_id = $2 AND cf.finding_id = req.finding_id
			 LEFT JOIN findings f ON f.workspace_id = $1 AND f.id = req.finding_id`,
			workspaceID, caseID, chunk)
		if err != nil {
			return nil, SanitizeError(err)
		}
		for rows.Next() {
			var findingID string
			var cfFindingID, fingerprint, ruleID, category sql.NullString
			var findingRowID, severity, title, cveIDsJSON, evidenceJSON sql.NullString
			var firstSeen sql.NullTime
			if err := rows.Scan(&findingID, &cfFindingID, &fingerprint, &ruleID, &category,
				&findingRowID, &severity, &title, &firstSeen, &cveIDsJSON, &evidenceJSON); err != nil {
				rows.Close()
				return nil, SanitizeError(err)
			}
			out[findingID] = closureFindingValidationRow{
				cfFound:      cfFindingID.Valid,
				fingerprint:  fingerprint.String,
				ruleID:       ruleID.String,
				category:     models.FindingCategory(category.String),
				fFound:       findingRowID.Valid,
				severity:     severity.String,
				title:        title.String,
				firstSeen:    firstSeen,
				cveIDsJSON:   cveIDsJSON.String,
				evidenceJSON: evidenceJSON.String,
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, SanitizeError(err)
		}
	}
	return out, nil
}

func validateCommitClosureFindingsTx(ctx context.Context, tx *sql.Tx, params store.CommitCaseVerificationParams, c models.Case, frozenSet models.FrozenPredicateSet, closureFindings []models.CaseProofClosureFinding) error {
	if len(closureFindings) == 0 {
		return fmt.Errorf("%w: closure findings are required", store.ErrInvalidTransition)
	}
	closureByID := make(map[string]models.CaseProofClosureFinding, len(closureFindings))
	for _, cf := range closureFindings {
		if strings.TrimSpace(cf.FindingID) == "" {
			return fmt.Errorf("%w: closure finding_id is required", store.ErrInvalidTransition)
		}
		if _, dup := closureByID[cf.FindingID]; dup {
			return fmt.Errorf("%w: duplicate closure finding %q", store.ErrInvalidTransition, cf.FindingID)
		}
		if strings.TrimSpace(cf.Title) == "" || strings.TrimSpace(cf.Fingerprint) == "" || strings.TrimSpace(cf.RuleID) == "" ||
			strings.TrimSpace(string(cf.Category)) == "" || strings.TrimSpace(string(cf.Severity)) == "" {
			return fmt.Errorf("%w: closure finding %q is incomplete", store.ErrInvalidTransition, cf.FindingID)
		}
		if cf.HostID != c.HostID || cf.Hostname != c.Hostname || strings.TrimSpace(cf.Hostname) == "" || cf.FirstSeenAt.IsZero() {
			return fmt.Errorf("%w: closure finding %q host or first_seen_at mismatch", store.ErrInvalidTransition, cf.FindingID)
		}
		closureByID[cf.FindingID] = cf
	}
	frozenFindingIDs := make(map[string]struct{}, len(frozenSet.Predicates))
	for _, pred := range frozenSet.Predicates {
		if strings.TrimSpace(pred.FindingID) != "" {
			frozenFindingIDs[pred.FindingID] = struct{}{}
		}
	}
	for fid := range frozenFindingIDs {
		if _, ok := closureByID[fid]; !ok {
			return fmt.Errorf("%w: closure findings missing predicate finding %q", store.ErrInvalidTransition, fid)
		}
	}
	for fid := range closureByID {
		if _, ok := frozenFindingIDs[fid]; !ok {
			return fmt.Errorf("%w: closure finding %q does not belong to case", store.ErrInvalidTransition, fid)
		}
	}
	if len(closureByID) != len(frozenFindingIDs) {
		return fmt.Errorf("%w: closure findings do not match frozen predicate set", store.ErrInvalidTransition)
	}
	findingIDs := make([]string, 0, len(closureFindings))
	for _, cf := range closureFindings {
		findingIDs = append(findingIDs, cf.FindingID)
	}
	rowsByID, err := loadClosureFindingValidationRowsTx(ctx, tx, params.WorkspaceID, params.CaseID, findingIDs)
	if err != nil {
		return err
	}
	for _, cf := range closureFindings {
		persisted, ok := rowsByID[cf.FindingID]
		if !ok || !persisted.cfFound {
			return fmt.Errorf("%w: closure finding %q does not belong to case", store.ErrInvalidTransition, cf.FindingID)
		}
		if persisted.fingerprint != cf.Fingerprint || persisted.ruleID != cf.RuleID || persisted.category != cf.Category {
			return fmt.Errorf("%w: closure finding %q does not match case finding", store.ErrInvalidTransition, cf.FindingID)
		}
		if !persisted.fFound {
			return fmt.Errorf("%w: missing finding %q", store.ErrInvalidTransition, cf.FindingID)
		}
		var ids []string
		var evidence map[string]any
		if !persisted.firstSeen.Valid || json.Unmarshal([]byte(persisted.cveIDsJSON), &ids) != nil || json.Unmarshal([]byte(persisted.evidenceJSON), &evidence) != nil ||
			cf.Severity != models.Severity(persisted.severity) || cf.Title != persisted.title || cf.FirstSeenAt.UnixMilli() != persisted.firstSeen.Time.UTC().UnixMilli() ||
			!slices.Equal(caseClosureCVEs(cf.CVEs, nil), caseClosureCVEs(ids, evidence)) {
			return fmt.Errorf("%w: closure finding %q does not match persisted finding", store.ErrInvalidTransition, cf.FindingID)
		}
	}
	return nil
}

func persistCommitCaseVerificationTx(ctx context.Context, tx *sql.Tx, params store.CommitCaseVerificationParams, c models.Case, nowMs int64) (store.CommitCaseVerificationResult, error) {
	var result store.CommitCaseVerificationResult
	proofModel := params.Proof
	if proofModel.ID == "" {
		proofModel.ID = id.New("prf")
	}
	auditParams := params.GovernanceAudit
	if auditParams.EventTimeMs == 0 {
		auditParams.EventTimeMs = nowMs
	}
	if auditParams.PayloadHash == ([32]byte{}) && auditParams.PayloadJSON != "" {
		auditParams.PayloadHash = sha256.Sum256([]byte(auditParams.PayloadJSON))
	}
	if auditParams.PayloadJSON == "" {
		auditParams.PayloadJSON = proofModel.PayloadJSON
	}
	if auditParams.Now.IsZero() {
		auditParams.Now = time.UnixMilli(nowMs).UTC()
	}
	auditRes, err := appendGovernanceAuditTxWithMode(ctx, tx, auditParams, true)
	if err != nil {
		return result, err
	}
	entry := auditRes.Entry
	if proofModel.GovernanceEventID != entry.EventID {
		return result, store.ErrConflict
	}
	if proofModel.GovernanceSeq > 0 && proofModel.GovernanceSeq != entry.Seq {
		return result, store.ErrConflict
	}
	if len(proofModel.GovernanceEntryHash) > 0 && !bytes.Equal(proofModel.GovernanceEntryHash, entry.EntryHash) {
		return result, store.ErrConflict
	}
	proofModel.GovernanceSeq = entry.Seq
	proofModel.GovernanceEntryHash = append([]byte(nil), entry.EntryHash...)

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO case_proofs(workspace_id, id, case_id, change_id, snapshot_id, host_revision, predicate_version,
		 verifier_version, observed_ms, verified_ms, member_hash, evidence_hash, payload_json, payload_hash,
		 signature_der, signing_key_id, governance_event_id, governance_seq, governance_entry_hash, closure_findings_json)
		 VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
		proofModel.WorkspaceID, proofModel.ID, proofModel.CaseID, proofModel.ChangeID, proofModel.SnapshotID, proofModel.HostRevision, proofModel.PredicateVersion,
		proofModel.VerifierVersion, proofModel.ObservedMs, proofModel.VerifiedMs, proofModel.MemberHash, proofModel.EvidenceHash, proofModel.PayloadJSON,
		proofModel.PayloadHash, proofModel.SignatureDER, proofModel.SigningKeyID, proofModel.GovernanceEventID, proofModel.GovernanceSeq,
		proofModel.GovernanceEntryHash, proofModel.ClosureFindingsJSON); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return result, fmt.Errorf("%w: case proof already exists", store.ErrProofImmutable)
		}
		return result, mapConflict(err)
	}
	state := string(models.CaseStateVerified)
	var closedMs any
	if params.AutoClose {
		state = string(models.CaseStateClosed)
		closedMs = nowMs
	}
	deliveryJSON, channelIDs, err := caseDeliveryStateWithDesiredAction(c, "resolve", nowMs)
	if err != nil {
		return result, err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE cases SET state = $1, resolution_kind = $2, blocked_reason = NULL, closed_ms = COALESCE($3::bigint, closed_ms),
		 updated_ms = $4, delivery_state_json = $5, version = version + 1
		 WHERE workspace_id = $6 AND id = $7 AND version = $8 AND closed_ms IS NULL AND detached_ms IS NULL
		   AND state IN ('deployed', 'verification_blocked') AND active_change_id = $9`,
		state, models.CaseResolutionVerified, closedMs, nowMs, deliveryJSON, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion, params.ExpectedChangeID)
	if err != nil {
		return result, SanitizeError(err)
	}
	n, err := rowsAffected(res, nil)
	if err != nil {
		return result, err
	}
	if n != 1 {
		return result, store.ErrStaleCaseVersion
	}
	outboxItems := caseAppendChannelOutboxItems(params.OutboxItems, c, channelIDs, params.BuildChannelOutboxItem)
	for _, item := range outboxItems {
		if item.WorkspaceID != "" && item.WorkspaceID != params.WorkspaceID {
			return result, fmt.Errorf("delivery outbox item workspace %q does not match %q", item.WorkspaceID, params.WorkspaceID)
		}
	}
	if err := caseEnqueueOutboxItemsTx(ctx, tx, outboxItems, params.WorkspaceID, nowMs); err != nil {
		return result, err
	}
	loaded, err := loadCaseByIDTx(ctx, tx, params.WorkspaceID, params.CaseID)
	if err != nil {
		return result, err
	}
	result = store.CommitCaseVerificationResult{
		Case:            loaded,
		Proof:           proofModel,
		GovernanceEntry: entry,
		AuditResult:     auditRes,
	}
	return result, nil
}

func (s *PostgresStore) ListCaseProofs(ctx context.Context, workspaceID, caseID string) ([]models.CaseProof, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+caseProofColumns+` FROM case_proofs WHERE workspace_id = $1 AND case_id = $2 ORDER BY verified_ms DESC, id ASC`,
		workspaceID, caseID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.CaseProof{}
	for rows.Next() {
		p, err := scanCaseProof(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, p)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) ListWorkspaceVerifiedProofs(ctx context.Context, workspaceID string, limit int) ([]models.CaseProof, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+caseProofColumns+` FROM case_proofs WHERE workspace_id = $1 ORDER BY verified_ms DESC, id ASC LIMIT $2`,
		workspaceID, limit)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.CaseProof{}
	for rows.Next() {
		p, err := scanCaseProof(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, p)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) ListWorkspaceVerifiedProofsPage(ctx context.Context, workspaceID string, afterVerifiedMs int64, afterID string, limit int) ([]models.CaseProof, error) {
	if limit <= 0 {
		limit = 100
	}
	hasCursor := afterVerifiedMs > 0 || afterID != ""
	query := `SELECT ` + caseProofColumns + ` FROM case_proofs WHERE workspace_id = $1`
	args := []any{workspaceID}
	if hasCursor {
		query += ` AND (verified_ms, id) < ($2, $3)`
		args = append(args, afterVerifiedMs, afterID)
	}
	query += fmt.Sprintf(` ORDER BY verified_ms DESC, id DESC LIMIT $%d`, len(args)+1)
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.CaseProof{}
	for rows.Next() {
		p, err := scanCaseProof(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, p)
	}
	return out, SanitizeError(rows.Err())
}
