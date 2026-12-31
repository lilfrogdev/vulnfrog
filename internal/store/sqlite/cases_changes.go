package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

const caseChangeColumns = `cc.workspace_id, cc.id, cc.case_id, cc.idempotency_key, cc.request_hash, cc.kind, cc.repository_ref, cc.change_ref, cc.commit_digest, cc.artifact_digest, cc.phase, cc.actor_kind, cc.actor_id, cc.created_ms, cc.deployed_ms, cc.deployment_revision, cc.baseline_snapshot_id, cc.baseline_member_hash, cc.predicate_version, cc.predicates_json`

const getCaseChangesByIDsQuery = `SELECT ` + caseChangeColumns + ` FROM json_each(?) req CROSS JOIN case_changes cc ON cc.workspace_id = ? AND cc.id = req.value`

const deploymentEpochReuseQuery = `SELECT EXISTS(
		SELECT 1 FROM case_changes cc JOIN cases c ON c.workspace_id = cc.workspace_id AND c.id = cc.case_id
		WHERE cc.workspace_id = ?1 AND c.host_id = ?2 AND cc.deployment_epoch = ?3
	) OR EXISTS(SELECT 1 FROM snapshot_evidence_meta WHERE workspace_id = ?1 AND host_id = ?2 AND evidence_epoch = ?3)`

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
	ch.DeployedMs = nullInt64Ptr(deployedMs)
	ch.DeploymentRevision = nullInt64Ptr(deploymentRevision)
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

func validateDeployedCaseChangeTx(ctx context.Context, conn *sql.Conn, params store.RecordCaseChangeParams, c models.Case, ch *models.CaseChange) error {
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
	err := conn.QueryRowContext(ctx,
		`SELECT revision, latest_snapshot_id, case_generation, evidence_epoch FROM hosts WHERE workspace_id = ? AND id = ?`,
		params.WorkspaceID, c.HostID).Scan(&hostRev, &latestSnap, &caseGen, &hostEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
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
	if err := conn.QueryRowContext(ctx, deploymentEpochReuseQuery,
		params.WorkspaceID, c.HostID, params.NewEvidenceEpoch).Scan(&reused); err != nil {
		return err
	}
	if reused {
		return fmt.Errorf("%w: new_evidence_epoch reuses historical epoch", store.ErrConflict)
	}
	rows, err := conn.QueryContext(ctx,
		`SELECT finding_id FROM case_findings WHERE workspace_id = ? AND case_id = ? AND active = 1`,
		params.WorkspaceID, params.CaseID)
	if err != nil {
		return err
	}
	active := map[string]bool{}
	for rows.Next() {
		var fid string
		if err := rows.Scan(&fid); err != nil {
			rows.Close()
			return err
		}
		active[fid] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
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

func (s *SQLiteStore) RecordCaseChange(ctx context.Context, params store.RecordCaseChangeParams) (*store.RecordCaseChangeResult, error) {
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
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		c, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		existing, err := scanCaseChange(conn.QueryRowContext(ctx,
			`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = ? AND cc.case_id = ? AND cc.idempotency_key = ?`,
			params.WorkspaceID, params.CaseID, ch.IdempotencyKey))
		if err == nil {
			if !bytes.Equal(existing.RequestHash, params.Change.RequestHash) {
				return store.ErrIdempotencyConflict
			}
			epoch, err := hostEvidenceEpochTx(ctx, conn, params.WorkspaceID, c.HostID)
			if err != nil {
				return err
			}
			result = store.RecordCaseChangeResult{Case: c, Change: existing, IdempotentHit: true, EvidenceEpoch: epoch}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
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
		var deploymentEpoch string
		if ch.Phase == models.CaseChangePhaseDeployed {
			if err := validateDeployedCaseChangeTx(ctx, conn, params, c, &ch); err != nil {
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
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO case_changes(workspace_id, id, case_id, idempotency_key, request_hash, kind, repository_ref, change_ref,
			 commit_digest, artifact_digest, phase, actor_kind, actor_id, created_ms, deployed_ms, deployment_revision,
			 baseline_snapshot_id, baseline_member_hash, predicate_version, predicates_json, deployment_epoch)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			params.WorkspaceID, ch.ID, params.CaseID, ch.IdempotencyKey, ch.RequestHash, string(ch.Kind), ch.RepositoryRef,
			ch.ChangeRef, ch.CommitDigest, nullableString(ch.ArtifactDigest), string(ch.Phase), ch.ActorKind, ch.ActorID,
			ch.CreatedMs, deployedMs, deploymentRev, nullableString(ch.BaselineSnapshotID), baselineHash,
			predicateVersion, nullableString(ch.PredicatesJSON), deploymentEpoch); err != nil {
			return mapConflict(err)
		}

		epoch, err := hostEvidenceEpochTx(ctx, conn, params.WorkspaceID, c.HostID)
		if err != nil {
			return err
		}
		if ch.Phase != models.CaseChangePhaseSuperseded {
			if _, err := conn.ExecContext(ctx,
				`UPDATE case_changes SET phase = ? WHERE workspace_id = ? AND case_id = ? AND id <> ? AND phase <> ?`,
				string(models.CaseChangePhaseSuperseded), params.WorkspaceID, params.CaseID, ch.ID, string(models.CaseChangePhaseSuperseded)); err != nil {
				return err
			}
			state := string(models.CaseStateChangeProposed)
			if ch.Phase == models.CaseChangePhaseDeployed {
				state = string(models.CaseStateDeployed)
				if _, err := conn.ExecContext(ctx,
					`UPDATE hosts SET evidence_epoch = ? WHERE workspace_id = ? AND id = ?`,
					params.NewEvidenceEpoch, params.WorkspaceID, c.HostID); err != nil {
					return err
				}
				epoch = params.NewEvidenceEpoch
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = ?, active_change_id = ?, blocked_reason = NULL, updated_ms = ?, version = version + 1
				 WHERE workspace_id = ? AND id = ? AND version = ?`,
				state, ch.ID, nowMs, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
				return err
			}
		}
		loaded, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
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

func hostEvidenceEpochTx(ctx context.Context, q rowQuerier, workspaceID, hostID string) (string, error) {
	var epoch string
	err := q.QueryRowContext(ctx, `SELECT evidence_epoch FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return epoch, err
}

func (s *SQLiteStore) ListCaseChanges(ctx context.Context, workspaceID, caseID string) ([]models.CaseChange, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = ? AND cc.case_id = ? ORDER BY cc.created_ms DESC, cc.id ASC`,
		workspaceID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.CaseChange{}
	for rows.Next() {
		ch, err := scanCaseChange(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetCaseChangesByIDs(ctx context.Context, workspaceID string, changeIDs []string) (map[string]models.CaseChange, error) {
	out := map[string]models.CaseChange{}
	ids := sqlutil.NormalizeBatchIDs(changeIDs)
	if len(ids) == 0 {
		return out, nil
	}
	for _, chunk := range sqlutil.ChunkStrings(ids, batchLoadChunkSize) {
		rows, err := s.reader().QueryContext(ctx, getCaseChangesByIDsQuery, encodeJSON(chunk), workspaceID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			ch, err := scanCaseChange(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out[ch.ID] = ch
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *SQLiteStore) GetCaseChange(ctx context.Context, workspaceID, changeID string) (*models.CaseChange, error) {
	ch, err := scanCaseChange(s.reader().QueryRowContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = ? AND cc.id = ?`, workspaceID, changeID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ch, nil
}

func (s *SQLiteStore) GetCaseChangeByIdempotencyKey(ctx context.Context, workspaceID, caseID, idempotencyKey string) (*models.CaseChange, error) {
	ch, err := scanCaseChange(s.reader().QueryRowContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes cc WHERE cc.workspace_id = ? AND cc.case_id = ? AND cc.idempotency_key = ?`,
		workspaceID, caseID, idempotencyKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ch, nil
}
