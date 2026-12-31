package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/vex"
)

func (s *Server) registerRiskAcceptanceTools() {
	target := enumSchema("Acceptance target type.", "finding", "cve", "fingerprint")
	host := stringSchema("Optional host ID.")
	s.register("list_risk_acceptances", "List workspace risk acceptances with their effective expiration status.", models.PermFindingsRead, objectSchema(map[string]any{
		"status":      enumSchema("Filter by effective status.", "active", "revoked", "expired"),
		"target_type": target, "host_id": host,
	}), s.listRiskAcceptances)
	s.register("create_risk_acceptance", "Accept risk for visible matching findings under the workspace policy.", models.PermFindingsSuppress, objectSchema(map[string]any{
		"target_type": target, "target_value": stringSchema("Finding ID, CVE ID or fingerprint."), "host_id": host,
		"owner": stringSchema("Accountable owner."), "justification_code": stringSchema("VEX justification code."),
		"justification":    stringSchema("Reason for accepting risk, 8 to 2048 characters."),
		"vex_status":       enumSchema("VEX status.", "affected", "not_affected", "under_investigation"),
		"impact_statement": stringSchema("Optional impact statement."), "expires_at": stringSchema("Expiration timestamp in RFC3339."),
	}, "target_type", "target_value", "owner", "justification", "vex_status", "expires_at"), s.createRiskAcceptance)
	s.register("revoke_risk_acceptance", "Revoke a risk acceptance and record the reason.", models.PermFindingsSuppress, objectSchema(map[string]any{
		"acceptance_id": stringSchema("Risk acceptance ID."), "reason": stringSchema("Revocation reason, up to 1024 characters."),
	}, "acceptance_id", "reason"), s.revokeRiskAcceptance)
}

func (s *Server) listRiskAcceptances(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		Status     string `json:"status"`
		TargetType string `json:"target_type"`
		HostID     string `json:"host_id"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	status := models.RiskAcceptanceStatus(strings.ToLower(strings.TrimSpace(args.Status)))
	target := models.RiskAcceptanceTargetType(strings.ToLower(strings.TrimSpace(args.TargetType)))
	hostID := strings.TrimSpace(args.HostID)
	switch status {
	case "", models.RiskAcceptanceStatusActive, models.RiskAcceptanceStatusExpired, models.RiskAcceptanceStatusRevoked:
	default:
		return nil, errors.New("invalid status")
	}
	switch target {
	case "", models.RiskAcceptanceTargetCVE, models.RiskAcceptanceTargetFinding, models.RiskAcceptanceTargetFingerprint:
	default:
		return nil, errors.New("invalid target_type")
	}
	now := time.Now().UTC()
	if _, err := s.store.ExpireStaleRiskAcceptances(ctx, now); err != nil {
		return nil, err
	}
	all, err := s.store.ListRiskAcceptances(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	out := make([]models.RiskAcceptance, 0, len(all))
	for _, ra := range all {
		ra.Status = vex.EffectiveStatus(ra, now)
		if status != "" && status != ra.Status || target != "" && target != ra.TargetType || hostID != "" && hostID != ra.HostID {
			continue
		}
		out = append(out, ra)
	}
	return map[string]any{"risk_acceptances": out}, nil
}

func (s *Server) prepareToolAudit(p *auth.Principal, now time.Time, action, resource, resourceID, message string, fields map[string]string) (models.SecurityLogEvent, store.GovernanceAuditAppendParams, error) {
	fields["actor_type"] = string(p.Kind)
	fields["actor_id"] = firstNonEmpty(p.UserID, p.ID)
	fields["client_id"] = p.ClientID
	fields["transport"] = "mcp"
	fields["resource_type"] = resource
	fields["resource_id"] = resourceID
	fields["outcome"] = "success"
	event := models.SecurityLogEvent{
		WorkspaceID: p.WorkspaceID, Hostname: "server", Timestamp: now, Source: "audit", Category: action,
		Severity: models.SeverityInfo, Actor: firstNonEmpty(p.Email, p.Name, p.ClientID, p.ID, "system"), Process: "mcp",
		Message: message, Fields: fields,
	}
	var params store.GovernanceAuditAppendParams
	var err error
	if s.services != nil && s.services.Audit != nil {
		event, params, err = s.services.Audit.PrepareGovernanceAudit(event)
	} else {
		event, params, err = audit.PrepareGovernanceAuditEvent(event, now, audit.DefaultLeaseDuration)
	}
	params.Now = now
	return event, params, err
}

func (s *Server) deliverToolAudit(ctx context.Context, event models.SecurityLogEvent, result *store.GovernanceAuditAppendResult) {
	if s.services != nil && s.services.Audit != nil {
		if _, err := s.services.Audit.DeliverRecorded(ctx, event, result); err != nil {
			log.Printf("mcp: immediate delivery of audit %s failed: %s", event.ID, secret.ScrubSecrets(err.Error()))
		}
	}
}

func (s *Server) createRiskAcceptance(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		TargetType        string    `json:"target_type"`
		TargetValue       string    `json:"target_value"`
		HostID            string    `json:"host_id"`
		Owner             string    `json:"owner"`
		JustificationCode string    `json:"justification_code"`
		Justification     string    `json:"justification"`
		VEXStatus         string    `json:"vex_status"`
		ImpactStatement   string    `json:"impact_statement"`
		ExpiresAt         time.Time `json:"expires_at"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	policy, err := s.policyOrDefault(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	ra := models.RiskAcceptance{
		ID: id.New("ra"), WorkspaceID: p.WorkspaceID, TargetType: models.RiskAcceptanceTargetType(strings.ToLower(strings.TrimSpace(args.TargetType))),
		TargetValue: strings.TrimSpace(args.TargetValue), HostID: strings.TrimSpace(args.HostID), Owner: strings.TrimSpace(args.Owner),
		ApproverID: firstNonEmpty(p.UserID, p.ID), ApproverEmail: strings.TrimSpace(p.Email),
		JustificationCode: strings.TrimSpace(args.JustificationCode), Justification: strings.TrimSpace(args.Justification),
		VEXStatus: strings.ToLower(strings.TrimSpace(args.VEXStatus)), ImpactStatement: strings.TrimSpace(args.ImpactStatement),
		Status: models.RiskAcceptanceStatusActive, ExpiresAt: args.ExpiresAt.UTC(), CreatedAt: now, UpdatedAt: now,
	}
	if err := vex.ValidateRiskAcceptance(ra, policy, now); err != nil {
		return nil, err
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: ra.HostID})
	if err != nil {
		return nil, err
	}
	visible := auth.FilterFindings(findings, auth.HostDetailProjectionFor(p))
	coverages := vex.BuildCoveragesForFindings(p.WorkspaceID, ra.ID, ra, visible)
	if len(coverages) == 0 {
		return nil, errors.New("no matching findings in this workspace")
	}
	event, params, err := s.prepareToolAudit(p, now, "risk_acceptance.created", "risk_acceptance", ra.ID, "created risk acceptance", map[string]string{
		"target_type": string(ra.TargetType), "target_value": ra.TargetValue, "vex_status": ra.VEXStatus, "expires_at": ra.ExpiresAt.Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}
	res, err := s.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: ra, Coverages: coverages, Now: now, Audit: &params,
	})
	if err != nil {
		return nil, err
	}
	s.deliverToolAudit(ctx, event, res.AuditResult)
	return res.Acceptance, nil
}

func (s *Server) revokeRiskAcceptance(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		ID     string `json:"acceptance_id"`
		Reason string `json:"reason"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	args.ID = strings.TrimSpace(args.ID)
	args.Reason = strings.TrimSpace(args.Reason)
	if args.ID == "" || args.Reason == "" {
		return nil, errors.New("acceptance_id and reason are required")
	}
	now := time.Now().UTC()
	revokedBy := firstNonEmpty(p.UserID, p.ID)
	event, params, err := s.prepareToolAudit(p, now, "risk_acceptance.revoked", "risk_acceptance", args.ID, "revoked risk acceptance", map[string]string{"revoked_by": revokedBy})
	if err != nil {
		return nil, err
	}
	res, err := s.store.RevokeRiskAcceptanceAtomic(ctx, store.RiskAcceptanceRevokeParams{
		WorkspaceID: p.WorkspaceID, AcceptanceID: args.ID, RevokedBy: revokedBy, RevokeReason: args.Reason, Now: now, Audit: &params,
	})
	if err != nil {
		return nil, err
	}
	s.deliverToolAudit(ctx, event, res.AuditResult)
	return res.Acceptance, nil
}
