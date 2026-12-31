package mcp

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func validDelegatedBinding(p *auth.Principal) bool {
	b := p.Delegation
	return b != nil && b.GrantID != "" && b.GrantID == p.ID && b.WorkspaceID == p.WorkspaceID &&
		!p.AllWorkspaces && slices.Equal(p.EffectivePermissions(), b.AllowedPerms)
}

func (s *Server) allowDelegatedRequest(w http.ResponseWriter, r *http.Request, p *auth.Principal) bool {
	reason := ""
	if s.auth == nil || s.store == nil || !validDelegatedBinding(p) {
		reason = "invalid binding"
	} else if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		reason = "method not allowed"
	} else if !p.DelegatedWorkspaceAllowed(r) {
		reason = "unauthorized workspace"
	}
	if reason == "" {
		return true
	}
	s.recordDelegatedDenial(r.Context(), p, s.delegatedRequestName(r), reason)
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
	return false
}

func (s *Server) delegatedRequestName(r *http.Request) string {
	var req rpcRequest
	if r.Body == nil || json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&req) != nil {
		return ""
	}
	if req.Method == "tools/call" {
		name := requestTargetName(req.Method, req.Params)
		if _, ok := s.lookupTool(name); ok {
			return name
		}
	}
	return req.Method
}

func (s *Server) recordDelegatedGrantDeniedFromRequest(r *http.Request, denied *auth.DelegatedGrantDeniedError) {
	s.writeDelegatedDenial(r.Context(), denied.Grant, s.delegatedRequestName(r), denied.Reason)
}

func (s *Server) writeDelegatedDenial(ctx context.Context, grant models.DelegatedGrant, name, reason string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
		name = ""
	}
	if _, err := s.auth.RecordDelegationDenial(ctx, grant, name, reason); err != nil {
		log.Printf("mcp: could not record denial for grant %s", grant.ID)
	}
}

func (s *Server) recordDelegatedDenial(ctx context.Context, p *auth.Principal, name, reason string) {
	if s.auth == nil || s.store == nil || p.Delegation == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	g, err := s.store.GetDelegatedGrant(ctx, p.WorkspaceID, p.Delegation.GrantID)
	if err != nil {
		log.Printf("mcp: could not load grant for denial")
		return
	}
	s.writeDelegatedDenial(ctx, *g, name, reason)
}

func delegatedMethodAllowed(method string) bool {
	switch method {
	case "initialize", "ping", "server/discover", "tools/list", "tools/call", "resources/read":
		return true
	}
	return false
}

func (s *Server) delegatedToolAllowed(binding *models.DelegatedGrantBinding, name string) bool {
	_, builtin := s.builtinTools[name]
	return builtin && slices.Contains(binding.AllowedTools, name)
}

func (s *Server) delegatedTools(p *auth.Principal) []map[string]any {
	tools := make([]map[string]any, 0)
	if !validDelegatedBinding(p) {
		return tools
	}
	for _, descriptor := range s.toolList() {
		if name, ok := descriptor["name"].(string); ok && s.delegatedToolAllowed(p.Delegation, name) {
			tools = append(tools, descriptor)
		}
	}
	return tools
}

func delegatedError(reason string) string {
	return "forbidden: delegated grant denied (" + reason + ")"
}

func (s *Server) denyDelegatedRPC(ctx context.Context, p *auth.Principal, name, reason string) *rpcError {
	s.recordDelegatedDenial(ctx, p, name, reason)
	return &rpcError{Code: errCodeForbidden, Message: delegatedError(reason)}
}

func (s *Server) denyDelegatedTool(ctx context.Context, p *auth.Principal, name, reason string) map[string]any {
	s.recordDelegatedDenial(ctx, p, name, reason)
	return textResult(delegatedError(reason), true)
}

func (s *Server) missingToolPermission(ctx context.Context, p *auth.Principal, t *tool, perm string) map[string]any {
	if p.IsDelegatedGrant() {
		return s.denyDelegatedTool(ctx, p, t.name, "missing permission "+perm)
	}
	message := "forbidden: missing permission " + perm
	if t.pluginName != "" {
		s.recordPluginToolFailure(ctx, t.pluginName, t.name, p, message)
	}
	return textResult(message, true)
}

func (s *Server) delegatedCaseAllowed(ctx context.Context, p *auth.Principal, caseID string) bool {
	scope := p.Delegation.ResourceScope
	if caseID == "" || (len(scope.CaseIDs) > 0 && !scope.AllowsCase(caseID)) {
		return false
	}
	if len(scope.HostIDs) == 0 {
		return true
	}
	c, err := s.store.GetCase(ctx, p.WorkspaceID, caseID)
	return err == nil && c != nil && scope.AllowsHost(c.HostID)
}

func (s *Server) delegatedToolScopeAllowed(ctx context.Context, p *auth.Principal, t *tool, raw json.RawMessage) bool {
	var args struct {
		Workspace string `json:"workspace"`
		HostID    string `json:"host_id"`
		CaseID    string `json:"case_id"`
	}
	if decodeArgs(raw, &args) != nil || (args.Workspace != "" && args.Workspace != p.WorkspaceID) {
		return false
	}
	scope := p.Delegation.ResourceScope
	if scope.IsEmpty() {
		return true
	}
	if t.name == "suppress_finding" {
		return false
	}
	// A fleet tool may ignore unknown arguments, so require a supported filter.
	props, _ := t.inputSchema["properties"].(map[string]any)
	if _, caseTool := props["case_id"]; caseTool {
		return args.HostID == "" && s.delegatedCaseAllowed(ctx, p, args.CaseID)
	}
	if len(scope.CaseIDs) != 0 || props["host_id"] == nil || !scope.AllowsHost(args.HostID) {
		return false
	}
	if t.name == "get_attack_paths" || t.name == "explain_host_risk" {
		// These tools also accept hostnames when an exact ID is absent.
		host, err := s.store.GetHost(ctx, p.WorkspaceID, args.HostID)
		return err == nil && host != nil && host.ID == args.HostID
	}
	return true
}

func (s *Server) consumeDelegatedAction(ctx context.Context, p *auth.Principal, name string) string {
	result, err := s.auth.ConsumeDelegatedGrant(ctx, p.Delegation, name)
	if err != nil || result == nil {
		s.recordDelegatedDenial(ctx, p, name, "consumption failed")
		return "consumption failed"
	}
	if !result.Consumed {
		if result.DenyReason == "" {
			return "inactive grant"
		}
		return result.DenyReason
	}
	return ""
}

func (s *Server) authorizeAndConsumeDelegatedTool(ctx context.Context, p *auth.Principal, t *tool, raw json.RawMessage) map[string]any {
	if !s.delegatedToolScopeAllowed(ctx, p, t, raw) {
		return s.denyDelegatedTool(ctx, p, t.name, "resource outside scope")
	}
	if reason := s.consumeDelegatedAction(ctx, p, t.name); reason != "" {
		return textResult(delegatedError(reason), true)
	}
	return nil
}

func (s *Server) authorizeAndConsumeDelegatedResourceRead(ctx context.Context, p *auth.Principal, raw json.RawMessage) *rpcError {
	const action = "resources/read"
	var params struct {
		Meta    json.RawMessage `json:"_meta"`
		URI     string          `json:"uri"`
		Detail  string          `json:"detail"`
		Compact *bool           `json:"compact"`
	}
	if !validDelegatedBinding(p) || decodeStrict(raw, &params) != nil {
		return s.denyDelegatedRPC(ctx, p, action, "invalid resource request")
	}
	ref, rpcErr := parseResourceURI(params.URI)
	if _, err := resolveDetailMode(params.Detail, params.Compact, true); rpcErr != nil || err != nil {
		return s.denyDelegatedRPC(ctx, p, action, "invalid resource request")
	}
	scope := p.Delegation.ResourceScope
	allowed := false
	switch ref.kind {
	case resourceKindCaseSummary, resourceKindCaseEvidence, resourceKindCaseProofs:
		allowed = scope.AllowsCase(ref.caseID) && canReadCaseResources(p) &&
			(ref.kind != resourceKindCaseProofs || canReadCaseProofs(p)) && s.delegatedCaseAllowed(ctx, p, ref.caseID)
	case resourceKindHostRisk:
		allowed = scope.AllowsHost(ref.hostID) && canReadHostRiskResource(p)
	}
	if allowed && p.Delegation.Depth > 1 {
		// A narrower tool filter cannot introduce a new resource read absent from the root.
		root, err := s.store.GetDelegatedGrant(ctx, p.WorkspaceID, p.Delegation.RootGrantID)
		allowed = err == nil && (root.ResourceScope.AllowsCase(ref.caseID) || root.ResourceScope.AllowsHost(ref.hostID))
	}
	if !allowed {
		return s.denyDelegatedRPC(ctx, p, action, "resource outside scope or missing permission")
	}
	if reason := s.consumeDelegatedAction(ctx, p, action); reason != "" {
		return &rpcError{Code: errCodeForbidden, Message: delegatedError(reason)}
	}
	return nil
}
