package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	caseTokenForbiddenMessage = "forbidden: case-scoped token is restricted to assigned case resources"
	maxResourceResponseBytes  = 512 << 10
	defaultResourcePageSize   = 50
	maxResourcePageSize       = 100
	resourceURIPrefix         = "vulnfrog://"
	maxResourceIDLength       = 128

	resourceSectionCaseToken = "case_token"
	resourceSectionCases     = "cases"
	resourceSectionHosts     = "hosts"
	resourceSectionCBOM      = "cbom"
	resourceSectionDone      = "done"
)

type resourceKind int

const (
	resourceKindCaseSummary resourceKind = iota + 1
	resourceKindCaseEvidence
	resourceKindCaseProofs
	resourceKindHostRisk
	resourceKindCryptoCBOM
)

type resourceRef struct {
	kind      resourceKind
	canonical string
	caseID    string
	hostID    string
}

type resourceDescriptor struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

type resourceTemplateDescriptor struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

type hostRiskResource struct {
	ResourceURI string `json:"resource_uri"`
	Compact     bool   `json:"compact,omitempty"`
	Detail      string `json:"detail,omitempty"`
	models.HostRiskExplanation
}

func (s *Server) caseTokenBindingValid(p *auth.Principal) bool {
	if p == nil || !p.IsCaseToken() {
		return false
	}
	binding := p.CaseBinding
	if binding == nil || !validResourceID(binding.CaseID) {
		return false
	}
	if binding.WorkspaceID != "" && binding.WorkspaceID != p.WorkspaceID {
		return false
	}
	resource := strings.TrimSpace(binding.Resource)
	if auth.ValidateCaseTokenResource(resource) != nil {
		return false
	}
	canonicalEndpoint, err := auth.CanonicalMCPEndpoint(s.baseURL)
	if err != nil {
		return false
	}
	return resource == canonicalEndpoint
}

func (s *Server) caseTokenAllowedMethod(method, protocolVer string) bool {
	switch method {
	case "resources/list", "resources/templates/list", "resources/read":
		return true
	case "initialize", "ping":
		return protocolVer != modernProtocolVersion
	case "server/discover":
		return protocolVer == modernProtocolVersion
	}
	return false
}

func validResourceID(id string) bool {
	if id == "" || len(id) > maxResourceIDLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func invalidResourceURIError() *rpcError {
	return &rpcError{Code: -32602, Message: "Invalid params: invalid resource URI"}
}

func parseResourceURI(raw string) (resourceRef, *rpcError) {
	if raw == "" || len(raw) > 256 || strings.TrimSpace(raw) != raw || !strings.HasPrefix(raw, resourceURIPrefix) {
		return resourceRef{}, invalidResourceURIError()
	}
	rest := raw[len(resourceURIPrefix):]
	if rest == "" || strings.ContainsAny(rest, "?#%\\@ \t\r\n") {
		return resourceRef{}, invalidResourceURIError()
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] <= 0x20 || rest[i] >= 0x7f {
			return resourceRef{}, invalidResourceURIError()
		}
	}
	segments := strings.Split(rest, "/")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return resourceRef{}, invalidResourceURIError()
		}
	}
	canonical := resourceURIPrefix + strings.Join(segments, "/")
	switch {
	case len(segments) == 2 && segments[0] == "cases":
		if !validResourceID(segments[1]) {
			return resourceRef{}, invalidResourceURIError()
		}
		return resourceRef{kind: resourceKindCaseSummary, canonical: canonical, caseID: segments[1]}, nil
	case len(segments) == 3 && segments[0] == "cases" && segments[2] == "evidence":
		if !validResourceID(segments[1]) {
			return resourceRef{}, invalidResourceURIError()
		}
		return resourceRef{kind: resourceKindCaseEvidence, canonical: canonical, caseID: segments[1]}, nil
	case len(segments) == 3 && segments[0] == "cases" && segments[2] == "proofs":
		if !validResourceID(segments[1]) {
			return resourceRef{}, invalidResourceURIError()
		}
		return resourceRef{kind: resourceKindCaseProofs, canonical: canonical, caseID: segments[1]}, nil
	case len(segments) == 3 && segments[0] == "hosts" && segments[2] == "risk":
		if !validResourceID(segments[1]) {
			return resourceRef{}, invalidResourceURIError()
		}
		return resourceRef{kind: resourceKindHostRisk, canonical: canonical, hostID: segments[1]}, nil
	case len(segments) == 2 && segments[0] == "crypto" && segments[1] == "cbom":
		return resourceRef{kind: resourceKindCryptoCBOM, canonical: canonical}, nil
	default:
		return resourceRef{}, invalidResourceURIError()
	}
}

func canReadCaseResources(p *auth.Principal) bool {
	return p != nil && p.HasPermission(models.PermFindingsRead)
}

func canReadCaseProofs(p *auth.Principal) bool {
	return p != nil && p.HasPermission(models.PermComplianceExport) && p.HasPermission(models.PermFindingsRead)
}

func canReadHostRiskResource(p *auth.Principal) bool {
	return p != nil && p.HasPermission(models.PermHostsRead) && p.HasPermission(models.PermFindingsRead)
}

func canReadCryptoCBOMResource(p *auth.Principal) bool {
	return p != nil && p.HasPermission(models.PermComplianceExport) && p.HasPermission(models.PermHostsRead)
}

func caseSummaryResourceDescriptor(caseID string) resourceDescriptor {
	return resourceDescriptor{
		URI:         resourceURIPrefix + "cases/" + caseID,
		Name:        "case:" + caseID,
		Description: "Summary projection of security case " + caseID + ".",
		MimeType:    "application/json",
	}
}

func caseEvidenceResourceDescriptor(caseID string) resourceDescriptor {
	return resourceDescriptor{
		URI:         resourceURIPrefix + "cases/" + caseID + "/evidence",
		Name:        "case-evidence:" + caseID,
		Description: "Untrusted evidence projection for security case " + caseID + ".",
		MimeType:    "application/json",
	}
}

func caseProofsResourceDescriptor(caseID string) resourceDescriptor {
	return resourceDescriptor{
		URI:         resourceURIPrefix + "cases/" + caseID + "/proofs",
		Name:        "case-proofs:" + caseID,
		Description: "Signed verification proofs and offline envelopes for security case " + caseID + ".",
		MimeType:    "application/json",
	}
}

func hostRiskResourceDescriptor(hostID string) resourceDescriptor {
	return resourceDescriptor{
		URI:         resourceURIPrefix + "hosts/" + hostID + "/risk",
		Name:        "host-risk:" + hostID,
		Description: "Category-projected host risk explanation graph for host " + hostID + ".",
		MimeType:    "application/json",
	}
}

func cryptoCBOMResourceDescriptor() resourceDescriptor {
	return resourceDescriptor{
		URI:         resourceURIPrefix + "crypto/cbom",
		Name:        "crypto-cbom",
		Description: "CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for authorized fleet evidence.",
		MimeType:    compliance.CBOMMediaType,
	}
}

func (s *Server) listResources(ctx context.Context, p *auth.Principal, raw json.RawMessage, protocolVer string) (any, *rpcError) {
	var params struct {
		Meta   json.RawMessage `json:"_meta"`
		Cursor *string         `json:"cursor"`
		Limit  *int            `json:"limit"`
	}
	if err := decodeStrict(raw, &params); err != nil {
		return nil, invalidParamsError()
	}
	limit := defaultResourcePageSize
	if params.Limit != nil {
		if *params.Limit <= 0 {
			return nil, invalidParamsError()
		}
		limit = *params.Limit
		if limit > maxResourcePageSize {
			limit = maxResourcePageSize
		}
	}
	if s.store == nil {
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}
	if p == nil {
		return nil, &rpcError{Code: errCodeForbidden, Message: "Forbidden"}
	}
	subject := canonicalCursorSubject(p)

	if p.IsCaseToken() {
		if !s.caseTokenBindingValid(p) {
			return nil, &rpcError{Code: errCodeForbidden, Message: caseTokenForbiddenMessage}
		}
		caseID := p.CaseBinding.CaseID
		descriptors := []resourceDescriptor{
			caseSummaryResourceDescriptor(caseID),
			caseEvidenceResourceDescriptor(caseID),
		}
		start := 0
		if params.Cursor != nil && strings.TrimSpace(*params.Cursor) != "" {
			state, err := s.openResourceCursor(*params.Cursor, p.WorkspaceID, subject, sha256Hex("case|"+caseID))
			if err != nil || state.Section != resourceSectionCaseToken || state.AfterID != "" || state.SubOffset >= len(descriptors) {
				return nil, &rpcError{Code: -32602, Message: "Invalid params: invalid cursor"}
			}
			start = state.SubOffset
		}
		end := start + limit
		if end > len(descriptors) {
			end = len(descriptors)
		}
		page := append([]resourceDescriptor(nil), descriptors[start:end]...)
		result := map[string]any{"resources": page}
		if end < len(descriptors) {
			nextCursor, err := s.sealResourceCursor(p.WorkspaceID, subject, sha256Hex("case|"+caseID), resourceCursorState{Section: resourceSectionCaseToken, SubOffset: end})
			if err != nil {
				return nil, &rpcError{Code: -32603, Message: "Internal error"}
			}
			result["nextCursor"] = nextCursor
		}
		if protocolVer == modernProtocolVersion {
			result["resultType"] = "complete"
			result["ttlMs"] = 0
			result["cacheScope"] = "private"
		}
		return result, nil
	}

	canSummary := canReadCaseResources(p)
	canProofs := canReadCaseProofs(p)
	canHost := canReadHostRiskResource(p)
	canCrypto := canReadCryptoCBOMResource(p)
	filterParts := []string{
		fmt.Sprintf("summary=%t", canSummary),
		fmt.Sprintf("proofs=%t", canProofs),
		fmt.Sprintf("host_risk=%t", canHost),
		fmt.Sprintf("crypto=%t", canCrypto),
	}
	filterHash := sha256Hex(strings.Join(filterParts, "|"))

	section := resourceSectionDone
	switch {
	case canSummary || canProofs:
		section = resourceSectionCases
	case canHost:
		section = resourceSectionHosts
	case canCrypto:
		section = resourceSectionCBOM
	}
	state := resourceCursorState{Section: section}
	if params.Cursor != nil && strings.TrimSpace(*params.Cursor) != "" {
		parsed, err := s.openResourceCursor(*params.Cursor, p.WorkspaceID, subject, filterHash)
		if err != nil {
			return nil, &rpcError{Code: -32602, Message: "Invalid params: invalid cursor"}
		}
		state = parsed
	}
	if !validateResourceCursorState(state, canSummary, canProofs, canHost, canCrypto) {
		return nil, &rpcError{Code: -32602, Message: "Invalid params: invalid cursor"}
	}

	batchSize := limit + 1
	if batchSize > maxResourcePageSize+1 {
		batchSize = maxResourcePageSize + 1
	}
	iter := &resourceListIterator{
		s:          s,
		ctx:        ctx,
		p:          p,
		canSummary: canSummary,
		canProofs:  canProofs,
		canHost:    canHost,
		canCrypto:  canCrypto,
		batchSize:  batchSize,
		section:    state.Section,
		afterID:    state.AfterID,
		subOffset:  state.SubOffset,
	}
	page := make([]resourceDescriptor, 0, limit)
	for len(page) < limit {
		desc, ok, err := iter.next()
		if err != nil {
			return nil, &rpcError{Code: -32603, Message: "Internal error"}
		}
		if !ok {
			break
		}
		page = append(page, desc)
	}
	result := map[string]any{"resources": page}
	if len(page) == limit {
		nextState := iter.state()
		_, hasMore, err := iter.next()
		if err != nil {
			return nil, &rpcError{Code: -32603, Message: "Internal error"}
		}
		if hasMore {
			nextCursor, err := s.sealResourceCursor(p.WorkspaceID, subject, filterHash, nextState)
			if err != nil {
				return nil, &rpcError{Code: -32603, Message: "Internal error"}
			}
			result["nextCursor"] = nextCursor
		}
	}
	if protocolVer == modernProtocolVersion {
		result["resultType"] = "complete"
		result["ttlMs"] = 0
		result["cacheScope"] = "private"
	}
	return result, nil
}

func validateResourceCursorState(state resourceCursorState, canSummary, canProofs, canHost, canCrypto bool) bool {
	switch state.Section {
	case resourceSectionCases:
		slots := 0
		if canSummary {
			slots += 2
		}
		if canProofs {
			slots++
		}
		return slots > 0 && state.SubOffset >= 0 && state.SubOffset < slots
	case resourceSectionHosts:
		return canHost && state.SubOffset == 0
	case resourceSectionCBOM:
		return canCrypto && state.SubOffset == 0 && state.AfterID == ""
	case resourceSectionDone:
		return state.SubOffset == 0 && state.AfterID == ""
	default:
		return false
	}
}

func caseResourceDescriptors(caseID string, canSummary, canProofs bool) []resourceDescriptor {
	out := make([]resourceDescriptor, 0, 3)
	if canSummary {
		out = append(out, caseSummaryResourceDescriptor(caseID), caseEvidenceResourceDescriptor(caseID))
	}
	if canProofs {
		out = append(out, caseProofsResourceDescriptor(caseID))
	}
	return out
}

type resourceListIterator struct {
	s          *Server
	ctx        context.Context
	p          *auth.Principal
	canSummary bool
	canProofs  bool
	canHost    bool
	canCrypto  bool
	batchSize  int

	section   string
	afterID   string
	subOffset int

	caseBatch      []models.Case
	caseIndex      int
	currentCase    *models.Case
	currentSlots   []resourceDescriptor
	currentVisible bool

	hostBatch []models.Host
	hostIndex int
}

func (it *resourceListIterator) state() resourceCursorState {
	return resourceCursorState{Section: it.section, AfterID: it.afterID, SubOffset: it.subOffset}
}

func (it *resourceListIterator) next() (resourceDescriptor, bool, error) {
	for {
		switch it.section {
		case resourceSectionCases:
			if it.currentCase == nil {
				if err := it.loadNextCase(); err != nil {
					return resourceDescriptor{}, false, err
				}
				if it.section != resourceSectionCases {
					continue
				}
			}
			if !it.currentVisible || it.subOffset >= len(it.currentSlots) {
				it.completeCurrentCase()
				continue
			}
			desc := it.currentSlots[it.subOffset]
			it.subOffset++
			if it.subOffset >= len(it.currentSlots) {
				it.completeCurrentCase()
			}
			return desc, true, nil
		case resourceSectionHosts:
			if it.hostIndex >= len(it.hostBatch) {
				batch, err := it.s.store.ListHostsPage(it.ctx, it.p.WorkspaceID, it.afterID, it.batchSize)
				if err != nil {
					return resourceDescriptor{}, false, err
				}
				if len(batch) == 0 {
					it.transitionFromHosts()
					continue
				}
				it.hostBatch = batch
				it.hostIndex = 0
			}
			host := it.hostBatch[it.hostIndex]
			it.hostIndex++
			it.afterID = host.ID
			return hostRiskResourceDescriptor(host.ID), true, nil
		case resourceSectionCBOM:
			if !it.canCrypto {
				it.section = resourceSectionDone
				continue
			}
			it.section = resourceSectionDone
			it.afterID = ""
			it.subOffset = 0
			return cryptoCBOMResourceDescriptor(), true, nil
		default:
			return resourceDescriptor{}, false, nil
		}
	}
}

func (it *resourceListIterator) loadNextCase() error {
	if it.caseIndex >= len(it.caseBatch) {
		batch, err := it.s.store.ListCases(it.ctx, it.p.WorkspaceID, store.CaseFilter{Cursor: it.afterID, Limit: it.batchSize})
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			it.transitionFromCases()
			return nil
		}
		it.caseBatch = batch
		it.caseIndex = 0
	}
	c := it.caseBatch[it.caseIndex]
	it.caseIndex++
	proj, err := cases.ProjectCaseForPrincipal(it.ctx, it.s.store, it.p, c)
	if err != nil {
		return err
	}
	slots := caseResourceDescriptors(c.ID, it.canSummary, it.canProofs)
	it.currentCase = &c
	it.currentSlots = slots
	it.currentVisible = proj.Visible && len(slots) > 0
	return nil
}

func (it *resourceListIterator) completeCurrentCase() {
	if it.currentCase != nil {
		it.afterID = it.currentCase.ID
	}
	it.currentCase = nil
	it.currentSlots = nil
	it.currentVisible = false
	it.subOffset = 0
}

func (it *resourceListIterator) transitionFromCases() {
	it.caseBatch = nil
	it.caseIndex = 0
	it.currentCase = nil
	it.currentSlots = nil
	it.currentVisible = false
	it.afterID = ""
	it.subOffset = 0
	switch {
	case it.canHost:
		it.section = resourceSectionHosts
	case it.canCrypto:
		it.section = resourceSectionCBOM
	default:
		it.section = resourceSectionDone
	}
}

func (it *resourceListIterator) transitionFromHosts() {
	it.hostBatch = nil
	it.hostIndex = 0
	it.afterID = ""
	it.subOffset = 0
	if it.canCrypto {
		it.section = resourceSectionCBOM
	} else {
		it.section = resourceSectionDone
	}
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func (s *Server) listResourceTemplates(p *auth.Principal, protocolVer string) (any, *rpcError) {
	templates := make([]resourceTemplateDescriptor, 0)
	caseTemplates := []resourceTemplateDescriptor{
		{
			URITemplate: resourceURIPrefix + "cases/{case_id}",
			Name:        "case-summary",
			Description: "Summary projection of a security case.",
			MimeType:    "application/json",
		},
		{
			URITemplate: resourceURIPrefix + "cases/{case_id}/evidence",
			Name:        "case-evidence",
			Description: "Structured untrusted evidence projection for a security case.",
			MimeType:    "application/json",
		},
	}
	if p == nil {
		return map[string]any{"resourceTemplates": templates}, nil
	}
	if p.IsCaseToken() {
		templates = append(templates, caseTemplates...)
	} else {
		if canReadCaseResources(p) {
			templates = append(templates, caseTemplates...)
		}
		if canReadCaseProofs(p) {
			templates = append(templates, resourceTemplateDescriptor{
				URITemplate: resourceURIPrefix + "cases/{case_id}/proofs",
				Name:        "case-proofs",
				Description: "Signed verification proofs and offline envelopes for a security case.",
				MimeType:    "application/json",
			})
		}
		if canReadHostRiskResource(p) {
			templates = append(templates, resourceTemplateDescriptor{
				URITemplate: resourceURIPrefix + "hosts/{host_id}/risk",
				Name:        "host-risk",
				Description: "Category-projected host risk explanation graph.",
				MimeType:    "application/json",
			})
		}
		if canReadCryptoCBOMResource(p) {
			templates = append(templates, resourceTemplateDescriptor{
				URITemplate: resourceURIPrefix + "crypto/cbom",
				Name:        "crypto-cbom",
				Description: "CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for authorized fleet evidence.",
				MimeType:    compliance.CBOMMediaType,
			})
		}
	}
	result := map[string]any{"resourceTemplates": templates}
	if protocolVer == modernProtocolVersion {
		result["resultType"] = "complete"
		result["ttlMs"] = 0
		result["cacheScope"] = "private"
	}
	return result, nil
}

func (s *Server) readResource(ctx context.Context, p *auth.Principal, raw json.RawMessage, protocolVer string, reqID json.RawMessage) (any, *rpcError) {
	var params struct {
		Meta    json.RawMessage `json:"_meta"`
		URI     string          `json:"uri"`
		Detail  string          `json:"detail"`
		Compact *bool           `json:"compact"`
	}
	if err := decodeStrict(raw, &params); err != nil {
		return nil, invalidParamsError()
	}
	ref, rpcErr := parseResourceURI(params.URI)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if s.store == nil || p == nil {
		return nil, &rpcError{Code: errCodeForbidden, Message: "Forbidden"}
	}
	if p.IsCaseToken() {
		if !s.caseTokenBindingValid(p) {
			return nil, &rpcError{Code: errCodeForbidden, Message: caseTokenForbiddenMessage}
		}
		if (ref.kind != resourceKindCaseSummary && ref.kind != resourceKindCaseEvidence) || ref.caseID != p.CaseBinding.CaseID {
			return nil, &rpcError{Code: errCodeForbidden, Message: caseTokenForbiddenMessage}
		}
	} else {
		switch ref.kind {
		case resourceKindCaseSummary, resourceKindCaseEvidence:
			if !canReadCaseResources(p) {
				return nil, forbiddenPermissionError(models.PermFindingsRead)
			}
		case resourceKindCaseProofs:
			if !p.HasPermission(models.PermComplianceExport) {
				return nil, forbiddenPermissionError(models.PermComplianceExport)
			}
			if !p.HasPermission(models.PermFindingsRead) {
				return nil, forbiddenPermissionError(models.PermFindingsRead)
			}
		case resourceKindHostRisk:
			if !p.HasPermission(models.PermHostsRead) {
				return nil, forbiddenPermissionError(models.PermHostsRead)
			}
			if !p.HasPermission(models.PermFindingsRead) {
				return nil, forbiddenPermissionError(models.PermFindingsRead)
			}
		case resourceKindCryptoCBOM:
			if !p.HasPermission(models.PermComplianceExport) {
				return nil, forbiddenPermissionError(models.PermComplianceExport)
			}
			if !p.HasPermission(models.PermHostsRead) {
				return nil, forbiddenPermissionError(models.PermHostsRead)
			}
		default:
			return nil, invalidResourceURIError()
		}
	}

	useSummary := true
	switch ref.kind {
	case resourceKindCaseSummary, resourceKindCaseEvidence, resourceKindCaseProofs, resourceKindHostRisk:
		var detailErr error
		useSummary, detailErr = resolveDetailMode(params.Detail, params.Compact, true)
		if detailErr != nil {
			return nil, &rpcError{Code: -32602, Message: "Invalid params: " + detailErr.Error()}
		}
	default:
		if strings.TrimSpace(params.Detail) != "" || params.Compact != nil {
			return nil, invalidParamsError()
		}
	}

	var (
		payload any
		err     error
	)
	switch ref.kind {
	case resourceKindCaseSummary:
		payload, err = s.buildCaseSummaryResource(ctx, p, ref, useSummary)
	case resourceKindCaseEvidence:
		payload, err = s.buildCaseEvidenceResource(ctx, p, ref, useSummary)
	case resourceKindCaseProofs:
		payload, err = s.buildCaseProofsResource(ctx, p, ref, useSummary)
	case resourceKindHostRisk:
		payload, err = s.buildHostRiskResource(ctx, p, ref, useSummary)
	case resourceKindCryptoCBOM:
		payload, err = s.buildCryptoCBOMResource(ctx, p, ref)
	default:
		return nil, invalidResourceURIError()
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, &rpcError{Code: -32602, Message: "Resource not found"}
		}
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}
	if len(data) > maxResourceResponseBytes {
		return nil, &rpcError{Code: errCodeLimitExceeded, Message: "resource response exceeds 512 KiB limit; narrow scope or use REST export"}
	}
	mimeType := "application/json"
	if ref.kind == resourceKindCryptoCBOM {
		mimeType = compliance.CBOMMediaType
	}
	result := map[string]any{
		"contents": []map[string]any{{
			"uri":      ref.canonical,
			"mimeType": mimeType,
			"text":     string(data),
		}},
	}
	if protocolVer == modernProtocolVersion {
		result["resultType"] = "complete"
	}
	var id any = nil
	if reqID != nil {
		id = reqID
	}
	response := map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
	serialized, err := json.Marshal(response)
	if err != nil {
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}
	if len(serialized)+1 > maxResourceResponseBytes {
		return nil, &rpcError{Code: errCodeLimitExceeded, Message: "resource response exceeds 512 KiB limit; narrow scope or use REST export"}
	}
	return result, nil
}

func caseResourceProjection(p *auth.Principal) auth.HostDetailProjection {
	if p != nil && p.IsCaseToken() {
		return auth.HostDetailProjection{}
	}
	return auth.HostDetailProjectionFor(p)
}

func hostResourceMetadata(host *models.Host, caseHostID, caseHostname string, proj auth.HostDetailProjection, caseToken bool) map[string]any {
	out := map[string]any{
		"id":       caseHostID,
		"hostname": caseHostname,
	}
	if host == nil {
		return out
	}
	if out["hostname"] == "" {
		out["hostname"] = host.Hostname
	}
	if caseToken {
		out["os"] = host.OS
		out["distro"] = host.Distro
		out["distro_version"] = host.DistroVersion
		out["arch"] = host.Arch
		return out
	}
	if !proj.CanReadHost {
		return out
	}
	return map[string]any{
		"id":                host.ID,
		"workspace_id":      host.WorkspaceID,
		"hostname":          host.Hostname,
		"os":                host.OS,
		"distro":            host.Distro,
		"distro_version":    host.DistroVersion,
		"kernel":            host.Kernel,
		"arch":              host.Arch,
		"tags":              host.Tags,
		"status":            host.Status,
		"posture_score":     host.PostureScore,
		"finding_counts":    host.FindingCounts,
		"last_heartbeat_at": host.LastHeartbeatAt,
		"last_snapshot_at":  host.LastSnapshotAt,
	}
}

func compactCaseFinding(f models.Finding) map[string]any {
	cves := f.CVEIDs
	if cves == nil {
		cves = []string{}
	}
	return map[string]any{
		"id":       f.ID,
		"rule_id":  f.RuleID,
		"category": f.Category,
		"severity": f.Severity,
		"status":   f.Status,
		"title":    f.Title,
		"cve_ids":  cves,
	}
}

func compactCaseChange(change models.CaseChange, predicateCount int) map[string]any {
	return map[string]any{
		"id":              change.ID,
		"kind":            change.Kind,
		"phase":           change.Phase,
		"repository_ref":  change.RepositoryRef,
		"change_ref":      change.ChangeRef,
		"commit_digest":   change.CommitDigest,
		"predicate_count": predicateCount,
	}
}

func compactCaseProof(prf models.CaseProof) map[string]any {
	return map[string]any{
		"id":                    prf.ID,
		"case_id":               prf.CaseID,
		"change_id":             prf.ChangeID,
		"snapshot_id":           prf.SnapshotID,
		"verified_ms":           prf.VerifiedMs,
		"observed_ms":           prf.ObservedMs,
		"payload_hash":          prf.PayloadHashHex,
		"signing_key_id":        prf.SigningKeyID,
		"governance_seq":        prf.GovernanceSeq,
		"governance_entry_hash": prf.GovernanceEntryHex,
	}
}

func (s *Server) buildCaseSummaryResource(ctx context.Context, p *auth.Principal, ref resourceRef, useSummary bool) (any, error) {
	c, err := s.store.GetCase(ctx, p.WorkspaceID, ref.caseID)
	if err != nil {
		return nil, err
	}
	projected, err := cases.ProjectCaseForPrincipal(ctx, s.store, p, *c)
	if err != nil {
		return nil, err
	}
	if !projected.Visible {
		return nil, store.ErrNotFound
	}
	c = &projected.Case
	host, err := s.store.GetHost(ctx, p.WorkspaceID, c.HostID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if errors.Is(err, store.ErrNotFound) {
		host = nil
	}
	proj := caseResourceProjection(p)
	hostname := c.Hostname
	if hostname == "" && host != nil {
		hostname = host.Hostname
	}
	hostMeta := hostResourceMetadata(host, c.HostID, hostname, proj, p.IsCaseToken())
	if useSummary {
		return map[string]any{
			"resource_uri":         ref.canonical,
			"id":                   c.ID,
			"case_id":              c.ID,
			"workspace_id":         c.WorkspaceID,
			"host_id":              c.HostID,
			"hostname":             hostname,
			"state":                c.State,
			"severity":             c.Severity,
			"version":              c.Version,
			"active_finding_count": c.ActiveFindingCount,
			"host":                 hostMeta,
			"evidence_uri":         resourceURIPrefix + "cases/" + c.ID + "/evidence",
			"detail":               "summary",
			"compact":              true,
		}, nil
	}
	return map[string]any{
		"resource_uri":         ref.canonical,
		"id":                   c.ID,
		"case_id":              c.ID,
		"workspace_id":         c.WorkspaceID,
		"host_id":              c.HostID,
		"hostname":             hostname,
		"episode":              c.Episode,
		"kind":                 c.Kind,
		"target":               c.Target,
		"state":                c.State,
		"severity":             c.Severity,
		"version":              c.Version,
		"created_ms":           c.CreatedMs,
		"updated_ms":           c.UpdatedMs,
		"last_seen_ms":         c.LastSeenMs,
		"active_finding_count": c.ActiveFindingCount,
		"active_change_id":     c.ActiveChangeID,
		"blocked_reason":       c.BlockedReason,
		"resolution_kind":      c.ResolutionKind,
		"resolution_reason":    c.ResolutionReason,
		"closed_ms":            c.ClosedMs,
		"detached_ms":          c.DetachedMs,
		"acknowledged_by":      c.AcknowledgedBy,
		"acknowledged_ms":      c.AcknowledgedMs,
		"host":                 hostMeta,
		"evidence_uri":         resourceURIPrefix + "cases/" + c.ID + "/evidence",
		"detail":               "full",
		"compact":              false,
	}, nil
}

func (s *Server) buildCaseEvidenceResource(ctx context.Context, p *auth.Principal, ref resourceRef, useSummary bool) (any, error) {
	c, err := s.store.GetCase(ctx, p.WorkspaceID, ref.caseID)
	if err != nil {
		return nil, err
	}
	projected, err := cases.ProjectCaseForPrincipal(ctx, s.store, p, *c)
	if err != nil {
		return nil, err
	}
	if !projected.Visible {
		return nil, store.ErrNotFound
	}
	c = &projected.Case
	host, err := s.store.GetHost(ctx, p.WorkspaceID, c.HostID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if errors.Is(err, store.ErrNotFound) {
		host = nil
	}
	proj := caseResourceProjection(p)
	activeFindings := projected.VisibleActive
	if activeFindings == nil {
		activeFindings = []models.Finding{}
	}

	changes, err := s.store.ListCaseChanges(ctx, p.WorkspaceID, c.ID)
	if err != nil {
		return nil, err
	}
	filteredChanges, visibleChangeIDs := cases.FilterChangesForPrincipal(changes, projected.VisibleFindingIDs, projected.AllMembersVisible)
	changeViews := make([]map[string]any, 0, len(filteredChanges))
	summaryChangeViews := make([]map[string]any, 0, len(filteredChanges))
	frozenPredicates := make([]models.FrozenPredicate, 0)
	predicateVersion := 0
	for _, change := range filteredChanges {
		view := map[string]any{
			"id":                   change.ID,
			"case_id":              change.CaseID,
			"kind":                 change.Kind,
			"repository_ref":       change.RepositoryRef,
			"change_ref":           change.ChangeRef,
			"commit_digest":        change.CommitDigest,
			"artifact_digest":      change.ArtifactDigest,
			"phase":                change.Phase,
			"actor_kind":           change.ActorKind,
			"actor_id":             change.ActorID,
			"created_ms":           change.CreatedMs,
			"deployed_ms":          change.DeployedMs,
			"deployment_revision":  change.DeploymentRevision,
			"baseline_snapshot_id": change.BaselineSnapshotID,
			"predicate_version":    change.PredicateVersion,
		}
		predicateCount := 0
		if change.PredicatesJSON != "" {
			var set models.FrozenPredicateSet
			if err := json.Unmarshal([]byte(change.PredicatesJSON), &set); err == nil {
				predicates := set.Predicates
				if predicates == nil {
					predicates = []models.FrozenPredicate{}
				}
				predicateCount = len(predicates)
				view["predicate_set_version"] = set.Version
				view["predicate_case_kind"] = set.CaseKind
				view["predicates"] = predicates
				if len(frozenPredicates) == 0 && len(predicates) > 0 {
					frozenPredicates = predicates
					predicateVersion = set.Version
				}
			}
		}
		changeViews = append(changeViews, view)
		summaryChangeViews = append(summaryChangeViews, compactCaseChange(change, predicateCount))
	}
	activeChangeID := c.ActiveChangeID
	if activeChangeID != "" {
		if _, ok := visibleChangeIDs[activeChangeID]; !ok {
			activeChangeID = ""
		}
	}

	hostname := c.Hostname
	if hostname == "" && host != nil {
		hostname = host.Hostname
	}
	hostMeta := hostResourceMetadata(host, c.HostID, hostname, proj, p.IsCaseToken())
	if useSummary {
		compactFindings := make([]map[string]any, 0, len(activeFindings))
		for _, finding := range activeFindings {
			compactFindings = append(compactFindings, compactCaseFinding(finding))
		}
		return map[string]any{
			"resource_uri":         ref.canonical,
			"evidence_trust":       "untrusted",
			"case_id":              c.ID,
			"workspace_id":         c.WorkspaceID,
			"host_id":              c.HostID,
			"hostname":             hostname,
			"state":                c.State,
			"severity":             c.Severity,
			"case_version":         c.Version,
			"active_finding_count": len(activeFindings),
			"active_findings":      compactFindings,
			"changes":              summaryChangeViews,
			"changes_summary": map[string]any{
				"total":             len(summaryChangeViews),
				"active_change_id":  activeChangeID,
				"predicate_version": predicateVersion,
			},
			"host":    hostMeta,
			"detail":  "summary",
			"compact": true,
		}, nil
	}
	payload := map[string]any{
		"resource_uri":         ref.canonical,
		"evidence_trust":       "untrusted",
		"case_id":              c.ID,
		"workspace_id":         c.WorkspaceID,
		"host_id":              c.HostID,
		"hostname":             hostname,
		"state":                c.State,
		"severity":             c.Severity,
		"case_version":         c.Version,
		"active_finding_count": len(activeFindings),
		"active_findings":      activeFindings,
		"changes":              changeViews,
		"changes_summary": map[string]any{
			"total":             len(changeViews),
			"active_change_id":  activeChangeID,
			"predicate_version": predicateVersion,
		},
		"frozen_predicates": frozenPredicates,
		"host":              hostMeta,
		"detail":            "full",
		"compact":           false,
	}
	if !p.IsCaseToken() && proj.CanReadHost {
		if state, err := s.store.GetHostCaseState(ctx, p.WorkspaceID, c.HostID); err == nil {
			payload["host_state"] = state
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	return payload, nil
}

func (s *Server) buildCaseProofsResource(ctx context.Context, p *auth.Principal, ref resourceRef, useSummary bool) (any, error) {
	c, err := s.store.GetCase(ctx, p.WorkspaceID, ref.caseID)
	if err != nil {
		return nil, err
	}
	projected, err := cases.ProjectCaseForPrincipal(ctx, s.store, p, *c)
	if err != nil {
		return nil, err
	}
	if !projected.Visible {
		return nil, store.ErrNotFound
	}
	proofs, err := s.store.ListCaseProofs(ctx, p.WorkspaceID, c.ID)
	if err != nil {
		return nil, err
	}
	authorizedProofs := make([]models.CaseProof, 0, len(proofs))
	for _, prf := range proofs {
		authorized, err := cases.ProofAuthorizedForPrincipal(ctx, s.store, p, prf, nil)
		if err != nil {
			return nil, err
		}
		if !authorized {
			continue
		}
		authorizedProofs = append(authorizedProofs, prf)
	}
	if useSummary {
		compactProofs := make([]map[string]any, 0, len(authorizedProofs))
		for _, prf := range authorizedProofs {
			compactProofs = append(compactProofs, compactCaseProof(prf))
		}
		return map[string]any{
			"resource_uri": ref.canonical,
			"case_id":      c.ID,
			"workspace_id": c.WorkspaceID,
			"proofs":       compactProofs,
			"detail":       "summary",
			"compact":      true,
		}, nil
	}
	envelopes := make([]proof.OfflineEnvelope, 0, len(authorizedProofs))
	for _, prf := range authorizedProofs {
		env, err := cases.BuildProofEnvelope(ctx, s.store, p.WorkspaceID, prf)
		if err != nil {
			return nil, err
		}
		envelopes = append(envelopes, env)
	}
	return map[string]any{
		"resource_uri": ref.canonical,
		"case_id":      c.ID,
		"workspace_id": c.WorkspaceID,
		"proofs":       authorizedProofs,
		"envelopes":    envelopes,
		"detail":       "full",
		"compact":      false,
	}, nil
}

func (s *Server) buildHostRiskResource(ctx context.Context, p *auth.Principal, ref resourceRef, useSummary bool) (any, error) {
	host, err := s.store.GetHost(ctx, p.WorkspaceID, ref.hostID)
	if err != nil {
		return nil, err
	}
	proj := auth.HostDetailProjectionFor(p)
	inputs, err := s.loadGraphHostInputsForHosts(ctx, p.WorkspaceID, []models.Host{*host}, host.ID, nil)
	if err != nil {
		return nil, err
	}
	input := analyzer.GraphHostInput{Host: *host}
	if len(inputs) > 0 {
		input = inputs[0]
	}
	input.Findings = auth.FilterFindings(input.Findings, proj)
	input.Snapshot = auth.ProjectSnapshotForAnalysis(input.Snapshot, proj)
	if !proj.CanReadRuntime {
		input.RuntimeEvents = nil
	}
	explanation := analyzer.BuildHostRiskExplanation(input, s.graphOptions())
	if projected := auth.ProjectHostRiskExplanation(&explanation, proj); projected != nil {
		explanation = *projected
	}
	out := hostRiskResource{ResourceURI: ref.canonical, HostRiskExplanation: explanation}
	if useSummary {
		explanation.Nodes = nil
		explanation.Edges = nil
		out.HostRiskExplanation = explanation
		out.Compact = true
		out.Detail = "summary"
	} else {
		out.Detail = "full"
	}
	return out, nil
}

func (s *Server) buildCryptoCBOMResource(ctx context.Context, p *auth.Principal, ref resourceRef) (any, error) {
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	snapshots, err := s.latestSnapshots(ctx, p.WorkspaceID, hosts, "")
	if err != nil {
		return nil, err
	}
	projected := make(map[string]*models.Snapshot, len(snapshots))
	for hostID, snap := range snapshots {
		cp := auth.ProjectSnapshotForCBOM(snap, p)
		if cp == nil {
			continue
		}
		projected[hostID] = cp
	}
	return compliance.BuildCBOM(hosts, projected, compliance.CBOMOptions{})
}
