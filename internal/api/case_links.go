package api

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	maxCaseLinkProviderBytes = 64
	maxCaseLinkIDRunes       = 256
	maxCaseLinkURLBytes      = 2048
	maxCaseLinkTitleRunes    = 512
	maxCaseLinkStatusRunes   = 64
	maxCaseLinkMetaEntries   = 32
	maxCaseLinkMetaKeyRunes  = 64
	maxCaseLinkMetaValRunes  = 512
)

func (s *Server) registerCaseLinkRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/cases/{id}/links", s.withPerm(models.PermFindingsRead, s.handleListCaseExternalLinks))
	mux.HandleFunc("POST /api/v1/cases/{id}/links", s.withPerm(models.PermCasesLinkChange, s.handleCreateCaseExternalLink))
	mux.HandleFunc("DELETE /api/v1/cases/{id}/links/{link_id}", s.withPerm(models.PermCasesLinkChange, s.handleDeleteCaseExternalLink))
}

type createCaseLinkRequest struct {
	Provider    string            `json:"provider"`
	ExternalID  string            `json:"external_id"`
	ExternalURL string            `json:"external_url"`
	Title       string            `json:"title"`
	Status      string            `json:"status"`
	Metadata    map[string]string `json:"metadata"`
}

func validateCaseLinkProvider(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" || len(v) > maxCaseLinkProviderBytes {
		return "", errors.New("provider must be 1 to 64 characters")
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return "", errors.New("provider contains invalid characters")
	}
	return v, nil
}

func validateCaseLinkURL(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > maxCaseLinkURLBytes {
		return "", errors.New("external_url is required and must be <= 2048 bytes")
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return "", errors.New("external_url contains control characters")
		}
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || strings.TrimSpace(u.Hostname()) == "" {
		return "", errors.New("invalid external_url")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("external_url scheme must be http or https")
	}
	if u.User != nil {
		return "", errors.New("external_url must not contain userinfo")
	}
	return v, nil
}

func validateOptionalBoundedText(name, raw string, maxRunes int) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if utf8.RuneCountInString(v) > maxRunes {
		return "", errors.New(name + " is too long")
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return "", errors.New(name + " contains control characters")
		}
	}
	return v, nil
}

func validateCaseLinkMetadata(meta map[string]string) (map[string]string, error) {
	if len(meta) == 0 {
		return nil, nil
	}
	if len(meta) > maxCaseLinkMetaEntries {
		return nil, errors.New("metadata exceeds maximum entries")
	}
	out := make(map[string]string, len(meta))
	for rawKey, rawVal := range meta {
		k, err := validateBoundedRef("metadata key", rawKey, maxCaseLinkMetaKeyRunes)
		if err != nil {
			return nil, err
		}
		v, err := validateOptionalBoundedText("metadata value", rawVal, maxCaseLinkMetaValRunes)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func (s *Server) handleListCaseExternalLinks(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	caseID := strings.TrimSpace(r.PathValue("id"))
	if _, visible, err := cases.LoadProjectedCase(ctx, s.store, p, caseID); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	} else if !visible {
		writeError(w, http.StatusNotFound, "case not found")
		return
	}
	links, err := s.store.ListCaseExternalLinks(ctx, p.WorkspaceID, caseID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list case links")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"links": nonNil(links)})
}

func (s *Server) handleCreateCaseExternalLink(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	caseID := strings.TrimSpace(r.PathValue("id"))
	if _, visible, err := cases.LoadProjectedCase(ctx, s.store, p, caseID); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	} else if !visible {
		writeError(w, http.StatusNotFound, "case not found")
		return
	}

	var req createCaseLinkRequest
	if err := decodeStrictBoundedJSON(w, r, &req, caseActionBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	provider, err := validateCaseLinkProvider(req.Provider)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	externalID, err := validateBoundedRef("external_id", req.ExternalID, maxCaseLinkIDRunes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	externalURL, err := validateCaseLinkURL(req.ExternalURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	title, err := validateOptionalBoundedText("title", req.Title, maxCaseLinkTitleRunes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	status, err := validateOptionalBoundedText("status", req.Status, maxCaseLinkStatusRunes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	meta, err := validateCaseLinkMetadata(req.Metadata)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	now := s.currentTime()
	link := models.CaseExternalLink{
		ID:          id.New("clk"),
		WorkspaceID: p.WorkspaceID,
		CaseID:      caseID,
		Provider:    provider,
		ExternalID:  externalID,
		ExternalURL: externalURL,
		Title:       title,
		Status:      status,
		Metadata:    meta,
		CreatedBy:   principalActor(p),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.store.CreateCaseExternalLink(ctx, link); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "case not found")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "external link already exists for case")
		default:
			writeError(w, http.StatusInternalServerError, "unable to create case link")
		}
		return
	}
	s.recordGovernanceAudit(ctx, p.WorkspaceID, p, "case.link.create", "case_external_link", link.ID, "success", "created case external link")
	writeJSON(w, http.StatusCreated, map[string]any{"link": link})
}

func (s *Server) handleDeleteCaseExternalLink(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	caseID := strings.TrimSpace(r.PathValue("id"))
	linkID := strings.TrimSpace(r.PathValue("link_id"))
	if _, visible, err := cases.LoadProjectedCase(ctx, s.store, p, caseID); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	} else if !visible {
		writeError(w, http.StatusNotFound, "case not found")
		return
	}
	if err := s.store.DeleteCaseExternalLink(ctx, p.WorkspaceID, caseID, linkID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "case link not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to delete case link")
		return
	}
	s.recordGovernanceAudit(ctx, p.WorkspaceID, p, "case.link.delete", "case_external_link", linkID, "success", "deleted case external link")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": linkID})
}
