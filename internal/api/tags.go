package api

import (
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func parseTagFilterQuery(r *http.Request) (map[string]string, error) {
	raw := r.URL.Query()["tag"]
	if len(raw) == 0 {
		return nil, nil
	}
	return models.ParseTagPairs(raw)
}

func filterHostsByTags(hosts []models.Host, tagFilter map[string]string) []models.Host {
	if len(tagFilter) == 0 {
		return hosts
	}
	filtered := make([]models.Host, 0, len(hosts))
	for _, host := range hosts {
		if models.MatchHostTags(host.Tags, tagFilter) {
			filtered = append(filtered, host)
		}
	}
	return filtered
}

func isTagLimitOrValidationError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "host tag") || strings.Contains(msg, "maximum is")
}

func writeHostTagStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "host not found")
	case isTagLimitOrValidationError(err):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "unable to save host tags")
	}
}

func (s *Server) loadHostTagsForWrite(w http.ResponseWriter, r *http.Request, workspaceID, hostID string) (map[string]string, bool) {
	previous, err := s.store.GetHostTags(r.Context(), workspaceID, hostID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "host not found")
		return nil, false
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load host tags")
		return nil, false
	}
	return previous, true
}

func (s *Server) handleGetHostTags(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	hostID := r.PathValue("id")
	tags, ok := s.loadHostTagsForWrite(w, r, p.WorkspaceID, hostID)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host_id": hostID, "tags": tags})
}

func (s *Server) handlePutHostTags(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Tags *map[string]string `json:"tags"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Tags == nil {
		writeError(w, http.StatusBadRequest, "tags object is required")
		return
	}
	if err := models.ValidateHostTags(*req.Tags); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hostID := r.PathValue("id")
	previous, ok := s.loadHostTagsForWrite(w, r, p.WorkspaceID, hostID)
	if !ok {
		return
	}
	tags, err := s.store.SetHostTags(r.Context(), p.WorkspaceID, hostID, *req.Tags, time.Now().UTC())
	if err != nil {
		writeHostTagStoreError(w, err)
		return
	}
	if !maps.Equal(previous, tags) {
		_ = s.enqueueRouteRecheckSweep(r.Context(), p.WorkspaceID, hostID, "", "", "host_tags")
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "host.tags.update", "host", hostID, "success", "replaced server host tags")
	writeJSON(w, http.StatusOK, map[string]any{"host_id": hostID, "tags": tags})
}

func (s *Server) handlePatchHostTags(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Set   map[string]string `json:"set"`
		Unset []string          `json:"unset"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Set) == 0 && len(req.Unset) == 0 {
		writeError(w, http.StatusBadRequest, "at least one of set or unset is required")
		return
	}
	for key, value := range req.Set {
		if err := models.ValidateHostTagKey(key); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := models.ValidateHostTagValue(value); err != nil {
			writeError(w, http.StatusBadRequest, "host tag "+key+": "+err.Error())
			return
		}
	}
	for _, key := range req.Unset {
		if err := models.ValidateHostTagKey(key); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	hostID := r.PathValue("id")
	previous, ok := s.loadHostTagsForWrite(w, r, p.WorkspaceID, hostID)
	if !ok {
		return
	}
	tags, err := s.store.UpdateHostTags(r.Context(), p.WorkspaceID, hostID, req.Set, req.Unset, time.Now().UTC())
	if err != nil {
		writeHostTagStoreError(w, err)
		return
	}
	if !maps.Equal(previous, tags) {
		_ = s.enqueueRouteRecheckSweep(r.Context(), p.WorkspaceID, hostID, "", "", "host_tags")
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "host.tags.update", "host", hostID, "success", "updated host tags")
	writeJSON(w, http.StatusOK, map[string]any{"host_id": hostID, "tags": tags})
}

func (s *Server) handleDeleteHostTag(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	hostID := r.PathValue("id")
	key := r.PathValue("key")
	if err := models.ValidateHostTagKey(key); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := s.loadHostTagsForWrite(w, r, p.WorkspaceID, hostID); !ok {
		return
	}
	tags, err := s.store.DeleteHostTag(r.Context(), p.WorkspaceID, hostID, key)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "tag not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to delete host tag")
		return
	}
	_ = s.enqueueRouteRecheckSweep(r.Context(), p.WorkspaceID, hostID, "", "", "host_tags")
	s.recordAudit(r.Context(), p.WorkspaceID, p, "host.tags.update", "host", hostID, "success", "deleted host tag "+key)
	writeJSON(w, http.StatusOK, map[string]any{"host_id": hostID, "tags": tags})
}
