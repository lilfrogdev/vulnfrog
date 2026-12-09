package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) handleCryptoPosture(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	hostFilter := strings.TrimSpace(r.URL.Query().Get("host"))
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}

	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	hosts = filterHostsByTags(hosts, tagFilter)
	snapshots := make(map[string]*models.Snapshot, len(hosts))
	for _, host := range hosts {
		snap, err := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load snapshots")
			return
		}
		snapshots[host.ID] = snap
	}
	writeJSON(w, http.StatusOK, compliance.BuildCryptoPosture(hosts, snapshots, hostFilter))
}
