package api

import (
	"net/http"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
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
	if hostFilter != "" {
		selected := hosts[:0]
		for _, host := range hosts {
			if host.ID == hostFilter || strings.EqualFold(host.Hostname, hostFilter) {
				selected = append(selected, host)
			}
		}
		hosts = selected
	}
	snapshots, err := s.latestSnapshotProjections(ctx, p.WorkspaceID, hosts, store.SnapshotProjectionCrypto)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load snapshots")
		return
	}
	writeJSON(w, http.StatusOK, compliance.BuildCryptoPosture(hosts, snapshots, hostFilter))
}
