package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (s *Server) handleCryptoCBOM(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if p == nil || !p.HasPermission(models.PermComplianceExport) || !p.HasPermission(models.PermHostsRead) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	hostFilter := strings.TrimSpace(r.URL.Query().Get("host"))
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	hosts, err := s.store.ListHosts(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load hosts")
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
	snapshots, err := s.latestSnapshots(r.Context(), p.WorkspaceID, hosts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load snapshots")
		return
	}
	proj := auth.HostDetailProjectionFor(p)
	projected := make(map[string]*models.Snapshot, len(snapshots))
	canReadRuntime := p.HasPermission(models.PermRuntimeRead)
	for hostID, snap := range snapshots {
		cp := auth.ProjectSnapshot(snap, proj)
		if cp == nil {
			continue
		}
		if !canReadRuntime {
			cp.Facts.LoadedLibraries = nil
		}
		projected[hostID] = cp
	}
	doc, err := compliance.BuildCBOM(hosts, projected, compliance.CBOMOptions{HostFilter: hostFilter})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to build CBOM")
		return
	}
	data, err := json.Marshal(doc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to render CBOM")
		return
	}
	w.Header().Set("Content-Type", compliance.CBOMMediaType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(data, '\n'))
}
