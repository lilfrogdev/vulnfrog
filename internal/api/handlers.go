package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type userView struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	WorkspaceID string `json:"workspace_id"`
	Role        string `json:"role"`
}

type authStatusResponse struct {
	NeedsSetup           bool      `json:"needs_setup"`
	Initialized          bool      `json:"initialized"`
	HTTPBootstrapEnabled bool      `json:"http_bootstrap_enabled"`
	Authenticated        bool      `json:"authenticated"`
	DemoMode             bool      `json:"demo_mode"`
	BaseURL              string    `json:"base_url"`
	Version              string    `json:"version"`
	User                 *userView `json:"user,omitempty"`
	OIDCEnabled          bool      `json:"oidc_enabled"`
	OIDCDisplayName      string    `json:"oidc_display_name,omitempty"`
	DisablePasswordLogin bool      `json:"disable_password_login,omitempty"`
}

type HostDetailResponse struct {
	Host             models.Host                 `json:"host"`
	LatestSnapshot   *models.Snapshot            `json:"latest_snapshot,omitempty"`
	PreviousSnapshot *models.Snapshot            `json:"previous_snapshot,omitempty"`
	Findings         []models.Finding            `json:"findings"`
	AttackSurface    []models.AttackSurfaceEntry `json:"attack_surface"`
	Drift            []models.DriftEvent         `json:"drift"`
}

// MarshalJSON omits unauthorized sub-sections while still emitting [] for authorized empty ones.
func (r HostDetailResponse) MarshalJSON() ([]byte, error) {
	type hostDetailJSON struct {
		Host             models.Host                  `json:"host"`
		LatestSnapshot   *models.Snapshot             `json:"latest_snapshot,omitempty"`
		PreviousSnapshot *models.Snapshot             `json:"previous_snapshot,omitempty"`
		Findings         *[]models.Finding            `json:"findings,omitempty"`
		AttackSurface    *[]models.AttackSurfaceEntry `json:"attack_surface,omitempty"`
		Drift            *[]models.DriftEvent         `json:"drift,omitempty"`
	}
	aux := hostDetailJSON{
		Host:             r.Host,
		LatestSnapshot:   r.LatestSnapshot,
		PreviousSnapshot: r.PreviousSnapshot,
	}
	if r.Findings != nil {
		aux.Findings = &r.Findings
	}
	if r.AttackSurface != nil {
		aux.AttackSurface = &r.AttackSurface
	}
	if r.Drift != nil {
		aux.Drift = &r.Drift
	}
	return json.Marshal(aux)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	response := map[string]any{
		"status":             "ok",
		"version":            version.Version,
		"mode":               "headless",
		"demo_mode":          s.demoMode,
		"fips_build":         version.IsFIPS(),
		"airgap_mode":        s.airgapMode,
		"log_driver":         s.logDriver(),
		"oidc_enabled":       s.oidc != nil,
		"log_retention_days": s.logRetentionDays,
		"tls_mode":           s.tlsMode,
	}
	if s.store != nil {
		if stats, err := s.store.DeliveryOutboxStats(r.Context(), ""); err == nil {
			response["outbox_pending"] = stats.Pending + stats.Leased
			response["outbox_dead_letter"] = stats.DeadLetter
		}
	}
	if reporter, ok := s.logStore.(logstore.UploadBacklogReporter); ok {
		response["log_upload_pending"], response["log_upload_failed"] = reporter.UploadBacklog()
	}
	if s.oidc != nil {
		response["oidc_display_name"] = s.oidc.DisplayName()
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) logDriver() string {
	if s.logStore == nil {
		return "none"
	}
	return s.logStore.Driver()
}

func (s *Server) enrichFindings(findings []models.Finding) {
	analyzer.EnrichFindingsCompliance(findings, time.Now().UTC(), s.isKEV)
}

func (s *Server) isKEV(cveID string) bool {
	if s.triage == nil {
		return false
	}
	return s.triage.IsKEV(cveID)
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	needsSetup, err := s.auth.NeedsSetup(r.Context(), models.DefaultWorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to read setup status")
		return
	}
	resp := authStatusResponse{
		NeedsSetup:           needsSetup,
		Initialized:          !needsSetup,
		HTTPBootstrapEnabled: s.allowHTTPBootstrap && !s.oidcDisablesPasswordLogin(),
		DemoMode:             s.demoMode,
		BaseURL:              s.baseURL,
		Version:              version.Version,
		OIDCEnabled:          s.oidc != nil,
	}
	if s.oidc != nil {
		resp.OIDCDisplayName = s.oidc.DisplayName()
		resp.DisablePasswordLogin = s.oidc.DisablePasswordLogin()
	}
	if p, err := s.auth.AuthenticateRequest(r); err == nil {
		resp.Authenticated = true
		role := p.Role
		if p.Kind == auth.PrincipalUser {
			if p.UserID != "" {
				if u, uerr := s.store.GetUserByIDGlobal(r.Context(), p.UserID); uerr == nil && u.Role != "" {
					role = u.Role
				}
			}
			if role == "" {
				role = "admin"
			}
		}
		resp.User = &userView{ID: p.ID, Email: p.Email, WorkspaceID: p.WorkspaceID, Role: role}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if rejectUnsafeAuthRequest(w, r) {
		return
	}
	if s.oidcDisablesPasswordLogin() {
		writeError(w, http.StatusForbidden, "password login disabled; use SSO")
		return
	}
	if !s.allowHTTPBootstrap {
		writeError(w, http.StatusForbidden, "HTTP admin bootstrap is disabled; run `vulnfrog server init` locally or enable server.allow_http_bootstrap / VULNFROG_ALLOW_HTTP_BOOTSTRAP")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	user, err := s.auth.SetupAdmin(r.Context(), models.DefaultWorkspaceID, req.Email, req.Password)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAlreadySetup):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, auth.ErrAuthBusy):
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusTooManyRequests, err.Error())
		case errors.Is(err, auth.ErrInvalidEmail), errors.Is(err, auth.ErrWeakPassword):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "unable to create admin")
		}
		return
	}
	token, err := s.auth.CreateSessionToken(*user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to create session")
		return
	}
	s.auth.SetSessionCookie(w, token)
	writeJSON(w, http.StatusCreated, map[string]any{
		"user": userView{ID: user.ID, Email: user.Email, WorkspaceID: user.WorkspaceID, Role: user.Role},
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if rejectUnsafeAuthRequest(w, r) {
		return
	}
	if s.oidcDisablesPasswordLogin() {
		writeError(w, http.StatusForbidden, "password login disabled; use SSO")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	user, token, err := s.auth.Login(r.Context(), models.DefaultWorkspaceID, req.Email, req.Password)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidCreds):
			writeError(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, auth.ErrAuthBusy):
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusTooManyRequests, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "unable to log in")
		}
		return
	}
	s.auth.SetSessionCookie(w, token)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": userView{ID: user.ID, Email: user.Email, WorkspaceID: user.WorkspaceID, Role: user.Role},
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	s.auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// rejectUnsafeAuthRequest blocks browser CSRF simple requests while allowing non-browser JSON clients.
func rejectUnsafeAuthRequest(w http.ResponseWriter, r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		writeError(w, http.StatusForbidden, "forbidden")
		return true
	}
	contentType := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if contentType != "" {
		if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
			contentType = strings.TrimSpace(contentType[:idx])
		}
		switch contentType {
		case "text/plain", "application/x-www-form-urlencoded", "multipart/form-data":
			writeError(w, http.StatusUnsupportedMediaType, "unsupported media type")
			return true
		}
	}
	return false
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	writeJSON(w, http.StatusOK, map[string]any{"principal": p})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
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
	proj := auth.HostDetailProjectionFor(p)
	var open []models.Finding
	if proj.CanReadFindings {
		open, err = s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{Status: models.FindingStatusOpen, Tags: tagFilter})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list findings")
			return
		}
		open = auth.FilterFindings(open, proj)
	}

	overview := models.FleetOverview{
		HostCount:        len(hosts),
		Hosts:            nonNil(hosts),
		FindingCounts:    analyzer.CountOpenFindings(open),
		TopToxicFindings: []models.Finding{},
		RecentDrift:      []models.DriftEvent{},
		DemoMode:         s.demoMode,
	}
	hostIDs := make([]string, len(hosts))
	for i := range hosts {
		hostIDs[i] = hosts[i].ID
	}
	overview.AnalysisPending = s.AnalysisPendingCount(p.WorkspaceID, hostIDs)
	scoreTotal := 0
	scoredHosts := 0
	for i := range hosts {
		if hosts[i].AwaitingFirstSnapshot() {
			hosts[i].PostureScore = 0
			if hosts[i].Status == models.HostStatusOffline {
				overview.OfflineHosts++
			} else {
				hosts[i].Status = models.HostStatusAwaitingFirstSnapshot
				overview.AwaitingFirstSnapshot++
			}
			continue
		}
		scoreTotal += hosts[i].PostureScore
		scoredHosts++
		switch hosts[i].Status {
		case models.HostStatusOnline:
			overview.OnlineHosts++
		case models.HostStatusOffline:
			overview.OfflineHosts++
		}
	}
	if len(hosts) == 0 {
		overview.PostureScore = 100
	} else if scoredHosts == 0 {
		overview.PostureScore = 0
	} else {
		overview.PostureScore = scoreTotal / scoredHosts
	}

	for _, finding := range open {
		if finding.Category == models.CategoryToxicCombo {
			overview.ToxicComboCount++
		}
	}
	top := make([]models.Finding, 0)
	for _, finding := range open {
		if finding.Category == models.CategoryToxicCombo || models.SeverityRank(finding.Severity) >= models.SeverityRank(models.SeverityHigh) {
			top = append(top, finding)
		}
	}
	sort.SliceStable(top, func(i, j int) bool {
		leftToxic := top[i].Category == models.CategoryToxicCombo
		rightToxic := top[j].Category == models.CategoryToxicCombo
		if leftToxic != rightToxic {
			return leftToxic
		}
		left := models.SeverityRank(top[i].Severity)
		right := models.SeverityRank(top[j].Severity)
		if left != right {
			return left > right
		}
		return top[i].LastSeenAt.After(top[j].LastSeenAt)
	})
	if len(top) > 8 {
		top = top[:8]
	}
	s.enrichFindings(top)
	overview.TopToxicFindings = top

	if proj.CanReadSnapshot {
		for _, host := range hosts {
			snap, err := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				writeError(w, http.StatusInternalServerError, "unable to load snapshots")
				return
			}
			for _, entry := range analyzer.ComputeAttackSurface(host, *snap, nil) {
				if entry.Public && entry.FirewallStatus != analyzer.FirewallStatusBlocked {
					overview.ExposedPortCount++
				}
			}
		}
	}

	if proj.CanReadDrift {
		drift, err := s.store.ListDriftEvents(ctx, p.WorkspaceID, "", 15)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list drift events")
			return
		}
		if len(tagFilter) > 0 {
			allowed := make(map[string]bool, len(hosts))
			for _, host := range hosts {
				allowed[host.ID] = true
			}
			filtered := make([]models.DriftEvent, 0, len(drift))
			for _, ev := range drift {
				if allowed[ev.HostID] {
					filtered = append(filtered, ev)
				}
			}
			drift = filtered
		}
		overview.RecentDrift = nonNil(drift)
	}
	writeJSON(w, http.StatusOK, overview)
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	hosts, err := s.store.ListHosts(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": nonNil(filterHostsByTags(hosts, tagFilter))})
}

func (s *Server) handleHostDetail(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	hostID := r.PathValue("id")
	host, err := s.store.GetHost(ctx, p.WorkspaceID, hostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}

	proj := auth.HostDetailProjectionFor(p)
	resp := HostDetailResponse{Host: *host}

	if proj.CanReadSnapshot {
		snaps, err := s.store.ListHostSnapshots(ctx, p.WorkspaceID, hostID, 2)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load snapshots")
			return
		}
		if len(snaps) > 0 {
			resp.LatestSnapshot = auth.ProjectSnapshot(&snaps[0], proj)
		}
		if len(snaps) > 1 {
			resp.PreviousSnapshot = auth.ProjectSnapshot(&snaps[1], proj)
		}
	}

	var filtered []models.Finding
	if proj.CanReadFindings {
		findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: hostID})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list findings")
			return
		}
		filtered = auth.FilterFindings(findings, proj)
		s.enrichFindings(filtered)
		resp.Findings = nonNil(filtered)
	}

	if proj.CanReadAttackSurface {
		if resp.LatestSnapshot != nil {
			resp.AttackSurface = nonNil(analyzer.ComputeAttackSurface(*host, *resp.LatestSnapshot, filtered))
		} else {
			resp.AttackSurface = []models.AttackSurfaceEntry{}
		}
	}

	if proj.CanReadDrift {
		drift, err := s.store.ListDriftEvents(ctx, p.WorkspaceID, hostID, 50)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list drift events")
			return
		}
		resp.Drift = nonNil(auth.FilterDrift(drift, proj))
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHostDrift(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	hostID := r.PathValue("id")
	if _, err := s.store.GetHost(ctx, p.WorkspaceID, hostID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}
	proj := auth.HostDetailProjectionFor(p)
	if !proj.CanReadDrift {
		writeJSON(w, http.StatusOK, map[string]any{"drift": []models.DriftEvent{}})
		return
	}
	drift, err := s.store.ListDriftEvents(ctx, p.WorkspaceID, hostID, 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list drift events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"drift": nonNil(auth.FilterDrift(drift, proj))})
}

func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	hostID := r.PathValue("id")
	err := s.store.DeleteHost(r.Context(), p.WorkspaceID, hostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to delete host")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "host.delete", "host", hostID, "success", "deleted host")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAttackSurface(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	proj := auth.HostDetailProjectionFor(p)
	if !proj.CanReadSnapshot {
		writeJSON(w, http.StatusOK, map[string]any{"entries": []models.AttackSurfaceEntry{}})
		return
	}
	query := r.URL.Query()
	hostFilter := query.Get("host_id")
	severity := strings.ToLower(strings.TrimSpace(query.Get("severity")))
	search := strings.ToLower(strings.TrimSpace(query.Get("q")))

	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	entries := make([]models.AttackSurfaceEntry, 0)
	for _, host := range hosts {
		if hostFilter != "" && host.ID != hostFilter {
			continue
		}
		snap, err := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load snapshots")
			return
		}
		findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: host.ID})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list findings")
			return
		}
		filtered := auth.FilterFindings(findings, proj)
		for _, entry := range analyzer.ComputeAttackSurface(host, *snap, filtered) {
			if severity != "" && !strings.EqualFold(string(entry.ExposureRisk), severity) {
				continue
			}
			if search != "" && !surfaceMatches(entry, search) {
				continue
			}
			entries = append(entries, entry)
		}
	}

	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Toxic != entries[j].Toxic {
			return entries[i].Toxic
		}
		left := models.SeverityRank(entries[i].ExposureRisk)
		right := models.SeverityRank(entries[j].ExposureRisk)
		if left != right {
			return left > right
		}
		if entries[i].Public != entries[j].Public {
			return entries[i].Public
		}
		return entries[i].Port < entries[j].Port
	})
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func surfaceMatches(entry models.AttackSurfaceEntry, query string) bool {
	fields := []string{
		entry.Hostname,
		entry.Process,
		entry.ContainerName,
		entry.BindAddress,
		strconv.Itoa(entry.Port),
		entry.Summary,
	}
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), query) {
			return true
		}
	}
	return false
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	filter := store.FindingFilter{
		HostID:   query.Get("host_id"),
		Severity: models.Severity(strings.ToLower(strings.TrimSpace(query.Get("severity")))),
		Status:   models.FindingStatus(strings.ToLower(strings.TrimSpace(query.Get("status")))),
		Category: models.FindingCategory(strings.ToLower(strings.TrimSpace(query.Get("category")))),
		Query:    strings.TrimSpace(query.Get("q")),
		Tags:     tagFilter,
	}
	if raw := query.Get("limit"); raw != "" {
		if limit, err := strconv.Atoi(raw); err == nil && limit > 0 {
			if limit > 2000 {
				limit = 2000
			}
			filter.Limit = limit
		}
	}
	findings, err := s.store.ListFindings(r.Context(), p.WorkspaceID, filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list findings")
		return
	}
	s.enrichFindings(findings)
	writeJSON(w, http.StatusOK, map[string]any{"findings": nonNil(findings)})
}

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	invType := strings.ToLower(strings.TrimSpace(query.Get("type")))
	if invType == "" {
		invType = "packages"
	}
	filter := store.InventoryFilter{
		HostID:     strings.TrimSpace(query.Get("host_id")),
		Query:      strings.TrimSpace(query.Get("q")),
		PublicOnly: query.Get("public_only") == "true" || query.Get("public_only") == "1",
		Limit:      500,
	}
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		if limit > 2000 {
			limit = 2000
		}
		filter.Limit = limit
	}

	ctx := r.Context()
	switch invType {
	case "packages":
		items, err := s.store.SearchInventoryPackages(ctx, p.WorkspaceID, filter)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to search packages")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"type": invType, "items": nonNil(items), "total": len(items)})
	case "containers":
		items, err := s.store.SearchInventoryContainers(ctx, p.WorkspaceID, filter)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to search containers")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"type": invType, "items": nonNil(items), "total": len(items)})
	case "services":
		items, err := s.store.SearchInventoryServices(ctx, p.WorkspaceID, filter)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to search services")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"type": invType, "items": nonNil(items), "total": len(items)})
	default:
		writeError(w, http.StatusBadRequest, "unknown inventory type")
	}
}

func (s *Server) handleTriage(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req models.TriageRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Port < 0 || req.Port > 65535 {
		writeError(w, http.StatusBadRequest, "invalid port")
		return
	}
	if req.VersionLT != "" && req.Package == "" {
		writeError(w, http.StatusBadRequest, "version_lt requires package")
		return
	}
	if strings.TrimSpace(req.CVEID) == "" && strings.TrimSpace(req.Package) == "" &&
		strings.TrimSpace(req.Image) == "" && strings.TrimSpace(req.Service) == "" && req.Port <= 0 {
		writeError(w, http.StatusBadRequest, "at least one of cve_id, package, image, service, or port is required")
		return
	}

	ctx := r.Context()
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	inputs := make([]analyzer.TriageHostInput, 0, len(hosts))
	for _, host := range hosts {
		input := analyzer.TriageHostInput{Host: host}
		snap, err := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
		if err == nil {
			input.Snapshot = snap
		} else if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to load snapshots")
			return
		}
		inputs = append(inputs, input)
	}

	resp, err := s.triage.Evaluate(ctx, req, inputs)
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "not found"), strings.Contains(msg, "unavailable in offline"):
			writeError(w, http.StatusNotFound, msg)
		case strings.Contains(msg, "unable to load advisory"):
			writeError(w, http.StatusBadGateway, msg)
		default:
			writeError(w, http.StatusBadRequest, msg)
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTrends(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	rangeParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("range")))
	if rangeParam == "" {
		rangeParam = "30d"
	}
	var window time.Duration
	switch rangeParam {
	case "7d":
		window = 7 * 24 * time.Hour
	case "30d":
		window = 30 * 24 * time.Hour
	case "90d":
		window = 90 * 24 * time.Hour
	default:
		writeError(w, http.StatusBadRequest, "invalid range")
		return
	}
	points, err := s.store.ListPostureHistory(r.Context(), p.WorkspaceID, time.Now().UTC().Add(-window), 500)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load posture history")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"range": rangeParam, "points": nonNil(points)})
}

func (s *Server) handleSuppressFinding(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Fingerprint  string `json:"fingerprint"`
		Reason       string `json:"reason"`
		HostID       string `json:"host_id"`
		ExpiresHours int    `json:"expires_hours"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	fingerprint := strings.TrimSpace(req.Fingerprint)
	if fingerprint == "" {
		writeError(w, http.StatusBadRequest, "fingerprint is required")
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()
	var expiresAt *time.Time
	if req.ExpiresHours > 0 {
		expires := now.Add(time.Duration(req.ExpiresHours) * time.Hour)
		expiresAt = &expires
	}
	createdBy := p.Email
	if createdBy == "" {
		createdBy = p.ID
	}
	sup := models.Suppression{
		ID:          id.New("sup"),
		WorkspaceID: p.WorkspaceID,
		HostID:      req.HostID,
		Fingerprint: fingerprint,
		Reason:      req.Reason,
		CreatedBy:   createdBy,
		ExpiresAt:   expiresAt,
		CreatedAt:   now,
	}
	if err := s.store.UpsertSuppression(ctx, sup); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save suppression")
		return
	}
	if err := s.recalculateFindingHosts(ctx, p.WorkspaceID, fingerprint, req.HostID); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to recalculate host posture")
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "finding.suppress", "finding", fingerprint, "success", "suppressed finding")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleUnsuppressFinding(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	fingerprint := strings.TrimSpace(req.Fingerprint)
	if fingerprint == "" {
		writeError(w, http.StatusBadRequest, "fingerprint is required")
		return
	}
	ctx := r.Context()
	if err := s.store.DeleteSuppressionByFingerprint(ctx, p.WorkspaceID, fingerprint); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to remove suppression")
		return
	}
	if err := s.recalculateFindingHosts(ctx, p.WorkspaceID, fingerprint, ""); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to recalculate host posture")
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "finding.unsuppress", "finding", fingerprint, "success", "removed finding suppression")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) recalculateFindingHosts(ctx context.Context, workspaceID, fingerprint, hostID string) error {
	if hostID == "" {
		finding, err := s.store.GetFindingByFingerprint(ctx, workspaceID, fingerprint)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		hostID = finding.HostID
	}
	return s.recalculateHost(ctx, workspaceID, hostID)
}

func (s *Server) recalculateHost(ctx context.Context, workspaceID, hostID string) error {
	if _, err := s.store.GetHost(ctx, workspaceID, hostID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	findings, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		return err
	}
	counts := analyzer.CountOpenFindings(findings)
	err = s.store.RecalculateHostPosture(ctx, workspaceID, hostID, analyzer.ComputePostureScore(findings), counts)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

func (s *Server) handleListEnrollmentTokens(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tokens, err := s.store.ListEnrollmentTokens(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list enrollment tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": nonNil(tokens)})
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes"`
		TTLHours   int    `json:"ttl_hours"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.TTLMinutes < 0 || req.TTLHours < 0 {
		writeError(w, http.StatusBadRequest, "ttl must not be negative")
		return
	}
	if req.TTLHours > 168 || req.TTLMinutes > 10080 {
		writeError(w, http.StatusBadRequest, "ttl must not exceed 168 hours")
		return
	}
	ttlMinutes := req.TTLMinutes + req.TTLHours*60
	if ttlMinutes == 0 {
		ttlMinutes = 15
	}
	if ttlMinutes > 10080 {
		writeError(w, http.StatusBadRequest, "ttl must not exceed 168 hours")
		return
	}
	raw, hash, prefix, err := s.auth.GenerateToken("vfe")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to generate token")
		return
	}
	now := time.Now().UTC()
	token := models.EnrollmentToken{
		ID:          id.New("enr"),
		WorkspaceID: p.WorkspaceID,
		Label:       strings.TrimSpace(req.Label),
		TokenHash:   hash,
		TokenPrefix: prefix,
		ExpiresAt:   now.Add(time.Duration(ttlMinutes) * time.Minute),
		CreatedAt:   now,
	}
	if err := s.store.CreateEnrollmentToken(r.Context(), token); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save enrollment token")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "enrollment_token.create", "enrollment_token", token.ID, "success", "created enrollment token")
	serverURL := strings.TrimRight(strings.TrimSpace(s.baseURL), "/")
	command := fmt.Sprintf("export VULNFROG_ENROLL_TOKEN='%s' && curl -fsSL %s/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh", raw, serverURL)
	pairCommand := fmt.Sprintf("curl -fsSL %s/install.sh | sudo sh -s -- --pair", serverURL)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":           token,
		"raw_token":       raw,
		"install_command": command,
		"pair_command":    pairCommand,
		"server_url":      s.baseURL,
	})
}

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	channels, err := s.store.ListAlertChannels(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list alert channels")
		return
	}
	masked := make([]models.AlertChannel, 0, len(channels))
	for _, ch := range channels {
		masked = append(masked, alerts.MaskChannelSecrets(ch))
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": nonNil(masked)})
}

func (s *Server) handleUpsertAlertChannel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		ID          string            `json:"id"`
		Name        string            `json:"name"`
		Type        string            `json:"type"`
		Enabled     bool              `json:"enabled"`
		MinSeverity string            `json:"min_severity"`
		Config      map[string]string `json:"config"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	channelType := models.AlertChannelType(strings.ToLower(strings.TrimSpace(req.Type)))
	if !validChannelType(channelType) {
		writeError(w, http.StatusBadRequest, "invalid channel type")
		return
	}
	ctx := r.Context()
	var existingChannel *models.AlertChannel
	if req.ID != "" {
		existing, err := s.store.GetAlertChannel(ctx, p.WorkspaceID, req.ID)
		if err == nil {
			existingChannel = existing
		} else if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to load alert channel")
			return
		}
	}
	minSeverity := models.Severity(strings.ToLower(strings.TrimSpace(req.MinSeverity)))
	if minSeverity == "" {
		if existingChannel != nil && existingChannel.MinSeverity != "" {
			minSeverity = existingChannel.MinSeverity
		} else {
			minSeverity = models.SeverityHigh
			if policy, err := s.store.GetPolicy(ctx, p.WorkspaceID); err == nil && policy != nil {
				minSeverity = policy.EffectiveDefaultAlertSeverity()
			}
		}
	} else if !validSeverity(minSeverity) {
		writeError(w, http.StatusBadRequest, "invalid minimum severity")
		return
	}
	config := req.Config
	if config == nil {
		config = map[string]string{}
	}

	now := time.Now().UTC()
	channel := models.AlertChannel{
		ID:          req.ID,
		WorkspaceID: p.WorkspaceID,
		Name:        name,
		Type:        channelType,
		Enabled:     req.Enabled,
		MinSeverity: minSeverity,
		Config:      config,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if channel.ID == "" {
		channel.ID = id.New("ach")
	} else if existingChannel != nil {
		channel.CreatedAt = existingChannel.CreatedAt
		channel.Config = alerts.MergeMaskedConfig(config, existingChannel.Config)
	}
	if err := alerts.ValidateChannelConfig(string(channel.Type), channel.Config); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpsertAlertChannel(ctx, channel); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "alert channel id belongs to another workspace")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to save alert channel")
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "alert.upsert", "alert_channel", channel.ID, "success", "saved alert channel")
	writeJSON(w, http.StatusOK, map[string]any{"channel": alerts.MaskChannelSecrets(channel)})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	channelID := r.PathValue("id")
	err := s.store.DeleteAlertChannel(r.Context(), p.WorkspaceID, channelID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "alert channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to delete alert channel")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "alert.delete", "alert_channel", channelID, "success", "deleted alert channel")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	channel, err := s.store.GetAlertChannel(r.Context(), p.WorkspaceID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "alert channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load alert channel")
		return
	}
	if s.alerts == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "alert routing is not configured"})
		return
	}
	if err := s.alerts.TestChannel(r.Context(), p.WorkspaceID, *channel, s.baseURL); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": netutil.RedactURLError(err).Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListAlertEvents(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	limit, ok := parseLimitParam(r, 100, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	events, err := s.store.ListAlertEvents(r.Context(), p.WorkspaceID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list alert events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": nonNil(events)})
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	policy, err := s.store.GetPolicy(r.Context(), p.WorkspaceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fallback := models.DefaultPolicy(p.WorkspaceID)
			writeJSON(w, http.StatusOK, map[string]any{"policy": fallback})
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	if policy.RuntimeAllowlist == nil {
		policy.RuntimeAllowlist = []string{}
	}
	if policy.CanaryPaths == nil {
		policy.CanaryPaths = []string{}
	}
	if policy.FapolicydPolicy == "" {
		policy.FapolicydPolicy = models.FapolicydPolicyAuto
	}
	if policy.DefaultAlertSeverity == "" {
		policy.DefaultAlertSeverity = models.SeverityHigh
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy})
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		MinAlertSeverity     *string   `json:"min_alert_severity"`
		DefaultAlertSeverity *string   `json:"default_alert_severity"`
		AlertCooldownMinutes *int      `json:"alert_cooldown_minutes"`
		CertWarnDays         *int      `json:"cert_warn_days"`
		CertHighDays         *int      `json:"cert_high_days"`
		HeartbeatOfflineMins *int      `json:"heartbeat_offline_mins"`
		EnableOSV            *bool     `json:"enable_osv"`
		FedRAMPMode          *bool     `json:"fedramp_mode"`
		ComplianceBaseline   *string   `json:"compliance_baseline"`
		FapolicydPolicy      *string   `json:"fapolicyd_policy"`
		RuntimeAllowlist     *[]string `json:"runtime_allowlist"`
		DefaultTriagePrompt  *string   `json:"default_triage_prompt"`
		CanaryPaths          *[]string `json:"canary_paths"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	policy, err := s.store.GetPolicy(ctx, p.WorkspaceID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to load policy")
			return
		}
		fallback := models.DefaultPolicy(p.WorkspaceID)
		policy = &fallback
	}
	previousPolicy := *policy
	if req.MinAlertSeverity != nil {
		severity := models.Severity(strings.ToLower(strings.TrimSpace(*req.MinAlertSeverity)))
		if !validSeverity(severity) {
			writeError(w, http.StatusBadRequest, "invalid minimum alert severity")
			return
		}
		policy.MinAlertSeverity = severity
	}
	if req.DefaultAlertSeverity != nil {
		severity := models.Severity(strings.ToLower(strings.TrimSpace(*req.DefaultAlertSeverity)))
		if !models.ValidAlertSeverity(severity) {
			writeError(w, http.StatusBadRequest, "invalid default_alert_severity")
			return
		}
		policy.DefaultAlertSeverity = severity
	}
	if req.AlertCooldownMinutes != nil {
		if *req.AlertCooldownMinutes < 0 {
			writeError(w, http.StatusBadRequest, "alert_cooldown_minutes must be zero or greater")
			return
		}
		policy.AlertCooldownMinutes = *req.AlertCooldownMinutes
	}
	if req.CertWarnDays != nil {
		if *req.CertWarnDays < 0 {
			writeError(w, http.StatusBadRequest, "cert_warn_days must be zero or greater")
			return
		}
		policy.CertWarnDays = *req.CertWarnDays
	}
	if req.CertHighDays != nil {
		if *req.CertHighDays < 0 {
			writeError(w, http.StatusBadRequest, "cert_high_days must be zero or greater")
			return
		}
		policy.CertHighDays = *req.CertHighDays
	}
	if req.HeartbeatOfflineMins != nil {
		if *req.HeartbeatOfflineMins < 0 {
			writeError(w, http.StatusBadRequest, "heartbeat_offline_mins must be zero or greater")
			return
		}
		policy.HeartbeatOfflineMins = *req.HeartbeatOfflineMins
	}
	if req.EnableOSV != nil {
		policy.EnableOSV = *req.EnableOSV
	}
	complianceChanged := false
	if req.FedRAMPMode != nil && policy.FedRAMPMode != *req.FedRAMPMode {
		policy.FedRAMPMode = *req.FedRAMPMode
		complianceChanged = true
	}
	if req.ComplianceBaseline != nil {
		baseline := strings.ToLower(strings.TrimSpace(*req.ComplianceBaseline))
		if !models.ValidComplianceBaseline(baseline) {
			writeError(w, http.StatusBadRequest, "invalid compliance baseline")
			return
		}
		if policy.ComplianceBaseline != baseline {
			policy.ComplianceBaseline = baseline
			complianceChanged = true
		}
	}
	if req.FapolicydPolicy != nil {
		fapolicydPolicy := strings.ToLower(strings.TrimSpace(*req.FapolicydPolicy))
		if !models.ValidFapolicydPolicy(fapolicydPolicy) {
			writeError(w, http.StatusBadRequest, "invalid fapolicyd_policy")
			return
		}
		if policy.FapolicydPolicy != fapolicydPolicy {
			policy.FapolicydPolicy = fapolicydPolicy
			complianceChanged = true
		}
	}
	if req.RuntimeAllowlist != nil {
		seen := make(map[string]struct{}, len(*req.RuntimeAllowlist))
		allowlist := make([]string, 0, len(*req.RuntimeAllowlist))
		for _, entry := range *req.RuntimeAllowlist {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			key := strings.ToLower(entry)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			allowlist = append(allowlist, entry)
		}
		policy.RuntimeAllowlist = allowlist
	}
	if req.DefaultTriagePrompt != nil {
		policy.DefaultTriagePrompt = strings.TrimSpace(*req.DefaultTriagePrompt)
	}
	if req.CanaryPaths != nil {
		policy.CanaryPaths = ebpf.NormalizeCanaryPaths(*req.CanaryPaths)
	}
	if policy.FapolicydPolicy == "" {
		policy.FapolicydPolicy = models.FapolicydPolicyAuto
	}
	if policy.DefaultAlertSeverity == "" {
		policy.DefaultAlertSeverity = models.SeverityHigh
	}
	policy.WorkspaceID = p.WorkspaceID
	policy.UpdatedAt = time.Now().UTC()
	if err := s.store.UpsertPolicy(ctx, *policy); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save policy")
		return
	}
	if complianceChanged {
		if err := s.reconcileCompliancePolicy(ctx, p.WorkspaceID, *policy); err != nil {
			_ = s.store.UpsertPolicy(ctx, previousPolicy)
			writeError(w, http.StatusInternalServerError, "unable to reconcile compliance policy")
			return
		}
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "policy.update", "policy", p.WorkspaceID, "success", "updated workspace policy")
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy})
}

// reconcileCompliancePolicy re-evaluates compliance findings on each host's latest snapshot without touching CVEs or making network calls.
func (s *Server) reconcileCompliancePolicy(ctx context.Context, workspaceID string, policy models.Policy) error {
	hosts, err := s.store.ListHosts(ctx, workspaceID)
	if err != nil {
		return err
	}
	suppressions, err := s.store.ListSuppressions(ctx, workspaceID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, host := range hosts {
		snap, err := s.store.GetLatestSnapshot(ctx, workspaceID, host.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if snap == nil || snap.Facts.Compliance == nil {
			continue
		}
		existing, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: host.ID})
		if err != nil {
			return err
		}
		merged := make([]models.Finding, 0, len(existing)+9)
		for _, finding := range existing {
			if finding.Category == models.CategoryCompliance {
				continue
			}
			if finding.Status != models.FindingStatusOpen && finding.Status != models.FindingStatusSuppressed {
				continue
			}
			merged = append(merged, finding)
		}
		merged = append(merged, analyzer.EvaluateComplianceFindings(workspaceID, host, *snap, policy, suppressions)...)
		_, _, err = s.store.CommitHostAnalysisIfRevision(ctx, workspaceID, host.ID, host.Revision, merged, nil, now)
		if errors.Is(err, store.ErrStaleRevision) {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	keys, err := s.store.ListAPIKeys(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list API keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"api_keys": nonNil(keys)})
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	targetScopes := req.Scopes
	if len(targetScopes) == 0 {
		targetScopes = []string{auth.ScopeRead}
	}
	if !callerCanGrantPermissions(p, models.PermissionsForScopes(targetScopes)) {
		writeError(w, http.StatusForbidden, "forbidden: cannot grant permissions you do not hold")
		return
	}
	key, raw, err := s.auth.CreateAPIKey(r.Context(), p.WorkspaceID, req.Name, req.Scopes, nil)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidName) || errors.Is(err, auth.ErrInvalidScope) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to create API key")
		return
	}
	if key != nil {
		s.recordAudit(r.Context(), p.WorkspaceID, p, "key.create", "api_key", key.ID, "success", "created API key")
	}
	writeJSON(w, http.StatusCreated, map[string]any{"api_key": key, "raw_key": raw})
}

func (s *Server) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	keyID := r.PathValue("id")
	err := s.store.DeleteAPIKey(r.Context(), p.WorkspaceID, keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "API key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to delete API key")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "key.delete", "api_key", keyID, "success", "deleted API key")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func validChannelType(value models.AlertChannelType) bool {
	switch value {
	case models.AlertChannelDiscord, models.AlertChannelSlack, models.AlertChannelTelegram,
		models.AlertChannelEmail, models.AlertChannelPagerDuty, models.AlertChannelWebhook:
		return true
	}
	return false
}

func validSeverity(value models.Severity) bool {
	switch value {
	case models.SeverityCritical, models.SeverityHigh, models.SeverityMedium,
		models.SeverityLow, models.SeverityInfo:
		return true
	}
	return false
}
