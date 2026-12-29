package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"

	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/keylock"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/service"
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
	ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
	defer cancel()
	_, payload := s.evaluateHealth(ctx, false)
	payload["status"] = "ok"
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ready, payload := s.evaluateHealth(r.Context(), true)
	if !ready {
		payload["status"] = "not_ready"
		writeJSON(w, http.StatusServiceUnavailable, payload)
		return
	}
	payload["status"] = "ready"
	writeJSON(w, http.StatusOK, payload)
}

type healthSnapshot struct {
	at               time.Time
	jobs             models.AnalysisJobStats
	outbox           models.DeliveryOutboxStats
	jobsOK, outboxOK bool
}

func (s *Server) queueHealth(ctx context.Context, fresh bool) healthSnapshot {
	if !fresh {
		s.healthMu.Lock()
		cached := s.healthCache
		s.healthMu.Unlock()
		if time.Since(cached.at) < time.Second {
			return cached
		}
	}
	jobs, jerr := s.store.AnalysisJobStats(ctx, "", nil, time.Now().UTC())
	outbox, oerr := s.store.DeliveryOutboxStats(ctx, "")
	snap := healthSnapshot{at: time.Now(), jobsOK: jerr == nil, outboxOK: oerr == nil}
	if snap.jobsOK {
		snap.jobs = jobs
	}
	if snap.outboxOK {
		snap.outbox = outbox
	}
	if ctx.Err() == nil {
		s.healthMu.Lock()
		if !snap.at.Before(s.healthCache.at) {
			s.healthCache = snap
		}
		s.healthMu.Unlock()
	}
	return snap
}

func (s *Server) evaluateHealth(ctx context.Context, fresh bool) (bool, map[string]any) {
	var reasons []string
	var jobs models.AnalysisJobStats
	var outbox models.DeliveryOutboxStats
	dbOK := s.store != nil && s.store.Ping(ctx) == nil
	if !dbOK {
		reasons = append(reasons, "database unavailable")
	}
	if s.shuttingDown.Load() || (s.bgCtx != nil && s.bgCtx.Err() != nil) {
		reasons = append(reasons, "server shutting down")
	}
	if dbOK {
		snap := s.queueHealth(ctx, fresh)
		jobs, outbox = snap.jobs, snap.outbox
		if !snap.jobsOK {
			reasons = append(reasons, "analysis queue unavailable")
		} else if s.asyncMaxPending > 0 && jobs.Pending >= s.asyncMaxPending {
			reasons = append(reasons, "analysis queue saturated")
		}
		if !snap.outboxOK {
			reasons = append(reasons, "delivery outbox unavailable")
		}
	}
	uploadPending, uploadFailed := 0, 0
	if reporter, ok := s.logStore.(logstore.UploadBacklogReporter); ok {
		uploadPending, uploadFailed = reporter.UploadBacklog()
	}
	ready := len(reasons) == 0
	bs := s.snapshotBundleHealth(s.currentTime())
	adv := s.advisoryHealthWithBundle(bs)
	response := map[string]any{
		"version":             version.Version,
		"mode":                "headless",
		"fips_build":          version.IsFIPS(),
		"fips_enabled":        version.FIPSEnabled(),
		"fips_enforced":       version.FIPSEnforced(),
		"fips_module_version": version.FIPSModuleVersion(),
		"airgap_mode":         s.airgapMode,
		"log_driver":          s.logDriver(),
		"oidc_enabled":        s.oidc != nil,
		"log_retention_days":  s.logRetentionDays,
		"tls_mode":            s.tlsMode,
		"ready":               ready,
		"advisory_status":     adv.Status,
		"analysis_pending":    jobs.Pending + jobs.Running,
		"analysis_failed":     jobs.Failed,
		"outbox_pending":      outbox.Pending + outbox.Leased,
		"outbox_dead_letter":  outbox.DeadLetter,
		"log_upload_pending":  uploadPending,
		"log_upload_failed":   uploadFailed,
		"evidence_level":      service.ComputePipelineEvidenceLevel(ready, jobs, adv.Status, outbox.DeadLetter, uploadFailed),
	}
	if !ready {
		response["readiness_reasons"] = reasons
	}
	if jobs.OldestPendingSeconds > 0 {
		response["oldest_pending_seconds"] = jobs.OldestPendingSeconds
	}
	bundleLoaded := bs.loaded
	bundleVerified := bs.verified
	bundleKeyID := bs.keyID
	bundleSignedAt := bs.signedAt
	bundleExpiresAt := bs.expiresAt
	bundleExpired := bs.expired
	bundleConfigured := bs.configured
	if bundleConfigured || bundleLoaded {
		response["offline_bundle_verified"] = bundleVerified
		if bundleKeyID != "" {
			response["offline_bundle_key_id"] = bundleKeyID
		}
		if !bundleSignedAt.IsZero() {
			response["offline_bundle_signed_at"] = bundleSignedAt.UTC().Format(time.RFC3339)
		}
		if !bundleExpiresAt.IsZero() {
			response["offline_bundle_expires_at"] = bundleExpiresAt.UTC().Format(time.RFC3339)
		}
		if bs.hasMaxAge {
			response["offline_bundle_expired"] = bundleExpired
		}
	}
	if s.oidc != nil {
		response["oidc_display_name"] = s.oidc.DisplayName()
	}
	return ready, response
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

func (s *Server) enrichFindingsForWorkspace(ctx context.Context, workspaceID string, findings []models.Finding) error {
	policy, err := s.loadWorkspacePolicy(ctx, workspaceID)
	if err != nil {
		return err
	}
	analyzer.EnrichFindingsComplianceWithPolicy(findings, policy, s.currentTime(), s.isKEV)
	return nil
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
		BaseURL:              s.configuredBaseURL(),
		Version:              version.Version,
		OIDCEnabled:          s.oidc != nil,
	}
	if s.oidc != nil {
		resp.OIDCDisplayName = s.oidc.DisplayName()
		resp.DisablePasswordLogin = s.oidc.DisablePasswordLogin()
	}
	if p, err := s.userPrincipal(r); err == nil {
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
	if err := s.checkCrossOrigin(r); err != nil {
		writeError(w, http.StatusForbidden, "forbidden")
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
	token, err := s.auth.CreateSessionTokenContext(r.Context(), *user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to create session")
		return
	}
	if err := s.commitSessionCookie(w, r, token); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to replace session")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"user": userView{ID: user.ID, Email: user.Email, WorkspaceID: user.WorkspaceID, Role: user.Role},
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if rejectUnsafeAuthRequest(w, r) {
		return
	}
	if err := s.checkCrossOrigin(r); err != nil {
		writeError(w, http.StatusForbidden, "forbidden")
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
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden")
		case errors.Is(err, auth.ErrAuthBusy):
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusTooManyRequests, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "unable to log in")
		}
		return
	}
	if err := s.commitSessionCookie(w, r, token); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to replace session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": userView{ID: user.ID, Email: user.Email, WorkspaceID: user.WorkspaceID, Role: user.Role},
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if err := s.checkCrossOrigin(r); err != nil {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if cookie, err := r.Cookie(auth.SessionCookieName); err == nil && cookie.Value != "" {
		if err := s.auth.RevokeSessionToken(r.Context(), cookie.Value); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to revoke session")
			return
		}
	}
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
	overview, err := s.services.Fleet.GetOverview(ctx, p.WorkspaceID, p, tagFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load overview")
		return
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
	detail, err := s.services.Host.GetHostDetail(ctx, p.WorkspaceID, hostID, p)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}

	resp := HostDetailResponse{Host: detail.Host, LatestSnapshot: detail.LatestSnapshot, PreviousSnapshot: detail.PreviousSnapshot}
	if detail.Projection.CanReadFindings {
		resp.Findings = nonNil(detail.Findings)
	}
	if detail.Projection.CanReadAttackSurface {
		resp.AttackSurface = nonNil(detail.AttackSurface)
	}
	if detail.Projection.CanReadDrift {
		resp.Drift = nonNil(detail.Drift)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHostDrift(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	hostID := r.PathValue("id")
	drift, err := s.services.Host.GetHostDrift(ctx, p.WorkspaceID, hostID, p, 100)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "host not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list drift events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"drift": nonNil(drift)})
}

func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	hostID := r.PathValue("id")
	ctx := r.Context()
	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, hostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	err = s.store.DeleteHost(ctx, p.WorkspaceID, hostID)
	if err == nil && s.behavioral != nil {
		s.behavioral.ResetHost(hostID)
	}
	unlockHost()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to delete host")
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "host.delete", "host", hostID, "success", "deleted host")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAttackSurface(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	entries, err := s.services.Fleet.GetAttackSurface(r.Context(), p.WorkspaceID, p, service.AttackSurfaceFilter{
		HostID: query.Get("host_id"), Severity: models.Severity(strings.ToLower(strings.TrimSpace(query.Get("severity")))), Query: strings.ToLower(strings.TrimSpace(query.Get("q"))),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load attack surface")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": nonNil(entries)})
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
	findings, err := s.services.Finding.ListFindings(r.Context(), p.WorkspaceID, p, filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list findings")
		return
	}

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

func (s *Server) latestSnapshots(ctx context.Context, workspaceID string, hosts []models.Host) (map[string]*models.Snapshot, error) {
	if len(hosts) == 0 {
		return map[string]*models.Snapshot{}, nil
	}
	ids := make([]string, len(hosts))
	for i := range hosts {
		ids[i] = hosts[i].ID
	}
	return s.store.GetLatestSnapshots(ctx, workspaceID, ids)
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
	snapshots, err := s.latestSnapshots(ctx, p.WorkspaceID, hosts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load snapshots")
		return
	}
	proj := auth.HostDetailProjectionFor(p)
	inputs := make([]analyzer.TriageHostInput, 0, len(hosts))
	for _, host := range hosts {
		inputs = append(inputs, analyzer.TriageHostInput{
			Host:     host,
			Snapshot: auth.ProjectSnapshotForAnalysis(snapshots[host.ID], proj),
		})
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
	if projected := auth.ProjectTriageResponse(resp, proj); projected != nil {
		resp = projected
	}
	if s.metrics != nil {
		for _, host := range resp.Hosts {
			if host.Reachability != nil {
				s.metrics.IncReachability(string(host.Reachability.State))
			}
		}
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
	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	if err := notification.ValidateSuppressionRequest(policy, req.Reason, req.ExpiresHours); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.currentTime().UTC()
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
	event := s.buildAuditEvent(p.WorkspaceID, p, "finding.suppress", "finding", fingerprint, "success", "suppressed finding", false)
	event.Timestamp = now
	var normEvent models.SecurityLogEvent
	auditParams, err := s.prepareHostTokenGovernanceAudit(event, now, &normEvent)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to prepare audit event")
		return
	}
	auditRes, err := s.store.UpsertSuppressionWithAuditAtomic(ctx, store.SuppressionWithAuditParams{
		Suppression: sup,
		Audit:       auditParams,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save suppression")
		return
	}
	if err := s.recalculateFindingHosts(ctx, p.WorkspaceID, fingerprint, req.HostID); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to recalculate host posture")
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, normEvent, auditRes)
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
	now := s.currentTime().UTC()
	event := s.buildAuditEvent(p.WorkspaceID, p, "finding.unsuppress", "finding", fingerprint, "success", "removed finding suppression", false)
	event.Timestamp = now
	normEvent, auditParams, err := s.auditService().PrepareGovernanceAudit(event)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to prepare audit event")
		return
	}
	auditParams.Now = now
	auditRes, err := s.store.DeleteSuppressionWithAuditAtomic(ctx, store.DeleteSuppressionWithAuditParams{
		WorkspaceID: p.WorkspaceID,
		Fingerprint: fingerprint,
		Audit:       auditParams,
	})
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to remove suppression")
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, normEvent, auditRes)
	if err := s.recalculateFindingHosts(ctx, p.WorkspaceID, fingerprint, ""); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to recalculate host posture")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleResolveFinding(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	findingID := strings.TrimSpace(r.PathValue("id"))
	if findingID == "" {
		writeError(w, http.StatusBadRequest, "finding id is required")
		return
	}
	ctx := r.Context()
	f, err := s.store.GetFinding(ctx, p.WorkspaceID, findingID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load finding")
		return
	}
	if len(auth.FilterFindings([]models.Finding{*f}, auth.HostDetailProjectionFor(p))) == 0 {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if f.Category != models.CategoryLogs && f.Category != models.CategoryRuntime {
		writeError(w, http.StatusBadRequest, "only event-driven findings (logs, runtime) can be resolved manually; use suppress for posture findings")
		return
	}
	resolved, updatedHost, err := s.store.ResolveFinding(ctx, p.WorkspaceID, findingID, time.Now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "finding not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to resolve finding")
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "finding.resolve", "finding", findingID, "success", "resolved finding")
	resp := map[string]any{"ok": true, "finding": resolved}
	if updatedHost != nil && p.HasPermission(models.PermHostsRead) {
		resp["host"] = updatedHost
	}
	writeJSON(w, http.StatusOK, resp)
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
	err := s.store.RefreshHostPosture(ctx, workspaceID, hostID)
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
	serverURL := s.effectiveBaseURL(r)
	installCmd, err := curlInstallCmd(serverURL+"/install.sh", s.allowHTTPBootstrap)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
	command := fmt.Sprintf("export VULNFROG_ENROLL_TOKEN=%s && %s | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh", shellSingleQuote(raw), installCmd)
	pairCommand := fmt.Sprintf("%s | sudo sh -s -- --pair", installCmd)
	if p.WorkspaceID != "" {
		pairCommand += " --workspace " + shellSingleQuote(p.WorkspaceID)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":           token,
		"raw_token":       raw,
		"install_command": command,
		"pair_command":    pairCommand,
		"server_url":      s.configuredBaseURL(),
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

type alertChannelRequest struct {
	routeOptionsPatch
	ID              string              `json:"id"`
	Name            string              `json:"name"`
	Type            string              `json:"type"`
	Enabled         optionalField[bool] `json:"enabled"`
	MinSeverity     string              `json:"min_severity"`
	CooldownMinutes optionalField[int]  `json:"cooldown_minutes"`
	Config          map[string]string   `json:"config"`
}

func (s *Server) handleUpsertAlertChannel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.saveAlertChannel(w, r, p, "")
}

func (s *Server) handleUpdateAlertChannel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.saveAlertChannel(w, r, p, r.PathValue("id"))
}

func (s *Server) saveAlertChannel(w http.ResponseWriter, r *http.Request, p *auth.Principal, pathID string) {
	var req alertChannelRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	requestedID := strings.TrimSpace(req.ID)
	if pathID != "" {
		if requestedID != "" && requestedID != pathID {
			writeError(w, http.StatusBadRequest, "id mismatch")
			return
		}
		requestedID = pathID
	}
	var existing *models.AlertChannel
	if requestedID != "" {
		key := "alert_channel:" + p.WorkspaceID + ":" + requestedID
		defer LockRouteConfig(key)()
		defer s.routeConfigLocks.Lock(key)()
		loaded, err := s.store.GetAlertChannel(ctx, p.WorkspaceID, requestedID)
		switch {
		case err == nil:
			existing = loaded
		case !errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusInternalServerError, "unable to load alert channel")
			return
		case pathID != "":
			writeError(w, http.StatusNotFound, "alert channel not found")
			return
		}
	}
	now := time.Now().UTC()
	channel := models.AlertChannel{ID: requestedID, WorkspaceID: p.WorkspaceID, CreatedAt: now, UpdatedAt: now}
	if existing != nil {
		channel = *existing
		channel.WorkspaceID, channel.UpdatedAt = p.WorkspaceID, now
	}
	setIfNonZero(&channel.Name, strings.TrimSpace(req.Name))
	if channel.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	setIfNonZero(&channel.Type, models.AlertChannelType(strings.ToLower(strings.TrimSpace(req.Type))))
	if !validChannelType(channel.Type) {
		writeError(w, http.StatusBadRequest, "invalid channel type")
		return
	}
	if req.Enabled.Set {
		channel.Enabled = !req.Enabled.Null && req.Enabled.Value
	}
	if v := models.Severity(strings.ToLower(strings.TrimSpace(req.MinSeverity))); v != "" {
		if !validSeverity(v) {
			writeError(w, http.StatusBadRequest, "invalid minimum severity")
			return
		}
		channel.MinSeverity = v
	} else if channel.MinSeverity == "" {
		severity, err := s.defaultAlertSeverity(ctx, p.WorkspaceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load policy")
			return
		}
		channel.MinSeverity = severity
	}
	if req.Config != nil {
		channel.Config = req.Config
		if existing != nil {
			channel.Config = alerts.MergeMaskedConfig(req.Config, existing.Config)
		}
	} else if existing == nil {
		channel.Config = map[string]string{}
	}
	channel.RouteOptions = req.routeOptionsPatch.applyTo(channel.RouteOptions)
	if err := applyOptionalInt(&channel.CooldownMinutes, req.CooldownMinutes, notification.ValidateAlertCooldown); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, err := range []error{alerts.ValidateChannelConfig(string(channel.Type), channel.Config), notification.ValidateAlertRouteOptions(channel.Type, &channel.RouteOptions)} {
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if existing != nil && channel.Name == existing.Name && channel.Type == existing.Type && channel.Enabled == existing.Enabled && channel.MinSeverity == existing.MinSeverity && maps.Equal(channel.HostTags, existing.HostTags) && slices.Equal(channel.Categories, existing.Categories) && equalIntPtr(channel.TimeoutSeconds, existing.TimeoutSeconds) && channel.PayloadMode == existing.PayloadMode && equalIntPtr(channel.CooldownMinutes, existing.CooldownMinutes) && maps.Equal(channel.Config, existing.Config) {
		writeJSON(w, http.StatusOK, map[string]any{"channel": alerts.MaskChannelSecrets(*existing), "unchanged": true})
		return
	}
	if existing != nil {
		channel.ClearRouteOptions = !channel.RouteOptions.HasUpdate() && channel.CooldownMinutes == nil && (existing.RouteOptions.HasUpdate() || existing.CooldownMinutes != nil)
	}
	if channel.ID == "" {
		channel.ID = id.New("ach")
	}
	needsRecheck := existing != nil && channel.Enabled && (!existing.Enabled || channel.MinSeverity != existing.MinSeverity || !maps.Equal(channel.HostTags, existing.HostTags) || !slices.Equal(channel.Categories, existing.Categories))
	if needsRecheck {
		if err := s.stageRouteRecheckSweep(ctx, p.WorkspaceID, "", "alert_channel", channel.ID, "channel_route", alertRouteSig(channel)); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to schedule route recheck")
			return
		}
	}
	if err := s.store.UpsertAlertChannel(ctx, channel); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "alert channel id belongs to another workspace")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to save alert channel")
		return
	}
	if needsRecheck {
		s.wakeDeliveryOutboxWorkers()
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "alert.upsert", "alert_channel", channel.ID, "success", "saved alert channel")
	writeJSON(w, http.StatusOK, map[string]any{"channel": alerts.MaskChannelSecrets(channel)})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	channelID := r.PathValue("id")
	key := "alert_channel:" + p.WorkspaceID + ":" + channelID
	defer LockRouteConfig(key)()
	defer s.routeConfigLocks.Lock(key)()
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
	if err := s.alerts.TestChannel(r.Context(), p.WorkspaceID, *channel, s.configuredBaseURL()); err != nil {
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

type stormPolicyPatch struct {
	WindowSeconds *int `json:"window_seconds"`
	Threshold     *int `json:"threshold"`
	PauseSeconds  *int `json:"pause_seconds"`
}

type scanGatePolicyPatch struct {
	FailOn        *string                 `json:"fail_on"`
	FailOnKEV     *bool                   `json:"fail_on_kev"`
	FailOnUnknown *bool                   `json:"fail_on_unknown"`
	Exceptions    *[]models.ScanException `json:"exceptions"`
}

type slaPolicyPatch struct {
	KEV      *int `json:"kev"`
	Critical *int `json:"critical"`
	High     *int `json:"high"`
	Medium   *int `json:"medium"`
	Low      *int `json:"low"`
	DueSoon  *int `json:"due_soon"`
}

func applyOptionalInt(dst **int, f optionalField[int], validate func(*int) error) error {
	if !f.Set {
		return nil
	}
	*dst = nil
	if f.Null {
		return nil
	}
	v := f.Value
	if err := validate(&v); err != nil {
		return err
	}
	*dst = &v
	return nil
}

func equalIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		MinAlertSeverity             *string                            `json:"min_alert_severity"`
		DefaultAlertSeverity         *string                            `json:"default_alert_severity"`
		AlertCooldownMinutes         *int                               `json:"alert_cooldown_minutes"`
		CertWarnDays                 *int                               `json:"cert_warn_days"`
		CertHighDays                 *int                               `json:"cert_high_days"`
		HeartbeatOfflineMins         *int                               `json:"heartbeat_offline_mins"`
		EnableOSV                    *bool                              `json:"enable_osv"`
		FedRAMPMode                  *bool                              `json:"fedramp_mode"`
		ComplianceBaseline           *string                            `json:"compliance_baseline"`
		FapolicydPolicy              *string                            `json:"fapolicyd_policy"`
		RuntimeAllowlist             *[]string                          `json:"runtime_allowlist"`
		DefaultTriagePrompt          *string                            `json:"default_triage_prompt"`
		CanaryPaths                  *[]string                          `json:"canary_paths"`
		EnforceMinAlertSeverity      *bool                              `json:"enforce_min_alert_severity"`
		Storm                        optionalField[stormPolicyPatch]    `json:"storm"`
		ScanGate                     optionalField[scanGatePolicyPatch] `json:"scan_gate"`
		SLADays                      optionalField[slaPolicyPatch]      `json:"sla_days"`
		AdditionalSensitivePorts     optionalField[[]int]               `json:"additional_sensitive_ports"`
		SSHFailedThreshold           optionalField[int]                 `json:"ssh_failed_threshold"`
		SSHQuietHours                optionalField[int]                 `json:"ssh_quiet_hours"`
		RequireSuppressionReason     *bool                              `json:"require_suppression_reason"`
		MaxSuppressionHours          optionalField[int]                 `json:"max_suppression_hours"`
		NotificationMaxAttempts      optionalField[int]                 `json:"notification_max_attempts"`
		NotificationRetrySeconds     optionalField[int]                 `json:"notification_retry_seconds"`
		VerificationFreshnessMinutes optionalField[int]                 `json:"verification_freshness_minutes"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	key := "policy:" + p.WorkspaceID
	defer LockRouteConfig(key)()
	defer s.routeConfigLocks.Lock(key)()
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
	for _, item := range []struct {
		name string
		src  *int
		dst  *int
	}{
		{"alert_cooldown_minutes", req.AlertCooldownMinutes, &policy.AlertCooldownMinutes},
		{"cert_warn_days", req.CertWarnDays, &policy.CertWarnDays},
		{"cert_high_days", req.CertHighDays, &policy.CertHighDays},
		{"heartbeat_offline_mins", req.HeartbeatOfflineMins, &policy.HeartbeatOfflineMins},
	} {
		if item.src != nil {
			if *item.src < 0 {
				writeError(w, http.StatusBadRequest, item.name+" must be zero or greater")
				return
			}
			*item.dst = *item.src
		}
	}
	setIfSet(&policy.EnableOSV, req.EnableOSV)
	if req.FedRAMPMode != nil && policy.FedRAMPMode != *req.FedRAMPMode {
		policy.FedRAMPMode = *req.FedRAMPMode
	}
	if req.ComplianceBaseline != nil {
		baseline := strings.ToLower(strings.TrimSpace(*req.ComplianceBaseline))
		if !models.ValidComplianceBaseline(baseline) {
			writeError(w, http.StatusBadRequest, "invalid compliance baseline")
			return
		}
		policy.ComplianceBaseline = baseline
	}
	if req.FapolicydPolicy != nil {
		fapolicydPolicy := strings.ToLower(strings.TrimSpace(*req.FapolicydPolicy))
		if !models.ValidFapolicydPolicy(fapolicydPolicy) {
			writeError(w, http.StatusBadRequest, "invalid fapolicyd_policy")
			return
		}
		policy.FapolicydPolicy = fapolicydPolicy
	}
	if req.RuntimeAllowlist != nil {
		validated, err := ebpf.ValidateRuntimeAllowlist(*req.RuntimeAllowlist)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		policy.RuntimeAllowlist = validated
	}
	if req.DefaultTriagePrompt != nil {
		prompt := strings.TrimSpace(*req.DefaultTriagePrompt)
		if prompt != "" {
			if err := notification.ValidatePromptTemplate(prompt); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		policy.DefaultTriagePrompt = prompt
	}
	if req.CanaryPaths != nil {
		validated, err := ebpf.ValidateCanaryPaths(*req.CanaryPaths)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		policy.CanaryPaths = validated
	}
	setIfSet(&policy.EnforceMinAlertSeverity, req.EnforceMinAlertSeverity)
	if req.Storm.Set {
		if req.Storm.Null {
			policy.Storm = nil
		} else {
			merged := models.StormPolicy{WindowSeconds: notification.DefaultStormWindowSeconds, Threshold: notification.DefaultStormThreshold, PauseSeconds: notification.DefaultStormPauseSeconds}
			if policy.Storm != nil {
				merged = *policy.Storm
			}
			setIfSet(&merged.WindowSeconds, req.Storm.Value.WindowSeconds)
			setIfSet(&merged.Threshold, req.Storm.Value.Threshold)
			setIfSet(&merged.PauseSeconds, req.Storm.Value.PauseSeconds)
			if err := notification.ValidateStormPolicy(&merged); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			policy.Storm = &merged
		}
	}
	if req.ScanGate.Set {
		if req.ScanGate.Null {
			policy.ScanGate = nil
		} else {
			merged := notification.DefaultScanGatePolicy()
			if policy.ScanGate != nil {
				merged = *policy.ScanGate
			}
			patch := req.ScanGate.Value
			if patch.FailOn != nil {
				merged.FailOn = models.Severity(*patch.FailOn)
			}
			if patch.FailOnKEV != nil {
				merged.FailOnKEV = *patch.FailOnKEV
			}
			if patch.FailOnUnknown != nil {
				merged.FailOnUnknown = *patch.FailOnUnknown
			}
			if patch.Exceptions != nil {
				merged.Exceptions = append([]models.ScanException{}, (*patch.Exceptions)...)
			}
			validated, err := notification.ValidateScanGatePolicyWithOptions(&merged, s.currentTime(), patch.Exceptions != nil)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			policy.ScanGate = validated
		}
	}
	if req.SLADays.Set {
		if req.SLADays.Null {
			policy.SLADays = nil
		} else {
			merged := notification.DefaultSLAPolicy()
			if policy.SLADays != nil {
				merged = *policy.SLADays
			}
			patch := req.SLADays.Value
			setIfSet(&merged.KEV, patch.KEV)
			setIfSet(&merged.Critical, patch.Critical)
			setIfSet(&merged.High, patch.High)
			setIfSet(&merged.Medium, patch.Medium)
			setIfSet(&merged.Low, patch.Low)
			setIfSet(&merged.DueSoon, patch.DueSoon)
			if err := notification.ValidateSLAPolicy(&merged); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			policy.SLADays = &merged
		}
	}
	if req.AdditionalSensitivePorts.Set {
		if req.AdditionalSensitivePorts.Null {
			policy.AdditionalSensitivePorts = nil
		} else {
			ports, err := notification.ValidateAdditionalSensitivePorts(req.AdditionalSensitivePorts.Value)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			policy.AdditionalSensitivePorts = ports
		}
	}
	setIfSet(&policy.RequireSuppressionReason, req.RequireSuppressionReason)
	for _, check := range []error{
		applyOptionalInt(&policy.SSHFailedThreshold, req.SSHFailedThreshold, notification.ValidateSSHFailedThreshold),
		applyOptionalInt(&policy.SSHQuietHours, req.SSHQuietHours, notification.ValidateSSHQuietHours),
		applyOptionalInt(&policy.MaxSuppressionHours, req.MaxSuppressionHours, notification.ValidateMaxSuppressionHours),
		applyOptionalInt(&policy.NotificationMaxAttempts, req.NotificationMaxAttempts, notification.ValidateNotificationMaxAttempts),
		applyOptionalInt(&policy.NotificationRetrySeconds, req.NotificationRetrySeconds, notification.ValidateNotificationRetrySeconds),
		applyOptionalInt(&policy.VerificationFreshnessMinutes, req.VerificationFreshnessMinutes, notification.ValidateVerificationFreshnessMinutes),
	} {
		if check != nil {
			writeError(w, http.StatusBadRequest, check.Error())
			return
		}
	}
	if policy.FapolicydPolicy == "" {
		policy.FapolicydPolicy = models.FapolicydPolicyAuto
	}
	if policy.DefaultAlertSeverity == "" {
		policy.DefaultAlertSeverity = models.SeverityHigh
	}
	complianceChanged := notification.CompliancePolicyAffected(previousPolicy, *policy)
	policy.WorkspaceID = p.WorkspaceID
	policy.UpdatedAt = time.Now().UTC()
	floorChanged := previousPolicy.EnforceMinAlertSeverity != policy.EnforceMinAlertSeverity || previousPolicy.MinAlertSeverity != policy.MinAlertSeverity
	if floorChanged {
		if err := s.stageRouteRecheckSweep(ctx, p.WorkspaceID, "", "", "", "policy_floor", policyRouteSig(*policy)); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to schedule route recheck")
			return
		}
	}
	if err := s.store.UpsertPolicy(ctx, *policy); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save policy")
		return
	}
	if complianceChanged {
		if err := s.reconcileCompliancePolicy(ctx, p.WorkspaceID, *policy); err != nil {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = s.store.UpsertPolicy(rbCtx, previousPolicy)
			writeError(w, http.StatusInternalServerError, "unable to reconcile compliance policy")
			return
		}
	}
	if floorChanged {
		s.wakeDeliveryOutboxWorkers()
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "policy.update", "policy", p.WorkspaceID, "success", "updated workspace policy")
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy})
}

// reconcileCompliancePolicy re-evaluates compliance findings on each host's latest snapshot.
func (s *Server) reconcileCompliancePolicy(ctx context.Context, workspaceID string, policy models.Policy) error {
	_, err := service.ReconcileCompliancePolicy(ctx, s.store, workspaceID, policy, service.PolicyReconcileOptions{})
	return err
}

var sharedRouteConfigLocks keylock.Locker

func LockRouteConfig(key string) func()           { return sharedRouteConfigLocks.Lock(key) }
func AlertRouteSig(ch models.AlertChannel) string { return alertRouteSig(ch) }
func WakeupRouteSig(w models.AgentWakeup) string  { return wakeupRouteSig(w) }
func PolicyRouteSig(p models.Policy) string       { return policyRouteSig(p) }

func StageRouteRecheckSweep(ctx context.Context, st store.Store, workspaceID, hostID, targetKind, targetID, reason, expectedSig string) error {
	payloadJSON, _ := json.Marshal(cases.CaseOpenedOutboxPayload{HostID: hostID, RouteRecheck: true, TargetKind: targetKind, TargetID: targetID, ExpectedRouteSig: expectedSig})
	item := models.DeliveryOutboxItem{
		WorkspaceID: workspaceID, Kind: models.DeliveryKindCaseOpened,
		DedupeKey:   "route_recheck:" + reason + ":" + targetKind + ":" + targetID + ":" + hostID + ":" + id.New("rr"),
		PayloadJSON: string(payloadJSON), NextAttemptAt: time.Now().UTC(),
	}
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := st.EnqueueDelivery(save, item)
	return err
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
	var (
		key *models.APIKey
		raw string
		err error
	)
	if p.UserID != "" {
		key, raw, err = s.auth.CreateAPIKeyForUser(r.Context(), p.WorkspaceID, p.UserID, req.Name, req.Scopes, nil)
	} else {
		key, raw, err = s.auth.CreateAPIKey(r.Context(), p.WorkspaceID, req.Name, req.Scopes, nil)
	}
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

func curlInstallCmd(installURL string, allowHTTP bool) (string, error) {
	if strings.ContainsFunc(installURL, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", fmt.Errorf("invalid install URL")
	}
	u, err := url.Parse(installURL)
	if err != nil {
		return "", fmt.Errorf("invalid install URL: %w", err)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" || u.User != nil {
		return "", fmt.Errorf("invalid install URL")
	}
	quoted := shellSingleQuote(installURL)
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "curl -fsSL --proto '=https' --proto-redir '=https' " + quoted, nil
	case "http":
		if allowHTTP || netutil.IsLoopbackHost(host) {
			return "curl -fsSL --proto '=http,https' --proto-redir '=https' " + quoted, nil
		}
		return "", fmt.Errorf("refusing to generate install command for plaintext HTTP server URL")
	default:
		return "", fmt.Errorf("unsupported server URL scheme")
	}
}
