package api

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

const (
	defaultBodyLimit  = 1 << 20
	snapshotBodyLimit = 4 << 20
)

type Options struct {
	Store                   store.Store
	Auth                    *auth.LocalAdminAuth
	Analyzer                *analyzer.Analyzer
	Triage                  *analyzer.TriageEngine
	Alerts                  *alerts.Router
	LogStore                logstore.LogStore
	BaseURL                 string
	AgentDownloadURL        string
	DemoMode                bool
	AirgapMode              bool
	DisableOSVNetwork       bool
	MCPHandler              http.Handler
	Wakeups                 *wakeups.Dispatcher
	RateLimit               *RateLimitConfig
	DisableRateLimit        bool
	OIDC                    *auth.OIDCClient
	OSVClient               *analyzer.OSVClient
	OfflineBundlePath       string
	EPSSSpikeThreshold      float64
	AdvisoryRefreshInterval time.Duration
	LogRetentionDays        int
	TLSMode                 string
	AgentBinaryDir          string
	AsyncMaxWorkers         int
	AsyncMaxPending         int
	AllowHTTPBootstrap      bool
}

type hostAnalysisState struct {
	snapshotID string
	status     string
	updatedAt  time.Time
}

const (
	analysisStatusPending  = "pending"
	analysisStatusComplete = "complete"
	analysisStatusError    = "error"

	analysisStateSweepThreshold = 1024
	analysisStateTerminalTTL    = 5 * time.Minute
)

type Server struct {
	store              store.Store
	auth               *auth.LocalAdminAuth
	analyzer           *analyzer.Analyzer
	triage             *analyzer.TriageEngine
	alerts             *alerts.Router
	logStore           logstore.LogStore
	baseURL            string
	agentDownloadURL   string
	demoMode           bool
	airgapMode         bool
	disableOSVNetwork  bool
	mcpHandler         http.Handler
	wakeups            *wakeups.Dispatcher
	behavioral         *ebpf.BehavioralEngine
	bgCtx              context.Context
	bgCancel           context.CancelFunc
	bgWG               sync.WaitGroup
	rateLimiter        *rateLimiter
	oidc               *auth.OIDCClient
	allowHTTPBootstrap bool

	osvClient               *analyzer.OSVClient
	offlineBundlePath       string
	epssSpikeThreshold      float64
	advisoryRefreshInterval time.Duration
	logRetentionDays        int
	reevalLocksMu           sync.Mutex
	reevalLocks             map[string]chan struct{}
	hostWriteLocks          [64]chan struct{}
	tlsMode                 string
	agentBinaryDir          string
	asyncQueueMu            sync.Mutex
	asyncPending            map[string]asyncSnapshotJob
	asyncOrder              []string
	asyncRunning            int
	asyncMaxWorkers         int
	asyncMaxPending         int
	analysisMu              sync.RWMutex
	analysisStates          map[string]hostAnalysisState

	oidcMu     sync.Mutex
	oidcUsedTx map[string]time.Time
}

func NewServer(opts Options) *Server {
	an := opts.Analyzer
	if an == nil {
		an = analyzer.New(nil)
	}
	tlsMode := strings.ToLower(strings.TrimSpace(opts.TLSMode))
	if tlsMode == "" {
		tlsMode = "off"
	}
	triage := opts.Triage
	if triage == nil {
		if opts.AirgapMode {
			triageOpts := analyzer.TriageOptions{OfflineOnly: true}
			if opts.DemoMode {
				triageOpts.DemoFixtures = analyzer.DefaultDemoAdvisories()
			}
			triage = analyzer.NewTriageEngine(triageOpts)
		} else if opts.DemoMode {
			triage = analyzer.NewTriageEngine(analyzer.TriageOptions{
				DemoFixtures: analyzer.DefaultDemoAdvisories(),
				OfflineOnly:  true,
			})
		} else {
			triage = analyzer.NewTriageEngine(analyzer.TriageOptions{OSV: analyzer.NewOSVClient("", nil)})
		}
	}
	asyncMaxWorkers := opts.AsyncMaxWorkers
	if asyncMaxWorkers <= 0 {
		asyncMaxWorkers = 4
	}
	asyncMaxPending := opts.AsyncMaxPending
	if asyncMaxPending <= 0 {
		asyncMaxPending = 128
	}
	s := &Server{
		store:              opts.Store,
		auth:               opts.Auth,
		analyzer:           an,
		triage:             triage,
		alerts:             opts.Alerts,
		logStore:           opts.LogStore,
		baseURL:            opts.BaseURL,
		agentDownloadURL:   opts.AgentDownloadURL,
		demoMode:           opts.DemoMode,
		airgapMode:         opts.AirgapMode,
		disableOSVNetwork:  opts.DisableOSVNetwork,
		mcpHandler:         opts.MCPHandler,
		wakeups:            opts.Wakeups,
		behavioral:         ebpf.NewBehavioralEngine(),
		oidc:               opts.OIDC,
		allowHTTPBootstrap: opts.AllowHTTPBootstrap,

		osvClient:               opts.OSVClient,
		offlineBundlePath:       strings.TrimSpace(opts.OfflineBundlePath),
		epssSpikeThreshold:      opts.EPSSSpikeThreshold,
		advisoryRefreshInterval: opts.AdvisoryRefreshInterval,
		logRetentionDays:        max(opts.LogRetentionDays, 0),
		tlsMode:                 tlsMode,
		agentBinaryDir:          strings.TrimSpace(opts.AgentBinaryDir),
		asyncPending:            make(map[string]asyncSnapshotJob),
		asyncMaxWorkers:         asyncMaxWorkers,
		asyncMaxPending:         asyncMaxPending,
		analysisStates:          make(map[string]hostAnalysisState),
	}
	s.bgCtx, s.bgCancel = context.WithCancel(context.Background())
	if s.epssSpikeThreshold <= 0 {
		s.epssSpikeThreshold = 0.20
	}
	for i := range s.hostWriteLocks {
		s.hostWriteLocks[i] = make(chan struct{}, 1)
	}
	if !opts.DisableRateLimit {
		cfg := DefaultRateLimitConfig()
		if opts.RateLimit != nil {
			cfg = opts.RateLimit.withDefaults()
		}
		if cfg.Enabled {
			s.rateLimiter = newRateLimiter(cfg)
			s.rateLimiter.principalKey = s.rateLimitPrincipal
		}
	}
	return s
}

// rateLimitPrincipal resolves verified credentials via cheap HMAC/indexed lookups only.
func (s *Server) rateLimitPrincipal(r *http.Request) string {
	if s.auth == nil {
		return ""
	}
	switch classifyRateLimitTier(r) {
	case "agent":
		if r.Header.Get("Authorization") == "" {
			return ""
		}
		if p, err := s.auth.AuthenticateAgentRequest(r); err == nil && p != nil && p.HostID != "" {
			return "agt:" + p.HostID
		}
	case "api":
		_, hasBearer := r.Header["Authorization"]
		_, cookieErr := r.Cookie(auth.SessionCookieName)
		if !hasBearer && cookieErr != nil {
			return ""
		}
		if p, err := s.auth.AuthenticateRequest(r); err == nil && p != nil && p.ID != "" {
			return "usr:" + p.ID
		}
	}
	return ""
}

// WaitBackground blocks until queued background work (wakeups and async analysis) finishes.
func (s *Server) WaitBackground() {
	s.bgWG.Wait()
}

// WaitBackgroundTimeout waits up to d for background work to drain, canceling it on timeout.
func (s *Server) WaitBackgroundTimeout(d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		s.bgWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		s.bgCancel()
		return false
	}
}

func analysisKey(workspaceID, hostID string) string {
	return workspaceID + "\x00" + hostID
}

func (s *Server) setAnalysisState(workspaceID, hostID, snapshotID, status string) {
	now := time.Now()
	s.analysisMu.Lock()
	s.analysisStates[analysisKey(workspaceID, hostID)] = hostAnalysisState{snapshotID: snapshotID, status: status, updatedAt: now}
	s.sweepAnalysisStatesLocked(now)
	s.analysisMu.Unlock()
}

// finishAnalysisState only updates when the in-flight snapshot still owns the state.
func (s *Server) finishAnalysisState(workspaceID, hostID, snapshotID, status string) {
	now := time.Now()
	s.analysisMu.Lock()
	key := analysisKey(workspaceID, hostID)
	if state, ok := s.analysisStates[key]; ok && state.snapshotID == snapshotID {
		state.status = status
		state.updatedAt = now
		s.analysisStates[key] = state
	}
	s.sweepAnalysisStatesLocked(now)
	s.analysisMu.Unlock()
}

func (s *Server) deleteAnalysisState(workspaceID, hostID string) {
	key := analysisKey(workspaceID, hostID)
	s.analysisMu.Lock()
	delete(s.analysisStates, key)
	s.analysisMu.Unlock()
	s.asyncQueueMu.Lock()
	delete(s.asyncPending, key)
	s.asyncQueueMu.Unlock()
}

// sweepAnalysisStatesLocked bounds memory by dropping stale terminal entries under churn.
func (s *Server) sweepAnalysisStatesLocked(now time.Time) {
	if len(s.analysisStates) <= analysisStateSweepThreshold {
		return
	}
	cutoff := now.Add(-analysisStateTerminalTTL)
	for key, state := range s.analysisStates {
		if state.status == analysisStatusPending {
			continue
		}
		if state.updatedAt.Before(cutoff) {
			delete(s.analysisStates, key)
		}
	}
}

// AnalysisPendingCount counts pending hosts; a non-nil hostIDs slice narrows the scope.
func (s *Server) AnalysisPendingCount(workspaceID string, hostIDs []string) int {
	s.analysisMu.RLock()
	defer s.analysisMu.RUnlock()
	count := 0
	if hostIDs != nil {
		for _, hostID := range hostIDs {
			if state, ok := s.analysisStates[analysisKey(workspaceID, hostID)]; ok && state.status == analysisStatusPending {
				count++
			}
		}
		return count
	}
	prefix := workspaceID + "\x00"
	for key, state := range s.analysisStates {
		if state.status == analysisStatusPending && strings.HasPrefix(key, prefix) {
			count++
		}
	}
	return count
}

// HostAnalysisStatus returns pending, complete, error, or "" when unknown.
func (s *Server) HostAnalysisStatus(workspaceID, hostID string) string {
	s.analysisMu.RLock()
	defer s.analysisMu.RUnlock()
	return s.analysisStates[analysisKey(workspaceID, hostID)].status
}

func (s *Server) dispatchWakeupsAsync(workspaceID string, host models.Host, findings []models.Finding, baseURL string) {
	if s.wakeups == nil || len(findings) == 0 {
		return
	}
	copied := append([]models.Finding(nil), findings...)
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		ctx, cancel := context.WithTimeout(s.bgCtx, 10*time.Second)
		defer cancel()
		s.wakeups.DispatchFindings(ctx, workspaceID, host, copied, baseURL)
	}()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /install.sh", s.handleInstallScript)
	mux.HandleFunc("GET /agent/{file}", s.handleAgentBinary)
	mux.HandleFunc("GET /agent/", s.handleAPINotFound)
	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)

	mux.HandleFunc("POST /api/v1/ingest/enroll", s.handleIngestEnroll)
	mux.HandleFunc("POST /api/v1/agents/pair/start", s.handlePairStart)
	mux.HandleFunc("POST /api/v1/agents/pair/poll", s.handlePairPoll)
	mux.HandleFunc("POST /api/v1/ingest/heartbeat", s.withAgent(s.handleIngestHeartbeat))
	mux.HandleFunc("POST /api/v1/ingest/snapshot", s.withAgent(s.handleIngestSnapshot))
	mux.HandleFunc("POST /api/v1/agent/logs", s.withAgent(s.handleAgentLogs))
	mux.HandleFunc("POST /api/v1/agent/runtime", s.withAgent(s.handleAgentRuntime))

	mux.HandleFunc("GET /api/v1/auth/me", s.withPerm("", s.handleAuthMe))
	mux.HandleFunc("GET /api/v1/overview", s.withPerm(models.PermHostsRead, s.handleOverview))
	mux.HandleFunc("GET /api/v1/hosts", s.withPerm(models.PermHostsRead, s.handleListHosts))
	mux.HandleFunc("GET /api/v1/hosts/{id}", s.withPerm(models.PermHostsRead, s.handleHostDetail))
	mux.HandleFunc("GET /api/v1/hosts/{id}/tags", s.withPerm(models.PermHostsRead, s.handleGetHostTags))
	mux.HandleFunc("PUT /api/v1/hosts/{id}/tags", s.withPerm(models.PermHostsEnroll, s.handlePutHostTags))
	mux.HandleFunc("PATCH /api/v1/hosts/{id}/tags", s.withPerm(models.PermHostsEnroll, s.handlePatchHostTags))
	mux.HandleFunc("DELETE /api/v1/hosts/{id}/tags/{key...}", s.withPerm(models.PermHostsEnroll, s.handleDeleteHostTag))
	mux.HandleFunc("GET /api/v1/hosts/{id}/drift", s.withPerm(models.PermHostsRead, s.handleHostDrift))
	mux.HandleFunc("DELETE /api/v1/hosts/{id}", s.withPerm(models.PermHostsDelete, s.handleDeleteHost))
	mux.HandleFunc("POST /api/v1/hosts/{id}/move", s.withPerm(models.PermHostsMove, s.handleMoveHost))
	mux.HandleFunc("GET /api/v1/attack-surface", s.withPerm(models.PermHostsRead, s.handleAttackSurface))
	mux.HandleFunc("GET /api/v1/attack-paths", s.withPerm(models.PermFindingsRead, s.handleAttackPaths))
	mux.HandleFunc("GET /api/v1/hosts/{id}/risk-graph", s.withPerm(models.PermHostsRead, s.handleHostRiskGraph))
	mux.HandleFunc("POST /api/v1/advisories/refresh", s.withPerm(models.PermCompliancePolicy, s.handleAdvisoriesRefresh))
	mux.HandleFunc("GET /api/v1/findings", s.withPerm(models.PermFindingsRead, s.handleListFindings))
	mux.HandleFunc("GET /api/v1/logs", s.withPerm(models.PermLogsRead, s.handleQueryLogs))
	mux.HandleFunc("GET /api/v1/audit", s.withPerm(models.PermLogsRead, s.handleQueryAudit))
	mux.HandleFunc("GET /api/v1/crypto", s.withAnyPerm([]string{models.PermComplianceRead, models.PermHostsRead}, s.handleCryptoPosture))
	mux.HandleFunc("GET /api/v1/fim", s.withPerm(models.PermFIMRead, s.handleFIMStatus))
	mux.HandleFunc("GET /api/v1/runtime/summary", s.withPerm(models.PermRuntimeRead, s.handleRuntimeSummary))
	mux.HandleFunc("GET /api/v1/runtime/events", s.withPerm(models.PermRuntimeRead, s.handleRuntimeEvents))
	mux.HandleFunc("GET /api/v1/inventory", s.withPerm(models.PermHostsRead, s.handleInventory))
	mux.HandleFunc("POST /api/v1/triage", s.withPerm(models.PermFindingsRead, s.handleTriage))
	mux.HandleFunc("GET /api/v1/trends", s.withPerm(models.PermHostsRead, s.handleTrends))
	mux.HandleFunc("POST /api/v1/findings/suppress", s.withPerm(models.PermFindingsSuppress, s.handleSuppressFinding))
	mux.HandleFunc("POST /api/v1/findings/unsuppress", s.withPerm(models.PermFindingsSuppress, s.handleUnsuppressFinding))
	mux.HandleFunc("GET /api/v1/enrollment-tokens", s.withPerm(models.PermHostsEnroll, s.handleListEnrollmentTokens))
	mux.HandleFunc("POST /api/v1/enrollment-tokens", s.withPerm(models.PermHostsEnroll, s.handleCreateEnrollmentToken))
	mux.HandleFunc("GET /api/v1/pairings", s.withPerm(models.PermHostsEnroll, s.handleListPairings))
	mux.HandleFunc("POST /api/v1/pairings/{code}/approve", s.withPerm(models.PermHostsEnroll, s.handleApprovePairing))
	mux.HandleFunc("POST /api/v1/pairings/{code}/reject", s.withPerm(models.PermHostsEnroll, s.handleRejectPairing))
	mux.HandleFunc("GET /api/v1/wakeups", s.withPerm(models.PermAlertsRead, s.handleListWakeups))
	mux.HandleFunc("POST /api/v1/wakeups", s.withPerm(models.PermAlertsWrite, s.handleUpsertWakeup))
	mux.HandleFunc("PUT /api/v1/wakeups/{id}", s.withPerm(models.PermAlertsWrite, s.handleUpdateWakeup))
	mux.HandleFunc("PATCH /api/v1/wakeups/{id}", s.withPerm(models.PermAlertsWrite, s.handleUpdateWakeup))
	mux.HandleFunc("DELETE /api/v1/wakeups/{id}", s.withPerm(models.PermAlertsWrite, s.handleDeleteWakeup))
	mux.HandleFunc("POST /api/v1/wakeups/{id}/test", s.withPerm(models.PermAlertsWrite, s.handleTestWakeup))
	mux.HandleFunc("GET /api/v1/wakeups/events", s.withPerm(models.PermAlertsRead, s.handleListWakeupEvents))
	mux.HandleFunc("GET /api/v1/alert-channels", s.withPerm(models.PermAlertsRead, s.handleListAlertChannels))
	mux.HandleFunc("POST /api/v1/alert-channels", s.withPerm(models.PermAlertsWrite, s.handleUpsertAlertChannel))
	mux.HandleFunc("DELETE /api/v1/alert-channels/{id}", s.withPerm(models.PermAlertsWrite, s.handleDeleteAlertChannel))
	mux.HandleFunc("POST /api/v1/alert-channels/{id}/test", s.withPerm(models.PermAlertsWrite, s.handleTestAlertChannel))
	mux.HandleFunc("GET /api/v1/alert-events", s.withPerm(models.PermAlertsRead, s.handleListAlertEvents))
	mux.HandleFunc("GET /api/v1/policy", s.withPerm(models.PermComplianceRead, s.handleGetPolicy))
	mux.HandleFunc("PUT /api/v1/policy", s.withPerm(models.PermCompliancePolicy, s.handleUpdatePolicy))
	mux.HandleFunc("GET /api/v1/compliance", s.withPerm(models.PermComplianceRead, s.handleComplianceSummary))
	mux.HandleFunc("GET /api/v1/compliance/summary", s.withPerm(models.PermComplianceRead, s.handleComplianceSummary))
	mux.HandleFunc("GET /api/v1/compliance/poam.csv", s.withPerm(models.PermComplianceExport, s.handleCompliancePOAMCSV))
	mux.HandleFunc("GET /api/v1/compliance/oscal.json", s.withPerm(models.PermComplianceExport, s.handleComplianceOSCAL))
	mux.HandleFunc("GET /api/v1/api-keys", s.withPerm(models.PermKeysManage, s.handleListAPIKeys))
	mux.HandleFunc("POST /api/v1/api-keys", s.withPerm(models.PermKeysManage, s.handleCreateAPIKey))
	mux.HandleFunc("DELETE /api/v1/api-keys/{id}", s.withPerm(models.PermKeysManage, s.handleDeleteAPIKey))

	mux.HandleFunc("GET /api/v1/workspaces", s.withPerm("", s.handleListWorkspaces))
	mux.HandleFunc("POST /api/v1/workspaces", s.withPerm(models.PermWorkspaceManage, s.handleCreateWorkspace))
	mux.HandleFunc("DELETE /api/v1/workspaces/{id}", s.withPerm("", s.handleDeleteWorkspace))
	mux.HandleFunc("GET /api/v1/roles", s.withPerm(models.PermMembersRead, s.handleListRoles))
	mux.HandleFunc("POST /api/v1/roles", s.withPerm(models.PermRolesManage, s.handleCreateRole))
	mux.HandleFunc("PATCH /api/v1/roles/{id}", s.withPerm(models.PermRolesManage, s.handleUpdateRole))
	mux.HandleFunc("DELETE /api/v1/roles/{id}", s.withPerm(models.PermRolesManage, s.handleDeleteRole))
	mux.HandleFunc("GET /api/v1/members", s.withPerm(models.PermMembersRead, s.handleListMembers))
	mux.HandleFunc("PATCH /api/v1/members/{user_id}", s.withPerm(models.PermMembersManage, s.handleUpdateMember))
	mux.HandleFunc("DELETE /api/v1/members/{user_id}", s.withPerm(models.PermMembersManage, s.handleDeleteMember))
	mux.HandleFunc("GET /api/v1/invites", s.withPerm(models.PermMembersManage, s.handleListInvites))
	mux.HandleFunc("POST /api/v1/invites", s.withPerm(models.PermMembersManage, s.handleCreateInvite))
	mux.HandleFunc("DELETE /api/v1/invites/{id}", s.withPerm(models.PermMembersManage, s.handleDeleteInvite))
	mux.HandleFunc("POST /api/v1/invites/accept", s.handleAcceptInvite)

	s.registerOAuthRoutes(mux)

	if s.mcpHandler != nil {
		mux.Handle("/mcp", s.mcpHandler)
		mux.Handle("/mcp/", s.mcpHandler)
	}
	mux.HandleFunc("/api", s.handleAPINotFound)
	mux.HandleFunc("/api/", s.handleAPINotFound)
	mux.HandleFunc("/", s.handleRoot)
	return s.rateLimitMiddleware(mux)
}

type userHandler func(http.ResponseWriter, *http.Request, *auth.Principal)

func (s *Server) withPerm(perm string, next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.auth.AuthenticateRequest(r)
		if err != nil {
			if errors.Is(err, auth.ErrForbidden) {
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if perm != "" && !p.HasPermission(perm) {
			writeError(w, http.StatusForbidden, "forbidden: missing permission "+perm)
			return
		}
		next(w, r, p)
	}
}

func (s *Server) withAnyPerm(perms []string, next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.auth.AuthenticateRequest(r)
		if err != nil {
			if errors.Is(err, auth.ErrForbidden) {
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		allowed := false
		for _, perm := range perms {
			if perm == "" || p.HasPermission(perm) {
				allowed = true
				break
			}
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "forbidden: missing required permission")
			return
		}
		next(w, r, p)
	}
}

func (s *Server) effectiveBaseURL(r *http.Request) string {
	if base := strings.TrimRight(strings.TrimSpace(s.baseURL), "/"); base != "" {
		return base
	}
	scheme := s.requestScheme(r)
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "localhost"
	}
	return scheme + "://" + host
}

func (s *Server) withAgent(next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.auth.AuthenticateAgentRequest(r)
		if err != nil || p.Kind != auth.PrincipalAgent {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r, p)
	}
}

func (s *Server) handleAPINotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not found")
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	endpoints := map[string]string{
		"health":  "/api/v1/health",
		"api":     "/api/v1",
		"mcp":     "/mcp",
		"install": "/install.sh",
		"oauth":   "/.well-known/oauth-authorization-server",
	}
	response := map[string]any{
		"name":               "vulnfrog-server",
		"version":            version.Version,
		"mode":               "headless",
		"fips_build":         version.IsFIPS(),
		"endpoints":          endpoints,
		"docs":               "https://github.com/lilfrogdev/vulnfrog",
		"oidc_enabled":       s.oidc != nil,
		"log_retention_days": s.logRetentionDays,
	}
	if s.oidc != nil {
		endpoints["oidc_login"] = "/auth/oidc/login"
		response["oidc_display_name"] = s.oidc.DisplayName()
	}
	writeJSON(w, http.StatusOK, response)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return json.NewDecoder(r.Body).Decode(dst)
}

func decodeOptionalBody(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

// parseLimitParam reads ?limit with a default and upper bound; invalid values report ok=false.
func parseLimitParam(r *http.Request, fallback, max int) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return fallback, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, false
	}
	if n > max {
		n = max
	}
	return n, true
}

// acquireHostWriteLock serializes snapshot ingest and advisory write-back per host.
func (s *Server) acquireHostWriteLock(ctx context.Context, workspaceID, hostID string) (func(), error) {
	h := fnv.New32a()
	_, _ = h.Write([]byte(workspaceID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(hostID))
	slot := s.hostWriteLocks[h.Sum32()%uint32(len(s.hostWriteLocks))]
	if slot == nil {
		return func() {}, nil
	}
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
