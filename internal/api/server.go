package api

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	defaultBodyLimit  = 1 << 20
	snapshotBodyLimit = 4 << 20
)

type Options struct {
	Store            store.Store
	Auth             *auth.LocalAdminAuth
	Analyzer         *analyzer.Analyzer
	Triage           *analyzer.TriageEngine
	Alerts           *alerts.Router
	LogStore         logstore.LogStore
	BaseURL          string
	AgentDownloadURL string
	DemoMode         bool
	AirgapMode       bool
	MCPHandler       http.Handler
	WebFS            fs.FS
}

type Server struct {
	store            store.Store
	auth             *auth.LocalAdminAuth
	analyzer         *analyzer.Analyzer
	triage           *analyzer.TriageEngine
	alerts           *alerts.Router
	logStore         logstore.LogStore
	baseURL          string
	agentDownloadURL string
	demoMode         bool
	airgapMode       bool
	mcpHandler       http.Handler
	webFS            fs.FS
	fileServer       http.Handler
}

func NewServer(opts Options) *Server {
	an := opts.Analyzer
	if an == nil {
		an = analyzer.New(nil)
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
	s := &Server{
		store:            opts.Store,
		auth:             opts.Auth,
		analyzer:         an,
		triage:           triage,
		alerts:           opts.Alerts,
		logStore:         opts.LogStore,
		baseURL:          opts.BaseURL,
		agentDownloadURL: opts.AgentDownloadURL,
		demoMode:         opts.DemoMode,
		airgapMode:       opts.AirgapMode,
		mcpHandler:       opts.MCPHandler,
		webFS:            opts.WebFS,
	}
	if opts.WebFS != nil {
		s.fileServer = http.FileServer(http.FS(opts.WebFS))
	}
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /install.sh", s.handleInstallScript)
	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)

	mux.HandleFunc("POST /api/v1/ingest/enroll", s.handleIngestEnroll)
	mux.HandleFunc("POST /api/v1/ingest/heartbeat", s.withAgent(s.handleIngestHeartbeat))
	mux.HandleFunc("POST /api/v1/ingest/snapshot", s.withAgent(s.handleIngestSnapshot))
	mux.HandleFunc("POST /api/v1/agent/logs", s.withAgent(s.handleAgentLogs))
	mux.HandleFunc("POST /api/v1/agent/runtime", s.withAgent(s.handleAgentRuntime))

	mux.HandleFunc("GET /api/v1/auth/me", s.withUser(auth.ScopeRead, s.handleAuthMe))
	mux.HandleFunc("GET /api/v1/overview", s.withUser(auth.ScopeRead, s.handleOverview))
	mux.HandleFunc("GET /api/v1/hosts", s.withUser(auth.ScopeRead, s.handleListHosts))
	mux.HandleFunc("GET /api/v1/hosts/{id}", s.withUser(auth.ScopeRead, s.handleHostDetail))
	mux.HandleFunc("GET /api/v1/hosts/{id}/drift", s.withUser(auth.ScopeRead, s.handleHostDrift))
	mux.HandleFunc("DELETE /api/v1/hosts/{id}", s.withUser(auth.ScopeWrite, s.handleDeleteHost))
	mux.HandleFunc("GET /api/v1/attack-surface", s.withUser(auth.ScopeRead, s.handleAttackSurface))
	mux.HandleFunc("GET /api/v1/findings", s.withUser(auth.ScopeRead, s.handleListFindings))
	mux.HandleFunc("GET /api/v1/logs", s.withUser(auth.ScopeRead, s.handleQueryLogs))
	mux.HandleFunc("GET /api/v1/fim", s.withUser(auth.ScopeRead, s.handleFIMStatus))
	mux.HandleFunc("GET /api/v1/runtime/summary", s.withUser(auth.ScopeRead, s.handleRuntimeSummary))
	mux.HandleFunc("GET /api/v1/runtime/events", s.withUser(auth.ScopeRead, s.handleRuntimeEvents))
	mux.HandleFunc("GET /api/v1/inventory", s.withUser(auth.ScopeRead, s.handleInventory))
	mux.HandleFunc("POST /api/v1/triage", s.withUser(auth.ScopeRead, s.handleTriage))
	mux.HandleFunc("GET /api/v1/trends", s.withUser(auth.ScopeRead, s.handleTrends))
	mux.HandleFunc("POST /api/v1/findings/suppress", s.withUser(auth.ScopeWrite, s.handleSuppressFinding))
	mux.HandleFunc("POST /api/v1/findings/unsuppress", s.withUser(auth.ScopeWrite, s.handleUnsuppressFinding))
	mux.HandleFunc("GET /api/v1/enrollment-tokens", s.withUser(auth.ScopeRead, s.handleListEnrollmentTokens))
	mux.HandleFunc("POST /api/v1/enrollment-tokens", s.withUser(auth.ScopeWrite, s.handleCreateEnrollmentToken))
	mux.HandleFunc("GET /api/v1/alert-channels", s.withUser(auth.ScopeRead, s.handleListAlertChannels))
	mux.HandleFunc("POST /api/v1/alert-channels", s.withUser(auth.ScopeWrite, s.handleUpsertAlertChannel))
	mux.HandleFunc("DELETE /api/v1/alert-channels/{id}", s.withUser(auth.ScopeWrite, s.handleDeleteAlertChannel))
	mux.HandleFunc("POST /api/v1/alert-channels/{id}/test", s.withUser(auth.ScopeWrite, s.handleTestAlertChannel))
	mux.HandleFunc("GET /api/v1/alert-events", s.withUser(auth.ScopeRead, s.handleListAlertEvents))
	mux.HandleFunc("GET /api/v1/policy", s.withUser(auth.ScopeRead, s.handleGetPolicy))
	mux.HandleFunc("PUT /api/v1/policy", s.withUser(auth.ScopeWrite, s.handleUpdatePolicy))
	mux.HandleFunc("GET /api/v1/compliance/summary", s.withUser(auth.ScopeRead, s.handleComplianceSummary))
	mux.HandleFunc("GET /api/v1/compliance/poam.csv", s.withUser(auth.ScopeRead, s.handleCompliancePOAMCSV))
	mux.HandleFunc("GET /api/v1/compliance/oscal.json", s.withUser(auth.ScopeRead, s.handleComplianceOSCAL))
	mux.HandleFunc("GET /api/v1/api-keys", s.withUser(auth.ScopeRead, s.handleListAPIKeys))
	mux.HandleFunc("POST /api/v1/api-keys", s.withUser(auth.ScopeWrite, s.handleCreateAPIKey))
	mux.HandleFunc("DELETE /api/v1/api-keys/{id}", s.withUser(auth.ScopeWrite, s.handleDeleteAPIKey))

	if s.mcpHandler != nil {
		mux.Handle("/mcp", s.mcpHandler)
		mux.Handle("/mcp/", s.mcpHandler)
	}
	mux.HandleFunc("/api", s.handleAPINotFound)
	mux.HandleFunc("/api/", s.handleAPINotFound)
	if s.webFS != nil {
		mux.HandleFunc("/", s.handleSPA)
	}
	return mux
}

type userHandler func(http.ResponseWriter, *http.Request, *auth.Principal)

func (s *Server) withUser(scope string, next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.auth.AuthenticateRequest(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if scope != "" && !p.HasScope(scope) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r, p)
	}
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

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	cleaned := path.Clean("/" + r.URL.Path)
	if cleaned == "/" {
		s.serveIndex(w, r)
		return
	}
	name := strings.TrimPrefix(cleaned, "/")
	if info, err := fs.Stat(s.webFS, name); err == nil && !info.IsDir() {
		s.fileServer.ServeHTTP(w, r)
		return
	}
	s.serveIndex(w, r)
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(s.webFS, "index.html")
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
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
