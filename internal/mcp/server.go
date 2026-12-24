package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

const (
	protocolVersion      = "2025-03-26"
	maxBodyBytes         = 1 << 20
	fimDriftScanLimit    = 200
	fimRecentChangeCap   = 50
	fimLdSoPreloadPath   = "/etc/ld.so.preload"
	maxLogQueryLimit     = 500
	defaultLogQueryLimit = 100
	defaultAuditLimit    = 50
	runtimeRecentCap     = 25

	processSearchHostBatchSize = 10
)

type Options struct {
	Store                  store.Store
	Auth                   *auth.LocalAdminAuth
	Triage                 *analyzer.TriageEngine
	BaseURL                string
	LogStore               logstore.LogStore
	Wakeups                *wakeups.Dispatcher
	AnalysisPending        func(workspaceID string, hostIDs []string) int
	DemoMode               bool
	AirgapMode             bool
	DisableOSVNetwork      bool
	AdvisoryHealth         func() service.AdvisoryHealth
	StaleSnapshotThreshold time.Duration
	Services               *service.Services
	ShutdownCtx            context.Context
}

type Server struct {
	store                  store.Store
	auth                   *auth.LocalAdminAuth
	triage                 *analyzer.TriageEngine
	baseURL                string
	logStore               logstore.LogStore
	wakeups                *wakeups.Dispatcher
	services               *service.Services
	tools                  map[string]*tool
	order                  []string
	cachedTools            []map[string]any
	broker                 *signalBroker
	unsubSignals           func()
	unsubOnce              sync.Once
	shutdownCh             chan struct{}
	shutdownOnce           sync.Once
	streamHeartbeatDefault time.Duration
	streamHeartbeatMin     time.Duration
	streamHeartbeatMax     time.Duration
	streamWriteTimeout     time.Duration
	crossOrigin            *http.CrossOriginProtection
}

type tool struct {
	name        string
	description string
	inputSchema map[string]any
	perm        string
	anyPerms    []string
	allPerms    []string
	run         func(ctx context.Context, p *auth.Principal, args json.RawMessage) (any, error)
}

func NewServer(opts Options) *Server {
	s := &Server{
		store:                  opts.Store,
		auth:                   opts.Auth,
		triage:                 opts.Triage,
		baseURL:                strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/"),
		logStore:               opts.LogStore,
		wakeups:                opts.Wakeups,
		services:               opts.Services,
		tools:                  map[string]*tool{},
		broker:                 newSignalBroker(defaultMaxStreamsPerPrincipal, defaultMaxStreamsPerWorkspace, defaultMaxStreamsPerServer),
		shutdownCh:             make(chan struct{}),
		streamHeartbeatDefault: 30 * time.Second,
		streamHeartbeatMin:     10 * time.Second,
		streamHeartbeatMax:     45 * time.Second,
		streamWriteTimeout:     5 * time.Second,
		crossOrigin:            http.NewCrossOriginProtection(),
	}
	if s.triage == nil {
		s.triage = analyzer.NewTriageEngine(analyzer.TriageOptions{OSV: analyzer.NewOSVClient("", nil)})
	}
	if s.baseURL == "" {
		s.baseURL = "http://127.0.0.1:8080"
	}
	if s.services == nil {
		s.services = service.New(service.Options{
			Store: s.store, LogStore: s.logStore,
			DemoMode: opts.DemoMode, AirgapMode: opts.AirgapMode,
			DisableOSVNetwork: opts.DisableOSVNetwork, IsKEV: s.isKEV,
			AnalysisPending: opts.AnalysisPending, AdvisoryHealth: opts.AdvisoryHealth,
			StaleSnapshotThreshold: opts.StaleSnapshotThreshold,
		})
	}
	s.registerTools()
	s.cachedTools = s.buildToolList()
	if notifier, ok := s.store.(store.SignalNotifier); ok {
		s.unsubSignals = notifier.OnSignalCommitted(s.broker.Notify)
	}
	if opts.ShutdownCtx != nil {
		shutdownCtx := opts.ShutdownCtx
		go func() {
			select {
			case <-shutdownCtx.Done():
				s.BeginShutdown()
			case <-s.shutdownCh:
			}
		}()
	}
	return s
}

func (s *Server) BeginShutdown() {
	if s.shutdownCh == nil {
		return
	}
	s.shutdownOnce.Do(func() { close(s.shutdownCh) })
}

func (s *Server) Close() {
	s.BeginShutdown()
	s.unsubOnce.Do(func() {
		if s.unsubSignals != nil {
			s.unsubSignals()
		}
	})
}

func (s *Server) isShuttingDown() bool {
	if s.shutdownCh == nil {
		return false
	}
	select {
	case <-s.shutdownCh:
		return true
	default:
		return false
	}
}

func (s *Server) NotifySignal(n store.SignalNotification) {
	if s.broker != nil {
		s.broker.Notify(n)
	}
}

func (s *Server) reauthenticate(ctx context.Context, r *http.Request, workspaceArg string) (*auth.Principal, error) {
	if s.auth == nil {
		return nil, auth.ErrUnauthorized
	}
	principal, err := s.auth.AuthenticateRequest(r.WithContext(ctx))
	if err != nil || principal == nil || principal.Kind == auth.PrincipalAgent {
		return nil, auth.ErrUnauthorized
	}
	return s.auth.ResolvePrincipalWorkspace(ctx, principal, workspaceArg)
}

func (s *Server) isKEV(cveID string) bool {
	if s.triage == nil {
		return false
	}
	return s.triage.IsKEV(cveID)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.originAllowed(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	principal, err := s.authenticate(r)
	if err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, s.baseURL))
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if principal.Kind == auth.PrincipalUser &&
		r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions &&
		s.crossOrigin != nil && s.crossOrigin.Check(r) != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden cross-origin request"})
		return
	}
	if principal.IsCaseToken() {
		if strings.TrimSpace(r.Header.Get("X-Workspace-ID")) != "" || strings.TrimSpace(r.URL.Query().Get("workspace")) != "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": caseTokenForbiddenMessage})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": caseTokenForbiddenMessage})
			return
		}
	}

	switch r.Method {
	case http.MethodDelete:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	case http.MethodPost:
		s.handlePost(w, r, principal)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) authenticate(r *http.Request) (*auth.Principal, error) {
	if p, ok := auth.PrincipalFromContext(r.Context()); ok && p != nil {
		if p.Kind == auth.PrincipalAgent {
			return nil, auth.ErrUnauthorized
		}
		return p, nil
	}
	if s.auth == nil {
		return nil, auth.ErrUnauthorized
	}
	principal, err := s.auth.AuthenticateRequest(r)
	if err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			return nil, auth.ErrForbidden
		}
		return nil, auth.ErrUnauthorized
	}
	if principal == nil {
		return nil, auth.ErrUnauthorized
	}
	if principal.Kind == auth.PrincipalAgent {
		return nil, auth.ErrUnauthorized
	}
	return principal, nil
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request, principal *auth.Principal) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		writeRPC(w, http.StatusBadRequest, json.RawMessage("null"), nil, &rpcError{Code: -32700, Message: "Parse error"})
		return
	}

	req, modernRequest, errID, omitID, badRequest, parseErr := parseRawRPCRequest(r, body)
	if parseErr != nil {
		status := http.StatusOK
		if badRequest {
			status = http.StatusBadRequest
		}
		writeRPCWithOptions(w, status, errID, nil, parseErr, omitID)
		return
	}

	if principal.IsCaseToken() {
		switch req.Method {
		case "initialize", "ping", "server/discover", "resources/list", "resources/templates/list", "resources/read":
		default:
			writeRPC(w, http.StatusOK, req.ID, nil, &rpcError{Code: errCodeForbidden, Message: caseTokenForbiddenMessage})
			return
		}
	}
	protocolVer, rpcErr := validateProtocolHeaders(r, req)
	if rpcErr != nil {
		omitID := modernRequest && len(bytes.TrimSpace(req.ID)) == 0
		writeRPCWithOptions(w, http.StatusBadRequest, req.ID, nil, rpcErr, omitID)
		return
	}
	if protocolVer == modernProtocolVersion {
		w.Header().Set("MCP-Protocol-Version", modernProtocolVersion)
	}
	if principal.IsCaseToken() {
		if !s.caseTokenBindingValid(principal) || !s.caseTokenAllowedMethod(req.Method, protocolVer) {
			writeRPC(w, http.StatusOK, req.ID, nil, &rpcError{Code: errCodeForbidden, Message: caseTokenForbiddenMessage})
			return
		}
	}
	if len(bytes.TrimSpace(req.ID)) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if req.Method == "events/stream" {
		s.handleEventStream(w, r, principal, req)
		return
	}
	result, rpcErr := s.dispatch(r.Context(), principal, req, protocolVer)
	status := http.StatusOK
	if rpcErr != nil {
		switch rpcErr.Code {
		case errCodeHeaderMismatch, errCodeUnsupportedVersion:
			status = http.StatusBadRequest
		case -32601:
			if protocolVer == modernProtocolVersion {
				status = http.StatusNotFound
			}
		}
	}
	writeRPC(w, status, req.ID, result, rpcErr)
}

func (s *Server) dispatch(ctx context.Context, principal *auth.Principal, req rpcRequest, protocolVer string) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		if protocolVer == modernProtocolVersion {
			return nil, &rpcError{Code: -32601, Message: "Method not found"}
		}
		capabilities := map[string]any{
			"tools":     map[string]any{"listChanged": false},
			"prompts":   map[string]any{},
			"resources": map[string]any{"subscribe": false, "listChanged": false},
		}
		if principal != nil && principal.IsCaseToken() {
			capabilities = map[string]any{
				"resources": map[string]any{"subscribe": false, "listChanged": false},
			}
		}
		return map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    capabilities,
			"serverInfo":      map[string]any{"name": "vulnfrog", "version": version.Version},
		}, nil
	case "ping":
		if protocolVer == modernProtocolVersion {
			return nil, &rpcError{Code: -32601, Message: "Method not found"}
		}
		return map[string]any{}, nil
	case "server/discover":
		return s.discoverResultForPrincipal(principal), nil
	case "tools/list":
		result := map[string]any{"tools": s.toolList()}
		if protocolVer == modernProtocolVersion {
			result["resultType"] = "complete"
			result["ttlMs"] = 0
			result["cacheScope"] = "private"
		}
		return result, nil
	case "tools/call":
		result, rpcErr := s.callTool(ctx, principal, req.Params)
		if rpcErr == nil && protocolVer == modernProtocolVersion {
			if m, ok := result.(map[string]any); ok {
				m["resultType"] = "complete"
			}
		}
		return result, rpcErr
	case "prompts/list":
		result := map[string]any{"prompts": s.promptList()}
		if protocolVer == modernProtocolVersion {
			result["resultType"] = "complete"
			result["ttlMs"] = 0
			result["cacheScope"] = "private"
		}
		return result, nil
	case "prompts/get":
		result, rpcErr := s.getPrompt(req.Params)
		if rpcErr == nil && protocolVer == modernProtocolVersion {
			if m, ok := result.(map[string]any); ok {
				m["resultType"] = "complete"
			}
		}
		return result, rpcErr
	case "resources/list":
		return s.listResources(ctx, principal, req.Params, protocolVer)
	case "resources/templates/list":
		return s.listResourceTemplates(principal, protocolVer)
	case "resources/read":
		return s.readResource(ctx, principal, req.Params, protocolVer, req.ID)
	case "events/list":
		return s.listEvents(ctx, principal, req.Params)
	case "events/poll":
		return s.pollEvents(ctx, principal, req.Params)
	case "events/subscribe":
		return nil, unsupportedDeliveryModeError()
	default:
		return nil, &rpcError{Code: -32601, Message: "Method not found"}
	}
}

func (s *Server) callTool(ctx context.Context, principal *auth.Principal, raw json.RawMessage) (any, *rpcError) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, &rpcError{Code: -32602, Message: "Invalid params"}
	}
	t, ok := s.tools[params.Name]
	if !ok {
		return nil, &rpcError{Code: -32602, Message: "Unknown tool: " + params.Name}
	}

	wsArg := ""
	if len(params.Arguments) > 0 {
		var peek struct {
			Workspace string `json:"workspace"`
		}
		if err := json.Unmarshal(params.Arguments, &peek); err == nil {
			wsArg = peek.Workspace
		}
	}
	effPrincipal, err := s.auth.ResolvePrincipalWorkspace(ctx, principal, wsArg)
	if err != nil {
		return textResult("forbidden: unauthorized workspace", true), nil
	}
	if t.perm != "" && !effPrincipal.HasPermission(t.perm) {
		return textResult(fmt.Sprintf("forbidden: missing permission %s", t.perm), true), nil
	}
	if len(t.anyPerms) > 0 {
		allowed := false
		for _, perm := range t.anyPerms {
			if effPrincipal.HasPermission(perm) {
				allowed = true
				break
			}
		}
		if !allowed {
			return textResult(fmt.Sprintf("forbidden: missing permission %s", strings.Join(t.anyPerms, " or ")), true), nil
		}
	}
	for _, perm := range t.allPerms {
		if !effPrincipal.HasPermission(perm) {
			return textResult(fmt.Sprintf("forbidden: missing permission %s", perm), true), nil
		}
	}

	result, err := t.run(ctx, effPrincipal, params.Arguments)
	if err != nil {
		return textResult(err.Error(), true), nil
	}
	return textResultValue(result), nil
}

// recordAudit appends a governance audit event; it never records secrets.
func (s *Server) recordAudit(ctx context.Context, p *auth.Principal, action, resourceType, resourceID, outcome, message string) {
	if p == nil {
		return
	}
	actor := "system"
	switch {
	case strings.TrimSpace(p.Email) != "":
		actor = strings.TrimSpace(p.Email)
	case strings.TrimSpace(p.Name) != "":
		actor = strings.TrimSpace(p.Name)
	case strings.TrimSpace(p.ClientID) != "":
		actor = strings.TrimSpace(p.ClientID)
	case strings.TrimSpace(p.ID) != "":
		actor = strings.TrimSpace(p.ID)
	}
	actorID := p.UserID
	if actorID == "" {
		actorID = p.ID
	}
	event := models.SecurityLogEvent{
		ID:          id.New("aud"),
		WorkspaceID: p.WorkspaceID,
		Hostname:    "server",
		Timestamp:   time.Now().UTC(),
		Source:      "audit",
		Category:    action,
		Severity:    models.SeverityInfo,
		Actor:       actor,
		Process:     "mcp",
		Message:     collectors.ScrubSecrets(message),
		Fields: map[string]string{
			"actor_type":    string(p.Kind),
			"actor_id":      actorID,
			"client_id":     p.ClientID,
			"transport":     "mcp",
			"resource_type": collectors.ScrubSecrets(resourceType),
			"resource_id":   collectors.ScrubSecrets(resourceID),
			"outcome":       outcome,
		},
	}
	if s.services == nil || s.services.Audit == nil {
		return
	}
	if _, err := s.services.Audit.Record(ctx, event); err != nil {
		log.Printf("mcp: record audit %s failed: %v", action, collectors.ScrubSecrets(err.Error()))
	}
}

func (s *Server) toolList() []map[string]any { return s.cachedTools }

func (s *Server) buildToolList() []map[string]any {
	tools := make([]map[string]any, 0, len(s.order))
	for _, name := range s.order {
		t := s.tools[name]
		tools = append(tools, map[string]any{
			"name":        t.name,
			"description": t.description,
			"inputSchema": t.inputSchema,
		})
	}
	return tools
}

func (s *Server) registerTools() {
	s.add(&tool{
		name:        "list_hosts",
		description: "List hosts in the workspace with status, posture score, finding counts, and heartbeat timestamps, optionally filtered by AWS-style host tags.",
		inputSchema: objectSchema(map[string]any{
			"tags": configSchema("Optional AWS-style host tag filter map (AND semantics; empty value matches any value for that key)."),
		}),
		perm: models.PermHostsRead,
		run:  s.listHosts,
	})
	s.add(&tool{
		name:        "get_host_detail",
		description: "Return a host with its latest and previous snapshot, findings, computed attack surface, and recent drift. Pass compact: true for routine agent triage to get snapshot summaries and compact findings instead of full payloads.",
		inputSchema: objectSchema(map[string]any{
			"host_id":           stringSchema("Host ID to inspect."),
			"detail":            stringSchema("Detail level: 'summary' or 'full' (compact=true is an alias for summary)."),
			"compact":           boolSchema("When true, replace full snapshots with metadata summaries and return compact active findings and drift (recommended for routine triage)."),
			"include_snapshots": boolSchema("Include full latest_snapshot and previous_snapshot payloads (defaults to true when compact is false, false when compact is true)."),
		}, "host_id"),
		perm: models.PermHostsRead,
		run:  s.getHostDetail,
	})
	s.add(&tool{
		name:        "get_attack_surface",
		description: "List public listeners and exposure risk across hosts, optionally filtered by host, severity, or free-text query.",
		inputSchema: objectSchema(map[string]any{
			"host_id":  stringSchema("Only include entries for this host ID."),
			"severity": enumSchema("Only include entries with this exposure risk.", "critical", "high", "medium", "low", "info"),
			"query":    stringSchema("Case-insensitive text matched against host, process, container, and summary."),
		}),
		perm: models.PermHostsRead,
		run:  s.getAttackSurface,
	})
	s.add(&tool{
		name:        "get_attack_paths",
		description: "Return ranked multi-layer security context graph attack paths across the fleet (combining internet exposure, CVEs/KEV/EPSS, misconfigurations, stale loaded libraries, and recent eBPF runtime signals), optionally filtered by host tags, host_id, severity, or limit.",
		inputSchema: objectSchema(map[string]any{
			"tags":     configSchema("Optional AWS-style host tag filter map (AND semantics; empty value matches any value for that key)."),
			"host_id":  stringSchema("Optional host ID or hostname to restrict attack paths to a single host."),
			"severity": enumSchema("Optional minimum or exact severity filter.", "critical", "high", "medium", "low"),
			"limit":    integerSchema("Maximum number of attack paths to return.", 1),
			"detail":   stringSchema("Detail level: 'summary' or 'full' (compact=true is an alias for summary)."),
			"compact":  boolSchema("When true, omit full node/edge graphs and return bounded path summaries (alias for detail='summary')."),
		}),
		perm: models.PermFindingsRead,
		run:  s.getAttackPaths,
	})
	s.add(&tool{
		name:        "explain_host_risk",
		description: "Return a single host's security context graph, ranked attack paths, risk level summary, and prioritized remediation steps.",
		inputSchema: objectSchema(map[string]any{
			"host_id": stringSchema("Host ID or hostname to explain."),
		}, "host_id"),
		perm:     models.PermHostsRead,
		allPerms: []string{models.PermFindingsRead},
		run:      s.explainHostRisk,
	})
	s.add(&tool{
		name:        "list_findings",
		description: "List findings, optionally filtered by host, severity, status, category, text, host tags, or result limit.",
		inputSchema: objectSchema(map[string]any{
			"host_id":  stringSchema("Only include findings for this host ID."),
			"severity": enumSchema("Only include findings with this severity.", "critical", "high", "medium", "low", "info"),
			"status":   enumSchema("Only include findings with this status.", "open", "suppressed", "resolved"),
			"category": enumSchema("Only include findings in this category.", "exposure", "toxic_combo", "ssh", "firewall", "docker", "cve", "tls", "compliance", "fim", "logs", "runtime"),
			"query":    stringSchema("Case-insensitive text matched against finding fields."),
			"limit":    integerSchema("Maximum number of findings to return.", 1),
			"tags":     configSchema("Optional AWS-style host tag filter map (AND semantics; empty value matches any value for that key)."),
		}),
		perm: models.PermFindingsRead,
		run:  s.listFindings,
	})
	s.add(&tool{
		name:        "search_inventory",
		description: "Search indexed packages, container images, active services, or running processes across the fleet.",
		inputSchema: objectSchema(map[string]any{
			"type":        enumSchema("Asset type to search.", "packages", "containers", "services", "processes"),
			"query":       stringSchema("Case-insensitive substring matched against relevant asset fields."),
			"host_id":     stringSchema("Only include results for this host ID."),
			"public_only": boolSchema("Only include publicly exposed containers and services."),
			"limit":       integerSchema("Maximum number of results to return, default 200.", 1),
		}),
		perm: models.PermHostsRead,
		run:  s.searchInventory,
	})
	s.add(&tool{
		name:        "assess_cve",
		description: "Assess whether a CVE/GHSA or Zero-Day package/image/service/port is present and exploitable across the fleet, returning a 4-tier per-host verdict (exploitable_now, internal_only, present_mitigated, not_affected), concrete evidence, amplifiers, and patch commands.",
		inputSchema: objectSchema(map[string]any{
			"cve_id":     stringSchema("CVE or GHSA identifier, for example CVE-2024-6387."),
			"package":    stringSchema("Zero-Day or raw package name to match."),
			"version_lt": stringSchema("Version ceiling for Zero-Day package mode; installed versions below it are vulnerable."),
			"image":      stringSchema("Container image substring to match."),
			"service":    stringSchema("Service or process name to match."),
			"port":       integerSchema("Listening port to match.", 1),
		}),
		perm: models.PermFindingsRead,
		run:  s.assessCVE,
	})
	s.add(&tool{
		name:        "get_host_drift",
		description: "Return recent drift events for a host, newest first.",
		inputSchema: objectSchema(map[string]any{
			"host_id": stringSchema("Host ID to inspect."),
			"limit":   integerSchema("Maximum number of drift events to return, default 50.", 1),
		}, "host_id"),
		perm: models.PermHostsRead,
		run:  s.getHostDrift,
	})
	s.add(&tool{
		name:        "create_enrollment_token",
		description: "Issue a one-time enrollment token and a secure install command for onboarding a new host.",
		inputSchema: objectSchema(map[string]any{
			"label":       stringSchema("Human-readable label for the host being enrolled."),
			"ttl_minutes": map[string]any{"type": "integer", "description": "Token lifetime in minutes, default 15, max 10080 (168h).", "minimum": 1, "maximum": 10080},
			"ttl_hours":   integerSchema("Token lifetime in hours (legacy, max 168).", 1),
		}),
		perm: models.PermHostsEnroll,
		run:  s.createEnrollmentToken,
	})
	s.add(&tool{
		name:        "get_agent_install_command",
		description: "Build a copy-paste install command for enrolling a remote Linux host, with tailored /install.sh flags, AWS-style tags, and zero-secret pairing or a one-time enrollment token.",
		inputSchema: objectSchema(map[string]any{
			"enable_logs":      boolSchema("Enable security log shipping (--enable-logs)."),
			"enable_ebpf":      boolSchema("Enable the Linux CO-RE eBPF runtime sensor (--enable-ebpf)."),
			"canary_paths":     stringArraySchema("Canary trap paths to monitor (--canary-path)."),
			"fim_paths":        stringArraySchema("Additional file integrity monitoring paths (--fim-path)."),
			"tags":             configSchema("Baseline host tags emitted as --tag k=v flags."),
			"use_enroll_token": boolSchema("When false (default) generate a zero-secret --pair command; when true mint a one-time enrollment token."),
			"label":            stringSchema("Human-readable label for the token when use_enroll_token is true."),
			"ttl_minutes":      map[string]any{"type": "integer", "description": "Token lifetime in minutes when use_enroll_token is true, default 15, max 10080.", "minimum": 1, "maximum": 10080},
		}),
		perm: models.PermHostsEnroll,
		run:  s.getAgentInstallCommand,
	})
	s.add(&tool{
		name:        "set_host_tags",
		description: "Replace or patch the server-managed AWS-style tags on a host.",
		inputSchema: objectSchema(map[string]any{
			"host_id": stringSchema("Host ID to tag."),
			"tags":    configSchema("Replace all server-managed tags on the host; cannot be combined with set/unset."),
			"set":     configSchema("Add or override server-managed tags."),
			"unset":   stringArraySchema("Tag keys to remove."),
		}, "host_id"),
		perm: models.PermHostsEnroll,
		run:  s.setHostTags,
	})
	s.add(&tool{
		name:        "get_fleet_overview",
		description: "Return the fleet posture dashboard: posture score, online/offline hosts, open finding counts, exposed ports, toxic combos, pending async analyses, top toxic findings, and recent drift. Pass compact: true for routine agent triage to keep payloads small.",
		inputSchema: objectSchema(map[string]any{
			"tags":        configSchema("Optional AWS-style host tag filter map (AND semantics; empty value matches any value for that key)."),
			"detail":      stringSchema("Detail level: 'summary' or 'full' (compact=true is an alias for summary)."),
			"compact":     boolSchema("When true, return a compact posture summary with trimmed top_toxic_findings and recent_drift (recommended for routine triage)."),
			"drift_limit": map[string]any{"type": "integer", "description": "Maximum number of recent drift events to return (0-50; defaults to 5 when compact is true, 15 otherwise).", "minimum": 0, "maximum": 50},
		}),
		perm: models.PermHostsRead,
		run:  s.getFleetOverview,
	})
	s.add(&tool{
		name:        "suppress_finding",
		description: "Record accepted risk for a finding fingerprint with a reason and optional expiry.",
		inputSchema: objectSchema(map[string]any{
			"fingerprint":   stringSchema("Finding fingerprint to suppress."),
			"reason":        stringSchema("Why the finding is being accepted as risk."),
			"host_id":       stringSchema("Restrict the suppression to this host ID."),
			"expires_hours": integerSchema("Hours until the suppression expires; omit for no expiry.", 1),
		}, "fingerprint", "reason"),
		perm: models.PermFindingsSuppress,
		run:  s.suppressFinding,
	})
	s.add(&tool{
		name:        "unsuppress_finding",
		description: "Remove a suppression by fingerprint and reopen the affected findings.",
		inputSchema: objectSchema(map[string]any{
			"fingerprint": stringSchema("Finding fingerprint to unsuppress."),
		}, "fingerprint"),
		perm: models.PermFindingsSuppress,
		run:  s.unsuppressFinding,
	})
	s.add(&tool{
		name:        "list_alert_channels",
		description: "List configured Discord, Slack, Telegram, email, PagerDuty, and webhook alert channels with secrets masked.",
		inputSchema: objectSchema(map[string]any{}),
		perm:        models.PermAlertsRead,
		run:         s.listAlertChannels,
	})
	s.add(&tool{
		name:        "upsert_alert_channel",
		description: "Create or update an alert channel and return the stored channel with secrets masked.",
		inputSchema: objectSchema(map[string]any{
			"id":           stringSchema("Existing channel ID to update; omit to create a channel."),
			"name":         stringSchema("Display name for the channel."),
			"type":         enumSchema("Delivery type.", "discord", "slack", "telegram", "email", "pagerduty", "webhook"),
			"enabled":      boolSchema("Whether the channel is active."),
			"min_severity": enumSchema("Minimum severity that triggers an alert. Omit to inherit the workspace policy default_alert_severity (default high).", "critical", "high", "medium", "low", "info"),
			"config":       configSchema("Type-specific configuration such as webhook URLs, bot tokens, routing keys, or SMTP settings."),
		}, "name", "type", "enabled", "config"),
		perm: models.PermAlertsWrite,
		run:  s.upsertAlertChannel,
	})
	s.add(&tool{
		name:        "get_policy",
		description: "Return alert thresholds, certificate windows, heartbeat timeout, and OSV settings.",
		inputSchema: objectSchema(map[string]any{}),
		perm:        models.PermComplianceRead,
		run:         s.getPolicy,
	})
	s.add(&tool{
		name:        "update_policy",
		description: "Merge fields onto the current policy and return the saved policy.",
		inputSchema: objectSchema(map[string]any{
			"min_alert_severity":     enumSchema("Minimum severity that triggers alerts.", "critical", "high", "medium", "low", "info"),
			"default_alert_severity": enumSchema("Default minimum severity inherited by new alert channels and agent wakeups when min_severity is omitted.", "critical", "high", "medium", "low"),
			"alert_cooldown_minutes": integerSchema("Minutes between repeat alerts for the same fingerprint.", 0),
			"cert_warn_days":         integerSchema("Days before certificate expiry to warn.", 0),
			"cert_high_days":         integerSchema("Days before certificate expiry to raise a high finding.", 0),
			"heartbeat_offline_mins": integerSchema("Minutes without a heartbeat before a host is offline.", 0),
			"enable_osv":             boolSchema("Enable OSV vulnerability lookups."),
			"fedramp_mode":           boolSchema("Enable FedRAMP compliance severity elevations and ConMon mode."),
			"compliance_baseline":    enumSchema("Compliance baseline profile.", "standard", "fedramp_moderate", "fedramp_high", "stig"),
			"fapolicyd_policy":       enumSchema("Application allowlisting (fapolicyd) posture policy.", "off", "auto", "required"),
			"runtime_allowlist":      stringArraySchema("eBPF runtime allowlist entries; replaced wholesale when provided."),
			"default_triage_prompt":  stringSchema("Default prompt used when triaging findings."),
			"canary_paths":           stringArraySchema("eBPF canary trap paths; normalized and replaced wholesale when provided."),
		}),
		perm: models.PermCompliancePolicy,
		run:  s.updatePolicy,
	})
	s.add(&tool{
		name:        "get_compliance_summary",
		description: "Return NIST SP 800-53 Rev 5 control family readiness, FedRAMP readiness and ConMon SLA breakdown, open SLA items, and per-host compliance hardening matrix, optionally filtered by host tags. Pass compact: true for routine agent triage to keep payloads small.",
		inputSchema: objectSchema(map[string]any{
			"tags":    configSchema("Optional AWS-style host tag filter map (AND semantics; empty value matches any value for that key)."),
			"detail":  stringSchema("Detail level: 'summary' or 'full' (compact=true is an alias for summary)."),
			"compact": boolSchema("When true, return readiness summary, control family counts, non-passing controls only, and top urgent SLA items without passing control metadata (recommended for routine triage)."),
		}),
		perm: models.PermComplianceRead,
		run:  s.getComplianceSummary,
	})
	s.add(&tool{
		name:        "get_crypto_posture",
		description: "Return the fleet cryptographic bill of materials: legacy PQC readiness plus split evidence-based readiness dimensions (kex_ready, signature_ready, and capability-only library_ready), TLS/SSH posture, weak certificates, legacy TLS, and CNSA 2.0 transition visibility, optionally scoped to one host.",
		inputSchema: objectSchema(map[string]any{
			"host": stringSchema("Optional host ID or hostname to scope the posture to a single host."),
			"tags": configSchema("Optional AWS-style host tag filter map (AND semantics; empty value matches any value for that key)."),
		}),
		anyPerms: []string{models.PermComplianceRead, models.PermHostsRead},
		run:      s.getCryptoPosture,
	})
	s.add(&tool{
		name:        "export_poam",
		description: "Export structured FedRAMP readiness POA&M evidence rows with SLA clocks, NIST 800-53 controls, KEV indicators, and suppression deviation rationales.",
		inputSchema: objectSchema(map[string]any{
			"status": enumSchema("Filter POA&M rows by finding status (default all).", "open", "suppressed", "all"),
			"family": enumSchema("Filter POA&M rows to a NIST 800-53 control family.", "AC", "AU", "CM", "IA", "RA", "SC", "SI"),
		}),
		perm: models.PermComplianceExport,
		run:  s.exportPOAM,
	})
	s.add(&tool{
		name:        "query_security_logs",
		description: "Query centralized security log events (auth, auditd, firewall, journald, fim) from the external log store with optional host, source, category, severity, text, and time filters.",
		inputSchema: objectSchema(map[string]any{
			"cursor":   stringSchema("Next cursor from a previous page."),
			"host_id":  stringSchema("Only include log events for this host ID."),
			"source":   enumSchema("Filter by log source.", "auth", "auditd", "firewall", "journald", "fim", "ebpf"),
			"category": enumSchema("Filter by event category.", "ssh_failed", "ssh_accepted", "sudo", "firewall_block", "audit_event", "user_change", "fim_change", "docker_event"),
			"severity": enumSchema("Filter by severity.", "critical", "high", "medium", "low", "info"),
			"query":    stringSchema("Case-insensitive text matched against message, actor, source IP, process, hostname, and structured fields."),
			"since":    stringSchema("Only include events since this RFC3339 timestamp or relative duration (e.g. '1h', '24h', '7d')."),
			"limit":    integerSchema("Maximum number of events to return, default 100, max 500.", 1),
		}),
		perm: models.PermLogsRead,
		run:  s.querySecurityLogs,
	})
	s.add(&tool{
		name:        "query_audit_log",
		description: "Query the server governance audit trail of MCP write actions with optional action, actor, text, and time filters.",
		inputSchema: objectSchema(map[string]any{
			"cursor": stringSchema("Next cursor from a previous page."),
			"action": stringSchema("Only include audit events for this action, e.g. policy.update."),
			"actor":  stringSchema("Only include audit events from this actor (email, name, actor ID, or client ID)."),
			"query":  stringSchema("Case-insensitive text matched against message, actor, process, hostname, and structured fields."),
			"since":  stringSchema("Only include events since this RFC3339 timestamp or relative duration (e.g. '1h', '24h', '7d')."),
			"limit":  map[string]any{"type": "integer", "description": "Maximum number of events to return, default 50, max 500.", "minimum": 1, "maximum": 500, "default": 50},
		}),
		perm: models.PermLogsRead,
		run:  s.queryAuditLog,
	})
	s.add(&tool{
		name:        "verify_audit_log",
		description: "Verify the cryptographic hash chain of the workspace governance audit trail against the external log store, optionally anchoring to an external checkpoint.",
		inputSchema: objectSchema(map[string]any{
			"checkpoint":      stringSchema("Optional external checkpoint in '<seq>:<head_hash>' or '<workspace_id>:<seq>:<head_hash>' format."),
			"checkpoint_seq":  integerSchema("Optional checkpoint sequence number (must be paired with checkpoint_hash).", 1),
			"checkpoint_hash": stringSchema("Optional 64-character hex SHA-256 head hash (must be paired with checkpoint_seq)."),
		}),
		perm: models.PermLogsRead,
		run:  s.verifyAuditLog,
	})
	s.add(&tool{
		name:        "get_fim_status",
		description: "Return File Integrity Monitoring (FIM) summary, per-host integrity counts, monitored file hashes and statuses, and recent FIM drift changes across the workspace or a single host.",
		inputSchema: objectSchema(map[string]any{
			"host_id": stringSchema("Optional host ID to scope FIM status to a single host."),
		}),
		perm: models.PermFIMRead,
		run:  s.getFIMStatus,
	})
	s.add(&tool{
		name:        "get_runtime_summary",
		description: "Return fleet Linux CO-RE eBPF runtime sensor status, active coverage, MITRE ATT&CK technique breakdown, severity counts, and recent runtime detections.",
		inputSchema: objectSchema(map[string]any{
			"host_id": stringSchema("Optional host ID to scope the runtime summary to a single host."),
		}),
		perm: models.PermRuntimeRead,
		run:  s.getRuntimeSummary,
	})
	s.add(&tool{
		name:        "query_runtime_events",
		description: "Query Linux eBPF runtime telemetry and threat detections from the external log store filtered by host, event kind, severity, rule ID, time window, or free text.",
		inputSchema: objectSchema(map[string]any{
			"cursor":   stringSchema("Next cursor from a previous page."),
			"host_id":  stringSchema("Only include runtime events for this host ID."),
			"kind":     enumSchema("Filter by runtime event kind.", "exec", "net_connect", "file_open", "priv_esc"),
			"severity": enumSchema("Filter by severity.", "critical", "high", "medium", "low", "info"),
			"rule_id":  stringSchema("Only include events matching this runtime detection rule ID."),
			"query":    stringSchema("Case-insensitive text matched against event message, process, executable, IP, and structured fields."),
			"since":    stringSchema("Only include events since this RFC3339 timestamp or relative duration (e.g. '1h', '24h', '7d')."),
			"limit":    integerSchema("Maximum number of events to return, default 100, max 500.", 1),
		}),
		perm: models.PermRuntimeRead,
		run:  s.queryRuntimeEvents,
	})
	s.add(&tool{
		name:        "list_pending_pairings",
		description: "List host pairing requests, optionally filtered by status, excluding expired pending requests.",
		inputSchema: objectSchema(map[string]any{
			"status": enumSchema("Only include pairings with this status, default pending.", "pending", "approved", "rejected", "consumed", "all"),
			"limit":  map[string]any{"type": "integer", "description": "Maximum number of pairings to return, default 100, max 500.", "minimum": 1, "maximum": 500, "default": 100},
		}),
		perm: models.PermHostsEnroll,
		run:  s.listPendingPairings,
	})
	s.add(&tool{
		name:        "approve_pairing",
		description: "Approve a pending pairing request, assigning the host to the calling workspace.",
		inputSchema: objectSchema(map[string]any{
			"code": stringSchema("Pairing code (e.g. PAIR-7K4M) or pairing ID."),
		}, "code"),
		perm: models.PermHostsEnroll,
		run:  s.approvePairing,
	})
	s.add(&tool{
		name:        "reject_pairing",
		description: "Reject a pending pairing request.",
		inputSchema: objectSchema(map[string]any{
			"code": stringSchema("Pairing code (e.g. PAIR-7K4M) or pairing ID."),
		}, "code"),
		perm: models.PermHostsEnroll,
		run:  s.rejectPairing,
	})
	s.add(&tool{
		name:        "list_wakeups",
		description: "List configured external agent wakeups with secrets masked.",
		inputSchema: objectSchema(map[string]any{}),
		perm:        models.PermAlertsRead,
		run:         s.listWakeups,
	})
	s.add(&tool{
		name:        "upsert_wakeup",
		description: "Create or update an external agent wakeup and return it with secrets masked.",
		inputSchema: objectSchema(map[string]any{
			"id":                stringSchema("Existing wakeup ID to update; omit to create one."),
			"name":              stringSchema("Display name for the wakeup."),
			"target_type":       enumSchema("Wakeup target type.", "openclaw", "hermes", "agent_webhook"),
			"enabled":           map[string]any{"type": "boolean", "description": "Whether the wakeup is active, default true.", "default": true},
			"min_severity":      enumSchema("Minimum severity that triggers a wakeup. Omit to inherit the workspace policy default_alert_severity (default high).", "critical", "high", "medium", "low", "info"),
			"events":            stringArraySchema("Trigger events: runtime_detection, attack_path, fim_change, kev_cve, kev_promoted, epss_spike, finding_opened."),
			"cooldown_minutes":  map[string]any{"type": "integer", "description": "Minutes between repeat wakeups for the same fingerprint, default 30.", "minimum": 0, "default": 30},
			"max_per_hour":      map[string]any{"type": "integer", "description": "Maximum wakeups per hour, default 10.", "minimum": 0, "default": 10},
			"repeat_mode":       enumSchema("Whether repeat wakeups follow the cooldown window or fire once per fingerprint.", "cooldown", "once"),
			"include_mcp_token": boolSchema("When true, mint a 15-minute single-workspace read-only MCP OAuth token for the woken agent."),
			"config":            configSchema("Target config including url, token/secret, OpenClaw agent_id/wake_mode/endpoint_mode/deliver, or prompt_template."),
		}, "name", "target_type", "config"),
		perm: models.PermAlertsWrite,
		run:  s.upsertWakeup,
	})
	s.add(&tool{
		name:        "delete_wakeup",
		description: "Delete an external agent wakeup by ID.",
		inputSchema: objectSchema(map[string]any{
			"id": stringSchema("Wakeup ID to delete."),
		}, "id"),
		perm: models.PermAlertsWrite,
		run:  s.deleteWakeup,
	})
	s.add(&tool{
		name:        "test_wakeup",
		description: "Send a test wakeup event to the configured target and return the delivery result.",
		inputSchema: objectSchema(map[string]any{
			"id": stringSchema("Wakeup ID to test."),
		}, "id"),
		perm: models.PermAlertsWrite,
		run:  s.testWakeup,
	})
	s.add(&tool{
		name:        "list_workspaces",
		description: "List workspaces accessible to the authenticated caller with their role and permissions.",
		inputSchema: objectSchema(map[string]any{}),
		run:         s.listWorkspaces,
	})
	s.add(&tool{
		name:        "list_roles",
		description: "List system and custom RBAC roles and their granular permissions in the workspace.",
		inputSchema: objectSchema(map[string]any{}),
		perm:        models.PermMembersRead,
		run:         s.listRoles,
	})
	s.add(&tool{
		name:        "list_members",
		description: "List workspace members with their assigned roles and granular permissions.",
		inputSchema: objectSchema(map[string]any{}),
		perm:        models.PermMembersRead,
		run:         s.listMembers,
	})
}

func (s *Server) add(t *tool) {
	if t.name != "list_workspaces" {
		if properties, ok := t.inputSchema["properties"].(map[string]any); ok {
			properties["workspace"] = stringSchema("Optional workspace ID or name (requires multi-workspace access).")
		}
	}
	s.tools[t.name] = t
	s.order = append(s.order, t.name)
}

func (s *Server) listHosts(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Tags map[string]string `json:"tags"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := validateTagFilter(args.Tags); err != nil {
		return nil, err
	}
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	if len(args.Tags) > 0 {
		filtered := make([]models.Host, 0, len(hosts))
		for _, host := range hosts {
			if models.MatchHostTags(host.Tags, args.Tags) {
				filtered = append(filtered, host)
			}
		}
		hosts = filtered
	}
	otherWorkspaces, err := service.OtherWorkspaces(ctx, s.store, p.WorkspaceID, p)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"hosts": hosts}
	if len(otherWorkspaces) > 0 {
		res["other_workspaces"] = otherWorkspaces
	}
	return res, nil
}

func (s *Server) listWorkspaces(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	if p.AllWorkspaces && p.UserID != "" {
		list, err := s.store.ListUserWorkspaces(ctx, p.UserID)
		if err != nil {
			return nil, err
		}
		if len(p.TokenPermissions) > 0 {
			for i := range list {
				list[i].Permissions = models.IntersectPermissions(list[i].Permissions, p.TokenPermissions)
			}
		}
		return map[string]any{"workspaces": list}, nil
	}
	ws, err := s.store.GetWorkspace(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	var count int
	if c, ok := s.store.(interface {
		CountHosts(context.Context, string) (int, error)
	}); ok {
		count, err = c.CountHosts(ctx, p.WorkspaceID)
	} else {
		var hosts []models.Host
		hosts, err = s.store.ListHosts(ctx, p.WorkspaceID)
		count = len(hosts)
	}
	if err != nil {
		return nil, err
	}
	list := []models.WorkspaceSummary{{
		ID:          ws.ID,
		Name:        ws.Name,
		RoleName:    p.Role,
		Permissions: p.Permissions,
		HostCount:   count,
		CreatedAt:   ws.CreatedAt,
	}}
	return map[string]any{"workspaces": list}, nil
}

func (s *Server) listRoles(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	roles, err := s.store.ListWorkspaceRoles(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"roles": roles}, nil
}

func (s *Server) listMembers(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	members, err := s.store.ListWorkspaceMembers(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"members": members}, nil
}

func (s *Server) getHostDetail(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		HostID           string `json:"host_id"`
		Detail           string `json:"detail"`
		Compact          *bool  `json:"compact"`
		IncludeSnapshots *bool  `json:"include_snapshots"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("host_id", args.HostID); err != nil {
		return nil, err
	}
	useSummary, err := resolveDetailMode(args.Detail, args.Compact, false)
	if err != nil {
		return nil, err
	}

	includeSnapshots := !useSummary
	if args.IncludeSnapshots != nil {
		includeSnapshots = *args.IncludeSnapshots
	}
	driftLimit := 50
	if useSummary {
		driftLimit = compactHostDriftCap + 1
	}
	opts := service.HostDetailOptions{
		IncludePreviousSnapshot: includeSnapshots,
		DriftLimit:              driftLimit,
	}
	if useSummary {
		opts.ExcludeResolvedFindings = true
		opts.FindingLimit = compactHostFindingFetchLimit
	}
	detail, err := s.services.Host.GetHostDetailWithOptions(ctx, p.WorkspaceID, args.HostID, p, opts)
	if err != nil {
		return nil, notFoundError(err, "host", args.HostID)
	}
	result := map[string]any{"host": &detail.Host}
	if useSummary {
		result["compact"] = true
	}
	if detail.Projection.CanReadSnapshot {
		if includeSnapshots {
			result["latest_snapshot"] = detail.LatestSnapshot
			result["previous_snapshot"] = detail.PreviousSnapshot
		} else {
			result["latest_snapshot_summary"] = summarizeSnapshot(detail.LatestSnapshot, detail.Projection)
		}
	}
	if detail.Projection.CanReadFindings {
		if useSummary {
			compact := make([]compactFinding, 0, min(len(detail.Findings), compactHostFindingCap))
			for _, f := range detail.Findings {
				if len(compact) < compactHostFindingCap {
					compact = append(compact, toCompactFinding(f))
				}
			}
			result["findings"] = compact
			if len(detail.Findings) > compactHostFindingCap {
				if !detail.FindingsCapped {
					result["findings_total"] = len(detail.Findings)
				}
				result["findings_truncated"] = true
			}
		} else {
			result["findings"] = detail.Findings
		}
	}
	if detail.Projection.CanReadAttackSurface {
		result["attack_surface"] = detail.AttackSurface
		if detail.FindingsCapped {
			result["attack_surface_incomplete"] = true
		}
	}
	if detail.Projection.CanReadDrift {
		if useSummary {
			drift := detail.Drift
			if len(drift) > compactHostDriftCap {
				drift = drift[:compactHostDriftCap]
				result["drift_truncated"] = true
			}
			compact := make([]compactDrift, 0, len(drift))
			for _, d := range drift {
				compact = append(compact, toCompactDrift(d))
			}
			result["drift"] = compact
		} else {
			result["drift"] = detail.Drift
		}
	}
	return result, nil
}

func (s *Server) getAttackSurface(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		HostID   string `json:"host_id"`
		Severity string `json:"severity"`
		Query    string `json:"query"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}

	var severity models.Severity
	if args.Severity != "" {
		parsed, err := parseSeverity(args.Severity)
		if err != nil {
			return nil, err
		}
		severity = parsed
	}

	entries, err := s.services.Fleet.GetAttackSurface(ctx, p.WorkspaceID, p, service.AttackSurfaceFilter{
		HostID: args.HostID, Severity: severity, Query: args.Query, RequireHost: true,
	})
	if err != nil {
		return nil, notFoundError(err, "host", args.HostID)
	}
	return map[string]any{"entries": entries}, nil
}

func (s *Server) getAttackPaths(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Tags     map[string]string `json:"tags"`
		HostID   string            `json:"host_id"`
		Severity string            `json:"severity"`
		Limit    int               `json:"limit"`
		Detail   string            `json:"detail"`
		Compact  *bool             `json:"compact"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	useSummary, err := resolveDetailMode(args.Detail, args.Compact, false)
	if err != nil {
		return nil, err
	}
	if err := validateTagFilter(args.Tags); err != nil {
		return nil, err
	}
	filter := analyzer.AttackPathFilter{
		HostID: strings.TrimSpace(args.HostID),
		Tags:   args.Tags,
		Limit:  args.Limit,
	}
	if strings.TrimSpace(args.Severity) != "" {
		severity, err := parseSeverity(args.Severity)
		if err != nil {
			return nil, err
		}
		filter.Severity = severity
	}
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	proj := auth.HostDetailProjectionFor(p)
	if filter.HostID != "" {
		host, ok := lookupHostReference(hosts, filter.HostID)
		if !ok {
			resp := analyzer.BuildAttackPaths(p.WorkspaceID, nil, filter, s.graphOptions())
			if projected := auth.ProjectAttackPathsResponse(&resp, proj); projected != nil {
				resp = *projected
			}
			if useSummary {
				return summarizeAttackPaths(resp), nil
			}
			return resp, nil
		}
		filter.HostID = host.ID
		hosts = []models.Host{host}
	}
	inputs, err := s.loadGraphHostInputsForHosts(ctx, p.WorkspaceID, hosts, filter.HostID, filter.Tags, proj.CanReadRuntime)
	if err != nil {
		return nil, err
	}
	for i := range inputs {
		inputs[i].Findings = auth.FilterFindings(inputs[i].Findings, proj)
		inputs[i].Snapshot = auth.ProjectSnapshotForAnalysis(inputs[i].Snapshot, proj)
		if !proj.CanReadRuntime {
			inputs[i].RuntimeEvents = nil
		}
	}
	buildFilter := filter
	buildFilter.Limit = 0
	resp := analyzer.BuildAttackPaths(p.WorkspaceID, inputs, buildFilter, s.graphOptions())
	if projected := auth.ProjectAttackPathsResponse(&resp, proj); projected != nil {
		resp = *projected
	}
	if filter.Limit > 0 && len(resp.Paths) > filter.Limit {
		resp.Paths = resp.Paths[:filter.Limit]
	}
	if useSummary {
		return summarizeAttackPaths(resp), nil
	}
	return resp, nil
}

func (s *Server) explainHostRisk(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		HostID string `json:"host_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("host_id", args.HostID); err != nil {
		return nil, err
	}
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	host, ok := lookupHostReference(hosts, strings.TrimSpace(args.HostID))
	if !ok {
		return nil, fmt.Errorf("host not found: %s", args.HostID)
	}
	return s.projectedHostRisk(ctx, p, host)
}

func (s *Server) projectedHostRisk(ctx context.Context, p *auth.Principal, host models.Host) (models.HostRiskExplanation, error) {
	proj := auth.HostDetailProjectionFor(p)
	inputs, err := s.loadGraphHostInputsForHosts(ctx, p.WorkspaceID, []models.Host{host}, host.ID, nil, proj.CanReadRuntime)
	if err != nil {
		return models.HostRiskExplanation{}, err
	}
	input := analyzer.GraphHostInput{Host: host}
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
	return explanation, nil
}

func lookupHostReference(hosts []models.Host, ref string) (models.Host, bool) {
	for _, host := range hosts {
		if host.ID == ref {
			return host, true
		}
	}
	for _, host := range hosts {
		if strings.EqualFold(strings.TrimSpace(host.Hostname), ref) {
			return host, true
		}
	}
	return models.Host{}, false
}

func (s *Server) graphOptions() analyzer.GraphOptions {
	return analyzer.GraphOptions{
		IsKEV: s.isKEV,
		EPSSScore: func(cveID string) float64 {
			if s.triage == nil {
				return 0
			}
			score, ok := s.triage.EPSSScore(cveID)
			if !ok {
				return 0
			}
			return score
		},
		Now: time.Now().UTC(),
	}
}

func (s *Server) loadGraphHostInputsForHosts(ctx context.Context, workspaceID string, allHosts []models.Host, hostID string, tags map[string]string, includeRuntime bool) ([]analyzer.GraphHostInput, error) {
	now := time.Now().UTC()
	hosts := make([]models.Host, 0, len(allHosts))
	for _, host := range allHosts {
		if hostID != "" && host.ID != hostID {
			continue
		}
		if len(tags) > 0 && !models.MatchHostTags(host.Tags, tags) {
			continue
		}
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return nil, nil
	}
	findingFilter := store.FindingFilter{Status: models.FindingStatusOpen, Tags: tags}
	if hostID != "" {
		findingFilter.HostID = hostID
	} else if len(tags) > 0 {
		findingFilter.HostIDs = make([]string, len(hosts))
		for i := range hosts {
			findingFilter.HostIDs[i] = hosts[i].ID
		}
	}
	findings, err := s.store.ListFindings(ctx, workspaceID, findingFilter)
	if err != nil {
		return nil, err
	}
	analyzer.EnrichFindingsCompliance(findings, now, s.isKEV)
	findingsByHost := make(map[string][]models.Finding, len(hosts))
	for _, finding := range findings {
		findingsByHost[finding.HostID] = append(findingsByHost[finding.HostID], finding)
	}
	runtimeByHost := make(map[string][]models.RuntimeEvent)
	if includeRuntime && s.logStore != nil {
		result, err := s.logStore.Query(ctx, workspaceID, models.LogQuery{
			HostID: hostID,
			Source: "ebpf",
			Since:  now.Add(-24 * time.Hour),
			Limit:  maxLogQueryLimit,
		})
		if err != nil {
			log.Printf("mcp: query runtime events for attack paths: %v", err)
		} else {
			for _, stored := range result.Events {
				event := ebpf.LogEventToRuntimeEvent(stored)
				runtimeByHost[event.HostID] = append(runtimeByHost[event.HostID], event)
			}
		}
	}
	snapshots, err := s.latestSnapshots(ctx, workspaceID, hosts, "")
	if err != nil {
		return nil, err
	}
	inputs := make([]analyzer.GraphHostInput, 0, len(hosts))
	for _, host := range hosts {
		snapshot := snapshots[host.ID]
		inputs = append(inputs, analyzer.GraphHostInput{
			Host:          host,
			Snapshot:      snapshot,
			Findings:      findingsByHost[host.ID],
			RuntimeEvents: runtimeByHost[host.ID],
		})
	}
	return inputs, nil
}

func (s *Server) searchInventory(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Type       string `json:"type"`
		Query      string `json:"query"`
		HostID     string `json:"host_id"`
		PublicOnly bool   `json:"public_only"`
		Limit      int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	kind := strings.ToLower(strings.TrimSpace(args.Type))
	if kind == "" {
		kind = "packages"
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 200
	}
	filter := store.InventoryFilter{
		HostID:     strings.TrimSpace(args.HostID),
		Query:      args.Query,
		PublicOnly: args.PublicOnly,
		Limit:      limit,
	}

	switch kind {
	case "packages":
		items, err := s.store.SearchInventoryPackages(ctx, p.WorkspaceID, filter)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "items": items, "total": len(items)}, nil
	case "containers":
		items, err := s.store.SearchInventoryContainers(ctx, p.WorkspaceID, filter)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "items": items, "total": len(items)}, nil
	case "services":
		items, err := s.store.SearchInventoryServices(ctx, p.WorkspaceID, filter)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "items": items, "total": len(items)}, nil
	case "processes":
		items, err := s.searchProcesses(ctx, p.WorkspaceID, filter, limit)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "items": items, "total": len(items)}, nil
	default:
		return nil, fmt.Errorf("invalid type %q: must be one of packages, containers, services, processes", args.Type)
	}
}

func (s *Server) searchProcesses(ctx context.Context, workspaceID string, filter store.InventoryFilter, limit int) ([]map[string]any, error) {
	var hosts []models.Host
	if filter.HostID != "" {
		host, err := s.store.GetHost(ctx, workspaceID, filter.HostID)
		if err != nil {
			return nil, notFoundError(err, "host", filter.HostID)
		}
		hosts = []models.Host{*host}
	} else {
		var err error
		hosts, err = s.store.ListHosts(ctx, workspaceID)
		if err != nil {
			return nil, err
		}
	}
	query := strings.ToLower(strings.TrimSpace(filter.Query))
	items := make([]map[string]any, 0)
	for start := 0; start < len(hosts) && len(items) < limit; start += processSearchHostBatchSize {
		end := min(start+processSearchHostBatchSize, len(hosts))
		snapshots, err := s.latestSnapshotProjections(ctx, workspaceID, hosts[start:end], "", store.SnapshotProjectionProcesses)
		if err != nil {
			return nil, err
		}
		for _, host := range hosts[start:end] {
			if len(items) >= limit {
				break
			}
			snapshot := snapshots[host.ID]
			if snapshot == nil {
				continue
			}
			hostname := host.Hostname
			if hostname == "" {
				hostname = snapshot.Facts.Host.Hostname
			}
			for _, proc := range snapshot.Facts.Processes {
				if len(items) >= limit {
					break
				}
				if query != "" && !processMatchesQuery(proc, hostname, query) {
					continue
				}
				items = append(items, map[string]any{
					"host_id":  host.ID,
					"hostname": hostname,
					"pid":      proc.PID,
					"ppid":     proc.PPID,
					"user":     proc.User,
					"comm":     proc.Comm,
					"args":     proc.Args,
				})
			}
		}
	}
	return items, nil
}

func (s *Server) assessCVE(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		CVEID     string `json:"cve_id"`
		Package   string `json:"package"`
		VersionLT string `json:"version_lt"`
		Image     string `json:"image"`
		Service   string `json:"service"`
		Port      int    `json:"port"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.Port < 0 || args.Port > 65535 {
		return nil, errors.New("port must be between 1 and 65535")
	}
	req := models.TriageRequest{
		CVEID:     strings.TrimSpace(args.CVEID),
		Package:   strings.TrimSpace(args.Package),
		VersionLT: strings.TrimSpace(args.VersionLT),
		Image:     strings.TrimSpace(args.Image),
		Service:   strings.TrimSpace(args.Service),
		Port:      args.Port,
	}
	if req.VersionLT != "" && req.Package == "" {
		return nil, errors.New("version_lt requires package")
	}
	if req.CVEID == "" && req.Package == "" && req.Image == "" && req.Service == "" && req.Port <= 0 {
		return nil, errors.New("at least one of cve_id, package, image, service, or port is required")
	}

	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	snapshots, err := s.latestSnapshots(ctx, p.WorkspaceID, hosts, "")
	if err != nil {
		return nil, err
	}
	proj := auth.HostDetailProjectionFor(p)
	inputs := make([]analyzer.TriageHostInput, 0, len(hosts))
	for _, host := range hosts {
		snapshot := auth.ProjectSnapshotForAnalysis(snapshots[host.ID], proj)
		inputs = append(inputs, analyzer.TriageHostInput{Host: host, Snapshot: snapshot})
	}
	resp, err := s.triage.Evaluate(ctx, req, inputs)
	if err != nil {
		return nil, err
	}
	if projected := auth.ProjectTriageResponse(resp, proj); projected != nil {
		resp = projected
	}
	return resp, nil
}

func (s *Server) listFindings(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		HostID   string            `json:"host_id"`
		Severity string            `json:"severity"`
		Status   string            `json:"status"`
		Category string            `json:"category"`
		Query    string            `json:"query"`
		Limit    int               `json:"limit"`
		Tags     map[string]string `json:"tags"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := validateTagFilter(args.Tags); err != nil {
		return nil, err
	}

	filter := store.FindingFilter{HostID: args.HostID, Query: args.Query, Limit: args.Limit, Tags: args.Tags}
	if args.Severity != "" {
		severity, err := parseSeverity(args.Severity)
		if err != nil {
			return nil, err
		}
		filter.Severity = severity
	}
	if args.Status != "" {
		status, err := parseStatus(args.Status)
		if err != nil {
			return nil, err
		}
		filter.Status = status
	}
	if args.Category != "" {
		category, err := parseCategory(args.Category)
		if err != nil {
			return nil, err
		}
		filter.Category = category
	}

	findings, err := s.services.Finding.ListFindings(ctx, p.WorkspaceID, p, filter)
	if err != nil {
		return nil, err
	}
	return map[string]any{"findings": findings}, nil
}

func (s *Server) querySecurityLogs(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Cursor   string `json:"cursor"`
		HostID   string `json:"host_id"`
		Source   string `json:"source"`
		Category string `json:"category"`
		Severity string `json:"severity"`
		Query    string `json:"query"`
		Q        string `json:"q"`
		Since    string `json:"since"`
		Limit    int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if s.logStore == nil {
		return models.LogQueryResult{
			Events: []models.SecurityLogEvent{},
			Total:  0,
			Stats:  models.LogStoreStats{Driver: "none"},
		}, nil
	}

	query := strings.TrimSpace(args.Query)
	if query == "" {
		query = strings.TrimSpace(args.Q)
	}
	q := models.LogQuery{
		Cursor:   args.Cursor,
		HostID:   strings.TrimSpace(args.HostID),
		Source:   strings.TrimSpace(args.Source),
		Category: strings.TrimSpace(args.Category),
		Query:    query,
	}
	if q.Source == "" {
		q.ExcludeSource = "audit"
	}
	if args.Severity != "" {
		severity, err := parseSeverity(args.Severity)
		if err != nil {
			return nil, err
		}
		q.Severity = severity
	}
	if rawSince := strings.TrimSpace(args.Since); rawSince != "" {
		since, err := parseLogSince(rawSince, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		q.Since = since
	}
	limit := args.Limit
	if limit <= 0 {
		limit = defaultLogQueryLimit
	}
	if limit > maxLogQueryLimit {
		limit = maxLogQueryLimit
	}
	q.Limit = limit

	res, err := s.logStore.Query(ctx, p.WorkspaceID, q)
	if errors.Is(err, logstore.ErrInvalidCursor) {
		return nil, errors.New("invalid cursor")
	}
	if err != nil {
		return nil, err
	}
	if res.Events == nil {
		res.Events = []models.SecurityLogEvent{}
	}
	return res, nil
}

func (s *Server) queryAuditLog(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Cursor string `json:"cursor"`
		Action string `json:"action"`
		Actor  string `json:"actor"`
		Query  string `json:"query"`
		Since  string `json:"since"`
		Limit  int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if s.logStore == nil {
		return models.LogQueryResult{
			Events: []models.SecurityLogEvent{},
			Total:  0,
			Stats:  models.LogStoreStats{Driver: "none"},
		}, nil
	}

	q := models.LogQuery{
		Cursor:   args.Cursor,
		Source:   "audit",
		Category: strings.TrimSpace(args.Action),
		Actor:    strings.TrimSpace(args.Actor),
		Query:    strings.TrimSpace(args.Query),
	}
	if rawSince := strings.TrimSpace(args.Since); rawSince != "" {
		since, err := parseLogSince(rawSince, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		q.Since = since
	}
	limit := args.Limit
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	if limit > maxLogQueryLimit {
		limit = maxLogQueryLimit
	}
	q.Limit = limit

	res, err := s.logStore.Query(ctx, p.WorkspaceID, q)
	if errors.Is(err, logstore.ErrInvalidCursor) {
		return nil, errors.New("invalid cursor")
	}
	if err != nil {
		return nil, err
	}

	if res.Events == nil {
		res.Events = []models.SecurityLogEvent{}
	}
	return res, nil
}

func (s *Server) getRuntimeSummary(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		HostID string `json:"host_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	hostFilter := strings.TrimSpace(args.HostID)

	resp := models.RuntimeSummaryResponse{
		LogDriver:        "none",
		MITREBreakdown:   []models.RuntimeMITRECount{},
		Hosts:            []models.RuntimeHostSensorSummary{},
		RecentDetections: []models.RuntimeEvent{},
	}
	if s.logStore != nil {
		resp.LogDriver = s.logStore.Driver()
	}

	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	openFindings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{
		HostID:   hostFilter,
		Category: models.CategoryRuntime,
		Status:   models.FindingStatusOpen,
	})
	if err != nil {
		return nil, err
	}
	openByHost := make(map[string]int, len(openFindings))
	for _, finding := range openFindings {
		openByHost[finding.HostID]++
	}

	snapshots, err := s.latestSnapshotProjections(ctx, p.WorkspaceID, hosts, hostFilter, store.SnapshotProjectionRuntime)
	if err != nil {
		return nil, err
	}
	for _, host := range hosts {
		if hostFilter != "" && host.ID != hostFilter {
			continue
		}
		sensor := models.RuntimeSensorStatus{
			Enabled:        false,
			Active:         false,
			Mode:           models.RuntimeModeDisabled,
			KernelVersion:  host.Kernel,
			ProbesAttached: []string{},
		}
		if snap := snapshots[host.ID]; snap != nil && snap.Facts.RuntimeSensor != nil {
			sensor = *snap.Facts.RuntimeSensor
			sensor.ProbesAttached = append([]string{}, snap.Facts.RuntimeSensor.ProbesAttached...)
		}
		if sensor.Mode == "" {
			sensor.Mode = models.RuntimeModeDisabled
		}
		if sensor.KernelVersion == "" {
			sensor.KernelVersion = host.Kernel
		}
		if sensor.ProbesAttached == nil {
			sensor.ProbesAttached = []string{}
		}
		resp.Hosts = append(resp.Hosts, models.RuntimeHostSensorSummary{
			HostID:         host.ID,
			Hostname:       host.Hostname,
			HostStatus:     host.Status,
			OS:             host.OS,
			Kernel:         host.Kernel,
			Sensor:         sensor,
			OpenDetections: openByHost[host.ID],
		})
		if sensor.Active && host.Status != models.HostStatusOffline {
			resp.ActiveSensors++
		}
	}
	resp.TotalHosts = len(resp.Hosts)
	sort.SliceStable(resp.Hosts, func(i, j int) bool {
		if resp.Hosts[i].Sensor.Active != resp.Hosts[j].Sensor.Active {
			return resp.Hosts[i].Sensor.Active
		}
		return resp.Hosts[i].Hostname < resp.Hosts[j].Hostname
	})

	if s.logStore != nil {
		result, err := s.logStore.Query(ctx, p.WorkspaceID, models.LogQuery{
			HostID: hostFilter,
			Source: "ebpf",
			Limit:  maxLogQueryLimit,
		})
		if err != nil {
			log.Printf("mcp: query runtime summary events: %v", err)
			result = models.LogQueryResult{Partial: true, Warnings: []string{"unable to query runtime events"}}
		}
		resp.Truncated = result.Truncated
		resp.Partial = result.Partial
		resp.Warnings = append([]string(nil), result.Warnings...)
		if resp.Truncated && len(resp.Warnings) == 0 {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("runtime summary reflects the newest %d events", maxLogQueryLimit))
		}
		resp.TotalEvents = result.Total
		type mitreKey struct {
			technique string
			ruleID    string
		}
		breakdown := make(map[mitreKey]*models.RuntimeMITRECount)
		matchedRecent := make([]models.RuntimeEvent, 0, runtimeRecentCap)
		otherRecent := make([]models.RuntimeEvent, 0, 32)
		for _, stored := range result.Events {
			event := ebpf.LogEventToRuntimeEvent(stored)
			if event.RuleID != "" {
				addSeverityCount(&resp.SeverityCounts, event.Severity)
				matchedRecent = append(matchedRecent, event)
			} else {
				otherRecent = append(otherRecent, event)
			}
			if event.MITRETechnique == "" && event.RuleID == "" {
				continue
			}
			key := mitreKey{technique: event.MITRETechnique, ruleID: event.RuleID}
			entry, ok := breakdown[key]
			if !ok {
				entry = &models.RuntimeMITRECount{
					Technique: event.MITRETechnique,
					RuleID:    event.RuleID,
					RuleTitle: event.RuleTitle,
					Severity:  event.Severity,
				}
				breakdown[key] = entry
			}
			entry.Count++
		}
		for _, entry := range breakdown {
			resp.MITREBreakdown = append(resp.MITREBreakdown, *entry)
		}
		sort.SliceStable(resp.MITREBreakdown, func(i, j int) bool {
			left, right := resp.MITREBreakdown[i], resp.MITREBreakdown[j]
			if left.Count != right.Count {
				return left.Count > right.Count
			}
			if models.SeverityRank(left.Severity) != models.SeverityRank(right.Severity) {
				return models.SeverityRank(left.Severity) > models.SeverityRank(right.Severity)
			}
			return left.Technique < right.Technique
		})

		sortRuntimeEventsNewest(matchedRecent)
		sortRuntimeEventsNewest(otherRecent)
		recent := matchedRecent
		if len(recent) == 0 {
			recent = otherRecent
		}
		if len(recent) > runtimeRecentCap {
			recent = recent[:runtimeRecentCap]
		}
		resp.RecentDetections = recent
	}
	return resp, nil
}

func (s *Server) queryRuntimeEvents(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Cursor   string `json:"cursor"`
		HostID   string `json:"host_id"`
		Kind     string `json:"kind"`
		Severity string `json:"severity"`
		RuleID   string `json:"rule_id"`
		Query    string `json:"query"`
		Q        string `json:"q"`
		Since    string `json:"since"`
		Limit    int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if s.logStore == nil {
		return models.RuntimeEventsResponse{
			Events: []models.RuntimeEvent{},
			Total:  0,
			Stats:  models.LogStoreStats{Driver: "none"},
		}, nil
	}

	query := strings.TrimSpace(args.Query)
	if query == "" {
		query = strings.TrimSpace(args.Q)
	}
	q := models.LogQuery{
		Cursor:   args.Cursor,
		HostID:   strings.TrimSpace(args.HostID),
		Source:   "ebpf",
		Category: strings.TrimSpace(args.Kind),
		Query:    query,
	}
	if args.Severity != "" {
		severity, err := parseSeverity(args.Severity)
		if err != nil {
			return nil, err
		}
		q.Severity = severity
	}
	if rawSince := strings.TrimSpace(args.Since); rawSince != "" {
		since, err := parseLogSince(rawSince, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		q.Since = since
	}
	limit := args.Limit
	if limit <= 0 {
		limit = defaultLogQueryLimit
	}
	if limit > maxLogQueryLimit {
		limit = maxLogQueryLimit
	}
	ruleID := strings.TrimSpace(args.RuleID)
	q.Limit = limit
	if ruleID != "" {
		q.Limit = 2000
		if q.Query == "" {
			q.Query = ruleID
		}
	}

	result, err := s.logStore.Query(ctx, p.WorkspaceID, q)
	if errors.Is(err, logstore.ErrInvalidCursor) {
		return nil, errors.New("invalid cursor")
	}
	if err != nil {
		return nil, err
	}
	events := make([]models.RuntimeEvent, 0, len(result.Events))
	matched := 0
	for _, stored := range result.Events {
		event := ebpf.LogEventToRuntimeEvent(stored)
		if ruleID != "" && !strings.EqualFold(event.RuleID, ruleID) {
			continue
		}
		matched++
		if len(events) < limit {
			events = append(events, event)
		}
	}
	resp := models.RuntimeEventsResponse{
		Events:        events,
		Total:         result.Total,
		MatchedCount:  result.MatchedCount,
		ReturnedCount: len(events),
		ScannedCount:  result.ScannedCount,
		Partial:       result.Partial,
		Truncated:     result.Truncated,
		Warnings:      result.Warnings,
		NextCursor:    result.NextCursor,
		Stats:         result.Stats,
	}
	if ruleID != "" {
		resp.Total = matched
		resp.MatchedCount = matched
		resp.Truncated = resp.Truncated || matched > limit
		if !resp.Truncated {
			resp.NextCursor = ""
		} else if len(events) > 0 {
			last := events[len(events)-1]
			resp.NextCursor = logstore.EncodeCursor(last.Timestamp, last.ID)
		}
	}
	return resp, nil
}

func addSeverityCount(counts *models.SeverityCounts, severity models.Severity) {
	switch severity {
	case models.SeverityCritical:
		counts.Critical++
	case models.SeverityHigh:
		counts.High++
	case models.SeverityMedium:
		counts.Medium++
	case models.SeverityLow:
		counts.Low++
	default:
		counts.Info++
	}
}

func sortRuntimeEventsNewest(events []models.RuntimeEvent) {
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].ID > events[j].ID
		}
		return events[i].Timestamp.After(events[j].Timestamp)
	})
}

func (s *Server) verifyAuditLog(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Checkpoint     *string `json:"checkpoint"`
		CheckpointSeq  *int64  `json:"checkpoint_seq"`
		CheckpointHash *string `json:"checkpoint_hash"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	var cp *models.AuditCheckpoint
	switch {
	case args.Checkpoint != nil && (args.CheckpointSeq != nil || args.CheckpointHash != nil):
		return nil, errors.New("checkpoint cannot be combined with checkpoint_seq or checkpoint_hash")
	case args.Checkpoint != nil:
		parsed, err := audit.ParseCheckpoint(*args.Checkpoint)
		if err != nil {
			return nil, errors.New("invalid checkpoint")
		}
		cp = &parsed
	case args.CheckpointSeq != nil || args.CheckpointHash != nil:
		if args.CheckpointSeq == nil || args.CheckpointHash == nil {
			return nil, errors.New("invalid checkpoint")
		}
		parsed, err := audit.ParseCheckpoint(strconv.FormatInt(*args.CheckpointSeq, 10) + ":" + strings.TrimSpace(*args.CheckpointHash))
		if err != nil {
			return nil, errors.New("invalid checkpoint")
		}
		cp = &parsed
	}
	if s.services == nil || s.services.Audit == nil {
		return nil, errors.New("audit service unavailable")
	}
	res, err := s.services.Audit.Verify(ctx, p.WorkspaceID, audit.VerifyOptions{Checkpoint: cp})
	if err != nil {
		log.Printf("mcp: verify audit log failed: %s", collectors.ScrubSecrets(err.Error()))
		return nil, errors.New("unable to verify audit log")
	}
	return res, nil
}

func (s *Server) getFIMStatus(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		HostID string `json:"host_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	hostFilter := strings.TrimSpace(args.HostID)

	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{
		HostID:   hostFilter,
		Category: models.CategoryFIM,
		Status:   models.FindingStatusOpen,
	})
	if err != nil {
		return nil, err
	}
	driftEvents, err := s.store.ListDriftEvents(ctx, p.WorkspaceID, hostFilter, fimDriftScanLimit)
	if err != nil {
		return nil, err
	}

	openByPath := make(map[string][]models.Finding, len(findings))
	for _, finding := range findings {
		path := fimFindingPath(finding)
		if path == "" {
			continue
		}
		key := finding.HostID + "\x00" + path
		openByPath[key] = append(openByPath[key], finding)
	}
	driftByPath := make(map[string][]models.DriftEvent, len(driftEvents))
	resp := models.FIMStatusResponse{
		Hosts:         []models.FIMHostSummary{},
		Entries:       []models.FIMFileStatus{},
		RecentChanges: []models.DriftEvent{},
	}
	for _, event := range driftEvents {
		if !strings.HasPrefix(event.Kind, "fim_") {
			continue
		}
		if len(resp.RecentChanges) < fimRecentChangeCap {
			resp.RecentChanges = append(resp.RecentChanges, event)
		}
		path := fimDriftPath(event)
		if path == "" {
			continue
		}
		key := event.HostID + "\x00" + path
		driftByPath[key] = append(driftByPath[key], event)
	}

	snapshots, err := s.latestSnapshotProjections(ctx, p.WorkspaceID, hosts, hostFilter, store.SnapshotProjectionFIM)
	if err != nil {
		return nil, err
	}
	for _, host := range hosts {
		snap := snapshots[host.ID]
		if snap == nil {
			continue
		}

		summary := models.FIMHostSummary{
			HostID:     host.ID,
			Hostname:   host.Hostname,
			HostStatus: host.Status,
		}
		for _, entry := range snap.Facts.FIM {
			key := host.ID + "\x00" + entry.Path
			status, lastChange := fimEntryStatus(entry, snap.ID, openByPath[key], driftByPath[key])
			file := models.FIMFileStatus{
				HostID:        host.ID,
				Hostname:      host.Hostname,
				Path:          entry.Path,
				SHA256:        entry.SHA256,
				Size:          entry.Size,
				Mode:          entry.Mode,
				UID:           entry.UID,
				GID:           entry.GID,
				Exists:        entry.Exists,
				MissingReason: entry.MissingReason,
				Status:        status,
				LastChange:    lastChange,
			}
			if !entry.ModTime.IsZero() {
				modTime := entry.ModTime
				file.ModTime = &modTime
			}
			resp.Entries = append(resp.Entries, file)

			summary.MonitoredFiles++
			switch status {
			case "alert":
				summary.AlertFiles++
			case "modified":
				summary.ChangedFiles++
			case "missing":
				summary.MissingFiles++
			default:
				summary.VerifiedFiles++
			}
		}
		if len(snap.Facts.FIM) > 0 {
			checked := snap.CollectedAt
			summary.LastCheckedAt = &checked
		}
		resp.Hosts = append(resp.Hosts, summary)
	}

	sort.SliceStable(resp.Hosts, func(i, j int) bool {
		return resp.Hosts[i].Hostname < resp.Hosts[j].Hostname
	})
	sort.SliceStable(resp.Entries, func(i, j int) bool {
		left := resp.Entries[i]
		right := resp.Entries[j]
		if fimStatusPriority(left.Status) != fimStatusPriority(right.Status) {
			return fimStatusPriority(left.Status) > fimStatusPriority(right.Status)
		}
		if left.Hostname != right.Hostname {
			return left.Hostname < right.Hostname
		}
		return left.Path < right.Path
	})

	resp.Summary = models.FIMSummary{
		TotalHosts:    len(resp.Hosts),
		RecentChanges: len(resp.RecentChanges),
	}
	for _, host := range resp.Hosts {
		resp.Summary.MonitoredFiles += host.MonitoredFiles
		resp.Summary.VerifiedFiles += host.VerifiedFiles
		resp.Summary.ChangedFiles += host.ChangedFiles
		resp.Summary.AlertFiles += host.AlertFiles
	}
	return resp, nil
}

func fimEntryStatus(entry models.FIMEntry, snapID string, findings []models.Finding, drift []models.DriftEvent) (string, string) {
	lastChange := ""
	for _, event := range drift {
		if event.CurrSnapshotID == snapID {
			lastChange = event.Kind
			break
		}
	}
	if !entry.Exists {
		return "missing", lastChange
	}
	if entry.Path == fimLdSoPreloadPath {
		return "alert", ""
	}
	for _, finding := range findings {
		if finding.Severity == models.SeverityCritical {
			return "alert", ""
		}
	}
	if lastChange != "" {
		return "modified", lastChange
	}
	if len(findings) > 0 {
		return "modified", "modified"
	}
	if entry.SHA256 == "" || entry.MissingReason != "" {
		reason := entry.MissingReason
		if reason == "" {
			reason = "unverified"
		}
		return "modified", reason
	}
	return "verified", ""
}

func fimStatusPriority(status string) int {
	switch status {
	case "alert":
		return 3
	case "modified":
		return 2
	case "missing":
		return 1
	default:
		return 0
	}
}

func fimFindingPath(finding models.Finding) string {
	if finding.Evidence != nil {
		if path, ok := finding.Evidence["path"].(string); ok && path != "" {
			return path
		}
	}
	return finding.Service
}

func fimDriftPath(event models.DriftEvent) string {
	if event.Metadata != nil {
		if path, ok := event.Metadata["path"].(string); ok {
			return path
		}
	}
	return ""
}

func parseLogSince(raw string, now time.Time) (time.Time, error) {
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts.UTC(), nil
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		return ts.UTC(), nil
	}
	lower := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasSuffix(lower, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(lower, "d"))
		if err == nil && days > 0 {
			return now.Add(-time.Duration(days) * 24 * time.Hour).UTC(), nil
		}
		return time.Time{}, errors.New("invalid since")
	}
	duration, err := time.ParseDuration(lower)
	if err != nil || duration <= 0 {
		return time.Time{}, errors.New("invalid since")
	}
	return now.Add(-duration).UTC(), nil
}

func (s *Server) getHostDrift(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		HostID string `json:"host_id"`
		Limit  int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("host_id", args.HostID); err != nil {
		return nil, err
	}
	drift, err := s.services.Host.GetHostDrift(ctx, p.WorkspaceID, args.HostID, p, args.Limit)
	if err != nil {
		return nil, notFoundError(err, "host", args.HostID)
	}
	return map[string]any{"drift": drift}, nil
}

func (s *Server) listAlertChannels(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	channels, err := s.store.ListAlertChannels(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	masked := make([]models.AlertChannel, 0, len(channels))
	for _, ch := range channels {
		masked = append(masked, alerts.MaskChannelSecrets(ch))
	}
	return map[string]any{"channels": masked}, nil
}

func (s *Server) getPolicy(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	policy, err := s.store.GetPolicy(ctx, p.WorkspaceID)
	if errors.Is(err, store.ErrNotFound) {
		fallback := models.DefaultPolicy(p.WorkspaceID)
		fallback.CanaryPaths = []string{}
		return map[string]any{"policy": fallback}, nil
	}
	if err != nil {
		return nil, err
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
	return map[string]any{"policy": policy}, nil
}

func (s *Server) createEnrollmentToken(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes"`
		TTLHours   int    `json:"ttl_hours"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.TTLMinutes < 0 || args.TTLHours < 0 {
		return nil, errors.New("ttl must not be negative")
	}
	if args.TTLHours > 168 || args.TTLMinutes > 10080 {
		return nil, errors.New("token lifetime must not exceed 168 hours")
	}
	ttlMinutes := args.TTLMinutes + args.TTLHours*60
	if ttlMinutes == 0 {
		ttlMinutes = 15
	}
	if ttlMinutes > 10080 {
		return nil, errors.New("token lifetime must not exceed 168 hours")
	}
	ttl := time.Duration(ttlMinutes) * time.Minute
	installCmd, err := curlInstallCmd(strings.TrimRight(s.baseURL, "/") + "/install.sh")
	if err != nil {
		return nil, err
	}

	rawToken, hash, prefix, err := s.auth.GenerateToken("vfe")
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	token := models.EnrollmentToken{
		ID:          id.New("enr"),
		WorkspaceID: p.WorkspaceID,
		Label:       strings.TrimSpace(args.Label),
		TokenHash:   hash,
		TokenPrefix: prefix,
		ExpiresAt:   now.Add(ttl),
		CreatedAt:   now,
	}
	if err := s.store.CreateEnrollmentToken(ctx, token); err != nil {
		return nil, err
	}
	s.recordAudit(ctx, p, "enrollment_token.create", "enrollment_token", token.ID, "success", "created enrollment token")

	install := fmt.Sprintf("export VULNFROG_ENROLL_TOKEN=%s && %s | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh", shellQuote(rawToken), installCmd)
	pairCommand := fmt.Sprintf("%s | sudo sh -s -- --pair", installCmd)
	if p.WorkspaceID != "" {
		pairCommand += " --workspace " + shellQuote(p.WorkspaceID)
	}
	return map[string]any{
		"token":           token,
		"raw_token":       rawToken,
		"install_command": install,
		"pair_command":    pairCommand,
		"server_url":      s.baseURL,
	}, nil
}

func (s *Server) getAgentInstallCommand(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		EnableLogs     bool              `json:"enable_logs"`
		EnableEBPF     bool              `json:"enable_ebpf"`
		CanaryPaths    []string          `json:"canary_paths"`
		FIMPaths       []string          `json:"fim_paths"`
		Tags           map[string]string `json:"tags"`
		UseEnrollToken bool              `json:"use_enroll_token"`
		Label          string            `json:"label"`
		TTLMinutes     int               `json:"ttl_minutes"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := models.ValidateHostTags(args.Tags); err != nil {
		return nil, err
	}
	canaryPaths, err := cleanInstallPaths("--canary-path", args.CanaryPaths)
	if err != nil {
		return nil, err
	}
	fimPaths, err := cleanInstallPaths("--fim-path", args.FIMPaths)
	if err != nil {
		return nil, err
	}

	flags := make([]string, 0, 2+len(args.Tags)+len(canaryPaths)+len(fimPaths))
	if args.EnableLogs {
		flags = append(flags, "--enable-logs")
	}
	if args.EnableEBPF {
		flags = append(flags, "--enable-ebpf")
	}
	keys := make([]string, 0, len(args.Tags))
	for key := range args.Tags {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if args.Tags[key] == "" {
			flags = append(flags, "--tag "+shellQuote(key))
		} else {
			flags = append(flags, "--tag "+shellQuote(key+"="+args.Tags[key]))
		}
	}
	for _, path := range canaryPaths {
		flags = append(flags, "--canary-path "+shellQuote(path))
	}
	for _, path := range fimPaths {
		flags = append(flags, "--fim-path "+shellQuote(path))
	}

	installCmd, err := curlInstallCmd(strings.TrimRight(s.baseURL, "/") + "/install.sh")
	if err != nil {
		return nil, err
	}
	result := map[string]any{"server_url": s.baseURL}
	if len(args.Tags) > 0 {
		result["tags"] = args.Tags
	}
	if !args.UseEnrollToken {
		command := []string{"--pair"}
		if p.WorkspaceID != "" {
			command = append(command, "--workspace "+shellQuote(p.WorkspaceID))
		}
		command = append(command, flags...)
		result["mode"] = "pair"
		result["install_command"] = installCmd + " | sudo sh -s -- " + strings.Join(command, " ")
		result["next_steps"] = []string{
			"Run the command on the remote Linux host; never enroll the operator laptop or the server host.",
			"Read the printed PAIR-XXXX code, then approve it with approve_pairing (list_pending_pairings lists pending codes).",
			"Confirm enrollment with list_hosts, then review get_fleet_overview and get_compliance_summary.",
		}
		return result, nil
	}

	if args.TTLMinutes < 0 {
		return nil, errors.New("ttl_minutes must not be negative")
	}
	if args.TTLMinutes > 10080 {
		return nil, errors.New("token lifetime must not exceed 168 hours")
	}
	ttlMinutes := args.TTLMinutes
	if ttlMinutes == 0 {
		ttlMinutes = 15
	}
	rawToken, hash, prefix, err := s.auth.GenerateToken("vfe")
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	token := models.EnrollmentToken{
		ID:          id.New("enr"),
		WorkspaceID: p.WorkspaceID,
		Label:       strings.TrimSpace(args.Label),
		TokenHash:   hash,
		TokenPrefix: prefix,
		ExpiresAt:   now.Add(time.Duration(ttlMinutes) * time.Minute),
		CreatedAt:   now,
	}
	if err := s.store.CreateEnrollmentToken(ctx, token); err != nil {
		return nil, err
	}
	s.recordAudit(ctx, p, "enrollment_token.create", "enrollment_token", token.ID, "success", "created enrollment token")

	command := "export VULNFROG_ENROLL_TOKEN=" + shellQuote(rawToken) + " && " + installCmd + " | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh"
	if len(flags) > 0 {
		command += " -s -- " + strings.Join(flags, " ")
	}
	result["mode"] = "enroll_token"
	result["install_command"] = command
	result["token"] = token
	result["raw_token"] = rawToken
	result["next_steps"] = []string{
		"Run the command on the remote Linux host before the token expires; it is single-use.",
		"Confirm enrollment with list_hosts, then review get_fleet_overview and get_compliance_summary.",
	}
	return result, nil
}

func (s *Server) setHostTags(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		HostID string            `json:"host_id"`
		Tags   map[string]string `json:"tags"`
		Set    map[string]string `json:"set"`
		Unset  []string          `json:"unset"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("host_id", args.HostID); err != nil {
		return nil, err
	}
	if args.Tags != nil && (len(args.Set) > 0 || len(args.Unset) > 0) {
		return nil, errors.New("specify either tags (replace) or set/unset (patch), not both")
	}

	now := time.Now().UTC()
	var updated map[string]string
	var err error
	if args.Tags != nil {
		if err := models.ValidateHostTags(args.Tags); err != nil {
			return nil, err
		}
		updated, err = s.store.SetHostTags(ctx, p.WorkspaceID, args.HostID, args.Tags, now)
	} else {
		if len(args.Set) == 0 && len(args.Unset) == 0 {
			return nil, errors.New("specify tags (replace) or at least one of set/unset (patch)")
		}
		if err := models.ValidateHostTags(args.Set); err != nil {
			return nil, err
		}
		for _, key := range args.Unset {
			if err := models.ValidateHostTagKey(key); err != nil {
				return nil, err
			}
		}
		updated, err = s.store.UpdateHostTags(ctx, p.WorkspaceID, args.HostID, args.Set, args.Unset, now)
	}
	if err != nil {
		return nil, notFoundError(err, "host", args.HostID)
	}

	s.recordAudit(ctx, p, "host.tags.update", "host", args.HostID, "success", "updated host tags")
	return map[string]any{"host_id": args.HostID, "tags": updated}, nil
}

func (s *Server) getFleetOverview(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Tags       map[string]string `json:"tags"`
		Detail     string            `json:"detail"`
		Compact    *bool             `json:"compact"`
		DriftLimit *int              `json:"drift_limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	useSummary, err := resolveDetailMode(args.Detail, args.Compact, false)
	if err != nil {
		return nil, err
	}
	if err := validateTagFilter(args.Tags); err != nil {
		return nil, err
	}
	if args.DriftLimit != nil && *args.DriftLimit < 0 {
		return nil, errors.New("drift_limit must be zero or greater")
	}
	driftLimit := 15
	if args.DriftLimit != nil {
		driftLimit = *args.DriftLimit
		if driftLimit > 50 {
			driftLimit = 50
		}
	} else if useSummary {
		driftLimit = 5
	}
	overview, err := s.services.Fleet.GetOverviewWithOptions(ctx, p.WorkspaceID, p, service.OverviewOptions{
		Tags:       args.Tags,
		DriftLimit: &driftLimit,
	})
	if err != nil {
		return nil, err
	}
	if !useSummary {
		return overview, nil
	}
	return compactFleetOverviewView(overview), nil
}

func (s *Server) suppressFinding(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Fingerprint  string `json:"fingerprint"`
		Reason       string `json:"reason"`
		HostID       string `json:"host_id"`
		ExpiresHours int    `json:"expires_hours"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("fingerprint", args.Fingerprint); err != nil {
		return nil, err
	}
	if err := requireValue("reason", args.Reason); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var expires *time.Time
	if args.ExpiresHours > 0 {
		when := now.Add(time.Duration(args.ExpiresHours) * time.Hour)
		expires = &when
	}
	suppression := models.Suppression{
		ID:          id.New("sup"),
		WorkspaceID: p.WorkspaceID,
		HostID:      args.HostID,
		Fingerprint: args.Fingerprint,
		Reason:      strings.TrimSpace(args.Reason),
		CreatedBy:   p.ID,
		ExpiresAt:   expires,
		CreatedAt:   now,
	}
	if err := s.store.UpsertSuppression(ctx, suppression); err != nil {
		return nil, err
	}

	hosts, err := s.recalcFingerprintHosts(ctx, p.WorkspaceID, args.Fingerprint, args.HostID)
	if err != nil {
		return nil, err
	}
	s.recordAudit(ctx, p, "finding.suppress", "finding", args.Fingerprint, "success", "suppressed finding")
	return map[string]any{"suppression": suppression, "hosts": hosts}, nil
}

func (s *Server) unsuppressFinding(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("fingerprint", args.Fingerprint); err != nil {
		return nil, err
	}

	if err := s.store.DeleteSuppressionByFingerprint(ctx, p.WorkspaceID, args.Fingerprint); err != nil {
		return nil, err
	}
	hosts, err := s.recalcFingerprintHosts(ctx, p.WorkspaceID, args.Fingerprint, "")
	if err != nil {
		return nil, err
	}
	s.recordAudit(ctx, p, "finding.unsuppress", "finding", args.Fingerprint, "success", "unsuppressed finding")
	return map[string]any{"fingerprint": args.Fingerprint, "hosts": hosts}, nil
}

func (s *Server) upsertAlertChannel(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		ID          string            `json:"id"`
		Name        string            `json:"name"`
		Type        string            `json:"type"`
		Enabled     bool              `json:"enabled"`
		MinSeverity string            `json:"min_severity"`
		Config      map[string]string `json:"config"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("name", args.Name); err != nil {
		return nil, err
	}
	channelType, err := parseChannelType(args.Type)
	if err != nil {
		return nil, err
	}
	if args.Config == nil {
		return nil, errors.New("config is required")
	}
	var existing *models.AlertChannel
	if args.ID != "" {
		found, err := s.store.GetAlertChannel(ctx, p.WorkspaceID, args.ID)
		if err != nil {
			return nil, notFoundError(err, "alert channel", args.ID)
		}
		existing = found
	}
	var minSeverity models.Severity
	if strings.TrimSpace(args.MinSeverity) != "" {
		parsed, err := parseSeverity(args.MinSeverity)
		if err != nil {
			return nil, fmt.Errorf("min_severity: %w", err)
		}
		minSeverity = parsed
	} else if existing != nil && strings.TrimSpace(string(existing.MinSeverity)) != "" {
		minSeverity = existing.MinSeverity
	} else {
		policy, err := s.store.GetPolicy(ctx, p.WorkspaceID)
		if errors.Is(err, store.ErrNotFound) {
			minSeverity = models.SeverityHigh
		} else if err != nil {
			return nil, err
		} else {
			minSeverity = policy.EffectiveDefaultAlertSeverity()
		}
	}

	now := time.Now().UTC()
	channel := models.AlertChannel{
		ID:          args.ID,
		WorkspaceID: p.WorkspaceID,
		Name:        strings.TrimSpace(args.Name),
		Type:        channelType,
		Enabled:     args.Enabled,
		MinSeverity: minSeverity,
		Config:      args.Config,
		UpdatedAt:   now,
	}
	if channel.ID != "" {
		channel.CreatedAt = existing.CreatedAt
		channel.Config = alerts.MergeMaskedConfig(args.Config, existing.Config)
	} else {
		channel.ID = id.New("chan")
		channel.CreatedAt = now
	}
	if err := alerts.ValidateChannelConfig(string(channel.Type), channel.Config); err != nil {
		return nil, fmt.Errorf("invalid channel config: %w", err)
	}
	if err := s.store.UpsertAlertChannel(ctx, channel); err != nil {
		return nil, err
	}
	s.recordAudit(ctx, p, "alert.upsert", "alert_channel", channel.ID, "success", "upserted alert channel")
	return map[string]any{"channel": alerts.MaskChannelSecrets(channel)}, nil
}

func (s *Server) listPendingPairings(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Status string `json:"status"`
		Limit  int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	status := strings.ToLower(strings.TrimSpace(args.Status))
	if status == "" {
		status = "pending"
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}

	var filter models.PairingStatus
	switch status {
	case "all":
	case "pending":
		filter = models.PairingStatusPending
	case "approved":
		filter = models.PairingStatusApproved
	case "rejected":
		filter = models.PairingStatusRejected
	case "consumed":
		filter = models.PairingStatusConsumed
	default:
		return nil, fmt.Errorf("invalid status %q", args.Status)
	}

	pairings, err := s.store.ListHostPairings(ctx, p.WorkspaceID, filter, time.Now().UTC(), limit)
	if err != nil {
		return nil, err
	}
	return map[string]any{"pairings": pairings}, nil
}

func (s *Server) approvePairing(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Code string `json:"code"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("code", args.Code); err != nil {
		return nil, err
	}
	code := strings.TrimSpace(args.Code)
	existing, err := s.store.GetHostPairing(ctx, code)
	if err != nil {
		return nil, pairingTransitionError(err, code)
	}
	wsCount, err := s.store.CountWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	if !(existing.WorkspaceID == p.WorkspaceID || (existing.WorkspaceID == "" && wsCount == 1)) {
		return nil, fmt.Errorf("pairing %q not found", code)
	}
	pairing, err := s.store.ApproveHostPairing(ctx, code, p.WorkspaceID, pairingActor(p), time.Now().UTC())
	if err != nil {
		return nil, pairingTransitionError(err, code)
	}
	s.recordAudit(ctx, p, "pairing.approve", "pairing", pairing.ID, "success", "approved pairing")
	return map[string]any{"pairing": pairing}, nil
}

func (s *Server) rejectPairing(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Code string `json:"code"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("code", args.Code); err != nil {
		return nil, err
	}
	code := strings.TrimSpace(args.Code)
	existing, err := s.store.GetHostPairing(ctx, code)
	if err != nil {
		return nil, pairingTransitionError(err, code)
	}
	wsCount, err := s.store.CountWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	if !(existing.WorkspaceID == p.WorkspaceID || (existing.WorkspaceID == "" && wsCount == 1)) {
		return nil, fmt.Errorf("pairing %q not found", code)
	}
	pairing, err := s.store.RejectHostPairing(ctx, code, p.WorkspaceID, pairingActor(p), time.Now().UTC())
	if err != nil {
		return nil, pairingTransitionError(err, code)
	}
	s.recordAudit(ctx, p, "pairing.reject", "pairing", pairing.ID, "success", "rejected pairing")
	return map[string]any{"pairing": pairing}, nil
}

func pairingActor(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if email := strings.TrimSpace(p.Email); email != "" {
		return email
	}
	if name := strings.TrimSpace(p.Name); name != "" {
		return name
	}
	return p.ID
}

func pairingTransitionError(err error, code string) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("pairing %q not found", code)
	}
	if errors.Is(err, store.ErrConflict) {
		return fmt.Errorf("pairing %q is not pending or has expired", code)
	}
	return err
}

func (s *Server) listWakeups(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	list, err := s.store.ListAgentWakeups(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	masked := make([]models.AgentWakeup, 0, len(list))
	for _, w := range list {
		masked = append(masked, wakeups.MaskWakeupSecrets(w))
	}
	return map[string]any{"wakeups": masked}, nil
}

func (s *Server) upsertWakeup(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		ID              string            `json:"id"`
		Name            string            `json:"name"`
		TargetType      string            `json:"target_type"`
		Enabled         *bool             `json:"enabled"`
		MinSeverity     string            `json:"min_severity"`
		Events          []string          `json:"events"`
		CooldownMinutes *int              `json:"cooldown_minutes"`
		MaxPerHour      *int              `json:"max_per_hour"`
		RepeatMode      *string           `json:"repeat_mode"`
		IncludeMCPToken bool              `json:"include_mcp_token"`
		Config          map[string]string `json:"config"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("name", args.Name); err != nil {
		return nil, err
	}
	if err := requireValue("target_type", args.TargetType); err != nil {
		return nil, err
	}
	if args.Config == nil {
		return nil, errors.New("config is required")
	}

	now := time.Now().UTC()
	w := models.AgentWakeup{
		ID:              strings.TrimSpace(args.ID),
		WorkspaceID:     p.WorkspaceID,
		Name:            strings.TrimSpace(args.Name),
		TargetType:      models.WakeupTargetType(args.TargetType),
		Enabled:         true,
		MinSeverity:     models.Severity(args.MinSeverity),
		Events:          args.Events,
		CooldownMinutes: wakeups.DefaultCooldownMinutes,
		MaxPerHour:      wakeups.DefaultMaxPerHour,
		IncludeMCPToken: args.IncludeMCPToken,
		Config:          args.Config,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if args.Enabled != nil {
		w.Enabled = *args.Enabled
	}
	if args.CooldownMinutes != nil {
		w.CooldownMinutes = *args.CooldownMinutes
	}
	if args.MaxPerHour != nil {
		w.MaxPerHour = *args.MaxPerHour
	}
	var existing *models.AgentWakeup
	if w.ID != "" {
		var err error
		existing, err = s.store.GetAgentWakeup(ctx, p.WorkspaceID, w.ID)
		if err != nil {
			return nil, notFoundError(err, "wakeup", w.ID)
		}
		w.CreatedAt = existing.CreatedAt
		w.Config = wakeups.MergeMaskedWakeupConfig(args.Config, existing.Config)
		w.RepeatMode = existing.RepeatMode
		if strings.TrimSpace(args.MinSeverity) == "" && strings.TrimSpace(string(existing.MinSeverity)) != "" {
			w.MinSeverity = existing.MinSeverity
		}
	} else {
		w.ID = id.New("wkp")
	}
	if args.RepeatMode != nil {
		w.RepeatMode = *args.RepeatMode
	}
	if (existing != nil && existing.IncludeMCPToken) || w.IncludeMCPToken {
		if !auth.CanDelegateWakeupMCPToken(p) {
			return nil, errors.New("forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
		}
	}
	if err := auth.ApplyWakeupDelegation(&w, p); err != nil {
		return nil, errors.New("forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
	}
	defaultSeverity := models.SeverityHigh
	policy, err := s.store.GetPolicy(ctx, p.WorkspaceID)
	if err == nil {
		defaultSeverity = policy.EffectiveDefaultAlertSeverity()
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err := wakeups.ValidateWakeupWithDefault(&w, defaultSeverity); err != nil {
		return nil, err
	}
	if err := s.store.UpsertAgentWakeupIfAuthorized(ctx, w, auth.CanDelegateWakeupMCPToken(p)); err != nil {
		if errors.Is(err, store.ErrForbidden) {
			return nil, errors.New("forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
		}
		return nil, err
	}
	s.recordAudit(ctx, p, "wakeup.upsert", "wakeup", w.ID, "success", "upserted wakeup")
	return map[string]any{"wakeup": wakeups.MaskWakeupSecrets(w)}, nil
}

func (s *Server) deleteWakeup(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		ID string `json:"id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("id", args.ID); err != nil {
		return nil, err
	}
	if err := s.store.DeleteAgentWakeup(ctx, p.WorkspaceID, args.ID); err != nil {
		return nil, notFoundError(err, "wakeup", args.ID)
	}
	s.recordAudit(ctx, p, "wakeup.delete", "wakeup", args.ID, "success", "deleted wakeup")
	return map[string]any{"ok": true, "id": args.ID}, nil
}

func (s *Server) testWakeup(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		ID string `json:"id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("id", args.ID); err != nil {
		return nil, err
	}
	w, err := s.store.GetAgentWakeup(ctx, p.WorkspaceID, args.ID)
	if err != nil {
		s.recordAudit(ctx, p, "wakeup.test", "wakeup", args.ID, "failure", "wakeup not found")
		return nil, notFoundError(err, "wakeup", args.ID)
	}
	if w.IncludeMCPToken && !auth.CanDelegateWakeupMCPToken(p) {
		s.recordAudit(ctx, p, "wakeup.test", "wakeup", args.ID, "failure", "forbidden: missing read permissions for include_mcp_token wakeup")
		return nil, errors.New("forbidden: testing an include_mcp_token wakeup requires alerts:write and all workspace read permissions")
	}
	if s.wakeups == nil {
		s.recordAudit(ctx, p, "wakeup.test", "wakeup", args.ID, "failure", "wakeup dispatcher not configured")
		return nil, errors.New("wakeup dispatcher is not configured")
	}
	ev, err := s.wakeups.TestWakeup(ctx, p.WorkspaceID, *w, s.baseURL)
	if err != nil {
		s.recordAudit(ctx, p, "wakeup.test", "wakeup", args.ID, "failure", "wakeup test delivery failed")
		return nil, err
	}
	s.recordAudit(ctx, p, "wakeup.test", "wakeup", args.ID, "success", "sent test wakeup")
	return map[string]any{"ok": true, "event": ev}, nil
}

func (s *Server) updatePolicy(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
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
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}

	policy, err := s.store.GetPolicy(ctx, p.WorkspaceID)
	if errors.Is(err, store.ErrNotFound) {
		fallback := models.DefaultPolicy(p.WorkspaceID)
		policy = &fallback
	} else if err != nil {
		return nil, err
	}

	previousPolicy := *policy
	complianceChanged := false
	if args.MinAlertSeverity != nil {
		severity, err := parseSeverity(*args.MinAlertSeverity)
		if err != nil {
			return nil, err
		}
		policy.MinAlertSeverity = severity
	}
	if args.DefaultAlertSeverity != nil {
		severity := models.Severity(strings.ToLower(strings.TrimSpace(*args.DefaultAlertSeverity)))
		if !models.ValidAlertSeverity(severity) {
			return nil, fmt.Errorf("invalid default_alert_severity %q", *args.DefaultAlertSeverity)
		}
		policy.DefaultAlertSeverity = severity
	}
	if args.AlertCooldownMinutes != nil {
		if *args.AlertCooldownMinutes < 0 {
			return nil, errors.New("alert_cooldown_minutes must be zero or greater")
		}
		policy.AlertCooldownMinutes = *args.AlertCooldownMinutes
	}
	if args.CertWarnDays != nil {
		if *args.CertWarnDays < 0 {
			return nil, errors.New("cert_warn_days must be zero or greater")
		}
		policy.CertWarnDays = *args.CertWarnDays
	}
	if args.CertHighDays != nil {
		if *args.CertHighDays < 0 {
			return nil, errors.New("cert_high_days must be zero or greater")
		}
		policy.CertHighDays = *args.CertHighDays
	}
	if args.HeartbeatOfflineMins != nil {
		if *args.HeartbeatOfflineMins < 0 {
			return nil, errors.New("heartbeat_offline_mins must be zero or greater")
		}
		policy.HeartbeatOfflineMins = *args.HeartbeatOfflineMins
	}
	if args.EnableOSV != nil {
		policy.EnableOSV = *args.EnableOSV
	}
	if args.FedRAMPMode != nil && policy.FedRAMPMode != *args.FedRAMPMode {
		policy.FedRAMPMode = *args.FedRAMPMode
		complianceChanged = true
	}
	if args.ComplianceBaseline != nil {
		baseline := strings.ToLower(strings.TrimSpace(*args.ComplianceBaseline))
		if !models.ValidComplianceBaseline(baseline) {
			return nil, fmt.Errorf("invalid compliance_baseline %q", *args.ComplianceBaseline)
		}
		if policy.ComplianceBaseline != baseline {
			policy.ComplianceBaseline = baseline
			complianceChanged = true
		}
	}
	if args.FapolicydPolicy != nil {
		fapolicydPolicy := strings.ToLower(strings.TrimSpace(*args.FapolicydPolicy))
		if !models.ValidFapolicydPolicy(fapolicydPolicy) {
			return nil, fmt.Errorf("invalid fapolicyd_policy %q", *args.FapolicydPolicy)
		}
		if policy.FapolicydPolicy != fapolicydPolicy {
			policy.FapolicydPolicy = fapolicydPolicy
			complianceChanged = true
		}
	}
	if args.RuntimeAllowlist != nil {
		policy.RuntimeAllowlist = normalizeAllowlist(*args.RuntimeAllowlist)
	}
	if args.DefaultTriagePrompt != nil {
		prompt := strings.TrimSpace(*args.DefaultTriagePrompt)
		if prompt != "" {
			if err := wakeups.ValidatePromptTemplate(prompt); err != nil {
				return nil, fmt.Errorf("invalid default_triage_prompt: %w", err)
			}
		}
		policy.DefaultTriagePrompt = prompt
	}
	if args.CanaryPaths != nil {
		validated, err := ebpf.ValidateCanaryPaths(*args.CanaryPaths)
		if err != nil {
			return nil, err
		}
		policy.CanaryPaths = validated
	}
	policy.UpdatedAt = time.Now().UTC()

	if err := s.store.UpsertPolicy(ctx, *policy); err != nil {
		return nil, err
	}
	if complianceChanged {
		if err := s.reconcileCompliancePolicy(ctx, p.WorkspaceID, *policy); err != nil {
			_ = s.store.UpsertPolicy(ctx, previousPolicy)
			return nil, err
		}
	}
	s.recordAudit(ctx, p, "policy.update", "policy", p.WorkspaceID, "success", "updated policy")
	return map[string]any{"policy": policy}, nil
}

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
			if finding.Category == models.CategoryCompliance || finding.Category == models.CategoryLogs || finding.Category == models.CategoryRuntime {
				continue
			}
			if finding.Status != models.FindingStatusOpen && finding.Status != models.FindingStatusSuppressed {
				continue
			}
			merged = append(merged, finding)
		}
		merged = append(merged, analyzer.EvaluateComplianceFindings(workspaceID, host, *snap, policy, suppressions)...)
		if _, _, err := s.store.CommitHostAnalysisIfRevision(ctx, workspaceID, host.ID, host.Revision, merged, nil, now); err != nil {
			if errors.Is(err, store.ErrStaleRevision) {
				continue
			}
			return err
		}
	}
	return nil
}

func (s *Server) getComplianceSummary(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Tags    map[string]string `json:"tags"`
		Detail  string            `json:"detail"`
		Compact *bool             `json:"compact"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	useSummary, err := resolveDetailMode(args.Detail, args.Compact, false)
	if err != nil {
		return nil, err
	}
	if err := validateTagFilter(args.Tags); err != nil {
		return nil, err
	}
	hosts, snapshots, findings, policy, err := s.loadComplianceInputs(ctx, p.WorkspaceID, true, args.Tags)
	if err != nil {
		return nil, err
	}
	summary := compliance.BuildSummary(hosts, snapshots, findings, policy, time.Now().UTC(), s.isKEV)
	if !useSummary {
		return summary, nil
	}
	return compactComplianceSummaryView(summary), nil
}

func (s *Server) getCryptoPosture(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Host string            `json:"host"`
		Tags map[string]string `json:"tags"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if err := validateTagFilter(args.Tags); err != nil {
		return nil, err
	}
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	filter := strings.TrimSpace(args.Host)
	if filter != "" || len(args.Tags) > 0 {
		filtered := make([]models.Host, 0, len(hosts))
		for _, host := range hosts {
			if (filter == "" || filter == host.ID || strings.EqualFold(filter, host.Hostname)) && models.MatchHostTags(host.Tags, args.Tags) {
				filtered = append(filtered, host)
			}
		}
		hosts = filtered
	}
	snapshots, err := s.latestSnapshotProjections(ctx, p.WorkspaceID, hosts, "", store.SnapshotProjectionCrypto)
	if err != nil {
		return nil, err
	}
	return compliance.BuildCryptoPosture(hosts, snapshots, args.Host), nil
}

func (s *Server) exportPOAM(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		Status string `json:"status"`
		Family string `json:"family"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}

	hosts, _, findings, policy, err := s.loadComplianceInputs(ctx, p.WorkspaceID, false, nil)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	summary := compliance.BuildSummary(hosts, nil, findings, policy, now, s.isKEV)

	status := strings.ToLower(strings.TrimSpace(args.Status))
	familyPrefix := ""
	if family := strings.ToUpper(strings.TrimSpace(args.Family)); family != "" {
		familyPrefix = family + "-"
	}
	rows := make([]models.ComplianceSLAItem, 0)
	for _, row := range compliance.BuildPOAMRows(hosts, findings, now, s.isKEV) {
		if status != "" && status != "all" && string(row.Status) != status {
			continue
		}
		if familyPrefix != "" && !hasControlFamily(row.Controls, familyPrefix) {
			continue
		}
		rows = append(rows, row)
	}

	return map[string]any{
		"baseline":     summary.Baseline,
		"fedramp_mode": summary.FedRAMPMode,
		"sla":          summary.SLA,
		"rows":         rows,
		"total":        len(rows),
		"generated_at": summary.GeneratedAt,
	}, nil
}

func (s *Server) loadComplianceInputs(ctx context.Context, workspaceID string, includeSnapshots bool, tags map[string]string) ([]models.Host, map[string]*models.Snapshot, []models.Finding, models.Policy, error) {
	hosts, err := s.store.ListHosts(ctx, workspaceID)
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	if len(tags) > 0 {
		matched := make([]models.Host, 0, len(hosts))
		for _, host := range hosts {
			if models.MatchHostTags(host.Tags, tags) {
				matched = append(matched, host)
			}
		}
		hosts = matched
	}

	var snapshots map[string]*models.Snapshot
	var findings []models.Finding
	if len(tags) > 0 && len(hosts) == 0 {
		snapshots = map[string]*models.Snapshot{}
		findings = nil
	} else {
		if includeSnapshots {
			snapshots, err = s.latestSnapshotProjections(ctx, workspaceID, hosts, "", store.SnapshotProjectionCompliance)
			if err != nil {
				return nil, nil, nil, models.Policy{}, err
			}
		}
		filter := store.FindingFilter{}
		if len(tags) > 0 {
			hostIDs := make([]string, len(hosts))
			for i, host := range hosts {
				hostIDs[i] = host.ID
			}
			filter.HostIDs = hostIDs
		}
		findings, err = s.store.ListFindings(ctx, workspaceID, filter)
		if err != nil {
			return nil, nil, nil, models.Policy{}, err
		}
	}

	policy, err := s.store.GetPolicy(ctx, workspaceID)
	if errors.Is(err, store.ErrNotFound) {
		return hosts, snapshots, findings, models.DefaultPolicy(workspaceID), nil
	}
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	return hosts, snapshots, findings, *policy, nil
}

func hasControlFamily(controls []string, prefix string) bool {
	for _, control := range controls {
		if strings.HasPrefix(strings.ToUpper(control), prefix) {
			return true
		}
	}
	return false
}

func (s *Server) recalcFingerprintHosts(ctx context.Context, workspaceID, fingerprint, hostID string) ([]models.Host, error) {
	ids := map[string]struct{}{}
	if hostID != "" {
		ids[hostID] = struct{}{}
	}
	findings, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{})
	if err != nil {
		return nil, err
	}
	for _, finding := range findings {
		if finding.Fingerprint == fingerprint {
			ids[finding.HostID] = struct{}{}
		}
	}

	keys := make([]string, 0, len(ids))
	for key := range ids {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	hosts := make([]models.Host, 0, len(keys))
	for _, affected := range keys {
		host, err := s.recalcHost(ctx, workspaceID, affected)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, *host)
	}
	return hosts, nil
}

func (s *Server) recalcHost(ctx context.Context, workspaceID, hostID string) (*models.Host, error) {
	if err := s.store.RefreshHostPosture(ctx, workspaceID, hostID); err != nil {
		return nil, err
	}
	return s.store.GetHost(ctx, workspaceID, hostID)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func writeRPC(w http.ResponseWriter, status int, id json.RawMessage, result any, rpcErr *rpcError) {
	writeRPCWithOptions(w, status, id, result, rpcErr, false)
}

func writeRPCWithOptions(w http.ResponseWriter, status int, id json.RawMessage, result any, rpcErr *rpcError, omitID bool) {
	response := map[string]any{"jsonrpc": "2.0"}
	if !omitID {
		if id == nil {
			response["id"] = nil
		} else {
			response["id"] = id
		}
	}
	if rpcErr != nil {
		response["error"] = rpcErr
	} else {
		response["result"] = result
	}
	writeJSON(w, status, response)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func textResultValue(value any) map[string]any {
	data, err := json.Marshal(value)
	if err != nil {
		return textResult(err.Error(), true)
	}
	return textResult(string(data), false)
}

func textResult(text string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
}

func decodeArgs(raw json.RawMessage, target any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	return json.Unmarshal(raw, target)
}

func requireValue(name, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}

func validateTagFilter(tags map[string]string) error {
	if len(tags) == 0 {
		return nil
	}
	return models.ValidateHostTags(tags)
}

func cleanInstallPaths(flag string, paths []string) ([]string, error) {
	out := make([]string, 0, len(paths))
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			return nil, fmt.Errorf("%s must not be empty", flag)
		}
		if strings.ContainsAny(path, "\n\r\x00") {
			return nil, fmt.Errorf("%s must not contain newlines or null bytes", flag)
		}
		out = append(out, path)
	}
	return out, nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func curlInstallCmd(installURL string) (string, error) {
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
	quoted := shellQuote(installURL)
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "curl -fsSL --proto '=https' --proto-redir '=https' " + quoted, nil
	case "http":
		if netutil.IsLoopbackHost(host) {
			return "curl -fsSL --proto '=http,https' --proto-redir '=https' " + quoted, nil
		}
		return "", fmt.Errorf("refusing to generate install command for plaintext HTTP server URL")
	default:
		return "", fmt.Errorf("unsupported server URL scheme")
	}
}

func notFoundError(err error, kind, id string) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%s %q not found", kind, id)
	}
	return err
}

func parseSeverity(raw string) (models.Severity, error) {
	value := models.Severity(strings.ToLower(strings.TrimSpace(raw)))
	switch value {
	case models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow, models.SeverityInfo:
		return value, nil
	default:
		return "", fmt.Errorf("invalid severity %q", raw)
	}
}

func parseStatus(raw string) (models.FindingStatus, error) {
	value := models.FindingStatus(strings.ToLower(strings.TrimSpace(raw)))
	switch value {
	case models.FindingStatusOpen, models.FindingStatusSuppressed, models.FindingStatusResolved:
		return value, nil
	default:
		return "", fmt.Errorf("invalid status %q", raw)
	}
}

func parseCategory(raw string) (models.FindingCategory, error) {
	value := models.FindingCategory(strings.ToLower(strings.TrimSpace(raw)))
	switch value {
	case models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH, models.CategoryFirewall, models.CategoryDocker, models.CategoryCVE, models.CategoryTLS, models.CategoryCompliance, models.CategoryFIM, models.CategoryLogs, models.CategoryRuntime:
		return value, nil
	default:
		return "", fmt.Errorf("invalid category %q", raw)
	}
}

func parseChannelType(raw string) (models.AlertChannelType, error) {
	value := models.AlertChannelType(strings.ToLower(strings.TrimSpace(raw)))
	switch value {
	case models.AlertChannelDiscord, models.AlertChannelSlack, models.AlertChannelTelegram, models.AlertChannelEmail, models.AlertChannelPagerDuty, models.AlertChannelWebhook:
		return value, nil
	default:
		return "", fmt.Errorf("invalid channel type %q", raw)
	}
}

func (s *Server) latestSnapshots(ctx context.Context, workspaceID string, hosts []models.Host, hostFilter string) (map[string]*models.Snapshot, error) {
	ids := make([]string, 0, len(hosts))
	for _, host := range hosts {
		if hostFilter == "" || host.ID == hostFilter {
			ids = append(ids, host.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return s.store.GetLatestSnapshots(ctx, workspaceID, ids)
}

func (s *Server) latestSnapshotProjections(ctx context.Context, workspaceID string, hosts []models.Host, hostFilter string, kind store.SnapshotProjectionKind) (map[string]*models.Snapshot, error) {
	ids := make([]string, 0, len(hosts))
	for _, host := range hosts {
		if hostFilter == "" || host.ID == hostFilter {
			ids = append(ids, host.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return s.store.GetLatestSnapshotProjections(ctx, workspaceID, ids, kind)
}

func processMatchesQuery(proc models.ProcessInfo, hostname, q string) bool {
	if strings.Contains(q, " ") {
		return strings.Contains(strings.ToLower(proc.Comm+" "+proc.Args+" "+proc.User+" "+hostname), q)
	}
	return strings.Contains(strings.ToLower(proc.Comm), q) || strings.Contains(strings.ToLower(proc.Args), q) || strings.Contains(strings.ToLower(proc.User), q) || strings.Contains(strings.ToLower(hostname), q)
}

func objectSchema(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{
		"type":       "object",
		"properties": properties,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func stringSchema(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

func integerSchema(description string, minimum int) map[string]any {
	return map[string]any{"type": "integer", "description": description, "minimum": minimum}
}

func boolSchema(description string) map[string]any {
	return map[string]any{"type": "boolean", "description": description}
}

func enumSchema(description string, values ...string) map[string]any {
	return map[string]any{"type": "string", "description": description, "enum": values}
}

func stringArraySchema(description string) map[string]any {
	return map[string]any{
		"type":        "array",
		"description": description,
		"items":       map[string]any{"type": "string"},
	}
}

func normalizeAllowlist(entries []string) []string {
	out := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		key := allowlistDedupKey(entry)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, entry)
	}
	return out
}

func allowlistDedupKey(entry string) string {
	scope, pattern := "", entry
	if idx := strings.IndexByte(entry, ':'); idx > 0 {
		prefix := entry[:idx]
		if !strings.ContainsAny(prefix, "/ \t\r\n") && strings.HasPrefix(strings.ToLower(prefix), "runtime-") {
			scope = strings.ToLower(prefix)
			pattern = strings.TrimSpace(entry[idx+1:])
		}
	}
	if strings.HasPrefix(pattern, "/") && (strings.Contains(pattern, " -") || strings.Contains(pattern, "\t-")) {
		if scope != "" {
			return scope + ":" + pattern
		}
		return pattern
	}
	return strings.ToLower(entry)
}

func configSchema(description string) map[string]any {
	return map[string]any{
		"type":                 "object",
		"description":          description,
		"additionalProperties": map[string]any{"type": "string"},
	}
}
