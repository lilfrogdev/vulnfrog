package api

import (
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/keylock"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/metrics"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/ticketing"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

const (
	defaultBodyLimit  = 1 << 20
	snapshotBodyLimit = 4 << 20
)

var errDeliveryDeferred = errors.New("delivery deferred")

type deliveryQueueDepthReader interface {
	CountPendingDeliveriesByKind(context.Context) (map[string]int, error)
}
type Options struct {
	DisableOutboxWorkers    bool
	OutboxMaxWorkers        int
	OutboxLeaseDuration     time.Duration
	OutboxRetryBackoff      time.Duration
	OutboxPollInterval      time.Duration
	Store                   store.Store
	Auth                    *auth.LocalAdminAuth
	Analyzer                *analyzer.Analyzer
	Triage                  *analyzer.TriageEngine
	Alerts                  *alerts.Router
	LogStore                logstore.LogStore
	BaseURL                 string
	PublicURL               string
	TrustedProxies          []string
	AgentDownloadURL        string
	AirgapMode              bool
	DisableOSVNetwork       bool
	MCPHandler              http.Handler
	Wakeups                 *wakeups.Dispatcher
	OutboundTLSMinVersion   uint16
	OCIOnlineOSVQuerier     analyzer.OSVQuerier
	OCIHubScanner           *oci.HubScanner
	OCIDigestScanConfig     *oci.HubScannerConfig
	RateLimit               *RateLimitConfig
	DisableRateLimit        bool
	OIDC                    *auth.OIDCClient
	OSVClient               *analyzer.OSVClient
	OSVQuerier              analyzer.OSVQuerier
	OfflineBundlePath       string
	OfflineBundlePubKey     *ecdsa.PublicKey
	OfflineBundlePubKeyPath string
	OfflineBundleSHA256     string
	OfflineBundleKeyring    *analyzer.BundleKeyring
	OfflineBundleKeyID      string
	OfflineBundleSignedAt   time.Time
	OfflineBundleVerified   bool
	OfflineBundleMaxAge     time.Duration
	Now                     func() time.Time
	EPSSSpikeThreshold      float64
	AdvisoryRefreshInterval time.Duration
	AdvisoryReevalPageSize  int
	StaleSnapshotThreshold  time.Duration
	Services                *service.Services
	LogRetentionDays        int
	TLSMode                 string
	AgentBinaryDir          string
	AsyncMaxWorkers         int
	AsyncMaxPending         int
	AllowHTTPBootstrap      bool
	DisableAnalysisWorkers  bool
	AnalysisLeaseDuration   time.Duration
	AnalysisRetryBackoff    time.Duration
	MaxDynamicOAuthClients  int
	ProofSigningKey         *ecdsa.PrivateKey
	AutoCloseVerifiedCases  bool
	Metrics                 *metrics.Registry
}

const (
	analysisStatusPending  = "pending"
	analysisStatusComplete = "complete"
	analysisStatusError    = "error"
)

type Server struct {
	outboxWakeCh         chan struct{}
	disableOutboxWorkers bool
	outboxMaxWorkers     int
	outboxLeaseDuration  time.Duration
	outboxRetryBackoff   time.Duration
	outboxPollInterval   time.Duration
	store                store.Store
	auth                 *auth.LocalAdminAuth
	analyzer             *analyzer.Analyzer
	triage               *analyzer.TriageEngine
	alerts               *alerts.Router
	logStore             logstore.LogStore
	configuredURL        string
	trustedProxies       []netip.Prefix
	agentDownloadURL     string
	airgapMode           bool
	disableOSVNetwork    bool
	mcpHandler           http.Handler
	wakeups              *wakeups.Dispatcher
	behavioral           *ebpf.BehavioralEngine
	bgCtx                context.Context
	bgCancel             context.CancelFunc
	bgWG                 sync.WaitGroup
	outboxWakeMu         sync.Mutex
	outboxWakeTimer      *time.Timer
	outboxWakeAt         time.Time
	outboxNextWakeAt     time.Time
	routeConfigLocks     keylock.Locker
	rateLimiter          *rateLimiter
	backtestSem          chan struct{}
	oidc                 *auth.OIDCClient
	allowHTTPBootstrap   bool

	osvClient               *analyzer.OSVClient
	osvTracked              bool
	offlineBundlePath       string
	offlineBundlePubKey     *ecdsa.PublicKey
	offlineBundlePubKeyPath string
	offlineBundleKeyring    *analyzer.BundleKeyring
	offlineBundlePinErr     error
	offlineBundleMaxAge     time.Duration
	now                     func() time.Time
	bundleSHA256            string
	bundleMu                sync.Mutex
	bundleReloadMu          sync.Mutex
	bundleLoaded            bool
	bundleVerified          bool
	bundleKeyID             string
	bundleSignedAt          time.Time
	bundleExpiresAt         time.Time
	bundleReloadGen         uint64
	epssSpikeThreshold      float64
	advisoryRefreshInterval time.Duration
	services                *service.Services
	advisoryReevalPageSize  int
	staleSnapshotThreshold  time.Duration
	advisoryMu              sync.RWMutex
	advisoryLastRefreshAt   time.Time
	advisoryLastError       string
	advisoryDegraded        bool
	bundleDegraded          bool
	bundleLastError         string
	shuttingDown            atomic.Bool
	logRetentionDays        int
	reevalLocksMu           sync.Mutex
	reevalLocks             map[string]chan struct{}
	hostWriteLocks          [64]chan struct{}
	onHostLocksContended    func()
	tlsMode                 string
	agentBinaryDir          string
	asyncQueueMu            sync.Mutex
	asyncWakeGen            uint64
	asyncRunning            int
	asyncMaxWorkers         int
	asyncMaxPending         int
	disableAnalysisWorkers  bool
	analysisLeaseDuration   time.Duration
	analysisRetryBackoff    time.Duration
	maxDynamicOAuthClients  int
	crossOrigin             *http.CrossOriginProtection
	outboundTLSMin          uint16
	ociOSVQuerier           analyzer.OSVQuerier
	ociHubScanner           *oci.HubScanner
	k8sEvalSem              chan struct{}
	ociScanSem              chan struct{}

	oidcMu        sync.Mutex
	oidcUsedTx    map[string]time.Time
	healthMu      sync.Mutex
	healthCache   healthSnapshot
	postureMu     sync.Mutex
	postureLastAt map[string]time.Time

	outboxMetricsMu          sync.Mutex
	outboxMetricsLastAt      time.Time
	outboxMetricsMinInterval time.Duration
	outboxMetricsDraining    bool

	cases           *cases.Reconciler
	metrics         *metrics.Registry
	proofSigningKey *ecdsa.PrivateKey
}

func NewServer(opts Options) *Server {
	an := opts.Analyzer
	osvQuerier := opts.OSVQuerier
	if osvQuerier == nil && opts.OSVClient != nil {
		osvQuerier = opts.OSVClient
	}
	osvTracked := false
	if osvQuerier != nil {
		an = analyzer.New(&trackedOSVQuerier{inner: osvQuerier})
		osvTracked = true
	} else if an == nil {
		an = analyzer.New(nil)
	}
	tlsMode := strings.ToLower(strings.TrimSpace(opts.TLSMode))
	if tlsMode == "" {
		tlsMode = "off"
	}
	outboundTLSMin := opts.OutboundTLSMinVersion
	if outboundTLSMin < tls.VersionTLS12 {
		outboundTLSMin = tls.VersionTLS12
	}
	var ociOSVQuerier analyzer.OSVQuerier
	if !opts.AirgapMode && !opts.DisableOSVNetwork {
		if opts.OCIOnlineOSVQuerier != nil {
			ociOSVQuerier = opts.OCIOnlineOSVQuerier
		} else {
			ociOSVQuerier = analyzer.NewOSVClientWithTLS("", nil, outboundTLSMin)
		}
	}
	triage := opts.Triage
	if triage == nil {
		if opts.AirgapMode {
			triage = analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true})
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
	leaseDuration := opts.AnalysisLeaseDuration
	if leaseDuration <= 0 {
		leaseDuration = 2 * time.Minute
	}
	retryBackoff := opts.AnalysisRetryBackoff
	if retryBackoff <= 0 {
		retryBackoff = 5 * time.Second
	}
	if opts.OutboxMaxWorkers <= 0 {
		opts.OutboxMaxWorkers = 4
	}
	if opts.OutboxLeaseDuration <= 0 {
		opts.OutboxLeaseDuration = time.Minute
	}
	if opts.OutboxRetryBackoff <= 0 {
		opts.OutboxRetryBackoff = 5 * time.Second
	}
	if opts.OutboxPollInterval <= 0 {
		opts.OutboxPollInterval = 5 * time.Second
	}
	if opts.AdvisoryReevalPageSize <= 0 {
		opts.AdvisoryReevalPageSize = 50
	}
	if opts.StaleSnapshotThreshold <= 0 {
		opts.StaleSnapshotThreshold = service.DefaultStaleSnapshotThreshold
	}
	configuredURL := normalizeConfiguredBaseURL(opts.PublicURL)
	if configuredURL == "" {
		configuredURL = normalizeConfiguredBaseURL(opts.BaseURL)
	}
	var bundleSignedAt time.Time
	if !opts.OfflineBundleSignedAt.IsZero() {
		bundleSignedAt = opts.OfflineBundleSignedAt.UTC()
	}
	s := &Server{
		outboxWakeCh:         make(chan struct{}, 1),
		disableOutboxWorkers: opts.DisableOutboxWorkers,
		outboxMaxWorkers:     min(opts.OutboxMaxWorkers, 100),
		outboxLeaseDuration:  opts.OutboxLeaseDuration,
		outboxRetryBackoff:   opts.OutboxRetryBackoff,
		outboxPollInterval:   opts.OutboxPollInterval,
		store:                opts.Store,
		auth:                 opts.Auth,
		analyzer:             an,
		triage:               triage,
		alerts:               opts.Alerts,
		logStore:             opts.LogStore,
		configuredURL:        configuredURL,
		agentDownloadURL:     opts.AgentDownloadURL,
		airgapMode:           opts.AirgapMode,
		disableOSVNetwork:    opts.DisableOSVNetwork,
		mcpHandler:           opts.MCPHandler,
		wakeups:              opts.Wakeups,
		behavioral:           ebpf.NewBehavioralEngine(),
		backtestSem:          make(chan struct{}, 4),
		oidc:                 opts.OIDC,
		allowHTTPBootstrap:   opts.AllowHTTPBootstrap,

		osvClient:                opts.OSVClient,
		osvTracked:               osvTracked,
		offlineBundlePath:        strings.TrimSpace(opts.OfflineBundlePath),
		offlineBundlePubKey:      opts.OfflineBundlePubKey,
		offlineBundlePubKeyPath:  strings.TrimSpace(opts.OfflineBundlePubKeyPath),
		offlineBundleMaxAge:      max(opts.OfflineBundleMaxAge, 0),
		now:                      opts.Now,
		bundleSHA256:             strings.TrimSpace(opts.OfflineBundleSHA256),
		bundleLoaded:             strings.TrimSpace(opts.OfflineBundleSHA256) != "",
		bundleVerified:           opts.OfflineBundleVerified,
		bundleKeyID:              strings.TrimSpace(opts.OfflineBundleKeyID),
		bundleSignedAt:           bundleSignedAt,
		epssSpikeThreshold:       opts.EPSSSpikeThreshold,
		advisoryRefreshInterval:  opts.AdvisoryRefreshInterval,
		advisoryReevalPageSize:   opts.AdvisoryReevalPageSize,
		staleSnapshotThreshold:   opts.StaleSnapshotThreshold,
		logRetentionDays:         max(opts.LogRetentionDays, 0),
		tlsMode:                  tlsMode,
		agentBinaryDir:           strings.TrimSpace(opts.AgentBinaryDir),
		asyncMaxWorkers:          asyncMaxWorkers,
		asyncMaxPending:          asyncMaxPending,
		disableAnalysisWorkers:   opts.DisableAnalysisWorkers,
		analysisLeaseDuration:    leaseDuration,
		analysisRetryBackoff:     retryBackoff,
		maxDynamicOAuthClients:   opts.MaxDynamicOAuthClients,
		crossOrigin:              http.NewCrossOriginProtection(),
		outboundTLSMin:           outboundTLSMin,
		ociOSVQuerier:            ociOSVQuerier,
		k8sEvalSem:               make(chan struct{}, 4),
		ociScanSem:               make(chan struct{}, 4),
		postureLastAt:            make(map[string]time.Time),
		outboxMetricsMinInterval: 5 * time.Second,
		metrics:                  opts.Metrics,
		proofSigningKey:          opts.ProofSigningKey,
	}
	if s.now == nil {
		s.now = time.Now
	}
	if opts.OCIHubScanner != nil {
		s.ociHubScanner = opts.OCIHubScanner
		if opts.AirgapMode {
			s.ociHubScanner.SetAirgapMode(true)
		}
	} else if opts.OCIDigestScanConfig != nil {
		if opts.OCIDigestScanConfig.Enabled {
			cfg := *opts.OCIDigestScanConfig
			cfg.AirgapMode = cfg.AirgapMode || opts.AirgapMode
			if cfg.TLSMinVersion < outboundTLSMin {
				cfg.TLSMinVersion = outboundTLSMin
			}
			if cfg.Now == nil {
				cfg.Now = s.currentTime
			}
			if scanner, err := oci.NewHubScanner(cfg); err == nil {
				s.ociHubScanner = scanner
			} else {
				log.Printf("api: init oci digest scan: %v", err)
			}
		}
	} else {
		s.ociHubScanner = initOCIHubScannerFromEnv(opts.AirgapMode, outboundTLSMin, s.currentTime)
	}
	if s.osvClient != nil {
		s.osvClient.SetOfflineBundleValidator(s.offlineBundleUsable)
	}
	if s.triage != nil {
		s.triage.SetOfflineBundleValidator(s.offlineBundleUsable)
	}
	if opts.OfflineBundleKeyring != nil {
		s.offlineBundleKeyring = opts.OfflineBundleKeyring
	} else if opts.OfflineBundlePubKey != nil {
		if kr, err := analyzer.NewBundleKeyring(opts.OfflineBundlePubKey); err == nil {
			s.offlineBundleKeyring = kr
		} else {
			s.offlineBundlePinErr = fmt.Errorf("pin bundle public key: %w", err)
		}
	} else if s.offlineBundlePubKeyPath != "" {
		if kr, err := analyzer.LoadBundlePublicKeyring(s.offlineBundlePubKeyPath); err == nil {
			s.offlineBundleKeyring = kr
		} else {
			s.offlineBundlePinErr = fmt.Errorf("load pinned bundle public keyring: %w", err)
		}
	}
	if s.offlineBundleMaxAge > 0 && !s.bundleSignedAt.IsZero() {
		s.bundleExpiresAt = s.bundleSignedAt.Add(s.offlineBundleMaxAge)
	}
	if s.maxDynamicOAuthClients <= 0 {
		s.maxDynamicOAuthClients = defaultMaxDynamicOAuthClients
	}
	if s.wakeups != nil {
		s.wakeups.SetBaseURLProvider(s.configuredBaseURL)
	}
	rawProxies := opts.TrustedProxies
	if len(rawProxies) == 0 && opts.RateLimit != nil {
		rawProxies = opts.RateLimit.TrustedProxies
	}
	if proxies, err := netutil.ParseTrustedProxies(rawProxies); err == nil {
		s.trustedProxies = proxies
	}
	s.bgCtx, s.bgCancel = context.WithCancel(context.Background())
	if s.epssSpikeThreshold <= 0 {
		s.epssSpikeThreshold = 0.20
	}
	for i := range s.hostWriteLocks {
		s.hostWriteLocks[i] = make(chan struct{}, 1)
	}
	if opts.Services != nil {
		s.services = opts.Services
	} else {
		s.services = service.New(service.Options{
			Store: s.store, LogStore: s.logStore, AirgapMode: s.airgapMode,
			DisableOSVNetwork: s.disableOSVNetwork, IsKEV: s.isKEV, AdvisoryHealth: s.AdvisoryHealth,
			StaleSnapshotThreshold: s.staleSnapshotThreshold, OutboxLeaseDuration: s.outboxLeaseDuration,
			OutboxRetryBackoff: s.outboxRetryBackoff, WakeOutbox: s.wakeDeliveryOutboxWorkers,
		})
	}
	if !opts.DisableRateLimit {
		cfg := DefaultRateLimitConfig()
		if opts.RateLimit != nil {
			cfg = opts.RateLimit.withDefaults()
		}
		if cfg.Enabled {
			s.rateLimiter = newRateLimiter(cfg)
			s.rateLimiter.trustedProxies = s.trustedProxies
			s.rateLimiter.resolvePrincipal = s.rateLimitResolvePrincipal
		}
	}
	if s.wakeups != nil {
		s.wakeups.SetOnRequeue(s.scheduleDeliveryOutboxWake)
		if configured := s.configuredBaseURL(); configured != "" {
			if _, err := auth.CanonicalMCPEndpoint(configured); err != nil {
				log.Printf("api: canonical base_url invalid for token wakeups: %v", err)
			}
		}
	}
	if s.store != nil {
		s.cases = cases.NewReconciler(cases.ReconcilerOptions{
			Store:             s.store,
			Audit:             s.services.Audit,
			ProofSigningKey:   opts.ProofSigningKey,
			AutoCloseVerified: opts.AutoCloseVerifiedCases,
			OnOutboxWake:      s.wakeDeliveryOutboxWorkers,
			BuildResolveOutbox: func(workspaceID string, host models.Host, c models.Case, now time.Time) []models.DeliveryOutboxItem {
				items := alerts.BuildCaseResolveOutboxItems(workspaceID, host, c, s.configuredBaseURL(), now)
				return append(items, ticketSyncOutboxItem(workspaceID, host, c, now))
			},
			Metrics: s.metrics,
			BuildResolveChannelOutbox: func(workspaceID string, host models.Host, c models.Case, channelID string, now time.Time) *models.DeliveryOutboxItem {
				return alerts.BuildCaseChannelOutboxItem(workspaceID, host, c, channelID, alerts.CaseAlertActionResolve, s.configuredBaseURL(), now)
			},
			OnCaseOpened: func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding) {
				s.wakeDeliveryOutboxWorkers()
			},
		})
	}
	if s.store != nil && !s.disableAnalysisWorkers {
		// Recover orphaned running jobs from any prior process before spawning workers.
		if _, err := s.store.RecoverRunningAnalysisJobs(s.bgCtx, time.Now().UTC()); err != nil {
			log.Printf("api: recover analysis jobs: %v", err)
		}
		s.wakeAnalysisWorkers()
	}
	return s
}
func (s *Server) currentTime() time.Time {
	if s.now == nil {
		return time.Now().UTC()
	}
	return s.now().UTC()
}
func (s *Server) bundleExpiredLocked(now time.Time) (bool, string) {
	if s.offlineBundleMaxAge <= 0 || !s.bundleLoaded {
		return false, ""
	}
	if !s.bundleVerified || s.bundleSignedAt.IsZero() {
		return true, "Offline bundle freshness requires a verified signed bundle"
	}
	expiresAt := s.bundleSignedAt.Add(s.offlineBundleMaxAge)
	if now.After(expiresAt) {
		return true, fmt.Sprintf("Offline bundle expired at %s (max_age %s)", expiresAt.UTC().Format(time.RFC3339), s.offlineBundleMaxAge)
	}
	if s.bundleSignedAt.After(now.Add(analyzer.BundleMaxFutureSkew)) {
		return true, fmt.Sprintf("Offline bundle signed_at %s exceeds allowed future skew", s.bundleSignedAt.UTC().Format(time.RFC3339))
	}
	return false, ""
}
func (s *Server) offlineBundleUsable() bool {
	s.bundleMu.Lock()
	defer s.bundleMu.Unlock()
	expired, _ := s.bundleExpiredLocked(s.currentTime())
	return !expired
}

type bundleHealthState struct {
	configured    bool
	loaded        bool
	verified      bool
	keyID         string
	signedAt      time.Time
	expiresAt     time.Time
	hasMaxAge     bool
	expired       bool
	expiredReason string
}

func (s *Server) snapshotBundleHealth(now time.Time) bundleHealthState {
	s.bundleMu.Lock()
	defer s.bundleMu.Unlock()
	expired, reason := s.bundleExpiredLocked(now)
	return bundleHealthState{
		configured:    s.offlineBundlePath != "",
		loaded:        s.bundleLoaded,
		verified:      s.bundleVerified,
		keyID:         s.bundleKeyID,
		signedAt:      s.bundleSignedAt,
		expiresAt:     s.bundleExpiresAt,
		hasMaxAge:     s.offlineBundleMaxAge > 0,
		expired:       expired,
		expiredReason: reason,
	}
}
func (s *Server) Services() *service.Services        { return s.services }
func (s *Server) CasesReconciler() *cases.Reconciler { return s.cases }
func (s *Server) RunCaseReconcilerLoop(ctx context.Context) {
	if s.cases == nil {
		return
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		for ctx.Err() == nil {
			n, err := s.cases.ReconcilePendingBatch(ctx, 32)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("api: case reconciler batch: %v", err)
				}
				break
			}
			if n < 32 {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *Server) MarkShuttingDown() { s.shuttingDown.Store(true) }
func (s *Server) AdvisoryHealth() service.AdvisoryHealth {
	return s.advisoryHealthWithBundle(s.snapshotBundleHealth(s.currentTime()))
}
func (s *Server) advisoryHealthWithBundle(bs bundleHealthState) service.AdvisoryHealth {
	s.advisoryMu.RLock()
	at, msg, degraded := s.advisoryLastRefreshAt, s.advisoryLastError, s.advisoryDegraded
	bundleDegraded, bundleErr := s.bundleDegraded, s.bundleLastError
	s.advisoryMu.RUnlock()
	if bundleDegraded {
		degraded = true
		msg = bundleErr
	}
	if bs.expired {
		degraded = true
		msg = bs.expiredReason
	}
	a := service.AdvisoryHealth{Status: models.AdvisoryStatusFresh}
	if !at.IsZero() {
		a.LastRefreshAt = &at
	}
	switch {
	case bs.expired:
		a.Status = models.AdvisoryStatusDegraded
		a.LastError = msg
	case s.airgapMode && ((s.offlineBundlePath == "" && !bs.loaded) || !degraded):
		a.Status = models.AdvisoryStatusAirgap
	case !s.airgapMode && s.disableOSVNetwork && s.offlineBundlePath == "":
		a.Status = models.AdvisoryStatusDisabled
	case degraded:
		a.Status = models.AdvisoryStatusDegraded
		a.LastError = msg
	case !at.IsZero() && s.advisoryRefreshInterval > 0 && time.Since(at) > max(2*s.advisoryRefreshInterval, 2*time.Hour):
		a.Status = models.AdvisoryStatusStale
	}
	return a
}
func (s *Server) recordAdvisoryOutcome(at time.Time, errMsg string) {
	summary := []rune(collectors.ScrubSecrets(errMsg))
	s.advisoryMu.Lock()
	defer s.advisoryMu.Unlock()
	s.advisoryDegraded = errMsg != ""
	s.advisoryLastError = string(summary[:min(len(summary), 160)])
	if errMsg == "" {
		s.advisoryLastRefreshAt = at
	}
}
func (s *Server) recordBundleOutcome(errMsg string) {
	summary := []rune(collectors.ScrubSecrets(errMsg))
	s.advisoryMu.Lock()
	defer s.advisoryMu.Unlock()
	s.bundleDegraded = errMsg != ""
	s.bundleLastError = string(summary[:min(len(summary), 160)])
}
func (s *Server) rateLimitResolvePrincipal(r *http.Request, tier string) (string, *http.Request) {
	if s.auth == nil {
		return "", r
	}
	switch tier {
	case "agent":
		if r.Header.Get("Authorization") == "" {
			return "", r
		}
		if p, err := s.auth.AuthenticateAgentRequest(r); err == nil && p != nil && p.Kind == auth.PrincipalAgent && p.HostID != "" {
			return "agt:" + p.HostID, r.WithContext(auth.WithPrincipal(r.Context(), p))
		}
	case "api":
		_, hasBearer := r.Header["Authorization"]
		_, cookieErr := r.Cookie(auth.SessionCookieName)
		if !hasBearer && cookieErr != nil {
			return "", r
		}
		if p, err := s.auth.AuthenticateRequest(r); err == nil && p != nil && p.Kind != auth.PrincipalAgent && p.ID != "" {
			return "usr:" + p.ID, r.WithContext(auth.WithPrincipal(r.Context(), p))
		}
	}
	return "", r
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
		s.stopOutboxWakeTimer()
		return false
	}
}

// loadWorkspacePolicy falls back to defaults only when no policy has been stored yet.
func (s *Server) loadWorkspacePolicy(ctx context.Context, workspaceID string) (*models.Policy, error) {
	policy, err := s.store.GetPolicy(ctx, workspaceID)
	if err == nil {
		return policy, nil
	}
	if errors.Is(err, store.ErrNotFound) {
		fallback := models.DefaultPolicy(workspaceID)
		return &fallback, nil
	}
	return nil, err
}
func (s *Server) hasVerifiedOfflineBundle() bool {
	s.bundleMu.Lock()
	defer s.bundleMu.Unlock()
	if !s.bundleLoaded {
		return false
	}
	expired, _ := s.bundleExpiredLocked(s.currentTime())
	return !expired
}

type osvAttemptKey struct{}
type osvAttemptState struct {
	executed atomic.Bool
	failed   atomic.Bool
}
type trackedOSVQuerier struct {
	inner analyzer.OSVQuerier
}

func (t *trackedOSVQuerier) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	res, _, err := t.QueryBatchReport(ctx, pkgs)
	return res, err
}

func (t *trackedOSVQuerier) QueryBatchReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, analyzer.OSVBatchReport, error) {
	st, _ := ctx.Value(osvAttemptKey{}).(*osvAttemptState)
	if st != nil {
		st.executed.Store(true)
	}
	var res map[string][]analyzer.Vulnerability
	var report analyzer.OSVBatchReport
	var err error
	if reporter, ok := t.inner.(analyzer.OSVBatchReporter); ok {
		res, report, err = reporter.QueryBatchReport(ctx, pkgs)
	} else if bundle, ok := t.inner.(*analyzer.OfflineBundle); ok {
		res, report, err = bundle.QueryBatchOSVReport(ctx, pkgs)
	} else {
		res, err = t.inner.QueryBatch(ctx, pkgs)
		report.OSVEvaluated = true
		report.OSVErr = err
		if analyzer.HasPackageKeyEcosystemCollision(pkgs) {
			report.PackageKeyCollision = true
			report.CoarseCollisionDiscarded = true
		}
	}
	if st != nil && (err != nil || report.Incomplete()) {
		st.failed.Store(true)
	}
	return res, report, err
}
func withOSVAttemptTracker(ctx context.Context) (context.Context, *osvAttemptState) {
	st := &osvAttemptState{}
	return context.WithValue(ctx, osvAttemptKey{}, st), st
}
func (s *Server) osvOutcomeRecorded(policy *models.Policy, attempt *osvAttemptState, hasPackages bool) bool {
	if !s.osvTracked || policy == nil || !policy.EnableOSV {
		return false
	}
	if s.airgapMode && !s.hasVerifiedOfflineBundle() {
		return false
	}
	if s.disableOSVNetwork && !s.hasVerifiedOfflineBundle() {
		return false
	}
	if hasPackages && (attempt == nil || !attempt.executed.Load()) {
		return false
	}
	return true
}

// AnalysisPendingCount counts queued or running analysis jobs; a non-nil hostIDs slice narrows the scope.
func (s *Server) AnalysisPendingCount(workspaceID string, hostIDs []string) int {
	if s.store == nil {
		return 0
	}
	count, err := s.store.CountPendingAnalysisJobs(context.Background(), workspaceID, hostIDs)
	if err != nil {
		return 0
	}
	return count
}

// HostAnalysisStatus returns pending, complete, error, or "" when unknown.
func (s *Server) HostAnalysisStatus(workspaceID, hostID string) string {
	if s.store == nil {
		return ""
	}
	job, err := s.store.GetHostAnalysisJob(context.Background(), workspaceID, hostID)
	if err != nil {
		return ""
	}
	switch job.Status {
	case models.AnalysisJobStatusPending, models.AnalysisJobStatusRunning:
		return analysisStatusPending
	case models.AnalysisJobStatusCompleted:
		return analysisStatusComplete
	case models.AnalysisJobStatusFailed:
		return analysisStatusError
	default:
		return ""
	}
}

// currentWakeGen reports the wake generation used to decide when an idle worker should retry.
func (s *Server) currentWakeGen() uint64 {
	s.asyncQueueMu.Lock()
	defer s.asyncQueueMu.Unlock()
	return s.asyncWakeGen
}
func (s *Server) wakeDeliveryOutboxWorkers() {
	select {
	case s.outboxWakeCh <- struct{}{}:
	default:
	}
}
func (s *Server) scheduleDeliveryOutboxWake(delay time.Duration) {
	if delay <= 0 {
		if s.bgCtx.Err() == nil {
			s.wakeDeliveryOutboxWorkers()
		}
		return
	}
	s.outboxWakeMu.Lock()
	defer s.outboxWakeMu.Unlock()
	if s.bgCtx.Err() != nil {
		return
	}
	target := time.Now().Add(delay)
	if s.outboxWakeTimer == nil {
		s.armOutboxWakeLocked(target, delay)
		return
	}
	if target.Before(s.outboxWakeAt) {
		if s.outboxWakeAt.After(s.outboxNextWakeAt) {
			s.outboxNextWakeAt = s.outboxWakeAt
		}
		s.outboxWakeTimer.Stop()
		s.armOutboxWakeLocked(target, delay)
		return
	}
	if target.After(s.outboxNextWakeAt) {
		s.outboxNextWakeAt = target
	}
}
func (s *Server) stopOutboxWakeTimer() {
	s.outboxWakeMu.Lock()
	if s.outboxWakeTimer != nil {
		s.outboxWakeTimer.Stop()
		s.outboxWakeTimer = nil
	}
	s.outboxWakeAt = time.Time{}
	s.outboxNextWakeAt = time.Time{}
	s.outboxWakeMu.Unlock()
}
func (s *Server) armOutboxWakeLocked(target time.Time, delay time.Duration) {
	s.outboxWakeAt = target
	var t *time.Timer
	t = time.AfterFunc(delay, func() {
		s.outboxWakeMu.Lock()
		if s.outboxWakeTimer != t {
			s.outboxWakeMu.Unlock()
			return
		}
		next := s.outboxNextWakeAt
		s.outboxWakeTimer = nil
		s.outboxWakeAt = time.Time{}
		s.outboxNextWakeAt = time.Time{}
		if !next.IsZero() && s.bgCtx.Err() == nil {
			if rem := time.Until(next); rem > 0 {
				s.armOutboxWakeLocked(next, rem)
			}
		}
		s.outboxWakeMu.Unlock()
		if s.bgCtx.Err() == nil {
			s.wakeDeliveryOutboxWorkers()
		}
	})
	s.outboxWakeTimer = t
}
func (s *Server) WakeDeliveryOutboxWorkers() { s.wakeDeliveryOutboxWorkers() }
func (s *Server) RunDeliveryOutboxLoop(ctx context.Context) {
	if s.disableOutboxWorkers || s.store == nil {
		return
	}
	defer s.stopOutboxWakeTimer()
	ticker := time.NewTicker(s.outboxPollInterval)
	defer ticker.Stop()
	for {
		for ctx.Err() == nil && s.ProcessDeliveryOutboxOnce(ctx) > 0 {
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.outboxWakeCh:
		}
	}
}
func (s *Server) ProcessDeliveryOutboxOnce(ctx context.Context) int {
	if s.store == nil || ctx.Err() != nil {
		return 0
	}
	var (
		items []models.DeliveryOutboxItem
		err   error
	)
	now := time.Now().UTC()
	if s.logStore != nil {
		items, err = s.store.ClaimPendingDeliveries(ctx, now, s.outboxLeaseDuration, s.outboxMaxWorkers)
	} else {
		items, err = s.store.ClaimPendingDeliveriesByKinds(ctx, []string{
			models.DeliveryKindAlert,
			models.DeliveryKindWakeup,
			models.DeliveryKindCaseAlert,
			models.DeliveryKindCaseWakeup,
			models.DeliveryKindCaseOpened,
			models.DeliveryKindSIEMExport,
			models.DeliveryKindTicketSync,
		}, now, s.outboxLeaseDuration, s.outboxMaxWorkers)
	}
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("outbox: claim failed: %v", err)
		}
		s.maybeUpdateDeliveryQueueMetrics(ctx, false, false)
		return 0
	}
	var wg sync.WaitGroup
	for _, item := range items {
		wg.Add(1)
		go func() { defer wg.Done(); s.processDelivery(ctx, item) }()
	}
	wg.Wait()
	if len(items) > 0 {
		s.healthMu.Lock()
		s.healthCache = healthSnapshot{}
		s.healthMu.Unlock()
	}
	switch {
	case len(items) == s.outboxMaxWorkers:
		s.maybeUpdateDeliveryQueueMetrics(ctx, true, false)
	case len(items) > 0:
		s.maybeUpdateDeliveryQueueMetrics(ctx, false, true)
	default:
		s.maybeUpdateDeliveryQueueMetrics(ctx, false, false)
	}
	return len(items)
}
func deliveryMetricKind(kind string) string {
	switch kind {
	case models.DeliveryKindAudit:
		return "audit"
	case models.DeliveryKindAlert, models.DeliveryKindCaseAlert:
		return "alert"
	case models.DeliveryKindWakeup, models.DeliveryKindCaseWakeup:
		return "wakeup"
	case models.DeliveryKindSIEMExport, models.DeliveryKindTicketSync:
		return "other"
	default:
		return "other"
	}
}
func (s *Server) maybeUpdateDeliveryQueueMetrics(ctx context.Context, draining bool, force bool) {
	if s.metrics == nil || s.store == nil {
		return
	}
	interval := s.outboxMetricsMinInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	now := s.currentTime()
	s.outboxMetricsMu.Lock()
	defer s.outboxMetricsMu.Unlock()
	effectiveForce := force
	if draining {
		s.outboxMetricsDraining = true
	} else if s.outboxMetricsDraining {
		effectiveForce = true
	}
	elapsed := now.Sub(s.outboxMetricsLastAt)
	if !effectiveForce && !s.outboxMetricsLastAt.IsZero() && elapsed >= 0 && elapsed < interval {
		return
	}
	if s.updateDeliveryQueueMetricsLocked(ctx) {
		s.outboxMetricsLastAt = now
		if !draining {
			s.outboxMetricsDraining = false
		}
	} else if force {
		s.outboxMetricsDraining = true
	}
}
func (s *Server) latestSnapshotProjections(ctx context.Context, workspaceID string, hosts []models.Host, kind store.SnapshotProjectionKind) (map[string]*models.Snapshot, error) {
	if len(hosts) == 0 {
		return map[string]*models.Snapshot{}, nil
	}
	ids := make([]string, len(hosts))
	for i := range hosts {
		ids[i] = hosts[i].ID
	}
	return s.store.GetLatestSnapshotProjections(ctx, workspaceID, ids, kind)
}
func (s *Server) updateDeliveryQueueMetricsLocked(ctx context.Context) bool {
	if s.metrics == nil || s.store == nil {
		return false
	}
	reader, ok := s.store.(deliveryQueueDepthReader)
	if !ok {
		return false
	}
	counts, err := reader.CountPendingDeliveriesByKind(ctx)
	if err != nil {
		return false
	}
	totals := map[string]int{"alert": 0, "wakeup": 0, "audit": 0, "other": 0}
	for kind, count := range counts {
		totals[deliveryMetricKind(kind)] += count
	}
	for kind, count := range totals {
		s.metrics.SetDeliveryQueueDepth(kind, count)
	}
	return true
}
func (s *Server) processDelivery(ctx context.Context, item models.DeliveryOutboxItem) {
	deadline := time.Now().UTC().Add(s.outboxLeaseDuration)
	if item.LeaseUntil != nil && item.LeaseUntil.Before(deadline) {
		deadline = *item.LeaseUntil
	}
	attempt, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	err := errors.New("delivery handler unavailable")
	var cancelled bool
	switch item.Kind {
	case models.DeliveryKindAudit:
		err = s.deliverAuditOutboxItem(attempt, item)
	case models.DeliveryKindAlert, models.DeliveryKindCaseAlert:
		if s.alerts != nil {
			cancelled, err = s.alerts.DeliverOutboxItemWithOutcome(attempt, item)
		}
	case models.DeliveryKindWakeup, models.DeliveryKindCaseWakeup:
		if s.wakeups != nil {
			cancelled, err = s.wakeups.DeliverOutboxItemWithOutcome(attempt, item)
		}
	case models.DeliveryKindCaseOpened:
		err = s.deliverCaseOpenedOutboxItem(attempt, item)
	case models.DeliveryKindSIEMExport:
		err = ocsf.DeliverOutboxItem(attempt, s.store, item)
	case models.DeliveryKindTicketSync:
		err = ticketing.DeliverTicketSyncOutboxItem(attempt, s.store, item)
	}
	metricKind := deliveryMetricKind(item.Kind)
	if errors.Is(err, errDeliveryDeferred) || (cancelled && err == nil) {
		if s.metrics != nil {
			s.metrics.IncDeliveryAttempt(metricKind, "suppressed")
		}
		return
	}
	now := time.Now().UTC()
	if err != nil && ctx.Err() != nil {
		return
	}
	save, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	outcome := "failed"
	if err == nil {
		err = s.store.MarkDeliverySucceededFenced(save, item.ID, item.Attempts, now)
		if err == nil {
			outcome = "delivered"
		}
	} else if errors.Is(err, auth.ErrWakeupDelegationDenied) || errors.Is(err, auth.ErrForbidden) || errors.Is(err, alerts.ErrInvalidAlertPayload) || errors.Is(err, ocsf.ErrSinkDestinationChanged) {
		err = s.store.MarkDeliveryDeadLetterFenced(save, item.ID, item.Attempts, collectors.ScrubSecrets(err.Error()), now)
		if err == nil {
			outcome = "dead_letter"
		}
	} else if item.Kind == models.DeliveryKindTicketSync && errors.Is(err, store.ErrTicketReservationPending) {
		backoff := min(s.outboxRetryBackoff, 30*time.Minute) << min(max(item.Attempts-1, 0), 6)
		err = s.store.RequeueDeliveryFenced(save, item.ID, item.Attempts, now.Add(min(backoff, 30*time.Minute)), now)
		if err == nil {
			outcome = "retried"
		}
	} else {
		base := s.outboxRetryBackoff
		if slices.Contains([]string{models.DeliveryKindAlert, models.DeliveryKindCaseAlert, models.DeliveryKindWakeup, models.DeliveryKindCaseWakeup}, item.Kind) {
			if p, perr := s.store.GetPolicy(save, item.WorkspaceID); perr == nil && p != nil && p.NotificationRetrySeconds != nil {
				base = notification.EffectiveRetryDelay(p)
			}
		}
		backoff := min(base, 30*time.Minute) << min(max(item.Attempts-1, 0), 6)
		var deadLetter bool
		deadLetter, err = s.store.MarkDeliveryRetryOrDeadLetterFenced(save, item.ID, item.Attempts, collectors.ScrubSecrets(err.Error()), now.Add(min(backoff, 30*time.Minute)), now)
		if err == nil {
			if deadLetter {
				outcome = "dead_letter"
			} else {
				outcome = "retried"
			}
		}
	}
	if s.metrics != nil {
		s.metrics.IncDeliveryAttempt(metricKind, outcome)
	}
	if err != nil {
		log.Printf("outbox: update failed for %s: %v", item.ID, err)
	}
}

var routeRecheckCaseStates = []models.CaseState{models.CaseStateOpen, models.CaseStateInvestigating, models.CaseStateChangeProposed, models.CaseStateDeployed, models.CaseStateVerificationBlocked}

func routeRecheckEligible(c models.Case) bool {
	return c.ClosedMs == nil && c.DetachedMs == nil && slices.Contains(routeRecheckCaseStates, c.State)
}
func (s *Server) enqueueRouteRecheckOutbox(ctx context.Context, workspaceID, dedupeKey string, p cases.CaseOpenedOutboxPayload, next time.Time) error {
	payloadJSON, _ := json.Marshal(p)
	_, err := s.store.EnqueueDelivery(ctx, models.DeliveryOutboxItem{WorkspaceID: workspaceID, Kind: models.DeliveryKindCaseOpened, DedupeKey: dedupeKey, PayloadJSON: string(payloadJSON), NextAttemptAt: next})
	return err
}
func alertRouteSig(ch models.AlertChannel) string {
	b, _ := json.Marshal([]any{ch.Enabled, ch.MinSeverity, ch.HostTags, ch.Categories})
	return string(b)
}
func wakeupRouteSig(w models.AgentWakeup) string {
	b, _ := json.Marshal([]any{w.Enabled, w.MinSeverity, w.HostTags, w.Categories, w.Events})
	return string(b)
}
func policyRouteSig(p models.Policy) string {
	b, _ := json.Marshal([]any{p.EnforceMinAlertSeverity, p.MinAlertSeverity})
	return string(b)
}
func (s *Server) routeRecheckOutboxItem(workspaceID, hostID, targetKind, targetID, reason, expectedSig string) models.DeliveryOutboxItem {
	payloadJSON, _ := json.Marshal(cases.CaseOpenedOutboxPayload{HostID: hostID, RouteRecheck: true, TargetKind: targetKind, TargetID: targetID, ExpectedRouteSig: expectedSig})
	return models.DeliveryOutboxItem{WorkspaceID: workspaceID, Kind: models.DeliveryKindCaseOpened, DedupeKey: "route_recheck:" + reason + ":" + targetKind + ":" + targetID + ":" + hostID + ":" + id.New("rr"), PayloadJSON: string(payloadJSON), NextAttemptAt: time.Now().UTC()}
}
func (s *Server) stageRouteRecheckSweep(ctx context.Context, workspaceID, hostID, targetKind, targetID, reason, expectedSig string) error {
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := s.store.EnqueueDelivery(save, s.routeRecheckOutboxItem(workspaceID, hostID, targetKind, targetID, reason, expectedSig))
	return err
}
func (s *Server) enqueueRouteRecheckSweep(ctx context.Context, workspaceID, hostID, targetKind, targetID, reason string) error {
	if err := s.stageRouteRecheckSweep(ctx, workspaceID, hostID, targetKind, targetID, reason, ""); err != nil {
		return err
	}
	s.wakeDeliveryOutboxWorkers()
	return nil
}
func (s *Server) routeRecheckConfigReady(ctx context.Context, workspaceID string, p cases.CaseOpenedOutboxPayload, policy models.Policy) (bool, error) {
	if p.ExpectedRouteSig == "" {
		return true, nil
	}
	switch p.TargetKind {
	case "alert_channel":
		ch, err := s.store.GetAlertChannel(ctx, workspaceID, p.TargetID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && ch == nil) {
			return false, nil
		}
		return err == nil && alertRouteSig(*ch) == p.ExpectedRouteSig, err
	case "wakeup":
		w, err := s.store.GetAgentWakeup(ctx, workspaceID, p.TargetID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && w == nil) {
			return false, nil
		}
		return err == nil && wakeupRouteSig(*w) == p.ExpectedRouteSig, err
	default:
		return policyRouteSig(policy) == p.ExpectedRouteSig, nil
	}
}

func routeRecheckLockKey(workspaceID string, p cases.CaseOpenedOutboxPayload) string {
	if p.TargetKind != "" && p.TargetID != "" {
		return p.TargetKind + ":" + workspaceID + ":" + p.TargetID
	}
	if p.CaseID == "" && p.HostID == "" && p.RouteRecheck {
		return "policy:" + workspaceID
	}
	return ""
}
func (s *Server) dispatchCaseOpenedForCase(ctx context.Context, workspaceID string, c models.Case, policy models.Policy, targetKind, targetID string, routeRecheck bool) error {
	host, err := s.store.GetHost(ctx, workspaceID, c.HostID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if host == nil {
		return nil
	}
	openRes, err := s.store.LoadOpenCaseFindings(ctx, workspaceID, c.ID)
	if err != nil {
		return err
	}
	if len(openRes.Findings) == 0 {
		return nil
	}
	c.Severity = models.Severity(firstNonEmpty(string(openRes.MaxSeverity), string(models.SeverityInfo)))
	configured := s.configuredBaseURL()
	if (targetKind == "" || targetKind == "alert_channel") && s.alerts != nil {
		if err := s.alerts.DispatchCaseEventForChannel(ctx, workspaceID, *host, c, alerts.CaseAlertActionTrigger, policy, configured, targetID); err != nil {
			return err
		}
	}
	if (targetKind == "" || targetKind == "wakeup") && s.wakeups != nil {
		if err := s.wakeups.EnqueueCaseFindingsFiltered(ctx, workspaceID, *host, c, openRes.Findings, configured, targetID, routeRecheck); err != nil {
			return err
		}
	}
	return nil
}
func (s *Server) hostInMaintenance(ctx context.Context, workspaceID, hostID string, now time.Time) (bool, time.Time, error) {
	host, err := s.store.GetHost(ctx, workspaceID, hostID)
	if errors.Is(err, store.ErrNotFound) {
		return false, time.Time{}, nil
	}
	if err != nil || host == nil {
		return false, time.Time{}, err
	}
	return alerts.ActiveMaintenanceEndsAt(ctx, s.store, workspaceID, *host, now)
}

func (s *Server) deliverCaseOpenedOutboxItem(ctx context.Context, item models.DeliveryOutboxItem) error {
	var payload cases.CaseOpenedOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		return err
	}
	if key := routeRecheckLockKey(item.WorkspaceID, payload); key != "" {
		defer s.routeConfigLocks.Lock(key)()
	}
	policy, err := s.loadWorkspacePolicy(ctx, item.WorkspaceID)
	if err != nil {
		return err
	}
	if ready, err := s.routeRecheckConfigReady(ctx, item.WorkspaceID, payload, *policy); err != nil || !ready {
		return err
	}
	if strings.TrimSpace(payload.CaseID) == "" {
		if !payload.RouteRecheck {
			return nil
		}
		page, err := s.store.ListCases(ctx, item.WorkspaceID, store.CaseFilter{HostID: payload.HostID, States: routeRecheckCaseStates, Cursor: payload.Cursor, Limit: 100, OrderByID: true})
		if err != nil {
			return err
		}
		for _, c := range page {
			inMaint, endsAt, err := s.hostInMaintenance(ctx, item.WorkspaceID, c.HostID, time.Now().UTC())
			if err != nil {
				return err
			}
			if inMaint {
				p := payload
				p.CaseID, p.HostID, p.Episode, p.OpenSeverity = c.ID, c.HostID, c.Episode, c.Severity
				if err := s.enqueueRouteRecheckOutbox(ctx, item.WorkspaceID, item.DedupeKey+":m:"+c.ID, p, endsAt); err != nil {
					return err
				}
				continue
			}
			if err := s.dispatchCaseOpenedForCase(ctx, item.WorkspaceID, c, *policy, payload.TargetKind, payload.TargetID, true); err != nil {
				return err
			}
		}
		if len(page) == 100 {
			payload.Cursor = page[len(page)-1].ID
			if err := s.enqueueRouteRecheckOutbox(ctx, item.WorkspaceID, item.DedupeKey+":p:"+payload.Cursor, payload, time.Now().UTC()); err != nil {
				return err
			}
		}
		s.wakeDeliveryOutboxWorkers()
		return nil
	}
	c, err := s.store.GetCase(ctx, item.WorkspaceID, payload.CaseID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if c == nil || !routeRecheckEligible(*c) {
		return nil
	}
	now := time.Now().UTC()
	inMaint, endsAt, err := s.hostInMaintenance(ctx, item.WorkspaceID, c.HostID, now)
	if err != nil {
		return err
	}
	if inMaint {
		if err := s.store.DeferDeliveryFenced(ctx, item.ID, item.Attempts, endsAt, now); err != nil {
			return err
		}
		return errDeliveryDeferred
	}
	if err := s.dispatchCaseOpenedForCase(ctx, item.WorkspaceID, *c, *policy, payload.TargetKind, payload.TargetID, payload.RouteRecheck); err != nil {
		return err
	}
	s.wakeDeliveryOutboxWorkers()
	return nil
}
func (s *Server) updateAnalysisQueueMetric(ctx context.Context) {
	if s.metrics == nil || s.store == nil {
		return
	}
	stats, err := s.store.AnalysisJobStats(ctx, "", nil, time.Now().UTC())
	if err != nil {
		return
	}
	s.metrics.SetAnalysisQueueDepth(stats.Pending + stats.Running)
}

// RunAnalysisRecoveryLoop periodically wakes idle workers to pick up retried or lease-expired jobs.
func (s *Server) RunAnalysisRecoveryLoop(ctx context.Context) {
	if s.store == nil || s.disableAnalysisWorkers || ctx.Err() != nil {
		return
	}
	s.updateAnalysisQueueMetric(ctx)
	s.wakeAnalysisWorkers()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.updateAnalysisQueueMetric(ctx)
			s.wakeAnalysisWorkers()
		}
	}
}
func (s *Server) dispatchAlertsAsync(workspaceID string, host models.Host, findings []models.Finding, policy models.Policy, baseURL string) {
	if s.alerts == nil || len(findings) == 0 {
		return
	}
	copied := append([]models.Finding(nil), findings...)
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		ctx, cancel := context.WithTimeout(s.bgCtx, 35*time.Second)
		defer cancel()
		s.alerts.DispatchFindings(ctx, workspaceID, host, copied, policy, baseURL)
		s.wakeDeliveryOutboxWorkers()
	}()
}
func (s *Server) dispatchWakeupsAsync(workspaceID string, host models.Host, findings []models.Finding, _ string) {
	if s.wakeups == nil || len(findings) == 0 {
		return
	}
	copied := append([]models.Finding(nil), findings...)
	baseURL := s.configuredBaseURL()
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		ctx, cancel := context.WithTimeout(s.bgCtx, 35*time.Second)
		defer cancel()
		s.wakeups.DispatchFindings(ctx, workspaceID, host, copied, baseURL)
		s.wakeDeliveryOutboxWorkers()
	}()
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/ready", s.handleReady)
	mux.HandleFunc("GET /install.sh", s.handleInstallScript)
	mux.HandleFunc("GET /agent/version", s.handleAgentVersion)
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
	mux.HandleFunc("POST /api/v1/ingest/snapshot/refs", s.withAgent(s.handleIngestSnapshotRefs))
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
	mux.HandleFunc("GET /api/v1/hosts/{id}/token-status", withNoStore(s.withPerm(models.PermHostsRotateToken, s.handleHostTokenStatus)))
	mux.HandleFunc("POST /api/v1/hosts/{id}/rotate-token", withNoStore(s.withPerm(models.PermHostsRotateToken, s.handleRotateHostToken)))
	mux.HandleFunc("POST /api/v1/hosts/{id}/revoke-token", withNoStore(s.withPerm(models.PermHostsRotateToken, s.handleRevokeHostToken)))
	mux.HandleFunc("GET /api/v1/attack-surface", s.withPerm(models.PermHostsRead, s.handleAttackSurface))
	mux.HandleFunc("GET /api/v1/attack-paths", s.withPerm(models.PermFindingsRead, s.handleAttackPaths))
	mux.HandleFunc("GET /api/v1/hosts/{id}/risk-graph", s.withPerm(models.PermHostsRead, s.handleHostRiskGraph))
	mux.HandleFunc("POST /api/v1/advisories/refresh", s.withPerm(models.PermCompliancePolicy, s.handleAdvisoriesRefresh))
	mux.HandleFunc("GET /api/v1/findings", s.withPerm(models.PermFindingsRead, s.handleListFindings))
	mux.HandleFunc("GET /api/v1/logs", s.withPerm(models.PermLogsRead, s.handleQueryLogs))
	mux.HandleFunc("POST /api/v1/rules/validate", s.withAnyPerm([]string{models.PermCompliancePolicy, models.PermLogsRead, models.PermRuntimeRead}, s.handleValidateRules))
	mux.HandleFunc("POST /api/v1/rules/backtest", s.withPerm(models.PermLogsRead, s.handleBacktestRules))
	mux.HandleFunc("POST /api/v1/rules/health", s.withPerm(models.PermLogsRead, s.handleRulesHealth))
	mux.HandleFunc("POST /api/v1/ingest/logs", s.withPerm(models.PermCompliancePolicy, s.handleIngestLogs))
	mux.HandleFunc("GET /api/v1/audit", s.withPerm(models.PermLogsRead, s.handleQueryAudit))
	mux.HandleFunc("GET /api/v1/audit/verify", s.withPerm(models.PermLogsRead, s.handleVerifyAudit))
	mux.HandleFunc("GET /api/v1/crypto", s.withAnyPerm([]string{models.PermComplianceRead, models.PermHostsRead}, s.handleCryptoPosture))
	mux.HandleFunc("GET /api/v1/crypto/cbom", s.withPerm(models.PermComplianceExport, s.handleCryptoCBOM))
	mux.HandleFunc("GET /api/v1/crypto/graph", s.withPerm(models.PermComplianceRead, s.handleCryptoGraph))
	mux.HandleFunc("GET /api/v1/crypto/plan", s.withPerm(models.PermComplianceRead, s.handleCryptoPlan))
	mux.HandleFunc("POST /api/v1/scans/evaluate", s.withPerm(models.PermScansEvaluate, s.handleEvaluateScan))
	mux.HandleFunc("POST /api/v1/k8s/evaluate", s.withAnyPerm([]string{models.PermScansEvaluate, models.PermComplianceRead}, s.handleK8sEvaluate))
	mux.HandleFunc("POST /api/v1/oci/scan", s.withPerm(models.PermScansEvaluate, s.handleOCIScan))
	mux.HandleFunc("GET /api/v1/fim", s.withPerm(models.PermFIMRead, s.handleFIMStatus))
	mux.HandleFunc("GET /api/v1/runtime/summary", s.withPerm(models.PermRuntimeRead, s.handleRuntimeSummary))
	mux.HandleFunc("GET /api/v1/runtime/events", s.withPerm(models.PermRuntimeRead, s.handleRuntimeEvents))
	mux.HandleFunc("GET /api/v1/inventory", s.withPerm(models.PermHostsRead, s.handleInventory))
	mux.HandleFunc("POST /api/v1/triage", s.withPerm(models.PermFindingsRead, s.handleTriage))
	mux.HandleFunc("GET /api/v1/trends", s.withPerm(models.PermHostsRead, s.handleTrends))
	mux.HandleFunc("POST /api/v1/findings/suppress", s.withPerm(models.PermFindingsSuppress, s.handleSuppressFinding))
	mux.HandleFunc("POST /api/v1/findings/unsuppress", s.withPerm(models.PermFindingsSuppress, s.handleUnsuppressFinding))
	mux.HandleFunc("POST /api/v1/findings/{id}/resolve", s.withPerm(models.PermFindingsSuppress, s.handleResolveFinding))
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
	mux.HandleFunc("PUT /api/v1/alert-channels/{id}", s.withPerm(models.PermAlertsWrite, s.handleUpdateAlertChannel))
	mux.HandleFunc("PATCH /api/v1/alert-channels/{id}", s.withPerm(models.PermAlertsWrite, s.handleUpdateAlertChannel))
	mux.HandleFunc("DELETE /api/v1/alert-channels/{id}", s.withPerm(models.PermAlertsWrite, s.handleDeleteAlertChannel))
	mux.HandleFunc("POST /api/v1/alert-channels/{id}/test", s.withPerm(models.PermAlertsWrite, s.handleTestAlertChannel))
	mux.HandleFunc("GET /api/v1/alert-events", s.withPerm(models.PermAlertsRead, s.handleListAlertEvents))
	mux.HandleFunc("GET /api/v1/policy", s.withPerm(models.PermComplianceRead, s.handleGetPolicy))
	mux.HandleFunc("PUT /api/v1/policy", s.withPerm(models.PermCompliancePolicy, s.handleUpdatePolicy))
	mux.HandleFunc("PATCH /api/v1/policy", s.withPerm(models.PermCompliancePolicy, s.handleUpdatePolicy))
	mux.HandleFunc("GET /api/v1/compliance", s.withPerm(models.PermComplianceRead, s.handleComplianceSummary))
	mux.HandleFunc("GET /api/v1/compliance/summary", s.withPerm(models.PermComplianceRead, s.handleComplianceSummary))
	mux.HandleFunc("GET /api/v1/compliance/poam.csv", s.withPerm(models.PermComplianceExport, s.handleCompliancePOAMCSV))
	mux.HandleFunc("GET /api/v1/compliance/oscal.json", s.withPerm(models.PermComplianceExport, s.handleComplianceOSCAL))
	mux.HandleFunc("GET /api/v1/compliance/frameworks", s.withPerm(models.PermComplianceRead, s.handleComplianceFrameworks))
	mux.HandleFunc("GET /api/v1/compliance/frameworks/{id}", s.withPerm(models.PermComplianceRead, s.handleComplianceFrameworkEvaluate))
	mux.HandleFunc("POST /api/v1/compliance/evidence-pack", s.withPerm(models.PermComplianceExport, s.handleComplianceEvidencePack))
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
	s.registerCaseRoutes(mux)
	s.registerEnterpriseWorkflowRoutes(mux)
	s.registerSAMLSCIMRoutes(mux)

	if s.mcpHandler != nil {
		mux.Handle("/mcp", s.mcpHandler)
		mux.Handle("/mcp/", s.mcpHandler)
	}
	mux.HandleFunc("/api", s.handleAPINotFound)
	mux.HandleFunc("/api/", s.handleAPINotFound)
	mux.HandleFunc("/", s.handleRoot)
	return s.rateLimitMiddleware(gzipResponseMiddleware(mux))
}

const gzipMinBytes = 1024

var gzipWriters = sync.Pool{New: func() any {
	gz, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return gz
}}

func acceptsGzip(h http.Header) bool {
	for _, line := range h.Values("Accept-Encoding") {
		for item := range strings.SplitSeq(line, ",") {
			name, params, _ := strings.Cut(item, ";")
			if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
				continue
			}
			for param := range strings.SplitSeq(params, ";") {
				k, v, _ := strings.Cut(param, "=")
				if strings.EqualFold(strings.TrimSpace(k), "q") {
					q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
					return err == nil && q > 0 && q <= 1
				}
			}
			return true
		}
	}
	return false
}
func gzipResponseMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept-Encoding")
		if r.Method == http.MethodHead || !acceptsGzip(r.Header) {
			next.ServeHTTP(w, r)
			return
		}
		g := &gzipResponseWriter{ResponseWriter: w}
		defer g.finish()
		next.ServeHTTP(g, r)
	})
}
func (g *gzipResponseWriter) finish() {
	g.start(false)
	if g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipWriters.Put(g.gz)
		g.gz = nil
	}
}

type gzipResponseWriter struct {
	http.ResponseWriter
	status int
	dst    io.Writer
	buf    []byte
	gz     *gzip.Writer
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }
func compressibleType(value string) bool {
	kind, _, _ := strings.Cut(value, ";")
	kind = strings.ToLower(strings.TrimSpace(kind))
	return (strings.HasPrefix(kind, "text/") && kind != "text/event-stream") || kind == "application/json" || strings.HasSuffix(kind, "+json") || kind == "application/javascript" || kind == "application/xml" || kind == "image/svg+xml"
}
func (g *gzipResponseWriter) WriteHeader(status int) {
	if g.status != 0 {
		return
	}
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		g.ResponseWriter.WriteHeader(status)
		return
	}
	g.status = status
	h := g.Header()
	if status < 200 || status == 204 || status == 304 || status == 206 || h.Get("Content-Encoding") != "" || (h.Get("Content-Type") != "" && !compressibleType(h.Get("Content-Type"))) {
		g.start(false)
	}
}
func (g *gzipResponseWriter) start(compress bool) error {
	if g.dst != nil {
		return nil
	}
	g.dst = g.ResponseWriter
	if g.status == 0 {
		g.status = http.StatusOK
	}
	h := g.Header()
	if h.Get("Content-Type") == "" && len(g.buf) > 0 {
		h.Set("Content-Type", http.DetectContentType(g.buf))
	}
	if compress {
		if h.Get("Content-Encoding") == "" && compressibleType(h.Get("Content-Type")) {
			h.Del("Content-Length")
			h.Set("Content-Encoding", "gzip")
			g.gz = gzipWriters.Get().(*gzip.Writer)
			g.gz.Reset(g.ResponseWriter)
			g.dst = g.gz
		}
	}
	g.ResponseWriter.WriteHeader(g.status)
	if len(g.buf) > 0 {
		buf := g.buf
		g.buf = nil
		_, err := g.dst.Write(buf)
		return err
	}
	return nil
}
func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if g.status == 0 {
		g.WriteHeader(http.StatusOK)
	}
	if g.dst != nil {
		return g.dst.Write(p)
	}
	if len(g.buf)+len(p) < gzipMinBytes {
		g.buf = append(g.buf, p...)
		return len(p), nil
	}
	n := gzipMinBytes - len(g.buf)
	if len(g.buf) == 0 {
		g.buf = p[:n]
	} else {
		g.buf = append(g.buf, p[:n]...)
	}
	if err := g.start(true); err != nil {
		return 0, err
	}
	if n == len(p) {
		return n, nil
	}
	written, err := g.dst.Write(p[n:])
	return n + written, err
}
func (g *gzipResponseWriter) Flush() {
	g.start(false)
	if g.gz != nil {
		g.gz.Flush()
	}
	http.NewResponseController(g.ResponseWriter).Flush()
}
func (s *Server) userPrincipal(r *http.Request) (*auth.Principal, error) {
	if p, ok := auth.PrincipalFromContext(r.Context()); ok && p.Kind != auth.PrincipalAgent {
		return p, nil
	}
	return s.auth.AuthenticateRequest(r)
}

type userHandler func(http.ResponseWriter, *http.Request, *auth.Principal)

func (s *Server) checkCrossOrigin(r *http.Request) error {
	cop := s.crossOrigin
	if cop == nil {
		cop = http.NewCrossOriginProtection()
	}
	return cop.Check(r)
}
func crossOriginBlocked(r *http.Request, p *auth.Principal) bool {
	return p != nil && p.Kind == auth.PrincipalUser && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
}
func (s *Server) authenticateRESTPrincipal(w http.ResponseWriter, r *http.Request) (*auth.Principal, bool) {
	p, err := s.userPrincipal(r)
	if err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			writeError(w, http.StatusForbidden, "forbidden")
		} else {
			writeError(w, http.StatusUnauthorized, "unauthorized")
		}
		return nil, false
	}
	if p.IsCaseToken() {
		writeError(w, http.StatusForbidden, "forbidden: case-scoped token cannot access REST API")
		return nil, false
	}
	if crossOriginBlocked(r, p) {
		if err := s.checkCrossOrigin(r); err != nil {
			writeError(w, http.StatusForbidden, "forbidden")
			return nil, false
		}
	}
	return p, true
}
func (s *Server) withPerm(perm string, next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticateRESTPrincipal(w, r)
		if !ok {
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
		p, ok := s.authenticateRESTPrincipal(w, r)
		if !ok {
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
func normalizeConfiguredBaseURL(raw string) string {
	normalized, err := netutil.ValidateBaseURL(raw)
	if err != nil {
		return ""
	}
	return normalized
}
func sanitizeRequestHost(r *http.Request) string {
	if r == nil {
		return "localhost"
	}
	raw := strings.TrimSpace(r.Host)
	if raw == "" || strings.ContainsAny(raw, `/\@`) {
		return "localhost"
	}
	for _, c := range raw {
		if c <= 0x1f || c == 0x7f || unicode.IsSpace(c) {
			return "localhost"
		}
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		if !validHostPort(port) {
			return "localhost"
		}
		if strings.HasPrefix(raw, "[") {
			addr, ok := strictIPAddr(host)
			if !ok || !addr.Is6() {
				return "localhost"
			}
		} else if !validHostName(host) {
			return "localhost"
		}
		return net.JoinHostPort(host, port)
	}
	if strings.HasPrefix(raw, "[") || strings.HasSuffix(raw, "]") {
		if !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
			return "localhost"
		}
		addr, ok := strictIPAddr(raw[1 : len(raw)-1])
		if !ok || !addr.Is6() {
			return "localhost"
		}
		return "[" + addr.String() + "]"
	}
	if addr, ok := strictIPAddr(raw); ok && addr.Is4() {
		return addr.String()
	}
	if netutil.IsValidDNSName(raw) {
		return raw
	}
	return "localhost"
}
func strictIPAddr(raw string) (netip.Addr, bool) {
	if raw == "" || strings.Contains(raw, "%") {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}
func validHostName(host string) bool {
	if host == "" || strings.Contains(host, "%") {
		return false
	}
	if _, ok := strictIPAddr(host); ok {
		return true
	}
	return netutil.IsValidDNSName(host)
}
func validHostPort(port string) bool {
	if port == "" {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}
func (s *Server) configuredBaseURL() string {
	return s.configuredURL
}
func (s *Server) effectiveBaseURL(r *http.Request) string {
	if base := s.configuredBaseURL(); base != "" {
		return base
	}
	return s.requestScheme(r) + "://" + sanitizeRequestHost(r)
}
func (s *Server) withAgent(next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.PrincipalFromContext(r.Context())
		var err error
		if !ok || p.Kind != auth.PrincipalAgent {
			p, err = s.auth.AuthenticateAgentRequest(r)
		}
		if errors.Is(err, store.ErrBusy) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "database is busy")
			return
		}
		if err != nil || p == nil || p.Kind != auth.PrincipalAgent {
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
		"ready":   "/api/v1/ready",
		"api":     "/api/v1",
		"mcp":     "/mcp",
		"install": "/install.sh",
		"oauth":   "/.well-known/oauth-authorization-server",
	}
	response := map[string]any{
		"name":                "vulnfrog-server",
		"version":             version.Version,
		"mode":                "headless",
		"fips_build":          version.IsFIPS(),
		"fips_enabled":        version.FIPSEnabled(),
		"fips_enforced":       version.FIPSEnforced(),
		"fips_module_version": version.FIPSModuleVersion(),
		"endpoints":           endpoints,
		"docs":                "https://github.com/lilfrogdev/vulnfrog",
		"oidc_enabled":        s.oidc != nil,
		"log_retention_days":  s.logRetentionDays,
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
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data")
	}
	return nil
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

// acquireHostWriteLock serializes host writes globally by unique host ID.
func (s *Server) acquireHostWriteLock(ctx context.Context, _ string, hostID string) (func(), error) {
	h := fnv.New32a()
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

// acquireAllHostWriteLocks serializes workspace deletion and behavioral reset against all host ingests.
func (s *Server) acquireAllHostWriteLocks(ctx context.Context) (func(), error) {
	acquired := make([]chan struct{}, 0, len(s.hostWriteLocks))
	for _, slot := range s.hostWriteLocks {
		if slot == nil {
			continue
		}
		select {
		case slot <- struct{}{}:
			acquired = append(acquired, slot)
		default:
			if hook := s.onHostLocksContended; hook != nil {
				hook()
			}
			select {
			case slot <- struct{}{}:
				acquired = append(acquired, slot)
			case <-ctx.Done():
				for i := len(acquired) - 1; i >= 0; i-- {
					<-acquired[i]
				}
				return nil, ctx.Err()
			}
		}
	}
	return func() {
		for i := len(acquired) - 1; i >= 0; i-- {
			<-acquired[i]
		}
	}, nil
}
