package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/mcp"
	"github.com/lilfrogdev/vulnfrog/internal/metrics"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/postgres"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

const (
	offlineCheckInterval = 30 * time.Second
	logPruneInterval     = 24 * time.Hour
	authPruneInterval    = 15 * time.Minute
	signalPruneInterval  = 15 * time.Minute
	haStatePruneInterval = 5 * time.Minute
)

type snapshotPruneBudgetSetter interface {
	SetSnapshotPruneByteBudget(int64) error
}

func pgConnCount(name string, n int) (int32, error) {
	if n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("database.%s out of range for postgres: %d", name, n)
	}
	return int32(n), nil
}

// openHubStore enables HA coordination only for shared backends.
func openHubStore(ctx context.Context, cfg config.HubConfig, outboundTLSMin uint16) (store.Store, bool, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
	switch driver {
	case "", "sqlite":
		st, err := sqlite.Open(cfg.DBPath)
		if err != nil {
			return nil, false, err
		}
		return st, false, nil
	case "postgres":
		pgCfg, err := hubPostgresConfig(cfg, outboundTLSMin)
		if err != nil {
			return nil, true, err
		}
		st, err := postgres.OpenWithConfig(ctx, pgCfg)
		if err != nil {
			return nil, true, err
		}
		return st, true, nil
	default:
		return nil, false, fmt.Errorf("unsupported database driver %q", driver)
	}
}

func hubPostgresConfig(cfg config.HubConfig, outboundTLSMin uint16) (postgres.Config, error) {
	maxConns, err := pgConnCount("max_open_conns", cfg.Database.MaxOpenConns)
	if err != nil {
		return postgres.Config{}, err
	}
	maxIdleConns, err := pgConnCount("max_idle_conns", cfg.Database.MaxIdleConns)
	if err != nil {
		return postgres.Config{}, err
	}
	return postgres.Config{
		DSN:             cfg.Database.URL,
		SSLMode:         cfg.Database.SSLMode,
		TLSMinVersion:   outboundTLSMin,
		AllowInsecure:   cfg.Database.AllowInsecure,
		MaxConns:        maxConns,
		MaxIdleConns:    maxIdleConns,
		ConnMaxLifetime: cfg.Database.ConnMaxLifetime,
	}, nil
}

// runServerCommand dispatches `vulnfrog server` subcommands; a bare invocation prints usage.
func runServerCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printServerUsage(stdout)
		return 0
	}
	switch args[0] {
	case "help", "-h", "--help":
		printServerUsage(stdout)
		return 0
	case "serve":
		return runServerServe(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "key":
		return runKey(args[1:], stdout, stderr)
	case "workspace":
		return runWorkspace(args[1:], stdout, stderr)
	case "auth":
		return runAuth(args[1:], stdout, stderr)
	case "db":
		return runServerDB(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, formatVersionLine("vulnfrog"))
		return 0
	}
	return runServerServe(args, stdout, stderr)
}

func printServerUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog server <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  serve      run the VulnFrog server (default)")
	fmt.Fprintln(w, "  init       bootstrap an admin user and API key")
	fmt.Fprintln(w, "  workspace  create or list workspaces")
	fmt.Fprintln(w, "  key        create API keys")
	fmt.Fprintln(w, "  auth       approve a device-flow login")
	fmt.Fprintln(w, "  db         database maintenance (downgrade-v22)")
	fmt.Fprintln(w, "  version    print version and build info")
}

func runServerServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vulnfrog server serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to server config file")
	listen := fs.String("listen", "", "listen address (e.g. :8080)")
	metricsListen := fs.String("metrics-listen", "", "loopback address for Prometheus /metrics listener (e.g. 127.0.0.1:9091; disabled by default)")
	baseURL := fs.String("base-url", "", "public base URL")
	dbPath := fs.String("db", "", "path to SQLite database")
	allowHTTPBootstrap := fs.Bool("allow-http-bootstrap", false, "allow HTTP POST /api/v1/auth/setup admin bootstrap (closed by default)")
	adminEmail := fs.String("admin-email", "", "bootstrap admin email")
	adminPassword := fs.String("admin-password", "", "bootstrap admin password")
	offlineBundle := fs.String("offline-bundle", "", "path to offline advisory/KEV/EPSS JSON bundle")
	bundlePubKeyFlag := fs.String("bundle-pubkey", "", "path to P-256 PKIX PEM public key for verifying offline advisory bundles")
	bundleMaxAgeFlag := fs.String("bundle-max-age", "", "maximum age of signed offline advisory bundles (Go duration, 0 disables)")
	tlsMinVersionFlag := fs.String("tls-min-version", "", "minimum inbound TLS version (1.2 or 1.3)")
	tlsOutboundMinVersionFlag := fs.String("tls-outbound-min-version", "", "minimum outbound TLS version (1.2 or 1.3)")
	proofSigningKeyFlag := fs.String("proof-signing-key", "", "path to ECDSA P-256 private key PEM for signing remediation verification proofs")
	airgapMode := fs.Bool("airgap-mode", false, "disable all outbound OSV/KEV/EPSS network requests")
	logDriver := fs.String("log-driver", "", "external log store driver (parquet, s3_parquet)")
	logDir := fs.String("log-dir", "", "directory for local Parquet security log archive")
	logRetentionDays := fs.Int("log-retention-days", 0, "security log and history retention in days (0 = keep forever)")
	autoCloseVerifiedCases := fs.Bool("auto-close-verified-cases", false, "auto-close verified remediation cases")
	staleSnapshotThreshold := fs.Duration("stale-snapshot-threshold", 0, "snapshot staleness threshold (Go duration, 5m..24h)")
	offlineCheckInterval := fs.Duration("offline-check-interval", 0, "offline host sweep interval (Go duration, 5s..300s)")
	analysisWorkers := fs.Int("analysis-workers", 0, "async analysis worker count (1..64)")
	deliveryWorkers := fs.Int("delivery-workers", 0, "delivery outbox worker count (1..64)")
	pruneInterval := fs.Duration("prune-interval", 0, "retention prune sweep interval (Go duration, 15m..168h)")
	snapshotPruneBudgetMiB := fs.Int("snapshot-prune-budget-mib", 0, "per-batch snapshot prune byte budget in MiB (1..128)")
	historyRetentionDays := fs.Int("history-retention-days", 0, "SQLite history retention in days (0 = keep forever)")
	snapshotRetentionDays := fs.Int("snapshot-retention-days", 0, "SQLite snapshot retention in days (0 = keep forever)")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vulnfrog server: unknown command or argument %q\n", fs.Arg(0))
		printServerUsage(stderr)
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, formatVersionLine("vulnfrog"))
		return 0
	}

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		log.Printf("load config: %v", err)
		return 1
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["log-retention-days"] && *logRetentionDays < 0 {
		log.Printf("invalid --log-retention-days %d (must be >= 0; 0 keeps forever)", *logRetentionDays)
		return 2
	}
	if set["listen"] {
		cfg.ListenAddr = *listen
	}
	if set["metrics-listen"] {
		cfg.MetricsListenAddr = *metricsListen
	}
	if set["base-url"] {
		if strings.TrimSpace(*baseURL) == "" {
			log.Printf("invalid --base-url: must not be empty")
			return 2
		}
		cfg.BaseURL = *baseURL
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}
	if set["allow-http-bootstrap"] {
		cfg.AllowHTTPBootstrap = *allowHTTPBootstrap
	}
	if set["admin-email"] {
		cfg.AdminEmail = *adminEmail
	}
	if set["admin-password"] {
		cfg.AdminPassword = *adminPassword
	}
	if set["offline-bundle"] {
		cfg.OfflineBundlePath = *offlineBundle
	}
	if set["bundle-pubkey"] {
		cfg.OfflineBundlePubKeyConfigured = true
		cfg.OfflineBundlePubKeyPath = *bundlePubKeyFlag
	}
	if err := applyServeTLSFlags(&cfg, set, *tlsMinVersionFlag, *tlsOutboundMinVersionFlag, *bundleMaxAgeFlag); err != nil {
		fmt.Fprintf(stderr, "vulnfrog server: %v\n", err)
		return 2
	}
	if set["proof-signing-key"] {
		cfg.ProofSigningKeyFileConfigured = true
		cfg.ProofSigningKeyFile = *proofSigningKeyFlag
	}
	if set["airgap-mode"] {
		cfg.AirgapMode = *airgapMode
	}
	if set["log-driver"] {
		cfg.LogStore.Driver = *logDriver
	}
	if set["log-dir"] {
		cfg.LogStore.Dir = *logDir
	}
	if set["log-retention-days"] {
		cfg.LogStore.RetentionDays = *logRetentionDays
	}
	if cfg.LogStore.RetentionDays < 0 {
		log.Printf("invalid log_store.retention_days %d (must be >= 0; 0 keeps forever)", cfg.LogStore.RetentionDays)
		return 2
	}
	if set["stale-snapshot-threshold"] {
		cfg.StaleSnapshotThreshold = *staleSnapshotThreshold
	}
	if set["offline-check-interval"] {
		cfg.OfflineCheckInterval = *offlineCheckInterval
	}
	if set["prune-interval"] {
		cfg.Retention.PruneInterval = *pruneInterval
	}
	if set["auto-close-verified-cases"] {
		cfg.AutoCloseVerifiedCases = *autoCloseVerifiedCases
	}
	if set["analysis-workers"] {
		cfg.Analysis.Workers = *analysisWorkers
	}
	if set["delivery-workers"] {
		cfg.Delivery.Workers = *deliveryWorkers
	}
	if set["snapshot-prune-budget-mib"] {
		cfg.Retention.SnapshotPruneBudgetMiB = *snapshotPruneBudgetMiB
	}
	if set["history-retention-days"] {
		v := *historyRetentionDays
		cfg.Retention.HistoryDays = &v
	}
	if set["snapshot-retention-days"] {
		v := *snapshotRetentionDays
		cfg.Retention.SnapshotDays = &v
	}
	if err := cfg.ValidateOperations(); err != nil {
		fmt.Fprintf(stderr, "vulnfrog server: %v\n", err)
		return 2
	}
	listenExplicit := set["listen"] || strings.TrimSpace(os.Getenv("VULNFROG_LISTEN_ADDR")) != ""
	applyTLSDefaults(&cfg, listenExplicit)
	if err := validateServeStartup(&cfg, stderr); err != nil {
		fmt.Fprintf(stderr, "vulnfrog server: %v\n", err)
		return 1
	}
	outboundTLSMin, err := cfg.TLS.OutboundMinVersionUint16()
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server: tls.outbound_min_version: %v\n", err)
		return 1
	}
	verifiedBundle, bundleKeyring, err := loadStartupOfflineBundle(&cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server: %v\n", err)
		return 1
	}
	var proofSigningKey *ecdsa.PrivateKey
	if keyPath := strings.TrimSpace(cfg.ProofSigningKeyFile); keyPath != "" {
		proofSigningKey, err = proof.LoadPrivateKey(keyPath)
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog server: load proof signing key: %v\n", err)
			return 1
		}
	}

	var oidcClient *auth.OIDCClient
	if cfg.OIDC.Enabled {
		oidcClient, err = auth.NewOIDCClient(auth.OIDCConfig{
			DisplayName:           cfg.OIDC.DisplayName,
			IssuerURL:             cfg.OIDC.IssuerURL,
			ClientID:              cfg.OIDC.ClientID,
			ClientSecret:          cfg.OIDC.ClientSecret,
			Scopes:                cfg.OIDC.Scopes,
			AllowedDomains:        cfg.OIDC.AllowedDomains,
			EmailVerifiedRequired: cfg.OIDC.EmailVerifiedRequired,
			GroupClaim:            cfg.OIDC.GroupClaim,
			GroupRoleMap:          cfg.OIDC.GroupRoleMap,
			DefaultRole:           cfg.OIDC.DefaultRole,
			AutoProvision:         cfg.OIDC.AutoProvision,
			DisablePasswordLogin:  cfg.OIDC.DisablePasswordLogin,
			AllowInsecureHTTP:     cfg.OIDC.AllowInsecureHTTP,
			TLSMinVersion:         outboundTLSMin,
		})
		if err != nil {
			log.Printf("configure OIDC SSO: %v", err)
			return 1
		}
		log.Printf("OIDC SSO enabled (provider=%s, issuer=%s, disable_password_login=%t)",
			oidcClient.DisplayName(), oidcClient.IssuerURL(), oidcClient.DisablePasswordLogin())
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pluginProviders, err := loadHubPluginProviders(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server: load plugins: %s\n", secret.ScrubSecrets(err.Error()))
		return 1
	}

	var metricsReg *metrics.Registry
	var metricsSrv *http.Server
	var metricsLn net.Listener
	if metricsAddr := strings.TrimSpace(cfg.MetricsListenAddr); metricsAddr != "" {
		metricsReg = metrics.NewRegistry()
		metricsSrv, metricsLn, err = startMetricsServer(metricsAddr, metricsReg)
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog server: metrics listener: %v\n", err)
			return 1
		}
		defer shutdownMetricsServer(metricsSrv, metricsLn)
	}

	st, haMode, err := openHubStore(ctx, cfg, outboundTLSMin)
	if err != nil {
		log.Printf("open database: %s", secret.ScrubSecrets(err.Error()))
		return 1
	}
	defer st.Close()
	if setter, ok := st.(snapshotPruneBudgetSetter); ok {
		if err := setter.SetSnapshotPruneByteBudget(int64(cfg.Retention.SnapshotPruneBudgetMiB) << 20); err != nil {
			log.Printf("configure snapshot prune budget: %v", err)
			return 1
		}
	}
	if recovered, err := st.RecoverAbandonedGovernancePrunes(ctx, time.Now().UTC()); err != nil {
		log.Printf("recover abandoned governance prune markers: %v", err)
		return 1
	} else if recovered > 0 {
		log.Printf("recovered %d abandoned governance audit prune marker(s)", recovered)
	}

	lsCfg := logstore.Config{
		Driver:                     cfg.LogStore.Driver,
		Dir:                        cfg.LogStore.Dir,
		RetentionDays:              cfg.LogStore.RetentionDays,
		S3Endpoint:                 cfg.LogStore.S3Endpoint,
		S3Region:                   cfg.LogStore.S3Region,
		S3Bucket:                   cfg.LogStore.S3Bucket,
		S3Prefix:                   cfg.LogStore.S3Prefix,
		S3AccessKey:                cfg.LogStore.S3AccessKey,
		S3SecretKey:                cfg.LogStore.S3SecretKey,
		TLSMinVersion:              outboundTLSMin,
		ParquetCompactMinFiles:     cfg.LogStore.Parquet.CompactMinFiles,
		ParquetAutoCompactMinFiles: cfg.LogStore.Parquet.AutoCompactMinFiles,
		ParquetCompactBatchBytes:   int64(cfg.LogStore.Parquet.CompactBatchMiB) << 20,
		S3Timeout:                  cfg.LogStore.S3.Timeout,
		S3ReconcileInterval:        cfg.LogStore.S3.ReconcileInterval,
		S3UploadConcurrency:        cfg.LogStore.S3.UploadConcurrency,
		S3UploadsPerPass:           cfg.LogStore.S3.UploadsPerPass,
		S3PassBudget:               cfg.LogStore.S3.PassBudget,
	}
	if lsCfg.Dir == "" && (lsCfg.Driver == "" || lsCfg.Driver == logstore.DriverParquet || lsCfg.Driver == logstore.DriverS3Parquet) {
		lsCfg.Dir = defaultLogDir(cfg.DBPath)
	}
	ls, err := logstore.Open(lsCfg)
	if err != nil {
		log.Printf("open log store: %v", err)
		return 1
	}
	defer ls.Close()

	report, err := config.ReconcileDeclarative(ctx, st, cfg.Declarative)
	if err != nil {
		if len(report.Actions) > 0 {
			persistDeclarativeAudit(ctx, st, ls, report.Actions)
		}
		log.Printf("reconcile declarative config: %v", secret.ScrubSecrets(err.Error()))
		return 1
	}
	if n := report.WorkspacesEnsured + report.PoliciesApplied + report.RolesReconciled + report.WebhooksUpserted; n > 0 {
		log.Printf("declarative config reconciled: %d workspaces, %d policies, %d roles, %d webhooks",
			report.WorkspacesEnsured, report.PoliciesApplied, report.RolesReconciled, report.WebhooksUpserted)
	}
	persistDeclarativeAudit(ctx, st, ls, report.Actions)
	for _, wsID := range report.CompliancePolicyChangedWorkspaces {
		pol, err := st.GetPolicy(ctx, wsID)
		if err == nil {
			_, err = service.ReconcileCompliancePolicy(ctx, st, wsID, *pol, service.PolicyReconcileOptions{})
		}
		if err != nil {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			for prevWS, prevPol := range report.PreviousPolicies {
				if rbErr := st.UpsertPolicy(rbCtx, prevPol); rbErr != nil {
					log.Printf("rollback declarative policy (%s): %v", prevWS, secret.ScrubSecrets(rbErr.Error()))
				}
			}
			rbCancel()
			log.Printf("reconcile declarative compliance policy (%s): %v", wsID, secret.ScrubSecrets(err.Error()))
			return 1
		}
	}

	authenticator := auth.NewLocalAdminAuth(st, cfg.SessionSecret, cfg.CookieSecure)
	if err := bootstrapConfiguredAdmin(ctx, st, authenticator, cfg.AdminEmail, cfg.AdminPassword); err != nil {
		log.Printf("%v", err)
		return 1
	}

	var osvClient *analyzer.OSVClient
	var osvQuerier analyzer.OSVQuerier
	var advisoryFetcher analyzer.AdvisoryFetcher
	var bundle *analyzer.OfflineBundle
	var bundleSHA string
	var bundleKeyID string
	var bundleSignedAt time.Time
	var bundleVerified bool
	if verifiedBundle != nil {
		bundle = verifiedBundle.Bundle
		bundleSHA = verifiedBundle.BundleSHA256
		bundleKeyID = verifiedBundle.KeyID
		bundleSignedAt = verifiedBundle.SignedAt
		bundleVerified = verifiedBundle.Verified
	}
	if bundle != nil {
		osvClient = analyzer.NewOSVClientWithTLS("", nil, outboundTLSMin)
		osvClient.SetOfflineBundle(bundle, cfg.AirgapMode || !cfg.EnableOSV)
		osvQuerier = osvClient
		advisoryFetcher = osvClient
	} else if cfg.EnableOSV && !cfg.AirgapMode {
		osvClient = analyzer.NewOSVClientWithTLS("", nil, outboundTLSMin)
		osvQuerier = osvClient
		advisoryFetcher = osvClient
	}
	anlz := analyzer.New(osvQuerier)

	triageOpts := analyzer.TriageOptions{OSV: advisoryFetcher, OfflineBundle: bundle, OfflineOnly: cfg.AirgapMode, TLSMinVersion: outboundTLSMin}
	triageEngine := analyzer.NewTriageEngine(triageOpts)
	effectiveURL := cfg.EffectiveBaseURL()
	webhookDispatcher := webhooks.NewDispatcherWithOptions(webhooks.DispatcherOptions{
		Store:         st,
		Minter:        authenticator,
		TLSMinVersion: outboundTLSMin,
		AirgapMode:    cfg.AirgapMode,
	})
	if err := webhookDispatcher.SetCanonicalBaseURL(effectiveURL); err != nil {
		logWebhookBaseURLWarning(effectiveURL, err)
	}

	var apiSrv *api.Server
	svcs := service.New(service.Options{
		Store:                  st,
		LogStore:               ls,
		AirgapMode:             cfg.AirgapMode,
		DisableOSVNetwork:      cfg.AirgapMode || !cfg.EnableOSV,
		StaleSnapshotThreshold: cfg.StaleSnapshotThreshold,
		IsKEV:                  triageEngine.IsKEV,
		AdvisoryHealth: func() service.AdvisoryHealth {
			if apiSrv == nil {
				return service.AdvisoryHealth{}
			}
			return apiSrv.AdvisoryHealth()
		},
		WakeOutbox: func() {
			if apiSrv != nil {
				apiSrv.WakeDeliveryOutboxWorkers()
			}
		},
	})
	mcpSrv := mcp.NewServer(mcp.Options{
		Store:       st,
		LogStore:    ls,
		Auth:        authenticator,
		Triage:      triageEngine,
		BaseURL:     effectiveURL,
		Webhooks:    webhookDispatcher,
		Services:    svcs,
		ShutdownCtx: ctx,
	})
	defer mcpSrv.Close()
	for _, provider := range pluginProviders {
		if err := mcpSrv.RegisterPluginProvider(provider); err != nil {
			fmt.Fprintf(stderr, "vulnfrog server: register plugin: %s\n", secret.ScrubSecrets(err.Error()))
			return 1
		}
	}

	apiSrv = api.NewServer(api.Options{
		Store:                   st,
		LogStore:                ls,
		Auth:                    authenticator,
		Analyzer:                anlz,
		Triage:                  triageEngine,
		OSVClient:               osvClient,
		OSVQuerier:              osvQuerier,
		Webhooks:                webhookDispatcher,
		BaseURL:                 cfg.BaseURL,
		PublicURL:               cfg.PublicURL,
		TrustedProxies:          append([]string(nil), cfg.RateLimit.TrustedProxies...),
		AgentDownloadURL:        cfg.AgentDownloadURL,
		AirgapMode:              cfg.AirgapMode,
		DisableOSVNetwork:       cfg.AirgapMode || !cfg.EnableOSV,
		OutboundTLSMinVersion:   outboundTLSMin,
		OfflineBundlePath:       cfg.OfflineBundlePath,
		OfflineBundlePubKeyPath: cfg.OfflineBundlePubKeyPath,
		OfflineBundleSHA256:     bundleSHA,
		OfflineBundleKeyring:    bundleKeyring,
		OfflineBundleKeyID:      bundleKeyID,
		OfflineBundleSignedAt:   bundleSignedAt,
		OfflineBundleVerified:   bundleVerified,
		OfflineBundleMaxAge:     cfg.OfflineBundleMaxAge,
		AllowHTTPBootstrap:      cfg.AllowHTTPBootstrap,
		EPSSSpikeThreshold:      cfg.EPSSSpikeThreshold,
		AdvisoryRefreshInterval: cfg.AdvisoryRefreshInterval,
		StaleSnapshotThreshold:  cfg.StaleSnapshotThreshold,
		AutoCloseVerifiedCases:  cfg.AutoCloseVerifiedCases,
		AsyncMaxWorkers:         cfg.Analysis.Workers,
		AsyncMaxPending:         cfg.Analysis.MaxPending,
		OutboxMaxWorkers:        cfg.Delivery.Workers,
		OutboxPollInterval:      cfg.Delivery.PollInterval,
		Services:                svcs,
		MCPHandler:              mcpSrv,
		RateLimit:               hubRateLimitConfig(cfg.RateLimit),
		OIDC:                    oidcClient,
		LogRetentionDays:        cfg.LogStore.RetentionDays,
		TLSMode:                 cfg.TLS.Mode,
		AgentBinaryDir:          cfg.AgentBinaryDir,
		ProofSigningKey:         proofSigningKey,
		Metrics:                 metricsReg,
	})
	go func() {
		<-ctx.Done()
		apiSrv.MarkShuttingDown()
		mcpSrv.BeginShutdown()
	}()
	go apiSrv.RunAnalysisRecoveryLoop(ctx)
	go apiSrv.RunCaseReconcilerLoop(ctx)
	outboxCtx, stopOutbox := context.WithCancel(ctx)
	outboxDone := make(chan struct{})
	go func() { defer close(outboxDone); apiSrv.RunDeliveryOutboxLoop(outboxCtx) }()
	defer stopOutbox()

	go runOfflineDetector(ctx, st, cfg.OfflineCheckInterval)
	go runAuthArtifactPruner(ctx, st)
	go runSignalPruner(ctx, st)
	if haMode {
		go api.RunHAStatePruner(ctx, st, haStatePruneInterval)
	}
	logDays, historyDays, snapshotDays := cfg.LogStore.RetentionDays, cfg.EffectiveHistoryRetentionDays(), cfg.EffectiveSnapshotRetentionDays()
	if logDays > 0 || historyDays > 0 || snapshotDays > 0 {
		go runRetentionPruner(ctx, st, ls, logDays, historyDays, snapshotDays, cfg.Retention.PruneInterval)
	}
	if cfg.AdvisoryRefreshInterval > 0 && ((!cfg.AirgapMode && cfg.EnableOSV) || cfg.OfflineBundlePath != "") {
		go apiSrv.RunAdvisoryReevalLoop(ctx)
	}

	log.Printf("vulnfrog server %s listening on %s (base URL %s, tls %s, log store %s)", version.Version, cfg.ListenAddr, redactServerURL(effectiveURL), cfg.TLS.Mode, ls.Driver())
	handler := apiSrv.Handler()
	if haMode {
		handler = apiSrv.HAHandler(api.HAOptions{Enabled: true})
	}
	if err := serveWithTLS(ctx, cfg, handler, func() {
		shutdownMetricsServer(metricsSrv, metricsLn)
		stopOutbox()
		select {
		case <-outboxDone:
		case <-time.After(5 * time.Second):
		}
		_ = apiSrv.WaitBackgroundTimeout(15 * time.Second)
	}); err != nil {
		log.Printf("serve: %v", err)
		return 1
	}
	return 0
}

func applyServeTLSFlags(cfg *config.HubConfig, set map[string]bool, tlsMinVersion, tlsOutboundMinVersion, bundleMaxAge string) error {
	if set["tls-min-version"] {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(tlsMinVersion)
		if err != nil {
			return fmt.Errorf("--tls-min-version: %w", err)
		}
		cfg.TLS.MinVersion = normalized
	}
	if set["tls-outbound-min-version"] {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(tlsOutboundMinVersion)
		if err != nil {
			return fmt.Errorf("--tls-outbound-min-version: %w", err)
		}
		cfg.TLS.OutboundMinVersion = normalized
	}
	if set["bundle-max-age"] {
		age, err := config.ParseOfflineBundleMaxAge(bundleMaxAge)
		if err != nil {
			return fmt.Errorf("--bundle-max-age: %w", err)
		}
		cfg.OfflineBundleMaxAge = age
	}
	return nil
}

func loadStartupOfflineBundle(cfg *config.HubConfig, stderr io.Writer) (*analyzer.VerifiedBundle, *analyzer.BundleKeyring, error) {
	if err := cfg.ValidateOfflineBundlePubKey(); err != nil {
		return nil, nil, err
	}
	if cfg.OfflineBundleMaxAge < 0 {
		return nil, nil, fmt.Errorf("offline_bundle_max_age must be >= 0, got %s", cfg.OfflineBundleMaxAge)
	}
	pubKeyPath := strings.TrimSpace(cfg.OfflineBundlePubKeyPath)
	bundlePath := strings.TrimSpace(cfg.OfflineBundlePath)
	var keyring *analyzer.BundleKeyring
	if pubKeyPath != "" {
		loaded, err := analyzer.LoadBundlePublicKeyring(pubKeyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("load bundle public key: %w", err)
		}
		keyring = loaded
	}
	if cfg.OfflineBundleMaxAge > 0 && keyring == nil {
		return nil, nil, errors.New("offline_bundle_max_age requires a pinned P-256 public key or keyring (--bundle-pubkey, VULNFROG_BUNDLE_PUBKEY, or server.offline_bundle_pubkey)")
	}
	if cfg.OfflineBundleMaxAge > 0 && bundlePath == "" {
		return nil, nil, errors.New("offline_bundle_max_age requires an offline bundle (--offline-bundle, VULNFROG_OFFLINE_BUNDLE, or server.offline_bundle_path)")
	}
	if bundlePath == "" {
		return nil, keyring, nil
	}
	requireSig := cfg.AirgapMode || cfg.OfflineBundleMaxAge > 0 || keyring != nil
	if requireSig && keyring == nil {
		return nil, nil, errors.New("air-gap mode or --bundle-max-age with offline bundle requires a pinned P-256 public key/keyring (--bundle-pubkey, VULNFROG_BUNDLE_PUBKEY, or server.offline_bundle_pubkey)")
	}
	verified, err := analyzer.LoadOfflineBundleWithOptions(bundlePath, analyzer.BundleLoadOptions{
		Keyring:          keyring,
		RequireSignature: requireSig,
		MaxAge:           cfg.OfflineBundleMaxAge,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("load offline bundle: %w", err)
	}
	if !requireSig {
		fmt.Fprintf(stderr, "warning: loading unsigned offline bundle %q without signature verification; configure --bundle-pubkey to enforce signed bundles\n", bundlePath)
		log.Printf("warning: loading unsigned offline bundle %q without signature verification; configure --bundle-pubkey to enforce signed bundles", bundlePath)
	}
	return verified, keyring, nil
}

func startMetricsServer(addr string, reg *metrics.Registry) (*http.Server, net.Listener, error) {
	metricsSrv, err := metrics.NewServer(addr, reg)
	if err != nil {
		return nil, nil, err
	}
	metricsLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	serveMetrics(metricsSrv, metricsLn)
	return metricsSrv, metricsLn, nil
}

func serveMetrics(metricsSrv *http.Server, metricsLn net.Listener) {
	go func() {
		if err := metricsSrv.Serve(metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("metrics server: %v", err)
		}
	}()
	log.Printf("vulnfrog metrics listening on %s", metricsLn.Addr().String())
}

func shutdownMetricsServer(metricsSrv *http.Server, metricsLn net.Listener) {
	if metricsSrv != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = metricsSrv.Shutdown(shutdownCtx)
		cancel()
	}
	if metricsLn != nil {
		_ = metricsLn.Close()
	}
}

func validateServeStartup(cfg *config.HubConfig, stderr io.Writer) error {
	if err := cfg.ValidateOperations(); err != nil {
		return err
	}
	if err := cfg.ValidateMetricsListenAddr(); err != nil {
		return err
	}
	if err := cfg.ValidateProofSigningKeyFile(); err != nil {
		return err
	}
	if err := config.ValidateTLSConfig(&cfg.TLS); err != nil {
		return err
	}
	if _, err := netutil.ParseTrustedProxies(cfg.RateLimit.TrustedProxies); err != nil {
		return fmt.Errorf("invalid rate_limit.trusted_proxies: %w", err)
	}
	if err := cfg.ValidateBaseURLs(); err != nil {
		return err
	}
	if cfg.OfflineBundleMaxAge < 0 {
		return fmt.Errorf("offline_bundle_max_age must be >= 0, got %s", cfg.OfflineBundleMaxAge)
	}
	effectiveURL := cfg.EffectiveBaseURL()
	if mode := strings.ToLower(strings.TrimSpace(cfg.TLS.Mode)); mode != "" && mode != "off" &&
		strings.HasPrefix(strings.ToLower(effectiveURL), "http://") {
		fmt.Fprintf(stderr, "warning: tls.mode %q is active but base_url %q still uses http://; set it to your https:// URL so clients do not downgrade\n", mode, redactServerURL(effectiveURL))
	}
	if strings.TrimSpace(cfg.SessionSecret) == "" {
		return errors.New("`vulnfrog serve` requires a persistent session_secret; without it every restart randomizes sessions and breaks logins/OAuth. Set one with:\n  export VULNFROG_SESSION_SECRET=$(openssl rand -hex 32)\n  # or set server.session_secret in your config file")
	}
	if err := secret.ValidateHMACSecret("session_secret", cfg.SessionSecret); err != nil {
		return err
	}
	baseURL := strings.TrimSpace(effectiveURL)
	safeBaseURL := redactServerURL(baseURL)
	if err := validateWebhookCanonicalBaseURL(baseURL); err != nil {
		fmt.Fprintf(stderr, "warning: base_url %q is not usable for token-bearing webhooks (%v); token-bearing webhooks require a canonical https:// or loopback http:// base_url\n", safeBaseURL, redactURLCredentials(err.Error()))
	}
	if cfg.AllowHTTPBootstrap && !isLoopbackListenAddr(cfg.ListenAddr) && strings.HasPrefix(strings.ToLower(baseURL), "http://") {
		fmt.Fprintf(stderr, "warning: allow_http_bootstrap is enabled over plaintext %q on non-loopback %q; disable it after setup or run 'vulnfrog server init' locally\n", safeBaseURL, cfg.ListenAddr)
	}
	if strings.Contains(strings.ToLower(baseURL), "vulnfrog.example.com") {
		fmt.Fprintf(stderr, "warning: base_url %q still uses the placeholder vulnfrog.example.com; set it to your real public URL\n", safeBaseURL)
	}
	if isLoopbackServer(baseURL) && !isLoopbackListenAddr(cfg.ListenAddr) {
		fmt.Fprintf(stderr, "warning: base_url %q points to loopback while listen_addr %q binds non-loopback interfaces; remote agents cannot reach loopback. Set base_url to a public/Tailscale URL or bind listen_addr to 127.0.0.1\n", safeBaseURL, cfg.ListenAddr)
	}
	return nil
}

func logWebhookBaseURLWarning(baseURL string, err error) {
	log.Printf("warning: base_url %q is not usable for token-bearing webhooks (%v); token-bearing webhooks require a canonical https:// or loopback http:// base_url", redactServerURL(baseURL), redactURLCredentials(err.Error()))
}

func validateWebhookCanonicalBaseURL(baseURL string) error {
	return webhooks.NewDispatcherWithOptions(webhooks.DispatcherOptions{}).SetCanonicalBaseURL(baseURL)
}

func bootstrapConfiguredAdmin(ctx context.Context, st store.Store, authenticator *auth.LocalAdminAuth, email, password string) error {
	email = strings.TrimSpace(email)
	if email == "" && password == "" {
		return nil
	}
	if email == "" || password == "" {
		return errors.New("admin bootstrap requires both admin_email and admin_password; set both or neither")
	}
	targetWS := models.DefaultWorkspaceID
	if st != nil {
		if _, err := st.GetWorkspace(ctx, targetWS); errors.Is(err, store.ErrNotFound) {
			if list, listErr := st.ListWorkspaces(ctx); listErr == nil && len(list) > 0 {
				targetWS = list[0].ID
			}
		}
	}
	if _, err := authenticator.SetupAdmin(ctx, targetWS, email, password); err != nil {
		if errors.Is(err, auth.ErrAlreadySetup) {
			log.Printf("admin already initialized; skipping bootstrap for %s", email)
			return nil
		}
		return fmt.Errorf("bootstrap admin: %w", err)
	}
	log.Printf("bootstrapped admin user %s", email)
	return nil
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func shellSingleQuote(value string) string {
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, value)
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func hubRateLimitConfig(cfg config.RateLimitConfig) *api.RateLimitConfig {
	return &api.RateLimitConfig{
		Enabled:        cfg.Enabled,
		TrustedProxies: append([]string(nil), cfg.TrustedProxies...),
		MaxBuckets:     cfg.MaxBuckets,
		Auth:           api.RateLimitTier{PerMinute: cfg.Auth.PerMinute, Burst: cfg.Auth.Burst},
		Pairing:        api.RateLimitTier{PerMinute: cfg.Pairing.PerMinute, Burst: cfg.Pairing.Burst},
		Public:         api.RateLimitTier{PerMinute: cfg.Public.PerMinute, Burst: cfg.Public.Burst},
		Agent:          api.RateLimitTier{PerMinute: cfg.Agent.PerMinute, Burst: cfg.Agent.Burst},
		API:            api.RateLimitTier{PerMinute: cfg.API.PerMinute, Burst: cfg.API.Burst},
	}
}

func runInit(args []string, stdout, stderr io.Writer) int {
	return runInitWithInput(args, os.Stdin, stdout, stderr)
}

func runInitWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runInitWithOptions(args, stdin, stdout, stderr, true)
}

func runInitWithOptions(args []string, stdin io.Reader, stdout, stderr io.Writer, showCard bool) int {
	fs := flag.NewFlagSet("vulnfrog server init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to server config file")
	dbPath := fs.String("db", "", "path to SQLite database")
	baseURL := fs.String("base-url", "", "public base URL")
	emailFlag := fs.String("email", "", "bootstrap admin email")
	passwordFlag := fs.String("password", "", "bootstrap admin password")
	keyName := fs.String("key-name", "", "API key name")
	workspaceFlag := fs.String("workspace", "", "workspace name or ID for the bootstrap key (created if missing)")
	promptPassword := fs.Bool("prompt-password", false, "prompt for the admin password instead of auto-generating one")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server init: load config: %v\n", err)
		return 1
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}
	if set["base-url"] {
		if strings.TrimSpace(*baseURL) == "" {
			fmt.Fprintln(stderr, "vulnfrog server init: invalid base_url: must not be empty")
			return 2
		}
		cfg.BaseURL = *baseURL
	}
	if err := cfg.ValidateBaseURLs(); err != nil {
		fmt.Fprintf(stderr, "vulnfrog server init: %v\n", err)
		return 2
	}
	email := strings.TrimSpace(*emailFlag)
	if email == "" {
		email = strings.TrimSpace(cfg.AdminEmail)
	}
	// Validate before opening so a bad address cannot leave a stray database behind.
	if email != "" && !strings.Contains(email, "@") {
		fmt.Fprintf(stderr, "vulnfrog server init: invalid email %q\n", email)
		return 2
	}
	name := strings.TrimSpace(*keyName)
	if name == "" {
		name = "bootstrap-admin"
	}

	outboundTLSMin, err := cfg.TLS.OutboundMinVersionUint16()
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server init: tls.outbound_min_version: %v\n", err)
		return 1
	}
	ctx := context.Background()
	st, _, err := openHubStore(ctx, cfg, outboundTLSMin)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server init: open database: %s\n", secret.ScrubSecrets(err.Error()))
		return 1
	}
	defer st.Close()

	authenticator := auth.NewLocalAdminAuth(st, "", false)
	needsSetup, err := authenticator.NeedsSetup(ctx, models.DefaultWorkspaceID)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server init: read setup status: %v\n", err)
		return 1
	}

	password := *passwordFlag
	if password == "" {
		password = cfg.AdminPassword
	}
	generated := false
	var adminUser *models.User
	if needsSetup {
		if email == "" {
			fmt.Fprintln(stderr, "vulnfrog server init: --email is required (or set admin_email in the config file)")
			return 2
		}
		if password == "" {
			_, stdinIsTTY := isTerminalReader(stdin)
			if *promptPassword || (stdinIsTTY && isTerminalWriter(stdout)) {
				entered, err := promptNewPassword(stdin, stderr)
				switch {
				case errors.Is(err, errPasswordMismatch):
					fmt.Fprintln(stderr, "vulnfrog server init: passwords do not match")
					return 2
				case err != nil:
					fmt.Fprintf(stderr, "vulnfrog server init: read password: %v\n", err)
					return 1
				}
				password = entered
			}
		}
		if password == "" {
			generatedPassword, err := randomPassword()
			if err != nil {
				fmt.Fprintf(stderr, "vulnfrog server init: generate password: %v\n", err)
				return 1
			}
			password = generatedPassword
			generated = true
		}
		if _, err := authenticator.SetupAdmin(ctx, models.DefaultWorkspaceID, email, password); err != nil {
			fmt.Fprintf(stderr, "vulnfrog server init: create admin: %v\n", err)
			return 1
		}
		adminUser, _ = st.GetUserByEmail(ctx, models.DefaultWorkspaceID, strings.ToLower(email))
		// Print before minting the key so a key failure cannot lose the password.
		if generated {
			fmt.Fprintf(stdout, "created admin %s\n  password: %s\n\n", email, password)
		} else {
			fmt.Fprintf(stdout, "created admin %s\n\n", email)
		}
	} else {
		fmt.Fprintf(stdout, "reused existing workspace admin (workspace %s)\n\n", models.DefaultWorkspaceID)
		if password != "" {
			fmt.Fprintf(stdout, "note:     existing admin kept; --password not applied\n\n")
		}
	}

	targetWSID := models.DefaultWorkspaceID
	if wsRef := strings.TrimSpace(*workspaceFlag); wsRef != "" && !strings.EqualFold(wsRef, "Default") && wsRef != models.DefaultWorkspaceID {
		target, err := resolveOrCreateWorkspace(ctx, st, wsRef)
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog server init: resolve workspace %q: %v\n", wsRef, err)
			return 1
		}
		targetWSID = target.ID
		if adminUser == nil {
			adminUser = findDefaultAdmin(ctx, st, email)
		}
		if adminUser == nil {
			fmt.Fprintln(stderr, "vulnfrog server init: could not identify the admin user to assign to the workspace")
			return 1
		}
		ownerRole, err := st.GetWorkspaceRoleByName(ctx, targetWSID, models.SystemRoleOwner)
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog server init: find owner role: %v\n", err)
			return 1
		}
		if err := st.UpsertWorkspaceMember(ctx, targetWSID, adminUser.ID, ownerRole.ID); err != nil {
			fmt.Fprintf(stderr, "vulnfrog server init: add admin to workspace: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "workspace ready: %s (%s)\n\n", target.Name, target.ID)
	}

	key, rawKey, err := authenticator.CreateAPIKey(ctx, targetWSID, name,
		[]string{auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin}, nil)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server init: create API key: %v\n", err)
		return 1
	}

	serverURL := strings.TrimRight(cfg.EffectiveBaseURL(), "/")
	fmt.Fprintf(stdout, "api key created\n")
	fmt.Fprintf(stdout, "  id:       %s\n", key.ID)
	fmt.Fprintf(stdout, "  name:     %s\n", key.Name)
	fmt.Fprintf(stdout, "  scopes:   %s\n", strings.Join(key.Scopes, ", "))
	fmt.Fprintf(stdout, "  key:      %s\n", rawKey)
	fmt.Fprintf(stdout, "  (store this key now; it is shown only once)\n\n")

	fmt.Fprintf(stdout, "log in with the CLI:\n")
	fmt.Fprintf(stdout, "  vulnfrog login --url %s --key %s\n\n", shellSingleQuote(serverURL), shellSingleQuote(rawKey))
	fmt.Fprintf(stdout, "or export the environment:\n")
	fmt.Fprintf(stdout, "  export VULNFROG_URL=%s\n", shellSingleQuote(serverURL))
	fmt.Fprintf(stdout, "  export VULNFROG_API_KEY=%s\n\n", shellSingleQuote(rawKey))
	fmt.Fprintf(stdout, "MCP endpoint:\n")
	fmt.Fprintf(stdout, "  %s/mcp\n", serverURL)
	fmt.Fprintf(stdout, "  Authorization: Bearer %s\n\n", rawKey)
	fmt.Fprintf(stdout, "log in with OAuth 2.1 (device flow, no password needed):\n")
	fmt.Fprintf(stdout, "  vulnfrog login %s\n\n", shellSingleQuote(serverURL))
	fmt.Fprintf(stdout, "OAuth 2.1 MCP endpoint:\n")
	fmt.Fprintf(stdout, "  %s/mcp\n", serverURL)
	fmt.Fprintf(stdout, "  discovery: %s/.well-known/oauth-protected-resource\n\n", serverURL)
	fmt.Fprintf(stdout, "next steps:\n")
	fmt.Fprintf(stdout, "  vulnfrog serve\n")
	fmt.Fprintf(stdout, "  vulnfrog login --url %s --key %s\n", shellSingleQuote(serverURL), shellSingleQuote(rawKey))
	fmt.Fprintf(stdout, "  export VULNFROG_URL=%s\n", shellSingleQuote(serverURL))
	fmt.Fprintf(stdout, "  vulnfrog doctor\n")
	fmt.Fprintf(stdout, "  vulnfrog mcp-config --write\n")
	if showCard {
		printInitCredentialsCard(stdout, serverURL, cfg.ListenAddr, rawKey)
	}
	return 0
}

func printInitCredentialsCard(w io.Writer, serverURL, listenAddr, rawKey string) {
	upstream, port := setupUpstreamAndPort(listenAddr)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "────────────────────────────────────────────────────────────")
	fmt.Fprintln(w, "Credentials & Next-Steps Card")
	fmt.Fprintln(w, "────────────────────────────────────────────────────────────")
	fmt.Fprintln(w, "[server] expose HTTPS in ~1 minute (pick one):")
	fmt.Fprintln(w, "  Tailscale Serve (private, auto-TLS):")
	fmt.Fprintf(w, "    tailscale serve --bg %s\n", port)
	fmt.Fprintln(w, "  Caddy (public domain):")
	fmt.Fprintf(w, "    caddy reverse-proxy --from https://<your-host> --to %s\n", upstream)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "[server] health check:")
	fmt.Fprintf(w, "  curl %s/api/v1/health\n", shellSingleQuote(serverURL))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "[laptop] log in and connect your MCP client:")
	fmt.Fprintf(w, "  OAuth:   vulnfrog login %s\n", shellSingleQuote(serverURL))
	fmt.Fprintf(w, "  API key: vulnfrog login --url %s --key %s\n", shellSingleQuote(serverURL), shellSingleQuote(rawKey))
	fmt.Fprintln(w, "  MCP:     vulnfrog mcp-config --write")
	fmt.Fprintln(w, "  Check:   vulnfrog doctor")
	fmt.Fprintf(w, "  Endpoint: %s/mcp (Authorization: Bearer %s)\n", serverURL, rawKey)
}

func runKey(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printKeyUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printKeyUsage(stdout)
		return 0
	case "create":
		return runKeyCreate(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "vulnfrog server key: unknown subcommand %q\n", args[0])
		printKeyUsage(stderr)
		return 2
	}
}

func runKeyCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vulnfrog server key create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to server config file")
	dbPath := fs.String("db", "", "path to SQLite database")
	name := fs.String("name", "", "API key name")
	scopesFlag := fs.String("scopes", "read,write", "comma-separated scopes (default read,write; admin grants all scopes)")
	workspaceRef := fs.String("workspace", "", "target workspace ID or name (default "+models.DefaultWorkspaceID+")")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	if strings.TrimSpace(*name) == "" {
		fmt.Fprintln(stderr, "vulnfrog server key create: --name is required")
		return 2
	}
	// Validate scopes before opening the database so bad input leaves no file behind.
	scopes, err := parseScopes(*scopesFlag)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server key create: %v\n", err)
		return 2
	}

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server key create: load config: %v\n", err)
		return 1
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}

	outboundTLSMin, err := cfg.TLS.OutboundMinVersionUint16()
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server key create: tls.outbound_min_version: %v\n", err)
		return 1
	}
	ctx := context.Background()
	st, _, err := openHubStore(ctx, cfg, outboundTLSMin)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server key create: open database: %s\n", secret.ScrubSecrets(err.Error()))
		return 1
	}
	defer st.Close()

	authenticator := auth.NewLocalAdminAuth(st, "", false)
	targetWSID := models.DefaultWorkspaceID
	if ref := strings.TrimSpace(*workspaceRef); ref != "" {
		ws, err := st.GetWorkspace(ctx, ref)
		if err != nil {
			ws, err = st.GetWorkspaceByName(ctx, ref)
		}
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog server key create: workspace %q not found\n", ref)
			return 1
		}
		targetWSID = ws.ID
	}
	key, rawKey, err := authenticator.CreateAPIKey(ctx, targetWSID, *name, scopes, nil)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server key create: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "api key created\n")
	fmt.Fprintf(stdout, "  id:       %s\n", key.ID)
	fmt.Fprintf(stdout, "  workspace: %s\n", key.WorkspaceID)
	fmt.Fprintf(stdout, "  name:     %s\n", key.Name)
	fmt.Fprintf(stdout, "  scopes:   %s\n", strings.Join(key.Scopes, ", "))
	fmt.Fprintf(stdout, "  key:      %s\n", rawKey)
	fmt.Fprintf(stdout, "  (store this key now; it is shown only once)\n")
	return 0
}

func printKeyUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog server key <command>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  create   create an API key (--name required; --scopes read,write)")
}

func runWorkspace(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printWorkspaceUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printWorkspaceUsage(stdout)
		return 0
	case "create":
		return runWorkspaceCreate(args[1:], stdout, stderr)
	case "list":
		return runWorkspaceList(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "vulnfrog server workspace: unknown subcommand %q\n", args[0])
		printWorkspaceUsage(stderr)
		return 2
	}
}

func printWorkspaceUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog server workspace <command>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  create   create a workspace (--name required; --slug optional)")
	fmt.Fprintln(w, "  list     list workspaces")
}

func runWorkspaceCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vulnfrog server workspace create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to server config file")
	dbPath := fs.String("db", "", "path to SQLite database")
	name := fs.String("name", "", "workspace name")
	slug := fs.String("slug", "", "workspace slug used to form the ID (<ws_>slug)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	trimmedName := strings.TrimSpace(*name)
	if trimmedName == "" {
		fmt.Fprintln(stderr, "vulnfrog server workspace create: --name is required")
		return 2
	}
	wsID := ""
	if slugRef := strings.ToLower(strings.TrimSpace(*slug)); slugRef != "" {
		if !validSlug(slugRef) {
			fmt.Fprintf(stderr, "vulnfrog server workspace create: invalid slug %q (use a-z, 0-9, _ and -)\n", slugRef)
			return 2
		}
		wsID = "ws_" + slugRef
	} else {
		wsID = id.New("ws")
	}

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace create: load config: %v\n", err)
		return 1
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}
	outboundTLSMin, err := cfg.TLS.OutboundMinVersionUint16()
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace create: tls.outbound_min_version: %v\n", err)
		return 1
	}
	ctx := context.Background()
	st, _, err := openHubStore(ctx, cfg, outboundTLSMin)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace create: open database: %s\n", secret.ScrubSecrets(err.Error()))
		return 1
	}
	defer st.Close()

	if existing, err := st.GetWorkspaceByName(ctx, trimmedName); err == nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace create: workspace name %q already exists (%s)\n", trimmedName, existing.ID)
		return 1
	} else if !errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stderr, "vulnfrog server workspace create: check name: %v\n", err)
		return 1
	}
	if existing, err := st.GetWorkspace(ctx, wsID); err == nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace create: workspace ID %q already exists (%s)\n", wsID, existing.Name)
		return 1
	} else if !errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stderr, "vulnfrog server workspace create: check ID: %v\n", err)
		return 1
	}

	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: wsID, Name: trimmedName, CreatedAt: time.Now().UTC()}); err != nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace create: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "workspace created\n")
	fmt.Fprintf(stdout, "  id:   %s\n", wsID)
	fmt.Fprintf(stdout, "  name: %s\n", trimmedName)
	return 0
}

func runWorkspaceList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vulnfrog server workspace list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to server config file")
	dbPath := fs.String("db", "", "path to SQLite database")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace list: load config: %v\n", err)
		return 1
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}
	outboundTLSMin, err := cfg.TLS.OutboundMinVersionUint16()
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace list: tls.outbound_min_version: %v\n", err)
		return 1
	}
	st, _, err := openHubStore(context.Background(), cfg, outboundTLSMin)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace list: open database: %s\n", secret.ScrubSecrets(err.Error()))
		return 1
	}
	defer st.Close()

	workspaces, err := st.ListWorkspaces(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server workspace list: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "%-24s %-28s %s\n", "ID", "NAME", "CREATED")
	for _, ws := range workspaces {
		fmt.Fprintf(stdout, "%-24s %-28s %s\n", ws.ID, ws.Name, ws.CreatedAt.UTC().Format(time.RFC3339))
	}
	return 0
}

func runAuth(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printAuthUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printAuthUsage(stdout)
		return 0
	case "approve":
		return runAuthApprove(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "vulnfrog server auth: unknown subcommand %q\n", args[0])
		printAuthUsage(stderr)
		return 2
	}
}

func printAuthUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog server auth <command>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  approve   approve a device-flow login (vulnfrog server auth approve <USER-CODE>)")
}

func runServerDB(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printServerDBUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printServerDBUsage(stdout)
		return 0
	case "downgrade-v22":
		return runServerDBDowngradeV22(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "vulnfrog server db: unknown subcommand %q\n", args[0])
		printServerDBUsage(stderr)
		return 2
	}
}

func printServerDBUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog server db <command>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  downgrade-v22   rewrite v23 compressed snapshots and evidence back to legacy JSON for v22 rollback")
}

func runServerDBDowngradeV22(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vulnfrog server db downgrade-v22", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to server config file")
	dbPath := fs.String("db", "", "path to SQLite database")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vulnfrog server db downgrade-v22: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server db downgrade-v22: load config: %v\n", err)
		return 1
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Database.Driver), "postgres") {
		fmt.Fprintln(stderr, "vulnfrog server db downgrade-v22: only supported for sqlite databases")
		return 2
	}
	target := strings.TrimSpace(cfg.DBPath)
	if target == "" {
		fmt.Fprintln(stderr, "vulnfrog server db downgrade-v22: database path is required")
		return 2
	}
	if target != ":memory:" && !strings.HasPrefix(target, "file:") {
		info, err := os.Stat(target)
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog server db downgrade-v22: %v\n", err)
			return 1
		}
		if info.IsDir() {
			fmt.Fprintf(stderr, "vulnfrog server db downgrade-v22: %s is a directory\n", target)
			return 1
		}
	}

	st, err := sqlite.Open(target)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server db downgrade-v22: open database: %v\n", err)
		return 1
	}
	converted, downgradeErr := st.DowngradeSnapshotsToLegacyJSON(context.Background())
	closeErr := st.Close()
	if downgradeErr != nil {
		fmt.Fprintf(stderr, "vulnfrog server db downgrade-v22: %v\n", downgradeErr)
		return 1
	}
	if closeErr != nil {
		fmt.Fprintf(stderr, "vulnfrog server db downgrade-v22: close database: %v\n", closeErr)
		return 1
	}

	fmt.Fprintf(stdout, "downgraded %d snapshot(s) to legacy JSON format\n", converted)
	fmt.Fprintln(stdout, "database is ready for rollback to schema v22")
	return 0
}

func runAuthApprove(args []string, stdout, stderr io.Writer) int {
	flagArgs, positional := splitFlagsAndPositionals(args, map[string]bool{
		"config": true, "db": true, "email": true, "workspace": true,
	})
	fs := flag.NewFlagSet("vulnfrog server auth approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to server config file")
	dbPath := fs.String("db", "", "path to SQLite database")
	email := fs.String("email", "", "email of the approving user")
	workspaceRef := fs.String("workspace", "", "workspace ID or name (default: all user workspaces)")
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	if len(positional) == 0 {
		fmt.Fprintln(stderr, "vulnfrog server auth approve: <USER-CODE> is required")
		return 2
	}
	if len(positional) > 1 {
		fmt.Fprintln(stderr, "vulnfrog server auth approve: expected a single <USER-CODE>")
		return 2
	}
	userCode := normalizeUserCode(positional[0])

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server auth approve: load config: %v\n", err)
		return 1
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}
	outboundTLSMin, err := cfg.TLS.OutboundMinVersionUint16()
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server auth approve: tls.outbound_min_version: %v\n", err)
		return 1
	}
	ctx := context.Background()
	st, _, err := openHubStore(ctx, cfg, outboundTLSMin)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server auth approve: open database: %s\n", secret.ScrubSecrets(err.Error()))
		return 1
	}
	defer st.Close()

	dc, err := st.GetOAuthDeviceCodeByUserCode(ctx, userCode)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintf(stderr, "vulnfrog server auth approve: unknown user code %s\n", userCode)
		} else {
			fmt.Fprintf(stderr, "vulnfrog server auth approve: %v\n", err)
		}
		return 1
	}
	now := time.Now().UTC()
	if !now.Before(dc.ExpiresAt) {
		fmt.Fprintf(stderr, "vulnfrog server auth approve: user code %s expired at %s\n", dc.UserCode, dc.ExpiresAt.UTC().Format(time.RFC3339))
		return 1
	}
	if dc.Status != models.DeviceCodeStatusPending {
		fmt.Fprintf(stderr, "vulnfrog server auth approve: user code %s is already %s\n", dc.UserCode, dc.Status)
		return 1
	}

	user, err := resolveDeviceUser(ctx, st, strings.TrimSpace(*email))
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog server auth approve: %v\n", err)
		return 1
	}

	targetWSID := ""
	workspaceLabel := "all"
	if ref := strings.TrimSpace(*workspaceRef); ref != "" && ref != "all" && ref != "*" {
		ws, err := st.GetWorkspace(ctx, ref)
		if err != nil {
			ws, err = st.GetWorkspaceByName(ctx, ref)
		}
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog server auth approve: workspace %q not found\n", ref)
			return 1
		}
		if _, err := st.GetWorkspaceMember(ctx, ws.ID, user.ID); err != nil {
			fmt.Fprintf(stderr, "vulnfrog server auth approve: %s is not a member of workspace %s\n", user.Email, ws.ID)
			return 1
		}
		targetWSID = ws.ID
		workspaceLabel = fmt.Sprintf("%s (%s)", ws.ID, ws.Name)
	} else {
		list, err := st.ListUserWorkspaces(ctx, user.ID)
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog server auth approve: list user workspaces: %v\n", err)
			return 1
		}
		if len(list) == 0 {
			fmt.Fprintf(stderr, "vulnfrog server auth approve: %s belongs to no workspaces\n", user.Email)
			return 1
		}
	}

	var perms []string
	if scope := strings.TrimSpace(dc.Scope); scope != "" {
		perms = models.PermissionsForScopes(strings.Fields(scope))
	}
	if err := st.ApproveOAuthDeviceCode(ctx, dc.UserCode, user.ID, targetWSID, perms); err != nil {
		fmt.Fprintf(stderr, "vulnfrog server auth approve: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "device login approved\n")
	fmt.Fprintf(stdout, "  user_code: %s\n", dc.UserCode)
	fmt.Fprintf(stdout, "  email:     %s\n", user.Email)
	fmt.Fprintf(stdout, "  workspace: %s\n", workspaceLabel)
	return 0
}

func splitFlagsAndPositionals(args []string, valueFlags map[string]bool) ([]string, []string) {
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			flagArgs = append(flagArgs, arg)
			name := strings.TrimLeft(arg, "-")
			if strings.IndexByte(name, '=') >= 0 {
				continue
			}
			if valueFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return flagArgs, positional
}

func normalizeUserCode(raw string) string {
	code := strings.ToUpper(strings.TrimSpace(raw))
	compact := strings.ReplaceAll(code, " ", "")
	if strings.Contains(compact, "-") || len(compact) != 8 {
		return code
	}
	for _, r := range compact {
		if !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') {
			return code
		}
	}
	return compact[:4] + "-" + compact[4:]
}

func resolveDeviceUser(ctx context.Context, st store.Store, email string) (*models.User, error) {
	if email != "" {
		user, err := st.GetUserByEmailGlobal(ctx, strings.ToLower(email))
		if err != nil {
			return nil, fmt.Errorf("no user found for email %q", email)
		}
		return user, nil
	}
	workspaces, err := st.ListWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	if len(workspaces) == 0 {
		workspaces = []models.Workspace{{ID: models.DefaultWorkspaceID}}
	}
	type candidate struct {
		userID   string
		roleName string
	}
	seen := map[string]bool{}
	var candidates []candidate
	for _, ws := range workspaces {
		members, err := st.ListWorkspaceMembers(ctx, ws.ID)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if seen[m.UserID] {
				continue
			}
			seen[m.UserID] = true
			candidates = append(candidates, candidate{userID: m.UserID, roleName: m.RoleName})
		}
	}
	var owners []candidate
	for _, c := range candidates {
		if strings.EqualFold(c.roleName, models.SystemRoleOwner) {
			owners = append(owners, c)
		}
	}
	pick := candidates
	if len(owners) == 1 {
		pick = owners
	}
	if len(pick) != 1 {
		return nil, errors.New("multiple users found; pass --email to choose who approves this login")
	}
	return st.GetUserByIDGlobal(ctx, pick[0].userID)
}

func resolveOrCreateWorkspace(ctx context.Context, st store.Store, ref string) (*models.Workspace, error) {
	ws, err := st.GetWorkspace(ctx, ref)
	if err == nil {
		return ws, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	ws, err = st.GetWorkspaceByName(ctx, ref)
	if err == nil {
		return ws, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	created := models.Workspace{ID: id.New("ws"), Name: ref, CreatedAt: time.Now().UTC()}
	if err := st.EnsureWorkspace(ctx, created); err != nil {
		return nil, err
	}
	return &created, nil
}

func findDefaultAdmin(ctx context.Context, st store.Store, email string) *models.User {
	if email != "" {
		if user, err := st.GetUserByEmail(ctx, models.DefaultWorkspaceID, strings.ToLower(email)); err == nil {
			return user
		}
	}
	members, err := st.ListWorkspaceMembers(ctx, models.DefaultWorkspaceID)
	if err != nil || len(members) == 0 {
		return nil
	}
	var fallback *models.User
	for _, m := range members {
		user := &models.User{ID: m.UserID, WorkspaceID: m.WorkspaceID, Email: m.Email, Role: m.RoleName}
		if strings.EqualFold(m.RoleName, models.SystemRoleOwner) {
			return user
		}
		if fallback == nil {
			fallback = user
		}
	}
	return fallback
}

func validSlug(slug string) bool {
	if slug == "" {
		return false
	}
	for _, r := range slug {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func parseScopes(raw string) ([]string, error) {
	var scopes []string
	for _, part := range strings.Split(raw, ",") {
		scope := strings.ToLower(strings.TrimSpace(part))
		if scope == "" {
			continue
		}
		switch scope {
		case auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin:
		default:
			if !models.ValidPermission(scope) {
				return nil, fmt.Errorf("invalid scope %q (valid: read, write, admin, or a granular permission such as hosts:read)", scope)
			}
		}
		scopes = append(scopes, scope)
	}
	if len(scopes) == 0 {
		return nil, errors.New("--scopes requires at least one of: read, write, admin, or a granular permission")
	}
	return scopes, nil
}

var errPasswordMismatch = errors.New("passwords do not match")

func promptNewPassword(stdin io.Reader, stderr io.Writer) (string, error) {
	in := stdin
	if _, isTTY := isTerminalReader(stdin); !isTTY {
		// Buffer piped input so the confirmation read sees the line after the first.
		in = bufio.NewReader(stdin)
	}
	password, err := readPasswordPrompt(in, stderr, "Admin password (leave blank to auto-generate): ")
	if err != nil {
		return "", err
	}
	if password == "" {
		return "", nil
	}
	confirm, err := readPasswordPrompt(in, stderr, "Confirm admin password: ")
	if err != nil {
		return "", err
	}
	if confirm != password {
		return "", errPasswordMismatch
	}
	return password, nil
}

func randomPassword() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func runOfflineDetector(ctx context.Context, st store.Store, interval time.Duration) {
	if interval <= 0 {
		interval = offlineCheckInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweepOfflineHosts(ctx, st)
		}
	}
}

func runAuthArtifactPruner(ctx context.Context, st store.Store) {
	ticker := time.NewTicker(authPruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pruneAuthArtifactsOnce(ctx, st, time.Now().UTC())
		}
	}
}

func pruneAuthArtifactsOnce(ctx context.Context, st store.Store, now time.Time) {
	if err := st.PruneExpiredOAuthArtifacts(ctx, now); err != nil {
		log.Printf("prune oauth artifacts: %v", err)
	}
	if err := st.PruneExpiredHostPairings(ctx, now.Add(-store.ExpiredPairingRetention)); err != nil {
		log.Printf("prune host pairings: %v", err)
	}
	if err := st.PruneAuthSessions(ctx, now); err != nil {
		log.Printf("prune auth sessions: %v", err)
	}
	if _, err := st.PruneExpiredHostPreviousTokens(ctx, now); err != nil {
		log.Printf("prune expired host previous tokens: %v", err)
	}
}

func runSignalPruner(ctx context.Context, st store.Store) {
	if ctx.Err() == nil {
		runSignalPruneOnce(ctx, st, time.Now().UTC())
	}
	ticker := time.NewTicker(signalPruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runSignalPruneOnce(ctx, st, time.Now().UTC())
		}
	}
}

func runSignalPruneOnce(ctx context.Context, st store.Store, now time.Time) {
	if st == nil {
		return
	}
	if pruned, err := st.PruneExpiredSignals(ctx, now); err != nil {
		log.Printf("prune signals: %v", err)
	} else if pruned > 0 {
		log.Printf("pruned %d expired signal(s)", pruned)
	}
}

func sweepOfflineHosts(ctx context.Context, st store.Store) {
	workspaces, err := st.ListWorkspaces(ctx)
	if err != nil || len(workspaces) == 0 {
		workspaces = []models.Workspace{{ID: models.DefaultWorkspaceID}}
	}
	for _, ws := range workspaces {
		sweepWorkspaceOfflineHosts(ctx, st, ws.ID)
	}
}

func sweepWorkspaceOfflineHosts(ctx context.Context, st store.Store, wid string) {
	policy, err := st.GetPolicy(ctx, wid)
	if err != nil || policy == nil || policy.HeartbeatOfflineMins <= 0 {
		return
	}
	hosts, err := st.ListHosts(ctx, wid)
	if err != nil {
		return
	}
	threshold := time.Duration(policy.HeartbeatOfflineMins) * time.Minute
	now := time.Now().UTC()
	isActive := func(status models.HostStatus) bool {
		return status == models.HostStatusOnline || status == models.HostStatusAwaitingFirstSnapshot
	}
	for _, host := range hosts {
		if !isActive(host.Status) {
			continue
		}
		fresh, err := st.GetHost(ctx, wid, host.ID)
		if err != nil || !isActive(fresh.Status) || now.Sub(fresh.LastHeartbeatAt) <= threshold {
			continue
		}
		if err := st.UpdateHostHeartbeat(ctx, wid, fresh.ID, fresh.LastHeartbeatAt, models.HostStatusOffline); err != nil {
			continue
		}
	}
}

func defaultLogDir(dbPath string) string {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" || trimmed == ":memory:" || strings.HasPrefix(trimmed, "file:") {
		return filepath.Join(".", "logs")
	}
	return filepath.Join(filepath.Dir(trimmed), "logs")
}

func runRetentionPruner(ctx context.Context, st store.Store, ls logstore.LogStore, logDays, historyDays, snapshotDays int, interval time.Duration) {
	if logDays <= 0 && historyDays <= 0 && snapshotDays <= 0 {
		return
	}
	if interval <= 0 {
		interval = logPruneInterval
	}
	// Prune immediately so frequently restarted servers still clean up.
	if ctx.Err() == nil {
		runRetentionPruneOnceWithOptions(ctx, st, ls, logDays, historyDays, snapshotDays, time.Now().UTC())
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runRetentionPruneOnceWithOptions(ctx, st, ls, logDays, historyDays, snapshotDays, time.Now().UTC())
		}
	}
}

func runRetentionPruneOnce(ctx context.Context, st store.Store, ls logstore.LogStore, retentionDays int, now time.Time) {
	runRetentionPruneOnceWithOptions(ctx, st, ls, retentionDays, retentionDays, retentionDays, now)
}

func runRetentionPruneOnceWithOptions(ctx context.Context, st store.Store, ls logstore.LogStore, logDays, historyDays, snapshotDays int, now time.Time) {
	if ls != nil && logDays > 0 {
		svc := audit.NewService(audit.ServiceOptions{Store: st, LogStore: ls, Now: func() time.Time { return now }})
		if pruned, err := svc.PruneLogs(ctx, logDays); err != nil {
			log.Printf("prune logs: %v", secret.ScrubSecrets(err.Error()))
		} else if pruned > 0 {
			log.Printf("pruned %d expired log partition(s)", pruned)
		}
	}
	if st != nil && (historyDays > 0 || snapshotDays > 0) {
		opts := store.HistoryRetentionOptions{HistoryDays: historyDays, SnapshotDays: snapshotDays}
		if pruned, err := st.PruneExpiredHistoryWithOptions(ctx, opts, now); err != nil {
			log.Printf("prune history: %v", err)
		} else if pruned > 0 {
			log.Printf("pruned %d expired history record(s)", pruned)
		}
	}
}

func persistDeclarativeAudit(ctx context.Context, st store.Store, ls logstore.LogStore, actions []config.DeclarativeAuditAction) {
	if ls == nil || len(actions) == 0 {
		return
	}
	svc := audit.NewService(audit.ServiceOptions{Store: st, LogStore: ls})
	now := time.Now().UTC()
	for _, act := range actions {
		ev := models.SecurityLogEvent{
			ID:          id.New("aud"),
			WorkspaceID: act.WorkspaceID,
			Hostname:    "server",
			Timestamp:   now,
			Source:      "audit",
			Category:    act.Action,
			Severity:    models.SeverityInfo,
			Actor:       "declarative",
			Process:     "declarative",
			Message:     act.Message,
			Fields: map[string]string{
				"actor_type":    "declarative",
				"actor_id":      "declarative",
				"transport":     "declarative",
				"resource_type": act.ResourceType,
				"resource_id":   act.ResourceID,
				"outcome":       "success",
			},
		}
		if _, err := svc.Record(ctx, ev); err != nil {
			log.Printf("record declarative audit event: %v", secret.ScrubSecrets(err.Error()))
		}
	}
}
