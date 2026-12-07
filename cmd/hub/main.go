package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/demo"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/mcp"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"github.com/lilfrogdev/vulnfrog/web"
)

const (
	offlineCheckInterval = 30 * time.Second
	logPruneInterval     = 24 * time.Hour
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("vulnfrog-hub", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "path to hub config file")
	listen := fs.String("listen", "", "listen address (e.g. :8080)")
	baseURL := fs.String("base-url", "", "public base URL")
	dbPath := fs.String("db", "", "path to SQLite database")
	demoMode := fs.Bool("demo", false, "enable demo mode with seeded data")
	adminEmail := fs.String("admin-email", "", "bootstrap admin email")
	adminPassword := fs.String("admin-password", "", "bootstrap admin password")
	offlineBundle := fs.String("offline-bundle", "", "path to offline advisory/KEV/EPSS JSON bundle")
	airgapMode := fs.Bool("airgap-mode", false, "disable all outbound OSV/KEV/EPSS network requests")
	logDriver := fs.String("log-driver", "", "external log store driver (parquet, s3_parquet, clickhouse)")
	logDir := fs.String("log-dir", "", "directory for local Parquet security log archive")
	logRetentionDays := fs.Int("log-retention-days", 0, "security log retention period in days")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Printf("vulnfrog-hub %s (commit %s, built %s)\n", version.Version, version.Commit, version.BuildDate)
		return 0
	}

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		log.Printf("load config: %v", err)
		return 1
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["listen"] {
		cfg.ListenAddr = *listen
	}
	if set["base-url"] {
		cfg.BaseURL = *baseURL
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}
	if set["demo"] {
		cfg.Demo = *demoMode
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := sqlite.Open(cfg.DBPath)
	if err != nil {
		log.Printf("open database: %v", err)
		return 1
	}
	defer st.Close()

	lsCfg := logstore.Config{
		Driver:             cfg.LogStore.Driver,
		Dir:                cfg.LogStore.Dir,
		RetentionDays:      cfg.LogStore.RetentionDays,
		ClickHouseURL:      cfg.LogStore.ClickHouseURL,
		ClickHouseDB:       cfg.LogStore.ClickHouseDB,
		ClickHouseUser:     cfg.LogStore.ClickHouseUser,
		ClickHousePassword: cfg.LogStore.ClickHousePassword,
		S3Endpoint:         cfg.LogStore.S3Endpoint,
		S3Region:           cfg.LogStore.S3Region,
		S3Bucket:           cfg.LogStore.S3Bucket,
		S3Prefix:           cfg.LogStore.S3Prefix,
		S3AccessKey:        cfg.LogStore.S3AccessKey,
		S3SecretKey:        cfg.LogStore.S3SecretKey,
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

	if cfg.Demo && cfg.SessionSecret == "" {
		// Keep demo cookies valid across local restarts; production always uses random or configured secrets.
		cfg.SessionSecret = "vulnfrog-demo-session-secret-v1"
	}
	authenticator := auth.NewLocalAdminAuth(st, cfg.SessionSecret, cfg.CookieSecure)
	if cfg.Demo {
		res, err := demo.Seed(ctx, st, authenticator, ls)
		if err != nil {
			log.Printf("seed demo data: %v", err)
			return 1
		}
		logDemoBanner(cfg.BaseURL, res.AdminEmail, res.AdminPass, res.DemoAPIKey, res.Seeded)
	} else if cfg.AdminEmail != "" && cfg.AdminPassword != "" {
		if needs, err := authenticator.NeedsSetup(ctx, models.DefaultWorkspaceID); err == nil && needs {
			if _, err := authenticator.SetupAdmin(ctx, models.DefaultWorkspaceID, cfg.AdminEmail, cfg.AdminPassword); err != nil {
				log.Printf("bootstrap admin: %v", err)
			} else {
				log.Printf("bootstrapped admin user %s", cfg.AdminEmail)
			}
		}
	}

	var osvQuerier analyzer.OSVQuerier
	var advisoryFetcher analyzer.AdvisoryFetcher
	var bundle *analyzer.OfflineBundle
	if cfg.OfflineBundlePath != "" {
		bundle, err = analyzer.LoadOfflineBundle(cfg.OfflineBundlePath)
		if err != nil {
			log.Printf("load offline bundle: %v", err)
			return 1
		}
	}
	if bundle != nil {
		switch {
		case cfg.AirgapMode:
			osvClient := analyzer.NewOSVClient("", nil)
			osvClient.SetOfflineBundle(bundle, true)
			osvQuerier = osvClient
			advisoryFetcher = osvClient
		case cfg.EnableOSV:
			osvClient := analyzer.NewOSVClient("", nil)
			osvClient.SetOfflineBundle(bundle, false)
			osvQuerier = osvClient
			advisoryFetcher = osvClient
		default:
			osvQuerier = bundle
			advisoryFetcher = bundle
		}
	} else if cfg.EnableOSV && !cfg.AirgapMode {
		osvClient := analyzer.NewOSVClient("", nil)
		osvQuerier = osvClient
		advisoryFetcher = osvClient
	}
	anlz := analyzer.New(osvQuerier)
	alertRouter := alerts.NewRouter(st, nil)

	triageOpts := analyzer.TriageOptions{OSV: advisoryFetcher, OfflineBundle: bundle, OfflineOnly: cfg.AirgapMode}
	if cfg.Demo {
		triageOpts.DemoFixtures = analyzer.DefaultDemoAdvisories()
		triageOpts.OfflineOnly = true
	}
	triageEngine := analyzer.NewTriageEngine(triageOpts)

	mcpSrv := mcp.NewServer(mcp.Options{
		Store:    st,
		LogStore: ls,
		Auth:     authenticator,
		Triage:   triageEngine,
		BaseURL:  cfg.BaseURL,
	})

	webFS, err := web.DistFS()
	if err != nil {
		log.Printf("load web assets: %v", err)
		return 1
	}

	apiSrv := api.NewServer(api.Options{
		Store:            st,
		LogStore:         ls,
		Auth:             authenticator,
		Analyzer:         anlz,
		Triage:           triageEngine,
		Alerts:           alertRouter,
		BaseURL:          cfg.BaseURL,
		AgentDownloadURL: cfg.AgentDownloadURL,
		DemoMode:         cfg.Demo,
		AirgapMode:       cfg.AirgapMode,
		MCPHandler:       mcpSrv,
		WebFS:            webFS,
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if !cfg.Demo {
		go runOfflineDetector(ctx, st, alertRouter, cfg.BaseURL)
		if cfg.LogStore.RetentionDays > 0 {
			go runLogPruner(ctx, ls, cfg.LogStore.RetentionDays)
		}
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()

	log.Printf("vulnfrog-hub %s listening on %s (base URL %s, log store %s)", version.Version, cfg.ListenAddr, cfg.BaseURL, ls.Driver())
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("serve: %v", err)
		return 1
	}
	return 0
}

func logDemoBanner(baseURL, adminEmail, adminPass, demoAPIKey string, seeded bool) {
	uiURL := strings.TrimRight(baseURL, "/")
	log.Printf("demo mode enabled")
	log.Printf("  ui:       %s", uiURL)
	if adminEmail != "" {
		log.Printf("  admin:    %s", adminEmail)
	}
	if adminPass != "" {
		log.Printf("  password: %s", adminPass)
	}
	if seeded && demoAPIKey != "" {
		log.Printf("  api key:  %s", demoAPIKey)
	}
	if !seeded {
		log.Printf("  note:     using existing demo database (re-run with a fresh --db to generate a new demo API key)")
	}
	log.Printf("  mcp:      %s/mcp", uiURL)
}

func runOfflineDetector(ctx context.Context, st store.Store, alertRouter *alerts.Router, baseURL string) {
	ticker := time.NewTicker(offlineCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweepOfflineHosts(ctx, st, alertRouter, baseURL)
		}
	}
}

func sweepOfflineHosts(ctx context.Context, st store.Store, alertRouter *alerts.Router, baseURL string) {
	wid := models.DefaultWorkspaceID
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
	for _, host := range hosts {
		if host.Status != models.HostStatusOnline {
			continue
		}
		fresh, err := st.GetHost(ctx, wid, host.ID)
		if err != nil || fresh.Status != models.HostStatusOnline || now.Sub(fresh.LastHeartbeatAt) <= threshold {
			continue
		}
		if err := st.UpdateHostHeartbeat(ctx, wid, fresh.ID, fresh.LastHeartbeatAt, models.HostStatusOffline); err != nil {
			continue
		}
		alertRouter.DispatchHostOffline(ctx, wid, *fresh, *policy, baseURL)
	}
}

func defaultLogDir(dbPath string) string {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" || trimmed == ":memory:" || strings.HasPrefix(trimmed, "file:") {
		return filepath.Join(".", "logs")
	}
	return filepath.Join(filepath.Dir(trimmed), "logs")
}

func runLogPruner(ctx context.Context, ls logstore.LogStore, retentionDays int) {
	ticker := time.NewTicker(logPruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if pruned, err := ls.Prune(ctx, retentionDays); err != nil {
				log.Printf("prune logs: %v", err)
			} else if pruned > 0 {
				log.Printf("pruned %d expired log partition(s)", pruned)
			}
		}
	}
}
