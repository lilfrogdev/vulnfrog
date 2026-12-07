package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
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
)

const (
	offlineCheckInterval = 30 * time.Second
	logPruneInterval     = 24 * time.Hour
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	return runWithIO(args, os.Stdout, os.Stderr)
}

func runWithIO(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			return runServe(args[1:], stdout, stderr)
		case "init":
			return runInit(args[1:], stdout, stderr)
		case "key":
			return runKey(args[1:], stdout, stderr)
		case "version":
			fmt.Fprintf(stdout, "vulnfrog-hub %s (commit %s, built %s, fips=%t)\n", version.Version, version.Commit, version.BuildDate, version.IsFIPS())
			return 0
		}
	}
	return runServe(args, stdout, stderr)
}

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vulnfrog-hub", flag.ContinueOnError)
	fs.SetOutput(stderr)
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
		fmt.Fprintf(stdout, "vulnfrog-hub %s (commit %s, built %s, fips=%t)\n", version.Version, version.Commit, version.BuildDate, version.IsFIPS())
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
		logDemoBanner(cfg.BaseURL, cfg.DBPath, res.DemoAPIKey, res.Seeded)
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

func logDemoBanner(baseURL, dbPath, demoAPIKey string, seeded bool) {
	hubURL := strings.TrimRight(baseURL, "/")
	log.Printf("demo mode enabled (headless)")
	log.Printf("  hub:      %s", hubURL)
	log.Printf("  mcp:      %s/mcp", hubURL)
	if seeded && demoAPIKey != "" {
		log.Printf("  api key:  %s", demoAPIKey)
		log.Printf("  env:      export VULNFROG_HUB_URL=%s VULNFROG_API_KEY=%s", hubURL, demoAPIKey)
		log.Printf("  try:      vulnfrog status")
		log.Printf("            vulnfrog triage CVE-2024-6387")
		log.Printf("            vulnfrog topology")
	}
	if !seeded {
		log.Printf("  note:     using existing demo database (re-run with a fresh --db or run 'vulnfrog-hub key create --db %s --name demo' to mint a key)", dbPath)
	}
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vulnfrog-hub init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to hub config file")
	dbPath := fs.String("db", "", "path to SQLite database")
	baseURL := fs.String("base-url", "", "public base URL")
	emailFlag := fs.String("email", "", "bootstrap admin email")
	passwordFlag := fs.String("password", "", "bootstrap admin password")
	keyName := fs.String("key-name", "", "API key name")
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
		fmt.Fprintf(stderr, "vulnfrog-hub init: load config: %v\n", err)
		return 1
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}
	if set["base-url"] {
		cfg.BaseURL = *baseURL
	}
	email := strings.TrimSpace(*emailFlag)
	if email == "" {
		email = strings.TrimSpace(cfg.AdminEmail)
	}
	// Validate before opening so a bad address cannot leave a stray database behind.
	if email != "" && !strings.Contains(email, "@") {
		fmt.Fprintf(stderr, "vulnfrog-hub init: invalid email %q\n", email)
		return 2
	}
	name := strings.TrimSpace(*keyName)
	if name == "" {
		name = "bootstrap-admin"
	}

	st, err := sqlite.Open(cfg.DBPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog-hub init: open database: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx := context.Background()
	authenticator := auth.NewLocalAdminAuth(st, cfg.SessionSecret, cfg.CookieSecure)
	needsSetup, err := authenticator.NeedsSetup(ctx, models.DefaultWorkspaceID)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog-hub init: read setup status: %v\n", err)
		return 1
	}

	password := *passwordFlag
	if password == "" {
		password = cfg.AdminPassword
	}
	generated := false
	if needsSetup {
		if email == "" {
			fmt.Fprintln(stderr, "vulnfrog-hub init: --email is required (or set admin_email in the config file)")
			return 2
		}
		if password == "" {
			generatedPassword, err := randomPassword()
			if err != nil {
				fmt.Fprintf(stderr, "vulnfrog-hub init: generate password: %v\n", err)
				return 1
			}
			password = generatedPassword
			generated = true
		}
		if _, err := authenticator.SetupAdmin(ctx, models.DefaultWorkspaceID, email, password); err != nil {
			fmt.Fprintf(stderr, "vulnfrog-hub init: create admin: %v\n", err)
			return 1
		}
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

	key, rawKey, err := authenticator.CreateAPIKey(ctx, models.DefaultWorkspaceID, name,
		[]string{auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin}, nil)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog-hub init: create API key: %v\n", err)
		return 1
	}

	hubURL := strings.TrimRight(cfg.BaseURL, "/")
	fmt.Fprintf(stdout, "api key created\n")
	fmt.Fprintf(stdout, "  id:       %s\n", key.ID)
	fmt.Fprintf(stdout, "  name:     %s\n", key.Name)
	fmt.Fprintf(stdout, "  scopes:   %s\n", strings.Join(key.Scopes, ", "))
	fmt.Fprintf(stdout, "  key:      %s\n", rawKey)
	fmt.Fprintf(stdout, "  (store this key now; it is shown only once)\n\n")

	fmt.Fprintf(stdout, "log in with the CLI:\n")
	fmt.Fprintf(stdout, "  vulnfrog login --url %s --key %s\n\n", hubURL, rawKey)
	fmt.Fprintf(stdout, "or export the environment:\n")
	fmt.Fprintf(stdout, "  export VULNFROG_HUB_URL=%s\n", hubURL)
	fmt.Fprintf(stdout, "  export VULNFROG_API_KEY=%s\n\n", rawKey)
	fmt.Fprintf(stdout, "MCP endpoint:\n")
	fmt.Fprintf(stdout, "  %s/mcp\n", hubURL)
	fmt.Fprintf(stdout, "  Authorization: Bearer %s\n", rawKey)
	return 0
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
		fmt.Fprintf(stderr, "vulnfrog-hub key: unknown subcommand %q\n", args[0])
		printKeyUsage(stderr)
		return 2
	}
}

func runKeyCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vulnfrog-hub key create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to hub config file")
	dbPath := fs.String("db", "", "path to SQLite database")
	name := fs.String("name", "", "API key name")
	scopesFlag := fs.String("scopes", "read,write", "comma-separated scopes (default read,write; admin grants all scopes)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	if strings.TrimSpace(*name) == "" {
		fmt.Fprintln(stderr, "vulnfrog-hub key create: --name is required")
		return 2
	}
	// Validate scopes before opening the database so bad input leaves no file behind.
	scopes, err := parseScopes(*scopesFlag)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog-hub key create: %v\n", err)
		return 2
	}

	cfg, err := config.LoadHubConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog-hub key create: load config: %v\n", err)
		return 1
	}
	if set["db"] {
		cfg.DBPath = *dbPath
	}

	st, err := sqlite.Open(cfg.DBPath)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog-hub key create: open database: %v\n", err)
		return 1
	}
	defer st.Close()

	authenticator := auth.NewLocalAdminAuth(st, cfg.SessionSecret, cfg.CookieSecure)
	key, rawKey, err := authenticator.CreateAPIKey(context.Background(), models.DefaultWorkspaceID, *name, scopes, nil)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog-hub key create: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "api key created\n")
	fmt.Fprintf(stdout, "  id:       %s\n", key.ID)
	fmt.Fprintf(stdout, "  name:     %s\n", key.Name)
	fmt.Fprintf(stdout, "  scopes:   %s\n", strings.Join(key.Scopes, ", "))
	fmt.Fprintf(stdout, "  key:      %s\n", rawKey)
	fmt.Fprintf(stdout, "  (store this key now; it is shown only once)\n")
	return 0
}

func printKeyUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog-hub key <command>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  create   create an API key (--name required; --scopes read,write)")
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
			return nil, fmt.Errorf("invalid scope %q (valid: read, write, admin)", scope)
		}
		scopes = append(scopes, scope)
	}
	if len(scopes) == 0 {
		return nil, errors.New("--scopes must be one of: read, write, admin")
	}
	return scopes, nil
}

func randomPassword() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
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
