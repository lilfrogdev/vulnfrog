package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

// applyTLSDefaults moves the default listen address to 443 and enables secure cookies for TLS modes.
func applyTLSDefaults(cfg *config.HubConfig, listenExplicit bool) {
	mode := strings.ToLower(strings.TrimSpace(cfg.TLS.Mode))
	if mode != "acme" && mode != "manual" {
		return
	}
	if !listenExplicit && cfg.ListenAddr == config.DefaultHubConfig().ListenAddr {
		cfg.ListenAddr = ":443"
	}
	cfg.CookieSecure = true
}

func withHSTS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

func httpsRedirectHandler(httpsListenAddr string, allowedDomains []string) http.Handler {
	allowed := make(map[string]struct{}, len(allowedDomains))
	for _, domain := range allowedDomains {
		if domain = strings.ToLower(strings.TrimSpace(domain)); domain != "" {
			allowed[domain] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, ok := redirectHostname(r.Host)
		if !ok {
			http.Error(w, "invalid host header", http.StatusBadRequest)
			return
		}
		if len(allowed) > 0 {
			if _, ok := allowed[strings.ToLower(host)]; !ok {
				http.Error(w, "host not allowed", http.StatusBadRequest)
				return
			}
		}
		if _, port, err := net.SplitHostPort(strings.TrimSpace(httpsListenAddr)); err == nil && port != "" && port != "443" {
			host = net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), port)
		}
		location := "https://" + host + r.URL.RequestURI()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusPermanentRedirect)
	})
}

func redirectHostname(raw string) (string, bool) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", false
	}
	for _, r := range host {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", false
		}
	}
	if strings.ContainsAny(host, "@/\\?#") {
		return "", false
	}
	switch {
	case strings.HasPrefix(host, "["):
		if h, p, err := net.SplitHostPort(host); err == nil {
			if !validHostPort(p) {
				return "", false
			}
			host = h
		} else if !strings.HasSuffix(host, "]") {
			return "", false
		}
	case strings.Contains(host, ":"):
		h, p, err := net.SplitHostPort(host)
		if err != nil || !validHostPort(p) {
			return "", false
		}
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" || strings.ContainsAny(host, "[]") {
		return "", false
	}
	if strings.Contains(host, ":") {
		if net.ParseIP(host) == nil {
			return "", false
		}
		return "[" + host + "]", true
	}
	return host, true
}

func validHostPort(port string) bool {
	if port == "" {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}

func newACMEAutocertManager(cfg config.TLSConfig, dbPath string) (*autocert.Manager, string, error) {
	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		cacheDir = config.DefaultACMECacheDir(dbPath)
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create ACME cache dir: %w", err)
	}
	info, err := os.Lstat(cacheDir)
	if err != nil {
		return nil, "", fmt.Errorf("inspect ACME cache dir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, "", fmt.Errorf("ACME cache dir %q must be a real directory", cacheDir)
	}
	if err := os.Chmod(cacheDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("secure ACME cache dir: %w", err)
	}
	outboundMinVer, err := cfg.OutboundMinVersionUint16()
	if err != nil {
		return nil, "", fmt.Errorf("acme outbound TLS min version: %w", err)
	}
	transport := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	transport.TLSClientConfig = netutil.ClientTLSConfigWithMinVersion(outboundMinVer)
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(cfg.Domains...),
		Cache:      autocert.DirCache(cacheDir),
		Email:      cfg.Email,
		Client: &acme.Client{
			DirectoryURL: cfg.DirectoryURL,
			HTTPClient:   &http.Client{Timeout: 30 * time.Second, Transport: transport},
		},
	}
	return manager, cacheDir, nil
}

func newServerTLSConfig(mode string, manager *autocert.Manager, minVersion ...uint16) *tls.Config {
	minVer := uint16(tls.VersionTLS12)
	if len(minVersion) > 0 {
		minVer = minVersion[0]
	}
	cfg := netutil.ServerTLSConfigWithMinVersion(minVer)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	if mode == "acme" && manager != nil {
		cfg.NextProtos = append(cfg.NextProtos, acme.ALPNProto)
		cfg.GetCertificate = manager.GetCertificate
	}
	return cfg
}

func serveWithTLS(ctx context.Context, cfg config.HubConfig, handler http.Handler, waitBg func()) error {
	if waitBg == nil {
		waitBg = func() {}
	}
	if ctx.Err() != nil {
		waitBg()
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(cfg.TLS.Mode)) {
	case "", "off":
		srv := &http.Server{
			Addr:              cfg.ListenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      200 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		return serveUntilShutdown(ctx, srv, srv.ListenAndServe, waitBg)
	case "manual":
		inboundMinVer, err := cfg.TLS.MinVersionUint16()
		if err != nil {
			return fmt.Errorf("server: tls.min_version: %w", err)
		}
		srv := &http.Server{
			Addr:              cfg.ListenAddr,
			Handler:           withHSTS(handler),
			TLSConfig:         newServerTLSConfig("manual", nil, inboundMinVer),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      200 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		return serveUntilShutdown(ctx, srv, func() error {
			return srv.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		}, waitBg)
	case "acme":
		return serveACME(ctx, cfg, handler, waitBg)
	default:
		return fmt.Errorf("server: unsupported tls.mode %q", cfg.TLS.Mode)
	}
}

func serveUntilShutdown(ctx context.Context, srv *http.Server, serve func() error, waitBg func()) error {
	errCh := make(chan error, 1)
	go func() { errCh <- serve() }()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		waitBg()
		if serveErr := <-errCh; err == nil && serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			err = serveErr
		}
		return err
	}
}

func serveACME(ctx context.Context, cfg config.HubConfig, handler http.Handler, waitBg func()) error {
	inboundMinVer, err := cfg.TLS.MinVersionUint16()
	if err != nil {
		return fmt.Errorf("server: tls.min_version: %w", err)
	}
	manager, _, err := newACMEAutocertManager(cfg.TLS, cfg.DBPath)
	if err != nil {
		return err
	}
	httpsSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           withHSTS(handler),
		TLSConfig:         newServerTLSConfig("acme", manager, inboundMinVer),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      200 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	httpAddr := strings.TrimSpace(cfg.TLS.HTTPListenAddr)
	if httpAddr == "" {
		httpAddr = ":80"
	}
	httpSrv := &http.Server{
		Addr:              httpAddr,
		Handler:           manager.HTTPHandler(httpsRedirectHandler(cfg.ListenAddr, cfg.TLS.Domains)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	httpsLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	httpLn, err := net.Listen("tcp", httpAddr)
	if err != nil {
		_ = httpsLn.Close()
		return err
	}

	type serveResult struct {
		name string
		err  error
	}
	resultErr := func(res serveResult) error {
		if res.err != nil && !errors.Is(res.err, http.ErrServerClosed) {
			return fmt.Errorf("%s server: %w", res.name, res.err)
		}
		return nil
	}
	resCh := make(chan serveResult, 2)
	go func() { resCh <- serveResult{"https", httpsSrv.ServeTLS(httpsLn, "", "")} }()
	go func() { resCh <- serveResult{"http", httpSrv.Serve(httpLn)} }()

	var serveErr error
	remaining := 2
	select {
	case <-ctx.Done():
	case res := <-resCh:
		remaining--
		serveErr = resultErr(res)
	}

	// Shut both listeners down concurrently with independent timeouts.
	var shutdownWG sync.WaitGroup
	shutdownErrs := make([]error, 2)
	shutdownOne := func(srv *http.Server, target *error) {
		defer shutdownWG.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		*target = srv.Shutdown(shutdownCtx)
	}
	shutdownWG.Add(2)
	go shutdownOne(httpsSrv, &shutdownErrs[0])
	go shutdownOne(httpSrv, &shutdownErrs[1])
	shutdownWG.Wait()
	// Timeouts during a clean signal-driven shutdown are logged, not fatal.
	for _, err := range shutdownErrs {
		if err != nil {
			log.Printf("acme shutdown: %v", err)
		}
	}
	for i := 0; i < remaining; i++ {
		if err := resultErr(<-resCh); err != nil && serveErr == nil {
			serveErr = err
		}
	}
	waitBg()
	return serveErr
}
