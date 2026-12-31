package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	defaultHAMaxStreamsPerPrincipal = 8
	defaultHAStreamLeaseTTL         = 90 * time.Second
	defaultHAStreamRenewInterval    = 30 * time.Second
	haMCPMaxBodyBytes               = 1 << 20
)

// HAOptions configures HA middleware; when Enabled is false HAHandler returns the standard handler.
type HAOptions struct {
	Enabled                bool
	MaxStreamsPerPrincipal int
	StreamLeaseTTL         time.Duration
	StreamRenewInterval    time.Duration
	Now                    func() time.Time
}

type haResolvedOptions struct {
	maxStreamsPerPrincipal int
	streamLeaseTTL         time.Duration
	streamRenewInterval    time.Duration
	now                    func() time.Time
}

func (s *Server) resolveHAOptions(opts HAOptions) haResolvedOptions {
	resolved := haResolvedOptions{
		maxStreamsPerPrincipal: opts.MaxStreamsPerPrincipal,
		streamLeaseTTL:         opts.StreamLeaseTTL,
		streamRenewInterval:    opts.StreamRenewInterval,
		now:                    opts.Now,
	}
	if resolved.maxStreamsPerPrincipal <= 0 {
		resolved.maxStreamsPerPrincipal = defaultHAMaxStreamsPerPrincipal
	}
	if resolved.streamLeaseTTL <= 0 {
		resolved.streamLeaseTTL = defaultHAStreamLeaseTTL
	}
	if resolved.streamRenewInterval <= 0 {
		resolved.streamRenewInterval = defaultHAStreamRenewInterval
	}
	if resolved.streamRenewInterval >= resolved.streamLeaseTTL/2 {
		resolved.streamRenewInterval = resolved.streamLeaseTTL / 3
	}
	if resolved.streamRenewInterval <= 0 {
		resolved.streamRenewInterval = time.Nanosecond
	}
	if resolved.now == nil {
		if s != nil {
			resolved.now = s.currentTime
		} else {
			resolved.now = func() time.Time { return time.Now().UTC() }
		}
	}
	return resolved
}

// HAHandler composes cross-replica rate limit, OIDC replay, and MCP lease middleware.
func (s *Server) HAHandler(opts HAOptions) http.Handler {
	if s == nil {
		return http.NotFoundHandler()
	}
	if !opts.Enabled || s.store == nil {
		return s.Handler()
	}
	return s.HARateLimitMiddleware(s.HAOIDCReplayMiddleware(s.HAMCPStreamMiddleware(s.Handler(), opts), opts), opts)
}

type haRateLimitHandledKey struct{}

func withHARateLimitHandled(ctx context.Context) context.Context {
	return context.WithValue(ctx, haRateLimitHandledKey{}, true)
}

func haRateLimitHandled(ctx context.Context) bool {
	handled, _ := ctx.Value(haRateLimitHandledKey{}).(bool)
	return handled
}

type haBucketResult int

const (
	haBucketAllowed haBucketResult = iota
	haBucketRejected
	haBucketFailed
)

// HARateLimitMiddleware enforces shared buckets through HACoordinator and fails closed with 503.
func (s *Server) HARateLimitMiddleware(next http.Handler, opts HAOptions) http.Handler {
	if s == nil || s.rateLimiter == nil || s.store == nil {
		return next
	}
	resolved := s.resolveHAOptions(opts)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHostTokenPath(r.URL.Path) {
			setNoStoreHeaders(w)
		}
		tier := classifyRateLimitTier(r)
		cfg, ok := s.rateLimiter.tiers[tier]
		if !ok {
			cfg = DefaultRateLimitConfig().API
		}
		ip := netutil.ClientIP(r, s.trustedProxies)
		now := resolved.now()

		checkBucket := func(key string, limit int) haBucketResult {
			allowed, remaining, resetAt, err := s.store.AllowRateLimit(r.Context(), key, limit, time.Minute, now)
			if err != nil {
				log.Printf("api: ha rate limit store error: %s", secret.ScrubSecrets(err.Error()))
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "rate limit store unavailable"})
				return haBucketFailed
			}
			if remaining < 0 {
				remaining = 0
			}
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
			if !allowed {
				retryAfter := max(1, int(math.Ceil(resetAt.Sub(now).Seconds())))
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
				return haBucketRejected
			}
			return haBucketAllowed
		}

		if tier == "api" || tier == "agent" {
			pid, resolvedReq := s.rateLimitResolvePrincipal(r, tier)
			if resolvedReq != nil {
				r = resolvedReq
			}
			if pid != "" {
				if result := checkBucket("rl:"+tier+"|nat:"+ip, cfg.PerMinute*4); result != haBucketAllowed {
					return
				}
				if result := checkBucket("rl:"+tier+"|p:"+pid, cfg.PerMinute); result != haBucketAllowed {
					return
				}
				r = r.WithContext(withHARateLimitHandled(r.Context()))
				next.ServeHTTP(w, r)
				return
			}
		}
		if result := checkBucket("rl:"+tier+"|ip:"+ip, cfg.PerMinute); result != haBucketAllowed {
			return
		}
		r = r.WithContext(withHARateLimitHandled(r.Context()))
		next.ServeHTTP(w, r)
	})
}

func writeMCPStreamError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	writeJSON(w, status, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}

// HAMCPStreamMiddleware acquires a shared lease for authenticated MCP events/stream requests.
func (s *Server) HAMCPStreamMiddleware(next http.Handler, opts HAOptions) http.Handler {
	if s == nil || s.store == nil {
		return next
	}
	resolved := s.resolveHAOptions(opts)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isMCPPath := r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/mcp/")
		if r.Method != http.MethodPost || !isMCPPath || r.Body == nil {
			next.ServeHTTP(w, r)
			return
		}
		body, readErr := io.ReadAll(io.LimitReader(r.Body, haMCPMaxBodyBytes+1))
		_ = r.Body.Close()
		if readErr != nil || len(body) > haMCPMaxBodyBytes {
			writeMCPStreamError(w, http.StatusBadRequest, json.RawMessage("null"), -32700, "Parse error")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var probe struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &probe); err != nil || probe.Method != "events/stream" {
			next.ServeHTTP(w, r)
			return
		}
		trimmedID := bytes.TrimSpace(probe.ID)
		if len(trimmedID) == 0 || bytes.Equal(trimmedID, []byte("null")) {
			next.ServeHTTP(w, r)
			return
		}
		reqWorkspace := ""
		if len(probe.Params.Arguments) > 0 {
			var argFields map[string]json.RawMessage
			if err := json.Unmarshal(probe.Params.Arguments, &argFields); err == nil {
				if rawWS, ok := argFields["workspace"]; ok {
					var ws string
					if err := json.Unmarshal(rawWS, &ws); err == nil {
						reqWorkspace = strings.TrimSpace(ws)
					}
				}
			}
		}

		principal, ok := auth.PrincipalFromContext(r.Context())
		if !ok || principal == nil {
			if s.auth != nil {
				if p, authErr := s.auth.AuthenticateRequest(r); authErr == nil && p != nil {
					principal = p
				}
			}
		}
		if principal == nil || principal.Kind == "" || principal.Kind == auth.PrincipalAgent {
			next.ServeHTTP(w, r)
			return
		}
		effective := principal
		if s.auth != nil {
			resolvedPrincipal, resolveErr := s.auth.ResolvePrincipalWorkspace(r.Context(), principal, reqWorkspace)
			if resolveErr != nil || resolvedPrincipal == nil {
				next.ServeHTTP(w, r)
				return
			}
			effective = resolvedPrincipal
		}
		workspaceID := strings.TrimSpace(effective.WorkspaceID)
		principalID := haCanonicalSubject(effective)
		if workspaceID == "" || principalID == "" {
			next.ServeHTTP(w, r)
			return
		}
		streamID := id.New("str")
		acquired, acquireErr := s.store.AcquireStreamLease(
			r.Context(), workspaceID, principalID, streamID,
			resolved.maxStreamsPerPrincipal, resolved.streamLeaseTTL, resolved.now(),
		)
		if acquireErr != nil {
			log.Printf("api: ha stream lease acquire error: %s", secret.ScrubSecrets(acquireErr.Error()))
			writeMCPStreamError(w, http.StatusServiceUnavailable, trimmedID, -32029, "Event stream coordination unavailable")
			return
		}
		if !acquired {
			w.Header().Set("Retry-After", "5")
			writeMCPStreamError(w, http.StatusTooManyRequests, trimmedID, -32029, "Too many concurrent event streams")
			return
		}

		streamCtx, cancelStream := context.WithCancel(r.Context())
		defer cancelStream()
		defer func() {
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			defer cancel()
			_ = s.store.ReleaseStreamLease(releaseCtx, workspaceID, principalID, streamID)
		}()

		renewTimeout := min(resolved.streamRenewInterval, resolved.streamLeaseTTL/2)
		if renewTimeout < 100*time.Millisecond {
			renewTimeout = 100 * time.Millisecond
		}
		if renewTimeout > 10*time.Second {
			renewTimeout = 10 * time.Second
		}
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(resolved.streamRenewInterval)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-streamCtx.Done():
					return
				case <-ticker.C:
					renewed, renewErr := func() (bool, error) {
						renewCtx, cancelRenew := context.WithTimeout(streamCtx, renewTimeout)
						defer cancelRenew()
						return s.store.RenewStreamLease(
							renewCtx, workspaceID, principalID, streamID,
							resolved.streamLeaseTTL, resolved.now(),
						)
					}()
					if renewErr != nil {
						if streamCtx.Err() == nil {
							log.Printf("api: ha stream lease renew error: %s", secret.ScrubSecrets(renewErr.Error()))
						}
						cancelStream()
						return
					}
					if !renewed {
						cancelStream()
						return
					}
				}
			}
		}()
		defer func() {
			close(done)
			cancelStream()
			wg.Wait()
		}()

		next.ServeHTTP(w, r.WithContext(streamCtx))
	})
}

// haCanonicalSubject matches mcp.canonicalCursorSubject so leases share stream subjects.
func haCanonicalSubject(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if p.UserID != "" {
		return "user:" + p.UserID
	}
	switch p.Kind {
	case auth.PrincipalOAuth:
		return "oauth_token:" + p.ID
	case auth.PrincipalAPIKey:
		return "api_key:" + p.ID
	default:
		return string(p.Kind) + ":" + p.ID
	}
}

// HAOIDCReplayMiddleware claims OIDC transaction state across replicas before callback exchange.
func (s *Server) HAOIDCReplayMiddleware(next http.Handler, opts HAOptions) http.Handler {
	if s == nil || s.store == nil || s.oidc == nil || s.auth == nil {
		return next
	}
	resolved := s.resolveHAOptions(opts)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.URL.Path != "/auth/oidc/callback" || strings.TrimSpace(r.URL.Query().Get("error")) != "" {
			next.ServeHTTP(w, r)
			return
		}
		tx, ok := s.openOIDCTx(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		state := r.URL.Query().Get("state")
		code := strings.TrimSpace(r.URL.Query().Get("code"))
		if state == "" || code == "" || subtle.ConstantTimeCompare([]byte(state), []byte(tx.State)) != 1 {
			next.ServeHTTP(w, r)
			return
		}
		now := resolved.now()
		ttl := time.Unix(tx.Exp, 0).Add(oidcTxTTL).Sub(now)
		if ttl < time.Second {
			ttl = time.Second
		}
		claimed, err := s.claimHAReplayNonceAt(r.Context(), "oidc_tx", tx.State, ttl, now)
		if err != nil {
			http.SetCookie(w, s.oidcTxCookie(r, "", -1))
			log.Printf("api: ha oidc replay store error: %s", secret.ScrubSecrets(err.Error()))
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "replay protection store unavailable"})
			return
		}
		if !claimed {
			http.SetCookie(w, s.oidcTxCookie(r, "", -1))
			s.recordOIDCAudit(r, models.DefaultWorkspaceID, "auth.sso.denied", "denied", "", "", "", s.oidc.IssuerURL(), "", "invalid_state", false)
			s.renderOAuthMessage(w, http.StatusUnauthorized, "SSO error", "Sign-in failed", "The sign-in request could not be verified. Start again.", "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ClaimHAReplayNonce atomically claims a replay nonce across replicas and hashes it before storage.
func (s *Server) ClaimHAReplayNonce(ctx context.Context, scope, rawNonce string, ttl time.Duration) (bool, error) {
	if s == nil {
		return false, errors.New("ha replay nonce store unavailable")
	}
	return s.claimHAReplayNonceAt(ctx, scope, rawNonce, ttl, s.currentTime())
}

func (s *Server) claimHAReplayNonceAt(ctx context.Context, scope, rawNonce string, ttl time.Duration, now time.Time) (bool, error) {
	if s == nil || s.store == nil {
		return false, errors.New("ha replay nonce store unavailable")
	}
	scope = strings.TrimSpace(scope)
	if scope == "" || strings.TrimSpace(rawNonce) == "" || ttl <= 0 {
		return false, errors.New("invalid replay nonce parameters")
	}
	sum := sha256.Sum256([]byte(rawNonce))
	hashHex := hex.EncodeToString(sum[:])
	return s.store.ClaimReplayNonce(ctx, scope, hashHex, now.Add(ttl), now)
}

// RunHAStatePruner periodically deletes expired HA coordination state until the context is canceled.
func RunHAStatePruner(ctx context.Context, ha store.HACoordinator, interval time.Duration) {
	if ha == nil || ctx == nil {
		return
	}
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := ha.PruneExpiredHAState(ctx, time.Now().UTC()); err != nil && ctx.Err() == nil {
				log.Printf("api: ha state pruner: %s", secret.ScrubSecrets(err.Error()))
			}
		}
	}
}
