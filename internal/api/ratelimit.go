package api

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

type RateLimitTier struct {
	PerMinute int
	Burst     int
}

type RateLimitConfig struct {
	Enabled        bool
	TrustedProxies []string
	MaxBuckets     int
	Auth           RateLimitTier
	Pairing        RateLimitTier
	Public         RateLimitTier
	Agent          RateLimitTier
	API            RateLimitTier
}

func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Enabled:    true,
		MaxBuckets: 16384,
		Auth:       RateLimitTier{PerMinute: 20, Burst: 10},
		Pairing:    RateLimitTier{PerMinute: 30, Burst: 15},
		Public:     RateLimitTier{PerMinute: 120, Burst: 40},
		Agent:      RateLimitTier{PerMinute: 300, Burst: 60},
		API:        RateLimitTier{PerMinute: 240, Burst: 80},
	}
}

func (c RateLimitConfig) withDefaults() RateLimitConfig {
	d := DefaultRateLimitConfig()
	if c.MaxBuckets <= 0 {
		c.MaxBuckets = d.MaxBuckets
	}
	c.Auth = c.Auth.withDefaults(d.Auth)
	c.Pairing = c.Pairing.withDefaults(d.Pairing)
	c.Public = c.Public.withDefaults(d.Public)
	c.Agent = c.Agent.withDefaults(d.Agent)
	c.API = c.API.withDefaults(d.API)
	return c
}

func (t RateLimitTier) withDefaults(d RateLimitTier) RateLimitTier {
	if t.PerMinute <= 0 {
		t.PerMinute = d.PerMinute
	}
	if t.Burst <= 0 {
		t.Burst = d.Burst
	}
	return t
}

type rateBucket struct {
	tokens   float64
	burst    float64
	rate     float64
	last     time.Time
	lastSeen time.Time
}

type rateLimiter struct {
	mu             sync.Mutex
	buckets        map[string]*rateBucket
	maxBuckets     int
	now            func() time.Time
	trustedProxies []netip.Prefix
	tiers          map[string]RateLimitTier
	// principalKey returns a verified principal ID, or "" for absent/forged credentials.
	principalKey     func(*http.Request) string
	resolvePrincipal func(*http.Request, string) (string, *http.Request)
}

func newRateLimiter(cfg RateLimitConfig) *rateLimiter {
	if cfg.MaxBuckets <= 0 {
		cfg.MaxBuckets = DefaultRateLimitConfig().MaxBuckets
	}
	proxies, err := netutil.ParseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		proxies = nil
	}
	return &rateLimiter{
		buckets:        make(map[string]*rateBucket),
		maxBuckets:     cfg.MaxBuckets,
		now:            time.Now,
		trustedProxies: proxies,
		tiers: map[string]RateLimitTier{
			"auth":    cfg.Auth,
			"pairing": cfg.Pairing,
			"public":  cfg.Public,
			"agent":   cfg.Agent,
			"api":     cfg.API,
		},
	}
}

// classifyRateLimitTier maps every request to a rate-limit tier; the api tier is the fallback.
func classifyRateLimitTier(r *http.Request) string {
	path := r.URL.Path
	method := r.Method
	switch {
	case path == "/api/v1/auth/login", path == "/api/v1/auth/setup",
		path == "/oauth/token", path == "/oauth/register", path == "/oauth/device/verify",
		path == "/oauth/device/approve", path == "/api/v1/invites/accept",
		path == "/auth/oidc/login", path == "/auth/oidc/callback":
		return "auth"
	case path == "/oauth/authorize" && method == http.MethodPost:
		return "auth"
	case path == "/oauth/device" && method == http.MethodPost:
		return "auth"
	case strings.HasPrefix(path, "/invite/") && method == http.MethodPost:
		return "auth"
	case path == "/api/v1/agents/pair/start", path == "/api/v1/agents/pair/poll",
		path == "/api/v1/ingest/enroll":
		return "pairing"
	case path == "/", path == "/api/v1/health", path == "/api/v1/ready", path == "/api/v1/auth/status", path == "/install.sh",
		strings.HasPrefix(path, "/agent/"), strings.HasPrefix(path, "/.well-known/"):
		return "public"
	case path == "/oauth/authorize" && method == http.MethodGet:
		return "public"
	case path == "/oauth/device" && method == http.MethodGet:
		return "public"
	case strings.HasPrefix(path, "/invite/") && method == http.MethodGet:
		return "public"
	case path == "/api/v1/ingest/heartbeat", path == "/api/v1/ingest/snapshot", path == "/api/v1/ingest/snapshot/refs",
		path == "/api/v1/agent/logs", path == "/api/v1/agent/runtime":
		return "agent"
	default:
		return "api"
	}
}

// allowRequest keys auth/pairing/public strictly by IP. Agent/API requests with a
// verified principal get a principal bucket behind a 4x per-IP NAT ceiling; anything
// unverified or forged shares a single 1x per-IP bucket.
func (l *rateLimiter) allowRequest(r *http.Request, tier string) (int, float64, bool, int, *http.Request) {
	ip := netutil.ClientIP(r, l.trustedProxies)
	key := tier + "|ip:" + ip
	if tier == "api" || tier == "agent" {
		var pid string
		if l.resolvePrincipal != nil {
			pid, r = l.resolvePrincipal(r, tier)
		} else if l.principalKey != nil {
			pid = strings.TrimSpace(l.principalKey(r))
		}
		if pid != "" {
			if limit, _, allowed, retry := l.allowScaled(tier, tier+"|nat:"+ip, 4); !allowed {
				return limit, 0, false, retry, r
			}
			key = tier + "|p:" + pid
		}
	}
	limit, remaining, allowed, retry := l.allow(tier, key)
	return limit, remaining, allowed, retry, r
}

func hashRateKey(prefix, value string) string {
	sum := sha256.Sum256([]byte(value))
	return prefix + hex.EncodeToString(sum[:])[:16]
}

func (l *rateLimiter) allow(tier, key string) (int, float64, bool, int) {
	return l.allowScaled(tier, key, 1)
}

func (l *rateLimiter) allowScaled(tier, key string, scale int) (int, float64, bool, int) {
	if scale < 1 {
		scale = 1
	}
	cfg, ok := l.tiers[tier]
	if !ok {
		cfg = DefaultRateLimitConfig().API
	}
	limit := cfg.PerMinute * scale
	burst := float64(cfg.Burst * scale)
	if burst < 1 {
		burst = 1
	}
	rate := float64(limit) / 60.0
	if rate < 0 {
		rate = 0
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	bucket, exists := l.buckets[key]
	if !exists {
		l.makeRoom(now)
		bucket = &rateBucket{tokens: burst, burst: burst, rate: rate, last: now, lastSeen: now}
		l.buckets[key] = bucket
	} else {
		elapsed := now.Sub(bucket.last).Seconds()
		if elapsed > 0 {
			bucket.tokens = math.Min(bucket.burst, bucket.tokens+elapsed*bucket.rate)
			bucket.last = now
		}
		bucket.lastSeen = now
		bucket.burst = burst
		bucket.rate = rate
	}

	if bucket.tokens >= 1 {
		bucket.tokens -= 1
		remaining := math.Floor(bucket.tokens)
		if remaining < 0 {
			remaining = 0
		}
		return limit, remaining, true, 0
	}

	retry := 1
	if rate > 0 {
		retry = int(math.Ceil((1 - bucket.tokens) / rate))
		if retry < 1 {
			retry = 1
		}
	}
	return limit, 0, false, retry
}

// makeRoom sweeps idle buckets and evicts oldest entries so a new key never exceeds maxBuckets.
func (l *rateLimiter) makeRoom(now time.Time) {
	if len(l.buckets) < l.maxBuckets {
		return
	}
	for key, bucket := range l.buckets {
		idle := now.Sub(bucket.lastSeen)
		if idle > 5*time.Minute || (bucket.tokens >= bucket.burst && idle > time.Minute) {
			delete(l.buckets, key)
		}
	}
	if len(l.buckets) < l.maxBuckets {
		return
	}
	type entry struct {
		key  string
		seen time.Time
	}
	entries := make([]entry, 0, len(l.buckets))
	for key, bucket := range l.buckets {
		entries = append(entries, entry{key: key, seen: bucket.lastSeen})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].seen.Before(entries[j].seen) })
	overflow := len(l.buckets) - l.maxBuckets + max(1, l.maxBuckets/8)
	for i := 0; i < overflow && i < len(entries); i++ {
		delete(l.buckets, entries[i].key)
	}
}

func isHostTokenPath(path string) bool {
	if !strings.HasPrefix(path, "/api/v1/hosts/") {
		return false
	}
	return strings.HasSuffix(path, "/token-status") || strings.HasSuffix(path, "/rotate-token") || strings.HasSuffix(path, "/revoke-token")
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	limiter := s.rateLimiter
	if limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if haRateLimitHandled(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		if isHostTokenPath(r.URL.Path) {
			setNoStoreHeaders(w)
		}
		tier := classifyRateLimitTier(r)
		limit, remaining, allowed, retryAfter, r := limiter.allowRequest(r, tier)
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(int(remaining)))
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
