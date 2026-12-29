package analyzer

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
)

const (
	defaultOSVEndpoint = "https://api.osv.dev"
	osvBatchSize       = 100
	osvBatchWorkers    = 4
	osvCacheTTL        = 30 * time.Minute
	osvDetailWorkers   = 6
	osvDetailLimit     = 100
	osvMaxBodyBytes    = 8 << 20
	osvMaxCacheEntries = 32768
)

type Vulnerability struct {
	ID         string
	Summary    string
	Severity   models.Severity
	Aliases    []string
	Fixed      string
	FixUnknown bool
}

type OSVQuerier interface {
	QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error)
}

type OSVPackageAdvisoryOutcome struct {
	Name      string
	Version   string
	Arch      string
	Ecosystem string
	Vulns     []Vulnerability
}

type OSVBatchReport struct {
	BundleEvaluated      bool
	BundleErr            error
	BundleExpired        bool
	OSVEvaluated         bool
	OSVErr               error
	FilteredPackageCount int
	SkippedQueryCount    int
	DetailsTruncated     bool
	DetailFetchFailed    bool
	UnconsumedPagination bool
	PackageKeyCollision  bool
	PerPackage           []OSVPackageAdvisoryOutcome
}

type OSVBatchReporter interface {
	QueryBatchReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, OSVBatchReport, error)
}

type OSVCapabilityChecker interface {
	CanEvaluateQueries() bool
}

type OSVClient struct {
	endpoint    string
	httpClient  *http.Client
	bundle      *OfflineBundle
	bundleGen   uint64
	airgap      bool
	bundleValid func() bool

	mu              sync.RWMutex
	cache           lruTTLCache[osvPackageKey, []Vulnerability]
	cacheFlags      map[osvPackageKey]osvCacheFlags
	advisoryCache   lruTTLCache[string, models.TriageAdvisory]
	rawDetails      lruTTLCache[string, osvVuln]
	pkgInFlight     map[osvPackageKey]*osvBatchFlight
	detailFlights   singleFlight[string, detailFlightResult]
	maxCacheEntries int
}

type osvCacheFlags struct {
	unconsumedPagination bool
	detailsTruncated     bool
}

type detailFlightResult struct {
	vuln    osvVuln
	expires time.Time
}

type lruTTLCache[K comparable, V any] struct {
	entries map[K]*list.Element
	order   list.List
}
type ttlEntry[K comparable, V any] struct {
	key     K
	value   V
	expires time.Time
}

func (c *lruTTLCache[K, V]) get(key K, now time.Time) (V, bool) {
	val, _, ok := c.getWithExpiry(key, now)
	return val, ok
}

func (c *lruTTLCache[K, V]) getWithExpiry(key K, now time.Time) (V, time.Time, bool) {
	if el := c.entries[key]; el != nil {
		entry := el.Value.(ttlEntry[K, V])
		if now.Before(entry.expires) {
			c.order.MoveToFront(el)
			return entry.value, entry.expires, true
		}
		delete(c.entries, key)
		c.order.Remove(el)
	}
	var zero V
	return zero, time.Time{}, false
}
func (c *lruTTLCache[K, V]) put(key K, val V, expires time.Time, limit int) {
	c.putEvict(key, val, expires, limit)
}

func (c *lruTTLCache[K, V]) putEvict(key K, val V, expires time.Time, limit int) (K, bool) {
	if c.entries == nil {
		c.entries = make(map[K]*list.Element)
	}
	entry := ttlEntry[K, V]{key, val, expires}
	if el := c.entries[key]; el != nil {
		el.Value = entry
		c.order.MoveToFront(el)
	} else {
		c.entries[key] = c.order.PushFront(entry)
	}
	limit = max(0, limit)
	var evicted K
	didEvict := false
	for len(c.entries) > limit {
		old := c.order.Remove(c.order.Back()).(ttlEntry[K, V])
		delete(c.entries, old.key)
		evicted, didEvict = old.key, true
	}
	return evicted, didEvict
}

func (c *lruTTLCache[K, V]) evictOldest() (V, bool) {
	back := c.order.Back()
	if back == nil {
		var zero V
		return zero, false
	}
	old := c.order.Remove(back).(ttlEntry[K, V])
	delete(c.entries, old.key)
	return old.value, true
}

type osvPackageKey struct {
	ecosystem string
	name      string
	version   string
}

type osvPackageResult struct {
	vulns                []Vulnerability
	err                  error
	skipped              bool
	unconsumedPagination bool
	detailsTruncated     bool
	detailFetchFailed    bool
}

type osvBatchFlight struct {
	done     chan struct{}
	waiters  int
	cancel   context.CancelFunc
	keys     []osvPackageKey
	results  map[osvPackageKey]osvPackageResult
	batchErr error
}

type singleFlightCall[V any] struct {
	done    chan struct{}
	waiters int
	cancel  context.CancelFunc
	val     V
	err     error
}

type singleFlight[K comparable, V any] struct {
	mu    sync.Mutex
	calls map[K]*singleFlightCall[V]
}

func (g *singleFlight[K, V]) do(ctx context.Context, key K, fn func(context.Context) (V, error)) (val V, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return val, err
	}
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[K]*singleFlightCall[V])
	}
	call, ok := g.calls[key]
	if ok {
		call.waiters++
	} else {
		flightCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		call = &singleFlightCall[V]{done: make(chan struct{}), waiters: 1, cancel: cancel}
		g.calls[key] = call
		go func() {
			defer func() {
				g.mu.Lock()
				if g.calls[key] == call {
					delete(g.calls, key)
				}
				g.mu.Unlock()
				call.cancel()
				close(call.done)
			}()
			call.val, call.err = fn(flightCtx)
		}()
	}
	g.mu.Unlock()
	select {
	case <-call.done:
		return call.val, call.err
	case <-ctx.Done():
		g.mu.Lock()
		if call.waiters--; call.waiters == 0 {
			if g.calls[key] == call {
				delete(g.calls, key)
			}
			call.cancel()
		}
		g.mu.Unlock()
		return val, ctx.Err()
	}
}

type osvQuery struct {
	key       osvPackageKey
	pkg       models.PackageInfo
	ecosystem string
}

func osvQueryEligible(pkg models.PackageInfo) bool {
	return strings.TrimSpace(pkg.Name) != "" &&
		!models.IsThirdPartyDebPackage(pkg) &&
		!isLinuxMetaSource(pkg.Source)
}

func osvQueries(pkgs []models.PackageInfo) []osvQuery {
	seen := make(map[osvPackageKey]struct{}, len(pkgs))
	queries := make([]osvQuery, 0, len(pkgs))
	for _, pkg := range pkgs {
		if !osvQueryEligible(pkg) {
			continue
		}
		ecosystem := osvEcosystem(pkg)
		key := osvCacheKey(ecosystem, pkg)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		queries = append(queries, osvQuery{key: key, pkg: pkg, ecosystem: ecosystem})
	}
	return queries
}

type osvBatchRequest struct {
	Queries []osvQuerySpec `json:"queries"`
}

type osvQuerySpec struct {
	Package osvPackageRef `json:"package"`
	Version string        `json:"version,omitempty"`
}

type osvPackageRef struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []osvBatchResult `json:"results"`
}

type osvBatchResult struct {
	Vulns         []osvVuln `json:"vulns"`
	NextPageToken string    `json:"next_page_token,omitempty"`
}

type osvVuln struct {
	ID               string             `json:"id"`
	Summary          string             `json:"summary"`
	Details          string             `json:"details"`
	Aliases          []string           `json:"aliases"`
	Severity         []osvSeverityScore `json:"severity"`
	Affected         []osvAffected      `json:"affected"`
	DatabaseSpecific map[string]any     `json:"database_specific"`
}

type osvSeverityScore struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package  osvAffectedPackage `json:"package"`
	Ranges   []osvRange         `json:"ranges"`
	Versions []string           `json:"versions"`
}

type osvAffectedPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

func NewOSVClient(endpoint string, httpClient *http.Client) *OSVClient {
	return NewOSVClientWithTLS(endpoint, httpClient, tls.VersionTLS12)
}

func NewOSVClientWithTLS(endpoint string, httpClient *http.Client, tlsMinVersion uint16) *OSVClient {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		endpoint = defaultOSVEndpoint
	}
	if httpClient == nil {
		var transport http.RoundTripper = http.DefaultTransport
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			cloned := base.Clone()
			cloned.TLSClientConfig = netutil.ClientTLSConfigWithMinVersion(tlsMinVersion)
			transport = cloned
		}
		httpClient = &http.Client{Timeout: 6 * time.Second, Transport: transport}
	} else {
		cp := *httpClient
		if cp.Timeout == 0 {
			cp.Timeout = 6 * time.Second
		}
		httpClient = &cp
	}
	return &OSVClient{
		endpoint:   endpoint,
		httpClient: httpClient,

		maxCacheEntries: osvMaxCacheEntries,
	}
}

func (c *OSVClient) SetOfflineBundle(bundle *OfflineBundle, airgap bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.bundle = bundle
	c.bundleGen++
	c.airgap = airgap
	c.mu.Unlock()
}

func (c *OSVClient) SetOfflineBundleValidator(fn func() bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.bundleValid = fn
	c.mu.Unlock()
}

// ClearCache drops all cached package, advisory, and detail entries.
func (c *OSVClient) ClearCache() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.cache = lruTTLCache[osvPackageKey, []Vulnerability]{}
	c.cacheFlags = nil
	c.advisoryCache = lruTTLCache[string, models.TriageAdvisory]{}
	c.rawDetails = lruTTLCache[string, osvVuln]{}
	c.mu.Unlock()
}

func (c *OSVClient) offlineConfig() (*OfflineBundle, uint64, bool, bool) {
	c.mu.RLock()
	bundle, bundleGen, airgap, valid := c.bundle, c.bundleGen, c.airgap, c.bundleValid
	c.mu.RUnlock()
	if bundle != nil && valid != nil && !valid() {
		return nil, bundleGen, airgap, true
	}
	return bundle, bundleGen, airgap, false
}

func (c *OSVClient) CanEvaluateQueries() bool {
	if c == nil {
		return false
	}
	bundle, _, airgap, expired := c.offlineConfig()
	if airgap && (bundle == nil || expired) {
		return false
	}
	return true
}

func (c *OSVClient) OfflineBundleConfigured() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.bundle != nil
}

func (c *OSVClient) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error) {
	return c.queryBatch(ctx, pkgs, false)
}

func (c *OSVClient) QueryBatchReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, OSVBatchReport, error) {
	return c.queryBatchWithReport(ctx, pkgs, false)
}

// RefreshBatch bypasses cached TTL entries so every package is polled from OSV and re-cached.
func (c *OSVClient) RefreshBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error) {
	return c.queryBatch(ctx, pkgs, true)
}

func (c *OSVClient) queryBatch(ctx context.Context, pkgs []models.PackageInfo, refresh bool) (map[string][]Vulnerability, error) {
	out := make(map[string][]Vulnerability)
	if c == nil || len(pkgs) == 0 {
		return out, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	filtered := make([]models.PackageInfo, 0, len(pkgs))
	for _, pkg := range pkgs {
		if isLinuxMetaSource(pkg.Source) {
			continue
		}
		filtered = append(filtered, pkg)
	}
	pkgs = filtered
	if len(pkgs) == 0 {
		return out, nil
	}

	bundle, bundleGen, airgap, expired := c.offlineConfig()
	if bundle != nil {
		bundled, err := bundle.queryBatchWithCache(ctx, pkgs, offlineBundleMatchCacheFromContext(ctx), bundleGen)
		if err != nil {
			if airgap {
				return out, err
			}
		} else {
			for key, vulns := range bundled {
				out[key] = mergeVulnerabilities(out[key], vulns)
			}
		}
	}
	if airgap {
		if expired {
			return out, fmt.Errorf("offline advisory bundle is expired")
		}
		return out, nil
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}

	if refresh {
		queries := osvQueries(pkgs)
		results, batchErr := c.executeBatchMisses(ctx, queries)
		for _, q := range queries {
			res := results[q.key]
			if res.err != nil && batchErr == nil {
				batchErr = res.err
			}
			if len(res.vulns) > 0 {
				key := pkgKey(q.pkg)
				out[key] = mergeVulnerabilitiesForEcosystem(q.ecosystem, out[key], cloneVulnerabilities(res.vulns))
			}
		}
		return out, batchErr
	}

	pending := osvQueries(pkgs)
	var batchErr error
	for attempt := 0; len(pending) > 0; attempt++ {
		now := time.Now()
		if attempt > 0 {
			// Foreign batch skipped these chunks; check cache then run directly without rejoining another batch.
			misses := make([]osvQuery, 0, len(pending))
			c.mu.Lock()
			for _, q := range pending {
				if cached, _, ok := c.getCachedLocked(q.key, now); ok {
					if len(cached) > 0 {
						outKey := pkgKey(q.pkg)
						out[outKey] = mergeVulnerabilitiesForEcosystem(q.ecosystem, out[outKey], cloneVulnerabilities(cached))
					}
					continue
				}
				misses = append(misses, q)
			}
			c.mu.Unlock()
			if len(misses) == 0 {
				break
			}
			directResults, directErr := c.executeBatchMisses(ctx, misses)
			if directErr != nil && batchErr == nil {
				batchErr = directErr
			}
			for _, q := range misses {
				res := directResults[q.key]
				if res.err != nil && batchErr == nil {
					batchErr = res.err
				}
				if len(res.vulns) > 0 {
					outKey := pkgKey(q.pkg)
					out[outKey] = mergeVulnerabilitiesForEcosystem(q.ecosystem, out[outKey], cloneVulnerabilities(res.vulns))
				}
			}
			break
		}

		type orderedFlight struct {
			flight   *osvBatchFlight
			query    osvQuery
			cacheKey osvPackageKey
			outKey   string
		}
		watchedSet := make(map[*osvBatchFlight]struct{})
		watched := make([]*osvBatchFlight, 0, 4)
		ordered := make([]orderedFlight, 0, len(pending))
		misses := make([]osvQuery, 0, len(pending))
		var myFlight *osvBatchFlight
		var flightCtx context.Context

		c.mu.Lock()
		for _, q := range pending {
			outKey := pkgKey(q.pkg)
			if cached, _, ok := c.getCachedLocked(q.key, now); ok {
				if len(cached) > 0 {
					out[outKey] = mergeVulnerabilitiesForEcosystem(q.ecosystem, out[outKey], cloneVulnerabilities(cached))
				}
				continue
			}
			if flight := c.pkgInFlight[q.key]; flight != nil {
				if _, ok := watchedSet[flight]; !ok {
					flight.waiters++
					watchedSet[flight] = struct{}{}
					watched = append(watched, flight)
				}
				ordered = append(ordered, orderedFlight{flight: flight, query: q, cacheKey: q.key, outKey: outKey})
				continue
			}
			misses = append(misses, q)
			ordered = append(ordered, orderedFlight{query: q, cacheKey: q.key, outKey: outKey})
		}
		if len(misses) > 0 {
			var cancel context.CancelFunc
			flightCtx, cancel = context.WithCancel(context.WithoutCancel(ctx))
			keys := make([]osvPackageKey, len(misses))
			for i, q := range misses {
				keys[i] = q.key
			}
			myFlight = &osvBatchFlight{done: make(chan struct{}), waiters: 1, cancel: cancel, keys: keys}
			if c.pkgInFlight == nil {
				c.pkgInFlight = make(map[osvPackageKey]*osvBatchFlight)
			}
			for _, k := range keys {
				c.pkgInFlight[k] = myFlight
			}
			watched = append(watched, myFlight)
			for i := range ordered {
				if ordered[i].flight == nil {
					ordered[i].flight = myFlight
				}
			}
		}
		c.mu.Unlock()
		if myFlight != nil {
			go func() {
				defer func() {
					c.mu.Lock()
					for _, k := range myFlight.keys {
						if c.pkgInFlight[k] == myFlight {
							delete(c.pkgInFlight, k)
						}
					}
					c.mu.Unlock()
					myFlight.cancel()
					close(myFlight.done)
				}()
				myFlight.results, myFlight.batchErr = c.executeBatchMisses(flightCtx, misses)
			}()
		}
		if err := c.waitFlights(ctx, watched); err != nil {
			return out, err
		}
		var skippedForeign []osvQuery
		for _, entry := range ordered {
			res := entry.flight.results[entry.cacheKey]
			if entry.flight != myFlight && res.skipped {
				skippedForeign = append(skippedForeign, entry.query)
				continue
			}
			if res.err != nil && batchErr == nil {
				batchErr = res.err
			}
			if len(res.vulns) > 0 {
				out[entry.outKey] = mergeVulnerabilitiesForEcosystem(entry.query.ecosystem, out[entry.outKey], cloneVulnerabilities(res.vulns))
			}
		}
		if myFlight != nil && myFlight.batchErr != nil && batchErr == nil {
			batchErr = myFlight.batchErr
		}
		pending = skippedForeign
	}
	return out, batchErr
}

func (c *OSVClient) queryBatchWithReport(ctx context.Context, pkgs []models.PackageInfo, refresh bool) (map[string][]Vulnerability, OSVBatchReport, error) {
	out := make(map[string][]Vulnerability)
	report := OSVBatchReport{}
	if c == nil || len(pkgs) == 0 {
		return out, report, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	report.PackageKeyCollision = detectPackageKeyCollision(pkgs)
	filtered := make([]models.PackageInfo, 0, len(pkgs))
	for _, pkg := range pkgs {
		if isLinuxMetaSource(pkg.Source) {
			report.FilteredPackageCount++
			continue
		}
		filtered = append(filtered, pkg)
	}
	for _, pkg := range filtered {
		if strings.TrimSpace(pkg.Name) == "" || models.IsThirdPartyDebPackage(pkg) {
			report.FilteredPackageCount++
		}
	}
	pkgs = filtered
	if len(pkgs) == 0 {
		return out, report, nil
	}

	var bundleOutcomes []OSVPackageAdvisoryOutcome
	var osvResults map[osvPackageKey]osvPackageResult
	bundleSucceeded := false
	osvEvaluated := false

	recordResult := func(q osvQuery, res osvPackageResult) {
		if res.unconsumedPagination {
			report.UnconsumedPagination = true
		}
		if res.detailsTruncated {
			report.DetailsTruncated = true
		}
		if res.detailFetchFailed {
			report.DetailFetchFailed = true
		}
		if anyIncompleteVulnerability(res.vulns) {
			report.DetailsTruncated = true
		}
		if osvResults == nil {
			osvResults = make(map[osvPackageKey]osvPackageResult)
		}
		if prev, ok := osvResults[q.key]; ok {
			res.vulns = mergeVulnerabilitiesLossless(prev.vulns, res.vulns)
		} else {
			res.vulns = cloneVulnerabilities(res.vulns)
		}
		osvResults[q.key] = res
	}

	bundle, bundleGen, airgap, expired := c.offlineConfig()
	report.BundleExpired = expired
	if bundle != nil {
		report.BundleEvaluated = true
		bundled, outcomes, collision, err := bundle.queryBatchReportWithCache(ctx, pkgs, offlineBundleMatchCacheFromContext(ctx), bundleGen)
		if collision {
			report.PackageKeyCollision = true
		}
		for key, vulns := range bundled {
			out[key] = mergeVulnerabilities(out[key], cloneVulnerabilities(vulns))
		}
		if err != nil {
			report.BundleErr = err
			if airgap {
				return out, report, err
			}
		} else {
			bundleSucceeded = true
			bundleOutcomes = outcomes
		}
	}
	if airgap {
		if expired {
			err := fmt.Errorf("offline advisory bundle is expired")
			return out, report, err
		}
		finalizeOSVReport(&report, out, pkgs, bundleOutcomes, bundleSucceeded, osvEvaluated, osvResults)
		return out, report, nil
	}
	if err := ctx.Err(); err != nil {
		report.OSVErr = err
		return out, report, err
	}
	report.OSVEvaluated = true
	osvEvaluated = true

	if refresh {
		queries := osvQueries(pkgs)
		results, batchErr := c.executeBatchMisses(ctx, queries)
		skipped := 0
		for _, q := range queries {
			res := results[q.key]
			if res.err != nil && batchErr == nil {
				batchErr = res.err
			}
			if res.skipped {
				skipped++
			}
			recordResult(q, res)
			if len(res.vulns) > 0 {
				key := pkgKey(q.pkg)
				out[key] = mergeVulnerabilities(out[key], cloneVulnerabilities(res.vulns))
			}
		}
		report.SkippedQueryCount = skipped
		report.OSVErr = batchErr
		finalizeOSVReport(&report, out, pkgs, bundleOutcomes, bundleSucceeded, osvEvaluated, osvResults)
		return out, report, batchErr
	}

	pending := osvQueries(pkgs)
	var batchErr error
	skippedQueries := make(map[osvPackageKey]osvQuery)
	markSkipped := func(q osvQuery) {
		skippedQueries[q.key] = q
	}
	markResolved := func(q osvQuery) {
		delete(skippedQueries, q.key)
	}
	for attempt := 0; len(pending) > 0; attempt++ {
		now := time.Now()
		if attempt > 0 {
			// Foreign batch skipped these chunks; check cache then run directly without rejoining another batch.
			misses := make([]osvQuery, 0, len(pending))
			c.mu.Lock()
			for _, q := range pending {
				if cached, flags, ok := c.getCachedLocked(q.key, now); ok {
					res := osvPackageResult{
						vulns:                cached,
						unconsumedPagination: flags.unconsumedPagination,
						detailsTruncated:     flags.detailsTruncated,
					}
					recordResult(q, res)
					markResolved(q)
					if len(cached) > 0 {
						outKey := pkgKey(q.pkg)
						out[outKey] = mergeVulnerabilities(out[outKey], cloneVulnerabilities(cached))
					}
					continue
				}
				misses = append(misses, q)
			}
			c.mu.Unlock()
			if len(misses) == 0 {
				break
			}
			directResults, directErr := c.executeBatchMisses(ctx, misses)
			if directErr != nil && batchErr == nil {
				batchErr = directErr
			}
			for _, q := range misses {
				res := directResults[q.key]
				if res.err != nil && batchErr == nil {
					batchErr = res.err
				}
				recordResult(q, res)
				if res.skipped || res.err != nil || directResults == nil {
					markSkipped(q)
				} else {
					markResolved(q)
				}
				if len(res.vulns) > 0 {
					outKey := pkgKey(q.pkg)
					out[outKey] = mergeVulnerabilities(out[outKey], cloneVulnerabilities(res.vulns))
				}
			}
			break
		}

		type orderedFlight struct {
			flight   *osvBatchFlight
			query    osvQuery
			cacheKey osvPackageKey
			outKey   string
		}
		watchedSet := make(map[*osvBatchFlight]struct{})
		watched := make([]*osvBatchFlight, 0, 4)
		ordered := make([]orderedFlight, 0, len(pending))
		misses := make([]osvQuery, 0, len(pending))
		var myFlight *osvBatchFlight
		var flightCtx context.Context

		c.mu.Lock()
		for _, q := range pending {
			outKey := pkgKey(q.pkg)
			if cached, flags, ok := c.getCachedLocked(q.key, now); ok {
				res := osvPackageResult{
					vulns:                cached,
					unconsumedPagination: flags.unconsumedPagination,
					detailsTruncated:     flags.detailsTruncated,
				}
				recordResult(q, res)
				if len(cached) > 0 {
					out[outKey] = mergeVulnerabilities(out[outKey], cloneVulnerabilities(cached))
				}
				continue
			}
			if flight := c.pkgInFlight[q.key]; flight != nil {
				if _, ok := watchedSet[flight]; !ok {
					flight.waiters++
					watchedSet[flight] = struct{}{}
					watched = append(watched, flight)
				}
				ordered = append(ordered, orderedFlight{flight: flight, query: q, cacheKey: q.key, outKey: outKey})
				continue
			}
			misses = append(misses, q)
			ordered = append(ordered, orderedFlight{query: q, cacheKey: q.key, outKey: outKey})
		}
		if len(misses) > 0 {
			var cancel context.CancelFunc
			flightCtx, cancel = context.WithCancel(context.WithoutCancel(ctx))
			keys := make([]osvPackageKey, len(misses))
			for i, q := range misses {
				keys[i] = q.key
			}
			myFlight = &osvBatchFlight{done: make(chan struct{}), waiters: 1, cancel: cancel, keys: keys}
			if c.pkgInFlight == nil {
				c.pkgInFlight = make(map[osvPackageKey]*osvBatchFlight)
			}
			for _, k := range keys {
				c.pkgInFlight[k] = myFlight
			}
			watched = append(watched, myFlight)
			for i := range ordered {
				if ordered[i].flight == nil {
					ordered[i].flight = myFlight
				}
			}
		}
		c.mu.Unlock()
		if myFlight != nil {
			go func() {
				defer func() {
					c.mu.Lock()
					for _, k := range myFlight.keys {
						if c.pkgInFlight[k] == myFlight {
							delete(c.pkgInFlight, k)
						}
					}
					c.mu.Unlock()
					myFlight.cancel()
					close(myFlight.done)
				}()
				myFlight.results, myFlight.batchErr = c.executeBatchMisses(flightCtx, misses)
			}()
		}
		if err := c.waitFlights(ctx, watched); err != nil {
			report.OSVErr = err
			return out, report, err
		}
		var skippedForeign []osvQuery
		for _, entry := range ordered {
			res := entry.flight.results[entry.cacheKey]
			if entry.flight != myFlight && res.skipped {
				markSkipped(entry.query)
				skippedForeign = append(skippedForeign, entry.query)
				continue
			}
			if res.err != nil && batchErr == nil {
				batchErr = res.err
			}
			recordResult(entry.query, res)
			if res.skipped {
				markSkipped(entry.query)
			} else {
				markResolved(entry.query)
			}
			if len(res.vulns) > 0 {
				out[entry.outKey] = mergeVulnerabilities(out[entry.outKey], cloneVulnerabilities(res.vulns))
			}
		}
		if myFlight != nil && myFlight.batchErr != nil && batchErr == nil {
			batchErr = myFlight.batchErr
		}
		pending = skippedForeign
	}
	report.SkippedQueryCount = len(skippedQueries)
	report.OSVErr = batchErr
	finalizeOSVReport(&report, out, pkgs, bundleOutcomes, bundleSucceeded, osvEvaluated, osvResults)
	return out, report, batchErr
}

func (c *OSVClient) waitFlights(ctx context.Context, flights []*osvBatchFlight) error {
	for _, flight := range flights {
		select {
		case <-flight.done:
		case <-ctx.Done():
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		c.mu.Lock()
		for _, flight := range flights {
			flight.waiters--
			if flight.waiters > 0 {
				continue
			}
			for _, k := range flight.keys {
				if c.pkgInFlight[k] == flight {
					delete(c.pkgInFlight, k)
				}
			}
			flight.cancel()
		}
		c.mu.Unlock()
		return err
	}
	return nil
}

func (c *OSVClient) executeBatchMisses(ctx context.Context, misses []osvQuery) (map[osvPackageKey]osvPackageResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type chunkResult struct {
		queries        []osvQuery
		vulns          [][]osvVuln
		nextPageTokens []string
		err            error
	}
	numChunks := (len(misses) + osvBatchSize - 1) / osvBatchSize
	results := make([]chunkResult, numChunks)
	for chunkIdx := range results {
		start := chunkIdx * osvBatchSize
		end := min(start+osvBatchSize, len(misses))
		results[chunkIdx].queries = misses[start:end]
	}

	var failed atomic.Bool
	workers := min(osvBatchWorkers, numChunks)
	jobs := make(chan int, numChunks)
	for chunkIdx := range results {
		jobs <- chunkIdx
	}
	close(jobs)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for chunkIdx := range jobs {
				if ctx.Err() != nil || failed.Load() {
					return
				}
				vulns, nextPageTokens, err := c.batch(ctx, results[chunkIdx].queries)
				if err != nil {
					results[chunkIdx].err = err
					failed.Store(true)
					return
				}
				results[chunkIdx].vulns = vulns
				results[chunkIdx].nextPageTokens = nextPageTokens
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var batchErr error
	for i := range results {
		if results[i].err != nil {
			batchErr = results[i].err
			break
		}
	}

	detailIDs := make([]string, 0)
	detailSeen := make(map[string]struct{})
	truncatedDetailIDs := make(map[string]struct{})
	for i := range results {
		if results[i].err != nil || results[i].vulns == nil {
			continue
		}
		for _, list := range results[i].vulns {
			for _, v := range list {
				if v.ID == "" || !osvMinimal(v) {
					continue
				}
				if _, ok := detailSeen[v.ID]; ok {
					continue
				}
				if len(detailIDs) >= osvDetailLimit {
					truncatedDetailIDs[v.ID] = struct{}{}
					continue
				}
				detailSeen[v.ID] = struct{}{}
				detailIDs = append(detailIDs, v.ID)
			}
		}
	}

	now := time.Now()
	details := c.fetchDetails(ctx, detailIDs)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type cacheUpdate struct {
		key     osvPackageKey
		value   []Vulnerability
		expires time.Time
		flags   osvCacheFlags
	}
	packageResults := make(map[osvPackageKey]osvPackageResult, len(misses))
	updates := make([]cacheUpdate, 0, len(misses))
	for i := range results {
		chunk := results[i]
		if chunk.err != nil {
			for _, query := range chunk.queries {
				packageResults[query.key] = osvPackageResult{err: chunk.err}
			}
			continue
		}
		if chunk.vulns == nil {
			for _, query := range chunk.queries {
				packageResults[query.key] = osvPackageResult{skipped: true}
			}
			continue
		}
		for queryIdx, query := range chunk.queries {
			key := query.key
			vulns := make([]Vulnerability, 0)
			failedDetail := false
			flags := osvCacheFlags{}
			if queryIdx < len(chunk.nextPageTokens) && strings.TrimSpace(chunk.nextPageTokens[queryIdx]) != "" {
				flags.unconsumedPagination = true
			}
			expires := now.Add(osvCacheTTL)
			if queryIdx < len(chunk.vulns) {
				for _, v := range chunk.vulns[queryIdx] {
					if osvMinimal(v) {
						if detail, ok := details[v.ID]; ok {
							v = mergeOSVVuln(detail.vuln, v)
							if !detail.expires.IsZero() && detail.expires.Before(expires) {
								expires = detail.expires
							}
						} else if _, attempted := detailSeen[v.ID]; attempted {
							failedDetail = true
						} else if _, truncated := truncatedDetailIDs[v.ID]; truncated {
							flags.detailsTruncated = true
						}
					}
					if len(v.Affected) > 0 {
						matched, fixed := matchOSVVuln(v, query.pkg, query.ecosystem)
						if !matched {
							continue
						}
						vulns = append(vulns, vulnerabilityFromOSV(v, fixed))
						continue
					}
					vuln := vulnerabilityFromOSV(v, "")
					vuln.FixUnknown = true
					vulns = append(vulns, vuln)
				}
			}
			if anyIncompleteVulnerability(vulns) {
				flags.detailsTruncated = true
			}
			if !failedDetail {
				updates = append(updates, cacheUpdate{
					key:     key,
					value:   cloneVulnerabilities(vulns),
					expires: expires,
					flags:   flags,
				})
			}
			packageResults[key] = osvPackageResult{
				vulns:                vulns,
				unconsumedPagination: flags.unconsumedPagination,
				detailsTruncated:     flags.detailsTruncated,
				detailFetchFailed:    failedDetail,
			}
		}
	}

	c.mu.Lock()
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	for _, u := range updates {
		c.putCacheLocked(u.key, u.value, u.expires, u.flags)
	}
	c.mu.Unlock()
	return packageResults, batchErr
}

func (c *OSVClient) GetAdvisory(ctx context.Context, vulnID string) (*models.TriageAdvisory, error) {
	if c == nil {
		return nil, fmt.Errorf("osv client is not configured")
	}
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return nil, fmt.Errorf("empty advisory id")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	bundle, _, airgap, expired := c.offlineConfig()
	if bundle != nil {
		bundled, err := bundle.GetAdvisory(ctx, vulnID)
		if err == nil && bundled != nil {
			return bundled, nil
		}
		if airgap {
			if err == nil {
				err = fmt.Errorf("advisory %s was not found in offline bundle", vulnID)
			}
			return nil, err
		}
	}
	if airgap {
		if expired {
			return nil, fmt.Errorf("advisory %s is unavailable: offline advisory bundle is expired", vulnID)
		}
		return nil, fmt.Errorf("advisory %s is unavailable in airgap mode", vulnID)
	}
	key := strings.ToUpper(vulnID)
	now := time.Now()
	c.mu.Lock()
	entry, ok := c.advisoryCache.get(key, now)
	c.mu.Unlock()
	if ok {
		advisory := cloneTriageAdvisory(entry)
		return &advisory, nil
	}

	detail, err := c.fetchDetailWithExpiry(ctx, vulnID)
	if err != nil {
		return nil, err
	}
	advisory := advisoryFromOSVVuln(detail.vuln, vulnID)
	c.mu.Lock()
	c.advisoryCache.put(key, cloneTriageAdvisory(advisory), detail.expires, c.cacheLimit())
	c.mu.Unlock()
	return &advisory, nil
}

func (c *OSVClient) batch(ctx context.Context, queries []osvQuery) ([][]osvVuln, []string, error) {
	payload := osvBatchRequest{Queries: make([]osvQuerySpec, len(queries))}
	for i, q := range queries {
		payload.Queries[i] = osvQuerySpec{
			Package: osvPackageRef{Name: q.pkg.Name, Ecosystem: q.ecosystem},
			Version: q.pkg.Version,
		}
	}
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(payload); err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/querybatch", &body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, osvMaxBodyBytes))
		return nil, nil, fmt.Errorf("osv querybatch status %d", resp.StatusCode)
	}
	var parsed osvBatchResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, osvMaxBodyBytes)).Decode(&parsed); err != nil {
		return nil, nil, err
	}
	if len(parsed.Results) != len(queries) {
		return nil, nil, fmt.Errorf("osv querybatch result count mismatch: got %d, want %d", len(parsed.Results), len(queries))
	}
	results := make([][]osvVuln, len(queries))
	nextPageTokens := make([]string, len(queries))
	for i := range parsed.Results {
		results[i] = parsed.Results[i].Vulns
		nextPageTokens[i] = parsed.Results[i].NextPageToken
	}
	return results, nextPageTokens, nil
}

func (c *OSVClient) fetchDetails(ctx context.Context, ids []string) map[string]detailFlightResult {
	out := make(map[string]detailFlightResult, len(ids))
	if len(ids) == 0 {
		return out
	}
	now := time.Now()
	var mu sync.Mutex
	var wg sync.WaitGroup
	pending := make([]string, 0, len(ids))
	c.mu.Lock()
	for _, id := range ids {
		if vuln, exp, ok := c.rawDetails.getWithExpiry(id, now); ok {
			out[id] = detailFlightResult{vuln: vuln, expires: exp}
		} else {
			pending = append(pending, id)
		}
	}
	c.mu.Unlock()
	var next atomic.Int64
	for range min(len(pending), osvDetailWorkers) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				i := int(next.Add(1) - 1)
				if i >= len(pending) {
					return
				}
				id := pending[i]
				detail, err := c.fetchDetailWithExpiry(ctx, id)
				if err == nil {
					mu.Lock()
					out[id] = detail
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return out
}

func (c *OSVClient) fetchDetail(ctx context.Context, id string) (osvVuln, error) {
	res, err := c.fetchDetailWithExpiry(ctx, id)
	return res.vuln, err
}

func (c *OSVClient) fetchDetailWithExpiry(ctx context.Context, id string) (detailFlightResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return c.detailFlights.do(ctx, id, func(ctx context.Context) (detailFlightResult, error) {
		now := time.Now()
		c.mu.Lock()
		if cached, exp, ok := c.rawDetails.getWithExpiry(id, now); ok {
			c.mu.Unlock()
			return detailFlightResult{vuln: cached, expires: exp}, nil
		}
		c.mu.Unlock()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+"/v1/vulns/"+url.PathEscape(id), nil)
		if err != nil {
			return detailFlightResult{}, err
		}
		resp, err := c.client().Do(req)
		if err != nil {
			return detailFlightResult{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, osvMaxBodyBytes))
			return detailFlightResult{}, fmt.Errorf("osv vuln %s status %d", id, resp.StatusCode)
		}
		var vuln osvVuln
		if err := json.NewDecoder(io.LimitReader(resp.Body, osvMaxBodyBytes)).Decode(&vuln); err != nil {
			return detailFlightResult{}, err
		}
		expires := time.Now().Add(osvCacheTTL)
		c.mu.Lock()
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			return detailFlightResult{}, err
		}
		c.rawDetails.put(id, vuln, expires, c.cacheLimit())
		c.mu.Unlock()
		return detailFlightResult{vuln: vuln, expires: expires}, nil
	})
}

func (c *OSVClient) cacheLimit() int {
	limit := c.maxCacheEntries
	if limit <= 0 {
		limit = osvMaxCacheEntries
	}
	return limit
}

func (c *OSVClient) putCacheLocked(key osvPackageKey, value []Vulnerability, expires time.Time, flags osvCacheFlags) {
	evicted, didEvict := c.cache.putEvict(key, value, expires, c.cacheLimit())
	if didEvict {
		delete(c.cacheFlags, evicted)
	}
	if _, ok := c.cache.entries[key]; ok {
		if c.cacheFlags == nil {
			c.cacheFlags = make(map[osvPackageKey]osvCacheFlags)
		}
		c.cacheFlags[key] = flags
	} else {
		delete(c.cacheFlags, key)
	}
}

func (c *OSVClient) getCachedLocked(key osvPackageKey, now time.Time) ([]Vulnerability, osvCacheFlags, bool) {
	cached, ok := c.cache.get(key, now)
	if !ok {
		delete(c.cacheFlags, key)
		return nil, osvCacheFlags{}, false
	}
	return cached, c.cacheFlags[key], true
}

// evictCacheLocked sweeps expired entries, then soonest-expiring ones, keeping maps strictly bounded.
func evictCacheLocked[E any](entries map[string]E, limit int, now time.Time, expires func(E) time.Time) {
	if limit <= 0 || len(entries) < limit {
		return
	}
	for key, entry := range entries {
		if !now.Before(expires(entry)) {
			delete(entries, key)
		}
	}
	if len(entries) < limit {
		return
	}
	target := limit - limit/10
	if target >= limit {
		target = limit - 1
	}
	type candidate struct {
		key     string
		expires time.Time
	}
	live := make([]candidate, 0, len(entries))
	for key, entry := range entries {
		live = append(live, candidate{key: key, expires: expires(entry)})
	}
	sort.Slice(live, func(i, j int) bool { return live[i].expires.Before(live[j].expires) })
	for i := 0; i < len(live)-target && i < len(live); i++ {
		delete(entries, live[i].key)
	}
}

func (c *OSVClient) client() *http.Client {
	if c == nil || c.httpClient == nil {
		return &http.Client{Timeout: 6 * time.Second}
	}
	return c.httpClient
}

func osvCacheKey(ecosystem string, pkg models.PackageInfo) osvPackageKey {
	return osvPackageKey{ecosystem: strings.ToLower(ecosystem), name: pkg.Name, version: pkg.Version}
}

func pkgKey(pkg models.PackageInfo) string {
	return pkg.Name + "@" + pkg.Version
}

func mergeVulnerabilities(existing, incoming []Vulnerability) []Vulnerability {
	return mergeVulnerabilitiesForEcosystem("", existing, incoming)
}

func mergeVulnerabilitiesForEcosystem(ecosystem string, existing, incoming []Vulnerability) []Vulnerability {
	if len(incoming) == 0 {
		return existing
	}
	out := make([]Vulnerability, 0, len(existing)+len(incoming))
	indexByID := make(map[string]int, len(existing)+len(incoming))
	appendVuln := func(vuln Vulnerability) {
		vuln = cloneVulnerability(vuln)
		if vuln.ID != "" {
			if idx, ok := indexByID[vuln.ID]; ok {
				out[idx] = mergeVulnerability(ecosystem, out[idx], vuln)
				return
			}
			indexByID[vuln.ID] = len(out)
		}
		out = append(out, vuln)
	}
	for _, vuln := range existing {
		appendVuln(vuln)
	}
	for _, vuln := range incoming {
		appendVuln(vuln)
	}
	return out
}

func mergeVulnerabilitiesLossless(existing, incoming []Vulnerability) []Vulnerability {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	out := make([]Vulnerability, 0, len(existing)+len(incoming))
	index := make(map[string]int, len(existing)+len(incoming))
	add := func(vuln Vulnerability) {
		if vuln.ID == "" {
			out = append(out, cloneVulnerability(vuln))
			return
		}
		if idx, ok := index[vuln.ID]; ok {
			out[idx].Aliases = unionAliases(out[idx].Aliases, vuln.Aliases)
			out[idx].FixUnknown = out[idx].FixUnknown || vuln.FixUnknown
			return
		}
		index[vuln.ID] = len(out)
		out = append(out, cloneVulnerability(vuln))
	}
	for _, vuln := range existing {
		add(vuln)
	}
	for _, vuln := range incoming {
		add(vuln)
	}
	return out
}

func cloneVulnerability(vuln Vulnerability) Vulnerability {
	out := vuln
	out.Aliases = append([]string(nil), vuln.Aliases...)
	return out
}

func unionAliases(groups ...[]string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, group := range groups {
		for _, alias := range group {
			if alias == "" {
				continue
			}
			if _, ok := seen[alias]; ok {
				continue
			}
			seen[alias] = struct{}{}
			out = append(out, alias)
		}
	}
	return out
}

func anyIncompleteVulnerability(vulns []Vulnerability) bool {
	for _, vuln := range vulns {
		if vuln.FixUnknown || (vuln.Summary == "" && len(vuln.Aliases) == 0 && vuln.Severity == "") {
			return true
		}
	}
	return false
}

func osvTupleKey(ecosystem, name, version, arch string) string {
	return strings.ToLower(strings.TrimSpace(ecosystem)) + "\x00" + name + "\x00" + version + "\x00" +
		strings.ToLower(strings.TrimSpace(arch))
}

func detectPackageKeyCollision(pkgs []models.PackageInfo) bool {
	seen := make(map[string]string, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		key := pkgKey(pkg)
		tuple := osvTupleKey(osvEcosystem(pkg), pkg.Name, pkg.Version, pkg.Arch)
		if prev, ok := seen[key]; ok {
			if prev != tuple {
				return true
			}
			continue
		}
		seen[key] = tuple
	}
	return false
}

func finalizeOSVReport(report *OSVBatchReport, out map[string][]Vulnerability, pkgs []models.PackageInfo, bundleOutcomes []OSVPackageAdvisoryOutcome, bundleSucceeded bool, osvEvaluated bool, osvResults map[osvPackageKey]osvPackageResult) {
	report.PerPackage = buildOSVReportOutcomes(pkgs, bundleOutcomes, bundleSucceeded, osvEvaluated, osvResults)
	for _, outcome := range report.PerPackage {
		if anyIncompleteVulnerability(outcome.Vulns) {
			report.DetailsTruncated = true
		}
	}
	for _, list := range out {
		if anyIncompleteVulnerability(list) {
			report.DetailsTruncated = true
		}
	}
}

func buildOSVReportOutcomes(pkgs []models.PackageInfo, bundleOutcomes []OSVPackageAdvisoryOutcome, bundleSucceeded bool, osvEvaluated bool, osvResults map[osvPackageKey]osvPackageResult) []OSVPackageAdvisoryOutcome {
	bundleByTuple := make(map[string][]Vulnerability, len(bundleOutcomes))
	for _, outcome := range bundleOutcomes {
		tupleKey := osvTupleKey(outcome.Ecosystem, outcome.Name, outcome.Version, outcome.Arch)
		bundleByTuple[tupleKey] = mergeVulnerabilitiesLossless(bundleByTuple[tupleKey], outcome.Vulns)
	}
	type outcomeEntry struct {
		tupleKey string
		outcome  OSVPackageAdvisoryOutcome
		eligible bool
		queryKey osvPackageKey
	}
	order := make([]outcomeEntry, 0, len(pkgs))
	index := make(map[string]int, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		ecosystem := osvEcosystem(pkg)
		arch := strings.ToLower(strings.TrimSpace(pkg.Arch))
		tupleKey := osvTupleKey(ecosystem, pkg.Name, pkg.Version, arch)
		eligible := !models.IsThirdPartyDebPackage(pkg)
		if idx, ok := index[tupleKey]; ok {
			if eligible {
				order[idx].eligible = true
			}
			continue
		}
		index[tupleKey] = len(order)
		order = append(order, outcomeEntry{
			tupleKey: tupleKey,
			outcome: OSVPackageAdvisoryOutcome{
				Name:      pkg.Name,
				Version:   pkg.Version,
				Arch:      arch,
				Ecosystem: ecosystem,
			},
			eligible: eligible,
			queryKey: osvCacheKey(ecosystem, pkg),
		})
	}
	outcomes := make([]OSVPackageAdvisoryOutcome, 0, len(order))
	for _, entry := range order {
		vulns, hasBundle := bundleByTuple[entry.tupleKey]
		if bundleSucceeded && hasBundle {
			vulns = cloneVulnerabilities(vulns)
		} else {
			vulns = nil
			hasBundle = false
		}
		hasOSV := osvEvaluated && entry.eligible
		if hasOSV {
			if res, ok := osvResults[entry.queryKey]; ok {
				vulns = mergeVulnerabilitiesLossless(vulns, res.vulns)
			}
		}
		if !hasBundle && !hasOSV {
			continue
		}
		entry.outcome.Vulns = vulns
		outcomes = append(outcomes, entry.outcome)
	}
	return outcomes
}

func mergeVulnerability(ecosystem string, existing, incoming Vulnerability) Vulnerability {
	out := existing
	if out.ID == "" {
		out.ID = incoming.ID
	}
	if out.Summary == "" || (incoming.Summary != "" && incoming.Summary < out.Summary) {
		out.Summary = incoming.Summary
	}
	incomingRank := models.SeverityRank(incoming.Severity)
	outRank := models.SeverityRank(out.Severity)
	if incomingRank > outRank || (incomingRank == outRank && incoming.Severity != "" &&
		(out.Severity == "" || incoming.Severity < out.Severity)) {
		out.Severity = incoming.Severity
	}
	aliasSet := make(map[string]struct{}, len(out.Aliases)+len(incoming.Aliases))
	aliases := make([]string, 0, len(out.Aliases)+len(incoming.Aliases))
	for _, list := range [][]string{out.Aliases, incoming.Aliases} {
		for _, alias := range list {
			alias = strings.TrimSpace(alias)
			if alias == "" {
				continue
			}
			if _, ok := aliasSet[alias]; ok {
				continue
			}
			aliasSet[alias] = struct{}{}
			aliases = append(aliases, alias)
		}
	}
	sort.Strings(aliases)
	out.Aliases = aliases
	out.Fixed, out.FixUnknown = reconcileVulnerabilityFixed(ecosystem, out.Fixed, out.FixUnknown, incoming.Fixed, incoming.FixUnknown)
	return out
}

func reconcileVulnerabilityFixed(ecosystem, left string, leftUnknown bool, right string, rightUnknown bool) (string, bool) {
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	if leftUnknown || rightUnknown {
		return "", true
	}
	switch {
	case left == "" && right == "":
		return "", false
	case left == "":
		return right, false
	case right == "":
		return left, false
	case left == right:
		return left, false
	}
	cmp, ok := compareFixedVersions(ecosystem, left, right)
	if !ok {
		return "", true
	}
	if cmp > 0 {
		return left, false
	}
	if cmp < 0 {
		return right, false
	}
	if right < left {
		return right, false
	}
	return left, false
}

func compareFixedVersions(ecosystem, left, right string) (int, bool) {
	if strings.TrimSpace(ecosystem) != "" {
		cmp, err := pkgversion.CompareEcosystem(ecosystem, left, right)
		return cmp, err == nil
	}
	for _, candidate := range []string{"debian", "ubuntu", "alpine", "rhel", "fedora", "amazon", "suse", "semver", "pypi", "maven", "go", "npm", "cargo"} {
		cmp, err := pkgversion.CompareEcosystem(candidate, left, right)
		if err == nil {
			return cmp, true
		}
	}
	return 0, false
}

func osvEcosystem(pkg models.PackageInfo) string {
	raw := strings.TrimSpace(pkg.Ecosystem)
	if raw == "" {
		raw = strings.TrimSpace(pkg.Manager)
	}
	return normalizeEcosystem(raw)
}

func normalizeEcosystem(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "Linux"
	}
	base, release, hasRelease := strings.Cut(raw, ":")
	release = strings.TrimSpace(release)
	switch strings.ToLower(strings.TrimSpace(base)) {
	case "ubuntu", "apt", "dpkg", "deb":
		if hasRelease && release != "" {
			return "Ubuntu:" + release
		}
		return "Ubuntu"
	case "debian":
		if hasRelease && release != "" {
			return "Debian:" + release
		}
		return "Debian"
	case "alpine", "apk":
		if hasRelease && release != "" {
			if !strings.HasPrefix(strings.ToLower(release), "v") {
				release = "v" + release
			}
			return "Alpine:" + release
		}
		return "Alpine"
	case "red hat", "redhat", "rhel", "centos", "fedora", "dnf", "yum", "rpm":
		if hasRelease {
			return raw
		}
		return "Red Hat"
	}
	return raw
}

func isLinuxMetaSource(source string) bool {
	source = strings.ToLower(strings.TrimSpace(source))
	return source == "linux-meta" || strings.HasPrefix(source, "linux-meta-")
}

func osvEcosystemParts(raw string) (base, release string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	parts := strings.Split(raw, ":")
	head := strings.ToLower(strings.TrimSpace(parts[0]))
	firstDigitSegment := func() string {
		for _, seg := range parts[1:] {
			seg = strings.TrimSpace(seg)
			if seg != "" && seg[0] >= '0' && seg[0] <= '9' {
				return seg
			}
		}
		return ""
	}
	switch head {
	case "ubuntu", "apt", "dpkg", "deb":
		return "ubuntu", firstDigitSegment()
	case "debian":
		if len(parts) > 1 {
			release = strings.TrimSpace(parts[1])
		}
		return "debian", release
	case "alpine", "apk":
		if len(parts) > 1 {
			release = strings.TrimSpace(parts[1])
			release = strings.TrimLeft(release, "vV")
		}
		return "alpine", release
	case "red hat", "redhat", "rhel", "centos", "fedora", "dnf", "yum", "rpm":
		return "red hat", firstDigitSegment()
	default:
		if len(parts) > 1 {
			release = strings.TrimSpace(parts[1])
		}
		return head, release
	}
}

func osvEcosystemMatches(affectedEco, queryEco string) bool {
	if strings.TrimSpace(affectedEco) == "" || strings.TrimSpace(queryEco) == "" {
		return true
	}
	affBase, affRel := osvEcosystemParts(affectedEco)
	qryBase, qryRel := osvEcosystemParts(queryEco)
	if affBase != qryBase {
		return false
	}
	if affRel != "" && qryRel != "" {
		return affRel == qryRel
	}
	return true
}

func cloneVulnerabilities(vulns []Vulnerability) []Vulnerability {
	if vulns == nil {
		return nil
	}
	out := make([]Vulnerability, len(vulns))
	for i, v := range vulns {
		out[i] = v
		out[i].Aliases = append([]string(nil), v.Aliases...)
	}
	return out
}

func osvMinimal(v osvVuln) bool {
	return v.Summary == "" &&
		v.Details == "" &&
		len(v.Severity) == 0 &&
		len(v.Affected) == 0 &&
		v.DatabaseSpecific == nil
}

func mergeOSVVuln(detail, batch osvVuln) osvVuln {
	if detail.ID == "" {
		detail.ID = batch.ID
	}
	if detail.Summary == "" {
		detail.Summary = batch.Summary
	}
	if detail.Details == "" {
		detail.Details = batch.Details
	}
	detail.Aliases = unionAliases(detail.Aliases, batch.Aliases)
	return detail
}

func vulnerabilityFromOSV(v osvVuln, fixed string) Vulnerability {
	summary := v.Summary
	if summary == "" && v.Details != "" {
		summary = truncate(v.Details, 240)
	}
	return Vulnerability{
		ID:       v.ID,
		Summary:  summary,
		Severity: osvSeverity(v),
		Aliases:  append([]string(nil), v.Aliases...),
		Fixed:    fixed,
	}
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	runes := []rune(s)
	if max <= 0 || len(runes) <= max {
		return s
	}
	return strings.TrimSpace(string(runes[:max])) + "..."
}

func osvSeverity(v osvVuln) models.Severity {
	if severity := databaseSeverity(v.DatabaseSpecific); severity != "" {
		return severity
	}
	for _, entry := range v.Severity {
		if severity := severityFromCVSS(entry.Score); severity != "" {
			return severity
		}
	}
	for _, entry := range v.Severity {
		if strings.EqualFold(strings.TrimSpace(entry.Type), "Ubuntu") {
			if severity := severityFromLabel(entry.Score); severity != "" {
				return severity
			}
		}
	}
	return models.SeverityMedium
}

func databaseSeverity(raw map[string]any) models.Severity {
	if raw == nil {
		return ""
	}
	switch value := raw["severity"].(type) {
	case string:
		return severityFromLabel(value)
	case map[string]any:
		if label, ok := value["severity"].(string); ok {
			return severityFromLabel(label)
		}
	}
	return ""
}

func severityFromLabel(label string) models.Severity {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "CRITICAL":
		return models.SeverityCritical
	case "HIGH", "IMPORTANT":
		return models.SeverityHigh
	case "MEDIUM", "MODERATE":
		return models.SeverityMedium
	case "LOW":
		return models.SeverityLow
	case "INFO", "NONE", "NEGLIGIBLE":
		return models.SeverityInfo
	}
	return ""
}

func severityFromScore(score float64) models.Severity {
	switch {
	case score >= 9:
		return models.SeverityCritical
	case score >= 7:
		return models.SeverityHigh
	case score >= 4:
		return models.SeverityMedium
	case score > 0:
		return models.SeverityLow
	default:
		return models.SeverityInfo
	}
}

func severityFromCVSS(score string) models.Severity {
	vector := strings.ToUpper(strings.TrimSpace(score))
	if vector == "" {
		return ""
	}
	if strings.Contains(vector, "CVSS:4") {
		return ""
	}
	if strings.Contains(vector, "CVSS:3") || (strings.Contains(vector, "AV:") && !strings.Contains(vector, "CVSS:2")) {
		if value, ok := cvssV3BaseScore(vector); ok {
			return severityFromScore(value)
		}
	}
	if strings.Contains(vector, "CVSS:2") || strings.HasPrefix(vector, "AV:") {
		if value, ok := cvssV2BaseScore(vector); ok {
			return severityFromScore(value)
		}
	}
	if value, err := strconv.ParseFloat(vector, 64); err == nil {
		return severityFromScore(value)
	}
	return ""
}

func cvssV3AV(v string) (float64, bool) {
	switch v {
	case "N":
		return 0.85, true
	case "A":
		return 0.62, true
	case "L":
		return 0.55, true
	case "P":
		return 0.20, true
	}
	return 0, false
}

func cvssV3AC(v string) (float64, bool) {
	switch v {
	case "L":
		return 0.77, true
	case "H":
		return 0.44, true
	}
	return 0, false
}

func cvssV3UI(v string) (float64, bool) {
	switch v {
	case "N":
		return 0.85, true
	case "R":
		return 0.62, true
	}
	return 0, false
}

func cvssV3Impact(v string) (float64, bool) {
	switch v {
	case "H":
		return 0.56, true
	case "L":
		return 0.22, true
	case "N":
		return 0.0, true
	}
	return 0, false
}

func cvssV3Privileges(v string, changed bool) (float64, bool) {
	switch v {
	case "N":
		return 0.85, true
	case "L":
		if changed {
			return 0.68, true
		}
		return 0.62, true
	case "H":
		if changed {
			return 0.50, true
		}
		return 0.27, true
	}
	return 0, false
}

func cvssV3BaseScore(vector string) (float64, bool) {
	metrics := cvssMetrics(vector)
	av, ok := cvssV3AV(metrics["AV"])
	if !ok {
		return 0, false
	}
	ac, ok := cvssV3AC(metrics["AC"])
	if !ok {
		return 0, false
	}
	ui, ok := cvssV3UI(metrics["UI"])
	if !ok {
		return 0, false
	}
	scope := metrics["S"]
	if scope == "" {
		scope = "U"
	}
	pr, ok := cvssV3Privileges(metrics["PR"], scope == "C")
	if !ok {
		return 0, false
	}
	delta := func(metric string) (float64, bool) {
		value, ok := cvssV3Impact(metrics[metric])
		return value, ok
	}
	confidentiality, okC := delta("C")
	integrity, okI := delta("I")
	availability, okA := delta("A")
	if !okC || !okI || !okA {
		return 0, false
	}
	iss := 1 - (1-confidentiality)*(1-integrity)*(1-availability)
	var impact float64
	if scope == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	exploitability := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, true
	}
	var score float64
	if scope == "C" {
		score = math.Min(1.08*(impact+exploitability), 10)
	} else {
		score = math.Min(impact+exploitability, 10)
	}
	return math.Ceil(score*10) / 10, true
}

func cvssV2AV(v string) (float64, bool) {
	switch v {
	case "L":
		return 0.395, true
	case "A":
		return 0.646, true
	case "N":
		return 1.0, true
	}
	return 0, false
}

func cvssV2AC(v string) (float64, bool) {
	switch v {
	case "H":
		return 0.35, true
	case "M":
		return 0.61, true
	case "L":
		return 0.71, true
	}
	return 0, false
}

func cvssV2Authentication(v string) (float64, bool) {
	switch v {
	case "M":
		return 0.45, true
	case "S":
		return 0.56, true
	case "N":
		return 0.704, true
	}
	return 0, false
}

func cvssV2Impact(v string) (float64, bool) {
	switch v {
	case "N":
		return 0.0, true
	case "P":
		return 0.275, true
	case "C":
		return 0.660, true
	}
	return 0, false
}

func cvssV2BaseScore(vector string) (float64, bool) {
	metrics := cvssMetrics(vector)
	av, ok := cvssV2AV(metrics["AV"])
	if !ok {
		return 0, false
	}
	ac, ok := cvssV2AC(metrics["AC"])
	if !ok {
		return 0, false
	}
	authentication, ok := cvssV2Authentication(metrics["AU"])
	if !ok {
		return 0, false
	}
	delta := func(metric string) (float64, bool) {
		value, ok := cvssV2Impact(metrics[metric])
		return value, ok
	}
	confidentiality, okC := delta("C")
	integrity, okI := delta("I")
	availability, okA := delta("A")
	if !okC || !okI || !okA {
		return 0, false
	}
	impact := 10.41 * (1 - (1-confidentiality)*(1-integrity)*(1-availability))
	exploitability := 20 * av * ac * authentication
	factor := 0.0
	if impact > 0 {
		factor = 1.176
	}
	score := ((0.6 * impact) + (0.4 * exploitability) - 1.5) * factor
	if score < 0 {
		score = 0
	}
	if score > 10 {
		score = 10
	}
	return math.Ceil(score*10) / 10, true
}

func cvssMetrics(vector string) map[string]string {
	metrics := make(map[string]string, 8)
	for _, part := range strings.Split(vector, "/") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok {
			continue
		}
		metrics[strings.ToUpper(strings.TrimSpace(key))] = strings.ToUpper(strings.TrimSpace(value))
	}
	return metrics
}

type osvVersionInterval struct {
	introduced   string
	fixed        string
	lastAffected string
}

func osvAffectedIntervals(affected osvAffected) []osvVersionInterval {
	intervals := make([]osvVersionInterval, 0)
	for _, rng := range affected.Ranges {
		if strings.EqualFold(strings.TrimSpace(rng.Type), "GIT") {
			continue
		}
		introduced := ""
		pending := false
		flush := func(fixed, lastAffected string) {
			intervals = append(intervals, osvVersionInterval{
				introduced:   introduced,
				fixed:        fixed,
				lastAffected: lastAffected,
			})
			introduced = ""
			pending = false
		}
		for _, event := range rng.Events {
			switch {
			case event.Introduced != "":
				if pending {
					flush("", "")
				}
				introduced = event.Introduced
				pending = true
			case event.Fixed != "":
				flush(event.Fixed, "")
			case event.LastAffected != "":
				flush("", event.LastAffected)
			}
		}
		if pending {
			flush("", "")
		}
	}
	return intervals
}

func affectedMatchesVersion(affected osvAffected, installed string) (bool, string) {
	installed = strings.TrimSpace(installed)
	if installed == "" {
		return len(affected.Versions) == 0 && len(affected.Ranges) == 0, ""
	}
	inVersionsList := false
	for _, candidate := range affected.Versions {
		if strings.EqualFold(strings.TrimSpace(candidate), installed) {
			inVersionsList = true
			break
		}
	}
	intervals := osvAffectedIntervals(affected)
	if len(intervals) > 0 {
		matched := false
		bestFixed := ""
		for _, interval := range intervals {
			if interval.introduced != "" && interval.introduced != "0" &&
				comparePackageVersion(installed, interval.introduced) < 0 {
				continue
			}
			if interval.fixed != "" && comparePackageVersion(installed, interval.fixed) >= 0 {
				continue
			}
			if interval.lastAffected != "" && comparePackageVersion(installed, interval.lastAffected) > 0 {
				continue
			}
			matched = true
			if interval.fixed != "" && comparePackageVersion(installed, interval.fixed) < 0 {
				if bestFixed == "" || comparePackageVersion(interval.fixed, bestFixed) < 0 {
					bestFixed = interval.fixed
				}
			}
		}
		return matched, bestFixed
	}
	if len(affected.Versions) > 0 {
		return inVersionsList, ""
	}
	if len(affected.Ranges) > 0 {
		return false, ""
	}
	return true, ""
}

func matchOSVVuln(v osvVuln, pkg models.PackageInfo, queryEco string) (bool, string) {
	if len(v.Affected) == 0 {
		return true, ""
	}
	matched := false
	bestFixed := ""
	for _, affected := range v.Affected {
		if pkg.Name != "" && affected.Package.Name != "" &&
			!strings.EqualFold(strings.TrimSpace(affected.Package.Name), strings.TrimSpace(pkg.Name)) {
			continue
		}
		if models.IsThirdPartyDebPackage(pkg) {
			if affBase, _ := osvEcosystemParts(affected.Package.Ecosystem); affBase == "ubuntu" || affBase == "debian" {
				continue
			}
		}
		if !osvEcosystemMatches(affected.Package.Ecosystem, queryEco) {
			continue
		}
		ok, fixed := affectedMatchesVersion(affected, pkg.Version)
		if !ok {
			continue
		}
		matched = true
		if fixed != "" && (bestFixed == "" || comparePackageVersion(fixed, bestFixed) < 0) {
			bestFixed = fixed
		}
	}
	if !matched {
		return false, ""
	}
	return true, bestFixed
}

func advisoryFromOSVVuln(v osvVuln, fallbackID string) models.TriageAdvisory {
	id := v.ID
	if id == "" {
		id = fallbackID
	}
	summary := v.Summary
	if summary == "" && v.Details != "" {
		summary = truncate(v.Details, 240)
	}
	score, vector := osvCVSS(v)
	return models.TriageAdvisory{
		ID:               id,
		Aliases:          append([]string(nil), v.Aliases...),
		Summary:          summary,
		Severity:         osvSeverity(v),
		CVSSScore:        score,
		CVSSVector:       vector,
		AttackVector:     attackVectorFromCVSS(vector),
		FixedVersions:    osvFixedVersions(v.Affected),
		AffectedPackages: osvAffectedPackages(v.Affected),
		Source:           "osv",
		AuthGated:        osvAuthGated(v, vector),
	}
}

func osvAuthGated(v osvVuln, vector string) bool {
	privileges := cvssMetrics(vector)["PR"]
	if privileges != "L" && privileges != "H" {
		return false
	}
	for _, affected := range v.Affected {
		if isSSHPackageName(affected.Package.Name) {
			return true
		}
	}
	return false
}

func isSSHPackageName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	return name == "ssh" || name == "sshd" || strings.HasPrefix(name, "ssh-") || strings.HasPrefix(name, "openssh")
}

func osvCVSS(v osvVuln) (float64, string) {
	for _, entry := range v.Severity {
		raw := strings.TrimSpace(entry.Score)
		if raw == "" {
			continue
		}
		vector := strings.ToUpper(raw)
		if strings.Contains(vector, "CVSS:4") {
			continue
		}
		if strings.Contains(vector, "CVSS:3") || (strings.Contains(vector, "AV:") && !strings.Contains(vector, "CVSS:2")) {
			if score, ok := cvssV3BaseScore(vector); ok {
				return score, raw
			}
		}
		if strings.Contains(vector, "CVSS:2") || strings.HasPrefix(vector, "AV:") {
			if score, ok := cvssV2BaseScore(vector); ok {
				return score, raw
			}
		}
		if score, err := strconv.ParseFloat(vector, 64); err == nil {
			return score, raw
		}
	}
	return 0, ""
}

func attackVectorFromCVSS(vector string) string {
	switch cvssMetrics(vector)["AV"] {
	case "N":
		return "network"
	case "A":
		return "adjacent"
	case "L":
		return "local"
	case "P":
		return "physical"
	}
	return "unknown"
}

func osvAffectedPackages(affected []osvAffected) []models.AdvisoryAffectedPackage {
	out := make([]models.AdvisoryAffectedPackage, 0, len(affected))
	seen := make(map[string]struct{})
	add := func(pkg models.AdvisoryAffectedPackage) {
		key := strings.Join([]string{
			strings.ToLower(pkg.Name), strings.ToLower(pkg.Ecosystem), pkg.Introduced,
			pkg.Fixed, pkg.LastAffected, strings.Join(pkg.Versions, ","),
		}, "|")
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, pkg)
	}
	for _, entry := range affected {
		name := entry.Package.Name
		ecosystem := entry.Package.Ecosystem
		versions := append([]string(nil), entry.Versions...)
		if len(entry.Ranges) == 0 {
			add(models.AdvisoryAffectedPackage{Name: name, Ecosystem: ecosystem, Versions: versions})
			continue
		}
		for _, rng := range entry.Ranges {
			introduced := ""
			pending := false
			flush := func(fixed, lastAffected string) {
				add(models.AdvisoryAffectedPackage{
					Name:         name,
					Ecosystem:    ecosystem,
					Introduced:   introduced,
					Fixed:        fixed,
					LastAffected: lastAffected,
					Versions:     versions,
				})
				introduced = ""
				pending = false
			}
			for _, event := range rng.Events {
				switch {
				case event.Introduced != "":
					if pending {
						flush("", "")
					}
					introduced = event.Introduced
					pending = true
				case event.Fixed != "":
					flush(event.Fixed, "")
				case event.LastAffected != "":
					flush("", event.LastAffected)
				}
			}
			if pending {
				flush("", "")
			}
		}
	}
	return out
}

func osvFixedVersions(affected []osvAffected) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, entry := range affected {
		for _, rng := range entry.Ranges {
			for _, event := range rng.Events {
				if event.Fixed == "" {
					continue
				}
				if _, ok := seen[event.Fixed]; ok {
					continue
				}
				seen[event.Fixed] = struct{}{}
				out = append(out, event.Fixed)
			}
		}
	}
	sort.Strings(out)
	return out
}

func cloneTriageAdvisory(advisory models.TriageAdvisory) models.TriageAdvisory {
	out := advisory
	out.Aliases = append([]string(nil), advisory.Aliases...)
	out.FixedVersions = append([]string(nil), advisory.FixedVersions...)
	if advisory.AffectedPackages != nil {
		out.AffectedPackages = make([]models.AdvisoryAffectedPackage, len(advisory.AffectedPackages))
		for i, affected := range advisory.AffectedPackages {
			out.AffectedPackages[i] = affected
			out.AffectedPackages[i].Versions = append([]string(nil), affected.Versions...)
		}
	}
	return out
}
