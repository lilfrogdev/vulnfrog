package analyzer

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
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
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

const (
	defaultOSVEndpoint = "https://api.osv.dev"
	osvBatchSize       = 100
	osvBatchWorkers    = 4
	osvCacheTTL        = 30 * time.Minute
	osvDetailWorkers   = 16
	osvDetailLimit     = 2000
	osvRequestTimeout  = 10 * time.Second
	osvMaxBodyBytes    = 8 << 20
	osvMaxCacheEntries = 32768
)

type Vulnerability struct {
	ID                string
	Summary           string
	Severity          models.Severity
	severityDefaulted bool
	Aliases           []string
	Fixed             string
	FixUnknown        bool
	affectedRanges    []versionRange
	peerRangesByPkg   map[string][]versionRange
	matchedVersion    string
	aliasMatched      bool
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

type unmatchedAdvisoryMeta struct {
	ranges          []versionRange
	peerRangesByPkg map[string][]versionRange
	aliases         []string
	exactMatch      bool
}

type OSVBatchReport struct {
	BundleEvaluated          bool
	BundleErr                error
	BundleExpired            bool
	OSVEvaluated             bool
	OSVErr                   error
	FilteredPackageCount     int
	SkippedQueryCount        int
	DetailsTruncated         bool
	DetailCapTruncated       bool
	DetailFetchFailed        bool
	UnconsumedPagination     bool
	PackageKeyCollision      bool
	CoarseCollisionDiscarded bool
	IncompleteKeys           map[string]bool
	ComparatorIncompleteKeys map[string]bool
	PerPackage               []OSVPackageAdvisoryOutcome
	unmatchedByKey           map[osvPackageKey]map[string]unmatchedAdvisoryMeta
	bundle                   *OfflineBundle
}

// Incomplete reports whether OSV/bundle results cannot safely justify resolving or overwriting prior CVE findings.
func (r OSVBatchReport) Incomplete() bool {
	return r.UnconsumedPagination ||
		r.DetailCapTruncated ||
		r.DetailFetchFailed ||
		r.CoarseCollisionDiscarded ||
		r.BundleExpired ||
		r.SkippedQueryCount > 0 ||
		len(r.IncompleteKeys) > 0 ||
		(r.PackageKeyCollision && len(r.PerPackage) == 0) ||
		r.OSVErr != nil ||
		errors.Is(r.BundleErr, ErrUnsupportedBundleRangeType) ||
		(r.BundleErr != nil && !r.OSVEvaluated)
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

	mu                   sync.RWMutex
	cache                lruTTLCache[osvPackageKey, []Vulnerability]
	cacheFlags           map[osvPackageKey]osvCacheFlags
	pkgVulnIDs           lruTTLCache[osvPackageKey, []string]
	pkgVulnIDSet         map[osvPackageKey]map[string]struct{}
	pkgVulnPruneAt       map[osvPackageKey]int
	pkgLinkedToVuln      map[osvPackageKey]bool
	pkgKeysByVuln        map[string]map[osvPackageKey]struct{}
	activePkgVulnIDs     map[osvPackageKey]map[string]int
	uncachedHistoryOrder *list.List
	uncachedHistoryElems map[osvPackageKey]*list.Element
	pkgEpochs            keyEpochTracker[osvPackageKey]
	advisoryCache        lruTTLCache[string, models.TriageAdvisory]
	rawDetails           lruTTLCache[string, osvVuln]
	detailRefreshSeq     lruTTLCache[string, detailRefreshStamp]
	activeRefreshSeqs    map[uint64]int
	activeOrdinarySeqs   map[uint64]int
	nextDetailSeq        uint64
	nextDetailCommitSeq  uint64
	detailEpochs         keyEpochTracker[string]
	pkgInFlight          map[osvPackageKey]*osvBatchFlight
	detailFlights        singleFlight[string, detailFlightResult]
	detailLimit          int
	maxCacheEntries      int
}

type detailRefreshStamp struct {
	startSeq  uint64
	commitSeq uint64
}

type refreshBatchGuard struct {
	detailClear  uint64
	detailSeq    uint64
	pkgEpochs    map[osvPackageKey]keyEpoch
	detailOwners map[string][]osvPackageKey
}

func (g *refreshBatchGuard) ownersValidLocked(c *OSVClient, detailKey string) bool {
	if g == nil {
		return true
	}
	if c.detailEpochs.clear != g.detailClear {
		return false
	}
	owners := g.detailOwners[detailKey]
	if len(owners) == 0 {
		return false
	}
	for _, k := range owners {
		if c.pkgEpochs.valid(k, g.pkgEpochs[k]) {
			return true
		}
	}
	return false
}

func (g *refreshBatchGuard) ownersValidOrdinaryLocked(c *OSVClient, detailKey string) bool {
	if g == nil {
		return true
	}
	if c.detailEpochs.clear != g.detailClear {
		return false
	}
	owners := g.detailOwners[detailKey]
	if len(owners) == 0 {
		return false
	}
	for _, k := range owners {
		if c.pkgEpochs.validOrdinary(k, g.pkgEpochs[k]) {
			return true
		}
	}
	return false
}

func (g *refreshBatchGuard) hasLiveHistoryOwnerLocked(c *OSVClient, detailKey string, isRefresh bool) bool {
	if g == nil {
		return true
	}
	if c.detailEpochs.clear != g.detailClear {
		return false
	}
	for _, k := range g.detailOwners[detailKey] {
		var valid bool
		if isRefresh {
			valid = c.pkgEpochs.valid(k, g.pkgEpochs[k])
		} else {
			valid = c.pkgEpochs.validOrdinary(k, g.pkgEpochs[k])
		}
		if !valid || c.pkgVulnIDs.entries[k] == nil {
			continue
		}
		if _, ok := c.pkgVulnIDSet[k][detailKey]; ok {
			return true
		}
	}
	return false
}

type keyEpoch struct {
	clear uint64
	seq   uint64
}

type keyEpochTracker[K comparable] struct {
	clear      uint64
	next       uint64
	epoch      map[K]uint64
	active     map[K]int
	refreshing map[K]int
}

func (t *keyEpochTracker[K]) enter(k K, bump bool) keyEpoch {
	if t.active == nil {
		t.active = make(map[K]int)
	}
	if bump {
		if t.epoch == nil {
			t.epoch = make(map[K]uint64)
		}
		if t.refreshing == nil {
			t.refreshing = make(map[K]int)
		}
		t.next++
		t.epoch[k] = t.next
		t.refreshing[k]++
	}
	t.active[k]++
	return keyEpoch{clear: t.clear, seq: t.epoch[k]}
}

func (t *keyEpochTracker[K]) current(k K) keyEpoch {
	return keyEpoch{clear: t.clear, seq: t.epoch[k]}
}

func (t *keyEpochTracker[K]) valid(k K, ep keyEpoch) bool {
	return t.clear == ep.clear && t.epoch[k] == ep.seq
}

func (t *keyEpochTracker[K]) validOrdinary(k K, ep keyEpoch) bool {
	return t.refreshing[k] == 0 && t.valid(k, ep)
}

func (t *keyEpochTracker[K]) leave(k K) {
	if t.active == nil {
		return
	}
	t.active[k]--
	if t.active[k] <= 0 {
		delete(t.active, k)
		delete(t.epoch, k)
		delete(t.refreshing, k)
	}
}

func (t *keyEpochTracker[K]) leaveRefresh(k K, ep keyEpoch) keyEpoch {
	if ep.clear == t.clear && t.refreshing != nil {
		t.refreshing[k]--
		if t.refreshing[k] <= 0 {
			delete(t.refreshing, k)
		}
	}
	post := ep
	if t.valid(k, ep) {
		if t.epoch == nil {
			t.epoch = make(map[K]uint64)
		}
		t.next++
		t.epoch[k] = t.next
		post = keyEpoch{clear: t.clear, seq: t.next}
	}
	t.leave(k)
	return post
}

func (t *keyEpochTracker[K]) clearAll() {
	t.clear++
	clear(t.epoch)
	clear(t.refreshing)
}

type osvCacheFlags struct {
	unconsumedPagination bool
	detailsTruncated     bool
	detailCapTruncated   bool
	unmatchedMeta        map[string]unmatchedAdvisoryMeta
}

type detailFlightResult struct {
	vuln            osvVuln
	expires         time.Time
	ep              keyEpoch
	rawGen          uint64
	cacheable       bool
	detailCacheable bool
}

type lruTTLCache[K comparable, V any] struct {
	entries map[K]*list.Element
	order   list.List
	nextGen uint64
}
type ttlEntry[K comparable, V any] struct {
	key     K
	value   V
	expires time.Time
	gen     uint64
}

func (c *lruTTLCache[K, V]) get(key K, now time.Time) (V, bool) {
	val, _, ok := c.getWithExpiry(key, now)
	return val, ok
}

func (c *lruTTLCache[K, V]) getWithExpiry(key K, now time.Time) (V, time.Time, bool) {
	val, exp, _, ok := c.getWithExpiryGen(key, now)
	return val, exp, ok
}

func (c *lruTTLCache[K, V]) getWithExpiryGen(key K, now time.Time) (V, time.Time, uint64, bool) {
	if el := c.entries[key]; el != nil {
		entry := el.Value.(ttlEntry[K, V])
		if now.Before(entry.expires) {
			c.order.MoveToFront(el)
			return entry.value, entry.expires, entry.gen, true
		}
		delete(c.entries, key)
		c.order.Remove(el)
	}
	var zero V
	return zero, time.Time{}, 0, false
}

func (c *lruTTLCache[K, V]) hasGen(key K, gen uint64, now time.Time) bool {
	if gen == 0 {
		return false
	}
	el := c.entries[key]
	if el == nil {
		return false
	}
	entry := el.Value.(ttlEntry[K, V])
	return entry.gen == gen && now.Before(entry.expires)
}

func (c *lruTTLCache[K, V]) put(key K, val V, expires time.Time, limit int) {
	c.putEvict(key, val, expires, limit)
}

func (c *lruTTLCache[K, V]) putEvict(key K, val V, expires time.Time, limit int) (K, bool) {
	if c.entries == nil {
		c.entries = make(map[K]*list.Element)
	}
	c.nextGen++
	entry := ttlEntry[K, V]{key, val, expires, c.nextGen}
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

func (c *lruTTLCache[K, V]) delete(key K) {
	if el := c.entries[key]; el != nil {
		c.order.Remove(el)
		delete(c.entries, key)
	}
}

type osvPackageKey struct {
	ecosystem string
	name      string
	version   string
}

type osvPackageResult struct {
	vulns                []Vulnerability
	unmatchedMeta        map[string]unmatchedAdvisoryMeta
	err                  error
	skipped              bool
	unconsumedPagination bool
	detailsTruncated     bool
	detailCapTruncated   bool
	detailFetchFailed    bool
	comparatorFailed     bool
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
	done     chan struct{}
	waiters  int
	cancel   context.CancelFunc
	cleanups []func()
	meta     any
	val      V
	err      error
}

type singleFlight[K comparable, V any] struct {
	mu    sync.Mutex
	calls map[K]*singleFlightCall[V]
}

func (g *singleFlight[K, V]) startOrJoin(ctx context.Context, key K, fn func(context.Context) (V, error)) (*singleFlightCall[V], error) {
	return g.startOrJoinWithAttach(ctx, key, func(ctx context.Context, _ *singleFlightCall[V]) (V, error) {
		return fn(ctx)
	}, nil)
}

func (g *singleFlight[K, V]) startOrJoinWithAttach(ctx context.Context, key K, fn func(context.Context, *singleFlightCall[V]) (V, error), onAttach func(*singleFlightCall[V], bool) func()) (*singleFlightCall[V], error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[K]*singleFlightCall[V])
	}
	call, ok := g.calls[key]
	if ok {
		call.waiters++
		if onAttach != nil {
			if cleanup := onAttach(call, false); cleanup != nil {
				call.cleanups = append(call.cleanups, cleanup)
			}
		}
	} else {
		flightCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		call = &singleFlightCall[V]{done: make(chan struct{}), waiters: 1, cancel: cancel}
		if onAttach != nil {
			if cleanup := onAttach(call, true); cleanup != nil {
				call.cleanups = append(call.cleanups, cleanup)
			}
		}
		g.calls[key] = call
		go func() {
			defer func() {
				g.mu.Lock()
				if g.calls[key] == call {
					delete(g.calls, key)
				}
				cleanups := call.cleanups
				call.cleanups = nil
				g.mu.Unlock()
				for _, cleanup := range cleanups {
					cleanup()
				}
				call.cancel()
				close(call.done)
			}()
			call.val, call.err = fn(flightCtx, call)
		}()
	}
	g.mu.Unlock()
	return call, nil
}

func (g *singleFlight[K, V]) wait(ctx context.Context, key K, call *singleFlightCall[V]) (val V, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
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

func (g *singleFlight[K, V]) do(ctx context.Context, key K, fn func(context.Context) (V, error)) (val V, err error) {
	call, err := g.startOrJoin(ctx, key, fn)
	if err != nil {
		return val, err
	}
	return g.wait(ctx, key, call)
}

func (g *singleFlight[K, V]) detach(key K) {
	g.mu.Lock()
	delete(g.calls, key)
	g.mu.Unlock()
}

func (g *singleFlight[K, V]) detachAll() {
	g.mu.Lock()
	clear(g.calls)
	g.mu.Unlock()
}

type osvQuery struct {
	key       osvPackageKey
	pkg       models.PackageInfo
	ecosystem string
}

// OSVQueryEligible reports whether a package is sent to OSV rather than filtered as meta/third-party.
func OSVQueryEligible(pkg models.PackageInfo) bool {
	return osvQueryEligible(pkg)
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
	Limit        string `json:"limit"`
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
			cloned.ForceAttemptHTTP2 = true
			cloned.MaxIdleConnsPerHost = max(cloned.MaxIdleConnsPerHost, osvDetailWorkers)
			cloned.MaxConnsPerHost = max(cloned.MaxConnsPerHost, osvDetailWorkers+osvBatchWorkers)
			transport = cloned
		}
		httpClient = &http.Client{Timeout: osvRequestTimeout, Transport: transport}
	} else {
		cp := *httpClient
		if cp.Timeout == 0 {
			cp.Timeout = osvRequestTimeout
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
	if bundle != nil && bundle.byPackage == nil && len(bundle.Advisories) > 0 {
		copyBundle := *bundle
		copyBundle.index()
		bundle = &copyBundle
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
	c.bundleGen++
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
	c.pkgVulnIDs = lruTTLCache[osvPackageKey, []string]{}
	c.pkgVulnIDSet = nil
	c.pkgVulnPruneAt = nil
	c.pkgLinkedToVuln = nil
	c.pkgKeysByVuln = nil
	c.activePkgVulnIDs = nil
	c.uncachedHistoryOrder = nil
	c.uncachedHistoryElems = nil
	c.pkgEpochs.clearAll()
	clear(c.pkgInFlight)
	c.advisoryCache = lruTTLCache[string, models.TriageAdvisory]{}
	c.rawDetails = lruTTLCache[string, osvVuln]{}
	c.detailRefreshSeq = lruTTLCache[string, detailRefreshStamp]{}
	c.detailEpochs.clearAll()
	c.detailFlights.detachAll()
	c.mu.Unlock()
}

func (c *OSVClient) offlineConfig() (*OfflineBundle, uint64, bool, bool) {
	if c == nil {
		return nil, 0, false, false
	}
	for {
		c.mu.RLock()
		bundle, bundleGen, airgap, valid := c.bundle, c.bundleGen, c.airgap, c.bundleValid
		c.mu.RUnlock()
		if bundle == nil || valid == nil {
			return bundle, bundleGen, airgap, false
		}
		ok := valid()
		c.mu.RLock()
		unchanged := c.bundleGen == bundleGen && c.bundle == bundle && c.airgap == airgap
		c.mu.RUnlock()
		if unchanged {
			if !ok {
				return nil, bundleGen, airgap, true
			}
			return bundle, bundleGen, airgap, false
		}
	}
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

// RefreshBatchReport bypasses cached TTL entries and returns the lossless completeness report.
func (c *OSVClient) RefreshBatchReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, OSVBatchReport, error) {
	return c.queryBatchWithReport(ctx, pkgs, true)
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

	var bundleOutcomes []OSVPackageAdvisoryOutcome
	bundleSucceeded := false
	bundle, bundleGen, airgap, expired := c.offlineConfig()
	if bundle != nil {
		_, outcomes, _, err := bundle.queryBatchReportWithCache(ctx, pkgs, offlineBundleMatchCacheFromContext(ctx), bundleGen)
		bundleOutcomes = outcomes
		if err == nil {
			bundleSucceeded = true
		} else if airgap || errors.Is(err, ErrUnsupportedBundleRangeType) {
			mergeBundleAndOSVResultsIntoOut(nil, pkgs, bundleOutcomes, nil, nil, out)
			return out, err
		}
	}
	var activeBundle *OfflineBundle
	if bundleSucceeded {
		activeBundle = bundle
	}
	if airgap {
		if expired {
			return out, fmt.Errorf("offline advisory bundle is expired")
		}
		mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, nil, nil, out)
		return out, nil
	}
	if err := ctx.Err(); err != nil {
		mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, nil, nil, out)
		return out, err
	}

	if refresh {
		queries := osvQueries(pkgs)
		results, batchErr := c.executeBatchMisses(ctx, queries, true, nil)
		var osvResults map[osvPackageKey]osvPackageResult
		for _, q := range queries {
			res := results[q.key]
			if res.err != nil && batchErr == nil {
				batchErr = res.err
			}
			if res.err == nil && !res.skipped && (len(res.vulns) > 0 || len(res.unmatchedMeta) > 0) {
				if osvResults == nil {
					osvResults = make(map[osvPackageKey]osvPackageResult, len(queries))
				}
				osvResults[q.key] = res
			}
		}
		mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, queries, osvResults, out)
		return out, batchErr
	}

	allQueries := osvQueries(pkgs)
	pending := allQueries
	var osvResults map[osvPackageKey]osvPackageResult
	recordQueryResult := func(q osvQuery, res osvPackageResult) {
		if res.err != nil || res.skipped {
			return
		}
		if osvResults == nil {
			osvResults = make(map[osvPackageKey]osvPackageResult, len(allQueries))
		}
		if prev, ok := osvResults[q.key]; ok {
			res.vulns = mergeVulnerabilitiesForEcosystem(q.ecosystem, prev.vulns, res.vulns)
			res.unmatchedMeta = mergeUnmatchedMeta(prev.unmatchedMeta, res.unmatchedMeta)
		} else {
			res.vulns = cloneVulnerabilities(res.vulns)
			res.unmatchedMeta = cloneUnmatchedMeta(res.unmatchedMeta)
		}
		osvResults[q.key] = res
	}
	var batchErr error
	for attempt := 0; len(pending) > 0; attempt++ {
		now := time.Now()
		if attempt > 0 {
			// Foreign batch skipped these chunks; check cache then run directly without rejoining another batch.
			misses := make([]osvQuery, 0, len(pending))
			c.mu.Lock()
			for _, q := range pending {
				if cached, flags, ok := c.getCachedLocked(q.key, now); ok {
					recordQueryResult(q, osvPackageResult{vulns: cached, unmatchedMeta: flags.unmatchedMeta})
					continue
				}
				misses = append(misses, q)
			}
			c.mu.Unlock()
			if len(misses) == 0 {
				break
			}
			directResults, directErr := c.executeBatchMisses(ctx, misses, false, nil)
			if directErr != nil && batchErr == nil {
				batchErr = directErr
			}
			for _, q := range misses {
				if directResults == nil {
					continue
				}
				res := directResults[q.key]
				if res.err != nil && batchErr == nil {
					batchErr = res.err
				}
				recordQueryResult(q, res)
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
		var prePkgEpochs map[osvPackageKey]keyEpoch

		c.mu.Lock()
		for _, q := range pending {
			outKey := pkgKey(q.pkg)
			if cached, flags, ok := c.getCachedLocked(q.key, now); ok {
				recordQueryResult(q, osvPackageResult{vulns: cached, unmatchedMeta: flags.unmatchedMeta})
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
			prePkgEpochs = make(map[osvPackageKey]keyEpoch, len(keys))
			for _, k := range keys {
				// Do not publish ordinary flights started during an active refresh into pkgInFlight.
				if c.pkgEpochs.refreshing[k] == 0 {
					c.pkgInFlight[k] = myFlight
				}
				prePkgEpochs[k] = c.pkgEpochs.enter(k, false)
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
						c.pkgEpochs.leave(k)
					}
					c.mu.Unlock()
					myFlight.cancel()
					close(myFlight.done)
				}()
				myFlight.results, myFlight.batchErr = c.executeBatchMisses(flightCtx, misses, false, prePkgEpochs)
			}()
		}
		if err := c.waitFlights(ctx, watched); err != nil {
			for _, entry := range ordered {
				if entry.flight == nil {
					continue
				}
				select {
				case <-entry.flight.done:
				default:
					continue
				}
				if entry.flight.results == nil {
					continue
				}
				res := entry.flight.results[entry.cacheKey]
				recordQueryResult(entry.query, res)
			}
			mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, allQueries, osvResults, out)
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
			recordQueryResult(entry.query, res)
		}
		if myFlight != nil && myFlight.batchErr != nil && batchErr == nil {
			batchErr = myFlight.batchErr
		}
		pending = skippedForeign
	}
	mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, allQueries, osvResults, out)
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

	markIncompleteKey := func(q osvQuery) {
		if report.IncompleteKeys == nil {
			report.IncompleteKeys = make(map[string]bool)
		}
		report.IncompleteKeys[OSVPackageCacheKey(q.pkg)] = true
	}
	recordResult := func(q osvQuery, res osvPackageResult) {
		if res.unconsumedPagination {
			report.UnconsumedPagination = true
		}
		if res.detailsTruncated {
			report.DetailsTruncated = true
		}
		if res.detailCapTruncated {
			report.DetailCapTruncated = true
		}
		if res.detailFetchFailed {
			report.DetailFetchFailed = true
		}
		if res.err != nil || res.skipped || res.unconsumedPagination || res.detailCapTruncated || res.detailFetchFailed || res.comparatorFailed {
			markIncompleteKey(q)
		}
		if res.comparatorFailed {
			if report.ComparatorIncompleteKeys == nil {
				report.ComparatorIncompleteKeys = make(map[string]bool)
			}
			report.ComparatorIncompleteKeys[OSVPackageCacheKey(q.pkg)] = true
		}
		if anyIncompleteVulnerability(res.vulns) {
			report.DetailsTruncated = true
		}
		if osvResults == nil {
			osvResults = make(map[osvPackageKey]osvPackageResult)
		}
		if prev, ok := osvResults[q.key]; ok {
			res.vulns = mergeVulnerabilitiesForEcosystem(q.ecosystem, prev.vulns, res.vulns)
			res.unmatchedMeta = mergeUnmatchedMeta(prev.unmatchedMeta, res.unmatchedMeta)
		} else {
			res.vulns = cloneVulnerabilities(res.vulns)
			res.unmatchedMeta = cloneUnmatchedMeta(res.unmatchedMeta)
		}
		osvResults[q.key] = res
	}

	bundle, bundleGen, airgap, expired := c.offlineConfig()
	report.BundleExpired = expired
	if bundle != nil {
		report.BundleEvaluated = true
		_, outcomes, collision, bundleIncomplete, err := bundle.queryBatchReportWithCacheStatus(ctx, pkgs, offlineBundleMatchCacheFromContext(ctx), bundleGen)
		if collision {
			report.PackageKeyCollision = true
		}
		if len(bundleIncomplete) > 0 {
			if report.IncompleteKeys == nil {
				report.IncompleteKeys = make(map[string]bool, len(bundleIncomplete))
			}
			if report.ComparatorIncompleteKeys == nil {
				report.ComparatorIncompleteKeys = make(map[string]bool, len(bundleIncomplete))
			}
			for k := range bundleIncomplete {
				report.IncompleteKeys[k] = true
				report.ComparatorIncompleteKeys[k] = true
			}
		}
		bundleOutcomes = outcomes
		if err != nil {
			report.BundleErr = err
			if airgap || errors.Is(err, ErrUnsupportedBundleRangeType) {
				mergeBundleAndOSVResultsIntoOut(nil, pkgs, bundleOutcomes, nil, nil, out)
				finalizeOSVReport(&report, out, pkgs, nil, bundleOutcomes, len(bundleOutcomes) > 0, false, osvResults)
				return out, report, err
			}
		} else {
			bundleSucceeded = true
		}
	}
	var activeBundle *OfflineBundle
	if bundleSucceeded {
		activeBundle = bundle
	}
	if airgap {
		if expired {
			err := fmt.Errorf("offline advisory bundle is expired")
			return out, report, err
		}
		mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, nil, nil, out)
		finalizeOSVReport(&report, out, pkgs, activeBundle, bundleOutcomes, bundleSucceeded, osvEvaluated, osvResults)
		return out, report, nil
	}
	if err := ctx.Err(); err != nil {
		report.OSVErr = err
		mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, nil, nil, out)
		finalizeOSVReport(&report, out, pkgs, activeBundle, bundleOutcomes, len(bundleOutcomes) > 0, false, osvResults)
		return out, report, err
	}
	allQueries := osvQueries(pkgs)
	if len(allQueries) > 0 {
		report.OSVEvaluated = true
		osvEvaluated = true
		if !report.PackageKeyCollision {
			eligiblePkgs := make([]models.PackageInfo, 0, len(pkgs))
			for _, pkg := range pkgs {
				if osvQueryEligible(pkg) {
					eligiblePkgs = append(eligiblePkgs, pkg)
				}
			}
			report.PackageKeyCollision = detectPackageKeyCollision(eligiblePkgs)
		}
	}

	if refresh {
		queries := allQueries
		results, batchErr := c.executeBatchMisses(ctx, queries, true, nil)
		skipped := 0
		for _, q := range queries {
			if results == nil {
				skipped++
				markIncompleteKey(q)
				continue
			}
			res := results[q.key]
			if res.err != nil && batchErr == nil {
				batchErr = res.err
			}
			if res.skipped {
				skipped++
			}
			recordResult(q, res)
		}
		report.SkippedQueryCount = skipped
		report.OSVErr = batchErr
		mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, queries, osvResults, out)
		finalizeOSVReport(&report, out, pkgs, activeBundle, bundleOutcomes, bundleSucceeded, osvEvaluated, osvResults)
		return out, report, batchErr
	}

	pending := allQueries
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
						unmatchedMeta:        flags.unmatchedMeta,
						unconsumedPagination: flags.unconsumedPagination,
						detailsTruncated:     flags.detailsTruncated,
						detailCapTruncated:   flags.detailCapTruncated,
					}
					recordResult(q, res)
					markResolved(q)
					continue
				}
				misses = append(misses, q)
			}
			c.mu.Unlock()
			if len(misses) == 0 {
				break
			}
			directResults, directErr := c.executeBatchMisses(ctx, misses, false, nil)
			if directErr != nil && batchErr == nil {
				batchErr = directErr
			}
			for _, q := range misses {
				if directResults == nil {
					markSkipped(q)
					markIncompleteKey(q)
					continue
				}
				res := directResults[q.key]
				if res.err != nil && batchErr == nil {
					batchErr = res.err
				}
				recordResult(q, res)
				if res.skipped || res.err != nil {
					markSkipped(q)
				} else {
					markResolved(q)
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
		var prePkgEpochs map[osvPackageKey]keyEpoch

		c.mu.Lock()
		for _, q := range pending {
			outKey := pkgKey(q.pkg)
			if cached, flags, ok := c.getCachedLocked(q.key, now); ok {
				res := osvPackageResult{
					vulns:                cached,
					unmatchedMeta:        flags.unmatchedMeta,
					unconsumedPagination: flags.unconsumedPagination,
					detailsTruncated:     flags.detailsTruncated,
					detailCapTruncated:   flags.detailCapTruncated,
				}
				recordResult(q, res)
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
			prePkgEpochs = make(map[osvPackageKey]keyEpoch, len(keys))
			for _, k := range keys {
				// Do not publish ordinary flights started during an active refresh into pkgInFlight.
				if c.pkgEpochs.refreshing[k] == 0 {
					c.pkgInFlight[k] = myFlight
				}
				prePkgEpochs[k] = c.pkgEpochs.enter(k, false)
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
						c.pkgEpochs.leave(k)
					}
					c.mu.Unlock()
					myFlight.cancel()
					close(myFlight.done)
				}()
				myFlight.results, myFlight.batchErr = c.executeBatchMisses(flightCtx, misses, false, prePkgEpochs)
			}()
		}
		if err := c.waitFlights(ctx, watched); err != nil {
			for _, entry := range ordered {
				if entry.flight == nil {
					markIncompleteKey(entry.query)
					continue
				}
				select {
				case <-entry.flight.done:
				default:
					markIncompleteKey(entry.query)
					continue
				}
				if entry.flight.results == nil {
					markIncompleteKey(entry.query)
					continue
				}
				res := entry.flight.results[entry.cacheKey]
				if res.err != nil || res.skipped {
					markIncompleteKey(entry.query)
					continue
				}
				recordResult(entry.query, res)
			}
			report.OSVErr = err
			mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, allQueries, osvResults, out)
			finalizeOSVReport(&report, out, pkgs, activeBundle, bundleOutcomes, len(bundleOutcomes) > 0, len(osvResults) > 0, osvResults)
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
		}
		if myFlight != nil && myFlight.batchErr != nil && batchErr == nil {
			batchErr = myFlight.batchErr
		}
		pending = skippedForeign
	}
	report.SkippedQueryCount = len(skippedQueries)
	report.OSVErr = batchErr
	mergeBundleAndOSVResultsIntoOut(activeBundle, pkgs, bundleOutcomes, allQueries, osvResults, out)
	finalizeOSVReport(&report, out, pkgs, activeBundle, bundleOutcomes, bundleSucceeded, osvEvaluated, osvResults)
	return out, report, batchErr
}

type vulnSliceBuilder struct {
	vulns          []Vulnerability
	ecoByIdx       []string
	fixVariedByIdx []bool
	indexByID      map[string]int
	aliasSeenByIdx map[int]map[string]struct{}
}

func newVulnSliceBuilder(capHint int) *vulnSliceBuilder {
	return &vulnSliceBuilder{
		vulns:          make([]Vulnerability, 0, capHint),
		ecoByIdx:       make([]string, 0, capHint),
		fixVariedByIdx: make([]bool, 0, capHint),
		indexByID:      make(map[string]int, capHint),
	}
}

func (b *vulnSliceBuilder) addOne(ecosystem string, v Vulnerability) {
	incEco := pkgversion.NormalizeEcosystem(ecosystem)
	canonID := strings.ToUpper(strings.TrimSpace(v.ID))
	if canonID != "" {
		if idx, ok := b.indexByID[canonID]; ok {
			existing := &b.vulns[idx]
			if existing.ID == "" || (v.ID != "" && v.ID < existing.ID) {
				existing.ID = v.ID
			}
			if existing.Summary == "" || (v.Summary != "" && v.Summary < existing.Summary) {
				existing.Summary = v.Summary
			}
			if shouldUpgradeVulnerabilitySeverity(existing.Severity, existing.severityDefaulted, v.Severity, v.severityDefaulted) {
				existing.Severity = v.Severity
				existing.severityDefaulted = v.severityDefaulted
			} else if existing.severityDefaulted == v.severityDefaulted &&
				v.Severity != "" &&
				models.SeverityRank(v.Severity) == models.SeverityRank(existing.Severity) &&
				v.Severity < existing.Severity {
				existing.Severity = v.Severity
			}
			if existing.FixUnknown || v.FixUnknown || existing.Fixed != v.Fixed {
				b.fixVariedByIdx[idx] = true
			}
			prevEco := b.ecoByIdx[idx]
			if prevEco == "*" || (prevEco != "" && incEco != "" && prevEco != incEco) {
				b.ecoByIdx[idx] = "*"
				existing.affectedRanges = nil
				existing.peerRangesByPkg = nil
				existing.matchedVersion = ""
				if b.fixVariedByIdx[idx] {
					existing.Fixed = ""
					existing.FixUnknown = true
				}
			} else {
				effectiveEco := ecosystem
				if prevEco == "" && incEco != "" {
					b.ecoByIdx[idx] = incEco
				} else if effectiveEco == "" {
					effectiveEco = prevEco
				}
				existing.Fixed, existing.FixUnknown, existing.affectedRanges, existing.peerRangesByPkg, existing.matchedVersion, existing.aliasMatched = reconcileVulnerabilityWithRanges(effectiveEco, *existing, v)
			}
			if len(existing.Aliases) > 0 || len(v.Aliases) > 0 {
				if b.aliasSeenByIdx == nil {
					b.aliasSeenByIdx = make(map[int]map[string]struct{})
				}
				seen := b.aliasSeenByIdx[idx]
				if seen == nil {
					seen = make(map[string]struct{}, len(existing.Aliases)+len(v.Aliases))
					dedup := make([]string, 0, len(existing.Aliases)+len(v.Aliases))
					for _, al := range existing.Aliases {
						if trimmed := strings.TrimSpace(al); trimmed != "" {
							if _, dup := seen[trimmed]; !dup {
								seen[trimmed] = struct{}{}
								dedup = append(dedup, trimmed)
							}
						}
					}
					existing.Aliases = dedup
					b.aliasSeenByIdx[idx] = seen
				}
				for _, al := range v.Aliases {
					if trimmed := strings.TrimSpace(al); trimmed != "" {
						if _, dup := seen[trimmed]; !dup {
							seen[trimmed] = struct{}{}
							existing.Aliases = append(existing.Aliases, trimmed)
						}
					}
				}
			}
			return
		}
		b.indexByID[canonID] = len(b.vulns)
	}
	b.vulns = append(b.vulns, cloneVulnerability(v))
	b.ecoByIdx = append(b.ecoByIdx, incEco)
	b.fixVariedByIdx = append(b.fixVariedByIdx, v.FixUnknown)
}

func (b *vulnSliceBuilder) addAll(ecosystem string, incoming []Vulnerability) {
	for _, v := range incoming {
		b.addOne(ecosystem, v)
	}
}

func (b *vulnSliceBuilder) finish() []Vulnerability {
	for idx := range b.aliasSeenByIdx {
		if len(b.vulns[idx].Aliases) > 1 {
			sort.Strings(b.vulns[idx].Aliases)
		}
	}
	return b.vulns
}

type vulnMapAccumulator struct {
	out   map[string][]Vulnerability
	byKey map[string]*vulnSliceBuilder
	order []string
}

func newVulnMapAccumulator(out map[string][]Vulnerability) *vulnMapAccumulator {
	return &vulnMapAccumulator{out: out}
}

func (a *vulnMapAccumulator) add(outKey, ecosystem string, incoming []Vulnerability) {
	if len(incoming) == 0 {
		return
	}
	if a.byKey == nil {
		a.byKey = make(map[string]*vulnSliceBuilder)
	}
	b := a.byKey[outKey]
	if b == nil {
		existing := a.out[outKey]
		b = newVulnSliceBuilder(len(existing) + len(incoming))
		if len(existing) > 0 {
			b.addAll("", existing)
		}
		a.byKey[outKey] = b
		a.order = append(a.order, outKey)
	}
	b.addAll(ecosystem, incoming)
}

func (a *vulnMapAccumulator) flush() {
	for _, outKey := range a.order {
		a.out[outKey] = a.byKey[outKey].finish()
	}
}

func osvCanonUnmatchedKey(eco, name, version string) osvPackageKey {
	normEco := ""
	if strings.TrimSpace(eco) != "" {
		normEco = normalizeEcosystem(eco)
	}
	return osvPackageKey{
		ecosystem: strings.ToLower(strings.TrimSpace(normEco)),
		name:      name,
		version:   canonicalVersionForCarry(version, normEco),
	}
}

func buildCanonicalUnmatchedByKey(osvResults map[osvPackageKey]osvPackageResult) map[osvPackageKey]map[string]unmatchedAdvisoryMeta {
	if len(osvResults) == 0 {
		return nil
	}
	var out map[osvPackageKey]map[string]unmatchedAdvisoryMeta
	for k, res := range osvResults {
		if res.err != nil || res.skipped || len(res.unmatchedMeta) == 0 {
			continue
		}
		ck := osvCanonUnmatchedKey(k.ecosystem, k.name, k.version)
		if out == nil {
			out = make(map[osvPackageKey]map[string]unmatchedAdvisoryMeta)
		}
		out[ck] = mergeUnmatchedMeta(out[ck], res.unmatchedMeta)
	}
	return out
}

func mergeBundleAndOSVResultsIntoOut(bundle *OfflineBundle, pkgs []models.PackageInfo, bundleOutcomes []OSVPackageAdvisoryOutcome, queries []osvQuery, osvResults map[osvPackageKey]osvPackageResult, out map[string][]Vulnerability) {
	acc := newVulnMapAccumulator(out)
	unmatchedByCanon := buildCanonicalUnmatchedByKey(osvResults)
	var eligibleTuples map[string]bool
	if len(bundleOutcomes) > 0 && len(unmatchedByCanon) > 0 {
		eligibleTuples = make(map[string]bool, len(pkgs))
		for _, pkg := range pkgs {
			if osvQueryEligible(pkg) {
				eligibleTuples[osvTupleKey(osvEcosystem(pkg), pkg.Name, pkg.Version, pkg.Arch)] = true
			}
		}
	}
	for _, oc := range bundleOutcomes {
		if len(oc.Vulns) == 0 {
			continue
		}
		vulns := oc.Vulns
		if eligibleTuples != nil && eligibleTuples[osvTupleKey(oc.Ecosystem, oc.Name, oc.Version, oc.Arch)] {
			if um := unmatchedByCanon[osvCanonUnmatchedKey(oc.Ecosystem, oc.Name, oc.Version)]; len(um) > 0 {
				vulns = applyExtraMetaToVulnerabilities(oc.Ecosystem, vulns, func(canonID string, _ bool) unmatchedAdvisoryMeta {
					return um[canonID]
				})
			}
		}
		acc.add(oc.Name+"@"+oc.Version, oc.Ecosystem, vulns)
	}
	for _, q := range queries {
		res, ok := osvResults[q.key]
		if !ok || res.err != nil || res.skipped || len(res.vulns) == 0 {
			continue
		}
		vulns := res.vulns
		if bundle != nil {
			vulns = applyExtraMetaToVulnerabilities(q.ecosystem, vulns, func(canonID string, aliasMatched bool) unmatchedAdvisoryMeta {
				return bundle.extraMetaForAdvisory(canonID, q.pkg, aliasMatched)
			})
		}
		if len(unmatchedByCanon) > 0 {
			if um := unmatchedByCanon[osvCanonUnmatchedKey(q.ecosystem, q.pkg.Name, q.pkg.Version)]; len(um) > 0 {
				vulns = applyExtraMetaToVulnerabilities(q.ecosystem, vulns, func(canonID string, _ bool) unmatchedAdvisoryMeta {
					return um[canonID]
				})
			}
		}
		acc.add(pkgKey(q.pkg), q.ecosystem, vulns)
	}
	acc.flush()
}

func shouldUpgradeVulnerabilitySeverity(curSev models.Severity, curDefaulted bool, candSev models.Severity, candDefaulted bool) bool {
	if candSev == "" {
		return false
	}
	if curSev == "" {
		return true
	}
	if curDefaulted && !candDefaulted {
		return true
	}
	if !curDefaulted && candDefaulted {
		return false
	}
	return models.SeverityRank(candSev) > models.SeverityRank(curSev)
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

func (c *OSVClient) executeBatchMisses(ctx context.Context, misses []osvQuery, bypassDetailCache bool, prePkgEpochs map[osvPackageKey]keyEpoch) (map[osvPackageKey]osvPackageResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pkgEpochs := prePkgEpochs
	var startDetailClear uint64
	var refreshDetailSeq uint64
	var startCommitSeq uint64
	if pkgEpochs == nil {
		pkgEpochs = make(map[osvPackageKey]keyEpoch, len(misses))
		c.mu.Lock()
		startDetailClear = c.detailEpochs.clear
		startCommitSeq = c.nextDetailCommitSeq
		if bypassDetailCache {
			c.nextDetailSeq++
			refreshDetailSeq = c.nextDetailSeq
			c.enterActiveSeqLocked(true, refreshDetailSeq)
		} else {
			refreshDetailSeq = c.nextDetailSeq
			c.enterActiveSeqLocked(false, startCommitSeq)
		}
		startNow := time.Now()
		var staleDetailIDs []string
		if bypassDetailCache {
			seenStaleID := make(map[string]struct{})
			addStale := func(canonID string) {
				if _, dup := seenStaleID[canonID]; !dup {
					seenStaleID[canonID] = struct{}{}
					staleDetailIDs = append(staleDetailIDs, canonID)
				}
			}
			for _, q := range misses {
				if ids, ok := c.getPkgVulnIDsLocked(q.key, startNow); ok {
					for _, canonID := range ids {
						addStale(canonID)
					}
				}
				for canonID := range c.activePkgVulnIDs[q.key] {
					addStale(canonID)
				}
			}
		}
		for _, q := range misses {
			pkgEpochs[q.key] = c.pkgEpochs.enter(q.key, bypassDetailCache)
			if bypassDetailCache {
				delete(c.pkgInFlight, q.key)
				c.deleteCacheLocked(q.key)
			}
		}
		for _, canonID := range staleDetailIDs {
			if curStamp := c.detailRefreshStampLocked(canonID, startNow); curStamp.startSeq > refreshDetailSeq {
				continue
			}
			c.nextDetailCommitSeq++
			c.putDetailRefreshStampLocked(canonID, detailRefreshStamp{startSeq: refreshDetailSeq, commitSeq: c.nextDetailCommitSeq}, startNow.Add(osvCacheTTL))
			ep := c.detailEpochs.enter(canonID, true)
			c.detailFlights.detach(canonID)
			c.rawDetails.delete(canonID)
			c.advisoryCache.delete(canonID)
			c.evictPackagesReferencingVulnLocked(canonID)
			c.detailEpochs.leaveRefresh(canonID, ep)
		}
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			for _, q := range misses {
				if bypassDetailCache {
					if c.pkgEpochs.valid(q.key, pkgEpochs[q.key]) {
						delete(c.pkgInFlight, q.key)
					}
					c.pkgEpochs.leaveRefresh(q.key, pkgEpochs[q.key])
				} else {
					c.pkgEpochs.leave(q.key)
				}
			}
			if bypassDetailCache {
				c.leaveActiveSeqLocked(true, refreshDetailSeq)
			} else {
				c.leaveActiveSeqLocked(false, startCommitSeq)
			}
			c.mu.Unlock()
		}()
	} else {
		c.mu.Lock()
		startDetailClear = c.detailEpochs.clear
		refreshDetailSeq = c.nextDetailSeq
		startCommitSeq = c.nextDetailCommitSeq
		c.enterActiveSeqLocked(false, startCommitSeq)
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			c.leaveActiveSeqLocked(false, startCommitSeq)
			c.mu.Unlock()
		}()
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

	type unfetchedRefreshEntry struct {
		keys    []osvPackageKey
		keySeen map[osvPackageKey]struct{}
		canonID string
	}
	var candidateIDs []string
	detailSeen := make(map[string]string)
	detailOwners := make(map[string][]osvPackageKey)
	detailOwnerSeen := make(map[string]map[osvPackageKey]struct{})
	addDetailOwner := func(canonID string, qKey osvPackageKey) {
		seen := detailOwnerSeen[canonID]
		if seen == nil {
			seen = make(map[osvPackageKey]struct{}, 1)
			detailOwnerSeen[canonID] = seen
		}
		if _, dup := seen[qKey]; dup {
			return
		}
		seen[qKey] = struct{}{}
		detailOwners[canonID] = append(detailOwners[canonID], qKey)
	}
	truncatedDetailIDs := make(map[string]struct{})
	var unfetchedRefreshes map[string]unfetchedRefreshEntry
	addUnfetchedRefresh := func(canonID string, qKey osvPackageKey) {
		if unfetchedRefreshes == nil {
			unfetchedRefreshes = make(map[string]unfetchedRefreshEntry)
		}
		entry := unfetchedRefreshes[canonID]
		entry.canonID = canonID
		if entry.keySeen == nil {
			entry.keySeen = make(map[osvPackageKey]struct{}, 1)
		}
		if _, dup := entry.keySeen[qKey]; !dup {
			entry.keySeen[qKey] = struct{}{}
			entry.keys = append(entry.keys, qKey)
		}
		unfetchedRefreshes[canonID] = entry
	}
	for i := range results {
		if results[i].err != nil || results[i].vulns == nil {
			continue
		}
		for queryIdx, list := range results[i].vulns {
			var qKey osvPackageKey
			if queryIdx < len(results[i].queries) {
				qKey = results[i].queries[queryIdx].key
			}
			for _, v := range list {
				if strings.TrimSpace(v.ID) == "" {
					continue
				}
				canonID := strings.ToUpper(strings.TrimSpace(v.ID))
				if !osvMinimal(v) {
					if bypassDetailCache {
						addUnfetchedRefresh(canonID, qKey)
					}
					continue
				}
				if prevID, ok := detailSeen[canonID]; !ok {
					candidateIDs = append(candidateIDs, canonID)
					detailSeen[canonID] = v.ID
				} else if v.ID < prevID {
					detailSeen[canonID] = v.ID
				}
				addDetailOwner(canonID, qKey)
			}
		}
	}

	guard := &refreshBatchGuard{
		detailClear:  startDetailClear,
		detailSeq:    refreshDetailSeq,
		pkgEpochs:    pkgEpochs,
		detailOwners: detailOwners,
	}
	pkgValid := func(key osvPackageKey) bool {
		if bypassDetailCache {
			return c.pkgEpochs.valid(key, pkgEpochs[key])
		}
		return c.pkgEpochs.validOrdinary(key, pkgEpochs[key])
	}
	var fetchIDs []string
	var cachedDetails map[string]detailFlightResult
	c.mu.Lock()
	now := time.Now()
	limit := c.detailFetchLimitLocked()
	if len(candidateIDs) > 0 {
		fetchIDs = make([]string, 0, min(len(candidateIDs), limit))
		heldDetailKeys := make([]string, 0, len(candidateIDs))
		ownerHistoryIDs := make(map[osvPackageKey][]string)
		for _, canonID := range candidateIDs {
			var vuln osvVuln
			var expires time.Time
			var cached bool
			if bypassDetailCache {
				if !guard.ownersValidLocked(c, canonID) || c.detailRefreshStampLocked(canonID, now).startSeq > refreshDetailSeq {
					continue
				}
			} else {
				if !guard.ownersValidOrdinaryLocked(c, canonID) {
					continue
				}
				vuln, expires, cached = c.rawDetails.getWithExpiry(canonID, now)
			}
			if !cached && len(fetchIDs) >= limit {
				delete(detailSeen, canonID)
				truncatedDetailIDs[canonID] = struct{}{}
				if bypassDetailCache {
					for _, ownerKey := range detailOwners[canonID] {
						addUnfetchedRefresh(canonID, ownerKey)
					}
				}
				continue
			}
			ep := c.detailEpochs.enter(canonID, false)
			heldDetailKeys = append(heldDetailKeys, canonID)
			id := detailSeen[canonID]
			if cached {
				if cachedDetails == nil {
					cachedDetails = make(map[string]detailFlightResult)
				}
				cachedDetails[id] = detailFlightResult{vuln: vuln, expires: expires, ep: ep, cacheable: c.detailEpochs.validOrdinary(canonID, ep)}
			} else {
				fetchIDs = append(fetchIDs, id)
			}
			for _, ownerKey := range detailOwners[canonID] {
				if pkgValid(ownerKey) {
					ownerHistoryIDs[ownerKey] = append(ownerHistoryIDs[ownerKey], canonID)
				}
			}
		}
		histExp := now.Add(osvCacheTTL)
		type activePkgVulnRef struct {
			key     osvPackageKey
			canonID string
		}
		activeGen := c.detailEpochs.clear
		var heldActiveOwners []activePkgVulnRef
		for ownerKey, ids := range ownerHistoryIDs {
			c.recordPkgVulnIDsBatchLocked(ownerKey, ids, histExp)
			if c.detailEpochs.clear != startDetailClear {
				continue
			}
			if c.activePkgVulnIDs == nil {
				c.activePkgVulnIDs = make(map[osvPackageKey]map[string]int)
			}
			activeIDs := c.activePkgVulnIDs[ownerKey]
			if activeIDs == nil {
				activeIDs = make(map[string]int, len(ids))
				c.activePkgVulnIDs[ownerKey] = activeIDs
			}
			for _, canonID := range ids {
				activeIDs[canonID]++
				heldActiveOwners = append(heldActiveOwners, activePkgVulnRef{key: ownerKey, canonID: canonID})
			}
		}
		defer func() {
			c.mu.Lock()
			if c.detailEpochs.clear == activeGen {
				for _, ref := range heldActiveOwners {
					if activeIDs := c.activePkgVulnIDs[ref.key]; activeIDs != nil {
						if activeIDs[ref.canonID] <= 1 {
							delete(activeIDs, ref.canonID)
						} else {
							activeIDs[ref.canonID]--
						}
						if len(activeIDs) == 0 {
							delete(c.activePkgVulnIDs, ref.key)
						}
					}
				}
			}
			for _, canonID := range heldDetailKeys {
				c.detailEpochs.leave(canonID)
			}
			c.mu.Unlock()
		}()
	}
	c.mu.Unlock()
	details := c.fetchDetailsInternal(ctx, fetchIDs, bypassDetailCache, guard)
	if cachedDetails != nil {
		maps.Copy(cachedDetails, details)
		details = cachedDetails
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type usedDetailEpoch struct {
		id string
		ep keyEpoch
	}
	type cacheUpdate struct {
		key           osvPackageKey
		value         []Vulnerability
		expires       time.Time
		flags         osvCacheFlags
		usedDetails   []usedDetailEpoch
		usedInlineIDs []string
		referencedIDs []string
	}
	packageResults := make(map[osvPackageKey]osvPackageResult, len(misses))
	updates := make([]cacheUpdate, 0, len(misses))
	var evictKeys []osvPackageKey
	for i := range results {
		chunk := results[i]
		if chunk.err != nil {
			for _, query := range chunk.queries {
				packageResults[query.key] = osvPackageResult{err: chunk.err}
				evictKeys = append(evictKeys, query.key)
			}
			continue
		}
		if chunk.vulns == nil {
			for _, query := range chunk.queries {
				packageResults[query.key] = osvPackageResult{skipped: true}
				evictKeys = append(evictKeys, query.key)
			}
			continue
		}
		for queryIdx, query := range chunk.queries {
			key := query.key
			failedDetail := false
			staleDetail := false
			comparatorFailed := false
			var usedDetails []usedDetailEpoch
			var usedInlineIDs []string
			var referencedIDs []string
			flags := osvCacheFlags{}
			if queryIdx < len(chunk.nextPageTokens) && strings.TrimSpace(chunk.nextPageTokens[queryIdx]) != "" {
				flags.unconsumedPagination = true
			}
			expires := now.Add(osvCacheTTL)
			var qb *vulnSliceBuilder
			if queryIdx < len(chunk.vulns) && len(chunk.vulns[queryIdx]) > 0 {
				rawList := chunk.vulns[queryIdx]
				qb = newVulnSliceBuilder(len(rawList))
				seenRefID := make(map[string]struct{}, len(rawList))
				var seenInlineID map[string]struct{}
				// Pre-aggregate duplicate minimal records within this single query only (deterministic ID and alias union).
				type queryMinEntry struct {
					id        string
					aliases   []string
					aliasSeen map[string]struct{}
				}
				var ownMinimal map[string]*queryMinEntry
				for _, v := range rawList {
					if strings.TrimSpace(v.ID) == "" || !osvMinimal(v) {
						continue
					}
					canonID := strings.ToUpper(strings.TrimSpace(v.ID))
					if ownMinimal == nil {
						ownMinimal = make(map[string]*queryMinEntry)
					}
					me := ownMinimal[canonID]
					if me == nil {
						me = &queryMinEntry{id: v.ID}
						ownMinimal[canonID] = me
					} else if v.ID < me.id {
						me.id = v.ID
					}
					for _, al := range v.Aliases {
						if trimmed := strings.TrimSpace(al); trimmed != "" {
							if me.aliasSeen == nil {
								me.aliasSeen = make(map[string]struct{}, len(v.Aliases))
							}
							if _, dup := me.aliasSeen[trimmed]; !dup {
								me.aliasSeen[trimmed] = struct{}{}
								me.aliases = append(me.aliases, trimmed)
							}
						}
					}
				}
				type resolvedQueryItem struct {
					v             osvVuln
					aliases       []string
					unconstrained bool
				}
				var resolvedOrder []string
				resolvedByID := make(map[string][]resolvedQueryItem, len(rawList))
				addResolved := func(canonID string, item resolvedQueryItem) {
					if _, exists := resolvedByID[canonID]; !exists {
						resolvedOrder = append(resolvedOrder, canonID)
					}
					resolvedByID[canonID] = append(resolvedByID[canonID], item)
				}
				var emittedMinimal map[string]struct{}
				for _, v := range rawList {
					if strings.TrimSpace(v.ID) == "" {
						failedDetail = true
						continue
					}
					canonID := strings.ToUpper(strings.TrimSpace(v.ID))
					if _, dup := seenRefID[canonID]; !dup {
						seenRefID[canonID] = struct{}{}
						referencedIDs = append(referencedIDs, canonID)
					}
					if osvMinimal(v) {
						if emittedMinimal == nil {
							emittedMinimal = make(map[string]struct{}, len(ownMinimal))
						}
						if _, dup := emittedMinimal[canonID]; dup {
							continue
						}
						emittedMinimal[canonID] = struct{}{}
						me := ownMinimal[canonID]
						v.ID = me.id
						var combinedAliases []string
						if fetchID, attempted := detailSeen[canonID]; attempted {
							if detail, ok := details[fetchID]; ok {
								if !detail.cacheable {
									staleDetail = true
								} else {
									usedDetails = append(usedDetails, usedDetailEpoch{id: canonID, ep: detail.ep})
								}
								if len(me.aliases) > 0 {
									if seenInlineID == nil {
										seenInlineID = make(map[string]struct{})
									}
									if _, seen := seenInlineID[canonID]; !seen {
										seenInlineID[canonID] = struct{}{}
										usedInlineIDs = append(usedInlineIDs, canonID)
									}
								}
								v = mergeOSVVuln(detail.vuln, v)
								combinedAliases = unionSortedAliases(detail.vuln.Aliases, me.aliases)
								if !detail.expires.IsZero() && detail.expires.Before(expires) {
									expires = detail.expires
								}
							} else {
								failedDetail = true
								combinedAliases = unionSortedAliases(me.aliases)
							}
						} else if _, truncated := truncatedDetailIDs[canonID]; truncated {
							flags.detailsTruncated = true
							flags.detailCapTruncated = true
							if seenInlineID == nil {
								seenInlineID = make(map[string]struct{})
							}
							if _, seen := seenInlineID[canonID]; !seen {
								seenInlineID[canonID] = struct{}{}
								usedInlineIDs = append(usedInlineIDs, canonID)
							}
							combinedAliases = unionSortedAliases(me.aliases)
						} else {
							combinedAliases = unionSortedAliases(me.aliases)
						}
						v.Aliases = combinedAliases
						addResolved(canonID, resolvedQueryItem{v: v, aliases: combinedAliases, unconstrained: len(v.Affected) == 0})
						continue
					}
					if !osvDetailPayloadValid(v.ID, v) {
						failedDetail = true
						continue
					}
					if seenInlineID == nil {
						seenInlineID = make(map[string]struct{})
					}
					if _, seen := seenInlineID[canonID]; !seen {
						seenInlineID[canonID] = struct{}{}
						usedInlineIDs = append(usedInlineIDs, canonID)
					}
					aliases := v.Aliases
					if len(aliases) > 1 {
						aliases = unionSortedAliases(aliases)
					}
					v.Aliases = aliases
					addResolved(canonID, resolvedQueryItem{v: v, aliases: aliases, unconstrained: len(v.Affected) == 0})
				}
				var unmatchedMeta map[string]unmatchedAdvisoryMeta
				recordUnmatched := func(canonID string, ranges []versionRange, peerRanges map[string][]versionRange, aliases []string, exactMatch bool) {
					if canonID == "" || (len(ranges) == 0 && len(peerRanges) == 0 && len(aliases) == 0) {
						return
					}
					if unmatchedMeta == nil {
						unmatchedMeta = make(map[string]unmatchedAdvisoryMeta)
					}
					cur := unmatchedMeta[canonID]
					cur.ranges = append(cur.ranges, ranges...)
					if len(peerRanges) > 0 {
						cur.peerRangesByPkg = mergePeerRangesByPkg(cur.peerRangesByPkg, peerRanges)
					}
					if len(aliases) > 0 {
						cur.aliases = unionSortedAliases(cur.aliases, aliases)
					}
					if exactMatch && len(ranges) > 0 {
						cur.exactMatch = true
					}
					unmatchedMeta[canonID] = cur
				}
				for _, canonID := range resolvedOrder {
					items := resolvedByID[canonID]
					if len(items) == 1 {
						it := items[0]
						fixed := ""
						fixUnknown := it.unconstrained
						var ranges []versionRange
						var peerRanges map[string][]versionRange
						if !it.unconstrained {
							matched, f, inc := matchOSVVulnChecked(it.v, query.pkg, query.ecosystem)
							fixed = f
							if inc {
								comparatorFailed = true
								fixUnknown = true
								fixed = ""
							}
							if len(it.v.Affected) == 0 {
								ranges = []versionRange{{introduced: "0", ecosystem: query.ecosystem}}
							} else {
								ranges = osvAffectedToVersionRanges(it.v.Affected, query.pkg, query.ecosystem)
								peerRanges = osvAffectedToPeerRanges(it.v.Affected, query.pkg, query.ecosystem)
							}
							if !matched {
								recordUnmatched(canonID, ranges, peerRanges, it.v.Aliases, len(ranges) > 0)
								continue
							}
						}
						vuln := vulnerabilityFromOSV(it.v, fixed)
						vuln.FixUnknown = fixUnknown
						if len(ranges) > 0 {
							vuln.affectedRanges = ranges
							vuln.matchedVersion = strings.TrimSpace(query.pkg.Version)
						}
						if len(peerRanges) > 0 {
							vuln.peerRangesByPkg = peerRanges
						}
						qb.addOne(query.ecosystem, vuln)
						continue
					}
					anyUnconstrained := false
					totalAffected := 0
					for _, it := range items {
						if it.unconstrained {
							anyUnconstrained = true
						}
						if !it.unconstrained && len(it.v.Affected) == 0 {
							totalAffected++
						} else {
							totalAffected += len(it.v.Affected)
						}
					}
					combinedAffected := make([]osvAffected, 0, totalAffected)
					for _, it := range items {
						if !it.unconstrained && len(it.v.Affected) == 0 {
							combinedAffected = append(combinedAffected, osvAffected{})
						} else {
							combinedAffected = append(combinedAffected, it.v.Affected...)
						}
					}
					fixed := ""
					fixUnknown := anyUnconstrained
					var combinedRanges []versionRange
					var combinedPeerRanges map[string][]versionRange
					if !anyUnconstrained {
						matched, f, inc := matchOSVVulnChecked(osvVuln{Affected: combinedAffected}, query.pkg, query.ecosystem)
						fixed = f
						if inc {
							comparatorFailed = true
							fixUnknown = true
							fixed = ""
						}
						combinedRanges = osvAffectedToVersionRanges(combinedAffected, query.pkg, query.ecosystem)
						combinedPeerRanges = osvAffectedToPeerRanges(combinedAffected, query.pkg, query.ecosystem)
						if !matched {
							var unmatchedAliases []string
							for _, it := range items {
								unmatchedAliases = append(unmatchedAliases, it.v.Aliases...)
							}
							recordUnmatched(canonID, combinedRanges, combinedPeerRanges, unmatchedAliases, len(combinedRanges) > 0)
							continue
						}
					}
					var merged Vulnerability
					haveMerged := false
					var aliasList []string
					for _, it := range items {
						aliasList = append(aliasList, it.v.Aliases...)
						if !it.unconstrained {
							ok, _, inc := matchOSVVulnChecked(it.v, query.pkg, query.ecosystem)
							if inc {
								comparatorFailed = true
							}
							if !ok {
								continue
							}
						}
						cand := vulnerabilityFromOSV(it.v, fixed)
						cand.FixUnknown = fixUnknown
						if !haveMerged {
							merged = cand
							haveMerged = true
							continue
						}
						if merged.ID == "" || (cand.ID != "" && cand.ID < merged.ID) {
							merged.ID = cand.ID
						}
						if merged.Summary == "" || (cand.Summary != "" && cand.Summary < merged.Summary) {
							merged.Summary = cand.Summary
						}
						if shouldUpgradeVulnerabilitySeverity(merged.Severity, merged.severityDefaulted, cand.Severity, cand.severityDefaulted) {
							merged.Severity = cand.Severity
							merged.severityDefaulted = cand.severityDefaulted
						} else if merged.severityDefaulted == cand.severityDefaulted &&
							cand.Severity != "" &&
							models.SeverityRank(cand.Severity) == models.SeverityRank(merged.Severity) &&
							cand.Severity < merged.Severity {
							merged.Severity = cand.Severity
						}
					}
					if !haveMerged {
						continue
					}
					if len(aliasList) > 0 {
						merged.Aliases = unionSortedAliases(aliasList)
					}
					if len(combinedRanges) > 0 {
						merged.affectedRanges = combinedRanges
						merged.matchedVersion = strings.TrimSpace(query.pkg.Version)
					}
					if len(combinedPeerRanges) > 0 {
						merged.peerRangesByPkg = combinedPeerRanges
					}
					qb.addOne(query.ecosystem, merged)
				}
				flags.unmatchedMeta = cloneUnmatchedMeta(unmatchedMeta)
			}
			var vulns []Vulnerability
			if qb != nil {
				vulns = qb.finish()
			} else {
				vulns = make([]Vulnerability, 0)
			}
			if anyIncompleteVulnerability(vulns) {
				flags.detailsTruncated = true
			}
			if failedDetail || flags.detailCapTruncated {
				evictKeys = append(evictKeys, key)
			} else if !staleDetail && !comparatorFailed {
				updates = append(updates, cacheUpdate{
					key:           key,
					value:         cloneVulnerabilities(vulns),
					expires:       expires,
					flags:         flags,
					usedDetails:   usedDetails,
					usedInlineIDs: usedInlineIDs,
					referencedIDs: referencedIDs,
				})
			}
			packageResults[key] = osvPackageResult{
				vulns:                vulns,
				unmatchedMeta:        flags.unmatchedMeta,
				unconsumedPagination: flags.unconsumedPagination,
				detailsTruncated:     flags.detailsTruncated,
				detailCapTruncated:   flags.detailCapTruncated,
				detailFetchFailed:    failedDetail || staleDetail,
				comparatorFailed:     comparatorFailed,
			}
		}
	}

	c.mu.Lock()
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	commitNow := time.Now()
	var staleInlineIDs map[string]struct{}
	markStaleInline := func(canonID string) {
		if staleInlineIDs == nil {
			staleInlineIDs = make(map[string]struct{})
		}
		staleInlineIDs[canonID] = struct{}{}
	}
	if bypassDetailCache && len(unfetchedRefreshes) > 0 {
		inlineExpires := commitNow.Add(osvCacheTTL)
		for _, entry := range unfetchedRefreshes {
			if fetchID, fetchedMinimal := detailSeen[entry.canonID]; fetchedMinimal {
				if d, ok := details[fetchID]; ok && d.cacheable {
					continue
				}
			}
			if c.detailEpochs.clear != startDetailClear {
				markStaleInline(entry.canonID)
				continue
			}
			anyKeyValid := false
			for _, k := range entry.keys {
				if pkgValid(k) {
					anyKeyValid = true
					break
				}
			}
			if !anyKeyValid {
				markStaleInline(entry.canonID)
				continue
			}
			if curStamp := c.detailRefreshStampLocked(entry.canonID, commitNow); curStamp.startSeq > refreshDetailSeq {
				markStaleInline(entry.canonID)
				continue
			}
			c.nextDetailCommitSeq++
			c.putDetailRefreshStampLocked(entry.canonID, detailRefreshStamp{startSeq: refreshDetailSeq, commitSeq: c.nextDetailCommitSeq}, inlineExpires)
			ep := c.detailEpochs.enter(entry.canonID, true)
			c.detailFlights.detach(entry.canonID)
			// Inline batch payloads can carry package-scoped affected ranges; evict global detail caches instead of polluting them.
			c.rawDetails.delete(entry.canonID)
			c.advisoryCache.delete(entry.canonID)
			c.evictPackagesReferencingVulnLocked(entry.canonID)
			c.detailEpochs.leaveRefresh(entry.canonID, ep)
		}
	}
	for _, key := range evictKeys {
		if pkgValid(key) {
			c.deleteCacheLocked(key)
		}
	}
	// Validate all pending updates before history writes or evictions can invalidate sibling detail epochs.
	validUpdates := make([]bool, len(updates))
	for i, u := range updates {
		detailsValid := true
		for _, ud := range u.usedDetails {
			valid := c.detailEpochs.validOrdinary(ud.id, ud.ep)
			if bypassDetailCache {
				valid = c.detailEpochs.valid(ud.id, ud.ep)
			}
			if !valid {
				detailsValid = false
				break
			}
		}
		if detailsValid {
			for _, id := range u.usedInlineIDs {
				if _, stale := staleInlineIDs[id]; stale {
					detailsValid = false
					break
				}
				if c.detailEpochs.clear != startDetailClear {
					detailsValid = false
					break
				}
				if bypassDetailCache {
					if curStamp := c.detailRefreshStampLocked(id, commitNow); curStamp.startSeq > refreshDetailSeq {
						detailsValid = false
						break
					}
				} else {
					if c.detailEpochs.refreshing[id] > 0 {
						detailsValid = false
						break
					}
					if curStamp := c.detailRefreshStampLocked(id, commitNow); curStamp.commitSeq > startCommitSeq {
						detailsValid = false
						break
					}
				}
			}
		}
		if !detailsValid || !pkgValid(u.key) {
			res := packageResults[u.key]
			res.detailFetchFailed = true
			packageResults[u.key] = res
			continue
		}
		validUpdates[i] = true
	}
	for canonID, fetchID := range detailSeen {
		d, ok := details[fetchID]
		if !ok || !d.cacheable || d.expires.IsZero() {
			continue
		}
		for _, ownerKey := range detailOwners[canonID] {
			if pkgValid(ownerKey) {
				c.recordPkgVulnIDHistoryLocked(ownerKey, canonID, d.expires)
			}
		}
	}
	for i, u := range updates {
		if !validUpdates[i] {
			continue
		}
		c.putCacheLocked(u.key, u.value, u.expires, commitNow, u.flags, u.referencedIDs)
	}
	c.mu.Unlock()
	return packageResults, batchErr
}

func (c *OSVClient) GetAdvisory(ctx context.Context, vulnID string) (*models.TriageAdvisory, error) {
	return c.getAdvisory(ctx, vulnID, false)
}

// GetAdvisoryNetworkOnly fetches vulnID from live OSV without consulting any configured offline bundle.
func (c *OSVClient) GetAdvisoryNetworkOnly(ctx context.Context, vulnID string) (*models.TriageAdvisory, error) {
	return c.getAdvisory(ctx, vulnID, true)
}

func (c *OSVClient) getAdvisory(ctx context.Context, vulnID string, skipBundle bool) (*models.TriageAdvisory, error) {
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
	if !skipBundle && bundle != nil {
		bundled, err := bundle.GetAdvisory(ctx, vulnID)
		if err == nil && bundled != nil {
			return bundled, nil
		}
		if errors.Is(err, ErrUnsupportedBundleRangeType) {
			return nil, err
		}
		if airgap {
			if err == nil {
				err = fmt.Errorf("advisory %s was not found in offline bundle", vulnID)
			}
			return nil, err
		}
	}
	if airgap {
		if skipBundle {
			return nil, fmt.Errorf("advisory %s is unavailable: offline advisory bundle rejected in airgap mode", vulnID)
		}
		if expired {
			return nil, fmt.Errorf("advisory %s is unavailable: offline advisory bundle is expired", vulnID)
		}
		return nil, fmt.Errorf("advisory %s is unavailable in airgap mode", vulnID)
	}
	key := strings.ToUpper(strings.TrimSpace(vulnID))
	now := time.Now()
	c.mu.Lock()
	entry, ok := c.advisoryCache.get(key, now)
	if ok {
		c.mu.Unlock()
		advisory := cloneTriageAdvisory(entry)
		return &advisory, nil
	}
	c.detailEpochs.enter(key, false)
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.detailEpochs.leave(key)
		c.mu.Unlock()
	}()

	detail, err := c.fetchDetailWithExpiry(ctx, vulnID)
	if err != nil {
		return nil, err
	}
	advisory := advisoryFromOSVVuln(detail.vuln, vulnID)
	c.mu.Lock()
	if detail.detailCacheable && c.rawDetails.hasGen(key, detail.rawGen, time.Now()) && c.detailEpochs.validOrdinary(key, detail.ep) {
		c.advisoryCache.put(key, cloneTriageAdvisory(advisory), detail.expires, c.cacheLimit())
	}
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
	var parsed struct {
		Results []*osvBatchResult `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, osvMaxBodyBytes)).Decode(&parsed); err != nil {
		return nil, nil, err
	}
	if len(parsed.Results) != len(queries) {
		return nil, nil, fmt.Errorf("osv querybatch result count mismatch: got %d, want %d", len(parsed.Results), len(queries))
	}
	results := make([][]osvVuln, len(queries))
	nextPageTokens := make([]string, len(queries))
	for i, res := range parsed.Results {
		if res == nil {
			return nil, nil, fmt.Errorf("osv querybatch result %d is null", i)
		}
		results[i] = res.Vulns
		nextPageTokens[i] = res.NextPageToken
	}
	return results, nextPageTokens, nil
}

func (c *OSVClient) fetchDetails(ctx context.Context, ids []string) map[string]detailFlightResult {
	return c.fetchDetailsWithOptions(ctx, ids, false)
}

func (c *OSVClient) fetchDetailsWithOptions(ctx context.Context, ids []string, bypassCache bool) map[string]detailFlightResult {
	return c.fetchDetailsInternal(ctx, ids, bypassCache, nil)
}

func (c *OSVClient) fetchDetailsForRefreshBatch(ctx context.Context, ids []string, guard *refreshBatchGuard) map[string]detailFlightResult {
	return c.fetchDetailsInternal(ctx, ids, true, guard)
}

func (c *OSVClient) fetchDetailsInternal(ctx context.Context, ids []string, bypassCache bool, guard *refreshBatchGuard) map[string]detailFlightResult {
	out := make(map[string]detailFlightResult, len(ids))
	if len(ids) == 0 {
		return out
	}
	now := time.Now()
	var mu sync.Mutex
	var wg sync.WaitGroup
	type pendingDetail struct {
		canonical string
		fetchID   string
		origIDs   []string
	}
	pendingIdx := make(map[string]int, len(ids))
	pending := make([]pendingDetail, 0, len(ids))
	addPending := func(id, detailKey string) {
		if idx, exists := pendingIdx[detailKey]; exists {
			pending[idx].origIDs = append(pending[idx].origIDs, id)
			return
		}
		pendingIdx[detailKey] = len(pending)
		pending = append(pending, pendingDetail{canonical: detailKey, fetchID: id, origIDs: []string{id}})
	}
	if bypassCache {
		for _, id := range ids {
			addPending(id, strings.ToUpper(strings.TrimSpace(id)))
		}
	} else {
		c.mu.Lock()
		for _, id := range ids {
			detailKey := strings.ToUpper(strings.TrimSpace(id))
			if guard != nil && !guard.ownersValidOrdinaryLocked(c, detailKey) {
				continue
			}
			if vuln, exp, ok := c.rawDetails.getWithExpiry(detailKey, now); ok {
				ep := c.detailEpochs.current(detailKey)
				res := detailFlightResult{vuln: vuln, expires: exp, ep: ep, cacheable: c.detailEpochs.validOrdinary(detailKey, ep)}
				out[id] = res
			} else {
				addPending(id, detailKey)
			}
		}
		c.mu.Unlock()
	}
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
				item := pending[i]
				var (
					detail detailFlightResult
					err    error
				)
				if bypassCache {
					detail, err = c.fetchDetailFreshWithExpiry(ctx, item.fetchID, guard)
				} else {
					detail, err = c.fetchDetailWithExpiryGuard(ctx, item.fetchID, guard)
				}
				if err == nil {
					mu.Lock()
					for _, origID := range item.origIDs {
						out[origID] = detail
					}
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

func osvDetailPayloadValid(id string, vuln osvVuln) bool {
	if strings.TrimSpace(vuln.ID) == "" || !strings.EqualFold(strings.TrimSpace(vuln.ID), strings.TrimSpace(id)) {
		return false
	}
	hasValidAffected := false
	for _, a := range vuln.Affected {
		if len(a.Versions) == 0 && len(a.Ranges) == 0 {
			return false
		}
		if len(a.Versions) > 0 {
			for _, ver := range a.Versions {
				if strings.TrimSpace(ver) == "" {
					return false
				}
			}
			hasValidAffected = true
		}
		for _, r := range a.Ranges {
			rType := strings.ToUpper(strings.TrimSpace(r.Type))
			if rType != "SEMVER" && rType != "ECOSYSTEM" && rType != "GIT" {
				return false
			}
			if len(r.Events) == 0 {
				return false
			}
			hasIntroduced, hasFixed, hasLastAffected := false, false, false
			for _, ev := range r.Events {
				fields := 0
				if strings.TrimSpace(ev.Introduced) != "" {
					fields++
					hasIntroduced = true
				}
				if strings.TrimSpace(ev.Fixed) != "" {
					fields++
					hasFixed = true
				}
				if strings.TrimSpace(ev.LastAffected) != "" {
					fields++
					hasLastAffected = true
				}
				if strings.TrimSpace(ev.Limit) != "" {
					fields++
				}
				if fields != 1 {
					return false
				}
			}
			if !hasIntroduced || (hasFixed && hasLastAffected) {
				return false
			}
			hasValidAffected = true
		}
	}
	if hasValidAffected || strings.TrimSpace(vuln.Summary) != "" || strings.TrimSpace(vuln.Details) != "" {
		return true
	}
	for _, s := range vuln.Severity {
		if strings.TrimSpace(s.Score) != "" {
			return true
		}
	}
	for _, alias := range vuln.Aliases {
		if strings.TrimSpace(alias) != "" {
			return true
		}
	}
	if databaseSeverity(vuln.DatabaseSpecific) != "" {
		return true
	}
	if raw, ok := vuln.DatabaseSpecific["severity"].(string); ok && strings.TrimSpace(raw) != "" {
		return true
	}
	return false
}

func osvDetailRangesHaveValidBoundaries(vuln osvVuln) bool {
	for _, a := range vuln.Affected {
		for _, v := range a.Versions {
			if strings.TrimSpace(v) == "" {
				return false
			}
		}
		for _, r := range a.Ranges {
			if strings.EqualFold(strings.TrimSpace(r.Type), "GIT") {
				continue
			}
			rangeEco := a.Package.Ecosystem
			if strings.EqualFold(strings.TrimSpace(r.Type), "SEMVER") {
				rangeEco = "semver"
			}
			if _, _, _, ok := validateOSVRangeEventsChecked(rangeEco, r.Events); !ok {
				return false
			}
		}
	}
	return true
}

func (c *OSVClient) fetchDetailFreshWithExpiry(ctx context.Context, id string, guard *refreshBatchGuard) (detailFlightResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	detailKey := strings.ToUpper(strings.TrimSpace(id))
	startNow := time.Now()
	c.mu.Lock()
	var startClear, mySeq uint64
	standaloneSeq := false
	if guard != nil {
		if !guard.ownersValidLocked(c, detailKey) {
			c.mu.Unlock()
			return detailFlightResult{}, fmt.Errorf("osv vuln %s refresh superseded", id)
		}
		if curStamp := c.detailRefreshStampLocked(detailKey, startNow); curStamp.startSeq > guard.detailSeq {
			c.mu.Unlock()
			return detailFlightResult{}, fmt.Errorf("osv vuln %s refresh superseded", id)
		}
		startClear = guard.detailClear
		mySeq = guard.detailSeq
	} else {
		startClear = c.detailEpochs.clear
		c.nextDetailSeq++
		mySeq = c.nextDetailSeq
		c.enterActiveSeqLocked(true, mySeq)
		standaloneSeq = true
	}
	prevCommit := c.detailRefreshStampLocked(detailKey, startNow).commitSeq
	myEp := c.detailEpochs.enter(detailKey, true)
	c.detailFlights.detach(detailKey)
	c.putDetailRefreshStampLocked(detailKey, detailRefreshStamp{startSeq: mySeq, commitSeq: prevCommit}, startNow.Add(osvCacheTTL))
	c.rawDetails.delete(detailKey)
	c.advisoryCache.delete(detailKey)
	c.evictPackagesReferencingVulnLocked(detailKey)
	c.mu.Unlock()
	finished := false
	defer func() {
		if finished {
			return
		}
		now := time.Now()
		c.mu.Lock()
		if c.detailEpochs.clear == startClear && c.detailEpochs.valid(detailKey, myEp) && guard.ownersValidLocked(c, detailKey) {
			if curStamp := c.detailRefreshStampLocked(detailKey, now); curStamp.startSeq <= mySeq {
				c.nextDetailCommitSeq++
				c.putDetailRefreshStampLocked(detailKey, detailRefreshStamp{startSeq: mySeq, commitSeq: c.nextDetailCommitSeq}, now.Add(osvCacheTTL))
			}
			c.detailFlights.detach(detailKey)
		}
		c.detailEpochs.leaveRefresh(detailKey, myEp)
		if standaloneSeq {
			c.leaveActiveSeqLocked(true, mySeq)
		}
		c.mu.Unlock()
	}()
	evict := func() {
		now := time.Now()
		c.mu.Lock()
		if c.detailEpochs.clear == startClear && c.detailEpochs.valid(detailKey, myEp) && guard.ownersValidLocked(c, detailKey) {
			if curStamp := c.detailRefreshStampLocked(detailKey, now); curStamp.startSeq <= mySeq {
				c.nextDetailCommitSeq++
				c.putDetailRefreshStampLocked(detailKey, detailRefreshStamp{startSeq: mySeq, commitSeq: c.nextDetailCommitSeq}, now.Add(osvCacheTTL))
				c.detailFlights.detach(detailKey)
				c.rawDetails.delete(detailKey)
				c.advisoryCache.delete(detailKey)
				c.evictPackagesReferencingVulnLocked(detailKey)
			}
		}
		c.mu.Unlock()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return detailFlightResult{}, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		evict()
		return detailFlightResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, osvMaxBodyBytes))
		evict()
		return detailFlightResult{}, fmt.Errorf("osv vuln %s status %d", id, resp.StatusCode)
	}
	var vuln osvVuln
	if err := json.NewDecoder(io.LimitReader(resp.Body, osvMaxBodyBytes)).Decode(&vuln); err != nil {
		evict()
		return detailFlightResult{}, err
	}
	if !osvDetailPayloadValid(id, vuln) {
		evict()
		return detailFlightResult{}, fmt.Errorf("osv vuln %s invalid detail payload", id)
	}
	validBounds := osvDetailRangesHaveValidBoundaries(vuln)
	commitNow := time.Now()
	expires := commitNow.Add(osvCacheTTL)
	c.mu.Lock()
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return detailFlightResult{}, err
	}
	validRefresh := c.detailEpochs.clear == startClear && c.detailEpochs.valid(detailKey, myEp) && guard.ownersValidLocked(c, detailKey)
	if validRefresh {
		if curStamp := c.detailRefreshStampLocked(detailKey, commitNow); curStamp.startSeq > mySeq {
			validRefresh = false
		}
	}
	cacheable := validBounds && validRefresh
	detailCacheable := false
	var rawGen uint64
	if validRefresh {
		c.nextDetailCommitSeq++
		c.putDetailRefreshStampLocked(detailKey, detailRefreshStamp{startSeq: mySeq, commitSeq: c.nextDetailCommitSeq}, expires)
		c.detailFlights.detach(detailKey)
		if cacheable && (guard == nil || guard.hasLiveHistoryOwnerLocked(c, detailKey, true)) {
			c.rawDetails.put(detailKey, vuln, expires, c.cacheLimit())
			rawGen = c.rawDetails.nextGen
			detailCacheable = true
		} else {
			c.rawDetails.delete(detailKey)
		}
		c.advisoryCache.delete(detailKey)
		c.evictPackagesReferencingVulnLocked(detailKey)
	}
	postEp := c.detailEpochs.leaveRefresh(detailKey, myEp)
	if standaloneSeq {
		c.leaveActiveSeqLocked(true, mySeq)
	}
	finished = true
	c.mu.Unlock()
	return detailFlightResult{vuln: vuln, expires: expires, ep: postEp, rawGen: rawGen, cacheable: cacheable, detailCacheable: detailCacheable}, nil
}

func (c *OSVClient) fetchDetailWithExpiry(ctx context.Context, id string) (detailFlightResult, error) {
	return c.fetchDetailWithExpiryGuard(ctx, id, nil)
}

func (c *OSVClient) fetchDetailWithExpiryGuard(ctx context.Context, id string, guard *refreshBatchGuard) (detailFlightResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	detailKey := strings.ToUpper(strings.TrimSpace(id))
	c.mu.Lock()
	if guard != nil && !guard.ownersValidOrdinaryLocked(c, detailKey) {
		c.mu.Unlock()
		return detailFlightResult{}, fmt.Errorf("osv vuln %s lookup superseded", id)
	}
	if cached, exp, rawGen, ok := c.rawDetails.getWithExpiryGen(detailKey, time.Now()); ok {
		ep := c.detailEpochs.current(detailKey)
		cacheable := c.detailEpochs.validOrdinary(detailKey, ep)
		c.mu.Unlock()
		return detailFlightResult{vuln: cached, expires: exp, ep: ep, rawGen: rawGen, cacheable: cacheable, detailCacheable: cacheable}, nil
	}
	type detailFlightState struct {
		guards []*refreshBatchGuard
	}
	startEp := c.detailEpochs.enter(detailKey, false)
	refreshingAtStart := c.detailEpochs.refreshing[detailKey] > 0
	runFetch := func(ctx context.Context, call *singleFlightCall[detailFlightResult]) (detailFlightResult, error) {
		now := time.Now()
		c.mu.Lock()
		if cached, exp, rawGen, ok := c.rawDetails.getWithExpiryGen(detailKey, now); ok {
			ep := c.detailEpochs.current(detailKey)
			cacheable := c.detailEpochs.validOrdinary(detailKey, ep)
			c.mu.Unlock()
			return detailFlightResult{vuln: cached, expires: exp, ep: ep, rawGen: rawGen, cacheable: cacheable, detailCacheable: cacheable}, nil
		}
		if c.detailEpochs.clear != startEp.clear {
			c.mu.Unlock()
			return detailFlightResult{}, fmt.Errorf("osv vuln %s lookup superseded", id)
		}
		fnEp := c.detailEpochs.enter(detailKey, false)
		staleAtStart := refreshingAtStart || fnEp != startEp || c.detailEpochs.refreshing[detailKey] > 0
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			c.detailEpochs.leave(detailKey)
			c.mu.Unlock()
		}()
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
		if !osvDetailPayloadValid(id, vuln) {
			return detailFlightResult{}, fmt.Errorf("osv vuln %s invalid detail payload", id)
		}
		expires := time.Now().Add(osvCacheTTL)
		c.mu.Lock()
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			return detailFlightResult{}, err
		}
		var attachedGuards []*refreshBatchGuard
		if call != nil {
			if st, ok := call.meta.(*detailFlightState); ok {
				attachedGuards = st.guards
			}
		} else if guard != nil {
			attachedGuards = []*refreshBatchGuard{guard}
		}
		ownerValid := true
		liveHistory := true
		for _, g := range attachedGuards {
			if !g.ownersValidOrdinaryLocked(c, detailKey) {
				ownerValid = false
				liveHistory = false
				break
			}
			if !g.hasLiveHistoryOwnerLocked(c, detailKey, false) {
				liveHistory = false
			}
		}
		cacheable := osvDetailRangesHaveValidBoundaries(vuln) && !staleAtStart && ownerValid && c.detailEpochs.validOrdinary(detailKey, fnEp)
		detailCacheable := cacheable && liveHistory
		var rawGen uint64
		if detailCacheable {
			c.rawDetails.put(detailKey, vuln, expires, c.cacheLimit())
			rawGen = c.rawDetails.nextGen
		}
		c.mu.Unlock()
		return detailFlightResult{vuln: vuln, expires: expires, ep: fnEp, rawGen: rawGen, cacheable: cacheable, detailCacheable: detailCacheable}, nil
	}
	// Do not publish non-cacheable flights started during an active refresh into detailFlights.
	if refreshingAtStart {
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			c.detailEpochs.leave(detailKey)
			c.mu.Unlock()
		}()
		return runFetch(ctx, nil)
	}
	// Register or join the flight under c.mu, retaining generation-scoped active owner epochs and guards until completion.
	onAttach := func(call *singleFlightCall[detailFlightResult], created bool) func() {
		if created && call.meta == nil {
			call.meta = &detailFlightState{}
		}
		if guard == nil {
			return nil
		}
		if st, ok := call.meta.(*detailFlightState); ok {
			st.guards = append(st.guards, guard)
		}
		if c.detailEpochs.clear != guard.detailClear {
			return nil
		}
		activeGen := c.detailEpochs.clear
		owners := guard.detailOwners[detailKey]
		var held []osvPackageKey
		for _, ownerKey := range owners {
			if !c.pkgEpochs.validOrdinary(ownerKey, guard.pkgEpochs[ownerKey]) {
				continue
			}
			c.pkgEpochs.enter(ownerKey, false)
			if c.activePkgVulnIDs == nil {
				c.activePkgVulnIDs = make(map[osvPackageKey]map[string]int)
			}
			activeIDs := c.activePkgVulnIDs[ownerKey]
			if activeIDs == nil {
				activeIDs = make(map[string]int, 1)
				c.activePkgVulnIDs[ownerKey] = activeIDs
			}
			activeIDs[detailKey]++
			held = append(held, ownerKey)
		}
		if len(held) == 0 {
			return nil
		}
		return func() {
			c.mu.Lock()
			for _, ownerKey := range held {
				if c.detailEpochs.clear == activeGen {
					if activeIDs := c.activePkgVulnIDs[ownerKey]; activeIDs != nil {
						if activeIDs[detailKey] <= 1 {
							delete(activeIDs, detailKey)
						} else {
							activeIDs[detailKey]--
						}
						if len(activeIDs) == 0 {
							delete(c.activePkgVulnIDs, ownerKey)
						}
					}
				}
				c.pkgEpochs.leave(ownerKey)
			}
			c.mu.Unlock()
		}
	}
	call, startErr := c.detailFlights.startOrJoinWithAttach(ctx, detailKey, runFetch, onAttach)
	if startErr != nil {
		c.detailEpochs.leave(detailKey)
		c.mu.Unlock()
		return detailFlightResult{}, startErr
	}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.detailEpochs.leave(detailKey)
		c.mu.Unlock()
	}()
	return c.detailFlights.wait(ctx, detailKey, call)
}

func (c *OSVClient) SetDetailLimit(limit int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.detailLimit = limit
	c.mu.Unlock()
}

func (c *OSVClient) detailFetchLimitLocked() int {
	if c == nil || c.detailLimit <= 0 {
		return osvDetailLimit
	}
	return c.detailLimit
}

func (c *OSVClient) cacheLimit() int {
	limit := c.maxCacheEntries
	if limit <= 0 {
		limit = osvMaxCacheEntries
	}
	return limit
}

func (c *OSVClient) enterActiveSeqLocked(isRefresh bool, seq uint64) {
	if isRefresh {
		if c.activeRefreshSeqs == nil {
			c.activeRefreshSeqs = make(map[uint64]int)
		}
		c.activeRefreshSeqs[seq]++
		return
	}
	if c.activeOrdinarySeqs == nil {
		c.activeOrdinarySeqs = make(map[uint64]int)
	}
	c.activeOrdinarySeqs[seq]++
}

func (c *OSVClient) leaveActiveSeqLocked(isRefresh bool, seq uint64) {
	if isRefresh {
		if c.activeRefreshSeqs != nil {
			if c.activeRefreshSeqs[seq] <= 1 {
				delete(c.activeRefreshSeqs, seq)
			} else {
				c.activeRefreshSeqs[seq]--
			}
		}
	} else if c.activeOrdinarySeqs != nil {
		if c.activeOrdinarySeqs[seq] <= 1 {
			delete(c.activeOrdinarySeqs, seq)
		} else {
			c.activeOrdinarySeqs[seq]--
		}
	}
	c.trimDetailRefreshSeqLocked()
}

func (c *OSVClient) detailRefreshStampLocked(key string, now time.Time) detailRefreshStamp {
	if stamp, ok := c.detailRefreshSeq.get(key, now); ok {
		return stamp
	}
	return detailRefreshStamp{}
}

func (c *OSVClient) trimDetailRefreshSeqLocked() {
	limit := c.cacheLimit()
	if limit <= 0 || len(c.detailRefreshSeq.entries) <= limit {
		return
	}
	var minRefresh uint64
	hasRefresh := false
	for seq := range c.activeRefreshSeqs {
		if !hasRefresh || seq < minRefresh {
			minRefresh = seq
			hasRefresh = true
		}
	}
	var minOrdinary uint64
	hasOrdinary := false
	for seq := range c.activeOrdinarySeqs {
		if !hasOrdinary || seq < minOrdinary {
			minOrdinary = seq
			hasOrdinary = true
		}
	}
	for el := c.detailRefreshSeq.order.Back(); el != nil && len(c.detailRefreshSeq.entries) > limit; {
		prev := el.Prev()
		old := el.Value.(ttlEntry[string, detailRefreshStamp])
		if (hasRefresh && minRefresh < old.value.startSeq) || (hasOrdinary && minOrdinary < old.value.commitSeq) {
			el = prev
			continue
		}
		c.detailRefreshSeq.order.Remove(el)
		delete(c.detailRefreshSeq.entries, old.key)
		el = prev
	}
}

func (c *OSVClient) putDetailRefreshStampLocked(key string, stamp detailRefreshStamp, expires time.Time) {
	if c.detailRefreshSeq.entries == nil {
		c.detailRefreshSeq.entries = make(map[string]*list.Element)
	}
	c.detailRefreshSeq.nextGen++
	entry := ttlEntry[string, detailRefreshStamp]{key, stamp, expires, c.detailRefreshSeq.nextGen}
	if el := c.detailRefreshSeq.entries[key]; el != nil {
		el.Value = entry
		c.detailRefreshSeq.order.MoveToFront(el)
	} else {
		c.detailRefreshSeq.entries[key] = c.detailRefreshSeq.order.PushFront(entry)
	}
	c.trimDetailRefreshSeqLocked()
}

func (c *OSVClient) recordPkgVulnIDHistoryLocked(key osvPackageKey, canonID string, expires time.Time) {
	if canonID == "" {
		return
	}
	c.recordPkgVulnIDsBatchLocked(key, []string{canonID}, expires)
}

func (c *OSVClient) recordPkgVulnIDsBatchLocked(key osvPackageKey, canonIDs []string, expires time.Time) {
	if len(canonIDs) == 0 {
		return
	}
	now := time.Now()
	var existing []string
	effectiveExp := expires
	if ids, ok := c.getPkgVulnIDsLocked(key, now); ok {
		existing = ids
		if el := c.pkgVulnIDs.entries[key]; el != nil {
			entry := el.Value.(ttlEntry[osvPackageKey, []string])
			if entry.expires.After(effectiveExp) {
				effectiveExp = entry.expires
			}
		}
	}
	if c.pkgVulnIDSet == nil {
		c.pkgVulnIDSet = make(map[osvPackageKey]map[string]struct{})
		c.pkgVulnPruneAt = make(map[osvPackageKey]int)
	}
	idSet := c.pkgVulnIDSet[key]
	if idSet == nil {
		idSet = make(map[string]struct{}, len(existing)+len(canonIDs))
		for _, id := range existing {
			idSet[id] = struct{}{}
		}
		c.pkgVulnIDSet[key] = idSet
	}
	added := 0
	var addedSet map[string]struct{}
	for _, canonID := range canonIDs {
		if canonID == "" {
			continue
		}
		if _, dup := idSet[canonID]; !dup {
			idSet[canonID] = struct{}{}
			existing = append(existing, canonID)
			added++
			if addedSet == nil && len(canonIDs) > 1 {
				addedSet = make(map[string]struct{}, len(canonIDs))
			}
			if addedSet != nil {
				addedSet[canonID] = struct{}{}
			}
		}
	}
	pruneAt := c.pkgVulnPruneAt[key]
	if pruneAt < 16 {
		pruneAt = 16
	}
	// Amortized O(1) pruning: sweep once per batch only when new IDs exceed the growth threshold.
	if added > 0 && len(existing) >= pruneAt {
		pruned := make([]string, 0, len(existing))
		newSet := make(map[string]struct{}, len(existing))
		for _, oldID := range existing {
			inCache := false
			if rawEl := c.rawDetails.entries[oldID]; rawEl != nil && now.Before(rawEl.Value.(ttlEntry[string, osvVuln]).expires) {
				inCache = true
			} else if advEl := c.advisoryCache.entries[oldID]; advEl != nil && now.Before(advEl.Value.(ttlEntry[string, models.TriageAdvisory]).expires) {
				inCache = true
			}
			keepNew := false
			if addedSet != nil {
				_, keepNew = addedSet[oldID]
			} else if len(canonIDs) == 1 {
				keepNew = oldID == canonIDs[0]
			}
			if inCache || keepNew || c.detailEpochs.active[oldID] > 0 {
				pruned = append(pruned, oldID)
				newSet[oldID] = struct{}{}
			}
		}
		existing = pruned
		c.pkgVulnIDSet[key] = newSet
		nextPrune := len(pruned) * 2
		if nextPrune < 16 {
			nextPrune = 16
		}
		c.pkgVulnPruneAt[key] = nextPrune
	}
	limit := c.cacheLimit()
	for limit > 0 && len(c.pkgVulnIDs.entries) >= limit {
		if _, exists := c.pkgVulnIDs.entries[key]; exists {
			break
		}
		if !c.evictPkgHistoryVictimLocked() {
			break
		}
	}
	c.pkgVulnIDs.put(key, existing, effectiveExp, limit)
	if _, inCache := c.cache.entries[key]; inCache {
		c.unmarkUncachedHistoryLocked(key)
	} else if _, inHistory := c.pkgVulnIDs.entries[key]; inHistory {
		c.markUncachedHistoryLocked(key)
	}
}

func (c *OSVClient) markUncachedHistoryLocked(key osvPackageKey) {
	if c.uncachedHistoryOrder == nil {
		c.uncachedHistoryOrder = list.New()
		c.uncachedHistoryElems = make(map[osvPackageKey]*list.Element)
	}
	if el := c.uncachedHistoryElems[key]; el != nil {
		c.uncachedHistoryOrder.MoveToFront(el)
		return
	}
	c.uncachedHistoryElems[key] = c.uncachedHistoryOrder.PushFront(key)
}

func (c *OSVClient) unmarkUncachedHistoryLocked(key osvPackageKey) {
	if el := c.uncachedHistoryElems[key]; el != nil {
		c.uncachedHistoryOrder.Remove(el)
		delete(c.uncachedHistoryElems, key)
	}
}

func (c *OSVClient) invalidateDiscardedHistoryLocked(ids []string) {
	for _, id := range ids {
		c.rawDetails.delete(id)
		c.advisoryCache.delete(id)
	}
}

func (c *OSVClient) evictPkgHistoryVictimLocked() bool {
	if c.uncachedHistoryOrder != nil {
		for el := c.uncachedHistoryOrder.Back(); el != nil; {
			prev := el.Prev()
			cand := el.Value.(osvPackageKey)
			histEl := c.pkgVulnIDs.entries[cand]
			if histEl == nil {
				c.uncachedHistoryOrder.Remove(el)
				delete(c.uncachedHistoryElems, cand)
				el = prev
				continue
			}
			if _, inCache := c.cache.entries[cand]; inCache {
				c.uncachedHistoryOrder.Remove(el)
				delete(c.uncachedHistoryElems, cand)
				el = prev
				continue
			}
			if c.pkgEpochs.active[cand] > 0 {
				el = prev
				continue
			}
			c.uncachedHistoryOrder.Remove(el)
			delete(c.uncachedHistoryElems, cand)
			victimIDs := histEl.Value.(ttlEntry[osvPackageKey, []string]).value
			c.unlinkPkgVulnsLocked(cand, true)
			c.invalidateDiscardedHistoryLocked(victimIDs)
			return true
		}
	}
	for el := c.pkgVulnIDs.order.Back(); el != nil; el = el.Prev() {
		oldEntry := el.Value.(ttlEntry[osvPackageKey, []string])
		if c.pkgEpochs.active[oldEntry.key] > 0 {
			continue
		}
		c.cache.delete(oldEntry.key)
		delete(c.cacheFlags, oldEntry.key)
		c.unlinkPkgVulnsLocked(oldEntry.key, true)
		c.invalidateDiscardedHistoryLocked(oldEntry.value)
		return true
	}
	victim := c.pkgVulnIDs.order.Back()
	if victim == nil {
		return false
	}
	oldEntry := victim.Value.(ttlEntry[osvPackageKey, []string])
	oldKey := oldEntry.key
	c.cache.delete(oldKey)
	delete(c.cacheFlags, oldKey)
	c.unlinkPkgVulnsLocked(oldKey, true)
	c.invalidateDiscardedHistoryLocked(oldEntry.value)
	return true
}

func (c *OSVClient) getPkgVulnIDsLocked(key osvPackageKey, now time.Time) ([]string, bool) {
	el := c.pkgVulnIDs.entries[key]
	if el == nil {
		return nil, false
	}
	entry := el.Value.(ttlEntry[osvPackageKey, []string])
	if !now.Before(entry.expires) {
		c.unlinkPkgVulnsLocked(key, true)
		c.invalidateDiscardedHistoryLocked(entry.value)
		return nil, false
	}
	c.pkgVulnIDs.order.MoveToFront(el)
	if uel := c.uncachedHistoryElems[key]; uel != nil {
		c.uncachedHistoryOrder.MoveToFront(uel)
	}
	return entry.value, true
}

func (c *OSVClient) unlinkPkgVulnsLocked(key osvPackageKey, dropHistory bool) {
	if c.pkgLinkedToVuln[key] {
		if el := c.pkgVulnIDs.entries[key]; el != nil {
			entry := el.Value.(ttlEntry[osvPackageKey, []string])
			for _, id := range entry.value {
				if set := c.pkgKeysByVuln[id]; set != nil {
					delete(set, key)
					if len(set) == 0 {
						delete(c.pkgKeysByVuln, id)
					}
				}
			}
		}
		delete(c.pkgLinkedToVuln, key)
	}
	if dropHistory {
		c.pkgVulnIDs.delete(key)
		delete(c.pkgVulnIDSet, key)
		delete(c.pkgVulnPruneAt, key)
		c.unmarkUncachedHistoryLocked(key)
	} else if c.pkgVulnIDs.entries[key] != nil {
		c.markUncachedHistoryLocked(key)
	}
}

func (c *OSVClient) evictPackagesReferencingVulnLocked(canonID string) {
	if set := c.pkgKeysByVuln[canonID]; len(set) > 0 {
		keys := make([]osvPackageKey, 0, len(set))
		for k := range set {
			keys = append(keys, k)
		}
		for _, k := range keys {
			c.cache.delete(k)
			delete(c.cacheFlags, k)
			c.unlinkPkgVulnsLocked(k, false)
		}
	}
}

func (c *OSVClient) putCacheLocked(key osvPackageKey, value []Vulnerability, expires, now time.Time, flags osvCacheFlags, referencedIDs []string) {
	var prevIDs []string
	var prevHistExp time.Time
	if existingIDs, ok := c.getPkgVulnIDsLocked(key, now); ok {
		prevIDs = append([]string(nil), existingIDs...)
		if el := c.pkgVulnIDs.entries[key]; el != nil {
			prevHistExp = el.Value.(ttlEntry[osvPackageKey, []string]).expires
		}
	}
	c.unlinkPkgVulnsLocked(key, true)
	evicted, didEvict := c.cache.putEvict(key, value, expires, c.cacheLimit())
	if didEvict {
		delete(c.cacheFlags, evicted)
		c.unlinkPkgVulnsLocked(evicted, false)
	}
	if _, ok := c.cache.entries[key]; ok {
		if c.cacheFlags == nil {
			c.cacheFlags = make(map[osvPackageKey]osvCacheFlags)
		}
		flags.unmatchedMeta = cloneUnmatchedMeta(flags.unmatchedMeta)
		c.cacheFlags[key] = flags
		seen := make(map[string]struct{}, len(value)+len(referencedIDs)+len(prevIDs))
		ids := make([]string, 0, len(value)+len(referencedIDs)+len(prevIDs))
		addID := func(raw string) {
			if id := strings.ToUpper(strings.TrimSpace(raw)); id != "" {
				if _, dup := seen[id]; !dup {
					seen[id] = struct{}{}
					ids = append(ids, id)
				}
			}
		}
		for _, v := range value {
			addID(v.ID)
		}
		for _, raw := range referencedIDs {
			addID(raw)
		}
		// Keep prior advisory IDs only while their detail or advisory entry remains live in cache (strictly bounded).
		for _, oldID := range prevIDs {
			if rawEl := c.rawDetails.entries[oldID]; rawEl != nil && now.Before(rawEl.Value.(ttlEntry[string, osvVuln]).expires) {
				addID(oldID)
				continue
			}
			if advEl := c.advisoryCache.entries[oldID]; advEl != nil && now.Before(advEl.Value.(ttlEntry[string, models.TriageAdvisory]).expires) {
				addID(oldID)
				continue
			}
			if c.detailEpochs.active[oldID] > 0 {
				addID(oldID)
			}
		}
		if len(ids) > 0 {
			limit := c.cacheLimit()
			for limit > 0 && len(c.pkgVulnIDs.entries) >= limit {
				if !c.evictPkgHistoryVictimLocked() {
					break
				}
			}
			// Never shorten reverse-index history below full TTL when an earlier cached detail shrinks package expiry.
			histExpires := now.Add(osvCacheTTL)
			if expires.After(histExpires) {
				histExpires = expires
			}
			if prevHistExp.After(histExpires) {
				histExpires = prevHistExp
			}
			c.pkgVulnIDs.put(key, ids, histExpires, limit)
			if c.pkgVulnIDSet == nil {
				c.pkgVulnIDSet = make(map[osvPackageKey]map[string]struct{})
				c.pkgVulnPruneAt = make(map[osvPackageKey]int)
			}
			c.pkgVulnIDSet[key] = seen
			nextPrune := len(ids) * 2
			if nextPrune < 16 {
				nextPrune = 16
			}
			c.pkgVulnPruneAt[key] = nextPrune
			c.unmarkUncachedHistoryLocked(key)
			if c.pkgKeysByVuln == nil {
				c.pkgKeysByVuln = make(map[string]map[osvPackageKey]struct{})
			}
			if c.pkgLinkedToVuln == nil {
				c.pkgLinkedToVuln = make(map[osvPackageKey]bool)
			}
			for _, id := range ids {
				if c.pkgKeysByVuln[id] == nil {
					c.pkgKeysByVuln[id] = make(map[osvPackageKey]struct{}, 1)
				}
				c.pkgKeysByVuln[id][key] = struct{}{}
			}
			c.pkgLinkedToVuln[key] = true
		}
	} else {
		delete(c.cacheFlags, key)
	}
}

func (c *OSVClient) deleteCacheLocked(key osvPackageKey) {
	c.cache.delete(key)
	delete(c.cacheFlags, key)
	c.unlinkPkgVulnsLocked(key, false)
}

func (c *OSVClient) getCachedLocked(key osvPackageKey, now time.Time) ([]Vulnerability, osvCacheFlags, bool) {
	cached, ok := c.cache.get(key, now)
	if !ok {
		delete(c.cacheFlags, key)
		c.unlinkPkgVulnsLocked(key, false)
		return nil, osvCacheFlags{}, false
	}
	_, _ = c.getPkgVulnIDsLocked(key, now)
	flags := c.cacheFlags[key]
	flags.unmatchedMeta = cloneUnmatchedMeta(flags.unmatchedMeta)
	return cached, flags, true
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
		return &http.Client{Timeout: osvRequestTimeout}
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
		if canonID := strings.ToUpper(strings.TrimSpace(vuln.ID)); canonID != "" {
			if idx, ok := indexByID[canonID]; ok {
				out[idx] = mergeVulnerability(ecosystem, out[idx], vuln)
				return
			}
			indexByID[canonID] = len(out)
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

func cloneVulnerability(vuln Vulnerability) Vulnerability {
	out := vuln
	out.Aliases = append([]string(nil), vuln.Aliases...)
	out.affectedRanges = cloneVersionRanges(vuln.affectedRanges)
	out.peerRangesByPkg = clonePeerRangesByPkg(vuln.peerRangesByPkg)
	return out
}

func clonePeerRangesByPkg(src map[string][]versionRange) map[string][]versionRange {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string][]versionRange, len(src))
	for k, ranges := range src {
		if len(ranges) > 0 {
			out[k] = cloneVersionRanges(ranges)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergePeerRangesByPkg(existing, incoming map[string][]versionRange) map[string][]versionRange {
	if len(incoming) == 0 {
		return clonePeerRangesByPkg(existing)
	}
	out := clonePeerRangesByPkg(existing)
	if out == nil {
		out = make(map[string][]versionRange, len(incoming))
	}
	for k, ranges := range incoming {
		if len(ranges) > 0 {
			out[k] = append(out[k], cloneVersionRanges(ranges)...)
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
		purl.CanonicalArch(arch)
}

// HasPackageKeyEcosystemCollision reports whether pkgs contains distinct ecosystems or third-party eligibility sharing name@version.
func HasPackageKeyEcosystemCollision(pkgs []models.PackageInfo) bool {
	return len(packageKeyEcosystemCollisions(pkgs)) > 0
}

// HasPackageKeyTupleCollision reports whether pkgs contains distinct (ecosystem, arch, third-party) tuples sharing name@version.
func HasPackageKeyTupleCollision(pkgs []models.PackageInfo) bool {
	return detectPackageKeyCollision(pkgs)
}

// AddVulnerabilityIdentities records normalized primary and alias IDs for v into dst.
func AddVulnerabilityIdentities(dst map[string]struct{}, v Vulnerability) {
	if dst == nil {
		return
	}
	if cid := strings.ToUpper(strings.TrimSpace(v.ID)); cid != "" {
		dst[cid] = struct{}{}
	}
	for _, alias := range v.Aliases {
		if ca := strings.ToUpper(strings.TrimSpace(alias)); ca != "" {
			dst[ca] = struct{}{}
		}
	}
}

// VulnerabilityMatchesIdentitySet reports whether v's primary ID or any alias appears in set.
func VulnerabilityMatchesIdentitySet(set map[string]struct{}, v Vulnerability) bool {
	if len(set) == 0 {
		return false
	}
	if cid := strings.ToUpper(strings.TrimSpace(v.ID)); cid != "" {
		if _, ok := set[cid]; ok {
			return true
		}
	}
	for _, alias := range v.Aliases {
		if ca := strings.ToUpper(strings.TrimSpace(alias)); ca != "" {
			if _, ok := set[ca]; ok {
				return true
			}
		}
	}
	return false
}

func packageKeyEcosystemCollisions(pkgs []models.PackageInfo) map[string]bool {
	if len(pkgs) <= 1 {
		return nil
	}
	hasAt := false
	for _, pkg := range pkgs {
		if strings.IndexByte(pkg.Name, '@') >= 0 || strings.IndexByte(pkg.Version, '@') >= 0 {
			hasAt = true
			break
		}
	}
	type ecoTag struct {
		eco        string
		thirdParty bool
	}
	var colliding map[string]bool
	if hasAt {
		seen := make(map[string]ecoTag, len(pkgs))
		for _, pkg := range pkgs {
			if strings.TrimSpace(pkg.Name) == "" {
				continue
			}
			key := pkgKey(pkg)
			tag := ecoTag{
				eco:        lowerEcoFast(strings.TrimSpace(osvEcosystem(pkg))),
				thirdParty: models.IsThirdPartyDebPackage(pkg),
			}
			if prev, ok := seen[key]; ok {
				if prev != tag {
					if colliding == nil {
						colliding = make(map[string]bool)
					}
					colliding[key] = true
				}
				continue
			}
			seen[key] = tag
		}
		return colliding
	}
	type nameVer struct {
		name    string
		version string
	}
	seen := make(map[nameVer]ecoTag, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		nv := nameVer{pkg.Name, pkg.Version}
		tag := ecoTag{
			eco:        lowerEcoFast(strings.TrimSpace(osvEcosystem(pkg))),
			thirdParty: models.IsThirdPartyDebPackage(pkg),
		}
		if prev, ok := seen[nv]; ok {
			if prev != tag {
				if colliding == nil {
					colliding = make(map[string]bool)
				}
				colliding[pkgKey(pkg)] = true
			}
			continue
		}
		seen[nv] = tag
	}
	return colliding
}

func cloneVersionRanges(ranges []versionRange) []versionRange {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]versionRange, len(ranges))
	for i, r := range ranges {
		rc := r
		if len(r.versions) > 0 {
			rc.versions = append([]string(nil), r.versions...)
		}
		out[i] = rc
	}
	return out
}

func cloneUnmatchedMeta(src map[string]unmatchedAdvisoryMeta) map[string]unmatchedAdvisoryMeta {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]unmatchedAdvisoryMeta, len(src))
	for id, meta := range src {
		if len(meta.ranges) == 0 && len(meta.peerRangesByPkg) == 0 && len(meta.aliases) == 0 {
			continue
		}
		out[id] = unmatchedAdvisoryMeta{
			ranges:          cloneVersionRanges(meta.ranges),
			peerRangesByPkg: clonePeerRangesByPkg(meta.peerRangesByPkg),
			aliases:         append([]string(nil), meta.aliases...),
			exactMatch:      meta.exactMatch,
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergeUnmatchedMeta(existing, incoming map[string]unmatchedAdvisoryMeta) map[string]unmatchedAdvisoryMeta {
	if len(incoming) == 0 {
		return cloneUnmatchedMeta(existing)
	}
	out := cloneUnmatchedMeta(existing)
	if out == nil {
		out = make(map[string]unmatchedAdvisoryMeta, len(incoming))
	}
	for id, meta := range incoming {
		cur := out[id]
		if len(meta.ranges) > 0 {
			cur.ranges = append(cur.ranges, cloneVersionRanges(meta.ranges)...)
		}
		if len(meta.peerRangesByPkg) > 0 {
			cur.peerRangesByPkg = mergePeerRangesByPkg(cur.peerRangesByPkg, meta.peerRangesByPkg)
		}
		if len(meta.aliases) > 0 {
			cur.aliases = unionSortedAliases(cur.aliases, meta.aliases)
		}
		if meta.exactMatch {
			cur.exactMatch = true
		}
		if len(cur.ranges) > 0 || len(cur.peerRangesByPkg) > 0 || len(cur.aliases) > 0 {
			out[id] = cur
		}
	}
	return out
}

func applyExtraMetaToVulnerabilities(ecosystem string, vulns []Vulnerability, extraFor func(canonID string, aliasMatched bool) unmatchedAdvisoryMeta) []Vulnerability {
	if len(vulns) == 0 || extraFor == nil {
		return vulns
	}
	var out []Vulnerability
	var dropped []bool
	for i, v := range vulns {
		canonID := strings.ToUpper(strings.TrimSpace(v.ID))
		if canonID == "" {
			continue
		}
		extra := extraFor(canonID, v.aliasMatched)
		if len(extra.ranges) == 0 && len(extra.peerRangesByPkg) == 0 && len(extra.aliases) == 0 {
			continue
		}
		if out == nil {
			out = cloneVulnerabilities(vulns)
		}
		cur := &out[i]
		if len(extra.aliases) > 0 {
			cur.Aliases = unionSortedAliases(cur.Aliases, extra.aliases)
		}
		if len(extra.peerRangesByPkg) > 0 {
			cur.peerRangesByPkg = mergePeerRangesByPkg(cur.peerRangesByPkg, extra.peerRangesByPkg)
		}
		if cur.FixUnknown || len(extra.ranges) == 0 {
			continue
		}
		if cur.aliasMatched && extra.exactMatch && cur.matchedVersion != "" {
			cur.affectedRanges = cloneVersionRanges(extra.ranges)
			cur.aliasMatched = false
			st, fixed, _ := evaluateVersionRangesForEcosystem(ecosystem, cur.affectedRanges, cur.matchedVersion)
			if st == versionUnknown {
				cur.Fixed = ""
				cur.FixUnknown = true
				continue
			}
			if st != versionAffected {
				if dropped == nil {
					dropped = make([]bool, len(out))
				}
				dropped[i] = true
				continue
			}
			cur.Fixed = fixed
			continue
		}
		if len(cur.affectedRanges) > 0 && cur.matchedVersion != "" {
			clonedExtra := cloneVersionRanges(extra.ranges)
			cur.affectedRanges = append(cur.affectedRanges[:len(cur.affectedRanges):len(cur.affectedRanges)], clonedExtra...)
			st, fixed, _ := evaluateVersionRangesForEcosystem(ecosystem, cur.affectedRanges, cur.matchedVersion)
			if st == versionUnknown {
				cur.Fixed = ""
				cur.FixUnknown = true
			} else {
				cur.Fixed = fixed
			}
		} else if len(extra.ranges) > 0 {
			clonedExtra := cloneVersionRanges(extra.ranges)
			cur.affectedRanges = append(cur.affectedRanges[:len(cur.affectedRanges):len(cur.affectedRanges)], clonedExtra...)
			if cur.Fixed != "" && versionRangesMatchAnyForEcosystem(ecosystem, extra.ranges, cur.Fixed) {
				cur.Fixed = ""
			}
		}
	}
	if out == nil {
		return vulns
	}
	if dropped != nil {
		filtered := make([]Vulnerability, 0, len(out))
		for i, v := range out {
			if !dropped[i] {
				filtered = append(filtered, v)
			}
		}
		return filtered
	}
	return out
}

// CoversPackageEcosystem reports whether this report's evaluated offline bundle has applicable ecosystem coverage for pkg.
func (r OSVBatchReport) CoversPackageEcosystem(pkg models.PackageInfo) bool {
	return r.bundle != nil && r.bundle.CoversPackageEcosystem(pkg)
}

// CoversThirdPartyPackage reports whether this report's evaluated offline bundle has applicable coverage for pkg.
func (r OSVBatchReport) CoversThirdPartyPackage(pkg models.PackageInfo) bool {
	return r.bundle != nil && r.bundle.CoversThirdPartyPackage(pkg)
}

// ReconcilePackageVulnerabilities applies unmatched advisory metadata, bundle metadata, and peer range/alias reconciliation.
func (r OSVBatchReport) ReconcilePackageVulnerabilities(ecosystem string, pkg models.PackageInfo, peers []models.PackageInfo, vulns []Vulnerability) []Vulnerability {
	if len(vulns) == 0 {
		return vulns
	}
	eco := strings.TrimSpace(ecosystem)
	if eco == "" {
		eco = osvEcosystem(pkg)
	}
	if len(r.unmatchedByKey) > 0 && osvQueryEligible(pkg) {
		um := r.unmatchedByKey[osvCanonUnmatchedKey(eco, pkg.Name, pkg.Version)]
		if len(um) == 0 {
			um = r.unmatchedByKey[osvCanonUnmatchedKey(osvEcosystem(pkg), pkg.Name, pkg.Version)]
		}
		if len(um) > 0 {
			vulns = applyExtraMetaToVulnerabilities(eco, vulns, func(canonID string, _ bool) unmatchedAdvisoryMeta {
				return um[canonID]
			})
			if len(vulns) == 0 {
				return vulns
			}
		}
	}
	for _, peer := range peers {
		peerName := strings.ToLower(strings.TrimSpace(peer.Name))
		peerThirdParty := models.IsThirdPartyDebPackage(peer)
		var peerExtra map[string][]versionRange
		for _, v := range vulns {
			if pr := v.peerRangesByPkg[peerName]; len(pr) > 0 {
				if cid := strings.ToUpper(strings.TrimSpace(v.ID)); cid != "" {
					for _, r := range pr {
						if peerThirdParty && strings.TrimSpace(r.ecosystem) != "" {
							continue
						}
						if peerExtra == nil {
							peerExtra = make(map[string][]versionRange)
						}
						peerExtra[cid] = append(peerExtra[cid], r)
					}
				}
			}
		}
		if len(peerExtra) > 0 {
			vulns = applyExtraMetaToVulnerabilities(eco, vulns, func(canonID string, _ bool) unmatchedAdvisoryMeta {
				return unmatchedAdvisoryMeta{ranges: peerExtra[canonID]}
			})
		}
		if r.bundle != nil {
			idsByVuln := make(map[string][]string, len(vulns))
			for _, v := range vulns {
				cid := strings.ToUpper(strings.TrimSpace(v.ID))
				if cid == "" {
					continue
				}
				ids := append([]string{cid}, v.Aliases...)
				idsByVuln[cid] = ids
			}
			vulns = applyExtraMetaToVulnerabilities(eco, vulns, func(canonID string, aliasMatched bool) unmatchedAdvisoryMeta {
				ids := idsByVuln[canonID]
				if len(ids) == 0 {
					ids = []string{canonID}
				}
				meta := r.bundle.extraMetaForAdvisoryOrAliases(canonID, ids, peer, aliasMatched)
				meta.exactMatch = false
				return meta
			})
		}
		if len(r.PerPackage) > 0 {
			peerEco := osvEcosystem(peer)
			peerEcoNorm := strings.ToLower(normalizeEcosystem(peerEco))
			peerArch := purl.CanonicalArch(peer.Arch)
			peerVer := strings.TrimSpace(peer.Version)
			peerCanonVer := canonicalVersionForCarry(peerVer, peerEco)
			sameAsTarget := strings.EqualFold(strings.TrimSpace(peer.Name), strings.TrimSpace(pkg.Name)) &&
				canonicalVersionForCarry(pkg.Version, eco) == peerCanonVer &&
				peerThirdParty == models.IsThirdPartyDebPackage(pkg)
			if !sameAsTarget {
				idsByVuln := make(map[string]map[string]struct{}, len(vulns))
				for _, v := range vulns {
					cid := strings.ToUpper(strings.TrimSpace(v.ID))
					if cid == "" {
						continue
					}
					set := map[string]struct{}{cid: {}}
					for _, a := range v.Aliases {
						if ua := strings.ToUpper(strings.TrimSpace(a)); ua != "" {
							set[ua] = struct{}{}
						}
					}
					idsByVuln[cid] = set
				}
				var matchedPeerRanges map[string][]versionRange
				for _, oc := range r.PerPackage {
					if len(oc.Vulns) == 0 || !strings.EqualFold(strings.TrimSpace(oc.Name), strings.TrimSpace(peer.Name)) {
						continue
					}
					ocEco := strings.TrimSpace(oc.Ecosystem)
					if peerThirdParty {
						if ocEco != "" && !strings.EqualFold(ocEco, models.EcosystemThirdParty) {
							continue
						}
					} else if ocEco != "" && !osvEcosystemMatches(ocEco, peerEco) && strings.ToLower(normalizeEcosystem(osvEcosystem(models.PackageInfo{Ecosystem: ocEco}))) != peerEcoNorm {
						continue
					}
					if canonicalVersionForCarry(oc.Version, peerEco) != peerCanonVer {
						continue
					}
					ocArch := purl.CanonicalArch(oc.Arch)
					if ocArch != "" && peerArch != "" && ocArch != peerArch {
						continue
					}
					for _, ov := range oc.Vulns {
						ovID := strings.ToUpper(strings.TrimSpace(ov.ID))
						for cid, want := range idsByVuln {
							shared := ovID != ""
							if shared {
								if _, ok := want[ovID]; !ok {
									shared = false
									for _, a := range ov.Aliases {
										if _, ok := want[strings.ToUpper(strings.TrimSpace(a))]; ok {
											shared = true
											break
										}
									}
								}
							}
							if !shared {
								continue
							}
							if matchedPeerRanges == nil {
								matchedPeerRanges = make(map[string][]versionRange)
							}
							if len(ov.affectedRanges) > 0 {
								matchedPeerRanges[cid] = append(matchedPeerRanges[cid], cloneVersionRanges(ov.affectedRanges)...)
							}
							if peerVer != "" && (len(ov.affectedRanges) == 0 || !versionRangesMatchAnyForEcosystem(eco, ov.affectedRanges, peerVer)) {
								matchedPeerRanges[cid] = append(matchedPeerRanges[cid], versionRange{versions: []string{peerVer}})
							}
						}
					}
				}
				if len(matchedPeerRanges) > 0 {
					vulns = applyExtraMetaToVulnerabilities(eco, vulns, func(canonID string, _ bool) unmatchedAdvisoryMeta {
						return unmatchedAdvisoryMeta{ranges: matchedPeerRanges[canonID]}
					})
				}
			}
		}
		if len(r.unmatchedByKey) > 0 && !peerThirdParty {
			um := r.unmatchedByKey[osvCanonUnmatchedKey(eco, peer.Name, peer.Version)]
			if len(um) == 0 {
				um = r.unmatchedByKey[osvCanonUnmatchedKey(osvEcosystem(peer), peer.Name, peer.Version)]
			}
			if len(um) > 0 {
				idsByVuln := make(map[string]map[string]struct{}, len(vulns))
				for _, v := range vulns {
					cid := strings.ToUpper(strings.TrimSpace(v.ID))
					if cid == "" {
						continue
					}
					set := map[string]struct{}{cid: {}}
					for _, a := range v.Aliases {
						if ua := strings.ToUpper(strings.TrimSpace(a)); ua != "" {
							set[ua] = struct{}{}
						}
					}
					idsByVuln[cid] = set
				}
				vulns = applyExtraMetaToVulnerabilities(eco, vulns, func(canonID string, _ bool) unmatchedAdvisoryMeta {
					meta := um[canonID]
					if vIDs := idsByVuln[canonID]; len(vIDs) > 0 {
						for umID, umMeta := range um {
							if umID == canonID {
								continue
							}
							shared := false
							if _, ok := vIDs[umID]; ok {
								shared = true
							} else {
								for _, a := range umMeta.aliases {
									if _, ok := vIDs[strings.ToUpper(strings.TrimSpace(a))]; ok {
										shared = true
										break
									}
								}
							}
							if !shared {
								continue
							}
							if len(umMeta.ranges) > 0 {
								meta.ranges = append(meta.ranges, cloneVersionRanges(umMeta.ranges)...)
							}
							if len(umMeta.peerRangesByPkg) > 0 {
								meta.peerRangesByPkg = mergePeerRangesByPkg(meta.peerRangesByPkg, umMeta.peerRangesByPkg)
							}
						}
					}
					meta.exactMatch = false
					return meta
				})
			}
		}
	}
	return vulns
}

// MergePackageVulnerabilities merges vulnerability lists for one package using canonical IDs and range-aware fix reconciliation.
func MergePackageVulnerabilities(ecosystem string, pkg models.PackageInfo, bundle *OfflineBundle, report *OSVBatchReport, existing, incoming []Vulnerability) []Vulnerability {
	merged := mergeVulnerabilitiesForEcosystem(ecosystem, existing, incoming)
	if bundle != nil {
		if bundle.byID == nil && report != nil && report.bundle != nil && report.bundle.byID != nil &&
			(report.bundle == bundle || report.bundle.source == bundle) && len(report.bundle.advisories) == len(bundle.Advisories) {
			bundle = report.bundle
		}
		merged = applyExtraMetaToVulnerabilities(ecosystem, merged, func(canonID string, aliasMatched bool) unmatchedAdvisoryMeta {
			return bundle.extraMetaForAdvisory(canonID, pkg, aliasMatched)
		})
	}
	if report != nil && len(report.unmatchedByKey) > 0 && osvQueryEligible(pkg) {
		um := report.unmatchedByKey[osvCanonUnmatchedKey(osvEcosystem(pkg), pkg.Name, pkg.Version)]
		if len(um) == 0 && strings.TrimSpace(ecosystem) != "" {
			um = report.unmatchedByKey[osvCanonUnmatchedKey(normalizeEcosystem(ecosystem), pkg.Name, pkg.Version)]
		}
		if len(um) > 0 {
			merged = applyExtraMetaToVulnerabilities(ecosystem, merged, func(canonID string, _ bool) unmatchedAdvisoryMeta {
				return um[canonID]
			})
		}
	}
	return merged
}

func packageKeyTupleCollisions(pkgs []models.PackageInfo) map[string]bool {
	if len(pkgs) <= 1 {
		return nil
	}
	hasAt := false
	for _, pkg := range pkgs {
		if strings.IndexByte(pkg.Name, '@') >= 0 || strings.IndexByte(pkg.Version, '@') >= 0 {
			hasAt = true
			break
		}
	}
	type tupleTag struct {
		eco        string
		arch       string
		thirdParty bool
	}
	var colliding map[string]bool
	if hasAt {
		seen := make(map[string]tupleTag, len(pkgs))
		for _, pkg := range pkgs {
			if strings.TrimSpace(pkg.Name) == "" {
				continue
			}
			key := pkgKey(pkg)
			tag := tupleTag{
				eco:        lowerEcoFast(strings.TrimSpace(osvEcosystem(pkg))),
				arch:       purl.CanonicalArch(pkg.Arch),
				thirdParty: models.IsThirdPartyDebPackage(pkg),
			}
			if prev, ok := seen[key]; ok {
				if prev != tag {
					if colliding == nil {
						colliding = make(map[string]bool)
					}
					colliding[key] = true
				}
				continue
			}
			seen[key] = tag
		}
		return colliding
	}
	type nameVer struct {
		name    string
		version string
	}
	seen := make(map[nameVer]tupleTag, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		nv := nameVer{pkg.Name, pkg.Version}
		tag := tupleTag{
			eco:        lowerEcoFast(strings.TrimSpace(osvEcosystem(pkg))),
			arch:       purl.CanonicalArch(pkg.Arch),
			thirdParty: models.IsThirdPartyDebPackage(pkg),
		}
		if prev, ok := seen[nv]; ok {
			if prev != tag {
				if colliding == nil {
					colliding = make(map[string]bool)
				}
				colliding[pkgKey(pkg)] = true
			}
			continue
		}
		seen[nv] = tag
	}
	return colliding
}

func detectPackageKeyCollision(pkgs []models.PackageInfo) bool {
	return len(packageKeyTupleCollisions(pkgs)) > 0
}

func finalizeOSVReport(report *OSVBatchReport, out map[string][]Vulnerability, pkgs []models.PackageInfo, bundle *OfflineBundle, bundleOutcomes []OSVPackageAdvisoryOutcome, bundleSucceeded bool, osvEvaluated bool, osvResults map[osvPackageKey]osvPackageResult) {
	if bundleSucceeded {
		report.bundle = bundle
	}
	report.PerPackage = buildOSVReportOutcomes(pkgs, bundle, bundleOutcomes, bundleSucceeded, osvEvaluated, osvResults, report.OSVErr != nil)
	report.unmatchedByKey = buildCanonicalUnmatchedByKey(osvResults)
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

func buildOSVReportOutcomes(pkgs []models.PackageInfo, bundle *OfflineBundle, bundleOutcomes []OSVPackageAdvisoryOutcome, bundleSucceeded bool, osvEvaluated bool, osvResults map[osvPackageKey]osvPackageResult, partialOSV bool) []OSVPackageAdvisoryOutcome {
	unmatchedByCanon := buildCanonicalUnmatchedByKey(osvResults)
	bundleByTuple := make(map[string][]Vulnerability, len(bundleOutcomes))
	for _, outcome := range bundleOutcomes {
		tupleKey := osvTupleKey(outcome.Ecosystem, outcome.Name, outcome.Version, outcome.Arch)
		bundleByTuple[tupleKey] = mergeVulnerabilitiesForEcosystem(outcome.Ecosystem, bundleByTuple[tupleKey], outcome.Vulns)
	}
	type outcomeEntry struct {
		tupleKey string
		outcome  OSVPackageAdvisoryOutcome
		pkg      models.PackageInfo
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
			if eligible && !order[idx].eligible {
				order[idx].eligible = true
				order[idx].pkg = pkg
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
			pkg:      pkg,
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
		res, ok := osvResults[entry.queryKey]
		hasOSVRes := ok && res.err == nil && !res.skipped
		hasOSV := osvEvaluated && entry.eligible && (hasOSVRes || !partialOSV)
		if hasOSV && hasOSVRes {
			vulns = mergeVulnerabilitiesForEcosystem(entry.outcome.Ecosystem, vulns, res.vulns)
			if bundle != nil && bundleSucceeded && len(res.vulns) > 0 && len(vulns) > 0 {
				vulns = applyExtraMetaToVulnerabilities(entry.outcome.Ecosystem, vulns, func(canonID string, aliasMatched bool) unmatchedAdvisoryMeta {
					return bundle.extraMetaForAdvisory(canonID, entry.pkg, aliasMatched)
				})
			}
			if len(unmatchedByCanon) > 0 && len(vulns) > 0 {
				if um := unmatchedByCanon[osvCanonUnmatchedKey(entry.outcome.Ecosystem, entry.outcome.Name, entry.outcome.Version)]; len(um) > 0 {
					vulns = applyExtraMetaToVulnerabilities(entry.outcome.Ecosystem, vulns, func(canonID string, _ bool) unmatchedAdvisoryMeta {
						return um[canonID]
					})
				}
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
	if out.ID == "" || (incoming.ID != "" && incoming.ID < out.ID) {
		out.ID = incoming.ID
	}
	if out.Summary == "" || (incoming.Summary != "" && incoming.Summary < out.Summary) {
		out.Summary = incoming.Summary
	}
	if shouldUpgradeVulnerabilitySeverity(out.Severity, out.severityDefaulted, incoming.Severity, incoming.severityDefaulted) {
		out.Severity = incoming.Severity
		out.severityDefaulted = incoming.severityDefaulted
	} else if out.severityDefaulted == incoming.severityDefaulted &&
		incoming.Severity != "" &&
		models.SeverityRank(incoming.Severity) == models.SeverityRank(out.Severity) &&
		incoming.Severity < out.Severity {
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
	out.Fixed, out.FixUnknown, out.affectedRanges, out.peerRangesByPkg, out.matchedVersion, out.aliasMatched = reconcileVulnerabilityWithRanges(ecosystem, out, incoming)
	return out
}

func reconcileVulnerabilityWithRanges(ecosystem string, existing, incoming Vulnerability) (string, bool, []versionRange, map[string][]versionRange, string, bool) {
	if !existing.aliasMatched && incoming.aliasMatched {
		return existing.Fixed, existing.FixUnknown, cloneVersionRanges(existing.affectedRanges), clonePeerRangesByPkg(existing.peerRangesByPkg), existing.matchedVersion, false
	}
	if existing.aliasMatched && !incoming.aliasMatched {
		return incoming.Fixed, incoming.FixUnknown, cloneVersionRanges(incoming.affectedRanges), clonePeerRangesByPkg(incoming.peerRangesByPkg), incoming.matchedVersion, false
	}
	aliasMatched := existing.aliasMatched && incoming.aliasMatched
	mergedPeers := mergePeerRangesByPkg(existing.peerRangesByPkg, incoming.peerRangesByPkg)
	if existing.FixUnknown || incoming.FixUnknown {
		return "", true, nil, mergedPeers, "", aliasMatched
	}
	matchedVer := existing.matchedVersion
	if matchedVer == "" {
		matchedVer = incoming.matchedVersion
	} else if incoming.matchedVersion != "" && incoming.matchedVersion != matchedVer {
		if canonicalVersionForCarry(matchedVer, ecosystem) == canonicalVersionForCarry(incoming.matchedVersion, ecosystem) {
			if incoming.matchedVersion < matchedVer {
				matchedVer = incoming.matchedVersion
			}
		} else {
			matchedVer = ""
		}
	}
	if len(existing.affectedRanges) > 0 && len(incoming.affectedRanges) > 0 && matchedVer != "" {
		mergedRanges := make([]versionRange, 0, len(existing.affectedRanges)+len(incoming.affectedRanges))
		mergedRanges = append(mergedRanges, cloneVersionRanges(existing.affectedRanges)...)
		mergedRanges = append(mergedRanges, cloneVersionRanges(incoming.affectedRanges)...)
		st, fixed, _ := evaluateVersionRangesForEcosystem(ecosystem, mergedRanges, matchedVer)
		if st == versionUnknown {
			return "", true, mergedRanges, mergedPeers, matchedVer, aliasMatched
		}
		return fixed, false, mergedRanges, mergedPeers, matchedVer, aliasMatched
	}
	fixed, unknown := reconcileVulnerabilityFixed(ecosystem, existing.Fixed, existing.FixUnknown, incoming.Fixed, incoming.FixUnknown)
	return fixed, unknown, nil, mergedPeers, "", aliasMatched
}

func reconcileVulnerabilityFixed(ecosystem, left string, leftUnknown bool, right string, rightUnknown bool) (string, bool) {
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	if leftUnknown || rightUnknown {
		return "", true
	}
	if left == "" || right == "" {
		return "", false
	}
	if left == right {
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
	if eco := strings.TrimSpace(ecosystem); eco != "" {
		if !pkgversion.SupportedEcosystem(eco) {
			eco = normalizeEcosystem(eco)
		}
		cmp, err := pkgversion.CompareEcosystem(eco, left, right)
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

// EffectiveOSVEcosystem returns the canonical OSV ecosystem used to key cache and refresh requests.
func EffectiveOSVEcosystem(pkg models.PackageInfo) string {
	return osvEcosystem(pkg)
}

// OSVPackageCacheKey returns the canonical case-preserving cache/refresh key for a package.
func OSVPackageCacheKey(pkg models.PackageInfo) string {
	return strings.ToLower(osvEcosystem(pkg)) + "\x00" + pkg.Name + "\x00" + pkg.Version
}

func osvEcosystem(pkg models.PackageInfo) string {
	raw := strings.TrimSpace(pkg.Ecosystem)
	if raw == "" {
		raw = strings.TrimSpace(pkg.Manager)
	}
	return normalizeEcosystem(raw)
}

// NormalizeOSVEcosystem canonicalizes an OSV ecosystem name and optional release qualifier.
func NormalizeOSVEcosystem(raw string) string {
	return normalizeEcosystem(raw)
}

// OSVEcosystemParts returns the canonical ecosystem family and normalized release segment.
func OSVEcosystemParts(raw string) (string, string) {
	return osvEcosystemParts(raw)
}

func lowerEcoFast(raw string) string {
	switch raw {
	case "", "linux", "ubuntu", "debian", "alpine", "red hat", "pypi", "go", "npm", "thirdparty":
		return raw
	case "Linux":
		return "linux"
	case "Ubuntu":
		return "ubuntu"
	case "Debian":
		return "debian"
	case "Alpine":
		return "alpine"
	case "Red Hat":
		return "red hat"
	case "PyPI":
		return "pypi"
	case "Go":
		return "go"
	case "ThirdParty":
		return "thirdparty"
	}
	return strings.ToLower(raw)
}

func normalizeEcosystem(raw string) string {
	raw = strings.TrimSpace(raw)
	switch raw {
	case "", "Linux":
		return "Linux"
	case "linux":
		return "linux"
	case "Ubuntu", "ubuntu", "apt", "dpkg", "deb":
		return "Ubuntu"
	case "Debian", "debian":
		return "Debian"
	case "Alpine", "alpine", "apk":
		return "Alpine"
	case "Red Hat", "dnf", "yum", "rpm":
		return "Red Hat"
	case "PyPI", "Go", "npm":
		return raw
	}
	base, release, hasRelease := strings.Cut(raw, ":")
	release = strings.TrimSpace(release)
	withRel := func(canon string) string {
		if hasRelease && release != "" {
			return canon + ":" + release
		}
		return canon
	}
	if family := pkgversion.RPMDistribution(base); family != "" {
		return withRel(family)
	}
	switch strings.ToLower(strings.TrimSpace(base)) {
	case "ubuntu", "apt", "dpkg", "deb":
		return withRel("Ubuntu")
	case "debian":
		return withRel("Debian")
	case "alpine", "apk":
		if hasRelease && release != "" {
			if !strings.HasPrefix(strings.ToLower(release), "v") {
				release = "v" + release
			}
			return "Alpine:" + release
		}
		return "Alpine"
	case "dnf", "yum", "rpm":
		return withRel("Red Hat")
	}
	return raw
}

// IsLinuxMetaSource reports whether a package source name is an excluded Debian/Ubuntu linux-meta metapackage.
func IsLinuxMetaSource(source string) bool {
	return isLinuxMetaSource(source)
}

func isLinuxMetaSource(source string) bool {
	source = strings.ToLower(strings.TrimSpace(source))
	return source == "linux-meta" || strings.HasPrefix(source, "linux-meta-")
}

func osvEcosystemParts(raw string) (base, release string) {
	raw = strings.TrimSpace(raw)
	switch raw {
	case "":
		return "", ""
	case "Linux", "linux":
		return "linux", ""
	case "Ubuntu", "ubuntu", "apt", "dpkg", "deb":
		return "ubuntu", ""
	case "Debian", "debian":
		return "debian", ""
	case "Alpine", "alpine", "apk":
		return "alpine", ""
	case "Red Hat", "red hat", "rhel", "rpm", "dnf", "yum":
		return "red hat", ""
	}
	headRaw, tail, hasTail := strings.Cut(raw, ":")
	head := lowerEcoFast(strings.TrimSpace(headRaw))
	firstDigitSegment := func() string {
		if !hasTail {
			return ""
		}
		rem := tail
		for {
			seg, next, more := strings.Cut(rem, ":")
			seg = strings.TrimSpace(seg)
			if seg != "" && seg[0] >= '0' && seg[0] <= '9' {
				return seg
			}
			if !more {
				return ""
			}
			rem = next
		}
	}
	secondPart := func() string {
		if !hasTail {
			return ""
		}
		seg, _, _ := strings.Cut(tail, ":")
		return strings.TrimSpace(seg)
	}
	family := pkgversion.NormalizeEcosystem(head)
	switch family {
	case "ubuntu", "apt", "dpkg", "deb":
		return "ubuntu", firstDigitSegment()
	case "debian":
		return "debian", secondPart()
	case "alpine", "apk":
		return "alpine", strings.TrimLeft(secondPart(), "vV")
	case "rhel", "dnf", "yum", "rpm":
		return "red hat", firstDigitSegment()
	case "oracle", "centos", "fedora":
		release = firstDigitSegment()
		if release == "" {
			release = secondPart()
		}
		return family, release
	case "rocky", "almalinux", "amazon", "suse", "opensuse":
		return family, firstDigitSegment()
	default:
		return head, secondPart()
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
		out[i] = cloneVulnerability(v)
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

func osvEffectiveSummary(v osvVuln) string {
	if v.Summary != "" {
		return v.Summary
	}
	if v.Details != "" {
		return truncate(v.Details, 240)
	}
	return ""
}

func unionSortedAliases(groups ...[]string) []string {
	var seen map[string]struct{}
	var out []string
	for _, group := range groups {
		for _, alias := range group {
			trimmed := strings.TrimSpace(alias)
			if trimmed == "" {
				continue
			}
			if seen == nil {
				seen = make(map[string]struct{}, len(group))
			}
			if _, dup := seen[trimmed]; !dup {
				seen[trimmed] = struct{}{}
				out = append(out, trimmed)
			}
		}
	}
	if len(out) > 1 {
		sort.Strings(out)
	}
	return out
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
	return detail
}

func vulnerabilityFromOSV(v osvVuln, fixed string) Vulnerability {
	summary := v.Summary
	if summary == "" && v.Details != "" {
		summary = truncate(v.Details, 240)
	}
	explicitSev := osvExplicitSeverity(v)
	sev := explicitSev
	defaulted := false
	if sev == "" {
		sev = models.SeverityMedium
		defaulted = true
	}
	return Vulnerability{
		ID:                v.ID,
		Summary:           summary,
		Severity:          sev,
		severityDefaulted: defaulted,
		Aliases:           append([]string(nil), v.Aliases...),
		Fixed:             fixed,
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

func osvExplicitSeverity(v osvVuln) models.Severity {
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
	return ""
}

func osvSeverity(v osvVuln) models.Severity {
	if severity := osvExplicitSeverity(v); severity != "" {
		return severity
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
	limit        string
	ecosystem    string
	rangeType    string
}

func osvIntervalComparisonEcosystem(fallbackEco string, interval osvVersionInterval) string {
	if strings.EqualFold(strings.TrimSpace(interval.rangeType), "SEMVER") {
		return "semver"
	}
	if strings.TrimSpace(interval.ecosystem) != "" {
		return interval.ecosystem
	}
	return fallbackEco
}

func osvRangeEffectiveLimit(events []osvEvent) string {
	return osvRangeEffectiveLimitForEcosystem("", events)
}

func osvRangeEffectiveLimitForEcosystem(ecosystem string, events []osvEvent) string {
	lim, _ := osvRangeEffectiveLimitForEcosystemChecked(ecosystem, events)
	return lim
}

func osvRangeEffectiveLimitForEcosystemChecked(ecosystem string, events []osvEvent) (string, bool) {
	// Per OSV BeforeLimits, a version is within range limits if it is below any limit, with "*" meaning infinity.
	maxLim := ""
	hasWildcard := false
	for _, ev := range events {
		lim := strings.TrimSpace(ev.Limit)
		if lim == "" {
			continue
		}
		if lim == "*" {
			hasWildcard = true
			continue
		}
		if !validOSVVersionBound(ecosystem, lim, "*") {
			return "", false
		}
		if maxLim == "" {
			maxLim = lim
			continue
		}
		cmp, ok := comparePackageVersionStrict(ecosystem, lim, maxLim)
		if !ok {
			return "", false
		}
		if cmp > 0 {
			maxLim = lim
		}
	}
	if hasWildcard {
		return "", true
	}
	return maxLim, true
}

func osvAffectedIntervals(affected osvAffected) []osvVersionInterval {
	return osvAffectedIntervalsForEcosystem(affected.Package.Ecosystem, affected)
}

type sortedOSVEvent struct {
	ver  string
	kind int // 0=fixed, 1=introduced, 2=last_affected
	zero bool
}

func validateOSVRangeEventsChecked(cmpEco string, events []osvEvent) ([]sortedOSVEvent, string, bool, bool) {
	rangeLimit, limOK := osvRangeEffectiveLimitForEcosystemChecked(cmpEco, events)
	if !limOK {
		return nil, "", false, false
	}
	out := make([]sortedOSVEvent, 0, len(events))
	hasIntroduced := false
	hasFixed := false
	hasLastAffected := false
	for _, ev := range events {
		intro := strings.TrimSpace(ev.Introduced)
		fixed := strings.TrimSpace(ev.Fixed)
		lastAff := strings.TrimSpace(ev.LastAffected)
		lim := strings.TrimSpace(ev.Limit)
		nonEmpty := 0
		if intro != "" {
			nonEmpty++
		}
		if fixed != "" {
			nonEmpty++
		}
		if lastAff != "" {
			nonEmpty++
		}
		if lim != "" {
			nonEmpty++
		}
		if nonEmpty != 1 {
			return nil, "", hasIntroduced, false
		}
		if intro != "" {
			hasIntroduced = true
			if !validOSVVersionBound(cmpEco, intro, "0") {
				return nil, "", hasIntroduced, false
			}
			out = append(out, sortedOSVEvent{ver: intro, kind: 1, zero: intro == "0"})
		} else if fixed != "" {
			hasFixed = true
			if !validOSVVersionBound(cmpEco, fixed, "") {
				return nil, "", hasIntroduced, false
			}
			out = append(out, sortedOSVEvent{ver: fixed, kind: 0})
		} else if lastAff != "" {
			hasLastAffected = true
			if !validOSVVersionBound(cmpEco, lastAff, "") {
				return nil, "", hasIntroduced, false
			}
			out = append(out, sortedOSVEvent{ver: lastAff, kind: 2})
		}
	}
	if !hasIntroduced || (hasFixed && hasLastAffected) {
		return nil, "", hasIntroduced, false
	}
	if len(out) > 1 {
		sortFailed := false
		sort.SliceStable(out, func(i, j int) bool {
			if sortFailed {
				return false
			}
			a, b := out[i], out[j]
			if a.zero != b.zero {
				return a.zero
			}
			if a.ver != b.ver {
				c, ok := comparePackageVersionStrict(cmpEco, a.ver, b.ver)
				if !ok {
					sortFailed = true
					return false
				}
				if c != 0 {
					return c < 0
				}
			}
			if a.kind != b.kind {
				return a.kind < b.kind
			}
			return a.ver < b.ver
		})
		if sortFailed {
			return nil, "", hasIntroduced, false
		}
	}
	pending := false
	for _, ev := range out {
		switch ev.kind {
		case 1:
			if rangeLimit != "" && !ev.zero {
				if cmp, ok := comparePackageVersionStrict(cmpEco, ev.ver, rangeLimit); !ok || cmp >= 0 {
					return nil, "", hasIntroduced, false
				}
			}
			pending = true
		case 0, 2:
			if !pending {
				return nil, "", hasIntroduced, false
			}
			pending = false
		}
	}
	return out, rangeLimit, hasIntroduced, true
}

func sortedOSVRangeEventsChecked(cmpEco string, events []osvEvent) ([]sortedOSVEvent, bool, bool) {
	sorted, _, hasIntroduced, ok := validateOSVRangeEventsChecked(cmpEco, events)
	return sorted, hasIntroduced, ok
}

func osvAffectedIntervalsForEcosystem(ecosystem string, affected osvAffected) []osvVersionInterval {
	intervals, _ := osvAffectedIntervalsForEcosystemChecked(ecosystem, affected)
	return intervals
}

func osvAffectedIntervalsForEcosystemChecked(ecosystem string, affected osvAffected) ([]osvVersionInterval, bool) {
	cmpEco := ecosystem
	if cmpEco == "" {
		cmpEco = affected.Package.Ecosystem
	}
	intervals := make([]osvVersionInterval, 0)
	inconclusive := false
	for _, rng := range affected.Ranges {
		if strings.EqualFold(strings.TrimSpace(rng.Type), "GIT") {
			continue
		}
		rangeType := ""
		rangeEco := cmpEco
		if strings.EqualFold(strings.TrimSpace(rng.Type), "SEMVER") {
			rangeType = "SEMVER"
			rangeEco = "semver"
		}
		sortedEvents, rangeLimit, hasIntroduced, rangeOK := validateOSVRangeEventsChecked(rangeEco, rng.Events)
		if !rangeOK {
			inconclusive = true
			continue
		}
		introduced := ""
		pending := false
		flush := func(fixed, lastAffected string) {
			intervals = append(intervals, osvVersionInterval{
				introduced:   introduced,
				fixed:        fixed,
				lastAffected: lastAffected,
				limit:        rangeLimit,
				ecosystem:    cmpEco,
				rangeType:    rangeType,
			})
			introduced = ""
			pending = false
		}
		for _, event := range sortedEvents {
			switch event.kind {
			case 1:
				if !pending {
					introduced = event.ver
					pending = true
				}
			case 0:
				if pending || !hasIntroduced {
					flush(event.ver, "")
				}
			case 2:
				if pending || !hasIntroduced {
					flush("", event.ver)
				}
			}
		}
		if pending {
			flush("", "")
		}
	}
	return intervals, inconclusive
}

func osvIntervalMatchesVersionChecked(ecosystem string, interval osvVersionInterval, ver string) (matched bool, ok bool) {
	cmpEco := osvIntervalComparisonEcosystem(ecosystem, interval)
	if interval.introduced != "" && interval.introduced != "0" {
		cmp, cmpOK := comparePackageVersionStrict(cmpEco, ver, interval.introduced)
		if !cmpOK {
			return false, false
		}
		if cmp < 0 {
			return false, true
		}
	}
	if interval.fixed != "" {
		cmp, cmpOK := comparePackageVersionStrict(cmpEco, ver, interval.fixed)
		if !cmpOK {
			return false, false
		}
		if cmp >= 0 {
			return false, true
		}
	}
	if interval.lastAffected != "" {
		cmp, cmpOK := comparePackageVersionStrict(cmpEco, ver, interval.lastAffected)
		if !cmpOK {
			return false, false
		}
		if cmp > 0 {
			return false, true
		}
	}
	if interval.limit != "" && interval.limit != "*" {
		cmp, cmpOK := comparePackageVersionStrict(cmpEco, ver, interval.limit)
		if !cmpOK {
			return false, false
		}
		if cmp >= 0 {
			return false, true
		}
	}
	return true, true
}

func osvIntervalMatchesVersionForEcosystem(ecosystem string, interval osvVersionInterval, ver string) bool {
	matched, ok := osvIntervalMatchesVersionChecked(ecosystem, interval, ver)
	if !ok {
		return true
	}
	return matched
}

func osvAffectedHasVersion(ecosystem string, versions []string, ver string) bool {
	for _, candidate := range versions {
		if explicitVersionMatchesForEcosystem(ecosystem, candidate, ver) {
			return true
		}
	}
	return false
}

func osvAffectedVersionMatchedForEcosystem(ecosystem string, intervals []osvVersionInterval, affected osvAffected, ver string) bool {
	verEco := affected.Package.Ecosystem
	if strings.TrimSpace(verEco) == "" {
		verEco = ecosystem
	}
	if osvAffectedHasVersion(verEco, affected.Versions, ver) {
		return true
	}
	if len(intervals) > 0 {
		for _, interval := range intervals {
			if osvIntervalMatchesVersionForEcosystem(ecosystem, interval, ver) {
				return true
			}
		}
		return false
	}
	return len(affected.Versions) == 0 && len(affected.Ranges) == 0
}

func affectedMatchesVersion(affected osvAffected, installed string) (bool, string) {
	return affectedMatchesVersionForEcosystem(affected.Package.Ecosystem, affected, installed)
}

func affectedMatchesVersionForEcosystem(ecosystem string, affected osvAffected, installed string) (bool, string) {
	matched, fixed, _ := affectedMatchesVersionChecked(ecosystem, affected, installed)
	return matched, fixed
}

func affectedMatchesVersionChecked(ecosystem string, affected osvAffected, installed string) (bool, string, bool) {
	installed = strings.TrimSpace(installed)
	if installed == "" {
		if len(affected.Versions) == 0 && len(affected.Ranges) == 0 {
			return true, "", false
		}
		return false, "", true
	}
	cmpEco := ecosystem
	if cmpEco == "" {
		cmpEco = affected.Package.Ecosystem
	}
	intervals, inconclusive := osvAffectedIntervalsForEcosystemChecked(cmpEco, affected)
	matchedInterval := false
	for _, interval := range intervals {
		m, ok := osvIntervalMatchesVersionChecked(cmpEco, interval, installed)
		if !ok {
			inconclusive = true
			continue
		}
		if m {
			matchedInterval = true
		}
	}
	if !matchedInterval {
		if osvAffectedHasVersion(cmpEco, affected.Versions, installed) || (len(affected.Versions) == 0 && len(affected.Ranges) == 0) {
			return true, "", inconclusive
		}
		return false, "", inconclusive
	}
	if inconclusive {
		return true, "", true
	}
	compList := make([]string, 0, len(intervals))
	for _, interval := range intervals {
		compList = append(compList, osvIntervalComparisonEcosystem(cmpEco, interval))
	}
	orderEco, mixedOrder, orderOK := resolveFixSelectionEcosystem(cmpEco, compList)
	if !orderOK {
		return true, "", false
	}
	var unionIdx *versionRangeUnionIndex
	if len(intervals) > 4 {
		unionIdx = buildVersionRangeUnionIndex(cmpEco, osvSingleAffectedToVersionRanges(affected, cmpEco))
	}
	bestFixed := ""
	for _, interval := range intervals {
		if interval.fixed == "" {
			continue
		}
		ivEco := osvIntervalComparisonEcosystem(cmpEco, interval)
		if cmp, ok := comparePackageVersionStrict(ivEco, installed, interval.fixed); !ok || cmp >= 0 {
			continue
		}
		if mixedOrder {
			if cmp, ok := comparePackageVersionStrict(orderEco, installed, interval.fixed); !ok || cmp >= 0 {
				continue
			}
		}
		if bestFixed != "" {
			c, ok := comparePackageVersionStrict(orderEco, interval.fixed, bestFixed)
			if !ok || c > 0 || (c == 0 && interval.fixed >= bestFixed) {
				continue
			}
		}
		if unionIdx != nil {
			if unionIdx.matches(interval.fixed, cmpEco) {
				continue
			}
		} else if osvAffectedVersionMatchedForEcosystem(cmpEco, intervals, affected, interval.fixed) {
			continue
		}
		bestFixed = interval.fixed
	}
	return true, bestFixed, false
}

func osvSingleAffectedToVersionRanges(affected osvAffected, cmpEco string) []versionRange {
	intervals := osvAffectedIntervalsForEcosystem(cmpEco, affected)
	if len(intervals) > 0 {
		out := make([]versionRange, 0, len(intervals))
		for i, iv := range intervals {
			var vers []string
			if i == 0 && len(affected.Versions) > 0 {
				vers = append([]string(nil), affected.Versions...)
			}
			out = append(out, versionRange{
				introduced:   iv.introduced,
				fixed:        iv.fixed,
				lastAffected: iv.lastAffected,
				limit:        iv.limit,
				versions:     vers,
				ecosystem:    cmpEco,
				rangeType:    iv.rangeType,
			})
		}
		return out
	}
	if len(affected.Versions) > 0 {
		return []versionRange{{
			versions:  append([]string(nil), affected.Versions...),
			ecosystem: cmpEco,
		}}
	}
	if len(affected.Ranges) == 0 {
		return []versionRange{{introduced: "0", ecosystem: cmpEco}}
	}
	return nil
}

func osvAffectedToVersionRanges(affectedList []osvAffected, pkg models.PackageInfo, queryEco string) []versionRange {
	var out []versionRange
	for _, affected := range affectedList {
		if pkg.Name != "" && affected.Package.Name != "" {
			pName := strings.TrimSpace(pkg.Name)
			aName := strings.TrimSpace(affected.Package.Name)
			if isCaseSensitivePackageEcosystem(queryEco, pkg.Manager) || isCaseSensitivePackageEcosystem(affected.Package.Ecosystem, "") {
				if aName != pName {
					continue
				}
			} else if !strings.EqualFold(aName, pName) {
				continue
			}
		}
		if models.IsThirdPartyDebPackage(pkg) {
			if affBase, _ := osvEcosystemParts(affected.Package.Ecosystem); affBase == "ubuntu" || affBase == "debian" {
				continue
			}
		}
		if !osvEcosystemMatches(affected.Package.Ecosystem, queryEco) {
			continue
		}
		cmpEco := queryEco
		if cmpEco == "" {
			cmpEco = affected.Package.Ecosystem
		}
		out = append(out, osvSingleAffectedToVersionRanges(affected, cmpEco)...)
	}
	return out
}

func osvAffectedToPeerRanges(affectedList []osvAffected, pkg models.PackageInfo, queryEco string) map[string][]versionRange {
	var out map[string][]versionRange
	pkgName := strings.TrimSpace(pkg.Name)
	for _, affected := range affectedList {
		affName := strings.TrimSpace(affected.Package.Name)
		if affName == "" || (pkgName != "" && strings.EqualFold(affName, pkgName)) {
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
		cmpEco := queryEco
		if cmpEco == "" {
			cmpEco = affected.Package.Ecosystem
		}
		ranges := osvSingleAffectedToVersionRanges(affected, cmpEco)
		if len(ranges) == 0 {
			continue
		}
		if strings.TrimSpace(affected.Package.Ecosystem) == "" {
			for i := range ranges {
				ranges[i].ecosystem = ""
			}
		}
		key := strings.ToLower(affName)
		if out == nil {
			out = make(map[string][]versionRange, 1)
		}
		out[key] = append(out[key], ranges...)
	}
	return out
}

func matchOSVVuln(v osvVuln, pkg models.PackageInfo, queryEco string) (bool, string) {
	matched, fixed, _ := matchOSVVulnChecked(v, pkg, queryEco)
	return matched, fixed
}

func matchOSVVulnChecked(v osvVuln, pkg models.PackageInfo, queryEco string) (bool, string, bool) {
	if len(v.Affected) == 0 {
		return true, "", false
	}
	installed := strings.TrimSpace(pkg.Version)
	type matchedScope struct {
		affected          osvAffected
		intervals         []osvVersionInterval
		cmpEco            string
		rangeInconclusive bool
	}
	var scopes []matchedScope
	for _, affected := range v.Affected {
		if pkg.Name != "" && affected.Package.Name != "" {
			pName := strings.TrimSpace(pkg.Name)
			aName := strings.TrimSpace(affected.Package.Name)
			if isCaseSensitivePackageEcosystem(queryEco, pkg.Manager) || isCaseSensitivePackageEcosystem(affected.Package.Ecosystem, "") {
				if aName != pName {
					continue
				}
			} else if !strings.EqualFold(aName, pName) {
				continue
			}
		}
		if models.IsThirdPartyDebPackage(pkg) {
			if affBase, _ := osvEcosystemParts(affected.Package.Ecosystem); affBase == "ubuntu" || affBase == "debian" {
				continue
			}
		}
		if !osvEcosystemMatches(affected.Package.Ecosystem, queryEco) {
			continue
		}
		cmpEco := queryEco
		if cmpEco == "" {
			cmpEco = affected.Package.Ecosystem
		}
		ivs, ivInc := osvAffectedIntervalsForEcosystemChecked(cmpEco, affected)
		scopes = append(scopes, matchedScope{affected: affected, intervals: ivs, cmpEco: cmpEco, rangeInconclusive: ivInc})
	}
	if len(scopes) == 0 {
		return false, "", false
	}
	if installed == "" {
		hasUnconstrained := false
		hasConstrained := false
		for _, sc := range scopes {
			if len(sc.affected.Versions) == 0 && len(sc.affected.Ranges) == 0 {
				hasUnconstrained = true
			} else {
				hasConstrained = true
			}
		}
		if hasConstrained {
			return hasUnconstrained, "", true
		}
		return hasUnconstrained, "", false
	}
	matchedInterval := false
	matchedVersionOrOpen := false
	inconclusive := false
	totalIntervals := 0
	for _, sc := range scopes {
		if sc.rangeInconclusive {
			inconclusive = true
		}
		totalIntervals += len(sc.intervals)
		verEco := sc.affected.Package.Ecosystem
		if strings.TrimSpace(verEco) == "" {
			verEco = sc.cmpEco
		}
		for _, v := range sc.affected.Versions {
			if strings.TrimSpace(v) == "" {
				inconclusive = true
				break
			}
		}
		if osvAffectedHasVersion(verEco, sc.affected.Versions, installed) || (len(sc.affected.Versions) == 0 && len(sc.affected.Ranges) == 0) {
			matchedVersionOrOpen = true
		}
		for _, interval := range sc.intervals {
			m, ok := osvIntervalMatchesVersionChecked(sc.cmpEco, interval, installed)
			if !ok {
				inconclusive = true
				continue
			}
			if m {
				matchedInterval = true
			}
		}
	}
	if !matchedInterval {
		if matchedVersionOrOpen {
			return true, "", inconclusive
		}
		return false, "", inconclusive
	}
	if inconclusive {
		return true, "", true
	}
	compList := make([]string, 0, totalIntervals)
	for _, sc := range scopes {
		for _, interval := range sc.intervals {
			compList = append(compList, osvIntervalComparisonEcosystem(sc.cmpEco, interval))
		}
	}
	orderEco, mixedOrder, orderOK := resolveFixSelectionEcosystem(queryEco, compList)
	if !orderOK {
		return true, "", false
	}
	var unionIdx *versionRangeUnionIndex
	if totalIntervals > 4 {
		allRanges := make([]versionRange, 0, totalIntervals+len(scopes))
		for _, sc := range scopes {
			allRanges = append(allRanges, osvSingleAffectedToVersionRanges(sc.affected, sc.cmpEco)...)
		}
		unionIdx = buildVersionRangeUnionIndex(queryEco, allRanges)
	}
	versionAffectedInUnion := func(ver string) bool {
		if unionIdx != nil {
			return unionIdx.matches(ver, queryEco)
		}
		for _, sc := range scopes {
			if osvAffectedVersionMatchedForEcosystem(sc.cmpEco, sc.intervals, sc.affected, ver) {
				return true
			}
		}
		return false
	}
	bestFixed := ""
	for _, sc := range scopes {
		for _, interval := range sc.intervals {
			if interval.fixed == "" {
				continue
			}
			ivEco := osvIntervalComparisonEcosystem(sc.cmpEco, interval)
			if cmp, ok := comparePackageVersionStrict(ivEco, installed, interval.fixed); !ok || cmp >= 0 {
				continue
			}
			if mixedOrder {
				if cmp, ok := comparePackageVersionStrict(orderEco, installed, interval.fixed); !ok || cmp >= 0 {
					continue
				}
			}
			if bestFixed != "" {
				c, ok := comparePackageVersionStrict(orderEco, interval.fixed, bestFixed)
				if !ok || c > 0 || (c == 0 && interval.fixed >= bestFixed) {
					continue
				}
			}
			if versionAffectedInUnion(interval.fixed) {
				continue
			}
			bestFixed = interval.fixed
		}
	}
	return true, bestFixed, false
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
		dedupName := strings.TrimSpace(pkg.Name)
		key := strings.Join([]string{
			dedupName, strings.ToLower(pkg.Ecosystem), strings.ToUpper(strings.TrimSpace(pkg.RangeType)),
			pkg.Introduced, pkg.Fixed, pkg.LastAffected, pkg.Limit, strings.Join(pkg.Versions, ","),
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
		emittedRange := false
		for _, rng := range entry.Ranges {
			if strings.EqualFold(strings.TrimSpace(rng.Type), "GIT") {
				continue
			}
			rangeType := ""
			rangeEco := ecosystem
			if strings.EqualFold(strings.TrimSpace(rng.Type), "SEMVER") {
				rangeType = "SEMVER"
				rangeEco = "semver"
			}
			sortedEvents, rangeLimit, hasIntroduced, rangeOK := validateOSVRangeEventsChecked(rangeEco, rng.Events)
			if !rangeOK {
				// Keep an invalid boundary on one inseparable range so downstream triage treats it as inconclusive rather than open [0, inf).
				emittedRange = true
				invalidPkg := models.AdvisoryAffectedPackage{Name: name, Ecosystem: ecosystem, RangeType: rangeType, Versions: versions}
				attachedInvalid := false
				for _, ev := range rng.Events {
					if intro := strings.TrimSpace(ev.Introduced); intro != "" && !validOSVVersionBound(rangeEco, intro, "0") {
						invalidPkg.Introduced = intro
						attachedInvalid = true
						break
					} else if fixed := strings.TrimSpace(ev.Fixed); fixed != "" && !validOSVVersionBound(rangeEco, fixed, "") {
						invalidPkg.Introduced = "0"
						invalidPkg.Fixed = fixed
						attachedInvalid = true
						break
					} else if lastAff := strings.TrimSpace(ev.LastAffected); lastAff != "" && !validOSVVersionBound(rangeEco, lastAff, "") {
						invalidPkg.Introduced = "0"
						invalidPkg.LastAffected = lastAff
						attachedInvalid = true
						break
					} else if lim := strings.TrimSpace(ev.Limit); lim != "" && !validOSVVersionBound(rangeEco, lim, "*") {
						invalidPkg.Introduced = "0"
						invalidPkg.Limit = lim
						attachedInvalid = true
						break
					}
				}
				if !attachedInvalid {
					// Encode structurally invalid (inverted, empty, or unmatched) range explicitly via invalid closing sentinel.
					invalidPkg.Introduced = "0"
					invalidPkg.Fixed = "0"
				}
				add(invalidPkg)
				continue
			}
			introduced := ""
			pending := false
			flush := func(fixed, lastAffected string) {
				emittedRange = true
				add(models.AdvisoryAffectedPackage{
					Name:         name,
					Ecosystem:    ecosystem,
					RangeType:    rangeType,
					Introduced:   introduced,
					Fixed:        fixed,
					LastAffected: lastAffected,
					Limit:        rangeLimit,
					Versions:     versions,
				})
				introduced = ""
				pending = false
			}
			for _, event := range sortedEvents {
				switch event.kind {
				case 1:
					if !pending {
						introduced = event.ver
						pending = true
					}
				case 0:
					if pending || !hasIntroduced {
						flush(event.ver, "")
					}
				case 2:
					if pending || !hasIntroduced {
						flush("", event.ver)
					}
				}
			}
			if pending {
				flush("", "")
			}
		}
		if !emittedRange && len(versions) > 0 {
			add(models.AdvisoryAffectedPackage{Name: name, Ecosystem: ecosystem, Versions: versions})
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
