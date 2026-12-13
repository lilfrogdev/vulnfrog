package analyzer

import (
	"bytes"
	"context"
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
)

const (
	defaultOSVEndpoint = "https://api.osv.dev"
	osvBatchSize       = 100
	osvBatchWorkers    = 4
	osvCacheTTL        = 30 * time.Minute
	osvDetailWorkers   = 6
	osvDetailLimit     = 100
	osvMaxBodyBytes    = 8 << 20
	osvMaxCacheEntries = 16384
)

type Vulnerability struct {
	ID       string
	Summary  string
	Severity models.Severity
	Aliases  []string
	Fixed    string
}

type OSVQuerier interface {
	QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error)
}

type OSVClient struct {
	endpoint   string
	httpClient *http.Client
	bundle     *OfflineBundle
	airgap     bool

	mu              sync.RWMutex
	cache           map[string]osvCacheEntry
	advisoryCache   map[string]advisoryCacheEntry
	rawDetails      map[string]osvDetailEntry
	maxCacheEntries int
}

type osvDetailEntry struct {
	vuln    osvVuln
	expires time.Time
}

type osvCacheEntry struct {
	vulns   []Vulnerability
	expires time.Time
}

type advisoryCacheEntry struct {
	advisory models.TriageAdvisory
	expires  time.Time
}

type osvQuery struct {
	pkg       models.PackageInfo
	ecosystem string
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
	Vulns []osvVuln `json:"vulns"`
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
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		endpoint = defaultOSVEndpoint
	}
	if httpClient == nil {
		var transport http.RoundTripper = http.DefaultTransport
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			cloned := base.Clone()
			cloned.TLSClientConfig = netutil.ClientTLSConfig()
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
		endpoint:        endpoint,
		httpClient:      httpClient,
		cache:           make(map[string]osvCacheEntry),
		advisoryCache:   make(map[string]advisoryCacheEntry),
		rawDetails:      make(map[string]osvDetailEntry),
		maxCacheEntries: osvMaxCacheEntries,
	}
}

func (c *OSVClient) SetOfflineBundle(bundle *OfflineBundle, airgap bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.bundle = bundle
	c.airgap = airgap
	c.mu.Unlock()
}

// ClearCache drops all cached package, advisory, and detail entries.
func (c *OSVClient) ClearCache() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.cache = make(map[string]osvCacheEntry)
	c.advisoryCache = make(map[string]advisoryCacheEntry)
	c.rawDetails = make(map[string]osvDetailEntry)
	c.mu.Unlock()
}

func (c *OSVClient) offlineConfig() (*OfflineBundle, bool) {
	c.mu.RLock()
	bundle, airgap := c.bundle, c.airgap
	c.mu.RUnlock()
	return bundle, airgap
}

func (c *OSVClient) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error) {
	return c.queryBatch(ctx, pkgs, false)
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

	bundle, airgap := c.offlineConfig()
	if bundle != nil {
		bundled, err := bundle.QueryBatch(ctx, pkgs)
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
		return out, nil
	}

	now := time.Now()
	seen := make(map[string]struct{}, len(pkgs))
	var misses []osvQuery
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		key := pkgKey(pkg)
		ecosystem := osvEcosystem(pkg)
		dedupeKey := ecosystem + "\x00" + key
		if _, ok := seen[dedupeKey]; ok {
			continue
		}
		seen[dedupeKey] = struct{}{}
		if !refresh {
			if cached, ok := c.cached(ecosystem, pkg, now); ok {
				if len(cached) > 0 {
					out[key] = mergeVulnerabilities(out[key], cached)
				}
				continue
			}
		}
		misses = append(misses, osvQuery{pkg: pkg, ecosystem: ecosystem})
	}
	if len(misses) == 0 {
		return out, nil
	}

	type chunkResult struct {
		queries []osvQuery
		vulns   [][]osvVuln
		err     error
	}
	numChunks := (len(misses) + osvBatchSize - 1) / osvBatchSize
	results := make([]chunkResult, numChunks)
	for chunkIdx := range results {
		start := chunkIdx * osvBatchSize
		end := start + osvBatchSize
		if end > len(misses) {
			end = len(misses)
		}
		results[chunkIdx].queries = misses[start:end]
	}

	var failed atomic.Bool
	workers := min(osvBatchWorkers, numChunks)
	// Pre-fill and close so early worker exits can never block the producer.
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
				vulns, err := c.batch(ctx, results[chunkIdx].queries)
				if err != nil {
					results[chunkIdx].err = err
					failed.Store(true)
					return
				}
				results[chunkIdx].vulns = vulns
			}
		}()
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return out, err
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
					continue
				}
				detailSeen[v.ID] = struct{}{}
				detailIDs = append(detailIDs, v.ID)
			}
		}
	}

	details := c.fetchDetails(ctx, detailIDs)

	for i := range results {
		chunk := results[i]
		if chunk.err != nil || chunk.vulns == nil {
			continue
		}
		for queryIdx, query := range chunk.queries {
			vulns := make([]Vulnerability, 0)
			if queryIdx < len(chunk.vulns) {
				for _, v := range chunk.vulns[queryIdx] {
					if osvMinimal(v) {
						if detail, ok := details[v.ID]; ok {
							v = mergeOSVVuln(detail, v)
						}
					}
					vulns = append(vulns, vulnerabilityFromOSV(v, query.pkg))
				}
			}
			c.store(query.ecosystem, query.pkg, vulns, now)
			if len(vulns) > 0 {
				out[pkgKey(query.pkg)] = mergeVulnerabilities(out[pkgKey(query.pkg)], vulns)
			}
		}
	}

	return out, batchErr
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
	bundle, airgap := c.offlineConfig()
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
		return nil, fmt.Errorf("advisory %s is unavailable in airgap mode", vulnID)
	}
	key := strings.ToUpper(vulnID)
	now := time.Now()
	c.mu.RLock()
	entry, ok := c.advisoryCache[key]
	c.mu.RUnlock()
	if ok && now.Before(entry.expires) {
		advisory := cloneTriageAdvisory(entry.advisory)
		return &advisory, nil
	}

	vuln, err := c.fetchDetail(ctx, vulnID)
	if err != nil {
		return nil, err
	}
	advisory := advisoryFromOSVVuln(vuln, vulnID)
	c.mu.Lock()
	if c.advisoryCache == nil {
		c.advisoryCache = make(map[string]advisoryCacheEntry)
	}
	if _, exists := c.advisoryCache[key]; !exists {
		evictCacheLocked(c.advisoryCache, c.cacheLimit(), now, func(entry advisoryCacheEntry) time.Time { return entry.expires })
	}
	c.advisoryCache[key] = advisoryCacheEntry{advisory: cloneTriageAdvisory(advisory), expires: now.Add(osvCacheTTL)}
	c.mu.Unlock()
	return &advisory, nil
}

func (c *OSVClient) batch(ctx context.Context, queries []osvQuery) ([][]osvVuln, error) {
	payload := osvBatchRequest{Queries: make([]osvQuerySpec, len(queries))}
	for i, q := range queries {
		payload.Queries[i] = osvQuerySpec{
			Package: osvPackageRef{Name: q.pkg.Name, Ecosystem: q.ecosystem},
			Version: q.pkg.Version,
		}
	}
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(payload); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/querybatch", &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, osvMaxBodyBytes))
		return nil, fmt.Errorf("osv querybatch status %d", resp.StatusCode)
	}
	var parsed osvBatchResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, osvMaxBodyBytes)).Decode(&parsed); err != nil {
		return nil, err
	}
	if len(parsed.Results) != len(queries) {
		return nil, fmt.Errorf("osv querybatch result count mismatch: got %d, want %d", len(parsed.Results), len(queries))
	}
	results := make([][]osvVuln, len(queries))
	for i := range parsed.Results {
		results[i] = parsed.Results[i].Vulns
	}
	return results, nil
}

func (c *OSVClient) fetchDetails(ctx context.Context, ids []string) map[string]osvVuln {
	out := make(map[string]osvVuln, len(ids))
	if len(ids) == 0 {
		return out
	}
	now := time.Now()
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, osvDetailWorkers)
	pending := make([]string, 0, len(ids))
	for _, id := range ids {
		if vuln, ok := c.cachedDetail(id, now); ok {
			out[id] = vuln
			continue
		}
		pending = append(pending, id)
	}
	for _, id := range pending {
		id := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			vuln, err := c.fetchDetail(ctx, id)
			if err != nil {
				return
			}
			c.storeDetail(id, vuln, now)
			mu.Lock()
			out[id] = vuln
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func (c *OSVClient) cachedDetail(id string, now time.Time) (osvVuln, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.rawDetails[id]
	if !ok || !now.Before(entry.expires) {
		return osvVuln{}, false
	}
	return entry.vuln, true
}

func (c *OSVClient) storeDetail(id string, vuln osvVuln, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rawDetails == nil {
		c.rawDetails = make(map[string]osvDetailEntry)
	}
	if _, exists := c.rawDetails[id]; !exists {
		evictCacheLocked(c.rawDetails, c.cacheLimit(), now, func(entry osvDetailEntry) time.Time { return entry.expires })
	}
	c.rawDetails[id] = osvDetailEntry{vuln: vuln, expires: now.Add(osvCacheTTL)}
}

func (c *OSVClient) fetchDetail(ctx context.Context, id string) (osvVuln, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return osvVuln{}, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return osvVuln{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, osvMaxBodyBytes))
		return osvVuln{}, fmt.Errorf("osv vuln %s status %d", id, resp.StatusCode)
	}
	var vuln osvVuln
	if err := json.NewDecoder(io.LimitReader(resp.Body, osvMaxBodyBytes)).Decode(&vuln); err != nil {
		return osvVuln{}, err
	}
	return vuln, nil
}

func (c *OSVClient) cached(ecosystem string, pkg models.PackageInfo, now time.Time) ([]Vulnerability, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.cache[c.cacheKey(ecosystem, pkg)]
	if !ok || !now.Before(entry.expires) {
		return nil, false
	}
	return cloneVulnerabilities(entry.vulns), true
}

func (c *OSVClient) store(ecosystem string, pkg models.PackageInfo, vulns []Vulnerability, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = make(map[string]osvCacheEntry)
	}
	key := c.cacheKey(ecosystem, pkg)
	if _, exists := c.cache[key]; !exists {
		evictCacheLocked(c.cache, c.cacheLimit(), now, func(entry osvCacheEntry) time.Time { return entry.expires })
	}
	c.cache[key] = osvCacheEntry{
		vulns:   cloneVulnerabilities(vulns),
		expires: now.Add(osvCacheTTL),
	}
}

func (c *OSVClient) cacheLimit() int {
	limit := c.maxCacheEntries
	if limit <= 0 {
		limit = osvMaxCacheEntries
	}
	return limit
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

func (c *OSVClient) cacheKey(ecosystem string, pkg models.PackageInfo) string {
	return strings.ToLower(ecosystem) + "|" + pkgKey(pkg)
}

func pkgKey(pkg models.PackageInfo) string {
	return pkg.Name + "@" + pkg.Version
}

func mergeVulnerabilities(existing, incoming []Vulnerability) []Vulnerability {
	if len(incoming) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing))
	out := make([]Vulnerability, 0, len(existing)+len(incoming))
	for _, vuln := range existing {
		if vuln.ID != "" {
			seen[vuln.ID] = struct{}{}
		}
		out = append(out, vuln)
	}
	for _, vuln := range incoming {
		if vuln.ID != "" {
			if _, ok := seen[vuln.ID]; ok {
				continue
			}
			seen[vuln.ID] = struct{}{}
		}
		out = append(out, vuln)
	}
	return out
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
	if len(detail.Aliases) == 0 {
		detail.Aliases = batch.Aliases
	}
	return detail
}

func vulnerabilityFromOSV(v osvVuln, pkg models.PackageInfo) Vulnerability {
	summary := v.Summary
	if summary == "" && v.Details != "" {
		summary = truncate(v.Details, 240)
	}
	return Vulnerability{
		ID:       v.ID,
		Summary:  summary,
		Severity: osvSeverity(v),
		Aliases:  append([]string(nil), v.Aliases...),
		Fixed:    osvFixedVersion(v, pkg.Name),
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

func osvFixedVersion(v osvVuln, pkgName string) string {
	var fallback string
	for _, affected := range v.Affected {
		matchesPackage := pkgName != "" &&
			affected.Package.Name != "" &&
			strings.EqualFold(affected.Package.Name, pkgName)
		for _, rng := range affected.Ranges {
			for _, event := range rng.Events {
				if event.Fixed == "" {
					continue
				}
				fallback = event.Fixed
				if matchesPackage {
					return event.Fixed
				}
			}
		}
	}
	return fallback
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
