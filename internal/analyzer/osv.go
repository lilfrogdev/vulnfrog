package analyzer

import (
	"bytes"
	"container/list"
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
	osvMaxCacheEntries = 32768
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
	cache           lruTTLCache[[]Vulnerability]
	advisoryCache   lruTTLCache[models.TriageAdvisory]
	rawDetails      lruTTLCache[osvVuln]
	maxCacheEntries int
}

type lruTTLCache[V any] struct {
	entries map[string]*list.Element
	order   list.List
}
type ttlEntry[V any] struct {
	key     string
	value   V
	expires time.Time
}

func (c *lruTTLCache[V]) get(key string, now time.Time) (V, bool) {
	if el := c.entries[key]; el != nil {
		entry := el.Value.(ttlEntry[V])
		if now.Before(entry.expires) {
			c.order.MoveToFront(el)
			return entry.value, true
		}
		delete(c.entries, key)
		c.order.Remove(el)
	}
	var zero V
	return zero, false
}
func (c *lruTTLCache[V]) put(key string, val V, expires time.Time, limit int) {
	if c.entries == nil {
		c.entries = make(map[string]*list.Element)
	}
	entry := ttlEntry[V]{key, val, expires}
	if el := c.entries[key]; el != nil {
		el.Value = entry
		c.order.MoveToFront(el)
	} else {
		c.entries[key] = c.order.PushFront(entry)
	}
	for len(c.entries) > max(0, limit) {
		old := c.order.Remove(c.order.Back()).(ttlEntry[V])
		delete(c.entries, old.key)
	}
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
	c.airgap = airgap
	c.mu.Unlock()
}

// ClearCache drops all cached package, advisory, and detail entries.
func (c *OSVClient) ClearCache() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.cache = lruTTLCache[[]Vulnerability]{}
	c.advisoryCache = lruTTLCache[models.TriageAdvisory]{}
	c.rawDetails = lruTTLCache[osvVuln]{}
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
	c.mu.Lock()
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
			if cached, ok := c.cache.get(c.cacheKey(ecosystem, pkg), now); ok {
				if len(cached) > 0 {
					out[key] = mergeVulnerabilities(out[key], cloneVulnerabilities(cached))
				}
				continue
			}
		}
		misses = append(misses, osvQuery{pkg: pkg, ecosystem: ecosystem})
	}
	c.mu.Unlock()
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
	updates := make([]ttlEntry[[]Vulnerability], 0, len(misses))

	for i := range results {
		chunk := results[i]
		if chunk.err != nil || chunk.vulns == nil {
			continue
		}
		for queryIdx, query := range chunk.queries {
			type assembledVuln struct {
				vuln    Vulnerability
				minimal bool
			}
			assembled := make([]assembledVuln, 0)
			inspectedDetailed := 0
			matchedDetailed := 0
			if queryIdx < len(chunk.vulns) {
				for _, v := range chunk.vulns[queryIdx] {
					if osvMinimal(v) {
						if detail, ok := details[v.ID]; ok {
							v = mergeOSVVuln(detail, v)
						}
					}
					if len(v.Affected) > 0 {
						inspectedDetailed++
						matched, fixed := matchOSVVuln(v, query.pkg, query.ecosystem)
						if !matched {
							continue
						}
						matchedDetailed++
						assembled = append(assembled, assembledVuln{vuln: vulnerabilityFromOSV(v, fixed)})
						continue
					}
					assembled = append(assembled, assembledVuln{vuln: vulnerabilityFromOSV(v, ""), minimal: osvMinimal(v)})
				}
			}
			dropMinimal := inspectedDetailed > 0 && matchedDetailed == 0
			vulns := make([]Vulnerability, 0, len(assembled))
			for _, entry := range assembled {
				if dropMinimal && entry.minimal {
					continue
				}
				vulns = append(vulns, entry.vuln)
			}
			updates = append(updates, ttlEntry[[]Vulnerability]{c.cacheKey(query.ecosystem, query.pkg), cloneVulnerabilities(vulns), now.Add(osvCacheTTL)})
			if len(vulns) > 0 {
				out[pkgKey(query.pkg)] = mergeVulnerabilities(out[pkgKey(query.pkg)], vulns)
			}
		}
	}

	c.mu.Lock()
	for _, u := range updates {
		c.cache.put(u.key, u.value, u.expires, c.cacheLimit())
	}
	c.mu.Unlock()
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
	c.mu.Lock()
	entry, ok := c.advisoryCache.get(key, now)
	c.mu.Unlock()
	if ok {
		advisory := cloneTriageAdvisory(entry)
		return &advisory, nil
	}

	vuln, err := c.fetchDetail(ctx, vulnID)
	if err != nil {
		return nil, err
	}
	advisory := advisoryFromOSVVuln(vuln, vulnID)
	c.mu.Lock()
	c.advisoryCache.put(key, cloneTriageAdvisory(advisory), now.Add(osvCacheTTL), c.cacheLimit())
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
	pending := make([]string, 0, len(ids))
	c.mu.Lock()
	for _, id := range ids {
		if vuln, ok := c.rawDetails.get(id, now); ok {
			out[id] = vuln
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
				vuln, err := c.fetchDetail(ctx, id)
				if err == nil {
					c.mu.Lock()
					c.rawDetails.put(id, vuln, now.Add(osvCacheTTL), c.cacheLimit())
					c.mu.Unlock()
					mu.Lock()
					out[id] = vuln
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return out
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
	if len(detail.Aliases) == 0 {
		detail.Aliases = batch.Aliases
	}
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

func packageVersionSeries(version string) (epochNum, major, minor int, ok bool) {
	parsed := parsePackageVersion(version)
	epochNum, err := strconv.Atoi(parsed.epoch)
	if err != nil {
		epochNum = 0
	}
	parseLeadInt := func(s string) (int, bool) {
		i := 0
		for i < len(s) && isASCIIDigit(s[i]) {
			i++
		}
		if i == 0 {
			return 0, false
		}
		n, err := strconv.Atoi(s[:i])
		if err != nil {
			return 0, false
		}
		return n, true
	}
	segments := strings.Split(parsed.upstream, ".")
	major, ok = parseLeadInt(segments[0])
	if !ok {
		return 0, 0, 0, false
	}
	if len(segments) > 1 {
		minor, _ = parseLeadInt(segments[1])
	}
	return epochNum, major, minor, true
}

func outsideVersionsSeries(installed string, versions []string) bool {
	instEpoch, instMajor, instMinor, ok := packageVersionSeries(installed)
	if !ok {
		return false
	}
	maxEpoch, maxMajor, maxMinor := 0, 0, 0
	found := false
	for _, candidate := range versions {
		epoch, major, minor, ok := packageVersionSeries(candidate)
		if !ok {
			continue
		}
		if !found || epoch > maxEpoch ||
			(epoch == maxEpoch && (major > maxMajor || (major == maxMajor && minor > maxMinor))) {
			found = true
			maxEpoch, maxMajor, maxMinor = epoch, major, minor
		}
	}
	if !found {
		return false
	}
	if instEpoch > maxEpoch {
		return true
	}
	if instEpoch < maxEpoch {
		return false
	}
	return instMajor > maxMajor || (instMajor == maxMajor && instMinor > maxMinor)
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
			if interval.fixed == "" && interval.lastAffected == "" &&
				len(affected.Versions) > 0 && !inVersionsList &&
				outsideVersionsSeries(installed, affected.Versions) {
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
