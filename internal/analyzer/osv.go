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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	defaultOSVEndpoint = "https://api.osv.dev"
	osvBatchSize       = 100
	osvCacheTTL        = 30 * time.Minute
	osvDetailWorkers   = 6
	osvDetailLimit     = 25
	osvMaxBodyBytes    = 8 << 20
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

	mu    sync.RWMutex
	cache map[string]osvCacheEntry
}

type osvCacheEntry struct {
	vulns   []Vulnerability
	expires time.Time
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
	Package osvAffectedPackage `json:"package"`
	Ranges  []osvRange         `json:"ranges"`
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
		httpClient = &http.Client{Timeout: 6 * time.Second}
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
		cache:      make(map[string]osvCacheEntry),
	}
}

func (c *OSVClient) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error) {
	out := make(map[string][]Vulnerability)
	if c == nil || len(pkgs) == 0 {
		return out, nil
	}
	if ctx == nil {
		ctx = context.Background()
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
		if cached, ok := c.cached(ecosystem, pkg, now); ok {
			if len(cached) > 0 {
				out[key] = mergeVulnerabilities(out[key], cached)
			}
			continue
		}
		misses = append(misses, osvQuery{pkg: pkg, ecosystem: ecosystem})
	}
	if len(misses) == 0 {
		return out, nil
	}

	type chunkResult struct {
		queries []osvQuery
		vulns   [][]osvVuln
	}
	chunks := make([]chunkResult, 0, (len(misses)+osvBatchSize-1)/osvBatchSize)
	detailIDs := make([]string, 0)
	detailSeen := make(map[string]struct{})
	var batchErr error

	for start := 0; start < len(misses); start += osvBatchSize {
		end := start + osvBatchSize
		if end > len(misses) {
			end = len(misses)
		}
		queries := misses[start:end]
		vulns, err := c.batch(ctx, queries)
		if err != nil {
			if ctx.Err() != nil {
				batchErr = ctx.Err()
			}
			break
		}
		chunks = append(chunks, chunkResult{queries: queries, vulns: vulns})
		for _, list := range vulns {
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

	for _, chunk := range chunks {
		for i, query := range chunk.queries {
			vulns := make([]Vulnerability, 0)
			if i < len(chunk.vulns) {
				for _, v := range chunk.vulns[i] {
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
	results := make([][]osvVuln, len(queries))
	for i := range parsed.Results {
		if i >= len(results) {
			break
		}
		results[i] = parsed.Results[i].Vulns
	}
	return results, nil
}

func (c *OSVClient) fetchDetails(ctx context.Context, ids []string) map[string]osvVuln {
	out := make(map[string]osvVuln, len(ids))
	if len(ids) == 0 {
		return out
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, osvDetailWorkers)
	for _, id := range ids {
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
			mu.Lock()
			out[id] = vuln
			mu.Unlock()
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
	c.cache[c.cacheKey(ecosystem, pkg)] = osvCacheEntry{
		vulns:   cloneVulnerabilities(vulns),
		expires: now.Add(osvCacheTTL),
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

func cvssV3BaseScore(vector string) (float64, bool) {
	metrics := cvssMetrics(vector)
	av, ok := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[metrics["AV"]]
	if !ok {
		return 0, false
	}
	ac, ok := map[string]float64{"L": 0.77, "H": 0.44}[metrics["AC"]]
	if !ok {
		return 0, false
	}
	ui, ok := map[string]float64{"N": 0.85, "R": 0.62}[metrics["UI"]]
	if !ok {
		return 0, false
	}
	scope := metrics["S"]
	if scope == "" {
		scope = "U"
	}
	privileges := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scope == "C" {
		privileges = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	}
	pr, ok := privileges[metrics["PR"]]
	if !ok {
		return 0, false
	}
	delta := func(metric string) (float64, bool) {
		value, ok := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}[metrics[metric]]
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

func cvssV2BaseScore(vector string) (float64, bool) {
	metrics := cvssMetrics(vector)
	av, ok := map[string]float64{"L": 0.395, "A": 0.646, "N": 1.0}[metrics["AV"]]
	if !ok {
		return 0, false
	}
	ac, ok := map[string]float64{"H": 0.35, "M": 0.61, "L": 0.71}[metrics["AC"]]
	if !ok {
		return 0, false
	}
	authentication, ok := map[string]float64{"M": 0.45, "S": 0.56, "N": 0.704}[metrics["AU"]]
	if !ok {
		return 0, false
	}
	delta := func(metric string) (float64, bool) {
		value, ok := map[string]float64{"N": 0.0, "P": 0.275, "C": 0.660}[metrics[metric]]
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
