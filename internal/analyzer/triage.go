package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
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
	defaultKEVURL     = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	defaultEPSSURL    = "https://api.first.org/data/v1/epss"
	triageCacheTTL    = 6 * time.Hour
	triageHTTPTimeout = 3 * time.Second
	kevHTTPTimeout    = 6 * time.Second
	kevFailureBackoff = 60 * time.Second
	triageMaxBody     = 8 << 20
	// triageMaxEPSSCacheEntries caps EPSS cache growth from unbounded advisory IDs.
	triageMaxEPSSCacheEntries = 16384
)

var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

type AdvisoryFetcher interface {
	GetAdvisory(ctx context.Context, id string) (*models.TriageAdvisory, error)
}

type TriageHostInput struct {
	Host     models.Host
	Snapshot *models.Snapshot
}

type TriageOptions struct {
	OSV              AdvisoryFetcher
	HTTPClient       *http.Client
	KEVURL           string
	EPSSBaseURL      string
	StaticAdvisories map[string]models.TriageAdvisory
	OfflineOnly      bool
	OfflineBundle    *OfflineBundle
	TLSMinVersion    uint16
}

type TriageEngine struct {
	osv         AdvisoryFetcher
	httpClient  *http.Client
	kevURL      string
	epssBaseURL string
	static      map[string]models.TriageAdvisory
	offline     bool
	bundle      *OfflineBundle
	bundleGen   uint64
	bundleValid func() bool

	mu                  sync.RWMutex
	kev                 map[string]string
	kevExpires          time.Time
	kevRetryAfter       time.Time
	kevETag             string
	kevLastModified     string
	epss                map[string]epssCacheEntry
	maxEPSSCacheEntries int

	kevFetchMu sync.Mutex
}

type epssCacheEntry struct {
	score      float64
	percentile float64
	found      bool
	expires    time.Time
}

// EPSSScore is an EPSS probability and percentile pair for a CVE.
type EPSSScore struct {
	Score      float64
	Percentile float64
}

type versionRange struct {
	introduced   string
	fixed        string
	lastAffected string
	limit        string
	versions     []string
	ecosystem    string
	rangeType    string
}

type packageTarget struct {
	name   string
	ranges []versionRange
}

type triageQuery struct {
	advisory     *models.TriageAdvisory
	targets      []packageTarget
	image        string
	service      string
	port         int
	attackVector string
	authGated    bool
}

type evalAsset struct {
	asset     models.TriageMatchedAsset
	arch      string
	ecosystem string
	manager   string
	confirmed bool
}

type evalSocket struct {
	socket    models.ListeningSocket
	confirmed bool
}

type hostEvaluation struct {
	assetKeys                map[string]struct{}
	affectedAssets           []evalAsset
	query                    triageQuery
	host                     models.Host
	snapshot                 *models.Snapshot
	now                      time.Time
	baseIdx                  *snapshotIndex
	reachIdx                 *reachabilityIndex
	facts                    models.SnapshotFacts
	result                   models.TriageHostResult
	present                  bool
	confirmedAffected        bool
	inconclusive             bool
	running                  bool
	confirmedRunning         bool
	containerStateUnverified bool
	serviceStateUnverified   bool
	stalePackageEvidence     bool
	patched                  bool
	exposed                  bool
	confirmedExposed         bool
	mitigated                bool
	sockets                  []evalSocket
	socketKeys               map[string]int
	packageManager           string
	primaryPackage           string
	rootSeen                 bool
	confirmedRootSeen        bool
	privilegedSeen           bool
	confirmedPrivilegedSeen  bool
}

func NewTriageEngine(opts TriageOptions) *TriageEngine {
	engine := &TriageEngine{
		osv:                 opts.OSV,
		httpClient:          opts.HTTPClient,
		kevURL:              strings.TrimSpace(opts.KEVURL),
		epssBaseURL:         strings.TrimRight(strings.TrimSpace(opts.EPSSBaseURL), "/"),
		offline:             opts.OfflineOnly,
		bundle:              opts.OfflineBundle,
		epss:                make(map[string]epssCacheEntry),
		maxEPSSCacheEntries: triageMaxEPSSCacheEntries,
	}
	if engine.httpClient == nil {
		var transport http.RoundTripper = http.DefaultTransport
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			cloned := base.Clone()
			cloned.TLSClientConfig = netutil.ClientTLSConfigWithMinVersion(opts.TLSMinVersion)
			transport = cloned
		}
		engine.httpClient = &http.Client{Timeout: kevHTTPTimeout, Transport: transport}
	}
	if engine.kevURL == "" {
		engine.kevURL = defaultKEVURL
	}
	if engine.epssBaseURL == "" {
		engine.epssBaseURL = defaultEPSSURL
	}
	engine.static = make(map[string]models.TriageAdvisory, len(opts.StaticAdvisories)*2)
	for id, advisory := range opts.StaticAdvisories {
		if advisory.ID == "" {
			advisory.ID = id
		}
		engine.static[strings.ToUpper(id)] = advisory
		if advisory.ID != "" {
			engine.static[strings.ToUpper(advisory.ID)] = advisory
		}
		for _, alias := range advisory.Aliases {
			engine.static[strings.ToUpper(alias)] = advisory
		}
	}
	return engine
}

// SetOfflineBundle swaps the offline bundle safely while lookups are in flight.
func (e *TriageEngine) SetOfflineBundle(bundle *OfflineBundle) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.bundle = bundle
	e.bundleGen++
	e.mu.Unlock()
}

func (e *TriageEngine) SetOfflineBundleValidator(fn func() bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.bundleValid = fn
	e.bundleGen++
	e.mu.Unlock()
}

func (e *TriageEngine) OfflineBundle() *OfflineBundle {
	bundle, _ := e.bundleSnapshotWithStatus()
	return bundle
}

func (e *TriageEngine) bundleSnapshot() *OfflineBundle {
	bundle, _ := e.bundleSnapshotWithStatus()
	return bundle
}

func (e *TriageEngine) bundleSnapshotWithStatus() (*OfflineBundle, bool) {
	if e == nil {
		return nil, false
	}
	for {
		e.mu.RLock()
		bundle, gen, valid := e.bundle, e.bundleGen, e.bundleValid
		e.mu.RUnlock()
		if valid == nil {
			return bundle, false
		}
		ok := valid()
		e.mu.RLock()
		unchanged := e.bundleGen == gen && e.bundle == bundle
		e.mu.RUnlock()
		if unchanged {
			if !ok {
				return nil, true
			}
			return bundle, false
		}
	}
}

func (e *TriageEngine) Evaluate(ctx context.Context, req models.TriageRequest, hosts []TriageHostInput) (*models.TriageResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req.CVEID = strings.TrimSpace(req.CVEID)
	req.Package = strings.TrimSpace(req.Package)
	req.VersionLT = strings.TrimSpace(req.VersionLT)
	req.Image = strings.TrimSpace(req.Image)
	req.Service = strings.TrimSpace(req.Service)

	response := &models.TriageResponse{
		Query:       req,
		Hosts:       []models.TriageHostResult{},
		EvaluatedAt: time.Now().UTC(),
	}

	var advisory models.TriageAdvisory
	fromStatic := false
	if req.CVEID != "" {
		response.Mode = "cve"
		id := strings.ToUpper(req.CVEID)
		if fixture, ok := e.static[id]; ok {
			advisory = cloneTriageAdvisory(fixture)
			fromStatic = true
		} else {
			loaded := false
			var loadErr error
			bundle, bundleRejected := e.bundleSnapshotWithStatus()
			if bundle == nil && !bundleRejected && e.offline && e.osv != nil {
				switch fetcher := e.osv.(type) {
				case *OSVClient:
					if fetcher != nil {
						if b, _, _, expired := fetcher.offlineConfig(); b != nil && !expired {
							bundle = b
						}
					}
				case *OfflineBundle:
					if fetcher != nil {
						bundle = fetcher
					}
				}
			}
			if bundle != nil {
				fetched, err := bundle.GetAdvisory(ctx, id)
				switch {
				case err != nil:
					if errors.Is(err, ErrUnsupportedBundleRangeType) {
						return nil, fmt.Errorf("unable to load advisory %s: %w", id, err)
					}
					loadErr = err
				case fetched != nil:
					advisory = cloneTriageAdvisory(*fetched)
					loaded = true
				default:
					loadErr = fmt.Errorf("advisory %s was not found", id)
				}
			}
			canCallLiveOSV := !loaded && !e.offline && e.osv != nil
			if canCallLiveOSV {
				switch fetcher := e.osv.(type) {
				case *OSVClient:
					if fetcher == nil {
						canCallLiveOSV = false
					}
				case *OfflineBundle:
					if fetcher == nil || bundleRejected {
						canCallLiveOSV = false
					}
				}
			}
			if canCallLiveOSV {
				var (
					fetched *models.TriageAdvisory
					err     error
				)
				if bundleRejected {
					if cl, ok := e.osv.(*OSVClient); ok && cl != nil {
						fetched, err = cl.GetAdvisoryNetworkOnly(ctx, id)
					} else {
						fetched, err = e.osv.GetAdvisory(ctx, id)
					}
				} else {
					fetched, err = e.osv.GetAdvisory(ctx, id)
				}
				if err != nil {
					if errors.Is(err, ErrUnsupportedBundleRangeType) {
						return nil, fmt.Errorf("unable to load advisory %s: %w", id, err)
					}
					loadErr = err
				} else if fetched != nil {
					advisory = cloneTriageAdvisory(*fetched)
					loaded = true
				} else {
					loadErr = fmt.Errorf("advisory %s was not found", id)
				}
			}
			if !loaded && loadErr == nil {
				loadErr = fmt.Errorf("advisory %s is unavailable in offline mode", id)
			}
			if !loaded {
				if req.Package == "" {
					return nil, fmt.Errorf("unable to load advisory %s: %w", id, loadErr)
				}
				response.Warnings = append(response.Warnings, fmt.Sprintf("unable to load advisory %s (%v); falling back to custom package match", id, loadErr))
				advisory = syntheticAdvisory(id, req)
			}
		}
		if advisory.ID == "" {
			advisory.ID = id
		}
		if advisory.Source == "" {
			advisory.Source = "osv"
		}
		if advisory.AttackVector == "" {
			advisory.AttackVector = attackVectorFromCVSS(advisory.CVSSVector)
		}
		if !fromStatic {
			e.enrichFromBundle(&advisory)
			if !e.offline {
				e.enrich(ctx, &advisory)
			}
		}
		response.Advisory = &advisory
	} else {
		if req.Package == "" && req.Image == "" && req.Service == "" && req.Port <= 0 {
			return nil, fmt.Errorf("zero-day triage requires at least one of package, image, service, or port")
		}
		response.Mode = "zero_day"
		advisory = syntheticAdvisory("", req)
		response.Advisory = &advisory
	}

	if err := validateBundleAdvisories([]models.TriageAdvisory{advisory}); err != nil {
		return nil, err
	}
	query := newTriageQuery(req, &advisory)
	type sortableHostResult struct {
		result    models.TriageHostResult
		critDelta int
	}
	items := make([]sortableHostResult, 0, len(hosts))
	anyInconclusive := false
	anyMissingInventory := false
	anyUnevaluable := false
	for _, host := range hosts {
		result, hostInconclusive, hostMissingInv, hostUnevaluable := evaluateHostWithStatus(query, host)
		if hostInconclusive {
			anyInconclusive = true
		}
		if hostMissingInv {
			anyMissingInventory = true
		}
		if hostUnevaluable {
			anyUnevaluable = true
		}
		critDelta := 0
		if result.Verdict != models.VerdictNotAffected && result.Verdict != models.VerdictUnknown {
			critDelta = ResolveAssetCriticality(host.Host).Delta
		}
		items = append(items, sortableHostResult{result: result, critDelta: critDelta})
	}
	if anyInconclusive {
		response.Warnings = append(response.Warnings, "advisory version comparator was inconclusive for one or more packages; affectedness could not be conclusively verified")
	}
	if anyUnevaluable {
		response.Warnings = append(response.Warnings, "advisory has no evaluable package, image, service, or port selectors; affectedness could not be verified")
	}
	if anyMissingInventory {
		response.Warnings = append(response.Warnings, "required host inventory or collector evidence was unavailable, stale, or non-authoritative for one or more hosts; absence could not be verified")
	}
	sort.SliceStable(items, func(i, j int) bool {
		left, right := verdictRank(items[i].result.Verdict), verdictRank(items[j].result.Verdict)
		if left != right {
			return left < right
		}
		if items[i].result.PriorityScore != items[j].result.PriorityScore {
			return items[i].result.PriorityScore > items[j].result.PriorityScore
		}
		if items[i].critDelta != items[j].critDelta {
			return items[i].critDelta > items[j].critDelta
		}
		return strings.ToLower(items[i].result.Hostname) < strings.ToLower(items[j].result.Hostname)
	})
	results := make([]models.TriageHostResult, len(items))
	for i, item := range items {
		results[i] = item.result
	}
	response.Hosts = results
	response.Summary = summarizeTriage(results)
	return response, nil
}

func syntheticAdvisory(id string, req models.TriageRequest) models.TriageAdvisory {
	parts := make([]string, 0, 4)
	if req.Package != "" {
		part := req.Package
		if req.VersionLT != "" {
			part += " < " + req.VersionLT
		}
		parts = append(parts, part)
	}
	if req.Image != "" {
		parts = append(parts, "image "+req.Image)
	}
	if req.Service != "" {
		parts = append(parts, "service "+req.Service)
	}
	if req.Port > 0 {
		parts = append(parts, fmt.Sprintf("port %d", req.Port))
	}
	summary := "Custom zero-day inventory query"
	if len(parts) > 0 {
		summary += ": " + strings.Join(parts, ", ")
	}
	if id == "" {
		id = "zero_day"
	}
	advisory := models.TriageAdvisory{
		ID:           id,
		Summary:      summary,
		Severity:     models.SeverityHigh,
		AttackVector: "unknown",
		Source:       "zero_day",
	}
	if req.Package != "" {
		advisory.AffectedPackages = []models.AdvisoryAffectedPackage{{
			Name:       req.Package,
			Introduced: "0",
			Fixed:      req.VersionLT,
		}}
		if req.VersionLT != "" {
			advisory.FixedVersions = []string{req.VersionLT}
		}
	}
	return advisory
}

func newTriageQuery(req models.TriageRequest, advisory *models.TriageAdvisory) triageQuery {
	query := triageQuery{
		advisory: advisory,
		image:    req.Image,
		service:  req.Service,
		port:     req.Port,
	}
	if advisory != nil {
		query.authGated = advisory.AuthGated
		query.attackVector = strings.ToLower(strings.TrimSpace(advisory.AttackVector))
		if query.attackVector == "" {
			query.attackVector = attackVectorFromCVSS(advisory.CVSSVector)
		}
		for _, affected := range advisory.AffectedPackages {
			query.addTarget(affected.Name, versionRange{
				introduced:   affected.Introduced,
				fixed:        affected.Fixed,
				lastAffected: affected.LastAffected,
				limit:        affected.Limit,
				versions:     append([]string(nil), affected.Versions...),
				ecosystem:    affected.Ecosystem,
				rangeType:    affected.RangeType,
			})
		}
	}
	if req.Package != "" {
		reqPkgTrim := strings.TrimSpace(req.Package)
		matched := false
		for i := range query.targets {
			if !packageMatches(req.Package, query.targets[i].name) {
				continue
			}
			exactName := reqPkgTrim == strings.TrimSpace(query.targets[i].name)
			var rpmKeep, matchable []versionRange
			if exactName {
				matchable = query.targets[i].ranges
			} else {
				for _, r := range query.targets[i].ranges {
					if IsRPMEcosystem(r.ecosystem) || strings.TrimSpace(r.ecosystem) == "" {
						rpmKeep = append(rpmKeep, r)
					} else {
						matchable = append(matchable, r)
					}
				}
			}
			if len(matchable) == 0 {
				continue
			}
			matched = true
			if req.VersionLT != "" {
				var ecosystems []string
				hasEmpty := false
				for _, r := range matchable {
					if strings.TrimSpace(r.ecosystem) == "" {
						hasEmpty = true
						continue
					}
					found := false
					for _, existing := range ecosystems {
						if existing == r.ecosystem {
							found = true
							break
						}
					}
					if !found {
						ecosystems = append(ecosystems, r.ecosystem)
					}
				}
				ranges := make([]versionRange, 0, len(rpmKeep)+len(ecosystems)+1)
				ranges = append(ranges, rpmKeep...)
				if hasEmpty || len(ecosystems) == 0 {
					ranges = append(ranges, versionRange{introduced: "0", fixed: req.VersionLT})
				}
				for _, ecosystem := range ecosystems {
					ranges = append(ranges, versionRange{introduced: "0", fixed: req.VersionLT, ecosystem: ecosystem})
				}
				query.targets[i].ranges = ranges
			}
		}
		if !matched {
			query.addTarget(req.Package, versionRange{introduced: "0", fixed: req.VersionLT})
		}
	}
	return query
}

func (q *triageQuery) addTarget(name string, r versionRange) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	for i := range q.targets {
		if q.targets[i].name == name {
			q.targets[i].ranges = append(q.targets[i].ranges, r)
			return
		}
	}
	q.targets = append(q.targets, packageTarget{name: name, ranges: []versionRange{r}})
}

func isCaseSensitivePackageEcosystem(ecosystem, manager string) bool {
	return IsRPMEcosystem(ecosystem) || IsRPMEcosystem(manager)
}

func (q triageQuery) matchTargetForPackage(pkg models.PackageInfo, host *models.HostMetadata) (packageTarget, bool, bool) {
	uncertain := false
	filter := func(ranges []versionRange) []versionRange {
		filtered, missing := filterRangesForPackageForHost(ranges, pkg, host)
		uncertain = uncertain || missing
		return filtered
	}
	caseSens := isCaseSensitivePackageEcosystem(pkg.Ecosystem, pkg.Manager)
	trimmedPkg := strings.TrimSpace(pkg.Name)
	norm := normalizePackageName(pkg.Name)
	var exactName string
	var exactRanges []versionRange
	for _, target := range q.targets {
		if caseSens {
			if strings.TrimSpace(target.name) != trimmedPkg {
				continue
			}
		} else if normalizePackageName(target.name) != norm {
			continue
		}
		if ranges := filter(target.ranges); len(ranges) != 0 {
			if exactName == "" {
				exactName = target.name
			}
			exactRanges = append(exactRanges, ranges...)
		}
	}
	if len(exactRanges) > 0 {
		return packageTarget{name: exactName, ranges: exactRanges}, true, uncertain
	}
	var aliasName string
	var aliasRanges []versionRange
	for _, target := range q.targets {
		if caseSens && strings.EqualFold(strings.TrimSpace(target.name), trimmedPkg) && strings.TrimSpace(target.name) != trimmedPkg {
			continue
		}
		if !packageMatches(pkg.Name, target.name) {
			continue
		}
		if ranges := filter(target.ranges); len(ranges) != 0 {
			if aliasName == "" {
				aliasName = target.name
			}
			aliasRanges = append(aliasRanges, ranges...)
		}
	}
	if len(aliasRanges) > 0 {
		return packageTarget{name: aliasName, ranges: aliasRanges}, true, uncertain
	}
	return packageTarget{}, false, uncertain
}

func (q triageQuery) isSSH() bool {
	if q.service != "" && processMatchesPackage(q.service, "openssh") {
		return true
	}
	for _, target := range q.targets {
		lower := strings.ToLower(target.name)
		if strings.Contains(lower, "openssh") || strings.Contains(lower, "ssh") {
			return true
		}
	}
	return false
}

func needsHostIdentity(pkg models.PackageInfo, resolved, distro, affected string) bool {
	base, release := osvEcosystemParts(affected)
	switch strings.ToLower(strings.TrimSpace(resolved)) {
	case "", "linux":
		return true
	case "rpm", "dnf", "yum", "zypper":
		return IsRPMEcosystem(base)
	case "apt", "dpkg", "deb":
		return base == "ubuntu" || base == "debian"
	case "red hat":
		if distro == "" && strings.EqualFold(pkg.Manager, "rpm") && IsRPMEcosystem(base) {
			return true
		}
	}
	_, pkgRelease := osvEcosystemParts(resolved)
	return release != "" && pkgRelease == "" && osvEcosystemMatches(affected, resolved)
}

func filterRangesForPackage(ranges []versionRange, pkg models.PackageInfo, hostDistroVersion string) ([]versionRange, bool) {
	filtered, _ := filterRangesForPackageForHost(ranges, pkg, &models.HostMetadata{DistroVersion: hostDistroVersion})
	return filtered, len(filtered) > 0
}

func filterRangesForPackageForHost(ranges []versionRange, pkg models.PackageInfo, host *models.HostMetadata) ([]versionRange, bool) {
	thirdParty := models.IsThirdPartyDebPackage(pkg)
	resolved := strings.TrimSpace(pkg.Ecosystem)
	if host != nil && !thirdParty && !strings.Contains(resolved, ":") && (host.Distro != "" || host.DistroVersion != "") {
		resolved = normalizedPackageEcosystemForHost(pkg, host.Distro, host.DistroVersion)
	}
	if resolved == "" {
		resolved = strings.TrimSpace(pkg.Manager)
	}
	pkgEco := normalizeEcosystem(resolved)
	uncertain := false
	filtered := make([]versionRange, 0, len(ranges))
	for _, r := range ranges {
		if strings.TrimSpace(r.ecosystem) == "" {
			filtered = append(filtered, r)
			continue
		}
		if thirdParty {
			continue
		}
		if host != nil && needsHostIdentity(pkg, resolved, host.Distro, r.ecosystem) {
			uncertain = true
			continue
		}
		if resolved == "" || osvEcosystemMatches(r.ecosystem, pkgEco) {
			filtered = append(filtered, r)
		}
	}
	return filtered, uncertain
}

func evaluateHost(query triageQuery, input TriageHostInput) models.TriageHostResult {
	res, _, _, _ := evaluateHostWithStatus(query, input)
	return res
}

func triageHasActiveOrUnknownContainer(facts models.SnapshotFacts) bool {
	for _, ctr := range facts.Docker.Containers {
		if !containerExplicitlyInactive(ctr.State) {
			return true
		}
	}
	return false
}

func triageCollectorAuthoritativeFresh(facts models.SnapshotFacts, snap *models.Snapshot, name string, now time.Time) bool {
	if (name == "ports" && !portsCompleteFamiliesForCarry(facts)) || !facts.CollectorAuthoritativeAt(name, now) {
		return false
	}
	return snap == nil || snap.CreatedAt.IsZero() || snap.CreatedAt.Equal(now) || facts.CollectorAuthoritativeAt(name, snap.CreatedAt)
}

func triageRuntimeCollectorAuthoritative(facts models.SnapshotFacts, snap *models.Snapshot, name string, now time.Time) bool {
	return triageCollectorAuthoritativeFresh(facts, snap, name, now)
}

func triagePositiveCollectorFresh(facts models.SnapshotFacts, snap *models.Snapshot, name string, now time.Time) bool {
	ingestNow := time.Time{}
	if snap != nil && !snap.CreatedAt.IsZero() && !snap.CreatedAt.Equal(now) {
		ingestNow = snap.CreatedAt
	}
	rep, hasRep := facts.RawCollectorReport(name)
	if hasRep {
		if rep.Observation.IsCarriedInventory() {
			return false
		}
		status := strings.ToLower(strings.TrimSpace(rep.Status))
		switch status {
		case models.CollectorStatusComplete:
			if !rep.Authoritative || rep.Truncated || strings.TrimSpace(rep.Error) != "" {
				return false
			}
		case models.CollectorStatusPartial:
			if strings.TrimSpace(rep.Error) != "" {
				return false
			}
		default:
			return false
		}
		if rep.CoverageVersion != 0 && rep.CoverageVersion != models.CurrentCoverageVersion {
			return false
		}
		if rep.CollectedAt.IsZero() {
			return false
		}
		if !rep.StartedAt.IsZero() && rep.StartedAt.After(rep.CollectedAt) {
			return false
		}
		checkAt := func(ref time.Time) bool {
			if rep.Observation != nil {
				if err := models.ValidateObservation(*rep.Observation); err != nil {
					return false
				}
				requireObservedAt := models.ObservationRequiresTimestamp(facts, rep, rep.Observation)
				if state, _ := models.EvaluateResourceObservation(rep.Observation, ref, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, requireObservedAt); state == models.ObservationStateUnknown {
					return false
				}
			}
			if !ref.IsZero() {
				if !rep.StartedAt.IsZero() && (rep.StartedAt.After(ref.Add(models.DefaultMaxClockSkew)) || ref.Sub(rep.StartedAt) > models.DefaultMaxFreshnessAge) {
					return false
				}
				if rep.CollectedAt.After(ref.Add(models.DefaultMaxClockSkew)) || ref.Sub(rep.CollectedAt) > models.DefaultMaxFreshnessAge {
					return false
				}
			}
			return true
		}
		if !checkAt(now) {
			return false
		}
		if !ingestNow.IsZero() && !checkAt(ingestNow) {
			return false
		}
		return true
	}
	if facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion {
		return false
	}
	if snap != nil {
		ts := snap.CollectedAt
		if ts.IsZero() {
			ts = snap.CreatedAt
		}
		if !ts.IsZero() {
			if !now.IsZero() && (ts.After(now.Add(models.DefaultMaxClockSkew)) || now.Sub(ts) > models.DefaultMaxFreshnessAge) {
				return false
			}
			if !ingestNow.IsZero() && (ts.After(ingestNow.Add(models.DefaultMaxClockSkew)) || ingestNow.Sub(ts) > models.DefaultMaxFreshnessAge) {
				return false
			}
		}
	}
	return true
}

// PositiveCollectorFresh reports whether collector evidence is fresh and usable for positive matching.
func PositiveCollectorFresh(facts models.SnapshotFacts, snap *models.Snapshot, name string, now time.Time) bool {
	return triagePositiveCollectorFresh(facts, snap, name, now)
}

func triageListenerEvidenceFresh(facts models.SnapshotFacts, snap *models.Snapshot, now time.Time) bool {
	return triagePositiveCollectorFresh(facts, snap, "ports", now)
}

func triageAbsenceAuthoritative(query triageQuery, facts models.SnapshotFacts, snap *models.Snapshot, now time.Time) (ok bool, unevaluable bool, reason string) {
	hasPkg := len(query.targets) > 0
	hasImage := strings.TrimSpace(query.image) != ""
	hasService := strings.TrimSpace(query.service) != ""
	hasPort := query.port > 0
	if !hasPkg && !hasImage && !hasService && !hasPort {
		return false, true, "Advisory has no evaluable package, image, service, or port selectors, so affectedness cannot be verified."
	}
	if hasPkg {
		if !triageCollectorAuthoritativeFresh(facts, snap, "packages", now) {
			return false, false, "Package inventory is unavailable, stale, or non-authoritative, so absence of the affected package cannot be verified."
		}
		_, hasDockerRep := facts.RawCollectorReport("docker")
		_, hasContPkgRep := facts.RawCollectorReport("container_packages")
		if hasDockerRep || facts.Docker.Available || len(facts.Docker.Containers) > 0 {
			if !triageCollectorAuthoritativeFresh(facts, snap, "docker", now) {
				return false, false, "Container runtime inventory is unavailable, stale, or non-authoritative, so absence of the affected package in containers cannot be verified."
			}
		}
		if triageHasActiveOrUnknownContainer(facts) || len(facts.ContainerPackages) > 0 {
			if !triageCollectorAuthoritativeFresh(facts, snap, "container_packages", now) {
				return false, false, "Container package inventory is unavailable, stale, or non-authoritative for running containers, so absence of the affected package cannot be verified."
			}
		} else if !hasDockerRep && hasContPkgRep && !triageCollectorAuthoritativeFresh(facts, snap, "container_packages", now) {
			return false, false, "Container package inventory is unavailable, stale, or non-authoritative, so absence of the affected package cannot be verified."
		}
		return true, false, ""
	}
	if hasImage && !triageCollectorAuthoritativeFresh(facts, snap, "docker", now) {
		return false, false, "Container runtime inventory is unavailable, stale, or non-authoritative, so absence of the affected image cannot be verified."
	}
	if hasService {
		if !triageCollectorAuthoritativeFresh(facts, snap, "services", now) || !triageCollectorAuthoritativeFresh(facts, snap, "ports", now) {
			return false, false, "Service or port inventory is unavailable, stale, or non-authoritative, so absence of the affected service cannot be verified."
		}
		if !isDockerDaemonQuery(query.service) {
			_, hasDockerRep := facts.RawCollectorReport("docker")
			if (hasDockerRep || facts.Docker.Available || len(facts.Docker.Containers) > 0) && !triageCollectorAuthoritativeFresh(facts, snap, "docker", now) {
				return false, false, "Container runtime inventory is unavailable, stale, or non-authoritative, so absence of the affected service in containers cannot be verified."
			}
		}
	}
	if hasPort && !triageCollectorAuthoritativeFresh(facts, snap, "ports", now) {
		return false, false, "Port inventory is unavailable, stale, or non-authoritative, so absence of the affected port cannot be verified."
	}
	return true, false, ""
}

func evaluateHostWithStatus(query triageQuery, input TriageHostInput) (models.TriageHostResult, bool, bool, bool) {
	host := input.Host
	hostname := host.Hostname
	if hostname == "" && input.Snapshot != nil {
		hostname = input.Snapshot.Facts.Host.Hostname
	}
	if hostname == "" {
		hostname = host.ID
	}
	result := models.TriageHostResult{
		HostID:        host.ID,
		Hostname:      hostname,
		HostStatus:    host.Status,
		Reasons:       []string{},
		MatchedAssets: []models.TriageMatchedAsset{},
		Amplifiers:    []string{},
	}
	if input.Snapshot == nil {
		if len(query.targets) > 0 {
			reachability := EvaluateReachability(ReachabilityRequest{
				PackageName: query.targets[0].name,
				Service:     query.service,
				Now:         time.Now().UTC(),
			})
			result.Reachability = &reachability
		}
		result.Verdict = models.VerdictUnknown
		result.PriorityScore = 0
		result.PriorityVersion = PriorityScoreVersion
		result.Reasons = append(result.Reasons, "No snapshot is available for this host, so exposure cannot be verified.")
		return result, false, true, false
	}

	facts := input.Snapshot.Facts
	now := time.Now().UTC()
	hostFresh := triageCollectorAuthoritativeFresh(facts, input.Snapshot, "host", now)
	var identity models.HostMetadata
	if hostFresh {
		identity = facts.Host
	}
	distro, hostDistroVersion := identity.Distro, identity.DistroVersion
	result.Distro = distro

	ev := &hostEvaluation{
		query:          query,
		host:           host,
		snapshot:       input.Snapshot,
		now:            now,
		facts:          facts,
		result:         result,
		socketKeys:     make(map[string]int),
		packageManager: managerFromEcosystem(distro),
	}

	pkgsFresh := triagePositiveCollectorFresh(facts, input.Snapshot, "packages", ev.now)
	var idx *snapshotIndex
	for _, pkg := range facts.Packages {
		target, ok, missingIdentity := query.matchTargetForPackage(pkg, &identity)
		if missingIdentity {
			ev.inconclusive = true
			ev.addReason("Fresh host distribution and release evidence is required to verify applicability to %s.", pkg.Name)
		}
		if !ok {
			continue
		}
		if idx == nil {
			idx = newHostRuntimeSnapshotIndexFrom(ev.snapshotIndex(), facts, input.Snapshot, ev.now, nil)
		}
		if idx.packageHasUnverifiedService(pkg.Name) {
			ev.serviceStateUnverified = true
		}
		evalEco := pkg.Ecosystem
		if !models.IsThirdPartyDebPackage(pkg) && (distro != "" || hostDistroVersion != "") {
			if norm := normalizedPackageEcosystemForHost(pkg, distro, hostDistroVersion); norm != "" {
				evalEco = norm
			}
		}
		ev.evaluatePackage(target, pkg.Name, pkg.Version, pkg.Arch, pkg.Manager, evalEco, false, "", "", "", idx.packageRunning(pkg.Name), pkgsFresh)
	}

	resolvedContainerDistroKey := func(pkg models.ContainerPackageInfo) string {
		if strings.TrimSpace(pkg.ContainerID) == "" && strings.TrimSpace(pkg.ContainerName) == "" {
			return ""
		}
		res := ev.containers().resolveExplicit(pkg.ContainerID, pkg.ContainerName)
		if res.state == containerMatchFound {
			if res.container.ID != "" {
				return "id:" + res.container.ID
			}
			if res.container.Name != "" {
				if _, cnt := ev.containers().matchName(res.container.Name); cnt == 1 {
					return "name:" + res.container.Name
				}
			}
			return ""
		}
		if len(facts.Docker.Containers) == 0 {
			if id := strings.TrimSpace(pkg.ContainerID); id != "" {
				return "id:" + id
			}
		}
		return ""
	}
	containerImagesByKey := make(map[string]map[string]struct{})
	containerDigestsByKey := make(map[string]map[string]struct{})
	containerNamesByKey := make(map[string]map[string]struct{})
	recordContainerIdentity := func(key, img, dig, cname string) {
		if img = strings.ToLower(strings.TrimSpace(img)); img != "" {
			if containerImagesByKey[key] == nil {
				containerImagesByKey[key] = make(map[string]struct{}, 1)
			}
			containerImagesByKey[key][img] = struct{}{}
		}
		if dig = strings.ToLower(strings.TrimSpace(dig)); dig != "" {
			if containerDigestsByKey[key] == nil {
				containerDigestsByKey[key] = make(map[string]struct{}, 1)
			}
			containerDigestsByKey[key][dig] = struct{}{}
		}
		if cname = strings.ToLower(strings.TrimSpace(cname)); cname != "" {
			if containerNamesByKey[key] == nil {
				containerNamesByKey[key] = make(map[string]struct{}, 1)
			}
			containerNamesByKey[key][cname] = struct{}{}
		}
	}
	for _, pkg := range facts.ContainerPackages {
		key := resolvedContainerDistroKey(pkg)
		if key == "" {
			continue
		}
		recordContainerIdentity(key, pkg.Image, pkg.ImageDigest, pkg.ContainerName)
		if res := ev.containers().resolveExplicit(pkg.ContainerID, pkg.ContainerName); res.state == containerMatchFound {
			recordContainerIdentity(key, res.container.Image, res.container.ImageDigest, res.container.Name)
		}
	}
	containerIdentityConflicted := func(key string) bool {
		return len(containerImagesByKey[key]) > 1 || len(containerDigestsByKey[key]) > 1 || len(containerNamesByKey[key]) > 1
	}
	ubuntuContainers := make(map[string]bool)
	for _, pkg := range facts.ContainerPackages {
		key := resolvedContainerDistroKey(pkg)
		if key == "" || containerIdentityConflicted(key) {
			continue
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(pkg.Ecosystem)), "ubuntu") ||
			strings.Contains(strings.ToLower(pkg.Image), "ubuntu") ||
			strings.Contains(strings.ToLower(pkg.Version), "ubuntu") {
			ubuntuContainers[key] = true
		}
	}

	dockerFresh := triagePositiveCollectorFresh(facts, input.Snapshot, "docker", ev.now)
	contPkgsFresh := triagePositiveCollectorFresh(facts, input.Snapshot, "container_packages", ev.now)
	for _, pkg := range facts.ContainerPackages {
		pkgEco := pkg.Ecosystem
		key := resolvedContainerDistroKey(pkg)
		if key != "" &&
			!containerIdentityConflicted(key) &&
			strings.EqualFold(strings.TrimSpace(pkgEco), "Debian") &&
			strings.EqualFold(strings.TrimSpace(pkg.Manager), "dpkg") &&
			strings.TrimSpace(pkg.Origin) == "" &&
			!strings.Contains(strings.ToLower(pkg.Image), "debian") &&
			!strings.Contains(strings.ToLower(pkg.Version), "deb") &&
			ubuntuContainers[key] {
			pkgEco = "Ubuntu"
		}
		target, ok, _ := query.matchTargetForPackage(models.PackageInfo{
			Name: pkg.Name, Version: pkg.Version, Ecosystem: pkgEco, Manager: pkg.Manager, Origin: pkg.Origin,
		}, nil)
		if !ok {
			continue
		}
		running := false
		if strings.TrimSpace(pkg.ContainerID) == "" && strings.TrimSpace(pkg.ContainerName) == "" {
			ev.containerStateUnverified = true
		} else {
			res := ev.containers().resolveExplicit(pkg.ContainerID, pkg.ContainerName)
			switch res.state {
			case containerMatchFound:
				running = containerRunningState(res.container.State)
				if !running && !containerExplicitlyInactive(res.container.State) {
					ev.containerStateUnverified = true
				}
				if res.container.Name != "" {
					if _, cnt := ev.containers().matchName(res.container.Name); cnt > 1 {
						ev.containerStateUnverified = true
					}
				}
			case containerMatchNone:
				ev.containerStateUnverified = true
				if len(facts.Docker.Containers) == 0 && dockerFresh {
					running = true
				}
			case containerMatchRejected:
				ev.containerStateUnverified = true
			}
		}
		ev.evaluatePackage(target, pkg.Name, pkg.Version, pkg.Arch, pkg.Manager, pkg.Ecosystem, true, pkg.ContainerID, pkg.ContainerName, pkg.Image, running && dockerFresh, contPkgsFresh)
	}

	if len(query.targets) == 0 {
		for _, container := range facts.Docker.Containers {
			matched := false
			if query.image != "" && imageMatches(container.Image, query.image) {
				matched = true
			}
			if query.service != "" && !isDockerDaemonQuery(query.service) && serviceMatchesProcessOrUnit(container.Name+" "+container.Image, query.service) {
				matched = true
			}
			if !matched {
				continue
			}
			ev.present = true
			if dockerFresh {
				ev.confirmedAffected = true
			} else {
				ev.stalePackageEvidence = true
				ev.containerStateUnverified = true
			}
			ev.addAsset(models.TriageMatchedAsset{
				Kind:          "container",
				Name:          container.Name,
				ContainerName: container.Name,
				Image:         container.Image,
			})
			if container.Name != "" {
				if _, cnt := ev.containers().matchName(container.Name); cnt > 1 {
					ev.containerStateUnverified = true
				}
			}
			if container.ID != "" {
				if _, ok := ev.containers().matchIDUnique(container.ID); !ok {
					ev.containerStateUnverified = true
				}
			}
			if containerRunningState(container.State) {
				ev.running = true
				if dockerFresh {
					ev.confirmedRunning = true
					ev.addReason("Container %q (%s) is running.", container.Name, container.Image)
				} else {
					ev.addReason("Container %q (%s) was observed running in stale or unverified container inventory.", container.Name, container.Image)
				}
			} else if containerExplicitlyInactive(container.State) {
				if dockerFresh {
					ev.addReason("Container %q (%s) exists but is not running.", container.Name, container.Image)
				} else {
					ev.addReason("Container %q (%s) was previously observed inactive in stale or unverified container inventory.", container.Name, container.Image)
				}
			} else {
				ev.containerStateUnverified = true
				ev.addReason("Container %q (%s) runtime state is unknown or unverified.", container.Name, container.Image)
			}
			ev.associateContainer(container, dockerFresh)
		}

		if query.service != "" {
			servicesFresh := triagePositiveCollectorFresh(facts, input.Snapshot, "services", ev.now)
			for _, service := range facts.Services {
				if !serviceMatchesProcessOrUnit(service.Unit+" "+service.Process+" "+service.Description, query.service) {
					continue
				}
				ev.present = true
				if servicesFresh {
					ev.confirmedAffected = true
				} else {
					ev.stalePackageEvidence = true
					ev.serviceStateUnverified = true
				}
				ev.addAsset(models.TriageMatchedAsset{Kind: "service", Name: service.Unit})
				if serviceActiveState(service.ActiveState) {
					ev.running = true
					if servicesFresh {
						ev.confirmedRunning = true
						ev.addReason("Service %s is active.", service.Unit)
					} else {
						ev.addReason("Service %s was observed active in stale or unverified service evidence.", service.Unit)
					}
				} else if serviceExplicitlyInactive(service.ActiveState) {
					if servicesFresh {
						ev.addReason("Service %s is not active (%s).", service.Unit, service.ActiveState)
					} else {
						ev.addReason("Service %s was previously observed inactive (%s) in stale or unverified service evidence.", service.Unit, service.ActiveState)
					}
				} else {
					ev.serviceStateUnverified = true
					ev.addReason("Service %s runtime state is unknown or unverified (%q).", service.Unit, service.ActiveState)
				}
			}
			portsFresh := triageListenerEvidenceFresh(facts, input.Snapshot, ev.now)
			for _, socket := range facts.Ports {
				matched := serviceMatchesProcessOrUnit(socket.Process, query.service)
				matchedViaDocker := false
				_, proxy := proxyProcessNames[normalizeProcessName(socket.Process)]
				if !matched && !proxy {
					if res := ev.containers().resolveSocket(socket); res.state == containerMatchFound && serviceMatchesProcessOrUnit(res.container.Name, query.service) {
						matched = true
						matchedViaDocker = true
					}
				}
				if !matched {
					continue
				}
				ev.present = true
				ev.running = true
				confirmedMatch := portsFresh && (!matchedViaDocker || dockerFresh)
				if confirmedMatch {
					ev.confirmedAffected = true
					ev.confirmedRunning = true
				} else {
					ev.stalePackageEvidence = true
					if matchedViaDocker && !dockerFresh {
						ev.containerStateUnverified = true
						ev.addReason("Port %d/%s matched container %q via stale or unverified Docker inventory; current service attribution and exposure could not be confirmed.", socket.Port, normalizeProtocol(socket.Protocol), query.service)
					} else {
						ev.addReason("Port %d/%s (%s) was observed in stale or unverified port evidence; current service state could not be confirmed.", socket.Port, normalizeProtocol(socket.Protocol), listenerIdentity(socket, query.service))
					}
				}
				ev.addSocket(socket, confirmedMatch)
				ev.addAsset(models.TriageMatchedAsset{
					Kind:        "service",
					Name:        socket.Process,
					Port:        socket.Port,
					BindAddress: socket.BindAddress,
				})
			}
		}

		if query.port > 0 {
			portsFresh := triageListenerEvidenceFresh(facts, input.Snapshot, ev.now)
			for _, socket := range facts.Ports {
				if socket.Port != query.port {
					continue
				}
				ev.present = true
				ev.running = true
				if portsFresh {
					ev.confirmedAffected = true
					ev.confirmedRunning = true
				} else {
					ev.stalePackageEvidence = true
				}
				ev.addSocket(socket, portsFresh)
				ev.addAsset(models.TriageMatchedAsset{
					Kind:        "port",
					Name:        socket.Process,
					Port:        socket.Port,
					BindAddress: socket.BindAddress,
				})
				if portsFresh {
					ev.addReason("Port %d/%s is listening on %s.", socket.Port, normalizeProtocol(socket.Protocol), socket.BindAddress)
				} else {
					ev.addReason("Port %d/%s was observed on %s in stale or unverified port evidence.", socket.Port, normalizeProtocol(socket.Protocol), socket.BindAddress)
				}
			}
		}
	}

	ev.evaluateExposure()

	if query.authGated && query.isSSH() &&
		triageCollectorAuthoritativeFresh(facts, input.Snapshot, "ssh", ev.now) &&
		sshHardeningExplicitlyObserved(facts.SSH) &&
		!facts.SSH.HasMatchBlocks && len(facts.SSH.UnreadableIncludes) == 0 &&
		sshConfigVerifiablyHardened(facts.SSH) {
		ev.mitigated = true
		ev.addReason("SSH is hardened (PermitRootLogin no, PasswordAuthentication no), neutralizing this advisory.")
	}

	var reachability *models.ReachabilityDecision
	if len(query.targets) > 0 {
		dec, confirmedReach := triageReachability(query, input.Snapshot, ev)
		reachability = &dec
		if dec.State == models.Reachable {
			ev.running = true
		}
		if confirmedReach {
			ev.confirmedRunning = true
		}
	}

	hasContainerAsset := false
	hasHostAsset := false
	for _, ea := range ev.affectedAssets {
		if ea.asset.Kind == "container" || ea.asset.Kind == "container_package" || ea.asset.ContainerName != "" {
			hasContainerAsset = true
		} else {
			hasHostAsset = true
		}
	}
	for _, a := range ev.result.MatchedAssets {
		if a.Kind == "container" || a.Kind == "container_package" || a.ContainerName != "" {
			hasContainerAsset = true
		} else if a.Kind == "package" || a.Kind == "service" || a.Kind == "port" {
			hasHostAsset = true
		}
	}
	runtimeRunningAuth := true
	if hasHostAsset || !hasContainerAsset {
		runtimeRunningAuth = !ev.serviceStateUnverified &&
			triageRuntimeCollectorAuthoritative(facts, input.Snapshot, "processes", ev.now) &&
			triageRuntimeCollectorAuthoritative(facts, input.Snapshot, "services", ev.now)
	}
	if hasContainerAsset {
		runtimeRunningAuth = runtimeRunningAuth && !ev.containerStateUnverified && triageRuntimeCollectorAuthoritative(facts, input.Snapshot, "docker", ev.now)
	}
	if (query.port > 0 || len(ev.sockets) > 0) && !triageListenerEvidenceFresh(facts, input.Snapshot, ev.now) {
		runtimeRunningAuth = false
	}

	verdict := models.VerdictNotAffected
	missingInventory := false
	unevaluable := false
	switch {
	case !ev.present && ev.inconclusive:
		verdict = models.VerdictUnknown
	case !ev.present:
		authOK, isUneval, reason := triageAbsenceAuthoritative(query, facts, input.Snapshot, ev.now)
		if !authOK {
			verdict = models.VerdictUnknown
			if isUneval {
				unevaluable = true
			} else {
				missingInventory = true
			}
			ev.addReason("%s", reason)
		} else {
			verdict = models.VerdictNotAffected
			if !ev.patched {
				ev.addReason("No vulnerable asset matching the advisory was found on this host.")
			}
		}
	case (ev.inconclusive || ev.stalePackageEvidence) && !ev.confirmedAffected:
		verdict = models.VerdictUnknown
		if ev.stalePackageEvidence && !ev.inconclusive {
			ev.addReason("Matched package evidence is stale or unverified, so current affectedness and exploitability could not be confirmed.")
		} else if ev.exposed {
			ev.addReason("Observed public listening socket(s), but package applicability could not be conclusively verified with the advisory comparator.")
		} else if !ev.running && runtimeRunningAuth {
			ev.addReason("The potentially affected asset could not be conclusively compared with the advisory comparator and no owning process, service, or container is running.")
		} else {
			ev.addReason("The potentially affected asset could not be conclusively compared with the advisory comparator and is not confirmed reachable from an untrusted network.")
		}
	case ev.mitigated:
		verdict = models.VerdictPresentMitigated
	case !ev.confirmedRunning && !ev.running && !ev.stalePackageEvidence && !ev.inconclusive && runtimeRunningAuth:
		verdict = models.VerdictPresentMitigated
		ev.addReason("The vulnerable asset is present but no owning process, service, or container is running.")
	case query.attackVector == "local":
		verdict = models.VerdictInternalOnly
		ev.addReason("The attack vector is local-only, so remote exploitation is not possible.")
	case ev.confirmedExposed:
		verdict = models.VerdictExploitableNow
	case !ev.confirmedRunning && (ev.stalePackageEvidence || ev.inconclusive):
		verdict = models.VerdictUnknown
		if ev.stalePackageEvidence {
			ev.addReason("Additional potentially affected asset evidence is stale or unverified, so mitigation and exploitability could not be confirmed.")
		} else {
			ev.addReason("Additional potentially affected asset applicability could not be conclusively verified, so mitigation could not be confirmed.")
		}
	default:
		verdict = models.VerdictInternalOnly
		exposureAuth := triageRuntimeCollectorAuthoritative(facts, input.Snapshot, "ports", ev.now) && portsCompleteFamiliesForCarry(facts) && triageRuntimeCollectorAuthoritative(facts, input.Snapshot, "firewall", ev.now)
		switch {
		case ev.confirmedRunning && exposureAuth:
			ev.addReason("The vulnerable asset is running but is not reachable from an untrusted network.")
		case ev.confirmedRunning:
			ev.addReason("The vulnerable asset is running, but network exposure could not be authoritatively verified because port or firewall evidence is incomplete.")
		case exposureAuth:
			ev.addReason("The vulnerable asset is present, but runtime status could not be authoritatively verified; no exposed network listener was observed.")
		default:
			ev.addReason("The vulnerable asset is present, but runtime status and network exposure could not be authoritatively verified because process, service, port, or firewall evidence is incomplete.")
		}
	}
	ev.result.Verdict = verdict
	ev.result.PriorityScore, ev.result.PriorityVersion, _ = ComputeTriageHostPriority(verdict, query.advisory, host)

	if ev.present && verdict != models.VerdictUnknown {
		if query.advisory != nil {
			if query.advisory.KEV {
				ev.addAmplifier("kev")
			}
			if query.advisory.EPSSScore >= 0.1 {
				ev.addAmplifier("high_epss")
			}
		}
		if ev.confirmedExposed {
			ev.addAmplifier("public_unblocked")
		}
		if ev.confirmedRootSeen {
			ev.addAmplifier("root")
		}
		if ev.confirmedPrivilegedSeen {
			ev.addAmplifier("privileged")
		}
	}
	if verdict != models.VerdictNotAffected && !(verdict == models.VerdictUnknown && !ev.present) {
		ev.result.Remediation = ev.remediation()
	}
	if reachability != nil {
		ev.result.Reachability = reachability
	}
	return ev.result, ev.inconclusive, missingInventory, unevaluable
}

func sshHardeningExplicitlyObserved(cfg models.SSHConfig) bool {
	if cfg.EffectiveObserved {
		return true
	}
	hasRoot, hasPass := false, false
	for _, dir := range cfg.ExplicitDirectives {
		switch strings.ToLower(strings.TrimSpace(dir)) {
		case "permitrootlogin":
			hasRoot = true
		case "passwordauthentication":
			hasPass = true
		}
	}
	return hasRoot && hasPass
}

type triageReachTarget struct {
	name          string
	version       string
	arch          string
	caseSensitive bool
	container     bool
	confirmed     bool
}

func triageReachability(query triageQuery, snap *models.Snapshot, ev *hostEvaluation) (models.ReachabilityDecision, bool) {
	var idx *reachabilityIndex
	getIdx := func() *reachabilityIndex {
		if snap == nil {
			return nil
		}
		if idx == nil {
			idx = ev.reachability()
		}
		return idx
	}
	hostRPM := isCaseSensitivePackageEcosystem(ev.result.Distro, ev.packageManager)
	targets := make([]triageReachTarget, 0, len(ev.affectedAssets))
	for _, ea := range ev.affectedAssets {
		asset := ea.asset
		if asset.Name == "" || (asset.Kind != "package" && asset.Kind != "container_package") {
			continue
		}
		caseSens := hostRPM || isCaseSensitivePackageEcosystem(ea.ecosystem, ea.manager)
		target := triageReachTarget{
			name:          asset.Name,
			version:       asset.Version,
			arch:          ea.arch,
			caseSensitive: caseSens,
			container:     asset.Kind == "container_package" || asset.ContainerName != "",
			confirmed:     ea.confirmed,
		}
		if snap != nil && (target.version == "" || target.arch == "") {
			if snapVersion, snapArch := getIdx().packageLookupWithCase(asset.Name, caseSens); snapVersion != "" || snapArch != "" {
				if target.version == "" {
					target.version = snapVersion
				}
				if target.arch == "" {
					target.arch = snapArch
				}
			}
		}
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		for _, target := range query.targets {
			if strings.TrimSpace(target.name) == "" {
				continue
			}
			caseSens := hostRPM
			if !caseSens {
				for _, r := range target.ranges {
					if IsRPMEcosystem(r.ecosystem) {
						caseSens = true
						break
					}
				}
			}
			rt := triageReachTarget{name: target.name, caseSensitive: caseSens}
			if snap != nil {
				rt.version, rt.arch = getIdx().packageLookupWithCase(target.name, caseSens)
			}
			targets = append(targets, rt)
		}
	}
	if len(targets) == 0 {
		return EvaluateReachability(ReachabilityRequest{Snapshot: snap, Now: time.Now().UTC()}), false
	}

	service := query.service
	if service == "" {
		service = ev.primaryPackage
	}
	decisions := make([]models.ReachabilityDecision, 0, len(targets))
	confirmedReachable := false
	for _, target := range targets {
		if target.container {
			decisions = append(decisions, unsupportedContainerReachability(snap, ev.now))
			continue
		}
		targetService := service
		if targetService == "" {
			targetService = target.name
		}
		dec := EvaluateReachability(ReachabilityRequest{
			Snapshot:       snap,
			PackageName:    target.name,
			PackageVersion: target.version,
			Architecture:   target.arch,
			CaseSensitive:  target.caseSensitive,
			Service:        targetService,
			Now:            time.Now().UTC(),
			Index:          getIdx(),
		})
		if target.confirmed && dec.State == models.Reachable {
			confirmedReachable = true
		}
		decisions = append(decisions, dec)
	}
	return aggregateReachabilityDecisions(decisions), confirmedReachable
}

func unsupportedContainerReachability(snap *models.Snapshot, now time.Time) models.ReachabilityDecision {
	decision := models.ReachabilityDecision{
		VerdictVersion: models.ReachabilityVerdictVersion,
		Coverage:       models.ReachabilityCoverageUnavailable,
		State:          models.Unknown,
		HighestStage:   models.ReachabilityStagePresent,
		Reasons:        []string{"container_workload_scope_unsupported"},
	}
	if snap != nil {
		raw, hasRaw := snap.Facts.RawCollectorReport("loaded_libraries")
		decision.ObservedAt = reachabilityObservedAt(snap, raw, hasRaw)
		decision.Coverage = loadedLibrariesCoverageAt(snap, snap.Facts, now)
	}
	return decision
}

func aggregateReachabilityDecision(decision models.ReachabilityDecision) models.ReachabilityDecision {
	out := decision
	out.Reasons = uniqueStrings(out.Reasons)
	switch out.State {
	case models.Reachable:
		out.EvidenceHashes = sortedUniqueStrings(out.EvidenceHashes)
	case models.Unknown:
		out.EvidenceHashes = nil
	}
	return out
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	dup := false
	for i := 1; i < len(values) && !dup; i++ {
		for j := 0; j < i; j++ {
			if values[i] == values[j] {
				dup = true
				break
			}
		}
	}
	if !dup {
		return values
	}
	out := values[:1]
	for _, v := range values[1:] {
		found := false
		for _, existing := range out {
			if existing == v {
				found = true
				break
			}
		}
		if !found {
			out = append(out, v)
		}
	}
	return out
}

func sortedUniqueStrings(values []string) []string {
	if len(values) == 0 {
		return values
	}
	out := uniqueStrings(values)
	sort.Strings(out)
	return out
}

func aggregateReachabilityDecisions(decisions []models.ReachabilityDecision) models.ReachabilityDecision {
	if len(decisions) == 0 {
		return EvaluateReachability(ReachabilityRequest{})
	}
	if len(decisions) == 1 {
		return aggregateReachabilityDecision(decisions[0])
	}
	var bestReach *models.ReachabilityDecision
	var unknowns []models.ReachabilityDecision
	var notObserved []models.ReachabilityDecision
	for _, decision := range decisions {
		switch decision.State {
		case models.Reachable:
			if bestReach == nil || reachabilityStageRank(decision.HighestStage) > reachabilityStageRank(bestReach.HighestStage) {
				cp := decision
				bestReach = &cp
			}
		case models.Unknown:
			unknowns = append(unknowns, decision)
		default:
			notObserved = append(notObserved, decision)
		}
	}
	if bestReach != nil {
		out := *bestReach
		out.EvidenceHashes = nil
		hashes := make(map[string]struct{})
		for _, decision := range decisions {
			if decision.State != models.Reachable {
				continue
			}
			out.Reasons = appendUnique(out.Reasons, decision.Reasons...)
			if reachabilityStageRank(decision.HighestStage) > reachabilityStageRank(out.HighestStage) {
				out.HighestStage = decision.HighestStage
			}
			for _, hash := range decision.EvidenceHashes {
				if _, ok := hashes[hash]; ok {
					continue
				}
				hashes[hash] = struct{}{}
				out.EvidenceHashes = append(out.EvidenceHashes, hash)
			}
		}
		sort.Strings(out.EvidenceHashes)
		return out
	}
	if len(unknowns) > 0 {
		out := unknowns[0]
		out.Reasons = nil
		out.EvidenceHashes = nil
		out.State = models.Unknown
		out.HighestStage = models.ReachabilityStageDeclared
		coverageSeen := false
		for _, decision := range unknowns {
			out.Reasons = appendUnique(out.Reasons, decision.Reasons...)
			if reachabilityStageRank(decision.HighestStage) > reachabilityStageRank(out.HighestStage) {
				out.HighestStage = decision.HighestStage
			}
			if !coverageSeen {
				out.Coverage = decision.Coverage
				coverageSeen = true
			} else if reachabilityCoverageRank(decision.Coverage) < reachabilityCoverageRank(out.Coverage) {
				out.Coverage = decision.Coverage
			}
		}
		return out
	}
	out := notObserved[0]
	out.Reasons = nil
	for _, decision := range notObserved {
		out.Reasons = appendUnique(out.Reasons, decision.Reasons...)
		if reachabilityStageRank(decision.HighestStage) > reachabilityStageRank(out.HighestStage) {
			out.HighestStage = decision.HighestStage
		}
	}
	out.State = models.NotObserved
	return out
}

func reachabilityStageRank(stage string) int {
	switch stage {
	case models.ReachabilityStageDeclared:
		return 0
	case models.ReachabilityStagePresent:
		return 1
	case models.ReachabilityStageLoaded:
		return 2
	case models.ReachabilityStageListening:
		return 3
	case models.ReachabilityStageExposed:
		return 4
	case models.ReachabilityStageRuntimeSignal:
		return 5
	default:
		return 0
	}
}

func reachabilityCoverageRank(coverage string) int {
	switch coverage {
	case models.ReachabilityCoverageComplete:
		return 2
	case models.ReachabilityCoveragePartial:
		return 1
	default:
		return 0
	}
}

func (ev *hostEvaluation) evaluatePackage(target packageTarget, name, version, arch, manager, ecosystem string, inContainer bool, containerID, containerName, image string, running, pkgFresh bool) {
	kind := "package"
	if inContainer || containerName != "" || containerID != "" {
		kind = "container_package"
		inContainer = true
	}
	evalEco := ecosystem
	if evalEco == "" {
		evalEco = manager
	}
	status, fixed, introduced, inc := evaluateVersionRangesChecked(evalEco, target.ranges, version)
	if inc || status == versionUnknown {
		ev.inconclusive = true
	}
	if status == versionPatched {
		if pkgFresh {
			ev.patched = true
		}
		ev.addAsset(models.TriageMatchedAsset{
			Kind:          kind,
			Name:          name,
			Version:       version,
			FixedVersion:  fixed,
			ContainerName: containerName,
			Image:         image,
		})
		if !pkgFresh {
			if fixed != "" {
				ev.addReason("Previously observed %s %s appeared patched (>= %s), but package evidence is stale or unverified.", name, version, fixed)
			} else {
				ev.addReason("Previously observed %s %s appeared newer than the last affected version, but package evidence is stale or unverified.", name, version)
			}
		} else if fixed != "" {
			ev.addReason("Installed %s %s is already patched (>= %s).", name, version, fixed)
		} else {
			ev.addReason("Installed %s %s is newer than the last affected version.", name, version)
		}
		return
	}
	if status == versionNotAffected {
		if pkgFresh {
			ev.patched = true
		}
		if !pkgFresh {
			if introduced != "" {
				ev.addReason("Previously observed %s %s appeared to predate the vulnerable range (introduced in %s), but package evidence is stale or unverified.", name, version, introduced)
			} else {
				ev.addReason("Previously observed %s %s appeared outside the vulnerable range, but package evidence is stale or unverified.", name, version)
			}
		} else if introduced != "" {
			ev.addReason("Installed %s %s predates the vulnerable range (introduced in %s).", name, version, introduced)
		} else {
			ev.addReason("Installed %s %s is not within the vulnerable range.", name, version)
		}
		return
	}

	ev.present = true
	confirmed := status == versionAffected && !inc && pkgFresh
	if !pkgFresh {
		ev.stalePackageEvidence = true
	}
	if confirmed {
		ev.confirmedAffected = true
	}
	asset := models.TriageMatchedAsset{
		Kind:          kind,
		Name:          name,
		Version:       version,
		FixedVersion:  fixed,
		ContainerName: containerName,
		Image:         image,
	}
	ev.addAsset(asset)
	ev.affectedAssets = append(ev.affectedAssets, evalAsset{asset: asset, arch: arch, ecosystem: ecosystem, manager: manager, confirmed: confirmed})
	switch {
	case !pkgFresh:
		ev.addReason("Installed %s %s matched the advisory in stale or unverified package inventory; current affectedness could not be confirmed.", name, version)
	case status == versionUnknown:
		ev.addReason("Installed %s %s could not be compared with the advisory version comparator; treating as potentially affected.", name, version)
	case inc:
		ev.addReason("Installed %s %s matched a vulnerable range, but another advisory range could not be conclusively compared.", name, version)
	case fixed != "":
		ev.addReason("Installed %s %s is vulnerable (< %s).", name, version, fixed)
	default:
		ev.addReason("Installed %s %s is vulnerable.", name, version)
	}
	if ev.primaryPackage == "" || confirmed {
		if ev.primaryPackage == "" {
			ev.primaryPackage = name
		}
	}
	if manager == "" {
		manager = managerFromEcosystem(ecosystem)
	}
	if ev.packageManager == "" {
		ev.packageManager = manager
	}

	if !inContainer {
		sockets, loaded := ev.packageListeningSockets(name, version, arch, isCaseSensitivePackageEcosystem(ecosystem, manager))
		portsFresh := triageListenerEvidenceFresh(ev.facts, ev.snapshot, ev.now)
		assetRunning := false
		assetRunningConfirmed := false
		if running {
			assetRunning = true
			assetRunningConfirmed = true
			if confirmed {
				ev.addReason("%s is actively running on the host.", name)
			} else {
				ev.addReason("A process or listener matching %s is running on the host, but package evidence is stale or unverified.", name)
			}
		} else if loaded {
			assetRunning = true
			assetRunningConfirmed = true
			if confirmed {
				ev.addReason("%s is loaded by a running process on the host.", name)
			} else {
				ev.addReason("%s appears loaded by a running process on the host, but package evidence is stale or unverified.", name)
			}
		}
		if len(sockets) > 0 && !assetRunning {
			assetRunning = true
			if portsFresh {
				assetRunningConfirmed = true
				ev.addReason("%s is listening on a host port.", name)
			} else {
				ev.addReason("%s was observed on a host port in stale or unverified port evidence.", name)
			}
		}
		if assetRunning {
			ev.running = true
			if confirmed && assetRunningConfirmed {
				ev.confirmedRunning = true
			}
		}
		for _, socket := range sockets {
			ev.addSocket(socket, confirmed && portsFresh)
		}
		return
	}
	dockerFresh := triagePositiveCollectorFresh(ev.facts, ev.snapshot, "docker", ev.now)
	if running {
		ev.running = true
		if confirmed && dockerFresh {
			ev.confirmedRunning = true
		}
		if containerName != "" {
			ev.addReason("%s is running inside container %q.", name, containerName)
		} else {
			ev.addReason("%s is running inside a container.", name)
		}
	}
	if strings.TrimSpace(containerID) != "" || strings.TrimSpace(containerName) != "" {
		if res := ev.containers().resolveExplicit(containerID, containerName); res.state == containerMatchFound {
			ev.associateContainer(res.container, confirmed && dockerFresh)
		}
	}
}

type packageVersionStatus int

const (
	versionAffected packageVersionStatus = iota
	versionPatched
	versionNotAffected
	versionUnknown
)

func comparePackageVersionStrict(ecosystem, installed, target string) (int, bool) {
	if eco := strings.TrimSpace(ecosystem); eco != "" {
		if !pkgversion.SupportedEcosystem(eco) {
			eco = normalizeEcosystem(eco)
		}
		if !pkgversion.SupportedEcosystem(eco) {
			switch strings.ToLower(strings.TrimSpace(eco)) {
			case "zypper", "suse", "opensuse":
				eco = "suse"
			case "pip", "pip3", "poetry", "python":
				eco = "pypi"
			case "crates.io", "rust":
				eco = "cargo"
			case "yarn", "pnpm":
				eco = "npm"
			case "gomod", "golang":
				eco = "go"
			case "gradle":
				eco = "maven"
			}
		}
		if pkgversion.SupportedEcosystem(eco) {
			cmp, err := pkgversion.CompareEcosystem(eco, installed, target)
			if err == nil {
				return cmp, true
			}
			return 0, false
		}
		switch strings.ToLower(strings.TrimSpace(eco)) {
		case "linux", "generic", "thirdparty", "third_party":
			return comparePackageVersion(installed, target), true
		default:
			return 0, false
		}
	}
	return comparePackageVersion(installed, target), true
}

func validOSVVersionBound(cmpEco, bnd, sentinel string) bool {
	bnd = strings.TrimSpace(bnd)
	if bnd == "" {
		return true
	}
	if sentinel != "" && bnd == sentinel {
		return true
	}
	if bnd == "*" || bnd == "0" {
		return false
	}
	_, ok := comparePackageVersionStrict(cmpEco, bnd, bnd)
	return ok
}

func comparePackageVersionForEcosystem(ecosystem, installed, target string) int {
	if cmp, ok := comparePackageVersionStrict(ecosystem, installed, target); ok {
		return cmp
	}
	return comparePackageVersion(installed, target)
}

func rangeComparisonEcosystem(pkgEco string, r versionRange) string {
	if strings.EqualFold(strings.TrimSpace(r.rangeType), "SEMVER") {
		return "semver"
	}
	if strings.TrimSpace(pkgEco) != "" {
		return pkgEco
	}
	return r.ecosystem
}

func normalizedComparatorKey(eco string) string {
	eco = strings.TrimSpace(eco)
	if eco == "" {
		return ""
	}
	if !pkgversion.SupportedEcosystem(eco) {
		eco = normalizeEcosystem(eco)
	}
	return pkgversion.NormalizeEcosystem(eco)
}

func resolveFixSelectionEcosystem(pkgEco string, comparators []string) (orderEco string, mixed bool, ok bool) {
	distinct := make(map[string]string, 2)
	for _, raw := range comparators {
		norm := normalizedComparatorKey(raw)
		if norm == "" {
			continue
		}
		if _, exists := distinct[norm]; !exists {
			distinct[norm] = raw
		}
	}
	if len(distinct) == 0 {
		return pkgEco, false, true
	}
	if len(distinct) == 1 {
		for _, raw := range distinct {
			return raw, false, true
		}
	}
	if strings.TrimSpace(pkgEco) != "" {
		return pkgEco, true, true
	}
	var nonSemver string
	nonSemverCount := 0
	for norm, raw := range distinct {
		if norm != "semver" {
			nonSemver = raw
			nonSemverCount++
		}
	}
	if nonSemverCount == 1 {
		return nonSemver, true, true
	}
	return "", true, false
}

func explicitVersionMatchesForEcosystem(ecosystem, candidate, ver string) bool {
	candidate = strings.TrimSpace(candidate)
	ver = strings.TrimSpace(ver)
	if candidate == "" || ver == "" {
		return false
	}
	if candidate == ver {
		return true
	}
	// Normalize equivalent RPM zero epochs while preserving exact case and non-RPM semantics.
	return canonicalVersionForCarry(candidate, ecosystem) == canonicalVersionForCarry(ver, ecosystem)
}

func versionRangeMatchesForEcosystem(ecosystem string, r versionRange, ver string) bool {
	if !validOfflineRangeType(r.rangeType) {
		return true
	}
	ver = strings.TrimSpace(ver)
	if len(r.versions) > 0 {
		verEco := r.ecosystem
		if strings.TrimSpace(verEco) == "" {
			verEco = ecosystem
		}
		for _, candidate := range r.versions {
			if explicitVersionMatchesForEcosystem(verEco, candidate, ver) {
				return true
			}
		}
		if r.introduced == "" && r.fixed == "" && r.lastAffected == "" && r.limit == "" {
			return false
		}
	}
	cmpEco := rangeComparisonEcosystem(ecosystem, r)
	if r.introduced != "" && r.introduced != "0" {
		if cmp, ok := comparePackageVersionStrict(cmpEco, ver, r.introduced); !ok {
			return true
		} else if cmp < 0 {
			return false
		}
	}
	if r.fixed != "" {
		if cmp, ok := comparePackageVersionStrict(cmpEco, ver, r.fixed); !ok {
			return true
		} else if cmp >= 0 {
			return false
		}
	}
	if r.lastAffected != "" {
		if cmp, ok := comparePackageVersionStrict(cmpEco, ver, r.lastAffected); !ok {
			return true
		} else if cmp > 0 {
			return false
		}
	}
	if r.limit != "" && r.limit != "*" {
		if cmp, ok := comparePackageVersionStrict(cmpEco, ver, r.limit); !ok {
			return true
		} else if cmp >= 0 {
			return false
		}
	}
	return true
}

type unionBoundInterval struct {
	lo    string
	hi    string
	hiInc bool
}

type unionCompGroup struct {
	eco       string
	merged    []unionBoundInterval
	raw       []versionRange
	unindexed bool
}

type versionRangeUnionIndex struct {
	openAll       bool
	explicitExact map[string]struct{}
	explicitRPM   map[string]struct{}
	groups        []unionCompGroup
	fallbackEco   string
}

func buildVersionRangeUnionIndex(defaultEco string, ranges []versionRange) *versionRangeUnionIndex {
	idx := &versionRangeUnionIndex{fallbackEco: defaultEco}
	groupIdx := make(map[string]int, 2)
	for _, r := range ranges {
		if !validOfflineRangeType(r.rangeType) {
			idx.openAll = true
			return idx
		}
		if len(r.versions) > 0 {
			verEco := r.ecosystem
			if strings.TrimSpace(verEco) == "" {
				verEco = defaultEco
			}
			isRPM := IsRPMEcosystem(verEco)
			for _, candidate := range r.versions {
				c := strings.TrimSpace(candidate)
				if c == "" {
					continue
				}
				if idx.explicitExact == nil {
					idx.explicitExact = make(map[string]struct{}, len(r.versions))
				}
				idx.explicitExact[c] = struct{}{}
				if isRPM {
					if idx.explicitRPM == nil {
						idx.explicitRPM = make(map[string]struct{}, len(r.versions))
					}
					idx.explicitRPM[strings.TrimPrefix(c, "0:")] = struct{}{}
				}
			}
			if r.introduced == "" && r.fixed == "" && r.lastAffected == "" && r.limit == "" {
				continue
			}
		}
		cmpEco := rangeComparisonEcosystem(defaultEco, r)
		compKey := normalizedComparatorKey(cmpEco)
		gi, ok := groupIdx[compKey]
		if !ok {
			gi = len(idx.groups)
			groupIdx[compKey] = gi
			idx.groups = append(idx.groups, unionCompGroup{eco: cmpEco})
		}
		g := &idx.groups[gi]
		g.raw = append(g.raw, r)
		if g.unindexed {
			continue
		}
		lo := strings.TrimSpace(r.introduced)
		if lo == "0" {
			lo = ""
		}
		var hi string
		var hiInc bool
		setUpper := func(cand string, inc bool) bool {
			cand = strings.TrimSpace(cand)
			if cand == "" {
				return true
			}
			if hi == "" {
				hi, hiInc = cand, inc
				return true
			}
			c, ok := comparePackageVersionStrict(g.eco, cand, hi)
			if !ok {
				return false
			}
			if c < 0 || (c == 0 && !inc && hiInc) {
				hi, hiInc = cand, inc
			}
			return true
		}
		if !setUpper(r.fixed, false) || !setUpper(r.lastAffected, true) || (r.limit != "*" && !setUpper(r.limit, false)) {
			g.unindexed = true
			continue
		}
		if lo == "" && hi == "" {
			idx.openAll = true
			return idx
		}
		if lo != "" && hi != "" {
			c, ok := comparePackageVersionStrict(g.eco, lo, hi)
			if !ok {
				g.unindexed = true
				continue
			}
			if c > 0 || (c == 0 && !hiInc) {
				continue
			}
		}
		g.merged = append(g.merged, unionBoundInterval{lo: lo, hi: hi, hiInc: hiInc})
	}
	for i := range idx.groups {
		g := &idx.groups[i]
		if g.unindexed || len(g.merged) <= 1 {
			continue
		}
		sortFailed := false
		sort.Slice(g.merged, func(a, b int) bool {
			if sortFailed {
				return false
			}
			ia, ib := g.merged[a], g.merged[b]
			if ia.lo == ib.lo {
				if ia.hi == "" {
					return ib.hi != ""
				}
				if ib.hi == "" {
					return false
				}
				c, ok := comparePackageVersionStrict(g.eco, ia.hi, ib.hi)
				if !ok {
					sortFailed = true
					return false
				}
				if c != 0 {
					return c > 0
				}
				return ia.hiInc && !ib.hiInc
			}
			if ia.lo == "" {
				return true
			}
			if ib.lo == "" {
				return false
			}
			c, ok := comparePackageVersionStrict(g.eco, ia.lo, ib.lo)
			if !ok {
				sortFailed = true
				return false
			}
			return c < 0
		})
		if sortFailed {
			g.unindexed = true
			continue
		}
		merged := g.merged[:0]
		for _, iv := range g.merged {
			if len(merged) == 0 {
				merged = append(merged, iv)
				continue
			}
			last := &merged[len(merged)-1]
			if last.hi == "" {
				continue
			}
			if iv.lo != "" {
				c, ok := comparePackageVersionStrict(g.eco, iv.lo, last.hi)
				if !ok {
					g.unindexed = true
					break
				}
				if c > 0 {
					merged = append(merged, iv)
					continue
				}
			}
			if iv.hi == "" {
				last.hi = ""
				last.hiInc = false
			} else {
				c, ok := comparePackageVersionStrict(g.eco, iv.hi, last.hi)
				if !ok {
					g.unindexed = true
					break
				}
				if c > 0 {
					last.hi = iv.hi
					last.hiInc = iv.hiInc
				} else if c == 0 && iv.hiInc {
					last.hiInc = true
				}
			}
		}
		if !g.unindexed {
			g.merged = merged
		}
	}
	return idx
}

func (idx *versionRangeUnionIndex) matches(ver, checkEco string) bool {
	if idx == nil {
		return false
	}
	if idx.openAll {
		return true
	}
	ver = strings.TrimSpace(ver)
	if _, ok := idx.explicitExact[ver]; ok {
		return true
	}
	if len(idx.explicitRPM) > 0 && IsRPMEcosystem(checkEco) {
		if _, ok := idx.explicitRPM[strings.TrimPrefix(ver, "0:")]; ok {
			return true
		}
	}
	for i := range idx.groups {
		g := &idx.groups[i]
		if g.unindexed {
			for _, r := range g.raw {
				if versionRangeMatchesForEcosystem(idx.fallbackEco, r, ver) {
					return true
				}
			}
			continue
		}
		if len(g.merged) == 0 {
			continue
		}
		// Binary search for first interval with lo > ver.
		lo, hi := 0, len(g.merged)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			ivLo := g.merged[mid].lo
			if ivLo == "" {
				lo = mid + 1
				continue
			}
			c, ok := comparePackageVersionStrict(g.eco, ivLo, ver)
			if !ok {
				return true
			}
			if c <= 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if lo == 0 {
			continue
		}
		iv := g.merged[lo-1]
		if iv.hi == "" {
			return true
		}
		c, ok := comparePackageVersionStrict(g.eco, ver, iv.hi)
		if !ok {
			return true
		}
		if c < 0 || (c == 0 && iv.hiInc) {
			return true
		}
	}
	return false
}

func versionRangesMatchAnyForEcosystem(ecosystem string, ranges []versionRange, ver string) bool {
	for _, r := range ranges {
		if versionRangeMatchesForEcosystem(ecosystem, r, ver) {
			return true
		}
	}
	return false
}

func hasAffectedVersionAtOrAbove(ecosystem, proofEco string, ranges []versionRange, ver string) bool {
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return false
	}
	effProofEco := strings.TrimSpace(proofEco)
	if effProofEco == "" {
		effProofEco = strings.TrimSpace(ecosystem)
	}
	if effProofEco != "" && !pkgversion.SupportedEcosystem(effProofEco) {
		effProofEco = normalizeEcosystem(effProofEco)
	}
	for _, r := range ranges {
		if !validOfflineRangeType(r.rangeType) {
			return true
		}
		cmpEco := rangeComparisonEcosystem(ecosystem, r)
		for _, candidate := range r.versions {
			trimmed := strings.TrimSpace(candidate)
			if trimmed == "" {
				continue
			}
			if effProofEco != "" && pkgversion.SupportedEcosystem(effProofEco) {
				cmp, err := pkgversion.CompareEcosystem(effProofEco, trimmed, ver)
				if err != nil || cmp >= 0 {
					return true
				}
				continue
			}
			if cmp, ok := comparePackageVersionStrict(cmpEco, trimmed, ver); !ok || cmp >= 0 {
				return true
			}
		}
		if len(r.versions) > 0 && r.introduced == "" && r.fixed == "" && r.lastAffected == "" && r.limit == "" {
			continue
		}
		if r.fixed != "" {
			if cmp, ok := comparePackageVersionStrict(cmpEco, ver, r.fixed); !ok {
				return true
			} else if cmp >= 0 {
				continue
			}
		}
		if r.lastAffected != "" {
			if cmp, ok := comparePackageVersionStrict(cmpEco, ver, r.lastAffected); !ok {
				return true
			} else if cmp > 0 {
				continue
			}
		}
		if r.limit != "" && r.limit != "*" {
			if cmp, ok := comparePackageVersionStrict(cmpEco, ver, r.limit); !ok {
				return true
			} else if cmp >= 0 {
				continue
			}
		}
		if r.introduced != "" && r.introduced != "0" {
			if r.fixed != "" {
				if cmp, ok := comparePackageVersionStrict(cmpEco, r.introduced, r.fixed); ok && cmp >= 0 {
					continue
				}
			}
			if r.lastAffected != "" {
				if cmp, ok := comparePackageVersionStrict(cmpEco, r.introduced, r.lastAffected); ok && cmp > 0 {
					continue
				}
			}
			if r.limit != "" && r.limit != "*" {
				if cmp, ok := comparePackageVersionStrict(cmpEco, r.introduced, r.limit); ok && cmp >= 0 {
					continue
				}
			}
		}
		return true
	}
	return false
}

func evaluateVersionRanges(ranges []versionRange, installed string) (packageVersionStatus, string, string) {
	return evaluateVersionRangesForEcosystem("", ranges, installed)
}

func evaluateVersionRangesForEcosystem(ecosystem string, ranges []versionRange, installed string) (packageVersionStatus, string, string) {
	status, fixed, intro, _ := evaluateVersionRangesChecked(ecosystem, ranges, installed)
	return status, fixed, intro
}

func evaluateVersionRangesChecked(ecosystem string, ranges []versionRange, installed string) (packageVersionStatus, string, string, bool) {
	if len(ranges) == 0 {
		return versionAffected, "", "", false
	}
	installedTrim := strings.TrimSpace(installed)
	patchedFixed := ""
	patchedByLastAffected := false
	allBelow := true
	anyVersionRange := false
	matchedByVersions := false
	matchedRange := false
	inconclusive := false
	matchedIntro := ""
	for _, r := range ranges {
		if !validOfflineRangeType(r.rangeType) {
			return versionAffected, "", "", false
		}
		if installedTrim == "" {
			hasConstraint := len(r.versions) > 0 || (r.introduced != "" && r.introduced != "0") ||
				r.fixed != "" || r.lastAffected != "" || (r.limit != "" && r.limit != "*")
			if hasConstraint {
				inconclusive = true
				continue
			}
			anyVersionRange = true
			if !matchedRange {
				matchedRange = true
				matchedIntro = r.introduced
			}
			continue
		}
		if len(r.versions) > 0 {
			verEco := r.ecosystem
			if strings.TrimSpace(verEco) == "" {
				verEco = ecosystem
			}
			for _, candidate := range r.versions {
				if strings.TrimSpace(candidate) == "" {
					inconclusive = true
					continue
				}
				if !matchedByVersions && explicitVersionMatchesForEcosystem(verEco, candidate, installedTrim) {
					matchedByVersions = true
				}
			}
			if r.introduced == "" && r.fixed == "" && r.lastAffected == "" && r.limit == "" {
				continue
			}
		}
		anyVersionRange = true
		cmpEco := rangeComparisonEcosystem(ecosystem, r)
		if r.fixed != "" && r.lastAffected != "" {
			inconclusive = true
			continue
		}
		if !validOSVVersionBound(cmpEco, r.introduced, "0") ||
			!validOSVVersionBound(cmpEco, r.fixed, "") ||
			!validOSVVersionBound(cmpEco, r.lastAffected, "") ||
			!validOSVVersionBound(cmpEco, r.limit, "*") {
			inconclusive = true
			continue
		}
		if r.introduced != "" && r.introduced != "0" {
			if r.fixed != "" {
				if cmp, ok := comparePackageVersionStrict(cmpEco, r.introduced, r.fixed); !ok || cmp >= 0 {
					inconclusive = true
					continue
				}
			}
			if r.lastAffected != "" {
				if cmp, ok := comparePackageVersionStrict(cmpEco, r.introduced, r.lastAffected); !ok || cmp > 0 {
					inconclusive = true
					continue
				}
			}
			if r.limit != "" && r.limit != "*" {
				if cmp, ok := comparePackageVersionStrict(cmpEco, r.introduced, r.limit); !ok || cmp >= 0 {
					inconclusive = true
					continue
				}
			}
			cmp, ok := comparePackageVersionStrict(cmpEco, installedTrim, r.introduced)
			if !ok {
				inconclusive = true
				continue
			}
			if cmp < 0 {
				continue
			}
		}
		allBelow = false
		if r.fixed != "" {
			cmp, ok := comparePackageVersionStrict(cmpEco, installedTrim, r.fixed)
			if !ok {
				inconclusive = true
				continue
			}
			if cmp >= 0 {
				if patchedFixed == "" {
					patchedFixed = r.fixed
				}
				continue
			}
		}
		if r.lastAffected != "" {
			cmp, ok := comparePackageVersionStrict(cmpEco, installedTrim, r.lastAffected)
			if !ok {
				inconclusive = true
				continue
			}
			if cmp > 0 {
				patchedByLastAffected = true
				continue
			}
		}
		if r.limit != "" && r.limit != "*" {
			cmp, ok := comparePackageVersionStrict(cmpEco, installedTrim, r.limit)
			if !ok {
				inconclusive = true
				continue
			}
			if cmp >= 0 {
				continue
			}
		}
		if !matchedRange {
			matchedRange = true
			matchedIntro = r.introduced
		}
	}
	if matchedRange {
		if inconclusive {
			return versionAffected, "", matchedIntro, true
		}
		compList := make([]string, 0, len(ranges))
		for _, r := range ranges {
			if len(r.versions) > 0 && r.introduced == "" && r.fixed == "" && r.lastAffected == "" && r.limit == "" {
				continue
			}
			compList = append(compList, rangeComparisonEcosystem(ecosystem, r))
		}
		orderEco, mixedOrder, orderOK := resolveFixSelectionEcosystem(ecosystem, compList)
		if !orderOK {
			return versionAffected, "", matchedIntro, false
		}
		var unionIdx *versionRangeUnionIndex
		if len(ranges) > 4 {
			unionIdx = buildVersionRangeUnionIndex(ecosystem, ranges)
		}
		bestFixed := ""
		bestIntro := matchedIntro
		for _, r := range ranges {
			if r.fixed == "" {
				continue
			}
			cmpEco := rangeComparisonEcosystem(ecosystem, r)
			if cmp, ok := comparePackageVersionStrict(cmpEco, installedTrim, r.fixed); !ok || cmp >= 0 {
				continue
			}
			if mixedOrder {
				if cmp, ok := comparePackageVersionStrict(orderEco, installedTrim, r.fixed); !ok || cmp >= 0 {
					continue
				}
			}
			if bestFixed != "" {
				c, ok := comparePackageVersionStrict(orderEco, r.fixed, bestFixed)
				if !ok || c > 0 || (c == 0 && r.fixed >= bestFixed) {
					continue
				}
			}
			if unionIdx != nil {
				if unionIdx.matches(r.fixed, ecosystem) {
					continue
				}
			} else if versionRangesMatchAnyForEcosystem(ecosystem, ranges, r.fixed) {
				continue
			}
			bestFixed = r.fixed
			if r.introduced != "" {
				bestIntro = r.introduced
			}
		}
		return versionAffected, bestFixed, bestIntro, false
	}
	if matchedByVersions {
		return versionAffected, "", "", inconclusive
	}
	if inconclusive {
		return versionUnknown, "", "", true
	}
	if patchedFixed != "" {
		return versionPatched, patchedFixed, "", false
	}
	if patchedByLastAffected {
		return versionPatched, "", "", false
	}
	if !anyVersionRange {
		return versionNotAffected, "", "", false
	}
	if allBelow {
		introduced := ""
		for _, r := range ranges {
			if r.introduced != "" && r.introduced != "0" {
				introduced = r.introduced
				break
			}
		}
		return versionNotAffected, "", introduced, false
	}
	return versionNotAffected, "", "", false
}

func (ev *hostEvaluation) snapshotIndex() *snapshotIndex {
	if ev.baseIdx == nil {
		ev.baseIdx = newSnapshotIndex(ev.facts, false)
	}
	return ev.baseIdx
}

func (ev *hostEvaluation) containers() *containerInventory {
	return &ev.snapshotIndex().containerInv
}

func (ev *hostEvaluation) associateContainer(container models.DockerContainer, confirmed bool) {
	if container.RunningAsRoot {
		ev.rootSeen = true
		if confirmed {
			ev.confirmedRootSeen = true
		}
	}
	if container.Privileged {
		ev.privilegedSeen = true
		if confirmed {
			ev.confirmedPrivilegedSeen = true
		}
	}
	inv := ev.containers()
	for _, socket := range ev.facts.Ports {
		res := inv.resolveSocket(socket)
		if res.state == containerMatchFound && sameContainerIdentity(res.container, container) {
			ev.addSocket(socket, confirmed)
		}
	}
}

func (ev *hostEvaluation) firewall() firewallIndex {
	return ev.snapshotIndex().fwIdx
}

func (ev *hostEvaluation) reachability() *reachabilityIndex {
	if ev.reachIdx == nil {
		ev.reachIdx = newReachabilityIndexForSnapshot(ev.facts, ev.snapshotIndex())
	}
	return ev.reachIdx
}

func (ev *hostEvaluation) packageListeningSockets(name, version, arch string, caseSensitive bool) ([]models.ListeningSocket, bool) {
	seen := make(map[string]struct{})
	out := make([]models.ListeningSocket, 0)
	add := func(socket models.ListeningSocket) {
		key := fmt.Sprintf("%s|%s|%d|%d", normalizeProtocol(socket.Protocol), socket.BindAddress, socket.Port, socket.PID)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, socket)
	}
	inv := ev.containers()
	ctrNSPIDs := ev.snapshotIndex().containerNSPIDs
	for _, socket := range ev.facts.Ports {
		if inv.owned(socket) {
			continue
		}
		if socket.PID > 0 {
			if _, inCtrNS := ctrNSPIDs[socket.PID]; inCtrNS {
				continue
			}
		}
		if packageBindsSocket(name, socket, false, nil) {
			add(socket)
		}
	}
	_, allListening, _, _, loaded := verifiedLoadedLibrarySocketsWithCase(ev.snapshot, ev.facts, ev.firewall(), ev.reachability(), ev.now, name, version, arch, caseSensitive)
	for _, socket := range allListening {
		add(socket)
	}
	return out, loaded
}

func (ev *hostEvaluation) evaluateExposure() {
	fwIdx := ev.firewall()
	portsFresh := triageListenerEvidenceFresh(ev.facts, ev.snapshot, ev.now)
	for _, entry := range ev.sockets {
		socket := entry.socket
		status := fwIdx.status(socket)
		asset := models.TriageMatchedAsset{
			Kind:          "port",
			Name:          socket.Process,
			Port:          socket.Port,
			BindAddress:   socket.BindAddress,
			Firewall:      status,
			ContainerName: socket.ContainerName,
		}
		ev.addAsset(asset)
		service := listenerIdentity(socket, "unknown")
		switch status {
		case FirewallStatusExposed:
			if isMeshVPNSocket(socket) && !meshServiceBindsSocket(socket, ev.primaryPackage) {
				ev.addReason("Port %d/%s (%s) is a mesh VPN listener not owned by the queried package.", socket.Port, normalizeProtocol(socket.Protocol), service)
				continue
			}
			if !portsFresh {
				ev.addReason("Port %d/%s (%s) was observed in stale or unverified port evidence; current network exposure could not be confirmed.", socket.Port, normalizeProtocol(socket.Protocol), service)
				continue
			}
			ev.exposed = true
			if entry.confirmed {
				ev.confirmedExposed = true
			}
			ingestNow := time.Time{}
			if ev.snapshot != nil {
				ingestNow = ev.snapshot.CreatedAt
			}
			scope := classifyExposureScopeWithOptions(socket, ev.host, ev.facts, fwIdx, ev.now, ingestNow, nil, true)
			switch scope {
			case ExposureScopePublicHostIP:
				ev.addReason("Port %d/%s (%s) is exposed to the internet: the host interface has a public IP and the host firewall permits inbound access; upstream cloud security groups or network routers are not observable from the host.", socket.Port, normalizeProtocol(socket.Protocol), service)
			case ExposureScopeUnverifiedFirewall:
				ev.addReason("Port %d/%s (%s) is exposed to the network with unverified host firewall state (exposure scope: unverified_firewall).", socket.Port, normalizeProtocol(socket.Protocol), service)
			case ExposureScopeMissingIPInventory:
				ev.addReason("Port %d/%s (%s) is exposed to the network with missing host IP inventory (exposure scope: missing_ip_inventory).", socket.Port, normalizeProtocol(socket.Protocol), service)
			case ExposureScopePrivateBind:
				ev.addReason("Port %d/%s (%s) is bound on a private bind address (exposure scope: private_bind).", socket.Port, normalizeProtocol(socket.Protocol), service)
			case ExposureScopeWildcardPrivateHostIP:
				ev.addReason("Port %d/%s (%s) is exposed on a wildcard address of a non-public host (exposure scope: wildcard_private_host_ip).", socket.Port, normalizeProtocol(socket.Protocol), service)
			default:
				ev.addReason("Port %d/%s (%s) is exposed to the network (exposure scope: %s).", socket.Port, normalizeProtocol(socket.Protocol), service, scope)
			}
		case FirewallStatusRestricted, FirewallStatusBlocked:
			ingestNow := time.Time{}
			if ev.snapshot != nil {
				ingestNow = ev.snapshot.CreatedAt
			}
			if !portsFresh {
				ev.addReason("Port %d/%s (%s) was observed in stale or unverified port evidence with firewall status %s; current listener binding could not be confirmed.", socket.Port, normalizeProtocol(socket.Protocol), service, status)
			} else if firewallEvidenceVerifiedWithOptions(ev.facts, fwIdx, socket, ev.now, ingestNow, nil, false) {
				ev.addReason("Port %d/%s (%s) is bound to a network address but the host firewall status is %s; the host firewall blocks or restricts inbound access.", socket.Port, normalizeProtocol(socket.Protocol), service, status)
			} else {
				ev.addReason("Port %d/%s (%s) is bound to a network address and cached firewall rules appear %s, but host firewall evidence is stale or unverified.", socket.Port, normalizeProtocol(socket.Protocol), service, status)
			}
		case FirewallStatusLoopback:
			if !portsFresh {
				ev.addReason("Port %d/%s (%s) was observed bound to loopback/private addresses in stale or unverified port evidence; current listener binding could not be confirmed.", socket.Port, normalizeProtocol(socket.Protocol), service)
			} else {
				ev.addReason("Port %d/%s (%s) is bound to loopback/private addresses only.", socket.Port, normalizeProtocol(socket.Protocol), service)
			}
		}
	}
}

func (ev *hostEvaluation) addReason(format string, args ...any) {
	ev.result.Reasons = append(ev.result.Reasons, fmt.Sprintf(format, args...))
}

func (ev *hostEvaluation) addAsset(asset models.TriageMatchedAsset) {
	key := assetKey(asset)
	if ev.assetKeys == nil {
		ev.assetKeys = make(map[string]struct{})
	}
	if _, ok := ev.assetKeys[key]; ok {
		return
	}
	ev.assetKeys[key] = struct{}{}
	ev.result.MatchedAssets = append(ev.result.MatchedAssets, asset)
}

func assetKey(asset models.TriageMatchedAsset) string {
	return fmt.Sprintf("%s|%s|%s|%d|%s|%s", asset.Kind, asset.Name, asset.Version, asset.Port, asset.ContainerName, asset.BindAddress)
}

func (ev *hostEvaluation) addSocket(socket models.ListeningSocket, confirmed bool) {
	key := fmt.Sprintf("%s|%s|%d", normalizeProtocol(socket.Protocol), socket.BindAddress, socket.Port)
	if idx, ok := ev.socketKeys[key]; ok {
		if confirmed {
			ev.sockets[idx].confirmed = true
		}
		return
	}
	ev.socketKeys[key] = len(ev.sockets)
	ev.sockets = append(ev.sockets, evalSocket{socket: socket, confirmed: confirmed})
}

func (ev *hostEvaluation) addAmplifier(value string) {
	for _, existing := range ev.result.Amplifiers {
		if existing == value {
			return
		}
	}
	ev.result.Amplifiers = append(ev.result.Amplifiers, value)
}

func (ev *hostEvaluation) remediation() string {
	source := ""
	if ev.query.advisory != nil {
		source = ev.query.advisory.Source
	}
	requireConfirmed := ev.confirmedAffected
	var firstPackage *models.TriageMatchedAsset
	for i := range ev.affectedAssets {
		if requireConfirmed && !ev.affectedAssets[i].confirmed {
			continue
		}
		asset := ev.affectedAssets[i].asset
		if asset.Kind != "package" || asset.ContainerName != "" || asset.Name == "" {
			continue
		}
		if !requireConfirmed && ev.inconclusive {
			if firstPackage == nil {
				firstPackage = &ev.affectedAssets[i].asset
			}
			continue
		}
		if asset.FixedVersion != "" {
			return packageUpgradeCommand(models.PackageInfo{Name: asset.Name, Manager: ev.packageManager, Ecosystem: ev.packageManager})
		}
		if firstPackage == nil {
			firstPackage = &ev.affectedAssets[i].asset
		}
	}
	if firstPackage != nil {
		if ev.inconclusive && !ev.confirmedAffected {
			subject := firstPackage.Name
			if version := strings.TrimSpace(firstPackage.Version); version != "" {
				subject += " " + version
			}
			return fmt.Sprintf("Advisory version range could not be conclusively compared for %s; verify distribution advisories manually or restrict exposure.", subject)
		}
		if source != "zero_day" {
			subject := firstPackage.Name
			if version := strings.TrimSpace(firstPackage.Version); version != "" {
				subject += " " + version
			}
			return fmt.Sprintf("No distribution patch is available yet for %s; monitor upstream advisories or restrict exposure.", subject)
		}
		return packageUpgradeCommand(models.PackageInfo{Name: firstPackage.Name, Manager: ev.packageManager, Ecosystem: ev.packageManager})
	}
	var firstContainerPkg *models.TriageMatchedAsset
	for i := range ev.affectedAssets {
		if requireConfirmed && !ev.affectedAssets[i].confirmed {
			continue
		}
		asset := ev.affectedAssets[i].asset
		if asset.Kind != "container_package" {
			continue
		}
		if !requireConfirmed && ev.inconclusive {
			if firstContainerPkg == nil {
				firstContainerPkg = &ev.affectedAssets[i].asset
			}
			continue
		}
		if asset.FixedVersion == "" && source != "zero_day" {
			if firstContainerPkg == nil {
				firstContainerPkg = &ev.affectedAssets[i].asset
			}
			continue
		}
		image := asset.Image
		if image == "" {
			image = ev.query.image
		}
		if image == "" {
			image = "the affected image"
		}
		name := asset.ContainerName
		if name == "" {
			name = asset.Name
		}
		return fmt.Sprintf("Rebuild and redeploy container image %s so the patched package is included (docker pull %s; docker stop %s; docker run %s).", image, image, name, image)
	}
	if firstContainerPkg != nil {
		image := firstContainerPkg.Image
		if image == "" {
			image = ev.query.image
		}
		if image == "" {
			image = "the affected image"
		}
		if ev.inconclusive && !ev.confirmedAffected {
			subject := firstContainerPkg.Name
			if version := strings.TrimSpace(firstContainerPkg.Version); version != "" {
				subject += " " + version
			}
			return fmt.Sprintf("Advisory version range could not be conclusively compared for %s in container image %s; verify distribution advisories manually or restrict exposure.", subject, image)
		}
		return fmt.Sprintf("No distribution patch is available yet for %s %s in container image %s; monitor upstream advisories or restrict exposure.", firstContainerPkg.Name, firstContainerPkg.Version, image)
	}
	for _, asset := range ev.result.MatchedAssets {
		if asset.Kind != "container" {
			continue
		}
		image := asset.Image
		if image == "" {
			image = ev.query.image
		}
		if image == "" {
			image = "the affected image"
		}
		name := asset.ContainerName
		if name == "" {
			name = asset.Name
		}
		return fmt.Sprintf("Rebuild and redeploy container image %s so the patched package is included (docker pull %s; docker stop %s; docker run %s).", image, image, name, image)
	}
	if ev.query.image != "" {
		return fmt.Sprintf("Rebuild and redeploy container image %s from a patched base.", ev.query.image)
	}
	if ev.query.service != "" {
		return fmt.Sprintf("Patch %s to a vendor-supported version or restrict access to it.", ev.query.service)
	}
	if ev.query.port > 0 {
		return fmt.Sprintf("Patch or restrict the process listening on port %d; close the port if it is not required.", ev.query.port)
	}
	if ev.primaryPackage != "" {
		return packageUpgradeCommand(models.PackageInfo{Name: ev.primaryPackage, Manager: ev.packageManager, Ecosystem: ev.packageManager})
	}
	return ""
}

func verdictRank(verdict models.TriageVerdict) int {
	switch verdict {
	case models.VerdictExploitableNow:
		return 0
	case models.VerdictInternalOnly:
		return 1
	case models.VerdictPresentMitigated:
		return 2
	case models.VerdictUnknown:
		return 3
	default:
		return 4
	}
}

func summarizeTriage(results []models.TriageHostResult) models.TriageSummary {
	summary := models.TriageSummary{TotalHosts: len(results)}
	for _, result := range results {
		switch result.Verdict {
		case models.VerdictExploitableNow:
			summary.ExploitableNow++
		case models.VerdictInternalOnly:
			summary.InternalOnly++
		case models.VerdictPresentMitigated:
			summary.PresentMitigated++
		case models.VerdictUnknown:
			summary.Unknown++
		case models.VerdictNotAffected:
			summary.NotAffected++
		}
	}
	return summary
}

func rawCollectorAuthoritative(facts models.SnapshotFacts, name string) bool {
	raw, ok := facts.RawCollectorReport(name)
	if !ok {
		return false
	}
	return strings.ToLower(strings.TrimSpace(raw.Status)) == models.CollectorStatusComplete && raw.Authoritative && !raw.Truncated && strings.TrimSpace(raw.Error) == "" && !raw.Observation.IsCarriedInventory()
}

func triageCollectorAuthoritative(facts models.SnapshotFacts, name string) bool {
	if len(facts.CollectorReports) > 0 {
		return rawCollectorAuthoritative(facts, name)
	}
	return facts.CollectorAuthoritative(name)
}

func sshConfigVerifiablyHardened(ssh models.SSHConfig) bool {
	if ssh.HasMatchBlocks || len(ssh.UnreadableIncludes) > 0 {
		return false
	}
	return sshAuthHardened(ssh)
}

func sshAuthHardened(ssh models.SSHConfig) bool {
	return isNoValue(ssh.PermitRootLogin) && isNoValue(ssh.PasswordAuthentication)
}

func isNoValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "no", "false", "off", "0":
		return true
	}
	return false
}

func serviceActiveState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "active", "running", "started":
		return true
	}
	return false
}

func serviceExplicitlyInactive(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "inactive", "dead", "failed", "stopped":
		return true
	}
	return false
}

func containerRunningState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "running", "up":
		return true
	}
	return false
}

func containerExplicitlyInactive(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "exited", "stopped", "created", "dead", "paused", "removing":
		return true
	}
	return false
}

func managerFromEcosystem(ecosystem string) string {
	ecosystem = strings.ToLower(strings.TrimSpace(ecosystem))
	switch pkgversion.NormalizeEcosystem(ecosystem) {
	case "suse", "opensuse", "zypper":
		return "zypper"
	}
	switch {
	case strings.Contains(ecosystem, "alpine") || ecosystem == "apk":
		return "apk"
	case IsRPMEcosystem(ecosystem) || strings.Contains(ecosystem, "red hat") || strings.Contains(ecosystem, "rhel") ||
		strings.Contains(ecosystem, "centos") || strings.Contains(ecosystem, "fedora") ||
		ecosystem == "rpm" || ecosystem == "dnf":
		return "rpm"
	case strings.Contains(ecosystem, "ubuntu") || strings.Contains(ecosystem, "debian") ||
		ecosystem == "apt" || ecosystem == "dpkg":
		return "dpkg"
	}
	return ""
}

func normalizePackageName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return ""
	}
	if index := strings.LastIndex(name, ":"); index > 0 {
		switch name[index+1:] {
		case "amd64", "arm64", "i386", "armhf", "armel", "ppc64el", "s390x", "all", "noarch", "x86_64", "aarch64":
			name = name[:index]
		}
	}
	return name
}

var packageAliasGroups = [][]string{
	{"openssh", "openssh-server", "sshd", "ssh"},
	{"openssl", "libssl3", "libssl3t64", "libssl1.1", "libssl", "openssl1.1"},
	{"postgresql", "postgresql-15", "postgresql-16", "postgresql-14", "postgresql-server", "postgres"},
	{"xz-utils", "liblzma5", "liblzma", "xz"},
	{"runc", "docker.io", "containerd", "docker-ce", "dockerd", "moby-engine"},
	{"nginx", "nginx-core", "nginx-full", "nginx-common"},
	{"redis", "redis-server"},
}

func isClientOrToolPackage(name string) bool {
	name = normalizePackageName(name)
	if name == "" {
		return false
	}
	if name == "docker" {
		return true
	}
	base := stripTrailingVersionSegments(name)
	for _, suffix := range []string{"-client", "-tools", "-cli", "-sftp-server", "-common", "-doc", "-docs"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

func stripTrailingVersionSegments(name string) string {
	end := len(name)
	for {
		index := strings.LastIndexByte(name[:end], '-')
		if index < 0 {
			return name[:end]
		}
		if !versionToken(name[index+1 : end]) {
			return name[:end]
		}
		end = index
	}
}

func versionToken(token string) bool {
	if token == "" {
		return false
	}
	digits := false
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c >= '0' && c <= '9' {
			digits = true
			continue
		}
		if c != '.' {
			return false
		}
	}
	return digits && token[len(token)-1] != '.'
}

func numericVersionSuffix(suffix string) bool {
	if suffix == "" {
		return false
	}
	if suffix[0] == '-' || suffix[0] == '.' {
		suffix = suffix[1:]
	}
	if suffix == "" || !versionToken(suffix) {
		return false
	}
	return true
}

func packageAliasGroup(name string) []string {
	return packageAliasGroupNormalized(normalizePackageName(name))
}

func packageAliasGroupNormalized(name string) []string {
	if name == "" {
		return nil
	}
	for _, group := range packageAliasGroups {
		for _, alias := range group {
			if name == alias {
				return group
			}
			if len(name) > len(alias) && strings.HasPrefix(name, alias) {
				if numericVersionSuffix(name[len(alias):]) && !isClientOrToolPackage(name) {
					return group
				}
			}
		}
	}
	return nil
}

func packageAliases(name string) []string {
	if group := packageAliasGroup(name); group != nil {
		return group
	}
	name = normalizePackageName(name)
	if name == "" {
		return nil
	}
	return []string{name}
}

func packageMatches(candidate, target string) bool {
	candidate = normalizePackageName(candidate)
	target = normalizePackageName(target)
	if candidate == "" || target == "" {
		return false
	}
	if candidate == target {
		return true
	}
	if isClientOrToolPackage(candidate) != isClientOrToolPackage(target) {
		return false
	}
	if len(candidate) >= 4 && len(target) >= 4 {
		if strings.Contains(candidate, target) || strings.Contains(target, candidate) {
			return true
		}
	}
	candidateGroup := packageAliasGroupNormalized(candidate)
	targetGroup := packageAliasGroupNormalized(target)
	if len(candidateGroup) == 0 && len(targetGroup) == 0 {
		return false
	}
	if len(candidateGroup) == 0 {
		for _, right := range targetGroup {
			if right == candidate {
				return true
			}
		}
		return false
	}
	if len(targetGroup) == 0 {
		for _, left := range candidateGroup {
			if left == target {
				return true
			}
		}
		return false
	}
	for _, left := range candidateGroup {
		for _, right := range targetGroup {
			if left == right {
				return true
			}
		}
	}
	return false
}

func processMatchesPackage(value, name string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	name = strings.ToLower(strings.TrimSpace(name))
	if value == "" || name == "" {
		return false
	}
	return matchesProcessKeywords(value, name, processKeywords(name))
}

func matchesDockerDaemonTokens(value string) bool {
	for _, field := range strings.Fields(value) {
		switch strings.Trim(field, ",;()[]") {
		case "docker", "docker.service", "dockerd", "dockerd.service":
			return true
		}
	}
	return false
}

func isDockerDaemonQuery(service string) bool {
	switch normalizeProcessName(service) {
	case "docker", "dockerd":
		return true
	}
	return false
}

func serviceMatchesProcessOrUnit(value, service string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	service = strings.ToLower(strings.TrimSpace(service))
	if value == "" || service == "" {
		return false
	}
	if service == "docker" || service == "docker.service" {
		return matchesDockerDaemonTokens(value)
	}
	if strings.Contains(value, service) {
		return true
	}
	return processMatchesPackage(value, service)
}

func processKeywords(name string) []string {
	if isClientOrToolPackage(name) {
		return nil
	}
	service := packageServiceKeywords(name)
	group := packageAliasGroup(name)
	switch {
	case len(group) == 0:
		return service
	case len(service) == 0:
		return group
	}
	out := make([]string, 0, len(service)+len(group))
	out = append(out, service...)
	out = append(out, group...)
	return out
}

func matchesProcessKeywords(value, name string, keywords []string) bool {
	for _, keyword := range keywords {
		keyword = strings.ToLower(strings.TrimSpace(keyword))
		if len(keyword) < 2 {
			continue
		}
		if strings.Contains(value, keyword) {
			return true
		}
	}
	if isClientOrToolPackage(name) {
		return false
	}
	normalized := normalizePackageName(name)
	return len(normalized) >= 2 && strings.Contains(value, normalized)
}

func socketsForTarget(name string, facts models.SnapshotFacts) []models.ListeningSocket {
	out := make([]models.ListeningSocket, 0)
	inv := newContainerInventory(facts.Docker.Containers)
	for _, socket := range facts.Ports {
		if socketMatchesPackageWithInventory(name, socket, &inv) {
			out = append(out, socket)
		}
	}
	return out
}

func socketMatchesPackage(name string, socket models.ListeningSocket, facts models.SnapshotFacts) bool {
	inv := newContainerInventory(facts.Docker.Containers)
	return socketMatchesPackageWithInventory(name, socket, &inv)
}

func socketMatchesPackageWithInventory(name string, socket models.ListeningSocket, inv *containerInventory) bool {
	if inv.owned(socket) {
		return false
	}
	return packageBindsSocket(name, socket, false, nil)
}

func normalizeImageName(image string) string {
	image = strings.ToLower(strings.TrimSpace(image))
	if index := strings.Index(image, "@"); index >= 0 {
		image = image[:index]
	}
	return image
}

func imageRepo(image string) string {
	image = normalizeImageName(image)
	if index := strings.LastIndex(image, "/"); index >= 0 {
		image = image[index+1:]
	}
	if index := strings.Index(image, ":"); index >= 0 {
		image = image[:index]
	}
	return image
}

func imageMatches(candidate, target string) bool {
	candidate = normalizeImageName(candidate)
	target = normalizeImageName(target)
	if candidate == "" || target == "" {
		return false
	}
	if candidate == target {
		return true
	}
	if strings.Contains(target, ":") {
		return strings.HasPrefix(candidate, target)
	}
	return imageRepo(candidate) == imageRepo(target) || strings.Contains(candidate, target)
}

func (e *TriageEngine) enrich(ctx context.Context, advisory *models.TriageAdvisory) {
	if advisory == nil {
		return
	}
	cveID := advisoryCVEID(advisory)
	if cveID == "" {
		return
	}
	if date, ok := e.kevLookup(ctx, cveID); ok {
		advisory.KEV = true
		advisory.KEVDateAdded = date
	}
	if score, percentile, ok := e.epssLookup(ctx, cveID); ok {
		advisory.EPSSScore = score
		advisory.EPSSPercentile = percentile
	}
}

func (e *TriageEngine) enrichFromBundle(advisory *models.TriageAdvisory) {
	if e == nil || advisory == nil {
		return
	}
	bundle := e.bundleSnapshot()
	if bundle == nil {
		return
	}
	cveID := advisoryCVEID(advisory)
	if cveID == "" {
		return
	}
	if date, ok := bundle.LookupKEV(cveID); ok {
		advisory.KEV = true
		if advisory.KEVDateAdded == "" {
			advisory.KEVDateAdded = date
		}
	}
	if score, percentile, ok := bundle.LookupEPSS(cveID); ok {
		advisory.EPSSScore = score
		advisory.EPSSPercentile = percentile
	}
}

// IsKEV reports whether a CVE is known-exploited using only local data (bundle, static advisories, cache).
func (e *TriageEngine) IsKEV(cveID string) bool {
	if e == nil {
		return false
	}
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if cveID == "" {
		return false
	}
	bundle := e.bundleSnapshot()
	if _, ok := bundle.LookupKEV(cveID); ok {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if advisory, ok := e.static[cveID]; ok && advisory.KEV {
		return true
	}

	if e.kev == nil {
		return false
	}
	_, ok := e.kev[cveID]
	return ok
}

func advisoryCVEID(advisory *models.TriageAdvisory) string {
	if advisory == nil {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(advisory.ID), "CVE-") {
		return strings.ToUpper(advisory.ID)
	}
	for _, alias := range advisory.Aliases {
		if strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
			return strings.ToUpper(alias)
		}
	}
	return ""
}

func (e *TriageEngine) kevLookup(ctx context.Context, cveID string) (string, bool) {
	if e == nil || cveID == "" {
		return "", false
	}
	cveID = strings.ToUpper(cveID)
	now := time.Now()
	e.mu.RLock()
	if e.kev != nil && now.Before(e.kevExpires) {
		date, ok := e.kev[cveID]
		e.mu.RUnlock()
		return date, ok
	}
	e.mu.RUnlock()

	e.kevFetchMu.Lock()
	defer e.kevFetchMu.Unlock()
	now = time.Now()
	e.mu.RLock()
	if e.kev != nil && now.Before(e.kevExpires) {
		date, ok := e.kev[cveID]
		e.mu.RUnlock()
		return date, ok
	}
	retryAfter := e.kevRetryAfter
	etag, lastModified := e.kevETag, e.kevLastModified
	e.mu.RUnlock()
	if now.Before(retryAfter) {
		return "", false
	}

	feed, newETag, newLastModified, notModified, err := e.fetchKEV(ctx, etag, lastModified)
	e.mu.Lock()
	if err != nil {
		e.kevRetryAfter = now.Add(kevFailureBackoff)
		e.mu.Unlock()
		return "", false
	}
	e.kevExpires = now.Add(triageCacheTTL)
	e.kevRetryAfter = time.Time{}
	if notModified {
		if newETag != "" {
			e.kevETag = newETag
		}
		if newLastModified != "" {
			e.kevLastModified = newLastModified
		}
		date, ok := e.kev[cveID]
		e.mu.Unlock()
		return date, ok
	}
	e.kev = feed
	e.kevETag = newETag
	e.kevLastModified = newLastModified
	date, ok := feed[cveID]
	e.mu.Unlock()
	return date, ok
}

// RefreshKEV polls the KEV feed conditionally, ignoring the cache TTL.
func (e *TriageEngine) RefreshKEV(ctx context.Context) (bool, error) {
	if e == nil || e.offline {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.kevFetchMu.Lock()
	defer e.kevFetchMu.Unlock()
	now := time.Now()
	e.mu.RLock()
	etag, lastModified := e.kevETag, e.kevLastModified
	e.mu.RUnlock()

	feed, newETag, newLastModified, notModified, err := e.fetchKEV(ctx, etag, lastModified)
	if err != nil {
		e.mu.Lock()
		e.kevRetryAfter = now.Add(kevFailureBackoff)
		e.mu.Unlock()
		return false, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.kevExpires = now.Add(triageCacheTTL)
	e.kevRetryAfter = time.Time{}
	if notModified {
		if newETag != "" {
			e.kevETag = newETag
		}
		if newLastModified != "" {
			e.kevLastModified = newLastModified
		}
		return false, nil
	}
	e.kev = feed
	e.kevETag = newETag
	e.kevLastModified = newLastModified
	return true, nil
}

func (e *TriageEngine) fetchKEV(ctx context.Context, etag, lastModified string) (map[string]string, string, string, bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, kevHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, e.kevURL, nil)
	if err != nil {
		return nil, etag, lastModified, false, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	resp, err := e.client().Do(req)
	if err != nil {
		return nil, etag, lastModified, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, triageMaxBody))
		return nil, etag, lastModified, true, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, triageMaxBody))
		return nil, etag, lastModified, false, fmt.Errorf("kev status %d", resp.StatusCode)
	}
	var payload struct {
		Vulnerabilities []struct {
			CVEID     string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, triageMaxBody)).Decode(&payload); err != nil {
		return nil, etag, lastModified, false, err
	}
	feed := make(map[string]string, len(payload.Vulnerabilities))
	for _, vuln := range payload.Vulnerabilities {
		if vuln.CVEID == "" {
			continue
		}
		feed[strings.ToUpper(vuln.CVEID)] = vuln.DateAdded
	}
	return feed, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), false, nil
}

func (e *TriageEngine) epssLookup(ctx context.Context, cveID string) (float64, float64, bool) {
	if e == nil {
		return 0, 0, false
	}
	// Only canonical CVE IDs may trigger outbound lookups or cache writes.
	cveID, valid := normalizeCVEID(cveID)
	if !valid {
		return 0, 0, false
	}
	now := time.Now()
	e.mu.RLock()
	if entry, ok := e.epss[cveID]; ok && now.Before(entry.expires) {
		e.mu.RUnlock()
		return entry.score, entry.percentile, entry.found
	}
	e.mu.RUnlock()

	score, percentile, found, err := e.fetchEPSS(ctx, cveID)
	if err != nil {
		return 0, 0, false
	}
	e.mu.Lock()
	if e.epss == nil {
		e.epss = make(map[string]epssCacheEntry)
	}
	if _, exists := e.epss[cveID]; !exists {
		evictCacheLocked(e.epss, e.epssCacheLimit(), now, func(entry epssCacheEntry) time.Time { return entry.expires })
	}
	e.epss[cveID] = epssCacheEntry{score: score, percentile: percentile, found: found, expires: now.Add(triageCacheTTL)}
	e.mu.Unlock()
	return score, percentile, found
}

func (e *TriageEngine) epssCacheLimit() int {
	limit := e.maxEPSSCacheEntries
	if limit <= 0 {
		limit = triageMaxEPSSCacheEntries
	}
	return limit
}

const epssBatchSize = 50
const epssBatchWorkers = 4

// LookupEPSSBatch resolves EPSS scores for many CVEs, consulting local sources first.
func (e *TriageEngine) LookupEPSSBatch(ctx context.Context, cveIDs []string, forceRefresh bool) map[string]EPSSScore {
	out := make(map[string]EPSSScore)
	if e == nil {
		return out
	}
	if ctx == nil {
		ctx = context.Background()
	}
	bundle := e.bundleSnapshot()
	now := time.Now()
	seen := make(map[string]struct{}, len(cveIDs))
	pending := make([]string, 0, len(cveIDs))

	e.mu.RLock()
	for _, raw := range cveIDs {
		id, ok := normalizeCVEID(raw)
		if !ok {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if score, percentile, ok := bundle.LookupEPSS(id); ok {
			out[id] = EPSSScore{Score: score, Percentile: percentile}
			continue
		}
		if advisory, ok := e.static[id]; ok && (advisory.EPSSScore > 0 || advisory.EPSSPercentile > 0) {
			out[id] = EPSSScore{Score: advisory.EPSSScore, Percentile: advisory.EPSSPercentile}
			continue
		}
		if !forceRefresh {
			if entry, ok := e.epss[id]; ok && now.Before(entry.expires) {
				if entry.found {
					out[id] = EPSSScore{Score: entry.score, Percentile: entry.percentile}
				}
				continue
			}
		}
		pending = append(pending, id)
	}
	e.mu.RUnlock()

	if e.offline || len(pending) == 0 {
		return out
	}

	n := (len(pending) + epssBatchSize - 1) / epssBatchSize
	results := make([]map[string]EPSSScore, n)
	chunkAt := func(i int) []string { return pending[i*epssBatchSize : min((i+1)*epssBatchSize, len(pending))] }
	var consecutiveFailures atomic.Int32
	var tripped atomic.Bool
	var next atomic.Int64
	worker := func() {
		for !tripped.Load() && ctx.Err() == nil {
			i := int(next.Add(1) - 1)
			if i >= n {
				return
			}
			scores, err := e.fetchEPSSBatch(ctx, chunkAt(i))
			if err != nil {
				if consecutiveFailures.Add(1) >= 3 {
					tripped.Store(true)
				}
				continue
			}
			consecutiveFailures.Store(0)
			results[i] = scores
		}
	}
	if n == 1 {
		worker()
	} else {
		var wg sync.WaitGroup
		for range min(n, epssBatchWorkers) {
			wg.Add(1)
			go func() { defer wg.Done(); worker() }()
		}
		wg.Wait()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, fetched := range results {
		if fetched == nil {
			continue
		}
		chunk := chunkAt(i)
		if e.epss == nil {
			e.epss = make(map[string]epssCacheEntry)
		}
		for _, id := range chunk {
			if _, exists := e.epss[id]; !exists {
				evictCacheLocked(e.epss, e.epssCacheLimit(), now, func(entry epssCacheEntry) time.Time { return entry.expires })
			}
			score, found := fetched[id]
			e.epss[id] = epssCacheEntry{score: score.Score, percentile: score.Percentile, found: found, expires: now.Add(triageCacheTTL)}
			if found {
				out[id] = score
			}
		}

	}
	return out
}

// EPSSScore returns a locally cached or bundled EPSS score without network access.
func (e *TriageEngine) EPSSScore(cveID string) (float64, bool) {
	if e == nil {
		return 0, false
	}
	id, ok := normalizeCVEID(cveID)
	if !ok {
		return 0, false
	}
	bundle := e.bundleSnapshot()
	if score, _, ok := bundle.LookupEPSS(id); ok {
		return score, true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if advisory, ok := e.static[id]; ok && (advisory.EPSSScore > 0 || advisory.EPSSPercentile > 0) {
		return advisory.EPSSScore, true
	}

	if entry, ok := e.epss[id]; ok && entry.found {
		return entry.score, true
	}
	return 0, false
}

func (e *TriageEngine) fetchEPSSBatch(ctx context.Context, ids []string) (map[string]EPSSScore, error) {
	out := make(map[string]EPSSScore, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	endpoint := e.epssBaseURL + "?cve=" + strings.Join(ids, ",")
	reqCtx, cancel := context.WithTimeout(ctx, kevHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return out, err
	}
	resp, err := e.client().Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, triageMaxBody))
		return out, fmt.Errorf("epss status %d", resp.StatusCode)
	}
	var payload struct {
		Data []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, triageMaxBody)).Decode(&payload); err != nil {
		return out, err
	}
	for _, row := range payload.Data {
		id, ok := normalizeCVEID(row.CVE)
		if !ok {
			if len(ids) == 1 && strings.TrimSpace(row.CVE) == "" {
				id = ids[0]
			} else {
				continue
			}
		}
		score, err := strconv.ParseFloat(strings.TrimSpace(row.EPSS), 64)
		if err != nil {
			continue
		}
		percentile, _ := strconv.ParseFloat(strings.TrimSpace(row.Percentile), 64)
		out[id] = EPSSScore{Score: score, Percentile: percentile}
	}
	return out, nil
}

func normalizeCVEID(cveID string) (string, bool) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if !cveIDPattern.MatchString(cveID) {
		return "", false
	}
	return cveID, true
}

func (e *TriageEngine) client() *http.Client {
	if e == nil || e.httpClient == nil {
		return &http.Client{Timeout: kevHTTPTimeout}
	}
	return e.httpClient
}

func (e *TriageEngine) fetchEPSS(ctx context.Context, cveID string) (float64, float64, bool, error) {
	endpoint := e.epssBaseURL + "?cve=" + url.QueryEscape(cveID)
	reqCtx, cancel := context.WithTimeout(ctx, triageHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, 0, false, err
	}
	resp, err := e.client().Do(req)
	if err != nil {
		return 0, 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, triageMaxBody))
		return 0, 0, false, fmt.Errorf("epss status %d", resp.StatusCode)
	}
	var payload struct {
		Data []struct {
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, triageMaxBody)).Decode(&payload); err != nil {
		return 0, 0, false, err
	}
	if len(payload.Data) == 0 {
		return 0, 0, false, nil
	}
	score, err := strconv.ParseFloat(strings.TrimSpace(payload.Data[0].EPSS), 64)
	if err != nil {
		return 0, 0, false, err
	}
	percentile, _ := strconv.ParseFloat(strings.TrimSpace(payload.Data[0].Percentile), 64)
	return score, percentile, true, nil
}

type parsedPackageVersion struct {
	epoch      string
	upstream   string
	prerelease string
	revision   string
}

func comparePackageVersion(installed, target string) int {
	left := parsePackageVersion(installed)
	right := parsePackageVersion(target)
	if result := pkgversion.CompareNumeric(left.epoch, right.epoch); result != 0 {
		return result
	}
	if result := pkgversion.CompareDebianPart(left.upstream, right.upstream); result != 0 {
		return result
	}
	if result := comparePrerelease(left.prerelease, right.prerelease); result != 0 {
		return result
	}
	return pkgversion.CompareDebianPart(left.revision, right.revision)
}

func parsePackageVersion(version string) parsedPackageVersion {
	parsed := parsedPackageVersion{epoch: "0", revision: "0"}
	version = strings.TrimSpace(version)
	if len(version) > 1 && (version[0] == 'v' || version[0] == 'V') && isASCIIDigit(version[1]) {
		version = version[1:]
	}
	if index := strings.IndexByte(version, ':'); index > 0 {
		if _, err := strconv.Atoi(version[:index]); err == nil {
			parsed.epoch = version[:index]
			version = version[index+1:]
		}
	}
	revisionSet := false
	if upstream, revision, ok := pkgversion.SplitAlpineRevision(version); ok {
		version = upstream
		parsed.revision = revision
		revisionSet = true
	}
	if index, prerelease := findPrerelease(version, '-'); index > 0 {
		version = version[:index]
		parsed.prerelease = prerelease
	} else if index, prerelease := findPrerelease(version, '_'); index > 0 {
		version = version[:index]
		parsed.prerelease = prerelease
	}
	if !revisionSet {
		if index := strings.LastIndexByte(version, '-'); index >= 0 && index+1 < len(version) {
			parsed.revision = version[index+1:]
			version = version[:index]
		}
	}
	parsed.upstream = version
	return parsed
}

func findPrerelease(version string, separator byte) (int, string) {
	for index := 0; index < len(version); index++ {
		if version[index] != separator || index == 0 || index+1 >= len(version) {
			continue
		}
		rest := version[index+1:]
		if hasPrereleasePrefix(rest) {
			return index, rest
		}
	}
	return -1, ""
}

func hasPrereleasePrefix(value string) bool {
	lower := strings.ToLower(value)
	for _, keyword := range []string{"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot"} {
		if !strings.HasPrefix(lower, keyword) {
			continue
		}
		next := len(keyword)
		if len(lower) == next || !isASCIILetter(lower[next]) {
			return true
		}
	}
	return false
}

func isASCIILetter(char byte) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
}

func comparePrerelease(left, right string) int {
	switch {
	case left == "" && right == "":
		return 0
	case left == "":
		return 1
	case right == "":
		return -1
	}
	return pkgversion.CompareDebianPart(left, right)
}

func isASCIIDigit(char byte) bool {
	return char >= '0' && char <= '9'
}
