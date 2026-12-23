package analyzer

import (
	"context"
	"encoding/json"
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
	OSV           AdvisoryFetcher
	HTTPClient    *http.Client
	KEVURL        string
	EPSSBaseURL   string
	DemoFixtures  map[string]models.TriageAdvisory
	OfflineOnly   bool
	OfflineBundle *OfflineBundle
	TLSMinVersion uint16
}

type TriageEngine struct {
	osv         AdvisoryFetcher
	httpClient  *http.Client
	kevURL      string
	epssBaseURL string
	demo        map[string]models.TriageAdvisory
	offline     bool
	bundle      *OfflineBundle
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
	versions     []string
	ecosystem    string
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
	asset models.TriageMatchedAsset
	arch  string
}

type hostEvaluation struct {
	assetKeys      map[string]struct{}
	affectedAssets []evalAsset
	query          triageQuery
	facts          models.SnapshotFacts
	result         models.TriageHostResult
	present        bool
	running        bool
	patched        bool
	exposed        bool
	mitigated      bool
	sockets        []models.ListeningSocket
	socketKeys     map[string]struct{}
	packageManager string
	primaryPackage string
	rootSeen       bool
	privilegedSeen bool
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
	engine.demo = make(map[string]models.TriageAdvisory, len(opts.DemoFixtures)*2)
	for id, advisory := range opts.DemoFixtures {
		if advisory.ID == "" {
			advisory.ID = id
		}
		engine.demo[strings.ToUpper(id)] = advisory
		if advisory.ID != "" {
			engine.demo[strings.ToUpper(advisory.ID)] = advisory
		}
		for _, alias := range advisory.Aliases {
			engine.demo[strings.ToUpper(alias)] = advisory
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
	e.mu.Unlock()
}

func (e *TriageEngine) SetOfflineBundleValidator(fn func() bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.bundleValid = fn
	e.mu.Unlock()
}

func (e *TriageEngine) OfflineBundle() *OfflineBundle { return e.bundleSnapshot() }

func (e *TriageEngine) bundleSnapshot() *OfflineBundle {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	bundle, valid := e.bundle, e.bundleValid
	e.mu.RUnlock()
	if bundle != nil && valid != nil && !valid() {
		return nil
	}
	return bundle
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
	fromDemo := false
	if req.CVEID != "" {
		response.Mode = "cve"
		id := strings.ToUpper(req.CVEID)
		if fixture, ok := e.demo[id]; ok {
			advisory = cloneTriageAdvisory(fixture)
			fromDemo = true
		} else {
			loaded := false
			var loadErr error
			if bundle := e.bundleSnapshot(); bundle != nil {
				fetched, err := bundle.GetAdvisory(ctx, id)
				switch {
				case err != nil:
					loadErr = err
				case fetched != nil:
					advisory = cloneTriageAdvisory(*fetched)
					loaded = true
				default:
					loadErr = fmt.Errorf("advisory %s was not found", id)
				}
			}
			if !loaded && !e.offline && e.osv != nil {
				fetched, err := e.osv.GetAdvisory(ctx, id)
				if err != nil {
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
		if !fromDemo {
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

	query := newTriageQuery(req, &advisory)
	results := make([]models.TriageHostResult, 0, len(hosts))
	for _, host := range hosts {
		results = append(results, evaluateHost(query, host))
	}
	sort.SliceStable(results, func(i, j int) bool {
		left, right := verdictRank(results[i].Verdict), verdictRank(results[j].Verdict)
		if left != right {
			return left < right
		}
		return strings.ToLower(results[i].Hostname) < strings.ToLower(results[j].Hostname)
	})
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
				versions:     append([]string(nil), affected.Versions...),
				ecosystem:    affected.Ecosystem,
			})
		}
	}
	if req.Package != "" {
		matched := false
		for i := range query.targets {
			if packageMatches(req.Package, query.targets[i].name) {
				matched = true
				if req.VersionLT != "" {
					var ecosystems []string
					hasEmpty := false
					for _, r := range query.targets[i].ranges {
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
					ranges := make([]versionRange, 0, len(ecosystems)+1)
					if hasEmpty || len(ecosystems) == 0 {
						ranges = append(ranges, versionRange{introduced: "0", fixed: req.VersionLT})
					}
					for _, ecosystem := range ecosystems {
						ranges = append(ranges, versionRange{introduced: "0", fixed: req.VersionLT, ecosystem: ecosystem})
					}
					query.targets[i].ranges = ranges
				}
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
		if strings.EqualFold(q.targets[i].name, name) {
			q.targets[i].ranges = append(q.targets[i].ranges, r)
			return
		}
	}
	q.targets = append(q.targets, packageTarget{name: name, ranges: []versionRange{r}})
}

func (q triageQuery) matchTargetForPackage(pkg models.PackageInfo, hostDistroVersion string) (packageTarget, bool) {
	norm := normalizePackageName(pkg.Name)
	for _, target := range q.targets {
		if normalizePackageName(target.name) != norm {
			continue
		}
		if ranges, keep := filterRangesForPackage(target.ranges, pkg, hostDistroVersion); keep {
			return packageTarget{name: target.name, ranges: ranges}, true
		}
	}
	var aliasName string
	var aliasRanges []versionRange
	for _, target := range q.targets {
		if !packageMatches(pkg.Name, target.name) {
			continue
		}
		if ranges, keep := filterRangesForPackage(target.ranges, pkg, hostDistroVersion); keep {
			if aliasName == "" {
				aliasName = target.name
			}
			aliasRanges = append(aliasRanges, ranges...)
		}
	}
	if len(aliasRanges) > 0 {
		return packageTarget{name: aliasName, ranges: aliasRanges}, true
	}
	return packageTarget{}, false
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

func filterRangesForPackage(ranges []versionRange, pkg models.PackageInfo, hostDistroVersion string) ([]versionRange, bool) {
	thirdParty := models.IsThirdPartyDebPackage(pkg)
	pkgEco := ""
	if !thirdParty {
		pkgEco = strings.TrimSpace(pkg.Ecosystem)
		if pkgEco == "" && strings.TrimSpace(pkg.Manager) != "" {
			pkgEco = strings.TrimSpace(pkg.Manager)
		}
		if pkgEco != "" && !strings.Contains(pkgEco, ":") && hostDistroVersion != "" {
			pkgEco = packageEcosystemWithRelease(pkg, hostDistroVersion)
		}
		if pkgEco != "" {
			pkgEco = normalizeEcosystem(pkgEco)
		}
	}
	filtered := make([]versionRange, 0, len(ranges))
	for _, r := range ranges {
		if strings.TrimSpace(r.ecosystem) == "" {
			filtered = append(filtered, r)
			continue
		}
		if thirdParty {
			continue
		}
		if pkgEco == "" || osvEcosystemMatches(r.ecosystem, pkgEco) {
			filtered = append(filtered, r)
		}
	}
	return filtered, len(filtered) > 0
}

func evaluateHost(query triageQuery, input TriageHostInput) models.TriageHostResult {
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
		result.Verdict = models.VerdictNotAffected
		result.Reasons = append(result.Reasons, "No snapshot is available for this host, so exposure cannot be verified.")
		return result
	}

	facts := input.Snapshot.Facts
	distro := host.Distro
	if distro == "" {
		distro = facts.Host.Distro
	}
	result.Distro = distro

	ev := &hostEvaluation{
		query:          query,
		facts:          facts,
		result:         result,
		socketKeys:     make(map[string]struct{}),
		packageManager: managerFromEcosystem(distro + " " + facts.Host.Distro + " " + facts.Host.OS),
	}

	hostDistroVersion := host.DistroVersion
	if hostDistroVersion == "" {
		hostDistroVersion = facts.Host.DistroVersion
	}

	var idx *snapshotIndex
	for _, pkg := range facts.Packages {
		target, ok := query.matchTargetForPackage(pkg, hostDistroVersion)
		if !ok {
			continue
		}
		if idx == nil {
			idx = newSnapshotIndex(facts, true)
		}
		ev.evaluatePackage(target, pkg.Name, pkg.Version, pkg.Arch, pkg.Manager, pkg.Ecosystem, "", "", "", idx.packageRunning(pkg.Name))
	}

	ubuntuContainers := make(map[string]bool)
	for _, pkg := range facts.ContainerPackages {
		key := pkg.ContainerID
		if key == "" {
			key = pkg.ContainerName
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(pkg.Ecosystem)), "ubuntu") ||
			strings.Contains(strings.ToLower(pkg.Image), "ubuntu") ||
			strings.Contains(strings.ToLower(pkg.Version), "ubuntu") {
			ubuntuContainers[key] = true
		}
	}

	for _, pkg := range facts.ContainerPackages {
		pkgEco := pkg.Ecosystem
		key := pkg.ContainerID
		if key == "" {
			key = pkg.ContainerName
		}
		if strings.EqualFold(strings.TrimSpace(pkgEco), "Debian") &&
			strings.EqualFold(strings.TrimSpace(pkg.Manager), "dpkg") &&
			strings.TrimSpace(pkg.Origin) == "" &&
			!strings.Contains(strings.ToLower(pkg.Version), "deb") &&
			ubuntuContainers[key] {
			pkgEco = "Ubuntu"
		}
		target, ok := query.matchTargetForPackage(models.PackageInfo{
			Name: pkg.Name, Version: pkg.Version, Ecosystem: pkgEco, Manager: pkg.Manager, Origin: pkg.Origin,
		}, "")
		if !ok {
			continue
		}
		running := true
		if container, found := containerByNameOrID(pkg.ContainerName, facts.Docker.Containers); found {
			running = containerRunningState(container.State)
		}
		ev.evaluatePackage(target, pkg.Name, pkg.Version, pkg.Arch, pkg.Manager, pkg.Ecosystem, pkg.ContainerID, pkg.ContainerName, pkg.Image, running)
	}

	for _, container := range facts.Docker.Containers {
		matched := false
		if query.image != "" && imageMatches(container.Image, query.image) {
			matched = true
		}
		if query.service != "" && processMatchesPackage(container.Name+" "+container.Image, query.service) {
			matched = true
		}
		if !matched {
			continue
		}
		ev.present = true
		ev.addAsset(models.TriageMatchedAsset{
			Kind:          "container",
			Name:          container.Name,
			ContainerName: container.Name,
			Image:         container.Image,
		})
		if containerRunningState(container.State) {
			ev.running = true
			ev.addReason("Container %q (%s) is running.", container.Name, container.Image)
		} else {
			ev.addReason("Container %q (%s) exists but is not running.", container.Name, container.Image)
		}
		ev.associateContainer(container)
	}

	if query.service != "" {
		for _, service := range facts.Services {
			if !processMatchesPackage(service.Unit+" "+service.Process+" "+service.Description, query.service) {
				continue
			}
			ev.present = true
			ev.addAsset(models.TriageMatchedAsset{Kind: "service", Name: service.Unit})
			if serviceActiveState(service.ActiveState) {
				ev.running = true
				ev.addReason("Service %s is active.", service.Unit)
			} else {
				ev.addReason("Service %s is not active (%s).", service.Unit, service.ActiveState)
			}
		}
		for _, socket := range facts.Ports {
			if !processMatchesPackage(socket.Process+" "+socket.ContainerName, query.service) {
				continue
			}
			ev.present = true
			ev.running = true
			ev.addSocket(socket)
			ev.addAsset(models.TriageMatchedAsset{
				Kind:        "service",
				Name:        socket.Process,
				Port:        socket.Port,
				BindAddress: socket.BindAddress,
			})
		}
	}

	if query.port > 0 {
		for _, socket := range facts.Ports {
			if socket.Port != query.port {
				continue
			}
			ev.present = true
			ev.running = true
			ev.addSocket(socket)
			ev.addAsset(models.TriageMatchedAsset{
				Kind:        "port",
				Name:        socket.Process,
				Port:        socket.Port,
				BindAddress: socket.BindAddress,
			})
			ev.addReason("Port %d/%s is listening on %s.", socket.Port, normalizeProtocol(socket.Protocol), socket.BindAddress)
		}
	}

	ev.evaluateExposure()

	sshRep, sshOK := facts.RawCollectorReport("ssh")
	if query.authGated && query.isSSH() && sshOK &&
		sshRep.Status == models.CollectorStatusComplete && sshRep.Authoritative && !sshRep.Truncated &&
		sshHardeningExplicitlyObserved(facts.SSH) &&
		!facts.SSH.HasMatchBlocks && len(facts.SSH.UnreadableIncludes) == 0 &&
		sshConfigVerifiablyHardened(facts.SSH) {
		ev.mitigated = true
		ev.addReason("SSH is hardened (PermitRootLogin no, PasswordAuthentication no), neutralizing this advisory.")
	}

	var reachability *models.ReachabilityDecision
	if len(query.targets) > 0 {
		dec := triageReachability(query, input.Snapshot, ev)
		reachability = &dec
		if dec.State == models.Reachable {
			ev.running = true
			if dec.HighestStage == models.ReachabilityStageExposed || dec.HighestStage == models.ReachabilityStageRuntimeSignal {
				ev.exposed = true
			}
		}
	}

	verdict := models.VerdictNotAffected
	switch {
	case !ev.present:
		verdict = models.VerdictNotAffected
		if !ev.patched {
			ev.addReason("No vulnerable asset matching the advisory was found on this host.")
		}
	case ev.mitigated:
		verdict = models.VerdictPresentMitigated
	case !ev.running && triageCollectorAuthoritative(facts, "processes") && triageCollectorAuthoritative(facts, "services"):
		verdict = models.VerdictPresentMitigated
		ev.addReason("The vulnerable asset is present but no owning process, service, or container is running.")
	case query.attackVector == "local":
		verdict = models.VerdictInternalOnly
		ev.addReason("The attack vector is local-only, so remote exploitation is not possible.")
	case ev.exposed:
		verdict = models.VerdictExploitableNow
	default:
		verdict = models.VerdictInternalOnly
		ev.addReason("The vulnerable asset is running but is not reachable from an untrusted network.")
	}
	ev.result.Verdict = verdict

	if ev.present {
		if query.advisory != nil {
			if query.advisory.KEV {
				ev.addAmplifier("kev")
			}
			if query.advisory.EPSSScore >= 0.1 {
				ev.addAmplifier("high_epss")
			}
		}
		if ev.exposed {
			ev.addAmplifier("public_unblocked")
		}
		if ev.rootSeen {
			ev.addAmplifier("root")
		}
		if ev.privilegedSeen {
			ev.addAmplifier("privileged")
		}
	}
	if verdict != models.VerdictNotAffected {
		ev.result.Remediation = ev.remediation()
	}
	if reachability != nil {
		ev.result.Reachability = reachability
	}
	return ev.result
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
	name      string
	version   string
	arch      string
	container bool
}

func triageReachability(query triageQuery, snap *models.Snapshot, ev *hostEvaluation) models.ReachabilityDecision {
	var idx *reachabilityIndex
	if snap != nil {
		idx = newReachabilityIndex(snap.Facts)
	}
	targets := make([]triageReachTarget, 0, len(ev.affectedAssets))
	for _, ea := range ev.affectedAssets {
		asset := ea.asset
		if asset.Name == "" || (asset.Kind != "package" && asset.Kind != "container_package") {
			continue
		}
		target := triageReachTarget{
			name:      asset.Name,
			version:   asset.Version,
			arch:      ea.arch,
			container: asset.Kind == "container_package" || asset.ContainerName != "",
		}
		if idx != nil && (target.version == "" || target.arch == "") {
			if snapVersion, snapArch := idx.packageLookup(asset.Name); snapVersion != "" || snapArch != "" {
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
			rt := triageReachTarget{name: target.name}
			if idx != nil {
				rt.version, rt.arch = idx.packageLookup(target.name)
			}
			targets = append(targets, rt)
		}
	}
	if len(targets) == 0 {
		return EvaluateReachability(ReachabilityRequest{Snapshot: snap, Now: time.Now().UTC()})
	}

	service := query.service
	if service == "" {
		service = ev.primaryPackage
	}
	decisions := make([]models.ReachabilityDecision, 0, len(targets))
	for _, target := range targets {
		if target.container {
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
				decision.Coverage = loadedLibrariesCoverage(snap.Facts)
			}
			decisions = append(decisions, decision)
			continue
		}
		targetService := service
		if targetService == "" {
			targetService = target.name
		}
		decisions = append(decisions, EvaluateReachability(ReachabilityRequest{
			Snapshot:       snap,
			PackageName:    target.name,
			PackageVersion: target.version,
			Architecture:   target.arch,
			Service:        targetService,
			Now:            time.Now().UTC(),
			Index:          idx,
		}))
	}
	return aggregateReachabilityDecisions(decisions)
}

func aggregateReachabilityDecisions(decisions []models.ReachabilityDecision) models.ReachabilityDecision {
	if len(decisions) == 0 {
		return EvaluateReachability(ReachabilityRequest{})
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

func (ev *hostEvaluation) evaluatePackage(target packageTarget, name, version, arch, manager, ecosystem, containerID, containerName, image string, running bool) {
	kind := "package"
	if containerName != "" || containerID != "" {
		kind = "container_package"
	}
	status, fixed, introduced := evaluateVersionRanges(target.ranges, version)
	if status == versionPatched {
		ev.patched = true
		ev.addAsset(models.TriageMatchedAsset{
			Kind:          kind,
			Name:          name,
			Version:       version,
			FixedVersion:  fixed,
			ContainerName: containerName,
			Image:         image,
		})
		if fixed != "" {
			ev.addReason("Installed %s %s is already patched (>= %s).", name, version, fixed)
		} else {
			ev.addReason("Installed %s %s is newer than the last affected version.", name, version)
		}
		return
	}
	if status == versionNotAffected {
		ev.patched = true
		if introduced != "" {
			ev.addReason("Installed %s %s predates the vulnerable range (introduced in %s).", name, version, introduced)
		} else {
			ev.addReason("Installed %s %s is not within the vulnerable range.", name, version)
		}
		return
	}

	ev.present = true
	asset := models.TriageMatchedAsset{
		Kind:          kind,
		Name:          name,
		Version:       version,
		FixedVersion:  fixed,
		ContainerName: containerName,
		Image:         image,
	}
	ev.addAsset(asset)
	ev.affectedAssets = append(ev.affectedAssets, evalAsset{asset: asset, arch: arch})
	if fixed != "" {
		ev.addReason("Installed %s %s is vulnerable (< %s).", name, version, fixed)
	} else {
		ev.addReason("Installed %s %s is vulnerable.", name, version)
	}
	if ev.primaryPackage == "" {
		ev.primaryPackage = name
	}
	if manager == "" {
		manager = managerFromEcosystem(ecosystem)
	}
	if ev.packageManager == "" {
		ev.packageManager = manager
	}

	if containerName == "" && containerID == "" {
		if running {
			ev.running = true
			ev.addReason("%s is actively running on the host.", name)
		}
		sockets := socketsForTarget(name, ev.facts)
		if len(sockets) > 0 && !running {
			ev.running = true
			ev.addReason("%s is listening on a host port.", name)
		}
		for _, socket := range sockets {
			ev.addSocket(socket)
		}
		return
	}
	if running {
		ev.running = true
		ev.addReason("%s is running inside container %q.", name, containerName)
	}
	associated := false
	if container, ok := containerByNameOrID(containerName, ev.facts.Docker.Containers); ok {
		ev.associateContainer(container)
		associated = true
	}
	if !associated && containerID != "" {
		if container, ok := containerByNameOrID(containerID, ev.facts.Docker.Containers); ok {
			ev.associateContainer(container)
			associated = true
		}
	}
	if !associated {
		for _, socket := range ev.facts.Ports {
			if containerName != "" && strings.EqualFold(socket.ContainerName, containerName) {
				ev.addSocket(socket)
				continue
			}
			if containerID != "" && socket.ContainerID != "" &&
				(strings.HasPrefix(socket.ContainerID, containerID) || strings.HasPrefix(containerID, socket.ContainerID)) {
				ev.addSocket(socket)
			}
		}
	}
}

type packageVersionStatus int

const (
	versionAffected packageVersionStatus = iota
	versionPatched
	versionNotAffected
)

func evaluateVersionRanges(ranges []versionRange, installed string) (packageVersionStatus, string, string) {
	if len(ranges) == 0 {
		return versionAffected, "", ""
	}
	patchedFixed := ""
	allBelow := true
	anyVersionRange := false
	for _, r := range ranges {
		if len(r.versions) > 0 {
			for _, candidate := range r.versions {
				if strings.EqualFold(strings.TrimSpace(candidate), strings.TrimSpace(installed)) {
					return versionAffected, r.fixed, r.introduced
				}
			}
			if r.introduced == "" && r.fixed == "" && r.lastAffected == "" {
				continue
			}
		}
		anyVersionRange = true
		if r.introduced != "" && r.introduced != "0" && comparePackageVersion(installed, r.introduced) < 0 {
			continue
		}
		allBelow = false
		if r.fixed != "" && comparePackageVersion(installed, r.fixed) >= 0 {
			if patchedFixed == "" {
				patchedFixed = r.fixed
			}
			continue
		}
		if r.lastAffected != "" && comparePackageVersion(installed, r.lastAffected) > 0 {
			if patchedFixed == "" {
				patchedFixed = r.lastAffected
			}
			continue
		}
		return versionAffected, r.fixed, r.introduced
	}
	if patchedFixed != "" {
		return versionPatched, patchedFixed, ""
	}
	if !anyVersionRange {
		return versionNotAffected, "", ""
	}
	if allBelow {
		introduced := ""
		for _, r := range ranges {
			if r.introduced != "" && r.introduced != "0" {
				introduced = r.introduced
				break
			}
		}
		return versionNotAffected, "", introduced
	}
	return versionAffected, "", ""
}

func (ev *hostEvaluation) associateContainer(container models.DockerContainer) {
	if container.RunningAsRoot {
		ev.rootSeen = true
	}
	if container.Privileged {
		ev.privilegedSeen = true
	}
	for _, socket := range ev.facts.Ports {
		if _, ok := containerForSocket(socket, []models.DockerContainer{container}); ok {
			ev.addSocket(socket)
		}
	}
}

func (ev *hostEvaluation) evaluateExposure() {
	for _, socket := range ev.sockets {
		status := firewallStatusFor(socket, ev.facts.Firewall)
		asset := models.TriageMatchedAsset{
			Kind:          "port",
			Name:          socket.Process,
			Port:          socket.Port,
			BindAddress:   socket.BindAddress,
			Firewall:      status,
			ContainerName: socket.ContainerName,
		}
		ev.addAsset(asset)
		service := socket.Process
		if service == "" {
			service = portServiceName(socket.Port)
		}
		switch status {
		case FirewallStatusExposed:
			ev.exposed = true
			ev.addReason("Port %d/%s (%s) is publicly reachable and the firewall permits inbound access (exposed).", socket.Port, normalizeProtocol(socket.Protocol), service)
		case FirewallStatusRestricted, FirewallStatusBlocked:
			ev.addReason("Port %d/%s (%s) is bound publicly but the firewall status is %s.", socket.Port, normalizeProtocol(socket.Protocol), service, status)
		case FirewallStatusLoopback:
			ev.addReason("Port %d/%s (%s) is bound to loopback/private addresses only.", socket.Port, normalizeProtocol(socket.Protocol), service)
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

func (ev *hostEvaluation) addSocket(socket models.ListeningSocket) {
	key := fmt.Sprintf("%s|%s|%d", normalizeProtocol(socket.Protocol), socket.BindAddress, socket.Port)
	if _, ok := ev.socketKeys[key]; ok {
		return
	}
	ev.socketKeys[key] = struct{}{}
	ev.sockets = append(ev.sockets, socket)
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
	var firstPackage *models.TriageMatchedAsset
	for i := range ev.affectedAssets {
		asset := ev.affectedAssets[i].asset
		if asset.Kind != "package" || asset.ContainerName != "" || asset.Name == "" {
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
		asset := ev.affectedAssets[i].asset
		if asset.Kind != "container_package" {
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
	default:
		return 3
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
	return raw.Status == models.CollectorStatusComplete && raw.Authoritative && !raw.Truncated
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

func containerRunningState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "running", "up":
		return true
	}
	return false
}

func containerByNameOrID(value string, containers []models.DockerContainer) (models.DockerContainer, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return models.DockerContainer{}, false
	}
	for _, container := range containers {
		if strings.EqualFold(container.Name, value) {
			return container, true
		}
		if container.ID != "" && (strings.HasPrefix(container.ID, value) || strings.HasPrefix(value, container.ID)) {
			return container, true
		}
	}
	return models.DockerContainer{}, false
}

func managerFromEcosystem(ecosystem string) string {
	ecosystem = strings.ToLower(strings.TrimSpace(ecosystem))
	switch {
	case strings.Contains(ecosystem, "alpine") || ecosystem == "apk":
		return "apk"
	case strings.Contains(ecosystem, "red hat") || strings.Contains(ecosystem, "rhel") ||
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
	{"openssh", "openssh-server", "openssh-client", "sshd", "ssh"},
	{"openssl", "libssl3", "libssl3t64", "libssl1.1", "libssl", "openssl1.1"},
	{"postgresql", "postgresql-15", "postgresql-16", "postgresql-14", "postgresql-server", "postgres", "postgresql-client"},
	{"xz-utils", "liblzma5", "liblzma", "xz"},
	{"runc", "docker.io", "containerd", "docker-ce", "docker", "dockerd", "moby-engine"},
	{"nginx", "nginx-core", "nginx-full", "nginx-common"},
	{"redis", "redis-server", "redis-tools"},
}

func packageAliases(name string) []string {
	name = normalizePackageName(name)
	if name == "" {
		return nil
	}
	for _, group := range packageAliasGroups {
		for _, alias := range group {
			if name == alias {
				return group
			}
			if len(name) > len(alias) && strings.HasPrefix(name, alias) {
				next := name[len(alias)]
				if next == '-' || (next >= '0' && next <= '9') {
					return group
				}
			}
		}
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
	if len(candidate) >= 4 && len(target) >= 4 {
		if strings.Contains(candidate, target) || strings.Contains(target, candidate) {
			return true
		}
	}
	for _, left := range packageAliases(candidate) {
		for _, right := range packageAliases(target) {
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

func processKeywords(name string) []string {
	return append(packageServiceKeywords(name), packageAliases(name)...)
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
	return len(name) >= 3 && strings.Contains(value, name)
}

func socketsForTarget(name string, facts models.SnapshotFacts) []models.ListeningSocket {
	out := make([]models.ListeningSocket, 0)
	for _, socket := range facts.Ports {
		if socketMatchesPackage(name, socket, facts) {
			out = append(out, socket)
		}
	}
	return out
}

func socketMatchesPackage(name string, socket models.ListeningSocket, facts models.SnapshotFacts) bool {
	name = normalizePackageName(name)
	if name == "" {
		return false
	}
	if strings.HasPrefix(name, "openssl") || strings.Contains(name, "libssl") {
		switch socket.Port {
		case 22, 443, 8443, 993, 995:
			return true
		}
		if certServesPort(socket.Port, facts.TLSCerts) {
			return true
		}
	}
	haystack := strings.ToLower(strings.Join([]string{socket.Process, socket.ContainerName, portServiceName(socket.Port)}, " "))
	if container, ok := containerForSocket(socket, facts.Docker.Containers); ok {
		haystack += " " + strings.ToLower(container.Image+" "+container.Name)
	}
	for _, keyword := range packageServiceKeywords(name) {
		if keyword != "" && strings.Contains(haystack, keyword) {
			return true
		}
	}
	for _, alias := range packageAliases(name) {
		alias = strings.ToLower(alias)
		if len(alias) < 2 {
			continue
		}
		if strings.Contains(haystack, alias) {
			return true
		}
	}
	return false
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

// IsKEV reports whether a CVE is known-exploited using only local data (bundle, demo fixtures, cache).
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
	if advisory, ok := e.demo[cveID]; ok && advisory.KEV {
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
		if advisory, ok := e.demo[id]; ok && (advisory.EPSSScore > 0 || advisory.EPSSPercentile > 0) {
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
	if advisory, ok := e.demo[id]; ok && (advisory.EPSSScore > 0 || advisory.EPSSPercentile > 0) {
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

func DefaultDemoAdvisories() map[string]models.TriageAdvisory {
	fixtures := map[string]models.TriageAdvisory{}
	fixtures["CVE-2024-6387"] = models.TriageAdvisory{
		ID:             "CVE-2024-6387",
		Aliases:        []string{"CVE-2024-6387"},
		Summary:        "OpenSSH regreSSHion: unauthenticated remote code execution in sshd",
		Severity:       models.SeverityCritical,
		CVSSScore:      8.1,
		CVSSVector:     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		AttackVector:   "network",
		KEV:            false,
		EPSSScore:      0.41,
		EPSSPercentile: 0.97,
		FixedVersions:  []string{"1:9.6p1-3ubuntu13.3"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{
			Name:       "openssh-server",
			Ecosystem:  "Ubuntu",
			Introduced: "4.4p1",
			Fixed:      "1:9.6p1-3ubuntu13.3",
		}},
		Source: "demo",
	}
	fixtures["CVE-2024-3094"] = models.TriageAdvisory{
		ID:             "CVE-2024-3094",
		Aliases:        []string{"CVE-2024-3094"},
		Summary:        "XZ Utils / liblzma supply chain backdoor",
		Severity:       models.SeverityCritical,
		CVSSScore:      10.0,
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		AttackVector:   "network",
		KEV:            true,
		KEVDateAdded:   "2024-03-29",
		EPSSScore:      0.94,
		EPSSPercentile: 0.999,
		FixedVersions:  []string{"5.6.1+really5.4.5-1"},
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "xz-utils", Ecosystem: "Debian", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
			{Name: "liblzma5", Ecosystem: "Debian", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
			{Name: "xz-utils", Ecosystem: "Ubuntu", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
			{Name: "liblzma5", Ecosystem: "Ubuntu", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
		},
		Source: "demo",
	}
	fixtures["CVE-2024-21626"] = models.TriageAdvisory{
		ID:             "CVE-2024-21626",
		Aliases:        []string{"CVE-2024-21626"},
		Summary:        "runc leaked file descriptor container breakout",
		Severity:       models.SeverityHigh,
		CVSSScore:      8.6,
		CVSSVector:     "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
		AttackVector:   "local",
		KEV:            true,
		KEVDateAdded:   "2024-02-01",
		EPSSScore:      0.78,
		EPSSPercentile: 0.98,
		FixedVersions:  []string{"1.1.12"},
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "runc", Ecosystem: "Go", Introduced: "1.0.0", Fixed: "1.1.12"},
			{Name: "runc", Ecosystem: "Ubuntu", Introduced: "1.0.0", Fixed: "1.1.12"},
			{Name: "runc", Ecosystem: "Debian", Introduced: "1.0.0", Fixed: "1.1.12"},
			{Name: "docker.io", Ecosystem: "Ubuntu", Introduced: "0", Fixed: "1.1.12"},
			{Name: "containerd", Ecosystem: "Ubuntu", Introduced: "0", Fixed: "1.1.12"},
		},
		Source: "demo",
	}
	fixtures["CVE-2024-5535"] = models.TriageAdvisory{
		ID:             "CVE-2024-5535",
		Aliases:        []string{"CVE-2024-5535"},
		Summary:        "OpenSSL SSL_select_next_proto buffer overread",
		Severity:       models.SeverityHigh,
		CVSSScore:      7.5,
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
		AttackVector:   "network",
		KEV:            false,
		EPSSScore:      0.19,
		EPSSPercentile: 0.87,
		FixedVersions:  []string{"3.0.13-0ubuntu3.2"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{
			Name:       "openssl",
			Ecosystem:  "Ubuntu",
			Introduced: "3.0.0",
			Fixed:      "3.0.13-0ubuntu3.2",
		}},
		Source: "demo",
	}
	fixtures["CVE-2024-7348"] = models.TriageAdvisory{
		ID:             "CVE-2024-7348",
		Aliases:        []string{"CVE-2024-7348"},
		Summary:        "PostgreSQL pg_dump TOCTOU race condition",
		Severity:       models.SeverityHigh,
		CVSSScore:      8.8,
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
		AttackVector:   "network",
		KEV:            false,
		EPSSScore:      0.14,
		EPSSPercentile: 0.86,
		FixedVersions:  []string{"15.8-0ubuntu0.22.04.1"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{
			Name:       "postgresql-15",
			Ecosystem:  "Ubuntu",
			Introduced: "0",
			Fixed:      "15.8-0ubuntu0.22.04.1",
		}},
		Source: "demo",
	}
	return fixtures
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
	if result := compareNumericString(left.epoch, right.epoch); result != 0 {
		return result
	}
	if result := compareDebianPart(left.upstream, right.upstream); result != 0 {
		return result
	}
	if result := comparePrerelease(left.prerelease, right.prerelease); result != 0 {
		return result
	}
	return compareDebianPart(left.revision, right.revision)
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
	if upstream, revision, ok := splitAlpineRevision(version); ok {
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

func splitAlpineRevision(version string) (string, string, bool) {
	index := strings.LastIndex(version, "-r")
	if index <= 0 || index+2 >= len(version) {
		return version, "", false
	}
	revision := version[index+2:]
	for i := 0; i < len(revision); i++ {
		if !isASCIIDigit(revision[i]) {
			return version, "", false
		}
	}
	return version[:index], revision, true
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
	return compareDebianPart(left, right)
}

func compareNumericString(left, right string) int {
	left = strings.TrimLeft(left, "0")
	right = strings.TrimLeft(right, "0")
	if left == "" {
		left = "0"
	}
	if right == "" {
		right = "0"
	}
	if len(left) != len(right) {
		if len(left) > len(right) {
			return 1
		}
		return -1
	}
	return strings.Compare(left, right)
}

func compareDebianPart(left, right string) int {
	i, j := 0, 0
	for i < len(left) || j < len(right) {
		for (i < len(left) && !isASCIIDigit(left[i])) || (j < len(right) && !isASCIIDigit(right[j])) {
			leftOrder := debianCharOrder(byteAt(left, i))
			rightOrder := debianCharOrder(byteAt(right, j))
			if leftOrder != rightOrder {
				if leftOrder < rightOrder {
					return -1
				}
				return 1
			}
			if i < len(left) {
				i++
			}
			if j < len(right) {
				j++
			}
		}
		for i < len(left) && left[i] == '0' {
			i++
		}
		for j < len(right) && right[j] == '0' {
			j++
		}
		leftStart, rightStart := i, j
		for i < len(left) && isASCIIDigit(left[i]) {
			i++
		}
		for j < len(right) && isASCIIDigit(right[j]) {
			j++
		}
		if leftLen, rightLen := i-leftStart, j-rightStart; leftLen != rightLen {
			if leftLen > rightLen {
				return 1
			}
			return -1
		}
		if result := strings.Compare(left[leftStart:i], right[rightStart:j]); result != 0 {
			return result
		}
	}
	return 0
}

func debianCharOrder(char byte) int {
	switch {
	case char == 0:
		return 0
	case isASCIIDigit(char):
		return 0
	case (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z'):
		return int(char)
	case char == '~':
		return -1
	default:
		return int(char) + 256
	}
}

func byteAt(value string, index int) byte {
	if index < 0 || index >= len(value) {
		return 0
	}
	return value[index]
}

func isASCIIDigit(char byte) bool {
	return char >= '0' && char <= '9'
}
