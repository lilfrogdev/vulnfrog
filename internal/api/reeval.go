package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var findingCVEPattern = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// RunAdvisoryReevalLoop refreshes advisories and re-evaluates the fleet on an interval.
func (s *Server) RunAdvisoryReevalLoop(ctx context.Context) {
	if s.advisoryRefreshInterval <= 0 || ctx.Err() != nil {
		return
	}
	// Warm caches immediately so the first requests see live KEV/EPSS data.
	s.runAdvisoryReevalPass(ctx)
	if ctx.Err() != nil {
		return
	}
	ticker := time.NewTicker(s.advisoryRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runAdvisoryReevalPass(ctx)
		}
	}
}

// runAdvisoryReevalPass refreshes advisories once and logs per-workspace results.
func (s *Server) runAdvisoryReevalPass(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if (s.airgapMode && s.offlineBundlePath == "") || (s.disableOSVNetwork && s.offlineBundlePath == "") {
		return
	}
	results, err := s.ReevaluateAllWorkspaces(ctx)
	if err != nil {
		log.Printf("api: advisory reeval: %s", singleLine(err.Error()))
	}
	for _, result := range results {
		log.Printf("api: advisory reeval workspace=%s hosts=%d new=%d kev_promotions=%d epss_spikes=%d kev_modified=%t",
			result.WorkspaceID, result.HostsEvaluated, result.NewFindings, result.KEVPromotions,
			result.EPSSSpikes, result.KEVModified)
	}
}

func (s *Server) ReevaluateAllWorkspaces(ctx context.Context) ([]models.AdvisoryRefreshResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	workspaces, err := s.store.ListWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	passNow := time.Now().UTC()
	results := make([]models.AdvisoryRefreshResult, 0, len(workspaces))
	var errs []error
	firstFailure := ""
	pass := &advisoryPass{}
	evaluatedAny := false
	for _, workspace := range workspaces {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		result, failureSummary, err := s.reevaluateWorkspace(ctx, workspace.ID, false, pass)
		result.WorkspacesScanned = len(workspaces)
		if failureSummary != "" && firstFailure == "" {
			firstFailure = failureSummary
		}
		if result.SkippedReason == "" {
			evaluatedAny = true
		}
		if err != nil {
			errs = append(errs, err)
		}
		results = append(results, result)
		if pass.abort {
			break
		}
	}
	if ctx.Err() == nil && evaluatedAny && !pass.abort {
		if firstFailure != "" {
			s.recordAdvisoryOutcome(passNow, firstFailure)
		} else if len(errs) == 0 {
			s.recordAdvisoryOutcome(passNow, "")
		}
	}
	return results, errors.Join(errs...)
}

type advisorySnapshot struct {
	host              models.Host
	snapshot          *models.Snapshot
	open              map[string]models.Finding
	unresolved        map[string]models.Finding
	suppressedHistory map[string]models.Finding
	caseGen           *int64
}

// acquireReevalLock serializes advisory refresh per workspace without blocking other workspaces.
func (s *Server) acquireReevalLock(ctx context.Context, workspaceID string) (func(), error) {
	s.reevalLocksMu.Lock()
	if s.reevalLocks == nil {
		s.reevalLocks = make(map[string]chan struct{})
	}
	ch, ok := s.reevalLocks[workspaceID]
	if !ok {
		ch = make(chan struct{}, 1)
		s.reevalLocks[workspaceID] = ch
	}
	s.reevalLocksMu.Unlock()

	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ReevaluateWorkspace refreshes advisory feeds and re-analyzes every host without new agent uploads.
func (s *Server) ReevaluateWorkspace(ctx context.Context, workspaceID string) (models.AdvisoryRefreshResult, error) {
	res, _, err := s.reevaluateWorkspace(ctx, workspaceID, true, &advisoryPass{})
	return res, err
}

type advisoryPass struct {
	epss           map[string]analyzer.EPSSScore
	offlineCache   *analyzer.OfflineBundleMatchCache
	used, modified bool
	failure        string
	abort          bool
	abortErr       error
}

func (s *Server) requireOfflineBundleSignature() bool {
	if s.offlineBundlePath == "" {
		return false
	}
	return s.airgapMode || s.offlineBundleMaxAge > 0 || s.offlineBundleKeyring != nil || s.offlineBundlePubKey != nil || s.offlineBundlePubKeyPath != ""
}

func (s *Server) reloadOfflineBundleIfChanged() (bool, error) {
	if s.offlineBundlePath == "" {
		return false, nil
	}
	s.bundleReloadMu.Lock()
	defer s.bundleReloadMu.Unlock()
	requireSig := s.requireOfflineBundleSignature()
	if requireSig && s.offlineBundlePinErr != nil {
		s.recordBundleOutcome("Offline bundle reload failed: " + singleLine(s.offlineBundlePinErr.Error()))
		return false, s.offlineBundlePinErr
	}
	s.bundleMu.Lock()
	prevSHA := ""
	if s.bundleLoaded {
		prevSHA = s.bundleSHA256
	}
	s.bundleMu.Unlock()
	loadOpts := analyzer.BundleLoadOptions{
		Keyring:          s.offlineBundleKeyring,
		RequireSignature: requireSig,
		MaxAge:           s.offlineBundleMaxAge,
		Now:              s.currentTime,
	}
	verified, changed, err := analyzer.LoadOfflineBundleIfChanged(s.offlineBundlePath, prevSHA, loadOpts)
	if err != nil {
		s.recordBundleOutcome("Offline bundle reload failed: " + singleLine(err.Error()))
		return false, err
	}
	if !changed {
		s.bundleMu.Lock()
		s.bundleLoaded = true
		if verified != nil {
			s.bundleVerified = verified.Verified
			s.bundleKeyID = verified.KeyID
			s.bundleSignedAt = verified.SignedAt
			s.bundleExpiresAt = verified.ExpiresAt
		}
		s.bundleReloadGen++
		s.bundleMu.Unlock()
		s.recordBundleOutcome("")
		return true, nil
	}
	if verified == nil || verified.Bundle == nil {
		s.recordBundleOutcome("Offline bundle reload failed: offline bundle reload returned empty bundle")
		return false, errors.New("offline bundle reload returned empty bundle")
	}
	if !requireSig {
		log.Printf("api: warning: loaded unsigned offline bundle %q without signature verification; configure --bundle-pubkey to enforce signed bundles", s.offlineBundlePath)
	}
	s.bundleMu.Lock()
	s.bundleLoaded = true
	s.bundleVerified = verified.Verified
	s.bundleSHA256 = verified.BundleSHA256
	s.bundleKeyID = verified.KeyID
	s.bundleSignedAt = verified.SignedAt
	s.bundleExpiresAt = verified.ExpiresAt
	s.bundleReloadGen++
	if s.osvClient != nil {
		s.osvClient.SetOfflineBundle(verified.Bundle, s.airgapMode || s.disableOSVNetwork)
	}
	if s.triage != nil {
		s.triage.SetOfflineBundle(verified.Bundle)
	}
	s.bundleMu.Unlock()
	s.recordBundleOutcome("")
	return true, nil
}
func singleLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func (s *Server) refreshPass(ctx context.Context, p *advisoryPass) {
	if p.epss != nil {
		return
	}
	p.epss = make(map[string]analyzer.EPSSScore)
	p.offlineCache = analyzer.NewOfflineBundleMatchCache()
	var err error
	p.used, err = s.reloadOfflineBundleIfChanged()
	if err != nil {
		p.abort = true
		p.abortErr = fmt.Errorf("offline bundle reload failed: %w", err)
		log.Printf("api: reload offline bundle %q failed (retaining last verified bundle): %s", s.offlineBundlePath, singleLine(err.Error()))
		return
	}
	if s.triage != nil {
		p.modified, err = s.triage.RefreshKEV(ctx)
		if err != nil {
			if ctx.Err() == nil && p.failure == "" {
				p.failure = "KEV refresh failed"
			}
			log.Printf("api: advisory reeval KEV refresh: %s", singleLine(err.Error()))
		}
	}
}
func (s *Server) pageFindings(ctx context.Context, workspaceID string, hosts []models.Host, filter store.FindingFilter) (map[string][]models.Finding, error) {
	for _, h := range hosts {
		filter.HostIDs = append(filter.HostIDs, h.ID)
	}
	byHost := make(map[string][]models.Finding, len(hosts))
	if len(hosts) == 0 {
		return byHost, nil
	}
	findings, err := s.store.ListFindings(ctx, workspaceID, filter)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		byHost[f.HostID] = append(byHost[f.HostID], f)
	}
	return byHost, nil
}
func (s *Server) reevaluateWorkspace(ctx context.Context, workspaceID string, recordOutcome bool, pass *advisoryPass) (models.AdvisoryRefreshResult, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if pass.offlineCache == nil {
		pass.offlineCache = analyzer.NewOfflineBundleMatchCache()
	}
	release, err := s.acquireReevalLock(ctx, workspaceID)
	if err != nil {
		return models.AdvisoryRefreshResult{WorkspaceID: workspaceID, RefreshedAt: time.Now().UTC(), WorkspacesScanned: 1}, "", err
	}
	defer release()

	now := time.Now().UTC()
	res := models.AdvisoryRefreshResult{
		WorkspaceID:       workspaceID,
		RefreshedAt:       now,
		WorkspacesScanned: 1,
	}

	policy, err := s.loadWorkspacePolicy(ctx, workspaceID)
	if err != nil {
		return res, "", err
	}
	suppressions, err := s.store.ListSuppressions(ctx, workspaceID)
	if err != nil {
		return res, "", err
	}
	supIdx, err := s.loadActiveSuppressionIndex(ctx, workspaceID, "", suppressions, now)
	if err != nil {
		return res, "", err
	}
	if err := ctx.Err(); err != nil {
		return res, "", err
	}
	if s.airgapMode && s.offlineBundlePath == "" {
		res.SkippedReason = "airgap mode without offline bundle"
	}
	failureSummary := ""
	recordFailure := func(summary string) {
		if failureSummary == "" {
			failureSummary = summary
		}
		if recordOutcome {
			s.recordAdvisoryOutcome(now, summary)
		}
	}
	if res.SkippedReason == "" {
		s.refreshPass(ctx, pass)
		res.OfflineBundleUsed = pass.used
		res.KEVModified = pass.modified
		if pass.abort {
			return res, "", pass.abortErr
		}
		if pass.failure != "" {
			recordFailure(pass.failure)
		}
	}
	passCtx := analyzer.WithOfflineBundleMatchCache(ctx, pass.offlineCache)
	pageSize := s.advisoryReevalPageSize
	if pageSize <= 0 {
		pageSize = 50
	}
	afterHostID := ""
	seenPackages := make(map[string]struct{})
	incompleteRefreshKeys := make(map[string]bool)
	epssCache := pass.epss
	for {
		if err := ctx.Err(); err != nil {
			return res, failureSummary, err
		}
		hosts, err := s.store.ListHostsPage(ctx, workspaceID, afterHostID, pageSize)
		if err != nil {
			return res, failureSummary, err
		}
		if len(hosts) == 0 {
			break
		}
		afterHostID = hosts[len(hosts)-1].ID
		snapshots, err := s.latestSnapshots(ctx, workspaceID, hosts)
		if err != nil {
			return res, failureSummary, err
		}
		var byHost map[string][]models.Finding
		var caseGenByHost map[string]int64
		if res.SkippedReason == "" {
			caseGenByHost = make(map[string]int64, len(hosts))
			for _, host := range hosts {
				if snapshots[host.ID] == nil {
					continue
				}
				cs, cerr := s.store.GetHostCaseState(ctx, workspaceID, host.ID)
				if errors.Is(cerr, store.ErrNotFound) {
					continue
				}
				if cerr != nil {
					return res, failureSummary, cerr
				}
				caseGenByHost[host.ID] = cs.CaseGeneration
			}
			byHost, err = s.pageFindings(ctx, workspaceID, hosts, store.FindingFilter{ExcludeStatus: models.FindingStatusResolved})
			if err != nil {
				return res, failureSummary, err
			}
		}
		loaded := make([]advisorySnapshot, 0, len(hosts))
		var hostsNeedHistory []models.Host
		var pageMissingFPs []string
		var pageMissingSet map[string]struct{}
		var hostMissingSet map[string]map[string]struct{}
		for _, host := range hosts {
			snap := snapshots[host.ID]
			if snap == nil {
				continue
			}
			res.HostsEvaluated++
			if res.SkippedReason != "" {
				continue
			}
			open := make(map[string]models.Finding)
			unresolved := make(map[string]models.Finding)
			for _, f := range byHost[host.ID] {
				switch f.Status {
				case models.FindingStatusOpen:
					open[f.Fingerprint] = f
					unresolved[f.Fingerprint] = f
				case models.FindingStatusSuppressed:
					unresolved[f.Fingerprint] = f
				}
			}
			if missing := supIdx.missingForHost(host.ID, unresolved); len(missing) > 0 {
				hostsNeedHistory = append(hostsNeedHistory, host)
				if pageMissingSet == nil {
					pageMissingSet = make(map[string]struct{}, len(missing))
					hostMissingSet = make(map[string]map[string]struct{})
				}
				hm := make(map[string]struct{}, len(missing))
				for _, fp := range missing {
					hm[fp] = struct{}{}
					if _, dup := pageMissingSet[fp]; !dup {
						pageMissingSet[fp] = struct{}{}
						pageMissingFPs = append(pageMissingFPs, fp)
					}
				}
				hostMissingSet[host.ID] = hm
			}
			var hostCaseGen *int64
			if g, ok := caseGenByHost[host.ID]; ok {
				cg := g
				hostCaseGen = &cg
			}
			loaded = append(loaded, advisorySnapshot{host: host, snapshot: snap, open: open, unresolved: unresolved, caseGen: hostCaseGen})
		}
		if len(hostsNeedHistory) > 0 && len(pageMissingFPs) > 0 {
			resolvedByHost, err := s.pageFindings(ctx, workspaceID, hostsNeedHistory, store.FindingFilter{
				Status:       models.FindingStatusResolved,
				Fingerprints: pageMissingFPs,
			})
			if err != nil {
				return res, failureSummary, err
			}
			for i := range loaded {
				want := hostMissingSet[loaded[i].host.ID]
				if len(want) == 0 {
					continue
				}
				for _, f := range resolvedByHost[loaded[i].host.ID] {
					if f.RuleID != analyzer.RuleCVEPackage && f.RuleID != analyzer.RuleToxicPublicService {
						continue
					}
					if _, ok := want[f.Fingerprint]; !ok {
						continue
					}
					if loaded[i].suppressedHistory == nil {
						loaded[i].suppressedHistory = make(map[string]models.Finding)
					}
					loaded[i].suppressedHistory[f.Fingerprint] = f
				}
			}
		}
		if len(loaded) == 0 {
			continue
		}
		packages := refreshPackages(loaded, seenPackages, s.now().UTC())
		if s.osvClient != nil && policy.EnableOSV && (!s.disableOSVNetwork || s.offlineBundlePath != "") && len(packages) > 0 {
			if _, refreshReport, err := s.osvClient.RefreshBatchReport(passCtx, packages); err != nil || refreshReport.Incomplete() {
				if len(refreshReport.IncompleteKeys) > 0 && !refreshReport.BundleExpired {
					for k := range refreshReport.IncompleteKeys {
						incompleteRefreshKeys[k] = true
					}
					if succeeded := len(packages) - len(refreshReport.IncompleteKeys); succeeded > 0 {
						res.PackagesQueried += succeeded
					}
				} else {
					for _, pkg := range packages {
						incompleteRefreshKeys[analyzer.OSVPackageCacheKey(pkg)] = true
					}
				}
				if ctx.Err() == nil {
					recordFailure("OSV refresh failed")
				}
				if err != nil {
					log.Printf("api: advisory reeval OSV refresh: %v", err)
				}
			} else {
				res.PackagesQueried += len(packages)
			}
		}

		type analyzedHost struct {
			item              advisorySnapshot
			rawAnalyzed       analyzer.AnalysisResult
			analyzed          analyzer.AnalysisResult
			hostOSVFailed     bool
			hostRefreshFailed bool
			hostIncomplete    map[string]struct{}
			hostKernelRefresh bool
			knownSupFPs       map[string]struct{}
			knownRA           map[string]struct{}
			minSupExp         time.Time
			analyzedAt        time.Time
			nextEvidenceExp   time.Time
		}
		evalNow := s.now().UTC()
		if !evalNow.Equal(now) {
			now = evalNow
			supIdx, err = s.loadActiveSuppressionIndex(ctx, workspaceID, "", suppressions, now)
			if err != nil {
				return res, failureSummary, err
			}
		}
		analyzedHosts := make([]analyzedHost, len(loaded))
		workers := min(len(loaded), 4, max(2, runtime.NumCPU()))
		var wg sync.WaitGroup
		for w := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := w; i < len(loaded) && ctx.Err() == nil; i += workers {
					item := loaded[i]
					raw := s.analyzer.AnalyzeWithOptions(passCtx, workspaceID, item.host, *item.snapshot, nil, *policy, suppressions, analyzer.AnalyzeOptions{SkipAttackSurface: true, SkipDrift: true, ReferenceNow: now, IngestReferenceNow: item.snapshot.CreatedAt})
					analyzedHosts[i] = analyzedHost{item: item, rawAnalyzed: raw}
				}
			}()
		}
		wg.Wait()
		if err := ctx.Err(); err != nil {
			return res, failureSummary, err
		}
		cveSet := make(map[string]struct{})
		for i, entry := range analyzedHosts {
			item, raw := entry.item, entry.rawAnalyzed
			if raw.OSVFailed && ctx.Err() == nil {
				recordFailure("OSV lookup failed")
			}
			hostRefreshFailed := false
			hostKernelRefreshFailed := false
			var hostIncomplete map[string]struct{}
			if len(incompleteRefreshKeys) > 0 {
				hostQueryPkgs, hostKernelAssessment, hostKernelAlias := analyzer.OSVPackagesForSnapshot(item.host, *item.snapshot, now, nil)
				runningKernelEco := ""
				if hostKernelAssessment.RunningPackage != nil {
					normRun := analyzer.NormalizePackagesForOSV([]models.PackageInfo{*hostKernelAssessment.RunningPackage}, item.host, item.snapshot.Facts)
					if len(normRun) > 0 {
						runningKernelEco = analyzer.EffectiveOSVEcosystem(normRun[0])
					}
				}
				for _, pkg := range hostQueryPkgs {
					if !analyzer.OSVQueryEligible(pkg) {
						continue
					}
					cacheKey := analyzer.OSVPackageCacheKey(pkg)
					if incompleteRefreshKeys[cacheKey] {
						hostRefreshFailed = true
						if hostIncomplete == nil {
							hostIncomplete = make(map[string]struct{})
						}
						hostIncomplete[cacheKey] = struct{}{}
						pkgEco := analyzer.EffectiveOSVEcosystem(pkg)
						if hostKernelAssessment.RunningPackage != nil &&
							strings.EqualFold(pkg.Name, hostKernelAssessment.RunningPackage.Name) &&
							pkg.Version == hostKernelAssessment.RunningPackage.Version &&
							strings.EqualFold(pkgEco, runningKernelEco) {
							hostKernelRefreshFailed = true
						}
						if aliasPkg, ok := hostKernelAlias[pkg.Name+"@"+pkg.Version]; ok &&
							strings.EqualFold(pkgEco, analyzer.EffectiveOSVEcosystem(aliasPkg)) {
							hostIncomplete[analyzer.OSVPackageCacheKey(aliasPkg)] = struct{}{}
							hostKernelRefreshFailed = true
						}
					}
				}
				if len(hostIncomplete) > 0 && (!raw.OSVFailed || len(raw.IncompleteOSVPackages) > 0) {
					if raw.IncompleteOSVPackages == nil {
						raw.IncompleteOSVPackages = make(map[string]struct{}, len(hostIncomplete))
					}
					for k := range hostIncomplete {
						raw.IncompleteOSVPackages[k] = struct{}{}
					}
				}
			}
			hostOSVFailed := raw.OSVFailed || hostRefreshFailed
			analyzed := cloneAnalysisResultForReconcile(raw)
			s.stampLocalAdvisoryEvidence(analyzed.Findings)
			knownSnaps := map[string]legacySnapshotInventory{
				item.snapshot.ID: {packages: item.snapshot.Facts.Packages, distro: item.snapshot.Facts.Host.Distro, distroVersion: item.snapshot.Facts.Host.DistroVersion},
			}
			itemSnapPkgs, itemSnapDistros, err := s.loadLegacyFindingSnapshotPackages(ctx, workspaceID, knownSnaps, item.unresolved, item.suppressedHistory)
			if err != nil {
				return res, failureSummary, err
			}
			analyzer.CarryForwardUnverifiedFindingsWithOptions(&analyzed, item.snapshot.Facts, item.unresolved, analyzer.CarryForwardOptions{
				Host:                   item.host,
				IncludeFIMTransition:   true,
				OSVFailed:              hostOSVFailed,
				OSVEvaluated:           analyzed.OSVEvaluated,
				OSVUnavailable:         analyzed.OSVUnavailable,
				KernelQuerySucceeded:   analyzed.KernelQuerySucceeded && !hostKernelRefreshFailed,
				ReferenceNow:           now,
				IngestReferenceNow:     item.snapshot.CreatedAt,
				CheckFreshness:         snapshotRequiresEvidenceAuthority(item.snapshot.Facts),
				Suppressions:           suppressions,
				ApplySuppressions:      true,
				SuppressionNow:         now,
				SuppressedHistory:      item.suppressedHistory,
				PreviousPackages:       item.snapshot.Facts.Packages,
				PreviousSnapshotID:     item.snapshot.ID,
				PreviousDistroVersion:  item.snapshot.Facts.Host.DistroVersion,
				SnapshotPackages:       itemSnapPkgs,
				SnapshotDistroVersions: itemSnapDistros,
				SnapshotDistros:        legacySnapshotDistros(knownSnaps),
			})
			for _, finding := range analyzed.Findings {
				for _, cve := range findingCVEIDsForRefresh(finding) {
					if _, ok := epssCache[cve]; !ok {
						cveSet[cve] = struct{}{}
					}
				}
			}
			analyzedHosts[i].rawAnalyzed = raw
			analyzedHosts[i].analyzed = analyzed
			analyzedHosts[i].hostOSVFailed = hostOSVFailed
			analyzedHosts[i].hostRefreshFailed = hostRefreshFailed
			analyzedHosts[i].hostIncomplete = hostIncomplete
			analyzedHosts[i].hostKernelRefresh = hostKernelRefreshFailed
			analyzedHosts[i].knownSupFPs = supIdx.allForHost(item.host.ID)
			analyzedHosts[i].knownRA = supIdx.allRiskAcceptanceIDsForHost(item.host.ID)
			analyzedHosts[i].minSupExp = supIdx.earliestExpiryForHost(item.host.ID)
			analyzedHosts[i].analyzedAt = now
			analyzedHosts[i].nextEvidenceExp = earliestSnapshotEvidenceExpiry(item.snapshot, now)
		}

		cveIDs := make([]string, 0, len(cveSet))
		for cve := range cveSet {
			cveIDs = append(cveIDs, cve)
		}
		sort.Strings(cveIDs)
		if s.triage != nil && len(cveIDs) > 0 {
			scores := s.triage.LookupEPSSBatch(ctx, cveIDs, !s.airgapMode)
			for _, id := range cveIDs {
				epssCache[id] = scores[id]
			}
		}

		for _, entry := range analyzedHosts {
			if err := ctx.Err(); err != nil {
				return res, failureSummary, err
			}
			unlockHost, err := s.acquireHostWriteLock(ctx, workspaceID, entry.item.host.ID)
			if err != nil {
				return res, failureSummary, err
			}
			currentHost, err := s.store.GetHost(ctx, workspaceID, entry.item.host.ID)
			if errors.Is(err, store.ErrNotFound) {
				unlockHost()
				continue
			}
			if err != nil {
				unlockHost()
				return res, failureSummary, err
			}
			// Skip write-back if a newer snapshot arrived while feeds were refreshing.
			if currentHost.LatestSnapshotID != "" && currentHost.LatestSnapshotID != entry.item.snapshot.ID {
				unlockHost()
				continue
			}
			host := *currentHost
			var (
				persisted   []models.Finding
				updatedHost *models.Host
			)
			reconcileEntry := func(reanalyze bool) error {
				freshHost, rerr := s.store.GetHost(ctx, workspaceID, entry.item.host.ID)
				if rerr != nil {
					return rerr
				}
				if freshHost.Revision != entry.item.host.Revision {
					return store.ErrStaleRevision
				}
				caseState, rerr := s.store.GetHostCaseState(ctx, workspaceID, entry.item.host.ID)
				if rerr != nil {
					return rerr
				}
				freshCaseGen := caseState.CaseGeneration
				if !reanalyze && entry.item.caseGen != nil && freshCaseGen != *entry.item.caseGen {
					reanalyze = true
				}
				freshSups, rerr := s.store.ListSuppressions(ctx, workspaceID)
				if rerr != nil {
					return rerr
				}
				freshExisting, rerr := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: entry.item.host.ID, ExcludeStatus: models.FindingStatusResolved})
				if rerr != nil {
					return rerr
				}
				if reanalyze {
					freshPolicy, perr := s.loadWorkspacePolicy(ctx, workspaceID)
					if perr != nil {
						return perr
					}
					reanalyzeNow := s.now().UTC()
					raw := s.analyzer.AnalyzeWithOptions(passCtx, workspaceID, *freshHost, *entry.item.snapshot, nil, *freshPolicy, freshSups, analyzer.AnalyzeOptions{SkipAttackSurface: true, SkipDrift: true, ReferenceNow: reanalyzeNow, IngestReferenceNow: entry.item.snapshot.CreatedAt})
					if raw.OSVFailed && ctx.Err() == nil {
						recordFailure("OSV lookup failed")
					}
					if len(entry.hostIncomplete) > 0 && (!raw.OSVFailed || len(raw.IncompleteOSVPackages) > 0) {
						if raw.IncompleteOSVPackages == nil {
							raw.IncompleteOSVPackages = make(map[string]struct{}, len(entry.hostIncomplete))
						}
						for k := range entry.hostIncomplete {
							raw.IncompleteOSVPackages[k] = struct{}{}
						}
					}
					entry.item.host = *freshHost
					entry.rawAnalyzed = raw
					entry.hostOSVFailed = raw.OSVFailed || entry.hostRefreshFailed
					entry.item.caseGen = &freshCaseGen
					entry.analyzedAt = reanalyzeNow
					entry.nextEvidenceExp = earliestSnapshotEvidenceExpiry(entry.item.snapshot, reanalyzeNow)
				}
				freshOpen := make(map[string]models.Finding, len(freshExisting))
				freshUnresolved := make(map[string]models.Finding, len(freshExisting))
				for _, f := range freshExisting {
					switch f.Status {
					case models.FindingStatusOpen:
						freshOpen[f.Fingerprint] = f
						freshUnresolved[f.Fingerprint] = f
					case models.FindingStatusSuppressed:
						freshUnresolved[f.Fingerprint] = f
					}
				}
				loadNow := s.now().UTC()
				freshSupIdx, rerr := s.loadActiveSuppressionIndex(ctx, workspaceID, entry.item.host.ID, freshSups, loadNow)
				if rerr != nil {
					return rerr
				}
				var freshSupHist map[string]models.Finding
				if missing := freshSupIdx.missingForHost(entry.item.host.ID, freshUnresolved); len(missing) > 0 {
					resolved, rerr := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{
						HostID:       entry.item.host.ID,
						Status:       models.FindingStatusResolved,
						Fingerprints: missing,
					})
					if rerr != nil {
						return rerr
					}
					for _, f := range resolved {
						if f.RuleID != analyzer.RuleCVEPackage && f.RuleID != analyzer.RuleToxicPublicService {
							continue
						}
						if freshSupHist == nil {
							freshSupHist = make(map[string]models.Finding, len(resolved))
						}
						freshSupHist[f.Fingerprint] = f
					}
				}
				knownSnaps := map[string]legacySnapshotInventory{
					entry.item.snapshot.ID: {packages: entry.item.snapshot.Facts.Packages, distro: entry.item.snapshot.Facts.Host.Distro, distroVersion: entry.item.snapshot.Facts.Host.DistroVersion},
				}
				freshSnapPkgs, freshSnapDistros, rerr := s.loadLegacyFindingSnapshotPackages(ctx, workspaceID, knownSnaps, freshUnresolved, freshSupHist)
				if rerr != nil {
					return rerr
				}
				reconcileNow := s.now().UTC()
				if minExp := freshSupIdx.earliestExpiryForHost(entry.item.host.ID); !minExp.IsZero() && !reconcileNow.Before(minExp) {
					freshSups, rerr = s.store.ListSuppressions(ctx, workspaceID)
					if rerr != nil {
						return rerr
					}
					freshSupIdx, rerr = s.loadActiveSuppressionIndex(ctx, workspaceID, entry.item.host.ID, freshSups, reconcileNow)
					if rerr != nil {
						return rerr
					}
					if len(freshSupHist) > 0 {
						activeFPs := freshSupIdx.allForHost(entry.item.host.ID)
						for fp := range freshSupHist {
							if _, ok := activeFPs[fp]; !ok {
								delete(freshSupHist, fp)
							}
						}
					}
					if missing := freshSupIdx.missingForHost(entry.item.host.ID, freshUnresolved); len(missing) > 0 {
						var newMissing []string
						for _, fp := range missing {
							if _, already := freshSupHist[fp]; !already {
								newMissing = append(newMissing, fp)
							}
						}
						if len(newMissing) > 0 {
							resolved, rerr := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{
								HostID:       entry.item.host.ID,
								Status:       models.FindingStatusResolved,
								Fingerprints: newMissing,
							})
							if rerr != nil {
								return rerr
							}
							var newlyLoaded map[string]models.Finding
							for _, f := range resolved {
								if f.RuleID != analyzer.RuleCVEPackage && f.RuleID != analyzer.RuleToxicPublicService {
									continue
								}
								if freshSupHist == nil {
									freshSupHist = make(map[string]models.Finding, len(resolved))
								}
								if newlyLoaded == nil {
									newlyLoaded = make(map[string]models.Finding, len(resolved))
								}
								freshSupHist[f.Fingerprint] = f
								newlyLoaded[f.Fingerprint] = f
							}
							if len(newlyLoaded) > 0 {
								extraPkgs, extraDistros, rerr := s.loadLegacyFindingSnapshotPackages(ctx, workspaceID, knownSnaps, newlyLoaded)
								if rerr != nil {
									return rerr
								}
								for sid, pkgs := range extraPkgs {
									if freshSnapPkgs == nil {
										freshSnapPkgs = make(map[string][]models.PackageInfo, len(extraPkgs))
									}
									freshSnapPkgs[sid] = pkgs
								}
								for sid, dv := range extraDistros {
									if freshSnapDistros == nil {
										freshSnapDistros = make(map[string]string, len(extraDistros))
									}
									freshSnapDistros[sid] = dv
								}
							}
						}
					}
				}
				reconciled := cloneAnalysisResultForReconcile(entry.rawAnalyzed)
				s.stampLocalAdvisoryEvidence(reconciled.Findings)
				analyzer.CarryForwardUnverifiedFindingsWithOptions(&reconciled, entry.item.snapshot.Facts, freshUnresolved, analyzer.CarryForwardOptions{
					Host:                   entry.item.host,
					IncludeFIMTransition:   true,
					OSVFailed:              entry.hostOSVFailed,
					OSVEvaluated:           reconciled.OSVEvaluated,
					OSVUnavailable:         reconciled.OSVUnavailable,
					KernelQuerySucceeded:   reconciled.KernelQuerySucceeded && !entry.hostKernelRefresh,
					ReferenceNow:           reconcileNow,
					IngestReferenceNow:     entry.item.snapshot.CreatedAt,
					CheckFreshness:         snapshotRequiresEvidenceAuthority(entry.item.snapshot.Facts),
					Suppressions:           freshSups,
					ApplySuppressions:      true,
					SuppressionNow:         reconcileNow,
					SuppressedHistory:      freshSupHist,
					PreviousPackages:       entry.item.snapshot.Facts.Packages,
					PreviousSnapshotID:     entry.item.snapshot.ID,
					PreviousDistroVersion:  entry.item.snapshot.Facts.Host.DistroVersion,
					SnapshotPackages:       freshSnapPkgs,
					SnapshotDistroVersions: freshSnapDistros,
					SnapshotDistros:        legacySnapshotDistros(knownSnaps),
				})
				entry.item.open = freshOpen
				entry.analyzed = reconciled
				entry.knownSupFPs = freshSupIdx.allForHost(entry.item.host.ID)
				entry.knownRA = freshSupIdx.allRiskAcceptanceIDsForHost(entry.item.host.ID)
				entry.minSupExp = freshSupIdx.earliestExpiryForHost(entry.item.host.ID)
				if reanalyze && s.triage != nil {
					var missingCVEs []string
					for _, finding := range reconciled.Findings {
						for _, cve := range findingCVEIDsForRefresh(finding) {
							if _, ok := epssCache[cve]; !ok {
								missingCVEs = append(missingCVEs, cve)
							}
						}
					}
					if len(missingCVEs) > 0 {
						sort.Strings(missingCVEs)
						scores := s.triage.LookupEPSSBatch(ctx, missingCVEs, !s.airgapMode)
						for _, id := range missingCVEs {
							epssCache[id] = scores[id]
						}
					}
				}
				return nil
			}
			for attempt := 0; attempt < 4; attempt++ {
				commitNow := s.now().UTC()
				evidenceExpired := !entry.nextEvidenceExp.IsZero() && commitNow.After(entry.nextEvidenceExp)
				supExpired := !entry.minSupExp.IsZero() && !commitNow.Before(entry.minSupExp)
				if evidenceExpired || supExpired {
					if rerr := reconcileEntry(evidenceExpired); rerr != nil {
						err = rerr
						break
					}
					commitNow = s.now().UTC()
					if !entry.nextEvidenceExp.IsZero() && commitNow.After(entry.nextEvidenceExp) {
						if attempt < 3 {
							continue
						}
						if rerr := reconcileEntry(true); rerr != nil {
							err = rerr
							break
						}
						commitNow = s.now().UTC()
					}
				}
				s.stampAdvisoryEvidence(entry.analyzed.Findings, epssCache)
				preservePriorAdvisoryEvidence(entry.analyzed.Findings, entry.item.open)
				if err := ctx.Err(); err != nil {
					unlockHost()
					return res, failureSummary, err
				}
				persisted, updatedHost, err = s.store.CommitHostAnalysisWithOrigin(ctx, workspaceID, entry.item.host.ID, entry.item.host.Revision, models.OriginAdvisory, "", entry.analyzed.Findings, nil, commitNow, store.CommitAnalysisOptions{
					ResolvedEvidencePatches:      entry.analyzed.ResolvedEvidencePatches,
					KnownActiveSuppressionFPs:    entry.knownSupFPs,
					KnownActiveRiskAcceptanceIDs: entry.knownRA,
					EnforceSuppressionParity:     true,
					ExpectedCaseGeneration:       entry.item.caseGen,
					EvidenceExpiry:               entry.nextEvidenceExp,
					Now:                          func() time.Time { return s.now().UTC() },
				})
				if (errors.Is(err, store.ErrAnalysisGenerationChanged) || errors.Is(err, store.ErrEvidenceExpired)) && attempt < 3 {
					if rerr := reconcileEntry(true); rerr != nil {
						err = rerr
						break
					}
					continue
				}
				if !errors.Is(err, store.ErrSuppressionStateChanged) || attempt == 3 {
					break
				}
				retryNow := s.now().UTC()
				retryEvidenceExpired := !entry.nextEvidenceExp.IsZero() && retryNow.After(entry.nextEvidenceExp)
				if rerr := reconcileEntry(retryEvidenceExpired); rerr != nil {
					err = rerr
					break
				}
			}
			if errors.Is(err, store.ErrStaleRevision) || errors.Is(err, store.ErrNotFound) {
				unlockHost()
				continue
			}
			if err != nil {
				unlockHost()
				return res, failureSummary, err
			}
			host = *updatedHost
			unlockHost()

			if s.cases != nil {
				if _, rerr := s.cases.ReconcileHost(ctx, workspaceID, host.ID, nil); rerr != nil && !errors.Is(rerr, store.ErrNotFound) {
					log.Printf("api: advisory reeval case reconcile host %s: %v", host.ID, rerr)
				}
			}
			dispatch := s.classifyAdvisoryFindings(entry.item.open, persisted, &res)
			escalations := make([]models.Finding, 0, len(dispatch))
			for _, finding := range dispatch {
				if evidenceBool(finding.Evidence, "kev_promoted") || evidenceBool(finding.Evidence, "epss_spike") {
					escalations = append(escalations, finding)
				}
			}
			if len(escalations) == 0 {
				continue
			}
			var groups []store.ActiveCaseFindingGroup
			unassociated := escalations
			if s.cases != nil {
				resolved := store.ResolveActiveCaseFindingGroups(ctx, s.store, workspaceID, escalations, nil)
				groups = resolved.Groups
				unassociated = resolved.Unassociated
				for _, lookupErr := range resolved.LookupErrors {
					log.Printf("api: advisory reeval active case lookup for finding %s: %v", lookupErr.FindingID, lookupErr.Err)
					recordFailure("case lookup failed")
				}
			}
			configured := s.configuredBaseURL()
			queuedCaseEscalation := false
			for _, group := range groups {
				if s.alerts != nil {
					if err := s.alerts.DispatchCaseEscalation(ctx, workspaceID, host, group.Case, group.Findings, *policy, configured); err != nil {
						log.Printf("api: case escalation alert failed for case %s: %v", group.Case.ID, err)
						recordFailure("case escalation alert failed")
					}
				}
				if s.wakeups != nil {
					if err := s.wakeups.EnqueueCaseEscalations(ctx, workspaceID, host, group.Case, group.Findings, configured); err != nil {
						log.Printf("api: case escalation wakeup enqueue failed for case %s: %v", group.Case.ID, err)
						recordFailure("case escalation wakeup enqueue failed")
					} else {
						queuedCaseEscalation = true
					}
				}
			}
			if queuedCaseEscalation {
				s.wakeDeliveryOutboxWorkers()
			}
			if len(unassociated) > 0 {
				if s.alerts != nil {
					events := s.alerts.DispatchFindings(ctx, workspaceID, host, unassociated, *policy, configured)
					res.AlertsDispatched += len(events)
				}
				if s.wakeups != nil {
					events := s.wakeups.DispatchFindings(ctx, workspaceID, host, unassociated, configured)
					res.WakeupsDispatched += len(events)
				}
			}
		}

	}
	if err := ctx.Err(); err != nil {
		return res, failureSummary, err
	}
	if res.SkippedReason != "" {
		return res, "", nil
	}
	if recordOutcome && failureSummary == "" {
		s.recordAdvisoryOutcome(now, "")
	}
	if res.HostsEvaluated > 0 {
		s.recordFleetPosture(ctx, workspaceID, now)
	}
	return res, failureSummary, nil
}

// preservePriorAdvisoryEvidence restores KEV/EPSS stamps lost to a failed or empty refresh lookup.
func preservePriorAdvisoryEvidence(findings []models.Finding, previous map[string]models.Finding) {
	for i := range findings {
		finding := &findings[i]
		prev, ok := previous[finding.Fingerprint]
		if !ok {
			continue
		}
		if (len(prev.CVEIDs) > 0 || len(finding.CVEIDs) > 0) && !slices.Equal(prev.CVEIDs, finding.CVEIDs) {
			continue
		}
		restoreKEV := evidenceBool(prev.Evidence, "kev") && !evidenceBool(finding.Evidence, "kev")
		priorScore := evidenceFloat(prev.Evidence, "epss_score")
		restoreEPSS := priorScore > 0 && evidenceFloat(finding.Evidence, "epss_score") == 0
		if !restoreKEV && !restoreEPSS {
			continue
		}
		evidence := cloneEvidenceMap(finding.Evidence)
		if restoreKEV {
			evidence["kev"] = true
			finding.KEV = true
		}
		if restoreEPSS {
			evidence["epss_score"] = priorScore
			if percentile := evidenceFloat(prev.Evidence, "epss_percentile"); percentile > 0 {
				evidence["epss_percentile"] = percentile
			}
		}
		finding.Evidence = evidence
	}
}

// classifyAdvisoryFindings flags newly opened, newly KEV-listed, and spiking findings for dispatch.
func (s *Server) classifyAdvisoryFindings(previous map[string]models.Finding, persisted []models.Finding, res *models.AdvisoryRefreshResult) []models.Finding {
	threshold := s.epssSpikeThreshold
	if threshold <= 0 {
		threshold = 0.20
	}
	dispatch := make([]models.Finding, 0)
	for _, finding := range persisted {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		prev, existed := previous[finding.Fingerprint]
		if !existed {
			res.NewFindings++
			dispatch = append(dispatch, finding)
			continue
		}
		nowKEV := evidenceBool(finding.Evidence, "kev")
		if !evidenceBool(prev.Evidence, "kev") && nowKEV {
			res.KEVPromotions++
			dispatch = append(dispatch, withTransientEvidence(finding, "kev_promoted"))
		}
		nowEPSS := evidenceFloat(finding.Evidence, "epss_score")
		prevEPSS := evidenceFloat(prev.Evidence, "epss_score")
		if nowEPSS >= threshold && (prevEPSS < threshold || nowEPSS-prevEPSS >= 0.10) {
			res.EPSSSpikes++
			dispatch = append(dispatch, withTransientEvidence(finding, "epss_spike"))
		}
	}
	return dispatch
}

func refreshPackages(loaded []advisorySnapshot, seen map[string]struct{}, now time.Time) []models.PackageInfo {
	out := make([]models.PackageInfo, 0)
	for _, item := range loaded {
		queryPackages, _, _ := analyzer.OSVPackagesForSnapshot(item.host, *item.snapshot, now, nil)
		for _, pkg := range queryPackages {
			if !analyzer.OSVQueryEligible(pkg) {
				continue
			}
			key := analyzer.OSVPackageCacheKey(pkg)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, pkg)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return analyzer.EffectiveOSVEcosystem(out[i]) < analyzer.EffectiveOSVEcosystem(out[j])
	})
	return out
}

// stampLocalAdvisoryEvidence marks KEV/EPSS from local caches only, avoiding network calls during ingest.
func (s *Server) stampLocalAdvisoryEvidence(findings []models.Finding) {
	for i := range findings {
		finding := &findings[i]
		cves := findingCVEIDsForRefresh(*finding)
		if len(cves) == 0 {
			continue
		}
		kev := false
		bestEPSS := 0.0
		for _, cve := range cves {
			if s.isKEV(cve) {
				kev = true
			}
			if s.triage != nil {
				if score, ok := s.triage.EPSSScore(cve); ok && score > bestEPSS {
					bestEPSS = score
				}
			}
		}
		if !kev && bestEPSS == 0 {
			continue
		}
		evidence := cloneEvidenceMap(finding.Evidence)
		if kev {
			evidence["kev"] = true
			finding.KEV = true
		}
		if bestEPSS > 0 {
			evidence["epss_score"] = bestEPSS
		}
		finding.Evidence = evidence
	}
}

func (s *Server) stampAdvisoryEvidence(findings []models.Finding, epssScores map[string]analyzer.EPSSScore) {
	for i := range findings {
		finding := &findings[i]
		cves := findingCVEIDsForRefresh(*finding)
		if len(cves) == 0 {
			continue
		}
		kev := false
		bestScore := 0.0
		bestPercentile := 0.0
		for _, cve := range cves {
			if s.isKEV(cve) {
				kev = true
			}
			if score, ok := epssScores[cve]; ok {
				if score.Score > bestScore {
					bestScore = score.Score
					bestPercentile = score.Percentile
				} else if score.Score == bestScore && score.Percentile > bestPercentile {
					bestPercentile = score.Percentile
				}
			}
		}
		if !kev && bestScore == 0 {
			continue
		}
		evidence := cloneEvidenceMap(finding.Evidence)
		if kev {
			evidence["kev"] = true
			finding.KEV = true
		}
		if bestScore > 0 {
			evidence["epss_score"] = bestScore
			if bestPercentile > 0 {
				evidence["epss_percentile"] = bestPercentile
			}
		}
		finding.Evidence = evidence
	}
}

func findingCVEIDsForRefresh(finding models.Finding) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(finding.CVEIDs))
	add := func(raw string) {
		for len(raw) >= 4 && !strings.EqualFold(raw[:4], "cve-") {
			raw = raw[1:]
		}
		if len(raw) < 4 {
			return
		}
		for _, match := range findingCVEPattern.FindAllString(raw, -1) {
			cve := strings.ToUpper(strings.TrimSpace(match))
			if _, ok := seen[cve]; ok {
				continue
			}
			seen[cve] = struct{}{}
			out = append(out, cve)
		}
	}
	for _, cve := range finding.CVEIDs {
		add(cve)
	}
	for _, key := range []string{"cve_ids", "aliases"} {
		addEvidenceStrings(finding.Evidence, key, add)
	}
	add(finding.Title)
	add(finding.Description)
	for key, value := range finding.Evidence {
		if key == "aliases" || key == "cve_ids" {
			continue
		}
		switch typed := value.(type) {
		case string:
			add(typed)
		case []string:
			for _, entry := range typed {
				add(entry)
			}
		case []any:
			for _, entry := range typed {
				if text, ok := entry.(string); ok {
					add(text)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func addEvidenceStrings(evidence map[string]any, key string, add func(string)) {
	if evidence == nil {
		return
	}
	switch values := evidence[key].(type) {
	case []string:
		for _, value := range values {
			add(value)
		}
	case []any:
		for _, value := range values {
			if text, ok := value.(string); ok {
				add(text)
			}
		}
	case string:
		add(values)
	}
}

func cloneEvidenceMap(evidence map[string]any) map[string]any {
	out := make(map[string]any, len(evidence)+1)
	for key, value := range evidence {
		out[key] = value
	}
	return out
}

func withTransientEvidence(finding models.Finding, key string) models.Finding {
	finding.Evidence = cloneEvidenceMap(finding.Evidence)
	finding.Evidence[key] = true
	return finding
}

func evidenceBool(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	switch typed := evidence[key].(type) {
	case bool:
		return typed
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "true", "yes", "1":
			return true
		}
	case float64:
		return typed != 0
	case int:
		return typed != 0
	}
	return false
}

func evidenceFloat(evidence map[string]any, key string) float64 {
	if evidence == nil {
		return 0
	}
	switch typed := evidence[key].(type) {
	case float64:
		return typed
	case float32:
		return float64(typed)
	case int:
		return float64(typed)
	case int64:
		return float64(typed)
	case string:
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(typed), 64); err == nil {
			return parsed
		}
	}
	return 0
}

func (s *Server) handleAdvisoriesRefresh(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	result, err := s.ReevaluateWorkspace(r.Context(), p.WorkspaceID)
	if err != nil {
		s.recordAudit(r.Context(), p.WorkspaceID, p, "advisories.refresh", "advisories", p.WorkspaceID, "failure", "advisory refresh failed")
		writeError(w, http.StatusInternalServerError, "unable to refresh advisories")
		return
	}
	detail := fmt.Sprintf("hosts=%d packages=%d new=%d kev_promotions=%d epss_spikes=%d",
		result.HostsEvaluated, result.PackagesQueried, result.NewFindings, result.KEVPromotions, result.EPSSSpikes)
	s.recordAudit(r.Context(), p.WorkspaceID, p, "advisories.refresh", "advisories", p.WorkspaceID, "success", detail)
	writeJSON(w, http.StatusOK, result)
}

func earliestSnapshotEvidenceExpiry(snap *models.Snapshot, after time.Time) time.Time {
	if snap == nil {
		return time.Time{}
	}
	var earliest time.Time
	consider := func(ts time.Time) {
		if ts.IsZero() {
			return
		}
		exp := ts.UTC().Add(models.DefaultMaxFreshnessAge)
		if !after.IsZero() && exp.Before(after) {
			return
		}
		if earliest.IsZero() || exp.Before(earliest) {
			earliest = exp
		}
	}
	consider(snap.CollectedAt)
	consider(snap.CreatedAt)
	for _, rep := range snap.Facts.CollectorReports {
		consider(rep.CollectedAt)
		consider(rep.StartedAt)
		if rep.Observation != nil && rep.Observation.ObservedAt != nil {
			consider(*rep.Observation.ObservedAt)
		}
	}
	if snap.Facts.Host.KernelObservation != nil && snap.Facts.Host.KernelObservation.ObservedAt != nil {
		consider(*snap.Facts.Host.KernelObservation.ObservedAt)
	}
	for _, entry := range snap.Facts.FIM {
		if entry.Observation != nil && entry.Observation.ObservedAt != nil {
			consider(*entry.Observation.ObservedAt)
		}
	}
	for _, proc := range snap.Facts.Processes {
		if proc.ExeObservation != nil && proc.ExeObservation.ObservedAt != nil {
			consider(*proc.ExeObservation.ObservedAt)
		}
	}
	for _, container := range snap.Facts.Docker.Containers {
		if container.PreloadObservation != nil && container.PreloadObservation.ObservedAt != nil {
			consider(*container.PreloadObservation.ObservedAt)
		}
	}
	return earliest
}
