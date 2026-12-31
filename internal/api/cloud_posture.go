package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	cloudSnapshotListDefaultLimit = 50
	cloudSnapshotListMaxLimit     = 200
)

type cloudPostureAccount struct {
	SnapshotID   string                        `json:"snapshot_id"`
	Provider     string                        `json:"provider"`
	AccountID    string                        `json:"account_id"`
	Region       string                        `json:"region"`
	CollectedAt  time.Time                     `json:"collected_at"`
	ReceivedAt   time.Time                     `json:"received_at"`
	Coverage     models.CloudCollectorCoverage `json:"coverage"`
	AssetCount   int                           `json:"asset_count"`
	FindingCount int                           `json:"finding_count"`
	ContentHash  string                        `json:"content_hash"`
	Drift        models.CloudPostureDrift      `json:"drift"`
}

type cloudPostureResponse struct {
	WorkspaceID        string                `json:"workspace_id"`
	GeneratedAt        time.Time             `json:"generated_at"`
	AccountCount       int                   `json:"account_count"`
	TotalAssets        int                   `json:"total_assets"`
	TotalFindings      int                   `json:"total_findings"`
	ByProvider         map[string]int        `json:"by_provider"`
	BySeverity         map[string]int        `json:"by_severity"`
	IncompleteCoverage int                   `json:"incomplete_coverage"`
	CoverageCaveats    []string              `json:"coverage_caveats"`
	Accounts           []cloudPostureAccount `json:"accounts"`
	AttackPaths        []models.AttackPath   `json:"attack_paths"`
}

func (s *Server) registerCloudPostureRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/cloud/snapshots", s.withPerm(models.PermHostsEnroll, s.handlePostCloudPostureSnapshot))
	mux.HandleFunc("GET /api/v1/cloud/snapshots", s.withPerm(models.PermHostsRead, s.handleListCloudPostureSnapshots))
	mux.HandleFunc("GET /api/v1/cloud/snapshots/{id}", s.withPerm(models.PermHostsRead, s.handleGetCloudPostureSnapshot))
	mux.HandleFunc("DELETE /api/v1/cloud/snapshots/{id}", s.withPerm(models.PermHostsEnroll, s.handleDeleteCloudPostureSnapshot))
	mux.HandleFunc("GET /api/v1/cloud/posture", s.withPerm(models.PermHostsRead, s.handleGetCloudPosture))
}

func (s *Server) recordCloudPostureAudit(ctx context.Context, p *auth.Principal, action, snapshotID string) {
	record := s.recordAudit
	if s.logStore == nil {
		record = s.recordGovernanceAudit
	}
	message := "cloud posture snapshot ingest"
	if action == "delete" {
		message = "cloud posture snapshot deleted"
	}
	record(ctx, p.WorkspaceID, p, "cloud_posture."+action, "cloud_posture_snapshot", snapshotID, "success", message)
}

func writeCloudPostureSaveError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, models.ErrCloudPostureTooLarge), errors.Is(err, store.ErrCloudPostureTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "cloud posture snapshot too large")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "cloud posture snapshot already exists")
	case errors.Is(err, store.ErrInvalidCloudPosture):
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot")
	default:
		writeError(w, http.StatusInternalServerError, "unable to save cloud posture snapshot")
	}
}

func (s *Server) handlePostCloudPostureSnapshot(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	raw, err := readMaybeGzipRaw(w, r, models.MaxCloudPostureJSONBytes, models.MaxCloudPostureJSONBytes)
	if err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "cloud posture payload too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid cloud posture payload")
		return
	}
	query := r.URL.Query()
	provider := strings.ToLower(strings.TrimSpace(query.Get("provider")))
	if provider != "" && !models.ValidCloudProvider(provider) {
		writeError(w, http.StatusBadRequest, "invalid cloud provider")
		return
	}
	snap, err := models.ParseCloudPluginScanJSON(raw, provider, strings.TrimSpace(query.Get("account_id")), strings.TrimSpace(query.Get("region")))
	if err != nil {
		if errors.Is(err, models.ErrCloudPostureTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "cloud posture snapshot too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot")
		return
	}
	snap.WorkspaceID = p.WorkspaceID
	if snap.ID == "" {
		snap.ID = id.New("cps")
	}
	if err := store.CheckCloudSnapshotID(snap.ID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot id")
		return
	}
	received := s.currentTime()
	snap.ReceivedAt = received
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = received
	}
	snap.CollectedAt = snap.CollectedAt.UTC().Truncate(time.Microsecond)
	snap.ReceivedAt = snap.ReceivedAt.UTC().Truncate(time.Microsecond)
	if err := models.NormalizeAndValidateCloudSnapshot(snap); err != nil {
		if errors.Is(err, models.ErrCloudPostureTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "cloud posture snapshot too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot")
		return
	}
	if err := s.store.SaveCloudPostureSnapshot(r.Context(), *snap); err != nil {
		writeCloudPostureSaveError(w, err)
		return
	}
	s.recordCloudPostureAudit(r.Context(), p, "ingest", snap.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"snapshot": *snap})
}

func parseCloudSnapshotLimit(r *http.Request) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return cloudSnapshotListDefaultLimit, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 || n > cloudSnapshotListMaxLimit {
		return 0, false
	}
	return n, true
}

func parseCloudSnapshotOffset(r *http.Request) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("offset"))
	if raw == "" {
		return 0, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func (s *Server) handleListCloudPostureSnapshots(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	provider := strings.ToLower(strings.TrimSpace(query.Get("provider")))
	if provider != "" && !models.ValidCloudProvider(provider) {
		writeError(w, http.StatusBadRequest, "invalid cloud provider")
		return
	}
	accountID := strings.TrimSpace(query.Get("account_id"))
	if accountID != "" {
		if err := store.CheckCloudScope(p.WorkspaceID, accountID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid account_id")
			return
		}
	}
	limit, ok := parseCloudSnapshotLimit(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	offset, ok := parseCloudSnapshotOffset(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid offset")
		return
	}
	list, err := s.store.ListCloudPostureSnapshots(r.Context(), p.WorkspaceID, store.CloudPostureFilter{
		Provider:  provider,
		AccountID: accountID,
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to list cloud posture snapshots")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"snapshots": nonNil(list),
		"limit":     limit,
		"offset":    offset,
	})
}

func writeCloudPostureStoreError(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, store.ErrInvalidCloudPosture):
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot id")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "cloud posture snapshot not found")
	default:
		writeError(w, http.StatusInternalServerError, fallback)
	}
}

func (s *Server) handleGetCloudPostureSnapshot(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	snapshotID := r.PathValue("id")
	if err := store.CheckCloudScope(p.WorkspaceID, snapshotID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot id")
		return
	}
	if err := store.CheckCloudSnapshotID(snapshotID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot id")
		return
	}
	snap, err := s.store.GetCloudPostureSnapshot(r.Context(), p.WorkspaceID, snapshotID)
	if err != nil {
		writeCloudPostureStoreError(w, err, "unable to load cloud posture snapshot")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshot": snap})
}

func (s *Server) handleDeleteCloudPostureSnapshot(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	snapshotID := r.PathValue("id")
	if err := store.CheckCloudScope(p.WorkspaceID, snapshotID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot id")
		return
	}
	if err := store.CheckCloudSnapshotID(snapshotID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid cloud posture snapshot id")
		return
	}
	if err := s.store.DeleteCloudPostureSnapshot(r.Context(), p.WorkspaceID, snapshotID); err != nil {
		writeCloudPostureStoreError(w, err, "unable to delete cloud posture snapshot")
		return
	}
	s.recordCloudPostureAudit(r.Context(), p, "delete", snapshotID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": snapshotID})
}

func projectCloudPostureAttackPaths(paths []models.AttackPath, proj auth.HostDetailProjection) []models.AttackPath {
	if proj.CanReadRuntime {
		return nonNil(paths)
	}
	projection := proj
	projection.CanReadFindings = true
	projected := auth.ProjectAttackPathsResponse(&models.AttackPathsResponse{Paths: paths}, projection)
	if projected == nil {
		return []models.AttackPath{}
	}
	return nonNil(projected.Paths)
}

func newCloudPostureResponse(workspaceID string, generatedAt time.Time) cloudPostureResponse {
	response := cloudPostureResponse{
		WorkspaceID:     workspaceID,
		GeneratedAt:     generatedAt,
		ByProvider:      make(map[string]int),
		BySeverity:      make(map[string]int),
		CoverageCaveats: []string{},
		Accounts:        []cloudPostureAccount{},
		AttackPaths:     []models.AttackPath{},
	}
	for _, severity := range []models.Severity{models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow, models.SeverityInfo} {
		response.BySeverity[string(severity)] = 0
	}
	return response
}

func cloudAttackPathMatchesProvider(path models.AttackPath, provider string) bool {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(path.HostTags["cloud.provider"]), provider) {
		return true
	}
	if strings.HasPrefix(path.HostID, "cloud:"+provider+":") {
		return true
	}
	for _, node := range path.Nodes {
		if !strings.HasPrefix(node.Kind, "cloud_") {
			continue
		}
		if value, ok := node.Metadata["provider"].(string); ok && strings.EqualFold(strings.TrimSpace(value), provider) {
			return true
		}
	}
	return false
}

func filterCloudAttackPathsByProvider(paths []models.AttackPath, provider string) []models.AttackPath {
	if provider == "" {
		return paths
	}
	out := make([]models.AttackPath, 0, len(paths))
	for _, path := range paths {
		if cloudAttackPathMatchesProvider(path, provider) {
			out = append(out, path)
		}
	}
	return out
}

func (s *Server) latestCloudSnapshotsAllProviders(ctx context.Context, workspaceID string) ([]models.CloudPostureSnapshot, error) {
	out := make([]models.CloudPostureSnapshot, 0)
	for _, prov := range []string{models.CloudProviderAWS, models.CloudProviderGCP, models.CloudProviderAzure} {
		snaps, err := s.store.LatestCloudPostureByAccount(ctx, workspaceID, prov)
		if err != nil {
			return nil, err
		}
		for _, snap := range snaps {
			if snap.WorkspaceID != "" && snap.WorkspaceID != workspaceID {
				continue
			}
			out = append(out, snap)
		}
	}
	return out, nil
}

func cloudFilterScope(hostFilter string, tagFilter map[string]string) (string, string, bool) {
	provider := ""
	account := ""
	for key, value := range tagFilter {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "cloud.provider":
			provider = strings.ToLower(value)
		case "cloud.account_id":
			account = value
		}
	}
	hostFilter = strings.TrimSpace(hostFilter)
	if strings.HasPrefix(hostFilter, "cloud:") {
		if parts := strings.SplitN(hostFilter, ":", 3); len(parts) == 3 {
			if provider == "" {
				provider = strings.ToLower(strings.TrimSpace(parts[1]))
			}
			if account == "" {
				account = strings.TrimSpace(parts[2])
			}
		}
	} else {
		for _, candidate := range []string{models.CloudProviderAWS, models.CloudProviderGCP, models.CloudProviderAzure} {
			if rest, ok := strings.CutPrefix(hostFilter, candidate+"/"); ok {
				if provider == "" {
					provider = candidate
				}
				if account == "" {
					account = strings.TrimSpace(rest)
				}
			}
		}
	}
	if provider == "" && account == "" {
		return "", "", false
	}
	return provider, account, true
}

func (s *Server) handleGetCloudPosture(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	provider := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	if provider != "" && !models.ValidCloudProvider(provider) {
		writeError(w, http.StatusBadRequest, "invalid cloud provider")
		return
	}
	ctx := r.Context()
	response := newCloudPostureResponse(p.WorkspaceID, s.currentTime())
	pairs := make([]store.CloudPostureAccountPair, 0)
	allLatest := make([]models.CloudPostureSnapshot, 0)
	if provider != "" {
		providerPairs, err := s.store.LatestCloudPosturePairsByAccount(ctx, p.WorkspaceID, provider)
		if err != nil {
			mapEnterpriseStoreError(w, err, "unable to load cloud posture")
			return
		}
		for _, pair := range providerPairs {
			if pair.Latest.WorkspaceID != "" && pair.Latest.WorkspaceID != p.WorkspaceID {
				continue
			}
			pairs = append(pairs, pair)
		}
		if len(pairs) == 0 {
			writeJSON(w, http.StatusOK, response)
			return
		}
		for _, pair := range pairs {
			allLatest = append(allLatest, pair.Latest)
		}
		for _, other := range []string{models.CloudProviderAWS, models.CloudProviderGCP, models.CloudProviderAzure} {
			if other == provider {
				continue
			}
			peerSnaps, err := s.store.LatestCloudPostureByAccount(ctx, p.WorkspaceID, other)
			if err != nil {
				mapEnterpriseStoreError(w, err, "unable to load cloud posture")
				return
			}
			for _, snap := range peerSnaps {
				if snap.WorkspaceID != "" && snap.WorkspaceID != p.WorkspaceID {
					continue
				}
				allLatest = append(allLatest, snap)
			}
		}
	} else {
		for _, prov := range []string{models.CloudProviderAWS, models.CloudProviderGCP, models.CloudProviderAzure} {
			providerPairs, err := s.store.LatestCloudPosturePairsByAccount(ctx, p.WorkspaceID, prov)
			if err != nil {
				mapEnterpriseStoreError(w, err, "unable to load cloud posture")
				return
			}
			for _, pair := range providerPairs {
				if pair.Latest.WorkspaceID != "" && pair.Latest.WorkspaceID != p.WorkspaceID {
					continue
				}
				pairs = append(pairs, pair)
			}
		}
		if len(pairs) == 0 {
			writeJSON(w, http.StatusOK, response)
			return
		}
		sort.SliceStable(pairs, func(i, j int) bool {
			left, right := pairs[i].Latest, pairs[j].Latest
			if !left.CollectedAt.Equal(right.CollectedAt) {
				return left.CollectedAt.After(right.CollectedAt)
			}
			if !left.ReceivedAt.Equal(right.ReceivedAt) {
				return left.ReceivedAt.After(right.ReceivedAt)
			}
			return left.ID > right.ID
		})
		for _, pair := range pairs {
			allLatest = append(allLatest, pair.Latest)
		}
	}
	proj := auth.HostDetailProjectionFor(p)
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	snapshots, err := s.latestSnapshots(ctx, p.WorkspaceID, hosts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load snapshots")
		return
	}
	byHost := make(map[string][]models.Finding, len(hosts))
	if proj.CanReadFindings {
		findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{Status: models.FindingStatusOpen})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list findings")
			return
		}
		if err := s.enrichFindingsForWorkspace(ctx, p.WorkspaceID, findings); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load policy")
			return
		}
		for _, finding := range auth.FilterFindings(findings, proj) {
			byHost[finding.HostID] = append(byHost[finding.HostID], finding)
		}
	}
	hostInputs := make([]analyzer.CloudGraphHostInput, 0, len(hosts))
	for _, host := range hosts {
		hostInputs = append(hostInputs, analyzer.CloudGraphHostInput{
			Host:     host,
			Snapshot: auth.ProjectSnapshotForAnalysis(snapshots[host.ID], proj),
			Findings: byHost[host.ID],
		})
	}
	clusters, err := s.store.ListK8sClusters(ctx, p.WorkspaceID, store.MaxCloudPostureHistory)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list kubernetes clusters")
		return
	}
	clusterNames := make([]string, 0, len(clusters))
	for _, cluster := range clusters {
		if name := strings.TrimSpace(cluster.ClusterName); name != "" {
			clusterNames = append(clusterNames, name)
		}
	}
	opts := s.graphOptions()
	opts.Context = ctx
	attackPaths := analyzer.BuildCloudAttackPaths(analyzer.CloudAttackPathInput{
		WorkspaceID:          p.WorkspaceID,
		Snapshots:            allLatest,
		Hosts:                hostInputs,
		AllHostsForAmbiguity: hosts,
		K8sClusterNames:      clusterNames,
		FilterProvider:       provider,
	}, opts)
	attackPaths = filterCloudAttackPathsByProvider(attackPaths, provider)
	attackPaths = projectCloudPostureAttackPaths(attackPaths, proj)
	latest := make([]models.CloudPostureSnapshot, 0, len(pairs))
	for _, pair := range pairs {
		latest = append(latest, pair.Latest)
	}
	response.CoverageCaveats = nonNil(analyzer.CloudCoverageCaveats(latest))
	response.AttackPaths = attackPaths
	for _, pair := range pairs {
		snap := pair.Latest
		drift := models.ComputeCloudPostureDrift(pair.Previous, &snap)
		response.AccountCount++
		response.TotalAssets += snap.AssetCount
		response.TotalFindings += snap.FindingCount
		response.ByProvider[snap.Provider]++
		if !snap.Coverage.IsComplete() {
			response.IncompleteCoverage++
		}
		for _, finding := range snap.Findings {
			severity := strings.ToLower(strings.TrimSpace(string(finding.Severity)))
			if severity != "" {
				response.BySeverity[severity]++
			}
		}
		response.Accounts = append(response.Accounts, cloudPostureAccount{
			SnapshotID:   snap.ID,
			Provider:     snap.Provider,
			AccountID:    snap.AccountID,
			Region:       snap.Region,
			CollectedAt:  snap.CollectedAt,
			ReceivedAt:   snap.ReceivedAt,
			Coverage:     snap.Coverage,
			AssetCount:   snap.AssetCount,
			FindingCount: snap.FindingCount,
			ContentHash:  snap.ContentHash,
			Drift:        drift,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

func filterCloudAttackPaths(paths []models.AttackPath, hostFilter string, tagFilter map[string]string, severity models.Severity) []models.AttackPath {
	if hostFilter == "" && len(tagFilter) == 0 && severity == "" {
		return paths
	}
	out := make([]models.AttackPath, 0, len(paths))
	for _, path := range paths {
		if hostFilter != "" && path.HostID != hostFilter && !strings.EqualFold(path.Hostname, hostFilter) {
			continue
		}
		if len(tagFilter) > 0 && !models.MatchHostTags(path.HostTags, tagFilter) {
			continue
		}
		if severity != "" && path.Severity != severity {
			continue
		}
		out = append(out, path)
	}
	return out
}

func (s *Server) graphCloudAttackPaths(ctx context.Context, workspaceID string, cloudSnaps []models.CloudPostureSnapshot, inputs []analyzer.GraphHostInput, allHosts []models.Host, hostFilter string, tagFilter map[string]string, severity models.Severity) ([]models.AttackPath, error) {
	clusters, err := s.store.ListK8sClusters(ctx, workspaceID, store.MaxCloudPostureHistory)
	if err != nil {
		return nil, err
	}
	clusterNames := make([]string, 0, len(clusters))
	for _, cluster := range clusters {
		if name := strings.TrimSpace(cluster.ClusterName); name != "" {
			clusterNames = append(clusterNames, name)
		}
	}
	hostInputs := make([]analyzer.CloudGraphHostInput, 0, len(inputs)+len(allHosts))
	seenHosts := make(map[string]struct{}, len(inputs))
	for _, input := range inputs {
		if input.Host.ID != "" {
			seenHosts[input.Host.ID] = struct{}{}
		}
		hostInputs = append(hostInputs, analyzer.CloudGraphHostInput{
			Host:     input.Host,
			Snapshot: input.Snapshot,
			Findings: input.Findings,
		})
	}
	for _, host := range allHosts {
		if host.ID == "" {
			continue
		}
		if workspaceID != "" && host.WorkspaceID != "" && host.WorkspaceID != workspaceID {
			continue
		}
		if _, exists := seenHosts[host.ID]; exists {
			continue
		}
		seenHosts[host.ID] = struct{}{}
		hostInputs = append(hostInputs, analyzer.CloudGraphHostInput{Host: host})
	}
	opts := s.graphOptions()
	opts.Context = ctx
	filterProvider, _, _ := cloudFilterScope(hostFilter, tagFilter)
	paths := analyzer.BuildCloudAttackPaths(analyzer.CloudAttackPathInput{
		WorkspaceID:          workspaceID,
		Snapshots:            cloudSnaps,
		Hosts:                hostInputs,
		AllHostsForAmbiguity: allHosts,
		K8sClusterNames:      clusterNames,
		FilterProvider:       filterProvider,
		FilterHostID:         hostFilter,
		FilterTags:           tagFilter,
	}, opts)
	return filterCloudAttackPaths(paths, hostFilter, tagFilter, severity), nil
}

func recomputeAttackPathTotals(response *models.AttackPathsResponse) {
	response.TotalPaths = len(response.Paths)
	response.CriticalPaths = 0
	response.HighPaths = 0
	affected := make(map[string]struct{}, len(response.Paths))
	for _, path := range response.Paths {
		switch path.Severity {
		case models.SeverityCritical:
			response.CriticalPaths++
		case models.SeverityHigh:
			response.HighPaths++
		}
		affected[path.HostID] = struct{}{}
	}
	response.AffectedHosts = len(affected)
}

func mergeCloudAttackPaths(response *models.AttackPathsResponse, cloudPaths []models.AttackPath) {
	if response == nil {
		return
	}
	seen := make(map[string]struct{}, len(response.Paths)+len(cloudPaths))
	merged := make([]models.AttackPath, 0, len(response.Paths)+len(cloudPaths))
	for _, path := range response.Paths {
		if path.ID != "" {
			if _, exists := seen[path.ID]; exists {
				continue
			}
			seen[path.ID] = struct{}{}
		}
		merged = append(merged, path)
	}
	for _, path := range cloudPaths {
		if path.ID != "" {
			if _, exists := seen[path.ID]; exists {
				continue
			}
			seen[path.ID] = struct{}{}
		}
		merged = append(merged, path)
	}
	sort.SliceStable(merged, func(i, j int) bool {
		left, right := merged[i], merged[j]
		if lr, rr := models.SeverityRank(left.Severity), models.SeverityRank(right.Severity); lr != rr {
			return lr > rr
		}
		if left.PriorityScore != right.PriorityScore {
			return left.PriorityScore > right.PriorityScore
		}
		if left.Score != right.Score {
			return left.Score > right.Score
		}
		if left.Hostname != right.Hostname {
			return left.Hostname < right.Hostname
		}
		if left.Kind != right.Kind {
			return left.Kind < right.Kind
		}
		return left.ID < right.ID
	})
	response.Paths = merged
	recomputeAttackPathTotals(response)
}
