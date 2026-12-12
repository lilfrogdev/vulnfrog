package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) handleIngestEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollmentToken string            `json:"enrollment_token"`
		Hostname        string            `json:"hostname"`
		OS              string            `json:"os"`
		Distro          string            `json:"distro"`
		DistroVersion   string            `json:"distro_version"`
		Kernel          string            `json:"kernel"`
		Arch            string            `json:"arch"`
		AgentVersion    string            `json:"agent_version"`
		IPs             []string          `json:"ips"`
		Tags            map[string]string `json:"tags"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := models.ValidateHostTags(req.Tags); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rawToken := strings.TrimSpace(req.EnrollmentToken)
	if rawToken == "" {
		rawToken = bearerValue(r)
	}
	if rawToken == "" {
		writeError(w, http.StatusUnauthorized, "enrollment token required")
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()
	token, err := s.store.GetEnrollmentTokenByHash(ctx, s.auth.HashToken(rawToken))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid enrollment token")
		return
	}
	if token.UsedAt != nil || !token.ExpiresAt.After(now) {
		writeError(w, http.StatusUnauthorized, "enrollment token is expired or already used")
		return
	}

	rawAgentToken, agentTokenHash, _, err := s.auth.GenerateToken("vfa")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to generate agent token")
		return
	}
	hostID := id.New("hst")
	host := models.Host{
		ID:              hostID,
		WorkspaceID:     token.WorkspaceID,
		Hostname:        req.Hostname,
		OS:              req.OS,
		Distro:          req.Distro,
		DistroVersion:   req.DistroVersion,
		Kernel:          req.Kernel,
		Arch:            req.Arch,
		UptimeSeconds:   0,
		IPs:             nonNil(req.IPs),
		AgentVersion:    req.AgentVersion,
		AgentTokenHash:  agentTokenHash,
		Tags:            req.Tags,
		Status:          models.HostStatusAwaitingFirstSnapshot,
		PostureScore:    0,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := s.store.UpsertHost(ctx, host); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to create host")
		return
	}
	if err := s.store.MarkEnrollmentTokenUsed(ctx, token.WorkspaceID, token.ID, host.ID, now); err != nil {
		_ = s.store.DeleteHost(ctx, host.WorkspaceID, host.ID)
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusUnauthorized, "enrollment token already used")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to consume enrollment token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host_id":      host.ID,
		"agent_token":  rawAgentToken,
		"workspace_id": host.WorkspaceID,
	})
}

func (s *Server) handleIngestHeartbeat(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		AgentVersion  string `json:"agent_version"`
		UptimeSeconds *int64 `json:"uptime_seconds"`
	}
	if err := decodeOptionalBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	host, err := s.store.GetHost(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}
	now := time.Now().UTC()
	host.LastHeartbeatAt = now
	nextStatus := models.HostStatusOnline
	if host.AwaitingFirstSnapshot() {
		nextStatus = models.HostStatusAwaitingFirstSnapshot
	}
	host.Status = nextStatus
	if req.UptimeSeconds != nil {
		host.UptimeSeconds = *req.UptimeSeconds
	}
	if req.AgentVersion != "" {
		host.AgentVersion = req.AgentVersion
	}
	if err := s.store.UpsertHost(ctx, *host); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to update heartbeat")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"host_id": p.HostID,
		"status":  string(nextStatus),
	})
}

func (s *Server) handleIngestSnapshot(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		CollectedAt   time.Time            `json:"collected_at"`
		Facts         models.SnapshotFacts `json:"facts"`
		Tags          map[string]string    `json:"tags"`
		SnapshotMode  string               `json:"snapshot_mode"`
		InventoryHash string               `json:"inventory_hash"`
	}
	if err := readMaybeGzipJSON(w, r, &req, snapshotBodyLimit, snapshotBodyLimit); err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "snapshot payload too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Facts.Packages) > 10000 || len(req.Facts.ContainerPackages) > 10000 {
		writeError(w, http.StatusRequestEntityTooLarge, "too many packages in snapshot")
		return
	}
	if err := models.ValidateHostTags(req.Tags); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for i := range req.Facts.Processes {
		req.Facts.Processes[i].Args = collectors.RedactProcessArgs(req.Facts.Processes[i].Args)
	}
	ctx := r.Context()
	now := time.Now().UTC()

	mode := strings.TrimSpace(req.SnapshotMode)
	if mode == "" {
		mode = strings.TrimSpace(req.Facts.SnapshotMode)
	}
	if mode == "" {
		mode = models.SnapshotModeFull
	}
	hash := strings.TrimSpace(req.InventoryHash)
	if hash == "" {
		hash = strings.TrimSpace(req.Facts.InventoryHash)
	}
	req.Facts.SnapshotMode = mode
	req.Facts.InventoryHash = hash

	host, err := s.store.GetHost(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}
	if req.Tags != nil {
		mergedTags, err := s.store.SyncAgentHostTags(ctx, p.WorkspaceID, host.ID, req.Tags, now)
		if err != nil {
			if isTagLimitOrValidationError(err) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to sync host tags")
			return
		}
		host.Tags = mergedTags
	}
	var prev *models.Snapshot
	prev, err = s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "unable to load previous snapshot")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		prev = nil
	}

	// Carry forward slow-collector inventory when omitted by a fast scan or a failed collector.
	if prev != nil {
		if len(req.Facts.Packages) == 0 && len(prev.Facts.Packages) > 0 &&
			(mode == models.SnapshotModeFast || collectorFailed(req.Facts.Collectors, "packages")) {
			req.Facts.Packages = prev.Facts.Packages
		}
		if len(req.Facts.TLSCerts) == 0 && len(prev.Facts.TLSCerts) > 0 &&
			(mode == models.SnapshotModeFast || collectorFailed(req.Facts.Collectors, "tls")) {
			req.Facts.TLSCerts = refreshCertExpiry(prev.Facts.TLSCerts, now)
		}
		if len(req.Facts.ContainerPackages) == 0 && len(prev.Facts.ContainerPackages) > 0 &&
			(mode == models.SnapshotModeFast || collectorFailed(req.Facts.Collectors, "container_packages")) {
			req.Facts.ContainerPackages = prev.Facts.ContainerPackages
		}
		if prev.Facts.Compliance != nil &&
			((req.Facts.Compliance == nil && mode == models.SnapshotModeFast) || collectorFailed(req.Facts.Collectors, "compliance")) {
			req.Facts.Compliance = cloneCompliancePosture(prev.Facts.Compliance)
		}
		if len(req.Facts.FIM) == 0 && len(prev.Facts.FIM) > 0 && collectorFailed(req.Facts.Collectors, "fim") {
			req.Facts.FIM = append([]models.FIMEntry(nil), prev.Facts.FIM...)
		}
		if len(req.Facts.StaleLibraries) == 0 && len(prev.Facts.StaleLibraries) > 0 &&
			(mode == models.SnapshotModeFast || collectorFailed(req.Facts.Collectors, "stale_libraries")) {
			req.Facts.StaleLibraries = append([]models.StaleLibraryProcess(nil), prev.Facts.StaleLibraries...)
		}
		if req.Facts.RuntimeSensor == nil && prev.Facts.RuntimeSensor != nil &&
			(mode == models.SnapshotModeFast || collectorFailed(req.Facts.Collectors, "runtime")) {
			req.Facts.RuntimeSensor = cloneRuntimeSensorStatus(prev.Facts.RuntimeSensor)
		}
	}

	isAsync := r.URL.Query().Get("async") == "1" || strings.EqualFold(r.URL.Query().Get("async"), "true")
	if isAsync && !s.canAcceptAsyncAnalysis(p.WorkspaceID, host.ID) {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "analysis queue full, retry later")
		return
	}

	collectedAt := req.CollectedAt
	if collectedAt.IsZero() {
		collectedAt = now
	}
	snap := models.Snapshot{
		ID:          id.New("snp"),
		WorkspaceID: p.WorkspaceID,
		HostID:      host.ID,
		CollectedAt: collectedAt,
		CreatedAt:   now,
		Tags:        req.Tags,
		Facts:       req.Facts,
	}
	if err := s.store.CreateSnapshot(ctx, snap); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save snapshot")
		return
	}

	applyHostMetadata(host, req.Facts.Host)

	if isAsync {
		unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, host.ID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "request canceled")
			return
		}
		current, err := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
		if err != nil {
			unlockHost()
			writeError(w, http.StatusInternalServerError, "unable to load host")
			return
		}
		*host = *current
		applyHostMetadata(host, req.Facts.Host)
		// Keep LatestSnapshotID monotonic when concurrent ingests complete out of order.
		if current.LastSnapshotAt == nil || !now.Before(*current.LastSnapshotAt) {
			host.LatestSnapshotID = snap.ID
			host.LastSnapshotAt = &now
		}
		host.LastHeartbeatAt = now
		host.Status = models.HostStatusOnline
		if err := s.store.UpsertHost(ctx, *host); err != nil {
			unlockHost()
			writeError(w, http.StatusInternalServerError, "unable to update host")
			return
		}
		// Set the pending state under the host lock so concurrent ingests cannot misorder it.
		s.setAnalysisState(p.WorkspaceID, host.ID, snap.ID, analysisStatusPending)
		unlockHost()

		job := asyncSnapshotJob{
			workspaceID: p.WorkspaceID,
			host:        *host,
			snap:        snap,
			prev:        prev,
			now:         now,
			baseURL:     s.effectiveBaseURL(r),
		}
		if !s.enqueueAsyncSnapshotAnalysis(job) {
			s.finishAnalysisState(p.WorkspaceID, host.ID, snap.ID, analysisStatusError)
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusServiceUnavailable, "analysis queue full, retry later")
			return
		}

		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":          "accepted",
			"snapshot_id":     snap.ID,
			"host_id":         host.ID,
			"analysis_status": analysisStatusPending,
		})
		return
	}

	policy, err := s.store.GetPolicy(ctx, p.WorkspaceID)
	if err != nil {
		fallback := models.DefaultPolicy(p.WorkspaceID)
		policy = &fallback
	}
	suppressions, err := s.store.ListSuppressions(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load suppressions")
		return
	}

	res := s.analyzer.Analyze(ctx, p.WorkspaceID, *host, snap, prev, *policy, suppressions)
	if res.OSVFailed {
		if existing, listErr := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: host.ID, Status: models.FindingStatusOpen}); listErr == nil && len(existing) > 0 {
			openByFP := make(map[string]models.Finding, len(existing))
			for _, f := range existing {
				openByFP[f.Fingerprint] = f
			}
			carryForwardFindings(&res, openByFP, false, true)
		}
	}
	if s.logStore != nil && len(res.FIMLogEvents) > 0 {
		if err := s.logStore.Append(ctx, p.WorkspaceID, res.FIMLogEvents); err != nil {
			log.Printf("api: append FIM log events: %v", err)
		}
	}
	s.stampLocalAdvisoryEvidence(res.Findings)

	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, host.ID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	persisted, err := s.store.ReplaceHostFindings(ctx, p.WorkspaceID, host.ID, res.Findings, now)
	if err != nil {
		unlockHost()
		writeError(w, http.StatusInternalServerError, "unable to save findings")
		return
	}
	if err := s.store.CreateDriftEvents(ctx, res.Drift); err != nil {
		unlockHost()
		writeError(w, http.StatusInternalServerError, "unable to save drift events")
		return
	}

	counts := analyzer.CountOpenFindings(persisted)
	score := analyzer.ComputePostureScore(persisted)
	if allFindings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: host.ID}); err == nil {
		counts = analyzer.CountOpenFindings(allFindings)
		score = analyzer.ComputePostureScore(allFindings)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &now
	host.LastHeartbeatAt = now
	host.Status = models.HostStatusOnline
	host.PostureScore = score
	host.FindingCounts = counts
	if err := s.store.UpsertHost(ctx, *host); err != nil {
		unlockHost()
		writeError(w, http.StatusInternalServerError, "unable to update host")
		return
	}
	unlockHost()
	s.afterFindingsPersisted(ctx, p.WorkspaceID, host, persisted, policy, r, false)

	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot_id":    snap.ID,
		"host_id":        host.ID,
		"posture_score":  score,
		"finding_counts": counts,
		"drift_count":    len(res.Drift),
	})
}

func applyHostMetadata(host *models.Host, factsHost models.HostMetadata) {
	if factsHost.Hostname != "" {
		host.Hostname = factsHost.Hostname
	}
	host.OS = factsHost.OS
	host.Distro = factsHost.Distro
	host.DistroVersion = factsHost.DistroVersion
	host.Kernel = factsHost.Kernel
	host.Arch = factsHost.Arch
	host.UptimeSeconds = factsHost.UptimeSeconds
	host.IPs = nonNil(factsHost.IPs)
	host.AgentVersion = factsHost.AgentVersion
}

type asyncSnapshotJob struct {
	workspaceID string
	host        models.Host
	snap        models.Snapshot
	prev        *models.Snapshot
	now         time.Time
	baseURL     string
}

func (s *Server) canAcceptAsyncAnalysis(workspaceID, hostID string) bool {
	if s.bgCtx.Err() != nil {
		return false
	}
	key := analysisKey(workspaceID, hostID)
	s.asyncQueueMu.Lock()
	defer s.asyncQueueMu.Unlock()
	if _, exists := s.asyncPending[key]; exists {
		return true
	}
	return len(s.asyncPending) < s.asyncMaxPending
}

func (s *Server) enqueueAsyncSnapshotAnalysis(job asyncSnapshotJob) bool {
	if s.bgCtx.Err() != nil {
		return false
	}
	key := analysisKey(job.workspaceID, job.host.ID)
	s.asyncQueueMu.Lock()
	defer s.asyncQueueMu.Unlock()
	if _, exists := s.asyncPending[key]; exists {
		// Coalesce superseded snapshots for the same host in-place.
		s.asyncPending[key] = job
		return true
	}
	if len(s.asyncPending) >= s.asyncMaxPending {
		return false
	}
	s.asyncPending[key] = job
	s.asyncOrder = append(s.asyncOrder, key)
	if s.asyncRunning < s.asyncMaxWorkers {
		s.asyncRunning++
		s.bgWG.Add(1)
		go s.runAsyncAnalysisWorker()
	}
	return true
}

func (s *Server) runAsyncAnalysisWorker() {
	defer s.bgWG.Done()
	for {
		s.asyncQueueMu.Lock()
		var (
			job asyncSnapshotJob
			ok  bool
		)
		for len(s.asyncOrder) > 0 {
			key := s.asyncOrder[0]
			s.asyncOrder = s.asyncOrder[1:]
			if queued, found := s.asyncPending[key]; found {
				delete(s.asyncPending, key)
				job = queued
				ok = true
				break
			}
		}
		if len(s.asyncOrder) == 0 {
			s.asyncOrder = nil
		}
		if !ok {
			s.asyncRunning--
			s.asyncQueueMu.Unlock()
			return
		}
		s.asyncQueueMu.Unlock()

		if s.bgCtx.Err() != nil {
			s.finishAnalysisState(job.workspaceID, job.host.ID, job.snap.ID, analysisStatusError)
			continue
		}
		s.executeAsyncSnapshotAnalysis(job.workspaceID, job.host, job.snap, job.prev, job.now, job.baseURL)
	}
}

func (s *Server) executeAsyncSnapshotAnalysis(workspaceID string, host models.Host, snap models.Snapshot, prev *models.Snapshot, now time.Time, baseURL string) {
	ctx, cancel := context.WithTimeout(s.bgCtx, 2*time.Minute)
	defer cancel()
	fail := func() { s.finishAnalysisState(workspaceID, host.ID, snap.ID, analysisStatusError) }

	policy, err := s.store.GetPolicy(ctx, workspaceID)
	if err != nil {
		fallback := models.DefaultPolicy(workspaceID)
		policy = &fallback
	}
	suppressions, err := s.store.ListSuppressions(ctx, workspaceID)
	if err != nil {
		fail()
		return
	}

	res := s.analyzer.Analyze(ctx, workspaceID, host, snap, prev, *policy, suppressions)
	if res.OSVFailed {
		if existing, listErr := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: host.ID, Status: models.FindingStatusOpen}); listErr == nil && len(existing) > 0 {
			openByFP := make(map[string]models.Finding, len(existing))
			for _, f := range existing {
				openByFP[f.Fingerprint] = f
			}
			carryForwardFindings(&res, openByFP, false, true)
		}
	}
	if s.logStore != nil && len(res.FIMLogEvents) > 0 {
		if err := s.logStore.Append(ctx, workspaceID, res.FIMLogEvents); err != nil {
			log.Printf("api: append FIM log events: %v", err)
		}
	}
	s.stampLocalAdvisoryEvidence(res.Findings)

	unlockHost, err := s.acquireHostWriteLock(ctx, workspaceID, host.ID)
	if err != nil {
		fail()
		return
	}
	current, err := s.store.GetHost(ctx, workspaceID, host.ID)
	if err != nil {
		unlockHost()
		fail()
		return
	}
	if current.LatestSnapshotID != snap.ID {
		// A newer snapshot superseded this one; discard stale analysis.
		unlockHost()
		s.finishAnalysisState(workspaceID, host.ID, snap.ID, analysisStatusComplete)
		return
	}
	persisted, err := s.store.ReplaceHostFindings(ctx, workspaceID, host.ID, res.Findings, now)
	if err != nil {
		unlockHost()
		fail()
		return
	}
	if err := s.store.CreateDriftEvents(ctx, res.Drift); err != nil {
		unlockHost()
		fail()
		return
	}

	counts := analyzer.CountOpenFindings(persisted)
	score := analyzer.ComputePostureScore(persisted)
	if allFindings, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: host.ID}); err == nil {
		counts = analyzer.CountOpenFindings(allFindings)
		score = analyzer.ComputePostureScore(allFindings)
	}

	current, err = s.store.GetHost(ctx, workspaceID, host.ID)
	if err != nil {
		unlockHost()
		fail()
		return
	}
	current.PostureScore = score
	current.FindingCounts = counts
	current.Status = models.HostStatusOnline
	if current.LatestSnapshotID == "" || current.LatestSnapshotID == snap.ID {
		current.LatestSnapshotID = snap.ID
		current.LastSnapshotAt = &now
	}
	host = *current
	if err := s.store.UpsertHost(ctx, host); err != nil {
		unlockHost()
		fail()
		return
	}
	unlockHost()

	s.afterFindingsPersistedWithBaseURL(ctx, workspaceID, &host, persisted, policy, baseURL, false)
	s.finishAnalysisState(workspaceID, host.ID, snap.ID, analysisStatusComplete)
}

func (s *Server) recordFleetPosture(ctx context.Context, workspaceID string, now time.Time) {
	hosts, err := s.store.ListHosts(ctx, workspaceID)
	if err != nil {
		return
	}
	open, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{Status: models.FindingStatusOpen})
	if err != nil {
		return
	}
	point := models.PosturePoint{
		WorkspaceID:  workspaceID,
		RecordedAt:   now,
		HostsTotal:   len(hosts),
		PostureScore: 100,
	}
	if len(hosts) > 0 {
		total := 0
		scoredHosts := 0
		for _, host := range hosts {
			if host.AwaitingFirstSnapshot() {
				continue
			}
			if host.Status == models.HostStatusOnline {
				point.HostsOnline++
			}
			total += host.PostureScore
			scoredHosts++
		}
		if scoredHosts > 0 {
			point.PostureScore = total / scoredHosts
		} else {
			point.PostureScore = 0
		}
	}
	counts := analyzer.CountOpenFindings(open)
	point.CriticalCount = counts.Critical
	point.HighCount = counts.High
	point.MediumCount = counts.Medium
	point.LowCount = counts.Low
	for _, finding := range open {
		if finding.Category == models.CategoryToxicCombo {
			point.ToxicCount++
		}
	}
	_ = s.store.RecordPostureHistory(ctx, point)
}

func collectorFailed(collectors []models.CollectorStatus, name string) bool {
	for _, status := range collectors {
		if status.Name == name {
			return !status.OK
		}
	}
	return false
}

// refreshCertExpiry clones carried-forward certs and recomputes expiry against now.
func refreshCertExpiry(certs []models.TLSCertInfo, now time.Time) []models.TLSCertInfo {
	out := make([]models.TLSCertInfo, len(certs))
	copy(out, certs)
	for i := range out {
		if out[i].NotAfter.IsZero() {
			continue
		}
		out[i].DaysRemaining = int(out[i].NotAfter.Sub(now).Hours() / 24)
		out[i].Expired = now.After(out[i].NotAfter)
	}
	return out
}

func cloneCompliancePosture(src *models.CompliancePosture) *models.CompliancePosture {
	if src == nil {
		return nil
	}
	cp := *src
	cp.WeakSSHCrypto = append([]string(nil), src.WeakSSHCrypto...)
	cp.ExtraUID0Accounts = append([]string(nil), src.ExtraUID0Accounts...)
	cp.SSHKexAlgorithms = append([]string(nil), src.SSHKexAlgorithms...)
	cp.Sysctls = models.SysctlHardening{
		ASLR:            cloneIntPtr(src.Sysctls.ASLR),
		IPForward:       cloneIntPtr(src.Sysctls.IPForward),
		RPFilter:        cloneIntPtr(src.Sysctls.RPFilter),
		AcceptRedirects: cloneIntPtr(src.Sysctls.AcceptRedirects),
		TCPSyncookies:   cloneIntPtr(src.Sysctls.TCPSyncookies),
		SUIDDumpable:    cloneIntPtr(src.Sysctls.SUIDDumpable),
		DmesgRestrict:   cloneIntPtr(src.Sysctls.DmesgRestrict),
	}
	return &cp
}

func cloneIntPtr(src *int) *int {
	if src == nil {
		return nil
	}
	v := *src
	return &v
}

func cloneRuntimeSensorStatus(src *models.RuntimeSensorStatus) *models.RuntimeSensorStatus {
	if src == nil {
		return nil
	}
	cp := *src
	cp.ProbesAttached = append([]string(nil), src.ProbesAttached...)
	return &cp
}

func bearerValue(r *http.Request) string {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}
