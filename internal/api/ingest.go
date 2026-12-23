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
		AgentVersion       string `json:"agent_version"`
		UptimeSeconds      *int64 `json:"uptime_seconds"`
		AgentUptimeSeconds *int64 `json:"agent_uptime_seconds"`
	}
	if err := decodeOptionalBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	updated, err := s.store.RecordHostHeartbeat(ctx, p.WorkspaceID, p.HostID, time.Now().UTC(), req.AgentVersion, req.UptimeSeconds, req.AgentUptimeSeconds)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to update heartbeat")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"host_id": p.HostID,
		"status":  string(updated.Status),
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

	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	defer func() {
		if unlockHost != nil {
			unlockHost()
		}
	}()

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

	prev, err := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
	if errors.Is(err, store.ErrNotFound) {
		prev = nil
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load previous snapshot")
		return
	}

	preserveNonAuthoritativeFacts(&req.Facts, prev, now)

	isAsync := r.URL.Query().Get("async") == "1" || strings.EqualFold(r.URL.Query().Get("async"), "true")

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
	applyHostMetadata(host, req.Facts.Host)

	var (
		drift       []models.DriftEvent
		fimFindings []models.Finding
		fimLogs     []models.SecurityLogEvent
	)
	if prev != nil {
		drift = analyzer.ComputeDrift(p.WorkspaceID, *host, *prev, snap)
		fimFindings, _, fimLogs = analyzer.EvaluateFIM(p.WorkspaceID, *host, snap, prev, nil)
	}

	if isAsync {
		if s.bgCtx.Err() != nil {
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusServiceUnavailable, "analysis queue unavailable, retry later")
			return
		}
		updatedHost, _, err := s.store.AcceptSnapshotAtomic(ctx, p.WorkspaceID, *host, snap, drift, fimFindings, true, s.configuredBaseURL(), s.asyncMaxPending)
		if err != nil {
			if errors.Is(err, store.ErrQueueFull) {
				w.Header().Set("Retry-After", "5")
				writeError(w, http.StatusServiceUnavailable, "analysis queue full, retry later")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to save snapshot")
			return
		}
		if s.logStore != nil && len(fimLogs) > 0 {
			if err := s.logStore.Append(ctx, p.WorkspaceID, fimLogs); err != nil {
				log.Printf("api: append FIM log events: %v", err)
			}
		}
		unlockHost()
		unlockHost = nil
		s.wakeAnalysisWorkers()
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":          "accepted",
			"snapshot_id":     snap.ID,
			"host_id":         host.ID,
			"host_revision":   updatedHost.Revision,
			"analysis_status": analysisStatusPending,
		})
		return
	}

	updatedHost, _, err := s.store.AcceptSnapshotAtomic(ctx, p.WorkspaceID, *host, snap, drift, fimFindings, false, "", 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save snapshot")
		return
	}
	if s.logStore != nil && len(fimLogs) > 0 {
		if err := s.logStore.Append(ctx, p.WorkspaceID, fimLogs); err != nil {
			log.Printf("api: append FIM log events: %v", err)
		}
	}
	// Release the host lock before slow OSV lookups so new snapshots are not blocked.
	unlockHost()
	unlockHost = nil

	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	suppressions, err := s.store.ListSuppressions(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load suppressions")
		return
	}
	existing, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: host.ID, Status: models.FindingStatusOpen})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load findings")
		return
	}
	openByFP := make(map[string]models.Finding, len(existing))
	for _, f := range existing {
		openByFP[f.Fingerprint] = f
	}

	res := s.analyzer.AnalyzeWithOptions(ctx, p.WorkspaceID, *updatedHost, snap, prev, *policy, suppressions, analyzer.AnalyzeOptions{SkipAttackSurface: true, SkipDrift: true, SkipFIM: prev != nil})
	if prev != nil && len(fimFindings) > 0 {
		analyzer.ApplySuppressions(fimFindings, updatedHost.ID, suppressions, now)
		res.Findings = append(res.Findings, fimFindings...)
	}
	if ctx.Err() == nil && !s.demoMode && !s.airgapMode && policy.EnableOSV && res.OSVFailed {
		s.recordAdvisoryOutcome(now, "OSV lookup failed")
	}
	analyzer.CarryForwardUnverifiedFindings(&res, snap.Facts, openByFP, false, res.OSVFailed)
	s.stampLocalAdvisoryEvidence(res.Findings)
	preservePriorAdvisoryEvidence(res.Findings, openByFP)

	persisted, committedHost, err := s.store.CommitHostAnalysisIfRevision(ctx, p.WorkspaceID, host.ID, updatedHost.Revision, res.Findings, nil, now)
	if err != nil {
		if errors.Is(err, store.ErrStaleRevision) {
			latest, loadErr := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
			if loadErr != nil {
				writeError(w, http.StatusInternalServerError, "unable to load host")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"snapshot_id":    snap.ID,
				"host_id":        host.ID,
				"host_revision":  latest.Revision,
				"posture_score":  latest.PostureScore,
				"finding_counts": latest.FindingCounts,
				"drift_count":    len(drift),
			})
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to save findings")
		return
	}
	committedHost = s.autoResolveStaleSSHBruteforce(ctx, p.WorkspaceID, committedHost, snap, now)
	s.afterFindingsPersisted(ctx, p.WorkspaceID, committedHost, persisted, policy, r, false)

	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot_id":    snap.ID,
		"host_id":        host.ID,
		"host_revision":  committedHost.Revision,
		"posture_score":  committedHost.PostureScore,
		"finding_counts": committedHost.FindingCounts,
		"drift_count":    len(drift),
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

// preserveNonAuthoritativeFacts carries previous inventory forward for collectors that could not verify it.
func preserveNonAuthoritativeFacts(curr *models.SnapshotFacts, prev *models.Snapshot, now time.Time) {
	if curr == nil || prev == nil {
		return
	}
	if !curr.CollectorAuthoritative("host") {
		if curr.Host.Hostname == "" {
			curr.Host.Hostname = prev.Facts.Host.Hostname
		}
		if curr.Host.OS == "" {
			curr.Host.OS = prev.Facts.Host.OS
		}
		if curr.Host.Distro == "" {
			curr.Host.Distro = prev.Facts.Host.Distro
		}
		if curr.Host.DistroVersion == "" {
			curr.Host.DistroVersion = prev.Facts.Host.DistroVersion
		}
		if curr.Host.Kernel == "" {
			curr.Host.Kernel = prev.Facts.Host.Kernel
		}
		if curr.Host.Arch == "" {
			curr.Host.Arch = prev.Facts.Host.Arch
		}
		if curr.Host.UptimeSeconds == 0 {
			curr.Host.UptimeSeconds = prev.Facts.Host.UptimeSeconds
		}
		if len(curr.Host.IPs) == 0 && len(prev.Facts.Host.IPs) > 0 {
			curr.Host.IPs = append([]string(nil), prev.Facts.Host.IPs...)
		}
		if curr.Host.AgentVersion == "" {
			curr.Host.AgentVersion = prev.Facts.Host.AgentVersion
		}
	}
	if !curr.CollectorAuthoritative("packages") && len(curr.Packages) == 0 && len(prev.Facts.Packages) > 0 {
		curr.Packages = prev.Facts.Packages
	}
	if !curr.CollectorAuthoritative("ports") && len(curr.Ports) == 0 && len(prev.Facts.Ports) > 0 {
		curr.Ports = prev.Facts.Ports
	}
	if !curr.CollectorAuthoritative("firewall") && !curr.Firewall.Active && len(curr.Firewall.Rules) == 0 &&
		(prev.Facts.Firewall.Active || len(prev.Facts.Firewall.Rules) > 0) {
		curr.Firewall = prev.Facts.Firewall
	}
	if !curr.CollectorAuthoritative("ssh") && !curr.SSH.Present && prev.Facts.SSH.Present {
		curr.SSH = prev.Facts.SSH
	}
	if !curr.CollectorAuthoritative("docker") && !curr.Docker.Available && len(curr.Docker.Containers) == 0 &&
		(prev.Facts.Docker.Available || len(prev.Facts.Docker.Containers) > 0) {
		curr.Docker = prev.Facts.Docker
	}
	if !curr.CollectorAuthoritative("processes") && len(curr.Processes) == 0 && len(prev.Facts.Processes) > 0 {
		curr.Processes = prev.Facts.Processes
	}
	if !curr.CollectorAuthoritative("services") && len(curr.Services) == 0 && len(prev.Facts.Services) > 0 {
		curr.Services = prev.Facts.Services
	}
	if !curr.CollectorAuthoritative("tls") && len(curr.TLSCerts) == 0 && len(prev.Facts.TLSCerts) > 0 {
		curr.TLSCerts = refreshCertExpiry(prev.Facts.TLSCerts, now)
	}
	if !curr.CollectorAuthoritative("container_packages") && len(curr.ContainerPackages) == 0 && len(prev.Facts.ContainerPackages) > 0 {
		curr.ContainerPackages = prev.Facts.ContainerPackages
	}
	if prev.Facts.Compliance != nil && (!curr.CollectorAuthoritative("compliance") || (curr.SnapshotMode == models.SnapshotModeFast && curr.Compliance == nil)) {
		curr.Compliance = cloneCompliancePosture(prev.Facts.Compliance)
	}
	if !curr.CollectorAuthoritative("fim") && len(curr.FIM) == 0 && len(prev.Facts.FIM) > 0 {
		curr.FIM = append([]models.FIMEntry(nil), prev.Facts.FIM...)
	}
	if !curr.CollectorAuthoritative("stale_libraries") && len(curr.StaleLibraries) == 0 && len(prev.Facts.StaleLibraries) > 0 {
		curr.StaleLibraries = append([]models.StaleLibraryProcess(nil), prev.Facts.StaleLibraries...)
	}
	if (!curr.CollectorAuthoritative("runtime") || curr.SnapshotMode == models.SnapshotModeFast) && curr.RuntimeSensor == nil && prev.Facts.RuntimeSensor != nil {
		curr.RuntimeSensor = cloneRuntimeSensorStatus(prev.Facts.RuntimeSensor)
	}
}

func (s *Server) wakeAnalysisWorkers() {
	s.asyncQueueMu.Lock()
	if s.disableAnalysisWorkers || s.store == nil || s.bgCtx.Err() != nil {
		s.asyncQueueMu.Unlock()
		return
	}
	s.asyncWakeGen++
	if s.asyncRunning < s.asyncMaxWorkers {
		s.asyncRunning++
		s.bgWG.Add(1)
		go s.runDurableAnalysisWorker()
	}
	s.asyncQueueMu.Unlock()
}

func (s *Server) runDurableAnalysisWorker() {
	defer s.bgWG.Done()
	for {
		if s.bgCtx.Err() != nil {
			s.asyncQueueMu.Lock()
			s.asyncRunning--
			s.asyncQueueMu.Unlock()
			return
		}
		gen := s.currentWakeGen()
		job, err := s.store.LeaseAnalysisJob(s.bgCtx, time.Now().UTC(), s.analysisLeaseDuration)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) || s.bgCtx.Err() != nil {
				s.asyncQueueMu.Lock()
				if s.bgCtx.Err() == nil && s.asyncWakeGen != gen {
					s.asyncQueueMu.Unlock()
					continue
				}
				s.asyncRunning--
				s.asyncQueueMu.Unlock()
				return
			}
			log.Printf("api: lease analysis job: %v", err)
			s.asyncQueueMu.Lock()
			s.asyncRunning--
			s.asyncQueueMu.Unlock()
			return
		}
		// Once a job is leased, another ready host can use a second worker.
		s.asyncQueueMu.Lock()
		if s.bgCtx.Err() == nil && s.asyncRunning < s.asyncMaxWorkers {
			s.asyncRunning++
			s.bgWG.Add(1)
			go s.runDurableAnalysisWorker()
		}
		s.asyncQueueMu.Unlock()
		s.executeDurableAnalysisJob(job)
	}
}

func (s *Server) executeDurableAnalysisJob(job *models.AnalysisJob) {
	if job == nil {
		return
	}
	timeout := s.analysisLeaseDuration
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(s.bgCtx, timeout)
	defer cancel()

	handleErr := func(err error) {
		if s.bgCtx.Err() != nil {
			if rerr := s.store.ReleaseAnalysisJob(context.Background(), job.ID, job.SnapshotID, time.Now().UTC()); rerr != nil {
				log.Printf("api: release analysis job: %v", rerr)
			}
			return
		}
		backoff := s.analysisRetryBackoff * time.Duration(max(job.Attempts, 1))
		if ferr := s.store.FailAnalysisJob(context.Background(), job.ID, job.SnapshotID, err.Error(), backoff, time.Now().UTC()); ferr != nil {
			log.Printf("api: fail analysis job: %v", ferr)
		}
	}
	complete := func() {
		if err := s.store.CompleteAnalysisJob(context.Background(), job.ID, job.SnapshotID, time.Now().UTC()); err != nil {
			log.Printf("api: complete analysis job: %v", err)
		}
	}

	snap, err := s.store.GetSnapshot(ctx, job.WorkspaceID, job.SnapshotID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			complete()
			return
		}
		handleErr(err)
		return
	}
	host, err := s.store.GetHost(ctx, job.WorkspaceID, job.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			complete()
			return
		}
		handleErr(err)
		return
	}
	if host.Revision != job.HostRevision {
		// A newer snapshot superseded this job.
		complete()
		return
	}

	policy, err := s.loadWorkspacePolicy(ctx, job.WorkspaceID)
	if err != nil {
		handleErr(err)
		return
	}
	suppressions, err := s.store.ListSuppressions(ctx, job.WorkspaceID)
	if err != nil {
		handleErr(err)
		return
	}
	existing, err := s.store.ListFindings(ctx, job.WorkspaceID, store.FindingFilter{HostID: host.ID, Status: models.FindingStatusOpen})
	if err != nil {
		handleErr(err)
		return
	}
	openByFP := make(map[string]models.Finding, len(existing))
	for _, f := range existing {
		openByFP[f.Fingerprint] = f
	}

	res := s.analyzer.AnalyzeWithOptions(ctx, job.WorkspaceID, *host, *snap, nil, *policy, suppressions, analyzer.AnalyzeOptions{SkipAttackSurface: true, SkipDrift: true})
	if ctx.Err() == nil && s.bgCtx.Err() == nil && !s.demoMode && !s.airgapMode && policy.EnableOSV && res.OSVFailed {
		s.recordAdvisoryOutcome(time.Now().UTC(), "OSV lookup failed")
	}
	if s.bgCtx.Err() != nil {
		if rerr := s.store.ReleaseAnalysisJob(context.Background(), job.ID, job.SnapshotID, time.Now().UTC()); rerr != nil {
			log.Printf("api: release analysis job: %v", rerr)
		}
		return
	}
	analyzer.CarryForwardUnverifiedFindings(&res, snap.Facts, openByFP, true, res.OSVFailed)
	if s.logStore != nil && len(res.FIMLogEvents) > 0 {
		if err := s.logStore.Append(ctx, job.WorkspaceID, res.FIMLogEvents); err != nil {
			log.Printf("api: append FIM log events: %v", err)
		}
	}
	s.stampLocalAdvisoryEvidence(res.Findings)
	preservePriorAdvisoryEvidence(res.Findings, openByFP)

	commitNow := time.Now().UTC()
	persisted, committedHost, err := s.store.CommitHostAnalysisIfRevision(ctx, job.WorkspaceID, host.ID, job.HostRevision, res.Findings, nil, commitNow)
	if err != nil {
		if errors.Is(err, store.ErrStaleRevision) || errors.Is(err, store.ErrNotFound) {
			complete()
			return
		}
		handleErr(err)
		return
	}
	committedHost = s.autoResolveStaleSSHBruteforce(ctx, job.WorkspaceID, committedHost, *snap, commitNow)
	complete()
	s.afterFindingsPersistedWithBaseURL(ctx, job.WorkspaceID, committedHost, persisted, policy, s.configuredBaseURL(), false)
}

func (s *Server) autoResolveStaleSSHBruteforce(ctx context.Context, workspaceID string, host *models.Host, snap models.Snapshot, now time.Time) *models.Host {
	if host == nil || s.logStore == nil {
		return host
	}
	exposed, authoritative := analyzer.IsSSHPubliclyExposed(snap.Facts)
	if !authoritative || exposed {
		return host
	}
	findings, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: host.ID, Category: models.CategoryLogs, Status: models.FindingStatusOpen})
	if err != nil {
		log.Printf("api: list SSH brute-force findings: %v", err)
		return host
	}
	cutoff := now.UTC().Add(-analyzer.SSHBruteforceQuietWindow)
	candidates := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID != analyzer.RuleLogsSSHBruteforce {
			continue
		}
		if f.LastSeenAt.IsZero() || f.LastSeenAt.After(cutoff) {
			continue
		}
		if snap.CollectedAt.IsZero() || snap.CollectedAt.Before(f.LastSeenAt) {
			continue
		}
		if rawMoved, ok := f.Evidence["workspace_moved_at"].(string); ok && strings.TrimSpace(rawMoved) != "" {
			movedAt, parseErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(rawMoved))
			if parseErr != nil || movedAt.After(cutoff) {
				continue
			}
		}
		candidates = append(candidates, f)
	}
	if len(candidates) == 0 {
		return host
	}
	unlockHost, err := s.acquireHostWriteLock(ctx, workspaceID, host.ID)
	if err != nil {
		return host
	}
	defer unlockHost()
	res, err := s.logStore.Query(ctx, workspaceID, models.LogQuery{HostID: host.ID, Category: "ssh_failed", Since: cutoff, Limit: 1})
	if err != nil || res.Partial || res.Truncated || len(res.Events) > 0 {
		if err != nil {
			log.Printf("api: query recent SSH failures: %v", err)
		}
		return host
	}
	ids := make([]string, 0, len(candidates))
	for _, f := range candidates {
		ids = append(ids, f.ID)
	}
	resolved, updatedHost, err := s.store.ResolveStaleHostFindings(ctx, workspaceID, host.ID, host.Revision, snap.CollectedAt, ids, cutoff, now)
	if err != nil {
		if !errors.Is(err, store.ErrStaleRevision) {
			log.Printf("api: resolve stale SSH brute-force findings: %v", err)
		}
		return host
	}
	if resolved > 0 && updatedHost != nil {
		return updatedHost
	}
	return host
}

func (s *Server) recordFleetPosture(ctx context.Context, workspaceID string, now time.Time) {
	s.recordFleetPostureWithDebounce(ctx, workspaceID, now, false)
}

func (s *Server) recordFleetPostureDebounced(ctx context.Context, workspaceID string, now time.Time) {
	s.recordFleetPostureWithDebounce(ctx, workspaceID, now, true)
}

func (s *Server) recordFleetPostureWithDebounce(ctx context.Context, workspaceID string, now time.Time, debounce bool) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if debounce {
		s.postureMu.Lock()
		last := s.postureLastAt[workspaceID]
		s.postureMu.Unlock()
		if !last.IsZero() && !now.Before(last) && now.Sub(last) < time.Minute {
			return
		}
	}
	point, err := s.store.GetWorkspacePostureSummary(ctx, workspaceID)
	if err != nil {
		return
	}
	point.RecordedAt = now
	if s.store.RecordPostureHistory(ctx, point) == nil {
		s.postureMu.Lock()
		if s.postureLastAt == nil {
			s.postureLastAt = make(map[string]time.Time)
		}
		if prev := s.postureLastAt[workspaceID]; prev.IsZero() || now.After(prev) {
			s.postureLastAt[workspaceID] = now
		}
		s.postureMu.Unlock()
	}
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
