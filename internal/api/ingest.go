package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (t *trackedOSVQuerier) CanEvaluateQueries() bool {
	if t == nil || t.inner == nil {
		return false
	}
	if client, ok := t.inner.(*analyzer.OSVClient); ok && client.OfflineBundleConfigured() {
		return true
	}
	if checker, ok := t.inner.(analyzer.OSVCapabilityChecker); ok {
		return checker.CanEvaluateQueries()
	}
	return true
}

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
	w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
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
	var confirmEvent models.SecurityLogEvent
	confirm := s.agentTokenConfirmation(p, "heartbeat", &confirmEvent)
	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	now := s.currentTime()
	updated, confirmRes, err := s.store.RecordHostHeartbeatWithTokenConfirm(ctx, p.WorkspaceID, p.HostID, now, req.AgentVersion, req.UptimeSeconds, req.AgentUptimeSeconds, confirm)
	if err == nil && s.overseer != nil {
		s.overseer.ObserveHeartbeatOptionalUptime(p.WorkspaceID, p.HostID, now, req.AgentUptimeSeconds)
	}
	unlockHost()
	if err != nil {
		switch {
		case errors.Is(err, store.ErrHostTokenUnauthorized):
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "host not found")
		case errors.Is(err, store.ErrBusy):
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "database is busy")
		default:
			writeError(w, http.StatusInternalServerError, "unable to update heartbeat")
		}
		return
	}
	s.deliverAgentTokenConfirm(ctx, confirmEvent, confirmRes)
	resp := map[string]any{
		"ok":      true,
		"host_id": p.HostID,
		"status":  string(updated.Status),
	}
	if state, stateErr := s.store.GetHostCaseState(ctx, p.WorkspaceID, p.HostID); stateErr == nil && state != nil && state.EvidenceEpoch != "" {
		resp["evidence_epoch"] = state.EvidenceEpoch
	}
	writeJSON(w, http.StatusOK, resp)
}

type responseStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *responseStatusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseStatusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *responseStatusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type ingestInventoryRefs struct {
	PackagesSHA256          *string `json:"packages_sha256"`
	ContainerPackagesSHA256 *string `json:"container_packages_sha256"`
}

func (s *Server) handleIngestSnapshot(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.handleIngestSnapshotWithRefsMode(w, r, p, false)
}

func (s *Server) handleIngestSnapshotRefs(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.handleIngestSnapshotWithRefsMode(w, r, p, true)
}

func (s *Server) handleIngestSnapshotWithRefsMode(w http.ResponseWriter, r *http.Request, p *auth.Principal, requireRefs bool) {
	rw := &responseStatusWriter{ResponseWriter: w}
	w = rw
	w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
	defer func() {
		if s.metrics == nil {
			return
		}
		status := rw.status
		if status == 0 {
			status = http.StatusOK
		}
		switch {
		case status == http.StatusOK || status == http.StatusAccepted:
			s.metrics.IncSnapshot("accepted")
		case status >= 400 && status < 500:
			s.metrics.IncSnapshot("rejected")
		default:
			s.metrics.IncSnapshot("error")
		}
	}()
	var req struct {
		CollectedAt   time.Time            `json:"collected_at"`
		Facts         models.SnapshotFacts `json:"facts"`
		Tags          map[string]string    `json:"tags"`
		SnapshotMode  string               `json:"snapshot_mode"`
		InventoryHash string               `json:"inventory_hash"`
		InventoryRefs *ingestInventoryRefs `json:"inventory_refs,omitempty"`
	}
	raw, err := readMaybeGzipRaw(w, r, snapshotBodyLimit, snapshotBodyLimit)
	if err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "snapshot payload too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		if !json.Valid(raw) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var fallback snapshotFreshSupplement
		if jerr := json.Unmarshal(raw, &fallback); jerr != nil {
			writeError(w, http.StatusBadRequest, "invalid collector metadata")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var supplement snapshotFreshSupplement
	if err := json.Unmarshal(raw, &supplement); err != nil {
		writeError(w, http.StatusBadRequest, "invalid collector metadata")
		return
	}
	evidenceEpoch := strings.TrimSpace(req.Facts.EvidenceEpoch)
	if evidenceEpoch == "" {
		evidenceEpoch = strings.TrimSpace(supplement.EvidenceEpoch)
	}
	if evidenceEpoch == "" {
		evidenceEpoch = strings.TrimSpace(supplement.Facts.EvidenceEpoch)
	}
	req.Facts.EvidenceEpoch = evidenceEpoch
	if req.InventoryRefs != nil {
		if req.InventoryRefs.PackagesSHA256 != nil {
			if !models.IsValidInventoryDigest(*req.InventoryRefs.PackagesSHA256) {
				writeError(w, http.StatusBadRequest, "invalid inventory_refs.packages_sha256")
				return
			}
			if req.Facts.Packages != nil {
				writeError(w, http.StatusBadRequest, "cannot specify both inline packages and inventory_refs.packages_sha256")
				return
			}
		}
		if req.InventoryRefs.ContainerPackagesSHA256 != nil {
			if !models.IsValidInventoryDigest(*req.InventoryRefs.ContainerPackagesSHA256) {
				writeError(w, http.StatusBadRequest, "invalid inventory_refs.container_packages_sha256")
				return
			}
			if req.Facts.ContainerPackages != nil {
				writeError(w, http.StatusBadRequest, "cannot specify both inline container_packages and inventory_refs.container_packages_sha256")
				return
			}
		}
	}
	if requireRefs && (req.InventoryRefs == nil || (req.InventoryRefs.PackagesSHA256 == nil && req.InventoryRefs.ContainerPackagesSHA256 == nil)) {
		writeError(w, http.StatusBadRequest, "inventory_refs required")
		return
	}
	var resolvedRefs *models.SnapshotInventoryRefs
	if req.InventoryRefs != nil {
		candidate := &models.SnapshotInventoryRefs{}
		if req.InventoryRefs.PackagesSHA256 != nil {
			candidate.PackagesSHA256 = *req.InventoryRefs.PackagesSHA256
		}
		if req.InventoryRefs.ContainerPackagesSHA256 != nil {
			candidate.ContainerPackagesSHA256 = *req.InventoryRefs.ContainerPackagesSHA256
		}
		if !candidate.IsEmpty() {
			resolvedRefs = candidate
		}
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
	if detail, invalid := snapshotEvidenceStructureIssue(models.Snapshot{Facts: req.Facts}); invalid {
		writeError(w, http.StatusBadRequest, detail)
		return
	}

	var confirmEvent models.SecurityLogEvent
	confirm := s.agentTokenConfirmation(p, "snapshot", &confirmEvent)
	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	releaseHostLock := func() {
		if unlockHost != nil {
			fn := unlockHost
			unlockHost = nil
			fn()
		}
	}
	defer releaseHostLock()
	now := s.currentTime()
	if _, err := s.store.ValidateHostAgentToken(ctx, p.WorkspaceID, p.HostID, p.AgentTokenHash, now); err != nil {
		switch {
		case errors.Is(err, store.ErrHostTokenUnauthorized), errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case errors.Is(err, store.ErrBusy):
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "database is busy")
		default:
			writeError(w, http.StatusInternalServerError, "unable to verify host token")
		}
		return
	}

	host, err := s.store.GetHost(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}
	if resolvedRefs != nil {
		var missing []string
		if ref := resolvedRefs.PackagesSHA256; ref != "" {
			pkgs, lookupErr := s.store.GetSnapshotInventoryPackages(ctx, p.WorkspaceID, host.ID, ref)
			if errors.Is(lookupErr, store.ErrNotFound) || errors.Is(lookupErr, store.ErrInventoryBlockCorrupt) {
				missing = append(missing, models.InventoryBlockKindPackages)
			} else if lookupErr != nil {
				writeError(w, http.StatusInternalServerError, "unable to load inventory block")
				return
			} else {
				req.Facts.Packages = pkgs
			}
		}
		if ref := resolvedRefs.ContainerPackagesSHA256; ref != "" {
			cpkgs, lookupErr := s.store.GetSnapshotInventoryContainerPackages(ctx, p.WorkspaceID, host.ID, ref)
			if errors.Is(lookupErr, store.ErrNotFound) || errors.Is(lookupErr, store.ErrInventoryBlockCorrupt) {
				missing = append(missing, models.InventoryBlockKindContainerPackage)
			} else if lookupErr != nil {
				writeError(w, http.StatusInternalServerError, "unable to load inventory block")
				return
			} else {
				req.Facts.ContainerPackages = cpkgs
			}
		}
		if len(missing) > 0 {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":   "referenced inventory block not found",
				"code":    models.ErrorCodeInventoryRefMissing,
				"missing": missing,
			})
			return
		}
	}
	if len(req.Facts.Packages) > 10000 || len(req.Facts.ContainerPackages) > 10000 {
		writeError(w, http.StatusRequestEntityTooLarge, "too many packages in snapshot")
		return
	}
	var inlinePkgs []models.PackageInfo
	if (resolvedRefs == nil || resolvedRefs.PackagesSHA256 == "") && len(req.Facts.Packages) > 0 {
		inlinePkgs = req.Facts.Packages
	}
	var inlineCpkgs []models.ContainerPackageInfo
	if (resolvedRefs == nil || resolvedRefs.ContainerPackagesSHA256 == "") && len(req.Facts.ContainerPackages) > 0 {
		inlineCpkgs = req.Facts.ContainerPackages
	}
	recovery := store.InlineSnapshotRecovery{
		Packages:                      inlinePkgs,
		ContainerPackages:             inlineCpkgs,
		AllowMissingPackages:          req.Facts.CollectorAuthoritative("packages"),
		AllowMissingContainerPackages: req.Facts.CollectorAuthoritative("container_packages"),
	}
	var prev *models.Snapshot
	if len(recovery.Packages) > 0 || len(recovery.ContainerPackages) > 0 || recovery.AllowMissingPackages || recovery.AllowMissingContainerPackages {
		prev, err = s.store.GetLatestSnapshotWithInlineRecovery(ctx, p.WorkspaceID, host.ID, recovery)
	} else {
		prev, err = s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
	}
	if errors.Is(err, store.ErrNotFound) {
		prev = nil
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load previous snapshot")
		return
	}

	carriedForward := preserveNonAuthoritativeFacts(&req.Facts, prev, now)

	isAsync := r.URL.Query().Get("async") == "1" || strings.EqualFold(r.URL.Query().Get("async"), "true")

	collectedAtPresent := !req.CollectedAt.IsZero()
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
	if detail, invalid := snapshotEvidenceStructureIssue(snap); invalid {
		writeError(w, http.StatusBadRequest, detail)
		return
	}
	refs, err := snapshotInventoryRefsResponse(snap.Facts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to encode inventory refs")
		return
	}
	if s.metrics != nil {
		for name, rep := range req.Facts.CollectorReports {
			s.metrics.IncCollectorReport(name, strings.ToLower(strings.TrimSpace(rep.Status)))
		}
	}
	collectorsJSON, err := marshalSnapshotFreshCollectors(buildSnapshotFreshCollectors(req.Facts, supplement, carriedForward))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to encode collector metadata")
		return
	}
	if len(collectorsJSON) > 16384 || !json.Valid([]byte(collectorsJSON)) {
		writeError(w, http.StatusBadRequest, "invalid collector metadata")
		return
	}
	evidenceMeta := &models.SnapshotEvidenceMeta{
		WorkspaceID:        p.WorkspaceID,
		HostID:             host.ID,
		EvidenceEpoch:      evidenceEpoch,
		CollectorsJSON:     collectorsJSON,
		CollectedAtPresent: collectedAtPresent,
		CreatedMs:          now.UnixMilli(),
	}
	applyHostMetadata(host, req.Facts.Host)

	var (
		drift               []models.DriftEvent
		fimFindings         []models.Finding
		analysisFIMFindings []models.Finding
		fimLogs             []models.SecurityLogEvent
	)
	if prev != nil {
		drift = analyzer.ComputeDrift(p.WorkspaceID, *host, *prev, snap)
		allFIMFindings, _, logs := analyzer.EvaluateFIMWithOptions(p.WorkspaceID, *host, snap, prev, nil, snap.CreatedAt, carriedForward)
		fimLogs = logs
		analysisFIMFindings = allFIMFindings
		fimFindings = analyzer.FilterAuthoritativePreAcceptFIMFindings(allFIMFindings, snap.Facts, snap.CreatedAt, carriedForward)
	}
	updatedHost, ok := s.acceptIngestSnapshot(
		w, ctx, p, host, snap, drift, fimFindings, fimLogs, evidenceMeta,
		isAsync, !carriedForward["runtime"], confirm, &confirmEvent, releaseHostLock,
	)
	if !ok {
		return
	}
	if isAsync {
		s.wakeAnalysisWorkers()
		s.updateAnalysisQueueMetric(ctx)
		resp := map[string]any{
			"status":          "accepted",
			"snapshot_id":     snap.ID,
			"host_id":         host.ID,
			"host_revision":   updatedHost.Revision,
			"analysis_status": analysisStatusPending,
		}
		if refs != nil {
			resp["inventory_refs"] = refs
		}
		writeJSON(w, http.StatusAccepted, resp)
		return
	}

	analysisStart := time.Now()
	defer func() {
		if s.metrics != nil {
			s.metrics.ObserveSnapshotAnalysis(time.Since(analysisStart))
		}
	}()
	analysis, err := s.analyzeSnapshot(ctx, p.WorkspaceID, *updatedHost, snap, prev, analysisFIMFindings, now, false, carriedForward, nil)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		switch snapshotAnalysisLoadStage(err) {
		case snapshotLoadPolicy:
			writeError(w, http.StatusInternalServerError, "unable to load policy")
		case snapshotLoadSuppressions:
			writeError(w, http.StatusInternalServerError, "unable to load suppressions")
		case snapshotLoadFindings:
			writeError(w, http.StatusInternalServerError, "unable to load findings")
		default:
			writeError(w, http.StatusInternalServerError, "unable to analyze snapshot")
		}
		return
	}

	var (
		persisted     []models.Finding
		committedHost *models.Host
		commitNow     time.Time
		commitHost    = *updatedHost
	)
	for attempt := 0; attempt < 4; attempt++ {
		commitNow = s.currentTime()
		if !analysis.nextEvidenceExp.IsZero() && commitNow.After(analysis.nextEvidenceExp) {
			latestHost, lerr := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
			if lerr != nil {
				err = lerr
				break
			}
			if latestHost.Revision != updatedHost.Revision {
				err = store.ErrStaleRevision
				break
			}
			commitHost = *latestHost
			var aerr error
			analysis, aerr = s.analyzeSnapshot(ctx, p.WorkspaceID, commitHost, snap, prev, analysisFIMFindings, s.currentTime(), false, carriedForward, nil)
			if aerr != nil {
				err = aerr
				break
			}
			if attempt < 3 {
				continue
			}
			commitNow = s.currentTime()
		}
		if !analysis.minSupExp.IsZero() && !commitNow.Before(analysis.minSupExp) {
			if _, rerr := s.reconcileSnapshotAnalysis(ctx, p.WorkspaceID, commitHost, snap, prev, analysisFIMFindings, false, carriedForward, analysis); rerr != nil {
				if errors.Is(rerr, store.ErrAnalysisGenerationChanged) && attempt < 3 {
					latestHost, lerr := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
					if lerr != nil {
						err = lerr
						break
					}
					if latestHost.Revision != updatedHost.Revision {
						err = store.ErrStaleRevision
						break
					}
					commitHost = *latestHost
					var aerr error
					analysis, aerr = s.analyzeSnapshot(ctx, p.WorkspaceID, commitHost, snap, prev, analysisFIMFindings, s.currentTime(), false, carriedForward, nil)
					if aerr != nil {
						err = aerr
						break
					}
					continue
				}
				err = rerr
				break
			}
			commitNow = s.currentTime()
			if !analysis.nextEvidenceExp.IsZero() && commitNow.After(analysis.nextEvidenceExp) {
				latestHost, lerr := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
				if lerr != nil {
					err = lerr
					break
				}
				if latestHost.Revision != updatedHost.Revision {
					err = store.ErrStaleRevision
					break
				}
				commitHost = *latestHost
				var aerr error
				analysis, aerr = s.analyzeSnapshot(ctx, p.WorkspaceID, commitHost, snap, prev, analysisFIMFindings, s.currentTime(), false, carriedForward, nil)
				if aerr != nil {
					err = aerr
					break
				}
				if attempt < 3 {
					continue
				}
				commitNow = s.currentTime()
			}
		}
		persisted, committedHost, err = s.store.CommitHostAnalysisWithEvidence(ctx, p.WorkspaceID, host.ID, updatedHost.Revision, models.OriginSnapshot, snap.ID, analysis.osvFailed, analysis.osvRecorded, analysis.res.Findings, nil, commitNow, store.CommitAnalysisOptions{
			ResolvedEvidencePatches:      analysis.res.ResolvedEvidencePatches,
			KnownActiveSuppressionFPs:    analysis.knownSupFPs,
			KnownActiveRiskAcceptanceIDs: analysis.knownRA,
			EnforceSuppressionParity:     true,
			ExpectedCaseGeneration:       analysis.caseGen,
			EvidenceExpiry:               analysis.nextEvidenceExp,
			Now:                          s.currentTime,
		})
		if (errors.Is(err, store.ErrAnalysisGenerationChanged) || errors.Is(err, store.ErrEvidenceExpired)) && attempt < 3 {
			latestHost, lerr := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
			if lerr != nil {
				err = lerr
				break
			}
			if latestHost.Revision != updatedHost.Revision {
				err = store.ErrStaleRevision
				break
			}
			commitHost = *latestHost
			var aerr error
			analysis, aerr = s.analyzeSnapshot(ctx, p.WorkspaceID, commitHost, snap, prev, analysisFIMFindings, s.currentTime(), false, carriedForward, nil)
			if aerr != nil {
				err = aerr
				break
			}
			continue
		}
		if !errors.Is(err, store.ErrSuppressionStateChanged) || attempt == 3 {
			break
		}
		retryNow := s.currentTime()
		if !analysis.nextEvidenceExp.IsZero() && retryNow.After(analysis.nextEvidenceExp) {
			latestHost, lerr := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
			if lerr != nil {
				err = lerr
				break
			}
			if latestHost.Revision != updatedHost.Revision {
				err = store.ErrStaleRevision
				break
			}
			commitHost = *latestHost
			var aerr error
			analysis, aerr = s.analyzeSnapshot(ctx, p.WorkspaceID, commitHost, snap, prev, analysisFIMFindings, retryNow, false, carriedForward, nil)
			if aerr != nil {
				err = aerr
				break
			}
			continue
		}
		if _, rerr := s.reconcileSnapshotAnalysis(ctx, p.WorkspaceID, commitHost, snap, prev, analysisFIMFindings, false, carriedForward, analysis); rerr != nil {
			if errors.Is(rerr, store.ErrAnalysisGenerationChanged) && attempt < 3 {
				latestHost, lerr := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
				if lerr != nil {
					err = lerr
					break
				}
				if latestHost.Revision != updatedHost.Revision {
					err = store.ErrStaleRevision
					break
				}
				commitHost = *latestHost
				var aerr error
				analysis, aerr = s.analyzeSnapshot(ctx, p.WorkspaceID, commitHost, snap, prev, analysisFIMFindings, s.currentTime(), false, carriedForward, nil)
				if aerr != nil {
					err = aerr
					break
				}
				continue
			}
			err = rerr
			break
		}
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		if errors.Is(err, store.ErrStaleRevision) {
			latest, loadErr := s.store.GetHost(ctx, p.WorkspaceID, host.ID)
			if loadErr != nil {
				writeError(w, http.StatusInternalServerError, "unable to load host")
				return
			}
			resp := map[string]any{
				"snapshot_id":    snap.ID,
				"host_id":        host.ID,
				"host_revision":  latest.Revision,
				"posture_score":  latest.PostureScore,
				"finding_counts": latest.FindingCounts,
				"drift_count":    len(drift),
			}
			if refs != nil {
				resp["inventory_refs"] = refs
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to save findings")
		return
	}
	if s.logStore != nil && len(analysis.res.FIMLogEvents) > 0 {
		if err := s.logStore.Append(ctx, p.WorkspaceID, analysis.res.FIMLogEvents); err != nil {
			log.Printf("api: append FIM log events: %v", err)
		}
	}
	committedHost = s.autoResolveStaleSSHBruteforce(ctx, p.WorkspaceID, committedHost, snap, commitNow)
	s.afterFindingsPersisted(ctx, p.WorkspaceID, committedHost, persisted, false)

	resp := map[string]any{
		"snapshot_id":    snap.ID,
		"host_id":        host.ID,
		"host_revision":  committedHost.Revision,
		"posture_score":  committedHost.PostureScore,
		"finding_counts": committedHost.FindingCounts,
		"drift_count":    len(drift),
	}
	if refs != nil {
		resp["inventory_refs"] = refs
	}
	writeJSON(w, http.StatusOK, resp)
}

func snapshotInventoryRefsResponse(facts models.SnapshotFacts) (*models.SnapshotInventoryRefs, error) {
	_, pkgDigest, err := models.CanonicalPackagesJSON(facts.Packages)
	if err != nil {
		return nil, err
	}
	_, cpkgDigest, err := models.CanonicalContainerPackagesJSON(facts.ContainerPackages)
	if err != nil {
		return nil, err
	}
	if pkgDigest == "" && cpkgDigest == "" {
		return nil, nil
	}
	return &models.SnapshotInventoryRefs{
		PackagesSHA256:          pkgDigest,
		ContainerPackagesSHA256: cpkgDigest,
	}, nil
}

type snapshotAnalysis struct {
	res             analyzer.AnalysisResult
	rawRes          analyzer.AnalysisResult
	osvFailed       bool
	osvRecorded     bool
	knownSupFPs     map[string]struct{}
	knownRA         map[string]struct{}
	minSupExp       time.Time
	nextEvidenceExp time.Time
	caseGen         *int64
}

func cloneAnalysisResultForReconcile(src analyzer.AnalysisResult) analyzer.AnalysisResult {
	out := src
	if len(src.Findings) > 0 {
		out.Findings = make([]models.Finding, len(src.Findings))
		for i, f := range src.Findings {
			fc := f
			if f.Evidence != nil {
				ev := make(map[string]any, len(f.Evidence))
				for k, v := range f.Evidence {
					ev[k] = v
				}
				fc.Evidence = ev
			}
			if len(f.CVEIDs) > 0 {
				fc.CVEIDs = append([]string(nil), f.CVEIDs...)
			}
			if len(f.ToxicFactors) > 0 {
				fc.ToxicFactors = append([]string(nil), f.ToxicFactors...)
			}
			if len(f.Controls) > 0 {
				fc.Controls = append([]string(nil), f.Controls...)
			}
			out.Findings[i] = fc
		}
	}
	out.ResolvedEvidencePatches = nil
	return out
}

type snapshotLoadStage int

const (
	snapshotLoadNone snapshotLoadStage = iota
	snapshotLoadPolicy
	snapshotLoadSuppressions
	snapshotLoadFindings
)

type snapshotAnalysisError struct {
	stage snapshotLoadStage
	err   error
}

func (e *snapshotAnalysisError) Error() string { return e.err.Error() }
func (e *snapshotAnalysisError) Unwrap() error { return e.err }

func snapshotAnalysisLoadStage(err error) snapshotLoadStage {
	var loadErr *snapshotAnalysisError
	if errors.As(err, &loadErr) {
		return loadErr.stage
	}
	return snapshotLoadNone
}

var errSnapshotAnalysisAborted = errors.New("snapshot analysis aborted")

// acceptIngestSnapshot persists the snapshot, logs FIM events, then releases the host lock before audit delivery.
func (s *Server) acceptIngestSnapshot(
	w http.ResponseWriter,
	ctx context.Context,
	p *auth.Principal,
	host *models.Host,
	snap models.Snapshot,
	drift []models.DriftEvent,
	fimFindings []models.Finding,
	fimLogs []models.SecurityLogEvent,
	evidenceMeta *models.SnapshotEvidenceMeta,
	isAsync bool,
	observeRuntime bool,
	confirm store.AgentTokenConfirmation,
	confirmEvent *models.SecurityLogEvent,
	unlockHost func(),
) (*models.Host, bool) {
	if isAsync && s.bgCtx.Err() != nil {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "analysis queue unavailable, retry later")
		return nil, false
	}
	var (
		updatedHost *models.Host
		confirmRes  *store.AgentTokenConfirmResult
		err         error
	)
	var opt store.CommitAnalysisOptions
	if len(drift) > 0 || len(fimFindings) > 0 {
		opt.EvidenceExpiry = earliestSnapshotEvidenceExpiry(&snap, snap.CreatedAt)
		opt.Now = s.currentTime
	}
	var baseURL string
	var maxPending int
	if isAsync {
		baseURL, maxPending = s.configuredBaseURL(), s.asyncMaxPending
	}
	updatedHost, _, confirmRes, err = s.store.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, p.WorkspaceID, *host, snap, drift, fimFindings, evidenceMeta, isAsync, baseURL, maxPending, confirm, opt)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrEvidenceExpired):
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "snapshot evidence expired, collect a fresh snapshot")
		case errors.Is(err, store.ErrHostTokenUnauthorized):
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case errors.Is(err, store.ErrBusy):
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "database is busy")
		case isAsync && errors.Is(err, store.ErrQueueFull):
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusServiceUnavailable, "analysis queue full, retry later")
		case isTagLimitOrValidationError(err):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "unable to save snapshot")
		}
		return nil, false
	}
	if s.logStore != nil && len(fimLogs) > 0 {
		if err := s.logStore.Append(ctx, p.WorkspaceID, fimLogs); err != nil {
			log.Printf("api: append FIM log events: %v", err)
		}
	}
	if observeRuntime && s.overseer != nil {
		observedAt := snap.CollectedAt
		if observedAt.IsZero() || (!snap.CreatedAt.IsZero() && observedAt.After(snap.CreatedAt)) {
			observedAt = snap.CreatedAt
		}
		s.overseer.ObserveSnapshotWithRawCollectedAt(p.WorkspaceID, host.ID, observedAt, snap.CollectedAt, 0, snap.Facts.RuntimeSensor)
	}
	unlockHost()
	s.deliverAgentTokenConfirm(ctx, *confirmEvent, confirmRes)
	return updatedHost, true
}

// analyzeSnapshot loads policy, suppressions, and unresolved findings, then analyzes snap.
func (s *Server) analyzeSnapshot(
	ctx context.Context,
	workspaceID string,
	host models.Host,
	snap models.Snapshot,
	prev *models.Snapshot,
	fimFindings []models.Finding,
	now time.Time,
	carryForwardAll bool,
	carried map[string]bool,
	aborted func() bool,
) (*snapshotAnalysis, error) {
	policy, err := s.loadWorkspacePolicy(ctx, workspaceID)
	if err != nil {
		return nil, &snapshotAnalysisError{stage: snapshotLoadPolicy, err: err}
	}
	caseState, err := s.store.GetHostCaseState(ctx, workspaceID, host.ID)
	if err != nil {
		return nil, err
	}
	caseGen := caseState.CaseGeneration
	suppressions, err := s.store.ListSuppressions(ctx, workspaceID)
	if err != nil {
		return nil, &snapshotAnalysisError{stage: snapshotLoadSuppressions, err: err}
	}
	existing, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: host.ID, ExcludeStatus: models.FindingStatusResolved})
	if err != nil {
		return nil, &snapshotAnalysisError{stage: snapshotLoadFindings, err: err}
	}
	openByFP := make(map[string]models.Finding, len(existing))
	unresolvedByFP := make(map[string]models.Finding, len(existing))
	for _, f := range existing {
		switch f.Status {
		case models.FindingStatusOpen:
			openByFP[f.Fingerprint] = f
			unresolvedByFP[f.Fingerprint] = f
		case models.FindingStatusSuppressed:
			unresolvedByFP[f.Fingerprint] = f
		}
	}
	var suppressedHistory map[string]models.Finding
	supIdx, err := s.loadActiveSuppressionIndex(ctx, workspaceID, host.ID, suppressions, now)
	if err != nil {
		return nil, &snapshotAnalysisError{stage: snapshotLoadSuppressions, err: err}
	}
	if missingFPs := supIdx.missingForHost(host.ID, unresolvedByFP); len(missingFPs) > 0 {
		resolved, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{
			HostID:       host.ID,
			Status:       models.FindingStatusResolved,
			Fingerprints: missingFPs,
		})
		if err != nil {
			return nil, &snapshotAnalysisError{stage: snapshotLoadFindings, err: err}
		}
		for _, f := range resolved {
			if f.RuleID != analyzer.RuleCVEPackage && f.RuleID != analyzer.RuleToxicPublicService {
				continue
			}
			if suppressedHistory == nil {
				suppressedHistory = make(map[string]models.Finding, len(resolved))
			}
			suppressedHistory[f.Fingerprint] = f
		}
	}

	ingestNow := snap.CreatedAt
	if ingestNow.IsZero() {
		ingestNow = now
	}
	ctxWithOSV, osvAttempt := withOSVAttemptTracker(ctx)
	rawRes := s.analyzer.AnalyzeWithOptions(ctxWithOSV, workspaceID, host, snap, prev, *policy, suppressions, analyzer.AnalyzeOptions{
		SkipAttackSurface:  true,
		SkipDrift:          true,
		SkipFIM:            prev != nil,
		ReferenceNow:       now,
		IngestReferenceNow: ingestNow,
		CarriedCollectors:  carried,
	})
	hasPackages := len(snap.Facts.Packages) > 0 || len(snap.Facts.ContainerPackages) > 0
	osvFailed := rawRes.OSVFailed || osvAttempt.failed.Load()
	osvRecorded := s.osvOutcomeRecorded(policy, osvAttempt, hasPackages)
	if ctx.Err() == nil && (aborted == nil || !aborted()) && !s.airgapMode && policy.EnableOSV && osvFailed {
		s.recordAdvisoryOutcome(now, "OSV lookup failed")
	}
	if aborted != nil && aborted() {
		return nil, errSnapshotAnalysisAborted
	}
	analysis := &snapshotAnalysis{
		rawRes:          rawRes,
		osvFailed:       osvFailed,
		osvRecorded:     osvRecorded,
		nextEvidenceExp: earliestSnapshotEvidenceExpiry(&snap, now),
		caseGen:         &caseGen,
	}
	if err := s.reconcileSnapshotAnalysisWithLoaded(ctx, workspaceID, host, snap, prev, fimFindings, now, carryForwardAll, carried, analysis, suppressions, openByFP, unresolvedByFP, supIdx, suppressedHistory); err != nil {
		return nil, err
	}
	return analysis, nil
}

func (s *Server) reconcileSnapshotAnalysis(
	ctx context.Context,
	workspaceID string,
	host models.Host,
	snap models.Snapshot,
	prev *models.Snapshot,
	fimFindings []models.Finding,
	carryForwardAll bool,
	carried map[string]bool,
	analysis *snapshotAnalysis,
) (time.Time, error) {
	caseState, err := s.store.GetHostCaseState(ctx, workspaceID, host.ID)
	if err != nil {
		return time.Time{}, err
	}
	if analysis.caseGen != nil && caseState.CaseGeneration != *analysis.caseGen {
		return time.Time{}, store.ErrAnalysisGenerationChanged
	}
	suppressions, err := s.store.ListSuppressions(ctx, workspaceID)
	if err != nil {
		return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadSuppressions, err: err}
	}
	existing, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: host.ID, ExcludeStatus: models.FindingStatusResolved})
	if err != nil {
		return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadFindings, err: err}
	}
	openByFP := make(map[string]models.Finding, len(existing))
	unresolvedByFP := make(map[string]models.Finding, len(existing))
	for _, f := range existing {
		switch f.Status {
		case models.FindingStatusOpen:
			openByFP[f.Fingerprint] = f
			unresolvedByFP[f.Fingerprint] = f
		case models.FindingStatusSuppressed:
			unresolvedByFP[f.Fingerprint] = f
		}
	}
	loadNow := s.currentTime()
	var suppressedHistory map[string]models.Finding
	supIdx, err := s.loadActiveSuppressionIndex(ctx, workspaceID, host.ID, suppressions, loadNow)
	if err != nil {
		return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadSuppressions, err: err}
	}
	if missingFPs := supIdx.missingForHost(host.ID, unresolvedByFP); len(missingFPs) > 0 {
		resolved, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{
			HostID:       host.ID,
			Status:       models.FindingStatusResolved,
			Fingerprints: missingFPs,
		})
		if err != nil {
			return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadFindings, err: err}
		}
		for _, f := range resolved {
			if f.RuleID != analyzer.RuleCVEPackage && f.RuleID != analyzer.RuleToxicPublicService {
				continue
			}
			if suppressedHistory == nil {
				suppressedHistory = make(map[string]models.Finding, len(resolved))
			}
			suppressedHistory[f.Fingerprint] = f
		}
	}
	knownSnaps := map[string]legacySnapshotInventory{
		snap.ID: {packages: snap.Facts.Packages, distro: snap.Facts.Host.Distro, distroVersion: snap.Facts.Host.DistroVersion},
	}
	if prev != nil {
		knownSnaps[prev.ID] = legacySnapshotInventory{packages: prev.Facts.Packages, distro: prev.Facts.Host.Distro, distroVersion: prev.Facts.Host.DistroVersion}
	}
	snapPackages, snapDistroVers, err := s.loadLegacyFindingSnapshotPackages(ctx, workspaceID, knownSnaps, unresolvedByFP, suppressedHistory)
	if err != nil {
		return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadFindings, err: err}
	}
	attemptNow := s.currentTime()
	if minExp := supIdx.earliestExpiryForHost(host.ID); !minExp.IsZero() && !attemptNow.Before(minExp) {
		suppressions, err = s.store.ListSuppressions(ctx, workspaceID)
		if err != nil {
			return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadSuppressions, err: err}
		}
		supIdx, err = s.loadActiveSuppressionIndex(ctx, workspaceID, host.ID, suppressions, attemptNow)
		if err != nil {
			return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadSuppressions, err: err}
		}
		if len(suppressedHistory) > 0 {
			activeFPs := supIdx.allForHost(host.ID)
			for fp := range suppressedHistory {
				if _, ok := activeFPs[fp]; !ok {
					delete(suppressedHistory, fp)
				}
			}
		}
		if missingFPs := supIdx.missingForHost(host.ID, unresolvedByFP); len(missingFPs) > 0 {
			var newMissing []string
			for _, fp := range missingFPs {
				if _, already := suppressedHistory[fp]; !already {
					newMissing = append(newMissing, fp)
				}
			}
			if len(newMissing) > 0 {
				resolved, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{
					HostID:       host.ID,
					Status:       models.FindingStatusResolved,
					Fingerprints: newMissing,
				})
				if err != nil {
					return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadFindings, err: err}
				}
				var newlyLoaded map[string]models.Finding
				for _, f := range resolved {
					if f.RuleID != analyzer.RuleCVEPackage && f.RuleID != analyzer.RuleToxicPublicService {
						continue
					}
					if suppressedHistory == nil {
						suppressedHistory = make(map[string]models.Finding, len(resolved))
					}
					if newlyLoaded == nil {
						newlyLoaded = make(map[string]models.Finding, len(resolved))
					}
					suppressedHistory[f.Fingerprint] = f
					newlyLoaded[f.Fingerprint] = f
				}
				if len(newlyLoaded) > 0 {
					extraPkgs, extraDistros, err := s.loadLegacyFindingSnapshotPackages(ctx, workspaceID, knownSnaps, newlyLoaded)
					if err != nil {
						return time.Time{}, &snapshotAnalysisError{stage: snapshotLoadFindings, err: err}
					}
					for sid, pkgs := range extraPkgs {
						if snapPackages == nil {
							snapPackages = make(map[string][]models.PackageInfo, len(extraPkgs))
						}
						snapPackages[sid] = pkgs
					}
					for sid, dv := range extraDistros {
						if snapDistroVers == nil {
							snapDistroVers = make(map[string]string, len(extraDistros))
						}
						snapDistroVers[sid] = dv
					}
				}
			}
		}
	}
	if err := s.reconcileSnapshotAnalysisWithSnapshots(ctx, workspaceID, host, snap, prev, fimFindings, attemptNow, carryForwardAll, carried, analysis, suppressions, openByFP, unresolvedByFP, supIdx, suppressedHistory, snapPackages, snapDistroVers, legacySnapshotDistros(knownSnaps)); err != nil {
		return time.Time{}, err
	}
	return attemptNow, nil
}

func (s *Server) reconcileSnapshotAnalysisWithLoaded(
	ctx context.Context,
	workspaceID string,
	host models.Host,
	snap models.Snapshot,
	prev *models.Snapshot,
	fimFindings []models.Finding,
	now time.Time,
	carryForwardAll bool,
	carried map[string]bool,
	analysis *snapshotAnalysis,
	suppressions []models.Suppression,
	openByFP map[string]models.Finding,
	unresolvedByFP map[string]models.Finding,
	supIdx activeSuppressionIndex,
	suppressedHistory map[string]models.Finding,
) error {
	knownSnaps := map[string]legacySnapshotInventory{
		snap.ID: {packages: snap.Facts.Packages, distro: snap.Facts.Host.Distro, distroVersion: snap.Facts.Host.DistroVersion},
	}
	if prev != nil {
		knownSnaps[prev.ID] = legacySnapshotInventory{packages: prev.Facts.Packages, distro: prev.Facts.Host.Distro, distroVersion: prev.Facts.Host.DistroVersion}
	}
	snapPackages, snapDistroVers, err := s.loadLegacyFindingSnapshotPackages(ctx, workspaceID, knownSnaps, unresolvedByFP, suppressedHistory)
	if err != nil {
		return &snapshotAnalysisError{stage: snapshotLoadFindings, err: err}
	}
	return s.reconcileSnapshotAnalysisWithSnapshots(ctx, workspaceID, host, snap, prev, fimFindings, now, carryForwardAll, carried, analysis, suppressions, openByFP, unresolvedByFP, supIdx, suppressedHistory, snapPackages, snapDistroVers, legacySnapshotDistros(knownSnaps))
}

func (s *Server) reconcileSnapshotAnalysisWithSnapshots(
	ctx context.Context,
	workspaceID string,
	host models.Host,
	snap models.Snapshot,
	prev *models.Snapshot,
	fimFindings []models.Finding,
	now time.Time,
	carryForwardAll bool,
	carried map[string]bool,
	analysis *snapshotAnalysis,
	suppressions []models.Suppression,
	openByFP map[string]models.Finding,
	unresolvedByFP map[string]models.Finding,
	supIdx activeSuppressionIndex,
	suppressedHistory map[string]models.Finding,
	snapPackages map[string][]models.PackageInfo,
	snapDistroVers, snapDistros map[string]string,
) error {
	ingestNow := snap.CreatedAt
	if ingestNow.IsZero() {
		ingestNow = now
	}
	res := cloneAnalysisResultForReconcile(analysis.rawRes)
	s.stampLocalAdvisoryEvidence(res.Findings)
	if prev != nil && len(fimFindings) > 0 {
		if now.Equal(ingestNow) {
			fimFindings = append([]models.Finding(nil), fimFindings...)
		} else {
			fimFindings, _, _ = analyzer.EvaluateFIMWithOptions(workspaceID, host, snap, prev, nil, now, carried)
		}
		analyzer.ApplySuppressions(fimFindings, host.ID, suppressions, now)
		res.Findings = append(res.Findings, fimFindings...)
	}
	var prevPackages []models.PackageInfo
	prevSnapID := ""
	prevDistroVer := ""
	if prev != nil {
		prevPackages = prev.Facts.Packages
		prevSnapID = prev.ID
		prevDistroVer = prev.Facts.Host.DistroVersion
	}
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&res, snap.Facts, unresolvedByFP, analyzer.CarryForwardOptions{
		Host:                   host,
		IncludeFIMTransition:   carryForwardAll,
		OSVFailed:              analysis.osvFailed,
		OSVEvaluated:           res.OSVEvaluated,
		OSVUnavailable:         res.OSVUnavailable,
		KernelQuerySucceeded:   res.KernelQuerySucceeded,
		ReferenceNow:           now,
		IngestReferenceNow:     ingestNow,
		CheckFreshness:         snapshotRequiresEvidenceAuthority(snap.Facts),
		CarriedCollectors:      carried,
		Suppressions:           suppressions,
		ApplySuppressions:      true,
		SuppressionNow:         now,
		SuppressedHistory:      suppressedHistory,
		PreviousPackages:       prevPackages,
		PreviousSnapshotID:     prevSnapID,
		PreviousDistroVersion:  prevDistroVer,
		SnapshotPackages:       snapPackages,
		SnapshotDistroVersions: snapDistroVers,
		SnapshotDistros:        snapDistros,
	})
	s.stampLocalAdvisoryEvidence(res.Findings)
	preservePriorAdvisoryEvidence(res.Findings, openByFP)
	analysis.res = res
	analysis.knownSupFPs = supIdx.allForHost(host.ID)
	analysis.knownRA = supIdx.allRiskAcceptanceIDsForHost(host.ID)
	analysis.minSupExp = supIdx.earliestExpiryForHost(host.ID)
	return nil
}

func legacySnapshotDistros(known map[string]legacySnapshotInventory) map[string]string {
	distros := make(map[string]string, len(known))
	for id, inv := range known {
		distros[id] = inv.distro
	}
	return distros
}

type legacySnapshotInventory struct {
	packages      []models.PackageInfo
	distro        string
	distroVersion string
}

func legacyFindingEvidenceSnapshotID(f models.Finding) string {
	if !analyzer.FindingNeedsReleaseSnapshot(f) {
		return ""
	}
	if s, _ := f.Evidence["evidence_snapshot_id"].(string); strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(f.SnapshotID)
}

func (s *Server) loadLegacyFindingSnapshotPackages(ctx context.Context, workspaceID string, known map[string]legacySnapshotInventory, maps ...map[string]models.Finding) (map[string][]models.PackageInfo, map[string]string, error) {
	var out map[string][]models.PackageInfo
	var outDistro map[string]string
	var seen map[string]struct{}
	for _, fm := range maps {
		for _, f := range fm {
			snapID := legacyFindingEvidenceSnapshotID(f)
			if snapID == "" {
				continue
			}
			if _, ok := seen[snapID]; ok {
				continue
			}
			if seen == nil {
				seen = make(map[string]struct{})
			}
			seen[snapID] = struct{}{}
			if known != nil {
				if inv, ok := known[snapID]; ok {
					if out == nil {
						out = make(map[string][]models.PackageInfo)
						outDistro = make(map[string]string)
					}
					out[snapID] = inv.packages
					outDistro[snapID] = inv.distroVersion
					continue
				}
			}
			snap, err := s.store.GetSnapshot(ctx, workspaceID, snapID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			if out == nil {
				out = make(map[string][]models.PackageInfo)
				outDistro = make(map[string]string)
			}
			out[snapID] = snap.Facts.Packages
			outDistro[snapID] = snap.Facts.Host.DistroVersion
			if known != nil {
				known[snapID] = legacySnapshotInventory{packages: snap.Facts.Packages, distro: snap.Facts.Host.Distro, distroVersion: snap.Facts.Host.DistroVersion}
			}
		}
	}
	return out, outDistro, nil
}

type activeSuppressionIndex struct {
	wildcard     []string
	byHost       map[string][]string
	wildcardRA   []string
	raByHost     map[string][]string
	minExp       time.Time
	minExpByHost map[string]time.Time
}

func (s *Server) loadActiveSuppressionIndex(ctx context.Context, workspaceID, scopeHostID string, suppressions []models.Suppression, now time.Time) (activeSuppressionIndex, error) {
	var idx activeSuppressionIndex
	var wildSeen map[string]struct{}
	var hostSeen map[string]map[string]struct{}
	var wildRASeen map[string]struct{}
	var hostRASeen map[string]map[string]struct{}
	noteExp := func(hostID string, exp time.Time) {
		if exp.IsZero() {
			return
		}
		hostID = strings.TrimSpace(hostID)
		if hostID == "" {
			if idx.minExp.IsZero() || exp.Before(idx.minExp) {
				idx.minExp = exp
			}
			return
		}
		if idx.minExpByHost == nil {
			idx.minExpByHost = make(map[string]time.Time)
		}
		if cur, ok := idx.minExpByHost[hostID]; !ok || exp.Before(cur) {
			idx.minExpByHost[hostID] = exp
		}
	}
	add := func(hostID, fp string) {
		fp = strings.TrimSpace(fp)
		if fp == "" {
			return
		}
		hostID = strings.TrimSpace(hostID)
		if hostID == "" {
			if wildSeen == nil {
				wildSeen = make(map[string]struct{})
			}
			if _, dup := wildSeen[fp]; dup {
				return
			}
			wildSeen[fp] = struct{}{}
			idx.wildcard = append(idx.wildcard, fp)
			return
		}
		if hostSeen == nil {
			hostSeen = make(map[string]map[string]struct{})
			idx.byHost = make(map[string][]string)
		}
		seen := hostSeen[hostID]
		if seen == nil {
			seen = make(map[string]struct{}, 1)
			hostSeen[hostID] = seen
		}
		if _, dup := seen[fp]; dup {
			return
		}
		seen[fp] = struct{}{}
		idx.byHost[hostID] = append(idx.byHost[hostID], fp)
	}
	addRA := func(hostID, raID string) {
		raID = strings.TrimSpace(raID)
		if raID == "" {
			return
		}
		hostID = strings.TrimSpace(hostID)
		if hostID == "" {
			if wildRASeen == nil {
				wildRASeen = make(map[string]struct{})
			}
			if _, dup := wildRASeen[raID]; dup {
				return
			}
			wildRASeen[raID] = struct{}{}
			idx.wildcardRA = append(idx.wildcardRA, raID)
			return
		}
		if hostRASeen == nil {
			hostRASeen = make(map[string]map[string]struct{})
			idx.raByHost = make(map[string][]string)
		}
		seen := hostRASeen[hostID]
		if seen == nil {
			seen = make(map[string]struct{}, 1)
			hostRASeen[hostID] = seen
		}
		if _, dup := seen[raID]; dup {
			return
		}
		seen[raID] = struct{}{}
		idx.raByHost[hostID] = append(idx.raByHost[hostID], raID)
	}
	for _, sup := range suppressions {
		if sup.ExpiresAt != nil && !sup.ExpiresAt.After(now) {
			continue
		}
		if scopeHostID != "" && sup.HostID != "" && sup.HostID != scopeHostID {
			continue
		}
		if sup.ExpiresAt != nil {
			noteExp(sup.HostID, *sup.ExpiresAt)
		}
		add(sup.HostID, sup.Fingerprint)
	}
	activeRA, err := s.store.ListActiveRiskAcceptanceFingerprints(ctx, workspaceID, scopeHostID, now)
	if err != nil {
		return activeSuppressionIndex{}, err
	}
	var lookupFindingIDs []string
	type findingTargetHost struct {
		findingID string
		hostID    string
	}
	var findingTargets []findingTargetHost
	for _, cov := range activeRA {
		accHost := strings.TrimSpace(cov.AccHostID)
		covHost := strings.TrimSpace(cov.CovHostID)
		if accHost != "" && covHost != "" && accHost != covHost {
			continue
		}
		effHost := accHost
		if effHost == "" {
			effHost = covHost
		}
		noteExp(effHost, cov.ExpiresAt)
		addRA(effHost, cov.AcceptanceID)
		fp := strings.TrimSpace(cov.Fingerprint)
		if fp == "" {
			tv := strings.TrimSpace(cov.TargetValue)
			if strings.EqualFold(strings.TrimSpace(string(cov.TargetType)), string(models.RiskAcceptanceTargetFingerprint)) {
				fp = tv
			} else if strings.EqualFold(strings.TrimSpace(string(cov.TargetType)), string(models.RiskAcceptanceTargetFinding)) && tv != "" {
				fp = tv
				lookupFindingIDs = append(lookupFindingIDs, tv)
				findingTargets = append(findingTargets, findingTargetHost{findingID: tv, hostID: effHost})
			}
		}
		if fp != "" {
			add(effHost, fp)
		}
	}
	if len(lookupFindingIDs) > 0 {
		found, err := s.store.GetFindingsByIDs(ctx, workspaceID, lookupFindingIDs)
		if err != nil {
			return activeSuppressionIndex{}, err
		}
		for _, ft := range findingTargets {
			if f, ok := found[ft.findingID]; ok && (ft.hostID == "" || ft.hostID == f.HostID) {
				hostID := ft.hostID
				if hostID == "" {
					hostID = f.HostID
				}
				add(hostID, f.Fingerprint)
			}
		}
	}
	return idx, nil
}

func (idx activeSuppressionIndex) earliestExpiryForHost(hostID string) time.Time {
	best := idx.minExp
	if hostExp, ok := idx.minExpByHost[hostID]; ok && !hostExp.IsZero() && (best.IsZero() || hostExp.Before(best)) {
		best = hostExp
	}
	return best
}

func (idx activeSuppressionIndex) allRiskAcceptanceIDsForHost(hostID string) map[string]struct{} {
	hostIDs := idx.raByHost[hostID]
	if len(idx.wildcardRA) == 0 && len(hostIDs) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(idx.wildcardRA)+len(hostIDs))
	for _, id := range idx.wildcardRA {
		out[id] = struct{}{}
	}
	for _, id := range hostIDs {
		out[id] = struct{}{}
	}
	return out
}

func (idx activeSuppressionIndex) allForHost(hostID string) map[string]struct{} {
	hostFPs := idx.byHost[hostID]
	if len(idx.wildcard) == 0 && len(hostFPs) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(idx.wildcard)+len(hostFPs))
	for _, fp := range idx.wildcard {
		out[fp] = struct{}{}
	}
	for _, fp := range hostFPs {
		out[fp] = struct{}{}
	}
	return out
}

func (idx activeSuppressionIndex) missingForHost(hostID string, unresolved map[string]models.Finding) []string {
	hostFPs := idx.byHost[hostID]
	if len(idx.wildcard) == 0 && len(hostFPs) == 0 {
		return nil
	}
	var out []string
	var seen map[string]struct{}
	appendMissing := func(list []string) {
		for _, fp := range list {
			if _, exists := unresolved[fp]; exists {
				continue
			}
			if len(idx.wildcard) > 0 && len(hostFPs) > 0 {
				if seen == nil {
					seen = make(map[string]struct{}, len(idx.wildcard)+len(hostFPs))
				}
				if _, dup := seen[fp]; dup {
					continue
				}
				seen[fp] = struct{}{}
			}
			out = append(out, fp)
		}
	}
	appendMissing(idx.wildcard)
	appendMissing(hostFPs)
	return out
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

func ingestCollectorAuthoritative(facts models.SnapshotFacts, name string, now time.Time) bool {
	if !facts.CollectorAuthoritativeAt(name, now) {
		return false
	}
	if name != "ports" {
		return true
	}
	rep := facts.CollectorReports[name]
	if rep.PortsCompleteFamilies != nil {
		return *rep.PortsCompleteFamilies
	}
	return facts.EvidenceSchemaVersion < models.CurrentEvidenceSchemaVersion && rep.SchemaVersion < models.CurrentEvidenceSchemaVersion && rep.Observation == nil
}

// preserveNonAuthoritativeFacts carries previous inventory forward for collectors that could not verify it.
func preserveNonAuthoritativeFacts(curr *models.SnapshotFacts, prev *models.Snapshot, now time.Time) map[string]bool {
	carried := map[string]bool{}
	if curr == nil || prev == nil {
		return carried
	}
	if !ingestCollectorAuthoritative(*curr, "host", now) {
		hostCopied := false
		copyString := func(dst *string, src string) {
			if *dst == "" && src != "" {
				*dst = src
				hostCopied = true
			}
		}
		copyString(&curr.Host.Hostname, prev.Facts.Host.Hostname)
		copyString(&curr.Host.OS, prev.Facts.Host.OS)
		copyString(&curr.Host.Distro, prev.Facts.Host.Distro)
		copyString(&curr.Host.DistroVersion, prev.Facts.Host.DistroVersion)
		copyString(&curr.Host.Kernel, prev.Facts.Host.Kernel)
		copyString(&curr.Host.Arch, prev.Facts.Host.Arch)
		if curr.Host.UptimeSeconds == 0 && prev.Facts.Host.UptimeSeconds != 0 {
			curr.Host.UptimeSeconds = prev.Facts.Host.UptimeSeconds
			hostCopied = true
		}
		if len(curr.Host.IPs) == 0 && len(prev.Facts.Host.IPs) > 0 {
			curr.Host.IPs = append([]string(nil), prev.Facts.Host.IPs...)
			hostCopied = true
		}
		copyString(&curr.Host.AgentVersion, prev.Facts.Host.AgentVersion)
		copyString(&curr.Host.KernelVersion, prev.Facts.Host.KernelVersion)
		copyString(&curr.Host.KernelBuild, prev.Facts.Host.KernelBuild)
		if curr.Host.KernelLivepatch == nil && prev.Facts.Host.KernelLivepatch != nil {
			curr.Host.KernelLivepatch = cloneKernelLivepatchInfo(prev.Facts.Host.KernelLivepatch)
			hostCopied = true
		}
		if curr.Host.KernelObservation == nil && prev.Facts.Host.KernelObservation != nil {
			obs := *prev.Facts.Host.KernelObservation
			if prev.Facts.Host.KernelObservation.ObservedAt != nil {
				at := *prev.Facts.Host.KernelObservation.ObservedAt
				obs.ObservedAt = &at
			}
			curr.Host.KernelObservation = &obs
			hostCopied = true
		}
		if hostCopied {
			carried["host"] = true
		}
	}
	if !ingestCollectorAuthoritative(*curr, "packages", now) && len(curr.Packages) == 0 && len(prev.Facts.Packages) > 0 {
		curr.Packages = prev.Facts.Packages
		carried["packages"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "ports", now) && len(curr.Ports) == 0 && len(prev.Facts.Ports) > 0 {
		curr.Ports = prev.Facts.Ports
		carried["ports"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "firewall", now) && !curr.Firewall.Active && len(curr.Firewall.Rules) == 0 &&
		(prev.Facts.Firewall.Active || len(prev.Facts.Firewall.Rules) > 0) {
		curr.Firewall = prev.Facts.Firewall
		carried["firewall"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "ssh", now) && !curr.SSH.Present && prev.Facts.SSH.Present {
		curr.SSH = prev.Facts.SSH
		carried["ssh"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "docker", now) && !curr.Docker.Available && len(curr.Docker.Containers) == 0 &&
		(prev.Facts.Docker.Available || len(prev.Facts.Docker.Containers) > 0) {
		curr.Docker = prev.Facts.Docker
		carried["docker"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "processes", now) && len(curr.Processes) == 0 && len(prev.Facts.Processes) > 0 {
		curr.Processes = prev.Facts.Processes
		carried["processes"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "services", now) && len(curr.Services) == 0 && len(prev.Facts.Services) > 0 {
		curr.Services = prev.Facts.Services
		carried["services"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "tls", now) && len(curr.TLSCerts) == 0 && len(prev.Facts.TLSCerts) > 0 {
		curr.TLSCerts = refreshCertExpiry(prev.Facts.TLSCerts, now)
		carried["tls"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "container_packages", now) && len(curr.ContainerPackages) == 0 && len(prev.Facts.ContainerPackages) > 0 {
		curr.ContainerPackages = prev.Facts.ContainerPackages
		carried["container_packages"] = true
	}
	if prev.Facts.Compliance != nil && (!ingestCollectorAuthoritative(*curr, "compliance", now) || (curr.SnapshotMode == models.SnapshotModeFast && curr.Compliance == nil)) {
		curr.Compliance = cloneCompliancePosture(prev.Facts.Compliance)
		carried["compliance"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "crypto_assets", now) && curr.CryptoAssets == nil && prev.Facts.CryptoAssets != nil {
		curr.CryptoAssets = cloneCryptoAssetEvidence(prev.Facts.CryptoAssets)
		carried["crypto_assets"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "fim", now) && len(curr.FIM) == 0 && len(prev.Facts.FIM) > 0 {
		curr.FIM = append([]models.FIMEntry(nil), prev.Facts.FIM...)
		carried["fim"] = true
	}
	if !ingestCollectorAuthoritative(*curr, "stale_libraries", now) && len(curr.StaleLibraries) == 0 && len(prev.Facts.StaleLibraries) > 0 {
		curr.StaleLibraries = append([]models.StaleLibraryProcess(nil), prev.Facts.StaleLibraries...)
		carried["stale_libraries"] = true
	}
	if (!ingestCollectorAuthoritative(*curr, "runtime", now) || curr.SnapshotMode == models.SnapshotModeFast) && curr.RuntimeSensor == nil && prev.Facts.RuntimeSensor != nil {
		curr.RuntimeSensor = cloneRuntimeSensorStatus(prev.Facts.RuntimeSensor)
		carried["runtime"] = true
	}
	copied := make(map[string]bool, len(carried))
	for name, ok := range carried {
		if ok {
			copied[name] = true
		}
	}
	legacyDowngrade := prevRequiresDowngradeProtection(prev.Facts) && !snapshotRequiresEvidenceAuthority(*curr)
	if legacyDowngrade {
		for _, name := range []string{
			"host", "packages", "ports", "firewall", "ssh", "docker", "processes", "services",
			"tls", "container_packages", "compliance", "crypto_assets", "fim", "stale_libraries",
			"runtime", "loaded_libraries",
		} {
			carried[name] = true
		}
	}
	obsNow := now.UTC()
	prevObsAt := prev.CollectedAt
	if prevObsAt.IsZero() {
		prevObsAt = prev.CreatedAt
	}
	for name, isCarried := range carried {
		if !isCarried {
			continue
		}
		if curr.CollectorReports == nil {
			curr.CollectorReports = make(map[string]models.CollectorReport)
		}
		rep := curr.CollectorReports[name]
		rep.Authoritative = false
		status := strings.ToLower(strings.TrimSpace(rep.Status))
		if status == "" || status == models.CollectorStatusComplete {
			rep.Status = models.CollectorStatusPartial
		}
		obsDetail := "downgraded_legacy_snapshot"
		obsReason := models.ObservationReasonLegacyAgent
		if copied[name] {
			obsDetail = models.FormatCarriedInventoryDetail(prev.ID, prevObsAt)
			if prevRep, ok := prev.Facts.RawCollectorReport(name); ok {
				if prevRep.Observation != nil {
					if srcID, srcAt, ok := models.ParseCarriedInventoryDetail(prevRep.Observation.Detail); ok && srcID != "" {
						obsDetail = models.FormatCarriedInventoryDetail(srcID, srcAt)
					} else if !prevRep.CollectedAt.IsZero() {
						obsDetail = models.FormatCarriedInventoryDetail(prev.ID, prevRep.CollectedAt)
					}
				} else if !prevRep.CollectedAt.IsZero() {
					obsDetail = models.FormatCarriedInventoryDetail(prev.ID, prevRep.CollectedAt)
				}
			}
			if !legacyDowngrade {
				obsReason = models.ObservationReasonStale
			}
		}
		if rep.Observation == nil {
			at := obsNow
			rep.Observation = &models.Observation{
				State:         models.ObservationStateUnknown,
				Reason:        obsReason,
				SchemaVersion: models.CurrentObservationSchemaVersion,
				ObservedAt:    &at,
				Detail:        obsDetail,
			}
		} else {
			obsCopy := *rep.Observation
			if obsCopy.State != models.ObservationStateUnknown {
				obsCopy.State = models.ObservationStateUnknown
				obsCopy.Reason = obsReason
			} else if obsCopy.Reason == "" {
				obsCopy.Reason = obsReason
			}
			if obsCopy.SchemaVersion == 0 {
				obsCopy.SchemaVersion = models.CurrentObservationSchemaVersion
			}
			if obsCopy.ObservedAt == nil {
				at := obsNow
				obsCopy.ObservedAt = &at
			}
			obsCopy.Detail = obsDetail
			rep.Observation = &obsCopy
		}
		curr.CollectorReports[name] = rep
	}
	return carried
}

func prevRequiresDowngradeProtection(facts models.SnapshotFacts) bool {
	if facts.EvidenceSchemaVersion != 0 {
		return true
	}
	for _, rep := range facts.CollectorReports {
		if rep.SchemaVersion != 0 {
			return true
		}
		if rep.Observation != nil {
			if rep.Observation.Reason == models.ObservationReasonLegacyAgent {
				return true
			}
			if _, _, isCarried := models.ParseCarriedInventoryDetail(rep.Observation.Detail); !isCarried {
				return true
			}
		}
	}
	return false
}

func cloneKernelLivepatchInfo(src *models.KernelLivepatchInfo) *models.KernelLivepatchInfo {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Patches = append([]string(nil), src.Patches...)
	return &cp
}

type snapshotFreshSupplement struct {
	EvidenceEpoch string `json:"evidence_epoch"`
	Facts         struct {
		EvidenceEpoch    string `json:"evidence_epoch"`
		CollectorReports map[string]struct {
			StartedAt             time.Time           `json:"started_at"`
			CoverageVersion       int                 `json:"coverage_version"`
			SchemaVersion         int                 `json:"schema_version"`
			Observation           *models.Observation `json:"observation"`
			Truncated             bool                `json:"truncated"`
			SSHIncludesReadable   *bool               `json:"ssh_includes_readable"`
			SSHUnresolvedMatch    bool                `json:"ssh_unresolved_match"`
			SSHEffectiveObserved  bool                `json:"ssh_effective_observed"`
			PortsCompleteFamilies *bool               `json:"ports_complete_families"`
			PortNamespaceCoverage *bool               `json:"port_namespace_coverage,omitempty"`
			TLSTrustComplete      *bool               `json:"tls_trust_complete,omitempty"`
			TLSTrustValidated     map[string]bool     `json:"tls_trust_validated"`
		} `json:"collector_reports"`
	} `json:"facts"`
}

func snapshotEvidenceStructureIssue(snap models.Snapshot) (string, bool) {
	res := models.ValidateSnapshotEvidence(snap, models.EvidenceValidationOptions{})
	for _, issue := range res.Issues {
		switch issue.Code {
		case "invalid_evidence_epoch", "invalid_collection_mode", "too_many_collector_reports",
			"loaded_libraries_limit_exceeded", "loaded_libraries_bytes_exceeded", "invalid_loaded_library",
			"crypto_assets_loaded_libs_limit_exceeded", "crypto_assets_trust_anchors_limit_exceeded",
			"crypto_assets_bytes_exceeded", "invalid_crypto_asset",
			"invalid_evidence_schema_version", "invalid_agent_capabilities", "invalid_collector_capabilities",
			"inconsistent_authoritative_flag", "inconsistent_collector_observation",
			"invalid_process_exe", "inconsistent_process_exe_observation",
			"invalid_preload_sha256", "inconsistent_preload_observation",
			"inconsistent_fim_observation", "invalid_kernel_metadata", "invalid_kernel_observation",
			"inconsistent_livepatch_observation":
			return issue.Detail, true
		}
	}
	return "", false
}

func buildSnapshotFreshCollectors(facts models.SnapshotFacts, supplement snapshotFreshSupplement, carried map[string]bool) map[string]cases.CollectorObservation {
	if len(facts.CollectorReports) == 0 {
		return nil
	}
	out := make(map[string]cases.CollectorObservation, len(facts.CollectorReports))
	for name, rawReport := range facts.CollectorReports {
		obs := cases.CollectorObservation{
			Present:         true,
			Status:          rawReport.Status,
			Authoritative:   rawReport.Authoritative,
			CollectedAt:     rawReport.CollectedAt,
			Error:           rawReport.Error,
			StartedAt:       rawReport.StartedAt,
			CoverageVersion: rawReport.CoverageVersion,
			Truncated:       rawReport.Truncated,
			SchemaVersion:   rawReport.SchemaVersion,
		}
		if rawReport.Observation != nil {
			obs.ObservationState = rawReport.Observation.State
			obs.ObservationReason = rawReport.Observation.Reason
			obs.ObservationSchemaVersion = rawReport.Observation.SchemaVersion
			if rawReport.Observation.ObservedAt != nil {
				at := *rawReport.Observation.ObservedAt
				obs.ObservationObservedAt = &at
			}
		}
		extra, hasExtra := supplement.Facts.CollectorReports[name]
		if hasExtra {
			if obs.StartedAt.IsZero() {
				obs.StartedAt = extra.StartedAt
			}
			if obs.CoverageVersion == 0 {
				obs.CoverageVersion = extra.CoverageVersion
			}
			if !obs.Truncated {
				obs.Truncated = extra.Truncated
			}
			if obs.SchemaVersion == 0 && extra.SchemaVersion > 0 {
				obs.SchemaVersion = extra.SchemaVersion
			}
			if extra.Observation != nil {
				if obs.ObservationState == "" {
					obs.ObservationState = extra.Observation.State
				}
				if obs.ObservationReason == "" {
					obs.ObservationReason = extra.Observation.Reason
				}
				if obs.ObservationObservedAt == nil && extra.Observation.ObservedAt != nil {
					at := *extra.Observation.ObservedAt
					obs.ObservationObservedAt = &at
				}
				if obs.ObservationSchemaVersion == 0 && extra.Observation.SchemaVersion > 0 {
					obs.ObservationSchemaVersion = extra.Observation.SchemaVersion
				}
			}
		}
		switch name {
		case "ssh":
			obs.SSHEffectiveObserved = facts.SSH.Present && facts.SSH.EffectiveObserved
			if hasExtra && extra.SSHEffectiveObserved && !obs.SSHEffectiveObserved {
				obs.Authoritative = false
			}
			obs.SSHUnresolvedMatch = (facts.SSH.Present && facts.SSH.HasMatchBlocks) || (hasExtra && extra.SSHUnresolvedMatch)
			switch {
			case facts.SSH.Present && len(facts.SSH.UnreadableIncludes) > 0:
				readable := false
				obs.SSHIncludesReadable = &readable
			case hasExtra && extra.SSHIncludesReadable != nil && !*extra.SSHIncludesReadable:
				readable := false
				obs.SSHIncludesReadable = &readable
			case facts.SSH.Present && facts.SSH.EffectiveObserved:
				readable := true
				obs.SSHIncludesReadable = &readable
			}
		case "ports":
			if hasExtra {
				obs.PortNamespaceCoverage = extra.PortNamespaceCoverage
			}
			if rawReport.PortsCompleteFamilies != nil {
				v := *rawReport.PortsCompleteFamilies
				obs.PortsCompleteFamilies = &v
			} else if hasExtra && extra.PortsCompleteFamilies != nil {
				v := *extra.PortsCompleteFamilies
				obs.PortsCompleteFamilies = &v
			}
			if rawReport.PortsCompleteFamilies != nil && hasExtra && extra.PortsCompleteFamilies != nil &&
				*rawReport.PortsCompleteFamilies != *extra.PortsCompleteFamilies {
				f := false
				obs.PortsCompleteFamilies = &f
				obs.Authoritative = false
			}
		case "tls":
			if hasExtra {
				obs.TLSTrustComplete = extra.TLSTrustComplete
				if len(extra.TLSTrustValidated) > 0 {
					verified := make(map[string]bool, len(extra.TLSTrustValidated))
					for key, ok := range extra.TLSTrustValidated {
						target := strings.ToLower(strings.TrimSpace(key))
						if target == "" {
							continue
						}
						if prev, seen := verified[target]; seen {
							verified[target] = prev && ok
						} else {
							verified[target] = ok
						}
					}
					if len(verified) > 0 {
						obs.TLSTrustValidated = verified
					}
				}
			}
		}
		if carried[name] || rawReport.Observation.IsCarriedInventory() || (hasExtra && extra.Observation.IsCarriedInventory()) {
			obs.CarriedForward = true
			obs.Authoritative = false
		}
		out[name] = obs
	}
	return out
}

func marshalSnapshotFreshCollectors(collectors map[string]cases.CollectorObservation) (string, error) {
	if len(collectors) == 0 {
		return "{}", nil
	}
	raw, err := json.Marshal(collectors)
	if err != nil {
		return "", err
	}
	return string(raw), nil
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

	recordOutcome := func(outcome string) {
		if s.metrics != nil {
			s.metrics.IncAnalysisJob(outcome)
		}
	}
	handleErr := func(err error) {
		if s.bgCtx.Err() != nil {
			rerr := s.store.ReleaseAnalysisJob(context.Background(), job.ID, job.SnapshotID, job.LeaseToken, time.Now().UTC())
			if rerr != nil {
				log.Printf("api: release analysis job: %v", rerr)
				recordOutcome("failed")
			} else {
				recordOutcome("retried")
			}
			s.updateAnalysisQueueMetric(context.Background())
			return
		}
		backoff := s.analysisRetryBackoff * time.Duration(max(job.Attempts, 1))
		ferr := s.store.FailAnalysisJob(context.Background(), job.ID, job.SnapshotID, job.LeaseToken, err.Error(), backoff, time.Now().UTC())
		if ferr != nil {
			log.Printf("api: fail analysis job: %v", ferr)
			recordOutcome("failed")
		} else if job.MaxAttempts > 0 && job.Attempts >= job.MaxAttempts {
			recordOutcome("failed")
		} else {
			recordOutcome("retried")
		}
		s.updateAnalysisQueueMetric(context.Background())
	}
	complete := func(outcome string) {
		if err := s.store.CompleteAnalysisJob(context.Background(), job.ID, job.SnapshotID, job.LeaseToken, time.Now().UTC()); err != nil {
			log.Printf("api: complete analysis job: %v", err)
			recordOutcome("failed")
		} else {
			recordOutcome(outcome)
		}
		s.updateAnalysisQueueMetric(context.Background())
	}

	snap, err := s.store.GetSnapshot(ctx, job.WorkspaceID, job.SnapshotID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			complete("stale")
			return
		}
		handleErr(err)
		return
	}
	host, err := s.store.GetHost(ctx, job.WorkspaceID, job.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			complete("stale")
			return
		}
		handleErr(err)
		return
	}
	if host.Revision != job.HostRevision {
		// A newer snapshot superseded this job.
		complete("stale")
		return
	}

	analysisStart := time.Now()
	defer func() {
		if s.metrics != nil {
			s.metrics.ObserveSnapshotAnalysis(time.Since(analysisStart))
		}
	}()
	analysis, err := s.analyzeSnapshot(ctx, job.WorkspaceID, *host, *snap, nil, nil, s.currentTime(), true, nil, func() bool {
		return s.bgCtx.Err() != nil
	})
	if err != nil {
		if errors.Is(err, errSnapshotAnalysisAborted) {
			rerr := s.store.ReleaseAnalysisJob(context.Background(), job.ID, job.SnapshotID, job.LeaseToken, time.Now().UTC())
			if rerr != nil {
				log.Printf("api: release analysis job: %v", rerr)
				recordOutcome("failed")
			} else {
				recordOutcome("retried")
			}
			s.updateAnalysisQueueMetric(context.Background())
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			complete("stale")
			return
		}
		handleErr(err)
		return
	}
	var (
		persisted     []models.Finding
		committedHost *models.Host
		commitNow     time.Time
		commitHost    = *host
	)
	for attempt := 0; attempt < 4; attempt++ {
		commitNow = s.currentTime()
		if !analysis.nextEvidenceExp.IsZero() && commitNow.After(analysis.nextEvidenceExp) {
			latestHost, lerr := s.store.GetHost(ctx, job.WorkspaceID, host.ID)
			if lerr != nil {
				err = lerr
				break
			}
			if latestHost.Revision != job.HostRevision {
				err = store.ErrStaleRevision
				break
			}
			commitHost = *latestHost
			var aerr error
			analysis, aerr = s.analyzeSnapshot(ctx, job.WorkspaceID, commitHost, *snap, nil, nil, s.currentTime(), true, nil, func() bool {
				return s.bgCtx.Err() != nil
			})
			if aerr != nil {
				err = aerr
				break
			}
			if attempt < 3 {
				continue
			}
			commitNow = s.currentTime()
		}
		if !analysis.minSupExp.IsZero() && !commitNow.Before(analysis.minSupExp) {
			if _, rerr := s.reconcileSnapshotAnalysis(ctx, job.WorkspaceID, commitHost, *snap, nil, nil, true, nil, analysis); rerr != nil {
				if errors.Is(rerr, store.ErrAnalysisGenerationChanged) && attempt < 3 {
					latestHost, lerr := s.store.GetHost(ctx, job.WorkspaceID, host.ID)
					if lerr != nil {
						err = lerr
						break
					}
					if latestHost.Revision != job.HostRevision {
						err = store.ErrStaleRevision
						break
					}
					commitHost = *latestHost
					var aerr error
					analysis, aerr = s.analyzeSnapshot(ctx, job.WorkspaceID, commitHost, *snap, nil, nil, s.currentTime(), true, nil, func() bool {
						return s.bgCtx.Err() != nil
					})
					if aerr != nil {
						err = aerr
						break
					}
					continue
				}
				err = rerr
				break
			}
			commitNow = s.currentTime()
			if !analysis.nextEvidenceExp.IsZero() && commitNow.After(analysis.nextEvidenceExp) {
				latestHost, lerr := s.store.GetHost(ctx, job.WorkspaceID, host.ID)
				if lerr != nil {
					err = lerr
					break
				}
				if latestHost.Revision != job.HostRevision {
					err = store.ErrStaleRevision
					break
				}
				commitHost = *latestHost
				var aerr error
				analysis, aerr = s.analyzeSnapshot(ctx, job.WorkspaceID, commitHost, *snap, nil, nil, s.currentTime(), true, nil, func() bool {
					return s.bgCtx.Err() != nil
				})
				if aerr != nil {
					err = aerr
					break
				}
				if attempt < 3 {
					continue
				}
				commitNow = s.currentTime()
			}
		}
		persisted, committedHost, err = s.store.CommitHostAnalysisWithEvidence(ctx, job.WorkspaceID, host.ID, job.HostRevision, models.OriginSnapshot, job.SnapshotID, analysis.osvFailed, analysis.osvRecorded, analysis.res.Findings, nil, commitNow, store.CommitAnalysisOptions{
			ResolvedEvidencePatches:      analysis.res.ResolvedEvidencePatches,
			KnownActiveSuppressionFPs:    analysis.knownSupFPs,
			KnownActiveRiskAcceptanceIDs: analysis.knownRA,
			EnforceSuppressionParity:     true,
			ExpectedCaseGeneration:       analysis.caseGen,
			EvidenceExpiry:               analysis.nextEvidenceExp,
			Now:                          s.currentTime,
		})
		if (errors.Is(err, store.ErrAnalysisGenerationChanged) || errors.Is(err, store.ErrEvidenceExpired)) && attempt < 3 {
			latestHost, lerr := s.store.GetHost(ctx, job.WorkspaceID, host.ID)
			if lerr != nil {
				err = lerr
				break
			}
			if latestHost.Revision != job.HostRevision {
				err = store.ErrStaleRevision
				break
			}
			commitHost = *latestHost
			var aerr error
			analysis, aerr = s.analyzeSnapshot(ctx, job.WorkspaceID, commitHost, *snap, nil, nil, s.currentTime(), true, nil, func() bool {
				return s.bgCtx.Err() != nil
			})
			if aerr != nil {
				err = aerr
				break
			}
			continue
		}
		if !errors.Is(err, store.ErrSuppressionStateChanged) || attempt == 3 {
			break
		}
		retryNow := s.currentTime()
		if !analysis.nextEvidenceExp.IsZero() && retryNow.After(analysis.nextEvidenceExp) {
			latestHost, lerr := s.store.GetHost(ctx, job.WorkspaceID, host.ID)
			if lerr != nil {
				err = lerr
				break
			}
			if latestHost.Revision != job.HostRevision {
				err = store.ErrStaleRevision
				break
			}
			commitHost = *latestHost
			var aerr error
			analysis, aerr = s.analyzeSnapshot(ctx, job.WorkspaceID, commitHost, *snap, nil, nil, retryNow, true, nil, func() bool {
				return s.bgCtx.Err() != nil
			})
			if aerr != nil {
				err = aerr
				break
			}
			continue
		}
		if _, rerr := s.reconcileSnapshotAnalysis(ctx, job.WorkspaceID, commitHost, *snap, nil, nil, true, nil, analysis); rerr != nil {
			if errors.Is(rerr, store.ErrAnalysisGenerationChanged) && attempt < 3 {
				latestHost, lerr := s.store.GetHost(ctx, job.WorkspaceID, host.ID)
				if lerr != nil {
					err = lerr
					break
				}
				if latestHost.Revision != job.HostRevision {
					err = store.ErrStaleRevision
					break
				}
				commitHost = *latestHost
				var aerr error
				analysis, aerr = s.analyzeSnapshot(ctx, job.WorkspaceID, commitHost, *snap, nil, nil, s.currentTime(), true, nil, func() bool {
					return s.bgCtx.Err() != nil
				})
				if aerr != nil {
					err = aerr
					break
				}
				continue
			}
			err = rerr
			break
		}
	}
	if err != nil {
		if errors.Is(err, errSnapshotAnalysisAborted) {
			rerr := s.store.ReleaseAnalysisJob(context.Background(), job.ID, job.SnapshotID, job.LeaseToken, time.Now().UTC())
			if rerr != nil {
				log.Printf("api: release analysis job: %v", rerr)
				recordOutcome("failed")
			} else {
				recordOutcome("retried")
			}
			s.updateAnalysisQueueMetric(context.Background())
			return
		}
		if errors.Is(err, store.ErrStaleRevision) || errors.Is(err, store.ErrNotFound) {
			complete("stale")
			return
		}
		handleErr(err)
		return
	}
	if s.logStore != nil && len(analysis.res.FIMLogEvents) > 0 {
		if err := s.logStore.Append(ctx, job.WorkspaceID, analysis.res.FIMLogEvents); err != nil {
			log.Printf("api: append FIM log events: %v", err)
		}
	}
	committedHost = s.autoResolveStaleSSHBruteforce(ctx, job.WorkspaceID, committedHost, *snap, commitNow)
	complete("completed")
	s.afterFindingsPersisted(ctx, job.WorkspaceID, committedHost, persisted, false)
}

func snapshotRequiresEvidenceAuthority(facts models.SnapshotFacts) bool {
	if facts.EvidenceSchemaVersion != 0 {
		return true
	}
	for _, rep := range facts.CollectorReports {
		if rep.SchemaVersion != 0 || rep.Observation != nil {
			return true
		}
	}
	return false
}

func (s *Server) autoResolveStaleSSHBruteforce(ctx context.Context, workspaceID string, host *models.Host, snap models.Snapshot, now time.Time) *models.Host {
	if host == nil || s.logStore == nil {
		return host
	}
	exposed, authoritative := analyzer.IsSSHPubliclyExposed(snap.Facts)
	if !authoritative || exposed {
		return host
	}
	reqSchema := 0
	if snap.Facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion {
		reqSchema = snap.Facts.EvidenceSchemaVersion
	}
	sshEvidenceFresh := func(at time.Time) bool {
		for _, col := range []string{"ports", "firewall", "ssh"} {
			if ok, _ := models.EvaluateCollectorAuthority(snap.Facts, col, models.CollectorAuthorityOptions{
				ReferenceNow:     at,
				RequireRawReport: true,
				RequireSchemaVer: reqSchema,
			}); !ok {
				return false
			}
		}
		return true
	}
	if !sshEvidenceFresh(now) || (!snap.CreatedAt.IsZero() && !snap.CreatedAt.Equal(now) && !sshEvidenceFresh(snap.CreatedAt)) {
		return host
	}
	if portsRep, ok := snap.Facts.RawCollectorReport("ports"); !ok ||
		(portsRep.PortsCompleteFamilies != nil && !*portsRep.PortsCompleteFamilies) ||
		(portsRep.PortsCompleteFamilies == nil && (snap.Facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion || portsRep.SchemaVersion >= models.CurrentEvidenceSchemaVersion || portsRep.Observation != nil)) {
		return host
	}
	policy, err := s.loadWorkspacePolicy(ctx, workspaceID)
	if err != nil {
		log.Printf("api: load workspace policy for SSH auto-resolve: %v", err)
		return host
	}
	findings, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: host.ID, Category: models.CategoryLogs, Status: models.FindingStatusOpen})
	if err != nil {
		log.Printf("api: list SSH brute-force findings: %v", err)
		return host
	}
	cutoff := now.UTC().Add(-analyzer.SSHBruteforceQuietWindowForPolicy(policy))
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
	resolveNow := s.currentTime()
	if resolveNow.IsZero() {
		resolveNow = now
	}
	if !sshEvidenceFresh(resolveNow) {
		return host
	}
	ids := make([]string, 0, len(candidates))
	for _, f := range candidates {
		ids = append(ids, f.ID)
	}
	resolved, updatedHost, err := s.store.ResolveStaleHostFindings(ctx, workspaceID, host.ID, host.Revision, snap.CollectedAt, ids, cutoff, resolveNow, store.CommitAnalysisOptions{
		EvidenceExpiry: earliestSnapshotEvidenceExpiry(&snap, resolveNow),
		Now:            s.currentTime,
	})
	if err != nil {
		if !errors.Is(err, store.ErrStaleRevision) && !errors.Is(err, store.ErrEvidenceExpired) {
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

func cloneCryptoAssetEvidence(src *models.CryptoAssetEvidence) *models.CryptoAssetEvidence {
	if src == nil {
		return nil
	}
	cp := *src
	if src.LoadedLibs != nil {
		cp.LoadedLibs = make([]models.LoadedCryptoLibrary, len(src.LoadedLibs))
		for i, lib := range src.LoadedLibs {
			cp.LoadedLibs[i] = lib
			if lib.SamplePIDs != nil {
				cp.LoadedLibs[i].SamplePIDs = make([]int, len(lib.SamplePIDs))
				copy(cp.LoadedLibs[i].SamplePIDs, lib.SamplePIDs)
			}
			if lib.SampleComms != nil {
				cp.LoadedLibs[i].SampleComms = make([]string, len(lib.SampleComms))
				copy(cp.LoadedLibs[i].SampleComms, lib.SampleComms)
			}
		}
	}
	if src.TrustAnchors != nil {
		cp.TrustAnchors = make([]models.CATrustAnchor, len(src.TrustAnchors))
		copy(cp.TrustAnchors, src.TrustAnchors)
	}
	return &cp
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
