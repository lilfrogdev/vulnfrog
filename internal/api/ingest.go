package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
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
		Status:          models.HostStatusOnline,
		PostureScore:    100,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := s.store.UpsertHost(ctx, host); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to create host")
		return
	}
	if err := s.store.MarkEnrollmentTokenUsed(ctx, token.WorkspaceID, token.ID, host.ID, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			_ = s.store.DeleteHost(ctx, host.WorkspaceID, host.ID)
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
	host.Status = models.HostStatusOnline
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
		"status":  string(models.HostStatusOnline),
	})
}

func (s *Server) handleIngestSnapshot(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		CollectedAt time.Time            `json:"collected_at"`
		Facts       models.SnapshotFacts `json:"facts"`
		Tags        map[string]string    `json:"tags"`
	}
	if err := decodeBody(w, r, &req, snapshotBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()

	host, err := s.store.GetHost(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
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
		Facts:       req.Facts,
	}
	if err := s.store.CreateSnapshot(ctx, snap); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save snapshot")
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

	factsHost := req.Facts.Host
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
	host.Tags = mergeTags(host.Tags, req.Tags)

	res := s.analyzer.Analyze(ctx, p.WorkspaceID, *host, snap, prev, *policy, suppressions)
	persisted, err := s.store.ReplaceHostFindings(ctx, p.WorkspaceID, host.ID, res.Findings, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save findings")
		return
	}
	if err := s.store.CreateDriftEvents(ctx, res.Drift); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to save drift events")
		return
	}

	counts := analyzer.CountOpenFindings(persisted)
	score := analyzer.ComputePostureScore(counts)
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &now
	host.LastHeartbeatAt = now
	host.Status = models.HostStatusOnline
	host.PostureScore = score
	host.FindingCounts = counts
	if err := s.store.UpsertHost(ctx, *host); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to update host")
		return
	}

	if s.alerts != nil {
		alertCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		s.alerts.DispatchFindings(alertCtx, p.WorkspaceID, *host, persisted, *policy, s.baseURL)
		cancel()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot_id":    snap.ID,
		"host_id":        host.ID,
		"posture_score":  score,
		"finding_counts": counts,
		"drift_count":    len(res.Drift),
	})
}

func mergeTags(existing, incoming map[string]string) map[string]string {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	merged := make(map[string]string, len(existing)+len(incoming))
	for key, value := range existing {
		merged[key] = value
	}
	for key, value := range incoming {
		merged[key] = value
	}
	return merged
}

func bearerValue(r *http.Request) string {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}
