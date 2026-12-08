package api

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	pairStartLimit  = 30
	pairPollLimit   = 120
	pairRateWindow  = time.Minute
	pairingAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	pairingTTL      = 15 * time.Minute
	pairPollSeconds = 5
)

// ipRateLimiter applies a fixed sliding window per client IP and scope.
type ipRateLimiter struct {
	mu      sync.Mutex
	entries map[string][]time.Time
}

func newIPRateLimiter() *ipRateLimiter {
	return &ipRateLimiter{entries: make(map[string][]time.Time)}
}

func (l *ipRateLimiter) allow(scope, ip string, limit int, now time.Time) bool {
	key := scope + "|" + ip
	cutoff := now.Add(-pairRateWindow)

	l.mu.Lock()
	defer l.mu.Unlock()

	recent := l.entries[key][:0]
	for _, ts := range l.entries[key] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) == 0 {
		delete(l.entries, key)
	}
	if len(recent) >= limit {
		if len(recent) > 0 {
			l.entries[key] = recent
		}
		return false
	}
	l.entries[key] = append(recent, now)
	if len(l.entries) > 1024 {
		l.pruneStale(cutoff, key)
	}
	return true
}

func (l *ipRateLimiter) pruneStale(cutoff time.Time, keep string) {
	type candidate struct {
		key  string
		last time.Time
	}
	fresh := make([]candidate, 0, len(l.entries))
	for key, timestamps := range l.entries {
		if key == keep {
			continue
		}
		if len(timestamps) == 0 || !timestamps[len(timestamps)-1].After(cutoff) {
			delete(l.entries, key)
			continue
		}
		fresh = append(fresh, candidate{key: key, last: timestamps[len(timestamps)-1]})
	}
	if len(l.entries) <= 1024 {
		return
	}
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].last.Before(fresh[j].last) })
	for _, entry := range fresh {
		if len(l.entries) <= 1024 {
			break
		}
		delete(l.entries, entry.key)
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func generatePairingCode() (string, error) {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, len(buf))
	for i, b := range buf {
		out[i] = pairingAlphabet[int(b)%len(pairingAlphabet)]
	}
	return "PAIR-" + string(out), nil
}

type pairStartRequest struct {
	Hostname      string            `json:"hostname"`
	OS            string            `json:"os"`
	Distro        string            `json:"distro"`
	DistroVersion string            `json:"distro_version"`
	Kernel        string            `json:"kernel"`
	Arch          string            `json:"arch"`
	IPs           []string          `json:"ips"`
	AgentVersion  string            `json:"agent_version"`
	Tags          map[string]string `json:"tags"`
}

func (s *Server) handlePairStart(w http.ResponseWriter, r *http.Request) {
	if s.pairLimiter != nil && !s.pairLimiter.allow("start", clientIP(r), pairStartLimit, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too many pairing requests")
		return
	}

	var req pairStartRequest
	if err := decodeBody(w, r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		writeError(w, http.StatusBadRequest, "hostname is required")
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()
	for attempt := 0; attempt < 5; attempt++ {
		pollSecret, secretHash, _, err := s.auth.GenerateToken("vfp")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to generate pairing secret")
			return
		}
		code, err := generatePairingCode()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to generate pairing code")
			return
		}
		p := models.HostPairing{
			ID:            id.New("pair"),
			PairingCode:   code,
			SecretHash:    secretHash,
			Hostname:      hostname,
			OS:            strings.TrimSpace(req.OS),
			Distro:        strings.TrimSpace(req.Distro),
			DistroVersion: strings.TrimSpace(req.DistroVersion),
			Kernel:        strings.TrimSpace(req.Kernel),
			Arch:          strings.TrimSpace(req.Arch),
			IPs:           req.IPs,
			AgentVersion:  strings.TrimSpace(req.AgentVersion),
			Tags:          req.Tags,
			Status:        models.PairingStatusPending,
			ExpiresAt:     now.Add(pairingTTL),
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		err = s.store.CreateHostPairing(ctx, p)
		if err == nil {
			writeJSON(w, http.StatusCreated, map[string]any{
				"pairing_id":       p.ID,
				"pairing_code":     p.PairingCode,
				"poll_secret":      pollSecret,
				"expires_at":       p.ExpiresAt,
				"interval_seconds": pairPollSeconds,
			})
			return
		}
		if !errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusInternalServerError, "unable to create pairing")
			return
		}
	}
	writeError(w, http.StatusInternalServerError, "unable to allocate pairing code")
}

func (s *Server) handlePairPoll(w http.ResponseWriter, r *http.Request) {
	if s.pairLimiter != nil && !s.pairLimiter.allow("poll", clientIP(r), pairPollLimit, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too many pairing polls")
		return
	}

	var req struct {
		PairingID  string `json:"pairing_id"`
		PollSecret string `json:"poll_secret"`
	}
	if err := decodeBody(w, r, &req, 16<<10); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.PairingID) == "" || strings.TrimSpace(req.PollSecret) == "" {
		writeError(w, http.StatusBadRequest, "pairing_id and poll_secret are required")
		return
	}

	ctx := r.Context()
	p, err := s.store.GetHostPairing(ctx, req.PairingID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid pairing credentials")
		return
	}
	got := s.auth.HashToken(req.PollSecret)
	if subtle.ConstantTimeCompare([]byte(got), []byte(p.SecretHash)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid pairing credentials")
		return
	}

	now := time.Now().UTC()
	if p.Status == models.PairingStatusConsumed {
		writeJSON(w, http.StatusGone, map[string]string{"status": "consumed", "error": "pairing already consumed"})
		return
	}
	if !p.ExpiresAt.After(now) {
		writeJSON(w, http.StatusGone, map[string]string{"status": "expired", "error": "pairing expired"})
		return
	}
	if p.Status == models.PairingStatusRejected {
		writeJSON(w, http.StatusForbidden, map[string]string{"status": "rejected", "error": "pairing rejected"})
		return
	}
	if p.Status == models.PairingStatusPending {
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "pending", "interval_seconds": pairPollSeconds})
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
		WorkspaceID:     p.WorkspaceID,
		Hostname:        p.Hostname,
		OS:              p.OS,
		Distro:          p.Distro,
		DistroVersion:   p.DistroVersion,
		Kernel:          p.Kernel,
		Arch:            p.Arch,
		IPs:             nonNil(p.IPs),
		AgentVersion:    p.AgentVersion,
		AgentTokenHash:  agentTokenHash,
		Tags:            p.Tags,
		Status:          models.HostStatusOnline,
		PostureScore:    100,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := s.store.UpsertHost(ctx, host); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to register host")
		return
	}
	if _, err := s.store.ConsumeHostPairing(ctx, p.ID, p.SecretHash, hostID, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			_ = s.store.DeleteHost(ctx, p.WorkspaceID, hostID)
			writeJSON(w, http.StatusGone, map[string]string{"status": "consumed", "error": "pairing already consumed"})
			return
		}
		_ = s.store.DeleteHost(ctx, p.WorkspaceID, hostID)
		writeError(w, http.StatusInternalServerError, "unable to consume pairing")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "approved",
		"host_id":      hostID,
		"workspace_id": p.WorkspaceID,
		"agent_token":  rawAgentToken,
	})
}

func (s *Server) handleListPairings(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	statusParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	if statusParam == "" {
		statusParam = string(models.PairingStatusPending)
	}
	var status models.PairingStatus
	if statusParam != "all" {
		switch models.PairingStatus(statusParam) {
		case models.PairingStatusPending, models.PairingStatusApproved,
			models.PairingStatusRejected, models.PairingStatusConsumed:
			status = models.PairingStatus(statusParam)
		default:
			writeError(w, http.StatusBadRequest, "invalid status filter")
			return
		}
	}
	limit, ok := parseLimitParam(r, 100, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}

	now := time.Now().UTC()
	pairings, err := s.store.ListHostPairings(r.Context(), status, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list pairings")
		return
	}
	visible := make([]models.HostPairing, 0, len(pairings))
	for _, candidate := range pairings {
		if !pairingVisibleTo(candidate, p.WorkspaceID, now) {
			continue
		}
		visible = append(visible, candidate)
	}
	writeJSON(w, http.StatusOK, map[string]any{"pairings": nonNil(visible)})
}

// Pending pairings have no workspace yet; finished pairings are workspace-scoped.
func pairingVisibleTo(pairing models.HostPairing, workspaceID string, now time.Time) bool {
	if pairing.Status == models.PairingStatusPending {
		return pairing.ExpiresAt.After(now)
	}
	return pairing.WorkspaceID == workspaceID
}

func pairingActor(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if email := strings.TrimSpace(p.Email); email != "" {
		return email
	}
	if name := strings.TrimSpace(p.Name); name != "" {
		return name
	}
	return p.ID
}

func (s *Server) handleApprovePairing(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		WorkspaceID string `json:"workspace_id"`
		Workspace   string `json:"workspace"`
	}
	if err := decodeOptionalBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ctx := r.Context()
	targetWSID := p.WorkspaceID
	if ref := firstNonEmpty(req.WorkspaceID, req.Workspace); ref != "" {
		ws, err := s.lookupWorkspace(ctx, ref)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "workspace not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to load workspace")
			return
		}
		targetWSID = ws.ID
		targetP, err := s.auth.ResolvePrincipalWorkspace(ctx, p, ws.ID)
		if err != nil || !targetP.HasPermission(models.PermHostsEnroll) {
			writeError(w, http.StatusForbidden, "forbidden: missing permission "+models.PermHostsEnroll)
			return
		}
	}

	code := r.PathValue("code")
	existing, err := s.store.GetHostPairing(ctx, code)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "pairing not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load pairing")
		return
	}
	now := time.Now().UTC()
	if !existing.ExpiresAt.After(now) {
		writeError(w, http.StatusGone, "pairing expired")
		return
	}
	if existing.Status != models.PairingStatusPending {
		writeError(w, http.StatusConflict, "pairing is not pending")
		return
	}

	updated, err := s.store.ApproveHostPairing(ctx, code, targetWSID, pairingActor(p), now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "pairing not found")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "pairing is not pending")
		default:
			writeError(w, http.StatusInternalServerError, "unable to approve pairing")
		}
		return
	}
	s.recordAudit(ctx, targetWSID, p, "pairing.approve", "pairing", code, "success", "approved host pairing")
	writeJSON(w, http.StatusOK, map[string]any{"pairing": updated})
}

func (s *Server) handleRejectPairing(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	code := r.PathValue("code")
	existing, err := s.store.GetHostPairing(ctx, code)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "pairing not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load pairing")
		return
	}
	now := time.Now().UTC()
	if !existing.ExpiresAt.After(now) {
		writeError(w, http.StatusGone, "pairing expired")
		return
	}
	if existing.Status != models.PairingStatusPending {
		writeError(w, http.StatusConflict, "pairing is not pending")
		return
	}

	updated, err := s.store.RejectHostPairing(ctx, code, pairingActor(p), now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "pairing not found")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "pairing is not pending")
		default:
			writeError(w, http.StatusInternalServerError, "unable to reject pairing")
		}
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "pairing.reject", "pairing", code, "success", "rejected host pairing")
	writeJSON(w, http.StatusOK, map[string]any{"pairing": updated})
}
