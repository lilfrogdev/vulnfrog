package api

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	pairingAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	pairingTTL      = 15 * time.Minute
	pairPollSeconds = 5
)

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
	WorkspaceID   string            `json:"workspace_id"`
}

func (s *Server) handlePairStart(w http.ResponseWriter, r *http.Request) {
	var req pairStartRequest
	if err := decodeBody(w, r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := models.ValidateHostTags(req.Tags); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		writeError(w, http.StatusBadRequest, "hostname is required")
		return
	}

	ctx := r.Context()
	workspaceID := strings.TrimSpace(req.WorkspaceID)
	if workspaceID != "" {
		if !isValidPairingWorkspaceID(workspaceID) {
			writeError(w, http.StatusBadRequest, "invalid workspace")
			return
		}
		if _, err := s.store.GetWorkspace(ctx, workspaceID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusBadRequest, "invalid workspace")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to load workspace")
			return
		}
	} else {
		wsCount, err := s.store.CountWorkspaces(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load workspaces")
			return
		}
		if wsCount != 1 {
			writeError(w, http.StatusBadRequest, "invalid workspace")
			return
		}
		workspaces, err := s.store.ListWorkspaces(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load workspaces")
			return
		}
		if len(workspaces) != 1 {
			writeError(w, http.StatusBadRequest, "invalid workspace")
			return
		}
		workspaceID = workspaces[0].ID
	}
	authorized := false
	if s.auth != nil {
		if p, err := s.userPrincipal(r); err == nil && p != nil {
			if !crossOriginBlocked(r, p) || s.checkCrossOrigin(r) == nil {
				if targetP, rerr := s.auth.ResolvePrincipalWorkspace(ctx, p, workspaceID); rerr == nil && targetP != nil && targetP.HasPermission(models.PermHostsEnroll) {
					authorized = true
				}
			}
		}
	}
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
			WorkspaceID:   workspaceID,
			ExpiresAt:     now.Add(pairingTTL),
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		err = s.store.CreateHostPairingForCaller(ctx, p, authorized)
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
		if errors.Is(err, store.ErrPairingCapacity) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "too many pending host pairings; try again later")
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
		Status:          models.HostStatusAwaitingFirstSnapshot,
		PostureScore:    0,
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
	pairings, err := s.store.ListHostPairings(r.Context(), p.WorkspaceID, status, now, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list pairings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pairings": nonNil(pairings)})
}

func isValidPairingWorkspaceID(wsID string) bool {
	if wsID == "" || len(wsID) > 128 {
		return false
	}
	for i := 0; i < len(wsID); i++ {
		if wsID[i] < 0x21 || wsID[i] > 0x7e {
			return false
		}
	}
	return true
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
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to load workspace")
			return
		}
		targetWSID = ws.ID
		targetP, err := s.auth.ResolvePrincipalWorkspace(ctx, p, ws.ID)
		if err != nil || !targetP.HasPermission(models.PermHostsEnroll) {
			writeError(w, http.StatusForbidden, "forbidden")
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
	wsCount, err := s.store.CountWorkspaces(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load workspaces")
		return
	}
	if !(existing.WorkspaceID == targetWSID || (existing.WorkspaceID == "" && wsCount == 1)) {
		writeError(w, http.StatusNotFound, "pairing not found")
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
	wsCount, err := s.store.CountWorkspaces(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load workspaces")
		return
	}
	if !(existing.WorkspaceID == p.WorkspaceID || (existing.WorkspaceID == "" && wsCount == 1)) {
		writeError(w, http.StatusNotFound, "pairing not found")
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

	updated, err := s.store.RejectHostPairing(ctx, code, p.WorkspaceID, pairingActor(p), now)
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
