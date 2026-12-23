package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type hostTokenStatusResponse struct {
	HostID             string  `json:"host_id"`
	WorkspaceID        string  `json:"workspace_id"`
	Generation         int64   `json:"generation"`
	Active             bool    `json:"active"`
	OverlapActive      bool    `json:"overlap_active"`
	PreviousValidUntil *string `json:"previous_valid_until,omitempty"`
}

type rotateHostTokenResponse struct {
	HostID             string  `json:"host_id"`
	WorkspaceID        string  `json:"workspace_id"`
	Generation         int64   `json:"generation"`
	AgentToken         string  `json:"agent_token"`
	PreviousValidUntil *string `json:"previous_valid_until,omitempty"`
}

type revokeHostTokenResponse struct {
	OK         bool  `json:"ok"`
	Generation int64 `json:"generation"`
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func withNoStore(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		next(w, r)
	}
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, ok := netutil.ParseAddr(host)
	return ok && addr.IsLoopback()
}

// isTrustedHostTokenTransport allows HTTPS or direct unforwarded loopback plaintext only.
func (s *Server) isTrustedHostTokenTransport(r *http.Request) bool {
	if r == nil {
		return false
	}
	if s.requestScheme(r) == "https" {
		return true
	}
	if !isLoopbackRemoteAddr(r.RemoteAddr) {
		return false
	}
	if netutil.IsTrustedProxy(r, s.trustedProxies) {
		return false
	}
	return len(r.Header.Values("X-Forwarded-Proto")) == 0 &&
		len(r.Header.Values("X-Forwarded-For")) == 0 &&
		len(r.Header.Values("Forwarded")) == 0
}

func (s *Server) hostTokenMatchExpired(match *store.AgentCredentialMatch) bool {
	if match == nil {
		return true
	}
	return match.Previous && (match.PreviousExpiresAt == nil || !s.currentTime().Before(*match.PreviousExpiresAt))
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return err
	}
	return nil
}

func tokenTimeString(t *time.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	formatted := t.UTC().Format(time.RFC3339Nano)
	return &formatted
}

func writeHostTokenStoreError(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "host not found")
	case errors.Is(err, store.ErrHostTokenStaleGeneration):
		writeError(w, http.StatusConflict, "stale host token generation")
	case errors.Is(err, store.ErrHostTokenOverlapActive):
		writeError(w, http.StatusConflict, "host token rotation overlap is already active")
	case errors.Is(err, store.ErrHostTokenNoOverlap):
		writeError(w, http.StatusConflict, "no active host token overlap to replace")
	case errors.Is(err, store.ErrHostTokenInactive):
		writeError(w, http.StatusConflict, "host agent token is inactive; reprovision host")
	case errors.Is(err, store.ErrHostTokenUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict")
	case errors.Is(err, store.ErrBusy):
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "database is busy")
	default:
		writeError(w, http.StatusInternalServerError, fallback)
	}
}

func (s *Server) deliverGovernanceAuditRecorded(ctx context.Context, event models.SecurityLogEvent, res *store.GovernanceAuditAppendResult) {
	if res == nil {
		return
	}
	entry, err := s.auditService().DeliverRecorded(ctx, event, res)
	if err != nil {
		eventID := event.ID
		if entry != nil {
			eventID = entry.EventID
		}
		log.Printf("audit: immediate delivery failed for %s: %v", eventID, collectors.ScrubSecrets(err.Error()))
	}
}

func (s *Server) deliverAgentTokenConfirm(ctx context.Context, event models.SecurityLogEvent, res *store.AgentTokenConfirmResult) {
	if res == nil || !res.Confirmed {
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, event, res.AuditResult)
}

func (s *Server) agentTokenConfirmation(p *auth.Principal, trigger string, captured *models.SecurityLogEvent) store.AgentTokenConfirmation {
	return store.AgentTokenConfirmation{
		PresentedHash: p.AgentTokenHash,
		NowFunc:       s.currentTime,
		BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
			event := models.SecurityLogEvent{
				ID:          id.New("aud"),
				WorkspaceID: workspaceID,
				Hostname:    "server",
				HostID:      hostID,
				Timestamp:   now,
				Source:      "audit",
				Category:    "host.token.confirm",
				Severity:    models.SeverityInfo,
				Actor:       hostID,
				Process:     "agent",
				Message:     "confirmed rotated host agent token",
				Fields: map[string]string{
					"actor_type":    "agent",
					"actor_id":      hostID,
					"transport":     "agent",
					"resource_type": "host",
					"resource_id":   hostID,
					"host_id":       hostID,
					"workspace_id":  workspaceID,
					"generation":    strconv.FormatInt(generation, 10),
					"trigger":       trigger,
					"outcome":       "success",
				},
			}
			normEvent, auditParams, err := s.auditService().PrepareGovernanceAudit(event)
			if err != nil {
				return store.GovernanceAuditAppendParams{}, err
			}
			if captured != nil {
				*captured = normEvent
			}
			auditParams.Now = now
			return auditParams, nil
		},
	}
}

func (s *Server) handleHostTokenStatus(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	setNoStoreHeaders(w)
	if !s.isTrustedHostTokenTransport(r) {
		writeError(w, http.StatusBadRequest, "host token operations require HTTPS")
		return
	}
	hostID := strings.TrimSpace(r.PathValue("id"))
	if hostID == "" {
		writeError(w, http.StatusBadRequest, "host id is required")
		return
	}
	status, err := s.store.GetHostTokenStatus(r.Context(), p.WorkspaceID, hostID, s.currentTime())
	if err != nil {
		writeHostTokenStoreError(w, err, "unable to load host token status")
		return
	}
	if status == nil {
		writeError(w, http.StatusInternalServerError, "unable to load host token status")
		return
	}
	resp := hostTokenStatusResponse{
		HostID:        status.HostID,
		WorkspaceID:   status.WorkspaceID,
		Generation:    status.Generation,
		Active:        status.Active,
		OverlapActive: status.OverlapActive,
	}
	if resp.HostID == "" {
		resp.HostID = hostID
	}
	if resp.WorkspaceID == "" {
		resp.WorkspaceID = p.WorkspaceID
	}
	if status.OverlapActive {
		resp.PreviousValidUntil = tokenTimeString(status.PreviousValidUntil)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRotateHostToken(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	setNoStoreHeaders(w)
	if !s.isTrustedHostTokenTransport(r) {
		writeError(w, http.StatusBadRequest, "host token operations require HTTPS")
		return
	}
	hostID := strings.TrimSpace(r.PathValue("id"))
	if hostID == "" {
		writeError(w, http.StatusBadRequest, "host id is required")
		return
	}
	var req struct {
		ExpectedGeneration *int64 `json:"expected_generation"`
		GraceSeconds       *int64 `json:"grace_seconds"`
		Mode               string `json:"mode"`
	}
	if err := decodeStrictJSON(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.ExpectedGeneration == nil || *req.ExpectedGeneration < 0 {
		writeError(w, http.StatusBadRequest, "expected_generation is required and must be non-negative")
		return
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = store.HostTokenRotateModeOverlap
	}
	var grace time.Duration
	switch mode {
	case store.HostTokenRotateModeOverlap:
		if req.GraceSeconds == nil {
			grace = store.DefaultHostTokenGrace
		} else {
			minSeconds := int64(store.MinHostTokenGrace / time.Second)
			maxSeconds := int64(store.MaxHostTokenGrace / time.Second)
			if *req.GraceSeconds < minSeconds || *req.GraceSeconds > maxSeconds {
				writeError(w, http.StatusBadRequest, "grace_seconds must be between 60 and 3600")
				return
			}
			grace = time.Duration(*req.GraceSeconds) * time.Second
		}
	case store.HostTokenRotateModeImmediate, store.HostTokenRotateModeReplacePending:
		if req.GraceSeconds != nil {
			writeError(w, http.StatusBadRequest, "grace_seconds is only allowed for overlap mode")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid rotation mode")
		return
	}

	ctx := r.Context()
	rawToken, tokenHash, _, err := s.auth.GenerateToken("vfa")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to generate agent token")
		return
	}
	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, hostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	var normEvent models.SecurityLogEvent
	res, err := s.store.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID:        p.WorkspaceID,
		HostID:             hostID,
		ExpectedGeneration: *req.ExpectedGeneration,
		NewHash:            tokenHash,
		Grace:              grace,
		Mode:               mode,
		NowFunc:            s.currentTime,
		BuildAudit: func(newGeneration int64, previousValidUntil *time.Time, now time.Time) (store.GovernanceAuditAppendParams, error) {
			event := s.buildAuditEvent(p.WorkspaceID, p, "host.token.rotate", "host", hostID, "success", "rotated host agent token", false)
			event.Timestamp = now
			event.HostID = hostID
			event.Fields["host_id"] = hostID
			event.Fields["workspace_id"] = p.WorkspaceID
			event.Fields["generation"] = strconv.FormatInt(newGeneration, 10)
			event.Fields["mode"] = mode
			if mode == store.HostTokenRotateModeOverlap {
				event.Fields["grace_seconds"] = strconv.FormatInt(int64(grace/time.Second), 10)
			}
			if previousValidUntil != nil {
				event.Fields["previous_valid_until"] = previousValidUntil.UTC().Format(time.RFC3339Nano)
			}
			prepared, auditParams, prepErr := s.auditService().PrepareGovernanceAudit(event)
			if prepErr != nil {
				return store.GovernanceAuditAppendParams{}, prepErr
			}
			normEvent = prepared
			auditParams.Now = now
			return auditParams, nil
		},
	})
	unlockHost()
	if err != nil {
		writeHostTokenStoreError(w, err, "unable to rotate host token")
		return
	}
	if res == nil {
		writeError(w, http.StatusInternalServerError, "unable to rotate host token")
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, normEvent, res.AuditResult)

	resp := rotateHostTokenResponse{
		HostID:             res.HostID,
		WorkspaceID:        res.WorkspaceID,
		Generation:         res.Generation,
		AgentToken:         rawToken,
		PreviousValidUntil: tokenTimeString(res.PreviousValidUntil),
	}
	if resp.HostID == "" {
		resp.HostID = hostID
	}
	if resp.WorkspaceID == "" {
		resp.WorkspaceID = p.WorkspaceID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRevokeHostToken(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	setNoStoreHeaders(w)
	if !s.isTrustedHostTokenTransport(r) {
		writeError(w, http.StatusBadRequest, "host token operations require HTTPS")
		return
	}
	hostID := strings.TrimSpace(r.PathValue("id"))
	if hostID == "" {
		writeError(w, http.StatusBadRequest, "host id is required")
		return
	}
	var req struct {
		ExpectedGeneration *int64 `json:"expected_generation"`
		Target             string `json:"target"`
	}
	if err := decodeStrictJSON(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.ExpectedGeneration == nil || *req.ExpectedGeneration < 0 {
		writeError(w, http.StatusBadRequest, "expected_generation is required and must be non-negative")
		return
	}
	target := strings.TrimSpace(req.Target)
	if target != store.HostTokenRevokeTargetPrevious && target != store.HostTokenRevokeTargetAll {
		writeError(w, http.StatusBadRequest, "target must be previous or all")
		return
	}

	ctx := r.Context()
	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, hostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	var normEvent models.SecurityLogEvent
	res, err := s.store.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID:        p.WorkspaceID,
		HostID:             hostID,
		ExpectedGeneration: *req.ExpectedGeneration,
		Target:             target,
		NowFunc:            s.currentTime,
		BuildAudit: func(newGeneration int64, changed bool, now time.Time) (store.GovernanceAuditAppendParams, error) {
			category := "host.token.revoke_previous"
			message := "revoked previous host agent token"
			if target == store.HostTokenRevokeTargetAll {
				category = "host.token.revoke_all"
				message = "revoked host agent tokens"
			}
			event := s.buildAuditEvent(p.WorkspaceID, p, category, "host", hostID, "success", message, false)
			event.Timestamp = now
			event.HostID = hostID
			event.Fields["host_id"] = hostID
			event.Fields["workspace_id"] = p.WorkspaceID
			event.Fields["generation"] = strconv.FormatInt(newGeneration, 10)
			event.Fields["target"] = target
			event.Fields["outcome"] = "success"
			event.Fields["changed"] = strconv.FormatBool(changed)
			prepared, auditParams, prepErr := s.auditService().PrepareGovernanceAudit(event)
			if prepErr != nil {
				return store.GovernanceAuditAppendParams{}, prepErr
			}
			normEvent = prepared
			auditParams.Now = now
			return auditParams, nil
		},
	})
	unlockHost()
	if err != nil {
		writeHostTokenStoreError(w, err, "unable to revoke host token")
		return
	}
	if res == nil {
		writeError(w, http.StatusInternalServerError, "unable to revoke host token")
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, normEvent, res.AuditResult)
	writeJSON(w, http.StatusOK, revokeHostTokenResponse{OK: true, Generation: res.Generation})
}
