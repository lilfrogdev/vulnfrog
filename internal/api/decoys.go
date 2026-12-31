package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/ingest"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) handleListDecoyIntegrations(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	list, err := s.store.ListDecoyIntegrations(r.Context(), p.WorkspaceID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to list decoy integrations")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"integrations": list})
}

func (s *Server) handleGetDecoyIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	d, err := s.store.GetDecoyIntegration(r.Context(), p.WorkspaceID, r.PathValue("id"))
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load decoy integration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"integration": d})
}

func (s *Server) recordDecoyAudit(ctx context.Context, p *auth.Principal, action, id string) {
	record := s.recordAudit
	if s.logStore == nil {
		record = s.recordGovernanceAudit
	}
	record(ctx, p.WorkspaceID, p, "decoy_integration."+action, "decoy_integration", id, "success", "Decoy integration "+action)
}

func (s *Server) handleWriteDecoyIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Name               *string `json:"name"`
		HostID             *string `json:"host_id"`
		Enabled            *bool   `json:"enabled"`
		MaxEventsPerMinute *int    `json:"max_events_per_minute"`
	}
	if err := decodeStrictBoundedJSON(w, r, &req, 4096); err != nil || (req.Name == nil && req.HostID == nil && req.Enabled == nil && req.MaxEventsPerMinute == nil) {
		writeError(w, http.StatusBadRequest, "invalid decoy integration")
		return
	}
	ctx := r.Context()
	create := r.Method == http.MethodPost
	d := &models.DecoyIntegration{WorkspaceID: p.WorkspaceID, Enabled: true, MaxEventsPerMinute: 60}
	if !create {
		integrationID := r.PathValue("id")
		defer s.routeConfigLocks.Lock("decoy:" + integrationID)()
		var err error
		d, err = s.store.GetDecoyIntegration(ctx, p.WorkspaceID, integrationID)
		if err != nil {
			mapEnterpriseStoreError(w, err, "unable to load decoy integration")
			return
		}
	}
	setIfSet(&d.Name, req.Name)
	setIfSet(&d.HostID, req.HostID)
	setIfSet(&d.Enabled, req.Enabled)
	setIfSet(&d.MaxEventsPerMinute, req.MaxEventsPerMinute)
	d.Name = strings.TrimSpace(d.Name)
	d.HostID = strings.TrimSpace(d.HostID)
	if d.Name == "" || utf8.RuneCountInString(d.Name) > 128 || strings.IndexFunc(d.Name, unicode.IsControl) >= 0 || models.ScrubDecoySecrets(d.Name) != d.Name {
		writeError(w, http.StatusBadRequest, "invalid decoy integration name")
		return
	}
	if d.MaxEventsPerMinute < 1 || d.MaxEventsPerMinute > 1000 {
		writeError(w, http.StatusBadRequest, "max_events_per_minute must be between 1 and 1000")
		return
	}
	if d.HostID == "" {
		writeError(w, http.StatusBadRequest, "host_id is required")
		return
	}
	if _, err := s.store.GetHost(ctx, p.WorkspaceID, d.HostID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "invalid host_id")
		} else {
			mapEnterpriseStoreError(w, err, "unable to load host")
		}
		return
	}
	d.UpdatedAt = s.currentTime()
	if create {
		generated, _, _, err := s.auth.GenerateToken(models.DecoyTokenPrefix)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to create decoy credential")
			return
		}
		prefix := models.DecoyTokenPrefix + "_"
		entropy, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(generated, prefix))
		if err != nil || len(entropy) < 16 {
			writeError(w, http.StatusInternalServerError, "unable to create decoy credential")
			return
		}
		raw := prefix + hex.EncodeToString(entropy)
		d.ID = id.New("dec")
		d.TokenHash = s.auth.HashToken(raw)
		d.TokenPrefix = raw[:12]
		d.CreatedBy = p.ID
		d.CreatedAt = d.UpdatedAt
		if err := s.store.CreateDecoyIntegration(ctx, *d); err != nil {
			mapEnterpriseStoreError(w, err, "unable to create decoy integration")
			return
		}
		s.recordDecoyAudit(ctx, p, "create", d.ID)
		writeJSON(w, http.StatusCreated, map[string]any{"integration": d, "token": raw})
		return
	}
	if err := s.store.UpdateDecoyIntegration(ctx, *d); err != nil {
		mapEnterpriseStoreError(w, err, "unable to update decoy integration")
		return
	}
	s.recordDecoyAudit(ctx, p, "update", d.ID)
	writeJSON(w, http.StatusOK, map[string]any{"integration": d})
}

func (s *Server) handleDeleteDecoyIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrationID := r.PathValue("id")
	defer s.routeConfigLocks.Lock("decoy:" + integrationID)()
	if err := s.store.DeleteDecoyIntegration(r.Context(), p.WorkspaceID, integrationID); err != nil {
		mapEnterpriseStoreError(w, err, "unable to delete decoy integration")
		return
	}
	s.decoyWindows.Delete(decoyWindowKey(p.WorkspaceID, integrationID))
	s.recordDecoyAudit(r.Context(), p, "delete", integrationID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func decoyWindowKey(workspaceID, integrationID string) string {
	return workspaceID + "\x00" + integrationID
}

func (s *Server) deleteWorkspaceDecoyWindows(workspaceID string) {
	prefix := workspaceID + "\x00"
	s.decoyWindows.Range(func(k, _ any) bool {
		if ks, ok := k.(string); ok && strings.HasPrefix(ks, prefix) {
			s.decoyWindows.Delete(k)
		}
		return true
	})
}

type decoyEventRequest struct {
	WorkspaceID string            `json:"workspace_id"`
	HostID      string            `json:"host_id"`
	Nonce       string            `json:"nonce"`
	Timestamp   time.Time         `json:"timestamp"`
	DecoyKey    string            `json:"decoy_key"`
	Actor       string            `json:"actor"`
	SrcIP       string            `json:"src_ip"`
	Message     string            `json:"message"`
	Fields      map[string]string `json:"fields"`
}

func (req *decoyEventRequest) validate(now time.Time) error {
	if req.Timestamp.IsZero() || req.Timestamp.Before(now.Add(-5*time.Minute)) || req.Timestamp.After(now.Add(2*time.Minute)) {
		return errors.New("timestamp outside freshness window")
	}
	if len(req.Nonce) < 8 || len(req.Nonce) > 128 || strings.IndexFunc(req.Nonce, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return errors.New("invalid nonce")
	}
	req.DecoyKey = strings.TrimSpace(req.DecoyKey)
	if req.DecoyKey == "" {
		req.DecoyKey = "default"
	}
	if len(req.DecoyKey) > 128 || strings.IndexFunc(req.DecoyKey, unicode.IsControl) >= 0 || models.ScrubDecoySecrets(req.DecoyKey) != req.DecoyKey {
		return errors.New("invalid decoy_key")
	}
	return nil
}

func (req *decoyEventRequest) event(d *models.DecoyIntegration, host *models.Host, now time.Time) (models.SecurityLogEvent, error) {
	ev := models.SecurityLogEvent{
		ID: id.New("log"), Timestamp: req.Timestamp,
		Category: models.RuleExternalDecoyAlert, Severity: models.SeverityMedium,
		Actor: models.ScrubDecoySecrets(req.Actor), SrcIP: models.ScrubDecoySecrets(req.SrcIP), Message: models.ScrubDecoySecrets(req.Message),
		Fields: make(map[string]string, len(req.Fields)),
	}
	for k, v := range req.Fields {
		ev.Fields[models.ScrubDecoySecrets(k)] = models.ScrubDecoySecrets(v)
	}
	if err := ingest.SanitizeEvent(&ev, ingest.ParseOptions{Now: now, WorkspaceID: d.WorkspaceID, DefaultHostID: d.HostID}); err != nil {
		return ev, err
	}
	ev.WorkspaceID, ev.HostID, ev.Hostname = d.WorkspaceID, d.HostID, host.Hostname
	ev.Source = models.LogSourceExternalDecoy
	for key := range ev.Fields {
		switch strings.ToLower(key) {
		case "workspace_id", "host_id", "external_host_id", "hostname", "source", "rule_id", "nonce",
			"integration_id", "decoy_key", "provenance", "native_canary", "corroboration_required",
			"corroborated", "corroborating_finding_ids", "attack_chain_eligible":
			delete(ev.Fields, key)
		case "pass", "pwd", "passwd":
			ev.Fields[key] = secret.RedactedValue
		default:
			if notification.IsSensitiveWebhookHeader(key) {
				ev.Fields[key] = secret.RedactedValue
			}
		}
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	const decoyProvenanceFieldCount = 4
	trimFieldsToLimit(&ev, ingest.MaxFieldsPerEvent-decoyProvenanceFieldCount)
	ev.Fields["integration_id"] = d.ID
	ev.Fields["decoy_key"] = req.DecoyKey
	ev.Fields["provenance"] = ev.Source
	ev.Fields["corroboration_required"] = "true"
	return ev, nil
}

// The integration lock spans quota admission, nonce claim, and persistence.
func (s *Server) admitDecoyEvent(w http.ResponseWriter, ctx context.Context, d *models.DecoyIntegration, nonce string, now time.Time) bool {
	winKey := decoyWindowKey(d.WorkspaceID, d.ID)
	raw, _ := s.decoyWindows.Load(winKey)
	window, _ := raw.([]time.Time)
	cutoff := now.Add(-time.Minute)
	for len(window) > 0 && !window[0].After(cutoff) {
		window = window[1:]
	}
	if d.MaxEventsPerMinute < 1 || d.MaxEventsPerMinute > 1000 {
		writeError(w, http.StatusForbidden, "invalid decoy quota")
		return false
	}
	if len(window) >= d.MaxEventsPerMinute {
		wait := window[len(window)-d.MaxEventsPerMinute].Sub(cutoff)
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		writeError(w, http.StatusTooManyRequests, "decoy quota exceeded")
		return false
	}
	sum := sha256.Sum256([]byte(nonce))
	ok, err := s.store.ClaimDecoyReplayNonce(ctx, d.WorkspaceID, d.ID, hex.EncodeToString(sum[:]), now.Add(10*time.Minute), now)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to claim decoy nonce")
		return false
	}
	if !ok {
		writeError(w, http.StatusConflict, "replay detected")
		return false
	}
	s.decoyWindows.Store(winKey, append(window, now))
	return true
}

func (s *Server) handleDecoyEvent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	raw := bearerValue(r)
	if len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(raw, models.DecoyTokenPrefix+"_") {
		writeError(w, http.StatusUnauthorized, "invalid decoy credential")
		return
	}
	hash := s.auth.HashToken(raw)
	d, err := s.store.GetDecoyIntegrationByTokenHash(ctx, hash)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !d.Enabled) {
		writeError(w, http.StatusUnauthorized, "invalid decoy credential")
		return
	}
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to verify decoy credential")
		return
	}
	var req decoyEventRequest
	if err := readMaybeGzipJSON(w, r, &req, 64<<10, 64<<10); err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "decoy payload too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid decoy event")
		}
		return
	}
	defer s.routeConfigLocks.Lock("decoy:" + d.ID)()
	d, err = s.store.GetDecoyIntegration(ctx, d.WorkspaceID, d.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (!d.Enabled || d.TokenHash != hash)) {
		writeError(w, http.StatusUnauthorized, "invalid decoy credential")
		return
	}
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to verify decoy integration")
		return
	}
	if d.HostID == "" || (req.WorkspaceID != "" && req.WorkspaceID != d.WorkspaceID) || (req.HostID != "" && req.HostID != d.HostID) {
		writeError(w, http.StatusForbidden, "decoy binding mismatch")
		return
	}
	if s.logStore == nil {
		writeError(w, http.StatusServiceUnavailable, "log store unavailable")
		return
	}
	unlock, err := s.acquireHostWriteLock(ctx, d.WorkspaceID, d.HostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	now := s.currentTime()
	if err := req.validate(now); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	host, err := s.store.GetHost(ctx, d.WorkspaceID, d.HostID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load decoy host")
		return
	}
	if !s.admitDecoyEvent(w, ctx, d, req.Nonce, now) {
		return
	}
	ev, err := req.event(d, host, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid decoy event")
		return
	}
	ids, err := s.store.ListDecoyCorroboratingFindingIDs(ctx, d.WorkspaceID, d.HostID, now.Add(-15*time.Minute), now)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to check corroboration")
		return
	}
	corroborated := len(ids) > 0
	fp := strings.Join([]string{models.LogSourceExternalDecoy, d.ID, d.HostID, req.DecoyKey}, ":")
	previous, err := s.store.GetFindingByFingerprint(ctx, d.WorkspaceID, fp)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		mapEnterpriseStoreError(w, err, "unable to check previous decoy alerts")
		return
	}
	dedup := previous != nil && previous.Status != models.FindingStatusResolved && previous.LastSeenAt.After(now.Add(-5*time.Minute))
	finding := models.Finding{
		WorkspaceID: d.WorkspaceID, HostID: d.HostID, Hostname: host.Hostname, Fingerprint: fp, RuleID: models.RuleExternalDecoyAlert,
		Category: models.CategoryLogs, Severity: ev.Severity, Title: "External decoy alert",
		Description: ev.Message, Remediation: "Verify the decoy report against independent host activity.",
		Evidence: map[string]any{
			"source": ev.Source, "event_id": ev.ID, "integration_id": d.ID, "decoy_key": req.DecoyKey,
			"native_canary": false, "corroboration_required": true, "corroborated": corroborated,
			"corroborating_finding_ids": ids, "attack_chain_eligible": corroborated,
		},
	}
	if err := s.logStore.Append(ctx, d.WorkspaceID, []models.SecurityLogEvent{ev}); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to store decoy event")
		return
	}
	saved, err := s.store.UpsertFindings(ctx, d.WorkspaceID, d.HostID, []models.Finding{finding}, now)
	if err != nil || len(saved) != 1 {
		mapEnterpriseStoreError(w, err, "unable to save decoy alert")
		return
	}
	if err := s.store.TouchDecoyIntegrationLastEvent(ctx, d.WorkspaceID, d.ID, now); err != nil {
		mapEnterpriseStoreError(w, err, "unable to update decoy integration")
		return
	}
	unlock()
	unlock = nil
	if !dedup {
		s.afterFindingsPersisted(ctx, d.WorkspaceID, host, saved, true)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted": true, "event_id": ev.ID, "finding_id": saved[0].ID, "source": ev.Source, "rule_id": finding.RuleID,
		"corroborated": corroborated, "corroboration_required": true, "deduplicated": dedup,
	})
}
