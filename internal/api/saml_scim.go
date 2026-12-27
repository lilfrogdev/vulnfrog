package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/auth/saml"
	"github.com/lilfrogdev/vulnfrog/internal/auth/scim"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	samlTxCookieName       = "vf_saml_tx"
	samlTxTTL              = 10 * time.Minute
	samlMaxRelayStateBytes = 80
	samlDefaultNameIDFmt   = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
)

func (s *Server) registerSAMLSCIMRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/saml/providers", s.withPerm(models.PermWorkspaceManage, s.handleListSAMLProviders))
	mux.HandleFunc("POST /api/v1/saml/providers", s.withPerm(models.PermWorkspaceManage, s.handleCreateSAMLProvider))
	mux.HandleFunc("PUT /api/v1/saml/providers/{id}", s.withPerm(models.PermWorkspaceManage, s.handleUpdateSAMLProvider))
	mux.HandleFunc("DELETE /api/v1/saml/providers/{id}", s.withPerm(models.PermWorkspaceManage, s.handleDeleteSAMLProvider))

	mux.HandleFunc("GET /auth/saml/{id}/metadata", s.handleSAMLMetadata)
	mux.HandleFunc("GET /auth/saml/{id}/login", s.handleSAMLLogin)
	mux.HandleFunc("POST /auth/saml/{id}/acs", s.handleSAMLACS)

	mux.HandleFunc("GET /api/v1/scim/tokens", s.withPerm(models.PermMembersRead, s.handleListSCIMTokens))
	mux.HandleFunc("POST /api/v1/scim/tokens", withNoStore(s.withPerm(models.PermWorkspaceManage, s.handleCreateSCIMToken)))
	mux.HandleFunc("DELETE /api/v1/scim/tokens/{id}", withNoStore(s.withPerm(models.PermWorkspaceManage, s.handleRevokeSCIMToken)))
	mux.HandleFunc("GET /api/v1/scim/group-mappings", s.withPerm(models.PermMembersRead, s.handleListSCIMGroupMappings))
	mux.HandleFunc("PUT /api/v1/scim/group-mappings/{group_id}", s.withPerm(models.PermMembersManage, s.handleUpdateSCIMGroupMapping))

	handler := scim.NewHandler(scim.HandlerOptions{
		Store: s.store,
		Audit: s.auditService(),
		BaseURL: func(r *http.Request) string {
			return s.oauthBaseURL(r)
		},
		Now: s.currentTime,
	})
	handler.RegisterRoutes(mux)
}

type samlProviderRequest struct {
	Name             string            `json:"name"`
	Enabled          *bool             `json:"enabled"`
	SPEntityID       string            `json:"sp_entity_id"`
	IDPEntityID      string            `json:"idp_entity_id"`
	IDPSSOURL        string            `json:"idp_sso_url"`
	IDPSSOBinding    string            `json:"idp_sso_binding"`
	IDPCertsPEM      string            `json:"idp_certs_pem"`
	NameIDFormat     string            `json:"nameid_format"`
	GroupAttribute   string            `json:"group_attribute"`
	EmailAttribute   string            `json:"email_attribute"`
	RoleMappings     map[string]string `json:"role_mappings"`
	DefaultRole      string            `json:"default_role"`
	AutoProvision    *bool             `json:"auto_provision"`
	AllowedDomains   []string          `json:"allowed_domains"`
	ClockSkewSeconds *int              `json:"clock_skew_seconds"`
	IDPMetadataXML   string            `json:"idp_metadata_xml"`
	MetadataXML      string            `json:"metadata_xml"`
}

func chooseString(incoming, current string) string {
	if trimmed := strings.TrimSpace(incoming); trimmed != "" {
		return trimmed
	}
	return current
}

func buildSAMLProvider(existing *models.SAMLProvider, req samlProviderRequest, workspaceID string, now time.Time) (models.SAMLProvider, error) {
	var provider models.SAMLProvider
	if existing != nil {
		provider = *existing
	} else {
		provider = models.SAMLProvider{
			ID:          id.New("saml"),
			WorkspaceID: workspaceID,
			Enabled:     true,
			CreatedAt:   now,
		}
	}
	provider.UpdatedAt = now
	provider.Name = chooseString(req.Name, provider.Name)
	provider.SPEntityID = chooseString(req.SPEntityID, provider.SPEntityID)
	provider.IDPEntityID = chooseString(req.IDPEntityID, provider.IDPEntityID)
	provider.IDPSSOURL = chooseString(req.IDPSSOURL, provider.IDPSSOURL)
	provider.IDPSSOBinding = chooseString(req.IDPSSOBinding, provider.IDPSSOBinding)
	provider.IDPCertsPEM = chooseString(req.IDPCertsPEM, provider.IDPCertsPEM)
	provider.NameIDFormat = chooseString(req.NameIDFormat, provider.NameIDFormat)
	provider.GroupAttribute = chooseString(req.GroupAttribute, provider.GroupAttribute)
	provider.EmailAttribute = chooseString(req.EmailAttribute, provider.EmailAttribute)
	provider.DefaultRole = chooseString(req.DefaultRole, provider.DefaultRole)
	if req.Enabled != nil {
		provider.Enabled = *req.Enabled
	}
	if req.AutoProvision != nil {
		provider.AutoProvision = *req.AutoProvision
	}
	metadataXML := strings.TrimSpace(req.IDPMetadataXML)
	if metadataXML == "" {
		metadataXML = strings.TrimSpace(req.MetadataXML)
	}
	if metadataXML != "" {
		parsed, err := saml.ParseIDPMetadata([]byte(metadataXML))
		if err != nil {
			return models.SAMLProvider{}, err
		}
		if strings.TrimSpace(req.IDPEntityID) == "" {
			provider.IDPEntityID = parsed.EntityID
		}
		if strings.TrimSpace(req.IDPSSOURL) == "" {
			provider.IDPSSOURL = parsed.SSOURL
		}
		if strings.TrimSpace(req.IDPSSOBinding) == "" {
			provider.IDPSSOBinding = parsed.Binding
		}
		if strings.TrimSpace(req.IDPCertsPEM) == "" {
			provider.IDPCertsPEM = parsed.CertificatesPEM
		}
		if strings.TrimSpace(req.NameIDFormat) == "" && strings.TrimSpace(parsed.NameIDFormat) != "" {
			provider.NameIDFormat = parsed.NameIDFormat
		}
	}
	if strings.TrimSpace(provider.Name) == "" {
		return models.SAMLProvider{}, errors.New("name is required")
	}
	if strings.TrimSpace(provider.IDPSSOBinding) == "" {
		provider.IDPSSOBinding = "redirect"
	}
	if strings.TrimSpace(provider.NameIDFormat) == "" {
		provider.NameIDFormat = samlDefaultNameIDFmt
	}
	if strings.TrimSpace(provider.GroupAttribute) == "" {
		provider.GroupAttribute = "groups"
	}
	if strings.TrimSpace(provider.EmailAttribute) == "" {
		provider.EmailAttribute = "email"
	}
	if req.ClockSkewSeconds != nil {
		provider.ClockSkewSeconds = *req.ClockSkewSeconds
	} else if existing == nil {
		provider.ClockSkewSeconds = 120
	}
	if req.RoleMappings != nil {
		provider.RoleMappings = cloneStringMap(req.RoleMappings)
	} else if provider.RoleMappings == nil {
		provider.RoleMappings = map[string]string{}
	}
	if req.AllowedDomains != nil {
		provider.AllowedDomains = append([]string{}, req.AllowedDomains...)
	} else if provider.AllowedDomains == nil {
		provider.AllowedDomains = []string{}
	}
	if err := saml.ValidateProviderConfig(provider); err != nil {
		return models.SAMLProvider{}, err
	}
	return provider, nil
}

func (s *Server) handleListSAMLProviders(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	providers, err := s.store.ListSAMLProviders(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list SAML providers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": nonNil(providers)})
}

func (s *Server) handleCreateSAMLProvider(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req samlProviderRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	provider, err := buildSAMLProvider(nil, req, p.WorkspaceID, s.currentTime())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpsertSAMLProvider(r.Context(), provider); err != nil {
		mapEnterpriseStoreError(w, err, "unable to create SAML provider")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "saml.provider.create", "saml_provider", provider.ID, "success", "created SAML provider")
	writeJSON(w, http.StatusCreated, provider)
}

func (s *Server) handleUpdateSAMLProvider(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	providerID := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.store.GetSAMLProvider(r.Context(), p.WorkspaceID, providerID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load SAML provider")
		return
	}
	var req samlProviderRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	provider, err := buildSAMLProvider(existing, req, p.WorkspaceID, s.currentTime())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpsertSAMLProvider(r.Context(), provider); err != nil {
		mapEnterpriseStoreError(w, err, "unable to update SAML provider")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "saml.provider.update", "saml_provider", provider.ID, "success", "updated SAML provider")
	writeJSON(w, http.StatusOK, provider)
}

func (s *Server) handleDeleteSAMLProvider(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	providerID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteSAMLProvider(r.Context(), p.WorkspaceID, providerID); err != nil {
		mapEnterpriseStoreError(w, err, "unable to delete SAML provider")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "saml.provider.delete", "saml_provider", providerID, "success", "deleted SAML provider")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": providerID})
}

func (s *Server) samlTrustedACSURL(providerID string) string {
	base := strings.TrimRight(s.configuredBaseURL(), "/")
	return base + "/auth/saml/" + providerID + "/acs"
}

func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	if s.configuredBaseURL() == "" {
		writeError(w, http.StatusServiceUnavailable, "base_url is not configured")
		return
	}
	providerID := strings.TrimSpace(r.PathValue("id"))
	provider, err := s.store.GetSAMLProviderByIDGlobal(r.Context(), providerID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load SAML provider")
		return
	}
	acsURL := s.samlTrustedACSURL(provider.ID)
	meta, err := saml.BuildSPMetadata(provider.SPEntityID, acsURL, provider.NameIDFormat)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to build SAML metadata")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(meta)
}

type samlTxPayload struct {
	RequestID   string `json:"rid"`
	RelayState  string `json:"rs"`
	CSRFNonce   string `json:"csrf"`
	ProviderID  string `json:"pid"`
	WorkspaceID string `json:"wid"`
	ReturnTo    string `json:"rt"`
	Exp         int64  `json:"exp"`
}

func randomOpaqueHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Server) samlTxCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	secure := s.isSecureCookieRequest(r)
	sameSite := http.SameSiteLaxMode
	if secure {
		sameSite = http.SameSiteNoneMode
	}
	return &http.Cookie{
		Name:     samlTxCookieName,
		Value:    value,
		Path:     "/auth/saml",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: sameSite,
		Secure:   secure,
	}
}

func (s *Server) openSAMLTx(r *http.Request) (*samlTxPayload, bool) {
	cookie, err := r.Cookie(samlTxCookieName)
	if err != nil || cookie.Value == "" || s.auth == nil {
		return nil, false
	}
	raw, err := s.auth.OpenOIDCTx(cookie.Value)
	if err != nil {
		return nil, false
	}
	var tx samlTxPayload
	if err := json.Unmarshal(raw, &tx); err != nil {
		return nil, false
	}
	if tx.RequestID == "" || tx.RelayState == "" || tx.CSRFNonce == "" || tx.ProviderID == "" || tx.WorkspaceID == "" {
		return nil, false
	}
	if len(tx.RelayState) > samlMaxRelayStateBytes {
		return nil, false
	}
	if tx.Exp <= 0 || s.currentTime().Unix() > tx.Exp {
		return nil, false
	}
	return &tx, true
}

func (s *Server) recordSAMLAudit(ctx context.Context, workspaceID, action, outcome, email, userID, role, issuer, subject, reason string, provisioned bool) {
	if strings.TrimSpace(workspaceID) == "" {
		workspaceID = models.DefaultWorkspaceID
	}
	now := s.currentTime()
	severity := models.SeverityInfo
	actor := strings.TrimSpace(email)
	actorType := "user"
	if actor == "" {
		actor = "anonymous"
		actorType = "anonymous"
	}
	if action == "auth.saml.denied" || outcome == "denied" || outcome == "failure" {
		severity = models.SeverityMedium
	}
	fields := map[string]string{
		"actor_type": actorType,
		"actor_id":   userID,
		"transport":  "saml",
		"outcome":    outcome,
		"issuer":     issuer,
	}
	if strings.TrimSpace(email) != "" {
		fields["email"] = email
	}
	if strings.TrimSpace(role) != "" {
		fields["role"] = role
	}
	if strings.TrimSpace(subject) != "" {
		fields["subject"] = subject
	}
	if strings.TrimSpace(reason) != "" {
		fields["reason"] = reason
	}
	if provisioned {
		fields["provisioned"] = "true"
	}
	message := "SAML SSO login succeeded"
	if action == "auth.saml.denied" {
		message = "SAML SSO login denied"
		if strings.TrimSpace(reason) != "" {
			message += ": " + reason
		}
	}
	event := models.SecurityLogEvent{
		ID:          id.New("aud"),
		WorkspaceID: workspaceID,
		Hostname:    "server",
		Timestamp:   now,
		Source:      "audit",
		Category:    action,
		Severity:    severity,
		Actor:       actor,
		Process:     "saml",
		Message:     message,
		Fields:      fields,
	}
	s.appendGovernanceAuditEvent(ctx, event, now)
}

func (s *Server) handleSAMLLogin(w http.ResponseWriter, r *http.Request) {
	if s.configuredBaseURL() == "" {
		writeError(w, http.StatusServiceUnavailable, "base_url is not configured")
		return
	}
	ctx := r.Context()
	providerID := strings.TrimSpace(r.PathValue("id"))
	provider, err := s.store.GetSAMLProviderByIDGlobal(ctx, providerID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load SAML provider")
		return
	}
	if !provider.Enabled {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "provider_disabled", false)
		s.renderOAuthMessage(w, http.StatusForbidden, "SAML error", "Sign-in unavailable", "This SAML provider is disabled.", "")
		return
	}
	returnTo, ok := validateOIDCReturnTo(r.URL.Query().Get("return_to"))
	if !ok {
		s.renderOAuthMessage(w, http.StatusBadRequest, "SAML error", "Invalid redirect", "The return_to path must be a relative path on this server.", "")
		return
	}
	relayState, err := randomOpaqueHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to start SAML login")
		return
	}
	csrfNonce, err := randomOpaqueHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to start SAML login")
		return
	}
	requestSuffix, err := randomOpaqueHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to start SAML login")
		return
	}
	requestID := "_vf_" + requestSuffix
	now := s.currentTime()
	acsURL := s.samlTrustedACSURL(provider.ID)
	built, err := saml.BuildAuthnRequestWithID(requestID, *provider, acsURL, relayState, now)
	if err != nil {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "request_build_failed", false)
		s.renderOAuthMessage(w, http.StatusInternalServerError, "SAML error", "Sign-in failed", "The SAML sign-in request could not be built.", "")
		return
	}
	authnReq := models.SAMLAuthnRequest{
		RequestID:      requestID,
		WorkspaceID:    provider.WorkspaceID,
		ProviderID:     provider.ID,
		RelayStateHash: sha256HexString(relayState),
		CSRFNonceHash:  sha256HexString(csrfNonce),
		ReturnTo:       returnTo,
		ACSURL:         acsURL,
		ExpiresAt:      now.Add(samlTxTTL),
		CreatedAt:      now,
	}
	if err := s.store.CreateSAMLAuthnRequest(ctx, authnReq); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to start SAML login")
		return
	}
	payload, err := json.Marshal(samlTxPayload{
		RequestID:   requestID,
		RelayState:  relayState,
		CSRFNonce:   csrfNonce,
		ProviderID:  provider.ID,
		WorkspaceID: provider.WorkspaceID,
		ReturnTo:    returnTo,
		Exp:         authnReq.ExpiresAt.Unix(),
	})
	if err != nil || s.auth == nil {
		writeError(w, http.StatusInternalServerError, "unable to start SAML login")
		return
	}
	sealed, err := s.auth.SealOIDCTx(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to start SAML login")
		return
	}
	http.SetCookie(w, s.samlTxCookie(r, sealed, int(samlTxTTL/time.Second)))
	w.Header().Set("Cache-Control", "no-store")
	if built.Binding == "post" {
		s.renderSAMLPostForm(w, r, provider, built)
		return
	}
	http.Redirect(w, r, built.RedirectURL, http.StatusFound)
}

func (s *Server) renderSAMLPostForm(w http.ResponseWriter, r *http.Request, provider *models.SAMLProvider, built *saml.BuiltAuthnRequest) {
	nonce, err := randomOpaqueHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to render SAML form")
		return
	}
	action := strings.TrimSpace(built.PostURL)
	formAction := "'none'"
	if parsed, err := url.Parse(action); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		formAction = parsed.Scheme + "://" + parsed.Host
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; base-uri 'none'; form-action %s; script-src 'nonce-%s'", formAction, nonce))
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>SAML Sign-in</title></head><body>`+
		`<form id="saml-post-form" method="post" action="%s">`, html.EscapeString(action))
	for _, key := range sortedMapKeys(built.PostFields) {
		_, _ = fmt.Fprintf(w, `<input type="hidden" name="%s" value="%s">`, html.EscapeString(key), html.EscapeString(built.PostFields[key]))
	}
	_, _ = fmt.Fprintf(w, `</form><noscript><button type="submit" form="saml-post-form">Continue to sign in</button></noscript>`+
		`<script nonce="%s">document.getElementById('saml-post-form').submit();</script></body></html>`, nonce)
}

func sortedMapKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, s.samlTxCookie(r, "", -1))
	if s.configuredBaseURL() == "" {
		writeError(w, http.StatusServiceUnavailable, "base_url is not configured")
		return
	}
	ctx := r.Context()
	providerID := strings.TrimSpace(r.PathValue("id"))
	provider, err := s.store.GetSAMLProviderByIDGlobal(ctx, providerID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load SAML provider")
		return
	}
	if !provider.Enabled {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "provider_disabled", false)
		s.renderOAuthMessage(w, http.StatusForbidden, "SAML error", "Sign-in unavailable", "This SAML provider is disabled.", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "invalid_form", false)
		s.renderOAuthMessage(w, http.StatusBadRequest, "SAML error", "Sign-in failed", "The sign-in response could not be read.", "")
		return
	}
	samlResponse := strings.TrimSpace(r.PostForm.Get("SAMLResponse"))
	relayState := strings.TrimSpace(r.PostForm.Get("RelayState"))
	if samlResponse == "" || relayState == "" || len(relayState) > samlMaxRelayStateBytes {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "invalid_transaction", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SAML error", "Sign-in failed", "The sign-in request could not be verified. Start again.", "")
		return
	}
	tx, ok := s.openSAMLTx(r)
	if !ok || tx.ProviderID != provider.ID || tx.WorkspaceID != provider.WorkspaceID ||
		subtle.ConstantTimeCompare([]byte(relayState), []byte(tx.RelayState)) != 1 {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "invalid_transaction", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SAML error", "Sign-in failed", "The sign-in request could not be verified. Start again.", "")
		return
	}
	now := s.currentTime()
	consumed, err := s.store.ConsumeSAMLAuthnRequest(ctx, store.SAMLAuthnConsumeParams{
		RequestID:      tx.RequestID,
		WorkspaceID:    provider.WorkspaceID,
		ProviderID:     provider.ID,
		RelayStateHash: sha256HexString(tx.RelayState),
		CSRFNonceHash:  sha256HexString(tx.CSRFNonce),
		Now:            now,
	})
	if err != nil {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "invalid_transaction", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SAML error", "Sign-in failed", "The sign-in request could not be verified. Start again.", "")
		return
	}
	currentACS := s.samlTrustedACSURL(provider.ID)
	if strings.TrimSpace(consumed.ACSURL) == "" || subtle.ConstantTimeCompare([]byte(currentACS), []byte(consumed.ACSURL)) != 1 {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "acs_url_mismatch", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SAML error", "Sign-in failed", "The sign-in request could not be verified. Start again.", "")
		return
	}
	authnReq := models.SAMLAuthnRequest{
		RequestID:   consumed.RequestID,
		WorkspaceID: provider.WorkspaceID,
		ProviderID:  provider.ID,
		ReturnTo:    consumed.ReturnTo,
		ACSURL:      consumed.ACSURL,
	}
	assertion, err := saml.VerifySAMLResponseBase64(samlResponse, *provider, authnReq, now)
	if err != nil {
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", "", "", "", provider.IDPEntityID, "", "assertion_invalid", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SAML error", "Sign-in failed", "Your sign-in could not be verified. Try again.", "")
		return
	}
	if err := s.store.RecordSAMLAssertionReplay(ctx, store.SAMLAssertionReplayParams{
		WorkspaceID: provider.WorkspaceID,
		ProviderID:  provider.ID,
		AssertionID: assertion.AssertionID,
		ExpiresAt:   assertion.ReplayExpiresAt,
		RecordedAt:  now,
	}); err != nil {
		reason := "replay_store_failed"
		if errors.Is(err, store.ErrSAMLAssertionReplay) {
			reason = "assertion_replay"
		}
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", assertion.Email, "", assertion.Role, provider.IDPEntityID, assertion.Subject, reason, false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SAML error", "Sign-in failed", "This sign-in response has already been used.", "")
		return
	}
	user, sessionToken, provisioned, err := s.auth.LoginOrProvisionSAMLUser(ctx, store.SAMLReconcileParams{
		WorkspaceID:   provider.WorkspaceID,
		ProviderID:    provider.ID,
		IDPEntityID:   provider.IDPEntityID,
		Subject:       assertion.Subject,
		Email:         assertion.Email,
		RoleName:      assertion.Role,
		AutoProvision: provider.AutoProvision,
		NewUserID:     id.New("usr"),
		Now:           now,
	})
	if err != nil {
		reason := "provisioning_failed"
		switch {
		case errors.Is(err, store.ErrSAMLUserDisabled), errors.Is(err, store.ErrSAMLUserNotProvisioned):
			reason = "user_disabled"
		case errors.Is(err, store.ErrSAMLIdentityConflict):
			reason = "identity_conflict"
		case errors.Is(err, auth.ErrForbidden):
			reason = "forbidden"
		}
		s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.denied", "denied", assertion.Email, "", assertion.Role, provider.IDPEntityID, assertion.Subject, reason, false)
		s.renderOAuthMessage(w, http.StatusForbidden, "SAML error", "Access denied", "Your account is not permitted to sign in to this workspace.", "")
		return
	}
	if err := s.commitSessionCookie(w, r, sessionToken); err != nil {
		s.renderOAuthMessage(w, http.StatusInternalServerError, "SAML error", "Sign-in failed", "Unable to complete sign in. Try again.", "")
		return
	}
	s.recordSAMLAudit(ctx, provider.WorkspaceID, "auth.saml.login", "success", user.Email, user.ID, assertion.Role, provider.IDPEntityID, assertion.Subject, "", provisioned)
	returnTo, ok := validateOIDCReturnTo(consumed.ReturnTo)
	if !ok || strings.TrimSpace(consumed.ReturnTo) == "" {
		returnTo = "/"
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, returnTo, http.StatusFound)
}

func (s *Server) handleListSCIMTokens(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tokens, err := s.store.ListSCIMTokens(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list SCIM tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": nonNil(tokens)})
}

func (s *Server) handleCreateSCIMToken(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Name        string `json:"name"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.ExpiresDays < 0 || req.ExpiresDays > 3650 {
		writeError(w, http.StatusBadRequest, "expires_days must be between 0 and 3650")
		return
	}
	raw, hash, prefix, err := scim.GenerateSCIMToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to generate SCIM token")
		return
	}
	now := s.currentTime()
	creator := strings.TrimSpace(p.UserID)
	if creator == "" {
		creator = strings.TrimSpace(p.ID)
	}
	token := models.SCIMToken{
		ID:          id.New("sct"),
		WorkspaceID: p.WorkspaceID,
		Name:        name,
		TokenHash:   hash,
		TokenPrefix: prefix,
		CreatedBy:   creator,
		CreatedAt:   now,
	}
	if req.ExpiresDays > 0 {
		expires := now.Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
		token.ExpiresAt = &expires
	}
	if err := s.store.CreateSCIMToken(r.Context(), token); err != nil {
		mapEnterpriseStoreError(w, err, "unable to create SCIM token")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "scim.token.create", "scim_token", token.ID, "success", "created SCIM token")
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "raw_token": raw})
}

func (s *Server) handleRevokeSCIMToken(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tokenID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.RevokeSCIMToken(r.Context(), p.WorkspaceID, tokenID, s.currentTime()); err != nil {
		mapEnterpriseStoreError(w, err, "unable to revoke SCIM token")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "scim.token.revoke", "scim_token", tokenID, "success", "revoked SCIM token")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": tokenID})
}

func (s *Server) handleListSCIMGroupMappings(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	groups, _, err := s.store.ListSCIMGroups(r.Context(), p.WorkspaceID, store.SCIMGroupFilter{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list SCIM groups")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": nonNil(groups)})
}

func (s *Server) handleUpdateSCIMGroupMapping(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	groupID := strings.TrimSpace(r.PathValue("group_id"))
	var req struct {
		MappedRole string `json:"mapped_role"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	now := s.currentTime()
	var captured models.SecurityLogEvent
	params := store.SCIMGroupRoleParams{
		WorkspaceID: p.WorkspaceID,
		SCIMGroupID: groupID,
		MappedRole:  strings.TrimSpace(req.MappedRole),
		Now:         now,
		BuildAudit: func(group models.SCIMGroup, revocations map[string]models.CredentialRevocationSummary, at time.Time) (store.GovernanceAuditAppendParams, error) {
			event := s.buildAuditEvent(p.WorkspaceID, p, "scim.group.role", "Group", group.ID, "success", "updated SCIM group role mapping", false)
			event.Timestamp = at
			event.Fields["display_name"] = group.DisplayName
			event.Fields["mapped_role"] = group.MappedRole
			event.Fields["revoked_users"] = strconv.Itoa(len(revocations))
			return s.prepareHostTokenGovernanceAudit(event, at, &captured)
		},
	}
	res, err := s.store.SetSCIMGroupMappedRoleAuthorized(ctx, s.mutationActorFromRequest(r, p), params)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to update SCIM group mapping")
		return
	}
	if res != nil && res.AuditResult != nil && captured.ID != "" {
		s.deliverGovernanceAuditRecorded(ctx, captured, res.AuditResult)
	}
	writeJSON(w, http.StatusOK, res.Group)
}
