package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	oidcTxCookieName = "vf_oidc_tx"
	oidcTxTTL        = 10 * time.Minute
	oidcMaxUsedTx    = 8192
)

type oidcTxPayload struct {
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	ReturnTo     string `json:"return_to"`
	Exp          int64  `json:"exp"`
}

// validateOIDCReturnTo only allows same-origin relative paths.
func validateOIDCReturnTo(raw string) (string, bool) {
	if raw == "" {
		return "/", true
	}
	for _, r := range raw {
		if r <= 0x1f || r == 0x7f || r == '\\' {
			return "", false
		}
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	if u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.User != nil {
		return "", false
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "", false
	}
	for _, r := range u.Path {
		if r <= 0x1f || r == 0x7f || r == '\\' {
			return "", false
		}
	}
	return raw, true
}

func (s *Server) oidcTxCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     oidcTxCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.auth.CookieSecure() || s.requestScheme(r) == "https",
	}
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		writeError(w, http.StatusNotFound, "OIDC SSO is not enabled")
		return
	}
	returnTo, ok := validateOIDCReturnTo(r.URL.Query().Get("return_to"))
	if !ok {
		s.renderOAuthMessage(w, http.StatusBadRequest, "SSO error", "Invalid redirect", "The return_to path must be a relative path on this server.", "")
		return
	}
	redirectURI := s.oauthBaseURL(r) + "/auth/oidc/callback"
	params, err := s.oidc.StartAuth(r.Context(), redirectURI)
	if err != nil {
		s.recordOIDCAudit(r, models.DefaultWorkspaceID, "auth.sso.denied", "denied", "", "", "", s.oidc.IssuerURL(), "", "discovery_failed", false)
		s.renderOAuthMessage(w, http.StatusBadGateway, "SSO error", "SSO unavailable", "The identity provider could not be reached. Try again later.", "")
		return
	}
	payload, err := json.Marshal(oidcTxPayload{
		State:        params.State,
		Nonce:        params.Nonce,
		CodeVerifier: params.CodeVerifier,
		ReturnTo:     returnTo,
		Exp:          time.Now().UTC().Add(oidcTxTTL).Unix(),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to start SSO login")
		return
	}
	sealed, err := s.auth.SealValue(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to start SSO login")
		return
	}
	http.SetCookie(w, s.oidcTxCookie(r, sealed, int(oidcTxTTL/time.Second)))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, params.AuthURL, http.StatusFound)
}

func (s *Server) openOIDCTx(r *http.Request) (*oidcTxPayload, bool) {
	cookie, err := r.Cookie(oidcTxCookieName)
	if err != nil || cookie.Value == "" {
		return nil, false
	}
	raw, err := s.auth.OpenValue(cookie.Value)
	if err != nil {
		return nil, false
	}
	var tx oidcTxPayload
	if err := json.Unmarshal(raw, &tx); err != nil {
		return nil, false
	}
	if tx.State == "" || tx.Nonce == "" || tx.CodeVerifier == "" {
		return nil, false
	}
	if time.Now().UTC().Unix() > tx.Exp {
		return nil, false
	}
	return &tx, true
}

// consumeOIDCTx enforces single-use transaction cookies per process with a hard memory cap.
func (s *Server) consumeOIDCTx(state string, exp int64) bool {
	if state == "" {
		return false
	}
	s.oidcMu.Lock()
	defer s.oidcMu.Unlock()
	if s.oidcUsedTx == nil {
		s.oidcUsedTx = make(map[string]time.Time)
	}
	now := time.Now()
	if _, used := s.oidcUsedTx[state]; used {
		return false
	}
	if len(s.oidcUsedTx) >= oidcMaxUsedTx {
		for key, expiry := range s.oidcUsedTx {
			if now.After(expiry) {
				delete(s.oidcUsedTx, key)
			}
		}
		for len(s.oidcUsedTx) >= oidcMaxUsedTx {
			var oldestKey string
			var oldestExp time.Time
			for key, expiry := range s.oidcUsedTx {
				if oldestKey == "" || expiry.Before(oldestExp) {
					oldestKey = key
					oldestExp = expiry
				}
			}
			delete(s.oidcUsedTx, oldestKey)
		}
	}
	s.oidcUsedTx[state] = time.Unix(exp, 0).Add(oidcTxTTL)
	return true
}

func (s *Server) recordOIDCAudit(r *http.Request, workspaceID, action, outcome, email, userID, role, issuer, subject, reason string, provisioned bool) {
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	s.recordSSOAudit(auditCtx, workspaceID, action, outcome, email, userID, role, issuer, subject, reason, provisioned)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, s.oidcTxCookie(r, "", -1))

	if s.oidc == nil {
		writeError(w, http.StatusNotFound, "OIDC SSO is not enabled")
		return
	}
	ctx := r.Context()
	workspaceID := models.DefaultWorkspaceID
	if s.store != nil {
		if _, err := s.store.GetWorkspace(ctx, workspaceID); errors.Is(err, store.ErrNotFound) {
			if list, listErr := s.store.ListWorkspaces(ctx); listErr == nil && len(list) > 0 {
				workspaceID = list[0].ID
			}
		}
	}

	if strings.TrimSpace(r.URL.Query().Get("error")) != "" {
		s.recordOIDCAudit(r, workspaceID, "auth.sso.denied", "denied", "", "", "", s.oidc.IssuerURL(), "", "idp_error", false)
		s.renderOAuthMessage(w, http.StatusForbidden, "SSO error", "Sign-in failed", "The identity provider rejected the sign-in request. Try again.", "")
		return
	}

	tx, ok := s.openOIDCTx(r)
	if !ok {
		s.recordOIDCAudit(r, workspaceID, "auth.sso.denied", "denied", "", "", "", s.oidc.IssuerURL(), "", "invalid_state", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SSO error", "Sign-in failed", "The sign-in request could not be verified. Start again.", "")
		return
	}

	state := r.URL.Query().Get("state")
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if state == "" || code == "" || subtle.ConstantTimeCompare([]byte(state), []byte(tx.State)) != 1 {
		s.recordOIDCAudit(r, workspaceID, "auth.sso.denied", "denied", "", "", "", s.oidc.IssuerURL(), "", "invalid_state", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SSO error", "Sign-in failed", "The sign-in request could not be verified. Start again.", "")
		return
	}
	if !s.consumeOIDCTx(tx.State, tx.Exp) {
		s.recordOIDCAudit(r, workspaceID, "auth.sso.denied", "denied", "", "", "", s.oidc.IssuerURL(), "", "invalid_state", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SSO error", "Sign-in failed", "The sign-in request could not be verified. Start again.", "")
		return
	}

	claims, err := s.oidc.ExchangeAndVerify(ctx, code, s.oauthBaseURL(r)+"/auth/oidc/callback", tx.CodeVerifier, tx.Nonce)
	if err != nil {
		s.recordOIDCAudit(r, workspaceID, "auth.sso.denied", "denied", "", "", "", s.oidc.IssuerURL(), "", "token_verification_failed", false)
		s.renderOAuthMessage(w, http.StatusUnauthorized, "SSO error", "Sign-in failed", "Your sign-in could not be verified. Try again.", "")
		return
	}

	role, err := s.oidc.ResolveAccess(*claims)
	if err != nil {
		s.recordOIDCAudit(r, workspaceID, "auth.sso.denied", "denied", claims.Email, "", "", claims.Issuer, claims.Subject, oidcAccessDeniedReason(err), false)
		s.renderOAuthMessage(w, http.StatusForbidden, "SSO error", "Access denied", "Your account is not permitted to sign in to this workspace.", "")
		return
	}

	user, sessionToken, provisioned, err := s.auth.LoginOrProvisionOIDCUser(ctx, workspaceID, *claims, role, s.oidc.AutoProvision())
	if err != nil {
		s.recordOIDCAudit(r, workspaceID, "auth.sso.denied", "denied", claims.Email, "", role, claims.Issuer, claims.Subject, oidcProvisionDeniedReason(err), false)
		s.renderOAuthMessage(w, http.StatusForbidden, "SSO error", "Access denied", "Your account is not permitted to sign in to this workspace.", "")
		return
	}

	s.auth.SetSessionCookie(w, sessionToken)
	s.recordOIDCAudit(r, workspaceID, "auth.sso.login", "success", user.Email, user.ID, role, claims.Issuer, claims.Subject, "", provisioned)

	returnTo, ok := validateOIDCReturnTo(tx.ReturnTo)
	if !ok {
		returnTo = "/"
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, returnTo, http.StatusFound)
}

func oidcAccessDeniedReason(err error) string {
	switch {
	case errors.Is(err, auth.ErrOIDCEmailNotVerified):
		return "email_not_verified"
	case errors.Is(err, auth.ErrOIDCDomainNotAllowed):
		return "domain_not_allowed"
	case errors.Is(err, auth.ErrOIDCInvalidToken):
		return "invalid_claims"
	case errors.Is(err, auth.ErrOIDCInvalidConfig):
		return "config_error"
	case errors.Is(err, auth.ErrOIDCRoleDenied):
		return "role_denied"
	default:
		return "access_denied"
	}
}

func oidcProvisionDeniedReason(err error) string {
	switch {
	case errors.Is(err, auth.ErrOIDCUserNotProvisioned):
		return "user_not_provisioned"
	case errors.Is(err, auth.ErrOIDCIdentityConflict):
		return "identity_conflict"
	default:
		return "provisioning_failed"
	}
}
