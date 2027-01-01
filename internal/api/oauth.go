package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	oauthAuthCodeTTL     = 10 * time.Minute
	oauthAccessTokenTTL  = time.Hour
	oauthRefreshTokenTTL = 30 * 24 * time.Hour
	oauthDeviceCodeTTL   = 15 * time.Minute
	oauthDeviceInterval  = 5
	oauthReplayGrace     = 250 * time.Millisecond
	oauthCSRFCookieName  = "vf_oauth_csrf"
	oauthDeviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"
	oauthDefaultClientID = "vulnfrog-cli"
	oauthUserCodeCharset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

const (
	oauthRegisterBodyLimit         int64 = 16 << 10
	defaultMaxDynamicOAuthClients        = 1000
	oauthDynamicClientStaleTTL           = 24 * time.Hour
	oauthRegisterMaxClientNameLen        = 128
	oauthRegisterMaxRedirectURIs         = 10
	oauthRegisterMaxRedirectURILen       = 512
	oauthRegisterMaxGrantTypes           = 4
	oauthRegisterMaxResponseTypes        = 4
	oauthRegisterMaxAuthMethodLen        = 32
	oauthRegisterMaxScopeLen             = 512
)

var (
	oauthAdvertisedScopes = []string{auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin}
	oauthSchemePattern    = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)
	oauthBlockedScheme    = map[string]bool{
		"javascript":    true,
		"data":          true,
		"vbscript":      true,
		"file":          true,
		"blob":          true,
		"about":         true,
		"intent":        true,
		"chrome":        true,
		"ms-appx":       true,
		"itms-services": true,
	}
)

func (s *Server) registerOAuthRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleOAuthProtectedResource)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.handleOAuthProtectedResource)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleOAuthAuthorizationServer)
	mux.HandleFunc("POST /oauth/register", s.handleOAuthRegister)
	mux.HandleFunc("GET /oauth/authorize", s.handleOAuthAuthorizeGet)
	mux.HandleFunc("POST /oauth/authorize", s.handleOAuthAuthorizePost)
	mux.HandleFunc("POST /oauth/token", s.handleOAuthToken)
	mux.HandleFunc("POST /oauth/device", s.handleOAuthDeviceCreate)
	mux.HandleFunc("GET /oauth/device", s.handleOAuthDeviceGet)
	mux.HandleFunc("POST /oauth/device/approve", s.handleOAuthDeviceApprove)
	mux.HandleFunc("GET /auth/oidc/login", s.handleOIDCLogin)
	mux.HandleFunc("GET /auth/oidc/callback", s.handleOIDCCallback)
	mux.HandleFunc("POST /oauth/revoke", s.handleOAuthRevoke)
	mux.HandleFunc("GET /invite/{token}", s.handleInvitePageGet)
	mux.HandleFunc("POST /invite/{token}", s.handleInvitePagePost)
}

func (s *Server) oauthBaseURL(r *http.Request) string {
	return strings.TrimRight(s.effectiveBaseURL(r), "/")
}

func (s *Server) oidcLoginURL(returnTo string) string {
	return "/auth/oidc/login?return_to=" + url.QueryEscape(returnTo)
}

func (s *Server) oidcDisplayName() string {
	if s.oidc == nil {
		return ""
	}
	return s.oidc.DisplayName()
}

func (s *Server) oidcDisablesPasswordLogin() bool {
	return s.oidc != nil && s.oidc.DisablePasswordLogin()
}

func (s *Server) handleOAuthProtectedResource(w http.ResponseWriter, r *http.Request) {
	base := s.oauthBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":              base + "/mcp",
		"authorization_servers": []string{base},
		"scopes_supported":      oauthAdvertisedScopes,
		"bearer_methods_supported": []string{
			"header",
		},
	})
}

func (s *Server) handleOAuthAuthorizationServer(w http.ResponseWriter, r *http.Request) {
	base := s.oauthBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/oauth/authorize",
		"token_endpoint":                        base + "/oauth/token",
		"registration_endpoint":                 base + "/oauth/register",
		"device_authorization_endpoint":         base + "/oauth/device",
		"revocation_endpoint":                   base + "/oauth/revoke",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token", oauthDeviceGrantType},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                      oauthAdvertisedScopes,
	})
}

type oauthRegisterRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
}

func (s *Server) handleOAuthRegister(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, oauthRegisterBodyLimit))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeOAuthError(w, http.StatusRequestEntityTooLarge, "invalid_client_metadata", "request body too large")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON body")
		return
	}
	var req oauthRegisterRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON body")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON body")
		return
	}

	req.ClientName = strings.TrimSpace(req.ClientName)
	if req.ClientName == "" {
		req.ClientName = "MCP Client"
	}
	if len(req.ClientName) > oauthRegisterMaxClientNameLen {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "client_name is too long")
		return
	}

	req.TokenEndpointAuthMethod = strings.TrimSpace(req.TokenEndpointAuthMethod)
	if req.TokenEndpointAuthMethod == "" {
		req.TokenEndpointAuthMethod = "none"
	}
	if len(req.TokenEndpointAuthMethod) > oauthRegisterMaxAuthMethodLen || req.TokenEndpointAuthMethod != "none" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "only public PKCE clients are supported")
		return
	}

	if len(req.GrantTypes) > oauthRegisterMaxGrantTypes {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "too many grant_types")
		return
	}
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	grants := make([]string, 0, len(req.GrantTypes))
	seenGrants := make(map[string]struct{}, len(req.GrantTypes))
	for _, grant := range req.GrantTypes {
		switch grant {
		case "authorization_code", "refresh_token", oauthDeviceGrantType:
		default:
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", fmt.Sprintf("unsupported grant_type %q", grant))
			return
		}
		if _, ok := seenGrants[grant]; ok {
			continue
		}
		seenGrants[grant] = struct{}{}
		grants = append(grants, grant)
	}
	hasAuthCode := slices.Contains(grants, "authorization_code")

	if len(req.ResponseTypes) > oauthRegisterMaxResponseTypes {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "too many response_types")
		return
	}
	for _, rt := range req.ResponseTypes {
		if strings.TrimSpace(rt) != "code" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", fmt.Sprintf("unsupported response_type %q", rt))
			return
		}
	}

	req.Scope = strings.TrimSpace(req.Scope)
	if len(req.Scope) > oauthRegisterMaxScopeLen {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "scope is too long")
		return
	}
	if req.Scope != "" {
		if _, err := oauthPermissionsForScope(req.Scope); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
			return
		}
	}

	if len(req.RedirectURIs) > oauthRegisterMaxRedirectURIs || (hasAuthCode && len(req.RedirectURIs) == 0) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must contain between 1 and 10 entries")
		return
	}
	redirects := make([]string, 0, len(req.RedirectURIs))
	seenRedirects := make(map[string]struct{}, len(req.RedirectURIs))
	for _, raw := range req.RedirectURIs {
		if len(raw) == 0 || len(raw) > oauthRegisterMaxRedirectURILen || !validOAuthRedirectURI(raw) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", fmt.Sprintf("redirect URI %q is not allowed", raw))
			return
		}
		if _, ok := seenRedirects[raw]; ok {
			continue
		}
		seenRedirects[raw] = struct{}{}
		redirects = append(redirects, raw)
	}

	now := time.Now().UTC()
	client := models.OAuthClient{
		ClientID:                id.New("cli"),
		ClientName:              req.ClientName,
		RedirectURIs:            redirects,
		GrantTypes:              grants,
		TokenEndpointAuthMethod: "none",
		Dynamic:                 true,
		CreatedAt:               now,
	}
	maxClients := s.maxDynamicOAuthClients
	if maxClients <= 0 {
		maxClients = defaultMaxDynamicOAuthClients
	}
	if err := s.store.RegisterDynamicOAuthClient(r.Context(), client, maxClients, now.Add(-oauthDynamicClientStaleTTL), now); err != nil {
		if errors.Is(err, store.ErrOAuthClientLimitReached) {
			writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "dynamic client registration limit reached")
			return
		}
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to register client")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  client.ClientID,
		"client_name":                client.ClientName,
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                client.GrantTypes,
		"token_endpoint_auth_method": client.TokenEndpointAuthMethod,
		"client_id_issued_at":        now.Unix(),
	})
}

func validOAuthRedirectURI(raw string) bool {
	if raw == "" {
		return false
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if oauthBlockedScheme[scheme] || !oauthSchemePattern.MatchString(scheme) {
		return false
	}
	switch scheme {
	case "https":
		return u.Hostname() != ""
	case "http":
		switch strings.ToLower(u.Hostname()) {
		case "127.0.0.1", "localhost", "::1":
			return true
		default:
			return false
		}
	default:
		if u.Host != "" && u.Hostname() == "" {
			return false
		}
		return u.Host != "" || u.Path != ""
	}
}

type oauthAuthorizeParams struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
}

func oauthParamsFromValues(values url.Values) oauthAuthorizeParams {
	return oauthAuthorizeParams{
		ResponseType:        values.Get("response_type"),
		ClientID:            values.Get("client_id"),
		RedirectURI:         values.Get("redirect_uri"),
		Scope:               values.Get("scope"),
		State:               values.Get("state"),
		CodeChallenge:       values.Get("code_challenge"),
		CodeChallengeMethod: values.Get("code_challenge_method"),
	}
}

func oauthParamError(p oauthAuthorizeParams) string {
	if p.ResponseType != "code" {
		return "response_type must be code"
	}
	if len(p.CodeChallenge) < 43 || len(p.CodeChallenge) > 128 {
		return "code_challenge must be between 43 and 128 characters"
	}
	if p.CodeChallengeMethod != "S256" {
		return "code_challenge_method must be S256"
	}
	if _, err := oauthPermissionsForScope(p.Scope); err != nil {
		return err.Error()
	}
	return ""
}

func (s *Server) oauthAuthorizeClient(r *http.Request, p oauthAuthorizeParams) (*models.OAuthClient, bool) {
	if p.ClientID == "" || p.RedirectURI == "" {
		return nil, false
	}
	client, err := s.store.GetOAuthClient(r.Context(), p.ClientID)
	if err != nil || client == nil {
		return nil, false
	}
	for _, uri := range client.RedirectURIs {
		if uri == p.RedirectURI {
			return client, true
		}
	}
	return nil, false
}

type oauthHiddenField struct {
	Name  string
	Value string
}

func oauthHiddenFields(p oauthAuthorizeParams) []oauthHiddenField {
	return []oauthHiddenField{
		{Name: "response_type", Value: p.ResponseType},
		{Name: "client_id", Value: p.ClientID},
		{Name: "redirect_uri", Value: p.RedirectURI},
		{Name: "scope", Value: p.Scope},
		{Name: "state", Value: p.State},
		{Name: "code_challenge", Value: p.CodeChallenge},
		{Name: "code_challenge_method", Value: p.CodeChallengeMethod},
	}
}

func (s *Server) handleOAuthAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	p := oauthParamsFromValues(r.URL.Query())
	client, ok := s.oauthAuthorizeClient(r, p)
	if !ok {
		s.renderOAuthMessage(w, http.StatusBadRequest, "Authorization error", "Invalid authorization request", "The client or redirect URI is not valid.", "")
		return
	}
	if msg := oauthParamError(p); msg != "" {
		s.redirectOAuthError(w, r, p.RedirectURI, p.State, "invalid_request", msg)
		return
	}
	if user, principal := s.oauthSessionPrincipal(r); user != nil {
		boundWS := oauthBoundWorkspaceID(principal)
		s.renderAuthorizeConsent(w, r, http.StatusOK, p, client, user, "", nil, boundWS)
		return
	}
	s.renderAuthorizeLogin(w, r, http.StatusOK, p, client, "", "")
}

func (s *Server) handleOAuthAuthorizePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderOAuthMessage(w, http.StatusBadRequest, "Authorization error", "Invalid request", "The request body could not be parsed.", "")
		return
	}
	form := r.PostForm
	p := oauthParamsFromValues(form)
	client, ok := s.oauthAuthorizeClient(r, p)
	if !ok {
		s.renderOAuthMessage(w, http.StatusBadRequest, "Authorization error", "Invalid authorization request", "The client or redirect URI is not valid.", "")
		return
	}
	action := strings.TrimSpace(form.Get("action"))
	decision := strings.TrimSpace(form.Get("decision"))
	email := strings.TrimSpace(form.Get("email"))
	sessionUser, sessionPrincipal := s.oauthSessionPrincipal(r)
	boundWS := oauthBoundWorkspaceID(sessionPrincipal)

	if s.oidcDisablesPasswordLogin() && (action == "login" || sessionUser == nil) {
		s.renderAuthorizeLogin(w, r, http.StatusForbidden, p, client, email, "Password login is disabled; use SSO.")
		return
	}

	if !s.verifyCSRFToken(r, form.Get("csrf_token")) {
		s.renderOAuthMessage(w, http.StatusForbidden, "Authorization error", "Request rejected", "The security token was missing or invalid. Reload the page and try again.", "")
		return
	}
	if msg := oauthParamError(p); msg != "" {
		s.redirectOAuthError(w, r, p.RedirectURI, p.State, "invalid_request", msg)
		return
	}

	if action == "login" {
		user, err := s.auth.AuthenticateCredentials(r.Context(), email, form.Get("password"))
		if err != nil {
			if errors.Is(err, auth.ErrForbidden) {
				s.renderAuthorizeLogin(w, r, http.StatusForbidden, p, client, email, "Your account is not permitted to sign in.")
				return
			}
			s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
			return
		}
		if err := s.establishSession(w, r, *user, user.PasswordHash); err != nil {
			if errors.Is(err, auth.ErrInvalidCreds) {
				s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
				return
			}
			if errors.Is(err, auth.ErrForbidden) {
				s.renderAuthorizeLogin(w, r, http.StatusForbidden, p, client, email, "Your account is not permitted to sign in.")
				return
			}
			s.renderOAuthMessage(w, http.StatusInternalServerError, "Authorization error", "Unable to complete sign in", "The session could not be created.", "")
			return
		}
		boundWS = ""
		s.renderAuthorizeConsent(w, r, http.StatusOK, p, client, user, "", nil, boundWS)
		return
	}

	if decision == "deny" {
		if sessionUser == nil {
			if email == "" || form.Get("password") == "" {
				s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
				return
			}
			if _, err := s.auth.AuthenticateCredentials(r.Context(), email, form.Get("password")); err != nil {
				if errors.Is(err, auth.ErrForbidden) {
					s.renderAuthorizeLogin(w, r, http.StatusForbidden, p, client, email, "Your account is not permitted to sign in.")
					return
				}
				s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
				return
			}
		}
		s.redirectOAuthError(w, r, p.RedirectURI, p.State, "access_denied", "The resource owner denied the request")
		return
	}

	if decision == "approve" || decision == "approve_readonly" || decision == "approve_operator" {
		user := sessionUser
		authenticatedViaPassword := false
		if user == nil {
			if email == "" || form.Get("password") == "" {
				s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
				return
			}
			u, err := s.auth.AuthenticateCredentials(r.Context(), email, form.Get("password"))
			if err != nil {
				if errors.Is(err, auth.ErrForbidden) {
					s.renderAuthorizeLogin(w, r, http.StatusForbidden, p, client, email, "Your account is not permitted to sign in.")
					return
				}
				s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
				return
			}
			user = u
			authenticatedViaPassword = true
		}
		wsID, err := s.oauthResolveWorkspace(r.Context(), user.ID, form.Get("workspace_id"), boundWS)
		if err != nil {
			s.renderAuthorizeConsent(w, r, http.StatusForbidden, p, client, user, "You do not have access to that workspace.", form, boundWS)
			return
		}
		requestedPerms, err := oauthPermissionsForScope(p.Scope)
		if err != nil {
			s.redirectOAuthError(w, r, p.RedirectURI, p.State, "invalid_scope", err.Error())
			return
		}
		var availablePerms []string
		if wsID == "" {
			availablePerms = s.oauthUserAvailablePermissions(r.Context(), user)
		} else {
			availablePerms = s.oauthEffectivePermissions(r.Context(), user, wsID)
		}
		allowedPerms := models.IntersectPermissions(availablePerms, requestedPerms)
		perms, errMsg := oauthResolveSubmittedPermissions(decision, form, allowedPerms)
		if errMsg != "" {
			s.renderAuthorizeConsent(w, r, http.StatusBadRequest, p, client, user, errMsg, form, boundWS)
			return
		}
		raw, hash, _, err := s.auth.GenerateToken("vfc")
		if err != nil {
			s.renderOAuthMessage(w, http.StatusInternalServerError, "Authorization error", "Unable to complete authorization", "The authorization code could not be created.", "")
			return
		}
		code := models.OAuthAuthCode{
			CodeHash:            hash,
			ClientID:            client.ClientID,
			UserID:              user.ID,
			WorkspaceID:         wsID,
			RedirectURI:         p.RedirectURI,
			Scope:               oauthGrantedScope(p.Scope, perms),
			Permissions:         perms,
			CodeChallenge:       p.CodeChallenge,
			CodeChallengeMethod: p.CodeChallengeMethod,
			ExpiresAt:           time.Now().UTC().Add(oauthAuthCodeTTL),
		}
		var createErr error
		if authenticatedViaPassword {
			createErr = s.store.CreateOAuthAuthCodeIfPasswordHash(r.Context(), code, user.PasswordHash)
		} else {
			createErr = s.store.CreateOAuthAuthCode(r.Context(), code)
		}
		if createErr != nil {
			if errors.Is(createErr, store.ErrSCIMUserDisabled) || errors.Is(createErr, store.ErrForbidden) {
				s.renderAuthorizeConsent(w, r, http.StatusForbidden, p, client, user, "Your account is no longer permitted to access this workspace.", form, boundWS)
				return
			}
			if authenticatedViaPassword && errors.Is(createErr, store.ErrConflict) {
				s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
				return
			}
			s.renderOAuthMessage(w, http.StatusInternalServerError, "Authorization error", "Unable to complete authorization", "The authorization code could not be stored.", "")
			return
		}
		params := url.Values{"code": {raw}}
		if p.State != "" {
			params.Set("state", p.State)
		}
		s.redirectOAuth(w, r, p.RedirectURI, params)
		return
	}

	if sessionUser != nil {
		s.renderAuthorizeConsent(w, r, http.StatusBadRequest, p, client, sessionUser, "Choose an authorization option to continue, or click Deny.", form, boundWS)
		return
	}
	if email != "" && form.Get("password") != "" {
		user, err := s.auth.AuthenticateCredentials(r.Context(), email, form.Get("password"))
		if err != nil {
			if errors.Is(err, auth.ErrForbidden) {
				s.renderAuthorizeLogin(w, r, http.StatusForbidden, p, client, email, "Your account is not permitted to sign in.")
				return
			}
			s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
			return
		}
		if err := s.establishSession(w, r, *user, user.PasswordHash); err != nil {
			if errors.Is(err, auth.ErrInvalidCreds) {
				s.renderAuthorizeLogin(w, r, http.StatusUnauthorized, p, client, email, "Invalid email or password.")
				return
			}
			if errors.Is(err, auth.ErrForbidden) {
				s.renderAuthorizeLogin(w, r, http.StatusForbidden, p, client, email, "Your account is not permitted to sign in.")
				return
			}
			s.renderOAuthMessage(w, http.StatusInternalServerError, "Authorization error", "Unable to complete sign in", "The session could not be created.", "")
			return
		}
		s.renderAuthorizeConsent(w, r, http.StatusOK, p, client, user, "", nil, "")
		return
	}
	s.renderAuthorizeLogin(w, r, http.StatusOK, p, client, email, "")
}

func (s *Server) commitSessionCookie(w http.ResponseWriter, r *http.Request, token string) error {
	if prev, err := r.Cookie(auth.SessionCookieName); err == nil && prev.Value != "" && prev.Value != token {
		if err := s.auth.RevokeSessionToken(r.Context(), prev.Value); err != nil {
			_ = s.auth.RevokeSessionToken(r.Context(), token)
			return err
		}
	}
	s.auth.SetSessionCookie(w, token)
	return nil
}

func (s *Server) establishSession(w http.ResponseWriter, r *http.Request, user models.User, expectedPasswordHash string) error {
	var token string
	var err error
	if expectedPasswordHash != "" {
		token, err = s.auth.CreateSessionTokenWithPasswordHash(r.Context(), user, expectedPasswordHash)
	} else {
		token, err = s.auth.CreateSessionTokenContext(r.Context(), user)
	}
	if err != nil {
		return err
	}
	return s.commitSessionCookie(w, r, token)
}

// oauthSessionPrincipal verifies the session token once and loads the user for that principal.
func (s *Server) oauthSessionPrincipal(r *http.Request) (*models.User, *auth.Principal) {
	if r == nil || s.auth == nil || s.store == nil {
		return nil, nil
	}
	cookie, err := r.Cookie(auth.SessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, nil
	}
	p, err := s.auth.VerifySessionToken(r.Context(), cookie.Value)
	if err != nil || p == nil || p.UserID == "" {
		return nil, nil
	}
	user, err := s.store.GetUserByIDGlobal(r.Context(), p.UserID)
	if err != nil || user == nil {
		return nil, nil
	}
	return user, p
}

func oauthBoundWorkspaceID(p *auth.Principal) string {
	if p != nil && p.Kind == auth.PrincipalUser && !p.AllWorkspaces && strings.TrimSpace(p.WorkspaceID) != "" {
		return p.WorkspaceID
	}
	return ""
}

func (s *Server) oauthResolveWorkspace(ctx context.Context, userID, ref, boundWS string) (string, error) {
	ref = strings.TrimSpace(ref)
	var wsID string
	if ref == "" {
		if boundWS != "" {
			wsID = boundWS
		} else {
			list, err := s.store.ListUserWorkspaces(ctx, userID)
			if err != nil || len(list) == 0 {
				return "", auth.ErrForbidden
			}
			accessible := false
			for _, ws := range list {
				denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, ws.ID, userID, "")
				if derr != nil {
					return "", auth.ErrForbidden
				}
				if !denied {
					accessible = true
					break
				}
			}
			if !accessible {
				return "", auth.ErrForbidden
			}
			return "", nil
		}
	} else {
		wsID = ref
		if _, err := s.store.GetWorkspace(ctx, wsID); err != nil {
			ws, nameErr := s.store.GetWorkspaceByName(ctx, wsID)
			if nameErr != nil {
				return "", auth.ErrForbidden
			}
			wsID = ws.ID
		}
		if boundWS != "" && wsID != boundWS {
			return "", auth.ErrForbidden
		}
	}
	member, err := s.store.GetWorkspaceMember(ctx, wsID, userID)
	if err != nil || member == nil {
		return "", auth.ErrForbidden
	}
	if denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, wsID, userID, member.Email); derr != nil || denied {
		return "", auth.ErrForbidden
	}
	return wsID, nil
}

func oauthScopeParts(scope string) []string {
	return strings.FieldsFunc(scope, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
}

func oauthScopeSummary(scope string, requestedPerms []string) string {
	if len(requestedPerms) == 0 || len(requestedPerms) == len(models.AllPermissions()) {
		return "Full workspace access requested"
	}
	count := len(oauthScopeParts(scope))
	if count == 1 {
		return "1 scope requested"
	}
	return fmt.Sprintf("%d scopes requested", count)
}

func oauthPermissionsForScope(scope string) ([]string, error) {
	parts := oauthScopeParts(scope)
	if len(parts) == 0 {
		return nil, nil
	}
	for _, part := range parts {
		if !validOAuthScope(part) {
			return nil, fmt.Errorf("unknown scope %q", part)
		}
	}
	perms := models.PermissionsForScopes(parts)
	if len(perms) == 0 {
		return nil, fmt.Errorf("unknown scope %q", scope)
	}
	return perms, nil
}

func validOAuthScope(scope string) bool {
	scope = strings.ToLower(strings.TrimSpace(scope))
	switch scope {
	case auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin:
		return true
	default:
		return models.ValidPermission(scope)
	}
}

type oauthWorkspaceOption struct {
	ID   string
	Name string
	Role string
}

func (s *Server) oauthWorkspaceOptions(ctx context.Context, userID, boundWS string) []oauthWorkspaceOption {
	list, err := s.store.ListUserWorkspaces(ctx, userID)
	if err != nil {
		return nil
	}
	out := make([]oauthWorkspaceOption, 0, len(list))
	for _, ws := range list {
		if boundWS != "" && ws.ID != boundWS {
			continue
		}
		if denied, err := s.store.IsSCIMDeniedInWorkspace(ctx, ws.ID, userID, ""); err != nil || denied {
			continue
		}
		out = append(out, oauthWorkspaceOption{ID: ws.ID, Name: ws.Name, Role: ws.RoleName})
	}
	return out
}

func (s *Server) renderAuthorizeLogin(w http.ResponseWriter, r *http.Request, status int, p oauthAuthorizeParams, client *models.OAuthClient, email, errMsg string) {
	view := oauthLoginView{
		Title:                "Sign in · Vulnfrog",
		ClientName:           client.ClientName,
		Email:                email,
		Error:                errMsg,
		HiddenFields:         oauthHiddenFields(p),
		CSRFToken:            s.issueCSRFToken(w, r),
		OIDCEnabled:          s.oidc != nil,
		OIDCDisplayName:      s.oidcDisplayName(),
		OIDCLoginURL:         s.oidcLoginURL(r.URL.RequestURI()),
		DisablePasswordLogin: s.oidcDisablesPasswordLogin(),
	}
	renderOAuthTemplateWithCSP(w, status, tplOAuthLogin, view, oauthStrictCSP)
}

func (s *Server) renderAuthorizeConsent(w http.ResponseWriter, r *http.Request, status int, p oauthAuthorizeParams, client *models.OAuthClient, user *models.User, errMsg string, form url.Values, boundWS string) {
	requestedPerms, _ := oauthPermissionsForScope(p.Scope)
	view := oauthConsentView{
		Title:               "Authorize · Vulnfrog",
		ClientName:          client.ClientName,
		Email:               user.Email,
		ScopeSummary:        oauthScopeSummary(p.Scope, requestedPerms),
		Error:               errMsg,
		Workspaces:          s.oauthWorkspaceOptions(r.Context(), user.ID, boundWS),
		HiddenFields:        oauthHiddenFields(p),
		CSRFToken:           s.issueCSRFToken(w, r),
		oauthPermissionView: s.oauthPermissionSelection(r.Context(), user, boundWS, requestedPerms, form),
	}
	renderOAuthTemplateWithCSP(w, status, tplOAuthConsent, view, oauthFormActionCSP(p.RedirectURI))
}

func (s *Server) redirectOAuth(w http.ResponseWriter, r *http.Request, redirectURI string, params url.Values) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		s.renderOAuthMessage(w, http.StatusBadRequest, "Authorization error", "Invalid redirect", "The redirect URI could not be parsed.", "")
		return
	}
	query := u.Query()
	for key, values := range params {
		query.Del(key)
		for _, v := range values {
			query.Add(key, v)
		}
	}
	u.RawQuery = query.Encode()
	w.Header().Set("Content-Security-Policy", oauthFormActionCSP(redirectURI))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) redirectOAuthError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, description string) {
	params := url.Values{"error": {code}}
	if description != "" {
		params.Set("error_description", description)
	}
	if state != "" {
		params.Set("state", state)
	}
	s.redirectOAuth(w, r, redirectURI, params)
}

func (s *Server) issueCSRFToken(w http.ResponseWriter, r *http.Request) string {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return ""
	}
	value := base64.RawURLEncoding.EncodeToString(nonce)
	token := s.auth.SignCSRFToken(value, csrfSignedValue(value, w, r))
	if token == "" {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oauthCSRFCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isSecureCookieRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((15 * time.Minute) / time.Second),
	})
	return token
}

func (s *Server) verifyCSRFToken(r *http.Request, formToken string) bool {
	if formToken == "" {
		return false
	}
	cookie, err := r.Cookie(oauthCSRFCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	if !hmac.Equal([]byte(cookie.Value), []byte(formToken)) {
		return false
	}
	return s.auth.VerifyCSRFToken(formToken, func(nonce string) string {
		return csrfSignedValue(nonce, nil, r)
	})
}

// csrfSignedValue binds the token to the current session so a pre-login token cannot be reused post-login.
func csrfSignedValue(nonce string, w http.ResponseWriter, r *http.Request) string {
	binding := "anon"
	if w != nil {
		if value := pendingSessionCookie(w); value != "" {
			binding = hashRateKey("", value)
		}
	}
	if binding == "anon" && r != nil {
		if cookie, err := r.Cookie(auth.SessionCookieName); err == nil && cookie.Value != "" {
			binding = hashRateKey("", cookie.Value)
		}
	}
	return nonce + "|" + binding
}

// pendingSessionCookie reads a session cookie set earlier in this response, before the browser sends it back.
func pendingSessionCookie(w http.ResponseWriter) string {
	prefix := auth.SessionCookieName + "="
	for _, raw := range w.Header().Values("Set-Cookie") {
		if !strings.HasPrefix(raw, prefix) {
			continue
		}
		value, _, _ := strings.Cut(strings.TrimPrefix(raw, prefix), ";")
		if value != "" {
			return value
		}
	}
	return ""
}

func (s *Server) handleOAuthDeviceCreate(w http.ResponseWriter, r *http.Request) {
	values, err := oauthRequestValues(r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	clientID := strings.TrimSpace(values.Get("client_id"))
	if clientID == "" {
		clientID = oauthDefaultClientID
	}
	scope := strings.TrimSpace(values.Get("scope"))
	if _, err := oauthPermissionsForScope(scope); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}
	raw, hash, _, err := s.auth.GenerateToken("vfd")
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to create device code")
		return
	}
	userCode, err := generateOAuthUserCode()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to create device code")
		return
	}
	now := time.Now().UTC()
	dc := models.OAuthDeviceCode{
		DeviceCodeHash:  hash,
		UserCode:        userCode,
		ClientID:        clientID,
		Scope:           scope,
		Status:          models.DeviceCodeStatusPending,
		IntervalSeconds: oauthDeviceInterval,
		ExpiresAt:       now.Add(oauthDeviceCodeTTL),
	}
	if err := s.store.CreateOAuthDeviceCode(r.Context(), dc); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to store device code")
		return
	}
	base := s.oauthBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":               raw,
		"user_code":                 userCode,
		"verification_uri":          base + "/oauth/device",
		"verification_uri_complete": base + "/oauth/device?user_code=" + url.QueryEscape(userCode),
		"expires_in":                int(oauthDeviceCodeTTL / time.Second),
		"interval":                  oauthDeviceInterval,
	})
}

func generateOAuthUserCode() (string, error) {
	alphabetLen := big.NewInt(int64(len(oauthUserCodeCharset)))
	var buf strings.Builder
	for i := 0; i < 8; i++ {
		idx, err := rand.Int(rand.Reader, alphabetLen)
		if err != nil {
			return "", err
		}
		buf.WriteByte(oauthUserCodeCharset[idx.Int64()])
	}
	code := buf.String()
	return code[:4] + "-" + code[4:], nil
}

func normalizeOAuthUserCode(code string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, strings.ToUpper(strings.TrimSpace(code)))
	if len(cleaned) == 8 {
		return cleaned[:4] + "-" + cleaned[4:]
	}
	return cleaned
}

func (s *Server) handleOAuthDeviceGet(w http.ResponseWriter, r *http.Request) {
	userCode := normalizeOAuthUserCode(r.URL.Query().Get("user_code"))
	s.renderAuthorizeDevice(w, r, http.StatusOK, userCode, "", "", nil)
}

func (s *Server) renderAuthorizeDevice(w http.ResponseWriter, r *http.Request, status int, userCode, email, errMsg string, form url.Values) {
	user, principal := s.oauthSessionPrincipal(r)
	s.renderAuthorizeDeviceForUser(w, r, status, user, oauthBoundWorkspaceID(principal), userCode, email, errMsg, form)
}

func (s *Server) renderAuthorizeDeviceForUser(w http.ResponseWriter, r *http.Request, status int, user *models.User, boundWS, userCode, email, errMsg string, form url.Values) {
	returnTo := "/oauth/device"
	if userCode != "" {
		returnTo = "/oauth/device?user_code=" + url.QueryEscape(userCode)
	}
	view := oauthDeviceView{
		Title:                "Device login · Vulnfrog",
		UserCode:             userCode,
		Email:                email,
		Error:                errMsg,
		CSRFToken:            s.issueCSRFToken(w, r),
		OIDCEnabled:          s.oidc != nil,
		OIDCDisplayName:      s.oidcDisplayName(),
		OIDCLoginURL:         s.oidcLoginURL(returnTo),
		DisablePasswordLogin: s.oidcDisablesPasswordLogin(),
	}
	var requestedPerms []string
	if userCode != "" {
		if dc, err := s.store.GetOAuthDeviceCodeByUserCode(r.Context(), normalizeOAuthUserCode(userCode)); err == nil && dc != nil {
			requestedPerms, _ = oauthPermissionsForScope(dc.Scope)
			view.ScopeSummary = oauthScopeSummary(dc.Scope, requestedPerms)
		}
	}
	if user != nil {
		view.LoggedIn = true
		if view.Email == "" {
			view.Email = user.Email
		}
		view.Workspaces = s.oauthWorkspaceOptions(r.Context(), user.ID, boundWS)
		view.oauthPermissionView = s.oauthPermissionSelection(r.Context(), user, boundWS, requestedPerms, form)
	}
	renderOAuthTemplate(w, status, tplOAuthDevice, view)
}

func (s *Server) handleOAuthDeviceApprove(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderAuthorizeDevice(w, r, http.StatusBadRequest, "", "", "The request body could not be parsed.", nil)
		return
	}
	form := r.PostForm
	userCode := normalizeOAuthUserCode(form.Get("user_code"))
	email := strings.TrimSpace(form.Get("email"))
	action := strings.TrimSpace(form.Get("action"))
	sessionUser, sessionPrincipal := s.oauthSessionPrincipal(r)
	boundWS := oauthBoundWorkspaceID(sessionPrincipal)
	if s.oidcDisablesPasswordLogin() && (action == "login" || sessionUser == nil) {
		s.renderAuthorizeDeviceForUser(w, r, http.StatusForbidden, sessionUser, boundWS, userCode, "", "Password login is disabled; use SSO.", nil)
		return
	}
	if !s.verifyCSRFToken(r, form.Get("csrf_token")) {
		s.renderOAuthMessage(w, http.StatusForbidden, "Device login", "Request rejected", "The security token was missing or invalid. Reload the page and try again.", "")
		return
	}
	dc, err := s.store.GetOAuthDeviceCodeByUserCode(r.Context(), userCode)
	now := time.Now().UTC()
	if err != nil || dc == nil || !now.Before(dc.ExpiresAt) || dc.Status != models.DeviceCodeStatusPending {
		s.renderAuthorizeDeviceForUser(w, r, http.StatusBadRequest, sessionUser, boundWS, userCode, email, "This code is invalid or has expired.", form)
		return
	}
	var user *models.User
	authenticatedViaPassword := false
	if action == "login" {
		if sessionUser != nil {
			user = sessionUser
		} else {
			u, err := s.auth.AuthenticateCredentials(r.Context(), email, form.Get("password"))
			if err != nil {
				if errors.Is(err, auth.ErrForbidden) {
					s.renderAuthorizeDeviceForUser(w, r, http.StatusForbidden, nil, boundWS, userCode, email, "Your account is not permitted to sign in.", nil)
					return
				}
				s.renderAuthorizeDeviceForUser(w, r, http.StatusUnauthorized, nil, boundWS, userCode, email, "Invalid email or password.", nil)
				return
			}
			user = u
			authenticatedViaPassword = true
		}
		if authenticatedViaPassword {
			if err := s.establishSession(w, r, *user, user.PasswordHash); err != nil {
				if errors.Is(err, auth.ErrInvalidCreds) {
					s.renderAuthorizeDeviceForUser(w, r, http.StatusUnauthorized, nil, boundWS, userCode, email, "Invalid email or password.", nil)
					return
				}
				if errors.Is(err, auth.ErrForbidden) {
					s.renderAuthorizeDeviceForUser(w, r, http.StatusForbidden, nil, boundWS, userCode, email, "Your account is not permitted to sign in.", nil)
					return
				}
				s.renderOAuthMessage(w, http.StatusInternalServerError, "Device login", "Unable to complete sign in", "The session could not be created.", "")
				return
			}
		}
		s.renderAuthorizeDeviceForUser(w, r, http.StatusOK, user, boundWS, dc.UserCode, user.Email, "", nil)
		return
	}
	if sessionUser != nil {
		user = sessionUser
	} else {
		if email == "" || form.Get("password") == "" {
			s.renderAuthorizeDeviceForUser(w, r, http.StatusUnauthorized, nil, boundWS, userCode, email, "Invalid email or password.", form)
			return
		}
		u, err := s.auth.AuthenticateCredentials(r.Context(), email, form.Get("password"))
		if err != nil {
			if errors.Is(err, auth.ErrForbidden) {
				s.renderAuthorizeDeviceForUser(w, r, http.StatusForbidden, nil, boundWS, userCode, email, "Your account is not permitted to sign in.", form)
				return
			}
			s.renderAuthorizeDeviceForUser(w, r, http.StatusUnauthorized, nil, boundWS, userCode, email, "Invalid email or password.", form)
			return
		}
		user = u
		authenticatedViaPassword = true
		boundWS = ""
	}
	decision := strings.TrimSpace(form.Get("decision"))
	switch decision {
	case "deny":
		_ = s.store.DenyOAuthDeviceCode(r.Context(), dc.UserCode)
		s.renderOAuthMessage(w, http.StatusOK, "Device login", "Device login denied", "You can close this tab and return to your terminal.", "")
		return
	case "approve", "approve_readonly", "approve_operator":
	default:
		s.renderAuthorizeDeviceForUser(w, r, http.StatusBadRequest, sessionUser, boundWS, userCode, email, "A valid decision is required.", form)
		return
	}
	wsID, err := s.oauthResolveWorkspace(r.Context(), user.ID, form.Get("workspace_id"), boundWS)
	if err != nil {
		s.renderAuthorizeDeviceForUser(w, r, http.StatusForbidden, sessionUser, boundWS, userCode, email, "You do not have access to that workspace.", form)
		return
	}
	requestedPerms, err := oauthPermissionsForScope(dc.Scope)
	if err != nil {
		s.renderAuthorizeDeviceForUser(w, r, http.StatusBadRequest, sessionUser, boundWS, userCode, email, "This device request has an invalid scope.", form)
		return
	}
	var availablePerms []string
	if wsID == "" {
		availablePerms = s.oauthUserAvailablePermissions(r.Context(), user)
	} else {
		availablePerms = s.oauthEffectivePermissions(r.Context(), user, wsID)
	}
	allowedPerms := models.IntersectPermissions(availablePerms, requestedPerms)
	perms, errMsg := oauthResolveSubmittedPermissions(decision, form, allowedPerms)
	if errMsg != "" {
		s.renderAuthorizeDeviceForUser(w, r, http.StatusBadRequest, sessionUser, boundWS, userCode, email, errMsg, form)
		return
	}
	if authenticatedViaPassword {
		if err := s.establishSession(w, r, *user, user.PasswordHash); err != nil {
			if errors.Is(err, auth.ErrInvalidCreds) {
				s.renderAuthorizeDeviceForUser(w, r, http.StatusUnauthorized, nil, boundWS, userCode, email, "Invalid email or password.", form)
				return
			}
			if errors.Is(err, auth.ErrForbidden) {
				s.renderAuthorizeDeviceForUser(w, r, http.StatusForbidden, nil, boundWS, userCode, email, "Your account is not permitted to sign in.", form)
				return
			}
			s.renderOAuthMessage(w, http.StatusInternalServerError, "Device login", "Unable to complete sign in", "The session could not be created.", "")
			return
		}
	}
	if err := s.store.ApproveOAuthDeviceCode(r.Context(), dc.UserCode, user.ID, wsID, perms); err != nil {
		if errors.Is(err, store.ErrSCIMUserDisabled) || errors.Is(err, store.ErrForbidden) {
			s.renderAuthorizeDeviceForUser(w, r, http.StatusForbidden, user, boundWS, userCode, email, "Your account is not permitted to sign in.", form)
			return
		}
		s.renderAuthorizeDeviceForUser(w, r, http.StatusConflict, user, boundWS, userCode, email, "This code can no longer be approved.", form)
		return
	}
	s.renderOAuthMessage(w, http.StatusOK, "Device login", "Device approved", "You can close this tab and return to your terminal.", "")
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	values, err := oauthRequestValues(r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	switch values.Get("grant_type") {
	case "authorization_code":
		s.oauthTokenAuthorizationCode(w, r, values)
	case "refresh_token":
		s.oauthTokenRefresh(w, r, values)
	case oauthDeviceGrantType:
		s.oauthTokenDeviceCode(w, r, values)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	}
}

func (s *Server) oauthUserWorkspaceAccess(ctx context.Context, user *models.User, workspaceID string) (bool, error) {
	if user == nil {
		return false, nil
	}
	if strings.TrimSpace(workspaceID) == "" {
		list, err := s.store.ListUserWorkspaces(ctx, user.ID)
		if err != nil {
			return false, err
		}
		for _, ws := range list {
			denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, ws.ID, user.ID, user.Email)
			if derr != nil {
				return false, derr
			}
			if !denied {
				return true, nil
			}
		}
		return false, nil
	}
	member, err := s.store.GetWorkspaceMember(ctx, workspaceID, user.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if member == nil {
		return false, nil
	}
	email := strings.TrimSpace(user.Email)
	if email == "" {
		email = member.Email
	}
	denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, workspaceID, user.ID, email)
	if derr != nil {
		return false, derr
	}
	if denied {
		return false, store.ErrSCIMUserDisabled
	}
	return true, nil
}

func (s *Server) oauthUserAccessError(w http.ResponseWriter, err error, code string) {
	if errors.Is(err, store.ErrSCIMUserDisabled) {
		writeOAuthError(w, http.StatusBadRequest, code, "user is disabled in this workspace")
		return
	}
	writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to verify user access")
}

func (s *Server) oauthTokenAuthorizationCode(w http.ResponseWriter, r *http.Request, values url.Values) {
	code := values.Get("code")
	redirectURI := values.Get("redirect_uri")
	verifier := values.Get("code_verifier")
	clientID := values.Get("client_id")
	if code == "" || redirectURI == "" || verifier == "" || clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri, code_verifier and client_id are required")
		return
	}
	now := time.Now().UTC()
	codeHash := s.auth.HashToken(code)
	ac, err := s.store.GetOAuthAuthCode(r.Context(), codeHash)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or already used")
		return
	}
	if ac.UsedAt != nil {
		// Concurrent duplicate exchanges race the winner; only delayed reuse revokes.
		if ac.ClientID == clientID && now.Sub(*ac.UsedAt) > oauthReplayGrace {
			s.revokeOAuthCodeTokens(r.Context(), ac.WorkspaceID, codeHash, now, "oauth.code_replay", "authorization code replay detected")
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or already used")
		return
	}
	if now.After(ac.ExpiresAt) || ac.ClientID != clientID || ac.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code does not match the request")
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	if !hmac.Equal([]byte(computed), []byte(ac.CodeChallenge)) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}
	user, err := s.store.GetUserByIDGlobal(r.Context(), ac.UserID)
	if err != nil || user == nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user no longer exists")
		return
	}
	allowed, accessErr := s.oauthUserWorkspaceAccess(r.Context(), user, ac.WorkspaceID)
	if accessErr != nil {
		s.oauthUserAccessError(w, accessErr, "invalid_grant")
		return
	}
	if !allowed {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user no longer has access to this workspace")
		return
	}
	tok, pair, err := s.generateOAuthTokenPair(ac.ClientID, ac.UserID, ac.WorkspaceID, ac.Scope, ac.Permissions, id.New("fam"), codeHash)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to issue token")
		return
	}
	if err := s.store.ExchangeOAuthAuthCode(r.Context(), codeHash, now, tok); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or already used")
			return
		}
		if errors.Is(err, store.ErrSCIMUserDisabled) || errors.Is(err, store.ErrForbidden) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user is disabled in this workspace")
			return
		}
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to issue token")
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

func (s *Server) revokeOAuthCodeTokens(ctx context.Context, workspaceID, codeHash string, now time.Time, action, message string) {
	_ = s.store.RevokeOAuthTokensByAuthCodeHash(ctx, codeHash, now)
	s.recordAudit(ctx, workspaceID, nil, action, "oauth_auth_code", codeHash, "failure", message)
}

func (s *Server) oauthTokenRefresh(w http.ResponseWriter, r *http.Request, values url.Values) {
	refreshToken := values.Get("refresh_token")
	if refreshToken == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}
	clientID := values.Get("client_id")
	now := time.Now().UTC()
	tok, err := s.store.GetOAuthTokenByRefreshHash(r.Context(), s.auth.HashToken(refreshToken))
	if err != nil || tok == nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid")
		return
	}
	if tok.RevokedAt != nil {
		_ = s.store.RevokeOAuthTokenFamily(r.Context(), tok.FamilyID, now)
		s.recordAudit(r.Context(), tok.WorkspaceID, &auth.Principal{
			Kind:     auth.PrincipalOAuth,
			ID:       tok.ID,
			UserID:   tok.UserID,
			ClientID: tok.ClientID,
		}, "oauth.refresh_reuse", "oauth_token", tok.ID, "failure", "refresh token reuse detected")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is expired or revoked")
		return
	}
	if tok.RefreshExpiresAt == nil || !now.Before(*tok.RefreshExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is expired or revoked")
		return
	}
	if clientID != "" && tok.ClientID != "" && tok.ClientID != clientID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token does not belong to this client")
		return
	}
	user, err := s.store.GetUserByIDGlobal(r.Context(), tok.UserID)
	if err != nil || user == nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user no longer exists")
		return
	}
	allowed, accessErr := s.oauthUserWorkspaceAccess(r.Context(), user, tok.WorkspaceID)
	if accessErr != nil {
		s.oauthUserAccessError(w, accessErr, "invalid_grant")
		return
	}
	if !allowed {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user no longer has access to this workspace")
		return
	}
	newTok, pair, err := s.generateOAuthTokenPair(tok.ClientID, tok.UserID, tok.WorkspaceID, tok.Scope, tok.Permissions, tok.FamilyID, tok.AuthCodeHash)
	if err == nil {
		err = s.store.RotateOAuthRefreshToken(r.Context(), tok.ID, newTok, now)
		if errors.Is(err, store.ErrTokenAlreadyRevoked) || errors.Is(err, store.ErrTokenExpired) || errors.Is(err, store.ErrNotFound) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is expired or revoked")
			return
		}
		if errors.Is(err, store.ErrSCIMUserDisabled) || errors.Is(err, store.ErrForbidden) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user is disabled in this workspace")
			return
		}
	}
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to issue token")
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

func (s *Server) oauthTokenDeviceCode(w http.ResponseWriter, r *http.Request, values url.Values) {
	deviceCode := values.Get("device_code")
	if deviceCode == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "device_code is required")
		return
	}
	now := time.Now().UTC()
	dc, err := s.store.GetOAuthDeviceCodeByHash(r.Context(), s.auth.HashToken(deviceCode))
	if errors.Is(err, store.ErrNotFound) || (err == nil && dc == nil) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "device code is invalid")
		return
	}
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to load device code")
		return
	}
	if !now.Before(dc.ExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "expired_token", "device code has expired")
		return
	}
	switch dc.Status {
	case models.DeviceCodeStatusPending:
		writeOAuthError(w, http.StatusBadRequest, "authorization_pending", "the user has not yet approved this device")
		return
	case models.DeviceCodeStatusDenied:
		writeOAuthError(w, http.StatusBadRequest, "access_denied", "the user denied this device")
		return
	case models.DeviceCodeStatusConsumed:
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "device code has already been used")
		return
	case models.DeviceCodeStatusApproved:
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "device code is not usable")
		return
	}
	user, err := s.store.GetUserByIDGlobal(r.Context(), dc.UserID)
	if err != nil || user == nil {
		if errors.Is(err, store.ErrSCIMUserDisabled) {
			writeOAuthError(w, http.StatusBadRequest, "access_denied", "user is disabled in this workspace")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user no longer exists")
		return
	}
	allowed, accessErr := s.oauthUserWorkspaceAccess(r.Context(), user, dc.WorkspaceID)
	if accessErr != nil {
		s.oauthUserAccessError(w, accessErr, "access_denied")
		return
	}
	if !allowed {
		writeOAuthError(w, http.StatusBadRequest, "access_denied", "user no longer has access to this workspace")
		return
	}
	tok, pair, err := s.generateOAuthTokenPair(dc.ClientID, dc.UserID, dc.WorkspaceID, oauthGrantedScope(dc.Scope, dc.Permissions), dc.Permissions, id.New("fam"), "")
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to issue token")
		return
	}
	if _, err := s.store.ExchangeOAuthDeviceCode(r.Context(), dc.DeviceCodeHash, time.Time{}, tok); err != nil {
		switch {
		case errors.Is(err, store.ErrTokenExpired):
			writeOAuthError(w, http.StatusBadRequest, "expired_token", "device code has expired")
		case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConflict):
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "device code could not be consumed")
		case errors.Is(err, store.ErrSCIMUserDisabled), errors.Is(err, store.ErrForbidden):
			writeOAuthError(w, http.StatusBadRequest, "access_denied", "user is disabled in this workspace")
		default:
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "unable to issue token")
		}
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

type oauthTokenPair struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope,omitempty"`
}

func (s *Server) generateOAuthTokenPair(clientID, userID, workspaceID, scope string, perms []string, familyID, authCodeHash string) (models.OAuthToken, *oauthTokenPair, error) {
	accessRaw, accessHash, _, err := s.auth.GenerateToken("vfo")
	if err != nil {
		return models.OAuthToken{}, nil, err
	}
	refreshRaw, refreshHash, _, err := s.auth.GenerateToken("vfr")
	if err != nil {
		return models.OAuthToken{}, nil, err
	}
	now := time.Now().UTC()
	refreshExpires := now.Add(oauthRefreshTokenTTL)
	tok := models.OAuthToken{
		TokenHash:        accessHash,
		RefreshTokenHash: refreshHash,
		ClientID:         clientID,
		UserID:           userID,
		WorkspaceID:      workspaceID,
		Scope:            scope,
		Permissions:      perms,
		ExpiresAt:        now.Add(oauthAccessTokenTTL),
		RefreshExpiresAt: &refreshExpires,
		FamilyID:         familyID,
		AuthCodeHash:     authCodeHash,
	}
	return tok, &oauthTokenPair{
		AccessToken:  accessRaw,
		TokenType:    "Bearer",
		ExpiresIn:    int(oauthAccessTokenTTL / time.Second),
		RefreshToken: refreshRaw,
		Scope:        scope,
	}, nil
}

// oauthEffectivePermissions returns the user's current role permissions in the resolved workspace.
func (s *Server) oauthEffectivePermissions(ctx context.Context, user *models.User, workspaceID string) []string {
	if user == nil {
		return nil
	}
	workspacePerms := func(wsID string) []string {
		if strings.TrimSpace(wsID) == "" {
			return nil
		}
		member, err := s.store.GetWorkspaceMember(ctx, wsID, user.ID)
		if err != nil || member == nil {
			return nil
		}
		email := strings.TrimSpace(user.Email)
		if email == "" {
			email = member.Email
		}
		if denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, wsID, user.ID, email); derr != nil || denied {
			return nil
		}
		return member.Permissions
	}
	if workspaceID != "" {
		return workspacePerms(workspaceID)
	}
	if user.WorkspaceID != "" {
		if perms := workspacePerms(user.WorkspaceID); len(perms) > 0 {
			return perms
		}
	}
	if list, err := s.store.ListUserWorkspaces(ctx, user.ID); err == nil {
		for _, ws := range list {
			if denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, ws.ID, user.ID, user.Email); derr != nil || denied {
				continue
			}
			if len(ws.Permissions) > 0 {
				return ws.Permissions
			}
		}
	}
	return nil
}

func (s *Server) oauthUserAvailablePermissions(ctx context.Context, user *models.User) []string {
	if user == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	if list, err := s.store.ListUserWorkspaces(ctx, user.ID); err == nil {
		for _, ws := range list {
			if denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, ws.ID, user.ID, user.Email); derr != nil || denied {
				continue
			}
			for _, p := range ws.Permissions {
				if _, ok := seen[p]; ok {
					continue
				}
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, s.oauthEffectivePermissions(ctx, user, "")...)
	}
	sort.Strings(out)
	return out
}

// oauthOperatorExtraPermissions are operational scopes beyond the read baseline that justify the preset.
var oauthOperatorExtraPermissions = []string{
	models.PermHostsEnroll,
	models.PermFindingsSuppress,
	models.PermAlertsWrite,
	models.PermCompliancePolicy,
}

// oauthOperatorPreset is the Fleet Operator preset: operational scopes without admin/destructive ones.
var oauthOperatorPreset = []string{
	models.PermHostsRead,
	models.PermFindingsRead,
	models.PermComplianceRead,
	models.PermLogsRead,
	models.PermFIMRead,
	models.PermRuntimeRead,
	models.PermAlertsRead,
	models.PermMembersRead,
	models.PermHostsEnroll,
	models.PermFindingsSuppress,
	models.PermAlertsWrite,
	models.PermComplianceExport,
	models.PermCompliancePolicy,
}

func (s *Server) oauthPermissionSelection(ctx context.Context, user *models.User, boundWS string, requestedPerms []string, form url.Values) oauthPermissionView {
	available := s.oauthEffectivePermissions(ctx, user, boundWS)
	if boundWS == "" {
		available = s.oauthUserAvailablePermissions(ctx, user)
	}
	effective := models.IntersectPermissions(available, requestedPerms)
	groups := oauthBuildPermissionGroups(effective)
	hasRead, hasWrite := false, false
	for _, p := range effective {
		if strings.HasSuffix(p, ":read") {
			hasRead = true
		} else {
			hasWrite = true
		}
	}
	// Extra operational scopes (not compliance:export alone) trigger the operator preset.
	showOperator := len(models.IntersectPermissions(effective, oauthOperatorExtraPermissions)) > 0
	checkedSet := oauthCheckedPermissions(form)
	selectedCount := 0
	for gi := range groups {
		for pi := range groups[gi].Permissions {
			option := &groups[gi].Permissions[pi]
			if checkedSet == nil {
				option.Checked = true
			} else {
				option.Checked = checkedSet[option.Value]
			}
			if option.Checked {
				selectedCount++
			}
		}
	}
	selectedWorkspace := form.Get("workspace_id")
	if boundWS != "" && strings.TrimSpace(selectedWorkspace) == "" {
		selectedWorkspace = boundWS
	}
	showReadOnly := hasRead && hasWrite
	preset, _ := oauthSubmittedPreset(strings.TrimSpace(form.Get("decision")), form)
	return oauthPermissionView{
		PermissionGroups:  groups,
		ShowReadOnly:      showReadOnly,
		ShowOperator:      showOperator,
		SelectedPreset:    oauthSelectedPreset(preset, showReadOnly, showOperator),
		SelectedPermCount: selectedCount,
		SelectedWorkspace: selectedWorkspace,
		WorkspaceLocked:   boundWS != "",
	}
}

func oauthSelectedPreset(preset string, showReadOnly, showOperator bool) string {
	switch {
	case preset == "custom", preset == "readonly" && showReadOnly, preset == "operator" && showOperator:
		return preset
	case showReadOnly:
		return "readonly"
	case showOperator:
		return "operator"
	default:
		return "custom"
	}
}

func oauthCheckedPermissions(form url.Values) map[string]bool {
	if form.Get("perm_picker") != "1" {
		return nil
	}
	set := make(map[string]bool, len(form["perm"]))
	for _, raw := range form["perm"] {
		set[strings.ToLower(strings.TrimSpace(raw))] = true
	}
	return set
}

func oauthSubmittedPreset(decision string, form url.Values) (string, bool) {
	raw := strings.ToLower(strings.TrimSpace(form.Get("preset")))
	if raw != "" {
		switch raw {
		case "readonly", "operator", "custom":
		default:
			return "", false
		}
	}
	// Legacy clients submitted the preset in decision without a preset field.
	switch decision {
	case "approve_readonly":
		if raw != "" && raw != "readonly" {
			return "", false
		}
		return "readonly", true
	case "approve_operator":
		if raw != "" && raw != "operator" {
			return "", false
		}
		return "operator", true
	default:
		return raw, true
	}
}

func oauthResolveSubmittedPermissions(decision string, form url.Values, allowedPerms []string) ([]string, string) {
	preset, ok := oauthSubmittedPreset(decision, form)
	if !ok {
		return nil, "Select a valid permission level to authorize, or click Deny."
	}
	switch preset {
	case "operator":
		perms := models.IntersectPermissions(allowedPerms, oauthOperatorPreset)
		if len(perms) == 0 {
			return nil, "No operator permissions were requested or available for this workspace."
		}
		return perms, ""
	case "readonly", "custom", "":
	default:
		return nil, "Select a valid permission level to authorize, or click Deny."
	}
	if len(allowedPerms) == 0 {
		return nil, "You do not have any of the requested permissions for this workspace."
	}
	if preset == "readonly" {
		perms := make([]string, 0, len(allowedPerms))
		for _, p := range allowedPerms {
			if strings.HasSuffix(p, ":read") {
				perms = append(perms, p)
			}
		}
		if len(perms) == 0 {
			return nil, "No read-only permissions were requested or available for this workspace."
		}
		return perms, ""
	}
	if form.Get("perm_picker") == "1" {
		allow := make(map[string]struct{}, len(allowedPerms))
		for _, p := range allowedPerms {
			allow[p] = struct{}{}
		}
		seen := make(map[string]struct{}, len(form["perm"]))
		perms := make([]string, 0, len(form["perm"]))
		for _, raw := range form["perm"] {
			p := strings.ToLower(strings.TrimSpace(raw))
			if _, ok := allow[p]; !ok {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			perms = append(perms, p)
		}
		if len(perms) == 0 {
			return nil, "Select at least one permission to authorize, or click Deny."
		}
		sort.Strings(perms)
		return perms, ""
	}
	return allowedPerms, ""
}

func oauthGrantedScope(requestedScope string, perms []string) string {
	if requestedScope != "" {
		if reqPerms, err := oauthPermissionsForScope(requestedScope); err == nil && slices.Equal(reqPerms, perms) {
			return strings.TrimSpace(requestedScope)
		}
	}
	return strings.Join(perms, " ")
}

func (s *Server) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	values, err := oauthRequestValues(r)
	if err == nil {
		if token := values.Get("token"); token != "" {
			_ = s.store.RevokeOAuthTokenByHash(r.Context(), s.auth.HashToken(token), time.Now().UTC())
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func oauthRequestValues(r *http.Request) (url.Values, error) {
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(contentType, "application/json") {
		body, err := io.ReadAll(io.LimitReader(r.Body, defaultBodyLimit))
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(body)) == 0 {
			return url.Values{}, nil
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, err
		}
		values := url.Values{}
		for key, raw := range payload {
			var str string
			if err := json.Unmarshal(raw, &str); err == nil {
				values.Set(key, str)
				continue
			}
			var list []string
			if err := json.Unmarshal(raw, &list); err == nil {
				for _, item := range list {
					values.Add(key, item)
				}
				continue
			}
			var num float64
			if err := json.Unmarshal(raw, &num); err == nil {
				values.Set(key, strconv.FormatFloat(num, 'f', -1, 64))
			}
		}
		return values, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	return r.PostForm, nil
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func (s *Server) handleInvitePageGet(w http.ResponseWriter, r *http.Request) {
	s.renderInvitePage(w, r, http.StatusOK, "")
}

func (s *Server) handleInvitePagePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderOAuthMessage(w, http.StatusBadRequest, "Invitation", "Invalid request", "The request body could not be parsed.", "")
		return
	}
	if !s.verifyCSRFToken(r, r.PostForm.Get("csrf_token")) {
		s.renderOAuthMessage(w, http.StatusForbidden, "Invitation", "Request rejected", "The security token was missing or invalid. Reload the page and try again.", "")
		return
	}
	caller, _ := s.auth.AuthenticateRequest(r)
	result, status, message := s.acceptInvite(r.Context(), r.PathValue("token"), r.PostForm.Get("password"), caller, s.oauthBaseURL(r))
	if status >= http.StatusBadRequest || result == nil {
		s.renderInvitePage(w, r, status, message)
		return
	}
	loginCommand := result.LoginCommand
	if strings.TrimSpace(loginCommand) == "" {
		loginCommand = "vulnfrog login " + shellSingleQuote(s.oauthBaseURL(r))
	}
	s.renderOAuthMessage(w, http.StatusOK, "Invitation accepted", "You're in", "Your account is ready and your workspace membership is active.", loginCommand)
}

func (s *Server) renderInvitePage(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	invite, err := s.store.GetWorkspaceInviteByHash(r.Context(), s.auth.HashToken(r.PathValue("token")))
	if err != nil || invite == nil {
		s.renderOAuthMessage(w, http.StatusNotFound, "Invitation", "Invitation not found", "This invitation link is not valid.", "")
		return
	}
	if invite.AcceptedAt != nil {
		s.renderOAuthMessage(w, http.StatusGone, "Invitation", "Invitation already used", "This invitation has already been accepted.", "")
		return
	}
	if time.Now().UTC().After(invite.ExpiresAt) {
		s.renderOAuthMessage(w, http.StatusGone, "Invitation", "Invitation expired", "This invitation has expired. Ask a workspace admin for a new one.", "")
		return
	}
	workspaceName := invite.WorkspaceID
	if ws, err := s.store.GetWorkspace(r.Context(), invite.WorkspaceID); err == nil && ws != nil {
		workspaceName = ws.Name
	}
	roleName := invite.RoleName
	if roleName == "" {
		roleName = invite.RoleID
	}
	view := oauthInviteView{
		Title:         "Accept invitation · Vulnfrog",
		WorkspaceName: workspaceName,
		Email:         invite.Email,
		Role:          roleName,
		Error:         errMsg,
		CSRFToken:     s.issueCSRFToken(w, r),
	}
	renderOAuthTemplate(w, status, tplOAuthInvite, view)
}

func (s *Server) renderOAuthMessage(w http.ResponseWriter, status int, title, heading, message, detail string) {
	renderOAuthTemplate(w, status, tplOAuthMessage, oauthMessageView{
		Title:   title + " · Vulnfrog",
		Heading: heading,
		Message: message,
		Detail:  detail,
	})
}
