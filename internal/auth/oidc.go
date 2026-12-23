package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

var (
	ErrOIDCInvalidConfig    = errors.New("invalid OIDC configuration")
	ErrOIDCInvalidToken     = errors.New("invalid OIDC ID token")
	ErrOIDCEmailNotVerified = errors.New("OIDC account email is not verified")
	ErrOIDCDomainNotAllowed = errors.New("OIDC email domain is not allowed")
	ErrOIDCRoleDenied       = errors.New("OIDC user is not authorized for any role")
)

type OIDCConfig struct {
	DisplayName           string
	IssuerURL             string
	ClientID              string
	ClientSecret          string
	Scopes                []string
	AllowedDomains        []string
	EmailVerifiedRequired bool
	GroupClaim            string
	GroupRoleMap          map[string]string
	DefaultRole           string
	AutoProvision         bool
	DisablePasswordLogin  bool
	AllowInsecureHTTP     bool
	HTTPClient            *http.Client
	TLSMinVersion         uint16
}

type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserInfoEndpoint      string `json:"userinfo_endpoint,omitempty"`
}

type OIDCClaims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Groups        []string
	Nonce         string
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

type OIDCAuthParams struct {
	State         string
	Nonce         string
	CodeVerifier  string
	CodeChallenge string
	AuthURL       string
}

const (
	oidcDiscoveryTTL   = time.Hour
	oidcJWKSTTL        = time.Hour
	oidcJWKSMinRefresh = 30 * time.Second
	oidcClockSkew      = 60 * time.Second
	oidcMaxBody        = 256 << 10
	oidcRandomBytes    = 32
)

func ValidOIDCRole(role string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin":
		return models.SystemRoleAdmin, true
	case "operator", "member":
		return models.SystemRoleMember, true
	case "viewer":
		return models.SystemRoleViewer, true
	default:
		return "", false
	}
}

// CanonicalOIDCRole maps an IdP role name to a built-in workspace system role.
func CanonicalOIDCRole(role string) (string, bool) {
	return ValidOIDCRole(role)
}

func OIDCRoleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin":
		return 3
	case "operator", "member":
		return 2
	case "viewer":
		return 1
	default:
		return 0
	}
}

func ResolveOIDCAccess(cfg OIDCConfig, claims OIDCClaims) (string, error) {
	if strings.TrimSpace(claims.Subject) == "" {
		return "", invalidOIDCToken("missing subject")
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	_, domain, ok := splitOIDCEmail(email)
	if !ok {
		return "", invalidOIDCToken("invalid email claim")
	}
	if cfg.EmailVerifiedRequired && !claims.EmailVerified {
		return "", ErrOIDCEmailNotVerified
	}
	if len(cfg.AllowedDomains) > 0 {
		allowed := false
		for _, candidate := range cfg.AllowedDomains {
			if strings.EqualFold(strings.TrimSpace(candidate), domain) {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", ErrOIDCDomainNotAllowed
		}
	}
	if len(cfg.GroupRoleMap) > 0 {
		best := ""
		bestRank := 0
		for _, group := range claims.Groups {
			role, ok := cfg.GroupRoleMap[group]
			if !ok {
				continue
			}
			normalized, valid := ValidOIDCRole(role)
			if !valid {
				continue
			}
			if rank := OIDCRoleRank(normalized); rank > bestRank {
				best, bestRank = normalized, rank
			}
		}
		if best != "" {
			return best, nil
		}
	}
	if strings.TrimSpace(cfg.DefaultRole) != "" {
		role, ok := ValidOIDCRole(cfg.DefaultRole)
		if !ok {
			return "", fmt.Errorf("%w: invalid default role", ErrOIDCInvalidConfig)
		}
		return role, nil
	}
	return "", ErrOIDCRoleDenied
}

type oidcJWK struct {
	kid string
	alg string
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
	ed  ed25519.PublicKey
}

type OIDCClient struct {
	cfg        OIDCConfig
	httpClient *http.Client

	discMu       sync.Mutex
	disc         OIDCDiscovery
	discExpiry   time.Time
	discOK       bool
	discErr      error
	discInflight chan struct{}

	keysMu          sync.Mutex
	keys            []oidcJWK
	keysExpiry      time.Time
	keysErr         error
	keysInflight    chan struct{}
	lastMissRefresh time.Time
}

func NewOIDCClient(cfg OIDCConfig) (*OIDCClient, error) {
	cfg.IssuerURL = strings.TrimSpace(cfg.IssuerURL)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.GroupClaim = strings.TrimSpace(cfg.GroupClaim)
	if cfg.IssuerURL == "" {
		return nil, fmt.Errorf("%w: issuer URL is required", ErrOIDCInvalidConfig)
	}
	if cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: client ID is required", ErrOIDCInvalidConfig)
	}
	issuer, err := validateOIDCEndpoint(cfg.IssuerURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, fmt.Errorf("%w: issuer URL: %v", ErrOIDCInvalidConfig, err)
	}
	cfg.IssuerURL = strings.TrimRight(issuer.String(), "/")

	if name := strings.TrimSpace(cfg.DisplayName); name != "" {
		cfg.DisplayName = name
	} else {
		cfg.DisplayName = "SSO"
	}

	scopes := make([]string, 0, len(cfg.Scopes)+4)
	seen := make(map[string]bool, len(cfg.Scopes)+4)
	for _, scope := range cfg.Scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" || seen[scope] {
			continue
		}
		seen[scope] = true
		scopes = append(scopes, scope)
	}
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
		seen["openid"], seen["email"], seen["profile"] = true, true, true
		if cfg.GroupClaim == "groups" {
			scopes = append(scopes, "groups")
		}
	}
	if !seen["openid"] {
		scopes = append([]string{"openid"}, scopes...)
	}
	cfg.Scopes = scopes

	if len(cfg.AllowedDomains) > 0 {
		domains := make([]string, 0, len(cfg.AllowedDomains))
		for _, domain := range cfg.AllowedDomains {
			domain = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(domain), "@")))
			if domain != "" {
				domains = append(domains, domain)
			}
		}
		cfg.AllowedDomains = domains
	}

	if strings.TrimSpace(cfg.DefaultRole) != "" {
		role, ok := ValidOIDCRole(cfg.DefaultRole)
		if !ok {
			return nil, fmt.Errorf("%w: invalid default role", ErrOIDCInvalidConfig)
		}
		cfg.DefaultRole = role
	} else {
		cfg.DefaultRole = ""
	}

	if len(cfg.GroupRoleMap) > 0 {
		roles := make(map[string]string, len(cfg.GroupRoleMap))
		for group, role := range cfg.GroupRoleMap {
			normalized, ok := ValidOIDCRole(role)
			if !ok {
				return nil, fmt.Errorf("%w: invalid role for group %q", ErrOIDCInvalidConfig, group)
			}
			roles[group] = normalized
		}
		cfg.GroupRoleMap = roles
	}

	client := cfg.HTTPClient
	if client == nil {
		client = netutil.DefaultWebhookEgressPolicy().Client(10*time.Second, netutil.ClientTLSConfigWithMinVersion(cfg.TLSMinVersion))
	}

	return &OIDCClient{cfg: cfg, httpClient: client}, nil
}

func (c *OIDCClient) DisplayName() string { return c.cfg.DisplayName }

func (c *OIDCClient) IssuerURL() string { return c.cfg.IssuerURL }

func (c *OIDCClient) AutoProvision() bool { return c.cfg.AutoProvision }

func (c *OIDCClient) DisablePasswordLogin() bool { return c.cfg.DisablePasswordLogin }

func (c *OIDCClient) ResolveAccess(claims OIDCClaims) (string, error) {
	return ResolveOIDCAccess(c.cfg, claims)
}

func (c *OIDCClient) Discover(ctx context.Context) (OIDCDiscovery, error) {
	c.discMu.Lock()
	for {
		if c.discOK && time.Now().Before(c.discExpiry) {
			doc := c.disc
			c.discMu.Unlock()
			return doc, nil
		}
		if c.discInflight != nil {
			inflight := c.discInflight
			c.discMu.Unlock()
			select {
			case <-inflight:
			case <-ctx.Done():
				return OIDCDiscovery{}, ctx.Err()
			}
			c.discMu.Lock()
			if c.discOK && time.Now().Before(c.discExpiry) {
				doc := c.disc
				c.discMu.Unlock()
				return doc, nil
			}
			if c.discErr != nil {
				err := c.discErr
				c.discMu.Unlock()
				return OIDCDiscovery{}, err
			}
			c.discMu.Unlock()
			return OIDCDiscovery{}, fmt.Errorf("%w: discovery failed", ErrOIDCInvalidConfig)
		}
		inflight := make(chan struct{})
		c.discInflight = inflight
		c.discMu.Unlock()

		doc, err := c.fetchDiscovery(ctx)

		c.discMu.Lock()
		c.discInflight = nil
		if err == nil {
			c.disc, c.discExpiry, c.discOK, c.discErr = doc, time.Now().Add(oidcDiscoveryTTL), true, nil
		} else {
			c.discOK, c.discErr = false, err
		}
		close(inflight)
		c.discMu.Unlock()
		if err != nil {
			return OIDCDiscovery{}, err
		}
		return doc, nil
	}
}

func (c *OIDCClient) fetchDiscovery(ctx context.Context) (OIDCDiscovery, error) {
	endpoint := strings.TrimRight(c.cfg.IssuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("%w: invalid discovery URL", ErrOIDCInvalidConfig)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("%w: discovery request failed", ErrOIDCInvalidConfig)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return OIDCDiscovery{}, fmt.Errorf("%w: discovery endpoint returned %d", ErrOIDCInvalidConfig, resp.StatusCode)
	}
	body, err := c.readBody(resp)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("%w: %v", ErrOIDCInvalidConfig, err)
	}
	var doc OIDCDiscovery
	if err := json.Unmarshal(body, &doc); err != nil {
		return OIDCDiscovery{}, fmt.Errorf("%w: malformed discovery document", ErrOIDCInvalidConfig)
	}
	if strings.TrimRight(doc.Issuer, "/") != strings.TrimRight(c.cfg.IssuerURL, "/") {
		return OIDCDiscovery{}, fmt.Errorf("%w: discovery issuer mismatch", ErrOIDCInvalidConfig)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return OIDCDiscovery{}, fmt.Errorf("%w: discovery document missing endpoints", ErrOIDCInvalidConfig)
	}
	endpoints := []struct{ name, raw string }{
		{"authorization_endpoint", doc.AuthorizationEndpoint},
		{"token_endpoint", doc.TokenEndpoint},
		{"jwks_uri", doc.JWKSURI},
		{"userinfo_endpoint", doc.UserInfoEndpoint},
	}
	issuerURL, _ := url.Parse(c.cfg.IssuerURL)
	issuerIsLoopback := issuerURL != nil && netutil.IsLoopbackHost(issuerURL.Hostname())
	for _, endpoint := range endpoints {
		if endpoint.name == "userinfo_endpoint" && endpoint.raw == "" {
			continue
		}
		parsed, err := validateOIDCEndpoint(endpoint.raw, c.cfg.AllowInsecureHTTP)
		if err != nil {
			return OIDCDiscovery{}, fmt.Errorf("%w: %s: %v", ErrOIDCInvalidConfig, endpoint.name, err)
		}
		if !issuerIsLoopback && netutil.IsLoopbackHost(parsed.Hostname()) {
			return OIDCDiscovery{}, fmt.Errorf("%w: %s must not point to loopback", ErrOIDCInvalidConfig, endpoint.name)
		}
	}
	return doc, nil
}

func (c *OIDCClient) signingKeys(ctx context.Context, force bool) ([]oidcJWK, error) {
	c.keysMu.Lock()
	for {
		now := time.Now()
		if c.keysInflight != nil {
			inflight := c.keysInflight
			c.keysMu.Unlock()
			select {
			case <-inflight:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			c.keysMu.Lock()
			if len(c.keys) > 0 && time.Now().Before(c.keysExpiry) {
				keys := c.keys
				c.keysMu.Unlock()
				return keys, nil
			}
			if force && len(c.keys) > 0 {
				keys := c.keys
				c.keysMu.Unlock()
				return keys, nil
			}
			if c.keysErr != nil {
				err := c.keysErr
				c.keysMu.Unlock()
				return nil, err
			}
			if len(c.keys) == 0 {
				c.keysMu.Unlock()
				return nil, invalidOIDCToken("no signing keys")
			}
			continue
		}
		fresh := len(c.keys) > 0 && now.Before(c.keysExpiry)
		if fresh && !force {
			keys := c.keys
			c.keysMu.Unlock()
			return keys, nil
		}
		if force && !c.lastMissRefresh.IsZero() && now.Sub(c.lastMissRefresh) < oidcJWKSMinRefresh {
			keys := c.keys
			c.keysMu.Unlock()
			return keys, nil
		}
		inflight := make(chan struct{})
		c.keysInflight = inflight
		c.keysMu.Unlock()

		keys, err := c.fetchJWKS(ctx)

		c.keysMu.Lock()
		c.keysInflight = nil
		c.keysErr = err
		if force {
			c.lastMissRefresh = time.Now()
		}
		if err == nil {
			c.keys, c.keysExpiry = keys, time.Now().Add(oidcJWKSTTL)
		}
		close(inflight)
		c.keysMu.Unlock()
		if err != nil {
			return nil, err
		}
		return keys, nil
	}
}

func (c *OIDCClient) fetchJWKS(ctx context.Context) ([]oidcJWK, error) {
	doc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.JWKSURI, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid JWKS URL", ErrOIDCInvalidToken)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: JWKS request failed", ErrOIDCInvalidToken)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: JWKS endpoint returned %d", ErrOIDCInvalidToken, resp.StatusCode)
	}
	body, err := c.readBody(resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOIDCInvalidToken, err)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("%w: malformed JWKS document", ErrOIDCInvalidToken)
	}
	keys := make([]oidcJWK, 0, len(set.Keys))
	for _, raw := range set.Keys {
		key, err := parseOIDCJWK(raw)
		if err != nil {
			continue
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no usable signing keys", ErrOIDCInvalidToken)
	}
	return keys, nil
}

func parseOIDCJWK(raw []byte) (oidcJWK, error) {
	var doc struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		Use string `json:"use"`
		Alg string `json:"alg"`
		N   string `json:"n"`
		E   string `json:"e"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return oidcJWK{}, err
	}
	if doc.Use != "" && doc.Use != "sig" {
		return oidcJWK{}, errors.New("oidc: not a signing key")
	}
	key := oidcJWK{kid: doc.Kid, alg: doc.Alg}
	switch doc.Kty {
	case "RSA":
		n, err := decodeJWKInt(doc.N)
		if err != nil {
			return oidcJWK{}, err
		}
		e, err := decodeJWKInt(doc.E)
		if err != nil {
			return oidcJWK{}, err
		}
		if n.BitLen() < 2048 {
			return oidcJWK{}, errors.New("oidc: RSA key is too small")
		}
		if !e.IsInt64() || e.Int64() < 3 || e.BitLen() > 31 {
			return oidcJWK{}, errors.New("oidc: invalid RSA exponent")
		}
		key.rsa = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		curve, ok := oidcCurve(doc.Crv)
		if !ok {
			return oidcJWK{}, fmt.Errorf("oidc: unsupported curve %q", doc.Crv)
		}
		x, err := decodeJWKBytes(doc.X)
		if err != nil {
			return oidcJWK{}, err
		}
		y, err := decodeJWKBytes(doc.Y)
		if err != nil {
			return oidcJWK{}, err
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if _, err := pub.ECDH(); err != nil {
			return oidcJWK{}, errors.New("oidc: invalid EC point")
		}
		key.ec = pub
	case "OKP":
		if doc.Crv != "Ed25519" {
			return oidcJWK{}, fmt.Errorf("oidc: unsupported OKP curve %q", doc.Crv)
		}
		if fips140.Enforced() {
			return oidcJWK{}, errors.New("oidc: Ed25519 is disabled by policy under strict FIPS enforcement")
		}
		x, err := decodeJWKBytes(doc.X)
		if err != nil {
			return oidcJWK{}, err
		}
		if len(x) != ed25519.PublicKeySize {
			return oidcJWK{}, errors.New("oidc: invalid Ed25519 key length")
		}
		key.ed = ed25519.PublicKey(x)
	default:
		return oidcJWK{}, fmt.Errorf("oidc: unsupported key type %q", doc.Kty)
	}
	return key, nil
}

func decodeJWKInt(encoded string) (*big.Int, error) {
	raw, err := decodeJWKBytes(encoded)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(raw), nil
}

func decodeJWKBytes(encoded string) ([]byte, error) {
	encoded = strings.TrimRight(encoded, "=")
	if encoded == "" {
		return nil, errors.New("oidc: empty base64url value")
	}
	return base64.RawURLEncoding.DecodeString(encoded)
}

func oidcCurve(name string) (elliptic.Curve, bool) {
	switch name {
	case "P-256":
		return elliptic.P256(), true
	case "P-384":
		return elliptic.P384(), true
	case "P-521":
		return elliptic.P521(), true
	default:
		return nil, false
	}
}

func (c *OIDCClient) StartAuth(ctx context.Context, redirectURI string) (*OIDCAuthParams, error) {
	doc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	state, err := randomOIDCToken()
	if err != nil {
		return nil, err
	}
	nonce, err := randomOIDCToken()
	if err != nil {
		return nil, err
	}
	verifier, err := randomOIDCToken()
	if err != nil {
		return nil, err
	}
	challenge := pkceS256(verifier)
	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid authorization endpoint", ErrOIDCInvalidConfig)
	}
	query := authURL.Query()
	query.Set("response_type", "code")
	query.Set("client_id", c.cfg.ClientID)
	query.Set("redirect_uri", redirectURI)
	query.Set("scope", strings.Join(c.cfg.Scopes, " "))
	query.Set("state", state)
	query.Set("nonce", nonce)
	query.Set("code_challenge", challenge)
	query.Set("code_challenge_method", "S256")
	authURL.RawQuery = query.Encode()
	return &OIDCAuthParams{
		State:         state,
		Nonce:         nonce,
		CodeVerifier:  verifier,
		CodeChallenge: challenge,
		AuthURL:       authURL.String(),
	}, nil
}

func (c *OIDCClient) VerifyIDToken(ctx context.Context, rawIDToken, expectedNonce string) (*OIDCClaims, error) {
	doc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(rawIDToken, ".")
	if len(parts) != 3 {
		return nil, invalidOIDCToken("malformed token")
	}
	for _, part := range parts {
		if part == "" {
			return nil, invalidOIDCToken("malformed token")
		}
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, invalidOIDCToken("malformed header")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, invalidOIDCToken("malformed header")
	}
	if !supportedOIDCAlg(header.Alg) {
		return nil, invalidOIDCToken("unsupported signing algorithm")
	}
	// Project policy: restrict strict FIPS enforcement to RSA and ECDSA (CMVP #5247 includes EdDSA).
	if header.Alg == "EdDSA" && fips140.Enforced() {
		return nil, invalidOIDCToken("EdDSA is disabled by policy under strict FIPS enforcement")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, invalidOIDCToken("malformed claims")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, invalidOIDCToken("malformed signature")
	}
	signingInput := []byte(parts[0] + "." + parts[1])

	keys, err := c.signingKeys(ctx, false)
	if err != nil {
		return nil, err
	}
	verified := hasOIDCKey(keys, header.Kid, header.Alg) && verifyOIDCWithKeys(keys, header.Kid, header.Alg, signingInput, signature)
	if !verified {
		refreshed, rerr := c.signingKeys(ctx, true)
		if rerr != nil {
			return nil, rerr
		}
		keys = refreshed
		if !hasOIDCKey(keys, header.Kid, header.Alg) {
			return nil, invalidOIDCToken("no matching signing key")
		}
		if !verifyOIDCWithKeys(keys, header.Kid, header.Alg, signingInput, signature) {
			return nil, invalidOIDCToken("signature verification failed")
		}
	}
	return c.validateOIDCClaims(doc, payload, expectedNonce)
}

func (c *OIDCClient) validateOIDCClaims(doc OIDCDiscovery, payload []byte, expectedNonce string) (*OIDCClaims, error) {
	var raw struct {
		Issuer          string          `json:"iss"`
		Subject         string          `json:"sub"`
		Audience        json.RawMessage `json:"aud"`
		AuthorizedParty string          `json:"azp"`
		Expires         *float64        `json:"exp"`
		Issued          *float64        `json:"iat"`
		NotBefore       *float64        `json:"nbf"`
		Nonce           string          `json:"nonce"`
		Email           string          `json:"email"`
		EmailVerified   json.RawMessage `json:"email_verified"`
		Name            string          `json:"name"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, invalidOIDCToken("malformed claims")
	}
	if raw.Issuer != doc.Issuer {
		return nil, invalidOIDCToken("issuer mismatch")
	}
	subject := strings.TrimSpace(raw.Subject)
	if subject == "" {
		return nil, invalidOIDCToken("missing subject")
	}
	if err := c.validateOIDCAudience(raw.Audience, raw.AuthorizedParty); err != nil {
		return nil, err
	}

	now := time.Now()
	if raw.Expires == nil {
		return nil, invalidOIDCToken("missing exp claim")
	}
	expires := time.Unix(int64(*raw.Expires), 0)
	if !now.Before(expires.Add(oidcClockSkew)) {
		return nil, invalidOIDCToken("token expired")
	}
	var issued time.Time
	if raw.Issued != nil {
		issued = time.Unix(int64(*raw.Issued), 0)
		if issued.After(now.Add(oidcClockSkew)) {
			return nil, invalidOIDCToken("token issued in the future")
		}
	}
	if raw.NotBefore != nil {
		notBefore := time.Unix(int64(*raw.NotBefore), 0)
		if now.Add(oidcClockSkew).Before(notBefore) {
			return nil, invalidOIDCToken("token not yet valid")
		}
	}
	if expectedNonce != "" {
		if subtle.ConstantTimeCompare([]byte(raw.Nonce), []byte(expectedNonce)) != 1 {
			return nil, invalidOIDCToken("nonce mismatch")
		}
	}
	verified := false
	if len(raw.EmailVerified) > 0 {
		var value bool
		if err := json.Unmarshal(raw.EmailVerified, &value); err != nil {
			return nil, invalidOIDCToken("email_verified must be a boolean")
		}
		verified = value
	}

	claims := &OIDCClaims{
		Issuer:        raw.Issuer,
		Subject:       subject,
		Email:         strings.ToLower(strings.TrimSpace(raw.Email)),
		EmailVerified: verified,
		Name:          strings.TrimSpace(raw.Name),
		Nonce:         raw.Nonce,
		IssuedAt:      issued,
		ExpiresAt:     expires,
	}
	if c.cfg.GroupClaim != "" {
		claims.Groups = extractOIDCGroups(payload, c.cfg.GroupClaim)
	}
	return claims, nil
}

func (c *OIDCClient) validateOIDCAudience(raw json.RawMessage, azp string) error {
	if len(raw) == 0 {
		return invalidOIDCToken("missing audience")
	}
	var audiences []string
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		audiences = []string{single}
	} else if err := json.Unmarshal(raw, &audiences); err != nil {
		return invalidOIDCToken("invalid audience")
	}
	found := false
	for _, audience := range audiences {
		if audience == c.cfg.ClientID {
			found = true
			break
		}
	}
	if !found {
		return invalidOIDCToken("audience mismatch")
	}
	if len(audiences) > 1 && azp != c.cfg.ClientID {
		return invalidOIDCToken("missing or invalid azp")
	}
	if azp != "" && azp != c.cfg.ClientID {
		return invalidOIDCToken("invalid azp")
	}
	return nil
}

func (c *OIDCClient) ExchangeAndVerify(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (*OIDCClaims, error) {
	doc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("code_verifier", codeVerifier)
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, invalidOIDCToken("token request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return nil, invalidOIDCToken("token request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, invalidOIDCToken(fmt.Sprintf("token endpoint returned %d", resp.StatusCode))
	}
	body, err := c.readBody(resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOIDCInvalidToken, err)
	}
	var token struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, invalidOIDCToken("malformed token response")
	}
	if token.IDToken == "" {
		return nil, invalidOIDCToken("missing id_token")
	}
	claims, err := c.VerifyIDToken(ctx, token.IDToken, expectedNonce)
	if err != nil {
		return nil, err
	}
	needEmail := claims.Email == ""
	needGroups := c.cfg.GroupClaim != "" && len(claims.Groups) == 0
	if doc.UserInfoEndpoint != "" && token.AccessToken != "" && (needEmail || needGroups) {
		if err := c.enrichOIDCClaimsFromUserInfo(ctx, doc.UserInfoEndpoint, token.AccessToken, claims); err != nil {
			return nil, err
		}
	}
	return claims, nil
}

func (c *OIDCClient) enrichOIDCClaimsFromUserInfo(ctx context.Context, endpoint, accessToken string, claims *OIDCClaims) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return invalidOIDCToken("userinfo request failed")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return invalidOIDCToken("userinfo request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return invalidOIDCToken("userinfo endpoint rejected the request")
	}
	body, err := c.readBody(resp)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrOIDCInvalidToken, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return invalidOIDCToken("malformed userinfo response")
	}
	subject, _ := oidcStringClaim(fields, "sub")
	if strings.TrimSpace(subject) == "" || subject != claims.Subject {
		return invalidOIDCToken("userinfo subject mismatch")
	}
	if claims.Email == "" {
		if email, ok := oidcStringClaim(fields, "email"); ok && strings.TrimSpace(email) != "" {
			claims.Email = strings.ToLower(strings.TrimSpace(email))
			if verified, ok := fields["email_verified"]; ok && len(verified) > 0 {
				var value bool
				if err := json.Unmarshal(verified, &value); err != nil {
					return invalidOIDCToken("userinfo email_verified must be a boolean")
				}
				claims.EmailVerified = value
			}
		}
	}
	if claims.Name == "" {
		if name, ok := oidcStringClaim(fields, "name"); ok {
			claims.Name = strings.TrimSpace(name)
		}
	}
	if c.cfg.GroupClaim != "" && len(claims.Groups) == 0 {
		if groups, ok := lookupOIDCClaim(fields, c.cfg.GroupClaim); ok {
			claims.Groups = parseOIDCGroupClaim(groups)
		}
	}
	return nil
}

func (c *OIDCClient) do(req *http.Request) (*http.Response, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, netutil.RedactURLError(err)
	}
	return resp, nil
}

func (c *OIDCClient) readBody(resp *http.Response) ([]byte, error) {
	if resp.Body == nil {
		return nil, errors.New("empty response body")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxBody+1))
	if err != nil {
		return nil, errors.New("failed to read response body")
	}
	if len(body) > oidcMaxBody {
		return nil, errors.New("response body too large")
	}
	return body, nil
}

func supportedOIDCAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA":
		return true
	default:
		return false
	}
}

func oidcHashForAlg(alg string) (crypto.Hash, bool) {
	switch alg {
	case "RS256", "PS256", "ES256":
		return crypto.SHA256, true
	case "RS384", "PS384", "ES384":
		return crypto.SHA384, true
	case "RS512", "PS512", "ES512":
		return crypto.SHA512, true
	case "EdDSA":
		return 0, true
	default:
		return 0, false
	}
}

func oidcECDSACurveForAlg(alg string) elliptic.Curve {
	switch alg {
	case "ES256":
		return elliptic.P256()
	case "ES384":
		return elliptic.P384()
	case "ES512":
		return elliptic.P521()
	default:
		return nil
	}
}

func hasOIDCKey(keys []oidcJWK, kid, alg string) bool {
	for i := range keys {
		if kid != "" && keys[i].kid != kid {
			continue
		}
		if keys[i].alg != "" && keys[i].alg != alg {
			continue
		}
		if alg == "EdDSA" && keys[i].ed == nil {
			continue
		}
		if strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS") {
			if keys[i].rsa == nil {
				continue
			}
		}
		if strings.HasPrefix(alg, "ES") && keys[i].ec == nil {
			continue
		}
		return true
	}
	return false
}

func verifyOIDCWithKeys(keys []oidcJWK, kid, alg string, input, signature []byte) bool {
	for i := range keys {
		if kid != "" && keys[i].kid != kid {
			continue
		}
		if keys[i].alg != "" && keys[i].alg != alg {
			continue
		}
		if verifyOIDCSignature(keys[i], alg, input, signature) == nil {
			return true
		}
	}
	return false
}

func verifyOIDCSignature(key oidcJWK, alg string, input, signature []byte) error {
	hash, ok := oidcHashForAlg(alg)
	if !ok {
		return errors.New("oidc: unsupported algorithm")
	}
	var digest []byte
	if hash != 0 {
		hasher := hash.New()
		hasher.Write(input)
		digest = hasher.Sum(nil)
	}
	switch {
	case strings.HasPrefix(alg, "RS"):
		if key.rsa == nil {
			return errors.New("oidc: key type mismatch")
		}
		return rsa.VerifyPKCS1v15(key.rsa, hash, digest, signature)
	case strings.HasPrefix(alg, "PS"):
		if key.rsa == nil {
			return errors.New("oidc: key type mismatch")
		}
		return rsa.VerifyPSS(key.rsa, hash, digest, signature, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       hash,
		})
	case strings.HasPrefix(alg, "ES"):
		if key.ec == nil {
			return errors.New("oidc: key type mismatch")
		}
		if want := oidcECDSACurveForAlg(alg); want == nil || key.ec.Curve != want {
			return errors.New("oidc: curve does not match algorithm")
		}
		size := (key.ec.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*size {
			return errors.New("oidc: invalid ECDSA signature length")
		}
		r := new(big.Int).SetBytes(signature[:size])
		s := new(big.Int).SetBytes(signature[size:])
		if !ecdsa.Verify(key.ec, digest, r, s) {
			return errors.New("oidc: ECDSA verification failed")
		}
		return nil
	case alg == "EdDSA":
		if key.ed == nil {
			return errors.New("oidc: key type mismatch")
		}
		if fips140.Enforced() {
			return errors.New("oidc: EdDSA is disabled by policy under strict FIPS enforcement")
		}
		if !ed25519.Verify(key.ed, input, signature) {
			return errors.New("oidc: Ed25519 verification failed")
		}
		return nil
	default:
		return errors.New("oidc: unsupported algorithm")
	}
}

func extractOIDCGroups(payload []byte, claim string) []string {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return nil
	}
	raw, ok := lookupOIDCClaim(fields, claim)
	if !ok {
		return nil
	}
	return parseOIDCGroupClaim(raw)
}

func lookupOIDCClaim(fields map[string]json.RawMessage, claim string) (json.RawMessage, bool) {
	if raw, ok := fields[claim]; ok {
		return raw, true
	}
	key, rest, nested := strings.Cut(claim, ".")
	if !nested {
		return nil, false
	}
	raw, ok := fields[key]
	if !ok {
		return nil, false
	}
	var inner map[string]json.RawMessage
	if err := json.Unmarshal(raw, &inner); err != nil {
		return nil, false
	}
	return lookupOIDCClaim(inner, rest)
}

func parseOIDCGroupClaim(raw json.RawMessage) []string {
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err == nil {
		groups := make([]string, 0, len(list))
		for _, item := range list {
			var group string
			if err := json.Unmarshal(item, &group); err != nil {
				continue
			}
			if group = strings.TrimSpace(group); group != "" {
				groups = append(groups, group)
			}
		}
		return groups
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if single = strings.TrimSpace(single); single != "" {
			return []string{single}
		}
	}
	return nil
}

func oidcStringClaim(fields map[string]json.RawMessage, claim string) (string, bool) {
	raw, ok := fields[claim]
	if !ok {
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	return value, true
}

func randomOIDCToken() (string, error) {
	buf := make([]byte, oidcRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("%w: random generation failed", ErrOIDCInvalidConfig)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func splitOIDCEmail(email string) (string, string, bool) {
	if strings.Count(email, "@") != 1 {
		return "", "", false
	}
	local, domain, _ := strings.Cut(email, "@")
	if local == "" || domain == "" {
		return "", "", false
	}
	if strings.ContainsAny(email, " \t\r\n\v\f") {
		return "", "", false
	}
	return local, domain, true
}

func validateOIDCEndpoint(raw string, allowInsecure bool) (*url.URL, error) {
	u, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(u.Scheme, "https") {
		return u, nil
	}
	if allowInsecure || netutil.IsLoopbackHost(u.Hostname()) {
		return u, nil
	}
	return nil, fmt.Errorf("url scheme %q requires HTTPS", u.Scheme)
}

func invalidOIDCToken(detail string) error {
	return fmt.Errorf("%w: %s", ErrOIDCInvalidToken, detail)
}
