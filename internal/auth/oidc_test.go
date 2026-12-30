package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type oidcTestKey struct {
	kid string
	alg string
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
	ed  ed25519.PrivateKey
}

var oidcRSAKeyPool = sync.OnceValues(func() ([]*rsa.PrivateKey, error) {
	keys := make([]*rsa.PrivateKey, 3)
	errs := make([]error, len(keys))
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = rsa.GenerateKey(rand.Reader, 2048)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return keys, nil
})

func oidcNewRSAKeySlot(t *testing.T, slot int, kid, alg string) oidcTestKey {
	t.Helper()
	keys, err := oidcRSAKeyPool()
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return oidcTestKey{kid: kid, alg: alg, rsa: keys[slot]}
}

func oidcNewRSAKey(t *testing.T, kid, alg string) oidcTestKey {
	t.Helper()
	return oidcNewRSAKeySlot(t, 0, kid, alg)
}

func oidcNewP256Key(t *testing.T, kid string) oidcTestKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	return oidcTestKey{kid: kid, alg: "ES256", ec: key}
}

func oidcNewEd25519Key(t *testing.T, kid string) oidcTestKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return oidcTestKey{kid: kid, alg: "EdDSA", ed: key}
}

func (k oidcTestKey) jwk(t *testing.T) map[string]any {
	t.Helper()
	switch {
	case k.rsa != nil:
		return map[string]any{
			"kty": "RSA",
			"kid": k.kid,
			"use": "sig",
			"alg": k.alg,
			"n":   oidcB64(k.rsa.N.Bytes()),
			"e":   oidcB64(big.NewInt(int64(k.rsa.E)).Bytes()),
		}
	case k.ec != nil:
		size := (k.ec.Curve.Params().BitSize + 7) / 8
		curve := "P-256"
		switch k.ec.Curve {
		case elliptic.P384():
			curve = "P-384"
		case elliptic.P521():
			curve = "P-521"
		}
		return map[string]any{
			"kty": "EC",
			"kid": k.kid,
			"use": "sig",
			"alg": k.alg,
			"crv": curve,
			"x":   oidcB64(oidcPad(k.ec.X.Bytes(), size)),
			"y":   oidcB64(oidcPad(k.ec.Y.Bytes(), size)),
		}
	case k.ed != nil:
		return map[string]any{
			"kty": "OKP",
			"kid": k.kid,
			"use": "sig",
			"alg": k.alg,
			"crv": "Ed25519",
			"x":   oidcB64(k.ed.Public().(ed25519.PublicKey)),
		}
	default:
		t.Fatalf("test key has no material")
		return nil
	}
}

func oidcPad(in []byte, size int) []byte {
	if len(in) >= size {
		return in
	}
	out := make([]byte, size)
	copy(out[size-len(in):], in)
	return out
}

func oidcB64(in []byte) string { return base64.RawURLEncoding.EncodeToString(in) }

func oidcMustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

func oidcTestDigest(t *testing.T, alg string, input []byte) (crypto.Hash, []byte) {
	t.Helper()
	var hash crypto.Hash
	switch alg {
	case "RS256", "PS256", "ES256":
		hash = crypto.SHA256
	case "RS384", "PS384", "ES384":
		hash = crypto.SHA384
	case "RS512", "PS512", "ES512":
		hash = crypto.SHA512
	default:
		t.Fatalf("unsupported test algorithm %q", alg)
	}
	hasher := hash.New()
	hasher.Write(input)
	return hash, hasher.Sum(nil)
}

func signOIDCJWT(t *testing.T, key oidcTestKey, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": key.alg, "typ": "JWT"}
	if key.kid != "" {
		header["kid"] = key.kid
	}
	return signOIDCJWTHeader(t, key, header, claims)
}

func signOIDCJWTHeader(t *testing.T, key oidcTestKey, header, claims map[string]any) string {
	t.Helper()
	alg, _ := header["alg"].(string)
	input := oidcB64(oidcMustJSON(t, header)) + "." + oidcB64(oidcMustJSON(t, claims))
	var signature []byte
	switch {
	case key.rsa != nil:
		hash, digest := oidcTestDigest(t, alg, []byte(input))
		var err error
		if strings.HasPrefix(alg, "PS") {
			signature, err = rsa.SignPSS(rand.Reader, key.rsa, hash, digest, &rsa.PSSOptions{
				SaltLength: rsa.PSSSaltLengthEqualsHash,
				Hash:       hash,
			})
		} else {
			signature, err = rsa.SignPKCS1v15(rand.Reader, key.rsa, hash, digest)
		}
		if err != nil {
			t.Fatalf("sign RSA token: %v", err)
		}
	case key.ec != nil:
		_, digest := oidcTestDigest(t, alg, []byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, key.ec, digest)
		if err != nil {
			t.Fatalf("sign EC token: %v", err)
		}
		size := (key.ec.Curve.Params().BitSize + 7) / 8
		signature = append(oidcPad(r.Bytes(), size), oidcPad(s.Bytes(), size)...)
	case key.ed != nil:
		signature = ed25519.Sign(key.ed, []byte(input))
	default:
		t.Fatalf("test key has no material")
	}
	return input + "." + oidcB64(signature)
}

func oidcRawToken(t *testing.T, header, claims map[string]any, signature []byte) string {
	t.Helper()
	return oidcB64(oidcMustJSON(t, header)) + "." + oidcB64(oidcMustJSON(t, claims)) + "." + oidcB64(signature)
}

type oidcMockIdP struct {
	t   *testing.T
	srv *httptest.Server

	mu                sync.Mutex
	keys              []oidcTestKey
	signKey           oidcTestKey
	idToken           string
	accessToken       string
	tokenStatus       int
	expectedChallenge string
	clientID          string
	clientSecret      string
	userinfo          bool
	userinfoSub       string
	userinfoClaims    map[string]any
	discoveryIssuer   string
	discoveryJWKS     string
	jwksDelay         time.Duration

	discoveryHits int
	jwksHits      int
	tokenHits     int
	userinfoHits  int
}

func oidcNewMockIdP(t *testing.T) *oidcMockIdP {
	t.Helper()
	idp := &oidcMockIdP{t: t, clientID: "vulnfrog-test", clientSecret: "s3cr3t"}
	idp.srv = httptest.NewTLSServer(http.HandlerFunc(idp.handle))
	t.Cleanup(idp.srv.Close)
	return idp
}

func (m *oidcMockIdP) issuer() string { return m.srv.URL }

func (m *oidcMockIdP) setKeys(keys ...oidcTestKey) {
	m.mu.Lock()
	m.keys = append([]oidcTestKey(nil), keys...)
	m.mu.Unlock()
}

func (m *oidcMockIdP) setSignKey(key oidcTestKey) {
	m.mu.Lock()
	m.signKey = key
	m.mu.Unlock()
}

func (m *oidcMockIdP) currentSignKey() oidcTestKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.signKey
}

func (m *oidcMockIdP) setIDToken(token string) {
	m.mu.Lock()
	m.idToken = token
	m.mu.Unlock()
}

func (m *oidcMockIdP) setAccessToken(token string) {
	m.mu.Lock()
	m.accessToken = token
	m.mu.Unlock()
}

func (m *oidcMockIdP) setTokenStatus(status int) {
	m.mu.Lock()
	m.tokenStatus = status
	m.mu.Unlock()
}

func (m *oidcMockIdP) setExpectedChallenge(challenge string) {
	m.mu.Lock()
	m.expectedChallenge = challenge
	m.mu.Unlock()
}

func (m *oidcMockIdP) setUserInfo(sub string, fields map[string]any) {
	m.mu.Lock()
	m.userinfo = true
	m.userinfoSub = sub
	m.userinfoClaims = fields
	m.mu.Unlock()
}

func (m *oidcMockIdP) setDiscoveryIssuer(issuer string) {
	m.mu.Lock()
	m.discoveryIssuer = issuer
	m.mu.Unlock()
}

func (m *oidcMockIdP) setDiscoveryJWKS(uri string) {
	m.mu.Lock()
	m.discoveryJWKS = uri
	m.mu.Unlock()
}

func (m *oidcMockIdP) setJWKSDelay(delay time.Duration) {
	m.mu.Lock()
	m.jwksDelay = delay
	m.mu.Unlock()
}

func (m *oidcMockIdP) counters() (discovery, jwks, token, userinfo int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.discoveryHits, m.jwksHits, m.tokenHits, m.userinfoHits
}

func (m *oidcMockIdP) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		m.handleDiscovery(w)
	case "/jwks":
		m.handleJWKS(w)
	case "/token":
		m.handleToken(w, r)
	case "/userinfo":
		m.handleUserInfo(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (m *oidcMockIdP) handleDiscovery(w http.ResponseWriter) {
	m.mu.Lock()
	m.discoveryHits++
	issuer := m.srv.URL
	if m.discoveryIssuer != "" {
		issuer = m.discoveryIssuer
	}
	jwks := m.srv.URL + "/jwks"
	if m.discoveryJWKS != "" {
		jwks = m.discoveryJWKS
	}
	withUserInfo := m.userinfo
	m.mu.Unlock()

	doc := OIDCDiscovery{
		Issuer:                issuer,
		AuthorizationEndpoint: m.srv.URL + "/authorize",
		TokenEndpoint:         m.srv.URL + "/token",
		JWKSURI:               jwks,
	}
	if withUserInfo {
		doc.UserInfoEndpoint = m.srv.URL + "/userinfo"
	}
	oidcWriteJSON(w, doc)
}

func (m *oidcMockIdP) handleJWKS(w http.ResponseWriter) {
	m.mu.Lock()
	m.jwksHits++
	keys := append([]oidcTestKey(nil), m.keys...)
	delay := m.jwksDelay
	m.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}
	set := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		set = append(set, key.jwk(m.t))
	}
	oidcWriteJSON(w, map[string]any{"keys": set})
}

func (m *oidcMockIdP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.tokenHits++
	status := m.tokenStatus
	challenge := m.expectedChallenge
	clientID := m.clientID
	clientSecret := m.clientSecret
	idToken := m.idToken
	accessToken := m.accessToken
	m.mu.Unlock()

	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if challenge != "" && pkceS256(r.PostFormValue("code_verifier")) != challenge {
		http.Error(w, "pkce mismatch", http.StatusBadRequest)
		return
	}
	if r.PostFormValue("grant_type") != "authorization_code" {
		http.Error(w, "unsupported grant", http.StatusBadRequest)
		return
	}
	if clientID != "" && r.PostFormValue("client_id") != clientID {
		http.Error(w, "bad client", http.StatusUnauthorized)
		return
	}
	if clientSecret != "" && r.PostFormValue("client_secret") != clientSecret {
		http.Error(w, "bad secret", http.StatusUnauthorized)
		return
	}
	response := map[string]any{"id_token": idToken, "token_type": "Bearer"}
	if accessToken != "" {
		response["access_token"] = accessToken
	}
	oidcWriteJSON(w, response)
}

func (m *oidcMockIdP) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.userinfoHits++
	sub := m.userinfoSub
	fields := m.userinfoClaims
	accessToken := m.accessToken
	m.mu.Unlock()

	if accessToken != "" && r.Header.Get("Authorization") != "Bearer "+accessToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body := map[string]any{"sub": sub}
	for key, value := range fields {
		body[key] = value
	}
	oidcWriteJSON(w, body)
}

func oidcWriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func oidcTestHTTPClient(srv *httptest.Server) *http.Client {
	client := srv.Client()
	if transport, ok := client.Transport.(*http.Transport); ok && transport.TLSClientConfig != nil {
		cfg := transport.TLSClientConfig.Clone()
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.CurveP384}
		transport.TLSClientConfig = cfg
	}
	return client
}

func oidcTestClient(t *testing.T, idp *oidcMockIdP, mutate func(*OIDCConfig)) *OIDCClient {
	t.Helper()
	cfg := OIDCConfig{
		IssuerURL:    idp.issuer(),
		ClientID:     "vulnfrog-test",
		ClientSecret: "s3cr3t",
		GroupClaim:   "groups",
		HTTPClient:   oidcTestHTTPClient(idp.srv),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	client, err := NewOIDCClient(cfg)
	if err != nil {
		t.Fatalf("new OIDC client: %v", err)
	}
	return client
}

func oidcTestClaims(idp *oidcMockIdP, mutate func(map[string]any)) map[string]any {
	now := time.Now()
	claims := map[string]any{
		"iss":            idp.issuer(),
		"sub":            "user-1",
		"aud":            "vulnfrog-test",
		"exp":            now.Add(5 * time.Minute).Unix(),
		"iat":            now.Unix(),
		"nonce":          "test-nonce",
		"email":          "alice@example.com",
		"email_verified": true,
	}
	if mutate != nil {
		mutate(claims)
	}
	return claims
}

func oidcExchange(t *testing.T, client *OIDCClient, idp *oidcMockIdP, claims map[string]any) (*OIDCClaims, error) {
	t.Helper()
	ctx := context.Background()
	params, err := client.StartAuth(ctx, "https://app.example.com/callback")
	if err != nil {
		t.Fatalf("start auth: %v", err)
	}
	idp.setExpectedChallenge(params.CodeChallenge)
	claims["nonce"] = params.Nonce
	idp.setIDToken(signOIDCJWT(t, idp.currentSignKey(), claims))
	return client.ExchangeAndVerify(ctx, "test-code", "https://app.example.com/callback", params.CodeVerifier, params.Nonce)
}

func TestOIDCRoleHelpers(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"admin", " ADMIN ", "Admin"} {
		role, ok := ValidOIDCRole(input)
		if !ok || role != "admin" {
			t.Fatalf("ValidOIDCRole(%q) = %q, %v", input, role, ok)
		}
	}
	for _, input := range []string{"operator", " OPERATOR ", "member", "Member"} {
		role, ok := ValidOIDCRole(input)
		if !ok || role != models.SystemRoleMember {
			t.Fatalf("ValidOIDCRole(%q) = %q, %v; want member", input, role, ok)
		}
		if canonical, ok := CanonicalOIDCRole(input); !ok || canonical != models.SystemRoleMember {
			t.Fatalf("CanonicalOIDCRole(%q) = %q, %v; want member", input, canonical, ok)
		}
	}
	for _, input := range []string{"", "root", "superuser", "owner"} {
		if role, ok := ValidOIDCRole(input); ok || role != "" {
			t.Fatalf("ValidOIDCRole(%q) = %q, %v; want rejection", input, role, ok)
		}
	}
	ranks := map[string]int{"admin": 3, "operator": 2, "member": 2, "viewer": 1, "": 0, "root": 0}
	for role, want := range ranks {
		if got := OIDCRoleRank(role); got != want {
			t.Fatalf("OIDCRoleRank(%q) = %d; want %d", role, got, want)
		}
	}
}

func TestOIDCResolveAccess(t *testing.T) {
	t.Parallel()
	verified := OIDCClaims{Subject: "user-1", Email: "Alice@Example.com", EmailVerified: true}
	unverified := OIDCClaims{Subject: "user-1", Email: "alice@example.com", EmailVerified: false}

	cases := []struct {
		name    string
		cfg     OIDCConfig
		claims  OIDCClaims
		want    string
		wantErr error
	}{
		{
			name:   "default role",
			cfg:    OIDCConfig{DefaultRole: "viewer"},
			claims: verified,
			want:   "viewer",
		},
		{
			name:    "fail closed",
			cfg:     OIDCConfig{},
			claims:  verified,
			wantErr: ErrOIDCRoleDenied,
		},
		{
			name:    "missing subject",
			cfg:     OIDCConfig{DefaultRole: "viewer"},
			claims:  OIDCClaims{Email: "alice@example.com", EmailVerified: true},
			wantErr: ErrOIDCInvalidToken,
		},
		{
			name:    "invalid email",
			cfg:     OIDCConfig{DefaultRole: "viewer"},
			claims:  OIDCClaims{Subject: "user-1", Email: "not-an-email", EmailVerified: true},
			wantErr: ErrOIDCInvalidToken,
		},
		{
			name:    "email not verified",
			cfg:     OIDCConfig{EmailVerifiedRequired: true, DefaultRole: "viewer"},
			claims:  unverified,
			wantErr: ErrOIDCEmailNotVerified,
		},
		{
			name:   "domain allowed case insensitive",
			cfg:    OIDCConfig{AllowedDomains: []string{"EXAMPLE.COM"}, DefaultRole: "member"},
			claims: verified,
			want:   "member",
		},
		{
			name:    "domain denied",
			cfg:     OIDCConfig{AllowedDomains: []string{"other.example"}, DefaultRole: "member"},
			claims:  verified,
			wantErr: ErrOIDCDomainNotAllowed,
		},
		{
			name: "group map picks highest privilege",
			cfg: OIDCConfig{
				GroupRoleMap: map[string]string{"devs": "operator", "admins": "admin", "readers": "viewer"},
				DefaultRole:  "viewer",
			},
			claims: OIDCClaims{Subject: "u", Email: "u@example.com", EmailVerified: true, Groups: []string{"readers", "devs", "admins"}},
			want:   "admin",
		},
		{
			name: "group map operator beats viewer",
			cfg: OIDCConfig{
				GroupRoleMap: map[string]string{"devs": "operator", "readers": "viewer"},
			},
			claims: OIDCClaims{Subject: "u", Email: "u@example.com", EmailVerified: true, Groups: []string{"readers", "devs"}},
			want:   "member",
		},
		{
			name: "group map unmatched falls back to default",
			cfg: OIDCConfig{
				GroupRoleMap: map[string]string{"admins": "admin"},
				DefaultRole:  "viewer",
			},
			claims: OIDCClaims{Subject: "u", Email: "u@example.com", EmailVerified: true, Groups: []string{"others"}},
			want:   "viewer",
		},
		{
			name: "group map unmatched without default fails closed",
			cfg: OIDCConfig{
				GroupRoleMap: map[string]string{"admins": "admin"},
			},
			claims:  OIDCClaims{Subject: "u", Email: "u@example.com", EmailVerified: true, Groups: []string{"others"}},
			wantErr: ErrOIDCRoleDenied,
		},
		{
			name:    "invalid default role",
			cfg:     OIDCConfig{DefaultRole: "root"},
			claims:  verified,
			wantErr: ErrOIDCInvalidConfig,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			role, err := ResolveOIDCAccess(tc.cfg, tc.claims)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v; want %v", err, tc.wantErr)
				}
				if role != "" {
					t.Fatalf("role = %q; want empty", role)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if role != tc.want {
				t.Fatalf("role = %q; want %q", role, tc.want)
			}
		})
	}
}

func TestOIDCConstructor(t *testing.T) {
	t.Parallel()
	base := func() OIDCConfig {
		return OIDCConfig{IssuerURL: "https://idp.example.com", ClientID: "client"}
	}

	if _, err := NewOIDCClient(OIDCConfig{ClientID: "client"}); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("missing issuer error = %v", err)
	}
	if _, err := NewOIDCClient(OIDCConfig{IssuerURL: "https://idp.example.com"}); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("missing client id error = %v", err)
	}
	cfg := base()
	cfg.DefaultRole = "root"
	if _, err := NewOIDCClient(cfg); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("invalid default role error = %v", err)
	}
	cfg = base()
	cfg.GroupRoleMap = map[string]string{"admins": "root"}
	if _, err := NewOIDCClient(cfg); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("invalid group role error = %v", err)
	}
	cfg = base()
	cfg.IssuerURL = "http://idp.example.com"
	if _, err := NewOIDCClient(cfg); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("plaintext issuer error = %v", err)
	}
	cfg = base()
	cfg.IssuerURL = "ftp://idp.example.com"
	if _, err := NewOIDCClient(cfg); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("bad scheme error = %v", err)
	}

	for _, issuer := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"} {
		cfg = base()
		cfg.IssuerURL = issuer
		if _, err := NewOIDCClient(cfg); err != nil {
			t.Fatalf("loopback issuer %q rejected: %v", issuer, err)
		}
	}

	cfg = base()
	cfg.IssuerURL = "http://idp.internal"
	cfg.AllowInsecureHTTP = true
	if _, err := NewOIDCClient(cfg); err != nil {
		t.Fatalf("allow insecure HTTP rejected: %v", err)
	}

	client, err := NewOIDCClient(base())
	if err != nil {
		t.Fatalf("base config rejected: %v", err)
	}
	if client.DisplayName() != "SSO" {
		t.Fatalf("default display name = %q", client.DisplayName())
	}
	if client.IssuerURL() != "https://idp.example.com" {
		t.Fatalf("issuer accessor = %q", client.IssuerURL())
	}
	if client.AutoProvision() || client.DisablePasswordLogin() {
		t.Fatalf("unexpected boolean accessor defaults")
	}
}

func TestOIDCStartAuth(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	client := oidcTestClient(t, idp, nil)

	params, err := client.StartAuth(context.Background(), "https://app.example.com/callback")
	if err != nil {
		t.Fatalf("start auth: %v", err)
	}
	for name, value := range map[string]string{
		"state":         params.State,
		"nonce":         params.Nonce,
		"code_verifier": params.CodeVerifier,
	} {
		if len(value) != 43 {
			t.Fatalf("%s length = %d; want 43", name, len(value))
		}
	}
	if params.State == params.Nonce || params.Nonce == params.CodeVerifier {
		t.Fatalf("random values are not distinct")
	}
	if params.CodeChallenge != pkceS256(params.CodeVerifier) {
		t.Fatalf("code challenge is not S256(verifier)")
	}

	authURL, err := url.Parse(params.AuthURL)
	if err != nil {
		t.Fatalf("parse auth URL: %v", err)
	}
	if authURL.Path != "/authorize" {
		t.Fatalf("auth path = %q", authURL.Path)
	}
	query := authURL.Query()
	expected := map[string]string{
		"response_type":         "code",
		"client_id":             "vulnfrog-test",
		"redirect_uri":          "https://app.example.com/callback",
		"scope":                 "openid email profile groups",
		"state":                 params.State,
		"nonce":                 params.Nonce,
		"code_challenge":        params.CodeChallenge,
		"code_challenge_method": "S256",
	}
	for key, want := range expected {
		if got := query.Get(key); got != want {
			t.Fatalf("auth param %s = %q; want %q", key, got, want)
		}
	}

	custom, err := NewOIDCClient(OIDCConfig{
		IssuerURL:            idp.issuer(),
		ClientID:             "vulnfrog-test",
		ClientSecret:         "s3cr3t",
		Scopes:               []string{"email"},
		DisplayName:          "Example SSO",
		AutoProvision:        true,
		DisablePasswordLogin: true,
		HTTPClient:           oidcTestHTTPClient(idp.srv),
	})
	if err != nil {
		t.Fatalf("custom client: %v", err)
	}
	params, err = custom.StartAuth(context.Background(), "https://app.example.com/callback")
	if err != nil {
		t.Fatalf("custom start auth: %v", err)
	}
	authURL, err = url.Parse(params.AuthURL)
	if err != nil {
		t.Fatalf("parse custom auth URL: %v", err)
	}
	if scope := authURL.Query().Get("scope"); scope != "openid email" {
		t.Fatalf("custom scope = %q; want %q", scope, "openid email")
	}
	if custom.DisplayName() != "Example SSO" || !custom.AutoProvision() || !custom.DisablePasswordLogin() {
		t.Fatalf("custom accessors mismatch")
	}
}

func TestOIDCDiscovery(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	idp.setKeys(oidcNewRSAKey(t, "k1", "RS256"))
	client := oidcTestClient(t, idp, nil)

	doc, err := client.Discover(context.Background())
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if doc.Issuer != idp.issuer() {
		t.Fatalf("issuer = %q; want %q", doc.Issuer, idp.issuer())
	}
	if doc.JWKSURI != idp.issuer()+"/jwks" {
		t.Fatalf("jwks_uri = %q", doc.JWKSURI)
	}
	if _, err := client.Discover(context.Background()); err != nil {
		t.Fatalf("second discover: %v", err)
	}
	if discovery, _, _, _ := idp.counters(); discovery != 1 {
		t.Fatalf("discovery hits = %d; want 1 (cached)", discovery)
	}
}

func TestOIDCDiscoveryIssuerMismatch(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	idp.setDiscoveryIssuer("https://other.example.com")
	client := oidcTestClient(t, idp, nil)
	if _, err := client.Discover(context.Background()); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("error = %v; want ErrOIDCInvalidConfig", err)
	}
}

func TestOIDCDiscoveryInsecureEndpoint(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	idp.setDiscoveryJWKS("http://jwks.example.com/keys")
	client := oidcTestClient(t, idp, nil)
	if _, err := client.Discover(context.Background()); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("error = %v; want ErrOIDCInvalidConfig", err)
	}
}

func TestOIDCDiscoveryMissingEndpoints(t *testing.T) {
	t.Parallel()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oidcWriteJSON(w, map[string]any{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
		})
	}))
	t.Cleanup(srv.Close)
	client, err := NewOIDCClient(OIDCConfig{IssuerURL: srv.URL, ClientID: "client", HTTPClient: oidcTestHTTPClient(srv)})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if _, err := client.Discover(context.Background()); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("error = %v; want ErrOIDCInvalidConfig", err)
	}
}

func TestOIDCDiscoveryOversizedBody(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), oidcMaxBody+1024))
	}))
	t.Cleanup(srv.Close)
	client, err := NewOIDCClient(OIDCConfig{IssuerURL: srv.URL, ClientID: "client", HTTPClient: oidcTestHTTPClient(srv)})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if _, err := client.Discover(context.Background()); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("error = %v; want ErrOIDCInvalidConfig", err)
	}
}

func TestOIDCVerifyAlgorithms(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		gen  func(*testing.T) oidcTestKey
	}{
		{"RS256", func(t *testing.T) oidcTestKey { return oidcNewRSAKey(t, "rsa-1", "RS256") }},
		{"PS256", func(t *testing.T) oidcTestKey { return oidcNewRSAKey(t, "rsa-2", "PS256") }},
		{"RS512", func(t *testing.T) oidcTestKey { return oidcNewRSAKey(t, "rsa-3", "RS512") }},
		{"ES256", func(t *testing.T) oidcTestKey { return oidcNewP256Key(t, "ec-1") }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			idp := oidcNewMockIdP(t)
			key := tc.gen(t)
			idp.setKeys(key)
			idp.setSignKey(key)
			client := oidcTestClient(t, idp, nil)

			claims := oidcTestClaims(idp, func(m map[string]any) {
				m["groups"] = []string{"admins", "devs"}
				m["name"] = "Alice"
			})
			got, err := oidcExchange(t, client, idp, claims)
			if err != nil {
				t.Fatalf("exchange: %v", err)
			}
			if got.Subject != "user-1" || got.Email != "alice@example.com" || !got.EmailVerified {
				t.Fatalf("unexpected claims: %+v", got)
			}
			if got.Name != "Alice" {
				t.Fatalf("name = %q", got.Name)
			}
			if len(got.Groups) != 2 || got.Groups[0] != "admins" {
				t.Fatalf("groups = %v", got.Groups)
			}
			if got.Nonce == "" {
				t.Fatalf("nonce is empty")
			}
			if _, token, _, _ := idp.counters(); token != 1 {
				t.Fatalf("token hits = %d; want 1", token)
			}
		})
	}
}

func TestOIDCKeyRotation(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	first := oidcNewRSAKey(t, "kid-1", "RS256")
	idp.setKeys(first)
	idp.setSignKey(first)
	client := oidcTestClient(t, idp, nil)
	ctx := context.Background()
	claims := oidcTestClaims(idp, nil)

	firstToken := signOIDCJWT(t, first, claims)
	if _, err := client.VerifyIDToken(ctx, firstToken, "test-nonce"); err != nil {
		t.Fatalf("verify initial token: %v", err)
	}
	if _, jwks, _, _ := idp.counters(); jwks != 1 {
		t.Fatalf("jwks hits = %d; want 1", jwks)
	}

	rotated := oidcNewRSAKeySlot(t, 1, "kid-2", "RS256")
	idp.setKeys(rotated)
	idp.setSignKey(rotated)
	rotatedToken := signOIDCJWT(t, rotated, claims)
	if _, err := client.VerifyIDToken(ctx, rotatedToken, "test-nonce"); err != nil {
		t.Fatalf("verify rotated token: %v", err)
	}
	if _, jwks, _, _ := idp.counters(); jwks != 2 {
		t.Fatalf("jwks hits after rotation = %d; want 2", jwks)
	}

	unknown := oidcNewRSAKeySlot(t, 2, "kid-unknown", "RS256")
	unknownToken := signOIDCJWT(t, unknown, claims)
	for i := 0; i < 4; i++ {
		if _, err := client.VerifyIDToken(ctx, unknownToken, "test-nonce"); !errors.Is(err, ErrOIDCInvalidToken) {
			t.Fatalf("unknown kid attempt %d error = %v; want ErrOIDCInvalidToken", i, err)
		}
	}
	if _, jwks, _, _ := idp.counters(); jwks != 2 {
		t.Fatalf("jwks hits after bogus kids = %d; want 2 (rate limited)", jwks)
	}
}

func TestOIDCConcurrentKidMissCoalesces(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	first := oidcNewRSAKey(t, "kid-1", "RS256")
	idp.setKeys(first)
	idp.setSignKey(first)
	client := oidcTestClient(t, idp, nil)
	ctx := context.Background()
	claims := oidcTestClaims(idp, nil)

	if _, err := client.VerifyIDToken(ctx, signOIDCJWT(t, first, claims), "test-nonce"); err != nil {
		t.Fatalf("verify initial token: %v", err)
	}

	rotated := oidcNewRSAKeySlot(t, 1, "kid-2", "RS256")
	idp.setKeys(rotated)
	idp.setSignKey(rotated)
	idp.setJWKSDelay(100 * time.Millisecond)
	token := signOIDCJWT(t, rotated, claims)

	const workers = 8
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := client.VerifyIDToken(ctx, token, "test-nonce")
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
	}
	if _, jwks, _, _ := idp.counters(); jwks != 2 {
		t.Fatalf("jwks hits = %d; want 2 (coalesced refresh)", jwks)
	}
}

func TestOIDCRejections(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	key := oidcNewRSAKey(t, "kid-1", "RS256")
	idp.setKeys(key)
	idp.setSignKey(key)
	client := oidcTestClient(t, idp, nil)
	ctx := context.Background()

	rogue := oidcNewRSAKeySlot(t, 1, "kid-1", "RS256")
	expired := func(m map[string]any) { m["exp"] = time.Now().Add(-10 * time.Minute).Unix() }

	cases := []struct {
		name          string
		expectedNonce string
		token         func(t *testing.T) string
	}{
		{
			name:          "alg none",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return oidcRawToken(t, map[string]any{"alg": "none", "kid": "kid-1"}, oidcTestClaims(idp, nil), []byte("signature"))
			},
		},
		{
			name:          "HS256 downgrade",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return oidcRawToken(t, map[string]any{"alg": "HS256", "kid": "kid-1"}, oidcTestClaims(idp, nil), []byte("signature"))
			},
		},
		{
			name:          "wrong signature",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, rogue, oidcTestClaims(idp, nil))
			},
		},
		{
			name:          "issuer mismatch",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) { m["iss"] = "https://evil.example.com" }))
			},
		},
		{
			name:          "wrong audience",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) { m["aud"] = "another-client" }))
			},
		},
		{
			name:          "multi audience missing azp",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) {
					m["aud"] = []string{"vulnfrog-test", "another-client"}
				}))
			},
		},
		{
			name:          "invalid azp",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) { m["azp"] = "another-client" }))
			},
		},
		{
			name:          "expired",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, expired))
			},
		},
		{
			name:          "missing exp",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) { delete(m, "exp") }))
			},
		},
		{
			name:          "nonce mismatch",
			expectedNonce: "different-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, nil))
			},
		},
		{
			name:          "email_verified string",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) { m["email_verified"] = "true" }))
			},
		},
		{
			name:          "missing subject",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) { m["sub"] = "  " }))
			},
		},
		{
			name:          "issued in the future",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) {
					m["iat"] = time.Now().Add(10 * time.Minute).Unix()
				}))
			},
		},
		{
			name:          "not yet valid",
			expectedNonce: "test-nonce",
			token: func(t *testing.T) string {
				return signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) {
					m["nbf"] = time.Now().Add(10 * time.Minute).Unix()
				}))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := client.VerifyIDToken(ctx, tc.token(t), tc.expectedNonce); !errors.Is(err, ErrOIDCInvalidToken) {
				t.Fatalf("error = %v; want ErrOIDCInvalidToken", err)
			}
		})
	}

	t.Run("multi audience with azp accepted", func(t *testing.T) {
		claims := oidcTestClaims(idp, func(m map[string]any) {
			m["aud"] = []string{"vulnfrog-test", "another-client"}
			m["azp"] = "vulnfrog-test"
		})
		if _, err := client.VerifyIDToken(ctx, signOIDCJWT(t, key, claims), "test-nonce"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("single string audience accepted", func(t *testing.T) {
		if _, err := client.VerifyIDToken(ctx, signOIDCJWT(t, key, oidcTestClaims(idp, nil)), "test-nonce"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestOIDCPKCERejectedByTokenEndpoint(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	key := oidcNewRSAKey(t, "kid-1", "RS256")
	idp.setKeys(key)
	idp.setSignKey(key)
	client := oidcTestClient(t, idp, nil)
	ctx := context.Background()

	params, err := client.StartAuth(ctx, "https://app.example.com/callback")
	if err != nil {
		t.Fatalf("start auth: %v", err)
	}
	idp.setExpectedChallenge(params.CodeChallenge)
	idp.setIDToken(signOIDCJWT(t, key, oidcTestClaims(idp, func(m map[string]any) { m["nonce"] = params.Nonce })))
	if _, err := client.ExchangeAndVerify(ctx, "test-code", "https://app.example.com/callback", params.CodeVerifier, params.Nonce); err != nil {
		t.Fatalf("exchange with matching verifier: %v", err)
	}
	if _, err := client.ExchangeAndVerify(ctx, "test-code", "https://app.example.com/callback", "tampered-verifier", params.Nonce); !errors.Is(err, ErrOIDCInvalidToken) {
		t.Fatalf("error = %v; want ErrOIDCInvalidToken", err)
	}
}

func TestOIDCUserInfoFallback(t *testing.T) {
	t.Parallel()
	t.Run("subject match populates claims", func(t *testing.T) {
		t.Parallel()
		idp := oidcNewMockIdP(t)
		key := oidcNewRSAKey(t, "kid-1", "RS256")
		idp.setKeys(key)
		idp.setSignKey(key)
		idp.setAccessToken("userinfo-access-token")
		idp.setUserInfo("user-1", map[string]any{
			"email":          "bob@example.com",
			"email_verified": true,
			"name":           "Bob",
			"groups":         []string{"admins"},
		})
		client := oidcTestClient(t, idp, func(cfg *OIDCConfig) {
			cfg.GroupRoleMap = map[string]string{"admins": "admin"}
		})

		claims := oidcTestClaims(idp, func(m map[string]any) {
			delete(m, "email")
			delete(m, "email_verified")
		})
		got, err := oidcExchange(t, client, idp, claims)
		if err != nil {
			t.Fatalf("exchange: %v", err)
		}
		if got.Email != "bob@example.com" || !got.EmailVerified {
			t.Fatalf("email = %q verified = %v", got.Email, got.EmailVerified)
		}
		if got.Name != "Bob" {
			t.Fatalf("name = %q", got.Name)
		}
		if len(got.Groups) != 1 || got.Groups[0] != "admins" {
			t.Fatalf("groups = %v", got.Groups)
		}
		if _, _, _, userinfo := idp.counters(); userinfo != 1 {
			t.Fatalf("userinfo hits = %d; want 1", userinfo)
		}
		role, err := client.ResolveAccess(*got)
		if err != nil || role != "admin" {
			t.Fatalf("resolve access = %q, %v", role, err)
		}
	})

	t.Run("subject mismatch rejected", func(t *testing.T) {
		t.Parallel()
		idp := oidcNewMockIdP(t)
		key := oidcNewRSAKey(t, "kid-1", "RS256")
		idp.setKeys(key)
		idp.setSignKey(key)
		idp.setAccessToken("userinfo-access-token")
		idp.setUserInfo("someone-else", map[string]any{"email": "bob@example.com"})
		client := oidcTestClient(t, idp, nil)

		claims := oidcTestClaims(idp, func(m map[string]any) { delete(m, "email") })
		if _, err := oidcExchange(t, client, idp, claims); !errors.Is(err, ErrOIDCInvalidToken) {
			t.Fatalf("error = %v; want ErrOIDCInvalidToken", err)
		}
	})
}

func TestOIDCEdDSA(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	client := oidcTestClient(t, idp, nil)
	ctx := context.Background()

	if fips140.Enforced() {
		raw, err := json.Marshal(map[string]any{"kty": "OKP", "crv": "Ed25519", "x": oidcB64(make([]byte, ed25519.PublicKeySize))})
		if err != nil {
			t.Fatalf("marshal jwk: %v", err)
		}
		if _, err := parseOIDCJWK(raw); err == nil {
			t.Fatalf("expected Ed25519 JWK rejection under FIPS 140-3")
		}
		token := oidcRawToken(t, map[string]any{"alg": "EdDSA", "kid": "ed-1"}, oidcTestClaims(idp, nil), []byte("signature"))
		if _, err := client.VerifyIDToken(ctx, token, "test-nonce"); !errors.Is(err, ErrOIDCInvalidToken) {
			t.Fatalf("error = %v; want ErrOIDCInvalidToken", err)
		}
		return
	}

	key := oidcNewEd25519Key(t, "ed-1")
	idp.setKeys(key)
	idp.setSignKey(key)
	got, err := oidcExchange(t, client, idp, oidcTestClaims(idp, nil))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if got.Subject != "user-1" {
		t.Fatalf("subject = %q", got.Subject)
	}
}

func TestOIDCTokenEndpointErrors(t *testing.T) {
	t.Parallel()
	idp := oidcNewMockIdP(t)
	key := oidcNewRSAKey(t, "kid-1", "RS256")
	idp.setKeys(key)
	idp.setSignKey(key)
	client := oidcTestClient(t, idp, nil)
	idp.setTokenStatus(http.StatusInternalServerError)

	claims := oidcTestClaims(idp, nil)
	_, err := oidcExchange(t, client, idp, claims)
	if !errors.Is(err, ErrOIDCInvalidToken) {
		t.Fatalf("error = %v; want ErrOIDCInvalidToken", err)
	}
	if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "test-code") {
		t.Fatalf("error leaked sensitive values: %v", err)
	}

	idp.setTokenStatus(0)
	idp.setIDToken("")
	ctx := context.Background()
	params, err := client.StartAuth(ctx, "https://app.example.com/callback")
	if err != nil {
		t.Fatalf("start auth: %v", err)
	}
	idp.setExpectedChallenge(params.CodeChallenge)
	_, err = client.ExchangeAndVerify(ctx, "test-code", "https://app.example.com/callback", params.CodeVerifier, params.Nonce)
	if !errors.Is(err, ErrOIDCInvalidToken) {
		t.Fatalf("missing id_token error = %v; want ErrOIDCInvalidToken", err)
	}
}

func TestOIDCTLSMinVersion(t *testing.T) {
	t.Parallel()
	defaultClient, err := NewOIDCClient(OIDCConfig{IssuerURL: "https://idp.example.com", ClientID: "client"})
	if err != nil {
		t.Fatalf("new default client: %v", err)
	}
	defaultTransport, ok := defaultClient.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default transport = %T, want *http.Transport", defaultClient.httpClient.Transport)
	}
	if defaultTransport.TLSClientConfig == nil || defaultTransport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default TLSClientConfig = %+v, want MinVersion TLS 1.2", defaultTransport.TLSClientConfig)
	}
	if defaultTransport.Proxy != nil || defaultTransport.DialContext == nil {
		t.Fatal("egress policy not preserved: expected nil proxy and pinned dialer")
	}

	client, err := NewOIDCClient(OIDCConfig{IssuerURL: "https://idp.example.com", ClientID: "client", TLSMinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("new TLS 1.3 client: %v", err)
	}
	transport, ok := client.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.httpClient.Transport)
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", transport.TLSClientConfig)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oidcWriteJSON(w, map[string]any{})
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	rejecting, err := NewOIDCClient(OIDCConfig{IssuerURL: srv.URL, ClientID: "client", TLSMinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("new rejecting client: %v", err)
	}
	if _, err := rejecting.Discover(context.Background()); !errors.Is(err, ErrOIDCInvalidConfig) {
		t.Fatalf("Discover error = %v, want ErrOIDCInvalidConfig", err)
	}
	if _, err := rejecting.httpClient.Get(srv.URL + "/.well-known/openid-configuration"); err == nil {
		t.Fatal("expected TLS 1.2-only discovery endpoint to be rejected")
	} else if !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("discovery request error = %v, want protocol version rejection", err)
	}
}
