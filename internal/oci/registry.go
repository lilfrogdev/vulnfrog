package oci

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	defaultClientTimeout = 60 * time.Second
	defaultUserAgent     = "vulnfrog-oci/1.0"
	maxBlobRedirects     = 5
)

var manifestAcceptHeader = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

type RegistryClient struct {
	policy            netutil.EgressPolicy
	tlsCfg            *tls.Config
	httpClient        *http.Client
	userAgent         string
	auth              *AuthStore
	trustedAuthRealms []string
}

func NewRegistryClient(opts ClientOptions) (*RegistryClient, error) {
	policy := netutil.StrictPublicEgressPolicy()
	policy.AllowPrivate = opts.AllowPrivate
	policy.AllowLoopback = opts.AllowLoopback
	policy.FollowRedirects = false
	policy.ProxyFromEnv = false

	tlsCfg := netutil.ClientTLSConfigWithMinVersion(opts.TLSMinVersion)
	if len(opts.CACertPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(opts.CACertPEM) {
			return nil, errors.New("oci: invalid CA certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}
	transport := policy.Transport(tlsCfg)
	transport.DisableCompression = true
	transport.ForceAttemptHTTP2 = true

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	userAgent := strings.TrimSpace(opts.UserAgent)
	if userAgent == "" {
		userAgent = defaultUserAgent
	}
	trusted := make([]string, 0, len(opts.TrustedAuthRealms))
	for _, entry := range opts.TrustedAuthRealms {
		entry = strings.TrimSpace(entry)
		if entry != "" {
			trusted = append(trusted, entry)
		}
	}
	return &RegistryClient{
		policy:            policy,
		tlsCfg:            tlsCfg,
		userAgent:         userAgent,
		auth:              opts.Auth,
		trustedAuthRealms: trusted,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *RegistryClient) ScanImage(ctx context.Context, rawRef string, opts ScanOptions) (ScanReport, error) {
	inv, err := c.ExtractImage(ctx, rawRef, opts.Platform, opts.Limits)
	if err != nil {
		return ScanReport{}, err
	}
	limits := normalizeLimits(opts.Limits)
	return evaluateInventory(ctx, inv, opts, limits)
}

func (c *RegistryClient) ExtractImage(ctx context.Context, rawRef string, platform string, limits ExtractLimits) (ExtractedInventory, error) {
	if c == nil {
		return ExtractedInventory{}, errors.New("oci: registry client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ExtractedInventory{}, err
	}
	ref, err := ParseReference(rawRef)
	if err != nil {
		return ExtractedInventory{}, err
	}
	return c.extractValidatedReference(ctx, ref, platform, limits)
}

func (c *RegistryClient) ExtractImageRef(ctx context.Context, ref Reference, platform string, limits ExtractLimits) (ExtractedInventory, error) {
	if c == nil {
		return ExtractedInventory{}, errors.New("oci: registry client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ExtractedInventory{}, err
	}
	validated, err := validateReferenceIdentity(ref)
	if err != nil {
		return ExtractedInventory{}, err
	}
	return c.extractValidatedReference(ctx, validated, platform, limits)
}

func validateReferenceIdentity(ref Reference) (Reference, error) {
	parsed, err := ParseReference(ref.String())
	if err != nil {
		return Reference{}, err
	}
	if parsed.Registry != ref.Registry || parsed.Repository != ref.Repository || parsed.Tag != ref.Tag || parsed.Digest != ref.Digest {
		return Reference{}, errors.New("oci: reference identity does not match canonical parse")
	}
	return parsed, nil
}

func (c *RegistryClient) extractValidatedReference(ctx context.Context, ref Reference, platform string, limits ExtractLimits) (ExtractedInventory, error) {
	lim := normalizeLimits(limits)
	registryURL, err := validateHTTPSURL(c.policy, "https://"+registryEndpointHost(ref.Registry))
	if err != nil {
		return ExtractedInventory{}, err
	}
	var cred authCredential
	haveCred := false
	if c.auth != nil {
		if user, pass, identity, ok := c.auth.Lookup(ref.Registry); ok {
			cred = authCredential{Username: user, Password: pass, IdentityToken: identity}
			haveCred = true
		}
	}
	session := &registrySession{
		client:      c,
		ref:         ref,
		registryURL: registryURL,
		cred:        cred,
		haveCred:    haveCred,
	}
	provider := &registryProvider{session: session}
	data, mediaType, digest, err := provider.fetchManifest(ctx, ref.manifestReference(), lim.MaxManifestBytes)
	if err != nil {
		return ExtractedInventory{}, err
	}
	extracted, err := extractImage(ctx, provider, data, mediaType, digest, ref.displayReference(), lim, platform)
	if err != nil {
		return ExtractedInventory{}, err
	}
	extracted.meta.Registry = ref.Registry
	extracted.meta.Repository = ref.Repository
	return inventoryFromExtractResult(extracted), nil
}

type registrySession struct {
	client       *RegistryClient
	ref          Reference
	registryURL  *url.URL
	cred         authCredential
	haveCred     bool
	bearerToken  string
	basicMode    bool
	identityMode bool
}

type registryProvider struct {
	session *registrySession
}

func (p *registryProvider) fetchManifest(ctx context.Context, reference string, maxBytes int64) ([]byte, string, string, error) {
	s := p.session
	u := *s.registryURL
	u.Path = "/v2/" + s.ref.Repository + "/manifests/" + reference
	u.RawQuery = ""
	validated, err := validateHTTPSURL(s.client.policy, u.String())
	if err != nil {
		return nil, "", "", err
	}
	resp, err := s.requestWithAuth(ctx, http.MethodGet, validated.String(), manifestAcceptHeader)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, "", "", fmt.Errorf("oci: manifest request failed with status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, "", "", netutil.RedactURLError(err)
	}
	if int64(len(data)) > maxBytes {
		return nil, "", "", fmt.Errorf("oci: manifest exceeds %d bytes", maxBytes)
	}
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	headerDigest := strings.ToLower(strings.TrimSpace(resp.Header.Get("Docker-Content-Digest")))
	if ociDigestPattern.MatchString(headerDigest) && headerDigest != digest {
		return nil, "", "", errors.New("oci: manifest digest does not match Docker-Content-Digest")
	}
	if strings.HasPrefix(reference, "sha256:") && reference != digest {
		return nil, "", "", errors.New("oci: manifest digest mismatch")
	}
	mediaType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if idx := strings.Index(mediaType, ";"); idx >= 0 {
		mediaType = strings.TrimSpace(mediaType[:idx])
	}
	return data, mediaType, digest, nil
}

func (s *registrySession) authHeader(req *http.Request) {
	if s.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearerToken)
		return
	}
	if s.identityMode && s.cred.IdentityToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.cred.IdentityToken)
		return
	}
	if s.basicMode && (s.cred.Username != "" || s.cred.Password != "") {
		req.SetBasicAuth(s.cred.Username, s.cred.Password)
	}
}

func (s *registrySession) requestWithAuth(ctx context.Context, method, target, accept string) (*http.Response, error) {
	newReq := func(useAuth bool) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, target, nil)
		if err != nil {
			return nil, errors.New("oci: invalid registry request")
		}
		req.Header.Set("User-Agent", s.client.userAgent)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if useAuth {
			s.authHeader(req)
		}
		return req, nil
	}
	req, err := newReq(true)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.httpClient.Do(req)
	if err != nil {
		return nil, netutil.RedactURLError(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}
	challenge, ok := registryChallenge(resp.Header.Values("WWW-Authenticate"))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if !ok {
		return nil, errors.New("oci: registry responded 401 without a supported authentication challenge")
	}
	switch challenge.Scheme {
	case "bearer":
		if s.bearerToken != "" {
			return nil, errors.New("oci: registry rejected bearer token")
		}
		token, err := s.client.fetchBearerToken(ctx, s.registryURL, s.ref.Repository, challenge, s.cred, s.haveCred)
		if err != nil {
			return nil, err
		}
		s.bearerToken = token
		s.basicMode = false
		s.identityMode = false
	case "basic":
		if !s.haveCred || (s.cred.Username == "" && s.cred.Password == "" && s.cred.IdentityToken == "") {
			return nil, errors.New("oci: registry requires credentials")
		}
		if s.cred.Username != "" || s.cred.Password != "" {
			s.basicMode = true
		} else {
			s.identityMode = true
		}
		s.bearerToken = ""
	default:
		return nil, errors.New("oci: unsupported authentication challenge")
	}
	retry, err := newReq(true)
	if err != nil {
		return nil, err
	}
	resp2, err := s.client.httpClient.Do(retry)
	if err != nil {
		return nil, netutil.RedactURLError(err)
	}
	return resp2, nil
}

func registryChallenge(headers []string) (authChallenge, bool) {
	var basic authChallenge
	var haveBasic bool
	for _, header := range headers {
		parts := splitAuthChallenges(header)
		for _, part := range parts {
			ch, ok := parseAuthChallenge(part)
			if !ok {
				continue
			}
			if ch.Scheme == "bearer" {
				return ch, true
			}
			if !haveBasic {
				basic = ch
				haveBasic = true
			}
		}
	}
	return basic, haveBasic
}

func splitAuthChallenges(header string) []string {
	header = strings.TrimSpace(header)
	if header == "" {
		return nil
	}
	var out []string
	start := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(header); i++ {
		c := header[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && c == ',' {
			rest := strings.TrimSpace(header[i+1:])
			lower := strings.ToLower(rest)
			if strings.HasPrefix(lower, "bearer ") || lower == "bearer" || strings.HasPrefix(lower, "basic ") || lower == "basic" {
				out = append(out, strings.TrimSpace(header[start:i]))
				start = i + 1
			}
		}
	}
	out = append(out, strings.TrimSpace(header[start:]))
	return out
}

func (p *registryProvider) openBlob(ctx context.Context, digest string, maxCompressed int64) (io.ReadCloser, int64, error) {
	s := p.session
	if _, err := parseSHA256Digest(digest); err != nil {
		return nil, 0, err
	}
	u := *s.registryURL
	u.Path = "/v2/" + s.ref.Repository + "/blobs/" + digest
	u.RawQuery = ""
	initialURL, err := validateHTTPSURL(s.client.policy, u.String())
	if err != nil {
		return nil, 0, err
	}
	current := initialURL
	initialOrigin := initialURL
	resp, err := s.requestWithAuth(ctx, http.MethodGet, current.String(), "")
	if err != nil {
		return nil, 0, err
	}
	crossed := false
	redirects := 0
	for {
		if resp.StatusCode == http.StatusOK {
			if resp.ContentLength > maxCompressed && maxCompressed > 0 {
				resp.Body.Close()
				return nil, 0, fmt.Errorf("oci: layer blob exceeds %d bytes", maxCompressed)
			}
			return resp.Body, resp.ContentLength, nil
		}
		if !isRedirectStatus(resp.StatusCode) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			return nil, 0, fmt.Errorf("oci: blob request failed with status %d", resp.StatusCode)
		}
		location := strings.TrimSpace(resp.Header.Get("Location"))
		resp.Body.Close()
		if location == "" {
			return nil, 0, errors.New("oci: blob redirect is missing a location")
		}
		if redirects >= maxBlobRedirects {
			return nil, 0, fmt.Errorf("oci: blob download exceeded %d redirects", maxBlobRedirects)
		}
		locURL, err := url.Parse(location)
		if err != nil {
			return nil, 0, errors.New("oci: blob redirect location is invalid")
		}
		nextURL := current.ResolveReference(locURL)
		validated, err := validateHTTPSURL(s.client.policy, nextURL.String())
		if err != nil {
			return nil, 0, err
		}
		if !sameOrigin(initialOrigin, validated) {
			crossed = true
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, validated.String(), nil)
		if err != nil {
			return nil, 0, errors.New("oci: invalid redirected blob request")
		}
		req.Header.Set("User-Agent", s.client.userAgent)
		if !crossed {
			req.Header.Del("Cookie")
			req.Header.Del("Referer")
			req.Header.Del("Proxy-Authorization")
			s.authHeader(req)
		}
		redirects++
		current = validated
		resp, err = s.client.httpClient.Do(req)
		if err != nil {
			return nil, 0, netutil.RedactURLError(err)
		}
	}
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}
