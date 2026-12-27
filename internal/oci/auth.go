package oci

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	maxDockerConfigBytes = 4 << 20
	maxAuthTokenBytes    = 1 << 20
)

type authCredential struct {
	Username      string
	Password      string
	IdentityToken string
}

type AuthStore struct {
	creds map[string]authCredential
}

func NewAuthStore() *AuthStore {
	return &AuthStore{creds: map[string]authCredential{}}
}

func normalizeAuthRegistry(raw string) (string, error) {
	return normalizeRegistryHost(raw)
}

func (s *AuthStore) Set(registry, username, password, identityToken string) {
	if s == nil {
		return
	}
	host, err := normalizeAuthRegistry(registry)
	if err != nil {
		return
	}
	if s.creds == nil {
		s.creds = map[string]authCredential{}
	}
	s.creds[host] = authCredential{Username: username, Password: password, IdentityToken: identityToken}
}

func (s *AuthStore) Lookup(registry string) (username, password, identityToken string, ok bool) {
	if s == nil || len(s.creds) == 0 {
		return "", "", "", false
	}
	host, err := normalizeAuthRegistry(registry)
	if err != nil {
		return "", "", "", false
	}
	cred, ok := s.creds[host]
	if !ok {
		return "", "", "", false
	}
	return cred.Username, cred.Password, cred.IdentityToken, true
}

type dockerConfigFile struct {
	Auths map[string]dockerConfigEntry `json:"auths"`
}

type dockerConfigEntry struct {
	Auth          string `json:"auth"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	IdentityToken string `json:"identitytoken"`
}

func LoadDockerConfigFile(path string) (*AuthStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("oci: docker config path is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("oci: docker config must be a regular file")
	}
	if info.Size() > maxDockerConfigBytes {
		return nil, fmt.Errorf("oci: docker config exceeds %d bytes", maxDockerConfigBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxDockerConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDockerConfigBytes {
		return nil, fmt.Errorf("oci: docker config exceeds %d bytes", maxDockerConfigBytes)
	}
	var cfg dockerConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("oci: parse docker config: %w", err)
	}
	store := NewAuthStore()
	if len(cfg.Auths) > 256 {
		return nil, errors.New("oci: docker config has too many auth entries")
	}
	for rawKey, entry := range cfg.Auths {
		host := normalizeDockerConfigKey(rawKey)
		if host == "" {
			continue
		}
		username := strings.TrimSpace(entry.Username)
		password := entry.Password
		if entry.Auth != "" {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(entry.Auth))
			if err != nil {
				return nil, errors.New("oci: docker config auth entry is not valid base64")
			}
			user, pass, ok := strings.Cut(string(decoded), ":")
			if !ok {
				return nil, errors.New("oci: docker config auth entry is malformed")
			}
			if username == "" {
				username = user
			}
			if password == "" {
				password = pass
			}
		}
		store.creds[host] = authCredential{
			Username:      username,
			Password:      password,
			IdentityToken: strings.TrimSpace(entry.IdentityToken),
		}
	}
	return store, nil
}

func LoadDefaultDockerConfig() (*AuthStore, error) {
	dir := strings.TrimSpace(os.Getenv("DOCKER_CONFIG"))
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return NewAuthStore(), nil
		}
		dir = filepath.Join(home, ".docker")
	}
	store, err := LoadDockerConfigFile(filepath.Join(dir, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return NewAuthStore(), nil
	}
	return store, err
}

func normalizeDockerConfigKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return ""
		}
		raw = u.Host
	}
	if idx := strings.Index(raw, "/"); idx >= 0 {
		raw = raw[:idx]
	}
	host, err := normalizeAuthRegistry(raw)
	if err != nil {
		return ""
	}
	return host
}

type authChallenge struct {
	Scheme  string
	Realm   string
	Service string
	Scope   string
}

func parseAuthChallenge(header string) (authChallenge, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return authChallenge{}, false
	}
	idx := strings.IndexAny(header, " \t")
	scheme := header
	rest := ""
	if idx >= 0 {
		scheme = header[:idx]
		rest = strings.TrimSpace(header[idx+1:])
	}
	scheme = strings.ToLower(scheme)
	if scheme != "bearer" && scheme != "basic" {
		return authChallenge{}, false
	}
	ch := authChallenge{Scheme: scheme}
	if scheme != "bearer" {
		return ch, true
	}
	params := parseAuthParams(rest)
	ch.Realm = params["realm"]
	ch.Service = params["service"]
	ch.Scope = params["scope"]
	return ch, true
}

func parseAuthParams(s string) map[string]string {
	params := map[string]string{}
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ',' && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		key := strings.ToLower(strings.TrimSpace(s[start:i]))
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			if key != "" {
				params[key] = ""
			}
			continue
		}
		i++
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		var value string
		if i < len(s) && s[i] == '"' {
			i++
			var b strings.Builder
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			if i < len(s) && s[i] == '"' {
				i++
			}
			value = b.String()
		} else {
			vstart := i
			for i < len(s) && s[i] != ',' && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			value = s[vstart:i]
		}
		if key != "" {
			params[key] = value
		}
	}
	return params
}

func validateHTTPSURL(policy netutil.EgressPolicy, raw string) (*url.URL, error) {
	u, err := policy.ValidateURL(raw)
	if err != nil {
		return nil, fmt.Errorf("oci: url rejected: %w", netutil.RedactURLError(err))
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("oci: only https URLs are allowed")
	}
	if u.Hostname() == "" {
		return nil, errors.New("oci: url must include a host")
	}
	if u.Fragment != "" {
		return nil, errors.New("oci: url must not contain a fragment")
	}
	return u, nil
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

var ecrRegistryPattern = regexp.MustCompile(`^[a-z0-9-]+\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com$`)

func trustedAuthRealm(registryURL, realmURL *url.URL, extra []string) bool {
	if registryURL == nil || realmURL == nil {
		return false
	}
	if sameOrigin(registryURL, realmURL) {
		return true
	}
	realmHost := strings.ToLower(realmURL.Hostname())
	realmHostPort := strings.ToLower(realmURL.Host)
	for _, entry := range extra {
		entry = strings.TrimSpace(strings.ToLower(entry))
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "://") {
			u, err := url.Parse(entry)
			if err != nil {
				continue
			}
			entry = strings.ToLower(u.Host)
		}
		if entry == realmHost || entry == realmHostPort {
			return true
		}
	}
	regHost := strings.ToLower(registryURL.Hostname())
	switch {
	case (regHost == "docker.io" || regHost == "registry-1.docker.io" || regHost == "index.docker.io") &&
		(registryURL.Port() == "" || registryURL.Port() == "443"):
		return realmHost == "auth.docker.io"
	case regHost == "ghcr.io":
		return realmHost == "ghcr.io"
	case regHost == "gcr.io" || strings.HasSuffix(regHost, ".gcr.io") || strings.HasSuffix(regHost, "-docker.pkg.dev"):
		return realmHost == regHost || realmHost == "gcr.io" || realmHost == "oauth2.googleapis.com"
	case strings.HasSuffix(regHost, ".azurecr.io"):
		return realmHost == regHost
	case ecrRegistryPattern.MatchString(regHost):
		return realmHost == regHost
	}
	return false
}

func (c *RegistryClient) fetchBearerToken(ctx context.Context, registryURL *url.URL, repository string, challenge authChallenge, cred authCredential, haveCred bool) (string, error) {
	if strings.TrimSpace(challenge.Realm) == "" {
		return "", errors.New("oci: bearer challenge missing realm")
	}
	realmURL, err := validateHTTPSURL(c.policy, challenge.Realm)
	if err != nil {
		return "", err
	}
	trusted := trustedAuthRealm(registryURL, realmURL, c.trustedAuthRealms)
	scope := "repository:" + repository + ":pull"
	q := realmURL.Query()
	service := strings.TrimSpace(challenge.Service)
	if service == "" {
		service = registryURL.Host
	}
	q.Set("service", service)
	q.Set("scope", scope)
	realmURL.RawQuery = q.Encode()
	finalURL, err := validateHTTPSURL(c.policy, realmURL.String())
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, finalURL.String(), nil)
	if err != nil {
		return "", errors.New("oci: invalid bearer token request")
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	if trusted && haveCred {
		if cred.Username != "" || cred.Password != "" {
			req.SetBasicAuth(cred.Username, cred.Password)
		} else if cred.IdentityToken != "" {
			req.Header.Set("Authorization", "Bearer "+cred.IdentityToken)
		}
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", netutil.RedactURLError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return "", fmt.Errorf("oci: bearer token request failed with status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthTokenBytes+1))
	if err != nil {
		return "", errors.New("oci: bearer token response read failed")
	}
	if len(body) > maxAuthTokenBytes {
		return "", fmt.Errorf("oci: bearer token response exceeds %d bytes", maxAuthTokenBytes)
	}
	var parsed struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", errors.New("oci: bearer token response is malformed")
	}
	token := parsed.Token
	if token == "" {
		token = parsed.AccessToken
	}
	if token == "" {
		return "", errors.New("oci: bearer token response did not include a token")
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= 0x20 || token[i] == 0x7f {
			return "", errors.New("oci: bearer token contains invalid characters")
		}
	}
	return token, nil
}
