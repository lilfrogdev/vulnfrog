package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const redactedValue = "[REDACTED]"

const (
	tokenURIOAuth2 = "https://oauth2.googleapis.com/token"
	tokenURIV4     = "https://www.googleapis.com/oauth2/v4/token"
	defaultScope   = "https://www.googleapis.com/auth/cloud-platform.read-only"
)

var (
	pemBlockRe        = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	unterminatedPEMRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*-----.*`)
	jwtRe             = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]*){1,2}`)
	googleTokenRe     = regexp.MustCompile(`\bya29\.[A-Za-z0-9_\-]+`)
	bearerRe          = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/=]{4,}`)
	jsonSecretRe      = regexp.MustCompile(`("(?:private_key|access_token|refresh_token|client_secret|id_token|assertion|authorization)"\s*:\s*")[^"]*(")`)
	formSecretRe      = regexp.MustCompile(`(?i)((?:access_token|refresh_token|id_token|client_secret|assertion|private_key)=)[^&\s]+`)
	urlUserinfoRe     = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)[^/@\s]+@`)
)

func clearBytes(b []byte) {
	clear(b)
}

func isAirgapEnv(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true":
		return true
	}
	return false
}

type serviceAccount struct {
	Type         string
	ProjectID    string
	PrivateKeyID string
	PrivateKey   string
	ClientEmail  string
	TokenURI     string
}

func parseServiceAccount(data []byte) (*serviceAccount, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("service account JSON is empty")
	}
	if len(data) > MaxCredFileSize {
		return nil, fmt.Errorf("service account JSON exceeds %d bytes", MaxCredFileSize)
	}
	var raw struct {
		Type         string `json:"type"`
		ProjectID    string `json:"project_id"`
		PrivateKeyID string `json:"private_key_id"`
		PrivateKey   string `json:"private_key"`
		ClientEmail  string `json:"client_email"`
		TokenURI     string `json:"token_uri"`
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("service account JSON must be an object")
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("invalid service account JSON")
	}
	sa := &serviceAccount{
		Type:         strings.TrimSpace(raw.Type),
		ProjectID:    strings.TrimSpace(raw.ProjectID),
		PrivateKeyID: strings.TrimSpace(raw.PrivateKeyID),
		PrivateKey:   raw.PrivateKey,
		ClientEmail:  strings.TrimSpace(raw.ClientEmail),
		TokenURI:     strings.TrimSpace(raw.TokenURI),
	}
	raw.PrivateKey = ""
	if sa.Type != "" && sa.Type != "service_account" {
		return nil, fmt.Errorf("unsupported Google credentials type %q (expected service_account)", sa.Type)
	}
	if sa.ClientEmail == "" || !strings.Contains(sa.ClientEmail, "@") {
		return nil, fmt.Errorf("service account client_email is required")
	}
	if strings.TrimSpace(sa.PrivateKey) == "" {
		return nil, fmt.Errorf("service account private_key is required")
	}
	return sa, nil
}

func parseServiceAccountSigner(sa *serviceAccount) (crypto.Signer, string, error) {
	if sa == nil {
		return nil, "", fmt.Errorf("service account is required")
	}
	pemBytes := []byte(sa.PrivateKey)
	defer clearBytes(pemBytes)
	block, rest := pem.Decode(bytes.TrimSpace(pemBytes))
	if block == nil {
		return nil, "", fmt.Errorf("no supported private key PEM block found")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", fmt.Errorf("unexpected trailing data after private key PEM block")
	}
	switch block.Type {
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		return signerFromDER(block.Type, block.Bytes)
	case "ENCRYPTED PRIVATE KEY":
		return nil, "", fmt.Errorf("encrypted private keys are not supported")
	default:
		return nil, "", fmt.Errorf("no supported private key PEM block found")
	}
}

func signerFromDER(pemType string, der []byte) (crypto.Signer, string, error) {
	defer clearBytes(der)
	switch pemType {
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(der)
		if err != nil {
			return nil, "", fmt.Errorf("failed to parse RSA private key")
		}
		return validateRSASigner(key)
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(der)
		if err != nil {
			return nil, "", fmt.Errorf("failed to parse EC private key")
		}
		return validateECSigner(key)
	default:
		parsed, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, "", fmt.Errorf("failed to parse PKCS8 private key")
		}
		switch key := parsed.(type) {
		case *rsa.PrivateKey:
			return validateRSASigner(key)
		case *ecdsa.PrivateKey:
			return validateECSigner(key)
		default:
			return nil, "", fmt.Errorf("unsupported private key type (only RSA and EC P-256 are supported)")
		}
	}
}

func validateRSASigner(key *rsa.PrivateKey) (crypto.Signer, string, error) {
	if key == nil || key.N == nil || key.N.BitLen() < 2048 {
		return nil, "", fmt.Errorf("RSA private key must be at least 2048 bits")
	}
	if err := key.Validate(); err != nil {
		return nil, "", fmt.Errorf("invalid RSA private key")
	}
	return key, "RS256", nil
}

func validateECSigner(key *ecdsa.PrivateKey) (crypto.Signer, string, error) {
	if key == nil || key.Curve == nil || key.Curve != elliptic.P256() || key.D == nil {
		return nil, "", fmt.Errorf("only ECDSA P-256 keys are supported for ES256")
	}
	return key, "ES256", nil
}

func buildSignedJWT(sa *serviceAccount, signer crypto.Signer, alg, tokenURL, scope string, now time.Time) (string, error) {
	if sa == nil || signer == nil {
		return "", fmt.Errorf("service account signer is required")
	}
	if scope == "" {
		scope = defaultScope
	}
	header := map[string]any{"alg": alg, "typ": "JWT"}
	if sa.PrivateKeyID != "" {
		header["kid"] = sa.PrivateKeyID
	}
	issuedAt := now.UTC()
	claims := map[string]any{
		"iss":   sa.ClientEmail,
		"scope": scope,
		"aud":   tokenURL,
		"iat":   issuedAt.Unix(),
		"exp":   issuedAt.Add(time.Hour).Unix(),
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("encode JWT header failed")
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encode JWT claims failed")
	}
	unsigned := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(unsigned))
	var sig []byte
	switch alg {
	case "RS256":
		rsaKey, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return "", fmt.Errorf("RS256 requires an RSA private key")
		}
		sig, err = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
		if err != nil {
			return "", fmt.Errorf("RS256 signing failed")
		}
	case "ES256":
		ecKey, ok := signer.(*ecdsa.PrivateKey)
		if !ok || ecKey.Curve != elliptic.P256() {
			return "", fmt.Errorf("ES256 requires a P-256 EC private key")
		}
		r, s, signErr := ecdsa.Sign(rand.Reader, ecKey, digest[:])
		if signErr != nil {
			return "", fmt.Errorf("ES256 signing failed")
		}
		if r.BitLen() > 256 || s.BitLen() > 256 {
			return "", fmt.Errorf("ES256 signature component exceeds 256 bits")
		}
		// RFC 7515 ES256 signature is fixed-width 32-byte r and 32-byte s in big-endian order.
		rawSig := make([]byte, 64)
		r.FillBytes(rawSig[:32])
		s.FillBytes(rawSig[32:])
		sig = rawSig
	default:
		return "", fmt.Errorf("unsupported JWT algorithm %q", alg)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func readCredentialsFile(path string) ([]byte, error) {
	return readRegularFileNoFollow(path, MaxCredFileSize, "credentials file", true)
}

func readRegularFileNoFollow(path string, maxBytes int64, label string, wipeOnErr bool) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("%s path is empty", label)
	}
	clean := filepath.Clean(trimmed)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s directory", label)
	}
	defer root.Close()
	linfo, err := root.Lstat(base)
	if err != nil {
		return nil, fmt.Errorf("cannot stat %s", label)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s must be a regular non-symlink file", label)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", label)
	}
	if linfo.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", label, maxBytes)
	}
	file, err := root.Open(base)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s", label)
	}
	defer file.Close()
	finfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot stat opened %s", label)
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%s changed or is not regular", label)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		if wipeOnErr {
			clearBytes(data)
		}
		return nil, fmt.Errorf("failed to read %s", label)
	}
	if int64(len(data)) > maxBytes {
		if wipeOnErr {
			clearBytes(data)
		}
		return nil, fmt.Errorf("%s exceeds %d bytes", label, maxBytes)
	}
	return data, nil
}

func validateTokenURI(raw string, allowTest bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if allowTest {
			return "", fmt.Errorf("token URL is required")
		}
		return tokenURIOAuth2, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.Opaque != "" {
		return "", fmt.Errorf("invalid token_uri")
	}
	if u.User != nil {
		return "", fmt.Errorf("token_uri must not include userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || strings.Contains(trimmed, "#") || strings.Contains(trimmed, "?") {
		return "", fmt.Errorf("token_uri must not include query or fragment")
	}
	if strings.Contains(u.Path, "..") || u.RawPath != "" {
		return "", fmt.Errorf("token_uri path is invalid")
	}
	if allowTest {
		if strings.ToLower(u.Scheme) == "https" && (isLoopbackHostname(u.Hostname()) || u.Host == "oauth2.googleapis.com" || u.Host == "www.googleapis.com") {
			return u.String(), nil
		}
		return "", fmt.Errorf("test token_uri must use https on loopback or allowlisted host")
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("token_uri must use https")
	}
	switch u.Host {
	case "oauth2.googleapis.com":
		if u.Path != "/token" {
			return "", fmt.Errorf("token_uri path is not allowlisted")
		}
		return tokenURIOAuth2, nil
	case "www.googleapis.com":
		if u.Path != "/oauth2/v4/token" {
			return "", fmt.Errorf("token_uri path is not allowlisted")
		}
		return tokenURIV4, nil
	default:
		return "", fmt.Errorf("token_uri host is not allowlisted")
	}
}

func scrubSecrets(message string, extraSecrets ...string) string {
	if message == "" {
		return ""
	}
	for _, secret := range extraSecrets {
		if secret != "" && len(secret) >= 4 {
			message = strings.ReplaceAll(message, secret, redactedValue)
		}
	}
	if strings.Contains(message, "-----BEGIN") {
		message = pemBlockRe.ReplaceAllString(message, redactedValue)
		message = unterminatedPEMRe.ReplaceAllString(message, redactedValue)
	}
	if strings.Contains(message, "eyJ") {
		message = jwtRe.ReplaceAllString(message, redactedValue)
	}
	if strings.Contains(message, "ya29.") {
		message = googleTokenRe.ReplaceAllString(message, redactedValue)
	}
	if strings.Contains(message, "@") {
		message = urlUserinfoRe.ReplaceAllString(message, "${1}"+redactedValue+"@")
	}
	message = bearerRe.ReplaceAllString(message, "${1}"+redactedValue)
	if strings.Contains(message, "\"") {
		message = jsonSecretRe.ReplaceAllString(message, "${1}"+redactedValue+"${2}")
	}
	if strings.Contains(message, "=") {
		message = formSecretRe.ReplaceAllString(message, "${1}"+redactedValue)
	}
	return message
}

func truncateText(value string, maxRunes int) string {
	var b strings.Builder
	count := 0
	for _, r := range value {
		if unicode.IsControl(r) {
			if r == '\n' || r == '\r' || r == '\t' {
				r = ' '
			} else {
				continue
			}
		}
		if maxRunes > 0 && count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func (c *GCPClient) exchangeJWT(ctx context.Context, tokenURL, jwt string) (string, time.Duration, error) {
	if c.airgap {
		return "", 0, fmt.Errorf("%w: token exchange refused in airgap mode", ErrAirgapBlocked)
	}
	if isAirgapEnv(c.getenv("VULNFROG_AIRGAP_MODE")) {
		return "", 0, fmt.Errorf("%w: token exchange refused in airgap mode", ErrAirgapBlocked)
	}
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", jwt)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("build token request failed: %s", c.sanitize(err.Error(), jwt))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("oauth token exchange request failed: %s", c.sanitize(err.Error(), jwt))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", 0, fmt.Errorf("oauth token endpoint rejected redirect (status %d); redirects are disabled", resp.StatusCode)
	}
	body, readErr := readBoundedBody(resp.Body, MaxTokenRespBytes)
	if readErr != nil {
		return "", 0, fmt.Errorf("read token response failed: %s", c.sanitize(readErr.Error(), jwt))
	}
	defer clearBytes(body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code, desc := parseOAuthError(body)
		msg := fmt.Sprintf("oauth token exchange failed (status %d)", resp.StatusCode)
		if code != "" {
			msg += ": " + code
		}
		if desc != "" {
			msg += ": " + desc
		}
		return "", 0, fmt.Errorf("%s", c.sanitize(msg, jwt, form.Encode()))
	}
	var parsed struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, fmt.Errorf("invalid token response JSON")
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return "", 0, fmt.Errorf("token response missing access_token")
	}
	expiresIn := 3600
	if len(parsed.ExpiresIn) > 0 {
		var n float64
		if json.Unmarshal(parsed.ExpiresIn, &n) == nil && n > 0 {
			expiresIn = int(n)
		} else {
			var s string
			if json.Unmarshal(parsed.ExpiresIn, &s) == nil {
				if v, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && v > 0 {
					expiresIn = int(v)
				}
			}
		}
	}
	return parsed.AccessToken, time.Duration(expiresIn) * time.Second, nil
}

func parseOAuthError(body []byte) (string, string) {
	var parsed struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		Message          string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return "", ""
	}
	code := strings.TrimSpace(parsed.Error)
	if code == "" {
		code = strings.TrimSpace(parsed.Message)
	}
	return code, parsed.ErrorDescription
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}
