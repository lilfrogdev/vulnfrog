package ocsf

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

var clientTLSConfig = func() *tls.Config {
	return netutil.ClientTLSConfig()
}

const (
	sinkHTTPTimeout   = 20 * time.Second
	sinkMaxResponse   = 64 << 10
	sinkMaxErrorBody  = 4 << 10
	sinkUserAgent     = "vulnfrog"
	defaultSyslogPort = "6514"
)

func redactURLError(err error) error {
	return netutil.RedactURLError(err)
}

func isSinkSensitiveKey(key string) bool {
	normalized := strings.ToLower(strings.TrimSpace(key))
	normalized = strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(normalized)
	if normalized == "" {
		return false
	}
	for _, frag := range []string{"token", "secret", "password", "passwd", "key", "credential", "authorization", "authheader"} {
		if strings.Contains(normalized, frag) {
			return true
		}
	}
	return false
}

func hasConfigControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateConfigValueStrings(cfg map[string]string) error {
	for k, v := range cfg {
		if strings.TrimSpace(k) == "" {
			return errors.New("sink config key is required")
		}
		if hasConfigControlChars(k) || hasConfigControlChars(v) {
			return errors.New("sink config must not contain control characters")
		}
	}
	return nil
}

func parseSinkBool(cfg map[string]string, key string) (bool, error) {
	raw, ok := cfg[key]
	if !ok {
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("sink config %s must be true or false", key)
	}
}

func validatedSinkURL(cfg map[string]string) (*url.URL, error) {
	raw := strings.TrimSpace(cfg["url"])
	if raw == "" {
		return nil, errors.New("sink config requires url")
	}
	policy := netutil.DefaultWebhookEgressPolicy()
	u, err := policy.ValidateURL(raw)
	if err != nil {
		return nil, err
	}
	allowInsecure, err := parseSinkBool(cfg, "allow_insecure_http")
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		if !allowInsecure {
			return nil, errors.New("sink url must use https unless allow_insecure_http is true")
		}
		host := u.Hostname()
		if ip, ok := netutil.ParseAddr(host); ok && !plaintextAddrAllowed(ip) {
			return nil, errors.New("insecure http sink must resolve to a loopback or private address")
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("sink url port is invalid")
		}
	}
	return u, nil
}

func normalizeSyslogHost(raw string) string {
	host := strings.TrimSpace(raw)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return host
}

func syslogHostPort(cfg map[string]string) (string, string, error) {
	host := normalizeSyslogHost(cfg["host"])
	if host == "" {
		return "", "", errors.New("syslog_cef config requires host")
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, " /@?#") {
		return "", "", errors.New("syslog_cef host is invalid")
	}
	policy := netutil.DefaultWebhookEgressPolicy()
	if netutil.IsBlockedMetadataHost(host) {
		return "", "", errors.New("syslog_cef host is not allowed")
	}
	if ip, ok := netutil.ParseAddr(host); ok && policy.IsBlockedAddr(ip) {
		return "", "", errors.New("syslog_cef address is not allowed")
	}
	port := strings.TrimSpace(cfg["port"])
	if port == "" {
		port = defaultSyslogPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", "", errors.New("syslog_cef port is invalid")
	}
	if _, err := parseSinkBool(cfg, "allow_plaintext_tcp"); err != nil {
		return "", "", err
	}
	if _, err := parseSinkBool(cfg, "allow_insecure_http"); err != nil {
		return "", "", err
	}
	plaintext, err := syslogPlaintextAllowed(cfg)
	if err != nil {
		return "", "", err
	}
	if plaintext {
		if ip, ok := netutil.ParseAddr(host); ok && !plaintextAddrAllowed(ip) {
			return "", "", errors.New("plaintext syslog must resolve to a loopback or private address")
		}
	}
	if framing := strings.ToLower(strings.TrimSpace(cfg["framing"])); framing != "" && framing != "octet" && framing != "octet_counting" && framing != "rfc5425" && framing != "lf" {
		return "", "", errors.New("syslog_cef framing must be octet or lf")
	}
	if facility := strings.TrimSpace(cfg["facility"]); facility != "" {
		n, err := strconv.Atoi(facility)
		if err != nil || n < 0 || n > 23 {
			return "", "", errors.New("syslog_cef facility must be 0..23")
		}
	}
	return host, port, nil
}

func syslogPlaintextAllowed(cfg map[string]string) (bool, error) {
	plainTCP, err := parseSinkBool(cfg, "allow_plaintext_tcp")
	if err != nil {
		return false, err
	}
	insecureHTTP, err := parseSinkBool(cfg, "allow_insecure_http")
	if err != nil {
		return false, err
	}
	return plainTCP || insecureHTTP, nil
}

func ValidateSinkConfig(kind models.SIEMSinkKind, cfg map[string]string) error {
	if err := validateConfigValueStrings(cfg); err != nil {
		return err
	}
	switch kind {
	case models.SIEMSinkSplunkHEC, models.SIEMSinkSentinel, models.SIEMSinkGoogleSecOps, models.SIEMSinkDatadog, models.SIEMSinkElastic:
		if _, err := validatedSinkURL(cfg); err != nil {
			return err
		}
		for k, v := range cfg {
			if !isSinkURLKey(k) || strings.EqualFold(strings.TrimSpace(k), "url") {
				continue
			}
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				continue
			}
			u, err := url.Parse(trimmed)
			if err != nil || u.User != nil {
				return fmt.Errorf("sink config %s is invalid", k)
			}
		}
		if kind == models.SIEMSinkSentinel {
			sharedKey := strings.TrimSpace(cfg["shared_key"])
			if sharedKey != "" {
				if strings.TrimSpace(firstNonEmpty(cfg["workspace_id"], cfg["workspace"])) == "" {
					return errors.New("sentinel shared_key requires workspace_id")
				}
				keyBytes, err := base64.StdEncoding.DecodeString(sharedKey)
				if err != nil {
					return errors.New("sentinel shared_key must be valid base64")
				}
				if err := secret.ValidateHMACSecret("sentinel shared_key", string(keyBytes)); err != nil {
					return err
				}
			}
		}
		return nil
	case models.SIEMSinkSyslogCEF:
		_, _, err := syslogHostPort(cfg)
		return err
	default:
		return fmt.Errorf("unsupported siem sink kind %q", kind)
	}
}

func MaskSinkConfig(kind models.SIEMSinkKind, cfg map[string]string) map[string]string {
	_ = kind
	if cfg == nil {
		return nil
	}
	out := make(map[string]string, len(cfg))
	for k, v := range cfg {
		if v != "" && isSinkSensitiveKey(k) {
			out[k] = secret.Mask(v, 8)
			continue
		}
		if isSinkURLKey(k) && v != "" {
			out[k] = secret.SanitizeURLSecrets(v)
			continue
		}
		out[k] = v
	}
	return out
}

var sinkDestinationKeys = []string{"url", "endpoint", "dce_endpoint", "dcr_id", "stream_name", "host", "port", "index"}

func isSinkURLKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "url", "endpoint", "dce_endpoint":
		return true
	}
	return false
}

func urlHasCredentialMaterial(raw string) bool {
	value := strings.TrimSpace(raw)
	if value == "" {
		return false
	}
	u, err := url.Parse(value)
	if err != nil {
		return secret.SanitizeURLSecrets(value) != value
	}
	if u.User != nil || u.RawQuery != "" {
		return true
	}
	return secret.SanitizeURLSecrets(value) != value
}

func lookupSinkConfigEntry(cfg map[string]string, key string) (string, bool) {
	if cfg == nil {
		return "", false
	}
	if v, ok := cfg[key]; ok {
		return v, true
	}
	for k, v := range cfg {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

func lookupSinkConfigValue(cfg map[string]string, key string) string {
	v, _ := lookupSinkConfigEntry(cfg, key)
	return v
}

func sanitizedExistingURL(existing map[string]string, key, incomingVal string) (string, bool) {
	if !isSinkURLKey(key) {
		return "", false
	}
	existingVal, ok := lookupSinkConfigEntry(existing, key)
	if !ok || strings.TrimSpace(existingVal) == "" {
		return "", false
	}
	sanitized := secret.SanitizeURLSecrets(existingVal)
	if sanitized == existingVal {
		return "", false
	}
	if strings.TrimSpace(incomingVal) != sanitized {
		return "", false
	}
	return existingVal, true
}

func incomingHasFreshURL(existing, incoming map[string]string, key string) bool {
	inVal, ok := lookupSinkConfigEntry(incoming, key)
	if !ok {
		return false
	}
	trimmed := strings.TrimSpace(inVal)
	if trimmed == "" || isMaskedLike(trimmed) {
		return false
	}
	if _, restored := sanitizedExistingURL(existing, key, trimmed); restored {
		return false
	}
	return true
}

func normalizeSinkDestinationValue(key, raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	switch strings.ToLower(key) {
	case "url", "endpoint", "dce_endpoint":
		u, err := url.Parse(value)
		if err != nil || u.Host == "" {
			return strings.ToLower(value)
		}
		return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.EscapedPath() + "?" + u.RawQuery
	case "host":
		return strings.ToLower(normalizeSyslogHost(value))
	default:
		return value
	}
}

func sinkDestination(kind models.SIEMSinkKind, cfg map[string]string) string {
	if cfg == nil {
		return ""
	}
	var b strings.Builder
	if kind == models.SIEMSinkSyslogCEF {
		host := strings.ToLower(normalizeSyslogHost(lookupSinkConfigValue(cfg, "host")))
		port := strings.TrimSpace(lookupSinkConfigValue(cfg, "port"))
		if host != "" && port == "" {
			port = defaultSyslogPort
		}
		b.WriteString("syslog://")
		b.WriteString(host)
		b.WriteByte(':')
		b.WriteString(port)
		b.WriteByte('&')
	}
	for _, key := range sinkDestinationKeys {
		if kind == models.SIEMSinkSyslogCEF && (key == "host" || key == "port") {
			continue
		}
		value := normalizeSinkDestinationValue(key, lookupSinkConfigValue(cfg, key))
		if value == "" {
			continue
		}
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(value)
		b.WriteByte('&')
	}
	return b.String()
}

func isMaskedLike(v string) bool {
	return v == secret.Masked || strings.HasPrefix(v, secret.MaskedPrefix)
}

func SinkDestinationHash(kind models.SIEMSinkKind, cfg map[string]string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("vulnfrog.siem_destination.v1\x00"))
	_, _ = h.Write([]byte(string(kind)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(sinkDestination(kind, cfg)))
	return hex.EncodeToString(h.Sum(nil))
}

func MergeSinkConfig(kind models.SIEMSinkKind, existing, incoming map[string]string) (map[string]string, error) {
	if incoming == nil {
		return copyStringMap(existing), nil
	}
	out := copyStringMap(existing)
	if out == nil {
		out = make(map[string]string, len(incoming))
	}
	prospective := copyStringMap(existing)
	if prospective == nil {
		prospective = make(map[string]string, len(incoming))
	}
	for k, v := range incoming {
		if existingURL, ok := sanitizedExistingURL(existing, k, v); ok {
			prospective[k] = existingURL
			continue
		}
		prospective[k] = v
	}
	existingDest := sinkDestination(kind, existing)
	destChanged := sinkDestination(kind, prospective) != existingDest
	if destChanged {
		for k := range out {
			if isSinkSensitiveKey(k) {
				delete(out, k)
				continue
			}
			if isSinkURLKey(k) && urlHasCredentialMaterial(out[k]) {
				if !incomingHasFreshURL(existing, incoming, k) {
					return nil, errors.New("sink destination changed; stored url credentials were discarded, provide fresh url")
				}
				delete(out, k)
			}
		}
	}
	for k, v := range incoming {
		if isSinkSensitiveKey(k) {
			if isMaskedLike(v) || secret.IsMasked(v, existing[k], 8) {
				if destChanged {
					return nil, errors.New("sink destination changed; stored credentials were discarded, provide fresh credentials")
				}
				if strings.TrimSpace(existing[k]) == "" {
					return nil, fmt.Errorf("sink config %s contains an unresolved masked credential", k)
				}
				out[k] = existing[k]
				continue
			}
			out[k] = v
			continue
		}
		if existingURL, ok := sanitizedExistingURL(existing, k, v); ok {
			if destChanged {
				return nil, errors.New("sink destination changed; stored url credentials were discarded, provide fresh url")
			}
			out[k] = existingURL
			continue
		}
		if isSinkURLKey(k) && isMaskedLike(v) {
			return nil, fmt.Errorf("sink config %s contains an unresolved masked credential", k)
		}
		out[k] = v
	}
	if err := ValidateSinkConfig(kind, out); err != nil {
		return nil, err
	}
	return out, nil
}

func copyStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func plaintextAddrAllowed(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if netutil.IsBlockedMetadataAddr(addr) {
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate() || netutil.IsULA(addr)
}

func plaintextRemoteAllowed(remote net.Addr) bool {
	if remote == nil {
		return false
	}
	var raw string
	switch typed := remote.(type) {
	case *net.TCPAddr:
		if typed.IP == nil {
			return false
		}
		ip, ok := netip.AddrFromSlice(typed.IP)
		return ok && plaintextAddrAllowed(ip)
	default:
		host, _, err := net.SplitHostPort(remote.String())
		if err != nil {
			raw = remote.String()
		} else {
			raw = host
		}
		ip, ok := netutil.ParseAddr(raw)
		return ok && plaintextAddrAllowed(ip)
	}
}

func ensurePrivateHostResolution(ctx context.Context, host string) error {
	host = normalizeSyslogHost(host)
	if host == "" {
		return errors.New("target host is empty")
	}
	if ip, ok := netutil.ParseAddr(host); ok {
		if !plaintextAddrAllowed(ip) {
			return errors.New("insecure plaintext target must be a loopback or private address")
		}
		return nil
	}
	resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return err
	}
	if len(resolved) == 0 {
		return errors.New("target host did not resolve")
	}
	for _, entry := range resolved {
		ip, ok := netip.AddrFromSlice(entry.IP)
		if !ok || !plaintextAddrAllowed(ip.Unmap()) {
			return errors.New("insecure plaintext target must resolve only to loopback or private addresses")
		}
	}
	return nil
}

func wrapPrivateDial(base func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, errors.New("invalid dial address")
		}
		if err := ensurePrivateHostResolution(ctx, host); err != nil {
			return nil, err
		}
		conn, err := base(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if !plaintextRemoteAllowed(conn.RemoteAddr()) {
			_ = conn.Close()
			return nil, errors.New("insecure plaintext target resolved to a public address")
		}
		return conn, nil
	}
}

func sinkHTTPClient(allowPlaintext bool) *http.Client {
	policy := netutil.DefaultWebhookEgressPolicy()
	client := policy.Client(sinkHTTPTimeout, clientTLSConfig())
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if allowPlaintext {
		if tr, ok := client.Transport.(*http.Transport); ok {
			cloned := tr.Clone()
			baseDial := cloned.DialContext
			cloned.DialContext = wrapPrivateDial(baseDial)
			client.Transport = cloned
		}
	}
	return client
}

func credentialFromConfig(cfg map[string]string, keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(cfg[key]); v != "" {
			return v
		}
	}
	return ""
}

func signedSentinelHeaders(cfg map[string]string, body []byte) (http.Header, error) {
	sharedKey := strings.TrimSpace(cfg["shared_key"])
	workspaceID := strings.TrimSpace(firstNonEmpty(cfg["workspace_id"], cfg["workspace"]))
	keyBytes, err := base64.StdEncoding.DecodeString(sharedKey)
	if err != nil || len(keyBytes) == 0 {
		return nil, errors.New("sentinel shared_key must be valid base64")
	}
	if err := secret.ValidateHMACSecret("sentinel shared_key", string(keyBytes)); err != nil {
		return nil, err
	}
	date := time.Now().UTC().Format(http.TimeFormat)
	stringToSign := "POST\n" + strconv.Itoa(len(body)) + "\napplication/json\nx-ms-date:" + date + "\n/api/logs"
	mac := hmac.New(sha256.New, keyBytes)
	_, _ = mac.Write([]byte(stringToSign))
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	headers := http.Header{}
	headers.Set("x-ms-date", date)
	headers.Set("Authorization", "SharedKey "+workspaceID+":"+signature)
	return headers, nil
}

func buildSinkHTTPRequest(ctx context.Context, kind models.SIEMSinkKind, cfg map[string]string, u *url.URL, raw []byte, ev Event) (*http.Request, error) {
	endpoint := *u
	method := http.MethodPost
	headers := http.Header{}
	var body []byte
	switch kind {
	case models.SIEMSinkSplunkHEC:
		payload := struct {
			Event      json.RawMessage `json:"event"`
			Source     string          `json:"source,omitempty"`
			Sourcetype string          `json:"sourcetype,omitempty"`
			Index      string          `json:"index,omitempty"`
			Time       float64         `json:"time,omitempty"`
		}{
			Event:      json.RawMessage(raw),
			Source:     firstNonEmpty(cfg["source"], "vulnfrog"),
			Sourcetype: firstNonEmpty(cfg["sourcetype"], "_json"),
			Index:      cfg["index"],
		}
		if ev.Time > 0 {
			payload.Time = float64(ev.Time) / 1000
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = encoded
		if token := credentialFromConfig(cfg, "token", "hec_token", "api_key"); token != "" {
			headers.Set("Authorization", "Splunk "+token)
		}
	case models.SIEMSinkSentinel:
		body = append(append([]byte("["), raw...), ']')
		if strings.TrimSpace(cfg["shared_key"]) != "" {
			signed, err := signedSentinelHeaders(cfg, body)
			if err != nil {
				return nil, err
			}
			for k, vals := range signed {
				for _, v := range vals {
					headers.Set(k, v)
				}
			}
		} else if token := credentialFromConfig(cfg, "token", "bearer_token", "api_key"); token != "" {
			headers.Set("Authorization", "Bearer "+token)
		}
		headers.Set("Log-Type", firstNonEmpty(cfg["log_type"], "VulnfrogOCSF"))
	case models.SIEMSinkGoogleSecOps:
		body = raw
		if token := credentialFromConfig(cfg, "token", "access_token", "bearer_token", "api_key"); token != "" {
			headers.Set("Authorization", "Bearer "+token)
		}
	case models.SIEMSinkDatadog:
		body = append(append([]byte("["), raw...), ']')
		if apiKey := credentialFromConfig(cfg, "api_key", "dd_api_key", "token"); apiKey != "" {
			headers.Set("DD-API-KEY", apiKey)
		}
		if appKey := credentialFromConfig(cfg, "app_key", "application_key"); appKey != "" {
			headers.Set("DD-APPLICATION-KEY", appKey)
		}
	case models.SIEMSinkElastic:
		body = raw
		if apiKey := strings.TrimSpace(cfg["api_key"]); apiKey != "" {
			headers.Set("Authorization", "ApiKey "+apiKey)
		} else if token := credentialFromConfig(cfg, "token", "bearer_token"); token != "" {
			headers.Set("Authorization", "Bearer "+token)
		}
		if index := strings.TrimSpace(cfg["index"]); index != "" && (endpoint.Path == "" || endpoint.Path == "/") {
			endpoint.Path = "/" + url.PathEscape(index) + "/_doc"
		}
	default:
		return nil, fmt.Errorf("unsupported siem sink kind %q", kind)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("failed to build sink request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", sinkUserAgent+"/"+firstNonEmpty(version.Version, "0.0.0"))
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Set(k, v)
		}
	}
	return req, nil
}

func deliverHTTPSink(ctx context.Context, sink models.SIEMExportSink, u *url.URL, ev Event, raw []byte) error {
	allowPlaintext := strings.EqualFold(strings.ToLower(strings.TrimSpace(u.Scheme)), "http")
	client := sinkHTTPClient(allowPlaintext)
	req, err := buildSinkHTTPRequest(ctx, sink.Kind, sink.Config, u, raw, ev)
	if err != nil {
		return truncatedError(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return truncatedError(netutil.RedactURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		limited, _ := io.ReadAll(io.LimitReader(resp.Body, sinkMaxErrorBody))
		if len(limited) > 0 {
			return truncatedError(fmt.Errorf("sink %s returned status %d: %s", sink.Kind, resp.StatusCode, strings.TrimSpace(string(limited))))
		}
		return truncatedError(fmt.Errorf("sink %s returned status %d", sink.Kind, resp.StatusCode))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, sinkMaxResponse))
	return nil
}

func deliverRawEvent(ctx context.Context, sink models.SIEMExportSink, raw []byte) error {
	if len(raw) == 0 {
		return errors.New("event payload is empty")
	}
	if err := ValidateSinkConfig(sink.Kind, sink.Config); err != nil {
		return truncatedError(err)
	}
	if secret.HasUnresolved(sink.Config, isSinkSensitiveKey) {
		return errors.New("sink config contains unresolved masked credentials")
	}
	var ev Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		return errors.New("event payload is not valid json")
	}
	if err := ValidateEvent(ev); err != nil {
		return truncatedError(err)
	}
	switch sink.Kind {
	case models.SIEMSinkSyslogCEF:
		frame, err := FormatSyslogCEF(ev, sink.Config)
		if err != nil {
			return truncatedError(err)
		}
		if err := deliverSyslogCEF(ctx, sink.Config, frame); err != nil {
			return truncatedError(err)
		}
		return nil
	default:
		u, err := validatedSinkURL(sink.Config)
		if err != nil {
			return truncatedError(err)
		}
		return deliverHTTPSink(ctx, sink, u, ev, raw)
	}
}

func DeliverEvent(ctx context.Context, sink models.SIEMExportSink, ev Event) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if !sink.Enabled {
		return errors.New("sink is disabled")
	}
	raw, err := MarshalDeterministic(ev)
	if err != nil {
		return err
	}
	return deliverRawEvent(ctx, sink, raw)
}

func dedupeKey(workspaceID, sinkID, destHash string, raw []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("vulnfrog.siem_export.v2\x00"))
	_, _ = h.Write([]byte(workspaceID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(sinkID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(destHash))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(raw)
	return "siem_export:" + hex.EncodeToString(h.Sum(nil))
}

func severityIDForMinSeverity(sev models.Severity) int {
	switch sev {
	case models.SeverityInfo:
		return severityIDInformational
	case models.SeverityLow:
		return severityIDLow
	case models.SeverityMedium:
		return severityIDMedium
	case models.SeverityHigh:
		return severityIDHigh
	case models.SeverityCritical:
		return severityIDCritical
	default:
		return 0
	}
}

func eventTypeTokens(ev Event) map[string]struct{} {
	tokens := map[string]struct{}{}
	add := func(raw string) {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v != "" {
			tokens[v] = struct{}{}
		}
	}
	add(strconv.Itoa(ev.ClassUID))
	add(classNames[ev.ClassUID])
	add(strings.ReplaceAll(classNames[ev.ClassUID], " ", "_"))
	switch ev.ClassUID {
	case ClassUIDSecurityFinding:
		add("finding")
		add("security_finding")
		add("security finding")
	case ClassUIDVulnerabilityFinding:
		add("finding")
		add("vulnerability")
		add("vulnerability_finding")
		add("vulnerability finding")
		add("cve")
	case ClassUIDComplianceFinding:
		add("compliance")
		add("compliance_finding")
		add("compliance finding")
		add("control")
	case ClassUIDDetectionFinding:
		add("runtime")
		add("runtime_event")
		add("detection")
		add("detection_finding")
		add("detection finding")
	case ClassUIDIncidentFinding:
		add("case")
		add("incident")
		add("incident_finding")
		add("incident finding")
		add("case_alert")
	}
	return tokens
}

func eventMatchesTypes(tokens map[string]struct{}, configured []string) bool {
	if len(configured) == 0 {
		return true
	}
	for _, raw := range configured {
		cfg := strings.ToLower(strings.TrimSpace(raw))
		if cfg == "" {
			continue
		}
		if cfg == "*" {
			return true
		}
		if _, ok := tokens[cfg]; ok {
			return true
		}
	}
	return false
}
