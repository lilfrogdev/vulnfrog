package netutil

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidateURL(t *testing.T) {
	policy := DefaultWebhookEgressPolicy()
	ok := []string{
		"http://localhost:8080/hooks/wake",
		"https://example.com/hook?x=1",
		"http://10.0.0.5:9000/hook",
		"http://[::1]:8080/",
	}
	for _, raw := range ok {
		if _, err := policy.ValidateURL(raw); err != nil {
			t.Errorf("ValidateURL(%q) = %v, want nil", raw, err)
		}
	}

	rejected := map[string]string{
		"":                                     "empty",
		"http://169.254.169.254/latest/meta":   "metadata ip",
		"http://[::ffff:169.254.169.254]/":     "mapped metadata ip",
		"http://100.100.100.200/":              "alibaba metadata",
		"http://[fd00:ec2::254%25eth0]/":       "zone metadata",
		"http://[64:ff9b::a9fe:a9fe]/":         "nat64 metadata",
		"http://metadata.google.internal/":     "metadata host",
		"http://user:pass@example.com/":        "userinfo",
		"ftp://example.com/":                   "scheme",
		"file:///etc/passwd":                   "file scheme",
		"http://example.com/\x00":              "control char",
		"http://example.com/\r\nInjected: yes": "crlf",
		"http:///nohost":                       "empty host",
		"http://":                              "no host",
	}
	for raw, reason := range rejected {
		if _, err := policy.ValidateURL(raw); err == nil {
			t.Errorf("ValidateURL(%q) = nil error, want rejection (%s)", raw, reason)
		}
	}
}

func TestEgressPolicyIsBlockedAddr(t *testing.T) {
	strict := StrictPublicEgressPolicy()
	webhook := DefaultWebhookEgressPolicy()

	cases := map[string]struct {
		strict  bool
		webhook bool
	}{
		"8.8.8.8":                {false, false},
		"1.1.1.1":                {false, false},
		"127.0.0.1":              {true, false},
		"::1":                    {true, false},
		"::ffff:127.0.0.1":       {true, false},
		"10.0.0.1":               {true, false},
		"172.16.0.1":             {true, false},
		"192.168.1.1":            {true, false},
		"fd00::1":                {true, false},
		"100.64.0.1":             {true, false},
		"169.254.169.254":        {true, true},
		"::ffff:169.254.169.254": {true, true},
		"0.0.0.0":                {true, true},
		"::":                     {true, true},
		"224.0.0.1":              {true, true},
		"ff02::1":                {true, true},
		"255.255.255.255":        {true, true},
		"64:ff9b::a00:1":         {true, false},
		"64:ff9b::808:808":       {true, false},
		"64:ff9b::a9fe:a9fe":     {true, true},
	}
	for raw, want := range cases {
		addr := netip.MustParseAddr(raw)
		if got := strict.IsBlockedAddr(addr); got != want.strict {
			t.Errorf("strict.IsBlockedAddr(%q) = %v, want %v", raw, got, want.strict)
		}
		if got := webhook.IsBlockedAddr(addr); got != want.webhook {
			t.Errorf("webhook.IsBlockedAddr(%q) = %v, want %v", raw, got, want.webhook)
		}
	}

	if !strict.IsBlockedAddr(netip.Addr{}) {
		t.Error("invalid address must be blocked")
	}
}

func TestClientRedirects(t *testing.T) {
	var targetHit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			targetHit = true
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	client := DefaultWebhookEgressPolicy().Client(2*time.Second, nil)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want %d (redirect must not be followed)", resp.StatusCode, http.StatusFound)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if targetHit {
		t.Error("redirect target was followed")
	}
}

func TestFollowRedirectsRevalidatesTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	policy := DefaultWebhookEgressPolicy()
	policy.FollowRedirects = true
	client := policy.Client(2*time.Second, nil)
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("redirect to metadata endpoint was followed")
	}
}

func TestStrictPublicBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	client := StrictPublicEgressPolicy().Client(2*time.Second, nil)
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("strict policy allowed a loopback server")
	}
}

func TestDefaultWebhookAllowsLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	client := DefaultWebhookEgressPolicy().Client(2*time.Second, nil)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("status = %d body = %q", resp.StatusCode, body)
	}
}

func TestDialContextBlocksMetadata(t *testing.T) {
	dial := DefaultWebhookEgressPolicy().DialContext(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for _, addr := range []string{"169.254.169.254:80", "metadata.google.internal:80", "100.100.100.200:80"} {
		if _, err := dial(ctx, "tcp", addr); err == nil {
			t.Errorf("DialContext(%q) = nil error, want blocked", addr)
		}
	}
}

func TestTransportPreservesDefaults(t *testing.T) {
	defaults := http.DefaultTransport.(*http.Transport)

	transport := DefaultWebhookEgressPolicy().Transport(nil)
	if transport.Proxy != nil {
		t.Error("Proxy must be nil when ProxyFromEnv is false")
	}
	if transport.TLSClientConfig == nil {
		t.Error("TLSClientConfig must default to ClientTLSConfig")
	}
	if transport.DialContext == nil {
		t.Error("DialContext must be set")
	}
	if transport.ResponseHeaderTimeout != defaults.ResponseHeaderTimeout {
		t.Errorf("ResponseHeaderTimeout = %v, want %v", transport.ResponseHeaderTimeout, defaults.ResponseHeaderTimeout)
	}
	if transport.TLSHandshakeTimeout != defaults.TLSHandshakeTimeout {
		t.Errorf("TLSHandshakeTimeout = %v, want %v", transport.TLSHandshakeTimeout, defaults.TLSHandshakeTimeout)
	}

	env := DefaultWebhookEgressPolicy()
	env.ProxyFromEnv = true
	if env.Transport(nil).Proxy == nil {
		t.Error("Proxy must be set when ProxyFromEnv is true")
	}

	provided := ClientTLSConfig()
	provided.ServerName = "example.com"
	transport = DefaultWebhookEgressPolicy().Transport(provided)
	if transport.TLSClientConfig == provided {
		t.Error("caller TLS config must be cloned, not aliased")
	}
	if transport.TLSClientConfig.ServerName != "example.com" {
		t.Error("caller TLS config settings must be preserved")
	}
}

func TestRedactURLError(t *testing.T) {
	inner := errors.New("dial failed")
	err := &url.Error{
		Op:  "Post",
		URL: "https://user:pass@example.com/hook?token=sekret&sig=abc123",
		Err: inner,
	}
	redacted := RedactURLError(err)
	msg := redacted.Error()
	for _, leak := range []string{"sekret", "abc123", "user", "pass", "token="} {
		if strings.Contains(msg, leak) {
			t.Errorf("redacted error leaks %q: %s", leak, msg)
		}
	}
	if !strings.Contains(msg, "example.com") {
		t.Errorf("redacted error lost host: %s", msg)
	}

	if passthrough := RedactURLError(inner); passthrough != inner {
		t.Error("non-URL errors must pass through unchanged")
	}
	if RedactURLError(nil) != nil {
		t.Error("nil error must stay nil")
	}

	nested := &url.Error{Op: "Get", URL: "https://x.example/?key=supersecret", Err: &url.Error{Op: "dial", URL: "https://y.example/?key=supersecret", Err: inner}}
	if msg := RedactURLError(nested).Error(); strings.Contains(msg, "supersecret") {
		t.Errorf("nested url error leaked secret: %s", msg)
	}
}
