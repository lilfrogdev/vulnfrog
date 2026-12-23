package netutil

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type EgressPolicy struct {
	AllowLoopback   bool
	AllowPrivate    bool
	FollowRedirects bool
	ProxyFromEnv    bool
}

var (
	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	dialRaw = func(ctx context.Context, dialer *net.Dialer, network, target string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, target)
	}
)

// DefaultWebhookEgressPolicy allows loopback/LAN targets but blocks metadata egress.
func DefaultWebhookEgressPolicy() EgressPolicy {
	return EgressPolicy{
		AllowLoopback:   true,
		AllowPrivate:    true,
		FollowRedirects: false,
		ProxyFromEnv:    false,
	}
}

func StrictPublicEgressPolicy() EgressPolicy {
	return EgressPolicy{
		AllowLoopback:   false,
		AllowPrivate:    false,
		FollowRedirects: false,
		ProxyFromEnv:    false,
	}
}

func (p EgressPolicy) IsBlockedAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if IsBlockedMetadataAddr(addr) {
		return true
	}
	if IsNAT64(addr) {
		if !p.AllowPrivate {
			return true
		}
		raw := addr.As16()
		return p.IsBlockedAddr(netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]}))
	}
	if addr.IsLoopback() {
		return !p.AllowLoopback
	}
	if !p.AllowPrivate && (addr.IsPrivate() || IsULA(addr) || IsCGNAT(addr)) {
		return true
	}
	return false
}

func (p EgressPolicy) ValidateURL(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("netutil: url is required")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x1f || raw[i] == 0x7f {
			return nil, errors.New("netutil: url must not contain control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("netutil: invalid url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("netutil: url scheme must be http or https")
	}
	if u.User != nil {
		return nil, errors.New("netutil: url must not contain userinfo")
	}
	host := u.Hostname()
	if strings.TrimSpace(host) == "" {
		return nil, errors.New("netutil: url must have a host")
	}
	if IsBlockedMetadataHost(host) {
		return nil, fmt.Errorf("netutil: url host %q is not allowed", host)
	}
	if addr, ok := ParseAddr(host); ok && p.IsBlockedAddr(addr) {
		return nil, fmt.Errorf("netutil: url host %q is not allowed", host)
	}
	return u, nil
}

// DialContext resolves and pins the target IP so DNS rebinding cannot bypass the policy.
func (p EgressPolicy) DialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("netutil: invalid dial address %q", addr)
		}
		if IsBlockedMetadataHost(host) {
			return nil, fmt.Errorf("netutil: host %q is not allowed", host)
		}
		if ip, ok := ParseAddr(host); ok {
			if p.IsBlockedAddr(ip) {
				return nil, fmt.Errorf("netutil: address %q is not allowed", ip)
			}
			return p.dialPinned(ctx, dialer, network, net.JoinHostPort(ip.String(), port))
		}

		resolved, err := lookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf("netutil: could not resolve %q", host)
		}
		candidates := make([]netip.Addr, 0, len(resolved))
		for _, entry := range resolved {
			ip, ok := netip.AddrFromSlice(entry.IP)
			if !ok {
				return nil, fmt.Errorf("netutil: could not resolve %q", host)
			}
			ip = ip.Unmap()
			if p.IsBlockedAddr(ip) {
				return nil, fmt.Errorf("netutil: host %q resolves to blocked address %q", host, ip)
			}
			candidates = append(candidates, ip)
		}

		var overallDeadline time.Time
		if deadline, ok := ctx.Deadline(); ok {
			overallDeadline = deadline
		}
		if dialer.Timeout > 0 {
			timeoutDeadline := time.Now().Add(dialer.Timeout)
			if overallDeadline.IsZero() || timeoutDeadline.Before(overallDeadline) {
				overallDeadline = timeoutDeadline
			}
		}

		var lastErr error
		for i, ip := range candidates {
			if ctx.Err() != nil {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, ctx.Err()
			}
			remaining := len(candidates) - i
			attemptCtx := ctx
			attemptDialer := dialer
			cancel := func() {}
			if !overallDeadline.IsZero() {
				avail := time.Until(overallDeadline)
				if avail <= 0 {
					if lastErr != nil {
						break
					}
					return nil, context.DeadlineExceeded
				}
				attemptDeadline := overallDeadline
				if remaining > 1 {
					perAddr := avail / time.Duration(remaining)
					if perAddr < time.Millisecond {
						perAddr = time.Millisecond
					}
					attemptDeadline = time.Now().Add(perAddr)
					if attemptDeadline.After(overallDeadline) {
						attemptDeadline = overallDeadline
					}
				}
				attemptCtx, cancel = context.WithDeadline(ctx, attemptDeadline)
				copied := *dialer
				copied.Timeout = 0
				attemptDialer = &copied
			}
			conn, err := p.dialPinned(attemptCtx, attemptDialer, network, net.JoinHostPort(ip.String(), port))
			cancel()
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func (p EgressPolicy) dialPinned(ctx context.Context, dialer *net.Dialer, network, target string) (net.Conn, error) {
	conn, err := dialRaw(ctx, dialer, network, target)
	if err != nil {
		return nil, err
	}
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		ip, valid := netip.AddrFromSlice(tcp.IP)
		if !valid || p.IsBlockedAddr(ip.Unmap()) {
			_ = conn.Close()
			return nil, fmt.Errorf("netutil: resolved address %q is not allowed", tcp.IP)
		}
	}
	return conn, nil
}

func (p EgressPolicy) Transport(tlsCfg *tls.Config) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if p.ProxyFromEnv {
		transport.Proxy = http.ProxyFromEnvironment
	}
	if tlsCfg == nil {
		tlsCfg = ClientTLSConfig()
	} else {
		tlsCfg = tlsCfg.Clone()
	}
	transport.TLSClientConfig = tlsCfg
	transport.DialContext = p.DialContext(&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second})
	return transport
}

func (p EgressPolicy) Client(timeout time.Duration, tlsCfg *tls.Config) *http.Client {
	client := &http.Client{Timeout: timeout, Transport: p.Transport(tlsCfg)}
	if !p.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		return client
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("netutil: stopped after 5 redirects")
		}
		if _, err := p.ValidateURL(req.URL.String()); err != nil {
			return err
		}
		return nil
	}
	return client
}

// RedactURLError strips userinfo, path, and query tokens from *url.Error values.
func RedactURLError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return err
	}
	return &url.Error{
		Op:  urlErr.Op,
		URL: redactURLString(urlErr.URL),
		Err: RedactURLError(urlErr.Err),
	}
}

func redactURLString(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
