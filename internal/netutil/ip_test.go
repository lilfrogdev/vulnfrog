package netutil

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestParseAddr(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"  [::1]  ", "::1", true},
		{"fe80::1%eth0", "fe80::1", true},
		{"[fd00:ec2::254%25eth0]", "fd00:ec2::254", true},
		{"::ffff:127.0.0.1", "127.0.0.1", true},
		{"10.0.0.1", "10.0.0.1", true},
		{"", "", false},
		{"not-an-ip", "", false},
		{"[]", "", false},
	}
	for _, tc := range cases {
		addr, ok := ParseAddr(tc.raw)
		if ok != tc.ok {
			t.Fatalf("ParseAddr(%q) ok = %v, want %v", tc.raw, ok, tc.ok)
		}
		if ok && addr.String() != tc.want {
			t.Errorf("ParseAddr(%q) = %q, want %q", tc.raw, addr, tc.want)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	public := []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "100.128.0.1", "64:ff9b::8.8.8.8"}
	for _, raw := range public {
		if !IsPublicIP(raw) {
			t.Errorf("IsPublicIP(%q) = false, want true", raw)
		}
	}
	blocked := []string{
		"", "not-an-ip",
		"127.0.0.1", "::1", "::ffff:127.0.0.1",
		"10.0.0.5", "172.16.0.1", "192.168.1.1", "::ffff:10.0.0.1",
		"100.64.0.1", "100.127.255.254",
		"169.254.1.1", "fe80::1",
		"224.0.0.1", "ff02::1",
		"0.0.0.0", "::", "255.255.255.255",
		"fc00::1", "fd12:3456::1",
		"64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1",
	}
	for _, raw := range blocked {
		if IsPublicIP(raw) {
			t.Errorf("IsPublicIP(%q) = true, want false", raw)
		}
	}
}

func TestIsBlockedMetadataAddr(t *testing.T) {
	blocked := []string{
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"169.254.170.2",
		"100.100.100.200",
		"192.0.0.192",
		"168.63.129.16",
		"fd00:ec2::254",
		"fd00:ec2::254%eth0",
		"fd20:ce::254",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"ff02::1",
		"ff01::1",
		"255.255.255.255",
		"fe80::1",
		"::ffff:0.0.0.0",
	}
	for _, raw := range blocked {
		addr, ok := ParseAddr(raw)
		if !ok && raw != "::ffff:0.0.0.0" {
			t.Fatalf("ParseAddr(%q) failed", raw)
		}
		if !IsBlockedMetadataAddr(addr) {
			t.Errorf("IsBlockedMetadataAddr(%q) = false, want true", raw)
		}
	}
	if !IsBlockedMetadataAddr(netip.Addr{}) {
		t.Error("invalid addr must be blocked")
	}
	for _, raw := range []string{"8.8.8.8", "1.1.1.1", "2001:db8::1", "10.0.0.1"} {
		addr := netip.MustParseAddr(raw)
		if IsBlockedMetadataAddr(addr) {
			t.Errorf("IsBlockedMetadataAddr(%q) = true, want false", raw)
		}
	}
}

func TestIsBlockedMetadataHost(t *testing.T) {
	blocked := []string{
		"metadata.google.internal",
		"METADATA.GOOGLE.INTERNAL",
		"metadata.google.internal.",
		"sub.metadata.goog",
		"metadata.tencentyun.com",
		"instance-data",
		"metadata",
		"[::ffff:169.254.169.254]",
		"169.254.169.254",
		"fd00:ec2::254%eth0",
		"[fd00:ec2::254%25eth0]",
		"localhost.metadata",
	}
	for _, host := range blocked {
		if !IsBlockedMetadataHost(host) {
			t.Errorf("IsBlockedMetadataHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"", "example.com", "metadata.example.com", "notmetadata", "8.8.8.8"} {
		if IsBlockedMetadataHost(host) {
			t.Errorf("IsBlockedMetadataHost(%q) = true, want false", host)
		}
	}
}

func TestClassifyIP(t *testing.T) {
	cases := []struct {
		raw  string
		zone Scope
		ip   string
		cidr string
	}{
		{"100.64.0.5", ScopeMesh, "100.64.0.5", "100.64.0.0/10"},
		{"172.17.0.1", ScopeDocker, "172.17.0.1", ""},
		{"172.20.1.5", ScopeLAN, "172.20.1.5", "172.20.1.0/24"},
		{"10.1.2.3", ScopeLAN, "10.1.2.3", "10.1.2.0/24"},
		{"192.168.0.9", ScopeLAN, "192.168.0.9", "192.168.0.0/24"},
		{"fd12:3456:789a:1::5", ScopeLAN, "fd12:3456:789a:1::5", "fd12:3456:789a:1::/64"},
		{"8.8.8.8", ScopePublic, "8.8.8.8", ""},
		{"2001:db8::1", ScopePublic, "2001:db8::1", ""},
		{"::ffff:10.0.1.5", ScopeLAN, "10.0.1.5", "10.0.1.0/24"},
		{"127.0.0.1", ScopeLoopback, "127.0.0.1", ""},
		{"fe80::1", ScopeLoopback, "fe80::1", ""},
		{"0.0.0.0", ScopeUnknown, "0.0.0.0", ""},
		{"255.255.255.255", ScopeUnknown, "255.255.255.255", ""},
		{"224.0.0.1", ScopeUnknown, "224.0.0.1", ""},
		{"", ScopeUnknown, "", ""},
		{" not-an-ip ", ScopeUnknown, "not-an-ip", ""},
		{"[::1]", ScopeUnknown, "[::1]", ""},
	}
	for _, tc := range cases {
		zone, ip, cidr := ClassifyIP(tc.raw)
		if zone != tc.zone {
			t.Errorf("ClassifyIP(%q) zone = %v, want %v", tc.raw, zone, tc.zone)
		}
		if ip != tc.ip {
			t.Errorf("ClassifyIP(%q) canonical = %q, want %q", tc.raw, ip, tc.ip)
		}
		if cidr != tc.cidr {
			t.Errorf("ClassifyIP(%q) cidr = %q, want %q", tc.raw, cidr, tc.cidr)
		}
	}
}

func TestIsPublicBind(t *testing.T) {
	cases := map[string]bool{
		"0.0.0.0": true, "*": true, "::": true, "[::]": true, "0:0:0:0:0:0:0:0": true,
		"0::": true, "::0": true, "0:0::": true,
		"203.0.113.10": true, "2001:db8::1": true, "100.128.0.1": true,
		"127.0.0.1": false, "127.0.0.53%lo": false, "::1": false, "localhost": false,
		"fe80::1": false, "100.64.0.1": false, "fd7a:115c:a1e0::ad28:a302": false,
		"": false, "not-an-ip": false,
	}
	for addr, want := range cases {
		if got := IsPublicBind(addr); got != want {
			t.Errorf("IsPublicBind(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"localhost": true, "LOCALHOST": true, " 127.0.0.1 ": true, "[::1]": true,
		"::ffff:127.0.0.1": true, "10.0.0.1": false, "": false, "example.com": false,
	}
	for host, want := range cases {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestParseTrustedProxies(t *testing.T) {
	prefixes, err := ParseTrustedProxies([]string{"loopback", "10.0.0.0/8", "192.168.1.5", "  "})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.1.5/32"),
	}
	if len(prefixes) != len(want) {
		t.Fatalf("got %d prefixes, want %d: %v", len(prefixes), len(want), prefixes)
	}
	for i := range want {
		if prefixes[i] != want[i] {
			t.Errorf("prefix[%d] = %v, want %v", i, prefixes[i], want[i])
		}
	}

	priv, err := ParseTrustedProxies([]string{"private"})
	if err != nil || len(priv) == 0 {
		t.Fatalf("private keyword: %v %v", priv, err)
	}
	if !prefixContains(priv, netip.MustParseAddr("172.16.4.4")) || !prefixContains(priv, netip.MustParseAddr("fd00::1")) {
		t.Error("private keyword must cover RFC1918 and ULA space")
	}

	if got, err := ParseTrustedProxies(nil); err != nil || got != nil {
		t.Errorf("ParseTrustedProxies(nil) = %v, %v", got, err)
	}
	for _, bad := range []string{
		"nonsense", "10.0.0.0/33", "1.2.3.4/abc",
		"[10.0.0.1", "10.0.0.1]", "[::1]",
		"10.0.0.1%eth0", "fe80::1%eth0",
		"10.0.0.0/8%eth0", "fe80::/10%eth0",
	} {
		if _, err := ParseTrustedProxies([]string{bad}); err == nil {
			t.Errorf("ParseTrustedProxies(%q) = nil error, want error", bad)
		}
	}
	mapped, err := ParseTrustedProxies([]string{"::ffff:10.0.0.1"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies mapped ipv6: %v", err)
	}
	if len(mapped) != 1 || mapped[0] != netip.MustParsePrefix("10.0.0.1/32") {
		t.Errorf("mapped prefixes = %v, want [10.0.0.1/32]", mapped)
	}
}

func TestParseTrustedProxiesIPv4MappedNormalization(t *testing.T) {
	prefixes, err := ParseTrustedProxies([]string{"::ffff:10.0.0.0/104", "::ffff:192.168.1.5/128"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.1.5/32"),
	}
	if len(prefixes) != len(want) {
		t.Fatalf("got %d prefixes, want %d: %v", len(prefixes), len(want), prefixes)
	}
	for i := range want {
		if prefixes[i] != want[i] {
			t.Errorf("prefix[%d] = %v, want %v", i, prefixes[i], want[i])
		}
	}

	cases := []struct {
		name   string
		remote string
		wantIP string
	}{
		{"ipv4 subnet peer", "10.0.0.7:443", "203.0.113.9"},
		{"mapped subnet peer", "[::ffff:10.0.0.7]:443", "203.0.113.9"},
		{"ipv4 exact peer", "192.168.1.5:443", "203.0.113.9"},
		{"mapped exact peer", "[::ffff:192.168.1.5]:443", "203.0.113.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{
				RemoteAddr: tc.remote,
				Header:     http.Header{"X-Forwarded-For": {"203.0.113.9"}},
			}
			if !IsTrustedProxy(r, prefixes) {
				t.Fatalf("IsTrustedProxy(%q) = false, want true", tc.remote)
			}
			if got := ClientIP(r, prefixes); got != tc.wantIP {
				t.Fatalf("ClientIP(%q) = %q, want %q", tc.remote, got, tc.wantIP)
			}
		})
	}
}

func TestIsTrustedProxy(t *testing.T) {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}
	cases := []struct {
		name    string
		req     *http.Request
		proxies []netip.Prefix
		want    bool
	}{
		{"nil request", nil, prefixes, false},
		{"empty trusted proxies", &http.Request{RemoteAddr: "127.0.0.1:4444"}, nil, false},
		{"loopback IPv4", &http.Request{RemoteAddr: "127.0.0.1:4444"}, prefixes, true},
		{"loopback IPv6", &http.Request{RemoteAddr: "[::1]:4444"}, prefixes, true},
		{"CIDR match", &http.Request{RemoteAddr: "10.20.30.40:9000"}, prefixes, true},
		{"untrusted peer", &http.Request{RemoteAddr: "203.0.113.9:1234"}, prefixes, false},
		{"untrusted IPv6 peer", &http.Request{RemoteAddr: "[2001:db8::1]:1234"}, prefixes, false},
		{"malformed remote addr", &http.Request{RemoteAddr: "not-a-peer"}, prefixes, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsTrustedProxy(tc.req, tc.proxies); got != tc.want {
				t.Fatalf("IsTrustedProxy = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClientIP(t *testing.T) {
	loopback, err := ParseTrustedProxies([]string{"loopback"})
	if err != nil {
		t.Fatalf("trusted proxies: %v", err)
	}

	newReq := func(remote string, headers map[string][]string) *http.Request {
		r := &http.Request{RemoteAddr: remote, Header: http.Header{}}
		for k, vs := range headers {
			for _, v := range vs {
				r.Header.Add(k, v)
			}
		}
		return r
	}

	t.Run("no trusted proxies ignores xff", func(t *testing.T) {
		r := newReq("203.0.113.9:1234", map[string][]string{"X-Forwarded-For": {"1.2.3.4"}, "X-Real-Ip": {"5.6.7.8"}})
		if got := ClientIP(r, nil); got != "203.0.113.9" {
			t.Fatalf("ClientIP = %q, want remote peer", got)
		}
	})

	t.Run("untrusted peer ignores xff", func(t *testing.T) {
		r := newReq("203.0.113.9:1234", map[string][]string{"X-Forwarded-For": {"1.2.3.4"}})
		if got := ClientIP(r, loopback); got != "203.0.113.9" {
			t.Fatalf("ClientIP = %q, want remote peer", got)
		}
	})

	t.Run("trusted peer walks right to left", func(t *testing.T) {
		r := newReq("127.0.0.1:5555", map[string][]string{
			"X-Forwarded-For": {"9.9.9.9", "1.2.3.4, 10.0.0.7", "127.0.0.2"},
		})
		if got := ClientIP(r, loopback); got != "10.0.0.7" {
			t.Fatalf("ClientIP = %q, want 10.0.0.7", got)
		}
	})

	t.Run("trusted peer prefers rightmost untrusted", func(t *testing.T) {
		r := newReq("127.0.0.1:5555", map[string][]string{"X-Forwarded-For": {"9.9.9.9, 4.3.2.1"}})
		if got := ClientIP(r, loopback); got != "4.3.2.1" {
			t.Fatalf("ClientIP = %q, want 4.3.2.1", got)
		}
	})

	t.Run("trusted peer falls back to x-real-ip", func(t *testing.T) {
		r := newReq("127.0.0.1:5555", map[string][]string{"X-Real-Ip": {"4.3.2.1"}})
		if got := ClientIP(r, loopback); got != "4.3.2.1" {
			t.Fatalf("ClientIP = %q, want 4.3.2.1", got)
		}
	})

	t.Run("nil request", func(t *testing.T) {
		if got := ClientIP(nil, loopback); got != "" {
			t.Fatalf("ClientIP(nil) = %q, want empty", got)
		}
	})
}
