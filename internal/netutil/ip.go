package netutil

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type Scope int

const (
	ScopeUnknown Scope = iota
	ScopePublic
	ScopeLoopback
	ScopeMesh
	ScopeLAN
	ScopeDocker
)

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	ulaPrefix       = netip.MustParsePrefix("fc00::/7")
	nat64WellKnown  = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUse   = netip.MustParsePrefix("64:ff9b:1::/48")
	broadcastIPv4   = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	metadataHosts   = []string{"metadata.google.internal", "metadata.goog", "metadata.tencentyun.com", "instance-data", "metadata"}
	metadataAddrSet = map[netip.Addr]struct{}{
		netip.MustParseAddr("169.254.169.254"): {},
		netip.MustParseAddr("169.254.170.2"):   {},
		netip.MustParseAddr("100.100.100.200"): {},
		netip.MustParseAddr("192.0.0.192"):     {},
		netip.MustParseAddr("168.63.129.16"):   {},
		netip.MustParseAddr("fd00:ec2::254"):   {},
		netip.MustParseAddr("fd20:ce::254"):    {},
	}
	loopbackPrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

// ParseAddr trims space, strips brackets and %zone, parses IP, and calls Unmap().
func ParseAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	s = strings.Trim(s, "[]")
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func IsCGNAT(addr netip.Addr) bool {
	return cgnatPrefix.Contains(addr.Unmap())
}

func IsULA(addr netip.Addr) bool {
	return ulaPrefix.Contains(addr.Unmap())
}

func IsNAT64(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.Is6() {
		return false
	}
	return nat64WellKnown.Contains(addr) || nat64LocalUse.Contains(addr)
}

// IsPublicIP matches ebpf.IsPublicIP semantics, recursing into well-known NAT64.
func IsPublicIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return isPublicAddr(addr.Unmap())
}

func isPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	switch {
	case addr.IsLoopback(),
		addr.IsPrivate(),
		addr.IsLinkLocalUnicast(),
		addr.IsLinkLocalMulticast(),
		addr.IsMulticast(),
		addr.IsUnspecified():
		return false
	}
	if nat64WellKnown.Contains(addr) {
		b := addr.As16()
		return isPublicAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	if IsCGNAT(addr) || addr == broadcastIPv4 || nat64LocalUse.Contains(addr) {
		return false
	}
	return true
}

// IsPublicBind preserves collectors.IsPublicBind exact semantics.
func IsPublicBind(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	if idx := strings.Index(addr, "%"); idx >= 0 {
		addr = addr[:idx]
	}
	addr = strings.Trim(addr, "[]")
	if addr == "" {
		return false
	}

	switch strings.ToLower(addr) {
	case "*", "::", "0.0.0.0", "0:0:0:0:0:0:0:0":
		return true
	case "localhost", "::1", "0:0:0:0:0:0:0:1":
		return false
	}

	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	return !isMeshOrULA(ip)
}

func isMeshOrULA(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
	}
	return len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc
}

// IsLoopbackHost preserves analyzer.isLoopbackHost semantics.
func IsLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ClassifyIP preserves cmd/vulnfrog/format.go classifyIP exact zone and CIDR mapping.
func ClassifyIP(raw string) (Scope, string, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ScopeUnknown, "", ""
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return ScopeUnknown, trimmed, ""
	}
	addr = addr.Unmap()

	if addr.IsUnspecified() || addr.IsMulticast() || (addr.Is4() && addr == broadcastIPv4) {
		return ScopeUnknown, addr.String(), ""
	}

	if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return ScopeLoopback, addr.String(), ""
	}

	if addr.Is4() {
		octets := addr.As4()
		switch {
		case octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127:
			return ScopeMesh, addr.String(), "100.64.0.0/10"
		case octets[0] == 172 && (octets[1] == 17 || octets[1] == 18):
			return ScopeDocker, addr.String(), ""
		case octets[0] == 10 ||
			(octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
			(octets[0] == 192 && octets[1] == 168):
			return ScopeLAN, addr.String(), fmt.Sprintf("%d.%d.%d.0/24", octets[0], octets[1], octets[2])
		}
		return ScopePublic, addr.String(), ""
	}

	raw16 := addr.As16()
	if raw16[0]&0xfe == 0xfc {
		return ScopeLAN, addr.String(), netip.PrefixFrom(addr, 64).Masked().String()
	}
	return ScopePublic, addr.String(), ""
}

// IsBlockedMetadataAddr reports whether addr is never a safe outbound target.
func IsBlockedMetadataAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr == broadcastIPv4 {
		return true
	}
	_, blocked := metadataAddrSet[addr]
	return blocked
}

// IsBlockedMetadataHost blocks metadata hostnames and literal metadata IPs.
func IsBlockedMetadataHost(host string) bool {
	h := strings.TrimSpace(host)
	h = strings.Trim(h, "[]")
	if idx := strings.IndexByte(h, '%'); idx >= 0 {
		h = h[:idx]
	}
	h = strings.TrimSuffix(h, ".")
	h = strings.ToLower(h)
	if h == "" {
		return false
	}
	for _, blocked := range metadataHosts {
		if h == blocked || strings.HasSuffix(h, "."+blocked) {
			return true
		}
	}
	if addr, ok := ParseAddr(h); ok {
		return IsBlockedMetadataAddr(addr)
	}
	return false
}

// ParseTrustedProxies parses IPs, CIDRs, and the "loopback"/"private" keywords.
func ParseTrustedProxies(raw []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range raw {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		switch e {
		case "loopback", "localhost":
			out = append(out, loopbackPrefixes...)
			continue
		case "private", "lan":
			out = append(out, privatePrefixes...)
			continue
		}
		if strings.Contains(e, "/") {
			if strings.Contains(e, "%") {
				return nil, fmt.Errorf("netutil: invalid trusted proxy %q", entry)
			}
			prefix, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("netutil: invalid trusted proxy %q: %w", entry, err)
			}
			prefix = prefix.Masked()
			if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
			}
			out = append(out, prefix)
			continue
		}
		if strings.Contains(e, "%") {
			return nil, fmt.Errorf("netutil: invalid trusted proxy %q", entry)
		}
		addr, err := netip.ParseAddr(e)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("netutil: invalid trusted proxy %q", entry)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

// IsTrustedProxy reports whether the request's direct peer matches trustedProxies; empty trusts none.
func IsTrustedProxy(r *http.Request, trustedProxies []netip.Prefix) bool {
	if r == nil || len(trustedProxies) == 0 {
		return false
	}
	return withinTrusted(remoteHost(r.RemoteAddr), trustedProxies)
}

// ClientIP trusts forwarding headers only when RemoteAddr is a trusted proxy.
func ClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	if r == nil {
		return ""
	}
	remote := remoteHost(r.RemoteAddr)
	if !withinTrusted(remote, trustedProxies) {
		return remote
	}

	xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if strings.TrimSpace(xff) != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			addr, ok := ParseAddr(parts[i])
			if !ok {
				continue
			}
			if prefixContains(trustedProxies, addr) {
				continue
			}
			return addr.String()
		}
	}

	if addr, ok := ParseAddr(r.Header.Get("X-Real-IP")); ok {
		return addr.String()
	}
	return remote
}

func remoteHost(remoteAddr string) string {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return ""
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	if addr, ok := ParseAddr(host); ok {
		return addr.String()
	}
	return host
}

func withinTrusted(host string, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 {
		return false
	}
	addr, ok := ParseAddr(host)
	if !ok {
		return false
	}
	return prefixContains(trustedProxies, addr)
}

func prefixContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// IsPrivateInterface reports whether a Linux interface name is a known loopback, VPN, or container-private interface.
func IsPrivateInterface(iface string) bool {
	name := strings.ToLower(strings.TrimSpace(iface))
	if name == "lo" || isDockerBridgeInterface(name) {
		return true
	}
	for _, prefix := range []string{"tailscale", "wg", "zt", "nebula", "docker", "cni", "flannel", "cali", "veth", "podman"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func isDockerBridgeInterface(name string) bool {
	if !strings.HasPrefix(name, "br-") || len(name) != 15 {
		return false
	}
	for i := 3; i < len(name); i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
