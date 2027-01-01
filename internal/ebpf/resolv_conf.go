package ebpf

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
)

const maxDNSResolvers = 8

func resolverAddress(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func ParseResolvConfNameservers(content string) []string {
	var servers []string
	for line := range strings.SplitSeq(content, "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "nameserver" {
			continue
		}
		addr, ok := resolverAddress(fields[1])
		if !ok {
			continue
		}
		ip := addr.String()
		if !slices.Contains(servers, ip) {
			servers = append(servers, ip)
			if len(servers) == maxDNSResolvers {
				break
			}
		}
	}
	return servers
}

type resolvConfCache struct {
	mu      sync.Mutex
	path    string
	owner   uint32
	valid   bool
	version resolvConfVersion
	servers []string
	readFn  func(path string, owner uint32, version resolvConfVersion) ([]string, bool)
}

func newResolvConfCache(path string) *resolvConfCache {
	if path == "" {
		path = "/etc/resolv.conf"
	}
	return &resolvConfCache{path: path, readFn: readResolvConfVersion}
}

func (c *resolvConfCache) Nameservers() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	version, ok := verifiedResolvConfVersion(c.path, c.owner)
	if !ok {
		c.valid = false
		c.version = resolvConfVersion{}
		c.servers = nil
		return nil
	}
	if !c.valid || version != c.version {
		readFn := c.readFn
		if readFn == nil {
			readFn = readResolvConfVersion
		}
		servers, readOK := readFn(c.path, c.owner, version)
		if !readOK {
			c.valid = false
			c.version = resolvConfVersion{}
			c.servers = nil
			return nil
		}
		c.servers = servers
		c.version = version
		c.valid = true
	}
	return slices.Clone(c.servers)
}
