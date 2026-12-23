package netutil

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var (
	loopbackV4 = netip.MustParseAddr("127.0.0.1")
	loopbackV6 = netip.MustParseAddr("::1")
)

// ValidateLoopbackAddr accepts only literal 127.0.0.1 or ::1 with a non-zero port.
func ValidateLoopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("listen address %q must not include a zone", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("listen host %q must be a literal IP address", host)
	}
	if ip != loopbackV4 && ip != loopbackV6 {
		return fmt.Errorf("listen host %q must be 127.0.0.1 or ::1", host)
	}
	if port == "" {
		return fmt.Errorf("listen port is required")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return fmt.Errorf("invalid listen port %q", port)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("listen port %q must be in 1..65535", port)
	}
	return nil
}
