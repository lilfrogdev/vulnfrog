package netutil

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// ValidateBaseURL validates an origin-only http/https URL and strips an optional trailing slash.
func ValidateBaseURL(raw string) (string, error) {
	for _, r := range raw {
		if r <= 0x1f || r == 0x7f {
			return "", errors.New("netutil: url contains control characters")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("netutil: url is required")
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) {
			return "", errors.New("netutil: url contains whitespace")
		}
	}
	if strings.ContainsAny(trimmed, "?#") {
		return "", errors.New("netutil: url must not include a query or fragment")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("netutil: invalid url")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("netutil: unsupported url scheme %q", u.Scheme)
	}
	if u.User != nil {
		return "", errors.New("netutil: url must not include userinfo")
	}
	if u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("netutil: invalid url authority or components")
	}
	if u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("netutil: url must not include a path")
	}
	if u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return "", errors.New("netutil: url host is required")
	}
	authority := u.Host
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end <= 1 {
			return "", errors.New("netutil: invalid url host")
		}
		host := authority[1:end]
		rest := authority[end+1:]
		if strings.Contains(host, "%") {
			return "", errors.New("netutil: invalid url host")
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", errors.New("netutil: invalid url host")
		}
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", errors.New("netutil: invalid url host")
			}
			if _, err := parseStrictPort(rest[1:]); err != nil {
				return "", errors.New("netutil: invalid url port")
			}
		}
	} else {
		if strings.ContainsAny(authority, "[]") {
			return "", errors.New("netutil: invalid url host")
		}
		host := authority
		if idx := strings.IndexByte(authority, ':'); idx >= 0 {
			if strings.IndexByte(authority[idx+1:], ':') >= 0 {
				return "", errors.New("netutil: invalid url host")
			}
			host = authority[:idx]
			if _, err := parseStrictPort(authority[idx+1:]); err != nil {
				return "", errors.New("netutil: invalid url port")
			}
		}
		if host == "" || strings.Contains(host, "%") {
			return "", errors.New("netutil: invalid url host")
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if !addr.Is4() || addr.Zone() != "" {
				return "", errors.New("netutil: invalid url host")
			}
		} else if !IsValidDNSName(host) {
			return "", errors.New("netutil: invalid url host")
		}
	}
	u.Scheme = scheme
	return strings.TrimRight(u.String(), "/"), nil
}

func parseStrictPort(port string) (int, error) {
	if port == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return 0, errors.New("non-numeric port")
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("port out of range")
	}
	return n, nil
}

func IsValidDNSName(host string) bool {
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return !isAllDigits(labels[len(labels)-1])
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
