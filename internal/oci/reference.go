package oci

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	ociDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	ociTagPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	ociRepoComponent = regexp.MustCompile(`^[a-z0-9]+(?:[._-]+[a-z0-9]+)*$`)
	ociHostPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)
)

func ParseReference(raw string) (Reference, error) {
	if raw == "" {
		return Reference{}, errors.New("oci: image reference is required")
	}
	if raw != strings.TrimSpace(raw) {
		return Reference{}, errors.New("oci: image reference must not contain surrounding whitespace")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f || raw[i] >= 0x80 {
			return Reference{}, errors.New("oci: image reference contains invalid characters")
		}
	}
	if strings.Contains(raw, "://") {
		return Reference{}, errors.New("oci: image reference must not include a URL scheme")
	}
	ref := Reference{Original: raw}
	namePart := raw
	if idx := strings.Index(raw, "@"); idx >= 0 {
		if strings.Index(raw[idx+1:], "@") >= 0 {
			return Reference{}, errors.New("oci: image reference has multiple digests")
		}
		digest := raw[idx+1:]
		if !ociDigestPattern.MatchString(digest) {
			return Reference{}, fmt.Errorf("oci: unsupported or invalid digest %q", digest)
		}
		ref.Digest = digest
		namePart = raw[:idx]
		if namePart == "" {
			return Reference{}, errors.New("oci: image reference missing repository")
		}
	}
	lastSlash := strings.LastIndex(namePart, "/")
	if colon := strings.LastIndex(namePart, ":"); colon > lastSlash {
		tag := namePart[colon+1:]
		if !ociTagPattern.MatchString(tag) {
			return Reference{}, fmt.Errorf("oci: invalid image tag %q", tag)
		}
		ref.Tag = tag
		namePart = namePart[:colon]
	}
	if namePart == "" || strings.HasPrefix(namePart, "/") || strings.HasSuffix(namePart, "/") {
		return Reference{}, errors.New("oci: invalid image repository")
	}
	if strings.ContainsAny(namePart, " \t\r\n\\") || strings.Contains(namePart, "//") {
		return Reference{}, errors.New("oci: invalid image repository")
	}
	registry := "docker.io"
	repository := namePart
	if slash := strings.Index(namePart, "/"); slash >= 0 {
		first := namePart[:slash]
		if isRegistryComponent(first) {
			registry = first
			repository = namePart[slash+1:]
		}
	}
	normalizedRegistry, err := normalizeRegistryHost(registry)
	if err != nil {
		return Reference{}, err
	}
	ref.Registry = normalizedRegistry
	parts := strings.Split(repository, "/")
	for _, part := range parts {
		if len(part) == 0 || len(part) > 255 || !ociRepoComponent.MatchString(part) {
			return Reference{}, fmt.Errorf("oci: invalid repository %q", repository)
		}
	}
	if ref.Registry == "docker.io" && !strings.Contains(repository, "/") {
		repository = "library/" + repository
	}
	if len(repository) > 4096 {
		return Reference{}, errors.New("oci: image repository is too long")
	}
	ref.Repository = repository
	if ref.Tag == "" && ref.Digest == "" {
		ref.Tag = "latest"
	}
	return ref, nil
}

func isRegistryComponent(component string) bool {
	if component == "" {
		return false
	}
	if strings.EqualFold(component, "localhost") {
		return true
	}
	return strings.ContainsAny(component, ".:")
}

func normalizeRegistryHost(raw string) (string, error) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return "", errors.New("oci: registry host is required")
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#@\\") {
		return "", fmt.Errorf("oci: invalid registry host %q", raw)
	}
	host := raw
	port := ""
	if strings.HasPrefix(raw, "[") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", fmt.Errorf("oci: invalid registry host %q", raw)
		}
		host, port = h, p
	} else if strings.Count(raw, ":") == 1 {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", fmt.Errorf("oci: invalid registry host %q", raw)
		}
		host, port = h, p
	} else if strings.Count(raw, ":") > 1 {
		return "", fmt.Errorf("oci: invalid registry host %q", raw)
	}
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("oci: invalid registry host %q", raw)
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("oci: invalid registry port %q", port)
		}
	}
	if net.ParseIP(host) == nil && !ociHostPattern.MatchString(host) {
		return "", fmt.Errorf("oci: invalid registry host %q", raw)
	}
	if port == "443" {
		port = ""
	}
	if port == "" {
		switch host {
		case "docker.io", "index.docker.io", "registry-1.docker.io":
			host = "docker.io"
		}
	}
	if port != "" {
		return net.JoinHostPort(host, port), nil
	}
	return host, nil
}

func registryEndpointHost(registry string) string {
	host := registry
	port := ""
	if h, p, err := net.SplitHostPort(registry); err == nil {
		host, port = h, p
	}
	if host == "docker.io" || host == "index.docker.io" || host == "registry-1.docker.io" {
		if port == "" || port == "443" {
			return "registry-1.docker.io"
		}
		return net.JoinHostPort(host, port)
	}
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	return host
}

func (r Reference) String() string {
	s := r.Registry + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

func (r Reference) displayReference() string {
	s := r.Registry + "/" + r.Repository
	if r.Tag != "" {
		return s + ":" + r.Tag
	}
	if r.Digest != "" {
		return s + "@" + r.Digest
	}
	return s
}

func (r Reference) manifestReference() string {
	if r.Digest != "" {
		return r.Digest
	}
	return r.Tag
}

func parseSHA256Digest(raw string) (string, error) {
	if !ociDigestPattern.MatchString(raw) {
		return "", fmt.Errorf("oci: invalid sha256 digest %q", raw)
	}
	return raw, nil
}
