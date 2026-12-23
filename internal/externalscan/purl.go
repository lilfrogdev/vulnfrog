package externalscan

import (
	"fmt"
	"net/url"
	"strings"
)

type PURL struct {
	Raw        string
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
	Subpath    string
}

func (p PURL) Arch() string {
	if v := p.Qualifiers["arch"]; v != "" {
		return v
	}
	return p.Qualifiers["architecture"]
}

func (p PURL) Distro() string { return p.Qualifiers["distro"] }

// Ecosystem returns the canonical ecosystem token used for correlation.
func (p PURL) Ecosystem() string { return purlEcosystem(p) }

func ParsePURL(raw string) (PURL, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 4 || !strings.EqualFold(trimmed[:4], "pkg:") {
		return PURL{}, fmt.Errorf("%w: purl must start with pkg:", ErrInvalidInput)
	}
	rest := trimmed[4:]
	out := PURL{Raw: trimmed, Qualifiers: map[string]string{}}
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		sub, err := url.PathUnescape(rest[idx+1:])
		if err != nil {
			return PURL{}, fmt.Errorf("%w: invalid purl subpath", ErrInvalidInput)
		}
		out.Subpath = sub
		rest = rest[:idx]
	}
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		q := rest[idx+1:]
		rest = rest[:idx]
		for _, pair := range strings.Split(q, "&") {
			if pair == "" {
				continue
			}
			k, v, ok := strings.Cut(pair, "=")
			if !ok || k == "" {
				return PURL{}, fmt.Errorf("%w: invalid purl qualifier", ErrInvalidInput)
			}
			key, err := url.QueryUnescape(k)
			if err != nil {
				return PURL{}, fmt.Errorf("%w: invalid purl qualifier", ErrInvalidInput)
			}
			val, err := url.QueryUnescape(v)
			if err != nil {
				return PURL{}, fmt.Errorf("%w: invalid purl qualifier", ErrInvalidInput)
			}
			out.Qualifiers[strings.ToLower(key)] = val
		}
	}
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return PURL{}, fmt.Errorf("%w: purl missing type or name", ErrInvalidInput)
	}
	out.Type = strings.ToLower(rest[:slash])
	path := rest[slash+1:]
	if at := strings.LastIndexByte(path, '@'); at >= 0 {
		ver, err := url.PathUnescape(path[at+1:])
		if err != nil {
			return PURL{}, fmt.Errorf("%w: invalid purl version", ErrInvalidInput)
		}
		out.Version = ver
		path = path[:at]
	}
	parts := strings.Split(path, "/")
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return PURL{}, fmt.Errorf("%w: purl missing name", ErrInvalidInput)
	}
	name, err := url.PathUnescape(parts[len(parts)-1])
	if err != nil || name == "" {
		return PURL{}, fmt.Errorf("%w: invalid purl name", ErrInvalidInput)
	}
	out.Name = name
	if len(parts) > 1 {
		nsParts := make([]string, 0, len(parts)-1)
		for _, seg := range parts[:len(parts)-1] {
			dec, err := url.PathUnescape(seg)
			if err != nil {
				return PURL{}, fmt.Errorf("%w: invalid purl namespace", ErrInvalidInput)
			}
			nsParts = append(nsParts, dec)
		}
		out.Namespace = strings.Join(nsParts, "/")
	}
	return out, nil
}

// purlPackageName preserves scoped namespaces for package ecosystems that use them.
func purlPackageName(p PURL) string {
	if p.Namespace == "" {
		return p.Name
	}
	switch p.Type {
	case "npm", "golang", "composer":
		return p.Namespace + "/" + p.Name
	case "maven":
		return p.Namespace + ":" + p.Name
	default:
		return p.Name
	}
}

func purlEcosystem(p PURL) string {
	switch p.Type {
	case "deb":
		hay := strings.ToLower(p.Namespace + " " + p.Distro())
		if strings.Contains(hay, "ubuntu") {
			return "ubuntu"
		}
		return "debian"
	case "rpm":
		return "rpm"
	case "apk":
		return "alpine"
	default:
		return canonicalEcosystem(p.Type)
	}
}

func distroRelease(raw string) string {
	s := strings.TrimSpace(raw)
	idx := strings.IndexFunc(s, func(r rune) bool { return r >= '0' && r <= '9' })
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(s[idx:])
}

func osvEcosystemForPURL(p PURL) string {
	eco := purlEcosystem(p)
	rel := distroRelease(p.Distro())
	switch eco {
	case "ubuntu":
		if rel != "" {
			return "Ubuntu:" + rel
		}
		return "Ubuntu"
	case "debian":
		if rel != "" {
			return "Debian:" + rel
		}
		return "Debian"
	case "alpine":
		if rel != "" {
			if !strings.HasPrefix(strings.ToLower(rel), "v") {
				rel = "v" + rel
			}
			return "Alpine:" + rel
		}
		return "Alpine"
	case "rpm":
		if rel != "" {
			return "Red Hat:" + rel
		}
		return "Red Hat"
	default:
		return osvEcosystemName(eco)
	}
}

func osvEcosystemName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	baseRaw, release, hasRelease := strings.Cut(raw, ":")
	canonical := canonicalEcosystem(baseRaw)
	release = strings.TrimSpace(release)
	switch canonical {
	case "ubuntu":
		if hasRelease && release != "" {
			return "Ubuntu:" + release
		}
		return "Ubuntu"
	case "debian":
		if hasRelease && release != "" {
			return "Debian:" + release
		}
		return "Debian"
	case "alpine":
		if hasRelease && release != "" {
			if !strings.HasPrefix(strings.ToLower(release), "v") {
				release = "v" + release
			}
			return "Alpine:" + release
		}
		return "Alpine"
	case "rpm":
		if hasRelease && release != "" {
			return "Red Hat:" + release
		}
		return "Red Hat"
	case "golang":
		return "Go"
	case "npm":
		return "npm"
	case "pypi":
		return "PyPI"
	case "cargo":
		return "crates.io"
	case "maven":
		return "Maven"
	case "nuget":
		return "NuGet"
	case "gem":
		return "RubyGems"
	case "composer":
		return "Packagist"
	default:
		return raw
	}
}

func canonicalEcosystem(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	base, rest, _ := strings.Cut(raw, ":")
	base = strings.TrimSpace(base)
	hay := base
	if rest != "" {
		hay += " " + strings.ToLower(rest)
	}
	switch base {
	case "ubuntu", "deb", "dpkg", "apt":
		if strings.Contains(hay, "ubuntu") || base == "ubuntu" {
			return "ubuntu"
		}
		return "debian"
	case "debian":
		return "debian"
	case "red hat", "redhat", "rhel", "centos", "rocky", "almalinux", "fedora", "rpm", "dnf", "yum":
		return "rpm"
	case "alpine", "apk":
		return "alpine"
	case "golang", "go":
		return "golang"
	case "npm":
		return "npm"
	case "pypi", "pip":
		return "pypi"
	case "cargo", "crates.io":
		return "cargo"
	case "maven":
		return "maven"
	case "nuget":
		return "nuget"
	case "gem", "rubygems":
		return "gem"
	case "composer", "packagist":
		return "composer"
	case "oci", "docker":
		return "oci"
	default:
		return base
	}
}
