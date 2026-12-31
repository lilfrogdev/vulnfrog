package purl

import (
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
)

type Package struct {
	Raw        string
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
	Subpath    string
}

func CanonicalArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "amd64", "x86_64", "x86-64", "x64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	case "i386", "i486", "i586", "i686", "386", "x86":
		return "386"
	case "arm", "armhf", "armv7", "armv7l", "armv7hl":
		return "arm"
	case "ppc64le", "ppc64el":
		return "ppc64le"
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func validKey(key string, qualifier bool) bool {
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			continue
		}
		if i == 0 || !(c >= '0' && c <= '9' || c == '.' || c == '-' || (qualifier && c == '_') || (!qualifier && c == '+')) {
			return false
		}
	}
	return key != ""
}

func validText(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func decodePath(raw string) ([]string, error) {
	parts := strings.Split(raw, "/")
	for i, part := range parts {
		s, err := url.PathUnescape(part)
		if err != nil || !validText(s) || s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
			return nil, errors.New("invalid purl path segment")
		}
		parts[i] = s
	}
	return parts, nil
}

func Parse(raw string) (Package, error) {
	if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return Package{}, errors.New("control character in purl")
	}
	raw = strings.TrimSpace(raw)
	if len(raw) < 5 || len(raw) > 2048 || !strings.EqualFold(raw[:4], "pkg:") {
		return Package{}, errors.New("purl must start with pkg:")
	}
	if strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return Package{}, errors.New("unescaped whitespace in purl")
	}
	p := Package{Raw: raw, Qualifiers: make(map[string]string)}
	rest, sub, hasSub := strings.Cut(raw[4:], "#")
	if hasSub {
		parts, err := decodePath(sub)
		if err != nil || strings.ContainsAny(sub, "#?") {
			return Package{}, errors.New("invalid purl subpath")
		}
		p.Subpath = strings.Join(parts, "/")
	}
	path, query, hasQuery := strings.Cut(rest, "?")
	typ, path, ok := strings.Cut(path, "/")
	if !ok || !validKey(typ, false) {
		return Package{}, errors.New("invalid purl type")
	}
	p.Type = strings.ToLower(typ)
	if hasQuery {
		if strings.Contains(query, "?") {
			return Package{}, errors.New("repeated purl query separator")
		}
		for _, pair := range strings.Split(query, "&") {
			if pair == "" {
				continue
			}
			k, v, ok := strings.Cut(pair, "=")
			key, kerr := url.PathUnescape(k)
			val, verr := url.PathUnescape(v)
			if !ok || kerr != nil || verr != nil || !validKey(key, true) || (val != "" && !validText(val)) {
				return Package{}, errors.New("invalid purl qualifier")
			}
			if val == "" {
				continue
			}
			key = strings.ToLower(key)
			if _, dup := p.Qualifiers[key]; dup {
				return Package{}, errors.New("duplicate purl qualifier")
			}
			p.Qualifiers[key] = val
		}
		a, b := p.Qualifiers["arch"], p.Qualifiers["architecture"]
		if a != "" && b != "" && CanonicalArch(a) != CanonicalArch(b) {
			return Package{}, errors.New("conflicting purl architecture")
		}
	}
	if at := strings.LastIndexByte(path, '@'); at >= 0 && !(at == 0 && p.Type == "npm") {
		version, err := url.PathUnescape(path[at+1:])
		if err != nil || !validText(version) || strings.Contains(path[at+1:], "/") {
			return Package{}, errors.New("invalid purl version")
		}
		p.Version, path = version, path[:at]
	}
	if strings.Contains(path, "@") && !(p.Type == "npm" && strings.HasPrefix(path, "@") && strings.Contains(path, "/") && strings.Count(path, "@") == 1) {
		return Package{}, errors.New("invalid purl version separator")
	}
	parts, err := decodePath(path)
	if err != nil {
		return Package{}, err
	}
	p.Name = parts[len(parts)-1]
	p.Namespace = strings.Join(parts[:len(parts)-1], "/")
	if p.Type == "deb" || p.Type == "apk" {
		ns := strings.ToLower(p.Namespace)
		valid := func(family string) bool {
			if p.Type == "apk" {
				return family == "alpine"
			}
			return family == "debian" || family == "ubuntu"
		}
		if ns != "" && !valid(ns) {
			return Package{}, errors.New("unsupported purl distribution namespace")
		}
		family, _, _ := ParseDistro(p.Qualifiers["distro"])
		if family != "" && (!valid(family) || (ns != "" && ns != family)) {
			return Package{}, errors.New("conflicting purl distribution")
		}
	}
	epoch := p.Qualifiers["epoch"]
	if epoch != "" && (p.Type != "rpm" || !digits(epoch)) {
		return Package{}, errors.New("invalid purl epoch")
	}
	if p.Type == "rpm" && p.Version != "" {
		if _, ok := RPMVersion(p.Version, epoch); !ok {
			return Package{}, errors.New("invalid rpm version or epoch")
		}
	}
	return p, nil
}

func digits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func RPMVersion(version, epoch string) (string, bool) {
	if !validText(version) || (epoch != "" && !digits(epoch)) {
		return "", false
	}
	if inline, rest, ok := strings.Cut(version, ":"); ok {
		if !digits(inline) || !validText(rest) || strings.Contains(rest, ":") ||
			(epoch != "" && strings.TrimLeft(inline, "0") != strings.TrimLeft(epoch, "0")) {
			return "", false
		}
		epoch, version = inline, rest
	}
	if epoch = strings.TrimLeft(epoch, "0"); epoch != "" {
		version = epoch + ":" + version
	}
	return version, true
}

func distroFamily(raw string) string {
	if strings.ContainsAny(raw, ":/") {
		return ""
	}
	switch raw {
	case "debian", "ubuntu", "alpine":
		return raw
	}
	return pkgversion.RPMDistribution(strings.ReplaceAll(raw, "_", " "))
}

var distroCodenames = map[string]struct{ family, release string }{
	"wheezy": {"debian", "7"}, "jessie": {"debian", "8"}, "stretch": {"debian", "9"},
	"buster": {"debian", "10"}, "bullseye": {"debian", "11"}, "bookworm": {"debian", "12"}, "trixie": {"debian", "13"},
	"trusty": {"ubuntu", "14.04"}, "xenial": {"ubuntu", "16.04"}, "bionic": {"ubuntu", "18.04"},
	"focal": {"ubuntu", "20.04"}, "jammy": {"ubuntu", "22.04"}, "noble": {"ubuntu", "24.04"},
}

func ParseDistro(raw string) (family, release string, ok bool) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if family = distroFamily(raw); family != "" {
		return family, "", true
	}
	i := strings.LastIndexAny(raw, ":-/ ")
	if i >= 0 {
		family = distroFamily(raw[:i])
		if family == "" {
			return "", "", false
		}
	}
	if code, found := distroCodenames[raw[i+1:]]; found {
		if family != "" && family != code.family {
			return family, "", false
		}
		return code.family, code.release, true
	}
	release = strings.TrimPrefix(raw[i+1:], "v")
	for _, part := range strings.Split(release, ".") {
		if !digits(part) {
			return family, "", false
		}
	}
	return family, release, true
}

func RPMDistro(namespace, distro string) (family, release string, ok bool) {
	if strings.Contains(namespace, "/") {
		return "", "", false
	}
	for _, token := range []string{namespace, distro} {
		if token == "" {
			continue
		}
		fam, rel, valid := ParseDistro(token)
		if fam == "" {
			fam = family
		}
		if !valid || pkgversion.RPMDistribution(fam) == "" || (family != "" && family != fam) ||
			(release != "" && rel != "" && release != rel) {
			return "", "", false
		}
		family = fam
		if rel != "" {
			release = rel
		}
	}
	return family, release, family != ""
}
