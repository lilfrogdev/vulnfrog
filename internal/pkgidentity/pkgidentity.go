package pkgidentity

import (
	"net/url"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

type Key struct {
	Ecosystem, Name, Version, Arch string
}

func (k Key) Canonicalize() Key {
	k.Ecosystem = pkgversion.NormalizeEcosystem(k.Ecosystem)
	k.Name = strings.TrimSpace(k.Name)
	k.Version = strings.TrimSpace(k.Version)
	k.Arch = canonicalArch(k.Arch)
	if IsCaseSensitive(k.Ecosystem) {
		k.Version = strings.TrimPrefix(k.Version, "0:")
	} else {
		k.Name = strings.ToLower(k.Name)
	}
	return k
}

func Canonicalize(k Key) Key { return k.Canonicalize() }

func (k Key) Equal(other Key) bool { return k.Canonicalize() == other.Canonicalize() }

func Equal(a, b Key) bool { return a.Equal(b) }

func canonicalArch(arch string) string {
	arch = purl.CanonicalArch(arch)
	switch arch {
	case "all", "any":
		return "noarch"
	}
	return arch
}

func MatchesArch(a, b string) bool {
	a, b = canonicalArch(a), canonicalArch(b)
	return a == b || a == "" || b == "" || a == "noarch" || b == "noarch"
}

func IsCaseSensitive(ecosystemOrManager string) bool {
	switch pkgversion.NormalizeEcosystem(ecosystemOrManager) {
	case "rpm", "dnf", "yum", "zypper", "mariner", "cbl-mariner", "azure linux", "azurelinux", "azure-linux":
		return true
	}
	return pkgversion.RPMDistribution(ecosystemOrManager) != ""
}

// Inferred is true only when the package needs the surrounding system's fallback.
func InferDebEcosystem(version, origin, maintainer, fallback string) (ecosystem, pkgOrigin string, inferred bool) {
	origin = strings.TrimSpace(origin)
	if vendor := models.ThirdPartyDebVendor(version, origin, maintainer); vendor != "" {
		return models.EcosystemThirdParty, vendor, false
	}
	if origin != "" && models.ThirdPartyDebVendor(version, "", "") != "" {
		pkgOrigin = origin
	}
	origin, version, maintainer = strings.ToLower(origin), strings.ToLower(version), strings.ToLower(maintainer)
	switch {
	case strings.HasPrefix(origin, "ubuntu"), strings.Contains(version, "ubuntu"), strings.Contains(maintainer, "ubuntu"):
		return "Ubuntu", pkgOrigin, false
	case strings.HasPrefix(origin, "debian"), strings.Contains(version, "deb"), strings.Contains(maintainer, "debian"):
		return "Debian", pkgOrigin, false
	}
	if fallback = strings.TrimSpace(fallback); fallback == "" {
		fallback = "Debian"
	}
	return fallback, pkgOrigin, true
}

func escapeComponent(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

func CanonicalProductID(ecosystem, name, version, arch string) string {
	k := (Key{ecosystem, name, version, arch}).Canonicalize()
	if k.Name == "" || k.Version == "" {
		return ""
	}
	kind := k.Ecosystem
	switch kind {
	case "debian", "ubuntu":
		kind = "deb/" + kind
	case "alpine":
		kind = "apk/alpine"
	case "dpkg", "apt":
		kind = "deb"
	case "go":
		kind = "golang"
	case "rhel":
		kind = "rpm/redhat"
	case "":
		kind = "generic"
	default:
		if kind != "rpm" && IsCaseSensitive(kind) {
			kind = "rpm/" + escapeComponent(kind)
		} else if strings.ContainsAny(kind, " /?#@") {
			kind = "generic/" + escapeComponent(kind)
		}
	}
	parts := strings.Split(k.Name, "/")
	for i := range parts {
		parts[i] = escapeComponent(parts[i])
	}
	id := "pkg:" + kind + "/" + strings.Join(parts, "/") + "@" + escapeComponent(k.Version)
	if k.Arch != "" {
		id += "?arch=" + escapeComponent(k.Arch)
	}
	if _, err := purl.Parse(id); err != nil {
		return ""
	}
	return id
}
