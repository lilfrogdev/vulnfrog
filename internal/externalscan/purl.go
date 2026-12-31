package externalscan

import (
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

type PURL purl.Package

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
	p, err := purl.Parse(raw)
	if err != nil {
		return PURL{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return PURL(p), nil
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
		family, _, _ := purl.ParseDistro(p.Distro())
		if strings.EqualFold(p.Namespace, "ubuntu") || family == "ubuntu" {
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

func rpmDistroOSVName(raw string) string {
	return pkgversion.RPMDistribution(strings.ReplaceAll(raw, "_", " "))
}

func osvEcosystemForPURL(p PURL) string {
	eco := purlEcosystem(p)
	var release string
	switch eco {
	case "debian", "ubuntu", "alpine":
		_, release, _ = purl.ParseDistro(p.Distro())
	case "rpm":
		var ok bool
		eco, release, ok = purl.RPMDistro(p.Namespace, p.Distro())
		if !ok {
			return ""
		}
	default:
		return osvEcosystemName(eco)
	}
	return analyzer.NormalizeHostPackageEcosystem(models.PackageInfo{Ecosystem: eco}, models.HostMetadata{Distro: eco, DistroVersion: release})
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
		name := rpmDistroOSVName(baseRaw)
		if name != "" && release != "" {
			return name + ":" + release
		}
		return name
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
	if rpmDistroOSVName(base) != "" {
		return "rpm"
	}
	switch base {
	case "ubuntu", "deb", "dpkg", "apt":
		if strings.Contains(hay, "ubuntu") || base == "ubuntu" {
			return "ubuntu"
		}
		return "debian"
	case "debian":
		return "debian"
	case "rpm", "dnf", "yum", "zypper":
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

func correlationEcosystemKeys(raw string) (exactKey, contextKey string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	lower := strings.ToLower(trimmed)
	base, rel, hasRel := strings.Cut(lower, ":")
	base = strings.TrimSpace(base)
	rel = strings.TrimSpace(rel)
	switch base {
	case "rpm", "dnf", "yum", "zypper":
		return "", ""
	}
	if rpmName := rpmDistroOSVName(base); rpmName != "" {
		fam := strings.ToLower(rpmName)
		if hasRel && rel != "" {
			return fam + ":" + rel, fam
		}
		return fam, fam
	}
	canon := canonicalEcosystem(trimmed)
	if canon == "" || canon == "rpm" {
		return "", ""
	}
	if hasRel && rel != "" {
		if canon == "alpine" {
			rel = strings.TrimPrefix(rel, "v")
		}
		return canon + ":" + rel, canon
	}
	return canon, canon
}
