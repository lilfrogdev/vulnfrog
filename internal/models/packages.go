package models

import "strings"

const EcosystemThirdParty = "ThirdParty"

var officialDebOrigins = map[string]struct{}{
	"ubuntu":     {},
	"debian":     {},
	"canonical":  {},
	"raspbian":   {},
	"kali":       {},
	"linuxmint":  {},
	"pop":        {},
	"elementary": {},
	"devuan":     {},
}

var thirdPartyDebCodenames = []string{
	"~noble", "~jammy", "~focal", "~bionic",
	"~bookworm", "~bullseye", "~trixie", "~buster",
}

type maintainerVendorRule struct {
	marker string
	vendor string
}

var debMaintainerVendors = []maintainerVendorRule{
	{"@nodesource.com", "NodeSource"},
	{"@docker.com", "Docker"},
	{"@tailscale.com", "Tailscale"},
	{"nginx-packaging@f5.com", "NGINX"},
	{"@nginx.com", "NGINX"},
	{"@nginx.org", "NGINX"},
	{"@mariadb.org", "MariaDB"},
	{"@mariadb.com", "MariaDB"},
	{"@percona.com", "Percona"},
	{"@mongodb.com", "MongoDB"},
	{"@elastic.co", "Elastic"},
	{"@grafana.com", "Grafana"},
	{"@datadoghq.com", "Datadog"},
	{"@cloudflare.com", "Cloudflare"},
	{"@crowdsec.net", "CrowdSec"},
	{"@caddyserver.com", "Caddy"},
	{"deb.sury.org", "Sury"},
	{"@sury.org", "Sury"},
	{"@hashicorp.com", "HashiCorp"},
	{"@clickhouse.com", "ClickHouse"},
	{"@timescale.com", "Timescale"},
	{"@redis.com", "Redis"},
	{"@redis.io", "Redis"},
	{"@gitlab.com", "GitLab"},
	{"@confluent.io", "Confluent"},
}

var debOriginVendors = []maintainerVendorRule{
	{"nodesource", "NodeSource"},
	{"docker", "Docker"},
	{"tailscale", "Tailscale"},
	{"nginx", "NGINX"},
	{"mariadb", "MariaDB"},
	{"percona", "Percona"},
	{"mongodb", "MongoDB"},
	{"elastic", "Elastic"},
	{"grafana", "Grafana"},
	{"datadog", "Datadog"},
	{"cloudflare", "Cloudflare"},
	{"crowdsec", "CrowdSec"},
	{"caddy", "Caddy"},
	{"sury", "Sury"},
	{"hashicorp", "HashiCorp"},
	{"clickhouse", "ClickHouse"},
	{"timescale", "Timescale"},
	{"redis", "Redis"},
	{"gitlab", "GitLab"},
	{"confluent", "Confluent"},
	{"pgdg", "PGDG"},
	{"lp-ppa-", EcosystemThirdParty},
}

func ThirdPartyDebVendor(version, origin, maintainer string) string {
	originLower := strings.ToLower(strings.TrimSpace(origin))
	if _, official := officialDebOrigins[originLower]; official ||
		strings.HasPrefix(originLower, "ubuntu") ||
		strings.HasPrefix(originLower, "debian") ||
		strings.HasPrefix(originLower, "canonical") {
		return ""
	}

	versionLower := strings.ToLower(strings.TrimSpace(version))
	maintainerLower := strings.ToLower(strings.TrimSpace(maintainer))
	switch {
	case strings.Contains(versionLower, "nodesource"):
		return "NodeSource"
	case strings.Contains(versionLower, ".pgdg"), strings.Contains(versionLower, "+pgdg"),
		strings.Contains(versionLower, "~pgdg"), strings.Contains(versionLower, "-pgdg"):
		return "PGDG"
	case strings.Contains(versionLower, "deb.sury.org"), strings.Contains(versionLower, "+sury"), strings.Contains(versionLower, "~sury"):
		return "Sury"
	case strings.Contains(versionLower, "+maria~"):
		return "MariaDB"
	case strings.Contains(versionLower, "percona"):
		return "Percona"
	case strings.Contains(versionLower, "~ubuntu."), strings.Contains(versionLower, "~debian."):
		if strings.Contains(maintainerLower, "docker") {
			return "Docker"
		}
		return EcosystemThirdParty
	}

	officialRevision := hasOfficialDistroRevision(versionLower)
	if officialRevision {
		return ""
	}

	for _, codename := range thirdPartyDebCodenames {
		if strings.Contains(versionLower, codename) {
			if vendor := maintainerVendor(maintainerLower); vendor != "" {
				return vendor
			}
			return EcosystemThirdParty
		}
	}

	if originLower != "" {
		if vendor := originVendor(originLower); vendor != "" {
			return vendor
		}
	}

	if maintainerLower != "" {
		return maintainerVendor(maintainerLower)
	}
	return ""
}

func originVendor(originLower string) string {
	originLower = strings.ToLower(strings.TrimSpace(originLower))
	if originLower == "" {
		return ""
	}
	tokens := strings.FieldsFunc(originLower, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	for _, rule := range debOriginVendors {
		if rule.marker == "lp-ppa-" {
			if strings.HasPrefix(originLower, rule.marker) {
				return rule.vendor
			}
			continue
		}
		for _, token := range tokens {
			if token == rule.marker {
				return rule.vendor
			}
		}
	}
	return ""
}

func maintainerVendor(maintainerLower string) string {
	if maintainerLower == "" {
		return ""
	}
	for _, rule := range debMaintainerVendors {
		if strings.Contains(maintainerLower, rule.marker) {
			return rule.vendor
		}
	}
	return ""
}

func hasOfficialDistroRevision(versionLower string) bool {
	if strings.Contains(versionLower, "+esm") {
		return true
	}
	for _, marker := range []string{"ubuntu", "+deb", "~deb"} {
		for idx := 0; ; {
			pos := strings.Index(versionLower[idx:], marker)
			if pos < 0 {
				break
			}
			end := idx + pos + len(marker)
			if end < len(versionLower) && versionLower[end] >= '0' && versionLower[end] <= '9' {
				return true
			}
			idx = end
		}
	}
	return false
}

func IsThirdPartyDebPackage(pkg PackageInfo) bool {
	manager := strings.ToLower(strings.TrimSpace(pkg.Manager))
	if manager != "" && manager != "dpkg" && manager != "apt" && manager != "deb" {
		return false
	}
	ecosystem := strings.ToLower(strings.TrimSpace(pkg.Ecosystem))
	if ecosystem == "" {
		if manager == "" {
			return false
		}
	} else {
		base, _, _ := strings.Cut(ecosystem, ":")
		switch strings.TrimSpace(base) {
		case "ubuntu", "debian", "apt", "dpkg", "deb", "thirdparty":
		default:
			return false
		}
	}
	if strings.EqualFold(strings.TrimSpace(pkg.Ecosystem), EcosystemThirdParty) {
		return true
	}
	return ThirdPartyDebVendor(pkg.Version, pkg.Origin, "") != ""
}
