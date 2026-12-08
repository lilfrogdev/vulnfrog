package collectors

import (
	"context"
	"regexp"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var apkPackagePattern = regexp.MustCompile(`^(.+)-([0-9][0-9A-Za-z._+~-]*)$`)

func ParseDpkgQuery(output string) []models.PackageInfo {
	packages := []models.PackageInfo{}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 4 {
			continue
		}
		if strings.TrimSpace(fields[3]) != "install ok installed" {
			continue
		}
		packages = append(packages, models.PackageInfo{
			Name:      strings.TrimSpace(fields[0]),
			Version:   strings.TrimSpace(fields[1]),
			Arch:      strings.TrimSpace(fields[2]),
			Ecosystem: "Ubuntu",
			Manager:   "dpkg",
		})
	}
	return packages
}

func ParseApkList(output string) []models.PackageInfo {
	packages := []models.PackageInfo{}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		match := apkPackagePattern.FindStringSubmatch(line)
		if len(match) != 3 {
			continue
		}
		packages = append(packages, models.PackageInfo{
			Name:      match[1],
			Version:   match[2],
			Ecosystem: "Alpine",
			Manager:   "apk",
		})
	}
	return packages
}

func ParseRpmQuery(output string) []models.PackageInfo {
	packages := []models.PackageInfo{}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		arch := ""
		if len(fields) > 2 {
			arch = strings.TrimSpace(fields[2])
		}
		packages = append(packages, models.PackageInfo{
			Name:      strings.TrimSpace(fields[0]),
			Version:   strings.TrimSpace(fields[1]),
			Arch:      arch,
			Ecosystem: "Red Hat",
			Manager:   "rpm",
		})
	}
	return packages
}

const maxPackageListBytes = 8 << 20

func CollectPackages(ctx context.Context) ([]models.PackageInfo, error) {
	if out, err := runCommandCapped(ctx, maxPackageListBytes, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\t${Status}\n"); err == nil {
		return ParseDpkgQuery(string(out)), nil
	}
	if out, err := runCommandCapped(ctx, maxPackageListBytes, "apk", "info", "-v"); err == nil {
		return ParseApkList(string(out)), nil
	}
	if out, err := runCommandCapped(ctx, maxPackageListBytes, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"); err == nil {
		return ParseRpmQuery(string(out)), nil
	}
	return []models.PackageInfo{}, nil
}

func refinePackageEcosystems(packages []models.PackageInfo, distro, version string) []models.PackageInfo {
	ecosystem := packageEcosystem(distro, version)
	if ecosystem == "" {
		return packages
	}
	for i := range packages {
		packages[i].Ecosystem = ecosystem
	}
	return packages
}

func packageEcosystem(distro, version string) string {
	switch strings.ToLower(strings.TrimSpace(distro)) {
	case "ubuntu":
		return ecosystemWithVersion("Ubuntu", version)
	case "debian":
		return ecosystemWithVersion("Debian", version)
	case "alpine":
		v := strings.TrimSpace(version)
		if v == "" {
			return "Alpine"
		}
		return "Alpine:v" + alpineSeries(v)
	case "rhel", "centos", "rocky", "almalinux", "redhat":
		return "Red Hat"
	}
	return ""
}

func ecosystemWithVersion(name, version string) string {
	if version = strings.TrimSpace(version); version != "" {
		return name + ":" + version
	}
	return name
}

func alpineSeries(version string) string {
	parts := strings.SplitN(strings.TrimPrefix(strings.TrimSpace(version), "v"), ".", 3)
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return strings.Join(parts, ".")
}
