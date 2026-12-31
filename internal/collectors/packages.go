package collectors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgdb"
	"github.com/lilfrogdev/vulnfrog/internal/pkgidentity"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
)

var apkPackagePattern = regexp.MustCompile(`^(.+)-([0-9][0-9A-Za-z._+~-]*)$`)

func ParseDpkgQuery(output string) []models.PackageInfo {
	packages := []models.PackageInfo{}
	for raw := range strings.SplitSeq(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 4 {
			continue
		}
		if installed, _ := pkgdb.ValidDpkgStatus(strings.TrimSpace(fields[3])); !installed {
			continue
		}
		source := ""
		if len(fields) >= 5 {
			source = strings.TrimSpace(fields[4])
			if idx := strings.Index(source, " ("); idx >= 0 {
				source = strings.TrimSpace(source[:idx])
			}
		}
		origin := ""
		if len(fields) >= 6 {
			origin = strings.TrimSpace(fields[5])
		}
		maintainer := ""
		if len(fields) >= 7 {
			maintainer = strings.TrimSpace(fields[6])
		}
		pkg := models.PackageInfo{
			Name:      strings.TrimSpace(fields[0]),
			Version:   strings.TrimSpace(fields[1]),
			Arch:      strings.TrimSpace(fields[2]),
			Ecosystem: "Ubuntu",
			Manager:   "dpkg",
			Source:    source,
		}
		ecosystem, pkgOrigin, _ := pkgidentity.InferDebEcosystem(pkg.Version, origin, maintainer, "Ubuntu")
		if ecosystem == models.EcosystemThirdParty {
			pkg.Ecosystem = models.EcosystemThirdParty
		}
		pkg.Origin = pkgOrigin
		packages = append(packages, pkg)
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

const (
	maxPackageListBytes = 8 << 20
	maxHostPackages     = 10000
)

func parseApkInstalledPackages(raw string) ([]models.PackageInfo, bool, bool) {
	packages := []models.PackageInfo{}
	capped := false
	malformed, _ := pkgdb.WalkApkInstalled(raw, func(stanza pkgdb.ApkStanza) bool {
		if len(packages) >= maxHostPackages {
			capped = true
			return true
		}
		packages = append(packages, models.PackageInfo{
			Name:      stanza.Name,
			Version:   stanza.Version,
			Arch:      stanza.Arch,
			Ecosystem: "Alpine",
			Manager:   "apk",
		})
		return true
	})
	return packages, malformed, capped
}

func collectApkPackagesFromInstalledDB() ([]models.PackageInfo, error, bool) {
	file, err := os.Open("/lib/apk/db/installed")
	if err != nil {
		return nil, nil, false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPackageListBytes+1))
	if err != nil {
		return nil, nil, false
	}
	truncated := len(data) > maxPackageListBytes
	if truncated {
		data = data[:maxPackageListBytes]
	}
	raw := string(data)
	if truncated {
		raw = trimToStanzaBoundary(raw)
	}
	packages, malformed, capped := parseApkInstalledPackages(raw)
	if malformed {
		return packages, statusError(models.CollectorStatusPartial, errors.New("malformed package database")), true
	}
	if capped {
		return packages, truncatedStatusError(models.CollectorStatusPartial, fmt.Errorf("host package list truncated at %d packages", maxHostPackages)), true
	}
	if truncated {
		return packages, truncatedStatusError(models.CollectorStatusPartial, errors.New("package list truncated")), true
	}
	return packages, nil, true
}

func CollectPackages(ctx context.Context) ([]models.PackageInfo, error) {
	managers := []struct {
		name  string
		args  []string
		parse func(string) []models.PackageInfo
	}{
		{"dpkg-query", []string{"-W", "-f=${Package}\t${Version}\t${Architecture}\t${Status}\t${source:Package}\t${Origin}\t${Maintainer}\n"}, ParseDpkgQuery},
		{"apk", []string{"info", "-v"}, ParseApkList},
		{"rpm", []string{"-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"}, ParseRpmQuery},
	}

	foundSupported := false
	var lastErr error
	for _, manager := range managers {
		if manager.name == "apk" {
			if packages, err, ok := collectApkPackagesFromInstalledDB(); ok {
				return packages, err
			}
		}
		if _, found := lookupSafeBinary(manager.name); !found {
			continue
		}
		foundSupported = true

		out, truncated, err := runCommandCappedStatus(ctx, maxPackageListBytes, manager.name, manager.args...)
		if err != nil && manager.name == "dpkg-query" && ctx.Err() == nil {
			out, truncated, err = runCommandCappedStatus(ctx, maxPackageListBytes, manager.name, "-W", "-f=${Package}\t${Version}\t${Architecture}\t${Status}\t${source:Package}\n")
			if err != nil && ctx.Err() == nil {
				out, truncated, err = runCommandCappedStatus(ctx, maxPackageListBytes, manager.name, "-W", "-f=${Package}\t${Version}\t${Architecture}\t${Status}\n")
			}
		}
		if err != nil {
			lastErr = err
			continue
		}
		packages := manager.parse(string(out))
		if len(packages) > maxHostPackages {
			packages = packages[:maxHostPackages]
			return packages, truncatedStatusError(models.CollectorStatusPartial, fmt.Errorf("host package list truncated at %d packages", maxHostPackages))
		}
		if truncated {
			return packages, truncatedStatusError(models.CollectorStatusPartial, errors.New("package list truncated"))
		}
		return packages, nil
	}

	if foundSupported || ctx.Err() != nil {
		if lastErr == nil {
			lastErr = ctx.Err()
		}
		if lastErr == nil {
			lastErr = errors.New("package manager unavailable")
		}
		return []models.PackageInfo{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("package manager failed: %w", lastErr))
	}

	return []models.PackageInfo{}, statusError(models.CollectorStatusUnsupported, errors.New("no supported package manager found"))
}

func refinePackageEcosystems(packages []models.PackageInfo, distro, version string) []models.PackageInfo {
	ecosystem := packageEcosystem(distro, version)
	if ecosystem == "" {
		return packages
	}
	for i := range packages {
		if models.IsThirdPartyDebPackage(packages[i]) {
			continue
		}
		if packages[i].Manager == "rpm" && packages[i].Ecosystem == "Red Hat" && ecosystem != "Red Hat" && pkgversion.RPMDistribution(distro) == ecosystem {
			packages[i].RPMDistroRefined = true
		}
		packages[i].Ecosystem = ecosystem
	}
	return packages
}

func packageEcosystem(distro, version string) string {
	switch pkgversion.NormalizeEcosystem(distro) {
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
	case "rhel", "centos", "rocky", "almalinux":
		return "Red Hat"
	}
	return pkgversion.RPMDistribution(distro)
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
