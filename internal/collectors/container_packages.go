package collectors

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgdb"
	"github.com/lilfrogdev/vulnfrog/internal/pkgidentity"
)

const (
	containerPackageTimeout       = 2500 * time.Millisecond
	maxContainerPackageChecks     = 12
	maxContainerPackageBytes      = 4 << 20
	maxContainerPackagesRetained  = 10000
	maxContainerPackagesJSONBytes = 2 << 20
)

// ParseDpkgStatus parses a /var/lib/dpkg/status dump.
func ParseDpkgStatus(raw string, ctr models.DockerContainer) []models.ContainerPackageInfo {
	packages, _, _ := parseDpkgStatusCapped(raw, ctr, maxContainerPackagesRetained, maxContainerPackagesJSONBytes)
	return packages
}

type containerPackageCollector struct {
	base     models.ContainerPackageInfo
	packages []models.ContainerPackageInfo
	budget   pkgdb.Budget
}

func newContainerPackageCollector(ctr models.DockerContainer, kind PackageDBKind, maxRows, maxBytes, hint int) containerPackageCollector {
	return containerPackageCollector{
		base: models.ContainerPackageInfo{
			ContainerID: ctr.ID, ContainerName: ctr.Name, Image: ctr.Image, ImageDigest: ctr.ImageDigest, Manager: string(kind),
		},
		packages: make([]models.ContainerPackageInfo, 0, min(hint, max(0, maxRows), 1024)),
		budget:   pkgdb.NewBudget(maxRows, maxBytes),
	}
}

func (c *containerPackageCollector) add(name, version, arch, ecosystem, origin string) bool {
	pkg := c.base
	pkg.Name, pkg.Version, pkg.Arch = name, version, arch
	pkg.Ecosystem, pkg.Origin = ecosystem, origin
	if !c.budget.Take(pkgdb.ContainerPackageInfoJSONLen(pkg)) {
		return false
	}
	c.packages = append(c.packages, pkg)
	return true
}

func packageHint(raw string, bytesPerRow, maxRows int) int {
	if maxRows <= 0 {
		return 0
	}
	hint := len(raw)/bytesPerRow + 1
	if hint > maxRows {
		hint = maxRows
	}
	if hint > 1024 {
		hint = 1024
	}
	return hint
}

func parseDpkgStatusCapped(raw string, ctr models.DockerContainer, maxRows, maxBytes int) ([]models.ContainerPackageInfo, bool, bool) {
	c := newContainerPackageCollector(ctr, PackageDBKindDpkg, maxRows, maxBytes, packageHint(raw, 160, maxRows))
	fallback := "Debian"
	if strings.Contains(strings.ToLower(ctr.Image), "ubuntu") {
		fallback = "Ubuntu"
	}
	var inferredRows []int
	malformed, stopped := pkgdb.WalkDpkgStatus(raw, func(s pkgdb.DpkgStanza) bool {
		ecosystem, origin, inferred := pkgidentity.InferDebEcosystem(s.Version, s.Origin, s.Maintainer, fallback)
		if ecosystem == "Ubuntu" {
			fallback = "Ubuntu"
		}
		if !c.add(s.Name, s.Version, s.Arch, ecosystem, origin) {
			return false
		}
		if inferred && fallback == "Debian" {
			inferredRows = append(inferredRows, len(c.packages)-1)
		}
		return true
	})
	if fallback == "Ubuntu" {
		for _, i := range inferredRows {
			c.packages[i].Ecosystem = fallback
		}
	}
	return c.packages, stopped, malformed
}

// ParseApkInstalled parses a /lib/apk/db/installed dump.
func ParseApkInstalled(raw string, ctr models.DockerContainer) []models.ContainerPackageInfo {
	packages, _, _ := parseApkInstalledCapped(raw, ctr, maxContainerPackagesRetained, maxContainerPackagesJSONBytes)
	return packages
}

func parseApkInstalledCapped(raw string, ctr models.DockerContainer, maxRows, maxBytes int) ([]models.ContainerPackageInfo, bool, bool) {
	c := newContainerPackageCollector(ctr, PackageDBKindApk, maxRows, maxBytes, packageHint(raw, 32, maxRows))
	malformed, stopped := pkgdb.WalkApkInstalled(raw, func(s pkgdb.ApkStanza) bool {
		return c.add(s.Name, s.Version, s.Arch, "Alpine", "")
	})
	return c.packages, stopped, malformed
}

func parseContainerRPM(data []byte, ctr models.DockerContainer, maxRows, maxBytes int) ([]models.ContainerPackageInfo, bool, bool) {
	c := newContainerPackageCollector(ctr, PackageDBKindRpm, maxRows, maxBytes, 0)
	partial, _ := pkgdb.WalkRPMDatabase("", data, func(p pkgdb.RPMPackage) bool {
		return c.add(p.Name, p.Version, p.Arch, "Red Hat", "")
	})
	capped := c.budget.Capped() || (partial && len(c.packages) == pkgdb.MaxRPMPackages)
	return c.packages, capped, partial && !capped
}

// CollectContainerPackages reads package databases via the read-only container archive API.
func CollectContainerPackages(ctx context.Context, docker models.DockerPosture, socketPath string) ([]models.ContainerPackageInfo, error) {
	return collectContainerPackagesWithRuntime(ctx, docker, "docker", socketPath)
}

func collectContainerPackagesWithRuntime(ctx context.Context, docker models.DockerPosture, runtimeName, socketPath string) ([]models.ContainerPackageInfo, error) {
	if !docker.Available {
		return []models.ContainerPackageInfo{}, statusError(models.CollectorStatusUnavailable, errors.New("docker unavailable"))
	}
	source := NewDockerCompatSource(runtimeName, socketPath)
	return collectContainerPackagesWithSource(ctx, docker, source)
}

func collectContainerPackagesWithSource(ctx context.Context, docker models.DockerPosture, source ContainerSource) ([]models.ContainerPackageInfo, error) {
	packages := []models.ContainerPackageInfo{}
	if !docker.Available {
		return packages, statusError(models.CollectorStatusUnavailable, errors.New("docker unavailable"))
	}

	type result struct {
		ctr                                               models.DockerContainer
		packages                                          []models.ContainerPackageInfo
		truncated, success, failed, unsupported, canceled bool
	}
	var jobs []*result
	images := make(map[string]*result)
	results := make([]*result, len(docker.Containers))
	running, checked := 0, 0
	for i, ctr := range docker.Containers {
		if !containerIDPattern.MatchString(ctr.ID) || !strings.EqualFold(ctr.State, "running") {
			continue
		}
		running++
		// Deduplicate by ImageID only when the container rootfs is read-only and package DBs are not bind-mounted.
		dedupeKey := ""
		if ctr.ReadOnlyRootfs && !containerMountsPackageDB(ctr.Mounts) {
			dedupeKey = ctr.ImageID
			if dedupeKey == "" && strings.Contains(ctr.Image, "@sha256:") {
				dedupeKey = ctr.Image
			}
		}
		var r *result
		if dedupeKey != "" {
			r = images[dedupeKey]
		}
		if r == nil {
			if len(jobs) >= maxContainerPackageChecks {
				continue
			}
			r = &result{ctr: ctr}
			jobs = append(jobs, r)
			if dedupeKey != "" {
				images[dedupeKey] = r
			}
		}
		results[i] = r
		checked++
	}
	parallelFor(len(jobs), 3, func(i int) {
		r := jobs[i]
		if ctx.Err() != nil {
			r.canceled = true
			return
		}
		ctr := r.ctr
		for _, kind := range []PackageDBKind{PackageDBKindDpkg, PackageDBKindApk, PackageDBKindRpm} {
			if ctx.Err() != nil {
				r.canceled = true
				return
			}
			raw, err := source.ReadPackageDB(ctx, ctr.ID, kind)
			truncated := errors.Is(err, errContainerPackageDBTruncated)
			if errors.Is(err, errContainerFileNotFound) {
				continue
			}
			if err != nil && !truncated {
				if ctx.Err() != nil {
					r.canceled = true
					return
				}
				var statusErr collectorStatusError
				if errors.As(err, &statusErr) && statusErr.status == models.CollectorStatusUnsupported {
					continue
				}
				r.failed = true
				return
			}
			var parsed []models.ContainerPackageInfo
			var capped, malformed bool
			switch kind {
			case PackageDBKindDpkg:
				parsed, capped, malformed = parseDpkgStatusCapped(string(raw), ctr, maxContainerPackagesRetained, maxContainerPackagesJSONBytes)
			case PackageDBKindApk:
				parsed, capped, malformed = parseApkInstalledCapped(string(raw), ctr, maxContainerPackagesRetained, maxContainerPackagesJSONBytes)
			case PackageDBKindRpm:
				parsed, capped, malformed = parseContainerRPM(raw, ctr, maxContainerPackagesRetained, maxContainerPackagesJSONBytes)
			}
			if malformed {
				r.failed = true
				if kind != PackageDBKindRpm || (len(parsed) == 0 && !truncated) {
					return
				}
			}
			r.success = true
			r.truncated = truncated || capped
			r.packages = parsed
			return
		}
		if !r.failed {
			r.unsupported = true
		}
	})
	successes, failures, unsupported, canceled := 0, 0, 0, 0
	truncated := false
	budget := pkgdb.NewBudget(maxContainerPackagesRetained, maxContainerPackagesJSONBytes)
	for i, r := range results {
		if r == nil {
			continue
		}
		if r.canceled {
			canceled++
			continue
		}
		if r.failed {
			failures++
		}
		if !r.success {
			if r.unsupported {
				unsupported++
			}
			continue
		}
		successes++
		truncated = truncated || r.truncated
		ctr := docker.Containers[i]
		for _, pkg := range r.packages {
			pkg.ContainerID, pkg.ContainerName = ctr.ID, ctr.Name
			pkg.ImageDigest = ctr.ImageDigest
			if !budget.Take(pkgdb.ContainerPackageInfoJSONLen(pkg)) {
				break
			}
			packages = append(packages, pkg)
		}
	}
	truncated = truncated || budget.Capped()
	if checked > 0 && successes == 0 && failures > 0 && canceled == 0 {
		return packages, statusError(models.CollectorStatusUnavailable, fmt.Errorf("container package read failed for %d container(s)", failures))
	}
	if checked > 0 && successes == 0 && failures == 0 && unsupported > 0 && canceled == 0 {
		return packages, statusError(models.CollectorStatusUnsupported, errors.New("container package databases unsupported or absent"))
	}
	if failures > 0 || canceled > 0 || truncated || running > checked || unsupported > 0 {
		incomplete := fmt.Errorf("container package scan incomplete: %d read failure(s), %d unsupported container(s), %d of %d container(s) checked", failures, unsupported, checked-canceled, running)
		if truncated {
			return packages, truncatedStatusError(models.CollectorStatusPartial, incomplete)
		}
		return packages, statusError(models.CollectorStatusPartial, incomplete)
	}
	return packages, nil
}

var containerPackageDBDirs = []string{"/var/lib/dpkg", "/lib/apk", "/usr/lib/apk", "/var/lib/rpm", "/usr/lib/sysimage/rpm"}

func containerMountsPackageDB(mounts []string) bool {
	for _, m := range mounts {
		dst := containerMountDestination(m)
		if dst == "" || dst == "." {
			continue
		}
		for _, dir := range containerPackageDBDirs {
			if dst == dir || dst == "/" || strings.HasPrefix(dir, dst+"/") || strings.HasPrefix(dst, dir+"/") {
				return true
			}
		}
	}
	return false
}

func containerMountDestination(mount string) string {
	mount = strings.TrimSpace(mount)
	if mount == "" {
		return ""
	}
	if idx := strings.IndexByte(mount, ':'); idx >= 0 {
		mount = mount[idx+1:]
		if next := strings.IndexByte(mount, ':'); next >= 0 {
			mount = mount[:next]
		}
	}
	return path.Clean(strings.TrimSpace(mount))
}

var errContainerFileNotFound = errors.New("container file not found")
