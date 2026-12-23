package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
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

func parseDpkgStatusCapped(raw string, ctr models.DockerContainer, maxRows, maxBytes int) ([]models.ContainerPackageInfo, bool, bool) {
	packages := []models.ContainerPackageInfo{}
	containerUbuntu := strings.Contains(strings.ToLower(ctr.Image), "ubuntu")
	inferredFallback := make([]bool, 0)
	total, truncated := 2, false

	appendPkg := func(pkg models.ContainerPackageInfo) bool {
		if len(packages) >= maxRows {
			truncated = true
			return false
		}
		encoded, err := json.Marshal(pkg)
		if err != nil {
			truncated = true
			return false
		}
		added := len(encoded)
		if len(packages) > 0 {
			added++
		}
		if total+added > maxBytes {
			truncated = true
			return false
		}
		total += added
		packages = append(packages, pkg)
		return true
	}

	malformed, stopped := walkDpkgStatus(raw, func(stanza dpkgStanza) bool {
		ecosystem := "Debian"
		originLower := strings.ToLower(strings.TrimSpace(stanza.origin))
		maintLower := strings.ToLower(strings.TrimSpace(stanza.maintainer))
		verLower := strings.ToLower(stanza.version)
		inferred := false
		if strings.HasPrefix(originLower, "ubuntu") || strings.Contains(verLower, "ubuntu") || strings.Contains(maintLower, "ubuntu") {
			ecosystem = "Ubuntu"
			containerUbuntu = true
		} else if !strings.HasPrefix(originLower, "debian") && !strings.Contains(verLower, "deb") && !strings.Contains(maintLower, "debian") {
			inferred = true
		}
		preservedOrigin := ""
		if models.ThirdPartyDebVendor(stanza.version, stanza.origin, stanza.maintainer) != "" {
			ecosystem = models.EcosystemThirdParty
			inferred = false
		} else if stanza.origin != "" && models.ThirdPartyDebVendor(stanza.version, "", "") != "" {
			preservedOrigin = stanza.origin
		}
		pkg := models.ContainerPackageInfo{
			ContainerID:   ctr.ID,
			ContainerName: ctr.Name,
			Image:         ctr.Image,
			ImageDigest:   ctr.ImageDigest,
			Name:          stanza.name,
			Version:       stanza.version,
			Arch:          stanza.arch,
			Ecosystem:     ecosystem,
			Manager:       "dpkg",
			Origin:        preservedOrigin,
		}
		if !appendPkg(pkg) {
			return false
		}
		inferredFallback = append(inferredFallback, inferred)
		return true
	})
	truncated = truncated || stopped
	if containerUbuntu {
		for i, inferred := range inferredFallback {
			if inferred && packages[i].Ecosystem == "Debian" {
				packages[i].Ecosystem = "Ubuntu"
			}
		}
	}
	return packages, truncated, malformed
}

// ParseApkInstalled parses a /lib/apk/db/installed dump.
func ParseApkInstalled(raw string, ctr models.DockerContainer) []models.ContainerPackageInfo {
	packages, _, _ := parseApkInstalledCapped(raw, ctr, maxContainerPackagesRetained, maxContainerPackagesJSONBytes)
	return packages
}

func parseApkInstalledCapped(raw string, ctr models.DockerContainer, maxRows, maxBytes int) ([]models.ContainerPackageInfo, bool, bool) {
	packages := []models.ContainerPackageInfo{}
	total, truncated := 2, false
	malformed, stopped := walkApkInstalled(raw, func(stanza apkStanza) bool {
		pkg := models.ContainerPackageInfo{
			ContainerID:   ctr.ID,
			ContainerName: ctr.Name,
			Image:         ctr.Image,
			ImageDigest:   ctr.ImageDigest,
			Name:          stanza.name,
			Version:       stanza.version,
			Arch:          stanza.arch,
			Ecosystem:     "Alpine",
			Manager:       "apk",
		}
		if len(packages) >= maxRows {
			truncated = true
			return false
		}
		encoded, err := json.Marshal(pkg)
		if err != nil {
			truncated = true
			return false
		}
		added := len(encoded)
		if len(packages) > 0 {
			added++
		}
		if total+added > maxBytes {
			truncated = true
			return false
		}
		total += added
		packages = append(packages, pkg)
		return true
	})
	truncated = truncated || stopped
	return packages, truncated, malformed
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
		readers := []struct {
			kind  PackageDBKind
			parse func(string, models.DockerContainer, int, int) ([]models.ContainerPackageInfo, bool, bool)
		}{
			{PackageDBKindDpkg, parseDpkgStatusCapped},
			{PackageDBKindApk, parseApkInstalledCapped},
		}
		for _, reader := range readers {
			if ctx.Err() != nil {
				r.canceled = true
				return
			}
			raw, err := source.ReadPackageDB(ctx, ctr.ID, reader.kind)
			truncated := errors.Is(err, errContainerPackageDBTruncated)
			if errors.Is(err, errContainerFileNotFound) {
				continue
			}
			if err != nil && !truncated {
				if ctx.Err() != nil {
					r.canceled = true
					return
				}
				r.failed = true
				return
			}
			parsed, capped, malformed := reader.parse(string(raw), ctr, maxContainerPackagesRetained, maxContainerPackagesJSONBytes)
			if malformed {
				r.failed = true
				return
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
	budget := containerPackageBudget{total: 2}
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
			if budget.capped {
				break
			}
			pkg.ContainerID, pkg.ContainerName = ctr.ID, ctr.Name
			pkg.ImageDigest = ctr.ImageDigest
			budget.add(&packages, pkg)
		}
	}
	truncated = truncated || budget.capped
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

type containerPackageBudget struct {
	total  int
	capped bool
}

func (b *containerPackageBudget) add(packages *[]models.ContainerPackageInfo, pkg models.ContainerPackageInfo) {
	if b.capped {
		return
	}
	if len(*packages) >= maxContainerPackagesRetained {
		b.capped = true
		return
	}
	raw, err := json.Marshal(pkg)
	if err != nil {
		b.capped = true
		return
	}
	added := len(raw)
	if len(*packages) > 0 {
		added++
	}
	if b.total+added > maxContainerPackagesJSONBytes {
		b.capped = true
		return
	}
	b.total += added
	*packages = append(*packages, pkg)
}

func containerMountsPackageDB(mounts []string) bool {
	for _, m := range mounts {
		if strings.Contains(m, "/var/lib/dpkg") || strings.Contains(m, "/lib/apk") {
			return true
		}
	}
	return false
}

var errContainerFileNotFound = errors.New("container file not found")
