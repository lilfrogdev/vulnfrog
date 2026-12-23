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

func validDpkgStatus(status string) (installed, valid bool) {
	fields := strings.Fields(status)
	if len(fields) != 3 {
		return false, false
	}
	switch fields[0] {
	case "install", "hold", "deinstall", "purge":
	default:
		return false, false
	}
	if fields[1] != "ok" && fields[1] != "reinstreq" {
		return false, false
	}
	switch fields[2] {
	case "installed", "not-installed", "config-files", "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending":
	default:
		return false, false
	}
	installed = fields[2] == "installed" && (fields[0] == "install" || fields[0] == "hold") && fields[1] == "ok"
	return installed, true
}

func parseDpkgStatusCapped(raw string, ctr models.DockerContainer, maxRows, maxBytes int) ([]models.ContainerPackageInfo, bool, bool) {
	packages := []models.ContainerPackageInfo{}
	var name, status, version, arch, origin, maintainer string
	var seenName, seenStatus, seenVersion, seenArch bool
	containerUbuntu := strings.Contains(strings.ToLower(ctr.Image), "ubuntu")
	inferredFallback := make([]bool, 0)
	total, truncated := 2, false
	malformed, stanzaMalformed, stanzaSeen, anyValidStanza := false, false, false, false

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

	flush := func() bool {
		if stanzaSeen {
			installed, valid := validDpkgStatus(status)
			if stanzaMalformed || name == "" || !valid || (installed && version == "") {
				malformed = true
			} else {
				anyValidStanza = true
				if installed {
					ecosystem := "Debian"
					originLower := strings.ToLower(strings.TrimSpace(origin))
					maintLower := strings.ToLower(strings.TrimSpace(maintainer))
					verLower := strings.ToLower(version)
					inferred := false
					if strings.HasPrefix(originLower, "ubuntu") || strings.Contains(verLower, "ubuntu") || strings.Contains(maintLower, "ubuntu") {
						ecosystem = "Ubuntu"
						containerUbuntu = true
					} else if !strings.HasPrefix(originLower, "debian") && !strings.Contains(verLower, "deb") && !strings.Contains(maintLower, "debian") {
						inferred = true
					}
					preservedOrigin := ""
					if models.ThirdPartyDebVendor(version, origin, maintainer) != "" {
						ecosystem = models.EcosystemThirdParty
						inferred = false
					} else if origin != "" && models.ThirdPartyDebVendor(version, "", "") != "" {
						preservedOrigin = origin
					}
					pkg := models.ContainerPackageInfo{
						ContainerID:   ctr.ID,
						ContainerName: ctr.Name,
						Image:         ctr.Image,
						ImageDigest:   ctr.ImageDigest,
						Name:          name,
						Version:       version,
						Arch:          arch,
						Ecosystem:     ecosystem,
						Manager:       "dpkg",
						Origin:        preservedOrigin,
					}
					if !appendPkg(pkg) {
						return false
					}
					inferredFallback = append(inferredFallback, inferred)
				}
			}
		}
		name, status, version, arch, origin, maintainer = "", "", "", "", "", ""
		seenName, seenStatus, seenVersion, seenArch = false, false, false, false
		stanzaMalformed, stanzaSeen = false, false
		return true
	}

	for rawLine := range strings.SplitSeq(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			if !flush() {
				break
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if !stanzaSeen {
				stanzaMalformed = true
			}
			continue
		}
		stanzaSeen = true
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) == "" {
			stanzaMalformed = true
			continue
		}
		switch strings.TrimSpace(key) {
		case "Package":
			if seenName {
				stanzaMalformed = true
			}
			seenName = true
			name = strings.TrimSpace(value)
		case "Status":
			if seenStatus {
				stanzaMalformed = true
			}
			seenStatus = true
			status = strings.TrimSpace(value)
		case "Version":
			if seenVersion {
				stanzaMalformed = true
			}
			seenVersion = true
			version = strings.TrimSpace(value)
		case "Architecture":
			if seenArch {
				stanzaMalformed = true
			}
			seenArch = true
			arch = strings.TrimSpace(value)
		case "Origin":
			origin = strings.TrimSpace(value)
		case "Maintainer":
			maintainer = strings.TrimSpace(value)
		}
	}
	if !truncated {
		flush()
	}
	if strings.TrimSpace(raw) != "" && !anyValidStanza && !malformed {
		malformed = true
	}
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
	name, version, arch := "", "", ""
	var seenName, seenVersion, seenArch bool
	total, truncated := 2, false
	malformed, stanzaMalformed, stanzaSeen, anyValidStanza := false, false, false, false

	flush := func() bool {
		if stanzaSeen {
			if stanzaMalformed || name == "" || version == "" {
				malformed = true
			} else {
				anyValidStanza = true
				pkg := models.ContainerPackageInfo{
					ContainerID:   ctr.ID,
					ContainerName: ctr.Name,
					Image:         ctr.Image,
					ImageDigest:   ctr.ImageDigest,
					Name:          name,
					Version:       version,
					Arch:          arch,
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
			}
		}
		name, version, arch = "", "", ""
		seenName, seenVersion, seenArch = false, false, false
		stanzaMalformed, stanzaSeen = false, false
		return true
	}

	for rawLine := range strings.SplitSeq(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			if !flush() {
				break
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		stanzaSeen = true
		if len(line) < 2 || line[1] != ':' {
			stanzaMalformed = true
			continue
		}
		switch line[0] {
		case 'P':
			if seenName {
				stanzaMalformed = true
			}
			seenName = true
			name = strings.TrimSpace(line[2:])
		case 'V':
			if seenVersion {
				stanzaMalformed = true
			}
			seenVersion = true
			version = strings.TrimSpace(line[2:])
		case 'A':
			if seenArch {
				stanzaMalformed = true
			}
			seenArch = true
			arch = strings.TrimSpace(line[2:])
		}
	}
	if !truncated {
		flush()
	}
	if strings.TrimSpace(raw) != "" && !anyValidStanza && !malformed {
		malformed = true
	}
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
