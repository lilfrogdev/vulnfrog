package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	defaultNodeHostRoot        = "/host"
	maxNodePosturePackages     = 10000
	maxNodePosturePackageBytes = 2 << 20
)

var nodePostureCollectorNames = []string{
	"host", "ports", "firewall", "ssh", "docker", "processes", "services", "fim",
	"compliance", "packages", "tls", "container_packages", "stale_libraries", "loaded_libraries",
}

// CollectNodePosture collects only narrowly scoped read-only host-root metadata for Kubernetes node agents.
func CollectNodePosture(ctx context.Context, opts Options) models.SnapshotFacts {
	mode := opts.Mode
	if mode != models.SnapshotModeFast {
		mode = models.SnapshotModeFull
	}
	full := mode == models.SnapshotModeFull

	facts := models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname:     strings.TrimSpace(opts.NodeName),
			OS:           runtime.GOOS,
			Arch:         runtime.GOARCH,
			AgentVersion: version.Version,
			IPs:          []string{},
		},
		Ports:             []models.ListeningSocket{},
		Firewall:          models.FirewallPosture{Rules: []models.FirewallRule{}},
		Docker:            models.DockerPosture{Containers: []models.DockerContainer{}},
		Packages:          []models.PackageInfo{},
		TLSCerts:          []models.TLSCertInfo{},
		Processes:         []models.ProcessInfo{},
		Services:          []models.ServiceInfo{},
		ContainerPackages: []models.ContainerPackageInfo{},
		LoadedLibraries:   []models.LoadedLibrary{},
		FIM:               []models.FIMEntry{},
		SnapshotMode:      mode,
		CollectionMode:    models.CollectionModeNodePosture,
		EvidenceEpoch:     opts.EvidenceEpoch,
		CollectorReports:  make(map[string]models.CollectorReport, len(nodePostureCollectorNames)),
	}
	unsupportedAt := time.Now().UTC()
	for _, name := range nodePostureCollectorNames {
		facts.CollectorReports[name] = models.CollectorReport{
			Status:          models.CollectorStatusUnsupported,
			StartedAt:       unsupportedAt,
			CollectedAt:     unsupportedAt,
			CoverageVersion: models.CurrentCoverageVersion,
			Authoritative:   false,
		}
	}

	finish := func() models.SnapshotFacts {
		facts.Collectors = make([]models.CollectorStatus, 0, len(nodePostureCollectorNames))
		for _, name := range nodePostureCollectorNames {
			report := facts.CollectorReports[name]
			status := models.CollectorStatus{Name: name, OK: true}
			switch report.Status {
			case models.CollectorStatusComplete, models.CollectorStatusUnsupported, models.CollectorStatusSkipped:
				status.OK = true
			default:
				status.OK = false
				status.Error = report.Error
			}
			facts.Collectors = append(facts.Collectors, status)
		}
		if opts.RuntimeSensor != nil {
			status := *opts.RuntimeSensor
			status.ProbesAttached = append([]string(nil), opts.RuntimeSensor.ProbesAttached...)
			facts.RuntimeSensor = &status
		}
		return facts
	}

	failHostAndPackages := func(startedAt time.Time, err error) models.SnapshotFacts {
		now := time.Now().UTC()
		report := models.CollectorReport{
			Status:          models.CollectorStatusUnavailable,
			Error:           truncateRunes(err.Error(), 256),
			StartedAt:       startedAt,
			CollectedAt:     now,
			CoverageVersion: models.CurrentCoverageVersion,
			Authoritative:   false,
		}
		facts.CollectorReports["host"] = report
		facts.CollectorReports["packages"] = report
		return finish()
	}

	if facts.Host.Hostname == "" {
		startedAt := time.Now().UTC()
		facts.CollectorReports["host"] = models.CollectorReport{
			Status:          models.CollectorStatusUnavailable,
			Error:           "node_name required in node_posture mode",
			StartedAt:       startedAt,
			CollectedAt:     time.Now().UTC(),
			CoverageVersion: models.CurrentCoverageVersion,
			Authoritative:   false,
		}
		return finish()
	}

	hostRoot := opts.HostRoot
	if hostRoot == "" {
		hostRoot = defaultNodeHostRoot
	}
	hostStarted := time.Now().UTC()
	if err := validateNodeHostRoot(hostRoot); err != nil {
		return failHostAndPackages(hostStarted, err)
	}

	root, err := os.OpenRoot(hostRoot)
	if err != nil {
		return failHostAndPackages(hostStarted, fmt.Errorf("open host_root: %v", err))
	}
	defer root.Close()

	hostReport := models.CollectorReport{
		Status:          models.CollectorStatusComplete,
		StartedAt:       hostStarted,
		CoverageVersion: models.CurrentCoverageVersion,
		Authoritative:   true,
	}
	osRelease, osTruncated, osErr := readNodeFile(root, "etc/os-release", 1<<20)
	switch {
	case osErr == nil:
		facts.Host.Distro, facts.Host.DistroVersion = ParseOSRelease(string(osRelease))
		if osTruncated {
			hostReport.Status = models.CollectorStatusPartial
			hostReport.Truncated = true
			hostReport.Error = "host os-release truncated"
			hostReport.Authoritative = false
		}
	case errors.Is(osErr, fs.ErrNotExist):
		hostReport.Status = models.CollectorStatusUnavailable
		hostReport.Error = "host os-release not found"
		hostReport.Authoritative = false
	default:
		hostReport.Status = models.CollectorStatusUnavailable
		hostReport.Error = truncateRunes(fmt.Sprintf("read host os-release: %v", osErr), 256)
		hostReport.Authoritative = false
	}
	kernel, kernelTruncated, kernelErr := readNodeFile(root, "proc/sys/kernel/osrelease", 4096)
	if kernelErr == nil {
		facts.Host.Kernel = strings.TrimSpace(string(kernel))
		if kernelTruncated {
			hostReport.Truncated = true
			hostReport.Authoritative = false
			if hostReport.Status == models.CollectorStatusComplete {
				hostReport.Status = models.CollectorStatusPartial
			}
			if hostReport.Error == "" {
				hostReport.Error = "host kernel release truncated"
			} else {
				hostReport.Error = truncateRunes(hostReport.Error+"; host kernel release truncated", 256)
			}
		}
	}
	hostReport.CollectedAt = time.Now().UTC()
	facts.CollectorReports["host"] = hostReport

	packagesStarted := time.Now().UTC()
	if full {
		packages, pkgReport := collectNodePosturePackages(ctx, root, facts.Host.Distro, facts.Host.DistroVersion)
		facts.Packages = packages
		pkgReport.StartedAt = packagesStarted
		pkgReport.CollectedAt = time.Now().UTC()
		pkgReport.CoverageVersion = models.CurrentCoverageVersion
		if pkgReport.Status == "" {
			pkgReport.Status = models.CollectorStatusComplete
			pkgReport.Authoritative = true
		}
		facts.CollectorReports["packages"] = pkgReport
	} else {
		facts.CollectorReports["packages"] = models.CollectorReport{
			Status:          models.CollectorStatusSkipped,
			StartedAt:       packagesStarted,
			CollectedAt:     packagesStarted,
			CoverageVersion: models.CurrentCoverageVersion,
			Authoritative:   false,
		}
	}

	facts.InventoryHash = PackageDBFingerprintInRoot(hostRoot)
	return finish()
}

func validateNodeHostRoot(root string) error {
	if root == "" {
		return errors.New("host_root is empty")
	}
	if strings.ContainsRune(root, 0) {
		return errors.New("host_root contains NUL")
	}
	if !filepath.IsAbs(root) {
		return fmt.Errorf("host_root %q must be absolute", root)
	}
	if filepath.Clean(root) != root {
		return fmt.Errorf("host_root %q must be a clean path", root)
	}
	for _, segment := range strings.Split(root, "/") {
		if segment == ".." || segment == "." {
			return fmt.Errorf("host_root %q must not contain traversal segments", root)
		}
	}
	if root == "/" {
		return errors.New("host_root must not be /")
	}
	rootInfo, rootStatErr := os.Stat("/")
	if rootStatErr == nil {
		if targetInfo, err := os.Stat(root); err == nil && os.SameFile(rootInfo, targetInfo) {
			return errors.New("host_root must not resolve to /")
		}
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		if filepath.Clean(resolved) == "/" {
			return errors.New("host_root must not resolve to /")
		}
		if rootStatErr == nil {
			if targetInfo, err := os.Stat(resolved); err == nil && os.SameFile(rootInfo, targetInfo) {
				return errors.New("host_root must not resolve to /")
			}
		}
	}
	return nil
}

func readNodeFile(root *os.Root, relPath string, maxBytes int64) ([]byte, bool, error) {
	relPath = strings.TrimPrefix(filepath.ToSlash(relPath), "/")
	file, _, err := openRegularFileInRoot(root, relPath)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

func collectNodePosturePackages(ctx context.Context, root *os.Root, distro, distroVersion string) ([]models.PackageInfo, models.CollectorReport) {
	unavailable := func(err error) models.CollectorReport {
		return models.CollectorReport{
			Status:        models.CollectorStatusUnavailable,
			Error:         truncateRunes(err.Error(), 256),
			Authoritative: false,
		}
	}
	unsupported := func(err error) models.CollectorReport {
		return models.CollectorReport{
			Status:        models.CollectorStatusUnsupported,
			Error:         truncateRunes(err.Error(), 256),
			Authoritative: false,
		}
	}
	if ctx.Err() != nil {
		return []models.PackageInfo{}, unavailable(ctx.Err())
	}
	limit := int64(maxPackageListBytes)
	if data, truncated, err := readNodeFile(root, "var/lib/dpkg/status", limit); err == nil {
		raw := string(data)
		if truncated {
			raw = trimToStanzaBoundary(raw)
		}
		parsed, malformed := parseNodeDpkgStatus(raw)
		packages := refinePackageEcosystems(parsed, distro, distroVersion)
		if malformed {
			bounded, _ := boundNodePosturePackages(packages)
			return bounded, models.CollectorReport{
				Status:        models.CollectorStatusPartial,
				Error:         "malformed package database",
				Authoritative: false,
			}
		}
		return finalizeNodePosturePackages(packages, truncated, "host dpkg database truncated")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return []models.PackageInfo{}, unavailable(fmt.Errorf("read host dpkg status: %w", err))
	}

	if data, truncated, err := readNodeFile(root, "lib/apk/db/installed", limit); err == nil {
		raw := string(data)
		if truncated {
			raw = trimToStanzaBoundary(raw)
		}
		parsed, malformed := parseNodeApkInstalled(raw)
		packages := refinePackageEcosystems(parsed, distro, distroVersion)
		if malformed {
			bounded, _ := boundNodePosturePackages(packages)
			return bounded, models.CollectorReport{
				Status:        models.CollectorStatusPartial,
				Error:         "malformed package database",
				Authoritative: false,
			}
		}
		return finalizeNodePosturePackages(packages, truncated, "host apk database truncated")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return []models.PackageInfo{}, unavailable(fmt.Errorf("read host apk database: %w", err))
	}

	for _, rpmPath := range []string{
		"var/lib/rpm",
		"var/lib/rpm/Packages",
		"var/lib/rpm/rpmdb.sqlite",
		"usr/lib/sysimage/rpm",
	} {
		if _, err := root.Lstat(rpmPath); err == nil {
			return []models.PackageInfo{}, unsupported(errors.New("live host rpm database decoding unsupported"))
		}
	}
	return []models.PackageInfo{}, unsupported(errors.New("no supported host package database found"))
}

func boundNodePosturePackages(packages []models.PackageInfo) ([]models.PackageInfo, bool) {
	capped := false
	if len(packages) > maxNodePosturePackages {
		packages = packages[:maxNodePosturePackages]
		capped = true
	}
	total := 2
	kept := 0
	for _, pkg := range packages {
		raw, err := json.Marshal(pkg)
		if err != nil {
			capped = true
			break
		}
		added := len(raw)
		if kept > 0 {
			added++
		}
		if total+added > maxNodePosturePackageBytes {
			capped = true
			break
		}
		total += added
		kept++
	}
	return packages[:kept], capped
}

func finalizeNodePosturePackages(packages []models.PackageInfo, dbTruncated bool, dbMessage string) ([]models.PackageInfo, models.CollectorReport) {
	bounded, capped := boundNodePosturePackages(packages)
	if !dbTruncated && !capped {
		return bounded, models.CollectorReport{}
	}
	msg := "host package inventory truncated"
	if dbTruncated && capped {
		msg = dbMessage + "; " + msg
	} else if dbTruncated {
		msg = dbMessage
	}
	return bounded, models.CollectorReport{
		Status:        models.CollectorStatusPartial,
		Error:         truncateRunes(msg, 256),
		Authoritative: false,
		Truncated:     true,
	}
}

func parseNodeDpkgStatus(raw string) ([]models.PackageInfo, bool) {
	packages := []models.PackageInfo{}
	var name, status, version, arch, source, origin, maintainer string
	var seenName, seenStatus, seenVersion, seenArch bool
	malformed, stanzaMalformed, stanzaSeen, anyValidStanza := false, false, false, false

	flush := func() {
		if stanzaSeen {
			installed, valid := validDpkgStatus(status)
			if stanzaMalformed || name == "" || !valid || (installed && version == "") {
				malformed = true
			} else {
				anyValidStanza = true
				if installed {
					source = strings.TrimSpace(source)
					if idx := strings.Index(source, " ("); idx >= 0 {
						source = strings.TrimSpace(source[:idx])
					}
					ecosystem := "Debian"
					originLower := strings.ToLower(strings.TrimSpace(origin))
					maintLower := strings.ToLower(strings.TrimSpace(maintainer))
					verLower := strings.ToLower(version)
					pkg := models.PackageInfo{
						Name:      name,
						Version:   version,
						Arch:      arch,
						Ecosystem: ecosystem,
						Manager:   "dpkg",
						Source:    source,
					}
					if strings.HasPrefix(originLower, "ubuntu") || strings.Contains(verLower, "ubuntu") || strings.Contains(maintLower, "ubuntu") {
						pkg.Ecosystem = "Ubuntu"
					}
					if vendor := models.ThirdPartyDebVendor(version, origin, maintainer); vendor != "" {
						pkg.Ecosystem = models.EcosystemThirdParty
						pkg.Origin = vendor
					} else if origin != "" && models.ThirdPartyDebVendor(version, "", "") != "" {
						pkg.Origin = origin
					}
					packages = append(packages, pkg)
				}
			}
		}
		name, status, version, arch, source, origin, maintainer = "", "", "", "", "", "", ""
		seenName, seenStatus, seenVersion, seenArch = false, false, false, false
		stanzaMalformed, stanzaSeen = false, false
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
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
		case "Source":
			source = strings.TrimSpace(value)
		case "Origin":
			origin = strings.TrimSpace(value)
		case "Maintainer":
			maintainer = strings.TrimSpace(value)
		}
	}
	flush()
	if strings.TrimSpace(raw) != "" && !anyValidStanza && !malformed {
		malformed = true
	}
	return packages, malformed
}

func parseNodeApkInstalled(raw string) ([]models.PackageInfo, bool) {
	packages := []models.PackageInfo{}
	name, version, arch := "", "", ""
	var seenName, seenVersion, seenArch bool
	malformed, stanzaMalformed, stanzaSeen, anyValidStanza := false, false, false, false

	flush := func() {
		if stanzaSeen {
			if stanzaMalformed || name == "" || version == "" {
				malformed = true
			} else {
				anyValidStanza = true
				packages = append(packages, models.PackageInfo{
					Name:      name,
					Version:   version,
					Arch:      arch,
					Ecosystem: "Alpine",
					Manager:   "apk",
				})
			}
		}
		name, version, arch = "", "", ""
		seenName, seenVersion, seenArch = false, false, false
		stanzaMalformed, stanzaSeen = false, false
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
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
	flush()
	if strings.TrimSpace(raw) != "" && !anyValidStanza && !malformed {
		malformed = true
	}
	return packages, malformed
}
