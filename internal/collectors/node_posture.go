package collectors

import (
	"context"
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
	"github.com/lilfrogdev/vulnfrog/internal/pkgdb"
	"github.com/lilfrogdev/vulnfrog/internal/pkgidentity"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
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
	"crypto_assets",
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
			SchemaVersion:   models.CurrentEvidenceSchemaVersion,
			Authoritative:   false,
		}
	}

	finish := func() models.SnapshotFacts {
		facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		caps := []string{models.CapabilityEvidenceCoverageV1}
		if facts.Host.KernelObservation != nil && facts.Host.KernelObservation.State == models.ObservationStatePresent {
			caps = append(caps, models.CapabilityKernelPosture)
			hostReport := facts.CollectorReports["host"]
			hostReport.Capabilities = normalizeCapabilities(append(hostReport.Capabilities, models.CapabilityKernelPosture))
			facts.CollectorReports["host"] = hostReport
		}
		facts.AgentCapabilities = normalizeCapabilities(caps)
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
			SchemaVersion:   models.CurrentEvidenceSchemaVersion,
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
			SchemaVersion:   models.CurrentEvidenceSchemaVersion,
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
		SchemaVersion:   models.CurrentEvidenceSchemaVersion,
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
	versionData, versionTruncated, versionErr := readNodeFile(root, "proc/version", maxProcVersionBytes)
	if versionErr == nil && !versionTruncated {
		raw := string(versionData)
		facts.Host.KernelVersion = sanitizeBoundedText(strings.TrimSpace(raw), maxKernelVersionRunes)
		facts.Host.KernelBuild = sanitizeBoundedText(ParseProcVersionBuild(raw), maxKernelBuildRunes)
	}
	facts.Host.KernelLivepatch = detectKernelLivepatchInRoot(root)
	observedAt := time.Now().UTC()
	kernelOK := kernelErr == nil && strings.TrimSpace(string(kernel)) != ""
	versionOK := versionErr == nil && !versionTruncated && strings.TrimSpace(string(versionData)) != ""
	switch {
	case versionTruncated:
		facts.Host.KernelObservation = &models.Observation{
			State:         models.ObservationStateUnknown,
			Reason:        models.ObservationReasonTruncated,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
		}
	case kernelOK && versionOK:
		facts.Host.KernelObservation = &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
		}
	case errors.Is(kernelErr, fs.ErrPermission) || errors.Is(versionErr, fs.ErrPermission):
		facts.Host.KernelObservation = &models.Observation{
			State:         models.ObservationStateUnknown,
			Reason:        models.ObservationReasonDenied,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
		}
	default:
		facts.Host.KernelObservation = &models.Observation{
			State:         models.ObservationStateUnknown,
			Reason:        models.ObservationReasonPartial,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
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
		pkgReport.SchemaVersion = models.CurrentEvidenceSchemaVersion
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
			SchemaVersion:   models.CurrentEvidenceSchemaVersion,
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
		return collectNodeDpkgPackages(raw, distro, distroVersion, truncated, "host dpkg database truncated")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return []models.PackageInfo{}, unavailable(fmt.Errorf("read host dpkg status: %w", err))
	}

	if data, truncated, err := readNodeFile(root, "lib/apk/db/installed", limit); err == nil {
		raw := string(data)
		if truncated {
			raw = trimToStanzaBoundary(raw)
		}
		return collectNodeApkPackages(raw, distro, distroVersion, truncated, "host apk database truncated")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return []models.PackageInfo{}, unavailable(fmt.Errorf("read host apk database: %w", err))
	}

	for _, rpmPath := range rpmDatabasePaths {
		if err := ctx.Err(); err != nil {
			return []models.PackageInfo{}, unavailable(err)
		}
		data, truncated, err := readNodeFile(root, rpmPath, limit)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return []models.PackageInfo{}, unavailable(fmt.Errorf("read host rpm database: %w", err))
		}
		return collectNodeRPMPackages(rpmPath, data, distro, distroVersion, truncated)
	}
	for _, rpmPath := range []string{"var/lib/rpm/Packages", "usr/lib/sysimage/rpm/Packages"} {
		if _, err := root.Lstat(rpmPath); err == nil {
			return []models.PackageInfo{}, unsupported(errors.New("legacy Berkeley DB RPM database is unsupported"))
		}
	}
	return []models.PackageInfo{}, unsupported(errors.New("no supported host package database found"))
}

func finalizeNodePosturePackages(packages []models.PackageInfo, capped, dbTruncated bool, dbMessage string) ([]models.PackageInfo, models.CollectorReport) {
	if !dbTruncated && !capped {
		return packages, models.CollectorReport{}
	}
	msg := "host package inventory truncated"
	if dbTruncated && capped {
		msg = dbMessage + "; " + msg
	} else if dbTruncated {
		msg = dbMessage
	}
	return packages, models.CollectorReport{
		Status:        models.CollectorStatusPartial,
		Error:         truncateRunes(msg, 256),
		Authoritative: false,
		Truncated:     true,
	}
}

type nodePackageCollector struct {
	ecosystem string
	budget    pkgdb.Budget
	packages  []models.PackageInfo
}

func newNodePackageCollector(distro, distroVersion string) nodePackageCollector {
	return nodePackageCollector{
		ecosystem: packageEcosystem(distro, distroVersion),
		budget:    pkgdb.NewBudget(maxNodePosturePackages, maxNodePosturePackageBytes),
		packages:  []models.PackageInfo{},
	}
}

func (c *nodePackageCollector) add(pkg models.PackageInfo) bool {
	if c.ecosystem != "" && !models.IsThirdPartyDebPackage(pkg) {
		pkg.Ecosystem = c.ecosystem
	}
	if !c.budget.Take(pkgdb.PackageInfoJSONLen(pkg)) {
		return false
	}
	c.packages = append(c.packages, pkg)
	return true
}

func (c *nodePackageCollector) finish(malformed, dbTruncated bool, dbMessage string) ([]models.PackageInfo, models.CollectorReport) {
	if malformed {
		return c.packages, models.CollectorReport{
			Status:        models.CollectorStatusPartial,
			Error:         "malformed package database",
			Authoritative: false,
			Truncated:     dbTruncated || c.budget.Capped(),
		}
	}
	return finalizeNodePosturePackages(c.packages, c.budget.Capped(), dbTruncated, dbMessage)
}

func collectNodeRPMPackages(path string, data []byte, distro, distroVersion string, truncated bool) ([]models.PackageInfo, models.CollectorReport) {
	collector := newNodePackageCollector(distro, distroVersion)
	if pkgversion.RPMDistribution(distro) == "" {
		collector.ecosystem = "Red Hat"
	}
	partial, warnings := pkgdb.WalkRPMDatabaseLimit(path, data, maxNodePosturePackages, func(p pkgdb.RPMPackage) bool {
		return collector.add(models.PackageInfo{
			Name: p.Name, Version: p.Version, Arch: p.Arch, Manager: "rpm",
			Ecosystem: "Red Hat", RPMDistroRefined: collector.ecosystem != "Red Hat",
		})
	})
	capped := collector.budget.Capped() || (partial && len(collector.packages) == maxNodePosturePackages)
	if partial && !capped && !truncated {
		msg := "RPM database is partial or malformed"
		if len(warnings) > 0 {
			msg = warnings[0]
		}
		return collector.packages, models.CollectorReport{
			Status:        models.CollectorStatusPartial,
			Error:         truncateRunes(msg, 256),
			Authoritative: false,
		}
	}
	return finalizeNodePosturePackages(collector.packages, capped, truncated, "host rpm database truncated")
}

func collectNodeDpkgPackages(raw, distro, distroVersion string, dbTruncated bool, dbMessage string) ([]models.PackageInfo, models.CollectorReport) {
	collector := newNodePackageCollector(distro, distroVersion)
	malformed, _ := pkgdb.WalkDpkgStatus(raw, func(stanza pkgdb.DpkgStanza) bool {
		if collector.budget.Capped() {
			return true
		}
		collector.add(nodeDpkgPackageInfo(stanza))
		return true
	})
	return collector.finish(malformed, dbTruncated, dbMessage)
}

func collectNodeApkPackages(raw, distro, distroVersion string, dbTruncated bool, dbMessage string) ([]models.PackageInfo, models.CollectorReport) {
	collector := newNodePackageCollector(distro, distroVersion)
	malformed, _ := pkgdb.WalkApkInstalled(raw, func(stanza pkgdb.ApkStanza) bool {
		if collector.budget.Capped() {
			return true
		}
		collector.add(models.PackageInfo{
			Name:      stanza.Name,
			Version:   stanza.Version,
			Arch:      stanza.Arch,
			Ecosystem: "Alpine",
			Manager:   "apk",
		})
		return true
	})
	return collector.finish(malformed, dbTruncated, dbMessage)
}

func nodeDpkgPackageInfo(stanza pkgdb.DpkgStanza) models.PackageInfo {
	source, _, _ := strings.Cut(stanza.Source, " (")
	ecosystem, origin, _ := pkgidentity.InferDebEcosystem(stanza.Version, stanza.Origin, stanza.Maintainer, "Debian")
	return models.PackageInfo{
		Name:      stanza.Name,
		Version:   stanza.Version,
		Arch:      stanza.Arch,
		Ecosystem: ecosystem,
		Manager:   "dpkg",
		Source:    strings.TrimSpace(source),
		Origin:    origin,
	}
}
