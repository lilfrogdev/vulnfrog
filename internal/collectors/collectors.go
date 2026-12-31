package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var safeBinDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

const safePathEnv = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"

var rpmDatabasePaths = []string{
	"/var/lib/rpm/rpmdb.sqlite",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/var/lib/rpm/Packages.db",
	"/usr/lib/sysimage/rpm/Packages.db",
}

var nodeInventoryPaths = append([]string{"/var/lib/dpkg/status", "/lib/apk/db/installed"}, rpmDatabasePaths...)
var defaultInventoryPaths = append(append([]string{}, nodeInventoryPaths...), "/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/Packages")

var DefaultTLSPaths = []string{
	"/etc/letsencrypt/live/*/fullchain.pem",
	"/etc/ssl/certs/vulnfrog-*.pem",
}

func commandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	path, found := lookupSafeBinary(name)
	cmd := exec.CommandContext(ctx, path, args...)
	if !found {
		cmd.Err = fmt.Errorf("%s: not found in %s", name, safePathEnv)
	}
	cmd.Env = safeCommandEnv()
	return cmd
}

func lookupSafeBinary(name string) (string, bool) {
	if filepath.IsAbs(name) {
		return name, true
	}
	for _, dir := range safeBinDirs {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return candidate, true
		}
	}
	return name, false
}

func safeCommandEnv() []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if name == "PATH" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(name), "VULNFROG_") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, safePathEnv)
}

// collectorStatusError carries an explicit completeness status alongside the failure.
type collectorStatusError struct {
	status      string
	err         error
	truncated   bool
	observation *models.Observation
}

func (e collectorStatusError) Error() string { return e.err.Error() }

func (e collectorStatusError) Unwrap() error { return e.err }

func (e collectorStatusError) IsTruncated() bool { return e.truncated }

func (e collectorStatusError) Observation() *models.Observation { return e.observation }

func statusError(status string, err error) error {
	if err == nil {
		err = errors.New(status)
	}
	return collectorStatusError{status: status, err: err}
}

func statusErrorWithObservation(status string, err error, obs *models.Observation) error {
	if err == nil {
		err = errors.New(status)
	}
	return collectorStatusError{status: status, err: err, observation: obs}
}

func truncatedStatusError(status string, err error) error {
	if err == nil {
		err = errors.New(status)
	}
	return collectorStatusError{status: status, err: err, truncated: true}
}

func truncatedStatusErrorWithObservation(status string, err error, obs *models.Observation) error {
	if err == nil {
		err = errors.New(status)
	}
	return collectorStatusError{status: status, err: err, truncated: true, observation: obs}
}

func collectorErrorObservation(err error) *models.Observation {
	if err == nil {
		return nil
	}
	var observed interface{ Observation() *models.Observation }
	if errors.As(err, &observed) {
		return observed.Observation()
	}
	return nil
}

func normalizeCapabilities(caps []string) []string {
	if len(caps) == 0 {
		return nil
	}
	out := slices.Clone(caps)
	slices.Sort(out)
	return slices.Compact(out)
}

func addCollectorCapability(reports map[string]models.CollectorReport, name, capability string) {
	rep, ok := reports[name]
	if !ok {
		return
	}
	rep.Capabilities = normalizeCapabilities(append(rep.Capabilities, capability))
	reports[name] = rep
}

type truncatedError interface {
	IsTruncated() bool
}

func isTruncatedError(err error) bool {
	if err == nil {
		return false
	}
	var truncated truncatedError
	return errors.As(err, &truncated) && truncated.IsTruncated()
}

// runCommandCapped runs name with a byte-capped stdout buffer so runaway output cannot exhaust memory.
func runCommandCappedStatus(ctx context.Context, maxBytes int, name string, args ...string) ([]byte, bool, error) {
	var out cappedBuffer
	out.remaining = maxBytes
	cmd := commandContext(ctx, name, args...)
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, out.truncated, err
	}
	return out.buf.Bytes(), out.truncated, nil
}

func runCommandCapped(ctx context.Context, maxBytes int, name string, args ...string) ([]byte, error) {
	out, _, err := runCommandCappedStatus(ctx, maxBytes, name, args...)
	return out, err
}

type Options struct {
	DockerSocket          string
	PodmanSocket          string
	TLSPaths              []string
	UseDefaultTLSPaths    *bool
	TLSEndpoints          []string
	FIMPaths              []string
	CommandTimeout        time.Duration
	RuntimeSensor         *models.RuntimeSensorStatus
	RetainProcessArgs     bool
	ProcessExeInspection  bool
	ContainerPreloadCheck bool
	Mode                  string
	NodePosture           bool
	NodeName              string
	HostRoot              string
	EvidenceEpoch         string
}

func effectiveTLSPaths(opts Options) []string {
	if len(opts.TLSPaths) > 0 {
		return opts.TLSPaths
	}
	if opts.UseDefaultTLSPaths != nil && *opts.UseDefaultTLSPaths {
		return DefaultTLSPaths
	}
	return nil
}

func parallelFor(count, limit int, fn func(int)) {
	var wg sync.WaitGroup
	var next atomic.Int64
	var once sync.Once
	var failure any
	for range min(count, limit) {
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					once.Do(func() { failure = r })
				}
			}()
			for {
				i := int(next.Add(1)) - 1
				if i >= count {
					return
				}
				fn(i)
			}
		})
	}
	wg.Wait()
	if failure != nil {
		panic(failure)
	}
}

// CollectAll executes the host security collectors in three bounded-parallel barrier stages and returns normalized snapshot facts.
func CollectAll(ctx context.Context, opts Options) models.SnapshotFacts {
	if opts.NodePosture {
		return CollectNodePosture(ctx, opts)
	}
	if opts.CommandTimeout <= 0 {
		opts.CommandTimeout = 8 * time.Second
	}
	runtimeName, containerSocket := selectContainerRuntime(opts)
	opts.DockerSocket = containerSocket
	mode := opts.Mode
	if mode != models.SnapshotModeFast {
		mode = models.SnapshotModeFull
	}
	full := mode == models.SnapshotModeFull

	facts := models.SnapshotFacts{
		Host:              models.HostMetadata{IPs: []string{}},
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
		CollectionMode:    models.CollectionModeStandard,
		EvidenceEpoch:     opts.EvidenceEpoch,
		CollectorReports:  make(map[string]models.CollectorReport, 15),
	}

	type task struct {
		status models.CollectorStatus
		report models.CollectorReport
		run    func()
	}
	tasks := make([]*task, 0, 15)
	var independent, processStage, dependent []*task
	resolveTask := func(name string, startedAt, start time.Time, err error) (models.CollectorStatus, models.CollectorReport) {
		st := models.CollectorStatus{Name: name}
		truncated := isTruncatedError(err)
		report := models.CollectorReport{
			Status:          models.CollectorStatusComplete,
			StartedAt:       startedAt,
			CollectedAt:     time.Now().UTC(),
			CoverageVersion: models.CurrentCoverageVersion,
			SchemaVersion:   models.CurrentEvidenceSchemaVersion,
			Authoritative:   true,
			Truncated:       truncated,
		}
		if obs := collectorErrorObservation(err); obs != nil {
			report.Observation = obs
		}
		var statusErr collectorStatusError
		switch {
		case err == nil:
			st.OK = true
		case errors.As(err, &statusErr):
			report.Status = statusErr.status
			report.Truncated = report.Truncated || statusErr.truncated
			if report.Truncated && report.Status == models.CollectorStatusComplete {
				report.Status = models.CollectorStatusPartial
			}
			report.Authoritative = report.Status == models.CollectorStatusComplete && !report.Truncated
			if report.Status == models.CollectorStatusUnsupported || report.Status == models.CollectorStatusSkipped {
				st.OK = true
				st.Error = ""
				report.Error = ""
			} else {
				report.Error = truncateRunes(statusErr.Error(), 256)
				st.OK = report.Authoritative
				st.Error = report.Error
			}
		default:
			report.Status = models.CollectorStatusUnavailable
			report.Error = truncateRunes(err.Error(), 256)
			if report.Truncated && report.Status == models.CollectorStatusComplete {
				report.Status = models.CollectorStatusPartial
			}
			report.Authoritative = false
			st.OK = false
			st.Error = report.Error
		}
		if report.Truncated {
			report.Authoritative = false
			if report.Status == models.CollectorStatusComplete {
				report.Status = models.CollectorStatusPartial
			}
		}
		if name == "ports" && err == nil && report.Status == models.CollectorStatusComplete && report.Authoritative && !report.Truncated {
			complete := true
			report.PortsCompleteFamilies = &complete
		}
		st.DurationMs = time.Since(start).Milliseconds()
		return st, report
	}
	record := func(name string, stage int, fn func(context.Context) error) *task {
		t := &task{}
		tasks = append(tasks, t)
		switch stage {
		case 2:
			processStage = append(processStage, t)
		case 3:
			dependent = append(dependent, t)
		default:
			independent = append(independent, t)
		}
		t.run = func() {
			startedAt := time.Now().UTC()
			start := time.Now()
			cctx, cancel := context.WithTimeout(ctx, opts.CommandTimeout)
			defer cancel()

			err := func() (err error) {
				defer func() {
					if r := recover(); r != nil {
						err = fmt.Errorf("panic: %v", r)
					}
				}()
				return fn(cctx)
			}()

			t.status, t.report = resolveTask(name, startedAt, start, err)
		}
		return t
	}

	record("host", 1, func(ctx context.Context) error {
		host, err := CollectHost(ctx)
		if err != nil {
			return err
		}
		facts.Host = host
		return nil
	})

	record("ports", 1, func(ctx context.Context) error {
		ports, err := CollectPorts(ctx)
		facts.Ports = ports
		return err
	})

	record("firewall", 1, func(ctx context.Context) error {
		firewall, err := CollectFirewall(ctx)
		if err != nil {
			return err
		}
		facts.Firewall = firewall
		return nil
	})

	record("ssh", 1, func(ctx context.Context) error {
		ssh, err := CollectSSH(ctx)
		facts.SSH = ssh
		return err
	})

	dockerSocketActive := false
	dockerTask := record("docker", 1, func(ctx context.Context) error {
		docker, socketActive, err := collectDockerWithOptions(ctx, runtimeName, opts.DockerSocket, opts.ContainerPreloadCheck)
		facts.Docker = docker
		dockerSocketActive = socketActive
		return err
	})

	record("processes", 2, func(ctx context.Context) error {
		processes, err := collectProcessesWithOptions(ctx, processCollectOptions{
			RetainArgs:           opts.RetainProcessArgs,
			Ports:                facts.Ports,
			ProcessExeInspection: opts.ProcessExeInspection,
		})
		facts.Processes = processes
		return err
	})

	servicesTask := record("services", 1, func(ctx context.Context) error {
		services, err := CollectServices(ctx)
		facts.Services = services
		return err
	})

	record("fim", 1, func(ctx context.Context) error {
		entries, err := CollectFIM(ctx, opts.FIMPaths)
		facts.FIM = entries
		return err
	})

	record("compliance", 3, func(ctx context.Context) error {
		posture, err := collectCompliance(ctx, facts.Services, servicesTask.report.Authoritative)
		if err != nil {
			return err
		}
		facts.Compliance = &posture
		return nil
	})

	if full {
		record("packages", 1, func(ctx context.Context) error {
			packages, err := CollectPackages(ctx)
			facts.Packages = packages
			return err
		})

		record("tls", 1, func(ctx context.Context) error {
			certs, err := CollectTLS(ctx, effectiveTLSPaths(opts), opts.TLSEndpoints)
			facts.TLSCerts = certs
			return err
		})

		record("container_packages", 3, func(ctx context.Context) error {
			if dockerTask.report.Status == models.CollectorStatusUnsupported {
				return statusError(models.CollectorStatusSkipped, errors.New("docker not installed"))
			}
			packages, err := collectContainerPackagesWithRuntime(ctx, facts.Docker, runtimeName, opts.DockerSocket)
			facts.ContainerPackages = packages
			if dockerTask.report.Status == models.CollectorStatusPartial || dockerTask.report.Truncated {
				if err == nil {
					err = errors.New("docker container list incomplete")
				}
				if dockerTask.report.Truncated || isTruncatedError(err) {
					return truncatedStatusError(models.CollectorStatusPartial, err)
				}
				return statusError(models.CollectorStatusPartial, err)
			}
			return err
		})

		tStale := &task{}
		tLoaded := &task{}
		tasks = append(tasks, tStale, tLoaded)
		dependent = append(dependent, &task{run: func() {
			startedAt := time.Now().UTC()
			start := time.Now()
			cctx, cancel := context.WithTimeout(ctx, opts.CommandTimeout)
			defer cancel()
			var res ProcessLibrariesResult
			func() {
				defer func() {
					if r := recover(); r != nil {
						err := fmt.Errorf("panic: %v", r)
						res = ProcessLibrariesResult{StaleErr: err, LoadedErr: err}
					}
				}()
				res = CollectProcessLibraries(cctx, facts.Processes, facts.Services, facts.Ports, facts.Packages)
			}()
			facts.StaleLibraries = res.Stale
			facts.LoadedLibraries = res.Loaded
			tStale.status, tStale.report = resolveTask("stale_libraries", startedAt, start, res.StaleErr)
			tLoaded.status, tLoaded.report = resolveTask("loaded_libraries", startedAt, start, res.LoadedErr)
		}})

		record("crypto_assets", 3, func(ctx context.Context) error {
			evidence, err := CollectCryptoAssets(ctx, facts.Processes, facts.Packages, facts.Host.Arch)
			var statusErr collectorStatusError
			unsupported := errors.As(err, &statusErr) && statusErr.status == models.CollectorStatusUnsupported
			if !unsupported && (err == nil || len(evidence.LoadedLibs) > 0 || len(evidence.TrustAnchors) > 0 ||
				evidence.TrustAnchorTotal > 0 || evidence.LoadedLibsTruncated || evidence.TrustAnchorsTruncated) {
				facts.CryptoAssets = &evidence
			}
			return err
		})
	} else {
		recordedAt := time.Now().UTC()
		for _, name := range []string{"packages", "tls", "container_packages", "stale_libraries", "loaded_libraries", "crypto_assets"} {
			facts.CollectorReports[name] = models.CollectorReport{
				Status:          models.CollectorStatusSkipped,
				StartedAt:       recordedAt,
				CollectedAt:     recordedAt,
				CoverageVersion: models.CurrentCoverageVersion,
				SchemaVersion:   models.CurrentEvidenceSchemaVersion,
				Authoritative:   false,
			}
		}
	}

	workers := min(4, max(2, runtime.GOMAXPROCS(0)))
	sem := make(chan struct{}, workers)
	for _, stage := range [][]*task{independent, processStage, dependent} {
		var wg sync.WaitGroup
		for _, t := range stage {
			sem <- struct{}{}
			wg.Go(func() { defer func() { <-sem }(); t.run() })
		}
		wg.Wait()
	}
	facts.Collectors = make([]models.CollectorStatus, len(tasks))
	for i, t := range tasks {
		facts.Collectors[i] = t.status
		facts.CollectorReports[t.status.Name] = t.report
	}
	facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
	capabilities := []string{models.CapabilityEvidenceCoverageV1}
	if facts.Host.KernelObservation != nil && facts.Host.KernelObservation.State == models.ObservationStatePresent {
		capabilities = append(capabilities, models.CapabilityKernelPosture)
		addCollectorCapability(facts.CollectorReports, "host", models.CapabilityKernelPosture)
	}
	if opts.ProcessExeInspection && runtime.GOOS == "linux" {
		capabilities = append(capabilities, models.CapabilityProcessExeInspection)
		addCollectorCapability(facts.CollectorReports, "processes", models.CapabilityProcessExeInspection)
	}
	if opts.ContainerPreloadCheck && dockerSocketActive {
		capabilities = append(capabilities, models.CapabilityContainerPreloadCheck)
		addCollectorCapability(facts.CollectorReports, "docker", models.CapabilityContainerPreloadCheck)
	}
	facts.AgentCapabilities = normalizeCapabilities(capabilities)
	facts.Packages = refinePackageEcosystems(facts.Packages, facts.Host.Distro, facts.Host.DistroVersion)
	facts.Ports = CorrelateSocketsWithDocker(facts.Ports, facts.Docker)
	facts.Services = CorrelateServicesWithProcesses(facts.Services, facts.Processes)

	facts.InventoryHash = PackageDBFingerprint(nil)

	if facts.Host.IPs == nil {
		facts.Host.IPs = []string{}
	}
	if facts.Ports == nil {
		facts.Ports = []models.ListeningSocket{}
	}
	if facts.Firewall.Rules == nil {
		facts.Firewall.Rules = []models.FirewallRule{}
	}
	if facts.Docker.Containers == nil {
		facts.Docker.Containers = []models.DockerContainer{}
	}
	if facts.Packages == nil {
		facts.Packages = []models.PackageInfo{}
	}
	if facts.TLSCerts == nil {
		facts.TLSCerts = []models.TLSCertInfo{}
	}
	if facts.Processes == nil {
		facts.Processes = []models.ProcessInfo{}
	}
	if facts.Services == nil {
		facts.Services = []models.ServiceInfo{}
	}
	if facts.ContainerPackages == nil {
		facts.ContainerPackages = []models.ContainerPackageInfo{}
	}
	if facts.LoadedLibraries == nil {
		facts.LoadedLibraries = []models.LoadedLibrary{}
	}
	if facts.FIM == nil {
		facts.FIM = []models.FIMEntry{}
	}
	if opts.RuntimeSensor != nil {
		status := *opts.RuntimeSensor
		status.ProbesAttached = append([]string(nil), opts.RuntimeSensor.ProbesAttached...)
		facts.RuntimeSensor = &status
	}

	return facts
}

func selectContainerRuntime(opts Options) (string, string) {
	if podmanSocket := strings.TrimSpace(opts.PodmanSocket); podmanSocket != "" {
		return "podman", podmanSocket
	}
	if dockerSocket := strings.TrimSpace(opts.DockerSocket); dockerSocket != "" {
		return "docker", dockerSocket
	}
	return "docker", "/var/run/docker.sock"
}

func selectContainerSocket(dockerSocket, podmanSocket string) string {
	_, socket := selectContainerRuntime(Options{DockerSocket: dockerSocket, PodmanSocket: podmanSocket})
	return socket
}

// CollectFast runs only the fast collectors, skipping slow inventory collection.
func CollectFast(ctx context.Context, opts Options) models.SnapshotFacts {
	opts.Mode = models.SnapshotModeFast
	return CollectAll(ctx, opts)
}

// PackageDBFingerprintInRoot hashes package databases confined to hostRoot without escaping it.
func PackageDBFingerprintInRoot(hostRoot string) string {
	if err := validateNodeHostRoot(hostRoot); err != nil {
		return ""
	}
	root, err := os.OpenRoot(hostRoot)
	if err != nil {
		return ""
	}
	defer root.Close()
	hasher := sha256.New()
	found := false
	for _, path := range nodeInventoryPaths {
		info, statErr := root.Lstat(strings.TrimPrefix(path, "/"))
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		found = true
		fmt.Fprintf(hasher, "%s|%d|%d\n", path, info.Size(), info.ModTime().UnixNano())
	}
	if !found {
		return ""
	}
	return hex.EncodeToString(hasher.Sum(nil))[:24]
}

// PackageDBFingerprint hashes package database size and mtime to detect inventory changes.
func PackageDBFingerprint(paths []string) string {
	if len(paths) == 0 {
		paths = defaultInventoryPaths
	}

	hasher := sha256.New()
	found := false
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		found = true
		fmt.Fprintf(hasher, "%s|%d|%d\n", path, info.Size(), info.ModTime().UnixNano())
	}
	if !found {
		return ""
	}
	return hex.EncodeToString(hasher.Sum(nil))[:24]
}
