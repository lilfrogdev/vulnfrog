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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var safeBinDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

const safePathEnv = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"

var defaultInventoryPaths = []string{
	"/var/lib/dpkg/status",
	"/lib/apk/db/installed",
	"/var/lib/rpm/rpmdb.sqlite",
	"/var/lib/rpm/Packages",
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
	status string
	err    error
}

func (e collectorStatusError) Error() string { return e.err.Error() }

func (e collectorStatusError) Unwrap() error { return e.err }

func statusError(status string, err error) error {
	if err == nil {
		err = errors.New(status)
	}
	return collectorStatusError{status: status, err: err}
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
	DockerSocket   string
	TLSPaths       []string
	TLSEndpoints   []string
	FIMPaths       []string
	CommandTimeout time.Duration
	RuntimeSensor  *models.RuntimeSensorStatus
	// RetainProcessArgs keeps scrubbed process arguments instead of executable names only.
	RetainProcessArgs bool
	// Mode selects the collectors to run: "full" (default) or "fast".
	Mode string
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

// CollectAll executes the host security collectors in two bounded-parallel stages and returns normalized snapshot facts.
func CollectAll(ctx context.Context, opts Options) models.SnapshotFacts {
	if opts.CommandTimeout <= 0 {
		opts.CommandTimeout = 8 * time.Second
	}
	if opts.DockerSocket == "" {
		opts.DockerSocket = "/var/run/docker.sock"
	}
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
		FIM:               []models.FIMEntry{},
		SnapshotMode:      mode,
		CollectorReports:  make(map[string]models.CollectorReport, 13),
	}

	type task struct {
		status models.CollectorStatus
		report models.CollectorReport
		run    func()
	}
	tasks := make([]*task, 0, 13)
	var independent, dependent []*task
	record := func(name string, stage int, fn func(context.Context) error) *task {
		t := &task{}
		tasks = append(tasks, t)
		if stage == 2 {
			dependent = append(dependent, t)
		} else {
			independent = append(independent, t)
		}
		t.run = func() {
			start := time.Now()
			cctx, cancel := context.WithTimeout(ctx, opts.CommandTimeout)
			defer cancel()

			st := models.CollectorStatus{Name: name}
			err := func() (err error) {
				defer func() {
					if r := recover(); r != nil {
						err = fmt.Errorf("panic: %v", r)
					}
				}()
				return fn(cctx)
			}()

			report := models.CollectorReport{
				Status:        models.CollectorStatusComplete,
				CollectedAt:   time.Now().UTC(),
				Authoritative: true,
			}
			var statusErr collectorStatusError
			switch {
			case err == nil:
				st.OK = true
			case errors.As(err, &statusErr):
				report.Status = statusErr.status
				report.Authoritative = statusErr.status == models.CollectorStatusComplete
				if statusErr.status == models.CollectorStatusUnsupported || statusErr.status == models.CollectorStatusSkipped {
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
				report.Authoritative = false
				st.OK = false
				st.Error = report.Error
			}
			st.DurationMs = time.Since(start).Milliseconds()

			t.status, t.report = st, report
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
		if err != nil {
			return err
		}
		facts.SSH = ssh
		return nil
	})

	dockerTask := record("docker", 1, func(ctx context.Context) error {
		docker, err := CollectDocker(ctx, opts.DockerSocket)
		facts.Docker = docker
		return err
	})

	processesTask := record("processes", 1, func(ctx context.Context) error {
		processes, err := collectProcesses(ctx, opts.RetainProcessArgs)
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
		if err != nil {
			return err
		}
		facts.FIM = entries
		return nil
	})

	record("compliance", 2, func(ctx context.Context) error {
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
			certs, err := CollectTLS(ctx, opts.TLSPaths, opts.TLSEndpoints)
			if err != nil {
				return err
			}
			facts.TLSCerts = certs
			return nil
		})

		record("container_packages", 2, func(ctx context.Context) error {
			if dockerTask.report.Status == models.CollectorStatusUnsupported {
				return statusError(models.CollectorStatusSkipped, errors.New("docker not installed"))
			}
			packages, err := CollectContainerPackages(ctx, facts.Docker, opts.DockerSocket)
			facts.ContainerPackages = packages
			return err
		})

		record("stale_libraries", 2, func(ctx context.Context) error {
			stale, err := CollectStaleLibraries(ctx, facts.Processes, facts.Services, facts.Ports)
			facts.StaleLibraries = stale
			return err
		})
	} else {
		recordedAt := time.Now().UTC()
		for _, name := range []string{"packages", "tls", "container_packages", "stale_libraries"} {
			facts.CollectorReports[name] = models.CollectorReport{
				Status:        models.CollectorStatusSkipped,
				CollectedAt:   recordedAt,
				Authoritative: false,
			}
		}
	}

	workers := min(4, max(2, runtime.GOMAXPROCS(0)))
	sem := make(chan struct{}, workers)
	for _, stage := range [][]*task{independent, dependent} {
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
	facts.Packages = refinePackageEcosystems(facts.Packages, facts.Host.Distro, facts.Host.DistroVersion)
	facts.Ports = CorrelateSocketsWithDocker(facts.Ports, facts.Docker)
	var corrProcs []models.ProcessInfo
	if processesTask.report.Authoritative {
		corrProcs = facts.Processes
	}
	var corrServices []models.ServiceInfo
	if servicesTask.report.Authoritative {
		corrServices = facts.Services
	}
	facts.Ports = CorrelateSocketsWithProcesses(facts.Ports, corrProcs, corrServices)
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

// CollectFast runs only the fast collectors, skipping slow inventory collection.
func CollectFast(ctx context.Context, opts Options) models.SnapshotFacts {
	opts.Mode = models.SnapshotModeFast
	return CollectAll(ctx, opts)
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
