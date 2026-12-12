package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// runCommandCapped runs name with a byte-capped stdout buffer so runaway output cannot exhaust memory.
func runCommandCapped(ctx context.Context, maxBytes int, name string, args ...string) ([]byte, error) {
	var out cappedBuffer
	out.remaining = maxBytes
	cmd := commandContext(ctx, name, args...)
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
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

// CollectAll runs every collector; Options.Mode "fast" skips slow inventory collectors.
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
	}

	record := func(name string, fn func(context.Context) error) {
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
		st.OK = err == nil
		st.DurationMs = time.Since(start).Milliseconds()
		if err != nil {
			st.Error = truncateRunes(err.Error(), 256)
		}
		facts.Collectors = append(facts.Collectors, st)
	}

	record("host", func(ctx context.Context) error {
		host, err := CollectHost(ctx)
		if err != nil {
			return err
		}
		facts.Host = host
		return nil
	})

	record("ports", func(ctx context.Context) error {
		ports, err := CollectPorts(ctx)
		if err != nil {
			return err
		}
		facts.Ports = ports
		return nil
	})

	record("firewall", func(ctx context.Context) error {
		firewall, err := CollectFirewall(ctx)
		if err != nil {
			return err
		}
		facts.Firewall = firewall
		return nil
	})

	record("ssh", func(ctx context.Context) error {
		ssh, err := CollectSSH(ctx)
		if err != nil {
			return err
		}
		facts.SSH = ssh
		return nil
	})

	record("docker", func(ctx context.Context) error {
		docker, err := CollectDocker(ctx, opts.DockerSocket)
		if err != nil {
			return err
		}
		facts.Docker = docker
		return nil
	})

	record("processes", func(ctx context.Context) error {
		processes, err := collectProcesses(ctx, opts.RetainProcessArgs)
		if err != nil {
			return err
		}
		facts.Processes = processes
		return nil
	})

	record("services", func(ctx context.Context) error {
		services, err := CollectServices(ctx)
		if err != nil {
			return err
		}
		facts.Services = services
		return nil
	})

	record("fim", func(ctx context.Context) error {
		entries, err := CollectFIM(ctx, opts.FIMPaths)
		if err != nil {
			return err
		}
		facts.FIM = entries
		return nil
	})

	record("compliance", func(ctx context.Context) error {
		posture, err := CollectCompliance(ctx, facts.Services)
		if err != nil {
			return err
		}
		facts.Compliance = &posture
		return nil
	})

	if full {
		record("packages", func(ctx context.Context) error {
			packages, err := CollectPackages(ctx)
			if err != nil {
				return err
			}
			facts.Packages = packages
			return nil
		})

		record("tls", func(ctx context.Context) error {
			certs, err := CollectTLS(ctx, opts.TLSPaths, opts.TLSEndpoints)
			if err != nil {
				return err
			}
			facts.TLSCerts = certs
			return nil
		})

		record("container_packages", func(ctx context.Context) error {
			packages, err := CollectContainerPackages(ctx, facts.Docker, opts.DockerSocket)
			if err != nil {
				return err
			}
			facts.ContainerPackages = packages
			return nil
		})

		record("stale_libraries", func(ctx context.Context) error {
			stale, err := CollectStaleLibraries(ctx, facts.Processes, facts.Services, facts.Ports)
			if err != nil {
				return err
			}
			facts.StaleLibraries = stale
			return nil
		})
	}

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
