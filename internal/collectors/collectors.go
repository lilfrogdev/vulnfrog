package collectors

import (
	"context"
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
		if strings.HasPrefix(entry, "PATH=") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, safePathEnv)
}

type Options struct {
	DockerSocket   string
	TLSPaths       []string
	TLSEndpoints   []string
	CommandTimeout time.Duration
}

func CollectAll(ctx context.Context, opts Options) models.SnapshotFacts {
	if opts.CommandTimeout <= 0 {
		opts.CommandTimeout = 8 * time.Second
	}
	if opts.DockerSocket == "" {
		opts.DockerSocket = "/var/run/docker.sock"
	}

	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{IPs: []string{}},
		Ports:    []models.ListeningSocket{},
		Firewall: models.FirewallPosture{Rules: []models.FirewallRule{}},
		Docker:   models.DockerPosture{Containers: []models.DockerContainer{}},
		Packages: []models.PackageInfo{},
		TLSCerts: []models.TLSCertInfo{},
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
			st.Error = err.Error()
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

	facts.Packages = refinePackageEcosystems(facts.Packages, facts.Host.Distro, facts.Host.DistroVersion)
	facts.Ports = CorrelateSocketsWithDocker(facts.Ports, facts.Docker)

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
	if facts.Host.IPs == nil {
		facts.Host.IPs = []string{}
	}

	return facts
}
