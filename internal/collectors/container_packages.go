package collectors

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	containerPackageTimeout   = 2500 * time.Millisecond
	maxContainerPackageChecks = 12
	maxContainerPackageBytes  = 4 << 20
)

var containerIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{6,64}$`)

// ParseDpkgStatus parses a /var/lib/dpkg/status dump.
func ParseDpkgStatus(raw string, ctr models.DockerContainer) []models.ContainerPackageInfo {
	packages := []models.ContainerPackageInfo{}
	stanza := map[string]string{}

	flush := func() {
		name := stanza["Package"]
		version := stanza["Version"]
		if name != "" && version != "" && stanza["Status"] == "install ok installed" {
			ecosystem := "Debian"
			if strings.Contains(strings.ToLower(version), "ubuntu") {
				ecosystem = "Ubuntu"
			}
			packages = append(packages, models.ContainerPackageInfo{
				ContainerID:   ctr.ID,
				ContainerName: ctr.Name,
				Image:         ctr.Image,
				Name:          name,
				Version:       version,
				Arch:          stanza["Architecture"],
				Ecosystem:     ecosystem,
				Manager:       "dpkg",
			})
		}
		stanza = map[string]string{}
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		stanza[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	flush()
	return packages
}

// ParseApkInstalled parses a /lib/apk/db/installed dump.
func ParseApkInstalled(raw string, ctr models.DockerContainer) []models.ContainerPackageInfo {
	packages := []models.ContainerPackageInfo{}
	name, version, arch := "", "", ""

	flush := func() {
		if name != "" && version != "" {
			packages = append(packages, models.ContainerPackageInfo{
				ContainerID:   ctr.ID,
				ContainerName: ctr.Name,
				Image:         ctr.Image,
				Name:          name,
				Version:       version,
				Arch:          arch,
				Ecosystem:     "Alpine",
				Manager:       "apk",
			})
		}
		name, version, arch = "", "", ""
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if len(line) < 3 || line[1] != ':' {
			continue
		}
		switch line[0] {
		case 'P':
			name = strings.TrimSpace(line[2:])
		case 'V':
			version = strings.TrimSpace(line[2:])
		case 'A':
			arch = strings.TrimSpace(line[2:])
		}
	}
	flush()
	return packages
}

// CollectContainerPackages reads package databases inside running containers.
func CollectContainerPackages(ctx context.Context, docker models.DockerPosture, socketPath string) ([]models.ContainerPackageInfo, error) {
	packages := []models.ContainerPackageInfo{}
	if !docker.Available {
		return packages, nil
	}

	checked := 0
	for _, ctr := range docker.Containers {
		if checked >= maxContainerPackageChecks {
			break
		}
		if !containerIDPattern.MatchString(ctr.ID) || !strings.EqualFold(ctr.State, "running") {
			continue
		}
		checked++

		if raw, ok := dockerExecCat(ctx, ctr.ID, "/var/lib/dpkg/status", socketPath); ok {
			packages = append(packages, ParseDpkgStatus(raw, ctr)...)
			continue
		}
		if raw, ok := dockerExecCat(ctx, ctr.ID, "/lib/apk/db/installed", socketPath); ok {
			packages = append(packages, ParseApkInstalled(raw, ctr)...)
		}
	}
	return packages, nil
}

func dockerExecCat(ctx context.Context, containerID, path, socketPath string) (string, bool) {
	cctx, cancel := context.WithTimeout(ctx, containerPackageTimeout)
	defer cancel()

	args := []string{}
	if socketPath != "" && socketPath != "/var/run/docker.sock" {
		args = append(args, "-H", "unix://"+socketPath)
	}
	args = append(args, "exec", "--", containerID, "cat", path)

	var out cappedBuffer
	out.remaining = maxContainerPackageBytes
	cmd := commandContext(cctx, "docker", args...)
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", false
	}
	raw := out.String()
	if out.truncated {
		raw = trimToStanzaBoundary(raw)
	}
	return raw, true
}

// trimToStanzaBoundary drops a trailing partial package stanza from truncated output.
func trimToStanzaBoundary(data string) string {
	last := bytes.LastIndex([]byte(data), []byte("\n\n"))
	if last < 0 {
		return ""
	}
	return data[:last]
}

type cappedBuffer struct {
	buf       bytes.Buffer
	remaining int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.remaining > 0 {
		n := len(p)
		if n > c.remaining {
			n = c.remaining
			c.truncated = true
		}
		_, _ = c.buf.Write(p[:n])
		c.remaining -= n
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	return c.buf.String()
}
