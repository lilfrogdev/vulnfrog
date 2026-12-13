package collectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	containerPackageTimeout        = 2500 * time.Millisecond
	maxContainerPackageChecks      = 12
	maxContainerPackageBytes       = 4 << 20
	maxContainerPackageStderrBytes = 4 << 10
)

var containerIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{6,64}$`)

// ParseDpkgStatus parses a /var/lib/dpkg/status dump.
func ParseDpkgStatus(raw string, ctr models.DockerContainer) []models.ContainerPackageInfo {
	packages := []models.ContainerPackageInfo{}
	var name, status, version, arch string

	flush := func() {
		if name != "" && version != "" && status == "install ok installed" {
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
				Arch:          arch,
				Ecosystem:     ecosystem,
				Manager:       "dpkg",
			})
		}
		name, status, version, arch = "", "", "", ""
	}

	for rawLine := range strings.SplitSeq(raw, "\n") {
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
		switch strings.TrimSpace(key) {
		case "Package":
			name = strings.TrimSpace(value)
		case "Status":
			status = strings.TrimSpace(value)
		case "Version":
			version = strings.TrimSpace(value)
		case "Architecture":
			arch = strings.TrimSpace(value)
		}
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
		return packages, statusError(models.CollectorStatusUnavailable, errors.New("docker unavailable"))
	}

	running := 0
	checked := 0
	successes := 0
	failures := 0
	truncated := false

	for _, ctr := range docker.Containers {
		if !containerIDPattern.MatchString(ctr.ID) || !strings.EqualFold(ctr.State, "running") {
			continue
		}
		running++
		if checked >= maxContainerPackageChecks {
			continue
		}
		checked++

		raw, wasTruncated, err := dockerExecCat(ctx, ctr.ID, "/var/lib/dpkg/status", socketPath)
		if err == nil {
			successes++
			truncated = truncated || wasTruncated
			packages = append(packages, ParseDpkgStatus(raw, ctr)...)
			continue
		}
		if isMissingPackageDB(err, "/var/lib/dpkg/status") {
			raw, wasTruncated, err = dockerExecCat(ctx, ctr.ID, "/lib/apk/db/installed", socketPath)
			if err == nil {
				successes++
				truncated = truncated || wasTruncated
				packages = append(packages, ParseApkInstalled(raw, ctr)...)
				continue
			}
			if isMissingPackageDB(err, "/lib/apk/db/installed") {
				// Container ships no known package database; not an exec failure.
				continue
			}
		}
		failures++
		if ctx.Err() != nil {
			break
		}
	}

	if checked > 0 && successes == 0 && failures > 0 {
		return packages, statusError(models.CollectorStatusUnavailable, fmt.Errorf("container package read failed for %d container(s)", failures))
	}
	if failures > 0 || truncated || running > maxContainerPackageChecks {
		return packages, statusError(models.CollectorStatusPartial,
			fmt.Errorf("container package scan incomplete: %d exec failure(s), %d of %d container(s) checked", failures, checked, running))
	}
	return packages, nil
}

func dockerExecCat(ctx context.Context, containerID, path, socketPath string) (string, bool, error) {
	cctx, cancel := context.WithTimeout(ctx, containerPackageTimeout)
	defer cancel()

	args := []string{}
	if socketPath != "" && socketPath != "/var/run/docker.sock" {
		args = append(args, "-H", "unix://"+socketPath)
	}
	args = append(args, "exec", "--", containerID, "cat", path)

	var out cappedBuffer
	out.remaining = maxContainerPackageBytes
	var stderr cappedBuffer
	stderr.remaining = maxContainerPackageStderrBytes
	cmd := commandContext(cctx, "docker", args...)
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if cctxErr := cctx.Err(); cctxErr != nil {
			return "", out.truncated, fmt.Errorf("docker exec cat %s: %w", path, cctxErr)
		}
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = err.Error()
		}
		return "", out.truncated, fmt.Errorf("docker exec cat %s: %s: %w", path, truncateRunes(message, 256), err)
	}
	raw := out.String()
	if out.truncated {
		raw = trimToStanzaBoundary(raw)
	}
	return raw, out.truncated, nil
}

// isMissingPackageDB reports whether the exec failure means the target DB file is absent, not a daemon/exec error.
func isMissingPackageDB(err error, path string) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"failed to connect",
		"cannot connect",
		"error during connect",
		"is the docker daemon running",
		"dial unix",
		"permission denied",
	} {
		if strings.Contains(message, marker) {
			return false
		}
	}
	if path != "" {
		lowerPath := strings.ToLower(path)
		rest := strings.TrimPrefix(message, "docker exec cat "+lowerPath+":")
		if !strings.Contains(rest, lowerPath) && !strings.Contains(rest, "cat:") {
			return false
		}
	}
	return strings.Contains(message, "no such file or directory") ||
		strings.Contains(message, "can't open") ||
		strings.Contains(message, "cannot open")
}

// trimToStanzaBoundary drops a trailing partial package stanza from truncated output.
func trimToStanzaBoundary(data string) string {
	last := strings.LastIndex(data, "\n\n")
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
