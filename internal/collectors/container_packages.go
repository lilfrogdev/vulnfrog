package collectors

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
	var name, status, version, arch, origin, maintainer string
	containerUbuntu := strings.Contains(strings.ToLower(ctr.Image), "ubuntu")
	inferredFallback := make([]bool, 0)

	flush := func() {
		if name != "" && version != "" && status == "install ok installed" {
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
			packages = append(packages, models.ContainerPackageInfo{
				ContainerID:   ctr.ID,
				ContainerName: ctr.Name,
				Image:         ctr.Image,
				Name:          name,
				Version:       version,
				Arch:          arch,
				Ecosystem:     ecosystem,
				Manager:       "dpkg",
				Origin:        preservedOrigin,
			})
			inferredFallback = append(inferredFallback, inferred)
		}
		name, status, version, arch, origin, maintainer = "", "", "", "", "", ""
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
		case "Origin":
			origin = strings.TrimSpace(value)
		case "Maintainer":
			maintainer = strings.TrimSpace(value)
		}
	}
	flush()
	if containerUbuntu {
		for i, inferred := range inferredFallback {
			if inferred && packages[i].Ecosystem == "Debian" {
				packages[i].Ecosystem = "Ubuntu"
			}
		}
	}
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

	type result struct {
		ctr                                  models.DockerContainer
		packages                             []models.ContainerPackageInfo
		truncated, success, failed, canceled bool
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
		for _, path := range []string{"/var/lib/dpkg/status", "/lib/apk/db/installed"} {
			if ctx.Err() != nil {
				r.canceled = true
				return
			}
			raw, truncated, err := dockerReadContainerFile(ctx, ctr.ID, path, socketPath)
			if isMissingPackageDB(err, path) {
				continue
			}
			if err != nil {
				if ctx.Err() != nil {
					r.canceled = true
					return
				}
				r.failed = true
				return
			}
			r.success = true
			r.truncated = truncated
			if path == "/var/lib/dpkg/status" {
				r.packages = ParseDpkgStatus(raw, ctr)
			} else {
				r.packages = ParseApkInstalled(raw, ctr)
			}
			return
		}
	})
	successes, failures, canceled := 0, 0, 0
	truncated := false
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
			continue
		}
		successes++
		truncated = truncated || r.truncated
		ctr := docker.Containers[i]
		for _, pkg := range r.packages {
			pkg.ContainerID, pkg.ContainerName = ctr.ID, ctr.Name
			packages = append(packages, pkg)
		}
	}
	if checked > 0 && successes == 0 && failures > 0 && canceled == 0 {
		return packages, statusError(models.CollectorStatusUnavailable, fmt.Errorf("container package read failed for %d container(s)", failures))
	}
	if failures > 0 || canceled > 0 || truncated || running > checked {
		return packages, statusError(models.CollectorStatusPartial,
			fmt.Errorf("container package scan incomplete: %d read failure(s), %d of %d container(s) checked", failures, checked-canceled, running))
	}
	return packages, nil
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

func dockerReadContainerFile(ctx context.Context, containerID, filePath, socketPath string) (string, bool, error) {
	cctx, cancel := context.WithTimeout(ctx, containerPackageTimeout)
	defer cancel()
	target := "http://docker/containers/" + url.PathEscape(containerID) + "/archive?path=" + url.QueryEscape(filePath)
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return "", false, err
	}
	resp, err := dockerSocketClient(socketPath).Do(req)
	if err != nil {
		return dockerExecCat(ctx, containerID, filePath, socketPath)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound && isArchiveMissingFileBody(body) {
			return "", false, errContainerFileNotFound
		}
		return dockerExecCat(ctx, containerID, filePath, socketPath)
	}
	data, truncated, err := readArchiveRegularFile(resp.Body)
	resp.Body.Close()
	if err != nil {
		return dockerExecCat(ctx, containerID, filePath, socketPath)
	}
	return data, truncated, nil
}

func isArchiveMissingFileBody(body []byte) bool {
	msg := strings.ToLower(string(body))
	if strings.Contains(msg, "no such container") {
		return false
	}
	return strings.Contains(msg, "could not find the file") ||
		strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "not found in container")
}

func readArchiveRegularFile(r io.Reader) (string, bool, error) {
	tr := tar.NewReader(io.LimitReader(r, maxContainerPackageBytes+65536))
	for {
		hdr, err := tr.Next()
		if err != nil {
			return "", false, fmt.Errorf("read package archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxContainerPackageBytes))
		if err != nil {
			return "", false, err
		}
		io.CopyN(io.Discard, r, 8192)
		if hdr.Size > maxContainerPackageBytes {
			return trimToStanzaBoundary(string(data)), true, nil
		}
		return string(data), false, nil
	}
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
	if errors.Is(err, errContainerFileNotFound) {
		return true
	}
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
