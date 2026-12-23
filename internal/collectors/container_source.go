package collectors

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type PackageDBKind string

const (
	PackageDBKindDpkg PackageDBKind = "dpkg"
	PackageDBKindApk  PackageDBKind = "apk"
	PackageDBKindRpm  PackageDBKind = "rpm"
)

type ContainerIdentity struct {
	ID          string
	Name        string
	Image       string
	ImageID     string
	ImageDigest string
	State       string
}

type ContainerMetadata struct {
	Container models.DockerContainer
}

type ContainerSource interface {
	List(context.Context) ([]ContainerIdentity, error)
	Inspect(context.Context, string) (ContainerMetadata, error)
	ReadPackageDB(context.Context, string, PackageDBKind) ([]byte, error)
}

var errContainerPackageDBTruncated = errors.New("container package database truncated")

var containerIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{6,64}$`)

var dockerCompatContainerPath = regexp.MustCompile(`^/containers/[0-9a-fA-F]{6,64}/(json|archive)$`)

type dockerCompatSource struct {
	runtime    string
	socketPath string
}

func NewDockerCompatSource(runtimeName, socketPath string) ContainerSource {
	runtimeName = strings.ToLower(strings.TrimSpace(runtimeName))
	if runtimeName != "podman" {
		runtimeName = "docker"
	}
	if socketPath == "" {
		if runtimeName == "podman" {
			socketPath = "/run/podman/podman.sock"
		} else {
			socketPath = "/var/run/docker.sock"
		}
	}
	return &dockerCompatSource{runtime: runtimeName, socketPath: socketPath}
}

func validateDockerCompatRequest(method, path string, query url.Values) error {
	if method != http.MethodGet {
		return fmt.Errorf("docker-compatible request method %q rejected", method)
	}
	if path == "/containers/json" {
		if len(query) != 0 {
			return errors.New("docker-compatible container list query rejected")
		}
		return nil
	}
	match := dockerCompatContainerPath.FindStringSubmatch(path)
	if match == nil {
		return fmt.Errorf("docker-compatible request path %q rejected", path)
	}
	if match[1] == "json" {
		if len(query) != 0 {
			return errors.New("docker-compatible container inspect query rejected")
		}
		return nil
	}
	values, ok := query["path"]
	if !ok || len(query) != 1 || len(values) != 1 {
		return errors.New("docker-compatible archive query must contain exactly one path")
	}
	switch values[0] {
	case "/var/lib/dpkg/status", "/lib/apk/db/installed":
		return nil
	default:
		return fmt.Errorf("docker-compatible archive path %q rejected", values[0])
	}
}

func (s *dockerCompatSource) request(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	if err := validateDockerCompatRequest(http.MethodGet, path, query); err != nil {
		return nil, err
	}
	target := "http://docker" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	return dockerSocketClient(s.socketPath).Do(req)
}

func (s *dockerCompatSource) getJSON(ctx context.Context, path string, query url.Values) ([]byte, error) {
	resp, err := s.request(ctx, path, query)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDockerResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s api %s: %s", s.runtime, resp.Status, truncateRunes(strings.TrimSpace(string(body)), 256))
	}
	contentType := resp.Header.Get("Content-Type")
	if err := validateJSONContentType(contentType); err != nil {
		return nil, fmt.Errorf("%s api returned unexpected content type %q", s.runtime, contentType)
	}
	return body, nil
}

func (s *dockerCompatSource) List(ctx context.Context) ([]ContainerIdentity, error) {
	cctx, cancel := context.WithTimeout(ctx, containerPackageTimeout)
	defer cancel()
	body, err := s.getJSON(cctx, "/containers/json", nil)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		ID          string          `json:"Id"`
		Name        string          `json:"Name"`
		Names       []string        `json:"Names"`
		Image       string          `json:"Image"`
		ImageID     string          `json:"ImageID"`
		ImageDigest string          `json:"ImageDigest"`
		RepoDigests []string        `json:"RepoDigests"`
		State       json.RawMessage `json:"State"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("%s container list: %w", s.runtime, err)
	}
	truncated := len(raw) > maxDockerContainers
	if truncated {
		raw = raw[:maxDockerContainers]
	}
	identities := make([]ContainerIdentity, 0, len(raw))
	for _, c := range raw {
		name := strings.TrimPrefix(c.Name, "/")
		if name == "" && len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		image := c.Image
		imageID := strings.TrimSpace(c.ImageID)
		if imageID == "" && strings.HasPrefix(image, "sha256:") {
			imageID = image
		}
		identities = append(identities, ContainerIdentity{
			ID:          c.ID,
			Name:        name,
			Image:       image,
			ImageID:     imageID,
			ImageDigest: extractImageDigest(image, c.ImageDigest, c.RepoDigests),
			State:       dockerState(c.State),
		})
	}
	if truncated {
		return identities, truncatedStatusError(models.CollectorStatusPartial, fmt.Errorf("container list truncated at %d", maxDockerContainers))
	}
	return identities, nil
}

func (s *dockerCompatSource) Inspect(ctx context.Context, id string) (ContainerMetadata, error) {
	if !containerIDPattern.MatchString(id) {
		return ContainerMetadata{}, fmt.Errorf("invalid container id %q", truncateRunes(id, 64))
	}
	cctx, cancel := context.WithTimeout(ctx, containerPackageTimeout)
	defer cancel()
	body, err := s.getJSON(cctx, "/containers/"+id+"/json", nil)
	if err != nil {
		return ContainerMetadata{}, err
	}
	container, err := parseDockerSingleContainerJSON(body)
	if err != nil {
		return ContainerMetadata{}, err
	}
	return ContainerMetadata{Container: container}, nil
}

func (s *dockerCompatSource) ReadPackageDB(ctx context.Context, id string, kind PackageDBKind) ([]byte, error) {
	if !containerIDPattern.MatchString(id) {
		return nil, fmt.Errorf("invalid container id %q", truncateRunes(id, 64))
	}
	var dbPath, expectedBase string
	switch kind {
	case PackageDBKindDpkg:
		dbPath, expectedBase = "/var/lib/dpkg/status", "status"
	case PackageDBKindApk:
		dbPath, expectedBase = "/lib/apk/db/installed", "installed"
	case PackageDBKindRpm:
		return nil, statusError(models.CollectorStatusUnsupported, errors.New("live container rpm database decoding unsupported"))
	default:
		return nil, statusError(models.CollectorStatusUnsupported, fmt.Errorf("unsupported container package database kind %q", kind))
	}

	cctx, cancel := context.WithTimeout(ctx, containerPackageTimeout)
	defer cancel()
	query := url.Values{"path": []string{dbPath}}
	resp, err := s.request(cctx, "/containers/"+id+"/archive", query)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusNotFound && isArchiveMissingFileBody(body) {
			return nil, errContainerFileNotFound
		}
		return nil, fmt.Errorf("%s archive %s: %s: %s", s.runtime, dbPath, resp.Status, truncateRunes(strings.TrimSpace(string(body)), 256))
	}
	if contentType := strings.ToLower(resp.Header.Get("Content-Type")); !allowedArchiveContentType(contentType) {
		resp.Body.Close()
		return nil, fmt.Errorf("%s archive returned unexpected content type %q", s.runtime, contentType)
	}
	data, truncated, err := readArchiveRegularFileSafe(resp.Body, expectedBase)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if truncated {
		return []byte(trimToStanzaBoundary(string(data))), errContainerPackageDBTruncated
	}
	return data, nil
}

func allowedArchiveContentType(contentType string) bool {
	if contentType == "" {
		return true
	}
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.TrimSpace(mediaType)
	switch mediaType {
	case "application/x-tar", "application/tar", "application/octet-stream":
		return true
	default:
		return false
	}
}

func validateArchiveEntry(hdr *tar.Header) error {
	if hdr == nil {
		return errors.New("archive entry missing header")
	}
	name := strings.ReplaceAll(hdr.Name, "\\", "/")
	if name == "" || strings.HasPrefix(name, "/") {
		return fmt.Errorf("archive entry %q rejected", hdr.Name)
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == ".." {
			return fmt.Errorf("archive entry %q path traversal rejected", hdr.Name)
		}
	}
	switch hdr.Typeflag {
	case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
		return nil
	case tar.TypeSymlink, tar.TypeLink:
		return fmt.Errorf("archive entry %q symlink or hardlink rejected", hdr.Name)
	default:
		return fmt.Errorf("archive entry %q type %d rejected", hdr.Name, hdr.Typeflag)
	}
}

func readArchiveRegularFileSafe(r io.Reader, expectedBase string) ([]byte, bool, error) {
	tr := tar.NewReader(io.LimitReader(r, maxContainerPackageBytes+65536))
	entries := 0
	var fileData []byte
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if !found {
				return nil, false, errors.New("archive contains no regular file")
			}
			return fileData, false, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("read package archive: %w", err)
		}
		entries++
		if entries > 256 {
			return nil, false, errors.New("archive contains too many entries")
		}
		if err := validateArchiveEntry(hdr); err != nil {
			return nil, false, err
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if found {
			return nil, false, errors.New("archive contains multiple regular files")
		}
		name := strings.ReplaceAll(hdr.Name, "\\", "/")
		if expectedBase != "" && path.Base(name) != expectedBase {
			return nil, false, fmt.Errorf("unexpected archive entry %q: expected %q", hdr.Name, expectedBase)
		}
		found = true
		if hdr.Size > int64(maxContainerPackageBytes) {
			data, err := io.ReadAll(io.LimitReader(tr, maxContainerPackageBytes))
			if err != nil {
				return nil, false, fmt.Errorf("read package archive: %w", err)
			}
			return data, true, nil
		}
		fileData = make([]byte, hdr.Size)
		if _, err := io.ReadFull(tr, fileData); err != nil {
			return nil, false, fmt.Errorf("read package archive: %w", err)
		}
	}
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
