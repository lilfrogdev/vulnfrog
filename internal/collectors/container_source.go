package collectors

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	containerPreloadPath              = "/etc/ld.so.preload"
	maxContainerPreloadBytes          = 8 << 10
	maxContainerPreloadTarBytes       = maxContainerPreloadBytes + (16 << 10)
	maxContainerPreloadErrorBodyBytes = 4096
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
	if values[0] == "/var/lib/dpkg/status" || values[0] == "/lib/apk/db/installed" ||
		values[0] == containerPreloadPath || slices.Contains(rpmDatabasePaths, values[0]) {
		return nil
	}
	return fmt.Errorf("docker-compatible archive path %q rejected", values[0])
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
	container, err := parseDockerSingleContainerJSONWithRuntime(body, s.runtime)
	if err != nil {
		return ContainerMetadata{}, err
	}
	return ContainerMetadata{Container: container}, nil
}

func (s *dockerCompatSource) ReadPackageDB(ctx context.Context, id string, kind PackageDBKind) ([]byte, error) {
	if !containerIDPattern.MatchString(id) {
		return nil, fmt.Errorf("invalid container id %q", truncateRunes(id, 64))
	}
	var paths []string
	switch kind {
	case PackageDBKindDpkg:
		paths = []string{"/var/lib/dpkg/status"}
	case PackageDBKindApk:
		paths = []string{"/lib/apk/db/installed"}
	case PackageDBKindRpm:
		paths = rpmDatabasePaths
	default:
		return nil, statusError(models.CollectorStatusUnsupported, fmt.Errorf("unsupported container package database kind %q", kind))
	}

	cctx, cancel := context.WithTimeout(ctx, containerPackageTimeout)
	defer cancel()
	for _, dbPath := range paths {
		data, err := s.readPackageArchive(cctx, id, dbPath)
		if errors.Is(err, errContainerFileNotFound) {
			continue
		}
		if kind != PackageDBKindRpm && errors.Is(err, errContainerPackageDBTruncated) {
			data = []byte(trimToStanzaBoundary(string(data)))
		}
		return data, err
	}
	return nil, errContainerFileNotFound
}

func (s *dockerCompatSource) readPackageArchive(ctx context.Context, id, dbPath string) ([]byte, error) {
	query := url.Values{"path": []string{dbPath}}
	resp, err := s.request(ctx, "/containers/"+id+"/archive", query)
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
	data, truncated, err := readArchiveRegularFileSafe(resp.Body, path.Base(dbPath))
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if truncated {
		return data, errContainerPackageDBTruncated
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

func isArchiveMissingSpecificPathBody(body []byte, targetPath string) bool {
	target := strings.TrimSpace(targetPath)
	if target == "" {
		return false
	}
	base := path.Base(target)
	if base == "" || base == "." || base == "/" {
		return false
	}
	raw := strings.TrimSpace(string(body))
	if raw == "" {
		return false
	}
	msg := raw
	var payload map[string]any
	if json.Unmarshal(body, &payload) == nil {
		if m, ok := payload["message"].(string); ok {
			msg = strings.TrimSpace(m)
		}
	}
	if msg == "" || strings.Contains(strings.ToLower(msg), "no such container") {
		return false
	}
	if archiveMessageHasOtherAbsolutePath(msg, target) {
		return false
	}
	for _, clause := range strings.FieldsFunc(msg, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r'
	}) {
		if archiveClauseMatchesMissingTarget(strings.TrimSpace(clause), target, base) {
			return true
		}
	}
	return false
}

func archiveMessageHasOtherAbsolutePath(msg, target string) bool {
	for i := 0; i < len(msg); i++ {
		if msg[i] != '/' {
			continue
		}
		if i > 0 && isArchivePathTokenByte(msg[i-1]) {
			continue
		}
		if i+1 >= len(msg) || !isArchivePathTokenByte(msg[i+1]) || msg[i+1] == '/' {
			continue
		}
		end := i + 1
		for end < len(msg) && isArchivePathTokenByte(msg[end]) {
			end++
		}
		if msg[i:end] != target {
			return true
		}
		i = end - 1
	}
	return false
}

func archiveClauseMatchesMissingTarget(clause, target, base string) bool {
	if clause == "" {
		return false
	}
	lower := strings.ToLower(clause)
	if idx := strings.Index(lower, "could not find the file "); idx >= 0 {
		pos := idx + len("could not find the file ")
		for pos < len(clause) && clause[pos] == ' ' {
			pos++
		}
		if end, ok := matchArchiveTargetAt(clause, pos, target, base); ok && archiveTrailAllowed(clause[end:]) {
			return true
		}
	}
	if idx := strings.Index(lower, " not found in container"); idx > 0 {
		if archiveTrailAllowed(clause[idx+len(" not found "):]) && matchArchiveTargetBefore(clause, idx, target, base) {
			return true
		}
	}
	if idx := strings.Index(lower, ": no such file"); idx > 0 {
		after := idx + len(": no such file")
		if strings.HasPrefix(lower[after:], " or directory") {
			after += len(" or directory")
		}
		if strings.TrimRight(strings.TrimSpace(clause[after:]), ".)'\"") == "" &&
			matchArchiveTargetBefore(clause, idx, target, base) {
			return true
		}
	}
	for start := 0; start < len(lower); {
		rel := strings.Index(lower[start:], "no such file")
		if rel < 0 {
			break
		}
		pos := start + rel + len("no such file")
		if strings.HasPrefix(lower[pos:], " or directory") {
			pos += len(" or directory")
		}
		if pos < len(clause) && clause[pos] == ':' {
			pos++
		}
		spaces := 0
		for pos < len(clause) && clause[pos] == ' ' {
			pos++
			spaces++
		}
		if spaces > 0 {
			if end, ok := matchArchiveTargetAt(clause, pos, target, base); ok && archiveTrailAllowed(clause[end:]) {
				return true
			}
		}
		start = start + rel + len("no such file")
	}
	return false
}

func archiveTrailAllowed(trail string) bool {
	trimmed := strings.TrimSpace(trail)
	if strings.TrimRight(trimmed, ".)'\"") == "" {
		return true
	}
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "in container") {
		return false
	}
	rest := trimmed[len("in container"):]
	if rest == "" || strings.TrimRight(rest, ".)'\"") == "" {
		return true
	}
	if rest[0] != ' ' && rest[0] != ':' {
		return false
	}
	id := strings.TrimRight(strings.TrimSpace(strings.TrimLeft(rest, ":")), ".)'\"")
	return len(strings.Fields(id)) <= 1
}

func matchArchiveTargetAt(s string, pos int, target, base string) (int, bool) {
	if pos < 0 || pos >= len(s) {
		return 0, false
	}
	var quote byte
	if s[pos] == '"' || s[pos] == '\'' {
		quote = s[pos]
		pos++
	}
	for _, want := range []string{target, base} {
		if !strings.HasPrefix(s[pos:], want) {
			continue
		}
		end := pos + len(want)
		if quote != 0 {
			if end >= len(s) || s[end] != quote {
				continue
			}
			end++
		}
		if end >= len(s) || archivePathAfterBoundary(s[end]) {
			return end, true
		}
	}
	return 0, false
}

func matchArchiveTargetBefore(s string, end int, target, base string) bool {
	if end <= 0 || end > len(s) {
		return false
	}
	var quote byte
	if s[end-1] == '"' || s[end-1] == '\'' {
		quote = s[end-1]
		end--
	}
	for _, want := range []string{target, base} {
		start := end - len(want)
		if start < 0 || s[start:end] != want {
			continue
		}
		if quote != 0 {
			if start == 0 || s[start-1] != quote {
				continue
			}
			start--
		}
		if start == 0 || archivePathBeforeBoundary(s[start-1]) {
			return true
		}
	}
	return false
}

func isArchivePathTokenByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-' || b == '/'
}

func archivePathBeforeBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '"', '\'', ':':
		return true
	}
	return false
}

func archivePathAfterBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '"', '\'', ':', ',', ')':
		return true
	}
	return false
}

func readArchiveRegularFileCapped(r io.Reader, expectedBase string, maxFileBytes, maxTarBytes int64) ([]byte, bool, error) {
	if maxFileBytes < 0 || maxTarBytes < 0 {
		return nil, false, errors.New("invalid archive caps")
	}
	tr := tar.NewReader(io.LimitReader(r, maxTarBytes))
	entries := 0
	found := false
	var fileData []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if !found {
				return nil, false, errors.New("archive contains no regular file")
			}
			return fileData, false, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("read preload archive: %w", err)
		}
		entries++
		if entries > 16 {
			return nil, false, errors.New("archive contains too many entries")
		}
		if err := validateArchiveEntry(hdr); err != nil {
			return nil, false, err
		}
		if hdr.Size < 0 {
			return nil, false, errors.New("archive entry has negative size")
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
		if hdr.Size > maxFileBytes {
			prefix := make([]byte, maxFileBytes)
			if _, err := io.ReadFull(tr, prefix); err != nil {
				return nil, false, fmt.Errorf("read preload archive prefix: %w", err)
			}
			return prefix, true, nil
		}
		fileData = make([]byte, hdr.Size)
		if _, err := io.ReadFull(tr, fileData); err != nil {
			return nil, false, fmt.Errorf("read preload archive: %w", err)
		}
	}
}

type ContainerPreloadResult struct {
	Observation *models.Observation
	SHA256      string
	Truncated   bool
}

func preloadObservation(state, reason, detail string, now time.Time) *models.Observation {
	observedAt := now
	return &models.Observation{
		State:         state,
		Reason:        reason,
		SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt:    &observedAt,
		Detail:        detail,
	}
}

func (s *dockerCompatSource) ReadContainerPreload(ctx context.Context, id string) ContainerPreloadResult {
	now := time.Now().UTC()
	unknown := func() ContainerPreloadResult {
		return ContainerPreloadResult{Observation: preloadObservation(models.ObservationStateUnknown, models.ObservationReasonPartial, "", now)}
	}
	if !containerIDPattern.MatchString(id) {
		return unknown()
	}
	cctx, cancel := context.WithTimeout(ctx, containerPackageTimeout)
	defer cancel()
	query := url.Values{"path": []string{containerPreloadPath}}
	resp, err := s.request(cctx, "/containers/"+id+"/archive", query)
	if err != nil {
		return unknown()
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxContainerPreloadErrorBodyBytes+1))
		if readErr != nil || len(body) > maxContainerPreloadErrorBodyBytes {
			return unknown()
		}
		if isArchiveMissingSpecificPathBody(body, containerPreloadPath) {
			return ContainerPreloadResult{Observation: preloadObservation(models.ObservationStateAbsent, "", "", now)}
		}
		return unknown()
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return unknown()
	}
	if contentType := strings.ToLower(resp.Header.Get("Content-Type")); !allowedArchiveContentType(contentType) {
		return unknown()
	}
	data, truncated, err := readArchiveRegularFileCapped(resp.Body, path.Base(containerPreloadPath), maxContainerPreloadBytes, maxContainerPreloadTarBytes)
	if err != nil {
		return unknown()
	}
	if truncated {
		return ContainerPreloadResult{
			Observation: preloadObservation(models.ObservationStatePresent, "", "exceeds_8kib_cap_prefix_verified", now),
			Truncated:   true,
		}
	}
	sum := sha256.Sum256(data)
	return ContainerPreloadResult{
		Observation: preloadObservation(models.ObservationStatePresent, "", "", now),
		SHA256:      hex.EncodeToString(sum[:]),
	}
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
