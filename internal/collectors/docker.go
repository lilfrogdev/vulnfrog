package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	maxDockerContainers       = 200
	maxDockerResponseBytes    = 4 << 20
	dockerInspectBatchSize    = 25
	maxContainerPreloadChecks = 64
)

type dockerInspectContainer struct {
	ID              string                 `json:"Id"`
	Name            string                 `json:"Name"`
	Names           []string               `json:"Names"`
	Image           string                 `json:"Image"`
	ImageID         string                 `json:"ImageID"`
	State           json.RawMessage        `json:"State"`
	Config          *dockerInspectConfig   `json:"Config"`
	HostConfig      *dockerHostConfig      `json:"HostConfig"`
	Mounts          []dockerInspectMount   `json:"Mounts"`
	Ports           []dockerSummaryPort    `json:"Ports"`
	NetworkSettings *dockerNetworkSettings `json:"NetworkSettings"`
	ImageDigest     string                 `json:"ImageDigest"`
	RepoDigests     []string               `json:"RepoDigests"`
}

type dockerInspectConfig struct {
	Image string `json:"Image"`
	User  string `json:"User"`
}

type dockerHostConfig struct {
	Privileged     bool     `json:"Privileged"`
	ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
	NetworkMode    string   `json:"NetworkMode"`
	PidMode        string   `json:"PidMode"`
	IpcMode        string   `json:"IpcMode"`
	Binds          []string `json:"Binds"`
}

type dockerInspectMount struct {
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
}

type dockerSummaryPort struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

type dockerNetworkSettings struct {
	Ports map[string][]dockerPortBinding `json:"Ports"`
}

type dockerPortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

type containerInspectStatus uint8

const (
	containerInspectVerified containerInspectStatus = iota
	containerInspectFailed
	containerInspectAmbiguous
)

func ParseDockerInspectJSON(raw []byte) ([]models.DockerContainer, error) {
	return parseDockerInspectJSONWithRuntime(raw, "docker")
}

func parseDockerInspectJSONWithRuntime(raw []byte, runtimeName string) ([]models.DockerContainer, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return []models.DockerContainer{}, nil
	}

	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		var single json.RawMessage
		if singleErr := json.Unmarshal(raw, &single); singleErr != nil {
			return nil, fmt.Errorf("parse docker json: %w", err)
		}
		items = []json.RawMessage{single}
	}

	containers := make([]models.DockerContainer, 0, len(items))
	for _, item := range items {
		var source dockerInspectContainer
		if err := json.Unmarshal(item, &source); err != nil {
			return nil, fmt.Errorf("parse docker container: %w", err)
		}
		containers = append(containers, source.toModel(runtimeName))
	}
	return containers, nil
}

func CollectDocker(ctx context.Context, socketPath string) (models.DockerPosture, error) {
	return collectDockerWithRuntime(ctx, "docker", socketPath)
}

func collectDockerWithRuntime(ctx context.Context, runtimeName, socketPath string) (models.DockerPosture, error) {
	posture, _, err := collectDockerWithOptions(ctx, runtimeName, socketPath, false)
	return posture, err
}

func collectDockerWithOptions(ctx context.Context, runtimeName, socketPath string, preloadCheck bool) (models.DockerPosture, bool, error) {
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

	posture := models.DockerPosture{
		Available:  false,
		Containers: []models.DockerContainer{},
	}

	if runtimeName == "docker" {
		if detected := containerdOrCrioRuntime(socketPath); detected != "" {
			posture.UnsupportedRuntime = detected
			return posture, false, statusError(models.CollectorStatusUnsupported,
				fmt.Errorf("%s socket %s is not supported; docker or podman compatibility API required", detected, socketPath))
		}
	}

	containers, sockErr := dockerContainersViaSocket(ctx, socketPath, runtimeName, preloadCheck)
	if sockErr == nil {
		posture.Available = true
		posture.Containers = containers
		return posture, true, nil
	}
	var statusErr collectorStatusError
	if errors.As(sockErr, &statusErr) && statusErr.status == models.CollectorStatusPartial {
		posture.Available = true
		posture.Containers = containers
		return posture, true, sockErr
	}

	if runtimeName == "podman" {
		if _, statErr := os.Stat(socketPath); errors.Is(statErr, fs.ErrNotExist) {
			return posture, false, statusError(models.CollectorStatusUnavailable, fmt.Errorf("podman socket not found: %s", socketPath))
		}
		return posture, false, statusError(models.CollectorStatusUnavailable, fmt.Errorf("podman daemon unreachable: %w", sockErr))
	}

	var cliContainers []models.DockerContainer
	cliContainers, cliErr := dockerContainersViaCLI(ctx)
	if cliErr == nil {
		if preloadCheck {
			applyCLIFallbackPreloadObservations(cliContainers)
		}
		posture.Available = true
		posture.Containers = cliContainers
		return posture, false, nil
	}
	var cliStatus collectorStatusError
	if errors.As(cliErr, &cliStatus) && cliStatus.status == models.CollectorStatusPartial {
		if preloadCheck {
			applyCLIFallbackPreloadObservations(cliContainers)
		}
		posture.Available = true
		posture.Containers = cliContainers
		return posture, false, cliErr
	}

	// Socket presence or CLI binary indicates Docker is installed even when unreachable.
	_, statErr := os.Stat(socketPath)
	socketPresent := statErr == nil || errors.Is(statErr, fs.ErrPermission)
	_, cliFound := lookupSafeBinary("docker")
	if socketPresent || cliFound {
		return posture, false, statusError(models.CollectorStatusUnavailable, fmt.Errorf("docker daemon unreachable: %w", sockErr))
	}
	if detected := detectContainerdOrCrioSocket(); detected != "" {
		posture.UnsupportedRuntime = detected
		return posture, false, statusError(models.CollectorStatusUnsupported,
			fmt.Errorf("%s detected without docker or podman compatibility socket", detected))
	}

	return posture, false, statusError(models.CollectorStatusUnsupported, errors.New("docker not installed"))
}

func containerdOrCrioRuntime(socketPath string) string {
	lower := strings.ToLower(filepath.Clean(socketPath))
	if strings.Contains(lower, "containerd") {
		return "containerd"
	}
	if strings.Contains(lower, "crio") {
		return "cri-o"
	}
	return ""
}

func detectContainerdOrCrioSocket() string {
	for _, candidate := range []string{
		"/run/containerd/containerd.sock",
		"/var/run/containerd/containerd.sock",
		"/run/crio/crio.sock",
		"/var/run/crio/crio.sock",
	} {
		if info, err := os.Stat(candidate); err == nil && info.Mode()&os.ModeSocket != 0 {
			if strings.Contains(candidate, "crio") {
				return "cri-o"
			}
			return "containerd"
		}
	}
	return ""
}

func (container dockerInspectContainer) toModel(runtimeName string) models.DockerContainer {
	if runtimeName != "podman" {
		runtimeName = "docker"
	}
	name := container.Name
	if name == "" && len(container.Names) > 0 {
		name = container.Names[0]
	}

	image := container.Image
	imageID := strings.TrimSpace(container.ImageID)
	user := ""
	if container.Config != nil {
		if container.Config.Image != "" {
			if imageID == "" && strings.HasPrefix(container.Image, "sha256:") {
				imageID = container.Image
			}
			image = container.Config.Image
		}
		user = container.Config.User
	}
	if imageID == "" && strings.HasPrefix(container.Image, "sha256:") {
		imageID = container.Image
	}

	rawID := strings.TrimSpace(container.ID)
	fullID := ""
	if isValidFullContainerID(rawID) {
		fullID = strings.ToLower(rawID)
	}
	result := models.DockerContainer{
		ID:            shortContainerID(rawID),
		FullID:        fullID,
		Runtime:       runtimeName,
		Name:          strings.TrimPrefix(name, "/"),
		Image:         image,
		ImageID:       imageID,
		ImageDigest:   extractImageDigest(image, container.ImageDigest, container.RepoDigests),
		State:         dockerState(container.State),
		User:          user,
		RunningAsRoot: isRootUser(user),
		Mounts:        []string{},
		Ports:         []models.DockerPortBinding{},
	}

	mountSeen := map[string]bool{}
	addMount := func(display, key string) {
		display = strings.TrimSpace(display)
		if display == "" {
			return
		}
		if key == "" {
			key = display
		}
		if mountSeen[key] {
			return
		}
		mountSeen[key] = true
		result.Mounts = append(result.Mounts, display)
		if strings.Contains(display, "docker.sock") || strings.Contains(key, "docker.sock") {
			result.DockerSock = true
		}
	}

	for _, mount := range container.Mounts {
		addMount(mount.Source+":"+mount.Destination, mount.Source+"|"+mount.Destination)
	}

	if container.HostConfig != nil {
		for _, bind := range container.HostConfig.Binds {
			source, destination := splitDockerBind(bind)
			addMount(bind, source+"|"+destination)
		}
		result.Privileged = container.HostConfig.Privileged
		result.ReadOnlyRootfs = container.HostConfig.ReadonlyRootfs
		result.HostNetwork = strings.EqualFold(container.HostConfig.NetworkMode, "host")
		result.HostPID = strings.EqualFold(container.HostConfig.PidMode, "host")
		result.HostIPC = strings.EqualFold(container.HostConfig.IpcMode, "host")
	}

	portSeen := map[string]bool{}
	addPort := func(binding models.DockerPortBinding) {
		if binding.HostPort <= 0 || binding.ContainerPort <= 0 {
			return
		}
		key := fmt.Sprintf("%s|%d|%d|%s", binding.HostIP, binding.HostPort, binding.ContainerPort, binding.Protocol)
		if portSeen[key] {
			return
		}
		portSeen[key] = true
		result.Ports = append(result.Ports, binding)
	}

	for _, port := range container.Ports {
		addPort(models.DockerPortBinding{
			HostIP:        port.IP,
			HostPort:      port.PublicPort,
			ContainerPort: port.PrivatePort,
			Protocol:      strings.ToLower(port.Type),
		})
	}

	if container.NetworkSettings != nil {
		for key, bindings := range container.NetworkSettings.Ports {
			containerPort, protocol := parseDockerPortKey(key)
			for _, binding := range bindings {
				hostPort, err := strconv.Atoi(strings.TrimSpace(binding.HostPort))
				if err != nil {
					continue
				}
				addPort(models.DockerPortBinding{
					HostIP:        binding.HostIP,
					HostPort:      hostPort,
					ContainerPort: containerPort,
					Protocol:      protocol,
				})
			}
		}
	}

	return result
}

var dockerClients = struct {
	sync.Mutex
	clients map[string]*http.Client
}{clients: make(map[string]*http.Client)}

var ociManifestDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// extractImageDigest returns only validated manifest digests from @sha256 references, never config IDs.
func extractImageDigest(imageRef, explicit string, repoDigests []string) string {
	candidates := make([]string, 0, len(repoDigests)+2)
	candidates = append(candidates, explicit)
	candidates = append(candidates, imageRef)
	candidates = append(candidates, repoDigests...)
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		idx := strings.Index(candidate, "@sha256:")
		if idx < 0 {
			continue
		}
		digest := candidate[idx+1:]
		if ociManifestDigestPattern.MatchString(digest) {
			return digest
		}
	}
	return ""
}

func dockerSocketClient(socketPath string) *http.Client {
	if socketPath == "" {
		socketPath = "/var/run/docker.sock"
	}
	dockerClients.Lock()
	defer dockerClients.Unlock()
	if c := dockerClients.clients[socketPath]; c != nil {
		return c
	}
	if len(dockerClients.clients) >= 8 {
		for path, c := range dockerClients.clients {
			delete(dockerClients.clients, path)
			c.CloseIdleConnections()
			break
		}
	}
	transport := &http.Transport{MaxIdleConns: 4, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	dockerClients.clients[socketPath] = client
	return client
}
func parseDockerSingleContainerJSON(raw []byte) (models.DockerContainer, error) {
	return parseDockerSingleContainerJSONWithRuntime(raw, "docker")
}

func parseDockerSingleContainerJSONWithRuntime(raw []byte, runtimeName string) (models.DockerContainer, error) {
	var source dockerInspectContainer
	if err := json.Unmarshal(raw, &source); err != nil {
		return models.DockerContainer{}, err
	}
	model := source.toModel(runtimeName)
	if model.ID == "" {
		return models.DockerContainer{}, errors.New("empty container inspect payload")
	}
	return model, nil
}

func dockerContainersViaSocket(ctx context.Context, socketPath, runtimeName string, preloadCheck bool) ([]models.DockerContainer, error) {
	client := dockerSocketClient(socketPath)

	body, err := dockerGet(ctx, client, "http://docker/containers/json")
	if err != nil {
		return nil, err
	}

	containers, err := parseDockerInspectJSONWithRuntime(body, runtimeName)
	if err != nil {
		return nil, err
	}
	listedIDCounts := make(map[string]int, len(containers))
	for i := range containers {
		if !isValidFullContainerID(containers[i].FullID) {
			continue
		}
		listedIDCounts[strings.ToLower(containers[i].FullID)]++
	}
	truncated := false
	if len(containers) > maxDockerContainers {
		containers = containers[:maxDockerContainers]
		truncated = true
	}

	inspectStates := make([]containerInspectStatus, len(containers))
	var failedInspects atomic.Int32
	parallelFor(len(containers), 4, func(i int) {
		container := containers[i]
		if container.ID == "" {
			failedInspects.Add(1)
			inspectStates[i] = containerInspectAmbiguous
			return
		}
		raw, err := dockerGet(ctx, client, "http://docker/containers/"+url.PathEscape(container.ID)+"/json")
		if err != nil {
			failedInspects.Add(1)
			inspectStates[i] = containerInspectFailed
			return
		}
		parsed, err := parseDockerSingleContainerJSONWithRuntime(raw, runtimeName)
		if err != nil {
			failedInspects.Add(1)
			inspectStates[i] = containerInspectFailed
			return
		}
		if !isValidFullContainerID(container.FullID) || !isValidFullContainerID(parsed.FullID) ||
			!strings.EqualFold(container.FullID, parsed.FullID) {
			failedInspects.Add(1)
			inspectStates[i] = containerInspectAmbiguous
			return
		}
		inspectStates[i] = containerInspectVerified
		containers[i] = parsed
	})

	seenFullIDs := make(map[string][]int, len(containers))
	for i := range containers {
		if !isValidFullContainerID(containers[i].FullID) {
			continue
		}
		key := strings.ToLower(containers[i].FullID)
		seenFullIDs[key] = append(seenFullIDs[key], i)
	}
	markAmbiguous := func(i int) {
		if inspectStates[i] == containerInspectVerified {
			failedInspects.Add(1)
		}
		inspectStates[i] = containerInspectAmbiguous
	}
	for i := range containers {
		if isValidFullContainerID(containers[i].FullID) &&
			listedIDCounts[strings.ToLower(containers[i].FullID)] > 1 {
			markAmbiguous(i)
		}
	}
	for _, indexes := range seenFullIDs {
		if len(indexes) < 2 {
			continue
		}
		for _, i := range indexes {
			markAmbiguous(i)
		}
	}

	if preloadCheck {
		applyPreloadChecksViaSocket(ctx, runtimeName, socketPath, containers, inspectStates)
	}

	failedCount := failedInspects.Load()
	if truncated {
		err := fmt.Errorf("container list truncated at %d", maxDockerContainers)
		if failedCount > 0 {
			err = fmt.Errorf("container list truncated at %d; failed to inspect %d container(s)", maxDockerContainers, failedCount)
		}
		return containers, truncatedStatusError(models.CollectorStatusPartial, err)
	}
	if failedCount > 0 {
		return containers, statusError(models.CollectorStatusPartial, fmt.Errorf("failed to inspect %d container(s)", failedCount))
	}

	return containers, nil
}

func applyCLIFallbackPreloadObservations(containers []models.DockerContainer) {
	now := time.Now().UTC()
	for i := range containers {
		if strings.EqualFold(containers[i].State, "running") {
			containers[i].PreloadObservation = preloadObservation(models.ObservationStateUnknown, models.ObservationReasonUnsupported, "", now)
		} else {
			containers[i].PreloadObservation = preloadObservation(models.ObservationStateUnknown, models.ObservationReasonSkipped, "", now)
		}
	}
}

func applyPreloadChecksViaSocket(ctx context.Context, runtimeName, socketPath string, containers []models.DockerContainer, inspectStates []containerInspectStatus) {
	now := time.Now().UTC()
	type preloadJob struct {
		index int
		id    string
	}
	jobs := make([]preloadJob, 0)
	runningChecked := 0
	for i := range containers {
		ctr := &containers[i]
		if i >= len(inspectStates) || inspectStates[i] != containerInspectVerified {
			if ctr.PreloadObservation == nil {
				if i < len(inspectStates) && inspectStates[i] == containerInspectFailed {
					ctr.PreloadObservation = preloadObservation(models.ObservationStateUnknown, models.ObservationReasonPartial, "container_inspect_failed", now)
				} else {
					ctr.PreloadObservation = preloadObservation(models.ObservationStateUnknown, models.ObservationReasonAmbiguous, "invalid_or_conflicting_container_identity", now)
				}
			}
			continue
		}
		if !strings.EqualFold(ctr.State, "running") {
			if ctr.PreloadObservation == nil {
				ctr.PreloadObservation = preloadObservation(models.ObservationStateUnknown, models.ObservationReasonSkipped, "", now)
			}
			continue
		}
		if ctr.PreloadObservation != nil {
			continue
		}
		if !isValidFullContainerID(ctr.FullID) || (ctr.Runtime != "docker" && ctr.Runtime != "podman") {
			ctr.PreloadObservation = preloadObservation(models.ObservationStateUnknown, models.ObservationReasonAmbiguous, "invalid_or_conflicting_container_identity", now)
			continue
		}
		if runningChecked >= maxContainerPreloadChecks {
			ctr.PreloadObservation = preloadObservation(models.ObservationStateUnknown, models.ObservationReasonTruncated, "", now)
			continue
		}
		runningChecked++
		jobs = append(jobs, preloadJob{index: i, id: ctr.FullID})
	}
	if len(jobs) == 0 {
		return
	}
	source := &dockerCompatSource{runtime: runtimeName, socketPath: socketPath}
	parallelFor(len(jobs), 4, func(i int) {
		job := jobs[i]
		result := source.ReadContainerPreload(ctx, job.id)
		containers[job.index].PreloadObservation = result.Observation
		containers[job.index].PreloadSHA256 = result.SHA256
		containers[job.index].PreloadTruncated = result.Truncated
	})
}

func dockerContainersViaCLI(ctx context.Context) ([]models.DockerContainer, error) {
	out, err := runCommandCapped(ctx, maxDockerResponseBytes, "docker", "ps", "-q")
	if err != nil {
		return nil, err
	}

	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return []models.DockerContainer{}, nil
	}
	truncated := false
	if len(ids) > maxDockerContainers {
		ids = ids[:maxDockerContainers]
		truncated = true
	}

	containers := make([]models.DockerContainer, 0, len(ids))
	for start := 0; start < len(ids); start += dockerInspectBatchSize {
		end := start + dockerInspectBatchSize
		if end > len(ids) {
			end = len(ids)
		}
		args := append([]string{"inspect"}, ids[start:end]...)
		out, err = runCommandCapped(ctx, maxDockerResponseBytes, "docker", args...)
		if err != nil {
			return nil, err
		}
		parsed, err := ParseDockerInspectJSON(out)
		if err != nil {
			return nil, err
		}
		containers = append(containers, parsed...)
	}
	if truncated {
		return containers, truncatedStatusError(models.CollectorStatusPartial, fmt.Errorf("container list truncated at %d", maxDockerContainers))
	}
	return containers, nil
}

func dockerGet(ctx context.Context, client *http.Client, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Host != "docker" {
		return nil, fmt.Errorf("docker api host %q rejected", req.URL.Host)
	}
	if err := validateDockerCompatRequest(req.Method, req.URL.Path, req.URL.Query()); err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDockerResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("docker api %s: %s", resp.Status, truncateRunes(strings.TrimSpace(string(body)), 256))
	}
	contentType := resp.Header.Get("Content-Type")
	if err := validateJSONContentType(contentType); err != nil {
		return nil, fmt.Errorf("docker api returned unexpected content type %q", contentType)
	}

	return body, nil
}

func validateJSONContentType(contentType string) error {
	mediaType, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	mediaType = strings.TrimSpace(mediaType)
	if mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
		return fmt.Errorf("unexpected content type %q", contentType)
	}
	return nil
}

func dockerState(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}

	var state string
	if err := json.Unmarshal(raw, &state); err == nil {
		return state
	}

	var object struct {
		Status string `json:"Status"`
	}
	if err := json.Unmarshal(raw, &object); err == nil {
		return object.Status
	}

	return ""
}

func splitDockerBind(bind string) (string, string) {
	parts := strings.Split(bind, ":")
	switch len(parts) {
	case 0:
		return "", ""
	case 1:
		return "", parts[0]
	default:
		return parts[0], parts[1]
	}
}

func shortContainerID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func isValidFullContainerID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}

func isRootUser(user string) bool {
	user = strings.ToLower(strings.TrimSpace(user))
	return user == "" || user == "0" || user == "root" ||
		strings.HasPrefix(user, "0:") || strings.HasPrefix(user, "root:")
}

func parseDockerPortKey(key string) (int, string) {
	containerPort := 0
	protocol := "tcp"

	portPart := key
	if idx := strings.LastIndex(key, "/"); idx >= 0 {
		portPart = key[:idx]
		protocol = strings.ToLower(key[idx+1:])
	}
	if port, err := strconv.Atoi(strings.TrimSpace(portPart)); err == nil {
		containerPort = port
	}
	return containerPort, protocol
}
