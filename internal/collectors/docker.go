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
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	maxDockerContainers    = 200
	maxDockerResponseBytes = 4 << 20
	dockerInspectBatchSize = 25
)

type dockerInspectContainer struct {
	ID              string                 `json:"Id"`
	Name            string                 `json:"Name"`
	Names           []string               `json:"Names"`
	Image           string                 `json:"Image"`
	State           json.RawMessage        `json:"State"`
	Config          *dockerInspectConfig   `json:"Config"`
	HostConfig      *dockerHostConfig      `json:"HostConfig"`
	Mounts          []dockerInspectMount   `json:"Mounts"`
	Ports           []dockerSummaryPort    `json:"Ports"`
	NetworkSettings *dockerNetworkSettings `json:"NetworkSettings"`
}

type dockerInspectConfig struct {
	Image string `json:"Image"`
	User  string `json:"User"`
}

type dockerHostConfig struct {
	Privileged  bool     `json:"Privileged"`
	NetworkMode string   `json:"NetworkMode"`
	PidMode     string   `json:"PidMode"`
	IpcMode     string   `json:"IpcMode"`
	Binds       []string `json:"Binds"`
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

func ParseDockerInspectJSON(raw []byte) ([]models.DockerContainer, error) {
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
		containers = append(containers, source.toModel())
	}
	return containers, nil
}

func CollectDocker(ctx context.Context, socketPath string) (models.DockerPosture, error) {
	if socketPath == "" {
		socketPath = "/var/run/docker.sock"
	}

	posture := models.DockerPosture{
		Available:  false,
		Containers: []models.DockerContainer{},
	}

	containers, sockErr := dockerContainersViaSocket(ctx, socketPath)
	if sockErr == nil {
		posture.Available = true
		posture.Containers = containers
		return posture, nil
	}
	var statusErr collectorStatusError
	if errors.As(sockErr, &statusErr) && statusErr.status == models.CollectorStatusPartial {
		posture.Available = true
		posture.Containers = containers
		return posture, sockErr
	}

	if containers, err := dockerContainersViaCLI(ctx); err == nil {
		posture.Available = true
		posture.Containers = containers
		return posture, nil
	}

	// Socket presence or CLI binary indicates Docker is installed even when unreachable.
	_, statErr := os.Stat(socketPath)
	socketPresent := statErr == nil || errors.Is(statErr, fs.ErrPermission)
	_, cliFound := lookupSafeBinary("docker")
	if socketPresent || cliFound {
		return posture, statusError(models.CollectorStatusUnavailable, fmt.Errorf("docker daemon unreachable: %w", sockErr))
	}

	return posture, statusError(models.CollectorStatusUnsupported, errors.New("docker not installed"))
}

func (container dockerInspectContainer) toModel() models.DockerContainer {
	name := container.Name
	if name == "" && len(container.Names) > 0 {
		name = container.Names[0]
	}

	image := container.Image
	user := ""
	if container.Config != nil {
		if container.Config.Image != "" {
			image = container.Config.Image
		}
		user = container.Config.User
	}

	result := models.DockerContainer{
		ID:            shortContainerID(container.ID),
		Name:          strings.TrimPrefix(name, "/"),
		Image:         image,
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

func dockerContainersViaSocket(ctx context.Context, socketPath string) ([]models.DockerContainer, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	client := &http.Client{Transport: transport}
	defer transport.CloseIdleConnections()

	body, err := dockerGet(ctx, client, "http://docker/containers/json")
	if err != nil {
		return nil, err
	}

	containers, err := ParseDockerInspectJSON(body)
	if err != nil {
		return nil, err
	}
	if len(containers) > maxDockerContainers {
		containers = containers[:maxDockerContainers]
	}

	failedInspects := 0
	for i, container := range containers {
		if container.ID == "" {
			continue
		}
		raw, err := dockerGet(ctx, client, "http://docker/containers/"+url.PathEscape(container.ID)+"/json")
		if err != nil {
			failedInspects++
			continue
		}
		parsed, err := ParseDockerInspectJSON(raw)
		if err != nil || len(parsed) == 0 {
			failedInspects++
			continue
		}
		containers[i] = parsed[0]
	}

	if failedInspects > 0 {
		return containers, statusError(models.CollectorStatusPartial, fmt.Errorf("failed to inspect %d container(s)", failedInspects))
	}

	return containers, nil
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
	if len(ids) > maxDockerContainers {
		ids = ids[:maxDockerContainers]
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
	return containers, nil
}

func dockerGet(ctx context.Context, client *http.Client, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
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

	return body, nil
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
