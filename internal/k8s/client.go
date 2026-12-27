package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

type Client struct {
	cfg        ClientConfig
	baseURL    string
	httpClient *http.Client
	policy     netutil.EgressPolicy
}

func NewClient(cfg ClientConfig) (*Client, error) {
	if ctx := strings.TrimSpace(cfg.APIServer); ctx == "" {
		return nil, errors.New("kubernetes API server is required")
	}
	if strings.ContainsAny(cfg.BearerToken, "\r\n") {
		return nil, errors.New("kubernetes bearer token contains newline")
	}
	policy := policyFromFlags(cfg.AllowLoopback, cfg.AllowPrivate)
	serverURL, err := validateHTTPSURL(policy, cfg.APIServer)
	if err != nil {
		return nil, fmt.Errorf("invalid kubernetes API server: %w", err)
	}
	baseURL := serverURL.Scheme + "://" + serverURL.Host + serverURL.Path
	cfg.APIServer = baseURL

	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.PageLimit <= 0 {
		cfg.PageLimit = DefaultPageLimit
	}
	if cfg.PageLimit > MaxPageLimit {
		cfg.PageLimit = MaxPageLimit
	}
	if cfg.MaxPagesPerResource <= 0 {
		cfg.MaxPagesPerResource = DefaultMaxPages
	}
	if cfg.MaxObjectsPerResource <= 0 {
		cfg.MaxObjectsPerResource = DefaultMaxObjects
	}
	if cfg.MaxPageBytes <= 0 {
		cfg.MaxPageBytes = DefaultMaxPageBytes
	}
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = DefaultMaxTotalBytes
	}

	tlsCfg := netutil.ClientTLSConfigWithMinVersion(cfg.TLSMinVersion)
	if len(cfg.CACertPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CACertPEM) {
			return nil, fmt.Errorf("%w: invalid kubernetes CA certificate PEM", ErrInvalidKubeconfig)
		}
		tlsCfg.RootCAs = pool
	}
	if len(cfg.ClientCertPEM) > 0 || len(cfg.ClientKeyPEM) > 0 {
		if len(cfg.ClientCertPEM) == 0 || len(cfg.ClientKeyPEM) == 0 {
			return nil, fmt.Errorf("%w: kubernetes client certificate and key must both be provided", ErrInvalidKubeconfig)
		}
		cert, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid kubernetes client certificate or key", ErrInvalidKubeconfig)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	policy.FollowRedirects = false
	policy.ProxyFromEnv = false
	httpClient := policy.Client(cfg.Timeout, tlsCfg)
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &Client{
		cfg:        cfg,
		baseURL:    baseURL,
		httpClient: httpClient,
		policy:     policy,
	}, nil
}

type apiMetadata struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

type apiList struct {
	Items    []json.RawMessage `json:"items"`
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
}

type apiNamespace struct {
	Metadata apiMetadata `json:"metadata"`
}

type apiNode struct {
	Metadata apiMetadata `json:"metadata"`
	Spec     struct {
		ProviderID string `json:"providerID"`
	} `json:"spec"`
	Status struct {
		NodeInfo struct {
			KubeletVersion string `json:"kubeletVersion"`
			OSImage        string `json:"osImage"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

type apiCapabilities struct {
	Add  []string `json:"add"`
	Drop []string `json:"drop"`
}

type apiContainerSecurityContext struct {
	Privileged               *bool            `json:"privileged"`
	AllowPrivilegeEscalation *bool            `json:"allowPrivilegeEscalation"`
	ReadOnlyRootFilesystem   *bool            `json:"readOnlyRootFilesystem"`
	RunAsNonRoot             *bool            `json:"runAsNonRoot"`
	RunAsUser                *int64           `json:"runAsUser"`
	Capabilities             *apiCapabilities `json:"capabilities"`
}

type apiVolumeMount struct {
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
	ReadOnly  bool   `json:"readOnly"`
}

type apiContainerPort struct {
	HostPort int `json:"hostPort"`
}

type apiContainer struct {
	Name            string                       `json:"name"`
	Image           string                       `json:"image"`
	Ports           []apiContainerPort           `json:"ports"`
	SecurityContext *apiContainerSecurityContext `json:"securityContext"`
	VolumeMounts    []apiVolumeMount             `json:"volumeMounts"`
}

type apiContainerStatus struct {
	Name    string `json:"name"`
	ImageID string `json:"imageID"`
}

type apiPodSecurityContext struct {
	RunAsNonRoot *bool  `json:"runAsNonRoot"`
	RunAsUser    *int64 `json:"runAsUser"`
}

type apiVolume struct {
	Name     string `json:"name"`
	HostPath *struct {
		Path string `json:"path"`
	} `json:"hostPath"`
}

type apiPodSpec struct {
	NodeName                     string                 `json:"nodeName"`
	ServiceAccountName           string                 `json:"serviceAccountName"`
	AutomountServiceAccountToken *bool                  `json:"automountServiceAccountToken"`
	HostPID                      bool                   `json:"hostPID"`
	HostNetwork                  bool                   `json:"hostNetwork"`
	HostIPC                      bool                   `json:"hostIPC"`
	SecurityContext              *apiPodSecurityContext `json:"securityContext"`
	Containers                   []apiContainer         `json:"containers"`
	InitContainers               []apiContainer         `json:"initContainers"`
	EphemeralContainers          []apiContainer         `json:"ephemeralContainers"`
	Volumes                      []apiVolume            `json:"volumes"`
}

type apiPod struct {
	Metadata apiMetadata        `json:"metadata"`
	Spec     apiPodSpec         `json:"spec"`
	Status   apiPodObjectStatus `json:"status"`
}

type apiPodObjectStatus struct {
	ContainerStatuses          []apiContainerStatus `json:"containerStatuses"`
	InitContainerStatuses      []apiContainerStatus `json:"initContainerStatuses"`
	EphemeralContainerStatuses []apiContainerStatus `json:"ephemeralContainerStatuses"`
}

type apiServiceAccount struct {
	Metadata                     apiMetadata `json:"metadata"`
	AutomountServiceAccountToken *bool       `json:"automountServiceAccountToken"`
}

type flexTargetPort string

func (p *flexTargetPort) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*p = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*p = flexTargetPort(s)
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*p = flexTargetPort(strconv.Itoa(n))
	return nil
}

type apiService struct {
	Metadata apiMetadata `json:"metadata"`
	Spec     struct {
		Type     string            `json:"type"`
		Selector map[string]string `json:"selector"`
		Ports    []struct {
			Name       string         `json:"name"`
			Protocol   string         `json:"protocol"`
			Port       int            `json:"port"`
			TargetPort flexTargetPort `json:"targetPort"`
			NodePort   int            `json:"nodePort"`
		} `json:"ports"`
	} `json:"spec"`
}

type apiDaemonSetSpec struct {
	Template struct {
		Metadata apiMetadata `json:"metadata"`
		Spec     apiPodSpec  `json:"spec"`
	} `json:"template"`
}

type apiDaemonSet struct {
	Metadata apiMetadata      `json:"metadata"`
	Spec     apiDaemonSetSpec `json:"spec"`
}

type apiPolicyRule struct {
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	Verbs         []string `json:"verbs"`
	ResourceNames []string `json:"resourceNames"`
}

type apiRole struct {
	Metadata apiMetadata     `json:"metadata"`
	Rules    []apiPolicyRule `json:"rules"`
}

type apiRoleBinding struct {
	Metadata apiMetadata `json:"metadata"`
	RoleRef  struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"subjects"`
}

func boolPtrValue(p *bool) bool {
	return p != nil && *p
}

func convertContainerSecurityContext(sc *apiContainerSecurityContext) *ContainerSecurityContext {
	if sc == nil {
		return nil
	}
	out := &ContainerSecurityContext{
		Privileged:               sc.Privileged,
		AllowPrivilegeEscalation: sc.AllowPrivilegeEscalation,
		ReadOnlyRootFilesystem:   sc.ReadOnlyRootFilesystem,
		RunAsNonRoot:             sc.RunAsNonRoot,
		RunAsUser:                sc.RunAsUser,
	}
	if sc.Capabilities != nil {
		out.AddCapabilities = append([]string(nil), sc.Capabilities.Add...)
		out.DropCapabilities = append([]string(nil), sc.Capabilities.Drop...)
	}
	return out
}

func parseImageDigest(image, imageID string) string {
	for _, candidate := range []string{imageID, image} {
		idx := strings.Index(candidate, "@sha256:")
		if idx >= 0 {
			digest := candidate[idx+1:]
			if digest != "" {
				return digest
			}
		}
	}
	if idx := strings.Index(imageID, "sha256:"); idx >= 0 {
		digest := imageID[idx:]
		if end := strings.IndexAny(digest, " /"); end >= 0 {
			digest = digest[:end]
		}
		return digest
	}
	return ""
}

func convertContainer(c apiContainer, statuses map[string]string) Container {
	out := Container{
		Name:            c.Name,
		Image:           c.Image,
		SecurityContext: convertContainerSecurityContext(c.SecurityContext),
	}
	if imageID, ok := statuses[c.Name]; ok {
		out.ImageID = imageID
		out.ImageDigest = parseImageDigest(c.Image, imageID)
	} else if out.Image != "" {
		out.ImageDigest = parseImageDigest(c.Image, "")
	}
	for _, p := range c.Ports {
		if p.HostPort > 0 {
			out.HostPorts = append(out.HostPorts, p.HostPort)
		}
	}
	for _, m := range c.VolumeMounts {
		out.VolumeMounts = append(out.VolumeMounts, VolumeMount{
			Name:      m.Name,
			MountPath: m.MountPath,
			ReadOnly:  m.ReadOnly,
		})
	}
	return out
}

func statusImageIDMap(statuses []apiContainerStatus) map[string]string {
	out := make(map[string]string, len(statuses))
	for _, s := range statuses {
		if s.Name != "" {
			out[s.Name] = s.ImageID
		}
	}
	return out
}

func decodePod(raw json.RawMessage) (Pod, error) {
	var p apiPod
	if err := json.Unmarshal(raw, &p); err != nil {
		return Pod{}, err
	}
	out := Pod{
		Name:                         p.Metadata.Name,
		Namespace:                    p.Metadata.Namespace,
		NodeName:                     p.Spec.NodeName,
		ServiceAccountName:           p.Spec.ServiceAccountName,
		AutomountServiceAccountToken: p.Spec.AutomountServiceAccountToken,
		HostPID:                      p.Spec.HostPID,
		HostNetwork:                  p.Spec.HostNetwork,
		HostIPC:                      p.Spec.HostIPC,
		Labels:                       p.Metadata.Labels,
	}
	if p.Spec.SecurityContext != nil {
		out.RunAsNonRoot = p.Spec.SecurityContext.RunAsNonRoot
		out.RunAsUser = p.Spec.SecurityContext.RunAsUser
	}
	containerStatuses := statusImageIDMap(p.Status.ContainerStatuses)
	initStatuses := statusImageIDMap(p.Status.InitContainerStatuses)
	ephemeralStatuses := statusImageIDMap(p.Status.EphemeralContainerStatuses)
	for _, c := range p.Spec.Containers {
		out.Containers = append(out.Containers, convertContainer(c, containerStatuses))
	}
	for _, c := range p.Spec.InitContainers {
		out.InitContainers = append(out.InitContainers, convertContainer(c, initStatuses))
	}
	for _, c := range p.Spec.EphemeralContainers {
		out.EphemeralContainers = append(out.EphemeralContainers, convertContainer(c, ephemeralStatuses))
	}
	for _, v := range p.Spec.Volumes {
		out.Volumes = append(out.Volumes, Volume{Name: v.Name, HostPath: hostPathOf(v)})
	}
	return out, nil
}

func hostPathOf(v apiVolume) string {
	if v.HostPath == nil {
		return ""
	}
	return v.HostPath.Path
}

func decodeService(raw json.RawMessage) (Service, error) {
	var s apiService
	if err := json.Unmarshal(raw, &s); err != nil {
		return Service{}, err
	}
	out := Service{
		Name:      s.Metadata.Name,
		Namespace: s.Metadata.Namespace,
		Type:      s.Spec.Type,
		Selector:  s.Spec.Selector,
	}
	for _, p := range s.Spec.Ports {
		out.Ports = append(out.Ports, ServicePort{
			Name:       p.Name,
			Protocol:   p.Protocol,
			Port:       p.Port,
			TargetPort: string(p.TargetPort),
			NodePort:   p.NodePort,
		})
	}
	return out, nil
}

func decodeDaemonSet(raw json.RawMessage) (DaemonSet, error) {
	var d apiDaemonSet
	if err := json.Unmarshal(raw, &d); err != nil {
		return DaemonSet{}, err
	}
	out := DaemonSet{
		Name:      d.Metadata.Name,
		Namespace: d.Metadata.Namespace,
		Labels:    d.Metadata.Labels,
		HostPID:   d.Spec.Template.Spec.HostPID,
		HostNet:   d.Spec.Template.Spec.HostNetwork,
	}
	for _, group := range [][]apiContainer{
		d.Spec.Template.Spec.Containers,
		d.Spec.Template.Spec.InitContainers,
		d.Spec.Template.Spec.EphemeralContainers,
	} {
		for _, c := range group {
			if c.SecurityContext != nil && boolPtrValue(c.SecurityContext.Privileged) {
				out.Privileged = true
			}
		}
	}
	return out, nil
}

func decodePolicyRules(rules []apiPolicyRule) []PolicyRule {
	out := make([]PolicyRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, PolicyRule{
			APIGroups:     append([]string(nil), r.APIGroups...),
			Resources:     append([]string(nil), r.Resources...),
			Verbs:         append([]string(nil), r.Verbs...),
			ResourceNames: append([]string(nil), r.ResourceNames...),
		})
	}
	return out
}

func decodeRole(raw json.RawMessage, clusterScoped bool) (RBACRole, error) {
	var r apiRole
	if err := json.Unmarshal(raw, &r); err != nil {
		return RBACRole{}, err
	}
	out := RBACRole{Name: r.Metadata.Name, Rules: decodePolicyRules(r.Rules)}
	if !clusterScoped {
		out.Namespace = r.Metadata.Namespace
	}
	return out, nil
}

func decodeBinding(raw json.RawMessage, clusterScoped bool) (RBACBinding, error) {
	var b apiRoleBinding
	if err := json.Unmarshal(raw, &b); err != nil {
		return RBACBinding{}, err
	}
	out := RBACBinding{
		Name:     b.Metadata.Name,
		RoleKind: b.RoleRef.Kind,
		RoleName: b.RoleRef.Name,
	}
	if !clusterScoped {
		out.Namespace = b.Metadata.Namespace
	}
	for _, s := range b.Subjects {
		out.Subjects = append(out.Subjects, RBACSubject{
			Kind:      s.Kind,
			Name:      s.Name,
			Namespace: s.Namespace,
		})
	}
	return out, nil
}

func nodeRegion(labels map[string]string) string {
	if labels == nil {
		return ""
	}
	if v := labels["topology.kubernetes.io/region"]; v != "" {
		return v
	}
	if v := labels["failure-domain.beta.kubernetes.io/region"]; v != "" {
		return v
	}
	return ""
}

func decodeNode(raw json.RawMessage) (Node, error) {
	var n apiNode
	if err := json.Unmarshal(raw, &n); err != nil {
		return Node{}, err
	}
	return Node{
		Name:           n.Metadata.Name,
		ProviderID:     n.Spec.ProviderID,
		Region:         nodeRegion(n.Metadata.Labels),
		KubeletVersion: n.Status.NodeInfo.KubeletVersion,
		OSImage:        n.Status.NodeInfo.OSImage,
		Labels:         n.Metadata.Labels,
	}, nil
}

type resourceSpec struct {
	name       string
	path       string
	count      func(*ClusterSnapshot) int
	appendItem func(*ClusterSnapshot, json.RawMessage) error
}

func stringSliceContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func addSnapshotWarning(snap *ClusterSnapshot, msg string) {
	if msg == "" || len(snap.Warnings) >= DefaultMaxWarnings {
		return
	}
	if stringSliceContains(snap.Warnings, msg) {
		return
	}
	snap.Warnings = append(snap.Warnings, msg)
}

func addUnavailable(snap *ClusterSnapshot, name string) {
	if !stringSliceContains(snap.UnavailableResources, name) {
		snap.UnavailableResources = append(snap.UnavailableResources, name)
	}
}

func (c *Client) resourceURL(resourcePath, cont string) string {
	q := url.Values{}
	q.Set("limit", strconv.Itoa(c.cfg.PageLimit))
	if cont != "" {
		q.Set("continue", cont)
	}
	return c.baseURL + resourcePath + "?" + q.Encode()
}

func (c *Client) Collect(ctx context.Context) (ClusterSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	snap := ClusterSnapshot{
		ClusterName: c.cfg.ClusterName,
		APIServer:   c.baseURL,
		CollectedAt: time.Now().UTC(),
	}

	specs := []resourceSpec{
		{
			name:  "namespaces",
			path:  "/api/v1/namespaces",
			count: func(s *ClusterSnapshot) int { return len(s.Namespaces) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				var n apiNamespace
				if err := json.Unmarshal(raw, &n); err != nil {
					return err
				}
				s.Namespaces = append(s.Namespaces, Namespace{Name: n.Metadata.Name, Labels: n.Metadata.Labels})
				return nil
			},
		},
		{
			name:  "nodes",
			path:  "/api/v1/nodes",
			count: func(s *ClusterSnapshot) int { return len(s.Nodes) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				n, err := decodeNode(raw)
				if err != nil {
					return err
				}
				s.Nodes = append(s.Nodes, n)
				return nil
			},
		},
		{
			name:  "pods",
			path:  "/api/v1/pods",
			count: func(s *ClusterSnapshot) int { return len(s.Pods) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				p, err := decodePod(raw)
				if err != nil {
					return err
				}
				s.Pods = append(s.Pods, p)
				return nil
			},
		},
		{
			name:  "services",
			path:  "/api/v1/services",
			count: func(s *ClusterSnapshot) int { return len(s.Services) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				svc, err := decodeService(raw)
				if err != nil {
					return err
				}
				s.Services = append(s.Services, svc)
				return nil
			},
		},
		{
			name:  "serviceaccounts",
			path:  "/api/v1/serviceaccounts",
			count: func(s *ClusterSnapshot) int { return len(s.ServiceAccounts) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				var sa apiServiceAccount
				if err := json.Unmarshal(raw, &sa); err != nil {
					return err
				}
				s.ServiceAccounts = append(s.ServiceAccounts, ServiceAccount{
					Name:                         sa.Metadata.Name,
					Namespace:                    sa.Metadata.Namespace,
					AutomountServiceAccountToken: sa.AutomountServiceAccountToken,
				})
				return nil
			},
		},
		{
			name:  "daemonsets",
			path:  "/apis/apps/v1/daemonsets",
			count: func(s *ClusterSnapshot) int { return len(s.DaemonSets) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				ds, err := decodeDaemonSet(raw)
				if err != nil {
					return err
				}
				s.DaemonSets = append(s.DaemonSets, ds)
				return nil
			},
		},
		{
			name:  "roles",
			path:  "/apis/rbac.authorization.k8s.io/v1/roles",
			count: func(s *ClusterSnapshot) int { return len(s.Roles) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				r, err := decodeRole(raw, false)
				if err != nil {
					return err
				}
				s.Roles = append(s.Roles, r)
				return nil
			},
		},
		{
			name:  "rolebindings",
			path:  "/apis/rbac.authorization.k8s.io/v1/rolebindings",
			count: func(s *ClusterSnapshot) int { return len(s.RoleBindings) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				b, err := decodeBinding(raw, false)
				if err != nil {
					return err
				}
				s.RoleBindings = append(s.RoleBindings, b)
				return nil
			},
		},
		{
			name:  "clusterroles",
			path:  "/apis/rbac.authorization.k8s.io/v1/clusterroles",
			count: func(s *ClusterSnapshot) int { return len(s.ClusterRoles) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				r, err := decodeRole(raw, true)
				if err != nil {
					return err
				}
				s.ClusterRoles = append(s.ClusterRoles, r)
				return nil
			},
		},
		{
			name:  "clusterrolebindings",
			path:  "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
			count: func(s *ClusterSnapshot) int { return len(s.ClusterRoleBindings) },
			appendItem: func(s *ClusterSnapshot, raw json.RawMessage) error {
				b, err := decodeBinding(raw, true)
				if err != nil {
					return err
				}
				s.ClusterRoleBindings = append(s.ClusterRoleBindings, b)
				return nil
			},
		},
	}

	successfulResources := 0
	totalBytes := int64(0)
	stopAll := false

	for _, spec := range specs {
		if ctx.Err() != nil {
			return snap, ctx.Err()
		}
		if stopAll {
			break
		}
		hadSuccessPage := false
		cont := ""
		seenContinue := make(map[string]struct{})
		pages := 0

		for {
			if ctx.Err() != nil {
				return snap, ctx.Err()
			}
			if pages >= c.cfg.MaxPagesPerResource {
				if cont != "" {
					snap.Truncated = true
					addSnapshotWarning(&snap, fmt.Sprintf("resource %s truncated after %d pages", spec.name, pages))
				}
				break
			}
			target := c.resourceURL(spec.path, cont)
			targetURL, err := c.policy.ValidateURL(target)
			if err != nil || !strings.EqualFold(targetURL.Scheme, "https") {
				return snap, errors.New("invalid kubernetes request URL")
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				return snap, errors.New("could not build kubernetes request")
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "vulnfrog-k8s-collector")
			if c.cfg.BearerToken != "" {
				req.Header.Set("Authorization", "Bearer "+c.cfg.BearerToken)
			}
			resp, err := c.httpClient.Do(req)
			if err != nil {
				return snap, fmt.Errorf("kubernetes request failed: %w", netutil.RedactURLError(err))
			}

			if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
				_ = resp.Body.Close()
				snap.Partial = true
				addUnavailable(&snap, spec.name)
				addSnapshotWarning(&snap, fmt.Sprintf("resource %s unavailable: HTTP %d", spec.name, resp.StatusCode))
				break
			}
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				_ = resp.Body.Close()
				return snap, fmt.Errorf("kubernetes API redirect rejected: HTTP %d", resp.StatusCode)
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				return snap, fmt.Errorf("kubernetes API request for %s failed: HTTP %d", spec.name, resp.StatusCode)
			}

			hadSuccessPage = true
			pageLimit := c.cfg.MaxPageBytes
			remainingTotal := c.cfg.MaxTotalBytes - totalBytes
			if remainingTotal < pageLimit {
				pageLimit = remainingTotal
			}
			if pageLimit <= 0 {
				_ = resp.Body.Close()
				snap.Truncated = true
				addSnapshotWarning(&snap, "kubernetes snapshot exceeded maximum total response bytes")
				stopAll = true
				break
			}
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, pageLimit+1))
			_ = resp.Body.Close()
			if readErr != nil {
				return snap, fmt.Errorf("read kubernetes response: %w", netutil.RedactURLError(readErr))
			}
			totalBytes += int64(len(data))
			if int64(len(data)) > pageLimit {
				snap.Truncated = true
				if pageLimit < c.cfg.MaxPageBytes || totalBytes >= c.cfg.MaxTotalBytes {
					addSnapshotWarning(&snap, "kubernetes snapshot exceeded maximum total response bytes")
					stopAll = true
				} else {
					addSnapshotWarning(&snap, fmt.Sprintf("resource %s page exceeded maximum size", spec.name))
				}
				break
			}
			var list apiList
			if err := json.Unmarshal(data, &list); err != nil {
				return snap, fmt.Errorf("decode %s response: %w", spec.name, err)
			}
			pages++
			allowed := c.cfg.MaxObjectsPerResource - spec.count(&snap)
			if allowed < 0 {
				allowed = 0
			}
			limitReached := false
			decoded := 0
			for _, raw := range list.Items {
				if decoded >= allowed {
					limitReached = true
					break
				}
				if err := spec.appendItem(&snap, raw); err != nil {
					return snap, fmt.Errorf("decode %s item: %w", spec.name, err)
				}
				decoded++
			}
			if limitReached {
				snap.Truncated = true
				addSnapshotWarning(&snap, fmt.Sprintf("resource %s exceeded maximum object count", spec.name))
				break
			}
			next := strings.TrimSpace(list.Metadata.Continue)
			if next == "" {
				break
			}
			if _, seen := seenContinue[next]; seen {
				snap.Partial = true
				snap.Truncated = true
				addSnapshotWarning(&snap, fmt.Sprintf("resource %s repeated continue token", spec.name))
				break
			}
			seenContinue[next] = struct{}{}
			cont = next
			if pages >= c.cfg.MaxPagesPerResource {
				snap.Truncated = true
				addSnapshotWarning(&snap, fmt.Sprintf("resource %s truncated after %d pages", spec.name, pages))
				break
			}
		}
		if hadSuccessPage {
			successfulResources++
		}
	}

	if successfulResources == 0 && len(snap.UnavailableResources) > 0 {
		return snap, fmt.Errorf("all kubernetes resource endpoints failed: %s", strings.Join(snap.UnavailableResources, ", "))
	}
	snap.CloudProvider, snap.Region = detectCloud(snap.Nodes)
	return snap, nil
}

func detectCloud(nodes []Node) (string, string) {
	if len(nodes) == 0 {
		return "unknown", ""
	}
	provider := "self-managed"
	region := ""
	for _, node := range nodes {
		if region == "" && node.Region != "" {
			region = node.Region
		}
		pid := strings.ToLower(strings.TrimSpace(node.ProviderID))
		detected := ""
		switch {
		case strings.HasPrefix(pid, "aws://"):
			detected = "eks"
		case strings.HasPrefix(pid, "gce://"):
			detected = "gke"
		case strings.HasPrefix(pid, "azure://"):
			detected = "aks"
		}
		if detected == "" {
			for k := range node.Labels {
				key := strings.ToLower(k)
				switch {
				case strings.HasPrefix(key, "eks.amazonaws.com/"):
					detected = "eks"
				case strings.HasPrefix(key, "cloud.google.com/gke-"):
					detected = "gke"
				case strings.HasPrefix(key, "kubernetes.azure.com/"):
					detected = "aks"
				}
				if detected != "" {
					break
				}
			}
		}
		if detected != "" && provider == "self-managed" {
			provider = detected
		}
	}
	return provider, region
}
