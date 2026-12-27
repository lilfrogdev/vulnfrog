package analyzer

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	graphK8sMaxPods               = 2000
	graphK8sMaxImages             = 200
	graphK8sMaxPaths              = 500
	maxK8sOCIPaths                = graphK8sMaxPaths
	graphK8sMaxPathNodes          = 128
	graphK8sMaxPathEdges          = 256
	graphK8sMaxPathSignals        = 16
	graphK8sMaxPathVulns          = 25
	graphK8sMaxCVEsPerVuln        = 64
	graphK8sMaxPodGrantChecks     = 50000
	graphK8sMaxPodImageChecks     = 50000
	graphK8sMaxRuntimeEvents      = 10000
	graphK8sMaxRuntimeGroups      = 2000
	graphK8sMaxRuntimeAssignments = 50000
	graphK8sMaxRecentEvents       = 10000
	graphK8sMaxIdentifierBytes    = 256
)

type graphK8sBuildStatus struct {
	truncated bool
}

func (s *graphK8sBuildStatus) markTruncated() {
	if s != nil {
		s.truncated = true
	}
}

type K8sGraphContainer struct {
	Name        string `json:"name"`
	Kind        string `json:"kind,omitempty"`
	Image       string `json:"image"`
	ImageDigest string `json:"image_digest,omitempty"`
	Privileged  bool   `json:"privileged,omitempty"`
	HostPorts   []int  `json:"host_ports,omitempty"`
}

type K8sGraphPod struct {
	Name           string              `json:"name"`
	Namespace      string              `json:"namespace"`
	ServiceAccount string              `json:"service_account,omitempty"`
	AutomountToken bool                `json:"automount_token,omitempty"`
	Privileged     bool                `json:"privileged,omitempty"`
	HostPID        bool                `json:"host_pid,omitempty"`
	HostNetwork    bool                `json:"host_network,omitempty"`
	HostIPC        bool                `json:"host_ipc,omitempty"`
	HostPaths      []string            `json:"host_paths,omitempty"`
	Exposed        bool                `json:"exposed,omitempty"`
	ExposedPorts   []int               `json:"exposed_ports,omitempty"`
	ExposureKind   string              `json:"exposure_kind,omitempty"`
	Containers     []K8sGraphContainer `json:"containers,omitempty"`
}

type K8sGraphRBACGrant struct {
	BindingName   string   `json:"binding_name"`
	Scope         string   `json:"scope"`
	RoleKind      string   `json:"role_kind"`
	RoleName      string   `json:"role_name"`
	SubjectKind   string   `json:"subject_kind"`
	SubjectName   string   `json:"subject_name"`
	SubjectNS     string   `json:"subject_namespace,omitempty"`
	ClusterAdmin  bool     `json:"cluster_admin,omitempty"`
	Wildcard      bool     `json:"wildcard,omitempty"`
	SecretRead    bool     `json:"secret_read,omitempty"`
	PodExec       bool     `json:"pod_exec,omitempty"`
	EscalateVerbs []string `json:"escalate_verbs,omitempty"`
}

type K8sGraphInput struct {
	ClusterName   string              `json:"cluster_name"`
	CloudProvider string              `json:"cloud_provider,omitempty"`
	Pods          []K8sGraphPod       `json:"pods,omitempty"`
	RBACGrants    []K8sGraphRBACGrant `json:"rbac_grants,omitempty"`
}

type OCIGraphVuln struct {
	VulnID      string          `json:"vuln_id"`
	CVEIDs      []string        `json:"cve_ids,omitempty"`
	Severity    models.Severity `json:"severity"`
	Package     string          `json:"package"`
	Version     string          `json:"version"`
	Ecosystem   string          `json:"ecosystem"`
	Fixed       string          `json:"fixed,omitempty"`
	KEV         bool            `json:"kev,omitempty"`
	EPSSScore   float64         `json:"epss_score,omitempty"`
	LayerIndex  int             `json:"layer_index"`
	LayerDigest string          `json:"layer_digest,omitempty"`
}

type OCIGraphInput struct {
	Reference       string         `json:"reference"`
	Digest          string         `json:"digest,omitempty"`
	Vulnerabilities []OCIGraphVuln `json:"vulnerabilities,omitempty"`
}

func graphK8sClampIdentifier(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > graphK8sMaxIdentifierBytes {
		value = value[:graphK8sMaxIdentifierBytes]
	}
	return strings.Clone(value)
}

func graphK8sSanitizeContainer(container K8sGraphContainer) K8sGraphContainer {
	sanitized := container
	sanitized.Name = graphK8sClampIdentifier(container.Name)
	sanitized.Kind = graphK8sClampIdentifier(container.Kind)
	sanitized.Image = graphK8sClampIdentifier(container.Image)
	sanitized.ImageDigest = graphK8sClampIdentifier(container.ImageDigest)
	if len(container.HostPorts) > 0 {
		sanitized.HostPorts = append([]int(nil), container.HostPorts...)
	}
	return sanitized
}

func graphK8sSanitizePod(pod K8sGraphPod) K8sGraphPod {
	sanitized := pod
	sanitized.Name = graphK8sClampIdentifier(pod.Name)
	sanitized.Namespace = normalizeGraphK8sNamespace(graphK8sClampIdentifier(pod.Namespace))
	sanitized.ServiceAccount = normalizeGraphK8sServiceAccount(graphK8sClampIdentifier(pod.ServiceAccount))
	sanitized.ExposureKind = graphK8sClampIdentifier(pod.ExposureKind)
	if len(pod.ExposedPorts) > 0 {
		sanitized.ExposedPorts = append([]int(nil), pod.ExposedPorts...)
	}
	if len(pod.HostPaths) > 0 {
		sanitized.HostPaths = make([]string, 0, len(pod.HostPaths))
		for _, hostPath := range pod.HostPaths {
			sanitized.HostPaths = append(sanitized.HostPaths, graphK8sClampIdentifier(hostPath))
		}
	}
	if len(pod.Containers) > 0 {
		sanitized.Containers = make([]K8sGraphContainer, 0, len(pod.Containers))
		for _, container := range pod.Containers {
			sanitized.Containers = append(sanitized.Containers, graphK8sSanitizeContainer(container))
		}
	}
	return sanitized
}

func graphK8sSanitizeGrant(grant K8sGraphRBACGrant) K8sGraphRBACGrant {
	sanitized := grant
	sanitized.BindingName = graphK8sClampIdentifier(grant.BindingName)
	sanitized.Scope = graphK8sClampIdentifier(grant.Scope)
	sanitized.RoleKind = graphK8sClampIdentifier(grant.RoleKind)
	sanitized.RoleName = graphK8sClampIdentifier(grant.RoleName)
	sanitized.SubjectKind = graphK8sClampIdentifier(grant.SubjectKind)
	sanitized.SubjectName = graphK8sClampIdentifier(grant.SubjectName)
	sanitized.SubjectNS = graphK8sClampIdentifier(grant.SubjectNS)
	if len(grant.EscalateVerbs) > 0 {
		sanitized.EscalateVerbs = make([]string, 0, len(grant.EscalateVerbs))
		for _, verb := range grant.EscalateVerbs {
			sanitized.EscalateVerbs = append(sanitized.EscalateVerbs, graphK8sClampIdentifier(verb))
		}
	}
	return sanitized
}

func graphK8sSanitizeVuln(vuln OCIGraphVuln) OCIGraphVuln {
	sanitized := vuln
	sanitized.VulnID = graphK8sClampIdentifier(vuln.VulnID)
	sanitized.Package = graphK8sClampIdentifier(vuln.Package)
	sanitized.Version = graphK8sClampIdentifier(vuln.Version)
	sanitized.Ecosystem = graphK8sClampIdentifier(vuln.Ecosystem)
	sanitized.Fixed = graphK8sClampIdentifier(vuln.Fixed)
	sanitized.LayerDigest = graphK8sClampIdentifier(vuln.LayerDigest)
	if len(vuln.CVEIDs) > 0 {
		sanitized.CVEIDs = make([]string, 0, len(vuln.CVEIDs))
		for _, cve := range vuln.CVEIDs {
			sanitized.CVEIDs = append(sanitized.CVEIDs, graphK8sClampIdentifier(cve))
		}
	}
	return sanitized
}

func BuildK8sOCIAttackPaths(clusterName string, k8sInput *K8sGraphInput, images []OCIGraphInput, runtimeEvents []models.RuntimeEvent, opts GraphOptions) []models.AttackPath {
	paths, _ := BuildK8sOCIAttackPathsWithStatus(clusterName, k8sInput, images, runtimeEvents, opts)
	return paths
}

func BuildK8sOCIAttackPathsWithStatus(clusterName string, k8sInput *K8sGraphInput, images []OCIGraphInput, runtimeEvents []models.RuntimeEvent, opts GraphOptions) ([]models.AttackPath, bool) {
	status := &graphK8sBuildStatus{}
	if opts.Context != nil && opts.Context.Err() != nil {
		return nil, true
	}
	if k8sInput == nil && len(images) == 0 {
		return nil, false
	}
	clusterName = graphK8sClampIdentifier(clusterName)
	copiedInput := k8sInput
	if k8sInput != nil && strings.TrimSpace(k8sInput.ClusterName) != clusterName {
		copied := *k8sInput
		copied.ClusterName = clusterName
		copiedInput = &copied
	}
	b := newGraphBuilder(GraphHostInput{
		Host:          models.Host{ID: "k8s:" + graphSlug(clusterName), Hostname: clusterName},
		RuntimeEvents: runtimeEvents,
		K8sCluster:    copiedInput,
		OCIImages:     images,
	}, opts)
	if clusterName == "" {
		b.hostname = ""
	}
	paths := b.buildK8sOCIPathsWithStatus(status)
	if len(paths) == 0 {
		return nil, status.truncated
	}
	return paths, status.truncated
}

func normalizeGraphDigest(digest string) string {
	return strings.ToLower(strings.TrimSpace(digest))
}

func canonicalGraphImageRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	lower := strings.ToLower(ref)
	if strings.HasPrefix(lower, "https://") {
		ref = ref[len("https://"):]
	} else if strings.HasPrefix(lower, "http://") {
		ref = ref[len("http://"):]
	}
	if ref == "" {
		return ""
	}
	digest := ""
	if at := strings.Index(ref, "@"); at >= 0 {
		digest = strings.ToLower(ref[at:])
		ref = ref[:at]
	}
	tag := ""
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon > lastSlash {
		tag = ref[lastColon:]
		ref = ref[:lastColon]
	}
	ref = strings.ToLower(ref)
	for _, prefix := range []string{"index.docker.io/library/", "docker.io/library/", "index.docker.io/", "docker.io/"} {
		if strings.HasPrefix(ref, prefix) {
			ref = strings.TrimPrefix(ref, prefix)
			break
		}
	}
	if ref == "" {
		return ""
	}
	if tag == "" && digest == "" {
		tag = ":latest"
	}
	return ref + tag + digest
}

func normalizeGraphK8sNamespace(namespace string) string {
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		return "default"
	}
	return namespace
}

func normalizeGraphK8sServiceAccount(sa string) string {
	sa = strings.TrimSpace(sa)
	if sa == "" {
		return "default"
	}
	return sa
}

func graphK8sPodNodeID(cluster, namespace, name string) string {
	return fmt.Sprintf("k8s_pod:%s:%s:%s", cluster, namespace, name)
}

func graphK8sSANodeID(cluster, namespace, sa string) string {
	return fmt.Sprintf("k8s_sa:%s:%s:%s", cluster, namespace, sa)
}

func graphK8sRBACGrantParts(grant K8sGraphRBACGrant) (string, string, string) {
	scope := strings.TrimSpace(grant.Scope)
	if scope == "" {
		scope = "cluster"
	}
	kind := strings.TrimSpace(grant.RoleKind)
	if kind == "" {
		kind = "Role"
	}
	role := strings.TrimSpace(grant.RoleName)
	if role == "" {
		role = "unknown"
	}
	return scope, kind, role
}

func graphK8sRBACNodeID(cluster string, grant K8sGraphRBACGrant) string {
	scope, kind, role := graphK8sRBACGrantParts(grant)
	return fmt.Sprintf("k8s_rbac:%s:%s:%s:%s", cluster, scope, kind, role)
}

type graphOCIImageInfo struct {
	nodeID        string
	digest        string
	refs          []string
	label         string
	vulns         []graphK8sIndexedVuln
	topVulns      []graphK8sVulnCandidate
	topVulnsReady bool
}

type graphK8sIndexedVuln struct {
	vuln     OCIGraphVuln
	cves     []string
	sortKey  string
	kev      bool
	severity models.Severity
	epss     float64
}

type graphK8sVulnCandidate struct {
	vuln     OCIGraphVuln
	cves     []string
	sortKey  string
	kev      bool
	severity models.Severity
	epss     float64
}

func (img graphOCIImageInfo) matchesContainer(container K8sGraphContainer) bool {
	digest := normalizeGraphDigest(container.ImageDigest)
	if digest != "" && img.digest != "" {
		return digest == img.digest
	}
	ref := canonicalGraphImageRef(container.Image)
	if ref == "" {
		return false
	}
	for _, imageRef := range img.refs {
		if imageRef == ref {
			return true
		}
	}
	return false
}

type graphK8sPodInfo struct {
	pod       K8sGraphPod
	nodeID    string
	namespace string
	name      string
	sa        string
}

type graphK8sRBACGrantInfo struct {
	grant   K8sGraphRBACGrant
	nodeID  string
	sortKey string
}

type graphK8sRuntimeEvent struct {
	event        models.RuntimeEvent
	signal       graphSignal
	rule         string
	podName      string
	podNamespace string
	digest       string
	high         bool
}

type graphK8sRuntimeGroup struct {
	key      string
	pod      graphK8sPodInfo
	hasPod   bool
	eventIdx []int
}

type graphK8sCVEMeta struct {
	severity models.Severity
	kev      bool
	epss     float64
}

func (b *graphBuilder) buildK8sOCIPaths() []models.AttackPath {
	return b.buildK8sOCIPathsWithStatus(nil)
}

func (b *graphBuilder) k8sCanceled(status *graphK8sBuildStatus) bool {
	if b.opts.Context == nil || b.opts.Context.Err() == nil {
		return false
	}
	status.markTruncated()
	return true
}

func (b *graphBuilder) buildK8sOCIPathsWithStatus(status *graphK8sBuildStatus) []models.AttackPath {
	if b.k8sCanceled(status) {
		return nil
	}
	if b.k8sCluster == nil && len(b.ociImages) == 0 {
		return nil
	}
	cluster := b.graphK8sClusterSlug()
	clusterName := b.graphK8sClusterName()
	pods := b.graphK8sPods(cluster, status)
	if b.k8sCanceled(status) {
		return nil
	}
	images := b.graphOCIImages(status)
	if b.k8sCanceled(status) {
		return nil
	}
	events := b.graphK8sRecentEvents(status)
	if b.k8sCanceled(status) {
		return nil
	}
	idx := newGraphK8sEventIndex(events, b.opts.Context, status)
	paths := make([]models.AttackPath, 0, graphK8sMaxPaths)
	if b.k8sCanceled(status) {
		return nil
	}
	if remaining := graphK8sMaxPaths - len(paths); remaining > 0 {
		paths = append(paths, b.buildK8sRBACPaths(cluster, clusterName, pods, idx, remaining, status)...)
		if b.k8sCanceled(status) {
			return nil
		}
	} else if len(pods) > 0 && (len(images) > 0 || (idx != nil && len(idx.events) > 0)) {
		status.markTruncated()
	}
	if remaining := graphK8sMaxPaths - len(paths); remaining > 0 {
		paths = append(paths, b.buildK8sExposedImagePaths(cluster, clusterName, pods, images, idx, remaining, status)...)
		if b.k8sCanceled(status) {
			return nil
		}
	} else if len(pods) > 0 && len(images) > 0 {
		status.markTruncated()
	}
	if remaining := graphK8sMaxPaths - len(paths); remaining > 0 {
		paths = append(paths, b.buildK8sRuntimePodPaths(cluster, clusterName, pods, images, idx, remaining, status)...)
		if b.k8sCanceled(status) {
			return nil
		}
	} else if idx != nil && len(idx.events) > 0 {
		status.markTruncated()
	}
	if len(paths) == 0 {
		return paths
	}
	sortGraphAttackPaths(paths)
	if len(paths) > graphK8sMaxPaths {
		paths = paths[:graphK8sMaxPaths]
		status.markTruncated()
	}
	return paths
}

func (b *graphBuilder) graphK8sClusterSlug() string {
	if b.k8sCluster != nil {
		if name := graphK8sClampIdentifier(b.k8sCluster.ClusterName); name != "" {
			return graphSlug(name)
		}
	}
	if name := graphK8sClampIdentifier(b.hostname); name != "" {
		return graphSlug(strings.TrimPrefix(name, "k8s:"))
	}
	if b.hostID != "" {
		return graphSlug(graphK8sClampIdentifier(strings.TrimPrefix(b.hostID, "k8s:")))
	}
	return "unknown"
}

func (b *graphBuilder) graphK8sClusterName() string {
	if b.k8sCluster != nil {
		if name := graphK8sClampIdentifier(b.k8sCluster.ClusterName); name != "" {
			return name
		}
	}
	if name := graphK8sClampIdentifier(b.hostname); name != "" {
		if strings.HasPrefix(name, "k8s:") {
			return strings.TrimPrefix(name, "k8s:")
		}
		return name
	}
	return b.graphK8sClusterSlug()
}

func (b *graphBuilder) graphOCIImages(status *graphK8sBuildStatus) []graphOCIImageInfo {
	if b.k8sCanceled(status) {
		return nil
	}
	byID := make(map[string]*graphOCIImageInfo)
	ids := make([]string, 0)
	addRef := func(info *graphOCIImageInfo, ref string) {
		if ref == "" {
			return
		}
		for _, existing := range info.refs {
			if existing == ref {
				return
			}
		}
		info.refs = append(info.refs, ref)
	}
	for _, image := range b.ociImages {
		if b.k8sCanceled(status) {
			return nil
		}
		digest := normalizeGraphDigest(graphK8sClampIdentifier(image.Digest))
		ref := canonicalGraphImageRef(graphK8sClampIdentifier(image.Reference))
		if digest == "" && ref == "" {
			continue
		}
		nodeID := "oci_image:" + digest
		if digest == "" {
			nodeID = "oci_image:" + ref
		}
		info, ok := byID[nodeID]
		if !ok {
			label := graphK8sClampIdentifier(image.Reference)
			if label == "" {
				label = digest
			}
			info = &graphOCIImageInfo{nodeID: nodeID, digest: digest, label: label}
			byID[nodeID] = info
			ids = append(ids, nodeID)
		}
		addRef(info, ref)
		for _, vuln := range image.Vulnerabilities {
			if b.k8sCanceled(status) {
				return nil
			}
			info.vulns = append(info.vulns, graphK8sIndexVuln(vuln, b.opts, status))
		}
	}
	sort.Strings(ids)
	if len(ids) > graphK8sMaxImages {
		status.markTruncated()
	}
	out := make([]graphOCIImageInfo, 0, min(len(ids), graphK8sMaxImages))
	for _, id := range ids {
		if b.k8sCanceled(status) {
			return nil
		}
		info := byID[id]
		sort.Strings(info.refs)
		info.topVulns = graphK8sTopVulns(info.vulns, b.opts, graphK8sMaxPathVulns, status)
		info.topVulnsReady = true
		out = append(out, *info)
		if len(out) >= graphK8sMaxImages {
			break
		}
	}
	return out
}

func (b *graphBuilder) graphK8sPods(cluster string, status *graphK8sBuildStatus) []graphK8sPodInfo {
	if b.k8sCluster == nil {
		return nil
	}
	if b.k8sCanceled(status) {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]graphK8sPodInfo, 0, len(b.k8sCluster.Pods))
	for _, rawPod := range b.k8sCluster.Pods {
		if b.k8sCanceled(status) {
			return nil
		}
		pod := graphK8sSanitizePod(rawPod)
		name := pod.Name
		if name == "" {
			continue
		}
		namespace := pod.Namespace
		nodeID := graphK8sPodNodeID(cluster, namespace, name)
		if _, ok := seen[nodeID]; ok {
			continue
		}
		seen[nodeID] = struct{}{}
		out = append(out, graphK8sPodInfo{
			pod:       pod,
			nodeID:    nodeID,
			namespace: namespace,
			name:      name,
			sa:        pod.ServiceAccount,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].nodeID < out[j].nodeID })
	if len(out) > graphK8sMaxPods {
		out = out[:graphK8sMaxPods]
		status.markTruncated()
	}
	return out
}

func (b *graphBuilder) graphK8sRecentEvents(status *graphK8sBuildStatus) []graphK8sRuntimeEvent {
	if b.k8sCanceled(status) {
		return nil
	}
	out := make([]graphK8sRuntimeEvent, 0, len(b.runtimeEvents))
	for _, rawEvent := range b.runtimeEvents {
		if b.k8sCanceled(status) {
			return nil
		}
		if !graphEventRecent(rawEvent.Timestamp, b.now) {
			continue
		}
		event := rawEvent
		event.ID = graphK8sClampIdentifier(rawEvent.ID)
		event.PodName = graphK8sClampIdentifier(rawEvent.PodName)
		event.PodNamespace = graphK8sClampIdentifier(rawEvent.PodNamespace)
		event.ContainerName = graphK8sClampIdentifier(rawEvent.ContainerName)
		event.ContainerID = graphK8sClampIdentifier(rawEvent.ContainerID)
		event.Comm = graphK8sClampIdentifier(rawEvent.Comm)
		event.Args = graphK8sClampIdentifier(rawEvent.Args)
		event.DestIP = graphK8sClampIdentifier(rawEvent.DestIP)
		event.MITRETechnique = graphK8sClampIdentifier(rawEvent.MITRETechnique)
		event.ImageDigest = graphK8sClampIdentifier(rawEvent.ImageDigest)
		event.RuleTitle = graphK8sClampIdentifier(rawEvent.RuleTitle)
		rule := graphK8sClampIdentifier(event.RuleID)
		if rule == "" {
			rule = graphK8sClampIdentifier(event.Kind)
		}
		if rule == "" {
			continue
		}
		event.RuleID = rule
		_, intrusionRule := graphIntrusionRules[rule]
		high := models.SeverityRank(event.Severity) >= models.SeverityRank(models.SeverityHigh) || intrusionRule
		out = append(out, graphK8sRuntimeEvent{
			event:        event,
			signal:       graphK8sEventSignal(event, rule),
			rule:         rule,
			podName:      event.PodName,
			podNamespace: event.PodNamespace,
			digest:       normalizeGraphDigest(event.ImageDigest),
			high:         high,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].event.Timestamp.Equal(out[j].event.Timestamp) {
			return out[i].event.Timestamp.Before(out[j].event.Timestamp)
		}
		return out[i].signal.Key < out[j].signal.Key
	})
	if len(out) > graphK8sMaxRecentEvents {
		out = out[len(out)-graphK8sMaxRecentEvents:]
		status.markTruncated()
	}
	return out
}

func graphK8sEventSignal(event models.RuntimeEvent, rule string) graphSignal {
	title := strings.TrimSpace(event.RuleTitle)
	if title == "" {
		title = rule
	}
	key := fmt.Sprintf("k8s:%s:%s:%s:%s:%s:%s:%s:%d:%d", rule, event.ID, strings.TrimSpace(event.PodNamespace), strings.TrimSpace(event.PodName), strings.TrimSpace(event.ContainerID), strings.TrimSpace(event.Comm), normalizeGraphDigest(event.ImageDigest), event.DestPort, event.Timestamp.UTC().UnixNano())
	return graphSignal{
		Key:           key,
		RuleID:        rule,
		Title:         title,
		Severity:      event.Severity,
		MITRE:         event.MITRETechnique,
		Timestamp:     event.Timestamp,
		Comm:          event.Comm,
		Args:          event.Args,
		ContainerID:   event.ContainerID,
		ContainerName: event.ContainerName,
		DestPort:      int(event.DestPort),
		FindingID:     event.ID,
	}
}

func graphK8sSignalNode(b *graphBuilder, runtimeEvent graphK8sRuntimeEvent) models.GraphNode {
	node := b.signalNode(runtimeEvent.signal)
	if node.Metadata == nil {
		node.Metadata = make(map[string]any)
	}
	if runtimeEvent.podName != "" {
		node.Metadata["pod_name"] = runtimeEvent.podName
	}
	if runtimeEvent.podNamespace != "" {
		node.Metadata["pod_namespace"] = runtimeEvent.podNamespace
	}
	if value := strings.TrimSpace(runtimeEvent.event.ContainerName); value != "" {
		node.Metadata["container_name"] = value
	}
	if runtimeEvent.digest != "" {
		node.Metadata["image_digest"] = runtimeEvent.digest
	}
	return node
}

func graphK8sAddNode(parts *graphPathParts, node models.GraphNode, status *graphK8sBuildStatus) string {
	if node.ID == "" {
		return ""
	}
	if _, ok := parts.nodes[node.ID]; !ok && len(parts.nodes) >= graphK8sMaxPathNodes {
		status.markTruncated()
		return ""
	}
	return parts.addNode(node)
}

func graphK8sAddEdge(parts *graphPathParts, from, to, relation string, status *graphK8sBuildStatus) {
	if from == "" || to == "" || relation == "" {
		return
	}
	if _, ok := parts.nodes[from]; !ok {
		return
	}
	if _, ok := parts.nodes[to]; !ok {
		return
	}
	key := from + "\x00" + to + "\x00" + relation
	if _, ok := parts.edges[key]; !ok && len(parts.edges) >= graphK8sMaxPathEdges {
		status.markTruncated()
		return
	}
	parts.addEdge(from, to, relation)
}

func (b *graphBuilder) appendGraphK8sSignals(parts *graphPathParts, fromID string, idx *graphK8sEventIndex, eventIdx []int, status *graphK8sBuildStatus) {
	if idx == nil || b.k8sCanceled(status) {
		return
	}
	added := 0
	for _, i := range eventIdx {
		if b.k8sCanceled(status) {
			return
		}
		if added >= graphK8sMaxPathSignals {
			status.markTruncated()
			break
		}
		runtimeEvent := idx.events[i]
		id := graphK8sAddNode(parts, graphK8sSignalNode(b, runtimeEvent), status)
		if id == "" {
			continue
		}
		graphK8sAddEdge(parts, fromID, id, models.GraphEdgeTriggeredBy, status)
		if runtimeEvent.event.ID != "" {
			if finding, ok := b.findingIDs[runtimeEvent.event.ID]; ok {
				parts.addFinding(finding)
			}
		}
		added++
	}
}

func graphPodPrivileged(pod K8sGraphPod) bool {
	if pod.Privileged {
		return true
	}
	for _, container := range pod.Containers {
		if container.Privileged {
			return true
		}
	}
	return false
}

func graphPodHostNamespace(pod K8sGraphPod) bool {
	return pod.HostPID || pod.HostNetwork || pod.HostIPC
}

func graphPodExposed(pod K8sGraphPod) bool {
	return pod.Exposed || len(pod.ExposedPorts) > 0 || strings.TrimSpace(pod.ExposureKind) != ""
}

func graphSensitiveHostPath(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	clean := path.Clean(raw)
	if clean == "/" {
		return true
	}
	for _, prefix := range []string{"/etc", "/proc", "/sys", "/var/run/docker.sock", "/run/containerd", "/var/lib/kubelet", "/var/log"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

func graphPodHasSensitiveHostPath(pod K8sGraphPod) bool {
	for _, hostPath := range pod.HostPaths {
		if graphSensitiveHostPath(hostPath) {
			return true
		}
	}
	return false
}

func graphPodSensitive(pod K8sGraphPod) bool {
	return graphPodExposed(pod) || graphPodPrivileged(pod) || graphPodHostNamespace(pod) || graphPodHasSensitiveHostPath(pod)
}

func graphPodMatchesImage(pod graphK8sPodInfo, img graphOCIImageInfo) bool {
	for _, container := range pod.pod.Containers {
		if img.matchesContainer(container) {
			return true
		}
	}
	return false
}

func graphPodHasDigest(pod graphK8sPodInfo, digest string) bool {
	if digest == "" {
		return false
	}
	for _, container := range pod.pod.Containers {
		if normalizeGraphDigest(container.ImageDigest) == digest {
			return true
		}
	}
	return false
}

type graphK8sEventIndex struct {
	events   []graphK8sRuntimeEvent
	byPod    map[string][]int
	byDigest map[string][]int
}

func newGraphK8sEventIndex(events []graphK8sRuntimeEvent, ctx context.Context, status *graphK8sBuildStatus) *graphK8sEventIndex {
	idx := &graphK8sEventIndex{
		events:   events,
		byPod:    make(map[string][]int),
		byDigest: make(map[string][]int),
	}
	for i := range events {
		if ctx != nil && ctx.Err() != nil {
			status.markTruncated()
			break
		}
		ev := events[i]
		if ev.podName != "" && ev.podNamespace != "" {
			key := ev.podNamespace + "\x00" + ev.podName
			idx.byPod[key] = append(idx.byPod[key], i)
		}
		if ev.digest != "" {
			idx.byDigest[ev.digest] = append(idx.byDigest[ev.digest], i)
		}
	}
	return idx
}

func graphEventPodIdentityConflict(runtimeEvent graphK8sRuntimeEvent, pod graphK8sPodInfo) bool {
	if runtimeEvent.podName != "" && runtimeEvent.podName != pod.name {
		return true
	}
	if runtimeEvent.podNamespace != "" && runtimeEvent.podNamespace != pod.namespace {
		return true
	}
	return false
}

func graphPodDigestConflicts(pod graphK8sPodInfo, digest string) bool {
	if digest == "" || len(pod.pod.Containers) == 0 {
		return false
	}
	for _, container := range pod.pod.Containers {
		containerDigest := normalizeGraphDigest(container.ImageDigest)
		if containerDigest == "" || containerDigest == digest {
			return false
		}
	}
	return true
}

func graphPodFindContainer(pod graphK8sPodInfo, name string) (K8sGraphContainer, bool) {
	name = graphK8sClampIdentifier(name)
	if name == "" {
		return K8sGraphContainer{}, false
	}
	for _, container := range pod.pod.Containers {
		if container.Name == name {
			return container, true
		}
	}
	return K8sGraphContainer{}, false
}

func graphRuntimeEventContainerName(runtimeEvent graphK8sRuntimeEvent) string {
	return graphK8sClampIdentifier(runtimeEvent.event.ContainerName)
}

func graphContainerDigestConflicts(container K8sGraphContainer, digest string) bool {
	if digest == "" {
		return false
	}
	containerDigest := normalizeGraphDigest(container.ImageDigest)
	return containerDigest != "" && containerDigest != digest
}

func graphPodDigestConflictsForEvent(runtimeEvent graphK8sRuntimeEvent, pod graphK8sPodInfo) bool {
	containerName := graphRuntimeEventContainerName(runtimeEvent)
	if containerName == "" {
		return graphPodDigestConflicts(pod, runtimeEvent.digest)
	}
	if len(pod.pod.Containers) == 0 {
		return true
	}
	container, ok := graphPodFindContainer(pod, containerName)
	if !ok {
		return true
	}
	return graphContainerDigestConflicts(container, runtimeEvent.digest)
}

func graphPodContainerMatchesDigest(pod graphK8sPodInfo, containerName, digest string, imageDigestsByRef map[string][]string) bool {
	container, ok := graphPodFindContainer(pod, containerName)
	if !ok {
		return false
	}
	containerDigest := normalizeGraphDigest(container.ImageDigest)
	if containerDigest != "" {
		return containerDigest == digest
	}
	ref := canonicalGraphImageRef(container.Image)
	if ref == "" {
		return false
	}
	for _, candidate := range imageDigestsByRef[ref] {
		if candidate == digest {
			return true
		}
	}
	return false
}

func graphEventMatchesPod(runtimeEvent graphK8sRuntimeEvent, pod graphK8sPodInfo) bool {
	if runtimeEvent.podName == "" || runtimeEvent.podNamespace == "" {
		return false
	}
	if runtimeEvent.podName != pod.name || runtimeEvent.podNamespace != pod.namespace {
		return false
	}
	return !graphPodDigestConflictsForEvent(runtimeEvent, pod)
}

func graphEventMatchesDigest(runtimeEvent graphK8sRuntimeEvent, digest string) bool {
	return runtimeEvent.digest != "" && digest != "" && runtimeEvent.digest == digest
}

func graphEventMatchesPodOrImage(runtimeEvent graphK8sRuntimeEvent, pod graphK8sPodInfo, img graphOCIImageInfo) bool {
	if graphEventPodIdentityConflict(runtimeEvent, pod) {
		return false
	}
	if runtimeEvent.digest != "" && img.digest != "" && runtimeEvent.digest != img.digest {
		return false
	}
	if containerName := graphRuntimeEventContainerName(runtimeEvent); containerName != "" {
		if len(pod.pod.Containers) == 0 {
			return false
		}
		container, ok := graphPodFindContainer(pod, containerName)
		if !ok {
			return false
		}
		if graphContainerDigestConflicts(container, runtimeEvent.digest) {
			return false
		}
		if !img.matchesContainer(container) {
			return false
		}
	} else if graphPodDigestConflicts(pod, runtimeEvent.digest) {
		return false
	}
	if graphEventMatchesPod(runtimeEvent, pod) {
		return true
	}
	return graphEventMatchesDigest(runtimeEvent, img.digest)
}

func (idx *graphK8sEventIndex) eventsForPod(ctx context.Context, pod graphK8sPodInfo, status *graphK8sBuildStatus) []int {
	if idx == nil {
		return nil
	}
	candidates := idx.byPod[pod.namespace+"\x00"+pod.name]
	out := make([]int, 0, min(len(candidates), graphK8sMaxPathSignals))
	seen := make(map[string]struct{})
	for _, i := range candidates {
		if ctx != nil && ctx.Err() != nil {
			status.markTruncated()
			return out
		}
		runtimeEvent := idx.events[i]
		if !graphEventMatchesPod(runtimeEvent, pod) {
			continue
		}
		if _, ok := seen[runtimeEvent.signal.Key]; ok {
			continue
		}
		seen[runtimeEvent.signal.Key] = struct{}{}
		if len(out) >= graphK8sMaxPathSignals {
			status.markTruncated()
			break
		}
		out = append(out, i)
	}
	return out
}

func (idx *graphK8sEventIndex) eventsForPodOrImage(ctx context.Context, pod graphK8sPodInfo, img graphOCIImageInfo, status *graphK8sBuildStatus) []int {
	if idx == nil {
		return nil
	}
	podIdx := idx.byPod[pod.namespace+"\x00"+pod.name]
	var digestIdx []int
	if img.digest != "" {
		digestIdx = idx.byDigest[img.digest]
	}
	out := make([]int, 0, min(len(podIdx)+len(digestIdx), graphK8sMaxPathSignals))
	seen := make(map[string]struct{})
	i, j := 0, 0
	for i < len(podIdx) || j < len(digestIdx) {
		if ctx != nil && ctx.Err() != nil {
			status.markTruncated()
			return out
		}
		next := 0
		switch {
		case i < len(podIdx) && (j >= len(digestIdx) || podIdx[i] < digestIdx[j]):
			next = podIdx[i]
			i++
		case j < len(digestIdx) && (i >= len(podIdx) || digestIdx[j] < podIdx[i]):
			next = digestIdx[j]
			j++
		default:
			next = podIdx[i]
			i++
			j++
		}
		runtimeEvent := idx.events[next]
		if !graphEventMatchesPodOrImage(runtimeEvent, pod, img) {
			continue
		}
		if _, ok := seen[runtimeEvent.signal.Key]; ok {
			continue
		}
		seen[runtimeEvent.signal.Key] = struct{}{}
		if len(out) >= graphK8sMaxPathSignals {
			status.markTruncated()
			break
		}
		out = append(out, next)
	}
	return out
}

func graphGrantRisky(grant K8sGraphRBACGrant) bool {
	if grant.ClusterAdmin || grant.Wildcard || grant.SecretRead || grant.PodExec {
		return true
	}
	for _, verb := range grant.EscalateVerbs {
		if strings.TrimSpace(verb) != "" {
			return true
		}
	}
	return false
}

func graphGrantEscalation(grant K8sGraphRBACGrant) bool {
	if grant.ClusterAdmin || grant.Wildcard {
		return true
	}
	for _, verb := range grant.EscalateVerbs {
		if strings.TrimSpace(verb) != "" {
			return true
		}
	}
	return false
}

func graphGrantSeverity(grant K8sGraphRBACGrant) models.Severity {
	if graphGrantEscalation(grant) {
		return models.SeverityCritical
	}
	return models.SeverityHigh
}

func graphGrantScopeNamespace(grant K8sGraphRBACGrant) string {
	scope := graphK8sClampIdentifier(grant.Scope)
	if strings.HasPrefix(strings.ToLower(scope), "namespace:") {
		return graphK8sClampIdentifier(scope[len("namespace:"):])
	}
	return ""
}

func graphGrantMatchesPod(grant K8sGraphRBACGrant, pod graphK8sPodInfo) bool {
	kind := graphK8sClampIdentifier(grant.SubjectKind)
	name := graphK8sClampIdentifier(grant.SubjectName)
	if strings.EqualFold(kind, "ServiceAccount") {
		if name != pod.sa {
			return false
		}
		subjectNamespace := graphK8sClampIdentifier(grant.SubjectNS)
		if subjectNamespace == "" {
			subjectNamespace = graphGrantScopeNamespace(grant)
		}
		return subjectNamespace == "" || subjectNamespace == pod.namespace
	}
	if strings.EqualFold(kind, "Group") {
		switch name {
		case "system:authenticated", "system:unauthenticated", "system:serviceaccounts":
			return true
		}
		return name == "system:serviceaccounts:"+pod.namespace
	}
	return false
}

func graphK8sPodNode(cluster string, pod graphK8sPodInfo) models.GraphNode {
	p := pod.pod
	metadata := map[string]any{
		"cluster":         cluster,
		"namespace":       pod.namespace,
		"pod":             pod.name,
		"service_account": pod.sa,
		"automount_token": p.AutomountToken,
		"privileged":      graphPodPrivileged(p),
		"exposed":         graphPodExposed(p),
	}
	if p.HostPID {
		metadata["host_pid"] = true
	}
	if p.HostNetwork {
		metadata["host_network"] = true
	}
	if p.HostIPC {
		metadata["host_ipc"] = true
	}
	if len(p.HostPaths) > 0 {
		hostPaths := make([]string, 0, len(p.HostPaths))
		seen := make(map[string]struct{})
		for _, hostPath := range p.HostPaths {
			hostPath = strings.TrimSpace(hostPath)
			if hostPath == "" {
				continue
			}
			if _, ok := seen[hostPath]; ok {
				continue
			}
			seen[hostPath] = struct{}{}
			hostPaths = append(hostPaths, hostPath)
		}
		sort.Strings(hostPaths)
		if len(hostPaths) > 0 {
			metadata["host_paths"] = hostPaths
		}
	}
	if len(p.ExposedPorts) > 0 {
		ports := append([]int(nil), p.ExposedPorts...)
		sort.Ints(ports)
		metadata["exposed_ports"] = ports
	}
	if kind := strings.TrimSpace(p.ExposureKind); kind != "" {
		metadata["exposure_kind"] = kind
	}
	if images := graphPodContainerImages(p); len(images) > 0 {
		metadata["images"] = images
	}
	return models.GraphNode{
		ID:       pod.nodeID,
		Kind:     models.GraphNodeK8sPod,
		Label:    pod.name,
		Metadata: metadata,
	}
}

func graphPodContainerImages(pod K8sGraphPod) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(pod.Containers))
	for _, container := range pod.Containers {
		image := strings.TrimSpace(container.Image)
		if image == "" {
			continue
		}
		if _, ok := seen[image]; ok {
			continue
		}
		seen[image] = struct{}{}
		out = append(out, image)
	}
	sort.Strings(out)
	return out
}

func graphK8sSANode(cluster, namespace, sa string) models.GraphNode {
	return models.GraphNode{
		ID:    graphK8sSANodeID(cluster, namespace, sa),
		Kind:  models.GraphNodeK8sSA,
		Label: sa,
		Metadata: map[string]any{
			"cluster":         cluster,
			"namespace":       namespace,
			"service_account": sa,
		},
	}
}

func graphK8sRBACNode(cluster string, info graphK8sRBACGrantInfo) models.GraphNode {
	grant := info.grant
	scope, kind, role := graphK8sRBACGrantParts(grant)
	metadata := map[string]any{
		"cluster":       cluster,
		"binding_name":  strings.TrimSpace(grant.BindingName),
		"scope":         scope,
		"role_kind":     kind,
		"role_name":     role,
		"subject_kind":  strings.TrimSpace(grant.SubjectKind),
		"subject_name":  strings.TrimSpace(grant.SubjectName),
		"cluster_admin": grant.ClusterAdmin,
		"wildcard":      grant.Wildcard,
		"secret_read":   grant.SecretRead,
		"pod_exec":      grant.PodExec,
	}
	if namespace := strings.TrimSpace(grant.SubjectNS); namespace != "" {
		metadata["subject_namespace"] = namespace
	}
	if verbs := graphEscalateVerbs(grant.EscalateVerbs); len(verbs) > 0 {
		metadata["escalate_verbs"] = verbs
	}
	label := role
	if binding := strings.TrimSpace(grant.BindingName); binding != "" {
		label = binding
	}
	return models.GraphNode{
		ID:       info.nodeID,
		Kind:     models.GraphNodeK8sRBAC,
		Label:    label,
		Severity: graphGrantSeverity(grant),
		Metadata: metadata,
	}
}

func graphEscalateVerbs(verbs []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(verbs))
	for _, verb := range verbs {
		verb = strings.TrimSpace(verb)
		if verb == "" {
			continue
		}
		if _, ok := seen[verb]; ok {
			continue
		}
		seen[verb] = struct{}{}
		out = append(out, verb)
	}
	sort.Strings(out)
	return out
}

func graphOCIImageNode(img graphOCIImageInfo) models.GraphNode {
	metadata := map[string]any{"reference": img.label}
	if img.digest != "" {
		metadata["digest"] = img.digest
	}
	if len(img.refs) > 0 {
		metadata["canonical_ref"] = img.refs[0]
	}
	if len(img.vulns) > 0 {
		metadata["vulnerability_count"] = len(img.vulns)
	}
	label := strings.TrimSpace(img.label)
	if label == "" {
		label = img.digest
	}
	return models.GraphNode{
		ID:       img.nodeID,
		Kind:     models.GraphNodeOCIImage,
		Label:    label,
		Metadata: metadata,
	}
}

func (b *graphBuilder) buildK8sRBACPaths(cluster, clusterName string, pods []graphK8sPodInfo, idx *graphK8sEventIndex, limit int, status *graphK8sBuildStatus) []models.AttackPath {
	if b.k8sCluster == nil || len(pods) == 0 || len(b.k8sCluster.RBACGrants) == 0 || limit <= 0 {
		return nil
	}
	if b.k8sCanceled(status) {
		return nil
	}
	grants := make([]graphK8sRBACGrantInfo, 0, len(b.k8sCluster.RBACGrants))
	for _, rawGrant := range b.k8sCluster.RBACGrants {
		if b.k8sCanceled(status) {
			return nil
		}
		grant := graphK8sSanitizeGrant(rawGrant)
		if !graphGrantRisky(grant) {
			continue
		}
		nodeID := graphK8sRBACNodeID(cluster, grant)
		sortKey := strings.Join([]string{nodeID, grant.BindingName, grant.SubjectKind, grant.SubjectName, grant.SubjectNS}, "\x00")
		grants = append(grants, graphK8sRBACGrantInfo{grant: grant, nodeID: nodeID, sortKey: sortKey})
	}
	if len(grants) == 0 {
		return nil
	}
	sort.SliceStable(grants, func(i, j int) bool { return grants[i].sortKey < grants[j].sortKey })
	paths := make([]models.AttackPath, 0, min(limit, len(pods)))
	work := 0
	for _, pod := range pods {
		if b.k8sCanceled(status) {
			return nil
		}
		if !pod.pod.AutomountToken || !graphPodSensitive(pod.pod) {
			continue
		}
		if len(paths) >= limit {
			status.markTruncated()
			break
		}
		if work >= graphK8sMaxPodGrantChecks {
			status.markTruncated()
			break
		}
		applicable := make([]graphK8sRBACGrantInfo, 0)
		for grantIndex, info := range grants {
			if b.k8sCanceled(status) {
				return nil
			}
			if work >= graphK8sMaxPodGrantChecks {
				if grantIndex < len(grants) {
					status.markTruncated()
				}
				break
			}
			if len(applicable) >= graphK8sMaxPathNodes {
				if grantIndex < len(grants) {
					status.markTruncated()
				}
				break
			}
			work++
			if graphGrantMatchesPod(info.grant, pod) {
				applicable = append(applicable, info)
			}
		}
		if len(applicable) == 0 {
			continue
		}
		signals := idx.eventsForPod(b.opts.Context, pod, status)
		if b.k8sCanceled(status) {
			return nil
		}
		paths = append(paths, b.buildK8sRBACPath(cluster, clusterName, pod, applicable, idx, signals, status))
	}
	return paths
}

func (b *graphBuilder) buildK8sRBACPath(cluster, clusterName string, pod graphK8sPodInfo, grants []graphK8sRBACGrantInfo, idx *graphK8sEventIndex, signals []int, status *graphK8sBuildStatus) models.AttackPath {
	parts := newGraphPathParts()
	podID := graphK8sAddNode(parts, graphK8sPodNode(cluster, pod), status)
	saID := graphK8sAddNode(parts, graphK8sSANode(cluster, pod.namespace, pod.sa), status)
	graphK8sAddEdge(parts, podID, saID, models.GraphEdgeUsesSA, status)
	baseSeverity := models.SeverityHigh
	critical := false
	labels := make([]string, 0, len(grants))
	for _, info := range grants {
		if b.k8sCanceled(status) {
			break
		}
		rbacID := graphK8sAddNode(parts, graphK8sRBACNode(cluster, info), status)
		if rbacID == "" {
			continue
		}
		graphK8sAddEdge(parts, saID, rbacID, models.GraphEdgeGrantsRBAC, status)
		if graphGrantEscalation(info.grant) {
			critical = true
		}
		if models.SeverityRank(graphGrantSeverity(info.grant)) > models.SeverityRank(baseSeverity) {
			baseSeverity = graphGrantSeverity(info.grant)
		}
		_, _, role := graphK8sRBACGrantParts(info.grant)
		if binding := strings.TrimSpace(info.grant.BindingName); binding != "" {
			role = binding
		}
		labels = append(labels, role)
	}
	if critical {
		baseSeverity = models.SeverityCritical
	}
	sort.Strings(labels)
	b.appendGraphK8sSignals(parts, podID, idx, signals, status)
	score := graphScore(graphScoreInput{
		Severity:        baseSeverity,
		InternetExposed: graphPodExposed(pod.pod),
		Runtime:         len(signals) > 0,
		RootPrivileged:  graphPodPrivileged(pod.pod),
	})
	pathSeverity := graphSeverity(score, false, false, false)
	if models.SeverityRank(baseSeverity) > models.SeverityRank(pathSeverity) {
		pathSeverity = baseSeverity
	}
	title := fmt.Sprintf("Pod %s/%s can escalate privileges via ServiceAccount %s", pod.namespace, pod.name, pod.sa)
	summary := fmt.Sprintf("Pod %s/%s in cluster %s uses automounted ServiceAccount %s with risky grants %s", pod.namespace, pod.name, clusterName, pod.sa, cappedJoin(labels, 3))
	if len(signals) > 0 {
		summary += fmt.Sprintf("; correlated with %d runtime event(s)", len(signals))
	}
	parts.addRemediation("Set automountServiceAccountToken=false and remove risky RBAC grants from workload ServiceAccounts.")
	blastRadius := fmt.Sprintf("Cluster %s API credentials reachable from pod %s/%s", clusterName, pod.namespace, pod.name)
	return b.finalizePath(
		models.AttackPathK8sRBACEscalation,
		"rbac:"+pod.nodeID+"|"+pod.sa,
		title,
		summary,
		blastRadius,
		pathSeverity,
		score,
		parts,
	)
}

func graphK8sVulnCVEs(vuln OCIGraphVuln) ([]string, bool) {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(vuln.CVEIDs)+1)
	add := func(raw string) {
		id := strings.ToUpper(graphK8sClampIdentifier(raw))
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, cve := range vuln.CVEIDs {
		add(cve)
	}
	add(vuln.VulnID)
	sort.Strings(out)
	if len(out) > graphK8sMaxCVEsPerVuln {
		return out[:graphK8sMaxCVEsPerVuln], true
	}
	return out, false
}

func graphK8sIndexVuln(raw OCIGraphVuln, opts GraphOptions, status *graphK8sBuildStatus) graphK8sIndexedVuln {
	vuln := graphK8sSanitizeVuln(raw)
	cves, overflow := graphK8sVulnCVEs(vuln)
	if overflow {
		status.markTruncated()
	}
	sortKey := strings.ToLower(vuln.Package) + "\x00" + vuln.Version + "\x00" + strings.Join(cves, ",")
	kev := vuln.KEV
	if !kev && opts.IsKEV != nil {
		for _, cve := range cves {
			if opts.IsKEV(cve) {
				kev = true
				break
			}
		}
	}
	severity := vuln.Severity
	if severity == "" {
		severity = models.SeverityLow
	}
	epss := vuln.EPSSScore
	if opts.EPSSScore != nil {
		for _, cve := range cves {
			if score := opts.EPSSScore(cve); score > epss {
				epss = score
			}
		}
	}
	return graphK8sIndexedVuln{vuln: vuln, cves: cves, sortKey: sortKey, kev: kev, severity: severity, epss: epss}
}

func graphK8sVulnBetter(left, right graphK8sVulnCandidate) bool {
	if left.kev != right.kev {
		return left.kev
	}
	if models.SeverityRank(left.severity) != models.SeverityRank(right.severity) {
		return models.SeverityRank(left.severity) > models.SeverityRank(right.severity)
	}
	if left.epss != right.epss {
		return left.epss > right.epss
	}
	return left.sortKey < right.sortKey
}

func graphK8sTopVulns(vulns []graphK8sIndexedVuln, opts GraphOptions, limit int, status *graphK8sBuildStatus) []graphK8sVulnCandidate {
	if limit <= 0 || len(vulns) == 0 {
		return nil
	}
	top := make([]graphK8sVulnCandidate, 0, limit)
	for _, indexed := range vulns {
		if opts.Context != nil && opts.Context.Err() != nil {
			status.markTruncated()
			return top
		}
		if !indexed.kev && models.SeverityRank(indexed.severity) < models.SeverityRank(models.SeverityHigh) {
			continue
		}
		if len(indexed.cves) == 0 {
			continue
		}
		candidate := graphK8sVulnCandidate{
			vuln: indexed.vuln, cves: indexed.cves, sortKey: indexed.sortKey,
			kev: indexed.kev, severity: indexed.severity, epss: indexed.epss,
		}
		if len(top) < limit {
			top = append(top, candidate)
			for i := len(top) - 1; i > 0 && graphK8sVulnBetter(top[i], top[i-1]); i-- {
				top[i], top[i-1] = top[i-1], top[i]
			}
			continue
		}
		status.markTruncated()
		if !graphK8sVulnBetter(candidate, top[len(top)-1]) {
			continue
		}
		top[len(top)-1] = candidate
		for i := len(top) - 1; i > 0 && graphK8sVulnBetter(top[i], top[i-1]); i-- {
			top[i], top[i-1] = top[i-1], top[i]
		}
	}
	return top
}

func (b *graphBuilder) buildK8sExposedImagePaths(cluster, clusterName string, pods []graphK8sPodInfo, images []graphOCIImageInfo, idx *graphK8sEventIndex, limit int, status *graphK8sBuildStatus) []models.AttackPath {
	if len(pods) == 0 || len(images) == 0 || limit <= 0 {
		return nil
	}
	if b.k8sCanceled(status) {
		return nil
	}
	paths := make([]models.AttackPath, 0, min(limit, len(pods)))
	work := 0
	for _, pod := range pods {
		if b.k8sCanceled(status) {
			return nil
		}
		if !graphPodExposed(pod.pod) {
			continue
		}
		if len(paths) >= limit {
			status.markTruncated()
			break
		}
		if work >= graphK8sMaxPodImageChecks {
			status.markTruncated()
			break
		}
		for imageIndex, img := range images {
			if b.k8sCanceled(status) {
				return nil
			}
			if len(paths) >= limit {
				if imageIndex < len(images) {
					status.markTruncated()
				}
				break
			}
			if work >= graphK8sMaxPodImageChecks {
				if imageIndex < len(images) {
					status.markTruncated()
				}
				break
			}
			work++
			if !graphPodMatchesImage(pod, img) {
				continue
			}
			if built, ok := b.buildK8sExposedImagePath(cluster, clusterName, pod, img, idx, status); ok {
				paths = append(paths, built)
			}
		}
	}
	return paths
}

func (b *graphBuilder) buildK8sExposedImagePath(cluster, clusterName string, pod graphK8sPodInfo, img graphOCIImageInfo, idx *graphK8sEventIndex, status *graphK8sBuildStatus) (models.AttackPath, bool) {
	if b.k8sCanceled(status) {
		return models.AttackPath{}, false
	}
	candidates := img.topVulns
	if !img.topVulnsReady {
		candidates = graphK8sTopVulns(img.vulns, b.opts, graphK8sMaxPathVulns, status)
	}
	if len(candidates) == 0 {
		return models.AttackPath{}, false
	}
	parts := newGraphPathParts()
	podID := graphK8sAddNode(parts, graphK8sPodNode(cluster, pod), status)
	imageID := graphK8sAddNode(parts, graphOCIImageNode(img), status)
	graphK8sAddEdge(parts, podID, imageID, models.GraphEdgeRunsImage, status)
	cveMeta := make(map[string]*graphK8sCVEMeta)
	type graphK8sPackageEntry struct {
		pkgID string
		cves  []string
	}
	pkgEntries := make([]graphK8sPackageEntry, 0, len(candidates))
	pkgSeen := make(map[string]struct{})
	highestSeverity := models.SeverityInfo
	anyKEV := false
	maxEPSS := 0.0
	vulnCount := 0
	for _, candidate := range candidates {
		if b.k8sCanceled(status) {
			return models.AttackPath{}, false
		}
		vuln := candidate.vuln
		vulnCount++
		if models.SeverityRank(candidate.severity) > models.SeverityRank(highestSeverity) {
			highestSeverity = candidate.severity
		}
		anyKEV = anyKEV || candidate.kev
		if candidate.epss > maxEPSS {
			maxEPSS = candidate.epss
		}
		pkgName := graphK8sClampIdentifier(vuln.Package)
		if pkgName == "" {
			pkgName = "unknown"
		}
		pkgNode := graphPackageNode(pkgName)
		if version := graphK8sClampIdentifier(vuln.Version); version != "" {
			pkgNode.Metadata["version"] = version
		}
		if ecosystem := graphK8sClampIdentifier(vuln.Ecosystem); ecosystem != "" {
			pkgNode.Metadata["ecosystem"] = ecosystem
		}
		if fixed := graphK8sClampIdentifier(vuln.Fixed); fixed != "" {
			pkgNode.Metadata["fixed_version"] = fixed
		}
		pkgID := graphK8sAddNode(parts, pkgNode, status)
		if pkgID == "" {
			continue
		}
		pkgSeen[pkgID] = struct{}{}
		graphK8sAddEdge(parts, imageID, pkgID, models.GraphEdgeContainsPackage, status)
		pkgEntries = append(pkgEntries, graphK8sPackageEntry{pkgID: pkgID, cves: candidate.cves})
		for _, cve := range candidate.cves {
			meta := cveMeta[cve]
			if meta == nil {
				meta = &graphK8sCVEMeta{}
				cveMeta[cve] = meta
			}
			if meta.severity == "" || models.SeverityRank(candidate.severity) > models.SeverityRank(meta.severity) {
				meta.severity = candidate.severity
			}
			meta.kev = meta.kev || candidate.kev
			if candidate.epss > meta.epss {
				meta.epss = candidate.epss
			}
		}
	}
	if vulnCount == 0 || len(cveMeta) == 0 {
		return models.AttackPath{}, false
	}
	cveIDs := make([]string, 0, len(cveMeta))
	for cve := range cveMeta {
		cveIDs = append(cveIDs, cve)
	}
	sort.Strings(cveIDs)
	materializedCVEIDs := make([]string, 0, len(cveIDs))
	for _, cve := range cveIDs {
		if b.k8sCanceled(status) {
			return models.AttackPath{}, false
		}
		meta := cveMeta[cve]
		if graphK8sAddNode(parts, graphCVENode(cve, meta.severity, meta.kev, meta.epss), status) == "" {
			continue
		}
		materializedCVEIDs = append(materializedCVEIDs, cve)
	}
	for _, entry := range pkgEntries {
		if b.k8sCanceled(status) {
			return models.AttackPath{}, false
		}
		for _, cve := range entry.cves {
			graphK8sAddEdge(parts, entry.pkgID, "cve:"+cve, models.GraphEdgeVulnerableTo, status)
		}
	}
	signals := idx.eventsForPodOrImage(b.opts.Context, pod, img, status)
	b.appendGraphK8sSignals(parts, imageID, idx, signals, status)
	if highestSeverity == models.SeverityInfo {
		highestSeverity = models.SeverityHigh
	}
	score := graphScore(graphScoreInput{
		Severity:        highestSeverity,
		InternetExposed: true,
		KEV:             anyKEV,
		EPSS:            maxEPSS,
		Runtime:         len(signals) > 0,
		RootPrivileged:  graphPodPrivileged(pod.pod),
	})
	pathSeverity := graphSeverity(score, false, anyKEV, false)
	if models.SeverityRank(highestSeverity) > models.SeverityRank(pathSeverity) {
		pathSeverity = highestSeverity
	}
	imageLabel := strings.TrimSpace(img.label)
	if imageLabel == "" {
		imageLabel = img.nodeID
	}
	title := fmt.Sprintf("Exposed pod %s/%s runs image %s with %d high-risk vulnerabilities", pod.namespace, pod.name, imageLabel, len(materializedCVEIDs))
	if anyKEV {
		title = fmt.Sprintf("Exposed pod %s/%s runs KEV-vulnerable image %s", pod.namespace, pod.name, imageLabel)
	}
	summary := fmt.Sprintf("Pod %s/%s in cluster %s is exposed and runs image %s with %d vulnerable package(s) and %d qualifying CVE(s): %s", pod.namespace, pod.name, clusterName, imageLabel, len(pkgSeen), len(materializedCVEIDs), cappedJoin(materializedCVEIDs, 3))
	if len(signals) > 0 {
		summary += fmt.Sprintf("; correlated with %d runtime event(s)", len(signals))
	}
	parts.addRemediation("Patch or replace the vulnerable image and remove public exposure from the pod.")
	blastRadius := fmt.Sprintf("Image vulnerabilities reachable from exposed pod %s/%s in cluster %s", pod.namespace, pod.name, clusterName)
	return b.finalizePath(
		models.AttackPathK8sExposedImage,
		"image:"+pod.nodeID+"|"+img.nodeID,
		title,
		summary,
		blastRadius,
		pathSeverity,
		score,
		parts,
	), true
}

func (b *graphBuilder) buildK8sRuntimePodPaths(cluster, clusterName string, pods []graphK8sPodInfo, images []graphOCIImageInfo, idx *graphK8sEventIndex, limit int, status *graphK8sBuildStatus) []models.AttackPath {
	if idx == nil || len(idx.events) == 0 || limit <= 0 {
		return nil
	}
	if b.k8sCanceled(status) {
		return nil
	}
	podByID := make(map[string]graphK8sPodInfo, len(pods))
	for _, pod := range pods {
		podByID[pod.nodeID] = pod
	}
	imageDigestsByRef := make(map[string][]string)
	imagesByDigest := make(map[string]graphOCIImageInfo, len(images))
	for _, img := range images {
		if b.k8sCanceled(status) {
			return nil
		}
		if img.digest == "" {
			continue
		}
		imagesByDigest[img.digest] = img
		for _, ref := range img.refs {
			if b.k8sCanceled(status) {
				return nil
			}
			if ref != "" {
				imageDigestsByRef[ref] = append(imageDigestsByRef[ref], img.digest)
			}
		}
	}
	podsByDigest := make(map[string][]int)
	for pi := range pods {
		if b.k8sCanceled(status) {
			return nil
		}
		pod := pods[pi]
		seen := make(map[string]struct{})
		add := func(digest string) {
			if digest == "" {
				return
			}
			if _, ok := seen[digest]; ok {
				return
			}
			seen[digest] = struct{}{}
			podsByDigest[digest] = append(podsByDigest[digest], pi)
		}
		for _, container := range pod.pod.Containers {
			digest := normalizeGraphDigest(container.ImageDigest)
			if digest != "" {
				add(digest)
				continue
			}
			ref := canonicalGraphImageRef(container.Image)
			if ref == "" {
				continue
			}
			for _, digest := range imageDigestsByRef[ref] {
				add(digest)
			}
		}
	}
	groups := make(map[string]*graphK8sRuntimeGroup)
	groupsCreated := 0
	getPodGroup := func(pod graphK8sPodInfo) *graphK8sRuntimeGroup {
		key := "pod:" + pod.nodeID
		group, ok := groups[key]
		if !ok {
			if groupsCreated >= graphK8sMaxRuntimeGroups {
				status.markTruncated()
				return nil
			}
			group = &graphK8sRuntimeGroup{key: key, pod: pod, hasPod: true}
			groups[key] = group
			groupsCreated++
		}
		return group
	}
	getDigestGroup := func(digest string) *graphK8sRuntimeGroup {
		key := "digest:" + digest
		group, ok := groups[key]
		if !ok {
			if groupsCreated >= graphK8sMaxRuntimeGroups {
				status.markTruncated()
				return nil
			}
			group = &graphK8sRuntimeGroup{key: key}
			groups[key] = group
			groupsCreated++
		}
		return group
	}
	addGroupEvent := func(group *graphK8sRuntimeGroup, eventIndex int) {
		if group == nil {
			return
		}
		if len(group.eventIdx) >= graphK8sMaxPathSignals {
			status.markTruncated()
			return
		}
		group.eventIdx = append(group.eventIdx, eventIndex)
	}
	processed := 0
	assignments := 0
	for eventIndex := range idx.events {
		if b.k8sCanceled(status) {
			return nil
		}
		if processed >= graphK8sMaxRuntimeEvents || assignments >= graphK8sMaxRuntimeAssignments {
			status.markTruncated()
			break
		}
		processed++
		runtimeEvent := idx.events[eventIndex]
		if !runtimeEvent.high {
			continue
		}
		hasPod := runtimeEvent.podName != "" && runtimeEvent.podNamespace != ""
		hasDigest := runtimeEvent.digest != ""
		if !hasPod && !hasDigest {
			continue
		}
		if hasPod {
			namespace := normalizeGraphK8sNamespace(runtimeEvent.podNamespace)
			nodeID := graphK8sPodNodeID(cluster, namespace, runtimeEvent.podName)
			pod, found := podByID[nodeID]
			if found {
				if graphPodDigestConflictsForEvent(runtimeEvent, pod) {
					continue
				}
			} else {
				pod = graphK8sPodInfo{
					pod:       K8sGraphPod{Name: runtimeEvent.podName, Namespace: namespace},
					nodeID:    nodeID,
					namespace: namespace,
					name:      runtimeEvent.podName,
					sa:        normalizeGraphK8sServiceAccount(""),
				}
			}
			group := getPodGroup(pod)
			addGroupEvent(group, eventIndex)
			continue
		}
		matchedTarget := false
		containerName := graphRuntimeEventContainerName(runtimeEvent)
		for _, pi := range podsByDigest[runtimeEvent.digest] {
			if b.k8sCanceled(status) {
				return nil
			}
			if assignments >= graphK8sMaxRuntimeAssignments {
				status.markTruncated()
				break
			}
			pod := pods[pi]
			if graphEventPodIdentityConflict(runtimeEvent, pod) {
				continue
			}
			if containerName != "" {
				if !graphPodContainerMatchesDigest(pod, containerName, runtimeEvent.digest, imageDigestsByRef) {
					continue
				}
			} else if graphPodDigestConflicts(pod, runtimeEvent.digest) {
				continue
			}
			matchedTarget = true
			assignments++
			group := getPodGroup(pod)
			addGroupEvent(group, eventIndex)
		}
		if matchedTarget {
			continue
		}
		group := getDigestGroup(runtimeEvent.digest)
		addGroupEvent(group, eventIndex)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	paths := make([]models.AttackPath, 0, min(limit, len(keys)))
	for keyIndex, key := range keys {
		if b.k8sCanceled(status) {
			return nil
		}
		if len(paths) >= limit {
			if keyIndex < len(keys) {
				status.markTruncated()
			}
			break
		}
		paths = append(paths, b.buildK8sRuntimePodPath(cluster, clusterName, *groups[key], idx, images, imagesByDigest, imageDigestsByRef, status))
	}
	return paths
}

func (b *graphBuilder) buildK8sRuntimePodPath(cluster, clusterName string, group graphK8sRuntimeGroup, idx *graphK8sEventIndex, images []graphOCIImageInfo, imagesByDigest map[string]graphOCIImageInfo, imageDigestsByRef map[string][]string, status *graphK8sBuildStatus) models.AttackPath {
	parts := newGraphPathParts()
	podID := ""
	if group.hasPod {
		podID = graphK8sAddNode(parts, graphK8sPodNode(cluster, group.pod), status)
		saID := graphK8sAddNode(parts, graphK8sSANode(cluster, group.pod.namespace, group.pod.sa), status)
		graphK8sAddEdge(parts, podID, saID, models.GraphEdgeUsesSA, status)
	}
	matched := make(map[string]graphOCIImageInfo)
	if idx != nil {
		for _, eventIndex := range group.eventIdx {
			if b.k8sCanceled(status) {
				break
			}
			runtimeEvent := idx.events[eventIndex]
			if runtimeEvent.digest == "" {
				continue
			}
			if group.hasPod {
				containerName := graphRuntimeEventContainerName(runtimeEvent)
				if containerName != "" && len(group.pod.pod.Containers) > 0 {
					container, ok := graphPodFindContainer(group.pod, containerName)
					if !ok || graphContainerDigestConflicts(container, runtimeEvent.digest) {
						continue
					}
					if img, ok := imagesByDigest[runtimeEvent.digest]; ok {
						if !img.matchesContainer(container) {
							continue
						}
					} else if !graphPodContainerMatchesDigest(group.pod, containerName, runtimeEvent.digest, imageDigestsByRef) {
						continue
					}
				} else if graphPodDigestConflictsForEvent(runtimeEvent, group.pod) {
					continue
				}
			}
			if img, ok := imagesByDigest[runtimeEvent.digest]; ok {
				matched[img.nodeID] = img
			} else {
				nodeID := "oci_image:" + runtimeEvent.digest
				if _, ok := matched[nodeID]; !ok {
					matched[nodeID] = graphOCIImageInfo{
						nodeID: nodeID,
						digest: runtimeEvent.digest,
						label:  runtimeEvent.digest,
					}
				}
			}
		}
	}
	if group.hasPod {
		for _, img := range images {
			if b.k8sCanceled(status) {
				break
			}
			if graphPodMatchesImage(group.pod, img) {
				matched[img.nodeID] = img
			}
		}
	}
	imageIDs := make([]string, 0, len(matched))
	for id := range matched {
		imageIDs = append(imageIDs, id)
	}
	sort.Strings(imageIDs)
	imageNodeIDs := make([]string, 0, len(imageIDs))
	for _, id := range imageIDs {
		if b.k8sCanceled(status) {
			break
		}
		img := matched[id]
		imageNodeID := graphK8sAddNode(parts, graphOCIImageNode(img), status)
		if imageNodeID == "" {
			continue
		}
		imageNodeIDs = append(imageNodeIDs, imageNodeID)
		if podID != "" {
			graphK8sAddEdge(parts, podID, imageNodeID, models.GraphEdgeRunsImage, status)
		}
	}
	anchorID := podID
	if anchorID == "" && len(imageNodeIDs) > 0 {
		anchorID = imageNodeIDs[0]
	}
	seenSignals := make(map[string]struct{})
	signalTitles := make([]string, 0, graphK8sMaxPathSignals)
	highestSeverity := models.SeverityInfo
	if idx != nil {
		added := 0
		for _, eventIndex := range group.eventIdx {
			if b.k8sCanceled(status) {
				break
			}
			if added >= graphK8sMaxPathSignals {
				status.markTruncated()
				break
			}
			runtimeEvent := idx.events[eventIndex]
			if models.SeverityRank(runtimeEvent.event.Severity) > models.SeverityRank(highestSeverity) {
				highestSeverity = runtimeEvent.event.Severity
			}
			if _, ok := seenSignals[runtimeEvent.signal.Key]; ok {
				continue
			}
			seenSignals[runtimeEvent.signal.Key] = struct{}{}
			signalID := graphK8sAddNode(parts, graphK8sSignalNode(b, runtimeEvent), status)
			if signalID == "" {
				continue
			}
			graphK8sAddEdge(parts, anchorID, signalID, models.GraphEdgeTriggeredBy, status)
			if runtimeEvent.event.ID != "" {
				if finding, ok := b.findingIDs[runtimeEvent.event.ID]; ok {
					parts.addFinding(finding)
				}
			}
			signalTitles = append(signalTitles, runtimeEvent.signal.Title)
			added++
		}
	}
	sort.Strings(signalTitles)
	baseSeverity := highestSeverity
	if models.SeverityRank(baseSeverity) < models.SeverityRank(models.SeverityHigh) {
		baseSeverity = models.SeverityHigh
	}
	score := graphScore(graphScoreInput{
		Severity:        baseSeverity,
		InternetExposed: group.hasPod && graphPodExposed(group.pod.pod),
		Runtime:         true,
		RootPrivileged:  group.hasPod && graphPodPrivileged(group.pod.pod),
	})
	pathSeverity := graphSeverity(score, false, false, false)
	if models.SeverityRank(baseSeverity) > models.SeverityRank(pathSeverity) {
		pathSeverity = baseSeverity
	}
	subject := "image " + strings.TrimPrefix(group.key, "digest:")
	if group.hasPod {
		subject = fmt.Sprintf("pod %s/%s", group.pod.namespace, group.pod.name)
	}
	title := fmt.Sprintf("Runtime activity detected on %s", subject)
	summary := fmt.Sprintf("%s shows high-signal runtime activity in cluster %s via %s", subject, clusterName, cappedJoin(signalTitles, 3))
	if len(signalTitles) == 0 {
		summary = fmt.Sprintf("%s shows high-signal runtime activity in cluster %s", subject, clusterName)
	}
	parts.addRemediation("Investigate the runtime activity, isolate the workload, and rotate its credentials.")
	blastRadius := fmt.Sprintf("Active runtime activity in cluster %s associated with %s", clusterName, subject)
	return b.finalizePath(
		models.AttackPathK8sRuntimePod,
		"runtime:"+group.key,
		title,
		summary,
		blastRadius,
		pathSeverity,
		score,
		parts,
	)
}
