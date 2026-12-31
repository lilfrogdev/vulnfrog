package mcp

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	cloudPostureResourceURI = resourceURIPrefix + "cloud/posture"
	cloudSnapshotURIBase    = resourceURIPrefix + "cloud/snapshots/"
	cloudSizeSafetyMargin   = 1024
)

func cloudPostureResourceDescriptor() resourceDescriptor {
	return resourceDescriptor{
		URI:         cloudPostureResourceURI,
		Name:        "cloud-posture",
		Description: "Latest cloud security posture summaries, coverage caveats, drift, and correlated attack paths.",
		MimeType:    "application/json",
	}
}

func cloudSnapshotResourceTemplateDescriptor() resourceTemplateDescriptor {
	return resourceTemplateDescriptor{
		URITemplate: cloudSnapshotURIBase + "{id}",
		Name:        "cloud-snapshot",
		Description: "Full persisted cloud posture snapshot scrubbed for secrets.",
		MimeType:    "application/json",
	}
}

func cloudSnapshotReadableWithinMCPCap(uri string, snap models.CloudPostureSnapshot) bool {
	data, err := json.Marshal(&snap)
	if err != nil || len(data) > maxResourceResponseBytes {
		return false
	}
	envelope, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(`"` + strings.Repeat("x", maxModernRPCIDBytes-2) + `"`),
		"result": map[string]any{
			"resultType": "complete",
			"contents": []map[string]any{{
				"uri":      uri,
				"mimeType": "application/json",
				"text":     string(data),
			}},
		},
	})
	return err == nil && len(envelope)+1 <= maxResourceResponseBytes
}

func cloudAccountSummary(snap models.CloudPostureSnapshot, drift models.CloudPostureDrift) map[string]any {
	summary := map[string]any{
		"id":              snap.ID,
		"snapshot_id":     snap.ID,
		"workspace_id":    snap.WorkspaceID,
		"provider":        snap.Provider,
		"account_id":      snap.AccountID,
		"region":          snap.Region,
		"collected_at":    snap.CollectedAt,
		"received_at":     snap.ReceivedAt,
		"coverage":        snap.Coverage,
		"asset_count":     snap.AssetCount,
		"finding_count":   snap.FindingCount,
		"content_hash":    snap.ContentHash,
		"drift":           drift,
		"coverage_caveat": snap.Coverage.Caveat(),
	}
	if validResourceID(snap.ID) {
		uri := cloudSnapshotURIBase + snap.ID
		if cloudSnapshotReadableWithinMCPCap(uri, snap) {
			summary["snapshot_uri"] = uri
		} else {
			summary["snapshot_uri_omitted_reason"] = "exceeds_512kib_mcp_limit"
		}
	}
	return summary
}

func (s *Server) buildCloudPostureResource(ctx context.Context, p *auth.Principal, ref resourceRef) (any, error) {
	pairs, err := s.store.LatestCloudPosturePairsByAccount(ctx, p.WorkspaceID, "")
	if err != nil {
		return nil, err
	}
	type cloudPairEntry struct {
		latest   models.CloudPostureSnapshot
		previous *models.CloudPostureSnapshot
	}
	entries := make([]cloudPairEntry, 0, len(pairs))
	for i := range pairs {
		latest := pairs[i].Latest
		if latest.WorkspaceID != "" && latest.WorkspaceID != p.WorkspaceID {
			continue
		}
		previous := pairs[i].Previous
		if previous != nil && previous.WorkspaceID != "" && previous.WorkspaceID != p.WorkspaceID {
			previous = nil
		}
		entries = append(entries, cloudPairEntry{latest: latest, previous: previous})
	}
	slices.SortFunc(entries, func(a, b cloudPairEntry) int {
		if order := cmp.Compare(a.latest.Provider, b.latest.Provider); order != 0 {
			return order
		}
		if order := cmp.Compare(a.latest.AccountID, b.latest.AccountID); order != 0 {
			return order
		}
		if order := cmp.Compare(a.latest.Region, b.latest.Region); order != 0 {
			return order
		}
		return cmp.Compare(a.latest.ID, b.latest.ID)
	})
	snapshots := make([]models.CloudPostureSnapshot, 0, len(entries))
	incompleteCoverage := false
	accounts := make([]map[string]any, 0, len(entries))
	for i := range entries {
		latest := entries[i].latest
		models.ScrubCloudPostureSnapshot(&latest)
		var previous *models.CloudPostureSnapshot
		if entries[i].previous != nil {
			prev := *entries[i].previous
			models.ScrubCloudPostureSnapshot(&prev)
			previous = &prev
		}
		if !latest.Coverage.IsComplete() {
			incompleteCoverage = true
		}
		drift := models.ComputeCloudPostureDrift(previous, &latest)
		snapshots = append(snapshots, latest)
		accounts = append(accounts, cloudAccountSummary(latest, drift))
	}
	caveats := analyzer.CloudCoverageCaveats(snapshots)
	if len(caveats) > 0 {
		incompleteCoverage = true
	}
	paths, err := s.buildCloudPostureAttackPaths(ctx, p, snapshots)
	if err != nil {
		return nil, err
	}
	paths = scrubCloudAttackPaths(paths)
	totalPaths := len(paths)
	payloadFor := func(selected []models.AttackPath) map[string]any {
		list := selected
		if list == nil {
			list = []models.AttackPath{}
		}
		return map[string]any{
			"resource_uri":           ref.canonical,
			"incomplete_coverage":    incompleteCoverage,
			"coverage_caveats":       caveats,
			"account_count":          len(accounts),
			"accounts":               accounts,
			"attack_paths":           list,
			"attack_path_total":      totalPaths,
			"attack_paths_truncated": len(list) < totalPaths,
		}
	}
	lo, hi := 0, totalPaths
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if cloudPosturePayloadFits(payloadFor(paths[:mid]), ref.canonical) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return payloadFor(paths[:lo]), nil
}

func (s *Server) buildCloudPostureAttackPaths(ctx context.Context, p *auth.Principal, snapshots []models.CloudPostureSnapshot) ([]models.AttackPath, error) {
	if len(snapshots) == 0 {
		return []models.AttackPath{}, nil
	}
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(hosts, func(a, b models.Host) int { return cmp.Compare(a.ID, b.ID) })
	var snapshotsByHost map[string]*models.Snapshot
	if len(hosts) > 0 {
		snapshotsByHost, err = s.latestSnapshots(ctx, p.WorkspaceID, hosts, "")
		if err != nil {
			return nil, err
		}
	}
	proj := auth.HostDetailProjectionFor(p)
	canFindings := p.HasPermission(models.PermFindingsRead)
	findingsByHost := make(map[string][]models.Finding)
	if canFindings {
		findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{Status: models.FindingStatusOpen})
		if err != nil {
			return nil, err
		}
		for i := range findings {
			finding := findings[i]
			if finding.WorkspaceID != "" && finding.WorkspaceID != p.WorkspaceID {
				continue
			}
			findingsByHost[finding.HostID] = append(findingsByHost[finding.HostID], finding)
		}
	}
	inputs := make([]analyzer.CloudGraphHostInput, 0, len(hosts))
	for _, host := range hosts {
		if host.WorkspaceID != "" && host.WorkspaceID != p.WorkspaceID {
			continue
		}
		snapshot := auth.ProjectSnapshotForAnalysis(snapshotsByHost[host.ID], proj)
		var filtered []models.Finding
		if canFindings {
			filtered = auth.FilterFindings(findingsByHost[host.ID], proj)
			for i := range filtered {
				filtered[i] = scrubCloudHostFinding(filtered[i])
			}
		}
		inputs = append(inputs, analyzer.CloudGraphHostInput{Host: host, Snapshot: snapshot, Findings: filtered})
	}
	clusters, err := s.store.ListK8sClusters(ctx, p.WorkspaceID, store.MaxCloudPostureHistory)
	if err != nil {
		return nil, err
	}
	clusterNames := make([]string, 0, len(clusters))
	for i := range clusters {
		cluster := clusters[i]
		if cluster.WorkspaceID != "" && cluster.WorkspaceID != p.WorkspaceID {
			continue
		}
		if name := strings.TrimSpace(cluster.ClusterName); name != "" {
			clusterNames = append(clusterNames, name)
		}
	}
	slices.Sort(clusterNames)
	clusterNames = slices.Compact(clusterNames)
	opts := s.graphOptions()
	opts.Context = ctx
	paths := analyzer.BuildCloudAttackPaths(analyzer.CloudAttackPathInput{
		WorkspaceID:     p.WorkspaceID,
		Snapshots:       snapshots,
		Hosts:           inputs,
		K8sClusterNames: clusterNames,
	}, opts)
	pathProj := proj
	pathProj.CanReadFindings = true
	response := models.AttackPathsResponse{Paths: paths}
	projected := auth.ProjectAttackPathsResponse(&response, pathProj)
	if projected == nil {
		return []models.AttackPath{}, nil
	}
	return projected.Paths, nil
}

func cloudPosturePayloadFits(payload any, uri string) bool {
	data, err := json.Marshal(payload)
	if err != nil || len(data) > maxResourceResponseBytes-cloudSizeSafetyMargin {
		return false
	}
	envelope, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage("0"),
		"result": map[string]any{
			"contents": []map[string]any{{
				"uri":      uri,
				"mimeType": "application/json",
				"text":     string(data),
			}},
		},
	})
	return err == nil && len(envelope)+1 <= maxResourceResponseBytes-cloudSizeSafetyMargin
}

func scrubCloudAnyMap(values map[string]any) map[string]any {
	if values == nil {
		return nil
	}
	out := make(map[string]any, len(values))
	for key, value := range values {
		out[secret.ScrubSecrets(key)] = scrubCloudAnyValue(value)
	}
	return out
}

func scrubCloudAnyValue(value any) any {
	switch typed := value.(type) {
	case string:
		return secret.ScrubSecrets(typed)
	case map[string]any:
		return scrubCloudAnyMap(typed)
	case []any:
		out := make([]any, len(typed))
		for i := range typed {
			out[i] = scrubCloudAnyValue(typed[i])
		}
		return out
	case []string:
		out := slices.Clone(typed)
		for i := range out {
			out[i] = secret.ScrubSecrets(out[i])
		}
		return out
	default:
		return value
	}
}

func scrubCloudHostFinding(finding models.Finding) models.Finding {
	finding.ID = secret.ScrubSecrets(finding.ID)
	finding.HostID = secret.ScrubSecrets(finding.HostID)
	finding.Hostname = secret.ScrubSecrets(finding.Hostname)
	finding.Fingerprint = secret.ScrubSecrets(finding.Fingerprint)
	finding.RuleID = secret.ScrubSecrets(finding.RuleID)
	finding.Title = secret.ScrubSecrets(finding.Title)
	finding.Description = secret.ScrubSecrets(finding.Description)
	finding.Remediation = secret.ScrubSecrets(finding.Remediation)
	finding.RemediationCmd = secret.ScrubSecrets(finding.RemediationCmd)
	finding.Service = secret.ScrubSecrets(finding.Service)
	finding.Evidence = scrubCloudAnyMap(finding.Evidence)
	return finding
}

func scrubCloudAttackPaths(paths []models.AttackPath) []models.AttackPath {
	out := make([]models.AttackPath, len(paths))
	for i := range paths {
		path := paths[i]
		path.ID = secret.ScrubSecrets(path.ID)
		path.HostID = secret.ScrubSecrets(path.HostID)
		path.Hostname = secret.ScrubSecrets(path.Hostname)
		path.Title = secret.ScrubSecrets(path.Title)
		path.Summary = secret.ScrubSecrets(path.Summary)
		path.BlastRadius = secret.ScrubSecrets(path.BlastRadius)
		if len(path.HostTags) > 0 {
			tags := make(map[string]string, len(path.HostTags))
			for key, value := range path.HostTags {
				tags[secret.ScrubSecrets(key)] = secret.ScrubSecrets(value)
			}
			path.HostTags = tags
		}
		remediation := slices.Clone(path.Remediation)
		for j := range remediation {
			remediation[j] = secret.ScrubSecrets(remediation[j])
		}
		path.Remediation = remediation
		findingIDs := slices.Clone(path.FindingIDs)
		for j := range findingIDs {
			findingIDs[j] = secret.ScrubSecrets(findingIDs[j])
		}
		path.FindingIDs = findingIDs
		nodes := make([]models.GraphNode, len(path.Nodes))
		for j := range path.Nodes {
			node := path.Nodes[j]
			node.ID = secret.ScrubSecrets(node.ID)
			node.Kind = secret.ScrubSecrets(node.Kind)
			node.Label = secret.ScrubSecrets(node.Label)
			node.Metadata = scrubCloudAnyMap(node.Metadata)
			nodes[j] = node
		}
		path.Nodes = nodes
		edges := make([]models.GraphEdge, len(path.Edges))
		for j := range path.Edges {
			edge := path.Edges[j]
			edge.From = secret.ScrubSecrets(edge.From)
			edge.To = secret.ScrubSecrets(edge.To)
			edge.Relation = secret.ScrubSecrets(edge.Relation)
			edges[j] = edge
		}
		path.Edges = edges
		if path.Reachability != nil {
			reachability := *path.Reachability
			reasons := slices.Clone(reachability.Reasons)
			for j := range reasons {
				reasons[j] = secret.ScrubSecrets(reasons[j])
			}
			reachability.Reasons = reasons
			reachability.EvidenceHashes = slices.Clone(reachability.EvidenceHashes)
			path.Reachability = &reachability
		}
		out[i] = path
	}
	return out
}

func (s *Server) buildCloudSnapshotResource(ctx context.Context, p *auth.Principal, ref resourceRef) (any, error) {
	snap, err := s.store.GetCloudPostureSnapshot(ctx, p.WorkspaceID, ref.snapshotID)
	if err != nil {
		return nil, err
	}
	if snap == nil || (snap.WorkspaceID != "" && snap.WorkspaceID != p.WorkspaceID) {
		return nil, store.ErrNotFound
	}
	models.ScrubCloudPostureSnapshot(snap)
	return snap, nil
}

func (s *Server) auditCloudRead(ctx context.Context, p *auth.Principal, uri string) error {
	const action = "mcp.resource.cloud.read"
	const message = "Read authorized cloud posture resource"
	event, params, err := s.prepareToolAudit(p, time.Now().UTC(), action, "mcp_resource", uri, message, map[string]string{})
	if err != nil {
		return err
	}
	res, err := s.store.AppendGovernanceAudit(ctx, params)
	if err != nil {
		return err
	}
	if s.logStore != nil && s.services != nil && s.services.Audit != nil {
		_, _ = s.services.Audit.DeliverRecorded(ctx, event, res)
	}
	return nil
}
