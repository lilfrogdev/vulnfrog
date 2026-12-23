package externalscan

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	maxLiveMatches  = 500
	maxOverlayNodes = 128
	maxOverlayEdges = 256
)

func normalizeDigest(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 71 || !strings.HasPrefix(s, "sha256:") {
		return ""
	}
	for i := 7; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return s
}

type liveContainer struct {
	hostID, hostname           string
	containerID, containerName string
	imageDigest                string
}

type livePkgAsset struct {
	hostID, hostname            string
	containerID, containerName  string
	imageDigest                 string
	pkgName, version, arch, eco string
	container                   bool
}

type liveIndex struct {
	byDigest        map[string][]liveContainer
	byExactPkg      map[string][]livePkgAsset
	byContextualPkg map[string][]livePkgAsset
}

func pkgExactKey(eco, name, version, arch string) string {
	return strings.Join([]string{eco, name, version, strings.ToLower(strings.TrimSpace(arch))}, "\x00")
}

func pkgContextKey(eco, name string) string {
	return strings.Join([]string{eco, name}, "\x00")
}

func buildLiveIndex(ctx context.Context, live []LiveHostInput) (*liveIndex, error) {
	idx := &liveIndex{
		byDigest:        map[string][]liveContainer{},
		byExactPkg:      map[string][]livePkgAsset{},
		byContextualPkg: map[string][]livePkgAsset{},
	}
	for _, input := range live {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if input.Snapshot == nil {
			continue
		}
		hostID := input.Host.ID
		hostname := hostLabel(input.Host)
		containersByID := map[string]liveContainer{}
		for _, ctr := range input.Snapshot.Facts.Docker.Containers {
			lc := liveContainer{
				hostID: hostID, hostname: hostname,
				containerID: ctr.ID, containerName: ctr.Name, imageDigest: ctr.ImageDigest,
			}
			containersByID[ctr.ID] = lc
			if digest := normalizeDigest(ctr.ImageDigest); digest != "" {
				idx.byDigest[digest] = append(idx.byDigest[digest], lc)
			}
		}
		addAsset := func(asset livePkgAsset) {
			eco := canonicalEcosystem(asset.eco)
			if asset.pkgName == "" || eco == "" {
				return
			}
			asset.eco = eco
			ck := pkgContextKey(eco, asset.pkgName)
			idx.byContextualPkg[ck] = append(idx.byContextualPkg[ck], asset)
			if asset.arch != "" && asset.version != "" {
				ek := pkgExactKey(eco, asset.pkgName, asset.version, asset.arch)
				idx.byExactPkg[ek] = append(idx.byExactPkg[ek], asset)
			}
		}
		for _, pkg := range input.Snapshot.Facts.Packages {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			addAsset(livePkgAsset{
				hostID: hostID, hostname: hostname,
				pkgName: pkg.Name, version: pkg.Version, arch: pkg.Arch, eco: pkg.Ecosystem,
			})
		}
		for _, cp := range input.Snapshot.Facts.ContainerPackages {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			digest := cp.ImageDigest
			containerName := cp.ContainerName
			if ctr, ok := containersByID[cp.ContainerID]; ok {
				if digest == "" {
					digest = ctr.imageDigest
				}
				if containerName == "" {
					containerName = ctr.containerName
				}
			}
			addAsset(livePkgAsset{
				hostID: hostID, hostname: hostname,
				containerID: cp.ContainerID, containerName: containerName, imageDigest: digest,
				pkgName: cp.Name, version: cp.Version, arch: cp.Arch, eco: cp.Ecosystem,
				container: true,
			})
		}
	}
	return idx, nil
}

func liveMatchFromAsset(asset livePkgAsset, confidence string) LiveMatch {
	return LiveMatch{
		HostID:        asset.hostID,
		Hostname:      asset.hostname,
		Confidence:    confidence,
		ContainerID:   asset.containerID,
		ContainerName: asset.containerName,
		ImageDigest:   asset.imageDigest,
		PackageName:   asset.pkgName,
		Version:       asset.version,
		Architecture:  asset.arch,
	}
}

func correlateLive(ctx context.Context, subject *Subject, findings []finding, policy Policy, failOnUnknown bool, live []LiveHostInput) ([]LiveMatch, *GraphOverlay, map[int]bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	subjectDigest := ""
	if subject != nil && strings.EqualFold(strings.TrimSpace(subject.Kind), "oci-manifest") {
		subjectDigest = normalizeDigest(subject.Digest)
	}
	idx, err := buildLiveIndex(ctx, live)
	if err != nil {
		return nil, nil, nil, err
	}
	var matches []LiveMatch
	seen := map[string]struct{}{}
	add := func(m LiveMatch) bool {
		key := strings.Join([]string{m.HostID, m.ContainerID, m.Confidence, m.PackageName, m.Version, m.Architecture, m.ImageDigest}, "|")
		if _, dup := seen[key]; dup {
			return true
		}
		if len(matches) >= maxLiveMatches {
			return false
		}
		seen[key] = struct{}{}
		matches = append(matches, m)
		return true
	}

	overlay := &GraphOverlay{Source: "external_scan"}
	nodeSeen := map[string]struct{}{}
	edgeSeen := map[string]struct{}{}
	addNode := func(n models.GraphNode) bool {
		if _, ok := nodeSeen[n.ID]; ok {
			return true
		}
		if len(overlay.Nodes) >= maxOverlayNodes {
			return false
		}
		nodeSeen[n.ID] = struct{}{}
		overlay.Nodes = append(overlay.Nodes, n)
		return true
	}
	addEdge := func(e models.GraphEdge) {
		if _, ok := nodeSeen[e.From]; !ok {
			return
		}
		if _, ok := nodeSeen[e.To]; !ok {
			return
		}
		if len(overlay.Edges) >= maxOverlayEdges {
			return
		}
		key := e.From + "|" + e.To + "|" + e.Relation
		if _, ok := edgeSeen[key]; ok {
			return
		}
		edgeSeen[key] = struct{}{}
		overlay.Edges = append(overlay.Edges, e)
	}

	matchedFindings := map[int]bool{}
	for findingIdx, f := range findings {
		if len(matches) >= maxLiveMatches {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		if !violatesPolicy(f, policy, failOnUnknown) {
			continue
		}
		var candidateMatches []LiveMatch
		appendMatch := func(m LiveMatch) {
			if len(candidateMatches) < maxLiveMatches {
				candidateMatches = append(candidateMatches, m)
			}
		}

		if subjectDigest != "" {
			for _, ctr := range idx.byDigest[subjectDigest] {
				if len(candidateMatches) >= maxLiveMatches {
					break
				}
				appendMatch(LiveMatch{
					HostID:        ctr.hostID,
					Hostname:      ctr.hostname,
					Confidence:    ConfidenceExactDigest,
					MatchBasis:    "subject digest matches container image_digest",
					ContainerID:   ctr.containerID,
					ContainerName: ctr.containerName,
					ImageDigest:   ctr.imageDigest,
					PackageName:   f.PackageName,
					Version:       f.Version,
					Architecture:  f.Arch,
				})
			}
		}

		if len(candidateMatches) < maxLiveMatches && f.ReliablePkg && f.PackageName != "" && f.Ecosystem != "" {
			eco := canonicalEcosystem(f.Ecosystem)
			exactHosts := map[string]struct{}{}
			if f.Version != "" && strings.TrimSpace(f.Arch) != "" {
				key := pkgExactKey(eco, f.PackageName, f.Version, f.Arch)
				for _, asset := range idx.byExactPkg[key] {
					if len(candidateMatches) >= maxLiveMatches {
						break
					}
					exactHosts[asset.hostID] = struct{}{}
					m := liveMatchFromAsset(asset, ConfidenceExactPackage)
					if asset.container {
						m.MatchBasis = "package name, ecosystem, version, and architecture match container package"
					} else {
						m.MatchBasis = "package name, ecosystem, version, and architecture match host package"
					}
					appendMatch(m)
				}
			}
			for _, asset := range idx.byContextualPkg[pkgContextKey(eco, f.PackageName)] {
				if len(candidateMatches) >= maxLiveMatches {
					break
				}
				if _, hasExact := exactHosts[asset.hostID]; hasExact {
					continue
				}
				m := liveMatchFromAsset(asset, ConfidenceContextual)
				if asset.container {
					m.MatchBasis = "package name and ecosystem match container package only"
				} else {
					m.MatchBasis = "package name and ecosystem match host package only"
				}
				appendMatch(m)
			}
		}

		sort.SliceStable(candidateMatches, func(i, j int) bool {
			ri, rj := confidenceRank(candidateMatches[i].Confidence), confidenceRank(candidateMatches[j].Confidence)
			if ri != rj {
				return ri < rj
			}
			if candidateMatches[i].HostID != candidateMatches[j].HostID {
				return candidateMatches[i].HostID < candidateMatches[j].HostID
			}
			return candidateMatches[i].ContainerID < candidateMatches[j].ContainerID
		})
		var retained []LiveMatch
		for _, m := range candidateMatches {
			if add(m) {
				retained = append(retained, m)
			}
			if len(matches) >= maxLiveMatches {
				break
			}
		}
		if len(retained) > 0 {
			matchedFindings[findingIdx] = true
			vulnNodeID := fmt.Sprintf("ext:vuln:%d:%s", findingIdx, sanitizeField(f.ID, 64))
			vulnNodeOK := addNode(models.GraphNode{
				ID:       vulnNodeID,
				Kind:     "vulnerability",
				Label:    sanitizeField(f.ID, 128),
				Severity: f.Severity,
			})
			if vulnNodeOK {
				for _, m := range retained {
					hostNodeID := "ext:host:" + m.HostID
					if addNode(models.GraphNode{ID: hostNodeID, Kind: "host", Label: sanitizeField(m.Hostname, 128)}) {
						addEdge(models.GraphEdge{From: vulnNodeID, To: hostNodeID, Relation: "matched_on"})
					}
					if m.ContainerID != "" {
						containerNodeID := "ext:container:" + m.ContainerID
						label := m.ContainerName
						if label == "" {
							label = m.ContainerID
						}
						if addNode(models.GraphNode{ID: containerNodeID, Kind: "container", Label: sanitizeField(label, 128)}) {
							addEdge(models.GraphEdge{From: vulnNodeID, To: containerNodeID, Relation: "matched_in"})
						}
					}
				}
			}
		}
	}
	if len(matches) == 0 {
		return matches, nil, matchedFindings, nil
	}
	return matches, overlay, matchedFindings, nil
}

func violationMatchesLive(v Violation, m LiveMatch) bool {
	if m.Confidence == ConfidenceExactDigest {
		return true
	}
	if m.PackageName == "" || v.PackageName != m.PackageName {
		return false
	}
	if m.Confidence == ConfidenceExactPackage {
		return v.Version == m.Version && m.Architecture != ""
	}
	return true
}

func hostLabel(h models.Host) string {
	if strings.TrimSpace(h.Hostname) != "" {
		return h.Hostname
	}
	return h.ID
}

func confidenceRank(c string) int {
	switch c {
	case ConfidenceExactDigest:
		return 0
	case ConfidenceExactPackage:
		return 1
	default:
		return 2
	}
}
