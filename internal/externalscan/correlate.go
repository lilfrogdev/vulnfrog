package externalscan

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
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
	stale                       bool
}

type liveIndex struct {
	byDigest        map[string][]liveContainer
	byExactPkg      map[string][]livePkgAsset
	byContextualPkg map[string][]livePkgAsset
}

type liveRequestKeys struct {
	digest     string
	contextual map[string]struct{}
	exact      map[string]struct{}
}

func requestedLiveKeys(subject *Subject, findings []finding, violationFindingIdx []int) liveRequestKeys {
	req := liveRequestKeys{
		contextual: map[string]struct{}{},
		exact:      map[string]struct{}{},
	}
	if subject != nil && strings.EqualFold(strings.TrimSpace(subject.Kind), "oci-manifest") {
		req.digest = normalizeDigest(subject.Digest)
	}
	for _, idx := range violationFindingIdx {
		f := findings[idx]
		if !f.ReliablePkg || f.PackageName == "" {
			continue
		}
		rawEco := f.CorrelationEco
		if rawEco == "" {
			rawEco = f.Ecosystem
		}
		exactEco, ctxEco := correlationEcosystemKeys(rawEco)
		if ctxEco == "" {
			continue
		}
		req.contextual[pkgContextKey(ctxEco, f.PackageName)] = struct{}{}
		if f.Version != "" && strings.TrimSpace(f.Arch) != "" && exactEco != "" {
			req.exact[pkgExactKey(exactEco, f.PackageName, f.Version, f.Arch)] = struct{}{}
		}
	}
	return req
}

func pkgExactKey(eco, name, version, arch string) string {
	if canonicalEcosystem(eco) == "rpm" {
		if normalized, ok := purl.RPMVersion(version, ""); ok {
			version = normalized
		}
	}
	return strings.Join([]string{eco, name, version, purl.CanonicalArch(arch)}, "\x00")
}

func pkgContextKey(eco, name string) string {
	return strings.Join([]string{eco, name}, "\x00")
}

func buildLiveIndex(ctx context.Context, live []LiveHostInput, req liveRequestKeys, now time.Time) (*liveIndex, error) {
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
		facts := input.Snapshot.Facts
		hostFresh := facts.CollectorAuthoritativeAt("host", now) && facts.CollectorAuthoritativeAt("host", input.Snapshot.CreatedAt)
		dockerFresh := analyzer.PositiveCollectorFresh(facts, input.Snapshot, "docker", now)
		pkgsFresh := analyzer.PositiveCollectorFresh(facts, input.Snapshot, "packages", now)
		contPkgsFresh := analyzer.PositiveCollectorFresh(facts, input.Snapshot, "container_packages", now)
		containersByID := map[string]liveContainer{}
		if dockerFresh {
			for _, ctr := range facts.Docker.Containers {
				lc := liveContainer{
					hostID: hostID, hostname: hostname,
					containerID: ctr.ID, containerName: ctr.Name, imageDigest: ctr.ImageDigest,
				}
				containersByID[ctr.ID] = lc
				if req.digest == "" {
					continue
				}
				if digest := normalizeDigest(ctr.ImageDigest); digest == req.digest {
					idx.byDigest[digest] = append(idx.byDigest[digest], lc)
				}
			}
		}
		addAsset := func(asset livePkgAsset) {
			exactEco, ctxEco := correlationEcosystemKeys(asset.eco)
			if asset.pkgName == "" || ctxEco == "" {
				return
			}
			asset.eco = exactEco
			ck := pkgContextKey(ctxEco, asset.pkgName)
			if _, wanted := req.contextual[ck]; wanted {
				idx.byContextualPkg[ck] = append(idx.byContextualPkg[ck], asset)
			}
			if !asset.stale && len(req.exact) > 0 && asset.arch != "" && asset.version != "" && exactEco != "" {
				ek := pkgExactKey(exactEco, asset.pkgName, asset.version, asset.arch)
				if _, wanted := req.exact[ek]; wanted {
					idx.byExactPkg[ek] = append(idx.byExactPkg[ek], asset)
				}
			}
		}
		for _, pkg := range facts.Packages {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			pkgStale := !pkgsFresh
			resolvedEco := ""
			if hostFresh {
				resolvedEco = analyzer.ResolveConcreteHostPackageEcosystem(pkg, facts.Host)
			} else {
				selfConcrete := analyzer.ResolveConcreteHostPackageEcosystem(pkg, models.HostMetadata{})
				if selfConcrete != "" && !analyzer.PackageRequiresHostIdentity(pkg, selfConcrete, facts.Host.Distro) {
					resolvedEco = selfConcrete
				} else {
					fallbackHost := facts.Host
					if strings.TrimSpace(fallbackHost.Distro) == "" {
						fallbackHost.Distro = input.Host.Distro
					}
					if strings.TrimSpace(fallbackHost.DistroVersion) == "" {
						fallbackHost.DistroVersion = input.Host.DistroVersion
					}
					resolvedEco = analyzer.NormalizeHostPackageEcosystem(pkg, fallbackHost)
					pkgStale = true
				}
			}
			if resolvedEco == "" {
				resolvedEco = pkg.Ecosystem
				pkgStale = true
			}
			addAsset(livePkgAsset{
				hostID: hostID, hostname: hostname,
				pkgName: pkg.Name, version: pkg.Version, arch: pkg.Arch, eco: resolvedEco,
				stale: pkgStale,
			})
		}
		for _, cp := range facts.ContainerPackages {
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
				stale:     !contPkgsFresh,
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

func collectLiveCandidates(idx *liveIndex, subjectDigest string, f finding) []LiveMatch {
	var candidates []LiveMatch
	appendMatch := func(m LiveMatch) {
		if len(candidates) < maxLiveMatches {
			candidates = append(candidates, m)
		}
	}

	if subjectDigest != "" {
		for _, ctr := range idx.byDigest[subjectDigest] {
			if len(candidates) >= maxLiveMatches {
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

	if len(candidates) < maxLiveMatches && f.ReliablePkg && f.PackageName != "" {
		rawEco := f.CorrelationEco
		if rawEco == "" {
			rawEco = f.Ecosystem
		}
		exactEco, ctxEco := correlationEcosystemKeys(rawEco)
		exactHosts := map[string]struct{}{}
		if f.Version != "" && strings.TrimSpace(f.Arch) != "" && exactEco != "" {
			key := pkgExactKey(exactEco, f.PackageName, f.Version, f.Arch)
			for _, asset := range idx.byExactPkg[key] {
				if len(candidates) >= maxLiveMatches {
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
		if ctxEco != "" {
			for _, asset := range idx.byContextualPkg[pkgContextKey(ctxEco, f.PackageName)] {
				if len(candidates) >= maxLiveMatches {
					break
				}
				if _, hasExact := exactHosts[asset.hostID]; hasExact {
					continue
				}
				m := liveMatchFromAsset(asset, ConfidenceContextual)
				switch {
				case asset.stale && asset.container:
					m.MatchBasis = "historical/stale container package inventory matches package name and ecosystem (unverified)"
				case asset.stale:
					m.MatchBasis = "historical/stale host package inventory matches package name and ecosystem (unverified)"
				case asset.container:
					m.MatchBasis = "package name and ecosystem match container package only"
				default:
					m.MatchBasis = "package name and ecosystem match host package only"
				}
				appendMatch(m)
			}
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		ri, rj := confidenceRank(candidates[i].Confidence), confidenceRank(candidates[j].Confidence)
		if ri != rj {
			return ri < rj
		}
		if candidates[i].HostID != candidates[j].HostID {
			return candidates[i].HostID < candidates[j].HostID
		}
		return candidates[i].ContainerID < candidates[j].ContainerID
	})
	return candidates
}

type liveMatchSet struct {
	matches []LiveMatch
	seen    map[string]struct{}
}

func (s *liveMatchSet) add(m LiveMatch) bool {
	key := strings.Join([]string{m.HostID, m.ContainerID, m.Confidence, m.PackageName, m.Version, m.Architecture, m.ImageDigest}, "|")
	if _, dup := s.seen[key]; dup {
		return true
	}
	if len(s.matches) >= maxLiveMatches {
		return false
	}
	s.seen[key] = struct{}{}
	s.matches = append(s.matches, m)
	return true
}

func retainLiveMatches(set *liveMatchSet, candidates []LiveMatch) []LiveMatch {
	retained := candidates[:0]
	for _, m := range candidates {
		if set.add(m) {
			retained = append(retained, m)
		}
		if len(set.matches) >= maxLiveMatches {
			break
		}
	}
	for i := len(retained); i < len(candidates); i++ {
		candidates[i] = LiveMatch{}
	}
	return retained
}

type liveOverlayBuilder struct {
	overlay  *GraphOverlay
	nodeSeen map[string]struct{}
	edgeSeen map[string]struct{}
}

func newLiveOverlayBuilder() *liveOverlayBuilder {
	return &liveOverlayBuilder{
		overlay:  &GraphOverlay{Source: "external_scan"},
		nodeSeen: map[string]struct{}{},
		edgeSeen: map[string]struct{}{},
	}
}

func (b *liveOverlayBuilder) addNode(n models.GraphNode) bool {
	if _, ok := b.nodeSeen[n.ID]; ok {
		return true
	}
	if len(b.overlay.Nodes) >= maxOverlayNodes {
		return false
	}
	b.nodeSeen[n.ID] = struct{}{}
	b.overlay.Nodes = append(b.overlay.Nodes, n)
	return true
}

func (b *liveOverlayBuilder) addEdge(e models.GraphEdge) {
	if _, ok := b.nodeSeen[e.From]; !ok {
		return
	}
	if _, ok := b.nodeSeen[e.To]; !ok {
		return
	}
	if len(b.overlay.Edges) >= maxOverlayEdges {
		return
	}
	key := e.From + "|" + e.To + "|" + e.Relation
	if _, ok := b.edgeSeen[key]; ok {
		return
	}
	b.edgeSeen[key] = struct{}{}
	b.overlay.Edges = append(b.overlay.Edges, e)
}

func (b *liveOverlayBuilder) addFinding(findingIdx int, f finding, retained []LiveMatch) {
	vulnNodeID := fmt.Sprintf("ext:vuln:%d:%s", findingIdx, sanitizeField(f.ID, 64))
	vulnNodeOK := b.addNode(models.GraphNode{
		ID:       vulnNodeID,
		Kind:     "vulnerability",
		Label:    sanitizeField(f.ID, 128),
		Severity: f.Severity,
	})
	if !vulnNodeOK {
		return
	}
	for _, m := range retained {
		hostNodeID := "ext:host:" + m.HostID
		if b.addNode(models.GraphNode{ID: hostNodeID, Kind: "host", Label: sanitizeField(m.Hostname, 128)}) {
			b.addEdge(models.GraphEdge{From: vulnNodeID, To: hostNodeID, Relation: "matched_on"})
		}
		if m.ContainerID != "" {
			containerNodeID := "ext:container:" + m.ContainerID
			label := m.ContainerName
			if label == "" {
				label = m.ContainerID
			}
			if b.addNode(models.GraphNode{ID: containerNodeID, Kind: "container", Label: sanitizeField(label, 128)}) {
				b.addEdge(models.GraphEdge{From: vulnNodeID, To: containerNodeID, Relation: "matched_in"})
			}
		}
	}
}

func correlateLive(ctx context.Context, subject *Subject, findings []finding, violationFindingIdx []int, live []LiveHostInput, now time.Time) ([]LiveMatch, *GraphOverlay, map[int]bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	req := requestedLiveKeys(subject, findings, violationFindingIdx)
	idx, err := buildLiveIndex(ctx, live, req, now)
	if err != nil {
		return nil, nil, nil, err
	}

	matchSet := &liveMatchSet{seen: map[string]struct{}{}}
	overlay := newLiveOverlayBuilder()
	matchedFindings := map[int]bool{}
	for _, findingIdx := range violationFindingIdx {
		if len(matchSet.matches) >= maxLiveMatches {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		f := findings[findingIdx]
		candidates := collectLiveCandidates(idx, req.digest, f)
		retained := retainLiveMatches(matchSet, candidates)
		if len(retained) > 0 {
			matchedFindings[findingIdx] = true
			overlay.addFinding(findingIdx, f, retained)
		}
	}
	if len(matchSet.matches) == 0 {
		return matchSet.matches, nil, matchedFindings, nil
	}
	return matchSet.matches, overlay.overlay, matchedFindings, nil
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
