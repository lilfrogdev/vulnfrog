package cases

import (
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func protocolMatches(required, observed string) bool {
	req := canonicalProtocol(required)
	if req == "" || req == "any" || req == "all" {
		return true
	}
	return req == canonicalProtocol(observed)
}

func requestedBindScopeMatches(required, observedAddr string, observedPublic bool) bool {
	req := canonicalText(required)
	if req == "" || req == "any" || req == "all" {
		return true
	}
	observed := NormalizeBindScope(observedAddr, observedPublic)
	switch req {
	case "public", "wildcard":
		return observedPublic || observed == "public" || observed == "wildcard"
	default:
		return observed == req || observed == "public" || observed == "wildcard"
	}
}

func containerNamespaceMatches(specNamespace string, socket models.ListeningSocket) bool {
	namespace := canonicalText(specNamespace)
	if namespace == "" || namespace == "host" || namespace == "any" || namespace == "all" {
		return true
	}
	return namespace == canonicalText(socket.ContainerID) || namespace == canonicalText(socket.ContainerName)
}

func portObservationRef(obs FreshEvidenceObservation) models.EvidenceRef {
	entries := make([]string, 0, len(obs.Facts.Ports)+8)
	for _, socket := range obs.Facts.Ports {
		entries = append(entries, strings.Join([]string{
			"socket", canonicalProtocol(socket.Protocol), NormalizeBindScope(socket.BindAddress, socket.Public),
			strconv.Itoa(socket.Port), strconv.FormatBool(socket.Public),
			canonicalText(socket.ContainerID), canonicalText(socket.ContainerName),
		}, "|"))
	}
	for _, container := range obs.Facts.Docker.Containers {
		for _, binding := range container.Ports {
			entries = append(entries, strings.Join([]string{
				"docker", canonicalText(container.ID), canonicalText(container.Name),
				NormalizeBindScope(binding.HostIP, true), strconv.Itoa(binding.HostPort),
				strconv.Itoa(binding.ContainerPort), canonicalProtocol(binding.Protocol),
			}, "|"))
		}
	}
	sort.Strings(entries)
	coverage := "nil"
	if collector, ok := obs.Collectors["ports"]; ok && collector.PortsCompleteFamilies != nil {
		coverage = strconv.FormatBool(*collector.PortsCompleteFamilies)
	}
	entries = append(entries, "coverage="+coverage)
	entries = append(entries, "docker="+strconv.FormatBool(obs.Facts.Docker.Available))
	return makeEvidenceRef("port_scan", "ports", "socket_set", entries...)
}

type portObservationRefKey struct {
	workspaceID        string
	hostID             string
	snapshotID         string
	analyzedSnapshotID string
	evidenceEpoch      string
	coverageSet        bool
	coverage           bool
	dockerAvailable    bool
}

func portObservationRefCacheKey(obs FreshEvidenceObservation) portObservationRefKey {
	key := portObservationRefKey{
		workspaceID:        obs.WorkspaceID,
		hostID:             obs.HostID,
		snapshotID:         obs.SnapshotID,
		analyzedSnapshotID: obs.AnalyzedSnapshotID,
		evidenceEpoch:      obs.EvidenceEpoch,
		dockerAvailable:    obs.Facts.Docker.Available,
	}
	if collector, ok := obs.Collectors["ports"]; ok && collector.PortsCompleteFamilies != nil {
		key.coverageSet = true
		key.coverage = *collector.PortsCompleteFamilies
	}
	return key
}

func (vc *verificationContext) cachedPortObservationRef(obs FreshEvidenceObservation) models.EvidenceRef {
	if vc == nil {
		return portObservationRef(obs)
	}
	key := portObservationRefCacheKey(obs)
	if vc.portObsKeySet && vc.portObsKey == key && vc.portObsRef != nil {
		return *vc.portObsRef
	}
	ref := portObservationRef(obs)
	vc.portObsKey = key
	vc.portObsKeySet = true
	vc.portObsRef = &ref
	return ref
}

func evaluatePortPredicate(pred models.FrozenPredicate, observation FreshEvidenceObservation, vc *verificationContext) models.VerificationResult {
	obs := observation
	if pred.Port == nil || pred.Port.Port <= 0 {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_port_predicate"}
	}
	scanRef := vc.cachedPortObservationRef(obs)
	refs := []models.EvidenceRef{scanRef}
	collector := obs.Collectors["ports"]
	if collector.PortsCompleteFamilies == nil || !*collector.PortsCompleteFamilies {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "incomplete_port_coverage"}, refs)
	}
	if collector.PortNamespaceCoverage != nil && !*collector.PortNamespaceCoverage {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "incomplete_port_namespace_coverage"}, refs)
	}
	spec := pred.Port
	scope := canonicalText(spec.BindScope)
	if scope != "" && scope != "any" && scope != "all" {
		scope = NormalizeBindScope(scope, scope == "public")
	}
	for _, socket := range obs.Facts.Ports {
		if socket.Port != spec.Port || !protocolMatches(spec.Protocol, socket.Protocol) {
			continue
		}
		if !containerNamespaceMatches(spec.NetNamespace, socket) {
			continue
		}
		if requestedBindScopeMatches(scope, socket.BindAddress, socket.Public) {
			refs = append(refs, makeEvidenceRef("port_listener", "ports", strconv.Itoa(socket.Port),
				canonicalProtocol(socket.Protocol), NormalizeBindScope(socket.BindAddress, socket.Public),
				strconv.Itoa(socket.Port), strconv.FormatBool(socket.Public), canonicalText(socket.ContainerID)))
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "port_still_listening"}, refs)
		}
	}
	for _, container := range obs.Facts.Docker.Containers {
		for _, binding := range container.Ports {
			if binding.HostPort != spec.Port || !protocolMatches(spec.Protocol, binding.Protocol) {
				continue
			}
			bindingScope := NormalizeBindScope(binding.HostIP, false)
			isPublicHostIP := bindingScope != "loopback"
			if !requestedBindScopeMatches(scope, binding.HostIP, isPublicHostIP) {
				continue
			}
			refs = append(refs, makeEvidenceRef("docker_port_binding", "docker", canonicalText(container.ID),
				canonicalText(container.ID), canonicalText(container.Name), NormalizeBindScope(binding.HostIP, true),
				strconv.Itoa(binding.HostPort), canonicalProtocol(binding.Protocol)))
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "port_still_listening"}, refs)
		}
	}
	return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
}
