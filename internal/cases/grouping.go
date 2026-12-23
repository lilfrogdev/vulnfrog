package cases

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	CaseKeyDomain       = "vulnfrog.case.v1\x00"
	MemberHashDomain    = "vulnfrog.case-members.v1\x00"
	EvidenceHashDomain  = "vulnfrog.case-evidence.v1\x00"
	ruleSSHX11Forward   = "ssh-x11-forwarding"
	ruleSSHMaxAuthTries = "ssh-max-auth-tries"
)

type GroupedCase struct {
	WorkspaceID   string
	HostID        string
	CaseKey       []byte
	CaseKeyHex    string
	Kind          models.CaseKind
	Target        models.CaseTarget
	TargetJSON    string
	Severity      models.Severity
	MemberHash    []byte
	MemberHashHex string
	Findings      []models.Finding
	FindingIDs    []string
	AttackPathIDs []string
}

func appendLenPrefixed(dst []byte, value string) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	dst = append(dst, length[:]...)
	return append(dst, value...)
}

func canonicalText(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func canonicalizeTarget(target models.CaseTarget) (models.CaseTarget, error) {
	canonical := models.CaseTarget{Kind: target.Kind}
	switch target.Kind {
	case models.CaseKindPackage:
		canonical.Ecosystem = canonicalText(target.Ecosystem)
		canonical.Manager = canonicalText(target.Manager)
		canonical.PackageName = canonicalText(target.PackageName)
		canonical.Arch = canonicalText(target.Arch)
	case models.CaseKindContainerPackage:
		canonical.ImageID = canonicalImageID(target.ImageID)
		canonical.Ecosystem = canonicalText(target.Ecosystem)
		canonical.PackageName = canonicalText(target.PackageName)
		canonical.Arch = canonicalText(target.Arch)
	case models.CaseKindPort:
		canonical.Protocol = canonicalText(target.Protocol)
		canonical.Port = target.Port
		canonical.NetNamespace = canonicalText(target.NetNamespace)
		canonical.BindScope = canonicalText(target.BindScope)
		if canonical.Port < 0 || canonical.Port > 65535 {
			return models.CaseTarget{}, fmt.Errorf("invalid port %d", target.Port)
		}
	case models.CaseKindSSH:
		canonical.SSHFamily = canonicalText(target.SSHFamily)
		canonical.ConfigID = canonicalText(target.ConfigID)
	case models.CaseKindTLS:
		canonical.TLSSource = canonicalText(target.TLSSource)
		canonical.TLSEndpoint = canonicalText(target.TLSEndpoint)
	case models.CaseKindFallback:
		canonical.Fingerprint = strings.TrimSpace(target.Fingerprint)
	default:
		return models.CaseTarget{}, fmt.Errorf("invalid case target kind %q", target.Kind)
	}
	return canonical, nil
}

func canonicalTargetJSON(target models.CaseTarget) (models.CaseTarget, string, error) {
	canonical, err := canonicalizeTarget(target)
	if err != nil {
		return models.CaseTarget{}, "", err
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return models.CaseTarget{}, "", fmt.Errorf("marshal case target: %w", err)
	}
	if len(raw) > models.MaxCaseTargetJSONBytes {
		return models.CaseTarget{}, "", fmt.Errorf("case target JSON exceeds %d bytes", models.MaxCaseTargetJSONBytes)
	}
	return canonical, string(raw), nil
}

func ComputeCaseKey(workspaceID, hostID string, target models.CaseTarget) ([]byte, string, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	hostID = strings.TrimSpace(hostID)
	if workspaceID == "" || hostID == "" {
		return nil, "", errors.New("workspace and host IDs are required")
	}
	canonical, targetJSON, err := canonicalTargetJSON(target)
	if err != nil {
		return nil, "", err
	}
	buf := make([]byte, 0, len(CaseKeyDomain)+64+len(targetJSON))
	buf = append(buf, CaseKeyDomain...)
	buf = appendLenPrefixed(buf, workspaceID)
	buf = appendLenPrefixed(buf, hostID)
	buf = appendLenPrefixed(buf, string(canonical.Kind))
	buf = appendLenPrefixed(buf, targetJSON)
	sum := sha256.Sum256(buf)
	key := append([]byte(nil), sum[:]...)
	return key, hex.EncodeToString(key), nil
}

func evidenceString(evidence map[string]any, keys ...string) string {
	for _, key := range keys {
		value, ok := evidence[key]
		if !ok || value == nil {
			continue
		}
		switch typed := value.(type) {
		case string:
			if trimmed := strings.TrimSpace(typed); trimmed != "" {
				return trimmed
			}
		case json.Number:
			if strings.TrimSpace(typed.String()) != "" {
				return typed.String()
			}
		case fmt.Stringer:
			if trimmed := strings.TrimSpace(typed.String()); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func evidenceInt(evidence map[string]any, keys ...string) int {
	for _, key := range keys {
		value, ok := evidence[key]
		if !ok || value == nil {
			continue
		}
		switch typed := value.(type) {
		case int:
			return typed
		case int64:
			return int(typed)
		case int32:
			return int(typed)
		case float64:
			return int(typed)
		case float32:
			return int(typed)
		case json.Number:
			if parsed, err := typed.Int64(); err == nil {
				return int(parsed)
			}
		case string:
			var parsed int
			if _, err := fmt.Sscanf(strings.TrimSpace(typed), "%d", &parsed); err == nil {
				return parsed
			}
		}
	}
	return 0
}

func evidenceBool(evidence map[string]any, keys ...string) bool {
	for _, key := range keys {
		value, ok := evidence[key]
		if !ok || value == nil {
			continue
		}
		switch typed := value.(type) {
		case bool:
			return typed
		case string:
			switch strings.ToLower(strings.TrimSpace(typed)) {
			case "true", "yes", "1", "on":
				return true
			}
		}
	}
	return false
}

func evidenceStrings(evidence map[string]any, keys ...string) []string {
	out := make([]string, 0)
	for _, key := range keys {
		value, ok := evidence[key]
		if !ok || value == nil {
			continue
		}
		switch typed := value.(type) {
		case []string:
			for _, item := range typed {
				if trimmed := strings.TrimSpace(item); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		case []any:
			for _, item := range typed {
				switch elem := item.(type) {
				case string:
					if trimmed := strings.TrimSpace(elem); trimmed != "" {
						out = append(out, trimmed)
					}
				case map[string]any:
					if id := evidenceString(elem, "cve_id", "cveID", "cveId", "cve", "id", "advisory_id"); id != "" {
						out = append(out, id)
					}
				}
			}
		case string:
			if trimmed := strings.TrimSpace(typed); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func advisoryEvidenceEntries(evidence map[string]any) []map[string]any {
	out := make([]map[string]any, 0)
	for _, key := range []string{"advisory_fixes", "advisories"} {
		raw, ok := evidence[key]
		if !ok || raw == nil {
			continue
		}
		switch typed := raw.(type) {
		case []map[string]any:
			out = append(out, typed...)
		case []any:
			for _, item := range typed {
				if entry, ok := item.(map[string]any); ok {
					out = append(out, entry)
				}
			}
		case map[string]any:
			out = append(out, typed)
		}
	}
	return out
}

// NormalizeBindScope canonicalizes a bind address, collapsing wildcard and loopback forms into stable scopes.
func NormalizeBindScope(bindAddr string, public bool) string {
	value := strings.TrimSpace(strings.ToLower(bindAddr))
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.TrimSpace(value[1 : len(value)-1])
	}
	switch value {
	case "", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0", "any", "all":
		if public {
			return "public"
		}
		return "wildcard"
	case "public":
		return "public"
	case "wildcard":
		return "wildcard"
	case "loopback", "localhost":
		return "loopback"
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() {
			return "loopback"
		}
		return addr.String()
	}
	if strings.HasPrefix(value, "127.") {
		return "loopback"
	}
	return value
}

func canonicalImageID(raw string) string {
	value := canonicalText(raw)
	if len(value) == 64 && isLowerHexString(value) {
		return "sha256:" + value
	}
	return value
}

func canonicalConfigID(raw string) string {
	value := canonicalText(raw)
	if value == "" {
		return "sshd"
	}
	return value
}

func canonicalEndpoint(raw string) string {
	return canonicalText(raw)
}

func canonicalProtocol(raw string) string {
	value := canonicalText(raw)
	switch value {
	case "tcp4", "tcp6":
		return "tcp"
	case "udp4", "udp6":
		return "udp"
	}
	return value
}

func uniqueNonEmpty(values []string) (string, bool) {
	unique := ""
	for _, raw := range values {
		value := canonicalText(raw)
		if value == "" {
			continue
		}
		if unique == "" {
			unique = value
			continue
		}
		if unique != value {
			return "", false
		}
	}
	return unique, unique != ""
}

func resolveHostPackageMetadata(snap *models.Snapshot, pkgName string) (ecosystem, manager, arch string) {
	if snap == nil {
		return "", "", ""
	}
	name := canonicalText(pkgName)
	if name == "" {
		return "", "", ""
	}
	var ecosystems, managers, archs []string
	for _, pkg := range snap.Facts.Packages {
		if canonicalText(pkg.Name) != name {
			continue
		}
		ecosystems = append(ecosystems, pkg.Ecosystem)
		managers = append(managers, pkg.Manager)
		archs = append(archs, pkg.Arch)
	}
	if value, ok := uniqueNonEmpty(ecosystems); ok {
		ecosystem = value
	}
	if value, ok := uniqueNonEmpty(managers); ok {
		manager = value
	}
	if value, ok := uniqueNonEmpty(archs); ok {
		arch = value
	}
	return ecosystem, manager, arch
}

func containerPackageMatcher(snap *models.Snapshot, image, id, name string) func(models.ContainerPackageInfo) bool {
	ids, names := map[string]bool{}, map[string]bool{}
	ids[id], names[name] = true, true
	if image != "" {
		for _, c := range snap.Facts.Docker.Containers {
			if canonicalImageID(c.ImageID) == image {
				ids[canonicalText(c.ID)], names[canonicalText(c.Name)] = true, true
			}
		}
	}
	delete(ids, "")
	delete(names, "")
	return func(pkg models.ContainerPackageInfo) bool {
		return ids[canonicalText(pkg.ContainerID)] || names[canonicalText(pkg.ContainerName)] || (image != "" && canonicalImageID(pkg.Image) == image)
	}
}

func resolveContainerPackageMetadata(snap *models.Snapshot, pkgName, imageID, containerID, containerName string) (ecosystem, manager, arch string) {
	if snap == nil {
		return "", "", ""
	}
	name := canonicalText(pkgName)
	targetCID := canonicalText(containerID)
	targetName := canonicalText(containerName)
	targetImage := canonicalImageID(imageID)
	if name == "" || (targetCID == "" && targetName == "" && targetImage == "") {
		return "", "", ""
	}
	matches := containerPackageMatcher(snap, targetImage, targetCID, targetName)
	var ecosystems, managers, archs []string
	for _, pkg := range snap.Facts.ContainerPackages {
		if canonicalText(pkg.Name) != name || !matches(pkg) {
			continue
		}
		ecosystems = append(ecosystems, pkg.Ecosystem)
		managers = append(managers, pkg.Manager)
		archs = append(archs, pkg.Arch)
	}
	if value, ok := uniqueNonEmpty(ecosystems); ok {
		ecosystem = value
	}
	if value, ok := uniqueNonEmpty(managers); ok {
		manager = value
	}
	if value, ok := uniqueNonEmpty(archs); ok {
		arch = value
	}
	return ecosystem, manager, arch
}

func isLowerHexString(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isContainerImageDigest(raw string) bool {
	value := canonicalImageID(raw)
	if value == "" {
		return false
	}
	if prefix, digest, ok := strings.Cut(value, ":"); ok {
		switch prefix {
		case "sha256":
			return len(digest) == 64 && isLowerHexString(digest)
		case "sha384":
			return len(digest) == 96 && isLowerHexString(digest)
		case "sha512":
			return len(digest) == 128 && isLowerHexString(digest)
		default:
			return false
		}
	}
	return len(value) == 64 && isLowerHexString(value)
}

func resolveContainerImage(snap *models.Snapshot, evidence map[string]any) (imageID, ecosystem, arch string) {
	imageID = canonicalImageID(evidenceString(evidence, "image_id", "container_image"))
	nestedIDs := make(map[string]struct{})
	for _, entry := range advisoryEvidenceEntries(evidence) {
		if id := canonicalImageID(evidenceString(entry, "image_id", "container_image")); id != "" {
			nestedIDs[id] = struct{}{}
		}
	}
	if len(nestedIDs) > 1 {
		return "", "", ""
	}
	for id := range nestedIDs {
		if imageID != "" && imageID != id {
			return "", "", ""
		}
		imageID = id
	}
	containerID := canonicalText(evidenceString(evidence, "container_id"))
	containerName := canonicalText(evidenceString(evidence, "container_name", "container"))
	imageRef := canonicalImageID(evidenceString(evidence, "image"))
	if snap != nil && (containerID != "" || containerName != "" || (imageID == "" && imageRef != "")) {
		matched := make([]models.DockerContainer, 0, 1)
		for _, container := range snap.Facts.Docker.Containers {
			if containerID != "" && canonicalText(container.ID) != containerID {
				continue
			}
			if containerName != "" && canonicalText(container.Name) != containerName {
				continue
			}
			if containerID == "" && containerName == "" && imageID == "" {
				if canonicalText(container.Image) != imageRef && canonicalImageID(container.ImageID) != imageRef {
					continue
				}
			}
			matched = append(matched, container)
		}
		if containerID != "" || containerName != "" {
			if len(matched) == 0 {
				return "", "", ""
			}
			resolved := canonicalImageID(matched[0].ImageID)
			if resolved == "" {
				return "", "", ""
			}
			for _, container := range matched[1:] {
				if canonicalImageID(container.ImageID) != resolved {
					return "", "", ""
				}
			}
			if imageID != "" && imageID != resolved {
				return "", "", ""
			}
			imageID = resolved
		} else if imageID == "" {
			ids := make(map[string]struct{}, len(matched))
			for _, container := range matched {
				if id := canonicalImageID(container.ImageID); id != "" {
					ids[id] = struct{}{}
				}
			}
			if len(ids) != 1 {
				return "", "", ""
			}
			for id := range ids {
				imageID = id
			}
		}
	}
	if imageID == "" && isContainerImageDigest(imageRef) {
		imageID = imageRef
	}
	if !isContainerImageDigest(imageID) {
		return "", "", ""
	}
	if snap != nil {
		matches := containerPackageMatcher(snap, imageID, containerID, containerName)
		var ecosystems, archs []string
		for _, pkg := range snap.Facts.ContainerPackages {
			if !matches(pkg) {
				continue
			}
			ecosystems = append(ecosystems, pkg.Ecosystem)
			archs = append(archs, pkg.Arch)
		}
		if value, ok := uniqueNonEmpty(ecosystems); ok {
			ecosystem = value
		}
		if value, ok := uniqueNonEmpty(archs); ok {
			arch = value
		}
	}
	return imageID, ecosystem, arch
}

func signalsContainerFinding(f models.Finding) bool {
	if strings.Contains(canonicalText(f.RuleID), "container") {
		return true
	}
	evidence := f.Evidence
	if evidence == nil {
		return false
	}
	if canonicalText(evidenceString(evidence, "source")) == "container" {
		return true
	}
	if evidenceBool(evidence, "container_package") {
		return true
	}
	for _, key := range []string{"container", "container_id", "container_name", "image", "image_id", "container_image"} {
		if evidenceString(evidence, key) != "" {
			return true
		}
		if evidenceBool(evidence, key) {
			return true
		}
	}
	for _, entry := range advisoryEvidenceEntries(evidence) {
		if evidenceString(entry, "image_id", "container_image", "container_id", "container_name") != "" {
			return true
		}
	}
	return false
}

func isContainerPackageFinding(f models.Finding) bool {
	if f.Category != models.CategoryCVE && f.RuleID != analyzer.RuleCVEPackage {
		return false
	}
	if evidenceString(f.Evidence, "image_id", "container_image") != "" {
		return true
	}
	if evidenceBool(f.Evidence, "container_package") {
		return true
	}
	for _, entry := range advisoryEvidenceEntries(f.Evidence) {
		if evidenceString(entry, "image_id", "container_image") != "" {
			return true
		}
	}
	if evidenceBool(f.Evidence, "container") && evidenceString(f.Evidence, "container_id", "container_name") != "" {
		return true
	}
	rule := canonicalText(f.RuleID)
	return strings.Contains(rule, "container") && (strings.Contains(rule, "cve") || strings.Contains(rule, "package"))
}

func ClassifyFindingTarget(f models.Finding, snap *models.Snapshot) models.CaseTarget {
	evidence := f.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	if f.Category == models.CategoryToxicCombo {
		return models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: strings.TrimSpace(f.Fingerprint)}
	}

	if isContainerPackageFinding(f) || signalsContainerFinding(f) {
		pkgName := canonicalText(evidenceString(evidence, "package", "package_name", "name"))
		if pkgName != "" {
			imageID, ecoLookup, archLookup := resolveContainerImage(snap, evidence)
			if imageID != "" {
				containerID := canonicalText(evidenceString(evidence, "container_id"))
				containerName := canonicalText(evidenceString(evidence, "container_name", "container"))
				lookupEco, lookupManager, lookupArch := resolveContainerPackageMetadata(snap, pkgName, imageID, containerID, containerName)
				ecosystem := canonicalText(evidenceString(evidence, "ecosystem"))
				if ecosystem == "" {
					ecosystem = ecoLookup
				}
				if ecosystem == "" {
					ecosystem = lookupEco
				}
				manager := canonicalText(evidenceString(evidence, "manager"))
				if manager == "" {
					manager = lookupManager
				}
				arch := canonicalText(evidenceString(evidence, "arch"))
				if arch == "" {
					arch = archLookup
				}
				if arch == "" {
					arch = lookupArch
				}
				return models.CaseTarget{
					Kind:        models.CaseKindContainerPackage,
					ImageID:     canonicalImageID(imageID),
					Manager:     manager,
					Ecosystem:   ecosystem,
					PackageName: pkgName,
					Arch:        arch,
				}
			}
		}
		return models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: strings.TrimSpace(f.Fingerprint)}
	}

	if f.Category == models.CategoryCVE || f.RuleID == analyzer.RuleCVEPackage ||
		evidenceString(evidence, "package") != "" {
		pkgName := canonicalText(evidenceString(evidence, "package", "package_name", "name"))
		if pkgName != "" {
			lookupEco, lookupManager, lookupArch := resolveHostPackageMetadata(snap, pkgName)
			ecosystem := canonicalText(evidenceString(evidence, "ecosystem"))
			if ecosystem == "" {
				ecosystem = lookupEco
			}
			manager := canonicalText(evidenceString(evidence, "manager"))
			if manager == "" {
				manager = lookupManager
			}
			arch := canonicalText(evidenceString(evidence, "arch"))
			if arch == "" {
				arch = lookupArch
			}
			return models.CaseTarget{
				Kind:        models.CaseKindPackage,
				Ecosystem:   ecosystem,
				Manager:     manager,
				PackageName: pkgName,
				Arch:        arch,
			}
		}
	}

	if f.Category == models.CategorySSH || strings.HasPrefix(strings.ToLower(strings.TrimSpace(f.RuleID)), "ssh-") ||
		canonicalText(evidenceString(evidence, "protocol")) == "ssh" {
		return models.CaseTarget{
			Kind:      models.CaseKindSSH,
			SSHFamily: "sshd",
			ConfigID:  canonicalConfigID(evidenceString(evidence, "config_id")),
		}
	}

	if f.Category == models.CategoryTLS ||
		(f.RuleID == analyzer.RuleCryptoNoPQCKex && canonicalText(evidenceString(evidence, "protocol")) == "tls") {
		source := canonicalText(evidenceString(evidence, "source", "tls_source"))
		endpoint := canonicalEndpoint(evidenceString(evidence, "target", "endpoint", "tls_endpoint"))
		if endpoint == "" {
			endpoint = canonicalEndpoint(f.Service)
		}
		if snap != nil && (source == "" || endpoint == "") {
			var sources []string
			for _, cert := range snap.Facts.TLSCerts {
				if endpoint != "" && canonicalEndpoint(cert.Target) != endpoint {
					continue
				}
				if source != "" && canonicalText(cert.Source) != source {
					continue
				}
				sources = append(sources, cert.Source)
				if endpoint == "" {
					endpoint = canonicalEndpoint(cert.Target)
				}
			}
			if source == "" {
				if value, ok := uniqueNonEmpty(sources); ok {
					source = value
				}
			}
		}
		return models.CaseTarget{
			Kind:        models.CaseKindTLS,
			TLSSource:   source,
			TLSEndpoint: endpoint,
		}
	}

	if f.Category == models.CategoryExposure || f.Category == models.CategoryFirewall || f.Port > 0 {
		port := f.Port
		if port == 0 {
			port = evidenceInt(evidence, "port")
		}
		protocol := canonicalProtocol(evidenceString(evidence, "protocol"))
		rawScope := evidenceString(evidence, "bind_scope")
		if rawScope == "" {
			rawScope = evidenceString(evidence, "bind_address")
		}
		publicHint := evidenceBool(evidence, "public") || canonicalText(rawScope) == "public"
		bindScope := NormalizeBindScope(rawScope, publicHint)
		netNamespace := canonicalText(evidenceString(evidence, "net_namespace"))
		if netNamespace == "" {
			netNamespace = "host"
		}
		return models.CaseTarget{
			Kind:         models.CaseKindPort,
			Protocol:     protocol,
			Port:         port,
			NetNamespace: netNamespace,
			BindScope:    bindScope,
		}
	}

	return models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: strings.TrimSpace(f.Fingerprint)}
}

func activeFinding(f models.Finding) bool {
	return f.Status == models.FindingStatusOpen || f.Status == models.FindingStatusSuppressed
}

func memberHash(members []models.Finding) []byte {
	return memberHashForTarget(members, models.CaseTarget{})
}

func memberHashForTarget(members []models.Finding, target models.CaseTarget) []byte {
	buf := make([]byte, 0, len(MemberHashDomain)+len(members)*256)
	buf = append(buf, MemberHashDomain...)
	for _, member := range members {
		buf = appendLenPrefixed(buf, member.ID)
		buf = appendLenPrefixed(buf, member.Fingerprint)
		buf = appendLenPrefixed(buf, member.RuleID)
		buf = appendLenPrefixed(buf, string(member.Status))
		advisories := append([]string(nil), member.CVEIDs...)
		advisories = append(advisories, evidenceStrings(member.Evidence, "vulnerabilities", "advisories", "cve_ids", "cveids")...)
		if cve := evidenceString(member.Evidence, "cve", "cve_id"); cve != "" {
			advisories = append(advisories, cve)
		}
		sort.Strings(advisories)
		for i, advisory := range advisories {
			if i > 0 && advisories[i-1] == advisory {
				continue
			}
			buf = appendLenPrefixed(buf, advisory)
		}
		buf = appendLenPrefixed(buf, evidenceString(member.Evidence, "fixed_version"))
		buf = appendLenPrefixed(buf, evidenceString(member.Evidence, "fix_status"))
		buf = appendLenPrefixed(buf, evidenceString(member.Evidence, "applicable_range"))
		buf = appendLenPrefixed(buf, evidenceString(member.Evidence, "advisory_source_identity"))
		buf = appendLenPrefixed(buf, canonicalText(evidenceString(member.Evidence, "manager")))
		buf = appendLenPrefixed(buf, canonicalText(evidenceString(member.Evidence, "arch")))
		buf = appendLenPrefixed(buf, canonicalText(evidenceString(member.Evidence, "package", "package_name", "name")))
		buf = appendLenPrefixed(buf, canonicalText(evidenceString(member.Evidence, "ecosystem")))
		buf = appendLenPrefixed(buf, canonicalImageID(evidenceString(member.Evidence, "image_id", "container_image")))
		buf = appendLenPrefixed(buf, canonicalText(target.Manager))
		buf = appendLenPrefixed(buf, canonicalText(target.Arch))
		buf = appendLenPrefixed(buf, canonicalText(target.PackageName))
		buf = appendLenPrefixed(buf, canonicalText(target.Ecosystem))
		buf = appendLenPrefixed(buf, canonicalImageID(target.ImageID))
		for _, req := range normalizedAdvisoryRequirementsForFinding(member, target) {
			buf = appendLenPrefixed(buf, req.AdvisoryID)
			buf = appendLenPrefixed(buf, req.Ecosystem)
			buf = appendLenPrefixed(buf, req.PackageName)
			buf = appendLenPrefixed(buf, req.Manager)
			buf = appendLenPrefixed(buf, req.Arch)
			buf = appendLenPrefixed(buf, req.ImageID)
			buf = appendLenPrefixed(buf, req.ApplicableRange)
			buf = appendLenPrefixed(buf, req.RequiredFixedVersion)
			buf = appendLenPrefixed(buf, req.AdvisorySourceIdentity)
		}
	}
	sum := sha256.Sum256(buf)
	return append([]byte(nil), sum[:]...)
}

func GroupHostFindings(workspaceID, hostID string, findings []models.Finding, snap *models.Snapshot, paths []models.AttackPath) ([]GroupedCase, error) {
	type bucket struct {
		target     models.CaseTarget
		targetJSON string
		caseKey    []byte
		caseKeyHex string
		members    []models.Finding
	}
	buckets := make(map[string]*bucket)
	for _, finding := range findings {
		if !activeFinding(finding) {
			continue
		}
		target := ClassifyFindingTarget(finding, snap)
		key, keyHex, err := ComputeCaseKey(workspaceID, hostID, target)
		if err != nil {
			return nil, fmt.Errorf("case key for finding %q: %w", finding.ID, err)
		}
		canonical, targetJSON, err := canonicalTargetJSON(target)
		if err != nil {
			return nil, err
		}
		existing, ok := buckets[keyHex]
		if !ok {
			existing = &bucket{target: canonical, targetJSON: targetJSON, caseKey: key, caseKeyHex: keyHex}
			buckets[keyHex] = existing
		}
		existing.members = append(existing.members, finding)
	}

	grouped := make([]GroupedCase, 0, len(buckets))
	for _, b := range buckets {
		sort.Slice(b.members, func(i, j int) bool {
			if b.members[i].ID != b.members[j].ID {
				return b.members[i].ID < b.members[j].ID
			}
			if b.members[i].Fingerprint != b.members[j].Fingerprint {
				return b.members[i].Fingerprint < b.members[j].Fingerprint
			}
			return b.members[i].RuleID < b.members[j].RuleID
		})
		findingIDs := make([]string, len(b.members))
		findingSet := make(map[string]struct{}, len(b.members))
		severity := models.SeverityInfo
		maxRank := 0
		for i, member := range b.members {
			findingIDs[i] = member.ID
			findingSet[member.ID] = struct{}{}
			if rank := models.SeverityRank(member.Severity); rank > maxRank {
				maxRank = rank
				severity = member.Severity
			}
		}
		pathSet := make(map[string]struct{})
		for _, path := range paths {
			if strings.TrimSpace(path.ID) == "" {
				continue
			}
			for _, findingID := range path.FindingIDs {
				if _, ok := findingSet[findingID]; ok {
					pathSet[path.ID] = struct{}{}
					break
				}
			}
		}
		attackPathIDs := make([]string, 0, len(pathSet))
		for id := range pathSet {
			attackPathIDs = append(attackPathIDs, id)
		}
		sort.Strings(attackPathIDs)
		mHash := memberHashForTarget(b.members, b.target)
		grouped = append(grouped, GroupedCase{
			WorkspaceID:   workspaceID,
			HostID:        hostID,
			CaseKey:       b.caseKey,
			CaseKeyHex:    b.caseKeyHex,
			Kind:          b.target.Kind,
			Target:        b.target,
			TargetJSON:    b.targetJSON,
			Severity:      severity,
			MemberHash:    mHash,
			MemberHashHex: hex.EncodeToString(mHash),
			Findings:      append([]models.Finding(nil), b.members...),
			FindingIDs:    findingIDs,
			AttackPathIDs: attackPathIDs,
		})
	}
	sort.Slice(grouped, func(i, j int) bool { return grouped[i].CaseKeyHex < grouped[j].CaseKeyHex })
	return grouped, nil
}

func ComputeFindingTargetHash(targetJSON string) []byte {
	sum := sha256.Sum256([]byte(targetJSON))
	return append([]byte(nil), sum[:]...)
}

func ComputeFindingEvidenceHash(f models.Finding) []byte {
	evidenceJSON, _ := json.Marshal(f.Evidence)
	cveIDs := append([]string(nil), f.CVEIDs...)
	sort.Strings(cveIDs)
	buf := make([]byte, 0, len(EvidenceHashDomain)+len(evidenceJSON)+128)
	buf = append(buf, EvidenceHashDomain...)
	buf = appendLenPrefixed(buf, f.RuleID)
	buf = appendLenPrefixed(buf, string(f.Category))
	buf = appendLenPrefixed(buf, f.Fingerprint)
	buf = appendLenPrefixed(buf, string(evidenceJSON))
	for _, cve := range cveIDs {
		buf = appendLenPrefixed(buf, cve)
	}
	sum := sha256.Sum256(buf)
	return append([]byte(nil), sum[:]...)
}
