package cases

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const CurrentPredicateVersion = 1

type PackageAdvisoryFix struct {
	AdvisoryID             string `json:"advisory_id"`
	Ecosystem              string `json:"ecosystem"`
	PackageName            string `json:"package_name"`
	Manager                string `json:"manager,omitempty"`
	Arch                   string `json:"arch,omitempty"`
	ImageID                string `json:"image_id,omitempty"`
	ApplicableRange        string `json:"applicable_range,omitempty"`
	RequiredFixedVersion   string `json:"required_fixed_version"`
	AdvisorySourceIdentity string `json:"advisory_source_identity,omitempty"`
}

func predicateID(family models.CaseKind, f models.Finding) string {
	return fmt.Sprintf("%s:%s", family, f.ID)
}

func normalizeRequirement(req models.PackageFixRequirement) models.PackageFixRequirement {
	return models.PackageFixRequirement{
		AdvisoryID:             strings.TrimSpace(req.AdvisoryID),
		Ecosystem:              canonicalText(req.Ecosystem),
		PackageName:            canonicalText(req.PackageName),
		Manager:                canonicalText(req.Manager),
		Arch:                   canonicalText(req.Arch),
		ImageID:                canonicalImageID(req.ImageID),
		ApplicableRange:        strings.TrimSpace(req.ApplicableRange),
		RequiredFixedVersion:   strings.TrimSpace(req.RequiredFixedVersion),
		AdvisorySourceIdentity: strings.TrimSpace(req.AdvisorySourceIdentity),
	}
}

func sortAndDedupRequirements(reqs []models.PackageFixRequirement) []models.PackageFixRequirement {
	out := make([]models.PackageFixRequirement, len(reqs))
	copy(out, reqs)
	sort.Slice(out, func(i, j int) bool {
		if out[i].AdvisoryID != out[j].AdvisoryID {
			return out[i].AdvisoryID < out[j].AdvisoryID
		}
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].PackageName != out[j].PackageName {
			return out[i].PackageName < out[j].PackageName
		}
		if out[i].Manager != out[j].Manager {
			return out[i].Manager < out[j].Manager
		}
		if out[i].Arch != out[j].Arch {
			return out[i].Arch < out[j].Arch
		}
		if out[i].ImageID != out[j].ImageID {
			return out[i].ImageID < out[j].ImageID
		}
		if out[i].RequiredFixedVersion != out[j].RequiredFixedVersion {
			return out[i].RequiredFixedVersion < out[j].RequiredFixedVersion
		}
		if out[i].ApplicableRange != out[j].ApplicableRange {
			return out[i].ApplicableRange < out[j].ApplicableRange
		}
		return out[i].AdvisorySourceIdentity < out[j].AdvisorySourceIdentity
	})
	dedup := out[:0]
	for _, req := range out {
		if len(dedup) > 0 && dedup[len(dedup)-1] == req {
			continue
		}
		dedup = append(dedup, req)
	}
	return dedup
}

func advisoryFixToRequirement(fix PackageAdvisoryFix) models.PackageFixRequirement {
	return normalizeRequirement(models.PackageFixRequirement{
		AdvisoryID:             fix.AdvisoryID,
		Ecosystem:              fix.Ecosystem,
		PackageName:            fix.PackageName,
		Manager:                fix.Manager,
		Arch:                   fix.Arch,
		ImageID:                fix.ImageID,
		ApplicableRange:        fix.ApplicableRange,
		RequiredFixedVersion:   fix.RequiredFixedVersion,
		AdvisorySourceIdentity: fix.AdvisorySourceIdentity,
	})
}

func advisoryFixFromMap(raw map[string]any) PackageAdvisoryFix {
	return PackageAdvisoryFix{
		AdvisoryID:             evidenceString(raw, "advisory_id", "cve_id", "id", "advisory"),
		Ecosystem:              evidenceString(raw, "ecosystem"),
		PackageName:            evidenceString(raw, "package_name", "package", "name"),
		Manager:                evidenceString(raw, "manager"),
		Arch:                   evidenceString(raw, "arch"),
		ImageID:                evidenceString(raw, "image_id", "container_image"),
		ApplicableRange:        evidenceString(raw, "applicable_range", "range"),
		RequiredFixedVersion:   evidenceString(raw, "required_fixed_version", "fixed_version", "fix_version"),
		AdvisorySourceIdentity: evidenceString(raw, "advisory_source_identity", "source_identity", "source"),
	}
}

func parseAdvisoryFixValue(raw any) []PackageAdvisoryFix {
	if raw == nil {
		return nil
	}
	switch typed := raw.(type) {
	case []PackageAdvisoryFix:
		return append([]PackageAdvisoryFix(nil), typed...)
	case []models.PackageFixRequirement:
		out := make([]PackageAdvisoryFix, 0, len(typed))
		for _, req := range typed {
			out = append(out, PackageAdvisoryFix{
				AdvisoryID:             req.AdvisoryID,
				Ecosystem:              req.Ecosystem,
				PackageName:            req.PackageName,
				Manager:                req.Manager,
				Arch:                   req.Arch,
				ImageID:                req.ImageID,
				ApplicableRange:        req.ApplicableRange,
				RequiredFixedVersion:   req.RequiredFixedVersion,
				AdvisorySourceIdentity: req.AdvisorySourceIdentity,
			})
		}
		return out
	case []map[string]any:
		out := make([]PackageAdvisoryFix, 0, len(typed))
		for _, item := range typed {
			out = append(out, advisoryFixFromMap(item))
		}
		return out
	case map[string]any:
		return []PackageAdvisoryFix{advisoryFixFromMap(typed)}
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var generic any
	if err := json.Unmarshal(encoded, &generic); err != nil {
		return nil
	}
	switch typed := generic.(type) {
	case []any:
		out := make([]PackageAdvisoryFix, 0, len(typed))
		for _, item := range typed {
			if mapped, ok := item.(map[string]any); ok {
				out = append(out, advisoryFixFromMap(mapped))
			}
		}
		return out
	case map[string]any:
		return []PackageAdvisoryFix{advisoryFixFromMap(typed)}
	}
	return nil
}

func normalizedAdvisoryRequirementsForFinding(f models.Finding, target models.CaseTarget) []models.PackageFixRequirement {
	evidence := f.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	pkgName := canonicalText(evidenceString(evidence, "package", "package_name", "name"))
	if pkgName == "" {
		pkgName = canonicalText(target.PackageName)
	}
	ecosystem := canonicalText(evidenceString(evidence, "ecosystem"))
	if ecosystem == "" {
		ecosystem = canonicalText(target.Ecosystem)
	}
	arch := canonicalText(evidenceString(evidence, "arch"))
	if arch == "" {
		arch = canonicalText(target.Arch)
	}
	manager := canonicalText(evidenceString(evidence, "manager"))
	if manager == "" {
		manager = canonicalText(target.Manager)
	}
	imageID := canonicalImageID(evidenceString(evidence, "image_id", "container_image"))
	if imageID == "" {
		imageID = canonicalImageID(target.ImageID)
	}
	reqs := make([]models.PackageFixRequirement, 0)
	for _, fix := range parseAdvisoryFixValue(evidence["advisory_fixes"]) {
		reqs = append(reqs, advisoryFixToRequirement(fix))
	}
	for _, fix := range parseAdvisoryFixValue(evidence["advisories"]) {
		reqs = append(reqs, advisoryFixToRequirement(fix))
	}
	for i := range reqs {
		if reqs[i].Ecosystem == "" {
			reqs[i].Ecosystem = ecosystem
		}
		if reqs[i].PackageName == "" {
			reqs[i].PackageName = pkgName
		}
		if reqs[i].Manager == "" {
			reqs[i].Manager = manager
		}
		if reqs[i].Arch == "" {
			reqs[i].Arch = arch
		}
		if reqs[i].ImageID == "" {
			reqs[i].ImageID = imageID
		}
		reqs[i] = normalizeRequirement(reqs[i])
	}
	return sortAndDedupRequirements(reqs)
}

func freezePackagePredicates(c models.Case, finding models.Finding, snap *models.Snapshot, advisoriesByFinding map[string][]PackageAdvisoryFix) []models.FrozenPredicate {
	predicate := models.FrozenPredicate{
		ID:        predicateID(c.Kind, finding),
		Family:    string(c.Kind),
		FindingID: finding.ID,
		RuleID:    finding.RuleID,
	}
	evidence := finding.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	pkgName := canonicalText(evidenceString(evidence, "package", "package_name", "name"))
	if pkgName == "" {
		pkgName = canonicalText(c.Target.PackageName)
	}
	imageID := canonicalImageID(evidenceString(evidence, "image_id", "container_image"))
	if imageID == "" {
		imageID = canonicalImageID(c.Target.ImageID)
	}
	kind := c.Kind
	if kind == "" {
		kind = c.Target.Kind
	}
	ecosystem := canonicalText(evidenceString(evidence, "ecosystem"))
	if ecosystem == "" {
		ecosystem = canonicalText(c.Target.Ecosystem)
	}
	var snapEco, snapManager, snapArch string
	if kind == models.CaseKindContainerPackage {
		containerID := canonicalText(evidenceString(evidence, "container_id"))
		containerName := canonicalText(evidenceString(evidence, "container_name", "container"))
		snapEco, snapManager, snapArch = resolveContainerPackageMetadata(snap, pkgName, imageID, containerID, containerName)
	} else {
		snapEco, snapManager, snapArch = resolveHostPackageMetadata(snap, pkgName)
	}
	if ecosystem == "" {
		ecosystem = snapEco
	}
	manager := canonicalText(evidenceString(evidence, "manager"))
	if manager == "" {
		manager = canonicalText(c.Target.Manager)
	}
	if manager == "" {
		manager = snapManager
	}
	archFallback := canonicalText(evidenceString(evidence, "arch"))
	if archFallback == "" {
		archFallback = canonicalText(c.Target.Arch)
	}
	if archFallback == "" {
		archFallback = snapArch
	}

	explicit := normalizedAdvisoryRequirementsForFinding(finding, c.Target)
	if advisoriesByFinding != nil {
		for _, fix := range advisoriesByFinding[finding.ID] {
			req := advisoryFixToRequirement(fix)
			if req.Ecosystem == "" {
				req.Ecosystem = ecosystem
			}
			if req.PackageName == "" {
				req.PackageName = pkgName
			}
			if req.Manager == "" {
				req.Manager = manager
			}
			if req.Arch == "" {
				req.Arch = archFallback
			}
			if req.ImageID == "" {
				req.ImageID = imageID
			}
			explicit = append(explicit, normalizeRequirement(req))
		}
	}
	for i := range explicit {
		if explicit[i].Ecosystem == "" {
			explicit[i].Ecosystem = ecosystem
		}
		if explicit[i].PackageName == "" {
			explicit[i].PackageName = pkgName
		}
		if explicit[i].Manager == "" {
			explicit[i].Manager = manager
		}
		if explicit[i].Arch == "" {
			explicit[i].Arch = archFallback
		}
		if explicit[i].ImageID == "" {
			explicit[i].ImageID = imageID
		}
	}

	advisorySet := make(map[string]struct{})
	for _, id := range finding.CVEIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			advisorySet[trimmed] = struct{}{}
		}
	}
	for _, id := range evidenceStrings(evidence, "vulnerabilities", "cve_ids", "cveids", "advisories") {
		advisorySet[id] = struct{}{}
	}
	for _, id := range []string{evidenceString(evidence, "cve", "cve_id")} {
		if id != "" {
			advisorySet[id] = struct{}{}
		}
	}
	for _, req := range explicit {
		if req.AdvisoryID != "" {
			advisorySet[req.AdvisoryID] = struct{}{}
		}
	}

	unsupported := func(reason string) []models.FrozenPredicate {
		predicate.UnsupportedReason = reason
		predicate.Package = nil
		return []models.FrozenPredicate{predicate}
	}

	fixStatus := canonicalText(evidenceString(evidence, "fix_status"))
	fixedVersion := strings.TrimSpace(evidenceString(evidence, "fixed_version"))
	if fixStatus == "unknown" {
		return unsupported("unresolved_fix")
	}
	reqs := append([]models.PackageFixRequirement(nil), explicit...)
	if len(reqs) == 0 {
		if fixedVersion == "" {
			return unsupported("unresolved_fix")
		}
		if len(advisorySet) > 1 {
			return unsupported("incomplete_advisory_fixes")
		}
		advisoryID := ""
		for id := range advisorySet {
			advisoryID = id
		}
		if advisoryID == "" {
			advisoryID = finding.RuleID
		}
		reqs = append(reqs, normalizeRequirement(models.PackageFixRequirement{
			AdvisoryID:             advisoryID,
			Ecosystem:              ecosystem,
			PackageName:            pkgName,
			Manager:                manager,
			Arch:                   archFallback,
			ImageID:                imageID,
			ApplicableRange:        strings.TrimSpace(evidenceString(evidence, "applicable_range")),
			RequiredFixedVersion:   fixedVersion,
			AdvisorySourceIdentity: strings.TrimSpace(evidenceString(evidence, "advisory_source_identity")),
		}))
	} else if len(advisorySet) > 1 {
		covered := make(map[string]struct{})
		for _, req := range reqs {
			if req.AdvisoryID != "" {
				covered[req.AdvisoryID] = struct{}{}
			}
		}
		for id := range advisorySet {
			if _, ok := covered[id]; !ok {
				return unsupported("incomplete_advisory_fixes")
			}
		}
	}

	reqs = sortAndDedupRequirements(reqs)
	for _, req := range reqs {
		if req.RequiredFixedVersion == "" {
			return unsupported("unresolved_fix")
		}
		if req.PackageName == "" {
			return unsupported("unresolved_fix")
		}
		if !SupportedVersionEcosystem(req.Ecosystem) {
			return unsupported("unsupported_ecosystem")
		}
	}
	predicate.Package = reqs
	return []models.FrozenPredicate{predicate}
}

func freezePortPredicates(c models.Case, finding models.Finding) []models.FrozenPredicate {
	predicate := models.FrozenPredicate{
		ID:        predicateID(c.Kind, finding),
		Family:    string(c.Kind),
		FindingID: finding.ID,
		RuleID:    finding.RuleID,
	}
	evidence := finding.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	port := finding.Port
	if port == 0 {
		port = evidenceInt(evidence, "port")
	}
	if port == 0 && c.Target.Kind == models.CaseKindPort {
		port = c.Target.Port
	}
	protocol := canonicalProtocol(evidenceString(evidence, "protocol"))
	if protocol == "" && c.Target.Kind == models.CaseKindPort {
		protocol = canonicalProtocol(c.Target.Protocol)
	}
	netNamespace := canonicalText(evidenceString(evidence, "net_namespace"))
	if netNamespace == "" && c.Target.Kind == models.CaseKindPort {
		netNamespace = canonicalText(c.Target.NetNamespace)
	}
	if netNamespace == "" {
		netNamespace = "host"
	}
	rawScope := evidenceString(evidence, "bind_scope")
	var bindScope string
	if rawScope != "" {
		bindScope = NormalizeBindScope(rawScope, evidenceBool(evidence, "public") || canonicalText(rawScope) == "public")
	} else if c.Target.Kind == models.CaseKindPort && canonicalText(c.Target.BindScope) != "" {
		targetScope := canonicalText(c.Target.BindScope)
		bindScope = NormalizeBindScope(targetScope, targetScope == "public")
	} else {
		bindScope = NormalizeBindScope(evidenceString(evidence, "bind_address"), evidenceBool(evidence, "public"))
	}
	if port <= 0 {
		predicate.UnsupportedReason = "invalid_port_predicate"
		return []models.FrozenPredicate{predicate}
	}
	predicate.Port = &models.PortPredicateSpec{
		Protocol:     protocol,
		Port:         port,
		NetNamespace: netNamespace,
		BindScope:    bindScope,
	}
	return []models.FrozenPredicate{predicate}
}

func freezeSSHPredicates(c models.Case, finding models.Finding) []models.FrozenPredicate {
	predicate := models.FrozenPredicate{
		ID:        predicateID(c.Kind, finding),
		Family:    string(c.Kind),
		FindingID: finding.ID,
		RuleID:    finding.RuleID,
	}
	evidence := finding.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	configID := canonicalConfigID(evidenceString(evidence, "config_id"))
	if configID == "sshd" && c.Target.ConfigID != "" {
		configID = canonicalConfigID(c.Target.ConfigID)
	}
	rule := canonicalText(finding.RuleID)
	spec := &models.SSHPredicateSpec{RuleID: finding.RuleID, ConfigID: configID}
	switch rule {
	case analyzer.RuleSSHRootLogin:
		spec.Directive = "permit_root_login"
		spec.Expected = "no|prohibit-password"
	case analyzer.RuleSSHPasswordAuth:
		spec.Directive = "password_authentication"
		spec.Expected = "no"
	case analyzer.RuleSSHEmptyPasswords:
		spec.Directive = "permit_empty_passwords"
		spec.Expected = "no"
	case ruleSSHX11Forward:
		spec.Directive = "x11_forwarding"
		spec.Expected = "no"
	case ruleSSHMaxAuthTries:
		spec.Directive = "max_auth_tries"
		spec.Expected = "<=4"
	case analyzer.RuleCryptoNoPQCKex:
		spec.Directive = "ssh_pqc_kex"
		spec.Expected = "true"
	default:
		predicate.SSH = spec
		predicate.UnsupportedReason = "unsupported_ssh_rule"
		return []models.FrozenPredicate{predicate}
	}
	predicate.SSH = spec
	return []models.FrozenPredicate{predicate}
}

func freezeTLSPredicates(c models.Case, finding models.Finding, policy models.Policy) []models.FrozenPredicate {
	predicate := models.FrozenPredicate{
		ID:        predicateID(c.Kind, finding),
		Family:    string(c.Kind),
		FindingID: finding.ID,
		RuleID:    finding.RuleID,
	}
	evidence := finding.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	source := canonicalText(evidenceString(evidence, "source", "tls_source"))
	if source == "" && c.Target.Kind == models.CaseKindTLS {
		source = canonicalText(c.Target.TLSSource)
	}
	endpoint := canonicalEndpoint(evidenceString(evidence, "target", "endpoint", "tls_endpoint"))
	if endpoint == "" && c.Target.Kind == models.CaseKindTLS {
		endpoint = canonicalEndpoint(c.Target.TLSEndpoint)
	}
	if endpoint == "" {
		endpoint = canonicalEndpoint(finding.Service)
	}
	spec := &models.TLSPredicateSpec{
		Source:   source,
		Endpoint: endpoint,
		RuleID:   finding.RuleID,
	}
	rule := canonicalText(finding.RuleID)
	switch rule {
	case analyzer.RuleTLSLegacyProtocol:
		spec.RequireMinTLS = "TLS 1.2"
	case analyzer.RuleTLSWeakKey:
		spec.RequireNoWeak = true
	case analyzer.RuleCryptoNoPQCKex:
		spec.RequirePQCKex = true
	case analyzer.RuleTLSExpired, analyzer.RuleTLSExpiringSoon, "tls-expiring":
		spec.RequireValid = true
		high := policy.CertHighDays
		warn := policy.CertWarnDays
		if high <= 0 {
			high = 7
		}
		if warn <= 0 {
			warn = 14
		}
		if warn < high {
			warn = high
		}
		spec.MinDaysValid = warn
	case analyzer.RuleTLSSelfSigned:
		spec.RequireValid = true
	default:
		predicate.TLS = spec
		predicate.UnsupportedReason = "unsupported_tls_rule"
		return []models.FrozenPredicate{predicate}
	}
	predicate.TLS = spec
	return []models.FrozenPredicate{predicate}
}

func FreezePredicates(c models.Case, findings []models.Finding, snap *models.Snapshot, advisoriesByFinding map[string][]PackageAdvisoryFix) (models.FrozenPredicateSet, error) {
	return FreezePredicatesWithPolicy(c, findings, snap, advisoriesByFinding, models.Policy{CertWarnDays: 14})
}

func FreezePredicatesWithPolicy(c models.Case, findings []models.Finding, snap *models.Snapshot, advisoriesByFinding map[string][]PackageAdvisoryFix, policy models.Policy) (models.FrozenPredicateSet, error) {
	active := make([]models.Finding, 0, len(findings))
	seen := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		if !activeFinding(finding) {
			continue
		}
		if _, ok := seen[finding.ID]; ok {
			continue
		}
		seen[finding.ID] = struct{}{}
		active = append(active, finding)
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i].ID != active[j].ID {
			return active[i].ID < active[j].ID
		}
		return active[i].RuleID < active[j].RuleID
	})
	if len(active) == 0 {
		return models.FrozenPredicateSet{}, errors.New("no active findings to freeze predicates from")
	}
	kind := c.Kind
	if kind == "" {
		kind = c.Target.Kind
	}
	if !models.ValidCaseKind(kind) {
		return models.FrozenPredicateSet{}, fmt.Errorf("invalid case kind %q", kind)
	}
	out := models.FrozenPredicateSet{
		Version:  CurrentPredicateVersion,
		CaseKind: kind,
	}
	for _, finding := range active {
		switch kind {
		case models.CaseKindPackage, models.CaseKindContainerPackage:
			c.Kind = kind
			out.Predicates = append(out.Predicates, freezePackagePredicates(c, finding, snap, advisoriesByFinding)...)
		case models.CaseKindPort:
			out.Predicates = append(out.Predicates, freezePortPredicates(c, finding)...)
		case models.CaseKindSSH:
			out.Predicates = append(out.Predicates, freezeSSHPredicates(c, finding)...)
		case models.CaseKindTLS:
			out.Predicates = append(out.Predicates, freezeTLSPredicates(c, finding, policy)...)
		default:
			out.Predicates = append(out.Predicates, models.FrozenPredicate{
				ID:                predicateID(models.CaseKindFallback, finding),
				Family:            string(models.CaseKindFallback),
				FindingID:         finding.ID,
				RuleID:            finding.RuleID,
				UnsupportedReason: "unsupported_case_family",
			})
		}
	}
	sort.Slice(out.Predicates, func(i, j int) bool {
		if out.Predicates[i].ID != out.Predicates[j].ID {
			return out.Predicates[i].ID < out.Predicates[j].ID
		}
		return out.Predicates[i].Family < out.Predicates[j].Family
	})
	encoded, err := json.Marshal(out)
	if err != nil {
		return models.FrozenPredicateSet{}, fmt.Errorf("marshal frozen predicates: %w", err)
	}
	if len(encoded) > models.MaxCasePredicatesJSONBytes {
		return models.FrozenPredicateSet{}, fmt.Errorf("frozen predicates JSON exceeds %d bytes", models.MaxCasePredicatesJSONBytes)
	}
	return out, nil
}
