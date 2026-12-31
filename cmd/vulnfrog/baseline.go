package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/kernelposture"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
)

type baselineReasonError struct {
	reason string
}

func (e *baselineReasonError) Error() string { return e.reason }

func baselineFail(reason string) error {
	return &baselineReasonError{reason: reason}
}

func baselineFailureReason(err error) string {
	if err == nil {
		return ""
	}
	var reasonErr *baselineReasonError
	if errors.As(err, &reasonErr) && reasonErr.reason != "" {
		return reasonErr.reason
	}
	return "malformed_baseline"
}

func validateScanBaselinePath(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("baseline path is required")
	}
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return errors.New("baseline path must not contain control characters")
	}
	if strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, string(os.PathSeparator)) || strings.HasSuffix(raw, "\\") {
		return errors.New("baseline path must not end with a separator")
	}
	base := filepath.Base(raw)
	if base == "." || base == ".." || base == "" || base == string(os.PathSeparator) {
		return errors.New("baseline path must name a file")
	}
	return nil
}

func splitScanBaselinePath(raw string) (string, string, error) {
	if err := validateScanBaselinePath(raw); err != nil {
		return "", "", err
	}
	dir, base := filepath.Dir(raw), filepath.Base(raw)
	if base == "." || base == ".." || base == "" {
		return "", "", errors.New("baseline path must name a file")
	}
	return dir, base, nil
}

func validObservedHostname(h string) bool {
	h = strings.TrimSpace(h)
	if h == "" || strings.Contains(h, "@") {
		return false
	}
	switch strings.ToLower(h) {
	case "localhost", "localhost.localdomain", "unknown":
		return false
	}
	return true
}

func normalizeAndHashMachineID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if len(s) == 36 {
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return ""
		}
		s = strings.ReplaceAll(s, "-", "")
	}
	if len(s) != 32 || !isLowerHexString(s) {
		return ""
	}
	if strings.Trim(s, "0") == "" || strings.Trim(s, "f") == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func isLowerHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func isLowerHexSHA256(s string) bool {
	return len(s) == 64 && isLowerHexString(s)
}

func canonicalSSHEndpoint(target string, port int) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	host := target
	if _, h, ok := strings.Cut(target, "@"); ok {
		host = h
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.Contains(host, "@") {
		return ""
	}
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		return ""
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func validSSHEndpoint(endpoint string) bool {
	ep := strings.TrimSpace(endpoint)
	if ep == "" || ep != endpoint || strings.Contains(ep, "@") || ep != strings.ToLower(ep) {
		return false
	}
	if strings.IndexFunc(ep, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return false
	}
	idx := strings.LastIndex(ep, ":")
	if idx <= 0 || idx == len(ep)-1 {
		return false
	}
	host := strings.Trim(ep[:idx], "[]")
	if host == "" || strings.ContainsAny(host, " \t") {
		return false
	}
	port := 0
	for i := idx + 1; i < len(ep); i++ {
		c := ep[i]
		if c < '0' || c > '9' {
			return false
		}
		port = port*10 + int(c-'0')
		if port > 65535 {
			return false
		}
	}
	return port >= 1 && port <= 65535
}

func deriveBaselineIdentitySource(b models.ScanBaselineHostBinding) string {
	if !validObservedHostname(b.Hostname) || strings.TrimSpace(b.OS) == "" || strings.TrimSpace(b.Arch) == "" {
		return "none"
	}
	if b.Mode != "local" && b.Mode != "ssh" {
		return "none"
	}
	if isLowerHexSHA256(b.MachineIDHash) {
		return "machine_id"
	}
	if id := strings.TrimSpace(b.HostID); id != "" && id != "scan-host" {
		return "host_id"
	}
	if b.Mode == "ssh" && validSSHEndpoint(b.Endpoint) {
		return "ssh_endpoint"
	}
	return "none"
}

func computeHostFingerprint(b models.ScanBaselineHostBinding) string {
	payload := "v1|" + b.Mode + "|" + b.HostID + "|" + b.MachineIDHash + "|" + b.Endpoint + "|" +
		strings.ToLower(strings.TrimSpace(b.Hostname)) + "|" + strings.ToLower(strings.TrimSpace(b.OS)) + "|" + strings.ToLower(strings.TrimSpace(b.Arch))
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func computePolicyFingerprint(policy models.Policy) string {
	canonical := policy
	canonical.WorkspaceID = ""
	canonical.UpdatedAt = time.Time{}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func baselineNorm(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func baselineNormalizeProtocol(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimSuffix(value, "6")
	return value
}

func baselineProtocolMatches(a, b string) bool {
	pa, pb := baselineNormalizeProtocol(a), baselineNormalizeProtocol(b)
	return pa != "" && pa == pb
}

type offlineBundleMetadata struct {
	Advisories     int
	Usable         int
	Ecosystems     []string
	CoverageDigest string
	ExpandedIDs    []string
	AdvisoryIDs    []string
	GeneratedAt    *time.Time
}

type canonicalBundlePackage struct {
	Name         string   `json:"name"`
	Ecosystem    string   `json:"ecosystem"`
	RangeType    string   `json:"range_type,omitempty"`
	Introduced   string   `json:"introduced"`
	Fixed        string   `json:"fixed"`
	LastAffected string   `json:"last_affected"`
	Limit        string   `json:"limit,omitempty"`
	Versions     []string `json:"versions"`
}

type canonicalBundleAdvisory struct {
	ID       string                   `json:"id"`
	Aliases  []string                 `json:"aliases"`
	Packages []canonicalBundlePackage `json:"packages"`
}

func analyzeOfflineBundleMetadata(b *analyzer.OfflineBundle) offlineBundleMetadata {
	meta := offlineBundleMetadata{}
	if b == nil {
		return meta
	}
	meta.Advisories = len(b.Advisories)
	if !b.GeneratedAt.IsZero() {
		t := b.GeneratedAt.UTC()
		meta.GeneratedAt = &t
	}
	expanded := make(map[string]struct{})
	ecosystems := make(map[string]struct{})
	canonicalAdvisories := make([]string, 0)
	for _, adv := range b.Advisories {
		id := strings.TrimSpace(adv.ID)
		if id == "" {
			continue
		}
		packages := make([]canonicalBundlePackage, 0)
		for _, ap := range adv.AffectedPackages {
			name := strings.TrimSpace(ap.Name)
			if name == "" {
				continue
			}
			eco := canonicalBundleEcosystem(ap.Ecosystem)
			ecosystems[eco] = struct{}{}
			versions := make([]string, 0, len(ap.Versions))
			for _, v := range ap.Versions {
				if trim := strings.TrimSpace(v); trim != "" {
					versions = append(versions, trim)
				}
			}
			sort.Strings(versions)
			versions = slices.Compact(versions)
			pkgName := strings.ToLower(name)
			if strings.TrimSpace(ap.Ecosystem) == "" || analyzer.IsRPMEcosystem(eco) || analyzer.IsRPMEcosystem(ap.Ecosystem) {
				pkgName = name
			}
			packages = append(packages, canonicalBundlePackage{
				Name:         pkgName,
				Ecosystem:    eco,
				RangeType:    strings.ToUpper(strings.TrimSpace(ap.RangeType)),
				Introduced:   strings.TrimSpace(ap.Introduced),
				Fixed:        strings.TrimSpace(ap.Fixed),
				LastAffected: strings.TrimSpace(ap.LastAffected),
				Limit:        strings.TrimSpace(ap.Limit),
				Versions:     versions,
			})
		}
		if len(packages) == 0 {
			continue
		}
		meta.Usable++
		upperID := strings.ToUpper(id)
		expanded[upperID] = struct{}{}
		aliases := make([]string, 0, len(adv.Aliases))
		for _, alias := range adv.Aliases {
			if trim := strings.ToUpper(strings.TrimSpace(alias)); trim != "" {
				aliases = append(aliases, trim)
				expanded[trim] = struct{}{}
			}
		}
		sort.Strings(aliases)
		aliases = slices.Compact(aliases)
		sort.SliceStable(packages, func(i, j int) bool {
			a, c := packages[i], packages[j]
			return cmp.Or(
				cmp.Compare(a.Name, c.Name),
				cmp.Compare(a.Ecosystem, c.Ecosystem),
				cmp.Compare(a.RangeType, c.RangeType),
				cmp.Compare(a.Introduced, c.Introduced),
				cmp.Compare(a.Fixed, c.Fixed),
				cmp.Compare(a.LastAffected, c.LastAffected),
				cmp.Compare(a.Limit, c.Limit),
				cmp.Compare(strings.Join(a.Versions, "\x00"), strings.Join(c.Versions, "\x00")),
			) < 0
		})
		raw, err := json.Marshal(canonicalBundleAdvisory{ID: upperID, Aliases: aliases, Packages: packages})
		if err == nil {
			canonicalAdvisories = append(canonicalAdvisories, string(raw))
		}
	}
	if meta.Usable > 0 {
		meta.Ecosystems = sortedKeys(ecosystems)
		expandedIDs := sortedKeys(expanded)
		meta.ExpandedIDs = expandedIDs
		if len(expandedIDs) > 0 && len(expandedIDs) <= models.MaxBaselineBundleSupersetIDs {
			meta.AdvisoryIDs = append([]string(nil), expandedIDs...)
		}
		sort.Strings(canonicalAdvisories)
		sum := sha256.Sum256([]byte(strings.Join(canonicalAdvisories, "\n")))
		meta.CoverageDigest = hex.EncodeToString(sum[:])
	}
	return meta
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func canonicalBundleEcosystem(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "*"
	}
	if raw == "*" {
		return "literal:*"
	}
	return baselineOSVNormalizeEcosystem(raw)
}

func baselineOSVEcosystem(pkg models.PackageInfo) string {
	raw := strings.TrimSpace(pkg.Ecosystem)
	if raw == "" {
		raw = strings.TrimSpace(pkg.Manager)
	}
	return baselineOSVNormalizeEcosystem(raw)
}

func baselineOSVNormalizeEcosystem(raw string) string {
	return analyzer.NormalizeOSVEcosystem(raw)
}

func baselineOSVEcosystemParts(raw string) (string, string) {
	return analyzer.OSVEcosystemParts(raw)
}

func baselineEcosystemsMatch(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return true
	}
	baseA, relA := baselineOSVEcosystemParts(a)
	baseB, relB := baselineOSVEcosystemParts(b)
	if baseA != baseB {
		return false
	}
	if relA != "" && relB != "" {
		return relA == relB
	}
	return true
}

func bundleEcosystemCovers(ecosystems []string, hostEco string) bool {
	if strings.TrimSpace(hostEco) == "" {
		return false
	}
	hostBase, hostRel := baselineOSVEcosystemParts(hostEco)
	for _, eco := range ecosystems {
		if strings.TrimSpace(eco) == "*" {
			return true
		}
		ecoBase, ecoRel := baselineOSVEcosystemParts(eco)
		if ecoBase != hostBase {
			continue
		}
		if ecoRel == "" || (hostRel != "" && ecoRel == hostRel) {
			return true
		}
	}
	return false
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func checkRawArrayNoNull(raw json.RawMessage, requireObjects bool) error {
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil || arr == nil {
		return errors.New("array required")
	}
	for _, el := range arr {
		trimmed := bytes.TrimSpace(el)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return errors.New("null element")
		}
		if requireObjects && trimmed[0] != '{' {
			return errors.New("object element required")
		}
	}
	return nil
}

func checkRawStringArrayNoBlank(raw json.RawMessage) error {
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil || arr == nil {
		return errors.New("array required")
	}
	for _, el := range arr {
		trimmed := bytes.TrimSpace(el)
		if len(trimmed) == 0 || trimmed[0] != '"' {
			return errors.New("string element required")
		}
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil || strings.TrimSpace(s) == "" {
			return errors.New("non-empty string required")
		}
	}
	return nil
}

func checkRawNestedStringArrays(raw json.RawMessage, fields ...string) error {
	var objs []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &objs); err != nil {
		return errors.New("object array required")
	}
	for _, obj := range objs {
		if obj == nil {
			return errors.New("object required")
		}
		for key, val := range obj {
			for _, field := range fields {
				if strings.EqualFold(key, field) {
					if key != field {
						return errors.New("non-canonical key case")
					}
					if err := checkRawStringArrayNoBlank(val); err != nil {
						return err
					}
					break
				}
			}
		}
	}
	return nil
}

func validateBaselineJSONStrict(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := validateBaselineJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing json token")
	}
	return nil
}

func validBaselineJSONKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func checkRawContainerBooleans(raw json.RawMessage) error {
	var objs []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &objs); err != nil {
		return errors.New("container array required")
	}
	required := []string{"running_as_root", "privileged", "docker_sock", "host_network", "host_pid", "host_ipc", "read_only_rootfs"}
	for _, obj := range objs {
		if obj == nil {
			return errors.New("container object required")
		}
		for _, field := range required {
			val, ok := obj[field]
			if !ok || isJSONNull(val) {
				return errors.New("missing container posture boolean")
			}
			var b bool
			if err := json.Unmarshal(val, &b); err != nil {
				return errors.New("container posture field must be boolean")
			}
		}
	}
	return nil
}

func validateBaselineJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok || !validBaselineJSONKey(key) {
				return errors.New("invalid json key")
			}
			if _, dup := seen[key]; dup {
				return errors.New("duplicate object key")
			}
			seen[key] = struct{}{}
			if err := validateBaselineJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			if err := validateBaselineJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

func parseScanBaselineJSON(raw []byte) (models.ScanBaseline, error) {
	var out models.ScanBaseline
	if err := validateBaselineJSONStrict(raw); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return out, baselineFail("malformed_baseline")
	}
	schemaRaw, ok := top["schema_version"]
	if !ok || isJSONNull(schemaRaw) {
		return out, baselineFail("legacy_or_unsupported_schema")
	}
	var version int
	if err := json.Unmarshal(schemaRaw, &version); err != nil || version != models.ScanBaselineSchemaVersion {
		return out, baselineFail("legacy_or_unsupported_schema")
	}
	for _, key := range []string{"created_at", "host", "inventory", "collector_coverage", "advisory_history", "findings"} {
		val, ok := top[key]
		if !ok || isJSONNull(val) {
			return out, baselineFail("malformed_baseline")
		}
	}
	if err := checkRawArrayNoNull(top["findings"], true); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	var inventory map[string]json.RawMessage
	if err := json.Unmarshal(top["inventory"], &inventory); err != nil || inventory == nil {
		return out, baselineFail("malformed_baseline")
	}
	for _, key := range []string{"packages", "container_packages", "ports", "containers", "services", "tls_targets"} {
		val, ok := inventory[key]
		if !ok || isJSONNull(val) {
			return out, baselineFail("malformed_baseline")
		}
		if err := checkRawArrayNoNull(val, key != "tls_targets"); err != nil {
			return out, baselineFail("malformed_baseline")
		}
	}
	if err := checkRawContainerBooleans(inventory["containers"]); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	var advisory map[string]json.RawMessage
	if err := json.Unmarshal(top["advisory_history"], &advisory); err != nil || advisory == nil {
		return out, baselineFail("malformed_baseline")
	}
	for _, key := range []string{"status", "host_packages_evaluated", "container_packages_evaluated", "sources", "known_advisories", "policy_fingerprint"} {
		val, ok := advisory[key]
		if !ok || isJSONNull(val) {
			return out, baselineFail("malformed_baseline")
		}
	}
	if err := checkRawArrayNoNull(advisory["sources"], true); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	if err := checkRawArrayNoNull(advisory["known_advisories"], true); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	if err := checkRawNestedStringArrays(top["findings"], "cve_ids", "required_collectors"); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	if err := checkRawNestedStringArrays(advisory["sources"], "bundle_advisory_ids", "bundle_ecosystems"); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	if err := checkRawNestedStringArrays(advisory["known_advisories"], "aliases"); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, baselineFail("malformed_baseline")
	}
	return out, nil
}

func canonicalBaselineRPMVersion(ver, eco string) string {
	ver = strings.TrimSpace(ver)
	if !strings.HasPrefix(ver, "0:") {
		return ver
	}
	if canon := canonicalBaselineEco(eco); canon != "" {
		eco = canon
	}
	head, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(eco)), ":")
	switch head {
	case "rpm", "dnf", "yum", "zypper":
		return strings.TrimPrefix(ver, "0:")
	}
	switch pkgversion.NormalizeEcosystem(eco) {
	case "rhel", "centos", "rocky", "almalinux", "fedora", "amazon", "suse", "opensuse":
		return strings.TrimPrefix(ver, "0:")
	default:
		return ver
	}
}

func canonicalBaselineEco(eco string) string {
	trimmed := strings.TrimSpace(eco)
	if trimmed == "" {
		return ""
	}
	if canonical := analyzer.EffectiveOSVEcosystem(models.PackageInfo{Ecosystem: trimmed}); canonical != "" {
		return baselineNorm(canonical)
	}
	return baselineNorm(trimmed)
}

func baselinePackageIdentityEqual(name, version, arch, eco, otherName, otherVersion, otherArch, otherEco string) bool {
	return strings.TrimSpace(name) == strings.TrimSpace(otherName) &&
		canonicalBaselineRPMVersion(version, eco) == canonicalBaselineRPMVersion(otherVersion, otherEco) &&
		baselineNorm(arch) == baselineNorm(otherArch) &&
		canonicalBaselineEco(eco) == canonicalBaselineEco(otherEco)
}

func baselineContainerScopeMatch(id, name, otherID, otherName string) bool {
	id, name, otherID, otherName = strings.TrimSpace(id), strings.TrimSpace(name), strings.TrimSpace(otherID), strings.TrimSpace(otherName)
	if id == "" && name == "" {
		return otherID == "" && otherName == ""
	}
	if otherID == "" && otherName == "" {
		return false
	}
	matched := false
	if id != "" && otherID != "" {
		if !strings.EqualFold(id, otherID) {
			return false
		}
		matched = true
	}
	if name != "" && otherName != "" {
		if !strings.EqualFold(name, otherName) {
			return false
		}
		matched = true
	}
	return matched
}

func baselineFindingMatchesContainer(id, name string, containers []models.ScanBaselineContainer) bool {
	id, name = strings.TrimSpace(id), strings.TrimSpace(name)
	if id == "" && name == "" {
		return false
	}
	for _, c := range containers {
		matched, mismatch := false, false
		if id != "" && strings.TrimSpace(c.ID) != "" {
			if strings.EqualFold(strings.TrimSpace(c.ID), id) {
				matched = true
			} else {
				mismatch = true
			}
		}
		if name != "" && strings.TrimSpace(c.Name) != "" {
			if strings.EqualFold(strings.TrimSpace(c.Name), name) {
				matched = true
			} else {
				mismatch = true
			}
		}
		if matched && !mismatch {
			return true
		}
	}
	return false
}

func isBaselineCVEFinding(f models.ScanBaselineFinding) bool {
	return f.Category == models.CategoryCVE || f.RuleID == analyzer.RuleCVEPackage || f.RuleID == analyzer.RuleToxicPublicService
}

func isBaselineContainerScopedFinding(f models.ScanBaselineFinding) bool {
	return f.Category == models.CategoryDocker || f.RuleID == analyzer.RuleToxicPublicDocker ||
		strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
}

func isBaselinePortExposureFinding(f models.ScanBaselineFinding) bool {
	if f.Category == models.CategoryExposure &&
		f.RuleID != analyzer.RuleServiceNeedsRestart &&
		f.RuleID != analyzer.RuleKernelRebootRequired {
		return true
	}
	switch f.RuleID {
	case analyzer.RuleToxicPublicService, analyzer.RuleToxicPublicDocker, analyzer.RuleToxicPublicSSH:
		return true
	}
	return false
}

func baselineInventoryHasPort(inv models.ScanBaselineInventory, protocol string, port int) bool {
	if baselineNormalizeProtocol(protocol) == "" || port < 1 || port > 65535 {
		return false
	}
	for _, p := range inv.Ports {
		if p.Port == port && baselineProtocolMatches(p.Protocol, protocol) {
			return true
		}
	}
	return false
}

func baselineCVEListContainsRecord(ids []string, rec models.ScanBaselineAdvisoryRecord) bool {
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(rec.ID), id) {
			return true
		}
		for _, alias := range rec.Aliases {
			if strings.EqualFold(strings.TrimSpace(alias), id) {
				return true
			}
		}
	}
	return false
}

func validateScanBaselineStructure(b models.ScanBaseline) error {
	if b.SchemaVersion != models.ScanBaselineSchemaVersion {
		return baselineFail("legacy_or_unsupported_schema")
	}
	if b.CreatedAt.IsZero() {
		return baselineFail("malformed_baseline")
	}
	for _, p := range b.Inventory.Packages {
		if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Version) == "" || strings.TrimSpace(p.Ecosystem) == "" {
			return baselineFail("malformed_baseline")
		}
	}
	for _, p := range b.Inventory.ContainerPackages {
		if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Version) == "" || strings.TrimSpace(p.Ecosystem) == "" ||
			(strings.TrimSpace(p.ContainerID) == "" && strings.TrimSpace(p.ContainerName) == "") {
			return baselineFail("malformed_baseline")
		}
	}
	for _, p := range b.Inventory.Ports {
		if baselineNormalizeProtocol(p.Protocol) == "" || p.Port < 1 || p.Port > 65535 {
			return baselineFail("malformed_baseline")
		}
	}
	for _, c := range b.Inventory.Containers {
		if (strings.TrimSpace(c.ID) == "" && strings.TrimSpace(c.Name) == "") || strings.TrimSpace(c.Image) == "" {
			return baselineFail("malformed_baseline")
		}
	}
	for _, s := range b.Inventory.Services {
		if strings.TrimSpace(s.Unit) == "" {
			return baselineFail("malformed_baseline")
		}
	}
	for _, target := range b.Inventory.TLSTargets {
		if strings.TrimSpace(target) == "" {
			return baselineFail("malformed_baseline")
		}
	}
	type hostPkgIdentity struct{ name, version, arch, eco string }
	type hostPkgNoArch struct{ name, version, eco string }
	hostPkgExact := make(map[hostPkgIdentity]struct{}, len(b.Inventory.Packages))
	hostPkgExactNoArch := make(map[hostPkgNoArch]struct{}, len(b.Inventory.Packages))
	hostPkgArches := make(map[hostPkgNoArch][]string, len(b.Inventory.Packages))
	seenArchByCanon := make(map[hostPkgIdentity]struct{}, len(b.Inventory.Packages))
	for _, p := range b.Inventory.Packages {
		id := hostPkgIdentity{strings.TrimSpace(p.Name), strings.TrimSpace(p.Version), baselineNorm(p.Arch), baselineNorm(p.Ecosystem)}
		hostPkgExact[id] = struct{}{}
		hostPkgExactNoArch[hostPkgNoArch{id.name, id.version, id.eco}] = struct{}{}
		canonVer := canonicalBaselineRPMVersion(p.Version, p.Ecosystem)
		canonEco := canonicalBaselineEco(p.Ecosystem)
		canonID := hostPkgIdentity{id.name, canonVer, id.arch, canonEco}
		if _, dup := seenArchByCanon[canonID]; !dup {
			seenArchByCanon[canonID] = struct{}{}
			na := hostPkgNoArch{id.name, canonVer, canonEco}
			hostPkgArches[na] = append(hostPkgArches[na], id.arch)
		}
	}
	matchHostPkg := func(name, ver, arch, eco string) bool {
		_, ok := hostPkgExact[hostPkgIdentity{strings.TrimSpace(name), strings.TrimSpace(ver), baselineNorm(arch), baselineNorm(eco)}]
		return ok
	}
	type containerPkgKey struct {
		scope, name, version, arch, eco string
	}
	cPkgByID := make(map[containerPkgKey]map[string]struct{}, len(b.Inventory.ContainerPackages))
	cPkgByName := make(map[containerPkgKey]map[string]struct{}, len(b.Inventory.ContainerPackages))
	for _, p := range b.Inventory.ContainerPackages {
		n, v, a, e := strings.TrimSpace(p.Name), strings.TrimSpace(p.Version), baselineNorm(p.Arch), baselineNorm(p.Ecosystem)
		cid, cname := baselineNorm(p.ContainerID), baselineNorm(p.ContainerName)
		if cid != "" {
			k := containerPkgKey{cid, n, v, a, e}
			if cPkgByID[k] == nil {
				cPkgByID[k] = make(map[string]struct{}, 1)
			}
			cPkgByID[k][cname] = struct{}{}
		}
		if cname != "" {
			k := containerPkgKey{cname, n, v, a, e}
			if cPkgByName[k] == nil {
				cPkgByName[k] = make(map[string]struct{}, 1)
			}
			cPkgByName[k][cid] = struct{}{}
		}
	}
	matchContainerPkg := func(cid, cname, name, ver, arch, eco string) bool {
		n, v, a, e := strings.TrimSpace(name), strings.TrimSpace(ver), baselineNorm(arch), baselineNorm(eco)
		idNorm, nameNorm := baselineNorm(cid), baselineNorm(cname)
		if idNorm != "" {
			if names, ok := cPkgByID[containerPkgKey{idNorm, n, v, a, e}]; ok {
				if nameNorm == "" {
					return true
				}
				if _, ok := names[nameNorm]; ok {
					return true
				}
				if _, ok := names[""]; ok {
					return true
				}
			}
			if nameNorm != "" {
				if ids, ok := cPkgByName[containerPkgKey{nameNorm, n, v, a, e}]; ok {
					if _, ok := ids[""]; ok {
						return true
					}
				}
			}
			return false
		}
		if nameNorm != "" {
			_, ok := cPkgByName[containerPkgKey{nameNorm, n, v, a, e}]
			return ok
		}
		return false
	}
	knownHostCVEs := make(map[hostPkgIdentity]map[string]struct{}, len(b.AdvisoryHistory.KnownAdvisories))
	knownHostCVEsNoArch := make(map[hostPkgNoArch]map[string]struct{}, len(b.AdvisoryHistory.KnownAdvisories))
	knownContainerByID := make(map[containerPkgKey]map[string]map[string]struct{})
	knownContainerAnyNameByID := make(map[containerPkgKey]map[string]struct{})
	knownContainerByName := make(map[containerPkgKey]map[string]map[string]struct{})
	knownContainerAnyIDByName := make(map[containerPkgKey]map[string]struct{})
	addKnownIDs := func(dst map[string]struct{}, rec models.ScanBaselineAdvisoryRecord) {
		if id := strings.ToUpper(strings.TrimSpace(rec.ID)); id != "" {
			dst[id] = struct{}{}
		}
		for _, alias := range rec.Aliases {
			if a := strings.ToUpper(strings.TrimSpace(alias)); a != "" {
				dst[a] = struct{}{}
			}
		}
	}
	for _, rec := range b.AdvisoryHistory.KnownAdvisories {
		if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Package) == "" {
			return baselineFail("malformed_baseline")
		}
		if strings.TrimSpace(rec.ContainerID) == "" && strings.TrimSpace(rec.ContainerName) == "" {
			if !matchHostPkg(rec.Package, rec.Version, rec.Arch, rec.Ecosystem) {
				return baselineFail("malformed_baseline")
			}
			recCanonVer := canonicalBaselineRPMVersion(rec.Version, rec.Ecosystem)
			recCanonEco := canonicalBaselineEco(rec.Ecosystem)
			hk := hostPkgIdentity{strings.TrimSpace(rec.Package), recCanonVer, baselineNorm(rec.Arch), recCanonEco}
			if knownHostCVEs[hk] == nil {
				knownHostCVEs[hk] = make(map[string]struct{}, 1+len(rec.Aliases))
			}
			addKnownIDs(knownHostCVEs[hk], rec)
			hna := hostPkgNoArch{hk.name, recCanonVer, recCanonEco}
			if knownHostCVEsNoArch[hna] == nil {
				knownHostCVEsNoArch[hna] = make(map[string]struct{}, 1+len(rec.Aliases))
			}
			addKnownIDs(knownHostCVEsNoArch[hna], rec)
		} else {
			if !matchContainerPkg(rec.ContainerID, rec.ContainerName, rec.Package, rec.Version, rec.Arch, rec.Ecosystem) {
				return baselineFail("malformed_baseline")
			}
			n, v, a, e := strings.TrimSpace(rec.Package), strings.TrimSpace(rec.Version), baselineNorm(rec.Arch), baselineNorm(rec.Ecosystem)
			cid, cname := baselineNorm(rec.ContainerID), baselineNorm(rec.ContainerName)
			if cid != "" {
				k := containerPkgKey{cid, n, v, a, e}
				if knownContainerByID[k] == nil {
					knownContainerByID[k] = make(map[string]map[string]struct{}, 1)
				}
				if knownContainerByID[k][cname] == nil {
					knownContainerByID[k][cname] = make(map[string]struct{}, 1+len(rec.Aliases))
				}
				addKnownIDs(knownContainerByID[k][cname], rec)
				if knownContainerAnyNameByID[k] == nil {
					knownContainerAnyNameByID[k] = make(map[string]struct{}, 1+len(rec.Aliases))
				}
				addKnownIDs(knownContainerAnyNameByID[k], rec)
			}
			if cname != "" {
				k := containerPkgKey{cname, n, v, a, e}
				if knownContainerByName[k] == nil {
					knownContainerByName[k] = make(map[string]map[string]struct{}, 1)
				}
				if knownContainerByName[k][cid] == nil {
					knownContainerByName[k][cid] = make(map[string]struct{}, 1+len(rec.Aliases))
				}
				addKnownIDs(knownContainerByName[k][cid], rec)
				if knownContainerAnyIDByName[k] == nil {
					knownContainerAnyIDByName[k] = make(map[string]struct{}, 1+len(rec.Aliases))
				}
				addKnownIDs(knownContainerAnyIDByName[k], rec)
			}
		}
	}
	knownContainerHasCVE := func(f models.ScanBaselineFinding, upperID string) bool {
		n, v, a, e := strings.TrimSpace(f.Package), strings.TrimSpace(f.Version), baselineNorm(f.Arch), baselineNorm(f.Ecosystem)
		cid, cname := baselineNorm(f.ContainerID), baselineNorm(f.ContainerName)
		if cid != "" {
			if cname == "" {
				_, hit := knownContainerAnyNameByID[containerPkgKey{cid, n, v, a, e}][upperID]
				return hit
			}
			if byName, ok := knownContainerByID[containerPkgKey{cid, n, v, a, e}]; ok {
				if _, hit := byName[cname][upperID]; hit {
					return true
				}
				if _, hit := byName[""][upperID]; hit {
					return true
				}
			}
			if byID, ok := knownContainerByName[containerPkgKey{cname, n, v, a, e}]; ok {
				if _, hit := byID[""][upperID]; hit {
					return true
				}
			}
			return false
		}
		if cname != "" {
			_, hit := knownContainerAnyIDByName[containerPkgKey{cname, n, v, a, e}][upperID]
			return hit
		}
		return false
	}
	for _, f := range b.Findings {
		if strings.TrimSpace(f.Fingerprint) == "" || strings.TrimSpace(f.RuleID) == "" || strings.TrimSpace(string(f.Category)) == "" ||
			strings.TrimSpace(string(f.Severity)) == "" || strings.TrimSpace(f.Title) == "" || len(f.RequiredCollectors) == 0 {
			return baselineFail("malformed_baseline")
		}
		for _, col := range f.RequiredCollectors {
			if strings.TrimSpace(col) == "" {
				return baselineFail("malformed_baseline")
			}
		}
		if isBaselineCVEFinding(f) {
			containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
			if strings.TrimSpace(f.Package) == "" || strings.TrimSpace(f.Version) == "" || strings.TrimSpace(f.Ecosystem) == "" || len(f.CVEIDs) == 0 {
				return baselineFail("malformed_baseline")
			}
			var matchedPkg bool
			var multiArchHost bool
			fCanonVer := canonicalBaselineRPMVersion(f.Version, f.Ecosystem)
			fCanonEco := canonicalBaselineEco(f.Ecosystem)
			fHostNoArch := hostPkgNoArch{strings.TrimSpace(f.Package), fCanonVer, fCanonEco}
			if !containerScoped {
				matchedPkg = matchHostPkg(f.Package, f.Version, f.Arch, f.Ecosystem)
				if arches := hostPkgArches[fHostNoArch]; len(arches) > 1 {
					multiArchHost = true
					if strings.TrimSpace(f.Arch) == "" {
						_, matchedPkg = hostPkgExactNoArch[hostPkgNoArch{strings.TrimSpace(f.Package), strings.TrimSpace(f.Version), baselineNorm(f.Ecosystem)}]
					}
				}
			} else {
				matchedPkg = matchContainerPkg(f.ContainerID, f.ContainerName, f.Package, f.Version, f.Arch, f.Ecosystem)
			}
			if !matchedPkg {
				return baselineFail("malformed_baseline")
			}
			var hostSet map[string]struct{}
			var exactHostSet map[string]struct{}
			requireExactArchHit := false
			if !containerScoped {
				exactHostSet = knownHostCVEs[hostPkgIdentity{strings.TrimSpace(f.Package), fCanonVer, baselineNorm(f.Arch), fCanonEco}]
				if multiArchHost {
					hostSet = knownHostCVEsNoArch[fHostNoArch]
					requireExactArchHit = strings.TrimSpace(f.Arch) != ""
				} else {
					hostSet = exactHostSet
				}
			}
			exactArchHit := !requireExactArchHit
			for _, id := range f.CVEIDs {
				upperID := strings.ToUpper(strings.TrimSpace(id))
				if upperID == "" {
					return baselineFail("malformed_baseline")
				}
				var covered bool
				if !containerScoped {
					_, covered = hostSet[upperID]
					if covered && !exactArchHit {
						_, exactArchHit = exactHostSet[upperID]
					}
				} else {
					covered = knownContainerHasCVE(f, upperID)
				}
				if !covered {
					return baselineFail("malformed_baseline")
				}
			}
			if !exactArchHit {
				return baselineFail("malformed_baseline")
			}
		}
		if isBaselinePortExposureFinding(f) {
			if f.Port < 1 || f.Port > 65535 || baselineNormalizeProtocol(f.Protocol) == "" ||
				!baselineInventoryHasPort(b.Inventory, f.Protocol, f.Port) {
				return baselineFail("malformed_baseline")
			}
			if f.RuleID == analyzer.RuleToxicPublicSSH {
				if !strings.EqualFold(strings.TrimSpace(f.Protocol), "tcp") {
					return baselineFail("malformed_baseline")
				}
				tcpSocket := false
				for _, p := range b.Inventory.Ports {
					if p.Port == f.Port && strings.EqualFold(strings.TrimSpace(p.Protocol), "tcp") {
						tcpSocket = true
						break
					}
				}
				if !tcpSocket {
					return baselineFail("malformed_baseline")
				}
			}
		}
		if f.Category == models.CategoryTLS {
			if f.Port < 0 || f.Port > 65535 {
				return baselineFail("malformed_baseline")
			}
			if f.Port > 0 {
				if baselineNormalizeProtocol(f.Protocol) == "" || !baselineInventoryHasPort(b.Inventory, f.Protocol, f.Port) {
					return baselineFail("malformed_baseline")
				}
			} else {
				if strings.TrimSpace(f.Target) == "" {
					return baselineFail("malformed_baseline")
				}
				found := false
				for _, target := range b.Inventory.TLSTargets {
					if strings.TrimSpace(target) == strings.TrimSpace(f.Target) {
						found = true
						break
					}
				}
				if !found {
					return baselineFail("malformed_baseline")
				}
			}
		}
		if isBaselineContainerScopedFinding(f) {
			if (strings.TrimSpace(f.ContainerID) == "" && strings.TrimSpace(f.ContainerName) == "") ||
				!baselineFindingMatchesContainer(f.ContainerID, f.ContainerName, b.Inventory.Containers) {
				return baselineFail("malformed_baseline")
			}
		}
		if f.RuleID == analyzer.RuleToxicPublicDocker {
			c, ok := findBaselineContainer(b.Inventory.Containers, f.ContainerID, f.ContainerName)
			if !ok || f.Port < 1 || f.Port > 65535 || baselineNormalizeProtocol(f.Protocol) == "" ||
				!baselineContainerOwnsPort(b, c, f.Protocol, f.Port) {
				return baselineFail("malformed_baseline")
			}
		}
	}
	return nil
}

func baselineEcosystemManager(eco string) string {
	head, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(eco)), ":")
	switch head {
	case "ubuntu", "debian", "dpkg", "apt", "deb":
		return "dpkg"
	case "red hat", "redhat", "rhel", "centos", "rocky", "rocky linux", "alma", "alma linux", "almalinux", "fedora", "oracle", "oracle linux", "oraclelinux", "ol", "suse", "opensuse", "amazon", "amazon linux", "rpm", "dnf", "yum", "zypper":
		return "rpm"
	case "alpine", "apk":
		return "apk"
	default:
		return ""
	}
}

func baselineFindingRequiredCollectors(f models.ScanBaselineFinding) []string {
	mf := models.Finding{RuleID: f.RuleID, Category: f.Category, Evidence: map[string]any{}}
	if strings.TrimSpace(f.ExposureLinkage) != "" {
		mf.Evidence["exposure_linkage"] = strings.TrimSpace(f.ExposureLinkage)
	}
	if f.Category == models.CategoryCVE && strings.TrimSpace(f.ContainerID) == "" && strings.TrimSpace(f.ContainerName) == "" {
		if kernelposture.IsKernelImagePackage(models.PackageInfo{
			Name:      f.Package,
			Version:   f.Version,
			Arch:      f.Arch,
			Ecosystem: f.Ecosystem,
			Manager:   baselineEcosystemManager(f.Ecosystem),
		}) {
			mf.Evidence["kernel_package"] = true
		}
	}
	collectors := analyzer.FindingCollectors(mf)
	appendUnique := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || slices.Contains(collectors, name) {
			return
		}
		collectors = append(collectors, name)
	}
	if f.Category == models.CategoryCVE || f.RuleID == analyzer.RuleCVEPackage || f.RuleID == analyzer.RuleToxicPublicService {
		if strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != "" {
			appendUnique("container_packages")
		}
	}
	switch f.Category {
	case models.CategoryRuntime:
		appendUnique("runtime")
	case models.CategoryLogs:
		appendUnique("fim")
	}
	return collectors
}

var baselineCoreCollectors = []string{"packages", "ports", "firewall", "ssh"}

func baselineCollectorComplete(rep models.ScanBaselineCollector) bool {
	return strings.ToLower(strings.TrimSpace(rep.Status)) == models.CollectorStatusComplete && rep.Authoritative && !rep.Truncated
}

func baselineCollectorsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	left := make([]string, len(a))
	right := make([]string, len(b))
	for i := range a {
		left[i] = strings.TrimSpace(a[i])
	}
	for i := range b {
		right[i] = strings.TrimSpace(b[i])
	}
	sort.Strings(left)
	sort.Strings(right)
	return slices.Equal(left, right)
}

func validateCollectorCoverageOne(scan models.ScanBaseline) error {
	names := make([]string, 0, len(scan.CollectorCoverage))
	for name := range scan.CollectorCoverage {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if scan.CollectorCoverage[name].Truncated {
			return baselineFail("truncated_collector_coverage")
		}
	}
	for _, name := range names {
		rep := scan.CollectorCoverage[name]
		status := strings.ToLower(strings.TrimSpace(rep.Status))
		switch status {
		case models.CollectorStatusComplete, models.CollectorStatusPartial, models.CollectorStatusUnavailable,
			models.CollectorStatusUnsupported, models.CollectorStatusSkipped:
		default:
			return baselineFail("incomplete_collector_coverage")
		}
		if status != models.CollectorStatusComplete {
			if status == models.CollectorStatusPartial || status == models.CollectorStatusUnavailable {
				return baselineFail("incomplete_collector_coverage")
			}
			continue
		}
		if !rep.Authoritative || rep.Truncated || rep.CoverageVersion < 1 || rep.CoverageVersion > models.CurrentCoverageVersion {
			return baselineFail("incomplete_collector_coverage")
		}
		if rep.CollectedAt == nil || rep.CollectedAt.IsZero() {
			return baselineFail("incomplete_collector_coverage")
		}
		if rep.StartedAt != nil && !rep.StartedAt.IsZero() {
			if rep.CollectedAt.Before(*rep.StartedAt) || rep.StartedAt.After(scan.CreatedAt.Add(models.DefaultMaxClockSkew)) || scan.CreatedAt.Sub(*rep.StartedAt) > models.DefaultMaxFreshnessAge {
				return baselineFail("incomplete_collector_coverage")
			}
		}
		if rep.CollectedAt.After(scan.CreatedAt.Add(models.DefaultMaxClockSkew)) {
			return baselineFail("incomplete_collector_coverage")
		}
		if scan.CreatedAt.Sub(*rep.CollectedAt) > models.DefaultMaxFreshnessAge {
			return baselineFail("incomplete_collector_coverage")
		}
		if name == "ports" && (rep.PortsCompleteFamilies == nil || !*rep.PortsCompleteFamilies) {
			return baselineFail("incomplete_collector_coverage")
		}
	}
	for _, core := range baselineCoreCollectors {
		rep, ok := scan.CollectorCoverage[core]
		if !ok || !baselineCollectorComplete(rep) {
			return baselineFail("incomplete_collector_coverage")
		}
	}
	for _, f := range scan.Findings {
		expected := baselineFindingRequiredCollectors(f)
		if len(expected) == 0 || len(f.RequiredCollectors) == 0 || !baselineCollectorsEqual(f.RequiredCollectors, expected) {
			return baselineFail("incomplete_collector_coverage")
		}
		for _, collector := range expected {
			rep, ok := scan.CollectorCoverage[collector]
			if !ok || !baselineCollectorComplete(rep) {
				return baselineFail("incomplete_collector_coverage")
			}
		}
	}
	return nil
}

func validateCollectorCoveragePair(base, curr models.ScanBaseline) ([]string, error) {
	if err := validateCollectorCoverageOne(base); err != nil {
		return nil, err
	}
	for _, name := range sortedCollectorNames(curr.CollectorCoverage) {
		if curr.CollectorCoverage[name].Truncated {
			return nil, baselineFail("truncated_collector_coverage")
		}
	}
	for _, name := range sortedCollectorNames(curr.CollectorCoverage) {
		currRep := curr.CollectorCoverage[name]
		switch strings.ToLower(strings.TrimSpace(currRep.Status)) {
		case models.CollectorStatusComplete:
			continue
		case models.CollectorStatusPartial, models.CollectorStatusUnavailable,
			models.CollectorStatusUnsupported, models.CollectorStatusSkipped:
			if baseRep, ok := base.CollectorCoverage[name]; ok && baselineCollectorComplete(baseRep) {
				return nil, baselineFail("collector_coverage_regressed")
			}
		default:
			return nil, baselineFail("incomplete_collector_coverage")
		}
	}
	for _, name := range sortedCollectorNames(base.CollectorCoverage) {
		if !baselineCollectorComplete(base.CollectorCoverage[name]) {
			continue
		}
		if _, ok := curr.CollectorCoverage[name]; !ok {
			return nil, baselineFail("collector_coverage_regressed")
		}
	}
	if err := validateCollectorCoverageOne(curr); err != nil {
		return nil, err
	}
	improved := make([]string, 0)
	allNamesSet := make(map[string]struct{})
	for name := range base.CollectorCoverage {
		allNamesSet[name] = struct{}{}
	}
	for name := range curr.CollectorCoverage {
		allNamesSet[name] = struct{}{}
	}
	for _, name := range sortedKeys(allNamesSet) {
		if slices.Contains(baselineCoreCollectors, name) {
			continue
		}
		currRep, hasCurr := curr.CollectorCoverage[name]
		if !hasCurr || !baselineCollectorComplete(currRep) {
			continue
		}
		baseRep, hasBase := base.CollectorCoverage[name]
		if !hasBase {
			improved = append(improved, name)
			continue
		}
		switch strings.ToLower(strings.TrimSpace(baseRep.Status)) {
		case models.CollectorStatusUnsupported, models.CollectorStatusSkipped:
			improved = append(improved, name)
		}
	}
	sort.Strings(improved)
	return improved, nil
}

func sortedCollectorNames(m map[string]models.ScanBaselineCollector) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func validBaselineAdvisoryReason(reason string) bool {
	switch reason {
	case "bundle_not_evaluated", "osv_not_evaluated", "advisory_evaluation_not_executed",
		"bundle_evaluation_failed", "bundle_expired", "osv_lookup_failed", "filtered_or_unqueried_packages",
		"skipped_advisory_queries", "advisory_pagination_incomplete", "advisory_details_incomplete",
		"advisory_detail_fetch_failed", "advisory_lookup_incomplete", "package_key_collision",
		"advisory_partial_record", "container_packages_not_evaluated", "incomplete_advisory_history":
		return true
	}
	return false
}

func validateAdvisoryCompleteness(scan models.ScanBaseline) error {
	ah := scan.AdvisoryHistory
	if strings.TrimSpace(ah.Status) != models.BaselineAdvisoryComplete {
		if validBaselineAdvisoryReason(strings.TrimSpace(ah.Reason)) {
			return baselineFail(strings.TrimSpace(ah.Reason))
		}
		return baselineFail("incomplete_advisory_history")
	}
	if !ah.HostPackagesEvaluated {
		return baselineFail("incomplete_advisory_history")
	}
	if len(scan.Inventory.Packages) > 0 && len(ah.Sources) == 0 {
		return baselineFail("incomplete_advisory_history")
	}
	if len(scan.Inventory.ContainerPackages) > 0 && !ah.ContainerPackagesEvaluated {
		return baselineFail("incomplete_advisory_history")
	}
	for _, src := range ah.Sources {
		if strings.TrimSpace(src.Source) == "" {
			return baselineFail("malformed_baseline")
		}
		switch strings.TrimSpace(src.Source) {
		case "osv", "offline_bundle":
		default:
			return baselineFail("malformed_baseline")
		}
		if strings.ToLower(strings.TrimSpace(src.Status)) != models.BaselineAdvisoryComplete {
			reason := strings.TrimSpace(src.Reason)
			if validBaselineAdvisoryReason(reason) {
				return baselineFail(reason)
			}
			return baselineFail("incomplete_advisory_history")
		}
	}
	return nil
}

func baselineKnownAdvisoryRecords(facts models.SnapshotFacts, report analyzer.OSVBatchReport, out map[string][]analyzer.Vulnerability, refNow time.Time, kernelSourceAlias map[string]models.PackageInfo) []models.ScanBaselineAdvisoryRecord {
	records, _ := baselineKnownAdvisoryRecordsWithStatus(facts, report, out, refNow, kernelSourceAlias)
	return records
}

func baselineKnownAdvisoryRecordsWithStatus(facts models.SnapshotFacts, report analyzer.OSVBatchReport, out map[string][]analyzer.Vulnerability, refNow time.Time, kernelSourceAlias map[string]models.PackageInfo) ([]models.ScanBaselineAdvisoryRecord, bool) {
	type recordKey struct {
		containerID, containerName string
		name, version, arch, eco   string
		id                         string
	}
	records := make(map[recordKey]models.ScanBaselineAdvisoryRecord)
	add := func(containerID, containerName string, pkg models.PackageInfo, vuln analyzer.Vulnerability) {
		id := strings.ToUpper(strings.TrimSpace(vuln.ID))
		if id == "" {
			return
		}
		key := recordKey{
			containerID: strings.TrimSpace(containerID), containerName: strings.TrimSpace(containerName),
			name: strings.TrimSpace(pkg.Name), version: strings.TrimSpace(pkg.Version), arch: baselineNorm(pkg.Arch),
			eco: baselineNorm(pkg.Ecosystem), id: id,
		}
		aliases := make([]string, 0, len(vuln.Aliases))
		for _, alias := range vuln.Aliases {
			if alias = strings.ToUpper(strings.TrimSpace(alias)); alias != "" {
				aliases = append(aliases, alias)
			}
		}
		sort.Strings(aliases)
		aliases = slices.Compact(aliases)
		if existing, ok := records[key]; ok {
			merged := append([]string{}, existing.Aliases...)
			merged = append(merged, aliases...)
			sort.Strings(merged)
			existing.Aliases = slices.Compact(merged)
			inRank := models.SeverityRank(vuln.Severity)
			curRank := models.SeverityRank(models.Severity(existing.Severity))
			if inRank > curRank || (inRank == curRank && vuln.Severity != "" &&
				(existing.Severity == "" || string(vuln.Severity) < existing.Severity)) {
				existing.Severity = string(vuln.Severity)
			}
			records[key] = existing
			return
		}
		records[key] = models.ScanBaselineAdvisoryRecord{
			ID: id, Aliases: aliases, Package: strings.TrimSpace(pkg.Name), Version: strings.TrimSpace(pkg.Version),
			Arch: strings.TrimSpace(pkg.Arch), Ecosystem: strings.TrimSpace(pkg.Ecosystem),
			ContainerID: strings.TrimSpace(containerID), ContainerName: strings.TrimSpace(containerName),
			Severity: string(vuln.Severity),
		}
	}
	type hostPkgKey struct{ name, version, arch string }
	type hostPkgEcoKey struct{ name, version, arch, eco string }
	type hostPkgAnyArchKey struct{ name, version, eco string }
	canonEcoKey := func(raw string) string {
		base, rel := baselineOSVEcosystemParts(raw)
		if rel != "" {
			return base + ":" + rel
		}
		return base
	}
	pkgIndexAnyArch := make(map[hostPkgAnyArchKey][]models.PackageInfo, len(facts.Packages))
	pkgIndexByEco := make(map[hostPkgEcoKey][]models.PackageInfo, len(facts.Packages)*2)
	pkgIndexByCanonEco := make(map[hostPkgEcoKey][]models.PackageInfo, len(facts.Packages)*2)
	pkgIndexByCanonVerEco := make(map[hostPkgEcoKey][]models.PackageInfo, len(facts.Packages)*2)
	pkgIndexByCanonVerEcoAnyArch := make(map[hostPkgAnyArchKey][]models.PackageInfo, len(facts.Packages)*2)
	baselineHost := models.Host{Distro: facts.Host.Distro, DistroVersion: facts.Host.DistroVersion}
	hostNormPkgs := analyzer.NormalizePackagesForOSV(facts.Packages, baselineHost, facts)
	ecosByPkgKey := make(map[string]string, len(facts.Packages))
	ambiguousPkgKeys := make(map[string]bool)
	for i, pkg := range facts.Packages {
		nameTrim := strings.TrimSpace(pkg.Name)
		verTrim := strings.TrimSpace(pkg.Version)
		archNorm := baselineNorm(pkg.Arch)
		pkgIndexAnyArch[hostPkgAnyArchKey{nameTrim, verTrim, ""}] = append(pkgIndexAnyArch[hostPkgAnyArchKey{nameTrim, verTrim, ""}], pkg)
		osvEco := baselineOSVEcosystem(pkg)
		canonVer := canonicalBaselineRPMVersion(verTrim, osvEco)
		osvEcoNorm := baselineNorm(osvEco)
		rawEcoNorm := baselineNorm(pkg.Ecosystem)
		if osvEcoNorm != "" {
			ek := hostPkgEcoKey{nameTrim, verTrim, archNorm, osvEcoNorm}
			pkgIndexByEco[ek] = append(pkgIndexByEco[ek], pkg)
		}
		if rawEcoNorm != "" && rawEcoNorm != osvEcoNorm {
			ek := hostPkgEcoKey{nameTrim, verTrim, archNorm, rawEcoNorm}
			pkgIndexByEco[ek] = append(pkgIndexByEco[ek], pkg)
		}
		osvCanon := canonEcoKey(osvEco)
		rawCanon := canonEcoKey(pkg.Ecosystem)
		if nameTrim != "" {
			pk := pkg.Name + "@" + pkg.Version
			if prev, exists := ecosByPkgKey[pk]; exists && prev != osvCanon {
				ambiguousPkgKeys[pk] = true
			} else {
				ecosByPkgKey[pk] = osvCanon
			}
		}
		if osvCanon != "" {
			ek := hostPkgEcoKey{nameTrim, verTrim, archNorm, osvCanon}
			pkgIndexByCanonEco[ek] = append(pkgIndexByCanonEco[ek], pkg)
			cvk := hostPkgEcoKey{nameTrim, canonVer, archNorm, osvCanon}
			pkgIndexByCanonVerEco[cvk] = append(pkgIndexByCanonVerEco[cvk], pkg)
			avk := hostPkgAnyArchKey{nameTrim, canonVer, osvCanon}
			pkgIndexByCanonVerEcoAnyArch[avk] = append(pkgIndexByCanonVerEcoAnyArch[avk], pkg)
		}
		if rawCanon != "" && rawCanon != osvCanon {
			ek := hostPkgEcoKey{nameTrim, verTrim, archNorm, rawCanon}
			pkgIndexByCanonEco[ek] = append(pkgIndexByCanonEco[ek], pkg)
			rawCanonVer := canonicalBaselineRPMVersion(verTrim, pkg.Ecosystem)
			cvk := hostPkgEcoKey{nameTrim, rawCanonVer, archNorm, rawCanon}
			pkgIndexByCanonVerEco[cvk] = append(pkgIndexByCanonVerEco[cvk], pkg)
			avk := hostPkgAnyArchKey{nameTrim, rawCanonVer, rawCanon}
			pkgIndexByCanonVerEcoAnyArch[avk] = append(pkgIndexByCanonVerEcoAnyArch[avk], pkg)
		}
		if i < len(hostNormPkgs) {
			hnEco := analyzer.EffectiveOSVEcosystem(hostNormPkgs[i])
			hnCanon := canonEcoKey(hnEco)
			if hnCanon != "" && hnCanon != osvCanon && hnCanon != rawCanon {
				ek := hostPkgEcoKey{nameTrim, verTrim, archNorm, hnCanon}
				pkgIndexByCanonEco[ek] = append(pkgIndexByCanonEco[ek], pkg)
				hnCanonVer := canonicalBaselineRPMVersion(verTrim, hnEco)
				cvk := hostPkgEcoKey{nameTrim, hnCanonVer, archNorm, hnCanon}
				pkgIndexByCanonVerEco[cvk] = append(pkgIndexByCanonVerEco[cvk], pkg)
				avk := hostPkgAnyArchKey{nameTrim, hnCanonVer, hnCanon}
				pkgIndexByCanonVerEcoAnyArch[avk] = append(pkgIndexByCanonVerEcoAnyArch[avk], pkg)
			}
		}
	}
	if kernelSourceAlias == nil {
		_, _, kernelSourceAlias = analyzer.OSVPackagesForHostWithOptions(facts.Packages, models.Host{
			Distro: facts.Host.Distro, DistroVersion: facts.Host.DistroVersion,
		}, facts, refNow, nil)
	}
	for sourceKey, aliasPkg := range kernelSourceAlias {
		aliasCanon := canonEcoKey(baselineOSVEcosystem(aliasPkg))
		if prev, exists := ecosByPkgKey[sourceKey]; exists && prev != aliasCanon {
			ambiguousPkgKeys[sourceKey] = true
		} else {
			ecosByPkgKey[sourceKey] = aliasCanon
		}
	}
	var blankEcoMatcher *analyzer.BlankEcosystemMatcher
	lookupByEco := func(name, ver, arch, outEco string) []models.PackageInfo {
		nameTrim := strings.TrimSpace(name)
		verTrim := strings.TrimSpace(ver)
		archNorm := baselineNorm(arch)
		if outEco == "" {
			if blankEcoMatcher == nil {
				blankEcoMatcher = analyzer.NewBlankEcosystemMatcher(facts.Packages, kernelSourceAlias, baselineHost, facts)
			}
			return blankEcoMatcher.Match(nameTrim, verTrim, archNorm)
		}
		if m := pkgIndexByEco[hostPkgEcoKey{nameTrim, verTrim, archNorm, baselineNorm(outEco)}]; len(m) > 0 {
			return m
		}
		normEco := baselineOSVNormalizeEcosystem(outEco)
		if normOSV := baselineNorm(normEco); normOSV != "" {
			if m := pkgIndexByEco[hostPkgEcoKey{nameTrim, verTrim, archNorm, normOSV}]; len(m) > 0 {
				return m
			}
		}
		if canon := canonEcoKey(outEco); canon != "" {
			if m := pkgIndexByCanonEco[hostPkgEcoKey{nameTrim, verTrim, archNorm, canon}]; len(m) > 0 {
				return m
			}
			canonVer := canonicalBaselineRPMVersion(verTrim, normEco)
			if m := pkgIndexByCanonVerEco[hostPkgEcoKey{nameTrim, canonVer, archNorm, canon}]; len(m) > 0 {
				return m
			}
			if archNorm == "" {
				if m := pkgIndexByCanonVerEcoAnyArch[hostPkgAnyArchKey{nameTrim, canonVer, canon}]; len(m) > 0 {
					return m
				}
			}
		}
		return nil
	}
	hasRawInstalledForEco := func(name, ver, outEco string) bool {
		nameTrim := strings.TrimSpace(name)
		verTrim := strings.TrimSpace(ver)
		if outEco == "" {
			return len(pkgIndexAnyArch[hostPkgAnyArchKey{nameTrim, verTrim, ""}]) > 0
		}
		canon := canonEcoKey(outEco)
		if canon == "" {
			return false
		}
		canonVer := canonicalBaselineRPMVersion(verTrim, baselineOSVNormalizeEcosystem(outEco))
		return len(pkgIndexByCanonVerEcoAnyArch[hostPkgAnyArchKey{nameTrim, canonVer, canon}]) > 0
	}
	type baselinePeerPair struct {
		sourcePkg models.PackageInfo
		aliasPkg  models.PackageInfo
	}
	peerPairsByTarget := make(map[hostPkgKey][]baselinePeerPair, len(kernelSourceAlias))
	peerPairsByCanonTarget := make(map[hostPkgKey][]baselinePeerPair, len(kernelSourceAlias))
	sourceKeys := make([]string, 0, len(kernelSourceAlias))
	for sourceKey := range kernelSourceAlias {
		sourceKeys = append(sourceKeys, sourceKey)
	}
	sort.Strings(sourceKeys)
	for _, sourceKey := range sourceKeys {
		aliasPkg := kernelSourceAlias[sourceKey]
		sourceName, sourceVer, ok := splitBaselinePkgKey(sourceKey)
		if !ok || strings.TrimSpace(sourceName) == "" {
			continue
		}
		srcPkg := models.PackageInfo{
			Name: sourceName, Version: sourceVer, Arch: aliasPkg.Arch,
			Ecosystem: aliasPkg.Ecosystem, Manager: aliasPkg.Manager, Origin: aliasPkg.Origin,
		}
		pair := baselinePeerPair{sourcePkg: srcPkg, aliasPkg: aliasPkg}
		tk := hostPkgKey{strings.TrimSpace(aliasPkg.Name), strings.TrimSpace(aliasPkg.Version), baselineNorm(aliasPkg.Arch)}
		peerPairsByTarget[tk] = append(peerPairsByTarget[tk], pair)
		canonVer := canonicalBaselineRPMVersion(strings.TrimSpace(aliasPkg.Version), baselineOSVEcosystem(aliasPkg))
		ctk := hostPkgKey{strings.TrimSpace(aliasPkg.Name), canonVer, baselineNorm(aliasPkg.Arch)}
		peerPairsByCanonTarget[ctk] = append(peerPairsByCanonTarget[ctk], pair)
	}
	reconcileForPkg := func(pkg models.PackageInfo, outEco string, vulns []analyzer.Vulnerability) []analyzer.Vulnerability {
		if len(vulns) == 0 {
			return vulns
		}
		tk := hostPkgKey{strings.TrimSpace(pkg.Name), strings.TrimSpace(pkg.Version), baselineNorm(pkg.Arch)}
		pairs := peerPairsByTarget[tk]
		if len(pairs) == 0 {
			ecoHint := outEco
			if ecoHint == "" {
				ecoHint = baselineOSVEcosystem(pkg)
			}
			canonVer := canonicalBaselineRPMVersion(strings.TrimSpace(pkg.Version), baselineOSVNormalizeEcosystem(ecoHint))
			pairs = peerPairsByCanonTarget[hostPkgKey{strings.TrimSpace(pkg.Name), canonVer, baselineNorm(pkg.Arch)}]
		}
		eco := strings.TrimSpace(outEco)
		if eco == "" && len(pairs) > 0 {
			eco = analyzer.EffectiveOSVEcosystem(pairs[0].aliasPkg)
		}
		if eco == "" {
			eco = baselineOSVEcosystem(pkg)
		}
		ecoCanon := canonEcoKey(eco)
		var peers []models.PackageInfo
		for _, pair := range pairs {
			aliasCanon := canonEcoKey(analyzer.EffectiveOSVEcosystem(pair.aliasPkg))
			if ecoCanon == "" || aliasCanon == "" || ecoCanon == aliasCanon {
				peers = append(peers, pair.sourcePkg, pair.aliasPkg)
			}
		}
		return report.ReconcilePackageVulnerabilities(eco, pkg, peers, vulns)
	}
	type coveredBinaryKey struct {
		name       string
		version    string
		arch       string
		eco        string
		thirdParty bool
	}
	coveredKeyFor := func(pkg models.PackageInfo) coveredBinaryKey {
		tp := models.IsThirdPartyDebPackage(pkg)
		eco := canonEcoKey(baselineOSVEcosystem(pkg))
		if tp {
			eco = strings.ToLower(models.EcosystemThirdParty)
		}
		return coveredBinaryKey{
			name:       strings.TrimSpace(pkg.Name),
			version:    strings.TrimSpace(pkg.Version),
			arch:       baselineNorm(pkg.Arch),
			eco:        eco,
			thirdParty: tp,
		}
	}
	coveredBinaryPkgs := make(map[coveredBinaryKey]struct{}, len(report.PerPackage))
	coveredSourceKeys := make(map[string]struct{})
	canonMatchedVulnIDsByRawKey := make(map[string]map[string]struct{})
	rpmMatchedVulnIDsByCanonKey := make(map[string]map[string]struct{})
	recordOutcomeIDs := func(name, ver, eco string, vulns []analyzer.Vulnerability, extraRPM bool) {
		if len(vulns) == 0 {
			return
		}
		rawKey := name + "@" + ver
		if canonMatchedVulnIDsByRawKey[rawKey] == nil {
			canonMatchedVulnIDsByRawKey[rawKey] = make(map[string]struct{}, len(vulns))
		}
		for _, vuln := range vulns {
			analyzer.AddVulnerabilityIdentities(canonMatchedVulnIDsByRawKey[rawKey], vuln)
		}
		if extraRPM || analyzer.IsRPMEcosystem(eco) {
			rpmKey := name + "@" + strings.TrimPrefix(strings.TrimSpace(ver), "0:")
			if rpmMatchedVulnIDsByCanonKey[rpmKey] == nil {
				rpmMatchedVulnIDsByCanonKey[rpmKey] = make(map[string]struct{}, len(vulns))
			}
			for _, vuln := range vulns {
				analyzer.AddVulnerabilityIdentities(rpmMatchedVulnIDsByCanonKey[rpmKey], vuln)
			}
		}
	}
	unmatchedPositive := false
	for _, outcome := range report.PerPackage {
		if strings.TrimSpace(outcome.Name) == "" {
			if len(outcome.Vulns) > 0 {
				unmatchedPositive = true
			}
			continue
		}
		outEco := analyzer.NormalizeOutcomeEcosystemForHost(strings.TrimSpace(outcome.Ecosystem), baselineHost, facts)
		rawOutKey := outcome.Name + "@" + outcome.Version
		var matched []models.PackageInfo
		usedSourceAlias := false
		aliasKey := rawOutKey
		if sk, aliasPkg, ok := analyzer.ResolveKernelSourceAlias(kernelSourceAlias, outcome.Name, outcome.Version, outEco); ok &&
			(outEco != "" || !analyzer.HasBlankEcoSourceConflict(facts.Packages, aliasPkg, baselineHost, facts, outcome.Name, outcome.Version, outcome.Arch)) &&
			(strings.EqualFold(strings.TrimSpace(outcome.Arch), strings.TrimSpace(aliasPkg.Arch)) ||
				(strings.TrimSpace(outcome.Arch) == "" && !hasRawInstalledForEco(outcome.Name, outcome.Version, outEco))) {
			matched = lookupByEco(aliasPkg.Name, aliasPkg.Version, aliasPkg.Arch, outEco)
			if len(matched) > 0 {
				usedSourceAlias = true
				aliasKey = sk
			}
		}
		if len(matched) == 0 {
			matched = lookupByEco(outcome.Name, outcome.Version, outcome.Arch, outEco)
		}
		if len(matched) == 0 {
			if len(outcome.Vulns) > 0 {
				unmatchedPositive = true
				recordOutcomeIDs(outcome.Name, outcome.Version, outEco, outcome.Vulns, analyzer.IsRPMEcosystem(outcome.Ecosystem))
			}
			continue
		}
		if usedSourceAlias {
			coveredSourceKeys[aliasKey] = struct{}{}
			if rawOutKey == aliasKey {
				coveredSourceKeys[rawOutKey] = struct{}{}
			} else if ap, hasRaw := kernelSourceAlias[rawOutKey]; hasRaw &&
				(outEco == "" || canonEcoKey(outEco) == canonEcoKey(baselineOSVEcosystem(ap))) {
				coveredSourceKeys[rawOutKey] = struct{}{}
			}
		} else {
			for _, pkg := range matched {
				coveredBinaryPkgs[coveredKeyFor(pkg)] = struct{}{}
			}
		}
		matchedRPM := analyzer.IsRPMEcosystem(outcome.Ecosystem)
		if !matchedRPM {
			for _, pkg := range matched {
				if analyzer.IsRPMEcosystem(baselineOSVEcosystem(pkg)) {
					matchedRPM = true
					break
				}
			}
		}
		recordOutcomeIDs(outcome.Name, outcome.Version, outEco, outcome.Vulns, matchedRPM)
		if usedSourceAlias && aliasKey != rawOutKey {
			if an, av, ok := splitBaselinePkgKey(aliasKey); ok {
				recordOutcomeIDs(an, av, outEco, outcome.Vulns, matchedRPM)
			}
		}
		for _, pkg := range matched {
			for _, vuln := range reconcileForPkg(pkg, outEco, outcome.Vulns) {
				add("", "", pkg, vuln)
			}
		}
	}
	if !report.CoarseCollisionDiscarded {
		sourceKeysByTarget := make(map[hostPkgKey][]string, len(kernelSourceAlias))
		sourceKeysByCanonTarget := make(map[hostPkgKey][]string, len(kernelSourceAlias))
		for _, sourceKey := range sourceKeys {
			aliasPkg := kernelSourceAlias[sourceKey]
			target := hostPkgKey{strings.TrimSpace(aliasPkg.Name), strings.TrimSpace(aliasPkg.Version), baselineNorm(aliasPkg.Arch)}
			sourceKeysByTarget[target] = append(sourceKeysByTarget[target], sourceKey)
			canonVer := canonicalBaselineRPMVersion(strings.TrimSpace(aliasPkg.Version), baselineOSVEcosystem(aliasPkg))
			ct := hostPkgKey{strings.TrimSpace(aliasPkg.Name), canonVer, baselineNorm(aliasPkg.Arch)}
			sourceKeysByCanonTarget[ct] = append(sourceKeysByCanonTarget[ct], sourceKey)
		}
		filterConsumedCoarse := func(key string, isRPM bool, list []analyzer.Vulnerability) []analyzer.Vulnerability {
			if len(list) == 0 {
				return list
			}
			excludedIDs := canonMatchedVulnIDsByRawKey[key]
			var rpmExcludedIDs map[string]struct{}
			if kn, kv, ok := splitBaselinePkgKey(key); ok {
				rpmExcludedIDs = rpmMatchedVulnIDsByCanonKey[kn+"@"+strings.TrimPrefix(strings.TrimSpace(kv), "0:")]
			}
			if len(excludedIDs) == 0 && len(rpmExcludedIDs) == 0 {
				return list
			}
			var filtered []analyzer.Vulnerability
			for _, v := range list {
				if !analyzer.VulnerabilityMatchesIdentitySet(excludedIDs, v) &&
					!analyzer.VulnerabilityMatchesIdentitySet(rpmExcludedIDs, v) {
					filtered = append(filtered, v)
				}
			}
			return filtered
		}
		pkgKeyAllRPM := make(map[string]bool, len(facts.Packages)+len(kernelSourceAlias))
		pkgKeySeen := make(map[string]bool, len(facts.Packages)+len(kernelSourceAlias))
		rpmCanonAllRPM := make(map[string]bool, len(facts.Packages)+len(kernelSourceAlias))
		rpmCanonSeen := make(map[string]bool, len(facts.Packages)+len(kernelSourceAlias))
		recordKeyRPM := func(pk string, isRPM bool) {
			if !pkgKeySeen[pk] {
				pkgKeySeen[pk] = true
				pkgKeyAllRPM[pk] = isRPM
			} else if !isRPM {
				pkgKeyAllRPM[pk] = false
			}
			if kn, kv, ok := splitBaselinePkgKey(pk); ok {
				rk := kn + "@" + strings.TrimPrefix(strings.TrimSpace(kv), "0:")
				if !rpmCanonSeen[rk] {
					rpmCanonSeen[rk] = true
					rpmCanonAllRPM[rk] = isRPM
				} else if !isRPM {
					rpmCanonAllRPM[rk] = false
				}
			}
		}
		residualKeyIsRPM := func(pk string) bool {
			if pkgKeySeen[pk] {
				return pkgKeyAllRPM[pk]
			}
			if kn, kv, ok := splitBaselinePkgKey(pk); ok {
				return rpmCanonAllRPM[kn+"@"+strings.TrimPrefix(strings.TrimSpace(kv), "0:")]
			}
			return false
		}
		for _, pkg := range facts.Packages {
			if strings.TrimSpace(pkg.Name) != "" {
				recordKeyRPM(pkg.Name+"@"+pkg.Version, analyzer.IsRPMEcosystem(baselineOSVEcosystem(pkg)))
			}
		}
		for sourceKey, aliasPkg := range kernelSourceAlias {
			recordKeyRPM(sourceKey, analyzer.IsRPMEcosystem(baselineOSVEcosystem(aliasPkg)))
		}
		matchedCoarseKeys := make(map[string]struct{}, len(facts.Packages)+len(kernelSourceAlias))
		for _, pkg := range facts.Packages {
			if strings.TrimSpace(pkg.Name) == "" {
				continue
			}
			pk := pkg.Name + "@" + pkg.Version
			pkgRPM := analyzer.IsRPMEcosystem(baselineOSVEcosystem(pkg))
			matchedCoarseKeys[pk] = struct{}{}
			if !ambiguousPkgKeys[pk] {
				coarseVulns := filterConsumedCoarse(pk, pkgRPM, out[pk])
				if _, covered := coveredBinaryPkgs[coveredKeyFor(pkg)]; !covered {
					for _, vuln := range reconcileForPkg(pkg, "", coarseVulns) {
						add("", "", pkg, vuln)
					}
				} else if len(coarseVulns) > 0 {
					unmatchedPositive = true
				}
			}
			target := hostPkgKey{strings.TrimSpace(pkg.Name), strings.TrimSpace(pkg.Version), baselineNorm(pkg.Arch)}
			srcKeys := sourceKeysByTarget[target]
			if len(srcKeys) == 0 {
				canonVer := canonicalBaselineRPMVersion(strings.TrimSpace(pkg.Version), baselineOSVEcosystem(pkg))
				srcKeys = sourceKeysByCanonTarget[hostPkgKey{strings.TrimSpace(pkg.Name), canonVer, baselineNorm(pkg.Arch)}]
			}
			for _, sourceKey := range srcKeys {
				matchedCoarseKeys[sourceKey] = struct{}{}
				if ambiguousPkgKeys[sourceKey] {
					continue
				}
				if _, covered := coveredSourceKeys[sourceKey]; covered {
					if len(filterConsumedCoarse(sourceKey, pkgRPM, out[sourceKey])) > 0 {
						unmatchedPositive = true
					}
					continue
				}
				for _, vuln := range reconcileForPkg(pkg, "", filterConsumedCoarse(sourceKey, pkgRPM, out[sourceKey])) {
					add("", "", pkg, vuln)
				}
			}
		}
		for pk, coarseVulns := range out {
			if len(coarseVulns) == 0 {
				continue
			}
			if ambiguousPkgKeys[pk] {
				if len(filterConsumedCoarse(pk, residualKeyIsRPM(pk), coarseVulns)) > 0 {
					unmatchedPositive = true
					break
				}
				continue
			}
			if _, matched := matchedCoarseKeys[pk]; matched {
				continue
			}
			if _, coveredSrc := coveredSourceKeys[pk]; coveredSrc {
				continue
			}
			if len(filterConsumedCoarse(pk, residualKeyIsRPM(pk), coarseVulns)) == 0 {
				continue
			}
			unmatchedPositive = true
			break
		}
	}
	outRecords := make([]models.ScanBaselineAdvisoryRecord, 0, len(records))
	for _, rec := range records {
		outRecords = append(outRecords, rec)
	}
	sort.SliceStable(outRecords, func(i, j int) bool {
		a, b := outRecords[i], outRecords[j]
		return cmp.Or(
			cmp.Compare(a.ContainerID, b.ContainerID),
			cmp.Compare(a.ContainerName, b.ContainerName),
			cmp.Compare(a.Package, b.Package),
			cmp.Compare(a.Version, b.Version),
			cmp.Compare(a.Arch, b.Arch),
			cmp.Compare(a.Ecosystem, b.Ecosystem),
			cmp.Compare(a.ID, b.ID),
		) < 0
	})
	return outRecords, unmatchedPositive
}

func advisoryHasPartialRecord(report analyzer.OSVBatchReport, out map[string][]analyzer.Vulnerability) bool {
	check := func(vulns []analyzer.Vulnerability) bool {
		for _, vuln := range vulns {
			if vuln.FixUnknown || (vuln.Summary == "" && len(vuln.Aliases) == 0 && vuln.Severity == "") {
				return true
			}
		}
		return false
	}
	for _, outcome := range report.PerPackage {
		if check(outcome.Vulns) {
			return true
		}
	}
	for _, vulns := range out {
		if check(vulns) {
			return true
		}
	}
	return false
}

type baselineAdvisoryEvaluation struct {
	Called         bool
	CoarseFallback bool
	Report         analyzer.OSVBatchReport
	Out            map[string][]analyzer.Vulnerability
	Err            error
}

type baselineAdvisoryConfig struct {
	Bundle                *analyzer.OfflineBundle
	SourceNames           []string
	LiveOSV               bool
	Now                   time.Time
	UnqueriedHostPackages bool
	KernelSourceAlias     map[string]models.PackageInfo
	AnalysisOSVFailed     bool
	QueryKeyCollision     bool
}

func baselineSourceNamesContains(names []string, target string) bool {
	for _, name := range names {
		if name == target {
			return true
		}
	}
	return false
}

func advisoryIncompleteReason(ev baselineAdvisoryEvaluation, facts models.SnapshotFacts, cfg baselineAdvisoryConfig) string {
	report := ev.Report
	bundleConfigured := baselineSourceNamesContains(cfg.SourceNames, "offline_bundle")
	if len(facts.Packages) > 0 {
		if bundleConfigured && !report.BundleEvaluated {
			return "bundle_not_evaluated"
		}
		if cfg.LiveOSV && !report.OSVEvaluated {
			return "osv_not_evaluated"
		}
		if !ev.Called {
			return "advisory_evaluation_not_executed"
		}
	}
	if report.BundleErr != nil {
		return "bundle_evaluation_failed"
	}
	if report.BundleExpired {
		return "bundle_expired"
	}
	if report.OSVErr != nil {
		return "osv_lookup_failed"
	}
	if ev.Err != nil {
		if cfg.LiveOSV {
			return "osv_lookup_failed"
		}
		if report.BundleExpired {
			return "bundle_expired"
		}
		return "bundle_evaluation_failed"
	}
	if report.FilteredPackageCount > 0 || cfg.UnqueriedHostPackages {
		return "filtered_or_unqueried_packages"
	}
	for _, pkg := range facts.Packages {
		if models.IsThirdPartyDebPackage(pkg) && !report.CoversThirdPartyPackage(pkg) {
			return "filtered_or_unqueried_packages"
		}
	}
	if report.SkippedQueryCount > 0 {
		return "skipped_advisory_queries"
	}
	if report.UnconsumedPagination {
		return "advisory_pagination_incomplete"
	}
	if report.DetailsTruncated || report.DetailCapTruncated {
		return "advisory_details_incomplete"
	}
	if report.DetailFetchFailed {
		return "advisory_detail_fetch_failed"
	}
	hasCollision := report.PackageKeyCollision || cfg.QueryKeyCollision
	if !hasCollision && (len(facts.Packages) > 1 || len(cfg.KernelSourceAlias) > 0) {
		normPkgs := analyzer.NormalizePackagesForOSV(
			append([]models.PackageInfo(nil), facts.Packages...),
			models.Host{Distro: facts.Host.Distro, DistroVersion: facts.Host.DistroVersion},
			facts,
		)
		for sourceKey, aliasPkg := range cfg.KernelSourceAlias {
			if srcName, srcVer, ok := splitBaselinePkgKey(sourceKey); ok && strings.TrimSpace(srcName) != "" {
				srcPkg := aliasPkg
				srcPkg.Name = srcName
				srcPkg.Version = srcVer
				normPkgs = append(normPkgs, srcPkg)
			}
		}
		hasCollision = analyzer.HasPackageKeyTupleCollision(normPkgs)
	}
	if report.CoarseCollisionDiscarded || (hasCollision && !baselineArchOnlyLosslessCollision(ev, facts, cfg.KernelSourceAlias)) {
		return "package_key_collision"
	}
	if report.BundleErr != nil && !report.OSVEvaluated {
		return "bundle_evaluation_failed"
	}
	if len(report.IncompleteKeys) > 0 || cfg.AnalysisOSVFailed {
		return "advisory_lookup_incomplete"
	}
	if advisoryHasPartialRecord(report, ev.Out) {
		return "advisory_partial_record"
	}
	if len(facts.ContainerPackages) > 0 {
		return "container_packages_not_evaluated"
	}
	return ""
}

func splitBaselinePkgKey(key string) (name, ver string, ok bool) {
	idx := strings.LastIndexByte(key, '@')
	if idx < 0 {
		return key, "", false
	}
	return key[:idx], key[idx+1:], true
}

func baselineArchOnlyLosslessCollision(ev baselineAdvisoryEvaluation, facts models.SnapshotFacts, kernelSourceAlias map[string]models.PackageInfo) bool {
	if ev.CoarseFallback || ev.Report.CoarseCollisionDiscarded || len(ev.Report.IncompleteKeys) > 0 || len(ev.Report.PerPackage) == 0 {
		return false
	}
	hostMeta := models.Host{Distro: facts.Host.Distro, DistroVersion: facts.Host.DistroVersion}
	type nameEco struct{ name, eco string }
	seenKeyEco := make(map[string]nameEco, len(ev.Report.PerPackage))
	type tupleID struct{ name, ver, arch, eco string }
	covered := make(map[tupleID]struct{}, len(ev.Report.PerPackage))
	for _, outcome := range ev.Report.PerPackage {
		name := strings.TrimSpace(outcome.Name)
		ver := strings.TrimSpace(outcome.Version)
		if name == "" || ver == "" {
			return false
		}
		normOutEco := analyzer.NormalizeOutcomeEcosystemForHost(strings.TrimSpace(outcome.Ecosystem), hostMeta, facts)
		eco := canonicalBaselineEco(normOutEco)
		key := name + "@" + ver
		ne := nameEco{name, eco}
		if prev, ok := seenKeyEco[key]; ok && prev != ne {
			return false
		}
		seenKeyEco[key] = ne
		covered[tupleID{name, canonicalBaselineRPMVersion(ver, normOutEco), baselineNorm(outcome.Arch), eco}] = struct{}{}
	}
	if len(facts.Packages) == 0 {
		return true
	}
	normPkgs := analyzer.NormalizePackagesForOSV(
		append([]models.PackageInfo(nil), facts.Packages...),
		hostMeta,
		facts,
	)
	checkPkg := func(pkg models.PackageInfo) bool {
		if !analyzer.OSVQueryEligible(pkg) {
			return true
		}
		name := strings.TrimSpace(pkg.Name)
		ver := strings.TrimSpace(pkg.Version)
		eco := canonicalBaselineEco(baselineOSVEcosystem(pkg))
		key := name + "@" + ver
		ne := nameEco{name, eco}
		if prev, ok := seenKeyEco[key]; ok && prev != ne {
			return false
		}
		seenKeyEco[key] = ne
		_, ok := covered[tupleID{name, canonicalBaselineRPMVersion(ver, pkg.Ecosystem), baselineNorm(pkg.Arch), eco}]
		return ok
	}
	for _, pkg := range normPkgs {
		if !checkPkg(pkg) {
			return false
		}
	}
	for sourceKey, aliasPkg := range kernelSourceAlias {
		srcName, srcVer, ok := splitBaselinePkgKey(sourceKey)
		if !ok || strings.TrimSpace(srcName) == "" {
			continue
		}
		if _, collided := seenKeyEco[srcName+"@"+srcVer]; !collided {
			continue
		}
		srcPkg := aliasPkg
		srcPkg.Name = srcName
		srcPkg.Version = srcVer
		if !checkPkg(srcPkg) {
			return false
		}
	}
	return true
}

func buildScanBaselineAdvisoryHistory(facts models.SnapshotFacts, policy models.Policy, ev baselineAdvisoryEvaluation, cfg baselineAdvisoryConfig) models.ScanBaselineAdvisoryHistory {
	reason := advisoryIncompleteReason(ev, facts, cfg)
	knownAdvisories, unmatchedPositive := baselineKnownAdvisoryRecordsWithStatus(facts, ev.Report, ev.Out, cfg.Now, cfg.KernelSourceAlias)
	if reason == "" && unmatchedPositive {
		reason = "advisory_lookup_incomplete"
	}
	history := models.ScanBaselineAdvisoryHistory{
		Status:                     models.BaselineAdvisoryComplete,
		HostPackagesEvaluated:      len(facts.Packages) == 0 || ev.Called,
		ContainerPackagesEvaluated: len(facts.ContainerPackages) == 0,
		Sources:                    make([]models.ScanBaselineAdvisorySource, 0),
		KnownAdvisories:            knownAdvisories,
		PolicyFingerprint:          computePolicyFingerprint(policy),
	}
	if reason != "" {
		history.Status = models.BaselineAdvisoryIncomplete
		history.Reason = reason
	}
	names := append([]string(nil), cfg.SourceNames...)
	sort.Strings(names)
	names = slices.Compact(names)
	for _, name := range names {
		src := models.ScanBaselineAdvisorySource{Source: name, Status: models.BaselineAdvisoryComplete}
		if reason != "" {
			src.Status = models.BaselineAdvisoryIncomplete
			src.Reason = reason
			if name == "offline_bundle" && ev.Report.BundleErr != nil {
				src.Status = models.BaselineAdvisoryFailed
			}
			if name == "osv" && ev.Report.OSVErr != nil {
				src.Status = models.BaselineAdvisoryFailed
			}
		}
		if name == "offline_bundle" && cfg.Bundle != nil {
			meta := analyzeOfflineBundleMetadata(cfg.Bundle)
			src.BundleGeneratedAt = meta.GeneratedAt
			src.BundleAdvisories = meta.Advisories
			src.BundleUsable = meta.Usable
			if len(meta.Ecosystems) > 0 {
				src.BundleEcosystems = append([]string(nil), meta.Ecosystems...)
			}
			src.BundleCoverageDigest = meta.CoverageDigest
			if len(meta.AdvisoryIDs) > 0 {
				src.BundleAdvisoryIDs = append([]string(nil), meta.AdvisoryIDs...)
			}
		}
		history.Sources = append(history.Sources, src)
	}
	if history.KnownAdvisories == nil {
		history.KnownAdvisories = []models.ScanBaselineAdvisoryRecord{}
	}
	return history
}

func baselineEvidenceString(ev map[string]any, key string) string {
	if ev == nil {
		return ""
	}
	value, ok := ev[key]
	if !ok || value == nil {
		return ""
	}
	if s, ok := value.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func baselineEvidenceBoolPtr(ev map[string]any, key string) *bool {
	if ev == nil {
		return nil
	}
	value, ok := ev[key]
	if !ok || value == nil {
		return nil
	}
	var b bool
	switch typed := value.(type) {
	case bool:
		b = typed
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "true", "yes", "on":
			b = true
		case "false", "no", "off":
			b = false
		default:
			return nil
		}
	default:
		return nil
	}
	return &b
}

func baselineFindingContainerID(f models.Finding) string {
	return baselineEvidenceString(f.Evidence, "container_id")
}

func baselineFindingContainerName(f models.Finding) string {
	if name := baselineEvidenceString(f.Evidence, "container"); name != "" {
		return name
	}
	return baselineEvidenceString(f.Evidence, "container_name")
}

func baselineFindingContainerImage(f models.Finding) string {
	return baselineEvidenceString(f.Evidence, "image")
}

type baselineContainerRef struct {
	id   string
	name string
}

type baselineConvertNameVerKey struct{ name, ver string }
type baselineConvertNameVerArchKey struct{ name, ver, arch string }
type baselineConvertNameVerEcoKey struct{ name, ver, eco string }
type baselineConvertCanonPkgKey struct{ name, ver, arch, eco string }
type baselineConvertContPkgKey struct{ scope, name, ver, eco string }

type baselineUniqueVal struct {
	val       string
	seen      bool
	ambiguous bool
	hasEmpty  bool
}

func (u *baselineUniqueVal) add(v string, failOnEmpty bool) {
	u.seen = true
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		if failOnEmpty {
			u.hasEmpty = true
			u.ambiguous = true
		}
		return
	}
	if u.ambiguous {
		return
	}
	if u.val != "" && !strings.EqualFold(u.val, trimmed) {
		u.ambiguous = true
		return
	}
	u.val = trimmed
}

func (u *baselineUniqueVal) merge(other baselineUniqueVal) {
	if !other.seen {
		return
	}
	u.seen = true
	if other.hasEmpty {
		u.hasEmpty = true
		u.ambiguous = true
	}
	if other.ambiguous {
		u.ambiguous = true
		return
	}
	if other.val != "" {
		u.add(other.val, false)
	}
}

func (u baselineUniqueVal) unique() string {
	if u.ambiguous || u.hasEmpty {
		return ""
	}
	return u.val
}

type baselineUniqueEco struct {
	val       string
	canon     string
	seen      bool
	ambiguous bool
}

func (u *baselineUniqueEco) add(v string) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return
	}
	u.seen = true
	if u.ambiguous {
		return
	}
	canon := canonicalBaselineEco(trimmed)
	if u.val == "" {
		u.val = trimmed
		u.canon = canon
		return
	}
	if u.canon != canon {
		u.ambiguous = true
		return
	}
	if trimmed < u.val {
		u.val = trimmed
	}
}

func (u *baselineUniqueEco) merge(other baselineUniqueEco) {
	if !other.seen {
		return
	}
	u.seen = true
	if other.ambiguous {
		u.ambiguous = true
		return
	}
	if other.val != "" {
		u.add(other.val)
	}
}

func (u baselineUniqueEco) unique() string {
	if u.ambiguous {
		return ""
	}
	return u.val
}

type baselineConvertEcoArch struct {
	eco  baselineUniqueEco
	arch baselineUniqueVal
}

func (ea *baselineConvertEcoArch) add(eco, arch string) {
	eco = strings.TrimSpace(eco)
	if eco == "" {
		return
	}
	ea.eco.add(eco)
	if strings.TrimSpace(arch) != "" {
		ea.arch.add(arch, false)
	}
}

func (ea *baselineConvertEcoArch) merge(other baselineConvertEcoArch) {
	if !other.eco.seen {
		return
	}
	ea.eco.merge(other.eco)
	ea.arch.merge(other.arch)
}

func (ea baselineConvertEcoArch) seen() bool {
	return ea.eco.seen
}

func (ea baselineConvertEcoArch) resolve(wantArch string, allowMultiArchBlank bool) (string, string, bool) {
	if ea.eco.ambiguous || ea.eco.val == "" {
		return "", "", false
	}
	if strings.TrimSpace(wantArch) == "" && ea.arch.ambiguous {
		if allowMultiArchBlank {
			return ea.eco.val, "", true
		}
		return "", "", false
	}
	return ea.eco.val, ea.arch.unique(), true
}

func (ea baselineConvertEcoArch) hasConflict() bool {
	return ea.eco.ambiguous
}

func baselineContIndexScopes(cid, cname string) ([3]string, int) {
	var scopes [3]string
	n := 0
	if cid != "" {
		scopes[n] = "id:" + cid
		n++
	}
	if cname != "" {
		scopes[n] = "name:" + cname
		n++
	}
	if cid != "" && cname != "" {
		scopes[n] = "both:" + cid + "\x00" + cname
		n++
	} else if cid != "" {
		scopes[n] = "idonly:" + cid
		n++
	} else if cname != "" {
		scopes[n] = "nameonly:" + cname
		n++
	}
	return scopes, n
}

func baselineContQueryScopes(cid, cname string) ([3]string, int) {
	var scopes [3]string
	switch {
	case cid != "" && cname != "":
		scopes[0] = "both:" + cid + "\x00" + cname
		scopes[1] = "idonly:" + cid
		scopes[2] = "nameonly:" + cname
		return scopes, 3
	case cid != "":
		scopes[0] = "id:" + cid
		return scopes, 1
	case cname != "":
		scopes[0] = "name:" + cname
		return scopes, 1
	default:
		return scopes, 0
	}
}

type baselineVerEco struct {
	ver string
	eco string
}

type baselineDockerPortKey struct {
	scope string
	port  int
}

type baselineConvertIndex struct {
	facts                        models.SnapshotFacts
	dockerContainerByService     map[string]baselineContainerRef
	hostEcoExactByNV             map[baselineConvertNameVerKey]baselineUniqueEco
	hostEcoExactByNVA            map[baselineConvertNameVerArchKey]baselineUniqueEco
	hostExactRawTuple            map[baselineConvertCanonPkgKey]string
	hostExactRawTupleFolded      map[baselineConvertCanonPkgKey]string
	hostExactRawTupleAnyA        map[baselineConvertNameVerEcoKey]string
	hostExactRawTupleAnyAFolded  map[baselineConvertNameVerEcoKey]string
	hostExactVerCanonEco         map[baselineConvertCanonPkgKey]string
	hostExactVerCanonEcoFolded   map[baselineConvertCanonPkgKey]string
	hostExactVerCanonEcoAnyA     map[baselineConvertNameVerEcoKey]string
	hostExactVerCanonEcoAnyAFold map[baselineConvertNameVerEcoKey]string
	hostVerEcoExactByCanon       map[baselineConvertCanonPkgKey]baselineVerEco
	hostVerEcoExactByCanonAnyA   map[baselineConvertNameVerEcoKey]baselineVerEco
	hostArchExactByNVE           map[baselineConvertNameVerEcoKey]baselineUniqueVal
	hostEcoByNameVer             map[baselineConvertNameVerKey]baselineUniqueEco
	hostEcoByNameVerAr           map[baselineConvertNameVerArchKey]baselineUniqueEco
	hostVerEcoByCanon            map[baselineConvertCanonPkgKey]baselineVerEco
	hostVerEcoByCanonAnyA        map[baselineConvertNameVerEcoKey]baselineVerEco
	hostArchByNVE                map[baselineConvertNameVerEcoKey]baselineUniqueVal
	contArchByKey                map[baselineConvertContPkgKey]baselineUniqueVal
	contArchExactByKey           map[baselineConvertContPkgKey]baselineUniqueVal
	hostToxicPkgExactByNV        map[baselineConvertNameVerKey]baselineConvertEcoArch
	hostToxicPkgExactByNVA       map[baselineConvertNameVerArchKey]baselineConvertEcoArch
	hostToxicPkgExactByN         map[string]baselineConvertEcoArch
	hostToxicPkgByNV             map[baselineConvertNameVerKey]baselineConvertEcoArch
	hostToxicPkgByNVA            map[baselineConvertNameVerArchKey]baselineConvertEcoArch
	hostToxicPkgByN              map[string]baselineConvertEcoArch
	contToxicPkgExactByScopeNV   map[baselineConvertContPkgKey]baselineConvertEcoArch
	contToxicPkgExactByScopeNVA  map[baselineConvertCanonPkgKey]baselineConvertEcoArch
	contToxicPkgByScopeNV        map[baselineConvertContPkgKey]baselineConvertEcoArch
	contToxicPkgByScopeNVA       map[baselineConvertCanonPkgKey]baselineConvertEcoArch
	cveToxicHostExactByNV        map[baselineConvertNameVerKey]baselineConvertEcoArch
	cveToxicHostExactByN         map[string]baselineConvertEcoArch
	cveToxicHostByNV             map[baselineConvertNameVerKey]baselineConvertEcoArch
	cveToxicHostByN              map[string]baselineConvertEcoArch
	cveToxicContExactByScopeNV   map[baselineConvertContPkgKey]baselineConvertEcoArch
	cveToxicContExactByScopeN    map[baselineConvertNameVerKey]baselineConvertEcoArch
	cveToxicContByScopeNV        map[baselineConvertContPkgKey]baselineConvertEcoArch
	cveToxicContByScopeN         map[baselineConvertNameVerKey]baselineConvertEcoArch
	sshTCPPorts                  map[int]bool
	dockerProtoByKey             map[baselineDockerPortKey]baselineUniqueVal
}

func newBaselineConvertIndex(facts models.SnapshotFacts, findings []models.Finding) *baselineConvertIndex {
	idx := &baselineConvertIndex{
		facts:                        facts,
		dockerContainerByService:     make(map[string]baselineContainerRef, len(facts.Docker.Containers)*2),
		hostEcoExactByNV:             make(map[baselineConvertNameVerKey]baselineUniqueEco, len(facts.Packages)),
		hostEcoExactByNVA:            make(map[baselineConvertNameVerArchKey]baselineUniqueEco, len(facts.Packages)),
		hostExactRawTuple:            make(map[baselineConvertCanonPkgKey]string, len(facts.Packages)),
		hostExactRawTupleFolded:      make(map[baselineConvertCanonPkgKey]string, len(facts.Packages)),
		hostExactRawTupleAnyA:        make(map[baselineConvertNameVerEcoKey]string, len(facts.Packages)),
		hostExactRawTupleAnyAFolded:  make(map[baselineConvertNameVerEcoKey]string, len(facts.Packages)),
		hostExactVerCanonEco:         make(map[baselineConvertCanonPkgKey]string, len(facts.Packages)),
		hostExactVerCanonEcoFolded:   make(map[baselineConvertCanonPkgKey]string, len(facts.Packages)),
		hostExactVerCanonEcoAnyA:     make(map[baselineConvertNameVerEcoKey]string, len(facts.Packages)),
		hostExactVerCanonEcoAnyAFold: make(map[baselineConvertNameVerEcoKey]string, len(facts.Packages)),
		hostVerEcoExactByCanon:       make(map[baselineConvertCanonPkgKey]baselineVerEco, len(facts.Packages)),
		hostVerEcoExactByCanonAnyA:   make(map[baselineConvertNameVerEcoKey]baselineVerEco, len(facts.Packages)),
		hostArchExactByNVE:           make(map[baselineConvertNameVerEcoKey]baselineUniqueVal, len(facts.Packages)),
		hostEcoByNameVer:             make(map[baselineConvertNameVerKey]baselineUniqueEco, len(facts.Packages)),
		hostEcoByNameVerAr:           make(map[baselineConvertNameVerArchKey]baselineUniqueEco, len(facts.Packages)),
		hostVerEcoByCanon:            make(map[baselineConvertCanonPkgKey]baselineVerEco, len(facts.Packages)),
		hostVerEcoByCanonAnyA:        make(map[baselineConvertNameVerEcoKey]baselineVerEco, len(facts.Packages)),
		hostArchByNVE:                make(map[baselineConvertNameVerEcoKey]baselineUniqueVal, len(facts.Packages)),
		contArchByKey:                make(map[baselineConvertContPkgKey]baselineUniqueVal, len(facts.ContainerPackages)*3),
		contArchExactByKey:           make(map[baselineConvertContPkgKey]baselineUniqueVal, len(facts.ContainerPackages)*3),
		hostToxicPkgExactByNV:        make(map[baselineConvertNameVerKey]baselineConvertEcoArch, len(facts.Packages)),
		hostToxicPkgExactByNVA:       make(map[baselineConvertNameVerArchKey]baselineConvertEcoArch, len(facts.Packages)),
		hostToxicPkgExactByN:         make(map[string]baselineConvertEcoArch, len(facts.Packages)),
		hostToxicPkgByNV:             make(map[baselineConvertNameVerKey]baselineConvertEcoArch, len(facts.Packages)),
		hostToxicPkgByNVA:            make(map[baselineConvertNameVerArchKey]baselineConvertEcoArch, len(facts.Packages)),
		hostToxicPkgByN:              make(map[string]baselineConvertEcoArch, len(facts.Packages)),
		contToxicPkgExactByScopeNV:   make(map[baselineConvertContPkgKey]baselineConvertEcoArch),
		contToxicPkgExactByScopeNVA:  make(map[baselineConvertCanonPkgKey]baselineConvertEcoArch),
		contToxicPkgByScopeNV:        make(map[baselineConvertContPkgKey]baselineConvertEcoArch),
		contToxicPkgByScopeNVA:       make(map[baselineConvertCanonPkgKey]baselineConvertEcoArch),
		sshTCPPorts:                  make(map[int]bool, len(facts.Ports)),
		dockerProtoByKey:             make(map[baselineDockerPortKey]baselineUniqueVal, len(facts.Ports)*3),
	}
	for _, c := range facts.Docker.Containers {
		ref := baselineContainerRef{id: strings.TrimSpace(c.ID), name: strings.TrimSpace(c.Name)}
		if k := strings.ToLower(ref.name); k != "" {
			if _, exists := idx.dockerContainerByService[k]; !exists {
				idx.dockerContainerByService[k] = ref
			}
		}
		if k := strings.ToLower(ref.id); k != "" {
			if _, exists := idx.dockerContainerByService[k]; !exists {
				idx.dockerContainerByService[k] = ref
			}
		}
	}
	for _, socket := range facts.Ports {
		proto := baselineNormalizeProtocol(socket.Protocol)
		if proto == "tcp" {
			idx.sshTCPPorts[socket.Port] = true
		}
		if proto == "" {
			continue
		}
		sid := strings.ToLower(strings.TrimSpace(socket.ContainerID))
		sname := strings.ToLower(strings.TrimSpace(socket.ContainerName))
		scopes, nScopes := baselineContIndexScopes(sid, sname)
		for _, scope := range scopes[:nScopes] {
			k := baselineDockerPortKey{scope, socket.Port}
			u := idx.dockerProtoByKey[k]
			u.add(proto, false)
			idx.dockerProtoByKey[k] = u
		}
	}
	putDeterministicEco := func(m map[baselineConvertCanonPkgKey]string, k baselineConvertCanonPkgKey, eco string) {
		if eco == "" {
			return
		}
		if prev, ok := m[k]; !ok || eco < prev {
			m[k] = eco
		}
	}
	putDeterministicEcoAnyA := func(m map[baselineConvertNameVerEcoKey]string, k baselineConvertNameVerEcoKey, eco string) {
		if eco == "" {
			return
		}
		if prev, ok := m[k]; !ok || eco < prev {
			m[k] = eco
		}
	}
	putDeterministicVerEco := func(m map[baselineConvertCanonPkgKey]baselineVerEco, k baselineConvertCanonPkgKey, ver, eco string) {
		if eco == "" {
			return
		}
		cand := baselineVerEco{ver: ver, eco: eco}
		if prev, ok := m[k]; !ok || cand.eco < prev.eco || (cand.eco == prev.eco && cand.ver < prev.ver) {
			m[k] = cand
		}
	}
	putDeterministicVerEcoAnyA := func(m map[baselineConvertNameVerEcoKey]baselineVerEco, k baselineConvertNameVerEcoKey, ver, eco string) {
		if eco == "" {
			return
		}
		cand := baselineVerEco{ver: ver, eco: eco}
		if prev, ok := m[k]; !ok || cand.eco < prev.eco || (cand.eco == prev.eco && cand.ver < prev.ver) {
			m[k] = cand
		}
	}
	for _, pkg := range facts.Packages {
		nameExact := strings.TrimSpace(pkg.Name)
		nameNorm := baselineNorm(pkg.Name)
		verTrim := strings.TrimSpace(pkg.Version)
		archNorm := baselineNorm(pkg.Arch)
		ecoTrim := strings.TrimSpace(pkg.Ecosystem)
		ecoNorm := baselineNorm(pkg.Ecosystem)
		if ecoTrim != "" {
			addEco := func(m map[baselineConvertNameVerKey]baselineUniqueEco, name string) {
				k := baselineConvertNameVerKey{name, verTrim}
				u := m[k]
				u.add(ecoTrim)
				m[k] = u
			}
			addEcoArch := func(m map[baselineConvertNameVerArchKey]baselineUniqueEco, name string) {
				k := baselineConvertNameVerArchKey{name, verTrim, archNorm}
				u := m[k]
				u.add(ecoTrim)
				m[k] = u
			}
			addEco(idx.hostEcoExactByNV, nameExact)
			addEco(idx.hostEcoByNameVer, nameNorm)
			addEcoArch(idx.hostEcoExactByNVA, nameExact)
			addEcoArch(idx.hostEcoByNameVerAr, nameNorm)
		}
		canonEco := canonicalBaselineEco(ecoTrim)
		canonVer := canonicalBaselineRPMVersion(verTrim, ecoTrim)
		putDeterministicEco(idx.hostExactRawTuple, baselineConvertCanonPkgKey{nameExact, verTrim, archNorm, ecoNorm}, ecoTrim)
		putDeterministicEco(idx.hostExactRawTupleFolded, baselineConvertCanonPkgKey{nameNorm, verTrim, archNorm, ecoNorm}, ecoTrim)
		putDeterministicEcoAnyA(idx.hostExactRawTupleAnyA, baselineConvertNameVerEcoKey{nameExact, verTrim, ecoNorm}, ecoTrim)
		putDeterministicEcoAnyA(idx.hostExactRawTupleAnyAFolded, baselineConvertNameVerEcoKey{nameNorm, verTrim, ecoNorm}, ecoTrim)
		putDeterministicEco(idx.hostExactVerCanonEco, baselineConvertCanonPkgKey{nameExact, verTrim, archNorm, canonEco}, ecoTrim)
		putDeterministicEco(idx.hostExactVerCanonEcoFolded, baselineConvertCanonPkgKey{nameNorm, verTrim, archNorm, canonEco}, ecoTrim)
		putDeterministicEcoAnyA(idx.hostExactVerCanonEcoAnyA, baselineConvertNameVerEcoKey{nameExact, verTrim, canonEco}, ecoTrim)
		putDeterministicEcoAnyA(idx.hostExactVerCanonEcoAnyAFold, baselineConvertNameVerEcoKey{nameNorm, verTrim, canonEco}, ecoTrim)
		putDeterministicVerEco(idx.hostVerEcoExactByCanon, baselineConvertCanonPkgKey{nameExact, canonVer, archNorm, canonEco}, verTrim, ecoTrim)
		putDeterministicVerEcoAnyA(idx.hostVerEcoExactByCanonAnyA, baselineConvertNameVerEcoKey{nameExact, canonVer, canonEco}, verTrim, ecoTrim)
		putDeterministicVerEco(idx.hostVerEcoByCanon, baselineConvertCanonPkgKey{nameNorm, canonVer, archNorm, canonEco}, verTrim, ecoTrim)
		putDeterministicVerEcoAnyA(idx.hostVerEcoByCanonAnyA, baselineConvertNameVerEcoKey{nameNorm, canonVer, canonEco}, verTrim, ecoTrim)

		nvekExact := baselineConvertNameVerEcoKey{nameExact, canonVer, canonEco}
		aue := idx.hostArchExactByNVE[nvekExact]
		aue.add(pkg.Arch, true)
		idx.hostArchExactByNVE[nvekExact] = aue
		nvek := baselineConvertNameVerEcoKey{nameNorm, canonVer, canonEco}
		au := idx.hostArchByNVE[nvek]
		au.add(pkg.Arch, true)
		idx.hostArchByNVE[nvek] = au

		// Toxic service fallback host package index (exact-case first, folded fallback).
		eaENV := idx.hostToxicPkgExactByNV[baselineConvertNameVerKey{nameExact, verTrim}]
		eaENV.add(ecoTrim, pkg.Arch)
		idx.hostToxicPkgExactByNV[baselineConvertNameVerKey{nameExact, verTrim}] = eaENV
		eaENVA := idx.hostToxicPkgExactByNVA[baselineConvertNameVerArchKey{nameExact, verTrim, archNorm}]
		eaENVA.add(ecoTrim, pkg.Arch)
		idx.hostToxicPkgExactByNVA[baselineConvertNameVerArchKey{nameExact, verTrim, archNorm}] = eaENVA
		eaEN := idx.hostToxicPkgExactByN[nameExact]
		eaEN.add(ecoTrim, pkg.Arch)
		idx.hostToxicPkgExactByN[nameExact] = eaEN

		eaNV := idx.hostToxicPkgByNV[baselineConvertNameVerKey{nameNorm, verTrim}]
		eaNV.add(ecoTrim, pkg.Arch)
		idx.hostToxicPkgByNV[baselineConvertNameVerKey{nameNorm, verTrim}] = eaNV
		eaNVA := idx.hostToxicPkgByNVA[baselineConvertNameVerArchKey{nameNorm, verTrim, archNorm}]
		eaNVA.add(ecoTrim, pkg.Arch)
		idx.hostToxicPkgByNVA[baselineConvertNameVerArchKey{nameNorm, verTrim, archNorm}] = eaNVA
		eaN := idx.hostToxicPkgByN[nameNorm]
		eaN.add(ecoTrim, pkg.Arch)
		idx.hostToxicPkgByN[nameNorm] = eaN
	}
	for _, pkg := range facts.ContainerPackages {
		nameExact := strings.TrimSpace(pkg.Name)
		nameNorm := baselineNorm(pkg.Name)
		verTrim := strings.TrimSpace(pkg.Version)
		archNorm := baselineNorm(pkg.Arch)
		ecoNorm := baselineNorm(pkg.Ecosystem)
		cid := strings.ToLower(strings.TrimSpace(pkg.ContainerID))
		cname := strings.ToLower(strings.TrimSpace(pkg.ContainerName))
		scopes, nScopes := baselineContIndexScopes(cid, cname)
		for _, scope := range scopes[:nScopes] {
			ke := baselineConvertContPkgKey{scope, nameExact, verTrim, ecoNorm}
			ue := idx.contArchExactByKey[ke]
			ue.add(pkg.Arch, false)
			idx.contArchExactByKey[ke] = ue
			kn := baselineConvertContPkgKey{scope, nameNorm, verTrim, ecoNorm}
			un := idx.contArchByKey[kn]
			un.add(pkg.Arch, false)
			idx.contArchByKey[kn] = un

			eckNV := baselineConvertContPkgKey{scope, nameExact, verTrim, ""}
			eea := idx.contToxicPkgExactByScopeNV[eckNV]
			eea.add(pkg.Ecosystem, pkg.Arch)
			idx.contToxicPkgExactByScopeNV[eckNV] = eea
			eckN := baselineConvertContPkgKey{scope, nameExact, "", ""}
			eeaN := idx.contToxicPkgExactByScopeNV[eckN]
			eeaN.add(pkg.Ecosystem, pkg.Arch)
			idx.contToxicPkgExactByScopeNV[eckN] = eeaN
			eckNVA := baselineConvertCanonPkgKey{scope, nameExact, verTrim, archNorm}
			eeaA := idx.contToxicPkgExactByScopeNVA[eckNVA]
			eeaA.add(pkg.Ecosystem, pkg.Arch)
			idx.contToxicPkgExactByScopeNVA[eckNVA] = eeaA

			ckNV := baselineConvertContPkgKey{scope, nameNorm, verTrim, ""}
			ea := idx.contToxicPkgByScopeNV[ckNV]
			ea.add(pkg.Ecosystem, pkg.Arch)
			idx.contToxicPkgByScopeNV[ckNV] = ea
			ckN := baselineConvertContPkgKey{scope, nameNorm, "", ""}
			eaN := idx.contToxicPkgByScopeNV[ckN]
			eaN.add(pkg.Ecosystem, pkg.Arch)
			idx.contToxicPkgByScopeNV[ckN] = eaN
			ckNVA := baselineConvertCanonPkgKey{scope, nameNorm, verTrim, archNorm}
			eaA := idx.contToxicPkgByScopeNVA[ckNVA]
			eaA.add(pkg.Ecosystem, pkg.Arch)
			idx.contToxicPkgByScopeNVA[ckNVA] = eaA
		}
	}
	for _, other := range findings {
		if other.RuleID != analyzer.RuleCVEPackage {
			continue
		}
		pkgRaw := baselineEvidenceString(other.Evidence, "package")
		pkgExact := strings.TrimSpace(pkgRaw)
		pkgNorm := baselineNorm(pkgRaw)
		if pkgNorm == "" {
			continue
		}
		verTrim := strings.TrimSpace(baselineEvidenceString(other.Evidence, "version"))
		otherEco := baselineEvidenceString(other.Evidence, "ecosystem")
		if otherEco == "" {
			otherEco = baselineEvidenceString(other.Evidence, "osv_ecosystem")
		}
		otherArch := baselineEvidenceString(other.Evidence, "arch")
		otherID, otherName := idx.containerScopeForFinding(other)
		if otherID != "" || otherName != "" {
			if idx.cveToxicContByScopeNV == nil {
				idx.cveToxicContExactByScopeNV = make(map[baselineConvertContPkgKey]baselineConvertEcoArch)
				idx.cveToxicContExactByScopeN = make(map[baselineConvertNameVerKey]baselineConvertEcoArch)
				idx.cveToxicContByScopeNV = make(map[baselineConvertContPkgKey]baselineConvertEcoArch)
				idx.cveToxicContByScopeN = make(map[baselineConvertNameVerKey]baselineConvertEcoArch)
			}
			cid, cname := strings.ToLower(strings.TrimSpace(otherID)), strings.ToLower(strings.TrimSpace(otherName))
			scopes, nScopes := baselineContIndexScopes(cid, cname)
			for _, scope := range scopes[:nScopes] {
				ekNV := baselineConvertContPkgKey{scope, pkgExact, verTrim, ""}
				eea := idx.cveToxicContExactByScopeNV[ekNV]
				eea.add(otherEco, otherArch)
				idx.cveToxicContExactByScopeNV[ekNV] = eea
				kNV := baselineConvertContPkgKey{scope, pkgNorm, verTrim, ""}
				ea := idx.cveToxicContByScopeNV[kNV]
				ea.add(otherEco, otherArch)
				idx.cveToxicContByScopeNV[kNV] = ea
				if verTrim != "" {
					ekAny := baselineConvertNameVerKey{scope, pkgExact}
					eeaAny := idx.cveToxicContExactByScopeN[ekAny]
					eeaAny.add(otherEco, otherArch)
					idx.cveToxicContExactByScopeN[ekAny] = eeaAny
					kAny := baselineConvertNameVerKey{scope, pkgNorm}
					eaAny := idx.cveToxicContByScopeN[kAny]
					eaAny.add(otherEco, otherArch)
					idx.cveToxicContByScopeN[kAny] = eaAny
				}
			}
		} else {
			if otherEco != "" {
				otherEco = idx.effectiveHostPackageEcosystem(pkgRaw, verTrim, otherArch, otherEco)
			}
			if idx.cveToxicHostByNV == nil {
				idx.cveToxicHostExactByNV = make(map[baselineConvertNameVerKey]baselineConvertEcoArch)
				idx.cveToxicHostExactByN = make(map[string]baselineConvertEcoArch)
				idx.cveToxicHostByNV = make(map[baselineConvertNameVerKey]baselineConvertEcoArch)
				idx.cveToxicHostByN = make(map[string]baselineConvertEcoArch)
			}
			ekNV := baselineConvertNameVerKey{pkgExact, verTrim}
			eea := idx.cveToxicHostExactByNV[ekNV]
			eea.add(otherEco, otherArch)
			idx.cveToxicHostExactByNV[ekNV] = eea
			eeaAny := idx.cveToxicHostExactByN[pkgExact]
			eeaAny.add(otherEco, otherArch)
			idx.cveToxicHostExactByN[pkgExact] = eeaAny

			kNV := baselineConvertNameVerKey{pkgNorm, verTrim}
			ea := idx.cveToxicHostByNV[kNV]
			ea.add(otherEco, otherArch)
			idx.cveToxicHostByNV[kNV] = ea
			eaAny := idx.cveToxicHostByN[pkgNorm]
			eaAny.add(otherEco, otherArch)
			idx.cveToxicHostByN[pkgNorm] = eaAny
		}
	}
	return idx
}

func (idx *baselineConvertIndex) containerScopeForFinding(f models.Finding) (string, string) {
	id, name := baselineFindingContainerID(f), baselineFindingContainerName(f)
	if id != "" || name != "" {
		return id, name
	}
	if f.RuleID == analyzer.RuleToxicPublicDocker || f.Category == models.CategoryDocker {
		if svc := strings.ToLower(strings.TrimSpace(f.Service)); svc != "" {
			if ref, ok := idx.dockerContainerByService[svc]; ok {
				return ref.id, ref.name
			}
		}
	}
	return "", ""
}

func (idx *baselineConvertIndex) effectiveHostPackageEcosystem(name, version, arch, rawEco string) string {
	_, eco := idx.effectiveHostPackageIdentity(name, version, arch, rawEco)
	return eco
}

func (idx *baselineConvertIndex) effectiveHostPackageIdentity(name, version, arch, rawEco string) (string, string) {
	rawEco = strings.TrimSpace(rawEco)
	nameExact := strings.TrimSpace(name)
	nameNorm := baselineNorm(name)
	verTrim := strings.TrimSpace(version)
	archNorm := baselineNorm(arch)
	if rawEco == "" {
		if archNorm != "" {
			if eco := idx.hostEcoExactByNVA[baselineConvertNameVerArchKey{nameExact, verTrim, archNorm}].unique(); eco != "" {
				return verTrim, eco
			}
			return verTrim, idx.hostEcoByNameVerAr[baselineConvertNameVerArchKey{nameNorm, verTrim, archNorm}].unique()
		}
		if eco := idx.hostEcoExactByNV[baselineConvertNameVerKey{nameExact, verTrim}].unique(); eco != "" {
			return verTrim, eco
		}
		return verTrim, idx.hostEcoByNameVer[baselineConvertNameVerKey{nameNorm, verTrim}].unique()
	}
	ecoNorm := baselineNorm(rawEco)
	canonEco := canonicalBaselineEco(rawEco)
	canonVer := canonicalBaselineRPMVersion(verTrim, rawEco)
	if archNorm != "" {
		// Exhaust exact-name matches before case-folded fallbacks.
		if eco, ok := idx.hostExactRawTuple[baselineConvertCanonPkgKey{nameExact, verTrim, archNorm, ecoNorm}]; ok {
			return verTrim, eco
		}
		if eco, ok := idx.hostExactVerCanonEco[baselineConvertCanonPkgKey{nameExact, verTrim, archNorm, canonEco}]; ok {
			return verTrim, eco
		}
		if ve, ok := idx.hostVerEcoExactByCanon[baselineConvertCanonPkgKey{nameExact, canonVer, archNorm, canonEco}]; ok {
			return ve.ver, ve.eco
		}
		if eco, ok := idx.hostExactRawTupleFolded[baselineConvertCanonPkgKey{nameNorm, verTrim, archNorm, ecoNorm}]; ok {
			return verTrim, eco
		}
		if eco, ok := idx.hostExactVerCanonEcoFolded[baselineConvertCanonPkgKey{nameNorm, verTrim, archNorm, canonEco}]; ok {
			return verTrim, eco
		}
		if ve, ok := idx.hostVerEcoByCanon[baselineConvertCanonPkgKey{nameNorm, canonVer, archNorm, canonEco}]; ok {
			return ve.ver, ve.eco
		}
	} else {
		if eco, ok := idx.hostExactRawTupleAnyA[baselineConvertNameVerEcoKey{nameExact, verTrim, ecoNorm}]; ok {
			return verTrim, eco
		}
		if eco, ok := idx.hostExactVerCanonEcoAnyA[baselineConvertNameVerEcoKey{nameExact, verTrim, canonEco}]; ok {
			return verTrim, eco
		}
		if ve, ok := idx.hostVerEcoExactByCanonAnyA[baselineConvertNameVerEcoKey{nameExact, canonVer, canonEco}]; ok {
			return ve.ver, ve.eco
		}
		if eco, ok := idx.hostExactRawTupleAnyAFolded[baselineConvertNameVerEcoKey{nameNorm, verTrim, ecoNorm}]; ok {
			return verTrim, eco
		}
		if eco, ok := idx.hostExactVerCanonEcoAnyAFold[baselineConvertNameVerEcoKey{nameNorm, verTrim, canonEco}]; ok {
			return verTrim, eco
		}
		if ve, ok := idx.hostVerEcoByCanonAnyA[baselineConvertNameVerEcoKey{nameNorm, canonVer, canonEco}]; ok {
			return ve.ver, ve.eco
		}
	}
	norm := analyzer.NormalizePackagesForOSV([]models.PackageInfo{{
		Name: name, Version: version, Arch: arch, Ecosystem: rawEco,
	}}, models.Host{Distro: idx.facts.Host.Distro, DistroVersion: idx.facts.Host.DistroVersion}, idx.facts)
	if len(norm) == 1 && strings.TrimSpace(norm[0].Ecosystem) != "" {
		return verTrim, strings.TrimSpace(norm[0].Ecosystem)
	}
	return verTrim, rawEco
}

func (idx *baselineConvertIndex) uniqueHostArch(name, version, eco string) string {
	canonVer := canonicalBaselineRPMVersion(version, eco)
	canonEco := canonicalBaselineEco(eco)
	kExact := baselineConvertNameVerEcoKey{strings.TrimSpace(name), canonVer, canonEco}
	if u, ok := idx.hostArchExactByNVE[kExact]; ok {
		return u.unique()
	}
	return idx.hostArchByNVE[baselineConvertNameVerEcoKey{baselineNorm(name), canonVer, canonEco}].unique()
}

func (idx *baselineConvertIndex) uniqueContainerArch(containerID, containerName, name, version, eco string) string {
	cid := strings.ToLower(strings.TrimSpace(containerID))
	cname := strings.ToLower(strings.TrimSpace(containerName))
	scopes, nScopes := baselineContQueryScopes(cid, cname)
	if nScopes == 0 {
		return ""
	}
	nameExact := strings.TrimSpace(name)
	nameNorm := baselineNorm(name)
	verTrim := strings.TrimSpace(version)
	ecoNorm := baselineNorm(eco)
	var exact baselineUniqueVal
	for _, scope := range scopes[:nScopes] {
		exact.merge(idx.contArchExactByKey[baselineConvertContPkgKey{scope, nameExact, verTrim, ecoNorm}])
	}
	if exact.seen {
		return exact.unique()
	}
	var folded baselineUniqueVal
	for _, scope := range scopes[:nScopes] {
		folded.merge(idx.contArchByKey[baselineConvertContPkgKey{scope, nameNorm, verTrim, ecoNorm}])
	}
	return folded.unique()
}

func (idx *baselineConvertIndex) reconstructDockerProtocol(f models.ScanBaselineFinding) string {
	cid := strings.ToLower(strings.TrimSpace(f.ContainerID))
	cname := strings.ToLower(strings.TrimSpace(f.ContainerName))
	scopes, nScopes := baselineContQueryScopes(cid, cname)
	if nScopes == 0 {
		return ""
	}
	var combined baselineUniqueVal
	for _, scope := range scopes[:nScopes] {
		combined.merge(idx.dockerProtoByKey[baselineDockerPortKey{scope, f.Port}])
	}
	return combined.unique()
}

func (idx *baselineConvertIndex) reconstructSSHProtocol(port int) string {
	if idx.sshTCPPorts[port] {
		return "tcp"
	}
	return ""
}

func (idx *baselineConvertIndex) reconstructToxicServiceIdentity(f models.ScanBaselineFinding) (string, string, bool) {
	containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
	pkgExact := strings.TrimSpace(f.Package)
	pkgNorm := baselineNorm(f.Package)
	verTrim := strings.TrimSpace(f.Version)
	archNorm := baselineNorm(f.Arch)
	if containerScoped {
		cid := strings.ToLower(strings.TrimSpace(f.ContainerID))
		cname := strings.ToLower(strings.TrimSpace(f.ContainerName))
		scopes, nScopes := baselineContQueryScopes(cid, cname)
		if nScopes == 0 {
			return "", "", false
		}
		lookupCont := func(
			pkgKey string,
			cveNV map[baselineConvertContPkgKey]baselineConvertEcoArch,
			cveN map[baselineConvertNameVerKey]baselineConvertEcoArch,
			invNV map[baselineConvertContPkgKey]baselineConvertEcoArch,
			invNVA map[baselineConvertCanonPkgKey]baselineConvertEcoArch,
		) (baselineConvertEcoArch, baselineConvertEcoArch) {
			var cveEA, invEA baselineConvertEcoArch
			for _, scope := range scopes[:nScopes] {
				if verTrim != "" {
					cveEA.merge(cveNV[baselineConvertContPkgKey{scope, pkgKey, verTrim, ""}])
					cveEA.merge(cveNV[baselineConvertContPkgKey{scope, pkgKey, "", ""}])
				} else {
					cveEA.merge(cveN[baselineConvertNameVerKey{scope, pkgKey}])
				}
				if verTrim != "" && archNorm != "" {
					invEA.merge(invNVA[baselineConvertCanonPkgKey{scope, pkgKey, verTrim, archNorm}])
				} else if verTrim != "" {
					invEA.merge(invNV[baselineConvertContPkgKey{scope, pkgKey, verTrim, ""}])
				} else {
					invEA.merge(invNV[baselineConvertContPkgKey{scope, pkgKey, "", ""}])
				}
			}
			return cveEA, invEA
		}
		cveEA, invEA := lookupCont(pkgExact, idx.cveToxicContExactByScopeNV, idx.cveToxicContExactByScopeN, idx.contToxicPkgExactByScopeNV, idx.contToxicPkgExactByScopeNVA)
		if !cveEA.seen() && !invEA.seen() {
			cveEA, invEA = lookupCont(pkgNorm, idx.cveToxicContByScopeNV, idx.cveToxicContByScopeN, idx.contToxicPkgByScopeNV, idx.contToxicPkgByScopeNVA)
		}
		if eco, arch, ok := cveEA.resolve(f.Arch, false); ok {
			return eco, arch, true
		}
		if cveEA.hasConflict() {
			return "", "", false
		}
		return invEA.resolve(f.Arch, false)
	}
	lookupHost := func(
		pkgKey string,
		cveNV map[baselineConvertNameVerKey]baselineConvertEcoArch,
		cveN map[string]baselineConvertEcoArch,
		invNV map[baselineConvertNameVerKey]baselineConvertEcoArch,
		invNVA map[baselineConvertNameVerArchKey]baselineConvertEcoArch,
		invN map[string]baselineConvertEcoArch,
	) (baselineConvertEcoArch, baselineConvertEcoArch) {
		var cveEA, invEA baselineConvertEcoArch
		if verTrim != "" {
			cveEA.merge(cveNV[baselineConvertNameVerKey{pkgKey, verTrim}])
			cveEA.merge(cveNV[baselineConvertNameVerKey{pkgKey, ""}])
		} else {
			cveEA.merge(cveN[pkgKey])
		}
		if verTrim != "" && archNorm != "" {
			invEA.merge(invNVA[baselineConvertNameVerArchKey{pkgKey, verTrim, archNorm}])
		} else if verTrim != "" {
			invEA.merge(invNV[baselineConvertNameVerKey{pkgKey, verTrim}])
		} else {
			invEA.merge(invN[pkgKey])
		}
		return cveEA, invEA
	}
	cveEA, invEA := lookupHost(pkgExact, idx.cveToxicHostExactByNV, idx.cveToxicHostExactByN, idx.hostToxicPkgExactByNV, idx.hostToxicPkgExactByNVA, idx.hostToxicPkgExactByN)
	if !cveEA.seen() && !invEA.seen() {
		cveEA, invEA = lookupHost(pkgNorm, idx.cveToxicHostByNV, idx.cveToxicHostByN, idx.hostToxicPkgByNV, idx.hostToxicPkgByNVA, idx.hostToxicPkgByN)
	}
	if eco, arch, ok := cveEA.resolve(f.Arch, true); ok {
		return eco, arch, true
	}
	if cveEA.hasConflict() {
		return "", "", false
	}
	return invEA.resolve(f.Arch, true)
}

func convertScanBaselineFindings(facts models.SnapshotFacts, findings []models.Finding) ([]models.ScanBaselineFinding, string) {
	convIdx := newBaselineConvertIndex(facts, findings)
	out := make([]models.ScanBaselineFinding, 0, len(findings))
	issue := ""
	for _, finding := range findings {
		if finding.Status == models.FindingStatusSuppressed || finding.Status == models.FindingStatusResolved {
			continue
		}
		findingEco := baselineEvidenceString(finding.Evidence, "ecosystem")
		if findingEco == "" {
			findingEco = baselineEvidenceString(finding.Evidence, "osv_ecosystem")
		}
		bf := models.ScanBaselineFinding{
			Fingerprint:     strings.TrimSpace(finding.Fingerprint),
			RuleID:          strings.TrimSpace(finding.RuleID),
			Category:        finding.Category,
			Severity:        finding.Severity,
			Title:           strings.TrimSpace(finding.Title),
			Package:         baselineEvidenceString(finding.Evidence, "package"),
			Version:         baselineEvidenceString(finding.Evidence, "version"),
			Arch:            baselineEvidenceString(finding.Evidence, "arch"),
			Ecosystem:       findingEco,
			Target:          baselineEvidenceString(finding.Evidence, "target"),
			Port:            finding.Port,
			Protocol:        baselineNormalizeProtocol(baselineEvidenceString(finding.Evidence, "protocol")),
			Service:         strings.TrimSpace(finding.Service),
			ExposureLinkage: baselineEvidenceString(finding.Evidence, "exposure_linkage"),
			Exposed:         baselineEvidenceBoolPtr(finding.Evidence, "exposed"),
			CVEIDs:          append([]string(nil), finding.CVEIDs...),
		}
		bf.ContainerID, bf.ContainerName = convIdx.containerScopeForFinding(finding)
		bf.ContainerImage = baselineFindingContainerImage(finding)
		if bf.Target == "" && bf.Category == models.CategoryTLS {
			bf.Target = bf.Service
		}
		if bf.Port == 0 {
			if p := baselineEvidenceString(finding.Evidence, "port"); p != "" {
				var parsed int
				if _, err := fmt.Sscanf(p, "%d", &parsed); err == nil && parsed > 0 {
					bf.Port = parsed
				}
			}
		}
		for i := range bf.CVEIDs {
			bf.CVEIDs[i] = strings.TrimSpace(bf.CVEIDs[i])
		}
		if bf.RuleID == analyzer.RuleToxicPublicDocker && bf.Protocol == "" {
			bf.Protocol = convIdx.reconstructDockerProtocol(bf)
		}
		if bf.RuleID == analyzer.RuleToxicPublicSSH && bf.Protocol == "" {
			bf.Protocol = convIdx.reconstructSSHProtocol(bf.Port)
		}
		if isBaselineCVEFinding(bf) && strings.TrimSpace(bf.ContainerID) == "" && strings.TrimSpace(bf.ContainerName) == "" {
			if strings.TrimSpace(bf.Ecosystem) != "" || bf.RuleID != analyzer.RuleToxicPublicService {
				bf.Version, bf.Ecosystem = convIdx.effectiveHostPackageIdentity(bf.Package, bf.Version, bf.Arch, bf.Ecosystem)
			}
		}
		if isBaselineCVEFinding(bf) && strings.TrimSpace(bf.Version) == "" {
			if issue == "" {
				issue = "ambiguous_inventory_match"
			}
		}
		if bf.RuleID == analyzer.RuleToxicPublicService {
			if strings.TrimSpace(bf.Version) != "" && strings.TrimSpace(bf.Ecosystem) == "" {
				eco, arch, ok := convIdx.reconstructToxicServiceIdentity(bf)
				if !ok {
					if issue == "" {
						issue = "ambiguous_inventory_match"
					}
				} else {
					if strings.TrimSpace(bf.Arch) == "" {
						bf.Arch = arch
					}
					if strings.TrimSpace(bf.ContainerID) == "" && strings.TrimSpace(bf.ContainerName) == "" {
						bf.Version, eco = convIdx.effectiveHostPackageIdentity(bf.Package, bf.Version, bf.Arch, eco)
					}
					bf.Ecosystem = eco
				}
			}
		}
		if (bf.Category == models.CategoryCVE || bf.RuleID == analyzer.RuleCVEPackage || bf.RuleID == analyzer.RuleToxicPublicService) && strings.TrimSpace(bf.Arch) == "" {
			if strings.TrimSpace(bf.ContainerID) != "" || strings.TrimSpace(bf.ContainerName) != "" {
				if arch := convIdx.uniqueContainerArch(bf.ContainerID, bf.ContainerName, bf.Package, bf.Version, bf.Ecosystem); arch != "" {
					bf.Arch = arch
				}
			} else if arch := convIdx.uniqueHostArch(bf.Package, bf.Version, bf.Ecosystem); arch != "" {
				bf.Arch = arch
			}
		}
		bf.RequiredCollectors = baselineFindingRequiredCollectors(bf)
		out = append(out, bf)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return cmp.Or(
			cmp.Compare(a.Fingerprint, b.Fingerprint),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Title, b.Title),
		) < 0
	})
	return out, issue
}

type scanBaselineBuildInput struct {
	Now               time.Time
	Mode              string
	HostID            string
	ObservedHostname  string
	MachineIDRaw      string
	SSHTarget         string
	SSHPort           int
	Facts             models.SnapshotFacts
	Findings          []models.Finding
	Policy            models.Policy
	Advisory          baselineAdvisoryEvaluation
	Bundle            *analyzer.OfflineBundle
	SourceNames       []string
	LiveOSV           bool
	AnalysisOSVFailed bool
}

type scanBaselineBuildResult struct {
	Baseline    models.ScanBaseline
	IssueReason string
}

func buildScanBaseline(in scanBaselineBuildInput) scanBaselineBuildResult {
	effectiveFacts := in.Facts
	hostMeta := models.Host{Distro: in.Facts.Host.Distro, DistroVersion: in.Facts.Host.DistroVersion}
	unqueriedHostPackages := false
	queryKeyCollision := false
	var kernelSourceAlias map[string]models.PackageInfo
	if len(in.Facts.Packages) > 0 {
		queryPkgs, kernelAssessment, aliases := analyzer.OSVPackagesForHostWithOptions(in.Facts.Packages, hostMeta, in.Facts, in.Now, nil)
		kernelSourceAlias = aliases
		queryKeyCollision = analyzer.HasPackageKeyTupleCollision(queryPkgs)
		effectiveFacts.Packages = append([]models.PackageInfo(nil), analyzer.NormalizePackagesForOSV(in.Facts.Packages, hostMeta, in.Facts)...)
		for i, pkg := range effectiveFacts.Packages {
			if strings.TrimSpace(pkg.Ecosystem) == "" {
				effectiveFacts.Packages[i].Ecosystem = baselineOSVEcosystem(pkg)
			}
		}
		type exactPkgKey struct{ name, version, arch, eco string }
		exactKey := func(pkg models.PackageInfo) exactPkgKey {
			eco := baselineOSVEcosystem(pkg)
			return exactPkgKey{
				name:    strings.TrimSpace(pkg.Name),
				version: canonicalBaselineRPMVersion(pkg.Version, eco),
				arch:    baselineNorm(pkg.Arch),
				eco:     strings.ToLower(eco),
			}
		}
		if kernelAssessment.RunningPackage != nil &&
			(kernelAssessment.RebootObservation.State == models.ObservationStatePresent ||
				kernelAssessment.RebootObservation.State == models.ObservationStateAbsent) {
			normRun := analyzer.NormalizePackagesForOSV([]models.PackageInfo{*kernelAssessment.RunningPackage}, hostMeta, in.Facts)[0]
			if strings.TrimSpace(normRun.Ecosystem) == "" {
				normRun.Ecosystem = baselineOSVEcosystem(normRun)
			}
			runKey := exactKey(normRun)
			foundRun := false
			for i, pkg := range effectiveFacts.Packages {
				if exactKey(pkg) == runKey {
					effectiveFacts.Packages[i] = normRun
					foundRun = true
					break
				}
			}
			if !foundRun {
				effectiveFacts.Packages = append(append([]models.PackageInfo(nil), effectiveFacts.Packages...), normRun)
			}
		}
		queriedSet := make(map[exactPkgKey]struct{}, len(queryPkgs))
		for _, q := range queryPkgs {
			if strings.TrimSpace(q.Name) == "" {
				continue
			}
			queriedSet[exactKey(q)] = struct{}{}
		}
		for _, pkg := range effectiveFacts.Packages {
			if strings.TrimSpace(pkg.Name) == "" {
				continue
			}
			if _, ok := queriedSet[exactKey(pkg)]; !ok {
				unqueriedHostPackages = true
				break
			}
			if kernelposture.IsKernelImagePackage(pkg) && analyzer.OSVQueryEligible(pkg) {
				if src := strings.TrimSpace(pkg.Source); src != "" && !strings.EqualFold(src, pkg.Name) {
					srcPkg := pkg
					srcPkg.Name = src
					if analyzer.OSVQueryEligible(srcPkg) {
						aliasTarget, ok := kernelSourceAlias[srcPkg.Name+"@"+srcPkg.Version]
						if !ok {
							aliasTarget, ok = kernelSourceAlias[srcPkg.Name+"@"+canonicalBaselineRPMVersion(srcPkg.Version, baselineOSVEcosystem(srcPkg))]
						}
						if !ok || exactKey(aliasTarget) != exactKey(pkg) {
							unqueriedHostPackages = true
							break
						}
					}
				}
			}
		}
	}
	observed := strings.TrimSpace(in.ObservedHostname)
	if !validObservedHostname(observed) {
		observed = ""
	}
	endpoint := ""
	if in.Mode == "ssh" {
		endpoint = canonicalSSHEndpoint(in.SSHTarget, in.SSHPort)
	}
	binding := models.ScanBaselineHostBinding{
		Mode:          in.Mode,
		HostID:        strings.TrimSpace(in.HostID),
		MachineIDHash: normalizeAndHashMachineID(in.MachineIDRaw),
		Endpoint:      endpoint,
		Hostname:      observed,
		OS:            strings.ToLower(strings.TrimSpace(effectiveFacts.Host.OS)),
		Arch:          strings.ToLower(strings.TrimSpace(effectiveFacts.Host.Arch)),
	}
	binding.IdentitySource = deriveBaselineIdentitySource(binding)
	binding.HostFingerprint = computeHostFingerprint(binding)

	inventory := models.ScanBaselineInventory{
		Packages:          make([]models.ScanBaselinePackage, 0, len(effectiveFacts.Packages)),
		ContainerPackages: make([]models.ScanBaselineContainerPackage, 0, len(effectiveFacts.ContainerPackages)),
		Ports:             make([]models.ScanBaselinePort, 0, len(effectiveFacts.Ports)),
		Containers:        make([]models.ScanBaselineContainer, 0, len(effectiveFacts.Docker.Containers)),
		Services:          make([]models.ScanBaselineService, 0, len(effectiveFacts.Services)),
		TLSTargets:        make([]string, 0),
	}
	for _, pkg := range effectiveFacts.Packages {
		inventory.Packages = append(inventory.Packages, models.ScanBaselinePackage{
			Name: strings.TrimSpace(pkg.Name), Version: strings.TrimSpace(pkg.Version), Arch: strings.TrimSpace(pkg.Arch),
			Ecosystem: strings.TrimSpace(pkg.Ecosystem), Manager: strings.TrimSpace(pkg.Manager),
		})
	}
	sort.SliceStable(inventory.Packages, func(i, j int) bool {
		a, b := inventory.Packages[i], inventory.Packages[j]
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Arch, b.Arch), cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Manager, b.Manager)) < 0
	})
	for _, pkg := range in.Facts.ContainerPackages {
		inventory.ContainerPackages = append(inventory.ContainerPackages, models.ScanBaselineContainerPackage{
			ContainerID: strings.TrimSpace(pkg.ContainerID), ContainerName: strings.TrimSpace(pkg.ContainerName),
			Image: strings.TrimSpace(pkg.Image), ImageDigest: strings.TrimSpace(pkg.ImageDigest),
			Name: strings.TrimSpace(pkg.Name), Version: strings.TrimSpace(pkg.Version), Arch: strings.TrimSpace(pkg.Arch),
			Ecosystem: strings.TrimSpace(pkg.Ecosystem), Manager: strings.TrimSpace(pkg.Manager),
		})
	}
	sort.SliceStable(inventory.ContainerPackages, func(i, j int) bool {
		a, b := inventory.ContainerPackages[i], inventory.ContainerPackages[j]
		return cmp.Or(cmp.Compare(a.ContainerID, b.ContainerID), cmp.Compare(a.ContainerName, b.ContainerName), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Arch, b.Arch), cmp.Compare(a.Ecosystem, b.Ecosystem)) < 0
	})
	for _, socket := range in.Facts.Ports {
		inventory.Ports = append(inventory.Ports, models.ScanBaselinePort{
			Protocol: baselineNormalizeProtocol(socket.Protocol), BindAddress: strings.TrimSpace(socket.BindAddress), Port: socket.Port,
			Process: strings.TrimSpace(socket.Process), ContainerID: strings.TrimSpace(socket.ContainerID), ContainerName: strings.TrimSpace(socket.ContainerName),
		})
	}
	sort.SliceStable(inventory.Ports, func(i, j int) bool {
		a, b := inventory.Ports[i], inventory.Ports[j]
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.BindAddress, b.BindAddress), cmp.Compare(a.ContainerID, b.ContainerID), cmp.Compare(a.ContainerName, b.ContainerName)) < 0
	})
	for _, c := range in.Facts.Docker.Containers {
		inventory.Containers = append(inventory.Containers, models.ScanBaselineContainer{
			ID: strings.TrimSpace(c.ID), Name: strings.TrimSpace(c.Name), Image: strings.TrimSpace(c.Image),
			ImageDigest: strings.TrimSpace(c.ImageDigest), State: strings.TrimSpace(c.State),
			RunningAsRoot: c.RunningAsRoot, Privileged: c.Privileged, DockerSock: c.DockerSock,
			HostNetwork: c.HostNetwork, HostPID: c.HostPID, HostIPC: c.HostIPC, ReadOnlyRootfs: c.ReadOnlyRootfs,
		})
	}
	sort.SliceStable(inventory.Containers, func(i, j int) bool {
		a, b := inventory.Containers[i], inventory.Containers[j]
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Image, b.Image)) < 0
	})
	for _, s := range in.Facts.Services {
		inventory.Services = append(inventory.Services, models.ScanBaselineService{
			Unit: strings.TrimSpace(s.Unit), ActiveState: strings.TrimSpace(s.ActiveState), Process: strings.TrimSpace(s.Process),
		})
	}
	sort.SliceStable(inventory.Services, func(i, j int) bool {
		a, b := inventory.Services[i], inventory.Services[j]
		return cmp.Or(cmp.Compare(a.Unit, b.Unit), cmp.Compare(a.ActiveState, b.ActiveState)) < 0
	})
	tlsSet := make(map[string]struct{})
	for _, cert := range in.Facts.TLSCerts {
		if target := strings.TrimSpace(cert.Target); target != "" {
			tlsSet[target] = struct{}{}
		}
	}
	inventory.TLSTargets = sortedKeys(tlsSet)
	fw := in.Facts.Firewall
	inventory.Firewall = &models.ScanBaselineFirewallState{
		Backend: strings.TrimSpace(fw.Backend), Active: fw.Active, DefaultInbound: strings.TrimSpace(fw.DefaultInbound),
	}

	coverage := make(map[string]models.ScanBaselineCollector, len(in.Facts.CollectorReports))
	for name, rep := range in.Facts.CollectorReports {
		status := strings.ToLower(strings.TrimSpace(rep.Status))
		col := models.ScanBaselineCollector{
			Status: status, Authoritative: in.Facts.CollectorAuthoritativeAt(name, in.Now),
			Truncated: rep.Truncated, CoverageVersion: rep.CoverageVersion,
		}
		if !rep.StartedAt.IsZero() {
			t := rep.StartedAt.UTC()
			col.StartedAt = &t
		}
		if !rep.CollectedAt.IsZero() {
			t := rep.CollectedAt.UTC()
			col.CollectedAt = &t
		}
		if rep.PortsCompleteFamilies != nil {
			v := *rep.PortsCompleteFamilies
			col.PortsCompleteFamilies = &v
		}
		coverage[name] = col
	}

	findings, issue := convertScanBaselineFindings(effectiveFacts, in.Findings)
	advisory := buildScanBaselineAdvisoryHistory(effectiveFacts, in.Policy, in.Advisory, baselineAdvisoryConfig{
		Bundle: in.Bundle, SourceNames: in.SourceNames, LiveOSV: in.LiveOSV, Now: in.Now,
		UnqueriedHostPackages: unqueriedHostPackages, KernelSourceAlias: kernelSourceAlias,
		AnalysisOSVFailed: in.AnalysisOSVFailed, QueryKeyCollision: queryKeyCollision,
	})
	baseline := models.ScanBaseline{
		SchemaVersion:     models.ScanBaselineSchemaVersion,
		CreatedAt:         in.Now.UTC(),
		Host:              binding,
		Inventory:         inventory,
		CollectorCoverage: coverage,
		AdvisoryHistory:   advisory,
		Findings:          findings,
	}
	return scanBaselineBuildResult{Baseline: baseline, IssueReason: issue}
}

func baselineCloneVulns(vulns []analyzer.Vulnerability) []analyzer.Vulnerability {
	if vulns == nil {
		return nil
	}
	out := make([]analyzer.Vulnerability, len(vulns))
	for i, vuln := range vulns {
		out[i] = vuln
		out[i].Aliases = append([]string(nil), vuln.Aliases...)
	}
	return out
}

func baselineMergeVulns(existing, incoming []analyzer.Vulnerability) []analyzer.Vulnerability {
	out := baselineCloneVulns(existing)
	index := make(map[string]int, len(out))
	for i, vuln := range out {
		if vuln.ID != "" {
			index[vuln.ID] = i
		}
	}
	for _, vuln := range incoming {
		if vuln.ID != "" {
			if idx, ok := index[vuln.ID]; ok {
				seen := make(map[string]struct{}, len(out[idx].Aliases))
				for _, alias := range out[idx].Aliases {
					seen[alias] = struct{}{}
				}
				for _, alias := range vuln.Aliases {
					if _, ok := seen[alias]; !ok {
						seen[alias] = struct{}{}
						out[idx].Aliases = append(out[idx].Aliases, alias)
					}
				}
				out[idx].FixUnknown = out[idx].FixUnknown || vuln.FixUnknown
				if out[idx].Summary == "" {
					out[idx].Summary = vuln.Summary
				}
				if out[idx].Severity == "" {
					out[idx].Severity = vuln.Severity
				}
				continue
			}
			index[vuln.ID] = len(out)
		}
		out = append(out, vuln)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func baselineIsLinuxMetaSource(source string) bool {
	source = strings.ToLower(strings.TrimSpace(source))
	return source == "linux-meta" || strings.HasPrefix(source, "linux-meta-")
}

func baselinePackageKeyCollision(pkgs []models.PackageInfo) bool {
	seen := make(map[string]string, len(pkgs))
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		key := pkg.Name + "@" + pkg.Version
		tuple := strings.ToLower(strings.TrimSpace(baselineOSVEcosystem(pkg))) + "\x00" + pkg.Name + "\x00" + pkg.Version + "\x00" + baselineNorm(pkg.Arch)
		if prev, ok := seen[key]; ok && prev != tuple {
			return true
		}
		seen[key] = tuple
	}
	return false
}

type baselineOSVRecorder struct {
	inner   analyzer.OSVQuerier
	bundle  *analyzer.OfflineBundle
	liveOSV bool

	mu             sync.Mutex
	called         bool
	coarseFallback bool
	report         analyzer.OSVBatchReport
	out            map[string][]analyzer.Vulnerability
	err            error
}

func newBaselineOSVRecorder(inner analyzer.OSVQuerier, bundle *analyzer.OfflineBundle, liveOSV bool) *baselineOSVRecorder {
	return &baselineOSVRecorder{inner: inner, bundle: bundle, liveOSV: liveOSV}
}

func (r *baselineOSVRecorder) CanEvaluateQueries() bool {
	if r == nil || r.inner == nil {
		return false
	}
	if checker, ok := r.inner.(analyzer.OSVCapabilityChecker); ok {
		return checker.CanEvaluateQueries()
	}
	return true
}

func (r *baselineOSVRecorder) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	out, _, err := r.QueryBatchReport(ctx, pkgs)
	return out, err
}

func (r *baselineOSVRecorder) QueryBatchReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, analyzer.OSVBatchReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var out map[string][]analyzer.Vulnerability
	var report analyzer.OSVBatchReport
	var err error
	coarseFallback := false
	if r.inner == nil {
		out = map[string][]analyzer.Vulnerability{}
	} else if reporter, ok := r.inner.(analyzer.OSVBatchReporter); ok {
		out, report, err = reporter.QueryBatchReport(ctx, pkgs)
		if err != nil {
			if r.liveOSV {
				if report.OSVErr == nil {
					report.OSVErr = err
				}
			} else if report.BundleErr == nil && !report.BundleExpired {
				report.BundleErr = err
			}
		}
	} else if bundle, ok := r.inner.(*analyzer.OfflineBundle); ok {
		out, report, err = bundle.QueryBatchOSVReport(ctx, pkgs)
		if err != nil && report.BundleErr == nil && !report.BundleExpired {
			report.BundleErr = err
		}
	} else {
		coarseFallback = true
		eligiblePkgs := make([]models.PackageInfo, 0, len(pkgs))
		for _, pkg := range pkgs {
			if analyzer.OSVQueryEligible(pkg) {
				eligiblePkgs = append(eligiblePkgs, pkg)
			}
		}
		out, err = r.inner.QueryBatch(ctx, eligiblePkgs)
		report, out, err = r.fallbackReport(ctx, pkgs, out, err)
	}
	if out == nil {
		out = map[string][]analyzer.Vulnerability{}
	}
	recordedOut := make(map[string][]analyzer.Vulnerability, len(out))
	for key, vulns := range out {
		recordedOut[key] = baselineCloneVulns(vulns)
	}
	r.mu.Lock()
	r.called = true
	r.coarseFallback = coarseFallback
	r.report = report
	r.out = recordedOut
	r.err = err
	r.mu.Unlock()
	return out, report, err
}

func (r *baselineOSVRecorder) evaluation() baselineAdvisoryEvaluation {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string][]analyzer.Vulnerability, len(r.out))
	for key, vulns := range r.out {
		out[key] = baselineCloneVulns(vulns)
	}
	return baselineAdvisoryEvaluation{Called: r.called, CoarseFallback: r.coarseFallback, Report: r.report, Out: out, Err: r.err}
}

func (r *baselineOSVRecorder) fallbackReport(ctx context.Context, pkgs []models.PackageInfo, innerOut map[string][]analyzer.Vulnerability, innerErr error) (analyzer.OSVBatchReport, map[string][]analyzer.Vulnerability, error) {
	eligibleKeys := make(map[string]struct{}, len(pkgs))
	for _, pkg := range pkgs {
		if analyzer.OSVQueryEligible(pkg) {
			eligibleKeys[pkg.Name+"@"+pkg.Version] = struct{}{}
		}
	}
	out := make(map[string][]analyzer.Vulnerability, len(innerOut))
	for key, vulns := range innerOut {
		if _, ok := eligibleKeys[key]; !ok {
			continue
		}
		out[key] = baselineCloneVulns(vulns)
	}
	report := analyzer.OSVBatchReport{
		OSVEvaluated:        r.liveOSV,
		PackageKeyCollision: baselinePackageKeyCollision(pkgs),
	}
	filtered := make([]models.PackageInfo, 0, len(pkgs))
	for _, pkg := range pkgs {
		if baselineIsLinuxMetaSource(pkg.Source) {
			report.FilteredPackageCount++
			continue
		}
		filtered = append(filtered, pkg)
	}
	for _, pkg := range filtered {
		if strings.TrimSpace(pkg.Name) == "" || models.IsThirdPartyDebPackage(pkg) {
			report.FilteredPackageCount++
		}
	}
	collidingEcoKeys := make(map[string]bool)
	{
		type ecoTag struct {
			eco        string
			thirdParty bool
		}
		seenKeyEco := make(map[string]ecoTag, len(pkgs))
		for _, pkg := range pkgs {
			if !analyzer.OSVQueryEligible(pkg) {
				continue
			}
			key := pkg.Name + "@" + pkg.Version
			tag := ecoTag{
				eco:        strings.ToLower(baselineOSVEcosystem(pkg)),
				thirdParty: models.IsThirdPartyDebPackage(pkg),
			}
			if prev, ok := seenKeyEco[key]; ok && prev != tag {
				collidingEcoKeys[key] = true
			} else if !ok {
				seenKeyEco[key] = tag
			}
		}
	}
	if len(collidingEcoKeys) > 0 {
		report.PackageKeyCollision = true
	}
	outcomeIndex := make(map[string]int)
	for _, pkg := range pkgs {
		if !analyzer.OSVQueryEligible(pkg) {
			continue
		}
		if collidingEcoKeys[pkg.Name+"@"+pkg.Version] {
			continue
		}
		eco := baselineOSVEcosystem(pkg)
		arch := baselineNorm(pkg.Arch)
		tuple := strings.ToLower(eco) + "\x00" + pkg.Name + "\x00" + pkg.Version + "\x00" + arch
		if _, exists := outcomeIndex[tuple]; exists {
			continue
		}
		report.PerPackage = append(report.PerPackage, analyzer.OSVPackageAdvisoryOutcome{
			Name: pkg.Name, Version: pkg.Version, Arch: arch, Ecosystem: eco,
			Vulns: baselineCloneVulns(out[pkg.Name+"@"+pkg.Version]),
		})
		outcomeIndex[tuple] = len(report.PerPackage) - 1
	}
	if r.liveOSV && len(collidingEcoKeys) > 0 {
		report.CoarseCollisionDiscarded = true
	}
	finalErr := innerErr
	if r.bundle != nil {
		report.BundleEvaluated = true
		bundleOut, bundleReport, bundleErr := r.bundle.QueryBatchOSVReport(ctx, pkgs)
		if bundleReport.PackageKeyCollision {
			report.PackageKeyCollision = true
		}
		if len(bundleReport.IncompleteKeys) > 0 {
			if report.IncompleteKeys == nil {
				report.IncompleteKeys = make(map[string]bool, len(bundleReport.IncompleteKeys))
			}
			for k := range bundleReport.IncompleteKeys {
				report.IncompleteKeys[k] = true
			}
		}
		if len(bundleReport.ComparatorIncompleteKeys) > 0 {
			if report.ComparatorIncompleteKeys == nil {
				report.ComparatorIncompleteKeys = make(map[string]bool, len(bundleReport.ComparatorIncompleteKeys))
			}
			for k := range bundleReport.ComparatorIncompleteKeys {
				report.ComparatorIncompleteKeys[k] = true
			}
		}
		if bundleErr != nil {
			report.BundleErr = bundleErr
			if !r.liveOSV && finalErr == nil {
				finalErr = bundleErr
			}
		} else {
			for _, outcome := range bundleReport.PerPackage {
				tuple := strings.ToLower(outcome.Ecosystem) + "\x00" + outcome.Name + "\x00" + outcome.Version + "\x00" + baselineNorm(outcome.Arch)
				if idx, ok := outcomeIndex[tuple]; ok {
					report.PerPackage[idx].Vulns = baselineMergeVulns(report.PerPackage[idx].Vulns, outcome.Vulns)
				} else {
					report.PerPackage = append(report.PerPackage, analyzer.OSVPackageAdvisoryOutcome{
						Name: outcome.Name, Version: outcome.Version, Arch: baselineNorm(outcome.Arch), Ecosystem: outcome.Ecosystem,
						Vulns: baselineCloneVulns(outcome.Vulns),
					})
					outcomeIndex[tuple] = len(report.PerPackage) - 1
				}
			}
			for key, vulns := range bundleOut {
				out[key] = baselineMergeVulns(out[key], vulns)
			}
		}
	}
	if innerErr != nil {
		if r.liveOSV {
			report.OSVErr = innerErr
		} else if report.BundleErr == nil && !report.BundleExpired {
			report.OSVErr = innerErr
		}
	}
	return report, out, finalErr
}

func baselineAdvisorySourceNames(ah models.ScanBaselineAdvisoryHistory) ([]string, error) {
	names := make([]string, 0, len(ah.Sources))
	seen := make(map[string]bool, len(ah.Sources))
	for _, src := range ah.Sources {
		name := strings.TrimSpace(src.Source)
		switch name {
		case "osv", "offline_bundle":
		default:
			return nil, baselineFail("malformed_baseline")
		}
		if seen[name] {
			return nil, baselineFail("malformed_baseline")
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func baselineOfflineSource(ah models.ScanBaselineAdvisoryHistory) (models.ScanBaselineAdvisorySource, bool) {
	for _, src := range ah.Sources {
		if strings.TrimSpace(src.Source) == "offline_bundle" {
			return src, true
		}
	}
	return models.ScanBaselineAdvisorySource{}, false
}

func baselineHostPackageEcosystems(scan models.ScanBaseline) []string {
	set := make(map[string]struct{})
	for _, pkg := range scan.Inventory.Packages {
		if eco := strings.TrimSpace(pkg.Ecosystem); eco != "" {
			set[eco] = struct{}{}
		}
	}
	return sortedKeys(set)
}

func validateScanOfflineBundle(b models.ScanBaseline) (models.ScanBaselineAdvisorySource, error) {
	src, ok := baselineOfflineSource(b.AdvisoryHistory)
	if !ok {
		return models.ScanBaselineAdvisorySource{}, baselineFail("incomparable_advisory_sources")
	}
	if src.BundleUsable <= 0 || src.BundleGeneratedAt == nil || src.BundleGeneratedAt.IsZero() ||
		strings.TrimSpace(src.BundleCoverageDigest) == "" || len(src.BundleEcosystems) == 0 ||
		src.BundleUsable > src.BundleAdvisories || len(src.BundleAdvisoryIDs) > models.MaxBaselineBundleSupersetIDs {
		return models.ScanBaselineAdvisorySource{}, baselineFail("incomparable_advisory_sources")
	}
	for _, eco := range src.BundleEcosystems {
		if strings.TrimSpace(eco) == "" {
			return models.ScanBaselineAdvisorySource{}, baselineFail("incomparable_advisory_sources")
		}
	}
	for _, eco := range baselineHostPackageEcosystems(b) {
		if !bundleEcosystemCovers(src.BundleEcosystems, eco) {
			return models.ScanBaselineAdvisorySource{}, baselineFail("incomparable_advisory_sources")
		}
	}
	return src, nil
}

func validateScanAdvisoryHistory(b models.ScanBaseline) error {
	if err := validateAdvisoryCompleteness(b); err != nil {
		return err
	}
	if _, ok := baselineOfflineSource(b.AdvisoryHistory); ok {
		if _, err := validateScanOfflineBundle(b); err != nil {
			return err
		}
	}
	return nil
}

func canonicalStoredBundleEcosystem(stored string) string {
	stored = strings.TrimSpace(stored)
	if stored == "*" {
		return "*"
	}
	if strings.EqualFold(stored, "literal:*") {
		return "literal:*"
	}
	if stored == "" {
		return ""
	}
	return baselineOSVNormalizeEcosystem(stored)
}

func baselineBundleEcosystemsEqual(a, b []string) bool {
	norm := func(ecosystems []string) []string {
		set := make(map[string]struct{}, len(ecosystems))
		for _, eco := range ecosystems {
			if canonical := canonicalStoredBundleEcosystem(eco); canonical != "" {
				set[canonical] = struct{}{}
			}
		}
		return sortedKeys(set)
	}
	return slices.Equal(norm(a), norm(b))
}

func baselineAdvisoryIDSet(ids []string) map[string]struct{} {
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
			set[upper] = struct{}{}
		}
	}
	return set
}

func validateBaselineBundleComparability(base, curr models.ScanBaseline) error {
	baseSrc, baseOK := baselineOfflineSource(base.AdvisoryHistory)
	currSrc, currOK := baselineOfflineSource(curr.AdvisoryHistory)
	if !baseOK || !currOK {
		return baselineFail("incomparable_advisory_sources")
	}
	if err := validateScanAdvisoryHistory(base); err != nil {
		return err
	}
	if err := validateScanAdvisoryHistory(curr); err != nil {
		return err
	}
	if currSrc.BundleGeneratedAt.Before(*baseSrc.BundleGeneratedAt) {
		return baselineFail("incomparable_advisory_sources")
	}
	for _, eco := range append(baselineHostPackageEcosystems(base), baselineHostPackageEcosystems(curr)...) {
		if !bundleEcosystemCovers(baseSrc.BundleEcosystems, eco) || !bundleEcosystemCovers(currSrc.BundleEcosystems, eco) {
			return baselineFail("incomparable_advisory_sources")
		}
	}
	if strings.TrimSpace(currSrc.BundleCoverageDigest) == strings.TrimSpace(baseSrc.BundleCoverageDigest) {
		if baseSrc.BundleUsable != currSrc.BundleUsable ||
			!baselineBundleEcosystemsEqual(baseSrc.BundleEcosystems, currSrc.BundleEcosystems) {
			return baselineFail("incomparable_advisory_sources")
		}
		if len(baseSrc.BundleAdvisoryIDs) > 0 || len(currSrc.BundleAdvisoryIDs) > 0 {
			baseIDs, currIDs := baselineAdvisoryIDSet(baseSrc.BundleAdvisoryIDs), baselineAdvisoryIDSet(currSrc.BundleAdvisoryIDs)
			if len(baseIDs) == 0 || len(currIDs) == 0 || !slices.Equal(sortedKeys(baseIDs), sortedKeys(currIDs)) {
				return baselineFail("incomparable_advisory_sources")
			}
		}
		return nil
	}
	if len(baseSrc.BundleAdvisoryIDs) == 0 || len(currSrc.BundleAdvisoryIDs) == 0 {
		return baselineFail("incomparable_advisory_sources")
	}
	currEcos := make(map[string]struct{}, len(currSrc.BundleEcosystems))
	for _, eco := range currSrc.BundleEcosystems {
		currEcos[canonicalStoredBundleEcosystem(eco)] = struct{}{}
	}
	for _, eco := range baseSrc.BundleEcosystems {
		if _, ok := currEcos[canonicalStoredBundleEcosystem(eco)]; !ok {
			return baselineFail("incomparable_advisory_sources")
		}
	}
	currIDs := baselineAdvisoryIDSet(currSrc.BundleAdvisoryIDs)
	checked := 0
	for _, id := range baseSrc.BundleAdvisoryIDs {
		upper := strings.ToUpper(strings.TrimSpace(id))
		if upper == "" {
			continue
		}
		checked++
		if _, ok := currIDs[upper]; !ok {
			return baselineFail("incomparable_advisory_sources")
		}
	}
	if checked == 0 {
		return baselineFail("incomparable_advisory_sources")
	}
	return nil
}

func baselineHostBindingsEqual(a, b models.ScanBaselineHostBinding) bool {
	return a.Mode == b.Mode && a.HostID == b.HostID && a.MachineIDHash == b.MachineIDHash &&
		a.Endpoint == b.Endpoint && a.Hostname == b.Hostname && a.OS == b.OS && a.Arch == b.Arch &&
		a.IdentitySource == b.IdentitySource && a.HostFingerprint == b.HostFingerprint
}

func baselineIdentitySourceVerified(b models.ScanBaselineHostBinding) bool {
	source := deriveBaselineIdentitySource(b)
	return source != "none" && source == b.IdentitySource
}

func baselineIdentityVerified(b models.ScanBaselineHostBinding) bool {
	return baselineIdentitySourceVerified(b) && b.HostFingerprint == computeHostFingerprint(b)
}

type baselineCVEPkgBucketKey struct{ pkg, ver string }

type baselineFindingArchCacheKey struct {
	fp, ruleID, pkg, ver, arch, eco, cves string
}

func baselineFindingArchKey(f models.ScanBaselineFinding) baselineFindingArchCacheKey {
	return baselineFindingArchCacheKey{
		fp:     f.Fingerprint,
		ruleID: f.RuleID,
		pkg:    f.Package,
		ver:    f.Version,
		arch:   f.Arch,
		eco:    f.Ecosystem,
		cves:   strings.Join(f.CVEIDs, "\x00"),
	}
}

type baselineClassificationContext struct {
	base                 models.ScanBaseline
	curr                 models.ScanBaseline
	baseFindingsByFP     map[string][]models.ScanBaselineFinding
	baseCVEByPkgVer      map[baselineCVEPkgBucketKey][]models.ScanBaselineFinding
	baseAllCVEByPkgVer   map[baselineCVEPkgBucketKey][]models.ScanBaselineFinding
	baseHostPkgByNameVer map[baselineCVEPkgBucketKey][]models.ScanBaselinePackage
	currHostPkgByNameVer map[baselineCVEPkgBucketKey][]models.ScanBaselinePackage
	currHostPkgByName    map[string][]models.ScanBaselinePackage
	baseContPkgByNameVer map[baselineCVEPkgBucketKey][]models.ScanBaselineContainerPackage
	baseKnownAdvByPkgVer map[baselineCVEPkgBucketKey][]models.ScanBaselineAdvisoryRecord
	currKnownAdvByPkgVer map[baselineCVEPkgBucketKey][]models.ScanBaselineAdvisoryRecord
	baseFindingArches    map[baselineFindingArchCacheKey]map[string]struct{}
	currFindingArches    map[baselineFindingArchCacheKey]map[string]struct{}
	improvedSet          map[string]struct{}
	baseOffline          *models.ScanBaselineAdvisorySource
	hasOffline           bool
	baseDigest           string
	currDigest           string
	offlineOnly          bool
	currentBundle        *analyzer.OfflineBundle
	bundleMetaLoaded     bool
	bundleMeta           offlineBundleMetadata
	bundleCorpusLoaded   bool
	bundleCorpus         map[string]struct{}
	bundleCorpusReason   string
}

func (c *baselineClassificationContext) currentBundleMeta() offlineBundleMetadata {
	if !c.bundleMetaLoaded && c.currentBundle != nil {
		c.bundleMeta = analyzeOfflineBundleMetadata(c.currentBundle)
		c.bundleMetaLoaded = true
	}
	return c.bundleMeta
}

func (c *baselineClassificationContext) checkDisappearingBundleFinding(bf models.ScanBaselineFinding, matchedCF *models.ScanBaselineFinding) string {
	bk := baselineCVEBucket(bf.Package, bf.Version, bf.Ecosystem)
	stillPresent := false
	origPresent := false
	matchedMgr := ""
	matchedEco := strings.TrimSpace(bf.Ecosystem)
	var sameTrackKernelReps []models.PackageInfo
	containerScoped := strings.TrimSpace(bf.ContainerID) != "" || strings.TrimSpace(bf.ContainerName) != ""
	if containerScoped {
		for _, cpkg := range c.curr.Inventory.ContainerPackages {
			if baselineContainerScopeMatch(bf.ContainerID, bf.ContainerName, cpkg.ContainerID, cpkg.ContainerName) &&
				baselinePackageIdentityEqual(bf.Package, bf.Version, bf.Arch, bf.Ecosystem, cpkg.Name, cpkg.Version, cpkg.Arch, cpkg.Ecosystem) {
				stillPresent = true
				matchedMgr = strings.TrimSpace(cpkg.Manager)
				if matchedEco == "" {
					matchedEco = strings.TrimSpace(cpkg.Ecosystem)
				}
				break
			}
		}
		if !stillPresent {
			bfName := strings.TrimSpace(bf.Package)
			bfCanonEco := canonicalBaselineEco(bf.Ecosystem)
			for _, cpkg := range c.curr.Inventory.ContainerPackages {
				if !baselineContainerScopeMatch(bf.ContainerID, bf.ContainerName, cpkg.ContainerID, cpkg.ContainerName) {
					continue
				}
				if strings.TrimSpace(cpkg.Name) != bfName {
					continue
				}
				if canonicalBaselineEco(cpkg.Ecosystem) == bfCanonEco ||
					strings.EqualFold(bf.Ecosystem, models.EcosystemThirdParty) {
					stillPresent = true
					matchedMgr = strings.TrimSpace(cpkg.Manager)
					if matchedEco == "" {
						matchedEco = strings.TrimSpace(cpkg.Ecosystem)
					}
					break
				}
			}
		}
	} else {
		baseArches := c.baseHostFindingArchesFor(bf)
		archMatches := func(pkgArch string) bool {
			if len(baseArches) == 0 {
				return true
			}
			if _, hasBlank := baseArches[""]; hasBlank {
				return true
			}
			pa := baselineNorm(pkgArch)
			if pa == "" {
				return true
			}
			_, ok := baseArches[pa]
			return ok
		}
		for _, pkg := range c.currHostPkgByNameVer[bk] {
			if !archMatches(pkg.Arch) {
				continue
			}
			if baselinePackageIdentityEqual(bf.Package, bf.Version, "", bf.Ecosystem, pkg.Name, pkg.Version, "", pkg.Ecosystem) ||
				(strings.EqualFold(bf.Ecosystem, models.EcosystemThirdParty) &&
					strings.TrimSpace(pkg.Name) == strings.TrimSpace(bf.Package) &&
					strings.TrimSpace(pkg.Version) == strings.TrimSpace(bf.Version)) {
				stillPresent = true
				origPresent = true
				matchedMgr = strings.TrimSpace(pkg.Manager)
				if matchedEco == "" {
					matchedEco = strings.TrimSpace(pkg.Ecosystem)
				}
				break
			}
		}
		bfName := strings.TrimSpace(bf.Package)
		bfCanonEco := canonicalBaselineEco(bf.Ecosystem)
		if !stillPresent {
			for _, pkg := range c.currHostPkgByName[bfName] {
				if canonicalBaselineEco(pkg.Ecosystem) == bfCanonEco ||
					strings.EqualFold(bf.Ecosystem, models.EcosystemThirdParty) {
					stillPresent = true
					origPresent = true
					matchedMgr = strings.TrimSpace(pkg.Manager)
					if matchedEco == "" {
						matchedEco = strings.TrimSpace(pkg.Ecosystem)
					}
					break
				}
			}
		}
		if matchedCF == nil && kernelposture.IsKernelImagePackageName(bfName) {
			bfPkg := models.PackageInfo{
				Name:      bfName,
				Version:   strings.TrimSpace(bf.Version),
				Arch:      strings.TrimSpace(bf.Arch),
				Ecosystem: matchedEco,
			}
			for _, pkg := range c.curr.Inventory.Packages {
				if !kernelposture.IsKernelImagePackageName(pkg.Name) || strings.EqualFold(strings.TrimSpace(pkg.Name), bfName) {
					continue
				}
				if canonicalBaselineEco(pkg.Ecosystem) != bfCanonEco && !strings.EqualFold(bf.Ecosystem, models.EcosystemThirdParty) {
					continue
				}
				candPkg := models.PackageInfo{
					Name:      strings.TrimSpace(pkg.Name),
					Version:   strings.TrimSpace(pkg.Version),
					Arch:      strings.TrimSpace(pkg.Arch),
					Ecosystem: strings.TrimSpace(pkg.Ecosystem),
					Manager:   strings.TrimSpace(pkg.Manager),
				}
				pCheck := bfPkg
				if pCheck.Arch == "" {
					pCheck.Arch = candPkg.Arch
				}
				if kernelposture.SameKernelTrack(pCheck, candPkg) {
					sameTrackKernelReps = append(sameTrackKernelReps, candPkg)
					stillPresent = true
					if matchedMgr == "" {
						matchedMgr = candPkg.Manager
					}
					if matchedEco == "" {
						matchedEco = candPkg.Ecosystem
					}
				}
			}
		}
	}
	if !stillPresent {
		return ""
	}
	var retainedIDs map[string]struct{}
	if matchedCF != nil {
		retainedIDs = make(map[string]struct{}, len(matchedCF.CVEIDs)+4)
		currWant := make(map[string]struct{}, len(matchedCF.CVEIDs))
		for _, id := range matchedCF.CVEIDs {
			if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
				retainedIDs[upper] = struct{}{}
				currWant[upper] = struct{}{}
			}
		}
		currBK := baselineCVEBucket(matchedCF.Package, matchedCF.Version, matchedCF.Ecosystem)
		var currArches map[string]struct{}
		if !containerScoped {
			currArches = c.currHostFindingArchesFor(*matchedCF)
		}
		for _, rec := range c.currKnownAdvByPkgVer[currBK] {
			if containerScoped {
				if !baselineContainerScopeMatch(matchedCF.ContainerID, matchedCF.ContainerName, rec.ContainerID, rec.ContainerName) {
					continue
				}
			} else {
				if strings.TrimSpace(rec.ContainerID) != "" || strings.TrimSpace(rec.ContainerName) != "" {
					continue
				}
				if len(currArches) > 0 {
					if _, hasBlank := currArches[""]; !hasBlank {
						ra := baselineNorm(rec.Arch)
						if ra != "" {
							if _, ok := currArches[ra]; !ok {
								continue
							}
						}
					}
				}
			}
			if !baselinePackageIdentityEqual(rec.Package, rec.Version, "", rec.Ecosystem, matchedCF.Package, matchedCF.Version, "", matchedCF.Ecosystem) &&
				!(strings.EqualFold(matchedCF.Ecosystem, models.EcosystemThirdParty) && strings.TrimSpace(rec.Package) == strings.TrimSpace(matchedCF.Package) && strings.TrimSpace(rec.Version) == strings.TrimSpace(matchedCF.Version)) {
				continue
			}
			matchedRec := len(currWant) == 0
			if !matchedRec {
				if _, ok := currWant[strings.ToUpper(strings.TrimSpace(rec.ID))]; ok {
					matchedRec = true
				} else {
					for _, alias := range rec.Aliases {
						if _, ok := currWant[strings.ToUpper(strings.TrimSpace(alias))]; ok {
							matchedRec = true
							break
						}
					}
				}
			}
			if !matchedRec {
				continue
			}
			if upper := strings.ToUpper(strings.TrimSpace(rec.ID)); upper != "" {
				retainedIDs[upper] = struct{}{}
			}
			for _, alias := range rec.Aliases {
				if upper := strings.ToUpper(strings.TrimSpace(alias)); upper != "" {
					retainedIDs[upper] = struct{}{}
				}
			}
		}
	}
	wantIDs := make(map[string]struct{}, len(bf.CVEIDs)+2)
	for _, id := range bf.CVEIDs {
		if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
			wantIDs[upper] = struct{}{}
		}
	}
	checkPkg := models.PackageInfo{
		Name:      strings.TrimSpace(bf.Package),
		Version:   strings.TrimSpace(bf.Version),
		Arch:      strings.TrimSpace(bf.Arch),
		Ecosystem: matchedEco,
		Manager:   matchedMgr,
	}
	disappearingIDs := make(map[string]struct{}, len(wantIDs)+2)
	for _, rec := range c.baseKnownAdvByPkgVer[bk] {
		if containerScoped {
			if !baselineContainerScopeMatch(bf.ContainerID, bf.ContainerName, rec.ContainerID, rec.ContainerName) {
				continue
			}
		} else if strings.TrimSpace(rec.ContainerID) != "" || strings.TrimSpace(rec.ContainerName) != "" {
			continue
		}
		if !baselinePackageIdentityEqual(rec.Package, rec.Version, "", rec.Ecosystem, bf.Package, bf.Version, "", bf.Ecosystem) &&
			!(strings.EqualFold(bf.Ecosystem, models.EcosystemThirdParty) && strings.TrimSpace(rec.Package) == strings.TrimSpace(bf.Package) && strings.TrimSpace(rec.Version) == strings.TrimSpace(bf.Version)) {
			continue
		}
		matchedRec := len(wantIDs) == 0
		if !matchedRec {
			if _, ok := wantIDs[strings.ToUpper(strings.TrimSpace(rec.ID))]; ok {
				matchedRec = true
			} else {
				for _, alias := range rec.Aliases {
					if _, ok := wantIDs[strings.ToUpper(strings.TrimSpace(alias))]; ok {
						matchedRec = true
						break
					}
				}
			}
		}
		if !matchedRec {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(rec.Ecosystem), models.EcosystemThirdParty) {
			checkPkg.Ecosystem = models.EcosystemThirdParty
		}
		if matchedCF != nil {
			recRetained := false
			if _, ok := retainedIDs[strings.ToUpper(strings.TrimSpace(rec.ID))]; ok {
				recRetained = true
			} else {
				for _, alias := range rec.Aliases {
					if _, ok := retainedIDs[strings.ToUpper(strings.TrimSpace(alias))]; ok {
						recRetained = true
						break
					}
				}
			}
			if recRetained {
				continue
			}
		}
		if upper := strings.ToUpper(strings.TrimSpace(rec.ID)); upper != "" {
			disappearingIDs[upper] = struct{}{}
		}
	}
	for id := range wantIDs {
		if matchedCF != nil {
			if _, retained := retainedIDs[id]; retained {
				continue
			}
		}
		disappearingIDs[id] = struct{}{}
	}
	if len(disappearingIDs) == 0 {
		if matchedCF != nil {
			return ""
		}
		return "incomparable_advisory_sources"
	}
	if c.currentBundle == nil {
		return "incomparable_advisory_sources"
	}
	meta := c.currentBundleMeta()
	if meta.CoverageDigest != c.currDigest {
		return "incomparable_advisory_sources"
	}
	for id := range disappearingIDs {
		if (containerScoped || origPresent) && !c.currentBundle.AdvisoryAppliesToPackage(id, checkPkg) {
			return "incomparable_advisory_sources"
		}
		if len(sameTrackKernelReps) > 0 {
			for _, rep := range sameTrackKernelReps {
				if c.currentBundle.AdvisoryAppliesToPackage(id, rep) {
					continue
				}
				if !c.currentBundle.AdvisoryAppliesToPackage(id, checkPkg) ||
					!c.currentBundle.AdvisorySatisfiedByReplacements(id, checkPkg, []models.PackageInfo{rep}) {
					return "incomparable_advisory_sources"
				}
			}
		}
	}
	return ""
}

func baselineCVEBucket(pkg, ver, eco string) baselineCVEPkgBucketKey {
	return baselineCVEPkgBucketKey{strings.TrimSpace(pkg), canonicalBaselineRPMVersion(ver, eco)}
}

func baselineHostFindingArches(
	knownAdvByPkgVer map[baselineCVEPkgBucketKey][]models.ScanBaselineAdvisoryRecord,
	pkgByNV map[baselineCVEPkgBucketKey][]models.ScanBaselinePackage,
	f models.ScanBaselineFinding,
) map[string]struct{} {
	bk := baselineCVEBucket(f.Package, f.Version, f.Ecosystem)
	if len(f.CVEIDs) > 0 && len(knownAdvByPkgVer[bk]) > 0 {
		wantIDs := make(map[string]struct{}, len(f.CVEIDs))
		for _, id := range f.CVEIDs {
			if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
				wantIDs[upper] = struct{}{}
			}
		}
		advArches := make(map[string]struct{}, 2)
		for _, rec := range knownAdvByPkgVer[bk] {
			if strings.TrimSpace(rec.ContainerID) != "" || strings.TrimSpace(rec.ContainerName) != "" {
				continue
			}
			if !baselinePackageIdentityEqual(rec.Package, rec.Version, "", rec.Ecosystem, f.Package, f.Version, "", f.Ecosystem) {
				continue
			}
			matched := false
			if _, ok := wantIDs[strings.ToUpper(strings.TrimSpace(rec.ID))]; ok {
				matched = true
			} else {
				for _, alias := range rec.Aliases {
					if _, ok := wantIDs[strings.ToUpper(strings.TrimSpace(alias))]; ok {
						matched = true
						break
					}
				}
			}
			if matched {
				advArches[baselineNorm(rec.Arch)] = struct{}{}
			}
		}
		if len(advArches) > 0 {
			return advArches
		}
	}
	if arch := baselineNorm(f.Arch); arch != "" {
		return map[string]struct{}{arch: {}}
	}
	arches := make(map[string]struct{}, 2)
	for _, pkg := range pkgByNV[bk] {
		if baselinePackageIdentityEqual(pkg.Name, pkg.Version, "", pkg.Ecosystem, f.Package, f.Version, "", f.Ecosystem) {
			arches[baselineNorm(pkg.Arch)] = struct{}{}
		}
	}
	return arches
}

func baselineArchSetsOverlap(a, b map[string]struct{}) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for arch := range a {
		if _, ok := b[arch]; ok {
			return true
		}
	}
	return false
}

func (c *baselineClassificationContext) baseHostFindingArchesFor(f models.ScanBaselineFinding) map[string]struct{} {
	key := baselineFindingArchKey(f)
	if arches, ok := c.baseFindingArches[key]; ok {
		return arches
	}
	arches := baselineHostFindingArches(c.baseKnownAdvByPkgVer, c.baseHostPkgByNameVer, f)
	if c.baseFindingArches == nil {
		c.baseFindingArches = make(map[baselineFindingArchCacheKey]map[string]struct{})
	}
	c.baseFindingArches[key] = arches
	return arches
}

func (c *baselineClassificationContext) currHostFindingArchesFor(f models.ScanBaselineFinding) map[string]struct{} {
	key := baselineFindingArchKey(f)
	if arches, ok := c.currFindingArches[key]; ok {
		return arches
	}
	arches := baselineHostFindingArches(c.currKnownAdvByPkgVer, c.currHostPkgByNameVer, f)
	if c.currFindingArches == nil {
		c.currFindingArches = make(map[baselineFindingArchCacheKey]map[string]struct{})
	}
	c.currFindingArches[key] = arches
	return arches
}

func (c *baselineClassificationContext) baseFindingMatchesCurrFinding(baseF, currF models.ScanBaselineFinding) bool {
	if !baselineContainerScopeMatch(baseF.ContainerID, baseF.ContainerName, currF.ContainerID, currF.ContainerName) {
		return false
	}
	containerScoped := strings.TrimSpace(baseF.ContainerID) != "" || strings.TrimSpace(baseF.ContainerName) != "" ||
		strings.TrimSpace(currF.ContainerID) != "" || strings.TrimSpace(currF.ContainerName) != ""
	if containerScoped {
		return baselinePackageIdentityEqual(baseF.Package, baseF.Version, baseF.Arch, baseF.Ecosystem, currF.Package, currF.Version, currF.Arch, currF.Ecosystem)
	}
	if !baselinePackageIdentityEqual(baseF.Package, baseF.Version, "", baseF.Ecosystem, currF.Package, currF.Version, "", currF.Ecosystem) {
		return false
	}
	return baselineArchSetsOverlap(c.baseHostFindingArchesFor(baseF), c.currHostFindingArchesFor(currF))
}

func (c *baselineClassificationContext) samePackageFinding(baseF, currF models.ScanBaselineFinding) bool {
	return baseF.RuleID == currF.RuleID && c.baseFindingMatchesCurrFinding(baseF, currF)
}

func (c *baselineClassificationContext) recordMatchesCurrFindingWithArches(rec models.ScanBaselineAdvisoryRecord, currF models.ScanBaselineFinding, currArches map[string]struct{}) bool {
	if !baselineContainerScopeMatch(currF.ContainerID, currF.ContainerName, rec.ContainerID, rec.ContainerName) {
		return false
	}
	containerScoped := strings.TrimSpace(currF.ContainerID) != "" || strings.TrimSpace(currF.ContainerName) != ""
	if containerScoped {
		return baselinePackageIdentityEqual(currF.Package, currF.Version, currF.Arch, currF.Ecosystem, rec.Package, rec.Version, rec.Arch, rec.Ecosystem)
	}
	if !baselinePackageIdentityEqual(currF.Package, currF.Version, "", currF.Ecosystem, rec.Package, rec.Version, "", rec.Ecosystem) {
		return false
	}
	_, ok := currArches[baselineNorm(rec.Arch)]
	return ok
}

func (c *baselineClassificationContext) baseInventoryHasCVEPackage(f models.ScanBaselineFinding) bool {
	bk := baselineCVEBucket(f.Package, f.Version, f.Ecosystem)
	containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
	if !containerScoped {
		currArches := c.currHostFindingArchesFor(f)
		if len(currArches) == 0 {
			return false
		}
		for _, pkg := range c.baseHostPkgByNameVer[bk] {
			if !baselinePackageIdentityEqual(pkg.Name, pkg.Version, "", pkg.Ecosystem, f.Package, f.Version, "", f.Ecosystem) {
				continue
			}
			if _, ok := currArches[baselineNorm(pkg.Arch)]; ok {
				return true
			}
		}
		return false
	}
	for _, pkg := range c.baseContPkgByNameVer[bk] {
		if baselineContainerScopeMatch(f.ContainerID, f.ContainerName, pkg.ContainerID, pkg.ContainerName) &&
			baselinePackageIdentityEqual(pkg.Name, pkg.Version, pkg.Arch, pkg.Ecosystem, f.Package, f.Version, f.Arch, f.Ecosystem) {
			return true
		}
	}
	return false
}

func (c *baselineClassificationContext) knownAdvisoryArchSet(scan models.ScanBaseline, f models.ScanBaselineFinding, includeFindings bool) map[string]map[string]struct{} {
	byToken := make(map[string]map[string]struct{})
	addArch := func(id, arch string) {
		upper := strings.ToUpper(strings.TrimSpace(id))
		if upper == "" {
			return
		}
		set := byToken[upper]
		if set == nil {
			set = make(map[string]struct{}, 1)
			byToken[upper] = set
		}
		set[arch] = struct{}{}
	}
	bk := baselineCVEBucket(f.Package, f.Version, f.Ecosystem)
	containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
	records := scan.AdvisoryHistory.KnownAdvisories
	if scan.CreatedAt.Equal(c.base.CreatedAt) && c.baseKnownAdvByPkgVer != nil {
		records = c.baseKnownAdvByPkgVer[bk]
	} else if scan.CreatedAt.Equal(c.curr.CreatedAt) && c.currKnownAdvByPkgVer != nil {
		records = c.currKnownAdvByPkgVer[bk]
	}
	for _, rec := range records {
		if !baselineContainerScopeMatch(f.ContainerID, f.ContainerName, rec.ContainerID, rec.ContainerName) {
			continue
		}
		if containerScoped {
			if !baselinePackageIdentityEqual(f.Package, f.Version, f.Arch, f.Ecosystem, rec.Package, rec.Version, rec.Arch, rec.Ecosystem) {
				continue
			}
		} else if !baselinePackageIdentityEqual(f.Package, f.Version, "", f.Ecosystem, rec.Package, rec.Version, "", rec.Ecosystem) {
			continue
		}
		arch := baselineNorm(rec.Arch)
		addArch(rec.ID, arch)
		for _, alias := range rec.Aliases {
			addArch(alias, arch)
		}
	}
	if includeFindings {
		findings := scan.Findings
		if scan.CreatedAt.Equal(c.base.CreatedAt) && c.baseAllCVEByPkgVer != nil {
			findings = c.baseAllCVEByPkgVer[bk]
		}
		for _, g := range findings {
			if !isBaselineCVEFinding(g) || !c.baseFindingMatchesCurrFinding(g, f) {
				continue
			}
			var fallbackArches map[string]struct{}
			for _, id := range g.CVEIDs {
				upper := strings.ToUpper(strings.TrimSpace(id))
				if upper == "" || len(byToken[upper]) > 0 {
					continue
				}
				if containerScoped {
					addArch(upper, baselineNorm(g.Arch))
					continue
				}
				if fallbackArches == nil {
					fallbackArches = c.baseHostFindingArchesFor(g)
				}
				for arch := range fallbackArches {
					addArch(upper, arch)
				}
			}
		}
	}
	return byToken
}

type baselineAdvisoryComponent struct {
	tokens   map[string]struct{}
	arches   map[string]struct{}
	known    bool
	knownSet bool
	inBundle bool
	bundleOk bool
}

func (c *baselineClassificationContext) advisoryComponentsForFinding(f models.ScanBaselineFinding) map[string]*baselineAdvisoryComponent {
	bk := baselineCVEBucket(f.Package, f.Version, f.Ecosystem)
	records := c.curr.AdvisoryHistory.KnownAdvisories
	if c.currKnownAdvByPkgVer != nil {
		records = c.currKnownAdvByPkgVer[bk]
	}
	var currArches map[string]struct{}
	if strings.TrimSpace(f.ContainerID) == "" && strings.TrimSpace(f.ContainerName) == "" {
		currArches = c.currHostFindingArchesFor(f)
	}
	byToken := make(map[string]*baselineAdvisoryComponent, len(records)*2)
	for _, rec := range records {
		if !c.recordMatchesCurrFindingWithArches(rec, f, currArches) {
			continue
		}
		toks := make([]string, 0, 1+len(rec.Aliases))
		if id := strings.ToUpper(strings.TrimSpace(rec.ID)); id != "" {
			toks = append(toks, id)
		}
		for _, alias := range rec.Aliases {
			if a := strings.ToUpper(strings.TrimSpace(alias)); a != "" {
				toks = append(toks, a)
			}
		}
		if len(toks) == 0 {
			continue
		}
		var comp *baselineAdvisoryComponent
		for _, t := range toks {
			if existing := byToken[t]; existing != nil {
				if comp == nil {
					comp = existing
				} else if existing != comp {
					if len(existing.tokens) > len(comp.tokens) {
						comp, existing = existing, comp
					}
					for et := range existing.tokens {
						comp.tokens[et] = struct{}{}
						byToken[et] = comp
					}
					for ea := range existing.arches {
						if comp.arches == nil {
							comp.arches = make(map[string]struct{}, len(existing.arches))
						}
						comp.arches[ea] = struct{}{}
					}
				}
			}
		}
		if comp == nil {
			comp = &baselineAdvisoryComponent{tokens: make(map[string]struct{}, len(toks))}
		}
		if comp.arches == nil {
			comp.arches = make(map[string]struct{}, 1)
		}
		comp.arches[baselineNorm(rec.Arch)] = struct{}{}
		for _, t := range toks {
			comp.tokens[t] = struct{}{}
			byToken[t] = comp
		}
	}
	return byToken
}

func (c *baselineClassificationContext) baseInventoryHasComponentArch(f models.ScanBaselineFinding, comp *baselineAdvisoryComponent) bool {
	containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
	if containerScoped || comp == nil || len(comp.arches) == 0 {
		return c.baseInventoryHasCVEPackage(f)
	}
	bk := baselineCVEBucket(f.Package, f.Version, f.Ecosystem)
	for _, pkg := range c.baseHostPkgByNameVer[bk] {
		if !baselinePackageIdentityEqual(pkg.Name, pkg.Version, "", pkg.Ecosystem, f.Package, f.Version, "", f.Ecosystem) {
			continue
		}
		if _, ok := comp.arches[baselineNorm(pkg.Arch)]; ok {
			return true
		}
	}
	return false
}

func componentKnownInBase(comp *baselineAdvisoryComponent, upper string, baseKnown map[string]map[string]struct{}, containerScoped bool) bool {
	if comp == nil {
		return len(baseKnown[upper]) > 0
	}
	if !comp.knownSet {
		comp.knownSet = true
		for tok := range comp.tokens {
			baseArches := baseKnown[tok]
			if len(baseArches) == 0 {
				continue
			}
			if containerScoped || len(comp.arches) == 0 || baselineArchSetsOverlap(comp.arches, baseArches) {
				comp.known = true
				break
			}
		}
	}
	return comp.known
}

func componentInCorpus(comp *baselineAdvisoryComponent, upper string, corpus map[string]struct{}) bool {
	if _, ok := corpus[upper]; ok {
		return true
	}
	if comp == nil {
		return false
	}
	if !comp.bundleOk {
		comp.bundleOk = true
		for tok := range comp.tokens {
			if _, ok := corpus[tok]; ok {
				comp.inBundle = true
				break
			}
		}
	}
	return comp.inBundle
}

func (c *baselineClassificationContext) newAdvisoriesForFinding(f models.ScanBaselineFinding, baseKnown map[string]map[string]struct{}, comps map[string]*baselineAdvisoryComponent) []string {
	containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
	seen := make(map[string]struct{})
	for _, id := range f.CVEIDs {
		upper := strings.ToUpper(strings.TrimSpace(id))
		if upper == "" {
			continue
		}
		if componentKnownInBase(comps[upper], upper, baseKnown, containerScoped) {
			continue
		}
		seen[upper] = struct{}{}
	}
	return sortedKeys(seen)
}

func (c *baselineClassificationContext) baselineBundleCorpus() (map[string]struct{}, string) {
	if c.bundleCorpusLoaded {
		return c.bundleCorpus, c.bundleCorpusReason
	}
	c.bundleCorpusLoaded = true
	if c.baseOffline != nil && len(c.baseOffline.BundleAdvisoryIDs) > 0 {
		corpus := make(map[string]struct{}, len(c.baseOffline.BundleAdvisoryIDs))
		for _, id := range c.baseOffline.BundleAdvisoryIDs {
			if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
				corpus[upper] = struct{}{}
			}
		}
		c.bundleCorpus = corpus
		return corpus, ""
	}
	if c.currDigest == c.baseDigest {
		if c.currentBundle == nil {
			c.bundleCorpusReason = "incomparable_advisory_sources"
			return nil, c.bundleCorpusReason
		}
		meta := c.currentBundleMeta()
		if meta.CoverageDigest != c.currDigest || len(meta.ExpandedIDs) == 0 {
			c.bundleCorpusReason = "incomparable_advisory_sources"
			return nil, c.bundleCorpusReason
		}
		corpus := make(map[string]struct{}, len(meta.ExpandedIDs))
		for _, id := range meta.ExpandedIDs {
			corpus[id] = struct{}{}
		}
		c.bundleCorpus = corpus
		return corpus, ""
	}
	c.bundleCorpusReason = "incomparable_advisory_sources"
	return nil, c.bundleCorpusReason
}

func (c *baselineClassificationContext) checkBundleNewAdvisories(newIDs []string, comps map[string]*baselineAdvisoryComponent) string {
	if !c.hasOffline {
		return ""
	}
	if c.offlineOnly && c.currDigest == c.baseDigest {
		return "incomparable_advisory_sources"
	}
	corpus, reason := c.baselineBundleCorpus()
	if reason != "" {
		return reason
	}
	for _, id := range newIDs {
		upper := strings.ToUpper(strings.TrimSpace(id))
		if componentInCorpus(comps[upper], upper, corpus) {
			return "advisory_range_amended_in_bundle"
		}
	}
	return ""
}

func isRestrictiveDefaultInbound(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "deny", "drop", "reject":
		return true
	}
	return false
}

func isPermissiveDefaultInbound(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "allow", "accept":
		return true
	}
	return false
}

func (c *baselineClassificationContext) firewallDeteriorated(includeDefaultAllow bool) bool {
	baseFW, currFW := c.base.Inventory.Firewall, c.curr.Inventory.Firewall
	if baseFW == nil || !baseFW.Active || currFW == nil {
		return false
	}
	if !currFW.Active {
		return true
	}
	return includeDefaultAllow && isRestrictiveDefaultInbound(baseFW.DefaultInbound) && isPermissiveDefaultInbound(currFW.DefaultInbound)
}

func (c *baselineClassificationContext) toxicServiceDeteriorated(f models.ScanBaselineFinding) bool {
	bk := baselineCVEBucket(f.Package, f.Version, f.Ecosystem)
	for _, g := range c.baseCVEByPkgVer[bk] {
		if g.RuleID != analyzer.RuleCVEPackage || !c.baseFindingMatchesCurrFinding(g, f) {
			continue
		}
		if g.Exposed != nil && !*g.Exposed {
			return true
		}
	}
	baseFW, currFW := c.base.Inventory.Firewall, c.curr.Inventory.Firewall
	return baseFW != nil && baseFW.Active && currFW != nil && !currFW.Active
}

func (c *baselineClassificationContext) classifyCVE(f models.ScanBaselineFinding) (string, []string, string) {
	if strings.TrimSpace(f.Version) == "" {
		return "", nil, "ambiguous_inventory_match"
	}
	if !c.baseInventoryHasCVEPackage(f) {
		return models.BaselineCategoryNewInventory, nil, ""
	}
	baseKnown := c.knownAdvisoryArchSet(c.base, f, true)
	comps := c.advisoryComponentsForFinding(f)
	newIDs := c.newAdvisoriesForFinding(f, baseKnown, comps)
	if len(newIDs) > 0 {
		var pubIDs []string
		for _, id := range newIDs {
			upper := strings.ToUpper(strings.TrimSpace(id))
			if c.baseInventoryHasComponentArch(f, comps[upper]) {
				pubIDs = append(pubIDs, id)
			}
		}
		if len(pubIDs) > 0 {
			if reason := c.checkBundleNewAdvisories(pubIDs, comps); reason != "" {
				return "", nil, reason
			}
			return models.BaselineCategoryNewAdvisory, pubIDs, ""
		}
		return models.BaselineCategoryNewInventory, nil, ""
	}
	existedFP := c.samePackageFindingPresent(c.baseFindingsByFP[f.Fingerprint], f)
	if f.RuleID == analyzer.RuleToxicPublicService {
		if !existedFP {
			if f.Port > 0 && !baselineInventoryHasPort(c.base.Inventory, f.Protocol, f.Port) {
				return models.BaselineCategoryNewInventory, nil, ""
			}
			if c.toxicServiceDeteriorated(f) {
				return models.BaselineCategoryGenuineRegression, nil, ""
			}
			return "", nil, "unprovable_regression_cause"
		}
	}
	if existedFP {
		return models.BaselineCategoryUnchanged, nil, ""
	}
	containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
	for _, id := range f.CVEIDs {
		upper := strings.ToUpper(strings.TrimSpace(id))
		if upper == "" {
			continue
		}
		if !componentKnownInBase(comps[upper], upper, baseKnown, containerScoped) {
			return "", nil, "unprovable_regression_cause"
		}
	}
	return models.BaselineCategoryUnchanged, nil, ""
}

func findBaselineContainer(containers []models.ScanBaselineContainer, id, name string) (models.ScanBaselineContainer, bool) {
	id, name = strings.TrimSpace(id), strings.TrimSpace(name)
	if id != "" {
		for _, c := range containers {
			if strings.TrimSpace(c.ID) != "" && strings.EqualFold(strings.TrimSpace(c.ID), id) {
				return c, true
			}
		}
	}
	if name != "" {
		for _, c := range containers {
			if strings.TrimSpace(c.Name) != "" && strings.EqualFold(strings.TrimSpace(c.Name), name) {
				return c, true
			}
		}
	}
	return models.ScanBaselineContainer{}, false
}

func baselineFindingMatchesSingleContainer(f models.ScanBaselineFinding, c models.ScanBaselineContainer) bool {
	matched, mismatch := false, false
	if id := strings.TrimSpace(f.ContainerID); id != "" && strings.TrimSpace(c.ID) != "" {
		if strings.EqualFold(id, strings.TrimSpace(c.ID)) {
			matched = true
		} else {
			mismatch = true
		}
	}
	if name := strings.TrimSpace(f.ContainerName); name != "" && strings.TrimSpace(c.Name) != "" {
		if strings.EqualFold(name, strings.TrimSpace(c.Name)) {
			matched = true
		} else {
			mismatch = true
		}
	}
	return matched && !mismatch
}

func baselinePortOwnedByContainer(p models.ScanBaselinePort, c models.ScanBaselineContainer) bool {
	portID, portName := strings.TrimSpace(p.ContainerID), strings.TrimSpace(p.ContainerName)
	cID, cName := strings.TrimSpace(c.ID), strings.TrimSpace(c.Name)
	matched := false
	if portID != "" && cID != "" {
		if !strings.EqualFold(portID, cID) {
			return false
		}
		matched = true
	}
	if portName != "" && cName != "" {
		if !strings.EqualFold(portName, cName) {
			return false
		}
		matched = true
	}
	return matched
}

func baselineContainerOwnsPort(scan models.ScanBaseline, c models.ScanBaselineContainer, protocol string, port int) bool {
	for _, p := range scan.Inventory.Ports {
		if p.Port == port && baselineProtocolMatches(p.Protocol, protocol) && baselinePortOwnedByContainer(p, c) {
			return true
		}
	}
	return false
}

func (c *baselineClassificationContext) classifyContainer(f models.ScanBaselineFinding) (string, []string, string) {
	baseC, baseOK := findBaselineContainer(c.base.Inventory.Containers, f.ContainerID, f.ContainerName)
	currC, currOK := findBaselineContainer(c.curr.Inventory.Containers, f.ContainerID, f.ContainerName)
	if !baseOK {
		return models.BaselineCategoryNewInventory, nil, ""
	}
	if !currOK {
		return "", nil, "malformed_baseline"
	}
	if strings.TrimSpace(baseC.ID) != "" && strings.TrimSpace(currC.ID) != "" &&
		!strings.EqualFold(strings.TrimSpace(baseC.ID), strings.TrimSpace(currC.ID)) {
		return models.BaselineCategoryNewInventory, nil, ""
	}
	if f.RuleID == analyzer.RuleToxicPublicDocker {
		if !baselineContainerOwnsPort(c.base, baseC, f.Protocol, f.Port) {
			return models.BaselineCategoryNewInventory, nil, ""
		}
		if len(c.baseFindingsByFP[f.Fingerprint]) > 0 {
			return models.BaselineCategoryUnchanged, nil, ""
		}
		for _, g := range c.base.Findings {
			if g.RuleID == analyzer.RuleToxicPublicDocker && baselineFindingMatchesSingleContainer(g, baseC) {
				return models.BaselineCategoryUnchanged, nil, ""
			}
		}
		deteriorated := (!baseC.Privileged && currC.Privileged) || (!baseC.DockerSock && currC.DockerSock) || (!baseC.RunningAsRoot && currC.RunningAsRoot)
		if deteriorated || c.firewallDeteriorated(true) {
			return models.BaselineCategoryGenuineRegression, nil, ""
		}
		return "", nil, "unprovable_regression_cause"
	}
	if len(c.baseFindingsByFP[f.Fingerprint]) > 0 {
		return models.BaselineCategoryUnchanged, nil, ""
	}
	var deteriorated bool
	switch f.RuleID {
	case analyzer.RuleDockerPrivileged:
		deteriorated = !baseC.Privileged && currC.Privileged
	case analyzer.RuleDockerSockMount:
		deteriorated = !baseC.DockerSock && currC.DockerSock
	case analyzer.RuleDockerRootUser:
		deteriorated = !baseC.RunningAsRoot && currC.RunningAsRoot
	case analyzer.RuleDockerHostNamespace:
		deteriorated = (!baseC.HostNetwork && currC.HostNetwork) || (!baseC.HostPID && currC.HostPID) || (!baseC.HostIPC && currC.HostIPC)
	}
	if deteriorated {
		return models.BaselineCategoryGenuineRegression, nil, ""
	}
	return "", nil, "unprovable_regression_cause"
}

func baselineHasFindingOnPort(scan models.ScanBaseline, f models.ScanBaselineFinding, rules ...string) bool {
	for _, g := range scan.Findings {
		if g.Port != f.Port || !baselineProtocolMatches(g.Protocol, f.Protocol) {
			continue
		}
		for _, rule := range rules {
			if g.RuleID == rule {
				return true
			}
		}
	}
	return false
}

func (c *baselineClassificationContext) classifyExposure(f models.ScanBaselineFinding) (string, []string, string) {
	if len(c.baseFindingsByFP[f.Fingerprint]) > 0 {
		return models.BaselineCategoryUnchanged, nil, ""
	}
	if !baselineInventoryHasPort(c.base.Inventory, f.Protocol, f.Port) {
		return models.BaselineCategoryNewInventory, nil, ""
	}
	switch f.RuleID {
	case analyzer.RuleExposureFirewalled:
		if baselineHasFindingOnPort(c.base, f, analyzer.RuleExposureSensitive, analyzer.RuleExposurePublicPort) {
			return models.BaselineCategoryUnchanged, nil, ""
		}
		return "", nil, "unprovable_regression_cause"
	case analyzer.RuleExposureSensitive, analyzer.RuleExposurePublicPort:
		if baselineHasFindingOnPort(c.base, f, analyzer.RuleExposureFirewalled) || c.firewallDeteriorated(true) {
			return models.BaselineCategoryGenuineRegression, nil, ""
		}
		return "", nil, "unprovable_regression_cause"
	}
	return "", nil, "unprovable_regression_cause"
}

func (c *baselineClassificationContext) classifyTLS(f models.ScanBaselineFinding) (string, []string, string) {
	if f.Port > 0 {
		if !baselineInventoryHasPort(c.base.Inventory, f.Protocol, f.Port) {
			return models.BaselineCategoryNewInventory, nil, ""
		}
		return models.BaselineCategoryGenuineRegression, nil, ""
	}
	if target := strings.TrimSpace(f.Target); target != "" {
		for _, existing := range c.base.Inventory.TLSTargets {
			if strings.TrimSpace(existing) == target {
				return models.BaselineCategoryGenuineRegression, nil, ""
			}
		}
		return models.BaselineCategoryNewInventory, nil, ""
	}
	return models.BaselineCategoryGenuineRegression, nil, ""
}

func (c *baselineClassificationContext) classify(f models.ScanBaselineFinding) (string, []string, string) {
	existed := false
	if isBaselineCVEFinding(f) {
		if f.RuleID == analyzer.RuleToxicPublicService {
			if prevs := c.baseFindingsByFP[f.Fingerprint]; len(prevs) > 0 {
				if c.samePackageFindingPresent(prevs, f) || !c.baseInventoryHasCVEPackage(f) {
					existed = true
				}
			}
		} else {
			bk := baselineCVEBucket(f.Package, f.Version, f.Ecosystem)
			if c.samePackageFindingPresent(c.baseAllCVEByPkgVer[bk], f) {
				existed = true
			} else if len(c.baseFindingsByFP[f.Fingerprint]) > 0 && !c.baseInventoryHasCVEPackage(f) {
				existed = true
			}
		}
	} else {
		existed = len(c.baseFindingsByFP[f.Fingerprint]) > 0
	}
	if !existed {
		for _, collector := range baselineFindingRequiredCollectors(f) {
			if _, ok := c.improvedSet[collector]; ok {
				return models.BaselineCategoryCoverageImprovement, nil, ""
			}
		}
	}
	if isBaselineCVEFinding(f) {
		return c.classifyCVE(f)
	}
	if f.Category == models.CategoryDocker || f.RuleID == analyzer.RuleToxicPublicDocker {
		return c.classifyContainer(f)
	}
	if f.Category == models.CategoryExposure &&
		f.RuleID != analyzer.RuleServiceNeedsRestart &&
		f.RuleID != analyzer.RuleKernelRebootRequired {
		return c.classifyExposure(f)
	}
	if len(c.baseFindingsByFP[f.Fingerprint]) > 0 {
		return models.BaselineCategoryUnchanged, nil, ""
	}
	if f.Category == models.CategoryTLS {
		return c.classifyTLS(f)
	}
	return models.BaselineCategoryGenuineRegression, nil, ""
}

type sortableFindingDelta struct {
	delta               models.ScanBaselineFindingDelta
	catRank             int
	pkg, ver, arch, eco string
	cid, cname          string
	target              string
	port                int
}

func (c *baselineClassificationContext) samePackageFindingPresent(findings []models.ScanBaselineFinding, target models.ScanBaselineFinding) bool {
	for _, f := range findings {
		if c.samePackageFinding(f, target) {
			return true
		}
	}
	return false
}

func baselineCategoryRank(category string) (int, bool) {
	switch category {
	case models.BaselineCategoryGenuineRegression:
		return 0, true
	case models.BaselineCategoryNewAdvisory:
		return 1, true
	case models.BaselineCategoryNewInventory:
		return 2, true
	case models.BaselineCategoryCoverageImprovement:
		return 3, true
	}
	return 0, false
}

func compareScanBaseline(base, curr models.ScanBaseline, currentBundle *analyzer.OfflineBundle) models.ScanBaselineComparison {
	return compareScanBaselineWithBuildIssue(base, curr, currentBundle, "")
}

func compareScanBaselineWithBuildIssue(base, curr models.ScanBaseline, currentBundle *analyzer.OfflineBundle, buildIssue string) models.ScanBaselineComparison {
	comparison := models.ScanBaselineComparison{History: models.BaselineHistoryUnknown}
	if !base.CreatedAt.IsZero() {
		t := base.CreatedAt
		comparison.BaselineCreatedAt = &t
	}
	fail := func(reason string) models.ScanBaselineComparison {
		comparison.History = models.BaselineHistoryUnknown
		comparison.HistoryReason = reason
		comparison.Counts = models.ScanBaselineCategoryCounts{}
		comparison.NewFindings = nil
		comparison.ImprovedCollectors = nil
		return comparison
	}
	if base.SchemaVersion != models.ScanBaselineSchemaVersion || curr.SchemaVersion != models.ScanBaselineSchemaVersion {
		return fail("legacy_or_unsupported_schema")
	}
	if buildIssue != "" {
		return fail(buildIssue)
	}
	if base.CreatedAt.IsZero() || curr.CreatedAt.IsZero() {
		return fail("malformed_baseline")
	}
	if curr.CreatedAt.Before(base.CreatedAt) {
		return fail("baseline_newer_than_current")
	}
	if err := validateScanBaselineStructure(base); err != nil {
		return fail(baselineFailureReason(err))
	}
	if err := validateScanBaselineStructure(curr); err != nil {
		return fail(baselineFailureReason(err))
	}
	if !baselineIdentitySourceVerified(base.Host) || !baselineIdentitySourceVerified(curr.Host) {
		return fail("host_identity_unverified")
	}
	if base.Host.HostFingerprint != computeHostFingerprint(base.Host) ||
		curr.Host.HostFingerprint != computeHostFingerprint(curr.Host) ||
		!baselineHostBindingsEqual(base.Host, curr.Host) {
		return fail("host_mismatch")
	}
	if strings.TrimSpace(base.AdvisoryHistory.PolicyFingerprint) == "" ||
		strings.TrimSpace(curr.AdvisoryHistory.PolicyFingerprint) == "" ||
		strings.TrimSpace(base.AdvisoryHistory.PolicyFingerprint) != strings.TrimSpace(curr.AdvisoryHistory.PolicyFingerprint) {
		return fail("policy_mismatch")
	}
	improved, err := validateCollectorCoveragePair(base, curr)
	if err != nil {
		return fail(baselineFailureReason(err))
	}
	if err := validateAdvisoryCompleteness(base); err != nil {
		return fail(baselineFailureReason(err))
	}
	if err := validateAdvisoryCompleteness(curr); err != nil {
		return fail(baselineFailureReason(err))
	}
	baseSourceNames, err := baselineAdvisorySourceNames(base.AdvisoryHistory)
	if err != nil {
		return fail(baselineFailureReason(err))
	}
	currSourceNames, err := baselineAdvisorySourceNames(curr.AdvisoryHistory)
	if err != nil {
		return fail(baselineFailureReason(err))
	}
	if !slices.Equal(baseSourceNames, currSourceNames) {
		return fail("incomparable_advisory_sources")
	}
	baseOfflineSrc, baseHasOffline := baselineOfflineSource(base.AdvisoryHistory)
	currOfflineSrc, currHasOffline := baselineOfflineSource(curr.AdvisoryHistory)
	if baseHasOffline != currHasOffline {
		return fail("incomparable_advisory_sources")
	}
	if baseHasOffline {
		if err := validateBaselineBundleComparability(base, curr); err != nil {
			return fail(baselineFailureReason(err))
		}
	}
	baseFindingsByFP := make(map[string][]models.ScanBaselineFinding, len(base.Findings))
	baseCVEByPkgVer := make(map[baselineCVEPkgBucketKey][]models.ScanBaselineFinding)
	baseAllCVEByPkgVer := make(map[baselineCVEPkgBucketKey][]models.ScanBaselineFinding)
	for _, f := range base.Findings {
		baseFindingsByFP[f.Fingerprint] = append(baseFindingsByFP[f.Fingerprint], f)
		if isBaselineCVEFinding(f) {
			bk := baselineCVEBucket(f.Package, f.Version, f.Ecosystem)
			baseAllCVEByPkgVer[bk] = append(baseAllCVEByPkgVer[bk], f)
			if f.RuleID == analyzer.RuleCVEPackage {
				baseCVEByPkgVer[bk] = append(baseCVEByPkgVer[bk], f)
			}
		}
	}
	baseHostPkgByNameVer := make(map[baselineCVEPkgBucketKey][]models.ScanBaselinePackage, len(base.Inventory.Packages))
	for _, pkg := range base.Inventory.Packages {
		bk := baselineCVEBucket(pkg.Name, pkg.Version, pkg.Ecosystem)
		baseHostPkgByNameVer[bk] = append(baseHostPkgByNameVer[bk], pkg)
	}
	currHostPkgByNameVer := make(map[baselineCVEPkgBucketKey][]models.ScanBaselinePackage, len(curr.Inventory.Packages))
	currHostPkgByName := make(map[string][]models.ScanBaselinePackage, len(curr.Inventory.Packages))
	for _, pkg := range curr.Inventory.Packages {
		bk := baselineCVEBucket(pkg.Name, pkg.Version, pkg.Ecosystem)
		currHostPkgByNameVer[bk] = append(currHostPkgByNameVer[bk], pkg)
		if name := strings.TrimSpace(pkg.Name); name != "" {
			currHostPkgByName[name] = append(currHostPkgByName[name], pkg)
		}
	}
	baseContPkgByNameVer := make(map[baselineCVEPkgBucketKey][]models.ScanBaselineContainerPackage, len(base.Inventory.ContainerPackages))
	for _, pkg := range base.Inventory.ContainerPackages {
		bk := baselineCVEBucket(pkg.Name, pkg.Version, pkg.Ecosystem)
		baseContPkgByNameVer[bk] = append(baseContPkgByNameVer[bk], pkg)
	}
	baseKnownAdvByPkgVer := make(map[baselineCVEPkgBucketKey][]models.ScanBaselineAdvisoryRecord, len(base.AdvisoryHistory.KnownAdvisories))
	for _, rec := range base.AdvisoryHistory.KnownAdvisories {
		bk := baselineCVEBucket(rec.Package, rec.Version, rec.Ecosystem)
		baseKnownAdvByPkgVer[bk] = append(baseKnownAdvByPkgVer[bk], rec)
	}
	currKnownAdvByPkgVer := make(map[baselineCVEPkgBucketKey][]models.ScanBaselineAdvisoryRecord, len(curr.AdvisoryHistory.KnownAdvisories))
	for _, rec := range curr.AdvisoryHistory.KnownAdvisories {
		bk := baselineCVEBucket(rec.Package, rec.Version, rec.Ecosystem)
		currKnownAdvByPkgVer[bk] = append(currKnownAdvByPkgVer[bk], rec)
	}
	improvedSet := make(map[string]struct{}, len(improved))
	for _, name := range improved {
		improvedSet[name] = struct{}{}
	}
	ctx := &baselineClassificationContext{
		base: base, curr: curr, baseFindingsByFP: baseFindingsByFP,
		baseCVEByPkgVer: baseCVEByPkgVer, baseAllCVEByPkgVer: baseAllCVEByPkgVer,
		baseHostPkgByNameVer: baseHostPkgByNameVer, currHostPkgByNameVer: currHostPkgByNameVer, currHostPkgByName: currHostPkgByName, baseContPkgByNameVer: baseContPkgByNameVer,
		baseKnownAdvByPkgVer: baseKnownAdvByPkgVer, currKnownAdvByPkgVer: currKnownAdvByPkgVer,
		improvedSet: improvedSet,
		hasOffline:  baseHasOffline, currentBundle: currentBundle,
		offlineOnly: len(baseSourceNames) == 1 && baseSourceNames[0] == "offline_bundle",
	}
	if baseHasOffline {
		ctx.baseOffline = &baseOfflineSrc
		ctx.baseDigest = strings.TrimSpace(baseOfflineSrc.BundleCoverageDigest)
		ctx.currDigest = strings.TrimSpace(currOfflineSrc.BundleCoverageDigest)
	}
	counts := models.ScanBaselineCategoryCounts{}
	matchedBase := make([]bool, len(base.Findings))
	matchedCurr := make([]bool, len(curr.Findings))
	matchedCurrIdxByBase := make([]int, len(base.Findings))
	for i := range matchedCurrIdxByBase {
		matchedCurrIdxByBase[i] = -1
	}
	matchBipartiteGroup := func(left, right []int, compat func(bi, cj int) bool, preferSameFP bool) {
		if len(left) == 0 || len(right) == 0 {
			return
		}
		if len(left) == 1 && len(right) == 1 {
			if compat(left[0], right[0]) {
				matchedBase[left[0]] = true
				matchedCurr[right[0]] = true
				matchedCurrIdxByBase[left[0]] = right[0]
			}
			return
		}
		adj := make([][]int, len(left))
		var sameFPAdj [][]int
		if preferSameFP {
			sameFPAdj = make([][]int, len(left))
		}
		for u, bi := range left {
			var cross []int
			for v, cj := range right {
				if !compat(bi, cj) {
					continue
				}
				if preferSameFP && base.Findings[bi].Fingerprint == curr.Findings[cj].Fingerprint {
					sameFPAdj[u] = append(sameFPAdj[u], v)
					adj[u] = append(adj[u], v)
				} else if preferSameFP {
					cross = append(cross, v)
				} else {
					adj[u] = append(adj[u], v)
				}
			}
			if len(cross) > 0 {
				adj[u] = append(adj[u], cross...)
			}
		}
		matchR := make([]int, len(right))
		for v := range matchR {
			matchR[v] = -1
		}
		runAugment := func(graph [][]int, u int, seen []bool) bool {
			var dfs func(int) bool
			dfs = func(cur int) bool {
				for _, v := range graph[cur] {
					if seen[v] {
						continue
					}
					seen[v] = true
					if matchR[v] == -1 || dfs(matchR[v]) {
						matchR[v] = cur
						return true
					}
				}
				return false
			}
			return dfs(u)
		}
		matchedL := make([]bool, len(left))
		if preferSameFP {
			for u := range left {
				if len(sameFPAdj[u]) == 0 {
					continue
				}
				seen := make([]bool, len(right))
				if runAugment(sameFPAdj, u, seen) {
					matchedL[u] = true
				}
			}
		}
		for u := range left {
			if matchedL[u] || len(adj[u]) == 0 {
				continue
			}
			seen := make([]bool, len(right))
			if runAugment(adj, u, seen) {
				matchedL[u] = true
			}
		}
		for v, u := range matchR {
			if u >= 0 {
				matchedBase[left[u]] = true
				matchedCurr[right[v]] = true
				matchedCurrIdxByBase[left[u]] = right[v]
			}
		}
	}
	baseByFP := make(map[string][]int, len(base.Findings))
	var baseFPOrder []string
	baseCVEBuckets := make(map[baselineCVEPkgBucketKey][]int)
	var baseBucketOrder []baselineCVEPkgBucketKey
	for i, bf := range base.Findings {
		if isBaselineCVEFinding(bf) && bf.RuleID != analyzer.RuleToxicPublicService {
			bk := baselineCVEBucket(bf.Package, bf.Version, bf.Ecosystem)
			if _, exists := baseCVEBuckets[bk]; !exists {
				baseBucketOrder = append(baseBucketOrder, bk)
			}
			baseCVEBuckets[bk] = append(baseCVEBuckets[bk], i)
			continue
		}
		if _, exists := baseByFP[bf.Fingerprint]; !exists {
			baseFPOrder = append(baseFPOrder, bf.Fingerprint)
		}
		baseByFP[bf.Fingerprint] = append(baseByFP[bf.Fingerprint], i)
	}
	currByFP := make(map[string][]int, len(curr.Findings))
	currCVEBuckets := make(map[baselineCVEPkgBucketKey][]int)
	for j, cf := range curr.Findings {
		if isBaselineCVEFinding(cf) && cf.RuleID != analyzer.RuleToxicPublicService {
			bk := baselineCVEBucket(cf.Package, cf.Version, cf.Ecosystem)
			currCVEBuckets[bk] = append(currCVEBuckets[bk], j)
			continue
		}
		currByFP[cf.Fingerprint] = append(currByFP[cf.Fingerprint], j)
	}
	for _, fp := range baseFPOrder {
		matchBipartiteGroup(baseByFP[fp], currByFP[fp], func(bi, cj int) bool {
			bf, cf := base.Findings[bi], curr.Findings[cj]
			if isBaselineCVEFinding(bf) || isBaselineCVEFinding(cf) {
				return ctx.samePackageFinding(bf, cf)
			}
			return true
		}, false)
	}
	for _, bk := range baseBucketOrder {
		matchBipartiteGroup(baseCVEBuckets[bk], currCVEBuckets[bk], func(bi, cj int) bool {
			return ctx.samePackageFinding(base.Findings[bi], curr.Findings[cj])
		}, true)
	}
	for i := range base.Findings {
		bf := base.Findings[i]
		if ctx.hasOffline && isBaselineCVEFinding(bf) {
			var matchedCF *models.ScanBaselineFinding
			missingCVE := false
			if matchedBase[i] && matchedCurrIdxByBase[i] >= 0 {
				cf := curr.Findings[matchedCurrIdxByBase[i]]
				matchedCF = &cf
				currIDs := make(map[string]struct{}, len(cf.CVEIDs))
				for _, id := range cf.CVEIDs {
					if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
						currIDs[upper] = struct{}{}
					}
				}
				for _, id := range bf.CVEIDs {
					if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
						if _, ok := currIDs[upper]; !ok {
							missingCVE = true
							break
						}
					}
				}
			}
			if ctx.baseDigest != ctx.currDigest || !matchedBase[i] || missingCVE {
				if reason := ctx.checkDisappearingBundleFinding(bf, matchedCF); reason != "" {
					return fail(reason)
				}
			}
		}
		if !matchedBase[i] {
			counts.Resolved++
		}
	}
	unsorted := make([]sortableFindingDelta, 0)
	for _, f := range curr.Findings {
		category, cveIDs, reason := ctx.classify(f)
		if reason != "" {
			return fail(reason)
		}
		switch category {
		case models.BaselineCategoryNewInventory:
			counts.NewlyObservedInventory++
		case models.BaselineCategoryNewAdvisory:
			counts.NewlyPublishedAdvisories++
		case models.BaselineCategoryCoverageImprovement:
			counts.CollectorCoverageImprovements++
		case models.BaselineCategoryGenuineRegression:
			counts.GenuineRegressions++
		case models.BaselineCategoryUnchanged:
			counts.Unchanged++
		}
		rank, include := baselineCategoryRank(category)
		if !include {
			continue
		}
		ids := append([]string(nil), f.CVEIDs...)
		if category == models.BaselineCategoryNewAdvisory {
			ids = append([]string(nil), cveIDs...)
		}
		delta := models.ScanBaselineFindingDelta{
			Category: category, Fingerprint: f.Fingerprint, RuleID: f.RuleID,
			Severity: f.Severity, Title: f.Title, CVEIDs: ids,
		}
		unsorted = append(unsorted, sortableFindingDelta{
			delta: delta, catRank: rank, pkg: f.Package, ver: f.Version, arch: f.Arch, eco: f.Ecosystem,
			cid: f.ContainerID, cname: f.ContainerName, target: f.Target, port: f.Port,
		})
	}
	sort.SliceStable(unsorted, func(i, j int) bool {
		a, b := unsorted[i], unsorted[j]
		return cmp.Or(
			cmp.Compare(a.catRank, b.catRank),
			cmp.Compare(models.SeverityRank(b.delta.Severity), models.SeverityRank(a.delta.Severity)),
			cmp.Compare(a.delta.RuleID, b.delta.RuleID),
			cmp.Compare(a.delta.Fingerprint, b.delta.Fingerprint),
			cmp.Compare(a.pkg, b.pkg),
			cmp.Compare(a.ver, b.ver),
			cmp.Compare(a.arch, b.arch),
			cmp.Compare(a.eco, b.eco),
			cmp.Compare(a.cid, b.cid),
			cmp.Compare(a.cname, b.cname),
			cmp.Compare(a.target, b.target),
			cmp.Compare(a.port, b.port),
			cmp.Compare(a.delta.Title, b.delta.Title),
		) < 0
	})
	comparison.History = models.BaselineHistoryKnown
	comparison.HistoryReason = ""
	comparison.Counts = counts
	for _, item := range unsorted {
		comparison.NewFindings = append(comparison.NewFindings, item.delta)
	}
	if len(improved) > 0 {
		comparison.ImprovedCollectors = append([]string(nil), improved...)
	}
	return comparison
}

func BuildTopImpactPlan(paths []models.AttackPath, findings []models.Finding) *models.TopImpactPlan {
	if len(paths) == 0 {
		return nil
	}
	findingsByID := make(map[string]models.Finding, len(findings))
	for _, f := range findings {
		if _, exists := findingsByID[f.ID]; !exists {
			findingsByID[f.ID] = f
		}
	}
	type actionState struct {
		remediation string
		paths       map[int]struct{}
		pathIDs     map[string]struct{}
		findings    map[string]struct{}
		maxPriority int
		maxSeverity models.Severity
	}
	actions := make(map[string]*actionState)
	for idx, p := range paths {
		for _, rem := range p.Remediation {
			if strings.TrimSpace(rem) == "" {
				continue
			}
			st := actions[rem]
			if st == nil {
				st = &actionState{remediation: rem, paths: make(map[int]struct{}), pathIDs: make(map[string]struct{}), findings: make(map[string]struct{})}
				actions[rem] = st
			}
			st.paths[idx] = struct{}{}
			if p.ID != "" {
				st.pathIDs[p.ID] = struct{}{}
			}
			if p.PriorityScore > st.maxPriority {
				st.maxPriority = p.PriorityScore
			}
			if models.SeverityRank(p.Severity) > models.SeverityRank(st.maxSeverity) {
				st.maxSeverity = p.Severity
			}
			for _, findingID := range p.FindingIDs {
				finding, ok := findingsByID[findingID]
				if !ok {
					continue
				}
				if strings.TrimSpace(finding.Remediation) == rem {
					st.findings[findingID] = struct{}{}
				}
			}
		}
	}
	candidates := make([]*actionState, 0, len(actions))
	for _, st := range actions {
		candidates = append(candidates, st)
	}
	target := max(1, (len(paths)+4)/5)
	plan := &models.TopImpactPlan{TotalAttackPaths: len(paths), Actions: make([]models.TopImpactAction, 0, target)}
	coveredPaths := make(map[int]struct{})
	coveredFindings := make(map[string]struct{})
	for len(plan.Actions) < target {
		var best *actionState
		var bestNewPaths []int
		var bestNewFindings []string
		var bestPrioritySum int
		var bestMaxPriority int
		var bestSeverity models.Severity
		for _, st := range candidates {
			if st == nil {
				continue
			}
			newPaths := make([]int, 0)
			newPrioritySum, newMaxPriority := 0, 0
			newSeverity := models.SeverityInfo
			for idx := range st.paths {
				if _, ok := coveredPaths[idx]; ok {
					continue
				}
				newPaths = append(newPaths, idx)
				newPrioritySum += paths[idx].PriorityScore
				if paths[idx].PriorityScore > newMaxPriority {
					newMaxPriority = paths[idx].PriorityScore
				}
				if models.SeverityRank(paths[idx].Severity) > models.SeverityRank(newSeverity) {
					newSeverity = paths[idx].Severity
				}
			}
			if len(newPaths) == 0 {
				continue
			}
			newFindings := make([]string, 0)
			for id := range st.findings {
				if _, ok := coveredFindings[id]; !ok {
					newFindings = append(newFindings, id)
				}
			}
			if best == nil ||
				len(newPaths) > len(bestNewPaths) ||
				(len(newPaths) == len(bestNewPaths) && newPrioritySum > bestPrioritySum) ||
				(len(newPaths) == len(bestNewPaths) && newPrioritySum == bestPrioritySum && len(newFindings) > len(bestNewFindings)) ||
				(len(newPaths) == len(bestNewPaths) && newPrioritySum == bestPrioritySum && len(newFindings) == len(bestNewFindings) && models.SeverityRank(newSeverity) > models.SeverityRank(bestSeverity)) ||
				(len(newPaths) == len(bestNewPaths) && newPrioritySum == bestPrioritySum && len(newFindings) == len(bestNewFindings) && models.SeverityRank(newSeverity) == models.SeverityRank(bestSeverity) && st.remediation < best.remediation) {
				best, bestNewPaths, bestNewFindings, bestPrioritySum, bestMaxPriority, bestSeverity = st, newPaths, newFindings, newPrioritySum, newMaxPriority, newSeverity
			}
		}
		if best == nil {
			break
		}
		for _, idx := range bestNewPaths {
			coveredPaths[idx] = struct{}{}
			plan.CoveredAttackPaths++
		}
		for _, id := range bestNewFindings {
			coveredFindings[id] = struct{}{}
		}
		pathIDs := make([]string, 0, len(bestNewPaths))
		for _, idx := range bestNewPaths {
			if id := strings.TrimSpace(paths[idx].ID); id != "" {
				pathIDs = append(pathIDs, id)
			}
		}
		sort.Strings(pathIDs)
		sort.Strings(bestNewFindings)
		plan.Actions = append(plan.Actions, models.TopImpactAction{
			Remediation: best.remediation, PathsCovered: len(bestNewPaths), FindingsCovered: len(bestNewFindings),
			MaxPriority: bestMaxPriority, MaxSeverity: bestSeverity, PathIDs: pathIDs,
		})
		for i, st := range candidates {
			if st == best {
				candidates[i] = nil
			}
		}
	}
	plan.SelectedActionCount = len(plan.Actions)
	plan.CoveredFindings = len(coveredFindings)
	if plan.TotalAttackPaths > 0 {
		plan.CoveragePercent = (plan.CoveredAttackPaths * 100) / plan.TotalAttackPaths
	}
	return plan
}

var terminalAdvisoryIDPattern = regexp.MustCompile(`(?i)(?:CVE-\d{4}-\d{4,}|GHSA-[0-9A-Za-z-]+|USN-\d+(?:-\d+)?|DSA-\d+(?:-\d+)?)`)
var terminalSpacePattern = regexp.MustCompile(`[ \t]{2,}`)

func scrubTerminalAdvisoryIDs(text string) string {
	scrubbed := terminalAdvisoryIDPattern.ReplaceAllString(text, "")
	scrubbed = terminalSpacePattern.ReplaceAllString(scrubbed, " ")
	return strings.TrimSpace(scrubbed)
}

func baselineIsAuthoritative(b models.ScanBaseline) bool {
	if validateScanBaselineStructure(b) != nil {
		return false
	}
	if !baselineIdentityVerified(b.Host) {
		return false
	}
	if strings.TrimSpace(b.AdvisoryHistory.PolicyFingerprint) == "" {
		return false
	}
	if validateCollectorCoverageOne(b) != nil {
		return false
	}
	return validateScanAdvisoryHistory(b) == nil
}

func validateBaselineOverwrite(existingRaw []byte, current models.ScanBaseline) error {
	existing, err := parseScanBaselineJSON(existingRaw)
	if err != nil || !baselineIsAuthoritative(existing) {
		return nil
	}
	if !baselineIdentityVerified(current.Host) {
		return errors.New("refusing to overwrite authoritative baseline: current host identity is unverified")
	}
	if !baselineHostBindingsEqual(existing.Host, current.Host) {
		return errors.New("refusing to overwrite authoritative baseline: host identity mismatch")
	}
	if validateScanBaselineStructure(current) != nil {
		return errors.New("refusing to overwrite authoritative baseline: malformed current baseline")
	}
	if validateCollectorCoverageOne(current) != nil {
		return errors.New("refusing to overwrite authoritative baseline: incomplete collector coverage")
	}
	if _, err := validateCollectorCoveragePair(existing, current); err != nil {
		if baselineFailureReason(err) == "collector_coverage_regressed" {
			return errors.New("refusing to overwrite authoritative baseline: collector coverage regressed")
		}
		return errors.New("refusing to overwrite authoritative baseline: incomplete collector coverage")
	}
	if validateScanAdvisoryHistory(current) != nil {
		return errors.New("refusing to overwrite authoritative baseline: incomplete advisory history")
	}
	if existing.CreatedAt.After(current.CreatedAt) {
		return errors.New("refusing to overwrite authoritative baseline: existing baseline is newer")
	}
	return nil
}
