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
	"github.com/lilfrogdev/vulnfrog/internal/models"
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
	Introduced   string   `json:"introduced"`
	Fixed        string   `json:"fixed"`
	LastAffected string   `json:"last_affected"`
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
			packages = append(packages, canonicalBundlePackage{
				Name:         strings.ToLower(name),
				Ecosystem:    eco,
				Introduced:   strings.TrimSpace(ap.Introduced),
				Fixed:        strings.TrimSpace(ap.Fixed),
				LastAffected: strings.TrimSpace(ap.LastAffected),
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
				cmp.Compare(a.Introduced, c.Introduced),
				cmp.Compare(a.Fixed, c.Fixed),
				cmp.Compare(a.LastAffected, c.LastAffected),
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
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "Linux"
	}
	base, release, hasRelease := strings.Cut(raw, ":")
	release = strings.TrimSpace(release)
	switch strings.ToLower(strings.TrimSpace(base)) {
	case "ubuntu", "apt", "dpkg", "deb":
		if hasRelease && release != "" {
			return "Ubuntu:" + release
		}
		return "Ubuntu"
	case "debian":
		if hasRelease && release != "" {
			return "Debian:" + release
		}
		return "Debian"
	case "alpine", "apk":
		if hasRelease && release != "" {
			if !strings.HasPrefix(strings.ToLower(release), "v") {
				release = "v" + release
			}
			return "Alpine:" + release
		}
		return "Alpine"
	case "red hat", "redhat", "rhel", "centos", "fedora", "dnf", "yum", "rpm":
		if hasRelease {
			return raw
		}
		return "Red Hat"
	}
	return raw
}

func baselineOSVEcosystemParts(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	parts := strings.Split(raw, ":")
	head := strings.ToLower(strings.TrimSpace(parts[0]))
	firstDigitSegment := func() string {
		for _, seg := range parts[1:] {
			seg = strings.TrimSpace(seg)
			if seg != "" && seg[0] >= '0' && seg[0] <= '9' {
				return seg
			}
		}
		return ""
	}
	switch head {
	case "ubuntu", "apt", "dpkg", "deb":
		return "ubuntu", firstDigitSegment()
	case "debian":
		if len(parts) > 1 {
			return "debian", strings.TrimSpace(parts[1])
		}
		return "debian", ""
	case "alpine", "apk":
		if len(parts) > 1 {
			release := strings.TrimSpace(parts[1])
			release = strings.TrimLeft(release, "vV")
			return "alpine", release
		}
		return "alpine", ""
	case "red hat", "redhat", "rhel", "centos", "fedora", "dnf", "yum", "rpm":
		return "red hat", firstDigitSegment()
	default:
		if len(parts) > 1 {
			return head, strings.TrimSpace(parts[1])
		}
		return head, ""
	}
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

func baselinePackageIdentityEqual(name, version, arch, eco, otherName, otherVersion, otherArch, otherEco string) bool {
	return baselineNorm(name) == baselineNorm(otherName) &&
		baselineNorm(version) == baselineNorm(otherVersion) &&
		baselineNorm(arch) == baselineNorm(otherArch) &&
		baselineNorm(eco) == baselineNorm(otherEco)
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
	if f.Category == models.CategoryExposure && f.RuleID != analyzer.RuleServiceNeedsRestart {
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

func baselineKnownRecordMatchesFindingScope(rec models.ScanBaselineAdvisoryRecord, f models.ScanBaselineFinding) bool {
	if !baselineContainerScopeMatch(f.ContainerID, f.ContainerName, rec.ContainerID, rec.ContainerName) {
		return false
	}
	return baselinePackageIdentityEqual(f.Package, f.Version, f.Arch, f.Ecosystem, rec.Package, rec.Version, rec.Arch, rec.Ecosystem)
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
	hostPkgExact := make(map[hostPkgIdentity]struct{}, len(b.Inventory.Packages))
	for _, p := range b.Inventory.Packages {
		hostPkgExact[hostPkgIdentity{baselineNorm(p.Name), baselineNorm(p.Version), baselineNorm(p.Arch), baselineNorm(p.Ecosystem)}] = struct{}{}
	}
	matchHostPkg := func(name, ver, arch, eco string) bool {
		_, ok := hostPkgExact[hostPkgIdentity{baselineNorm(name), baselineNorm(ver), baselineNorm(arch), baselineNorm(eco)}]
		return ok
	}
	type containerPkgKey struct {
		scope, name, version, arch, eco string
	}
	cPkgByID := make(map[containerPkgKey]map[string]struct{}, len(b.Inventory.ContainerPackages))
	cPkgByName := make(map[containerPkgKey]map[string]struct{}, len(b.Inventory.ContainerPackages))
	for _, p := range b.Inventory.ContainerPackages {
		n, v, a, e := baselineNorm(p.Name), baselineNorm(p.Version), baselineNorm(p.Arch), baselineNorm(p.Ecosystem)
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
		n, v, a, e := baselineNorm(name), baselineNorm(ver), baselineNorm(arch), baselineNorm(eco)
		idNorm, nameNorm := baselineNorm(cid), baselineNorm(cname)
		if idNorm != "" {
			names, ok := cPkgByID[containerPkgKey{idNorm, n, v, a, e}]
			if !ok {
				return false
			}
			if nameNorm == "" {
				return true
			}
			if _, ok := names[nameNorm]; ok {
				return true
			}
			_, ok = names[""]
			return ok
		}
		if nameNorm != "" {
			_, ok := cPkgByName[containerPkgKey{nameNorm, n, v, a, e}]
			return ok
		}
		return false
	}
	knownHostCVEs := make(map[hostPkgIdentity]map[string]struct{}, len(b.AdvisoryHistory.KnownAdvisories))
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
			hk := hostPkgIdentity{baselineNorm(rec.Package), baselineNorm(rec.Version), baselineNorm(rec.Arch), baselineNorm(rec.Ecosystem)}
			if knownHostCVEs[hk] == nil {
				knownHostCVEs[hk] = make(map[string]struct{}, 1+len(rec.Aliases))
			}
			addKnownIDs(knownHostCVEs[hk], rec)
		} else {
			if !matchContainerPkg(rec.ContainerID, rec.ContainerName, rec.Package, rec.Version, rec.Arch, rec.Ecosystem) {
				return baselineFail("malformed_baseline")
			}
			n, v, a, e := baselineNorm(rec.Package), baselineNorm(rec.Version), baselineNorm(rec.Arch), baselineNorm(rec.Ecosystem)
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
		n, v, a, e := baselineNorm(f.Package), baselineNorm(f.Version), baselineNorm(f.Arch), baselineNorm(f.Ecosystem)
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
			if !containerScoped {
				matchedPkg = matchHostPkg(f.Package, f.Version, f.Arch, f.Ecosystem)
			} else {
				matchedPkg = matchContainerPkg(f.ContainerID, f.ContainerName, f.Package, f.Version, f.Arch, f.Ecosystem)
			}
			if !matchedPkg {
				return baselineFail("malformed_baseline")
			}
			var hostSet map[string]struct{}
			if !containerScoped {
				hostSet = knownHostCVEs[hostPkgIdentity{baselineNorm(f.Package), baselineNorm(f.Version), baselineNorm(f.Arch), baselineNorm(f.Ecosystem)}]
			}
			for _, id := range f.CVEIDs {
				upperID := strings.ToUpper(strings.TrimSpace(id))
				if upperID == "" {
					return baselineFail("malformed_baseline")
				}
				var covered bool
				if !containerScoped {
					_, covered = hostSet[upperID]
				} else {
					covered = knownContainerHasCVE(f, upperID)
				}
				if !covered {
					return baselineFail("malformed_baseline")
				}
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

func baselineFindingRequiredCollectors(f models.ScanBaselineFinding) []string {
	mf := models.Finding{RuleID: f.RuleID, Category: f.Category, Evidence: map[string]any{}}
	if strings.TrimSpace(f.ExposureLinkage) != "" {
		mf.Evidence["exposure_linkage"] = strings.TrimSpace(f.ExposureLinkage)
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
		if rep.StartedAt != nil && !rep.StartedAt.IsZero() && rep.CollectedAt.Before(*rep.StartedAt) {
			return baselineFail("incomplete_collector_coverage")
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
		"advisory_detail_fetch_failed", "package_key_collision", "advisory_partial_record",
		"container_packages_not_evaluated", "incomplete_advisory_history":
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

func baselineKnownAdvisoryRecords(facts models.SnapshotFacts, report analyzer.OSVBatchReport, out map[string][]analyzer.Vulnerability) []models.ScanBaselineAdvisoryRecord {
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
			name: baselineNorm(pkg.Name), version: baselineNorm(pkg.Version), arch: baselineNorm(pkg.Arch),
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
			if existing.Severity == "" {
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
	pkgIndex := make(map[hostPkgKey][]models.PackageInfo, len(facts.Packages))
	for _, pkg := range facts.Packages {
		key := hostPkgKey{baselineNorm(pkg.Name), baselineNorm(pkg.Version), baselineNorm(pkg.Arch)}
		pkgIndex[key] = append(pkgIndex[key], pkg)
	}
	for _, outcome := range report.PerPackage {
		if strings.TrimSpace(outcome.Name) == "" {
			continue
		}
		key := hostPkgKey{baselineNorm(outcome.Name), baselineNorm(outcome.Version), baselineNorm(outcome.Arch)}
		for _, pkg := range pkgIndex[key] {
			if !strings.EqualFold(strings.TrimSpace(outcome.Ecosystem), "") &&
				!baselineEcosystemsMatch(outcome.Ecosystem, baselineOSVEcosystem(pkg)) &&
				baselineNorm(outcome.Ecosystem) != baselineNorm(pkg.Ecosystem) {
				continue
			}
			for _, vuln := range outcome.Vulns {
				add("", "", pkg, vuln)
			}
		}
	}
	for _, pkg := range facts.Packages {
		if strings.TrimSpace(pkg.Name) == "" {
			continue
		}
		for _, vuln := range out[pkg.Name+"@"+pkg.Version] {
			add("", "", pkg, vuln)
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
	return outRecords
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
	Called bool
	Report analyzer.OSVBatchReport
	Out    map[string][]analyzer.Vulnerability
	Err    error
}

type baselineAdvisoryConfig struct {
	Bundle      *analyzer.OfflineBundle
	SourceNames []string
	LiveOSV     bool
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
	if report.FilteredPackageCount > 0 {
		return "filtered_or_unqueried_packages"
	}
	if report.SkippedQueryCount > 0 {
		return "skipped_advisory_queries"
	}
	if report.UnconsumedPagination {
		return "advisory_pagination_incomplete"
	}
	if report.DetailsTruncated {
		return "advisory_details_incomplete"
	}
	if report.DetailFetchFailed {
		return "advisory_detail_fetch_failed"
	}
	if report.PackageKeyCollision {
		return "package_key_collision"
	}
	if advisoryHasPartialRecord(report, ev.Out) {
		return "advisory_partial_record"
	}
	if len(facts.ContainerPackages) > 0 {
		return "container_packages_not_evaluated"
	}
	return ""
}

func buildScanBaselineAdvisoryHistory(facts models.SnapshotFacts, policy models.Policy, ev baselineAdvisoryEvaluation, cfg baselineAdvisoryConfig) models.ScanBaselineAdvisoryHistory {
	reason := advisoryIncompleteReason(ev, facts, cfg)
	history := models.ScanBaselineAdvisoryHistory{
		Status:                     models.BaselineAdvisoryComplete,
		HostPackagesEvaluated:      len(facts.Packages) == 0 || ev.Called,
		ContainerPackagesEvaluated: len(facts.ContainerPackages) == 0,
		Sources:                    make([]models.ScanBaselineAdvisorySource, 0),
		KnownAdvisories:            baselineKnownAdvisoryRecords(facts, ev.Report, ev.Out),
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

func baselineContainerScopeForFinding(f models.Finding, facts models.SnapshotFacts) (string, string) {
	id, name := baselineFindingContainerID(f), baselineFindingContainerName(f)
	if id != "" || name != "" {
		return id, name
	}
	if f.RuleID == analyzer.RuleToxicPublicDocker || f.Category == models.CategoryDocker {
		if f.Service != "" {
			for _, c := range facts.Docker.Containers {
				if strings.EqualFold(strings.TrimSpace(c.Name), strings.TrimSpace(f.Service)) || strings.EqualFold(strings.TrimSpace(c.ID), strings.TrimSpace(f.Service)) {
					return strings.TrimSpace(c.ID), strings.TrimSpace(c.Name)
				}
			}
		}
	}
	return "", ""
}

func convertScanBaselineFindings(facts models.SnapshotFacts, findings []models.Finding) ([]models.ScanBaselineFinding, string) {
	out := make([]models.ScanBaselineFinding, 0, len(findings))
	issue := ""
	for _, finding := range findings {
		if finding.Status == models.FindingStatusSuppressed || finding.Status == models.FindingStatusResolved {
			continue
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
			Ecosystem:       baselineEvidenceString(finding.Evidence, "ecosystem"),
			Target:          baselineEvidenceString(finding.Evidence, "target"),
			Port:            finding.Port,
			Protocol:        baselineNormalizeProtocol(baselineEvidenceString(finding.Evidence, "protocol")),
			Service:         strings.TrimSpace(finding.Service),
			ExposureLinkage: baselineEvidenceString(finding.Evidence, "exposure_linkage"),
			Exposed:         baselineEvidenceBoolPtr(finding.Evidence, "exposed"),
			CVEIDs:          append([]string(nil), finding.CVEIDs...),
		}
		bf.ContainerID, bf.ContainerName = baselineContainerScopeForFinding(finding, facts)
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
			bf.Protocol = baselineReconstructDockerProtocol(facts, bf)
		}
		if bf.RuleID == analyzer.RuleToxicPublicSSH && bf.Protocol == "" {
			bf.Protocol = baselineReconstructSSHProtocol(facts, bf.Port)
		}
		if isBaselineCVEFinding(bf) && strings.TrimSpace(bf.ContainerID) == "" && strings.TrimSpace(bf.ContainerName) == "" {
			if strings.TrimSpace(bf.Ecosystem) != "" || bf.RuleID != analyzer.RuleToxicPublicService {
				bf.Ecosystem = effectiveHostPackageEcosystem(facts, bf.Package, bf.Version, bf.Arch, bf.Ecosystem)
			}
		}
		if isBaselineCVEFinding(bf) && strings.TrimSpace(bf.Version) == "" {
			if issue == "" {
				issue = "ambiguous_inventory_match"
			}
		}
		if bf.RuleID == analyzer.RuleToxicPublicService {
			if strings.TrimSpace(bf.Version) != "" && strings.TrimSpace(bf.Ecosystem) == "" {
				eco, arch, ok := reconstructToxicServicePackageIdentity(facts, findings, bf)
				if !ok {
					if issue == "" {
						issue = "ambiguous_inventory_match"
					}
				} else {
					bf.Ecosystem = eco
					if strings.TrimSpace(bf.Arch) == "" {
						bf.Arch = arch
					}
				}
			}
		}
		if (bf.Category == models.CategoryCVE || bf.RuleID == analyzer.RuleCVEPackage || bf.RuleID == analyzer.RuleToxicPublicService) && strings.TrimSpace(bf.Arch) == "" {
			if strings.TrimSpace(bf.ContainerID) != "" || strings.TrimSpace(bf.ContainerName) != "" {
				if arch := uniqueMatchingContainerPackageArch(facts.ContainerPackages, bf.ContainerID, bf.ContainerName, bf.Package, bf.Version, bf.Ecosystem); arch != "" {
					bf.Arch = arch
				}
			} else if arch := uniqueMatchingHostPackageArch(facts.Packages, bf.Package, bf.Version, bf.Ecosystem); arch != "" {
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

func uniqueMatchingHostPackageArch(pkgs []models.PackageInfo, name, version, eco string) string {
	arch := ""
	for _, pkg := range pkgs {
		if baselineNorm(pkg.Name) != baselineNorm(name) || baselineNorm(pkg.Version) != baselineNorm(version) || baselineNorm(pkg.Ecosystem) != baselineNorm(eco) {
			continue
		}
		trimmed := strings.TrimSpace(pkg.Arch)
		if trimmed == "" {
			continue
		}
		if arch != "" && !strings.EqualFold(arch, trimmed) {
			return ""
		}
		arch = trimmed
	}
	return arch
}

func uniqueMatchingContainerPackageArch(pkgs []models.ContainerPackageInfo, containerID, containerName, name, version, eco string) string {
	arch := ""
	for _, pkg := range pkgs {
		if !baselineContainerScopeMatch(containerID, containerName, pkg.ContainerID, pkg.ContainerName) ||
			baselineNorm(pkg.Name) != baselineNorm(name) || baselineNorm(pkg.Version) != baselineNorm(version) || baselineNorm(pkg.Ecosystem) != baselineNorm(eco) {
			continue
		}
		trimmed := strings.TrimSpace(pkg.Arch)
		if trimmed == "" {
			continue
		}
		if arch != "" && !strings.EqualFold(arch, trimmed) {
			return ""
		}
		arch = trimmed
	}
	return arch
}

func baselineReconstructDockerProtocol(facts models.SnapshotFacts, f models.ScanBaselineFinding) string {
	protocols := make(map[string]struct{})
	for _, socket := range facts.Ports {
		if socket.Port != f.Port {
			continue
		}
		if !baselineSocketOwnedByFinding(socket, f.ContainerID, f.ContainerName) {
			continue
		}
		if proto := baselineNormalizeProtocol(socket.Protocol); proto != "" {
			protocols[proto] = struct{}{}
		}
	}
	if len(protocols) == 1 {
		for proto := range protocols {
			return proto
		}
	}
	return ""
}

func baselineReconstructSSHProtocol(facts models.SnapshotFacts, port int) string {
	for _, socket := range facts.Ports {
		if socket.Port == port && strings.EqualFold(strings.TrimSpace(socket.Protocol), "tcp") {
			return "tcp"
		}
	}
	return ""
}

func baselineSocketOwnedByFinding(socket models.ListeningSocket, containerID, containerName string) bool {
	socketID, socketName := strings.TrimSpace(socket.ContainerID), strings.TrimSpace(socket.ContainerName)
	containerID, containerName = strings.TrimSpace(containerID), strings.TrimSpace(containerName)
	matched := false
	if socketID != "" && containerID != "" {
		if !strings.EqualFold(socketID, containerID) {
			return false
		}
		matched = true
	}
	if socketName != "" && containerName != "" {
		if !strings.EqualFold(socketName, containerName) {
			return false
		}
		matched = true
	}
	return matched
}

func reconstructToxicServicePackageIdentity(facts models.SnapshotFacts, findings []models.Finding, f models.ScanBaselineFinding) (string, string, bool) {
	containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
	ecosystems := make(map[string]string)
	arches := make(map[string]string)
	addCandidate := func(eco, arch string) {
		eco, arch = strings.TrimSpace(eco), strings.TrimSpace(arch)
		if eco == "" {
			return
		}
		key := strings.ToLower(eco)
		if _, ok := ecosystems[key]; !ok {
			ecosystems[key] = eco
		}
		if arch != "" {
			if _, ok := arches[strings.ToLower(arch)]; !ok {
				arches[strings.ToLower(arch)] = arch
			}
		}
	}
	for _, other := range findings {
		if other.RuleID != analyzer.RuleCVEPackage {
			continue
		}
		otherID, otherName := baselineContainerScopeForFinding(other, facts)
		if containerScoped {
			if (otherID == "" && otherName == "") || !baselineContainerScopeMatch(f.ContainerID, f.ContainerName, otherID, otherName) {
				continue
			}
		} else if otherID != "" || otherName != "" {
			continue
		}
		pkg := baselineEvidenceString(other.Evidence, "package")
		if !strings.EqualFold(strings.TrimSpace(pkg), strings.TrimSpace(f.Package)) {
			continue
		}
		ver := baselineEvidenceString(other.Evidence, "version")
		if strings.TrimSpace(f.Version) != "" && strings.TrimSpace(ver) != "" && !strings.EqualFold(ver, f.Version) {
			continue
		}
		otherEco := baselineEvidenceString(other.Evidence, "ecosystem")
		otherArch := baselineEvidenceString(other.Evidence, "arch")
		if !containerScoped && otherEco != "" {
			otherEco = effectiveHostPackageEcosystem(facts, pkg, ver, otherArch, otherEco)
		}
		addCandidate(otherEco, otherArch)
	}
	if len(ecosystems) == 1 && (strings.TrimSpace(f.Arch) != "" || len(arches) <= 1) {
		var eco, arch string
		for _, v := range ecosystems {
			eco = v
		}
		for _, v := range arches {
			arch = v
		}
		return eco, arch, true
	}
	if len(ecosystems) > 1 {
		return "", "", false
	}
	ecosystems = make(map[string]string)
	arches = make(map[string]string)
	if containerScoped {
		for _, pkg := range facts.ContainerPackages {
			if !baselineContainerScopeMatch(f.ContainerID, f.ContainerName, pkg.ContainerID, pkg.ContainerName) {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(pkg.Name), strings.TrimSpace(f.Package)) ||
				(strings.TrimSpace(f.Version) != "" && !strings.EqualFold(strings.TrimSpace(pkg.Version), strings.TrimSpace(f.Version))) ||
				(strings.TrimSpace(f.Arch) != "" && !strings.EqualFold(strings.TrimSpace(pkg.Arch), strings.TrimSpace(f.Arch))) {
				continue
			}
			addCandidate(pkg.Ecosystem, pkg.Arch)
		}
	} else {
		for _, pkg := range facts.Packages {
			if !strings.EqualFold(strings.TrimSpace(pkg.Name), strings.TrimSpace(f.Package)) ||
				(strings.TrimSpace(f.Version) != "" && !strings.EqualFold(strings.TrimSpace(pkg.Version), strings.TrimSpace(f.Version))) ||
				(strings.TrimSpace(f.Arch) != "" && !strings.EqualFold(strings.TrimSpace(pkg.Arch), strings.TrimSpace(f.Arch))) {
				continue
			}
			addCandidate(pkg.Ecosystem, pkg.Arch)
		}
	}
	if len(ecosystems) != 1 || len(arches) > 1 {
		return "", "", false
	}
	var eco, arch string
	for _, v := range ecosystems {
		eco = v
	}
	for _, v := range arches {
		arch = v
	}
	return eco, arch, true
}

type scanBaselineBuildInput struct {
	Now              time.Time
	Mode             string
	HostID           string
	ObservedHostname string
	MachineIDRaw     string
	SSHTarget        string
	SSHPort          int
	Facts            models.SnapshotFacts
	Findings         []models.Finding
	Policy           models.Policy
	Advisory         baselineAdvisoryEvaluation
	Bundle           *analyzer.OfflineBundle
	SourceNames      []string
	LiveOSV          bool
}

type scanBaselineBuildResult struct {
	Baseline    models.ScanBaseline
	IssueReason string
}

func effectiveHostPackageEcosystem(facts models.SnapshotFacts, name, version, arch, rawEco string) string {
	rawEco = strings.TrimSpace(rawEco)
	if rawEco == "" {
		matched := ""
		for _, pkg := range facts.Packages {
			if baselineNorm(pkg.Name) != baselineNorm(name) || baselineNorm(pkg.Version) != baselineNorm(version) {
				continue
			}
			if strings.TrimSpace(arch) != "" && baselineNorm(pkg.Arch) != baselineNorm(arch) {
				continue
			}
			eco := strings.TrimSpace(pkg.Ecosystem)
			if eco == "" {
				continue
			}
			if matched != "" && !strings.EqualFold(matched, eco) {
				return ""
			}
			matched = eco
		}
		return matched
	}
	for _, pkg := range facts.Packages {
		if baselinePackageIdentityEqual(pkg.Name, pkg.Version, pkg.Arch, pkg.Ecosystem, name, version, arch, rawEco) {
			return strings.TrimSpace(pkg.Ecosystem)
		}
	}
	norm := analyzer.OSVPackagesForHost([]models.PackageInfo{{
		Name: name, Version: version, Arch: arch, Ecosystem: rawEco,
	}}, models.Host{Distro: facts.Host.Distro, DistroVersion: facts.Host.DistroVersion}, facts)
	if len(norm) == 1 && strings.TrimSpace(norm[0].Ecosystem) != "" {
		return strings.TrimSpace(norm[0].Ecosystem)
	}
	return rawEco
}

func buildScanBaseline(in scanBaselineBuildInput) scanBaselineBuildResult {
	effectiveFacts := in.Facts
	if len(in.Facts.Packages) > 0 {
		effectiveFacts.Packages = analyzer.OSVPackagesForHost(in.Facts.Packages, models.Host{
			Distro: in.Facts.Host.Distro, DistroVersion: in.Facts.Host.DistroVersion,
		}, in.Facts)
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
		col := models.ScanBaselineCollector{
			Status: strings.ToLower(strings.TrimSpace(rep.Status)), Authoritative: rep.Authoritative,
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
		Bundle: in.Bundle, SourceNames: in.SourceNames, LiveOSV: in.LiveOSV,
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

	mu     sync.Mutex
	called bool
	report analyzer.OSVBatchReport
	out    map[string][]analyzer.Vulnerability
	err    error
}

func newBaselineOSVRecorder(inner analyzer.OSVQuerier, bundle *analyzer.OfflineBundle, liveOSV bool) *baselineOSVRecorder {
	return &baselineOSVRecorder{inner: inner, bundle: bundle, liveOSV: liveOSV}
}

func (r *baselineOSVRecorder) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var out map[string][]analyzer.Vulnerability
	var report analyzer.OSVBatchReport
	var err error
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
	} else {
		out, err = r.inner.QueryBatch(ctx, pkgs)
		report, out, err = r.fallbackReport(ctx, pkgs, out, err)
	}
	if out == nil {
		out = map[string][]analyzer.Vulnerability{}
	}
	r.mu.Lock()
	r.called = true
	r.report = report
	r.out = out
	r.err = err
	r.mu.Unlock()
	return out, err
}

func (r *baselineOSVRecorder) evaluation() baselineAdvisoryEvaluation {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string][]analyzer.Vulnerability, len(r.out))
	for key, vulns := range r.out {
		out[key] = baselineCloneVulns(vulns)
	}
	return baselineAdvisoryEvaluation{Called: r.called, Report: r.report, Out: out, Err: r.err}
}

func (r *baselineOSVRecorder) fallbackReport(ctx context.Context, pkgs []models.PackageInfo, innerOut map[string][]analyzer.Vulnerability, innerErr error) (analyzer.OSVBatchReport, map[string][]analyzer.Vulnerability, error) {
	out := make(map[string][]analyzer.Vulnerability, len(innerOut))
	for key, vulns := range innerOut {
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
	outcomeIndex := make(map[string]int)
	for _, pkg := range pkgs {
		if strings.TrimSpace(pkg.Name) == "" {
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
	finalErr := innerErr
	if r.bundle != nil {
		report.BundleEvaluated = true
		bundleOut, bundleOutcomes, collision, bundleErr := r.bundle.QueryBatchReport(ctx, pkgs)
		if collision {
			report.PackageKeyCollision = true
		}
		if bundleErr != nil {
			report.BundleErr = bundleErr
			if !r.liveOSV && finalErr == nil {
				finalErr = bundleErr
			}
		} else {
			for _, outcome := range bundleOutcomes {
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

type baselineClassificationContext struct {
	base          models.ScanBaseline
	curr          models.ScanBaseline
	baseFindings  map[string]models.ScanBaselineFinding
	improvedSet   map[string]struct{}
	baseOffline   *models.ScanBaselineAdvisorySource
	hasOffline    bool
	baseDigest    string
	currDigest    string
	offlineOnly   bool
	currentBundle *analyzer.OfflineBundle
}

func baselineFindingPackageScopeMatches(a, b models.ScanBaselineFinding) bool {
	return baselineContainerScopeMatch(a.ContainerID, a.ContainerName, b.ContainerID, b.ContainerName) &&
		baselinePackageIdentityEqual(a.Package, a.Version, a.Arch, a.Ecosystem, b.Package, b.Version, b.Arch, b.Ecosystem)
}

func (c *baselineClassificationContext) knownAdvisorySet(scan models.ScanBaseline, f models.ScanBaselineFinding, includeFindings bool) map[string]struct{} {
	set := make(map[string]struct{})
	add := func(id string) {
		if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
			set[upper] = struct{}{}
		}
	}
	for _, rec := range scan.AdvisoryHistory.KnownAdvisories {
		if !baselineKnownRecordMatchesFindingScope(rec, f) {
			continue
		}
		add(rec.ID)
		for _, alias := range rec.Aliases {
			add(alias)
		}
	}
	if includeFindings {
		for _, g := range scan.Findings {
			if !isBaselineCVEFinding(g) || !baselineFindingPackageScopeMatches(g, f) {
				continue
			}
			for _, id := range g.CVEIDs {
				add(id)
			}
		}
	}
	return set
}

func (c *baselineClassificationContext) advisoryFamily(f models.ScanBaselineFinding, id string) map[string]struct{} {
	family := make(map[string]struct{})
	add := func(value string) {
		if upper := strings.ToUpper(strings.TrimSpace(value)); upper != "" {
			family[upper] = struct{}{}
		}
	}
	add(id)
	for _, rec := range c.curr.AdvisoryHistory.KnownAdvisories {
		if !baselineKnownRecordMatchesFindingScope(rec, f) {
			continue
		}
		if baselineCVEListContainsRecord([]string{id}, rec) {
			add(rec.ID)
			for _, alias := range rec.Aliases {
				add(alias)
			}
		}
	}
	return family
}

func (c *baselineClassificationContext) newAdvisoriesForFinding(f models.ScanBaselineFinding) ([]string, map[string]map[string]struct{}) {
	baseKnown := c.knownAdvisorySet(c.base, f, true)
	seen := make(map[string]struct{})
	families := make(map[string]map[string]struct{})
	for _, id := range f.CVEIDs {
		family := c.advisoryFamily(f, id)
		knownInBase := false
		for token := range family {
			if _, ok := baseKnown[token]; ok {
				knownInBase = true
				break
			}
		}
		if knownInBase {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(id))
		if upper == "" {
			continue
		}
		seen[upper] = struct{}{}
		if families[upper] == nil {
			families[upper] = make(map[string]struct{})
		}
		for token := range family {
			families[upper][token] = struct{}{}
		}
	}
	newIDs := sortedKeys(seen)
	return newIDs, families
}

func (c *baselineClassificationContext) baselineBundleCorpus() (map[string]struct{}, string) {
	if c.baseOffline != nil && len(c.baseOffline.BundleAdvisoryIDs) > 0 {
		corpus := make(map[string]struct{}, len(c.baseOffline.BundleAdvisoryIDs))
		for _, id := range c.baseOffline.BundleAdvisoryIDs {
			if upper := strings.ToUpper(strings.TrimSpace(id)); upper != "" {
				corpus[upper] = struct{}{}
			}
		}
		return corpus, ""
	}
	if c.currDigest == c.baseDigest {
		if c.currentBundle == nil {
			return nil, "incomparable_advisory_sources"
		}
		meta := analyzeOfflineBundleMetadata(c.currentBundle)
		if meta.CoverageDigest != c.currDigest || len(meta.ExpandedIDs) == 0 {
			return nil, "incomparable_advisory_sources"
		}
		corpus := make(map[string]struct{}, len(meta.ExpandedIDs))
		for _, id := range meta.ExpandedIDs {
			corpus[id] = struct{}{}
		}
		return corpus, ""
	}
	return nil, "incomparable_advisory_sources"
}

func (c *baselineClassificationContext) checkBundleNewAdvisories(newIDs []string, families map[string]map[string]struct{}) string {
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
		if _, ok := corpus[upper]; ok {
			return "advisory_range_amended_in_bundle"
		}
		for token := range families[upper] {
			if _, ok := corpus[token]; ok {
				return "advisory_range_amended_in_bundle"
			}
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
	for _, g := range c.base.Findings {
		if g.RuleID != analyzer.RuleCVEPackage || !baselineFindingPackageScopeMatches(g, f) {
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
	containerScoped := strings.TrimSpace(f.ContainerID) != "" || strings.TrimSpace(f.ContainerName) != ""
	if strings.TrimSpace(f.Version) == "" {
		return "", nil, "ambiguous_inventory_match"
	}
	found := false
	if !containerScoped {
		for _, pkg := range c.base.Inventory.Packages {
			if baselinePackageIdentityEqual(pkg.Name, pkg.Version, pkg.Arch, pkg.Ecosystem, f.Package, f.Version, f.Arch, f.Ecosystem) {
				found = true
				break
			}
		}
	} else {
		for _, pkg := range c.base.Inventory.ContainerPackages {
			if baselineContainerScopeMatch(f.ContainerID, f.ContainerName, pkg.ContainerID, pkg.ContainerName) &&
				baselinePackageIdentityEqual(pkg.Name, pkg.Version, pkg.Arch, pkg.Ecosystem, f.Package, f.Version, f.Arch, f.Ecosystem) {
				found = true
				break
			}
		}
	}
	if !found {
		return models.BaselineCategoryNewInventory, nil, ""
	}
	newIDs, families := c.newAdvisoriesForFinding(f)
	if len(newIDs) > 0 {
		if reason := c.checkBundleNewAdvisories(newIDs, families); reason != "" {
			return "", nil, reason
		}
		return models.BaselineCategoryNewAdvisory, newIDs, ""
	}
	if f.RuleID == analyzer.RuleToxicPublicService {
		if _, existed := c.baseFindings[f.Fingerprint]; !existed {
			if f.Port > 0 && !baselineInventoryHasPort(c.base.Inventory, f.Protocol, f.Port) {
				return models.BaselineCategoryNewInventory, nil, ""
			}
			if c.toxicServiceDeteriorated(f) {
				return models.BaselineCategoryGenuineRegression, nil, ""
			}
			return "", nil, "unprovable_regression_cause"
		}
	}
	if _, existed := c.baseFindings[f.Fingerprint]; existed {
		return models.BaselineCategoryUnchanged, nil, ""
	}
	known := c.knownAdvisorySet(c.base, f, true)
	for _, id := range f.CVEIDs {
		family := c.advisoryFamily(f, id)
		hit := false
		for token := range family {
			if _, ok := known[token]; ok {
				hit = true
				break
			}
		}
		if !hit {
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
		if _, existed := c.baseFindings[f.Fingerprint]; existed {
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
	if _, existed := c.baseFindings[f.Fingerprint]; existed {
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
	if _, existed := c.baseFindings[f.Fingerprint]; existed {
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
	if _, existed := c.baseFindings[f.Fingerprint]; !existed {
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
	if f.Category == models.CategoryExposure && f.RuleID != analyzer.RuleServiceNeedsRestart {
		return c.classifyExposure(f)
	}
	if _, existed := c.baseFindings[f.Fingerprint]; existed {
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
	baseFindings := make(map[string]models.ScanBaselineFinding, len(base.Findings))
	for _, f := range base.Findings {
		if _, exists := baseFindings[f.Fingerprint]; !exists {
			baseFindings[f.Fingerprint] = f
		}
	}
	improvedSet := make(map[string]struct{}, len(improved))
	for _, name := range improved {
		improvedSet[name] = struct{}{}
	}
	ctx := &baselineClassificationContext{
		base: base, curr: curr, baseFindings: baseFindings, improvedSet: improvedSet,
		hasOffline: baseHasOffline, currentBundle: currentBundle,
		offlineOnly: len(baseSourceNames) == 1 && baseSourceNames[0] == "offline_bundle",
	}
	if baseHasOffline {
		ctx.baseOffline = &baseOfflineSrc
		ctx.baseDigest = strings.TrimSpace(baseOfflineSrc.BundleCoverageDigest)
		ctx.currDigest = strings.TrimSpace(currOfflineSrc.BundleCoverageDigest)
	}
	counts := models.ScanBaselineCategoryCounts{}
	currFingerprints := make(map[string]struct{}, len(curr.Findings))
	for _, f := range curr.Findings {
		currFingerprints[f.Fingerprint] = struct{}{}
	}
	for _, f := range base.Findings {
		if _, ok := currFingerprints[f.Fingerprint]; !ok {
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
