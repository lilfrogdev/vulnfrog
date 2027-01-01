package ebpf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const MaxRuntimeExceptions = 128

func ValidateRuntimeExceptions(exceptions []models.RuntimeException, maxSuppressionHours *int, now time.Time) ([]models.RuntimeException, error) {
	if len(exceptions) > MaxRuntimeExceptions {
		return nil, fmt.Errorf("runtime_exceptions exceeds %d entries", MaxRuntimeExceptions)
	}
	now = resolveIngestNow(now)
	seen := make(map[string]struct{}, len(exceptions))
	var normalized []models.RuntimeException
	for i, ex := range exceptions {
		if err := normalizeRuntimeException(&ex, maxSuppressionHours, now); err != nil {
			return nil, fmt.Errorf("runtime_exceptions[%d]: %w", i, err)
		}
		key := strings.ToLower(ex.ID)
		if _, ok := seen[key]; ok {
			return nil, fmt.Errorf("runtime_exceptions[%d]: duplicate id %q", i, ex.ID)
		}
		seen[key] = struct{}{}
		normalized = append(normalized, ex)
	}
	return normalized, nil
}

func exceptionRuleAllowed(ruleID string) bool {
	_, known := ruleCatalog[ruleID]
	return known && ruleID != RuleCanaryAccess && ruleID != RuleAgenticAttackChain
}

func normalizeRuntimeException(ex *models.RuntimeException, maxHours *int, now time.Time) error {
	for _, field := range []*string{&ex.ID, &ex.RuleID, &ex.ExeGlob, &ex.ArgsExact, &ex.ParentExe, &ex.CgroupUnit, &ex.Reason} {
		if hasControlChar(*field) {
			return fmt.Errorf("control characters are not allowed")
		}
		*field = strings.TrimSpace(*field)
	}
	if ex.ID != "" && (len(ex.ID) > 64 || strings.ContainsFunc(ex.ID, unicode.IsSpace)) {
		return fmt.Errorf("id must be at most 64 bytes without whitespace")
	}
	ex.RuleID = strings.ToLower(ex.RuleID)
	if !exceptionRuleAllowed(ex.RuleID) {
		return fmt.Errorf("rule_id %q is unknown or cannot be suppressed", ex.RuleID)
	}
	if ex.Reason == "" || len(ex.Reason) > 512 {
		return fmt.Errorf("reason must be 1 to 512 bytes")
	}
	if ex.UID != nil {
		uid := *ex.UID
		ex.UID = &uid
	}
	if len(ex.HostIDs) > 64 || len(ex.HostTags) > 32 {
		return fmt.Errorf("at most 64 host_ids and 32 host_tags are allowed")
	}
	var ids []string
	for _, raw := range ex.HostIDs {
		host := strings.TrimSpace(raw)
		if host == "" || hasControlChar(raw) {
			return fmt.Errorf("invalid host_ids entry")
		}
		if !slices.Contains(ids, host) {
			ids = append(ids, host)
		}
	}
	ex.HostIDs = ids
	if len(ex.HostTags) > 0 {
		tags := make(map[string]string, len(ex.HostTags))
		for k, v := range ex.HostTags {
			key := strings.TrimSpace(k)
			if key == "" || hasControlChar(k) || hasControlChar(v) {
				return fmt.Errorf("invalid host_tags entry")
			}
			if _, exists := tags[key]; exists {
				return fmt.Errorf("duplicate host_tags key %q", key)
			}
			tags[key] = strings.TrimSpace(v)
		}
		ex.HostTags = tags
	}
	if err := validateExceptionPredicates(ex); err != nil {
		return err
	}
	if ex.ExpiresAt != nil {
		exp := ex.ExpiresAt.UTC()
		if !exp.After(now) {
			return fmt.Errorf("expires_at must be in the future")
		}
		ex.ExpiresAt = &exp
	}
	if maxHours != nil && *maxHours > 0 {
		if ex.ExpiresAt == nil || ex.ExpiresAt.After(now.Add(time.Duration(*maxHours)*time.Hour)) {
			return fmt.Errorf("expires_at is required within max_suppression_hours (%d)", *maxHours)
		}
	}
	if ex.ID == "" {
		ex.ID = deterministicRuntimeExceptionID(*ex)
	}
	return nil
}

func deterministicRuntimeExceptionID(ex models.RuntimeException) string {
	var b strings.Builder
	write := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte(0)
	}
	write(ex.RuleID)
	write(ex.ExeGlob)
	write(ex.ArgsExact)
	if ex.UID != nil {
		write(strconv.FormatUint(uint64(*ex.UID), 10))
	} else {
		write("")
	}
	write(ex.ParentExe)
	write(ex.CgroupUnit)
	ids := append([]string(nil), ex.HostIDs...)
	sort.Strings(ids)
	write(strconv.Itoa(len(ids)))
	for _, hostID := range ids {
		write(hostID)
	}
	keys := make([]string, 0, len(ex.HostTags))
	for k := range ex.HostTags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	write(strconv.Itoa(len(keys)))
	for _, k := range keys {
		write(k)
		write(ex.HostTags[k])
	}
	write(ex.Reason)
	if ex.ExpiresAt != nil {
		write(ex.ExpiresAt.UTC().Format(time.RFC3339Nano))
	} else {
		write("")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "rex_" + hex.EncodeToString(sum[:12])
}

func ValidateExistingRuntimeExceptionsForMaxHours(exceptions []models.RuntimeException, maxSuppressionHours *int, now time.Time) error {
	if maxSuppressionHours == nil || *maxSuppressionHours <= 0 || len(exceptions) == 0 {
		return nil
	}
	now = resolveIngestNow(now)
	limit := now.Add(time.Duration(*maxSuppressionHours) * time.Hour)
	for i, ex := range exceptions {
		if ex.ExpiresAt != nil && !ex.ExpiresAt.After(now) {
			continue
		}
		if ex.ExpiresAt == nil || ex.ExpiresAt.UTC().After(limit) {
			return fmt.Errorf("runtime_exceptions[%d]: expires_at is required within max_suppression_hours (%d)", i, *maxSuppressionHours)
		}
	}
	return nil
}

func validateExceptionPredicates(ex *models.RuntimeException) error {
	if ex.ExeGlob == "" && ex.ArgsExact == "" && ex.ParentExe == "" && ex.CgroupUnit == "" && ex.UID == nil {
		return fmt.Errorf("at least one process predicate is required")
	}
	if glob := ex.ExeGlob; glob != "" {
		if !path.IsAbs(glob) || strings.Contains(glob, "..") || glob == "/*" || glob == "/**" || hasSlashInCharClass(glob) {
			return fmt.Errorf("exe_glob must be an absolute, specific path without traversal")
		}
		for seg := range strings.SplitSeq(glob, "/") {
			if _, err := path.Match(seg, ""); err != nil {
				return fmt.Errorf("invalid exe_glob: %w", err)
			}
		}
	}
	if ex.ParentExe != "" && !trustedBinaryPath(ex.ParentExe) {
		return fmt.Errorf("parent_exe must be a clean trusted binary path")
	}
	if unit := ex.CgroupUnit; len(unit) > 128 || strings.ContainsAny(unit, "/*?[]") || strings.ContainsFunc(unit, unicode.IsSpace) || hasControlChar(unit) {
		return fmt.Errorf("cgroup_unit must be a literal unit name of at most 128 bytes")
	}
	if ex.RuleID == RuleMemfdExec || isHighRiskExceptionGlob(ex.ExeGlob) {
		if (ex.CgroupUnit == "" && ex.ParentExe == "") || ex.UID == nil || (len(ex.HostIDs) == 0 && len(ex.HostTags) == 0) {
			return fmt.Errorf("high-risk runtime exception requires cgroup_unit or trusted parent_exe, uid, and host_ids or host_tags")
		}
	}
	return nil
}

func isHighRiskExceptionGlob(glob string) bool {
	first, rest, _ := strings.Cut(strings.TrimPrefix(glob, "/"), "/")
	if first == "" {
		return false
	}
	if ok, _ := path.Match(first, "tmp"); ok {
		return true
	}
	if ok, _ := path.Match(first, "dev"); ok {
		second, _, _ := strings.Cut(rest, "/")
		if ok, _ := path.Match(second, "shm"); ok {
			return true
		}
	}
	// A wildcard in the memfd prefix can also match a named memfd such as /memfd:worker.
	if i := strings.IndexAny(first, "*?[\\"); i >= 0 && strings.HasPrefix("memfd", first[:i]) {
		return true
	}
	return strings.HasPrefix(first, "memfd")
}

func MatchRuntimeException(evt *models.RuntimeEvent, ruleID, hostID string, hostTags map[string]string, exceptions []models.RuntimeException, now time.Time) (*models.RuntimeException, bool) {
	if evt == nil || len(exceptions) == 0 || !exceptionRuleAllowed(ruleID) {
		return nil, false
	}
	now = resolveIngestNow(now)
	for i := range exceptions {
		ex := &exceptions[i]
		if ex.RuleID != ruleID || (ex.ExpiresAt != nil && !ex.ExpiresAt.After(now)) || validateExceptionPredicates(ex) != nil {
			continue
		}
		if ex.UID != nil && *ex.UID != evt.UID || ex.CgroupUnit != "" && ex.CgroupUnit != evt.CgroupUnit {
			continue
		}
		if ex.ParentExe != "" && ex.ParentExe != evt.ParentExe && !slices.Contains(evt.AncestorExes, ex.ParentExe) {
			continue
		}
		if ex.ExeGlob != "" {
			segments := strings.Split(strings.TrimPrefix(ex.ExeGlob, "/"), "/")
			if !matchAllowlistPathGlobSegs(segments, evt.Exe) {
				continue
			}
		}
		if ex.ArgsExact != "" && (isTruncatedOrControlArgs(evt.Args) || evt.Args != ex.ArgsExact) {
			continue
		}
		if len(ex.HostIDs) > 0 && (hostID == "" || !slices.Contains(ex.HostIDs, hostID)) {
			continue
		}
		if matchesHostTags(hostTags, ex.HostTags) {
			return ex, true
		}
	}
	return nil, false
}

func matchesHostTags(tags, required map[string]string) bool {
	for key, want := range required {
		if value, ok := tags[key]; key == "" || !ok || (want != "" && value != want) {
			return false
		}
	}
	return true
}

func IsHostingerKVMMonitorPath(exe string) bool {
	const prefix = "/dev/shm/hstgr."
	if len(exe) != len(prefix)+6+len("/f") || !strings.HasPrefix(exe, prefix) || !strings.HasSuffix(exe, "/f") || exe != path.Clean(exe) {
		return false
	}
	for i := len(prefix); i < len(prefix)+6; i++ {
		if c := exe[i]; !isASCIILetter(c) && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func MatchKnownProviderAgent(evt *models.RuntimeEvent) (string, bool) {
	const args = " --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"
	if evt == nil || evt.Kind != models.RuntimeKindExec || evt.UID != 0 || evt.CgroupUnit != "qemu-guest-agent.service" ||
		!slices.Contains(evt.AncestorExes, "/usr/sbin/qemu-ga") || evt.ExeDeleted || !IsHostingerKVMMonitorPath(evt.Exe) ||
		isTruncatedOrControlArgs(evt.Args) || evt.Args != evt.Exe+args {
		return "", false
	}
	return "hostinger-kvm-monitor", true
}

func NormalizeMemfdExecFingerprintTarget(evt models.RuntimeEvent) string {
	exe := strings.TrimSpace(evt.Exe)
	if exe == "" {
		if fields := strings.Fields(evt.Args); len(fields) > 0 && strings.HasPrefix(fields[0], "/dev/shm/") {
			exe = fields[0]
		}
	}
	if IsHostingerKVMMonitorPath(exe) {
		return "/dev/shm/hstgr.*/f"
	}
	if exe != "" {
		return exe
	}
	if comm := strings.TrimSpace(evt.Comm); comm != "" {
		return "comm:" + comm
	}
	return evt.Kind
}
