package wazuh

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type MigrationArtifacts struct {
	ParityJSON   []byte
	ParityMD     []byte
	InventoryINI []byte
	RolloutSH    []byte
}

func RenderArtifacts(plan MigrationPlan, opts PlanOptions) (MigrationArtifacts, error) {
	norm, err := normalizePlanOptions(opts)
	if err != nil {
		return MigrationArtifacts{}, err
	}
	if len(plan.Parity) == 0 {
		plan.Parity = FeatureParityReport()
	}
	jsonPlan := dashSafePlan(plan)
	parityJSON, err := json.MarshalIndent(jsonPlan, "", "  ")
	if err != nil {
		return MigrationArtifacts{}, fmt.Errorf("encode parity report: %w", err)
	}
	parityJSON = append(parityJSON, '\n')
	return MigrationArtifacts{
		ParityJSON:   parityJSON,
		ParityMD:     []byte(renderMarkdown(plan, norm)),
		InventoryINI: []byte(renderInventoryINI(plan, norm)),
		RolloutSH:    []byte(renderRolloutScript(plan, norm)),
	}, nil
}

func renderMarkdown(plan MigrationPlan, opts PlanOptions) string {
	var b strings.Builder
	b.WriteString("# VulnFrog Wazuh Migration Plan\n\n")
	fmt.Fprintf(&b, "Generated at: %s\n\n", markdownCell(plan.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z07:00")))
	fmt.Fprintf(&b, "Validation window: %d days of side-by-side shadow validation. Keep Wazuh active and installed while both agents report in parallel.\n\n", opts.ValidationDays)
	b.WriteString("Preflight: confirm systemd is running and sudo works over SSH on each Linux target before enrollment.\n\n")
	if plan.Truncated {
		b.WriteString("Warning: the source agent list was truncated; coverage numbers are lower bounds.\n\n")
	}
	b.WriteString("## Coverage\n\n")
	b.WriteString("| Metric | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Total agents | %d |\n", plan.Coverage.TotalAgents)
	fmt.Fprintf(&b, "| Supported Linux | %d |\n", plan.Coverage.SupportedLinux)
	fmt.Fprintf(&b, "| Linux ready | %d |\n", plan.Coverage.LinuxReady)
	fmt.Fprintf(&b, "| Linux preflight required | %d |\n", plan.Coverage.LinuxPreflightRequired)
	fmt.Fprintf(&b, "| Unsupported Windows | %d |\n", plan.Coverage.UnsupportedWindows)
	fmt.Fprintf(&b, "| Unsupported macOS | %d |\n", plan.Coverage.UnsupportedMacOS)
	fmt.Fprintf(&b, "| Unsupported other | %d |\n", plan.Coverage.UnsupportedOther)
	fmt.Fprintf(&b, "| Skipped manager | %d |\n", plan.Coverage.SkippedManager)
	fmt.Fprintf(&b, "| Unsafe targets | %d |\n", plan.Coverage.UnsafeTargets)
	fmt.Fprintf(&b, "| Linux coverage percent | %.1f |\n\n", plan.Coverage.LinuxCoveragePct)
	b.WriteString("## Feature parity\n\n")
	b.WriteString("| Capability | Wazuh feature | VulnFrog capability | Status | Notes |\n| --- | --- | --- | --- | --- |\n")
	for _, item := range plan.Parity {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			markdownCell(item.Capability), markdownCell(item.WazuhFeature), markdownCell(item.VulnfrogCap),
			markdownCell(item.Status), markdownCell(item.Notes))
	}
	b.WriteString("\n## Supported Linux hosts\n\n")
	if len(plan.SupportedHosts) == 0 {
		b.WriteString("No supported Linux hosts found.\n\n")
	} else {
		b.WriteString("| Agent ID | Hostname | IP | OS | Platform | Version | Arch | Readiness | Safe target | Reason | Wazuh groups | VulnFrog tags |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, host := range plan.SupportedHosts {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				markdownCell(host.AgentID), markdownCell(host.Hostname), markdownCell(host.IP),
				markdownCell(host.OSName), markdownCell(host.OSPlatform), markdownCell(host.OSVersion),
				markdownCell(host.Arch), markdownCell(host.Readiness), markdownCell(strconv.FormatBool(host.SafeTarget)),
				markdownCell(host.Reason), markdownCell(strings.Join(host.WazuhGroups, ", ")),
				markdownCell(formatTags(host.VulnfrogTags)))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Unsupported hosts\n\n")
	if len(plan.UnsupportedHosts) == 0 {
		b.WriteString("No unsupported hosts found.\n\n")
	} else {
		b.WriteString("| Agent ID | Hostname | IP | OS | Platform | Version | Arch | Reason | Wazuh groups |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, host := range plan.UnsupportedHosts {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				markdownCell(host.AgentID), markdownCell(host.Hostname), markdownCell(host.IP),
				markdownCell(host.OSName), markdownCell(host.OSPlatform), markdownCell(host.OSVersion),
				markdownCell(host.Arch), markdownCell(host.Reason), markdownCell(strings.Join(host.WazuhGroups, ", ")))
		}
		b.WriteString("\n")
	}
	if len(plan.Warnings) > 0 {
		b.WriteString("## Warnings\n\n")
		for _, warning := range plan.Warnings {
			fmt.Fprintf(&b, "- %s\n", sanitizeText(warning, 512))
		}
		b.WriteString("\n")
	}
	b.WriteString("The generated rollout keeps Wazuh active for the full validation window and only enrolls ready Linux targets.\n")
	return b.String()
}

func renderInventoryINI(plan MigrationPlan, opts PlanOptions) string {
	var b strings.Builder
	b.WriteString("# VulnFrog Wazuh migration inventory\n")
	fmt.Fprintf(&b, "# Generated at: %s\n", sanitizeText(plan.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z07:00"), 64))
	b.WriteString("[settings]\n")
	fmt.Fprintf(&b, "ssh_user=%s\n", iniQuote(opts.SSHUser))
	fmt.Fprintf(&b, "ssh_port=%s\n", iniQuote(strconv.Itoa(opts.SSHPort)))
	fmt.Fprintf(&b, "validation_days=%s\n", iniQuote(strconv.Itoa(opts.ValidationDays)))
	fmt.Fprintf(&b, "server_url=%s\n", iniQuote(opts.VulnfrogServerURL))
	b.WriteString("[linux_hosts]\n")
	for _, host := range plan.SupportedHosts {
		if strings.TrimSpace(host.AgentID) == "000" {
			continue
		}
		b.WriteString(iniHostLine(host, true))
	}
	b.WriteString("[unsupported_hosts]\n")
	for _, host := range plan.UnsupportedHosts {
		if strings.TrimSpace(host.AgentID) == "000" {
			continue
		}
		b.WriteString(iniHostLine(host, false))
	}
	return b.String()
}

func iniHostLine(host ClassifiedHost, includeReadiness bool) string {
	parts := []string{
		iniKey(host.AgentID),
		"agent_id=" + iniQuote(host.AgentID),
		"hostname=" + iniQuote(host.Hostname),
		"ip=" + iniQuote(host.IP),
		"os_name=" + iniQuote(host.OSName),
		"os_platform=" + iniQuote(host.OSPlatform),
		"os_version=" + iniQuote(host.OSVersion),
		"arch=" + iniQuote(host.Arch),
		"status=" + iniQuote(host.Status),
	}
	if includeReadiness {
		parts = append(parts, "readiness="+iniQuote(host.Readiness))
	}
	parts = append(parts,
		"safe_target="+iniQuote(strconv.FormatBool(host.SafeTarget)),
		"reason="+iniQuote(host.Reason),
		"wazuh_groups="+iniQuote(strings.Join(host.WazuhGroups, ",")),
		"vulnfrog_tags="+iniQuote(formatTags(host.VulnfrogTags)),
	)
	return strings.Join(parts, " ") + "\n"
}

func renderRolloutScript(plan MigrationPlan, opts PlanOptions) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("set -eu\n")
	b.WriteString("# VulnFrog Wazuh migration rollout for ready Linux endpoints.\n")
	b.WriteString("# Preflight: confirm systemd is running and sudo works on each target before enrollment.\n")
	fmt.Fprintf(&b, "# Keep Wazuh active during the %d-day side-by-side shadow validation window.\n", opts.ValidationDays)
	b.WriteString("# Safe to rerun: vulnfrog enroll ssh preserves an existing agent token and config.\n")
	if opts.VulnfrogServerURL == "" {
		b.WriteString("vulnfrog_url=\"${VULNFROG_URL:?set VULNFROG_URL before running}\"\n")
	} else {
		b.WriteString("vulnfrog_url=" + posixQuote(opts.VulnfrogServerURL) + "\n")
	}
	b.WriteString("export VULNFROG_URL=\"$vulnfrog_url\"\n")
	b.WriteString("ROLLOUT_CONCURRENCY=\"${ROLLOUT_CONCURRENCY:-8}\"\n")
	b.WriteString("case \"$ROLLOUT_CONCURRENCY\" in\n")
	b.WriteString("  ''|*[!0-9]*|0*)\n")
	b.WriteString("    echo \"error: ROLLOUT_CONCURRENCY must be an integer between 1 and 64\" >&2\n")
	b.WriteString("    exit 2\n")
	b.WriteString("    ;;\n")
	b.WriteString("esac\n")
	b.WriteString("if [ \"${#ROLLOUT_CONCURRENCY}\" -gt 2 ] || [ \"$ROLLOUT_CONCURRENCY\" -gt 64 ]; then\n")
	b.WriteString("  echo \"error: ROLLOUT_CONCURRENCY must be an integer between 1 and 64\" >&2\n")
	b.WriteString("  exit 2\n")
	b.WriteString("fi\n")
	b.WriteString("failures=0\n")
	b.WriteString("pending=0\n")
	b.WriteString("pids=\"\"\n")
	b.WriteString("wait_batch() {\n")
	b.WriteString("  for pid in $pids; do\n")
	b.WriteString("    if ! wait \"$pid\"; then\n")
	b.WriteString("      failures=$((failures + 1))\n")
	b.WriteString("    fi\n")
	b.WriteString("  done\n")
	b.WriteString("  pids=\"\"\n")
	b.WriteString("  pending=0\n")
	b.WriteString("}\n")
	readyCount := 0
	for _, host := range plan.SupportedHosts {
		if strings.TrimSpace(host.AgentID) == "000" {
			continue
		}
		if !host.Supported || !host.SafeTarget || host.Readiness != "ready" {
			continue
		}
		target, safe, _ := validateSSHTarget(classifyTarget(host.IP, host.Hostname))
		if !safe {
			continue
		}
		readyCount++
		commentID := shellComment(host.AgentID, 64)
		commentHost := shellComment(host.Hostname, 128)
		commentIP := shellComment(host.IP, 128)
		fmt.Fprintf(&b, "# %s %s %s\n", commentID, commentHost, commentIP)
		var cmd strings.Builder
		cmd.WriteString("vulnfrog enroll ssh --ssh-port ")
		cmd.WriteString(strconv.Itoa(opts.SSHPort))
		if opts.EnableLogs {
			cmd.WriteString(" --enable-logs")
		}
		if opts.EnableEBPF {
			cmd.WriteString(" --enable-ebpf")
		}
		for _, key := range sortedTagKeys(host.VulnfrogTags) {
			value := host.VulnfrogTags[key]
			if err := models.ValidateHostTagKey(key); err != nil {
				continue
			}
			if err := models.ValidateHostTagValue(value); err != nil {
				continue
			}
			cmd.WriteString(" --tag ")
			cmd.WriteString(posixQuote(key + "=" + value))
		}
		cmd.WriteString(" ")
		cmd.WriteString(posixQuote(opts.SSHUser + "@" + target))
		cmd.WriteString(" &\n")
		b.WriteString(cmd.String())
		b.WriteString("pids=\"$pids $!\"\n")
		b.WriteString("pending=$((pending + 1))\n")
		b.WriteString("if [ \"$pending\" -ge \"$ROLLOUT_CONCURRENCY\" ]; then\n")
		b.WriteString("  wait_batch\n")
		b.WriteString("fi\n")
	}
	b.WriteString("if [ \"$pending\" -gt 0 ]; then\n")
	b.WriteString("  wait_batch\n")
	b.WriteString("fi\n")
	b.WriteString("if [ \"$failures\" -gt 0 ]; then\n")
	b.WriteString("  echo \"Rollout completed with $failures failed host enrollments\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	summary := fmt.Sprintf("Rollout complete for %d hosts; keep Wazuh active for %d days of side-by-side shadow validation.", readyCount, opts.ValidationDays)
	b.WriteString("echo " + posixQuote(summary) + "\n")
	return b.String()
}

func sortedTagKeys(tags map[string]string) []string {
	if len(tags) == 0 {
		return nil
	}
	keys := make([]string, 0, len(tags))
	for key := range tags {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func formatTags(tags map[string]string) string {
	keys := sortedTagKeys(tags)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+tags[key])
	}
	return strings.Join(parts, ", ")
}

func posixQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func sanitizeText(raw string, maxRunes int) string {
	s := strings.ToValidUTF8(raw, "?")
	s = strings.ReplaceAll(s, "\u2014", "-")
	s = strings.ReplaceAll(s, "\u2013", "-")
	var b strings.Builder
	count := 0
	lastSpace := false
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f || unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		if r == ' ' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		if maxRunes > 0 && count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

var markdownEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	"|", "&#124;",
)

func markdownCell(raw string) string {
	return markdownEscaper.Replace(sanitizeText(raw, 512))
}

func shellComment(raw string, maxRunes int) string {
	out := sanitizeText(raw, maxRunes)
	if out == "" {
		return "-"
	}
	return out
}

func iniQuote(raw string) string {
	return strconv.Quote(sanitizeText(raw, 512))
}

func iniKey(raw string) string {
	var b strings.Builder
	for _, r := range sanitizeText(raw, 64) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "host"
	}
	return out
}

func dashSafe(raw string) string {
	if !strings.ContainsAny(raw, "\u2013\u2014") {
		return raw
	}
	raw = strings.ReplaceAll(raw, "\u2014", "-")
	return strings.ReplaceAll(raw, "\u2013", "-")
}

func dashSafePlan(plan MigrationPlan) MigrationPlan {
	out := plan
	if plan.Warnings != nil {
		out.Warnings = make([]string, len(plan.Warnings))
		for i, warning := range plan.Warnings {
			out.Warnings[i] = dashSafe(warning)
		}
	}
	if plan.Parity != nil {
		out.Parity = make([]ParityItem, len(plan.Parity))
		for i, item := range plan.Parity {
			item.Capability = dashSafe(item.Capability)
			item.WazuhFeature = dashSafe(item.WazuhFeature)
			item.VulnfrogCap = dashSafe(item.VulnfrogCap)
			item.Status = dashSafe(item.Status)
			item.Notes = dashSafe(item.Notes)
			out.Parity[i] = item
		}
	}
	if plan.SupportedHosts != nil {
		out.SupportedHosts = make([]ClassifiedHost, len(plan.SupportedHosts))
		for i, host := range plan.SupportedHosts {
			out.SupportedHosts[i] = dashSafeHost(host)
		}
	}
	if plan.UnsupportedHosts != nil {
		out.UnsupportedHosts = make([]ClassifiedHost, len(plan.UnsupportedHosts))
		for i, host := range plan.UnsupportedHosts {
			out.UnsupportedHosts[i] = dashSafeHost(host)
		}
	}
	return out
}

func dashSafeHost(host ClassifiedHost) ClassifiedHost {
	host.AgentID = dashSafe(host.AgentID)
	host.Hostname = dashSafe(host.Hostname)
	host.IP = dashSafe(host.IP)
	host.OSName = dashSafe(host.OSName)
	host.OSPlatform = dashSafe(host.OSPlatform)
	host.OSVersion = dashSafe(host.OSVersion)
	host.Arch = dashSafe(host.Arch)
	host.Status = dashSafe(host.Status)
	host.Readiness = dashSafe(host.Readiness)
	host.Reason = dashSafe(host.Reason)
	if host.WazuhGroups != nil {
		groups := make([]string, len(host.WazuhGroups))
		for i, group := range host.WazuhGroups {
			groups[i] = dashSafe(group)
		}
		host.WazuhGroups = groups
	}
	if host.VulnfrogTags != nil {
		tags := make(map[string]string, len(host.VulnfrogTags))
		for key, value := range host.VulnfrogTags {
			tags[dashSafe(key)] = dashSafe(value)
		}
		host.VulnfrogTags = tags
	}
	return host
}

func WriteArtifacts(outDir string, artifacts MigrationArtifacts) error {
	if strings.TrimSpace(outDir) == "" {
		return errors.New("output directory is required")
	}
	clean := filepath.Clean(outDir)
	if err := rejectSymlinkComponents(clean); err != nil {
		return err
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked output directory %q", clean)
	}
	if !info.IsDir() {
		return fmt.Errorf("output path %q is not a directory", clean)
	}
	root, err := os.OpenRoot(clean)
	if err != nil {
		return fmt.Errorf("open output directory: %w", err)
	}
	defer root.Close()
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{name: "parity-report.json", data: artifacts.ParityJSON, mode: 0o600},
		{name: "parity-report.md", data: artifacts.ParityMD, mode: 0o600},
		{name: "inventory.ini", data: artifacts.InventoryINI, mode: 0o600},
		{name: "rollout-parallel.sh", data: artifacts.RolloutSH, mode: 0o700},
	}
	for _, file := range files {
		if err := writeRootFile(root, file.name, file.data, file.mode); err != nil {
			return err
		}
	}
	return nil
}

func rejectSymlinkComponents(path string) error {
	clean := filepath.Clean(path)
	parent := filepath.Dir(clean)
	if parent != clean {
		if err := rejectSymlinkComponents(parent); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
	}
	info, err := os.Lstat(clean)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked output path component %q", clean)
	}
	if !info.IsDir() {
		return fmt.Errorf("output path component %q is not a directory", clean)
	}
	return nil
}

func writeRootFile(root *os.Root, name string, data []byte, mode os.FileMode) error {
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		tmp := tempArtifactName(name)
		file, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if errors.Is(err, fs.ErrExist) {
			lastErr = err
			continue
		}
		if err != nil {
			return err
		}
		if _, err := file.Write(data); err != nil {
			_ = file.Close()
			_ = root.Remove(tmp)
			return err
		}
		if err := file.Chmod(mode); err != nil {
			_ = file.Close()
			_ = root.Remove(tmp)
			return err
		}
		if err := file.Close(); err != nil {
			_ = root.Remove(tmp)
			return err
		}
		if err := root.Rename(tmp, name); err != nil {
			_ = root.Remove(tmp)
			return err
		}
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("could not create temporary artifact file")
	}
	return lastErr
}

func tempArtifactName(name string) string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return "." + name + ".tmp." + hex.EncodeToString(buf[:])
	}
	return "." + name + ".tmp." + strconv.FormatInt(time.Now().UnixNano(), 36)
}
