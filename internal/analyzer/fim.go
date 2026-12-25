package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

const (
	SSHBruteforceThreshold   = 10
	SSHBruteforceQuietWindow = 24 * time.Hour

	ldSoPreloadPath = "/etc/ld.so.preload"
	sshActorCap     = 5
)

var fimCriticalPaths = map[string]struct{}{
	"/etc/ld.so.preload":         {},
	"/etc/sudoers":               {},
	"/etc/passwd":                {},
	"/root/.ssh/authorized_keys": {},
}

var fimPermissionCriticalPaths = map[string]struct{}{
	"/etc/sudoers":               {},
	"/etc/ssh/sshd_config":       {},
	"/root/.ssh/authorized_keys": {},
}

type fimChange struct {
	Path     string
	Kind     string
	Change   string
	Severity models.Severity
	Prev     models.FIMEntry
	Curr     models.FIMEntry
}

// EvaluateFIM reports integrity changes and suspicious files present in a snapshot.
func EvaluateFIM(workspaceID string, host models.Host, snap models.Snapshot, prev *models.Snapshot, suppressions []models.Suppression) ([]models.Finding, []models.DriftEvent, []models.SecurityLogEvent) {
	now := time.Now().UTC()
	hostname := host.Hostname
	if hostname == "" {
		hostname = snap.Facts.Host.Hostname
	}

	findings := make([]models.Finding, 0)
	logs := make([]models.SecurityLogEvent, 0)

	for _, entry := range fimEntryMap(snap.Facts.FIM) {
		if entry.Path != ldSoPreloadPath || !entry.Exists {
			continue
		}
		findings = append(findings, models.Finding{
			ID:          id.New("fnd"),
			WorkspaceID: workspaceID,
			HostID:      host.ID,
			Hostname:    hostname,
			SnapshotID:  snap.ID,
			Fingerprint: Fingerprint(host.ID, RuleFIMLdSoPreloadPresent, entry.Path),
			RuleID:      RuleFIMLdSoPreloadPresent,
			Category:    models.CategoryFIM,
			Severity:    models.SeverityCritical,
			Status:      models.FindingStatusOpen,
			Title:       "Suspicious /etc/ld.so.preload file detected",
			Description: "/etc/ld.so.preload forces the dynamic linker to load an arbitrary shared object into every process, a common technique for hiding rootkits and intercepting credentials.",
			Evidence: map[string]any{
				"path":   entry.Path,
				"sha256": entry.SHA256,
				"mode":   entry.Mode,
				"uid":    entry.UID,
				"gid":    entry.GID,
				"size":   entry.Size,
			},
			Remediation:    "Inspect the referenced library, remove /etc/ld.so.preload if it is not expected, and investigate the host for compromise.",
			RemediationCmd: "sudo cat /etc/ld.so.preload && sudo rm -f /etc/ld.so.preload",
			Service:        entry.Path,
			Controls:       ControlsForRule(RuleFIMLdSoPreloadPresent, string(models.CategoryFIM)),
			FirstSeenAt:    now,
			LastSeenAt:     now,
		})
	}

	var drift []models.DriftEvent
	if prev != nil && snap.Facts.CollectorAuthoritative("fim") && prev.Facts.CollectorReportFor("fim").Status != models.CollectorStatusPartial {
		changes := fimChanges(prev, snap)
		drift = fimDriftEvents(workspaceID, host, hostname, prev.ID, snap.ID, changes, now)
		for _, change := range changes {
			if change.Path != ldSoPreloadPath || change.Change != "added" {
				findings = append(findings, fimFinding(workspaceID, host, hostname, snap.ID, change, now))
			}
			logs = append(logs, fimLogEvent(workspaceID, host, hostname, change, now))
		}
	}

	applyFIMSuppressions(findings, host.ID, suppressions, now)
	return findings, drift, logs
}

// fimChanges compares FIM entries between snapshots, sorted by path.
func fimChanges(prev *models.Snapshot, curr models.Snapshot) []fimChange {
	if prev == nil {
		return nil
	}
	prevEntries := fimEntryMap(prev.Facts.FIM)
	currEntries := fimEntryMap(curr.Facts.FIM)

	paths := make([]string, 0, len(prevEntries)+len(currEntries))
	for path := range prevEntries {
		paths = append(paths, path)
	}
	for path := range currEntries {
		if _, ok := prevEntries[path]; !ok {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)

	prevHadFIM := len(prev.Facts.FIM) > 0
	currHadFIM := len(curr.Facts.FIM) > 0

	changes := make([]fimChange, 0, len(paths))
	for _, path := range paths {
		prevEntry, prevOK := prevEntries[path]
		currEntry, currOK := currEntries[path]
		prevExists := prevOK && prevEntry.Exists
		currExists := currOK && currEntry.Exists

		switch {
		case prevExists && currExists:
			switch {
			case (prevEntry.SHA256 != "" && currEntry.SHA256 != "" && prevEntry.SHA256 != currEntry.SHA256) ||
				(prevEntry.SHA256 != "" && currEntry.SHA256 == ""):
				changes = append(changes, fimChange{
					Path:     path,
					Kind:     "fim_modified",
					Change:   "modified",
					Severity: fimModifiedSeverity(path),
					Prev:     prevEntry,
					Curr:     currEntry,
				})
			case (prevEntry.Mode != "" && currEntry.Mode != "" && prevEntry.Mode != currEntry.Mode) ||
				prevEntry.UID != currEntry.UID || prevEntry.GID != currEntry.GID:
				changes = append(changes, fimChange{
					Path:     path,
					Kind:     "fim_mode_changed",
					Change:   "mode_changed",
					Severity: fimModeSeverity(path),
					Prev:     prevEntry,
					Curr:     currEntry,
				})
			}
		case !prevExists && currExists && prevHadFIM:
			severity := models.SeverityHigh
			if path == ldSoPreloadPath {
				severity = models.SeverityCritical
			}
			changes = append(changes, fimChange{
				Path:     path,
				Kind:     "fim_added",
				Change:   "added",
				Severity: severity,
				Curr:     currEntry,
			})
		case prevExists && !currExists && currHadFIM:
			changes = append(changes, fimChange{
				Path:     path,
				Kind:     "fim_removed",
				Change:   "removed",
				Severity: models.SeverityHigh,
				Prev:     prevEntry,
			})
		}
	}
	return changes
}

func fimEntryMap(entries []models.FIMEntry) map[string]models.FIMEntry {
	out := make(map[string]models.FIMEntry, len(entries))
	for _, entry := range entries {
		out[entry.Path] = entry
	}
	return out
}

func fimModifiedSeverity(path string) models.Severity {
	if _, ok := fimCriticalPaths[path]; ok {
		return models.SeverityCritical
	}
	return models.SeverityHigh
}

func fimModeSeverity(path string) models.Severity {
	if _, ok := fimPermissionCriticalPaths[path]; ok {
		return models.SeverityHigh
	}
	return models.SeverityMedium
}

func fimDriftEvents(workspaceID string, host models.Host, hostname, prevID, currID string, changes []fimChange, now time.Time) []models.DriftEvent {
	events := make([]models.DriftEvent, 0, len(changes))
	for _, change := range changes {
		events = append(events, models.DriftEvent{
			ID:             id.New("drift"),
			WorkspaceID:    workspaceID,
			HostID:         host.ID,
			Hostname:       hostname,
			PrevSnapshotID: prevID,
			CurrSnapshotID: currID,
			Kind:           change.Kind,
			Severity:       change.Severity,
			Title:          fimDriftTitle(change),
			Detail:         fimDriftDetail(change),
			Metadata:       fimDriftMetadata(change),
			CreatedAt:      now,
		})
	}
	return events
}

func fimDriftTitle(change fimChange) string {
	switch change.Change {
	case "modified":
		return fmt.Sprintf("Critical file modified: %s", change.Path)
	case "mode_changed":
		return fmt.Sprintf("Critical file permissions changed: %s", change.Path)
	case "added":
		return fmt.Sprintf("Critical file added: %s", change.Path)
	default:
		return fmt.Sprintf("Critical file removed: %s", change.Path)
	}
}

func fimDriftDetail(change fimChange) string {
	switch change.Change {
	case "modified":
		return fmt.Sprintf("%s SHA-256 changed from %s to %s.", change.Path, change.Prev.SHA256, change.Curr.SHA256)
	case "mode_changed":
		return fmt.Sprintf("%s mode changed from %s to %s (uid %d -> %d, gid %d -> %d).", change.Path, change.Prev.Mode, change.Curr.Mode, change.Prev.UID, change.Curr.UID, change.Prev.GID, change.Curr.GID)
	case "added":
		return fmt.Sprintf("%s was added to the monitored set.", change.Path)
	default:
		return fmt.Sprintf("%s is no longer present on the host.", change.Path)
	}
}

func fimDriftMetadata(change fimChange) map[string]any {
	metadata := map[string]any{"path": change.Path, "change": change.Change}
	switch change.Change {
	case "modified":
		metadata["prev_sha256"] = change.Prev.SHA256
		metadata["curr_sha256"] = change.Curr.SHA256
		metadata["prev_mode"] = change.Prev.Mode
		metadata["curr_mode"] = change.Curr.Mode
		metadata["uid"] = change.Curr.UID
		metadata["gid"] = change.Curr.GID
	case "mode_changed":
		metadata["prev_mode"] = change.Prev.Mode
		metadata["curr_mode"] = change.Curr.Mode
		metadata["prev_uid"] = change.Prev.UID
		metadata["curr_uid"] = change.Curr.UID
		metadata["prev_gid"] = change.Prev.GID
		metadata["curr_gid"] = change.Curr.GID
	case "added":
		metadata["sha256"] = change.Curr.SHA256
		metadata["mode"] = change.Curr.Mode
	default:
		metadata["prev_sha256"] = change.Prev.SHA256
		metadata["prev_mode"] = change.Prev.Mode
	}
	return metadata
}

func fimFinding(workspaceID string, host models.Host, hostname, snapshotID string, change fimChange, now time.Time) models.Finding {
	evidence := map[string]any{
		"path":   change.Path,
		"change": change.Change,
	}
	switch change.Change {
	case "modified":
		evidence["prev_sha256"] = change.Prev.SHA256
		evidence["curr_sha256"] = change.Curr.SHA256
		evidence["prev_mode"] = change.Prev.Mode
		evidence["mode"] = change.Curr.Mode
		evidence["prev_uid"] = change.Prev.UID
		evidence["uid"] = change.Curr.UID
		evidence["prev_gid"] = change.Prev.GID
		evidence["gid"] = change.Curr.GID
	case "mode_changed":
		evidence["prev_mode"] = change.Prev.Mode
		evidence["curr_mode"] = change.Curr.Mode
		evidence["prev_uid"] = change.Prev.UID
		evidence["curr_uid"] = change.Curr.UID
		evidence["prev_gid"] = change.Prev.GID
		evidence["curr_gid"] = change.Curr.GID
	case "added":
		evidence["sha256"] = change.Curr.SHA256
		evidence["mode"] = change.Curr.Mode
		evidence["uid"] = change.Curr.UID
		evidence["gid"] = change.Curr.GID
	default:
		evidence["prev_sha256"] = change.Prev.SHA256
		evidence["prev_mode"] = change.Prev.Mode
	}

	return models.Finding{
		ID:             id.New("fnd"),
		WorkspaceID:    workspaceID,
		HostID:         host.ID,
		Hostname:       hostname,
		SnapshotID:     snapshotID,
		Fingerprint:    Fingerprint(host.ID, RuleFIMCriticalFileChanged, change.Path),
		RuleID:         RuleFIMCriticalFileChanged,
		Category:       models.CategoryFIM,
		Severity:       change.Severity,
		Status:         models.FindingStatusOpen,
		Title:          fimFindingTitle(change),
		Description:    fimFindingDescription(change),
		Evidence:       evidence,
		Remediation:    "Verify the change was authorized, then restore the expected contents or permissions and investigate how the modification occurred.",
		RemediationCmd: fmt.Sprintf("sudo stat %s", shellQuote(change.Path)),
		Service:        change.Path,
		Controls:       ControlsForRule(RuleFIMCriticalFileChanged, string(models.CategoryFIM)),
		FirstSeenAt:    now,
		LastSeenAt:     now,
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func fimFindingTitle(change fimChange) string {
	switch change.Change {
	case "modified":
		return fmt.Sprintf("Monitored file modified: %s", change.Path)
	case "mode_changed":
		return fmt.Sprintf("Monitored file permissions changed: %s", change.Path)
	case "added":
		return fmt.Sprintf("Monitored file added: %s", change.Path)
	default:
		return fmt.Sprintf("Monitored file removed: %s", change.Path)
	}
}

func fimFindingDescription(change fimChange) string {
	switch change.Change {
	case "modified":
		return fmt.Sprintf("%s changed its SHA-256 from %s to %s between snapshots, indicating an unreviewed modification to a security-relevant file.", change.Path, change.Prev.SHA256, change.Curr.SHA256)
	case "mode_changed":
		return fmt.Sprintf("%s changed ownership or permissions (mode %s -> %s, uid %d -> %d, gid %d -> %d), which may weaken access controls.", change.Path, change.Prev.Mode, change.Curr.Mode, change.Prev.UID, change.Curr.UID, change.Prev.GID, change.Curr.GID)
	case "added":
		return fmt.Sprintf("%s appeared on a host where it was previously absent, which can indicate persistence or tampering.", change.Path)
	default:
		return fmt.Sprintf("%s was present in the previous snapshot and is now missing, which can indicate tampering or accidental removal.", change.Path)
	}
}

func fimLogEvent(workspaceID string, host models.Host, hostname string, change fimChange, now time.Time) models.SecurityLogEvent {
	fields := map[string]string{"path": change.Path, "change": change.Change}
	var message string
	switch change.Change {
	case "modified":
		message = fmt.Sprintf("Critical file modified: %s (sha256 %s -> %s)", change.Path, change.Prev.SHA256, change.Curr.SHA256)
		fields["prev_sha256"] = change.Prev.SHA256
		fields["curr_sha256"] = change.Curr.SHA256
	case "mode_changed":
		message = fmt.Sprintf("Critical file permissions changed: %s (mode %s -> %s)", change.Path, change.Prev.Mode, change.Curr.Mode)
		fields["prev_mode"] = change.Prev.Mode
		fields["curr_mode"] = change.Curr.Mode
		fields["uid"] = fmt.Sprintf("%d", change.Curr.UID)
		fields["gid"] = fmt.Sprintf("%d", change.Curr.GID)
	case "added":
		message = fmt.Sprintf("Critical file added: %s", change.Path)
		fields["sha256"] = change.Curr.SHA256
	default:
		message = fmt.Sprintf("Critical file removed: %s", change.Path)
		fields["prev_sha256"] = change.Prev.SHA256
	}

	return models.SecurityLogEvent{
		ID:          id.New("log"),
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    hostname,
		Timestamp:   now,
		Source:      "fim",
		Category:    "fim_change",
		Severity:    change.Severity,
		Process:     "vulnfrog-fim",
		Message:     message,
		Fields:      fields,
	}
}

func applyFIMSuppressions(findings []models.Finding, hostID string, suppressions []models.Suppression, now time.Time) {
	for i := range findings {
		for j := range suppressions {
			suppression := suppressions[j]
			if suppression.Fingerprint != findings[i].Fingerprint {
				continue
			}
			if suppression.HostID != "" && suppression.HostID != hostID {
				continue
			}
			if suppression.ExpiresAt != nil && !suppression.ExpiresAt.After(now) {
				continue
			}
			findings[i].Status = models.FindingStatusSuppressed
			findings[i].Suppression = &suppression
			break
		}
	}
}

func SSHBruteforceQuietWindowForPolicy(policy *models.Policy) time.Duration {
	return time.Duration(notification.EffectiveSSHQuietHours(policy)) * time.Hour
}

// DetectLogAnomalies flags source IPs with a burst of failed SSH authentications.
func DetectLogAnomalies(workspaceID string, host models.Host, events []models.SecurityLogEvent, now time.Time) []models.Finding {
	return DetectLogAnomaliesWithPolicy(workspaceID, host, events, nil, now)
}

func DetectLogAnomaliesWithPolicy(workspaceID string, host models.Host, events []models.SecurityLogEvent, policy *models.Policy, now time.Time) []models.Finding {
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	threshold := notification.EffectiveSSHFailedThreshold(policy)

	counts := make(map[string]int)
	actors := make(map[string]map[string]struct{})
	for _, event := range events {
		if !strings.EqualFold(strings.TrimSpace(event.Category), "ssh_failed") {
			continue
		}
		srcIP := strings.TrimSpace(event.SrcIP)
		if srcIP == "" {
			continue
		}
		counts[srcIP]++
		if actor := strings.TrimSpace(event.Actor); actor != "" {
			if actors[srcIP] == nil {
				actors[srcIP] = make(map[string]struct{})
			}
			actors[srcIP][actor] = struct{}{}
		}
	}

	ips := make([]string, 0, len(counts))
	for srcIP, count := range counts {
		if count >= threshold {
			ips = append(ips, srcIP)
		}
	}
	sort.Strings(ips)

	findings := make([]models.Finding, 0, len(ips))
	for _, srcIP := range ips {
		count := counts[srcIP]
		sampleActors := make([]string, 0, len(actors[srcIP]))
		for actor := range actors[srcIP] {
			sampleActors = append(sampleActors, actor)
		}
		sort.Strings(sampleActors)
		sampleActors = sample(sampleActors, sshActorCap)

		targets := "unspecified accounts"
		if len(sampleActors) > 0 {
			targets = strings.Join(sampleActors, ", ")
		}
		findings = append(findings, models.Finding{
			ID:          id.New("fnd"),
			WorkspaceID: workspaceID,
			HostID:      host.ID,
			Hostname:    host.Hostname,
			Fingerprint: Fingerprint(host.ID, RuleLogsSSHBruteforce, srcIP),
			RuleID:      RuleLogsSSHBruteforce,
			Category:    models.CategoryLogs,
			Severity:    models.SeverityHigh,
			Status:      models.FindingStatusOpen,
			Title:       fmt.Sprintf("SSH brute-force burst from %s", srcIP),
			Description: fmt.Sprintf("%d failed SSH authentication attempts from %s targeted accounts: %s.", count, srcIP, targets),
			Evidence: map[string]any{
				"src_ip":       srcIP,
				"failed_count": count,
				"actors":       sampleActors,
			},
			Remediation: "Block the offending source address and enforce key-only SSH authentication with connection rate limiting.",
			Controls:    ControlsForRule(RuleLogsSSHBruteforce, string(models.CategoryLogs)),
			Service:     "ssh",
			Port:        22,
			FirstSeenAt: now,
			LastSeenAt:  now,
		})
	}
	return findings
}
