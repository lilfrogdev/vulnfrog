package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// MaxFIMFileSize bounds hashing so a huge log or database never stalls a snapshot.
const MaxFIMFileSize = 4 << 20

var DefaultFIMPaths = []string{
	"/etc/passwd",
	"/etc/group",
	"/etc/sudoers",
	"/etc/ssh/sshd_config",
	"/etc/hosts",
	"/etc/crontab",
	"/etc/rc.local",
	"/etc/ld.so.preload",
	"/etc/pam.d/common-auth",
	"/etc/pam.d/sshd",
	"/etc/audit/auditd.conf",
	"/etc/sysctl.conf",
	"/root/.ssh/authorized_keys",
}

var errFIMTooLarge = errors.New("fim: file exceeds max size")

// CollectFIM hashes the default critical files plus any extra paths.
func CollectFIM(ctx context.Context, extraPaths []string) ([]models.FIMEntry, error) {
	return collectFIMPaths(ctx, mergeFIMPaths(DefaultFIMPaths, extraPaths))
}

func collectFIMPaths(ctx context.Context, paths []string) ([]models.FIMEntry, error) {
	buf := make([]byte, 32<<10)
	entries := make([]models.FIMEntry, 0, len(paths))
	hasUnknown := false
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return entries, err
		}
		entry := collectFIMEntry(path, buf)
		if entry.Observation != nil && entry.Observation.State == models.ObservationStateUnknown &&
			(entry.Observation.Reason == models.ObservationReasonDenied || entry.Observation.Reason == models.ObservationReasonPartial) {
			hasUnknown = true
		}
		entries = append(entries, entry)
	}
	if hasUnknown {
		return entries, statusError(models.CollectorStatusPartial, errors.New("fim: one or more files could not be inspected"))
	}
	return entries, nil
}

func fimObservation(state, reason, detail string, now time.Time) *models.Observation {
	observedAt := now
	return &models.Observation{
		State:         state,
		Reason:        reason,
		SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt:    &observedAt,
		Detail:        detail,
	}
}

func collectFIMEntry(path string, buf []byte) models.FIMEntry {
	now := time.Now().UTC()
	entry := models.FIMEntry{Path: path}
	info, err := os.Stat(path)
	if err != nil {
		entry.MissingReason = fimMissingReason(err)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			entry.Observation = fimObservation(models.ObservationStateAbsent, "", "", now)
		case errors.Is(err, fs.ErrPermission):
			entry.Observation = fimObservation(models.ObservationStateUnknown, models.ObservationReasonDenied, "", now)
		default:
			entry.Observation = fimObservation(models.ObservationStateUnknown, models.ObservationReasonPartial, "", now)
		}
		return entry
	}

	entry.Exists = true
	entry.Size = info.Size()
	entry.Mode = fmt.Sprintf("%04o", fimMode(info))
	entry.ModTime = info.ModTime().UTC()
	entry.UID, entry.GID = fimOwner(info)

	if info.IsDir() {
		entry.Exists = false
		entry.MissingReason = "is_directory"
		entry.Observation = fimObservation(models.ObservationStateUnknown, models.ObservationReasonUnsupported, "", now)
		return entry
	}
	if !info.Mode().IsRegular() {
		entry.Exists = false
		entry.MissingReason = "not_regular_file"
		entry.Observation = fimObservation(models.ObservationStateUnknown, models.ObservationReasonUnsupported, "", now)
		return entry
	}
	if info.Size() > MaxFIMFileSize {
		entry.MissingReason = "exceeds_max_size"
		entry.Observation = fimObservation(models.ObservationStatePresent, "", "", now)
		return entry
	}

	sum, n, err := hashFIMFile(path, buf)
	switch {
	case errors.Is(err, errFIMTooLarge):
		entry.Size = n
		entry.MissingReason = "exceeds_max_size"
		entry.Observation = fimObservation(models.ObservationStatePresent, "", "", now)
	case errors.Is(err, fs.ErrPermission):
		entry.MissingReason = "permission_denied"
		entry.Observation = fimObservation(models.ObservationStateUnknown, models.ObservationReasonDenied, "", now)
	case err != nil:
		entry.MissingReason = "error"
		entry.Observation = fimObservation(models.ObservationStateUnknown, models.ObservationReasonPartial, "", now)
	default:
		if n != entry.Size {
			entry.Size = n
		}
		entry.SHA256 = sum
		entry.MissingReason = ""
		entry.Observation = fimObservation(models.ObservationStatePresent, "", "", now)
	}
	return entry
}

// hashFIMFile streams a bounded hash and never keeps file contents.
func hashFIMFile(path string, buf []byte) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()

	digest := sha256.New()
	n, err := io.CopyBuffer(digest, io.LimitReader(file, MaxFIMFileSize+1), buf)
	if err != nil {
		return "", n, err
	}
	if n > MaxFIMFileSize {
		return "", n, errFIMTooLarge
	}
	return hex.EncodeToString(digest.Sum(nil)), n, nil
}

func fimMissingReason(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "not_found"
	case errors.Is(err, fs.ErrPermission):
		return "permission_denied"
	default:
		return "error"
	}
}

// fimMode returns the full 12-bit permission and special bits as a Unix mode.
func fimMode(info os.FileInfo) uint32 {
	mode := uint32(info.Mode().Perm())
	if info.Mode()&os.ModeSetuid != 0 {
		mode |= 0o4000
	}
	if info.Mode()&os.ModeSetgid != 0 {
		mode |= 0o2000
	}
	if info.Mode()&os.ModeSticky != 0 {
		mode |= 0o1000
	}
	return mode
}

func mergeFIMPaths(defaults, extra []string) []string {
	paths := make([]string, 0, len(defaults)+len(extra))
	seen := make(map[string]bool, len(defaults)+len(extra))
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || path == "." || seen[path] {
			return
		}
		seen[path] = true
		paths = append(paths, path)
	}
	for _, path := range defaults {
		add(path)
	}
	for _, path := range extra {
		add(path)
	}
	return paths
}
