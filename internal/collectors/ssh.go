package collectors

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	defaultSSHConfigPath = "/etc/ssh/sshd_config"
	maxSSHConfigFiles    = 64
	sshdEffectiveTimeout = time.Second
)

var sshDefaults = map[string]string{
	"permitrootlogin":        "prohibit-password",
	"passwordauthentication": "yes",
	"pubkeyauthentication":   "yes",
	"permitemptypasswords":   "no",
	"x11forwarding":          "no",
}

func ParseSSHConfig(files map[string]string, orderedPaths []string) models.SSHConfig {
	config := models.SSHConfig{
		Port:                   22,
		PermitRootLogin:        sshDefaults["permitrootlogin"],
		PasswordAuthentication: sshDefaults["passwordauthentication"],
		PubkeyAuthentication:   sshDefaults["pubkeyauthentication"],
		PermitEmptyPasswords:   sshDefaults["permitemptypasswords"],
		MaxAuthTries:           6,
		X11Forwarding:          sshDefaults["x11forwarding"],
	}

	values := map[string]string{}
	allowUsers := []string{}
	configFiles := []string{}
	visited := map[string]bool{}
	seenDirectives := map[string]bool{}
	hasMatchBlocks := false

	var process func(path string)
	process = func(path string) {
		content, ok := files[path]
		if !ok || visited[path] {
			return
		}
		visited[path] = true
		configFiles = append(configFiles, path)

		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.Index(line, " #"); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}

			key, value := splitSSHDirective(line)
			if key == "" {
				continue
			}
			seenDirectives[key] = true
			if key == "match" {
				hasMatchBlocks = true
				break
			}
			if key == "include" {
				for _, pattern := range strings.Fields(value) {
					for _, include := range expandSSHInclude(pattern, files) {
						process(include)
					}
				}
				continue
			}
			if key == "allowusers" {
				allowUsers = append(allowUsers, strings.Fields(value)...)
				continue
			}
			if _, exists := values[key]; !exists {
				values[key] = value
			}
		}
	}

	root := ""
	if _, ok := files[defaultSSHConfigPath]; ok {
		root = defaultSSHConfigPath
	} else if len(orderedPaths) > 0 {
		root = orderedPaths[0]
	}
	if root != "" {
		process(root)
	}
	if value, ok := values["port"]; ok {
		if fields := strings.Fields(value); len(fields) > 0 {
			if port, err := strconv.Atoi(fields[0]); err == nil && port > 0 && port <= 65535 {
				config.Port = port
			}
		}
	}
	if value, ok := values["permitrootlogin"]; ok {
		config.PermitRootLogin = strings.ToLower(value)
	}
	if value, ok := values["passwordauthentication"]; ok {
		config.PasswordAuthentication = strings.ToLower(value)
	}
	if value, ok := values["pubkeyauthentication"]; ok {
		config.PubkeyAuthentication = strings.ToLower(value)
	}
	if value, ok := values["permitemptypasswords"]; ok {
		config.PermitEmptyPasswords = strings.ToLower(value)
	}
	if value, ok := values["maxauthtries"]; ok {
		if fields := strings.Fields(value); len(fields) > 0 {
			if tries, err := strconv.Atoi(fields[0]); err == nil && tries > 0 {
				config.MaxAuthTries = tries
			}
		}
	}
	if value, ok := values["x11forwarding"]; ok {
		config.X11Forwarding = strings.ToLower(value)
	}

	if len(allowUsers) > 0 {
		config.AllowUsers = allowUsers
	}
	if len(configFiles) > 0 {
		config.Present = true
		config.ConfigFiles = configFiles
	}
	config.HasMatchBlocks = hasMatchBlocks
	if len(seenDirectives) > 0 {
		directives := make([]string, 0, len(seenDirectives))
		for key := range seenDirectives {
			directives = append(directives, key)
		}
		sort.Strings(directives)
		config.ExplicitDirectives = directives
	}

	return config
}

func CollectSSH(ctx context.Context) (models.SSHConfig, error) {
	return collectSSHFromRoot(ctx, "/")
}

func collectSSHFromRoot(ctx context.Context, root string) (models.SSHConfig, error) {
	if root == "" {
		root = "/"
	}
	root = filepath.Clean(root)
	logicalFromDisk := func(disk string) string {
		if root == "/" || root == "." {
			return disk
		}
		trimmed := strings.TrimPrefix(disk, root)
		if trimmed == "" {
			return "/"
		}
		if !strings.HasPrefix(trimmed, "/") {
			return "/" + trimmed
		}
		return trimmed
	}
	diskPath := func(logical string) string {
		if root == "/" || root == "." {
			return logical
		}
		return filepath.Join(root, strings.TrimPrefix(logical, "/"))
	}

	files := map[string]string{}
	ordered := []string{}
	unreadable := map[string]bool{}
	visited := map[string]bool{}
	queue := []string{}

	if data, err := os.ReadFile(diskPath(defaultSSHConfigPath)); err == nil {
		files[defaultSSHConfigPath] = string(data)
		ordered = append(ordered, defaultSSHConfigPath)
		queue = append(queue, defaultSSHConfigPath)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return ParseSSHConfig(nil, nil), statusError(models.CollectorStatusUnavailable, fmt.Errorf("ssh config unreadable: %w", err))
	}
	visited[defaultSSHConfigPath] = true

	for len(queue) > 0 {
		if ctx.Err() != nil {
			return ParseSSHConfig(files, ordered), statusError(models.CollectorStatusUnavailable, ctx.Err())
		}
		logical := queue[0]
		queue = queue[1:]
		content, ok := files[logical]
		if !ok {
			continue
		}
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.Index(line, " #"); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			key, value := splitSSHDirective(line)
			if key == "match" {
				break
			}
			if key != "include" {
				continue
			}
			for _, field := range strings.Fields(value) {
				patterns := []string{field}
				if !filepath.IsAbs(field) {
					patterns = append(patterns, filepath.Join("/etc/ssh", field))
				}
				for _, pattern := range patterns {
					if dir, ok := sshPatternStaticDir(pattern); ok && filepath.IsAbs(dir) {
						if _, err := os.ReadDir(diskPath(dir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
							unreadable[pattern] = true
							continue
						}
					}
					matches, err := filepath.Glob(diskPath(pattern))
					if err != nil {
						unreadable[pattern] = true
						continue
					}
					for _, match := range matches {
						logicalMatch := logicalFromDisk(match)
						if visited[logicalMatch] {
							continue
						}
						info, statErr := os.Stat(match)
						if statErr != nil {
							if !errors.Is(statErr, fs.ErrNotExist) {
								unreadable[logicalMatch] = true
							}
							continue
						}
						if info.IsDir() {
							continue
						}
						visited[logicalMatch] = true
						if len(ordered) >= maxSSHConfigFiles {
							unreadable[pattern] = true
							continue
						}
						data, readErr := os.ReadFile(match)
						if readErr != nil {
							unreadable[logicalMatch] = true
							continue
						}
						files[logicalMatch] = string(data)
						ordered = append(ordered, logicalMatch)
						queue = append(queue, logicalMatch)
					}
				}
			}
		}
	}

	config := ParseSSHConfig(files, ordered)
	if len(unreadable) > 0 {
		includes := make([]string, 0, len(unreadable))
		for path := range unreadable {
			includes = append(includes, path)
		}
		sort.Strings(includes)
		config.UnreadableIncludes = includes
	}
	if len(config.UnreadableIncludes) > 0 {
		return config, statusError(models.CollectorStatusPartial,
			fmt.Errorf("ssh config includes unreadable: %s", strings.Join(config.UnreadableIncludes, ", ")))
	}
	if config.HasMatchBlocks {
		return config, statusError(models.CollectorStatusPartial,
			errors.New("ssh config contains Match blocks requiring conditional evaluation"))
	}
	if !config.Present {
		if _, found := lookupSafeBinary("sshd"); found {
			return config, statusError(models.CollectorStatusUnavailable, errors.New("ssh config missing while sshd binary present"))
		}
		return config, statusError(models.CollectorStatusUnsupported, errors.New("ssh daemon not configured"))
	}
	if _, found := lookupSafeBinary("sshd"); found && ctx.Err() == nil {
		tctx := ctx
		var cancel context.CancelFunc
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > sshdEffectiveTimeout {
			tctx, cancel = context.WithTimeout(ctx, sshdEffectiveTimeout)
			defer cancel()
		}
		out, truncated, err := runCommandCappedStatus(tctx, 64<<10, "sshd", "-T")
		if err != nil {
			return config, statusError(models.CollectorStatusPartial, fmt.Errorf("sshd -T failed: %w", err))
		}
		if truncated {
			return config, truncatedStatusError(models.CollectorStatusPartial, errors.New("sshd -T output truncated"))
		}
		if len(out) == 0 {
			return config, statusError(models.CollectorStatusPartial, errors.New("sshd -T returned no output"))
		}
		applySSHDEffective(string(out), &config)
		config.EffectiveObserved = true
	}
	return config, nil
}

// applySSHDEffective applies parsed sshd -T output to the observed config.
func applySSHDEffective(output string, config *models.SSHConfig) {
	values := map[string]string{}
	allowUsers := []string{}
	seenAllowUsers := false
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		key, value := splitSSHDirective(line)
		switch key {
		case "port", "permitrootlogin", "passwordauthentication", "pubkeyauthentication",
			"permitemptypasswords", "maxauthtries", "x11forwarding":
			values[key] = value
		case "allowusers":
			seenAllowUsers = true
			allowUsers = append(allowUsers, strings.Fields(value)...)
		}
	}
	if value, ok := values["port"]; ok {
		if fields := strings.Fields(value); len(fields) > 0 {
			if port, err := strconv.Atoi(fields[0]); err == nil && port > 0 && port <= 65535 {
				config.Port = port
			}
		}
	}
	if value, ok := values["permitrootlogin"]; ok {
		config.PermitRootLogin = strings.ToLower(value)
	}
	if value, ok := values["passwordauthentication"]; ok {
		config.PasswordAuthentication = strings.ToLower(value)
	}
	if value, ok := values["pubkeyauthentication"]; ok {
		config.PubkeyAuthentication = strings.ToLower(value)
	}
	if value, ok := values["permitemptypasswords"]; ok {
		config.PermitEmptyPasswords = strings.ToLower(value)
	}
	if value, ok := values["maxauthtries"]; ok {
		if fields := strings.Fields(value); len(fields) > 0 {
			if tries, err := strconv.Atoi(fields[0]); err == nil && tries > 0 {
				config.MaxAuthTries = tries
			}
		}
	}
	if value, ok := values["x11forwarding"]; ok {
		config.X11Forwarding = strings.ToLower(value)
	}
	if seenAllowUsers {
		config.AllowUsers = allowUsers
	}
	directiveSet := map[string]bool{}
	for _, directive := range config.ExplicitDirectives {
		directiveSet[directive] = true
	}
	for key := range values {
		directiveSet[key] = true
	}
	if seenAllowUsers {
		directiveSet["allowusers"] = true
	}
	if len(directiveSet) > 0 {
		directives := make([]string, 0, len(directiveSet))
		for key := range directiveSet {
			directives = append(directives, key)
		}
		sort.Strings(directives)
		config.ExplicitDirectives = directives
	}
}

func sshPatternStaticDir(pattern string) (string, bool) {
	if idx := strings.IndexAny(pattern, "*?[\\"); idx >= 0 {
		prefix := pattern[:idx]
		if prefix == "" {
			return "", false
		}
		if strings.HasSuffix(prefix, "/") {
			return filepath.Clean(prefix), true
		}
		return filepath.Dir(prefix), true
	}
	return filepath.Dir(pattern), true
}

func hasSSHInclude(content string) bool {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if key, _ := splitSSHDirective(line); key == "include" {
			return true
		}
	}
	return false
}

func splitSSHDirective(line string) (string, string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", ""
	}

	key := fields[0]
	value := ""
	if idx := strings.Index(key, "="); idx >= 0 {
		value = key[idx+1:]
		key = key[:idx]
		if len(fields) > 1 {
			value += " " + strings.Join(fields[1:], " ")
		}
	} else if len(fields) > 1 {
		value = strings.Join(fields[1:], " ")
		if strings.HasPrefix(value, "=") {
			value = strings.TrimSpace(value[1:])
		}
	}

	return strings.ToLower(key), strings.TrimSpace(value)
}

func expandSSHInclude(pattern string, files map[string]string) []string {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return nil
	}

	patterns := []string{pattern}
	if !filepath.IsAbs(pattern) {
		patterns = append(patterns, filepath.Join("/etc/ssh", pattern))
	}

	matches := []string{}
	for path := range files {
		for _, candidate := range patterns {
			if ok, err := filepath.Match(candidate, path); err == nil && ok {
				matches = append(matches, path)
				break
			}
		}
	}
	sort.Strings(matches)
	return matches
}
