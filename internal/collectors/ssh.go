package collectors

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const defaultSSHConfigPath = "/etc/ssh/sshd_config"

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
			if key == "match" {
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

	return config
}

func CollectSSH(ctx context.Context) (models.SSHConfig, error) {
	files := map[string]string{}
	ordered := []string{}

	if data, err := os.ReadFile(defaultSSHConfigPath); err == nil {
		files[defaultSSHConfigPath] = string(data)
		ordered = append(ordered, defaultSSHConfigPath)
		if hasSSHInclude(string(data)) {
			dropIns, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
			if err != nil {
				dropIns = nil
			}
			sort.Strings(dropIns)
			for _, path := range dropIns {
				if data, err := os.ReadFile(path); err == nil {
					files[path] = string(data)
				}
			}
		}
	}

	return ParseSSHConfig(files, ordered), nil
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
