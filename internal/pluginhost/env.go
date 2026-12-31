package pluginhost

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

var envNameRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func baseEnv(name string) bool {
	switch name {
	case "PATH", "HOME", "TMPDIR", "LANG", "TZ":
		return true
	}
	return false
}

func ValidateAllowedEnvName(name string) error {
	if !envNameRE.MatchString(name) || baseEnv(name) {
		return fmt.Errorf("invalid or reserved plugin environment variable %q", name)
	}
	switch name {
	case "GODEBUG", "GOFIPS140", "IFS", "BASH_ENV", "ENV":
		return fmt.Errorf("forbidden plugin environment variable %q", name)
	}
	for _, prefix := range []string{"VULNFROG_", "LD_", "DYLD_", "OIDC_", "SCIM_", "DATABASE_", "DB_", "SESSION_", "PROOF_"} {
		if strings.HasPrefix(name, prefix) {
			return fmt.Errorf("forbidden plugin environment variable %q", name)
		}
	}
	return nil
}

func ScrubChildEnv(hostEnv []string, allowed []string, extra map[string]string) []string {
	pass := make(map[string]bool)
	for _, k := range allowed {
		if ValidateAllowedEnvName(k) == nil {
			pass[k] = true
		}
	}
	values := make(map[string]string)
	for _, pair := range hostEnv {
		k, v, ok := strings.Cut(pair, "=")
		if ok && (baseEnv(k) || pass[k]) && !strings.ContainsRune(v, 0) {
			values[k] = v
		}
	}
	for k, v := range extra {
		if pass[k] && !strings.ContainsRune(v, 0) {
			values[k] = v
		}
	}
	// A nil Cmd.Env would inherit the entire host environment.
	env := make([]string, 0, len(values))
	for _, k := range slices.Sorted(maps.Keys(values)) {
		env = append(env, k+"="+values[k])
	}
	return env
}

func ScrubJSONValue(v any) any {
	switch x := v.(type) {
	case string:
		return secret.ScrubSecrets(x)
	case []any:
		for i, item := range x {
			x[i] = ScrubJSONValue(item)
		}
	case map[string]any:
		for k, item := range x {
			x[k] = ScrubJSONValue(item)
		}
	case []string:
		for i, item := range x {
			x[i] = secret.ScrubSecrets(item)
		}
	case map[string]string:
		for k, item := range x {
			x[k] = secret.ScrubSecrets(item)
		}
	case json.RawMessage:
		var decoded any
		if json.Unmarshal(x, &decoded) != nil {
			return nil
		}
		out, _ := json.Marshal(ScrubJSONValue(decoded))
		return json.RawMessage(out)
	}
	return v
}
