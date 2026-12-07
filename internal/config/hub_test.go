package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeHubYAML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hub.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadHubConfigOfflineFields(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
hub:
  offline_bundle_path: "/srv/bundles/vulnfrog.tar.gz"
  airgap_mode: true
`,
		"direct": `
offline_bundle_path: "/srv/bundles/vulnfrog.tar.gz"
airgap_mode: true
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.OfflineBundlePath != "/srv/bundles/vulnfrog.tar.gz" {
				t.Errorf("OfflineBundlePath = %q", cfg.OfflineBundlePath)
			}
			if !cfg.AirgapMode {
				t.Error("AirgapMode = false, want true")
			}
		})
	}
}

func TestLoadHubConfigOfflineEnv(t *testing.T) {
	t.Setenv("VULNFROG_OFFLINE_BUNDLE", "/env/bundle.tar.gz")
	t.Setenv("VULNFROG_AIRGAP_MODE", "true")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OfflineBundlePath != "/env/bundle.tar.gz" {
		t.Errorf("OfflineBundlePath = %q", cfg.OfflineBundlePath)
	}
	if !cfg.AirgapMode {
		t.Error("AirgapMode = false, want true")
	}
}

func TestLoadHubConfigAirgapFalse(t *testing.T) {
	path := writeHubYAML(t, "airgap_mode: true\n")
	t.Setenv("VULNFROG_AIRGAP_MODE", "false")

	cfg, err := LoadHubConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AirgapMode {
		t.Error("AirgapMode = true, want env override false")
	}
}

func TestLoadHubConfigMalformedWrapperErrors(t *testing.T) {
	path := writeHubYAML(t, "hub:\n  airgap_mode: \"not-a-bool\"\n")
	if _, err := LoadHubConfig(path); err == nil {
		t.Fatal("malformed hub YAML should return an error instead of falling back")
	}
}
