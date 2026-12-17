package version_test

import (
	"crypto/fips140"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	fipsSubprocessEnv = "VULNFROG_VERSION_FIPS_SUBPROCESS"
	fipsBuildEnv      = "VULNFROG_VERSION_FIPS_BUILD"
	fipsJSONPrefix    = "FIPS_JSON:"
)

type fipsState struct {
	Enabled       bool   `json:"enabled"`
	Enforced      bool   `json:"enforced"`
	IsFIPS        bool   `json:"is_fips"`
	ModuleVersion string `json:"module_version"`
}

func TestFIPSSubprocessHelper(t *testing.T) {
	if os.Getenv(fipsSubprocessEnv) != "1" {
		return
	}
	if build, ok := os.LookupEnv(fipsBuildEnv); ok && build != "" {
		version.FIPSBuild = build
	}
	raw, err := json.Marshal(fipsState{
		Enabled:       version.FIPSEnabled(),
		Enforced:      version.FIPSEnforced(),
		IsFIPS:        version.IsFIPS(),
		ModuleVersion: version.FIPSModuleVersion(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString(fipsJSONPrefix + string(raw) + "\n")
}

func runFIPSMode(t *testing.T, mode, fipsBuild string) fipsState {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSSubprocessHelper$")
	cmd.Env = append(os.Environ(),
		"GODEBUG=fips140="+mode,
		fipsSubprocessEnv+"=1",
		fipsBuildEnv+"="+fipsBuild,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess mode=%s build=%q: %v\n%s", mode, fipsBuild, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if payload, ok := strings.CutPrefix(strings.TrimSpace(line), fipsJSONPrefix); ok {
			var state fipsState
			if err := json.Unmarshal([]byte(payload), &state); err != nil {
				t.Fatalf("decode subprocess JSON %q: %v", payload, err)
			}
			return state
		}
	}
	t.Fatalf("subprocess mode=%s output missing %s marker: %s", mode, fipsJSONPrefix, out)
	return fipsState{}
}

func TestFIPSRuntimeModes(t *testing.T) {
	wantModule := fips140.Version()
	if wantModule == "" {
		t.Fatal("crypto/fips140.Version() is empty")
	}
	if got := version.FIPSModuleVersion(); got != wantModule {
		t.Fatalf("FIPSModuleVersion() = %q, want %q", got, wantModule)
	}

	off := runFIPSMode(t, "off", "")
	if off.Enabled || off.Enforced || off.IsFIPS != (version.FIPSBuild == "true") {
		t.Fatalf("mode off: %+v", off)
	}
	if off.ModuleVersion != wantModule {
		t.Fatalf("mode off module version = %q, want %q", off.ModuleVersion, wantModule)
	}

	offBuild := runFIPSMode(t, "off", "true")
	if !offBuild.IsFIPS || offBuild.Enabled || offBuild.Enforced {
		t.Fatalf("mode off with FIPSBuild=true: %+v", offBuild)
	}

	on := runFIPSMode(t, "on", "")
	if !on.Enabled || on.Enforced || !on.IsFIPS {
		t.Fatalf("mode on: %+v", on)
	}
	if on.ModuleVersion != wantModule {
		t.Fatalf("mode on module version = %q, want %q", on.ModuleVersion, wantModule)
	}

	only := runFIPSMode(t, "only", "")
	if !only.Enabled || !only.Enforced || !only.IsFIPS {
		t.Fatalf("mode only: %+v", only)
	}
	if only.ModuleVersion != wantModule {
		t.Fatalf("mode only module version = %q, want %q", only.ModuleVersion, wantModule)
	}
}
