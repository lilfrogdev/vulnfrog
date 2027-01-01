package api

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
)

const (
	preservationConfigYAML = "server_url: \"https://custom.example.com\"\ninterval: 7m\ntls_min_version: \"1.3\"\nfim_paths:\n  - \"/custom/fim\"\n"
	preservationUnit       = "[Unit]\nDescription=Custom unit\n[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n"
	preservationSensors    = "[Service]\nEnvironment=CUSTOM_SENSORS=1\n"
	managedSensors         = "[Service]\nCapabilityBoundingSet=\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON\nEnvironment=VULNFROG_ENABLE_EBPF=true\n"
)

const preservationRSAPublicPEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxRdkdcH0DaXh+2wnpHFv
T1sdGYOJoFOBBb3Xvue4h57Tr0Xnd2bpfYqFV1WQ3ZaMyOytsnJji6PurO0ZvqpY
BBrPzjfIzu/awM+RkAwdQ3salAcaRiZnoE5jh0HfE/7A4Fi79D56gzJNLOKejgXd
4BJmMMzc2ZSmIjH9OiGRbCH6PlofhAiCIpypbbDSVaYdi2cxYrHo717dbThtogFu
jl/86Vn//Vg9NP03uN54IiAtb28Pd4ik8G9KJ2DO9n0WgiBX7qD4MHi2hcmFjRls
9ISiLLlszJvY9IJloM3xKsiYnx3lrgM5y4PgkHUPS0pX6vSZX6Tyv6wn6RyUoZi0
UQIDAQAB
-----END PUBLIC KEY-----
`

func presvPtr[T any](value T) *T { return &value }

func newPreservationHarness(t *testing.T) *installHarness {
	t.Helper()
	h := newInstallHarness(t)
	raw, err := os.ReadFile(h.scriptPath)
	if err != nil {
		t.Fatalf("read harness script: %v", err)
	}
	patched := strings.ReplaceAll(string(raw), "[ -d /etc/systemd/system ]", "[ -d "+shQuoteTest(filepath.Dir(h.unitPath))+" ]")
	if patched == string(raw) {
		t.Fatal("harness script missing systemd directory guard")
	}
	if err := os.WriteFile(h.scriptPath, []byte(patched), 0o700); err != nil {
		t.Fatalf("rewrite harness script: %v", err)
	}
	return h
}

func newPreservationTestHarness(t *testing.T) *installHarness {
	t.Helper()
	h := newPreservationHarness(t)
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatalf("curl is required for installer tests: %v", err)
	}
	if err := os.Symlink(curl, filepath.Join(h.toolDir, "curl")); err != nil && !os.IsExist(err) {
		t.Fatalf("symlink curl into tool dir: %v", err)
	}
	return h
}

func newPreservationAgentServer(t *testing.T, binary []byte) (string, string) {
	t.Helper()
	tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS":
			fmt.Fprint(w, installChecksums(binary))
		case "/" + testInstallAgentName:
			_, _ = w.Write(binary)
		default:
			http.NotFound(w, r)
		}
	}))
	return tlsSrv.URL, writeTLSCert(t, tlsSrv)
}

func writePreservationFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func assertPreservationFile(t *testing.T, path, want string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(raw) != want {
		t.Fatalf("%s changed:\nwant %q\ngot  %q", path, want, string(raw))
	}
}

func seedExistingPreservationHost(t *testing.T, h *installHarness) []byte {
	t.Helper()
	h.precreateToken()
	writePreservationFile(t, h.configFile, preservationConfigYAML, 0o600)
	writePreservationFile(t, h.unitPath, preservationUnit, 0o644)
	writePreservationFile(t, h.sensorsUnit, preservationSensors, 0o644)
	oldBinary := []byte("#!/bin/sh\necho old-agent\n")
	writePreservationFile(t, h.binPath, string(oldBinary), 0o755)
	return oldBinary
}

func TestInstallScriptSyntaxAndNewHelp(t *testing.T) {
	t.Parallel()
	h := newInstallHarness(t)
	if out, err := exec.Command("/bin/sh", "-n", h.scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("rendered install script failed sh -n: %v\n%s", err, out)
	}
	out, err := exec.Command("/bin/sh", h.scriptPath, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("rendered install script --help failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"--disable-ebpf",
		"--fast-interval",
		"--heartbeat",
		"--log-path",
		"--log-cursor",
		"--journald-fallback",
		"--log-max-bytes",
		"--log-max-events",
		"--runtime-interval",
		"--tls-paths",
		"--tls-endpoints",
		"--use-default-tls-paths",
		"--docker-socket",
		"--podman-socket",
		"--retain-process-args",
		"--tls-min-version",
		"--replace-agent-config",
		"--reconfigure",
	} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("install --help missing %q:\n%s", want, out)
		}
	}
}

func TestInstallScriptEBPF(t *testing.T) {
	t.Parallel()
	deploy := filepath.Join("..", "..", "deploy", "systemd")
	posture := mustReadFile(t, filepath.Join(deploy, "vulnfrog-agent-posture-only.conf"))
	ebpf := mustReadFile(t, filepath.Join(deploy, "vulnfrog-agent-ebpf.conf"))
	if !strings.Contains(posture, "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN\nEnvironment=VULNFROG_ENABLE_EBPF=false\n") || !strings.Contains(ebpf, "CAP_BPF CAP_PERFMON") {
		t.Fatal("unexpected systemd sensor templates")
	}
	install := func(t *testing.T, h *installHarness, path string, args ...string) string {
		t.Helper()
		url, ca := newPreservationAgentServer(t, []byte("#!/bin/sh\nexit 0\n"))
		out, err := h.run(append([]string{"--download-url", url}, args...), path, ca)
		if err != nil {
			t.Fatalf("install %v: %v\n%s", args, err, out)
		}
		return out
	}
	absent := func(t *testing.T, paths ...string) {
		t.Helper()
		for _, path := range paths {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("expected %s to be absent, got %v", path, err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		flags   []string
		enabled bool
	}{
		{"default", nil, true},
		{"disabled", []string{"--disable-ebpf"}, false},
		{"explicit false", []string{"--enable-ebpf=false"}, false},
		{"consistent flags", []string{"--enable-ebpf", "--disable-ebpf=false"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			h.precreateToken()
			off := filepath.Join(h.dropinDir, "posture-only.conf")
			legacy := filepath.Join(h.dropinDir, "ebpf.conf")
			if !tc.enabled {
				writePreservationFile(t, h.sensorsUnit, managedSensors+"Environment=VULNFROG_ENABLE_LOGS=true\n", 0o644)
				writePreservationFile(t, legacy, ebpf, 0o644)
			}
			install(t, h, "", tc.flags...)
			raw := mustReadFile(t, h.configFile)
			cfg, err := config.ParseAgentConfigBytes([]byte(raw))
			if err != nil || cfg.EBPFEnabled != tc.enabled || !strings.Contains(raw, "server_url:") {
				t.Fatalf("want enabled=%t, parse error=%v\n%s", tc.enabled, err, raw)
			}
			if tc.enabled {
				absent(t, off)
				assertPreservationFile(t, h.sensorsUnit, managedSensors)
				return
			}
			if !strings.Contains(raw, "runtime:\n  enabled: false\n") {
				t.Fatalf("missing explicit opt-out:\n%s", raw)
			}
			absent(t, h.sensorsUnit, legacy)
			assertPreservationFile(t, off, posture)
			install(t, h, "", "--upgrade")
			assertPreservationFile(t, h.configFile, raw)
			assertPreservationFile(t, off, posture)
			absent(t, h.sensorsUnit, legacy)
			install(t, h, "", "--replace-agent-config", "--enable-ebpf")
			absent(t, off)
			assertPreservationFile(t, h.sensorsUnit, managedSensors)
		})
	}
	for _, path := range preservationPaths {
		for _, tc := range []struct {
			name, yaml, dropin string
		}{
			{"runtime", "agent: {ebpf_enabled: true, runtime: {enabled: false}}\n", ""},
			{"legacy", "ebpf_enabled: false\n", ""},
			{"dropin", "ebpf_enabled: true\n", posture + "Environment=OPERATOR=true\n"},
		} {
			t.Run("upgrade "+tc.name+" "+path.name, func(t *testing.T) {
				t.Parallel()
				h := newPreservationTestHarness(t)
				seedExistingPreservationHost(t, h)
				writePreservationFile(t, h.configFile, tc.yaml, 0o600)
				writePreservationFile(t, h.sensorsUnit, managedSensors, 0o644)
				off := filepath.Join(h.dropinDir, "posture-only.conf")
				want := posture
				if tc.dropin != "" {
					want = tc.dropin
					writePreservationFile(t, off, want, 0o644)
				}
				install(t, h, path.path(h), "--upgrade")
				assertPreservationFile(t, h.configFile, tc.yaml)
				assertPreservationFile(t, h.unitPath, preservationUnit)
				assertPreservationFile(t, off, want)
				absent(t, h.sensorsUnit)
			})
		}
	}
	for _, flag := range []string{"--disable-ebpf", "--enable-ebpf=false"} {
		t.Run("preserve with "+flag, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			seedExistingPreservationHost(t, h)
			const raw = preservationConfigYAML + "ebpf_enabled: true\n"
			writePreservationFile(t, h.configFile, raw, 0o600)
			writePreservationFile(t, h.sensorsUnit, managedSensors, 0o644)
			out := install(t, h, "", flag)
			if !strings.Contains(out, "preserving existing "+h.configFile+" (pass --replace-agent-config to rewrite)") {
				t.Fatalf("missing preservation notice: %s", out)
			}
			assertPreservationFile(t, h.configFile, raw)
			assertPreservationFile(t, h.sensorsUnit, managedSensors)
			absent(t, filepath.Join(h.dropinDir, "posture-only.conf"))
		})
	}
	for _, name := range []string{"ebpf.conf", "sensors.conf"} {
		t.Run("protect "+name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			seedExistingPreservationHost(t, h)
			mask := filepath.Join(h.dropinDir, name)
			custom := managedSensors + "Environment=OPERATOR=true\n"
			for _, file := range []string{h.sensorsUnit, filepath.Join(h.dropinDir, "ebpf.conf")} {
				writePreservationFile(t, file, custom, 0o644)
			}
			if err := os.Remove(mask); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.Symlink("/dev/null", mask); err != nil {
				t.Fatal(err)
			}
			install(t, h, "", "--reconfigure", "--disable-ebpf")
			assertPreservationFile(t, filepath.Join(h.dropinDir, "posture-only.conf"), posture)
			if target, err := os.Readlink(mask); err != nil || target != "/dev/null" {
				t.Fatalf("lost %s mask: %q, %v", name, target, err)
			}
			for _, file := range []string{h.sensorsUnit, filepath.Join(h.dropinDir, "ebpf.conf")} {
				if file != mask {
					assertPreservationFile(t, file, custom)
				}
			}
		})
	}
	for _, tc := range []struct {
		name, yaml string
		flags      []string
		wantError  bool
	}{
		{"fresh enabled", "", nil, false},
		{"upgrade", "ebpf_enabled: true\n", []string{"--upgrade"}, false},
		{"reconfigure", "ebpf_enabled: true\n", []string{"--reconfigure", "--tag", "env=prod"}, false},
		{"disable", "ebpf_enabled: true\n", []string{"--reconfigure", "--disable-ebpf"}, true},
		{"preserve disable", "ebpf_enabled: true\n", []string{"--disable-ebpf"}, true},
		{"preserve explicit false", "ebpf_enabled: true\n", []string{"--enable-ebpf=false"}, true},
		{"fresh disable", "", []string{"--disable-ebpf"}, true},
		{"upgrade disabled", "runtime: {enabled: false}\n", []string{"--upgrade"}, true},
	} {
		t.Run("masked posture "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			var oldBinary []byte
			if tc.yaml != "" {
				oldBinary = seedExistingPreservationHost(t, h)
				writePreservationFile(t, h.configFile, tc.yaml, 0o600)
				writePreservationFile(t, h.sensorsUnit, managedSensors, 0o644)
			} else {
				h.precreateToken()
				if err := os.MkdirAll(h.dropinDir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			mask := filepath.Join(h.dropinDir, "posture-only.conf")
			if err := os.Symlink("/dev/null", mask); err != nil {
				t.Fatal(err)
			}
			url, ca := newPreservationAgentServer(t, []byte("#!/bin/sh\nexit 0\n"))
			out, err := h.run(append([]string{"--download-url", url}, tc.flags...), "", ca)
			if target, err := os.Readlink(mask); err != nil || target != "/dev/null" {
				t.Fatalf("lost posture-only.conf mask: %q, %v", target, err)
			}
			if !tc.wantError {
				if err != nil || !strings.Contains(mustReadFile(t, h.configFile), "ebpf_enabled: true") {
					t.Fatalf("install %v: %v\n%s", tc.flags, err, out)
				}
				assertPreservationFile(t, h.sensorsUnit, managedSensors)
				return
			}
			if err == nil || !strings.Contains(out, mask+" is masked or non-regular") {
				t.Fatalf("expected rejection before install, got %v\n%s", err, out)
			}
			absent(t, h.configFile+".bak", h.upgradeStateDir)
			if tc.yaml == "" {
				absent(t, h.configFile, h.unitPath, h.sensorsUnit, h.binPath)
				return
			}
			assertPreservationFile(t, h.binPath, string(oldBinary))
			assertPreservationFile(t, h.configFile, tc.yaml)
			assertPreservationFile(t, h.unitPath, preservationUnit)
			assertPreservationFile(t, h.sensorsUnit, managedSensors)
		})
	}
	for _, kind := range []string{"masked", "dangling", "directory", "fifo"} {
		for _, flag := range []string{"--disable-ebpf", "--enable-ebpf=false"} {
			for _, replace := range []bool{false, true} {
				t.Run(fmt.Sprintf("missing units/%s/%s/replace=%t", kind, flag, replace), func(t *testing.T) {
					t.Parallel()
					h := newPreservationTestHarness(t)
					h.precreateToken()
					const raw = "ebpf_enabled: true\n"
					writePreservationFile(t, h.configFile, raw, 0o600)
					if err := os.MkdirAll(h.dropinDir, 0o755); err != nil {
						t.Fatal(err)
					}
					mask := filepath.Join(h.dropinDir, "posture-only.conf")
					var err error
					switch kind {
					case "masked":
						err = os.Symlink("/dev/null", mask)
					case "dangling":
						err = os.Symlink("missing.conf", mask)
					case "directory":
						err = os.Mkdir(mask, 0o755)
					case "fifo":
						err = exec.Command("mkfifo", mask).Run()
					}
					if err != nil {
						t.Fatal(err)
					}
					before, err := os.Lstat(mask)
					if err != nil {
						t.Fatal(err)
					}
					url, ca := newPreservationAgentServer(t, []byte("#!/bin/sh\nexit 0\n"))
					args := []string{"--download-url", url, flag}
					if replace {
						args = append(args, "--replace-agent-config")
					}
					out, err := h.run(args, h.restrictedPath(), ca)
					if err == nil || !strings.Contains(out, mask+" is masked or non-regular") {
						t.Fatalf("expected rejection before install, got %v\n%s", err, out)
					}
					if after, err := os.Lstat(mask); err != nil || !os.SameFile(before, after) {
						t.Fatalf("posture drop-in changed: %v, %v", after, err)
					}
					assertPreservationFile(t, h.configFile, raw)
					assertPreservationFile(t, h.tokenFile, "test-token\n")
					absent(t, h.configFile+".bak", h.unitPath, h.sensorsUnit, h.binPath, h.upgradeStateDir)
				})
			}
		}
	}
}

func TestInstallScriptEBPFYAMLParity(t *testing.T) {
	t.Parallel()
	for _, path := range preservationPaths {
		t.Run(path.name, func(t *testing.T) {
			t.Parallel()
			h := newInstallHarness(t)
			if path.name == "system" {
				if err := exec.Command("python3", "-c", "import yaml").Run(); err != nil {
					t.Skip("Python sensor detection requires PyYAML")
				}
			}
			script, _, ok := strings.Cut(mustReadFile(t, h.scriptPath), "SERVER_URL=$DEFAULT_SERVER_URL")
			if !ok {
				t.Fatal("missing installer entry point")
			}
			writeTestExec(t, h.scriptPath, script+"detect_existing_sensors \"$CONFIG_FILE\"\n")
			bit := map[bool]int{false: 0, true: 1}
			check := func(raw string) {
				t.Helper()
				cfg, parseErr := config.ParseAgentConfigBytes([]byte(raw))
				writePreservationFile(t, h.configFile, raw, 0o600)
				out, err := h.run(nil, path.path(h), "")
				if parseErr != nil {
					if err == nil {
						t.Errorf("%q: detector returned %q despite parse error %v", raw, out, parseErr)
					}
					return
				}
				want := fmt.Sprintf("ebpf=%d logs=%d\n", bit[cfg.EBPFEnabled], bit[cfg.LogsEnabled])
				if err != nil || out != want {
					t.Errorf("%q: got %q, %v, want %q", raw, out, err, want)
				}
			}
			for _, raw := range []string{
				"agent:\n", "agent: # comment\n  # no keys\n", "agent:\nebpf_enabled: false\n",
				"agent:\n  # no keys\nebpf_enabled: false\n", "agent:\n  {}\n",
				"agent:\n  # valid mapping\n  ebpf_enabled: false\n",
				"agent: {runtime: {}, logs: ~}\n", "runtime:\nlogs:\n",
				"runtime:\n  null\nlogs:\n  {}\n", "agent:\n  runtime:\n  logs: null\n",
				"agent:\n  runtime:\n  - false\n", "agent:\n  logs:\n  - enabled: true\n",
				"agent:\n  custom:\n  - enabled: true\n  runtime: {enabled: false}\n",
			} {
				check(raw)
			}
			for _, key := range []string{"agent", "runtime", "logs"} {
				for _, v := range []string{"{}", "null", "Null", "NULL", "~", "false", "off", "true", "\"x\"", "\"null\"", "[]"} {
					check(key + ": " + v + "\n")
					check("{" + key + ": " + v + "}\n")
					if key != "agent" {
						check("agent: {" + key + ": " + v + "}\n")
					}
				}
				for _, v := range []string{" |\n  x", " >\n  x", "\n  - false", "\n  - enabled: true", "\n  []", "\n  false"} {
					raw := key + ":" + v
					check(raw + "\n")
					if key != "agent" {
						check("agent:\n  " + strings.ReplaceAll(raw, "\n", "\n  ") + "\n")
					}
				}
			}
			values := strings.Fields("true True TRUE false False FALSE null Null NULL ~")
			values = append(values, "")
			for _, v := range strings.Fields("y Y yes Yes YES on On ON n N no No NO off Off OFF") {
				values = append(values, v, "'"+v+"'", `"`+v+`"`)
			}
			for _, v := range values {
				check("ebpf_enabled: " + v + "\nlogs_enabled: " + v + "\n")
				check("agent: {ebpf_enabled: false, logs_enabled: true, runtime: {enabled: " + v + "}, logs: {enabled: " + v + "}}\n")
				check("runtime:\n  enabled: " + v + "\nlogs:\n  enabled: " + v + "\n")
			}
			for _, v := range []string{"maybe", "123", "0", "1", "tRuE", "oFf", "nUll", `"false"`, `"true"`, "'null'", `""`} {
				for _, key := range []string{"ebpf_enabled", "logs_enabled", "runtime:\n  enabled", "logs:\n  enabled"} {
					check(key + ": " + v + "\n")
				}
			}
		})
	}
}

func TestInstallScriptPreservesExistingOnUpgradeAndRerun(t *testing.T) {
	t.Parallel()
	newBinary := []byte("#!/bin/sh\necho new-agent\n")
	for _, tc := range []struct {
		name string
		args func(url string) []string
	}{
		{"upgrade", func(url string) []string { return []string{"--download-url", url, "--upgrade"} }},
		{"bare rerun", func(url string) []string { return []string{"--download-url", url} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationHarness(t)
			seedExistingPreservationHost(t, h)
			url, caFile := newPreservationAgentServer(t, newBinary)
			out, err := h.run(tc.args(url), "", caFile)
			if err != nil {
				t.Fatalf("reinstall failed: %v\n%s", err, out)
			}
			assertPreservationFile(t, h.configFile, preservationConfigYAML)
			assertPreservationFile(t, h.unitPath, preservationUnit)
			assertPreservationFile(t, h.sensorsUnit, preservationSensors)
			assertPreservationFile(t, h.tokenFile, "test-token\n")
			assertPreservationFile(t, h.binPath, string(newBinary))
			if strings.Contains(out, "preserving existing") {
				t.Fatalf("unexpected preservation notice without config flags:\n%s", out)
			}
			if _, err := os.Stat(h.configFile + ".bak"); err == nil {
				t.Fatal("reinstall without --replace-agent-config created agent.yaml.bak")
			}
		})
	}

	t.Run("config flags without replace preserve and warn", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		seedExistingPreservationHost(t, h)
		url, caFile := newPreservationAgentServer(t, newBinary)
		out, err := h.run([]string{"--download-url", url, "--fim-path", "/etc/other", "--enable-ebpf"}, "", caFile)
		if err != nil {
			t.Fatalf("reinstall with config flags failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile, preservationConfigYAML)
		assertPreservationFile(t, h.unitPath, preservationUnit)
		assertPreservationFile(t, h.sensorsUnit, preservationSensors)
		assertPreservationFile(t, h.tokenFile, "test-token\n")
		wantNotice := fmt.Sprintf("vulnfrog-install: preserving existing %s (pass --replace-agent-config to rewrite)", h.configFile)
		if !strings.Contains(out, wantNotice) {
			t.Fatalf("missing preservation notice %q:\n%s", wantNotice, out)
		}
	})
}

func TestInstallScriptReplaceAgentConfigBacksUpAndPreservesTLS13(t *testing.T) {
	t.Parallel()
	newBinary := []byte("#!/bin/sh\necho new-agent\n")

	t.Run("rewrites config and unit but preserves custom dropin", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		seedExistingPreservationHost(t, h)
		url, caFile := newPreservationAgentServer(t, newBinary)
		out, err := h.run([]string{
			"--download-url", url,
			"--replace-agent-config",
			"--enable-ebpf",
			"--fim-path", "/etc/new-fim",
			"--tag", "env=prod",
		}, "", caFile)
		if err != nil {
			t.Fatalf("replace install failed: %v\n%s", err, out)
		}
		backup := h.configFile + ".bak"
		assertPreservationFile(t, backup, preservationConfigYAML)
		info, err := os.Stat(backup)
		if err != nil {
			t.Fatalf("stat backup: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode = %o, want 600", info.Mode().Perm())
		}
		raw, err := os.ReadFile(h.configFile)
		if err != nil {
			t.Fatalf("read replaced config: %v", err)
		}
		cfg, err := config.ParseAgentConfigBytes(raw)
		if err != nil {
			t.Fatalf("parse replaced config: %v\n%s", err, raw)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Fatalf("tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
		}
		if !reflect.DeepEqual(cfg.FIMPaths, []string{"/etc/new-fim"}) {
			t.Fatalf("fim_paths = %v, want [/etc/new-fim]", cfg.FIMPaths)
		}
		if !reflect.DeepEqual(cfg.Tags, map[string]string{"env": "prod"}) {
			t.Fatalf("tags = %v, want env=prod", cfg.Tags)
		}
		if !cfg.EBPFEnabled {
			t.Fatal("ebpf_enabled = false, want true")
		}
		assertPreservationFile(t, h.tokenFile, "test-token\n")
		unitRaw, err := os.ReadFile(h.unitPath)
		if err != nil {
			t.Fatalf("read unit: %v", err)
		}
		if string(unitRaw) == preservationUnit || !strings.Contains(string(unitRaw), "Description=Vulnfrog agent") {
			t.Fatalf("unit was not rewritten:\n%s", unitRaw)
		}
		assertPreservationFile(t, h.sensorsUnit, preservationSensors)
	})

	t.Run("reconfigure alias removes dropin when ebpf disabled", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		seedExistingPreservationHost(t, h)
		url, caFile := newPreservationAgentServer(t, newBinary)
		writePreservationFile(t, h.sensorsUnit, managedSensors, 0o644)
		out, err := h.run([]string{"--download-url", url, "--reconfigure", "--disable-ebpf"}, "", caFile)
		if err != nil {
			t.Fatalf("reconfigure failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile+".bak", preservationConfigYAML)
		if _, err := os.Stat(h.sensorsUnit); !os.IsNotExist(err) {
			t.Fatalf("sensors dropin still exists after --disable-ebpf: %v", err)
		}
		raw, err := os.ReadFile(h.configFile)
		if err != nil {
			t.Fatalf("read replaced config: %v", err)
		}
		cfg, err := config.ParseAgentConfigBytes(raw)
		if err != nil {
			t.Fatalf("parse replaced config: %v\n%s", err, raw)
		}
		if cfg.EBPFEnabled {
			t.Fatal("reconfigured agent still has eBPF enabled")
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Fatalf("tls_min_version = %q, want preserved 1.3", cfg.TLSMinVersion)
		}
		assertPreservationFile(t, h.tokenFile, "test-token\n")
	})
}

func TestInstallScriptFreshInstallAllProvisioningFlags(t *testing.T) {
	t.Parallel()
	h := newPreservationHarness(t)
	h.precreateToken()
	binary := []byte("#!/bin/sh\necho fresh-agent\n")
	url, caFile := newPreservationAgentServer(t, binary)
	cursor := filepath.Join(h.stateDir, "logs.cursor")
	out, err := h.run([]string{
		"--download-url", url,
		"--fast-interval", "45s",
		"--inventory-interval=15m",
		"--heartbeat", "30s",
		"--enable-logs",
		"--enable-ebpf",
		"--tag=env=prod",
		"--tag", "role=web",
		"--fim-path", "/etc/vulnfrog/fim",
		"--canary-path=/etc/vulnfrog/canary.txt",
		"--log-path", "auth=/var/log/auth.log",
		"--log-path=audit=/var/log/audit/audit.log",
		"--log-path", "firewall=/var/log/firewall.log",
		"--logs-interval=20s",
		"--log-cursor", h.stateDir + "//./logs.cursor",
		"--journald-fallback=false",
		"--log-max-bytes=65536",
		"--log-max-events", "100",
		"--runtime-interval", "15s",
		"--tls-paths", "/etc/ssl/certs/*.pem",
		"--tls-endpoints=tls.example.com:443",
		"--use-default-tls-paths", "false",
		"--docker-socket", "/run/docker.sock",
		"--podman-socket=/run/podman/podman.sock",
		"--retain-process-args=true",
		"--agent-tls-min-version", "1.3",
	}, "", caFile)
	if err != nil {
		t.Fatalf("fresh install with all flags failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read fresh config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(raw)
	if err != nil {
		t.Fatalf("parse fresh config: %v\n%s", err, raw)
	}
	if cfg.Interval != 45*time.Second || cfg.InventoryInterval != 15*time.Minute || cfg.Heartbeat != 30*time.Second {
		t.Fatalf("durations = %s/%s/%s, want 45s/15m/30s", cfg.Interval, cfg.InventoryInterval, cfg.Heartbeat)
	}
	if !cfg.LogsEnabled || !cfg.EBPFEnabled || !cfg.RetainProcessArgs {
		t.Fatalf("bool sensor flags = logs:%v ebpf:%v retain:%v, want true/true/true", cfg.LogsEnabled, cfg.EBPFEnabled, cfg.RetainProcessArgs)
	}
	if cfg.TLSMinVersion != "1.3" {
		t.Fatalf("tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
	}
	if !reflect.DeepEqual(cfg.Tags, map[string]string{"env": "prod", "role": "web"}) {
		t.Fatalf("tags = %v", cfg.Tags)
	}
	if !reflect.DeepEqual(cfg.FIMPaths, []string{"/etc/vulnfrog/fim"}) {
		t.Fatalf("fim_paths = %v", cfg.FIMPaths)
	}
	if !reflect.DeepEqual(cfg.CanaryPaths, []string{"/etc/vulnfrog/canary.txt"}) {
		t.Fatalf("canary_paths = %v", cfg.CanaryPaths)
	}
	if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log"}) ||
		!reflect.DeepEqual(cfg.AuditLogPaths, []string{"/var/log/audit/audit.log"}) ||
		!reflect.DeepEqual(cfg.FirewallLogPaths, []string{"/var/log/firewall.log"}) {
		t.Fatalf("log paths = auth:%v audit:%v firewall:%v", cfg.AuthLogPaths, cfg.AuditLogPaths, cfg.FirewallLogPaths)
	}
	if cfg.LogsInterval != 20*time.Second || cfg.LogCursorFile != cursor || cfg.JournaldFallback || cfg.LogMaxBytes != 65536 || cfg.LogMaxEvents != 100 || cfg.RuntimeInterval != 15*time.Second {
		t.Fatalf("log settings = interval:%s cursor:%s journald:%v maxBytes:%d maxEvents:%d runtime:%s", cfg.LogsInterval, cfg.LogCursorFile, cfg.JournaldFallback, cfg.LogMaxBytes, cfg.LogMaxEvents, cfg.RuntimeInterval)
	}
	if !reflect.DeepEqual(cfg.TLSPaths, []string{"/etc/ssl/certs/*.pem"}) || !reflect.DeepEqual(cfg.TLSEndpoints, []string{"tls.example.com:443"}) || cfg.UseDefaultTLSPaths {
		t.Fatalf("tls settings = paths:%v endpoints:%v default:%v", cfg.TLSPaths, cfg.TLSEndpoints, cfg.UseDefaultTLSPaths)
	}
	if cfg.DockerSocket != "/run/docker.sock" || cfg.PodmanSocket != "/run/podman/podman.sock" {
		t.Fatalf("sockets = docker:%q podman:%q", cfg.DockerSocket, cfg.PodmanSocket)
	}
	sensorsRaw, err := os.ReadFile(h.sensorsUnit)
	if err != nil {
		t.Fatalf("read sensors dropin: %v", err)
	}
	if !strings.Contains(string(sensorsRaw), "CAP_BPF") || !strings.Contains(string(sensorsRaw), "VULNFROG_ENABLE_LOGS=true") {
		t.Fatalf("sensors dropin missing eBPF/log settings:\n%s", sensorsRaw)
	}
}

func TestInstallScriptRejectsInvalidProvisioningFlags(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"conflicting sensors", []string{"--enable-ebpf", "--disable-ebpf"}, "conflicts"},
		{"reverse conflict", []string{"--disable-ebpf", "--enable-ebpf"}, "conflicts"},
		{"conflicting false flags", []string{"--disable-ebpf=false", "--enable-ebpf=false"}, "conflicts"},
		{"invalid sensor value", []string{"--enable-ebpf=maybe"}, "true or false"},
		{"invalid log path kind", []string{"--log-path", "syslog=/var/log/syslog"}, "--log-path kind"},
		{"invalid log path format", []string{"--log-path", "auth"}, "--log-path requires"},
		{"relative log path", []string{"--log-path", "auth=var/log/auth.log"}, "--log-path must be an absolute path"},
		{"root log path", []string{"--log-path", "auth=/"}, "--log-path must not be /"},
		{"glob log path", []string{"--log-path", "auth=/var/log/*.log"}, "--log-path must not contain globs"},
		{"dotdot log path", []string{"--log-path", "auth=/var/log/../etc/x"}, ".."},
		{"log max bytes low", []string{"--log-max-bytes", "4095"}, "--log-max-bytes"},
		{"log max bytes high", []string{"--log-max-bytes", "1048577"}, "--log-max-bytes"},
		{"log max bytes non-integer", []string{"--log-max-bytes", "64k"}, "--log-max-bytes"},
		{"log max events low", []string{"--log-max-events", "0"}, "--log-max-events"},
		{"log max events high", []string{"--log-max-events", "501"}, "--log-max-events"},
		{"log max events non-integer", []string{"--log-max-events", "ten"}, "--log-max-events"},
		{"cursor outside state dir", []string{"--log-cursor", "/var/lib/other/logs.cursor"}, "--log-cursor must be inside"},
		{"cursor state dir itself", []string{"--log-cursor", "@STATE@/"}, "--log-cursor must be inside"},
		{"cursor reserved token", []string{"--log-cursor", "@TOKEN@"}, "--log-cursor must not be the agent token path"},
		{"cursor reserved pending token", []string{"--log-cursor", "@TOKEN@.pending"}, "--log-cursor must not be the pending token path"},
		{"cursor normalized dot token", []string{"--log-cursor", "@STATE@/./agent.token"}, "--log-cursor must not be the agent token path"},
		{"cursor normalized double slash token", []string{"--log-cursor", "@STATE@//agent.token"}, "--log-cursor must not be the agent token path"},
		{"cursor normalized pending token", []string{"--log-cursor", "@STATE@/./agent.token.pending"}, "--log-cursor must not be the pending token path"},
		{"cursor with dotdot", []string{"--log-cursor", "@STATE@/sub/../agent.token"}, ".."},
		{"invalid tls min version", []string{"--tls-min-version", "1.1"}, "1.2 or 1.3"},
		{"invalid tls min version equals form", []string{"--tls-min-version=1.4"}, "1.2 or 1.3"},
		{"invalid agent tls min version", []string{"--agent-tls-min-version", "2.0"}, "1.2 or 1.3"},
		{"relative docker socket", []string{"--docker-socket", "run/docker.sock"}, "absolute path"},
		{"root podman socket", []string{"--podman-socket", "/"}, "must not be /"},
		{"tls endpoint whitespace", []string{"--tls-endpoints", "tls.example.com:443 bad"}, "whitespace"},
		{"tls endpoint port high", []string{"--tls-endpoints", "example.com:65536"}, "port"},
		{"tls endpoint port zero", []string{"--tls-endpoints", "example.com:0"}, "port"},
		{"tls endpoint invalid ipv6", []string{"--tls-endpoints", "[gg::1]"}, "IPv6"},
		{"relative tls path", []string{"--tls-paths", "etc/ssl/*.pem"}, "absolute path"},
		{"invalid heartbeat duration", []string{"--heartbeat", "bad"}, "--heartbeat"},
		{"zero interval duration", []string{"--interval", "0s"}, "--interval"},
		{"zero fractional interval duration", []string{"--interval", "0.1ns"}, "--interval"},
		{"overflow inventory duration", []string{"--inventory-interval", "3000000h"}, "--inventory-interval"},
		{"negative interval duration", []string{"--interval", "-1s"}, "--interval"},
		{"zero fast interval duration", []string{"--fast-interval", "0m"}, "--fast-interval"},
		{"negative inventory duration", []string{"--inventory-interval", "-5m"}, "--inventory-interval"},
		{"invalid logs duration", []string{"--logs-interval", "abc"}, "--logs-interval"},
		{"zero runtime duration", []string{"--runtime-interval", "0s"}, "--runtime-interval"},
		{"conflicting interval aliases", []string{"--interval", "1m", "--fast-interval", "2m"}, "conflict"},
		{"relative fim path", []string{"--fim-path", "relative.conf"}, "--fim-path must be an absolute path"},
		{"relative canary path", []string{"--canary-path", "traps/file"}, "--canary-path must be an absolute path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newInstallHarness(t)
			h.precreateToken()
			args := []string{"--download-url", "https://dl.example.com"}
			for _, arg := range tc.args {
				arg = strings.ReplaceAll(arg, "@TOKEN@", h.tokenFile)
				arg = strings.ReplaceAll(arg, "@STATE@", h.stateDir)
				args = append(args, arg)
			}
			out, err := h.run(args, "", "")
			assertInstallFailed(t, out, err, h.binPath, tc.want)
		})
	}
}

func TestInstallScriptAcceptsGoDurationEdgeCases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		args  []string
		check func(config.AgentConfig) bool
	}{
		{"leading dot seconds", []string{"--heartbeat", ".5s"}, func(cfg config.AgentConfig) bool { return cfg.Heartbeat == 500*time.Millisecond }},
		{"leading plus seconds", []string{"--logs-interval", "+1s"}, func(cfg config.AgentConfig) bool { return cfg.LogsInterval == time.Second }},
		{"microseconds", []string{"--runtime-interval", "1µs"}, func(cfg config.AgentConfig) bool { return cfg.RuntimeInterval == time.Microsecond }},
		{"equivalent interval aliases", []string{"--interval", "60s", "--fast-interval", "1m"}, func(cfg config.AgentConfig) bool { return cfg.Interval == time.Minute }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			h.precreateToken()
			url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho duration-agent\n"))
			out, err := h.run(append([]string{"--download-url", url}, tc.args...), "", caFile)
			if err != nil {
				t.Fatalf("install with duration flags failed: %v\n%s", err, out)
			}
			raw, err := os.ReadFile(h.configFile)
			if err != nil {
				t.Fatalf("read config: %v", err)
			}
			cfg, err := config.ParseAgentConfigBytes(raw)
			if err != nil {
				t.Fatalf("parse config: %v\n%s", err, raw)
			}
			if !tc.check(cfg) {
				t.Fatalf("duration flags not preserved: heartbeat=%s logs=%s runtime=%s interval=%s", cfg.Heartbeat, cfg.LogsInterval, cfg.RuntimeInterval, cfg.Interval)
			}
		})
	}
}

func TestInstallScriptFlagsDeterministicAndValidated(t *testing.T) {
	t.Parallel()
	spec := config.AgentProvisionSpec{
		EnableLogs:         presvPtr(true),
		EnableEBPF:         presvPtr(true),
		TLSMinVersion:      presvPtr("1.3"),
		Interval:           presvPtr(5 * time.Minute),
		InventoryInterval:  presvPtr(60 * time.Minute),
		Heartbeat:          presvPtr(30 * time.Second),
		LogsInterval:       presvPtr(15 * time.Second),
		LogCursorFile:      presvPtr("/var/lib/vulnfrog-agent/logs.cursor"),
		JournaldFallback:   presvPtr(false),
		LogMaxBytes:        presvPtr(int64(65536)),
		LogMaxEvents:       presvPtr(100),
		RuntimeInterval:    presvPtr(10 * time.Second),
		UseDefaultTLSPaths: presvPtr(false),
		DockerSocket:       presvPtr("/run/docker.sock"),
		PodmanSocket:       presvPtr("/run/podman/podman.sock"),
		RetainProcessArgs:  presvPtr(true),
		Tags:               map[string]string{"role": "web", "env": "prod", "tier": ""},
		FIMPaths:           presvPtr([]string{"/etc/fim"}),
		CanaryPaths:        presvPtr([]string{"/etc/canary"}),
		AuthLogPaths:       presvPtr([]string{"/var/log/auth.log"}),
		AuditLogPaths:      presvPtr([]string{"/var/log/audit.log"}),
		FirewallLogPaths:   presvPtr([]string{"/var/log/firewall.log"}),
		TLSPaths:           presvPtr([]string{"/etc/ssl/certs/*.pem"}),
		TLSEndpoints:       presvPtr([]string{"tls.example.com:443"}),
		ReplaceConfig:      true,
	}
	got, err := InstallScriptFlags(spec)
	if err != nil {
		t.Fatalf("InstallScriptFlags: %v", err)
	}
	want := []string{
		"--enable-logs",
		"--enable-ebpf",
		"--agent-tls-min-version '1.3'",
		"--interval '5m'",
		"--inventory-interval '60m'",
		"--heartbeat '30s'",
		"--logs-interval '15s'",
		"--log-cursor '/var/lib/vulnfrog-agent/logs.cursor'",
		"--journald-fallback='false'",
		"--log-max-bytes '65536'",
		"--log-max-events '100'",
		"--runtime-interval '10s'",
		"--use-default-tls-paths='false'",
		"--docker-socket '/run/docker.sock'",
		"--podman-socket '/run/podman/podman.sock'",
		"--retain-process-args='true'",
		"--tag 'env=prod'",
		"--tag 'role=web'",
		"--tag 'tier'",
		"--fim-path '/etc/fim'",
		"--canary-path '/etc/canary'",
		"--log-path 'auth=/var/log/auth.log'",
		"--log-path 'audit=/var/log/audit.log'",
		"--log-path 'firewall=/var/log/firewall.log'",
		"--tls-paths '/etc/ssl/certs/*.pem'",
		"--tls-endpoints 'tls.example.com:443'",
		"--replace-agent-config",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("InstallScriptFlags mismatch:\nwant %#v\ngot  %#v", want, got)
	}
	if flags, err := InstallScriptFlags(config.AgentProvisionSpec{EnableEBPF: presvPtr(false)}); err != nil || !reflect.DeepEqual(flags, []string{"--disable-ebpf"}) {
		t.Fatalf("explicit eBPF opt-out: flags=%v, err=%v", flags, err)
	}
	again, err := InstallScriptFlags(spec)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("InstallScriptFlags not deterministic: err=%v again=%#v", err, again)
	}
	if _, err := InstallScriptFlags(config.AgentProvisionSpec{LogCursorFile: presvPtr("/tmp/outside.cursor")}); err == nil {
		t.Fatal("InstallScriptFlags accepted log cursor outside managed state dir")
	}
	if _, err := InstallScriptFlags(config.AgentProvisionSpec{LogMaxBytes: presvPtr(int64(1))}); err == nil {
		t.Fatal("InstallScriptFlags accepted out-of-range log_max_bytes")
	}
	if _, err := InstallScriptFlags(config.AgentProvisionSpec{TLSMinVersion: presvPtr("1.1")}); err == nil {
		t.Fatal("InstallScriptFlags accepted invalid tls_min_version")
	}
}

type preservationPath struct {
	name string
	path func(*installHarness) string
}

var preservationPaths = []preservationPath{
	{"system", func(h *installHarness) string { return h.normalPath() }},
	{"restricted", func(h *installHarness) string { return h.restrictedPath() }},
}

func installScriptFlagArgs(t *testing.T, fragments []string) []string {
	t.Helper()
	var args []string
	for _, fragment := range fragments {
		var word strings.Builder
		started := false
		flush := func() {
			if started {
				args = append(args, word.String())
				word.Reset()
				started = false
			}
		}
		for i := 0; i < len(fragment); i++ {
			c := fragment[i]
			if c == '\'' {
				started = true
				for i++; i < len(fragment); i++ {
					if fragment[i] == '\'' {
						if i+3 < len(fragment) && fragment[i+1] == '\\' && fragment[i+2] == '\'' && fragment[i+3] == '\'' {
							word.WriteByte('\'')
							i += 3
							continue
						}
						break
					}
					word.WriteByte(fragment[i])
				}
				continue
			}
			if c == ' ' {
				flush()
				continue
			}
			started = true
			word.WriteByte(c)
		}
		flush()
	}
	return args
}

func runReplaceInstall(t *testing.T, h *installHarness, path string, extra ...string) (string, error) {
	t.Helper()
	url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho replacement-agent\n"))
	args := append([]string{"--download-url", url, "--replace-agent-config"}, extra...)
	return h.run(args, path, caFile)
}

func TestInstallScriptReplaceDetectsTLS13Forms(t *testing.T) {
	t.Parallel()
	configs := []struct {
		name, yaml string
	}{
		{"flow quoted", "server_url: \"https://custom.example.com\"\nagent: {tls_min_version: \"1.3\"}\n"},
		{"flow numeric", "server_url: \"https://custom.example.com\"\nagent: {tls_min_version: 1.3}\n"},
		{"quoted key", "server_url: \"https://custom.example.com\"\n\"tls_min_version\": \"1.3\"\n"},
		{"single quoted key", "server_url: \"https://custom.example.com\"\n'tls_min_version': '1.3'\n"},
		{"root flow mapping", "{server_url: \"https://custom.example.com\", tls_min_version: \"1.3\"}\n"},
		{"nested agent block", "server_url: \"https://custom.example.com\"\nagent:\n  tls_min_version: \"1.3\"\n"},
		{"multiline flow quoted", "server_url: \"https://custom.example.com\"\nagent: {\n  tls_min_version: \"1.3\"\n}\n"},
		{"multiline flow standalone", "agent: {\n  tls_min_version: \"1.3\"\n}\n"},
		{"multiline flow numeric", "agent: {\n  tls_min_version: 1.3\n}\n"},
	}
	for _, cfgCase := range configs {
		for _, pathCase := range preservationPaths {
			t.Run(cfgCase.name+"-"+pathCase.name, func(t *testing.T) {
				t.Parallel()
				h := newPreservationTestHarness(t)
				seedExistingPreservationHost(t, h)
				writePreservationFile(t, h.configFile, cfgCase.yaml, 0o600)
				out, err := runReplaceInstall(t, h, pathCase.path(h))
				if err != nil {
					t.Fatalf("replace install failed: %v\n%s", err, out)
				}
				assertPreservationFile(t, h.configFile+".bak", cfgCase.yaml)
				raw, err := os.ReadFile(h.configFile)
				if err != nil {
					t.Fatalf("read replaced config: %v", err)
				}
				cfg, err := config.ParseAgentConfigBytes(raw)
				if err != nil {
					t.Fatalf("parse replaced config: %v\n%s", err, raw)
				}
				if cfg.TLSMinVersion != "1.3" {
					t.Fatalf("tls_min_version = %q, want 1.3\n%s", cfg.TLSMinVersion, raw)
				}
			})
		}
	}
}

func TestInstallScriptReplaceTLSDetectionFailsClosed(t *testing.T) {
	t.Parallel()
	invalid := []struct {
		name, yaml, want string
		explicitOK       bool
	}{
		{"unrecognized value", "server_url: \"https://custom.example.com\"\ntls_min_version: \"1.4\"\n", "unable to determine existing tls_min_version", true},
		{"unterminated quote", "server_url: \"https://custom.example.com\"\ntls_min_version: \"1.3\n", "unable to safely inspect existing upgrade policy", false},
	}
	for _, cfgCase := range invalid {
		for _, pathCase := range preservationPaths {
			t.Run(cfgCase.name+"-"+pathCase.name, func(t *testing.T) {
				t.Parallel()
				h := newPreservationTestHarness(t)
				seedExistingPreservationHost(t, h)
				writePreservationFile(t, h.configFile, cfgCase.yaml, 0o600)
				out, err := runReplaceInstall(t, h, pathCase.path(h))
				if err == nil {
					t.Fatalf("expected replace to fail closed\n%s", out)
				}
				if !strings.Contains(out, cfgCase.want) {
					t.Fatalf("missing fail-closed error %q:\n%s", cfgCase.want, out)
				}
				assertPreservationFile(t, h.configFile, cfgCase.yaml)
				if _, err := os.Stat(h.configFile + ".bak"); !os.IsNotExist(err) {
					t.Fatalf("failed replace created backup: %v", err)
				}

				explicit := newPreservationTestHarness(t)
				seedExistingPreservationHost(t, explicit)
				writePreservationFile(t, explicit.configFile, cfgCase.yaml, 0o600)
				out, err = runReplaceInstall(t, explicit, pathCase.path(explicit), "--tls-min-version", "1.3")
				if !cfgCase.explicitOK {
					if err == nil || !strings.Contains(out, cfgCase.want) {
						t.Fatalf("expected explicit replace to fail closed with %q: err=%v\n%s", cfgCase.want, err, out)
					}
					assertPreservationFile(t, explicit.configFile, cfgCase.yaml)
					if _, err := os.Stat(explicit.configFile + ".bak"); !os.IsNotExist(err) {
						t.Fatalf("failed explicit replace created backup: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("explicit --tls-min-version failed: %v\n%s", err, out)
				}
				raw, err := os.ReadFile(explicit.configFile)
				if err != nil {
					t.Fatalf("read explicit config: %v", err)
				}
				cfg, err := config.ParseAgentConfigBytes(raw)
				if err != nil {
					t.Fatalf("parse explicit config: %v\n%s", err, raw)
				}
				if cfg.TLSMinVersion != "1.3" {
					t.Fatalf("explicit tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
				}
			})
		}
	}
}

func TestInstallScriptReplaceTLSDetectionFailsClosedOnMergeFallback(t *testing.T) {
	t.Parallel()
	mergeYAML := "server_url: \"https://custom.example.com\"\ndefaults: &d\n  tls_min_version: \"1.3\"\nagent:\n  <<: *d\n"
	h := newPreservationTestHarness(t)
	seedExistingPreservationHost(t, h)
	writePreservationFile(t, h.configFile, mergeYAML, 0o600)
	out, err := runReplaceInstall(t, h, h.restrictedPath())
	if err == nil || !strings.Contains(out, "unable to safely inspect existing upgrade policy") {
		t.Fatalf("expected merge fallback to fail closed: err=%v\n%s", err, out)
	}
	assertPreservationFile(t, h.configFile, mergeYAML)
	if _, err := os.Stat(h.configFile + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("failed merge replace created backup: %v", err)
	}

	explicit := newPreservationTestHarness(t)
	seedExistingPreservationHost(t, explicit)
	writePreservationFile(t, explicit.configFile, mergeYAML, 0o600)
	out, err = runReplaceInstall(t, explicit, explicit.restrictedPath(), "--tls-min-version", "1.3")
	if err == nil || !strings.Contains(out, "unable to safely inspect existing upgrade policy") {
		t.Fatalf("expected explicit merge replace to fail closed: err=%v\n%s", err, out)
	}
	assertPreservationFile(t, explicit.configFile, mergeYAML)
	if _, err := os.Stat(explicit.configFile + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("failed explicit merge replace created backup: %v", err)
	}
}

func TestInstallScriptReplaceTLSDetectionFailsClosedOnUnsupportedAWKYAML(t *testing.T) {
	t.Parallel()
	invalid := []struct {
		name, yaml string
	}{
		{"unbalanced flow mapping", "agent: {\n  server_url: \"https://hub.example\"\n"},
		{"unbalanced flow sequence", "server_url: \"https://custom.example.com\"\nagent: [\n  tls_min_version: \"1.3\"\n"},
		{"mismatched flow delimiters", "agent: {tls_min_version: 1.3, custom: [1, 2}]\n"},
		{"escaped unicode key", "\"\\u0074ls_min_version\": \"1.3\"\n"},
	}
	for _, cfgCase := range invalid {
		t.Run(cfgCase.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			seedExistingPreservationHost(t, h)
			writePreservationFile(t, h.configFile, cfgCase.yaml, 0o600)
			out, err := runReplaceInstall(t, h, h.restrictedPath())
			if err == nil || !strings.Contains(out, "unable to safely inspect existing upgrade policy") {
				t.Fatalf("expected AWK fallback to fail closed: err=%v\n%s", err, out)
			}
			assertPreservationFile(t, h.configFile, cfgCase.yaml)
			if _, err := os.Stat(h.configFile + ".bak"); !os.IsNotExist(err) {
				t.Fatalf("failed replace created backup: %v", err)
			}
		})
	}
}

func TestInstallScriptPreserveRestoresSensorsDropinAfterUninstall(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		config      string
		wantSensors bool
		wantLogs    bool
	}{
		{"restores ebpf with logs", "server_url: \"https://custom.example.com\"\nebpf_enabled: true\nlogs_enabled: true\n", true, true},
		{"restores ebpf without logs", "server_url: \"https://custom.example.com\"\nebpf_enabled: true\nlogs_enabled: false\n", true, false},
		{"leaves sensors absent when ebpf disabled", "server_url: \"https://custom.example.com\"\nebpf_enabled: false\nlogs_enabled: true\n", false, false},
		{"restores flow style sensors", "agent: {ebpf_enabled: true, logs_enabled: true}\n", true, true},
		{"restores flow runtime sensor", "server_url: \"https://custom.example.com\"\nruntime: {enabled: true}\n", true, false},
		{"restores nested runtime sensor", "server_url: \"https://custom.example.com\"\nruntime:\n  enabled: true\n", true, false},
		{"nested logs disables flat logs", "server_url: \"https://custom.example.com\"\nebpf_enabled: true\nlogs_enabled: true\nlogs:\n  enabled: false\n", true, false},
		{"nested runtime disables flat ebpf", "server_url: \"https://custom.example.com\"\nebpf_enabled: true\nlogs_enabled: true\nruntime:\n  enabled: false\n", false, false},
		{"multiline flow runtime sensor", "agent: {\n  runtime: {\n    enabled: true\n  },\n  logs: {\n    enabled: true\n  }\n}\n", true, true},
		{"unrelated tags mapping ignored", "server_url: \"https://custom.example.com\"\ntags:\n  ebpf_enabled: false\n  runtime:\n    enabled: false\n", true, false},
		{"unrelated flow tags mapping ignored", "server_url: \"https://custom.example.com\"\ntags: { ebpf_enabled: false, runtime: { enabled: false } }\n", true, false},
		{"indentless sequence under agent ignored", "agent:\n  custom:\n  - name: abc\n    ebpf_enabled: false\n", true, false},
		{"indentless sequence preserves sibling sensor", "agent:\n  custom:\n  - name: abc\n    runtime:\n      enabled: false\n  ebpf_enabled: true\n  logs_enabled: true\n", true, true},
	}
	for _, tc := range cases {
		for _, pathCase := range preservationPaths {
			t.Run(tc.name+"-"+pathCase.name, func(t *testing.T) {
				t.Parallel()
				h := newPreservationTestHarness(t)
				h.precreateToken()
				writePreservationFile(t, h.configFile, tc.config, 0o600)
				writePreservationFile(t, h.unitPath, preservationUnit, 0o644)
				writePreservationFile(t, h.sensorsUnit, managedSensors, 0o644)
				out, err := h.run([]string{"--uninstall"}, "", "")
				if err != nil {
					t.Fatalf("uninstall failed: %v\n%s", err, out)
				}
				for _, path := range []string{h.unitPath, h.sensorsUnit} {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Fatalf("%s still exists after uninstall: %v", path, err)
					}
				}
				url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho restored-agent\n"))
				out, err = h.run([]string{"--download-url", url}, pathCase.path(h), caFile)
				if err != nil {
					t.Fatalf("preserve reinstall failed: %v\n%s", err, out)
				}
				assertPreservationFile(t, h.configFile, tc.config)
				assertPreservationFile(t, h.tokenFile, "test-token\n")
				if _, err := os.Stat(h.unitPath); err != nil {
					t.Fatalf("unit not restored: %v", err)
				}
				if !tc.wantSensors {
					if _, err := os.Stat(h.sensorsUnit); !os.IsNotExist(err) {
						t.Fatalf("sensors dropin created while ebpf disabled: %v", err)
					}
					return
				}
				raw, err := os.ReadFile(h.sensorsUnit)
				if err != nil {
					t.Fatalf("sensors dropin not restored: %v", err)
				}
				for _, want := range []string{"CAP_BPF", "VULNFROG_ENABLE_EBPF=true"} {
					if !strings.Contains(string(raw), want) {
						t.Fatalf("restored sensors dropin missing %q:\n%s", want, raw)
					}
				}
				if gotLogs := strings.Contains(string(raw), "VULNFROG_ENABLE_LOGS=true"); gotLogs != tc.wantLogs {
					t.Fatalf("restored sensors logs env = %v, want %v:\n%s", gotLogs, tc.wantLogs, raw)
				}
			})
		}
	}
}

func TestInstallScriptPreserveRestoresSensorsDropinWithPythonYAML(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		config      string
		wantSensors bool
		wantLogs    bool
	}{
		{"restores flow style sensors", "{\"agent\": {\"ebpf_enabled\": true, \"logs_enabled\": true}}\n", true, true},
		{"restores nested runtime sensor", "{\"runtime\": {\"enabled\": true}}\n", true, false},
		{"nested runtime disables flat ebpf", "{\"ebpf_enabled\": true, \"logs_enabled\": true, \"runtime\": {\"enabled\": false}}\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			h.precreateToken()
			writePreservationFile(t, h.configFile, tc.config, 0o600)
			writePreservationFile(t, h.unitPath, preservationUnit, 0o644)
			writePreservationFile(t, h.sensorsUnit, managedSensors, 0o644)
			out, err := h.run([]string{"--uninstall"}, "", "")
			if err != nil {
				t.Fatalf("uninstall failed: %v\n%s", err, out)
			}
			pythonDir := filepath.Join(t.TempDir(), "python")
			writePythonYAMLShim(t, pythonDir)
			path := h.shimDir + string(os.PathListSeparator) + pythonDir + string(os.PathListSeparator) + h.toolDir
			url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho python-restored-agent\n"))
			out, err = h.run([]string{"--download-url", url}, path, caFile)
			if err != nil {
				t.Fatalf("preserve reinstall with python yaml failed: %v\n%s", err, out)
			}
			assertPreservationFile(t, h.configFile, tc.config)
			if !tc.wantSensors {
				if _, err := os.Stat(h.sensorsUnit); !os.IsNotExist(err) {
					t.Fatalf("sensors dropin created while ebpf disabled: %v", err)
				}
				return
			}
			raw, err := os.ReadFile(h.sensorsUnit)
			if err != nil {
				t.Fatalf("sensors dropin not restored: %v", err)
			}
			for _, want := range []string{"CAP_BPF", "VULNFROG_ENABLE_EBPF=true"} {
				if !strings.Contains(string(raw), want) {
					t.Fatalf("restored sensors dropin missing %q:\n%s", want, raw)
				}
			}
			if gotLogs := strings.Contains(string(raw), "VULNFROG_ENABLE_LOGS=true"); gotLogs != tc.wantLogs {
				t.Fatalf("restored sensors logs env = %v, want %v:\n%s", gotLogs, tc.wantLogs, raw)
			}
		})
	}
}

func writePythonYAMLShim(t *testing.T, dir string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for installer Python YAML path")
	}
	modDir := filepath.Join(dir, "pylib")
	writePreservationFile(t, filepath.Join(modDir, "yaml.py"), "import json\n\ndef safe_load(f):\n    return json.load(f)\n", 0o644)
	writeTestExec(t, filepath.Join(dir, "python3"), fmt.Sprintf("#!/bin/sh\nPYTHONPATH=%s exec %s \"$@\"\n", shQuoteTest(modDir), shQuoteTest(python)))
}

func TestInstallScriptFlagsRoundTripThroughInstaller(t *testing.T) {
	t.Parallel()
	spec := config.AgentProvisionSpec{
		EnableLogs:         presvPtr(true),
		EnableEBPF:         presvPtr(true),
		TLSMinVersion:      presvPtr("1.3"),
		Interval:           presvPtr(5 * time.Minute),
		InventoryInterval:  presvPtr(60 * time.Minute),
		Heartbeat:          presvPtr(30 * time.Second),
		LogsInterval:       presvPtr(15 * time.Second),
		JournaldFallback:   presvPtr(false),
		LogMaxBytes:        presvPtr(int64(65536)),
		LogMaxEvents:       presvPtr(100),
		RuntimeInterval:    presvPtr(1500 * time.Millisecond),
		UseDefaultTLSPaths: presvPtr(false),
		DockerSocket:       presvPtr("/run/docker.sock"),
		PodmanSocket:       presvPtr("/run/podman/podman.sock"),
		RetainProcessArgs:  presvPtr(true),
		Tags:               map[string]string{"env": "prod", "role": "web", "tier": ""},
		FIMPaths:           presvPtr([]string{"/etc/nginx/nginx.conf", "/etc/systemd/system/app.service"}),
		CanaryPaths:        presvPtr([]string{"/etc/vulnfrog/canary.txt"}),
		AuthLogPaths:       presvPtr([]string{"/var/log/auth.log"}),
		AuditLogPaths:      presvPtr([]string{"/var/log/audit/audit.log"}),
		FirewallLogPaths:   presvPtr([]string{"/var/log/firewall.log"}),
		TLSPaths:           presvPtr([]string{"/etc/ssl/certs/*.pem"}),
		TLSEndpoints:       presvPtr([]string{"tls.example.com:443", "[2001:db8::1]:443"}),
		ReplaceConfig:      true,
	}
	flags, err := InstallScriptFlags(spec)
	if err != nil {
		t.Fatalf("InstallScriptFlags: %v", err)
	}
	args := installScriptFlagArgs(t, flags)
	h := newPreservationTestHarness(t)
	h.precreateToken()
	url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho round-trip-agent\n"))
	args = append(args, "--download-url", url)
	out, err := h.run(args, "", caFile)
	if err != nil {
		t.Fatalf("round-trip install failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read round-trip config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(raw)
	if err != nil {
		t.Fatalf("parse round-trip config: %v\n%s", err, raw)
	}
	if cfg.TLSMinVersion != *spec.TLSMinVersion || cfg.Interval != *spec.Interval || cfg.InventoryInterval != *spec.InventoryInterval || cfg.Heartbeat != *spec.Heartbeat || cfg.LogsInterval != *spec.LogsInterval || cfg.RuntimeInterval != *spec.RuntimeInterval {
		t.Fatalf("round-trip durations/tls = %s/%s/%s/%s/%s/%s", cfg.TLSMinVersion, cfg.Interval, cfg.InventoryInterval, cfg.Heartbeat, cfg.LogsInterval, cfg.RuntimeInterval)
	}
	if cfg.LogsEnabled != *spec.EnableLogs || cfg.EBPFEnabled != *spec.EnableEBPF || cfg.RetainProcessArgs != *spec.RetainProcessArgs || cfg.JournaldFallback != *spec.JournaldFallback || cfg.UseDefaultTLSPaths != *spec.UseDefaultTLSPaths {
		t.Fatalf("round-trip bools = logs:%v ebpf:%v retain:%v journald:%v defaultTLS:%v", cfg.LogsEnabled, cfg.EBPFEnabled, cfg.RetainProcessArgs, cfg.JournaldFallback, cfg.UseDefaultTLSPaths)
	}
	if cfg.LogMaxBytes != *spec.LogMaxBytes || cfg.LogMaxEvents != *spec.LogMaxEvents || cfg.DockerSocket != *spec.DockerSocket || cfg.PodmanSocket != *spec.PodmanSocket {
		t.Fatalf("round-trip limits/sockets = maxBytes:%d maxEvents:%d docker:%s podman:%s", cfg.LogMaxBytes, cfg.LogMaxEvents, cfg.DockerSocket, cfg.PodmanSocket)
	}
	if !reflect.DeepEqual(cfg.Tags, spec.Tags) || !reflect.DeepEqual(cfg.FIMPaths, *spec.FIMPaths) || !reflect.DeepEqual(cfg.CanaryPaths, *spec.CanaryPaths) || !reflect.DeepEqual(cfg.AuthLogPaths, *spec.AuthLogPaths) || !reflect.DeepEqual(cfg.AuditLogPaths, *spec.AuditLogPaths) || !reflect.DeepEqual(cfg.FirewallLogPaths, *spec.FirewallLogPaths) || !reflect.DeepEqual(cfg.TLSPaths, *spec.TLSPaths) || !reflect.DeepEqual(cfg.TLSEndpoints, *spec.TLSEndpoints) {
		t.Fatalf("round-trip lists = tags:%v fim:%v canary:%v auth:%v audit:%v firewall:%v tlsPaths:%v tlsEndpoints:%v", cfg.Tags, cfg.FIMPaths, cfg.CanaryPaths, cfg.AuthLogPaths, cfg.AuditLogPaths, cfg.FirewallLogPaths, cfg.TLSPaths, cfg.TLSEndpoints)
	}
}

func newAgentTLSFixtureServer(t *testing.T, routes map[string][]byte) (string, string) {
	t.Helper()
	tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := routes[r.URL.Path]; ok {
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	}))
	return tlsSrv.URL, writeTLSCert(t, tlsSrv)
}

func newTestInstallECDSAKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal ECDSA public key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return priv, string(pemBytes)
}

func signInstallChecksums(t *testing.T, priv *ecdsa.PrivateKey, sums []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(sums)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign SHA256SUMS: %v", err)
	}
	return sig
}

func writeFakeCosign(t *testing.T, h *installHarness, logPath string) {
	t.Helper()
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> " + shQuoteTest(logPath) + "\n" +
		"bundle=\"\"; last=\"\"\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  case \"$1\" in\n" +
		"    --bundle) bundle=$2; shift 2 ;;\n" +
		"    *) last=$1; shift ;;\n" +
		"  esac\n" +
		"done\n" +
		"[ -n \"$bundle\" ] && [ -s \"$bundle\" ] && [ -s \"$last\" ] || exit 1\n" +
		"exit 0\n"
	writeTestExec(t, filepath.Join(h.shimDir, "cosign"), script)
}

func writeLoggingSystemctl(t *testing.T, h *installHarness, logPath string) {
	t.Helper()
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> " + shQuoteTest(logPath) + "\n" +
		"case \"${1:-}\" in is-active) exit 1 ;; *) exit 0 ;; esac\n"
	writeTestExec(t, filepath.Join(h.shimDir, "systemctl"), script)
}

func installAllowedKeyPath(t *testing.T) string {
	t.Helper()
	bases := []string{fmt.Sprintf("/run/user/%d", os.Getuid()), "/run"}
	for _, base := range bases {
		dir, err := os.MkdirTemp(base, "vulnfrog-test-key-*")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return filepath.Join(dir, "release.pub")
	}
	t.Skip("no writable non-untrusted path for upgrade_pubkey path test")
	return ""
}

func TestInstallScriptUpgradeUnitsMatchDeployFiles(t *testing.T) {
	t.Parallel()
	h := newPreservationHarness(t)
	h.precreateToken()
	logPath := filepath.Join(h.root, "systemctl.log")
	writeLoggingSystemctl(t, h, logPath)
	writeFakeCosign(t, h, filepath.Join(h.root, "cosign.log"))
	binary := []byte("#!/bin/sh\necho auto-agent\n")
	sums := []byte(installChecksums(binary))
	url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
		"/SHA256SUMS":               sums,
		"/SHA256SUMS.sigstore.json": []byte(`{"bundle":true}`),
		"/" + testInstallAgentName:  binary,
	})
	out, err := h.run([]string{"--download-url", url, "--enable-auto-upgrade"}, "", caFile)
	if err != nil {
		t.Fatalf("auto-upgrade install failed: %v\n%s", err, out)
	}
	deployDir := filepath.Join("..", "..", "deploy", "systemd")
	for _, tc := range []struct {
		name, installed, deploy string
	}{
		{"agent", h.unitPath, "vulnfrog-agent.service"},
		{"service", h.upgradeUnit, "vulnfrog-agent-upgrade.service"},
		{"timer", h.upgradeTimer, "vulnfrog-agent-upgrade.timer"},
	} {
		want, err := os.ReadFile(filepath.Join(deployDir, tc.deploy))
		if err != nil {
			t.Fatalf("read deploy %s: %v", tc.deploy, err)
		}
		got, err := os.ReadFile(tc.installed)
		if err != nil {
			t.Fatalf("read installed %s: %v", tc.name, err)
		}
		if string(got) != string(want) {
			t.Fatalf("installed %s does not match deploy unit:\nwant:\n%s\ngot:\n%s", tc.name, want, got)
		}
		info, err := os.Stat(tc.installed)
		if err != nil {
			t.Fatalf("stat installed %s: %v", tc.name, err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("installed %s mode = %o, want 0644", tc.name, info.Mode().Perm())
		}
	}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		logRaw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read systemctl log: %v", err)
		}
		if !strings.Contains(string(logRaw), "enable --now vulnfrog-agent-upgrade.timer") {
			t.Fatalf("systemctl log missing timer enable:\n%s", logRaw)
		}
	}
	rawCfg, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(rawCfg)
	if err != nil {
		t.Fatalf("parse config: %v\n%s", err, rawCfg)
	}
	if !cfg.AutoUpgrade {
		t.Fatal("auto_upgrade = false, want true")
	}
}

func TestInstallScriptInstallScriptFlagsAutoUpgradeRoundTrip(t *testing.T) {
	t.Parallel()
	priv, pemText := newTestInstallECDSAKey(t)
	binary := []byte("#!/bin/sh\necho roundtrip-ecdsa\n")
	sums := []byte(installChecksums(binary))
	sig := signInstallChecksums(t, priv, sums)
	spec := config.AgentProvisionSpec{
		AutoUpgrade:     presvPtr(true),
		AutoUpgradeWave: presvPtr("canary"),
		UpgradePubKey:   presvPtr(pemText),
	}
	flags, err := InstallScriptFlags(spec)
	if err != nil {
		t.Fatalf("InstallScriptFlags: %v", err)
	}
	if !reflect.DeepEqual(flags, []string{"--enable-auto-upgrade", "--upgrade-wave 'canary'", "--upgrade-pubkey-b64 '" + base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(pemText))) + "'"}) {
		t.Fatalf("flags = %v", flags)
	}
	args := installScriptFlagArgs(t, flags)
	h := newPreservationTestHarness(t)
	linkHarnessTool(t, h, "openssl")
	h.precreateToken()
	url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
		"/SHA256SUMS":              sums,
		"/SHA256SUMS.sig":          sig,
		"/" + testInstallAgentName: binary,
	})
	args = append(args, "--download-url", url)
	out, err := h.run(args, "", caFile)
	if err != nil {
		t.Fatalf("inline ECDSA round-trip install failed: %v\n%s", err, out)
	}
	rawCfg, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(rawCfg)
	if err != nil {
		t.Fatalf("parse config: %v\n%s", err, rawCfg)
	}
	if !cfg.AutoUpgrade || cfg.AutoUpgradeWave != "canary" || !cfg.UpgradePubKeyConfigured {
		t.Fatalf("cfg = auto:%v wave:%q pubkeyConfigured:%v", cfg.AutoUpgrade, cfg.AutoUpgradeWave, cfg.UpgradePubKeyConfigured)
	}
	wantPEM := strings.TrimSpace(pemText)
	if cfg.UpgradePubKey != wantPEM {
		t.Fatalf("upgrade_pubkey mismatch:\nwant %q\ngot  %q", wantPEM, cfg.UpgradePubKey)
	}
	pub, err := keymaterial.ParsePublicKeyPEM([]byte(cfg.UpgradePubKey), "release", releaseverify.MaxReleasePubKeyBytes)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	if !pub.Equal(&priv.PublicKey) {
		t.Fatal("parsed upgrade_pubkey does not match generated key")
	}

	out, err = h.run([]string{"--download-url", url, "--upgrade"}, h.restrictedPath(), caFile)
	if err != nil {
		t.Fatalf("inline ECDSA preserved rerun failed: %v\n%s", err, out)
	}
	rawCfgAfter, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read preserved config: %v", err)
	}
	if string(rawCfgAfter) != string(rawCfg) {
		t.Fatalf("preserved config changed:\nbefore:\n%s\nafter:\n%s", rawCfg, rawCfgAfter)
	}
}

func TestInstallScriptInstallScriptFlagsPathPubKeyRoundTrip(t *testing.T) {
	t.Parallel()
	priv, pemText := newTestInstallECDSAKey(t)
	keyPath := installAllowedKeyPath(t)
	if err := os.WriteFile(keyPath, []byte(pemText), 0o644); err != nil {
		t.Fatalf("write key path: %v", err)
	}
	binary := []byte("#!/bin/sh\necho roundtrip-path\n")
	sums := []byte(installChecksums(binary))
	sig := signInstallChecksums(t, priv, sums)
	spec := config.AgentProvisionSpec{
		AutoUpgrade:     presvPtr(false),
		AutoUpgradeWave: presvPtr("late"),
		UpgradePubKey:   presvPtr(keyPath),
	}
	flags, err := InstallScriptFlags(spec)
	if err != nil {
		t.Fatalf("InstallScriptFlags: %v", err)
	}
	if !reflect.DeepEqual(flags, []string{"--enable-auto-upgrade=false", "--upgrade-wave 'late'", "--upgrade-pubkey '" + keyPath + "'"}) {
		t.Fatalf("flags = %v", flags)
	}
	args := installScriptFlagArgs(t, flags)
	h := newPreservationHarness(t)
	h.precreateToken()
	url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
		"/SHA256SUMS":              sums,
		"/SHA256SUMS.sig":          sig,
		"/" + testInstallAgentName: binary,
	})
	args = append(args, "--download-url", url)
	out, err := h.run(args, "", caFile)
	if err != nil {
		t.Fatalf("path ECDSA round-trip install failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(h.upgradeTimer); !os.IsNotExist(err) {
		t.Fatalf("upgrade timer unexpectedly installed for auto_upgrade=false: %v", err)
	}
	rawCfg, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(rawCfg)
	if err != nil {
		t.Fatalf("parse config: %v\n%s", err, rawCfg)
	}
	if cfg.AutoUpgrade || cfg.AutoUpgradeWave != "late" || !cfg.UpgradePubKeyConfigured || cfg.UpgradePubKey != keyPath {
		t.Fatalf("cfg = auto:%v wave:%q configured:%v pubkey:%q", cfg.AutoUpgrade, cfg.AutoUpgradeWave, cfg.UpgradePubKeyConfigured, cfg.UpgradePubKey)
	}
	rawKey, err := os.ReadFile(cfg.UpgradePubKey)
	if err != nil {
		t.Fatalf("read configured key path: %v", err)
	}
	pub, err := keymaterial.ParsePublicKeyPEM(rawKey, "release", releaseverify.MaxReleasePubKeyBytes)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM path: %v", err)
	}
	if !pub.Equal(&priv.PublicKey) {
		t.Fatal("parsed path upgrade_pubkey does not match generated key")
	}
}

func linkHarnessTool(t *testing.T, h *installHarness, name string) {
	t.Helper()
	target, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is required for this test: %v", name, err)
	}
	dest := filepath.Join(h.toolDir, name)
	if _, err := os.Lstat(dest); err == nil {
		return
	}
	if err := os.Symlink(target, dest); err != nil {
		t.Fatalf("symlink %s into tool dir: %v", name, err)
	}
}

func TestInstallScriptPreservedPinAndMandatoryVerification(t *testing.T) {
	t.Parallel()
	priv, pemText := newTestInstallECDSAKey(t)
	binary := []byte("#!/bin/sh\necho preserved-agent\n")
	sums := []byte(installChecksums(binary))
	sig := signInstallChecksums(t, priv, sums)
	base64Sig := []byte(base64.StdEncoding.EncodeToString(sig))

	seedPinConfig := func(h *installHarness, pemValue string) {
		h.precreateToken()
		indented := "    " + strings.ReplaceAll(strings.TrimSpace(pemValue), "\n", "\n    ")
		writePreservationFile(t, h.configFile, "server_url: \"https://custom.example.com\"\nagent:\n  auto_upgrade: false\n  upgrade_pubkey: |-\n"+indented+"\n", 0o600)
		writePreservationFile(t, h.binPath, "#!/bin/sh\necho old\n", 0o755)
	}

	for _, tc := range []struct {
		name string
		sig  []byte
	}{
		{"raw-der-signature", sig},
		{"base64-signature", base64Sig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			linkHarnessTool(t, h, "openssl")
			seedPinConfig(h, pemText)
			url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
				"/SHA256SUMS":              sums,
				"/SHA256SUMS.sig":          tc.sig,
				"/" + testInstallAgentName: binary,
			})
			out, err := h.run([]string{"--download-url", url, "--upgrade"}, h.restrictedPath(), caFile)
			if err != nil {
				t.Fatalf("preserved pin upgrade failed: %v\n%s", err, out)
			}
			assertPreservationFile(t, h.binPath, string(binary))
			rawCfg, err := os.ReadFile(h.configFile)
			if err != nil {
				t.Fatalf("read preserved config: %v", err)
			}
			if !strings.Contains(string(rawCfg), "upgrade_pubkey: |-") {
				t.Fatalf("preserved config lost pin:\n%s", rawCfg)
			}
			cfg, err := config.ParseAgentConfigBytes(rawCfg)
			if err != nil {
				t.Fatalf("parse preserved config: %v\n%s", err, rawCfg)
			}
			if !cfg.UpgradePubKeyConfigured || cfg.UpgradePubKey != strings.TrimSpace(pemText) {
				t.Fatalf("preserved pin changed: configured=%v pubkey=%q", cfg.UpgradePubKeyConfigured, cfg.UpgradePubKey)
			}
		})
	}

	t.Run("existing pin rejects skip-checksum and sha256", func(t *testing.T) {
		t.Parallel()
		for _, args := range [][]string{
			{"--download-url", "https://dl.example.com", "--upgrade", "--skip-checksum"},
			{"--download-url", "https://dl.example.com", "--upgrade", "--sha256", sha256Hex(binary)},
		} {
			h := newPreservationHarness(t)
			seedPinConfig(h, pemText)
			out, err := h.run(args, "", "")
			if err == nil {
				t.Fatalf("expected mandatory verification rejection for %v:\n%s", args, out)
			}
			if !strings.Contains(out, "cannot be combined") {
				t.Fatalf("missing mandatory verification rejection for %v:\n%s", args, out)
			}
		}
	})

	t.Run("cosign substitution prohibited for ECDSA pin", func(t *testing.T) {
		t.Parallel()
		h := newPreservationTestHarness(t)
		seedPinConfig(h, pemText)
		cosignLog := filepath.Join(h.root, "cosign.log")
		writeFakeCosign(t, h, cosignLog)
		url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
			"/SHA256SUMS":               sums,
			"/SHA256SUMS.sig":           []byte("not-a-valid-signature"),
			"/SHA256SUMS.sigstore.json": []byte(`{"bundle":true}`),
			"/" + testInstallAgentName:  binary,
		})
		out, err := h.run([]string{"--download-url", url, "--upgrade"}, "", caFile)
		if err == nil || !strings.Contains(out, "ECDSA signature verification failed") {
			t.Fatalf("expected ECDSA failure without cosign fallback: err=%v\n%s", err, out)
		}
		assertPreservationFile(t, h.binPath, "#!/bin/sh\necho old\n")
		if _, statErr := os.Stat(cosignLog); statErr == nil {
			t.Fatalf("cosign was invoked despite ECDSA pin:\n%s", mustReadFile(t, cosignLog))
		}
	})

	t.Run("preserved auto_upgrade requires cosign", func(t *testing.T) {
		t.Parallel()
		h := newPreservationTestHarness(t)
		h.precreateToken()
		writePreservationFile(t, h.configFile, "server_url: \"https://custom.example.com\"\nauto_upgrade: true\n", 0o600)
		writePreservationFile(t, h.binPath, "#!/bin/sh\necho old\n", 0o755)
		out, err := h.run([]string{"--download-url", "https://dl.example.com", "--upgrade"}, h.restrictedPath(), "")
		if err == nil || !strings.Contains(out, "cosign") {
			t.Fatalf("expected preserved auto_upgrade to require cosign: err=%v\n%s", err, out)
		}
		assertPreservationFile(t, h.binPath, "#!/bin/sh\necho old\n")

		writeFakeCosign(t, h, filepath.Join(h.root, "cosign.log"))
		url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
			"/SHA256SUMS":               sums,
			"/SHA256SUMS.sigstore.json": []byte(`{"bundle":true}`),
			"/" + testInstallAgentName:  binary,
		})
		out, err = h.run([]string{"--download-url", url, "--upgrade"}, "", caFile)
		if err != nil {
			t.Fatalf("preserved auto_upgrade with cosign failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.binPath, string(binary))
	})
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

func TestInstallScriptRejectsMandatoryBypassOnFreshInstall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"auto with skip-checksum", []string{"--enable-auto-upgrade", "--skip-checksum"}},
		{"auto with sha256", []string{"--enable-auto-upgrade", "--sha256", strings.Repeat("a", 64)}},
		{"pubkey with skip-checksum", []string{"--upgrade-pubkey", "/etc/vulnfrog/release.pub", "--skip-checksum"}},
		{"pubkey with sha256", []string{"--upgrade-pubkey", "/etc/vulnfrog/release.pub", "--sha256", strings.Repeat("a", 64)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newInstallHarness(t)
			h.precreateToken()
			args := append([]string{"--download-url", "https://dl.example.com"}, tc.args...)
			out, err := h.run(args, "", "")
			if err == nil || !strings.Contains(out, "cannot be combined") {
				t.Fatalf("expected rejection for %v: err=%v\n%s", tc.args, err, out)
			}
		})
	}
}

func TestInstallScriptUpgradeTimerPreserveDisableUninstallAndPurgeLock(t *testing.T) {
	t.Parallel()
	binary := []byte("#!/bin/sh\necho timer-agent\n")
	sums := []byte(installChecksums(binary))
	url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
		"/SHA256SUMS":               sums,
		"/SHA256SUMS.sigstore.json": []byte(`{"bundle":true}`),
		"/" + testInstallAgentName:  binary,
	})
	h := newPreservationHarness(t)
	h.precreateToken()
	logPath := filepath.Join(h.root, "systemctl.log")
	writeLoggingSystemctl(t, h, logPath)
	writeFakeCosign(t, h, filepath.Join(h.root, "cosign.log"))

	out, err := h.run([]string{"--download-url", url, "--enable-auto-upgrade"}, "", caFile)
	if err != nil {
		t.Fatalf("auto install failed: %v\n%s", err, out)
	}
	customTimer := "# custom timer remains\n"
	customUnit := "# custom unit remains\n"
	writePreservationFile(t, h.upgradeTimer, customTimer, 0o644)
	writePreservationFile(t, h.upgradeUnit, customUnit, 0o644)
	out, err = h.run([]string{"--download-url", url, "--upgrade"}, "", caFile)
	if err != nil {
		t.Fatalf("preserve rerun failed: %v\n%s", err, out)
	}
	assertPreservationFile(t, h.upgradeTimer, customTimer)
	assertPreservationFile(t, h.upgradeUnit, customUnit)

	replaceURL, replaceCA := newPreservationAgentServer(t, binary)
	out, err = h.run([]string{"--download-url", replaceURL, "--replace-agent-config"}, "", replaceCA)
	if err == nil || !strings.Contains(out, "unable to download") {
		t.Fatalf("expected unsigned replace on auto-upgrade host to fail closed: err=%v\n%s", err, out)
	}
	assertPreservationFile(t, h.upgradeTimer, customTimer)
	assertPreservationFile(t, h.upgradeUnit, customUnit)

	signedURL, signedCA := newAgentTLSFixtureServer(t, map[string][]byte{
		"/SHA256SUMS":               sums,
		"/SHA256SUMS.sigstore.json": []byte(`{"bundle":true}`),
		"/" + testInstallAgentName:  binary,
	})
	out, err = h.run([]string{"--download-url", signedURL, "--replace-agent-config"}, "", signedCA)
	if err != nil {
		t.Fatalf("signed replace install failed: %v\n%s", err, out)
	}
	for _, path := range []string{h.upgradeUnit, h.upgradeTimer} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after replace without auto-upgrade: %v", path, err)
		}
	}
	rawCfg, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read replaced config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(rawCfg)
	if err != nil {
		t.Fatalf("parse replaced config: %v\n%s", err, rawCfg)
	}
	if cfg.AutoUpgrade {
		t.Fatalf("auto_upgrade = true after disabling replace:\n%s", rawCfg)
	}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		logRaw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read systemctl log: %v", err)
		}
		if !strings.Contains(string(logRaw), "stop vulnfrog-agent-upgrade.timer") || !strings.Contains(string(logRaw), "disable vulnfrog-agent-upgrade.timer") {
			t.Fatalf("systemctl log missing timer stop/disable:\n%s", logRaw)
		}
	}

	lockPath := filepath.Join(h.upgradeStateDir, "upgrade.lock")
	beforeInfo, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("stat upgrade lock before uninstall: %v", err)
	}
	writePreservationFile(t, filepath.Join(h.upgradeStateDir, "state.json"), "{}", 0o600)
	writePreservationFile(t, filepath.Join(h.upgradeStateDir, "cosign-cache", "entry"), "cached", 0o600)
	writePreservationFile(t, h.binPath+".prev", "prev", 0o755)
	writePreservationFile(t, h.binPath+".tmp.12345", "tmp", 0o755)
	writePreservationFile(t, h.upgradeUnit, customUnit, 0o644)
	writePreservationFile(t, h.upgradeTimer, customTimer, 0o644)

	out, err = h.run([]string{"--uninstall", "--purge"}, "", "")
	if err != nil {
		t.Fatalf("uninstall --purge failed: %v\n%s", err, out)
	}
	for _, path := range []string{h.binPath, h.binPath + ".prev", h.binPath + ".tmp.12345", h.upgradeUnit, h.upgradeTimer, h.configFile, filepath.Join(h.upgradeStateDir, "state.json")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after uninstall --purge: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(h.upgradeStateDir, "cosign-cache")); !os.IsNotExist(err) {
		t.Fatalf("cosign-cache still exists after uninstall --purge: %v", err)
	}
	afterInfo, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("stat upgrade lock after uninstall: %v", err)
	}
	if !os.SameFile(beforeInfo, afterInfo) {
		t.Fatal("upgrade.lock inode changed or was unlinked by --purge")
	}
}

func detectExistingUpgradePolicyForTest(t *testing.T, yamlText string, restricted bool) (string, error) {
	t.Helper()
	h := newInstallHarness(t)
	raw, err := os.ReadFile(h.scriptPath)
	if err != nil {
		t.Fatalf("read harness script: %v", err)
	}
	script := string(raw)
	marker := "SERVER_URL=$DEFAULT_SERVER_URL"
	idx := strings.Index(script, marker)
	if idx < 0 {
		t.Fatal("harness script missing main entry marker")
	}
	script = script[:idx] + "detect_existing_upgrade_policy \"$1\"\n"
	if err := os.WriteFile(h.scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write detector script: %v", err)
	}
	configPath := filepath.Join(h.root, "policy.yaml")
	writePreservationFile(t, configPath, yamlText, 0o600)
	path := h.normalPath()
	if restricted {
		path = h.restrictedPath()
	}
	return h.run([]string{configPath}, path, "")
}

func TestInstallScriptExistingUpgradePolicyDetection(t *testing.T) {
	t.Parallel()
	pemBlock := "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"
	cases := []struct {
		name, yaml, pyWant, awkWant string
		pyOK, awkOK                 bool
	}{
		{
			name:    "multi-line auto_upgrade true",
			yaml:    "auto_upgrade:\n  true\n",
			pyOK:    true,
			pyWant:  "auto=1\npubkey=none",
			awkOK:   true,
			awkWant: "auto=1\npubkey=none",
		},
		{
			name:    "inline literal block pem",
			yaml:    "upgrade_pubkey: |-\n  -----BEGIN PUBLIC KEY-----\n  AAAA\n  -----END PUBLIC KEY-----\n",
			pyOK:    true,
			pyWant:  "auto=0\npubkey=pem\n" + pemBlock,
			awkOK:   true,
			awkWant: "auto=0\npubkey=pem\n" + pemBlock,
		},
		{
			name:    "flow mapping quoted paths",
			yaml:    "agent: {auto_upgrade: true, upgrade_pubkey: \"/etc/vulnfrog key/release.pub\"}\n",
			pyOK:    true,
			pyWant:  "auto=1\npubkey=path\n/etc/vulnfrog key/release.pub",
			awkOK:   true,
			awkWant: "auto=1\npubkey=path\n/etc/vulnfrog key/release.pub",
		},
		{
			name:    "next line quoted path",
			yaml:    "agent:\n  upgrade_pubkey:\n    \"/etc/vulnfrog key/release.pub\"\n",
			pyOK:    true,
			pyWant:  "auto=0\npubkey=path\n/etc/vulnfrog key/release.pub",
			awkOK:   true,
			awkWant: "auto=0\npubkey=path\n/etc/vulnfrog key/release.pub",
		},
		{
			name:   "unquoted path with space",
			yaml:   "upgrade_pubkey: /etc/vulnfrog key/release.pub\n",
			pyOK:   true,
			pyWant: "auto=0\npubkey=path\n/etc/vulnfrog key/release.pub",
			awkOK:  false,
		},
		{
			name:  "merge key anchor",
			yaml:  "defaults: &d\n  auto_upgrade: true\nagent:\n  <<: *d\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "alias value",
			yaml:  "agent:\n  auto_upgrade: *d\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "invalid yaml flow",
			yaml:  "agent: [unclosed\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "quoted auto_upgrade string",
			yaml:  "auto_upgrade: \"true\"\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "non-string upgrade_pubkey list",
			yaml:  "upgrade_pubkey: [a, b]\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "numeric upgrade_pubkey",
			yaml:  "upgrade_pubkey: 12345\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "duplicate auto_upgrade",
			yaml:  "auto_upgrade: true\nauto_upgrade: false\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:    "bom prefixed auto_upgrade true",
			yaml:    "\ufeffauto_upgrade: true\n",
			pyOK:    true,
			pyWant:  "auto=1\npubkey=none",
			awkOK:   true,
			awkWant: "auto=1\npubkey=none",
		},
		{
			name:    "bom prefixed upgrade_pubkey",
			yaml:    "\ufeffupgrade_pubkey: /etc/vulnfrog/release.pub\n",
			pyOK:    true,
			pyWant:  "auto=0\npubkey=path\n/etc/vulnfrog/release.pub",
			awkOK:   true,
			awkWant: "auto=0\npubkey=path\n/etc/vulnfrog/release.pub",
		},
		{
			name:    "bom prefixed nested agent policy",
			yaml:    "\ufeffagent:\n  auto_upgrade: True\n  upgrade_pubkey: \"/etc/vulnfrog/release.pub\"\n",
			pyOK:    true,
			pyWant:  "auto=1\npubkey=path\n/etc/vulnfrog/release.pub",
			awkOK:   true,
			awkWant: "auto=1\npubkey=path\n/etc/vulnfrog/release.pub",
		},
		{
			name:  "duplicate upgrade_pubkey",
			yaml:  "upgrade_pubkey: /etc/a.pub\nupgrade_pubkey: /etc/b.pub\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "duplicate nested auto_upgrade",
			yaml:  "agent:\n  auto_upgrade: false\n  auto_upgrade: true\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "duplicate unrelated key",
			yaml:  "server_url: https://a.example\ntags:\n  env: a\n  env: b\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "auto_upgrade yes rejected",
			yaml:  "auto_upgrade: yes\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "auto_upgrade on rejected",
			yaml:  "auto_upgrade: on\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:  "auto_upgrade mixed case rejected",
			yaml:  "auto_upgrade: tRuE\n",
			pyOK:  false,
			awkOK: false,
		},
		{
			name:    "auto_upgrade TRUE accepted",
			yaml:    "auto_upgrade: TRUE\n",
			pyOK:    true,
			pyWant:  "auto=1\npubkey=none",
			awkOK:   true,
			awkWant: "auto=1\npubkey=none",
		},
		{
			name:    "auto_upgrade False accepted",
			yaml:    "auto_upgrade: False\n",
			pyOK:    true,
			pyWant:  "auto=0\npubkey=none",
			awkOK:   true,
			awkWant: "auto=0\npubkey=none",
		},
	}
	for _, tc := range cases {
		for _, pathCase := range []struct {
			name       string
			restricted bool
			ok         bool
			want       string
		}{
			{"python", false, tc.pyOK, tc.pyWant},
			{"awk", true, tc.awkOK, tc.awkWant},
		} {
			t.Run(tc.name+"-"+pathCase.name, func(t *testing.T) {
				t.Parallel()
				out, err := detectExistingUpgradePolicyForTest(t, tc.yaml, pathCase.restricted)
				if pathCase.ok {
					if err != nil {
						t.Fatalf("detect failed: %v\n%s", err, out)
					}
					if got := strings.TrimRight(out, "\r\n"); got != pathCase.want {
						t.Fatalf("detect output mismatch:\nwant %q\ngot  %q", pathCase.want, got)
					}
					return
				}
				if err == nil {
					t.Fatalf("expected detector to fail closed, got:\n%s", out)
				}
			})
		}
	}
}

func TestInstallScriptReplaceConfigPreservesExistingVerificationRequirements(t *testing.T) {
	t.Parallel()
	oldBinary := []byte("#!/bin/sh\necho old-agent\n")
	newBinary := []byte("#!/bin/sh\necho new-agent\n")

	t.Run("existing auto_upgrade blocks unsigned replace and signed replace disables timer", func(t *testing.T) {
		t.Parallel()
		sums := []byte(installChecksums(newBinary))
		oldYAML := "server_url: \"https://custom.example.com\"\nauto_upgrade:\n  true\n"
		customTimer := "# custom timer\n"
		customUnit := "# custom unit\n"
		h := newPreservationTestHarness(t)
		h.precreateToken()
		writePreservationFile(t, h.configFile, oldYAML, 0o600)
		writePreservationFile(t, h.binPath, string(oldBinary), 0o755)
		writePreservationFile(t, h.upgradeTimer, customTimer, 0o644)
		writePreservationFile(t, h.upgradeUnit, customUnit, 0o644)
		writeFakeCosign(t, h, filepath.Join(h.root, "cosign.log"))

		unsignedURL, unsignedCA := newPreservationAgentServer(t, newBinary)
		out, err := h.run([]string{"--download-url", unsignedURL, "--replace-agent-config", "--enable-auto-upgrade=false"}, h.restrictedPath(), unsignedCA)
		if err == nil || !strings.Contains(out, "unable to download") {
			t.Fatalf("expected unsigned replace to fail closed: err=%v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile, oldYAML)
		assertPreservationFile(t, h.binPath, string(oldBinary))
		assertPreservationFile(t, h.upgradeTimer, customTimer)
		assertPreservationFile(t, h.upgradeUnit, customUnit)
		if _, err := os.Stat(h.configFile + ".bak"); !os.IsNotExist(err) {
			t.Fatalf("failed replace created backup: %v", err)
		}

		signedURL, signedCA := newAgentTLSFixtureServer(t, map[string][]byte{
			"/SHA256SUMS":               sums,
			"/SHA256SUMS.sigstore.json": []byte(`{"bundle":true}`),
			"/" + testInstallAgentName:  newBinary,
		})
		out, err = h.run([]string{"--download-url", signedURL, "--replace-agent-config", "--enable-auto-upgrade=false"}, h.restrictedPath(), signedCA)
		if err != nil {
			t.Fatalf("signed replace failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile+".bak", oldYAML)
		assertPreservationFile(t, h.binPath, string(newBinary))
		for _, path := range []string{h.upgradeUnit, h.upgradeTimer} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("%s still exists after disabling replace: %v", path, err)
			}
		}
		rawCfg, err := os.ReadFile(h.configFile)
		if err != nil {
			t.Fatalf("read replaced config: %v", err)
		}
		cfg, err := config.ParseAgentConfigBytes(rawCfg)
		if err != nil {
			t.Fatalf("parse replaced config: %v\n%s", err, rawCfg)
		}
		if cfg.AutoUpgrade || cfg.UpgradePubKeyConfigured {
			t.Fatalf("replaced config kept old policy:\n%s", rawCfg)
		}
	})

	t.Run("existing pin enforced on replace unless explicit rotation", func(t *testing.T) {
		t.Parallel()
		priv1, pem1 := newTestInstallECDSAKey(t)
		priv2, pem2 := newTestInstallECDSAKey(t)
		sums := []byte(installChecksums(newBinary))
		sig1 := signInstallChecksums(t, priv1, sums)
		sig2 := signInstallChecksums(t, priv2, sums)
		indented := "  " + strings.ReplaceAll(strings.TrimSpace(pem1), "\n", "\n  ")
		oldYAML := "server_url: \"https://custom.example.com\"\nauto_upgrade: false\nupgrade_pubkey: |-\n" + indented + "\n"
		seed := func(t *testing.T) *installHarness {
			t.Helper()
			h := newPreservationTestHarness(t)
			linkHarnessTool(t, h, "openssl")
			h.precreateToken()
			writePreservationFile(t, h.configFile, oldYAML, 0o600)
			writePreservationFile(t, h.binPath, string(oldBinary), 0o755)
			return h
		}

		h := seed(t)
		unsignedURL, unsignedCA := newPreservationAgentServer(t, newBinary)
		out, err := h.run([]string{"--download-url", unsignedURL, "--replace-agent-config"}, h.restrictedPath(), unsignedCA)
		if err == nil || !strings.Contains(out, "unable to download") {
			t.Fatalf("expected replace without signature to fail: err=%v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile, oldYAML)
		assertPreservationFile(t, h.binPath, string(oldBinary))
		if _, err := os.Stat(h.configFile + ".bak"); !os.IsNotExist(err) {
			t.Fatalf("failed replace created backup: %v", err)
		}

		h = seed(t)
		signedURL, signedCA := newAgentTLSFixtureServer(t, map[string][]byte{
			"/SHA256SUMS":              sums,
			"/SHA256SUMS.sig":          sig1,
			"/" + testInstallAgentName: newBinary,
		})
		out, err = h.run([]string{"--download-url", signedURL, "--replace-agent-config"}, h.restrictedPath(), signedCA)
		if err != nil {
			t.Fatalf("signed replace with existing pin failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile+".bak", oldYAML)
		assertPreservationFile(t, h.binPath, string(newBinary))
		rawCfg, err := os.ReadFile(h.configFile)
		if err != nil {
			t.Fatalf("read replaced config: %v", err)
		}
		cfg, err := config.ParseAgentConfigBytes(rawCfg)
		if err != nil {
			t.Fatalf("parse replaced config: %v\n%s", err, rawCfg)
		}
		if cfg.AutoUpgrade || cfg.UpgradePubKeyConfigured {
			t.Fatalf("replaced config kept existing pin:\n%s", rawCfg)
		}

		b64New := base64.StdEncoding.EncodeToString([]byte(pem2))
		h = seed(t)
		oldSigURL, oldSigCA := newAgentTLSFixtureServer(t, map[string][]byte{
			"/SHA256SUMS":              sums,
			"/SHA256SUMS.sig":          sig1,
			"/" + testInstallAgentName: newBinary,
		})
		out, err = h.run([]string{"--download-url", oldSigURL, "--replace-agent-config", "--upgrade-pubkey-b64", b64New}, h.restrictedPath(), oldSigCA)
		if err == nil || !strings.Contains(out, "ECDSA signature verification failed") {
			t.Fatalf("expected rotation to verify with new key only: err=%v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile, oldYAML)
		assertPreservationFile(t, h.binPath, string(oldBinary))

		h = seed(t)
		newSigURL, newSigCA := newAgentTLSFixtureServer(t, map[string][]byte{
			"/SHA256SUMS":              sums,
			"/SHA256SUMS.sig":          sig2,
			"/" + testInstallAgentName: newBinary,
		})
		out, err = h.run([]string{"--download-url", newSigURL, "--replace-agent-config", "--upgrade-pubkey-b64", b64New}, h.restrictedPath(), newSigCA)
		if err != nil {
			t.Fatalf("rotated pin replace failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile+".bak", oldYAML)
		assertPreservationFile(t, h.binPath, string(newBinary))
		rawCfg, err = os.ReadFile(h.configFile)
		if err != nil {
			t.Fatalf("read rotated config: %v", err)
		}
		cfg, err = config.ParseAgentConfigBytes(rawCfg)
		if err != nil {
			t.Fatalf("parse rotated config: %v\n%s", err, rawCfg)
		}
		if !cfg.UpgradePubKeyConfigured || cfg.UpgradePubKey != strings.TrimSpace(pem2) {
			t.Fatalf("rotated config pubkey = %q, want new key", cfg.UpgradePubKey)
		}
	})

	t.Run("no-download replace disables timer and pin when binary unchanged", func(t *testing.T) {
		t.Parallel()
		oldYAML := "server_url: \"https://custom.example.com\"\nauto_upgrade: true\nupgrade_pubkey: |-\n  -----BEGIN PUBLIC KEY-----\n  AAAA\n  -----END PUBLIC KEY-----\n"
		customTimer := "# timer\n"
		customUnit := "# unit\n"
		h := newPreservationHarness(t)
		h.precreateToken()
		writePreservationFile(t, h.configFile, oldYAML, 0o600)
		writePreservationFile(t, h.binPath, string(newBinary), 0o755)
		writePreservationFile(t, h.upgradeTimer, customTimer, 0o644)
		writePreservationFile(t, h.upgradeUnit, customUnit, 0o644)
		out, err := h.run([]string{"--download-url", "https://127.0.0.1:1", "--replace-agent-config", "--enable-auto-upgrade=false", "--skip-checksum"}, h.restrictedPath(), "")
		if err != nil {
			t.Fatalf("no-download replace failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile+".bak", oldYAML)
		assertPreservationFile(t, h.binPath, string(newBinary))
		for _, path := range []string{h.upgradeUnit, h.upgradeTimer} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("%s still exists after no-download replace: %v", path, err)
			}
		}
		rawCfg, err := os.ReadFile(h.configFile)
		if err != nil {
			t.Fatalf("read replaced config: %v", err)
		}
		cfg, err := config.ParseAgentConfigBytes(rawCfg)
		if err != nil {
			t.Fatalf("parse replaced config: %v\n%s", err, rawCfg)
		}
		if cfg.AutoUpgrade || cfg.UpgradePubKeyConfigured {
			t.Fatalf("replaced config kept old policy:\n%s", rawCfg)
		}
	})
}

func encodeTestPublicKeyPEM(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestInstallScriptUpgradePubKeyValidationFailsClosed(t *testing.T) {
	t.Parallel()
	_, p256PEM := newTestInstallECDSAKey(t)

	runInline := func(t *testing.T, pemText, want string) {
		t.Helper()
		h := newPreservationHarness(t)
		h.precreateToken()
		b64 := base64.StdEncoding.EncodeToString([]byte(pemText))
		out, err := h.run([]string{"--download-url", "https://127.0.0.1:1", "--upgrade-pubkey-b64", b64}, h.normalPath(), "")
		if err == nil || !strings.Contains(out, want) {
			t.Fatalf("expected rejection containing %q: err=%v\n%s", want, err, out)
		}
	}

	t.Run("corrupt inline pem", func(t *testing.T) {
		t.Parallel()
		runInline(t, "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "valid ECDSA P-256")
	})
	t.Run("rsa key", func(t *testing.T) {
		t.Parallel()
		runInline(t, preservationRSAPublicPEM, "ECDSA P-256")
	})
	t.Run("ed25519 key", func(t *testing.T) {
		t.Parallel()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate ed25519 key: %v", err)
		}
		runInline(t, encodeTestPublicKeyPEM(t, pub), "ECDSA P-256")
	})
	t.Run("p384 key", func(t *testing.T) {
		t.Parallel()
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("generate p384 key: %v", err)
		}
		runInline(t, encodeTestPublicKeyPEM(t, &priv.PublicKey), "ECDSA P-256")
	})

	runPath := func(t *testing.T, keyPath, want string) {
		t.Helper()
		h := newPreservationHarness(t)
		h.precreateToken()
		out, err := h.run([]string{"--download-url", "https://127.0.0.1:1", "--upgrade-pubkey", keyPath}, h.normalPath(), "")
		if err == nil || !strings.Contains(out, want) {
			t.Fatalf("expected path rejection containing %q: err=%v\n%s", want, err, out)
		}
	}
	writeAllowed := func(t *testing.T, content string, mode os.FileMode) string {
		t.Helper()
		keyPath := installAllowedKeyPath(t)
		if err := os.WriteFile(keyPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write key path: %v", err)
		}
		if err := os.Chmod(keyPath, mode); err != nil {
			t.Fatalf("chmod key path: %v", err)
		}
		return keyPath
	}

	t.Run("symlink file", func(t *testing.T) {
		t.Parallel()
		realPath := writeAllowed(t, p256PEM, 0o600)
		symlinkPath := installAllowedKeyPath(t)
		if err := os.Symlink(realPath, symlinkPath); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		runPath(t, symlinkPath, "symlinks")
	})
	t.Run("symlink ancestor directory", func(t *testing.T) {
		t.Parallel()
		basePath := installAllowedKeyPath(t)
		baseDir := filepath.Dir(basePath)
		realDir := filepath.Join(baseDir, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatalf("mkdir real dir: %v", err)
		}
		keyPath := filepath.Join(realDir, "release.pub")
		if err := os.WriteFile(keyPath, []byte(p256PEM), 0o600); err != nil {
			t.Fatalf("write ancestor key: %v", err)
		}
		linkDir := filepath.Join(baseDir, "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		runPath(t, filepath.Join(linkDir, "release.pub"), "symlinks")
	})
	t.Run("group writable", func(t *testing.T) {
		t.Parallel()
		runPath(t, writeAllowed(t, p256PEM, 0o664), "group-writable")
	})
	t.Run("world writable", func(t *testing.T) {
		t.Parallel()
		runPath(t, writeAllowed(t, p256PEM, 0o646), "world-writable")
	})
	t.Run("empty file", func(t *testing.T) {
		t.Parallel()
		runPath(t, writeAllowed(t, "", 0o600), "empty")
	})
	t.Run("oversized file", func(t *testing.T) {
		t.Parallel()
		runPath(t, writeAllowed(t, strings.Repeat("A", 16385), 0o600), "exceeds 16384")
	})
	t.Run("directory path", func(t *testing.T) {
		t.Parallel()
		dirPath := installAllowedKeyPath(t)
		if err := os.Mkdir(dirPath, 0o700); err != nil {
			t.Fatalf("mkdir key path: %v", err)
		}
		runPath(t, dirPath, "file not found")
	})
	t.Run("non root owned path rejected when running as root", func(t *testing.T) {
		t.Parallel()
		keyPath := writeAllowed(t, p256PEM, 0o600)
		realStat, err := exec.LookPath("stat")
		if err != nil {
			t.Skip("stat is required for ownership check test")
		}
		h := newPreservationHarness(t)
		h.precreateToken()
		statShim := "#!/bin/sh\n" +
			"if [ \"$2\" = \"%u\" ] && [ \"$3\" = " + shQuoteTest(keyPath) + " ]; then echo 1; exit 0; fi\n" +
			"if [ \"$2\" = \"%u\" ]; then echo 0; exit 0; fi\n" +
			"exec " + shQuoteTest(realStat) + " \"$@\"\n"
		writeTestExec(t, filepath.Join(h.shimDir, "stat"), statShim)
		out, err := h.run([]string{"--download-url", "https://127.0.0.1:1", "--upgrade-pubkey", keyPath}, h.normalPath(), "")
		if err == nil || !strings.Contains(out, "owned by root") {
			t.Fatalf("expected root ownership rejection: err=%v\n%s", err, out)
		}
	})
}

func TestInstallScriptRejectsMalformedAndDuplicateChecksums(t *testing.T) {
	t.Parallel()
	binary := []byte("#!/bin/sh\necho checksum-agent\n")
	sum := sha256Hex(binary)
	cases := []struct {
		name       string
		checksums  string
		wantOK     bool
		wantSubstr string
	}{
		{"duplicate exact", sum + "  " + testInstallAgentName + "\n" + sum + "  " + testInstallAgentName + "\n", false, "duplicate"},
		{"duplicate mixed separator", sum + "  " + testInstallAgentName + "\n" + sum + " *" + testInstallAgentName + "\n", false, "duplicate"},
		{"single space separator", sum + " " + testInstallAgentName + "\n", false, "checksum"},
		{"extra leading star", sum + "  *" + testInstallAgentName + "\n", false, "checksum"},
		{"path component", sum + "  dir/" + testInstallAgentName + "\n", false, "checksum"},
		{"short digest", "abc  " + testInstallAgentName + "\n", false, "checksum"},
		{"target trailing whitespace", sum + "  " + testInstallAgentName + "  \n", false, "checksum"},
		{"other asset alongside target", sum + "  " + testInstallAgentName + "\n" + strings.Repeat("b", 64) + "  " + testInstallAgentName + ".tar.gz\n", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			h.precreateToken()
			url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
				"/SHA256SUMS":              []byte(tc.checksums),
				"/" + testInstallAgentName: binary,
			})
			out, err := h.run([]string{"--download-url", url}, h.restrictedPath(), caFile)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("install failed: %v\n%s", err, out)
				}
				assertPreservationFile(t, h.binPath, string(binary))
				return
			}
			assertInstallFailed(t, out, err, h.binPath, tc.wantSubstr)
		})
	}
}

func TestInstallScriptDefersUpgradeLockUntilAfterDownloadVerification(t *testing.T) {
	t.Parallel()
	binary := []byte("#!/bin/sh\necho lock-agent\n")
	sums := []byte(installChecksums(binary))
	h := newPreservationTestHarness(t)
	h.precreateToken()
	lockPath := filepath.Join(h.upgradeStateDir, "upgrade.lock")
	tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(lockPath); err == nil {
			t.Errorf("upgrade lock exists during download of %s", r.URL.Path)
		}
		switch r.URL.Path {
		case "/SHA256SUMS":
			_, _ = w.Write(sums)
		case "/" + testInstallAgentName:
			_, _ = w.Write(binary)
		default:
			http.NotFound(w, r)
		}
	}))
	caFile := writeTLSCert(t, tlsSrv)
	out, err := h.run([]string{"--download-url", tlsSrv.URL}, h.restrictedPath(), caFile)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("upgrade lock missing after install: %v", err)
	}
}

func installPolicyMutatingCurl(t *testing.T, h *installHarness, configYAML string) {
	t.Helper()
	realCurl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatalf("curl is required for concurrent policy test: %v", err)
	}
	shim := "#!/bin/sh\n" +
		"last=\"\"\n" +
		"for arg in \"$@\"; do last=\"$arg\"; done\n" +
		shQuoteTest(realCurl) + " \"$@\"\n" +
		"rc=$?\n" +
		"case \"$last\" in\n" +
		"  */" + testInstallAgentName + ")\n" +
		"    printf '%s' " + shQuoteTest(configYAML) + " > " + shQuoteTest(h.configFile) + "\n" +
		"    ;;\n" +
		"esac\n" +
		"exit $rc\n"
	writeTestExec(t, filepath.Join(h.shimDir, "curl"), shim)
}

func TestInstallScriptRejectsConcurrentUpgradePolicyChangeDuringDownload(t *testing.T) {
	t.Parallel()
	newBinary := []byte("#!/bin/sh\necho new-agent\n")
	const wantErr = "agent upgrade policy changed concurrently during installation; rerun"

	t.Run("existing config gains auto_upgrade", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		oldBinary := seedExistingPreservationHost(t, h)
		url, caFile := newPreservationAgentServer(t, newBinary)
		mutated := "server_url: \"https://custom.example.com\"\nauto_upgrade: true\n"
		installPolicyMutatingCurl(t, h, mutated)
		out, err := h.run([]string{"--download-url", url, "--upgrade"}, h.restrictedPath(), caFile)
		if err == nil || !strings.Contains(out, wantErr) {
			t.Fatalf("expected concurrent policy rejection: err=%v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile, mutated)
		assertPreservationFile(t, h.binPath, string(oldBinary))
		assertPreservationFile(t, h.unitPath, preservationUnit)
		assertPreservationFile(t, h.sensorsUnit, preservationSensors)
	})

	t.Run("existing config gains upgrade_pubkey", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		oldBinary := seedExistingPreservationHost(t, h)
		url, caFile := newPreservationAgentServer(t, newBinary)
		mutated := "server_url: \"https://custom.example.com\"\nupgrade_pubkey: /etc/vulnfrog/release.pub\n"
		installPolicyMutatingCurl(t, h, mutated)
		out, err := h.run([]string{"--download-url", url, "--upgrade"}, h.restrictedPath(), caFile)
		if err == nil || !strings.Contains(out, wantErr) {
			t.Fatalf("expected concurrent policy rejection: err=%v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile, mutated)
		assertPreservationFile(t, h.binPath, string(oldBinary))
		assertPreservationFile(t, h.unitPath, preservationUnit)
		assertPreservationFile(t, h.sensorsUnit, preservationSensors)
	})

	t.Run("fresh install config appears with auto_upgrade", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		h.precreateToken()
		url, caFile := newPreservationAgentServer(t, newBinary)
		mutated := "server_url: \"https://custom.example.com\"\nauto_upgrade: true\n"
		installPolicyMutatingCurl(t, h, mutated)
		out, err := h.run([]string{"--download-url", url}, h.restrictedPath(), caFile)
		if err == nil || !strings.Contains(out, wantErr) {
			t.Fatalf("expected concurrent policy rejection: err=%v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile, mutated)
		if _, err := os.Stat(h.binPath); !os.IsNotExist(err) {
			t.Fatalf("binary installed despite concurrent policy change: %v", err)
		}
	})
}

func TestInstallScriptBoundsDownloadSizes(t *testing.T) {
	t.Parallel()
	binary := []byte("#!/bin/sh\necho bounded-agent\n")
	sums := []byte(installChecksums(binary))
	t.Run("oversized checksums", func(t *testing.T) {
		t.Parallel()
		h := newPreservationTestHarness(t)
		h.precreateToken()
		url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
			"/SHA256SUMS":              []byte(strings.Repeat("a", 262145)),
			"/" + testInstallAgentName: binary,
		})
		out, err := h.run([]string{"--download-url", url}, h.restrictedPath(), caFile)
		if err == nil || (!strings.Contains(out, "unable to download checksums") && !strings.Contains(out, "exceeded size limit")) {
			t.Fatalf("expected oversized checksums rejection: err=%v\n%s", err, out)
		}
		if _, err := os.Stat(h.binPath); err == nil {
			t.Fatal("binary installed despite oversized checksums")
		}
	})
	t.Run("oversized signature", func(t *testing.T) {
		t.Parallel()
		h := newPreservationTestHarness(t)
		linkHarnessTool(t, h, "openssl")
		h.precreateToken()
		_, pemText := newTestInstallECDSAKey(t)
		url, caFile := newAgentTLSFixtureServer(t, map[string][]byte{
			"/SHA256SUMS":              sums,
			"/SHA256SUMS.sig":          []byte(strings.Repeat("a", 5000)),
			"/" + testInstallAgentName: binary,
		})
		b64 := base64.StdEncoding.EncodeToString([]byte(pemText))
		out, err := h.run([]string{"--download-url", url, "--upgrade-pubkey-b64", b64}, h.restrictedPath(), caFile)
		if err == nil || (!strings.Contains(out, "unable to download") && !strings.Contains(out, "exceeded size limit")) {
			t.Fatalf("expected oversized signature rejection: err=%v\n%s", err, out)
		}
		if _, err := os.Stat(h.binPath); err == nil {
			t.Fatal("binary installed despite oversized signature")
		}
	})
}
