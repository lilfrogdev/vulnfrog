package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

type agentProvisionFlags struct {
	prefix                 string
	bound                  []string
	spec                   config.AgentProvisionSpec
	tags                   cliTagFlags
	logPaths               opsPathFlags
	interval, fastInterval time.Duration
	replaceConfig          bool
	disableEBPF            *bool
}

func isString(s string) (string, error) { return s, nil }
func funcFlag[T any](fs *flag.FlagSet, name, desc string, dst **T, parse func(string) (T, error)) {
	fs.Func(name, desc, func(s string) error {
		v, err := parse(s)
		if err == nil {
			*dst = &v
		}
		return err
	})
}
func boolFuncFlag(fs *flag.FlagSet, name, desc string, dst **bool) {
	fs.BoolFunc(name, desc, func(s string) error {
		v, err := strconv.ParseBool(s)
		if err == nil {
			*dst = &v
		}
		return err
	})
}
func listFlag(fs *flag.FlagSet, name, desc string, dst **[]string) {
	fs.Func(name, desc, func(s string) error {
		v := *dst
		if v == nil {
			v = &[]string{}
		}
		for _, item := range strings.Split(s, ",") {
			if item = strings.TrimSpace(item); item != "" {
				*v = append(*v, item)
			}
		}
		*dst = v
		return nil
	})
}
func bindAgentProvisionFlags(fs *flag.FlagSet, p string) *agentProvisionFlags {
	f := &agentProvisionFlags{prefix: p}
	add := func(n string) string { f.bound = append(f.bound, p+n); return p + n }
	sp := &f.spec
	boolFuncFlag(fs, add("enable-logs"), "enable the logs collector", &sp.EnableLogs)
	boolFuncFlag(fs, add("enable-ebpf"), "enable the eBPF sensor", &sp.EnableEBPF)
	boolFuncFlag(fs, add("disable-ebpf"), "disable the eBPF sensor and remove its capabilities", &f.disableEBPF)
	listFlag(fs, add("canary-path"), "canary file path (repeatable or comma-separated)", &sp.CanaryPaths)
	listFlag(fs, add("fim-path"), "FIM path (repeatable or comma-separated)", &sp.FIMPaths)
	fs.Var(&f.logPaths, add("log-path"), "log path as auth|audit|firewall=PATH (repeatable)")
	fs.DurationVar(&f.interval, add("interval"), 0, "agent collection interval")
	fs.DurationVar(&f.fastInterval, add("fast-interval"), 0, "alias for interval")
	funcFlag(fs, add("inventory-interval"), "inventory interval", &sp.InventoryInterval, time.ParseDuration)
	funcFlag(fs, add("heartbeat"), "heartbeat interval", &sp.Heartbeat, time.ParseDuration)
	funcFlag(fs, add("logs-interval"), "logs collection interval", &sp.LogsInterval, time.ParseDuration)
	funcFlag(fs, add("log-cursor"), "managed log cursor path", &sp.LogCursorFile, isString)
	boolFuncFlag(fs, add("journald-fallback"), "enable journald fallback", &sp.JournaldFallback)
	funcFlag(fs, add("log-max-bytes"), "max bytes per log batch", &sp.LogMaxBytes, func(s string) (int64, error) { return strconv.ParseInt(s, 10, 64) })
	funcFlag(fs, add("log-max-events"), "max events per log batch", &sp.LogMaxEvents, strconv.Atoi)
	funcFlag(fs, add("runtime-interval"), "runtime collection interval", &sp.RuntimeInterval, time.ParseDuration)
	listFlag(fs, add("tls-paths"), "TLS certificate path (repeatable or comma-separated)", &sp.TLSPaths)
	listFlag(fs, add("tls-endpoints"), "TLS endpoint host[:port] (repeatable or comma-separated)", &sp.TLSEndpoints)
	boolFuncFlag(fs, add("use-default-tls-paths"), "use default TLS certificate paths", &sp.UseDefaultTLSPaths)
	funcFlag(fs, add("docker-socket"), "docker socket path", &sp.DockerSocket, isString)
	funcFlag(fs, add("podman-socket"), "podman socket path", &sp.PodmanSocket, isString)
	boolFuncFlag(fs, add("retain-process-args"), "retain process arguments", &sp.RetainProcessArgs)
	boolFuncFlag(fs, add("enable-auto-upgrade"), "opt in to cryptographically verified automatic agent upgrades", &sp.AutoUpgrade)
	funcFlag(fs, add("upgrade-wave"), "auto-upgrade rollout wave (canary, standard, or late)", &sp.AutoUpgradeWave, config.ValidateAutoUpgradeWave)
	funcFlag(fs, add("upgrade-pubkey"), "ECDSA P-256 release public key PEM or path for agent upgrades", &sp.UpgradePubKey, config.ValidateUpgradePubKey)
	fs.BoolVar(&f.replaceConfig, "replace-agent-config", false, "replace existing agent config (backs up to agent.yaml.bak)")
	f.bound = append(f.bound, "replace-agent-config")
	fs.Var(&f.tags, add("tag"), "host tag (k=v or k; repeatable)")
	return f
}
func (f *agentProvisionFlags) buildSpec(fs *flag.FlagSet) (config.AgentProvisionSpec, bool, error) {
	visited := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { visited[fl.Name] = true })
	any := false
	for _, n := range f.bound {
		any = any || visited[n]
	}
	set := func(n string) bool { return visited[f.prefix+n] }
	s := f.spec
	s.ReplaceConfig = f.replaceConfig
	if f.disableEBPF != nil {
		if s.EnableEBPF != nil && *s.EnableEBPF == *f.disableEBPF {
			return s, any, fmt.Errorf("--%senable-ebpf conflicts with --%sdisable-ebpf", f.prefix, f.prefix)
		}
		s.EnableEBPF = new(!*f.disableEBPF)
	}
	if set("tag") {
		tags, err := models.ParseTagPairs(f.tags)
		if err != nil {
			return s, any, err
		}
		if tags == nil {
			tags = map[string]string{}
		}
		s.Tags = tags
	}
	if set("interval") && set("fast-interval") && f.interval != f.fastInterval {
		return s, any, fmt.Errorf("--%sinterval (%s) and --%sfast-interval (%s) conflict", f.prefix, f.interval, f.prefix, f.fastInterval)
	}
	if set("interval") {
		s.Interval = &f.interval
	} else if set("fast-interval") {
		s.Interval = &f.fastInterval
	}
	if set("log-path") {
		dst := map[string]**[]string{"auth": &s.AuthLogPaths, "audit": &s.AuditLogPaths, "firewall": &s.FirewallLogPaths}
		for _, raw := range f.logPaths {
			e, err := config.ParseAgentLogPath(raw)
			if err != nil {
				return s, any, err
			}
			p := dst[e.Kind]
			if *p == nil {
				*p = new([]string)
			}
			**p = append(**p, e.Path)
		}
	}
	validated, err := s.Validate(config.AgentProvisionValidationOptions{ManagedCursorContainment: true})
	return validated, any, err
}

var summaryFlags = []struct{ field, flag string }{
	{"EnableLogs", "enable-logs"}, {"EnableEBPF", "enable-ebpf"}, {"CanaryPaths", "canary-path"}, {"FIMPaths", "fim-path"}, {"Interval", "interval"}, {"InventoryInterval", "inventory-interval"}, {"Heartbeat", "heartbeat"},
	{"LogsInterval", "logs-interval"}, {"RuntimeInterval", "runtime-interval"}, {"LogCursorFile", "log-cursor"}, {"JournaldFallback", "journald-fallback"}, {"LogMaxBytes", "log-max-bytes"}, {"LogMaxEvents", "log-max-events"}, {"TLSPaths", "tls-paths"},
	{"TLSEndpoints", "tls-endpoints"}, {"UseDefaultTLSPaths", "use-default-tls-paths"}, {"DockerSocket", "docker-socket"}, {"PodmanSocket", "podman-socket"}, {"RetainProcessArgs", "retain-process-args"}, {"TLSMinVersion", "agent-tls-min-version"},
	{"AutoUpgrade", "enable-auto-upgrade"}, {"AutoUpgradeWave", "upgrade-wave"}, {"UpgradePubKey", "upgrade-pubkey"},
}

func agentProvisionSummary(s config.AgentProvisionSpec) string {
	parts := []string{}
	add := func(k, v string) { parts = append(parts, k+"="+v) }
	if len(s.Tags) > 0 {
		add("tag", strings.Join(hostTagPairs(s.Tags), ","))
	}
	rv := reflect.ValueOf(s)
	for _, e := range summaryFlags {
		f := rv.FieldByName(e.field)
		if f.IsNil() {
			continue
		}
		if f.Elem().Kind() == reflect.Slice {
			add(e.flag, strings.Join(f.Elem().Interface().([]string), ","))
		} else {
			value := fmt.Sprint(f.Elem().Interface())
			if e.field == "UpgradePubKey" && strings.Contains(value, "-----BEGIN ") {
				value = "<inline-pem>"
			}
			add(e.flag, value)
		}
	}
	for _, k := range []string{"Auth", "Audit", "Firewall"} {
		if f := rv.FieldByName(k + "LogPaths"); !f.IsNil() {
			for _, p := range *f.Interface().(*[]string) {
				add("log-path", strings.ToLower(k)+"="+p)
			}
		}
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

type autoUpgradeTimerAction int

const (
	timerPreserve autoUpgradeTimerAction = iota
	timerEnable
	timerDisable
)

const remoteAgentConfigAbsentMarker = "__VF_CONFIG_ABSENT__"

func readRemoteAgentConfigIfExists(remote *deployExec, remotePath, desc string) ([]byte, error) {
	script := strings.Join([]string{
		"set -eu",
		"cfg=" + posixQuote(remotePath),
		"if [ -f \"$cfg\" ] && [ -r \"$cfg\" ]; then cat " + remotePath + "; exit 0; fi",
		"if ! command -v sudo >/dev/null 2>&1 || ! sudo -n true 2>/dev/null; then echo \"agent install: cannot read $cfg: passwordless sudo is unavailable\" >&2; exit 1; fi",
		"if sudo -n test -e \"$cfg\" 2>/dev/null; then sudo -n cat " + remotePath + "; exit 0; fi",
		"if ! sudo -n test ! -e \"$cfg\" 2>/dev/null; then echo \"agent install: cannot determine whether $cfg exists\" >&2; exit 1; fi",
		"printf '%s\\n' " + posixQuote(remoteAgentConfigAbsentMarker),
	}, "\n")
	out, err := remote.mustSSH(desc, script)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(out) == remoteAgentConfigAbsentMarker {
		return nil, nil
	}
	return []byte(out), nil
}

type existingUpgradePolicy struct {
	autoUpgrade      bool
	pubKey           string
	pubKeyConfigured bool
}

func inspectExistingAgentUpgradePolicy(raw []byte) (existingUpgradePolicy, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return existingUpgradePolicy{}, nil
	}
	autoUpgrade, pubKey, configured, err := config.InspectRemoteAgentUpgradePolicy(raw)
	if err != nil {
		return existingUpgradePolicy{}, err
	}
	return existingUpgradePolicy{autoUpgrade: autoUpgrade, pubKey: pubKey, pubKeyConfigured: configured}, nil
}

func applyAgentInstallPolicy(st agentInstallSpec, cfg config.AgentConfig, existing existingUpgradePolicy, spec config.AgentProvisionSpec) agentInstallSpec {
	st.AutoUpgradeEnabled = cfg.AutoUpgrade
	pin := ""
	if spec.UpgradePubKey != nil && strings.TrimSpace(*spec.UpgradePubKey) != "" {
		pin = strings.TrimSpace(*spec.UpgradePubKey)
	} else if existing.pubKeyConfigured {
		pin = existing.pubKey
	} else if strings.TrimSpace(cfg.UpgradePubKey) != "" {
		pin = strings.TrimSpace(cfg.UpgradePubKey)
	}
	if pin != "" {
		st.UpgradePubKey = pin
		st.RequireVerified = true
		return st
	}
	st.UpgradePubKey = ""
	st.RequireVerified = existing.autoUpgrade || cfg.AutoUpgrade
	return st
}

const expectedConfigAbsentMarker = "__ABSENT__"

func configBytesSHA256(raw []byte, absent bool) string {
	if absent {
		return expectedConfigAbsentMarker
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func applyAgentProvisionPlan(p agentProvisionPlan) (autoUpgradeTimerAction, error) {
	if p.Mode == agentProvisionPreserve {
		if !p.UnitMissing {
			if !p.InstallBinary {
				return timerPreserve, nil
			}
			raw := p.Existing
			configAbsent := false
			if len(raw) == 0 {
				var err error
				if raw, err = readRemoteAgentConfigIfExists(p.Remote, deployRemoteAgentConfig, "read existing agent config"); err != nil {
					return timerPreserve, err
				}
				configAbsent = raw == nil
			}
			existing, err := inspectExistingAgentUpgradePolicy(raw)
			if err != nil {
				return timerPreserve, err
			}
			st := agentInstallSpec{Arch: p.Arch, HubBinaryBase: p.HubBinaryBase, InstallBinary: true, SkipConfig: true, SkipUnit: true, TimerAction: timerPreserve, ExpectedConfigSHA256: configBytesSHA256(raw, configAbsent)}
			st = applyAgentInstallPolicy(st, config.AgentConfig{}, existing, p.Spec)
			_, err = p.Remote.mustSSH("install agent binary", renderAgentBinaryInstallScriptForSpec(st))
			return timerPreserve, err
		}
		raw := p.Existing
		if len(bytes.TrimSpace(raw)) == 0 {
			var err error
			if raw, err = readRemoteConfigFile(p.Remote, deployRemoteAgentConfig, "read existing agent config", false); err != nil {
				return timerPreserve, err
			}
		}
		existing, err := inspectExistingAgentUpgradePolicy(raw)
		if err != nil {
			return timerPreserve, err
		}
		cfg, err := config.ParseAgentConfigBytes(raw)
		if err != nil {
			return timerPreserve, err
		}
		st := agentInstallSpec{Arch: p.Arch, ServerURL: p.ServerURL, HubBinaryBase: p.HubBinaryBase, InstallBinary: p.InstallBinary, SkipConfig: true, ManageSensors: true, EBPFEnabled: cfg.EBPFEnabled, LogsEnabled: cfg.LogsEnabled, PreserveSensors: true, TimerAction: timerPreserve, ExpectedConfigSHA256: configBytesSHA256(raw, false)}
		st = applyAgentInstallPolicy(st, cfg, existing, p.Spec)
		return timerPreserve, stageAndInstallAgent(p.Remote, p.Rand, p.StagePrefix, st)
	}
	st := agentInstallSpec{Arch: p.Arch, ServerURL: p.ServerURL, HubBinaryBase: p.HubBinaryBase, InstallBinary: p.InstallBinary, TimerAction: timerPreserve, ExpectedConfigSHA256: configBytesSHA256(p.Existing, p.Existing == nil)}
	existingPolicy, err := inspectExistingAgentUpgradePolicy(p.Existing)
	if err != nil {
		return timerPreserve, err
	}
	existing := p.Existing
	if len(bytes.TrimSpace(existing)) == 0 {
		if p.Mode == agentProvisionMerge {
			return timerPreserve, errors.New("refusing to merge into an empty existing agent config; rerun with --replace-agent-config to overwrite it")
		}
		existing = seedAgentYAML(p.ServerURL, p.ProbedTLS)
	}
	var cfg config.AgentConfig
	var out []byte
	timerAction := timerPreserve
	switch p.Mode {
	case agentProvisionFresh, agentProvisionReplace:
		spec := p.Spec
		if p.Mode == agentProvisionReplace {
			st.BackupConfig, st.AtomicConfig = true, true
		}
		if p.Mode == agentProvisionReplace && !p.FullRender {
			spec.ReplaceConfig = true
			if spec.ServerURL == nil {
				spec.ServerURL = &p.ServerURL
			}
			out, cfg, err = config.MergeAgentYAML(existing, spec, config.AgentMergeOptions{ManagedCursorContainment: true, AllowTLSDowngrade: spec.TLSMinVersion != nil})
		} else {
			spec.ServerURL = &p.ServerURL
			if spec.TLSMinVersion == nil && strings.TrimSpace(p.TLSMin) != "" {
				tls := strings.TrimSpace(p.TLSMin)
				spec.TLSMinVersion = &tls
			}
			if out, err = config.RenderAgentYAMLFromSpec(spec, config.AgentProvisionValidationOptions{ManagedCursorContainment: true}); err == nil {
				cfg, err = config.ParseAgentConfigBytes(out)
			}
		}
		if err == nil {
			if p.Mode == agentProvisionFresh {
				if cfg.AutoUpgrade {
					timerAction = timerEnable
				}
			} else if cfg.AutoUpgrade {
				timerAction = timerEnable
			} else {
				timerAction = timerDisable
			}
		}
		st.ConfigYAML, st.ManageSensors = out, true
	case agentProvisionMerge:
		out, cfg, err = config.MergeAgentYAML(existing, p.Spec, config.AgentMergeOptions{ManagedCursorContainment: true, AllowTLSDowngrade: p.AllowTLSDowngrade})
		if err == nil && p.Spec.AutoUpgrade != nil {
			if *p.Spec.AutoUpgrade {
				timerAction = timerEnable
			} else {
				timerAction = timerDisable
			}
		}
		manage := p.Spec.EnableEBPF != nil || p.UnitMissing || (cfg.EBPFEnabled && p.Spec.EnableLogs != nil)
		st.ConfigYAML, st.BackupConfig, st.AtomicConfig, st.SkipUnit = out, true, true, p.UnitExists
		st.ManageSensors, st.SkipSensors = manage, !manage
		st.PreserveSensors = p.UnitMissing && p.Spec.EnableEBPF == nil
		st.RefreshSensorsOnly = p.Spec.EnableEBPF == nil && p.Spec.EnableLogs != nil && cfg.EBPFEnabled
	default:
		return timerPreserve, errors.New("unknown agent provision mode")
	}
	if err != nil {
		return timerPreserve, err
	}
	st.TimerAction = timerAction
	st = applyAgentInstallPolicy(st, cfg, existingPolicy, p.Spec)
	st.EBPFEnabled, st.LogsEnabled = cfg.EBPFEnabled, cfg.LogsEnabled
	return timerAction, stageAndInstallAgent(p.Remote, p.Rand, p.StagePrefix, st)
}
