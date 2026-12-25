package main

import (
	"bytes"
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
			add(e.flag, fmt.Sprint(f.Elem().Interface()))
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
func applyAgentProvisionPlan(p agentProvisionPlan) error {
	if p.Mode == agentProvisionPreserve {
		if !p.UnitMissing {
			if !p.InstallBinary {
				return nil
			}
			_, err := p.Remote.mustSSH("install agent binary", renderAgentBinaryInstallScript(p.Arch, p.HubBinaryBase))
			return err
		}
		raw := p.Existing
		if len(bytes.TrimSpace(raw)) == 0 {
			var err error
			if raw, err = readRemoteConfigFile(p.Remote, deployRemoteAgentConfig, "read existing agent config", false); err != nil {
				return err
			}
		}
		cfg, err := config.ParseAgentConfigBytes(raw)
		if err != nil {
			return err
		}
		return stageAndInstallAgent(p.Remote, p.Rand, p.StagePrefix, agentInstallSpec{Arch: p.Arch, ServerURL: p.ServerURL, HubBinaryBase: p.HubBinaryBase, InstallBinary: p.InstallBinary, SkipConfig: true, ManageSensors: cfg.EBPFEnabled, EBPFEnabled: cfg.EBPFEnabled, LogsEnabled: cfg.LogsEnabled, PreserveSensors: true})
	}
	st := agentInstallSpec{Arch: p.Arch, ServerURL: p.ServerURL, HubBinaryBase: p.HubBinaryBase, InstallBinary: p.InstallBinary}
	existing := p.Existing
	if len(bytes.TrimSpace(existing)) == 0 {
		if p.Mode == agentProvisionMerge {
			return errors.New("refusing to merge into an empty existing agent config; rerun with --replace-agent-config to overwrite it")
		}
		existing = seedAgentYAML(p.ServerURL, p.ProbedTLS)
	}
	var cfg config.AgentConfig
	var out []byte
	var err error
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
		st.ConfigYAML, st.ManageSensors = out, true
	case agentProvisionMerge:
		out, cfg, err = config.MergeAgentYAML(existing, p.Spec, config.AgentMergeOptions{ManagedCursorContainment: true, AllowTLSDowngrade: p.AllowTLSDowngrade})
		manage := p.Spec.EnableEBPF != nil || (cfg.EBPFEnabled && (p.Spec.EnableLogs != nil || p.UnitMissing))
		st.ConfigYAML, st.BackupConfig, st.AtomicConfig, st.SkipUnit = out, true, true, p.UnitExists
		st.ManageSensors, st.SkipSensors = manage, !manage
		st.PreserveSensors = p.UnitMissing && p.Spec.EnableEBPF == nil && p.Spec.EnableLogs == nil
	default:
		return errors.New("unknown agent provision mode")
	}
	if err != nil {
		return err
	}
	st.EBPFEnabled, st.LogsEnabled = cfg.EBPFEnabled, cfg.LogsEnabled
	return stageAndInstallAgent(p.Remote, p.Rand, p.StagePrefix, st)
}
