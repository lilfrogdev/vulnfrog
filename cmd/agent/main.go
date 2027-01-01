package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	usageText           = "usage: vulnfrog-agent <version|pair|enroll|scan|run|upgrade> [flags]"
	defaultStateFile    = "/var/lib/vulnfrog/agent.token"
	enrollFlagWarning   = "warning: passing enrollment token via --enroll exposes it in process listings; prefer VULNFROG_ENROLL_TOKEN or --enroll-stdin"
	minRetryBackoff     = 500 * time.Millisecond
	maxRetryDelay       = 60 * time.Second
	maxRetryAfterJitter = 5 * time.Second
)

var (
	pairDefaultInterval = 5 * time.Second
	pairPollSleep       = func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	retrySleepFn       = pairPollSleep
	retryJitterUnitFn  = cryptoJitterUnit
	scheduleIdentityFn = defaultScheduleIdentity
	agentNowFn         = time.Now

	runtimeUrgentMinSpacing    = 2 * time.Second
	runtimeDispatchTimeout     = 15 * time.Second
	runtimeDispatchMaxAttempts = 6
	runtimeFinalDrainTimeout   = 3 * time.Second
	startRuntimeSensorFn       = (*ebpf.Sensor).Start
	stopRuntimeSensorFn        = func(s *ebpf.Sensor) error { return s.Stop() }
)

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usageText)
		return 2
	}
	switch args[0] {
	case "version":
		return cmdVersion(args[1:])
	case "pair":
		return cmdPair(args[1:])
	case "enroll":
		return cmdEnroll(args[1:])
	case "scan":
		return cmdScan(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "upgrade":
		return runUpgrade(args[1:], os.Stdout, os.Stderr)
	case "help", "-h", "--help":
		fmt.Println(usageText)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n%s\n", args[0], usageText)
		return 2
	}
}

func cmdVersion(args []string) int {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, usageText)
		return 2
	}
	fmt.Printf("vulnfrog-agent %s (commit %s, built %s, fips=%t, fips_enabled=%t, fips_enforced=%t, fips_module_version=%s)\n",
		version.Version, version.Commit, version.BuildDate,
		version.IsFIPS(), version.FIPSEnabled(), version.FIPSEnforced(), version.FIPSModuleVersion())
	return 0
}

func cmdPair(args []string) int {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "path to agent config file")
	server := fs.String("server", "", "server base URL")
	stateFile := fs.String("state-file", defaultStateFile, "path to persist the agent token")
	timeout := fs.Duration("timeout", 15*time.Minute, "pairing approval timeout")
	nonBlocking := fs.Bool("non-blocking", false, "start pairing and exit; `vulnfrog-agent run` completes approval in the background")
	background := fs.Bool("background", false, "alias for --non-blocking")
	insecureSkipTLS := fs.Bool("insecure-skip-tls", false, "skip TLS certificate verification")
	tlsMinVersion := fs.String("tls-min-version", "", "minimum TLS version for server connections (1.2 or 1.3)")
	workspace := fs.String("workspace", "", "target workspace ID (default: VULNFROG_WORKSPACE)")
	var tags tagFlags
	fs.Var(&tags, "tag", "host tag k=v or k (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "pair: --timeout must be greater than zero")
		return 2
	}
	if (*nonBlocking || *background) && *stateFile == "" {
		fmt.Fprintln(os.Stderr, "pair: --non-blocking/--background require --state-file")
		return 2
	}
	set := setFlags(fs)
	tlsMinOverride := ""
	if set["tls-min-version"] {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(*tlsMinVersion)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pair: %v\n", err)
			return 2
		}
		tlsMinOverride = normalized
	}
	var workspaceID string
	if set["workspace"] {
		workspaceID = strings.TrimSpace(*workspace)
		if workspaceID == "" {
			fmt.Fprintln(os.Stderr, "pair: --workspace must not be empty")
			return 2
		}
	} else {
		workspaceID = strings.TrimSpace(os.Getenv("VULNFROG_WORKSPACE"))
	}
	if workspaceID != "" && !validAgentWorkspaceID(workspaceID) {
		fmt.Fprintln(os.Stderr, "pair: invalid --workspace: must be 1-128 printable characters without whitespace")
		return 2
	}

	cfg, err := config.LoadAgentConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	if cfg.NodePosture {
		fmt.Fprintln(os.Stderr, "pair: node-posture requires a provisioned agent token; pairing is disabled in node-posture mode")
		return 2
	}
	if set["server"] {
		cfg.ServerURL = *server
	}
	if set["insecure-skip-tls"] {
		cfg.InsecureSkipTLS = *insecureSkipTLS
	}
	if tlsMinOverride != "" {
		cfg.TLSMinVersion = tlsMinOverride
	}
	mergeTagFlags(&cfg, &tags)
	cfg.Tags, err = validatedTags(cfg.Tags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pair: %v\n", err)
		return 2
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pair: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	host, err := collectHostWithFallback(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "collect host metadata: %v\n", err)
		return 1
	}
	client := NewClient(cfg.ServerURL, "", cfg.InsecureSkipTLS, tlsMinVer)
	start, err := client.PairStart(ctx, pairStartRequest(host, cfg.Tags, workspaceID))
	if err != nil {
		fmt.Fprintf(os.Stderr, "pair start: %v\n", err)
		return 1
	}

	fmt.Printf("Pairing code: %s\n", start.PairingCode)
	fmt.Printf("Approve on server: vulnfrog enroll approve %s\n", start.PairingCode)
	if *nonBlocking || *background {
		pendingPath := pendingPairingPath(*stateFile)
		if err := savePendingPairing(pendingPath, PendingPairing{
			PairingID:       start.PairingID,
			PairingCode:     start.PairingCode,
			PollSecret:      start.PollSecret,
			ServerURL:       cfg.ServerURL,
			Tags:            cfg.Tags,
			ExpiresAt:       start.ExpiresAt,
			IntervalSeconds: start.IntervalSeconds,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "pair: persist pending pairing to %s: %v\n", pendingPath, err)
			return 1
		}
		fmt.Printf("Pairing pending; saved to %s. `vulnfrog-agent run` will complete pairing in the background (expires %s).\n", pendingPath, start.ExpiresAt.Format(time.RFC3339))
		return 0
	}
	fmt.Printf("Waiting for approval (expires %s)...\n", start.ExpiresAt.Format(time.RFC3339))

	interval := pairInterval(start.IntervalSeconds)
	transientFailures := 0
	for {
		resp, status, err := client.PairPoll(ctx, PairPollRequest{
			PairingID:  start.PairingID,
			PollSecret: start.PollSecret,
		})
		sleepDelay := interval
		if err != nil {
			if ctx.Err() != nil {
				fmt.Fprintln(os.Stderr, "pair: timed out or canceled")
				return 1
			}
			if !isRetryable(err) {
				fmt.Fprintf(os.Stderr, "pair poll: %v\n", err)
				return 1
			}
			sleepDelay = pairPollRetryDelay(transientFailures, interval, err, retryJitterUnitFn())
			transientFailures++
			fmt.Fprintf(os.Stderr, "pair: transient poll error, retrying: %v\n", err)
		} else {
			transientFailures = 0
			if resp.IntervalSeconds > 0 {
				interval = pairInterval(resp.IntervalSeconds)
			}
			sleepDelay = interval
			switch {
			case status == http.StatusOK && (resp.Status == "" || resp.Status == string(models.PairingStatusApproved)):
				if resp.AgentToken == "" {
					fmt.Fprintln(os.Stderr, "pair: server returned an empty agent token")
					return 1
				}
				if *stateFile != "" {
					if err := saveAgentToken(*stateFile, resp.AgentToken); err != nil {
						fmt.Fprintf(os.Stderr, "pair: persist agent token to %s: %v\n", *stateFile, err)
						return 1
					}
				}
				if *stateFile != "" {
					fmt.Printf("Paired host %s in workspace %s (token saved to %s)\n", resp.HostID, resp.WorkspaceID, *stateFile)
				} else {
					fmt.Printf("Paired host %s in workspace %s\n", resp.HostID, resp.WorkspaceID)
				}
				return 0
			case status == http.StatusForbidden || resp.Status == string(models.PairingStatusRejected):
				fmt.Fprintf(os.Stderr, "pair: pairing rejected%s\n", pairErrorSuffix(resp.Error))
				return 1
			case status == http.StatusGone || resp.Status == "expired" || resp.Status == string(models.PairingStatusConsumed):
				state := resp.Status
				if state == "" {
					state = "expired"
				}
				fmt.Fprintf(os.Stderr, "pair: pairing %s%s\n", state, pairErrorSuffix(resp.Error))
				return 1
			}
		}
		if err := pairPollSleep(ctx, sleepDelay); err != nil {
			fmt.Fprintln(os.Stderr, "pair: timed out or canceled")
			return 1
		}
	}
}

func pairErrorSuffix(msg string) string {
	if msg == "" {
		return ""
	}
	return ": " + msg
}

func pairInterval(seconds int) time.Duration {
	if seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	return pairDefaultInterval
}

func validAgentWorkspaceID(wsID string) bool {
	if wsID == "" || len(wsID) > 128 {
		return false
	}
	for i := 0; i < len(wsID); i++ {
		if wsID[i] < 0x21 || wsID[i] > 0x7e {
			return false
		}
	}
	return true
}

func pairStartRequest(host models.HostMetadata, tags map[string]string, workspaceID string) PairStartRequest {
	if tags == nil {
		tags = map[string]string{}
	}
	if host.IPs == nil {
		host.IPs = []string{}
	}
	return PairStartRequest{
		Hostname:      host.Hostname,
		OS:            host.OS,
		Distro:        host.Distro,
		DistroVersion: host.DistroVersion,
		Kernel:        host.Kernel,
		Arch:          host.Arch,
		IPs:           host.IPs,
		AgentVersion:  version.Version,
		Tags:          tags,
		WorkspaceID:   workspaceID,
	}
}

func collectHostWithFallback(ctx context.Context) (models.HostMetadata, error) {
	host, err := collectors.CollectHost(ctx)
	if err == nil {
		return host, nil
	}
	name, nameErr := os.Hostname()
	if nameErr != nil {
		return models.HostMetadata{}, err
	}
	return models.HostMetadata{
		Hostname:     name,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		IPs:          []string{},
		AgentVersion: version.Version,
	}, nil
}

func cmdEnroll(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "path to agent config file")
	server := fs.String("server", "", "server base URL")
	enroll := fs.String("enroll", "", "enrollment token")
	enrollStdin := fs.Bool("enroll-stdin", false, "read the enrollment token from stdin")
	stateFile := fs.String("state-file", defaultStateFile, "path to persist the agent token")
	insecureSkipTLS := fs.Bool("insecure-skip-tls", false, "skip TLS certificate verification")
	tlsMinVersion := fs.String("tls-min-version", "", "minimum TLS version for server connections (1.2 or 1.3)")
	var tags tagFlags
	fs.Var(&tags, "tag", "host tag k=v or k (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := setFlags(fs)
	tlsMinOverride := ""
	if set["tls-min-version"] {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(*tlsMinVersion)
		if err != nil {
			fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
			return 2
		}
		tlsMinOverride = normalized
	}

	cfg, err := config.LoadAgentConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	if tlsMinOverride != "" {
		cfg.TLSMinVersion = tlsMinOverride
	}
	if cfg.NodePosture {
		fmt.Fprintln(os.Stderr, "enroll: node-posture requires a provisioned agent token; enrollment is disabled in node-posture mode")
		return 2
	}
	if set["server"] {
		cfg.ServerURL = *server
	}
	if set["enroll"] {
		fmt.Fprintln(os.Stderr, enrollFlagWarning)
		cfg.EnrollmentToken = *enroll
	}
	if set["insecure-skip-tls"] {
		cfg.InsecureSkipTLS = *insecureSkipTLS
	}
	if *enrollStdin {
		token, err := readEnrollStdin()
		if err != nil {
			fmt.Fprintf(os.Stderr, "enroll-stdin: %v\n", err)
			return 1
		}
		cfg.EnrollmentToken = token
	}
	mergeTagFlags(&cfg, &tags)
	cfg.Tags, err = validatedTags(cfg.Tags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		return 2
	}
	if cfg.EnrollmentToken == "" {
		fmt.Fprintln(os.Stderr, "enroll requires an enrollment token (--enroll, --enroll-stdin, or VULNFROG_ENROLL_TOKEN)")
		return 1
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	host, err := collectHostWithFallback(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "collect host metadata: %v\n", err)
		return 1
	}
	client := NewClient(cfg.ServerURL, "", cfg.InsecureSkipTLS, tlsMinVer)
	resp, err := client.Enroll(ctx, enrollRequest(host, cfg.EnrollmentToken, cfg.Tags))
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		return 1
	}
	if resp.AgentToken == "" {
		fmt.Fprintln(os.Stderr, "enroll: server returned an empty agent token")
		return 1
	}
	if *stateFile != "" {
		if err := saveAgentToken(*stateFile, resp.AgentToken); err != nil {
			fmt.Fprintf(os.Stderr, "enroll: persist agent token to %s: %v\n", *stateFile, err)
			return 1
		}
	}
	fmt.Printf("Enrolled host %s in workspace %s\n", resp.HostID, resp.WorkspaceID)
	return 0
}

type scanFlagValues struct {
	configPath, server, token, enroll, dockerSocket, podmanSocket, nodeName, hostRoot, stateFile, tlsMinVersion *string
	jsonOut, submit, enrollStdin, nodePosture, useDefaultTLSPaths, enableEBPF, retainArgs, processExeInspection *bool
	containerPreloadCheck, disableEBPF                                                                          *bool
	tlsPaths, tlsEndpoints, fimPaths, canaryPaths                                                               stringList
	tags                                                                                                        tagFlags
}

func newScanFlagSet() (*flag.FlagSet, *scanFlagValues) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	sv := &scanFlagValues{}
	sv.configPath = fs.String("config", "", "path to agent config file")
	sv.jsonOut = fs.Bool("json", false, "print collected facts as JSON")
	sv.submit = fs.Bool("submit", false, "submit the snapshot to the server")
	sv.server = fs.String("server", "", "server base URL")
	sv.token = fs.String("token", "", "agent token")
	sv.enroll = fs.String("enroll", "", "enrollment token")
	sv.enrollStdin = fs.Bool("enroll-stdin", false, "read the enrollment token from stdin")
	sv.dockerSocket = fs.String("docker-socket", "", "path to the Docker socket")
	sv.podmanSocket = fs.String("podman-socket", "", "path to the Podman socket")
	sv.nodePosture = fs.Bool("node-posture", false, "collect node-posture evidence only (disables logs, FIM, TLS probes)")
	sv.nodeName = fs.String("node-name", "", "node name for node-posture evidence")
	sv.hostRoot = fs.String("host-root", "", "host root filesystem for node-posture evidence")
	sv.stateFile = fs.String("state-file", defaultStateFile, "path to persist the agent token")
	sv.tlsMinVersion = fs.String("tls-min-version", "", "minimum TLS version for server connections (1.2 or 1.3)")
	sv.enableEBPF = fs.Bool("enable-ebpf", false, "enable the Linux CO-RE eBPF runtime sensor for this scan")
	sv.disableEBPF = fs.Bool("disable-ebpf", false, "collect posture only without starting eBPF")
	sv.retainArgs = fs.Bool("retain-process-args", false, "retain process arguments (default strips them; opt-in still scrubs secrets)")
	sv.processExeInspection = fs.Bool("process-exe-inspection", false, "inspect Linux process executables via /proc (opt-in)")
	sv.containerPreloadCheck = fs.Bool("container-preload-check", false, "check container /etc/ld.so.preload via runtime socket archive API (opt-in)")
	sv.useDefaultTLSPaths = fs.Bool("use-default-tls-paths", true, "scan default TLS certificate globs when --tls-paths is unset")
	fs.Var(&sv.tlsPaths, "tls-paths", "TLS certificate path glob (repeatable or comma-separated)")
	fs.Var(&sv.tlsEndpoints, "tls-endpoints", "TLS endpoint host[:port] (repeatable or comma-separated)")
	fs.Var(&sv.fimPaths, "fim-paths", "additional FIM path (repeatable or comma-separated)")
	fs.Var(&sv.fimPaths, "fim-path", "additional FIM path (alias for --fim-paths)")
	fs.Var(&sv.canaryPaths, "canary-path", "canary file path (repeatable or comma-separated)")
	fs.Var(&sv.tags, "tag", "host tag k=v or k (repeatable)")
	return fs, sv
}

func validateFlags(tlsPaths, tlsEndpoints, fimPaths, canaryPaths *stringList, dockerSocket, podmanSocket, logCursor *string, logMaxBytes *int64, logMaxEvents *int) error {
	spec := config.AgentProvisionSpec{
		FIMPaths: (*[]string)(fimPaths), CanaryPaths: (*[]string)(canaryPaths),
		TLSPaths: (*[]string)(tlsPaths), TLSEndpoints: (*[]string)(tlsEndpoints),
		DockerSocket: stringPtrIf(*dockerSocket != "", dockerSocket), PodmanSocket: stringPtrIf(*podmanSocket != "", podmanSocket),
		LogCursorFile: stringPtrIf(logCursor != nil && *logCursor != "", logCursor),
		LogMaxBytes:   logMaxBytes, LogMaxEvents: logMaxEvents,
	}
	validated, err := spec.Validate(config.AgentProvisionValidationOptions{})
	if err == nil {
		*tlsPaths = *validated.TLSPaths
	}
	return err
}

func applyTLSFlags(cfg *config.AgentConfig, set map[string]bool, tlsPaths, tlsEndpoints stringList, useDefaultTLSPaths *bool) {
	if set["tls-paths"] {
		cfg.SetExplicitTLSPaths([]string(tlsPaths))
	}
	if set["use-default-tls-paths"] {
		cfg.SetUseDefaultTLSPaths(*useDefaultTLSPaths)
	}
	if set["tls-endpoints"] {
		cfg.TLSEndpoints = []string(tlsEndpoints)
	}
}

func validateEBPFFlags(set map[string]bool, enable, disable bool) error {
	if set["enable-ebpf"] && set["disable-ebpf"] && enable == disable {
		return errors.New("--enable-ebpf conflicts with --disable-ebpf")
	}
	return nil
}

func cmdScan(args []string) int {
	fs, sv := newScanFlagSet()
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := setFlags(fs)
	if err := validateEBPFFlags(set, *sv.enableEBPF, *sv.disableEBPF); err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		return 2
	}
	tlsMinOverride := ""
	if set["tls-min-version"] {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(*sv.tlsMinVersion)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scan: %v\n", err)
			return 2
		}
		tlsMinOverride = normalized
	}
	if err := validateFlags(&sv.tlsPaths, &sv.tlsEndpoints, &sv.fimPaths, &sv.canaryPaths, sv.dockerSocket, sv.podmanSocket, nil, nil, nil); err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		return 2
	}

	cfg, err := config.LoadAgentConfig(*sv.configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	if tlsMinOverride != "" {
		cfg.TLSMinVersion = tlsMinOverride
	}
	overlayFlags(set, &cfg, *sv.server, *sv.token, *sv.enroll, *sv.dockerSocket, []string(sv.fimPaths))
	mergeCanaryPaths(&cfg, set, sv.canaryPaths)
	applyTLSFlags(&cfg, set, sv.tlsPaths, sv.tlsEndpoints, sv.useDefaultTLSPaths)
	if set["podman-socket"] {
		cfg.PodmanSocket = *sv.podmanSocket
	}
	if set["node-posture"] {
		cfg.NodePosture = *sv.nodePosture
	}
	if set["node-name"] {
		cfg.NodeName = *sv.nodeName
	}
	if set["host-root"] {
		cfg.HostRoot = *sv.hostRoot
	}
	if set["retain-process-args"] {
		cfg.RetainProcessArgs = *sv.retainArgs
	}
	if set["process-exe-inspection"] {
		cfg.ProcessExeInspection = *sv.processExeInspection
	}
	if set["container-preload-check"] {
		cfg.ContainerPreloadCheck = *sv.containerPreloadCheck
	}
	if cfg.NodePosture {
		if err := finalizeNodePostureConfig(&cfg, set["host-root"]); err != nil {
			fmt.Fprintf(os.Stderr, "scan: %v\n", err)
			return 2
		}
	}
	if set["enroll"] {
		fmt.Fprintln(os.Stderr, enrollFlagWarning)
	}
	if *sv.enrollStdin {
		token, err := readEnrollStdin()
		if err != nil {
			fmt.Fprintf(os.Stderr, "enroll-stdin: %v\n", err)
			return 1
		}
		cfg.EnrollmentToken = token
	}
	mergeTagFlags(&cfg, &sv.tags)
	cfg.Tags, err = validatedTags(cfg.Tags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		return 2
	}
	if cfg.NodePosture {
		if cfg.AgentToken == "" && *sv.stateFile != "" {
			if stored, loadErr := loadAgentToken(*sv.stateFile); loadErr == nil && stored != "" {
				cfg.AgentToken = stored
			}
		}
		if cfg.AgentToken == "" {
			fmt.Fprintf(os.Stderr, "scan: node-posture requires a provisioned agent token (--token, VULNFROG_AGENT_TOKEN, or existing --state-file %s); enrollment is disabled in node-posture mode\n", *sv.stateFile)
			return 2
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Avoid attaching and immediately detaching kernel tracepoints during a one-shot scan.
	cfg.EBPFEnabled = set["enable-ebpf"] && *sv.enableEBPF
	var sensor *ebpf.Sensor
	if cfg.EBPFEnabled {
		var stopSensor func()
		sensor, stopSensor = startRuntimeSensor(ctx, cfg)
		defer stopSensor()
		if status := sensor.Status(); !status.Active {
			fmt.Fprintln(os.Stderr, ebpfFallbackWarning(status.Reason))
		}
	}

	facts := collectFacts(ctx, cfg, models.SnapshotModeFull, sensor)

	if *sv.jsonOut || !*sv.submit {
		if err := printJSON(facts); err != nil {
			fmt.Fprintf(os.Stderr, "encode facts: %v\n", err)
			return 1
		}
	}

	if !*sv.submit {
		return 0
	}

	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		return 2
	}
	client := NewClient(cfg.ServerURL, cfg.AgentToken, cfg.InsecureSkipTLS, tlsMinVer)
	if client.Token == "" {
		if cfg.NodePosture {
			fmt.Fprintln(os.Stderr, "submit requires a provisioned agent token in node-posture mode")
			return 2
		}
		if cfg.EnrollmentToken == "" {
			fmt.Fprintln(os.Stderr, "submit requires an agent token (--token or agent_token in config) or --enroll")
			return 1
		}
		enrolled, err := client.Enroll(ctx, enrollRequest(facts.Host, cfg.EnrollmentToken, cfg.Tags))
		if err != nil {
			fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
			return 1
		}
		if enrolled.AgentToken == "" {
			fmt.Fprintln(os.Stderr, "enroll: server returned an empty agent token")
			return 1
		}
		client.Token = enrolled.AgentToken
		fmt.Fprintf(summaryWriter(*sv.jsonOut), "enrolled host %s\n", enrolled.HostID)
		if *sv.stateFile != "" {
			if err := saveAgentToken(*sv.stateFile, enrolled.AgentToken); err != nil {
				fmt.Fprintf(os.Stderr, "warning: persist agent token to %s: %v\n", *sv.stateFile, err)
			}
		}
	}

	resp, err := client.SubmitSnapshot(ctx, SnapshotRequest{
		CollectedAt:   time.Now().UTC(),
		Facts:         facts,
		Tags:          cfg.Tags,
		SnapshotMode:  facts.SnapshotMode,
		InventoryHash: facts.InventoryHash,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "submit snapshot: %v\n", err)
		return 1
	}
	printSnapshotSummary(summaryWriter(*sv.jsonOut), resp)
	return 0
}

func cmdRun(args []string) int {
	fs, rv := newRunFlagSet()
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := setFlags(fs)
	tlsMinOverride := ""
	if set["tls-min-version"] {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(*rv.tlsMinVersion)
		if err != nil {
			fmt.Fprintf(os.Stderr, "run: %v\n", err)
			return 2
		}
		tlsMinOverride = normalized
	}
	if err := rv.validate(fs); err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return 2
	}

	cfg, err := config.LoadAgentConfig(*rv.configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	if tlsMinOverride != "" {
		cfg.TLSMinVersion = tlsMinOverride
	}
	rv.apply(fs, &cfg)
	if *rv.stateFile != "" && cfg.LogCursorFile != "" {
		c, err1 := filepath.Abs(cfg.LogCursorFile)
		s, err2 := filepath.Abs(*rv.stateFile)
		if err1 != nil || err2 != nil || c == s || c == pendingPairingPath(s) {
			fmt.Fprintf(os.Stderr, "run: log cursor path %q must not match agent state file\n", cfg.LogCursorFile)
			return 2
		}
	}
	if cfg.NodePosture {
		if err := finalizeNodePostureConfig(&cfg, set["host-root"]); err != nil {
			fmt.Fprintf(os.Stderr, "run: %v\n", err)
			return 2
		}
	}
	cfg.Tags, err = validatedTags(cfg.Tags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return 2
	}
	if set["enroll"] {
		fmt.Fprintln(os.Stderr, enrollFlagWarning)
	}
	if *rv.enrollStdin {
		token, err := readEnrollStdin()
		if err != nil {
			fmt.Fprintf(os.Stderr, "enroll-stdin: %v\n", err)
			return 1
		}
		cfg.EnrollmentToken = token
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	reloadCh, stopReload := registerReloadSignal()
	defer stopReload()

	explicitServer := setFlags(fs)["server"] || strings.TrimSpace(os.Getenv("VULNFROG_SERVER_URL")) != "" || (*rv.configPath != "" && strings.TrimSpace(cfg.ServerURL) != "")
	if err := resolveAgentTokenForRun(ctx, &cfg, *rv.stateFile, explicitServer); err != nil {
		if errors.Is(err, context.Canceled) {
			return 0
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	return runDaemonWithReload(ctx, cfg, reloadCh)
}

type runFlagValues struct {
	configPath, server, token, enroll, stateFile, tlsMinVersion, dockerSocket, podmanSocket, nodeName, hostRoot, logCursor *string
	enrollStdin, nodePosture, useDefaultTLSPaths, journaldFallback, enableLogs, enableEBPF, retainArgs                     *bool
	processExeInspection, containerPreloadCheck, disableEBPF                                                               *bool
	interval, fastInterval, inventoryInterval, heartbeat, logsInterval, runtimeInterval                                    *time.Duration
	tlsPaths, tlsEndpoints, fimPaths, canaryPaths                                                                          stringList
	logPaths                                                                                                               logPathFlags
	logMaxBytes                                                                                                            *int64
	logMaxEvents                                                                                                           *int
	tags                                                                                                                   tagFlags
}

func newRunFlagSet() (*flag.FlagSet, *runFlagValues) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rv := &runFlagValues{}
	rv.configPath = fs.String("config", "", "path to agent config file")
	rv.server = fs.String("server", "", "server base URL")
	rv.token = fs.String("token", "", "agent token")
	rv.enroll = fs.String("enroll", "", "enrollment token")
	rv.enrollStdin = fs.Bool("enroll-stdin", false, "read the enrollment token from stdin")
	rv.stateFile = fs.String("state-file", defaultStateFile, "path to persist the agent token")
	rv.tlsMinVersion = fs.String("tls-min-version", "", "minimum TLS version for server connections (1.2 or 1.3)")
	rv.interval = fs.Duration("interval", 5*time.Minute, "scan interval")
	rv.fastInterval = fs.Duration("fast-interval", 5*time.Minute, "alias for --interval")
	rv.inventoryInterval = fs.Duration("inventory-interval", 60*time.Minute, "full inventory scan interval")
	rv.heartbeat = fs.Duration("heartbeat", 60*time.Second, "heartbeat interval")
	rv.dockerSocket = fs.String("docker-socket", "", "path to the Docker socket")
	rv.podmanSocket = fs.String("podman-socket", "", "path to the Podman socket")
	rv.nodePosture = fs.Bool("node-posture", false, "collect node-posture evidence only (disables logs, FIM, TLS probes)")
	rv.nodeName = fs.String("node-name", "", "node name for node-posture evidence")
	rv.hostRoot = fs.String("host-root", "", "host root filesystem for node-posture evidence")
	rv.enableLogs = fs.Bool("enable-logs", false, "enable opt-in security log shipping")
	rv.logsInterval = fs.Duration("logs-interval", 60*time.Second, "log shipping interval")
	rv.logCursor = fs.String("log-cursor", "", "path to persist the log offset cursor")
	rv.journaldFallback = fs.Bool("journald-fallback", true, "fall back to journald when auth/audit log files are unavailable")
	rv.logMaxBytes = fs.Int64("log-max-bytes", config.DefaultLogMaxBytes, "max bytes read per log collection cycle (4096..1048576)")
	rv.logMaxEvents = fs.Int("log-max-events", config.DefaultLogMaxEvents, "max security log events per collection cycle (1..500)")
	rv.useDefaultTLSPaths = fs.Bool("use-default-tls-paths", true, "scan default TLS certificate globs when --tls-paths is unset")
	fs.Var(&rv.logPaths, "log-path", "security log path as auth|audit|firewall=/absolute/path (repeatable)")
	rv.enableEBPF = fs.Bool("enable-ebpf", true, "enable the Linux CO-RE eBPF runtime sensor")
	rv.disableEBPF = fs.Bool("disable-ebpf", false, "disable the eBPF runtime sensor")
	rv.runtimeInterval = fs.Duration("runtime-interval", 30*time.Second, "runtime event shipping interval")
	rv.retainArgs = fs.Bool("retain-process-args", false, "retain process arguments (default strips them; opt-in still scrubs secrets)")
	rv.processExeInspection = fs.Bool("process-exe-inspection", false, "inspect Linux process executables via /proc (opt-in)")
	rv.containerPreloadCheck = fs.Bool("container-preload-check", false, "check container /etc/ld.so.preload via runtime socket archive API (opt-in)")
	fs.Var(&rv.tlsPaths, "tls-paths", "TLS certificate path glob (repeatable or comma-separated)")
	fs.Var(&rv.tlsEndpoints, "tls-endpoints", "TLS endpoint host[:port] (repeatable or comma-separated)")
	fs.Var(&rv.fimPaths, "fim-paths", "additional FIM path (repeatable or comma-separated)")
	fs.Var(&rv.fimPaths, "fim-path", "additional FIM path (alias for --fim-paths)")
	fs.Var(&rv.canaryPaths, "canary-path", "canary file path (repeatable or comma-separated)")
	fs.Var(&rv.tags, "tag", "host tag k=v or k (repeatable)")
	return fs, rv
}

func (rv *runFlagValues) apply(fs *flag.FlagSet, cfg *config.AgentConfig) {
	set := setFlags(fs)
	assignFlag(set, "server", &cfg.ServerURL, rv.server)
	assignFlag(set, "token", &cfg.AgentToken, rv.token)
	assignFlag(set, "enroll", &cfg.EnrollmentToken, rv.enroll)
	if set["tls-min-version"] {
		if normalized, _, err := netutil.ParseExplicitTLSMinVersion(*rv.tlsMinVersion); err == nil {
			cfg.TLSMinVersion = normalized
		}
	}
	if set["fast-interval"] && !set["interval"] {
		cfg.Interval = *rv.fastInterval
	} else if set["interval"] {
		cfg.Interval = *rv.interval
	}
	assignFlag(set, "inventory-interval", &cfg.InventoryInterval, rv.inventoryInterval)
	assignFlag(set, "heartbeat", &cfg.Heartbeat, rv.heartbeat)
	assignFlag(set, "docker-socket", &cfg.DockerSocket, rv.dockerSocket)
	assignFlag(set, "podman-socket", &cfg.PodmanSocket, rv.podmanSocket)
	assignFlag(set, "node-posture", &cfg.NodePosture, rv.nodePosture)
	assignFlag(set, "node-name", &cfg.NodeName, rv.nodeName)
	assignFlag(set, "host-root", &cfg.HostRoot, rv.hostRoot)
	applyTLSFlags(cfg, set, rv.tlsPaths, rv.tlsEndpoints, rv.useDefaultTLSPaths)
	if set["fim-paths"] || set["fim-path"] {
		cfg.FIMPaths = []string(rv.fimPaths)
	}
	mergeCanaryPaths(cfg, set, rv.canaryPaths)
	mergeTagFlags(cfg, &rv.tags)
	assignFlag(set, "enable-logs", &cfg.LogsEnabled, rv.enableLogs)
	assignFlag(set, "logs-interval", &cfg.LogsInterval, rv.logsInterval)
	assignFlag(set, "log-cursor", &cfg.LogCursorFile, rv.logCursor)
	for kind, dst := range map[string]*[]string{"auth": &cfg.AuthLogPaths, "audit": &cfg.AuditLogPaths, "firewall": &cfg.FirewallLogPaths} {
		if paths := rv.logPaths[kind]; len(paths) > 0 {
			*dst = slices.Clone(paths)
		}
	}
	assignFlag(set, "journald-fallback", &cfg.JournaldFallback, rv.journaldFallback)
	assignFlag(set, "log-max-bytes", &cfg.LogMaxBytes, rv.logMaxBytes)
	assignFlag(set, "log-max-events", &cfg.LogMaxEvents, rv.logMaxEvents)
	assignFlag(set, "enable-ebpf", &cfg.EBPFEnabled, rv.enableEBPF)
	if set["disable-ebpf"] {
		cfg.EBPFEnabled = !*rv.disableEBPF
	}
	assignFlag(set, "runtime-interval", &cfg.RuntimeInterval, rv.runtimeInterval)
	assignFlag(set, "retain-process-args", &cfg.RetainProcessArgs, rv.retainArgs)
	assignFlag(set, "process-exe-inspection", &cfg.ProcessExeInspection, rv.processExeInspection)
	assignFlag(set, "container-preload-check", &cfg.ContainerPreloadCheck, rv.containerPreloadCheck)
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Minute
	}
	if cfg.InventoryInterval <= 0 {
		cfg.InventoryInterval = 60 * time.Minute
	}
	if cfg.Heartbeat <= 0 {
		cfg.Heartbeat = 60 * time.Second
	}
	if cfg.LogsInterval <= 0 {
		cfg.LogsInterval = 60 * time.Second
	}
	if cfg.RuntimeInterval <= 0 {
		cfg.RuntimeInterval = 30 * time.Second
	}
	if cfg.LogCursorFile == "" && *rv.stateFile != "" {
		cfg.LogCursorFile = filepath.Join(filepath.Dir(*rv.stateFile), "logs.cursor.json")
	}
	if cfg.NodePosture {
		applyNodePosture(cfg)
	}
}

func (rv *runFlagValues) validate(fs *flag.FlagSet) error {
	set := setFlags(fs)
	if err := validateEBPFFlags(set, *rv.enableEBPF, *rv.disableEBPF); err != nil {
		return err
	}
	if (set["interval"] && *rv.interval <= 0) || (set["fast-interval"] && *rv.fastInterval <= 0) ||
		(set["inventory-interval"] && *rv.inventoryInterval <= 0) || (set["heartbeat"] && *rv.heartbeat <= 0) ||
		(set["logs-interval"] && *rv.logsInterval <= 0) || (set["runtime-interval"] && *rv.runtimeInterval <= 0) {
		return errors.New("--interval, --fast-interval, --inventory-interval, --heartbeat, --logs-interval, and --runtime-interval must be greater than zero")
	}
	if set["interval"] && set["fast-interval"] && *rv.interval != *rv.fastInterval {
		return fmt.Errorf("--interval %s conflicts with --fast-interval %s", *rv.interval, *rv.fastInterval)
	}
	return validateFlags(&rv.tlsPaths, &rv.tlsEndpoints, &rv.fimPaths, &rv.canaryPaths, rv.dockerSocket, rv.podmanSocket, rv.logCursor, rv.logMaxBytes, rv.logMaxEvents)
}

func applyNodePosture(cfg *config.AgentConfig) {
	cfg.LogsEnabled, cfg.RetainProcessArgs, cfg.JournaldFallback, cfg.UseDefaultTLSPaths = false, false, false, false
	cfg.ProcessExeInspection, cfg.ContainerPreloadCheck = false, false
	cfg.FIMPaths, cfg.TLSEndpoints, cfg.TLSPaths, cfg.CanaryPaths, cfg.AuthLogPaths, cfg.AuditLogPaths, cfg.FirewallLogPaths = nil, nil, nil, nil, nil, nil, nil
}

func finalizeNodePostureConfig(cfg *config.AgentConfig, explicitHostRoot bool) error {
	if !cfg.NodePosture {
		return nil
	}
	applyNodePosture(cfg)
	if strings.TrimSpace(cfg.NodeName) == "" {
		return errors.New("node-posture requires --node-name or VULNFROG_NODE_NAME")
	}
	root := cfg.HostRoot
	if root == "" {
		if explicitHostRoot {
			return errors.New("node-posture --host-root must not be empty")
		}
		cfg.HostRoot = "/host"
		root = "/host"
	}
	if err := validateNodePostureHostRoot(root); err != nil {
		return err
	}
	return nil
}

func validateNodePostureHostRoot(root string) error {
	if root == "" {
		return errors.New("node-posture --host-root must not be empty")
	}
	if root == "/" {
		return errors.New("node-posture --host-root must not be /")
	}
	if strings.ContainsRune(root, 0) {
		return errors.New("node-posture --host-root contains NUL")
	}
	if !filepath.IsAbs(root) {
		return fmt.Errorf("node-posture --host-root %q must be absolute", root)
	}
	if filepath.Clean(root) != root {
		return fmt.Errorf("node-posture --host-root %q must be a clean path", root)
	}
	for _, segment := range strings.Split(root, "/") {
		if segment == ".." || segment == "." {
			return fmt.Errorf("node-posture --host-root %q must not contain traversal segments", root)
		}
	}
	return nil
}

func startPodEnricher(ctx context.Context, cfg config.AgentConfig) (ebpf.PodMetadataResolver, func()) {
	if !cfg.EBPFEnabled || cfg.NodePosture {
		return nil, func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cache := ebpf.NewPodMetadataCache(0, 0)
	_ = cache.RefreshFromPodLogDir("/var/log/pods")
	stop := cache.StartRefreshLoop(ctx, 30*time.Second, func(context.Context) error {
		return cache.RefreshFromPodLogDir("/var/log/pods")
	})
	return cache, stop
}

func runDaemonWithReload(ctx context.Context, cfg config.AgentConfig, reload <-chan os.Signal) int {
	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		log.Printf("tls min version: %v", err)
		return 1
	}
	client := NewClient(cfg.ServerURL, cfg.AgentToken, cfg.InsecureSkipTLS, tlsMinVer)
	sensor, stopSensor := startRuntimeSensor(ctx, cfg)
	defer stopSensor()
	return runDaemonWithTrigger(ctx, cfg, client, sensor, reload)
}

func startRuntimeSensor(ctx context.Context, cfg config.AgentConfig) (*ebpf.Sensor, func()) {
	podEnricher, stopPodEnricher := startPodEnricher(ctx, cfg)
	opts := ebpfSensorOptions(cfg.EBPFEnabled, cfg)
	opts.PodEnricher = podEnricher
	sensor := ebpf.NewSensor(opts)
	// Start records both errors and unsupported platforms in Status.
	_ = startRuntimeSensorFn(sensor, ctx)
	active := sensor.Status().Active
	if !active {
		stopPodEnricher()
	}
	return sensor, func() {
		_ = sensor.Stop()
		if active {
			stopPodEnricher()
		}
	}
}

func ebpfFallbackWarning(reason string) string {
	// Keep the full probe diagnostics in the snapshot and log only the first failure.
	if i := strings.IndexAny(reason, ";\r\n"); i >= 0 {
		reason = reason[:i]
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "sensor did not activate"
	}
	return fmt.Sprintf("warning: ebpf sensor unavailable (%s); continuing in posture-only mode", reason)
}

func ebpfSensorOptions(enabled bool, cfg config.AgentConfig) ebpf.SensorOptions {
	opts := ebpf.SensorOptions{Enabled: enabled, CanaryPaths: cfg.CanaryPaths, EnableExtendedProbes: cfg.EBPFExtendedProbes}
	if cfg.NodePosture {
		opts.ProcRoot = "/dev/null"
		opts.CanaryPaths = nil
		opts.EnableExtendedProbes = false
	}
	return opts
}

var (
	hostUptimeFn            = readHostUptimeSeconds
	collectFactsFn          = collectFacts
	collectAllFn            = collectors.CollectAll
	packageDBFingerprintFn  = collectors.PackageDBFingerprint
	maxTelemetryBatchBytes  = 512 << 10
	maxTelemetryBatchEvents = 500
	telemetryDroppedLogs    atomic.Int64
)

func readHostUptimeSeconds() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	return collectors.ParseProcUptime(string(data))
}

func registerReloadSignal() (chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	notifyReloadSignal(ch)
	return ch, func() { signal.Stop(ch) }
}

func runDaemonWithClient(ctx context.Context, cfg config.AgentConfig, client *Client, sensor *ebpf.Sensor) int {
	reloadCh, stopReload := registerReloadSignal()
	defer stopReload()
	return runDaemonWithTrigger(ctx, cfg, client, sensor, reloadCh)
}

func defaultScheduleIdentity(cfg config.AgentConfig) string {
	if cfg.NodePosture && strings.TrimSpace(cfg.NodeName) != "" {
		return "node:" + strings.TrimSpace(cfg.NodeName)
	}
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if id := readBoundedIdentityFile(path); id != "" {
			return "mid:" + id
		}
	}
	if name, err := os.Hostname(); err == nil && strings.TrimSpace(name) != "" {
		return "host:" + strings.TrimSpace(name)
	}
	if cfg.AgentToken != "" {
		return fmt.Sprintf("tok:%x", sha256.Sum256([]byte(cfg.AgentToken)))
	}
	return ""
}

func readBoundedIdentityFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func deterministicPhaseOffset(identity, lane string, interval time.Duration) time.Duration {
	if interval <= 0 || identity == "" {
		return 0
	}
	sum := sha256.Sum256([]byte(lane + "\x00" + identity))
	v := binary.BigEndian.Uint64(sum[:8])
	return time.Duration(v % uint64(interval))
}

type evidenceEpochStore struct {
	mu      sync.RWMutex
	epoch   string
	changed chan struct{}
}

func (s *evidenceEpochStore) set(epoch string) bool {
	if !models.ValidEvidenceEpoch(epoch) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.epoch == epoch {
		return false
	}
	s.epoch = epoch
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
	return true
}

// snapshotState returns the current epoch and a channel closed when a newer epoch is stored.
func (s *evidenceEpochStore) snapshotState() (string, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	return s.epoch, s.changed
}

type evidenceEpochContextKey struct{}

func withEvidenceEpoch(ctx context.Context, epoch string) context.Context {
	return context.WithValue(ctx, evidenceEpochContextKey{}, epoch)
}

func evidenceEpochFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	epoch, _ := ctx.Value(evidenceEpochContextKey{}).(string)
	return epoch
}

func packageDBFingerprintPaths(cfg config.AgentConfig) []string {
	if !cfg.NodePosture {
		return nil
	}
	root := cfg.HostRoot
	if root == "" {
		root = "/host"
	}
	return []string{
		filepath.Join(root, "var/lib/dpkg/status"),
		filepath.Join(root, "lib/apk/db/installed"),
	}
}

func snapshotPackageDBFingerprint(cfg config.AgentConfig) string {
	if cfg.NodePosture {
		return collectors.PackageDBFingerprintInRoot(cfg.HostRoot)
	}
	return packageDBFingerprintFn(packageDBFingerprintPaths(cfg))
}

func runDaemonWithTrigger(ctx context.Context, cfg config.AgentConfig, client *Client, sensor *ebpf.Sensor, reload <-chan os.Signal) int {
	if cfg.NodePosture {
		applyNodePosture(&cfg)
	}
	agentStartedAt := time.Now()
	epochs := &evidenceEpochStore{}
	scheduleID := scheduleIdentityFn(cfg)
	logsState := "disabled"
	if cfg.LogsEnabled {
		logsState = fmt.Sprintf("enabled every %s", cfg.LogsInterval)
	}
	sensorStatus := sensor.Status()
	log.Printf("vulnfrog-agent %s reporting to %s (interval %s, inventory %s, heartbeat %s, logs %s, ebpf %s)", version.Version, cfg.ServerURL, cfg.Interval, cfg.InventoryInterval, cfg.Heartbeat, logsState, sensorStatus.Mode)
	if sensorStatus.Enabled && !sensorStatus.Active {
		log.Printf("%s (pass --disable-ebpf or set runtime.enabled: false to silence)", ebpfFallbackWarning(sensorStatus.Reason))
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		var cooldown retryCooldown
		sendHeartbeat := func() {
			agentUptime := int64(time.Since(agentStartedAt).Seconds())
			var hostUptime int64
			if !cfg.NodePosture {
				hostUptime = hostUptimeFn()
			}
			req := HeartbeatRequest{
				AgentVersion:       version.Version,
				UptimeSeconds:      hostUptime,
				AgentUptimeSeconds: &agentUptime,
			}
			var resp HeartbeatResponse
			err := withRetry(ctx, func() error {
				var err error
				resp, err = client.Heartbeat(ctx, req)
				return err
			})
			cooldown.record(agentNowFn(), err, retryJitterUnitFn())
			if err != nil {
				log.Printf("heartbeat: %v", err)
			} else {
				epochs.set(resp.EvidenceEpoch)
			}
		}
		sendHeartbeat()
		if ctx.Err() == nil {
			runTicksWithPhase(ctx, cfg.Heartbeat, deterministicPhaseOffset(scheduleID, "heartbeat", cfg.Heartbeat), func() {
				if cooldown.active(agentNowFn()) {
					return
				}
				sendHeartbeat()
			})
		}
	})
	wg.Go(func() {
		var cooldown retryCooldown
		var lastFullScan time.Time
		var lastUploadAt time.Time
		var lastPkgFingerprint, lastFastHash, lastUploadedEpoch string
		scan := func(forceFull bool) {
			now := agentNowFn()
			// Fence the epoch before collection: a fresh epoch forces full mode and is never suppressed by fast dedup.
			capturedEpoch, epochChangedCh := epochs.snapshotState()
			epochChanged := capturedEpoch != "" && capturedEpoch != lastUploadedEpoch
			inlineRefreshDue := client.needsInlineRefresh(now)
			currHash := snapshotPackageDBFingerprint(cfg)
			mode := models.SnapshotModeFast
			if forceFull || epochChanged || inlineRefreshDue || shouldRunFullInventory(now, lastFullScan, cfg.InventoryInterval, lastPkgFingerprint, currHash) {
				mode = models.SnapshotModeFull
			}
			facts := collectFactsFn(withEvidenceEpoch(ctx, capturedEpoch), cfg, mode, sensor)
			facts.EvidenceEpoch = capturedEpoch
			if cfg.NodePosture {
				facts.CollectionMode = models.CollectionModeNodePosture
			}
			currFastHash := ""
			if mode == models.SnapshotModeFast {
				currFastHash = fastSnapshotFingerprint(facts, cfg.Tags)
				if !lastUploadAt.IsZero() && lastFastHash != "" && currFastHash == lastFastHash && now.Sub(lastUploadAt) < unchangedSnapshotCeiling {
					return
				}
			}
			forceInline := epochChanged || forceFull
			resp, err := submitSnapshotWithRetryAbortOpts(ctx, epochChangedCh, cfg, client, facts, forceInline)
			cooldown.record(agentNowFn(), err, retryJitterUnitFn())
			if err != nil {
				log.Printf("%s snapshot: %v", mode, err)
			} else {
				if snapshotAcceptedAsync(resp) {
					log.Printf("%s snapshot %s accepted (analysis pending)", mode, resp.SnapshotID)
				} else {
					log.Printf("%s snapshot %s submitted (posture %d)", mode, resp.SnapshotID, resp.PostureScore)
				}
				if mode == models.SnapshotModeFull {
					lastFullScan = now
					lastFastHash = ""
				} else {
					lastFastHash = currFastHash
				}
				lastUploadAt = now
				lastPkgFingerprint = currHash
				lastUploadedEpoch = capturedEpoch
			}
		}
		scan(false)
		var phaseC <-chan time.Time
		var tickC <-chan time.Time
		var ticker *time.Ticker
		defer func() {
			if ticker != nil {
				ticker.Stop()
			}
		}()
		if cfg.Interval > 0 {
			phase := deterministicPhaseOffset(scheduleID, "snapshot", cfg.Interval)
			if phase > 0 {
				phaseTimer := time.NewTimer(cfg.Interval + phase)
				defer phaseTimer.Stop()
				phaseC = phaseTimer.C
			} else {
				ticker = time.NewTicker(cfg.Interval)
				tickC = ticker.C
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-phaseC:
				phaseC = nil
				ticker = time.NewTicker(cfg.Interval)
				tickC = ticker.C
				if !cooldown.active(agentNowFn()) {
					scan(false)
				}
			case <-tickC:
				if !cooldown.active(agentNowFn()) {
					scan(false)
				}
			case <-reload:
				log.Printf("received SIGHUP: triggering on-demand full snapshot")
				scan(true)
			}
		}
	})
	if cfg.LogsEnabled {
		wg.Go(func() {
			var cooldown retryCooldown
			opts := collectors.LogCollectorOptions{
				CursorPath: cfg.LogCursorFile, MaxBytes: cfg.LogMaxBytes, MaxEvents: cfg.LogMaxEvents,
				AuthLogPaths: cfg.AuthLogPaths, AuditLogPaths: cfg.AuditLogPaths,
				FirewallPaths: cfg.FirewallLogPaths, JournaldFallback: cfg.JournaldFallback,
			}
			runTicksWithPhase(ctx, cfg.LogsInterval, deterministicPhaseOffset(scheduleID, "logs", cfg.LogsInterval), func() {
				if cooldown.active(agentNowFn()) {
					return
				}
				err := collectAndShipLogs(ctx, cfg, client, opts)
				cooldown.record(agentNowFn(), err, retryJitterUnitFn())
				if err != nil {
					log.Printf("logs: %v", err)
				}
			})
		})
	}
	if cfg.EBPFEnabled && sensorStatus.Active {
		wg.Go(func() {
			runRuntimeShipper(ctx, sensor, client, cfg.RuntimeInterval, deterministicPhaseOffset(scheduleID, "runtime", cfg.RuntimeInterval), cfg.NodePosture)
		})
	}
	wg.Wait()
	log.Printf("shutting down")
	return 0
}

func initialTickDelay(interval, phase time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	if phase <= 0 {
		return interval
	}
	if phase >= interval {
		phase %= interval
		if phase == 0 {
			return interval
		}
	}
	return phase
}

func runTicksWithPhase(ctx context.Context, interval, phase time.Duration, fn func()) {
	if interval <= 0 {
		<-ctx.Done()
		return
	}
	delay := initialTickDelay(interval, phase)
	if delay < interval {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		fn()
		if ctx.Err() != nil {
			return
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fn()
		}
	}
}

func collectAndShipLogs(ctx context.Context, cfg config.AgentConfig, client *Client, opts collectors.LogCollectorOptions) error {
	if opts.CursorPath == "" {
		opts.CursorPath = cfg.LogCursorFile
	}
	logCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res, err := collectors.CollectLogs(logCtx, opts)
	if err != nil {
		return err
	}
	if err := shipLogEvents(ctx, client, res.Events); err != nil {
		return err
	}
	if !res.CursorChanged {
		return nil
	}
	return collectors.SaveLogCursor(opts.CursorPath, res.Cursor)
}

func shouldRunFullInventory(now, lastFull time.Time, inventoryInterval time.Duration, prevHash, currHash string) bool {
	if lastFull.IsZero() {
		return true
	}
	if inventoryInterval > 0 && now.Sub(lastFull) >= inventoryInterval {
		return true
	}
	return currHash != "" && currHash != prevHash
}

func resolveAgentToken(ctx context.Context, cfg *config.AgentConfig, stateFile string) error {
	return resolveAgentTokenWithServerSource(ctx, cfg, stateFile, false)
}

func resolveAgentTokenWithServerSource(ctx context.Context, cfg *config.AgentConfig, stateFile string, explicitServer bool) error {
	return resolveAgentTokenInternal(ctx, cfg, stateFile, explicitServer, true)
}

func resolveAgentTokenForRun(ctx context.Context, cfg *config.AgentConfig, stateFile string, explicitServer bool) error {
	if cfg.NodePosture {
		return resolveAgentTokenInternal(ctx, cfg, stateFile, explicitServer, false)
	}
	return resolveAgentTokenInternal(ctx, cfg, stateFile, explicitServer, true)
}

func resolveAgentTokenInternal(ctx context.Context, cfg *config.AgentConfig, stateFile string, explicitServer, allowPendingPairing bool) error {
	if cfg.AgentToken != "" {
		return nil
	}
	if stateFile != "" {
		stored, err := loadAgentToken(stateFile)
		if err != nil {
			log.Printf("warning: read state file %s: %v", stateFile, err)
		} else if stored != "" {
			cfg.AgentToken = stored
			removePendingPairing(pendingPairingPath(stateFile))
			return nil
		}
	}
	if allowPendingPairing && stateFile != "" {
		pendingPath := pendingPairingPath(stateFile)
		pending, err := loadPendingPairing(pendingPath)
		if err != nil {
			log.Printf("warning: read pending pairing %s: %v", pendingPath, err)
		} else if pending != nil {
			return completePendingPairing(ctx, cfg, stateFile, pendingPath, pending, explicitServer)
		}
	}
	if cfg.NodePosture {
		return fmt.Errorf("node-posture requires a provisioned agent token: pass --token, set agent_token in config, or provide an existing state file at %s; enrollment is disabled in node-posture mode", stateFile)
	}
	if cfg.EnrollmentToken == "" {
		return fmt.Errorf("no agent token: pass --token, set agent_token in config, provide an existing state file at %s, or pass --enroll", stateFile)
	}

	host, err := collectors.CollectHost(ctx)
	if err != nil {
		return fmt.Errorf("collect host metadata: %w", err)
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return fmt.Errorf("tls min version: %w", err)
	}
	client := NewClient(cfg.ServerURL, "", cfg.InsecureSkipTLS, tlsMinVer)
	var enrolled EnrollResponse
	if err := withRetry(ctx, func() error {
		resp, err := client.Enroll(ctx, enrollRequest(host, cfg.EnrollmentToken, cfg.Tags))
		if err != nil {
			return err
		}
		enrolled = resp
		return nil
	}); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if enrolled.AgentToken == "" {
		return errors.New("enroll: server returned an empty agent token")
	}
	cfg.AgentToken = enrolled.AgentToken
	log.Printf("enrolled host %s", enrolled.HostID)

	if stateFile == "" {
		return nil
	}
	if err := saveAgentToken(stateFile, enrolled.AgentToken); err != nil {
		log.Printf("warning: persist agent token to %s: %v", stateFile, err)
	}
	return nil
}

// completePendingPairing polls until the background approval finishes, then persists the token.
func completePendingPairing(ctx context.Context, cfg *config.AgentConfig, stateFile, pendingPath string, pending *PendingPairing, explicitServer bool) error {
	if pending.ServerURL != "" {
		if !explicitServer {
			cfg.ServerURL = pending.ServerURL
		} else if strings.TrimRight(cfg.ServerURL, "/") != strings.TrimRight(pending.ServerURL, "/") {
			return fmt.Errorf("pair: pending pairing targets %s, not configured server %s", pending.ServerURL, cfg.ServerURL)
		}
	}
	if len(cfg.Tags) == 0 && len(pending.Tags) > 0 {
		cfg.Tags = pending.Tags
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return fmt.Errorf("tls min version: %w", err)
	}
	client := NewClient(cfg.ServerURL, "", cfg.InsecureSkipTLS, tlsMinVer)
	interval := pairInterval(pending.IntervalSeconds)
	log.Printf("pairing pending: polling in the background for approval of code %s (expires %s)", pending.PairingCode, pending.ExpiresAt.Format(time.RFC3339))

	transientFailures := 0
	for {
		resp, status, err := client.PairPoll(ctx, PairPollRequest{
			PairingID:  pending.PairingID,
			PollSecret: pending.PollSecret,
		})
		sleepDelay := interval
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !isRetryable(err) {
				removePendingPairing(pendingPath)
				return fmt.Errorf("pair poll: %w (stale pending pairing removed; re-run `vulnfrog-agent pair` to pair again)", err)
			}
			sleepDelay = pairPollRetryDelay(transientFailures, interval, err, retryJitterUnitFn())
			transientFailures++
			log.Printf("pair: transient poll error, retrying: %v", err)
		} else {
			transientFailures = 0
			if resp.IntervalSeconds > 0 {
				interval = pairInterval(resp.IntervalSeconds)
			}
			sleepDelay = interval
			switch {
			case status == http.StatusOK && (resp.Status == "" || resp.Status == string(models.PairingStatusApproved)):
				if resp.AgentToken == "" {
					return errors.New("pair: server returned an empty agent token")
				}
				if err := saveAgentToken(stateFile, resp.AgentToken); err != nil {
					return fmt.Errorf("pair: persist agent token to %s: %w", stateFile, err)
				}
				removePendingPairing(pendingPath)
				cfg.AgentToken = resp.AgentToken
				log.Printf("pairing approved for code %s (token saved to %s)", pending.PairingCode, stateFile)
				return nil
			case status == http.StatusForbidden || resp.Status == string(models.PairingStatusRejected):
				removePendingPairing(pendingPath)
				return fmt.Errorf("pairing rejected%s", pairErrorSuffix(resp.Error))
			case status == http.StatusGone || resp.Status == "expired" || resp.Status == string(models.PairingStatusConsumed):
				removePendingPairing(pendingPath)
				state := resp.Status
				if state == "" {
					state = "expired"
				}
				return fmt.Errorf("pairing %s%s", state, pairErrorSuffix(resp.Error))
			}
		}
		if err := pairPollSleep(ctx, sleepDelay); err != nil {
			return err
		}
	}
}

func removePendingPairing(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("warning: remove pending pairing %s: %v", path, err)
	}
}

var unchangedSnapshotCeiling = 30 * time.Minute

func cloneObservationWithoutTimestamp(obs *models.Observation) *models.Observation {
	if obs == nil {
		return nil
	}
	cloned := *obs
	cloned.ObservedAt = nil
	return &cloned
}

func fastSnapshotFingerprint(facts models.SnapshotFacts, tags map[string]string) string {
	facts.Host.UptimeSeconds = 0
	facts.Host.KernelObservation = cloneObservationWithoutTimestamp(facts.Host.KernelObservation)
	facts.Processes = slices.Clone(facts.Processes)
	for i := range facts.Processes {
		facts.Processes[i].ExeObservation = cloneObservationWithoutTimestamp(facts.Processes[i].ExeObservation)
	}
	facts.Docker.Containers = slices.Clone(facts.Docker.Containers)
	for i := range facts.Docker.Containers {
		facts.Docker.Containers[i].PreloadObservation = cloneObservationWithoutTimestamp(facts.Docker.Containers[i].PreloadObservation)
	}
	facts.FIM = slices.Clone(facts.FIM)
	for i := range facts.FIM {
		facts.FIM[i].Observation = cloneObservationWithoutTimestamp(facts.FIM[i].Observation)
	}
	facts.Collectors = slices.Clone(facts.Collectors)
	for i := range facts.Collectors {
		facts.Collectors[i].DurationMs = 0
	}
	facts.CollectorReports = maps.Clone(facts.CollectorReports)
	for name, r := range facts.CollectorReports {
		r.StartedAt = time.Time{}
		r.CollectedAt = time.Time{}
		r.Observation = cloneObservationWithoutTimestamp(r.Observation)
		facts.CollectorReports[name] = r
	}
	if facts.RuntimeSensor != nil {
		s := *facts.RuntimeSensor
		s.UpdatedAt = time.Time{}
		s.EventsCaptured, s.EventsDropped, s.DeliveryDropped = 0, 0, 0
		facts.RuntimeSensor = &s
	}
	data, err := json.Marshal(struct {
		Facts models.SnapshotFacts
		Tags  map[string]string
	}{facts, tags})
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func sendSnapshotInlineOnce(ctx context.Context, abort <-chan struct{}, client *Client, req SnapshotRequest) (SnapshotResponse, snapshotInlineDigests, error) {
	sendCtx := ctx
	var cancel context.CancelFunc
	if abort != nil {
		sendCtx, cancel = context.WithCancel(ctx)
		defer cancel()
		go func() {
			select {
			case <-abort:
				cancel()
			case <-sendCtx.Done():
			}
		}()
	}
	resp, sentInline, err := client.sendSnapshotEnvelope(sendCtx, req, snapshotPath+"?async=1")
	if err != nil && abort != nil {
		select {
		case <-abort:
			return resp, sentInline, context.Canceled
		default:
		}
	}
	return resp, sentInline, err
}

func submitSnapshotWithRetryAbortOpts(ctx context.Context, abort <-chan struct{}, cfg config.AgentConfig, client *Client, facts models.SnapshotFacts, forceInline bool) (SnapshotResponse, error) {
	baseReq := SnapshotRequest{
		CollectedAt:   time.Now().UTC(),
		Facts:         facts,
		Tags:          cfg.Tags,
		SnapshotMode:  facts.SnapshotMode,
		InventoryHash: facts.InventoryHash,
	}
	now := agentNowFn()
	cand := cloneSnapshotRequest(baseReq)
	usedRef := client.prepareSnapshotInventoryRefs(&cand, now, forceInline)
	if err := boundSnapshotRequest(&cand); err != nil {
		return SnapshotResponse{}, err
	}
	sentInline := snapshotSentInlineDigests(cand)
	path := snapshotPath + "?async=1"
	if usedRef {
		path = snapshotRefsPath + "?async=1"
	}
	resp, err := submitWithRetryAbort[SnapshotResponse](ctx, abort, client, path, cand, snapshotSubmitTimeout)
	if err == nil {
		client.recordAcceptedSnapshot(resp, agentNowFn(), sentInline)
		return resp, nil
	}
	if !usedRef || !(isInventoryRefMissingError(err) || isInventoryRefsUnsupportedError(err)) {
		return resp, err
	}
	if ctx.Err() != nil {
		return SnapshotResponse{}, ctx.Err()
	}
	if abort != nil {
		select {
		case <-abort:
			return SnapshotResponse{}, context.Canceled
		default:
		}
	}
	if isInventoryRefMissingError(err) {
		client.clearConfirmedInventoryRefs()
	} else {
		client.disableInventoryRefs()
	}
	inlineReq := cloneSnapshotRequest(baseReq)
	inlineReq.InventoryRefs = nil
	resp, sentInline, err = sendSnapshotInlineOnce(ctx, abort, client, inlineReq)
	if err != nil {
		return resp, err
	}
	client.recordAcceptedSnapshot(resp, agentNowFn(), sentInline)
	return resp, nil
}

func cryptoJitterUnit() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
}

func retryBackoffDelay(attempt int, err error, jitterUnit float64) time.Duration {
	if math.IsNaN(jitterUnit) || jitterUnit < 0 {
		jitterUnit = 0
	}
	if jitterUnit >= 1 {
		jitterUnit = math.Nextafter(1, 0)
	}
	var statusErr *apiStatusError
	if errors.As(err, &statusErr) && statusErr.RetryAfter > 0 {
		base := min(max(statusErr.RetryAfter, minRetryAfter), maxRetryAfter)
		jitterMax := min(base/4, maxRetryAfterJitter)
		delay := base + time.Duration(float64(jitterMax)*jitterUnit)
		return min(delay, maxRetryDelay)
	}
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 6 {
		attempt = 6
	}
	base := min(time.Duration(1<<attempt)*time.Second, maxRetryDelay)
	half := base / 2
	delay := half + time.Duration(float64(base)*jitterUnit)
	return min(max(delay, minRetryBackoff), maxRetryDelay)
}

type retryCooldown struct {
	until time.Time
}

func (c *retryCooldown) active(now time.Time) bool {
	return !c.until.IsZero() && now.Before(c.until)
}

func (c *retryCooldown) record(now time.Time, err error, jitterUnit float64) {
	if err == nil {
		c.until = time.Time{}
		return
	}
	var statusErr *apiStatusError
	if errors.As(err, &statusErr) && statusErr.RetryAfter > 0 {
		c.until = now.Add(retryBackoffDelay(0, err, jitterUnit))
	}
}

type runtimeBackoff struct {
	failures int
	until    time.Time
}

func (b *runtimeBackoff) active(now time.Time) bool {
	return !b.until.IsZero() && now.Before(b.until)
}

func (b *runtimeBackoff) record(now time.Time, err error, jitterUnit float64) {
	if err == nil {
		b.failures = 0
		b.until = time.Time{}
		return
	}
	b.until = now.Add(retryBackoffDelay(b.failures, err, jitterUnit))
	if b.failures < 6 {
		b.failures++
	}
}

func pairPollRetryDelay(attempt int, interval time.Duration, err error, jitterUnit float64) time.Duration {
	return max(interval, retryBackoffDelay(attempt, err, jitterUnit))
}

func withRetry(ctx context.Context, fn func() error) error {
	return withRetryUntil(ctx, nil, fn)
}

func withRetryUntil(ctx context.Context, abort <-chan struct{}, fn func() error) error {
	const attempts = 3
	var err error
	for i := 0; i < attempts; i++ {
		if err = fn(); err == nil {
			return nil
		}
		if ctx.Err() != nil || i == attempts-1 || !isRetryable(err) {
			return err
		}
		if abort != nil {
			select {
			case <-abort:
				return err
			default:
			}
		}
		delay := retryBackoffDelay(i, err, retryJitterUnitFn())
		if sleepErr := waitRetryDelay(ctx, abort, delay); sleepErr != nil {
			return err
		}
		if abort != nil {
			select {
			case <-abort:
				return err
			default:
			}
		}
	}
	return err
}

func waitRetryDelay(ctx context.Context, abort <-chan struct{}, delay time.Duration) error {
	if abort == nil {
		return retrySleepFn(ctx, delay)
	}
	select {
	case <-abort:
		return context.Canceled
	default:
	}
	sleepCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		select {
		case <-abort:
			cancel()
		case <-done:
		}
	}()
	err := retrySleepFn(sleepCtx, delay)
	close(done)
	cancel()
	return err
}

func collectFacts(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
	if cfg.NodePosture {
		applyNodePosture(&cfg)
	}
	epoch := evidenceEpochFromContext(ctx)
	opts := collectors.Options{
		DockerSocket:          cfg.DockerSocket,
		TLSPaths:              cfg.TLSPaths,
		UseDefaultTLSPaths:    &cfg.UseDefaultTLSPaths,
		TLSEndpoints:          cfg.TLSEndpoints,
		FIMPaths:              cfg.FIMPaths,
		RetainProcessArgs:     cfg.RetainProcessArgs,
		ProcessExeInspection:  cfg.ProcessExeInspection,
		ContainerPreloadCheck: cfg.ContainerPreloadCheck,
		Mode:                  mode,
		PodmanSocket:          cfg.PodmanSocket,
		NodePosture:           cfg.NodePosture,
		NodeName:              cfg.NodeName,
		HostRoot:              cfg.HostRoot,
		EvidenceEpoch:         epoch,
	}
	if sensor != nil {
		status := sensor.Status()
		opts.RuntimeSensor = &status
	}
	facts := collectAllFn(ctx, opts)
	if epoch != "" {
		facts.EvidenceEpoch = epoch
	}
	if cfg.NodePosture {
		facts.CollectionMode = models.CollectionModeNodePosture
	}
	return facts
}

func shipLogEvents(ctx context.Context, client *Client, events []models.SecurityLogEvent) error {
	drop := func(n int64) {
		total := telemetryDroppedLogs.Add(n)
		log.Printf("logs: dropped %d oversized or rejected event(s) (total dropped=%d)", n, total)
	}
	batches := partitionTelemetryBatches(ctx, events, func(e *models.SecurityLogEvent) bool {
		if len(e.Fields) > 0 {
			e.Fields = nil
			return true
		}
		return shortenTelemetry(&e.Message, &e.Actor, &e.Process, &e.Category, &e.Source)
	}, drop)
	_, err := shipTelemetry(ctx, batches, func(batch []encodedEvent[models.SecurityLogEvent]) error {
		_, err := submitWithRetry[LogsResponse](ctx, client, logsPath, rawTelemetry(batch), eventSubmitTimeout)
		return err
	}, drop)
	return err
}

type runtimeShipperState struct {
	maxBatchEvents int
}

var errRuntimeDispatchBudgetExhausted = errors.New("runtime dispatch attempt budget exhausted")

func newRuntimeShipperState() *runtimeShipperState {
	return &runtimeShipperState{maxBatchEvents: max(1, maxTelemetryBatchEvents)}
}

func (s *runtimeShipperState) batchLimit() int {
	if s == nil || s.maxBatchEvents < 1 {
		return max(1, maxTelemetryBatchEvents)
	}
	return s.maxBatchEvents
}

func (s *runtimeShipperState) onSplit413(batchSize int) {
	if s == nil {
		return
	}
	next := max(1, batchSize/2)
	if current := s.batchLimit(); next > current {
		next = current
	}
	s.maxBatchEvents = next
}

func (s *runtimeShipperState) onCleanSuccess() {
	if s == nil {
		return
	}
	next := s.batchLimit() * 2
	if limit := max(1, maxTelemetryBatchEvents); next > limit {
		next = limit
	}
	if next < 1 {
		next = 1
	}
	s.maxBatchEvents = next
}

func runRuntimeShipper(ctx context.Context, sensor *ebpf.Sensor, client *Client, interval, phase time.Duration, nodePosture bool) {
	start := agentNowFn()
	state := newRuntimeShipperState()
	var backoff runtimeBackoff
	var lastUrgentShip time.Time

	var periodicTimer *time.Timer
	var periodicTimerC <-chan time.Time
	var nextPeriodic time.Time
	if interval > 0 {
		nextPeriodic = start.Add(initialTickDelay(interval, phase))
		now := agentNowFn()
		periodicTimer = time.NewTimer(max(time.Duration(0), nextPeriodic.Sub(now)))
		periodicTimerC = periodicTimer.C
	}
	stopPeriodicTimer := func() {
		if periodicTimer != nil {
			periodicTimer.Stop()
			periodicTimer = nil
			periodicTimerC = nil
		}
	}
	var urgentTimer *time.Timer
	var urgentTimerC <-chan time.Time
	stopUrgentTimer := func() {
		if urgentTimer != nil {
			urgentTimer.Stop()
			urgentTimer = nil
		}
		urgentTimerC = nil
	}
	eligibleAt := func() time.Time {
		eligible := backoff.until
		if !lastUrgentShip.IsZero() {
			if spacing := lastUrgentShip.Add(runtimeUrgentMinSpacing); spacing.After(eligible) {
				eligible = spacing
			}
		}
		return eligible
	}
	armUrgentTimer := func(now time.Time) {
		if !sensor.HasPendingUrgent() {
			stopUrgentTimer()
			return
		}
		delay := eligibleAt().Sub(now)
		if delay < 0 {
			delay = 0
		}
		if urgentTimer == nil {
			urgentTimer = time.NewTimer(delay)
			urgentTimerC = urgentTimer.C
			return
		}
		if !urgentTimer.Stop() {
			select {
			case <-urgentTimer.C:
			default:
			}
		}
		urgentTimer.Reset(delay)
		urgentTimerC = urgentTimer.C
	}
	ship := func(now time.Time) {
		err := shipRuntimeEventsWithState(ctx, sensor, client, state, nodePosture)
		backoff.record(agentNowFn(), err, retryJitterUnitFn())
		if err != nil {
			log.Printf("runtime events: %v", err)
		}
	}
	defer func() {
		stopPeriodicTimer()
		stopUrgentTimer()
	}()
	armUrgentTimer(agentNowFn())
	for {
		select {
		case <-ctx.Done():
			stopPeriodicTimer()
			stopUrgentTimer()
			_ = stopRuntimeSensorFn(sensor)
			flushCtx, cancel := context.WithTimeout(context.Background(), runtimeFinalDrainTimeout)
			err := shipRuntimeEventsWithState(flushCtx, sensor, client, state, nodePosture)
			cancel()
			if err != nil {
				log.Printf("runtime flush: %v", err)
			}
			return
		case <-periodicTimerC:
			now := agentNowFn()
			for !nextPeriodic.After(now) {
				nextPeriodic = nextPeriodic.Add(interval)
			}
			if periodicTimer != nil {
				periodicTimer.Reset(max(time.Duration(0), nextPeriodic.Sub(now)))
				periodicTimerC = periodicTimer.C
			}
			if !backoff.active(now) {
				ship(now)
			}
			armUrgentTimer(agentNowFn())
		case <-sensor.UrgentNotify():
			now := agentNowFn()
			if sensor.HasPendingUrgent() && !now.Before(eligibleAt()) {
				lastUrgentShip = now
				ship(now)
			}
			armUrgentTimer(agentNowFn())
		case <-urgentTimerC:
			urgentTimer = nil
			urgentTimerC = nil
			now := agentNowFn()
			if sensor.HasPendingUrgent() && !now.Before(eligibleAt()) {
				lastUrgentShip = now
				ship(now)
			}
			armUrgentTimer(agentNowFn())
		}
	}
}

func sendRuntimeBatchOnce(ctx context.Context, client *Client, payload rawRequest) error {
	body, _, err := gzipJSON(runtimePath, payload)
	if err != nil {
		return err
	}
	var resp RuntimeResponse
	return client.sendWithTimeout(ctx, http.MethodPost, runtimePath, true, bytes.NewReader(body.Bytes()), "gzip", eventSubmitTimeout, &resp)
}

func shipRuntimeEvents(ctx context.Context, sensor *ebpf.Sensor, client *Client, nodePosture ...bool) error {
	return shipRuntimeEventsWithState(ctx, sensor, client, newRuntimeShipperState(), nodePosture...)
}

func shipRuntimeEventsWithState(ctx context.Context, sensor *ebpf.Sensor, client *Client, state *runtimeShipperState, nodePosture ...bool) error {
	if state == nil {
		state = newRuntimeShipperState()
	}
	if state.maxBatchEvents < 1 {
		state.maxBatchEvents = max(1, maxTelemetryBatchEvents)
	}
	stripArgs := len(nodePosture) > 0 && nodePosture[0]
	events := sensor.DrainEvents()
	if len(events) == 0 {
		return nil
	}
	if stripArgs {
		for i := range events {
			events[i].Args = ""
		}
	}
	dispatchCtx, cancel := context.WithTimeout(ctx, runtimeDispatchTimeout)
	defer cancel()
	hadDrop := false
	recordDrop := func(n int64) {
		hadDrop = true
		sensor.RecordDeliveryDropped(n)
	}
	batches := partitionTelemetryBatchesWithLimit(dispatchCtx, events, state.maxBatchEvents, func(e *models.RuntimeEvent) bool {
		if stripArgs {
			e.Args = ""
		}
		return shortenTelemetry(&e.Args, &e.Exe, &e.FilePath)
	}, recordDrop)

	attemptsRemaining := runtimeDispatchMaxAttempts
	queue := batches
	had413 := false
	retryIndex := 0
	var dispatchErr error

	for len(queue) > 0 {
		batch := queue[0]
		queue = queue[1:]
		if len(batch) == 0 {
			continue
		}
		if dispatchCtx.Err() != nil {
			if ctx.Err() != nil {
				dispatchErr = ctx.Err()
			} else {
				dispatchErr = dispatchCtx.Err()
			}
			queue = append([][]encodedEvent[models.RuntimeEvent]{batch}, queue...)
			break
		}
		if attemptsRemaining <= 0 {
			if dispatchErr == nil {
				dispatchErr = errRuntimeDispatchBudgetExhausted
			}
			queue = append([][]encodedEvent[models.RuntimeEvent]{batch}, queue...)
			break
		}
		attemptsRemaining--
		err := sendRuntimeBatchOnce(dispatchCtx, client, rawTelemetry(batch))
		if err == nil {
			retryIndex = 0
			continue
		}
		var statusErr *apiStatusError
		if errors.As(err, &statusErr) {
			switch statusErr.StatusCode {
			case http.StatusRequestEntityTooLarge:
				had413 = true
				if len(batch) > 1 {
					state.onSplit413(len(batch))
					mid := len(batch) / 2
					queue = append([][]encodedEvent[models.RuntimeEvent]{batch[:mid], batch[mid:]}, queue...)
					retryIndex = 0
					continue
				}
				log.Printf("dropping %d oversized %T event: HTTP %d", len(batch), batch[0].value, statusErr.StatusCode)
				recordDrop(int64(len(batch)))
				continue
			case http.StatusBadRequest, http.StatusUnprocessableEntity:
				log.Printf("dropping %d %T events: HTTP %d", len(batch), batch[0].value, statusErr.StatusCode)
				recordDrop(int64(len(batch)))
				continue
			}
		}
		if isRetryable(err) && attemptsRemaining > 0 && dispatchCtx.Err() == nil {
			delay := retryBackoffDelay(retryIndex, err, retryJitterUnitFn())
			retryIndex++
			queue = append([][]encodedEvent[models.RuntimeEvent]{batch}, queue...)
			if deadline, ok := dispatchCtx.Deadline(); ok && agentNowFn().Add(delay).After(deadline) {
				if ctx.Err() != nil {
					dispatchErr = ctx.Err()
				} else {
					dispatchErr = err
				}
				break
			}
			if sleepErr := waitRetryDelay(dispatchCtx, nil, delay); sleepErr != nil {
				if ctx.Err() != nil {
					dispatchErr = ctx.Err()
				} else {
					dispatchErr = err
				}
				break
			}
			continue
		}
		dispatchErr = err
		queue = append([][]encodedEvent[models.RuntimeEvent]{batch}, queue...)
		break
	}

	if len(queue) > 0 {
		unsent := make([]models.RuntimeEvent, 0)
		for _, batch := range queue {
			for _, item := range batch {
				unsent = append(unsent, item.value)
			}
		}
		sensor.RequeueFailed(unsent)
	}
	if dispatchErr != nil {
		return dispatchErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := dispatchCtx.Err(); err != nil {
		return err
	}
	if !had413 && !hadDrop && len(batches) > 0 {
		state.onCleanSuccess()
	}
	return nil
}

func shortenTelemetry(fields ...*string) bool {
	longest := fields[0]
	for _, field := range fields[1:] {
		if len(*field) > len(*longest) {
			longest = field
		}
	}
	if *longest == "" {
		return false
	}
	n := len(*longest) / 2
	for n > 0 && !utf8.RuneStart((*longest)[n]) {
		n--
	}
	*longest = (*longest)[:n]
	return true
}

type encodedEvent[T any] struct {
	value T
	raw   json.RawMessage
}

type rawRequest struct {
	Events []json.RawMessage `json:"events"`
}

func rawTelemetry[T any](batch []encodedEvent[T]) rawRequest {
	req := rawRequest{Events: make([]json.RawMessage, len(batch))}
	for i, event := range batch {
		req.Events[i] = event.raw
	}
	return req
}

func partitionTelemetryBatches[T any](ctx context.Context, events []T, shrink func(*T) bool, drop func(int64)) [][]encodedEvent[T] {
	return partitionTelemetryBatchesWithLimit(ctx, events, maxTelemetryBatchEvents, shrink, drop)
}

func partitionTelemetryBatchesWithLimit[T any](ctx context.Context, events []T, maxEvents int, shrink func(*T) bool, drop func(int64)) [][]encodedEvent[T] {
	const wrapper = len(`{"events":[]}`) + 1
	if maxEvents < 1 {
		maxEvents = 1
	}
	var batches [][]encodedEvent[T]
	var batch []encodedEvent[T]
	size := wrapper
	for i, event := range events {
		if ctx.Err() != nil {
			if len(batch) > 0 {
				batches = append(batches, batch)
			}
			pending := make([]encodedEvent[T], len(events)-i)
			for j, v := range events[i:] {
				pending[j].value = v
			}
			return append(batches, pending)
		}
		raw, err := json.Marshal(event)
		for err == nil && wrapper+len(raw) > maxTelemetryBatchBytes && shrink(&event) {
			raw, err = json.Marshal(event)
		}
		if err != nil || wrapper+len(raw) > maxTelemetryBatchBytes {
			log.Printf("dropping oversized or invalid %T", event)
			drop(1)
			continue
		}
		if len(batch) > 0 && (len(batch) >= maxEvents || size+1+len(raw) > maxTelemetryBatchBytes) {
			batches = append(batches, batch)
			batch = nil
			size = wrapper
		}
		if len(batch) > 0 {
			size++
		}
		batch = append(batch, encodedEvent[T]{value: event, raw: raw})
		size += len(raw)
	}
	if len(batch) > 0 {
		batches = append(batches, batch)
	}
	return batches
}

func shipTelemetry[T any](ctx context.Context, batches [][]T, post func([]T) error, drop func(int64)) ([][]T, error) {
	for i, batch := range batches {
		if ctx.Err() != nil {
			return batches[i:], ctx.Err()
		}
		err := post(batch)
		if err == nil {
			continue
		}
		var status *apiStatusError
		if !errors.As(err, &status) {
			return batches[i:], err
		}
		switch status.StatusCode {
		case http.StatusRequestEntityTooLarge:
			if len(batch) > 1 {
				mid := len(batch) / 2
				pending, err := shipTelemetry(ctx, [][]T{batch[:mid], batch[mid:]}, post, drop)
				if err != nil {
					return append(pending, batches[i+1:]...), err
				}
				continue
			}
			log.Printf("dropping %d oversized %T event: HTTP %d", len(batch), batch[0], status.StatusCode)
			drop(int64(len(batch)))
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			log.Printf("dropping %d %T events: HTTP %d", len(batch), batch[0], status.StatusCode)
			drop(int64(len(batch)))
		default:
			return batches[i:], err
		}
	}
	return nil, nil
}

func enrollRequest(host models.HostMetadata, enrollmentToken string, tags map[string]string) EnrollRequest {
	if tags == nil {
		tags = map[string]string{}
	}
	if host.IPs == nil {
		host.IPs = []string{}
	}
	return EnrollRequest{
		EnrollmentToken: enrollmentToken,
		Hostname:        host.Hostname,
		OS:              host.OS,
		Distro:          host.Distro,
		DistroVersion:   host.DistroVersion,
		Kernel:          host.Kernel,
		Arch:            host.Arch,
		AgentVersion:    version.Version,
		IPs:             host.IPs,
		Tags:            tags,
	}
}

func overlayFlags(set map[string]bool, cfg *config.AgentConfig, server, token, enroll, dockerSocket string, fimPaths []string) {
	if set["server"] {
		cfg.ServerURL = server
	}
	if set["token"] {
		cfg.AgentToken = token
	}
	if set["enroll"] {
		cfg.EnrollmentToken = enroll
	}
	if set["docker-socket"] {
		cfg.DockerSocket = dockerSocket
	}
	if set["fim-paths"] || set["fim-path"] {
		cfg.FIMPaths = fimPaths
	}
}

func setFlags(fs *flag.FlagSet) map[string]bool {
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		set[f.Name] = true
	})
	return set
}

func printJSON(facts models.SnapshotFacts) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(facts)
}

func summaryWriter(jsonOut bool) io.Writer {
	if jsonOut {
		return os.Stderr
	}
	return os.Stdout
}

func printSnapshotSummary(w io.Writer, resp SnapshotResponse) {
	fmt.Fprintf(w, "snapshot %s submitted (host %s)\n", resp.SnapshotID, resp.HostID)
	if snapshotAcceptedAsync(resp) {
		status := resp.AnalysisStatus
		if status == "" {
			status = "pending"
		}
		fmt.Fprintf(w, "snapshot accepted for async analysis\n")
		fmt.Fprintf(w, "analysis status: %s\n", status)
		return
	}
	fmt.Fprintf(w, "posture score: %d\n", resp.PostureScore)
	fmt.Fprintf(w, "findings: critical=%d high=%d medium=%d low=%d info=%d\n",
		resp.FindingCounts.Critical,
		resp.FindingCounts.High,
		resp.FindingCounts.Medium,
		resp.FindingCounts.Low,
		resp.FindingCounts.Info,
	)
	fmt.Fprintf(w, "drift events: %d\n", resp.DriftCount)
}

func snapshotAcceptedAsync(resp SnapshotResponse) bool {
	return resp.AnalysisStatus == "pending" || resp.Status == "accepted"
}

type tagFlags struct {
	values map[string]string
}

func (t *tagFlags) String() string {
	parts := make([]string, 0, len(t.values))
	for k, v := range t.values {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, ",")
}

func (t *tagFlags) Set(value string) error {
	tags, err := models.ParseTagPairs([]string{value})
	if err != nil {
		return err
	}
	if t.values == nil {
		t.values = map[string]string{}
	}
	for k, v := range tags {
		t.values[k] = v
	}
	return nil
}

func validatedTags(tags map[string]string) (map[string]string, error) {
	if tags == nil {
		tags = map[string]string{}
	}
	if err := models.ValidateHostTags(tags); err != nil {
		return nil, fmt.Errorf("invalid tags: %w", err)
	}
	return tags, nil
}

func mergeCanaryPaths(cfg *config.AgentConfig, set map[string]bool, paths []string) {
	if !set["canary-path"] || len(paths) == 0 {
		return
	}
	cfg.CanaryPaths = ebpf.NormalizeCanaryPaths(append(append([]string(nil), cfg.CanaryPaths...), paths...))
}

func mergeTagFlags(cfg *config.AgentConfig, tags *tagFlags) {
	if tags == nil || len(tags.values) == 0 {
		return
	}
	if cfg.Tags == nil {
		cfg.Tags = map[string]string{}
	}
	for k, v := range tags.values {
		cfg.Tags[k] = v
	}
}

func readEnrollStdin() (string, error) {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", errors.New("empty enrollment token on stdin")
	}
	return token, nil
}

type logPathFlags map[string][]string

func (l logPathFlags) String() string { return "" }

func (l *logPathFlags) Set(raw string) error {
	entry, err := config.ParseAgentLogPath(raw)
	if err != nil {
		return err
	}
	if *l == nil {
		*l = logPathFlags{}
	}
	(*l)[entry.Kind] = append((*l)[entry.Kind], entry.Path)
	return nil
}

func stringPtrIf(ok bool, v *string) *string {
	if !ok {
		return nil
	}
	return v
}

func assignFlag[T any](set map[string]bool, name string, dst, src *T) {
	if set[name] {
		*dst = *src
	}
}

type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}
