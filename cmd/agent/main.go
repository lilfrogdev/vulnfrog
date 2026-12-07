package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	usageText        = "usage: vulnfrog-agent <version|scan|run> [flags]"
	defaultStateFile = "/var/lib/vulnfrog/agent.token"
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
	case "scan":
		return cmdScan(args[1:])
	case "run":
		return cmdRun(args[1:])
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
	fmt.Printf("vulnfrog-agent %s (commit %s, built %s)\n", version.Version, version.Commit, version.BuildDate)
	return 0
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "path to agent config file")
	jsonOut := fs.Bool("json", false, "print collected facts as JSON")
	submit := fs.Bool("submit", false, "submit the snapshot to the hub")
	hub := fs.String("hub", "", "hub base URL")
	token := fs.String("token", "", "agent token")
	enroll := fs.String("enroll", "", "enrollment token")
	dockerSocket := fs.String("docker-socket", "", "path to the Docker socket")
	stateFile := fs.String("state-file", defaultStateFile, "path to persist the agent token")
	enableEBPF := fs.Bool("enable-ebpf", false, "enable opt-in Linux CO-RE eBPF runtime sensor")
	var fimPaths stringList
	fs.Var(&fimPaths, "fim-paths", "additional FIM path (repeatable or comma-separated)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cfg, err := config.LoadAgentConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	overlayFlags(fs, &cfg, *hub, *token, *enroll, *dockerSocket, []string(fimPaths))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var sensor *ebpf.Sensor
	if setFlags(fs)["enable-ebpf"] {
		cfg.EBPFEnabled = *enableEBPF
	}
	if cfg.EBPFEnabled {
		sensor = ebpf.NewSensor(ebpf.SensorOptions{Enabled: true})
		if err := sensor.Start(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "warning: ebpf sensor: %v\n", err)
		}
		defer func() { _ = sensor.Stop() }()
	}

	facts := collectFacts(ctx, cfg, models.SnapshotModeFull, sensor)

	if *jsonOut || !*submit {
		if err := printJSON(facts); err != nil {
			fmt.Fprintf(os.Stderr, "encode facts: %v\n", err)
			return 1
		}
	}

	if !*submit {
		return 0
	}

	client := NewClient(cfg.HubURL, cfg.AgentToken, cfg.InsecureSkipTLS)
	if client.Token == "" {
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
			fmt.Fprintln(os.Stderr, "enroll: hub returned an empty agent token")
			return 1
		}
		client.Token = enrolled.AgentToken
		fmt.Fprintf(summaryWriter(*jsonOut), "enrolled host %s\n", enrolled.HostID)
		if *stateFile != "" {
			if err := saveAgentToken(*stateFile, enrolled.AgentToken); err != nil {
				fmt.Fprintf(os.Stderr, "warning: persist agent token to %s: %v\n", *stateFile, err)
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
	printSnapshotSummary(summaryWriter(*jsonOut), resp)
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

	cfg, err := config.LoadAgentConfig(*rv.configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	rv.apply(fs, &cfg)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := resolveAgentToken(ctx, &cfg, *rv.stateFile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	return runDaemon(ctx, cfg)
}

type runFlagValues struct {
	configPath        *string
	hub               *string
	token             *string
	enroll            *string
	stateFile         *string
	interval          *time.Duration
	inventoryInterval *time.Duration
	heartbeat         *time.Duration
	dockerSocket      *string
	tlsPaths          stringList
	tlsEndpoints      stringList
	fimPaths          stringList
	enableLogs        *bool
	logsInterval      *time.Duration
	logCursor         *string
	enableEBPF        *bool
	runtimeInterval   *time.Duration
}

func newRunFlagSet() (*flag.FlagSet, *runFlagValues) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rv := &runFlagValues{}
	rv.configPath = fs.String("config", "", "path to agent config file")
	rv.hub = fs.String("hub", "", "hub base URL")
	rv.token = fs.String("token", "", "agent token")
	rv.enroll = fs.String("enroll", "", "enrollment token")
	rv.stateFile = fs.String("state-file", defaultStateFile, "path to persist the agent token")
	rv.interval = fs.Duration("interval", 5*time.Minute, "scan interval")
	rv.inventoryInterval = fs.Duration("inventory-interval", 60*time.Minute, "full inventory scan interval")
	rv.heartbeat = fs.Duration("heartbeat", 60*time.Second, "heartbeat interval")
	rv.dockerSocket = fs.String("docker-socket", "", "path to the Docker socket")
	rv.enableLogs = fs.Bool("enable-logs", false, "enable opt-in security log shipping")
	rv.logsInterval = fs.Duration("logs-interval", 60*time.Second, "log shipping interval")
	rv.logCursor = fs.String("log-cursor", "", "path to persist the log offset cursor")
	rv.enableEBPF = fs.Bool("enable-ebpf", false, "enable opt-in Linux CO-RE eBPF runtime sensor")
	rv.runtimeInterval = fs.Duration("runtime-interval", 30*time.Second, "runtime event shipping interval")
	fs.Var(&rv.tlsPaths, "tls-paths", "TLS certificate path glob (repeatable or comma-separated)")
	fs.Var(&rv.tlsEndpoints, "tls-endpoints", "TLS endpoint host[:port] (repeatable or comma-separated)")
	fs.Var(&rv.fimPaths, "fim-paths", "additional FIM path (repeatable or comma-separated)")
	return fs, rv
}

func (rv *runFlagValues) apply(fs *flag.FlagSet, cfg *config.AgentConfig) {
	set := setFlags(fs)
	if set["hub"] {
		cfg.HubURL = *rv.hub
	}
	if set["token"] {
		cfg.AgentToken = *rv.token
	}
	if set["enroll"] {
		cfg.EnrollmentToken = *rv.enroll
	}
	if set["interval"] {
		cfg.Interval = *rv.interval
	}
	if set["inventory-interval"] {
		cfg.InventoryInterval = *rv.inventoryInterval
	}
	if set["heartbeat"] {
		cfg.Heartbeat = *rv.heartbeat
	}
	if set["docker-socket"] {
		cfg.DockerSocket = *rv.dockerSocket
	}
	if set["tls-paths"] {
		cfg.TLSPaths = []string(rv.tlsPaths)
	}
	if set["tls-endpoints"] {
		cfg.TLSEndpoints = []string(rv.tlsEndpoints)
	}
	if set["fim-paths"] {
		cfg.FIMPaths = []string(rv.fimPaths)
	}
	if set["enable-logs"] {
		cfg.LogsEnabled = *rv.enableLogs
	}
	if set["logs-interval"] {
		cfg.LogsInterval = *rv.logsInterval
	}
	if set["log-cursor"] {
		cfg.LogCursorFile = *rv.logCursor
	}
	if set["enable-ebpf"] {
		cfg.EBPFEnabled = *rv.enableEBPF
	}
	if set["runtime-interval"] {
		cfg.RuntimeInterval = *rv.runtimeInterval
	}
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
}

func runDaemon(ctx context.Context, cfg config.AgentConfig) int {
	client := NewClient(cfg.HubURL, cfg.AgentToken, cfg.InsecureSkipTLS)
	start := time.Now()
	logsState := "disabled"
	if cfg.LogsEnabled {
		logsState = fmt.Sprintf("enabled every %s", cfg.LogsInterval)
	}
	sensor := ebpf.NewSensor(ebpf.SensorOptions{Enabled: cfg.EBPFEnabled})
	if err := sensor.Start(ctx); err != nil {
		log.Printf("ebpf sensor: %v", err)
	}
	defer func() { _ = sensor.Stop() }()
	sensorStatus := sensor.Status()
	log.Printf("vulnfrog-agent %s reporting to %s (interval %s, inventory %s, heartbeat %s, logs %s, ebpf %s)", version.Version, cfg.HubURL, cfg.Interval, cfg.InventoryInterval, cfg.Heartbeat, logsState, sensorStatus.Mode)
	if sensorStatus.Enabled && !sensorStatus.Active {
		log.Printf("ebpf sensor inactive: %s", sensorStatus.Reason)
	}

	var lastFullScan time.Time
	lastPkgFingerprint := ""

	// Startup scans always run full inventory.
	if resp, err := scanAndSubmit(ctx, cfg, client, models.SnapshotModeFull, sensor); err != nil {
		log.Printf("initial snapshot: %v", err)
	} else {
		log.Printf("initial snapshot %s (posture %d)", resp.SnapshotID, resp.PostureScore)
		lastFullScan = time.Now()
		lastPkgFingerprint = collectors.PackageDBFingerprint(nil)
	}

	heartbeatTicker := time.NewTicker(cfg.Heartbeat)
	defer heartbeatTicker.Stop()
	scanTicker := time.NewTicker(cfg.Interval)
	defer scanTicker.Stop()

	var logsCh <-chan time.Time
	logOpts := collectors.LogCollectorOptions{
		CursorPath:       cfg.LogCursorFile,
		JournaldFallback: true,
	}
	if cfg.LogsEnabled {
		logsTicker := time.NewTicker(cfg.LogsInterval)
		defer logsTicker.Stop()
		logsCh = logsTicker.C
	}

	var runtimeCh <-chan time.Time
	if cfg.EBPFEnabled && sensor.Status().Active {
		runtimeTicker := time.NewTicker(cfg.RuntimeInterval)
		defer runtimeTicker.Stop()
		runtimeCh = runtimeTicker.C
	}

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down")
			if cfg.EBPFEnabled && sensor.Status().Active {
				flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = shipRuntimeEvents(flushCtx, sensor, client)
			}
			return 0
		case <-heartbeatTicker.C:
			req := HeartbeatRequest{
				AgentVersion:  version.Version,
				UptimeSeconds: int64(time.Since(start).Seconds()),
			}
			if err := withRetry(ctx, func() error {
				_, err := client.Heartbeat(ctx, req)
				return err
			}); err != nil {
				log.Printf("heartbeat: %v", err)
			}
		case <-scanTicker.C:
			now := time.Now()
			currHash := collectors.PackageDBFingerprint(nil)
			mode := models.SnapshotModeFast
			if shouldRunFullInventory(now, lastFullScan, cfg.InventoryInterval, lastPkgFingerprint, currHash) {
				mode = models.SnapshotModeFull
			}
			if resp, err := scanAndSubmit(ctx, cfg, client, mode, sensor); err != nil {
				log.Printf("%s snapshot: %v", mode, err)
			} else {
				log.Printf("%s snapshot %s submitted (posture %d)", mode, resp.SnapshotID, resp.PostureScore)
				if mode == models.SnapshotModeFull {
					lastFullScan = now
				}
				lastPkgFingerprint = currHash
			}
		case <-logsCh:
			if err := collectAndShipLogs(ctx, cfg, client, logOpts); err != nil {
				log.Printf("logs: %v", err)
			}
		case <-runtimeCh:
			if err := shipRuntimeEvents(ctx, sensor, client); err != nil {
				log.Printf("runtime events: %v", err)
			}
		}
	}
}

func collectAndShipLogs(ctx context.Context, cfg config.AgentConfig, client *Client, opts collectors.LogCollectorOptions) error {
	if opts.CursorPath == "" {
		opts.CursorPath = cfg.LogCursorFile
	}
	res, err := collectors.CollectLogs(ctx, opts)
	if err != nil {
		return err
	}
	if len(res.Events) == 0 {
		return collectors.SaveLogCursor(opts.CursorPath, res.Cursor)
	}
	if err := withRetry(ctx, func() error {
		_, err := client.SubmitLogs(ctx, LogsRequest{Events: res.Events})
		return err
	}); err != nil {
		return err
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
	if cfg.AgentToken != "" {
		return nil
	}
	if stateFile != "" {
		stored, err := loadAgentToken(stateFile)
		if err != nil {
			log.Printf("warning: read state file %s: %v", stateFile, err)
		} else if stored != "" {
			cfg.AgentToken = stored
			return nil
		}
	}
	if cfg.EnrollmentToken == "" {
		return fmt.Errorf("no agent token: pass --token, set agent_token in config, provide an existing state file at %s, or pass --enroll", stateFile)
	}

	host, err := collectors.CollectHost(ctx)
	if err != nil {
		return fmt.Errorf("collect host metadata: %w", err)
	}
	client := NewClient(cfg.HubURL, "", cfg.InsecureSkipTLS)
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
		return errors.New("enroll: hub returned an empty agent token")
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

func scanAndSubmit(ctx context.Context, cfg config.AgentConfig, client *Client, mode string, sensor *ebpf.Sensor) (SnapshotResponse, error) {
	facts := collectFacts(ctx, cfg, mode, sensor)
	var resp SnapshotResponse
	err := withRetry(ctx, func() error {
		result, err := client.SubmitSnapshot(ctx, SnapshotRequest{
			CollectedAt:   time.Now().UTC(),
			Facts:         facts,
			Tags:          cfg.Tags,
			SnapshotMode:  facts.SnapshotMode,
			InventoryHash: facts.InventoryHash,
		})
		if err != nil {
			return err
		}
		resp = result
		return nil
	})
	return resp, err
}

func withRetry(ctx context.Context, fn func() error) error {
	const attempts = 3
	var err error
	for i := 0; i < attempts; i++ {
		if err = fn(); err == nil {
			return nil
		}
		if ctx.Err() != nil || i == attempts-1 || !isRetryable(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(i+1) * time.Second):
		}
	}
	return err
}

func collectFacts(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
	opts := collectors.Options{
		DockerSocket: cfg.DockerSocket,
		TLSPaths:     cfg.TLSPaths,
		TLSEndpoints: cfg.TLSEndpoints,
		FIMPaths:     cfg.FIMPaths,
		Mode:         mode,
	}
	if sensor != nil {
		status := sensor.Status()
		opts.RuntimeSensor = &status
	}
	return collectors.CollectAll(ctx, opts)
}

const runtimeBatchSize = 500

func shipRuntimeEvents(ctx context.Context, sensor *ebpf.Sensor, client *Client) error {
	events := sensor.DrainEvents()
	if len(events) == 0 {
		return nil
	}
	for start := 0; start < len(events); start += runtimeBatchSize {
		end := start + runtimeBatchSize
		if end > len(events) {
			end = len(events)
		}
		batch := events[start:end]
		if err := withRetry(ctx, func() error {
			_, err := client.SubmitRuntimeEvents(ctx, RuntimeRequest{Events: batch})
			return err
		}); err != nil {
			for _, evt := range events[start:] {
				sensor.Enqueue(evt)
			}
			return err
		}
	}
	return nil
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

func overlayFlags(fs *flag.FlagSet, cfg *config.AgentConfig, hub, token, enroll, dockerSocket string, fimPaths []string) {
	set := setFlags(fs)
	if set["hub"] {
		cfg.HubURL = hub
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
	if set["fim-paths"] {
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
