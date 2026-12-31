package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const maxBundleBytes = 64 << 20

type scanOptions struct {
	Target, BundlePath, SSHIdentity, PolicyFile string
	Policy                                      *models.Policy
	BaselinePath, WriteBaselinePath             string
	Offline, UseSudo                            bool
	Top, SSHPort                                int
	Timeout                                     time.Duration
	TLSMinVer                                   uint16
}
type scanDeps struct {
	localOS                string
	collectLocal           func(ctx context.Context, opts collectors.Options) models.SnapshotFacts
	collectSSH             func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error)
	collectSSHWithIdentity func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, remoteHostIdentity, error)
	osvFactory             func(tlsMinVer uint16, bundle *analyzer.OfflineBundle, airgap bool, timeout time.Duration) analyzer.OSVQuerier
	readMachineID          func() string
	now                    func() time.Time
}

func (a *cliApp) cmdScan(args []string, g globalFlags) int {
	return a.cmdScanWithDeps(args, g, scanDeps{osvFactory: defaultScanOSVFactory(a.httpClient)})
}
func (a *cliApp) cmdScanWithDeps(args []string, g globalFlags, deps scanDeps) int {
	p := a.newParser("scan", &g)
	offline, bundlePath, top := p.fs.Bool("offline", false, "disable OSV network lookups"), p.fs.String("bundle", "", "path to offline advisory bundle (.json or .tar.gz)"), p.fs.Int("top", 3, "maximum risks to display in brief (0 shows all)")
	sshPort, sshIdentity, useSudo, timeout := p.fs.Int("ssh-port", 22, "SSH port for remote target"), p.fs.String("ssh-identity", "", "SSH private key path for remote target"), p.fs.Bool("sudo", false, "use sudo -n on remote target for richer socket/firewall/sshd reads"), p.fs.Duration("timeout", 45*time.Second, "overall scan timeout")
	policyFile := p.fs.String("policy-file", "", "scan policy YAML/JSON file")
	baselinePath := p.fs.String("baseline", "", "previous scan baseline JSON file for comparison")
	writeBaselinePath := p.fs.String("write-baseline", "", "write a host-bound scan baseline JSON artifact")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	sshFlagSet, baselineSet, writeBaselineSet := false, false, false
	p.fs.Visit(func(f *flag.Flag) {
		sshFlagSet = sshFlagSet || f.Name == "ssh-port" || f.Name == "ssh-identity" || f.Name == "sudo"
		baselineSet = baselineSet || f.Name == "baseline"
		writeBaselineSet = writeBaselineSet || f.Name == "write-baseline"
	})
	if len(pos) > 1 {
		return a.usagef("usage: vulnfrog scan [user@host] [flags]")
	} else if *top < 0 || *timeout <= 0 {
		return a.usagef("--top must be >= 0 and --timeout must be positive")
	} else if len(pos) == 0 && sshFlagSet {
		return a.usagef("--ssh-port, --ssh-identity, and --sudo require a remote user@host target")
	}
	if baselineSet {
		if err := validateScanBaselinePath(*baselinePath); err != nil {
			return a.usagef("--baseline: %v", err)
		}
	}
	if writeBaselineSet {
		if err := validateScanBaselinePath(*writeBaselinePath); err != nil {
			return a.usagef("--write-baseline: %v", err)
		}
	}
	var policy *models.Policy
	if *policyFile != "" {
		loaded, err := loadScanPolicy(*policyFile)
		if err != nil {
			return a.usagef("%v", err)
		}
		policy = &loaded
	}
	target := ""
	if len(pos) == 1 {
		target = pos[0]
		if err := validateScanSSHOptions(scanSSHOptions{Target: target, Port: *sshPort, Identity: *sshIdentity, UseSudo: *useSudo, Timeout: *timeout}); err != nil {
			return a.usagef("%v", err)
		}
	}
	tlsRaw, tlsSet, tlsMinVer := g.ClientTLSMinVersion, g.ClientTLSMinVersionSet || g.ClientTLSMinVersion != "", uint16(tls.VersionTLS12)
	if !tlsSet {
		tlsRaw, tlsSet = os.LookupEnv("VULNFROG_CLIENT_TLS_MIN_VERSION")
	}
	if tlsSet {
		var err error
		if _, tlsMinVer, err = netutil.ParseExplicitTLSMinVersion(tlsRaw); err != nil {
			return a.usagef("%v", err)
		}
	}
	if len(pos) == 0 {
		localOS := briefFirstNonEmpty(deps.localOS, runtime.GOOS)
		if localOS != "linux" {
			fmt.Fprintf(a.stderr, "vulnfrog: local scan targets Linux servers (detected %s).\nScan a remote Linux host over SSH with zero install footprint:\n  vulnfrog scan user@your-server\n", localOS)
			return 2
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	brief, err := runScan(ctx, scanOptions{Target: target, Offline: *offline, BundlePath: *bundlePath, Top: *top, SSHPort: *sshPort, SSHIdentity: *sshIdentity, UseSudo: *useSudo, Timeout: *timeout, TLSMinVer: tlsMinVer, Policy: policy, BaselinePath: *baselinePath, WriteBaselinePath: *writeBaselinePath}, deps)
	if err != nil {
		return a.errf("scan: %v", err)
	} else if g.JSON {
		return a.emitJSON(brief, "encode scan brief")
	}
	RenderSecurityBrief(a.stdout, brief, a.useColor())
	return 0
}
func loadScanBundle(ctx context.Context, path string) (*analyzer.OfflineBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(path)
	type bundleLoadRes struct {
		bundle *analyzer.OfflineBundle
		err    error
	}
	var (
		mu         sync.Mutex
		openedFile *os.File
		cancelled  bool
	)
	setFile := func(f *os.File) bool {
		mu.Lock()
		defer mu.Unlock()
		if cancelled {
			_ = f.Close()
			return false
		}
		openedFile = f
		return true
	}
	resCh := make(chan bundleLoadRes, 1)
	go func() {
		b, err := loadScanBundleSync(ctx, trimmed, setFile)
		resCh <- bundleLoadRes{bundle: b, err: err}
	}()
	select {
	case res := <-resCh:
		return res.bundle, res.err
	case <-ctx.Done():
		mu.Lock()
		cancelled = true
		f := openedFile
		mu.Unlock()
		if f != nil {
			_ = f.Close()
		}
		return nil, ctx.Err()
	}
}
func loadScanBundleSync(ctx context.Context, trimmed string, registerFile func(*os.File) bool) (*analyzer.OfflineBundle, error) {
	info, err := os.Stat(trimmed)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("offline bundle path %q must be a regular file", trimmed)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := os.Open(trimmed)
	if err != nil {
		return nil, err
	}
	if !registerFile(file) {
		return nil, ctx.Err()
	}
	defer file.Close()
	if fInfo, err := file.Stat(); err != nil {
		return nil, err
	} else if !fInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("offline bundle path %q must be a regular file", trimmed)
	}
	if lower := strings.ToLower(trimmed); !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") {
		raw, err := io.ReadAll(io.LimitReader(file, maxBundleBytes+1))
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		if len(raw) > maxBundleBytes {
			return nil, fmt.Errorf("offline bundle exceeds %d bytes", maxBundleBytes)
		}
		return analyzer.ParseOfflineBundle(raw)
	}
	gz, err := gzip.NewReader(file)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("open bundle archive: %w", err)
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: maxBundleBytes + 1}
	wrapErr := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if limited.N == 0 {
			return fmt.Errorf("offline bundle archive exceeds %d bytes", maxBundleBytes)
		}
		return fmt.Errorf("read bundle archive: %w", err)
	}
	tr, bundle := tar.NewReader(limited), (*analyzer.OfflineBundle)(nil)
	for hdr, err := tr.Next(); err != io.EOF; hdr, err = tr.Next() {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, wrapErr(err)
		}
		name := filepath.ToSlash(hdr.Name)
		if hdr.Size < 0 || hdr.Size > maxBundleBytes || strings.HasPrefix(name, "/") || strings.Contains("/"+name+"/", "/../") {
			return nil, fmt.Errorf("offline bundle archive contains unsafe or oversized entry %q", hdr.Name)
		}
		if base := filepath.Base(name); bundle == nil && (hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA) && !strings.HasPrefix(base, "._") && !strings.Contains(name, "/._") && strings.HasSuffix(strings.ToLower(base), ".json") {
			if raw, err := io.ReadAll(tr); err != nil {
				return nil, wrapErr(err)
			} else if keys := map[string]json.RawMessage{}; json.Unmarshal(raw, &keys) == nil && strings.ContainsAny(strings.TrimSpace(string(keys["advisories"])+string(keys["kev_cves"])+string(keys["epss_scores"])), "[{") {
				if parsed, err := analyzer.ParseOfflineBundle(raw); err == nil {
					bundle = parsed
				}
			}
		}
	}
	if _, err := io.Copy(io.Discard, limited); err != nil || limited.N == 0 {
		return nil, wrapErr(err)
	} else if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("verify bundle archive: %w", err)
	} else if bundle == nil {
		return nil, fmt.Errorf("offline bundle archive contains no valid advisory bundle JSON")
	}
	return bundle, nil
}
func runScan(ctx context.Context, opts scanOptions, deps scanDeps) (SecurityBrief, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clock := deps.now
	if clock == nil {
		clock = time.Now
	}
	now, timeout, bundle := clock(), opts.Timeout, (*analyzer.OfflineBundle)(nil)
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	baselinePath := opts.BaselinePath
	var baselineRaw []byte
	baselinePresent := false
	if strings.TrimSpace(baselinePath) != "" {
		if err := validateScanBaselinePath(baselinePath); err != nil {
			return SecurityBrief{}, fmt.Errorf("baseline: %w", err)
		}
		raw, exists, err := readScanBaselineFile(baselinePath)
		if err != nil {
			return SecurityBrief{}, fmt.Errorf("read baseline: %w", err)
		}
		baselineRaw, baselinePresent = raw, exists
	}
	writeBaselinePath := opts.WriteBaselinePath
	if strings.TrimSpace(writeBaselinePath) != "" {
		if err := validateScanBaselinePath(writeBaselinePath); err != nil {
			return SecurityBrief{}, fmt.Errorf("write baseline: %w", err)
		}
	}
	if path := strings.TrimSpace(opts.BundlePath); path != "" {
		var err error
		if bundle, err = loadScanBundle(ctx, path); err != nil {
			return SecurityBrief{}, fmt.Errorf("load bundle: %w", err)
		}
		bundle = bundle.Indexed()
	}
	enableOSV, osvBudget := !opts.Offline || bundle != nil, time.Duration(0)
	if enableOSV {
		osvBudget = min(timeout/3, 15*time.Second)
	}
	needBaseline := strings.TrimSpace(opts.BaselinePath) != "" || strings.TrimSpace(opts.WriteBaselinePath) != ""
	mode, facts, notes := "local", models.SnapshotFacts{}, []string(nil)
	observedHostname, machineIDRaw := "", ""
	collectCtx, cancelCollect := context.WithTimeout(ctx, max(timeout-osvBudget, time.Second))
	defer cancelCollect()
	if opts.Target == "" {
		if deps.collectLocal == nil {
			deps.collectLocal = collectors.CollectAll
		}
		facts = deps.collectLocal(collectCtx, collectors.Options{CommandTimeout: max(min(8*time.Second, timeout/2), time.Second)})
		observedHostname = strings.TrimSpace(facts.Host.Hostname)
		if needBaseline {
			if deps.readMachineID != nil {
				machineIDRaw = deps.readMachineID()
			} else {
				machineIDRaw = readLocalMachineID()
			}
		}
		notes = append(notes, normalizeScanFacts(&facts)...)
	} else {
		sshOpts := scanSSHOptions{Target: opts.Target, Port: opts.SSHPort, Identity: opts.SSHIdentity, UseSudo: opts.UseSudo, IncludeMachineID: needBaseline, Timeout: timeout, Now: now}
		var err error
		if mode = "ssh"; needBaseline && deps.collectSSHWithIdentity != nil {
			var identity remoteHostIdentity
			facts, notes, identity, err = deps.collectSSHWithIdentity(collectCtx, sshOpts)
			observedHostname, machineIDRaw = identity.ObservedHostname, identity.MachineIDRaw
		} else if deps.collectSSH != nil {
			facts, notes, err = deps.collectSSH(collectCtx, sshOpts)
		} else if !needBaseline && deps.collectSSHWithIdentity != nil {
			facts, notes, _, err = deps.collectSSHWithIdentity(collectCtx, sshOpts)
		} else if needBaseline {
			var identity remoteHostIdentity
			facts, notes, identity, err = collectRemoteSSHWithIdentity(collectCtx, sshOpts, nil)
			observedHostname, machineIDRaw = identity.ObservedHostname, identity.MachineIDRaw
		} else {
			facts, notes, err = collectRemoteSSH(collectCtx, sshOpts, nil)
		}
		if err != nil {
			return SecurityBrief{}, fmt.Errorf("collect remote host: %w", err)
		}
	}
	if collectCtx.Err() != nil {
		return SecurityBrief{}, fmt.Errorf("collect %s host: %w", mode, collectCtx.Err())
	} else if ctx.Err() != nil {
		return SecurityBrief{}, fmt.Errorf("scan timed out: %w", ctx.Err())
	} else if !scanHasEvidence(facts) {
		return SecurityBrief{}, errors.New("no host security evidence collected")
	}
	advisories, osvQuerier := "offline", analyzer.OSVQuerier(nil)
	var recorder *baselineOSVRecorder
	sourceNames := []string(nil)
	liveOSV := false
	trackBaseline := strings.TrimSpace(baselinePath) != "" || strings.TrimSpace(writeBaselinePath) != ""
	if enableOSV {
		if deps.osvFactory == nil {
			deps.osvFactory = defaultScanOSVFactory(nil)
		}
		liveOSV = !opts.Offline
		querier := deps.osvFactory(opts.TLSMinVer, bundle, opts.Offline, osvBudget)
		if querier != nil {
			if trackBaseline {
				recorder = newBaselineOSVRecorder(querier, bundle, liveOSV)
				osvQuerier = recorder
			} else {
				osvQuerier = querier
			}
		}
		advisories = "osv"
		if opts.Offline {
			advisories = "bundle"
			if bundle != nil {
				sourceNames = []string{"offline_bundle"}
			}
		} else if bundle != nil {
			advisories = "bundle+osv"
			sourceNames = []string{"offline_bundle", "osv"}
		} else {
			sourceNames = []string{"osv"}
		}
	}
	sysHost, _ := os.Hostname()
	hostname := briefFirstNonEmpty(facts.Host.Hostname, opts.Target, sysHost, "localhost")
	host := models.Host{ID: "scan-host", WorkspaceID: "scan", Hostname: hostname, OS: facts.Host.OS, Distro: facts.Host.Distro, DistroVersion: facts.Host.DistroVersion, Kernel: facts.Host.Kernel, Arch: facts.Host.Arch, UptimeSeconds: facts.Host.UptimeSeconds, IPs: facts.Host.IPs, AgentVersion: facts.Host.AgentVersion, Status: models.HostStatusOnline, LastHeartbeatAt: now, LastSnapshotAt: &now, CreatedAt: now}
	snap := models.Snapshot{ID: "scan-snapshot", WorkspaceID: "scan", HostID: host.ID, CollectedAt: now, CreatedAt: now, Facts: facts}
	analyzeCtx, cancelAnalyze := ctx, func() {}
	if osvBudget > 0 {
		analyzeCtx, cancelAnalyze = context.WithTimeout(ctx, osvBudget)
	}
	defer cancelAnalyze()
	policy := models.Policy{EnableOSV: enableOSV, CertWarnDays: 30, CertHighDays: 7, ComplianceBaseline: models.BaselineStandard}
	if opts.Policy != nil {
		policy = *opts.Policy
	} else if opts.PolicyFile != "" {
		loaded, err := loadScanPolicy(opts.PolicyFile)
		if err != nil {
			return SecurityBrief{}, fmt.Errorf("load policy file: %w", err)
		}
		policy = loaded
	}
	policy.EnableOSV = enableOSV
	analysis := analyzer.New(osvQuerier).AnalyzeWithOptions(analyzeCtx, "scan", host, snap, nil, policy, nil, analyzer.AnalyzeOptions{ReferenceNow: clock().UTC()})
	if analysis.OSVFailed {
		if opts.Offline && bundle != nil {
			advisories, notes = "bundle (incomplete)", append(notes, "advisories: offline bundle matching failed or timed out; showing posture checks")
		} else if !opts.Offline && bundle != nil {
			advisories, notes = "bundle (osv unavailable)", append(notes, "advisories: OSV lookup unavailable; used offline bundle and posture checks")
		} else if !opts.Offline {
			advisories, notes = "offline/unavailable", append(notes, "advisories: offline/unavailable (OSV lookup failed; showing posture and local checks)")
		}
	}
	if bundle != nil {
		enrichFindingsFromBundle(analysis.Findings, bundle)
		analysis.FindingCounts = analyzer.CountOpenFindings(analysis.Findings)
		analysis.PostureScore = analyzer.ComputePostureScoreForSnapshot(analysis.Findings, &snap)
	}
	host.PostureScore, host.FindingCounts = analysis.PostureScore, analysis.FindingCounts
	advEval := baselineAdvisoryEvaluation{}
	if recorder != nil {
		advEval = recorder.evaluation()
	}
	var currentBaseline models.ScanBaseline
	var buildResult scanBaselineBuildResult
	if trackBaseline {
		buildResult = buildScanBaseline(scanBaselineBuildInput{
			Now: now, Mode: mode, HostID: host.ID, ObservedHostname: observedHostname, MachineIDRaw: machineIDRaw,
			SSHTarget: opts.Target, SSHPort: opts.SSHPort, Facts: facts, Findings: analysis.Findings,
			Policy: policy, Advisory: advEval, Bundle: bundle, SourceNames: sourceNames, LiveOSV: liveOSV,
			AnalysisOSVFailed: analysis.OSVFailed,
		})
		currentBaseline = buildResult.Baseline
	}
	var baselineComparison *models.ScanBaselineComparison
	if strings.TrimSpace(baselinePath) != "" {
		comp := models.ScanBaselineComparison{History: models.BaselineHistoryUnknown, BaselinePath: baselinePath}
		if !baselinePresent {
			comp.HistoryReason = "baseline_absent"
		} else if parsedBase, parseErr := parseScanBaselineJSON(baselineRaw); parseErr != nil {
			comp.HistoryReason = baselineFailureReason(parseErr)
		} else {
			if !parsedBase.CreatedAt.IsZero() {
				t := parsedBase.CreatedAt
				comp.BaselineCreatedAt = &t
			}
			if buildResult.IssueReason != "" {
				comp = compareScanBaselineWithBuildIssue(parsedBase, currentBaseline, bundle, buildResult.IssueReason)
			} else {
				comp = compareScanBaseline(parsedBase, currentBaseline, bundle)
			}
			comp.BaselinePath = baselinePath
			if comp.BaselineCreatedAt == nil && !parsedBase.CreatedAt.IsZero() {
				t := parsedBase.CreatedAt
				comp.BaselineCreatedAt = &t
			}
		}
		baselineComparison = &comp
	}
	if strings.TrimSpace(writeBaselinePath) != "" {
		raw, err := json.MarshalIndent(currentBaseline, "", "  ")
		if err != nil {
			return SecurityBrief{}, fmt.Errorf("encode baseline: %w", err)
		}
		raw = append(raw, '\n')
		if err := writeScanBaselineFile(writeBaselinePath, raw, func(existing []byte) error {
			return validateBaselineOverwrite(existing, currentBaseline)
		}); err != nil {
			return SecurityBrief{}, fmt.Errorf("write baseline: %w", err)
		}
	}
	graphOpts := analyzer.GraphOptions{Now: now}
	if bundle != nil {
		graphOpts.IsKEV, graphOpts.EPSSScore = func(id string) bool { _, ok := bundle.LookupKEV(id); return ok }, func(id string) float64 { s, _, _ := bundle.LookupEPSS(id); return s }
	}
	return BuildSecurityBrief(SecurityBriefInput{Hostname: hostname, Target: opts.Target, Mode: mode, SSHPort: opts.SSHPort, SSHIdentity: opts.SSHIdentity, Offline: opts.Offline, Advisories: advisories, CollectedAt: now, Facts: facts, Analysis: analysis, Explanation: analyzer.BuildHostRiskExplanation(analyzer.GraphHostInput{Host: host, Snapshot: &snap, Findings: analysis.Findings}, graphOpts), TopN: opts.Top, Notes: notes, Baseline: baselineComparison}), nil
}

func readLocalMachineID() string {
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(file, 4096))
		_ = file.Close()
		if readErr != nil {
			continue
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}
func enrichFindingsFromBundle(findings []models.Finding, bundle *analyzer.OfflineBundle) {
	if bundle == nil {
		return
	}
	for i := range findings {
		f := &findings[i]
		var cves []string
		seen := make(map[string]struct{})
		addIDs := func(ids []string) {
			for _, id := range ids {
				id = strings.TrimSpace(id)
				if id == "" {
					continue
				}
				key := strings.ToUpper(id)
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				cves = append(cves, id)
			}
		}
		addIDs(f.CVEIDs)
		addIDs(briefStringList(f.Evidence["cve_ids"]))
		if len(cves) == 0 {
			continue
		}
		kev, epss, epssHit := false, 0.0, false
		for _, id := range cves {
			if _, ok := bundle.LookupKEV(id); ok {
				kev = true
			}
			if score, _, ok := bundle.LookupEPSS(id); ok && (!epssHit || score > epss) {
				epss, epssHit = score, true
			}
		}
		if !kev && !epssHit {
			continue
		}
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		if kev {
			f.KEV = true
			f.Evidence["kev"] = true
		}
		if epssHit {
			f.Evidence["epss_score"] = epss
		}
	}
}
func briefStringList(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
func defaultScanOSVFactory(base *http.Client) func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
	return func(tlsMinVer uint16, bundle *analyzer.OfflineBundle, airgap bool, timeout time.Duration) analyzer.OSVQuerier {
		hc := &http.Client{Timeout: min(max(timeout, 2*time.Second), 10*time.Second)}
		if base != nil {
			c := *base
			c.Timeout, hc = hc.Timeout, &c
		} else if tr, ok := http.DefaultTransport.(*http.Transport); ok {
			ct := tr.Clone()
			ct.TLSClientConfig, hc.Transport = netutil.ClientTLSConfigWithMinVersion(tlsMinVer), ct
		}
		client := analyzer.NewOSVClientWithTLS("", hc, tlsMinVer)
		if bundle != nil {
			client.SetOfflineBundle(bundle, airgap)
		}
		return client
	}
}
func scanHasEvidence(f models.SnapshotFacts) bool {
	if len(f.Packages)+len(f.Ports)+len(f.Processes)+len(f.Docker.Containers) > 0 || f.SSH.Present || f.Firewall.Active || (f.Firewall.Backend != "" && f.Firewall.Backend != "none") {
		return true
	}
	for k, rep := range f.CollectorReports {
		if k != "host" && (rep.Status == models.CollectorStatusComplete || rep.Status == models.CollectorStatusPartial) {
			return true
		}
	}
	return false
}
func loadScanPolicy(path string) (models.Policy, error) {
	raw, err := readBoundedRegularFile(path, 64<<10)
	if err != nil {
		return models.Policy{}, err
	}
	var spec config.DeclarativePolicy
	if err := decodeStrictYAML(raw, &spec); err != nil {
		return models.Policy{}, fmt.Errorf("invalid policy file %q: %w", path, err)
	}
	policy := models.Policy{CertWarnDays: 30, CertHighDays: 7, ComplianceBaseline: models.BaselineStandard}
	if err := config.ApplyDeclarativePolicy(&policy, &spec, time.Now().UTC()); err != nil {
		return models.Policy{}, fmt.Errorf("invalid policy file %q: %w", path, err)
	}
	return policy, nil
}
