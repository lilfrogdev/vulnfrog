package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
)

const (
	ociCLIMaxVEXBytes         = int64(4 << 20)
	ociCLIMaxCorrelationBytes = int64(16 << 20)
)

type ociLocalInputError struct {
	err error
}

func (e *ociLocalInputError) Error() string { return e.err.Error() }
func (e *ociLocalInputError) Unwrap() error { return e.err }

func (a *cliApp) cmdOCI(args []string, g globalFlags) int {
	if len(args) == 0 {
		a.printOCIUsage(a.stdout)
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "help", "-h", "--help":
		a.printOCIUsage(a.stdout)
		return 0
	case "scan":
		return a.cmdOCIScan(args[1:], g)
	default:
		fmt.Fprintln(a.stderr, sanitizeTerminal(fmt.Sprintf("vulnfrog oci: unknown subcommand %q", args[0])))
		a.printOCIUsage(a.stderr)
		return 2
	}
}

type ociExtractOnlyOSV struct{}

func (ociExtractOnlyOSV) QueryBatch(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	return map[string][]analyzer.Vulnerability{}, nil
}

func (a *cliApp) printOCIUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog oci <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  scan    scan an OCI image from a registry, archive, or layout")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "scan flags:")
	fmt.Fprintln(w, "  --correlate-containers <path>  correlate against running containers from a JSON target array or host snapshot")
	fmt.Fprintln(w, "  --correlate-workspace          correlate against Hub workspace running containers (with --hub)")
	fmt.Fprintln(w, "  --use-cache                    use Hub digest-keyed scan cache (with --hub)")
	fmt.Fprintln(w, "  --reevaluate-cached            re-evaluate cached inventory without re-pulling layers (with --hub)")
	fmt.Fprintln(w, "  --registry <host>              registry for digest-keyed cache operations")
	fmt.Fprintln(w, "  --repository <path>            repository for digest-keyed cache operations")
	fmt.Fprintln(w, "  --digest <sha256:...>          verified manifest digest for digest-keyed cache operations")
}

func validOCIPlatform(raw string) bool {
	parts := strings.Split(strings.TrimSpace(raw), "/")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			return false
		}
	}
	return true
}

func (a *cliApp) cmdOCIScan(args []string, g globalFlags) int {
	p := a.newParser("oci scan", &g)
	platform := p.fs.String("platform", "", "target platform as os/arch")
	archive := p.fs.String("archive", "", "path to an OCI or Docker save tar archive")
	layout := p.fs.String("layout", "", "path to an OCI image layout directory")
	dockerConfig := p.fs.String("docker-config", "", "path to Docker config.json for registry credentials")
	offline := p.fs.Bool("offline", false, "skip OSV network advisory queries")
	bundlePath := p.fs.String("bundle", "", "path to an offline advisory bundle JSON")
	vexPath := p.fs.String("vex", "", "path to an OpenVEX JSON document")
	useHub := p.fs.Bool("hub", false, "evaluate through the VulnFrog Hub")
	failOn := p.fs.String("fail-on", "high", "minimum severity to fail: critical|high|medium|low")
	failOnKEV := p.fs.Bool("fail-on-kev", false, "fail on known exploited vulnerabilities")
	failOnUnknown := p.fs.Bool("fail-on-unknown", false, "fail when evaluation is incomplete")
	allowPrivate := p.fs.Bool("allow-private-registry", false, "allow private LAN registries while keeping HTTPS and metadata blocks")
	correlateContainers := p.fs.String("correlate-containers", "", "path to a bounded JSON file of running container targets or a host snapshot")
	correlateWorkspace := p.fs.Bool("correlate-workspace", false, "correlate against Hub workspace running containers")
	useCache := p.fs.Bool("use-cache", false, "use Hub digest-keyed scan cache")
	reevaluateCached := p.fs.Bool("reevaluate-cached", false, "re-evaluate cached inventory without re-pulling layers")
	registryFlag := p.fs.String("registry", "", "registry host for digest-keyed cache operations")
	repositoryFlag := p.fs.String("repository", "", "repository path for digest-keyed cache operations")
	digestFlag := p.fs.String("digest", "", "verified sha256 manifest digest for digest-keyed cache operations")

	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 1 {
		return a.safeUsagef("oci scan accepts at most one image reference")
	}
	failOnSev, ok := parseFailOnSeverity(*failOn)
	if !ok {
		return a.safeUsagef("invalid --fail-on %q (use critical, high, medium, or low)", *failOn)
	}
	if *useHub {
		if *offline {
			return a.safeUsagef("--hub cannot be combined with --offline")
		}
		if strings.TrimSpace(*bundlePath) != "" {
			return a.safeUsagef("--hub cannot be combined with --bundle")
		}
		if strings.TrimSpace(*dockerConfig) != "" {
			return a.safeUsagef("--hub cannot be combined with --docker-config")
		}
		if *allowPrivate {
			return a.safeUsagef("--hub cannot be combined with --allow-private-registry")
		}
	}
	archivePath := strings.TrimSpace(*archive)
	layoutPath := strings.TrimSpace(*layout)
	imageRef := ""
	if len(pos) == 1 {
		imageRef = strings.TrimSpace(pos[0])
	}
	cacheMode := *useCache || *reevaluateCached
	if *correlateWorkspace && !*useHub {
		return a.safeUsagef("--correlate-workspace requires --hub")
	}
	if *correlateWorkspace && (archivePath != "" || layoutPath != "") {
		return a.safeUsagef("--correlate-workspace requires a Hub registry or cached digest scan; use --correlate-containers for local archives or layouts")
	}
	if *useCache && !*useHub {
		return a.safeUsagef("--use-cache requires --hub")
	}
	if *reevaluateCached && !*useHub {
		return a.safeUsagef("--reevaluate-cached requires --hub")
	}
	if *useCache && *reevaluateCached {
		return a.safeUsagef("--use-cache and --reevaluate-cached cannot be used together")
	}
	if !cacheMode && (strings.TrimSpace(*registryFlag) != "" || strings.TrimSpace(*repositoryFlag) != "" || strings.TrimSpace(*digestFlag) != "") {
		return a.safeUsagef("--registry, --repository, and --digest require --use-cache or --reevaluate-cached")
	}
	if archivePath != "" && layoutPath != "" {
		return a.safeUsagef("--archive and --layout cannot be used together")
	}
	if imageRef != "" && (archivePath != "" || layoutPath != "") {
		return a.safeUsagef("image reference cannot be combined with --archive or --layout")
	}
	if imageRef == "" && archivePath == "" && layoutPath == "" && !cacheMode {
		return a.safeUsagef("provide an image reference, --archive, or --layout")
	}
	platformVal := strings.TrimSpace(*platform)
	if platformVal != "" && !validOCIPlatform(platformVal) {
		return a.safeUsagef("invalid --platform %q (use os/arch or os/arch/variant)", *platform)
	}
	var parsedImageRef oci.Reference
	if imageRef != "" {
		ref, err := oci.ParseReference(imageRef)
		if err != nil {
			return a.safeUsagef("invalid image reference: %v", err)
		}
		parsedImageRef = ref
	}
	var cacheRegistry, cacheRepository, cacheDigest string
	if cacheMode {
		cacheFlag := "--use-cache"
		if *reevaluateCached {
			cacheFlag = "--reevaluate-cached"
		}
		if archivePath != "" || layoutPath != "" {
			return a.safeUsagef("%s cannot be combined with --archive or --layout", cacheFlag)
		}
		if platformVal == "" {
			return a.safeUsagef("%s requires --platform", cacheFlag)
		}
		if _, err := oci.ParseCanonicalPlatform(platformVal); err != nil {
			return a.safeUsagef("invalid --platform %q for %s: %v", platformVal, cacheFlag, err)
		}
		regRaw := strings.TrimSpace(*registryFlag)
		repoRaw := strings.TrimSpace(*repositoryFlag)
		digestRaw := strings.TrimSpace(*digestFlag)
		if imageRef != "" {
			if regRaw != "" || repoRaw != "" || digestRaw != "" {
				return a.safeUsagef("image reference cannot be combined with --registry, --repository, or --digest")
			}
			if parsedImageRef.Digest == "" {
				return a.safeUsagef("%s requires a digest-pinned image reference or --registry, --repository, and --digest", cacheFlag)
			}
			cacheRegistry = parsedImageRef.Registry
			cacheRepository = parsedImageRef.Repository
			cacheDigest = parsedImageRef.Digest
		} else {
			if regRaw == "" || repoRaw == "" || digestRaw == "" {
				return a.safeUsagef("%s requires a digest-pinned image reference or --registry, --repository, and --digest", cacheFlag)
			}
			normalizedReg, err := oci.ValidateHubRegistryHost(regRaw)
			if err != nil {
				return a.safeUsagef("invalid --registry %q: %v", regRaw, err)
			}
			ref, err := oci.ParseReference(normalizedReg + "/" + repoRaw + "@" + digestRaw)
			if err != nil {
				return a.safeUsagef("invalid digest-keyed OCI target: %v", err)
			}
			if ref.Registry != normalizedReg {
				return a.safeUsagef("ambiguous --registry %q: use a registry host with a dot, port, or localhost", regRaw)
			}
			cacheRegistry = ref.Registry
			cacheRepository = ref.Repository
			cacheDigest = ref.Digest
		}
	}

	var (
		vexRaw []byte
		vexDoc *oci.VEXDocument
	)
	if path := strings.TrimSpace(*vexPath); path != "" {
		data, err := readBoundedRegularFile(path, ociCLIMaxVEXBytes)
		if err != nil {
			return a.safeUsagef("read --vex: %v", err)
		}
		doc, err := oci.ParseVEX(data)
		if err != nil {
			return a.safeUsagef("invalid --vex: %v", err)
		}
		vexRaw = bytes.TrimSpace(data)
		vexDoc = doc
	}
	correlateProvided := strings.TrimSpace(*correlateContainers) != ""
	var correlateTargets []oci.RunningContainerTarget
	if correlateProvided {
		targets, err := loadOCICorrelationTargets(strings.TrimSpace(*correlateContainers))
		if err != nil {
			return a.safeUsagef("read --correlate-containers: %v", err)
		}
		correlateTargets = targets
	}

	ctx := context.Background()
	var resp *api.OCIScanResponse
	if *useHub {
		c, _, err := a.client(g)
		if err != nil {
			return a.errorExit(err, "", false)
		}
		req := api.OCIScanRequest{
			VEX: json.RawMessage(vexRaw),
		}
		if *correlateWorkspace {
			req.CorrelateWorkspaceContainers = true
		}
		if *useCache {
			req.UseDigestCache = true
		}
		if *reevaluateCached {
			req.ReevaluateCached = true
		}
		hubArchiveLayout := archivePath != "" || layoutPath != ""
		if cacheMode {
			req.Platform = platformVal
			req.Registry = cacheRegistry
			req.Repository = cacheRepository
			req.ImageDigest = cacheDigest
			if imageRef != "" {
				req.ImageRef = imageRef
			}
		}
		if correlateProvided && !hubArchiveLayout {
			req.CorrelateContainers = correlateTargets
		}
		if hubArchiveLayout {
			// Local extraction never touches the network; a no-op querier isolates extraction coverage.
			extractOpts := oci.ScanOptions{
				Platform: platformVal,
				Limits:   oci.DefaultExtractLimits(),
				OSV:      ociExtractOnlyOSV{},
				IsKEV:    func(string) bool { return false },
			}
			var local oci.ScanReport
			if archivePath != "" {
				local, err = oci.ScanLocalArchive(ctx, archivePath, extractOpts)
			} else {
				local, err = oci.ScanLocalLayout(ctx, layoutPath, extractOpts)
			}
			if err != nil {
				return a.safeUsagef("extract image inventory: %v", err)
			}
			if len(local.Packages) == 0 {
				resp = &oci.ScanReport{
					Image:           local.Image,
					ScannedAt:       local.ScannedAt,
					Complete:        !local.Partial,
					Partial:         local.Partial,
					Summary:         oci.ScanSummary{RemovedPackages: len(local.RemovedPackages)},
					Packages:        []oci.ImagePackage{},
					RemovedPackages: append([]oci.ImagePackage(nil), local.RemovedPackages...),
					Vulnerabilities: []oci.ImageVulnerability{},
					Warnings:        append([]string(nil), local.Warnings...),
				}
				preserveLocalOCIMetadata(resp, &local)
			} else {
				req.ImageDigest = strings.TrimSpace(local.Image.Digest)
				req.Packages = local.Packages
				resp, err = c.ScanOCI(ctx, req)
				if err != nil {
					return a.errorExit(err, "OCI scan failed", false)
				}
				if resp == nil {
					return a.runtimeErr("OCI scan returned an empty response")
				}
				if local.Partial {
					resp.Partial = true
					resp.Complete = false
				}
				resp.Warnings = appendUniqueStrings(appendUniqueStrings(nil, local.Warnings...), resp.Warnings...)
				resp.RemovedPackages = append([]oci.ImagePackage(nil), local.RemovedPackages...)
				resp.Image = local.Image
				resp.Summary.RemovedPackages = len(resp.RemovedPackages)
				preserveLocalOCIMetadata(resp, &local)
			}
			if correlateProvided {
				oci.CorrelateScanReport(resp, correlateTargets)
			}
		} else {
			if !cacheMode {
				req.Platform = platformVal
				req.ImageRef = imageRef
			}
			resp, err = c.ScanOCI(ctx, req)
			if err != nil {
				return a.errorExit(err, "OCI scan failed", false)
			}
			if resp == nil {
				return a.runtimeErr("OCI scan returned an empty response")
			}
			if correlateProvided && len(correlateTargets) == 0 && resp.CorrelationStatus == "" {
				oci.CorrelateScanReport(resp, correlateTargets)
			}
		}
	} else {
		report, err := a.scanOCILocal(ctx, g, ociLocalScanFlags{
			Platform:     platformVal,
			Archive:      archivePath,
			Layout:       layoutPath,
			ImageRef:     imageRef,
			DockerConfig: strings.TrimSpace(*dockerConfig),
			Offline:      *offline,
			BundlePath:   strings.TrimSpace(*bundlePath),
			VEX:          vexDoc,
			AllowPrivate: *allowPrivate,
		})
		if err != nil {
			var inputErr *ociLocalInputError
			if errors.As(err, &inputErr) {
				return a.safeUsagef("%v", inputErr.err)
			}
			return a.errorExit(err, "OCI scan failed", false)
		}
		resp = report
		if correlateProvided {
			oci.CorrelateScanReport(resp, correlateTargets)
		}
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, resp); err != nil {
			return a.runtimeErr("encode output: %v", err)
		}
	} else {
		a.printOCIScanReport(resp)
	}
	return a.finishFailPolicy(ociPolicyViolation(resp, failOnSev, *failOnKEV), resp.Complete, *failOnUnknown)
}

func loadOCICorrelationTargets(path string) ([]oci.RunningContainerTarget, error) {
	data, err := readBoundedRegularFile(path, ociCLIMaxCorrelationBytes)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON document")
	}
	switch trimmed[0] {
	case '[':
		var targets []oci.RunningContainerTarget
		if err := json.Unmarshal(trimmed, &targets); err != nil {
			return nil, fmt.Errorf("decode running container targets: %w", err)
		}
		if targets == nil {
			targets = []oci.RunningContainerTarget{}
		}
		return targets, nil
	case '{':
		var snap models.Snapshot
		if err := json.Unmarshal(trimmed, &snap); err != nil {
			return nil, fmt.Errorf("decode snapshot: %w", err)
		}
		return oci.TargetsFromSnapshot(snap), nil
	default:
		return nil, errors.New("expected a JSON array of running container targets or a VulnFrog snapshot object")
	}
}

func preserveLocalOCIMetadata(resp, local *oci.ScanReport) {
	if resp == nil || local == nil {
		return
	}
	resp.FindingOrigin = local.FindingOrigin
	resp.DigestVerified = local.DigestVerified
	resp.CorrelationStatus = local.CorrelationStatus
	resp.CorrelationReason = local.CorrelationReason
	resp.CorrelatedContainers = append([]oci.ContainerCorrelation(nil), local.CorrelatedContainers...)
	resp.Limitations = append([]string(nil), local.Limitations...)
}

type ociLocalScanFlags struct {
	Platform     string
	Archive      string
	Layout       string
	ImageRef     string
	DockerConfig string
	Offline      bool
	BundlePath   string
	VEX          *oci.VEXDocument
	AllowPrivate bool
}

func (a *cliApp) scanOCILocal(ctx context.Context, g globalFlags, flags ociLocalScanFlags) (*oci.ScanReport, error) {
	cfg, err := a.resolve(g)
	if err != nil {
		return nil, &ociLocalInputError{err: err}
	}
	minTLS, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return nil, &ociLocalInputError{err: err}
	}
	opts := oci.ScanOptions{
		Platform: flags.Platform,
		Limits:   oci.DefaultExtractLimits(),
		Offline:  flags.Offline,
		VEX:      flags.VEX,
	}
	if strings.TrimSpace(flags.BundlePath) != "" {
		bundle, err := analyzer.LoadOfflineBundle(flags.BundlePath)
		if err != nil {
			return nil, &ociLocalInputError{err: fmt.Errorf("load --bundle: %w", err)}
		}
		opts.OfflineBundle = bundle
		opts.IsKEV = func(cveID string) bool {
			_, ok := bundle.LookupKEV(cveID)
			return ok
		}
		opts.EPSS = bundle.LookupEPSS
	}
	if !flags.Offline {
		opts.OSV = analyzer.NewOSVClientWithTLS("", nil, minTLS)
	}
	var authStore *oci.AuthStore
	if flags.DockerConfig != "" {
		store, err := oci.LoadDockerConfigFile(flags.DockerConfig)
		if err != nil {
			return nil, &ociLocalInputError{err: fmt.Errorf("load --docker-config: %w", err)}
		}
		authStore = store
	} else {
		store, err := oci.LoadDefaultDockerConfig()
		if err != nil {
			return nil, &ociLocalInputError{err: fmt.Errorf("load docker config: %w", err)}
		}
		authStore = store
	}
	if flags.Archive != "" {
		report, err := oci.ScanLocalArchive(ctx, flags.Archive, opts)
		if err != nil {
			return nil, &ociLocalInputError{err: err}
		}
		return &report, nil
	}
	if flags.Layout != "" {
		report, err := oci.ScanLocalLayout(ctx, flags.Layout, opts)
		if err != nil {
			return nil, &ociLocalInputError{err: err}
		}
		return &report, nil
	}
	client, err := oci.NewRegistryClient(oci.ClientOptions{
		Auth:          authStore,
		TLSMinVersion: minTLS,
		AllowPrivate:  flags.AllowPrivate,
		AllowLoopback: flags.AllowPrivate,
	})
	if err != nil {
		return nil, err
	}
	report, err := client.ScanImage(ctx, flags.ImageRef, opts)
	if err != nil {
		return nil, err
	}
	return &report, nil
}

func ociPolicyViolation(report *oci.ScanReport, failOn models.Severity, failOnKEV bool) bool {
	if report == nil {
		return false
	}
	for _, vuln := range report.Vulnerabilities {
		if severityAtLeast(vuln.Severity, failOn) {
			return true
		}
		if failOnKEV && vuln.KEV {
			return true
		}
	}
	return false
}

func (a *cliApp) printOCIScanReport(report *oci.ScanReport) {
	if report == nil {
		return
	}
	platform := "-"
	if report.Image.OS != "" || report.Image.Arch != "" {
		platform = report.Image.OS + "/" + report.Image.Arch
	}
	fmt.Fprintf(a.stdout, "Image: %s\n", sanitizeTerminal(report.Image.Reference))
	fmt.Fprintf(a.stdout, "Digest: %s\n", sanitizeTerminal(report.Image.Digest))
	fmt.Fprintf(a.stdout, "Platform: %s\n", sanitizeTerminal(platform))
	origin := report.FindingOrigin
	if origin == "" {
		origin = "-"
	}
	fmt.Fprintf(a.stdout, "Origin: %s\n", sanitizeTerminal(origin))
	fmt.Fprintf(a.stdout, "Digest Verified: %t\n", report.DigestVerified)
	correlation := report.CorrelationStatus
	if correlation == "" {
		correlation = "-"
	}
	if report.CorrelationReason != "" {
		correlation += " (" + report.CorrelationReason + ")"
	}
	fmt.Fprintf(a.stdout, "Correlation: %s\n", sanitizeTerminal(correlation))
	if report.CacheHit {
		fmt.Fprintln(a.stdout, "Cache Hit: true")
	}
	if report.AdvisoryReevaluated {
		fmt.Fprintln(a.stdout, "Advisory Reevaluated: true")
	}
	fmt.Fprintf(a.stdout, "Complete: %t\n", report.Complete)
	fmt.Fprintf(a.stdout, "Packages: %d  Removed: %d\n", report.Summary.TotalPackages, report.Summary.RemovedPackages)
	fmt.Fprintf(a.stdout, "Vulnerabilities: %d (critical=%d high=%d medium=%d low=%d kev=%d vex_suppressed=%d)\n",
		report.Summary.TotalVulns, report.Summary.Critical, report.Summary.High,
		report.Summary.Medium, report.Summary.Low, report.Summary.KEVCount, report.Summary.VEXSuppressed)
	if len(report.Vulnerabilities) > 0 {
		rows := make([][]string, 0, len(report.Vulnerabilities))
		for _, vuln := range report.Vulnerabilities {
			kev := "no"
			if vuln.KEV {
				kev = "yes"
			}
			epss := "-"
			if vuln.EPSSScore > 0 {
				epss = fmt.Sprintf("%.4f", vuln.EPSSScore)
			}
			rows = append(rows, []string{
				vuln.VulnID,
				string(vuln.Severity),
				vuln.Package + "@" + vuln.Version,
				strings.Join(vuln.CVEIDs, ","),
				kev,
				epss,
				strconv.Itoa(vuln.LayerIndex),
			})
		}
		writeTable(a.stdout, []string{"VULN", "SEVERITY", "PACKAGE", "CVE", "KEV", "EPSS", "LAYER"}, rows)
	}
	if len(report.VEXSuppressed) > 0 {
		fmt.Fprintf(a.stdout, "VEX suppressions: %d\n", len(report.VEXSuppressed))
		rows := make([][]string, 0, len(report.VEXSuppressed))
		for _, suppression := range report.VEXSuppressed {
			rows = append(rows, []string{
				suppression.VulnID,
				suppression.Package + "@" + suppression.Version,
				suppression.Status,
				suppression.Justification,
			})
		}
		writeTable(a.stdout, []string{"VULN", "PACKAGE", "STATUS", "JUSTIFICATION"}, rows)
	}
	if len(report.CorrelatedContainers) > 0 {
		rows := make([][]string, 0, len(report.CorrelatedContainers))
		for _, c := range report.CorrelatedContainers {
			rows = append(rows, []string{
				c.HostID,
				c.Hostname,
				c.ContainerID,
				c.ContainerName,
				c.Image,
				c.ImageDigest,
				c.Platform,
				c.PlatformSource,
				c.MatchedDigest,
			})
		}
		writeTable(a.stdout, []string{"HOST ID", "HOSTNAME", "CONTAINER ID", "CONTAINER NAME", "IMAGE", "IMAGE DIGEST", "PLATFORM", "PLATFORM SOURCE", "MATCHED DIGEST"}, rows)
	}
	for _, limitation := range report.Limitations {
		fmt.Fprintf(a.stdout, "LIMITATION: %s\n", sanitizeTerminal(limitation))
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(a.stdout, "WARNING: %s\n", sanitizeTerminal(warning))
	}
}
