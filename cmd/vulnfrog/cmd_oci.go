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

const ociCLIMaxVEXBytes = int64(4 << 20)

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
	if archivePath != "" && layoutPath != "" {
		return a.safeUsagef("--archive and --layout cannot be used together")
	}
	if imageRef != "" && (archivePath != "" || layoutPath != "") {
		return a.safeUsagef("image reference cannot be combined with --archive or --layout")
	}
	if imageRef == "" && archivePath == "" && layoutPath == "" {
		return a.safeUsagef("provide an image reference, --archive, or --layout")
	}
	platformVal := strings.TrimSpace(*platform)
	if platformVal != "" && !validOCIPlatform(platformVal) {
		return a.safeUsagef("invalid --platform %q (use os/arch or os/arch/variant)", *platform)
	}
	if imageRef != "" {
		if _, err := oci.ParseReference(imageRef); err != nil {
			return a.safeUsagef("invalid image reference: %v", err)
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
		if archivePath != "" || layoutPath != "" {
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
			}
		} else {
			req.Platform = platformVal
			req.ImageRef = imageRef
			resp, err = c.ScanOCI(ctx, req)
			if err != nil {
				return a.errorExit(err, "OCI scan failed", false)
			}
			if resp == nil {
				return a.runtimeErr("OCI scan returned an empty response")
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
	for _, warning := range report.Warnings {
		fmt.Fprintf(a.stdout, "WARNING: %s\n", sanitizeTerminal(warning))
	}
}
