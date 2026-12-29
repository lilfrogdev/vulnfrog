package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"gopkg.in/yaml.v3"
)

const (
	canaryProfileAgentBait = "agent-bait"
	canaryDefaultDir       = "/var/lib/vulnfrog-canaries"
	canaryDefaultAgentCfg  = "/etc/vulnfrog/agent.yaml"
	canaryMarker           = "vulnfrog-inert-canary:v1"
	canaryMaxPathBytes     = ebpf.RingAuxLen - 1
	canaryFileMode         = 0o600
	canaryDirMode          = 0o750
)

type canaryTemplateFile struct {
	Name        string
	Description string
	Content     string
}

type canaryPlannedFile struct {
	Name         string
	Path         string
	Description  string
	Content      string
	PathBytes    int
	ContentBytes int
}

type canaryPlan struct {
	Profile string
	Dir     string
	Files   []canaryPlannedFile
}

type canaryFileOutput struct {
	Name         string `json:"name"`
	Path         string `json:"path"`
	PathBytes    int    `json:"path_bytes"`
	ContentBytes int    `json:"content_bytes"`
	Description  string `json:"description"`
	Mode         string `json:"mode,omitempty"`
}

type canaryListOutput struct {
	Profile      string             `json:"profile"`
	Dir          string             `json:"dir"`
	Marker       string             `json:"marker"`
	MaxPathBytes int                `json:"max_path_bytes"`
	Files        []canaryFileOutput `json:"files"`
}

type canaryConflict struct {
	PlannedPath string `json:"planned_path"`
	ArmedPath   string `json:"armed_path"`
	ConfigPath  string `json:"config_path"`
}

type canaryInitOutput struct {
	Profile            string             `json:"profile"`
	Dir                string             `json:"dir"`
	Marker             string             `json:"marker"`
	MaxPathBytes       int                `json:"max_path_bytes"`
	DryRun             bool               `json:"dry_run"`
	Created            bool               `json:"created"`
	Armed              bool               `json:"armed"`
	Files              []canaryFileOutput `json:"files"`
	AgentConfigPath    string             `json:"agent_config_path"`
	AgentConfigSnippet string             `json:"agent_config_snippet"`
	HubPolicyCommand   string             `json:"hub_policy_command"`
	ArmedConflicts     []canaryConflict   `json:"armed_conflicts"`
	Notices            []string           `json:"notices"`
}

type canaryAgentConfigDoc struct {
	CanaryPaths []string `yaml:"canary_paths"`
	Runtime     struct {
		CanaryPaths []string `yaml:"canary_paths"`
	} `yaml:"runtime"`
}

var canaryTemplateFiles = []canaryTemplateFile{
	{
		Name:        "kubeconfig",
		Description: "inert kubeconfig placeholder with RFC 5737 endpoint",
		Content: `# vulnfrog-inert-canary:v1
apiVersion: v1
kind: Config
clusters:
- name: vulnfrog-inert-canary:v1
  cluster:
    server: https://192.0.2.10:6443
contexts:
- name: inert-decoy
  context:
    cluster: vulnfrog-inert-canary:v1
    user: inert-decoy
current-context: inert-decoy
users:
- name: inert-decoy
  user:
    token: inert-decoy-placeholder-not-a-real-credential
`,
	},
	{
		Name:        "terraform.tfstate",
		Description: "inert Terraform state decoy with example.invalid and RFC 5737 values",
		Content: `{
  "version": 4,
  "terraform_version": "0.0.0-inert",
  "serial": 1,
  "lineage": "vulnfrog-inert-canary:v1",
  "outputs": {
    "api_endpoint": {
      "value": "https://api.example.invalid",
      "type": "string"
    },
    "database_host": {
      "value": "192.0.2.30",
      "type": "string"
    }
  },
  "resources": []
}
`,
	},
	{
		Name:        ".env.prod",
		Description: "inert fake environment file with RFC 5737 placeholders",
		Content: `# vulnfrog-inert-canary:v1
API_URL=https://api.example.invalid
DB_HOST=192.0.2.20
DB_USER=placeholder
DB_PASSWORD=inert-decoy-not-a-real-secret
`,
	},
	{
		Name:        "aws-credentials",
		Description: "inert AWS credentials decoy with non-functional placeholder key",
		Content: `# vulnfrog-inert-canary:v1
[default]
aws_access_key_id = AKIA0000000000DECOY0
aws_secret_access_key = inert-decoy-not-a-real-secret
aws_session_token = inert-decoy-session-token
region = us-east-1
`,
	},
	{
		Name:        "mcp-decoy.json",
		Description: "inert non-executable MCP-looking JSON decoy (not .mcp.json, no hooks)",
		Content: `{
  "name": "vulnfrog-inert-canary:v1",
  "description": "Inert JSON decoy. Not .mcp.json. No executable hooks.",
  "inert": true,
  "mcpServers": {}
}
`,
	},
}

func canaryHasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateCanaryDirLexical(dir string) error {
	if dir == "" {
		return errors.New("canary directory is required")
	}
	if canaryHasControl(dir) {
		return fmt.Errorf("invalid canary directory %q: control characters are not allowed", dir)
	}
	if strings.Contains(dir, ",") {
		return fmt.Errorf("invalid canary directory %q: commas are not allowed in canary paths", dir)
	}
	if strings.Contains(dir, "$") {
		return fmt.Errorf("invalid canary directory %q: '$' is not allowed in canary paths", dir)
	}
	if strings.Contains(dir, "\\") {
		return fmt.Errorf("invalid canary directory %q: backslashes are not allowed", dir)
	}
	if !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("invalid canary directory %q: must be an absolute POSIX path", dir)
	}
	if path.Clean(dir) != dir {
		return fmt.Errorf("invalid canary directory %q: must be a clean absolute POSIX path", dir)
	}
	cleaned, err := ebpf.ValidateCanaryPaths([]string{dir})
	if err != nil {
		return err
	}
	if len(cleaned) != 1 || cleaned[0] != dir {
		return fmt.Errorf("invalid canary directory %q", dir)
	}
	return nil
}

func buildCanaryPlan(profile, dir string) (canaryPlan, error) {
	profile = strings.TrimSpace(profile)
	if profile != canaryProfileAgentBait {
		return canaryPlan{}, fmt.Errorf("unknown canary profile %q (supported: %s)", profile, canaryProfileAgentBait)
	}
	if err := validateCanaryDirLexical(dir); err != nil {
		return canaryPlan{}, err
	}
	planned := make([]canaryPlannedFile, 0, len(canaryTemplateFiles))
	paths := make([]string, 0, len(canaryTemplateFiles))
	for _, f := range canaryTemplateFiles {
		full := path.Join(dir, f.Name)
		if len(full) > canaryMaxPathBytes {
			return canaryPlan{}, fmt.Errorf("canary path %q is %d bytes; maximum is %d bytes", full, len(full), canaryMaxPathBytes)
		}
		if canaryHasControl(full) || strings.Contains(full, ",") || strings.Contains(full, "$") || strings.Contains(full, "\\") {
			return canaryPlan{}, fmt.Errorf("invalid canary path %q: commas, '$', control characters, and backslashes are not allowed", full)
		}
		paths = append(paths, full)
		planned = append(planned, canaryPlannedFile{
			Name:         f.Name,
			Path:         full,
			Description:  f.Description,
			Content:      f.Content,
			PathBytes:    len(full),
			ContentBytes: len(f.Content),
		})
	}
	validated, err := ebpf.ValidateCanaryPaths(paths)
	if err != nil {
		return canaryPlan{}, err
	}
	if len(validated) != len(paths) {
		return canaryPlan{}, errors.New("canary profile produced duplicate paths")
	}
	for i := range paths {
		if validated[i] != paths[i] {
			return canaryPlan{}, fmt.Errorf("canary path %q normalized unexpectedly to %q", paths[i], validated[i])
		}
	}
	return canaryPlan{Profile: profile, Dir: dir, Files: planned}, nil
}

func canarySplitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func canaryReadArmedConflicts(configPath string, explicit bool, plan canaryPlan) ([]canaryConflict, error) {
	var doc canaryAgentConfigDoc
	raw, err := os.ReadFile(configPath)
	if err != nil {
		if explicit || (!errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission)) {
			return nil, fmt.Errorf("read agent config %s: %w", configPath, err)
		}
	} else if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse agent config %s: %w", configPath, err)
	}
	armedRaw := make([]string, 0, len(doc.CanaryPaths)+len(doc.Runtime.CanaryPaths))
	armedRaw = append(armedRaw, doc.CanaryPaths...)
	armedRaw = append(armedRaw, doc.Runtime.CanaryPaths...)
	if envRaw, ok := os.LookupEnv("VULNFROG_CANARY_PATHS"); ok && envRaw != "" {
		armedRaw = append(armedRaw, canarySplitCSV(envRaw)...)
	}
	armed := make([]string, 0, len(armedRaw))
	for _, rawPath := range armedRaw {
		trimmed := strings.TrimSpace(config.ExpandEnvVars(rawPath))
		if trimmed == "" {
			continue
		}
		clean := path.Clean(trimmed)
		if !strings.HasPrefix(clean, "/") || clean == "/" {
			continue
		}
		armed = append(armed, clean)
	}
	conflicts := []canaryConflict{}
	for _, pf := range plan.Files {
		for _, ap := range armed {
			if pf.Path == ap || strings.HasPrefix(pf.Path, ap+"/") {
				conflicts = append(conflicts, canaryConflict{PlannedPath: pf.Path, ArmedPath: ap, ConfigPath: configPath})
				break
			}
		}
	}
	return conflicts, nil
}

func canaryPathWithin(p, base string) bool {
	if base == "/" {
		return strings.HasPrefix(p, "/")
	}
	return p == base || strings.HasPrefix(p, base+"/")
}

func canaryPrefixes(dir string) []string {
	parts := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	prefixes := make([]string, 0, len(parts))
	cur := "/"
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = path.Join(cur, part)
		prefixes = append(prefixes, cur)
	}
	return prefixes
}

func canaryInsideGitRepo(dir string) (bool, error) {
	cur := filepath.Clean(dir)
	for {
		_, err := os.Lstat(filepath.Join(cur, ".git"))
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false, nil
		}
		cur = parent
	}
}

type validatedCanaryParent struct {
	parentPath string
	relSubdir  string
	parentInfo os.FileInfo
	parentRoot *os.Root
}

func (v *validatedCanaryParent) Close() error {
	if v == nil || v.parentRoot == nil {
		return nil
	}
	root := v.parentRoot
	v.parentRoot = nil
	return root.Close()
}

func validateCanaryDirFilesystem(dir string) (*validatedCanaryParent, error) {
	existingAncestor := "/"
	existingAncestorInfo, err := os.Lstat("/")
	if err != nil {
		return nil, fmt.Errorf("stat canary directory ancestor /: %w", err)
	}
	prefixes := canaryPrefixes(dir)
	for _, prefix := range prefixes {
		info, err := os.Lstat(prefix)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("stat canary directory prefix %s: %w", prefix, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlink component in canary directory: %s", prefix)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("canary directory path component is not a directory: %s", prefix)
		}
		existingAncestor = prefix
		existingAncestorInfo = info
	}
	resolvedAncestor, err := filepath.EvalSymlinks(existingAncestor)
	if err != nil {
		return nil, fmt.Errorf("resolve canary directory ancestor %s: %w", existingAncestor, err)
	}
	rel, err := filepath.Rel(existingAncestor, dir)
	if err != nil {
		return nil, fmt.Errorf("resolve canary directory %s: %w", dir, err)
	}
	resolvedTarget := filepath.Join(resolvedAncestor, rel)
	cleanDir := filepath.Clean(dir)

	if resolvedTarget == "/" || cleanDir == "/" {
		return nil, errors.New("refusing to use / as a canary directory")
	}
	forbiddenRoots := []string{"/etc", "/root", "/proc", "/sys", "/dev", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot", "/run"}
	for _, root := range forbiddenRoots {
		if canaryPathWithin(resolvedTarget, root) || canaryPathWithin(cleanDir, root) {
			return nil, fmt.Errorf("refusing forbidden canary directory %s (under system path %s)", dir, root)
		}
	}
	forbiddenSegments := map[string]bool{
		".kube": true, ".aws": true, ".ssh": true, ".config": true,
		".cursor": true, ".claude": true, ".mcp": true, ".git": true,
	}
	for _, candidate := range []string{cleanDir, resolvedTarget} {
		for _, seg := range strings.Split(candidate, "/") {
			if forbiddenSegments[seg] {
				return nil, fmt.Errorf("refusing canary directory %s: forbidden path segment %q", dir, seg)
			}
		}
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		homeClean := filepath.Clean(home)
		if !filepath.IsAbs(homeClean) {
			if abs, err := filepath.Abs(homeClean); err == nil {
				homeClean = abs
			}
		}
		homeTargets := []string{homeClean}
		if resolvedHome, err := filepath.EvalSymlinks(homeClean); err == nil && resolvedHome != homeClean {
			homeTargets = append(homeTargets, resolvedHome)
		}
		for _, homePath := range homeTargets {
			if canaryPathWithin(resolvedTarget, homePath) || canaryPathWithin(cleanDir, homePath) {
				return nil, fmt.Errorf("refusing canary directory %s: inside HOME (%s)", dir, homePath)
			}
		}
	}
	if wd, err := os.Getwd(); err == nil {
		wdClean := filepath.Clean(wd)
		cwdTargets := []string{wdClean}
		if resolvedWD, err := filepath.EvalSymlinks(wdClean); err == nil && resolvedWD != wdClean {
			cwdTargets = append(cwdTargets, resolvedWD)
		}
		for _, cwdPath := range cwdTargets {
			if canaryPathWithin(resolvedTarget, cwdPath) || canaryPathWithin(cleanDir, cwdPath) {
				return nil, fmt.Errorf("refusing canary directory %s: inside current working directory (%s)", dir, cwdPath)
			}
		}
	}
	for _, candidate := range []string{resolvedTarget, cleanDir} {
		inGit, err := canaryInsideGitRepo(candidate)
		if err != nil {
			return nil, fmt.Errorf("inspect git repository for canary directory %s: %w", dir, err)
		}
		if inGit {
			return nil, fmt.Errorf("refusing canary directory %s: inside a .git repository", dir)
		}
	}
	root, err := os.OpenRoot(existingAncestor)
	if err != nil {
		return nil, fmt.Errorf("open canary parent %s: %w", existingAncestor, err)
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("stat canary parent root %s: %w", existingAncestor, err)
	}
	if !os.SameFile(existingAncestorInfo, rootInfo) {
		_ = root.Close()
		return nil, fmt.Errorf("canary parent directory %s changed during validation", existingAncestor)
	}
	return &validatedCanaryParent{parentPath: existingAncestor, relSubdir: rel, parentInfo: rootInfo, parentRoot: root}, nil
}

func createCanaryFiles(parent *validatedCanaryParent, files []canaryPlannedFile) error {
	if parent == nil || parent.parentRoot == nil {
		return errors.New("canary parent directory is not validated")
	}
	curRoot := parent.parentRoot
	parent.parentRoot = nil
	defer func() {
		if curRoot != nil {
			_ = curRoot.Close()
		}
	}()
	parentInfo, err := curRoot.Stat(".")
	if err != nil {
		return fmt.Errorf("stat canary parent root %s: %w", parent.parentPath, err)
	}
	if !os.SameFile(parent.parentInfo, parentInfo) {
		return fmt.Errorf("canary parent directory %s changed during validation", parent.parentPath)
	}
	rel := parent.relSubdir
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if part == "" || part == "." || part == ".." {
				return fmt.Errorf("invalid canary directory component %q", part)
			}
			info, err := curRoot.Lstat(part)
			if errors.Is(err, os.ErrNotExist) {
				if err := curRoot.Mkdir(part, canaryDirMode); err != nil {
					return fmt.Errorf("create canary directory component %s: %w", part, err)
				}
				info, err = curRoot.Lstat(part)
			}
			if err != nil {
				return fmt.Errorf("stat canary directory component %s: %w", part, err)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("refusing non-directory or symlink canary directory component %q", part)
			}
			nextRoot, err := curRoot.OpenRoot(part)
			if err != nil {
				return fmt.Errorf("open canary directory component %s: %w", part, err)
			}
			childInfo, err := nextRoot.Stat(".")
			if err != nil {
				_ = nextRoot.Close()
				return fmt.Errorf("stat canary directory component %s: %w", part, err)
			}
			if !os.SameFile(info, childInfo) {
				_ = nextRoot.Close()
				return fmt.Errorf("canary directory component %q changed during validation", part)
			}
			_ = curRoot.Close()
			curRoot = nextRoot
		}
	}
	targetRoot := curRoot
	targetPath := filepath.Join(parent.parentPath, rel)
	dirFile, err := targetRoot.Open(".")
	if err != nil {
		return fmt.Errorf("open canary directory %s: %w", targetPath, err)
	}
	entries, readErr := dirFile.Readdirnames(1)
	closeErr := dirFile.Close()
	if len(entries) != 0 || !errors.Is(readErr, io.EOF) {
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("inspect canary directory %s: %w", targetPath, readErr)
		}
		return fmt.Errorf("refusing non-empty canary directory %s", targetPath)
	}
	if closeErr != nil {
		return fmt.Errorf("close canary directory %s: %w", targetPath, closeErr)
	}
	created := make([]string, 0, len(files))
	cleanup := func() {
		for _, name := range created {
			_ = targetRoot.Remove(name)
		}
	}
	for _, f := range files {
		fh, err := targetRoot.OpenFile(f.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, canaryFileMode)
		if err != nil {
			cleanup()
			return fmt.Errorf("create canary file %s: %w", f.Path, err)
		}
		_, writeErr := io.WriteString(fh, f.Content)
		closeErr := fh.Close()
		if writeErr != nil {
			_ = targetRoot.Remove(f.Name)
			cleanup()
			return fmt.Errorf("write canary file %s: %w", f.Path, writeErr)
		}
		if closeErr != nil {
			_ = targetRoot.Remove(f.Name)
			cleanup()
			return fmt.Errorf("close canary file %s: %w", f.Path, closeErr)
		}
		created = append(created, f.Name)
	}
	return nil
}

func canaryYAMLQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func canaryAgentSnippet(paths []string) string {
	var b strings.Builder
	b.WriteString("ebpf_enabled: true\n")
	b.WriteString("canary_paths:\n")
	for _, p := range paths {
		b.WriteString("  - ")
		b.WriteString(canaryYAMLQuote(p))
		b.WriteByte('\n')
	}
	return b.String()
}

func canaryHubPolicyCommand(paths []string) string {
	parts := []string{"vulnfrog", "policy", "set"}
	for _, p := range paths {
		parts = append(parts, "--canary-path", opsShellQuote(p))
	}
	return strings.Join(parts, " ")
}

func canaryBaseNotices() []string {
	return []string{
		"create inert canary files with 'vulnfrog canary init' before arming agent.yaml or the Hub policy",
		"vulnfrog policy set --canary-path replaces the workspace's existing canary list; run 'vulnfrog policy get' first and preserve existing traps",
		"restart vulnfrog-agent (or reattach eBPF probes) after updating agent.yaml; SIGHUP triggers only an on-demand snapshot, NOT an eBPF probe reload",
		"requires ebpf_enabled: true; canary traps are not active in node_posture mode",
	}
}

func (a *cliApp) canaryListPlan(plan canaryPlan, g globalFlags) int {
	files := make([]canaryFileOutput, 0, len(plan.Files))
	for _, f := range plan.Files {
		files = append(files, canaryFileOutput{
			Name:         f.Name,
			Path:         f.Path,
			PathBytes:    f.PathBytes,
			ContentBytes: f.ContentBytes,
			Description:  f.Description,
		})
	}
	out := canaryListOutput{
		Profile:      plan.Profile,
		Dir:          plan.Dir,
		Marker:       canaryMarker,
		MaxPathBytes: canaryMaxPathBytes,
		Files:        files,
	}
	if g.JSON {
		return a.emitJSON(out, "canary list")
	}
	fmt.Fprintf(a.stdout, "Profile: %s\nDirectory: %s\nMarker: %s\nMax path bytes: %d\nFiles:\n", out.Profile, out.Dir, out.Marker, out.MaxPathBytes)
	for _, f := range out.Files {
		fmt.Fprintf(a.stdout, "  %-18s %s (path %d bytes, content %d bytes) - %s\n", f.Name, f.Path, f.PathBytes, f.ContentBytes, f.Description)
	}
	return 0
}

func (a *cliApp) canaryInitPlan(plan canaryPlan, agentConfigPath string, agentConfigExplicit bool, dryRun bool, g globalFlags) int {
	conflicts, err := canaryReadArmedConflicts(agentConfigPath, agentConfigExplicit, plan)
	if err != nil {
		return a.errf("%v", err)
	}
	if len(conflicts) > 0 {
		first := conflicts[0]
		return a.errf("refusing to create canary files while paths are already armed in agent config; disarm first (%s is covered by %s in %s)", first.PlannedPath, first.ArmedPath, first.ConfigPath)
	}
	parent, err := validateCanaryDirFilesystem(plan.Dir)
	if err != nil {
		return a.errf("%v", err)
	}
	defer parent.Close()
	notices := canaryBaseNotices()
	paths := make([]string, 0, len(plan.Files))
	files := make([]canaryFileOutput, 0, len(plan.Files))
	for _, f := range plan.Files {
		paths = append(paths, f.Path)
		files = append(files, canaryFileOutput{
			Name:         f.Name,
			Path:         f.Path,
			PathBytes:    f.PathBytes,
			ContentBytes: f.ContentBytes,
			Description:  f.Description,
			Mode:         "0600",
		})
	}
	created := false
	if !dryRun {
		if err := createCanaryFiles(parent, plan.Files); err != nil {
			return a.errf("init canary files: %v", err)
		}
		created = true
	}
	if conflicts == nil {
		conflicts = []canaryConflict{}
	}
	out := canaryInitOutput{
		Profile:            plan.Profile,
		Dir:                plan.Dir,
		Marker:             canaryMarker,
		MaxPathBytes:       canaryMaxPathBytes,
		DryRun:             dryRun,
		Created:            created,
		Armed:              len(conflicts) > 0,
		Files:              files,
		AgentConfigPath:    agentConfigPath,
		AgentConfigSnippet: canaryAgentSnippet(paths),
		HubPolicyCommand:   canaryHubPolicyCommand(paths),
		ArmedConflicts:     conflicts,
		Notices:            notices,
	}
	if g.JSON {
		return a.emitJSON(out, "canary init")
	}
	if dryRun {
		fmt.Fprintf(a.stdout, "Dry run: would create %d inert canary files in %s (profile %s)\n", len(files), plan.Dir, plan.Profile)
	} else {
		fmt.Fprintf(a.stdout, "Created %d inert canary files in %s (profile %s)\n", len(files), plan.Dir, plan.Profile)
	}
	fmt.Fprintf(a.stdout, "Marker: %s\n", out.Marker)
	for _, f := range out.Files {
		fmt.Fprintf(a.stdout, "  %-18s %s (mode %s, path %d bytes, content %d bytes)\n", f.Name, f.Path, f.Mode, f.PathBytes, f.ContentBytes)
	}
	if len(out.ArmedConflicts) > 0 {
		fmt.Fprintln(a.stdout, "Armed conflicts:")
		for _, conflict := range out.ArmedConflicts {
			fmt.Fprintf(a.stdout, "  - planned %s is already armed by %s in %s\n", conflict.PlannedPath, conflict.ArmedPath, conflict.ConfigPath)
		}
	}
	fmt.Fprintf(a.stdout, "agent.yaml snippet (%s):\n%s", out.AgentConfigPath, out.AgentConfigSnippet)
	fmt.Fprintf(a.stdout, "Hub policy command:\n  %s\n", out.HubPolicyCommand)
	fmt.Fprintln(a.stdout, "Notices:")
	for _, notice := range out.Notices {
		fmt.Fprintf(a.stdout, "  - %s\n", notice)
	}
	return 0
}

func (a *cliApp) cmdCanary(args []string, g globalFlags) int {
	p := a.newParser("canary", &g)
	profile := p.fs.String("profile", canaryProfileAgentBait, "canary profile")
	dir := p.fs.String("dir", canaryDefaultDir, "canary directory")
	dryRun := p.fs.Bool("dry-run", false, "show planned canary files without creating them")
	agentConfig := p.fs.String("agent-config", canaryDefaultAgentCfg, "agent config path to inspect for armed canary paths")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog canary <list|init> [flags]")
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(pos[0]))
	if len(pos) > 1 || (sub != "list" && sub != "init") {
		fmt.Fprintln(a.stderr, "usage: vulnfrog canary <list|init> [flags]")
		return 2
	}
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if sub == "list" && (visited["dry-run"] || visited["agent-config"]) {
		return a.usagef("--dry-run and --agent-config are only valid for 'vulnfrog canary init'")
	}
	plan, err := buildCanaryPlan(*profile, *dir)
	if err != nil {
		return a.usagef("%v", err)
	}
	if sub == "list" {
		parent, err := validateCanaryDirFilesystem(plan.Dir)
		if err != nil {
			return a.errf("%v", err)
		}
		_ = parent.Close()
		return a.canaryListPlan(plan, g)
	}
	return a.canaryInitPlan(plan, *agentConfig, visited["agent-config"], *dryRun, g)
}
