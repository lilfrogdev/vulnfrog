//go:build ignore

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type config struct {
	pkgs     string
	workers  int
	diffBase string
	minKill  float64
	timeout  time.Duration
	list     bool
	dryRun   bool
	verbose  bool
}

type pkgInfo struct {
	Arg        string
	Dir        string
	ImportPath string
	Name       string
	Files      []string
}

type lineRange struct {
	Start int
	End   int
}

type mutant struct {
	ID          int
	Pkg         pkgInfo
	File        string
	RelFile     string
	Line        int
	EndLine     int
	Operator    string
	Desc        string
	Start       int
	End         int
	Replacement string
}

type result struct {
	Mutant mutant
	Status string
	Detail string
}

const (
	statusKilled   = "KILLED"
	statusSurvived = "SURVIVED"
	statusError    = "ERROR"
)

var errNames = map[string]bool{
	"ErrForbidden":       true,
	"ErrUnauthorized":    true,
	"ErrInvalidToken":    true,
	"ErrEvidenceExpired": true,
}

var authRunMap = map[string]string{
	"oidc.go":            "TestOIDC",
	"projection.go":      "TestProjection",
	"auth.go":            "Test(Principal|Wakeup|Scope|Permission|Role|Auth)",
	"crypto_validate.go": "Test.*Key|Test.*Crypto|Test.*Validate",
	"local.go":           "Test(SetupAdmin|Login|Session|EmptySecret|GenerateToken|APIKey|AgentToken|Authenticate|Password|Principal|SignedValues|ValidateCaseToken|CanonicalMCPEndpoint|MintCaseWakeup|MintWakeup|WakeupToken|ApplyWakeup|CanceledContext|SaturatedArgon|SealValue|VerifyPassword|ResolvePrincipal|VerifyAPIKey|CreateSessionToken|RevokeSessionToken|LegacySessionToken|ChangeUserPassword|HKDFStage1)",
}

func main() {
	os.Exit(runMain())
}

func runMain() int {
	var cfg config
	flag.StringVar(&cfg.pkgs, "pkg", "./internal/govhash,./internal/proof", "comma-separated Go package paths")
	flag.IntVar(&cfg.workers, "workers", 4, "parallel mutant workers")
	flag.StringVar(&cfg.diffBase, "diff-base", "", "optional git ref to restrict mutations to diff hunks")
	flag.Float64Var(&cfg.minKill, "min-kill", 0.85, "minimum kill ratio required to pass")
	flag.DurationVar(&cfg.timeout, "timeout", 60*time.Second, "timeout per mutant go test")
	flag.BoolVar(&cfg.list, "list", false, "enumerate mutants without running tests")
	flag.BoolVar(&cfg.dryRun, "dry-run", false, "enumerate mutants without running tests")
	flag.BoolVar(&cfg.verbose, "v", false, "verbose output")
	flag.Parse()

	if cfg.timeout <= 0 {
		fmt.Fprintln(os.Stderr, "vfmutate: -timeout must be greater than 0")
		return 1
	}
	if math.IsNaN(cfg.minKill) || math.IsInf(cfg.minKill, 0) || cfg.minKill < 0 || cfg.minKill > 1 {
		fmt.Fprintln(os.Stderr, "vfmutate: -min-kill must be between 0 and 1")
		return 1
	}
	if strings.HasPrefix(cfg.diffBase, "-") {
		fmt.Fprintln(os.Stderr, "vfmutate: -diff-base must not start with '-'")
		return 1
	}
	if cfg.workers < 1 {
		cfg.workers = 1
	}
	workDir, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "vfmutate: getwd: %v\n", err)
		return 1
	}
	env := buildEnv()
	pkgArgs := splitPackages(cfg.pkgs)
	if len(pkgArgs) == 0 {
		fmt.Fprintln(os.Stderr, "vfmutate: no packages provided")
		return 1
	}
	pkgs, err := listPackages(workDir, env, pkgArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vfmutate: go list: %v\n", err)
		return 1
	}

	var hunks map[string][]lineRange
	filterDiff := cfg.diffBase != ""
	repoRoot := workDir
	if filterDiff {
		repoRoot, err = gitTopLevel(workDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "vfmutate: git root: %v\n", err)
			return 1
		}
		dirs := make([]string, 0, len(pkgs))
		seen := map[string]bool{}
		for _, p := range pkgs {
			rel, relErr := filepath.Rel(repoRoot, p.Dir)
			if relErr != nil {
				fmt.Fprintf(os.Stderr, "vfmutate: package path: %v\n", relErr)
				return 1
			}
			rel = filepath.ToSlash(rel)
			if !seen[rel] {
				seen[rel] = true
				dirs = append(dirs, rel)
			}
		}
		hunks, err = gitDiffHunks(repoRoot, cfg.diffBase, dirs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "vfmutate: git diff: %v\n", err)
			return 1
		}
	}

	var mutants []mutant
	ignored := 0
	filtered := 0
	sourceCache := map[string][]byte{}
	for _, p := range pkgs {
		found, ign, skip, sources, err := discoverPackage(p, workDir, repoRoot, filterDiff, hunks)
		if err != nil {
			fmt.Fprintf(os.Stderr, "vfmutate: discover %s: %v\n", p.Arg, err)
			return 1
		}
		mutants = append(mutants, found...)
		ignored += ign
		filtered += skip
		for k, v := range sources {
			sourceCache[k] = v
		}
	}
	sort.SliceStable(mutants, func(i, j int) bool {
		if mutants[i].RelFile != mutants[j].RelFile {
			return mutants[i].RelFile < mutants[j].RelFile
		}
		if mutants[i].Line != mutants[j].Line {
			return mutants[i].Line < mutants[j].Line
		}
		if mutants[i].Start != mutants[j].Start {
			return mutants[i].Start < mutants[j].Start
		}
		if mutants[i].Operator != mutants[j].Operator {
			return mutants[i].Operator < mutants[j].Operator
		}
		return mutants[i].Desc < mutants[j].Desc
	})
	mutants = dedupeMutants(mutants)
	for i := range mutants {
		mutants[i].ID = i + 1
	}
	if cfg.verbose {
		for _, p := range pkgs {
			fmt.Printf("# package %s (%s)\n", p.Arg, p.ImportPath)
			if isAuthPackage(p) {
				for _, base := range sortedAuthKeys() {
					fmt.Printf("# run-map %s: %s\n", base, authRunMap[base])
				}
			}
		}
	}

	listMode := cfg.list || cfg.dryRun
	if listMode {
		for _, m := range mutants {
			fmt.Printf("%s:%d [%s] %s\n", m.RelFile, m.Line, m.Operator, m.Desc)
		}
		fmt.Printf("Total mutants: %d\n", len(mutants))
		fmt.Printf("Skipped/ignored: %d (ignored=%d filtered=%d)\n", ignored+filtered, ignored, filtered)
		return 0
	}

	total := len(mutants)
	if total == 0 {
		if filterDiff {
			fmt.Println("No mutants generated in diff-base mode.")
		} else {
			fmt.Println("No mutants generated.")
		}
		fmt.Printf("Total mutants: 0\nSkipped/ignored: %d (ignored=%d filtered=%d)\n", ignored+filtered, ignored, filtered)
		return 0
	}

	tempRoot, err := os.MkdirTemp("", "vfmutate-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "vfmutate: temp dir: %v\n", err)
		return 1
	}
	cleanupOnce := sync.Once{}
	cleanup := func() {
		cleanupOnce.Do(func() {
			_ = os.RemoveAll(tempRoot)
		})
	}
	defer cleanup()
	runCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Verify unmutated package tests pass before attributing failures to mutants.
	seenBaseline := map[string]bool{}
	for _, m := range mutants {
		key := m.Pkg.ImportPath
		if key == "" {
			key = m.Pkg.Arg
		}
		if seenBaseline[key] {
			continue
		}
		seenBaseline[key] = true
		baseRes := runOneOverlay(runCtx, mutant{Pkg: m.Pkg}, "", workDir, env, cfg.timeout, "")
		if runCtx.Err() != nil {
			fmt.Fprintln(os.Stderr, "vfmutate: cancelled")
			return 1
		}
		if baseRes.Status != statusSurvived {
			detail := baseRes.Detail
			if detail == "" {
				detail = baseRes.Status
			}
			fmt.Fprintf(os.Stderr, "vfmutate: baseline test failed for %s (%s)\n", m.Pkg.Arg, detail)
			return 1
		}
	}

	results := make([]result, total)
	jobs := make(chan int)
	workerCount := cfg.workers
	if workerCount > total {
		workerCount = total
	}
	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if runCtx.Err() != nil {
					return
				}
				m := mutants[idx]
				res := executeMutant(runCtx, m, sourceCache[m.File], tempRoot, workDir, env, cfg.timeout)
				results[idx] = res
				if cfg.verbose && res.Status == statusKilled {
					fmt.Printf("%s %s:%d [%s] %s\n", res.Status, m.RelFile, m.Line, m.Operator, m.Desc)
				}
			}
		}()
	}
dispatch:
	for i := range mutants {
		select {
		case jobs <- i:
		case <-runCtx.Done():
			break dispatch
		}
	}
	close(jobs)
	wg.Wait()
	if runCtx.Err() != nil {
		fmt.Fprintln(os.Stderr, "vfmutate: cancelled")
		return 1
	}

	killed := 0
	survived := 0
	buildErrors := 0
	for _, r := range results {
		switch r.Status {
		case statusKilled:
			killed++
		case statusSurvived:
			survived++
		default:
			buildErrors++
		}
	}
	for _, r := range results {
		if r.Status == statusSurvived {
			fmt.Printf("SURVIVED %s:%d [%s] %s\n", r.Mutant.RelFile, r.Mutant.Line, r.Mutant.Operator, r.Mutant.Desc)
		}
	}
	for _, r := range results {
		if r.Status == statusError {
			detail := r.Detail
			if detail != "" {
				fmt.Printf("ERROR %s:%d [%s] %s (%s)\n", r.Mutant.RelFile, r.Mutant.Line, r.Mutant.Operator, r.Mutant.Desc, detail)
			} else {
				fmt.Printf("ERROR %s:%d [%s] %s\n", r.Mutant.RelFile, r.Mutant.Line, r.Mutant.Operator, r.Mutant.Desc)
			}
		}
	}
	rate := float64(killed) / float64(total) * 100
	fmt.Printf("Total mutants: %d\n", total)
	fmt.Printf("Killed: %d\n", killed)
	fmt.Printf("Survived: %d\n", survived)
	fmt.Printf("Build errors: %d\n", buildErrors)
	fmt.Printf("Skipped/ignored: %d (ignored=%d filtered=%d)\n", ignored+filtered, ignored, filtered)
	fmt.Printf("Kill rate: %.2f%% (killed/total)\n", rate)
	if buildErrors > 0 {
		return 1
	}
	if float64(killed)/float64(total) < cfg.minKill {
		return 1
	}
	return 0
}

func buildEnv() []string {
	env := os.Environ()
	if _, ok := os.LookupEnv("CGO_ENABLED"); !ok {
		env = append(env, "CGO_ENABLED=0")
	}
	if _, ok := os.LookupEnv("GOFIPS140"); !ok {
		env = append(env, "GOFIPS140=v1.0.0")
	}
	return env
}

func splitPackages(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func listPackages(workDir string, env []string, args []string) ([]pkgInfo, error) {
	cmdArgs := append([]string{"list", "-json", "--"}, args...)
	cmd := exec.Command("go", cmdArgs...)
	cmd.Dir = workDir
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	argByDir := map[string]string{}
	for _, a := range args {
		if strings.Contains(a, "...") {
			continue
		}
		abs := a
		if strings.HasPrefix(a, ".") {
			abs = filepath.Join(workDir, a)
		}
		if resolved, err := filepath.Abs(abs); err == nil {
			argByDir[filepath.Clean(resolved)] = a
		}
	}
	type listedPkg struct {
		Dir        string
		ImportPath string
		Name       string
		GoFiles    []string
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	pkgs := make([]pkgInfo, 0, len(args))
	for {
		var lp listedPkg
		if err := dec.Decode(&lp); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("decode go list: %v", err)
		}
		arg := argByDir[filepath.Clean(lp.Dir)]
		if arg == "" {
			if lp.ImportPath != "" {
				arg = lp.ImportPath
			} else {
				arg = lp.Dir
			}
		}
		pkgs = append(pkgs, pkgInfo{
			Arg:        arg,
			Dir:        lp.Dir,
			ImportPath: lp.ImportPath,
			Name:       lp.Name,
			Files:      lp.GoFiles,
		})
	}
	return pkgs, nil
}

func gitTopLevel(workDir string) (string, error) {
	cmd := exec.Command("git", "rev-parse", "--show-toplevel")
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return filepath.Clean(strings.TrimSpace(string(out))), nil
}

var hunkHeaderRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

func gitDiffHunks(workDir, base string, dirs []string) (map[string][]lineRange, error) {
	args := []string{"diff", "-U0", base + "...HEAD", "--"}
	args = append(args, dirs...)
	cmd := exec.Command("git", args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	hunks := map[string][]lineRange{}
	current := ""
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.HasPrefix(line, "+++ ") {
			path := strings.TrimPrefix(line, "+++ ")
			if path == "/dev/null" {
				current = ""
				continue
			}
			path = strings.TrimPrefix(path, "b/")
			current = path
			continue
		}
		m := hunkHeaderRe.FindStringSubmatch(line)
		if m == nil || current == "" {
			continue
		}
		start, convErr := strconv.Atoi(m[1])
		if convErr != nil {
			continue
		}
		count := 1
		if m[2] != "" {
			count, convErr = strconv.Atoi(m[2])
			if convErr != nil {
				continue
			}
		}
		if count <= 0 {
			continue
		}
		hunks[current] = append(hunks[current], lineRange{Start: start, End: start + count - 1})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return hunks, nil
}

func discoverPackage(p pkgInfo, workDir, repoRoot string, filterDiff bool, hunks map[string][]lineRange) ([]mutant, int, int, map[string][]byte, error) {
	var mutants []mutant
	ignored := 0
	filtered := 0
	sources := map[string][]byte{}
	for _, name := range p.Files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		absFile := filepath.Join(p.Dir, name)
		if abs, err := filepath.Abs(absFile); err == nil {
			absFile = abs
		}
		relGit, _ := filepath.Rel(repoRoot, absFile)
		relGit = filepath.ToSlash(relGit)
		if filterDiff && len(hunks[relGit]) == 0 {
			continue
		}
		src, err := os.ReadFile(absFile)
		if err != nil {
			return nil, ignored, filtered, sources, err
		}
		sources[absFile] = src
		relReport, err := filepath.Rel(workDir, absFile)
		if err != nil {
			relReport = absFile
		}
		relReport = filepath.ToSlash(relReport)
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, absFile, src, parser.ParseComments)
		if err != nil {
			return nil, ignored, filtered, sources, err
		}
		sameLineIgnore := map[int]bool{}
		prevLineIgnore := map[int]bool{}
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if !isReasonedIgnore(c.Text) {
					continue
				}
				pos := fset.Position(c.Pos())
				sameLineIgnore[pos.Line] = true
				if linePrefixWhitespace(src, pos.Offset) {
					prevLineIgnore[pos.Line] = true
				}
			}
		}
		w := &finder{
			pkg:            p,
			file:           absFile,
			relFile:        relReport,
			relGitFile:     relGit,
			fset:           fset,
			sameLineIgnore: sameLineIgnore,
			prevLineIgnore: prevLineIgnore,
			filterDiff:     filterDiff,
			hunks:          hunks,
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				w.pop()
				return true
			}
			w.enter(n)
			return true
		})
		mutants = append(mutants, w.mutants...)
		ignored += w.ignored
		filtered += w.skipped
	}
	return mutants, ignored, filtered, sources, nil
}

func linePrefixWhitespace(src []byte, offset int) bool {
	if offset < 0 || offset > len(src) {
		return false
	}
	start := bytes.LastIndexByte(src[:offset], '\n') + 1
	for _, b := range src[start:offset] {
		if b != ' ' && b != '\t' {
			return false
		}
	}
	return true
}

func isReasonedIgnore(text string) bool {
	if !strings.HasPrefix(text, "//") {
		return false
	}
	body := strings.TrimPrefix(text, "//")
	body = strings.TrimLeft(body, " \t")
	const marker = "vfmutate:ignore"
	if !strings.HasPrefix(body, marker) {
		return false
	}
	rest := body[len(marker):]
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return false
	}
	return strings.TrimSpace(rest) != ""
}

type funcContext struct {
	resultBools []bool
	hasBool     bool
	hasError    bool
}

type walkContext struct {
	fn        *funcContext
	inForInit bool
	inForPost bool
	inForCond bool
	forStmt   *ast.ForStmt
	inIfCond  bool
	inLogFmt  bool
	parent    ast.Node
}

type finder struct {
	pkg            pkgInfo
	file           string
	relFile        string
	relGitFile     string
	fset           *token.FileSet
	sameLineIgnore map[int]bool
	prevLineIgnore map[int]bool
	filterDiff     bool
	hunks          map[string][]lineRange
	mutants        []mutant
	ignored        int
	skipped        int
	ctxStack       []walkContext
	nodeStack      []ast.Node
}

func (w *finder) currentCtx() walkContext {
	if len(w.ctxStack) == 0 {
		return walkContext{}
	}
	return w.ctxStack[len(w.ctxStack)-1]
}

func (w *finder) enter(n ast.Node) {
	parentCtx := w.currentCtx()
	ctx := parentCtx
	ctx.parent = nil
	if len(w.nodeStack) > 0 {
		ctx.parent = w.nodeStack[len(w.nodeStack)-1]
	}
	switch node := n.(type) {
	case *ast.ForStmt:
		ctx.inForInit = false
		ctx.inForPost = false
		ctx.inForCond = false
		ctx.forStmt = node
	case *ast.FuncDecl:
		ctx.fn = funcContextFromType(node.Type)
	case *ast.FuncLit:
		ctx.fn = funcContextFromType(node.Type)
	}
	parent := ctx.parent
	switch p := parent.(type) {
	case *ast.ForStmt:
		ctx.inForInit = false
		ctx.inForPost = false
		ctx.inForCond = false
		if n == p.Init {
			ctx.inForInit = true
		}
		if n == p.Post {
			ctx.inForPost = true
		}
		if n == p.Cond {
			ctx.inForCond = true
		}
		ctx.forStmt = p
	case *ast.IfStmt:
		if n == p.Cond {
			ctx.inIfCond = true
		}
	}
	if call, ok := n.(*ast.CallExpr); ok && isLogFmtCall(call) {
		ctx.inLogFmt = true
	}
	w.ctxStack = append(w.ctxStack, ctx)
	w.nodeStack = append(w.nodeStack, n)
	w.inspectNode(n, ctx)
}

func (w *finder) pop() {
	if len(w.ctxStack) > 0 {
		w.ctxStack = w.ctxStack[:len(w.ctxStack)-1]
	}
	if len(w.nodeStack) > 0 {
		w.nodeStack = w.nodeStack[:len(w.nodeStack)-1]
	}
}

func (w *finder) inspectNode(n ast.Node, ctx walkContext) {
	switch node := n.(type) {
	case *ast.BinaryExpr:
		w.inspectBinary(node, ctx)
	case *ast.UnaryExpr:
		if node.Op == token.NOT && ctx.inIfCond && !ctx.inLogFmt {
			w.add(node, node.OpPos, node.OpPos+1, "guard", "strip ! in if condition", "")
		}
	case *ast.ReturnStmt:
		w.inspectReturn(node, ctx)
	case *ast.AssignStmt:
		w.inspectAssign(node)
	case *ast.CallExpr:
		w.inspectCall(node, ctx)
	}
}

func (w *finder) inspectBinary(node *ast.BinaryExpr, ctx walkContext) {
	if node.Op == token.LAND || node.Op == token.LOR {
		if !ctx.inLogFmt {
			flipped := "||"
			if node.Op == token.LOR {
				flipped = "&&"
			}
			w.add(node, node.OpPos, node.OpPos+2, "guard", fmt.Sprintf("%s -> %s", node.Op.String(), flipped), flipped)
		}
	}
	if !ctx.inLogFmt {
		var flipped string
		switch node.Op {
		case token.LSS:
			flipped = "<="
		case token.LEQ:
			flipped = "<"
		case token.GTR:
			flipped = ">="
		case token.GEQ:
			flipped = ">"
		case token.EQL:
			flipped = "!="
		case token.NEQ:
			flipped = "=="
		}
		if flipped != "" && !ctx.inForInit && !ctx.inForPost {
			skipLoop := ctx.inForCond && ctx.forStmt != nil && isIdiomaticForCond(ctx.forStmt, node)
			if !skipLoop {
				w.add(node, node.OpPos, node.OpPos+token.Pos(len(node.Op.String())), "boundary", fmt.Sprintf("%s -> %s", node.Op.String(), flipped), flipped)
			}
		}
	}
	if node.Op == token.EQL || node.Op == token.NEQ {
		if (isOneLit(node.Y) && isConstantTimeCompare(node.X)) || (isOneLit(node.X) && isConstantTimeCompare(node.Y)) {
			label := "true"
			repl := "(true || (" + w.exprString(node) + "))"
			if node.Op == token.NEQ {
				label = "false"
				repl = "(false && (" + w.exprString(node) + "))"
			}
			w.add(node, node.Pos(), node.End(), "crypto", fmt.Sprintf("subtle.ConstantTimeCompare(...) %s 1 -> %s", node.Op.String(), label), repl)
		}
	}
}

func isIdiomaticForCond(f *ast.ForStmt, bin *ast.BinaryExpr) bool {
	if f.Post == nil {
		return false
	}
	if _, ok := f.Post.(*ast.IncDecStmt); !ok {
		return false
	}
	switch bin.Op {
	case token.LSS, token.LEQ, token.GTR, token.GEQ:
	default:
		return false
	}
	return isLoopOperand(bin.X) && isLoopOperand(bin.Y)
}

func isLoopOperand(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.Ident:
		return true
	case *ast.BasicLit:
		return x.Kind == token.INT
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "len" {
			return true
		}
	}
	return false
}

func isOneLit(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.INT && lit.Value == "1"
}

func isConstantTimeCompare(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return sel.Sel.Name == "ConstantTimeCompare"
}

func (w *finder) inspectReturn(ret *ast.ReturnStmt, ctx walkContext) {
	if ctx.fn == nil {
		return
	}
	for i, expr := range ret.Results {
		if id, ok := expr.(*ast.Ident); ok && id.Name == "false" && ctx.fn.hasBool {
			if i < len(ctx.fn.resultBools) && ctx.fn.resultBools[i] {
				w.add(ret, id.Pos(), id.End(), "fail-closed", "return false -> true", "true")
			}
			continue
		}
		if ctx.fn.hasError && isErrorSentinel(expr) {
			w.add(ret, expr.Pos(), expr.End(), "fail-closed", fmt.Sprintf("return %s -> nil", w.exprString(expr)), "nil")
		}
	}
}

func isErrorSentinel(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.Ident:
		return errNames[x.Name]
	case *ast.SelectorExpr:
		return errNames[x.Sel.Name]
	}
	return false
}

func (w *finder) inspectAssign(as *ast.AssignStmt) {
	if as.Tok != token.ASSIGN || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return
	}
	desc := dropPattern(as.Rhs[0])
	if desc == "" {
		return
	}
	lhs := w.exprString(as.Lhs[0])
	repl := "_ = " + lhs
	if lhs == "_" {
		repl = "_ = 0"
	}
	repl += "; if false { _ = " + w.exprString(as.Rhs[0]) + " }"
	w.add(as, as.Pos(), as.End(), "crypto", desc, repl)
}

func dropPattern(e ast.Expr) string {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return ""
	}
	if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "append" {
		if containsDomainSeparator(call) {
			return "drop DomainSeparator append"
		}
	}
	if name := selectorPath(call.Fun); name == "binary.BigEndian.AppendUint32" || name == "binary.BigEndian.AppendUint64" {
		return "drop " + name + " prefix"
	}
	return ""
}

func containsDomainSeparator(call *ast.CallExpr) bool {
	found := false
	ast.Inspect(call, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.Ident:
			if x.Name == "DomainSeparator" {
				found = true
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == "DomainSeparator" {
				found = true
			}
		}
		return !found
	})
	return found
}

func selectorPath(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		left := selectorPath(x.X)
		if left == "" {
			return x.Sel.Name
		}
		return left + "." + x.Sel.Name
	}
	return ""
}

func (w *finder) inspectCall(call *ast.CallExpr, ctx walkContext) {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "VerifyASN1" {
		repl := "(true || (" + w.exprString(call) + "))"
		w.add(call, call.Pos(), call.End(), "crypto", "ecdsa.VerifyASN1(...) -> true", repl)
	}
	if id, ok := call.Fun.(*ast.Ident); ok && (id.Name == "validatePublicKey" || id.Name == "validatePrivateKey") {
		var body strings.Builder
		body.WriteString("(func() error { ")
		for _, arg := range call.Args {
			body.WriteString("_ = ")
			body.WriteString(w.exprString(arg))
			body.WriteString("; ")
		}
		body.WriteString("return nil })()")
		w.add(call, call.Pos(), call.End(), "crypto", fmt.Sprintf("skip %s(...) -> nil", id.Name), body.String())
	}
}

func (w *finder) exprString(e ast.Expr) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, w.fset, e); err != nil {
		return ""
	}
	return buf.String()
}

func funcContextFromType(ft *ast.FuncType) *funcContext {
	fc := &funcContext{}
	if ft == nil || ft.Results == nil {
		return fc
	}
	for _, field := range ft.Results.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		isBool := false
		if id, ok := field.Type.(*ast.Ident); ok {
			if id.Name == "bool" {
				isBool = true
			}
			if id.Name == "error" {
				fc.hasError = true
			}
		}
		for i := 0; i < count; i++ {
			fc.resultBools = append(fc.resultBools, isBool)
			if isBool {
				fc.hasBool = true
			}
		}
	}
	return fc
}

func isLogFmtCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch id.Name {
	case "fmt", "log", "slog":
		return true
	}
	return false
}

func (w *finder) add(node ast.Node, startPos, endPos token.Pos, op, desc, repl string) {
	line := w.fset.Position(node.Pos()).Line
	endLine := w.fset.Position(node.End()).Line
	if w.sameLineIgnore[line] || w.prevLineIgnore[line-1] {
		w.ignored++
		return
	}
	if w.filterDiff {
		hs := w.hunks[w.relGitFile]
		overlaps := false
		for _, h := range hs {
			if line <= h.End && endLine >= h.Start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			w.skipped++
			return
		}
	}
	start := w.fset.Position(startPos).Offset
	end := w.fset.Position(endPos).Offset
	if start < 0 || end < start {
		return
	}
	w.mutants = append(w.mutants, mutant{
		Pkg:         w.pkg,
		File:        w.file,
		RelFile:     w.relFile,
		Line:        line,
		EndLine:     endLine,
		Operator:    op,
		Desc:        desc,
		Start:       start,
		End:         end,
		Replacement: repl,
	})
}

func dedupeMutants(in []mutant) []mutant {
	out := make([]mutant, 0, len(in))
	seen := map[string]bool{}
	for _, m := range in {
		key := fmt.Sprintf("%s|%d|%d|%s", m.File, m.Start, m.End, m.Replacement)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}
	return out
}

func sortedAuthKeys() []string {
	keys := make([]string, 0, len(authRunMap))
	for k := range authRunMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isAuthPackage(p pkgInfo) bool {
	return p.ImportPath == "internal/auth" || strings.HasSuffix(p.ImportPath, "/internal/auth")
}

func authRunFor(m mutant) string {
	if !isAuthPackage(m.Pkg) {
		return ""
	}
	re := authRunMap[filepath.Base(m.File)]
	if re == "" {
		return ""
	}
	if _, err := regexp.Compile(re); err != nil {
		return ""
	}
	return re
}

func renderMutant(m mutant, original []byte) ([]byte, error) {
	if m.Start < 0 || m.End > len(original) || m.Start > m.End {
		return nil, fmt.Errorf("invalid edit range %d:%d", m.Start, m.End)
	}
	out := make([]byte, 0, len(original)+len(m.Replacement))
	out = append(out, original[:m.Start]...)
	out = append(out, m.Replacement...)
	out = append(out, original[m.End:]...)
	return formatSource(m.File, out, original)
}

func formatSource(filename string, src, original []byte) ([]byte, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	origUsed := map[string]bool{}
	if len(original) > 0 {
		origFset := token.NewFileSet()
		if origFile, origErr := parser.ParseFile(origFset, filename, original, 0); origErr == nil {
			origUsed = collectSelectorIdents(origFile)
		}
	}
	pruneUnusedImports(file, origUsed, collectSelectorIdents(file))
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, file); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func collectSelectorIdents(file *ast.File) map[string]bool {
	used := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				used[id.Name] = true
			}
		}
		return true
	})
	return used
}

func pruneUnusedImports(file *ast.File, origUsed, mutUsed map[string]bool) {
	decls := file.Decls[:0]
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			decls = append(decls, decl)
			continue
		}
		specs := gd.Specs[:0]
		for _, spec := range gd.Specs {
			imp, ok := spec.(*ast.ImportSpec)
			if !ok {
				continue
			}
			name := ""
			if imp.Name != nil {
				name = imp.Name.Name
			} else {
				p := strings.Trim(imp.Path.Value, `"`)
				name = pathpkg.Base(p)
			}
			if name == "_" || name == "." || !origUsed[name] || mutUsed[name] {
				specs = append(specs, spec)
			}
		}
		if len(specs) == 0 {
			continue
		}
		gd.Specs = specs
		decls = append(decls, gd)
	}
	file.Decls = decls
}

type overlayJSON struct {
	Replace map[string]string
}

type testEvent struct {
	Action  string
	Package string
	Test    string
	Output  string
}

func executeMutant(ctx context.Context, m mutant, original []byte, tempRoot, workDir string, env []string, timeout time.Duration) result {
	dir := filepath.Join(tempRoot, fmt.Sprintf("m-%06d", m.ID))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return result{Mutant: m, Status: statusError, Detail: err.Error()}
	}
	mutated, err := renderMutant(m, original)
	if err != nil {
		return result{Mutant: m, Status: statusError, Detail: "render: " + err.Error()}
	}
	mutatedPath := filepath.Join(dir, filepath.Base(m.File))
	if err := os.WriteFile(mutatedPath, mutated, 0o644); err != nil {
		return result{Mutant: m, Status: statusError, Detail: err.Error()}
	}
	ovPath := filepath.Join(dir, "overlay.json")
	ov := overlayJSON{Replace: map[string]string{m.File: mutatedPath}}
	data, err := json.Marshal(ov)
	if err != nil {
		return result{Mutant: m, Status: statusError, Detail: err.Error()}
	}
	if err := os.WriteFile(ovPath, data, 0o644); err != nil {
		return result{Mutant: m, Status: statusError, Detail: err.Error()}
	}
	runRegex := authRunFor(m)
	res := runOneOverlay(ctx, m, ovPath, workDir, env, timeout, runRegex)
	if res.Status == statusError && res.Detail == "no tests to run" && runRegex != "" {
		if ctx.Err() != nil {
			return res
		}
		res = runOneOverlay(ctx, m, ovPath, workDir, env, timeout, "")
	}
	return res
}

func runOneOverlay(ctx context.Context, m mutant, ovPath, workDir string, env []string, timeout time.Duration, runRegex string) result {
	if ctx.Err() != nil {
		return result{Mutant: m, Status: statusError, Detail: "cancelled"}
	}
	testCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{"test", "-json", "-failfast", "-count=1"}
	if ovPath != "" {
		args = append(args, "-overlay="+ovPath)
	}
	if runRegex != "" {
		args = append(args, "-run", runRegex)
	}
	args = append(args, m.Pkg.Arg)
	cmd := exec.CommandContext(testCtx, "go", args...)
	cmd.Dir = workDir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	var sawRun, sawTestFail, sawPkgFail, sawBuildFail, sawNoTests, sawPanic bool
	detail := ""
	firstLineOut := ""
	note := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if firstLineOut == "" {
			firstLineOut = firstLine(s)
		}
		if detail == "" && (isBuildFailure(s) || strings.HasPrefix(s, "go: ")) {
			detail = firstLine(s)
		}
	}
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev testEvent
		if json.Unmarshal([]byte(line), &ev) == nil && (ev.Action != "" || ev.Output != "") {
			switch ev.Action {
			case "run":
				sawRun = true
			case "fail":
				if ev.Test != "" {
					sawTestFail = true
				} else {
					sawPkgFail = true
				}
			case "build-fail":
				sawBuildFail = true
			}
			if strings.Contains(ev.Output, "panic:") && sawRun {
				sawPanic = true
			}
			if ev.Test == "" {
				if containsNoTests(ev.Output) {
					sawNoTests = true
				}
				if isBuildFailure(ev.Output) || strings.HasPrefix(strings.TrimSpace(ev.Output), "go: ") {
					sawBuildFail = true
				}
				note(ev.Output)
			}
			continue
		}
		if containsNoTests(line) {
			sawNoTests = true
		}
		if isBuildFailure(line) || strings.HasPrefix(strings.TrimSpace(line), "go: ") {
			sawBuildFail = true
		}
		note(line)
	}
	if detail == "" {
		detail = firstLineOut
	}
	if detail == "" && err != nil {
		detail = firstLine(err.Error())
	}
	if ctx.Err() != nil {
		return result{Mutant: m, Status: statusError, Detail: "cancelled"}
	}
	if sawBuildFail {
		return result{Mutant: m, Status: statusError, Detail: detail}
	}
	if testCtx.Err() == context.DeadlineExceeded {
		if sawRun {
			return result{Mutant: m, Status: statusKilled, Detail: "timeout"}
		}
		return result{Mutant: m, Status: statusError, Detail: "timeout before tests ran"}
	}
	if sawNoTests {
		return result{Mutant: m, Status: statusError, Detail: "no tests to run"}
	}
	if err == nil {
		if !sawRun {
			return result{Mutant: m, Status: statusError, Detail: "no tests to run"}
		}
		return result{Mutant: m, Status: statusSurvived}
	}
	if sawTestFail || (sawRun && (sawPkgFail || sawPanic)) {
		return result{Mutant: m, Status: statusKilled}
	}
	return result{Mutant: m, Status: statusError, Detail: detail}
}

func containsNoTests(s string) bool {
	return strings.Contains(s, "warning: no tests to run") ||
		strings.Contains(s, "[no tests to run]") ||
		strings.Contains(s, "[no test files]")
}

func isBuildFailure(out string) bool {
	for _, needle := range []string{
		"[build failed]",
		"[setup failed]",
		"compilation failed",
		"syntax error",
		"build failed",
		"setup failed",
		"flag provided but not defined",
		"invalid value",
		"unknown flag",
		"cannot find package",
		"build constraints exclude all Go files",
		"undefined:",
		"imported and not used",
		"declared and not used",
		"# ",
	} {
		if strings.Contains(out, needle) {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
