package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type finding struct {
	Check   string
	Path    string
	Line    int
	Message string
}

func (f finding) String() string {
	return fmt.Sprintf("%s: %s:%d: %s", f.Check, f.Path, f.Line, f.Message)
}

type checkFunc func(string, bool) ([]finding, error)

var checkOrder = []string{
	"vf-dual-clock-freshness",
	"vf-single-purl",
	"vf-agent-readonly",
	"vf-no-test-sleep",
	"vf-storage-boundary",
	"vf-secret-leak",
	"vf-typography-dash",
	"vf-gate1-surface",
	"vf-layer-dag",
}

var checkImpls = map[string]checkFunc{
	"vf-dual-clock-freshness": checkDualClock,
	"vf-single-purl":          checkSinglePURL,
	"vf-agent-readonly":       checkAgentReadonly,
	"vf-no-test-sleep":        checkNoTestSleep,
	"vf-storage-boundary":     checkStorageBoundary,
	"vf-secret-leak":          checkSecretLeak,
	"vf-typography-dash":      checkTypography,
	"vf-gate1-surface":        checkGate1Surface,
	"vf-layer-dag":            checkLayerDAG,
}

func main() {
	root := flag.String("root", ".", "repository root directory")
	checks := flag.String("checks", "", "comma-separated check IDs (default all)")
	skipDeps := flag.Bool("skip-deps", false, "skip go list -deps shell-out")
	flag.Parse()

	ids, err := parseCheckIDs(*checks)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vfvet: "+err.Error())
		os.Exit(1)
	}
	if info, err := os.Stat(*root); err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "vfvet: invalid root %q\n", *root)
		os.Exit(1)
	}
	findings := runChecks(*root, ids, *skipDeps)
	if len(findings) == 0 {
		fmt.Printf("vfvet: %d check(s) passed, 0 findings\n", len(ids))
		os.Exit(0)
	}
	for _, f := range findings {
		fmt.Fprintln(os.Stderr, f.String())
	}
	os.Exit(1)
}

func parseCheckIDs(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		out := make([]string, len(checkOrder))
		copy(out, checkOrder)
		return out, nil
	}
	seen := map[string]bool{}
	var ids []string
	for _, part := range strings.Split(raw, ",") {
		id := strings.TrimSpace(part)
		if id == "" {
			return nil, fmt.Errorf("empty check ID")
		}
		if _, ok := checkImpls[id]; !ok {
			return nil, fmt.Errorf("unknown check ID %q", id)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no checks selected")
	}
	return ids, nil
}

func runChecks(root string, ids []string, skipDeps bool) []finding {
	results := make([][]finding, len(ids))
	errs := make([]error, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			results[i], errs[i] = checkImpls[id](root, skipDeps)
		}(i, id)
	}
	wg.Wait()
	var all []finding
	for i, id := range ids {
		if errs[i] != nil {
			all = append(all, finding{Check: id, Path: ".", Line: 0, Message: "internal check error: " + errs[i].Error()})
			continue
		}
		for _, f := range results[i] {
			f.Check = id
			all = append(all, f)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Message < b.Message
	})
	return all
}

type testMode int

const (
	nonTestFiles testMode = iota
	testFiles
	allGoFiles
)

func walkGoFiles(root string, scopes []string, mode testMode, fn func(rel, full string) error) error {
	seen := map[string]bool{}
	for _, scope := range scopes {
		base := filepath.Join(root, filepath.FromSlash(scope))
		info, err := os.Stat(base)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			continue
		}
		err = filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			isTest := strings.HasSuffix(d.Name(), "_test.go")
			if mode == nonTestFiles && isTest {
				return nil
			}
			if mode == testFiles && !isTest {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if seen[rel] {
				return nil
			}
			seen[rel] = true
			return fn(rel, p)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func importAliases(f *ast.File, importPath string) map[string]bool {
	out := map[string]bool{}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || p != importPath {
			continue
		}
		name := importDefaultName(p)
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			name = imp.Name.Name
		}
		out[name] = true
	}
	return out
}

func importDefaultName(importPath string) string {
	if i := strings.LastIndex(importPath, "/"); i >= 0 {
		return importPath[i+1:]
	}
	return importPath
}

func unwrapParen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

func readSource(full string) ([]byte, error) {
	return os.ReadFile(full)
}

func containsAny(src []byte, needles ...string) bool {
	for _, needle := range needles {
		if bytes.Contains(src, []byte(needle)) {
			return true
		}
	}
	return false
}

func containsFoldASCII(src []byte, needle string) bool {
	if needle == "" {
		return true
	}
	for i := 0; i+len(needle) <= len(src); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			c := src[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			n := needle[j]
			if n >= 'A' && n <= 'Z' {
				n += 'a' - 'A'
			}
			if c != n {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func intList(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, ", ")
}

func checkDualClock(root string, _ bool) ([]finding, error) {
	clockMax := map[string]int{
		"internal/analyzer/analyzer.go":          3,
		"internal/analyzer/bundle_sign.go":       3,
		"internal/analyzer/compliance.go":        1,
		"internal/analyzer/drift.go":             1,
		"internal/analyzer/fim.go":               3,
		"internal/analyzer/graph.go":             2,
		"internal/analyzer/masquerade.go":        1,
		"internal/analyzer/osv.go":               16,
		"internal/analyzer/surface.go":           1,
		"internal/analyzer/triage.go":            10,
		"internal/cases/verify.go":               1,
		"internal/compliance/cbom.go":            1,
		"internal/compliance/compliance.go":      5,
		"internal/compliance/evidence_pack.go":   1,
		"internal/compliance/frameworks_eval.go": 1,
		"internal/externalscan/evaluate.go":      1,
		"internal/externalscan/timeutil.go":      1,
		"internal/models/models.go":              1,
		"internal/oci/cache.go":                  1,
		"internal/oci/scanner.go":                1,
	}
	rawMax := map[string]int{
		"internal/analyzer/drift.go":             1,
		"internal/analyzer/exposure.go":          4,
		"internal/analyzer/fim.go":               1,
		"internal/analyzer/reachability.go":      8,
		"internal/analyzer/triage.go":            4,
		"internal/cases/reconciler_verify.go":    3,
		"internal/cases/verify_observation.go":   3,
		"internal/compliance/compliance.go":      2,
		"internal/compliance/crypto_graph.go":    2,
		"internal/compliance/frameworks_eval.go": 2,
	}
	scopes := []string{
		"internal/analyzer",
		"internal/cases",
		"internal/compliance",
		"internal/externalscan",
		"internal/oci",
		"internal/kernelposture",
		"internal/models",
	}
	var findings []finding
	err := walkGoFiles(root, scopes, nonTestFiles, func(rel, full string) error {
		src, err := readSource(full)
		if err != nil {
			return err
		}
		if !containsAny(src, `"time"`, "CollectorReports", "RawCollectorReport", "CollectorReportFor", "CollectorReport", "IngestReferenceNow", "ValidateSnapshotEvidence", "CollectorFresh", "IsFresh") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, full, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		timeAliases := importAliases(f, "time")
		var clockLines []int
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || !timeAliases[id.Name] {
				return true
			}
			if sel.Sel.Name == "Now" || sel.Sel.Name == "Since" {
				clockLines = append(clockLines, fset.Position(call.Pos()).Line)
			}
			return true
		})
		sort.Ints(clockLines)
		max := clockMax[rel]
		if len(clockLines) > max {
			for _, line := range clockLines[max:] {
				findings = append(findings, finding{
					Path:    rel,
					Line:    line,
					Message: fmt.Sprintf("direct time.Now/time.Since call exceeds per-file ratchet max %d (actual %d, lines %s)", max, len(clockLines), intList(clockLines)),
				})
			}
		}
		if rel != "internal/models/evidence.go" && rel != "internal/models/models.go" {
			var rawLines []int
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				tracked := trackedReportVars(fd)
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					sel, ok := n.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if sel.Sel.Name != "Status" && sel.Sel.Name != "Authoritative" {
						return true
					}
					if exprDerivesReport(sel.X, tracked) {
						rawLines = append(rawLines, fset.Position(sel.Pos()).Line)
					}
					return true
				})
			}
			sort.Ints(rawLines)
			rmax := rawMax[rel]
			if len(rawLines) > rmax {
				for _, line := range rawLines[rmax:] {
					findings = append(findings, finding{
						Path:    rel,
						Line:    line,
						Message: fmt.Sprintf("raw CollectorReports Status/Authoritative read exceeds per-file ratchet max %d (actual %d, lines %s)", rmax, len(rawLines), intList(rawLines)),
					})
				}
			}
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || !funcMentionsIngestReference(fd) {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := calleeName(call.Fun)
				switch name {
				case "ValidateSnapshotEvidence", "CollectorFresh", "IsFresh":
					if !exprContainsIdent(call, "IngestReferenceNow") {
						findings = append(findings, finding{
							Path:    rel,
							Line:    fset.Position(call.Pos()).Line,
							Message: fmt.Sprintf("single-clock freshness helper %s called without IngestReferenceNow", name),
						})
					}
				}
				return true
			})
		}
		return nil
	})
	return findings, err
}

func trackedReportVars(fd *ast.FuncDecl) map[string]bool {
	tracked := map[string]bool{}
	addFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, fld := range fl.List {
			if isCollectorReportType(fld.Type) {
				for _, n := range fld.Names {
					if n.Name != "_" {
						tracked[n.Name] = true
					}
				}
			}
		}
	}
	addFields(fd.Recv)
	addFields(fd.Type.Params)
	for iter := 0; iter < 4; iter++ {
		changed := false
		mark := func(id *ast.Ident) {
			if id != nil && id.Name != "_" && !tracked[id.Name] {
				tracked[id.Name] = true
				changed = true
			}
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				for i, name := range x.Names {
					if isCollectorReportType(x.Type) {
						mark(name)
						continue
					}
					if i < len(x.Values) && exprDerivesReport(x.Values[i], tracked) {
						mark(name)
					}
				}
			case *ast.AssignStmt:
				for i, rhs := range x.Rhs {
					if i < len(x.Lhs) && exprDerivesReport(rhs, tracked) {
						if id, ok := x.Lhs[i].(*ast.Ident); ok {
							mark(id)
						}
					}
				}
			case *ast.RangeStmt:
				if exprIsCollectorMap(x.X) {
					if id, ok := x.Value.(*ast.Ident); ok {
						mark(id)
					}
				}
			}
			return true
		})
		if !changed {
			break
		}
	}
	return tracked
}

func isCollectorReportType(e ast.Expr) bool {
	if e == nil {
		return false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return isCollectorReportType(x.X)
	case *ast.StarExpr:
		return isCollectorReportType(x.X)
	case *ast.Ident:
		return x.Name == "CollectorReport"
	case *ast.SelectorExpr:
		return x.Sel.Name == "CollectorReport"
	}
	return false
}

func exprIsCollectorMap(e ast.Expr) bool {
	e = unwrapParen(e)
	sel, ok := e.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "CollectorReports"
}

func exprDerivesReport(e ast.Expr, tracked map[string]bool) bool {
	if e == nil {
		return false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return exprDerivesReport(x.X, tracked)
	case *ast.UnaryExpr:
		return exprDerivesReport(x.X, tracked)
	case *ast.StarExpr:
		return exprDerivesReport(x.X, tracked)
	case *ast.Ident:
		return tracked[x.Name]
	case *ast.IndexExpr:
		return exprIsCollectorMap(x.X)
	case *ast.IndexListExpr:
		return exprIsCollectorMap(x.X)
	case *ast.CallExpr:
		switch fun := x.Fun.(type) {
		case *ast.SelectorExpr:
			return fun.Sel.Name == "RawCollectorReport" || fun.Sel.Name == "CollectorReportFor"
		case *ast.Ident:
			return fun.Name == "RawCollectorReport" || fun.Name == "CollectorReportFor"
		}
	}
	return false
}

func funcMentionsIngestReference(fd *ast.FuncDecl) bool {
	for _, fl := range []*ast.FieldList{fd.Recv, fd.Type.Params} {
		if fl == nil {
			continue
		}
		for _, fld := range fl.List {
			for _, n := range fld.Names {
				if n.Name == "IngestReferenceNow" {
					return true
				}
			}
		}
	}
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == "IngestReferenceNow" {
			found = true
			return false
		}
		return true
	})
	return found
}

func calleeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.IndexExpr:
		return calleeName(x.X)
	}
	return ""
}

func exprContainsIdent(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func checkSinglePURL(root string, _ bool) ([]finding, error) {
	purlMax := map[string]int{
		"internal/detection/health.go":                 1,
		"internal/externalscan/purl.go":                1,
		"internal/oci/vex.go":                          1,
		"internal/store/sqlite/enterprise_workflow.go": 1,
		"internal/vex/openvex.go":                      2,
	}
	var findings []finding
	err := walkGoFiles(root, []string{"cmd", "internal"}, nonTestFiles, func(rel, full string) error {
		if strings.HasPrefix(rel, "internal/purl/") {
			return nil
		}
		src, err := readSource(full)
		if err != nil {
			return err
		}
		if !containsFoldASCII(src, "pkg:") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, full, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		strAliases := importAliases(f, "strings")
		var lines []int
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || !strAliases[id.Name] {
				return true
			}
			if sel.Sel.Name != "EqualFold" && sel.Sel.Name != "HasPrefix" && sel.Sel.Name != "Cut" {
				return true
			}
			for _, arg := range call.Args {
				lit, ok := arg.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				v, err := strconv.Unquote(lit.Value)
				if err == nil && strings.EqualFold(v, "pkg:") {
					lines = append(lines, fset.Position(call.Pos()).Line)
					break
				}
			}
			return true
		})
		sort.Ints(lines)
		max := purlMax[rel]
		if len(lines) > max {
			for _, line := range lines[max:] {
				findings = append(findings, finding{
					Path:    rel,
					Line:    line,
					Message: fmt.Sprintf("hand-rolled pkg: PURL check exceeds per-file ratchet max %d (actual %d, lines %s)", max, len(lines), intList(lines)),
				})
			}
		}
		return nil
	})
	return findings, err
}

func checkAgentReadonly(root string, skipDeps bool) ([]finding, error) {
	var depFindings []finding
	var wg sync.WaitGroup
	if !skipDeps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			depFindings = checkAgentDeps(root)
		}()
	}
	scopes := []string{"cmd/agent", "internal/collectors", "internal/ebpf"}
	var findings []finding
	err := walkGoFiles(root, scopes, nonTestFiles, func(rel, full string) error {
		fileFindings, err := analyzeAgentFile(rel, full)
		if err != nil {
			return err
		}
		findings = append(findings, fileFindings...)
		return nil
	})
	wg.Wait()
	findings = append(findings, depFindings...)
	return findings, err
}

func writeAllowlisted(rel string) bool {
	switch rel {
	case "cmd/agent/main.go", "cmd/agent/client.go", "cmd/agent/upgrade.go", "internal/collectors/logs.go":
		return true
	}
	return strings.HasPrefix(rel, "cmd/agent/upgrade_") && strings.HasSuffix(rel, ".go")
}

func analyzeAgentFile(rel, full string) ([]finding, error) {
	src, err := readSource(full)
	if err != nil {
		return nil, err
	}
	if !containsAny(src, "Listen", "Serve", "WriteFile", "Create", "CreateTemp", "OpenFile", "http.Server") {
		return nil, nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, full, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	netAliases := importAliases(f, "net")
	httpAliases := importAliases(f, "net/http")
	osAliases := importAliases(f, "os")
	syscallAliases := importAliases(f, "syscall")
	isHTTPServerType := func(e ast.Expr) bool {
		var rec func(ast.Expr) bool
		rec = func(e ast.Expr) bool {
			switch x := e.(type) {
			case *ast.ParenExpr:
				return rec(x.X)
			case *ast.StarExpr:
				return rec(x.X)
			case *ast.SelectorExpr:
				id, ok := x.X.(*ast.Ident)
				return ok && httpAliases[id.Name] && x.Sel.Name == "Server"
			}
			return false
		}
		return rec(e)
	}
	isHTTPServerExpr := func(e ast.Expr) bool {
		var rec func(ast.Expr) bool
		rec = func(e ast.Expr) bool {
			switch x := e.(type) {
			case *ast.ParenExpr:
				return rec(x.X)
			case *ast.UnaryExpr:
				return rec(x.X)
			case *ast.CompositeLit:
				return isHTTPServerType(x.Type)
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 {
					return isHTTPServerType(x.Args[0])
				}
			}
			return false
		}
		return rec(e)
	}
	httpServerVars := map[string]bool{}
	addTypeFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, fld := range fl.List {
			if isHTTPServerType(fld.Type) {
				for _, n := range fld.Names {
					if n.Name != "_" {
						httpServerVars[n.Name] = true
					}
				}
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncType:
			addTypeFields(x.Params)
			addTypeFields(x.Results)
		case *ast.FuncDecl:
			addTypeFields(x.Recv)
		case *ast.ValueSpec:
			for i, name := range x.Names {
				if isHTTPServerType(x.Type) || (i < len(x.Values) && isHTTPServerExpr(x.Values[i])) {
					httpServerVars[name.Name] = true
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range x.Rhs {
				if i < len(x.Lhs) && isHTTPServerExpr(rhs) {
					if id, ok := x.Lhs[i].(*ast.Ident); ok {
						httpServerVars[id.Name] = true
					}
				}
			}
		}
		return true
	})
	isReadOnlyFlags := func(e ast.Expr) bool {
		var rec func(ast.Expr) bool
		rec = func(e ast.Expr) bool {
			switch x := e.(type) {
			case *ast.ParenExpr:
				return rec(x.X)
			case *ast.BinaryExpr:
				return x.Op == token.OR && rec(x.X) && rec(x.Y)
			case *ast.SelectorExpr:
				id, ok := x.X.(*ast.Ident)
				if !ok {
					return false
				}
				if osAliases[id.Name] && x.Sel.Name == "O_RDONLY" {
					return true
				}
				if syscallAliases[id.Name] && (x.Sel.Name == "O_NONBLOCK" || x.Sel.Name == "O_NOFOLLOW" || x.Sel.Name == "O_CLOEXEC") {
					return true
				}
			}
			return false
		}
		return rec(e)
	}
	var findings []finding
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		line := fset.Position(call.Pos()).Line
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok {
			if netAliases[id.Name] {
				switch sel.Sel.Name {
				case "Listen", "ListenTCP", "ListenUDP", "ListenPacket":
					findings = append(findings, finding{Path: rel, Line: line, Message: fmt.Sprintf("forbidden network listener %s.%s", id.Name, sel.Sel.Name)})
				}
			}
			if httpAliases[id.Name] {
				switch sel.Sel.Name {
				case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
					findings = append(findings, finding{Path: rel, Line: line, Message: fmt.Sprintf("forbidden network listener %s.%s", id.Name, sel.Sel.Name)})
				}
			}
			if osAliases[id.Name] {
				switch sel.Sel.Name {
				case "WriteFile", "Create", "CreateTemp":
					if !writeAllowlisted(rel) {
						findings = append(findings, finding{Path: rel, Line: line, Message: fmt.Sprintf("forbidden file write via %s.%s", id.Name, sel.Sel.Name)})
					}
				case "OpenFile":
					if !writeAllowlisted(rel) {
						if len(call.Args) < 2 || !isReadOnlyFlags(call.Args[1]) {
							findings = append(findings, finding{Path: rel, Line: line, Message: "non-read-only os.OpenFile flags outside allowed state files"})
						}
					}
				}
			}
		}
		switch sel.Sel.Name {
		case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
			recv := unwrapParen(sel.X)
			isServer := isHTTPServerExpr(recv)
			if id, ok := recv.(*ast.Ident); ok && httpServerVars[id.Name] {
				isServer = true
			}
			if isServer {
				findings = append(findings, finding{Path: rel, Line: line, Message: fmt.Sprintf("forbidden http.Server network listener method .%s", sel.Sel.Name)})
			}
		}
		return true
	})
	return findings, nil
}

func checkAgentDeps(root string) []finding {
	arches := []string{"amd64", "arm64"}
	type result struct {
		arch string
		pkgs []string
		err  error
		out  string
	}
	ch := make(chan result, len(arches))
	for _, arch := range arches {
		go func(arch string) {
			cmd := exec.Command("go", "list", "-deps", "./cmd/agent")
			cmd.Dir = root
			cmd.Env = filteredEnv(os.Environ(),
				"GOOS=linux",
				"GOARCH="+arch,
				"CGO_ENABLED=0",
				"GOFIPS140=v1.0.0",
			)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			var pkgs []string
			for _, line := range strings.Split(stdout.String(), "\n") {
				line = strings.TrimSpace(line)
				if line != "" {
					pkgs = append(pkgs, line)
				}
			}
			errText := strings.TrimSpace(stderr.String())
			if errText == "" {
				errText = strings.TrimSpace(stdout.String())
			}
			ch <- result{arch: arch, pkgs: pkgs, err: err, out: errText}
		}(arch)
	}
	results := make([]result, 0, len(arches))
	for range arches {
		results = append(results, <-ch)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].arch < results[j].arch })
	forbidden := regexp.MustCompile(`modernc\.org/sqlite|sqlite|internal/(store|logstore|auth|auth/scim|api|webhooks|mcp|compliance|cases|proof|externalscan|k8s|oci|export|vex|pluginhost)|cmd/vulnfrog|golang\.org/x/term|github\.com/jackc/pgx|internal/store/postgres`)
	var findings []finding
	for _, res := range results {
		if res.err != nil {
			msg := fmt.Sprintf("go list -deps ./cmd/agent (linux/%s) failed: %v", res.arch, res.err)
			if res.out != "" {
				msg += ": " + res.out
			}
			findings = append(findings, finding{Path: "cmd/agent", Line: 0, Message: msg})
			continue
		}
		if len(res.pkgs) == 0 {
			findings = append(findings, finding{Path: "cmd/agent", Line: 0, Message: fmt.Sprintf("go list -deps ./cmd/agent (linux/%s) returned empty output", res.arch)})
			continue
		}
		for _, pkg := range res.pkgs {
			if forbidden.MatchString(pkg) {
				findings = append(findings, finding{Path: "cmd/agent", Line: 0, Message: fmt.Sprintf("forbidden agent dependency (linux/%s): %s", res.arch, pkg)})
			}
		}
	}
	return findings
}

func filteredEnv(base []string, kv ...string) []string {
	drop := map[string]bool{}
	for _, entry := range kv {
		if i := strings.Index(entry, "="); i >= 0 {
			drop[entry[:i]] = true
		}
	}
	out := make([]string, 0, len(base)+len(kv))
	for _, entry := range base {
		key := entry
		if i := strings.Index(entry, "="); i >= 0 {
			key = entry[:i]
		}
		if !drop[key] {
			out = append(out, entry)
		}
	}
	return append(out, kv...)
}

func checkNoTestSleep(root string, _ bool) ([]finding, error) {
	allowMax := map[string]int{}
	allowPath := filepath.Join(root, "tools", "vfvet", "sleep-allowlist.txt")
	data, err := os.ReadFile(allowPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) != 2 {
				return nil, fmt.Errorf("sleep-allowlist.txt:%d: expected '<relpath> <max>'", lineNo)
			}
			max, err := strconv.Atoi(fields[1])
			if err != nil || max < 0 {
				return nil, fmt.Errorf("sleep-allowlist.txt:%d: invalid max count %q", lineNo, fields[1])
			}
			allowMax[fields[0]] = max
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	var findings []finding
	err = walkGoFiles(root, []string{"cmd", "internal"}, testFiles, func(rel, full string) error {
		src, err := readSource(full)
		if err != nil {
			return err
		}
		if !bytes.Contains(src, []byte(".Sleep")) {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, full, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		timeAliases := importAliases(f, "time")
		var lines []int
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || !timeAliases[id.Name] || sel.Sel.Name != "Sleep" {
				return true
			}
			lines = append(lines, fset.Position(call.Pos()).Line)
			return true
		})
		sort.Ints(lines)
		max := allowMax[rel]
		if len(lines) > max {
			anchor := lines[max]
			findings = append(findings, finding{
				Path:    rel,
				Line:    anchor,
				Message: fmt.Sprintf("found %d time.Sleep call(s) at lines %s; allowed max %d", len(lines), intList(lines), max),
			})
		}
		return nil
	})
	return findings, err
}

var forbiddenDDL = regexp.MustCompile("(?is)\\bCREATE\\s+(?:TEMP\\s+|TEMPORARY\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?[\"'`\\[]?(security_logs|runtime_events|audit_logs|raw_logs|ebpf_events)\\b")

func checkStorageBoundary(root string, _ bool) ([]finding, error) {
	var findings []finding
	err := walkGoFiles(root, []string{"internal/store/sqlite", "internal/store/postgres"}, nonTestFiles, func(rel, full string) error {
		src, err := readSource(full)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, full, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err == nil && (p == "github.com/parquet-go/parquet-go" || strings.Contains(p, "parquet-go")) {
				findings = append(findings, finding{Path: rel, Line: fset.Position(imp.Pos()).Line, Message: fmt.Sprintf("sqlite store must not import parquet backend %q", p)})
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if m := forbiddenDDL.FindStringSubmatch(s); len(m) > 1 {
				findings = append(findings, finding{Path: rel, Line: fset.Position(lit.Pos()).Line, Message: fmt.Sprintf("forbidden raw-log/runtime/audit table DDL for %s", m[1])})
			}
			return true
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = walkGoFiles(root, []string{"internal/logstore"}, nonTestFiles, func(rel, full string) error {
		src, err := readSource(full)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, full, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err == nil && (p == "database/sql" || strings.Contains(p, "sqlite")) {
				findings = append(findings, finding{Path: rel, Line: fset.Position(imp.Pos()).Line, Message: fmt.Sprintf("logstore must not import sql backend %q", p)})
			}
		}
		return nil
	})
	return findings, err
}

type layerPkg struct {
	Path    string
	Imports []string
}

const moduleImportPrefix = "github.com/lilfrogdev/vulnfrog/"

var layerDAGLayers = map[string]int{
	"internal/id":                0,
	"internal/version":           0,
	"internal/govhash":           0,
	"internal/keylock":           0,
	"internal/keymaterial":       0,
	"internal/netutil":           0,
	"internal/secret":            0,
	"internal/pkgversion":        0,
	"internal/purl":              0,
	"internal/models":            0,
	"internal/pkgdb":             0,
	"internal/proof":             0,
	"internal/releaseverify":     0,
	"internal/metrics":           0,
	"internal/store/sqlutil":     0,
	"internal/testdb":            0,
	"internal/testclock":         0,
	"internal/testkit":           0,
	"internal/config":            1,
	"internal/pkgidentity":       1,
	"internal/extension":         1,
	"internal/api/apitypes":      1,
	"internal/notification":      1,
	"internal/kernelposture":     1,
	"internal/collectors":        2,
	"internal/ebpf":              2,
	"internal/analyzer":          2,
	"internal/analyzer/baseline": 2,
	"internal/oci":               2,
	"internal/k8s":               2,
	"internal/vex":               2,
	"internal/externalscan":      2,
	"internal/compliance":        2,
	"internal/detection":         2,
	"internal/ingest":            2,
	"internal/cases":             2,
	"internal/audit":             2,
	"internal/auth":              2,
	"internal/auth/scim":         2,
	"internal/store":             2,
	"internal/store/sqlite":      2,
	"internal/store/postgres":    2,
	"internal/logstore":          2,
	"internal/export":            2,
	"internal/export/ocsf":       2,
	"internal/webhooks":          2,
	"internal/migrate/wazuh":     2,
	"internal/service":           3,
	"internal/api":               3,
	"internal/mcp":               3,
	"internal/client":            3,
	"internal/pluginhost":        3,
	"internal/vex/cmd/vexgen":    4,
	"cmd/vulnfrog":               4,
	"cmd/agent":                  4,
	"cmd/internal/agentflags":    4,
	"cmd/vulnfrog-migrate":       4,
}

var layerDAGRatchet = map[string]bool{
	"internal/config -> internal/ebpf": true,
}

func layerDAGEdgeKey(from, to string) string {
	return from + " -> " + to
}

func checkLayerDAGGraph(pkgs []layerPkg) []finding {
	var findings []finding
	reported := map[string]bool{}
	for _, pkg := range pkgs {
		if _, ok := layerDAGLayers[pkg.Path]; ok || reported[pkg.Path] {
			continue
		}
		reported[pkg.Path] = true
		findings = append(findings, finding{
			Path:    pkg.Path,
			Message: fmt.Sprintf("unclassified package %s must be assigned an explicit layer in layerDAGLayers", pkg.Path),
		})
	}
	for _, pkg := range pkgs {
		impLayer, ok := layerDAGLayers[pkg.Path]
		if !ok {
			continue
		}
		imports := append([]string(nil), pkg.Imports...)
		sort.Strings(imports)
		for _, rawImp := range imports {
			imp := strings.TrimPrefix(rawImp, moduleImportPrefix)
			depLayer, ok := layerDAGLayers[imp]
			if !ok {
				if !reported[imp] {
					reported[imp] = true
					findings = append(findings, finding{
						Path:    pkg.Path,
						Message: fmt.Sprintf("unclassified imported package %s must be assigned an explicit layer in layerDAGLayers", imp),
					})
				}
				continue
			}
			if impLayer >= depLayer {
				continue
			}
			if layerDAGRatchet[layerDAGEdgeKey(pkg.Path, imp)] {
				continue
			}
			findings = append(findings, finding{
				Path:    pkg.Path,
				Message: fmt.Sprintf("layer DAG violation: %s (L%d) imports %s (L%d), upward dependency is forbidden", pkg.Path, impLayer, imp, depLayer),
			})
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Message < findings[j].Message
	})
	return findings
}

type goListLayerPkg struct {
	ImportPath string
	Imports    []string
}

func checkLayerDAG(root string, skipDeps bool) ([]finding, error) {
	if skipDeps {
		return nil, nil
	}
	cmd := exec.Command("go", "list", "-json", "./internal/...", "./cmd/...")
	cmd.Dir = root
	cmd.Env = filteredEnv(os.Environ(), "CGO_ENABLED=0", "GOFIPS140=v1.0.0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = strings.TrimSpace(stdout.String())
		}
		return nil, fmt.Errorf("go list -json ./internal/... ./cmd/... failed: %w: %s", err, errText)
	}
	dec := json.NewDecoder(&stdout)
	var pkgs []layerPkg
	for {
		var gp goListLayerPkg
		if err := dec.Decode(&gp); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		rel, ok := strings.CutPrefix(gp.ImportPath, moduleImportPrefix)
		if !ok {
			continue
		}
		var imports []string
		for _, imp := range gp.Imports {
			if r, ok := strings.CutPrefix(imp, moduleImportPrefix); ok {
				imports = append(imports, r)
			}
		}
		pkgs = append(pkgs, layerPkg{Path: rel, Imports: imports})
	}
	return checkLayerDAGGraph(pkgs), nil
}

var secretFieldPattern = regexp.MustCompile(`(?i)(passwordhash|signingsecret|privatekey|tokenhash|codehash|clientsecret)`)
var secretLogPattern = regexp.MustCompile(`(?i)(secret|token|password|privatekey|cookie|authheader)`)

func checkSecretLeak(root string, _ bool) ([]finding, error) {
	scopes := []string{"internal/models", "internal/api", "internal/auth", "internal/audit", "internal/webhooks"}
	var findings []finding
	err := walkGoFiles(root, scopes, nonTestFiles, func(rel, full string) error {
		src, err := readSource(full)
		if err != nil {
			return err
		}
		lower := bytes.ToLower(src)
		if !containsAny(lower, "secret", "token", "password", "privatekey", "cookie", "authheader", "codehash") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, full, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		structNames := map[*ast.StructType]string{}
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if st, ok := ts.Type.(*ast.StructType); ok {
					structNames[st] = ts.Name.Name
				}
			}
		}
		allowAnon := map[*ast.StructType]bool{}
		allowedVar := func(name string) bool {
			return name == "req" || name == "input" || name == "payload"
		}
		markStructs := func(e ast.Node) {
			ast.Inspect(e, func(n ast.Node) bool {
				if st, ok := n.(*ast.StructType); ok {
					allowAnon[st] = true
				}
				return true
			})
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				allowed := false
				for _, name := range x.Names {
					if allowedVar(name.Name) {
						allowed = true
					}
				}
				if allowed {
					if x.Type != nil {
						markStructs(x.Type)
					}
					for _, v := range x.Values {
						markStructs(v)
					}
				}
			case *ast.AssignStmt:
				allowed := false
				for _, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && allowedVar(id.Name) {
						allowed = true
					}
				}
				if allowed {
					for _, rhs := range x.Rhs {
						markStructs(rhs)
					}
				}
			case *ast.FuncType:
				if x.Params != nil {
					for _, fld := range x.Params.List {
						allowed := false
						for _, name := range fld.Names {
							if allowedVar(name.Name) {
								allowed = true
							}
						}
						if allowed {
							markStructs(fld.Type)
						}
					}
				}
			}
			return true
		})
		ast.Inspect(f, func(n ast.Node) bool {
			st, ok := n.(*ast.StructType)
			if !ok {
				return true
			}
			name := structNames[st]
			inModelsOrAPI := strings.HasPrefix(rel, "internal/models/") || strings.HasPrefix(rel, "internal/api/")
			hasJSONTag := false
			if st.Fields != nil {
				for _, fld := range st.Fields.List {
					if _, ok := structTagValue(fld.Tag, "json"); ok {
						hasJSONTag = true
						break
					}
				}
			}
			requiresCheck := hasJSONTag || (inModelsOrAPI && name != "")
			if !requiresCheck {
				return true
			}
			if (name != "" && (strings.HasSuffix(name, "Request") || strings.HasSuffix(name, "Input"))) || allowAnon[st] {
				return true
			}
			if st.Fields == nil {
				return true
			}
			for _, fld := range st.Fields.List {
				if len(fld.Names) == 0 {
					continue
				}
				isBool := isBoolFieldType(fld.Type)
				jsonVal, jsonOK := structTagValue(fld.Tag, "json")
				for _, nm := range fld.Names {
					if !ast.IsExported(nm.Name) || !secretFieldPattern.MatchString(nm.Name) {
						continue
					}
					if isBool || safeSecretSuffix(nm.Name) || nm.Name == "RawToken" || nm.Name == "PollSecret" {
						continue
					}
					if jsonOK && jsonVal == "-" {
						continue
					}
					label := name
					if label == "" {
						label = "<anonymous>"
					}
					findings = append(findings, finding{
						Path:    rel,
						Line:    fset.Position(nm.Pos()).Line,
						Message: fmt.Sprintf("secret-like struct field %s.%s lacks json:\"-\" tag", label, nm.Name),
					})
				}
			}
			return true
		})
		logAliases := importAliases(f, "log")
		slogAliases := importAliases(f, "log/slog")
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			isLogPrint := logAliases[id.Name] && strings.HasPrefix(sel.Sel.Name, "Print")
			isSlog := slogAliases[id.Name] && (strings.HasPrefix(sel.Sel.Name, "Info") || strings.HasPrefix(sel.Sel.Name, "Warn") || strings.HasPrefix(sel.Sel.Name, "Error") || strings.HasPrefix(sel.Sel.Name, "Debug") || strings.HasPrefix(sel.Sel.Name, "Log"))
			if !isLogPrint && !isSlog {
				return true
			}
			for _, arg := range call.Args {
				if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					continue
				}
				if containsSanitizer(arg) {
					continue
				}
				bad := ""
				ast.Inspect(arg, func(n ast.Node) bool {
					if bad != "" {
						return false
					}
					if _, ok := n.(*ast.BasicLit); ok {
						return false
					}
					if ident, ok := n.(*ast.Ident); ok && secretLogPattern.MatchString(ident.Name) {
						bad = ident.Name
						return false
					}
					return true
				})
				if bad != "" {
					findings = append(findings, finding{
						Path:    rel,
						Line:    fset.Position(call.Pos()).Line,
						Message: fmt.Sprintf("log call passes secret-like argument identifier %q without sanitizer", bad),
					})
				}
			}
			return true
		})
		return nil
	})
	return findings, err
}

func structTagValue(tag *ast.BasicLit, key string) (string, bool) {
	if tag == nil || tag.Kind != token.STRING {
		return "", false
	}
	raw, err := strconv.Unquote(tag.Value)
	if err != nil {
		return "", false
	}
	for raw != "" {
		raw = strings.TrimLeft(raw, " ")
		i := strings.Index(raw, ":")
		if i < 0 {
			return "", false
		}
		k := raw[:i]
		rest := raw[i+1:]
		if len(rest) == 0 || rest[0] != '"' {
			return "", false
		}
		j := 1
		for j < len(rest) && rest[j] != '"' {
			if rest[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(rest) {
			return "", false
		}
		val, err := strconv.Unquote(rest[:j+1])
		if err != nil {
			return "", false
		}
		if k == key {
			return val, true
		}
		raw = rest[j+1:]
	}
	return "", false
}

func isBoolFieldType(e ast.Expr) bool {
	e = unwrapParen(e)
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "bool"
}

func safeSecretSuffix(name string) bool {
	for _, suffix := range []string{"Configured", "Masked", "Fingerprint", "Set", "Count", "Algo", "Algorithm", "Bits", "Present", "Hint", "ID"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func containsSanitizer(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			if fun.Name == "ScrubSecrets" || fun.Name == "SanitizeURLSecrets" || fun.Name == "Mask" {
				found = true
			}
		case *ast.SelectorExpr:
			if fun.Sel.Name == "ScrubSecrets" || fun.Sel.Name == "SanitizeURLSecrets" || fun.Sel.Name == "Mask" {
				found = true
			}
		}
		return true
	})
	return found
}

type baselineLine struct {
	rel  string
	line int
}

var dashBaseline = map[baselineLine]bool{
	{"internal/mcp/prompts.go", 116}:                    true,
	{"internal/mcp/prompts.go", 129}:                    true,
	{"internal/mcp/prompts.go", 147}:                    true,
	{"internal/mcp/prompts.go", 167}:                    true,
	{"site/src/components/docs/docs-article.astro", 28}: true,
	{"site/src/components/ui/xevrion-tab-bar.tsx", 1}:   true,
}

func checkTypography(root string, _ bool) ([]finding, error) {
	var rels []string
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		cmd := exec.Command("git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("git ls-files: %w", err)
		}
		seen := map[string]bool{}
		for _, rel := range strings.Split(string(out), "\x00") {
			if rel == "" {
				continue
			}
			rel = filepath.ToSlash(rel)
			if !seen[rel] {
				seen[rel] = true
				rels = append(rels, rel)
			}
		}
	} else {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "node_modules", "bin", "dist":
					if p != root {
						return filepath.SkipDir
					}
				}
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rels = append(rels, filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	var findings []finding
	for _, rel := range rels {
		full := filepath.Join(root, filepath.FromSlash(rel))
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		if bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		if !bytes.ContainsRune(data, '\u2014') && !bytes.ContainsRune(data, '\u2013') {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for i, line := range lines {
			lineNo := i + 1
			if dashBaseline[baselineLine{rel: rel, line: lineNo}] {
				continue
			}
			if strings.ContainsRune(line, '\u2014') {
				findings = append(findings, finding{Path: rel, Line: lineNo, Message: "forbidden em dash character U+2014"})
			}
			if strings.ContainsRune(line, '\u2013') {
				findings = append(findings, finding{Path: rel, Line: lineNo, Message: "forbidden en dash character U+2013"})
			}
		}
	}
	return findings, nil
}

var expectedDirectDeps = []string{
	"github.com/cilium/ebpf",
	"github.com/jackc/pgx/v5",
	"github.com/parquet-go/parquet-go",
	"golang.org/x/crypto",
	"golang.org/x/sys",
	"golang.org/x/term",
	"gopkg.in/yaml.v3",
	"modernc.org/sqlite",
}

func checkGate1Surface(root string, _ bool) ([]finding, error) {
	var findings []finding
	if os.Getenv("VULNFROG_ALLOW_DEP_CHANGE") != "1" {
		data, err := os.ReadFile(filepath.Join(root, "go.mod"))
		if err != nil {
			return nil, fmt.Errorf("read go.mod: %w", err)
		}
		deps := parseDirectRequires(string(data))
		expected := map[string]bool{}
		for _, dep := range expectedDirectDeps {
			expected[dep] = true
		}
		actual := map[string]bool{}
		var unexpected []string
		for _, dep := range deps {
			if !expected[dep] {
				if !actual[dep] {
					unexpected = append(unexpected, dep)
				}
			}
			actual[dep] = true
		}
		var missing []string
		for _, dep := range expectedDirectDeps {
			if !actual[dep] {
				missing = append(missing, dep)
			}
		}
		sort.Strings(unexpected)
		if len(deps) != len(expectedDirectDeps) || len(missing) > 0 || len(unexpected) > 0 {
			findings = append(findings, finding{
				Path:    "go.mod",
				Line:    1,
				Message: fmt.Sprintf("direct require set mismatch: got %d expected %d; missing=[%s] unexpected=[%s]", len(deps), len(expectedDirectDeps), strings.Join(missing, ", "), strings.Join(unexpected, ", ")),
			})
		}
	}
	serviceData, err := os.ReadFile(filepath.Join(root, "deploy", "systemd", "vulnfrog-agent.service"))
	if err != nil {
		return nil, fmt.Errorf("read deploy/systemd/vulnfrog-agent.service: %w", err)
	}
	lineFindings := checkAgentService(string(serviceData))
	findings = append(findings, lineFindings...)
	return findings, nil
}

func parseDirectRequires(content string) []string {
	var deps []string
	inBlock := false
	for _, raw := range strings.Split(content, "\n") {
		code := raw
		comment := ""
		if i := strings.Index(raw, "//"); i >= 0 {
			code = raw[:i]
			comment = raw[i+2:]
		}
		trim := strings.TrimSpace(code)
		if trim == "" {
			continue
		}
		if inBlock {
			if strings.HasPrefix(trim, ")") {
				inBlock = false
				continue
			}
			if strings.Contains(comment, "indirect") {
				continue
			}
			fields := strings.Fields(trim)
			if len(fields) > 0 {
				deps = append(deps, fields[0])
			}
			continue
		}
		if !strings.HasPrefix(trim, "require") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(trim, "require"))
		if rest == "" {
			continue
		}
		if strings.HasPrefix(rest, "(") {
			inBlock = true
			continue
		}
		if strings.Contains(comment, "indirect") {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			deps = append(deps, fields[0])
		}
	}
	return deps
}

type directiveLine struct {
	value string
	line  int
}

func checkAgentService(content string) []finding {
	directives := map[string][]directiveLine{}
	section := ""
	for i, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			continue
		}
		if section != "[Service]" {
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		directives[key] = append(directives[key], directiveLine{value: val, line: i + 1})
	}
	required := map[string]string{
		"ProtectSystem":        "strict",
		"ReadWritePaths":       "/var/lib/vulnfrog-agent",
		"NoNewPrivileges":      "true",
		"ProtectHome":          "true",
		"PrivateTmp":           "true",
		"RestrictSUIDSGID":     "true",
		"ProtectKernelModules": "true",
		"ProtectControlGroups": "true",
		"ProtectClock":         "true",
		"ProtectHostname":      "true",
		"LockPersonality":      "true",
		"RemoveIPC":            "true",
		"UMask":                "0077",
	}
	var findings []finding
	keys := make([]string, 0, len(required))
	for key := range required {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		expected := required[key]
		vals := directives[key]
		if key == "ReadWritePaths" {
			exact := false
			for _, d := range vals {
				if d.value == expected {
					exact = true
				}
				for _, field := range strings.Fields(d.value) {
					clean := filepath.Clean(field)
					if clean != expected && !strings.HasPrefix(clean, expected+"/") {
						findings = append(findings, finding{
							Path:    "deploy/systemd/vulnfrog-agent.service",
							Line:    d.line,
							Message: fmt.Sprintf("ReadWritePaths points outside %s: %q", expected, field),
						})
					}
				}
			}
			if !exact {
				findings = append(findings, finding{
					Path:    "deploy/systemd/vulnfrog-agent.service",
					Line:    1,
					Message: fmt.Sprintf("missing required [Service] directive %s=%s", key, expected),
				})
			}
			continue
		}
		if len(vals) == 0 {
			findings = append(findings, finding{
				Path:    "deploy/systemd/vulnfrog-agent.service",
				Line:    1,
				Message: fmt.Sprintf("missing required [Service] directive %s=%s", key, expected),
			})
			continue
		}
		foundExpected := false
		for _, d := range vals {
			if d.value == expected {
				foundExpected = true
				continue
			}
			findings = append(findings, finding{
				Path:    "deploy/systemd/vulnfrog-agent.service",
				Line:    d.line,
				Message: fmt.Sprintf("directive %s must equal %s (found %q)", key, expected, d.value),
			})
		}
		if !foundExpected {
			findings = append(findings, finding{
				Path:    "deploy/systemd/vulnfrog-agent.service",
				Line:    1,
				Message: fmt.Sprintf("missing required [Service] directive %s=%s", key, expected),
			})
		}
	}
	return findings
}
