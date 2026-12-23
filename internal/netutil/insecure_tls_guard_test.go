package netutil

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type insecureTLSAllowlistKey struct {
	path string
	fn   string
}

type insecureTLSMatch struct {
	key  insecureTLSAllowlistKey
	line int
}

func TestInsecureSkipVerifyAllowlist(t *testing.T) {
	root := repoRoot(t)
	allowlist := map[insecureTLSAllowlistKey]int{
		{path: "internal/collectors/tls.go", fn: "probeTLSConfig"}:     0,
		{path: "cmd/agent/client.go", fn: "NewClient"}:                 0,
		{path: "cmd/agent/upgrade.go", fn: "upgradeHTTPClient"}:        0,
		{path: "cmd/vulnfrog/cmd_upgrade.go", fn: "upgradeHTTPClient"}: 0,
	}

	var matches []insecureTLSMatch
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == ".git" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		matches = append(matches, findInsecureSkipVerify(fset, rel, file)...)
		return nil
	})
	if err != nil {
		t.Fatalf("scanning repo: %v", err)
	}

	for _, msg := range validateInsecureTLSAllowlist(matches, allowlist) {
		t.Error(msg)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate go.mod above %s", dir)
		}
		dir = parent
	}
}

func validateInsecureTLSAllowlist(matches []insecureTLSMatch, allowlist map[insecureTLSAllowlistKey]int) []string {
	counts := make(map[insecureTLSAllowlistKey]int, len(allowlist))
	lines := make(map[insecureTLSAllowlistKey][]int, len(allowlist))
	for key := range allowlist {
		counts[key] = 0
	}
	var errs []string
	for _, match := range matches {
		if _, allowed := counts[match.key]; !allowed {
			errs = append(errs, fmt.Sprintf("%s:%d: InsecureSkipVerify in function %q is not allowlisted", match.key.path, match.line, match.key.fn))
			continue
		}
		counts[match.key]++
		lines[match.key] = append(lines[match.key], match.line)
	}
	for key, count := range counts {
		switch {
		case count == 0:
			errs = append(errs, fmt.Sprintf("stale allowlist entry %s :: %s has 0 matches in the repo", key.path, key.fn))
		case count > 1:
			lineNumbers := lines[key]
			sort.Ints(lineNumbers)
			parts := make([]string, len(lineNumbers))
			for i, line := range lineNumbers {
				parts[i] = strconv.Itoa(line)
			}
			errs = append(errs, fmt.Sprintf("%s:%d: duplicate InsecureSkipVerify in allowlisted function %q (found %d matches at lines %s; expected exactly 1)", key.path, lineNumbers[0], key.fn, count, strings.Join(parts, ", ")))
		}
	}
	sort.Strings(errs)
	return errs
}

func findInsecureSkipVerify(fset *token.FileSet, rel string, file *ast.File) []insecureTLSMatch {
	var matches []insecureTLSMatch
	var nodeStack []ast.Node
	var scopeStack []string
	currentScope := func() string {
		if len(scopeStack) == 0 {
			return "<package>"
		}
		return scopeStack[len(scopeStack)-1]
	}
	record := func(pos token.Pos) {
		matches = append(matches, insecureTLSMatch{
			key:  insecureTLSAllowlistKey{path: rel, fn: currentScope()},
			line: fset.Position(pos).Line,
		})
	}

	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil {
			if len(nodeStack) == 0 {
				return false
			}
			top := nodeStack[len(nodeStack)-1]
			nodeStack = nodeStack[:len(nodeStack)-1]
			switch top.(type) {
			case *ast.FuncDecl, *ast.FuncLit:
				scopeStack = scopeStack[:len(scopeStack)-1]
			}
			return false
		}
		nodeStack = append(nodeStack, node)
		switch n := node.(type) {
		case *ast.FuncDecl:
			scopeStack = append(scopeStack, funcDeclScope(n))
		case *ast.FuncLit:
			scopeStack = append(scopeStack, currentScope()+".funcLit")
		}

		switch n := node.(type) {
		case *ast.CompositeLit:
			for _, elt := range n.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				ident, ok := ast.Unparen(kv.Key).(*ast.Ident)
				if ok && ident.Name == "InsecureSkipVerify" {
					record(kv.Pos())
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				recordIfInsecureSkipVerify(lhs, record)
			}
		case *ast.RangeStmt:
			recordIfInsecureSkipVerify(n.Key, record)
			recordIfInsecureSkipVerify(n.Value, record)
		}
		return true
	})
	return matches
}

func recordIfInsecureSkipVerify(expr ast.Expr, record func(token.Pos)) {
	if expr == nil {
		return
	}
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if ok && sel.Sel != nil && sel.Sel.Name == "InsecureSkipVerify" {
		record(sel.Pos())
	}
}

func funcDeclScope(decl *ast.FuncDecl) string {
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return decl.Name.Name
	}
	return receiverTypeName(decl.Recv.List[0].Type) + "." + decl.Name.Name
}

func receiverTypeName(expr ast.Expr) string {
	switch t := ast.Unparen(expr).(type) {
	case *ast.StarExpr:
		return receiverTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return receiverTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverTypeName(t.X)
	default:
		return "?"
	}
}

func parseSyntheticInsecureTLSMatches(t *testing.T, rel, src string) []insecureTLSMatch {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
	if err != nil {
		t.Fatalf("parse synthetic source: %v", err)
	}
	return findInsecureSkipVerify(fset, rel, file)
}

func TestFindInsecureSkipVerifyParenthesizedAndRange(t *testing.T) {
	src := `package p

type TLSConfig struct {
	InsecureSkipVerify bool
}

func f(cfg *TLSConfig, ch chan bool) {
	(cfg.InsecureSkipVerify) = true
	((cfg).InsecureSkipVerify) = true
	_ = TLSConfig{(InsecureSkipVerify): true}
	for cfg.InsecureSkipVerify = range ch {
	}
	for _, cfg.InsecureSkipVerify = range ch {
	}
}
`
	matches := parseSyntheticInsecureTLSMatches(t, "pkg/a.go", src)
	if len(matches) != 5 {
		t.Fatalf("matches = %+v, want 5 matches", matches)
	}
	for _, match := range matches {
		if match.key.path != "pkg/a.go" || match.key.fn != "f" {
			t.Errorf("match key = %+v, want pkg/a.go :: f", match.key)
		}
	}
}

func TestFindInsecureSkipVerifyPackageScope(t *testing.T) {
	src := `package p

var defaults = TLSConfig{InsecureSkipVerify: true}
`
	matches := parseSyntheticInsecureTLSMatches(t, "pkg/a.go", src)
	if len(matches) != 1 || matches[0].key.fn != "<package>" {
		t.Fatalf("matches = %+v, want one <package> match", matches)
	}
}

func TestFindInsecureSkipVerifyScopeAttribution(t *testing.T) {
	src := `package p

type TLSConfig struct {
	InsecureSkipVerify bool
}

func NewClient(cfg *TLSConfig) {
	cfg.InsecureSkipVerify = true
	func() {
		cfg.InsecureSkipVerify = true
	}()
}

func (c *Client) NewClient() {
	cfg.InsecureSkipVerify = true
}

func helper(cfg *TLSConfig) {
	go func() {
		cfg.InsecureSkipVerify = true
	}()
	_ = TLSConfig{InsecureSkipVerify: true}
}
`
	matches := parseSyntheticInsecureTLSMatches(t, "pkg/a.go", src)
	var got []string
	for _, match := range matches {
		got = append(got, match.key.fn)
	}
	sort.Strings(got)
	want := []string{"Client.NewClient", "NewClient", "NewClient.funcLit", "helper", "helper.funcLit"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("matched functions = %v, want %v", got, want)
	}
}

func TestInsecureTLSAllowlistDoesNotExemptMethodOrClosure(t *testing.T) {
	src := `package p

type TLSConfig struct {
	InsecureSkipVerify bool
}

func NewClient(cfg *TLSConfig) {
	cfg.InsecureSkipVerify = true
	func() {
		cfg.InsecureSkipVerify = true
	}()
}

func (c *Client) NewClient() {
	cfg.InsecureSkipVerify = true
}
`
	matches := parseSyntheticInsecureTLSMatches(t, "pkg/a.go", src)
	allowlist := map[insecureTLSAllowlistKey]int{
		{path: "pkg/a.go", fn: "NewClient"}: 0,
	}
	errs := validateInsecureTLSAllowlist(matches, allowlist)
	if len(errs) != 2 {
		t.Fatalf("errors = %v, want 2 errors for method and closure", errs)
	}
	joined := strings.Join(errs, "\n")
	for _, want := range []string{`function "Client.NewClient" is not allowlisted`, `function "NewClient.funcLit" is not allowlisted`} {
		if !strings.Contains(joined, want) {
			t.Errorf("errors missing %q: %v", want, errs)
		}
	}
	if strings.Contains(joined, "stale allowlist entry") {
		t.Errorf("unexpected stale allowlist error: %v", errs)
	}
}

func TestValidateInsecureTLSAllowlistRejectsStaleEntry(t *testing.T) {
	matches := []insecureTLSMatch{{key: insecureTLSAllowlistKey{path: "pkg/a.go", fn: "f"}, line: 3}}
	allowlist := map[insecureTLSAllowlistKey]int{
		{path: "pkg/a.go", fn: "f"}:    0,
		{path: "pkg/a.go", fn: "gone"}: 0,
	}
	errs := validateInsecureTLSAllowlist(matches, allowlist)
	if len(errs) != 1 || !strings.Contains(errs[0], "stale allowlist entry pkg/a.go :: gone") {
		t.Fatalf("errors = %v, want stale entry error", errs)
	}
}

func TestValidateInsecureTLSAllowlistRejectsDuplicateInAllowlistedFunction(t *testing.T) {
	src := `package p

type TLSConfig struct {
	InsecureSkipVerify bool
}

func NewClient(cfg *TLSConfig) {
	cfg.InsecureSkipVerify = true
	_ = TLSConfig{InsecureSkipVerify: true}
}
`
	matches := parseSyntheticInsecureTLSMatches(t, "pkg/a.go", src)
	allowlist := map[insecureTLSAllowlistKey]int{
		{path: "pkg/a.go", fn: "NewClient"}: 0,
	}
	errs := validateInsecureTLSAllowlist(matches, allowlist)
	if len(errs) != 1 {
		t.Fatalf("errors = %v, want 1 duplicate match error", errs)
	}
	for _, want := range []string{
		"pkg/a.go:8:",
		`duplicate InsecureSkipVerify in allowlisted function "NewClient"`,
		"found 2 matches at lines 8, 9",
		"expected exactly 1",
	} {
		if !strings.Contains(errs[0], want) {
			t.Errorf("error missing %q: %s", want, errs[0])
		}
	}
}
