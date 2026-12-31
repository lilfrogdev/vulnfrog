package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxFileBytes = 2 << 20
	maxFiles     = 1000
	maxDirDepth  = 16
	maxEntries   = 100_000
	maxScanBytes = 16 << 20
	maxMCPBytes  = 512 << 10
)

var capabilities = []string{"iac-terraform-aws", "iac-terraform-gcp", "iac-terraform-azure", "iac-kubernetes"}
var checks = []string{"tf-aws", "tf-gcp", "tf-azure", "k8s"}

type scanArgs struct {
	Path   string   `json:"path"`
	Root   string   `json:"root"`
	Checks []string `json:"checks"`
	Format string   `json:"format"`
}

type request struct {
	scanArgs
	HostRoot string `json:"host_root"`
	TargetID string `json:"target_id"`
	Deadline int64  `json:"deadline_unix_ms"`
}

type scanState struct {
	req         request
	result      ScanResult
	enabled     map[string]bool
	occurrences map[string]int
	file        string
	stopped     bool
	entries     int
	remaining   int
}

func scan(req request, limit int) (*ScanResult, error) {
	if req.Format != "" && req.Format != "json" && req.Format != "sarif" {
		return nil, errors.New("format must be json or sarif")
	}
	if len(req.TargetID) > 4096 {
		return nil, errors.New("target_id too long")
	}
	s := scanState{
		req: req, enabled: map[string]bool{}, remaining: limit - (16 << 10),
		result: ScanResult{SchemaVersion: schema, Scanner: scannerName, Findings: []Finding{},
			Report: CollectorReport{StartedAt: time.Now().UTC(), SchemaVersion: 2, CoverageVersion: 1}},
	}
	for _, check := range req.Checks {
		check = strings.TrimSpace(check)
		if !slices.Contains(checks, check) {
			return nil, errors.New("invalid check; expected tf-aws, tf-gcp, tf-azure or k8s")
		}
		s.enabled[check] = true
	}
	for i, check := range checks {
		if len(req.Checks) == 0 || s.enabled[check] {
			s.enabled[check] = true
			s.result.Report.Capabilities = append(s.result.Report.Capabilities, capabilities[i])
		}
	}
	root, name, info, err := openTarget(req)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if info.IsDir() {
		s.walk(root, "", 0)
	} else if info.Mode().IsRegular() {
		s.read(root, name, name, info, true)
	} else {
		return nil, errors.New("path must be a regular file or directory")
	}
	return s.finish(), nil
}

func validatePath(path string) error {
	if strings.TrimSpace(path) == "" || !utf8.ValidString(path) || utf8.RuneCountInString(path) > 4096 ||
		strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return errors.New("invalid path or root")
	}
	for part := range strings.SplitSeq(strings.ReplaceAll(path, `\`, "/"), "/") {
		if part == ".." {
			return errors.New("path traversal is forbidden")
		}
	}
	return nil
}

func checkRoot(root *os.Root, info os.FileInfo) error {
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return errors.New("directory changed while opening")
	}
	return nil
}

func subRoot(parent *os.Root, name string, info os.FileInfo) (*os.Root, error) {
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	return child, checkRoot(child, info)
}

func openDirectory(path string, info os.FileInfo) (*os.Root, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return root, checkRoot(root, info)
}

func relativeTo(base, path string) (string, error) {
	if !filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}
	rel, err := filepath.Rel(base, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("path is outside allowed root")
	}
	return rel, nil
}

func openTarget(req request) (*os.Root, string, os.FileInfo, error) {
	if err := validatePath(req.Path); err != nil {
		return nil, "", nil, err
	}
	var base, sub string
	// A request may narrow the environment and host boundaries, never replace them.
	for _, dir := range []string{os.Getenv("IAC_ALLOWED_ROOT"), req.HostRoot, req.Root} {
		if dir == "" {
			continue
		}
		if err := validatePath(dir); err != nil {
			return nil, "", nil, err
		}
		if base == "" {
			abs, err := filepath.Abs(dir)
			if err != nil {
				return nil, "", nil, err
			}
			base = abs
		} else {
			rel, err := relativeTo(filepath.Join(base, sub), dir)
			if err != nil {
				return nil, "", nil, err
			}
			sub = filepath.Join(sub, rel)
		}
	}
	path := filepath.Clean(req.Path)
	if base == "" {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, "", nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, "", nil, errors.New("target must not be a symlink")
		}
		if info.IsDir() {
			root, err := openDirectory(path, info)
			return root, ".", info, err
		}
		root, err := os.OpenRoot(filepath.Dir(path))
		return root, filepath.Base(path), info, err
	}
	rel, err := relativeTo(filepath.Join(base, sub), path)
	if err != nil {
		return nil, "", nil, err
	}
	info, err := os.Lstat(base)
	if err != nil || !info.IsDir() {
		return nil, "", nil, errors.New("root must be an accessible directory, symlinks forbidden")
	}
	root, err := openDirectory(base, info)
	if err != nil {
		return nil, "", nil, err
	}
	parts := strings.Split(filepath.Join(sub, rel), string(filepath.Separator))
	for i, name := range parts {
		info, err = root.Lstat(name)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			err = errors.New("symlink in target path or root")
		}
		if err != nil {
			root.Close()
			return nil, "", nil, err
		}
		if !info.IsDir() {
			if i == len(parts)-1 && rel != "." {
				return root, name, info, nil
			}
			root.Close()
			return nil, "", nil, errors.New("root or parent is not a directory")
		}
		child, err := subRoot(root, name, info)
		root.Close()
		if err != nil {
			return nil, "", nil, err
		}
		root = child
	}
	return root, ".", info, nil
}

func (s *scanState) stop() bool {
	if !s.stopped && s.req.Deadline > 0 && time.Now().UnixMilli() >= s.req.Deadline {
		s.stopped = true
		s.truncate("scan deadline reached")
	}
	return s.stopped
}

func (s *scanState) readError() {
	s.result.Summary.ReadErrors++
	if s.result.Report.Error == "" {
		s.result.Report.Error = "could not read one or more paths"
	}
}

func (s *scanState) walk(root *os.Root, prefix string, depth int) {
	if s.stop() {
		return
	}
	dir, err := root.Open(".")
	if err != nil {
		s.readError()
		return
	}
	names, err := dir.Readdirnames(maxEntries - s.entries + 1)
	dir.Close()
	if err != nil && err != io.EOF {
		s.readError()
		return
	}
	if len(names) > maxEntries-s.entries {
		names = names[:maxEntries-s.entries]
		s.truncate("directory entry limit reached")
	}
	s.entries += len(names)
	slices.Sort(names)
	for _, name := range names {
		if s.stop() {
			return
		}
		info, err := root.Lstat(name)
		if err != nil || validatePath(name) != nil {
			s.readError()
			continue
		}
		rel := filepath.Join(prefix, name)
		switch {
		case info.IsDir():
			if depth >= maxDirDepth {
				s.truncate("directory depth limit reached")
				continue
			}
			child, err := subRoot(root, name, info)
			if err != nil {
				s.readError()
				continue
			}
			s.walk(child, rel, depth+1)
			child.Close()
		case info.Mode().IsRegular():
			s.read(root, name, filepath.ToSlash(rel), info, false)
		}
	}
}

func hasTerraformJSONMarker(raw []byte) bool {
	s := string(raw)
	for _, marker := range []string{`"planned_values"`, `"resource_changes"`, `"terraform_version"`, `"format_version"`, `"resource"`, `"data"`} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

func (s *scanState) read(root *os.Root, name, rel string, info os.FileInfo, direct bool) {
	lowerName := strings.ToLower(name)
	ext := filepath.Ext(lowerName)
	isTFJSON := strings.HasSuffix(lowerName, ".tf.json")
	switch ext {
	case ".tf", ".json":
		if !s.enabled["tf-aws"] && !s.enabled["tf-gcp"] && !s.enabled["tf-azure"] {
			return
		}
	case ".yml", ".yaml":
		if !s.enabled["k8s"] {
			return
		}
	default:
		return
	}
	if s.stop() {
		return
	}
	if ext == ".json" && !isTFJSON && !direct && info.Size() > maxFileBytes {
		f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err == nil {
			head, _ := io.ReadAll(io.LimitReader(f, 8<<10))
			f.Close()
			if !hasTerraformJSONMarker(head) {
				return
			}
		}
	}
	if s.result.Summary.FilesScanned >= maxFiles {
		s.truncate("file count limit reached")
		s.stopped = true
		return
	}
	if info.Size() > maxFileBytes {
		s.result.Summary.FilesScanned++
		s.truncate("file exceeds 2 MiB")
		return
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		s.result.Summary.FilesScanned++
		s.readError()
		return
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		s.result.Summary.FilesScanned++
		s.readError()
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		s.result.Summary.FilesScanned++
		s.readError()
		return
	}
	if len(data) > maxFileBytes {
		if ext == ".json" && !isTFJSON && !direct && !hasTerraformJSONMarker(data[:min(len(data), 8<<10)]) {
			return
		}
		s.result.Summary.FilesScanned++
		s.truncate("file exceeds 2 MiB")
		return
	}
	src := strings.TrimPrefix(string(data), "\ufeff")
	// Skip valid non-Terraform JSON files (e.g. package.json) during directory walks.
	if ext == ".json" && !isTFJSON && !direct && utf8.ValidString(src) && !strings.ContainsRune(src, 0) && !hasTerraformJSONMarker(data) {
		if _, err := parseJSON(src, 1); err == nil {
			return
		}
	}
	s.result.Summary.FilesScanned++
	s.file, s.occurrences = rel, map[string]int{}
	switch {
	case !utf8.ValidString(src) || strings.ContainsRune(src, 0):
		err = errSyntax
	case ext == ".tf":
		err = s.hcl(src)
	case ext == ".json":
		err = s.terraformJSON(src)
	default:
		err = s.kubernetes(src)
	}
	if err != nil {
		s.result.Summary.ParseErrors++
		if errors.Is(err, errDepth) {
			s.truncate(errDepth.Error())
		} else if s.result.Report.Error == "" {
			s.result.Report.Error = fmt.Sprintf("parse error in %.256s", rel)
		}
	}
}
